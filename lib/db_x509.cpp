/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2001 - 2014 Christian Hohnstaedt.
 *
 * All rights reserved.
 */

#include "db_x509.h"
#include "index_check.h"
#include "issuer_state.h"
#include "db_x509req.h"
#include "db_crl.h"
#include "pki_x509.h"
#include "pki_x509req.h"
#include "pki_crl.h"
#include "pki_temp.h"
#include "pki_pkcs12.h"
#include "pki_pkcs7.h"
#include "pki_evp.h"
#include "pki_scard.h"
#include "pass_info.h"
#include "database_model.h"
#include "entropy.h"
#include "audit.h"
#include "issuance.h"
#include "issuance_checks.h"
#include "ca_urls.h"
#include "crl_policy.h"
#include "profile_store.h"
#include "request.h"

#include "XcaWarningCore.h"
#include "PwDialogCore.h"
#include "staged_file.h"

#include <QCoreApplication>
#include <QSet>
#include <algorithm>
#include <optional>
#include <QRegularExpression>
#include <QTimeZone>

#include <openssl/rand.h>

db_x509::db_x509() : db_x509super("certificates")
{
	sqlHashTable = "certs";
	pkitype << x509;
	pkitype_depends << x509_req;
	updateHeaders();
	loadContainer();
}

void db_x509::loadContainer()
{
	db_x509super::loadContainer();

	XSqlQuery q;
	try {
	/* The revocation shown: from the table itself and by the serial as
	 * a number. view_certs joins the text of the serial, and a lookup
	 * may go through a damaged index (BTD-372). "CA:serial" to row */
	QHash<QString, x509rev> revoked;
	QSet<QString> serials;
	/* as in db_base::loadContainer(): the first row of an item counts */
	QSet<qlonglong> seen;
	SQL_PREPARE(q, "SELECT caId, serial, date, invaldate, crlNo, "
			"reasonBit FROM revocations" + noIndex());
	execOrThrow(q);
	while (nextOrThrow(q)) {
		if (IssuerState::damagedRow(q.value(0), q.value(1))) {
			database_model::damagedRevocation(
				q.value(0).toString(), q.value(1).toString());
			continue;
		}
		/* of two rows the first one, as in crlEntries() */
		const QString serial =
			IssuerState::normalized(q.value(1).toString());
		const QString key = QString::number(q.value(0).toLongLong()) +
				":" + serial;
		serials << serial;
		if (!revoked.contains(key))
			revoked.insert(key, x509rev(q.record(), 1));
	}
	SQL_PREPARE(q, "SELECT item, issuer FROM certs" +
			IndexCheck::avoidIndex() + " WHERE issuer is NOT NULL");
	execOrThrow(q);
	while (nextOrThrow(q)) {
		pki_base *root = treeItem;
		pki_x509 *cert = Store.lookupPki<pki_x509>(q.value(0));
		pki_x509 *issuer = Store.lookupPki<pki_x509>(q.value(1));
		if (cert && seen.contains(q.value(0).toLongLong()))
			continue;
		if (cert) {
			seen << q.value(0).toLongLong();
			cert->setRevoked(revoked.value(
				QString::number(q.value(1).toLongLong()) +
				":" + cert->getSerial().toHex()));
		}
		if (cert && issuer) {
			cert->setSigner(issuer);
			if (cert != issuer)
				root = issuer;
		}
		if (cert && cert->getParent() != root) {
			qDebug() << "MOVE" << cert->getIntName()
				<< "from" << cert->getParent()->getIntName()
				<< "to" << root->getIntName();
			treeItem->takeChild(cert);
			root->insert(cert);
		}
	}
	/* A row under another generation of the issuer, and a certificate
	 * whose issuer column is empty since its generation was deleted */
	QHash<pki_x509 *, QList<QVariant> > generations;
	for (pki_x509 *cert : Store.getAll<pki_x509>()) {
		/* issuerOf() walks the store: only for a revoked serial */
		if (cert->isRevoked() ||
		    !serials.contains(cert->getSerial().toHex()))
			continue;
		pki_x509 *issuer = cert->getSigner();
		if (!issuer)
			issuer = RenewalSpec::issuerOf(cert);
		if (!issuer || issuer == cert)
			continue;
		if (!generations.contains(issuer))
			generations[issuer] = IssuerState::ids(issuer);
		for (const QVariant &id : generations[issuer]) {
			const QString key = QString::number(id.toLongLong()) +
					":" + cert->getSerial().toHex();
			if (revoked.contains(key)) {
				cert->setRevoked(revoked[key]);
				break;
			}
		}
	}
	} catch (errorEx &ex) {
		database_model::loadFailed(ex.getString());
	}
	emit columnsContentChanged();
}

dbheaderList db_x509::getHeaders()
{
	dbheaderList h = db_x509super::getHeaders();
	h <<	new dbheader(HD_cert_ca, true, tr("CA"),
			tr("reflects the basic Constraints extension")) <<
		new num_dbheader(HD_cert_serial, true, tr("Serial")) <<
		new num_dbheader(HD_cert_md5fp, false,tr("MD5 fingerprint")) <<
		new num_dbheader(HD_cert_sha1fp,false,tr("SHA1 fingerprint")) <<
		new num_dbheader(HD_cert_sha256fp,false,tr("SHA256 fingerprint")) <<
		new date_dbheader(HD_cert_notBefore, false,tr("Start date"),
				tr("Not before")) <<
		new date_dbheader(HD_cert_notAfter, true, tr("Expiry date"),
				tr("Not after")) <<
		new date_dbheader(HD_cert_revocation,false, tr("Revocation")) <<
		new date_dbheader(HD_cert_crl_expire,true, tr("CRL Expiration"));
	return h;
}

pki_base *db_x509::newPKI(enum pki_type type)
{
	(void)type;
	return new pki_x509();
}

QList<pki_x509 *> db_x509::getAllIssuers()
{
	/* Select X509 CA certificates with available private key */
	QString raw = IndexCheck::avoidIndex();
	QString from = "SELECT x509super.item FROM x509super" + raw +
		" JOIN %1" + raw + " ON x509super.pkey = %1.item "
		"JOIN certs" + raw + " ON certs.item = x509super.item "
		"WHERE certs.ca=1";
	return Store.sqlSELECTpki<pki_x509>(from.arg("private_keys")) +
		Store.sqlSELECTpki<pki_x509>(from.arg("tokens"));
}

void db_x509::remFromCont(pki_base *pki)
{
	if (!index(pki).isValid())
		return;
	db_crl *crls = Database.model<db_crl>();
	db_x509super::remFromCont(pki);
	pki_x509 *child;

	/* Memory only: the database got the new issuers of the childs with
	 * the delete (pki_x509::deleteSqlData()), or never had pki because
	 * its insert was rolled back (BTD-130) */
	while (pki->childCount()) {
		child = dynamic_cast<pki_x509*>(pki->takeFirst());
		child->delSigner(dynamic_cast<pki_x509*>(pki));
		pki_x509 *issuer = nullptr;
		try {
			issuer = child->findIssuer();
		} catch (serviceError &ex) {
			/* a damaged revocation refuses CRLs, not the rest */
			if (ex.code != "database_damaged")
				database_model::loadFailed(ex.getString());
			else
				qWarning() << ex.getString();
		} catch (errorEx &ex) {
			database_model::loadFailed(ex.getString());
		}
		insertChild(child, issuer);
	}
	crls->removeSigner(pki);
}

static bool recursiveSigning(pki_x509 *cert, pki_x509 *client)
{
	/* recursive signing check */
	for (pki_x509 *s = cert->getSigner(); s; s = s->getSigner()) {
		if (s == s->getSigner()) {
			return false;
		}
		if (s == client) {
			qWarning() << "Recursive signing:" << s->getIntName()
				<< "<->" << cert->getIntName();
			return true;
		}
	}
	return false;
}

void db_x509::inToCont(pki_base *pki)
{
	pki_x509 *cert = dynamic_cast<pki_x509*>(pki);
	cert->setParent(nullptr);
	pki_base *root = cert->getSigner();

	insertChild(cert, root);

	QList<pki_x509 *> childs;
	QList<pki_x509 *> items;
	unsigned pubhash = cert->pubHash();
	unsigned namehash = cert->getSubject().hashNum();
	x509revList revList;
	/* A rollback gives a child back its signer, place in the tree and
	 * revocation (BTD-130) */
	auto keep = [this](pki_x509 *child) {
		pki_x509 *signer = child->getSigner();
		pki_base *parent = child->getParent();
		x509rev rev = child->getRevocation();
		DbTransaction::onRollback([=]() {
			child->setSigner(signer);
			child->setRevoked(rev);
			if (child->getParent() != parent)
				insertChild(child, parent);
		});
	};

	/* Search for another certificate (name and key)
	 * and use its childs if we are newer */
	items = Store.sqlSELECTpki<pki_x509>(
		"SELECT x509super.item FROM x509super" +
		IndexCheck::avoidIndex() + " JOIN certs" +
		IndexCheck::avoidIndex() + " ON certs.item = x509super.item "
		"WHERE certs.ca=1 AND x509super.subj_hash=? "
		"AND x509super.key_hash=?",
			QList<QVariant>() << namehash << pubhash);
	foreach(pki_x509 *other, items) {
		if (other == cert)
			continue;
		if (!other->compareNameAndKey(cert))
			continue;
		if (cert->getNotAfter() < other->getNotAfter())
			continue;
		foreach(pki_base *b, other->getChildItems()) {
			pki_x509 *child = dynamic_cast<pki_x509*>(b);
			/* one that names the other certificate by issuer
			 * and serial stays there (BTD-342) */
			if (!child || !child->verify_only(cert))
				continue;
			keep(child);
			child->delSigner(other);
			childs << child;
		}
	}
	/* Search rootItem childs, whether they are ours */
	foreach(pki_base *b, treeItem->getChildItems()) {
		pki_x509 *child = dynamic_cast<pki_x509*>(b);
		if (!child || child == cert || child->getSigner() == child)
			continue;
		if (child->verify_only(cert)) {
			keep(child);
			childs << child;
		}
	}
	/* A CA gets its revocations from IssuerState (BTD-342), with an
	 * audit entry each: verify() must not copy the ones the childs
	 * still carry from another certificate item */
	if (cert->isCA()) {
		foreach(pki_x509 *child, childs)
			child->setRevoked(x509rev());
	}
	/* move collected childs to us */
	XSqlQuery q;
	x509revList revokedChilds;
	SQL_PREPARE(q, "UPDATE certs" + IndexCheck::avoidIndex() +
			" SET issuer=? WHERE item=?");
	q.bindValue(0, cert->getSqlItemId());
	foreach(pki_x509 *child, childs) {
		if (recursiveSigning(cert, child))
			continue;
		if (!child->verify(cert))
			continue;
		insertChild(child, cert);
		q.bindValue(1, child->getSqlItemId());
		AffectedItems(child->getSqlItemId());
		execOrThrow(q, tr("The issuer of '%1' could not be stored")
				.arg(child->getIntName()));
		if (child->isRevoked())
			revokedChilds << child->getRevocation();
	}
	q.finish();
	/* what the childs bring; the revocations of the other generations
	 * follow once cert is stored (IssuerState, BTD-342) */
	revList.merge(revokedChilds);
	cert->setRevocations(revList);

	/* Update CRLs */
	QList<pki_crl *> crls = Store.sqlSELECTpki<pki_crl>(
			"SELECT item FROM crls" + IndexCheck::avoidIndex() +
			" WHERE iss_hash=?",
			QList<QVariant>() << namehash);
	SQL_PREPARE(q, "UPDATE crls" + IndexCheck::avoidIndex() +
			" SET issuer=? WHERE item=?");
	foreach(pki_crl *crl, crls) {
		pki_x509 *old = crl->getIssuer();
		crl->verify(cert);
		if (cert != crl->getIssuer())
			continue;
		DbTransaction::onRollback([crl, old]() {
			crl->setIssuer(old);
		});
		q.bindValue(0, cert->getSqlItemId());
		q.bindValue(1, crl->getSqlItemId());
		AffectedItems(crl->getSqlItemId());
		execOrThrow(q, tr("The issuer of '%1' could not be stored")
				.arg(crl->getIntName()));
	}
}

QList<pki_x509*> db_x509::getCerts(bool unrevoked)
{
	QList<pki_x509*> c;
	c.clear();
	foreach(pki_x509 *pki, Store.getAll<pki_x509>()) {
		if (unrevoked && pki->isRevoked())
			continue;
		c.append(pki);
	}
	return c;
}

void db_x509::writeIndex(const QString &fname, bool hierarchy) const
{
	/* an index would list the certificate of a damaged revocation row
	 * as valid (BTD-372) */
	IssuerState::refuseDamagedRows();
	if (hierarchy) {
		QString dir = fname + "/";
		if (!QDir().mkpath(fname)) {
			throw errorEx(tr("Failed to create directory '%1'")
				.arg(fname));
		}
		QList<pki_x509*> issuers = Store.sqlSELECTpki<pki_x509>(
			"SELECT DISTINCT issuer FROM certs" +
			IndexCheck::avoidIndex() + " WHERE issuer != item");
		foreach(pki_x509 *ca, issuers) {
			QList<pki_x509*> certs = Store.sqlSELECTpki<pki_x509>(
				"SELECT item FROM certs" + IndexCheck::avoidIndex() +
				" WHERE issuer=?",
				QList<QVariant>()<<QVariant(ca->getSqlItemId()));
			StagedFile::writeWith(dir + ca->getUnderlinedName() +
				".txt", false, true, [&](QIODevice &file) {
					writeIndex(file, certs);
				});
		}
	} else {
		QList<pki_x509*> certs = Store.sqlSELECTpki<pki_x509>(
					"SELECT item FROM certs" +
					IndexCheck::avoidIndex());
		/* staged: a failed write keeps an old index (BTD-139) */
		StagedFile::writeWith(fname, false, true,
			[&](QIODevice &file) { writeIndex(file, certs); });
	}
}

a1int db_x509::randomSerial()
{
	/* Rule 2 of the certstrap triage (BTD-31): positive, at least 64 bit
	 * from the CSPRNG, at most 20 octets. serial_len / 8 octets, at least
	 * 9: the first one is 0x01..0x7f, so the value is positive and keeps
	 * its length, the others are random (>= 70 random bits). */
	unsigned char buf[20];
	int len = qBound(9, (int)Settings["serial_len"] / 8, 20);

	Entropy::seed_rng();
	do {
		if (RAND_bytes(buf, len) != 1) {
			ign_openssl_error();
			throw serviceError("random_failure",
				tr("The random number generator failed"));
		}
		buf[0] &= 0x7f;
	} while (buf[0] == 0);

	a1int serial;
	serial.setRaw(buf, len);
	return serial;
}

bool db_x509::serialInUse(pki_x509 *signer, const a1int &serial)
{
	x509rev rev;

	if (signer->getSerial() == serial)
		return true;
	rev.setSerial(serial);
	if (signer->getRevList().contains(rev))
		return true;
	if (signer->getBySerial(serial))
		return true;

	XSqlQuery q;
	SQL_PREPARE(q, "SELECT COUNT(*) FROM certs" + IndexCheck::avoidIndex() +
			" WHERE issuer=? AND serial=?");
	q.bindValue(0, signer->getSqlItemId());
	q.bindValue(1, serial.toHex());
	q.exec();
	if (q.lastError().isValid())
		throw errorEx(q.lastError());
	return q.first() && q.value(0).toInt() > 0;
}

a1int db_x509::getUniqueSerial(pki_x509 *signer,
				const std::function<a1int()> &draw)
{
	// returns an unused unique serial
	a1int serial;
	for (int i=0; ; i++) {
		if (i > 100)
			throw serviceError("serial_exhausted",
				tr("Failed to retrieve unique random serial"));
		serial = draw();
		if (serial == a1int(0L))
			continue;
		if (!signer)
			break;
		if (serialInUse(signer, serial))
			continue;
		break;
	}
	return serial;
}

pki_base *db_x509::insert(pki_base *item)
{
	/* it may find no CA among what was loaded, and its revocation
	 * would not reach the table (BTD-371) */
	database_model::refuseIncomplete();
	pki_x509 *cert = dynamic_cast<pki_x509 *>(item);
	pki_x509 *oldcert = dynamic_cast<pki_x509 *>(getByReference(cert));
	if (oldcert) {
		XCA_INFO(tr("The certificate already exists in the database as:\n'%1'\nand so it was not imported").arg(oldcert->getIntName()));
		delete cert;
		return NULL;
	}
	Transaction;
	TransThrow();
	pki_base *stored = insertPKI(cert);
	IssuerState::certificateStored(cert);
	CrlPolicy::certificateStored(cert);
	TransCommitThrow();
	return stored;
}

void db_x509::markRequestSigned(pki_x509req *req, pki_x509 *cert)
{
	if (!req || !cert)
		return;
	pki_x509 *issuer = cert->getSigner();

	Transaction;
	TransThrow();

	XSqlQuery q;
	bool done = req->getDone();
	QString comment = req->getComment();
	DbTransaction::onRollback([req, done, comment]() {
		req->setDone(done);
		req->setComment(comment);
	});
	req->setDone();
	SQL_PREPARE(q, "UPDATE requests" + IndexCheck::avoidIndex() +
			" SET signed=? WHERE item=?");
	q.bindValue(0, 1);
	q.bindValue(1, req->getSqlItemId());
	AffectedItems(req->getSqlItemId());
	/* unchecked, the certificate was stored with its request still
	 * unsigned (BTD-50) */
	execOrThrow(q, tr("The request '%1' could not be marked as signed")
			.arg(req->getIntName()));

	a1time a;
	req->selfComment(tr("Signed on %1 by '%2'").arg(a.toPretty())
		.arg(issuer ? issuer->getIntName() : tr("Unknown")));
	SQL_PREPARE(q, "UPDATE items" + IndexCheck::avoidIndex() +
			" SET comment=? WHERE id=?");
	q.bindValue(0, req->getComment());
	q.bindValue(1, req->getSqlItemId());
	execOrThrow(q, tr("The request '%1' could not be marked as signed")
			.arg(req->getIntName()));

	TransCommitThrow();
}

static AuditParams issuanceParams(const IssuanceSpec &spec)
{
	AuditParams p;
	p.set("name", spec.name);
	p.set("subject", spec.subject.rfc4514());
	if (spec.signer) {
		p.set("issuer", spec.signer->getSubject().rfc4514());
		p.set("ca_id", spec.signer->getSqlItemId().toLongLong());
	}
	p.set("not_before", (QDateTime)spec.notBefore);
	/* the end date of the certificate; a cap is never silent */
	bool capped;
	p.set("not_after", (QDateTime)spec.effectiveNotAfter(&capped));
	p.set("validity_capped", capped);
	if (capped)
		p.set("requested_not_after",
			(QDateTime)spec.requestedNotAfter());
	p.set("hash_algo", spec.hashAlgo.name());
	if (!spec.alias.isEmpty()) {
		p.set("protocol", spec.protocol);
		p.set("alias", spec.alias);
		if (spec.registration)
			p.set("registration_id", spec.registration);
		if (spec.replaces) {
			p.set("predecessor_id",
				spec.replaces->getSqlItemId().toLongLong());
			p.set("predecessor_serial",
				spec.replaces->getSerial().toHex());
		}
	}
	if (!spec.templateName.isEmpty())
		p.set("template", spec.templateName);
	if (!spec.keyUsageRemoved.isEmpty())
		p.set("ku_removed", spec.keyUsageRemoved.join(","));
	if (!spec.profile.isEmpty())
		p.set("profile", spec.profile);
	if (spec.profileVersion)
		p.set("profile_version", spec.profileVersion);
	if (!spec.profileFault.isEmpty()) {
		p.warn("profile_version_faulty");
		p.set("profile_fault", spec.profileFault);
	}
	/* a validity capped by the profile's validity.max (BTD-167) */
	if (spec.profileCappedFrom.isValid()) {
		p.set("validity_capped", true);
		p.set("requested_not_after", spec.profileCappedFrom);
	}
	if (!spec.profileWarnings.isEmpty())
		p.set("profile_warnings", spec.profileWarnings.join(","));
	if (spec.predecessor) {
		pki_x509 *old = spec.predecessor;
		bool rekey = spec.key && EVP_PKEY_eq(spec.key->getPubKey(),
				X509_get0_pubkey(old->getCert())) != 1;
		p.set("predecessor_id", old->getSqlItemId().toLongLong());
		p.set("predecessor_serial", old->getSerial().toHex());
		p.set("rekey", rekey);
		if (spec.keepSerial)
			p.set("serial_kept", true);
		if (rekey && old->isRevoked() && IssuerState::compromisesKey(
				old->getRevocation().getReasonBit()))
			p.warn("predecessor_key_compromised");
	}
	QStringList policies;
	for (const Policy &policy : spec.policies)
		policies << policy.id;
	if (!policies.isEmpty())
		p.set("policies", policies.join(","));
	return p;
}

/* The stored profile version and the policies a certificate was issued
 * under (BTD-167); inside the issuing transaction */
static void recordProfile(const IssuanceSpec &spec, pki_x509 *cert)
{
	QStringList policies;
	for (const Policy &p : spec.policies)
		policies << p.id;
	XSqlQuery q;
	SQL_PREPARE(q, "INSERT INTO issued_profiles (item, profile, version, "
		"policy_names) VALUES (?, ?, ?, ?)");
	q.bindValue(0, cert->getSqlItemId());
	q.bindValue(1, spec.profileVersion ? QVariant(spec.profile) : QVariant());
	q.bindValue(2, spec.profileVersion ? QVariant(spec.profileVersion) :
						QVariant());
	q.bindValue(3, policies.join(","));
	q.exec();
	if (q.lastError().isValid())
		throwSqlError(q.lastError(), QCoreApplication::translate(
			"db_x509", "The profile of the certificate could not "
			"be stored"));
}

/* The predecessor of a renewal (BTD-56); inside the issuing transaction.
 * Its id may outlive the predecessor (replace), its serial stays. */
static void recordRenewal(const IssuanceSpec &spec, pki_x509 *cert)
{
	pki_x509 *old = spec.predecessor;
	XSqlQuery q;
	SQL_PREPARE(q, "INSERT INTO renewals (item, predecessor, "
		"predecessor_serial, rekey) VALUES (?, ?, ?, ?)");
	q.bindValue(0, cert->getSqlItemId());
	q.bindValue(1, old->getSqlItemId());
	q.bindValue(2, old->getSerial().toHex());
	q.bindValue(3, EVP_PKEY_eq(X509_get0_pubkey(cert->getCert()),
			X509_get0_pubkey(old->getCert())) == 1 ? 0 : 1);
	q.exec();
	if (q.lastError().isValid())
		throwSqlError(q.lastError(), QCoreApplication::translate(
			"db_x509", "The predecessor of the certificate could "
			"not be stored"));
}

/* The AKI of a renewal names the certificate that signs now: its key
 * identifier where the signer's differs, and authorityCertIssuer and serial
 * where the predecessor had that form (cert itself when self-signed, its
 * serial drawn). A new key identifier was made before */
static void renameAuthority(pki_x509 *predecessor, pki_x509 *cert,
				pki_x509 *signcert)
{
	AUTHORITY_KEYID *old = (AUTHORITY_KEYID *)X509_get_ext_d2i(
		predecessor->getCert(), NID_authority_key_identifier,
		nullptr, nullptr);
	bool named = old && (old->issuer || old->serial);
	const ASN1_OCTET_STRING *ski = signcert == cert ? nullptr :
		X509_get0_subject_key_id(signcert->getCert());
	bool otherKeyId = old && old->keyid && ski &&
			ASN1_OCTET_STRING_cmp(old->keyid, ski) != 0;
	AUTHORITY_KEYID_free(old);
	if (!named && !otherKeyId) {
		ign_openssl_error();
		return;
	}
	int crit = 0;
	X509 *x = cert->getCert();
	AUTHORITY_KEYID *aki = (AUTHORITY_KEYID *)X509_get_ext_d2i(x,
		NID_authority_key_identifier, &crit, nullptr);
	GENERAL_NAMES *names = sk_GENERAL_NAME_new_null();
	GENERAL_NAME *name = GENERAL_NAME_new();
	X509_NAME *dn = X509_NAME_dup(
			X509_get_issuer_name(signcert->getCert()));
	ASN1_INTEGER *serial = ASN1_INTEGER_dup(
			X509_get0_serialNumber(signcert->getCert()));
	bool ok = aki && names && name && dn && serial;
	if (ok && otherKeyId)
		ok = ASN1_OCTET_STRING_set(aki->keyid,
				ASN1_STRING_get0_data(ski),
				ASN1_STRING_get_length(ski)) == 1;
	if (ok && named) {
		GENERAL_NAME_set0_value(name, GEN_DIRNAME, dn);
		dn = nullptr;
		ok = sk_GENERAL_NAME_push(names, name) > 0;
	}
	if (ok && named) {
		name = nullptr;
		GENERAL_NAMES_free(aki->issuer);
		ASN1_INTEGER_free(aki->serial);
		aki->issuer = names;
		aki->serial = serial;
		names = nullptr;
		serial = nullptr;
	}
	if (ok)
		ok = X509_add1_ext_i2d(x, NID_authority_key_identifier, aki,
				crit, X509V3_ADD_REPLACE) == 1;
	GENERAL_NAMES_free(names);
	GENERAL_NAME_free(name);
	X509_NAME_free(dn);
	ASN1_INTEGER_free(serial);
	AUTHORITY_KEYID_free(aki);
	if (!ok)
		throw serviceError("invalid_extension", QString("%1\n%2")
			.arg(QCoreApplication::translate("db_x509",
			"The extension %1 cannot be made for the new certificate.")
			.arg(OBJ_nid2sn(NID_authority_key_identifier)),
			take_openssl_errors()));
}

static bool hasKeyIdentifier(X509 *x)
{
	AUTHORITY_KEYID *aki = (AUTHORITY_KEYID *)X509_get_ext_d2i(x,
		NID_authority_key_identifier, nullptr, nullptr);
	bool has = aki && aki->keyid;
	AUTHORITY_KEYID_free(aki);
	ign_openssl_error();
	return has;
}

/* The extensions of the predecessor in their order (BTD-56). A new key
 * gets its own subject key identifier and, when it signs itself, its
 * own authority key identifier; everything else is copied as it is (the
 * issuer form of an AKI follows in renameAuthority()). */
static void predecessorExtensions(const IssuanceSpec &spec, pki_x509 *cert,
				X509V3_CTX *ctx)
{
	X509 *old = spec.predecessor->getCert(), *x = cert->getCert();
	bool newKey = EVP_PKEY_eq(X509_get0_pubkey(old),
				X509_get0_pubkey(x)) != 1;
	for (int i = 0; i < X509_get_ext_count(old); i++) {
		const X509_EXTENSION *ext = X509_get_ext(old, i);
		int nid = OBJ_obj2nid(X509_EXTENSION_get_object(ext));
		x509v3ext made;
		if (newKey && nid == NID_subject_key_identifier) {
			/* added to the certificate by create() */
			made.create(nid, "hash", ctx);
		} else if (newKey && spec.selfSigned() &&
			   nid == NID_authority_key_identifier &&
			   hasKeyIdentifier(old)) {
			/* "keyid" reads the SKI of the certificate, which may
			 * come later or not at all: there for the moment */
			bool lent = X509_get_ext_by_NID(x,
					NID_subject_key_identifier, -1) < 0;
			x509v3ext ski;
			if (lent)
				ski.create(NID_subject_key_identifier, "hash",
						ctx);
			made.create(nid, "keyid:always", ctx);
			if (lent)
				X509_EXTENSION_free(X509_delete_ext(x,
					X509_get_ext_by_NID(x,
					NID_subject_key_identifier, -1)));
		} else {
			/* an AKI of issuer and serial only is renamed by
			 * renameAuthority() */
			if (!X509_add_ext(x, ext, -1))
				throw serviceError("invalid_extension",
					QString("%1\n%2").arg(
					QCoreApplication::translate("db_x509",
					"The extension %1 of the predecessor cannot be copied.")
					.arg(OBJ_nid2sn(nid)),
					take_openssl_errors()));
			continue;
		}
		if (!made.isValid())
			throw serviceError("invalid_extension", QString("%1\n%2")
				.arg(QCoreApplication::translate("db_x509",
				"The extension %1 cannot be made for the new key.")
				.arg(OBJ_nid2sn(nid)), take_openssl_errors()));
	}
}

/* Under a profile the SAN is the CSR's, in its order and encoding, with
 * the profile's criticality; the registered ApplicationUri is appended
 * when the CSR has none. A dNSName is made from the CN only when a
 * generic profile says so (XCA's DNS:copycn, BTD-167).
 * IssuanceChecks::request() has checked the SAN against the profile and
 * refused a CSR with two extension instances, so ext is the only one. */
static void requestSan(const IssuanceSpec &spec, pki_x509 *cert)
{
	if (!spec.extensions.subjectAltName.isEmpty())
		throw serviceError("san_conflict",
			QCoreApplication::translate("db_x509",
			"A profile takes the subject alternative name from the request, the spec gives one as well"));
	X509_REQ *req = spec.request->getReq();
	STACK_OF(X509_EXTENSION) *exts = X509_REQ_get_extensions(req);
	X509_EXTENSION *ext = nullptr;
	for (int i = 0; i < sk_X509_EXTENSION_num(exts); i++) {
		X509_EXTENSION *e = sk_X509_EXTENSION_value(exts, i);
		if (OBJ_obj2nid(X509_EXTENSION_get_object(e)) ==
					NID_subject_alt_name)
			ext = e;
	}
	const QString &uri = spec.csrPolicy.registeredUri;
	GENERAL_NAMES *names = ext ? (GENERAL_NAMES *)X509V3_EXT_d2i(ext) :
				GENERAL_NAMES_new();
	/* every step checked: unchecked, the SAN or the registered URI was
	 * left out and the certificate issued (BTD-197) */
	auto fail = [&](const QString &code, const QString &msg) {
		QString reason = take_openssl_errors();
		GENERAL_NAMES_free(names);
		sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
		throw serviceError(code, QString("%1\n%2").arg(msg, reason));
	};
	if (!names)
		fail(ext ? "invalid_request_extension" : "internal_error",
			QCoreApplication::translate("db_x509",
			"The request's %1 cannot be decoded")
			.arg("subjectAltName"));
	bool hasUri = false, hasCn = false;
	QString cn;
	int at = X509_NAME_get_index_by_NID(spec.subject.get0(),
					NID_commonName, -1);
	if (spec.csrPolicy.dnsFromCn && at >= 0)
		cn = spec.subject.getEntry(at);
	for (int i = 0; i < sk_GENERAL_NAME_num(names); i++) {
		GENERAL_NAME *gn = sk_GENERAL_NAME_value(names, i);
		hasUri |= gn->type == GEN_URI;
		hasCn |= gn->type == GEN_DNS && !cn.isEmpty() &&
			QString::fromLatin1((const char *)ASN1_STRING_get0_data(gn->d.ia5),
				ASN1_STRING_get_length(gn->d.ia5)) == cn;
	}
	bool addUri = !uri.isEmpty() && !hasUri;
	bool addCn = !cn.isEmpty() && !hasCn;
	auto add = [&](int type, const QString &value, const char *prefix) {
		GENERAL_NAME *gn = a2i_GENERAL_NAME(nullptr, nullptr, nullptr,
				type, value.toUtf8().constData(), 0);
		if (!gn || !sk_GENERAL_NAME_push(names, gn)) {
			GENERAL_NAME_free(gn);
			fail("invalid_extension", QCoreApplication::translate(
				"db_x509", "The extension %1 cannot be built "
				"from '%2'.").arg("subjectAltName",
				QString(prefix) + value));
		}
	};
	if (addUri || addCn) {
		if (addUri)
			add(GEN_URI, uri, "URI:");
		if (addCn)
			add(GEN_DNS, cn, "DNS:");
		if (X509_add1_ext_i2d(cert->getCert(), NID_subject_alt_name,
				names, spec.csrPolicy.sanCritical,
				X509V3_ADD_DEFAULT) != 1)
			fail("invalid_extension", QCoreApplication::translate(
				"db_x509", "The extension %1 cannot be added.")
				.arg("subjectAltName"));
	} else if (ext) {
		/* the device's own bytes, the profile's criticality */
		X509_EXTENSION *copy = X509_EXTENSION_dup(ext);
		bool ok = copy &&
			X509_EXTENSION_set_critical(copy,
				spec.csrPolicy.sanCritical) &&
			X509_add_ext(cert->getCert(), copy, -1);
		X509_EXTENSION_free(copy);
		if (!ok)
			fail("invalid_extension", QCoreApplication::translate(
				"db_x509", "The extension %1 cannot be added.")
				.arg("subjectAltName"));
	}
	GENERAL_NAMES_free(names);
	sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
	ign_openssl_error();
}

/* An extension of the CSR, decoded; nullptr if it has none. One that does
 * not decode is refused, not taken for absent (BTD-197) */
static void *requestedExt(X509_REQ *req, int nid, int *critical)
{
	STACK_OF(X509_EXTENSION) *exts = X509_REQ_get_extensions(req);
	void *value = X509V3_get_d2i(exts, nid, critical, nullptr);
	sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
	/* *critical: -1 absent, -2 more than once (IssuanceChecks), else
	 * the flag of the one found */
	if (!value && *critical >= 0)
		throw serviceError("invalid_request_extension",
			QString("%1\n%2").arg(QCoreApplication::translate(
				"db_x509", "The request's %1 cannot be decoded")
				.arg(OBJ_nid2sn(nid)), take_openssl_errors()));
	return value;
}

X509_EXTENSION *(*db_x509::encodeExtension)(int, int, void *) =
	X509V3_EXT_i2d;

/* Replaces or adds the extension nid of cert, keeping its place. Encodes
 * first: a value that does not encode is an error and the template's
 * extension stays, never a certificate without it (BTD-192) */
static void putExt(pki_x509 *cert, int nid, void *value, int critical)
{
	X509 *x = cert->getCert();
	X509_EXTENSION *ext = db_x509::encodeExtension(nid, critical, value);
	int at = X509_get_ext_by_NID(x, nid, -1);
	X509_EXTENSION *old = ext && at >= 0 ? X509_delete_ext(x, at) : nullptr;
	bool added = ext && X509_add_ext(x, ext, at);
	if (!added && old)
		X509_add_ext(x, old, at);
	X509_EXTENSION_free(old);
	X509_EXTENSION_free(ext);
	if (!added)
		throw serviceError("invalid_extension", QString("%1\n%2")
			.arg(QCoreApplication::translate("db_x509",
				"The extension %1 cannot be added.")
				.arg(OBJ_nid2sn(nid)), take_openssl_errors()));
}

/* The EKU a CSR asks for: its own, or ekuDefault when it has none
 * (*fromDefault); every purpose must be in ekuAllowed when that is set.
 * For an end entity anyExtendedKeyUsage, OCSPSigning and codeSigning of
 * the CSR need ekuAllowed to name them (mr-processor review of xca#47). */
static EXTENDED_KEY_USAGE *requestedEku(const ExtensionSpec &e,
			X509_REQ *req, int *critical, bool leaf, bool *fromDefault)
{
	/* a spec that bypassed the template check (BTD-192) */
	e.checkEkuNames();
	EXTENDED_KEY_USAGE *eku = (EXTENDED_KEY_USAGE *)
			requestedExt(req, NID_ext_key_usage, critical);
	*fromDefault = !eku && !e.ekuDefault.isEmpty();
	if (*fromDefault) {
		eku = sk_ASN1_OBJECT_new_null();
		*critical = 0;
		for (const QString &p : e.ekuDefault) {
			ASN1_OBJECT *o = OBJ_txt2obj(CCHAR(p), 0);
			if (o)
				sk_ASN1_OBJECT_push(eku, o);
		}
	}
	static const QList<int> sensitive { NID_anyExtendedKeyUsage,
		NID_OCSP_sign, NID_code_sign };
	for (int i = 0; eku && i < sk_ASN1_OBJECT_num(eku); i++) {
		const ASN1_OBJECT *o = sk_ASN1_OBJECT_value(eku, i);
		bool allowed = e.ekuAllowed.isEmpty() && (*fromDefault ||
			!leaf || !sensitive.contains(OBJ_obj2nid(o)));
		for (const QString &a : e.ekuAllowed) {
			ASN1_OBJECT *ao = OBJ_txt2obj(CCHAR(a), 0);
			allowed |= ao && !OBJ_cmp(o, ao);
			ASN1_OBJECT_free(ao);
		}
		if (!allowed) {
			QString name = OBJ_obj2QString(o);
			EXTENDED_KEY_USAGE_free(eku);
			ign_openssl_error();
			throw serviceError("csr_eku_not_allowed",
				QCoreApplication::translate("db_x509",
				"The request asks for the extended key usage %1, which the template does not allow")
				.arg(name));
		}
	}
	ign_openssl_error();
	return eku;
}

/* Union of two values of extension nid, the CSR's entries first */
static void *unionOf(int nid, void *req, void *templ)
{
	if (nid == NID_key_usage) {
		ASN1_BIT_STRING *a = (ASN1_BIT_STRING *)req,
				*b = (ASN1_BIT_STRING *)templ;
		for (int bit = 0; bit < 9; bit++) {
			if (ASN1_BIT_STRING_get_bit(b, bit))
				ASN1_BIT_STRING_set_bit(a, bit, 1);
		}
		return a;
	}
	if (nid == NID_subject_alt_name) {
		GENERAL_NAMES *a = (GENERAL_NAMES *)req,
				*b = (GENERAL_NAMES *)templ;
		for (int i = 0; i < sk_GENERAL_NAME_num(b); i++) {
			GENERAL_NAME *gn = sk_GENERAL_NAME_value(b, i);
			bool seen = false;
			for (int j = 0; j < sk_GENERAL_NAME_num(a); j++)
				seen |= !GENERAL_NAME_cmp(gn,
						sk_GENERAL_NAME_value(a, j));
			if (!seen)
				sk_GENERAL_NAME_push(a, GENERAL_NAME_dup(gn));
		}
		return a;
	}
	EXTENDED_KEY_USAGE *a = (EXTENDED_KEY_USAGE *)req,
			*b = (EXTENDED_KEY_USAGE *)templ;
	for (int i = 0; i < sk_ASN1_OBJECT_num(b); i++) {
		const ASN1_OBJECT *o = sk_ASN1_OBJECT_value(b, i);
		bool seen = false;
		for (int j = 0; j < sk_ASN1_OBJECT_num(a); j++)
			seen |= !OBJ_cmp(o, sk_ASN1_OBJECT_value(a, j));
		if (!seen)
			sk_ASN1_OBJECT_push(a, OBJ_dup(o));
	}
	return a;
}

static void freeExtValue(int nid, void *value)
{
	if (!value)
		return;
	if (nid == NID_key_usage)
		ASN1_BIT_STRING_free((ASN1_BIT_STRING *)value);
	else if (nid == NID_subject_alt_name)
		GENERAL_NAMES_free((GENERAL_NAMES *)value);
	else
		EXTENDED_KEY_USAGE_free((EXTENDED_KEY_USAGE *)value);
}

/* SAN, key usage and EKU of the CSR against the template's, each by its
 * merge mode (BTD-54); every other extension of the CSR as XCA always
 * did: added with "copy extensions" when the template lacks it.
 * An end entity never takes keyCertSign or cRLSign from a CSR. The
 * template's criticality wins (union only adds it); legacy keeps the
 * CSR's, as XCA always did. *merge receives the decision per extension
 * for the audit: "ku=union+csr", "eku=request+default", ... */
static void mergeRequest(const IssuanceSpec &spec, pki_x509 *cert,
			const QList<int> &fromCa, QString *merge)
{
	const ExtensionSpec &e = spec.extensions;
	X509_REQ *req = spec.request->getReq();
	X509 *x = cert->getCert();
	bool leaf = e.basicCA != ExtensionSpec::bc_ca;
	static const char *modeNames[] = { "legacy", "template", "request",
					   "union" };
	const QList<QPair<int, ExtensionSpec::requestMerge> > modes {
		{ NID_subject_alt_name, e.sanMerge },
		{ NID_key_usage, e.kuMerge },
		{ NID_ext_key_usage, e.ekuMerge },
	};
	QStringList decisions;
	QList<int> handled;
	for (const auto &m : modes) {
		int nid = m.first;
		ExtensionSpec::requestMerge mode = m.second;
		bool templ = X509_get_ext_by_NID(x, nid, -1) >= 0;
		handled << nid;
		QString decision = QString("%1=%2")
			.arg(nid == NID_subject_alt_name ? "san" :
			     nid == NID_key_usage ? "ku" : "eku")
			.arg(modeNames[mode]);
		if (mode == ExtensionSpec::merge_template ||
		    (mode == ExtensionSpec::merge_legacy &&
		     (!spec.copyRequestExtensions || templ))) {
			decisions << decision;
			continue;
		}
		int crit = 0;
		bool fromDefault = false;
		void *value = nid == NID_ext_key_usage ?
			requestedEku(e, req, &crit, leaf, &fromDefault) :
			requestedExt(req, nid, &crit);
		if (!value) {
			decisions << decision;
			continue;
		}
		decision += fromDefault ? "+default" : "+csr";
		decisions << decision;
		if (nid == NID_key_usage && leaf) {
			ASN1_BIT_STRING *ku = (ASN1_BIT_STRING *)value;
			for (int bit : { 5, 6 }) {
				if (!ASN1_BIT_STRING_get_bit(ku, bit))
					continue;
				freeExtValue(nid, value);
				throw serviceError("csr_keycertsign_not_ca",
					QCoreApplication::translate("db_x509",
					"'%1' asks for %2 in an end-entity certificate (RFC 5280 4.2.1.9)")
					.arg(spec.request->getIntName(),
					     bit == 5 ? "keyCertSign" : "cRLSign"));
			}
		}
		/* the template's flag: its extension, else the spec's */
		int tcrit = 0;
		void *t = templ ? X509_get_ext_d2i(x, nid, &tcrit, nullptr) :
				  nullptr;
		bool templCrit = templ ? tcrit > 0 :
			nid == NID_key_usage ? e.keyUsageCritical :
			nid == NID_ext_key_usage ? e.extKeyUsageCritical :
						   crit > 0;
		if (mode == ExtensionSpec::merge_union && templ) {
			value = unionOf(nid, value, t);
			crit = templCrit || crit > 0;
		} else if (mode != ExtensionSpec::merge_legacy) {
			crit = templCrit;
		}
		freeExtValue(nid, t);
		try {
			putExt(cert, nid, value, crit > 0);
		} catch (...) {
			freeExtValue(nid, value);
			throw;
		}
		freeExtValue(nid, value);
	}
	*merge = decisions.join(",");
	if (!spec.copyRequestExtensions)
		return;
	extList el = spec.request->getV3ext();
	for (int i = 0; i < el.count(); i++) {
		if (!handled.contains(el[i].nid()) &&
		    !fromCa.contains(el[i].nid()))
			cert->addV3ext(el[i], true);
	}
}

/* The URLs of the issuer in the certificate (BTD-354): CDP and AIA of the
 * CA that signs, unless the template has its own; a renewal takes them
 * instead of the predecessor's. None for a self-signed certificate. What the
 * request asks for there does not count once the CA has URLs: the holder
 * must not choose where the revocation is looked up. Returns those */
static QList<int> issuerUrls(const IssuanceSpec &spec, pki_x509 *cert,
			CaUrlNotes &notes)
{
	X509 *x = cert->getCert();
	QList<int> fromCa;
	if (!spec.signer)
		return fromCa;
	X509 *signer = spec.signer->getCert();
	if (EVP_PKEY_eq(X509_get0_pubkey(x), X509_get0_pubkey(signer)) == 1 &&
	    X509_NAME_cmp(X509_get_subject_name(x),
			X509_get_subject_name(signer)) == 0)
		return fromCa;
	/* read in the transaction of the issuance: another process may have
	 * changed them */
	CaUrls urls = CaUrls::of(spec.signer);
	fromCa = urls.notFromRequest();
	urls.apply(cert, spec.predecessor != nullptr, notes);
	if (!spec.request)
		return fromCa;
	extList asked = spec.request->getV3ext();
	for (int nid : fromCa)
		if (asked.idxByNid(nid) >= 0)
			notes.dropped << OBJ_nid2sn(nid);
	return fromCa;
}

/* The extensions named in order first, in that order (BTD-54) */
static void orderExtensions(const QList<int> &order, pki_x509 *cert)
{
	if (order.isEmpty())
		return;
	X509 *x = cert->getCert();
	QList<QPair<int, X509_EXTENSION *> > exts;
	while (X509_get_ext_count(x) > 0) {
		X509_EXTENSION *ext = X509_delete_ext(x, 0);
		int rank = order.indexOf(OBJ_obj2nid(
				X509_EXTENSION_get_object(ext)));
		exts << qMakePair(rank < 0 ? order.size() : rank, ext);
	}
	std::stable_sort(exts.begin(), exts.end(),
		[](const QPair<int, X509_EXTENSION *> &a,
		   const QPair<int, X509_EXTENSION *> &b) {
			return a.first < b.first;
		});
	/* unchecked, an extension could vanish here; the certificate is not
	 * signed after a failure (BTD-197) */
	bool ok = true;
	for (const auto &p : exts) {
		ok = ok && X509_add_ext(x, p.second, -1);
		X509_EXTENSION_free(p.second);
	}
	if (!ok)
		throw serviceError("invalid_extension", QString("%1\n%2")
			.arg(QCoreApplication::translate("db_x509",
				"The extensions cannot be put in order."),
				take_openssl_errors()));
}

extList db_x509::plannedExtensions(const IssuanceSpec &spec,
			CaUrlNotes *notes)
{
	AuditParams params;
	extList el;
	issue(spec, params, ServiceContext(ServiceContext::cli, QString()),
		QString(), &el, notes);
	return el;
}

pki_x509 *db_x509::issue(const IssuanceSpec &spec, AuditParams &params,
			const ServiceContext &ctx, const QString &action,
			extList *planned, CaUrlNotes *urlNotes)
{
	pki_x509 *cert = nullptr, *stored = nullptr, *signcert;
	pki_key *signkey, *clientkey = spec.key, *tempkey = nullptr;
	X509V3_CTX ext_ctx{};

    try {
	/* before the password or PIN is asked for */
	IssuanceChecks::spec(spec);
	/* the password or PIN of the signing key before the transaction:
	 * no prompt while the database is locked (BTD-273) */
	KeyUnlock unlock;
	unlock.add(spec.signer ? spec.signer->getRefKey() : spec.key ?
		spec.key : spec.request ? spec.request->getRefKey() : nullptr);
	/* the write lock is taken at the outermost BEGIN (BTD-274): the
	 * uniqueness rule reads the certificates of the database, and no
	 * other process stores one until this issuance commits (BTD-201) */
	Transaction;
	TransThrow();
	IndexCheck::gateCertificate();

	// Step 1 - Subject and key
	if (spec.request) {
		clientkey = spec.request->getRefKey();
		if (clientkey == nullptr) {
			clientkey = spec.request->getPubKey();
			tempkey = clientkey;
		}
	} else if (!clientkey && spec.predecessor) {
		/* a renewal of a certificate whose key is not stored */
		clientkey = spec.predecessor->getPubKey();
		tempkey = clientkey;
	} else if (!clientkey) {
		throw serviceError("missing_key",
			tr("Neither a key nor a certificate signing request was given"));
	}
	if (clientkey == nullptr)
		throw serviceError("invalid_public_key", tr("Invalid public key"));

	// initially create cert
	cert = new pki_x509();
	cert->setIntName(spec.name.isEmpty() && spec.request ?
			spec.request->getIntName() : spec.name);
	cert->setSubject(spec.issuedSubject());
	cert->setPubKey(clientkey);

	// Step 2 - select Signing
	if (spec.signer) {
		signcert = spec.signer;
		signkey = signcert->getRefKey();
	} else {
		signcert = cert;
		signkey = clientkey;
	}
	// if we can not sign
	if (! signkey || signkey->isPubKey())
		throw serviceError("no_private_signing_key",
			tr("The key you selected for signing is not a private one."));

	// the issuer up to the root, checked before anything is signed
	QList<const pki_x509 *> chain =
			IssuanceChecks::issuerChain(spec.signer);
	IssuanceChecks::issuers(spec, chain, signkey, params);
	IssuanceChecks::request(spec, params);

	X509V3_set_ctx_nodb(&ext_ctx);
	X509V3_set_ctx(&ext_ctx, signcert->getCert(), cert->getCert(),
			NULL, NULL, 0);

	// set the issuers name
	cert->setIssuer(signcert->getSubject());

	// Step 3 - Choose the Date, capped at the issuer chain; a CA whose
	// end is no valid time would cap nothing (BTD-118)
	QList<const pki_x509 *> chainSeen;
	for (const pki_x509 *ca = spec.signer; ca && !chainSeen.contains(ca);
	     ca = ca->getSigner()) {
		chainSeen << ca;
		a1time caEnd = ca->getNotAfter();
		/* isUndefined() is true for an invalid time as well */
		if (!caEnd.isValid())
			throw serviceError("invalid_validity",
				tr("The certificate of the CA '%1' has no valid end date")
				.arg(ca->getIntName()));
	}
	bool capped;
	a1time notAfter = spec.effectiveNotAfter(&capped);
	if (capped && notAfter <= spec.notBefore)
		throw serviceError("invalid_validity",
			tr("The issuer chain ends on %1, not after the start of the certificate on %2")
			.arg(notAfter.toPrettyGMT()).arg(spec.notBefore.toPrettyGMT()));
	cert->setNotBefore(spec.notBefore);
	cert->setNotAfter(notAfter);

	// STEP 4 handle extensions

	// apply all extensions to the subject cert in the context; under a
	// profile without CSR only the registration's SAN is free input, so
	// a failure is that SAN's (BTD-191)
	try {
		if (spec.predecessor)
			predecessorExtensions(spec, cert, &ext_ctx);
		else
			spec.extensions.build(&ext_ctx, spec.selfSigned(),
						false);
	} catch (errorEx &err) {
		if (!spec.csrPolicy.profile || spec.request)
			throw;
		throw serviceError("registration_san_invalid",
			tr("The subject alternative name of the registration of '%1' cannot be built: %2")
			.arg(spec.name, err.getString()));
	}

	// CDP and AIA of the CA, before the request and the checks
	CaUrlNotes notes;
	const QList<int> fromCa = issuerUrls(spec, cert, notes);

	// apply extensions from CSR if requested; a profile takes only
	// the SAN (BTD-65), SAN, KU and EKU follow their merge mode (BTD-54)
	QString merge;
	if (spec.csrPolicy.profile && spec.request) {
		requestSan(spec, cert);
		/* eku_default and the purposes a CSR may name (BTD-54) */
		if (spec.extensions.ekuMerge != ExtensionSpec::merge_legacy)
			mergeRequest(spec, cert, fromCa, &merge);
	} else if (spec.request) {
		mergeRequest(spec, cert, fromCa, &merge);
	}
	for (const QString &name : notes.dropped)
		merge += (merge.isEmpty() ? "" : ",") + name + "=csr_dropped";
	if (!notes.decisions.isEmpty())
		params.set("ca_urls", notes.decisions.join(","));
	if (!notes.kept.isEmpty()) {
		QStringList l;
		for (const CaUrlNotes::Replaced &k : notes.kept)
			l << k.extension + "=" + k.before;
		params.set("kept_urls", l.join(" "));
	}
	if (!merge.isEmpty())
		params.set("merge", merge);
	orderExtensions(spec.extensionOrder, cert);
	notes.noCdp = spec.signer && X509_get_ext_by_NID(cert->getCert(),
			NID_crl_distribution_points, -1) < 0 &&
		X509_get_ext_by_NID(cert->getCert(), NID_no_rev_avail, -1) < 0;

	IssuanceChecks::certificate(spec, cert, chain);
	/* the policies of the spec, of the CA and of its stored profile:
	 * every issuance channel checks the same (BTD-167) */
	IssuanceSpec named(spec);
	QStringList policyNames = ProfileStore::policyNamesFor(spec.signer,
				spec.profileVersion ? spec.profile : QString());
	/* a faulty stored policy ends it here: the audit entry names it */
	if (!policyNames.isEmpty())
		params.set("policies", policyNames.join(","));
	for (const QString &name : policyNames) {
		Policy p = ProfileStore::policy(name);
		bool known = false;
		for (const Policy &q : named.policies)
			known |= q.id == p.id;
		if (!known)
			named.policies << p;
	}
	policyNames.clear();
	for (const Policy &p : named.policies)
		policyNames << p.id;
	if (!policyNames.isEmpty())
		params.set("policies", policyNames.join(","));
	IssuanceChecks::names(named, cert, chain);
	if (!named.policies.isEmpty())
		params.set("policy_result", "pass");

	if (planned) {
		planned->setStack(X509_get0_extensions(cert->getCert()));
		delete cert;
		delete tempkey;
		if (urlNotes)
			*urlNotes = notes;
		return nullptr;
	}

	// the serial only once every check passed
	cert->setSerial(spec.keepSerial && spec.predecessor ?
			spec.predecessor->getSerial() :
			getUniqueSerial(spec.signer));
	/* the AKI of a self-signed certificate in the issuer form names its
	 * own serial, which exists only now: built again in its place, or
	 * verifiers do not take the root for self-issued (BTD-48) */
	if (spec.selfSigned() && spec.extensions.authorityKeyId &&
	    spec.extensions.authorityKeyIdIssuer) {
		X509 *x = cert->getCert();
		int at = X509_get_ext_by_NID(x, NID_authority_key_identifier, -1);
		if (at >= 0) {
			X509_EXTENSION_free(X509_delete_ext(x, at));
			/* create() appends the new AKI to the certificate */
			spec.extensions.authorityKeyIdExt(&ext_ctx, true);
			X509_EXTENSION *aki = X509_delete_ext(x,
					X509_get_ext_count(x) - 1);
			int ok = aki && OBJ_obj2nid(X509_EXTENSION_get_object(
					aki)) == NID_authority_key_identifier &&
				X509_add_ext(x, aki, at);
			X509_EXTENSION_free(aki);
			if (!ok)
				throw errorEx(tr("The authority key identifier of '%1' cannot be built")
						.arg(spec.name));
		}
	}

	/* a renewal keeps an authority key identifier in the issuer form:
	 * it names the certificate that signs now, for a self-signed one
	 * the new certificate itself (BTD-344) */
	if (spec.predecessor)
		renameAuthority(spec.predecessor, cert, signcert);

	// and finally sign the request
	cert->sign(signkey, spec.hashAlgo);
	/* the issuer is the CA that signed, not the latest one with its DN */
	cert->setSigner(spec.signer);

	// set the comment field
	cert->setComment(spec.comment);
	cert->pkiSource = spec.source;

	params.set("serial", cert->getSerial().toHex());
	params.set("subject", cert->getSubject().rfc4514());
	params.set("name", cert->getIntName());
	params.set("fingerprint", cert->fingerprint(EVP_sha256()));
	/* what was signed with: hash_algo is what the spec asked for, a
	 * digest-less issuer ignores it (BTD-164) */
	params.set("signature_algorithm",
		OBJ_nid2ln(X509_get_signature_nid(cert->getCert())));

	if (getByReference(cert))
		throw serviceError("duplicate_certificate",
			tr("The certificate already exists in the database"));
	pki_x509 *inserted = dynamic_cast<pki_x509*>(insert(cert));
	/* insert() keeps the certificate in the store or deletes it */
	cert = nullptr;
	if (!inserted)
		throw serviceError("database_error",
			tr("The certificate could not be stored"));
	stored = inserted;
	delete tempkey;
	tempkey = nullptr;
	markRequestSigned(spec.request, stored);
	/* every issuance under a profile or a policy, also policies of the
	 * CA only, so that a used policy cannot be deleted (BTD-201) */
	if (spec.profileVersion || !named.policies.isEmpty())
		recordProfile(named, stored);
	if (spec.predecessor)
		recordRenewal(spec, stored);
	/* a CA with a new key is a new issuer: its rules go with it; the
	 * same key shares them anyway (BTD-344) */
	if (spec.predecessor && stored->isCA() &&
	    EVP_PKEY_eq(X509_get0_pubkey(spec.predecessor->getCert()),
			X509_get0_pubkey(stored->getCert())) != 1) {
		ProfileStore::inherit(ctx, spec.predecessor, stored);
		notes.crlSettingsLost = !CrlPolicy::inherit(ctx,
						spec.predecessor, stored);
		if (notes.crlSettingsLost)
			params.warn("crl_settings_not_inherited");
		/* the old URLs serve what the old key signed (BTD-354) */
		notes.notInherited = CaUrls::stored(spec.predecessor);
		if (notes.notInherited)
			params.warn("ca_urls_not_inherited");
	}
	AuditLog::append(ctx, action, "certificate",
			stored->getSqlItemId().toString(), params);
	TransCommitThrow();
	if (urlNotes)
		*urlNotes = notes;
    }
    catch (...) {
	/* an outer transaction still holds a stored certificate and
	 * frees it after its rollback */
	if (cert && !isStored(cert))
		delete cert;
	delete tempkey;
	/* rolled back and unstored: the object is ours again (BTD-130) */
	if (stored && !isStored(stored))
		delete stored;
	throw;
    }
    return stored;
}

pki_x509 *db_x509::issueAudited(const ServiceContext &ctx,
			const IssuanceSpec &spec, const QString &action,
			CaUrlNotes *notes)
{
	AuditParams params = issuanceParams(spec);
	/* a profile may have replaced the subject: a failure is found by the
	 * one of the request (BTD-353) */
	auto failed = [&]() {
		if (spec.csrPolicy.profile && spec.request)
			params.set("subject",
				spec.request->getSubject().rfc4514());
	};
	try {
		return issue(spec, params, ctx, action, nullptr, notes);
	} catch (serviceError &err) {
		failed();
		/* after the rollback, so the entry is kept (lib/audit.h) */
		AuditLog::appendFailure(ctx, action, "certificate",
				QString(), params, err.code);
		throw;
	} catch (...) {
		/* errorEx (database, OpenSSL, key decryption) and anything else */
		failed();
		AuditLog::appendFailure(ctx, action, "certificate",
				QString(), params, "internal_error");
		throw;
	}
}

pki_x509 *db_x509::newCert(const ServiceContext &ctx,
			const IssuanceSpec &spec, CaUrlNotes *notes)
{
	return issueAudited(ctx, spec, "certificate.issue", notes);
}

/* The parameters of a renewal's failure entry before its spec exists */
static AuditParams renewalParams(const RenewalSpec &r)
{
	AuditParams p;
	if (r.predecessor) {
		p.set("name", r.predecessor->getIntName());
		p.set("predecessor_id",
			r.predecessor->getSqlItemId().toLongLong());
		p.set("predecessor_serial", r.predecessor->getSerial().toHex());
	}
	return p;
}

/* The key that signs a renewal: the issuer's, or for a self-signed
 * predecessor its new or own key (RenewalSpec::issuanceSpec()) */
static pki_key *renewalSigningKey(const RenewalSpec &r)
{
	if (!r.predecessor)
		return nullptr;
	pki_x509 *signer = RenewalSpec::issuerOf(r.predecessor);
	if (signer && signer != r.predecessor)
		return signer->getRefKey();
	return r.newKey ? r.newKey : r.predecessor->getRefKey();
}

void db_x509::unlockRenewalKeys(const ServiceContext &ctx,
			const QList<RenewalSpec> &specs, KeyUnlock &unlock)
{
	/* every signing key before the transaction: no prompt while the
	 * database is locked (BTD-273) */
	for (const RenewalSpec &r : specs) {
		try {
			unlock.add(renewalSigningKey(r));
		} catch (serviceError &err) {
			AuditLog::appendFailure(ctx, "certificate.renew",
				"certificate", QString(), renewalParams(r),
				err.code);
			throw;
		} catch (...) {
			AuditLog::appendFailure(ctx, "certificate.renew",
				"certificate", QString(), renewalParams(r),
				"internal_error");
			throw;
		}
	}
}

QList<pki_x509 *> db_x509::renew(const ServiceContext &ctx,
			const QList<RenewalSpec> &specs,
			QList<CaUrlNotes> *notes)
{
	QList<pki_x509 *> renewed;
	KeyUnlock unlock;
	unlockRenewalKeys(ctx, specs, unlock);
	/* the failure entry of a renewal is written inside this
	 * transaction and rolled back with it: kept and written again
	 * after the rollback, unless a caller's transaction (the command
	 * line) does that with its own capture */
	std::optional<AuditFailureCapture> capture;
	if (!DbTransaction::active())
		capture.emplace();
	try {
		Transaction;
		TransThrow();
		for (const RenewalSpec &r : specs) {
			IssuanceSpec spec;
			try {
				spec = r.issuanceSpec();
			} catch (serviceError &err) {
				AuditLog::appendFailure(ctx, "certificate.renew",
					"certificate", QString(),
					renewalParams(r), err.code);
				throw;
			}
			CaUrlNotes n;
			renewed << issueAudited(ctx, spec, "certificate.renew",
						&n);
			if (notes)
				*notes << n;
		}
		TransCommitThrow();
	} catch (...) {
		if (capture)
			capture->replay();
		throw;
	}
	return renewed;
}

int db_x509::exportFlags(pki_base *pki) const
{
	int disable_flags = 0;

	pki_x509 *crt = dynamic_cast<pki_x509 *>(pki);
	if (!crt)
		return 0;

	pki_key *privkey = crt->getRefKey();

	if (!crt->getSigner() || crt->getSigner() == crt)
		disable_flags |= F_CHAIN;

	if (!privkey || !privkey->isPrivKey() || privkey->isToken())
		disable_flags |= F_PRIVATE;

	if (!crt->isCA())
		disable_flags |= F_CA;

	pki_key *key = crt->getPubKey();
	if (!key || (key->getKeyType() != EVP_PKEY_RSA &&
		     key->getJWKcrv().isEmpty()))
		disable_flags |= F_JWK;
	delete key;

	return disable_flags;
}

const pki_export *db_x509::clipboardFormat() const
{
	return pki_export::by_id(Settings["CertFormat"]);
}

/* The certificate and its issuers up to the self-signed root */
static QList<pki_base *> certChain(pki_x509 *crt)
{
	QList<pki_base *> chain;
	for (pki_x509 *oldcrt = nullptr; crt && crt != oldcrt;
				oldcrt = crt, crt = crt->getSigner())
		chain << crt;
	return chain;
}

/* The certificates a format writes: the chain of the first item, all
 * certificates of the database, the chain of every item in x5c, the
 * objects of the CA vCalendar, or the items */
QList<pki_base *> db_x509::exportedObjects(const QList<pki_base *> &items,
			const pki_export *xport) const
{
	QList<pki_base *> certs;

	if (xport->match_all(F_CHAIN)) {
		certs = certChain(items.isEmpty() ? nullptr :
				dynamic_cast<pki_x509 *>(items[0]));
	} else if (xport->match_all(F_JWK_X5C) ||
		   xport->match_all(F_CAL | F_CA)) {
		foreach(pki_base *pki, items) {
			pki_x509 *crt = dynamic_cast<pki_x509 *>(pki);
			if (!crt)
				continue;
			foreach(pki_base *obj, xport->match_all(F_JWK_X5C) ?
					certChain(crt) : crt->vcalendarObjects()) {
				if (!certs.contains(obj))
					certs << obj;
			}
		}
	} else if (xport->flags & (F_UNREVOKED | F_ALL | F_UNUSABLE)) {
		foreach(pki_x509 *pki, Store.getAll<pki_x509>()) {
			if (xport->match_all(F_UNUSABLE) ? pki->unusable() :
			    xport->match_all(F_ALL) || !pki->isRevoked())
				certs << pki;
		}
	} else {
		foreach(pki_base *pki, items) {
			if (dynamic_cast<pki_x509 *>(pki))
				certs << pki;
		}
	}
	return certs;
}

/* Formats with F_PRIVATE write the key of the item; the clipboard text
 * writes it for every item */
QList<pki_key *> db_x509::exportedPrivateKeys(const QList<pki_base *> &items,
			const pki_export *xport) const
{
	QList<pki_key *> keys;

	if (!xport || !xport->match_all(F_PRIVATE))
		return keys;
	foreach(pki_base *pki, items) {
		pki_x509 *crt = dynamic_cast<pki_x509 *>(pki);
		pki_key *key = crt ? crt->getRefKey() : nullptr;
		if (key && key->isPrivKey() && !key->isToken() &&
		    !keys.contains(key))
			keys << key;
	}
	return keys;
}

/* The tls-auth key: format 39 writes the one of the item, format 4 the
 * one of the last certificate of the chain, as writeItems() does */
QList<pki_base *> db_x509::exportedSecrets(const QList<pki_base *> &items,
			const pki_export *xport) const
{
	QList<pki_base *> owners;
	pki_x509 *crt = nullptr;

	if (!xport || items.isEmpty())
		return owners;
	if (xport->match_all(F_TAKEY)) {
		crt = dynamic_cast<pki_x509 *>(items[0]);
	} else if (xport->match_all(F_OVPN)) {
		QList<pki_base *> chain = exportedObjects(items, xport);
		if (!chain.isEmpty())
			crt = static_cast<pki_x509 *>(chain.last());
	}
	if (crt)
		owners << crt->taKeyOwner();
	return owners;
}

void db_x509::writeTaggedPEM(const BioByteArray &b, const QString &tag, QIODevice &file)
{
	if (b.size() > 0) {
		file.write(QString("<%1>\n").arg(tag).toLatin1());
		file.write(b.byteArray());
		file.write(QString("</%1>\n").arg(tag).toLatin1());
	}
}

void db_x509::writeItems(const QList<pki_base *> &list,
			const pki_export *xport, QIODevice &file,
			const Passwd &pass, const ExportOptions &opts) const
{
	if (list.empty())
		return;

	pki_x509 *crt = dynamic_cast<pki_x509 *>(list[0]);
	if (!crt)
		return;

	QList<pki_x509*> certs;
	foreach(pki_base *pki, list) {
		pki_x509 *x = dynamic_cast<pki_x509 *>(pki);
		if (x)
			certs << x;
	}

	if (xport->match_all(F_PEM)) {
		if (xport->flags & (F_CHAIN | F_UNREVOKED | F_UNUSABLE | F_ALL)) {
			foreach(pki_base *pki, exportedObjects(list, xport))
				static_cast<pki_x509 *>(pki)->writeCert(file, true);
		} else {
			if (xport->match_all(F_PRIVATE)) {
				pki_evp *pkey = (pki_evp *)crt->getRefKey();
				if (!pkey || pkey->isPubKey())
					throw errorEx(tr("There was no key found for the Certificate: '%1'").
							arg(crt->getIntName()));
				if (pkey->isToken())
					throw errorEx(tr("Not possible for a token key: '%1'").
							arg(crt->getIntName()));
				if (xport->match_all(F_PKCS8)) {
					pkey->writePKCS8(file, EVP_aes_256_cbc(),
						pass, true, opts);
				} else {
					pkey->writeKey(file, NULL, pass, true, opts);
				}
			}
			foreach(crt, certs)
				crt->writeCert(file, true);
		}
	} else if (xport->match_all(F_OVPN)) {
		BioByteArray key, cert, extra, ca;
		pki_evp *pkey = (pki_evp *)crt->getRefKey();
		if (pkey)
			pkey->pem(key, pki_export::by_id(20), opts); // PEM unencrypted
		foreach(pki_base *pki, exportedObjects(list, xport)) {
			crt = static_cast<pki_x509 *>(pki);
			if (crt == crt->getSigner())
				crt->pem(ca, opts);
			else if (cert.size() == 0)
				crt->pem(cert, opts);
			else
				crt->pem(extra, opts);
		}
		writeTaggedPEM(ca, "ca", file);
		writeTaggedPEM(extra, "extra-certs", file);
		writeTaggedPEM(cert, "cert", file);
		writeTaggedPEM(key, "key", file);
		/* the tls-auth key of the last certificate of the chain */
		writeTaggedPEM(crt->getTaKey().toLatin1(), "tls-auth", file);
	} else if (xport->match_all(F_PKCS7)) {
		writePKCS7(exportedObjects(list, xport), file);
	} else if (xport->match_all(F_INDEX)) {
		IssuerState::refuseDamagedRows();
		writeIndex(file, certs);
	} else if (xport->match_all(F_CAL)) {
		QStringList vcal;
		foreach(crt, certs) {
			vcal += xport->match_all(F_CA) ?
				crt->icsVEVENT_ca() : crt->icsVEVENT();
		}
		writeVcalendar(file, vcal);
	} else if (xport->match_all(F_TAKEY)) {
		file.write(crt->getTaKey().toLatin1());
	} else {
		qDebug() << "writeItems: db_base";
		db_base::writeItems(list, xport, file, pass, opts);
	}
}

void db_x509::writeItem(pki_base *pki, const pki_export *xport,
			QIODevice &file, const Passwd &pass,
			const ExportOptions &opts) const
{
	pki_x509 *crt = dynamic_cast<pki_x509 *>(pki);
	if (!crt)
		return;

	if (xport->match_all(F_DER)) {
		crt->writeCert(file, false);
	} else if (xport->match_all(F_PKCS12)) {
		writePKCS12(crt, file, xport->match_all(F_CHAIN), pass, opts);
	} else if (xport->match_all(F_CONFIG)) {
		crt->opensslConf(file);
	} else {
		db_base::writeItem(pki, xport, file, pass, opts);
	}
}

void db_x509::writeIndex(QIODevice &file, QList<pki_x509*> items) const
{
	QString index;
	foreach(pki_x509 *cert, items) {
		if (cert)
			index += cert->getIndexEntry();
	}
	file.write(index.toUtf8());
}

void db_x509::writePKCS12(pki_x509 *cert, QIODevice &file, bool chain,
			const Passwd &pass, const ExportOptions &opts) const
{
	pki_evp *privkey = (pki_evp *)cert->getRefKey();
	if (!privkey || privkey->isPubKey())
		throw errorEx(tr("There was no key found for the Certificate: '%1'").arg(cert->getIntName()));
	if (privkey->isToken())
		throw errorEx(tr("Not possible for the token-key Certificate '%1'").arg(cert->getIntName()));

	pki_pkcs12 p12(cert->getIntName(), cert, privkey);
	if (chain) {
		foreach(pki_base *signer, certChain(cert).mid(1))
			p12.append_item(signer);
	}
	encAlgo encAlgo = encAlgo::forExport(opts);
	p12.writePKCS12(file, encAlgo, pass, opts);
}

void db_x509::writePKCS7(const QList<pki_base *> &certs, QIODevice &file) const
{
	pki_pkcs7 p7;

	foreach(pki_base *pki, certs)
		p7.append_item(pki);
	p7.writeP7(file, false);
}

/* Revocation (BTD-33) */

/* The revocations table keeps whole seconds; the audit entry must carry
 * the same value, or AuditLog::verify() reports a mismatch */
static a1time wholeSeconds(const a1time &t)
{
	if (!t.isValid() || t.isUndefined())
		return t;
	return a1time(QDateTime::fromSecsSinceEpoch(t.toSecsSinceEpoch(),
				QTimeZone::utc()));
}

/* The state AuditLog::verify() recomputes the row from */
static AuditParams revocationParams(const pki_x509 *ca, const QString &serial,
				const x509rev &rev)
{
	AuditParams p = AuditParams::revocation(
		ca ? ca->getSqlItemId().toLongLong() : 0, serial,
		rev.getReasonBit(), rev.getDate(), rev.getInvalDate());
	if (rev.hasReason())
		p.set("reason", rev.getReason());
	if (rev.getCrlNo())
		p.set("crl_number", (qint64)rev.getCrlNo());
	return p;
}

static QString itemId(const pki_base *pki)
{
	return pki ? pki->getSqlItemId().toString() : QString();
}

void db_x509::revoke(const ServiceContext &ctx, pki_x509 *cert,
			const x509rev &r)
{
	pki_x509 *ca = cert ? cert->getSigner() : nullptr;
	x509rev rev(r);

	if (cert)
		rev.setSerial(cert->getSerial());
	if (rev.getDate().isUndefined())
		rev.setDate(a1time());
	rev.setDate(wholeSeconds(rev.getDate()));
	rev.setInvalDate(wholeSeconds(rev.getInvalDate()));
	rev.setCrlNo(0);

	AuditParams params = revocationParams(ca, rev.getSerial().toHex(), rev);
	if (cert)
		params.set("name", cert->getIntName());

	auditedTransaction(ctx, AuditLog::actionRevoke, "certificate",
				itemId(cert), params, [&]() {
		if (!cert)
			throw serviceError("missing_certificate",
				tr("No certificate given"));
		if (!ca)
			throw serviceError("unknown_issuer",
				tr("The issuer of '%1' is not in the database")
					.arg(cert->getIntName()));
		if (ca == cert)
			throw serviceError("self_signed",
				tr("The self-signed certificate '%1' has no issuer to revoke it")
					.arg(cert->getIntName()));
		if (rev.getReasonBit() < 0)
			throw serviceError("invalid_reason",
				tr("Unknown revocation reason"));
		/* the key cannot become invalid after its revocation; the
		 * command line refuses it earlier with the same code (BTD-206) */
		if (!rev.getInvalDate().isUndefined() &&
		    (QDateTime)rev.getInvalDate() > (QDateTime)rev.getDate())
			throw serviceError("invalid_invalidity_date",
				tr("The invalidity date %1 is after the revocation date %2")
					.arg(rev.getInvalDate().toPrettyGMT())
					.arg(rev.getDate().toPrettyGMT()));
		if (cert->isRevoked() ||
		    IssuerState::isRevoked(ca, rev.getSerial()))
			throw serviceError("already_revoked",
				tr("The certificate '%1' is already revoked")
					.arg(cert->getIntName()));
		IssuerState::revoke(ctx, ca, rev, cert);
		IssuerState::refresh(ca);
	});
}

void db_x509::unrevoke(const ServiceContext &ctx, pki_x509 *cert)
{
	pki_x509 *ca = cert ? cert->getSigner() : nullptr;

	AuditParams params = AuditParams::unrevocation(
		ca ? ca->getSqlItemId().toLongLong() : 0,
		cert ? cert->getSerial().toHex() : QString());
	if (cert)
		params.set("name", cert->getIntName());

	auditedTransaction(ctx, AuditLog::actionUnrevoke, "certificate",
				itemId(cert), params, [&]() {
		if (!cert)
			throw serviceError("missing_certificate",
				tr("No certificate given"));
		if (!ca)
			throw serviceError("unknown_issuer",
				tr("The issuer of '%1' is not in the database")
					.arg(cert->getIntName()));
		if (!IssuerState::isRevoked(ca, cert->getSerial()))
			throw serviceError("not_revoked",
				tr("The certificate '%1' is not revoked")
					.arg(cert->getIntName()));
		IssuerState::unrevoke(ctx, ca, cert->getSerial(), cert);
		IssuerState::refresh(ca);
	});
}

static QStringList revocationTexts(const x509revList &list)
{
	QStringList texts;
	for (const x509rev &r : list)
		texts << QString("%1 %2 %3 %4").arg(r.getSerial().toHex(),
			r.getDate().toPlain(), r.getInvalDate().toPlain())
			.arg(r.getReasonBit());
	texts.sort();
	return texts;
}

void db_x509::setRevocations(const ServiceContext &ctx, pki_x509 *ca,
			const x509revList &list, const x509revList *opened)
{
	AuditParams params;

	params.set("count", (qint64)list.size());
	if (ca) {
		params.set("ca_id", ca->getSqlItemId().toLongLong());
		params.set("name", ca->getIntName());
	}

	auditedTransaction(ctx, "ca.set_revocations", "certificate",
				itemId(ca), params, [&]() {
		if (!ca || !ca->isCA())
			throw serviceError("issuer_not_ca",
				tr("Revocations need a CA certificate"));
		QList<x509rev> wanted;
		QSet<QString> listed;
		for (x509rev rev : list) {
			if (rev.getSerial() == a1int(0L))
				throw serviceError("invalid_serial",
					tr("Invalid serial number '%1'")
						.arg(rev.getSerial().toHex()));
			if (rev.getReasonBit() < 0)
				throw serviceError("invalid_reason",
					tr("Unknown revocation reason"));
			if (listed.contains(rev.getSerial().toHex()))
				throw serviceError("duplicate_serial",
					tr("The serial number %1 is listed twice")
						.arg(rev.getSerial().toHex()));
			if (rev.getDate().isUndefined())
				rev.setDate(a1time());
			rev.setDate(wholeSeconds(rev.getDate()));
			rev.setInvalDate(wholeSeconds(rev.getInvalDate()));
			rev.setCrlNo(0);
			listed << rev.getSerial().toHex();
			wanted << rev;
		}
		/* revoked by another process while the list was edited:
		 * replacing it would release that (BTD-342) */
		if (opened && revocationTexts(*opened) !=
				revocationTexts(ca->getRevList()))
			throw serviceError("revocations_changed",
				tr("The revocations have been changed "
					"meanwhile. Open the list again"));
		IssuerState::replace(ctx, ca, wanted);
		IssuerState::refresh(ca);
	});
}

pki_x509 *db_x509::certBySerial(pki_x509 *issuer, const QString &serial) const
{
	static const QRegularExpression hex("^[0-9A-Fa-f]+$");
	static const QRegularExpression dec("^[0-9]+$");
	QString s = serial.trimmed();
	/* digits only are hex as well, as XCA shows serials; "dec:" for
	 * decimal (review of xca#62: an all-digit serial that named the
	 * other reading was taken without a word) */
	bool decimal = s.startsWith("dec:", Qt::CaseInsensitive);

	if (decimal) {
		s = s.mid(4);
	} else {
		s.remove(':');
		if (s.startsWith("0x", Qt::CaseInsensitive))
			s = s.mid(2);
	}
	if (!issuer)
		throw serviceError("unknown_issuer", tr("No issuer given"));
	if (!(decimal ? dec : hex).match(s).hasMatch())
		throw serviceError("invalid_serial",
			tr("Invalid serial number '%1'").arg(serial));

	pki_x509 *cert = issuer->getBySerial(decimal ? a1int().setDec(s) :
						a1int().setHex(s));
	if (!cert)
		throw serviceError("unknown_serial",
			tr("'%1' has issued no certificate with serial number %2")
				.arg(issuer->getIntName(), serial));
	return cert;
}

void db_x509::toRequest(QModelIndex idx)
{
	db_x509req *reqs = Database.model<db_x509req>();
	pki_x509 *cert = fromIndex<pki_x509>(idx);
	if (!cert)
		return;

	RequestSpec spec;
	spec.name = cert->getIntName();
	spec.subject = cert->getSubject();
	spec.key = cert->getRefKey();
	spec.hashAlgo = cert->getDigest();
	spec.copiedExtensions = cert->getV3ext();
	spec.source = transformed;
	try {
		createSuccess(reqs->newRequest(
			ServiceContext::localUser(ServiceContext::gui), spec));
	}
	catch (errorEx &err) {
		XCA_ERROR(err);
	}
}

void db_x509::toToken(QModelIndex idx, bool alwaysSelect)
{
	pki_x509 *cert = fromIndex<pki_x509>(idx);
	if (!cert)
		return;
	try {
		cert->store_token(alwaysSelect);
	} catch (errorEx &err) {
		XCA_ERROR(err);
        }
}

const char db_x509::actionSetTemplate[] = "ca.set_template";

void db_x509::setCaProperties(const ServiceContext &ctx, pki_x509 *ca,
		int crlDays, const QVariant &templateId)
{
	if (!ca)
		throw serviceError("issuer_not_ca",
			tr("No CA certificate given"));
	/* the setting the command line uses, with the GUI's days. A broken
	 * stored one is refused here like in the command line, also when
	 * the days are the fallback the dialog showed for it */
	CrlPolicy policy = CrlPolicy::of(ca);
	bool daysChanged = crlDays != policy.wholeDays();
	bool templateChanged = templateId != ca->getTemplateSqlId();
	if (!daysChanged && !templateChanged)
		return;

	if (daysChanged)
		policy.validity = CrlPolicy::checkValidity(IsoDuration::parse(
				QString("P%1D").arg(crlDays)), "crl_days");
	pki_temp *temp = Store.lookupPki<pki_temp>(templateId);
	AuditParams templateParams;
	templateParams.set("ca_id", ca->getSqlItemId().toLongLong());
	templateParams.set("name", ca->getIntName());
	templateParams.set("template", temp ? temp->getIntName() : QString());

	QString id = ca->getSqlItemId().toString();
	auditedTransaction(ctx, daysChanged ? CrlPolicy::actionSettings :
			actionSetTemplate, "certificate", id,
			daysChanged ? policy.auditParams(ca) : templateParams,
			[&]() {
		if (!ca->isCA())
			throw serviceError("issuer_not_ca",
				tr("'%1' is no CA certificate")
					.arg(ca->getIntName()));
		if (daysChanged)
			policy.storeIn(ctx, ca);
		if (!templateChanged)
			return;
		XSqlQuery q;
		SQL_PREPARE(q, "UPDATE authority" + IndexCheck::avoidIndex() +
			" SET template=? WHERE item=?");
		q.bindValue(0, templateId);
		q.bindValue(1, ca->getSqlItemId());
		AffectedItems(ca->getSqlItemId());
		execOrThrow(q, tr("The CA properties of '%1' could not be "
				"stored").arg(ca->getIntName()));
		QVariant old = ca->getTemplateSqlId();
		ca->setTemplateSqlId(templateId);
		DbTransaction::onRollback([ca, old]() {
			ca->setTemplateSqlId(old);
		});
		AuditLog::append(ctx, actionSetTemplate, "certificate", id,
				templateParams);
	});
}
