/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2001 - 2020 Christian Hohnstaedt.
 *
 * All rights reserved.
 */


#include "pki_crl.h"
#include "issuer_state.h"
#include "crl_policy.h"
#include "func.h"
#include "exception.h"
#include "database_model.h"
#include "audit_key.h"
#include "index_check.h"
#include "XcaPresentation.h"
#include "staged_file.h"
#include <QDir>
#include <openssl/err.h>

pki_crl::pki_crl(const QString &name)
	:pki_x509name(name)
{
	crl = X509_CRL_new();
	pki_openssl_error();
	pkiType=revocation;
}

pki_x509 *pki_crl::getIssuer() const
{
	return Store.lookupPki<pki_x509>(issuerSqlId);
}

QString pki_crl::getIssuerName() const
{
	pki_x509 *issuer = getIssuer();
	return issuer ? issuer->getIntName() : QString();
}

void pki_crl::setIssuer(pki_x509 *iss)
{
	issuerSqlId = iss ? iss->getSqlItemId() : QVariant();
}

void pki_crl::fromPEM_BIO(BIO *bio, const QString &name)
{
	X509_CRL *_crl;
	_crl = PEM_read_bio_X509_CRL(bio, NULL, NULL, NULL);
	if (!_crl)
		throw_unreadable(tr("Unable to load the revocation list in file "
			"%1.").arg(name));
	X509_CRL_free(crl);
	crl = _crl;
}

QString pki_crl::getMsg(msg_type msg, int n) const
{
	/*
	 * We do not construct english sentences from fragments
	 * to allow proper translations.
	 *
	 * %1 will be replaced by the internal name of the CRL
	 */
	switch (msg) {
	case msg_import: return tr("Successfully imported the revocation list '%1'");
	case msg_delete: return tr("Delete the %n revocation list(s): '%1'?", "", n);
	case msg_create: return tr("Successfully created the revocation list '%1'");
	}
	return pki_base::getMsg(msg);
}

QSqlError pki_crl::lookupIssuer()
{
	XSqlQuery q;
	unsigned name_hash = getSubject().hashNum();

	/* a CA that an index hides loses its CRL (BTD-372) */
	QString raw = IndexCheck::avoidIndex();
	SQL_PREPARE(q, "SELECT x509super.item FROM x509super" + raw +
		" JOIN certs" + raw + " ON certs.item = x509super.item "
		"WHERE x509super.subj_hash=? AND certs.ca=1");
	q.bindValue(0, name_hash);
	q.exec();
	if (q.lastError().isValid())
		return q.lastError();
	while (q.next()) {
		pki_x509 *x = Store.lookupPki<pki_x509>(q.value(0));
		if (!x) {
			qDebug("CA certificate with id %d not found",
				q.value(0).toInt());
			continue;
		}
		verify(x);
	}
	return q.lastError();
}

QSqlError pki_crl::insertSqlData()
{
	QSqlError e = lookupIssuer();

	if (e.isValid())
		return e;

	XSqlQuery q;
	SQL_PREPARE(q, "INSERT INTO crls (item, hash, num, iss_hash, issuer, crl) "
		  "VALUES (?, ?, ?, ?, ?, ?)");
	q.bindValue(0, sqlItemId);
	q.bindValue(1, hash());
	q.bindValue(2, numRev());
	q.bindValue(3, (uint)getSubject().hashNum());
	q.bindValue(4, issuerSqlId);
	q.bindValue(5, i2d_b64());
	q.exec();
	return q.lastError();
}

void pki_crl::restoreSql(const QSqlRecord &rec)
{
	pki_base::restoreSql(rec);
	QByteArray ba = QByteArray::fromBase64(
				rec.value(VIEW_crls_crl).toByteArray());
	d2i(ba);
	setIssuer(Store.lookupPki<pki_x509>(rec.value(VIEW_crls_issuer)));
}

QSqlError pki_crl::deleteSqlData()
{
	XSqlQuery q;
	QSqlError e;

	SQL_PREPARE(q, "DELETE FROM crls WHERE item=?");
	q.bindValue(0, sqlItemId);
	q.exec();
	return q.lastError();
}

void pki_crl::fromBytes(const QByteArray &ba, const QString &fname)
{
	X509_CRL *_crl;
	/* the decoded object decides, not an older entry of the error
	 * queue (BTD-95) */
	ERR_clear_error();
	_crl = PEM_read_bio_X509_CRL(BioByteArray(ba).ro(), NULL, NULL, NULL);
	if (!_crl) {
		pki_ign_openssl_error();
		_crl = d2i_X509_CRL_bio(BioByteArray(ba).ro(), NULL);
	}
	pki_ign_openssl_error();
	if (!_crl) {
		throw errorEx(tr("Unable to load the revocation list in file %1. Tried PEM and DER formatted CRL.").arg(fname));
	}
	X509_CRL_free(crl);
	crl = _crl;
}

QString pki_crl::getSigAlg() const
{
	return QString(OBJ_nid2ln(X509_CRL_get_signature_nid(crl)));
}

void pki_crl::createCrl(const QString d, pki_x509 *iss)
{
	setIntName(d);
	if (!iss)
		my_error(tr("No issuer given"));
	/* every step checked before the CRL is signed (BTD-198) */
	if (crlBuild::fail("version") ||
	    !X509_CRL_set_version(crl, 1)) /* version 2 CRL */
		crlBuild::failed("version");
	if (crlBuild::fail("issuer") || !X509_CRL_set_issuer_name(crl,
			(X509_NAME*)iss->getSubject().get0()))
		crlBuild::failed("issuer", iss->getIntName());
	setIssuer(iss);
}

a1int pki_crl::getVersion()
{
	return a1int(X509_CRL_get_version(crl));
}

void pki_crl::setLastUpdate(const a1time &a)
{
	a1time t(a);
	if (crlBuild::fail("last_update") ||
	    !X509_CRL_set_lastUpdate(crl, t.get_utc()))
		crlBuild::failed("last_update");
}

void pki_crl::setNextUpdate(const a1time &a)
{
	a1time t(a);
	if (crlBuild::fail("next_update") ||
	    !X509_CRL_set_nextUpdate(crl, t.get_utc()))
		crlBuild::failed("next_update");
}

pki_crl::~pki_crl()
{
	X509_CRL_free(crl);
	pki_openssl_error();
}

void pki_crl::d2i(QByteArray &ba)
{
	X509_CRL *c = (X509_CRL*)d2i_bytearray(D2I_VOID(d2i_X509_CRL), ba);
	if (!c)
		throw_unreadable(tr("The revocation list '%1' cannot be decoded.")
			.arg(getIntName()));
	X509_CRL_free(crl);
	crl = c;
}

QByteArray pki_crl::i2d() const
{
	return i2d_bytearray(I2D_VOID(i2d_X509_CRL), crl);
}

void pki_crl::addRev(const x509rev &xrev, bool withReason)
{
	X509_REVOKED *r = xrev.get(withReason);
	if (crlBuild::fail("revoked") || !X509_CRL_add0_revoked(crl, r)) {
		X509_REVOKED_free(r);
		crlBuild::failed("revoked", xrev.getSerial().toHex());
	}
}

void pki_crl::addV3ext(const x509v3ext &e, const char *step)
{
	X509_EXTENSION *ext = e.get();
	bool ok = ext && !crlBuild::fail(step) && X509_CRL_add_ext(crl, ext, -1);
	X509_EXTENSION_free(ext);
	if (!ok)
		crlBuild::failed(step);
}

void pki_crl::checkContent(const QStringList &serials, const a1int &number,
			bool akiExpected) const
{
	/* the built CRL against the revocations it was built from, before
	 * it is signed (BTD-198) */
	QStringList listed;
	const STACK_OF(X509_REVOKED) *revs = X509_CRL_get_REVOKED(crl);
	for (int i = 0; i < sk_X509_REVOKED_num(revs); i++)
		listed << a1int(X509_REVOKED_get0_serialNumber(
				sk_X509_REVOKED_value(revs, i))).toHex();
	QStringList want = serials;
	listed.sort();
	want.sort();
	if (listed != want)
		crlBuild::failed("consistency", tr("%1 entries for %2 "
			"revocations").arg(listed.size()).arg(want.size()));
	if (getCrlNumber().toHex() != number.toHex())
		crlBuild::failed("consistency", tr("CRL number"));
	if (akiExpected &&
	    X509_CRL_get_ext_by_NID(crl, NID_authority_key_identifier, -1) < 0)
		crlBuild::failed("consistency", tr("authority key identifier"));
}

extList pki_crl::extensions() const
{
	extList el;
	el.setStack(X509_CRL_get0_extensions(crl));
	pki_openssl_error();
	return el;
}

bool pki_crl::visible() const
{
	if (pki_x509name::visible())
		return true;
	if (getSigAlg().contains(limitPattern))
		return true;
	return extensions().search(limitPattern);
}

void pki_crl::sign(pki_key *key, const digest &digest)
{
	EVP_PKEY *pkey;
	if (!key || key->isPubKey())
		throw serviceError("no_private_signing_key",
			tr("There is no private key to sign the revocation list"));
	AuditKey::refuseSigning(key);
	X509_CRL_sort(crl);
	pkey = KeyUnlock::decrypt(key);
	/* 0 leaves the CRL unsigned (BTD-171) */
	int size = X509_CRL_sign(crl, pkey, key->signatureDigest(digest));
	EVP_PKEY_free(pkey);
	if (size <= 0)
		throw serviceError("signing_failed",
			tr("The revocation list could not be signed with %1: %2")
			.arg(digest.name(), take_openssl_errors()));
	pki_openssl_error();
	/* OpenSSL keeps the bytes of a CRL it has decoded. One it has built
	 * it encodes again for each hash, verification and storing, half of
	 * the time to issue one with 100,000 entries (BTD-355) */
	QByteArray der = i2d();
	d2i(der);
	pki_openssl_error();
}

void pki_crl::writeDefault(const QString &dirname) const
{
	/* staged: a failed dump leaves no half file (BTD-139) */
	StagedFile::writeWith(get_dump_filename(dirname, ".crl"), false, false,
		[this](QIODevice &file) {
		writeCrl(file, true);
		});
}

void pki_crl::writeCrl(QIODevice &file, bool pem) const
{
	BioByteArray b;
	if (pem) {
		b += PEM_comment();
		export_check(PEM_write_bio_X509_CRL(b, crl),
				"PEM_write_bio_X509_CRL", what());
	} else {
		export_check(i2d_X509_CRL_bio(b, crl), "i2d_X509_CRL_bio",
				what());
	}
	pki_openssl_error();
	export_write(file, b, what());
}

bool pki_crl::pem(BioByteArray &b, const ExportOptions &)
{
	export_check(PEM_write_bio_X509_CRL(b, crl), "PEM_write_bio_X509_CRL",
			what());
	return true;
}

a1time pki_crl::getLastUpdate() const
{
	return a1time(X509_CRL_get0_lastUpdate(crl));
}

a1time pki_crl::getNextUpdate() const
{
	return a1time(X509_CRL_get0_nextUpdate(crl));
}

int pki_crl::numRev() const
{
	STACK_OF(X509_REVOKED) *st = X509_CRL_get_REVOKED(crl);

	return st ? sk_X509_REVOKED_num(st) : 0;
}

x509revList pki_crl::getRevList()
{
	x509revList ret;
	int i, num = numRev();
	STACK_OF(X509_REVOKED) *st = X509_CRL_get_REVOKED(crl);

	for (i=0; i<num; i++) {
		x509rev r(sk_X509_REVOKED_value(st, i));
		pki_openssl_error();
		ret << r;
	}
	return ret;
}

x509name pki_crl::getSubject() const
{
	return x509name(X509_CRL_get_issuer(crl));
}

bool pki_crl::verify(pki_x509 *issuer)
{
	if (!issuer)
		return false;
	if (getSubject() != issuer->getSubject())
		return false;
	pki_key *key = issuer->getPubKey();
	if (!key)
		return false;
	int ret = X509_CRL_verify(crl, key->getPubKey());
	pki_ign_openssl_error();
	if (ret != 1) {
		delete key;
		return false;
	}
	delete key;
	pki_x509 *curr = getIssuer();
	if (curr && curr->getNotAfter() > issuer->getNotAfter())
		return true;
	setIssuer(issuer);
	return true;
}

void pki_crl::setCrlNumber(a1int num)
{
	ASN1_INTEGER *tmpser = num.get();
	pki_openssl_error();
	bool ok = !crlBuild::fail("crl_number") &&
		X509_CRL_add1_ext_i2d(crl, NID_crl_number, tmpser, 0, 0) == 1;
	if (!ok) {
		ASN1_INTEGER_free(tmpser);
		crlBuild::failed("crl_number", num.toDec());
	}
	ASN1_INTEGER_free(tmpser);
	pki_openssl_error();
}

a1int pki_crl::getCrlNumber() const
{
	a1int num;
	if (!getCrlNumber(&num))
		num.set(0L);
	return num;
}

bool pki_crl::getCrlNumber(a1int *num) const
{
	int j;
	ASN1_INTEGER *i;
	i = (ASN1_INTEGER *)X509_CRL_get_ext_d2i(crl, NID_crl_number, &j, NULL);
	pki_openssl_error();
	if (j == -1)
		return false;
	num->set(i);
	ASN1_INTEGER_free(i);
	return true;
}

x509v3ext pki_crl::getExtByNid(int nid)
{
	extList el = extensions();
	x509v3ext e;

	for (int i=0; i< el.count(); i++){
		if (el[i].nid() == nid) return el[i];
	}
	return e;
}

QString pki_crl::printV3ext()
{
	QString text = extensions().getHtml("<br>");
	pki_openssl_error();
	return text;
}

QVariant pki_crl::column_data(const dbheader *hd) const
{
	switch (hd->id) {
		case HD_crl_signer:
			return QVariant(getIssuerName());
		case HD_crl_revoked:
			return QVariant(numRev());
		case HD_crl_crlnumber:
			a1int a;
			if (getCrlNumber(&a))
				return QVariant(a.toDec());
			return QVariant();
	}
	return pki_x509name::column_data(hd);
}

a1time pki_crl::column_a1time(const dbheader *hd) const
{
	switch (hd->id) {
		case HD_crl_lastUpdate:
			return getLastUpdate();
		case HD_crl_nextUpdate:
			return getNextUpdate();
	}
	return pki_base::column_a1time(hd);
}

QVariant pki_crl::getIcon(const dbheader *hd) const
{
	return hd->id == HD_internal_name ?
			XcaPresentation::icon(":crlIco") : QVariant();
}

QStringList pki_crl::icsVEVENT() const
{
	pki_x509 *ca = getIssuer();
	if (ca) {
		return pki_base::icsVEVENT(getNextUpdate(),
		tr("CRL Renewal of CA '%1' due").arg(ca->getIntName()),
		tr("The latest CRL issued by the CA '%1' will expire on %2.\n"
		  "It is stored in the XCA database '%3'")
			.arg(ca->getIntName())
			.arg(getNextUpdate().toPretty())
			.arg(nativeSeparator(Database.name()))
		);
	}
	return pki_base::icsVEVENT(getNextUpdate(),
		tr("Renew CRL: %1").arg(getIntName()),
		tr("The XCA CRL '%1', issued on %3 will expire on %4.\n"
		  "It is stored in the XCA database '%5'")
			.arg(getIntName())
			.arg(getLastUpdate().toPretty())
			.arg(getNextUpdate().toPretty())
			.arg(nativeSeparator(Database.name()))
	);
}

void pki_crl::collect_properties(QMap<QString, QString> &prp) const
{
	prp["Last Update"] = getLastUpdate().toPretty();
	prp["Next Update"] = getNextUpdate().toPretty();
	pki_x509name::collect_properties(prp);
}

void pki_crl::print(BioByteArray &bba, enum print_opt opt) const
{
	pki_x509name::print(bba, opt);
	switch (opt) {
	case print_openssl_txt:
		X509_CRL_print(bba, crl);
		break;
	case print_pem:
		PEM_write_bio_X509_CRL(bba, crl);
		break;
	case print_coloured:
		break;
	}
}

a1int crljob::lastNumber(pki_x509 *issuer)
{
	return IssuerState::crlNumber(issuer);
}

int crljob::daysOf(const pki_x509 *issuer)
{
	return CrlPolicy::days(issuer);
}
