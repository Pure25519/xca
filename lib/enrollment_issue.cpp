/* vi: set sw=4 ts=4:
 *
 * Issuing for EST and CMP (BTD-356): Enrollment::authenticate() and
 * Enrollment::issue(), see enrollment.h
 */

#include "enrollment.h"
#include "enrollment_rules.h"

#include <QCryptographicHash>
#include <QDateTime>
#include <QMap>
#include <QObject>
#include <QSet>

#include <openssl/asn1.h>

#include "audit.h"
#include "database_model.h"
#include "device_certificate.h"
#include "exception.h"
#include "func.h"
#include "index_check.h"
#include "issuance.h"
#include "issuance_checks.h"
#include "issuer_state.h"
#include "name_form.h"
#include "pki_key.h"
#include "pki_x509.h"
#include "pki_x509req.h"
#include "profile.h"
#include "profile_store.h"
#include "sql.h"

namespace {

QString sha256(const QByteArray &data)
{
	return QString::fromLatin1(QCryptographicHash::hash(data,
				QCryptographicHash::Sha256).toHex());
}

/* A fault of the configuration, whatever it is: the client can only come
 * back later */
bool configurationFault(const QString &code)
{
	static const QStringList codes { "invalid_enrollment",
		"invalid_profile", "invalid_policy", "document_not_found",
		"profile_not_assigned", "no_private_signing_key" };
	return codes.contains(code) || code.startsWith("issuer_") ||
		code.startsWith("profile_signature");
}

serviceError forClient(const serviceError &err)
{
	if (!configurationFault(err.code))
		return err;
	return serviceError("enrollment_unavailable", err.getString());
}

[[noreturn]] void unavailable(const QString &text)
{
	throw serviceError("enrollment_unavailable", text);
}

/* --- what was issued ------------------------------------------------------ */

struct IssuedRow
{
	QVariant item{};            // invalid: the certificate was deleted
	QString fingerprint{};
	QString protocol{};
	QString label{};
	QString requestHash{};
	QString created{};

	bool at(const Enrollment::Login &l) const
	{
		return protocol == l.protocol && label == l.label;
	}
};

/* The rows with this value, the newest first. column is no input */
QList<IssuedRow> issuedRows(const char *column, const QString &value)
{
	QList<IssuedRow> list;
	XSqlQuery q;
	SQL_PREPARE(q, QString("SELECT item, fingerprint, protocol, label, "
		"request_hash, created FROM enroll_issued%1 WHERE %2=? "
		"ORDER BY id DESC").arg(IndexCheck::avoidIndex(), column));
	q.bindValue(0, value);
	execOrThrow(q);
	while (nextOrThrow(q)) {
		IssuedRow r;
		if (!q.value(0).isNull())
			r.item = q.value(0);
		r.fingerprint = q.value(1).toString();
		r.protocol = q.value(2).toString();
		r.label = q.value(3).toString();
		r.requestHash = q.value(4).toString();
		r.created = q.value(5).toString();
		list << r;
	}
	return list;
}

void storeIssued(const Enrollment::Login &l, qint64 registration,
		const IssuedRow &r, const QByteArray &messageHash)
{
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT MAX(id) FROM enroll_issued" + noIndex());
	execOrThrow(q);
	qint64 id = (nextOrThrow(q) ? q.value(0).toLongLong() : 0) + 1;
	SQL_PREPARE(q, "INSERT INTO enroll_issued (id, item, fingerprint, "
		"protocol, label, registration, request_hash, message_hash, "
		"created) VALUES (?,?,?,?,?,?,?,?,?)");
	q.bindValue(0, id);
	q.bindValue(1, r.item);
	q.bindValue(2, r.fingerprint);
	q.bindValue(3, l.protocol);
	q.bindValue(4, l.label);
	q.bindValue(5, registration ? QVariant(registration) :
				QVariant(QMetaType(QMetaType::LongLong)));
	q.bindValue(6, r.requestHash);
	q.bindValue(7, messageHash.isEmpty() ?
			QVariant(QMetaType(QMetaType::QString)) :
			QVariant(QString::fromLatin1(messageHash.toHex())));
	q.bindValue(8, r.created);
	execOrThrow(q);
}

/* The SHA-256 of what the request signs, as its client encoded it: an ECDSA
 * client that signs the same request again gets another signature */
QString signedPartHash(const pki_x509req *request)
{
	QByteArray der = request->i2d();
	const unsigned char *p = reinterpret_cast<const unsigned char *>(
			der.constData());
	const unsigned char *const end = p + der.size();
	long len = 0;
	int tag = 0, xclass = 0;
	if (ASN1_get_object(&p, &len, &tag, &xclass, end - p) & 0x80)
		openssl_error();
	const unsigned char *part = p;
	int form = ASN1_get_object(&p, &len, &tag, &xclass, end - p);
	if (form & 0x80)
		openssl_error();
	/* BER without a length: its end is not known here, and OpenSSL keeps
	 * it as it came. The whole request then */
	if (form & 1)
		return sha256(der);
	return sha256(QByteArray(reinterpret_cast<const char *>(part),
				p - part + len));
}

/* The public key is in a certificate of this database, of any CA, that is
 * revoked because its private key is no longer safe. Not looked up by
 * x509super.key_hash: that one is of an encoding, and an EC point has two */
bool keyIsCompromised(const pki_x509req *request)
{
	XSqlQuery q;
	QSet<QString> serials;
	SQL_PREPARE(q, "SELECT serial, reasonBit FROM revocations" + noIndex());
	execOrThrow(q);
	while (nextOrThrow(q)) {
		if (IssuerState::compromisesKey(q.value(1)))
			serials << IssuerState::normalized(
						q.value(0).toString());
	}
	if (serials.isEmpty())
		return false;

	const EVP_PKEY *key = X509_REQ_get0_pubkey(
			const_cast<pki_x509req *>(request)->getReq());
	QString raw = IndexCheck::avoidIndex();
	QStringList items;
	SQL_PREPARE(q, "SELECT item, serial FROM certs" + raw);
	execOrThrow(q);
	while (nextOrThrow(q)) {
		if (serials.contains(IssuerState::normalized(
						q.value(1).toString())))
			items << q.value(0).toString();
	}
	SQL_PREPARE(q, "SELECT item, issuer, cert FROM certs" + raw +
			" WHERE item=?");
	for (const QString &item : items) {
		q.bindValue(0, item.toULongLong());
		execOrThrow(q);
		if (!nextOrThrow(q))
			continue;
		pki_x509 cert;
		QByteArray der = QByteArray::fromBase64(q.value(2).toByteArray());
		cert.d2i(der);
		if (EVP_PKEY_eq(X509_get0_pubkey(cert.getCert()), key) != 1)
			continue;
		pki_x509 *ca = dynamic_cast<pki_x509 *>(
				Store.find(q.value(1).toULongLong()));
		/* the generation that signed it was deleted */
		if (!ca)
			ca = RenewalSpec::issuerOf(dynamic_cast<pki_x509 *>(
				Store.find(q.value(0).toULongLong())));
		if (ca && IssuerState::keyCompromised(ca, cert.getSerial()))
			return true;
	}
	return false;
}

/* --- who asks ------------------------------------------------------------- */

AliasRules enabledAlias(const Enrollment::Login &l)
{
	for (const Enrollment::Alias &a : Enrollment::aliases()) {
		if (a.enabled && a.protocol == l.protocol && a.label == l.label)
			return AliasRules::fromJson(a.protocol, a.document);
	}
	throw serviceError("enrollment_alias_unknown", QObject::tr(
		"There is no enabled enrollment alias '%1' for %2")
		.arg(l.label, l.protocol));
}

struct Client
{
	QList<Enrollment::Registration> rows{};
	pki_x509 *cert{};
};

Client identify(const Enrollment::Login &l, const AliasRules &alias,
		QList<qint64> *unreadable)
{
	Client c;
	if (l.certificate.isEmpty()) {
		if (alias.secretLogin)
			c.rows = Enrollment::candidates(l.protocol, l.label,
					l.name, l.secret, unreadable);
		if (c.rows.isEmpty())
			throw serviceError("registration_denied", QObject::tr(
				"No registration of the alias '%1' has this "
				"name and secret").arg(l.label));
		return c;
	}
	DeviceCertificate d = DeviceCertificate::check(l.certificate);
	c.cert = l.protocol == "est" ? d.cert : nullptr;
	bool here = false;
	if (c.cert) {
		for (const IssuedRow &r : issuedRows("fingerprint",
						sha256(l.certificate)))
			here |= r.at(l);
	}
	if (!here)
		throw serviceError("renewal_denied", QObject::tr("The client "
			"certificate cannot be renewed at the alias '%1'")
			.arg(l.label)).with("reason", d.cert ?
				QString("other_alias") : d.reason);
	return c;
}

/* --- what it may get ------------------------------------------------------ */

struct Grant
{
	AliasRules alias{};
	pki_x509 *ca{};
	QString profile{};
	Registration values{};      // lib/profile.h
	qint64 uses{};
	bool reusable{ true };
};

/* The profile a certificate was issued under, empty: none */
QString profileOf(const pki_x509 *cert)
{
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT profile FROM issued_profiles" +
			IndexCheck::avoidIndex() + " WHERE item=?");
	q.bindValue(0, cert->getSqlItemId());
	execOrThrow(q);
	return nextOrThrow(q) ? q.value(0).toString() : QString();
}

/* The certificate of the row, if it is the answer to the request once more:
 * within the window, still there, valid, not revoked, and what the alias
 * would issue now: its CA and its profile may have changed since. The id of
 * a deleted item may belong to another certificate now. In the write
 * transaction, after IssuerState::refuseDamagedRows() */
pki_x509 *answerAgain(const IssuedRow &r, const Grant &g)
{
	QDateTime created = QDateTime::fromString(r.created, Qt::ISODate);
	QDateTime now = QDateTime::currentDateTimeUtc();
	if (!created.isValid() || created > now ||
	    g.alias.repeatWindow.addTo(created) <= now || !r.item.isValid())
		return nullptr;
	pki_x509 *cert = dynamic_cast<pki_x509 *>(
				Store.find(r.item.toULongLong()));
	if (!cert || sha256(cert->i2d()) != r.fingerprint ||
	    !cert->checkDate() || profileOf(cert) != g.profile)
		return nullptr;
	pki_x509 *ca = RenewalSpec::issuerOf(cert);
	return ca && IssuerState::issuerId(ca) == IssuerState::issuerId(g.ca) &&
		!IssuerState::isRevoked(ca, cert->getSerial()) ?
			cert : nullptr;
}

/* The CA certificate that signs for the issuer now */
pki_x509 *signerOf(const QString &issuer)
{
	for (pki_x509 *c : Store.getAll<pki_x509>()) {
		if (!c->countsAsCA() || IssuerState::issuerId(c) != issuer)
			continue;
		/* a revoked one only if there is no other */
		pki_x509 *ca = RenewalSpec::currentGeneration(c);
		pki_x509 *above = RenewalSpec::issuerOf(ca);
		pki_key *key = ca->getRefKey();
		/* nobody is there to type a password or a PIN */
		bool usable = key && !key->isPubKey() && !key->isToken() &&
			key->getOwnPass() != pki_key::ptPrivate;
		/* Itself, also if another certificate of the CA replaced it;
		 * and the CAs above: what it signed would not count for a
		 * renewal either */
		bool revoked = (above && IssuerState::isRevoked(above,
						ca->getSerial())) ||
				DeviceCertificate::issuerRevoked(ca);
		if (ca->checkDate() && usable && !revoked)
			return ca;
		unavailable(QObject::tr("The CA '%1' is not valid now, it or "
			"a CA above it is revoked, or its key cannot be used "
			"without a question")
			.arg(ca->getIntName()));
	}
	unavailable(QObject::tr("The CA of the enrollment alias is missing"));
}

void byRegistration(Grant &g, const Enrollment::Login &l,
		const QList<Enrollment::Registration> &rows,
		const EnrollmentNames &names)
{
	int inUse = 0;
	for (const Enrollment::Registration &r :
			Enrollment::registrations(l.protocol, l.label))
		inUse += r.name == l.name && !r.retired;

	int fitting = 0;
	QString why;
	/* A row that cannot be used says nothing about the other devices
	 * with this name */
	std::optional<serviceError> fault;
	qint64 faulty = 0;
	QMap<QString, Profile> profiles;
	for (const Enrollment::Registration &row : rows) {
		RegistrationRules rules;
		QString profile;
		try {
			rules = RegistrationRules::fromJson(row.document);
			profile = rules.profile.isEmpty() ? g.alias.profile :
							rules.profile;
			if (!profiles.contains(profile))
				profiles[profile] =
					ProfileStore::profile(profile);
		} catch (serviceError &err) {
			if (!configurationFault(err.code))
				throw;
			fault = err;
			faulty = row.id;
			continue;
		}
		why = rules.mismatch(names, profiles[profile], inUse == 1);
		if (!why.isEmpty())
			continue;
		fitting++;
		g.profile = profile;
		g.uses = row.uses;
		g.reusable = rules.reusable;
		g.values.id = row.id;
		/* the bytes of the request, not a normal form */
		g.values.applicationUri = rules.uriPattern.ok() ?
			names.uris.value(0) : rules.applicationUri;
		g.values.organization = rules.organization;
		g.values.userName = rules.user;
		g.values.httpsHost = rules.httpsHost;
		g.values.cover = rules.cover;
	}
	if (fitting > 1) {
		g.values.id = 0;
		throw serviceError("registration_ambiguous", QObject::tr(
			"%1 registrations of '%2' fit the request")
			.arg(fitting).arg(l.name));
	}
	if (!fitting && fault) {
		g.values.id = faulty;
		throw *fault;
	}
	if (!fitting)
		throw serviceError(rows.size() == 1 ? why :
				QString("registration_no_match"), QObject::tr(
			"The request fits no registration of '%1'")
			.arg(l.name));
}

/* Attribute and value, comparable: the request of a client that rebuilt its
 * subject has other string types and another order */
QStringList subjectValues(const X509_NAME *subject)
{
	QStringList list;
	for (int i = 0; i < X509_NAME_entry_count(subject); i++) {
		const X509_NAME_ENTRY *e = X509_NAME_get_entry(subject, i);
		QString value = NameForm::dnText(X509_NAME_ENTRY_get_data(e));
		NameForm form = NameForm::ofDn(value);
		char oid[128];
		OBJ_obj2txt(oid, sizeof oid, X509_NAME_ENTRY_get_object(e), 1);
		list << QString(oid) + "=" + (form.ok() ? form.text :
						"raw:" + value);
	}
	return list;
}

/* The same attributes with the same values. Only what the profile adds may
 * be missing: without its OU the subject could be somebody else's */
void sameSubject(X509_REQ *request, const X509 *cert, const Profile &p)
{
	QStringList before = subjectValues(X509_get_subject_name(cert));
	bool same = true;
	for (const QString &v :
			subjectValues(X509_REQ_get_subject_name(request)))
		same &= before.removeOne(v);
	for (const QString &v : before)
		same &= (v.startsWith("2.5.4.10=") && p.addsOrganization()) ||
			(v.startsWith("2.5.4.3=") && p.cnSource() != "csr");
	if (!same)
		throw serviceError("renewal_mismatch", QObject::tr("The "
			"subject of the request is not the one of the "
			"certificate it renews"));
}

/* simplereenroll: the certificate is its own registration */
void byCertificate(Grant &g, const Enrollment::Login &l, pki_x509 *cert,
		pki_x509req *request)
{
	g.profile = profileOf(cert);
	bool here = g.profile == g.alias.profile;
	for (const Enrollment::Registration &r :
			Enrollment::registrations(l.protocol, l.label)) {
		try {
			RegistrationRules rules = RegistrationRules::fromJson(
								r.document);
			here |= !r.retired && rules.profile == g.profile;
			/* a retired one too: it does not stop renewals */
			if (!rules.user.isEmpty())
				g.values.cover.users << rules.user;
		} catch (serviceError &) {
			/* most likely the row of another device; if not, its
			 * user is taken for a host name and may be refused */
		}
	}
	if (g.profile.isEmpty() || !here)
		unavailable(QObject::tr("The profile '%1' of the certificate "
			"no longer belongs to the alias '%2'")
			.arg(g.profile, l.label));
	Profile p = ProfileStore::profile(g.profile);
	sameSubject(request->getReq(), cert->getCert(), p);

	EnrollmentNames old = EnrollmentNames::of(cert->getCert());
	if (p.uriFromRegistration())
		g.values.applicationUri = old.uris.value(0);
	if (p.addsOrganization())
		g.values.organization = old.organizations.value(0);
	if (p.cnSource() == "user")
		g.values.userName = old.commonNames.value(0);
	if (p.cnSource() == "https-host")
		g.values.httpsHost = old.commonNames.value(0);
	g.values.cover.renewed = cert;
}

/* Everything the answer depends on, read from the tables. g is filled as
 * far as it gets, for the audit entry of a refusal */
void decide(Grant &g, const Enrollment::Login &l, pki_x509req *request)
{
	g = Grant();
	g.values.protocol = l.protocol;
	g.values.alias = l.label;
	g.alias = enabledAlias(l);
	Client client = identify(l, g.alias, nullptr);
	/* with one registration every refusal can name it */
	if (client.rows.size() == 1)
		g.values.id = client.rows.first().id;
	g.values.replaces = client.cert;

	/* before anything of the request is believed */
	if (!request->verify())
		throw serviceError("invalid_csr_signature", QObject::tr(
			"The signature of the request does not verify"));
	if (client.cert)
		byCertificate(g, l, client.cert, request);
	else
		byRegistration(g, l, client.rows,
				EnrollmentNames::of(request->getReq()));
	/* on every way to a certificate, whether the profile uses the values
	 * or not */
	g.values.cover.active = true;
	g.values.cover.uri = g.values.applicationUri;
	g.values.cover.host = g.values.httpsHost;
	if (!client.cert && !g.values.userName.isEmpty())
		g.values.cover.users << g.values.userName;

	QString type = Profile::keyType(
			X509_REQ_get0_pubkey(request->getReq()));
	QString issuer = g.alias.issuerFor(type);
	if (issuer.isEmpty())
		throw serviceError("no_matching_ca", QObject::tr("The alias "
			"'%1' has no CA for a %2 key").arg(l.label, type));
	g.ca = signerOf(issuer);
}

/* The registration or a policy may have lost a name since */
void stillCovered(const Grant &g, const pki_x509 *cert)
{
	QList<Policy> policies;
	for (const QString &name : ProfileStore::policyNamesFor(g.ca, g.profile))
		policies << ProfileStore::policy(name);
	Policy::checkCovered(g.values.cover, cert, policies);
}

/* One more certificate of the registration; nobody else may have used or
 * retired it since it was read */
void countUse(const Grant &g)
{
	XSqlQuery q;
	SQL_PREPARE(q, "UPDATE enroll_registrations" + noIndex() +
		" SET uses=uses+1 WHERE id=? AND retired=0 AND uses=?");
	q.bindValue(0, g.values.id);
	q.bindValue(1, g.uses);
	execOrThrow(q);
	if (q.numRowsAffected() != 1)
		throw serviceError("database_error", QObject::tr("The use of "
			"the registration %1 could not be counted")
			.arg(g.values.id));
}

} // namespace

void Enrollment::authenticate(const Login &login, QList<qint64> *unreadable)
{
	try {
		identify(login, enabledAlias(login), unreadable);
	} catch (serviceError &err) {
		throw forClient(err);
	}
}

Enrollment::Answer Enrollment::issue(const ServiceContext &ctx,
		const Login &login, pki_x509req *request,
		const QByteArray &messageHash)
{
	Grant g;
	AuditParams checked;
	/* ProfileStore::issue() writes its failure entry inside this
	 * transaction, it is written again after the rollback */
	std::optional<AuditFailureCapture> capture;
	if (!DbTransaction::active())
		capture.emplace();
	bool hasEntry = false;
	auto failed = [&](const QString &code) {
		/* PostgreSQL takes no statement after an error, also not the
		 * entry: then there is none to write again */
		if (capture) {
			hasEntry = capture->size() > 0;
			capture->replayFailures();
		}
		if (hasEntry)
			return;
		AuditParams p;
		p.set("protocol", login.protocol).set("alias", login.label);
		if (g.values.id)
			p.set("registration_id", g.values.id);
		if (g.values.replaces) {
			p.set("predecessor_id", g.values.replaces
					->getSqlItemId().toLongLong());
			p.set("predecessor_serial",
				g.values.replaces->getSerial().toHex());
		}
		if (!g.profile.isEmpty())
			p.set("profile", g.profile);
		if (g.ca)
			p.set("ca_id", g.ca->getSqlItemId().toLongLong());
		if (request) {
			p.set("name", request->getIntName());
			p.set("subject", request->getSubject().rfc4514());
		}
		AuditLog::appendFailure(ctx, "certificate.issue",
				"certificate", QString(), p, code);
	};
	try {
		/* a CMP message without its hash could be sent again */
		if (!request || (messageHash.size() != 32 &&
		    (!messageHash.isEmpty() || login.protocol == "cmp")))
			throw serviceError("internal_error", QObject::tr(
				"An enrollment without a request or with a "
				"wrong hash of its message"));
		/* a request that gets nothing costs no lock and no key */
		decide(g, login, request);
		IssuanceChecks::preflight(ProfileStore::specFor(g.ca, g.profile,
				request, nullptr, g.values).spec, checked);
		KeyUnlock unlock;
		unlock.add(g.ca->getRefKey());

		Transaction;
		TransThrow();
		const pki_x509 *unlocked = g.ca;
		decide(g, login, request);
		if (g.ca != unlocked)
			unavailable(QObject::tr("The CA of the alias '%1' has "
				"just changed").arg(login.label));
		/* what follows asks what is revoked */
		IssuerState::refuseDamagedRows();
		/* a repeated answer comes without newCert() and its checks */
		IndexCheck::gateCertificate();

		Answer answer;
		IssuedRow row;
		row.requestHash = signedPartHash(request);
		if (!messageHash.isEmpty()) {
			for (const IssuedRow &r : issuedRows("message_hash",
					QString::fromLatin1(messageHash.toHex()))) {
				if (r.at(login) &&
				    r.requestHash == row.requestHash)
					answer.cert = answerAgain(r, g);
				if (!answer.cert ||
				    answer.cert == g.values.replaces)
					throw serviceError("request_replayed",
						QObject::tr("This message was "
						"answered before"));
				stillCovered(g, answer.cert);
				answer.repeated = true;
				TransCommitThrow();
				return answer;
			}
		}
		for (const IssuedRow &r : issuedRows("request_hash",
						row.requestHash)) {
			if (!r.at(login))
				continue;
			/* only the newest: an older one was renewed since */
			answer.cert = answerAgain(r, g);
			if (!answer.cert || answer.cert == g.values.replaces)
				break;
			stillCovered(g, answer.cert);
			/* the message counts as seen; the window does not
			 * start again */
			if (!messageHash.isEmpty())
				storeIssued(login, g.values.id, r, messageHash);
			answer.repeated = true;
			TransCommitThrow();
			return answer;
		}

		if (keyIsCompromised(request))
			throw serviceError("key_compromised", QObject::tr(
				"The key of the request is in a certificate "
				"that was revoked because of its key"));
		if (!g.reusable && g.uses > 0)
			throw serviceError("registration_used", QObject::tr(
				"The registration %1 is for one certificate "
				"and was used").arg(g.values.id));

		hasEntry = true;
		answer.cert = ProfileStore::issue(ctx, g.ca, g.profile, request,
				nullptr, g.values);
		hasEntry = false;
		row.item = answer.cert->getSqlItemId();
		row.fingerprint = sha256(answer.cert->i2d());
		row.created = AuditLog::rfc3339(QDateTime::currentDateTimeUtc());
		storeIssued(login, g.values.id, row, messageHash);
		if (g.values.id)
			countUse(g);
		TransCommitThrow();
		return answer;
	} catch (serviceError &err) {
		failed(err.code);
		throw forClient(err);
	} catch (...) {
		failed("internal_error");
		throw;
	}
}
