/* vi: set sw=4 ts=4:
 *
 * Does a client certificate authenticate a device? See device_certificate.h
 */

#include "device_certificate.h"
#include "database_model.h"
#include "exception.h"
#include "func.h"
#include "index_check.h"
#include "issuance.h"
#include "issuer_state.h"
#include "pki_key.h"
#include "pki_x509.h"
#include "sql.h"

#include <QHash>
#include <QSet>

#include <openssl/x509v3.h>

/* The hash is a short one: the bytes decide */
static pki_x509 *stored(const QByteArray &der)
{
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT item, cert FROM certs" +
			IndexCheck::avoidIndex() + " WHERE hash=?");
	q.bindValue(0, QVariant(pki_base::hash(der)));
	execOrThrow(q);
	while (nextOrThrow(q)) {
		if (QByteArray::fromBase64(q.value(1).toByteArray()) == der)
			return dynamic_cast<pki_x509 *>(Store.find(
					q.value(0).toULongLong()));
	}
	return nullptr;
}

static bool hasPrivateKey(const pki_x509 *ca)
{
	pki_key *key = ca->getRefKey();
	return key && !key->isPubKey();
}

enum revoked { notRevoked, superseded, otherReason };

/* The items of the certificates with the name and key of ca */
static QList<QVariant> itemsOf(const pki_x509 *ca)
{
	QList<QVariant> ids = IssuerState::ids(ca);
	/* ca signs, but is no CA by its extensions (X.509 v1) */
	if (ids.isEmpty())
		ids << ca->getSqlItemId();
	return ids;
}

/* From the table. A reason that is not exactly the one of superseded is
 * another one, also if it is damaged */
static enum revoked revoked(const pki_x509 *ca, const a1int &serial)
{
	const QString hex = serial.toHex();
	enum revoked result = notRevoked;
	for (const QVariant &id : itemsOf(ca)) {
		for (const revocationRow &r : IssuerState::rows(id)) {
			if (IssuerState::normalized(r.serial) != hex)
				continue;
			if (r.record.value(4).toString() !=
					QString::number(CRL_REASON_SUPERSEDED))
				return otherReason;
			result = superseded;
		}
	}
	return result;
}

[[noreturn]] static void damagedChain(const QString &text)
{
	throw serviceError("database_damaged", text);
}

/* RenewalSpec::issuerOf() with a proof. A row that could not be read was
 * left out when the database was opened: such a CA is no unknown one */
static pki_x509 *issuerAbove(pki_x509 *ca)
{
	pki_x509 *issuer = RenewalSpec::issuerOf(ca);
	if (!issuer) {
		XSqlQuery q;
		SQL_PREPARE(q, "SELECT certs.issuer FROM certs" + noIndex() +
				" WHERE item=?");
		q.bindValue(0, ca->getSqlItemId());
		execOrThrow(q);
		if (!nextOrThrow(q) || !q.value(0).isNull())
			damagedChain(QObject::tr("The issuer of the CA '%1' "
				"could not be loaded from the database")
				.arg(ca->getIntName()));
		return nullptr;
	}
	/* 0: the signature is wrong. An error, such as an algorithm that is
	 * switched off, says nothing about the issuer */
	EVP_PKEY *pub = X509_get0_pubkey(issuer->getCert());
	int verified = pub ? X509_verify(ca->getCert(), pub) : -1;
	ign_openssl_error();
	if (verified == 0)
		damagedChain(QObject::tr("The CA '%1' is not signed by '%2', "
			"its issuer in the database")
			.arg(ca->getIntName(), issuer->getIntName()));
	return issuer;
}

struct Generation {
	pki_x509 *cert{};
	pki_x509 *above{};	// nullptr: a CA that is not in the database
	enum revoked revoked{ notRevoked };
};

/* The certificates with the name and key of ca, each with its issuer */
static QList<Generation> generationsOf(pki_x509 *ca)
{
	QList<Generation> list;
	for (const QVariant &id : itemsOf(ca)) {
		Generation g;
		g.cert = dynamic_cast<pki_x509 *>(Store.find(id.toULongLong()));
		if (!g.cert)
			damagedChain(QObject::tr("A certificate of the CA '%1' "
				"could not be loaded from the database (item "
				"%2)").arg(ca->getIntName(), id.toString()));
		g.above = issuerAbove(g.cert);
		if (g.above)
			g.revoked = revoked(g.above, g.cert->getSerial());
		list << g;
	}
	return list;
}

/* An expired generation did not replace one that outlasts it */
static bool replaces(const Generation &good, const QList<Generation> &all)
{
	if (good.cert->getNotAfter() >= QDateTime::currentDateTimeUtc())
		return true;
	for (const Generation &g : all) {
		if (g.cert->getNotAfter() > good.cert->getNotAfter())
			return false;
	}
	return true;
}

/* ca or a CA above it. A revocation for any reason but superseded counts
 * wherever it is above ca, whatever generation leads there. Superseded ones
 * do not as long as one path of certificates that replaced them is left */
static bool chainRevoked(pki_x509 *ca)
{
	QHash<pki_x509 *, int> number;		// certificate to its CA
	QList<QList<Generation>> cas;
	QList<pki_x509 *> todo{ ca };
	bool anySuperseded = false;
	while (!todo.isEmpty()) {
		pki_x509 *next = todo.takeFirst();
		if (number.contains(next))
			continue;
		const QList<Generation> all = generationsOf(next);
		for (const Generation &g : all) {
			if (g.revoked == otherReason)
				return true;
			anySuperseded |= g.revoked == superseded;
			number.insert(g.cert, cas.size());
			if (g.above)
				todo << g.above;
		}
		cas << all;
	}
	if (!anySuperseded)
		return false;
	/* from the top down until nothing changes: CAs may have certified
	 * each other */
	QSet<int> good;
	int before;
	do {
		before = good.size();
		for (int i = 0; i < cas.size(); i++) {
			for (const Generation &g : cas[i]) {
				if (g.revoked == notRevoked &&
				    (!g.above || g.above == g.cert ||
				     good.contains(number.value(g.above))) &&
				    replaces(g, cas[i]))
					good << i;
			}
		}
	} while (good.size() > before);
	return !good.contains(number.value(ca));
}

bool DeviceCertificate::issuerRevoked(pki_x509 *ca)
{
	return chainRevoked(ca);
}

DeviceCertificate DeviceCertificate::check(const QByteArray &der)
{
	DeviceCertificate result;
	auto refused = [&result](const char *reason) {
		result.reason = reason;
		return result;
	};

	/* first what costs a stranger one lookup */
	pki_x509 *cert = stored(der);
	pki_x509 *ca = cert ? RenewalSpec::issuerOf(cert) : nullptr;
	/* the issuer in the database may be a match of names only, and that
	 * of a self-signed device certificate is the certificate itself */
	if (!ca || !ca->countsAsCA() || !hasPrivateKey(ca) ||
	    !cert->signatureVerifies(ca))
		return refused("unknown");
	if (!cert->checkDate())
		return refused("expired");
	/* also those that are a CA by their key usage or by a damaged
	 * extension only */
	if (X509_check_ca(cert->getCert()) != 0 || cert->countsAsCA())
		return refused("not_end_entity");
	/* all bits without the extension, none if one is damaged */
	if (!(X509_get_key_usage(cert->getCert()) & KU_DIGITAL_SIGNATURE))
		return refused("key_usage");

	/* reading the items stopped: a CA of the chain may be missing */
	database_model::refuseIncomplete();
	/* of every CA: that of a damaged row may be what is damaged */
	IssuerState::refuseDamagedRows();
	if (revoked(ca, cert->getSerial()) != notRevoked)
		return refused("revoked");
	if (chainRevoked(ca))
		return refused("issuer_revoked");
	result.cert = cert;
	return result;
}
