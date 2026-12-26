/* vi: set sw=4 ts=4:
 *
 * The filter model of the inventory filters (BTD-162): the canonical
 * filter JSON and its checks (invalid_filter), and the item ids per
 * collection over a fixture with two CAs, every status, three key types,
 * a profile and SANs; keyset paging and the CA scope condition of
 * xca-server.
 */

#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QSqlQuery>

#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

#include "lib/audit.h"
#include "lib/db_crl.h"
#include "lib/db_key.h"
#include "lib/db_x509.h"
#include "lib/exception.h"
#include "lib/inventory_filter.h"
#include "lib/issuance.h"
#include "lib/pki_crl.h"
#include "lib/pki_evp.h"
#include "lib/pki_x509.h"
#include "lib/test_seams.h"
#include "lib/x509rev.h"

#include "ServiceTestCase.h"

class test_service_inventory_filter : public ServiceTestCase
{
	Q_OBJECT

	ServiceContext ctx{ ServiceContext::cli, "os:service-test" };
	qint64 now{};
	pki_x509 *caA{}, *caB{}, *valid{}, *expired{}, *revoked{}, *future{},
		*rsaLeaf{}, *edLeaf{};
	pki_key *unusedKey{};
	static constexpr int noExpiry = 0x7fffffff;

	static db_x509 *certs()
	{
		return Database.model<db_x509>();
	}
	static pki_key *newKey(const QString &name, const QString &job)
	{
		return Database.model<db_key>()->newKey(keyjob(job), name);
	}
	pki_x509 *cert(const QString &cn, pki_x509 *ca, const QString &job,
			int fromDays, int toDays, const QString &san = QString(),
			const x509name *subject = nullptr);
	/* a certificate and a CRL of another PKI: names and times this build
	 * would not issue. nextUpdate nullptr: none */
	pki_x509 *foreignCert(const x509name &subject,
			const QList<QPair<int, QByteArray>> &sans = {},
			const char *keyAlg = "EC", const char *group = "P-256");
	pki_crl *foreignCrl(const char *nextUpdate);
	static QString canonical(const char *filter, const char *field);
	static x509name name(const QList<QPair<QString, QString>> &entries,
			int type = V_ASN1_UTF8STRING);
	pki_x509 *renew(pki_x509 *old);
	static qint64 id(pki_base *p)
	{
		return p->getSqlItemId().toLongLong();
	}
	static QJsonObject json(const char *text)
	{
		return QJsonDocument::fromJson(text).object();
	}
	QList<qint64> ids(const QString &collection, const char *filter,
			const QString &scope = QString(), qint64 after = 0,
			int limit = 1000);
	QList<qint64> ids(const QList<pki_base *> &items);
	static QString invalid(const QString &collection, const char *filter);

  private slots:
	void init();
	void rejectsWhatDoesNotFit_data();
	void rejectsWhatDoesNotFit();
	void canonicalJson();
	void fieldsPerCollection();
	void emptyFilterListsTheCollection();
	void certificateFilters_data();
	void certificateFilters();
	void combinedFieldsAreAnd();
	void keysetPaging();
	void scopeConditionApplies();
	void keyFilters();
	void crlFilters();
	void hashCollisionGivesOnlyTheExactMatch();
	void subjectAndSanAreNormalized();
	void caMeansEveryGeneration();
	void revokedUnderAnotherGeneration();
	void noExpiryIsNotExpired();
	void unreadableTimeHasNoTimeStatus();
	void crlWithoutNextUpdateIsNeverDue();
	void subjectContainsUmlautInAnyCase();
	void likeEscapeCharacterIsLiteral();
	void certificatesWithoutARow();
	void keyTypeInAnyCase();
	void keyWithoutAStoredType();
	void timesAreCanonical();
	void fractionsOfASecond();
	void subjectOfUnknownAttribute();
	void subjectOutsideTheIssuanceRules();
	void sanOutsideTheIssuanceRules();
	void limitBelowOne();
	void subjectOutsideTheBmp();
	void nulInASan();
	void stringTypeInAMultiValuedRdn();
	void oidNamedLater();
	void keyTypesOfOtherPkis();
};

pki_x509 *test_service_inventory_filter::cert(const QString &cn, pki_x509 *ca,
		const QString &job, int fromDays, int toDays, const QString &san,
		const x509name *subject)
{
	IssuanceSpec spec;
	spec.name = cn;
	spec.subject.addEntryByNid(NID_organizationName, "BxC Security");
	spec.subject.addEntryByNid(NID_commonName, cn);
	if (subject)
		spec.subject = *subject;
	spec.key = newKey(cn + " key", job);
	spec.signer = ca;
	spec.notBefore = a1time(QDateTime::currentDateTimeUtc().addDays(fromDays));
	if (toDays == noExpiry)
		spec.notAfter.setUndefined();
	else
		spec.notAfter = a1time(QDateTime::currentDateTimeUtc()
			.addDays(toDays));
	spec.hashAlgo = digest(NID_sha256);
	ExtensionSpec &e = spec.extensions;
	if (ca) {
		e.basicCA = ExtensionSpec::bc_not_ca;
		e.authorityKeyId = true;
		e.keyUsage << "digitalSignature";
	} else {
		e.basicCA = ExtensionSpec::bc_ca;
		e.basicCritical = true;
		e.keyUsage << "keyCertSign" << "cRLSign";
	}
	e.subjectKeyId = true;
	e.subjectAltName = san;
	try {
		return certs()->newCert(ctx, spec);
	} catch (errorEx &err) {
		qWarning() << "newCert" << cn << "failed:" << err.getString();
		return nullptr;
	}
}

/* the next generation: the same name and key, a new item */
pki_x509 *test_service_inventory_filter::renew(pki_x509 *old)
{
	try {
		RenewalSpec r;
		r.predecessor = old;
		/* before now, the time of init() the status compares with */
		r.notBefore = a1time(QDateTime::currentDateTimeUtc().addDays(-1));
		r.validity = IsoDuration::parse("P20Y");
		r.hashAlgo = digest(NID_sha256);
		return certs()->renew(ctx, { r }).value(0);
	} catch (errorEx &err) {
		qWarning() << "renew failed:" << err.getString();
		return nullptr;
	}
}

void test_service_inventory_filter::init()
{
	ServiceTestCase::init();
	now = QDateTime::currentDateTimeUtc().toSecsSinceEpoch();
	caA = cert("Filter CA A", nullptr, "EC:prime256v1", -30, 3650);
	caB = cert("Filter CA B", nullptr, "RSA:2048", -30, 3650);
	valid = cert("valid.a.example", caA, "EC:prime256v1", -1, 90,
			"DNS:valid.a.example");
	expired = cert("expired.a.example", caA, "EC:prime256v1", -20, -2);
	revoked = cert("revoked.a.example", caA, "EC:prime256v1", -1, 90);
	future = cert("future.a.example", caA, "EC:prime256v1", 5, 95);
	rsaLeaf = cert("rsa.b.example", caB, "RSA:2048", -1, 400,
			"IP:10.0.0.5");
	edLeaf = cert("ed.b.example", caB, "ED25519", -1, 30,
			"email:ops@b.example");
	QVERIFY(caA && caB && valid && expired && revoked && future &&
		rsaLeaf && edLeaf);
	x509rev rev;
	rev.setReason("Key Compromise");
	certs()->revoke(ctx, revoked, rev);
	QVERIFY(revoked->isRevoked());
	unusedKey = newKey("unused key", "RSA:3072");
	QSqlQuery q(QSqlDatabase::database());
	QVERIFY(q.exec(QString("INSERT INTO issued_profiles (item, profile, "
		"version, policy_names) VALUES (%1, 'tls-server', 1, '')")
		.arg(id(valid))));
}

QList<qint64> test_service_inventory_filter::ids(const QString &collection,
		const char *filter, const QString &scope, qint64 after, int limit)
{
	InventoryFilter f = InventoryFilter::fromJson(collection, json(filter));
	return f.page(after, limit, scope, now);
}

QList<qint64> test_service_inventory_filter::ids(const QList<pki_base *> &items)
{
	QList<qint64> out;
	for (pki_base *p : items)
		out << id(p);
	std::sort(out.begin(), out.end());
	return out;
}

QString test_service_inventory_filter::invalid(const QString &collection,
		const char *filter)
{
	try {
		InventoryFilter::fromJson(collection, json(filter));
		return "<accepted>";
	} catch (serviceError &e) {
		return e.code;
	}
}

void test_service_inventory_filter::rejectsWhatDoesNotFit_data()
{
	QTest::addColumn<QString>("collection");
	QTest::addColumn<QString>("filter");
	QTest::newRow("unknown field") << "certificates" << "{\"colour\": \"red\"}";
	QTest::newRow("field of another collection") << "keys"
		<< "{\"expires_before\": \"2027-01-01T00:00:00Z\"}";
	QTest::newRow("unknown collection") << "templates" << "{}";
	QTest::newRow("no RFC 3339 time") << "certificates"
		<< "{\"expires_before\": \"2027-01-01\"}";
	QTest::newRow("status unknown") << "certificates"
		<< "{\"status\": [\"lost\"]}";
	QTest::newRow("status not an array") << "certificates"
		<< "{\"status\": \"valid\"}";
	QTest::newRow("status empty") << "certificates" << "{\"status\": []}";
	QTest::newRow("key bits zero") << "certificates" << "{\"key_bits_min\": 0}";
	QTest::newRow("key bits text") << "keys" << "{\"key_bits_min\": \"2048\"}";
	QTest::newRow("ca not an id") << "certificates" << "{\"ca\": \"Filter CA A\"}";
	QTest::newRow("used not a boolean") << "keys" << "{\"used\": 1}";
	QTest::newRow("empty subject") << "certificates" << "{\"subject\": \"\"}";
	QTest::newRow("empty key type") << "keys" << "{\"key_type\": [\"\"]}";
	QTest::newRow("subject no RFC 4514") << "certificates"
		<< "{\"subject\": \"CN\"}";
	QTest::newRow("empty san") << "certificates" << "{\"san\": \"\"}";
	QTest::newRow("key type of an option") << "certificates"
		<< "{\"key_type\": [\"rsa-2048\"]}";
	QTest::newRow("key type unknown") << "keys"
		<< "{\"key_type\": [\"RSA\", \"ROT13\"]}";
	QTest::newRow("subject_contains too long") << "certificates"
		<< QString("{\"subject_contains\": \"%1\"}").arg(QString(4097, 'a'));
	QTest::newRow("profile too long") << "certificates"
		<< QString("{\"profile\": \"%1\"}").arg(QString(4097, 'a'));
	/* a NUL becomes \\00: a saved query has to read it again */
	for (const char *f : { "profile", "subject_contains", "san" })
		QTest::addRow("canonical %s too long", f) << "certificates"
			<< QString("{\"%1\": \"%2\"}").arg(f,
				QString("\\u0000").repeated(1366));
	QTest::newRow("canonical subject too long") << "certificates"
		<< QString("{\"subject\": \"CN=%1\"}")
			.arg(QString("\\n").repeated(2000));
	QTest::newRow("time before year 1") << "certificates"
		<< "{\"expires_before\": \"0000-01-01T00:00:00+01:00\"}";
}

void test_service_inventory_filter::rejectsWhatDoesNotFit()
{
	QFETCH(QString, collection);
	QFETCH(QString, filter);
	QCOMPARE(invalid(collection, filter.toUtf8().constData()),
		 QString("invalid_filter"));
}

void test_service_inventory_filter::canonicalJson()
{
	InventoryFilter f = InventoryFilter::fromJson("certificates", json(
		"{\"status\": [\"revoked\", \"expired\", \"revoked\"], "
		"\"key_type\": [\"RSA\", \"EC\"], \"key_bits_min\": 256}"));
	QCOMPARE(QJsonDocument(f.toJson()).toJson(QJsonDocument::Compact),
		QByteArray("{\"key_bits_min\":256,\"key_type\":[\"EC\",\"RSA\"],"
			"\"status\":[\"expired\",\"revoked\"]}"));
	QCOMPARE(f.collection, QString("certificates"));
}

void test_service_inventory_filter::fieldsPerCollection()
{
	QCOMPARE(InventoryFilter::fieldsOf("certificates"), QStringList({
		"ca", "expires_after", "expires_before", "key_bits_min",
		"key_type", "profile", "san", "status", "subject",
		"subject_contains" }));
	QCOMPARE(InventoryFilter::fieldsOf("keys"), QStringList({
		"key_bits_min", "key_type", "used" }));
	QCOMPARE(InventoryFilter::fieldsOf("requests"), QStringList({
		"key_bits_min", "key_type", "subject", "subject_contains" }));
	QCOMPARE(InventoryFilter::fieldsOf("crls"), QStringList({
		"ca", "next_update_before" }));
}

void test_service_inventory_filter::emptyFilterListsTheCollection()
{
	QCOMPARE(ids("certificates", "{}"), ids({ caA, caB, valid, expired,
		revoked, future, rsaLeaf, edLeaf }));
}

void test_service_inventory_filter::certificateFilters_data()
{
	QTest::addColumn<QString>("filter");
	QTest::addColumn<QString>("expected");
	QTest::newRow("valid") << "{\"status\": [\"valid\"]}"
		<< "caA caB valid rsaLeaf edLeaf";
	QTest::newRow("expired") << "{\"status\": [\"expired\"]}" << "expired";
	QTest::newRow("revoked") << "{\"status\": [\"revoked\"]}" << "revoked";
	QTest::newRow("not yet valid") << "{\"status\": [\"not_yet_valid\"]}"
		<< "future";
	QTest::newRow("expired or revoked")
		<< "{\"status\": [\"expired\", \"revoked\"]}" << "expired revoked";
	QTest::newRow("key type RSA") << "{\"key_type\": [\"RSA\"]}"
		<< "caB rsaLeaf";
	QTest::newRow("key type ED25519") << "{\"key_type\": [\"ED25519\"]}"
		<< "edLeaf";
	QTest::newRow("key bits 2048") << "{\"key_bits_min\": 2048}"
		<< "caB rsaLeaf";
	QTest::newRow("subject exact")
		<< "{\"subject\": \"CN=rsa.b.example,O=BxC Security\"}" << "rsaLeaf";
	QTest::newRow("subject contains, any case")
		<< "{\"subject_contains\": \"A.EXAMPLE\"}"
		<< "valid expired revoked future";
	QTest::newRow("subject contains a LIKE wildcard literally")
		<< "{\"subject_contains\": \"%\"}" << "";
	QTest::newRow("san dns") << "{\"san\": \"valid.a.example\"}" << "valid";
	QTest::newRow("san ip") << "{\"san\": \"10.0.0.5\"}" << "rsaLeaf";
	QTest::newRow("san email") << "{\"san\": \"ops@b.example\"}" << "edLeaf";
	QTest::newRow("profile") << "{\"profile\": \"tls-server\"}" << "valid";
	QTest::newRow("profile unknown") << "{\"profile\": \"none\"}" << "";
}

void test_service_inventory_filter::certificateFilters()
{
	QFETCH(QString, filter);
	QFETCH(QString, expected);
	QMap<QString, pki_base *> names {
		{ "caA", caA }, { "caB", caB }, { "valid", valid },
		{ "expired", expired }, { "revoked", revoked },
		{ "future", future }, { "rsaLeaf", rsaLeaf }, { "edLeaf", edLeaf },
	};
	QList<pki_base *> want;
	for (const QString &n : expected.split(' ', Qt::SkipEmptyParts))
		want << names[n];
	QCOMPARE(ids("certificates", filter.toUtf8().constData()), ids(want));
}

void test_service_inventory_filter::combinedFieldsAreAnd()
{
	QByteArray f = QString("{\"ca\": %1, \"status\": [\"valid\"]}")
		.arg(id(caA)).toUtf8();
	/* a self-signed CA is issued by itself (certs.issuer), as in the CA
	 * scope of xca-server (BTD-311) */
	QCOMPARE(ids("certificates", f.constData()), ids({ caA, valid }));
	QByteArray before = QString("{\"ca\": %1, \"expires_before\": \"%2\"}")
		.arg(id(caB)).arg(QDateTime::currentDateTimeUtc().addDays(60)
			.toString(Qt::ISODate)).toUtf8();
	QCOMPARE(ids("certificates", before.constData()), ids({ edLeaf }));
	QByteArray after = QString("{\"expires_after\": \"%1\"}")
		.arg(QDateTime::currentDateTimeUtc().addDays(365)
			.toString(Qt::ISODate)).toUtf8();
	QCOMPARE(ids("certificates", after.constData()), ids({ caA, caB, rsaLeaf }));
}

void test_service_inventory_filter::keysetPaging()
{
	QList<qint64> all = ids("certificates", "{\"status\": [\"valid\"]}");
	QCOMPARE(all.size(), 5);
	QList<qint64> first = ids("certificates", "{\"status\": [\"valid\"]}",
				  QString(), 0, 2);
	QCOMPARE(first, all.mid(0, 2));
	QList<qint64> second = ids("certificates", "{\"status\": [\"valid\"]}",
				   QString(), first.last(), 2);
	QCOMPARE(second, all.mid(2, 2));
	QList<qint64> third = ids("certificates", "{\"status\": [\"valid\"]}",
				  QString(), second.last(), 2);
	QCOMPARE(third, all.mid(4));
}

void test_service_inventory_filter::scopeConditionApplies()
{
	QString scope = QString("items.id IN (SELECT item FROM certs WHERE "
		"issuer = %1)").arg(id(caB));
	QCOMPARE(ids("certificates", "{\"status\": [\"valid\"]}", scope),
		 ids({ caB, rsaLeaf, edLeaf }));
	/* a CA outside the scope: empty, no error */
	QByteArray f = QString("{\"ca\": %1}").arg(id(caA)).toUtf8();
	QCOMPARE(ids("certificates", f.constData(), scope), QList<qint64>());
}

void test_service_inventory_filter::keyFilters()
{
	QList<qint64> rsa = ids("keys", "{\"key_type\": [\"RSA\"]}");
	QCOMPARE(rsa.size(), 3);
	QVERIFY(rsa.contains(id(unusedKey)));
	QCOMPARE(ids("keys", "{\"used\": false}"), QList<qint64>() << id(unusedKey));
	QCOMPARE(ids("keys", "{\"key_bits_min\": 3072}"),
		 QList<qint64>() << id(unusedKey));
	QCOMPARE(ids("keys", "{\"used\": true}").size(), 8);
}

void test_service_inventory_filter::crlFilters()
{
	pki_crl *a = Database.model<db_crl>()->newCrl(ctx, crljob(caA));
	pki_crl *b = Database.model<db_crl>()->newCrl(ctx, crljob(caB));
	QVERIFY(a && b);
	QByteArray f = QString("{\"ca\": %1}").arg(id(caA)).toUtf8();
	QCOMPARE(ids("crls", f.constData()), QList<qint64>() << id(a));
	QByteArray soon = QString("{\"next_update_before\": \"%1\"}")
		.arg(QDateTime::currentDateTimeUtc().addYears(10)
			.toString(Qt::ISODate)).toUtf8();
	QCOMPARE(ids("crls", soon.constData()), ids({ a, b }));
	QByteArray past = QString("{\"next_update_before\": \"%1\"}")
		.arg(QDateTime::currentDateTimeUtc().addDays(-1)
			.toString(Qt::ISODate)).toUtf8();
	QCOMPARE(ids("crls", past.constData()), QList<qint64>());
}

/* The index of subject and SAN is a 31-bit hash of the text; distinct
 * texts can share it. Every hash lookup also compares the text, so a
 * collision costs time, never a wrong hit: with every hash forced to the
 * same value, subject and san still return only the exact match. */
void test_service_inventory_filter::hashCollisionGivesOnlyTheExactMatch()
{
	TestSeams::forceFilterHash(true);
	pki_x509 *one = cert("one.collide.example", caA, "EC:prime256v1", -1, 30,
			"DNS:one.collide.example");
	pki_x509 *two = cert("two.collide.example", caA, "EC:prime256v1", -1, 30,
			"DNS:two.collide.example");
	TestSeams::forceFilterHash(false);
	QVERIFY(one && two);
	QSqlQuery q(QSqlDatabase::database());
	QVERIFY(q.exec(QString("SELECT count(DISTINCT subject_hash) FROM cert_index "
		"WHERE item IN (%1, %2)").arg(id(one)).arg(id(two))) && q.next());
	QCOMPARE(q.value(0).toInt(), 1);
	TestSeams::forceFilterHash(true);
	QCOMPARE(ids("certificates",
		"{\"subject\": \"CN=two.collide.example,O=BxC Security\"}"),
		QList<qint64>() << id(two));
	QCOMPARE(ids("certificates", "{\"san\": \"one.collide.example\"}"),
		QList<qint64>() << id(one));
	TestSeams::forceFilterHash(false);
}

/* REST and the CLI give the same result for the same DN or SAN however
 * it is spelled (AC1): fromJson keeps subject and san in their canonical
 * form */
void test_service_inventory_filter::subjectAndSanAreNormalized()
{
	InventoryFilter f = InventoryFilter::fromJson("certificates", json(
		"{\"subject\": \"cn = rsa.b.example , o=BxC Security\", "
		"\"san\": \"Valid.A.Example\"}"));
	QCOMPARE(f.toJson()["subject"].toString(),
		 QString("CN=rsa.b.example,O=BxC Security"));
	QCOMPARE(f.toJson()["san"].toString(), QString("valid.a.example"));
	QCOMPARE(ids("certificates",
		"{\"subject\": \"cn = rsa.b.example , o=BxC Security\"}"),
		ids({ rsaLeaf }));
	QCOMPARE(ids("certificates", "{\"san\": \"VALID.a.example\"}"),
		ids({ valid }));
	QCOMPARE(InventoryFilter::fromJson("certificates", json(
		"{\"san\": \"2001:DB8:0:0:0:0:0:1\"}")).toJson()["san"].toString(),
		QString("2001:db8::1"));
	QCOMPARE(InventoryFilter::fromJson("certificates", json(
		"{\"san\": \"urn:bxc:Case\"}")).toJson()["san"].toString(),
		QString("urn:bxc:Case"));
}

/* ca is the issuer, subject name and key (BTD-342): the id of any
 * generation lists what every generation issued. A CA of the same name
 * with another key is another issuer. */
void test_service_inventory_filter::caMeansEveryGeneration()
{
	pki_x509 *renewed = renew(caA);
	QVERIFY(renewed);
	pki_x509 *leaf = cert("new.a.example", renewed, "EC:prime256v1", 0, 90);
	pki_x509 *other = cert("Filter CA A", nullptr, "EC:prime256v1", -30, 3650);
	QVERIFY(leaf && other);
	pki_x509 *otherLeaf = cert("other.a.example", other, "EC:prime256v1",
			-1, 90);
	QVERIFY(otherLeaf);
	pki_crl *oldCrl = Database.model<db_crl>()->newCrl(ctx, crljob(caA));
	pki_crl *newCrl = Database.model<db_crl>()->newCrl(ctx, crljob(renewed));
	pki_crl *otherCrl = Database.model<db_crl>()->newCrl(ctx, crljob(other));
	QVERIFY(oldCrl && newCrl && otherCrl);

	for (pki_x509 *ca : { caA, renewed }) {
		QByteArray f = QString("{\"ca\": %1}").arg(id(ca)).toUtf8();
		QCOMPARE(ids("certificates", f.constData()), ids({ caA, renewed,
			valid, expired, revoked, future, leaf }));
		QCOMPARE(ids("crls", f.constData()), ids({ oldCrl, newCrl }));
	}
	QByteArray f = QString("{\"ca\": %1}").arg(id(other)).toUtf8();
	QCOMPARE(ids("certificates", f.constData()), ids({ other, otherLeaf }));
	QCOMPARE(ids("crls", f.constData()), ids({ otherCrl }));

	/* a certificate that is no CA issued nothing */
	QByteArray none = QString("{\"ca\": %1}").arg(id(valid)).toUtf8();
	QCOMPARE(ids("certificates", none.constData()), QList<qint64>());
}

/* A reader does not complete the generations, it only warns: until the
 * next opening that writes, a revocation may stand under another
 * generation than the one the certificate hangs on. It is revoked. */
void test_service_inventory_filter::revokedUnderAnotherGeneration()
{
	pki_x509 *renewed = renew(caA);
	QVERIFY(renewed);
	QSqlQuery q(QSqlDatabase::database());
	QVERIFY(q.exec(QString("SELECT issuer FROM certs WHERE item=%1")
		.arg(id(revoked))) && q.next());
	QVERIFY(q.exec(QString("DELETE FROM revocations WHERE caId=%1")
		.arg(q.value(0).toLongLong())));
	QVERIFY(q.exec("SELECT COUNT(*) FROM revocations") && q.next());
	QCOMPARE(q.value(0).toInt(), 1);

	QCOMPARE(ids("certificates", "{\"status\": [\"revoked\"]}"),
		 ids({ revoked }));
	QCOMPARE(ids("certificates", "{\"status\": [\"valid\"]}"),
		 ids({ caA, renewed, caB, valid, rsaLeaf, edLeaf }));
}

/* --- review of xca#220 -------------------------------------------------- */

QString test_service_inventory_filter::canonical(const char *filter,
		const char *field)
{
	try {
		return InventoryFilter::fromJson("certificates", json(filter))
			.toJson()[field].toString();
	} catch (serviceError &e) {
		return "<" + e.code + ">";
	}
}

/* DATA-1: notAfter 99991231235959Z means no expiry */
void test_service_inventory_filter::noExpiryIsNotExpired()
{
	pki_x509 *c = cert("No Expiry", nullptr, "EC:prime256v1", -1, noExpiry);
	QVERIFY(c);
	QVERIFY(ids("certificates", "{\"status\": [\"valid\"]}")
		.contains(id(c)));
	QCOMPARE(ids("certificates", "{\"status\": [\"expired\"]}"),
		 ids({ expired }));
	QCOMPARE(ids("certificates",
		"{\"expires_after\": \"2200-01-01T00:00:00Z\"}"), ids({ c }));
	QCOMPARE(ids("certificates",
		"{\"expires_before\": \"1980-01-01T00:00:00Z\"}"),
		QList<qint64>());
}

/* A time that cannot be read is NULL in the index: only revoked is known */
void test_service_inventory_filter::unreadableTimeHasNoTimeStatus()
{
	QSqlQuery q(QSqlDatabase::database());
	QVERIFY(q.exec(QString("UPDATE cert_index SET not_after = NULL WHERE "
		"item IN (%1, %2)").arg(id(valid)).arg(id(revoked))));
	QCOMPARE(ids("certificates", "{\"status\": [\"valid\", \"expired\", "
		"\"not_yet_valid\"]}"), ids({ caA, caB, expired, future, rsaLeaf,
		edLeaf }));
	QCOMPARE(ids("certificates", "{\"status\": [\"revoked\"]}"),
		 ids({ revoked }));
	QVERIFY(!ids("certificates",
		"{\"expires_before\": \"9999-12-31T00:00:00Z\"}")
		.contains(id(valid)));
}

pki_x509 *test_service_inventory_filter::foreignCert(const x509name &subject,
		const QList<QPair<int, QByteArray>> &sans,
		const char *keyAlg, const char *group)
{
	EVP_PKEY *key = EVP_EC_gen("P-256");
	EVP_PKEY *subjectKey = nullptr;
	EVP_PKEY_CTX *kc = EVP_PKEY_CTX_new_from_name(nullptr, keyAlg, nullptr);
	EVP_PKEY_keygen_init(kc);
	EVP_PKEY_CTX_set_group_name(kc, group);
	EVP_PKEY_generate(kc, &subjectKey);
	EVP_PKEY_CTX_free(kc);
	X509 *x = X509_new();
	X509_set_version(x, X509_VERSION_3);
	ASN1_INTEGER *serial = ASN1_INTEGER_new();
	ASN1_INTEGER_set(serial, 4711);
	X509_set_serialNumber(x, serial);
	ASN1_INTEGER_free(serial);
	X509_set_subject_name(x, subject.get0());
	X509_set_issuer_name(x, subject.get0());
	ASN1_TIME *t = ASN1_TIME_new();
	ASN1_TIME_set_string_X509(t, "20260101000000Z");
	X509_set1_notBefore(x, t);
	ASN1_TIME_set_string_X509(t, "20360101000000Z");
	X509_set1_notAfter(x, t);
	ASN1_TIME_free(t);
	X509_set_pubkey(x, subjectKey);
	EVP_PKEY_free(subjectKey);
	if (!sans.isEmpty()) {
		GENERAL_NAMES *names = GENERAL_NAMES_new();
		for (const auto &san : sans) {
			GENERAL_NAME *n = GENERAL_NAME_new();
			ASN1_IA5STRING *v = ASN1_IA5STRING_new();
			ASN1_STRING_set1_data(v, reinterpret_cast<const uint8_t *>(
				san.second.constData()), san.second.size());
			GENERAL_NAME_set0_value(n, san.first, v);
			sk_GENERAL_NAME_push(names, n);
		}
		X509_add1_ext_i2d(x, NID_subject_alt_name, names, 0, 0);
		GENERAL_NAMES_free(names);
	}
	X509_sign(x, key, EVP_sha256());
	BIO *bio = BIO_new(BIO_s_mem());
	PEM_write_bio_X509(bio, x);
	pki_x509 *cert = new pki_x509("foreign");
	cert->fromPEM_BIO(bio, "foreign");
	BIO_free(bio);
	X509_free(x);
	EVP_PKEY_free(key);
	return dynamic_cast<pki_x509 *>(certs()->insert(cert));
}

pki_crl *test_service_inventory_filter::foreignCrl(const char *nextUpdate)
{
	EVP_PKEY *key = EVP_EC_gen("P-256");
	X509_CRL *c = X509_CRL_new();
	X509_CRL_set_version(c, X509_CRL_VERSION_2);
	X509_CRL_set_issuer_name(c, X509_get_subject_name(caB->getCert()));
	ASN1_TIME *t = ASN1_TIME_new();
	ASN1_TIME_set_string_X509(t, "20261101000000Z");
	X509_CRL_set1_lastUpdate(c, t);
	if (nextUpdate) {
		ASN1_TIME_set_string_X509(t, nextUpdate);
		X509_CRL_set1_nextUpdate(c, t);
	}
	X509_CRL_sign(c, key, EVP_sha256());
	BIO *bio = BIO_new(BIO_s_mem());
	PEM_write_bio_X509_CRL(bio, c);
	QString name = QString("foreign %1").arg(nextUpdate ? nextUpdate : "none");
	pki_crl *crl = new pki_crl(name);
	crl->fromPEM_BIO(bio, name);
	BIO_free(bio);
	ASN1_TIME_free(t);
	X509_CRL_free(c);
	EVP_PKEY_free(key);
	return dynamic_cast<pki_crl *>(Database.model<db_crl>()->insert(crl));
}

/* L1: no nextUpdate, or the last second of 9999, is never due */
void test_service_inventory_filter::crlWithoutNextUpdateIsNeverDue()
{
	pki_crl *none = foreignCrl(nullptr);
	pki_crl *never = foreignCrl("99991231235959Z");
	pki_crl *due = foreignCrl("20261108000000Z");
	QVERIFY(none && never && due);
	QCOMPARE(ids("crls", "{\"next_update_before\": "
		"\"2000-01-01T00:00:00Z\"}"), QList<qint64>());
	QCOMPARE(ids("crls", "{\"next_update_before\": "
		"\"2200-01-01T00:00:00Z\"}"), ids({ due }));
}

/* DATA-4: the search text and the column are lowered by the same function */
void test_service_inventory_filter::subjectContainsUmlautInAnyCase()
{
	x509name n = name({ { "O", QString::fromUtf8("M\xc3\x9cLLER GmbH") },
			{ "CN", "plc1" } });
	pki_x509 *c = cert("plc1", caA, "EC:prime256v1", -1, 90, QString(), &n);
	QVERIFY(c);
	for (const char *text : { "M\xc3\x9cLLER", "m\xc3\xbcller",
				"M\xc3\xbcLLer gmbh" })
		QCOMPARE(ids("certificates", QByteArray("{\"subject_contains\": "
			"\"" + QByteArray(text) + "\"}").constData()), ids({ c }));
}

/* DATA-7: whatever escapes the wildcards is no wildcard itself */
void test_service_inventory_filter::likeEscapeCharacterIsLiteral()
{
	x509name n = name({ { "CN", "wow! 100%_a\\b" } });
	pki_x509 *c = cert("literal", caA, "EC:prime256v1", -1, 90, QString(), &n);
	QVERIFY(c);
	for (const char *text : { "!", "wow! 1", "0%_a", "\\\\" })
		QCOMPARE(ids("certificates", QByteArray("{\"subject_contains\": "
			"\"" + QByteArray(text) + "\"}").constData()), ids({ c }));
}

/* DATA-3: without its row a certificate still matches what the other
 * tables know */
void test_service_inventory_filter::certificatesWithoutARow()
{
	QSqlQuery q(QSqlDatabase::database());
	QVERIFY(q.exec(QString("DELETE FROM cert_index WHERE item IN (%1, %2)")
		.arg(id(revoked)).arg(id(valid))));
	QCOMPARE(ids("certificates", "{\"status\": [\"revoked\"]}"),
		 ids({ revoked }));
	QCOMPARE(ids("certificates", "{\"profile\": \"tls-server\"}"),
		 ids({ valid }));
	QCOMPARE(ids("certificates", QString("{\"ca\": %1}").arg(id(caA))
		.toUtf8().constData()),
		 ids({ caA, valid, expired, revoked, future }));
}

/* M8: any case of a known type, stored as the index has it */
void test_service_inventory_filter::keyTypeInAnyCase()
{
	InventoryFilter f = InventoryFilter::fromJson("certificates",
		json("{\"key_type\": [\"rsa\", \"Ed25519\", \"RSA\", "
			"\"ml-dsa-65\", \"rsa-pss\"]}"));
	QCOMPARE(f.toJson()["key_type"].toArray(), QJsonArray({ "ED25519",
		"ML-DSA-65", "RSA", "RSA-PSS" }));
	QCOMPARE(ids("certificates", "{\"key_type\": [\"ed25519\"]}"),
		 ids({ edLeaf }));
}

/* DATA-12, L6: public_keys.type is empty for a type XCA did not know when
 * it stored the key; the key itself has it */
void test_service_inventory_filter::keyWithoutAStoredType()
{
	QSqlQuery q(QSqlDatabase::database());
	QVERIFY(q.exec(QString("UPDATE public_keys SET type = '' WHERE item = %1")
		.arg(id(unusedKey))));
	QCOMPARE(ids("keys", "{\"key_type\": [\"RSA\"]}").size(), 3);
	QCOMPARE(ids("keys", "{\"key_type\": [\"RSA\"], \"used\": false}"),
		 ids({ unusedKey }));
	QVERIFY(!ids("keys", "{\"key_type\": [\"EC\"]}")
		.contains(id(unusedKey)));
}

/* L5: one spelling of a time, the one the JSON schema allows */
void test_service_inventory_filter::timesAreCanonical()
{
	QCOMPARE(canonical("{\"expires_before\": \"2027-01-01t00:00:00z\"}",
		"expires_before"), QString("2027-01-01T00:00:00Z"));
	QCOMPARE(canonical("{\"expires_before\": \"2027-01-01T01:30:00+01:30\"}",
		"expires_before"), QString("2027-01-01T00:00:00Z"));
	QCOMPARE(canonical("{\"expires_after\": \"9999-12-31T23:59:59.5Z\"}",
		"expires_after"), QString("9999-12-31T23:59:59Z"));
}

/* DATA-11: validity has whole seconds, so a fraction rounds up: before T
 * and at or after T stay exact */
void test_service_inventory_filter::fractionsOfASecond()
{
	QCOMPARE(canonical("{\"expires_before\": \"2027-01-01T00:00:00.5Z\"}",
		"expires_before"), QString("2027-01-01T00:00:01Z"));
	QCOMPARE(canonical("{\"expires_before\": "
		"\"2027-01-01T00:00:00.0000001Z\"}", "expires_before"),
		QString("2027-01-01T00:00:01Z"));
	QCOMPARE(canonical("{\"expires_before\": \"2027-01-01T00:00:00.000Z\"}",
		"expires_before"), QString("2027-01-01T00:00:00Z"));
	QString end = valid->getNotAfter().toUTC().toString(Qt::ISODate);
	end.replace("Z", ".5Z");
	QVERIFY(ids("certificates", QString("{\"expires_before\": \"%1\"}")
		.arg(end).toUtf8().constData()).contains(id(valid)));
	QVERIFY(!ids("certificates", QString("{\"expires_after\": \"%1\"}")
		.arg(end).toUtf8().constData()).contains(id(valid)));
}

x509name test_service_inventory_filter::name(
		const QList<QPair<QString, QString>> &entries, int type)
{
	X509_NAME *n = X509_NAME_new();
	for (const auto &e : entries) {
		QByteArray v = e.second.toUtf8();
		ASN1_OBJECT *o = OBJ_txt2obj(e.first.toLatin1().constData(), 0);
		X509_NAME_add_entry_by_OBJ(n, o, type,
			reinterpret_cast<const unsigned char *>(v.constData()),
			v.size(), -1, 0);
		ASN1_OBJECT_free(o);
	}
	x509name r(n);
	X509_NAME_free(n);
	return r;
}

/* DATA-8, M4: an attribute OpenSSL has no name for; the string type of the
 * certificate does not matter, and the canonical text reads back */
void test_service_inventory_filter::subjectOfUnknownAttribute()
{
	x509name printable = name({ { "CN", "private" }, { "1.2.3.4", "foo" } },
			V_ASN1_PRINTABLESTRING);
	pki_x509 *c = cert("private", caA, "EC:prime256v1", -1, 90, QString(),
			&printable);
	QVERIFY(c);
	QString text = canonical("{\"subject\": \"1.2.3.4=foo,CN=private\"}",
			"subject");
	QCOMPARE(text, QString("1.2.3.4=foo,CN=private"));
	QCOMPARE(canonical(QString("{\"subject\": \"%1\"}").arg(text).toUtf8()
		.constData(), "subject"), text);
	QCOMPARE(ids("certificates",
		"{\"subject\": \"1.2.3.4=foo,CN=private\"}"), ids({ c }));
	/* as show prints it */
	QCOMPARE(ids("certificates", QString("{\"subject\": \"%1\"}")
		.arg(c->getSubject().rfc4514()).toUtf8().constData()),
		ids({ c }));
}

/* DATA-10: a certificate from elsewhere need not follow the rules for new
 * names */
void test_service_inventory_filter::subjectOutsideTheIssuanceRules()
{
	x509name n = name({ { "C", "DEU" }, { "serialNumber", "AB_1" },
			{ "CN", "foreign" } });
	pki_x509 *c = foreignCert(n);
	QVERIFY(c);
	QCOMPARE(ids("certificates", QString("{\"subject\": \"%1\"}")
		.arg(c->getSubject().rfc4514()).toUtf8().constData()),
		ids({ c }));
	QCOMPARE(canonical("{\"subject\": \"OU=,CN=x\"}", "subject"),
		QString("OU=,CN=x"));
}

/* L8: so do its alternative names */
void test_service_inventory_filter::sanOutsideTheIssuanceRules()
{
	pki_x509 *c = foreignCert(name({ { "CN", "odd" } }), {
		{ GEN_DNS, "Plc_10.lab" },
		{ GEN_URI, "urn:PLC 10:Vendor:UaServer" } });
	QVERIFY(c);
	for (const char *san : { "Plc_10.lab", "plc_10.LAB",
				"urn:PLC 10:Vendor:UaServer" })
		QCOMPARE(ids("certificates", QByteArray("{\"san\": \"" +
			QByteArray(san) + "\"}").constData()), ids({ c }));
	/* a URI compares with case */
	QCOMPARE(ids("certificates",
		"{\"san\": \"urn:plc 10:vendor:uaserver\"}"), QList<qint64>());
}

/* L3: asked for nothing */
void test_service_inventory_filter::limitBelowOne()
{
	QCOMPARE(ids("certificates", "{}", QString(), 0, 0), QList<qint64>());
	QCOMPARE(ids("certificates", "{}", QString(), 0, -1), QList<qint64>());
}

/* R2: a character of two UTF-16 units */
void test_service_inventory_filter::subjectOutsideTheBmp()
{
	const QString cn = QString::fromUtf8("\xf0\xa0\xae\xb7\xe7\x94\xb0");
	pki_x509 *c = foreignCert(name({ { "CN", cn } }));
	QVERIFY(c);
	QByteArray filter = ("{\"subject\": \"CN=" + cn + "\"}").toUtf8();
	QCOMPARE(canonical(filter.constData(), "subject"), "CN=" + cn);
	QCOMPARE(ids("certificates", filter.constData()), ids({ c }));
}

/* R4: every name the index holds can be asked for */
void test_service_inventory_filter::keyTypesOfOtherPkis()
{
	pki_x509 *dh = foreignCert(name({ { "CN", "dh" } }), {}, "DH", "ffdhe2048");
	pki_x509 *sm2 = foreignCert(name({ { "CN", "sm2" } }), {}, "SM2", "SM2");
	QVERIFY(dh && sm2);
	QCOMPARE(ids("certificates", "{\"key_type\": [\"DH\"]}"), ids({ dh }));
	QCOMPARE(ids("certificates", "{\"key_type\": [\"SM2\"]}"), ids({ sm2 }));
	QCOMPARE(ids("certificates", "{\"key_type\": [\"DHX\"]}"),
		QList<qint64>());
	/* a key OpenSSL cannot read */
	QSqlQuery q(QSqlDatabase::database());
	QVERIFY(q.exec(QString("UPDATE cert_index SET key_type='unknown' "
		"WHERE item=%1").arg(id(dh))));
	QCOMPARE(ids("certificates", "{\"key_type\": [\"unknown\"]}"),
		ids({ dh }));
}

/* R8: PostgreSQL takes no NUL in a text; stored as the subject shows one */
void test_service_inventory_filter::nulInASan()
{
	pki_x509 *c = foreignCert(name({ { "CN", "nul" } }), {
		{ GEN_DNS, QByteArray("good.example\0.evil.example", 26) },
		{ GEN_EMAIL, QByteArray("a\0b", 3) } });
	QVERIFY(c);
	QSqlQuery q(QSqlDatabase::database());
	QVERIFY(q.exec(QString("SELECT value FROM cert_san WHERE item=%1 "
		"ORDER BY type").arg(id(c))));
	QStringList values;
	while (q.next())
		values << q.value(0).toString();
	QCOMPARE(values, QStringList() << "good.example\\00.evil.example"
		<< "a\\00b");
	for (const char *san : { "good.example\\\\00.evil.example",
				"good.example\\u0000.EVIL.example", "a\\u0000b" })
		QCOMPARE(ids("certificates", QByteArray("{\"san\": \"" +
			QByteArray(san) + "\"}").constData()), ids({ c }));
}

/* R6: the DER order of the parts of an RDN depends on their string types */
void test_service_inventory_filter::stringTypeInAMultiValuedRdn()
{
	X509_NAME *n = X509_NAME_new();
	X509_NAME_add_entry_by_NID(n, NID_commonName, V_ASN1_BMPSTRING,
		reinterpret_cast<const unsigned char *>("\0a\0b"), 4, -1, 0);
	X509_NAME_add_entry_by_NID(n, NID_serialNumber, V_ASN1_PRINTABLESTRING,
		reinterpret_cast<const unsigned char *>("123"), 3, -1, -1);
	pki_x509 *c = foreignCert(x509name(n));
	X509_NAME_free(n);
	QVERIFY(c);
	for (const QString &dn : { QString("CN=ab+serialNumber=123"),
			QString("serialNumber=123+CN=ab"), c->getSubject().rfc4514() })
		QCOMPARE(ids("certificates", QString("{\"subject\": \"%1\"}")
			.arg(dn).toUtf8().constData()), ids({ c }));
}

/* R7: a name for the OID in oids.txt does not change what is stored */
void test_service_inventory_filter::oidNamedLater()
{
	pki_x509 *c = foreignCert(name({ { "CN", "oid" }, { "1.2.3.220", "foo" } }));
	QVERIFY(c);
	QVERIFY(OBJ_create("1.2.3.220", "plantId220", "Plant ID 220") != NID_undef);
	for (const char *dn : { "1.2.3.220=foo,CN=oid", "plantId220=foo,CN=oid" })
		QCOMPARE(ids("certificates", QByteArray("{\"subject\": \"" +
			QByteArray(dn) + "\"}").constData()), ids({ c }));
}

XCA_SERVICE_TEST_MAIN(test_service_inventory_filter)
#include "test_service_inventory_filter.moc"
