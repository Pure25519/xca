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

#include <openssl/obj_mac.h>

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

	static db_x509 *certs()
	{
		return Database.model<db_x509>();
	}
	static pki_key *newKey(const QString &name, const QString &job)
	{
		return Database.model<db_key>()->newKey(keyjob(job), name);
	}
	pki_x509 *cert(const QString &cn, pki_x509 *ca, const QString &job,
			int fromDays, int toDays, const QString &san = QString());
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
};

pki_x509 *test_service_inventory_filter::cert(const QString &cn, pki_x509 *ca,
		const QString &job, int fromDays, int toDays, const QString &san)
{
	IssuanceSpec spec;
	spec.name = cn;
	spec.subject.addEntryByNid(NID_organizationName, "BxC Security");
	spec.subject.addEntryByNid(NID_commonName, cn);
	spec.key = newKey(cn + " key", job);
	spec.signer = ca;
	spec.notBefore = a1time(QDateTime::currentDateTimeUtc().addDays(fromDays));
	spec.notAfter = a1time(QDateTime::currentDateTimeUtc().addDays(toDays));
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
	QTest::newRow("san of no kind") << "certificates" << "{\"san\": \"a b\"}";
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

XCA_SERVICE_TEST_MAIN(test_service_inventory_filter)
#include "test_service_inventory_filter.moc"
