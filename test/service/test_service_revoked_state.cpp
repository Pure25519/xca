/* vi: set sw=4 ts=4:
 *
 * The revoked state is taken from the table revocations itself, and a row of
 * it that cannot be read is never taken for "not revoked": same-key renewal,
 * the state shown, index files and the uniqueness of a policy (BTD-372).
 */

#include <QFile>
#include <QJsonDocument>
#include <QSqlError>
#include <QSqlQuery>

#include <openssl/evp.h>
#include <openssl/x509.h>

#include "lib/audit.h"
#include "lib/database_model.h"
#include "lib/db_key.h"
#include "lib/db_x509.h"
#include "lib/importexport.h"
#include "lib/issuance.h"
#include "lib/json_report.h"
#include "lib/pki_evp.h"
#include "lib/pki_export.h"
#include "lib/pki_x509.h"
#include "lib/profile_store.h"
#include "ServiceTestCase.h"

class test_service_revoked_state : public ServiceTestCase
{
	Q_OBJECT

	ServiceContext ctx{ ServiceContext::cli, "os:service-test" };

	static db_x509 *certs()
	{
		return Database.model<db_x509>();
	}
	static bool sql(const QString &statement)
	{
		QSqlQuery q;
		if (q.exec(statement))
			return true;
		qCritical() << statement << q.lastError().text();
		return false;
	}
	static pki_x509 *cert(const QString &name)
	{
		return dynamic_cast<pki_x509 *>(certs()->getByName(name));
	}
	pki_x509 *issue(const QString &cn, pki_x509 *signer,
			pki_key *key = nullptr);
	QString issueCode(const QString &cn, pki_x509 *signer,
			pki_key *key = nullptr);
	QString renewCode(pki_x509 *old, bool rekey = false);
	/* alice and bob under Root, alice revoked with the reason */
	void revokedAlice(int reason);

  private slots:
	void sameKeyRenewalReadsTheTable_data();
	void sameKeyRenewalReadsTheTable();
	void shownStateReadsTheSerialAsNumber();
	void rowUnderAnotherGeneration_data();
	void rowUnderAnotherGeneration();
	void damagedRowIsWarnedAtTheOpening();
	void noIndexFileWithADamagedRow();
	void uniquenessReadsTheSerialAsNumber_data();
	void uniquenessReadsTheSerialAsNumber();
};

pki_x509 *test_service_revoked_state::issue(const QString &cn,
		pki_x509 *signer, pki_key *key)
{
	QDateTime now = QDateTime::currentDateTimeUtc();
	IssuanceSpec spec;
	spec.name = cn;
	spec.subject.addEntryByNid(NID_commonName, cn);
	spec.key = key ? key : Database.model<db_key>()->newKey(
			keyjob("EC:prime256v1"), cn + " key");
	spec.signer = signer;
	spec.notBefore = a1time(now.addDays(-1));
	spec.notAfter = a1time(now.addDays(signer ? 90 : 3650));
	spec.hashAlgo = digest(NID_sha256);
	spec.extensions.subjectKeyId = true;
	spec.extensions.authorityKeyId = true;
	if (signer) {
		spec.extensions.basicCA = ExtensionSpec::bc_not_ca;
		spec.extensions.keyUsage << "digitalSignature";
	} else {
		spec.extensions.basicCA = ExtensionSpec::bc_ca;
		spec.extensions.basicCritical = true;
		spec.extensions.keyUsage << "keyCertSign" << "cRLSign";
	}
	return certs()->newCert(ctx, spec);
}

QString test_service_revoked_state::issueCode(const QString &cn,
		pki_x509 *signer, pki_key *key)
{
	try {
		issue(cn, signer, key);
		return "<issued>";
	} catch (serviceError &err) {
		return err.code;
	}
}

QString test_service_revoked_state::renewCode(pki_x509 *old, bool rekey)
{
	RenewalSpec r;
	r.predecessor = old;
	if (rekey)
		r.newKey = Database.model<db_key>()->newKey(
			keyjob("EC:prime256v1"), old->getIntName() + " new key");
	r.notBefore = a1time(QDateTime::currentDateTimeUtc());
	r.validity = IsoDuration::parse("P30D");
	r.hashAlgo = digest(NID_sha256);
	try {
		certs()->renew(ctx, { r });
		return "<renewed>";
	} catch (serviceError &err) {
		return err.code;
	}
}

void test_service_revoked_state::revokedAlice(int reason)
{
	pki_x509 *ca = issue("Root", nullptr);
	pki_x509 *alice = issue("alice", ca);
	issue("bob", ca);
	x509rev rev;
	rev.setReason(x509rev::crlreasons().value(reason));
	certs()->revoke(ctx, alice, rev);
}

void test_service_revoked_state::sameKeyRenewalReadsTheTable_data()
{
	QTest::addColumn<QString>("change");
	QTest::addColumn<QString>("alice");
	QTest::addColumn<QString>("bob");

	QTest::newRow("CA of the row as text")
		<< "UPDATE revocations SET caId='x' || caId"
		<< "database_damaged" << "database_damaged";
	QTest::newRow("serial in lower case")
		<< "UPDATE revocations SET serial=lower(serial)"
		<< "key_compromised" << "<renewed>";
	QTest::newRow("serial with leading zeros")
		<< "UPDATE revocations SET serial='00' || serial"
		<< "key_compromised" << "<renewed>";
	/* revoked by another program: this one still shows alice as valid */
	QTest::newRow("row written since the loading")
		<< QString() << "key_compromised" << "<renewed>";
}

void test_service_revoked_state::sameKeyRenewalReadsTheTable()
{
	QFETCH(QString, change);
	QFETCH(QString, alice);
	QFETCH(QString, bob);
	revokedAlice(1);
	if (!change.isEmpty())
		QVERIFY(sql(change));
	/* the object in memory says nothing */
	cert("alice")->setRevoked(x509rev());

	QCOMPARE(renewCode(cert("alice")), alice);
	QCOMPARE(renewCode(cert("bob")), bob);
	/* a new key does not use the compromised one */
	QCOMPARE(renewCode(cert("alice"), true), QString("<renewed>"));
}

void test_service_revoked_state::shownStateReadsTheSerialAsNumber()
{
	revokedAlice(1);
	QVERIFY(sql("UPDATE revocations SET serial=lower(serial)"));
	reopenDatabase();
	QVERIFY(cert("alice")->isRevoked());
	QCOMPARE(cert("alice")->getRevocation().getReasonBit(), 1);
	QVERIFY(!cert("bob")->isRevoked());
	QVERIFY(warning->takeNotices().filter("database_damaged").isEmpty());
}

void test_service_revoked_state::rowUnderAnotherGeneration_data()
{
	QTest::addColumn<bool>("orphan");

	QTest::newRow("issuer column names the generation without the row")
			<< false;
	QTest::newRow("issuer column empty") << true;
}

/* The CA is stored twice with one key; the revocation of alice stands under
 * the generation that her issuer column does not name */
void test_service_revoked_state::rowUnderAnotherGeneration()
{
	QFETCH(bool, orphan);
	revokedAlice(1);
	pki_x509 *old = cert("Root");
	issue("Root", nullptr, old->getRefKey());
	qlonglong alice = cert("alice")->getSqlItemId().toLongLong();
	QVERIFY(sql(QString("DELETE FROM revocations WHERE caId="
		"(SELECT issuer FROM certs WHERE item=%1)").arg(alice)));
	if (orphan)
		QVERIFY(sql(QString("UPDATE certs SET issuer=NULL "
			"WHERE item=%1").arg(alice)));
	reopenDatabase();
	QVERIFY(cert("alice")->isRevoked());
	QVERIFY(!cert("bob")->isRevoked());
	cert("alice")->setRevoked(x509rev());
	QCOMPARE(renewCode(cert("alice")), QString("key_compromised"));
}

void test_service_revoked_state::damagedRowIsWarnedAtTheOpening()
{
	revokedAlice(1);
	QVERIFY(sql("UPDATE revocations SET caId='x' || caId"));
	warning->takeNotices();
	reopenDatabase();
	QStringList warned = warning->takeNotices()
			.filter("[database_damaged]");
	QCOMPARE(warned.size(), 1);
	QVERIFY2(warned[0].contains("may be shown as not revoked"),
		qPrintable(warned[0]));
	/* a reload of the certificates does not repeat it */
	certs()->reloadContainer(QList<enum pki_type>() << x509);
	QVERIFY(warning->takeNotices().filter("database_damaged").isEmpty());
	/* certificates are still issued */
	QCOMPARE(issueCode("carol", cert("Root")), QString("<issued>"));
}

void test_service_revoked_state::noIndexFileWithADamagedRow()
{
	revokedAlice(1);
	QString file = dbFile + ".index", dir = dbFile + ".hierarchy";
	{
		QFile f(file);
		QVERIFY(f.open(QIODevice::WriteOnly));
		f.write("old");
	}
	QVERIFY(sql("UPDATE revocations SET caId='x' || caId"));
	auto code = [](const std::function<void()> &f) {
		try {
			f();
		} catch (serviceError &err) {
			return err.code;
		}
		return QString("<written>");
	};
	QCOMPARE(code([&]() { certs()->writeIndex(file, false); }),
		QString("database_damaged"));
	QCOMPARE(code([&]() { certs()->writeIndex(dir, true); }),
		QString("database_damaged"));
	QVERIFY(!QFile::exists(dir));
	QCOMPARE(code([&]() {
			ExportSpec spec;
			spec.items << cert("Root");
			spec.format = pki_export::by_id(16);
			spec.fileName = file;
			certs()->exportItems(ctx, spec);
		}), QString("database_damaged"));
	QCOMPARE(code([]() { JsonReport::index(); }),
		QString("database_damaged"));
	QCOMPARE(code([]() { JsonReport::hierarchy(); }),
		QString("database_damaged"));
	QFile f(file);
	QVERIFY(f.open(QIODevice::ReadOnly));
	QCOMPARE(f.readAll(), QByteArray("old"));
}

void test_service_revoked_state::uniquenessReadsTheSerialAsNumber_data()
{
	QTest::addColumn<QString>("change");
	QTest::addColumn<QString>("status");
	QTest::addColumn<QString>("code");

	QTest::newRow("serial in lower case")
		<< "UPDATE revocations SET serial=lower(serial)"
		<< "revoked" << "policy_not_unique";
	QTest::newRow("damaged row, revoked counts")
		<< "UPDATE revocations SET caId='x' || caId"
		<< "revoked" << "database_damaged";
	QTest::newRow("damaged row, revoked does not count")
		<< "UPDATE revocations SET caId='x' || caId"
		<< "expired" << "<issued>";
}

void test_service_revoked_state::uniquenessReadsTheSerialAsNumber()
{
	QFETCH(QString, change);
	QFETCH(QString, status);
	QFETCH(QString, code);
	pki_x509 *ca = issue("Root", nullptr);
	pki_x509 *alice = issue("alice", ca);
	certs()->revoke(ctx, alice, x509rev());
	QJsonObject doc = QJsonDocument::fromJson(QString(
		"{\"schema\":\"urn:bxc-pki:schema:policy:v1\",\"id\":\"one-key\","
		"\"description\":\"test\",\"uniqueness\":{\"fields\":"
		"[\"public_key\"],\"scope\":\"issuer\",\"status\":[\"%1\"]}}")
		.arg(status).toUtf8()).object();
	ProfileStore::create(ctx, "policy", doc);
	ProfileStore::assign(ctx, ca, "policy", "one-key");
	QVERIFY(sql(change));
	QCOMPARE(issueCode("mallory", ca, alice->getRefKey()), code);
}

XCA_SERVICE_TEST_MAIN(test_service_revoked_state)
#include "test_service_revoked_state.moc"
