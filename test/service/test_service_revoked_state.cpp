/* vi: set sw=4 ts=4:
 *
 * The revoked state is taken from the table revocations itself, and a row of
 * it that cannot be read is never taken for "not revoked": same-key renewal,
 * the state shown, index files and the uniqueness of a policy (BTD-372).
 */

#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QSqlError>
#include <QSqlQuery>

#include <openssl/evp.h>
#include <openssl/x509.h>

#include "lib/audit.h"
#include "lib/database_model.h"
#include "lib/db_key.h"
#include "lib/db_x509.h"
#include "lib/func_base.h"
#include "lib/issuer_state.h"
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
			pki_key *key = nullptr, bool ca = false);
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
	void damagedRowIsAMessageBoxInTheGui();
	void refreshLooksAtEveryGeneration_data();
	void refreshLooksAtEveryGeneration();
	void refreshReadsAGenerationThatDidNotLoad();
	void firstOfTwoRowsCounts();
	void everyCompromiseProtectsTheKey_data();
	void everyCompromiseProtectsTheKey();
	void noIndexFileWithADamagedRow();
	void uniquenessReadsTheSerialAsNumber_data();
	void uniquenessReadsTheSerialAsNumber();
};

pki_x509 *test_service_revoked_state::issue(const QString &cn,
		pki_x509 *signer, pki_key *key, bool ca)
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
	if (signer && !ca) {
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
	/* the text of the row goes to stderr and into a message box */
	QVERIFY(sql("UPDATE revocations SET caId='x' || caId, "
		"serial=char(10) || char(27) || '<b>&'"));
	warning->takeNotices();
	reopenDatabase();
	QStringList warned = warning->takeNotices()
			.filter("[database_damaged]");
	QCOMPARE(warned.size(), 1);
	QVERIFY2(warned[0].contains("may be shown as not revoked"),
		qPrintable(warned[0]));
	for (QChar c : { QChar('\n'), QChar(27), QChar('<'), QChar('&') })
		QVERIFY2(!warned[0].contains(c), qPrintable(warned[0]));
	/* a reload of the certificates does not repeat it */
	certs()->reloadContainer(QList<enum pki_type>() << x509);
	QVERIFY(warning->takeNotices().filter("database_damaged").isEmpty());
	/* certificates are still issued */
	QCOMPARE(issueCode("carol", cert("Root")), QString("<issued>"));
}

void test_service_revoked_state::damagedRowIsAMessageBoxInTheGui()
{
	revokedAlice(1);
	QVERIFY(sql("UPDATE revocations SET caId='x' || caId"));
	struct Gui {
		Gui() { is_gui_app = true; }
		~Gui() { is_gui_app = false; }
	} gui;
	warning->expectMessage("may be shown as not revoked");
	reopenDatabase();
}

void test_service_revoked_state::refreshLooksAtEveryGeneration_data()
{
	QTest::addColumn<bool>("heal");

	QTest::newRow("restored by the repair of the issuer") << true;
	QTest::newRow("added and released by hand") << false;
}

/* alice without issuer column: hers is no CA's child, but the state in memory
 * follows the table in the same session */
void test_service_revoked_state::refreshLooksAtEveryGeneration()
{
	QFETCH(bool, heal);
	revokedAlice(1);
	pki_x509 *old = cert("Root");
	issue("Root", nullptr, old->getRefKey());
	QString alice = cert("alice")->getSqlItemId().toString();
	QVERIFY(sql("UPDATE certs SET issuer=NULL WHERE item=" + alice));
	QVERIFY(sql("DELETE FROM revocations"));
	/* a changed set of CAs: the full repair */
	QVERIFY(sql("UPDATE settings SET value='' WHERE key_ LIKE "
			"'bxc_issuer%'"));
	reopenDatabase();
	QVERIFY(!cert("alice")->isRevoked());
	QVERIFY(!cert("alice")->getSigner());

	if (heal) {
		IssuerState::heal(ctx);
		QVERIFY(cert("alice")->isRevoked());
		QJsonArray entries = JsonReport::index()["items"].toArray();
		int revoked = 0;
		for (const QJsonValue &v : entries)
			if (v.toObject()["serial"] == JsonReport::serial(
					cert("alice")->getSerial()))
				revoked += v.toObject()["status"] == "revoked";
		QCOMPARE(revoked, 1);
		return;
	}
	x509rev rev;
	rev.setSerial(cert("alice")->getSerial());
	rev.setDate(a1time());
	auto replace = [this](const QList<x509rev> &list) {
		Transaction;
		TransThrow();
		IssuerState::replace(ctx, cert("Root"), list);
		IssuerState::refresh(cert("Root"));
		TransCommitThrow();
	};
	replace({ rev });
	QVERIFY(cert("alice")->isRevoked());
	replace({});
	QVERIFY(!cert("alice")->isRevoked());
}

/* alice under a second generation that does not load, and her row only
 * there: a change of the other rows of the issuer keeps her revoked */
void test_service_revoked_state::refreshReadsAGenerationThatDidNotLoad()
{
	revokedAlice(1);
	pki_x509 *old = cert("Root");
	QString g1 = old->getSqlItemId().toString();
	QString g2 = issue("Root", nullptr, old->getRefKey())->getSqlItemId()
			.toString();
	QString alice = cert("alice")->getSqlItemId().toString();
	QVERIFY(sql("UPDATE certs SET issuer=" + g2 + " WHERE item=" + alice));
	/* bob stays below the generation that loads */
	QString bob = cert("bob")->getSqlItemId().toString();
	QVERIFY(sql("UPDATE certs SET issuer=" + g1 + " WHERE item=" + bob));
	QVERIFY(sql("DELETE FROM revocations WHERE caId=" + g1));
	QVERIFY(sql("UPDATE certs SET cert='AAAA' WHERE item=" + g2));
	warning->expectMessage("cannot be read");
	reopenDatabase();
	QVERIFY(!cert("alice")->getSigner());
	QVERIFY(cert("alice")->isRevoked());

	certs()->revoke(ctx, cert("bob"), x509rev());
	QVERIFY(cert("alice")->isRevoked());
}

void test_service_revoked_state::firstOfTwoRowsCounts()
{
	revokedAlice(1);
	QVERIFY(sql("INSERT INTO revocations (caId, serial, date, invaldate, "
		"crlNo, reasonBit) SELECT caId, lower(serial), date, "
		"invaldate, crlNo, 6 FROM revocations"));
	reopenDatabase();
	QCOMPARE(cert("alice")->getRevocation().getReasonBit(), 1);
	/* and after a change of the rows of this issuer */
	certs()->revoke(ctx, cert("bob"), x509rev());
	QCOMPARE(cert("alice")->getRevocation().getReasonBit(), 1);
}

void test_service_revoked_state::everyCompromiseProtectsTheKey_data()
{
	QTest::addColumn<int>("reason");
	QTest::addColumn<QString>("code");

	QTest::newRow("keyCompromise") << 1 << "key_compromised";
	QTest::newRow("cACompromise") << 2 << "key_compromised";
	QTest::newRow("aACompromise") << 10 << "key_compromised";
	QTest::newRow("superseded") << 4 << "<renewed>";
}

/* a sub CA revoked for a compromise is not renewed with its key */
void test_service_revoked_state::everyCompromiseProtectsTheKey()
{
	QFETCH(int, reason);
	QFETCH(QString, code);
	pki_x509 *root = issue("Root", nullptr);
	pki_x509 *sub = issue("Sub", root, nullptr, true);
	x509rev rev;
	rev.setReason(x509rev::crlreasons().value(reason == 10 ? 9 : reason));
	certs()->revoke(ctx, sub, rev);
	QCOMPARE(sub->getRevocation().getReasonBit(), reason);

	QCOMPARE(renewCode(sub), code);
	QCOMPARE(renewCode(sub, true), QString("<renewed>"));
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
