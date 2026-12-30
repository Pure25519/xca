/* vi: set sw=4 ts=4:
 *
 * The checks of the CRL scheduler of xca-server (BTD-355), with a clock of the
 * test. They run on the thread of the test, which has the database open; the
 * jobs on the DB worker are in server_crl_scheduler.sh.
 */

#include <QElapsedTimer>
#include <QProcess>
#include <QProcessEnvironment>
#include <QTest>
#include <QTimeZone>

#include "lib/audit.h"
#include "lib/crl_policy.h"
#include "lib/database_model.h"
#include "lib/db_crl.h"
#include "lib/db_key.h"
#include "lib/db_x509.h"
#include "lib/exception.h"
#include "lib/issuance.h"
#include "lib/issuer_state.h"
#include "lib/pki_crl.h"
#include "lib/pki_evp.h"
#include "lib/pki_x509.h"
#include "lib/sql.h"

#include "ServiceTestCase.h"
#include "crl_scheduler.h"
#include "worker.h"

using namespace xcaserver;

class test_crl_scheduler : public ServiceTestCase
{
	Q_OBJECT

	const ServiceContext ctx{ ServiceContext::cli, "os:service-test" };
	QDateTime time{};
	DbWorker worker{ QString(), 1 };

	pki_x509 *newCa(const QString &cn, const QString &type =
						"EC:prime256v1");
	pki_crl *newCrl(pki_x509 *ca);
	/* one pass; the states by the name of the CA */
	QMap<QString, CrlScheduler::CaState> pass(CrlScheduler &s);
	static qint64 number(pki_x509 *ca);
	/* the crl.generate entries of the scheduler, as result:code */
	static QStringList entries();
	static void sql(const QString &statement);
	void ownPassword(pki_x509 *ca, enum pki_key::passType own);

  private slots:
	void init();
	void dueIsIssued_data();
	void dueIsIssued();
	void revokedIsIssued();
	void firstCrlIsNotIssued();
	void ownPasswordHoldsUpNobody();
	void keyGone();
	void damagedDatabase_data();
	void damagedDatabase();
	void clockJump();
	void deletedCa();
	void stopBeginsNoCrl();
	void renewedCa();
	void noDatabase();
};

void test_crl_scheduler::init()
{
	ServiceTestCase::init();
	time = CrlScheduler::systemTime();
}

pki_x509 *test_crl_scheduler::newCa(const QString &cn, const QString &type)
{
	try {
		IssuanceSpec spec;
		spec.name = cn;
		spec.subject.addEntryByNid(NID_commonName, cn);
		spec.key = Database.model<db_key>()->newKey(ctx,
				keyjob(type), cn + " key");
		spec.notBefore = a1time(time.addDays(-1));
		spec.notAfter = a1time(time.addDays(3650));
		spec.hashAlgo = digest(NID_sha256);
		spec.extensions.basicCA = ExtensionSpec::bc_ca;
		spec.extensions.subjectKeyId = true;
		spec.extensions.keyUsage << "keyCertSign" << "cRLSign";
		return Database.model<db_x509>()->newCert(ctx, spec);
	} catch (errorEx &err) {
		qWarning() << "newCert failed:" << err.getString();
		return nullptr;
	}
}

pki_crl *test_crl_scheduler::newCrl(pki_x509 *ca)
{
	return Database.model<db_crl>()->newCrl(ctx,
			CrlPolicy::of(ca).job(ca, time, "command"));
}

QMap<QString, CrlScheduler::CaState> test_crl_scheduler::pass(CrlScheduler &s)
{
	for (qint64 item : s.issuers())
		s.check(item);
	QMap<QString, CrlScheduler::CaState> byName;
	const QMap<qint64, CrlScheduler::CaState> states = s.caStates();
	for (qint64 item : states.keys())
		byName[Store.find(quint64(item))->getIntName()] = states[item];
	return byName;
}

qint64 test_crl_scheduler::number(pki_x509 *ca)
{
	return ca->getCrlNumber().toDec().toLongLong();
}

QStringList test_crl_scheduler::entries()
{
	QStringList l;
	for (const AuditEntry &e : AuditLog::entries())
		if (e.action == AuditLog::actionCrlGenerate &&
		    e.channel == "rest")
			l << e.result + ":" + e.errorCode;
	return l;
}

void test_crl_scheduler::sql(const QString &statement)
{
	QSqlQuery q;
	QVERIFY2(q.exec(statement), CCHAR(q.lastError().text()));
}

void test_crl_scheduler::ownPassword(pki_x509 *ca, enum pki_key::passType own)
{
	db_key *keys = Database.model<db_key>();
	pwdialog->expect("BTD355-own-pass");
	keys->setOwnPass(keys->index(ca->getRefKey()), own);
	QCOMPARE(ca->getRefKey()->getOwnPass(), own);
}

void test_crl_scheduler::dueIsIssued_data()
{
	QTest::addColumn<QString>("type");
	QTest::newRow("EC") << "EC:prime256v1";
	QTest::newRow("without digest") << "ED25519";
}

/* P7D, re-issued after a third: due after 56 hours */
void test_crl_scheduler::dueIsIssued()
{
	QFETCH(QString, type);
	pki_x509 *ca = newCa("CA", type);
	QVERIFY(ca && newCrl(ca));
	const qint64 first = number(ca);
	CrlScheduler s(worker, 600, [this]() { return time; });

	time = time.addSecs(55 * 3600);
	QCOMPARE(pass(s)["CA"].code, QString());
	QCOMPARE(number(ca), first);

	time = time.addSecs(2 * 3600);
	CrlScheduler::CaState state = pass(s)["CA"];
	QCOMPARE(state.code, QString());
	QVERIFY(state.issueSeconds.has_value());
	QCOMPARE(number(ca), first + 1);
	pki_crl *crl = CrlPolicy::latestCrl(ca);
	QCOMPARE(QDateTime(crl->getLastUpdate()), time);
	QCOMPARE(QDateTime(crl->getNextUpdate()), time.addDays(7));
	QCOMPARE(state.nextUpdate.value(), time.addDays(7).toSecsSinceEpoch());
	QCOMPARE(entries(), QStringList{ "success:" });
	QCOMPARE(AuditLog::entries().last().params["trigger"].toString(),
		QString("reissue_due"));

	pass(s);
	QCOMPARE(number(ca), first + 1);
	QVERIFY(!s.attention());
	QVERIFY(AuditLog::verify().ok());
}

/* What was revoked after a check is in the CRL of the next one */
void test_crl_scheduler::revokedIsIssued()
{
	pki_x509 *ca = newCa("CA");
	QVERIFY(ca && newCrl(ca));
	CrlScheduler s(worker, 600, [this]() { return time; });
	pass(s);
	QCOMPARE(entries(), QStringList());
	x509rev rev;
	rev.setSerial(a1int(0x4711L));
	rev.setDate(a1time(time));
	Database.model<db_x509>()->setRevocations(ctx, ca, { rev });
	pass(s);
	QCOMPARE(entries(), QStringList{ "success:" });
	QCOMPARE(CrlPolicy::latestCrl(ca)->numRev(), 1);
	QCOMPARE(AuditLog::entries().last().params["trigger"].toString(),
		QString("incomplete"));
}

void test_crl_scheduler::firstCrlIsNotIssued()
{
	pki_x509 *ca = newCa("CA");
	QVERIFY(ca);
	CrlScheduler s(worker, 600, [this]() { return time; });
	CrlScheduler::CaState state = pass(s)["CA"];
	QCOMPARE(state.code, QString("crl_missing"));
	QVERIFY(!state.nextUpdate.has_value());
	QVERIFY(!CrlPolicy::latestCrl(ca));
	QCOMPARE(entries(), QStringList());
	QVERIFY(!s.attention());
}

/* A key with a password of its own: the server cannot ask for it. One entry
 * for the cause, also after a restart; the other CA gets its CRL */
void test_crl_scheduler::ownPasswordHoldsUpNobody()
{
	pki_x509 *locked = newCa("Locked CA");
	QVERIFY(locked && newCrl(locked));
	time = time.addSecs(60);
	pki_x509 *other = newCa("Other CA");
	QVERIFY(other && newCrl(other));
	const qint64 before = number(locked), first = number(other);
	ownPassword(locked, pki_key::ptPrivate);
	if (QTest::currentTestFailed())
		return;

	time = time.addDays(3);
	CrlScheduler s(worker, 600, [this]() { return time; });
	QCOMPARE(s.issuers().first(), locked->getSqlItemId().toLongLong());
	pwdialog->expect("", pw_cancel);
	QMap<QString, CrlScheduler::CaState> states = pass(s);
	const QString code = states["Locked CA"].code;
	QVERIFY(!code.isEmpty());
	QCOMPARE(states["Other CA"].code, QString());
	QCOMPARE(number(locked), before);
	QCOMPARE(number(other), first + 1);
	QVERIFY(s.attention());
	const QStringList once{ "failure:" + code, "success:" };
	QCOMPARE(entries(), once);
	const AuditEntry entry = AuditLog::entries().at(
					AuditLog::entries().size() - 2);
	QCOMPARE(entry.params["ca_id"].toLongLong(),
		locked->getSqlItemId().toLongLong());
	QCOMPARE(entry.params["trigger"].toString(), QString("reissue_due"));

	pwdialog->expect("", pw_cancel);
	pass(s);
	CrlScheduler restarted(worker, 600, [this]() { return time; });
	pwdialog->expect("", pw_cancel);
	QCOMPARE(pass(restarted)["Locked CA"].code, code);
	QVERIFY(restarted.attention());
	QCOMPARE(entries(), once);

	/* solved, and there again: that is another failure */
	ownPassword(locked, pki_key::ptCommon);
	QCOMPARE(pass(s)["Locked CA"].code, QString());
	QVERIFY(!s.attention());
	QCOMPARE(number(locked), before + 1);
	ownPassword(locked, pki_key::ptPrivate);
	time = time.addDays(3);
	pwdialog->expect("", pw_cancel);
	pass(s);
	QCOMPARE(entries().count("failure:" + code), 2);
	QVERIFY(AuditLog::verify().ok());
}

/* It signs nothing any more: no failure (crl --if-due skips it, too) */
void test_crl_scheduler::keyGone()
{
	pki_x509 *ca = newCa("CA");
	QVERIFY(ca && newCrl(ca));
	Database.model<db_key>()->deleteItems(ctx, { ca->getRefKey() });
	time = time.addDays(3);
	CrlScheduler s(worker, 600, [this]() { return time; });
	QCOMPARE(pass(s)["CA"].code, QString());
	QVERIFY(!s.attention());
	QCOMPARE(entries(), QStringList());
}

void test_crl_scheduler::damagedDatabase_data()
{
	QTest::addColumn<QString>("statement");
	QTest::addColumn<QString>("code");
	QTest::addColumn<bool>("every");
	/* only the CA with the lower item id */
	QTest::newRow("settings") << "UPDATE settings SET value='{' WHERE key_ "
		"IN (SELECT MIN(key_) FROM settings WHERE key_ LIKE 'crlset_%')"
		<< "crl_settings_invalid" << false;
	QTest::newRow("revocation") << "INSERT INTO revocations (caId, serial, "
		"date, invaldate, crlNo, reasonBit) VALUES (1, 'no hex', "
		"'20260101000000Z', '', 0, 0)" << "database_damaged" << true;
}

/* Nothing is issued while the database is damaged, and one entry for each CA
 * says so */
void test_crl_scheduler::damagedDatabase()
{
	QFETCH(QString, statement);
	QFETCH(QString, code);
	QFETCH(bool, every);
	QList<pki_x509 *> cas{ newCa("A"), newCa("B") };
	for (pki_x509 *ca : cas) {
		QVERIFY(ca);
		CrlPolicy().store(ctx, ca);
		QVERIFY(newCrl(ca));
	}
	const qint64 crls = Store.getAll<pki_crl>().size();
	sql(statement);
	time = time.addDays(3);
	CrlScheduler s(worker, 600, [this]() { return time; });
	for (int i = 0; i < 3; i++) {
		QStringList codes;
		for (const CrlScheduler::CaState &c : pass(s))
			codes << c.code;
		QCOMPARE(codes.count(code), every ? 2 : 1);
	}
	QVERIFY(s.attention());
	QCOMPARE(Store.getAll<pki_crl>().size(), every ? crls : crls + 1);
	QCOMPARE(entries().count("failure:" + code), every ? 2 : 1);
	QCOMPARE(entries().count("success:"), every ? 0 : 1);
}

/* The clock ran years ahead for a while: the CRL of then is no reason to issue
 * one dated before it. The way out of server/README.md ends that */
void test_crl_scheduler::clockJump()
{
	pki_x509 *ca = newCa("CA");
	QVERIFY(ca && newCrl(ca));
	const QDateTime right = time;
	CrlScheduler s(worker, 600, [this]() { return time; });
	time = right.addYears(3);
	QCOMPARE(pass(s)["CA"].code, QString());
	const qint64 ahead = number(ca);

	time = right.addSecs(600);
	QCOMPARE(pass(s)["CA"].code, QString("clock_behind"));
	QCOMPARE(pass(s)["CA"].code, QString("clock_behind"));
	QVERIFY(s.attention());
	QCOMPARE(number(ca), ahead);
	QCOMPARE(entries(), (QStringList{ "success:",
					"failure:clock_behind" }));

	/* the server is stopped for it: the database belongs to the command */
	Database.close();
	QProcess crl;
	QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
	env.insert("BTD355_PW", dbPassword);
	crl.setProcessEnvironment(env);
	crl.start(BXC_PKI, { "crl", "--db", dbFile, "--password",
		"env:BTD355_PW", "--ca", "CA", "--this-update",
		right.toString(Qt::ISODate), "--allow-stale-crl" });
	QVERIFY(crl.waitForFinished(60000));
	QVERIFY2(crl.exitCode() == 0, crl.readAllStandardError());
	reopenDatabase();
	ca = static_cast<pki_x509 *>(
			Database.model<db_x509>()->getByName("CA"));
	QVERIFY(ca);
	QCOMPARE(pass(s)["CA"].code, QString());
	QVERIFY(!s.attention());
	QCOMPARE(number(ca), ahead + 1);
	time = time.addDays(3);
	pass(s);
	QCOMPARE(number(ca), ahead + 2);

	/* in order for a while, then the same cause again: another entry */
	time = right;
	pass(s);
	pass(s);
	time = right.addDays(3).addSecs(600);
	QCOMPARE(pass(s)["CA"].code, QString());
	time = right;
	pass(s);
	QCOMPARE(entries().count("failure:clock_behind"), 3);
}

/* Deleted between the list and its check, and gone from the state then */
void test_crl_scheduler::deletedCa()
{
	pki_x509 *ca = newCa("CA");
	QVERIFY(ca);
	CrlScheduler s(worker, 600, [this]() { return time; });
	pass(s);
	const QList<qint64> items = s.issuers();
	Database.model<db_x509>()->deleteItems(ctx, { ca });
	for (qint64 item : items)
		s.check(item);
	QCOMPARE(s.issuers(), QList<qint64>());
	QVERIFY(s.caStates().isEmpty());
}

/* A check that was queued when the stop came issues nothing */
void test_crl_scheduler::stopBeginsNoCrl()
{
	pki_x509 *ca = newCa("CA");
	QVERIFY(ca && newCrl(ca));
	const qint64 first = number(ca);
	time = time.addDays(3);
	CrlScheduler s(worker, 600, [this]() { return time; });
	const QList<qint64> items = s.issuers();
	QCOMPARE(items.size(), 1);
	s.requestStop();
	s.check(items[0]);
	QCOMPARE(number(ca), first);
	QCOMPARE(entries(), QStringList());
	CrlScheduler other(worker, 600, [this]() { return time; });
	other.check(items[0]);
	QCOMPARE(number(ca), first + 1);
}

/* Both generations are one issuer with one state, by the older one */
void test_crl_scheduler::renewedCa()
{
	pki_x509 *ca = newCa("CA");
	QVERIFY(ca && newCrl(ca));
	RenewalSpec spec;
	spec.predecessor = ca;
	spec.notBefore = a1time(time);
	spec.notAfter = a1time(time.addDays(4000));
	spec.hashAlgo = digest(NID_sha256);
	pki_x509 *renewed = Database.model<db_x509>()->renew(ctx, { spec })[0];
	QVERIFY(renewed);
	CrlScheduler s(worker, 600, [this]() { return time; });
	const QList<qint64> one{ ca->getSqlItemId().toLongLong() };
	QCOMPARE(s.issuers(), one);
	time = time.addDays(3);
	/* each CRL adds an item to the store and may change its order */
	for (int i = 0; i < 20; i++) {
		pass(s);
		QCOMPARE(s.issuers(), one);
		QCOMPARE(s.caStates().size(), 1);
		time = time.addDays(3);
	}
	QCOMPARE(entries().count("success:"), 20);
	QCOMPARE(entries().size(), 20);
}

/* A check that cannot look at the CAs is no good one; a stop does not wait for
 * the interval */
void test_crl_scheduler::noDatabase()
{
	Database.close();
	DbWorker db("env:NONE", 1);
	db.start();
	CrlScheduler s(db, 3600);
	s.start();
	QTRY_VERIFY(s.attention());
	QVERIFY(!s.checkAge().has_value());
	QElapsedTimer t;
	t.start();
	s.stop();
	QVERIFY(t.elapsed() < 5000);
	db.shutdown([]() { return QJsonObject(); });
}

XCA_SERVICE_TEST_MAIN(test_crl_scheduler)
#include "test_crl_scheduler.moc"
