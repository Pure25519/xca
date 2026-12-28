/* vi: set sw=4 ts=4:
 *
 * Storage of the enrollment aliases and registrations (BTD-356): the tables
 * of bxc_schema 7 and their migration, the encrypted secrets, which row a
 * login finds, and what a changed row, a changed password and a deleted
 * certificate do to them.
 */

#include <QCryptographicHash>
#include <QDir>
#include <QFileInfo>
#include <QSqlError>
#include <QSqlQuery>
#include <QSqlRecord>

#include <openssl/obj_mac.h>

#include "lib/audit.h"
#include "lib/database_model.h"
#include "lib/db_key.h"
#include "lib/db_x509.h"
#include "lib/enrollment.h"
#include "lib/exception.h"
#include "lib/issuance.h"
#include "lib/key_context.h"
#include "lib/pki_evp.h"
#include "lib/pki_x509.h"

#include "ServiceTestCase.h"

static const char secretA[] = "Correct-Horse-0001";
static const char secretB[] = "Battery-Staple-0002";

class test_service_enrollment : public ServiceTestCase
{
	Q_OBJECT

	const ServiceContext ctx{ ServiceContext::cli, "os:service-test" };

	static QString exec(const QString &statement)
	{
		QSqlQuery q(QSqlDatabase::database());
		return q.exec(statement) ? QString() : q.lastError().text();
	}
	static QString value(const QString &statement)
	{
		QSqlQuery q(QSqlDatabase::database());
		if (!q.exec(statement) || !q.next())
			return "<error>";
		return q.isNull(0) ? "<null>" : q.value(0).toString();
	}
	template <class F> static QString code(F f)
	{
		try {
			f();
			return QString();
		} catch (serviceError &e) {
			return e.code;
		}
	}
	static Enrollment::Registration reg(const QString &name,
			const char *document = "{\"uri\":\"urn:a\"}")
	{
		Enrollment::Registration r;
		r.protocol = "est";
		r.label = "opcua";
		r.name = name;
		r.document = document;
		return r;
	}
	/* with its alias */
	qint64 add(const Enrollment::Registration &r, const Passwd &secret,
			int minimum = Enrollment::secretLength) const
	{
		bool known = false;
		for (const Enrollment::Alias &a : Enrollment::aliases())
			known |= a.protocol == r.protocol && a.label == r.label;
		if (!known) {
			Enrollment::Alias a;
			a.protocol = r.protocol;
			a.label = r.label;
			a.document = "{}";
			Enrollment::store(ctx, a);
		}
		return Enrollment::add(ctx, r, secret, minimum);
	}
	/* ids of the rows a login gets */
	static QList<qint64> login(const QString &name, const char *secret,
			QList<qint64> *unreadable = nullptr,
			const char *label = "opcua")
	{
		QList<qint64> ids;
		for (const Enrollment::Registration &r : Enrollment::candidates(
				"est", label, name, Passwd(secret), unreadable))
			ids << r.id;
		return ids;
	}
	QString loadDump(const QString &name);
	int backups() const
	{
		return QFileInfo(dbFile).dir().entryList(QStringList()
			<< QFileInfo(dbFile).fileName() + ".bak-*").size();
	}
	static QStringList userRows();

  private slots:
	void migration_data();
	void migration();
	void migrationStopsInTheMiddle();
	void aliases();
	void aliasRefused();
	void aliasThatStaysEnabledIsAnError();
	void textChangedByTheDatabase();
	void noNameFindsNothing();
	void loginFindsItsRows();
	void unknownLooksLikeWrong();
	void secretsAreNotReadable();
	void secretLength_data();
	void secretLength();
	void names();
	void changedRowIsNeverUsed_data();
	void changedRowIsNeverUsed();
	void swappedSecret();
	void update();
	void retireUnreadable();
	void expired();
	void newestSecretForTheMac();
	void passwordChange();
	void passwordChangeRolledBack();
	void passwordChangeByAnotherProgram();
	void writerAfterARefusedLogin();
	void keyMissing();
	void keyIsWiped();
	void deletedCertificateKeepsItsRow();
	void auditEntries();
	void compareSecrets();
	void repairWithItsSecret();
	void replaceLostKey();
	void givenCreation();
	void removedAlias();
	void broadPatternIsAudited();
};

/* Replaces service.xdb with a dump (data/README.md) */
QString test_service_enrollment::loadDump(const QString &name)
{
	QString error;
	Database.close();
	if (!QFile::remove(dbFile))
		return "not removed";
	{
		QFile dump(QString(SERVICE_TEST_DATA "/") + name);
		QSqlDatabase db = QSqlDatabase::addDatabase("QSQLITE", "fixture");
		db.setDatabaseName(dbFile);
		if (!dump.open(QIODevice::ReadOnly) || !db.open())
			error = "not opened";
		QSqlQuery q(db);
		QString statement;
		while (error.isEmpty() && !dump.atEnd()) {
			statement += QString::fromUtf8(dump.readLine());
			if (!statement.trimmed().endsWith(';'))
				continue;
			if (!q.exec(statement))
				error = q.lastError().text();
			statement.clear();
		}
	}
	QSqlDatabase::removeDatabase("fixture");
	return error;
}

/* Every row of every table except the settings and the tables a migration
 * makes or fills */
QStringList test_service_enrollment::userRows()
{
	QStringList out;
	QSqlQuery t(QSqlDatabase::database()), q(QSqlDatabase::database());
	t.exec("SELECT name FROM sqlite_master WHERE type='table' AND name NOT "
		"IN ('settings', 'saved_queries', 'cert_index', 'cert_san') AND "
		"name NOT LIKE 'enroll%' AND name NOT LIKE 'sqlite%'");
	while (t.next()) {
		q.exec("SELECT * FROM " + t.value(0).toString());
		while (q.next()) {
			QStringList cols(t.value(0).toString());
			for (int i = 0; i < q.record().count(); i++)
				cols << q.value(i).toString();
			out << cols.join("|");
		}
	}
	out.sort();
	return out;
}

void test_service_enrollment::migration_data()
{
	QTest::addColumn<QString>("dump");
	QTest::newRow("5") << "schema8-bxc5.sql";
	QTest::newRow("6") << "schema8-bxc6.sql";
}

void test_service_enrollment::migration()
{
	QFETCH(QString, dump);
	QCOMPARE(loadDump(dump), QString());
	QStringList before;
	{
		QSqlDatabase db = QSqlDatabase::addDatabase("QSQLITE");
		db.setDatabaseName(dbFile);
		QVERIFY(db.open());
		before = userRows();
		db.close();
	}
	QSqlDatabase::removeDatabase(QSqlDatabase::defaultConnection);
	QVERIFY(before.size() > 5);
	int copies = backups();
	openDatabase();
	QCOMPARE(value("SELECT value FROM settings WHERE key_='bxc_schema'"),
		QString("7"));
	QCOMPARE(backups(), copies + 1);
	QCOMPARE(userRows(), before);
	for (const char *t : { "enroll_aliases", "enroll_registrations",
			"enroll_issued", "enroll_keys" })
		QCOMPARE(value(QString("SELECT count(*) FROM %1").arg(t)),
			QString("0"));
	QCOMPARE(value("SELECT count(*) FROM sqlite_master WHERE type='index' "
		"AND name LIKE 'i_enroll_%'"), QString("5"));
	/* the second open has nothing to do */
	qint64 id = add(reg("device"), Passwd(secretA));
	reopenDatabase();
	QCOMPARE(backups(), copies + 1);
	QCOMPARE(login("device", secretA), QList<qint64>() << id);
	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
}

/* The last statements fail: nothing of the step stays, and the next open
 * does all of it */
void test_service_enrollment::migrationStopsInTheMiddle()
{
	QCOMPARE(loadDump("schema8-bxc6.sql"), QString());
	auto file = [&](const QString &statement) {
		QString result;
		{
			QSqlDatabase db = QSqlDatabase::addDatabase("QSQLITE",
					"fixture");
			db.setDatabaseName(dbFile);
			db.open();
			QSqlQuery q(db);
			result = !q.exec(statement) ? q.lastError().text() :
				q.next() ? q.value(0).toString() : QString();
		}
		QSqlDatabase::removeDatabase("fixture");
		return result;
	};
	QCOMPARE(file("CREATE TABLE i_enroll_issued_message (a INTEGER)"),
		QString());
	bool failed = false;
	pwdialog->expect(dbPassword);
	try {
		Database.open(dbFile);
	} catch (errorEx &) {
		failed = true;
	}
	QVERIFY(failed);
	Database.close();
	QCOMPARE(file("SELECT value FROM settings WHERE key_='bxc_schema'"),
		QString("6"));
	QCOMPARE(file("SELECT count(*) FROM sqlite_master WHERE name LIKE "
		"'enroll%'"), QString("0"));
	QCOMPARE(file("DROP TABLE i_enroll_issued_message"), QString());
	openDatabase();
	QCOMPARE(value("SELECT value FROM settings WHERE key_='bxc_schema'"),
		QString("7"));
	QVERIFY(Enrollment::aliases().isEmpty());
}

void test_service_enrollment::aliases()
{
	Enrollment::Alias a;
	a.protocol = "est";
	a.label = "opcua";
	a.document = "{\"ca\":\"M\xc3\xbcller\"}";
	Enrollment::store(ctx, a);
	a.protocol = "cmp";
	Enrollment::store(ctx, a);
	QList<Enrollment::Alias> all = Enrollment::aliases();
	QCOMPARE(all.size(), 2);
	QCOMPARE(all[0].protocol, QString("cmp"));
	QCOMPARE(all[1].document, a.document);
	QVERIFY(all[1].enabled);
	QVERIFY(all[1].created.endsWith("Z"));
	QString created = all[0].created;
	a.enabled = false;
	a.document = "{}";
	Enrollment::store(ctx, a);
	reopenDatabase();
	all = Enrollment::aliases();
	QCOMPARE(all.size(), 2);
	QVERIFY(!all[0].enabled);
	QCOMPARE(all[0].document, QByteArray("{}"));
	QCOMPARE(all[0].created, created);
	QVERIFY(all[1].enabled);
}

void test_service_enrollment::aliasRefused()
{
	Enrollment::Alias a;
	a.document = "{}";
	for (const auto &p : { qMakePair("scep", QString("x")),
			qMakePair("est", QString()),
			qMakePair("est", QString("x ")),
			qMakePair("est", QString(65, 'x')) }) {
		a.protocol = p.first;
		a.label = p.second;
		QCOMPARE(code([&]() { Enrollment::store(ctx, a); }),
			QString("invalid_enrollment"));
	}
	a.label = "x";
	for (const char *document : { "\xff", "\xef\xbb\xbf{}" }) {
		a.document = document;
		QCOMPARE(code([&]() { Enrollment::store(ctx, a); }),
			QString("invalid_enrollment"));
	}
	QVERIFY(Enrollment::aliases().isEmpty());
	/* one key in MariaDB */
	a.document = "{}";
	Enrollment::store(ctx, a);
	a.label = "X";
	QCOMPARE(code([&]() { Enrollment::store(ctx, a); }),
		QString("invalid_enrollment"));
	a.protocol = "cmp";
	Enrollment::store(ctx, a);
	QCOMPARE(Enrollment::aliases().size(), 2);
	/* a registration needs its alias */
	Enrollment::Registration r = reg("idial");
	QCOMPARE(code([&]() { Enrollment::add(ctx, r, Passwd(secretA)); }),
		QString("invalid_enrollment"));
	QCOMPARE(value("SELECT count(*) FROM enroll_keys"), QString("0"));
}

void test_service_enrollment::aliasThatStaysEnabledIsAnError()
{
	Enrollment::Alias a;
	a.protocol = "est";
	a.label = "opcua";
	a.document = "{}";
	Enrollment::store(ctx, a);
	QCOMPARE(exec("CREATE TRIGGER lost AFTER UPDATE ON enroll_aliases BEGIN "
		"UPDATE enroll_aliases SET enabled=1; END"), QString());
	a.enabled = false;
	QCOMPARE(code([&]() { Enrollment::store(ctx, a); }),
		QString("invalid_enrollment"));
	QCOMPARE(exec("DROP TRIGGER lost"), QString());
	Enrollment::store(ctx, a);
	QVERIFY(!Enrollment::aliases()[0].enabled);
}

/* As a database that is not UTF-8 does it */
void test_service_enrollment::textChangedByTheDatabase()
{
	add(reg("idial"), Passwd(secretA));
	QCOMPARE(exec("CREATE TRIGGER lossy AFTER INSERT ON "
		"enroll_registrations BEGIN UPDATE enroll_registrations SET "
		"name=replace(name, char(321), '?') WHERE id=NEW.id; END"),
		QString());
	QCOMPARE(code([&]() { add(reg(QString(QChar(321)) + "ukasz"),
		Passwd(secretA)); }), QString("invalid_enrollment"));
	QCOMPARE(Enrollment::registrations("est", "opcua").size(), 1);
	add(reg("Lukasz"), Passwd(secretA));
	QCOMPARE(exec("CREATE TRIGGER lossy2 AFTER UPDATE ON "
		"enroll_registrations BEGIN UPDATE enroll_registrations SET "
		"document='?' WHERE id=NEW.id; END"), QString());
	Enrollment::Registration r = reg("idial", "{\"a\":1}");
	r.id = 1;
	QCOMPARE(code([&]() { Enrollment::update(ctx, r); }),
		QString("invalid_enrollment"));
	QCOMPARE(login("idial", secretA), QList<qint64>() << 1);
}

/* A message without a name must not find the rows of every name */
void test_service_enrollment::noNameFindsNothing()
{
	Enrollment::Registration r = reg("idial");
	r.id = add(r, Passwd(secretA));
	for (const QString &name : { QString(), QString("") }) {
		QList<qint64> unreadable;
		QCOMPARE(login(name, secretA, &unreadable), QList<qint64>());
		QVERIFY(!Enrollment::secretFor("est", "opcua", name, &unreadable));
		QVERIFY(unreadable.isEmpty());
		r.name = name;
		QCOMPARE(code([&]() { Enrollment::update(ctx, r); }),
			QString("invalid_enrollment"));
	}
	QCOMPARE(login("idial", secretA), QList<qint64>() << r.id);
}

void test_service_enrollment::loginFindsItsRows()
{
	/* one name for two devices, and the same name elsewhere */
	qint64 first = add(reg("idial"), Passwd(secretA));
	qint64 second = add(reg("idial", "{\"uri\":\"urn:b\"}"),
		Passwd(secretA));
	qint64 other = add(reg("idial"), Passwd(secretB));
	Enrollment::Registration r = reg("idial");
	r.label = "web";
	qint64 web = add(r, Passwd(secretA));
	QCOMPARE(QList<qint64>() << first << second << other << web,
		QList<qint64>() << 1 << 2 << 3 << 4);
	QCOMPARE(login("idial", secretA), QList<qint64>() << first << second);
	QCOMPARE(login("idial", secretB), QList<qint64>() << other);
	QCOMPARE(login("idial", secretA, nullptr, "web"), QList<qint64>() << web);
	reopenDatabase();
	QCOMPARE(login("idial", secretA), QList<qint64>() << first << second);
	QList<Enrollment::Registration> found = Enrollment::candidates("est",
		"opcua", "idial", Passwd(secretB));
	QCOMPARE(found.size(), 1);
	QCOMPARE(found[0].document, QByteArray("{\"uri\":\"urn:a\"}"));
	QCOMPARE(found[0].uses, 0LL);
	QVERIFY(found[0].created.endsWith("Z"));
	QCOMPARE(Enrollment::registrations("est", "opcua").size(), 3);
}

void test_service_enrollment::unknownLooksLikeWrong()
{
	/* also without any registration */
	QCOMPARE(login("idial", secretA), QList<qint64>());
	qint64 id = add(reg("idial"), Passwd(secretA));
	int entries = AuditLog::entries().size();
	QCOMPARE(login("nobody", secretA), QList<qint64>());
	QCOMPARE(login("idial", secretB), QList<qint64>());
	QCOMPARE(login("idial", ""), QList<qint64>());
	QCOMPARE(login("idial", "Correct-Horse-000"), QList<qint64>());
	QCOMPARE(login("IDIAL", secretA), QList<qint64>());
	QCOMPARE(login("idial ", secretA), QList<qint64>());
	/* a row that does not decrypt: the same answer */
	QCOMPARE(exec("UPDATE enroll_registrations SET document='{}'"), QString());
	QList<qint64> unreadable;
	QCOMPARE(login("idial", secretA, &unreadable), QList<qint64>());
	QCOMPARE(unreadable, QList<qint64>() << id);
	/* the caller writes the entry of a refused login */
	QCOMPARE(AuditLog::entries().size(), entries);
}

/* Neither the file nor the audit log holds a secret, nor a hash of it */
void test_service_enrollment::secretsAreNotReadable()
{
	add(reg("idial"), Passwd(secretA));
	add(reg("idial"), Passwd(secretA));
	QVERIFY(value("SELECT secret FROM enroll_registrations WHERE id=1") !=
		value("SELECT secret FROM enroll_registrations WHERE id=2"));
	QByteArray secret(secretA);
	QByteArray hash = QCryptographicHash::hash(secret,
		QCryptographicHash::Sha256);
	QByteArray log = AuditLog::exportJsonLines(ctx);
	Database.close();
	QFile f(dbFile);
	QVERIFY(f.open(QIODevice::ReadOnly));
	QByteArray all = f.readAll() + log;
	for (const QByteArray &form : { secret, secret.toBase64(),
			secret.toHex(), hash, hash.toHex(), hash.toBase64() })
		QVERIFY2(!all.contains(form), form.constData());
	openDatabase();
}

void test_service_enrollment::secretLength_data()
{
	QTest::addColumn<QByteArray>("secret");
	QTest::addColumn<int>("minimum");
	QTest::addColumn<QString>("error");
	const QString shorter = "registration_secret_too_short";
	QTest::newRow("16") << QByteArray(16, 'a') << 16 << QString();
	QTest::newRow("15") << QByteArray(15, 'a') << 16 << shorter;
	QTest::newRow("12 of 12") << QByteArray(12, 'a') << 12 << QString();
	QTest::newRow("11 of 12") << QByteArray(11, 'a') << 12 << shorter;
	QTest::newRow("never below 12") << QByteArray(11, 'a') << 1 << shorter;
	QTest::newRow("empty") << QByteArray() << 16 << shorter;
	/* two and four bytes for each character */
	QTest::newRow("15 umlauts") << QByteArray("\xc3\xbc").repeated(15)
		<< 16 << shorter;
	QTest::newRow("16 umlauts") << QByteArray("\xc3\xbc").repeated(16)
		<< 16 << QString();
	QTest::newRow("15 outside the BMP") <<
		QByteArray("\xf0\x9f\x94\x91").repeated(15) << 16 << shorter;
	QTest::newRow("16 outside the BMP") <<
		QByteArray("\xf0\x9f\x94\x91").repeated(16) << 16 << QString();
	QTest::newRow("no UTF-8") << QByteArray(20, '\xfc') << 16
		<< "registration_secret_invalid";
	QTest::newRow("half a character at the end") <<
		QByteArray(20, 'a') + '\xc3' << 16 << "registration_secret_invalid";
}

void test_service_enrollment::secretLength()
{
	QFETCH(QByteArray, secret);
	QFETCH(int, minimum);
	QFETCH(QString, error);
	QCOMPARE(code([&]() {
		Enrollment::checkSecret(Passwd(secret), minimum); }), error);
	QCOMPARE(code([&]() { add(reg("idial"), Passwd(secret), minimum); }),
		error);
	QCOMPARE(Enrollment::registrations("est", "opcua").isEmpty(),
		!error.isEmpty());
	/* without a word about it the higher one */
	if (minimum == 12)
		QCOMPARE(code([&]() { add(reg("idial"), Passwd(secret)); }),
			QString("registration_secret_too_short"));
}

void test_service_enrollment::names()
{
	/* 255 bytes, 256 bytes in 128 characters */
	QString fits = QString(QChar(0xfc)).repeated(127) + "a";
	QString longer = QString(QChar(0xfc)).repeated(128);
	QCOMPARE(fits.toUtf8().size(), 255);
	qint64 id = add(reg(fits), Passwd(secretA));
	QCOMPARE(login(fits, secretA), QList<qint64>() << id);
	for (const QString &name : { longer, QString(),
			QString(QChar(0xd800)) })
		QCOMPARE(code([&]() { add(reg(name),
			Passwd(secretA)); }), QString("invalid_enrollment"));
	QCOMPARE(Enrollment::registrations("est", "opcua").size(), 1);
}

/* Somebody writes the file without the password: the second of two rows of
 * a name is widened, moved, un-retired or added. It is never used, and the
 * intact first row does not cover for it (AUTH-3, C1) */
void test_service_enrollment::changedRowIsNeverUsed_data()
{
	QTest::addColumn<QString>("change");
	QTest::addColumn<bool>("retired");
	const QString set = "UPDATE enroll_registrations SET %1 WHERE id=2";
	QTest::newRow("document") << set.arg("document='{\"uri\":\"urn:*\"}'")
		<< false;
	QTest::newRow("later end") << set.arg("not_after='2099-01-01T00:00:00Z'")
		<< false;
	QTest::newRow("no end") << set.arg("not_after=''") << false;
	QTest::newRow("un-retired") << set.arg("retired=0") << true;
	QTest::newRow("another name") << set.arg("name='idial'") << false;
	QTest::newRow("another id") << set.arg("id=7") << false;
	QTest::newRow("another alias") << set.arg("label='opcua'") << false;
	QTest::newRow("another protocol") << set.arg("protocol='est'") << false;
	QTest::newRow("no secret") << set.arg("secret=NULL") << false;
	QTest::newRow("short secret") << set.arg("secret='AQID'") << false;
	/* only the first byte, everything else still decrypts */
	QTest::newRow("another version") << set.arg("secret='B' || "
		"substr(secret, 2)") << false;
	QTest::newRow("inserted") << "INSERT INTO enroll_registrations (id, "
		"protocol, label, name, document, secret, not_after, uses, "
		"created, retired) SELECT 9, protocol, label, name, '{}', "
		"secret, not_after, 0, created, 0 FROM enroll_registrations "
		"WHERE id=1" << true;
}

void test_service_enrollment::changedRowIsNeverUsed()
{
	QFETCH(QString, change);
	QFETCH(bool, retired);
	add(reg("idial"), Passwd(secretA));
	Enrollment::Registration second = reg("idial", "{\"uri\":\"urn:b\"}");
	second.notAfter = "2098-01-01T00:00:00Z";
	const QString row = QTest::currentDataTag();
	if (row == "another name")
		second.name = "someone";
	if (row == "another alias")
		second.label = "web";
	if (row == "another protocol")
		second.protocol = "cmp";
	second.id = add(second, Passwd(secretA));
	if (retired) {
		second.retired = true;
		Enrollment::update(ctx, second);
	}
	QCOMPARE(exec(change), QString());
	QList<qint64> unreadable;
	QCOMPARE(login("idial", secretA, &unreadable), QList<qint64>() << 1);
	QCOMPARE(unreadable.size(), 1);
	QVERIFY(unreadable[0] != 1);
	unreadable.clear();
	QCOMPARE(QByteArray(*Enrollment::secretFor("est", "opcua", "idial",
		&unreadable)), QByteArray(secretA));
	QCOMPARE(unreadable.size(), 1);
}

void test_service_enrollment::swappedSecret()
{
	add(reg("alice"), Passwd(secretA));
	add(reg("bob"), Passwd(secretB));
	QCOMPARE(exec("UPDATE enroll_registrations SET secret=(SELECT secret "
		"FROM enroll_registrations WHERE id=1) WHERE id=2"), QString());
	QCOMPARE(login("bob", secretA), QList<qint64>());
	QCOMPARE(login("bob", secretB), QList<qint64>());
	QCOMPARE(login("alice", secretA), QList<qint64>() << 1);
}

void test_service_enrollment::update()
{
	Enrollment::Registration r = reg("idial");
	r.id = add(r, Passwd(secretA));
	QCOMPARE(exec("UPDATE enroll_registrations SET uses=3"), QString());
	QString created = Enrollment::registrations("est", "opcua")[0].created;
	r.document = "{\"uri\":\"urn:c\"}";
	r.notAfter = "2098-01-01T00:00:00Z";
	Enrollment::update(ctx, r);
	QList<Enrollment::Registration> found = Enrollment::candidates("est",
		"opcua", "idial", Passwd(secretA));
	QCOMPARE(found.size(), 1);
	QCOMPARE(found[0].document, r.document);
	QCOMPARE(found[0].notAfter, r.notAfter);
	QCOMPARE(found[0].uses, 3LL);
	QCOMPARE(found[0].created, created);
	/* retired and back: with the old secret and the old use count */
	r.retired = true;
	Enrollment::update(ctx, r);
	QCOMPARE(login("idial", secretA), QList<qint64>());
	r.retired = false;
	Enrollment::update(ctx, r);
	QCOMPARE(login("idial", secretA), QList<qint64>() << r.id);
	QCOMPARE(Enrollment::registrations("est", "opcua")[0].uses, 3LL);
	/* another name is no change of the row */
	r.name = "other";
	QCOMPARE(code([&]() { Enrollment::update(ctx, r); }),
		QString("invalid_enrollment"));
}

/* update() must not make a changed row genuine again */
void test_service_enrollment::retireUnreadable()
{
	Enrollment::Registration r = reg("idial");
	r.id = add(r, Passwd(secretA));
	QCOMPARE(exec("UPDATE enroll_registrations SET document='{}'"), QString());
	QCOMPARE(code([&]() { Enrollment::update(ctx, r); }),
		QString("registration_unreadable"));
	QCOMPARE(login("idial", secretA), QList<qint64>());
	r.retired = true;
	Enrollment::update(ctx, r);
	QCOMPARE(value("SELECT secret FROM enroll_registrations"),
		QString("<null>"));
	QCOMPARE(value("SELECT retired FROM enroll_registrations"), QString("1"));
	QList<qint64> unreadable;
	QCOMPARE(login("idial", secretA, &unreadable), QList<qint64>());
	QVERIFY(unreadable.isEmpty());
	/* also with values the program would not store */
	r = reg("odd");
	r.id = add(r, Passwd(secretA));
	QCOMPARE(exec("UPDATE enroll_registrations SET not_after='soon', "
		"document=char(65279) || '{}' WHERE name='odd'"), QString());
	r = Enrollment::registrations("est", "opcua")[1];
	QCOMPARE(r.notAfter, QString("soon"));
	r.retired = true;
	Enrollment::update(ctx, r);
	QCOMPARE(value("SELECT retired FROM enroll_registrations WHERE "
		"name='odd'"), QString("1"));
}

void test_service_enrollment::expired()
{
	Enrollment::Registration r = reg("idial");
	r.notAfter = AuditLog::rfc3339(
		QDateTime::currentDateTimeUtc().addSecs(-5));
	add(r, Passwd(secretA));
	/* text no login could compare, or only in the time zone of the host */
	for (const char *end : { "soon", "2099-01-01", "2099-01-01T00:00:00",
			"2099-01-01T00:00:00+02:00", "2099-13-01T00:00:00Z",
			"2099-01-01T00:00:00Z\n" }) {
		r.notAfter = end;
		QCOMPARE(code([&]() { add(r, Passwd(secretA)); }),
			QString("invalid_enrollment"));
	}
	QCOMPARE(login("idial", secretA), QList<qint64>());
	QVERIFY(!Enrollment::secretFor("est", "opcua", "idial"));
	r.notAfter = AuditLog::rfc3339(
		QDateTime::currentDateTimeUtc().addSecs(3600));
	qint64 id = add(r, Passwd(secretA));
	QCOMPARE(login("idial", secretA), QList<qint64>() << id);
}

void test_service_enrollment::newestSecretForTheMac()
{
	auto mac = []() {
		return QByteArray(Enrollment::secretFor("est", "opcua", "idial")
			.value_or(Passwd()));
	};
	QVERIFY(mac().isEmpty());
	add(reg("idial"), Passwd(secretA));
	Enrollment::Registration r = reg("idial");
	r.id = add(r, Passwd(secretB));
	QCOMPARE(mac(), QByteArray(secretB));
	r.retired = true;
	Enrollment::update(ctx, r);
	QCOMPARE(mac(), QByteArray(secretA));
}

void test_service_enrollment::passwordChange()
{
	const char next[] = "Another-Password-356";
	qint64 id = add(reg("idial"), Passwd(secretA));
	QString wrapped = value("SELECT wrapped FROM enroll_keys");
	QString secret = value("SELECT secret FROM enroll_registrations");
	Database.model<db_key>()->changeDatabasePassword(Passwd(next));
	QVERIFY(value("SELECT wrapped FROM enroll_keys") != wrapped);
	/* one key: the rows are not written again */
	QCOMPARE(value("SELECT secret FROM enroll_registrations"), secret);
	QCOMPARE(login("idial", secretA), QList<qint64>() << id);
	Database.close();
	pwdialog->expect(next);
	Database.open(dbFile);
	QCOMPARE(login("idial", secretA), QList<qint64>() << id);
	add(reg("second"), Passwd(secretB));
	QCOMPARE(value("SELECT count(*) FROM enroll_keys"), QString("1"));
}

/* The key goes with the password: both or neither */
void test_service_enrollment::passwordChangeRolledBack()
{
	qint64 id = add(reg("idial"), Passwd(secretA));
	QString wrapped = value("SELECT wrapped FROM enroll_keys");
	QCOMPARE(exec("CREATE TRIGGER refuse BEFORE UPDATE ON settings WHEN "
		"NEW.key_ = 'pwhash' BEGIN SELECT RAISE(ABORT, 'refused'); END"),
		QString());
	bool failed = false;
	try {
		Database.model<db_key>()->changeDatabasePassword(
			Passwd("Another-Password-356"));
	} catch (errorEx &) {
		failed = true;
	}
	QVERIFY(failed);
	QCOMPARE(exec("DROP TRIGGER refuse"), QString());
	QCOMPARE(value("SELECT wrapped FROM enroll_keys"), wrapped);
	QCOMPARE(login("idial", secretA), QList<qint64>() << id);
	reopenDatabase();
	QCOMPARE(login("idial", secretA), QList<qint64>() << id);
}

/* XCA or an older build leaves the key under the old password: every login
 * is refused before the name is looked up, and nothing is overwritten */
void test_service_enrollment::passwordChangeByAnotherProgram()
{
	const QString unavailable = "enrollment_unavailable";
	const char next[] = "Another-Password-356";
	Enrollment::Registration r = reg("idial");
	r.id = add(r, Passwd(secretA));
	QString wrapped = value("SELECT wrapped FROM enroll_keys");
	Database.model<db_key>()->changeDatabasePassword(Passwd(next));
	QCOMPARE(exec("UPDATE enroll_keys SET wrapped='" + wrapped + "'"),
		QString());
	Database.close();
	pwdialog->expect(next);
	Database.open(dbFile);
	for (const char *name : { "idial", "nobody" }) {
		QCOMPARE(code([&]() { login(name, secretA); }), unavailable);
		QCOMPARE(code([&]() { Enrollment::secretFor("est", "opcua",
			name); }), unavailable);
	}
	QCOMPARE(code([&]() { add(reg("new"),
		Passwd(secretB)); }), unavailable);
	/* the key is not derived again for each login: the right password
	 * would open it now */
	KeyContext::session()->password = Passwd(dbPassword);
	QCOMPARE(code([&]() { login("idial", secretA); }), unavailable);
	KeyContext::session()->password = Passwd(next);
	QCOMPARE(code([&]() { Enrollment::update(ctx, r); }),
		QString("registration_unreadable"));
	/* the next change of the password works, and leaves the key */
	warning->takeNotices();
	Database.model<db_key>()->changeDatabasePassword(Passwd(dbPassword));
	QVERIFY(warning->takeNotices().join(' ')
		.contains("[enrollment_unavailable]"));
	QCOMPARE(value("SELECT wrapped FROM enroll_keys"), wrapped);
	QCOMPARE(login("idial", secretA), QList<qint64>() << r.id);
}

/* A login with a session that has no password or an old one is refused, and
 * that is remembered. A writer whose password was checked still opens the
 * key: it must not empty a readable secret, nor leave the key under the old
 * password */
void test_service_enrollment::writerAfterARefusedLogin()
{
	Enrollment::Registration r = reg("idial");
	r.id = add(r, Passwd(secretA));
	KeyContext *session = KeyContext::session();
	auto refusedLogin = [&]() {
		session->enrollKey.cleanse();
		session->enrollWrapped.clear();
		session->password = Passwd();
		QString result = code([&]() { login("idial", secretA); });
		session->password = Passwd(dbPassword);
		return result;
	};
	const QString unavailable = "enrollment_unavailable";
	QCOMPARE(refusedLogin(), unavailable);
	qint64 second = add(reg("second"), Passwd(secretB));
	QCOMPARE(login("second", secretB), QList<qint64>() << second);
	QCOMPARE(refusedLogin(), unavailable);
	r.retired = true;
	Enrollment::update(ctx, r);
	QCOMPARE(refusedLogin(), unavailable);
	r.retired = false;
	Enrollment::update(ctx, r);
	QCOMPARE(login("idial", secretA), QList<qint64>() << r.id);
	QCOMPARE(refusedLogin(), unavailable);
	const char next[] = "Another-Password-356";
	Database.model<db_key>()->changeDatabasePassword(Passwd(next));
	QCOMPARE(login("idial", secretA), QList<qint64>() << r.id);
	Database.close();
	pwdialog->expect(next);
	Database.open(dbFile);
	QCOMPARE(login("idial", secretA), QList<qint64>() << r.id);
}

/* Registrations without their key are no empty list */
void test_service_enrollment::keyMissing()
{
	add(reg("idial"), Passwd(secretA));
	QCOMPARE(exec("DELETE FROM enroll_keys"), QString());
	QCOMPARE(code([&]() { login("nobody", secretA); }),
		QString("enrollment_unavailable"));
	/* and no writer hides that with a new one */
	QCOMPARE(code([&]() { add(reg("new"), Passwd(secretB)); }),
		QString("enrollment_unavailable"));
	Enrollment::Registration r = reg("idial");
	r.id = 1;
	QCOMPARE(code([&]() { Enrollment::update(ctx, r); }),
		QString("registration_unreadable"));
	r.retired = true;
	Enrollment::update(ctx, r);
	QCOMPARE(value("SELECT count(*) FROM enroll_keys"), QString("0"));
	/* no secret is left that the old key could open */
	add(reg("new"), Passwd(secretB));
	QCOMPARE(login("new", secretB), QList<qint64>() << 2);
}

void test_service_enrollment::keyIsWiped()
{
	add(reg("idial"), Passwd(secretA));
	QCOMPARE(login("idial", secretA), QList<qint64>() << 1);
	KeyContext *session = KeyContext::session();
	QVERIFY(session);
	QCOMPARE(session->enrollKey.size(), 32);
	session->cleanse();
	QVERIFY(session->enrollKey.isEmpty());
	QVERIFY(session->enrollWrapped.isEmpty());
	Database.close();
	QVERIFY(!KeyContext::session());
	openDatabase();
}

void test_service_enrollment::deletedCertificateKeepsItsRow()
{
	IssuanceSpec spec;
	spec.name = "Enroll Root";
	spec.subject.addEntryByNid(NID_commonName, "Enroll Root");
	spec.key = Database.model<db_key>()->newKey(keyjob("EC:prime256v1"),
		"root key");
	spec.notBefore = a1time(QDateTime::currentDateTimeUtc().addDays(-1));
	spec.notAfter = a1time(QDateTime::currentDateTimeUtc().addDays(30));
	spec.hashAlgo = digest(NID_sha256);
	pki_x509 *cert = Database.model<db_x509>()->newCert(ctx, spec);
	QVERIFY(cert);
	QString item = cert->getSqlItemId().toString();
	for (const QString &i : { item, QString("4711") })
		QCOMPARE(exec(QString("INSERT INTO enroll_issued (id, item, "
			"fingerprint, protocol, label, registration, "
			"request_hash, message_hash, created) VALUES (%1, %1, "
			"'f%1', 'cmp', 'opcua', 1, 'r%1', 'm%1', 'now')").arg(i)),
			QString());
	Database.model<db_x509>()->deleteItems(ctx, QList<pki_base *>{ cert });
	QCOMPARE(value("SELECT count(*) FROM certs"), QString("0"));
	QCOMPARE(value("SELECT item FROM enroll_issued WHERE message_hash='m" +
		item + "'"), QString("<null>"));
	QCOMPARE(value("SELECT fingerprint FROM enroll_issued WHERE "
		"message_hash='m" + item + "'"), "f" + item);
	QCOMPARE(value("SELECT item FROM enroll_issued WHERE message_hash="
		"'m4711'"), QString("4711"));
}

void test_service_enrollment::auditEntries()
{
	Enrollment::Alias a;
	a.protocol = "est";
	a.label = "opcua";
	a.document = "{}";
	Enrollment::store(ctx, a);
	a.enabled = false;
	Enrollment::store(ctx, a);
	Enrollment::Registration r = reg("idial");
	r.id = add(r, Passwd(secretA));
	r.notAfter = "2098-01-01T00:00:00Z";
	r.document = "{}";
	Enrollment::update(ctx, r);
	r.retired = true;
	Enrollment::update(ctx, r);
	/* again: nothing is removed, and back */
	Enrollment::update(ctx, r);
	r.retired = false;
	Enrollment::update(ctx, r);
	QCOMPARE(code([&]() { add(reg(""), Passwd(secretA)); }),
		QString("invalid_enrollment"));
	QStringList actions, changed;
	QList<AuditEntry> entries = AuditLog::entries();
	for (const AuditEntry &e : entries) {
		if (!e.action.startsWith("enrollment."))
			continue;
		actions << e.action;
		if (e.params.contains("changed"))
			changed << e.params.value("changed").toString();
		QCOMPARE(e.params.value("alias").toString(), QString("opcua"));
		QCOMPARE(e.params.value("protocol").toString(), QString("est"));
		QCOMPARE(e.result, QString("success"));
		if (e.objectType == "registration") {
			QCOMPARE(e.objectId, QString::number(r.id));
			QCOMPARE(e.params.value("registration_id").toLongLong(),
				r.id);
			QCOMPARE(e.params.value("name").toString(),
				QString("idial"));
		} else {
			QCOMPARE(e.objectId, QString("est:opcua"));
		}
	}
	QCOMPARE(actions, QStringList() << "enrollment.alias_create"
		<< "enrollment.alias_update" << "enrollment.registration_create"
		<< "enrollment.registration_update"
		<< "enrollment.registration_remove"
		<< "enrollment.registration_update"
		<< "enrollment.registration_update");
	QCOMPARE(changed, QStringList() << "enabled" << "document,not_after"
		<< "retired" << "" << "retired");
	AuditVerifyResult v = AuditLog::verify();
	QVERIFY2(v.ok(), v.toJson().constData());
}

/* --- for bootstrap */

void test_service_enrollment::compareSecrets()
{
	typedef QMap<qint64, Enrollment::SecretState> States;
	auto states = [](const char *secret) {
		return Enrollment::compare({ { "est", "opcua", "idial",
			Passwd(secret) } });
	};
	QCOMPARE(states(secretA), States());
	Enrollment::Registration r = reg("idial");
	r.id = add(r, Passwd(secretA));
	add(reg("idial"), Passwd(secretB));
	add(reg("other"), Passwd(secretA));
	r.retired = true;
	Enrollment::update(ctx, r);
	Enrollment::Registration old = reg("idial");
	old.notAfter = "2001-01-01T00:00:00Z";
	add(old, Passwd(secretA));
	const States all {
		{ 1, Enrollment::sameSecret }, { 2, Enrollment::otherSecret },
		{ 4, Enrollment::sameSecret } };
	QCOMPARE(states(secretA), all);
	QCOMPARE(exec("UPDATE enroll_registrations SET document='{}' "
		"WHERE id=2"), QString());
	QCOMPARE(states(secretB)[2], Enrollment::unreadableSecret);
	QCOMPARE(states(secretB)[1], Enrollment::otherSecret);
	QCOMPARE(exec("DELETE FROM enroll_keys"), QString());
	const States none {
		{ 1, Enrollment::unreadableSecret },
		{ 2, Enrollment::unreadableSecret },
		{ 4, Enrollment::unreadableSecret } };
	QCOMPARE(states(secretA), none);
}

/* A row that was changed by hand gets the secret of the file; one that can
 * be read never changes its secret, or its use count would go with it */
void test_service_enrollment::repairWithItsSecret()
{
	Enrollment::Registration r = reg("idial");
	r.id = add(r, Passwd(secretA));
	const Passwd a(secretA), b(secretB);
	QCOMPARE(code([&]() { Enrollment::update(ctx, r, &b); }),
		QString("invalid_enrollment"));
	Enrollment::update(ctx, r, &a);
	QCOMPARE(exec("UPDATE enroll_registrations SET uses=3, document="
		"'{\"uri\":\"urn:evil\"}'"), QString());
	QCOMPARE(login("idial", secretA), QList<qint64>());
	Enrollment::update(ctx, r, &b);
	QCOMPARE(login("idial", secretA), QList<qint64>());
	QCOMPARE(login("idial", secretB), QList<qint64>() << r.id);
	QCOMPARE(Enrollment::registrations("est", "opcua")[0].uses, 3LL);
	QCOMPARE(Enrollment::registrations("est", "opcua")[0].document,
		r.document);
	QCOMPARE(AuditLog::entries().last().params.value("changed").toString(),
		QString("document,secret"));
	/* without the key it stays as it is */
	QCOMPARE(exec("DELETE FROM enroll_keys"), QString());
	QCOMPARE(code([&]() { Enrollment::update(ctx, r, &b); }),
		QString("enrollment_unavailable"));
}

void test_service_enrollment::replaceLostKey()
{
	auto replaced = []() {
		int n = 0;
		for (const AuditEntry &e : AuditLog::entries())
			n += e.action == "enrollment.key_replace";
		return n;
	};
	/* the first key is no replacement */
	QVERIFY(!Enrollment::replaceLostKey(ctx));
	QCOMPARE(value("SELECT count(*) FROM enroll_keys"), QString("1"));
	Enrollment::Registration r = reg("idial");
	r.id = add(r, Passwd(secretA));
	QString wrapped = value("SELECT wrapped FROM enroll_keys");
	QVERIFY(!Enrollment::replaceLostKey(ctx));
	QCOMPARE(value("SELECT wrapped FROM enroll_keys"), wrapped);
	QCOMPARE(login("idial", secretA), QList<qint64>() << r.id);
	QCOMPARE(replaced(), 0);
	/* the password was changed by another program */
	const char next[] = "Another-Password-356";
	Database.model<db_key>()->changeDatabasePassword(Passwd(next));
	QCOMPARE(exec("UPDATE enroll_keys SET wrapped='" + wrapped + "'"),
		QString());
	Database.close();
	pwdialog->expect(next);
	Database.open(dbFile);
	QCOMPARE(code([&]() { login("idial", secretA); }),
		QString("enrollment_unavailable"));
	QVERIFY(Enrollment::replaceLostKey(ctx));
	QCOMPARE(replaced(), 1);
	QCOMPARE(value("SELECT count(*) FROM enroll_keys"), QString("1"));
	QCOMPARE(login("idial", secretA), QList<qint64>());
	const Passwd a(secretA);
	Enrollment::update(ctx, r, &a);
	QCOMPARE(login("idial", secretA), QList<qint64>() << r.id);
	AuditVerifyResult v = AuditLog::verify();
	QVERIFY2(v.ok(), v.toJson().constData());
}

/* The end is computed from the creation: both come from the caller */
void test_service_enrollment::givenCreation()
{
	Enrollment::Registration r = reg("idial");
	r.created = "2026-01-02T03:04:05Z";
	r.id = add(r, Passwd(secretA));
	QCOMPARE(Enrollment::registrations("est", "opcua")[0].created,
		r.created);
	r.created = "yesterday";
	QCOMPARE(code([&]() { add(r, Passwd(secretA)); }),
		QString("invalid_enrollment"));
}

void test_service_enrollment::removedAlias()
{
	Enrollment::Alias a;
	a.protocol = "est";
	a.label = "opcua";
	a.document = "{}";
	Enrollment::store(ctx, a);
	Enrollment::store(ctx, a, true);
	QCOMPARE(Enrollment::aliases().size(), 1);
	QVERIFY(!Enrollment::aliases()[0].enabled);
	AuditEntry e = AuditLog::entries().last();
	QCOMPARE(e.action, QString("enrollment.alias_remove"));
	QCOMPARE(e.params.value("changed").toString(), QString("enabled"));
}

/* Whoever has the secret gets every name: the log says so when the row is
 * written, and no longer when it is retired */
void test_service_enrollment::broadPatternIsAudited()
{
	auto last = [](const char *key) {
		return AuditLog::entries().last().params.value(key).toString();
	};
	Enrollment::Registration r = reg("idial", "{\"allowed_names\":"
		"[\"*\",\"plc\",\"0.0.0.0/0\",\"*\"]}");
	r.id = add(r, Passwd(secretA));
	QCOMPARE(last("warning"), QString("registration_pattern_broad"));
	QCOMPARE(last("broad_patterns"), QString("* 0.0.0.0/0"));
	r.document = "{\"allowed_names\":[\"::/0\"]}";
	Enrollment::update(ctx, r);
	QCOMPARE(last("broad_patterns"), QString("::/0"));
	r.retired = true;
	Enrollment::update(ctx, r);
	QCOMPARE(last("warning"), QString());
	add(reg("plain", "{\"allowed_names\":[\"plc\"]}"), Passwd(secretA));
	QCOMPARE(last("warning"), QString());
}

XCA_SERVICE_TEST_MAIN(test_service_enrollment)
#include "test_service_enrollment.moc"
