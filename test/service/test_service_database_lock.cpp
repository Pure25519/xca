/* vi: set sw=4 ts=4:
 *
 * The lock of a local database and its schema migration (BTD-346):
 *  - the write lock of SQLite holds for the whole migration, the copy of
 *    the old file included;
 *  - the lock file is a regular file of its own: a symlink, a hard link
 *    or anything else at its path is refused and stays as it was;
 *  - a new one gets the owner, group and write permissions of the
 *    database, or 0644 if it cannot have them; an existing one is never
 *    changed, one that is wider than the database gives a warning;
 *  - the copy of the old file is on the disk before the migration, belongs
 *    to the users of the database, and goes when the migration fails;
 *  - an open that waited for another process sees what that one wrote.
 * Across processes and uids: cli/test/cli_parallel_migration.cmake and
 * server/test/server_lock.sh.
 */

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QProcess>
#include <QSqlQuery>

#ifndef Q_OS_WIN
#include <sys/stat.h>
#include <unistd.h>
#endif
#ifdef Q_OS_LINUX
#include <chrono>
#include <functional>
#include <thread>
#include <sys/syscall.h>
#include <sys/xattr.h>
#endif

#include "lib/audit.h"
#include "lib/database_lock.h"
#include "lib/database_model.h"
#include "lib/exception.h"
#include "lib/pki_evp.h"
#include "lib/PwDialogCore.h"
#include "lib/settings.h"
#include "lib/staged_file.h"
#include "lib/test_seams.h"

#include "ServiceTestCase.h"

static QStringList warnings;
static QtMessageHandler oldHandler;

static void keepWarnings(QtMsgType type, const QMessageLogContext &c,
		const QString &msg)
{
	if (type == QtWarningMsg)
		warnings << msg;
	oldHandler(type, c, msg);
}

/* The warnings about the lock file while it is taken */
static QStringList lockWarnings(const std::function<void()> &run)
{
	warnings.clear();
	oldHandler = qInstallMessageHandler(keepWarnings);
	run();
	qInstallMessageHandler(oldHandler);
	return warnings.filter(".lock");
}

/* SQL of a second process */
static int otherProcess(const QString &file, const QString &stmt)
{
	return QProcess::execute(QCoreApplication::applicationDirPath() +
		"/sql_exec", { file, "-c", "PRAGMA busy_timeout=0", "-c", stmt });
}

/* A second init that is quicker: while this process asks for the password
 * of the new database, the other one stores its own */
class OtherInit : public PwDialogUI_i
{
	QString file{}, hash{};
	Passwd pass{};

  public:
	OtherInit(const QString &f, const QString &h, const char *p)
		: file(f), hash(h)
	{
		pass = p;
	}
	enum open_result execute(pass_info *, Passwd *passwd, bool, bool)
						override
	{
		if (otherProcess(file, "INSERT INTO settings (key_, value) "
				"VALUES ('pwhash', '" + hash + "')") != 0)
			return pw_cancel;
		*passwd = pass;
		return pw_ok;
	}
	int selectToken(const QStringList &) override
	{
		return -1;
	}
	int selectKeySlot(const QString &, const QStringList &) override
	{
		return -1;
	}
	void pinPadLogin(pass_info *, QThread *) override
	{
	}
};

#ifdef Q_OS_LINUX
/* This thread as another user; the other threads stay root. The real uid
 * stays, so access() still answers for root. */
class AsUser
{
  public:
	AsUser(int uid, int gid)
	{
		::syscall(SYS_setresgid, -1, gid, -1);
		::syscall(SYS_setresuid, -1, uid, -1);
	}
	~AsUser()
	{
		::syscall(SYS_setresuid, -1, 0, -1);
		::syscall(SYS_setresgid, -1, 0, -1);
	}
};
#endif

class test_service_database_lock : public ServiceTestCase
{
	Q_OBJECT

	/* a scratch database file next to the one of the harness */
	QString db{};

	static QString codeOf(const QString &file, DatabaseLock::Mode mode);
	static QByteArray content(const QString &file);
#ifndef Q_OS_WIN
	static QString mode(const QString &file);
#endif
	void makeDb(int mode);
	void makeOld();
	QStringList copies() const;

  private slots:
	void init();
	void cleanup();
	void migrationKeepsTheWriteLock();
	void migrationWithoutTheLockFails();
	void lockedDatabaseIsNoNewOne();
	void settingsReadUnderTheLock();
	void secondInitOtherPassword_data();
	void secondInitOtherPassword();
	void emptyRemoteDatabase();
	void copySynced();
	void copyKeepsItsMode();
	void copyGoneAfterFailure();
	void auditVerifyOneSnapshot();
	void auditVerifyBesideAWriter();
	void auditVerifyWritesNothing();
	void auditVerifyGivesTheLockBack();
	void settingsUpdateUnderTheLock();
#ifndef Q_OS_WIN
	void copyKeepsMode();
	void foreignLockFileRefused_data();
	void foreignLockFileRefused();
	void modeFollowsDatabase_data();
	void modeFollowsDatabase();
	void lockFileOfANewDatabase();
	void ownerFollowsDatabase();
	void ownerOfTheCopy_data();
	void ownerOfTheCopy();
	void otherFileRefused();
#endif
#ifdef Q_OS_LINUX
	void ownerCannotBeSet();
	void databaseWithAcl();
	void unreadableWithoutDatabase();
	void freshFileOfAnotherUser();
#endif
};

void test_service_database_lock::init()
{
	ServiceTestCase::init();
	db = QFileInfo(dbFile).dir().filePath("scratch.xdb");
}

void test_service_database_lock::cleanup()
{
	TestSeams::duringMigration = nullptr;
	TestSeams::duringAuditVerify = nullptr;
	TestSeams::duringAuditCompute = nullptr;
	TestSeams::duringAuditEntry = nullptr;
	StagedFile::faultHook = nullptr;
	database_model::create_remote_tables = false;
	ServiceTestCase::cleanup();
}

/* the error code of taking the lock, "" if it was taken */
QString test_service_database_lock::codeOf(const QString &file,
		DatabaseLock::Mode mode)
{
	try {
		DatabaseLock lock(file, mode);
	} catch (serviceError &err) {
		return err.code;
	}
	return QString();
}

QByteArray test_service_database_lock::content(const QString &file)
{
	QFile f(file);
	return f.open(QIODevice::ReadOnly) ? f.readAll() : QByteArray("?");
}

/* A second process, plain SQLite and not bxc-pki, writes in the middle of
 * the migration: it gets no lock. Before, the copy of the old file closed
 * a descriptor of the database, which drops all POSIX locks that the
 * process holds on it, and the second writer got in. */
void test_service_database_lock::migrationKeepsTheWriteLock()
{
	QVERIFY(QSqlQuery().exec("UPDATE settings SET value='5' "
				"WHERE key_='bxc_schema'"));
	Database.close();
	int runs = 0, rc = -1;
	QString err;
	TestSeams::duringMigration = [&]() {
		QProcess writer;
		writer.start(QCoreApplication::applicationDirPath() +
			"/sql_exec", { dbFile, "-c", "PRAGMA busy_timeout=0",
			"-c", "INSERT INTO settings (key_, value) "
				"VALUES ('second_writer', 'x')" });
		if (writer.waitForFinished())
			rc = writer.exitCode();
		err = QString::fromUtf8(writer.readAllStandardError());
		runs++;
	};
	openDatabase();
	QCOMPARE(runs, 1);
	QVERIFY2(rc == 1 && err.contains("locked"), CCHAR(
		QString("second writer: exit %1 %2").arg(rc).arg(err)));
	QSqlQuery q("SELECT count(*) FROM settings "
			"WHERE key_='second_writer'");
	QVERIFY(q.next());
	QCOMPARE(q.value(0).toInt(), 0);
	QVERIFY(q.exec("PRAGMA integrity_check") && q.next());
	QCOMPARE(q.value(0).toString(), QString("ok"));
}

/* Another process keeps the write lock longer than the busy timeout: the
 * open fails and says so. Before, the failed BEGIN was no error and the
 * open went on with the old schema. (Waits for the timeout twice.) */
void test_service_database_lock::migrationWithoutTheLockFails()
{
	QVERIFY(QSqlQuery().exec("UPDATE settings SET value='5' "
				"WHERE key_='bxc_schema'"));
	Database.close();
	QString text;
	{
		QSqlDatabase other = QSqlDatabase::addDatabase("QSQLITE",
					"other");
		other.setDatabaseName(dbFile);
		QVERIFY(other.open());
		QVERIFY(QSqlQuery(other).exec("BEGIN IMMEDIATE"));
		pwdialog->expect(dbPassword);
		try {
			Database.open(dbFile);
		} catch (errorEx &err) {
			text = err.getString();
		}
		QVERIFY(QSqlQuery(other).exec("ROLLBACK"));
		other.close();
	}
	QSqlDatabase::removeDatabase("other");
	QVERIFY2(text.contains("Failed to update the database schema") &&
		text.contains("locked"), CCHAR(text));
	QVERIFY(!Database.isOpen());
	openDatabase();
}

/* the harness database with an old schema, closed */
void test_service_database_lock::makeOld()
{
	QVERIFY(QSqlQuery().exec("UPDATE settings SET value='5' "
				"WHERE key_='bxc_schema'"));
	Database.close();
}

QStringList test_service_database_lock::copies() const
{
	QFileInfo info(dbFile);
	QStringList l;
	for (const QFileInfo &i : info.dir().entryInfoList(
			{ info.fileName() + ".*" }, QDir::Files))
		if (!i.fileName().endsWith(".lock"))
			l << i.filePath();
	return l;
}

/* Another process has the database locked for reading too, as in the
 * middle of a large migration: the open says so. Before, it took the
 * database for a new one and went on to the schema before the password
 * was checked. */
void test_service_database_lock::lockedDatabaseIsNoNewOne()
{
	Database.close();
	QString text, code;
	{
		QSqlDatabase other = QSqlDatabase::addDatabase("QSQLITE",
					"other");
		other.setDatabaseName(dbFile);
		QVERIFY(other.open());
		QVERIFY(QSqlQuery(other).exec("BEGIN EXCLUSIVE"));
		try {
			Database.open(dbFile);
		} catch (serviceError &err) {
			code = err.code;
			text = err.getString();
		} catch (errorEx &err) {
			text = err.getString();
		}
		QVERIFY(QSqlQuery(other).exec("ROLLBACK"));
		other.close();
	}
	QSqlDatabase::removeDatabase("other");
	QVERIFY2(text.contains("locked"), CCHAR(text));
	QCOMPARE(code, QString("database_error"));
	QVERIFY(!Database.isOpen());
	openDatabase();
}

/* What another process changed before this one got the write lock counts,
 * not what this one read before: the algorithm of the PKCS#12 export */
void test_service_database_lock::settingsReadUnderTheLock()
{
	QVERIFY(QSqlQuery().exec("DELETE FROM settings WHERE key_ IN "
		"('pkcs12_migrated', 'pkcs12_enc_algo')"));
	QVERIFY(QSqlQuery().exec("INSERT INTO settings (key_, value) VALUES "
		"('pkcs12_enc_algo', 'PBE-SHA1-3DES')"));
	Database.close();

	/* asked for the password of an existing database: the settings are
	 * read, the lock is not taken yet */
	class Migrator : public OtherInit
	{
		QString file;
		int &rc;

	  public:
		Migrator(const QString &f, int &r)
			: OtherInit(f, "", ""), file(f), rc(r) { }
		enum open_result execute(pass_info *, Passwd *passwd, bool,
				bool) override
		{
			rc = otherProcess(file, "UPDATE settings SET "
				"value='AES-256-CBC' WHERE "
				"key_='pkcs12_enc_algo'") + otherProcess(file,
				"INSERT INTO settings (key_, value) VALUES "
				"('pkcs12_migrated', 'yes')");
			*passwd = dbPassword;
			return pw_ok;
		}
	};
	int rc = -1;
	pwdialog->delegateTo(new Migrator(dbFile, rc));
	warnings.clear();
	oldHandler = qInstallMessageHandler(keepWarnings);
	try {
		Database.open(dbFile);
	} catch (errorEx &err) {
		qWarning() << err.getString();
	}
	qInstallMessageHandler(oldHandler);
	pwdialog->reset();
	QVERIFY(Database.isOpen());
	QCOMPARE(rc, 0);
	QCOMPARE(QString(Settings["pkcs12_enc_algo"]), QString("AES-256-CBC"));
	QCOMPARE(warnings.filter("not stored"), QStringList());
	QCOMPARE(warnings.filter("rolled back"), QStringList());
}

void test_service_database_lock::secondInitOtherPassword_data()
{
	QTest::addColumn<QByteArray>("stored");
	QTest::addColumn<QByteArray>("password");
	QTest::addColumn<QString>("code");
	QTest::newRow("other password") << QByteArray(dbPassword)
		<< QByteArray("another one") << "rejected";
	QTest::newRow("same password") << QByteArray(dbPassword)
		<< QByteArray(dbPassword) << "";
	/* the other program is a version before BTD-348 */
	QTest::newRow("same password, Latin-1") << QByteArray("M\xfcller")
		<< QByteArray("M\xc3\xbcller") << "";
}

/* Two programs create one database at once: the second one takes no
 * password that is not the stored one. Before, it went on with its own
 * and encrypted keys that nobody could open. */
void test_service_database_lock::secondInitOtherPassword()
{
	QFETCH(QByteArray, stored);
	QFETCH(QByteArray, password);
	QFETCH(QString, code);
	QString hash = pki_evp::sha512passwT(stored, Settings["pwhash"]);
	QVERIFY(!hash.isEmpty());
	Database.close();
	pwdialog->delegateTo(new OtherInit(db, hash, password.constData()));
	QString got;
	try {
		Database.open(db);
	} catch (secretError &err) {
		got = err.why == secretError::rejected ? "rejected" : "missing";
	} catch (errorEx &err) {
		got = err.getString();
	}
	pwdialog->reset();
	QCOMPARE(got, code);
	QCOMPARE(Database.isOpen(), code.isEmpty());
	if (Database.isOpen())
		QCOMPARE(QString(Settings["pwhash"]), hash);
	Database.close();
}

/* The SQLite driver under a remote name: the path of every remote
 * database. Nothing may be written without the flag. */
void test_service_database_lock::emptyRemoteDatabase()
{
	Database.close();
	QString name = "user@host/QSQLITE:" + db + "#typo";
	QVERIFY(database_model::isRemoteDB(name));
	QVERIFY(!database_model::create_remote_tables);
	QString code;
	try {
		pwdialog->expect(dbPassword);
		Database.open(name);
	} catch (serviceError &err) {
		code = err.code;
	} catch (errorEx &err) {
		code = err.getString();
	}
	QCOMPARE(code, QString("no_database"));
	QVERIFY(!Database.isOpen());
	QCOMPARE(QFileInfo(db).size(), qint64(0));

	database_model::create_remote_tables = true;
	try {
		Database.open(name);
	} catch (errorEx &err) {
		QFAIL(CCHAR(err.getString()));
	}
	QVERIFY(Database.isOpen());
	Database.close();
	/* it has its tables now: every program opens it */
	database_model::create_remote_tables = false;
	pwdialog->expect(dbPassword);
	try {
		Database.open(name);
	} catch (errorEx &err) {
		QFAIL(CCHAR(err.getString()));
	}
	QVERIFY(Database.isOpen());
	Database.close();
}

/* No migration without a copy that is on the disk */
void test_service_database_lock::copySynced()
{
	makeOld();
	StagedFile::faultHook = [](enum StagedFile::step s, const QString &) {
		return s == StagedFile::sync;
	};
	pwdialog->expect(dbPassword);
	QString text;
	try {
		Database.open(dbFile);
	} catch (errorEx &err) {
		text = err.getString();
	}
	QVERIFY2(text.contains("No copy of the database"), CCHAR(text));
	QCOMPARE(copies(), QStringList());
	StagedFile::faultHook = nullptr;
	openDatabase();
	QCOMPARE(copies().size(), 1);
}

/* A file system that takes no chmod is no reason to refuse the database:
 * the copy stays readable for its owner only */
void test_service_database_lock::copyKeepsItsMode()
{
	makeOld();
	StagedFile::faultHook = [](enum StagedFile::step s, const QString &) {
		return s == StagedFile::recheck;
	};
	openDatabase();
	QCOMPARE(copies().size(), 1);
	QCOMPARE(QFileInfo(copies()[0]).permissions() &
		(QFile::ReadGroup | QFile::ReadOther), QFile::Permissions());
}

/* The database is as before: no copy of the keys stays behind, or a
 * server that is started again and again fills the disk */
void test_service_database_lock::copyGoneAfterFailure()
{
	makeOld();
	QByteArray before = content(dbFile);
	int seen = 0;
	TestSeams::duringMigration = [&]() {
		seen = copies().size();
		throw errorEx("the migration fails");
	};
	pwdialog->expect(dbPassword);
	QString text;
	try {
		Database.open(dbFile);
	} catch (errorEx &err) {
		text = err.getString();
	}
	TestSeams::duringMigration = nullptr;
	QCOMPARE(text, QString("the migration fails"));
	QCOMPARE(seen, 1);
	QCOMPARE(copies(), QStringList());
	QCOMPARE(content(dbFile), before);
	openDatabase();
}

/* Another process revokes while the log is checked: the check sees the
 * database before or after it, not the log of one and the revocations of
 * the other */
void test_service_database_lock::auditVerifyOneSnapshot()
{
	int rc = -1;
	TestSeams::duringAuditVerify = [&]() {
		rc = otherProcess(dbFile, "INSERT INTO revocations "
			"(caId, serial, date, reasonBit) VALUES "
			"(1, '0345', '20260101000000Z', 0)");
	};
	AuditVerifyResult r = AuditLog::verify();
	TestSeams::duringAuditVerify = nullptr;
	QVERIFY2(r.ok(), r.toJson().constData());
	/* it got no write lock */
	QCOMPARE(rc, 1);
}

/* Another process holds the write lock when the check ends: an intact log
 * stays intact. The end of the read transaction asked for the write lock
 * to set the stamp; SQLite refuses that at once, without the busy timeout,
 * and with BTD-350 the check failed with "database is locked". */
void test_service_database_lock::auditVerifyBesideAWriter()
{
	OtherWriter writer;
	bool locked = false;
	TestSeams::duringAuditVerify = [&]() {
		locked = writer.start(dbFile, 30);
	};
	AuditVerifyResult r;
	QString err;
	try {
		r = AuditLog::verify();
	} catch (errorEx &e) {
		err = e.getString();
	}
	QVERIFY(locked);
	QVERIFY(writer.running());
	QCOMPARE(err, QString());
	QVERIFY2(r.ok(), r.toJson().constData());
}

/* A read transaction leaves the stamps to the one that writes */
void test_service_database_lock::auditVerifyWritesNothing()
{
	QSqlQuery q;
	QVERIFY(q.exec("INSERT INTO items (id, name, type, source, stamp) "
			"VALUES (4711, 'x', 1, 0, 0)"));
	QVERIFY(AuditLog::verify().ok());
	QVERIFY(q.exec("SELECT stamp FROM items WHERE id=4711") && q.next());
	QCOMPARE(q.value(0).toInt(), 0);
	QVERIFY(q.exec("DELETE FROM items WHERE id=4711"));
}

/* The lock is held for the last reads only: other processes can commit while
 * the hashes and signatures of a long log are computed, and before those
 * reads */
void test_service_database_lock::auditVerifyGivesTheLockBack()
{
	int rc = -1;
	TestSeams::duringAuditCompute = [&]() {
		rc = otherProcess(dbFile, "INSERT INTO settings (key_, value) "
			"VALUES ('second_writer', 'x')");
	};
	int entries = 0, rcEntry = -1;
	TestSeams::duringAuditEntry = [&]() {
		if (!entries++)
			rcEntry = otherProcess(dbFile, "INSERT INTO settings "
				"(key_, value) VALUES ('third_writer', 'x')");
	};
	Settings.update(ServiceContext{ ServiceContext::gui, "os:service-test" },
		{ { "serial_len", "96" } });
	AuditVerifyResult r = AuditLog::verify();
	QCOMPARE(rc, 0);
	QVERIFY(entries > 0);
	QCOMPARE(rcEntry, 0);
	QVERIFY2(r.ok(), r.toJson().constData());
}

/* Another process has changed a setting since this one read it: the audit
 * log names the value that was stored, and going back to the value in
 * memory is a change */
void test_service_database_lock::settingsUpdateUnderTheLock()
{
	ServiceContext ctx{ ServiceContext::gui, "os:service-test" };
	auto change = [&](const char *other, const char *mine) {
		if (otherProcess(dbFile, QString("UPDATE settings SET value='%1'"
				" WHERE key_='serial_len'").arg(other)) != 0)
			return QString("other process failed");
		int first = AuditLog::entries().size();
		Settings.update(ctx, { { "serial_len", mine } });
		QStringList l;
		QList<AuditEntry> all = AuditLog::entries();
		for (int i = first; i < all.size(); i++)
			l << all[i].params.value("old_value").toString() + ">" +
				all[i].params.value("new_value").toString();
		return l.join(",");
	};
	Settings.update(ctx, { { "serial_len", "96" } });
	QCOMPARE(change("128", "72"), QString("128>72"));
	QCOMPARE(change("128", "72"), QString("128>72"));
	QSqlQuery q("SELECT value FROM settings WHERE key_='serial_len'");
	QVERIFY(q.next());
	QCOMPARE(q.value(0).toString(), QString("72"));
}

#ifndef Q_OS_WIN
QString test_service_database_lock::mode(const QString &file)
{
	struct stat st;
	if (::lstat(QFile::encodeName(file).constData(), &st) != 0)
		return "missing";
	return QString::number(st.st_mode & 07777, 8);
}

void test_service_database_lock::makeDb(int m)
{
	QFile f(db);
	QVERIFY(f.open(QIODevice::WriteOnly));
	f.close();
	QCOMPARE(::chmod(QFile::encodeName(db).constData(), mode_t(m)), 0);
}

/* The copy holds the same keys: readable for the same users only */
void test_service_database_lock::copyKeepsMode()
{
	QVERIFY(QSqlQuery().exec("UPDATE settings SET value='5' "
				"WHERE key_='bxc_schema'"));
	Database.close();
	QCOMPARE(::chmod(QFile::encodeName(dbFile).constData(), 0600), 0);
	QByteArray before = content(dbFile);
	openDatabase();
	QFileInfo info(dbFile);
	QStringList copies = info.dir().entryList(
		{ info.fileName() + ".bak-*" }, QDir::Files);
	QCOMPARE(copies.size(), 1);
	QCOMPARE(mode(info.dir().filePath(copies[0])), QString("600"));
	QCOMPARE(content(info.dir().filePath(copies[0])), before);
	/* nothing unfinished stays behind */
	QCOMPARE(info.dir().entryList({ info.fileName() + ".*" },
			QDir::Files).size(), 2);
}

void test_service_database_lock::foreignLockFileRefused_data()
{
	QTest::addColumn<QString>("kind");
	for (const char *kind : { "symlink", "dangling", "hardlink",
			"fifo", "directory" })
		QTest::newRow(kind) << QString(kind);
}

void test_service_database_lock::foreignLockFileRefused()
{
	QFETCH(QString, kind);
	const QByteArray secret("not a lock file, must not change\n");
	makeDb(0600);
	QString lock = DatabaseLock::lockFileName(db);
	QString target = QFileInfo(db).dir().filePath("target.conf");
	QByteArray l = QFile::encodeName(lock), t = QFile::encodeName(target);
	if (kind != "dangling") {
		QFile f(target);
		QVERIFY(f.open(QIODevice::WriteOnly));
		QCOMPARE(f.write(secret), qint64(secret.size()));
		f.close();
		QCOMPARE(::chmod(t.constData(), 0644), 0);
	}
	int rc = kind == "hardlink" ? ::link(t.constData(), l.constData()) :
		kind == "fifo" ? ::mkfifo(l.constData(), 0600) :
		kind == "directory" ? ::mkdir(l.constData(), 0700) :
		::symlink(t.constData(), l.constData());
	QCOMPARE(rc, 0);

	for (DatabaseLock::Mode m :
			{ DatabaseLock::Shared, DatabaseLock::Exclusive }) {
		QCOMPARE(codeOf(db, m), QString("database_lock_unavailable"));
		if (kind == "dangling") {
			QVERIFY(!QFile::exists(target));
			continue;
		}
		QCOMPARE(content(target), secret);
		QCOMPARE(mode(target), QString("644"));
	}
}

void test_service_database_lock::modeFollowsDatabase_data()
{
	QTest::addColumn<int>("database");
	QTest::addColumn<int>("existing");
	QTest::addColumn<QString>("expected");
	QTest::addColumn<QString>("command");
	QTest::newRow("private") << 0600 << 0 << "600" << "";
	QTest::newRow("group reads") << 0640 << 0 << "600" << "";
	QTest::newRow("all read") << 0644 << 0 << "600" << "";
	QTest::newRow("group writes") << 0660 << 0 << "660" << "";
	QTest::newRow("group writes, all read") << 0664 << 0 << "660" << "";
	QTest::newRow("all write") << 0666 << 0 << "666" << "";
	/* an existing file is never changed; 0644 is what every version
	 * before made, 0664 what its messages told the operator */
	QTest::newRow("old lock file") << 0600 << 0644 << "644" << "chmod 600";
	QTest::newRow("old lock file, group") << 0660 << 0644 << "644"
		<< "chmod 660";
	QTest::newRow("old advice") << 0660 << 0664 << "664" << "chmod 660";
	QTest::newRow("group too much") << 0600 << 0660 << "660" << "chmod 600";
	/* narrower than the database: no hole, no warning */
	QTest::newRow("group added") << 0660 << 0600 << "600" << "";
	QTest::newRow("same") << 0660 << 0660 << "660" << "";
}

void test_service_database_lock::modeFollowsDatabase()
{
	QFETCH(int, database);
	QFETCH(int, existing);
	QFETCH(QString, expected);
	QFETCH(QString, command);
	makeDb(database);
	QString lock = DatabaseLock::lockFileName(db);
	if (existing) {
		QFile f(lock);
		QVERIFY(f.open(QIODevice::WriteOnly));
		f.close();
		QCOMPARE(::chmod(QFile::encodeName(lock).constData(),
				mode_t(existing)), 0);
	}
	for (DatabaseLock::Mode m :
			{ DatabaseLock::Shared, DatabaseLock::Exclusive }) {
		QString code;
		QStringList w = lockWarnings([&]() { code = codeOf(db, m); });
		QCOMPARE(code, QString());
		QCOMPARE(mode(lock), expected);
		QCOMPARE(w.size(), command.isEmpty() ? 0 : 1);
		if (!w.isEmpty())
			QVERIFY2(w[0].contains(command + " '" + lock + "'"),
				CCHAR(w[0]));
	}
}

/* The lock is taken before the database is created */
void test_service_database_lock::lockFileOfANewDatabase()
{
	QCOMPARE(codeOf(db, DatabaseLock::Shared), QString());
	QCOMPARE(mode(DatabaseLock::lockFileName(db)), QString("600"));
}

/* Root opens the database of another user: the lock file is that user's,
 * so that the server of that user can lock it */
void test_service_database_lock::ownerFollowsDatabase()
{
	if (::geteuid() != 0)
		QSKIP("needs root");
	makeDb(0600);
	QCOMPARE(::chown(QFile::encodeName(db).constData(), 1000, 1000), 0);
	QCOMPARE(codeOf(db, DatabaseLock::Shared), QString());
	QFileInfo lock(DatabaseLock::lockFileName(db));
	QCOMPARE(lock.ownerId(), 1000u);
	QCOMPARE(lock.groupId(), 1000u);
	QCOMPARE(mode(lock.filePath()), QString("600"));

	/* an existing one of another owner stays; the warning names both
	 * commands */
	QByteArray l = QFile::encodeName(lock.filePath());
	QCOMPARE(::chown(l.constData(), 0, 0), 0);
	QCOMPARE(::chmod(l.constData(), 0644), 0);
	QStringList w = lockWarnings([&]() {
		QCOMPARE(codeOf(db, DatabaseLock::Shared), QString());
	});
	lock.refresh();
	QCOMPARE(lock.ownerId(), 0u);
	QCOMPARE(mode(lock.filePath()), QString("644"));
	QCOMPARE(w.size(), 1);
	QVERIFY2(w[0].contains("chown 1000:1000 '" + lock.filePath() + "'") &&
		w[0].contains("chmod 600 '" + lock.filePath() + "'"),
		CCHAR(w[0]));
}

void test_service_database_lock::ownerOfTheCopy_data()
{
	QTest::addColumn<bool>("possible");
	QTest::addColumn<QString>("expected");
	QTest::newRow("set") << true << "660";
	/* the group of this user is not the one of the database */
	QTest::newRow("cannot be set") << false << "600";
}

/* The copy holds the keys: for the same users as the database */
void test_service_database_lock::ownerOfTheCopy()
{
	QFETCH(bool, possible);
	QFETCH(QString, expected);
	if (::geteuid() != 0)
		QSKIP("needs root");
	makeOld();
	QByteArray f = QFile::encodeName(dbFile);
	QCOMPARE(::chown(f.constData(), 1000, 2000), 0);
	QCOMPARE(::chmod(f.constData(), 0660), 0);
	if (!possible)
		StagedFile::faultHook = [](enum StagedFile::step s,
				const QString &) {
			return s == StagedFile::owner_check;
		};
	openDatabase();
	QCOMPARE(copies().size(), 1);
	QFileInfo copy(copies()[0]);
	QCOMPARE(mode(copy.filePath()), expected);
	QCOMPARE(copy.ownerId(), possible ? 1000u : 0u);
	QCOMPARE(copy.groupId(), possible ? 2000u : 0u);
}

/* A regular file with other content, renamed to the name of the lock file
 * by somebody who may write in the directory: not emptied, not changed */
void test_service_database_lock::otherFileRefused()
{
	const QByteArray secret("-----BEGIN PRIVATE KEY-----\nabc\n");
	makeDb(0660);
	QString lock = DatabaseLock::lockFileName(db);
	QFile f(lock);
	QVERIFY(f.open(QIODevice::WriteOnly));
	QCOMPARE(f.write(secret), qint64(secret.size()));
	f.close();
	QCOMPARE(::chmod(QFile::encodeName(lock).constData(), 0600), 0);
	for (DatabaseLock::Mode m :
			{ DatabaseLock::Shared, DatabaseLock::Exclusive }) {
		QCOMPARE(codeOf(db, m), QString("database_lock_unavailable"));
		QCOMPARE(content(lock), secret);
		QCOMPARE(mode(lock), QString("600"));
	}
	/* zeros after a power loss are an empty hint */
	QVERIFY(f.open(QIODevice::WriteOnly));
	f.write(QByteArray(20, '\0'));
	f.close();
	QCOMPARE(codeOf(db, DatabaseLock::Shared), QString());
}
#endif

#ifdef Q_OS_LINUX
#define NEEDS_ROOT() do { \
	if (::geteuid() != 0) \
		QSKIP("needs root"); \
	QCOMPARE(::chmod(QFile::encodeName(QFileInfo(db).path()) \
			.constData(), 0777), 0); \
	} while (0)

/* Database svc:pki, svc is no member of pki, and a member of pki opens it
 * first: the lock file is readable for svc */
void test_service_database_lock::ownerCannotBeSet()
{
	NEEDS_ROOT();
	makeDb(0660);
	QCOMPARE(::chown(QFile::encodeName(db).constData(), 1000, 2000), 0);
	QString first, second;
	{
		AsUser member(1001, 2000);
		first = codeOf(db, DatabaseLock::Shared);
	}
	QCOMPARE(mode(DatabaseLock::lockFileName(db)), QString("644"));
	{
		AsUser owner(1000, 1000);
		second = codeOf(db, DatabaseLock::Exclusive);
	}
	QCOMPARE(first, QString());
	QCOMPARE(second, QString());
}

/* The group bits of a database with an ACL are the mask, not the rights
 * of the group: its users keep their access to the lock file */
void test_service_database_lock::databaseWithAcl()
{
	/* u::rw u:1234:rw g::- m::rw o::- */
	static const unsigned char acl[] = { 2, 0, 0, 0,
		1, 0, 6, 0, 0xff, 0xff, 0xff, 0xff, 2, 0, 6, 0, 0xd2, 4, 0, 0,
		4, 0, 0, 0, 0xff, 0xff, 0xff, 0xff,
		0x10, 0, 6, 0, 0xff, 0xff, 0xff, 0xff,
		0x20, 0, 0, 0, 0xff, 0xff, 0xff, 0xff };
	NEEDS_ROOT();
	makeDb(0600);
	if (::setxattr(QFile::encodeName(db).constData(),
			"system.posix_acl_access", acl, sizeof acl, 0) != 0)
		QSKIP("the file system has no ACLs");
	QCOMPARE(mode(db), QString("660"));
	QString lock = DatabaseLock::lockFileName(db), user;
	QCOMPARE(codeOf(db, DatabaseLock::Shared), QString());
	QCOMPARE(mode(lock), QString("644"));
	{
		AsUser named(1234, 1234);
		user = codeOf(db, DatabaseLock::Shared);
	}
	QCOMPARE(user, QString());
	QStringList w = lockWarnings([&]() {
		QCOMPARE(codeOf(db, DatabaseLock::Shared), QString());
	});
	QCOMPARE(w.size(), 1);
	QVERIFY2(w[0].contains("setfacl"), CCHAR(w[0]));

	/* a lock file of root, the database of a service user: the command
	 * keeps the service user in. getfacl and setfacl may be missing
	 * here: stand-ins, and the ACL copied by hand (without o::). */
	QByteArray l = QFile::encodeName(lock);
	QCOMPARE(::chown(QFile::encodeName(db).constData(), 1000, 1000), 0);
	w = lockWarnings([&]() {
		QCOMPARE(codeOf(db, DatabaseLock::Shared), QString());
	});
	QCOMPARE(w.size(), 1);
	QString cmd = w[0].mid(w[0].indexOf(": ") + 2);
	QVERIFY2(cmd.contains("getfacl -cp '" + QFileInfo(db)
		.canonicalFilePath() + "'"), CCHAR(cmd));
	QCOMPARE(QProcess::execute("sh", { "-c", "getfacl() { :; }; "
		"setfacl() { cat >/dev/null; }; " + cmd }), 0);
	QCOMPARE(::setxattr(l.constData(), "system.posix_acl_access", acl,
		sizeof acl, 0), 0);
	{
		AsUser owner(1000, 1000);
		user = codeOf(db, DatabaseLock::Exclusive);
	}
	QCOMPARE(user, QString());
	w = lockWarnings([&]() {
		QCOMPARE(codeOf(db, DatabaseLock::Shared), QString());
	});
	QCOMPARE(w, QStringList());
}

/* The lock file of a database that is gone: no new database without a
 * lock */
void test_service_database_lock::unreadableWithoutDatabase()
{
	NEEDS_ROOT();
	QFile f(DatabaseLock::lockFileName(db));
	QVERIFY(f.open(QIODevice::WriteOnly));
	f.close();
	QCOMPARE(::chmod(QFile::encodeName(f.fileName()).constData(), 0600), 0);
	QString code;
	{
		AsUser user(1001, 1001);
		code = codeOf(db, DatabaseLock::Shared);
	}
	QCOMPARE(code, QString("database_lock_unavailable"));
}

/* Another user has just made the lock file and not yet given it its
 * owner and mode: wait for it instead of refusing */
void test_service_database_lock::freshFileOfAnotherUser()
{
	NEEDS_ROOT();
	makeDb(0666);
	QFile f(DatabaseLock::lockFileName(db));
	QVERIFY(f.open(QIODevice::WriteOnly));
	f.close();
	QByteArray lock = QFile::encodeName(f.fileName());
	QCOMPARE(::chmod(lock.constData(), 0600), 0);
	QString code;
	std::thread creator([lock]() {
		std::this_thread::sleep_for(std::chrono::milliseconds(40));
		if (::chmod(lock.constData(), 0666) != 0)
			qWarning() << "chmod failed";
	});
	{
		AsUser user(1001, 1001);
		code = codeOf(db, DatabaseLock::Shared);
	}
	creator.join();
	QCOMPARE(code, QString());
}
#endif

XCA_SERVICE_TEST_MAIN(test_service_database_lock)
#include "test_service_database_lock.moc"
