/* vi: set sw=4 ts=4:
 *
 * The lock of a local database and its schema migration (BTD-346):
 *  - the write lock of SQLite holds for the whole migration, the copy of
 *    the old file included;
 *  - the lock file is a regular file of its own: a symlink, a hard link
 *    or anything else at its path is refused and stays as it was;
 *  - its mode and owner follow the database: who may not write the
 *    database can neither read nor lock the lock file.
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

#include "lib/database_lock.h"
#include "lib/database_model.h"
#include "lib/exception.h"
#include "lib/test_seams.h"

#include "ServiceTestCase.h"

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

  private slots:
	void init();
	void cleanup();
	void migrationKeepsTheWriteLock();
	void migrationWithoutTheLockFails();
#ifndef Q_OS_WIN
	void copyKeepsMode();
	void foreignLockFileRefused_data();
	void foreignLockFileRefused();
	void modeFollowsDatabase_data();
	void modeFollowsDatabase();
	void lockFileOfANewDatabase();
	void ownerFollowsDatabase();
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
	QTest::newRow("private") << 0600 << 0 << "600";
	QTest::newRow("group reads") << 0640 << 0 << "600";
	QTest::newRow("all read") << 0644 << 0 << "600";
	QTest::newRow("group writes") << 0660 << 0 << "660";
	QTest::newRow("group writes, all read") << 0664 << 0 << "660";
	QTest::newRow("all write") << 0666 << 0 << "666";
	/* 0644 is what every version before made */
	QTest::newRow("old lock file") << 0600 << 0644 << "600";
	QTest::newRow("old lock file, group") << 0660 << 0644 << "660";
	/* the database was opened up for a group later */
	QTest::newRow("group added") << 0660 << 0600 << "660";
	/* a mode that somebody chose stays */
	QTest::newRow("chosen mode") << 0600 << 0664 << "664";
}

void test_service_database_lock::modeFollowsDatabase()
{
	QFETCH(int, database);
	QFETCH(int, existing);
	QFETCH(QString, expected);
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
		QCOMPARE(codeOf(db, m), QString());
		QCOMPARE(mode(lock), expected);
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
}
#endif

XCA_SERVICE_TEST_MAIN(test_service_database_lock)
#include "test_service_database_lock.moc"
