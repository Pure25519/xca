/* vi: set sw=4 ts=4:
 *
 * The integrity check of the database (BTD-372): an index or a trigger that
 * says something else than the tables is found at the opening and stays
 * known until the database is opened again.
 */

#include <QFile>
#include <QSqlDatabase>
#include <QSqlError>
#include <QSqlQuery>

#include "lib/database_model.h"
#include "lib/exception.h"
#include "lib/index_check.h"
#include "ServiceTestCase.h"

class test_service_index_check : public ServiceTestCase
{
	Q_OBJECT

	static bool sql(const QString &statement,
			const QSqlDatabase &db = QSqlDatabase::database())
	{
		QSqlQuery q(db);
		if (q.exec(statement))
			return true;
		qCritical() << statement << q.lastError().text();
		return false;
	}
	/* The content of one index, the text of another. On the program's
	 * connection, which keeps its schema afterwards */
	static bool lyingIndex(const QString &name, const QString &table,
			const QString &content, const QString &claimed,
			const QSqlDatabase &db = QSqlDatabase::database());
	/* A revocation row with an index that does not have it */
	static bool lyingRevocations(
			const QSqlDatabase &db = QSqlDatabase::database());
	static QStringList found();
	static QString refused(const QStringList &tables);

  private slots:
	void cleanDatabaseHasNoProblem();
	void damagedIndexIsFoundAtTheOpening();
	void foreignObjectsAreNoFinding();
	void schemaRule_data();
	void schemaRule();
	void findingStaysUntilTheNextOpening();
	void commitOfAnotherProgramIsChecked();
	void heldDatabaseIsNotChecked();
	void warningNamesTheTable();
	void dumpsAreClean_data();
	void dumpsAreClean();
};

bool test_service_index_check::lyingIndex(const QString &name,
		const QString &table, const QString &content,
		const QString &claimed, const QSqlDatabase &db)
{
	QString create = QString("CREATE INDEX %1 ON " + table + " %2");
	QString text = create.arg(name, claimed);

	return sql("DROP INDEX IF EXISTS " + name, db) &&
		sql(create.arg(name, content), db) &&
		sql("PRAGMA writable_schema=ON", db) &&
		sql(QString("UPDATE sqlite_master SET sql='%1' WHERE name='%2'")
			.arg(text.replace("'", "''"), name), db) &&
		sql("PRAGMA writable_schema=RESET", db);
}

bool test_service_index_check::lyingRevocations(const QSqlDatabase &db)
{
	return sql("INSERT INTO revocations (caId, serial, date, reasonBit) "
			"VALUES (1, '0A', '20260101000000Z', 0)", db) &&
		lyingIndex("i_revocations_caId_serial", "revocations",
			"(caId, reasonBit)", "(caId, serial)", db);
}

/* "table code" of every problem */
QStringList test_service_index_check::found()
{
	QStringList list;
	for (const IndexCheck::Problem &p : IndexCheck::problems())
		list << p.table + " " + p.code;
	return list;
}

QString test_service_index_check::refused(const QStringList &tables)
{
	try {
		IndexCheck::refuse(tables);
	} catch (serviceError &err) {
		return err.code;
	}
	return "<passed>";
}

void test_service_index_check::cleanDatabaseHasNoProblem()
{
	reopenDatabase();
	QCOMPARE(found(), QStringList());
	QCOMPARE(refused({ "revocations", "certs" }), QString("<passed>"));
}

void test_service_index_check::damagedIndexIsFoundAtTheOpening()
{
	QVERIFY(lyingRevocations());
	warning->takeNotices();
	reopenDatabase();
	QCOMPARE(found(),
		QStringList("revocations database_index_damaged"));
	QCOMPARE(refused({ "certs", "revocations" }),
		QString("database_index_damaged"));
	/* another table is not concerned */
	QCOMPARE(refused({ "certs" }), QString("<passed>"));
}

/* Tables and views of other programs, whatever they hold, are none of our
 * business: one finding, the one of revocations */
void test_service_index_check::foreignObjectsAreNoFinding()
{
	QVERIFY(sql("CREATE TABLE other (a TEXT)"));
	QVERIFY(sql("CREATE VIEW other_view AS SELECT a FROM other"));
	QVERIFY(sql("PRAGMA writable_schema=ON"));
	QVERIFY(sql("UPDATE sqlite_master SET sql="
		"'CREATE TABLE other (a TEXT COLLATE nosuch)' "
		"WHERE name='other'"));
	QVERIFY(sql("PRAGMA writable_schema=RESET"));
	QVERIFY(lyingRevocations());
	reopenDatabase();
	QCOMPARE(found(),
		QStringList("revocations database_index_damaged"));
}

void test_service_index_check::schemaRule_data()
{
	QTest::addColumn<QStringList>("change");
	QTest::addColumn<QString>("named");

	QTest::newRow("trigger on a table of the program") << QStringList(
		"CREATE TRIGGER \"Zz\" AFTER INSERT ON settings BEGIN "
		"DELETE FROM revocations; END") << "trigger 'Zz'";
	QTest::newRow("trigger on a foreign table") << QStringList({
		"CREATE TABLE other (a)",
		"CREATE TRIGGER zz AFTER INSERT ON other BEGIN "
		"DELETE FROM revocations; END" }) << "trigger 'zz'";
	QTest::newRow("view with the name of a table") << QStringList({
		"DROP TABLE saved_queries",
		"CREATE VIEW Saved_Queries AS SELECT 1 AS name" })
		<< "'Saved_Queries' is no table";
}

void test_service_index_check::schemaRule()
{
	QFETCH(QStringList, change);
	QFETCH(QString, named);
	for (const QString &statement : change)
		QVERIFY(sql(statement));
	warning->takeNotices();
	reopenDatabase();
	QCOMPARE(found(), QStringList(" database_index_damaged"));
	QVERIFY2(IndexCheck::problems()[0].message.contains(named),
		qPrintable(IndexCheck::problems()[0].message));
	/* a finding of the whole file concerns every table */
	QCOMPARE(refused({}), QString("database_index_damaged"));
}

/* Repaired by another program: the objects in memory were loaded through
 * the damaged index, so the finding stays */
void test_service_index_check::findingStaysUntilTheNextOpening()
{
	QVERIFY(lyingRevocations());
	reopenDatabase();
	{
		QSqlDatabase other = QSqlDatabase::addDatabase("QSQLITE",
							"other");
		other.setDatabaseName(dbFile);
		QVERIFY(other.open());
		QVERIFY(sql("REINDEX revocations", other));
	}
	QSqlDatabase::removeDatabase("other");
	QCOMPARE(refused({ "revocations" }),
		QString("database_index_damaged"));
	reopenDatabase();
	QCOMPARE(found(), QStringList());
}

void test_service_index_check::commitOfAnotherProgramIsChecked()
{
	QCOMPARE(refused({ "revocations", "certs" }), QString("<passed>"));
	{
		QSqlDatabase other = QSqlDatabase::addDatabase("QSQLITE",
							"other");
		other.setDatabaseName(dbFile);
		QVERIFY(other.open());
		QVERIFY(lyingRevocations(other));
	}
	QSqlDatabase::removeDatabase("other");
	QCOMPARE(refused({ "certs" }), QString("<passed>"));
	QCOMPARE(refused({ "certs", "revocations" }),
		QString("database_index_damaged"));
}

/* A check that another program keeps from reading says nothing about the
 * database, and no further table is tried */
void test_service_index_check::heldDatabaseIsNotChecked()
{
	QProcess other;
	other.start(QCoreApplication::applicationDirPath() + "/sql_exec",
		{ dbFile, "-c", "BEGIN EXCLUSIVE", "-c", "SELECT 'locked'",
		"--sleep", "20" });
	QVERIFY(other.waitForReadyRead(10000));
	QVERIFY(sql("PRAGMA busy_timeout=100"));
	IndexCheck::reset();
	QElapsedTimer timer;
	timer.start();
	IndexCheck::checkAll();
	QVERIFY(timer.elapsed() < 2000);
	other.kill();
	other.waitForFinished();
	QVERIFY(IndexCheck::problems().size() > 1);
	for (const IndexCheck::Problem &p : IndexCheck::problems())
		QCOMPARE(p.code, QString("database_index_unchecked"));
	/* it stays, as a finding does */
	QCOMPARE(refused({ "revocations" }),
		QString("database_index_unchecked"));
}

void test_service_index_check::warningNamesTheTable()
{
	QVERIFY(lyingRevocations());
	warning->takeNotices();
	reopenDatabase();
	QStringList warned = warning->takeNotices()
			.filter("[database_index_damaged]");
	QCOMPARE(warned.size(), 1);
	QVERIFY2(warned[0].contains("revocations"), qPrintable(warned[0]));
	/* in the GUI a message box */
	struct Gui {
		Gui() { is_gui_app = true; }
		~Gui() { is_gui_app = false; }
	} gui;
	warning->expectMessage("table revocations of the database is damaged");
	reopenDatabase();
}

void test_service_index_check::dumpsAreClean_data()
{
	QTest::addColumn<QString>("dump");
	for (const char *dump : { "audit-legacy-spelling.sql",
			"schema8-bxc2.sql", "schema8-bxc3-mldsa.sql",
			"schema8-bxc3-mldsa51.sql", "schema8-bxc3.sql",
			"schema8-fork.sql", "schema8-legacy-keys.sql" })
		QTest::newRow(dump) << dump;
}

/* The databases of older builds do not count as damaged */
void test_service_index_check::dumpsAreClean()
{
	QFETCH(QString, dump);
	QString file = dbFile + ".dump";
	QProcess load;
	load.start(QCoreApplication::applicationDirPath() + "/sql_exec",
		{ file, QString(SERVICE_TEST_DATA) + "/" + dump });
	QVERIFY(load.waitForFinished(30000));
	QCOMPARE(load.exitCode(), 0);
	Database.close();
	{
		QSqlDatabase db = QSqlDatabase::addDatabase("QSQLITE");
		db.setDatabaseName(file);
		QVERIFY(db.open());
		IndexCheck::reset();
		IndexCheck::checkAll();
		QCOMPARE(found(), QStringList());
		db.close();
	}
	QSqlDatabase::removeDatabase(QSqlDatabase::defaultConnection);
	IndexCheck::reset();
}

XCA_SERVICE_TEST_MAIN(test_service_index_check)
#include "test_service_index_check.moc"
