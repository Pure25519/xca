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

#include "lib/audit.h"
#include "lib/database_model.h"
#include "lib/db_key.h"
#include "lib/db_x509.h"
#include "lib/exception.h"
#include "lib/func_base.h"
#include "lib/index_check.h"
#include "lib/issuance.h"
#include "lib/issuer_state.h"
#include "lib/pki_x509.h"
#include "lib/pki_evp.h"
#include "lib/sql.h"
#include "lib/test_seams.h"
#include "ServiceTestCase.h"

class test_service_index_check : public ServiceTestCase
{
	Q_OBJECT

	ServiceContext ctx{ ServiceContext::cli, "os:service-test" };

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
	static QVariant value(const QString &statement)
	{
		QSqlQuery q(statement);
		return q.next() ? q.value(0) : QVariant();
	}
	static int reindexEntries();
	/* two rows that an index of revocations calls unique */
	static bool duplicates(const QSqlDatabase &db =
					QSqlDatabase::database());
	pki_x509 *issue(const QString &cn, pki_x509 *signer,
			pki_key *key = nullptr);
	bool loadDump(const QString &dump, const QString &file);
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
	void damagedIndexIsRepaired();
	void changedByteInTheSettingsIndex();
	void indexOnThePageOfAnotherTable();
	void repairThatFailsChangesNothing_data();
	void repairThatFailsChangesNothing();
	void olderDatabaseIsNotUpgraded();
	void messageNamesTheWayOut();
	void nothingIsRewrittenWithAFinding();
	void passwordChangeWithALyingIndex();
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
	/* no repair: REINDEX cannot make the duplicates unique */
	QVERIFY(duplicates());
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
	QVERIFY(duplicates());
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
	QVERIFY(duplicates());
	reopenDatabase();
	{
		QSqlDatabase other = QSqlDatabase::addDatabase("QSQLITE",
							"other");
		other.setDatabaseName(dbFile);
		QVERIFY(other.open());
		QVERIFY(sql("DELETE FROM revocations", other));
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
	QVERIFY(duplicates());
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

int test_service_index_check::reindexEntries()
{
	return value("SELECT COUNT(*) FROM audit_log "
			"WHERE action='database.reindex'").toInt();
}

bool test_service_index_check::duplicates(const QSqlDatabase &db)
{
	QString row = "INSERT INTO revocations (caId, serial, date, "
		"reasonBit) VALUES (1, '0A', '20260101000000Z', 0)";
	return sql(row, db) && sql(row, db) &&
		sql("PRAGMA writable_schema=ON", db) &&
		sql("UPDATE sqlite_master SET sql='CREATE UNIQUE INDEX "
			"i_revocations_caId_serial ON revocations "
			"(caId, serial)' WHERE name='i_revocations_caId_serial'",
			db) &&
		sql("PRAGMA writable_schema=RESET", db);
}

bool test_service_index_check::loadDump(const QString &dump,
		const QString &file)
{
	QProcess load;
	load.start(QCoreApplication::applicationDirPath() + "/sql_exec",
		{ file, QString(SERVICE_TEST_DATA) + "/" + dump });
	return load.waitForFinished(30000) && load.exitCode() == 0;
}

void test_service_index_check::damagedIndexIsRepaired()
{
	QVERIFY(lyingRevocations());
	warning->takeNotices();
	reopenDatabase();
	QStringList warned = warning->takeNotices();
	QCOMPARE(warned.filter("[database_reindexed]").size(), 1);
	QVERIFY2(warned.filter("[database_reindexed]")[0]
			.contains("revocations"), qPrintable(warned.join(" ")));
	QCOMPARE(warned.filter("[database_index_").size(), 0);
	QCOMPARE(found(), QStringList());
	QCOMPARE(refused({ "revocations" }), QString("<passed>"));
	QCOMPARE(reindexEntries(), 1);
	QString params = value("SELECT params FROM audit_log "
		"WHERE action='database.reindex'").toString();
	QVERIFY2(params.contains("\"tables\":\"revocations\"") &&
		params.contains("\"count\":1") &&
		params.contains("\"findings\":\"revocations: "),
		qPrintable(params));
	QCOMPARE(value("SELECT COUNT(*) FROM revocations INDEXED BY "
		"i_revocations_caId_serial WHERE caId=1 AND serial='0A'")
			.toInt(), 1);
	/* the row written by hand has no entry: the check of the log says so,
	 * but the chain is sound */
	QCOMPARE(AuditLog::verify().firstBrokenSeq, qint64(0));
	/* nothing is left to repair */
	reopenDatabase();
	QCOMPARE(reindexEntries(), 1);
}

/* The unique index of settings, changed in the file: the settings are read
 * from the table, so the password of the database is still found */
void test_service_index_check::changedByteInTheSettingsIndex()
{
	QString hash = value("SELECT value FROM settings NOT INDEXED "
			"WHERE key_='pwhash'").toString();
	qint64 size = value("PRAGMA page_size").toLongLong();
	qint64 page = value("SELECT rootpage FROM sqlite_master WHERE "
		"name='sqlite_autoindex_settings_1'").toLongLong();
	QVERIFY(!hash.isEmpty() && page > 1);
	Database.close();
	QFile f(dbFile);
	QVERIFY(f.open(QIODevice::ReadWrite));
	QVERIFY(f.seek((page - 1) * size));
	QByteArray data = f.read(size);
	int at = data.indexOf("pwhash");
	QVERIFY(at >= 0);
	QVERIFY(f.seek((page - 1) * size + at));
	QCOMPARE(f.write("pwhasi"), qint64(6));
	f.close();
	openDatabase();
	QCOMPARE(reindexEntries(), 1);
	QCOMPARE(found(), QStringList());
	QCOMPARE(value("SELECT value FROM settings WHERE key_='pwhash'")
			.toString(), hash);
}

/* REINDEX of requests would write over private_keys, and the check of
 * requests alone would then say ok */
void test_service_index_check::indexOnThePageOfAnotherTable()
{
	db_key *keys = Database.model<db_key>();
	for (const char *name : { "one", "two" })
		QVERIFY(keys->newKey(keyjob("EC:prime256v1"), name));
	/* changed while the database is closed: the VACUUM of a closing
	 * program would give every index a page of its own again */
	Database.close();
	{
		QSqlDatabase db = QSqlDatabase::addDatabase("QSQLITE",
							"raw");
		db.setDatabaseName(dbFile);
		QVERIFY(db.open());
		QVERIFY(sql("PRAGMA writable_schema=ON", db));
		QVERIFY(sql("UPDATE sqlite_master SET rootpage=(SELECT "
			"rootpage FROM sqlite_master WHERE "
			"name='private_keys') WHERE name='i_requests_item'",
			db));
	}
	QSqlDatabase::removeDatabase("raw");
	warning->takeNotices();
	openDatabase();
	QCOMPARE(reindexEntries(), 0);
	QCOMPARE(warning->takeNotices().filter("[database_reindexed]").size(),
		0);
	QCOMPARE(found(), QStringList("requests database_index_damaged"));
	QCOMPARE(value("SELECT COUNT(*) FROM private_keys").toInt(), 2);
	for (const char *name : { "one", "two" }) {
		pki_evp *key = dynamic_cast<pki_evp *>(
				Database.model<db_key>()->getByName(name));
		QVERIFY(key);
		EVP_PKEY *clear = key->decryptKey();
		QVERIFY(clear);
		EVP_PKEY_free(clear);
	}
}

void test_service_index_check::repairThatFailsChangesNothing_data()
{
	QTest::addColumn<QString>("why");

	QTest::newRow("REINDEX fails on duplicates") << "duplicates";
	QTest::newRow("the commit fails") << "commit";
	QTest::newRow("a trigger") << "trigger";
}

/* The database opens, the findings stay and nothing says it was repaired */
void test_service_index_check::repairThatFailsChangesNothing()
{
	QFETCH(QString, why);
	QVERIFY(why == "duplicates" ? duplicates() : lyingRevocations());
	if (why == "trigger")
		QVERIFY(sql("CREATE TRIGGER zz AFTER INSERT ON items BEGIN "
			"SELECT 1; END"));
	if (why == "commit")
		TestSeams::injectNestedRollback();
	warning->takeNotices();
	reopenDatabase();
	QVERIFY(!TestSeams::injectionPending());
	QStringList warned = warning->takeNotices();
	QCOMPARE(warned.filter("[database_reindexed]").size(), 0);
	QCOMPARE(warned.filter("[database_index_damaged]").size(), 1);
	QVERIFY(found().contains("revocations database_index_damaged"));
	QCOMPARE(reindexEntries(), 0);
}

/* A database of an older schema is not migrated with damaged indexes, and no
 * copy of it stays */
void test_service_index_check::olderDatabaseIsNotUpgraded()
{
	QString file = QFileInfo(dbFile).absolutePath() + "/old.xdb";
	QVERIFY(loadDump("schema8-bxc3.sql", file));
	Database.close();
	{
		QSqlDatabase db = QSqlDatabase::addDatabase("QSQLITE",
							"old");
		db.setDatabaseName(file);
		QVERIFY(db.open());
		QVERIFY(duplicates(db));
	}
	QSqlDatabase::removeDatabase("old");
	QString code;
	pwdialog->expect(dbPassword);
	try {
		Database.open(file);
	} catch (serviceError &err) {
		code = err.code;
	}
	QCOMPARE(code, QString("database_index_damaged"));
	QCOMPARE(QDir(QFileInfo(file).absolutePath())
			.entryList({ "old.xdb.*" }, QDir::Files)
			.filter(".bak"), QStringList());
	{
		QSqlDatabase db = QSqlDatabase::addDatabase("QSQLITE",
							"old");
		db.setDatabaseName(file);
		QVERIFY(db.open());
		QSqlQuery q("SELECT value FROM settings "
				"WHERE key_='bxc_schema'", db);
		QVERIFY(q.next());
		QCOMPARE(q.value(0).toString(), QString("3"));
	}
	QSqlDatabase::removeDatabase("old");
}

pki_x509 *test_service_index_check::issue(const QString &cn,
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
	spec.extensions.basicCA = signer ? ExtensionSpec::bc_not_ca :
					ExtensionSpec::bc_ca;
	spec.extensions.keyUsage << (signer ? "digitalSignature" :
						"keyCertSign");
	return Database.model<db_x509>()->newCert(ctx, spec);
}

static QString messageOf(const QStringList &tables)
{
	try {
		IndexCheck::refuse(tables);
	} catch (serviceError &err) {
		return err.getString();
	}
	return QString();
}

/* The table, the first message and what to do about it */
void test_service_index_check::messageNamesTheWayOut()
{
	QVERIFY(duplicates());
	reopenDatabase();
	QString message = messageOf({ "revocations" });
	QVERIFY2(message.contains("table revocations") &&
		message.contains("non-unique entry") &&
		message.contains("The repair failed"), qPrintable(message));
	QVERIFY(sql("CREATE TRIGGER \"a\"\"b\" AFTER INSERT ON items "
			"BEGIN SELECT 1; END"));
	reopenDatabase();
	message = messageOf({});
	QVERIFY2(message.contains("DROP TRIGGER \"a\"\"b\""),
		qPrintable(message));
}

/* Neither the repair of the issuer state nor the filter columns are
 * written */
void test_service_index_check::nothingIsRewrittenWithAFinding()
{
	pki_x509 *root = issue("Root", nullptr);
	pki_x509 *alice = issue("alice", root);
	Database.model<db_x509>()->revoke(ctx, alice, x509rev());
	pki_x509 *second = issue("Root", nullptr, root->getRefKey());
	QVERIFY(sql("DELETE FROM revocations WHERE caId=" +
			second->getSqlItemId().toString()));
	QVERIFY(sql("DELETE FROM cert_index"));
	QVERIFY(sql("CREATE TRIGGER zz AFTER INSERT ON items BEGIN "
			"SELECT 1; END"));
	reopenDatabase();
	IssuerState::heal(ctx);
	QCOMPARE(value("SELECT COUNT(*) FROM revocations").toInt(), 1);
	QCOMPARE(value("SELECT COUNT(*) FROM cert_index").toInt(), 0);
	/* both happen without the finding */
	QVERIFY(sql("DROP TRIGGER zz"));
	reopenDatabase();
	IssuerState::heal(ctx);
	QCOMPARE(value("SELECT COUNT(*) FROM revocations").toInt(), 2);
	QVERIFY(value("SELECT COUNT(*) FROM cert_index").toInt() > 0);
}

/* Changed by another program after the opening: the UPDATE of one key would
 * go to the row of the other one */
void test_service_index_check::passwordChangeWithALyingIndex()
{
	db_key *keys = Database.model<db_key>();
	for (const char *name : { "one", "two" })
		QVERIFY(keys->newKey(keyjob("EC:prime256v1"), name));
	QSqlQuery q("SELECT item FROM private_keys ORDER BY item");
	QStringList items;
	while (q.next())
		items << q.value(0).toString();
	q.finish();
	QCOMPARE(items.size(), 2);
	QString swapped = QString("(CASE item WHEN %1 THEN %2 WHEN %2 THEN "
			"%1 ELSE item END)").arg(items[0], items[1]);
	QString before = value("SELECT group_concat(private) FROM "
			"private_keys NOT INDEXED").toString();
	{
		QSqlDatabase other = QSqlDatabase::addDatabase("QSQLITE",
							"other");
		other.setDatabaseName(dbFile);
		QVERIFY(other.open());
		QVERIFY(lyingIndex("i_private_keys_item", "private_keys",
			swapped, "(item)", other));
	}
	QSqlDatabase::removeDatabase("other");
	QString code;
	try {
		keys->changeDatabasePassword(Passwd("another password"));
	} catch (serviceError &err) {
		code = err.code;
	}
	QCOMPARE(code, QString("database_index_damaged"));
	QCOMPARE(value("SELECT group_concat(private) FROM private_keys "
			"NOT INDEXED").toString(), before);
	/* the old password still decrypts both, read without the damage */
	QVERIFY(sql("REINDEX private_keys"));
	for (const char *name : { "one", "two" }) {
		pki_evp *key = dynamic_cast<pki_evp *>(keys->getByName(name));
		QVERIFY(key);
		EVP_PKEY *clear = key->decryptKey();
		QVERIFY(clear);
		EVP_PKEY_free(clear);
	}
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
	QVERIFY(loadDump(dump, file));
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
