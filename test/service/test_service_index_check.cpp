/* vi: set sw=4 ts=4:
 *
 * The integrity check of the database (BTD-372): an index or a trigger that
 * says something else than the tables is found at the opening and stays
 * known until the database is opened again.
 */

#include <QCryptographicHash>
#include <QFile>
#include <QSqlDatabase>
#include <QSqlError>
#include <QSqlQuery>

#include "lib/audit.h"
#include "lib/crl_policy.h"
#include "lib/database_model.h"
#include "lib/db_crl.h"
#include "lib/db_key.h"
#include "lib/db_temp.h"
#include "lib/db_x509req.h"
#include "lib/db_x509.h"
#include "lib/exception.h"
#include "lib/func_base.h"
#include "lib/index_check.h"
#include "lib/issuance.h"
#include "lib/issuer_state.h"
#include "lib/profile_store.h"
#include "lib/saved_queries.h"
#include "lib/request.h"
#include "lib/pki_x509.h"
#include "lib/pki_crl.h"
#include "lib/pki_evp.h"
#include "lib/pki_temp.h"
#include "lib/template.h"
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
	/* as GUI Cancel: nothing is verified */
	void openWithoutPassword();
	static QVariant intact(const QString &table)
	{
		return value(QString("PRAGMA integrity_check(\"%1\")")
				.arg(table));
	}
	/* the index of one table gets the root page of another table, while
	 * the database is closed */
	bool shareRoot(const QString &index, const QString &table);
	/* two keys and an index of private_keys that names the other row */
	bool swapKeyIndex();
	/* The index on column of table does not have the row where
	 * "column != value" is false */
	static bool hiddenRow(const QString &table, const QString &column,
			const QString &where)
	{
		QString name = "i_" + table + "_" + column;
		return lyingIndex(name, table,
			QString("(%1) WHERE %2").arg(column, where),
			"(" + column + ")");
	}
	static QString errorOf(const std::function<void()> &call)
	{
		try {
			call();
		} catch (serviceError &err) {
			return err.code;
		}
		return "<done>";
	}
	static QString keyRows()
	{
		return value("SELECT group_concat(item || ' ' || ownPass || "
			"' ' || private) FROM private_keys NOT INDEXED")
			.toString();
	}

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
	void olderDatabaseIsNotUpgraded_data();
	void olderDatabaseIsNotUpgraded();
	void messageNamesTheWayOut();
	void nothingIsRewrittenWithAFinding();
	void passwordChangeWithALyingIndex();
	void noRepairWithout_data();
	void noRepairWithout();
	void olderDatabaseIsRepaired_data();
	void olderDatabaseIsRepaired();
	void foreignFailingCheckStopsTheRepair();
	void sharedPageBehindAForeignObject();
	void ioErrorStopsTheRepair();
	void ioErrorStillOpens();
	void nothingIsCommittedWithAFinding();
	void damagedStampIndex();
	void deletionWithALyingIndex();
	void keysAreReadFromTheirOwnRows();
	void changeGoesToItsOwnRow();
	void noVacuumWithAProblem();
	void damagedTableStopsTheSignature_data();
	void damagedTableStopsTheSignature();
	void oneCheckAfterAForeignCommit();
	void verificationNamesTheDamage();
	void repairNamesTheCrlsToSignAgain();
	void auditCheckWritesNothing();
	void dumpHasTheKeyAnIndexHides();
	void certificateKeepsItsOwnKey();
	void unusedKeysWithAProblem();
	void importedCrlFindsAHiddenCa();
	void crlDaysGoToTheirOwnCa();
	void oldCrlSettingsStayWithAProblem();
	void crlSettingsAreReadFromTheTable();
	void everyDeletionIsRefused_data();
	void everyDeletionIsRefused();
	void replacingAKeyIsRefused();
	void lockDuringADeletionPasses();
	void indexOfAnotherProgramCannotBeRepaired();
	void halfLoadedAsksForEveryCrl();
	void unreadableRevocationNamesEveryCa();
	void documentedRecipes();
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

static QString messageOf(const QStringList &tables)
{
	try {
		IndexCheck::refuse(tables);
	} catch (serviceError &err) {
		return err.getString();
	}
	return QString();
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
	QVERIFY(sql("CREATE INDEX other_a ON other (a)"));
	QVERIFY(sql("PRAGMA writable_schema=ON"));
	QVERIFY(sql("UPDATE sqlite_master SET sql="
		"'CREATE TABLE other (a TEXT COLLATE nosuch)' "
		"WHERE name='other'"));
	QVERIFY(sql("PRAGMA writable_schema=RESET"));
	reopenDatabase();
	QCOMPARE(found(), QStringList());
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
	QTest::newRow("trigger whose type is spelled TRIGGER") <<
		QStringList({ "CREATE TRIGGER Yy AFTER INSERT ON settings "
		"BEGIN DELETE FROM revocations; END",
		"PRAGMA writable_schema=ON",
		"UPDATE sqlite_master SET type='TRIGGER' WHERE name='Yy'",
		"PRAGMA writable_schema=RESET" }) << "trigger 'Yy'";
	QTest::newRow("view with the name of a table") << QStringList({
		"DROP TABLE saved_queries",
		"CREATE VIEW Saved_Queries AS SELECT 1 AS name" })
		<< "'Saved_Queries' is no table";
}

void test_service_index_check::schemaRule()
{
	QFETCH(QStringList, change);
	QFETCH(QString, named);
	/* on a closed database: the VACUUM of a closing program drops a
	 * trigger whose type is spelled otherwise */
	Database.close();
	{
		QSqlDatabase db = QSqlDatabase::addDatabase("QSQLITE",
							"raw");
		db.setDatabaseName(dbFile);
		QVERIFY(db.open());
		for (const QString &statement : change)
			QVERIFY(sql(statement, db));
	}
	QSqlDatabase::removeDatabase("raw");
	warning->takeNotices();
	openDatabase();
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
	reopenDatabase();
	{
		QSqlDatabase other = QSqlDatabase::addDatabase("QSQLITE",
							"other");
		other.setDatabaseName(dbFile);
		QVERIFY(other.open());
		QVERIFY(sql("CREATE TRIGGER zz AFTER INSERT ON items BEGIN "
			"SELECT 1; END", other));
	}
	QSqlDatabase::removeDatabase("other");
	QCOMPARE(refused({ "certs" }), QString("database_index_damaged"));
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
	QVERIFY2(messageOf({ "revocations" }).contains(
		"Another program held the database"),
		qPrintable(messageOf({ "revocations" })));

	/* an I/O error ends the check at its table: that one and the later
	 * ones are not checked, the earlier ones were */
	IndexCheck::reset();
	TestSeams::failCheckOf("certs");
	IndexCheck::checkAll();
	QVERIFY(found().contains("certs database_index_unchecked"));
	QVERIFY(found().contains("revocations database_index_unchecked"));
	QCOMPARE(found().filter("items "), QStringList());
	/* checked again, as before a repair */
	IndexCheck::recheck();
	QCOMPARE(found(), QStringList());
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
	QString before = keyRows();
	QVERIFY(shareRoot("i_requests_item", "private_keys"));
	warning->takeNotices();
	openDatabase();
	QCOMPARE(reindexEntries(), 0);
	QCOMPARE(warning->takeNotices().filter("[database_reindexed]").size(),
		0);
	QCOMPARE(found(), QStringList("requests database_index_damaged"));
	QCOMPARE(value("SELECT COUNT(*) FROM private_keys NOT INDEXED")
			.toInt(), 2);
	QCOMPARE(keyRows(), before);
	for (const char *name : { "one", "two" }) {
		pki_evp *key = dynamic_cast<pki_evp *>(
				Database.model<db_key>()->getByName(name));
		QVERIFY(key);
		EVP_PKEY *clear = key->decryptKey();
		QVERIFY(clear);
		QCOMPARE(EVP_PKEY_eq(clear, key->getPubKey()), 1);
		EVP_PKEY_free(clear);
	}
}

void test_service_index_check::repairThatFailsChangesNothing_data()
{
	QTest::addColumn<QString>("why");

	QTest::newRow("REINDEX fails on duplicates") << "duplicates";
	QTest::newRow("the commit fails") << "commit";
	QTest::newRow("a trigger") << "trigger";
	QTest::newRow("a second table that could be repaired") << "two";
}

/* The database opens, the findings stay and nothing says it was repaired */
void test_service_index_check::repairThatFailsChangesNothing()
{
	QFETCH(QString, why);
	QVERIFY(why == "duplicates" || why == "two" ?
		duplicates() : lyingRevocations());
	if (why == "two") {
		QVERIFY(Database.model<db_key>()->newKey(
				keyjob("EC:prime256v1"), "one"));
		QVERIFY(lyingIndex("i_items_stamp", "items", "(name)",
				"(stamp)"));
	}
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
	/* the file, not only what is known of it */
	QVERIFY(intact("revocations") != QVariant("ok"));
	if (why == "two")
		QVERIFY(intact("items") != QVariant("ok"));
}

void test_service_index_check::olderDatabaseIsNotUpgraded_data()
{
	QTest::addColumn<QString>("why");

	QTest::newRow("an index") << "index";
	QTest::newRow("a trigger") << "trigger";
	QTest::newRow("a table that cannot be checked") << "unchecked";
}

/* A database of an older schema is not migrated with damaged indexes, and no
 * copy of it stays */
void test_service_index_check::olderDatabaseIsNotUpgraded()
{
	QFETCH(QString, why);
	QString file = QFileInfo(dbFile).absolutePath() + "/old.xdb";
	QVERIFY(loadDump("schema8-bxc3.sql", file));
	Database.close();
	{
		QSqlDatabase db = QSqlDatabase::addDatabase("QSQLITE",
							"old");
		db.setDatabaseName(file);
		QVERIFY(db.open());
		if (why == "trigger")
			QVERIFY(sql("CREATE TRIGGER zz AFTER INSERT ON "
				"items BEGIN SELECT 1; END", db));
		else if (why == "index")
			QVERIFY(duplicates(db));
	}
	QSqlDatabase::removeDatabase("old");
	QString code;
	pwdialog->expect(dbPassword);
	if (why == "unchecked")
		TestSeams::failCheckOf("certs", 0, 2);
	try {
		Database.open(file);
	} catch (serviceError &err) {
		code = err.code;
	}
	QCOMPARE(code, QString(why == "unchecked" ?
		"database_index_unchecked" : "database_index_damaged"));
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
	if (signer)
		spec.extensions.keyUsage << "digitalSignature";
	else
		spec.extensions.keyUsage << "keyCertSign" << "cRLSign";
	return Database.model<db_x509>()->newCert(ctx, spec);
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

void test_service_index_check::openWithoutPassword()
{
	Database.close();
	pwdialog->expect("", pw_cancel);
	Database.open(dbFile);
}

bool test_service_index_check::shareRoot(const QString &index,
		const QString &table)
{
	bool ok;
	/* closed first: the VACUUM of a closing program would give every
	 * index a page of its own again */
	Database.close();
	{
		QSqlDatabase db = QSqlDatabase::addDatabase("QSQLITE",
							"raw");
		db.setDatabaseName(dbFile);
		ok = db.open() && sql("PRAGMA writable_schema=ON", db) &&
			sql(QString("UPDATE sqlite_master SET rootpage=(SELECT "
				"rootpage FROM sqlite_master WHERE name='%1') "
				"WHERE name='%2'").arg(table, index), db);
	}
	QSqlDatabase::removeDatabase("raw");
	return ok;
}

bool test_service_index_check::swapKeyIndex()
{
	db_key *keys = Database.model<db_key>();
	for (const char *name : { "one", "two" })
		if (!keys->newKey(keyjob("EC:prime256v1"), name))
			return false;
	QSqlQuery q("SELECT item FROM private_keys ORDER BY item");
	QStringList items;
	while (q.next())
		items << q.value(0).toString();
	q.finish();
	return items.size() == 2 && lyingIndex("i_private_keys_item",
		"private_keys", QString("(CASE item WHEN %1 THEN %2 WHEN %2 "
		"THEN %1 ELSE item END)").arg(items[0], items[1]), "(item)");
}

void test_service_index_check::noRepairWithout_data()
{
	QTest::addColumn<QString>("why");

	QTest::newRow("the password") << "password";
	QTest::newRow("leave: an audit check") << "audit";
	QTest::newRow("the write lock") << "held";
}

/* Nothing is repaired and no entry says so */
void test_service_index_check::noRepairWithout()
{
	QFETCH(QString, why);
	QVERIFY(lyingRevocations());
	Database.close();
	auto hash = [this]() {
		QFile f(dbFile);
		return f.open(QIODevice::ReadOnly) ?
			QCryptographicHash::hash(f.readAll(),
				QCryptographicHash::Sha256) : QByteArray();
	};
	QByteArray before = hash();
	{
		struct Guard {
			~Guard() {
				database_model::refuse_schema_upgrade = false;
			}
		} guard;
		OtherWriter writer;
		if (why == "password") {
			pwdialog->expect("", pw_cancel);
		} else {
			pwdialog->expect(dbPassword);
		}
		if (why == "audit")
			database_model::refuse_schema_upgrade = true;
		if (why == "held")
			QVERIFY(writer.start(dbFile, 30));
		warning->takeNotices();
		try {
			Database.open(dbFile);
		} catch (serviceError &err) {
			QFAIL(CCHAR(err.code + " " + err.getString()));
		}
		QCOMPARE(found(), QStringList(
				"revocations database_index_damaged"));
		QString message = messageOf({ "revocations" });
		QVERIFY2(message.contains("writable and while no other program")
			&& message.contains("An audit check does not repair") ==
				(why == "audit"), qPrintable(message));
		QCOMPARE(reindexEntries(), 0);
		QVERIFY(intact("revocations") != QVariant("ok"));
		if (why == "audit") {
			Database.close();
			QCOMPARE(hash(), before);
		}
	}
}

/* The copy is taken first, the entry follows the baseline */
void test_service_index_check::olderDatabaseIsRepaired_data()
{
	QTest::addColumn<QString>("dump");
	QTest::newRow("with an audit log") << "schema8-bxc3.sql";
	QTest::newRow("without an audit log") << "schema8-fork.sql";
}

void test_service_index_check::olderDatabaseIsRepaired()
{
	QFETCH(QString, dump);
	QString file = QFileInfo(dbFile).absolutePath() + "/old.xdb";
	QString current = value("SELECT value FROM settings "
			"WHERE key_='bxc_schema'").toString();
	QVERIFY(loadDump(dump, file));
	Database.close();
	{
		QSqlDatabase db = QSqlDatabase::addDatabase("QSQLITE",
							"old");
		db.setDatabaseName(file);
		QVERIFY(db.open());
		QVERIFY(lyingRevocations(db));
	}
	QSqlDatabase::removeDatabase("old");
	warning->takeNotices();
	pwdialog->expect(dbPassword);
	Database.open(file);
	QCOMPARE(warning->takeNotices().filter("[database_reindexed]").size(),
		1);
	QCOMPARE(value("SELECT value FROM settings WHERE key_='bxc_schema'")
			.toString(), current);
	QCOMPARE(reindexEntries(), 1);
	/* behind the entries of the baseline, which a database without an
	 * audit log gets in the same opening */
	QString baseline = "SELECT COUNT(*) FROM audit_log WHERE action IN "
		"('revocation.baseline', 'audit.init') AND seq %1 (SELECT seq "
		"FROM audit_log WHERE action='database.reindex')";
	QCOMPARE(value(baseline.arg(">")).toInt(), 0);
	if (dump == "schema8-fork.sql")
		QVERIFY(value(baseline.arg("<")).toInt() > 0);
	QStringList copies = QDir(QFileInfo(file).absolutePath())
			.entryList({ "old.xdb.*" }, QDir::Files)
			.filter(".bak");
	QCOMPARE(copies.size(), 1);
	{
		QSqlDatabase db = QSqlDatabase::addDatabase("QSQLITE",
							"copy");
		db.setDatabaseName(QFileInfo(file).absolutePath() + "/" +
				copies[0]);
		QVERIFY(db.open());
		QSqlQuery q("PRAGMA integrity_check(\"revocations\")", db);
		QVERIFY(q.next());
		QVERIFY(q.value(0).toString() != "ok");
	}
	QSqlDatabase::removeDatabase("copy");
}

/* The check of the whole file fails on a collation of another program: it
 * says nothing about a page that REINDEX freed */
void test_service_index_check::foreignFailingCheckStopsTheRepair()
{
	QVERIFY(sql("CREATE TABLE other (a TEXT)"));
	QVERIFY(sql("CREATE INDEX other_a ON other (a)"));
	QVERIFY(sql("PRAGMA writable_schema=ON"));
	QVERIFY(sql("UPDATE sqlite_master SET sql="
		"'CREATE TABLE other (a TEXT COLLATE nosuch)' "
		"WHERE name='other'"));
	QVERIFY(sql("PRAGMA writable_schema=RESET"));
	QVERIFY(lyingRevocations());
	reopenDatabase();
	QCOMPARE(found(),
		QStringList("revocations database_index_damaged"));
	QCOMPARE(reindexEntries(), 0);
	QVERIFY(intact("revocations") != QVariant("ok"));
}

/* An interior page of an index of revocations names a leaf of the index of
 * private_keys. REINDEX puts that leaf on the freelist, the checks of the
 * tables say "ok", and the next INSERT would take it */
void test_service_index_check::sharedPageBehindAForeignObject()
{
	db_key *keys = Database.model<db_key>();
	for (int i = 0; i < 40; i++)
		QVERIFY(keys->newKey(keyjob("EC:prime256v1"),
				QString("key %1").arg(i)));
	QVERIFY(sql("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 "
		"FROM n WHERE i<250) INSERT INTO revocations (caId, serial) "
		"SELECT 100000+i, i FROM n"));
	/* wide entries: the rebuilt index is smaller, most freed pages stay
	 * on the freelist */
	QVERIFY(lyingIndex("i_revocations_caId_serial", "revocations",
		"(caId, serial, printf('%.200c', 'x'))", "(caId, serial)"));
	QVERIFY(sql("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 "
		"FROM n WHERE i<3000) INSERT INTO private_keys (item, "
		"private) SELECT 100000+i, '' FROM n"));
	QVERIFY(sql("CREATE TABLE other (a TEXT)"));
	QVERIFY(sql("CREATE INDEX other_a ON other (a)"));
	QVERIFY(sql("PRAGMA writable_schema=ON"));
	QVERIFY(sql("UPDATE sqlite_master SET sql="
		"'CREATE TABLE other (a TEXT COLLATE nosuch)' "
		"WHERE name='other'"));
	QVERIFY(sql("PRAGMA writable_schema=RESET"));
	QString before = keyRows();
	qint64 size = value("PRAGMA page_size").toLongLong();
	qint64 index = value("SELECT rootpage FROM sqlite_master WHERE "
		"name='i_revocations_caId_serial'").toLongLong();
	qint64 table = value("SELECT rootpage FROM sqlite_master WHERE "
		"name='i_private_keys_item'").toLongLong();
	/* closed without the VACUUM, which would rebuild the index */
	QVERIFY(sql("PRAGMA query_only=ON"));
	QTest::ignoreMessage(QtWarningMsg,
		QRegularExpression("VACUUM after the writes"));
	Database.close();
	QFile f(dbFile);
	QVERIFY(f.open(QIODevice::ReadWrite));
	auto page = [&](qint64 n) {
		f.seek((n - 1) * size);
		return f.read(size);
	};
	QByteArray keyRoot = page(table), indexRoot = page(index);
	/* both have children: 2 an interior page of an index */
	QCOMPARE(int(keyRoot[0]), 2);
	QCOMPARE(int(indexRoot[0]), 2);
	/* big-endian, as SQLite writes them */
	auto number = [](const QByteArray &data, int at, int bytes) {
		quint32 n = 0;
		for (int i = 0; i < bytes; i++)
			n = n << 8 | uchar(data.at(at + i));
		return n;
	};
	quint32 leaf = number(keyRoot, 8, 4);
	/* the last cell: freed late, so neither the trunk of the freelist nor
	 * taken for the rebuilt index */
	int cells = number(indexRoot, 3, 2);
	quint32 cell = number(indexRoot, 12 + 2 * (cells - 1), 2);
	char child[4];
	qToBigEndian<quint32>(leaf, child);
	QVERIFY(f.seek((index - 1) * size + cell));
	QCOMPARE(f.write(child, 4), qint64(4));
	f.close();

	openDatabase();
	QCOMPARE(reindexEntries(), 0);
	QVERIFY(Database.model<db_key>()->newKey(keyjob("EC:prime256v1"),
			"later"));
	QVERIFY(keyRows().startsWith(before));
}

/* An I/O error ends the transaction: nothing is rebuilt outside of it */
void test_service_index_check::ioErrorStopsTheRepair()
{
	QVERIFY(Database.model<db_key>()->newKey(keyjob("EC:prime256v1"),
			"one"));
	QVERIFY(lyingIndex("i_items_stamp", "items", "(name)", "(stamp)"));
	/* at the opening and under the write lock */
	TestSeams::failCheckOf("certs", 0, 2);
	reopenDatabase();
	QVERIFY(Database.isOpen());
	QVERIFY(found().contains("items database_index_damaged"));
	QVERIFY(found().contains("certs database_index_unchecked"));
	QCOMPARE(reindexEntries(), 0);
	QVERIFY(intact("items") != QVariant("ok"));
}

void test_service_index_check::ioErrorStillOpens()
{
	QVERIFY(Database.model<db_key>()->newKey(keyjob("EC:prime256v1"),
			"one"));
	QVERIFY(issue("Root", nullptr));
	QVERIFY(sql("DELETE FROM cert_index"));
	TestSeams::failCheckOf("certs", 0, 2);
	reopenDatabase();
	QVERIFY(Database.isOpen());
	QVERIFY(found().contains("certs database_index_unchecked"));
	QVERIFY(Database.model<db_key>()->getByName("one"));
	/* not checked counts like damaged: nothing is rewritten */
	QCOMPARE(value("SELECT COUNT(*) FROM cert_index").toInt(), 0);
}

/* An opening with a finding commits nothing: the stamps would be written,
 * and a trigger would run */
void test_service_index_check::nothingIsCommittedWithAFinding()
{
	QVERIFY(Database.model<db_key>()->newKey(keyjob("EC:prime256v1"),
			"one"));
	/* after the close, whose commits would stamp the row */
	Database.close();
	{
		QSqlDatabase db = QSqlDatabase::addDatabase("QSQLITE",
							"raw");
		db.setDatabaseName(dbFile);
		QVERIFY(db.open());
		QVERIFY(sql("UPDATE items SET stamp=0", db));
		QVERIFY(sql("CREATE TRIGGER zz AFTER UPDATE ON items BEGIN "
				"DELETE FROM private_keys; END", db));
	}
	QSqlDatabase::removeDatabase("raw");
	pwdialog->expect("", pw_cancel);
	Database.open(dbFile);
	QCOMPARE(value("SELECT MAX(stamp) FROM items").toInt(), 0);
	QCOMPARE(value("SELECT COUNT(*) FROM private_keys").toInt(), 1);
}

/* A damaged index of the stamps: the database opens, and later commits
 * pass it by */
void test_service_index_check::damagedStampIndex()
{
	QVERIFY(Database.model<db_key>()->newKey(keyjob("EC:prime256v1"),
			"one"));
	QVERIFY(shareRoot("i_items_stamp", "settings"));
	openWithoutPassword();
	QVERIFY(!found().isEmpty());
	Transaction;
	TransThrow();
	TransCommitThrow();
}

/* A deletion through the index would remove the row of the other key */
void test_service_index_check::deletionWithALyingIndex()
{
	QVERIFY(swapKeyIndex());
	QString before = keyRows();
	db_key *keys = Database.model<db_key>();
	pki_key *one = dynamic_cast<pki_key *>(keys->getByName("one"));
	QVERIFY(one);
	QString code;
	try {
		keys->deleteItems(ctx, { one });
	} catch (serviceError &err) {
		code = err.code;
	}
	QCOMPARE(code, QString("database_index_damaged"));
	QCOMPARE(keyRows(), before);
}

/* Without a repair an export reads each key from its own row */
void test_service_index_check::keysAreReadFromTheirOwnRows()
{
	QVERIFY(swapKeyIndex());
	QVERIFY(duplicates());
	reopenDatabase();
	QVERIFY(found().contains("private_keys database_index_damaged"));
	for (const char *name : { "one", "two" }) {
		pki_evp *key = dynamic_cast<pki_evp *>(
				Database.model<db_key>()->getByName(name));
		QVERIFY(key);
		EVP_PKEY *clear = key->decryptKey();
		QVERIFY(clear);
		QCOMPARE(EVP_PKEY_eq(clear, key->getPubKey()), 1);
		EVP_PKEY_free(clear);
	}
}

/* A change of one template through the index would be written to the other */
void test_service_index_check::changeGoesToItsOwnRow()
{
	db_temp *temps = Database.model<db_temp>();
	TemplateSpec one, two;
	one.name = "one";
	two.name = "two";
	pki_temp *first = temps->newTemplate(ctx, one);
	pki_temp *second = temps->newTemplate(ctx, two);
	QVERIFY(first && second);
	QString a = first->getSqlItemId().toString();
	QString b = second->getSqlItemId().toString();
	QString other = "SELECT template FROM templates NOT INDEXED "
			"WHERE item=" + b;
	QString before = value(other).toString();
	QVERIFY(lyingIndex("i_templates_item", "templates",
		QString("(CASE item WHEN %1 THEN %2 WHEN %2 THEN %1 ELSE item "
			"END)").arg(a, b), "(item)"));
	QVERIFY(duplicates());
	reopenDatabase();
	temps = Database.model<db_temp>();
	first = dynamic_cast<pki_temp *>(temps->getByName("one"));
	QVERIFY(first);
	one.comment = "changed";
	one.subject.addEntryByNid(NID_commonName, "changed");
	temps->updateTemplate(ctx, first, one);
	QCOMPARE(value(other).toString(), before);
}

/* A damaged file is not rewritten by the VACUUM of a closing program */
void test_service_index_check::noVacuumWithAProblem()
{
	QVERIFY(duplicates());
	reopenDatabase();
	QVERIFY(Database.model<db_key>()->newKey(keyjob("EC:prime256v1"),
			"one"));
	/* a VACUUM counts it up */
	int before = value("PRAGMA schema_version").toInt();
	reopenDatabase();
	QCOMPARE(value("PRAGMA schema_version").toInt(), before);
}

/* An index that says something else than its table, made by another
 * program after the opening */
static bool damage(const QString &table, const QString &dbFile)
{
	bool ok;
	{
		QSqlDatabase db = QSqlDatabase::addDatabase("QSQLITE",
							"damage");
		db.setDatabaseName(dbFile);
		ok = db.open();
		QSqlQuery q(db);
		ok = ok && q.exec("PRAGMA table_info(" + table + ")") &&
			q.next();
		QString column = ok ? q.value(1).toString() : QString();
		q.finish();
		ok = ok && q.exec("INSERT INTO " + table + " DEFAULT VALUES");
		ok = ok && q.exec("CREATE INDEX zz ON " + table +
				" (length('a'))");
		ok = ok && q.exec("PRAGMA writable_schema=ON") &&
			q.exec(QString("UPDATE sqlite_master SET sql='CREATE "
				"INDEX zz ON %1 (%2)' WHERE name='zz'")
				.arg(table, column)) &&
			q.exec("PRAGMA writable_schema=RESET");
		if (!ok)
			qCritical() << table << q.lastError().text();
	}
	QSqlDatabase::removeDatabase("damage");
	return ok;
}

void test_service_index_check::damagedTableStopsTheSignature_data()
{
	QTest::addColumn<QString>("table");
	QTest::addColumn<QString>("signature");
	QTest::addColumn<bool>("refused");

	const QStringList both = { "certs", "x509super", "authority",
		"revocations", "private_keys", "tokens", "settings" };
	const QStringList certificate = { "policies", "profiles",
		"issued_profiles", "assignments" };
	for (const char *signature : { "crl", "certificate", "renewal" }) {
		bool crl = !qstrcmp(signature, "crl");
		for (const QString &table : both + certificate)
			QTest::addRow("%s, %s", CCHAR(table), signature)
				<< table << QString(signature)
				<< (!crl || both.contains(table));
		for (const char *table : { "items", "crls", "saved_queries" })
			QTest::addRow("%s, %s", table, signature)
				<< QString(table) << QString(signature)
				<< false;
	}
	/* a request reads its key only */
	for (const char *table : { "private_keys", "tokens", "revocations" })
		QTest::addRow("%s, request", table) << QString(table)
			<< QString("request")
			<< (qstrcmp(table, "revocations") != 0);
}

void test_service_index_check::damagedTableStopsTheSignature()
{
	QFETCH(QString, table);
	QFETCH(QString, signature);
	QFETCH(bool, refused);
	pki_x509 *root = issue("Root", nullptr);
	pki_x509 *alice = issue("alice", root);
	pki_key *key = Database.model<db_key>()->newKey(
			keyjob("EC:prime256v1"), "bob key");
	QVERIFY(root && alice && key);
	RenewalSpec renewal;
	renewal.predecessor = alice;
	renewal.validity = IsoDuration::parse("P30D");
	renewal.hashAlgo = digest(NID_sha256);
	IssuanceSpec again = renewal.issuanceSpec();
	QVERIFY(damage(table, dbFile));
	RequestSpec request;
	request.name = "carol";
	request.subject.addEntryByNid(NID_commonName, "carol");
	/* the key of the first row of private_keys, which the damaged index
	 * of damage() still finds: the unlock reads it before the gate */
	request.key = root->getRefKey();
	request.hashAlgo = digest(NID_sha256);
	request.extensions.basicCA = ExtensionSpec::bc_not_ca;
	QString count = "SELECT (SELECT COUNT(*) FROM certs) || ' ' || "
		"(SELECT COUNT(*) FROM crls) || ' ' || "
		"(SELECT COUNT(*) FROM requests)";
	QString before = value(count).toString();
	QString code;
	try {
		if (signature == "crl")
			Database.model<db_crl>()->newCrl(ctx, crljob(root));
		else if (signature == "certificate")
			issue("bob", root, key);
		else if (signature == "request")
			Database.model<db_x509req>()->newRequest(ctx, request);
		else
			Database.model<db_x509>()->newCert(ctx, again);
	} catch (serviceError &err) {
		code = err.code;
	}
	QCOMPARE(code, refused ? QString("database_index_damaged") :
				QString());
	QCOMPARE(value(count).toString() == before, refused);
	/* the made up row is no item: gone before cleanup() looks */
	QVERIFY(sql("DROP INDEX zz"));
	QVERIFY(sql("DELETE FROM " + table + " WHERE rowid="
			"(SELECT MIN(rowid) FROM " + table + " WHERE " +
			(table == "certs" || table == "crls" ?
				"item IS NULL" : "0") + ")"));
}

/* The tables are checked once for what another program committed, not at
 * every signature */
void test_service_index_check::oneCheckAfterAForeignCommit()
{
	pki_x509 *root = issue("Root", nullptr);
	QVERIFY(Database.model<db_crl>()->newCrl(ctx, crljob(root)));
	{
		QSqlDatabase other = QSqlDatabase::addDatabase("QSQLITE",
							"other");
		other.setDatabaseName(dbFile);
		QVERIFY(other.open());
		QVERIFY(sql("CREATE TABLE zz (a)", other));
	}
	QSqlDatabase::removeDatabase("other");
	int before = TestSeams::tableChecks();
	QVERIFY(Database.model<db_crl>()->newCrl(ctx, crljob(root)));
	QCOMPARE(TestSeams::tableChecks() - before, 7);
	QVERIFY(Database.model<db_crl>()->newCrl(ctx, crljob(root)));
	QCOMPARE(TestSeams::tableChecks() - before, 7);
}

/* The index is damaged after the opening: the chain is sound, the report is
 * not ok */
void test_service_index_check::verificationNamesTheDamage()
{
	QVERIFY(AuditLog::verify().ok());
	QVERIFY(damage("authority", dbFile));
	AuditVerifyResult r = AuditLog::verify();
	QVERIFY(!r.ok());
	QCOMPARE(r.reason, QString("database_index"));
	QCOMPARE(r.firstBrokenSeq, qint64(0));
	QCOMPARE(r.indexFindingsTotal, qint64(1));
	QVERIFY2(r.indexFindings.value(0).startsWith("authority: "),
		qPrintable(r.indexFindings.join(" ")));
	QVERIFY(r.toJson().contains("\"index_findings_total\":1"));
	/* a check that cannot run is no report */
	TestSeams::failCheckOf("authority");
	QString code;
	try {
		AuditLog::verify();
	} catch (serviceError &err) {
		code = err.code;
	}
	QCOMPARE(code, QString("database_index_unchecked"));
}

/* The CRL of Root lacks a revocation, the one of Second does not */
void test_service_index_check::repairNamesTheCrlsToSignAgain()
{
	pki_x509 *root = issue("Root", nullptr);
	pki_x509 *second = issue("Second", nullptr);
	pki_x509 *alice = issue("alice", root);
	/* its CRL lacks a revocation too, but it cannot sign one */
	pki_x509 *foreign = issue("Foreign", nullptr);
	pki_x509 *bob = issue("bob", foreign);
	QVERIFY(Database.model<db_crl>()->newCrl(ctx, crljob(root)));
	QVERIFY(Database.model<db_crl>()->newCrl(ctx, crljob(second)));
	QVERIFY(Database.model<db_crl>()->newCrl(ctx, crljob(foreign)));
	Database.model<db_x509>()->revoke(ctx, alice, x509rev());
	Database.model<db_x509>()->revoke(ctx, bob, x509rev());
	Database.model<db_key>()->deleteItems(ctx, { foreign->getRefKey() });
	QVERIFY(lyingIndex("i_revocations_caId_serial", "revocations",
			"(caId, reasonBit)", "(caId, serial)"));
	warning->takeNotices();
	reopenDatabase();
	QStringList warned = warning->takeNotices()
			.filter("[database_reindexed]");
	QCOMPARE(warned.size(), 1);
	QVERIFY2(warned[0].contains("again: Root.") &&
		!warned[0].contains("Second") &&
		!warned[0].contains("Foreign") &&
		warned[0].contains("--audit-verify"), qPrintable(warned[0]));
}

/* An audit check leaves the file as it is, also the settings that an
 * opening with the password would bring up to date */
void test_service_index_check::auditCheckWritesNothing()
{
	QVERIFY(sql("DELETE FROM settings WHERE key_='pkcs12_migrated'"));
	QVERIFY(sql("INSERT OR REPLACE INTO settings (key_, value) VALUES "
		"('pkcs12_enc_algo', 'PBE-SHA1-3DES')"));
	Database.close();
	{
		/* a row that no program has stamped */
		QSqlDatabase db = QSqlDatabase::addDatabase("QSQLITE",
							"raw");
		db.setDatabaseName(dbFile);
		QVERIFY(db.open());
		QVERIFY(sql("INSERT INTO items (id, name, type, stamp) "
			"VALUES (9999, 'by hand', 1, 0)", db));
	}
	QSqlDatabase::removeDatabase("raw");
	auto hash = [this]() {
		QFile f(dbFile);
		return f.open(QIODevice::ReadOnly) ?
			QCryptographicHash::hash(f.readAll(),
				QCryptographicHash::Sha256) : QByteArray();
	};
	QByteArray before = hash();
	{
		struct Guard {
			~Guard() {
				database_model::refuse_schema_upgrade = false;
			}
		} guard;
		database_model::refuse_schema_upgrade = true;
		openDatabase();
		QVERIFY(AuditLog::verify().ok());
		Database.close();
	}
	QCOMPARE(hash(), before);
}

/* The index of private_keys lacks a key and nothing can be repaired: the
 * key is still a private key */
void test_service_index_check::dumpHasTheKeyAnIndexHides()
{
	pki_key *key = Database.model<db_key>()->newKey(
			keyjob("EC:prime256v1"), "hidden");
	QVERIFY(key);
	QVERIFY(hiddenRow("private_keys", "item", "item <> " +
			key->getSqlItemId().toString()));
	QVERIFY(duplicates());
	reopenDatabase();
	QVERIFY(found().contains("private_keys database_index_damaged"));
	QString dir = QFileInfo(dbFile).absolutePath() + "/dump";
	Database.dump(dir);
	int privates = 0;
	for (const QFileInfo &f : QDir(dir + "/keys").entryInfoList(
			QDir::Files)) {
		QFile file(f.absoluteFilePath());
		QVERIFY(file.open(QIODevice::ReadOnly));
		privates += file.readAll().contains("PRIVATE KEY");
	}
	QDir(dir).removeRecursively();
	QCOMPARE(privates, 1);
}

/* The index of x509super names the key of the other certificate */
void test_service_index_check::certificateKeepsItsOwnKey()
{
	pki_x509 *alice = issue("alice", nullptr);
	pki_x509 *bob = issue("bob", nullptr);
	QVERIFY(alice && bob);
	QString a = alice->getSqlItemId().toString();
	QString b = bob->getSqlItemId().toString();
	QVERIFY(lyingIndex("i_x509super_item", "x509super",
		QString("(CASE item WHEN %1 THEN %2 WHEN %2 THEN %1 ELSE item "
			"END)").arg(a, b), "(item)"));
	QVERIFY(duplicates());
	reopenDatabase();
	for (const char *name : { "alice", "bob" }) {
		pki_x509 *cert = dynamic_cast<pki_x509 *>(
			Database.model<db_x509>()->getByName(name));
		QVERIFY(cert && cert->getRefKey());
		QCOMPARE(cert->getRefKey()->getIntName(),
			QString(name) + " key");
	}
}

void test_service_index_check::unusedKeysWithAProblem()
{
	pki_x509 *alice = issue("alice", nullptr);
	QVERIFY(alice && alice->getRefKey());
	QVERIFY(Database.model<db_key>()->newKey(
			keyjob("EC:prime256v1"), "spare"));
	auto unused = []() {
		QStringList names;
		for (pki_key *key : Database.model<db_key>()->getUnusedKeys())
			names << key->getIntName();
		return names;
	};
	QStringList healthy = unused();
	QCOMPARE(healthy, QStringList{ "spare" });
	QVERIFY(hiddenRow("x509super", "pkey",
		"pkey != " + alice->getRefKey()->getSqlItemId().toString()));
	QVERIFY(duplicates());
	reopenDatabase();
	QVERIFY(IndexCheck::anyProblem());
	QCOMPARE(unused(), healthy);
}

/* An index hides the CA from the import of its CRL */
void test_service_index_check::importedCrlFindsAHiddenCa()
{
	pki_x509 *root = issue("Root", nullptr);
	pki_x509 *alice = issue("alice", root);
	Database.model<db_x509>()->revoke(ctx, alice, x509rev());
	pki_crl *crl = Database.model<db_crl>()->newCrl(ctx, crljob(root));
	QVERIFY(crl);
	QByteArray der = crl->i2d();
	Database.model<db_crl>()->deleteItems(ctx, { crl });
	Database.model<db_x509>()->unrevoke(ctx, alice);
	QString ca = root->getSqlItemId().toString();
	QString rows = "SELECT COUNT(*) FROM revocations NOT INDEXED "
			"WHERE caId=" + ca;
	QCOMPARE(value(rows).toInt(), 0);
	QVERIFY(hiddenRow("x509super", "subj_hash", "item <> " + ca));
	QVERIFY(duplicates());
	reopenDatabase();
	pki_crl *again = new pki_crl();
	again->d2i(der);
	again->setIntName("imported");
	ImportSpec spec;
	spec.items << again;
	Database.importItems(ctx, spec);
	QCOMPARE(value(rows).toInt(), 1);
}

void test_service_index_check::crlDaysGoToTheirOwnCa()
{
	pki_x509 *one = issue("One", nullptr);
	pki_x509 *two = issue("Two", nullptr);
	QString a = one->getSqlItemId().toString();
	QString b = two->getSqlItemId().toString();
	QString other = "SELECT crlDays FROM authority NOT INDEXED WHERE "
			"item=" + b;
	QString before = value(other).toString();
	QVERIFY(lyingIndex("i_authority_item", "authority",
		QString("(CASE item WHEN %1 THEN %2 WHEN %2 THEN %1 ELSE item "
			"END)").arg(a, b), "(item)"));
	QVERIFY(duplicates());
	reopenDatabase();
	one = dynamic_cast<pki_x509 *>(
			Database.model<db_x509>()->getByName("One"));
	QVERIFY(one);
	Database.model<db_x509>()->setCaProperties(ctx, one, 123,
			one->getTemplateSqlId());
	QCOMPARE(value(other).toString(), before);
	QCOMPARE(value("SELECT crlDays FROM authority NOT INDEXED WHERE "
			"item=" + a).toInt(), 123);
}

/* The CRL settings of an older build (BTD-355): used, but nothing is
 * rewritten while the database is damaged */
void test_service_index_check::oldCrlSettingsStayWithAProblem()
{
	const QString rows = "SELECT COUNT(*) FROM settings NOT INDEXED WHERE "
			"key_ LIKE 'crlset%'";
	pki_x509 *one = issue("One", nullptr);
	QString a = one->getSqlItemId().toString();
	QVERIFY(sql("UPDATE authority SET crlDays=30 WHERE item=" + a));
	QCOMPARE(value(rows).toInt(), 0);
	QVERIFY(hiddenRow("authority", "item", "item <> " + a));
	QVERIFY(duplicates());
	reopenDatabase();
	QVERIFY(IndexCheck::anyProblem());
	one = dynamic_cast<pki_x509 *>(
			Database.model<db_x509>()->getByName("One"));
	QVERIFY(one);
	QCOMPARE(CrlPolicy::of(one).wholeDays(), 30);
	QCOMPARE(value(rows).toInt(), 0);
	QCOMPARE(value("SELECT COUNT(*) FROM audit_log NOT INDEXED WHERE "
			"action='ca.crl_settings'").toInt(), 0);
}

/* An index of settings that lacks the row: not the defaults, and a change
 * goes to the row that is there */
void test_service_index_check::crlSettingsAreReadFromTheTable()
{
	const QString rows = "SELECT COUNT(*) FROM settings NOT INDEXED WHERE "
			"key_ LIKE 'crlset%'";
	pki_x509 *one = issue("One", nullptr);
	CrlPolicy p;
	p.validity = IsoDuration::parse("P30D");
	p.store(ctx, one);
	QCOMPARE(value(rows).toInt(), 1);
	QVERIFY(hiddenRow("settings", "key_", "key_ NOT LIKE 'crlset%'"));
	QCOMPARE(CrlPolicy::of(one).wholeDays(), 30);
	p.validity = IsoDuration::parse("P40D");
	p.store(ctx, one);
	QCOMPARE(CrlPolicy::of(one).wholeDays(), 40);
	QCOMPARE(value(rows).toInt(), 1);
}

void test_service_index_check::everyDeletionIsRefused_data()
{
	QTest::addColumn<QString>("what");
	for (const char *what : { "saved query", "profile", "policy" })
		QTest::newRow(what) << what;
}

/* Items are covered by deletionWithALyingIndex() */
void test_service_index_check::everyDeletionIsRefused()
{
	QFETCH(QString, what);
	InventoryFilter filter;
	filter.collection = "keys";
	SavedQueries::save(ctx, "kept", filter);
	QVERIFY(duplicates());
	reopenDatabase();
	QCOMPARE(errorOf([&]() {
		if (what == "saved query")
			SavedQueries::remove(ctx, "kept");
		else
			ProfileStore::remove(ctx, what, "none", 1);
	}), QString("database_index_damaged"));
	QCOMPARE(SavedQueries::list().size(), 1);
}

/* An import of the private key replaces the public one (insertKey) */
void test_service_index_check::replacingAKeyIsRefused()
{
	EVP_PKEY *full = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
	QVERIFY(full);
	unsigned char *der = NULL;
	int len = i2d_PUBKEY(full, &der);
	const unsigned char *p = der;
	pki_evp *pub = new pki_evp(d2i_PUBKEY(NULL, &p, len));
	OPENSSL_free(der);
	pub->setIntName("three");
	QVERIFY(Database.model<db_key>()->insert(pub));
	QVERIFY(swapKeyIndex());
	QString before = keyRows();
	warning->expectMessage("already contains the public part");
	pki_evp *priv = new pki_evp(full);
	priv->setIntName("three");
	QCOMPARE(errorOf([&]() {
		Database.model<db_key>()->insert(priv);
	}), QString("database_index_damaged"));
	/* a refused key stays with the caller */
	delete priv;
	QCOMPARE(keyRows(), before);
}

/* Another program holds the database while a deletion checks it */
void test_service_index_check::lockDuringADeletionPasses()
{
	pki_key *key = Database.model<db_key>()->newKey(
			keyjob("EC:prime256v1"), "one");
	QVERIFY(key);
	{
		QSqlDatabase other = QSqlDatabase::addDatabase("QSQLITE",
							"other");
		other.setDatabaseName(dbFile);
		QVERIFY(other.open());
		QVERIFY(sql("CREATE TABLE zz (a)", other));
	}
	QSqlDatabase::removeDatabase("other");
	TestSeams::failCheckOf("certs");
	db_key *keys = Database.model<db_key>();
	QCOMPARE(errorOf([&]() { keys->deleteItems(ctx, { key }); }),
		QString("database_index_unchecked"));
	QCOMPARE(errorOf([&]() { keys->deleteItems(ctx, { key }); }),
		QString("<done>"));
}

/* REINDEX cannot be run at all: opening it again with the password would
 * not help */
void test_service_index_check::indexOfAnotherProgramCannotBeRepaired()
{
	QVERIFY(sql("CREATE INDEX theirs ON items (name)"));
	QVERIFY(sql("PRAGMA writable_schema=ON"));
	QVERIFY(sql("UPDATE sqlite_master SET sql='CREATE INDEX theirs ON "
		"items (name COLLATE nosuch)' WHERE name='theirs'"));
	QVERIFY(sql("PRAGMA writable_schema=RESET"));
	reopenDatabase();
	QString message = messageOf({ "items" });
	QVERIFY2(message.contains("nosuch") &&
		!message.contains("writable and while no other program"),
		qPrintable(message));
}

void test_service_index_check::halfLoadedAsksForEveryCrl()
{
	QVERIFY(lyingRevocations());
	reopenDatabase();
	warning->takeNotices();
	database_model::load_incomplete = true;
	IndexCheck::report();
	database_model::load_incomplete = false;
	QStringList warned = warning->takeNotices()
			.filter("[database_reindexed]");
	QCOMPARE(warned.size(), 1);
	QVERIFY2(warned[0].contains("publish every CRL again"),
		qPrintable(warned[0]));
}

/* A revocation that cannot be read may belong to any CA */
void test_service_index_check::unreadableRevocationNamesEveryCa()
{
	pki_x509 *root = issue("Root", nullptr);
	pki_x509 *second = issue("Second", nullptr);
	QVERIFY(Database.model<db_crl>()->newCrl(ctx, crljob(root)));
	QVERIFY(Database.model<db_crl>()->newCrl(ctx, crljob(second)));
	QVERIFY(sql("INSERT INTO revocations (caId, serial) "
			"VALUES ('x', 'zz')"));
	QVERIFY(lyingIndex("i_revocations_caId_serial", "revocations",
			"(caId, reasonBit)", "(caId, serial)"));
	warning->takeNotices();
	reopenDatabase();
	QStringList warned = warning->takeNotices()
			.filter("[database_reindexed]");
	QCOMPARE(warned.size(), 1);
	QVERIFY2(warned[0].contains("Root") && warned[0].contains("Second"),
		qPrintable(warned[0]));
}

/* The statements of doc/audit-checkpoints.md, "Damaged indexes and
 * triggers", as the sqlite3 shell runs them */
void test_service_index_check::documentedRecipes()
{
	/* a second row that a unique index does not have, and a trigger
	 * that DROP TRIGGER leaves in the file. Written while the database
	 * is closed: the VACUUM of a closing program would undo both */
	QString row = "INSERT INTO revocations (caId, serial, date, "
		"reasonBit) VALUES (1, '0A', '20260101000000Z', %1)";
	int genuine = 0;
	Database.close();
	{
		QSqlDatabase db = QSqlDatabase::addDatabase("QSQLITE",
							"hand");
		db.setDatabaseName(dbFile);
		QVERIFY(db.open());
		QVERIFY(sql(row.arg(0), db));
		{
			QSqlQuery q("SELECT MAX(rowid) FROM revocations", db);
			QVERIFY(q.next());
			genuine = q.value(0).toInt();
		}
		QVERIFY(lyingIndex("i_revocations_caId_serial",
			"revocations",
			QString("(caId, serial) WHERE rowid <= %1")
				.arg(genuine), "(caId, serial)", db));
		QVERIFY(sql(row.arg(1), db));
		QVERIFY(sql("PRAGMA writable_schema=ON", db));
		QVERIFY(sql("UPDATE sqlite_master SET sql='CREATE UNIQUE "
			"INDEX i_revocations_caId_serial ON revocations "
			"(caId, serial)' WHERE "
			"name='i_revocations_caId_serial'", db));
		QVERIFY(sql("PRAGMA writable_schema=RESET", db));
		QVERIFY(sql("CREATE TRIGGER zz AFTER INSERT ON items BEGIN "
				"SELECT 1; END", db));
		QVERIFY(sql("PRAGMA writable_schema=ON", db));
		QVERIFY(sql("UPDATE sqlite_master SET type='TRIGGER' "
				"WHERE name='zz'", db));
	}
	QSqlDatabase::removeDatabase("hand");
	{
		QSqlDatabase db = QSqlDatabase::addDatabase("QSQLITE",
							"hand");
		db.setDatabaseName(dbFile);
		QVERIFY(db.open());
		/* it may say that it did it, or that there is none */
		QSqlQuery(db).exec("DROP TRIGGER \"zz\"");
		QSqlQuery left("SELECT COUNT(*) FROM sqlite_master "
				"WHERE name='zz'", db);
		QVERIFY(left.next());
		QCOMPARE(left.value(0).toInt(), 1);
		left.finish();
		QVERIFY(sql("PRAGMA writable_schema=ON", db));
		QVERIFY(sql("DELETE FROM sqlite_master WHERE "
				"lower(type)='trigger'", db));
		QVERIFY(sql(QString("DELETE FROM revocations NOT INDEXED "
				"WHERE rowid = %1").arg(genuine + 1), db));
	}
	QSqlDatabase::removeDatabase("hand");
	openDatabase();
	QCOMPARE(found(), QStringList());
	QCOMPARE(value("SELECT group_concat(reasonBit) FROM revocations")
			.toString(), QString("0"));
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
