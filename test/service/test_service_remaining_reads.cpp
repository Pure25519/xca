/* vi: set sw=4 ts=4:
 *
 * The reads that decide something (BTD-372): they report a read that
 * fails part way, and a lookup does not go through an index, so an index
 * that lacks a row does not hide it.
 *
 * Read faults are injected by views whose one row raises "integer
 * overflow" while it is fetched, a lying index by an index that is empty.
 */

#include <QCryptographicHash>
#include <QScopeGuard>
#include <QSqlError>
#include <QSqlQuery>

#include <openssl/evp.h>
#include <openssl/x509.h>

#include "lib/audit.h"
#include "lib/audit_key.h"
#include "lib/ca_urls.h"
#include "lib/crl_policy.h"
#include "lib/database_model.h"
#include "lib/db_key.h"
#include "lib/db_x509.h"
#include "lib/exception.h"
#include "lib/func_base.h"
#include "lib/inventory_filter.h"
#include "lib/issuance.h"
#include "lib/issuer_state.h"
#include "lib/pki_evp.h"
#include "lib/pki_x509.h"
#include "lib/profile_store.h"
#include "lib/saved_queries.h"
#include "lib/settings.h"
#include "lib/sql.h"
#include "ServiceTestCase.h"

static const char overflow[] = "abs(-9223372036854775808)";

static const char uniquePolicy[] = "{\"schema\":\"urn:bxc-pki:schema:policy:v1\","
	"\"id\":\"unique\",\"description\":\"test\",\"uniqueness\":{\"fields\":"
	"[\"subject_dn\"],\"scope\":\"issuer\",\"status\":[\"valid\"]}}";

class test_service_remaining_reads : public ServiceTestCase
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
	static QVariant value(const QString &statement)
	{
		QSqlQuery q(statement);
		return q.next() ? q.value(0) : QVariant();
	}
	static qint64 number(const QString &statement)
	{
		QVariant v = value(statement);
		return v.isValid() ? v.toLongLong() : -1;
	}
	static qint64 settingsRows(const QString &key)
	{
		return number(QString("SELECT COUNT(*) FROM settings NOT "
			"INDEXED WHERE key_='%1'").arg(key));
	}
	pki_x509 *issue(const QString &cn, pki_x509 *signer,
			pki_key *key = nullptr);
	/* every index of the table finds nothing from now on */
	bool emptyIndexes(const QString &table);
	/* the first checkpoint creates the audit key; its id */
	QString auditKey();
	/* settings, with a failing column in the row of key */
	bool failingSettings(const QString &key, const QString &column);
	template<class F> static QString errorCode(F f);
	/* the checks after each test read the tables themselves */
	static void dropViews();
	int emptied{};

  private slots:
	void setKeepsOneRow();
	void schemaValue();
	void bxcSchemaAtOpening();
	void caUrlsRows();
	void crlSettingsRow();
	void healMarker();
	void optionflags();
	void passwordHash();
	void settingsTableName();
	void auditKeySigns();
	void auditKeyRetire();
	void auditKeyReencrypt();
	void auditKeyRefused();
	void profileVersions();
	void savedQueryExists();
	void taKey();
	void importedTaKey();
	void failingReads_data();
	void failingReads();
	void changedItemsNotRead();
};

pki_x509 *test_service_remaining_reads::issue(const QString &cn,
					pki_x509 *signer, pki_key *key)
{
	QDateTime now = QDateTime::currentDateTimeUtc();
	IssuanceSpec spec;
	spec.name = cn;
	spec.subject.addEntryByNid(NID_commonName, cn);
	spec.key = key ? key : Database.model<db_key>()->newKey(
			keyjob("EC:prime256v1"), cn + " key");
	spec.signer = signer;
	spec.notBefore = a1time(now.addDays(-30));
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

template<class F> QString test_service_remaining_reads::errorCode(F f)
{
	try {
		f();
	} catch (serviceError &err) {
		return err.code;
	} catch (errorEx &err) {
		return "errorEx: " + err.getString();
	}
	return "no error";
}

/* The root pages of each index are swapped with those of an index of an
 * empty table: the index is well formed and has no entry */
bool test_service_remaining_reads::emptyIndexes(const QString &table)
{
	QStringList names;
	QSqlQuery q(QString("SELECT name FROM sqlite_master WHERE "
		"type='index' AND tbl_name='%1'").arg(table));
	while (q.next())
		names << q.value(0).toString();
	q.finish();
	if (names.isEmpty())
		return false;
	for (const QString &name : names) {
		QString dummy = QString("zz_empty%1").arg(++emptied);
		if (!sql(QString("CREATE TABLE %1 (a, b, UNIQUE (a, b))")
				.arg(dummy)))
			return false;
		QString other = "sqlite_autoindex_" + dummy + "_1";
		qint64 page = number(QString("SELECT rootpage FROM sqlite_master "
			"WHERE name='%1'").arg(name));
		qint64 empty = number(QString("SELECT rootpage FROM "
			"sqlite_master WHERE name='%1'").arg(other));
		if (!sql("PRAGMA writable_schema=ON") ||
		    !sql(QString("UPDATE sqlite_master SET rootpage=%1 WHERE "
				"name='%2'").arg(empty).arg(name)) ||
		    !sql(QString("UPDATE sqlite_master SET rootpage=%1 WHERE "
				"name='%2'").arg(page).arg(other)) ||
		    !sql("PRAGMA writable_schema=RESET"))
			return false;
	}
	return true;
}

QString test_service_remaining_reads::auditKey()
{
	try {
		AuditParams params;
		params.set("name", "sample");
		AuditLog::append(ctx, "key.generate", "key", "1", params);
		AuditLog::checkpoint(ctx);
	} catch (serviceError &err) {
		qCritical() << err.code << err.getString();
	}
	return AuditKey::current();
}

bool test_service_remaining_reads::failingSettings(const QString &key,
						const QString &column)
{
	QStringList columns { "key_", "value" };
	for (QString &c : columns)
		if (c == column)
			c = QString("CASE WHEN key_='%1' THEN %2 ELSE %3 END "
				"AS %3").arg(key, overflow, c);
	return sql("CREATE TEMP VIEW settings AS SELECT " + columns.join(", ") +
			" FROM main.settings");
}

void test_service_remaining_reads::dropViews()
{
	for (const char *view : { "certs", "settings", "assignments", "items",
				"audit_keys" }) {
		QSqlQuery q;
		q.exec(QString("DROP VIEW IF EXISTS temp.%1").arg(view));
	}
}

void test_service_remaining_reads::setKeepsOneRow()
{
	Settings["zz_key"] = "a";
	QVERIFY(emptyIndexes("settings"));
	Settings.clear();
	Settings["zz_key"] = "b";
	QCOMPARE(settingsRows("zz_key"), 1LL);
	QCOMPARE(value("SELECT value FROM settings NOT INDEXED WHERE "
		"key_='zz_key'").toString(), QString("b"));
}

void test_service_remaining_reads::schemaValue()
{
	QString schema = Settings["schema"];
	QVERIFY(sql("UPDATE settings SET value='99' WHERE key_='schema'"));
	QVERIFY(emptyIndexes("settings"));
	QCOMPARE(static_cast<QString>(Settings["schema"]), QString("99"));
	QVERIFY(sql(QString("UPDATE settings NOT INDEXED SET value='%1' WHERE "
		"key_='schema'").arg(schema)));
}

/* A bootstrap row looked up through an index that lacks it: the database
 * would be upgraded again */
void test_service_remaining_reads::bxcSchemaAtOpening()
{
	Database.close();
	{
		QSqlDatabase db = QSqlDatabase::addDatabase("QSQLITE");
		db.setDatabaseName(dbFile);
		QVERIFY(db.open());
		QVERIFY(emptyIndexes("settings"));
		db.close();
	}
	QSqlDatabase::removeDatabase(QSqlDatabase::defaultConnection);
	openDatabase();
	QCOMPARE(settingsRows("bxc_schema"), 1LL);
}

void test_service_remaining_reads::caUrlsRows()
{
	pki_x509 *ca = issue("Root", nullptr);
	CaUrls urls;
	urls.set(CaUrls::crl, { "http://pki.example/root.crl" });
	QVERIFY(urls.store(ctx, ca));
	QString key = value("SELECT key_ FROM settings WHERE key_ LIKE "
			"'caurl%'").toString();
	QVERIFY(!key.isEmpty());
	QVERIFY(emptyIndexes("settings"));

	QVERIFY(CaUrls::stored(ca));
	QVERIFY(!CaUrls::of(ca).isEmpty());
	/* removed, or the damage is an error: never silently kept */
	QString code = errorCode([ca] {
		Transaction;
		TransThrow();
		CaUrls::remove(ca);
		TransCommitThrow();
	});
	QVERIFY2(code != "no error" || settingsRows(key) == 0, CCHAR(code));
}

/* Not the defaults, and a change goes to the row that is there (BTD-355) */
void test_service_remaining_reads::crlSettingsRow()
{
	pki_x509 *ca = issue("Root", nullptr);
	CrlPolicy p;
	p.validity = IsoDuration::parse("P30D");
	/* the days are in authority, too */
	p.sizeBudget = 8192;
	p.store(ctx, ca);
	QString key = value("SELECT key_ FROM settings WHERE key_ LIKE "
			"'crlset%'").toString();
	QVERIFY(!key.isEmpty());
	QVERIFY(emptyIndexes("settings"));
	QCOMPARE(CrlPolicy::of(ca).wholeDays(), 30);
	QCOMPARE(CrlPolicy::of(ca).sizeBudget, 8192LL);
	p.validity = IsoDuration::parse("P40D");
	p.store(ctx, ca);
	QCOMPARE(CrlPolicy::of(ca).wholeDays(), 40);
	QCOMPARE(settingsRows(key), 1LL);
}

void test_service_remaining_reads::healMarker()
{
	issue("Root", nullptr);
	{
		Transaction;
		TransThrow();
		IssuerState::saveMarker();
		TransCommitThrow();
	}
	QString key = value("SELECT key_ FROM settings WHERE key_ LIKE "
			"'bxc_issuer%'").toString();
	QVERIFY(!key.isEmpty());
	QVERIFY(IssuerState::markerCurrent());
	QVERIFY(emptyIndexes("settings"));
	QVERIFY(IssuerState::markerCurrent());
	errorCode([] {
		Transaction;
		TransThrow();
		IssuerState::saveMarker();
		TransCommitThrow();
	});
	QCOMPARE(settingsRows(key), 1LL);
}

void test_service_remaining_reads::optionflags()
{
	QVERIFY(sql("INSERT INTO settings (key_, value) VALUES "
		"('optionflags', 'dont_colorize_expiries')"));
	Settings.clear();
	static_cast<void>(static_cast<QString>(Settings["no_expire_colors"]));
	QVERIFY(emptyIndexes("settings"));
	Settings.migrateOptionflags();
	/* moved, or not at all: never stored twice */
	QVERIFY(settingsRows("optionflags") == 0 ||
		settingsRows("no_expire_colors") == 0);
}

void test_service_remaining_reads::passwordHash()
{
	QString stored = "T" + value("SELECT value FROM settings WHERE "
			"key_='pwhash'").toString().mid(1) + "0";
	QString before = value("SELECT value FROM settings WHERE "
			"key_='pwhash'").toString();
	QVERIFY(sql(QString("UPDATE settings SET value='%1' WHERE "
		"key_='pwhash'").arg(stored)));
	QVERIFY(emptyIndexes("settings"));
	QCOMPARE(pki_evp::sessionHash(), stored);
	QVERIFY(sql(QString("UPDATE settings NOT INDEXED SET value='%1' WHERE "
		"key_='pwhash'").arg(before)));
}

void test_service_remaining_reads::settingsTableName()
{
	QVERIFY(XSqlQuery::hasSettings());
	QVERIFY(sql("ALTER TABLE settings RENAME TO zz_settings"));
	QVERIFY(sql("ALTER TABLE zz_settings RENAME TO Settings"));
	QVERIFY(XSqlQuery::hasSettings());
	QVERIFY(sql("PRAGMA writable_schema=ON"));
	QVERIFY(sql("UPDATE sqlite_master SET type='TABLE' WHERE "
		"name='Settings'"));
	QVERIFY(sql("PRAGMA writable_schema=RESET"));
	QVERIFY(XSqlQuery::hasSettings());
}

void test_service_remaining_reads::auditKeySigns()
{
	QString id = auditKey();
	QVERIFY(!id.isEmpty());
	QVERIFY(emptyIndexes("audit_keys"));
	QByteArray signature;
	QCOMPARE(errorCode([&] {
		signature = AuditKey::sign(id, "data", AuditKey::password());
	}), QString("no error"));
	QVERIFY(!signature.isEmpty());
}

void test_service_remaining_reads::auditKeyRetire()
{
	QString id = auditKey();
	QVERIFY(emptyIndexes("audit_keys"));
	{
		Transaction;
		TransThrow();
		AuditKey::retire(id);
		TransCommitThrow();
	}
	QCOMPARE(number("SELECT retired FROM audit_keys NOT INDEXED"), 1LL);
}

void test_service_remaining_reads::auditKeyReencrypt()
{
	auditKey();
	QString before = value("SELECT private FROM audit_keys").toString();
	QVERIFY(!before.isEmpty());
	QVERIFY(emptyIndexes("audit_keys"));
	{
		Transaction;
		TransThrow();
		AuditKey::reencrypt(Passwd("other password"));
		TransCommitThrow();
	}
	QVERIFY(value("SELECT private FROM audit_keys NOT INDEXED")
			.toString() != before);
}

void test_service_remaining_reads::auditKeyRefused()
{
	pki_key *key = Database.model<db_key>()->newKey(
			keyjob("EC:prime256v1"), "k");
	QVERIFY(key);
	QString id = QCryptographicHash::hash(key->i2d(),
			QCryptographicHash::Sha256).toHex();
	QVERIFY(sql(QString("INSERT INTO audit_keys (key_id, retired) VALUES "
		"('%1', 0)").arg(id)));
	QCOMPARE(errorCode([key] { AuditKey::refuseSigning(key); }),
		QString("audit_key"));
	QVERIFY(emptyIndexes("audit_keys"));
	QCOMPARE(errorCode([key] { AuditKey::refuseSigning(key); }),
		QString("audit_key"));
	QVERIFY(sql("DELETE FROM audit_keys NOT INDEXED"));
}

void test_service_remaining_reads::profileVersions()
{
	QJsonObject doc = QJsonDocument::fromJson(uniquePolicy).object();
	ProfileStore::create(ctx, "policy", doc);
	QVERIFY(emptyIndexes("policies"));
	QCOMPARE(errorCode([&] { ProfileStore::create(ctx, "policy", doc); }),
		QString("document_exists"));
	QCOMPARE(number("SELECT COUNT(*) FROM policies NOT INDEXED"), 1LL);
}

void test_service_remaining_reads::savedQueryExists()
{
	InventoryFilter filter = InventoryFilter::fromJson("keys",
							QJsonObject());
	SavedQueries::save(ctx, "all-keys", filter);
	QVERIFY(emptyIndexes("saved_queries"));
	QCOMPARE(errorCode([&] {
		SavedQueries::save(ctx, "all-keys", filter);
	}), QString("query_exists"));
	QCOMPARE(number("SELECT COUNT(*) FROM saved_queries NOT INDEXED"), 1LL);
}

void test_service_remaining_reads::taKey()
{
	pki_x509 *ca = issue("Root", nullptr);
	QString key = ca->getTaKey();
	QVERIFY(emptyIndexes("takeys"));
	QCOMPARE(ca->getTaKey(), key);
	QCOMPARE(number("SELECT COUNT(*) FROM takeys NOT INDEXED"), 1LL);
}

void test_service_remaining_reads::importedTaKey()
{
	pki_x509 *ca = issue("Root", nullptr);
	ca->getTaKey();
	QByteArray key(2048 / 8, 'k');
	QByteArray pem = "-----BEGIN OpenVPN Static key V1-----\n" +
		key.toHex() + "\n-----END OpenVPN Static key V1-----\n";
	QVERIFY(emptyIndexes("takeys"));
	warning->expectMessage("replaced");
	QVERIFY(ca->importTaKey(pem));
	QCOMPARE(number("SELECT COUNT(*) FROM takeys NOT INDEXED"), 1LL);
	QCOMPARE(QByteArray::fromBase64(value("SELECT value FROM takeys NOT "
		"INDEXED").toByteArray()), key);
}

void test_service_remaining_reads::failingReads_data()
{
	QTest::addColumn<QString>("reader");

	for (const char *reader : { "audit keys", "ca urls certificates",
				"ca urls rows", "schema", "setting lookup",
				"moved assignments" })
		QTest::newRow(reader) << reader;
}

/* A read that fails part way is an error, not a shorter result */
void test_service_remaining_reads::failingReads()
{
	QFETCH(QString, reader);
	auto restore = qScopeGuard([] { dropViews(); });
	QString code;

	if (reader == "audit keys") {
		QVERIFY(sql(QString("CREATE TEMP VIEW audit_keys AS SELECT "
			"'a' || n AS key_id, CASE WHEN n=2 THEN %1 ELSE 'eA==' "
			"END AS private FROM (SELECT 1 AS n UNION ALL SELECT 2)")
			.arg(overflow)));
		code = errorCode([] {
			AuditKey::reencrypt(Passwd("other password"));
		});
	} else if (reader.startsWith("ca urls")) {
		pki_x509 *ca = issue("Root", nullptr);
		pki_x509 *other = issue("Other Root", nullptr);
		CaUrls mine, theirs;
		mine.set(CaUrls::crl, { "http://pki.example/a/root.crl" });
		theirs.set(CaUrls::crl, { "http://pki.example/b/other.crl" });
		QVERIFY(mine.store(ctx, ca));
		QVERIFY(theirs.store(ctx, other));
		CaUrls next;
		next.set(CaUrls::crl, { "http://pki.example/c/new.crl" });
		if (reader == "ca urls rows") {
			QString key = value("SELECT key_ FROM settings WHERE "
				"key_ LIKE 'caurl%' ORDER BY rowid DESC LIMIT 1")
				.toString();
			QVERIFY(failingSettings(key, "value"));
		} else {
			QStringList columns { "item", "serial", "issuer",
					"ca", "cert" };
			columns[0] = QString("CASE WHEN item=%1 THEN %2 ELSE "
				"item END AS item")
				.arg(other->getSqlItemId().toLongLong())
				.arg(overflow);
			QVERIFY(sql("CREATE TEMP VIEW certs AS SELECT " +
				columns.join(", ") + " FROM main.certs"));
		}
		code = errorCode([&] { next.checkNames(nullptr); });
	} else if (reader == "schema") {
		QVERIFY(failingSettings("schema", "value"));
		code = errorCode([] {
			static_cast<void>(static_cast<QString>(
					Settings["schema"]));
		});
	} else if (reader == "setting lookup") {
		QVERIFY(sql("INSERT INTO settings (key_, value) VALUES "
			"('zz_fault', '')"));
		QVERIFY(failingSettings("zz_fault", "key_"));
		QVERIFY(sql("CREATE TEMP TRIGGER zz_ins INSTEAD OF INSERT ON "
			"settings BEGIN SELECT 1; END"));
		Settings["zz_new"] = "x";
		QCOMPARE(static_cast<QString>(Settings["zz_new"]), QString());
		return;
	} else {
		/* two generations of a CA with two assignments each; the
		 * read of the ones to move fails on the second, which starts
		 * once the certificate row is gone */
		pki_x509 *ca = issue("Root", nullptr);
		issue("Root", nullptr, ca->getRefKey());
		qint64 id = ca->getSqlItemId().toLongLong();
		QVERIFY(sql("CREATE TEMP TABLE zz_gone (gone INTEGER)"));
		QVERIFY(sql("INSERT INTO zz_gone VALUES (0)"));
		QVERIFY(sql(QString("INSERT INTO assignments (owner_type, "
			"owner, kind, name) VALUES ('ca', '%1', 'policy', 'p1'), "
			"('ca', '%1', 'policy', 'p2')").arg(id)));
		QVERIFY(sql("CREATE TEMP TRIGGER zz_del AFTER DELETE ON "
			"main.certs BEGIN UPDATE zz_gone SET gone=1; END"));
		QVERIFY(sql(QString("CREATE TEMP VIEW assignments AS SELECT "
			"owner_type, owner, CASE WHEN name='p2' AND (SELECT gone "
			"FROM zz_gone)=1 THEN %1 ELSE kind END AS kind, name "
			"FROM main.assignments").arg(overflow)));
		/* the reads after the move find a table that works again */
		QVERIFY(sql("CREATE TEMP TRIGGER zz_ins INSTEAD OF INSERT ON "
			"assignments BEGIN UPDATE zz_gone SET gone=0; END"));
		QVERIFY(sql("CREATE TEMP TRIGGER zz_delete INSTEAD OF DELETE "
			"ON assignments BEGIN SELECT 1; END"));
		code = errorCode([this, ca] {
			certs()->deleteItems(ctx, { ca });
		});
		QVERIFY(sql("DROP VIEW temp.assignments"));
		QCOMPARE(number(QString("SELECT COUNT(*) FROM certs WHERE "
			"item=%1").arg(id)), 1LL);
	}
	QCOMPARE(code, QString("database_error"));
}

/* A change of another program that cannot be read is read again at the
 * next tick, not skipped */
void test_service_remaining_reads::changedItemsNotRead()
{
	/* the timer that reloads runs in the GUI only */
	auto gui = qScopeGuard([] { is_gui_app = false; });
	is_gui_app = true;
	reopenDatabase();
	issue("Root", nullptr);
	quint64 stamp = DbTransaction::DatabaseStamp;
	QVERIFY(sql(QString("UPDATE items SET stamp=%1").arg(stamp + 10)));
	QVERIFY(sql("INSERT INTO items (name, type, source, date, comment, "
		"stamp) VALUES ('x', 3, 0, '', '', " +
		QString::number(stamp + 10) + ")"));
	QVERIFY(sql(QString("CREATE TEMP VIEW items AS SELECT id, name, CASE "
		"WHEN name='x' THEN %1 ELSE type END AS type, source, date, "
		"comment, stamp, del FROM main.items").arg(overflow)));
	QTest::qWait(3500);
	QCOMPARE(DbTransaction::DatabaseStamp, stamp);
	QVERIFY(sql("DROP VIEW temp.items"));
	QVERIFY(sql("DELETE FROM items WHERE name='x'"));
}

XCA_SERVICE_TEST_MAIN(test_service_remaining_reads)
#include "test_service_remaining_reads.moc"
