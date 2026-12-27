/* vi: set sw=4 ts=4:
 *
 * The conversion of legacy-encrypted private keys when a database is
 * opened (db_key::updateKeyEncryptionScheme(), BTD-269). The fixture
 * schema8-legacy-keys.sql is schema8-fork.sql with both private keys in the
 * legacy format of XCA 1.x and without the marker legacy-keys-updated; it
 * is synthesised by data/make_legacy_key_fixture.py (data/README.md).
 */

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QMap>
#include <QSqlDatabase>
#include <QSqlError>
#include <QSqlQuery>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#include "lib/BioByteArray.h"
#include "lib/database_model.h"
#include "lib/db_key.h"
#include "lib/pki_evp.h"
#include "lib/settings.h"

#include "ServiceTestCase.h"

class test_service_legacy_keys : public ServiceTestCase
{
	Q_OBJECT

	/* the dump into dbFile instead of the database of init(), opened;
	 * with marker the settings row legacy-keys-updated is 'yes' first,
	 * so the open converts nothing */
	void openDump(const QString &name, bool marker);
	/* item id -> private_keys.private, read from dbFile */
	QMap<int, QByteArray> blobs();
	/* item id -> the decrypted private key in its type-specific DER */
	static QMap<int, QByteArray> keys();
	static QByteArray der(EVP_PKEY *pkey);
	static bool isPkcs8(const QByteArray &blob);
	static void sql(const QString &statement);
	/* the code of the error of decryptKey(), empty without one */
	static QString decryptError(pki_evp *key);
	/* overwrites the blob of one key in the open database */
	static void setBlob(int id, const QByteArray &blob);

  private slots:
	void fixtureMatchesReader();
	void openConvertsLegacyKeys();
	void findingStopsTheConversion();
	void conversionCommitFails();
	void damagedBlob_data();
	void damagedBlob();
	void damagedBlobOnOpen_data();
	void damagedBlobOnOpen();
	void damagedFirstBlock();
	void passwordChangeWithDamagedKey();
	void readFailure();
	void damagedPkcs8();
	void wrongOwnPassword();
};

void test_service_legacy_keys::openDump(const QString &name, bool marker)
{
	Database.close();
	QVERIFY(QFile::remove(dbFile));
	/* The copy before the schema upgrade (BTD-70) is named by the second;
	 * two upgrades within one second would collide on that name */
	QDir dir(QFileInfo(dbFile).absolutePath());
	for (const QString &bak : dir.entryList(
			{ QFileInfo(dbFile).fileName() + ".bak-*" }, QDir::Files))
		QVERIFY(dir.remove(bak));
	{
		QFile dump(QString(SERVICE_TEST_DATA "/") + name);
		QVERIFY(dump.open(QIODevice::ReadOnly));
		QSqlDatabase db = QSqlDatabase::addDatabase("QSQLITE", "fixture");
		db.setDatabaseName(dbFile);
		QVERIFY(db.open());
		QSqlQuery q(db);
		QString statement;
		while (!dump.atEnd()) {
			statement += QString::fromUtf8(dump.readLine());
			if (!statement.trimmed().endsWith(';'))
				continue;
			QVERIFY2(q.exec(statement), CCHAR(q.lastError().text()));
			statement.clear();
		}
		if (marker)
			QVERIFY(q.exec("INSERT OR REPLACE INTO settings (key_, value) "
				"VALUES ('legacy-keys-updated', 'yes')"));
		db.close();
	}
	QSqlDatabase::removeDatabase("fixture");
	openDatabase();
}

QMap<int, QByteArray> test_service_legacy_keys::blobs()
{
	QMap<int, QByteArray> m;
	QSqlQuery q("SELECT item, private FROM private_keys");
	while (q.next())
		m[q.value(0).toInt()] =
			QByteArray::fromBase64(q.value(1).toByteArray());
	return m;
}

QByteArray test_service_legacy_keys::der(EVP_PKEY *pkey)
{
	unsigned char *p = nullptr;
	int n = pkey ? i2d_PrivateKey(pkey, &p) : 0;
	QByteArray d = n > 0 ? QByteArray((const char *)p, n) : QByteArray();
	OPENSSL_free(p);
	return d;
}

QMap<int, QByteArray> test_service_legacy_keys::keys()
{
	QMap<int, QByteArray> m;
	for (pki_evp *k : Store.sqlSELECTpki<pki_evp>(
				"SELECT item FROM private_keys")) {
		EVP_PKEY *pkey = k->decryptKey();
		m[k->getSqlItemId().toInt()] = der(pkey);
		EVP_PKEY_free(pkey);
	}
	return m;
}

bool test_service_legacy_keys::isPkcs8(const QByteArray &blob)
{
	X509_SIG *p8 = d2i_PKCS8_bio(BioByteArray(blob).ro(), nullptr);
	X509_SIG_free(p8);
	return p8 != nullptr;
}

/* While the database has a finding no private key is rewritten (BTD-372) */
void test_service_legacy_keys::findingStopsTheConversion()
{
	openDump("schema8-legacy-keys.sql", true);
	sql("DELETE FROM settings WHERE key_='legacy-keys-updated'");
	sql("CREATE TRIGGER zz AFTER INSERT ON items BEGIN SELECT 1; END");
	QMap<int, QByteArray> before = blobs();
	reopenDatabase();
	QCOMPARE(blobs(), before);
	sql("DROP TRIGGER zz");
	reopenDatabase();
	QVERIFY(blobs() != before);
}

void test_service_legacy_keys::sql(const QString &statement)
{
	QSqlQuery q;
	QVERIFY2(q.exec(statement), CCHAR(q.lastError().text()));
}

/* The fixture is what the reader reads: pki_evp::legacyDecryptKey() turns
 * each legacy blob into the key that schema8-fork.sql holds as PKCS#8 */
void test_service_legacy_keys::fixtureMatchesReader()
{
	openDump("schema8-fork.sql", true);
	QMap<int, QByteArray> source = keys();
	QCOMPARE(source.keys(), QList<int>({ 1, 3 }));

	openDump("schema8-legacy-keys.sql", true);
	QMap<int, QByteArray> legacy = blobs();
	QCOMPARE(legacy.keys(), source.keys());
	for (pki_evp *k : Store.sqlSELECTpki<pki_evp>(
				"SELECT item FROM private_keys")) {
		int id = k->getSqlItemId().toInt();
		QByteArray blob = legacy[id];
		QVERIFY2(!isPkcs8(blob), CCHAR(QString::number(id)));
		EVP_PKEY *pkey = k->legacyDecryptKey(blob, KeyContext::session()->password);
		QVERIFY2(pkey, CCHAR(QString::number(id)));
		QCOMPARE(der(pkey), source[id]);
		EVP_PKEY_free(pkey);
	}
}

/* The normal open converts every legacy key to PKCS#8; the keys stay the
 * same and the marker is set */
void test_service_legacy_keys::openConvertsLegacyKeys()
{
	openDump("schema8-fork.sql", true);
	QMap<int, QByteArray> source = keys();

	openDump("schema8-legacy-keys.sql", false);
	QMap<int, QByteArray> rows = blobs();
	QCOMPARE(rows.keys(), source.keys());
	for (int id : rows.keys())
		QVERIFY2(isPkcs8(rows[id]), CCHAR(QString::number(id)));
	QCOMPARE(keys(), source);
	QVERIFY((bool)Settings["legacy-keys-updated"]);

	/* and after the next open, from the rows */
	reopenDatabase();
	QCOMPARE(keys(), source);
}

/* A failed COMMIT of the conversion (a deferred foreign key, checked only
 * at COMMIT) changes no row and leaves the marker unset; the next open
 * converts. The open runs the same updateKeyEncryptionScheme(), which is
 * called here directly, after the open with the marker set, so that the
 * failure can be set up on the connection of XCA first. */
void test_service_legacy_keys::conversionCommitFails()
{
	openDump("schema8-legacy-keys.sql", true);
	QMap<int, QByteArray> before = blobs();
	for (const QByteArray &b : before)
		QVERIFY(!isPkcs8(b));

	Settings["legacy-keys-updated"] = false;
	sql("PRAGMA foreign_keys=ON");
	sql("CREATE TEMP TABLE btd269_parent (id INTEGER PRIMARY KEY)");
	sql("CREATE TEMP TABLE btd269_child (p INTEGER REFERENCES "
		"btd269_parent(id) DEFERRABLE INITIALLY DEFERRED)");
	sql("CREATE TEMP TRIGGER btd269_commit AFTER UPDATE ON private_keys "
		"BEGIN INSERT INTO btd269_child VALUES (42); END");
	Database.model<db_key>()->updateKeyEncryptionScheme();
	QCOMPARE(blobs(), before);
	QVERIFY(!(bool)Settings["legacy-keys-updated"]);
	sql("DROP TRIGGER btd269_commit");
	sql("PRAGMA foreign_keys=OFF");

	/* the retry: the next open converts */
	reopenDatabase();
	for (const QByteArray &b : blobs())
		QVERIFY(isPkcs8(b));
	QVERIFY((bool)Settings["legacy-keys-updated"]);
}

QString test_service_legacy_keys::decryptError(pki_evp *key)
{
	try {
		EVP_PKEY_free(key->decryptKey());
	} catch (serviceError &err) {
		return err.code;
	} catch (secretError &err) {
		return err.why == secretError::rejected ? "rejected" : "secret";
	} catch (errorEx &err) {
		return "untyped: " + err.getString();
	}
	return QString();
}

void test_service_legacy_keys::setBlob(int id, const QByteArray &blob)
{
	sql(QString("UPDATE private_keys SET private='%1' WHERE item=%2")
		.arg(QString::fromLatin1(blob.toBase64())).arg(id));
}

/* A legacy blob is the IV (8 bytes) and the 3DES-CBC blocks (8 bytes each).
 * legacyDecryptKey() took the length from the row unchecked: it read past a
 * short blob, passed a negative length to OpenSSL and used a length nobody
 * had set (BTD-349). The fixtures had complete blobs only */
void test_service_legacy_keys::damagedBlob_data()
{
	QTest::addColumn<int>("size");
	for (int size : { 0, 1, 7, 8, 9, 15, 16, 17, 24 })
		QTest::addRow("%d bytes", size) << size;
}

void test_service_legacy_keys::damagedBlob()
{
	QFETCH(int, size);
	openDump("schema8-legacy-keys.sql", true);
	setBlob(1, QByteArray(size, 'A'));
	QMap<int, QByteArray> before = blobs();
	QCOMPARE(before[1].size(), size);
	for (pki_evp *k : Store.sqlSELECTpki<pki_evp>(
				"SELECT item FROM private_keys"))
		QCOMPARE(decryptError(k), k->getSqlItemId().toInt() == 1 ?
			QString("private_key_unreadable") : QString());
	QCOMPARE(blobs(), before);
}

void test_service_legacy_keys::damagedBlobOnOpen_data()
{
	damagedBlob_data();
}

/* The open converts the other key and leaves the damaged one as it is */
void test_service_legacy_keys::damagedBlobOnOpen()
{
	QFETCH(int, size);
	openDump("schema8-legacy-keys.sql", true);
	QByteArray damaged(size, 'A');
	setBlob(1, damaged);
	sql("DELETE FROM settings WHERE key_='legacy-keys-updated'");
	reopenDatabase();
	QVERIFY(Database.isOpen());
	QMap<int, QByteArray> rows = blobs();
	QCOMPARE(rows.keys(), QList<int>({ 1, 3 }));
	QCOMPARE(rows[1], damaged);
	QVERIFY(isPkcs8(rows[3]));
	QVERIFY(!(bool)Settings["legacy-keys-updated"]);
}

/* A blob of the right size and with a valid padding whose content is no key */
void test_service_legacy_keys::damagedFirstBlock()
{
	openDump("schema8-legacy-keys.sql", true);
	QByteArray blob = blobs()[1];
	blob[8] = blob[8] ^ 1;
	setBlob(1, blob);
	for (pki_evp *k : Store.sqlSELECTpki<pki_evp>(
				"SELECT item FROM private_keys WHERE item=1")) {
		QCOMPARE(decryptError(k), QString("private_key_unreadable"));
		QCOMPARE(ERR_peek_error(), 0UL);
		EVP_PKEY *pkey = k->legacyDecryptKey(blob,
					KeyContext::session()->password);
		QVERIFY(!pkey);
		QCOMPARE(ERR_peek_error(), 0UL);
		QCOMPARE(blob, QByteArray(blob.size(), '\0'));
	}
}

/* One key that cannot be read stops the change of the database password;
 * no other key gets the new one */
void test_service_legacy_keys::passwordChangeWithDamagedKey()
{
	openDump("schema8-legacy-keys.sql", true);
	setBlob(3, QByteArray(7, 'A'));
	QMap<int, QByteArray> before = blobs();
	QString hash = Settings["pwhash"], code;
	Passwd pass;
	pass = "another-pass";
	try {
		Database.model<db_key>()->changeDatabasePassword(pass);
	} catch (serviceError &err) {
		code = err.code;
	}
	QCOMPARE(code, QString("private_key_unreadable"));
	QCOMPARE(blobs(), before);
	QCOMPARE(QString(Settings["pwhash"]), hash);
}

/* A row that the database does not give is no damaged key */
void test_service_legacy_keys::readFailure()
{
	openDump("schema8-legacy-keys.sql", true);
	QList<pki_evp *> list = Store.sqlSELECTpki<pki_evp>(
				"SELECT item FROM private_keys WHERE item=1");
	QCOMPARE(list.size(), 1);
	sql("ALTER TABLE private_keys RENAME TO private_keys_away");
	QCOMPARE(decryptError(list[0]), QString("database_error"));
}

/* The same error for a damaged key in PKCS#8 */
void test_service_legacy_keys::damagedPkcs8()
{
	openDump("schema8-fork.sql", true);
	QByteArray blob = blobs()[1];
	QVERIFY(isPkcs8(blob));
	blob[blob.size() - 1] = blob[blob.size() - 1] ^ 1;
	QVERIFY(isPkcs8(blob));
	setBlob(1, blob);
	for (pki_evp *k : Store.sqlSELECTpki<pki_evp>(
				"SELECT item FROM private_keys WHERE item=1"))
		QCOMPARE(decryptError(k), QString("private_key_unreadable"));
}

/* A key with its own password: a wrong one is a rejected password, as with
 * PKCS#8, but a blob that cannot be one is damaged whatever is typed */
void test_service_legacy_keys::wrongOwnPassword()
{
	openDump("schema8-legacy-keys.sql", true);
	sql("UPDATE private_keys SET ownPass=1");
	setBlob(3, QByteArray(7, 'A'));
	reopenDatabase();
	for (pki_evp *k : Store.sqlSELECTpki<pki_evp>(
				"SELECT item FROM private_keys")) {
		QCOMPARE(k->getOwnPass(), pki_key::ptPrivate);
		pwdialog->expect("wrong-own-pass");
		QCOMPARE(decryptError(k), k->getSqlItemId().toInt() == 1 ?
			QString("rejected") : QString("private_key_unreadable"));
	}
}

XCA_SERVICE_TEST_MAIN(test_service_legacy_keys)
#include "test_service_legacy_keys.moc"
