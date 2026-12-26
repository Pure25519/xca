/* vi: set sw=4 ts=4:
 *
 * The database password of a long session (BTD-349). Another process
 * changes it while this session is open: a key made here was encrypted with
 * the old password and nobody could open it. And the database dump took the
 * password of the session as it was: empty after a cancelled prompt, and the
 * private keys were written unencrypted, without an audit entry.
 *
 * The other process is a real one: cli_fixture <db> <old> password <new>.
 */

#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QJsonObject>
#include <QProcess>
#include <QSqlQuery>
#include <QTemporaryDir>

#include <functional>

#include <openssl/ec.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>

#include "lib/audit.h"
#include "lib/audit_key.h"
#include "lib/BioByteArray.h"
#include "lib/database_model.h"
#include "lib/db_key.h"
#include "lib/exception.h"
#include "lib/func_base.h"
#include "lib/importexport.h"
#include "lib/pki_evp.h"
#include "lib/pki_export.h"
#include "lib/PwDialogCore.h"
#include "lib/settings.h"
#include "lib/sql.h"
#include "lib/test_seams.h"

#include "ServiceTestCase.h"

static const char newPass[] = "Changed-By-The-Other-349";
static const char thirdPass[] = "Changed-Again-349";
static const char keyPass[] = "Own-Key-Password-349";

class test_service_stale_password : public ServiceTestCase
{
	Q_OBJECT

	QTemporaryDir out{};
	const ServiceContext ctx{ ServiceContext::cli, "os:service-test" };

	int otherProcess(const char *from, const char *to);
	pki_evp *newKey(const QString &name);
	static bool fits(const QByteArray &p8, const QByteArray &pass);
	static QByteArray stored(const QString &sql);
	static int count(const QString &table);
	void reopen(const QByteArray &pass, enum open_result r);
	void checkDump(const QString &dir, int keys, const QByteArray &pass);
	QString code(const std::function<void()> &call);

  private slots:
	void init();
	void cleanup();
	void newKeyAsksAgain();
	void cancelledStoresNothing();
	void changeBeforeStore();
	void changeBeforeUpdate();
	void changeDuringPrompt();
	void importAfterChange();
	void resetNotStored();
	void noPromptInTransaction();
	void passwordChangeRefused();
	void newAuditKey();
	void changeBeforeAuditKeyStored();
	void automaticCheckpointTriesAgain();
	void auditKeyStoredAlone();
	void dumpAfterCancelledPrompt();
	void dumpCancelled();
	void dumpEmptyPassword();
	void dumpKeyWithOwnPassword();
	void dumpAfterPasswordChange();
	void dumpFailureIsAudited();
	void dumpNeedsItsAuditEntry();
	void readOnlyDump();
	void auditKeyWithStalePassword();
	void unreadableHash();
	void keyDuringDumpPrompt();
	void clipboardAfterCancelledPrompt_data();
	void clipboardAfterCancelledPrompt();
	void clipboardEmptyPassword_data();
	void clipboardEmptyPassword();
};

void test_service_stale_password::init()
{
	ServiceTestCase::init();
	newKey("first");
}

void test_service_stale_password::cleanup()
{
	TestSeams::afterAuditKeyGenerated = nullptr;
	ServiceTestCase::cleanup();
}

int test_service_stale_password::otherProcess(const char *from, const char *to)
{
	return QProcess::execute(QCoreApplication::applicationDirPath() +
		"/cli_fixture", { dbFile, QString("pass:") + from, "password",
			QString("pass:") + to });
}

pki_evp *test_service_stale_password::newKey(const QString &name)
{
	return dynamic_cast<pki_evp *>(Database.model<db_key>()->newKey(ctx,
			keyjob("EC:prime256v1"), name));
}

/* The encrypted PKCS#8 opens with the password */
bool test_service_stale_password::fits(const QByteArray &p8der,
				const QByteArray &pass)
{
	X509_SIG *p8 = d2i_PKCS8_bio(BioByteArray(p8der).ro(), nullptr);
	PKCS8_PRIV_KEY_INFO *inf = !p8 ? nullptr :
		PKCS8_decrypt(p8, pass.constData(), pass.size());
	bool ok = inf != nullptr;
	PKCS8_PRIV_KEY_INFO_free(inf);
	X509_SIG_free(p8);
	ign_openssl_error();
	return ok;
}

QByteArray test_service_stale_password::stored(const QString &sql)
{
	QSqlQuery q(sql);
	return q.first() ? QByteArray::fromBase64(q.value(0).toByteArray()) :
			QByteArray();
}

int test_service_stale_password::count(const QString &table)
{
	QSqlQuery q("SELECT count(*) FROM " + table);
	return q.first() ? q.value(0).toInt() : -1;
}

/* The code of the service error, empty without an error */
QString test_service_stale_password::code(const std::function<void()> &call)
{
	try {
		call();
	} catch (serviceError &err) {
		return err.code;
	} catch (errorEx &err) {
		return "untyped: " + err.getString();
	}
	return QString();
}

static const char lastKey[] =
	"SELECT private FROM private_keys ORDER BY item DESC LIMIT 1";

void test_service_stale_password::newKeyAsksAgain()
{
	QCOMPARE(otherProcess(dbPassword, newPass), 0);
	pwdialog->expect(newPass);
	QCOMPARE(code([&]() { newKey("second"); }), QString());
	QCOMPARE(count("private_keys"), 2);
	QVERIFY2(!fits(stored(lastKey), dbPassword),
		"the new key is encrypted with the old password");
	QVERIFY(fits(stored(lastKey), newPass));
	/* it opens every key, the new one too */
	QCOMPARE(otherProcess(newPass, thirdPass), 0);
	QVERIFY(fits(stored(lastKey), thirdPass));
}

void test_service_stale_password::cancelledStoresNothing()
{
	QCOMPARE(otherProcess(dbPassword, newPass), 0);
	pwdialog->expect("", pw_cancel);
	QVERIFY(!code([&]() { newKey("second"); }).isEmpty());
	QCOMPARE(count("private_keys"), 1);
	QCOMPARE(otherProcess(newPass, thirdPass), 0);
}

/* The password changes after the key was encrypted, before it is stored */
void test_service_stale_password::changeBeforeStore()
{
	pki_evp *key = new pki_evp("between");
	key->generate(keyjob("EC:prime256v1"));
	QCOMPARE(otherProcess(dbPassword, newPass), 0);
	QCOMPARE(code([&]() { Database.model<db_key>()->insert(key); }),
		QString("database_password_changed"));
	delete key;
	QCOMPARE(count("private_keys"), 1);
	QCOMPARE(count("items"), 1);
	QCOMPARE(otherProcess(newPass, thirdPass), 0);
}

void test_service_stale_password::changeBeforeUpdate()
{
	pki_evp *key = Store.getAll<pki_evp>().first();
	EVP_PKEY *evp = key->decryptKey();
	QVERIFY(evp);
	key->set_evp_key(evp);
	key->encryptKey();
	QCOMPARE(otherProcess(dbPassword, newPass), 0);
	QCOMPARE(code([&]() { key->sqlUpdatePrivateKey(); }),
		QString("database_password_changed"));
	QVERIFY(fits(stored(lastKey), newPass));
	/* the object is not left with the old encryption */
	pwdialog->expect(newPass);
	evp = key->decryptKey();
	QVERIFY(evp);
	EVP_PKEY_free(evp);
}

/* Something happens while the prompt is open, then the answer */
class Changes : public PwDialogUI_i
{
	std::function<int()> change;
	Passwd answer;

  public:
	Changes(const std::function<int()> &c, const Passwd &a)
		: change(c), answer(a) { }
	enum open_result execute(pass_info *, Passwd *passwd, bool,
			bool) override
	{
		if (change() != 0)
			return pw_cancel;
		*passwd = answer;
		return pw_ok;
	}
	int selectToken(const QStringList &) override { return -1; }
	int selectKeySlot(const QString &, const QStringList &) override
	{
		return -1;
	}
	void pinPadLogin(pass_info *, QThread *) override { }
};

/* The password changes while the prompt is open, and the new one is given:
 * the key fits and is stored */
void test_service_stale_password::changeDuringPrompt()
{
	reopen("", pw_cancel);
	pwdialog->delegateTo(new Changes([this]() {
		return otherProcess(dbPassword, newPass); }, Passwd(newPass)));
	QCOMPARE(code([&]() { newKey("second"); }), QString());
	pwdialog->delegateTo(nullptr);
	QCOMPARE(count("private_keys"), 2);
	QVERIFY(fits(stored(lastKey), newPass));
}

/* An import encrypts within its transaction: refused */
void test_service_stale_password::importAfterChange()
{
	EVP_PKEY *pkey = EVP_EC_gen("P-256");
	QVERIFY(pkey);
	BioByteArray pem;
	QCOMPARE(PEM_write_bio_PrivateKey(pem, pkey, nullptr, nullptr, 0,
			nullptr, nullptr), 1);
	EVP_PKEY_free(pkey);
	QCOMPARE(otherProcess(dbPassword, newPass), 0);
	ImportSpec spec;
	spec.data = pem.byteArray();
	QCOMPARE(code([&]() { Database.importItems(ctx, spec); }),
		QString("database_password_changed"));
	QCOMPARE(count("private_keys"), 1);
	QCOMPARE(otherProcess(newPass, thirdPass), 0);
}

/* "Reset password" that cannot be stored: the key keeps its own password in
 * memory as in the database, and nothing is asked for on the way back */
void test_service_stale_password::resetNotStored()
{
	db_key *keys = Database.model<db_key>();
	pki_evp *key = Store.getAll<pki_evp>().first();
	pwdialog->expect(keyPass);
	keys->setOwnPass(keys->index(key), pki_key::ptPrivate);
	QSqlQuery q;
	QVERIFY(q.exec("CREATE TRIGGER refuse BEFORE UPDATE ON private_keys "
		"BEGIN SELECT RAISE(ABORT, 'refused'); END"));
	pwdialog->expect(keyPass);
	QCOMPARE(code([&]() {
		keys->setOwnPass(keys->index(key), pki_key::ptCommon); }),
		QString("database_error"));
	QCOMPARE(key->getOwnPass(), pki_key::ptPrivate);
	QVERIFY(q.exec("DROP TRIGGER refuse"));
	pwdialog->expect(keyPass);
	EVP_PKEY *pkey = key->decryptKey();
	QVERIFY(pkey);
	EVP_PKEY_free(pkey);
}

/* No question while the write lock is held */
void test_service_stale_password::noPromptInTransaction()
{
	QCOMPARE(otherProcess(dbPassword, newPass), 0);
	Transaction;
	QVERIFY(TransBegin());
	QCOMPARE(code([&]() { newKey("second"); }),
		QString("database_password_changed"));
	TransRollback();
}

/* With the password of the open session, which another one has replaced */
void test_service_stale_password::passwordChangeRefused()
{
	QCOMPARE(otherProcess(dbPassword, newPass), 0);
	QCOMPARE(code([&]() {
		Database.model<db_key>()->changeDatabasePassword(
			Passwd(thirdPass)); }),
		QString("database_password_changed"));
	/* and in a database without a key to decrypt */
	QSqlQuery q;
	QVERIFY(q.exec("UPDATE private_keys SET ownPass=1"));
	QCOMPARE(code([&]() {
		Database.model<db_key>()->changeDatabasePassword(
			Passwd(thirdPass)); }),
		QString("database_password_changed"));
	QVERIFY(q.exec("UPDATE private_keys SET ownPass=0"));
	QCOMPARE(otherProcess(newPass, thirdPass), 0);
}

void test_service_stale_password::newAuditKey()
{
	QCOMPARE(otherProcess(dbPassword, newPass), 0);
	QCOMPARE(count("audit_keys"), 0);
	QCOMPARE(code([&]() { AuditKey::password(false); }),
		QString("audit_key_unavailable"));
	pwdialog->expect(newPass);
	QCOMPARE(code([&]() { AuditLog::checkpoint(ctx); }), QString());
	QCOMPARE(count("audit_keys"), 1);
	const QString sql("SELECT private FROM audit_keys");
	QVERIFY2(fits(stored(sql), newPass),
		"the audit key is encrypted with the old password");
	QCOMPARE(otherProcess(newPass, thirdPass), 0);
	QVERIFY(fits(stored(sql), thirdPass));
}

/* The password changes after the audit key was encrypted, before it is
 * stored: neither key, announcement nor checkpoint is written */
void test_service_stale_password::changeBeforeAuditKeyStored()
{
	int rc = -1, entries = 0;
	TestSeams::afterAuditKeyGenerated = [&]() {
		rc = otherProcess(dbPassword, newPass);
		entries = count("audit_log");
	};
	QCOMPARE(code([&]() { AuditLog::checkpoint(ctx); }),
		QString("database_password_changed"));
	QCOMPARE(rc, 0);
	QCOMPARE(count("audit_keys"), 0);
	QCOMPARE(count("audit_log"), entries);
	QCOMPARE(otherProcess(newPass, thirdPass), 0);
}

/* The same with an automatic checkpoint: the entry stays, the failure is
 * logged and the next entry tries again */
void test_service_stale_password::automaticCheckpointTriesAgain()
{
	Settings["audit_checkpoint_interval"] = 5;
	int rc = -1, tries = 0;
	TestSeams::afterAuditKeyGenerated = [&]() {
		if (!tries++)
			rc = otherProcess(dbPassword, newPass);
	};
	AuditEntry e;
	for (int i = 0; i < 10 && !tries; i++)
		QCOMPARE(code([&]() {
			e = AuditLog::append(ctx, "database.test", "database",
				QString(), AuditParams()); }), QString());
	QCOMPARE(rc, 0);
	QCOMPARE(warning->takeNotices().filter("database_password_changed")
		.size(), 1);
	QCOMPARE(tries, 1);
	QCOMPARE(count("audit_keys"), 0);
	QSqlQuery q(QString("SELECT count(*) FROM audit_log WHERE seq=%1 "
			"AND action='database.test'").arg(e.seq));
	QVERIFY(q.first());
	QCOMPARE(q.value(0).toInt(), 1);

	/* tried again, now with the password at hand */
	Database.close();
	pwdialog->expect(newPass);
	Database.open(dbFile);
	AuditLog::append(ctx, "database.test", "database", QString(),
			AuditParams());
	QCOMPARE(tries, 2);
	QCOMPARE(count("audit_keys"), 1);
	QVERIFY(fits(stored("SELECT private FROM audit_keys"), newPass));
}

/* store() without a transaction of the caller */
void test_service_stale_password::auditKeyStoredAlone()
{
	AuditKey::Generated key = AuditKey::generate(Passwd(dbPassword));
	QCOMPARE(otherProcess(dbPassword, newPass), 0);
	QVERIFY(!DbTransaction::active());
	QCOMPARE(code([&]() { AuditKey::store(key); }),
		QString("database_password_changed"));
	QVERIFY(!DbTransaction::active());
	QCOMPARE(count("audit_keys"), 0);
}

void test_service_stale_password::reopen(const QByteArray &pass,
				enum open_result r)
{
	Database.close();
	pwdialog->expect(pass, r);
	Database.open(dbFile);
	QVERIFY(Database.isOpen());
}

/* Every key file is encrypted with the password, and the audit log has the
 * dump and each key */
void test_service_stale_password::checkDump(const QString &dir, int keys,
				const QByteArray &pass)
{
	QStringList files = QDir(dir + "/keys").entryList(QDir::Files);
	QCOMPARE(files.size(), keys);
	for (const QString &name : files) {
		QFile f(dir + "/keys/" + name);
		QVERIFY(f.open(QIODevice::ReadOnly));
		QByteArray pem = f.readAll();
		QVERIFY2(pem.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----"),
			"a private key was written unencrypted");
		EVP_PKEY *pkey = PEM_read_bio_PrivateKey(BioByteArray(pem).ro(),
			nullptr, nullptr, (void *)pass.constData());
		QVERIFY2(pkey, CCHAR(name));
		EVP_PKEY_free(pkey);
	}
	int dumps = 0, exported = 0;
	for (const AuditEntry &e : AuditLog::entries()) {
		if (e.action == "database.dump") {
			dumps++;
			QCOMPARE(e.result, QString("success"));
			QCOMPARE(e.params["file"].toString(), dir);
			QCOMPARE(e.params["count"].toInt(), keys);
		}
		if (e.action == "key.export_private") {
			exported++;
			QVERIFY(e.params["encrypted"].toBool());
			QVERIFY(!e.params["fingerprint"].toString().isEmpty());
		}
	}
	QCOMPARE(dumps, 1);
	QCOMPARE(exported, keys);
}

static int filesIn(const QString &dir)
{
	int n = 0;
	QDirIterator it(dir, QDir::Files | QDir::Hidden,
			QDirIterator::Subdirectories);
	for (; it.hasNext(); it.next())
		n++;
	return n;
}

/* One question for the dump, not one for every key */
void test_service_stale_password::dumpAfterCancelledPrompt()
{
	newKey("second");
	reopen("", pw_cancel);
	pwdialog->expect(dbPassword);
	QString dir = out.filePath("cancelled");
	QCOMPARE(code([&]() { Database.dump(dir); }), QString());
	checkDump(dir, 2, dbPassword);
	/* the session is as locked as before */
	QVERIFY(pki_evp::sessionPassword().isEmpty());
}

void test_service_stale_password::dumpCancelled()
{
	reopen("", pw_cancel);
	pwdialog->expect("", pw_cancel);
	QString dir = out.filePath("none");
	QVERIFY(!code([&]() { Database.dump(dir); }).isEmpty());
	QCOMPARE(filesIn(dir), 0);
	AuditEntry e = AuditLog::entries().last();
	QCOMPARE(e.action, QString("database.dump"));
	QCOMPARE(e.errorCode, QString("cancelled"));
}

void test_service_stale_password::dumpEmptyPassword()
{
	Database.model<db_key>()->changeDatabasePassword(Passwd(""));
	QString dir = out.filePath("empty");
	QCOMPARE(code([&]() { Database.dump(dir); }),
		QString("missing_password"));
	QCOMPARE(filesIn(dir), 0);
	/* also not key by key */
	QVERIFY(QDir().mkpath(dir));
	QCOMPARE(code([&]() {
		Store.getAll<pki_evp>().first()->writeDefault(dir); }),
		QString("missing_password"));
	QCOMPARE(filesIn(dir), 0);
}

void test_service_stale_password::dumpKeyWithOwnPassword()
{
	pki_evp *key = Store.getAll<pki_evp>().first();
	pwdialog->expect(keyPass);
	key->setOwnPass(pki_key::ptPrivate);
	QVERIFY(key->sqlUpdatePrivateKey());
	reopen("", pw_cancel);
	pwdialog->expect(dbPassword);
	pwdialog->expect(keyPass);
	QString dir = out.filePath("own");
	QCOMPARE(code([&]() { Database.dump(dir); }), QString());
	checkDump(dir, 1, dbPassword);
}

void test_service_stale_password::dumpAfterPasswordChange()
{
	QCOMPARE(otherProcess(dbPassword, newPass), 0);
	pwdialog->expect(newPass);
	QString dir = out.filePath("changed");
	QCOMPARE(code([&]() { Database.dump(dir); }), QString());
	checkDump(dir, 1, newPass);
}

/* A key that cannot be written: reported, and a failure entry follows */
void test_service_stale_password::dumpFailureIsAudited()
{
	QSqlQuery q;
	QVERIFY(q.exec("UPDATE private_keys SET private='AAAA'"));
	warning->expectMessage("");
	Database.dump(out.filePath("broken"));
	AuditEntry e = AuditLog::entries().last();
	QCOMPARE(e.action, QString("database.dump"));
	QCOMPARE(e.result, QString("failure"));
	QCOMPARE(e.errorCode, QString("incomplete_dump"));
}

/* Without its audit entry no file is written */
void test_service_stale_password::dumpNeedsItsAuditEntry()
{
	QSqlQuery q;
	QVERIFY(q.exec("CREATE TRIGGER refuse BEFORE INSERT ON audit_log "
		"BEGIN SELECT RAISE(ABORT, 'refused'); END"));
	QString dir = out.filePath("unaudited");
	QVERIFY(!code([&]() { Database.dump(dir); }).isEmpty());
	QCOMPARE(filesIn(dir), 0);
	QVERIFY(q.exec("DROP TRIGGER refuse"));
}

/* A dump needs its audit entry: refused before a question and a file */
void test_service_stale_password::readOnlyDump()
{
	QString dir = out.filePath("readonly");
	database_model::read_only = true;
	QString result = code([&]() { Database.dump(dir); });
	database_model::read_only = false;
	QCOMPARE(result, QString("read_only_database"));
	QVERIFY(!QDir(dir).exists());
}

/* A password that no longer fits encrypts no audit key */
void test_service_stale_password::auditKeyWithStalePassword()
{
	QCOMPARE(otherProcess(dbPassword, newPass), 0);
	QCOMPARE(code([&]() { AuditKey::generate(Passwd(dbPassword)); }),
		QString("database_password_changed"));
}

/* A hash that cannot be read is an error, not an unchanged password */
void test_service_stale_password::unreadableHash()
{
	QSqlQuery q;
	QVERIFY(q.exec("ALTER TABLE settings RENAME TO hidden"));
	QString result = code([]() { pki_evp::checkSessionPassword(); });
	QVERIFY(q.exec("ALTER TABLE hidden RENAME TO settings"));
	QCOMPARE(result, QString("database_error"));
}

/* A key that appears while the dump asks for the password has its entry */
void test_service_stale_password::keyDuringDumpPrompt()
{
	reopen("", pw_cancel);
	pwdialog->delegateTo(new Changes([this]() {
		KeyContext *keys = KeyContext::session();
		keys->password = dbPassword;
		newKey("second");
		keys->password = Passwd();
		return 0; }, Passwd(dbPassword)));
	QString dir = out.filePath("grown");
	QCOMPARE(code([&]() { Database.dump(dir); }), QString());
	pwdialog->delegateTo(nullptr);
	checkDump(dir, 2, dbPassword);
}

/* A clipboard format that says "encrypted" is written with the database
 * password, never with an empty one */
void test_service_stale_password::clipboardAfterCancelledPrompt_data()
{
	QTest::addColumn<int>("id");
	QTest::newRow("PEM + PKCS#8") << 7;
	QTest::newRow("PEM encrypted (legacy)") << 21;
	QTest::newRow("PKCS#8 encrypted") << 28;
}

void test_service_stale_password::clipboardAfterCancelledPrompt()
{
	QFETCH(int, id);
	reopen("", pw_cancel);
	pki_evp *key = Store.getAll<pki_evp>().first();
	const pki_export *format = pki_export::by_id(id);
	QVERIFY(format && format->match_all(F_PRIVATE | F_CRYPT));
	pwdialog->expect(dbPassword);    /* to decrypt */
	pwdialog->expect(dbPassword);    /* to encrypt */
	BioByteArray b;
	QCOMPARE(code([&]() { key->pem(b, format, ExportOptions()); }), QString());
	EVP_PKEY *pkey = PEM_read_bio_PrivateKey(
		BioByteArray(b.byteArray()).ro(), nullptr, nullptr,
		(void *)dbPassword);
	QVERIFY2(pkey, "not encrypted with the database password");
	EVP_PKEY_free(pkey);
	QVERIFY2(b.byteArray().contains("ENCRYPTED"),
		"the private key is not encrypted");
	if (format->pki_type != asym_key)
		return;

	/* and its audit entry says so */
	reopen(dbPassword, pw_ok);
	ExportSpec spec;
	spec.items << Store.getAll<pki_evp>().first();
	spec.clipboard = true;
	QString before = Settings["KeyFormat"];
	Settings["KeyFormat"] = QString::number(id);
	QByteArray text = Database.model<db_key>()->exportItems(ctx, spec);
	Settings["KeyFormat"] = before;
	QVERIFY(text.contains("ENCRYPTED"));
	AuditEntry e = AuditLog::entries().last();
	QCOMPARE(e.action, QString("key.export_private"));
	QCOMPARE(e.params.value("encrypted").toBool(), true);
}

void test_service_stale_password::clipboardEmptyPassword_data()
{
	clipboardAfterCancelledPrompt_data();
}

void test_service_stale_password::clipboardEmptyPassword()
{
	QFETCH(int, id);
	Database.model<db_key>()->changeDatabasePassword(Passwd(""));
	pki_evp *key = Store.getAll<pki_evp>().first();
	BioByteArray b;
	QCOMPARE(code([&]() {
		key->pem(b, pki_export::by_id(id), ExportOptions()); }),
		QString("missing_password"));
	QVERIFY(!b.byteArray().contains("PRIVATE KEY"));
}

XCA_SERVICE_TEST_MAIN(test_service_stale_password)
#include "test_service_stale_password.moc"
