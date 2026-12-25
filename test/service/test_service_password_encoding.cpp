/* vi: set sw=4 ts=4:
 *
 * One encoding for passwords (BTD-348). The GUI and pass: turned a password
 * into Latin-1 with a question mark for every other character, env:, file:
 * and fd: passed the UTF-8 bytes on: the same password was a different one,
 * and any Cyrillic password of the same length opened a database. Now text
 * is UTF-8 everywhere, and what the old version encrypted still opens with
 * its password. The databases and files of the old version are in
 * data/legacy-password (data/README.md).
 */

#include <QBuffer>
#include <QFile>
#include <QSqlDatabase>
#include <QSqlError>
#include <QSqlQuery>
#include <QTemporaryDir>

#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>

#include <functional>

#include "lib/audit.h"
#include "lib/audit_key.h"
#include "lib/BioByteArray.h"
#include "lib/database_model.h"
#include "lib/db_key.h"
#include "lib/exception.h"
#include "lib/Passwd.h"
#include "lib/pki_evp.h"
#include "lib/pki_pkcs12.h"
#include "lib/PwDialogCore.h"

#include "ServiceTestCase.h"

/* The passwords of data/README.md, as text */
static const QString umlaut = QString::fromUtf8("M\u00fcller-Gr\u00fcn");
static const QString cyrillic = QString::fromUtf8(
	"\u043f\u0430\u0440\u043e\u043b\u044c-\u0431\u0430\u0437\u044b");
static const QString umlautKey = QString::fromUtf8("Schl\u00fcssel");
static const QString cyrillicKey = QString::fromUtf8("\u043a\u043b\u044e\u0447");
static const QString umlautFile = QString::fromUtf8("Pr\u00fcfung");
static const QString cyrillicFile = QString::fromUtf8(
	"\u044d\u043a\u0441\u043f\u043e\u0440\u0442");

/* the ways a private key file is encrypted; no program of the fork writes or
 * reads an encrypted PVK */
typedef std::function<int(BIO *, EVP_PKEY *, QByteArray &)> Writer;

static const QMap<QString, Writer> &writers()
{
	static const QMap<QString, Writer> w {
	{ "PKCS#8 PEM", [](BIO *b, EVP_PKEY *k, QByteArray &p) {
		return PEM_write_bio_PKCS8PrivateKey(b, k, EVP_aes_256_cbc(),
			p.data(), p.size(), nullptr, nullptr); } },
	{ "PKCS#8 DER", [](BIO *b, EVP_PKEY *k, QByteArray &p) {
		return i2d_PKCS8PrivateKey_bio(b, k, EVP_aes_256_cbc(),
			p.data(), p.size(), nullptr, nullptr); } },
	{ "RFC 1423 PEM", [](BIO *b, EVP_PKEY *k, QByteArray &p) {
		return PEM_write_bio_PrivateKey_traditional(b, k,
			EVP_aes_256_cbc(), (unsigned char *)p.data(), p.size(),
			nullptr, nullptr); } },
	};
	return w;
}

class test_service_password_encoding : public ServiceTestCase
{
	Q_OBJECT

	QTemporaryDir dir{};

	static QString data(const QString &name)
	{
		return QString(SERVICE_TEST_DATA "/legacy-password/") + name;
	}
	void openOld(const QString &dump, const QByteArray &password);
	/* an errorEx, not a crash and no result */
	template <class Call> static bool fails(Call call)
	{
		try {
			call();
		} catch (errorEx &) {
			return true;
		}
		return false;
	}

  private slots:
	void sourcesAgree_data();
	void sourcesAgree();
	void pinStaysLatin1();
	void legacyForm_data();
	void legacyForm();
	void oldDatabase_data();
	void oldDatabase();
	void oldPkcs12_data();
	void oldPkcs12();
	void oldKeyFiles_data();
	void oldKeyFiles();
	void wrongFilePassword();
	void validPaddingByAccident();
	void refusedContent();
	void longFilePassword();
	void oldHashes_data();
	void oldHashes();
	void ownPasswordBeforePkcs8();
	void undecryptablePkcs12();
	void lengthOfText();
};

void test_service_password_encoding::openOld(const QString &name,
				const QByteArray &password)
{
	Database.close();
	QVERIFY(QFile::remove(dbFile));
	{
		QFile dump(data(name));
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
		db.close();
	}
	QSqlDatabase::removeDatabase("fixture");
	pwdialog->expect(password);
	try {
		Database.open(dbFile);
	} catch (errorEx &err) {
		QFAIL(CCHAR(err.getString()));
	} catch (enum open_result r) {
		QFAIL(CCHAR(QString("not opened: %1").arg(r)));
	}
}

/* the password hashes of older versions, of the Latin-1 bytes */
void test_service_password_encoding::oldHashes_data()
{
	const QByteArray stored = umlaut.toLatin1();
	QTest::addColumn<QString>("hash");
	QTest::newRow("T") << pki_evp::sha512passwT(stored,
					"T0123456789abcdef");
	QTest::newRow("S") << pki_evp::sha512passwd(stored, "S1234");
	QTest::newRow("md5") << pki_evp::md5passwd(stored);
}

void test_service_password_encoding::oldHashes()
{
	QFETCH(QString, hash);
	QVERIFY(!hash.isEmpty());
	Passwd pass(umlaut.toUtf8());
	QVERIFY(pki_evp::fitsHash(pass, hash));
	QCOMPARE(QByteArray(pass), umlaut.toLatin1());
	Passwd wrong(cyrillic.toUtf8());
	QVERIFY(!pki_evp::fitsHash(wrong, hash));
	QCOMPARE(QByteArray(wrong), cyrillic.toUtf8());
}

/* A key with a password of its own in the 3DES encryption from before
 * PKCS#8 */
void test_service_password_encoding::ownPasswordBeforePkcs8()
{
	const QByteArray stored = umlautKey.toLatin1();
	pki_evp *key = dynamic_cast<pki_evp *>(
		Database.model<db_key>()->newKey(
			ServiceContext(ServiceContext::cli, "os:service-test"),
			keyjob("EC:prime256v1"), "old-3des"));
	QVERIFY(key);
	EVP_PKEY *pkey = key->decryptKey();
	QVERIFY(pkey);
	unsigned char *der = nullptr;
	int len = i2d_PrivateKey(pkey, &der);
	EVP_PKEY_free(pkey);
	QVERIFY(len > 0);

	unsigned char iv[EVP_MAX_IV_LENGTH] = "1234567";
	unsigned char ckey[EVP_MAX_KEY_LENGTH];
	QByteArray blob(len + 8 + EVP_MAX_BLOCK_LENGTH, 0);
	unsigned char *out = (unsigned char *)blob.data();
	int n = 0, last = 0;
	memcpy(out, iv, 8);
	EVP_BytesToKey(EVP_des_ede3_cbc(), EVP_sha1(), iv,
		(const unsigned char *)stored.constData(), stored.size(), 1,
		ckey, nullptr);
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	QCOMPARE(EVP_EncryptInit(ctx, EVP_des_ede3_cbc(), ckey, iv), 1);
	QCOMPARE(EVP_EncryptUpdate(ctx, out + 8, &n, der, len), 1);
	QCOMPARE(EVP_EncryptFinal_ex(ctx, out + 8 + n, &last), 1);
	EVP_CIPHER_CTX_free(ctx);
	OPENSSL_free(der);
	blob.truncate(8 + n + last);

	QSqlQuery q;
	q.prepare("UPDATE private_keys SET ownPass=1, private=? WHERE item=?");
	q.addBindValue(QString::fromLatin1(blob.toBase64()));
	q.addBindValue(key->getSqlItemId());
	QVERIFY(q.exec());
	QCOMPARE(q.numRowsAffected(), 1);
	Database.close();
	pwdialog->expect(dbPassword);
	Database.open(dbFile);

	for (pki_evp *k : Store.getAll<pki_evp>())
		if (k->getIntName() == "old-3des")
			key = k;
	QCOMPARE(key->getOwnPass(), pki_key::ptPrivate);
	pwdialog->expect(umlautKey.toUtf8());
	try {
		pkey = key->decryptKey();
	} catch (errorEx &err) {
		QFAIL(CCHAR(err.getString()));
	}
	QVERIFY(pkey && EVP_PKEY_eq(pkey, key->getPubKey()) == 1);
	EVP_PKEY_free(pkey);
}

/* In about one of 250 files of RFC 1423 the UTF-8 form of the password
 * decrypts to valid padding: OpenSSL then reports no bad decrypt, and the
 * old form must be tried all the same */
void test_service_password_encoding::validPaddingByAccident()
{
	QByteArray stored = umlaut.toLatin1(), given = umlaut.toUtf8();
	EVP_PKEY *pkey = EVP_EC_gen("P-256");
	QVERIFY(pkey);
	QByteArray pem;
	for (int i = 0; i < 10000 && pem.isEmpty(); i++) {
		BioByteArray b;
		QCOMPARE(PEM_write_bio_PrivateKey_traditional(b, pkey,
			EVP_aes_256_cbc(), (unsigned char *)stored.data(),
			stored.size(), nullptr, nullptr), 1);
		ERR_clear_error();
		QByteArray text = b.byteArray();
		EVP_PKEY_free(PEM_read_bio_PrivateKey(BioByteArray(text).ro(),
			nullptr, nullptr, given.data()));
		if (ERR_GET_LIB(ERR_peek_error()) == ERR_LIB_OSSL_DECODER)
			pem = text;
	}
	ERR_clear_error();
	QVERIFY2(!pem.isEmpty(), "no such file found");
	for (int i = 0; i < 2; i++) {
		pki_evp key;
		pwdialog->expect(given);
		try {
			if (i)
				key.fromPEMbyteArray(pem, "old.key");
			else
				key.fromBytes(pem, "old.key");
		} catch (errorEx &err) {
			QFAIL(CCHAR(err.getString()));
		} catch (enum open_result r) {
			QFAIL(CCHAR(QString("not read: %1").arg(r)));
		}
		QVERIFY(EVP_PKEY_eq(pkey, key.getPubKey()) == 1);
	}
	EVP_PKEY_free(pkey);
}

/* The password is right and OpenSSL refuses the key: the reason is reported,
 * the password is not asked for again. With the new and with the old
 * form of the password */
void test_service_password_encoding::refusedContent()
{
	for (const QByteArray &password : { umlaut.toUtf8(),
						umlaut.toLatin1() }) {
		PKCS8_PRIV_KEY_INFO *inf = PKCS8_PRIV_KEY_INFO_new();
		unsigned char *key = (unsigned char *)OPENSSL_zalloc(16);
		QCOMPARE(PKCS8_pkey_set0(inf, OBJ_txt2obj("1.2.3.4.5", 1), 0,
				V_ASN1_NULL, nullptr, key, 16), 1);
		X509_SIG *p8 = PKCS8_encrypt(-1, EVP_aes_256_cbc(),
				password.constData(), password.size(),
				nullptr, 0, 2048, inf);
		PKCS8_PRIV_KEY_INFO_free(inf);
		QVERIFY(p8);
		BioByteArray b;
		QCOMPARE(PEM_write_bio_PKCS8(b, p8), 1);
		X509_SIG_free(p8);
		for (bool pem : { true, false }) {
			/* a second question fails: nothing is expected */
			pwdialog->expect(umlaut.toUtf8());
			QString message;
			try {
				pki_evp read;
				if (pem)
					read.fromPEMbyteArray(b.byteArray(),
							"refused.key");
				else
					read.fromBytes(b.byteArray(),
							"refused.key");
			} catch (errorEx &err) {
				message = err.getString();
			} catch (enum open_result r) {
				message = QString("asked again: %1").arg(r);
			}
			QVERIFY2(!message.isEmpty() &&
				!message.contains("asked again"),
				CCHAR(message));
			if (pem)
				QVERIFY2(message.contains("cannot be read"),
					CCHAR(message));
		}
	}
}

/* 600 umlauts are 1200 bytes in UTF-8, more than OpenSSL reads: the file of
 * the old version still opens, and no file is written that never would */
void test_service_password_encoding::longFilePassword()
{
	QString text(600, QChar(0xfc));
	QByteArray stored = text.toLatin1();
	EVP_PKEY *pkey = EVP_EC_gen("P-256");
	QVERIFY(pkey);
	for (const QString &format : writers().keys()) {
		BioByteArray b;
		QCOMPARE(writers()[format](b, pkey, stored), 1);
		pki_evp key;
		pwdialog->expect(text.toUtf8());
		try {
			key.fromBytes(b.byteArray(), "long.key");
		} catch (errorEx &err) {
			QFAIL(CCHAR(format + ": " + err.getString()));
		} catch (enum open_result r) {
			QFAIL(CCHAR(QString("not read: %1").arg(r)));
		}
		QVERIFY(EVP_PKEY_eq(pkey, key.getPubKey()) == 1);
	}
	EVP_PKEY_free(pkey);

	pki_evp *own = dynamic_cast<pki_evp *>(
		Database.model<db_key>()->newKey(
			ServiceContext(ServiceContext::cli, "os:service-test"),
			keyjob("EC:prime256v1"), "long"));
	QVERIFY(own);
	QBuffer out;
	QVERIFY(out.open(QIODevice::WriteOnly));
	Passwd pass(text.toUtf8());
	QVERIFY(fails([&]() {
		own->writePKCS8(out, EVP_aes_256_cbc(), pass, true); }));
	QVERIFY(fails([&]() {
		own->writeKey(out, EVP_aes_256_cbc(), pass, true); }));
	QCOMPARE(out.data().size(), 0);
}

/* The password fits the MAC and the content still cannot be decrypted: the
 * reason is reported, not a wrong password. In the new and the old form */
void test_service_password_encoding::undecryptablePkcs12()
{
	for (const QByteArray &password : { cyrillicFile.toUtf8(),
					cyrillicFile.toLatin1() }) {
		EVP_PKEY *pkey = EVP_EC_gen("P-256");
		QVERIFY(pkey);
		PKCS12 *p12 = PKCS12_create("another", "x", pkey, nullptr, nullptr,
				0, 0, 0, -1, 0);
		EVP_PKEY_free(pkey);
		QVERIFY(p12);
		QCOMPARE(PKCS12_set_mac(p12, password.constData(), password.size(),
				nullptr, 0, 2048, EVP_sha256()), 1);
		QString name = dir.filePath("undecryptable.p12");
		BIO *b = BIO_new_file(name.toLocal8Bit().constData(), "wb");
		QVERIFY(b);
		QCOMPARE(i2d_PKCS12_bio(b, p12), 1);
		BIO_free(b);
		PKCS12_free(p12);

		pwdialog->expect(cyrillicFile.toUtf8());
		QString message;
		try {
			pki_pkcs12 read(name);
		} catch (errorEx &err) {
			message = err.getString();
		}
		QVERIFY2(message.contains("Unable to load the PKCS#12"),
			CCHAR(message));
	}
}

/* The limit of pass: counts characters as before, not the longer UTF-8 */
void test_service_password_encoding::lengthOfText()
{
	const int max = PwDialogHeadless::maxLength;
	QString text(max, QChar(0xfc));
	QCOMPARE(PwDialogHeadless::readSource("pass:" + text).size(), 2 * max);
	QVERIFY(fails([&]() {
		PwDialogHeadless::readSource("pass:x" + text); }));
}

void test_service_password_encoding::sourcesAgree_data()
{
	QTest::addColumn<QString>("password");
	QTest::newRow("ASCII") << "Plain-Pass 1";
	QTest::newRow("umlaut") << umlaut;
	QTest::newRow("cyrillic") << cyrillic;
	QTest::newRow("euro") << QString::fromUtf8("\u20ac100");
	QTest::newRow("emoji") << QString::fromUtf8("key\U0001f511");
}

void test_service_password_encoding::sourcesAgree()
{
	QFETCH(QString, password);
	const QByteArray utf8 = password.toUtf8();

	QCOMPARE(QByteArray(PwDialogHeadless::readSource("pass:" + password)),
		utf8);
	qputenv("BTD348_PASS", utf8);
	QCOMPARE(QByteArray(PwDialogHeadless::readSource("env:BTD348_PASS")),
		utf8);
	qunsetenv("BTD348_PASS");
	QFile f(dir.filePath("pass.txt"));
	QVERIFY(f.open(QIODevice::WriteOnly | QIODevice::Truncate));
	f.write(utf8 + "\n");
	f.close();
	QCOMPARE(QByteArray(PwDialogHeadless::readSource(
			"file:" + f.fileName())), utf8);
	QVERIFY(f.open(QIODevice::ReadOnly | QIODevice::Unbuffered));
	QCOMPARE(QByteArray(PwDialogHeadless::readSource(
			QString("fd:%1").arg(f.handle()))), utf8);
}

/* A PIN set by the old version cannot be tried in two forms */
void test_service_password_encoding::pinStaysLatin1()
{
	PwDialogHeadless h;
	h.setSource(pass_info::TokenPin, "pass:" + umlaut);
	h.setSource(pass_info::KeyPassword, "pass:" + umlaut);
	QCOMPARE(QByteArray(h.secret(pass_info::TokenPin)), umlaut.toLatin1());
	QCOMPARE(QByteArray(h.secret(pass_info::KeyPassword)), umlaut.toUtf8());
}

void test_service_password_encoding::legacyForm_data()
{
	QTest::addColumn<QByteArray>("given");
	QTest::addColumn<QByteArray>("legacy");
	QTest::newRow("empty") << QByteArray() << QByteArray();
	QTest::newRow("ASCII") << QByteArray("abc?") << QByteArray();
	QTest::newRow("umlaut") << QByteArray("a\xc3\xbc") << QByteArray("a\xfc");
	QTest::newRow("cyrillic") << QByteArray("\xd0\xbf-\xd0\xb0")
		<< QByteArray("?-?");
	QTest::newRow("two units") << QByteArray("\xf0\x9f\x94\x91")
		<< QByteArray("??");
	QTest::newRow("byte order mark") << QByteArray("\xef\xbb\xbfx")
		<< QByteArray("?x");
	QTest::newRow("NUL") << QByteArray("\xc3\xbc\0x", 4)
		<< QByteArray("\xfc\0x", 3);
	/* a file in Latin-1: no text in UTF-8, one form only */
	QTest::newRow("no UTF-8") << QByteArray("a\xfc") << QByteArray();
	QTest::newRow("cut off") << QByteArray("a\xc3") << QByteArray();
}

void test_service_password_encoding::legacyForm()
{
	QFETCH(QByteArray, given);
	QFETCH(QByteArray, legacy);
	QList<Passwd> forms = legacyPasswords(Passwd(given));
	QCOMPARE(forms.isEmpty(), legacy.isEmpty());
	if (!forms.isEmpty())
		QCOMPARE(QByteArray(forms.first()), legacy);
#ifndef Q_OS_WIN
	QVERIFY(forms.size() <= 1);
#endif
}

void test_service_password_encoding::oldDatabase_data()
{
	QTest::addColumn<QString>("dump");
	QTest::addColumn<QByteArray>("given");
	QTest::addColumn<QByteArray>("stored");
	QTest::addColumn<QByteArray>("keyPassword");
	QTest::addColumn<QByteArray>("next");
	QTest::newRow("umlaut") << "umlaut.sql" << umlaut.toUtf8()
		<< umlaut.toLatin1() << umlautKey.toUtf8() << umlaut.toUtf8();
	QTest::newRow("cyrillic") << "cyrillic.sql" << cyrillic.toUtf8()
		<< QByteArray("??????" "-????") << cyrillicKey.toUtf8()
		<< cyrillic.toUtf8();
	/* a password file in Latin-1 fitted before and still does */
	QTest::newRow("Latin-1 bytes") << "umlaut.sql" << umlaut.toLatin1()
		<< umlaut.toLatin1() << umlautKey.toLatin1() << umlaut.toUtf8();
}

/* The old database opens with its password, every private key and the audit
 * key can be used, and the next password change ends the old form */
void test_service_password_encoding::oldDatabase()
{
	QFETCH(QString, dump);
	QFETCH(QByteArray, given);
	QFETCH(QByteArray, stored);
	QFETCH(QByteArray, keyPassword);
	QFETCH(QByteArray, next);

	openOld(dump, given);
	if (QTest::currentTestFailed())
		return;
	/* the keys are encrypted with it */
	QCOMPARE(QByteArray(pki_evp::sessionPassword()), stored);
	QVERIFY(pki_evp::validateDatabasePassword(Passwd(given)));

	auto useKeys = [&]() {
		int own = 0, common = 0;
		for (pki_evp *k : Store.getAll<pki_evp>()) {
			bool ownPass = k->getOwnPass() == pki_key::ptPrivate;
			if (ownPass)
				pwdialog->expect(keyPassword);
			EVP_PKEY *pkey = k->decryptKey();
			QVERIFY(pkey && EVP_PKEY_eq(pkey, k->getPubKey()) == 1);
			EVP_PKEY_free(pkey);
			(ownPass ? own : common)++;
		}
		QCOMPARE(own, 1);
		QVERIFY(common >= 1);
	};
	auto signAudit = [&]() {
		QSqlQuery q("SELECT key_id FROM audit_keys WHERE retired=0");
		QVERIFY(q.first());
		QVERIFY(!AuditKey::sign(q.value(0).toString(), "data",
				AuditKey::password(false)).isEmpty());
	};
	try {
		useKeys();
		signAudit();
		/* a key made now belongs to the same password */
		QVERIFY(Database.model<db_key>()->newKey(
			ServiceContext(ServiceContext::cli, "os:service-test"),
			keyjob("EC:prime256v1"), "new-key"));
		useKeys();
		Database.model<db_key>()->changeDatabasePassword(Passwd(next));
		useKeys();
		signAudit();
	} catch (errorEx &err) {
		QFAIL(CCHAR(err.getString()));
	}
	QVERIFY(!QTest::currentTestFailed());
	QCOMPARE(QByteArray(pki_evp::sessionPassword()), next);
	QVERIFY2(!pki_evp::validateDatabasePassword(Passwd(stored)),
		"the old form still opens the database");
	Database.close();
	pwdialog->expect(next);
	Database.open(dbFile);
	QCOMPARE(QByteArray(pki_evp::sessionPassword()), next);
	try {
		useKeys();
	} catch (errorEx &err) {
		QFAIL(CCHAR(err.getString()));
	}
}

void test_service_password_encoding::oldPkcs12_data()
{
	QTest::addColumn<QString>("file");
	QTest::addColumn<QByteArray>("password");
	QTest::newRow("umlaut") << "umlaut.p12" << umlautFile.toUtf8();
	QTest::newRow("umlaut, PBMAC1") << "umlaut-pbmac1.p12"
		<< umlautFile.toUtf8();
	QTest::newRow("umlaut, Latin-1 bytes") << "umlaut.p12"
		<< umlautFile.toLatin1();
	QTest::newRow("cyrillic") << "cyrillic.p12" << cyrillicFile.toUtf8();
	QTest::newRow("cyrillic, PBMAC1") << "cyrillic-pbmac1.p12"
		<< cyrillicFile.toUtf8();
}

/* asked once: a second prompt fails the test */
void test_service_password_encoding::oldPkcs12()
{
	QFETCH(QString, file);
	QFETCH(QByteArray, password);
	pwdialog->expect(password);
	try {
		pki_pkcs12 p12(data(file));
		QVERIFY(p12.getKey() && p12.getCert());
	} catch (errorEx &err) {
		QFAIL(CCHAR(err.getString()));
	} catch (enum open_result r) {
		QFAIL(CCHAR(QString("not opened: %1").arg(r)));
	}
}

void test_service_password_encoding::oldKeyFiles_data()
{
	QTest::addColumn<QString>("format");
	QTest::addColumn<QByteArray>("stored");
	QTest::addColumn<QByteArray>("password");
	for (const QString &f : writers().keys()) {
		QTest::newRow(CCHAR(f + " umlaut")) << f << umlaut.toLatin1()
			<< umlaut.toUtf8();
		QTest::newRow(CCHAR(f + " cyrillic")) << f
			<< QByteArray("??????" "-????") << cyrillic.toUtf8();
		QTest::newRow(CCHAR(f + " UTF-8")) << f << cyrillic.toUtf8()
			<< cyrillic.toUtf8();
	}
}

void test_service_password_encoding::oldKeyFiles()
{
	QFETCH(QString, format);
	QFETCH(QByteArray, stored);
	QFETCH(QByteArray, password);

	EVP_PKEY *pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA",
						(size_t)2048);
	QVERIFY(pkey);
	BioByteArray b;
	QVERIFY2(writers()[format](b, pkey, stored) == 1,
		CCHAR(take_openssl_errors()));
	QString name = dir.filePath("old.key");
	QFile f(name);
	QVERIFY(f.open(QIODevice::WriteOnly | QIODevice::Truncate));
	f.write(b.byteArray());
	f.close();

	/* once as a file of any kind, for PEM once more by its header */
	for (int i = 0; i < (format.endsWith("PEM") ? 2 : 1); i++) {
		pki_evp key;
		pwdialog->expect(password);
		try {
			if (i)
				key.fromPEMbyteArray(b.byteArray(), name);
			else
				key.fload(name);
		} catch (errorEx &err) {
			QFAIL(CCHAR(err.getString()));
		} catch (enum open_result r) {
			QFAIL(CCHAR(QString("not read: %1").arg(r)));
		}
		QVERIFY(EVP_PKEY_eq(pkey, key.getPubKey()) == 1);
	}
	EVP_PKEY_free(pkey);

	/* and the files the old version exported */
	pki_evp exported;
	pwdialog->expect(umlautFile.toUtf8());
	exported.fload(data("umlaut.key"));
	pwdialog->expect(cyrillicFile.toUtf8());
	exported.fload(data("cyrillic.key"));
}

/* Both forms are wrong: reported as a wrong password */
void test_service_password_encoding::wrongFilePassword()
{
	for (const QString &file : QStringList({ "umlaut.key", "umlaut.p12",
				"umlaut-pbmac1.p12" })) {
		PasswordSourceScope scope(pass_info::ImportPassword,
				"pass:" + umlaut);
		bool rejected = false;
		try {
			if (file.endsWith("key")) {
				pki_evp key;
				key.fload(data(file));
			} else {
				pki_pkcs12 p12(data(file));
			}
		} catch (secretError &err) {
			rejected = err.why == secretError::rejected;
		} catch (errorEx &err) {
			QFAIL(CCHAR(file + ": " + err.getString()));
		}
		QVERIFY2(rejected, CCHAR(file));
	}
}

XCA_SERVICE_TEST_MAIN(test_service_password_encoding)
#include "test_service_password_encoding.moc"
