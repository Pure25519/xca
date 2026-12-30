/* vi: set sw=4 ts=4:
 *
 * The token paths of BTD-35 with a real token (BTD-126): a SoftHSM v2
 * token per run (test/SoftHsmToken.h), keys generated on it, a
 * certificate stored on it, renamed and deleted on the token, and the
 * failure of a wrong PIN. The result is read back from the token, the
 * database and the audit log. Without SOFTHSM2_MODULE every test skips
 * with the reason.
 *
 * The process maps exactly one libcrypto, libcrypto.so.4, also with the
 * module loaded (one-libcrypto, BTD-251), and no PIN shows in a message
 * or in the audit log.
 *
 * A key on the token is the software key only if the public key is equal
 * and the private key object is there; delete and rename never touch
 * another key (BTD-334).
 */

#include <functional>
#include <memory>

#include <QFile>
#include <QJsonObject>
#include <QSqlQuery>
#include <QTemporaryDir>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/dsa.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/x509v3.h>

#include "lib/audit.h"
#include "lib/db_key.h"
#include "lib/db_token.h"
#include "lib/db_x509.h"
#include "lib/digest.h"
#include "lib/exception.h"
#include "lib/issuer_state.h"
#include "lib/issuance.h"
#include "lib/pkcs11.h"
#include "lib/pk11_attribute.h"
#include "lib/pki_scard.h"
#include "lib/pki_x509.h"
#include "lib/pki_x509req.h"
#include "lib/db_x509req.h"
#include "lib/profile.h"
#include "lib/profile_store.h"
#include "lib/test_seams.h"

#include "test/SoftHsmToken.h"
#include "ServiceTestCase.h"

/* The token list of the Manage Tokens dialog, filled from the token */
class TokenObjects : public db_token
{
  public:
	void add(pki_base *pki)
	{
		rootItem->insert(pki);
	}
	~TokenObjects()
	{
		for (pki_base *pki : rootItem->getChildItems()) {
			rootItem->takeChild(pki);
			delete pki;
		}
	}
};

/* A token call that must succeed: its error is the test failure */
#define TRY(...) do { \
	try { __VA_ARGS__; } catch (errorEx &err) { \
		QFAIL(CCHAR("unexpected error: " + err.getString())); \
	} } while (0)

/* The error code of a service call, "" if it succeeded */
static QString codeOf(const std::function<void()> &call)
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

using PKey = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

static PKey newPKey(const char *type, const char *curve = nullptr)
{
	return PKey(curve ? EVP_PKEY_Q_keygen(nullptr, nullptr, type, curve) :
		EVP_PKEY_Q_keygen(nullptr, nullptr, type), &EVP_PKEY_free);
}

/* Another reference: the software key of the database is freed by the
 * replacement */
static PKey publicPart(pki_key *key)
{
	EVP_PKEY_up_ref(key->getPubKey());
	return PKey(key->getPubKey(), &EVP_PKEY_free);
}

/* A DER OCTET STRING of less than 128 bytes */
static QByteArray octetString(const QByteArray &content)
{
	return QByteArray(1, '\x04') + QByteArray(1, char(content.size())) +
		content;
}

class test_service_softhsm : public ServiceTestCase
{
	Q_OBJECT

	ServiceContext ctx{ ServiceContext::cli, "os:service-test" };
	SoftHsmToken token{};

	static db_key *keys()
	{
		return Database.model<db_key>();
	}
	static AuditEntry last()
	{
		return AuditLog::entries().last();
	}
	/* a key generated on the token */
	pki_key *tokenKey(const QString &name)
	{
		keyjob job("EC:prime256v1");
		job.slot = token.slot();
		TokenPinScope pin;
		try {
			return keys()->newKey(ctx, job, name);
		} catch (errorEx &err) {
			qWarning() << "key generation on the token failed:"
				<< err.getString();
			return nullptr;
		}
	}
	/* a self-signed certificate of key */
	static pki_x509 *selfSigned(const ServiceContext &ctx, pki_key *key,
				    const QString &name)
	{
		IssuanceSpec spec;
		spec.name = name;
		spec.subject.addEntryByNid(NID_commonName, name);
		spec.key = key;
		spec.notBefore = a1time(QDateTime::currentDateTimeUtc()
					.addDays(-1));
		spec.notAfter = a1time(QDateTime::currentDateTimeUtc()
					.addDays(30));
		spec.hashAlgo = digest(NID_sha256);
		spec.extensions.basicCA = ExtensionSpec::bc_not_ca;
		TokenPinScope pin;
		try {
			return Database.model<db_x509>()->newCert(ctx, spec);
		} catch (errorEx &err) {
			qWarning() << "issuing" << name << "with the token key:"
				<< err.getString();
			return nullptr;
		}
	}
	/* the object of class cls with label name, as the token list of the
	 * Manage Tokens dialog reads it */
	pki_base *fromToken(TokenObjects &list, unsigned long cls,
			    const QString &name)
	{
		try {
			return readFromToken(list, cls, name);
		} catch (errorEx &err) {
			qWarning() << "reading" << name << "from the token:"
				<< err.getString();
			return nullptr;
		}
	}
	pki_base *readFromToken(TokenObjects &list, unsigned long cls,
			    const QString &name)
	{
		TokenPinScope pin;
		pkcs11 p11;
		p11.startSession(token.slot());
		p11.tokenLogin(SoftHsmToken::label, false);
		pk11_attlist atts(pk11_attr_ulong(CKA_CLASS, cls));
		atts << pk11_attr_data(CKA_LABEL, name.toUtf8());
		QList<CK_OBJECT_HANDLE> found = p11.objectList(atts);
		if (found.size() != 1)
			return nullptr;
		pki_base *pki;
		if (cls == CKO_CERTIFICATE) {
			pki_x509 *c = new pki_x509(name);
			c->load_token(p11, found[0]);
			pki = c;
		} else {
			pki_scard *k = new pki_scard(name);
			k->load_token(p11, found[0]);
			pki = k;
		}
		p11.logout();
		list.setSlot(token.slot());
		list.add(pki);
		return pki;
	}

	/* The token without the objects of earlier tests */
	void emptyToken()
	{
		TokenPinScope pin;
		pkcs11 p11;
		p11.startSession(token.slot(), true);
		p11.tokenLogin(SoftHsmToken::label, false);
		pk11_attlist all;
		p11.deleteObjects(p11.objectList(all));
		p11.logout();
	}

	/* What putKey() leaves out or changes: barePoint is CKA_EC_POINT
	 * without the DER OCTET STRING, everyUse is
	 * CKA_ALWAYS_AUTHENTICATE */
	enum { noPrivate = 1, noPublic = 2, barePoint = 4, noSign = 8,
	       everyUse = 16 };

	/* The objects of pk (P-256, Ed25519, or the public object of an RSA
	 * key) made with PKCS#11 directly, so that the state of the token
	 * does not depend on store_token(). id is CKA_ID, none if empty */
	void putKey(EVP_PKEY *pk, const QByteArray &label, const QByteArray &id,
		    int how = 0)
	{
		/* OIDs 1.2.840.10045.3.1.7 and 1.3.101.112 */
		const QByteArray p256("\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07", 10);
		const QByteArray ed25519("\x06\x03\x2b\x65\x70", 5);
		int type = EVP_PKEY_get_id(pk);
		bool withPrivate = !(how & noPrivate);
		unsigned char buf[80];
		size_t len = 0;
		QByteArray point, secret;

		if (type == EVP_PKEY_ED25519) {
			len = sizeof buf;
			EVP_PKEY_get_raw_public_key(pk, buf, &len);
			point = QByteArray((const char *)buf, int(len));
			len = sizeof buf;
			if (withPrivate && EVP_PKEY_get_raw_private_key(pk, buf,
					&len) == 1)
				secret = QByteArray((const char *)buf, int(len));
		} else if (type == EVP_PKEY_EC) {
			EVP_PKEY_get_octet_string_param(pk, OSSL_PKEY_PARAM_PUB_KEY,
				buf, sizeof buf, &len);
			point = QByteArray((const char *)buf, int(len));
			BIGNUM *d = nullptr;
			if (withPrivate && EVP_PKEY_get_bn_param(pk,
					OSSL_PKEY_PARAM_PRIV_KEY, &d) == 1) {
				BN_bn2binpad(d, buf, 32);
				secret = QByteArray((const char *)buf, 32);
				BN_clear_free(d);
			}
		}

		TokenPinScope pin;
		pkcs11 p11;
		p11.startSession(token.slot(), true);
		p11.tokenLogin(SoftHsmToken::label, false);

		pk11_attlist pub(pk11_attr_ulong(CKA_CLASS, CKO_PUBLIC_KEY));
		pub << pk11_attr_bool(CKA_TOKEN, true) <<
			pk11_attr_bool(CKA_PRIVATE, false) <<
			pk11_attr_data(CKA_LABEL, label);
		if (!id.isEmpty())
			pub << pk11_attr_data(CKA_ID, id);
		if (type == EVP_PKEY_RSA) {
			BIGNUM *n = nullptr, *e = nullptr;
			EVP_PKEY_get_bn_param(pk, OSSL_PKEY_PARAM_RSA_N, &n);
			EVP_PKEY_get_bn_param(pk, OSSL_PKEY_PARAM_RSA_E, &e);
			pub << pk11_attr_ulong(CKA_KEY_TYPE, CKK_RSA) <<
				pk11_attr_data(CKA_MODULUS, n) <<
				pk11_attr_data(CKA_PUBLIC_EXPONENT, e);
		} else {
			bool ed = type == EVP_PKEY_ED25519;
			pub << pk11_attr_ulong(CKA_KEY_TYPE,
					ed ? CKK_EC_EDWARDS : CKK_EC) <<
				pk11_attr_data(CKA_EC_PARAMS, ed ? ed25519 : p256) <<
				pk11_attr_data(CKA_EC_POINT,
					how & barePoint ? point : octetString(point));
		}
		if (!(how & noPublic))
			p11.createObject(pub);

		if (withPrivate) {
			bool ed = type == EVP_PKEY_ED25519;
			pk11_attlist priv(pk11_attr_ulong(CKA_CLASS,
							CKO_PRIVATE_KEY));
			priv << pk11_attr_ulong(CKA_KEY_TYPE,
					ed ? CKK_EC_EDWARDS : CKK_EC) <<
				pk11_attr_bool(CKA_TOKEN, true) <<
				pk11_attr_bool(CKA_PRIVATE, true) <<
				pk11_attr_bool(CKA_SIGN, !(how & noSign)) <<
				pk11_attr_data(CKA_LABEL, label) <<
				pk11_attr_data(CKA_EC_PARAMS, ed ? ed25519 : p256) <<
				pk11_attr_data(CKA_VALUE, secret);
			if (!id.isEmpty())
				priv << pk11_attr_data(CKA_ID, id);
			if (how & everyUse)
				priv << pk11_attr_bool(
					CKA_ALWAYS_AUTHENTICATE, true);
			p11.createObject(priv);
		}
		p11.logout();
	}

	/* The private key object with this label signs, and the signature
	 * verifies with the public key pub (P-256) */
	bool signsOnToken(EVP_PKEY *pub, const QString &label)
	{
		TokenPinScope pin;
		pkcs11 p11;
		p11.startSession(token.slot());
		p11.tokenLogin(SoftHsmToken::label, false);
		pk11_attlist atts(pk11_attr_ulong(CKA_CLASS, CKO_PRIVATE_KEY));
		atts << pk11_attr_data(CKA_LABEL, label.toUtf8());
		QList<CK_OBJECT_HANDLE> found = p11.objectList(atts);
		if (found.size() != 1)
			return false;
		/* selects the object for encrypt(), which signs */
		EVP_PKEY_free(p11.getPrivateKey(pub, found[0]));
		unsigned char hash[32] = { 3, 3, 4 }, raw[64];
		if (p11.encrypt(sizeof hash, hash, raw, sizeof raw, CKM_ECDSA) !=
				int(sizeof raw))
			return false;
		ECDSA_SIG *sig = ECDSA_SIG_new();
		ECDSA_SIG_set0(sig, BN_bin2bn(raw, 32, nullptr),
			BN_bin2bn(raw + 32, 32, nullptr));
		unsigned char *der = nullptr;
		int derLen = i2d_ECDSA_SIG(sig, &der);
		ECDSA_SIG_free(sig);
		EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pub, nullptr);
		bool ok = EVP_PKEY_verify_init(ctx) == 1 &&
			EVP_PKEY_verify(ctx, der, derLen, hash, sizeof hash) == 1;
		EVP_PKEY_CTX_free(ctx);
		OPENSSL_free(der);
		return ok;
	}

	/* Store on Security token with the replacement confirmed, as
	 * KeyTreeView::toToken() does it: "" if the key was replaced */
	QString moveToToken(pki_key *key)
	{
		pki_scard *card = new pki_scard(key->getIntName());
		try {
			{
				TokenPinScope pin;
				card->store_token(token.slot(), key);
			}
			card->pkiSource = key->pkiSource;
			keys()->replaceWithToken(ctx, key, card);
		} catch (errorEx &err) {
			delete card;
			return err.getString();
		}
		return QString();
	}

	static bool hasPublicKey(pki_key *key, EVP_PKEY *pub)
	{
		return key && EVP_PKEY_eq(key->getPubKey(), pub) == 1;
	}

  private slots:
	void initTestCase();
	void init();
	void cleanup();
	void cleanupTestCase();

	void oneLibcryptoWithModule();
	void storeRsaKeyOnToken();
	void storeEcKeyOnToken();
	void loadEd25519KeyFromToken();
	void ecKeyWithBrokenParamsIsTokenError();
	void ecKeyWithoutParams();
	void ecParamsUnreadable();
	void generateOnToken();
	void renameKeyOnToken();
	void renameCertificateOnToken();
	void deleteKeyOnToken();
	void deleteCertificateOnToken();
	void profileWithTokenCa();
	void wrongPinIsTokenError();
	void secondKeyOfCurveGetsOwnObject();
	void otherCurveGetsOwnObject();
	void sameKeyAgainIsAlreadyThere();
	void publicKeyAloneIsNotTheKey_data();
	void publicKeyAloneIsNotTheKey();
	void dsaKeysSharingParameters();
	void foreignEd25519KeyIsNotThisKey_data();
	void foreignEd25519KeyIsNotThisKey();
	void ownEd25519KeyIsAlreadyThere_data();
	void ownEd25519KeyIsAlreadyThere();
	void deleteUnderSharedIdRemovesOnlyThisKey_data();
	void deleteUnderSharedIdRemovesOnlyThisKey();
	void deleteFromKeyListRemovesOnlyThisKey_data();
	void deleteFromKeyListRemovesOnlyThisKey();
	void deleteRemovesOnlyThisKey();
	void renameUnderSharedIdRenamesOnlyThisKey_data();
	void renameUnderSharedIdRenamesOnlyThisKey();
	void failedPrivateStoreLeavesNothing_data();
	void failedPrivateStoreLeavesNothing();
	void anotherPrivateKeyIsNotThisKey_data();
	void anotherPrivateKeyIsNotThisKey();
	void renameNeverTouchesAnotherPrivateKey_data();
	void renameNeverTouchesAnotherPrivateKey();
	void deleteNeverTouchesAnotherPrivateKey_data();
	void deleteNeverTouchesAnotherPrivateKey();
	void unsignableKeyIsNoProof();
	void unidentifiableKeyIsNotDeleted();
	void occupiedSlotIsRefused();
	void occupiedSlotIsNotGeneratedInto();
	void everyUseKeyIsProven();
};

void test_service_softhsm::initTestCase()
{
	ServiceTestCase::initTestCase();
	SoftHsmToken::watchMessages();
	SOFTHSM_SET_UP(token);
}

void test_service_softhsm::init()
{
	ServiceTestCase::init();
	QVERIFY(token.load());
}

/* No PIN in the audit log of this test */
void test_service_softhsm::cleanup()
{
	TestSeams::failTokenSignatures(false);
	QSqlQuery q("SELECT params FROM audit_log");
	while (q.next()) {
		QString params = q.value(0).toString();
		QVERIFY2(!params.contains(QString::fromLatin1(token.pinValue())) &&
			 !params.contains(QString::fromLatin1(
				token.soPinValue())), "a PIN in the audit log");
	}
	ServiceTestCase::cleanup();
}

/* No PIN in any message of the run */
void test_service_softhsm::cleanupTestCase()
{
	QStringList leaks = token.messagesWithPin();
	ServiceTestCase::cleanupTestCase();
	QVERIFY2(leaks.isEmpty(), CCHAR(leaks.join("; ")));
}

/* The module is built against the OpenSSL 4 of XCA: still exactly one
 * libcrypto in the process (BTD-251) */
void test_service_softhsm::oneLibcryptoWithModule()
{
	QVERIFY(pkcs11::libraries.loaded());
	QString more = SoftHsmToken::oneLibcrypto();
	QVERIFY2(more.isEmpty(), CCHAR(more));
}

/* A software key stored on the token and read back as the token key
 * (pki_scard::store_token(), load_token(); the action Store on Security
 * token): the public key read from the token is the software key's.
 * Found with the SoftHSM token (BTD-126), all from upstream be0d7e3a:
 * 1. load_pubkey() built RSA, DSA and EC keys only when it already had
 *    one, so the token key was empty (encoding_failed);
 * 2. it passed the PKCS#11 key type where an EVP_PKEY type belongs
 *    (EVP_PKEY_CTX_new_id() NULL, std::bad_alloc);
 * 3. it took the DER OCTET STRING of CKA_EC_POINT as the point;
 * 4. store_token() read the parameters of the empty key of the new
 *    pki_scard instead of the key to store;
 * 5. it stored the curve's generator as the EC public point.
 * storeRsaKeyOnToken fails through 1, 2 and 4, storeEcKeyOnToken through
 * 1, 3, 4 and 5. */
void test_service_softhsm::storeRsaKeyOnToken()
{
	pki_key *soft = keys()->newKey(ctx, keyjob("RSA:2048"), "BTD-126 rsa");
	QVERIFY(soft);
	pki_scard card("BTD-126 rsa");
	{
		TokenPinScope pin;
		/* the store of Store on Security token: LeakSanitizer
		 * reports a decrypted key that is not freed (BTD-307) */
		TRY(card.store_token(token.slot(), soft));
	}
	QVERIFY(token.labels(CKO_PUBLIC_KEY).contains("BTD-126 rsa"));
	QCOMPARE(EVP_PKEY_get_id(card.getPubKey()), EVP_PKEY_RSA);
	QCOMPARE(EVP_PKEY_eq(card.getPubKey(), soft->getPubKey()), 1);
}

void test_service_softhsm::storeEcKeyOnToken()
{
	pki_key *soft = keys()->newKey(ctx, keyjob("EC:prime256v1"),
				       "BTD-126 ec");
	QVERIFY(soft);
	pki_scard card("BTD-126 ec");
	{
		TokenPinScope pin;
		TRY(card.store_token(token.slot(), soft));
	}
	QVERIFY(token.labels(CKO_PUBLIC_KEY).contains("BTD-126 ec"));
	QCOMPARE(EVP_PKEY_get_id(card.getPubKey()), EVP_PKEY_EC);
	QCOMPARE(EVP_PKEY_eq(card.getPubKey(), soft->getPubKey()), 1);
}

/* An Ed25519 public key on the token read as the token key: XCA cannot
 * generate or store one there (no mechanism), so the object is created
 * with PKCS#11 directly (CKA_EC_POINT as DER OCTET STRING, PKCS#11 3.0).
 * BTD-292 (ticket-writer's note): the inverted condition of load_pubkey()
 * passed the key built by the EdDSA branch on to fromParamData() with
 * CKK_EC_EDWARDS, whose EVP_PKEY_CTX_new_id() gave NULL: std::bad_alloc. */
void test_service_softhsm::loadEd25519KeyFromToken()
{
	EVP_PKEY *soft = EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519");
	QVERIFY(soft);
	unsigned char raw[32];
	size_t rawLen = sizeof raw;
	QVERIFY(EVP_PKEY_get_raw_public_key(soft, raw, &rawLen) == 1);
	ASN1_OCTET_STRING *os = ASN1_OCTET_STRING_new();
	ASN1_STRING_set1_data(os, raw, rawLen);
	unsigned char *der = nullptr;
	int derLen = i2d_ASN1_OCTET_STRING(os, &der);
	ASN1_OCTET_STRING_free(os);
	QByteArray point((const char *)der, derLen);
	OPENSSL_free(der);
	/* the OID 1.3.101.112 (id-Ed25519) */
	const unsigned char ed25519Oid[] = { 0x06, 0x03, 0x2b, 0x65, 0x70 };

	TokenPinScope pin;
	pki_scard card("BTD-292 ed25519");
	TRY({
		pkcs11 p11;
		p11.startSession(token.slot(), true);
		p11.tokenLogin(SoftHsmToken::label, false);
		pk11_attlist atts(pk11_attr_ulong(CKA_CLASS, CKO_PUBLIC_KEY));
		atts << pk11_attr_ulong(CKA_KEY_TYPE, CKK_EC_EDWARDS) <<
			pk11_attr_bool(CKA_TOKEN, true) <<
			pk11_attr_data(CKA_LABEL, QByteArray("BTD-292 ed25519")) <<
			pk11_attr_data(CKA_EC_PARAMS, QByteArray(
				(const char *)ed25519Oid, sizeof ed25519Oid)) <<
			pk11_attr_data(CKA_EC_POINT, point);
		CK_OBJECT_HANDLE h = p11.createObject(atts);
		card.load_token(p11, h);
		p11.logout();
	});
	QCOMPARE(EVP_PKEY_get_id(card.getPubKey()), EVP_PKEY_ED25519);
	QCOMPARE(EVP_PKEY_eq(card.getPubKey(), soft), 1);
	EVP_PKEY_free(soft);
}

/* A key generated on the token: on the token, in the database as a
 * token key, audited */
void test_service_softhsm::generateOnToken()
{
	pki_key *key = tokenKey("BTD-126 generated");
	QVERIFY(key);
	QVERIFY(key->isToken());
	QVERIFY(token.labels(CKO_PRIVATE_KEY).contains("BTD-126 generated"));
	AuditEntry e = last();
	QCOMPARE(e.action, QString("key.generate"));
	QCOMPARE(e.result, QString("success"));
}

/* object.rename with on_token: the label on the token and the name in
 * the database */
void test_service_softhsm::renameKeyOnToken()
{
	pki_key *key = tokenKey("BTD-126 key");
	QVERIFY(key);
	TokenObjects list;
	pki_base *card = fromToken(list, CKO_PUBLIC_KEY, "BTD-126 key");
	QVERIFY(card);
	{
		TokenPinScope pin;
		TRY(list.rename(ctx, card, "BTD-126 renamed"));
	}
	QVERIFY(token.labels(CKO_PRIVATE_KEY).contains("BTD-126 renamed"));
	QVERIFY(token.labels(CKO_PUBLIC_KEY).contains("BTD-126 renamed"));
	QVERIFY(!token.labels(CKO_PRIVATE_KEY).contains("BTD-126 key"));
	/* the database keeps the item name and stores the label of the
	 * token object (tokens.slot_label) */
	pki_scard *dbKey = dynamic_cast<pki_scard *>(key);
	QVERIFY(dbKey);
	QCOMPARE(dbKey->getLabel(), QString("BTD-126 renamed"));
	QCOMPARE(QSqlQuery(QString("SELECT slot_label FROM tokens WHERE item=%1")
		.arg(key->getSqlItemId().toString())).next(), true);
	AuditEntry e = last();
	QCOMPARE(e.action, QString("object.rename"));
	QCOMPARE(e.result, QString("success"));
	QCOMPARE(e.params.value("on_token").toBool(), true);
	QCOMPARE(e.params.value("name").toString(), QString("BTD-126 renamed"));
	QCOMPARE(e.params.value("old_name").toString(), QString("BTD-126 key"));
}

void test_service_softhsm::renameCertificateOnToken()
{
	/* signed by a software key: signing with a token key is the work of
	 * the PKCS#11 provider (BTD-17) */
	pki_key *key = keys()->newKey(ctx, keyjob("EC:prime256v1"), "BTD-126 cert key");
	QVERIFY(key);
	pki_x509 *cert = selfSigned(ctx, key, "BTD-126 cert");
	QVERIFY(cert);
	pwdialog->delegateTo(new TokenChooser());
	{
		TokenPinScope pin;
		TRY(cert->store_token(true));
	}
	QVERIFY(token.labels(CKO_CERTIFICATE).contains("BTD-126 cert"));
	TokenObjects list;
	pki_base *onToken = fromToken(list, CKO_CERTIFICATE, "BTD-126 cert");
	QVERIFY(onToken);
	{
		TokenPinScope pin;
		TRY(list.rename(ctx, onToken, "BTD-126 cert renamed"));
	}
	QVERIFY(token.labels(CKO_CERTIFICATE).contains("BTD-126 cert renamed"));
	AuditEntry e = last();
	QCOMPARE(e.action, QString("object.rename"));
	QCOMPARE(e.result, QString("success"));
	QCOMPARE(e.params.value("on_token").toBool(), true);
}

/* Delete from token (the import dialog): the object is gone from the
 * token, the database keeps its key, one object.delete with on_token */
void test_service_softhsm::deleteKeyOnToken()
{
	pki_key *key = tokenKey("BTD-126 doomed");
	QVERIFY(key);
	TokenObjects list;
	pki_base *card = fromToken(list, CKO_PUBLIC_KEY, "BTD-126 doomed");
	QVERIFY(card);
	warning->expectQuestion(true);
	{
		TokenPinScope pin;
		slotid slot = token.slot();
		TRY(db_token::deleteOnToken(ctx, card, &slot));
	}
	QVERIFY(!token.labels(CKO_PRIVATE_KEY).contains("BTD-126 doomed"));
	QVERIFY(!token.labels(CKO_PUBLIC_KEY).contains("BTD-126 doomed"));
	QVERIFY(keys()->isStored(key));
	AuditEntry e = last();
	QCOMPARE(e.action, QString("object.delete"));
	QCOMPARE(e.result, QString("success"));
	QCOMPARE(e.params.value("on_token").toBool(), true);
}

void test_service_softhsm::deleteCertificateOnToken()
{
	/* signed by a software key: signing with a token key is the work of
	 * the PKCS#11 provider (BTD-17) */
	pki_key *key = keys()->newKey(ctx, keyjob("EC:prime256v1"), "BTD-126 cert key 2");
	QVERIFY(key);
	pki_x509 *cert = selfSigned(ctx, key, "BTD-126 cert 2");
	QVERIFY(cert);
	pwdialog->delegateTo(new TokenChooser());
	{
		TokenPinScope pin;
		TRY(cert->store_token(true));
	}
	TokenObjects list;
	pki_base *onToken = fromToken(list, CKO_CERTIFICATE, "BTD-126 cert 2");
	QVERIFY(onToken);
	warning->expectQuestion(true);
	{
		TokenPinScope pin;
		slotid slot = token.slot();
		TRY(db_token::deleteOnToken(ctx, onToken, &slot));
	}
	QVERIFY(!token.labels(CKO_CERTIFICATE).contains("BTD-126 cert 2"));
	AuditEntry e = last();
	QCOMPARE(e.action, QString("object.delete"));
	QCOMPARE(e.params.value("on_token").toBool(), true);
}

/* The CA key on the token, issuing under a stored profile (BTD-353): a wrong
 * PIN is found before anything is written, and every failure is one entry
 * that names the profile and the CA. The signature itself needs the PKCS#11
 * provider: until BTD-17 the right PIN ends in signing_failed. */
void test_service_softhsm::profileWithTokenCa()
{
	emptyToken();
	pki_key *key = keys()->newKey(ctx, keyjob("EC:prime256v1"), "BTD-353 CA");
	QVERIFY(key);
	IssuanceSpec s;
	s.name = "BTD-353 CA";
	s.subject.addEntryByNid(NID_commonName, s.name);
	s.key = key;
	s.notBefore = a1time(QDateTime::currentDateTimeUtc().addDays(-1));
	s.notAfter = a1time(QDateTime::currentDateTimeUtc().addDays(1000));
	s.hashAlgo = digest(NID_sha256);
	s.extensions.basicCA = ExtensionSpec::bc_ca;
	s.extensions.basicCritical = true;
	s.extensions.subjectKeyId = true;
	s.extensions.keyUsage << "keyCertSign" << "cRLSign";
	s.extensions.keyUsageCritical = true;
	pki_x509 *ca = nullptr;
	TRY(ca = Database.model<db_x509>()->newCert(ctx, s));
	QVERIFY(ca);
	QCOMPARE(moveToToken(key), QString());
	QVERIFY(ca->getRefKey() && ca->getRefKey()->isToken());
	QCOMPARE(IssuerState::signingObstacle(ca), QString("key_on_token"));
	ProfileStore::importFile(ctx, "profile",
		SERVICE_TEST_DATA "/profiles/tls-server-web.json");
	ProfileStore::assign(ctx, ca, "profile", "tls-server-web");

	PKey device = newPKey("EC", "P-256");
	X509_REQ *r = X509_REQ_new();
	X509_REQ_set_version(r, X509_REQ_VERSION_1);
	X509_NAME *n = X509_NAME_new();
	X509_NAME_add_entry_by_NID(n, NID_commonName, MBSTRING_UTF8,
		(const unsigned char *)"plc10.example", -1, -1, 0);
	X509_REQ_set_subject_name(r, n);
	X509_NAME_free(n);
	X509_REQ_set_pubkey(r, device.get());
	STACK_OF(X509_EXTENSION) *exts = sk_X509_EXTENSION_new_null();
	sk_X509_EXTENSION_push(exts, X509V3_EXT_conf_nid(nullptr, nullptr,
		NID_subject_alt_name, "DNS:plc10.example"));
	X509_REQ_add_extensions(r, exts);
	sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
	X509_REQ_sign(r, device.get(), EVP_sha256());
	unsigned char *der = nullptr;
	int len = i2d_X509_REQ(r, &der);
	X509_REQ_free(r);
	QTemporaryDir tmp;
	QFile f(tmp.filePath("plc10.csr"));
	QVERIFY(len > 0 && f.open(QIODevice::WriteOnly) &&
		f.write((const char *)der, len) == len);
	f.close();
	OPENSSL_free(der);
	pki_x509req *req = new pki_x509req("plc10");
	TRY(req->fload(f.fileName()));
	req = dynamic_cast<pki_x509req *>(
			Database.model<db_x509req>()->insert(req));
	QVERIFY(req);

	auto issue = [&]() { ProfileStore::issue(ctx, ca, "tls-server-web",
				req, nullptr, Registration()); };
	for (bool wrong : { true, false }) {
		TokenPinScope pin(wrong ? SoftHsmToken::wrongPinSource :
					SoftHsmToken::pinSource);
		int before = AuditLog::entries().size();
		QString code = codeOf(issue);
		QVERIFY2(wrong ? code.contains("CKR_PIN_INCORRECT") :
				code == "signing_failed", CCHAR(code));
		QCOMPARE(AuditLog::entries().size(), before + 1);
		AuditEntry e = last();
		QCOMPARE(e.action, QString("certificate.issue"));
		QCOMPARE(e.result, QString("failure"));
		QCOMPARE(e.errorCode, QString(wrong ? "internal_error" :
						"signing_failed"));
		QCOMPARE(e.params["profile"].toString(),
			QString("tls-server-web"));
		QCOMPARE(e.params["ca_id"].toLongLong(),
			ca->getSqlItemId().toLongLong());
	}
}

/* A wrong PIN: token_error, the label and the name stay, and the
 * failure is audited */
void test_service_softhsm::wrongPinIsTokenError()
{
	pki_key *key = tokenKey("BTD-126 kept");
	QVERIFY(key);
	TokenObjects list;
	pki_base *card = fromToken(list, CKO_PUBLIC_KEY, "BTD-126 kept");
	QVERIFY(card);
	QString code;
	try {
		TokenPinScope pin(SoftHsmToken::wrongPinSource);
		list.rename(ctx, card, "BTD-126 never");
	} catch (serviceError &err) {
		code = err.code;
	} catch (errorEx &err) {
		code = "untyped: " + err.getString();
	}
	QCOMPARE(code, QString("token_error"));
	QVERIFY(token.labels(CKO_PRIVATE_KEY).contains("BTD-126 kept"));
	QCOMPARE(dynamic_cast<pki_scard *>(key)->getLabel(),
		 QString("BTD-126 kept"));
	AuditEntry e = last();
	QCOMPARE(e.action, QString("object.rename"));
	QCOMPARE(e.result, QString("failure"));
	QCOMPARE(e.errorCode, QString("token_error"));
	QCOMPARE(e.params.value("on_token").toBool(), true);
}

/* An EC public key object on the token, made with PKCS#11 directly;
 * params is CKA_EC_PARAMS, left out if null (BTD-309). Returns the error
 * code of loading it as a token key, "created: <error>" if the token
 * refuses the object, or "" if it loads. */
static QString loadEcObject(SoftHsmToken &token, const QByteArray &params,
		bool withParams, QJsonObject *details = nullptr)
{
	EVP_PKEY *soft = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
	unsigned char *buf = nullptr;
	size_t len = EVP_PKEY_get1_encoded_public_key(soft, &buf);
	QByteArray der = QByteArray(1, '\x04') + QByteArray(1, char(len)) +
		QByteArray((const char *)buf, int(len));
	OPENSSL_free(buf);
	EVP_PKEY_free(soft);

	TokenPinScope pin;
	pki_scard card("BTD-309 ec");
	pkcs11 p11;
	p11.startSession(token.slot(), true);
	p11.tokenLogin(SoftHsmToken::label, false);
	pk11_attlist atts(pk11_attr_ulong(CKA_CLASS, CKO_PUBLIC_KEY));
	atts << pk11_attr_ulong(CKA_KEY_TYPE, CKK_EC) <<
		pk11_attr_bool(CKA_TOKEN, false) <<
		pk11_attr_data(CKA_LABEL, QByteArray("BTD-309 ec")) <<
		pk11_attr_data(CKA_EC_POINT, der);
	if (withParams)
		atts << pk11_attr_data(CKA_EC_PARAMS, params);
	CK_OBJECT_HANDLE h;
	try {
		h = p11.createObject(atts);
	} catch (errorEx &err) {
		p11.logout();
		return "created: " + err.getString();
	}
	QString code;
	try {
		card.load_token(p11, h);
	} catch (serviceError &err) {
		code = err.code;
		if (details)
			*details = err.details;
	} catch (errorEx &err) {
		code = "untyped: " + err.getString();
	}
	p11.logout();
	return code;
}

/* Garbage in CKA_EC_PARAMS: a typed error, no EC_GROUP_* call with a NULL
 * group; under ASan no finding (BTD-309) */
void test_service_softhsm::ecKeyWithBrokenParamsIsTokenError()
{
	QCOMPARE(loadEcObject(token, QByteArray("\x30\x03\x01\x02\x03", 5),
		true), QString("token_error"));
}

/* No CKA_EC_PARAMS at all: SoftHSM refuses to create such an object
 * (CKR_TEMPLATE_INCOMPLETE), asserted here (BTD-316); a token that has
 * one, whose CKA_EC_PARAMS cannot be read, is ecParamsUnreadable */
void test_service_softhsm::ecKeyWithoutParams()
{
	QString result = loadEcObject(token, QByteArray(), false);
	QVERIFY2(result.startsWith("created: ") &&
		result.contains("CKR_TEMPLATE_INCOMPLETE"), CCHAR(result));
}

/* CKA_EC_PARAMS that cannot be read (test seam, as a token without it):
 * token_error with the cause as a structured member, the PKCS#11
 * function and return value (BTD-316) */
void test_service_softhsm::ecParamsUnreadable()
{
	/* OID 1.2.840.10045.3.1.7 (prime256v1) */
	const char p256[] = "\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07";
	QJsonObject details;
	TestSeams::failNextEcParamsRead(CKR_ATTRIBUTE_TYPE_INVALID);
	QCOMPARE(loadEcObject(token, QByteArray(p256, 10), true, &details),
		QString("token_error"));
	TestSeams::failNextEcParamsRead(0);
	QJsonObject cause = details["cause"].toObject();
	QCOMPARE(cause["pkcs11_rv"].toString(),
		QString("CKR_ATTRIBUTE_TYPE_INVALID"));
	QCOMPARE(cause["pkcs11_function"].toString(),
		QString("C_GetAttributeValue(data)"));
}

/* Two P-256 keys moved to one token: each gets its own objects, both sign,
 * each certificate keeps its own key. BTD-334: the search by curve alone
 * took the first key for the second and the replacement destroyed it */
void test_service_softhsm::secondKeyOfCurveGetsOwnObject()
{
	emptyToken();
	pki_key *a = keys()->newKey(ctx, keyjob("EC:prime256v1"), "BTD-334 a");
	pki_key *b = keys()->newKey(ctx, keyjob("EC:prime256v1"), "BTD-334 b");
	QVERIFY(a && b);
	pki_x509 *certA = selfSigned(ctx, a, "BTD-334 cert a");
	pki_x509 *certB = selfSigned(ctx, b, "BTD-334 cert b");
	QVERIFY(certA && certB);
	PKey pubA = publicPart(a), pubB = publicPart(b);

	QCOMPARE(moveToToken(a), QString());
	QCOMPARE(moveToToken(b), QString());

	QCOMPARE(token.labels(CKO_PRIVATE_KEY),
		 QStringList({ "BTD-334 a", "BTD-334 b" }));
	QCOMPARE(token.labels(CKO_PUBLIC_KEY),
		 QStringList({ "BTD-334 a", "BTD-334 b" }));
	QVERIFY(signsOnToken(pubA.get(), "BTD-334 a"));
	QVERIFY(signsOnToken(pubB.get(), "BTD-334 b"));
	QVERIFY(hasPublicKey(certA->getRefKey(), pubA.get()));
	QVERIFY(hasPublicKey(certB->getRefKey(), pubB.get()));
}

void test_service_softhsm::otherCurveGetsOwnObject()
{
	emptyToken();
	pki_key *a = keys()->newKey(ctx, keyjob("EC:prime256v1"), "BTD-334 p256");
	pki_key *b = keys()->newKey(ctx, keyjob("EC:secp384r1"), "BTD-334 p384");
	QVERIFY(a && b);
	PKey pubB = publicPart(b);
	QCOMPARE(moveToToken(a), QString());
	QCOMPARE(moveToToken(b), QString());
	QCOMPARE(token.labels(CKO_PRIVATE_KEY),
		 QStringList({ "BTD-334 p256", "BTD-334 p384" }));
}

/* The same key again is reported as already on the token, and nothing is
 * added */
void test_service_softhsm::sameKeyAgainIsAlreadyThere()
{
	emptyToken();
	pki_key *soft = keys()->newKey(ctx, keyjob("EC:prime256v1"),
				       "BTD-334 again");
	QVERIFY(soft);
	pki_scard first("BTD-334 again"), second("BTD-334 again");
	{
		TokenPinScope pin;
		TRY(first.store_token(token.slot(), soft));
	}
	warning->expectMessage("already on the token");
	{
		TokenPinScope pin;
		TRY(second.store_token(token.slot(), soft));
	}
	QCOMPARE(EVP_PKEY_eq(second.getPubKey(), soft->getPubKey()), 1);
	QCOMPARE(token.labels(CKO_PRIVATE_KEY), QStringList({ "BTD-334 again" }));
	QCOMPARE(token.labels(CKO_PUBLIC_KEY), QStringList({ "BTD-334 again" }));
}

void test_service_softhsm::publicKeyAloneIsNotTheKey_data()
{
	QTest::addColumn<QString>("type");
	QTest::newRow("EC") << "EC:prime256v1";
	QTest::newRow("RSA") << "RSA:2048";
}

/* A public key object without its private key (an import, or a store
 * that failed half way) is no proof that the key is on the token */
void test_service_softhsm::publicKeyAloneIsNotTheKey()
{
	QFETCH(QString, type);
	emptyToken();
	pki_key *soft = keys()->newKey(ctx, keyjob(type), "BTD-334 half");
	QVERIFY(soft);
	putKey(soft->getPubKey(), "BTD-334 half", QByteArray("\x01", 1), noPrivate);

	pki_scard card("BTD-334 half");
	{
		TokenPinScope pin;
		TRY(card.store_token(token.slot(), soft));
	}
	QCOMPARE(EVP_PKEY_eq(card.getPubKey(), soft->getPubKey()), 1);
	QCOMPARE(token.labels(CKO_PRIVATE_KEY), QStringList({ "BTD-334 half" }));
}

/* Two DSA keys of the same domain parameters differ only in the value */
void test_service_softhsm::dsaKeysSharingParameters()
{
	emptyToken();
	EVP_PKEY_CTX *gen = EVP_PKEY_CTX_new_from_name(nullptr, "DSA", nullptr);
	EVP_PKEY *params = nullptr;
	QVERIFY(EVP_PKEY_paramgen_init(gen) == 1);
	QVERIFY(EVP_PKEY_CTX_set_dsa_paramgen_bits(gen, 2048) > 0);
	QVERIFY(EVP_PKEY_CTX_set_dsa_paramgen_q_bits(gen, 256) > 0);
	QVERIFY(EVP_PKEY_paramgen(gen, &params) == 1);
	EVP_PKEY_CTX_free(gen);
	gen = EVP_PKEY_CTX_new_from_pkey(nullptr, params, nullptr);
	QVERIFY(EVP_PKEY_keygen_init(gen) == 1);
	EVP_PKEY *a = nullptr, *b = nullptr;
	QVERIFY(EVP_PKEY_keygen(gen, &a) == 1);
	QVERIFY(EVP_PKEY_keygen(gen, &b) == 1);
	EVP_PKEY_CTX_free(gen);
	EVP_PKEY_free(params);
	PKey keyA(a, &EVP_PKEY_free), keyB(b, &EVP_PKEY_free);

	pki_scard cardA("BTD-334 dsa a"), cardB("BTD-334 dsa b");
	{
		TokenPinScope pin;
		TRY(cardA.store_token(token.slot(), a));
		TRY(cardB.store_token(token.slot(), b));
	}
	QCOMPARE(EVP_PKEY_eq(cardB.getPubKey(), b), 1);
	QCOMPARE(token.labels(CKO_PRIVATE_KEY),
		 QStringList({ "BTD-334 dsa a", "BTD-334 dsa b" }));
}

void test_service_softhsm::foreignEd25519KeyIsNotThisKey_data()
{
	QTest::addColumn<bool>("bare");
	QTest::newRow("DER point") << false;
	QTest::newRow("bare point") << true;
}

/* Another Ed25519 key on the token: XCA cannot store this one there, and
 * it must not claim that it is there already */
void test_service_softhsm::foreignEd25519KeyIsNotThisKey()
{
	QFETCH(bool, bare);
	emptyToken();
	PKey foreign = newPKey("ED25519");
	putKey(foreign.get(), "BTD-334 foreign", QByteArray("\x02", 1),
	       bare ? barePoint : 0);
	pki_key *soft = keys()->newKey(ctx, keyjob("ED25519"), "BTD-334 ed");
	QVERIFY(soft);

	pki_scard card("BTD-334 ed");
	QString error;
	{
		TokenPinScope pin;
		try {
			card.store_token(token.slot(), soft);
		} catch (errorEx &err) {
			error = err.getString();
		}
	}
	QVERIFY2(error.contains("Unknown Keytype"), CCHAR("store: " + error));
	QCOMPARE(token.labels(CKO_PRIVATE_KEY),
		 QStringList({ "BTD-334 foreign" }));
}

void test_service_softhsm::ownEd25519KeyIsAlreadyThere_data()
{
	foreignEd25519KeyIsNotThisKey_data();
}

/* The Ed25519 key itself on the token (put there by another tool) */
void test_service_softhsm::ownEd25519KeyIsAlreadyThere()
{
	QFETCH(bool, bare);
	emptyToken();
	pki_key *soft = keys()->newKey(ctx, keyjob("ED25519"), "BTD-334 ed own");
	QVERIFY(soft);
	PKey priv(soft->decryptKey(), &EVP_PKEY_free);
	putKey(priv.get(), "BTD-334 ed own", QByteArray("\x03", 1),
	       bare ? barePoint : 0);

	pki_scard card("BTD-334 ed own");
	warning->expectMessage("already on the token");
	{
		TokenPinScope pin;
		TRY(card.store_token(token.slot(), soft));
	}
	QCOMPARE(EVP_PKEY_eq(card.getPubKey(), soft->getPubKey()), 1);
}

void test_service_softhsm::deleteUnderSharedIdRemovesOnlyThisKey_data()
{
	QTest::addColumn<QByteArray>("id");
	QTest::newRow("same CKA_ID") << QByteArray("\x07", 1);
	QTest::newRow("no CKA_ID") << QByteArray();
}

/* CKA_ID does not tell the private key objects apart, their signatures do:
 * only this key is deleted (audit D3P11-2) */
void test_service_softhsm::deleteUnderSharedIdRemovesOnlyThisKey()
{
	QFETCH(QByteArray, id);
	emptyToken();
	PKey a = newPKey("EC", "P-256"), b = newPKey("EC", "P-256");
	putKey(a.get(), "BTD-334 del a", id);
	putKey(b.get(), "BTD-334 del b", id);
	TokenObjects list;
	pki_base *card = fromToken(list, CKO_PUBLIC_KEY, "BTD-334 del a");
	QVERIFY(card);

	warning->expectQuestion(true);
	{
		TokenPinScope pin;
		slotid slot = token.slot();
		TRY(db_token::deleteOnToken(ctx, card, &slot));
	}
	QCOMPARE(token.labels(CKO_PRIVATE_KEY),
		 QStringList({ "BTD-334 del b" }));
	QCOMPARE(token.labels(CKO_PUBLIC_KEY),
		 QStringList({ "BTD-334 del b" }));
	AuditEntry e = last();
	QCOMPARE(e.action, QString("object.delete"));
	QCOMPARE(e.result, QString("success"));
}

void test_service_softhsm::deleteFromKeyListRemovesOnlyThisKey_data()
{
	deleteUnderSharedIdRemovesOnlyThisKey_data();
}

/* The same through the key list, delete with the token object */
void test_service_softhsm::deleteFromKeyListRemovesOnlyThisKey()
{
	QFETCH(QByteArray, id);
	emptyToken();
	pki_key *soft = keys()->newKey(ctx, keyjob("EC:prime256v1"),
				       "BTD-334 list a");
	QVERIFY(soft);
	PKey a(soft->decryptKey(), &EVP_PKEY_free);
	PKey b = newPKey("EC", "P-256");
	putKey(a.get(), "BTD-334 list a", id);
	putKey(b.get(), "BTD-334 list b", id);
	warning->expectMessage("already on the token");
	QCOMPARE(moveToToken(soft), QString());
	pki_base *stored = keys()->getByName("BTD-334 list a");
	QVERIFY(stored);
	/* XCA takes the key for use, although the other one has the same
	 * CKA_ID; under ASan this is the check of its session */
	{
		TokenPinScope pin;
		pki_key *card = static_cast<pki_key *>(stored);
		TRY(PKey(card->decryptKey(), &EVP_PKEY_free));
	}

	warning->expectQuestion(true);
	{
		TokenPinScope pin;
		TRY(keys()->deleteItems(ctx, { stored }, true));
	}
	QCOMPARE(token.labels(CKO_PRIVATE_KEY),
		 QStringList({ "BTD-334 list b" }));
	QCOMPARE(token.labels(CKO_PUBLIC_KEY),
		 QStringList({ "BTD-334 list b" }));
}

/* Keys of one curve with their own CKA_ID, and a single key without one:
 * deleted, and only this one */
void test_service_softhsm::deleteRemovesOnlyThisKey()
{
	emptyToken();
	PKey a = newPKey("EC", "P-256"), b = newPKey("EC", "P-256"),
		c = newPKey("EC", "P-256");
	putKey(a.get(), "BTD-334 one a", QByteArray("\x01", 1));
	putKey(b.get(), "BTD-334 one b", QByteArray("\x02", 1));
	putKey(c.get(), "BTD-334 one c", QByteArray());

	for (const QString &name : { QString("BTD-334 one a"),
				     QString("BTD-334 one c") }) {
		TokenObjects list;
		pki_base *card = fromToken(list, CKO_PUBLIC_KEY, name);
		QVERIFY(card);
		warning->expectQuestion(true);
		TokenPinScope pin;
		slotid slot = token.slot();
		TRY(db_token::deleteOnToken(ctx, card, &slot));
	}
	QCOMPARE(token.labels(CKO_PRIVATE_KEY), QStringList({ "BTD-334 one b" }));
	QCOMPARE(token.labels(CKO_PUBLIC_KEY), QStringList({ "BTD-334 one b" }));
}

void test_service_softhsm::renameUnderSharedIdRenamesOnlyThisKey_data()
{
	deleteUnderSharedIdRemovesOnlyThisKey_data();
}

void test_service_softhsm::renameUnderSharedIdRenamesOnlyThisKey()
{
	QFETCH(QByteArray, id);
	emptyToken();
	PKey a = newPKey("EC", "P-256"), b = newPKey("EC", "P-256");
	putKey(a.get(), "BTD-334 ren a", id);
	putKey(b.get(), "BTD-334 ren b", id);
	TokenObjects list;
	/* the second one: the first hit of the old search is the other */
	pki_base *card = fromToken(list, CKO_PUBLIC_KEY, "BTD-334 ren b");
	QVERIFY(card);

	{
		TokenPinScope pin;
		TRY(list.rename(ctx, card, "BTD-334 renamed"));
	}
	QStringList labels({ "BTD-334 ren a", "BTD-334 renamed" });
	QCOMPARE(token.labels(CKO_PRIVATE_KEY), labels);
	QCOMPARE(token.labels(CKO_PUBLIC_KEY), labels);
	AuditEntry e = last();
	QCOMPARE(e.action, QString("object.rename"));
	QCOMPARE(e.result, QString("success"));
}

void test_service_softhsm::failedPrivateStoreLeavesNothing_data()
{
	QTest::addColumn<QString>("type");
	QTest::addColumn<bool>("signature");
	QTest::newRow("EC, refused") << "EC:prime256v1" << false;
	QTest::newRow("RSA, refused") << "RSA:2048" << false;
	QTest::newRow("EC, does not sign") << "EC:prime256v1" << true;
	QTest::newRow("RSA, does not sign") << "RSA:2048" << true;
}

/* The token refuses the private key object after it took the public one, or
 * it takes both and does not sign with the private one:
 * the second attempt stores the private key, it does not take the remains
 * for the key, and nothing of the first attempt stays (audit VD3P11-1) */
void test_service_softhsm::failedPrivateStoreLeavesNothing()
{
	QFETCH(QString, type);
	QFETCH(bool, signature);
	emptyToken();
	pki_key *soft = keys()->newKey(ctx, keyjob(type), "BTD-334 refused");
	QVERIFY(soft);

	if (signature)
		TestSeams::failTokenSignatures(true);
	else
		TestSeams::failNextPrivateKeyCreate();
	QString refused = moveToToken(soft);
	TestSeams::failTokenSignatures(false);
	QVERIFY(!refused.isEmpty());
	QVERIFY(keys()->isStored(soft));
	QStringList leftover = token.labels(CKO_PUBLIC_KEY) +
		token.labels(CKO_PRIVATE_KEY);

	QCOMPARE(moveToToken(soft), QString());
	QCOMPARE(token.labels(CKO_PRIVATE_KEY),
		 QStringList({ "BTD-334 refused" }));
	QCOMPARE(leftover, QStringList());
}

void test_service_softhsm::anotherPrivateKeyIsNotThisKey_data()
{
	deleteUnderSharedIdRemovesOnlyThisKey_data();
}

/* The private key object of another key and the public one of this key
 * under one CKA_ID, or both without one: equal IDs prove nothing, the key
 * is not on the token */
void test_service_softhsm::anotherPrivateKeyIsNotThisKey()
{
	QFETCH(QByteArray, id);
	emptyToken();
	pki_key *soft = keys()->newKey(ctx, keyjob("EC:prime256v1"),
				       "BTD-334 mixed b");
	QVERIFY(soft);
	PKey pub = publicPart(soft), other = newPKey("EC", "P-256");
	putKey(other.get(), "BTD-334 mixed a", id, noPublic);
	putKey(pub.get(), "BTD-334 mixed b", id, noPrivate);

	QCOMPARE(moveToToken(soft), QString());
	QCOMPARE(token.labels(CKO_PRIVATE_KEY),
		 QStringList({ "BTD-334 mixed a", "BTD-334 mixed b" }));
	QVERIFY(signsOnToken(pub.get(), "BTD-334 mixed b"));
}

void test_service_softhsm::renameNeverTouchesAnotherPrivateKey_data()
{
	deleteUnderSharedIdRemovesOnlyThisKey_data();
}

void test_service_softhsm::renameNeverTouchesAnotherPrivateKey()
{
	QFETCH(QByteArray, id);
	emptyToken();
	PKey a = newPKey("EC", "P-256"), b = newPKey("EC", "P-256");
	putKey(a.get(), "BTD-334 mix a", id, noPublic);
	putKey(b.get(), "BTD-334 mix b", id, noPrivate);
	TokenObjects list;
	pki_base *card = fromToken(list, CKO_PUBLIC_KEY, "BTD-334 mix b");
	QVERIFY(card);

	QString code;
	{
		TokenPinScope pin;
		code = codeOf([&] {
			list.rename(ctx, card, "BTD-334 renamed");
		});
	}
	QCOMPARE(code, QString("token_key_ambiguous"));
	QCOMPARE(token.labels(CKO_PRIVATE_KEY),
		 QStringList({ "BTD-334 mix a" }));
	QCOMPARE(token.labels(CKO_PUBLIC_KEY),
		 QStringList({ "BTD-334 mix b" }));
	AuditEntry e = last();
	QCOMPARE(e.action, QString("object.rename"));
	QCOMPARE(e.result, QString("failure"));
	QCOMPARE(e.errorCode, QString("token_key_ambiguous"));
}

void test_service_softhsm::deleteNeverTouchesAnotherPrivateKey_data()
{
	deleteUnderSharedIdRemovesOnlyThisKey_data();
}

void test_service_softhsm::deleteNeverTouchesAnotherPrivateKey()
{
	QFETCH(QByteArray, id);
	emptyToken();
	PKey a = newPKey("EC", "P-256"), b = newPKey("EC", "P-256");
	putKey(a.get(), "BTD-334 mix a", id, noPublic);
	putKey(b.get(), "BTD-334 mix b", id, noPrivate);
	TokenObjects list;
	pki_base *card = fromToken(list, CKO_PUBLIC_KEY, "BTD-334 mix b");
	QVERIFY(card);

	warning->expectQuestion(true);
	QString code;
	{
		TokenPinScope pin;
		code = codeOf([&] {
			slotid slot = token.slot();
			db_token::deleteOnToken(ctx, card, &slot);
		});
	}
	QCOMPARE(code, QString("token_key_ambiguous"));
	QCOMPARE(token.labels(CKO_PRIVATE_KEY),
		 QStringList({ "BTD-334 mix a" }));
	AuditEntry e = last();
	QCOMPARE(e.action, QString("object.delete"));
	QCOMPARE(e.result, QString("failure"));
	QCOMPARE(e.errorCode, QString("token_key_ambiguous"));
}

/* A private key object the token does not sign with is no usable key: the
 * software key is stored as its own copy before it is replaced */
void test_service_softhsm::unsignableKeyIsNoProof()
{
	emptyToken();
	pki_key *soft = keys()->newKey(ctx, keyjob("EC:prime256v1"),
				       "BTD-334 new");
	QVERIFY(soft);
	PKey priv(soft->decryptKey(), &EVP_PKEY_free), pub = publicPart(soft);
	putKey(priv.get(), "BTD-334 old", QByteArray("\x05", 1), noSign);

	QCOMPARE(moveToToken(soft), QString());
	QCOMPARE(token.labels(CKO_PRIVATE_KEY),
		 QStringList({ "BTD-334 new", "BTD-334 old" }));
	QVERIFY(signsOnToken(pub.get(), "BTD-334 new"));
}

/* Only a signature tells which private key object belongs to an EC public
 * key: without one nothing is deleted */
void test_service_softhsm::unidentifiableKeyIsNotDeleted()
{
	emptyToken();
	PKey a = newPKey("EC", "P-256");
	putKey(a.get(), "BTD-334 mute", QByteArray("\x06", 1), noSign);
	TokenObjects list;
	pki_base *card = fromToken(list, CKO_PUBLIC_KEY, "BTD-334 mute");
	QVERIFY(card);

	warning->expectQuestion(true);
	QString code;
	{
		TokenPinScope pin;
		code = codeOf([&] {
			slotid slot = token.slot();
			db_token::deleteOnToken(ctx, card, &slot);
		});
	}
	QCOMPARE(code, QString("token_key_ambiguous"));
	QCOMPARE(token.labels(CKO_PRIVATE_KEY),
		 QStringList({ "BTD-334 mute" }));
	QCOMPARE(token.labels(CKO_PUBLIC_KEY),
		 QStringList({ "BTD-334 mute" }));
}

/* A fixed key slot that holds a key: nothing is written there, a write
 * would destroy it. SoftHSM has no fixed slots, a test seam chooses the
 * CKA_ID */
void test_service_softhsm::occupiedSlotIsRefused()
{
	emptyToken();
	PKey a = newPKey("EC", "P-256");
	QByteArray id("\x09", 1);
	putKey(a.get(), "BTD-334 slot a", id);
	pki_key *soft = keys()->newKey(ctx, keyjob("EC:prime256v1"),
				       "BTD-334 slot b");
	QVERIFY(soft);

	TestSeams::forceNextKeyId(id);
	pki_scard card("BTD-334 slot b");
	QString code;
	{
		TokenPinScope pin;
		code = codeOf([&] { card.store_token(token.slot(), soft); });
	}
	QCOMPARE(code, QString("token_slot_occupied"));
	QCOMPARE(token.labels(CKO_PRIVATE_KEY),
		 QStringList({ "BTD-334 slot a" }));
	QCOMPARE(token.labels(CKO_PUBLIC_KEY),
		 QStringList({ "BTD-334 slot a" }));
}

/* Generating a key on the token writes a key slot too */
void test_service_softhsm::occupiedSlotIsNotGeneratedInto()
{
	emptyToken();
	PKey a = newPKey("EC", "P-256");
	QByteArray id("\x0b", 1);
	putKey(a.get(), "BTD-334 gen a", id);
	keyjob job("EC:prime256v1");
	job.slot = token.slot();

	TestSeams::forceNextKeyId(id);
	QString code;
	{
		TokenPinScope pin;
		code = codeOf([&] {
			keys()->newKey(ctx, job, "BTD-334 gen b");
		});
	}
	QCOMPARE(code, QString("token_slot_occupied"));
	QCOMPARE(token.labels(CKO_PRIVATE_KEY),
		 QStringList({ "BTD-334 gen a" }));
	QCOMPARE(token.labels(CKO_PUBLIC_KEY),
		 QStringList({ "BTD-334 gen a" }));
	AuditEntry e = last();
	QCOMPARE(e.action, QString("key.generate"));
	QCOMPARE(e.result, QString("failure"));
	QCOMPARE(e.errorCode, QString("token_slot_occupied"));
}

/* A key that asks for the PIN at every use, as in YubiKey slot 9c, is
 * proven too */
void test_service_softhsm::everyUseKeyIsProven()
{
	emptyToken();
	pki_key *soft = keys()->newKey(ctx, keyjob("EC:prime256v1"),
				       "BTD-334 every use");
	QVERIFY(soft);
	PKey priv(soft->decryptKey(), &EVP_PKEY_free);
	putKey(priv.get(), "BTD-334 every use", QByteArray("\x0a", 1),
	       everyUse);

	warning->expectMessage("already on the token");
	QCOMPARE(moveToToken(soft), QString());
	QCOMPARE(token.labels(CKO_PRIVATE_KEY),
		 QStringList({ "BTD-334 every use" }));
}

XCA_SERVICE_TEST_MAIN(test_service_softhsm)
#include "test_service_softhsm.moc"
