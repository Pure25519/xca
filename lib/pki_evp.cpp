/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2001 - 2020 Christian Hohnstaedt.
 *
 * All rights reserved.
 */

#include <QJsonDocument>

#include "pki_evp.h"
#include "pass_info.h"
#include "func.h"
#include "index_check.h"
#include "entropy.h"
#include "BioByteArray.h"
#include "XcaProgress.h"
#include "XcaPresentation.h"

#include "PwDialogCore.h"
#include "XcaWarningCore.h"
#include "staged_file.h"

#include <memory>
#include <openssl/rand.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/err.h>
#include <openssl/proverr.h>
#include <openssl/core_names.h>
#include <openssl/provider.h>
#include <openssl/decoder.h>
#include <QMap>
#include <QMutex>

static OSSL_LIB_CTX *mlDsaContext(const QString &format);
static bool mlDsaHasSeed(const EVP_PKEY *pkey);
static bool opensslDropsSeed();
static bool mlDsaInputWithoutSeed(const QByteArray &input, const Passwd &pass);

/* The password callback of the key loaders: asks like
 * PwDialogCore::pwCallback and keeps the password, so the input can be
 * decoded once more for the seed check (BTD-204) */
struct RecordedPass
{
	pass_info *info;
	Passwd pass{};
	/* how often the password was used */
	int used{};
	/* answer the next requests instead of asking: the legacy forms of
	 * pass, for a file encrypted by an older version (BTD-348) */
	QList<Passwd> legacy{};
	bool isLegacy{};
	/* why the key was refused with the password as given, empty if the
	 * password was wrong */
	QString reason{};

	/* After pass did not fit: true if a legacy form is next */
	bool nextForm()
	{
		if (!isLegacy)
			legacy = legacyPasswords(pass);
		return !legacy.isEmpty();
	}
};

static int recordingCallback(char *buf, int size, int rwflag, void *userdata)
{
	RecordedPass *r = static_cast<RecordedPass *>(userdata);
	int len;
	r->isLegacy = !r->legacy.isEmpty();
	if (r->isLegacy) {
		Passwd form = r->legacy.takeFirst();
		len = MIN(size, (int)form.size());
		memcpy(buf, form.constData(), len);
	} else {
		len = PwDialogCore::pwCallback(buf, size, rwflag, r->info);
	}
	if (len > 0) {
		r->pass.cleanse();
		r->pass.append(buf, len);
	}
	r->used++;
	return len;
}

Passwd pki_evp::sessionPassword()
{
	KeyContext *keys = KeyContext::session();
	return keys ? keys->password : Passwd();
}

/* The hash as it is stored now, not as it was when the session began:
 * another process may have changed the password since (BTD-349). A hash in
 * an older form than "T" was not written by a password change; for it the
 * session has the new form (database_model::pwhashUpgrade()) */
QString pki_evp::sessionHash()
{
	KeyContext *keys = KeyContext::session();
	if (!keys || keys->passHash.isEmpty())
		return QString();
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT value FROM settings" + noIndex() +
			" WHERE key_='pwhash'");
	q.exec();
	/* not readable is not unchanged */
	if (q.lastError().isValid())
		throwSqlError(q.lastError(), tr("The password of the database "
			"could not be checked"));
	QString stored = q.first() ? q.value(0).toString() : QString();
	return stored.startsWith("T") ? stored : keys->passHash;
}

void pki_evp::throwPasswordChanged()
{
	throw serviceError("database_password_changed", tr(
		"Another program has changed the password of the database. "
		"Nothing was stored; open the database again with the new "
		"password"));
}

void pki_evp::checkSessionPassword()
{
	KeyContext *keys = KeyContext::session();
	QString hash = sessionHash();
	/* another salt of the same password is no change */
	if (keys && hash != keys->passHash &&
	    sha512passwT(keys->password, hash) != hash)
		throwPasswordChanged();
}

Passwd pki_evp::databasePassword(const QString &description, QString *hash)
{
	Passwd pass = sessionPassword();
	/* read before the check: a change after it is found when the key is
	 * stored */
	QString checked = sessionHash();
	pass_info p(XCA_TITLE, description);
	p.setPurpose(pass_info::DatabasePassword);
	while (!validateDatabasePassword(pass)) {
		if (DbTransaction::active())
			checkSessionPassword();
		if (PwDialogCore::execute(&p, &pass,
				sessionHash().isEmpty()) != pw_ok)
			throw errorEx(tr("Password input aborted"));
		checked = sessionHash();
	}
	if (hash)
		*hash = checked;
	return pass;
}

void pki_evp::forgetEncKey()
{
	encKey.fill(0);
	encKey.clear();
	secretCleanse(encHash);
}

void pki_evp::revertOwnPass(enum passType stored)
{
	forgetEncKey();
	ownPass = stored;
}

/* In the transaction that stores encKey: the password must still be the one
 * it was encrypted with, otherwise nobody could open the key (BTD-349) */
void pki_evp::checkPasswordHash() const
{
	if (ownPass == ptCommon && !encHash.isEmpty() &&
	    encHash != sessionHash())
		throwPasswordChanged();
}

void pki_evp::init()
{
	ownPass = ptCommon;
	pkiType = asym_key;
}

void pki_evp::setOwnPass(enum passType x)
{
	EVP_PKEY *pk=NULL, *pk_back = key;
	enum passType oldOwnPass = ownPass;

	if (ownPass == x || isPubKey())
		return;

	try {
		pk = decryptKey();
		if (pk == NULL)
			return;

		key = pk;
		ownPass = x;
		encryptKey();
		/* the old public key, kept for a failure (BTD-200) */
		EVP_PKEY_free(pk_back);
	}
	catch (errorEx &err) {
		/* pk, or the public key encryptKey() replaced it with and
		 * freed it: freeing pk again was a double free (BTD-200) */
		if (key != pk_back)
			EVP_PKEY_free(key);
		key = pk_back;
		ownPass = oldOwnPass;
		throw;
	}
}

bool pki_evp::sqlUpdatePrivateKey()
{
	if (encKey.size() <= 0)
		return false;
	Transaction;
	TransThrow();
	XSqlQuery q;
	SQL_PREPARE(q, "UPDATE private_keys" + IndexCheck::avoidIndex() +
		" SET private=?, ownPass=? WHERE item=?");
	q.bindValue(0, encKey_b64());
	q.bindValue(1, ownPass);
	q.bindValue(2, sqlItemId);
	AffectedItems(sqlItemId);
	try {
		/* an UPDATE through a damaged index changes the row of
		 * another key and reports one row (BTD-372) */
		IndexCheck::refuse({ "private_keys" });
		checkPasswordHash();
	} catch (...) {
		/* the stored one counts */
		forgetEncKey();
		throw;
	}
	bool ok = q.exec();

	forgetEncKey();

	if (!ok)
		throwSqlError(q.lastError(), tr("The private key '%1' could "
			"not be stored").arg(getIntName()));
	if (q.numRowsAffected() != 1)
		throw serviceError("database_error", tr("The private key '%1' "
			"is not in the database").arg(getIntName()));
	TransCommitThrow();
	return true;
}

/* A failed OpenSSL call must not end in a key with OpenSSL's defaults:
 * print the error queue (see _openssl_error()) and throw. An empty code
 * throws errorEx, which the key service records as internal_error. */
static void keygenCheck(int ret, const QString &code, const QString &msg)
{
	if (ret > 0)
		return;
	openssl_error();
	if (code.isEmpty())
		throw errorEx(msg);
	throw serviceError(code, msg);
}

void pki_evp::generate(const keyjob &task)
{
	Entropy::seed_rng();
	XcaProgress progress;

	EVP_PKEY *param_key = nullptr, *pkey = nullptr;
	const QString badSize = tr("Invalid key size: %1").arg(task.size);
	const QString failed = tr("Key generation failed");

	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(task.ktype.type, NULL);
	Q_CHECK_PTR(ctx);
	EVP_PKEY_CTX_set_app_data(ctx, &progress);

    try {
	/* Parameters need an initialised operation: set before
	 * EVP_PKEY_keygen_init(), OpenSSL rejects them (BTD-94) */
	switch (task.ktype.type) {
	case EVP_PKEY_RSA:
		keygenCheck(EVP_PKEY_keygen_init(ctx), QString(), failed);
		keygenCheck(EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, task.size),
			"invalid_key_size", badSize);
		break;
	case EVP_PKEY_DSA:
		keygenCheck(EVP_PKEY_paramgen_init(ctx), QString(), failed);
		keygenCheck(EVP_PKEY_CTX_set_dsa_paramgen_bits(ctx, task.size),
			"invalid_key_size", badSize);
		/* only the parameter calls name the size or curve; a failed
		 * paramgen (RNG, provider) is a generic failure (BTD-113) */
		keygenCheck(EVP_PKEY_generate(ctx, &param_key),
			QString(), failed);

		EVP_PKEY_CTX_free(ctx);
		ctx = EVP_PKEY_CTX_new_from_pkey(NULL, param_key, NULL);
		Q_CHECK_PTR(ctx);
		keygenCheck(EVP_PKEY_keygen_init(ctx), QString(), failed);
		break;
#ifndef OPENSSL_NO_EC
	case EVP_PKEY_EC:
		keygenCheck(EVP_PKEY_paramgen_init(ctx), QString(), failed);
		keygenCheck(EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx,
			task.ec_nid), "invalid_curve", tr("Unknown EC curve"));
		keygenCheck(EVP_PKEY_generate(ctx, &param_key),
			QString(), failed);
		EVP_PKEY_CTX_free(ctx);
		ctx = EVP_PKEY_CTX_new_from_pkey(NULL, param_key, NULL);
		Q_CHECK_PTR(ctx);
		keygenCheck(EVP_PKEY_keygen_init(ctx), QString(), failed);
		break;
#endif
	default:
		if (!task.ktype.fixed())
			throw errorEx(tr("Unknown Keytype %1")
					.arg(task.ktype.type));
		/* Ed25519, Ed448, ML-DSA and SLH-DSA: the type names
		 * the parameters */
		keygenCheck(EVP_PKEY_keygen_init(ctx), QString(), failed);
		break;
	}
	keygenCheck(EVP_PKEY_keygen(ctx, &pkey), QString(), failed);

	/* No silent fallback to another size. It caught BTD-94 (bits set
	 * before keygen_init were dropped); with the calls above no size
	 * reaches it, and a test would need a hook in the release build,
	 * so it has none (BTD-113) */
	if ((task.ktype.type == EVP_PKEY_RSA ||
	     task.ktype.type == EVP_PKEY_DSA) &&
	    EVP_PKEY_get_bits(pkey) != task.size)
		throw serviceError("invalid_key_size",
			tr("Generated a %1 bit key instead of %2 bit")
			.arg(EVP_PKEY_get_bits(pkey)).arg(task.size));
    }
    catch (...) {
	EVP_PKEY_CTX_free(ctx);
	EVP_PKEY_free(param_key);
	EVP_PKEY_free(pkey);
	throw;
    }
	EVP_PKEY_CTX_free(ctx);
	isPub = false;
	pkiSource = generated;
	if (param_key)
		EVP_PKEY_free(param_key);
	if (key)
		EVP_PKEY_free(key);
	key = pkey;
	pki_openssl_error();
	encryptKey();
}

pki_evp::pki_evp(const pki_evp *pk)
	:pki_key(pk)
{
	init();
	pki_openssl_error();
	ownPass = pk->ownPass;
	isPub = pk->isPub;
	encKey = pk->getEncKey();
	encHash = pk->encHash;
}

pki_evp::pki_evp(const QString &n, int type)
	:pki_key(n)
{
	init();
	EVP_PKEY_set_type(key, type);
	pki_openssl_error();
}

static bool EVP_PKEY_isPrivKey(EVP_PKEY *key)
{
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
	Q_CHECK_PTR(ctx);
	bool priv = EVP_PKEY_private_check(ctx) > 0;
	EVP_PKEY_CTX_free(ctx);
	ign_openssl_error();
	return priv;
}

pki_evp::pki_evp(EVP_PKEY *pkey)
	:pki_key()
{
	init();
	set_EVP_PKEY(pkey);
}

bool pki_evp::openssl_pw_error(bool decrypted) const
{
	unsigned long e = ERR_peek_error();

	/* A wrong password can decrypt to valid padding (about 1 in 300
	 * for AES-CBC); OpenSSL then reports that the garbage does not
	 * decode, not a bad decrypt. After the password was used, a
	 * decoding error means the same as a bad decrypt (BTD-294). A
	 * damaged file with the right password is reported the same way:
	 * without a MAC the two cannot be told apart. */
	if (decrypted && ERR_GET_LIB(e) == ERR_LIB_ASN1) {
		pki_ign_openssl_error();
		return true;
	}
	switch (ERR_PACK(ERR_GET_LIB(e), 0, ERR_GET_REASON(e))) {
	case ERR_PACK(ERR_LIB_PEM, 0, PEM_R_BAD_DECRYPT):
	case ERR_PACK(ERR_LIB_PEM, 0, PEM_R_BAD_PASSWORD_READ):
	case ERR_PACK(ERR_LIB_EVP, 0, EVP_R_BAD_DECRYPT):
	case ERR_PACK(ERR_LIB_PROV, 0, PROV_R_BAD_DECRYPT):
	case ERR_PACK(ERR_LIB_PKCS12, 0, PKCS12_R_PKCS12_CIPHERFINAL_ERROR):
		pki_ign_openssl_error();
		return true;
	}
	return false;
}

/* For the public key of a file: OpenSSL asks for the password of an encrypted
 * block before it looks for one, without a callback on the terminal */
static int noPassword(char *, int, int, void *)
{
	return -1;
}

bool pki_evp::readAgain(RecordedPass &rec, bool decrypted) const
{
	bool wrong = openssl_pw_error(decrypted);
	/* the first form that has a reason counts, the bad decrypt of
	 * another one must not hide it; an empty queue has no reason
	 * (BTD-95) */
	if (!decrypted || !rec.isLegacy || rec.reason.isEmpty())
		rec.reason = !wrong && ERR_peek_error() ?
				take_openssl_errors() : QString();
	pki_ign_openssl_error();
	/* whatever the error was: a wrong form can decrypt to valid
	 * padding (openssl_pw_error()) */
	if (decrypted && rec.nextForm())
		return true;
	if (!rec.reason.isEmpty())
		return false;
	if (wrong || (decrypted && rec.isLegacy))
		PwDialogCore::passwordRetry(rec.info->getPurpose());
	return true;
}

void pki_evp::fromPEMbyteArray(const QByteArray &ba, const QString &name)
{
	EVP_PKEY *pkey;
	pass_info p(XCA_TITLE,
		tr("Please enter the password to decrypt the private key %1.")
			.arg(name));
	p.setPurpose(pass_info::ImportPassword);
	pkey = load_ssh_ed25519_privatekey(ba, p);
	pki_ign_openssl_error();

	RecordedPass rec{ &p };
	while (!pkey) {
		int used = rec.used;
		pkey = PEM_read_bio_PrivateKey(BioByteArray(ba).ro(), NULL,
						recordingCallback, &rec);
		p.throwError();
		if (p.getResult() != pw_ok)
			throw p.getResult();
		if (!pkey && !readAgain(rec, rec.used > used))
			break;
	}
	if (!pkey)
		pkey = PEM_read_bio_PUBKEY(BioByteArray(ba).ro(), NULL,
					noPassword, NULL);
	/* pki_openssl_error() only prints: without this, a key OpenSSL
	 * refuses (e.g. an ML-DSA seed that does not match its expanded
	 * key, BTD-16) left an empty key object that crashed the import.
	 * Data without a name (pki_multi::probeData()) gets no empty
	 * quotes (BTD-194) */
	if (!pkey) {
		pki_ign_openssl_error();
		throw errorEx(name.isEmpty() ?
			tr("The key cannot be read: %1").arg(rec.reason) :
			tr("The key in '%1' cannot be read: %2")
				.arg(name, rec.reason));
	}
	pki_openssl_error();
	/* the password callback ran: the file was encrypted (BTD-41) */
	encryptedFile = p.getAttempts() > 0;
	set_EVP_PKEY(pkey, name, &ba, &rec.pass);
}

void pki_evp::set_EVP_PKEY(EVP_PKEY *pkey, QString name,
		const QByteArray *input, const Passwd *pass)
{
	if (!pkey)
		return;
	/* unnamed data (pki_multi) gets no empty quotes (BTD-204) */
	if (!verify(pkey)) {
		pki_ign_openssl_error();
		EVP_PKEY_free(pkey);
		throw errorEx(name.isEmpty() ?
			tr("The key is incomplete or inconsistent.") :
			tr("The key from file '%1' is incomplete or inconsistent.")
				.arg(name));
	}
	/* A seed that openssl.cnf made the default provider drop on
	 * reading is an error here, on import, not on every later
	 * encryption of a key without seed (BTD-16). With the input at
	 * hand the decision is on the input: a key whose input has no
	 * seed lost nothing (BTD-204); without it, as before */
	if (EVP_PKEY_isPrivKey(pkey) && isMlDsa(keytype::nid(pkey)) &&
	    !mlDsaHasSeed(pkey) && opensslDropsSeed() &&
	    !(input && mlDsaInputWithoutSeed(*input,
					pass ? *pass : Passwd()))) {
		EVP_PKEY_free(pkey);
		QString config = tr("The OpenSSL configuration switches off "
			"ml-dsa.retain_seed or ml-dsa.prefer_seed");
		QString fix = tr("Remove the setting to import ML-DSA keys");
		throw serviceError("openssl_config", name.isEmpty() ?
			tr("%1: the seed of the ML-DSA key may be lost. %2")
				.arg(config, fix) :
			tr("%1: the seed of the ML-DSA key in '%2' may be lost. %3")
				.arg(config, name, fix));
	}
	if (key)
		EVP_PKEY_free(key);
	key = pkey;
	isPub = !EVP_PKEY_isPrivKey(key);
	if (!isPub)
		bogusEncryptKey();

	autoIntName(name);
	setFilename(name);
	pki_openssl_error();
}

EVP_PKEY *pki_evp::load_ssh_ed25519_privatekey(const QByteArray &ba,
						const pass_info &p)
{
	EVP_PKEY *pkey = NULL;
	unsigned char *pdata;
	long plen;
	QByteArray chunk, enc_algo, kdfname, kdf, pub, priv;

	(void)p; // Will be used later for decryption
	if (!PEM_bytes_read_bio(&pdata, &plen, NULL, PEM_STRING_OPENSSH_KEY,
				BioByteArray(ba).ro(), NULL, NULL))
		return NULL;

	QByteArray content((const char*)pdata, plen);
	OPENSSL_free(pdata);

	if (!content.startsWith("openssh-key-v1") ||
	     // also check trailing \0
	     content.constData()[sizeof "openssh-key-v1" -1])
		return NULL;

	content.remove(0, sizeof "openssh-key-v1");
	// encryption: "none", "aes256-ctr"
	enc_algo = ssh_key_next_chunk(&content);
	// KDFName "bcrypt"
	kdfname = ssh_key_next_chunk(&content);
	kdf = ssh_key_next_chunk(&content);

	if (enc_algo != "none" || kdfname != "none") {
		throw(errorEx(tr("Encrypted SSH ED25519 keys not supported, yet")));
	}
	// check bytes 00 00 00 01
	if (!content.startsWith(QByteArray("\0\0\0\1", 4)))
		return NULL;
	content.remove(0, 4);
	// Handle first occurrence of the public key
	pub = ssh_key_next_chunk(&content);
	ssh_key_check_chunk(&pub, "ssh-ed25519");
	pub = ssh_key_next_chunk(&pub);
	if (pub.size() != ED25519_KEYLEN)
		return NULL;

	// Followed by the private key
	priv = ssh_key_next_chunk(&content);
	// Drop 64bit random nonce
	priv.remove(0, 8);

	ssh_key_check_chunk(&priv, "ssh-ed25519");
	// The first pubkey must match the second occurrence
	// in front of the private one
	if (pub != ssh_key_next_chunk(&priv))
		return NULL;
	priv = ssh_key_next_chunk(&priv);
	// The private key is concatenated by the public key in one chunk
	if (priv.size() != 2 * ED25519_KEYLEN)
		return NULL;
	// The last ED25519_KEYLEN bytes must match the public key
	if (pub != priv.mid(ED25519_KEYLEN))
		return NULL;
	// The first ED25519_KEYLEN octets are the private key
#ifndef OPENSSL_NO_EC
#ifdef EVP_PKEY_ED25519
	pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL,
		(const unsigned char *)priv.constData(), ED25519_KEYLEN);
#endif
#endif
	pki_openssl_error();
	return pkey;
}

void pki_evp::fromBytes(const QByteArray &ba, const QString &fname)
{
	pass_info p(XCA_TITLE, tr("Please enter the password to decrypt the private key from file:\n%1").
		arg(compressFilename(fname)));
	p.setPurpose(pass_info::ImportPassword);
	pem_password_cb *cb = PwDialogCore::pwCallback;
	RecordedPass rec{ &p };

	pki_ign_openssl_error();
	EVP_PKEY *pkey;

	do {
		int used = rec.used;
		pkey = PEM_read_bio_PrivateKey(BioByteArray(ba).ro(),
						NULL, recordingCallback, &rec);
		p.throwError();
		if (p.getResult() != pw_ok)
			throw p.getResult();
		if (!pkey && !readAgain(rec, rec.used > used))
			break;
	} while (!pkey);

	if (!pkey) {
		pki_ign_openssl_error();
		pkey = d2i_PrivateKey_bio(BioByteArray(ba).ro(), NULL);
	}
	if (!pkey) {
		pki_ign_openssl_error();
		int used = rec.used;
		pkey = d2i_PKCS8PrivateKey_bio(BioByteArray(ba).ro(),
						NULL, recordingCallback, &rec);
		while (!pkey && rec.used > used && rec.nextForm()) {
			used = rec.used;
			pki_ign_openssl_error();
			pkey = d2i_PKCS8PrivateKey_bio(BioByteArray(ba).ro(),
						NULL, recordingCallback, &rec);
		}
		p.throwError();
	}
	if (!pkey) {
		PKCS8_PRIV_KEY_INFO *p8inf;
		pki_ign_openssl_error();
		p8inf = d2i_PKCS8_PRIV_KEY_INFO_bio(BioByteArray(ba).ro(),
							NULL);
		if (p8inf) {
			pkey = EVP_PKCS82PKEY(p8inf);
			PKCS8_PRIV_KEY_INFO_free(p8inf);
		}
	}
	if (!pkey) {
		pki_ign_openssl_error();
		pkey = b2i_PVK_bio(BioByteArray(ba).ro(), cb, &p);
		p.throwError();
	}
	if (!pkey) {
		pki_ign_openssl_error();
		pkey = load_ssh_ed25519_privatekey(ba, p);
	}
	if (!pkey) {
		pki_ign_openssl_error();
		pkey = PEM_read_bio_PUBKEY(BioByteArray(ba).ro(), NULL,
					noPassword, NULL);
	}
	if (!pkey) {
		pki_ign_openssl_error();
		pkey = d2i_PUBKEY_bio(BioByteArray(ba).ro(), NULL);
	}
	if (!pkey) {
		pki_ign_openssl_error();
		pkey = load_ssh2_key(ba);
	}
	if (!pkey) {
		pki_ign_openssl_error();
		pkey = b2i_PublicKey_bio(BioByteArray(ba).ro());
	}
	if (pki_ign_openssl_error() || !pkey) {
		if (pkey)
			EVP_PKEY_free(pkey);
		throw errorEx(tr("Unable to load the private key in file %1. Tried PEM and DER private, public, PKCS#8 key types and SSH2 format.").arg(fname));
	}
	encryptedFile = p.getAttempts() > 0;
	set_EVP_PKEY(pkey, fname, &ba, &rec.pass);
}

bool pki_evp::fitsHash(Passwd &passwd, const QString &hash)
{
	return !hash.isEmpty() && fitPassword(passwd,
		[&hash](const Passwd &p) {
			return sha512passwT(p, hash) == hash ||
				sha512passwd(p, hash) == hash ||
				md5passwd(p) == hash;
		});
}

bool pki_evp::validateDatabasePassword(Passwd &passwd)
{
	return fitsHash(passwd, sessionHash());
}

EVP_PKEY *pki_evp::tryDecryptKey() const
{
	Passwd ownPassBuf;
	int ret;

	if (isPubKey()) {
		QByteArray ba = i2d_bytearray(I2D_VOID(i2d_PUBKEY), key);
		return (EVP_PKEY*)d2i_bytearray(D2I_VOID(d2i_PUBKEY), ba);
	}
	/* This key has its own password */
	if (ownPass == ptPrivate) {
		pass_info pi(XCA_TITLE, tr("Please enter the password to decrypt the private key: '%1'").arg(getIntName()));
		pi.setPurpose(pass_info::KeyPassword);
		ret = PwDialogCore::execute(&pi, &ownPassBuf, false);
		if (ret != 1)
			throw errorEx(tr("Password input aborted"),
					getClassName());
	} else if (ownPass == ptBogus) { // BOGUS pass
		ownPassBuf = "Bogus";
	} else {
		ownPassBuf = databasePassword(tr("Please enter the database password for decrypting the key '%1'").arg(getIntName()));
	}
	QByteArray myencKey = getEncKey();
	qDebug() << "myencKey.size()"<<myencKey.size();
	bool legacy = isLegacyBlob(myencKey);
	if (myencKey.size() == 0)
		throw serviceError("private_key_unreadable",
			tr("Private key has 0 size"));

	EVP_PKEY *priv = NULL;
	X509_SIG *p8 = d2i_PKCS8_bio(BioByteArray(myencKey).ro(), NULL);
	if (p8) {
		PKCS8_PRIV_KEY_INFO *p8inf = nullptr;
		fitPassword(ownPassBuf, [&](const Passwd &pass) {
			p8inf = PKCS8_decrypt(p8, pass.constData(), pass.size());
			if (!p8inf)
				pki_ign_openssl_error();
			return p8inf != nullptr;
		});
		if (p8inf) {
			/* ML-DSA in a context that openssl.cnf does not
			 * reach (mlDsaContext()) */
			priv = isMlDsa(getKeyType()) ?
				EVP_PKCS82PKEY_ex(p8inf, mlDsaContext("both"),
						nullptr) :
				EVP_PKCS82PKEY(p8inf);
			PKCS8_PRIV_KEY_INFO_free(p8inf);
		}
		X509_SIG_free(p8);
		if (!p8inf) {
			pki_ign_openssl_error();
			/* a password of its own that does not fit is a
			 * rejected secret, typed password_rejected (BTD-41) */
			if (ownPass == ptPrivate)
				throw secretError(secretError::rejected,
					tr("The password of the private key '%1' "
					"was not accepted").arg(getIntName()),
					pass_info::KeyPassword);
			throw serviceError("private_key_unreadable",
				tr("Decryption of private key '%1' failed")
							.arg(getIntName()));
		}
		/* Decrypted, but OpenSSL refuses the key: an error, not a
		 * NULL that decryptKey() retries and callers use (BTD-16) */
		if (!priv) {
			pki_ign_openssl_error();
			throwUnreadable();
		}
	} else {
		pki_ign_openssl_error();
		fitPassword(ownPassBuf, [&](const Passwd &pass) {
			/* wiped by legacyDecryptKey() */
			QByteArray blob(myencKey.constData(), myencKey.size());
			priv = legacyDecryptKey(blob, pass);
			return priv != nullptr;
		});
		myencKey.fill(0);
	}
	pki_openssl_error();
	/* as above: a wrong password of its own, or a damaged key */
	if (!priv && ownPass == ptPrivate && legacy)
		throw secretError(secretError::rejected,
			tr("The password of the private key '%1' "
			"was not accepted").arg(getIntName()),
			pass_info::KeyPassword);
	if (!priv)
		throwUnreadable();
	return priv;
}

void pki_evp::throwUnreadable() const
{
	throw serviceError("private_key_unreadable",
		tr("The private key '%1' in the database cannot be read")
			.arg(getIntName()));
}

/* The format of XCA 1.x: the IV (8 bytes) and at least one block of
 * 3DES-CBC, 8 bytes each. The row can hold anything (BTD-349) */
bool pki_evp::isLegacyBlob(const QByteArray &blob)
{
	return blob.size() >= 16 && blob.size() % 8 == 0;
}

/* NULL, with an empty OpenSSL error queue, if the blob is damaged or the
 * password does not fit. The blob is wiped */
EVP_PKEY *pki_evp::legacyDecryptKey(QByteArray &myencKey,
				    const Passwd &ownPassBuf) const
{
	EVP_PKEY *tmpkey = nullptr;

	qDebug() << "legacyDecrypt" << this << myencKey.size();
	if (!isLegacyBlob(myencKey))
		return nullptr;

	const EVP_CIPHER *cipher = EVP_des_ede3_cbc();
	const unsigned char *iv = (const unsigned char *)myencKey.constData();
	int len = myencKey.size() - 8, outl = 0, finl = 0;
	unsigned char ckey[EVP_MAX_KEY_LENGTH];
	Passwd plain;
	plain.resize(len + 8);
	unsigned char *p = (unsigned char *)plain.data();
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	Q_CHECK_PTR(ctx);
	/* generate the key, the salt is the IV */
	if (EVP_BytesToKey(cipher, EVP_sha1(), iv, ownPassBuf.constUchar(),
			ownPassBuf.size(), 1, ckey, nullptr) > 0 &&
	    EVP_DecryptInit_ex(ctx, cipher, nullptr, ckey, iv) > 0 &&
	    EVP_DecryptUpdate(ctx, p, &outl, iv + 8, len) > 0 &&
	    EVP_DecryptFinal_ex(ctx, p + outl, &finl) > 0)
	{
		const unsigned char *p1 = p;
		tmpkey = d2i_PrivateKey(getKeyType(), nullptr, &p1, outl + finl);
	}
	EVP_CIPHER_CTX_free(ctx);
	OPENSSL_cleanse(ckey, sizeof ckey);
	pki_ign_openssl_error();
	myencKey.fill(0);
	return tmpkey;
}

// Returns true if it was converted or already a PKCS#8 structure
bool pki_evp::updateLegacyEncryption()
{
	try {
		QByteArray myencKey = getEncKey();
		qDebug() << "myencKey:" << myencKey.size();
		X509_SIG *p8 = d2i_PKCS8_bio(BioByteArray(myencKey).ro(), NULL);
		X509_SIG_free(p8);
		if (p8) {
			qDebug() << "Key" << this << "already in PKCS#8 format";
			return true;
		}
		if (getOwnPass() == ptPrivate) {
			// Keys with individual password cannot be converted automatically
			return false;
		}
		pki_ign_openssl_error();

		Passwd passwd = sessionPassword();
		EVP_PKEY *newkey = legacyDecryptKey(myencKey, passwd);
		ign_openssl_error();
		if (newkey) {
			set_evp_key(newkey);
			encryptKey();
			bool success = sqlUpdatePrivateKey();
			qDebug() << "Updated encryption scheme of" << this << success;
			return success;
		}
		qDebug() << "updating encryption scheme of" << this << "failed" << myencKey.size();

	} catch (...) {
		qDebug() << "CATCH: updating encryption scheme of" << this << "failed";
	}
	pki_ign_openssl_error();
	return false;
}

const QStringList pki_evp::mlDsaFormats { "both", "seed", "expanded" };

bool pki_evp::isMlDsa(int keytype)
{
#ifdef EVP_PKEY_ML_DSA_44
	return keytype == EVP_PKEY_ML_DSA_44 || keytype == EVP_PKEY_ML_DSA_65 ||
		keytype == EVP_PKEY_ML_DSA_87;
#else
	(void)keytype;
	return false;
#endif
}

/* OpenSSL chooses the ML-DSA private key encoding per provider
 * ("ml-dsa.output_formats"), not per key or call. Each encoding gets a
 * library context of its own whose default provider writes only that
 * one; a key is moved there to be written. These contexts read no
 * openssl.cnf: storing and loading keys in the database uses them too,
 * so a configuration of the default provider (output_formats,
 * prefer_seed) cannot drop a seed or let a seed that does not match the
 * expanded key pass (BTD-16). They live as long as the process. */
static OSSL_LIB_CTX *mlDsaContext(const QString &format)
{
	/* never destroyed: a map destroyed at exit left its contexts
	 * unreachable, a leak for LeakSanitizer (BTD-228) */
	static QMap<QString, OSSL_LIB_CTX *> &contexts =
		*new QMap<QString, OSSL_LIB_CTX *>;
	static QMutex lock;
	QMutexLocker locker(&lock);

	if (contexts.contains(format))
		return contexts[format];
	const char *openssl = format == "seed" ? "seed-only" :
			format == "expanded" ? "priv-only" : "seed-priv";
	OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
	OSSL_PROVIDER *prov = ctx ? OSSL_PROVIDER_load(ctx, "default") : nullptr;
	if (!prov || OSSL_PROVIDER_add_conf_parameter(prov,
			OSSL_PKEY_PARAM_ML_DSA_OUTPUT_FORMATS, openssl) != 1) {
		OSSL_PROVIDER_unload(prov);
		OSSL_LIB_CTX_free(ctx);
		return nullptr;
	}
	contexts[format] = ctx;
	return ctx;
}

static bool mlDsaHasSeed(const EVP_PKEY *pkey)
{
	size_t len = 0;
	bool seed = EVP_PKEY_get_octet_string_param(pkey,
			OSSL_PKEY_PARAM_ML_DSA_SEED, nullptr, 0, &len) && len > 0;
	ign_openssl_error();
	return seed;
}

/* Whether the input of an ML-DSA key surely holds no seed: decoded once
 * more, with the password the loader used, in XCA's own context, which
 * openssl.cnf does not configure, it gives an ML-DSA key without seed.
 * An input that does not decode there (e.g. a seed that does not belong
 * to its expanded key) is no proof: the caller refuses (BTD-204) */
static bool mlDsaInputWithoutSeed(const QByteArray &input, const Passwd &pass)
{
	EVP_PKEY *pkey = nullptr;
	OSSL_DECODER_CTX *dctx = OSSL_DECODER_CTX_new_for_pkey(&pkey,
			nullptr, nullptr, nullptr, OSSL_KEYMGMT_SELECT_KEYPAIR,
			mlDsaContext("both"), nullptr);
	if (dctx && !pass.isEmpty())
		OSSL_DECODER_CTX_set_passphrase(dctx, pass.constUchar(),
						pass.size());
	const unsigned char *data = (const unsigned char *)input.constData();
	size_t len = input.size();
	if (dctx)
		OSSL_DECODER_from_data(dctx, &data, &len);
	OSSL_DECODER_CTX_free(dctx);
	/* the same input as the caller's ML-DSA key: the same type */
	bool without = pkey && !mlDsaHasSeed(pkey);
	EVP_PKEY_free(pkey);
	ign_openssl_error();
	return without;
}

/* A copy of the key in the context of the encoding. The key material
 * goes over as parameters, not through the encoder of the key's own
 * context, which openssl.cnf configures; the import checks that seed
 * and expanded key belong together. */
static EVP_PKEY *mlDsaMove(const EVP_PKEY *pkey, const QString &format,
				const QString &name)
{
	OSSL_LIB_CTX *ctx = mlDsaContext(format);
	OSSL_PARAM *params = nullptr;
	EVP_PKEY_CTX *pctx = ctx ? EVP_PKEY_CTX_new_from_name(ctx,
				EVP_PKEY_get0_type_name(pkey), nullptr) : nullptr;
	EVP_PKEY *moved = nullptr;
	if (pctx && EVP_PKEY_todata(pkey, EVP_PKEY_KEYPAIR, &params) == 1 &&
	    EVP_PKEY_fromdata_init(pctx) == 1)
		EVP_PKEY_fromdata(pctx, &moved, EVP_PKEY_KEYPAIR, params);
	OSSL_PARAM_clear_free(params);
	EVP_PKEY_CTX_free(pctx);
	if (!moved) {
		ign_openssl_error();
		throw serviceError("invalid_ml_dsa_key",
			QObject::tr("The ML-DSA key '%1' is invalid: its seed and "
			   "expanded key do not belong together").arg(name));
	}
	return moved;
}

/* openssl.cnf with ml-dsa.retain_seed = no or ml-dsa.prefer_seed = no
 * makes the default provider drop the seed when it reads a key: XCA
 * cannot tell such a key from one imported without seed */
static bool opensslDropsSeed()
{
	OSSL_PROVIDER *prov = OSSL_PROVIDER_load(nullptr, "default");
	const char *retain = nullptr, *prefer = nullptr;
	OSSL_PARAM params[] = {
		OSSL_PARAM_utf8_ptr(OSSL_PKEY_PARAM_ML_DSA_RETAIN_SEED,
					(char **)&retain, 0),
		OSSL_PARAM_utf8_ptr(OSSL_PKEY_PARAM_ML_DSA_PREFER_SEED,
					(char **)&prefer, 0),
		OSSL_PARAM_END
	};
	bool read = prov && OSSL_PROVIDER_get_conf_parameters(prov, params);
	/* no, false, 0 and off alike, as the provider reads them (BTD-194) */
	auto no = [](const OSSL_PARAM *p, const char *v) {
		return OSSL_PARAM_modified(p) && !openssl_bool(v, true);
	};
	bool drops = read && (no(&params[0], retain) || no(&params[1], prefer));
	OSSL_PROVIDER_unload(prov);
	ign_openssl_error();
	return drops;
}

EVP_PKEY *pki_evp::decryptKeyForExport(const ExportOptions &opts) const
{
	EVP_PKEY *pkey = decryptKey();
	if (!pkey || !isMlDsa(getKeyType()))
		return pkey;

	/* A key imported as expanded key only has no seed */
	bool seed = mlDsaHasSeed(pkey);
	QString format = opts.mlDsaFormat;
	if (format.isEmpty())
		format = seed ? "both" : "expanded";
	if (!seed && format != "expanded") {
		EVP_PKEY_free(pkey);
		throw serviceError("seed_unavailable",
			tr("The ML-DSA key '%1' has no seed, it was imported "
			   "without one: only the expanded key can be exported")
			.arg(getIntName()));
	}
	EVP_PKEY *moved = nullptr;
	try {
		moved = mlDsaMove(pkey, format, getIntName());
	} catch (...) {
		EVP_PKEY_free(pkey);
		throw;
	}
	EVP_PKEY_free(pkey);
	opts.mlDsaWritten[this] = format;
	return moved;
}

EVP_PKEY *pki_evp::decryptKey() const
{
	EVP_PKEY *priv = nullptr;
	for (int i = 0; !priv; i++) {
		priv = tryDecryptKey();
		if (i > 200)
			// break the loop after 200 tries
			throw errorEx(tr("Internal error decrypting the private key"));
	}
	return priv;
}

EVP_PKEY *pki_evp::priv2pub(EVP_PKEY* key)
{
	int keylen;
	unsigned char *p, *p1;
	EVP_PKEY *pubkey;

	keylen = i2d_PUBKEY(key, NULL);
	p1 = p = (unsigned char *)OPENSSL_malloc(keylen);
	Q_CHECK_PTR(p);

	/* convert rsa/dsa/ec to Pubkey */
	keylen = i2d_PUBKEY(key, &p);
	pki_openssl_error();
	p = p1;
	pubkey = d2i_PUBKEY(NULL, (const unsigned char**)&p, keylen);
	OPENSSL_free(p1);
	pki_openssl_error();
	return pubkey;
}

void pki_evp::encryptKey(const char *password)
{
	Passwd ownPassBuf;

	pki_openssl_error();
	secretCleanse(encHash);
	/* This key has its own, private password */
	if (ownPass == ptPrivate) {
		int ret;
		pass_info p(XCA_TITLE, tr("Please enter the password to protect the private key: '%1'").
			arg(getIntName()));
		p.setPurpose(pass_info::KeyPassword);
		ret = PwDialogCore::execute(&p, &ownPassBuf, true);
		if (ret != 1)
			throw errorEx("Password input aborted", getClassName());
		pki_openssl_error();
	} else if (ownPass == ptBogus) { // BOGUS password
		ownPassBuf = "Bogus";
		pki_openssl_error();
	} else {
		if (password) {
			/* use the password parameter
			 * if this is a common password */
			ownPassBuf = password;
			pki_openssl_error();
		} else {
			ownPassBuf = databasePassword(tr("Please enter the database password for encrypting the key"), &encHash);
		}
	}

	/* ML-DSA: seed and expanded key, or the expanded key of a key
	 * imported without seed, whatever openssl.cnf sets for writing
	 * (BTD-16). The copy stays local: key belongs to the caller until
	 * the encrypted form is complete (setOwnPass() restores it) */
	EVP_PKEY *moved = nullptr;
	if (isMlDsa(getKeyType()))
		moved = mlDsaMove(key, mlDsaHasSeed(key) ? "both" : "expanded",
					getIntName());
	EVP_PKEY *write = moved ? moved : key;

	/* Convert private key to DER(PKCS8-aes) */
	BioByteArray bba;
	int ok = i2d_PKCS8PrivateKey_bio(bba, write, EVP_aes_256_cbc(),
			ownPassBuf.data(), ownPassBuf.size(), NULL, 0);
	/* before the private key is replaced by the public one: a failure
	 * left an empty encKey, and the key was lost (BTD-95) */
	if (ok <= 0 || bba.size() == 0) {
		QString reason = take_openssl_errors();
		/* and not kept as plain text in memory: the key object keeps
		 * its public key, the database its old encrypted one */
		EVP_PKEY *pub = priv2pub(write);
		EVP_PKEY_free(moved);
		if (pub) {
			EVP_PKEY_free(key);
			key = pub;
		}
		ign_openssl_error();
		throw serviceError("key_encryption_failed", QString("%1\n%2")
			.arg(tr("The private key '%1' could not be encrypted.")
				.arg(getIntName()), reason));
	}
	encKey = bba;

	/* Replace private key by public key and
	   have the encrypted private in "encKey"
	 */
	EVP_PKEY *pkey1 = priv2pub(write);
	Q_CHECK_PTR(pkey1);
	EVP_PKEY_free(moved);
	EVP_PKEY_free(key);
	key = pkey1;
	pki_openssl_error();
}

void pki_evp::set_evp_key(EVP_PKEY *pkey)
{
	if (key)
		EVP_PKEY_free(key);
	key = pkey;
}

void pki_evp::bogusEncryptKey()
{
	ownPass = ptBogus;
	isPub = false;
	encryptKey();
}

pki_evp::~pki_evp()
{
	forgetEncKey();
}

QSqlError pki_evp::insertSqlData()
{
	XSqlQuery q;
	QSqlError e = pki_key::insertSqlData();
	if (e.isValid())
		return e;
	if (isPubKey())
		return QSqlError();

	checkPasswordHash();
	SQL_PREPARE(q, "INSERT INTO private_keys (item, ownPass, private) "
		  "VALUES (?, ?, ?)");
	q.bindValue(0, sqlItemId);
	q.bindValue(1, ownPass);
	q.bindValue(2, encKey_b64());
	q.exec();
	forgetEncKey();
	return q.lastError();
}

void pki_evp::restoreSql(const QSqlRecord &rec)
{
	pki_key::restoreSql(rec);
	/* read again from the row when needed: a reload may follow a
	 * password change by another process (BTD-238) */
	encKey.clear();
	isPub = rec.isNull(VIEW_private_ownpass);
	if (!isPub)
		ownPass =(enum passType)rec.value(VIEW_private_ownpass).toInt();
}

QByteArray pki_evp::getEncKey() const
{
	XSqlQuery q;

	if (encKey.size() > 0 || !sqlItemId.isValid())
		return encKey;

	/* through a damaged index it is the key of another item (BTD-372) */
	SQL_PREPARE(q, "SELECT private FROM private_keys" +
			IndexCheck::avoidIndex() + " WHERE item=?");
	q.bindValue(0, sqlItemId);
	/* a failure is no damaged key */
	execOrThrow(q);
	if (!q.first())
		return QByteArray();
	return QByteArray::fromBase64(q.value(0).toByteArray().trimmed());
}

QSqlError pki_evp::deleteSqlData()
{
	XSqlQuery q;
	QSqlError e = pki_key::deleteSqlData();
	if (e.isValid())
		return e;
	SQL_PREPARE(q, "DELETE FROM private_keys WHERE item=?");
	q.bindValue(0, sqlItemId);
	q.exec();
	return q.lastError();
}

int PEM_write_bio_PrivateKey_traditional(BIO *bp, EVP_PKEY *x,
                                         const EVP_CIPHER *enc,
                                         unsigned char *kstr, int klen,
                                         pem_password_cb *cb, void *u)
{
	QString pem = keytype::byPKEY(x).traditionalPemName();

	return PEM_ASN1_write_bio((i2d_of_void *)i2d_PrivateKey,
			pem.toLatin1(), bp, (char*)x, enc, kstr, klen, cb, u);
}

/* The database password for a private key that leaves the database under
 * it. An empty one protects nothing: refused (BTD-349) */
Passwd pki_evp::dumpPassword()
{
	Passwd pass = databasePassword(tr("Please enter the database password. "
			"It encrypts the private keys that are written"));
	if (pass.isEmpty())
		throw serviceError("missing_password", tr("The password of the "
			"database is empty and cannot protect the private keys "
			"that are written. Set a password for the database, or "
			"export the keys with a password"));
	return pass;
}

/* The clipboard text. A format with F_CRYPT, also the one with the
 * certificate, is encrypted with the database password (BTD-349) */
bool pki_evp::pem(BioByteArray &b, const pki_export *xport,
			const ExportOptions &opts)
{
	bool pkcs8 = xport->match_all(F_PKCS8);

	if (!xport->match_all(F_PRIVATE) ||
	    !(pkcs8 || xport->match_all(F_PEM)))
		return pki_key::pem(b, xport, opts);

	const EVP_CIPHER *algo = xport->match_all(F_CRYPT) ?
		EVP_aes_256_cbc() : nullptr;
	EVP_PKEY *pkey = decryptKeyForExport(opts);
	int ok;
	try {
		Passwd passwd;
		if (algo)
			passwd = dumpPassword();
		ok = pkcs8 ?
			PEM_write_bio_PrivateKey(b, pkey, algo,
				passwd.constUchar(), passwd.size(),
				nullptr, nullptr) :
			PEM_write_bio_PrivateKey_traditional(b, pkey, algo,
				passwd.constUchar(), passwd.size(),
				nullptr, nullptr);
	} catch (...) {
		EVP_PKEY_free(pkey);
		throw;
	}
	EVP_PKEY_free(pkey);
	export_check(ok, pkcs8 ? "PEM_write_bio_PrivateKey" :
			"PEM_write_bio_PrivateKey_traditional", what());
	return true;
}

void pki_evp::fillJWK(QJsonObject &json, const pki_export *xport) const
{
	pki_key::fillJWK(json, xport);
	if (!xport->match_all(F_PRIVATE))
		return;

	EVP_PKEY *pkey = decryptKey();

	switch (getKeyType()) {
	case EVP_PKEY_RSA:
		json["p"] = base64UrlEncodeParam(pkey, OSSL_PKEY_PARAM_RSA_FACTOR1);
		json["q"] = base64UrlEncodeParam(pkey, OSSL_PKEY_PARAM_RSA_FACTOR2);
		json["d"] = base64UrlEncodeParam(pkey, OSSL_PKEY_PARAM_RSA_D);
		json["dp"] = base64UrlEncodeParam(pkey, OSSL_PKEY_PARAM_RSA_EXPONENT1);
		json["dq"] = base64UrlEncodeParam(pkey, OSSL_PKEY_PARAM_RSA_EXPONENT2);
		json["qi"] = base64UrlEncodeParam(pkey, OSSL_PKEY_PARAM_RSA_COEFFICIENT1);
		break;
#ifndef OPENSSL_NO_EC
	case EVP_PKEY_EC:
		int bits = EVP_PKEY_bits(pkey);
		json["d"] = base64UrlEncodeParam(pkey, OSSL_PKEY_PARAM_PRIV_KEY, bits);
		break;
#endif
	}
	EVP_PKEY_free(pkey);
};

/* OpenSSL's PEM reader takes no longer password: nobody could read the
 * file again */
static void checkFilePassword(const EVP_CIPHER *enc, const Passwd &pass)
{
	if (enc && pass.size() > PwDialogHeadless::maxLength)
		throw errorEx(QObject::tr("The password is longer than %1 bytes")
				.arg(PwDialogHeadless::maxLength));
}

void pki_evp::writePKCS8(QIODevice &file, const EVP_CIPHER *enc,
		const Passwd &pass, bool pem, const ExportOptions &opts) const
{
	checkFilePassword(enc, pass);
	EVP_PKEY *pkey = decryptKeyForExport(opts);
	export_check(pkey != nullptr, "decryptKeyForExport", what());
	/* With a cipher, kstr is never NULL: OpenSSL must not fall back
	 * to its own terminal prompt */
	char *kstr = enc ? (char *)pass.constData() : NULL;
	int klen = enc ? pass.size() : 0;
	BioByteArray b;
	int ok;
	if (pem) {
		b += PEM_comment();
		ok = PEM_write_bio_PKCS8PrivateKey(b, pkey, enc, kstr, klen,
						NULL, NULL);
	} else {
		ok = i2d_PKCS8PrivateKey_bio(b, pkey, enc, kstr, klen,
						NULL, NULL);
	}
	EVP_PKEY_free(pkey);
	export_check(ok, pem ? "PEM_write_bio_PKCS8PrivateKey" :
				"i2d_PKCS8PrivateKey_bio", what());
	pki_openssl_error();
	export_write(file, b, what());
}

void pki_evp::writePVKprivate(QIODevice &file) const
{
	EVP_PKEY *pkey = decryptKey();
	export_check(pkey != nullptr, "decryptKey", what());
	/* i2b_PVK_bio() returns the length written, -1 on failure; in
	 * case of success it may leave PEM_R_BIO_WRITE_FAILURE queued */
	BioByteArray b;
	int len = i2b_PVK_bio(b, pkey, 0, nullptr, nullptr);
	EVP_PKEY_free(pkey);
	export_check(len, "i2b_PVK_bio", what());
	ign_openssl_error();
	export_write(file, b, what());
}

void pki_evp::writeDefault(const QString &dirname) const
{
	/* owner-only from the creation of the file on, and a failed dump
	 * leaves no half file (BTD-139) */
	StagedFile::writeWith(get_dump_filename(dirname, ".pem"), true, false,
		[this](QIODevice &file) {
		if (isPubKey()) {
			writePublic(file, true);
			return;
		}
		/* PKCS#8 PBES2, not the RFC 1423 encryption of writeKey()
		 * (BTD-52) */
		writePKCS8(file, EVP_aes_256_cbc(), dumpPassword(), true);
		});
}

void pki_evp::writeKey(QIODevice &file, const EVP_CIPHER *enc,
			const Passwd &pass, bool pem,
			const ExportOptions &opts) const
{
	checkFilePassword(enc, pass);
	if (isPubKey()) {
		writePublic(file, pem);
		return;
	}
	EVP_PKEY *pkey = key ? decryptKeyForExport(opts) : NULL;
	export_check(pkey != nullptr, "decryptKeyForExport", what());
	BioByteArray b;
	int ok;
	if (pem) {
		b += PEM_comment();
		ok = PEM_write_bio_PrivateKey_traditional(b, pkey, enc,
			enc ? pass.constUchar() : NULL, enc ? pass.size() : 0,
			NULL, NULL);
	} else {
		ok = i2d_PrivateKey_bio(b, pkey);
	}
	EVP_PKEY_free(pkey);
	export_check(ok, pem ? "PEM_write_bio_PrivateKey_traditional" :
				"i2d_PrivateKey_bio", what());
	pki_openssl_error();
	export_write(file, b, what());
}

void pki_evp::write_SSH2_ed25519_private(BIO *b, const EVP_PKEY *pkey) const
{
#ifndef OPENSSL_NO_EC
	static const char data0001[] = { 0, 0, 0, 1};
	// padding required to bring private key up to required block size for encryption
	// elected to just add fixed padding as the size of the binary data should not change due to the fixed keysizes
	static const char padding[] = { 1, 2, 3, 4, 5 };
	char buf_nonce[4];
	QByteArray data, priv, pubfull;

	pubfull = SSH2publicQByteArray(true);
	export_check(RAND_bytes((unsigned char*)buf_nonce, sizeof buf_nonce),
			"RAND_bytes", what());
	priv.append(buf_nonce, sizeof buf_nonce);
	priv.append(buf_nonce, sizeof buf_nonce);
	priv += pubfull;
	ssh_key_QBA2data(ed25519PrivKey(pkey) + ed25519PubKey(), &priv);
	ssh_key_QBA2data("", &priv); // comment (blank)
	priv.append(padding, sizeof padding);

	data = "openssh-key-v1";
	data.append('\0');
	ssh_key_QBA2data("none", &data); // enc-alg
	ssh_key_QBA2data("none", &data); // KDF name
	ssh_key_QBA2data("", &data); // KDF data
	data.append(data0001, sizeof data0001);
	ssh_key_QBA2data(pubfull, &data);
	ssh_key_QBA2data(priv, &data);

	export_check(PEM_write_bio(b, PEM_STRING_OPENSSH_KEY, (char*)"",
		(unsigned char*)(data.data()), data.size()), "PEM_write_bio",
		what());
	pki_openssl_error();
#else
	(void)b;
	(void)pkey;
#endif
}
void pki_evp::writeSSH2private(QIODevice &file) const
{
	/* freed on every path: a failed writeKey() kept the decrypted key
	 * in memory (BTD-200) */
	std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> pkey(
		decryptKey(), &EVP_PKEY_free);
	export_check(pkey != nullptr, "decryptKey", what());
#ifdef EVP_PKEY_ED25519
	if (getKeyType() == EVP_PKEY_ED25519) {
		BioByteArray b;
		write_SSH2_ed25519_private(b, pkey.get());
		pkey.reset();
		export_write(file, b, what());
		return;
	} else
#endif
		writeKey(file, nullptr, Passwd(), true);
}

bool pki_evp::verify(EVP_PKEY *pkey) const
{
	if (!EVP_PKEY_isPrivKey(pkey))
		return pki_key::verify(pkey);

	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pkey, NULL);
	Q_CHECK_PTR(ctx);
	int verify = EVP_PKEY_check(ctx);
	EVP_PKEY_CTX_free(ctx);
	if (verify == -2) {
		// Operation not supported assume true
		pki_ign_openssl_error();
	}
	pki_openssl_error();
	return verify;
}

QVariant pki_evp::getIcon(const dbheader *hd) const
{
	if (hd->id != HD_internal_name)
		return QVariant();

	return XcaPresentation::icon(isPubKey() ? ":pubkeyIco" : ":keyIco");
}

QString pki_evp::md5passwd(QByteArray pass)
{
	return formatHash(Digest(pass, EVP_md5()));
}

QString pki_evp::_sha512passwd(QByteArray pass, QString salt,
				int size, int repeat)
{
	if (salt.length() < size)
		return QString();

	salt = salt.left(size);
	pass = salt.toLatin1() + pass;

	while (repeat--)
		pass = Digest(pass, EVP_sha512());

	return salt + formatHash(pass, "");
}

QString pki_evp::sha512passwd(QByteArray pass, QString salt)
{
	return _sha512passwd(pass, salt, 5, 1);
}

QString pki_evp::sha512passwT(QByteArray pass, QString salt)
{
	return _sha512passwd(pass, salt, 17, 8000);
}
