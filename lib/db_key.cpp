/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2001 - 2015 Christian Hohnstaedt.
 *
 * All rights reserved.
 */


#include "db_key.h"
#include "index_check.h"
#include "database_model.h"
#include "pki_evp.h"

#include "pki_scard.h"
#include "pki_x509super.h"

#include "audit.h"
#include "audit_key.h"
#include "enrollment.h"
#include "entropy.h"
#include "exception.h"
#include "func_base.h"
#include "importexport.h"
#include "pkcs11.h"

#include "XcaWarningCore.h"
#include "PwDialogCore.h"

db_key::db_key() : db_base("keys")
{
	sqlHashTable = "public_keys";
	pkitype << asym_key << smartCard;
	updateHeaders();
	loadContainer();
}

void db_key::loadContainer()
{
	XSqlQuery q;

	db_base::loadContainer();
	foreach(pki_key *key, Store.getAll<pki_key>())
		key->setUcount(0);

	SQL_PREPARE(q, "SELECT pkey, COUNT(*) FROM x509super WHERE pkey IS NOT NULL GROUP by pkey");
	q.exec();
	while (q.next()) {
		pki_key *key = Store.lookupPki<pki_key>(q.value(0));
		if (!key) {
			qDebug() << "Unknown key" << q.value(0).toULongLong();
			continue;
		}
		key->setUcount(q.value(1).toInt());
	}
	XCA_SQLERROR(q.lastError());
}

dbheaderList db_key::getHeaders()
{
	dbheaderList h = db_base::getHeaders();
	h <<	new dbheader(HD_key_type, true, tr("Type")) <<
		new num_dbheader(HD_key_size, true, tr("Size")) <<
#ifndef OPENSSL_NO_EC
		new dbheader(HD_key_curve, false,tr("EC Group")) <<
#endif
		new num_dbheader(HD_key_use, true, tr("Use")) <<
		new dbheader(HD_key_passwd, true, tr("Password"));
	return h;
}

pki_base *db_key::newPKI(enum pki_type type)
{
	if (type == asym_key)
		return new pki_evp("");
	return new pki_scard("");
}

QList<pki_key *> db_key::getAllKeys()
{
	return Store.sqlSELECTpki<pki_key>("SELECT item from public_keys" +
			IndexCheck::avoidIndex());
}

QList<pki_key *> db_key::getUnusedKeys()
{
	QString select = "SELECT public_keys.item FROM public_keys "
		"LEFT OUTER JOIN x509super ON x509super.pkey= public_keys.item "
		"WHERE x509super.item IS NULL";
	/* as in db_base::loadContainer(): the subquery gets an index of its
	 * own, NOT INDEXED in the join itself would be quadratic */
	if (IndexCheck::anyProblem()) {
		select.replace("public_keys LEFT",
			"public_keys NOT INDEXED LEFT");
		select.replace("JOIN x509super ON",
			"JOIN (SELECT * FROM x509super NOT INDEXED "
			"LIMIT -1 OFFSET 0) AS x509super ON");
	}
	return Store.sqlSELECTpki<pki_key>(select);
}

void db_key::remFromCont(pki_base *pki)
{
	db_base::remFromCont(pki);

	/* memory only, after a commit or in a rollback: nothing is thrown */
	try {
		QList<pki_x509super*> items = Store.sqlSELECTpki<pki_x509super>(
			"SELECT item FROM x509super WHERE pkey is NULL");
		foreach(pki_x509super *x509s, items) {
			x509s->setRefKey(NULL);
		}
	} catch (errorEx &ex) {
		database_model::loadFailed(ex.getString());
	}
	/* "UPDATE x509super SET pkey=NULL WHERE pkey=?" done in
	 * pki->deleteSqlData() */
}

void db_key::inToCont(pki_base *pki)
{
	db_base::inToCont(pki);
	pki_key *key = static_cast<pki_key*>(pki);
	unsigned hash = key->hash();
	QList<pki_x509super*> items = Store.sqlSELECTpki<pki_x509super>(
		"SELECT item FROM x509super" + IndexCheck::avoidIndex() +
		" WHERE pkey IS NULL AND key_hash=?",
		QList<QVariant>() << QVariant(hash));
	XSqlQuery q;
	SQL_PREPARE(q, "UPDATE x509super" + IndexCheck::avoidIndex() +
			" SET pkey=? WHERE item=?");
	q.bindValue(0, key->getSqlItemId());
	foreach(pki_x509super *x509s, items) {
		if (!x509s->compareRefKey(key))
			continue;
		/* Found item matching this key */
		pki_key *old = x509s->getRefKey();
		x509s->setRefKey(key);
		DbTransaction::onRollback([x509s, old]() {
			x509s->setRefKey(old);
		});
		q.bindValue(1, x509s->getSqlItemId());
		AffectedItems(x509s->getSqlItemId());
		execOrThrow(q, tr("The key could not be linked to '%1'")
				.arg(x509s->getIntName()));
	}
}

pki_base* db_key::insert(pki_base *item)
{
	pki_key *lkey = dynamic_cast<pki_key *>(item);
	pki_key *oldkey;

	oldkey = static_cast<pki_key *>(getByReference(lkey));
	if (oldkey != NULL) {
		if ((oldkey->isPrivKey() && lkey->isPrivKey()) || lkey->isPubKey()){
			XCA_INFO(
			tr("The key is already in the database as:\n'%1'\nand is not going to be imported").arg(oldkey->getIntName()));
			delete lkey;
			return NULL;
		} else {
			XCA_INFO(
			tr("The database already contains the public part of the imported key as\n'%1\nand will be completed by the new, private part of the key").arg(oldkey->getIntName()));
		}
	}
	return insertKey(lkey, oldkey);
}

pki_key *db_key::insertKey(pki_key *lkey, pki_key *oldkey)
{
	pki_evp *evp = dynamic_cast<pki_evp*>(lkey);

	if (evp)
		evp->setOwnPass(pki_evp::ptCommon);
	if (oldkey) {
		lkey->setComment(oldkey->getComment());
		lkey->selfComment(tr("Extending public key from %1 by imported key '%2'")
			.arg(oldkey->getInsertionDate().toPretty())
			.arg(lkey->getIntName()));
		lkey->setIntName(oldkey->getIntName());
		/* part of the import, which audits it (outcome completed).
		 * A deletion, as deleteItems() (BTD-372) */
		IndexCheck::gateDeletion();
		removeItem(oldkey);
	}
	return dynamic_cast<pki_key *>(insertPKI(lkey));
}

pki_key *db_key::replaceWithToken(const ServiceContext &ctx, pki_key *key,
				pki_key *card)
{
	/* The software key is destroyed below: never for a card with another
	 * public key, nor for one the token has not signed with (BTD-334) */
	pki_scard *token = dynamic_cast<pki_scard *>(card);
	QString code, why;
	if (EVP_PKEY_eq(key->getPubKey(), card->getPubKey()) != 1) {
		ign_openssl_error();
		code = "token_key_mismatch";
		why = tr("The key on the token is not the key '%1': their "
			"public keys differ. The key stays in the database.");
	} else if (!token || !token->provenOnToken()) {
		code = "token_key_unproven";
		why = tr("The token has not shown that it holds the private "
			"key of '%1'. The key stays in the database.");
	}
	if (!code.isEmpty()) {
		serviceError err(code, why.arg(key->getIntName()));
		AuditLog::appendFailure(ctx, AuditLog::actionDelete,
			auditObjectType(key), key->getSqlItemId().toString(),
			AuditParams().set("name", key->getIntName()), err.code);
		throw err;
	}

	/* One transaction (BTD-217): the delete of the software key and
	 * its audit entry join it, the token key relinks its certificates
	 * and requests by key hash when it is stored (inToCont()), and a
	 * failed store rolls the delete back, in memory too (the delete
	 * frees the key only after the COMMIT) */
	Transaction;
	TransThrow();
	deleteItems(ctx, { key });
	pki_key *stored = dynamic_cast<pki_key *>(insertPKI(card));
	TransCommitThrow();
	return stored;
}

void db_key::keyParams(AuditParams &params, pki_key *key)
{
	params.set("key_type", key->getKeyTypeString());
	params.set("key_size", EVP_PKEY_bits(key->getPubKey()));
#ifndef OPENSSL_NO_EC
	if (key->getKeyType() == EVP_PKEY_EC)
		params.set("curve", OBJ_nid2sn(key->ecParamNid()));
#endif
}

/* RSA and DSA above it fail at once (BTD-113): RSA:65536 runs for hours,
 * and OpenSSL refuses public-key operations with keys above 16384 bit */
static const int maxKeySize = 16384;

static AuditParams keyjobParams(const keyjob &task, const QString &name)
{
	AuditParams p;
	p.set("name", name);
	if (!task.ktype.name.isEmpty())
		p.set("key_type", task.ktype.name);
	/* only what was requested for a real type: no size for an unknown
	 * type, an EC job without a known curve or a fixed type (BTD-184) */
	if (task.isEC()) {
		if (task.ec_nid != NID_undef)
			p.set("curve", OBJ_nid2sn(task.ec_nid));
	} else if (task.ktype.isValid() && !task.isFixed()) {
		p.set("key_size", task.size);
	}
	return p;
}

pki_key *db_key::generate(const keyjob &task, const QString &name,
			AuditParams &params, const ServiceContext &ctx)
{
	pki_key *key = nullptr, *stored = nullptr;

	if (task.ktype.type == -1)
		throw serviceError("invalid_key_type", tr("Unknown key type"));
	/* "ML-DSA-65:2048": rejected, not dropped (BTD-16) */
	if (task.isFixed() && task.size <= 0)
		throw serviceError("invalid_key_size",
			tr("The key type %1 takes no size or curve")
			.arg(task.ktype.name));
	if (!task.isEC() && !task.isFixed() && task.size < 32)
		throw serviceError("invalid_key_size", tr("Key size too small !"));
	if (!task.isEC() && !task.isFixed() && task.size > maxKeySize)
		throw serviceError("invalid_key_size",
			tr("The key size %1 bit is above the limit of %2 bit")
			.arg(task.size).arg(maxKeySize));
	/* OpenSSL's DSA paramgen fails below 512 bit with nothing but
	 * "provider keymgmt failure", so the service names it (BTD-113) */
	if (task.ktype.type == EVP_PKEY_DSA && task.size < 512)
		throw serviceError("invalid_key_size",
			tr("DSA keys need at least 512 bit"));
	if (!keyjob(task).isValid())    /* isValid() is not const */
		throw serviceError("invalid_curve", tr("Unknown EC curve"));

    try {
	if (task.isToken()) {
		key = new pki_scard(name);
	} else {
		key = new pki_evp(name);
	}
	/* outside the transaction: may take long and may use a token */
	key->generate(task);
	key->pkiSource = generated;
	if (key->getIntName().isEmpty())
		key->autoIntName(name);

	Transaction;
	TransThrow();

	keyParams(params, key);
	params.set("name", key->getIntName());
	params.set("fingerprint", key->fingerprint("der sha256"));

	if (getByReference(key))
		throw serviceError("duplicate_key",
			tr("The key already exists in the database"));
	/* a write error throws with the key still ours (BTD-50) */
	stored = dynamic_cast<pki_key*>(insert(key));
	key = nullptr;
	AuditLog::append(ctx, "key.generate", "key",
			stored->getSqlItemId().toString(), params);
	TransCommitThrow();
    }
    catch (...) {
	delete key;
	/* rolled back and unstored: the object is ours again (BTD-130) */
	if (stored && !isStored(stored))
		delete stored;
	throw;
    }
    return stored;
}

/* RSA and DSA outside 1024..8192 bit need the confirmation "key.size";
 * a size the service refuses anyway is not asked about (BTD-113), and
 * an unknown type is rejected by the service, not asked about (BTD-106) */
static bool unusualSize(const keyjob &task)
{
	return task.ktype.isValid() && !task.isEC() && !task.isFixed() &&
		task.size >= 32 && task.size <= maxKeySize &&
		(task.size < 1024 || task.size > 8192);
}

/* The denied entry of an unconfirmed key size; nothing is generated */
[[noreturn]] static void refuseSize(const ServiceContext &ctx, const keyjob &task,
			const QString &name, const confirmationError &err)
{
	AuditParams params = keyjobParams(task, name);
	params.set("question", err.question);
	AuditLog::appendFailure(ctx, "key.generate", "key", QString(),
				params, "confirmation_required", "denied");
	throw err;
}

pki_key *db_key::newKey(const ServiceContext &ctx, const keyjob &task,
			const QString &name)
{
	/* the caller asked, or passes the answer of its own caller
	 * (REST, EST, CMP) in ctx (BTD-116) */
	if (unusualSize(task) && !ctx.isConfirmed("key.size"))
		refuseSize(ctx, task, name, confirmationError("key.size",
			tr("The key size %1 needs the confirmation 'key.size'")
			.arg(task.size)));
	AuditParams params = keyjobParams(task, name);
	try {
		return generate(task, name, params, ctx);
	} catch (serviceError &err) {
		/* after the rollback, so the entry is kept (lib/audit.h) */
		AuditLog::appendFailure(ctx, "key.generate", "key",
				QString(), params, err.code);
		throw;
	} catch (...) {
		/* errorEx (OpenSSL, token, database) and anything else */
		AuditLog::appendFailure(ctx, "key.generate", "key",
				QString(), params, "internal_error");
		throw;
	}
}

pki_key *db_key::newKey(const keyjob &task, const QString &name,
			bool reportErrors)
{
	pki_key *key = NULL;
	ServiceContext ctx = ServiceContext::localUser(
				ServiceContext::processChannel);

	if (unusualSize(task)) {
		try {
			if (!xcaWarning::confirm(ctx, "key.size",
				tr("You are sure to create a key of the size: %1 ?").arg(task.size)))
				return NULL;
		} catch (confirmationError &err) {
			/* xca --no-gui without --yes: the message names
			 * --yes and --confirm */
			refuseSize(ctx, task, name, err);
		}
	}
	try {
		key = newKey(ctx, task, name);
		emit keyDone(key);
		createSuccess(key);
	} catch (errorEx &err) {
		if (!reportErrors)
			throw;
		key = NULL;
		XCA_ERROR(err);
	}
	return key;
}

int db_key::exportFlags(pki_base *pki) const
{
	int disable_flags = 0;

	pki_key *key = dynamic_cast<pki_key *>(pki);

	if (!key)
		return 0;

	int keytype = key->getKeyType();
	if (keytype != EVP_PKEY_RSA && keytype != EVP_PKEY_DSA)
		disable_flags |= F_PVK;
	/* Ed25519, Ed448, ML-DSA, SLH-DSA: PKCS#8 only */
	if (::keytype::byType(keytype).fixed())
		disable_flags |= F_TRADITION;
	if (!key->SSH2_compatible())
		disable_flags |= F_SSH2;

	if (key->isPubKey() || key->isToken())
		disable_flags |= F_PRIVATE;
	if (keytype != EVP_PKEY_RSA && key->getJWKcrv().isEmpty())
		disable_flags |= F_JWK;

	return disable_flags;
}

const pki_export *db_key::clipboardFormat() const
{
	return pki_export::by_id(Settings["KeyFormat"]);
}

void db_key::writeItem(pki_base *pki, const pki_export *xport,
			QIODevice &file, const Passwd &pass,
			const ExportOptions &opts) const
{
	const EVP_CIPHER *algo = NULL;
	pki_key *key = dynamic_cast<pki_key *>(pki);
	pki_evp *privkey = dynamic_cast<pki_evp *>(key);

	if (!key)
		return;
	if (xport->match_all(F_CRYPT))
		algo = EVP_aes_256_cbc();

	if (privkey && xport->match_all(F_DER | F_PRIVATE))
		privkey->writeKey(file, NULL, pass, false, opts);
	else if (privkey && xport->match_all(F_PEM | F_PRIVATE))
		privkey->writeKey(file, algo, pass, true, opts);
	else if (xport->match_all(F_DER))
		key->writePublic(file, false);
	else if (xport->match_all(F_PEM))
		key->writePublic(file, true);
	else if (privkey && xport->match_all(F_PKCS8))
		privkey->writePKCS8(file, algo, pass, true, opts);
	else if (privkey && xport->match_all(F_SSH2 | F_PRIVATE))
		privkey->writeSSH2private(file);
	else if (xport->match_all(F_SSH2))
		key->writeSSH2public(file);
	else if (privkey && xport->match_all(F_PVK))
		privkey->writePVKprivate(file);
	else
		db_base::writeItem(pki, xport, file, pass, opts);
}

void db_key::updateKeyEncryptionScheme()
{
	bool common_success = true;
	/* It writes: only after a verified open (BTD-246) */
	if (!ServiceContext::processPasswordVerified ||
	    !pki_evp::validateDatabasePassword(pki_evp::sessionPassword()))
		return;
	if (Settings["legacy-keys-updated"])
		return;

	QList<pki_evp *> privates, withOwnPassword;
	/* at the open: an unreadable list is left for the next one, the
	 * database still opens */
	try {
		privates = Store.sqlSELECTpki<pki_evp>(
				"SELECT item from private_keys");
	} catch (errorEx &ex) {
		database_model::loadFailed(ex.getString());
		return;
	}

	qDebug() << "Updating encryption scheme of" << privates.size() << "keys";

	Transaction;
	if (!TransBegin())
		return;

	for (pki_evp *key : privates) {
		if (key->isPubKey()) {
			qWarning() << "BUG: private key" << key << "is not private";
			continue; // Should not happen
		}
		bool conv_success = key->updateLegacyEncryption();
		if (!conv_success && key->getOwnPass() == pki_key::ptPrivate) {
			withOwnPassword << key;
		} else {
			common_success &= conv_success;
		}
	}
	qDebug() << "Success:" << common_success << "Legacy keys:"
			<< withOwnPassword.size();
	ign_openssl_error();
	/* not stored: tried again on the next open */
	if (!TransCommit())
		common_success = false;
	if (withOwnPassword.size() > 0) {
		QString items;
		for (pki_evp *key : withOwnPassword)
			items += "'" + key->getIntName() + "' ";
		XCA_WARN(tr("Internal key update: The keys: %1 must be updated once by resetting and setting its private password").arg(items));
	}
	if (common_success && withOwnPassword.isEmpty())
		Settings["legacy-keys-updated"] = true;
}

void db_key::changeDatabasePassword(const Passwd &pass)
{
	QString salt = Entropy::makeSalt();
	QString passhash = pki_evp::sha512passwT(pass, salt);
	bool secretsKept = true;

    try {
	/* The keys are read with the write lock: one that another process
	 * adds after that waits, and is refused there (BTD-349) */
	Transaction;
	TransThrow();
	pki_evp::checkSessionPassword();
	QList<pki_evp*> key_list = Store.sqlSELECTpki<pki_evp>(
		"SELECT item FROM private_keys WHERE ownPass=0");
	/* a key whose row was left out on open (BTD-95) is not in the
	 * store and would keep the old password under the new hash */
	XSqlQuery q("SELECT COUNT(*) FROM private_keys WHERE ownPass=0");
	bool counted = q.first();
	/* without the count nobody knows that all keys are here */
	if (q.lastError().isValid())
		throwSqlError(q.lastError(), tr("The private keys "
			"cannot be counted"));
	if (counted && q.value(0).toInt() != key_list.size())
		throw serviceError("database_incomplete", tr("%1 private "
			"key(s) of the database could not be loaded; the "
			"password is not changed").arg(q.value(0).toInt() -
				key_list.size()));

	foreach(pki_evp *key, key_list) {
		EVP_PKEY *evp = key->decryptKey();
		key->set_evp_key(evp);
		key->encryptKey(pass.constData());
		/* not stored: the key would stay encrypted with the
		 * old password under the new hash (BTD-95) */
		if (!key->sqlUpdatePrivateKey())
			throw errorEx(tr("The private key '%1' was not "
				"stored with the new password")
				.arg(key->getIntName()));
	}
	AuditKey::reencrypt(pass);
	secretsKept = Enrollment::reencrypt(pass);
	Settings["pwhash"] = passhash;
	if (!TransCommit())
		throw errorEx(tr("The new password was not stored"));
    } catch (...) {
		/* The nested settings::set() changed memory before the
		 * outer commit failed: read the settings again (BTD-142) */
		Settings.clear();
		throw;
    }
	/* the session's key context from now on (BTD-72) */
	if (KeyContext *keys = KeyContext::session()) {
		keys->passHash = passhash;
		keys->password = pass;
	}
	if (!secretsKept) {
		QString text = tr("The secrets of the enrollment registrations "
			"stay unreadable: another program changed the password "
			"of the database before");
		/* the status bar would cut it off */
		if (IS_GUI_APP)
			XCA_WARN(text);
		else
			xcaWarning::codeWarning("enrollment_unavailable", text);
	}
}

void db_key::setOwnPass(QModelIndex idx, enum pki_key::passType x)
{
	pki_evp *targetKey = fromIndex<pki_evp>(idx);
	enum pki_key::passType old_type;

	if (!idx.isValid() || !targetKey)
		return;
	if (targetKey->isToken()) {
		throw errorEx(tr("Tried to change password of a token"));
	}
	old_type = targetKey->getOwnPass();
	targetKey->setOwnPass(x);
	try {
		if (!targetKey->sqlUpdatePrivateKey())
			targetKey->revertOwnPass(old_type);
	} catch (...) {
		targetKey->revertOwnPass(old_type);
		throw;
	}
}
