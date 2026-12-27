/* vi: set sw=4 ts=4:
 *
 * Signed audit checkpoints (BTD-37): checkpoint every N entries and on
 * export, verify() against a recomputed chain, the audit key refused for
 * certificates, requests and CRLs, the exported signatures checked with
 * the openssl program, and key rotation. Tampered checkpoint structures
 * (BTD-110): removed checkpoints and keys, a checkpoint that does not
 * sign its predecessor, changed checkpoint metadata, a missing key.
 * A failing automatic checkpoint never takes the caller's change with
 * it, and never asks for the password (BTD-111). An export of a log in
 * one of those states is read-only instead of failing, and the audit key
 * is stored with an explicit PBKDF2 count (BTD-112). The tail rule takes
 * its interval from the last signed checkpoint, not from the setting
 * (BTD-133).
 */

#include <QThread>
#include <QDir>
#include <QFile>
#include <QJsonDocument>
#include <QProcess>
#include <QSqlDatabase>
#include <QSqlQuery>
#include <QSqlRecord>
#include <QTemporaryDir>

#include <cstring>
#include <functional>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include "lib/test_seams.h"
#include "lib/BioByteArray.h"
#include "lib/PwDialogCore.h"
#include "lib/audit.h"
#include "lib/audit_key.h"
#include "lib/database_model.h"
#include "lib/db_crl.h"
#include "lib/db_key.h"
#include "lib/db_x509.h"
#include "lib/db_x509req.h"
#include "lib/entropy.h"
#include "lib/exception.h"
#include "lib/importexport.h"
#include "lib/issuance.h"
#include "lib/pki_crl.h"
#include "lib/pki_evp.h"
#include "lib/pki_export.h"
#include "lib/pki_x509.h"
#include "lib/pki_x509req.h"
#include "lib/request.h"
#include "lib/settings.h"

#include "ServiceTestCase.h"

class test_service_checkpoint : public ServiceTestCase
{
	Q_OBJECT

	ServiceContext ctx{ ServiceContext::cli, "os:service-test" };
	QTemporaryDir dir{};

	/* What an attacker with sqlite3 can do */
	static void sql(const QString &statement)
	{
		QSqlQuery q(QSqlDatabase::database());
		QVERIFY2(q.exec(statement), CCHAR(q.lastError().text() +
					": " + statement));
	}
	static QVariant sqlValue(const QString &statement)
	{
		QSqlQuery q(QSqlDatabase::database());
		if (!q.exec(statement) || !q.next())
			return QVariant();
		return q.value(0);
	}
	void appendSample(int count);
	static QMap<QString, QStringList> tableRows();
	static QList<AuditEntry> byAction(const QString &action);
	static void recomputeFrom(qint64 seq);
	static void renumber();
	static void removeCheckpoints(bool keys);
	static void setParams(qint64 seq, const QVariantMap &params);
	static AuditEntry forgeEntry(const QString &action,
			const QString &objectId, const QVariantMap &params);
	static EVP_PKEY *auditPrivateKey();
	static QByteArray publicPem(EVP_PKEY *pkey);
	static QString signature(EVP_PKEY *pkey, const QVariantMap &params);
	static QString errorCode(std::function<void()> call);
	/* the text of the error errorCode() caught last */
	static QString errorText;
	static int storedIterations();
	QString writeFile(const QString &name, const QByteArray &data);
	QString keyAtCheckpoint(int n, const QString &name);
	void changeFile(const QStringList &statements);
	void changeOpen(const QStringList &statements);
	QStringList lyingIndex(const QString &name, const QString &content,
			const QString &claimed,
			const QString &table = "audit_log");
	QStringList seqWithoutKey();
	qint64 indexedCheckpoint();
#ifdef OPENSSL_PROGRAM
	QByteArray openssl(const QStringList &args, int *exitCode,
			const QByteArray &input = QByteArray());
	void opensslVerifiesExport(const QByteArray &jsonl, int expected);
#endif

  private slots:
	void checkpointEveryN();
	void checkpointAfterConfirmedOperation();
	void defaultInterval();
	void recomputedChain_data();
	void recomputedChain();
	void unannouncedKey();
	void tamperedStructure_data();
	void tamperedStructure();
	void unsignedTailLimit();
	void unannouncedKeyAlone();
	void forgedDeletionNotSigned();
	void intervalClamped();
	void setInterval();
	void setIntervalRange_data();
	void setIntervalRange();
	void setIntervalNeedsVerifiedOpen();
	void intervalSigned();
	void raisedIntervalHidesNoDeletion();
	void intervalChangeKeepsLogValid();
	void adoptUnanchored_data();
	void adoptUnanchored();
	void baselineException_data();
	void baselineException();
	void missingCurrentKey_data();
	void missingCurrentKey();
	void auditKeyNotUsableForSigning();
	void exportSignsCheckpoint();
	void exportWithoutPassword();
	void exportCountMatchesVerify();
	void logReadInParts();
	void writeDuringVerify();
	void shortEndOfLog_data();
	void shortEndOfLog();
	void seqDoesNotGrow();
	void rowsBetweenTheParts_data();
	void rowsBetweenTheParts();
	void numberThatIsRounded();
	void revocationInTheIndex();
	void readErrorDuringVerify_data();
	void readErrorDuringVerify();
	void tailGoneDuringVerify_data();
	void tailGoneDuringVerify();
	void exportWithWrongPassword();
	void noPasswordKeepsEntry();
	void checkpointFailureAfterWrite();
	void checkpointRowFailsWithKey();
	void rotationRetireFails();
	void checkpointDatabaseErrorReachesCaller();
	void failureEntryKeepsErrorCode();
	void exportCheckpointWriteFails();
	void unusableKeyKeepsChange();
	void automaticCheckpointNeverAsks();
	void skippedCheckpointNotice();
	void skippedCheckpointNoticeMissingKey();
	void skippedCheckpointNoticeSigning();
	void failedCheckpointNotRetried_data();
	void failedCheckpointNotRetried();
	void neverSignsBrokenTail();
	void forensicExport_data();
	void forensicExport();
	void auditKeyIterations();
	void oldKeyStillSigns();
	void emptyPasswordSigns();
	void keyRotation();
	void pinRewrittenLog();
	void pinFollowsRotation();
	void pinMinCheckpoint();
	void pinCheckpointHash_data();
	void pinCheckpointHash();
	void pinCheckpointText_data();
	void pinCheckpointText();
	void deletedCheckpointsNotSignedOver_data();
	void deletedCheckpointsNotSignedOver();
	void gapOfEarlierVersion();
	void lateCheckpoint_data();
	void lateCheckpoint();
	void ownEntriesHideNoGap();
	void entriesOfOthersBetween_data();
	void entriesOfOthersBetween();
	void rotationOfDamagedLog_data();
	void rotationOfDamagedLog();
	void rotationLateAndBesideAWriter();
	void adoptionBeforeRotation();
	void orphanAnnouncement_data();
	void orphanAnnouncement();
	void adoptionNeedsKeyOfChain_data();
	void adoptionNeedsKeyOfChain();
	void checkpointInOtherCase();
	void checkpointOfTheIndex_data();
	void checkpointOfTheIndex();
	void replayedCheckpoint();
	void checkpointOfOtherProcess();
	void checkpointOutOfRange_data();
	void checkpointOutOfRange();
	void hiddenCheckpoint_data();
	void hiddenCheckpoint();
	void checkpointOfForeignKey();
	void invalidAnnouncement_data();
	void invalidAnnouncement();
	void forgedCheckpointNotSigned();
	void ownRunAfterRollback_data();
	void ownRunAfterRollback();
	void bulkWithRaisedInterval();
	void checkpointWithoutInterval();
	void droppedEntryFails_data();
	void droppedEntryFails();
	void droppedCheckpointFails();
	void removingSchemaFails_data();
	void removingSchemaFails();
	void passwordChange();
	void reservedActions();
	void opensslCli();
};

void test_service_checkpoint::appendSample(int count)
{
	for (int i = 1; i <= count; i++) {
		AuditParams p;
		p.set("name", QString("key-%1").arg(i));
		AuditLog::append(ctx, "key.generate", "key",
				QString::number(i), p);
	}
}

/* Every row of every table as text, sorted per table */
QMap<QString, QStringList> test_service_checkpoint::tableRows()
{
	QMap<QString, QStringList> rows;
	QSqlQuery q(QSqlDatabase::database());

	q.exec("SELECT name FROM sqlite_master WHERE type='table'");
	while (q.next()) {
		QSqlQuery c(QSqlDatabase::database());
		c.exec(QString("SELECT * FROM %1").arg(q.value(0).toString()));
		QStringList list;
		while (c.next()) {
			QStringList cols;
			for (int i = 0; i < c.record().count(); i++)
				cols << c.value(i).toString();
			list << cols.join("|");
		}
		list.sort();
		rows[q.value(0).toString()] = list;
	}
	return rows;
}

QList<AuditEntry> test_service_checkpoint::byAction(const QString &action)
{
	QList<AuditEntry> list;
	for (const AuditEntry &e : AuditLog::entries())
		if (e.action == action)
			list << e;
	return list;
}

/* Recomputes prev_hash and hash from entry seq on, as an attacker who
 * changed entry seq would */
void test_service_checkpoint::recomputeFrom(qint64 seq)
{
	QByteArray prev = AuditLog::genesisHash;
	for (AuditEntry e : AuditLog::entries()) {
		if (e.seq >= seq) {
			e.prevHash = prev;
			e.hash = e.computeHash();
			sql(QString("UPDATE audit_log SET prev_hash='%1', hash='%2' "
				"WHERE seq=%3").arg(QString::fromLatin1(e.prevHash))
				.arg(QString::fromLatin1(e.hash)).arg(e.seq));
		}
		prev = e.hash;
	}
}

/* Closes the gaps of deleted entries: seq 1, 2, ... in the old order */
void test_service_checkpoint::renumber()
{
	qint64 seq = 1;
	for (const AuditEntry &e : AuditLog::entries())
		sql(QString("UPDATE audit_log SET seq=%1 WHERE seq=%2")
			.arg(seq++).arg(e.seq));
}

/* The review's reproduction of BTD-110: every checkpoint and announcement
 * gone (keys: audit_keys too), the rest renumbered and rehashed */
void test_service_checkpoint::removeCheckpoints(bool keys)
{
	sql(QString("DELETE FROM audit_log WHERE action IN ('%1','%2')")
		.arg(AuditLog::actionKeyCreate).arg(AuditLog::actionCheckpoint));
	if (keys)
		sql("DELETE FROM audit_keys");
	renumber();
	recomputeFrom(1);
}

void test_service_checkpoint::setParams(qint64 seq, const QVariantMap &params)
{
	sql(QString("UPDATE audit_log SET params='%1' WHERE seq=%2")
		.arg(QString::fromUtf8(AuditLog::canonicalJson(params))).arg(seq));
}

/* Appends a chained entry with sqlite3, bypassing append() and its
 * reserved actions */
AuditEntry test_service_checkpoint::forgeEntry(const QString &action,
		const QString &objectId, const QVariantMap &params)
{
	AuditEntry last = AuditLog::entries().last();
	AuditEntry e;
	e.seq = last.seq + 1;
	e.prevHash = last.hash;
	e.time = AuditLog::rfc3339(QDateTime::currentDateTimeUtc());
	e.actor = "os:mallory";
	e.channel = "cli";
	e.action = action;
	e.objectType = "audit_key";
	e.objectId = objectId;
	e.params = params;
	e.result = "success";
	e.hash = e.computeHash();
	QSqlQuery q(QSqlDatabase::database());
	q.prepare("INSERT INTO audit_log (seq, created, actor, channel, "
		"action, object_type, object_id, params, result, prev_hash, "
		"hash) VALUES (?,?,?,?,?,?,?,?,?,?,?)");
	q.addBindValue(e.seq);
	q.addBindValue(e.time);
	q.addBindValue(e.actor);
	q.addBindValue(e.channel);
	q.addBindValue(e.action);
	q.addBindValue(e.objectType);
	q.addBindValue(e.objectId);
	q.addBindValue(QString::fromUtf8(AuditLog::canonicalJson(e.params)));
	q.addBindValue(e.result);
	q.addBindValue(QString::fromLatin1(e.prevHash));
	q.addBindValue(QString::fromLatin1(e.hash));
	if (!q.exec())
		qWarning() << "forgeEntry:" << q.lastError().text();
	return e;
}

QByteArray test_service_checkpoint::publicPem(EVP_PKEY *pkey)
{
	BioByteArray pem;
	PEM_write_bio_PUBKEY(pem, pkey);
	return pem.byteArray();
}

/* The Base64 signature of a checkpoint with params, as signHead() makes it */
QString test_service_checkpoint::signature(EVP_PKEY *pkey,
					const QVariantMap &params)
{
	QByteArray data = AuditLog::checkpointPayload(params);
	EVP_MD_CTX *ctx = EVP_MD_CTX_new();
	size_t len = 0;
	QByteArray sig;
	if (EVP_DigestSignInit_ex(ctx, NULL, NULL, NULL, NULL, pkey, NULL) &&
	    EVP_DigestSign(ctx, NULL, &len,
			(const unsigned char *)data.constData(), data.size())) {
		sig.resize(len);
		EVP_DigestSign(ctx, (unsigned char *)sig.data(), &len,
			(const unsigned char *)data.constData(), data.size());
		sig.resize(len);
	}
	EVP_MD_CTX_free(ctx);
	return QString::fromLatin1(sig.toBase64());
}

/* The current audit private key, read and decrypted from a copy of
 * audit_keys: what someone with the database file and its password has */
EVP_PKEY *test_service_checkpoint::auditPrivateKey()
{
	QByteArray der = QByteArray::fromBase64(sqlValue(
		"SELECT private FROM audit_keys WHERE retired=0").toByteArray());
	X509_SIG *p8 = d2i_PKCS8_bio(BioByteArray(der).ro(), NULL);
	if (!p8)
		return nullptr;
	PKCS8_PRIV_KEY_INFO *inf = PKCS8_decrypt(p8, dbPassword,
					strlen(dbPassword));
	X509_SIG_free(p8);
	if (!inf) {
		ERR_clear_error();
		return nullptr;
	}
	EVP_PKEY *pkey = EVP_PKCS82PKEY(inf);
	PKCS8_PRIV_KEY_INFO_free(inf);
	return pkey;
}

QString test_service_checkpoint::errorText;

QString test_service_checkpoint::errorCode(std::function<void()> call)
{
	errorText.clear();
	try {
		call();
	} catch (serviceError &err) {
		errorText = err.getString();
		return err.code;
	} catch (errorEx &err) {
		errorText = err.getString();
		return "errorEx: " + err.getString();
	}
	return QString();
}

/* The PBKDF2 iteration count of the stored current audit key */
int test_service_checkpoint::storedIterations()
{
	QByteArray der = QByteArray::fromBase64(sqlValue(
		"SELECT private FROM audit_keys WHERE retired=0").toByteArray());
	const unsigned char *p = (const unsigned char *)der.constData();
	X509_SIG *p8 = d2i_X509_SIG(NULL, &p, der.size());
	int iter = -1;
	if (!p8)
		return iter;
	const X509_ALGOR *alg = nullptr;
	X509_SIG_get0(p8, &alg, NULL);
	PBE2PARAM *pbe2 = OBJ_obj2nid(alg->algorithm) != NID_pbes2 ? nullptr :
		(PBE2PARAM *)ASN1_TYPE_unpack_sequence(
			ASN1_ITEM_rptr(PBE2PARAM), alg->parameter);
	if (pbe2 && OBJ_obj2nid(pbe2->keyfunc->algorithm) == NID_id_pbkdf2) {
		PBKDF2PARAM *kdf = (PBKDF2PARAM *)ASN1_TYPE_unpack_sequence(
			ASN1_ITEM_rptr(PBKDF2PARAM), pbe2->keyfunc->parameter);
		if (kdf) {
			int prf = kdf->prf ? OBJ_obj2nid(kdf->prf->algorithm) :
					NID_hmacWithSHA1;
			if (prf == NID_hmacWithSHA256 && OBJ_obj2nid(
				pbe2->encryption->algorithm) == NID_aes_256_cbc)
				iter = ASN1_INTEGER_get(kdf->iter);
			PBKDF2PARAM_free(kdf);
		}
	}
	PBE2PARAM_free(pbe2);
	X509_SIG_free(p8);
	return iter;
}

QString test_service_checkpoint::writeFile(const QString &name,
					const QByteArray &data)
{
	QString path = dir.filePath(name);
	QFile f(path);
	if (f.open(QIODevice::WriteOnly))
		f.write(data);
	return path;
}

/* Calls db_key::newKey() so that its audit entry is entry n of the chain
 * and triggers the automatic checkpoint (interval n) */
QString test_service_checkpoint::keyAtCheckpoint(int n, const QString &name)
{
	Settings["audit_checkpoint_interval"] = n;
	appendSample(n - 1);
	return errorCode([&]() {
		Database.model<db_key>()->newKey(ctx,
				keyjob("EC:prime256v1"), name);
	});
}

void test_service_checkpoint::checkpointFailureAfterWrite()
{
	/* Fault injection in the last write of the first checkpoint, the
	 * checkpoint row after the key and its announcement (BTD-144: the
	 * signature is made before any write since BTD-111, so the old
	 * injection, the private part dropped after the announcement, no
	 * longer fired). On dfa29716 the failure rolled back the nested
	 * transaction, append() swallowed it and newKey() returned the
	 * key: success with neither the key nor its entry in the database
	 * (BTD-111). Now the caller sees it and nothing is stored. */
	sql(QString("CREATE TEMP TRIGGER fault BEFORE INSERT ON audit_log "
		"WHEN NEW.action='%1' BEGIN "
		"SELECT RAISE(ABORT, 'BTD-144 checkpoint row'); END")
		.arg(AuditLog::actionCheckpoint));
	QString code = keyAtCheckpoint(3, "victim");
	/* typed since BTD-214, with the reason of the database */
	QCOMPARE(code, QString("database_error"));
	QVERIFY2(errorText.contains("BTD-144 checkpoint row"), CCHAR(errorText));

	reopenDatabase();
	QCOMPARE(sqlValue("SELECT COUNT(*) FROM items WHERE name='victim'")
			.toInt(), 0);
	QCOMPARE(sqlValue("SELECT COUNT(*) FROM audit_keys").toInt(), 0);
	QList<AuditEntry> list = AuditLog::entries();
	QCOMPARE(list.size(), 3);
	QCOMPARE(list[2].result, QString("failure"));
	QVERIFY(byAction(AuditLog::actionKeyCreate).isEmpty());
	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
}

void test_service_checkpoint::checkpointRowFailsWithKey()
{
	/* The checkpoint row of a later checkpoint, signed with the stored
	 * key, fails to write: the caller's transaction is rolled back with
	 * it and the caller sees the error (BTD-144) */
	Settings["audit_checkpoint_interval"] = 3;
	appendSample(3);
	QCOMPARE(byAction(AuditLog::actionCheckpoint).size(), 1);
	int before = AuditLog::entries().size();
	sql(QString("CREATE TEMP TRIGGER fault BEFORE INSERT ON audit_log "
		"WHEN NEW.action='%1' BEGIN "
		"SELECT RAISE(ABORT, 'BTD-144 checkpoint row'); END")
		.arg(AuditLog::actionCheckpoint));
	QString code = errorCode([&]() {
		Transaction;
		TransThrow();
		for (int i = 0; i < 3; i++)
			AuditLog::append(ctx, "key.generate", "key",
					QString::number(10 + i));
		TransCommitThrow();
	});
	/* typed since BTD-214, with the reason of the database */
	QCOMPARE(code, QString("database_error"));
	QVERIFY2(errorText.contains("BTD-144 checkpoint row"), CCHAR(errorText));
	QCOMPARE(AuditLog::entries().size(), before);
	sql("DROP TRIGGER fault");
	appendSample(3);
	QCOMPARE(byAction(AuditLog::actionCheckpoint).size(), 2);
	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
}

void test_service_checkpoint::rotationRetireFails()
{
	/* The old key cannot be retired after the rotation checkpoint was
	 * written: the rotation fails as a whole, no new key is announced
	 * and the old one keeps signing (BTD-144) */
	appendSample(2);
	AuditLog::checkpoint(ctx);
	QString key = AuditKey::current();
	int entries = AuditLog::entries().size();
	sql("CREATE TRIGGER fault BEFORE UPDATE ON audit_keys BEGIN "
		"SELECT RAISE(ABORT, 'BTD-144 retire'); END");
	QString code = errorCode([&]() { AuditLog::rotateKey(ctx); });
	/* typed since BTD-214, with the reason of the database */
	QCOMPARE(code, QString("database_error"));
	QVERIFY2(errorText.contains("BTD-144 retire"), CCHAR(errorText));
	QCOMPARE(AuditLog::entries().size(), entries);
	QCOMPARE(sqlValue("SELECT COUNT(*) FROM audit_keys").toInt(), 1);
	QCOMPARE(AuditKey::current(), key);
	sql("DROP TRIGGER fault");
	appendSample(1);
	AuditLog::checkpoint(ctx);
	QCOMPARE(byAction(AuditLog::actionKeyCreate).size(), 1);
	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
}

void test_service_checkpoint::checkpointDatabaseErrorReachesCaller()
{
	/* A database error while the checkpoint writes rolls back the
	 * caller's transaction with it: the caller must see the failure */
	/* TEMP: a trigger in the file is a finding (BTD-372) */
	sql("CREATE TEMP TRIGGER fault BEFORE INSERT ON audit_keys BEGIN "
		"SELECT RAISE(ABORT, 'BTD-111 checkpoint write'); END");
	QString code = keyAtCheckpoint(3, "victim");
	QCOMPARE(code, QString("database_error"));
	/* the checkpoint's error, not one of newKey() (BTD-143) */
	QVERIFY2(errorText.contains("BTD-111 checkpoint write"),
		CCHAR(errorText));
	/* nor in memory: on 9121ddcd the key stayed in store and view
	 * with the id of its rolled-back row (BTD-130) */
	for (pki_key *key : Store.getAll<pki_key>())
		QVERIFY(key->getIntName() != "victim");
	QCOMPARE(Database.model<db_key>()->rowCount(),
		Store.getAll<pki_key>().size());

	reopenDatabase();
	QCOMPARE(sqlValue("SELECT COUNT(*) FROM items WHERE name='victim'")
			.toInt(), 0);
	QCOMPARE(sqlValue("SELECT COUNT(*) FROM audit_keys").toInt(), 0);
	/* the failure entry that newKey() appends after the rollback */
	QList<AuditEntry> list = AuditLog::entries();
	QCOMPARE(list.size(), 3);
	QCOMPARE(list[2].result, QString("failure"));
	QVERIFY(AuditLog::verify().ok());
}

/* The failure entry of a service function is appended after the
 * rollback, outside any transaction, and its checkpoint fails while
 * writing. On 9121ddcd append() threw that error anyway, and the caller
 * got "errorEx" instead of the function's own code (BTD-143). The entry
 * is committed; the next entry tries the checkpoint again. */
void test_service_checkpoint::failureEntryKeepsErrorCode()
{
	Settings["audit_checkpoint_interval"] = 3;
	appendSample(2);
	sql("CREATE TEMP TRIGGER fault BEFORE INSERT ON audit_keys BEGIN "
		"SELECT RAISE(ABORT, 'BTD-143 checkpoint write'); END");
	QString code = errorCode([&]() {
		Database.model<db_key>()->deleteItems(ctx, {});
	});
	QCOMPARE(code, QString("nothing_to_delete"));

	QList<AuditEntry> list = AuditLog::entries();
	QCOMPARE(list.size(), 3);
	QCOMPARE(list[2].action, QString("object.delete"));
	QCOMPARE(list[2].result, QString("failure"));
	QCOMPARE(list[2].errorCode, QString("nothing_to_delete"));
	QCOMPARE(byAction(AuditLog::actionCheckpoint).size(), 0);
	QVERIFY(AuditLog::verify().ok());

	sql("DROP TRIGGER fault");
	appendSample(1);
	QCOMPARE(byAction(AuditLog::actionCheckpoint).size(), 1);
}

/* An export appends its entries inside its own transaction, before the
 * file is written (BTD-114). A checkpoint that fails while writing rolls
 * that transaction back: the export fails, the file is not written, the
 * failure entry is kept (the BTD-111 rule, unchanged by BTD-143). */
void test_service_checkpoint::exportCheckpointWriteFails()
{
	pki_key *key = Database.model<db_key>()->newKey(ctx,
				keyjob("EC:prime256v1"), "BTD-143 key");
	QVERIFY(key);
	Settings["audit_checkpoint_interval"] =
		(int)AuditLog::entries().size() + 1;
	sql("CREATE TEMP TRIGGER fault BEFORE INSERT ON audit_keys BEGIN "
		"SELECT RAISE(ABORT, 'BTD-143 checkpoint write'); END");
	ExportSpec spec;
	spec.items << key;
	spec.format = pki_export::by_id(19);
	spec.fileName = dir.filePath("btd143.pem");
	QString code = errorCode([&]() {
		Database.model<db_key>()->exportItems(ctx, spec);
	});
	/* typed since BTD-214, with the reason of the database */
	QCOMPARE(code, QString("database_error"));
	QVERIFY2(errorText.contains("BTD-143 checkpoint write"), CCHAR(errorText));
	/* neither the file nor a temporary file of QSaveFile */
	QCOMPARE(QDir(dir.path()).entryList({ "btd143.pem*" },
		QDir::Files | QDir::Hidden).size(), 0);
	QCOMPARE(byAction("object.export").size(), 1);
	QCOMPARE(byAction("object.export")[0].result, QString("failure"));
	QVERIFY(AuditLog::verify().ok());
}

void test_service_checkpoint::unusableKeyKeepsChange()
{
	/* An audit key that no longer decrypts: the automatic checkpoint is
	 * skipped before it writes, the key and its entry are stored, the
	 * next append tries again. On dfa29716 the call failed. */
	Settings["audit_checkpoint_interval"] = 3;
	appendSample(3);
	QCOMPARE(byAction(AuditLog::actionCheckpoint).size(), 1);
	sql("UPDATE audit_keys SET private='AAAA'");
	QCOMPARE(keyAtCheckpoint(4, "victim"), QString());

	reopenDatabase();
	QCOMPARE(sqlValue("SELECT COUNT(*) FROM items WHERE name='victim'")
			.toInt(), 1);
	QCOMPARE(byAction(AuditLog::actionCheckpoint).size(), 1);
	QCOMPARE(AuditLog::entries().size(), 9);
	/* An explicit checkpoint reports it */
	QVERIFY(errorCode([&]() { AuditLog::checkpoint(ctx); })
			.contains("decrypt"));
}

void test_service_checkpoint::automaticCheckpointNeverAsks()
{
	/* Database open without its password, e.g. the unlock dialog
	 * cancelled: the automatic checkpoints do not ask (any prompt is a
	 * violation of the strict dialog); explicit ones still do */
	Settings["audit_checkpoint_interval"] = 2;
	KeyContext::session()->password.cleanse();
	appendSample(5);
	QVERIFY(byAction(AuditLog::actionCheckpoint).isEmpty());
	QCOMPARE(AuditLog::entries().size(), 5);

	pwdialog->expect("", pw_cancel);
	QCOMPARE(errorCode([&]() { AuditLog::checkpoint(ctx); }),
		QString("audit_key_unavailable"));
	pwdialog->expect("", pw_cancel);
	qint64 unsignedEntries = -1;
	AuditLog::exportJsonLines(ctx, &unsignedEntries);
	QCOMPARE(unsignedEntries, qint64(5));

	/* Explicit with the password: 5 unsigned entries are more than
	 * interval + 1, so only the adoption signs them (BTD-110) */
	pwdialog->expect(dbPassword);
	QCOMPARE(errorCode([&]() { AuditLog::checkpoint(ctx); }),
		QString("audit_checkpoint_missing"));
	pwdialog->expect(dbPassword);
	AuditLog::adoptUnanchored(ctx);
	QCOMPARE(byAction(AuditLog::actionCheckpoint).size(), 1);
	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
	QCOMPARE(r.adoptedEntries, qint64(5));
}

void test_service_checkpoint::checkpointEveryN()
{
	Settings["audit_checkpoint_interval"] = 5;
	QCOMPARE(AuditLog::checkpointInterval(), 5);
	appendSample(4);
	QVERIFY(byAction(AuditLog::actionCheckpoint).isEmpty());
	QCOMPARE(sqlValue("SELECT COUNT(*) FROM audit_keys").toInt(), 0);

	/* The fifth entry: key created on first use, announced, and the
	 * announcement signed */
	appendSample(1);
	QList<AuditEntry> list = AuditLog::entries();
	QCOMPARE(list.size(), 7);
	QCOMPARE(list[5].action, QString(AuditLog::actionKeyCreate));
	QCOMPARE(list[6].action, QString(AuditLog::actionCheckpoint));
	QString key = AuditKey::current();
	QCOMPARE(key.size(), 64);
	QCOMPARE(list[5].objectId, key);
	/* keytype::name, as every key entry (BTD-97) */
	QCOMPARE(list[5].params.value("key_type").toString(), QString("ED25519"));
	QCOMPARE(AuditKey::keyId(list[5].params.value("public_key")
			.toString().toLatin1()), key);
	QVariantMap cp = list[6].params;
	QCOMPARE(cp.value("key_id").toString(), key);
	QCOMPARE(cp.value("checkpoint_seq").toLongLong(), qint64(6));
	QCOMPARE(cp.value("checkpoint_hash").toString().toLatin1(), list[5].hash);
	QVERIFY(!cp.contains("next_key_id"));
	QCOMPARE(QStringList(cp.keys()), QStringList({ "checkpoint_hash",
		"checkpoint_interval", "checkpoint_seq", "checkpoint_time",
		"key_id", "signature" }));
	QVERIFY(AuditKey::verify(list[5].params.value("public_key").toString()
		.toLatin1(), AuditLog::checkpointPayload(cp),
		QByteArray::fromBase64(cp.value("signature").toByteArray())));

	/* The key is not a key item: no key list or dialog offers it */
	QCOMPARE(Store.getAll<pki_key>().size(), 0);
	QCOMPARE(sqlValue("SELECT COUNT(*) FROM audit_keys").toInt(), 1);
	QVERIFY(!sqlValue("SELECT private FROM audit_keys").toString().isEmpty());

	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
	QCOMPARE(r.checkpoints, qint64(1));
	QCOMPARE(r.lastCheckpointSeq, qint64(7));
	/* The checkpoint signs entry 6; its own row is anchored by the next
	 * one (BTD-110) */
	QCOMPARE(r.unanchoredEntries, qint64(1));
	QCOMPARE(r.auditKeys, QStringList({ key }));

	/* N entries after the checkpoint entry the next one follows */
	appendSample(4);
	QCOMPARE(byAction(AuditLog::actionCheckpoint).size(), 1);
	appendSample(1);
	list = byAction(AuditLog::actionCheckpoint);
	QCOMPARE(list.size(), 2);
	QCOMPARE(list[1].seq, qint64(13));
	QCOMPARE(list[1].params.value("checkpoint_seq").toLongLong(), qint64(12));
	r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
	QCOMPARE(r.checkpoints, qint64(2));
	QVERIFY(r.toJson().contains("\"last_checkpoint_seq\":13,"));

	/* Survives reopening */
	reopenDatabase();
	QVERIFY(AuditLog::verify().ok());
	QCOMPARE(AuditKey::current(), key);
}

/* A checkpoint written by an operation with confirmed questions (BTD-71)
 * carries only its own params, so its signature verifies */
void test_service_checkpoint::checkpointAfterConfirmedOperation()
{
	Settings["audit_checkpoint_interval"] = 5;
	ServiceContext confirmed = ctx;
	confirmed.confirm("key.size", "--yes");
	for (int i = 1; i <= 5; i++) {
		AuditParams p;
		p.set("name", QString("key-%1").arg(i));
		AuditLog::append(confirmed, "key.generate", "key",
				QString::number(i), p);
	}
	QList<AuditEntry> list = AuditLog::entries();
	QCOMPARE(list.size(), 7);
	QCOMPARE(list[4].params.value("confirmed").toString(),
		QString("key.size:--yes"));
	QVERIFY(!list[5].params.contains("confirmed"));
	/* The same for the password check on open (BTD-78) */
	QVERIFY(list[4].params.contains("db_unlock_verified"));
	QVERIFY(!list[5].params.contains("db_unlock_verified"));
	QCOMPARE(list[6].action, QString(AuditLog::actionCheckpoint));
	QCOMPARE(QStringList(list[6].params.keys()), QStringList({
		"checkpoint_hash", "checkpoint_interval", "checkpoint_seq",
		"checkpoint_time", "key_id", "signature" }));
	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
	QCOMPARE(r.checkpoints, qint64(1));
}

void test_service_checkpoint::defaultInterval()
{
	QCOMPARE(AuditLog::checkpointInterval(), 100);
	Settings["audit_checkpoint_interval"] = "garbage";
	QCOMPARE(AuditLog::checkpointInterval(), 100);
	Settings["audit_checkpoint_interval"] = 0;
	QCOMPARE(AuditLog::checkpointInterval(), 100);
	Settings["audit_checkpoint_interval"] = QString();

	appendSample(99);
	QVERIFY(byAction(AuditLog::actionCheckpoint).isEmpty());
	appendSample(1);
	QList<AuditEntry> list = byAction(AuditLog::actionCheckpoint);
	QCOMPARE(list.size(), 1);
	QCOMPARE(list[0].params.value("checkpoint_seq").toLongLong(), qint64(101));
	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
	QCOMPARE(r.entries, qint64(102));
}

void test_service_checkpoint::recomputedChain_data()
{
	QTest::addColumn<QString>("forge");
	QTest::addColumn<QString>("reason");

	QTest::newRow("hashes recomputed") << "" << "checkpoint_hash";
	QTest::newRow("checkpoint_hash forged") << "hash" << "checkpoint_signature";
	QTest::newRow("signature removed") << "signature" << "checkpoint_signature";
}

void test_service_checkpoint::recomputedChain()
{
	QFETCH(QString, forge);
	QFETCH(QString, reason);

	/* 1-5 sample, 6 key, 7 checkpoint of 6, 8-12 sample, 13 checkpoint
	 * of 12, 14-15 sample */
	Settings["audit_checkpoint_interval"] = 5;
	appendSample(12);
	QCOMPARE(AuditLog::entries().size(), 15);
	QCOMPARE(byAction(AuditLog::actionCheckpoint).size(), 2);
	QVERIFY(AuditLog::verify().ok());

	/* Change entry 10 and recompute every later hash: the plain hash
	 * chain verifies again, the checkpoint of entry 12 does not */
	sql("UPDATE audit_log SET object_id='99' WHERE seq=10");
	if (forge == "hash" || forge == "signature") {
		recomputeFrom(10);
		QVariantMap p = AuditLog::entries()[12].params;
		if (forge == "hash")
			p["checkpoint_hash"] = QString::fromLatin1(
					AuditLog::entries()[11].hash);
		else
			p.remove("signature");
		sql(QString("UPDATE audit_log SET params='%1' WHERE seq=13")
			.arg(QString::fromUtf8(AuditLog::canonicalJson(p))));
	}
	recomputeFrom(10);

	AuditVerifyResult r = AuditLog::verify();
	QVERIFY(!r.ok());
	QCOMPARE(r.verifiedEntries, qint64(15));   // the hash chain holds
	QCOMPARE(r.reason, reason);
	QCOMPARE(r.lastCheckpointSeq, qint64(7));  // broken after this one
	/* entry 7 itself is not signed: anchored up to 6 */
	QCOMPARE(r.firstBrokenSeq, qint64(7));
	QCOMPARE(r.failedCheckpointSeq, qint64(13));
	QCOMPARE(r.checkpoints, qint64(1));
	QCOMPARE(r.unanchoredEntries, qint64(9));
	QVERIFY(r.toJson().contains("\"first_broken_seq\":7,"));
}

void test_service_checkpoint::unannouncedKey()
{
	/* A second key announced without a rotation checkpoint of the first
	 * one cannot sign: the entries signed by it are not trusted */
	Settings["audit_checkpoint_interval"] = 3;
	appendSample(3);
	QString first = AuditKey::current();
	EVP_PKEY *mallory = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
	QVERIFY(mallory);
	QByteArray pem = publicPem(mallory);
	QString id = AuditKey::keyId(pem);
	AuditEntry announced = forgeEntry(AuditLog::actionKeyCreate, id, {
		{ "key_id", id }, { "key_type", "ed25519" },
		{ "public_key", QString::fromLatin1(pem) } });
	QVariantMap cp {
		{ "checkpoint_seq", announced.seq },
		{ "checkpoint_hash", QString::fromLatin1(announced.hash) },
		{ "checkpoint_time", announced.time }, { "key_id", id } };
	cp["signature"] = signature(mallory, cp);
	EVP_PKEY_free(mallory);
	forgeEntry(AuditLog::actionCheckpoint, id, cp);

	AuditVerifyResult r = AuditLog::verify();
	QVERIFY(!r.ok());
	QCOMPARE(r.reason, QString("checkpoint_key"));
	QCOMPARE(r.lastCheckpointSeq, qint64(5));
	QCOMPARE(r.failedCheckpointSeq, qint64(7));
	QCOMPARE(r.auditKeys, QStringList({ first }));
}

void test_service_checkpoint::tamperedStructure_data()
{
	QTest::addColumn<QString>("forge");
	QTest::addColumn<QString>("reason");
	QTest::addColumn<qint64>("firstBroken");
	QTest::addColumn<qint64>("failedCheckpoint");
	QTest::addColumn<qint64>("lastCheckpoint");
	QTest::addColumn<qint64>("unanchored");

	/* 1-5 sample, 6 key, 7 checkpoint of 6, 8-12 sample, 13 checkpoint
	 * of 12 */
	QTest::newRow("checkpoints removed") << "remove" << "checkpoint_missing"
		<< qint64(1) << qint64(0) << qint64(0) << qint64(10);
	QTest::newRow("checkpoints and keys removed") << "remove keys"
		<< "checkpoint_missing" << qint64(1) << qint64(0) << qint64(0)
		<< qint64(10);
	QTest::newRow("checkpoint_seq not the predecessor") << "seq"
		<< "checkpoint_hash" << qint64(7) << qint64(13) << qint64(7)
		<< qint64(7);
	QTest::newRow("announced PEM is not key_id") << "pem"
		<< "checkpoint_key" << qint64(1) << qint64(6) << qint64(0)
		<< qint64(13);
	QTest::newRow("next_key_id never announced") << "next"
		<< "checkpoint_key" << qint64(7) << qint64(13) << qint64(7)
		<< qint64(7);
	QTest::newRow("metadata of a covered checkpoint") << "metadata 7"
		<< "checkpoint_hash" << qint64(7) << qint64(13) << qint64(7)
		<< qint64(7);
	/* Not signed, so not detected, but no longer counted as anchored */
	QTest::newRow("metadata of the last checkpoint") << "metadata 13"
		<< "" << qint64(0) << qint64(0) << qint64(13) << qint64(1);
}

void test_service_checkpoint::tamperedStructure()
{
	QFETCH(QString, forge);
	QFETCH(QString, reason);
	QFETCH(qint64, firstBroken);
	QFETCH(qint64, failedCheckpoint);
	QFETCH(qint64, lastCheckpoint);
	QFETCH(qint64, unanchored);

	Settings["audit_checkpoint_interval"] = 5;
	appendSample(10);
	QCOMPARE(byAction(AuditLog::actionCheckpoint).size(), 2);
	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
	QVariantMap cp = AuditLog::entries()[12].params;
	EVP_PKEY *key = auditPrivateKey();
	QVERIFY(key);

	if (forge.startsWith("remove")) {
		removeCheckpoints(forge == "remove keys");
	} else if (forge == "seq") {
		/* Signed with the audit key, but over entry 11 instead of 12 */
		cp["checkpoint_seq"] = qint64(11);
		cp["checkpoint_hash"] = QString::fromLatin1(
				AuditLog::entries()[10].hash);
		cp["signature"] = signature(key, cp);
		setParams(13, cp);
		recomputeFrom(13);
	} else if (forge == "pem") {
		EVP_PKEY *other = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
		QVariantMap p = AuditLog::entries()[5].params;
		p["public_key"] = QString::fromLatin1(publicPem(other));
		EVP_PKEY_free(other);
		setParams(6, p);
		recomputeFrom(6);
	} else if (forge == "next") {
		cp["next_key_id"] = QString(64, 'a');
		cp["signature"] = signature(key, cp);
		setParams(13, cp);
		recomputeFrom(13);
	} else if (forge.startsWith("metadata")) {
		qint64 seq = forge.mid(9).toLongLong();
		sql(QString("UPDATE audit_log SET actor='os:mallory', "
			"created='2020-01-01T00:00:00Z' WHERE seq=%1").arg(seq));
		recomputeFrom(seq);
	}
	EVP_PKEY_free(key);

	r = AuditLog::verify();
	QCOMPARE(r.chainOk(), reason.isEmpty());
	QCOMPARE(r.reason, reason);
	QCOMPARE(r.firstBrokenSeq, firstBroken);
	QCOMPARE(r.failedCheckpointSeq, failedCheckpoint);
	QCOMPARE(r.lastCheckpointSeq, lastCheckpoint);
	QCOMPARE(r.unanchoredEntries, unanchored);
	/* the hash chain itself holds in every case */
	QCOMPARE(r.verifiedEntries, r.entries);
}

void test_service_checkpoint::unsignedTailLimit()
{
	/* No password: no checkpoint, the tail grows. Up to interval + 1
	 * unsigned entries are what a working writer leaves, more means
	 * checkpoints are missing */
	Settings["audit_checkpoint_interval"] = 3;
	KeyContext::session()->password.cleanse();
	appendSample(4);
	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
	QCOMPARE(r.unanchoredEntries, qint64(4));

	appendSample(1);
	r = AuditLog::verify();
	QVERIFY(!r.ok());
	QCOMPARE(r.reason, QString("checkpoint_missing"));
	QCOMPARE(r.firstBrokenSeq, qint64(1));
	QCOMPARE(r.failedCheckpointSeq, qint64(0));
	QCOMPARE(r.unanchoredEntries, qint64(5));

	/* Unlocked, the next append does not sign so long a tail on its
	 * own, the explicit adoption does (review of #27) */
	KeyContext::session()->password = dbPassword;
	appendSample(1);
	QVERIFY(byAction(AuditLog::actionCheckpoint).isEmpty());
	AuditLog::adoptUnanchored(ctx);
	r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
	QCOMPARE(r.checkpoints, qint64(1));
	QCOMPARE(r.adoptedEntries, qint64(6));
}

void test_service_checkpoint::unannouncedKeyAlone()
{
	/* Short enough for the tail rule: only the key in audit_keys that
	 * the chain no longer announces reveals the removal */
	Settings["audit_checkpoint_interval"] = 5;
	appendSample(5);
	removeCheckpoints(false);
	QCOMPARE(AuditLog::entries().size(), 5);
	AuditVerifyResult r = AuditLog::verify();
	QVERIFY(!r.ok());
	QCOMPARE(r.reason, QString("checkpoint_missing"));
	QCOMPARE(r.firstBrokenSeq, qint64(1));
}

void test_service_checkpoint::forgedDeletionNotSigned()
{
	/* Review of #27, blocker 1: after the removal of every checkpoint,
	 * announcement and audit key, the next append with the password
	 * must not take the first-use path and sign the forged history */
	Settings["audit_checkpoint_interval"] = 5;
	appendSample(10);
	removeCheckpoints(true);
	appendSample(1);
	QVERIFY(byAction(AuditLog::actionKeyCreate).isEmpty());
	QVERIFY(byAction(AuditLog::actionCheckpoint).isEmpty());
	QCOMPARE(sqlValue("SELECT COUNT(*) FROM audit_keys").toInt(), 0);
	AuditVerifyResult r = AuditLog::verify();
	QCOMPARE(r.reason, QString("checkpoint_missing"));
	QCOMPARE(r.entries, qint64(11));

	/* Explicit checkpoints, rotation and export refuse it too */
	QCOMPARE(errorCode([&]() { AuditLog::checkpoint(ctx); }),
		QString("audit_checkpoint_missing"));
	QCOMPARE(errorCode([&]() { AuditLog::rotateKey(ctx); }),
		QString("audit_checkpoint_missing"));
	/* The export is read-only instead (BTD-112): forensicExport */
	QCOMPARE(AuditLog::entries().size(), 11);
}

void test_service_checkpoint::intervalClamped()
{
	/* Review of #27, blocker 2: the unsigned setting cannot switch the
	 * tail rule off; it is clamped to 1000 */
	Settings["audit_checkpoint_interval"] = 1000000;
	QCOMPARE(AuditLog::checkpointInterval(), 1000);
	Settings["audit_checkpoint_interval"] = QString();
	appendSample(1010);
	QVERIFY(!byAction(AuditLog::actionCheckpoint).isEmpty());
	removeCheckpoints(true);
	Settings["audit_checkpoint_interval"] = 1000000;
	AuditVerifyResult r = AuditLog::verify();
	QVERIFY(!r.ok());
	QCOMPARE(r.reason, QString("checkpoint_missing"));
	QCOMPARE(r.unanchoredEntries, qint64(1010));
}

void test_service_checkpoint::setInterval()
{
	/* The audit control of BTD-100: one settings.update entry with the
	 * old and the new value in clear text */
	appendSample(1);
	AuditLog::setCheckpointInterval(ctx, 3);
	QCOMPARE(AuditLog::checkpointInterval(), 3);
	QList<AuditEntry> updates = byAction("settings.update");
	QCOMPARE(updates.size(), 1);
	QCOMPARE(updates[0].params.value("setting").toString(),
		QString("audit_checkpoint_interval"));
	QCOMPARE(updates[0].params.value("new_value").toString(), QString("3"));
	QVERIFY(!updates[0].params.contains("redacted"));
	/* the next checkpoint comes at the new interval */
	appendSample(1);
	QCOMPARE(byAction(AuditLog::actionCheckpoint).size(), 1);
	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
}

void test_service_checkpoint::setIntervalRange_data()
{
	QTest::addColumn<int>("interval");
	QTest::newRow("0") << 0;
	QTest::newRow("negative") << -1;
	QTest::newRow("above the clamp") << AuditLog::maxCheckpointInterval + 1;
}

void test_service_checkpoint::setIntervalRange()
{
	QFETCH(int, interval);
	appendSample(1);
	int entries = AuditLog::entries().size();
	QCOMPARE(errorCode([&]() {
		AuditLog::setCheckpointInterval(ctx, interval);
	}), QString("invalid_value"));
	QCOMPARE(AuditLog::checkpointInterval(),
		AuditLog::defaultCheckpointInterval);
	QCOMPARE(AuditLog::entries().size(), entries);
	/* the bounds themselves are valid */
	AuditLog::setCheckpointInterval(ctx, AuditLog::maxCheckpointInterval);
	AuditLog::setCheckpointInterval(ctx, 1);
	QCOMPARE(AuditLog::checkpointInterval(), 1);
}

void test_service_checkpoint::setIntervalNeedsVerifiedOpen()
{
	/* An open without the verified password writes nothing (BTD-137) */
	appendSample(1);
	int entries = AuditLog::entries().size();
	ServiceContext::processPasswordVerified = false;
	QString code = errorCode([&]() {
		AuditLog::setCheckpointInterval(ctx, 5);
	});
	ServiceContext::processPasswordVerified = true;
	QCOMPARE(code, QString("missing_password"));
	QCOMPARE(AuditLog::checkpointInterval(),
		AuditLog::defaultCheckpointInterval);
	QCOMPARE(AuditLog::entries().size(), entries);
}

void test_service_checkpoint::intervalSigned()
{
	/* Each checkpoint signs the interval it was written with (BTD-133) */
	Settings["audit_checkpoint_interval"] = 5;
	appendSample(5);
	QList<AuditEntry> cps = byAction(AuditLog::actionCheckpoint);
	QCOMPARE(cps.size(), 1);
	QCOMPARE(cps[0].params.value("checkpoint_interval").toInt(), 5);
	QVERIFY(AuditLog::checkpointPayload(cps[0].params)
			.contains("\"checkpoint_interval\":5"));
	/* a changed value no longer verifies */
	QVariantMap p = cps[0].params;
	p["checkpoint_interval"] = 1000;
	setParams(cps[0].seq, p);
	recomputeFrom(cps[0].seq);
	AuditVerifyResult r = AuditLog::verify();
	QCOMPARE(r.reason, QString("checkpoint_signature"));
}

void test_service_checkpoint::raisedIntervalHidesNoDeletion()
{
	/* Interval 5, the newest checkpoint deleted and the chain
	 * recomputed: 9 unsigned entries, more than 5 + 1 */
	Settings["audit_checkpoint_interval"] = 5;
	appendSample(13);
	QList<AuditEntry> cps = byAction(AuditLog::actionCheckpoint);
	QCOMPARE(cps.size(), 2);
	sql(QString("DELETE FROM audit_log WHERE seq=%1").arg(cps[1].seq));
	renumber();
	recomputeFrom(1);
	AuditVerifyResult r = AuditLog::verify();
	QCOMPARE(r.reason, QString("checkpoint_missing"));
	QCOMPARE(r.unanchoredEntries, qint64(9));

	/* Raising the unsigned setting within the clamp does not hide it:
	 * the last valid checkpoint signed interval 5 (BTD-133) */
	Settings["audit_checkpoint_interval"] = 1000;
	r = AuditLog::verify();
	QVERIFY(!r.ok());
	QCOMPARE(r.reason, QString("checkpoint_missing"));
}

void test_service_checkpoint::intervalChangeKeepsLogValid()
{
	/* Legitimate changes in both directions, each followed by new
	 * entries: verify stays ok throughout */
	Settings["audit_checkpoint_interval"] = 5;
	appendSample(12);
	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());

	Settings["audit_checkpoint_interval"] = 20;
	for (int i = 0; i < 45; i++) {
		appendSample(1);
		r = AuditLog::verify();
		QVERIFY2(r.ok(), CCHAR(QString("raised, entry %1: %2")
			.arg(i).arg(QString::fromUtf8(r.toJson()))));
	}
	/* The raise takes effect after a checkpoint signed it */
	QCOMPARE(byAction(AuditLog::actionCheckpoint).last()
		.params.value("checkpoint_interval").toInt(), 20);

	Settings["audit_checkpoint_interval"] = 5;
	for (int i = 0; i < 15; i++) {
		appendSample(1);
		r = AuditLog::verify();
		QVERIFY2(r.ok(), CCHAR(QString("lowered, entry %1: %2")
			.arg(i).arg(QString::fromUtf8(r.toJson()))));
	}
	QCOMPARE(byAction(AuditLog::actionCheckpoint).last()
		.params.value("checkpoint_interval").toInt(), 5);
}

void test_service_checkpoint::adoptUnanchored_data()
{
	QTest::addColumn<bool>("forged");

	/* Both look the same: a log without key and with a long unsigned
	 * tail. Only the operator who checked it can tell them apart. */
	QTest::newRow("written without password") << false;
	QTest::newRow("checkpoints and keys deleted") << true;
}

void test_service_checkpoint::adoptUnanchored()
{
	QFETCH(bool, forged);

	Settings["audit_checkpoint_interval"] = 5;
	if (forged) {
		appendSample(10);
		removeCheckpoints(true);
	} else {
		KeyContext::session()->password.cleanse();
		PwDialogHeadless *headless = new PwDialogHeadless();
		pwdialog->delegateTo(headless);
		appendSample(10);
		KeyContext::session()->password = dbPassword;
	}
	/* Unlocked: the automatic checkpoint is refused, the entry stays */
	appendSample(1);
	QCOMPARE(AuditLog::entries().size(), 11);
	QVERIFY(byAction(AuditLog::actionKeyCreate).isEmpty());
	QCOMPARE(AuditLog::verify().reason, QString("checkpoint_missing"));

	/* Adopted on request: recorded in the signed announcement */
	AuditEntry cp = AuditLog::adoptUnanchored(ctx);
	QCOMPARE(cp.seq, qint64(13));
	QList<AuditEntry> list = AuditLog::entries();
	QCOMPARE(list[11].action, QString(AuditLog::actionKeyCreate));
	QCOMPARE(list[11].params.value("adopted_entries").toLongLong(),
			qint64(11));
	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
	QCOMPARE(r.adoptedEntries, qint64(11));
	QVERIFY(r.toJson().contains("\"adopted_entries\":11,"));

	/* From now on as usual */
	appendSample(5);
	QCOMPARE(byAction(AuditLog::actionCheckpoint).size(), 2);
	QVERIFY(byAction(AuditLog::actionKeyCreate)[0].params
			.contains("adopted_entries"));
	r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
	QCOMPARE(r.adoptedEntries, qint64(11));

	/* The adoption is signed: removing the mark breaks the checkpoint */
	QVariantMap p = list[11].params;
	p.remove("adopted_entries");
	setParams(12, p);
	recomputeFrom(12);
	r = AuditLog::verify();
	QCOMPARE(r.reason, QString("checkpoint_hash"));
	QCOMPARE(r.failedCheckpointSeq, qint64(13));
	QCOMPARE(r.adoptedEntries, qint64(0));
}

void test_service_checkpoint::baselineException_data()
{
	QTest::addColumn<qint64>("count");
	QTest::addColumn<QString>("reason");

	QTest::newRow("baseline of an upgrade") << qint64(5) << "";
	QTest::newRow("forged baseline row") << qint64(4) << "checkpoint_missing";
}

void test_service_checkpoint::baselineException()
{
	/* An upgraded database: one revocation.baseline per revocation row,
	 * then audit.init with their count, written before any checkpoint
	 * could be. They do not count against the unsigned tail, but only
	 * when audit.init counts exactly the baseline rows */
	QFETCH(qint64, count);
	QFETCH(QString, reason);

	Settings["audit_checkpoint_interval"] = 2;
	for (int i = 1; i <= 5; i++)
		sql(QString("INSERT INTO revocations (caId, serial, date, "
			"invaldate, crlNo, reasonBit) VALUES (1, '0%1', "
			"'20260101000000Z', '20260101000000Z', NULL, 0)").arg(i));
	AuditLog::writeBaseline();
	KeyContext::session()->password.cleanse();
	PwDialogHeadless *headless = new PwDialogHeadless();
	pwdialog->delegateTo(headless);
	appendSample(3);
	QList<AuditEntry> list = AuditLog::entries();
	QCOMPARE(list.size(), 9);
	QCOMPARE(list[5].action, QString(AuditLog::actionInit));
	if (count != 5) {
		QVariantMap p = list[5].params;
		p["count"] = count;
		setParams(6, p);
		recomputeFrom(6);
	}

	AuditVerifyResult r = AuditLog::verify();
	QCOMPARE(r.reason, reason);
	QCOMPARE(r.unanchoredEntries, qint64(9));
	QVERIFY(r.mismatches.isEmpty());
}

/* BTD-148: a skipped automatic checkpoint reaches the user, once per
 * error code and open database, with the code and the next step; the
 * entries stay. On 6b1110da only a qWarning said so. */
void test_service_checkpoint::skippedCheckpointNotice()
{
	Settings["audit_checkpoint_interval"] = 2;
	Passwd pass = KeyContext::session()->password;
	KeyContext::session()->password.cleanse();
	appendSample(5);
	QStringList n = warning->takeNotices();
	QCOMPARE(n.size(), 1);
	QVERIFY2(n[0].contains("audit_key_unavailable"), CCHAR(n[0]));

	/* With the password the unsigned tail is too long: a new code */
	KeyContext::session()->password = pass;
	appendSample(3);
	n = warning->takeNotices();
	QCOMPARE(n.size(), 1);
	QVERIFY2(n[0].contains("audit_checkpoint_missing") &&
		n[0].contains("--audit-adopt"), CCHAR(n[0]));
	QCOMPARE(AuditLog::entries().size(), 8);

	/* Once per open database: the next open reports it again */
	reopenDatabase();
	appendSample(1);
	n = warning->takeNotices();
	QCOMPARE(n.size(), 1);
	QVERIFY2(n[0].contains("audit_checkpoint_missing"), CCHAR(n[0]));
}

void test_service_checkpoint::skippedCheckpointNoticeMissingKey()
{
	Settings["audit_checkpoint_interval"] = 5;
	appendSample(5);
	QVERIFY(warning->takeNotices().isEmpty());
	sql("DELETE FROM audit_keys");
	appendSample(10);
	QStringList n = warning->takeNotices();
	QCOMPARE(n.size(), 1);
	QVERIFY2(n[0].contains("audit_key_missing") &&
		n[0].contains("--audit-verify"), CCHAR(n[0]));
}

void test_service_checkpoint::skippedCheckpointNoticeSigning()
{
	/* An audit key that decrypts but cannot sign (X25519): reported
	 * with its code and the OpenSSL reason before verify() would
	 * report checkpoint_missing (review of xca#59, MINOR 9) */
	Settings["audit_checkpoint_interval"] = 3;
	appendSample(3);
	QCOMPARE(byAction(AuditLog::actionCheckpoint).size(), 1);
	EVP_PKEY *x25519 = EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519");
	QVERIFY(x25519);
	BioByteArray der;
	QVERIFY(i2d_PKCS8PrivateKey_bio(der, x25519, EVP_aes_256_cbc(),
		(char *)KeyContext::session()->password.constData(), KeyContext::session()->password.size(),
		nullptr, nullptr) > 0);
	EVP_PKEY_free(x25519);
	sql(QString("UPDATE audit_keys SET private='%1'")
		.arg(QString::fromLatin1(der.byteArray().toBase64())));

	appendSample(3);
	QStringList n = warning->takeNotices();
	QCOMPARE(n.size(), 1);
	QVERIFY2(n[0].contains("audit_signing_failed") &&
		n[0].contains("Failed to sign the audit checkpoint"),
		CCHAR(n[0]));
	QCOMPARE(byAction(AuditLog::actionCheckpoint).size(), 1);
	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
}

void test_service_checkpoint::missingCurrentKey_data()
{
	QTest::addColumn<QString>("statement");

	QTest::newRow("retired") << "UPDATE audit_keys SET retired=1";
	QTest::newRow("private part dropped") << "UPDATE audit_keys SET private=NULL";
	QTest::newRow("deleted") << "DELETE FROM audit_keys";
}

void test_service_checkpoint::missingCurrentKey()
{
	QFETCH(QString, statement);

	/* The chain announced a key: a missing current key fails closed
	 * instead of announcing a new one */
	Settings["audit_checkpoint_interval"] = 5;
	appendSample(5);
	QCOMPARE(byAction(AuditLog::actionKeyCreate).size(), 1);
	sql(statement);
	int keys = sqlValue("SELECT COUNT(*) FROM audit_keys").toInt();

	QCOMPARE(errorCode([&]() { AuditLog::checkpoint(ctx); }),
		QString("audit_key_missing"));
	QCOMPARE(errorCode([&]() { AuditLog::rotateKey(ctx); }),
		QString("audit_key_missing"));
	/* The automatic checkpoint fails the same way; the entries stay */
	appendSample(5);
	QCOMPARE(AuditLog::entries().size(), 12);
	QCOMPARE(byAction(AuditLog::actionKeyCreate).size(), 1);
	QCOMPARE(byAction(AuditLog::actionCheckpoint).size(), 1);
	QCOMPARE(sqlValue("SELECT COUNT(*) FROM audit_keys").toInt(), keys);
	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
	QCOMPARE(r.unanchoredEntries, qint64(6));
}

void test_service_checkpoint::auditKeyNotUsableForSigning()
{
	AuditLog::append(ctx, "test", "none", "");
	AuditLog::checkpoint(ctx);
	QString key = AuditKey::current();

	/* Somebody copies the audit key out of the database and imports it
	 * as a key: every signing service refuses it */
	EVP_PKEY *pkey = auditPrivateKey();
	QVERIFY(pkey);
	pki_evp *evp = new pki_evp(pkey);
	evp->setIntName("copied audit key");
	pki_key *imported = dynamic_cast<pki_key *>(
			Database.model<db_key>()->insert(evp));
	QVERIFY(imported);
	QVERIFY(imported->isPrivKey());

	RequestSpec req;
	req.name = "audit csr";
	req.subject.addEntryByNid(NID_commonName, "audit csr");
	req.key = imported;
	QCOMPARE(errorCode([&]() {
		Database.model<db_x509req>()->newRequest(ctx, req);
	}), QString("audit_key"));

	QDateTime now = QDateTime::currentDateTimeUtc();
	IssuanceSpec cert;
	cert.name = "audit cert";
	cert.subject.addEntryByNid(NID_commonName, "audit cert");
	cert.key = imported;
	cert.notBefore = a1time(now);
	cert.notAfter = a1time(now.addDays(30));
	cert.hashAlgo = digest(NID_undef);
	cert.extensions.basicCA = ExtensionSpec::bc_ca;
	QCOMPARE(errorCode([&]() {
		Database.model<db_x509>()->newCert(ctx, cert);
	}), QString("audit_key"));

	/* BTD-230: BTD230_DELAY_MS widens the gap between now and the CA
	 * below, as a slow ASan run does, to show the race on demand */
	int delay = qEnvironmentVariableIntValue("BTD230_DELAY_MS");
	if (delay > 0)
		QThread::msleep(delay);

	/* A CA certificate made outside the service layer with that key,
	 * then imported: neither issuance nor a CRL is signed with it */
	EVP_PKEY *caKey = auditPrivateKey();
	QVERIFY(caKey);
	X509 *x = X509_new();
	X509_NAME *name = X509_NAME_new();
	X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
		(const unsigned char *)"audit ca", -1, -1, 0);
	X509_set_version(x, X509_VERSION_3);
	ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
	X509_set_subject_name(x, name);
	X509_set_issuer_name(x, name);
	X509_NAME_free(name);
	/* from the same now as the end entity below, a minute earlier: the
	 * wall clock here could be a second later than its notBefore under a
	 * slow run, and issuer_not_yet_valid came before audit_key (BTD-230) */
	ASN1_TIME_set(X509_getm_notBefore(x), now.toSecsSinceEpoch() - 60);
	X509_gmtime_adj(X509_getm_notAfter(x), 30 * 86400L);
	X509_set_pubkey(x, caKey);
	X509V3_CTX ext{};
	X509V3_set_ctx_nodb(&ext);
	X509V3_set_ctx(&ext, x, x, NULL, NULL, 0);
	X509_EXTENSION *bc = X509V3_EXT_conf_nid(NULL, &ext,
				NID_basic_constraints, "critical,CA:TRUE");
	X509_add_ext(x, bc, -1);
	X509_EXTENSION_free(bc);
	QVERIFY(X509_sign(x, caKey, NULL) > 0);
	EVP_PKEY_free(caKey);
	pki_x509 *ca = new pki_x509(x);
	ca->setIntName("audit ca");
	ca = dynamic_cast<pki_x509 *>(Database.model<db_x509>()->insert(ca));
	QVERIFY(ca);
	QVERIFY(ca->isCA());
	QCOMPARE(ca->getRefKey(), imported);

	pki_key *eeKey = Database.model<db_key>()->newKey(
				keyjob("EC:prime256v1"), "ee key");
	IssuanceSpec ee = cert;
	ee.name = "ee";
	ee.key = eeKey;
	ee.signer = ca;
	ee.hashAlgo = digest(NID_sha256);
	ee.extensions.basicCA = ExtensionSpec::bc_not_ca;
	QCOMPARE(errorCode([&]() {
		Database.model<db_x509>()->newCert(ctx, ee);
	}), QString("audit_key"));

	crljob job(ca);
	job.hashAlgo = digest(NID_undef);
	QCOMPARE(errorCode([&]() {
		Database.model<db_crl>()->newCrl(ctx, job);
	}), QString("audit_key"));

	/* The signing primitives refuse it too, whoever calls them: renewal
	 * (db_x509::certRenewal) signs a copy of the certificate with the
	 * issuer's key outside of the services */
	pki_x509 renewed(ca);
	renewed.setNotAfter(a1time(now.addDays(60)));
	pki_crl rawCrl;
	rawCrl.createCrl("raw crl", ca);
	pki_x509req rawReq;
	QStringList primitives;
	primitives << errorCode([&]() {
		renewed.sign(ca->getRefKey(), ca->getDigest());
	}) << errorCode([&]() {
		rawCrl.sign(imported, digest(NID_undef));
	}) << errorCode([&]() {
		rawReq.createReq(imported, req.subject, digest(NID_undef),
				extList());
	});
	QCOMPARE(primitives, QStringList({ "audit_key", "audit_key",
		"audit_key" }));

	/* Each rejection is audited; the chain and its checkpoint hold */
	QStringList codes;
	for (const AuditEntry &e : AuditLog::entries())
		if (e.result == "failure")
			codes << e.action + ":" + e.errorCode;
	QCOMPARE(codes, QStringList({ "request.create:audit_key",
		"certificate.issue:audit_key", "certificate.issue:audit_key",
		"crl.generate:audit_key" }));
	QCOMPARE(Database.model<db_x509>()->getAllIssuers().size(), 1);
	QCOMPARE(AuditKey::current(), key);
	QVERIFY(AuditLog::verify().ok());
}

void test_service_checkpoint::exportSignsCheckpoint()
{
	/* An empty log exports nothing and signs nothing */
	QCOMPARE(AuditLog::exportJsonLines(ctx), QByteArray());
	QCOMPARE(sqlValue("SELECT COUNT(*) FROM audit_keys").toInt(), 0);

	appendSample(2);
	QByteArray out = AuditLog::exportJsonLines(ctx);
	QCOMPARE(out.count('\n'), 4);
	QList<AuditEntry> list = AuditLog::entries();
	QCOMPARE(list.last().action, QString(AuditLog::actionCheckpoint));
	QCOMPARE(list.last().actor, QString("os:service-test"));
	QCOMPARE(list.last().params.value("checkpoint_seq").toLongLong(),
			qint64(3));

	/* The newest entry is a checkpoint already: nothing new to sign */
	QCOMPARE(AuditLog::exportJsonLines(ctx), out);
	appendSample(1);
	QCOMPARE(AuditLog::exportJsonLines(ctx).count('\n'), 6);
	QCOMPARE(byAction(AuditLog::actionCheckpoint).size(), 2);
	QCOMPARE(byAction(AuditLog::actionKeyCreate).size(), 1);
	QVERIFY(AuditLog::verify().ok());
}

void test_service_checkpoint::exportWithoutPassword()
{
	/* As xca --no-gui without --password: the database is open, not
	 * unlocked, and the password request has no source */
	appendSample(2);
	KeyContext::session()->password.cleanse();
	PwDialogHeadless *headless = new PwDialogHeadless();
	pwdialog->delegateTo(headless);
	QMap<QString, QStringList> before = tableRows();

	/* Read only (BTD-70): no checkpoint, no key, no row changed */
	qint64 unsignedEntries = -1;
	QByteArray out = AuditLog::exportJsonLines(ctx, &unsignedEntries);
	QCOMPARE(out.count('\n'), 2);
	QCOMPARE(unsignedEntries, qint64(2));
	QCOMPARE(tableRows(), before);
	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
	QCOMPARE(r.unanchoredEntries, qint64(2));

	/* With the password from the source it is signed */
	headless->setSource(pass_info::DatabasePassword,
				QString("pass:") + dbPassword);
	out = AuditLog::exportJsonLines(ctx, &unsignedEntries);
	QCOMPARE(out.count('\n'), 4);
	QVERIFY(QByteArray(out.split('\n')[3]).contains(
			"\"action\":\"audit.checkpoint\""));
	/* Counted like verify, the checkpoint row itself (BTD-110, BTD-134) */
	QCOMPARE(unsignedEntries, qint64(1));
	QCOMPARE(AuditLog::verify().unanchoredEntries, qint64(1));

	/* Covered already: nothing to sign */
	QCOMPARE(AuditLog::exportJsonLines(ctx, &unsignedEntries), out);
	QCOMPARE(unsignedEntries, qint64(1));
}

void test_service_checkpoint::exportCountMatchesVerify()
{
	/* A checkpoint, then unsigned entries, exported without a
	 * password: the count of the warning is unanchored_entries of
	 * verify, the checkpoint row included (BTD-134) */
	appendSample(3);
	AuditLog::checkpoint(ctx);
	appendSample(2);
	KeyContext::session()->password.cleanse();
	pwdialog->delegateTo(new PwDialogHeadless());
	qint64 unsignedEntries = -1;
	AuditSkippedCheckpoint skipped;
	AuditLog::exportJsonLines(ctx, &unsignedEntries, &skipped);
	QCOMPARE(skipped.code, QString("audit_key_unavailable"));
	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
	QCOMPARE(r.unanchoredEntries, qint64(3));
	QCOMPARE(unsignedEntries, r.unanchoredEntries);
}

void test_service_checkpoint::logReadInParts()
{
	/* The log is read 1000 entries at a time: nothing is skipped or
	 * counted twice where two parts meet (BTD-156) */
	appendSample(2050);
	QList<AuditEntry> list = AuditLog::entries();
	QCOMPARE(list.size(), sqlValue("SELECT COUNT(*) FROM audit_log")
				.toLongLong());
	QCOMPARE(list.last().seq, qint64(list.size()));
	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
	QCOMPARE(r.verifiedEntries, qint64(list.size()));

	AuditRange all = AuditLog::exportRange(0, 0);
	QCOMPARE(all.count, qint64(list.size()));
	QCOMPARE(all.lines.count('\n'), list.size());
	QVERIFY(!all.more);
	AuditRange part = AuditLog::exportRange(999, 1001);
	QCOMPARE(part.first, qint64(1000));
	QCOMPARE(part.last, qint64(2000));
	QVERIFY(part.more);
	QVERIFY(!AuditLog::exportRange(1000, list.size() - 1000).more);

	for (qint64 seq : { 1000, 1001, 2000, 2001 }) {
		QString actor = list[seq - 1].actor;
		sql(QString("UPDATE audit_log SET actor='os:mallory' "
			"WHERE seq=%1").arg(seq));
		r = AuditLog::verify();
		QCOMPARE(r.firstBrokenSeq, seq);
		QCOMPARE(r.reason, QString("hash"));
		QCOMPARE(r.verifiedEntries, seq - 1);
		QCOMPARE(r.entries, qint64(list.size()));
		sql(QString("UPDATE audit_log SET actor='%1' WHERE seq=%2")
			.arg(actor).arg(seq));
	}
}

void test_service_checkpoint::writeDuringVerify()
{
	/* Another process revokes a certificate and rotates the audit key
	 * after the entries were read and before the two tables are: the
	 * check reads the new entries as well, with no unaudited revocation
	 * and no missing checkpoint (BTD-156) */
	appendSample(3);
	AuditLog::checkpoint(ctx);
	qint64 before = AuditLog::entries().size();
	int runs = 0;
	/* the log was read, the tables were not */
	TestSeams::duringAuditCompute = [&]() {
		runs++;
		forgeEntry(AuditLog::actionRevocationBaseline, "1", {
			{ "ca_id", 1 }, { "serial", "0345" },
			{ "revocation_date", "2026-01-01T00:00:00Z" },
			{ "reason_bit", 0 } });
		sql("INSERT INTO revocations (caId, serial, date, reasonBit) "
			"VALUES (1, '0345', '20260101000000Z', 0)");
		AuditLog::rotateKey(ctx);
	};
	AuditVerifyResult r;
	QString code = errorCode([&]() { r = AuditLog::verify(); });
	TestSeams::duringAuditCompute = nullptr;
	QCOMPARE(code, QString());
	QCOMPARE(runs, 1);
	QVERIFY2(r.ok(), r.toJson().constData());
	QCOMPARE(r.unauditedRevocations, qint64(0));
	QCOMPARE(int(r.auditKeys.size()), 2);
	QCOMPARE(r.entries, qint64(AuditLog::entries().size()));
	QVERIFY(r.entries > before);
}

/* What someone does to the file with another program. Only after the close:
 * it ends with a VACUUM, which builds every index again from its text. */
void test_service_checkpoint::changeFile(const QStringList &statements)
{
	Database.close();
	{
		QSqlDatabase db = QSqlDatabase::addDatabase("QSQLITE",
							"changeFile");
		db.setDatabaseName(dbFile);
		QVERIFY(db.open());
		QSqlQuery q(db);
		for (const QString &statement : statements)
			QVERIFY2(q.exec(statement), qPrintable(statement +
				": " + q.lastError().text()));
		q.finish();
		db.close();
	}
	QSqlDatabase::removeDatabase("changeFile");
	openDatabase();
}

/* An index with one content and the text of another */
QStringList test_service_checkpoint::lyingIndex(const QString &name,
		const QString &content, const QString &claimed,
		const QString &table)
{
	QString create = QString("CREATE INDEX %1 ON " + table + " %2");
	QString text = create.arg(name, claimed);

	return QStringList { "DROP INDEX IF EXISTS " + name,
		create.arg(name, content), "PRAGMA writable_schema=ON",
		QString("UPDATE sqlite_master SET sql='%1' WHERE name='%2'")
			.arg(text.replace("'", "''"), name),
		"PRAGMA writable_schema=RESET" };
}

/* The same on the connection of the open program: an opening repairs a
 * lying index (BTD-372), so one is built afterwards */
void test_service_checkpoint::changeOpen(const QStringList &statements)
{
	QSqlQuery q;
	for (const QString &statement : statements)
		QVERIFY2(q.exec(statement), qPrintable(statement + ": " +
			q.lastError().text()));
}

/* audit_log with a seq that is not the rowid: no query has to read the
 * table itself any more */
QStringList test_service_checkpoint::seqWithoutKey()
{
	QString ddl = sqlValue("SELECT sql FROM sqlite_master WHERE "
			"name='audit_log' AND type='table'").toString();
	return QStringList { "CREATE TEMP TABLE copy AS SELECT * FROM audit_log",
		"DROP TABLE audit_log", ddl.replace(" PRIMARY KEY", ""),
		"INSERT INTO audit_log SELECT * FROM copy", "DROP TABLE copy",
		"CREATE INDEX i_b ON audit_log (seq)" };
}

void test_service_checkpoint::shortEndOfLog_data()
{
	QTest::addColumn<bool>("forged");
	QTest::newRow("a deleted revocation") << false;
	QTest::newRow("forged entries") << true;
}

/* An index of the file that gives a small number for the end of the log.
 * The check reads all entries the export has: a number from another query
 * must not end it (BTD-156) */
void test_service_checkpoint::shortEndOfLog()
{
	QFETCH(bool, forged);

	Settings["audit_checkpoint_interval"] = 5;
	appendSample(5);
	/* a log that ends here is valid */
	qint64 end = AuditLog::entries().last().seq;
	QCOMPARE(AuditLog::verify().lastCheckpointSeq, end);
	forgeEntry(AuditLog::actionRevocationBaseline, "1", {
		{ "ca_id", 1 }, { "serial", "0345" },
		{ "revocation_date", "2026-01-01T00:00:00Z" },
		{ "reason_bit", 0 } });
	sql("INSERT INTO revocations (caId, serial, date, reasonBit) "
		"VALUES (1, '0345', '20260101000000Z', 0)");
	AuditLog::checkpoint(ctx);
	if (forged)
		for (int i = 0; i < 20; i++)
			forgeEntry("key.generate", "1", {});
	QStringList change = seqWithoutKey();
	if (!forged)
		change << "DELETE FROM revocations";
	change << "CREATE INDEX i_all ON audit_log (seq, created, actor, "
			"channel, action, object_type, object_id, params, "
			"result, error_code, prev_hash, hash)"
		<< lyingIndex("i_b", QString("(CASE seq WHEN 1 THEN '%1' "
			"ELSE seq END)").arg(end), "(seq)");
	changeOpen(change);
	QCOMPARE(sqlValue("SELECT MAX(seq) FROM audit_log").toLongLong(), end);

	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(!r.ok(), r.toJson().constData());
	QCOMPARE(r.entries, qint64(AuditLog::entries().size()));
	if (forged) {
		QCOMPARE(r.reason, QString("checkpoint_missing"));
	} else {
		QCOMPARE(int(r.mismatches.size()), 1);
		QCOMPARE(r.mismatches[0].serial, QString("0345"));
		QCOMPARE(r.mismatches[0].actual, QString("absent"));
	}
}

/* Rows with a number of another type stand behind all others. A full part
 * of them ends with a smaller seq than it began: reading went back to that
 * number and never ended (BTD-156) */
void test_service_checkpoint::seqDoesNotGrow()
{
	appendSample(10);
	qint64 count = AuditLog::entries().size();
	changeFile(seqWithoutKey() << "WITH RECURSIVE n(i) AS (SELECT 1 UNION "
		"ALL SELECT i + 1 FROM n WHERE i < 1500) INSERT INTO audit_log "
		"SELECT x'35', created, actor, channel, action, object_type, "
		"object_id, params, result, error_code, prev_hash, hash "
		"FROM audit_log, n WHERE seq = 5");
	QCOMPARE(sqlValue("SELECT COUNT(*) FROM audit_log").toLongLong(),
		count + 1500);
	/* 1000 rows from 1 on and 1001 from 5 on, both end with 5 */
	QCOMPARE(errorCode([&]() { AuditLog::exportRange(0, 5000); }),
		QString("audit_chain_broken"));
	/* a page that names 5 as the place to go on */
	QCOMPARE(errorCode([&]() { AuditLog::exportRange(count, 10); }),
		QString("audit_chain_broken"));
	/* the export for forensics has every row */
	QCOMPARE(qint64(AuditLog::entries().size()), count + 1500);
	AuditVerifyResult r = AuditLog::verify();
	QCOMPARE(r.reason, QString("sequence"));
	QCOMPARE(r.firstBrokenSeq, count + 1);
	QCOMPARE(r.verifiedEntries, count);
}

void test_service_checkpoint::rowsBetweenTheParts_data()
{
	QTest::addColumn<QString>("seq");
	QTest::addColumn<QString>("last");
	QTest::addColumn<qint64>("broken");
	QTest::newRow("the number again") << "1000" << "1000"
		<< qint64(1001);
	QTest::newRow("a number between two") << "1000.4" << "1000"
		<< qint64(1001);
	/* both read as 1000, but the next part asks for seq >= 1000 */
	QTest::newRow("behind a smaller number") << "999.7" << "999.6"
		<< qint64(1000);
}

/* Forged rows where two parts of the reading meet: behind the last entry of
 * the one and before the first of the other (BTD-156) */
void test_service_checkpoint::rowsBetweenTheParts()
{
	QFETCH(QString, seq);
	QFETCH(QString, last);
	QFETCH(qint64, broken);

	appendSample(1200);
	qint64 count = AuditLog::entries().size();
	changeFile(seqWithoutKey() << QString("UPDATE audit_log SET seq = %1 "
		"WHERE seq = 1000").arg(last) << QString("WITH RECURSIVE n(i) AS (SELECT 1 "
		"UNION ALL SELECT i + 1 FROM n WHERE i < 30) INSERT INTO "
		"audit_log SELECT %1, created, 'os:mallory', channel, action, "
		"object_type, object_id, params, result, error_code, "
		"prev_hash, hash FROM audit_log, n WHERE seq = 7").arg(seq));
	AuditVerifyResult r = AuditLog::verify();
	QCOMPARE(r.reason, QString("sequence"));
	QCOMPARE(r.firstBrokenSeq, broken);
	QCOMPARE(r.entries, count + 30);
	/* the export shows them */
	QCOMPARE(qint64(AuditLog::entries().size()), count + 30);
	QCOMPARE(AuditLog::exportRange(500, 1000).lines
			.count("os:mallory"), 30);
}

/* An entry stored as 7.6 reads as 8 with a hash that fits, but a page of the
 * export that goes on behind 7 or 8 would leave it out (BTD-156) */
void test_service_checkpoint::numberThatIsRounded()
{
	appendSample(20);
	changeFile(seqWithoutKey() <<
		"UPDATE audit_log SET seq = 7.6 WHERE seq = 8");
	AuditVerifyResult r = AuditLog::verify();
	QCOMPARE(r.reason, QString("sequence"));
	QCOMPARE(r.firstBrokenSeq, qint64(8));
}

/* A deleted revocation that an index with all columns still has: the check
 * reads the table (BTD-156) */
void test_service_checkpoint::revocationInTheIndex()
{
	const QString columns = "caId, serial, date, invaldate, crlNo, "
				"reasonBit";
	appendSample(3);
	forgeEntry(AuditLog::actionRevocationBaseline, "1", {
		{ "ca_id", 1 }, { "serial", "0345" },
		{ "revocation_date", "2026-01-01T00:00:00Z" },
		{ "reason_bit", 0 } });
	sql("INSERT INTO revocations (caId, serial, date, reasonBit) "
		"VALUES (1, '0345', '20260101000000Z', 0)");
	QVERIFY(AuditLog::verify().ok());
	changeOpen(QStringList {
		"UPDATE revocations SET serial='0999'",
		/* makes the index the cheaper way to read all rows */
		"ALTER TABLE revocations ADD COLUMN pad CHAR(2000)" }
		<< lyingIndex("i_rev", "(" + QString(columns).replace("serial",
			"CASE serial WHEN '0999' THEN '0345' ELSE serial END")
			+ ")", "(" + columns + ")", "revocations"));
	/* what a query answers that is free to use the index */
	{
		QSqlQuery q(QSqlDatabase::database());
		QVERIFY(q.exec("SELECT " + columns + " FROM revocations"));
		QVERIFY(q.next());
		QCOMPARE(q.value(1).toString(), QString("0345"));
	}
	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(!r.ok(), r.toJson().constData());
	QCOMPARE(int(r.mismatches.size()), 2);
}

void test_service_checkpoint::readErrorDuringVerify_data()
{
	QTest::addColumn<QString>("table");
	QTest::addColumn<QString>("columns");
	QTest::newRow("revocations") << "revocations" << "'0' || seq AS serial, "
		"'' AS date, '' AS invaldate, 0 AS crlNo, 0 AS reasonBit, "
		"%1 AS caId";
	QTest::newRow("audit keys") << "audit_keys" << "%1 AS key_id";
}

void test_service_checkpoint::readErrorDuringVerify()
{
	/* An SQL error behind the first row, as a damaged page gives it, is
	 * an error of the check and not the end of the table (BTD-156) */
	QFETCH(QString, table);
	QFETCH(QString, columns);
	appendSample(3);
	sql(QString("ALTER TABLE %1 RENAME TO %1_real").arg(table));
	sql(QString("CREATE VIEW %1 AS SELECT %2 FROM audit_log").arg(table,
		columns.arg("CASE WHEN seq = 2 THEN "
			"abs(-9223372036854775807 - (seq > 0)) ELSE seq END")));
	QCOMPARE(errorCode([&]() { AuditLog::verify(); }),
		QString("database_error"));
	sql(QString("DROP VIEW %1").arg(table));
	sql(QString("ALTER TABLE %1_real RENAME TO %1").arg(table));
	QVERIFY(AuditLog::verify().ok());
}

void test_service_checkpoint::tailGoneDuringVerify_data()
{
	QTest::addColumn<bool>("whileComputing");
	QTest::newRow("while the entries are computed") << true;
	QTest::newRow("after the entries") << false;
}

void test_service_checkpoint::tailGoneDuringVerify()
{
	/* Entries the check has read are deleted before it reads the two
	 * tables. The next check cannot know of them any more */
	QFETCH(bool, whileComputing);
	appendSample(5);
	qint64 last = AuditLog::entries().last().seq;
	auto &seam = whileComputing ? TestSeams::duringAuditEntry :
				TestSeams::duringAuditCompute;
	seam = [&]() {
		sql(QString("DELETE FROM audit_log WHERE seq > %1").arg(last - 2));
	};
	AuditVerifyResult r;
	QString code = errorCode([&]() { r = AuditLog::verify(); });
	seam = nullptr;
	QCOMPARE(code, QString());
	QCOMPARE(r.reason, QString("missing"));
	QCOMPARE(r.firstBrokenSeq, last);
	QVERIFY(!r.ok());
}

void test_service_checkpoint::exportWithWrongPassword()
{
	/* A wrong source is an error, not a read-only export */
	appendSample(1);
	KeyContext::session()->password.cleanse();
	PwDialogHeadless *headless = new PwDialogHeadless();
	headless->setSource(pass_info::DatabasePassword, "pass:wrong");
	pwdialog->delegateTo(headless);
	QCOMPARE(errorCode([&]() { AuditLog::exportJsonLines(ctx); }),
		QString("audit_password_rejected"));
	QCOMPARE(AuditLog::entries().size(), 1);
	QCOMPARE(sqlValue("SELECT COUNT(*) FROM audit_keys").toInt(), 0);
}

void test_service_checkpoint::noPasswordKeepsEntry()
{
	Settings["audit_checkpoint_interval"] = 2;
	appendSample(1);
	KeyContext::session()->password.cleanse();

	/* The checkpoint is due but cannot be signed: the entry and the
	 * caller's transaction stay. No password prompt (BTD-111) */
	{
		Transaction;
		QVERIFY(TransBegin());
		AuditLog::append(ctx, "key.generate", "key", "2");
		QVERIFY(TransCommit());
	}
	reopenDatabase();
	QCOMPARE(AuditLog::entries().size(), 2);
	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
	QCOMPARE(r.unanchoredEntries, qint64(2));
	QCOMPARE(r.checkpoints, qint64(0));

	/* Unlocked again, the next append signs */
	appendSample(1);
	QCOMPARE(byAction(AuditLog::actionCheckpoint).size(), 1);
	r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
	QCOMPARE(r.unanchoredEntries, qint64(1));   // the checkpoint row
}

/* The log lines of skipped automatic checkpoints, counted while a test
 * installs skipLogger */
static QStringList skipLines;
static QtMessageHandler previousHandler;
static void skipLogger(QtMsgType type, const QMessageLogContext &context,
			const QString &msg)
{
	if (msg.contains("No audit checkpoint after entry"))
		skipLines << msg;
	previousHandler(type, context, msg);
}

void test_service_checkpoint::failedCheckpointNotRetried_data()
{
	QTest::addColumn<QString>("state");

	QTest::newRow("key does not decrypt") << "key";
	QTest::newRow("chain broken") << "chain";
}

void test_service_checkpoint::failedCheckpointNotRetried()
{
	QFETCH(QString, state);

	/* An automatic checkpoint that failed for a state the next entry
	 * cannot change is not tried again for every entry: no tail scan
	 * and no log line per entry, the import stays linear (BTD-144) */
	Settings["audit_checkpoint_interval"] = 2;
	appendSample(2);
	QCOMPARE(byAction(AuditLog::actionCheckpoint).size(), 1);
	QString stored = sqlValue("SELECT private FROM audit_keys").toString();
	/* entry 5, after the checkpoint row 4: in the unsigned tail */
	appendSample(1);
	if (state == "key")
		sql("UPDATE audit_keys SET private='AAAA'");
	else
		sql("UPDATE audit_log SET actor='os:mallory' WHERE seq=5");

	skipLines.clear();
	previousHandler = qInstallMessageHandler(skipLogger);
	appendSample(40);
	qInstallMessageHandler(previousHandler);
	QCOMPARE(skipLines.size(), 1);
	QCOMPARE(warning->takeNotices().size(), 1);
	QCOMPARE(byAction(AuditLog::actionCheckpoint).size(), 1);

	if (state == "key") {
		/* Repaired: an explicit checkpoint signs, and the automatic
		 * ones resume from the new head */
		sql(QString("UPDATE audit_keys SET private='%1'").arg(stored));
		AuditLog::checkpoint(ctx);
		appendSample(2);
		QCOMPARE(byAction(AuditLog::actionCheckpoint).size(), 3);
		AuditVerifyResult r = AuditLog::verify();
		QVERIFY2(r.ok(), r.toJson().constData());
	} else {
		/* A new open tries again, once */
		reopenDatabase();
		skipLines.clear();
		previousHandler = qInstallMessageHandler(skipLogger);
		appendSample(4);
		qInstallMessageHandler(previousHandler);
		QCOMPARE(skipLines.size(), 1);
	}
}

void test_service_checkpoint::neverSignsBrokenTail()
{
	appendSample(3);
	AuditLog::checkpoint(ctx);
	appendSample(2);

	/* An entry after the checkpoint changed without recomputing: no
	 * checkpoint anchors it, the export is read-only (BTD-112),
	 * append() goes on */
	sql("UPDATE audit_log SET actor='os:mallory' WHERE seq=7");
	QCOMPARE(errorCode([&]() { AuditLog::checkpoint(ctx); }),
		QString("audit_chain_broken"));
	Settings["audit_checkpoint_interval"] = 1;
	appendSample(1);
	QCOMPARE(byAction(AuditLog::actionCheckpoint).size(), 1);
	AuditVerifyResult r = AuditLog::verify();
	QVERIFY(!r.ok());
	QCOMPARE(r.firstBrokenSeq, qint64(7));
	QCOMPARE(r.reason, QString("hash"));
	QCOMPARE(r.lastCheckpointSeq, qint64(5));
}

void test_service_checkpoint::forensicExport_data()
{
	QTest::addColumn<QString>("state");
	QTest::addColumn<QString>("code");

	QTest::newRow("chain broken") << "chain" << "audit_chain_broken";
	QTest::newRow("key missing") << "key" << "audit_key_missing";
	QTest::newRow("checkpoint missing") << "tail"
					<< "audit_checkpoint_missing";
}

void test_service_checkpoint::forensicExport()
{
	QFETCH(QString, state);
	QFETCH(QString, code);

	/* A log in a state no checkpoint may sign is exported read-only
	 * with the password too (BTD-112): every entry, the code and its
	 * text for the caller, nothing written */
	if (state == "chain") {
		appendSample(3);
		AuditLog::checkpoint(ctx);
		appendSample(2);
		sql("UPDATE audit_log SET actor='os:mallory' WHERE seq=7");
	} else if (state == "key") {
		Settings["audit_checkpoint_interval"] = 5;
		appendSample(6);
		sql("DELETE FROM audit_keys");
	} else {
		Settings["audit_checkpoint_interval"] = 5;
		appendSample(10);
		removeCheckpoints(true);
		appendSample(1);
	}
	QMap<QString, QStringList> before = tableRows();
	int entries = AuditLog::entries().size();

	qint64 unsignedEntries = -1;
	AuditSkippedCheckpoint skipped;
	QByteArray out;
	QCOMPARE(errorCode([&]() {
		out = AuditLog::exportJsonLines(ctx, &unsignedEntries,
						&skipped);
	}), QString());
	QCOMPARE(out.count('\n'), entries);
	QCOMPARE(skipped.code, code);
	QVERIFY(!skipped.reason.isEmpty());
	QVERIFY(unsignedEntries > 0);
	QCOMPARE(tableRows(), before);
	/* verify reports the broken chain and the deleted checkpoints; a
	 * deleted key leaves the chain intact, only signing is impossible */
	QCOMPARE(AuditLog::verify().ok(), state == "key");

	/* Without the out-parameter the same export */
	QCOMPARE(AuditLog::exportJsonLines(ctx), out);
}

void test_service_checkpoint::auditKeyIterations()
{
	/* PBES2, AES-256-CBC, PBKDF2-HMAC-SHA256 with the documented
	 * count, not OpenSSL's default of 2048 (BTD-112) */
	appendSample(2);
	AuditLog::checkpoint(ctx);
	QCOMPARE(storedIterations(), 600000);
#ifdef OPENSSL_PROGRAM
	/* As doc/audit-checkpoints.md checks it */
	int rc;
	QString der = writeFile("audit-key.der", QByteArray::fromBase64(
		sqlValue("SELECT private FROM audit_keys WHERE retired=0")
			.toByteArray()));
	QByteArray parsed = openssl({ "asn1parse", "-inform", "DER",
					"-in", der }, &rc);
	QCOMPARE(rc, 0);
	QVERIFY2(parsed.contains(":0927C0") || parsed.contains(":927C0"),
		parsed.constData());
	QVERIFY2(parsed.contains("hmacWithSHA256"), parsed.constData());
#endif
}

void test_service_checkpoint::oldKeyStillSigns()
{
	/* A key stored before BTD-112, with the default count 2048 */
	appendSample(2);
	AuditLog::checkpoint(ctx);
	EVP_PKEY *pkey = auditPrivateKey();
	QVERIFY(pkey);
	PKCS8_PRIV_KEY_INFO *inf = EVP_PKEY2PKCS8(pkey);
	X509_SIG *p8 = PKCS8_encrypt_ex(-1, EVP_aes_256_cbc(), dbPassword,
			strlen(dbPassword), NULL, 0, PKCS5_DEFAULT_ITER, inf,
			NULL, NULL);
	BioByteArray der;
	QVERIFY(p8 && i2d_PKCS8_bio(der, p8) > 0);
	X509_SIG_free(p8);
	PKCS8_PRIV_KEY_INFO_free(inf);
	EVP_PKEY_free(pkey);
	sql(QString("UPDATE audit_keys SET private='%1' WHERE retired=0")
		.arg(QString::fromLatin1(der.byteArray().toBase64())));
	QCOMPARE(storedIterations(), PKCS5_DEFAULT_ITER);

	appendSample(1);
	AuditLog::checkpoint(ctx);
	QCOMPARE(byAction(AuditLog::actionCheckpoint).size(), 2);
	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
	/* Read as it is; only a password change stores it anew */
	QCOMPARE(storedIterations(), PKCS5_DEFAULT_ITER);
	Passwd same;
	same = dbPassword;
	AuditKey::reencrypt(same);
	QCOMPARE(storedIterations(), 600000);
	appendSample(1);
	AuditLog::checkpoint(ctx);
	QCOMPARE(byAction(AuditLog::actionCheckpoint).size(), 3);
}

void test_service_checkpoint::emptyPasswordSigns()
{
	/* A database whose password is empty (the GUI allows it): the
	 * audit key is encrypted with the empty password and signs */
	KeyContext::session()->passHash = pki_evp::sha512passwT(QByteArray(),
						KeyContext::session()->passHash);
	KeyContext::session()->password.cleanse();
	Settings["pwhash"] = KeyContext::session()->passHash;
	QVERIFY(pki_evp::validateDatabasePassword(Passwd()));
	appendSample(2);
	AuditLog::checkpoint(ctx);
	QCOMPARE(byAction(AuditLog::actionCheckpoint).size(), 1);
	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
	QCOMPARE(storedIterations(), 600000);

	QByteArray der = QByteArray::fromBase64(sqlValue(
		"SELECT private FROM audit_keys WHERE retired=0").toByteArray());
	X509_SIG *p8 = d2i_PKCS8_bio(BioByteArray(der).ro(), NULL);
	QVERIFY(p8);
	PKCS8_PRIV_KEY_INFO *inf = PKCS8_decrypt(p8, "", 0);
	X509_SIG_free(p8);
	QVERIFY(inf);
	PKCS8_PRIV_KEY_INFO_free(inf);
}

/* BTD-101: a log rewritten from scratch with a new audit key passes
 * verify on its own (trust on first use); the key id pinned from an
 * earlier export reveals it */
void test_service_checkpoint::pinRewrittenLog()
{
	Settings["audit_checkpoint_interval"] = 3;
	appendSample(3);
	QString oldKey = AuditKey::current();
	QVERIFY(!oldKey.isEmpty());

	/* the attacker deletes log and keys and writes a new history */
	sql("DELETE FROM audit_log");
	sql("DELETE FROM audit_keys");
	appendSample(3);
	QString newKey = AuditKey::current();
	QVERIFY(!newKey.isEmpty() && newKey != oldKey);

	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());

	AuditVerifyPins pins;
	pins.keys << oldKey;
	r = AuditLog::verify(pins);
	QVERIFY(!r.ok());
	QCOMPARE(r.reason, QString("untrusted_key"));
	QCOMPARE(r.toMap().value("pinned_keys").toStringList(),
		QStringList() << oldKey);
	QCOMPARE(r.toMap().value("audit_keys").toStringList(),
		QStringList() << newKey);

	/* the right pin passes */
	pins.keys = QStringList() << newKey;
	r = AuditLog::verify(pins);
	QVERIFY2(r.ok(), r.toJson().constData());
}

void test_service_checkpoint::pinFollowsRotation()
{
	/* the first key pinned: every rotation leads from it */
	Settings["audit_checkpoint_interval"] = 5;
	appendSample(5);
	QString firstKey = AuditKey::current();
	AuditLog::rotateKey(ctx);
	QString secondKey = AuditKey::current();
	appendSample(5);

	AuditVerifyPins pins;
	pins.keys << firstKey;
	AuditVerifyResult r = AuditLog::verify(pins);
	QVERIFY2(r.ok(), r.toJson().constData());
	QCOMPARE(r.auditKeys, QStringList() << firstKey << secondKey);

	/* only the second key pinned: the log does not start with it */
	pins.keys = QStringList() << secondKey;
	r = AuditLog::verify(pins);
	QCOMPARE(r.reason, QString("untrusted_key"));
}

void test_service_checkpoint::pinMinCheckpoint()
{
	/* the newest entries cut off together with their checkpoints pass
	 * verify on their own; the checkpoint seq of an earlier export
	 * reveals it */
	Settings["audit_checkpoint_interval"] = 3;
	appendSample(9);
	AuditVerifyResult full = AuditLog::verify();
	QVERIFY2(full.ok(), full.toJson().constData());
	qint64 newest = full.lastCheckpointSeq;
	QVERIFY(newest > 0);
	QList<AuditEntry> cps = byAction(AuditLog::actionCheckpoint);
	QVERIFY(cps.size() >= 2);
	qint64 cut = cps[cps.size() - 2].seq;
	sql(QString("DELETE FROM audit_log WHERE seq > %1").arg(cut));

	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
	AuditVerifyPins pins;
	pins.minCheckpoint = newest;
	r = AuditLog::verify(pins);
	QVERIFY(!r.ok());
	QCOMPARE(r.reason, QString("checkpoint_truncated"));

	pins.minCheckpoint = cut;
	r = AuditLog::verify(pins);
	QVERIFY2(r.ok(), r.toJson().constData());
}

void test_service_checkpoint::pinCheckpointHash_data()
{
	QTest::addColumn<bool>("replaced");
	QTest::newRow("cut off and grown again") << false;
	QTest::newRow("replaced by a rewritten one") << true;
}

/* BTD-351: the log is cut off before its newest checkpoint, or its newest
 * entries are changed, and it grows past the pinned number again: the
 * audit key of the database signs it, only the hash of the pinned
 * checkpoint tells */
void test_service_checkpoint::pinCheckpointHash()
{
	QFETCH(bool, replaced);

	Settings["audit_checkpoint_interval"] = 3;
	appendSample(9);
	AuditVerifyResult full = AuditLog::verify();
	QVERIFY2(full.ok(), full.toJson().constData());
	QList<AuditEntry> cps = byAction(AuditLog::actionCheckpoint);
	QCOMPARE(full.lastCheckpointHash, cps.last().hash);
	QCOMPARE(full.toMap().value("last_checkpoint_hash").toString(),
		QString::fromLatin1(cps.last().hash));
	AuditVerifyPins number, both;
	QVERIFY(number.setCheckpoint(QString::number(full.lastCheckpointSeq)));
	QVERIFY(both.setCheckpoint(QString("%1:%2").arg(full.lastCheckpointSeq)
		.arg(QString::fromLatin1(full.lastCheckpointHash).toUpper())));
	AuditVerifyResult r = AuditLog::verify(both);
	QVERIFY2(r.ok(), r.toJson().constData());
	QVERIFY(r.toMap().value("pin_warning").isNull());
	QCOMPARE(r.toMap().value("pinned_checkpoint_hash").toString(),
		QString::fromLatin1(full.lastCheckpointHash));

	sql(QString("DELETE FROM audit_log WHERE seq > %1")
		.arg(cps[cps.size() - 2].seq + (replaced ? 1 : 0)));
	if (replaced) {
		sql(QString("UPDATE audit_log SET actor='os:mallory' WHERE "
			"seq=%1").arg(cps[cps.size() - 2].seq + 1));
		recomputeFrom(1);
	}
	r = AuditLog::verify(both);
	QCOMPARE(r.reason, QString("checkpoint_truncated"));

	appendSample(9);
	/* the weaker pin passes, as before, and the report says so */
	r = AuditLog::verify(number);
	QVERIFY2(r.ok(), r.toJson().constData());
	QCOMPARE(r.toMap().value("pin_warning").toString(),
		QString("checkpoint_number_only"));
	QVERIFY(r.toMap().value("pinned_checkpoint_hash").isNull());
	r = AuditLog::verify(both);
	QVERIFY(!r.ok());
	QCOMPARE(r.reason, QString("checkpoint_replaced"));
	QVERIFY(r.chainOk());

	/* the hash of an entry that is no checkpoint pins nothing */
	AuditEntry first = AuditLog::entries().first();
	QVERIFY(both.setCheckpoint(QString("1:") +
				QString::fromLatin1(first.hash)));
	QCOMPARE(AuditLog::verify(both).reason, QString("checkpoint_replaced"));
}

void test_service_checkpoint::pinCheckpointText_data()
{
	QTest::addColumn<QString>("text");
	QTest::addColumn<bool>("valid");
	QString hash(64, 'a');
	QTest::newRow("number") << "12" << true;
	QTest::newRow("number and hash") << "12:" + hash << true;
	QTest::newRow("empty") << "" << false;
	QTest::newRow("zero") << "0" << false;
	QTest::newRow("negative") << "-1" << false;
	QTest::newRow("hash only") << ":" + hash << false;
	QTest::newRow("no hash after the colon") << "12:" << false;
	QTest::newRow("short hash") << "12:" + hash.mid(1) << false;
	QTest::newRow("long hash") << "12:a" + hash << false;
	QTest::newRow("no hex") << "12:" + QString(64, 'g') << false;
	QTest::newRow("newline") << "12:" + hash + "\n" << false;
	QTest::newRow("too large") << "99999999999999999999" << false;
}

void test_service_checkpoint::pinCheckpointText()
{
	QFETCH(QString, text);
	QFETCH(bool, valid);
	AuditVerifyPins pins;
	QCOMPARE(pins.setCheckpoint(text), valid);
	QCOMPARE(pins.isEmpty(), !valid);
}

void test_service_checkpoint::deletedCheckpointsNotSignedOver_data()
{
	QTest::addColumn<bool>("all");
	QTest::addColumn<int>("setting");
	QTest::newRow("all but the first") << false << 5;
	QTest::newRow("all") << true << 5;
	/* the setting is not signed */
	QTest::newRow("all, interval raised") << true << 100;
}

/* BTD-351: the checkpoints are deleted, an entry is changed and the chain
 * recomputed, but the audit key stays: the next entry signed the forged
 * log and verify() passed. unannouncedKeyAlone() and
 * raisedIntervalHidesNoDeletion() never wrote an entry afterwards,
 * forgedDeletionNotSigned() deleted the key, too. */
void test_service_checkpoint::deletedCheckpointsNotSignedOver()
{
	QFETCH(bool, all);
	QFETCH(int, setting);

	Settings["audit_checkpoint_interval"] = 5;
	appendSample(25);
	QList<AuditEntry> cps = byAction(AuditLog::actionCheckpoint);
	QVERIFY(cps.size() >= 4);
	sql(QString("DELETE FROM audit_log WHERE action='%1' AND seq > %2")
		.arg(AuditLog::actionCheckpoint).arg(all ? 0 : cps[0].seq));
	sql("UPDATE audit_log SET actor='os:mallory' WHERE "
		"seq=(SELECT MAX(seq) - 3 FROM audit_log)");
	renumber();
	recomputeFrom(1);
	Settings["audit_checkpoint_interval"] = setting;
	int left = all ? 0 : 1;
	QCOMPARE(AuditLog::verify().reason, QString("checkpoint_missing"));

	/* no entry signs it, nor does the first one after a new open */
	appendSample(12);
	reopenDatabase();
	appendSample(3);
	QCOMPARE(byAction(AuditLog::actionCheckpoint).size(), left);
	AuditVerifyResult r = AuditLog::verify();
	QCOMPARE(r.reason, QString("checkpoint_missing"));
	QCOMPARE(errorCode([&]() { AuditLog::checkpoint(ctx); }),
		QString("audit_checkpoint_missing"));
	QCOMPARE(errorCode([&]() { AuditLog::rotateKey(ctx); }),
		QString("audit_checkpoint_missing"));
	AuditSkippedCheckpoint skipped;
	AuditLog::exportJsonLines(ctx, nullptr, &skipped);
	QCOMPARE(skipped.code, QString("audit_checkpoint_missing"));
	/* a batch does not carry it along either */
	{
		Transaction;
		TransThrow();
		AuditBatch batch(ctx);
		for (int i = 0; i < 20; i++)
			batch.append("key.generate", "key", QString::number(i),
				AuditParams());
		batch.finish();
		TransCommitThrow();
	}
	QCOMPARE(byAction(AuditLog::actionCheckpoint).size(), left);

	/* adopted on request; the report names the stretch from now on */
	qint64 last = AuditLog::entries().last().seq;
	AuditEntry cp = AuditLog::adoptUnanchored(ctx);
	QCOMPARE(byAction(AuditLog::actionKeyCreate).size(), 1);
	appendSample(12);
	r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
	QCOMPARE(r.gaps.size(), 1);
	QVERIFY(r.gaps[0].adopted);
	QCOMPARE(r.gaps[0].firstSeq, all ? 1 : cps[0].seq);
	QCOMPARE(r.gaps[0].lastSeq, last);
	QCOMPARE(r.adoptedEntries, last - r.gaps[0].firstSeq + 1);
	QCOMPARE(cp.params.value("adopted_entries").toLongLong(),
		r.adoptedEntries);
	QVERIFY(r.toJson().contains(QString("\"checkpoint_gaps\":[{"
		"\"adopted\":true,\"first_seq\":%1,\"last_seq\":%2}]")
		.arg(r.gaps[0].firstSeq).arg(last).toUtf8()));

	/* the mark is signed */
	QVariantMap p = cp.params;
	p.remove("adopted_entries");
	setParams(cp.seq, p);
	recomputeFrom(cp.seq);
	QCOMPARE(AuditLog::verify().reason, QString("checkpoint_signature"));
}

/* BTD-351: a version before it signed a long tail without a mark when
 * there was a key: such a log stays valid, the report names the stretch */
void test_service_checkpoint::gapOfEarlierVersion()
{
	Settings["audit_checkpoint_interval"] = 5;
	appendSample(5);
	QList<AuditEntry> cps = byAction(AuditLog::actionCheckpoint);
	QCOMPARE(cps.size(), 1);
	KeyContext::session()->password.cleanse();
	appendSample(10);
	KeyContext::session()->password = dbPassword;
	AuditEntry head = AuditLog::entries().last();
	QVariantMap p;
	p["checkpoint_seq"] = head.seq;
	p["checkpoint_hash"] = QString::fromLatin1(head.hash);
	p["checkpoint_time"] = "2026-12-01T00:00:00Z";
	p["key_id"] = AuditKey::current();
	p["checkpoint_interval"] = 5;
	EVP_PKEY *pkey = auditPrivateKey();
	QVERIFY(pkey);
	p["signature"] = signature(pkey, p);
	EVP_PKEY_free(pkey);
	forgeEntry(AuditLog::actionCheckpoint, p["key_id"].toString(), p);

	appendSample(6);
	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
	QCOMPARE(r.gaps.size(), 1);
	QVERIFY(!r.gaps[0].adopted);
	QCOMPARE(r.gaps[0].firstSeq, cps[0].seq);
	QCOMPARE(r.gaps[0].lastSeq, head.seq);
	QCOMPARE(r.adoptedEntries, qint64(0));
}

void test_service_checkpoint::lateCheckpoint_data()
{
	QTest::addColumn<QString>("cause");
	QTest::newRow("database error") << "error";
	QTest::newRow("no password") << "password";
	QTest::newRow("entry of another process") << "other";
}

/* BTD-351: the checkpoint is due when the tail has reached its limit. One
 * that is missed there for an honest reason must not leave a log that only
 * an adoption signs. The older tests (failureEntryKeepsErrorCode(),
 * noPasswordKeepsEntry()) miss the first checkpoint of a log, which has one
 * entry to spare. */
void test_service_checkpoint::lateCheckpoint()
{
	QFETCH(QString, cause);

	Settings["audit_checkpoint_interval"] = 2;
	appendSample(2);
	QCOMPARE(byAction(AuditLog::actionCheckpoint).size(), 1);
	appendSample(1);
	if (cause == "error") {
		sql(QString("CREATE TEMP TRIGGER fault BEFORE INSERT ON audit_log "
			"WHEN NEW.action='%1' BEGIN "
			"SELECT RAISE(ABORT, 'BTD-351'); END")
			.arg(AuditLog::actionCheckpoint));
		appendSample(4);
		sql("DROP TRIGGER fault");
	} else if (cause == "password") {
		KeyContext::session()->password.cleanse();
		appendSample(8);
		KeyContext::session()->password = dbPassword;
	} else {
		forgeEntry("key.generate", "1", QVariantMap());
	}
	QCOMPARE(byAction(AuditLog::actionCheckpoint).size(), 1);
	appendSample(1);
	QList<AuditEntry> cps = byAction(AuditLog::actionCheckpoint);
	QCOMPARE(cps.size(), 2);
	QVERIFY(cps[1].params.value("own_entries").toLongLong() > 0);
	appendSample(5);
	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
	QVERIFY2(r.gaps.isEmpty(), r.toJson().constData());
}

/* Own entries do not carry along a stretch from before them, and a change
 * before them ends the run of a process that goes on */
void test_service_checkpoint::ownEntriesHideNoGap()
{
	Settings["audit_checkpoint_interval"] = 3;
	appendSample(3);
	KeyContext::session()->password.cleanse();
	appendSample(10);
	sql("UPDATE audit_log SET actor='os:mallory' WHERE seq=8");
	recomputeFrom(1);
	KeyContext::session()->password = dbPassword;
	appendSample(8);
	QCOMPARE(byAction(AuditLog::actionCheckpoint).size(), 1);
	QCOMPARE(errorCode([&]() { AuditLog::checkpoint(ctx); }),
		QString("audit_checkpoint_missing"));
}

void test_service_checkpoint::entriesOfOthersBetween_data()
{
	QTest::addColumn<int>("others");
	QTest::addColumn<bool>("rotated");
	QTest::newRow("at the limit") << 6 << false;
	QTest::newRow("at the limit, after a rotation") << 6 << true;
	QTest::newRow("one more than the limit") << 7 << false;
}

/* A process with the password beside calls without it (BTD-351): each own
 * entry at its place counts, not only those after the last foreign one, and
 * the entries of the others have to stay within the limit, interval + 1.
 * The checkpoint before them is an own entry, too. */
void test_service_checkpoint::entriesOfOthersBetween()
{
	QFETCH(int, others);
	QFETCH(bool, rotated);

	Settings["audit_checkpoint_interval"] = 5;
	appendSample(5);
	if (rotated)
		AuditLog::rotateKey(ctx);
	int cps = byAction(AuditLog::actionCheckpoint).size();
	/* no checkpoint on the way: the password comes later */
	KeyContext::session()->password.cleanse();
	for (int i = 0; i < others; i++) {
		appendSample(2);
		forgeEntry("key.generate", "1", QVariantMap());
	}
	KeyContext::session()->password = dbPassword;
	bool late = others > 6;
	QCOMPARE(errorCode([&]() { AuditLog::checkpoint(ctx); }),
		QString(late ? "audit_checkpoint_missing" : ""));
	QCOMPARE(byAction(AuditLog::actionCheckpoint).size(),
			cps + (late ? 0 : 1));
	AuditVerifyResult r = AuditLog::verify();
	QCOMPARE(r.ok(), !late);
	QVERIFY2(r.gaps.isEmpty(), r.toJson().constData());
	if (!late)
		QCOMPARE(byAction(AuditLog::actionCheckpoint).last()
			.params.value("own_entries").toInt(), 2 * others + 1);
}

void test_service_checkpoint::rotationOfDamagedLog_data()
{
	QTest::addColumn<bool>("checkpoint");
	QTest::newRow("an entry") << false;
	QTest::newRow("the signature of a checkpoint") << true;
}

/* Old damage before a valid checkpoint: checkpoints go on, but a rotation
 * would retire the only key that can sign this log (BTD-351) */
void test_service_checkpoint::rotationOfDamagedLog()
{
	QFETCH(bool, checkpoint);

	Settings["audit_checkpoint_interval"] = 5;
	appendSample(5);
	AuditEntry cp = byAction(AuditLog::actionCheckpoint).last();
	appendSample(15);
	if (checkpoint) {
		QVariantMap p = cp.params;
		p["signature"] = QString::fromLatin1(QByteArray(64, 'x')
					.toBase64());
		setParams(cp.seq, p);
	} else {
		sql("UPDATE audit_log SET actor='os:mallory' WHERE seq=3");
	}
	QString key = AuditKey::current();
	qint64 before = AuditLog::entries().size();
	QCOMPARE(errorCode([&]() { AuditLog::rotateKey(ctx); }),
		QString("audit_chain_broken"));
	QVERIFY2(errorText.contains("--audit-verify"), CCHAR(errorText));
	QCOMPARE(qint64(AuditLog::entries().size()), before);
	QCOMPARE(AuditKey::current(), key);
	QCOMPARE(sqlValue("SELECT COUNT(*) FROM audit_keys").toInt(), 1);
	QCOMPARE(errorCode([&]() { AuditLog::checkpoint(ctx); }), QString());
}

/* A rotation signs a late tail of its own process like any checkpoint. If
 * another process writes while the log is checked, it fails as a whole and
 * the next one works (BTD-351). */
void test_service_checkpoint::rotationLateAndBesideAWriter()
{
	Settings["audit_checkpoint_interval"] = 5;
	appendSample(5);
	QString key = AuditKey::current();
	KeyContext::session()->password.cleanse();
	appendSample(20);
	KeyContext::session()->password = dbPassword;
	TestSeams::duringAuditSign = []() {
		TestSeams::duringAuditSign = nullptr;
		forgeEntry("key.generate", "1", QVariantMap());
	};
	QString code = errorCode([&]() { AuditLog::rotateKey(ctx); });
	TestSeams::duringAuditSign = nullptr;
	QCOMPARE(code, QString("database_error"));
	QCOMPARE(AuditKey::current(), key);
	QCOMPARE(sqlValue("SELECT COUNT(*) FROM audit_keys").toInt(), 1);

	AuditEntry rot = AuditLog::rotateKey(ctx);
	QVERIFY(rot.params.value("own_entries").toInt() > 20);
	QVERIFY(AuditKey::current() != key);
	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
	QVERIFY2(r.gaps.isEmpty(), r.toJson().constData());
	QCOMPARE(r.checkpoints, qint64(3));
}

/* Two gaps, then a rotation: the numbers add up */
void test_service_checkpoint::adoptionBeforeRotation()
{
	Settings["audit_checkpoint_interval"] = 3;
	appendSample(3);
	qint64 adopted = 0;
	for (int i = 1; i <= 2; i++) {
		for (int n = 0; n < 6 + i; n++)
			forgeEntry("key.generate", "1", QVariantMap());
		AuditEntry cp = AuditLog::adoptUnanchored(ctx);
		adopted += cp.params.value("adopted_entries").toLongLong();
		AuditLog::rotateKey(ctx);
		appendSample(7);
		AuditVerifyResult r = AuditLog::verify();
		QVERIFY2(r.ok(), r.toJson().constData());
		QCOMPARE(r.gaps.size(), i);
		QVERIFY(r.gaps[i - 1].adopted);
		QCOMPARE(r.gaps[i - 1].lastSeq, cp.seq - 1);
		QCOMPARE(r.adoptedEntries, adopted);
		QCOMPARE(r.auditKeys.size(), i + 1);
	}
}

/* A checkpoint with the exact action and a wrong signature: nothing is
 * signed on top of it */
void test_service_checkpoint::forgedCheckpointNotSigned()
{
	appendSample(2);
	AuditEntry cp = AuditLog::checkpoint(ctx);
	appendSample(2);
	AuditEntry head = AuditLog::entries().last();
	QVariantMap p = cp.params;
	p["checkpoint_seq"] = head.seq;
	p["checkpoint_hash"] = QString::fromLatin1(head.hash);
	forgeEntry(AuditLog::actionCheckpoint, cp.objectId, p);
	QCOMPARE(errorCode([&]() { AuditLog::checkpoint(ctx); }),
		QString("audit_chain_broken"));
	QCOMPARE(errorCode([&]() { AuditLog::adoptUnanchored(ctx); }),
		QString("audit_chain_broken"));
	QCOMPARE(AuditLog::verify().reason, QString("checkpoint_signature"));
}

void test_service_checkpoint::orphanAnnouncement_data()
{
	QTest::addColumn<bool>("hidden");
	QTest::newRow("in the index") << false;
	QTest::newRow("hidden from the index") << true;
}

/* The log ends with the announcement of the first key: its checkpoint and
 * everything after it is gone */
void test_service_checkpoint::orphanAnnouncement()
{
	QFETCH(bool, hidden);

	appendSample(2);
	AuditLog::checkpoint(ctx);
	appendSample(2);
	sql("DELETE FROM audit_log WHERE seq > 3");
	if (hidden)
		changeOpen(lyingIndex("i_audit_log_action",
			"(CASE seq WHEN 3 THEN 'x' ELSE action END)",
			"(action)"));
	AuditVerifyResult r = AuditLog::verify();
	QCOMPARE(r.reason, QString("checkpoint_missing"));
	QCOMPARE(errorCode([&]() { AuditLog::checkpoint(ctx); }),
		QString("audit_checkpoint_missing"));
	AuditLog::adoptUnanchored(ctx);
	r = AuditLog::verify();
	/* the lying index itself is reported (BTD-372) */
	QCOMPARE(r.reason, QString(hidden ? "database_index" : ""));
	QCOMPARE(r.ok(), !hidden);
	QCOMPARE(r.adoptedEntries, qint64(3));
}

void test_service_checkpoint::adoptionNeedsKeyOfChain_data()
{
	QTest::addColumn<bool>("rotated");
	QTest::newRow("announcement deleted") << false;
	QTest::newRow("rotation deleted") << true;
}

/* A signature of a key the chain does not lead to would make the log
 * invalid for good */
void test_service_checkpoint::adoptionNeedsKeyOfChain()
{
	QFETCH(bool, rotated);

	appendSample(2);
	AuditEntry cp = AuditLog::checkpoint(ctx);
	if (rotated) {
		AuditLog::rotateKey(ctx);
		sql(QString("DELETE FROM audit_log WHERE seq > %1")
			.arg(cp.seq));
	} else {
		removeCheckpoints(false);
	}
	int entries = AuditLog::entries().size();
	QCOMPARE(AuditLog::verify().reason, QString("checkpoint_missing"));
	QCOMPARE(errorCode([&]() { AuditLog::adoptUnanchored(ctx); }),
		QString("audit_key_missing"));
	QCOMPARE(errorCode([&]() { AuditLog::checkpoint(ctx); }),
		QString("audit_key_missing"));
	QCOMPARE(AuditLog::entries().size(), entries);
}

/* A column that compares without case makes "Audit.checkpoint" a
 * checkpoint for a query, but not for verify() */
void test_service_checkpoint::checkpointInOtherCase()
{
	Settings["audit_checkpoint_interval"] = 5;
	appendSample(25);
	QList<AuditEntry> cps = byAction(AuditLog::actionCheckpoint);
	sql(QString("DELETE FROM audit_log WHERE action='%1' AND seq > %2")
		.arg(AuditLog::actionCheckpoint).arg(cps[0].seq));
	QString ddl = sqlValue("SELECT sql FROM sqlite_master WHERE "
				"name='audit_log' AND type='table'").toString();
	QString nocase = ddl;
	nocase.replace(QRegularExpression("(\\baction\\b[^,]*)"),
			"\\1 COLLATE NOCASE");
	QVERIFY(nocase != ddl);
	sql("CREATE TEMP TABLE copy AS SELECT * FROM audit_log");
	sql("DROP TABLE audit_log");
	sql(nocase);
	sql("INSERT INTO audit_log SELECT * FROM copy");
	sql("DROP TABLE copy");
	renumber();
	QString fake = QString(AuditLog::actionCheckpoint).replace(0, 1, "A");
	sql(QString("UPDATE audit_log SET action='%1' WHERE "
		"seq=(SELECT MAX(seq) - 1 FROM audit_log)").arg(fake));
	recomputeFrom(1);
	QCOMPARE(sqlValue(QString("SELECT COUNT(*) FROM audit_log WHERE "
		"action='%1'").arg(AuditLog::actionCheckpoint)).toInt(), 2);
	appendSample(8);
	QCOMPARE(errorCode([&]() { AuditLog::adoptUnanchored(ctx); }),
		QString("audit_chain_broken"));
	QCOMPARE(byAction(AuditLog::actionCheckpoint).size(), 1);
	QCOMPARE(AuditLog::verify().reason, QString("checkpoint_missing"));
}

/* The seq of the last checkpoint as the index of the action has it */
qint64 test_service_checkpoint::indexedCheckpoint()
{
	return sqlValue(QString("SELECT seq FROM audit_log INDEXED BY "
		"i_audit_log_action WHERE action='%1' ORDER BY seq DESC LIMIT 1")
		.arg(AuditLog::actionCheckpoint)).toLongLong();
}

void test_service_checkpoint::checkpointOfTheIndex_data()
{
	QTest::addColumn<QString>("kind");
	QTest::newRow("index of the action") << "action";
	QTest::newRow("covering index, seq is no key") << "covering";
	QTest::newRow("index out of order") << "order";
}

/* An index of the file that calls an ordinary entry a checkpoint. A query
 * by the action, also one that reads the action, answers from it. */
void test_service_checkpoint::checkpointOfTheIndex()
{
	QFETCH(QString, kind);

	Settings["audit_checkpoint_interval"] = 5;
	appendSample(25);
	QList<AuditEntry> cps = byAction(AuditLog::actionCheckpoint);
	sql(QString("DELETE FROM audit_log WHERE action='%1' AND seq > %2")
		.arg(AuditLog::actionCheckpoint).arg(cps[0].seq));
	renumber();
	qint64 fake = AuditLog::entries().last().seq - 1;
	setParams(fake, QVariantMap { { "key_id", AuditKey::current() },
					{ "checkpoint_interval", 5 } });
	recomputeFrom(1);
	QString action = QString("CASE seq WHEN %1 THEN '%2' ELSE action END")
			.arg(fake).arg(AuditLog::actionCheckpoint);
	QStringList change;
	if (kind == "covering") {
		change = seqWithoutKey();
		change << lyingIndex("i_a", "(seq, " + action + ", params)",
				"(seq, action, params)");
	} else if (kind == "order") {
		action = QString("CASE seq WHEN %1 THEN '%2' WHEN %3 THEN 'x' "
			"ELSE action END, -seq").arg(fake)
			.arg(AuditLog::actionCheckpoint).arg(cps[0].seq);
	}
	change << lyingIndex("i_audit_log_action", "(" + action + ")",
				"(action)");
	changeOpen(change);
	/* the index does what it was made for */
	QCOMPARE(indexedCheckpoint(), fake);
	/* only the checkpoint is skipped, the entries are written */
	int entries = AuditLog::entries().size();
	appendSample(8);
	QCOMPARE(AuditLog::entries().size(), entries + 8);
	QCOMPARE(byAction(AuditLog::actionCheckpoint).size(), 1);
	QCOMPARE(errorCode([&]() { AuditLog::checkpoint(ctx); }),
		QString("audit_chain_broken"));
	QCOMPARE(errorCode([&]() { AuditLog::adoptUnanchored(ctx); }),
		QString("audit_chain_broken"));
	QCOMPARE(AuditLog::verify().reason, QString("checkpoint_missing"));
	/* the way out */
	sql("REINDEX");
	QCOMPARE(errorCode([&]() { AuditLog::checkpoint(ctx); }),
		QString("audit_checkpoint_missing"));
	QCOMPARE(errorCode([&]() { AuditLog::adoptUnanchored(ctx); }),
		QString());
	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
	QVERIFY(r.adoptedEntries > 0);
}

/* The genuine last checkpoint C, kept only in a partial index that SQLite
 * takes for the query from C on, and a forged log in the table, which
 * every other query sees */
void test_service_checkpoint::replayedCheckpoint()
{
	Settings["audit_checkpoint_interval"] = 5;
	appendSample(25);
	QList<AuditEntry> cps = byAction(AuditLog::actionCheckpoint);
	QVERIFY(cps.size() > 2);
	const AuditEntry c = cps.last();
	Settings["audit_checkpoint_interval"] = 1000;
	for (qint64 n = AuditLog::entries().last().seq; n < c.seq + 3; n++)
		appendSample(1);
	QCOMPARE(byAction(AuditLog::actionCheckpoint).size(), cps.size());
	sql(QString("UPDATE audit_log SET action='key.generate', params='{}' "
		"WHERE action='%1' AND seq > %2")
		.arg(AuditLog::actionCheckpoint).arg(cps[0].seq));
	sql(QString("UPDATE audit_log SET actor='os:mallory' WHERE seq > %1")
		.arg(cps[0].seq));
	recomputeFrom(1);
	QCOMPARE(AuditLog::verify().reason, QString("checkpoint_missing"));

	const QList<QPair<QString, QString> > columns {
		{ "created", c.time }, { "actor", c.actor },
		{ "channel", c.channel }, { "action", c.action },
		{ "object_type", c.objectType }, { "object_id", c.objectId },
		{ "params", QString::fromUtf8(AuditLog::canonicalJson(
			c.params)) }, { "result", c.result },
		{ "error_code", c.errorCode },
		{ "prev_hash", QString::fromLatin1(c.prevHash) },
		{ "hash", QString::fromLatin1(c.hash) },
	};
	QMap<QString, QString> genuine;
	QStringList names { "seq" }, content { "seq" };
	for (const auto &col : columns) {
		QString value = col.second;
		genuine[col.first] = QString("CASE seq WHEN %1 THEN '%2' "
			"ELSE %3 END").arg(QString::number(c.seq),
				value.replace("'", "''"), col.first);
		names << col.first;
		content << genuine[col.first];
	}
	QStringList change = seqWithoutKey();
	change << lyingIndex("i_audit_log_action",
			"(" + genuine["action"] + ")", "(action)")
		<< lyingIndex("i_a", QString("(seq, %1, %2)")
			.arg(genuine["action"], genuine["params"]),
			"(seq, action, params)")
		<< lyingIndex("i_p", QString("(%1) WHERE seq=%2")
			.arg(content.join(", ")).arg(c.seq),
			QString("(%1) WHERE seq>=%2")
			.arg(names.join(", ")).arg(c.seq));
	changeOpen(change);
	QCOMPARE(indexedCheckpoint(), c.seq);
	/* the query of the scan, from C on: C and nothing else */
	{
		XSqlQuery q;
		SQL_PREPARE(q, "SELECT seq, created, actor, channel, action, "
			"object_type, object_id, params, result, error_code, "
			"prev_hash, hash FROM audit_log WHERE seq >= ? "
			"ORDER BY seq LIMIT 1000");
		q.bindValue(0, c.seq);
		QVERIFY(q.exec());
		QVERIFY(q.next());
		QCOMPARE(q.value(11).toString().toLatin1(), c.hash);
		QVERIFY(!q.next());
	}
	int entries = AuditLog::entries().size();
	QCOMPARE(errorCode([&]() { AuditLog::checkpoint(ctx); }),
		QString("audit_chain_broken"));
	QCOMPARE(errorCode([&]() { AuditLog::rotateKey(ctx); }),
		QString("audit_chain_broken"));
	QCOMPARE(errorCode([&]() { AuditLog::adoptUnanchored(ctx); }),
		QString("audit_chain_broken"));
	AuditSkippedCheckpoint skipped;
	AuditLog::exportJsonLines(ctx, nullptr, &skipped);
	QCOMPARE(skipped.code, QString("audit_chain_broken"));
	QCOMPARE(AuditLog::entries().size(), entries);
	QCOMPARE(AuditLog::verify().reason, QString("checkpoint_missing"));
}

/* Another process signs between the two reads of a checkpoint: the log is
 * fine, so nobody may be sent to repair an index */
void test_service_checkpoint::checkpointOfOtherProcess()
{
	appendSample(2);
	AuditLog::checkpoint(ctx);
	appendSample(2);
	int runs = 0;
	TestSeams::duringAuditSign = [&]() {
		if (!runs++)
			AuditLog::checkpoint(ctx);
	};
	QString code = errorCode([&]() { AuditLog::checkpoint(ctx); });
	TestSeams::duringAuditSign = nullptr;
	/* the number is taken: a write error, not a verdict on the log */
	QCOMPARE(code, QString("database_error"));
	QCOMPARE(runs, 2);
	QCOMPARE(errorCode([&]() { AuditLog::checkpoint(ctx); }), QString());
	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
	QVERIFY(r.gaps.isEmpty());
}

void test_service_checkpoint::checkpointOutOfRange_data()
{
	QTest::addColumn<qint64>("number");
	QTest::newRow("behind the end") << qint64(9000000);
	QTest::newRow("before the start") << qint64(-1);
}

/* An index with a wrong number for every checkpoint: none would ever be due
 * again, and nobody would hear of it */
void test_service_checkpoint::checkpointOutOfRange()
{
	QFETCH(qint64, number);

	Settings["audit_checkpoint_interval"] = 5;
	appendSample(13);
	QStringList change = seqWithoutKey();
	change << "DROP INDEX IF EXISTS i_audit_log_action"
		<< lyingIndex("i_c", QString("(action, CASE action WHEN '%1' "
			"THEN %2 ELSE seq END, params)")
			.arg(AuditLog::actionCheckpoint).arg(number),
			"(action, seq, params)");
	changeOpen(change);
	QCOMPARE(sqlValue(QString("SELECT seq FROM audit_log INDEXED BY i_c "
		"WHERE action='%1' ORDER BY seq DESC LIMIT 1")
		.arg(AuditLog::actionCheckpoint)).toLongLong(), number);
	warning->takeNotices();
	appendSample(8);
	QStringList n = warning->takeNotices();
	QCOMPARE(n.size(), 1);
	QVERIFY2(n[0].contains("audit_chain_broken") &&
		n[0].contains("REINDEX"), CCHAR(n[0]));
}

void test_service_checkpoint::hiddenCheckpoint_data()
{
	QTest::addColumn<bool>("all");
	QTest::newRow("the newest") << false;
	QTest::newRow("all") << true;
}

/* An index without the checkpoint, in a log that is fine: an adoption
 * would count from the wrong place and make the log invalid for good */
void test_service_checkpoint::hiddenCheckpoint()
{
	QFETCH(bool, all);

	Settings["audit_checkpoint_interval"] = 5;
	appendSample(13);
	QList<AuditEntry> cps = byAction(AuditLog::actionCheckpoint);
	QVERIFY(cps.size() > 1);
	changeOpen(lyingIndex("i_audit_log_action", all ?
		QString("(CASE action WHEN '%1' THEN 'x' ELSE action END)")
			.arg(AuditLog::actionCheckpoint) :
		QString("(CASE seq WHEN %1 THEN 'x' ELSE action END)")
			.arg(cps.last().seq), "(action)"));
	QCOMPARE(indexedCheckpoint(), all ? 0 : cps[cps.size() - 2].seq);
	/* the log is fine, the index is not (BTD-372) */
	QCOMPARE(AuditLog::verify().reason, QString("database_index"));
	QCOMPARE(errorCode([&]() { AuditLog::adoptUnanchored(ctx); }),
		QString("audit_chain_broken"));
	QCOMPARE(errorCode([&]() { AuditLog::checkpoint(ctx); }),
		QString("audit_chain_broken"));
	AuditVerifyResult r = AuditLog::verify();
	QCOMPARE(r.reason, QString("database_index"));
	QCOMPARE(r.firstBrokenSeq, qint64(0));
	sql("REINDEX");
	QCOMPARE(errorCode([&]() { AuditLog::checkpoint(ctx); }), QString());
	r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
	QCOMPARE(r.adoptedEntries, qint64(0));
	QVERIFY(r.gaps.isEmpty());
}

/* A checkpoint of a key that somebody else announced, which hands over to
 * the current key: valid by itself, but not where the chain leads to */
void test_service_checkpoint::checkpointOfForeignKey()
{
	appendSample(2);
	AuditLog::checkpoint(ctx);
	Passwd pass;
	pass = dbPassword; /* generate() takes no other one (BTD-349) */
	AuditKey::Generated k = AuditKey::generate(pass);
	forgeEntry(AuditLog::actionKeyCreate, k.id, QVariantMap {
		{ "key_id", k.id }, { "key_type", AuditKey::typeEd25519 },
		{ "public_key", QString::fromLatin1(k.publicPem) } });
	AuditEntry head = AuditLog::entries().last();
	QVariantMap p {
		{ "checkpoint_seq", head.seq },
		{ "checkpoint_hash", QString::fromLatin1(head.hash) },
		{ "checkpoint_time", head.time }, { "key_id", k.id },
		{ "next_key_id", AuditKey::current() },
		{ "checkpoint_interval", 100 } };
	p["signature"] = QString::fromLatin1(AuditKey::sign(k,
			AuditLog::checkpointPayload(p), pass).toBase64());
	forgeEntry(AuditLog::actionCheckpoint, k.id, p);
	QCOMPARE(AuditLog::verify().reason, QString("checkpoint_key"));
	int entries = AuditLog::entries().size();
	QCOMPARE(errorCode([&]() { AuditLog::checkpoint(ctx); }),
		QString("audit_chain_broken"));
	QCOMPARE(errorCode([&]() { AuditLog::adoptUnanchored(ctx); }),
		QString("audit_chain_broken"));
	QCOMPARE(AuditLog::entries().size(), entries);
}

void test_service_checkpoint::invalidAnnouncement_data()
{
	QTest::addColumn<QString>("id");
	QTest::addColumn<bool>("first");
	for (bool first : { false, true }) {
		const char *where = first ? "first key" : "after a checkpoint";
		QTest::addRow("no id, %s", where) << "" << first;
		QTest::addRow("another id, %s", where) << "00ff" << first;
	}
}

/* verify() never accepts the announcement, so nothing is signed over it */
void test_service_checkpoint::invalidAnnouncement()
{
	QFETCH(QString, id);
	QFETCH(bool, first);

	appendSample(2);
	if (!first)
		AuditLog::checkpoint(ctx);
	Passwd pass;
	pass = dbPassword; /* generate() takes no other one (BTD-349) */
	AuditKey::Generated k = AuditKey::generate(pass);
	forgeEntry(AuditLog::actionKeyCreate, id, QVariantMap {
		{ "key_id", id }, { "key_type", AuditKey::typeEd25519 },
		{ "public_key", QString::fromLatin1(k.publicPem) } });
	QCOMPARE(AuditLog::verify().reason, QString("checkpoint_key"));
	QCOMPARE(errorCode([&]() { AuditLog::adoptUnanchored(ctx); }),
		QString("audit_chain_broken"));
}

void test_service_checkpoint::ownRunAfterRollback_data()
{
	QTest::addColumn<QString>("what");
	QTest::newRow("entry") << "entry";
	QTest::newRow("checkpoint and an entry after it") << "checkpoint";
	QTest::newRow("batch") << "batch";
}

/* What a rollback removes does not count as an own entry, and what was
 * there before it still does */
void test_service_checkpoint::ownRunAfterRollback()
{
	QFETCH(QString, what);

	Settings["audit_checkpoint_interval"] = 2;
	appendSample(2);
	KeyContext::session()->password.cleanse();
	appendSample(6);
	qint64 head = AuditLog::entries().last().seq;
	{
		Transaction;
		TransThrow();
		if (what == "checkpoint")
			KeyContext::session()->password = dbPassword;
		if (what == "batch") {
			AuditBatch batch(ctx);
			for (int i = 0; i < 5; i++)
				batch.append("key.generate", "key", "1",
					AuditParams());
			batch.finish();
		} else {
			appendSample(2);
		}
		QCOMPARE(byAction(AuditLog::actionCheckpoint).size(),
			what == "checkpoint" ? 2 : 1);
	}
	QCOMPARE(AuditLog::entries().last().seq, head);
	KeyContext::session()->password = dbPassword;
	appendSample(1);
	QList<AuditEntry> cps = byAction(AuditLog::actionCheckpoint);
	QCOMPARE(cps.size(), 2);
	/* the new entry, the six and the checkpoint before them */
	QCOMPARE(cps[1].params.value("own_entries").toInt(), 8);
	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(r.ok() && r.gaps.isEmpty(), r.toJson().constData());
}

/* A setting above the default is not signed before the first checkpoint:
 * a batch in a new database must not wait for it */
void test_service_checkpoint::bulkWithRaisedInterval()
{
	Settings["audit_checkpoint_interval"] = 500;
	{
		Transaction;
		TransThrow();
		AuditBatch batch(ctx);
		for (int i = 0; i < 300; i++)
			batch.append("key.generate", "key", "1", AuditParams());
		batch.finish();
		TransCommitThrow();
	}
	QCOMPARE(byAction(AuditLog::actionCheckpoint).size(), 1);
	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(r.ok() && r.gaps.isEmpty(), r.toJson().constData());
}

/* A last checkpoint from before BTD-133 signed no interval: a setting
 * lowered since does not make its log need an adoption */
void test_service_checkpoint::checkpointWithoutInterval()
{
	appendSample(2);
	AuditLog::checkpoint(ctx);
	AuditEntry head = AuditLog::entries().last();
	QVariantMap p;
	p["checkpoint_seq"] = head.seq;
	p["checkpoint_hash"] = QString::fromLatin1(head.hash);
	p["checkpoint_time"] = "2026-10-20T00:00:00Z";
	p["key_id"] = AuditKey::current();
	EVP_PKEY *pkey = auditPrivateKey();
	QVERIFY(pkey);
	p["signature"] = signature(pkey, p);
	EVP_PKEY_free(pkey);
	forgeEntry(AuditLog::actionCheckpoint, p["key_id"].toString(), p);
	for (int i = 0; i < 50; i++)
		forgeEntry("key.generate", "1", QVariantMap());
	Settings["audit_checkpoint_interval"] = 5;
	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
	appendSample(1);
	QCOMPARE(byAction(AuditLog::actionCheckpoint).size(), 3);
	r = AuditLog::verify();
	QVERIFY2(r.ok() && r.gaps.isEmpty(), r.toJson().constData());
}

void test_service_checkpoint::droppedEntryFails_data()
{
	QTest::addColumn<QString>("trigger");
	QTest::addColumn<bool>("batch");
	QString drop = "BEFORE INSERT ON audit_log WHEN "
		"NEW.action='key.generate' AND NEW.result='success' "
		"BEGIN SELECT RAISE(IGNORE); END";
	QString change = "AFTER INSERT ON audit_log WHEN "
		"NEW.action='key.generate' AND NEW.result='success' "
		"BEGIN UPDATE audit_log SET %1 WHERE seq=NEW.seq; END";
	QTest::newRow("dropped") << drop << false;
	QTest::newRow("dropped in a batch") << drop << true;
	QTest::newRow("deleted at once") << "AFTER INSERT ON audit_log WHEN "
		"NEW.action='key.generate' AND NEW.result='success' "
		"BEGIN DELETE FROM audit_log WHERE seq=NEW.seq; END" << false;
	QTest::newRow("actor changed") << change.arg("actor='os:x'") << false;
	QTest::newRow("params changed") << change.arg("params='{}'") << true;
	QTest::newRow("moved") << change.arg("seq=NEW.seq+1") << false;
}

/* BTD-351: a trigger in the database file drops or changes an audit entry
 * without an error: the operation succeeded, the next entry took the
 * number and verify() passed. The triggers of the older tests all raise an
 * error. A TEMP trigger is not in the file: only reading the entry back
 * finds it, not the check of the schema. */
void test_service_checkpoint::droppedEntryFails()
{
	QFETCH(QString, trigger);
	QFETCH(bool, batch);

	appendSample(2);
	sql("CREATE TEMP TRIGGER btd351 " + trigger);
	QString code = errorCode([&]() {
		if (!batch) {
			Database.model<db_key>()->newKey(ctx,
				keyjob("EC:prime256v1"), "victim");
			return;
		}
		Transaction;
		TransThrow();
		AuditBatch log(ctx);
		log.append("key.generate", "key", "1",
			AuditParams().set("name", "victim"));
		log.finish();
		TransCommitThrow();
	});
	QCOMPARE(code, QString("audit_entry_not_stored"));
	sql("DROP TRIGGER btd351");
	reopenDatabase();
	QCOMPARE(sqlValue("SELECT COUNT(*) FROM items WHERE name='victim'")
			.toInt(), 0);
	/* the failure is on record */
	QList<AuditEntry> list = AuditLog::entries();
	QCOMPARE(list.size(), batch ? 2 : 3);
	if (!batch) {
		QCOMPARE(list[2].result, QString("failure"));
		QCOMPARE(list[2].errorCode, code);
	}
	QVERIFY(AuditLog::verify().ok());
}

void test_service_checkpoint::droppedCheckpointFails()
{
	sql(QString("CREATE TEMP TRIGGER btd351 BEFORE INSERT ON audit_log WHEN "
		"NEW.action='%1' BEGIN SELECT RAISE(IGNORE); END")
		.arg(AuditLog::actionCheckpoint));
	QCOMPARE(keyAtCheckpoint(3, "victim"),
		QString("audit_entry_not_stored"));
	QCOMPARE(sqlValue("SELECT COUNT(*) FROM items WHERE name='victim'")
			.toInt(), 0);
	QCOMPARE(errorCode([&]() { AuditLog::checkpoint(ctx); }),
		QString("audit_entry_not_stored"));
	QCOMPARE(sqlValue("SELECT COUNT(*) FROM audit_keys").toInt(), 0);
}

void test_service_checkpoint::removingSchemaFails_data()
{
	QTest::addColumn<QStringList>("statements");
	QTest::newRow("trigger on the log") << QStringList {
		"CREATE TRIGGER btd351 AFTER INSERT ON Audit_Log WHEN "
		"NEW.action='audit.checkpoint' BEGIN SELECT 1; END" };
	QTest::newRow("trigger on another table") << QStringList {
		"CREATE TRIGGER btd351 AFTER INSERT ON items BEGIN DELETE FROM "
		"Audit_Log WHERE action='key.export_private' AND "
		"seq=(SELECT MAX(seq) FROM \"audit_log\"); END" };
	/* SQLite takes the type in any case */
	QTest::newRow("trigger of type TRIGGER") << QStringList {
		"CREATE TRIGGER btd351 AFTER INSERT ON items BEGIN DELETE FROM "
		"audit_log WHERE seq=(SELECT MAX(seq) FROM audit_log); END",
		"PRAGMA writable_schema=ON",
		"UPDATE sqlite_master SET type='TRIGGER' WHERE name='btd351'",
		"PRAGMA writable_schema=OFF" };
	QTest::newRow("table on the same page") << QStringList {
		"CREATE TABLE btd351 (seq INTEGER PRIMARY KEY)",
		"CREATE TRIGGER btd351t AFTER INSERT ON items BEGIN DELETE FROM "
		"btd351 WHERE seq=(SELECT MAX(seq) FROM btd351); END",
		"PRAGMA writable_schema=ON",
		"UPDATE sqlite_master SET rootpage=(SELECT rootpage FROM "
		"sqlite_master WHERE name='audit_log') WHERE name='btd351'",
		"PRAGMA writable_schema=OFF" };
	/* SQLite reads the page number from a BLOB, too */
	QTest::newRow("table on the same page, as BLOB") << QStringList {
		"CREATE TABLE btd351 (seq INTEGER PRIMARY KEY)",
		"PRAGMA writable_schema=ON",
		"UPDATE sqlite_master SET rootpage=CAST(CAST((SELECT rootpage "
		"FROM sqlite_master WHERE name='audit_log') AS TEXT) AS BLOB) "
		"WHERE name='btd351'",
		"PRAGMA writable_schema=OFF" };
	QTest::newRow("view") << QStringList {
		"ALTER TABLE audit_log RENAME TO a_log",
		"CREATE VIEW audit_log AS SELECT * FROM a_log",
		"CREATE TRIGGER btd351 INSTEAD OF INSERT ON audit_log BEGIN "
		"INSERT INTO a_log VALUES (NEW.seq, NEW.created, NEW.actor, "
		"NEW.channel, NEW.action, NEW.object_type, NEW.object_id, "
		"NEW.params, NEW.result, NEW.error_code, NEW.prev_hash, "
		"NEW.hash); END" };
}

/* BTD-351: the schema keeps the entry now, but can remove it with a later
 * write to another table, and its number is free again then. A trigger on the
 * log can add entries before every checkpoint. */
void test_service_checkpoint::removingSchemaFails()
{
	QFETCH(QStringList, statements);

	appendSample(2);
	for (const QString &s : statements)
		sql(s);
	QCOMPARE(errorCode([&]() { appendSample(1); }),
		QString("audit_entry_not_stored"));
	QCOMPARE(errorCode([&]() {
		Transaction;
		TransThrow();
		AuditBatch log(ctx);
		log.append("key.generate", "key", "1", AuditParams());
		log.finish();
		TransCommitThrow();
	}), QString("audit_entry_not_stored"));
	QCOMPARE(AuditLog::entries().size(), 2);
}

void test_service_checkpoint::keyRotation()
{
	Settings["audit_checkpoint_interval"] = 5;
	appendSample(5);
	QString oldKey = AuditKey::current();
	QVERIFY(!oldKey.isEmpty());

	AuditEntry rot = AuditLog::rotateKey(ctx);
	QString newKey = AuditKey::current();
	QVERIFY(!newKey.isEmpty());
	QVERIFY(newKey != oldKey);

	/* The new key is announced, then a checkpoint of the old key over
	 * the announcement names it, and the new key signs at once */
	QList<AuditEntry> list = AuditLog::entries();
	QCOMPARE(list.size(), 10);
	QCOMPARE(list[7].action, QString(AuditLog::actionKeyCreate));
	QCOMPARE(list[7].objectId, newKey);
	QCOMPARE(rot.seq, qint64(9));
	QCOMPARE(rot.params.value("key_id").toString(), oldKey);
	QCOMPARE(rot.params.value("next_key_id").toString(), newKey);
	QCOMPARE(rot.params.value("checkpoint_seq").toLongLong(), qint64(8));
	QCOMPARE(list[9].params.value("key_id").toString(), newKey);
	QCOMPARE(list[9].params.value("checkpoint_seq").toLongLong(), qint64(9));

	/* The old key is retired: public part kept, private part gone */
	QCOMPARE(sqlValue(QString("SELECT retired FROM audit_keys WHERE "
		"key_id='%1'").arg(oldKey)).toInt(), 1);
	QVERIFY(sqlValue(QString("SELECT private FROM audit_keys WHERE "
		"key_id='%1'").arg(oldKey)).isNull());
	QVERIFY(!sqlValue(QString("SELECT public_key FROM audit_keys WHERE "
		"key_id='%1'").arg(oldKey)).toString().isEmpty());

	appendSample(5);
	list = byAction(AuditLog::actionCheckpoint);
	QCOMPARE(list.size(), 4);
	QCOMPARE(list[2].params.value("key_id").toString(), newKey);

	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
	QCOMPARE(r.checkpoints, qint64(4));
	QCOMPARE(r.auditKeys, QStringList({ oldKey, newKey }));

	/* A checkpoint of the old key after the rotation is not trusted */
	QVariantMap forged = list[2].params;
	forged["key_id"] = oldKey;
	sql(QString("UPDATE audit_log SET params='%1' WHERE seq=%2")
		.arg(QString::fromUtf8(AuditLog::canonicalJson(forged)))
		.arg(list[2].seq));
	recomputeFrom(list[2].seq);
	r = AuditLog::verify();
	QCOMPARE(r.reason, QString("checkpoint_key"));
	QCOMPARE(r.lastCheckpointSeq, qint64(9));
}

void test_service_checkpoint::passwordChange()
{
	appendSample(1);
	AuditLog::checkpoint(ctx);

	/* What MainWindow::changeDbPass() does, without the dialogs */
	Passwd newPass;
	newPass = "a new database password";
	{
		Transaction;
		QVERIFY(TransBegin());
		AuditKey::reencrypt(newPass);
		QString hash = pki_evp::sha512passwT(newPass,
					Entropy::makeSalt());
		Settings["pwhash"] = hash;
		QVERIFY(TransCommit());
		KeyContext::session()->passHash = hash;
		KeyContext::session()->password = newPass;
	}
	appendSample(1);
	AuditLog::checkpoint(ctx);
	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
	QCOMPARE(r.checkpoints, qint64(2));

	/* The old password no longer opens the audit key */
	QVERIFY(!auditPrivateKey());
	KeyContext::session()->password = dbPassword;
	KeyContext::session()->passHash = pki_evp::sha512passwT(KeyContext::session()->password,
					Entropy::makeSalt());
}

void test_service_checkpoint::reservedActions()
{
	for (const char *action : { AuditLog::actionCheckpoint,
				AuditLog::actionKeyCreate }) {
		QVERIFY_THROWS_EXCEPTION(errorEx,
			AuditLog::append(ctx, action, "audit_key", ""));
	}
	QCOMPARE(errorCode([&]() { AuditLog::checkpoint(ctx); }),
		QString("empty_audit_log"));
	QCOMPARE(AuditLog::entries().size(), 0);
}

#ifdef OPENSSL_PROGRAM
QByteArray test_service_checkpoint::openssl(const QStringList &args,
				int *exitCode, const QByteArray &input)
{
	QProcess p;
	p.setProcessChannelMode(QProcess::MergedChannels);
	p.start(OPENSSL_PROGRAM, args);
	p.write(input);
	p.closeWriteChannel();
	if (!p.waitForFinished(30000))
		*exitCode = -1;
	else
		*exitCode = p.exitCode();
	return p.readAll();
}

/* The commands of doc/audit-checkpoints.md, with the payload extraction
 * done here instead of jq: each checkpoint line of the export verifies
 * with the public key of its key_id, and that key id is the SHA-256 of
 * the DER public key */
void test_service_checkpoint::opensslVerifiesExport(const QByteArray &jsonl,
						int expected)
{
	QMap<QString, QString> pemFile;
	int verified = 0, rc;

	for (const QByteArray &line : jsonl.split('\n')) {
		if (line.isEmpty())
			continue;
		QVariantMap e = QJsonDocument::fromJson(line).toVariant().toMap();
		QVariantMap p = e["params"].toMap();
		QString seq = e["seq"].toString();

		if (e["action"].toString() == AuditLog::actionKeyCreate) {
			QString id = p["key_id"].toString();
			pemFile[id] = writeFile("key-" + id + ".pem",
					p["public_key"].toString().toLatin1());
			QByteArray der = openssl({ "pkey", "-pubin", "-in",
				pemFile[id], "-outform", "DER" }, &rc);
			QCOMPARE(rc, 0);
			QByteArray dgst = openssl({ "dgst", "-sha256", "-r" },
						&rc, der);
			QCOMPARE(rc, 0);
			QCOMPARE(QString::fromLatin1(dgst.left(64)), id);
		}
		if (e["action"].toString() != AuditLog::actionCheckpoint)
			continue;
		QString key = p["key_id"].toString();
		QVERIFY2(pemFile.contains(key), CCHAR(key));
		QString payload = writeFile("payload-" + seq + ".json",
				AuditLog::checkpointPayload(p));
		QString sig = writeFile("sig-" + seq + ".bin",
			QByteArray::fromBase64(p["signature"].toByteArray()));
		QByteArray out = openssl({ "pkeyutl", "-verify", "-pubin",
			"-inkey", pemFile[key], "-rawin", "-in", payload,
			"-sigfile", sig }, &rc);
		QVERIFY2(rc == 0, out.constData());
		QVERIFY2(out.contains("Signature Verified Successfully"),
			out.constData());

		/* A changed payload does not verify */
		QString bad = writeFile("bad-" + seq + ".json",
			AuditLog::checkpointPayload(p).replace("\"checkpoint_seq\":",
						"\"checkpoint_seq\":1"));
		openssl({ "pkeyutl", "-verify", "-pubin", "-inkey", pemFile[key],
			"-rawin", "-in", bad, "-sigfile", sig }, &rc);
		QCOMPARE(rc, 1);
		verified++;
	}
	QCOMPARE(verified, expected);
}
#endif

void test_service_checkpoint::opensslCli()
{
#ifndef OPENSSL_PROGRAM
	QSKIP("openssl program not found");
#else
	/* Checkpoints of the old key, the rotation (both keys), the new key
	 * and the export; the file as xca --audit-export writes it */
	Settings["audit_checkpoint_interval"] = 4;
	appendSample(4);
	AuditLog::rotateKey(ctx);
	appendSample(5);
	QString path = dir.filePath("audit.jsonl");
	QFile f(path);
	QVERIFY(f.open(QIODevice::WriteOnly));
	f.write(AuditLog::exportJsonLines(ctx));
	f.close();
	QVERIFY(f.open(QIODevice::ReadOnly));
	QByteArray jsonl = f.readAll();
	QCOMPARE(byAction(AuditLog::actionCheckpoint).size(), 5);
	QCOMPARE(byAction(AuditLog::actionKeyCreate).size(), 2);
	opensslVerifiesExport(jsonl, 5);
	QVERIFY(AuditLog::verify().ok());
#endif
}

XCA_SERVICE_TEST_MAIN(test_service_checkpoint)
#include "test_service_checkpoint.moc"
