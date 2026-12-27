/* vi: set sw=4 ts=4:
 *
 * Test seams of xcacore (BTD-271): state that only tests set, compiled
 * only with BXC_PKI_TEST_SEAMS, which xcacore gets only in a build with
 * BUILD_TESTING. A build with BUILD_TESTING=OFF has none of it;
 * test_release_no_seams checks that with nm.
 *
 * The other seams of the same kind are static members of their class,
 * under the same definition: db_base::tokenDeleteHook and
 * tokenPrepareHook, db_token::tokenRenameHook and tokenRenamePrepareHook,
 * StagedFile::faultHook.
 */

#ifndef __TEST_SEAMS_H
#define __TEST_SEAMS_H

#ifdef BXC_PKI_TEST_SEAMS

#include <functional>

#include <QByteArray>
#include <QString>

namespace TestSeams
{
	/* DbTransaction (BTD-142): the nested commit after the next skip
	 * ones rolls back instead and reports success, like an inner
	 * helper that rolls back and returns without throwing; -1 clears
	 * a pending one */
	void injectNestedRollback(int skip = 0);
	bool injectionPending();
	/* Called by DbTransaction::commit() for a nested commit: true if
	 * this one rolls back */
	bool nestedCommitRollsBack();
	/* database_model (BTD-296): the next open throws errorEx right
	 * after the unlock and the schema check, outside their try block,
	 * as a later step of the constructor would */
	void failNextOpenAfterUnlock();
	/* Called by the database_model constructor: true once after
	 * failNextOpenAfterUnlock() */
	bool openFailsAfterUnlock();
	/* database_model (BTD-299): the next open throws errorEx at the end
	 * of the constructor, after the models are created and loaded */
	void failNextOpenAfterModels();
	bool openFailsAfterModels();
	/* database_model (BTD-346): called during the schema migration,
	 * right after the copy of the old file, inside the transaction */
	extern std::function<void()> duringMigration;
	/* AuditLog::verify() (BTD-346): called after the end of the log
	 * is reached, before the audit keys and the revocations, inside the
	 * read transaction */
	extern std::function<void()> duringAuditVerify;
	/* AuditLog::verify() (BTD-346): called before that transaction,
	 * after the entries were read and computed */
	extern std::function<void()> duringAuditCompute;
	/* AuditLog::verify() (BTD-156): called for every entry, before it
	 * is computed */
	extern std::function<void()> duringAuditEntry;
	/* writeCheckpoint() (BTD-351): called after the head of the log is
	 * read, before its last checkpoint */
	extern std::function<void()> duringAuditSign;
	/* pki_scard (BTD-316): the next read of CKA_EC_PARAMS of a token
	 * key fails with the PKCS#11 return value rv */
	void failNextEcParamsRead(unsigned long rv);
	/* Called by pki_scard::load_pubkey(): the return value set by
	 * failNextEcParamsRead() once, else 0 */
	unsigned long ecParamsReadFailure();
	/* pki_scard (BTD-334): the token refuses the next private key object
	 * that store_token() creates */
	void failNextPrivateKeyCreate();
	/* Called by pki_scard::store_token(): true once after
	 * failNextPrivateKeyCreate() */
	bool privateKeyCreateFails();
	/* pki_scard (BTD-334): while fail is true, the token signs no probe
	 * with a private key object */
	void failTokenSignatures(bool fail);
	/* Called for each probe signature */
	bool tokenSignatureFails();
	/* pki_scard (BTD-334): the next key stored on a token gets this
	 * CKA_ID, as a token with fixed key slots gives it */
	void forceNextKeyId(const QByteArray &id);
	/* Called by pki_scard::select_id(): the ID set by
	 * forceNextKeyId() once, else empty */
	QByteArray forcedKeyId();
	/* AuditKey::generate() (BTD-349): called when a new audit key is
	 * generated and encrypted, before it is stored */
	extern std::function<void()> afterAuditKeyGenerated;
	/* IndexCheck (BTD-372): after skip checks of table that pass, the
	 * next times ones end with an I/O error and end the transaction, as
	 * SQLite does */
	void failCheckOf(const QString &table, int skip = 0, int times = 1);
	/* Called for each table that is checked */
	bool checkFails(const QString &table);
	/* how often checkFails() was called: the checks of tables that ran */
	int tableChecks();
	/* CertIndex::hash (BTD-162): while on, every text hashes to the
	 * same value, a collision of all subjects and SAN values */
	void forceFilterHash(bool on);
	bool filterHashForced();
}

#endif
#endif
