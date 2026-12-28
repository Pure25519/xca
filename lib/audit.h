/* vi: set sw=4 ts=4:
 *
 * Tamper-evident audit log of the bxc-pki fork (BTD-29, PLAN.md section 6).
 *
 * Entries live in the table audit_log of the XCA database. Each entry is
 * chained to its predecessor:
 *   hash = SHA-256(prev_hash || canonical JSON of the entry)
 * prev_hash is the raw 32 byte hash of the previous entry, the first entry
 * uses AuditLog::genesisHash (32 zero bytes). The canonical JSON follows
 * RFC 8785 (JCS) for the value types an entry may hold: objects, arrays,
 * strings, integers in the IEEE 754 safe range, booleans and null.
 *
 * lib/ offers no function to change or delete an entry.
 *
 * Signed checkpoints (BTD-37): after every N entries (settings key
 * "audit_checkpoint_interval", default 100) and before each export,
 * append() adds an entry "audit.checkpoint" whose params hold
 *   checkpoint_seq, checkpoint_hash, checkpoint_time, key_id,
 *   [next_key_id,] checkpoint_interval, signature
 * The signature (Base64) covers checkpointPayload(), the canonical JSON
 * of these params without "signature", and is made with the audit key
 * (lib/audit_key.h). checkpoint_seq/checkpoint_hash name the entry just
 * before the checkpoint. A key is announced by an entry "audit.key_create"
 * (key_id, key_type, public_key as PEM); the first announced key signs the
 * first checkpoint, a later one only after a checkpoint of the old key
 * named it next_key_id (rotation). Each export line therefore carries
 * everything needed to check a checkpoint with the OpenSSL CLI
 * (doc/audit-checkpoints.md).
 *
 * verify() checks the checkpoints of the intact chain in order. A chain
 * rewritten with recomputed hashes no longer matches the hash signed by
 * the next checkpoint, so verify() reports it broken after the last
 * valid checkpoint.
 *
 * Checkpoint structure (BTD-110): checkpoint_seq must be the entry just
 * before the checkpoint. The checkpoint row's own fields outside params
 * (created, actor, channel, object_id) are not signed, so an entry counts
 * as anchored only up to the checkpoint_seq of the last valid checkpoint;
 * the checkpoint row itself is anchored by the next checkpoint (decision
 * 2026-10-29: anchor at checkpoint_seq instead of signing the row's
 * metadata, which would change the signed payload and the export). Deleted
 * checkpoints are reported as checkpoint_missing: a key in audit_keys that
 * no audit.key_create of the chain announces, or more than interval + 1
 * unanchored entries (the revocation baseline at the start excepted, when
 * audit.init counts exactly its rows). The interval is the one the last
 * valid checkpoint signed as checkpoint_interval (BTD-133, decision A of
 * the ticket: sign the interval instead of only capping the setting),
 * because the setting audit_checkpoint_interval is not signed and lives
 * in the same database. Without a signed one (no checkpoint yet, or only
 * checkpoints from before BTD-133) it is the setting clamped to the
 * default. append() writes the next checkpoint after the smaller of the
 * setting and that interval: a raised setting takes effect once a
 * checkpoint signed it, a lowered one at once, and a raise in the
 * settings table alone changes nothing for verify(). Once a key was announced, a missing current key
 * fails the checkpoint with audit_key_missing instead of announcing a new
 * key. A log with too long an unsigned tail is not signed either
 * (audit_checkpoint_missing), whether it has a key or not (BTD-351), so
 * that the next checkpoint does not sign a history whose checkpoints were
 * deleted; adoptUnanchored() signs such a log on explicit request and
 * records the number of adopted entries as adopted_entries, in the
 * announcement of the first key or else in the checkpoint, which verify()
 * reports. A version before BTD-351 signed such a tail without a mark if
 * there was a key: verify() reports that stretch in checkpoint_gaps, but
 * the log stays valid.
 *
 * Remaining limits: entries after the last checkpoint (at most N + 1,
 * fewer after an export) are protected by the hash chain only; cutting
 * off the newest entries including their checkpoints (unless that removes
 * a key announcement) still passes verify() (unanchored_entries shows the
 * unsigned tail), and so does deleting the whole log or its checkpoints
 * together with the audit_keys rows when the rest is at most interval + 1
 * entries long; a log adopted with adoptUnanchored() is only as trustworthy
 * as the check before the adoption (adopted_entries in the report); a
 * whole log rewritten with a new key passes too, only the audit key id
 * pinned from an earlier export reveals it, and only the pinned number and
 * hash of a checkpoint reveal a log that was cut off or replaced by an
 * older copy and has grown again. Without the database password
 * append() writes no checkpoint (the next append() tries again) and the
 * export exports without a new checkpoint; a log written that way for
 * more than interval + 1 entries fails verify() with checkpoint_missing.
 * The process that wrote the entries still signs them once it has the
 * password (own_entries in the checkpoint), if the log has a key and not
 * more than interval + 1 entries of others are between them; any other needs
 * adoptUnanchored().
 *
 * The writer reads every entry back before its transaction ends and, on
 * SQLite, refuses a schema that can add or remove entries: a trigger that
 * names audit_log, a view in its place, or a second table on its page
 * (BTD-351).
 *
 * Caller contract (service functions of BTD-31..35):
 *  - Every service function receives a ServiceContext and appends exactly
 *    one entry per operation, with result "success", "failure" or
 *    "denied".
 *  - append() opens a nested transaction. Called inside the caller's
 *    transaction, the entry is committed or rolled back together with
 *    the object change (BTD-50). A "failure" or "denied" entry must
 *    therefore be appended after the caller's transaction was rolled
 *    back, never inside it, or it disappears with the rollback.
 *  - append() throws errorEx on any database error and does not retry.
 *    A concurrent writer that read the same predecessor gets a duplicate
 *    sequence number (or SQLITE_BUSY) and fails; the caller decides
 *    whether the whole operation fails or is retried.
 *
 * Schema version: the fork counts its own migrations under the settings
 * key "bxc_schema" (see lib/database_schema.cpp) and leaves upstream's
 * "schema" counter alone, so that a future upstream schema 9 does not
 * collide with a fork migration.
 */

#ifndef __AUDIT_H
#define __AUDIT_H

#include <QByteArray>
#include <QDateTime>
#include <QList>
#include <QString>
#include <QStringList>
#include <QVariant>
#include <QVariantMap>

#include "exception.h"
#include "sql.h"

class Passwd;

/* Who triggered a service function and through which channel.
 * Every service function receives one and hands it to AuditLog::append() */
class ServiceContext
{
  public:
	enum channel { gui, cli, rest, est, cmp };

  private:
	enum channel chan;
	QString actorId;
	QStringList confirmed{};
	bool pwVerified{};

  public:
	/* actor: "os:<login>", "apikey:<key id>" or "cert:<SHA-256 fingerprint>" */
	ServiceContext(enum channel c, const QString &actor);
	/* The operating system user running this process */
	static ServiceContext localUser(enum channel c);
	/* An authenticated caller of a server on this process' database */
	static ServiceContext remoteUser(enum channel c, const QString &actor);
	/* Channel of this process for entries without a caller, e.g. the
	 * baseline written on a database upgrade. read_cmdline() sets cli. */
	static enum channel processChannel;
	/* Whether this process checked the database password against
	 * pwhash when it opened the database: always in the GUI, in
	 * xca --no-gui only with a password source (BTD-78). localUser()
	 * and remoteUser() copy it; append() records it as parameter "db_unlock_verified" */
	static bool processPasswordVerified;
	static QString osUser();
	static QString channelName(enum channel c);

	enum channel getChannel() const
	{
		return chan;
	}
	QString channelName() const
	{
		return channelName(chan);
	}
	QString actor() const
	{
		return actorId;
	}
	bool passwordVerified() const
	{
		return pwVerified;
	}
	/* The caller answered question id (XCA_YESNO) with "yes", source:
	 * "dialog", "--yes" or "--confirm" (BTD-71). append() records the
	 * confirmations as parameter "confirmed", e.g. "key.size:--yes". */
	void confirm(const QString &id, const QString &source);
	QStringList confirmations() const
	{
		return confirmed;
	}
	/* Whether question id was confirmed, from any source */
	bool isConfirmed(const QString &id) const;
};

/* Parameter summary of an audit entry (PLAN.md 6.4).
 * Only keys of the allow-list are stored; anything else is dropped.
 * No allow-listed key may carry a password, PIN, private key or
 * challenge password, and binary values are not accepted at all. */
class AuditParams
{
	QVariantMap values{};
	QStringList droppedKeys{};

	AuditParams &store(const QString &key, const QVariant &v);

  public:
	static const QStringList &allowList();
	static bool allowed(const QString &key);

	AuditParams &set(const QString &key, const QString &v);
	AuditParams &set(const QString &key, const char *v);
	AuditParams &set(const QString &key, qint64 v);
	AuditParams &set(const QString &key, int v);
	AuditParams &set(const QString &key, bool v);
	AuditParams &set(const QString &key, const QDateTime &v);
	/* Adds code to the comma list "warning": something the service
	 * accepted but the log must show (BTD-55, BTD-65) */
	AuditParams &warn(const QString &code);
	/* Secrets and raw bytes never reach the log */
	AuditParams &set(const QString &key, const Passwd &v) = delete;
	AuditParams &set(const QString &key, const QByteArray &v) = delete;

	/* Takes the allow-listed keys of a map with string, integer, boolean
	 * or date values and drops the rest */
	static AuditParams fromMap(const QVariantMap &map);

	/* The longest value of a client that proved nothing, or of its
	 * certificate, in bytes of the canonical JSON it is stored as */
	static const int maxUntrusted = 512;
	/* v, or for a longer one its beginning and
	 * "[cut: <n> bytes, sha256 <hex>]" with the length and the hash of
	 * the whole value in UTF-8 (BTD-351). A value that contains "[cut: "
	 * itself is treated like a longer one: no other value looks like a
	 * cut one, and two cut ones differ when their values do. */
	static QString bounded(const QString &v);
	/* The same for every string of a map */
	static QVariantMap bounded(const QVariantMap &map);

	/* The state verify() needs to recompute a revocation row:
	 * revocations(caId, serial, date, invaldate, reasonBit) */
	static AuditParams revocation(qint64 caId, const QString &serial,
			int reasonBit, const QDateTime &date,
			const QDateTime &invalDate);
	static AuditParams unrevocation(qint64 caId, const QString &serial);
	/* A new CRL of the CA assigns crlNumber to its pending revocations */
	static AuditParams crl(qint64 caId, qint64 crlNumber);

	QVariantMap getValues() const
	{
		return values;
	}
	QStringList dropped() const
	{
		return droppedKeys;
	}
};

class AuditEntry
{
  public:
	qint64 seq{};
	QString time{};          // UTC, RFC 3339
	QString actor{};
	QString channel{};
	QString action{};
	QString objectType{};
	QString objectId{};
	QVariantMap params{};
	QString result{};        // success, failure, denied
	QString errorCode{};     // empty on success
	QByteArray prevHash{};   // lowercase hex
	QByteArray hash{};       // lowercase hex

	/* Field names of PLAN.md 6.2 as written to the export */
	QVariantMap toMap(bool withHashes) const;
	/* RFC 8785 JSON of all fields except prev_hash and hash */
	QByteArray canonical() const;
	QByteArray computeHash() const;
};

/* A revocation row that disagrees with the state the chain recorded */
class AuditStateMismatch
{
  public:
	qint64 caId{};
	QString serial{};
	QString field{};         // row, date, invaldate, reasonBit, crlNo
	QString expected{};
	QString actual{};
	qint64 seq{};            // last audit entry that set the expected state,
	                         // 0 for a row no audit entry knows

	QVariantMap toMap() const;
};

/* A part of the log as JSON Lines, see AuditLog::exportRange() */
class AuditRange
{
  public:
	QByteArray lines{};
	/* the sequence numbers of its ends, 0 without entries */
	qint64 first{};
	qint64 last{};
	qint64 count{};
	/* whether the log goes on after last */
	bool more{};
	/* of the whole log: like unanchored_entries of verify() */
	qint64 unanchored{};
};

/* The checkpoint an export could not sign (BTD-112): the error code and
 * its text; an empty code if it signed one or none was due */
class AuditSkippedCheckpoint {
  public:
	QString code{};
	QString reason{};
};

/* A trust anchor from outside the database (BTD-101): the audit key ids
 * of an earlier export and the newest checkpoint seen then */
class AuditVerifyPins
{
  public:
	QStringList keys{};          // the first key of the log is one of them
	qint64 minCheckpoint{};      // 0: none; else the log has a valid
	                             // checkpoint at this seq or later
	QByteArray checkpointHash{}; // the hash of the entry minCheckpoint,
	                             // lowercase hex; empty: only the number
	                             // is pinned, which a log that was cut off
	                             // and has grown again meets (BTD-351)
	/* Takes "<seq>" or "<seq>:<hash>"; false if text is neither */
	bool setCheckpoint(const QString &text);
	bool isEmpty() const
	{
		return keys.isEmpty() && minCheckpoint <= 0;
	}
};

/* A stretch longer than the checkpoint interval allows that no checkpoint
 * signed in time (BTD-351): written without the database password, or its
 * checkpoints were deleted. A version before BTD-351 also left one for a
 * bulk writer and, before BTD-133, for an interval above the default. */
class AuditCheckpointGap
{
  public:
	qint64 firstSeq{};
	qint64 lastSeq{};
	/* signed on request (adoptUnanchored()); false: by a version that
	 * did not ask */
	bool adopted{};

	QVariantMap toMap() const;
};

class AuditVerifyResult
{
  public:
	qint64 entries{};
	qint64 verifiedEntries{};
	qint64 firstBrokenSeq{};  // 0: chain intact
	QString reason{};        // missing, sequence, prev_hash, params, hash,
	                         // checkpoint_key, checkpoint_signature,
	                         // checkpoint_hash, checkpoint_missing
	qint64 checkpoints{};    // valid checkpoints
	qint64 lastCheckpointSeq{};    // seq of the last valid checkpoint
	QByteArray lastCheckpointHash{};    // the hash of that entry
	qint64 failedCheckpointSeq{};  // seq of the first invalid one, 0 for
	                               // checkpoint_missing
	qint64 unanchoredEntries{};    // entries after the checkpoint_seq of
	                               // the last valid checkpoint, the
	                               // checkpoint row itself included
	QStringList auditKeys{};       // key ids, in the order they signed
	QList<AuditStateMismatch> mismatches{};
	qint64 unauditedRevocations{};   // also listed in mismatches
	qint64 adoptedEntries{};   // unsigned entries that were adopted
	QList<AuditCheckpointGap> gaps{};    // before the last checkpoint
	/* The trust anchor of the call (BTD-101) and whether the log meets
	 * it: reason untrusted_key, checkpoint_truncated or
	 * checkpoint_replaced otherwise */
	AuditVerifyPins pins{};
	bool pinnedCheckpointFound{};
	bool pinsOk{ true };
	/* A damaged index or a trigger of the database (BTD-372): the first
	 * ten and how many there are */
	QStringList indexFindings{};
	qint64 indexFindingsTotal{};

	bool chainOk() const
	{
		return firstBrokenSeq == 0;
	}
	bool ok() const
	{
		return chainOk() && mismatches.isEmpty() && pinsOk &&
			!indexFindingsTotal;
	}
	QVariantMap toMap() const;
	QByteArray toJson() const;
};

/* Append-only access to the audit_log table of the open database */
class AuditLog
{
  public:
	static const QByteArray genesisHash;  // lowercase hex, 32 zero bytes

	/* Action names whose parameters verify() checks against revocations */
	static const char actionRevoke[];
	static const char actionUnrevoke[];
	static const char actionCrlGenerate[];
	/* Deleting a certificate removes its revocation rows as a CA */
	static const char actionDelete[];
	/* Written once when an existing database gets the audit log:
	 * one revocation.baseline entry per revocation row found, then
	 * audit.init with the count */
	static const char actionRevocationBaseline[];
	static const char actionInit[];
	/* Signed checkpoints and their keys (BTD-37, see above) */
	static const char actionCheckpoint[];
	static const char actionKeyCreate[];
	/* A stored setting changed by an upgrade, not by the user: the
	 * PKCS#12 default of BTD-52 (old_pkcs12_algorithm, pkcs12_algorithm) */
	static const char actionSettingsMigrate[];
	/* one changed setting (BTD-224) */
	static const char actionSettingsUpdate[];
	/* Rows of the database left out on open because they did not
	 * decode (BTD-209): count, skipped_items, warning rows_skipped */
	static const char actionRowsSkipped[];
	/* damaged indexes repaired at the opening (BTD-372) */
	static const char actionReindex[];
	/* xca-server (BTD-154): server.start after the database was opened
	 * (listen_address, listen_port, http_library, pid), server.stop on
	 * SIGTERM or SIGINT before it is closed (pid); channel rest */
	static const char actionServerStart[];
	static const char actionServerStop[];
	/* xca-server GET /audit (BTD-156): after, first_seq, last_seq,
	 * count and unanchored_entries of the exported range; object type
	 * database, channel rest */
	static const char actionExport[];
	/* xca-server authentication (BTD-155), channel rest:
	 * auth.login once per TLS connection and identity (actor_kind,
	 * subject and issuer of a certificate or api_key_id, peer_address);
	 * auth.denied for every refusal, result denied: listener (rest, est
	 * or http, BTD-357) and error_code
	 * tls_handshake_failed (peer_address, tls_alert, verify_error and
	 * subject and issuer of a refused certificate), unauthenticated (401)
	 * or forbidden (403) with operation_id, reason and ca_ref, or
	 * for a read of an identity limited to some CAs item_id or name
	 * (reason ca_scope, or unknown_reference for a missing one), or
	 * rate_limited for the summary of the entries left out per peer and
	 * minute (suppressed, window_start, denied_per_minute; peer_address
	 * "*" for the peers beyond auth.denied_peers_max), or
	 * rate_limited_total for those the cap over all peers left out, or
	 * for which the job queue had no place (peer_address "*",
	 * denied_per_minute the cap; BTD-314, BTD-156); never a secret.
	 * config.reload: the result of POST /v1/reload (changed). */
	static const char actionAuthLogin[];
	static const char actionAuthDenied[];
	static const char actionConfigReload[];
	/* saved queries of the inventory filters (BTD-162): query.save and
	 * query.delete, object type query, params name and collection */
	static const char actionQuerySave[];
	static const char actionQueryDelete[];
	/* enrollment aliases and registrations (BTD-356) */
	static const char actionAliasCreate[];
	static const char actionAliasUpdate[];
	static const char actionAliasRemove[];
	static const char actionRegistrationCreate[];
	static const char actionRegistrationUpdate[];
	static const char actionRegistrationRemove[];
	/* the key of the registration secrets was lost and made again */
	static const char actionEnrollKeyReplace[];
	static const int defaultCheckpointInterval;
	static const int maxCheckpointInterval;   // bound of the setting

	/* Appends one entry in its own (possibly nested) transaction.
	 * The sequence number is the primary key, so two writers that read
	 * the same predecessor cannot fork the chain: the second insert fails.
	 * Throws errorEx on a database error, and serviceError
	 * audit_entry_not_stored if the database dropped or altered the entry
	 * without one, e.g. by a trigger (BTD-351). A checkpoint that is due
	 * follows the entry in the same transaction. It never asks for the
	 * password; when it fails before its first write (no password, no
	 * usable key) it is skipped with a warning and the next append()
	 * tries again, a database error while it writes is thrown, because
	 * the rollback includes the caller's transaction (BTD-111). */
	static AuditEntry append(const ServiceContext &ctx,
			const QString &action, const QString &objectType,
			const QString &objectId,
			const AuditParams &params = AuditParams(),
			const QString &result = "success",
			const QString &errorCode = QString());
	/* The failure (or denied) entry of a service function, after its
	 * rollback: best effort, it never throws. When the database is the
	 * reason of the failure the entry may not be writable either; then
	 * it is lost and logged, and the caller rethrows its own error
	 * (BTD-138). The loss is kept for lostEntries(): a command line must
	 * not end successfully, or only with the original error, when an
	 * entry was lost (BTD-274). Returns whether it was written. */
	static bool appendFailure(const ServiceContext &ctx,
			const QString &action, const QString &objectType,
			const QString &objectId, const AuditParams &params,
			const QString &errorCode,
			const QString &result = "failure");
	/* The entries appendFailure() lost since the last call, as
	 * "action result (code)"; clears the list */
	static QStringList takeLostEntries();
	/* audit_entry_lost: names the lost entries and, if given, the
	 * error of the command (its code and text), which is kept in the
	 * detail instead of being replaced. A read-only database can hold
	 * no entry at all: its read_only_database stays the code and the
	 * detail names the lost entries. */
	static serviceError lostEntriesError(const QStringList &lost,
			const QString &originalCode = QString(),
			const QString &originalText = QString());

	/* Records the revocation rows of a database that existed before the
	 * audit log, so that verify() can tell them from rows added later
	 * without an entry. Called by database_model::initSqlDB(). */
	static void writeBaseline();
	/* A skipped automatic checkpoint is shown to the user once per
	 * error code (BTD-148); a newly opened database shows it again */
	static void resetCheckpointNotices();
	/* The next automatic checkpoint is tried again even if the last
	 * one failed over the same head (BTD-144): after a change of the
	 * audit keys or the password, and on open */
	static void retryFailedCheckpoint();

	/* Signs the newest entry; the first call creates the audit key.
	 * Throws serviceError: audit_key_unavailable (no database password),
	 * audit_key_missing (a key was announced, but no usable current key
	 * is left, or the log does not lead to it; no new key is created),
	 * audit_checkpoint_missing (too long an unsigned tail, see
	 * adoptUnanchored()), audit_chain_broken (the entries since the last
	 * checkpoint do not chain, a checkpoint or announcement is not valid,
	 * or the answers of the database do not fit together; nothing is
	 * signed), empty_audit_log. */
	static AuditEntry checkpoint(const ServiceContext &ctx);
	/* Creates a new audit key, announces it, signs a checkpoint with the
	 * old key that names the new one, and one with the new key directly
	 * after it; the old key is retired. Checks the whole log first and
	 * fails with audit_chain_broken if anything in it is not valid
	 * (BTD-351). Returns the checkpoint of the old key. */
	static AuditEntry rotateKey(const ServiceContext &ctx);
	/* checkpoint() for a log whose unsigned tail is longer than the
	 * interval allows, which checkpoint() refuses with
	 * audit_checkpoint_missing: records adopted_entries in the
	 * announcement of the first key, or in the checkpoint if there is a
	 * key (BTD-351), and signs. Only after the log was checked. */
	static AuditEntry adoptUnanchored(const ServiceContext &ctx);
	/* The setting audit_checkpoint_interval, default 100, at most
	 * maxCheckpointInterval (1000) */
	static int checkpointInterval();
	/* Sets audit_checkpoint_interval (BTD-100) with one settings.update
	 * entry of the old and the new value. serviceError invalid_value
	 * outside 1..maxCheckpointInterval, missing_password without a
	 * verified open; nothing is written then. */
	static void setCheckpointInterval(const ServiceContext &ctx,
				int interval);
	/* The bytes a checkpoint signature covers */
	static QByteArray checkpointPayload(const QVariantMap &params);

	static QList<AuditEntry> entries();
	/* The parameters of the newest entry of action, empty without one
	 * (BTD-221) */
	static QVariantMap lastParams(const QString &action);
	/* Checks the chain from the first entry and the signed checkpoints
	 * of its intact part, then replays the revocation and CRL entries of
	 * the intact part and compares the result with the revocations
	 * table; a row no entry knows is a mismatch. Never throws for a
	 * tampered entry: an entry without a canonical form is reported as
	 * broken. */
	static AuditVerifyResult verify(const AuditVerifyPins &pins =
				AuditVerifyPins());
	/* verify() without the check of the indexes: for one who holds the
	 * write lock and needs firstBrokenSeq only */
	static AuditVerifyResult verifyEntries(
			const AuditVerifyPins &pins = AuditVerifyPins());
	/* Signs a checkpoint unless the newest entry is one, then writes
	 * one canonical JSON object per line, including prev_hash and hash.
	 * Without a database password source it signs nothing and writes
	 * nothing to the database (BTD-70); *unsignedEntries receives the
	 * number of entries after the checkpoint_seq of the last
	 * checkpoint, the checkpoint row included, as unanchored_entries of
	 * verify() counts them (BTD-134).
	 * A log that no checkpoint may sign (audit_chain_broken,
	 * audit_key_missing, audit_checkpoint_missing) is exported read-only
	 * too (BTD-112); *skipped receives the code and its text, also for
	 * the missing password source (audit_key_unavailable). Throws
	 * errorEx for an entry without a canonical form and serviceError
	 * for a wrong password source (audit_password_rejected) or a
	 * database error. */
	static QByteArray exportJsonLines(const ServiceContext &ctx,
			qint64 *unsignedEntries = nullptr,
			AuditSkippedCheckpoint *skipped = nullptr);
	/* The lines of at most limit (0: all) entries after the sequence
	 * number after, as exportJsonLines() writes them: signs and writes
	 * nothing (GET /v1/audit of xca-server, BTD-156) */
	static AuditRange exportRange(qint64 after, qint64 limit);
	/* The same for the local user on the channel of this process */
	static QByteArray exportJsonLines(qint64 *unsignedEntries = nullptr,
			AuditSkippedCheckpoint *skipped = nullptr);

	/* RFC 8785 serialisation; throws errorEx on unsupported values */
	static QByteArray canonicalJson(const QVariant &v);
	static QByteArray chainHash(const QByteArray &prevHashHex,
			const QByteArray &canonical);
	static QString rfc3339(const QDateTime &t);
};

/* The entries of a bulk writer (BTD-342): one "success" entry per call
 * of append(), with the fields and params AuditLog::append() would
 * write, in the caller's transaction. The head is read once and the
 * insert prepared once; whether a checkpoint is due is decided by
 * finish(). Only a log without any checkpoint is signed on the way, so
 * that its first key never meets a tail longer than the interval
 * (BTD-110); with a key the checkpoint of finish() signs own_entries.
 * Nothing else may write an entry between append() calls. */
class AuditBatch
{
  public:
	explicit AuditBatch(const ServiceContext &ctx);
	void append(const QString &action, const QString &objectType,
			const QString &objectId, const AuditParams &params);
	void finish();

  private:
	const ServiceContext &ctx;
	XSqlQuery insert{};
	AuditEntry head{};
	bool started{}, unsigned_log{};
};

/* Failure entries of service calls inside a caller-owned transaction
 * (BTD-41). A service function appends its "failure" or "denied" entry
 * after its own rollback; when the caller holds an outer transaction,
 * that entry sits in the outer transaction and vanishes with its
 * rollback. While a capture lives, append() keeps a copy of every such
 * entry written inside a transaction; after rolling the outer
 * transaction back, the caller calls replay() and the entries are
 * written again, now outside any transaction. After a successful
 * commit they are stored already: the caller calls discard(). Used by
 * the bxc-pki command runner, which runs one command (or, with
 * bootstrap, many) in one transaction and with --plan rolls back on
 * purpose (then discard(): a plan writes nothing). Captures nest; create
 * them on the stack only. */
class AuditFailureCapture
{
	struct entry
	{
		ServiceContext ctx;
		QString action, objectType, objectId;
		AuditParams params;
		QString result, errorCode;
	};
	QList<entry> captured{};
	AuditFailureCapture *outer{};
	static AuditFailureCapture *current;

  public:
	AuditFailureCapture();
	~AuditFailureCapture();
	AuditFailureCapture(const AuditFailureCapture &) = delete;
	AuditFailureCapture &operator=(const AuditFailureCapture &) = delete;

	/* Called by AuditLog::append() */
	static void record(const ServiceContext &ctx, const QString &action,
			const QString &objectType, const QString &objectId,
			const AuditParams &params, const QString &result,
			const QString &errorCode);
	int size() const
	{
		return captured.size();
	}
	/* Appends the captured entries again and forgets them; call it
	 * outside any transaction. Throws errorEx like append(). */
	QList<AuditEntry> replay();
	/* The same for a caller that has an exception on its way: through
	 * AuditLog::appendFailure(), which never throws and keeps the names
	 * of the entries it could not write (BTD-274) */
	void replayFailures();
	void discard()
	{
		captured.clear();
	}
};

/* The caller contract above for one service operation (BTD-33):
 * work() runs in one transaction and appends its success entries before
 * the commit. When it throws, the transaction is rolled back, one entry
 * "failure" with the serviceError code (internal_error for any other
 * exception) is appended and the exception is rethrown. params is read
 * only then, so work() may complete it. */
template <class Prepare, class Work>
void auditedTransaction(const ServiceContext &ctx, const QString &action,
		const QString &objectType, const QString &objectId,
		const AuditParams &params, Prepare prepare, Work work)
{
	try {
		/* questions, passwords and PINs before the transaction
		 * (BTD-273); a failure here is audited like one of work() */
		prepare();
		Transaction;
		TransThrow();
		work();
		TransCommitThrow();
	} catch (serviceError &err) {
		AuditLog::appendFailure(ctx, action, objectType, objectId,
				params, err.code);
		throw;
	} catch (...) {
		AuditLog::appendFailure(ctx, action, objectType, objectId,
				params, "internal_error");
		throw;
	}
}

template <class Work>
void auditedTransaction(const ServiceContext &ctx, const QString &action,
		const QString &objectType, const QString &objectId,
		const AuditParams &params, Work work)
{
	auditedTransaction(ctx, action, objectType, objectId, params,
			[]() { }, work);
}

#endif
