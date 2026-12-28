/* vi: set sw=4 ts=4:
 *
 * Tamper-evident audit log of the bxc-pki fork (BTD-29, PLAN.md section 6).
 */

#include "audit.h"
#include "index_check.h"
#include "test_seams.h"
#include "audit_key.h"
#include "database_model.h"
#include "issuer_state.h"
#include "asn1time.h"
#include "exception.h"
#include "settings.h"
#include "sql.h"
#include "XcaWarningCore.h"

#include <QCryptographicHash>
#include <QJsonDocument>
#include <QMap>
#include <QPair>
#include <QRegularExpression>
#include <QSet>
#include <cmath>
#include <functional>
#include <limits>
#include <optional>

#if !defined(Q_OS_WIN32)
#include <pwd.h>
#include <unistd.h>
#endif

const QByteArray AuditLog::genesisHash = QByteArray(64, '0');
const char AuditLog::actionRevoke[] = "certificate.revoke";
const char AuditLog::actionUnrevoke[] = "certificate.unrevoke";
const char AuditLog::actionCrlGenerate[] = "crl.generate";
const char AuditLog::actionRevocationBaseline[] = "revocation.baseline";
const char AuditLog::actionDelete[] = "object.delete";
const char AuditLog::actionInit[] = "audit.init";
const char AuditLog::actionCheckpoint[] = "audit.checkpoint";
const char AuditLog::actionKeyCreate[] = "audit.key_create";
const char AuditLog::actionSettingsMigrate[] = "settings.migrate";
const char AuditLog::actionSettingsUpdate[] = "settings.update";
const char AuditLog::actionRowsSkipped[] = "database.rows_skipped";
const char AuditLog::actionReindex[] = "database.reindex";
const char AuditLog::actionServerStart[] = "server.start";
const char AuditLog::actionServerStop[] = "server.stop";
const char AuditLog::actionExport[] = "audit.export";
const char AuditLog::actionAuthLogin[] = "auth.login";
const char AuditLog::actionAuthDenied[] = "auth.denied";
const char AuditLog::actionConfigReload[] = "config.reload";
const char AuditLog::actionQuerySave[] = "query.save";
const char AuditLog::actionQueryDelete[] = "query.delete";
const char AuditLog::actionAliasCreate[] = "enrollment.alias_create";
const char AuditLog::actionAliasUpdate[] = "enrollment.alias_update";
const char AuditLog::actionAliasRemove[] = "enrollment.alias_remove";
const char AuditLog::actionRegistrationCreate[] =
		"enrollment.registration_create";
const char AuditLog::actionRegistrationUpdate[] =
		"enrollment.registration_update";
const char AuditLog::actionRegistrationRemove[] =
		"enrollment.registration_remove";
const char AuditLog::actionEnrollKeyReplace[] = "enrollment.key_replace";
const int AuditLog::defaultCheckpointInterval = 100;
const int AuditLog::maxCheckpointInterval = 1000;

/* Largest integer that RFC 8785 serialises exactly (IEEE 754 double) */
static const qint64 maxSafeInteger = 9007199254740991LL;

enum ServiceContext::channel ServiceContext::processChannel = ServiceContext::gui;
bool ServiceContext::processPasswordVerified = false;

ServiceContext::ServiceContext(enum channel c, const QString &actor)
	: chan(c), actorId(actor)
{
}

QString ServiceContext::osUser()
{
	QString user;
#if defined(Q_OS_WIN32)
	user = qEnvironmentVariable("USERNAME");
#else
	struct passwd *pw = getpwuid(geteuid());
	if (pw && pw->pw_name)
		user = QString::fromLocal8Bit(pw->pw_name);
	if (user.isEmpty())
		user = qEnvironmentVariable("USER");
#endif
	return user.isEmpty() ? QString("unknown") : user;
}

void ServiceContext::confirm(const QString &id, const QString &source)
{
	QString c = id + ":" + source;
	if (!confirmed.contains(c))
		confirmed << c;
}

bool ServiceContext::isConfirmed(const QString &id) const
{
	for (const QString &c : confirmed)
		if (c.section(':', 0, 0) == id)
			return true;
	return false;
}

ServiceContext ServiceContext::localUser(enum channel c)
{
	return remoteUser(c, "os:" + osUser());
}

ServiceContext ServiceContext::remoteUser(enum channel c, const QString &actor)
{
	ServiceContext ctx(c, actor);
	ctx.pwVerified = processPasswordVerified;
	return ctx;
}

QString ServiceContext::channelName(enum channel c)
{
	switch (c) {
	case gui: return "gui";
	case cli: return "cli";
	case rest: return "rest";
	case est: return "est";
	case cmp: return "cmp";
	}
	return "unknown";
}

/* No key of this list may carry a secret (PLAN.md 6.4) */
const QStringList &AuditParams::allowList()
{
	static const QStringList list {
		/* the thisUpdate checks a CRL overrode (BTD-220) */
		"allow_stale",
		/* the range of an audit.export of xca-server (BTD-156) */
		"after", "first_seq", "last_seq", "unanchored_entries",
		"authority_updated", "ca_id", "confirmed", "count",
		"crl_number", "curve", "db_unlock_verified", "dependents",
		"der_size", "encrypted", "file", "fingerprint", "format",
		"hash_algo", "invalidity_date", "issuer", "item_id",
		/* BTD-342: a mirrored or restored revocation, and the issuer
		 * of a deleted CA certificate */
		"issuer_id", "restored_from",
		/* what secret.export wrote, e.g. openvpn_tls_auth, never
		 * the secret (BTD-90) */
		"kind",
		"key_size", "key_type", "legacy", "ml_dsa_encoding", "name",
		"next_update",
		"not_after",
		"not_before", "old_name", "old_pkcs12_algorithm", "on_token",
		"outcome",
		"pkcs12_algorithm",
		/* the MAC and iteration count of a PKCS#12 (BTD-175) */
		"pkcs12_iterations", "pkcs12_mac",
		"question",
		"reason", "reason_bit", "requested_not_after",
		"revocation_date", "revocations", "serial",
		/* type:id of database rows left out on open (BTD-209) */
		"skipped_items",
		/* the effective algorithm of a signature (BTD-164) */
		"signature_algorithm", "subject",
		"template", "this_update", "validity_capped",
		/* key usage bits the user removed in the New Certificate
		 * dialog because the key cannot use them (BTD-195) */
		"ku_removed",
		/* accepted with a note: issuer without key usage (BTD-55),
		 * SHA-1 CSR (BTD-65) */
		"warning",
		/* device CSRs (BTD-65) */
		"csr_signature_algorithm",
		/* certificate profiles (BTD-54), the profile store and the
		 * name policies (BTD-167) */
		"profile", "profile_version", "policies", "policy_result",
		/* the collection of a saved query (BTD-162) */
		"collection",
		/* enrollment aliases and registrations, never a secret
		 * (BTD-356); the name patterns that match everything */
		"protocol", "alias", "enabled", "registration_id",
		"broad_patterns",
		"version", "dropped_extensions", "profile_warnings",
		/* renewal: the member that is wrong in profile_version
		 * (BTD-374) */
		"profile_fault",
		/* the merge decision per extension, e.g. "ku=union+csr"
		 * (mr-processor review of xca#47) */
		"merge",
		/* a --plan run of the bxc-pki command line (BTD-41): the
		 * command and the planned objects as "type:name,..." */
		"command", "planned",
		/* CRL lifecycle and trust-list export (BTD-42): the
		 * CRL settings of a CA (ca.crl_settings), why a CRL was
		 * issued (crl.generate), the budgets of a trust list
		 * (trustlist.export) */
		"crl_validity", "reissue_fraction", "size_budget",
		"trigger", "trust_list_budget",
		/* settings of an older build that became the issuer's
		 * (BTD-355): the CA item they are from and the others */
		"settings_from", "discarded_settings",
		/* the URLs of a CA (BTD-354, ca.urls), now and before, and
		 * where the CDP and AIA of a certificate came from */
		"cdp", "ca_issuers", "ocsp", "old_cdp", "old_ca_issuers",
		"old_ocsp", "ca_urls", "kept_urls",
		/* renewal and re-key (BTD-56) */
		"predecessor_id", "predecessor_serial", "rekey",
		"serial_kept",
		/* bxc-pki bootstrap (BTD-166), action bootstrap.apply: the
		 * SHA-256 of the file, its schema id and the number of
		 * objects created, kept, updated, removed and elements
		 * skipped */
		"file_sha256", "schema", "created", "kept", "updated",
		"removed", "skipped",
		/* settings.update (BTD-224): the setting, and its values
		 * only for the options of the Options dialog, otherwise
		 * redacted */
		"setting", "old_value", "new_value", "redacted",
		/* xca-server start and stop (BTD-154): where it listens,
		 * the cpp-httplib version and the process id */
		"listen_address", "listen_port", "http_library", "pid",
		/* the ports of its other listeners, and on which one a client
		 * was refused: rest, est or http (BTD-357) */
		"est_port", "http_port", "listener",
		/* xca-server authentication (BTD-155): who connected from
		 * where, why a request or a TLS handshake was refused, the
		 * rate limit summary and what a reload changed; the key id,
		 * never the key */
		"actor_kind", "peer_address", "api_key_id", "operation_id",
		"tls_alert", "verify_error", "ca_ref", "suppressed",
		"window_start", "denied_per_minute", "changed",
		/* the earliest nextUpdate of the client CRLs of xca-server
		 * at its start and reload (BTD-313) */
		"crl_next_update",
		/* the CAs xca-server cannot sign with at its start, by their
		 * ids (BTD-356) */
		"cannot_sign",
		/* what database.reindex repaired (BTD-372) */
		"tables", "findings",
	};
	/* Signed checkpoints and the audit keys (BTD-37) */
	static const QStringList withCheckpoints = list + QStringList {
		"checkpoint_hash", "checkpoint_seq", "checkpoint_time",
		"key_id", "next_key_id", "public_key", "signature",
		/* BTD-110: an unsigned log adopted by the first key */
		"adopted_entries",
		/* BTD-133: the interval a checkpoint was written with */
		"checkpoint_interval",
		/* BTD-351: of a tail longer than the interval, the entries
		 * the signing process wrote itself */
		"own_entries",
	};
	return withCheckpoints;
}

bool AuditParams::allowed(const QString &key)
{
	return allowList().contains(key);
}

AuditParams &AuditParams::store(const QString &key, const QVariant &v)
{
	if (allowed(key))
		values[key] = v;
	else if (!droppedKeys.contains(key))
		droppedKeys << key;
	return *this;
}

AuditParams &AuditParams::set(const QString &key, const QString &v)
{
	return store(key, v);
}

AuditParams &AuditParams::set(const QString &key, const char *v)
{
	return store(key, QString(v));
}

AuditParams &AuditParams::set(const QString &key, qint64 v)
{
	return store(key, v);
}

AuditParams &AuditParams::set(const QString &key, int v)
{
	return store(key, (qint64)v);
}

AuditParams &AuditParams::set(const QString &key, bool v)
{
	return store(key, v);
}

AuditParams &AuditParams::warn(const QString &code)
{
	QStringList w = values.value("warning").toString()
				.split(',', Qt::SkipEmptyParts);
	if (!w.contains(code))
		w << code;
	return store("warning", w.join(","));
}

/* Invalid dates and the RFC 5280 "undefined" date of a1time become null */
AuditParams &AuditParams::set(const QString &key, const QDateTime &v)
{
	if (!v.isValid() || v.toSecsSinceEpoch() == 0)
		return store(key, QVariant());
	return store(key, AuditLog::rfc3339(v));
}

QString AuditParams::bounded(const QString &v)
{
	static const QString mark = "[cut: ";

	if (!v.contains(mark) &&
	    AuditLog::canonicalJson(v).size() <= maxUntrusted)
		return v;
	QByteArray utf8 = v.toUtf8();
	QString end = QString("%1%2 bytes, sha256 %3]").arg(mark)
		.arg(utf8.size()).arg(QString::fromLatin1(
			QCryptographicHash::hash(utf8,
				QCryptographicHash::Sha256).toHex()));
	/* whole characters: no half of a surrogate pair */
	QString begin;
	int size = AuditLog::canonicalJson(end).size();
	for (qsizetype i = 0; i < v.size(); ) {
		qsizetype n = v[i].isHighSurrogate() && i + 1 < v.size() &&
				v[i + 1].isLowSurrogate() ? 2 : 1;
		QString c = v.mid(i, n);
		size += AuditLog::canonicalJson(c).size() - 2;	// quotes
		if (size > maxUntrusted)
			break;
		begin += c;
		i += n;
	}
	/* the mark appears once, at the end */
	return begin.section(mark, 0, 0) + end;
}

QVariantMap AuditParams::bounded(const QVariantMap &map)
{
	QVariantMap m = map;

	for (QVariant &v : m)
		if (v.metaType().id() == QMetaType::QString)
			v = bounded(v.toString());
	return m;
}

AuditParams AuditParams::fromMap(const QVariantMap &map)
{
	AuditParams p;

	for (auto i = map.constBegin(); i != map.constEnd(); ++i) {
		const QVariant &v = i.value();
		switch (v.metaType().id()) {
		case QMetaType::QString:
			p.set(i.key(), v.toString());
			break;
		case QMetaType::Bool:
			p.set(i.key(), v.toBool());
			break;
		case QMetaType::Int:
		case QMetaType::UInt:
		case QMetaType::LongLong:
			p.set(i.key(), v.toLongLong());
			break;
		case QMetaType::QDateTime:
			p.set(i.key(), v.toDateTime());
			break;
		default:
			/* QByteArray (raw key material), Passwd, ... */
			if (!p.droppedKeys.contains(i.key()))
				p.droppedKeys << i.key();
		}
	}
	return p;
}

AuditParams AuditParams::revocation(qint64 caId, const QString &serial,
		int reasonBit, const QDateTime &date, const QDateTime &invalDate)
{
	AuditParams p;
	p.set("ca_id", caId).set("serial", serial.toUpper())
	 .set("reason_bit", reasonBit).set("revocation_date", date)
	 .set("invalidity_date", invalDate);
	return p;
}

AuditParams AuditParams::unrevocation(qint64 caId, const QString &serial)
{
	AuditParams p;
	p.set("ca_id", caId).set("serial", serial.toUpper());
	return p;
}

AuditParams AuditParams::crl(qint64 caId, qint64 crlNumber)
{
	AuditParams p;
	p.set("ca_id", caId).set("crl_number", crlNumber);
	return p;
}

QVariantMap AuditEntry::toMap(bool withHashes) const
{
	QVariantMap m;
	m["seq"] = seq;
	m["time"] = time;
	m["actor"] = actor;
	m["channel"] = channel;
	m["action"] = action;
	m["object_type"] = objectType;
	m["object_id"] = objectId;
	m["params"] = params;
	m["result"] = result;
	m["error_code"] = errorCode.isEmpty() ? QVariant() : errorCode;
	if (withHashes) {
		m["prev_hash"] = QString::fromLatin1(prevHash);
		m["hash"] = QString::fromLatin1(hash);
	}
	return m;
}

QByteArray AuditEntry::canonical() const
{
	return AuditLog::canonicalJson(toMap(false));
}

QByteArray AuditEntry::computeHash() const
{
	return AuditLog::chainHash(prevHash, canonical());
}

QVariantMap AuditStateMismatch::toMap() const
{
	QVariantMap m;
	m["ca_id"] = caId;
	m["serial"] = serial;
	m["field"] = field;
	m["expected"] = expected;
	m["actual"] = actual;
	m["seq"] = seq;
	return m;
}

QVariantMap AuditCheckpointGap::toMap() const
{
	return QVariantMap { { "first_seq", firstSeq },
		{ "last_seq", lastSeq }, { "adopted", adopted } };
}

bool AuditVerifyPins::setCheckpoint(const QString &text)
{
	static const QRegularExpression form(
		"^([0-9]+)(?::([0-9a-fA-F]{64}))?$");
	QRegularExpressionMatch m = form.match(text);
	bool ok = false;
	qint64 seq = m.captured(1).toLongLong(&ok);

	/* "$" also matches before a newline at the end */
	if (!m.hasMatch() || text.endsWith('\n') || !ok || seq <= 0)
		return false;
	minCheckpoint = seq;
	checkpointHash = m.captured(2).toLower().toLatin1();
	return true;
}

QVariantMap AuditVerifyResult::toMap() const
{
	QVariantMap m;
	QVariantList list, gapList;

	for (const AuditCheckpointGap &g : gaps)
		gapList << g.toMap();

	for (const AuditStateMismatch &mm : mismatches)
		list << mm.toMap();
	m["ok"] = ok();
	m["chain_ok"] = chainOk();
	m["entries"] = entries;
	m["verified_entries"] = verifiedEntries;
	m["first_broken_seq"] = firstBrokenSeq ? QVariant(firstBrokenSeq)
						: QVariant();
	m["reason"] = reason.isEmpty() ? QVariant() : reason;
	m["state_mismatches"] = list;
	m["unaudited_revocations"] = unauditedRevocations;
	m["checkpoints"] = checkpoints;
	m["last_checkpoint_seq"] = lastCheckpointSeq ?
				QVariant(lastCheckpointSeq) : QVariant();
	m["last_checkpoint_hash"] = lastCheckpointHash.isEmpty() ?
		QVariant() : QString::fromLatin1(lastCheckpointHash);
	m["checkpoint_gaps"] = gapList;
	m["failed_checkpoint_seq"] = failedCheckpointSeq ?
				QVariant(failedCheckpointSeq) : QVariant();
	m["unanchored_entries"] = unanchoredEntries;
	m["audit_keys"] = auditKeys;
	m["adopted_entries"] = adoptedEntries;
	m["pinned_keys"] = pins.keys;
	m["pinned_min_checkpoint"] = pins.minCheckpoint > 0 ?
				QVariant(pins.minCheckpoint) : QVariant();
	m["pinned_checkpoint_hash"] = pins.checkpointHash.isEmpty() ?
		QVariant() : QString::fromLatin1(pins.checkpointHash);
	/* the weaker pin: see AuditVerifyPins */
	m["pin_warning"] = pins.minCheckpoint > 0 &&
				pins.checkpointHash.isEmpty() ?
		QVariant("checkpoint_number_only") : QVariant();
	m["index_findings"] = indexFindings;
	m["index_findings_total"] = indexFindingsTotal;
	return m;
}

QByteArray AuditVerifyResult::toJson() const
{
	return AuditLog::canonicalJson(toMap());
}

/* RFC 8785 section 3.2.2.2: escape only '"', '\' and control characters */
static QByteArray canonicalString(const QString &s)
{
	static const char hex[] = "0123456789abcdef";
	QString out = "\"";

	for (QChar c : s) {
		ushort u = c.unicode();
		switch (u) {
		case '"': out += "\\\""; break;
		case '\\': out += "\\\\"; break;
		case '\b': out += "\\b"; break;
		case '\f': out += "\\f"; break;
		case '\n': out += "\\n"; break;
		case '\r': out += "\\r"; break;
		case '\t': out += "\\t"; break;
		default:
			if (u < 0x20) {
				out += "\\u00";
				out += QLatin1Char(hex[u >> 4]);
				out += QLatin1Char(hex[u & 0xf]);
			} else {
				out += c;
			}
		}
	}
	out += "\"";
	return out.toUtf8();
}

static QByteArray canonicalInteger(qint64 i)
{
	if (i > maxSafeInteger || i < -maxSafeInteger)
		throw errorEx(QString("Audit value out of the safe "
				"integer range: %1").arg(i));
	return QByteArray::number(i);
}

QByteArray AuditLog::canonicalJson(const QVariant &v)
{
	QByteArray out;

	switch (v.metaType().id()) {
	case QMetaType::UnknownType:
	case QMetaType::Nullptr:
		return "null";
	case QMetaType::Bool:
		return v.toBool() ? "true" : "false";
	case QMetaType::Int:
	case QMetaType::UInt:
	case QMetaType::LongLong:
		return canonicalInteger(v.toLongLong());
	case QMetaType::ULongLong:
		if (v.toULongLong() > (qulonglong)maxSafeInteger)
			throw errorEx(QString("Audit value out of the safe "
				"integer range: %1").arg(v.toULongLong()));
		return canonicalInteger(v.toLongLong());
	case QMetaType::Double: {
		/* Only integral values: QJsonDocument reads every number
		 * back as double or qlonglong */
		double d = v.toDouble();
		if (!std::isfinite(d) || std::floor(d) != d)
			throw errorEx(QString("Audit value is not an integer: %1")
					.arg(d));
		/* Range first: casting an out-of-range double is undefined */
		if (std::fabs(d) > (double)maxSafeInteger)
			throw errorEx(QString("Audit value out of the safe "
					"integer range: %1").arg(d));
		return canonicalInteger((qint64)d);
	}
	case QMetaType::QString:
		return canonicalString(v.toString());
	case QMetaType::QVariantList:
	case QMetaType::QStringList: {
		QVariantList list = v.toList();
		out = "[";
		for (int i = 0; i < list.size(); i++) {
			if (i)
				out += ",";
			out += canonicalJson(list[i]);
		}
		return out + "]";
	}
	case QMetaType::QVariantMap: {
		/* QMap sorts by QString::operator<, which compares UTF-16
		 * code units like RFC 8785 section 3.2.3 demands */
		QVariantMap map = v.toMap();
		out = "{";
		for (auto i = map.constBegin(); i != map.constEnd(); ++i) {
			if (i != map.constBegin())
				out += ",";
			out += canonicalString(i.key()) + ":" +
				canonicalJson(i.value());
		}
		return out + "}";
	}
	default:
		throw errorEx(QString("Audit value of type %1 has no "
				"canonical JSON form").arg(v.typeName()));
	}
}

QByteArray AuditLog::chainHash(const QByteArray &prevHashHex,
		const QByteArray &canonical)
{
	QCryptographicHash h(QCryptographicHash::Sha256);
	h.addData(QByteArray::fromHex(prevHashHex));
	h.addData(canonical);
	return h.result().toHex();
}

QString AuditLog::rfc3339(const QDateTime &t)
{
	QDateTime utc = t.toUTC();
	return utc.toString(utc.time().msec() ? Qt::ISODateWithMs
					     : Qt::ISODate);
}

static void throwOnError(XSqlQuery &q)
{
	QSqlError e = q.lastError();
	if (e.isValid())
		throwSqlError(e, QObject::tr("The audit log could not be "
			"read or written"));
}

/* seq and hash of the newest entry; seq 0 for an empty log */
static AuditEntry headEntry()
{
	XSqlQuery q;
	AuditEntry e;

	SQL_PREPARE(q, "SELECT seq, hash FROM audit_log" + IndexCheck::avoidIndex() +
			" ORDER BY seq DESC LIMIT 1");
	q.exec();
	throwOnError(q);
	if (q.next()) {
		e.seq = q.value(0).toLongLong();
		e.hash = q.value(1).toString().toLatin1();
	}
	return e;
}

/* The entry that follows prev (headEntry() or an entry made before),
 * not written yet */
static AuditEntry makeEntry(const ServiceContext &ctx, const AuditEntry &prev,
		const QString &action, const QString &objectType,
		const QString &objectId, const QVariantMap &params,
		const QString &result = "success",
		const QString &errorCode = QString())
{
	AuditEntry e;

	e.seq = prev.seq + 1;
	e.prevHash = prev.seq ? prev.hash : AuditLog::genesisHash;
	e.time = AuditLog::rfc3339(QDateTime::currentDateTimeUtc());
	e.actor = ctx.actor();
	e.channel = ctx.channelName();
	e.action = action;
	e.objectType = objectType;
	e.objectId = objectId;
	e.params = params;
	e.result = result;
	e.errorCode = errorCode;
	e.hash = e.computeHash();
	return e;
}

static const char insertStatement[] =
	"INSERT INTO audit_log (seq, created, actor, channel, "
	"action, object_type, object_id, params, result, "
	"error_code, prev_hash, hash) "
	"VALUES (?,?,?,?,?,?,?,?,?,?,?,?)";

static void checkStored(const AuditEntry &e);

/* The entries this process wrote itself since the last checkpoint (BTD-351):
 * the hash of each covers everything before it, so one that is still at its
 * place was not changed since, and neither was anything before it. A
 * checkpoint that comes late, after a batch, a failed checkpoint or a time
 * without the password, counts them: only the entries of others have to stay
 * within the limit. */
namespace {
class OwnEntries
{
	static const int size = 32;	// SHA-256
	QMap<qint64, QByteArray> runs{};	// first seq -> the hashes

  public:
	void add(const AuditEntry &e)
	{
		/* what had this number or a later one was rolled back */
		dropFrom(e.seq);
		if (!runs.isEmpty() && runs.lastKey() +
				runs.last().size() / size == e.seq)
			runs.last() += QByteArray::fromHex(e.hash);
		else
			runs[e.seq] = QByteArray::fromHex(e.hash);
	}
	void dropFrom(qint64 seq)
	{
		while (!runs.isEmpty() && runs.lastKey() >= seq)
			runs.remove(runs.lastKey());
		if (!runs.isEmpty())
			runs.last().truncate((seq - runs.lastKey()) * size);
	}
	/* Before a committed checkpoint they are not needed any more */
	void dropBefore(qint64 seq)
	{
		while (!runs.isEmpty() && runs.firstKey() < seq) {
			qint64 first = runs.firstKey();
			QByteArray rest = runs.take(first)
					.mid((seq - first) * size);
			if (!rest.isEmpty())
				runs[seq] = rest;
		}
	}
	bool contains(const AuditEntry &e) const
	{
		auto i = runs.upperBound(e.seq);
		if (i == runs.constBegin())
			return false;
		--i;
		return i->mid((e.seq - i.key()) * size, size) ==
				QByteArray::fromHex(e.hash);
	}
};
}
static OwnEntries ownEntries;

/* q: insertStatement, prepared */
static void execEntry(XSqlQuery &q, const AuditEntry &e)
{
	q.bindValue(0, e.seq);
	q.bindValue(1, e.time);
	q.bindValue(2, e.actor);
	q.bindValue(3, e.channel);
	q.bindValue(4, e.action);
	q.bindValue(5, e.objectType);
	q.bindValue(6, e.objectId);
	q.bindValue(7, QString::fromUtf8(AuditLog::canonicalJson(e.params)));
	q.bindValue(8, e.result);
	q.bindValue(9, e.errorCode.isEmpty() ? QVariant() : e.errorCode);
	q.bindValue(10, QString::fromLatin1(e.prevHash));
	q.bindValue(11, QString::fromLatin1(e.hash));
	q.exec();
	throwOnError(q);
	checkStored(e);
	ownEntries.add(e);
	if (e.action == AuditLog::actionCheckpoint)
		DbTransaction::afterCommit([e]() {
			ownEntries.dropBefore(e.seq);
		});
}

static serviceError notStored(const AuditEntry &e, const QString &why)
{
	return serviceError("audit_entry_not_stored", QObject::tr(
		"The database did not keep audit entry %1 (%2): %3")
		.arg(e.seq).arg(e.action, why));
}

/* A trigger can drop or alter a row without an error (BTD-351) */
static void checkStored(const AuditEntry &e)
{
	XSqlQuery q;

	SQL_PREPARE(q, "SELECT created, actor, channel, action, object_type, "
		"object_id, params, result, error_code, prev_hash, hash "
		"FROM audit_log WHERE seq=?");
	q.bindValue(0, e.seq);
	q.exec();
	throwOnError(q);
	const QStringList written { e.time, e.actor, e.channel, e.action,
		e.objectType, e.objectId,
		QString::fromUtf8(AuditLog::canonicalJson(e.params)), e.result,
		e.errorCode, QString::fromLatin1(e.prevHash),
		QString::fromLatin1(e.hash) };
	if (!q.next())
		throw notStored(e, QObject::tr("the row is missing"));
	for (int i = 0; i < written.size(); i++)
		if (q.value(i).toString() != written[i])
			throw notStored(e, QObject::tr("the row was changed"));
}

/* What removes a stored entry later leaves no gap: the next entry takes its
 * number. A trigger on audit_log can add entries, up to the interval before
 * every checkpoint. One on another table may also reach the rows through a
 * second table on the same page. No version of XCA creates such objects. By
 * their text, not their type: SQLite takes a type in any case, and refuses a
 * wrong one. The answer comes from the same file, so a prepared one can hide
 * an object from this query: a hurdle, no proof. */
static void checkSchema(const AuditEntry &e)
{
	if (QSqlDatabase::database().driverName() != "QSQLITE")
		return;
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT lower(type), name FROM sqlite_master WHERE "
		"(sql LIKE 'CREATE%TRIGGER%' AND sql LIKE '%audit_log%') OR "
		"(sql LIKE 'CREATE%VIEW%' AND lower(name)='audit_log') OR "
		"(lower(name)<>'audit_log' AND CAST(rootpage AS INTEGER)>0 "
			"AND CAST(rootpage AS INTEGER)=(SELECT "
			"CAST(rootpage AS INTEGER) FROM sqlite_master "
			"WHERE lower(name)='audit_log'))");
	q.exec();
	throwOnError(q);
	if (q.next())
		throw notStored(e, QObject::tr("the %1 '%2' of the database can "
			"add or remove entries").arg(q.value(0).toString(),
				q.value(1).toString()));
}

static void writeEntry(const AuditEntry &e)
{
	XSqlQuery q;

	SQL_PREPARE(q, insertStatement);
	execEntry(q, e);
	checkSchema(e);
}

/* append() without the checkpoint check */
static AuditEntry insertEntry(const ServiceContext &ctx,
		const QString &action, const QString &objectType,
		const QString &objectId, const AuditParams &params,
		const QString &result = "success",
		const QString &errorCode = QString())
{
	static const QStringList results { "success", "failure", "denied" };

	if (action.isEmpty())
		throw errorEx("Audit entry without action");
	if (!results.contains(result))
		throw errorEx(QString("Invalid audit result '%1'").arg(result));

	Transaction;
	TransThrow();
	AuditEntry e = makeEntry(ctx, headEntry(), action, objectType,
			objectId, params.getValues(), result, errorCode);
	writeEntry(e);
	if (!TransCommit())
		throwSqlError(DbTransaction::lastFailure(),
			QObject::tr("The audit entry was not committed"));
	return e;
}

static AuditEntry writeCheckpoint(const ServiceContext &ctx, bool rotate,
				bool ask, bool adopt = false,
				bool *writing = nullptr);

/* The longest unsigned tail a writer with the database password leaves
 * after a checkpoint that signed interval (BTD-133): that interval, but
 * the setting is not signed. Without a checkpoint (signedInterval 0) the
 * setting is believed only up to the default. */
static int tailInterval(int signedInterval)
{
	if (signedInterval > 0)
		return qMin(signedInterval, AuditLog::maxCheckpointInterval);
	return qMin(AuditLog::checkpointInterval(),
			AuditLog::defaultCheckpointInterval);
}

/* The interval a checkpoint signed, the default for one from before
 * BTD-133, which signed none */
static int signedInterval(const QVariantMap &checkpointParams)
{
	int n = checkpointParams.value("checkpoint_interval").toInt();
	return n > 0 ? n : AuditLog::defaultCheckpointInterval;
}

/* The newest checkpoint up to head: its seq, 0 for none, and the interval it
 * signed, 0 for none. Only says when a checkpoint is due and where
 * scanUnsigned() may start: the answer comes from an index, which may hold
 * anything in a changed file, any number too (BTD-351). */
static qint64 lastCheckpointSeq(qint64 head, int *interval = nullptr)
{
	XSqlQuery q;

	SQL_PREPARE(q, "SELECT seq, params FROM audit_log" + IndexCheck::avoidIndex() +
			" WHERE action=? AND seq<=? ORDER BY seq DESC LIMIT 1");
	q.bindValue(0, QString(AuditLog::actionCheckpoint));
	q.bindValue(1, head);
	q.exec();
	throwOnError(q);
	if (!q.next()) {
		if (interval)
			*interval = 0;
		return 0;
	}
	if (interval)
		*interval = signedInterval(QJsonDocument::fromJson(
			q.value(1).toString().toUtf8()).toVariant().toMap());
	return q.value(0).toLongLong();
}

void AuditLog::setCheckpointInterval(const ServiceContext &ctx,
				int interval)
{
	if (interval < 1 || interval > maxCheckpointInterval)
		throw serviceError("invalid_value", QObject::tr(
			"The audit checkpoint interval must be between 1 and %1, "
			"not %2").arg(maxCheckpointInterval).arg(interval));
	/* Writes only after a verified unlock (BTD-137) */
	if (!ServiceContext::processPasswordVerified)
		throw serviceError("missing_password", QObject::tr(
			"Changing the audit checkpoint interval needs the "
			"database password (--password)"));
	Settings.update(ctx, { { "audit_checkpoint_interval",
				QString::number(interval) } });
}

int AuditLog::checkpointInterval()
{
	/* The setting is not signed: clamped, so that raising it cannot
	 * switch off the tail rule of verify() (BTD-110) */
	int n = Settings["audit_checkpoint_interval"];
	return n > 0 ? qMin(n, maxCheckpointInterval) :
			defaultCheckpointInterval;
}

static QSet<QString> checkpointNotices;

/* The last checkpoint seq over which an automatic checkpoint failed for a
 * reason the next entry cannot change (a broken chain, a key that is
 * missing or does not decrypt), empty for none. Until the head or the key
 * state changes, append() does not try again: every try scans the whole
 * unsigned tail, an import would be O(n^2) (BTD-144). */
static std::optional<qint64> failedCheckpointHead;

void AuditLog::retryFailedCheckpoint()
{
	failedCheckpointHead.reset();
}

void AuditLog::resetCheckpointNotices()
{
	checkpointNotices.clear();
	retryFailedCheckpoint();
}

/* The next step for a skipped automatic checkpoint (BTD-148) */
static QString checkpointRemedy(const QString &code)
{
	if (code == "audit_key_unavailable")
		return QObject::tr("Open the database with its password; "
			"the next entry is signed then, or after more entries "
			"than the interval allows --audit-adopt.");
	if (code == "audit_password_rejected")
		return QObject::tr("Check the password source.");
	if (code == "audit_checkpoint_missing")
		return QObject::tr("Check the log with --audit-verify, then "
			"sign it with --audit-adopt.");
	if (code == "audit_key_missing")
		return QObject::tr("Run --audit-verify and restore the audit "
			"key, or the entries that announced it, from a backup "
			"of the database.");
	return QObject::tr("Run --audit-verify.");
}

/* A skipped automatic checkpoint: the log line with the code (BTD-144)
 * and, once per code and open database, a notice to the user that does
 * not interrupt the work (BTD-148) */
static void reportSkippedCheckpoint(qint64 seq, const errorEx &err)
{
	const serviceError *se = dynamic_cast<const serviceError *>(&err);
	QString code = se ? se->code : QString("audit_checkpoint_failed");
	qWarning() << "No audit checkpoint after entry" << seq << code
		<< err.getString();
	if (checkpointNotices.contains(code))
		return;
	checkpointNotices << code;
	xcaWarning::notice(QObject::tr("Audit checkpoint skipped (%1): %2 %3")
		.arg(code, checkpointRemedy(code), err.getString()));
}

/* The questions confirmed for this operation (BTD-71) and whether the
 * database password was checked on open (BTD-78). Only for the entries of
 * append() and AuditBatch: a checkpoint signs exactly the params it
 * stores. */
static AuditParams contextParams(const ServiceContext &ctx,
		const AuditParams &params)
{
	AuditParams p = params;
	if (!ctx.confirmations().isEmpty())
		p.set("confirmed", ctx.confirmations().join(","));
	p.set("db_unlock_verified", ctx.passwordVerified());
	return p;
}

static void reserved(const QString &action)
{
	if (action == AuditLog::actionCheckpoint ||
	    action == AuditLog::actionKeyCreate)
		throw errorEx(QString("Audit action '%1' is reserved")
				.arg(action));
}

/* The automatic checkpoint after entry seq, if one is due */
static void checkpointIfDue(const ServiceContext &ctx, qint64 seq)
{
	/* A raised setting takes effect once a checkpoint signed it, a
	 * lowered one at once (BTD-133); a head whose checkpoint failed is
	 * not tried again on every entry (BTD-144) */
	int signedN = 0;
	std::optional<qint64> head;
	bool writing = false;
	/* insertEntry() has committed or joined the caller's transaction */
	bool callerTransaction = DbTransaction::active();
	try {
		head = lastCheckpointSeq(seq, &signedN);
		/* a number outside of the log is a wrong answer:
		 * scanUnsigned() refuses and the notice says so */
		if ((*head >= 0 && *head <= seq && seq - *head <
			qMin(AuditLog::checkpointInterval(),
					tailInterval(signedN))) ||
		    head == failedCheckpointHead)
			return;
		writeCheckpoint(ctx, false, false, false, &writing);
	} catch (errorEx &err) {
		/* Failed before its first write: the entry and the caller's
		 * transaction stay, the next append() tries again. A failure
		 * while writing rolled the caller's transaction back with
		 * the checkpoint, so it must reach the caller (BTD-111).
		 * Without a caller transaction (a failure entry after the
		 * rollback) the entry is committed: the caller keeps its own
		 * error and the next append() tries again (BTD-143) */
		if (writing && callerTransaction)
			throw;
		/* Without the password (or a wrong source) the next entry
		 * may have it: no scan was made, try again */
		const serviceError *se = dynamic_cast<serviceError *>(&err);
		if (!writing && !(se && (se->code == "audit_key_unavailable" ||
				se->code == "audit_password_rejected")))
			failedCheckpointHead = head;
		reportSkippedCheckpoint(seq, err);
	}
}

AuditEntry AuditLog::append(const ServiceContext &ctx,
		const QString &action, const QString &objectType,
		const QString &objectId, const AuditParams &params,
		const QString &result, const QString &errorCode)
{
	reserved(action);
	AuditParams p = contextParams(ctx, params);
	/* Inside a caller's transaction a failure may be rolled back with
	 * it (BTD-41, AuditFailureCapture) */
	bool inTransaction = DbTransaction::active();
	AuditEntry e = insertEntry(ctx, action, objectType, objectId,
				p, result, errorCode);
	if (inTransaction && result != "success")
		AuditFailureCapture::record(ctx, action, objectType, objectId,
				params, result, errorCode);
	checkpointIfDue(ctx, e.seq);
	return e;
}

AuditBatch::AuditBatch(const ServiceContext &c) : ctx(c)
{
}

void AuditBatch::append(const QString &action, const QString &objectType,
		const QString &objectId, const AuditParams &params)
{
	reserved(action);
	if (!DbTransaction::active())
		throw errorEx("Audit batch outside a transaction");
	if (!started) {
		SQL_PREPARE(insert, insertStatement);
		head = headEntry();
		try {
			unsigned_log = !lastCheckpointSeq(head.seq);
		} catch (errorEx &) {
			/* checkpointIfDue() reports it */
			unsigned_log = true;
		}
		started = true;
	}
	head = makeEntry(ctx, head, action, objectType, objectId,
			contextParams(ctx, params).getValues());
	execEntry(insert, head);
	if (unsigned_log && head.seq >= tailInterval(0)) {
		unsigned_log = false;
		checkpointIfDue(ctx, head.seq);
		head = headEntry();
	}
}

void AuditBatch::finish()
{
	if (started) {
		checkSchema(head);
		checkpointIfDue(ctx, head.seq);
	}
	started = false;
}

static QStringList lostEntries;

bool AuditLog::appendFailure(const ServiceContext &ctx,
		const QString &action, const QString &objectType,
		const QString &objectId, const AuditParams &params,
		const QString &errorCode, const QString &result)
{
	try {
		append(ctx, action, objectType, objectId, params, result,
			errorCode);
		return true;
	} catch (errorEx &err) {
		qCritical().noquote() << "Audit entry lost:" << action << result
			<< errorCode << "-" << err.getString();
	} catch (...) {
		qCritical().noquote() << "Audit entry lost:" << action << result
			<< errorCode;
	}
	lostEntries << QString("%1 %2 (%3)").arg(action, result, errorCode);
	return false;
}

QStringList AuditLog::takeLostEntries()
{
	QStringList lost;
	lost.swap(lostEntries);
	return lost;
}

serviceError AuditLog::lostEntriesError(const QStringList &lost,
		const QString &originalCode, const QString &originalText)
{
	QString detail = QCoreApplication::translate("AuditLog",
		"Audit entries could not be written: %1").arg(lost.join(", "));
	if (originalCode == "read_only_database")
		return serviceError(originalCode, QString("%1 (%2)")
				.arg(originalText, detail));
	if (!originalCode.isEmpty())
		detail += QCoreApplication::translate("AuditLog",
			"; the error of the command: %1 [%2]")
			.arg(originalText, originalCode);
	return serviceError("audit_entry_lost", detail);
}

/* True if the stored params text is exactly the canonical JSON of an
 * object, as append() writes it */
static bool canonicalParams(const QString &stored, QVariantMap *params)
{
	QJsonDocument doc = QJsonDocument::fromJson(stored.toUtf8());
	if (!doc.isObject())
		return false;
	*params = doc.toVariant().toMap();
	try {
		return AuditLog::canonicalJson(*params) == stored.toUtf8();
	} catch (errorEx &) {
		return false;
	}
}

/* Calls each for the entries from fromSeq on (at most limit, 0: all) until it
 * returns false. canonical: its params column is the canonical JSON of an
 * object. Reads a part at a time, so that a large log is not held in memory,
 * and calls each between the queries: another process can write while a long
 * verification computes. The log only grows at its end, so the parts fit.
 * The end is where these reads end, not a number from another query. Every
 * part begins with the last entry of the one before: a second row with its
 * number or one between two numbers, possible in a changed file only, is
 * handed on as well.
 * False if the reading could not go on, because a part did not end with a
 * higher seq than it began. each has seen two rows out of order then. */
static bool eachEntry(qint64 fromSeq, qint64 limit,
		const std::function<bool(const AuditEntry &, bool canonical)> &each,
		qint64 partMax = 1000)
{
	const QString table = noIndex();
	qint64 left = limit > 0 ? limit : -1;
	AuditEntry last;
	bool first = true;

	while (left) {
		qint64 part = left > 0 ? qMin(left, partMax) : partMax;
		qint64 rows = first ? part : part + 1;
		QList<QPair<AuditEntry, bool> > entries;
		{
			XSqlQuery q;
			SQL_PREPARE(q, QString("SELECT seq, created, actor, "
				"channel, action, object_type, object_id, "
				"params, result, error_code, prev_hash, hash "
				"FROM audit_log%1 WHERE seq >= ? ORDER BY seq "
				"LIMIT %2").arg(table).arg(rows));
			q.bindValue(0, fromSeq);
			q.exec();
			throwOnError(q);
			while (q.next()) {
				AuditEntry e;
				e.seq = q.value(0).toLongLong();
				e.time = q.value(1).toString();
				e.actor = q.value(2).toString();
				e.channel = q.value(3).toString();
				e.action = q.value(4).toString();
				e.objectType = q.value(5).toString();
				e.objectId = q.value(6).toString();
				bool canonical = canonicalParams(
					q.value(7).toString(), &e.params);
				e.result = q.value(8).toString();
				e.errorCode = q.value(9).toString();
				e.prevHash = q.value(10).toString().toLatin1();
				e.hash = q.value(11).toString().toLatin1();
				entries << qMakePair(e, canonical);
			}
			throwOnError(q);
		}
		bool more = entries.size() == rows;
		if (!first && !entries.isEmpty() &&
		    entries.first().first.seq == last.seq &&
		    entries.first().first.hash == last.hash)
			entries.removeFirst();
		for (const auto &e : entries) {
			if (!each(e.first, e.second))
				return true;
		}
		if (left > 0)
			left -= part;
		if (!more || !left)
			return true;
		last = entries.last().first;
		if (last.seq <= fromSeq)
			return false;
		fromSeq = last.seq;
		first = false;
	}
	return true;
}

static serviceError outOfOrder()
{
	return serviceError("audit_chain_broken", QObject::tr(
		"The audit log cannot be read in the order of its numbers; "
		"run --audit-verify"));
}

QList<AuditEntry> AuditLog::entries()
{
	QList<AuditEntry> list;
	/* All are held anyway, so in one part: the export of a log that is out
	 * of order has every row, too (BTD-112) */
	eachEntry(1, 0, [&list](const AuditEntry &e, bool) {
		list << e;
		return true;
	}, qint64(1) << 62);
	return list;
}

QVariantMap AuditLog::lastParams(const QString &action)
{
	XSqlQuery q;
	QVariantMap params;

	SQL_PREPARE(q, "SELECT params FROM audit_log" + IndexCheck::avoidIndex() +
			" WHERE action=? ORDER BY seq DESC LIMIT 1");
	q.bindValue(0, action);
	q.exec();
	throwOnError(q);
	if (q.next())
		canonicalParams(q.value(0).toString(), &params);
	return params;
}

QByteArray AuditLog::checkpointPayload(const QVariantMap &params)
{
	QVariantMap signedPart = params;
	signedPart.remove("signature");
	return canonicalJson(signedPart);
}

/* seq of the audit.init entry that closes the revocation baseline at the
 * start of the chain (written without a checkpoint, before the database
 * was unlocked), 0 if there is none or its count is not the number of
 * baseline rows before it */
namespace {
class BaselineEnd
{
	qint64 rows{};
	bool known{};

  public:
	qint64 seq{};
	/* every entry in order; false once seq is known */
	bool add(const AuditEntry &e)
	{
		if (known)
			return false;
		if (e.action == AuditLog::actionRevocationBaseline) {
			rows++;
			return true;
		}
		known = true;
		if (e.action == AuditLog::actionInit &&
		    e.params.value("count").toLongLong() == rows)
			seq = e.seq;
		return false;
	}
};
}

/* Of the entries of the log, those after the anchored ones that count
 * against the unsigned tail: a writer with the database password never leaves more
 * than tailInterval() + 1. The one rule of verify() and of every
 * checkpoint (BTD-110, BTD-133, BTD-351). */
static qint64 unanchoredTail(qint64 entries, qint64 anchored, qint64 baseline)
{
	return entries - qMax(anchored, baseline);
}

static qint64 entryCount()
{
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT COUNT(*) FROM audit_log" +
			IndexCheck::avoidIndex());
	q.exec();
	throwOnError(q);
	return q.next() ? q.value(0).toLongLong() : 0;
}

static bool tailTooLong(qint64 tail, int signedInterval)
{
	return tail > tailInterval(signedInterval) + 1;
}

/* The announcement of a generated key after prev, not written yet;
 * adopted: the number of unsigned entries the first key takes over
 * explicitly, 0 for none */
static AuditEntry makeAnnouncement(const ServiceContext &ctx,
		const AuditEntry &prev, const AuditKey::Generated &key,
		qint64 adopted = 0)
{
	AuditParams p;
	p.set("key_id", key.id).set("key_type", AuditKey::typeEd25519)
	 .set("public_key", QString::fromLatin1(key.publicPem));
	if (adopted)
		p.set("adopted_entries", adopted);
	return makeEntry(ctx, prev, AuditLog::actionKeyCreate, "audit_key",
			key.id, p.getValues());
}

/* The checkpoint after prev that signs prev with the stored key, or with
 * fresh if given; next names the key that signs the following
 * checkpoints; p: what else it signs. Not written yet. */
static AuditEntry makeCheckpoint(const ServiceContext &ctx,
		const AuditEntry &prev, const QString &key,
		const AuditKey::Generated *fresh, const QString &next,
		const Passwd &pass, AuditParams p)
{
	p.set("checkpoint_seq", prev.seq);
	p.set("checkpoint_hash", QString::fromLatin1(prev.hash));
	p.set("checkpoint_time", QDateTime::currentDateTimeUtc());
	p.set("key_id", key);
	if (!next.isEmpty())
		p.set("next_key_id", next);
	/* signed: verify() takes the tail limit from here, not from the
	 * setting (BTD-133) */
	p.set("checkpoint_interval", AuditLog::checkpointInterval());
	QByteArray payload = AuditLog::checkpointPayload(p.getValues());
	QByteArray sig = fresh ? AuditKey::sign(*fresh, payload, pass) :
				AuditKey::sign(key, payload, pass);
	p.set("signature", QString::fromLatin1(sig.toBase64()));
	return makeEntry(ctx, prev, AuditLog::actionCheckpoint, "audit_key",
			key, p.getValues());
}

/* The id of the key that e, an audit.key_create, announces; empty if it is
 * not the id of the public key in it */
static QString announcedId(const AuditEntry &e)
{
	QString id = e.params.value("key_id").toString();
	return AuditKey::keyId(e.params.value("public_key").toString()
			.toLatin1()) == id ? id : QString();
}

/* Follows the entries one after the other */
namespace {
class ChainCheck
{
  public:
	qint64 seq;	// of the next entry
	QByteArray prev;	// its prev_hash, empty: any

	ChainCheck(qint64 from, const QByteArray &hash) : seq(from), prev(hash)
	{
	}
	/* Why e does not follow, empty if it does */
	QString add(const AuditEntry &e, bool canonical)
	{
		bool hashOk = false;
		try {
			hashOk = e.computeHash() == e.hash;
		} catch (errorEx &) {
			/* fail closed: no canonical form, no valid entry */
		}
		if (e.seq != seq)
			return e.seq > seq ? "missing" : "sequence";
		if (!prev.isEmpty() && e.prevHash != prev)
			return "prev_hash";
		if (!canonical)
			return "params";
		if (!hashOk)
			return "hash";
		prev = e.hash;
		seq++;
		return QString();
	}
};
}

/* Checks the checkpoints of the intact chain (every entry from seq 1 on, in
 * order): each one signed by the current key over the hash of the entry
 * just before it. An entry is anchored up to the checkpoint_seq of the
 * last valid checkpoint; the checkpoint row itself only by the next one.
 * finish() sets the checkpoint fields of r and, at the first invalid
 * checkpoint, firstBrokenSeq to the first entry that is not anchored. A chain
 * that passes still fails with checkpoint_missing when audit_keys holds a key
 * the chain never announced, or when more entries are unanchored than a
 * writer with the database password leaves (interval + 1). The same number
 * between two checkpoints is a gap of the report (BTD-351). */
namespace {
class CheckpointCheck
{
	AuditVerifyResult &r;
	QMap<QString, QByteArray> announced{};	// key id -> public PEM
	qint64 anchored{}, entries{};
	bool adopted{};		// by announcedSeq, for the first key
	bool orphan{};		// one without the checkpoint after it

	void gap(qint64 last, bool adopts)
	{
		AuditCheckpointGap g;
		g.firstSeq = qMax(anchored, baseline.seq) + 1;
		g.lastSeq = last;
		g.adopted = adopts;
		r.gaps << g;
		if (adopts)
			r.adoptedEntries += last - g.firstSeq + 1;
	}
	/* The interval the writer of checkpoint p had to keep; for the
	 * first one that p signs, up to the default, not the setting of
	 * today */
	bool tooLong(qint64 tail, const QVariantMap &p) const
	{
		return tailTooLong(tail, interval > 0 ? interval :
			qMin(signedInterval(p),
				AuditLog::defaultCheckpointInterval));
	}

	void keyCreate(const AuditEntry &e)
	{
		const QVariantMap &p = e.params;
		QString id = announcedId(e);
		/* only the first key adopts, exactly the unsigned
		 * entries before it */
		bool adopts = p.contains("adopted_entries");
		if (id.isEmpty() ||
		    (adopts && (!signer.isEmpty() ||
		     p.value("adopted_entries").toLongLong() !=
				e.seq - 1 - baseline.seq))) {
			reason = "checkpoint_key";
			return;
		}
		announcedSeq = e.seq;
		adopted = adopts;
		announced[id] = p.value("public_key").toString().toLatin1();
		/* the first key is trusted on first use */
		if (signer.isEmpty()) {
			signer = id;
			r.auditKeys << id;
		}
	}
	void checkpoint(const AuditEntry &e)
	{
		const QVariantMap &p = e.params;
		QString key = p.value("key_id").toString();
		QString next = p.value("next_key_id").toString();
		qint64 n = p.value("checkpoint_seq").toLongLong();
		QByteArray hash = p.value("checkpoint_hash").toString().toLatin1();
		QByteArray sig = QByteArray::fromBase64(
			p.value("signature").toString().toLatin1());

		if (key.isEmpty() || key != signer)
			reason = "checkpoint_key";
		else if (!AuditKey::verify(announced[key],
				AuditLog::checkpointPayload(p), sig))
			reason = "checkpoint_signature";
		/* the chain is intact: prevHash is the hash of entry seq - 1 */
		else if (n < 1 || n != e.seq - 1 || e.prevHash != hash)
			reason = "checkpoint_hash";
		else if (!next.isEmpty() && !announced.contains(next))
			reason = "checkpoint_key";
		qint64 tail = unanchoredTail(n, anchored, baseline.seq);
		bool adopts = p.contains("adopted_entries");
		if (reason.isEmpty() && adopts &&
		    p.value("adopted_entries").toLongLong() != tail)
			reason = "checkpoint_key";
		if (!reason.isEmpty())
			return;
		/* the announcement written with the checkpoint does not count */
		int with = !adopts && announcedSeq == n;
		adopts |= with && adopted;
		if (adopts || orphan || tooLong(tail - with -
				p.value("own_entries").toLongLong(), p))
			gap(n - with, adopts);
		announcedSeq = 0;
		adopted = orphan = false;
		anchored = n;
		lastValid = e.seq;
		r.lastCheckpointHash = e.hash;
		if (e.seq == r.pins.minCheckpoint &&
		    e.hash == r.pins.checkpointHash)
			r.pinnedCheckpointFound = true;
		interval = signedInterval(p);
		r.checkpoints++;
		if (!next.isEmpty()) {
			signer = next;
			r.auditKeys << next;
		}
	}

  public:
	/* after the last entry added, for writeCheckpoint() too */
	QString reason{};	// why a checkpoint or key is invalid
	QString signer{};	// the key that signs the next checkpoint
	qint64 lastValid{};	// seq of the last valid checkpoint
	int interval{};		// signed by it
	qint64 announcedSeq{};	// the newest announcement after it
	BaselineEnd baseline{};

	explicit CheckpointCheck(AuditVerifyResult &res) : r(res)
	{
	}
	void add(const AuditEntry &e)
	{
		entries++;
		baseline.add(e);
		if (!reason.isEmpty())
			return;
		if (announcedSeq && e.action != AuditLog::actionCheckpoint)
			orphan = true;
		if (e.action == AuditLog::actionKeyCreate)
			keyCreate(e);
		else if (e.action == AuditLog::actionCheckpoint)
			checkpoint(e);
		if (!reason.isEmpty())
			r.failedCheckpointSeq = e.seq;
	}
	/* keys: the content of audit_keys */
	void finish(const QStringList &keys)
	{
		if (!reason.isEmpty()) {
			r.firstBrokenSeq = anchored + 1;
			r.reason = reason;
		}
		r.lastCheckpointSeq = lastValid;
		r.unanchoredEntries = r.entries - anchored;
		if (!r.reason.isEmpty())
			return;

		bool unannounced = false;
		for (const QString &key : keys)
			unannounced |= !announced.contains(key);
		/* a checkpoint would have cleared announcedSeq */
		if (unannounced || announcedSeq || tailTooLong(unanchoredTail(entries,
					anchored, baseline.seq), interval)) {
			r.firstBrokenSeq = anchored + 1;
			r.reason = "checkpoint_missing";
		}
	}
};
}

/* Whether e is a checkpoint signed with the key of the public part pem that
 * signs the following ones, too */
static bool signedBy(const AuditEntry &e, const QString &key,
			const QByteArray &pem)
{
	const QVariantMap &p = e.params;

	return e.action == AuditLog::actionCheckpoint && !key.isEmpty() &&
		p.value("key_id").toString() == key &&
		p.value("next_key_id").toString().isEmpty() &&
		p.value("checkpoint_seq").toLongLong() == e.seq - 1 &&
		p.value("checkpoint_hash").toString().toLatin1() ==
			e.prevHash &&
		AuditKey::keyId(pem) == key &&
		AuditKey::verify(pem, AuditLog::checkpointPayload(p),
			QByteArray::fromBase64(p.value("signature")
				.toString().toLatin1()));
}

static QByteArray publicKey(const QString &id)
{
	XSqlQuery q;

	SQL_PREPARE(q, "SELECT public_key FROM audit_keys" + noIndex() +
			" WHERE key_id=?");
	q.bindValue(0, id);
	q.exec();
	throwOnError(q);
	return q.next() ? q.value(0).toString().toLatin1() : QByteArray();
}

static bool anyAuditKey()
{
	XSqlQuery q;

	SQL_PREPARE(q, "SELECT 1 FROM audit_keys" + IndexCheck::avoidIndex() +
			" LIMIT 1");
	q.exec();
	throwOnError(q);
	return q.next();
}

/* What the next checkpoint signs, and what it has to know about it */
namespace {
class UnsignedTail
{
  public:
	AuditEntry end{};	// seq and hash of the last entry scanned
	qint64 last{};		// seq of the last checkpoint, 0 for none
	int interval{};		// signed by it
	qint64 announced{};	// seq of the newest announcement after it
	qint64 baseline{};	// end of the revocation baseline
	QString signer{};	// the key the chain leads to, empty for none
	qint64 own{};		// from last on, written by this process
};
}

static serviceError damagedIndex()
{
	return serviceError("audit_chain_broken", QObject::tr(
		"The database gives different answers about the audit log, no "
		"checkpoint is signed. An index may be damaged: rebuild it "
		"(SQLite: REINDEX) and run --audit-verify. If that does not "
		"help, restore a backup of the database"));
}

/* What is signed is the last hash that this scan computed itself, and the
 * scan began at genesis or at a checkpoint that the current key signed
 * (BTD-351). So SHA-256 binds every entry between the two ends, whatever
 * the queries answered: in a changed file an index may name a wrong last
 * checkpoint, or hide entries from one query and not from another.
 * key: the current audit key, empty for none. Without a checkpoint of it at
 * the place the index names, e.g. in a log rotated by a version before
 * BTD-351, the whole log is checked as verify() does it, and with whole
 * always. */
static UnsignedTail scanUnsigned(const QString &key, bool whole)
{
	UnsignedTail t;
	/* another process may append meanwhile: up to here */
	const AuditEntry head = headEntry();
	if (!head.seq)
		throw serviceError("empty_audit_log",
			QObject::tr("The audit log has no entry to sign"));
#ifdef BXC_PKI_TEST_SEAMS
	if (TestSeams::duringAuditSign)
		TestSeams::duringAuditSign();
#endif
	const qint64 last = lastCheckpointSeq(head.seq);
	const QByteArray pem = publicKey(key);

	auto follow = [&t](ChainCheck &chain, const AuditEntry &e,
				bool canonical) {
		qint64 seq = chain.seq;
		if (!chain.add(e, canonical).isEmpty())
			throw serviceError("audit_chain_broken", QObject::tr(
				"Audit entry %1 does not chain, no checkpoint "
				"is signed; run --audit-verify").arg(seq));
		t.end = e;
		t.own += ownEntries.contains(e);
	};
	auto invalid = [](const AuditEntry &e, const QString &reason) {
		return serviceError("audit_chain_broken", QObject::tr(
			"Audit entry %1 is not valid (%2), no checkpoint is "
			"signed; run --audit-verify").arg(e.seq).arg(reason));
	};

	if (!whole && last > 0 && !pem.isEmpty()) {
		ChainCheck chain(last, QByteArray());
		eachEntry(last, 0, [&](const AuditEntry &e, bool canonical) {
			if (e.seq > head.seq)
				return false;
			if (!t.last) {
				if (!chain.add(e, canonical).isEmpty() ||
				    !signedBy(e, key, pem))
					return false;
				t.end = e;
				t.own = ownEntries.contains(e);
				t.last = e.seq;
				t.interval = signedInterval(e.params);
				t.signer = key;
				return true;
			}
			follow(chain, e, canonical);
			if (e.action == AuditLog::actionCheckpoint)
				throw damagedIndex();
			if (e.action == AuditLog::actionKeyCreate) {
				if (announcedId(e).isEmpty())
					throw invalid(e, "checkpoint_key");
				t.announced = e.seq;
			}
			return true;
		});
	}
	if (!t.last) {
		AuditVerifyResult r;
		CheckpointCheck checkpoints(r);
		ChainCheck chain(1, AuditLog::genesisHash);
		eachEntry(1, 0, [&](const AuditEntry &e, bool canonical) {
			if (e.seq > head.seq)
				return false;
			follow(chain, e, canonical);
			checkpoints.add(e);
			if (!checkpoints.reason.isEmpty())
				throw invalid(e, checkpoints.reason);
			if (checkpoints.lastValid == e.seq)
				t.own = ownEntries.contains(e);
			return true;
		});
		if (checkpoints.lastValid != last)
			throw damagedIndex();
		t.last = checkpoints.lastValid;
		t.interval = checkpoints.interval;
		t.announced = checkpoints.announcedSeq;
		t.baseline = checkpoints.baseline.seq;
		t.signer = checkpoints.signer;
	}
	if (t.end.seq != head.seq || t.end.hash != head.hash)
		throw damagedIndex();
	return t;
}

/* Everything that can fail short of a database error happens before the
 * first write: the password, the key generation, the signature. Only
 * then *writing is set and the entries are written; a failure from there
 * on rolls back the caller's transaction too (BTD-111). ask: the password
 * may be asked for (explicit checkpoints, not automatic ones). adopt: a
 * log with too long an unsigned tail may be signed (BTD-110). */
static AuditEntry writeCheckpoint(const ServiceContext &ctx, bool rotate,
				bool ask, bool adopt, bool *writing)
{
	/* the password first: without it the export reads only */
	Passwd pass = AuditKey::password(ask);
	QString key = AuditKey::current();
	/* A rotation gives the old key away: with damage anywhere in the log
	 * nothing would ever be signed again, so it is refused before */
	const UnsignedTail unsignedTail = scanUnsigned(key, rotate);
	AuditEntry prev = unsignedTail.end;
	/* Once the chain announced a key or audit_keys holds one, a missing
	 * current key is an error, not a first use (BTD-110) */
	if (key.isEmpty() && (!unsignedTail.signer.isEmpty() || anyAuditKey()))
		throw serviceError("audit_key_missing", QObject::tr(
			"The audit key that signs the checkpoints is missing "
			"or retired; run --audit-verify"));
	/* Another key than the one the chain leads to: its checkpoint would
	 * make verify() fail for good, adopted or not (BTD-351) */
	if (key != unsignedTail.signer)
		throw serviceError("audit_key_missing", QObject::tr(
			"The audit log does not lead to the current audit key; "
			"entries that announced it may have been deleted. Run "
			"--audit-verify"));
	/* A log longer than any writer with the password leaves unsigned:
	 * checkpoints may have been deleted, with the keys or without
	 * (BTD-351). Only an explicit adoption signs it, and records that it
	 * did. An announcement and its checkpoint are written together, so
	 * one without the other proves the deletion. */
	/* a checkpoint signs the entry before it */
	qint64 tail = unanchoredTail(prev.seq, unsignedTail.last ?
			unsignedTail.last - 1 : 0, unsignedTail.baseline);
	bool orphan = unsignedTail.announced;
	/* What this process wrote itself is no gap; a first key is stricter,
	 * AuditBatch announces it in time */
	qint64 own = key.isEmpty() ? 0 : qMin(unsignedTail.own, tail);
	bool late = tailTooLong(tail, unsignedTail.interval);
	bool adopts = orphan || (late && tailTooLong(tail - own,
						unsignedTail.interval));
	if (adopts && !adopt)
		throw serviceError("audit_checkpoint_missing",
			QObject::tr("%1 audit entries were never signed by a "
			"checkpoint, more than the checkpoint interval allows; "
			"checkpoints may have been deleted. Check the log, then "
			"sign it explicitly with --audit-adopt").arg(tail));

	/* first use: a new key announced and signing itself; rotation: a
	 * new key announced and named by a checkpoint of the old one */
	bool first = key.isEmpty();
	AuditKey::Generated fresh;
	AuditEntry announcement;
	if (first || rotate) {
		fresh = AuditKey::generate(pass);
		announcement = makeAnnouncement(ctx, prev, fresh,
						first && adopts ? tail : 0);
		prev = announcement;
	}
	AuditParams extra;
	if (adopts && !first)
		extra.set("adopted_entries", tail);
	if (late && !adopts)
		extra.set("own_entries", own);
	AuditEntry e = first ?
		makeCheckpoint(ctx, prev, fresh.id, &fresh, QString(), pass,
				extra) :
		makeCheckpoint(ctx, prev, key, nullptr,
				rotate ? fresh.id : QString(), pass, extra);
	/* The new key signs at once: the next checkpoint starts from here and
	 * not from the first entry of the log */
	bool handover = rotate && !first;
	AuditEntry second;
	if (handover)
		second = makeCheckpoint(ctx, e, fresh.id, &fresh, QString(),
				pass, AuditParams());

	if (writing)
		*writing = true;
	Transaction;
	TransThrow();
	if (announcement.seq) {
		AuditKey::store(fresh);
		writeEntry(announcement);
	}
	writeEntry(e);
	if (handover) {
		writeEntry(second);
		AuditKey::retire(key);
	}
	if (!TransCommit())
		throwSqlError(DbTransaction::lastFailure(),
			QObject::tr("The audit checkpoint was not committed"));
	return e;
}

/* An explicit checkpoint always tries; the automatic ones try again
 * afterwards (BTD-144) */
AuditEntry AuditLog::checkpoint(const ServiceContext &ctx)
{
	retryFailedCheckpoint();
	return writeCheckpoint(ctx, false, true);
}

AuditEntry AuditLog::rotateKey(const ServiceContext &ctx)
{
	retryFailedCheckpoint();
	return writeCheckpoint(ctx, true, true);
}

AuditEntry AuditLog::adoptUnanchored(const ServiceContext &ctx)
{
	retryFailedCheckpoint();
	return writeCheckpoint(ctx, false, true, true);
}

QByteArray AuditLog::exportJsonLines(qint64 *unsignedEntries,
				AuditSkippedCheckpoint *skipped)
{
	return exportJsonLines(ServiceContext::localUser(
			ServiceContext::processChannel), unsignedEntries,
			skipped);
}

/* The line of an entry as every export writes it */
static QByteArray jsonLine(const AuditEntry &e)
{
	try {
		return AuditLog::canonicalJson(e.toMap(true)) + "\n";
	} catch (errorEx &err) {
		throw errorEx(QString("Audit entry %1 cannot be exported, "
			"run --audit-verify: %2").arg(e.seq)
			.arg(err.getString()));
	}
}

AuditRange AuditLog::exportRange(qint64 after, qint64 limit)
{
	AuditRange r;
	/* one more than asked: whether the log goes on */
	if (!eachEntry(after + 1, limit > 0 ? limit + 1 : 0,
			[&r, limit](const AuditEntry &e, bool) {
		if (limit > 0 && r.count == limit) {
			r.more = true;
			return false;
		}
		r.lines += jsonLine(e);
		if (!r.count++)
			r.first = e.seq;
		r.last = e.seq;
		return true;
	}) || (r.more && r.last <= after))
		throw outOfOrder();
	r.unanchored = entryCount() -
		lastParams(actionCheckpoint).value("checkpoint_seq").toLongLong();
	return r;
}

QByteArray AuditLog::exportJsonLines(const ServiceContext &ctx,
				qint64 *unsignedEntries,
				AuditSkippedCheckpoint *skipped)
{
	QList<AuditEntry> list = entries();
	qint64 lastCheckpoint = 0;

	if (!list.isEmpty() && list.last().action != actionCheckpoint &&
	    database_model::read_only) {
		/* nothing can be signed on a read-only database (BTD-214) */
		if (skipped) {
			skipped->code = "read_only_database";
			skipped->reason = QObject::tr("The database is "
				"read-only");
		}
	} else if (!list.isEmpty() && list.last().action != actionCheckpoint) {
		try {
			checkpoint(ctx);
			list = entries();
		} catch (serviceError &err) {
			/* Read only, without a new checkpoint, and nothing
			 * written: without a password source (BTD-70), and
			 * for a log no checkpoint may sign, which an auditor
			 * needs exported most (BTD-112). A wrong password or
			 * a database error still fails. */
			static const QStringList readOnly {
				"audit_key_unavailable", "audit_chain_broken",
				"audit_key_missing", "audit_checkpoint_missing",
			};
			if (!readOnly.contains(err.code))
				throw;
			if (skipped) {
				skipped->code = err.code;
				skipped->reason = err.getString();
			}
		}
	}
	/* Counted like unanchored_entries of verify(): the entries after
	 * the checkpoint_seq of the last checkpoint, the checkpoint row
	 * itself included (BTD-110, BTD-134) */
	for (const AuditEntry &e : list)
		if (e.action == actionCheckpoint)
			lastCheckpoint = e.params.value("checkpoint_seq")
						.toLongLong();
	if (unsignedEntries)
		*unsignedEntries = list.size() - lastCheckpoint;
	QByteArray lines;
	for (const AuditEntry &e : list)
		lines += jsonLine(e);
	return lines;
}

void AuditLog::writeBaseline()
{
	XSqlQuery q;
	QList<AuditParams> rows;

	Transaction;
	TransThrow();
	SQL_PREPARE(q, "SELECT caId, serial, date, invaldate, crlNo, reasonBit "
			"FROM revocations" + noIndex() +
			" ORDER BY caId, serial");
	q.exec();
	throwOnError(q);
	while (nextOrThrow(q)) {
		a1time date, invalDate;
		date.fromPlain(q.value(2).toString());
		invalDate.fromPlain(q.value(3).toString());
		AuditParams p = AuditParams::revocation(q.value(0).toLongLong(),
			q.value(1).toString(), q.value(5).toInt(), date, invalDate);
		if (!q.value(4).isNull())
			p.set("crl_number", q.value(4).toLongLong());
		rows << p;
	}
	ServiceContext ctx = ServiceContext::localUser(
				ServiceContext::processChannel);
	/* No checkpoint here: the database may be open without its password.
	 * Whether it was checked is recorded as by append() (BTD-135). */
	bool verified = ctx.passwordVerified();
	for (AuditParams &p : rows) {
		p.set("db_unlock_verified", verified);
		insertEntry(ctx, actionRevocationBaseline, "certificate",
			p.getValues().value("serial").toString(), p);
	}
	insertEntry(ctx, actionInit, "database", QString(),
		AuditParams().set("count", (qint64)rows.size())
			.set("db_unlock_verified", verified));
	if (!TransCommit())
		throwSqlError(DbTransaction::lastFailure(),
			QObject::tr("The audit baseline was not committed"));
}

/* RFC 3339 of a date in the revocations table; empty if undefined */
static QString revocationDate(const QVariant &plain)
{
	a1time t;

	if (plain.isNull() || t.fromPlain(plain.toString()) != 0)
		return QString();
	return t.isUndefined() ? QString() : AuditLog::rfc3339(t);
}

/* The same normalisation for a date taken from an audit entry */
static QString auditDate(const QVariant &rfc)
{
	QDateTime t = QDateTime::fromString(rfc.toString(), Qt::ISODate);
	if (!t.isValid() || t.toSecsSinceEpoch() == 0)
		return QString();
	return AuditLog::rfc3339(t);
}

namespace {
class revocationState
{
  public:
	bool present{};
	QString date{}, invaldate{};
	qint64 reasonBit{}, crlNo{};
	qint64 seq{};
};
}

AuditVerifyResult AuditLog::verify(const AuditVerifyPins &pins)
{
	AuditVerifyResult r = verifyEntries(pins);
	/* outside of the read transaction: an I/O error would end it */
	QStringList findings = IndexCheck::inspect();
	r.indexFindingsTotal = findings.size();
	r.indexFindings = findings.mid(0, 10);
	if (!findings.isEmpty() && r.reason.isEmpty())
		r.reason = "database_index";
	return r;
}

AuditVerifyResult AuditLog::verifyEntries(const AuditVerifyPins &pins)
{
	typedef QPair<qint64, QString> revKey;
	AuditVerifyResult r;
	r.pins = pins;
	ChainCheck chain(1, genesisHash);
	CheckpointCheck checkpoints(r);

	/* What the intact part of the chain says about revocations */
	QMap<revKey, revocationState> state;
	auto replay = [&state](const AuditEntry &e) {
		qint64 ca = e.params.value("ca_id").toLongLong();
		revKey key(ca, e.params.value("serial").toString().toUpper());

		if (e.result != "success")
			return;
		if (e.action == actionRevoke ||
		    e.action == actionRevocationBaseline) {
			revocationState s;
			s.present = true;
			s.date = auditDate(e.params.value("revocation_date"));
			s.invaldate = auditDate(e.params.value("invalidity_date"));
			s.reasonBit = e.params.value("reason_bit").toLongLong();
			/* only a baseline row can already be in a CRL */
			s.crlNo = e.params.value("crl_number").toLongLong();
			s.seq = e.seq;
			state[key] = s;
		} else if (e.action == actionUnrevoke) {
			revocationState s;
			s.seq = e.seq;
			state[key] = s;
		} else if (e.action == actionDelete &&
			   e.objectType == "certificate") {
			/* pki_x509::deleteSqlData() removes the revocation
			 * rows of the deleted certificate as a CA (BTD-35) */
			qint64 deleted = e.objectId.toLongLong();
			for (auto i = state.begin(); i != state.end(); ++i) {
				if (i.key().first == deleted && i->present) {
					*i = revocationState();
					i->seq = e.seq;
				}
			}
		} else if (e.action == actionCrlGenerate) {
			/* db_crl::newCrl(): crlNo=? WHERE crlNo IS NULL */
			qint64 num = e.params.value("crl_number").toLongLong();
			for (auto i = state.begin(); i != state.end(); ++i) {
				if (i.key().first == ca && i->present && !i->crlNo) {
					i->crlNo = num;
					i->seq = e.seq;
				}
			}
		}
	};

	auto check = [&](const AuditEntry &e, bool canonical) {
#ifdef BXC_PKI_TEST_SEAMS
		if (TestSeams::duringAuditEntry)
			TestSeams::duringAuditEntry();
#endif
		r.entries++;
		if (!r.reason.isEmpty())
			return true;
		const qint64 expected = chain.seq;
		r.reason = chain.add(e, canonical);
		if (!r.reason.isEmpty()) {
			r.firstBrokenSeq = r.reason == "missing" ||
				r.reason == "sequence" ? expected : e.seq;
			return true;
		}
		r.verifiedEntries++;
		checkpoints.add(e);
		replay(e);
		return true;
	};
	/* The entries never change, so they are read in parts and without a
	 * transaction, which would keep other processes from committing
	 * (BTD-156) */
	eachEntry(1, 0, check);
#ifdef BXC_PKI_TEST_SEAMS
	if (TestSeams::duringAuditCompute)
		TestSeams::duringAuditCompute();
#endif

	/* What others wrote meanwhile, the keys and the revocations of one
	 * moment: a revocation between two reads was reported as unaudited
	 * (BTD-346). The reading goes on where it ended, there is no query
	 * for the end of the log: an index of a changed file can answer it
	 * with a small number, and the rest was never checked. The result of
	 * eachEntry() is not needed: check() has found the wrong order. */
	QStringList keys;
	/* caId, serial, date, invaldate, crlNo, reasonBit */
	QList<QList<QVariant> > revocations;
	{
		ReadTransaction;
		TransThrow();
		if (r.reason.isEmpty()) {
			/* begin with the last entry that was read: it must
			 * still be there */
			bool again = chain.seq > 1;
			eachEntry(again ? chain.seq - 1 : 1, 0,
				[&](const AuditEntry &e, bool canonical) {
				if (!again)
					return check(e, canonical);
				if (e.seq != chain.seq - 1 || e.hash != chain.prev)
					return false;
				again = false;
				return true;
			});
			if (again) {
				r.reason = "missing";
				r.firstBrokenSeq = chain.seq - 1;
			}
		}
		if (r.reason.isEmpty()) {
			/* Every row of the table must be one of the entries
			 * that were checked: where two parts meet, a changed
			 * file can hide rows that the export shows. This can
			 * only add a reason, and it computes nothing. */
			XSqlQuery all;
			qint64 rows = 0;
			all.setForwardOnly(true);
			SQL_PREPARE(all, "SELECT seq FROM audit_log" +
				noIndex() + " ORDER BY seq");
			all.exec();
			throwOnError(all);
			while (all.next()) {
				/* not toLongLong(): that rounds 700.6 */
				if (all.value(0).toDouble() != ++rows &&
				    !r.firstBrokenSeq)
					r.firstBrokenSeq = rows;
			}
			throwOnError(all);
			if (rows != r.entries && !r.firstBrokenSeq)
				r.firstBrokenSeq = qMin(rows, r.entries) + 1;
			if (r.firstBrokenSeq)
				r.reason = "sequence";
			r.entries = rows;
		}
#ifdef BXC_PKI_TEST_SEAMS
		if (TestSeams::duringAuditVerify)
			TestSeams::duringAuditVerify();
#endif
		XSqlQuery q;
		SQL_PREPARE(q, "SELECT key_id FROM audit_keys" + noIndex());
		q.exec();
		throwOnError(q);
		while (q.next())
			keys << q.value(0).toString();
		throwOnError(q);
		SQL_PREPARE(q, "SELECT caId, serial, date, invaldate, "
			"crlNo, reasonBit FROM revocations" + noIndex());
		q.exec();
		throwOnError(q);
		while (q.next())
			revocations << QList<QVariant> { q.value(0),
				q.value(1), q.value(2), q.value(3),
				q.value(4), q.value(5) };
		throwOnError(q);
		q.finish();
		TransCommitThrow();
	}
	checkpoints.finish(keys);

	QSet<revKey> seen;
	for (const QList<QVariant> &row : revocations) {
		revKey key(row[0].toLongLong(), row[1].toString().toUpper());
		AuditStateMismatch m;
		m.caId = key.first;
		m.serial = key.second;
		/* a row XCA cannot have written is no revocation of the log,
		 * even if it converts to one (BTD-371) */
		bool damaged = IssuerState::damagedRow(row[0], row[1]);
		if (!damaged)
			seen << key;
		if (damaged || !state.contains(key)) {
			/* Neither revoked through the service layer nor in the
			 * baseline of the upgrade: inserted behind XCA's back,
			 * or by a build without audit log */
			r.unauditedRevocations++;
			m.field = "row";
			m.expected = "absent";
			m.actual = "present";
			r.mismatches << m;
			continue;
		}
		const revocationState &s = state[key];
		m.seq = s.seq;
		if (!s.present) {
			m.field = "row";
			m.expected = "absent";
			m.actual = "present";
			r.mismatches << m;
			continue;
		}
		QList<QPair<QString, QPair<QString, QString> > > fields {
			{ "date", { s.date, revocationDate(row[2]) } },
			{ "invaldate", { s.invaldate, revocationDate(row[3]) } },
			{ "crlNo", { QString::number(s.crlNo),
				QString::number(row[4].toLongLong()) } },
			{ "reasonBit", { QString::number(s.reasonBit),
				QString::number(row[5].toLongLong()) } },
		};
		for (const auto &f : fields) {
			if (f.second.first == f.second.second)
				continue;
			m.field = f.first;
			m.expected = f.second.first;
			m.actual = f.second.second;
			r.mismatches << m;
		}
	}
	for (auto i = state.constBegin(); i != state.constEnd(); ++i) {
		if (!i->present || seen.contains(i.key()))
			continue;
		AuditStateMismatch m;
		m.caId = i.key().first;
		m.serial = i.key().second;
		m.seq = i->seq;
		m.field = "row";
		m.expected = "present";
		m.actual = "absent";
		r.mismatches << m;
	}
	/* The trust anchor from outside the database (BTD-101): the first
	 * key of the log must be a pinned one (the chain check above makes
	 * every later key lead from it), and the log must still have the
	 * newest checkpoint an earlier export saw, by its hash, or if only
	 * its number is known one that is not older. A log rewritten from
	 * scratch with a new key, or cut off with its newest checkpoints,
	 * passes the checks above on its own. */
	if (!pins.keys.isEmpty() && (r.auditKeys.isEmpty() ||
			!pins.keys.contains(r.auditKeys.first()))) {
		r.pinsOk = false;
		if (r.reason.isEmpty())
			r.reason = "untrusted_key";
	} else if (pins.minCheckpoint > 0 &&
			r.lastCheckpointSeq < pins.minCheckpoint) {
		r.pinsOk = false;
		if (r.reason.isEmpty())
			r.reason = "checkpoint_truncated";
	} else if (!pins.checkpointHash.isEmpty() &&
			!r.pinnedCheckpointFound) {
		/* cut off or replaced, and grown again since (BTD-351) */
		r.pinsOk = false;
		if (r.reason.isEmpty())
			r.reason = "checkpoint_replaced";
	}
	return r;
}

AuditFailureCapture *AuditFailureCapture::current;

AuditFailureCapture::AuditFailureCapture()
	: outer(current)
{
	current = this;
}

AuditFailureCapture::~AuditFailureCapture()
{
	current = outer;
}

void AuditFailureCapture::record(const ServiceContext &ctx,
		const QString &action, const QString &objectType,
		const QString &objectId, const AuditParams &params,
		const QString &result, const QString &errorCode)
{
	if (current)
		current->captured << entry{ ctx, action, objectType, objectId,
					params, result, errorCode };
}

void AuditFailureCapture::replayFailures()
{
	QList<entry> list;

	list.swap(captured);
	for (const entry &e : list)
		AuditLog::appendFailure(e.ctx, e.action, e.objectType,
				e.objectId, e.params, e.errorCode, e.result);
}

QList<AuditEntry> AuditFailureCapture::replay()
{
	QList<entry> list;
	QList<AuditEntry> written;

	list.swap(captured);
	for (const entry &e : list)
		written << AuditLog::append(e.ctx, e.action, e.objectType,
				e.objectId, e.params, e.result, e.errorCode);
	return written;
}
