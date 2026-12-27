/* vi: set sw=4 ts=4:
 *
 * Authentication and access rules of xca-server (BTD-155).
 *
 * Identities: a client certificate (actor cert:<SHA-256>) that the TLS
 * handshake verified against tls.client_ca, or, with auth.api_keys true,
 * an API key in the header X-API-Key (actor apikey:<id>; never in the
 * query or the path). A role of xca-server.json grants a certificate whose
 * subject and issuer DN are exactly those of a client_certs entry (and
 * whose SHA-256 is the entry's sha256, if given), and a key whose value is
 * that of an api_keys entry. Several roles of one identity add up; a role
 * grants only for the CAs of its "cas" ("*": every CA; Access).
 *
 * API keys are read at the start (and by POST /v1/reload), must have at
 * least 32 bytes, and only their HMAC-SHA256 under a random key of this
 * process (memory only) is kept; the key is wiped after hashing and
 * compared with CRYPTO_memcmp.
 *
 * Operations: roles.json (server/tools/gen_roles.py from the OpenAPI
 * document) is compiled into the binary. Its paths are those of the
 * document; the server serves them below /v1. Its role names are those of
 * the document (reader, ra_operator, ca_admin, auditor); a role of
 * xca-server.json (reader, ra-operator, ca-admin, auditor) maps to them by
 * replacing '-' with '_' (openapiRole()).
 *
 * CA scope: ca_param of an operation names the CA it acts on:
 *   body:issuer        the member issuer of the JSON body (a Reference: item
 *                      id, name or SHA-256 fingerprint of the CA certificate)
 *   path:id            the item id in the path is the CA certificate
 *   path:id#issuer     the issuer of the certificate with the item id
 * A bootstrap CA id of "cas" is found in the database by the settings row
 * bootstrap_<first 10 hex digits of SHA-256("ca:" + id)> that bxc-pki
 * bootstrap writes, whose member item is the item id of a certificate of the
 * CA; every certificate with its name and key belongs to it (caItems() and
 * caScopeJob() in session.h). An operation without ca_param is granted by
 * a role limited to some CAs only when it reads (GET) and its handler
 * filters what it shows by the CA scope it receives (Access::cas; BTD-311);
 * every other read is refused for such a role (Access::unfiltered), fail-
 * closed. A write without ca_param needs a role for every CA. A role names
 * its CAs explicitly: "cas": ["*"] is every CA (BTD-312).
 *
 * Audit: auth.login once per TLS connection and identity, auth.denied for
 * every refusal, at most auth.denied_per_minute single entries per peer
 * address and minute, then one summary entry rate_limited with the number
 * left out; at most auth.denied_peers_max peers have a window of their own,
 * the others share the window of the peer "*"; at most
 * auth.denied_total_per_minute single entries over all peers, then one
 * summary entry rate_limited_total of the peer "*", which also counts the
 * refusals the job queue had no place for (AuthAudit, DeniedLimit). Every
 * listener has these limits for itself (BTD-357), so that noise on EST or HTTP
 * does not hide a refusal on REST; the entries that wait in the job queue are
 * limited together. Each entry and summary names its listener.
 */

#ifndef __XCA_SERVER_AUTH_H
#define __XCA_SERVER_AUTH_H

#include <algorithm>
#include <array>
#include <atomic>
#include <memory>
#include <mutex>
#include <string>

#include <QByteArray>
#include <QJsonArray>
#include <QList>
#include <QMap>
#include <QString>
#include <QStringList>
#include <QVariantMap>

#include "config.h"
#include "denied_limit.h"
#include "listener.h"

namespace xcaserver {

class DbWorker;
class JobResult;

/* server/roles.json, compiled in (server/CMakeLists.txt) */
extern const char rolesJson[];

/* The OpenAPI name of a role of xca-server.json */
QString openapiRole(const QString &configRole);

class Operation
{
  public:
	QString id{};
	QString method{};
	/* as in the OpenAPI document, without /v1 */
	QString path{};
	QStringList roles{};
	/* empty: the operation names no CA */
	QString caParam{};
	QStringList segments{};
	int literals{};

	/* The cpp-httplib pattern: /v1 and the path with :name */
	std::string pattern() const;
};

class OperationTable
{
	QList<Operation> ops{};
	QMap<QString, QStringList> pathParams{};

  public:
	/* Parses roles.json; false and the reason in error */
	bool parse(const QByteArray &json, QString *error);
	/* The operation for method (GET for HEAD) and path (without /v1)
	 * with its path parameters, or nullptr; allow then lists the
	 * methods the path has (empty: unknown path) */
	const Operation *match(const QString &method, const QString &path,
			QMap<QString, QString> *params,
			QStringList *allow) const;
	const QList<Operation> &operations() const
	{
		return ops;
	}
};

/* What one role entry grants: an OpenAPI role, for all CAs or some */
class Grant
{
  public:
	QString role{};
	bool allCas{};
	QStringList cas{};
};

class Identity
{
  public:
	enum kind { none, cert, apiKey };
	enum kind kind{ none };
	QString actor{};
	/* RFC 4514, of a certificate */
	QString subject{};
	QString issuer{};
	QString keyId{};
	QList<Grant> grants{};
};

/* The roles of xca-server.json, with the API keys as HMACs */
class RoleTable
{
	class CertEntry
	{
	  public:
		ClientCertRule rule{};
		Grant grant{};
	};
	class KeyEntry
	{
	  public:
		QString id{};
		QByteArray mac{};
		Grant grant{};
	};
	QList<CertEntry> certs{};
	QList<KeyEntry> keys{};
	/* role name -> what its entries grant, to compare a reload */
	QMap<QString, QStringList> signatures{};

  public:
	/* Reads the API keys of config (each at least 32 bytes); throws
	 * ConfigError with the pointer of the key. Calls lib/ (the secret
	 * sources): at the start or on the DB worker only. */
	static std::shared_ptr<const RoleTable> build(const Config &config);
	QList<Grant> certGrants(const QString &subject, const QString &issuer,
			const QString &sha256) const;
	/* The id and the grants of the key presented; false for an unknown
	 * key. Every entry is compared, in constant time each. */
	bool keyGrants(const std::string &presented, QString *id,
			QList<Grant> *grants) const;
	/* The roles added, updated and retired since before, as entries
	 * {kind: role, id: <name>, change} */
	QJsonArray changes(const RoleTable &before) const;
	/* Wipes the HMAC key of this process (at the end of main) */
	static void wipeProcessKey();
};

/* The current roles; POST /v1/reload replaces them */
class RoleHolder
{
	mutable std::mutex mutex{};
	std::shared_ptr<const RoleTable> table{};

  public:
	explicit RoleHolder(std::shared_ptr<const RoleTable> t)
		: table(std::move(t))
	{
	}
	std::shared_ptr<const RoleTable> get() const
	{
		std::lock_guard<std::mutex> lock(mutex);
		return table;
	}
	void set(std::shared_ptr<const RoleTable> t)
	{
		std::lock_guard<std::mutex> lock(mutex);
		table = std::move(t);
	}
};

/* The role check of an operation */
class Access
{
  public:
	/* unfiltered: a read without a CA in the request, for an identity
	 * limited to some CAs, whose handler does not filter by CA */
	enum result { allow, forbidden, checkCa, unfiltered };
	enum result result{ forbidden };
	/* the CA scope the handler gets: every CA */
	bool allCas{};
	/* else the bootstrap CA ids the identity may act on (checkCa) or see
	 * (allow of a read) */
	QStringList cas{};
};
/* The role check of op for identity; filtersByCa: the handler of op shows
 * only the objects of the CA scope it gets */
Access authorize(const Identity &identity, const Operation &op,
		bool filtersByCa);

/* One refusal for auth.denied */
class DeniedEvent
{
  public:
	/* no default: it decides whose limit the refusal uses up */
	explicit DeniedEvent(Listener l) : listener(l) { }

	Listener listener;
	/* empty: the channel default (the server's user) */
	QString actor{};
	/* tls_handshake_failed, unauthenticated or forbidden */
	QString errorCode{};
	QString objectType{};
	QString objectId{};
	/* peer_address is required */
	QVariantMap params{};
};

/* auth.login and auth.denied, the latter rate-limited (DeniedLimit) */
class AuthAudit
{
	DbWorker &worker;
	const qint64 timeoutS;
	std::mutex mutex{};
	class Due
	{
	  public:
		Listener listener;
		DeniedLimit::Summary summary;
	};
	/* by Listener */
	std::array<DeniedLimit, 3> limits;
	/* entries that nobody waits for: at most queuedMax of them are in
	 * the job queue, so that those of clients that have proved nothing
	 * leave it to the requests (a quarter of queue_max, at least one).
	 * What finds no place is only counted, without its peer */
	const int queuedMax;
	std::shared_ptr<std::atomic<int>> queued{
				std::make_shared<std::atomic<int>>(0) };
	/* summaries the next tick() writes, and how many are in the queue */
	QList<Due> due{};
	std::shared_ptr<std::atomic<int>> queuedSummaries{
				std::make_shared<std::atomic<int>>(0) };

	/* wait false: only queues the entry (done), unless the queue is
	 * full. summary (never waits): its refusals are recorded nowhere
	 * else, so it goes into a full queue, too, and takes no place of
	 * queuedMax. A stop still writes a queued entry. A lost or late entry
	 * is reported on stderr, but not a refusal the queue has no place
	 * for: denied() counts it. The one place that bounds the values of
	 * auth.login and auth.denied (AuditParams::bounded()). */
	JobResult write(const QString &actor, const QString &action,
		const QString &objectType, const QString &objectId,
		const QVariantMap &values, const QString &result,
		const QString &errorCode, bool wait = true,
		bool summary = false);
	DeniedLimit &limitOf(Listener l)
	{
		return limits[size_t(l)];
	}
	/* the mutex is held */
	void add(Listener l, const QList<DeniedLimit::Summary> &ended);
	/* Queues them */
	void summaries(const QList<Due> &ended);
	static DeniedLimit limitFrom(const Config &config)
	{
		return DeniedLimit(config.deniedPerMinute, config.deniedPeersMax,
				config.deniedTotalPerMinute);
	}

  public:
	AuthAudit(DbWorker &w, const Config &config)
		: worker(w), timeoutS(config.limits.jobTimeoutS),
		  limits{ { limitFrom(config), limitFrom(config),
				limitFrom(config) } },
		  queuedMax(int(std::max<qint64>(1,
				config.limits.queueMax / 4)))
	{
	}
	/* auth.login; done once it is written */
	JobResult login(const Identity &identity, const QString &peer);
	/* auth.denied, or counted for the summary of its peer and minute;
	 * wait false where nothing may wait for the entry: a refused
	 * handshake, /v1/health, a client without any identity, a read
	 * hidden by the CA scope. Too many of them at once are counted for
	 * the summary, too */
	void denied(const DeniedEvent &e, bool wait = true);
	/* Queues the summaries of the minutes that ended before now, unless
	 * those of an earlier call are still in the queue; never waits */
	void tick(DeniedLimit::Clock::time_point now =
			DeniedLimit::Clock::now());
	/* Writes the summaries of all minutes and waits at most the job
	 * timeout for the queued entries (at the stop) */
	void flush();
};

}

#endif
