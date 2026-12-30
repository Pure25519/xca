/* vi: set sw=4 ts=4:
 *
 * xca-server.json (BTD-154): the configuration of xca-server.
 *
 * Every member is required and explicit (but tls.key_password and
 * limits.connections_per_peer_max), unknown members are refused.
 * A secret is a reference, "env:<variable>" or "file:<path>", never the
 * secret itself; an "op://" reference is resolved at deployment (op
 * inject, op run), not by the server. A refused file gives a ConfigError
 * with the JSON pointer of the member.
 *
 * BTD-313 adds the required tls.client_crl: the CRLs of the client CAs
 * (tls.h, loadClientCrls()).
 *
 * BTD-155 adds auth.denied_per_minute, the optional tls.key_password and
 * the roles (see RoleDef); BTD-314 auth.denied_peers_max and
 * auth.denied_total_per_minute. Role names are those of the bootstrap schema
 * (reader, ra-operator, ca-admin, auditor); the OpenAPI document and
 * roles.json name them reader, ra_operator, ca_admin, auditor (auth.h).
 *
 * BTD-357 adds the optional sections "est" and "http": a section switches its
 * listener on, and every member in it is required but tls.key_password and
 * limits.connections_per_peer_max. All listeners have ports of their own.
 */

#ifndef __XCA_SERVER_CONFIG_H
#define __XCA_SERVER_CONFIG_H

#include <QJsonObject>
#include <QList>
#include <QString>
#include <QStringList>

namespace xcaserver {

/* The schema id of xca-server.json */
extern const char configSchema[];

class ConfigError
{
  public:
	QString pointer;
	QString message;
	QString code;
	ConfigError(const QString &p, const QString &m,
			const QString &c = "invalid_config")
		: pointer(p), message(m), code(c)
	{
	}
	/* "<pointer>: <message>", the detail of the error */
	QString detail() const;
};

class Limits
{
  public:
	qint64 payloadMaxBytes{};
	qint64 headerMaxBytes{};
	qint64 readTimeoutS{};
	qint64 writeTimeoutS{};
	qint64 keepAliveMaxCount{};
	qint64 jobTimeoutS{};
	qint64 queueMax{};
	/* the fixed threads of cpp-httplib and the bound of its accept
	 * queue (BTD-304) */
	qint64 workerThreads{};
	qint64 acceptQueueMax{};
	/* the open connections of one peer address, optional */
	qint64 connectionsPerPeerMax{ 32 };
};

/* A client certificate of a role: its subject and issuer DN, exactly as
 * RFC 4514 strings (the form of x509name::rfc4514(), e.g. "CN=admin,O=BxC";
 * openssl x509 -noout -subject -issuer -nameopt RFC2253 prints them), and
 * optionally the SHA-256 of the certificate (lowercase hex) */
class ClientCertRule
{
  public:
	QString subject{};
	QString issuer{};
	QString sha256{};
};

/* An API key of a role: its id (the actor is apikey:<id>) and the
 * reference of the key, env:<variable> or file:<path> */
class ApiKeyRef
{
  public:
	QString id{};
	QString secret{};
	/* the JSON pointer of the entry, for the errors of the start */
	QString pointer{};
};

/* One entry of "roles", the shape of $defs/role of the bootstrap schema
 * except client_certs (subject and issuer), api_keys (id and secret) and
 * cas, which is required (BTD-312): ["*"] is every CA, else the role
 * applies only to these bootstrap CA ids. */
class RoleDef
{
  public:
	QString name{};
	QList<ClientCertRule> clientCerts{};
	QList<ApiKeyRef> apiKeys{};
	bool allCas{};
	QStringList cas{};
};

/* The optional health listener (BTD-163): plain HTTP, GET /health and
 * GET /ready only; loopback unless allowRemote */
class HealthListener
{
  public:
	bool enabled{};
	QString address{};
	int port{};
	bool allowRemote{};
};

/* The certificate chain and the key of a TLS listener; keyPassword: the
 * password of an encrypted key, a reference or empty */
class TlsFiles
{
  public:
	QString cert{};
	QString key{};
	QString keyPassword{};
};

/* The optional listeners for EST (TLS, any client certificate) and for CMP,
 * CRLs and CA certificates (plain HTTP), BTD-357. tls: of EST only. The job
 * queue of the database (limits.queueMax) is the one of /limits */
class PublicListener
{
  public:
	bool enabled{};
	QString address{};
	int port{};
	TlsFiles tls{};
	Limits limits{};
};

/* metrics (BTD-163), both required: per-certificate values up to
 * certificatesMax certificates, the audit counters cached for
 * auditCacheS seconds */
class MetricsLimits
{
  public:
	qint64 certificatesMax{};
	qint64 auditCacheS{};
};

class Config
{
  public:
	/* the file it was read from, for POST /v1/reload */
	QString file{};
	QString listenAddress{};
	int listenPort{};
	QString databasePath{};
	/* the password source, env: or file: */
	QString databasePassword{};
	TlsFiles tls{};
	QString tlsClientCa{};
	/* PEM file with one CRL per CA of tlsClientCa (BTD-313) */
	QString tlsClientCrl{};
	Limits limits{};
	/* auth.api_keys: X-API-Key besides client certificates */
	bool apiKeys{};
	/* The limits of auth.denied hold for each listener on its own
	 * (BTD-357).
	 * auth.denied_per_minute: single auth.denied entries per peer
	 * address and minute */
	qint64 deniedPerMinute{};
	/* auth.denied_peers_max: peers with a rate-limit window of their
	 * own; the others share one (BTD-314) */
	qint64 deniedPeersMax{};
	/* auth.denied_total_per_minute: single auth.denied entries per
	 * minute over all peers (BTD-314) */
	qint64 deniedTotalPerMinute{};
	QList<RoleDef> roles{};
	PublicListener est{};
	PublicListener http{};
	HealthListener health{};
	MetricsLimits metrics{};
	/* crl.check_interval_s, optional: how often the CRL scheduler looks
	 * at the CAs (BTD-355) */
	qint64 crlCheckIntervalS{ 600 };

	/* the file as it is, for restartRequired() */
	QJsonObject document{};

	/* What of now a reload does not take over: the JSON pointers of the
	 * members that differ from those this process has started with. Not
	 * those of roles and tls, which it applies or refuses; a new
	 * key_password counts with the next changed certificate or key */
	QStringList restartRequired(const Config &now) const;
	/* The connections all listeners may have open; pointer: the member
	 * with the largest part of them */
	qint64 connections(QString *pointer) const;
	/* Reads and checks the file; throws ConfigError */
	static Config load(const QString &file);
	/* Checks what only a real start can: the TLS files are readable;
	 * throws ConfigError */
	void checkFiles() const;
};

}

#endif
