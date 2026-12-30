/* vi: set sw=4 ts=4:
 *
 * xca-server.json (BTD-154, BTD-155), see config.h.
 */

#include "config.h"

/* set for the whole target in server/CMakeLists.txt, so that every
 * translation unit sees the same value in httplib.h */
#ifndef CPPHTTPLIB_HEADER_MAX_LENGTH
#error "CPPHTTPLIB_HEADER_MAX_LENGTH is not set"
#endif

#include <cmath>
#include <limits>

#include <QFile>
#include <QJsonArray>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QJsonValue>
#include <QMap>
#include <QObject>
#include <QRegularExpression>
#include <QStringList>

namespace xcaserver {

const char configSchema[] = "urn:bxc-pki:schema:xca-server:v1";

QString ConfigError::detail() const
{
	return pointer.isEmpty() ? message : pointer + ": " + message;
}

namespace {

QString tr(const char *s)
{
	return QObject::tr(s);
}

/* v as an object at p with the members names and optionally optional */
QJsonObject members(const QJsonValue &v, const QString &p,
		const QStringList &names, const QStringList &optional = {})
{
	if (!v.isObject())
		throw ConfigError(p, tr("must be an object"));
	QJsonObject o = v.toObject();
	for (const QString &key : o.keys())
		if (!names.contains(key) && !optional.contains(key))
			throw ConfigError(p + "/" + key,
				tr("unknown member"));
	for (const QString &key : names)
		if (!o.contains(key))
			throw ConfigError(p + "/" + key,
				tr("required member is missing"));
	return o;
}

/* The object at pointer with exactly the members names (and optionally
 * optional) */
QJsonObject object(const QJsonObject &parent, const QString &name,
		const QString &pointer, const QStringList &names,
		const QStringList &optional = {})
{
	QString p = pointer + "/" + name;
	if (!parent.contains(name))
		throw ConfigError(p, tr("required member is missing"));
	return members(parent.value(name), p, names, optional);
}

/* The array at pointer/name */
QJsonArray array(const QJsonObject &o, const QString &name,
		const QString &pointer)
{
	QJsonValue v = o.value(name);
	if (!v.isArray())
		throw ConfigError(pointer + "/" + name, tr("must be an array"));
	return v.toArray();
}

QString string(const QJsonObject &o, const QString &name,
		const QString &pointer)
{
	QJsonValue v = o.value(name);
	if (!v.isString() || v.toString().isEmpty())
		throw ConfigError(pointer + "/" + name,
			tr("must be a non-empty string"));
	return v.toString();
}

qint64 integer(const QJsonObject &o, const QString &name,
		const QString &pointer, qint64 min, qint64 max)
{
	QString p = pointer + "/" + name;
	QJsonValue v = o.value(name);
	if (!v.isDouble())
		throw ConfigError(p, tr("must be an integer"));
	double d = v.toDouble();
	if (std::floor(d) != d)
		throw ConfigError(p, tr("must be an integer"));
	if (d < double(min) || d > double(max))
		throw ConfigError(p, QObject::tr("must be between %1 and %2")
				.arg(min).arg(max));
	return qint64(d);
}

/* env:<variable> or file:<path>; never the secret itself */
QString secretReference(const QJsonObject &o, const QString &name,
		const QString &pointer)
{
	QString p = pointer + "/" + name;
	QJsonValue v = o.value(name);
	if (!v.isString())
		throw ConfigError(p, tr("must be a secret reference "
			"(env:<variable> or file:<path>)"));
	QString s = v.toString();
	if (s.startsWith("op://"))
		throw ConfigError(p, tr("an op:// reference is not resolved "
			"by the server; resolve it at deployment (op inject or "
			"op run) into env:<variable> or file:<path>"));
	if ((s.startsWith("env:") && s.size() > 4) ||
	    (s.startsWith("file:") && s.size() > 5))
		return s;
	/* the value is not repeated: it may be the secret */
	throw ConfigError(p, tr("a literal secret is not accepted; give a "
		"reference: env:<variable> or file:<path>"));
}

/* The role names of xca-server.json, those of the bootstrap schema */
const QStringList roleNames { "reader", "ra-operator", "ca-admin",
				"auditor" };

/* A bootstrap id ($defs/id of the bootstrap schema) */
const QRegularExpression caIdPattern("^[a-z0-9][a-z0-9-]{0,62}$");
/* An API key id: the actor apikey:<id> */
const QRegularExpression keyIdPattern("^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$");
const QRegularExpression sha256Pattern("^[0-9a-f]{64}$");

ClientCertRule clientCert(const QJsonValue &v, const QString &p)
{
	QJsonObject o = members(v, p, { "subject", "issuer" }, { "sha256" });
	ClientCertRule c;
	c.subject = string(o, "subject", p);
	c.issuer = string(o, "issuer", p);
	if (o.contains("sha256")) {
		c.sha256 = string(o, "sha256", p).remove(':').toLower();
		if (!sha256Pattern.match(c.sha256).hasMatch())
			throw ConfigError(p + "/sha256", tr("must be the "
				"SHA-256 of the certificate: 64 hex digits"));
	}
	return c;
}

ApiKeyRef apiKey(const QJsonValue &v, const QString &p)
{
	QJsonObject k = members(v, p, { "id", "secret" });
	ApiKeyRef key;
	key.pointer = p;
	key.id = k.value("id").toString();
	if (!k.value("id").isString() || !keyIdPattern.match(key.id).hasMatch())
		throw ConfigError(p + "/id", tr("must be a key id of 1 to 64 "
			"letters, digits, dots, underscores or hyphens"));
	key.secret = secretReference(k, "secret", p);
	return key;
}

RoleDef role(const QJsonValue &v, const QString &p, bool apiKeys)
{
	QJsonObject o = members(v, p, { "name", "cas" },
			{ "client_certs", "api_keys" });
	RoleDef r;
	r.name = o.value("name").toString();
	if (!o.value("name").isString() || !roleNames.contains(r.name))
		throw ConfigError(p + "/name", QObject::tr("must be one of "
			"%1").arg(roleNames.join(", ")));
	if (o.contains("client_certs")) {
		QJsonArray certs = array(o, "client_certs", p);
		for (int i = 0; i < certs.size(); i++)
			r.clientCerts << clientCert(certs[i], QString(
				"%1/client_certs/%2").arg(p).arg(i));
	}
	if (o.contains("api_keys")) {
		QJsonArray keys = array(o, "api_keys", p);
		if (!keys.isEmpty() && !apiKeys)
			throw ConfigError(p + "/api_keys", tr("API keys are "
				"off (/auth/api_keys is false)"));
		for (int i = 0; i < keys.size(); i++)
			r.apiKeys << apiKey(keys[i], QString(
				"%1/api_keys/%2").arg(p).arg(i));
	}
	/* required and explicit (BTD-312): ["*"] alone is every CA */
	QJsonArray cas = array(o, "cas", p);
	if (cas.isEmpty() || (cas.contains(QJsonValue("*")) && cas.size() > 1))
		throw ConfigError(p + "/cas", tr("must be [\"*\"] for every "
			"CA or a list of CA ids of the bootstrap file"));
	r.allCas = cas.first() == QJsonValue("*");
	for (int i = 0; i < cas.size() && !r.allCas; i++) {
		QString id = cas[i].toString();
		if (!cas[i].isString() || !caIdPattern.match(id).hasMatch())
			throw ConfigError(QString("%1/cas/%2").arg(p).arg(i),
				tr("must be a CA id of the bootstrap file"));
		r.cas << id;
	}
	return r;
}

/* The certificate and key at pointer (the object tls) */
TlsFiles tlsFiles(const QJsonObject &tls, const QString &pointer)
{
	TlsFiles f;
	f.cert = string(tls, "cert", pointer);
	f.key = string(tls, "key", pointer);
	if (tls.contains("key_password"))
		f.keyPassword = secretReference(tls, "key_password", pointer);
	return f;
}

/* The limits of one listener, the object limits at pointer */
Limits listenerLimits(const QJsonObject &parent, const QString &parentPointer,
		const QStringList &more = {})
{
	const QString p = parentPointer + "/limits";
	QJsonObject limits = object(parent, "limits", parentPointer,
		QStringList{ "payload_max_bytes", "header_max_bytes",
		"read_timeout_s", "write_timeout_s", "keep_alive_max_count",
		"job_timeout_s", "worker_threads", "accept_queue_max" } + more,
		{ "connections_per_peer_max" });
	const qint64 max = std::numeric_limits<int>::max();
	Limits l;
	l.payloadMaxBytes = integer(limits, "payload_max_bytes",
					p, 1, max);
	/* at most the line limit cpp-httplib is built with: a longer
	 * single line fails in the parser with 400 before the 431 check
	 * (BTD-319) */
	l.headerMaxBytes = integer(limits, "header_max_bytes",
					p, 1, CPPHTTPLIB_HEADER_MAX_LENGTH);
	/* the total time of the TLS handshake and of one request (line,
	 * headers, body), and of one response; a peer that stays silent or
	 * sends a byte at a time is closed then (connections.h, BTD-304).
	 * It holds a worker only while it sends a request, at most this
	 * long */
	l.readTimeoutS = integer(limits, "read_timeout_s",
					p, 1, 300);
	l.writeTimeoutS = integer(limits, "write_timeout_s",
					p, 1, 300);
	l.keepAliveMaxCount = integer(limits, "keep_alive_max_count",
					p, 1, max);
	l.jobTimeoutS = integer(limits, "job_timeout_s",
					p, 1, 86400);
	/* the worker threads, the connections open beside them and the
	 * share of one peer (BTD-304). worker_threads and accept_queue_max
	 * are required (8 and 64 are good values), connections_per_peer_max
	 * is 32 if left out; behind a reverse proxy, where every client has
	 * the proxy's address, set it to worker_threads + accept_queue_max.
	 * All clients of one IPv6 subnet (/64) share it too. Requests
	 * have worker_threads - 1 of the threads, those of one client half
	 * of worker_threads; the others wait in the queue (connections.h).
	 * A client is a certificate; those with only an API key are one
	 * client per address, behind a reverse proxy all together */
	l.workerThreads = integer(limits, "worker_threads", p,
					1, 64);
	l.acceptQueueMax = integer(limits, "accept_queue_max",
					p, 1, 1024);
	if (limits.contains("connections_per_peer_max"))
		l.connectionsPerPeerMax = integer(limits,
			"connections_per_peer_max", p, 1, 1088);
	return l;
}

/* The section of an optional listener (BTD-357) */
PublicListener publicListener(const QJsonObject &root, const QString &name,
		bool tls)
{
	PublicListener l;
	if (!root.contains(name))
		return l;
	const QString p = "/" + name;
	QStringList names{ "address", "port", "limits" };
	if (tls)
		names << "tls";
	QJsonObject o = object(root, name, "", names);
	l.enabled = true;
	l.address = string(o, "address", p);
	l.port = int(integer(o, "port", p, 1, 65535));
	if (tls)
		l.tls = tlsFiles(object(o, "tls", p, { "cert", "key" },
				{ "key_password" }), p + "/tls");
	l.limits = listenerLimits(o, p);
	return l;
}

/* The optional health listener (BTD-163): loopback unless allow_remote is
 * true */
HealthListener healthListener(const QJsonObject &root)
{
	QJsonObject o = object(root, "health", "", { "address", "port" },
				{ "allow_remote" });
	HealthListener h;
	h.enabled = true;
	h.address = string(o, "address", "/health");
	h.port = int(integer(o, "port", "/health", 1, 65535));
	if (o.contains("allow_remote")) {
		if (!o.value("allow_remote").isBool())
			throw ConfigError("/health/allow_remote",
				tr("must be a boolean"));
		h.allowRemote = o.value("allow_remote").toBool();
	}
	/* 127.0.0.0/8, ::1 and localhost; no Qt Network in the server */
	static const QRegularExpression v4loop(
		"^127\\.(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])(\\."
		"(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])){2}$");
	bool loopback = h.address == "localhost" || h.address == "::1" ||
			v4loop.match(h.address).hasMatch();
	if (!loopback && !h.allowRemote)
		throw ConfigError("/health/address", tr("must be a loopback "
			"address (127.0.0.1, ::1) unless allow_remote is true: "
			"the listener has no TLS and no authentication"));
	return h;
}

/* The roles; one key id names one secret */
QList<RoleDef> parseRoles(const QJsonObject &root, bool apiKeys)
{
	QList<RoleDef> list;
	QJsonArray a = array(root, "roles", "");
	QMap<QString, QString> keySecrets;
	for (int i = 0; i < a.size(); i++) {
		RoleDef r = role(a[i], QString("/roles/%1").arg(i), apiKeys);
		for (const ApiKeyRef &k : r.apiKeys) {
			if (keySecrets.contains(k.id) &&
			    keySecrets[k.id] != k.secret)
				throw ConfigError(k.pointer + "/id", QObject::tr(
					"the key id '%1' was given with another "
					"secret before").arg(k.id));
			keySecrets[k.id] = k.secret;
		}
		list << r;
	}
	return list;
}

}

Config Config::load(const QString &file)
{
	QFile f(file);
	if (!f.open(QIODevice::ReadOnly))
		throw ConfigError(QString(), QObject::tr(
			"cannot read the configuration file '%1': %2")
			.arg(file).arg(f.errorString()));
	QJsonParseError err;
	QJsonDocument doc = QJsonDocument::fromJson(f.readAll(), &err);
	if (err.error != QJsonParseError::NoError)
		throw ConfigError(QString(), QObject::tr(
			"'%1' is not JSON: %2 at offset %3")
			.arg(file).arg(err.errorString()).arg(err.offset));
	if (!doc.isObject())
		throw ConfigError(QString(), QObject::tr(
			"'%1' is not a JSON object").arg(file));
	QJsonObject root = doc.object();
	const QStringList top { "schema", "listen", "database", "tls",
				"limits", "auth", "metrics", "roles" };
	const QStringList optional { "est", "http", "health", "crl" };
	for (const QString &key : root.keys())
		if (!top.contains(key) && !optional.contains(key))
			throw ConfigError("/" + key, tr("unknown member"));
	for (const QString &key : top)
		if (!root.contains(key))
			throw ConfigError("/" + key,
				tr("required member is missing"));
	if (root.value("schema").toString() != configSchema)
		throw ConfigError("/schema", QObject::tr("must be %1")
				.arg(configSchema));

	Config c;
	c.file = file;
	c.document = root;
	QJsonObject listen = object(root, "listen", "", { "address", "port" });
	c.listenAddress = string(listen, "address", "/listen");
	c.listenPort = int(integer(listen, "port", "/listen", 1, 65535));

	QJsonObject db = object(root, "database", "", { "path", "password" });
	c.databasePath = string(db, "path", "/database");
	c.databasePassword = secretReference(db, "password", "/database");

	QJsonObject tls = object(root, "tls", "",
				{ "cert", "key", "client_ca", "client_crl" },
				{ "key_password" });
	c.tls = tlsFiles(tls, "/tls");
	c.tlsClientCa = string(tls, "client_ca", "/tls");
	c.tlsClientCrl = string(tls, "client_crl", "/tls");

	/* the job queue of the database, which all listeners share */
	c.limits = listenerLimits(root, "", { "queue_max" });
	c.limits.queueMax = integer(root["limits"].toObject(), "queue_max",
			"/limits", 1, std::numeric_limits<int>::max());

	QJsonObject auth = object(root, "auth", "",
				{ "api_keys", "denied_per_minute",
				  "denied_peers_max",
				  "denied_total_per_minute" });
	QJsonValue apiKeys = auth.value("api_keys");
	if (!apiKeys.isBool())
		throw ConfigError("/auth/api_keys", tr("must be a boolean"));
	c.apiKeys = apiKeys.toBool();
	c.deniedPerMinute = integer(auth, "denied_per_minute", "/auth",
					1, 1000000);
	c.deniedPeersMax = integer(auth, "denied_peers_max", "/auth",
					1, 1000000);
	c.deniedTotalPerMinute = integer(auth, "denied_total_per_minute",
					"/auth", 1, 1000000);
	c.roles = parseRoles(root, c.apiKeys);

	/* BTD-163: explicit limits of the metrics (condition 5) */
	QJsonObject metrics = object(root, "metrics", "",
				{ "certificates_max", "audit_cache_s" });
	c.metrics.certificatesMax = integer(metrics, "certificates_max",
					"/metrics", 0, 1000000);
	c.metrics.auditCacheS = integer(metrics, "audit_cache_s", "/metrics",
					0, 3600);
	c.est = publicListener(root, "est", true);
	c.http = publicListener(root, "http", false);
	if (root.contains("health"))
		c.health = healthListener(root);
	QMap<int, QString> ports{ { c.listenPort, "/listen/port" } };
	for (const auto &l : { qMakePair(QString("/est/port"), c.est.port),
			       qMakePair(QString("/http/port"), c.http.port),
			       qMakePair(QString("/health/port"), c.health.port) }) {
		/* 0: this listener is off */
		if (l.second && ports.contains(l.second))
			throw ConfigError(l.first, QObject::tr("must differ "
				"from %1").arg(ports[l.second]));
		ports[l.second] = l.first;
	}
	if (root.contains("crl")) {
		QJsonObject crl = object(root, "crl", "",
				{ "check_interval_s" });
		c.crlCheckIntervalS = integer(crl, "check_interval_s", "/crl",
					10, 3600);
	}
	return c;
}

static void differences(const QJsonValue &a, const QJsonValue &b,
		const QString &pointer, QStringList *list)
{
	static const QStringList reloaded{ "/schema", "/roles", "/tls",
						"/est/tls" };
	if (a == b || reloaded.contains(pointer))
		return;
	if (!a.isObject() || !b.isObject()) {
		*list << pointer;
		return;
	}
	QStringList names = a.toObject().keys() + b.toObject().keys();
	names.removeDuplicates();
	names.sort();
	for (const QString &name : names)
		differences(a[name], b[name], pointer + "/" + name, list);
}

QStringList Config::restartRequired(const Config &now) const
{
	QStringList list;
	differences(document, now.document, QString(), &list);
	return list;
}

qint64 Config::connections(QString *pointer) const
{
	qint64 sum = 0, most = 0;
	/* those of a listener that is off are 0 */
	for (const auto &l : { qMakePair(QString(), limits),
			       qMakePair(QString("/est"), est.limits),
			       qMakePair(QString("/http"), http.limits) }) {
		qint64 n = l.second.workerThreads + l.second.acceptQueueMax;
		sum += n;
		if (n > most)
			*pointer = l.first + "/limits/accept_queue_max";
		most = qMax(most, n);
	}
	return sum;
}

void Config::checkFiles() const
{
	const QList<QPair<QString, QString>> files {
		{ "/tls/cert", tls.cert }, { "/tls/key", tls.key },
		{ "/tls/client_ca", tlsClientCa },
		{ "/tls/client_crl", tlsClientCrl } };
	for (const auto &f : files) {
		QFileInfo fi(f.second);
		if (!fi.isFile() || !fi.isReadable())
			throw ConfigError(f.first, QObject::tr(
				"'%1' is not a readable file").arg(f.second));
	}
}

}
