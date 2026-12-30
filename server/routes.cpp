/* vi: set sw=4 ts=4:
 *
 * The HTTP side of xca-server (BTD-154, BTD-155), see routes.h.
 */

#include <atomic>
#include <chrono>
#include <cstdio>
#include <exception>
#include <functional>
#include <memory>

#include <openssl/crypto.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMap>
#include <QString>

#include "lib/audit.h"
#include "lib/exception.h"
#include "lib/inventory_filter.h"
#include "lib/json_report.h"

#include "auth.h"
#include "connections.h"
#include "read.h"
#include "server_certificate.h"
#include "config.h"
#include "enrollment_start.h"
#include "metrics.h"
#include "session.h"
#include "tls.h"
#include "worker.h"
/* last: sys/param.h of the header redefines MIN of lib/base.h, which
 * is quiet only in this order (system header) */
#include "routes.h"

namespace xcaserver {

namespace {

const char problemType[] = "application/problem+json";

/* The error document of the CLI (code, title, detail, type) plus the
 * HTTP status: one form for both (bxc-pki schemas/error.schema.json) */
void problem(httplib::Response &res, int status, const QString &code,
		const QString &detail,
		const QJsonObject &members = QJsonObject())
{
	QJsonObject p = JsonReport::error(code, detail);
	for (auto it = members.begin(); it != members.end(); ++it)
		p[it.key()] = it.value();
	p["status"] = status;
	res.status = status;
	res.set_content(QJsonDocument(p).toJson(QJsonDocument::Compact)
			.toStdString(), problemType);
}

void json(httplib::Response &res, const QJsonObject &o)
{
	res.status = 200;
	res.set_content(QJsonDocument(o).toJson(QJsonDocument::Compact)
			.toStdString(), "application/json");
}

void jsonArray(httplib::Response &res, const QJsonArray &a)
{
	res.status = 200;
	res.set_content(QJsonDocument(a).toJson(QJsonDocument::Compact)
			.toStdString(), "application/json");
}

/* The code of a status the library itself answers with */
QString statusCode(int status)
{
	switch (status) {
	case 400: return "bad_request";
	case 404: return "not_found";
	case 405: return "method_not_allowed";
	case 408: return "request_timeout";
	case 413: return "payload_too_large";
	case 414: return "uri_too_long";
	case 415: return "unsupported_media_type";
	case 416: return "range_not_satisfiable";
	case 431: return "header_too_large";
	case 500: return "internal_error";
	case 501: return "not_implemented";
	case 503: return "service_unavailable";
	}
	return QString("http_%1").arg(status);
}

/* The HTTP status of an error code of a job */
int jobStatus(const QString &code)
{
	if (code == "missing_password" || code == "password_rejected" ||
	    code == "no_database")
		return 503;
	/* the read resources (BTD-156): an object or document that does
	 * not exist, or is outside the CA scope, and a bad value */
	if (code == "unknown_reference" || code == "wrong_object_type" ||
	    code == "document_not_found")
		return 404;
	if (code == "invalid_value")
		return 400;
	/* the inventory filters and saved queries (BTD-162) */
	if (code == "invalid_filter" || code == "invalid_query_name")
		return 400;
	if (code == "unknown_query")
		return 404;
	if (code == "query_exists")
		return 409;
	return 500;
}

/* A job's result as the answer; a timeout or a full queue is 503 */
void answer(httplib::Response &res, const JobResult &r)
{
	switch (r.state) {
	case JobResult::done:
		json(res, r.body);
		return;
	case JobResult::failed:
		problem(res, jobStatus(r.code), r.code, r.detail);
		return;
	case JobResult::queueFull:
		res.set_header("Retry-After", "1");
		problem(res, 503, "queue_full", QObject::tr("The job queue "
			"of the database is full; try again later"));
		return;
	case JobResult::timedOut:
		res.set_header("Retry-After", "1");
		problem(res, 503, "job_timeout", QObject::tr("The job did "
			"not finish within the job timeout; if it had "
			"started, it still finishes on the server"));
		return;
	case JobResult::stopping:
		problem(res, 503, "server_stopping",
			QObject::tr("The server is stopping"));
		return;
	}
}

class Context
{
  public:
	DbWorker &worker;
	const ReloadTargets &targets;
	const OperationTable &operations;
	const Config &config;
	RoleHolder &roles;
	AuthAudit &audit;
	Metrics &metrics;
	qint64 timeout;
	/* a verification of the whole log is queued or running */
	std::shared_ptr<std::atomic<bool>> verifying{
				std::make_shared<std::atomic<bool>>(false) };
};

/* What a request was authorized with. A reload that was queued before its
 * job makes that old: the job does not run then, and handle() authorizes the
 * request again. */
class Authorized
{
  public:
	std::shared_ptr<const RoleTable> roles;
	std::shared_ptr<const ClientCrls> crls;
	bool old{};

	explicit Authorized(const Context &ctx)
		: roles(ctx.roles.get()), crls(clientCrls())
	{
	}
};
const char authorizationOld[] = "authorization_old";

/* A job on the worker that is worth nothing without its answer: a read, or a
 * write that must not start after its caller got a 503 */
JobResult readFor(Context &ctx, Authorized &authorized,
		std::function<QJsonObject()> job,
		std::shared_ptr<std::atomic<bool>> givenUp =
				std::make_shared<std::atomic<bool>>(false))
{
	RoleHolder *holder = &ctx.roles;
	JobResult r = ctx.worker.read([job = std::move(job), holder,
			roles = authorized.roles, crls = authorized.crls]() {
		if (holder->get() != roles || clientCrls() != crls)
			throw serviceError(authorizationOld, QObject::tr(
				"The configuration was reloaded"));
		return job();
	}, ctx.timeout, givenUp);
	if (r.state == JobResult::failed && r.code == authorizationOld)
		authorized.old = true;
	return r;
}

/* What the pre-routing handler found out for the route handler of the
 * same request, on the same thread */
class Current
{
  public:
	const httplib::Request *req{};
	const Operation *op{};
	QMap<QString, QString> params{};
};
thread_local Current current;

const SSL *sslOf(const httplib::Request &req)
{
	return static_cast<const SSL *>(req.ssl);
}

QString peerOf(const httplib::Request &req)
{
	return QString::fromStdString(req.remote_addr);
}

DeniedEvent deniedEvent(const httplib::Request &req, const QString &code,
		const Identity &id, const Operation *op, const QString &reason,
		const QVariantMap &extra)
{
	DeniedEvent e(Listener::rest);
	e.actor = id.actor;
	e.errorCode = code;
	e.objectType = op ? "operation" : "connection";
	e.objectId = op ? op->id : QString();
	e.params = extra;
	e.params["peer_address"] = peerOf(req);
	e.params["reason"] = reason;
	if (op)
		e.params["operation_id"] = op->id;
	if (id.kind == Identity::cert) {
		e.params["subject"] = id.subject;
		e.params["issuer"] = id.issuer;
	} else if (id.kind == Identity::apiKey) {
		e.params["api_key_id"] = id.keyId;
	}
	return e;
}

/* auth.denied for the request, then the problem. The answer waits for the
 * entry, but not that of /v1/health, which has no share of the workers
 * (connections.h), nor that of a client that has proved nothing: it would
 * hold a worker and its connection. */
void deny(Context &ctx, const httplib::Request &req, httplib::Response &res,
		int status, const QString &code, const QString &detail,
		const Identity &id, const Operation *op, const QString &reason,
		const QVariantMap &extra = QVariantMap())
{
	ctx.audit.denied(deniedEvent(req, code, id, op, reason, extra),
			req.path != "/v1/health" && id.kind != Identity::none);
	problem(res, status, code, detail);
}

/* 401, for a certificate that no longer passes with the end of the
 * connection: a new handshake would be refused */
void denyUnauthenticated(Context &ctx, const httplib::Request &req,
		httplib::Response &res, const Identity &id,
		const Operation *op, const QString &reason)
{
	deny(ctx, req, res, 401, "unauthenticated", QObject::tr(
		"No valid client certificate or API key (header X-API-Key)"),
		id, op, reason);
	if (id.kind == Identity::cert)
		res.set_header("Connection", "close");
}

/* The identity of the request, or false with the reason */
bool authenticate(Context &ctx, const httplib::Request &req, Identity *id,
		QString *reason)
{
	/* the handshake may be long ago: the certificate has to pass now, with
	 * the CRLs in use, also beside an API key (BTD-313) */
	std::shared_ptr<const PeerCertificate> peer =
					peerCertificate(sslOf(req));
	Identity certificate;
	if (peer) {
		certificate.kind = Identity::cert;
		certificate.actor = "cert:" + certSha256(peer->cert);
		certificate.subject = rfc4514(X509_get_subject_name(peer->cert));
		certificate.issuer = rfc4514(X509_get_issuer_name(peer->cert));
		int code = verifyPeer(*peer, clientCrls().get());
		if (code != X509_V_OK) {
			*id = certificate;
			*reason = revocationReason(code);
			if (reason->isEmpty())
				*reason = X509_verify_cert_error_string(code);
			return false;
		}
	}
	std::shared_ptr<const RoleTable> table = ctx.roles.get();
	size_t keys = req.get_header_value_count("X-API-Key");
	if (ctx.config.apiKeys && keys > 0) {
		if (keys > 1) {
			*reason = "several_api_keys";
			return false;
		}
		/* the header only, never the query or the path */
		std::string presented = req.get_header_value("X-API-Key");
		QString keyId;
		QList<Grant> grants;
		bool ok = table->keyGrants(presented, &keyId, &grants);
		OPENSSL_cleanse(&presented[0], presented.size());
		if (!ok) {
			*reason = "unknown_api_key";
			return false;
		}
		id->kind = Identity::apiKey;
		id->keyId = keyId;
		id->actor = "apikey:" + keyId;
		id->grants = grants;
		return true;
	}
	if (peer) {
		*id = certificate;
		id->grants = table->certGrants(id->subject, id->issuer,
						certSha256(peer->cert));
		return true;
	}
	*reason = "no_credentials";
	return false;
}

/* The CA reference of the request for op.caParam (auth.h) */
bool caReference(const Operation &op, const httplib::Request &req,
		const QMap<QString, QString> &params, QJsonValue *ref,
		bool *issuerOf)
{
	QString kind = op.caParam.section(':', 0, 0);
	QString name = op.caParam.section(':', 1).section('#', 0, 0);
	*issuerOf = op.caParam.endsWith("#issuer");
	if (kind == "path") {
		*ref = params.value(name);
		return !params.value(name).isEmpty();
	}
	if (kind != "body")
		return false;
	QJsonDocument doc = QJsonDocument::fromJson(
			QByteArray::fromStdString(req.body));
	QJsonValue v = doc.object().value(name);
	if (v.isDouble() && v.toDouble() >= 0) {
		*ref = v;
		return true;
	}
	if (v.isString() && !v.toString().isEmpty()) {
		*ref = v;
		return true;
	}
	return false;
}

/* POST /v1/reload */
void reload(Context &ctx, const Identity &id, const httplib::Request &req,
		httplib::Response &res)
{
	JobResult r = reloadConfiguration(ctx.worker, ctx.targets,
			id.actor, peerCertificate(sslOf(req)), ctx.timeout);
	if (r.state == JobResult::done && r.body.contains("invalid_config")) {
		problem(res, 422, r.body["code"].toString(),
			r.body["detail"].toString(), QJsonObject{
				{ "field", r.body["field"] } });
		return;
	}
	answer(res, r);
}

/* The largest integer every JSON reader has exactly (RFC 8259 section 6) */
const qint64 maxJsonInteger = 9007199254740991LL;

/* An integer query parameter in [min, max], def when it is absent; false
 * after a 400 invalid_value naming it */
bool queryInt(const httplib::Request &req, httplib::Response &res,
		const char *name, qint64 min, qint64 max, qint64 def,
		qint64 *out)
{
	*out = def;
	if (!req.has_param(name))
		return true;
	bool ok = false;
	qint64 v = QString::fromStdString(req.get_param_value(name))
			.toLongLong(&ok);
	if (ok && v >= min && v <= max) {
		*out = v;
		return true;
	}
	problem(res, 400, "invalid_value", QObject::tr("%1 must be an "
		"integer from %2 to %3").arg(name).arg(min).arg(max),
		QJsonObject{ { "field", QString(name) } });
	return false;
}

/* The one verification of the whole log at a time: from the request to the
 * end of its job, or until the job is dropped without having run */
class Verification
{
	std::shared_ptr<std::atomic<bool>> flag;
	std::atomic<bool> held{ true };

  public:
	explicit Verification(std::shared_ptr<std::atomic<bool>> f)
		: flag(std::move(f))
	{
	}
	~Verification()
	{
		end();
	}
	void end()
	{
		if (held.exchange(false))
			*flag = false;
	}
};

/* The answer for an object or document outside the CA scope is that for a
 * missing one. For an identity limited to some CAs both are an auth.denied:
 * only its reason tells them apart, not the answer, and not the time of the
 * next request, which waits for the entry. */
void hideOutsideScope(Context &ctx, const Operation &op,
		const httplib::Request &req, const Identity &id,
		const CaScope &scope, const char *missing,
		const QVariantMap &what, JobResult *r)
{
	bool outside = r->code == outsideScope;
	if (scope.all || r->state != JobResult::failed ||
	    (!outside && r->code != missing))
		return;
	r->code = missing;
	ctx.audit.denied(deniedEvent(req, "forbidden", id, &op,
			outside ? "ca_scope" : "unknown_reference", what),
			false);
}

/* The filter parameters of listObjects (BTD-162); their values are checked
 * on the worker. A parameter it does not know is refused: with a misspelt
 * filter the list would have more than was asked for. false after the
 * answer */
bool listFilter(const httplib::Request &req, httplib::Response &res,
		ListFilter *filter)
{
	const QStringList fields = InventoryFilter::allFields();
	filter->byQuery = req.has_param("query");
	for (const auto &param : req.params) {
		QString name = QString::fromStdString(param.first);
		QString value = QString::fromStdString(param.second);
		bool paging = name == "limit" || name == "after";
		QString refused;
		if (req.get_param_value_count(param.first) > 1)
			refused = QObject::tr("%1 is given more than once");
		else if (!paging && name != "query" && !fields.contains(name))
			refused = QObject::tr("'%1' is no parameter of a list");
		else if (fields.contains(name) && filter->byQuery)
			refused = QObject::tr("query runs a saved filter and "
				"takes no other one beside it, here %1");
		if (!refused.isEmpty()) {
			name = name.left(80);
			problem(res, 400, paging ? "invalid_value" :
				"invalid_filter", refused.arg(name),
				QJsonObject{ { "field", name } });
			return false;
		}
		if (name == "query")
			filter->query = value;
		else if (!paging)
			filter->fields[name] = value;
	}
	return true;
}

/* The members of the body of createQuery (QueryCreate of the spec); the job
 * checks their values. false after the answer */
bool queryBody(const httplib::Request &req, httplib::Response &res,
		QJsonObject *body)
{
	*body = QJsonDocument::fromJson(QByteArray::fromStdString(req.body))
			.object();
	if (body->size() == 3 && (*body)["name"].isString() &&
	    (*body)["collection"].isString() && (*body)["filter"].isObject())
		return true;
	problem(res, 400, "invalid_value", QObject::tr("The body must be a "
		"JSON object with name, collection and filter"));
	return false;
}

/* A list document, and in a header how many objects it may lack, if any */
void answerList(httplib::Response &res, const JobResult &r,
		const char *header, const char *count)
{
	if (r.state != JobResult::done) {
		answer(res, r);
		return;
	}
	if (int n = r.body[count].toInt())
		res.set_header(header, QString::number(n).toStdString());
	json(res, r.body["list"].toObject());
}

/* The read resources (BTD-156, read.h) and the saved queries (BTD-162);
 * false for another operation */
bool readOperation(Context &ctx, Authorized &authorized, const Operation &op,
		const httplib::Request &req, httplib::Response &res,
		const QMap<QString, QString> &params, const CaScope &scope,
		const Identity &id)
{
	const QString &o = op.id;
	JobResult r;
	if (o == "listObjects") {
		qint64 limit, after;
		ListFilter filter;
		if (!listFilter(req, res, &filter) ||
		    !queryInt(req, res, "limit", 1, 1000, 100, &limit) ||
		    !queryInt(req, res, "after", 0, maxJsonInteger, 0, &after))
			return true;
		QString collection = params.value("collection");
		answerList(res, readFor(ctx, authorized, [=]() {
			return listObjectsJob(collection, scope, after,
					int(limit), filter);
		}), "X-Filter-Index-Missing", "index_missing");
		return true;
	} else if (o == "listQueries") {
		answerList(res, readFor(ctx, authorized, []() {
			return listQueriesJob();
		}), "X-Unreadable-Queries", "unreadable");
		return true;
	} else if (o == "getQuery") {
		QString name = params.value("queryName");
		r = readFor(ctx, authorized, [=]() {
			return getQueryJob(name);
		});
	} else if (o == "deleteQuery") {
		QString name = params.value("queryName");
		QString actor = id.actor;
		r = readFor(ctx, authorized, [=]() {
			return deleteQueryJob(actor, name);
		});
	} else if (o == "createQuery") {
		QJsonObject body;
		if (!queryBody(req, res, &body))
			return true;
		QString actor = id.actor;
		r = readFor(ctx, authorized, [=]() {
			return createQueryJob(actor, body["name"].toString(),
				body["collection"].toString(),
				body["filter"].toObject());
		});
		if (r.state == JobResult::done) {
			answer(res, r);
			res.status = 201;
			return true;
		}
	} else if (o == "getObject") {
		QString collection = params.value("collection");
		bool ok = false;
		qint64 item = params.value("id").toLongLong(&ok);
		/* above maxJsonInteger auth.denied cannot name it */
		if (!ok || item < 1 || item > 9007199254740991LL) {
			problem(res, 404, "unknown_reference", QObject::tr(
				"No object with the id '%1'").arg(
				params.value("id").left(64)));
			return true;
		}
		r = readFor(ctx, authorized, [=]() {
			return getObjectJob(collection, item, scope);
		});
		hideOutsideScope(ctx, op, req, id, scope, "unknown_reference",
			QVariantMap{ { "item_id", item } }, &r);
	} else if (o == "listProfiles" || o == "listPolicies") {
		QString kind = o == "listProfiles" ? "profile" : "policy";
		r = readFor(ctx, authorized, [=]() {
			return listDocumentsJob(kind, scope);
		});
		if (r.state == JobResult::done) {
			jsonArray(res, r.body["documents"].toArray());
			return true;
		}
	} else if (o == "getProfile" || o == "getPolicy") {
		QString kind = o == "getProfile" ? "profile" : "policy";
		QString name = params.value(o == "getProfile" ? "profileId" :
				"policyId");
		r = readFor(ctx, authorized, [=]() {
			return getDocumentJob(kind, name, scope);
		});
		hideOutsideScope(ctx, op, req, id, scope, "document_not_found",
			QVariantMap{ { "name", name } }, &r);
	} else if (o == "exportIndex") {
		QString h = req.has_param("hierarchy") ? QString::fromStdString(
			req.get_param_value("hierarchy")) : QString("false");
		if (h != "true" && h != "false") {
			problem(res, 400, "invalid_value", QObject::tr(
				"hierarchy must be true or false"),
				QJsonObject{ { "field", "hierarchy" } });
			return true;
		}
		bool hierarchy = h == "true";
		r = readFor(ctx, authorized, [=]() {
			return indexJob(hierarchy, scope);
		});
	} else if (o == "listTokens") {
		r = readFor(ctx, authorized, []() { return tokensJob(); });
		if (r.state == JobResult::done) {
			jsonArray(res, r.body["slots"].toArray());
			return true;
		}
	} else if (o == "verifyAudit") {
		if (ctx.verifying->exchange(true)) {
			res.set_header("Retry-After", "1");
			problem(res, 503, "queue_full", QObject::tr("Another "
				"verification of the audit log is running; "
				"try again later"));
			return true;
		}
		auto one = std::make_shared<Verification>(ctx.verifying);
		r = readFor(ctx, authorized, [one]() {
			/* before the answer, not when the job is destroyed */
			std::shared_ptr<void> end(nullptr, [one](void *) {
				one->end();
			});
			return verifyAuditJob();
		});
		if (r.state == JobResult::done) {
			/* the bytes of --audit-verify */
			res.status = 200;
			res.set_content(r.body["report"].toString().toStdString(),
					"application/json");
			return true;
		}
	} else if (o == "exportAudit") {
		/* in parts, X-Next-After names the after of the next one; the
		 * audit.export entry says what was sent, so a Range header is
		 * not used. A part writes entries itself (audit.export, and
		 * auth.login of a new connection): one of one or two entries
		 * would never reach the end */
		qint64 limit, after;
		if (!queryInt(req, res, "limit", 10, 10000, 1000, &limit) ||
		    !queryInt(req, res, "after", 0, maxJsonInteger, 0, &after))
			return true;
		const_cast<httplib::Request &>(req).ranges.clear();
		QString actor = id.actor;
		auto lines = std::make_shared<QByteArray>();
		auto givenUp = std::make_shared<std::atomic<bool>>(false);
		r = readFor(ctx, authorized, [=]() {
			return exportAuditJob(actor, after, limit, lines.get(),
					*givenUp);
		}, givenUp);
		if (r.state == JobResult::done) {
			/* JSON Lines as --audit-export writes them; nothing
			 * signed, the entries no checkpoint covers counted */
			res.status = 200;
			res.set_header("X-Unanchored-Entries", QString::number(
				qint64(r.body["unanchored"].toDouble()))
				.toStdString());
			if (!r.body["next"].isNull())
				res.set_header("X-Next-After", QString::number(
					qint64(r.body["next"].toDouble()))
					.toStdString());
			res.set_content(lines->constData(), size_t(lines->size()),
					"application/x-ndjson");
			return true;
		}
	} else {
		return false;
	}
	answer(res, r);
	return true;
}

/* The role and CA check of op, then its handler; authorized.old: nothing was
 * done, the answer is not one */
void run(Context &ctx, Authorized &authorized, const Operation &op,
		const QMap<QString, QString> &params,
		const httplib::Request &req, httplib::Response &res);

/* The route of op */
void handle(Context &ctx, const Operation &op, const httplib::Request &req,
		httplib::Response &res)
{
	if (current.req != &req || current.op != &op) {
		/* the router and the table disagree: never run a handler
		 * that was not checked */
		current = Current();
		problem(res, 404, "not_found", QObject::tr("No resource at "
			"'%1'").arg(QString::fromStdString(req.path)));
		return;
	}
	QMap<QString, QString> params = current.params;
	current = Current();
	/* the latency of the request per operation (BTD-163), one value also if
	 * a reload makes it start again; not of one that is not authenticated */
	const std::chrono::steady_clock::time_point t0 =
				std::chrono::steady_clock::now();
	bool old = true;
	for (int i = 0; i < 3 && old; i++) {
		Authorized authorized(ctx);
		run(ctx, authorized, op, params, req, res);
		old = authorized.old;
	}
	if (old) {
		res.set_header("Retry-After", "1");
		problem(res, 503, "job_timeout", QObject::tr("The "
			"configuration was reloaded several times meanwhile; "
			"try again later"));
	}
	if (res.status != 401)
		ctx.metrics.observe(op.id, std::chrono::duration<double>(
			std::chrono::steady_clock::now() - t0).count());
}

void run(Context &ctx, Authorized &authorized, const Operation &op,
		const QMap<QString, QString> &params,
		const httplib::Request &req, httplib::Response &res)
{
	/* the body has been awaited since the pre-routing handler: a reload
	 * meanwhile counts */
	Identity id;
	QString reason;
	if (!authenticate(ctx, req, &id, &reason)) {
		denyUnauthenticated(ctx, req, res, id, &op, reason);
		return;
	}

	/* the handlers that filter what they show by the CA scope; every
	 * other read is refused for an identity limited to some CAs */
	static const QStringList filtersByCa{ "getStatus",
		/* BTD-156: read.h filters every one of them */
		"listObjects", "getObject", "listProfiles", "getProfile",
		"listPolicies", "getPolicy", "exportIndex" };
	Access access = authorize(id, op, filtersByCa.contains(op.id));
	if (access.result == Access::forbidden) {
		deny(ctx, req, res, 403, "forbidden", QObject::tr("The roles "
			"of %1 do not allow %2").arg(id.actor, op.id), id, &op,
			"role");
		return;
	}
	if (access.result == Access::unfiltered) {
		deny(ctx, req, res, 403, "forbidden", QObject::tr("The roles "
			"of %1 are limited to some CAs, and %2 does not filter "
			"by CA yet").arg(id.actor, op.id), id, &op,
			"ca_scope_unfiltered");
		return;
	}
	if (access.result == Access::checkCa) {
		QJsonValue ref;
		bool issuerOf = false;
		if (!caReference(op, req, params, &ref, &issuerOf)) {
			deny(ctx, req, res, 403, "forbidden", QObject::tr(
				"%1 names no CA, and the roles of %2 are "
				"limited to some CAs").arg(op.id, id.actor),
				id, &op, "ca_not_named");
			return;
		}
		QString refText = ref.isDouble() ?
			QString::number(qint64(ref.toDouble())) :
			ref.toString();
		/* one answer for a CA outside the scope, an unknown and an
		 * ambiguous one: which it is, is only in auth.denied */
		QString notThisCa = QObject::tr("The roles of %1 do not allow "
				"%2 for this CA").arg(id.actor, op.id);
		JobResult r = readFor(ctx, authorized, [=]() {
			return caScopeJob(ref, issuerOf);
		});
		if (r.state == JobResult::failed &&
		    (r.code == "unknown_reference" ||
		     r.code == "ambiguous_reference")) {
			deny(ctx, req, res, 403, "forbidden", notThisCa,
				id, &op, "ca_unknown",
				QVariantMap{ { "ca_ref", refText } });
			return;
		}
		if (r.state != JobResult::done) {
			answer(res, r);
			return;
		}
		bool allowed = false;
		for (const QJsonValue &v : r.body["bootstrap_ids"].toArray())
			allowed = allowed || access.cas.contains(v.toString());
		if (!allowed) {
			deny(ctx, req, res, 403, "forbidden", notThisCa,
				id, &op, "ca_scope",
				QVariantMap{ { "ca_ref", refText } });
			return;
		}
	}

	if (op.id == "getStatus") {
		QString actor = id.actor;
		CaScope scope{ access.allCas, access.cas };
		answer(res, readFor(ctx, authorized, [=]() {
			return statusJob(actor, scope);
		}));
		return;
	}
	if (op.id == "getMetrics") {
		/* the values of the database on the worker, those of the
		 * process here (BTD-163) */
		Metrics *m = &ctx.metrics;
		JobResult r = readFor(ctx, authorized, [m]() {
			return QJsonObject{ { "text", m->databaseText() } };
		});
		if (r.state != JobResult::done) {
			answer(res, r);
			return;
		}
		res.status = 200;
		res.set_content((r.body["text"].toString() +
			ctx.metrics.processText(ctx.worker)).toStdString(),
			"text/plain; version=0.0.4; charset=utf-8");
		return;
	}
	if (op.id == "reloadConfiguration") {
		reload(ctx, id, req, res);
		return;
	}
	if (readOperation(ctx, authorized, op, req, res, params,
			CaScope{ access.allCas, access.cas }, id))
		return;
	/* BTD-155: the operations exist with their access rules, their
	 * work comes with the tickets of the service functions */
	problem(res, 501, "not_implemented", QObject::tr("%1 is not "
		"implemented yet").arg(op.id));
}

}

JobResult reloadConfiguration(DbWorker &worker, const ReloadTargets &targets,
		const QString &actor,
		std::shared_ptr<const PeerCertificate> caller, qint64 timeout)
{
	const ReloadTargets *t = &targets;
	return worker.call([t, actor, caller]() {
		const Config &running = t->config;
		const QString file = running.file;
		try {
			Config c = Config::load(file);
			if (c.apiKeys != running.apiKeys)
				throw ConfigError("/auth/api_keys", QObject::tr(
					"a change of API keys needs a restart"));
			QString error;
			std::shared_ptr<const ClientCas> now =
				loadClientCas(c.tlsClientCa, &error);
			if (!now)
				throw ConfigError("/tls/client_ca", error);
			if (c.tlsClientCa != running.tlsClientCa ||
			    !now->sameAs(*t->cas))
				throw ConfigError("/tls/client_ca", QObject::tr(
					"a change of the client CAs needs a "
					"restart"));
			std::shared_ptr<const RoleTable> roles =
				RoleTable::build(c);
			checkEnrollmentRoles(c);
			std::shared_ptr<const ClientCrls> crls =
				loadClientCrls(c.tlsClientCrl, *t->cas,
					clientCrls().get(), &error);
			if (!crls)
				throw ConfigError("/tls/client_crl", error);
			int code = caller ? verifyPeer(*caller, crls.get()) :
					X509_V_OK;
			if (code != X509_V_ERR_CERT_REVOKED &&
			    !revocationReason(code).isEmpty())
				throw ConfigError("/tls/client_crl", QObject::tr(
					"with these CRLs the certificate of the "
					"caller would be refused: %1").arg(
					X509_verify_cert_error_string(code)));
			/* only the listeners that run: a new section is
			 * named in restart_required */
			std::unique_ptr<ServerCertificate::Fresh> rest =
				t->rest.changed(c.tls), est;
			if (t->est && c.est.enabled)
				est = t->est->changed(c.est.tls);
			QJsonArray changed = roles->changes(*t->roles.get());
			QStringList text;
			for (const QJsonValue &v : changed)
				text << v["id"].toString() + ":" +
					v["change"].toString();
			auto replaced = [&](const ServerCertificate &s) {
				changed << QJsonObject{ { "kind", "tls" },
					{ "id", s.name },
					{ "change", "updated" } };
				text << "tls:" + s.name + ":updated";
			};
			if (rest)
				replaced(t->rest);
			if (est)
				replaced(*t->est);
			appendEntry(actor, AuditLog::actionConfigReload,
				"configuration", file, QVariantMap{
					{ "changed", text.join(',') },
					{ "count", qint64(changed.size()) },
					{ "crl_next_update", crls->nextUpdate } },
				"success", QString());
			/* applied after its entry, on the worker: a caller
			 * that timed out still gets what the log says */
			t->roles.set(roles);
			setClientCrls(crls);
			if (rest)
				t->rest.apply(*rest);
			if (est)
				t->est->apply(*est);
			return QJsonObject{ { "changed", changed },
				{ "crl_next_update", crls->nextUpdate },
				{ "restart_required", QJsonArray::fromStringList(
					running.restartRequired(c)) } };
		} catch (ConfigError &e) {
			appendEntry(actor, AuditLog::actionConfigReload,
				"configuration", file, QVariantMap{
					{ "reason", e.detail() } },
				"failure", e.code);
			return QJsonObject{ { "invalid_config", true },
				{ "code", e.code },
				{ "field", e.pointer },
				{ "detail", e.detail() } };
		}
	}, timeout);
}

void installRoutes(RestServer &srv, DbWorker &worker,
		const OperationTable &operations, const ReloadTargets &targets,
		AuthAudit &audit, Metrics &metrics)
{
	const Limits limits = targets.config.limits;
	/* condition 5 of the architecture: every limit explicit */
	srv.set_payload_max_length(size_t(limits.payloadMaxBytes));
	srv.set_socket_options(exclusivePort);
	srv.set_read_timeout(time_t(limits.readTimeoutS), 0);
	srv.set_write_timeout(time_t(limits.writeTimeoutS), 0);
	srv.set_keep_alive_max_count(size_t(limits.keepAliveMaxCount));

	std::shared_ptr<Context> ctx(new Context{ worker, targets,
		operations, targets.config, targets.roles, audit, metrics,
		limits.jobTimeoutS });

	srv.set_pre_routing_handler([ctx, limits](const httplib::Request &req,
					httplib::Response &res) {
		current = Current();
		/* the request line and the header lines as the parser gives
		 * them: without the blanks around a value. The parser itself
		 * answers 400 to more than 100 header lines and to a line
		 * over CPPHTTPLIB_HEADER_MAX_LENGTH, with the same error as a
		 * malformed header. A request line over 32768 bytes
		 * (CPPHTTPLIB_MAX_LINE_LENGTH) and a header over 64 KiB
		 * (connections.cpp) are closed without an answer
		 * (documented deviations, BTD-319) */
		qint64 size = qint64(req.method.size() + req.target.size() +
				req.version.size() + 4);
		for (const auto &h : req.headers)
			size += qint64(h.first.size() + h.second.size() + 4);
		if (size > limits.headerMaxBytes) {
			problem(res, 431, "header_too_large", QObject::tr(
				"The request header has %1 bytes, more than "
				"the limit of %2").arg(size)
				.arg(limits.headerMaxBytes));
			return httplib::Server::HandlerResponse::Handled;
		}
		/* its client may have gone; before anything that needs the
		 * database */
		if (ListenerServer::waitedTooLong()) {
			res.set_header("Retry-After", "1");
			problem(res, 503, "queue_full", QObject::tr(
				"Too many requests of this client wait for the "
				"database; try again later"));
			return httplib::Server::HandlerResponse::Handled;
		}
		QString method = QString::fromStdString(req.method);
		QString path = QString::fromStdString(req.path);
		bool get = method == "GET" || method == "HEAD";
		bool health = path == "/v1/health";
		const Operation *op = nullptr;
		QMap<QString, QString> params;
		QStringList allow;
		if (health)
			allow << "GET";
		else if (path.startsWith("/v1/"))
			op = ctx->operations.match(get ? "GET" : method,
					path.mid(3), &params, &allow);

		Identity id;
		QString reason;
		if (!authenticate(*ctx, req, &id, &reason)) {
			denyUnauthenticated(*ctx, req, res, id, op, reason);
			return httplib::Server::HandlerResponse::Handled;
		}
		if (allow.isEmpty()) {
			problem(res, 404, "not_found", QObject::tr(
				"No resource at '%1'").arg(path));
			return httplib::Server::HandlerResponse::Handled;
		}
		/* no HEAD where a GET writes an audit entry of what it sent */
		bool head = path != "/v1/audit";
		if (health ? !get : !op || (method == "HEAD" && !head)) {
			if (allow.contains("GET") && head)
				allow << "HEAD";
			res.set_header("Allow", allow.join(", ").toStdString());
			problem(res, 405, "method_not_allowed", QObject::tr(
				"%1 is not allowed on '%2'").arg(method, path));
			return httplib::Server::HandlerResponse::Handled;
		}
		if (!health && !loggedIn(sslOf(req), id.actor.toStdString())) {
			/* no work without its login entry */
			JobResult r = ctx->audit.login(id, peerOf(req));
			if (r.state != JobResult::done) {
				answer(res, r);
				return httplib::Server::HandlerResponse::Handled;
			}
			setLoggedIn(sslOf(req), id.actor.toStdString());
		}
		current.req = &req;
		current.op = op;
		current.params = params;
		return httplib::Server::HandlerResponse::Unhandled;
	});

	/* cpp-httplib's parser refuses a method outside its built-in set with
	 * 400 before the pre-routing handler runs, unless a route is
	 * registered for it (BTD-318). Registering the methods of the IANA
	 * HTTP method registry lets the pre-routing handler answer them like
	 * any undeclared method: 405 with the Allow header of the path (or
	 * 401, 404 first). A token in no registry stays 400 (documented
	 * deviation). The handler itself is never reached: the pre-routing
	 * handler lets no request of these methods through. */
	for (const char *m : { "ACL", "BASELINE-CONTROL", "BIND", "CHECKIN",
			"CHECKOUT", "COPY", "LABEL", "LINK", "LOCK", "MERGE",
			"MKACTIVITY", "MKCALENDAR", "MKCOL", "MKREDIRECTREF",
			"MKWORKSPACE", "MOVE", "ORDERPATCH", "PROPFIND",
			"PROPPATCH", "QUERY", "REBIND", "REPORT", "SEARCH",
			"UNBIND", "UNCHECKOUT", "UNLINK", "UNLOCK", "UPDATE",
			"UPDATEREDIRECTREF", "VERSION-CONTROL" }) {
		srv.CustomRoute(m, ".*", [](const httplib::Request &,
					httplib::Response &res) {
			problem(res, 500, "internal_error",
				QObject::tr("Internal error"));
		});
	}

	srv.Get("/v1/health", [](const httplib::Request &,
					httplib::Response &res) {
		json(res, QJsonObject{ { "status", "ok" } });
	});
	/* more literal segments first (OperationTable::parse) */
	for (const Operation &op : operations.operations()) {
		const Operation *o = &op;
		auto h = [ctx, o](const httplib::Request &req,
				httplib::Response &res) {
			handle(*ctx, *o, req, res);
		};
		std::string pattern = op.pattern();
		if (op.method == "GET")
			srv.Get(pattern, h);
		else if (op.method == "POST")
			srv.Post(pattern, h);
		else if (op.method == "PUT")
			srv.Put(pattern, h);
		else if (op.method == "PATCH")
			srv.Patch(pattern, h);
		else if (op.method == "DELETE")
			srv.Delete(pattern, h);
	}

	/* anything the library answers itself (400, 413, 408, ...) */
	srv.set_error_handler([](const httplib::Request &,
					httplib::Response &res) {
		if (res.get_header_value("Content-Type") != problemType)
			problem(res, res.status, statusCode(res.status),
				QString::fromUtf8(httplib::status_message(
					res.status)));
		return httplib::Server::HandlerResponse::Handled;
	});
	srv.set_exception_handler([](const httplib::Request &,
				httplib::Response &res, std::exception_ptr) {
		problem(res, 500, "internal_error",
			QObject::tr("Internal error"));
	});
}

}
