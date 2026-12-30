/* vi: set sw=4 ts=4:
 *
 * The REST listener of xca-server (BTD-154, BTD-155): routes, limits,
 * authentication, access rules, problem+json. Everything here runs on the
 * cpp-httplib pool threads and never calls lib/ directly: database work
 * (and the audit entries) goes to the DB worker as a job.
 *
 * A request passes, in this order:
 *   1. the header limit (431)
 *   2. authentication (auth.h): the client certificate or, with API keys,
 *      X-API-Key; neither is 401 unauthenticated + auth.denied
 *   3. the route: an unknown path is 404, another method on a known path
 *      405 (Allow); /v1/health needs no role
 *   4. auth.login, once per connection and identity (not for /v1/health)
 *   5. the body is read, then authentication once more: a reload meanwhile
 *      may have revoked the certificate or changed the roles (BTD-313)
 *      the role and CA check of the operation: 403 forbidden + auth.denied
 *   6. the handler: GET /v1/status, GET /v1/metrics (metrics.h), POST
 *      /v1/reload and the read resources with their CA scope (read.h);
 *      every other operation of roles.json is a stub that answers 501
 *      not_implemented
 * The certificate of a connection is verified for each request, with the
 * CRLs in use (tls.h): one that has been revoked, or whose CRL has expired,
 * is 401 with the reason in auth.denied, and the connection is closed.
 * Every error is application/problem+json with the members type, title,
 * status, detail and code; a full job queue or a job timeout is 503 with
 * Retry-After. So is a request that has waited longer than the job timeout
 * for the share of its client (connections.h): right after the limit of the
 * header, without authentication and without an audit entry.
 */

#ifndef __XCA_SERVER_ROUTES_H
#define __XCA_SERVER_ROUTES_H

#include <memory>
#include <string>

#include <httplib.h>

#include "worker.h"

namespace xcaserver {

class AuthAudit;
class ClientCas;
class Config;
class DbWorker;
class Metrics;
class OperationTable;
class PeerCertificate;
class RestServer;
class RoleHolder;
class ServerCertificate;

/* The options of a listening socket: SO_REUSEADDR for a quick restart, not
 * the SO_REUSEPORT of cpp-httplib, with which a second server on the same port
 * would share its connections instead of failing (BTD-163) */
inline void exclusivePort(socket_t sock)
{
	httplib::set_socket_opt(sock, SOL_SOCKET, SO_REUSEADDR, 1);
}

/* What a reload replaces, or compares the new file with; the objects outlive
 * the DB worker */
class ReloadTargets
{
  public:
	/* the configuration this process has started with */
	const Config &config;
	std::shared_ptr<const ClientCas> cas;
	RoleHolder &roles;
	ServerCertificate &rest;
	/* nullptr while the EST listener is off */
	ServerCertificate *est;
};

/* The reload of POST /v1/reload and of SIGHUP: re-reads the roles, the
 * CRLs of the client CAs and the certificates and keys of the TLS listeners
 * from the configuration file on the DB worker and writes config.reload with
 * the result. All or nothing: an error changes nothing; its body has the
 * members invalid_config, field and detail. The client CAs themselves need a
 * restart, also if only the content of their file has changed. Else the body
 * has changed, crl_next_update and restart_required: the pointers of what has
 * changed in the file and needs a restart. A listener whose section is new is
 * among them, and its files are not read; one whose section is gone goes on.
 * caller (may be null): the certificate of the client that asks;
 * CRLs that are unusable for it are refused, while a CRL that revokes it
 * applies. */
JobResult reloadConfiguration(DbWorker &worker, const ReloadTargets &targets,
		const QString &actor,
		std::shared_ptr<const PeerCertificate> caller, qint64 timeout);
/* Applies the limits of the configuration and installs the routes of
 * operations; all objects must outlive the server */
void installRoutes(RestServer &srv, DbWorker &worker,
		const OperationTable &operations, const ReloadTargets &targets,
		AuthAudit &audit, Metrics &metrics);

}

#endif
