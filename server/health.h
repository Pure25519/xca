/* vi: set sw=4 ts=4:
 *
 * The health listener of xca-server (BTD-163): plain HTTP, loopback unless
 * allow_remote, for container probes that have no client certificate.
 *
 *   GET /health  200 {"status":"ok"}: the process answers; no database job
 *   GET /ready   200 {"status":"ok"} or 503 {"status":"not_ready"}
 *
 * Every other method or path is 404 without a body; all of it is answered
 * before routing, so no request body is read. Ready means: the server has
 * started (database opened, TLS listener bound) and does not stop, a
 * readiness job (readyJob(): the write lock an audit entry needs, and a
 * write after a lost entry) answers on the DB worker within
 * min(job_timeout_s, 2) seconds and the database is not read-only. Only one
 * readiness job is queued at a time; while it is pending the answer is not
 * ready.
 *
 * Its connections are bounded apart from those of the TLS listener: four
 * threads, 16 waiting connections, further ones are closed; a read or a
 * write takes at most min(read_timeout_s or write_timeout_s, 2) seconds.
 */

#ifndef __XCA_SERVER_HEALTH_H
#define __XCA_SERVER_HEALTH_H

#include <atomic>
#include <memory>

#include <QtGlobal>

namespace httplib {
class Server;
}

namespace xcaserver {

class DbWorker;
class Limits;

class Readiness
{
	DbWorker &worker;
	const qint64 timeoutS;
	std::shared_ptr<std::atomic<bool>> pending;
	std::atomic<bool> started{};

  public:
	Readiness(DbWorker &w, qint64 jobTimeoutS);
	/* true: the database is open and the TLS listener bound; false:
	 * the server stops */
	void setStarted(bool on)
	{
		started = on;
	}
	/* any thread */
	bool ready();
};

/* /health, /ready and 404 for the rest on srv */
void installHealth(httplib::Server &srv, Readiness &readiness, DbWorker &worker,
		const Limits &limits);

}

#endif
