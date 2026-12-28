/* vi: set sw=4 ts=4:
 *
 * The health listener of xca-server (BTD-163): plain HTTP, loopback unless
 * allow_remote, for container probes that have no client certificate.
 *
 *   GET /health  200 {"status":"ok"}: the process answers; no database job.
 *                With "crl":"attention" while a CA has not the CRL it needs
 *                (BTD-355, CrlScheduler::attention())
 *   GET /ready   200 {"status":"ok"} or 503 {"status":"not_ready"}
 *
 * Every other method or path is 404 without a body; all of it is answered
 * before routing, so no request body is read. Ready means: the server has
 * started (database opened, TLS listener bound) and does not stop, a
 * readiness job (readyJob(): the write lock an audit entry needs, and a
 * write after a lost entry) answers on the DB worker within
 * min(job_timeout_s, 2) seconds and the database is not read-only. Only one
 * readiness job is queued at a time; requests that come while it is pending
 * wait for its answer, at most three, so that of the four threads one is left
 * for /health; a further one gets not ready at once.
 *
 * Its connections are bounded apart from those of the TLS listener. One that
 * has not sent its whole header holds no thread; at most 16 of them wait, a
 * new one takes the place of the oldest, and each has
 * min(read_timeout_s, 2) seconds, however its bytes are spread. The peer does
 * not count: behind a proxy or a NAT all probes come from one address. Four
 * threads answer, 16 whole requests may wait for them, further ones are
 * closed; a write takes at most min(write_timeout_s, 2) seconds.
 */

#ifndef __XCA_SERVER_HEALTH_H
#define __XCA_SERVER_HEALTH_H

#include <atomic>
#include <future>
#include <memory>
#include <mutex>

#include <QtGlobal>

namespace httplib {
class Server;
}

namespace xcaserver {

class CrlScheduler;
class DbWorker;
class Limits;

class Readiness
{
	/* The readiness job that is pending. Shared with the job, which may
	 * still be queued when its last caller has given up */
	class Pending
	{
	  public:
		std::mutex mutex{};
		bool active{};
		std::shared_future<bool> answer{};
	};
	/* fewer than the threads of the listener */
	static const int waitingMax = 3;

	DbWorker &worker;
	const qint64 timeoutS;
	std::shared_ptr<Pending> pending;
	std::atomic<int> waiting{};
	std::atomic<bool> started{};

	std::shared_future<bool> ask();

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

/* The listener with /health, /ready and 404 for the rest, not bound yet */
std::unique_ptr<httplib::Server> healthServer(Readiness &readiness,
		DbWorker &worker, const Limits &limits,
		const CrlScheduler &crls);

}

#endif
