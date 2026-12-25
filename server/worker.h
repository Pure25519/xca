/* vi: set sw=4 ts=4:
 *
 * The DB worker of xca-server (BTD-154, bxc-pki
 * docs/xca-server-architecture.md).
 *
 * lib/ keeps process-global state (Database, Store, Settings, the default
 * QSqlDatabase connection, which Qt allows only in the thread that opened
 * it). One QThread therefore owns all of it: it opens the database, runs
 * every job one at a time, writes the stop entry and closes the database.
 * The HTTP pool threads never call lib/; they submit a job and wait for
 * its result.
 *
 * The queue is bounded (queue_max): a full queue refuses the job at once.
 * A job that does not finish within the job timeout is reported as timed
 * out to its caller; it still finishes (and is audited) on the worker,
 * except a read that had not started yet.
 */

#ifndef __XCA_SERVER_WORKER_H
#define __XCA_SERVER_WORKER_H

#include <atomic>
#include <condition_variable>
#include <deque>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <mutex>

#include <QJsonObject>
#include <QString>
#include <QThread>

namespace xcaserver {

/* What a job gave back: a JSON body, or the error code and its text */
class JobResult
{
  public:
	enum state { done, failed, queueFull, timedOut, stopping };
	enum state state{ done };
	QJsonObject body{};
	QString code{};
	QString detail{};
};

/* The HTTP threads that may wait for the worker at a time, in total and per
 * identity (BTD-156). The rest stays free for handshakes and /v1/health
 * while a job is slow, and one identity cannot take every place. */
class WaitPlaces
{
	std::mutex mutex{};
	const int total;
	const int perIdentity;
	int waiting{};
	std::map<QString, int> identities{};

	void leave(const QString &identity)
	{
		std::lock_guard<std::mutex> lock(mutex);
		waiting--;
		auto it = identities.find(identity);
		if (--it->second == 0)
			identities.erase(it);
	}

  public:
	/* one thread stays free; with a single thread it has to wait */
	explicit WaitPlaces(int threads)
		: total(threads > 2 ? threads - 1 : 1),
		  perIdentity((total + 1) / 2)
	{
	}
	/* A place until the result is destroyed, null if there is none */
	std::shared_ptr<void> enter(const QString &identity)
	{
		std::lock_guard<std::mutex> lock(mutex);
		auto it = identities.find(identity);
		if (waiting >= total || (it != identities.end() &&
					 it->second >= perIdentity))
			return nullptr;
		waiting++;
		identities[identity]++;
		return std::shared_ptr<void>(this, [identity](void *p) {
			static_cast<WaitPlaces *>(p)->leave(identity);
		});
	}
};

class DbWorker: public QThread
{
	using Job = std::function<QJsonObject()>;
	using Finish = std::function<void(const JobResult &)>;
	struct Task
	{
		Job job;
		Finish finish;
		/* run at a stop; last: the job of shutdown() */
		bool keep;
		bool last;
	};

	const QString passwordSource;
	const size_t queueMax;
	std::mutex mutex{};
	std::condition_variable cv{};
	std::deque<Task> queue{};
	bool stopping{};
	/* the thread id of the worker, for on_worker */
	static thread_local bool onWorker;

	void run() override;
	/* Finishes the tasks of queue that keep is not set for, or all, as
	 * stopping; the rest stays queued */
	void refuse(bool all);
	static JobResult execute(const Job &job);

  public:
	/* passwordSource answers the database password (env: or file:)
	 * for the whole run of the worker */
	DbWorker(const QString &passwordSource, size_t queueMax);
	~DbWorker();

	/* Queues job without waiting: done (queued), queueFull or stopping.
	 * finish gets the result of a queued job, also stopping if the
	 * server stops before; it runs on the worker, or on the thread that
	 * calls shutdown(). beyondMax: also into a full queue, only for
	 * jobs whose number something else bounds. keep: a stop still runs
	 * it (an audit entry), as long as these jobs do not fail. */
	enum JobResult::state submit(Job job, Finish finish,
			bool beyondMax = false, bool keep = false);
	/* Queues job and waits at most timeoutS seconds (0: no limit) for
	 * its result; queueFull, stopping and timedOut without waiting
	 * longer. Any thread but the worker. */
	JobResult call(Job job, qint64 timeoutS = 0, bool beyondMax = false);
	/* call() for a job that is worth nothing without its answer (a read,
	 * an export): not started any more once its caller has given up
	 * waiting. givenUp tells a job that has started the same. */
	JobResult read(Job job, qint64 timeoutS,
		std::shared_ptr<std::atomic<bool>> givenUp =
				std::make_shared<std::atomic<bool>>(false));
	/* Stops accepting jobs, refuses the queued ones (stopping) but those
	 * to keep, lets the running job finish, runs these and last on the
	 * worker and waits for the end of the thread. Returns the result of last. */
	JobResult shutdown(Job last);
	/* true on the worker thread */
	static bool isWorkerThread()
	{
		return onWorker;
	}
};

}

#endif
