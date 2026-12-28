/* vi: set sw=4 ts=4:
 *
 * The CRL scheduler of xca-server (BTD-355): no CRL expires while the server
 * holds the database, which keeps the command line (crl --if-due) out.
 *
 * A thread of its own looks at every CA when the server has started and then
 * every crl.check_interval_s seconds, by the monotonic clock. What it does with
 * the database are jobs of the DB worker, one per CA, so that requests get
 * their turn between two CAs and a stop waits for at most one signature. A job
 * checks its CA and issues the CRL in one go: no revocation of another job
 * comes between them, and what is revoked later is found missing by the next
 * check. The rule is that of crl --if-due (CrlPolicy::check()).
 *
 * A CA without the CRL it needs does not hold up the others. It has one line
 * on stderr and one failure entry crl.generate for each cause until it was in
 * order again, not one per check; the audit log itself tells whether the entry
 * is there, also after a restart of the server. Operation: server/README.md.
 */

#ifndef __XCA_SERVER_CRL_SCHEDULER_H
#define __XCA_SERVER_CRL_SCHEDULER_H

#include <chrono>
#include <condition_variable>
#include <functional>
#include <mutex>
#include <optional>
#include <thread>

#include <QDateTime>
#include <QList>
#include <QMap>
#include <QString>

class CrlCheck;
class pki_x509;

namespace xcaserver {

class DbWorker;

class CrlScheduler
{
  public:
	/* What the last check found of an issuer */
	class CaState
	{
	  public:
		/* the ca_id of the metrics */
		QString label{};
		/* nextUpdate of the latest CRL, none without a CRL */
		std::optional<qint64> nextUpdate{};
		/* why the CA has not the CRL it needs, else empty */
		QString code{};
		/* the time the last CRL took that this process issued, with its
		 * check: the worker does nothing else meanwhile */
		std::optional<double> issueSeconds{};
	};
	/* The clock of the CRLs, whole seconds UTC; a test gives its own */
	using Clock = std::function<QDateTime()>;
	static QDateTime systemTime();

  private:
	DbWorker &worker;
	const std::chrono::seconds interval;
	const Clock now;

	mutable std::mutex mutex{};
	std::condition_variable cv{};
	bool stopping{};
	/* by the item id of the oldest generation, as issuers() names it */
	QMap<qint64, CaState> states{};
	/* why the last pass did not look at every CA, else empty */
	QString passCode{};
	std::optional<std::chrono::steady_clock::time_point> checkedAt{};
	std::thread thread{};

	void run();
	void pass();
	bool stopped() const;
	void failed(const pki_x509 *ca, CaState &state, const QString &code,
			const QString &detail);
	void issue(const CrlCheck &c, CaState &state, bool wasGood,
			std::chrono::steady_clock::time_point begin);
	static void auditFailure(const CrlCheck &c, const QString &code);
	static bool audited(const pki_x509 *ca, const QString &code);

  public:
	CrlScheduler(DbWorker &w, qint64 intervalS, Clock clock = systemTime);
	~CrlScheduler();
	CrlScheduler(const CrlScheduler &) = delete;
	CrlScheduler &operator=(const CrlScheduler &) = delete;

	/* After the database is open */
	void start();
	/* No CRL is begun any more; does not wait. Any thread */
	void requestStop();
	/* Returns when the job of this scheduler that runs has ended; no
	 * other one follows. Before DbWorker::shutdown() */
	void stop();

	/* The jobs of a pass, on the DB worker: the CAs to look at, the one
	 * whose CRL expires first in front, and one of them */
	QList<qint64> issuers();
	void check(qint64 item);

	/* The state for the metrics and the probe; any thread */
	QMap<qint64, CaState> caStates() const;
	/* Seconds since the last pass that looked at every CA */
	std::optional<double> checkAge() const;
	/* A CA has not the CRL it needs, or the CAs could not be looked at. Not
	 * for a CA that never had a CRL: a person issues the first one */
	bool attention() const;
};

}

#endif
