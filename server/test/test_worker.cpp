/* vi: set sw=4 ts=4:
 *
 * The DB worker and the audit writer of xca-server while a job is slow or
 * the server stops (BTD-156). No database is open: a written entry ends as
 * audit_entry_lost with no_database on stderr, which shows that its job ran.
 */

#include <chrono>
#include <cstdio>
#include <future>
#include <stdexcept>
#include <thread>
#include <unistd.h>

#include <QElapsedTimer>
#include <QFile>
#include <QTemporaryFile>
#include <QTest>

#include "auth.h"
#include "config.h"
#include "denied_limit.h"
#include "worker.h"

using namespace xcaserver;

namespace {

/* What the block writes to stderr */
class Stderr
{
	QTemporaryFile file{};
	int saved{ -1 };

  public:
	Stderr()
	{
		fflush(stderr);
		saved = dup(2);
		if (file.open())
			dup2(file.handle(), 2);
	}
	~Stderr()
	{
		fflush(stderr);
		dup2(saved, 2);
		close(saved);
	}
	QString text()
	{
		fflush(stderr);
		QFile f(file.fileName());
		return f.open(QIODevice::ReadOnly) ?
			QString::fromUtf8(f.readAll()) : QString();
	}
};

/* A job that runs until end() */
class SlowJob
{
	std::promise<void> started{}, ended{};

  public:
	explicit SlowJob(DbWorker &worker)
	{
		std::shared_future<void> end = ended.get_future().share();
		std::promise<void> *s = &started;
		worker.submit([s, end]() {
			s->set_value();
			end.wait();
			return QJsonObject();
		}, [](const JobResult &) {});
		started.get_future().wait();
	}
	void end()
	{
		ended.set_value();
	}
};

DeniedEvent refusal(const QString &peer, Listener listener = Listener::rest)
{
	DeniedEvent e(listener);
	e.errorCode = "tls_handshake_failed";
	e.objectType = "connection";
	e.params["peer_address"] = peer;
	return e;
}

Config config(int queueMax)
{
	Config c;
	c.limits.jobTimeoutS = 5;
	c.limits.queueMax = queueMax;
	c.deniedPerMinute = 1;
	c.deniedPeersMax = 10;
	c.deniedTotalPerMinute = 100;
	return c;
}

}

class test_worker: public QObject
{
	Q_OBJECT

  private slots:
	void stopRunsKeptJobs();
	void stopEndsAfterAFailedKeptJob();
	void tickDoesNotWait();
	void refusalWithoutPlaceIsCounted();
	void listenersAreLimitedApart();
};

/* a stop runs the queued audit entries, in order, and refuses the rest */
void test_worker::stopRunsKeptJobs()
{
	DbWorker worker("env:XCA_TEST_NO_PASSWORD", 10);
	worker.start();
	SlowJob slow(worker);
	QStringList ran;
	QList<int> results;
	std::promise<void> refused;
	auto finish = [&results, &refused](const JobResult &r) {
		results << r.state;
		if (r.state == JobResult::stopping)
			refused.set_value();
	};
	auto job = [&ran](const QString &name) {
		return [&ran, name]() {
			ran << name;
			return QJsonObject();
		};
	};
	QCOMPARE(int(worker.submit(job("entry 1"), finish, false, true)),
			int(JobResult::done));
	QCOMPARE(int(worker.submit(job("read"), finish)), int(JobResult::done));
	QCOMPARE(int(worker.submit(job("entry 2"), finish, false, true)),
			int(JobResult::done));
	/* the slow job ends once the stop has begun */
	std::thread release([&slow, &refused]() {
		refused.get_future().wait();
		slow.end();
	});
	JobResult r = worker.shutdown(job("last"));
	release.join();
	QCOMPARE(int(r.state), int(JobResult::done));
	QCOMPARE(ran, QStringList({ "entry 1", "entry 2", "last" }));
	QCOMPARE(results, QList<int>({ JobResult::stopping, JobResult::done,
			JobResult::done }));
}

/* an entry that cannot be written at a stop is followed by no further try */
void test_worker::stopEndsAfterAFailedKeptJob()
{
	DbWorker worker("env:XCA_TEST_NO_PASSWORD", 10);
	worker.start();
	SlowJob slow(worker);
	int ran = 0;
	QList<int> results;
	for (int i = 0; i < 3; i++)
		worker.submit([&ran]() -> QJsonObject {
			ran++;
			throw std::runtime_error("no database");
		}, [&results](const JobResult &r) {
			results << r.state;
		}, false, true);
	std::promise<void> refused;
	worker.submit([]() { return QJsonObject(); },
		[&refused](const JobResult &) { refused.set_value(); });
	/* the slow job ends once the stop has begun */
	std::thread release([&slow, &refused]() {
		refused.get_future().wait();
		slow.end();
	});
	JobResult r = worker.shutdown([]() { return QJsonObject(); });
	release.join();
	QCOMPARE(int(r.state), int(JobResult::done));
	QCOMPARE(ran, 1);
	QCOMPARE(results, QList<int>({ JobResult::failed, JobResult::stopping,
			JobResult::stopping }));
}

/* the thread that sees the stop signal never waits for a summary, and does
 * not pile them up in the queue */
void test_worker::tickDoesNotWait()
{
	DbWorker worker("env:XCA_TEST_NO_PASSWORD", 10);
	worker.start();
	Config c = config(8);
	AuthAudit audit(worker, c);
	Stderr err;
	SlowJob slow(worker);
	/* one entry, one held back */
	audit.denied(refusal("10.0.0.1"), false);
	audit.denied(refusal("10.0.0.1"), false);
	auto later = DeniedLimit::Clock::now() + DeniedLimit::window * 2;
	QElapsedTimer t;
	t.start();
	audit.tick(later);
	/* the summary of a second minute waits for the first to be written */
	audit.denied(refusal("10.0.0.2"), false);
	audit.denied(refusal("10.0.0.2"), false);
	audit.tick(later + DeniedLimit::window * 2);
	QVERIFY2(t.elapsed() < 2000, qPrintable(QString::number(t.elapsed())));
	slow.end();
	worker.call([]() { return QJsonObject(); });
	QCOMPARE(err.text().count("(rate_limited)"), 1);
	audit.tick(later + DeniedLimit::window * 2);
	worker.call([]() { return QJsonObject(); });
	QCOMPARE(err.text().count("(rate_limited)"), 2);
	worker.shutdown([]() { return QJsonObject(); });
}

/* a refusal that finds the job queue full is counted in a summary */
void test_worker::refusalWithoutPlaceIsCounted()
{
	DbWorker worker("env:XCA_TEST_NO_PASSWORD", 1);
	worker.start();
	Config c = config(1);
	AuthAudit audit(worker, c);
	Stderr err;
	SlowJob slow(worker);
	/* the one place of the queue */
	worker.submit([]() { return QJsonObject(); }, [](const JobResult &) {});
	audit.denied(refusal("10.0.0.1"), false);
	QVERIFY2(!err.text().contains("audit_entry_lost"),
			qPrintable(err.text()));
	audit.tick(DeniedLimit::Clock::now() + DeniedLimit::window * 2);
	slow.end();
	worker.call([]() { return QJsonObject(); }, 0, true);
	QCOMPARE(err.text().count("(rate_limited_total)"), 1);
	worker.shutdown([]() { return QJsonObject(); });
}

/* refusals on EST over the limit do not hide the one on REST (BTD-357) */
void test_worker::listenersAreLimitedApart()
{
	DbWorker worker("env:XCA_TEST_NO_PASSWORD", 10);
	worker.start();
	Config c = config(100);
	AuthAudit audit(worker, c);
	Stderr err;
	for (int i = 0; i < 5; i++)
		audit.denied(refusal("10.0.0.1", Listener::est));
	QCOMPARE(err.text().count("(tls_handshake_failed)"), 1);
	audit.denied(refusal("10.0.0.1"));
	QCOMPARE(err.text().count("(tls_handshake_failed)"), 2);
	/* one summary: REST has nothing to sum up */
	audit.tick(DeniedLimit::Clock::now() + DeniedLimit::window * 2);
	worker.call([]() { return QJsonObject(); });
	QCOMPARE(err.text().count("(rate_limited)"), 1);
	worker.shutdown([]() { return QJsonObject(); });
}

QTEST_GUILESS_MAIN(test_worker)
#include "test_worker.moc"
