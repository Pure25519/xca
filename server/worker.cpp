/* vi: set sw=4 ts=4:
 *
 * The DB worker of xca-server (BTD-154), see worker.h.
 */

#include "worker.h"

#include <atomic>
#include <chrono>
#include <exception>

#include <QObject>

#include "lib/PwDialogCore.h"
#include "lib/entropy.h"
#include "lib/exception.h"
#include "lib/json_report.h"
#include "lib/pass_info.h"

namespace xcaserver {

thread_local bool DbWorker::onWorker = false;

DbWorker::DbWorker(const QString &source, size_t max)
	: passwordSource(source), queueMax(max)
{
	setObjectName("xca-server DB worker");
}

DbWorker::~DbWorker()
{
	if (isRunning())
		shutdown([]() { return QJsonObject(); });
}

JobResult DbWorker::execute(const Job &job)
{
	JobResult r;
	try {
		r.body = job();
		return r;
	} catch (errorEx &err) {
		QJsonObject e = JsonReport::error(err);
		r.code = e["code"].toString();
		r.detail = e["detail"].toString();
	} catch (enum open_result res) {
		if (res == open_abort) {
			r.code = "no_database";
			r.detail = QObject::tr("The database was not opened");
		} else {
			r.code = "missing_password";
			r.detail = QObject::tr("The database password input "
						"was cancelled");
		}
	} catch (std::exception &e) {
		r.code = "internal_error";
		r.detail = QString::fromLocal8Bit(e.what());
	} catch (...) {
		r.code = "internal_error";
		r.detail = QObject::tr("Unknown error");
	}
	r.state = JobResult::failed;
	return r;
}

void DbWorker::run()
{
	onWorker = true;
	/* The database password for every request of this thread: the
	 * open, and keys protected by the database password later on */
	PasswordSourceScope password(pass_info::DatabasePassword,
				passwordSource);
	Entropy entropy;
	for (;;) {
		Task task;
		{
			std::unique_lock<std::mutex> lock(mutex);
			cv.wait(lock, [this] {
				return stopping || !queue.empty();
			});
			if (queue.empty())
				return;
			task = std::move(queue.front());
			queue.pop_front();
		}
		task.finish(execute(task.job));
	}
}

JobResult DbWorker::count(JobResult r)
{
	ended[r.state]++;
	return r;
}

size_t DbWorker::queued()
{
	std::lock_guard<std::mutex> lock(mutex);
	return queue.size();
}

enum JobResult::state DbWorker::submit(Job job, Finish finish, bool beyondMax)
{
	{
		std::lock_guard<std::mutex> lock(mutex);
		if (stopping)
			return JobResult::stopping;
		if (!beyondMax && queue.size() >= queueMax)
			return JobResult::queueFull;
		queue.push_back(Task{ std::move(job), std::move(finish) });
	}
	cv.notify_one();
	return JobResult::done;
}

JobResult DbWorker::call(Job job, qint64 timeoutS, bool beyondMax)
{
	JobResult r;
	auto promise = std::make_shared<std::promise<JobResult>>();
	std::future<JobResult> result = promise->get_future();
	r.state = submit(std::move(job), [promise](const JobResult &done) {
		promise->set_value(done);
	}, beyondMax);
	if (r.state != JobResult::done)
		return count(r);
	if (timeoutS > 0 && result.wait_for(std::chrono::seconds(timeoutS)) !=
				std::future_status::ready) {
		/* the job finishes on the worker; its promise is kept alive
		 * by the task */
		r.state = JobResult::timedOut;
		return count(r);
	}
	return count(result.get());
}

JobResult DbWorker::read(Job job, qint64 timeoutS)
{
	auto given_up = std::make_shared<std::atomic<bool>>(false);
	JobResult r = call([job = std::move(job), given_up]() {
		return *given_up ? QJsonObject() : job();
	}, timeoutS);
	if (r.state == JobResult::timedOut)
		*given_up = true;
	return r;
}

JobResult DbWorker::shutdown(Job last)
{
	if (!isRunning()) {
		JobResult r;
		r.state = JobResult::stopping;
		return r;
	}
	auto promise = std::make_shared<std::promise<JobResult>>();
	std::future<JobResult> result = promise->get_future();
	std::deque<Task> refused;
	{
		std::lock_guard<std::mutex> lock(mutex);
		stopping = true;
		refused.swap(queue);
		queue.push_back(Task{ std::move(last),
			[promise](const JobResult &done) {
				promise->set_value(done);
			} });
	}
	cv.notify_one();
	JobResult stopped;
	stopped.state = JobResult::stopping;
	for (const Task &t : refused)
		t.finish(stopped);
	JobResult r = result.get();
	wait();
	return r;
}

}
