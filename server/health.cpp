/* vi: set sw=4 ts=4:
 *
 * The health listener of xca-server (BTD-163), see health.h.
 */

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <list>
#include <string>
#include <thread>
#include <vector>

#include <poll.h>
#include <sys/socket.h>

#include "config.h"
#include "crl_scheduler.h"
#include "health.h"
#include "session.h"
#include "worker.h"
#ifdef BXC_PKI_TEST_SEAMS
#include "test_seams.h"
#endif
/* last: sys/param.h of the header redefines MIN of lib/base.h (routes.cpp) */
#include "routes.h"

namespace xcaserver {

namespace {

using Clock = std::chrono::steady_clock;

/* The connections of the health listener, see health.h. The accept loop of
 * the library runs its job (process_and_close_socket) at once on its own
 * thread, which only puts the connection here; the threads of the pool get it
 * when its whole header has arrived */
class HealthServer final : public httplib::Server
{
	class Gate final : public httplib::TaskQueue
	{
		class Silent
		{
		  public:
			socket_t sock;
			Clock::time_point deadline;
			/* it has sent a part of the header: its socket stays
			 * readable, so it is looked at every tick */
			bool started;
		};
		enum Header { complete, incomplete, gone };

		static const size_t silentMax = 16;
		static const int tickMs = 20;

		HealthServer &server;
		httplib::ThreadPool pool{ 4, 4, 16 };
		std::mutex mutex{};
		std::condition_variable cv{};
		/* the oldest first */
		std::list<Silent> silent{};
		bool stopping{};
		std::thread gate{};

		/* Looks at what has arrived without taking it */
		static Header look(socket_t sock)
		{
			char data[8192];
			ssize_t n = recv(sock, data, sizeof data,
					MSG_PEEK | MSG_DONTWAIT);
			if (n < 0)
				return errno == EAGAIN || errno == EWOULDBLOCK ||
					errno == EINTR ? incomplete : gone;
			if (std::string(data, size_t(n)).find("\r\n\r\n") !=
					std::string::npos)
				return complete;
			/* closed, or no header of a probe */
			return n == 0 || size_t(n) == sizeof data ? gone :
						incomplete;
		}
		static void close(socket_t sock)
		{
			httplib::detail::shutdown_socket(sock);
			httplib::detail::close_socket(sock);
		}
		void run(socket_t sock)
		{
			if (!pool.enqueue([this, sock]() {
					server.answer(sock); }))
				close(sock);
		}
		/* Hands on or closes what does not wait any more; the mutex
		 * is held */
		void sweep()
		{
			Clock::time_point now = Clock::now();
			for (auto it = silent.begin(); it != silent.end();) {
				Header h = look(it->sock);
				if (h == incomplete && now < it->deadline) {
					char c;
					it->started = recv(it->sock, &c, 1,
						MSG_PEEK | MSG_DONTWAIT) > 0;
					++it;
					continue;
				}
				if (h == complete)
					run(it->sock);
				else
					close(it->sock);
				it = silent.erase(it);
			}
		}
		void loop()
		{
			std::vector<pollfd> fds;
			std::unique_lock<std::mutex> lock(mutex);
			for (;;) {
				cv.wait(lock, [this]() {
					return stopping || !silent.empty();
				});
				if (stopping)
					return;
				fds.clear();
				for (const Silent &s : silent)
					if (!s.started)
						fds.push_back(pollfd{ s.sock,
								POLLIN, 0 });
				/* one closed or accepted meanwhile is seen at
				 * the next tick */
				lock.unlock();
				poll(fds.data(), nfds_t(fds.size()), tickMs);
				lock.lock();
				sweep();
			}
		}

	  public:
		explicit Gate(HealthServer &s) : server(s)
		{
			gate = std::thread([this]() { loop(); });
			server.gate = this;
		}
		~Gate() override
		{
			shutdown();
		}
		bool enqueue(std::function<void()> fn) override
		{
			fn();
			return true;
		}
		/* on the accept thread */
		void admit(socket_t sock)
		{
			{
				std::lock_guard<std::mutex> lock(mutex);
				/* a probe whose request has arrived meanwhile
				 * does not lose its place */
				if (silent.size() >= silentMax)
					sweep();
				if (silent.size() >= silentMax) {
					close(silent.front().sock);
					silent.pop_front();
				}
				silent.push_back(Silent{ sock, Clock::now() +
					server.headerTimeout, false });
			}
			cv.notify_one();
		}
		void shutdown() override
		{
			{
				std::lock_guard<std::mutex> lock(mutex);
				if (stopping)
					return;
				stopping = true;
			}
			cv.notify_one();
			gate.join();
			for (const Silent &s : silent)
				close(s.sock);
			silent.clear();
			pool.shutdown();
			server.gate = nullptr;
		}
	};

	const std::chrono::seconds headerTimeout;
	/* the task queue of the running listen, owned by the library */
	Gate *gate{};

	bool process_and_close_socket(socket_t sock) override
	{
		gate->admit(sock);
		return true;
	}
	/* on a thread of the pool: the one request of sock, which has its
	 * whole header, and its answer */
	void answer(socket_t sock)
	{
		std::string peer, local;
		int peerPort = 0, localPort = 0;
		httplib::detail::get_remote_ip_and_port(sock, peer, peerPort);
		httplib::detail::get_local_ip_and_port(sock, local, localPort);
		serve_guarded([&]() {
			httplib::detail::SocketStream strm(sock,
				read_timeout_sec_, read_timeout_usec_,
				write_timeout_sec_, write_timeout_usec_);
			bool closed = false;
			return process_request(strm, peer, peerPort, local,
				localPort, true, closed, nullptr);
		});
		httplib::detail::drain_and_close_socket(sock);
	}

  public:
	explicit HealthServer(std::chrono::seconds timeout)
		: headerTimeout(timeout)
	{
		new_task_queue = [this]() { return new Gate(*this); };
	}
};

}

Readiness::Readiness(DbWorker &w, qint64 jobTimeoutS)
	: worker(w), timeoutS(std::max<qint64>(1, std::min<qint64>(jobTimeoutS, 2))),
	  pending(std::make_shared<Pending>())
{
}

/* The answer of the job that is pending, or of a new one: a stuck worker does
 * not fill its queue with probes */
std::shared_future<bool> Readiness::ask()
{
	std::shared_ptr<Pending> p = pending;
	auto promise = std::make_shared<std::promise<bool>>();
	{
		std::lock_guard<std::mutex> lock(p->mutex);
		if (p->active)
			return p->answer;
		p->active = true;
		p->answer = promise->get_future().share();
	}
	std::shared_future<bool> answer = p->answer;
	DbWorker *db = &worker;
	auto finish = [p, promise, db](const JobResult &r) {
		{
			/* who comes from here on gets a new job */
			std::lock_guard<std::mutex> lock(p->mutex);
			p->active = false;
		}
		db->count(r);
		promise->set_value(r.state == JobResult::done &&
				!r.body["read_only"].toBool());
	};
	JobResult r;
	r.state = worker.submit(readyJob, finish);
	if (r.state != JobResult::done)
		finish(r);
	return answer;
}

bool Readiness::ready()
{
	if (!started)
		return false;
	class Place
	{
		std::atomic<int> &count;

	  public:
		const int number;
		explicit Place(std::atomic<int> &c) : count(c), number(++c) { }
		~Place() { --count; }
	} place(waiting);
	if (place.number > waitingMax)
		return false;
	std::shared_future<bool> answer = ask();
	return answer.wait_for(std::chrono::seconds(timeoutS)) ==
			std::future_status::ready && answer.get();
}

std::unique_ptr<httplib::Server> healthServer(Readiness &readiness,
		DbWorker &worker, const Limits &limits,
		const CrlScheduler &crls)
{
	std::chrono::seconds readTimeout(std::min<qint64>(
						limits.readTimeoutS, 2));
	std::unique_ptr<httplib::Server> health(new HealthServer(readTimeout));
	httplib::Server &srv = *health;
	(void)worker;
	srv.set_read_timeout(time_t(readTimeout.count()), 0);
	srv.set_write_timeout(time_t(std::min<qint64>(limits.writeTimeoutS, 2)), 0);
	srv.set_socket_options(exclusivePort);
	/* no request has a body here */
	srv.set_payload_max_length(1);
	srv.set_pre_routing_handler([&readiness, &worker, &crls](
			const httplib::Request &req, httplib::Response &res) {
		(void)worker;
		bool get = req.method == "GET";
		if (get && req.path == "/health") {
			res.status = 200;
			res.set_content(crls.attention() ?
				"{\"status\":\"ok\",\"crl\":\"attention\"}" :
				"{\"status\":\"ok\"}", "application/json");
		} else if (get && req.path == "/ready") {
			bool ok = readiness.ready();
			res.status = ok ? 200 : 503;
			res.set_content(ok ? "{\"status\":\"ok\"}" :
				"{\"status\":\"not_ready\"}", "application/json");
#ifdef BXC_PKI_TEST_SEAMS
		} else if (ServerTestSeams::handle(req, res, worker)) {
#endif
		} else {
			res.status = 404;
		}
		return httplib::Server::HandlerResponse::Handled;
	});
	srv.set_error_handler([](const httplib::Request &, httplib::Response &) {
		/* the library's own answers (400, 413, 408) stay without a
		 * body; /ready keeps its 503 body */
		return httplib::Server::HandlerResponse::Handled;
	});
	return health;
}

}
