/* vi: set sw=4 ts=4:
 *
 * The connections of xca-server (BTD-304), see connections.h.
 */

#include "connections.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

#include <fcntl.h>
#include <poll.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/err.h>

#include <QJsonObject>
#include <QObject>

#include "lib/json_report.h"

#include "config.h"
#include "peer_group.h"
#include "routes.h"

namespace xcaserver {

namespace {

using Clock = std::chrono::steady_clock;

/* A log line of the refused connections at most once a second, with their
 * number: an attacker decides how often it happens */
class Throttled
{
  public:
	Throttled(const char *c, Listener l, const QString &t)
		: code(c), listener(listenerName(l)), text(t) { }

	/* one more refusal; detail is what the text says about it */
	void hit(const QString &detail = QString())
	{
		std::lock_guard<std::mutex> lock(mutex);
		count++;
		last = detail;
		emitLocked(false);
	}
	void flush(bool force)
	{
		std::lock_guard<std::mutex> lock(mutex);
		emitLocked(force);
	}

  private:
	void emitLocked(bool force)
	{
		Clock::time_point now = Clock::now();
		if (!count || (!force && now < next))
			return;
		QString d = text;
		d.replace("{n}", QString::number(count))
			.replace("{peer}", last);
		QJsonObject o = JsonReport::error(code, d);
		o["listener"] = listener;
		JsonReport::write(stderr, o);
		count = 0;
		next = now + std::chrono::seconds(1);
	}

	const char *code;
	const QString listener;
	const QString text;
	std::mutex mutex{};
	QString last{};
	qulonglong count{};
	Clock::time_point next{};
};

/* The member of xca-server.json with the limits of a listener */
QString limitsOf(Listener l)
{
	return l == Listener::rest ? QString("limits") :
			QString("%1.limits").arg(listenerName(l));
}

/* A non-blocking close-on-exec pipe; macOS has no pipe2() */
bool makePipe(int fds[2])
{
	if (::pipe(fds) != 0)
		return false;
	for (int i = 0; i < 2; i++)
		if (fcntl(fds[i], F_SETFD, FD_CLOEXEC) != 0 ||
		    fcntl(fds[i], F_SETFL, O_NONBLOCK) != 0)
			return false;
	return true;
}

/* Waits for events on fd until the deadline; false at the deadline, on an
 * error and once stopFd (if not -1) is readable */
bool waitFor(int fd, short events, Clock::time_point deadline, int stopFd)
{
	for (;;) {
		auto left = std::chrono::duration_cast<
			std::chrono::milliseconds>(deadline - Clock::now())
			.count();
		if (left <= 0)
			return false;
		pollfd p[2] = { { fd, events, 0 }, { stopFd, POLLIN, 0 } };
		int n = poll(p, stopFd < 0 ? 1 : 2,
				int(std::min<long long>(left + 1, 60000)));
		if (n < 0 && errno != EINTR)
			return false;
		if (n <= 0)
			continue;
		if (stopFd >= 0 && p[1].revents)
			return false;
		return true;
	}
}

}

/* The peer has closed the connection or its half of it. The unread
 * close_notify of TLS hides that from httplib::detail::is_socket_alive() */
static bool peerGone(int fd)
{
#ifdef POLLRDHUP
	const short closed = POLLRDHUP;
#else
	const short closed = 0;
#endif
	pollfd p{ fd, closed, 0 };
	return poll(&p, 1, 0) > 0 &&
		(p.revents & (closed | POLLHUP | POLLERR));
}

/* A short answer can be sent without waiting for the peer */
static bool writable(int fd)
{
	pollfd p{ fd, POLLOUT, 0 };
	return poll(&p, 1, 0) > 0 && (p.revents & POLLOUT);
}

bool reserveDescriptors(qint64 connections, QString *why)
{
	/* one per connection, and the listeners, the database with its
	 * journal, the pipes and the log */
	const rlim_t need = rlim_t(connections + 96);
	rlimit r{};
	if (getrlimit(RLIMIT_NOFILE, &r) == 0) {
		if (r.rlim_cur >= need)
			return true;
		r.rlim_cur = need;
		if (setrlimit(RLIMIT_NOFILE, &r) == 0)
			return true;
		getrlimit(RLIMIT_NOFILE, &r);
	}
	*why = QObject::tr("worker_threads + accept_queue_max connections "
		"of all listeners need %1 file descriptors, the limit of this "
		"process is %2 and cannot be raised (ulimit -n)")
		.arg(qulonglong(need)).arg(qulonglong(r.rlim_max));
	return false;
}

/* One accepted connection. It waits for the peer (at the gate) or for a
 * worker, or a worker has it */
class ListenerServer::Connection
{
  public:
	enum State { handshake, idle, request };

	int fd{ -1 };
	SSL *ssl{};
	std::string peer{};
	/* what it is counted under, see peerGroup() */
	std::string group{};
	int peerPort{};
	std::string local{};
	int localPort{};
	State state{ handshake };
	short events{ POLLIN };
	/* older ones have smaller ones: the order of the accepts, and a new
	 * one after each request */
	unsigned long long number{};
	/* it showed a client certificate that passed the verification */
	bool certificate{};
	/* when the gate closes it, set by expire() */
	Clock::time_point deadline{};
	/* how much later than that the waits for a worker may make it */
	Clock::duration credit{};
	/* since when it waits for a worker */
	Clock::time_point queued{};
	size_t served{};
	/* whose requests share the workers: the client certificate, without
	 * one the peer group; set after the handshake */
	std::string client{};
	/* the whole header has arrived: it waits only for its share */
	bool whole{};
	/* plaintext read ahead of the parser, from offset on */
	std::string buffer{};
	size_t offset{};
	/* no end of a header starts before this */
	size_t scanned{};
	/* EST and HTTP, once the header is there: the bytes of the whole
	 * request, or the status that answers it without its body */
	size_t need{};
	int refusal{};
	/* the refusal is sent; what still comes is read and forgotten */
	bool refused{};

	bool hasBuffered() const { return offset < buffer.size(); }

	/* One step on the non-blocking connection, with or without TLS: the
	 * number of bytes, 0 if the peer has closed it, else -1 and in *want
	 * the event to wait for, 0 for an error */
	ssize_t receive(char *ptr, int len, short *want)
	{
		*want = 0;
		if (ssl) {
			ERR_clear_error();
			return result(SSL_read(ssl, ptr, len), want);
		}
		ssize_t n;
		do {
			n = ::recv(fd, ptr, size_t(len), 0);
		} while (n < 0 && errno == EINTR);
		if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
			*want = POLLIN;
		return n;
	}
	ssize_t send(const char *ptr, int len, short *want)
	{
		*want = 0;
		if (ssl) {
			ERR_clear_error();
			return result(SSL_write(ssl, ptr, len), want);
		}
		ssize_t n;
		do {
			/* the library ignores SIGPIPE */
			n = ::send(fd, ptr, size_t(len), 0);
		} while (n < 0 && errno == EINTR);
		if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
			*want = POLLOUT;
		return n;
	}
	/* bytes that poll() does not show */
	bool pending() const { return ssl && SSL_has_pending(ssl); }

  private:
	ssize_t result(int n, short *want)
	{
		if (n > 0)
			return n;
		int err = SSL_get_error(ssl, n);
		ERR_clear_error();
		*want = err == SSL_ERROR_WANT_READ ? POLLIN :
			err == SSL_ERROR_WANT_WRITE ? POLLOUT : 0;
		return err == SSL_ERROR_ZERO_RETURN ? 0 : -1;
	}
};

/* The stream of one request and its response over the non-blocking
 * connection, with a deadline for all reads and one for all writes. taken:
 * the whole request is in the buffer (Connection::need), nothing is read from
 * the connection nor from the request behind it */
class ListenerServer::Stream final : public httplib::Stream
{
  public:
	Stream(Connection &conn, int stop, const std::atomic<bool> &isStopping,
			std::chrono::seconds write, bool taken)
		: c(conn), stopFd(stop), stopping(isStopping),
		  writeTimeout(write), bufferOnly(taken)
	{
	}
	using httplib::Stream::write;

	void begin(Clock::time_point deadline)
	{
		start = Clock::now();
		fromSocket = false;
		readDeadline = deadline;
		writeDeadline = Clock::time_point();
		error_ = httplib::Error::Success;
	}

	bool is_readable() const override
	{
		return bufferOnly ? c.offset < c.need : c.hasBuffered() ||
				(c.ssl && SSL_pending(c.ssl) > 0);
	}
	bool wait_readable() const override
	{
		return is_readable() || (!bufferOnly &&
			waitFor(c.fd, POLLIN, readDeadline, stopFd));
	}
	bool wait_writable() const override
	{
		return waitFor(c.fd, POLLOUT, writeEnd(), -1) &&
			is_peer_alive();
	}
	bool is_peer_alive() const override
	{
		return httplib::detail::is_socket_alive(c.fd);
	}

	ssize_t read(char *ptr, size_t size) override
	{
		int len = int(std::min<size_t>(size, 1 << 20));
		size_t end = bufferOnly ? c.need : c.buffer.size();
		if (c.offset < end) {
			size_t n = std::min(size_t(len), end - c.offset);
			c.buffer.copy(ptr, n, c.offset);
			c.offset += n;
			return ssize_t(n);
		}
		if (bufferOnly) {
			ranDry = true;
			error_ = httplib::Error::Read;
			return -1;
		}
		/* the header was read ahead: what the server did until the
		 * body is read, such as writing auth.login, is not the peer's
		 * time. Once per request */
		if (!fromSocket) {
			fromSocket = true;
			readDeadline += Clock::now() - start;
		}
		for (;;) {
			/* also when there is always something to read */
			if (stopping || Clock::now() >= readDeadline) {
				error_ = httplib::Error::Timeout;
				return -1;
			}
			short want;
			ssize_t n = c.receive(ptr, len, &want);
			if (n > 0)
				return n;
			if (n == 0) {
				error_ = httplib::Error::ConnectionClosed;
				return 0;
			}
			if (!want) {
				error_ = httplib::Error::Read;
				return -1;
			}
			if (!waitFor(c.fd, want, readDeadline, stopFd)) {
				error_ = httplib::Error::Timeout;
				return -1;
			}
		}
	}

	ssize_t write(const char *ptr, size_t size) override
	{
		/* a status line starts a response and its deadline: the one of
		 * "100 Continue" does not count for the final response */
		if (size >= 9 && !std::memcmp(ptr, "HTTP/1.1 ", 9))
			writeDeadline = Clock::time_point();
		Clock::time_point end = writeEnd();
		int len = int(std::min<size_t>(size, 1 << 20));
		for (;;) {
			if (Clock::now() >= end)
				return -1;
			short want;
			ssize_t n = c.send(ptr, len, &want);
			if (n > 0)
				return n;
			if (!want || !waitFor(c.fd, want, end, -1))
				return -1;
		}
	}

	void get_remote_ip_and_port(std::string &ip, int &port) const override
	{
		ip = c.peer;
		port = c.peerPort;
	}
	void get_local_ip_and_port(std::string &ip, int &port) const override
	{
		ip = c.local;
		port = c.localPort;
	}
	socket_t socket() const override { return c.fd; }
	/* the parser has taken the request as the gate has: it wanted no more,
	 * and left nothing of it. Else what follows is not another request */
	bool agreed() const
	{
		return !bufferOnly || (!ranDry && c.offset == c.need);
	}
	time_t duration() const override
	{
		return time_t(std::chrono::duration_cast<
			std::chrono::milliseconds>(Clock::now() - start)
			.count());
	}
	/* set_max_timeout is not overridden: the deadline of begin() covers
	 * the headers and the body */

  private:
	/* the response deadline starts with its status line */
	Clock::time_point writeEnd() const
	{
		if (writeDeadline == Clock::time_point())
			writeDeadline = Clock::now() + writeTimeout;
		return writeDeadline;
	}

	Connection &c;
	const int stopFd;
	const std::atomic<bool> &stopping;
	const std::chrono::seconds writeTimeout;
	const bool bufferOnly;
	bool ranDry{};
	Clock::time_point start{};
	/* a read of this request has gone to the socket */
	bool fromSocket{};
	Clock::time_point readDeadline{};
	mutable Clock::time_point writeDeadline{};
};

/* The task queue the library's accept loop sees: its job (the call of
 * process_and_close_socket) runs on the accept thread and only admits the
 * connection; the workers and the gate are here. A connection is counted
 * until its descriptor is closed, and drop() is what closes it */
class ListenerServer::Front final : public httplib::TaskQueue
{
  public:
	explicit Front(ListenerServer &s)
		: server(s),
		  rest(s.kind == Listener::rest),
		  headerCap(std::max<size_t>(2 * s.headerMax, 65536)),
		  readTimeout(s.read_timeout_sec_),
		  jobTimeout(s.jobTimeout),
		  maxRequests(s.threads > 2 ? s.threads - 1 : s.threads),
		  maxPerClient(s.threads > 2 ? s.threads / 2 : s.threads),
		  maxCredit(s.read_timeout_sec_ *
				  time_t((2 * s.threads + s.queue - 1) /
					 s.threads)),
		  writeTimeout(s.write_timeout_sec_),
		  idleTimeout(s.keep_alive_timeout_sec_),
		  full("accept_queue_full", s.kind, QObject::tr("{n} "
			"connection(s) closed: all %1 open connections "
			"(%2.worker_threads and %2.accept_queue_max) are in "
			"use").arg(s.threads + s.queue).arg(limitsOf(s.kind))),
		  peerFull("peer_connections_full", s.kind, QObject::tr(
			"{n} connection(s) closed: the peer {peer} has %1 open "
			"connections (%2.connections_per_peer_max)")
			.arg(s.perPeer).arg(limitsOf(s.kind)))
	{
		if (!makePipe(wakePipe) || !makePipe(stopPipe))
			throw std::runtime_error("pipe");
		gate = std::thread([this]() { loop(); });
		for (size_t i = 0; i < s.threads; i++)
			workers.emplace_back([this]() { work(); });
		server.front = this;
	}
	~Front() override
	{
		shutdown();
		for (int fd : { wakePipe[0], wakePipe[1], stopPipe[0],
				stopPipe[1] })
			::close(fd);
	}

	bool enqueue(std::function<void()> fn) override
	{
		fn();
		return true;
	}

	void shutdown() override
	{
		{
			std::lock_guard<std::mutex> lock(mutex);
			if (stopping)
				return;
			stopping = true;
		}
		/* never read: every wait that watches it ends */
		signal(stopPipe[1]);
		signal(wakePipe[1]);
		cv.notify_all();
		gate.join();
		/* before the workers end: a request may still take long.
		 * Nothing is added to these any more */
		Held over;
		{
			std::lock_guard<std::mutex> lock(mutex);
			over.splice(over.end(), waiting);
			over.splice(over.end(), ready);
		}
		for (auto &c : over)
			drop(std::move(c));
		for (std::thread &w : workers)
			w.join();
		full.flush(true);
		peerFull.flush(true);
		server.front = nullptr;
	}

	/* on the accept thread, the only one that adds connections */
	void admit(int fd)
	{
		auto c = std::make_unique<Connection>();
		c->fd = fd;
		httplib::detail::get_remote_ip_and_port(fd, c->peer,
							c->peerPort);
		/* reset before it was accepted: no peer to count */
		if (c->peer.empty()) {
			httplib::detail::close_socket(fd);
			return;
		}
		c->group = peerGroup(c->peer);
		std::unique_ptr<Connection> victim;
		Throttled *over = nullptr;
		{
			std::lock_guard<std::mutex> lock(mutex);
			auto it = peers.find(c->group);
			if (it != peers.end() && it->second >= server.perPeer)
				over = &peerFull;
			else if (open >= server.threads + server.queue)
				over = &full;
			if (over)
				victim = evict(over == &peerFull ?
						c->group : std::string());
		}
		if (over)
			over->hit(over == &peerFull ?
				QString::fromStdString(c->peer) : QString());
		if (victim)
			drop(std::move(victim));
		else if (over) {
			httplib::detail::shutdown_socket(fd);
			httplib::detail::close_socket(fd);
			return;
		}
		{
			std::lock_guard<std::mutex> lock(mutex);
			open++;
			peers[c->group]++;
			c->number = ++numbers;
		}
		httplib::detail::get_local_ip_and_port(fd, c->local,
							c->localPort);
		httplib::detail::set_nonblocking(fd, true);
		if (server.kind == Listener::http) {
			c->state = Connection::idle;
			c->client = clientOf(nullptr, c->group);
		} else {
			c->ssl = server.newSession(fd);
			if (!c->ssl) {
				drop(std::move(c));
				return;
			}
			SSL_set_accept_state(c->ssl);
		}
		expire(*c, readTimeout);
		park(std::move(c));
	}

	size_t waitingRequests()
	{
		std::lock_guard<std::mutex> lock(mutex);
		return size_t(std::count_if(ready.begin(), ready.end(),
			[](const std::unique_ptr<Connection> &c) {
				return c->whole;
			}));
	}

  private:
	using Held = std::list<std::unique_ptr<Connection>>;

	/* Takes out the connection that makes room, if any; the mutex is
	 * held. One that has proved nothing: it waits without a client
	 * certificate, for the peer, or for a worker to go on with its
	 * handshake or to forget what follows a refusal. Of the peer group, or else of the group with the most
	 * of these, so that a peer with one is the last to lose it; there
	 * the oldest */
	std::unique_ptr<Connection> evict(const std::string &group)
	{
		std::map<std::string, size_t> candidates;
		auto mayGo = [&group](const Connection &c, bool queued) {
			return !c.certificate &&
				(!queued || c.refused ||
				 c.state == Connection::handshake) &&
				(group.empty() || c.group == group);
		};
		for (Held *held : { &waiting, &ready })
			for (const auto &c : *held)
				if (mayGo(*c, held == &ready))
					candidates[c->group]++;
		Held *from = nullptr;
		Held::iterator best;
		size_t most = 0;
		for (Held *held : { &waiting, &ready }) {
			for (auto it = held->begin(); it != held->end(); ++it) {
				const Connection &c = **it;
				if (!mayGo(c, held == &ready))
					continue;
				size_t n = candidates[c.group];
				if (from && (n < most || (n == most &&
					    c.number > (*best)->number)))
					continue;
				from = held;
				best = it;
				most = n;
			}
		}
		if (!from)
			return nullptr;
		std::unique_ptr<Connection> c = std::move(*best);
		from->erase(best);
		return c;
	}

	static void signal(int fd)
	{
		/* a full pipe is signalled already */
		ssize_t n = ::write(fd, "x", 1);
		(void)n;
	}

	void drop(std::unique_ptr<Connection> c)
	{
		if (c->ssl) {
			if (c->state != Connection::handshake) {
				ERR_clear_error();
				SSL_shutdown(c->ssl);
				ERR_clear_error();
			}
			httplib::tls::free_session(c->ssl);
		}
		httplib::detail::shutdown_socket(c->fd);
		httplib::detail::close_socket(c->fd);
		std::lock_guard<std::mutex> lock(mutex);
		open--;
		auto it = peers.find(c->group);
		if (it != peers.end() && !--it->second)
			peers.erase(it);
	}

	/* hands a connection that waits for its peer to the gate */
	void park(std::unique_ptr<Connection> c)
	{
		{
			std::lock_guard<std::mutex> lock(mutex);
			if (!stopping) {
				waiting.push_back(std::move(c));
				signal(wakePipe[1]);
				return;
			}
		}
		drop(std::move(c));
	}

	/* puts a connection behind those that wait for a worker; the mutex
	 * is held */
	void queueLocked(std::unique_ptr<Connection> c)
	{
		c->queued = Clock::now();
		ready.push_back(std::move(c));
		cv.notify_one();
	}

	/* Whether a worker may take c now: a request within the share of its
	 * client, and one worker stays free for the handshakes, the headers
	 * and /v1/health (BTD-156). The mutex is held */
	bool mayRun(const Connection &c) const
	{
		if (!c.whole)
			return true;
		auto it = running.find(c.client);
		return requests < maxRequests &&
			(it == running.end() || it->second < maxPerClient);
	}
	Held::iterator nextLocked()
	{
		return std::find_if(ready.begin(), ready.end(),
			[this](const std::unique_ptr<Connection> &c) {
				return mayRun(*c);
			});
	}
	/* the mutex is held */
	void beginRequest(const Connection &c)
	{
		requests++;
		running[c.client]++;
	}
	void endRequest(const Connection &c)
	{
		{
			std::lock_guard<std::mutex> lock(mutex);
			requests--;
			auto it = running.find(c.client);
			if (!--it->second)
				running.erase(it);
		}
		/* a request that waited for its share may run now */
		cv.notify_all();
	}

	/* the gate thread */
	void loop()
	{
		std::vector<pollfd> fds;
		std::vector<unsigned long long> polled;
		std::unordered_set<unsigned long long> signalled;
		for (;;) {
			full.flush(false);
			peerFull.flush(false);

			Clock::time_point now = Clock::now();
			Clock::time_point next = now + std::chrono::seconds(1);
			fds.assign(1, pollfd{ wakePipe[0], POLLIN, 0 });
			polled.clear();
			{
				std::lock_guard<std::mutex> lock(mutex);
				if (stopping)
					break;
				for (const auto &c : waiting) {
					fds.push_back(pollfd{ c->fd,
							c->events, 0 });
					polled.push_back(c->number);
					next = std::min(next, c->deadline);
				}
			}
			auto ms = std::chrono::duration_cast<
				std::chrono::milliseconds>(next - now).count();
			if (poll(fds.data(), nfds_t(fds.size()),
					int(std::max<long long>(ms + 1, 0))) < 0) {
				/* no events, but the deadlines still count */
				for (pollfd &p : fds)
					p.revents = 0;
				if (errno != EINTR)
					std::this_thread::sleep_for(
						std::chrono::milliseconds(10));
			}
			if (fds[0].revents) {
				char buf[64];
				while (::read(wakePipe[0], buf, sizeof buf) > 0)
					;
			}
			/* by number, not by fd: admit() may have closed one
			 * meanwhile and the fd may be another one's */
			signalled.clear();
			for (size_t i = 0; i < polled.size(); i++)
				if (fds[i + 1].revents)
					signalled.insert(polled[i]);

			now = Clock::now();
			Held expired;
			{
				std::lock_guard<std::mutex> lock(mutex);
				for (auto it = waiting.begin();
						it != waiting.end();) {
					auto c = it++;
					/* the deadline first: bytes do not
					 * extend it */
					if (now >= (*c)->deadline) {
						expired.splice(expired.end(),
								waiting, c);
					} else if (signalled.count(
							(*c)->number)) {
						/* the request starts with its
						 * first byte: the wait for a
						 * worker counts against its
						 * credit */
						if ((*c)->state ==
						    Connection::idle) {
							(*c)->state =
							Connection::request;
							expire(**c,
								readTimeout);
						}
						queueLocked(std::move(*c));
						waiting.erase(c);
					}
				}
			}
			for (auto &c : expired)
				drop(std::move(c));
		}
	}

	/* a worker thread */
	void work()
	{
		for (;;) {
			std::unique_ptr<Connection> c;
			{
				std::unique_lock<std::mutex> lock(mutex);
				cv.wait(lock, [this]() {
					return stopping ||
						nextLocked() != ready.end();
				});
				if (stopping)
					return;
				Held::iterator it = nextLocked();
				c = std::move(*it);
				ready.erase(it);
				if (c->whole)
					beginRequest(*c);
			}
			/* the wait for a worker is the server's time, not the
			 * peer's. Limited: a peer that sends a byte at a time
			 * is queued for each one. Not limited once the header
			 * is there: the peer waits for its share then */
			Clock::duration wait = Clock::now() - c->queued;
			if (!c->whole) {
				wait = std::min(c->credit, wait);
				c->credit -= wait;
			}
			c->deadline += wait;
			run(std::move(c));
		}
	}

	/* a new deadline; a full queue ahead, each entry a read_timeout_s
	 * long, is the longest wait for a worker it is credited with */
	void expire(Connection &c, std::chrono::seconds in)
	{
		c.deadline = Clock::now() + in;
		c.credit = maxCredit;
	}

	/* on a worker: bytes have arrived (or room to send) */
	void run(std::unique_ptr<Connection> c)
	{
		if (c->whole) {
			/* nobody waits for the answer any more */
			if (peerGone(c->fd)) {
				endRequest(*c);
				drop(std::move(c));
				return;
			}
			answer(std::move(c), true);
			return;
		}
		ERR_clear_error();
		if (c->state == Connection::handshake) {
			int r = SSL_accept(c->ssl);
			if (r != 1) {
				int err = SSL_get_error(c->ssl, r);
				ERR_clear_error();
				c->events = err == SSL_ERROR_WANT_WRITE ?
						POLLOUT : POLLIN;
				if (err == SSL_ERROR_WANT_READ ||
				    err == SSL_ERROR_WANT_WRITE)
					park(std::move(c));
				else
					drop(std::move(c));
				return;
			}
			/* without a certificate it stays evictable while it
			 * waits; that of an EST client proves nothing */
			X509 *cert = rest ? SSL_get0_peer_certificate(c->ssl) :
						nullptr;
			c->certificate = cert != nullptr;
			c->client = clientOf(cert, c->group);
			c->events = POLLIN;
			expire(*c, readTimeout);
			if (!c->pending()) {
				c->state = Connection::idle;
				park(std::move(c));
				return;
			}
			/* the first bytes of the request came with it */
			c->state = Connection::request;
		}
		serve(std::move(c));
	}

	enum Collected { complete, incomplete, gone };

	/* Reads what has arrived, without waiting: a request goes to the
	 * parser only with its whole header, so a peer that stops or drips
	 * in the request line or the headers holds no thread. On EST and HTTP
	 * only with its body, or with a refusal */
	Collected collect(Connection &c)
	{
		if (c.offset) {
			c.buffer.erase(0, c.offset);
			c.offset = 0;
			c.scanned = 0;
		}
		for (;;) {
			if (!c.need) {
				/* only what is new, so dripped bytes cost
				 * little */
				size_t end = c.buffer.find("\r\n\r\n",
							c.scanned);
				if (end != std::string::npos) {
					if (rest)
						return complete;
					if (!examine(c, end + 4))
						return gone;
				}
			}
			if (c.refusal || (c.need && c.buffer.size() >= c.need))
				return complete;
			if (!c.need) {
				c.scanned = c.buffer.size() < 3 ? 0 :
						c.buffer.size() - 3;
				if (c.buffer.size() > headerCap) {
					if (rest)
						return gone;
					c.refusal = 431;
					return complete;
				}
			}
			char data[4096];
			short want;
			ssize_t n = c.receive(data, sizeof data, &want);
			if (n > 0) {
				c.buffer.append(data, size_t(n));
				continue;
			}
			c.events = want == POLLOUT ? POLLOUT : POLLIN;
			return want ? incomplete : gone;
		}
	}

	/* The first size bytes of the buffer are a header: sets need or
	 * refusal, and lets the client go on that waits for "100 Continue".
	 * false: it does not take it. A line that the parser reads in another
	 * way can only make it want more than is there, see Stream */
	bool examine(Connection &c, size_t size)
	{
		if (size > server.headerMax) {
			c.refusal = 431;
			return true;
		}
		bool expects = false, coded = false, bad = false;
		std::string length;
		int lengths = 0;
		bool first = true, http10 = false;
		for (size_t pos = 0; pos < size;) {
			size_t lf = c.buffer.find('\n', pos);
			std::string s = c.buffer.substr(pos, lf - pos);
			pos = lf + 1;
			/* the parser skips such a line, but ends the header at
			 * an empty one after it */
			if (s.empty() || s.back() != '\r') {
				bad = true;
				break;
			}
			s.pop_back();
			std::transform(s.begin(), s.end(), s.begin(),
				[](unsigned char ch) {
					return char(std::tolower(ch)); });
			if (first) {
				/* the parser skips an empty line before it */
				first = s.empty();
				http10 = s.size() >= 9 && !s.compare(
					s.size() - 9, 9, " http/1.0");
				continue;
			}
			size_t colon = s.find(':');
			if (colon == std::string::npos)
				continue;
			std::string name = s.substr(0, colon);
			size_t from = s.find_first_not_of(" \t", colon + 1);
			std::string value = from == std::string::npos ? "" :
				s.substr(from, s.find_last_not_of(" \t") -
						from + 1);
			if (name == "content-length") {
				length = value;
				lengths++;
			} else if (name == "transfer-encoding") {
				coded = true;
			} else if (name == "expect") {
				expects = expects || value.find("100-continue")
						!= std::string::npos;
			}
		}
		if (bad || lengths > 1 || (lengths && (length.empty() ||
				length.find_first_not_of("0123456789") !=
				std::string::npos))) {
			c.refusal = 400;
			return true;
		}
		if (coded) {
			c.refusal = 411;
			return true;
		}
		length.erase(0, length.find_first_not_of('0'));
		/* 18 digits fit */
		unsigned long long body = length.empty() ? 0 :
			length.size() > 18 ? ~0ULL : std::stoull(length);
		if (body > server.payload_max_length_) {
			c.refusal = 413;
			return true;
		}
		c.need = size + size_t(body);
		return !expects || http10 || c.buffer.size() >= c.need ||
			sendNow(c, "HTTP/1.1 100 Continue\r\n\r\n");
	}

	/* A few bytes without waiting; false if the peer does not take them */
	static bool sendNow(Connection &c, const std::string &text)
	{
		short want;
		return c.send(text.data(), int(text.size()), &want) ==
				ssize_t(text.size());
	}

	/* on a worker: answers from the header and ends the connection. With
	 * unread bytes a close would reset it, and a client that still sends
	 * its body might never see the answer. So only this side is closed,
	 * and the gate waits for the peer to do the same, no longer than the
	 * deadline of the request. It stays evictable */
	void refuse(std::unique_ptr<Connection> c)
	{
		if (!c->refused) {
			c->refused = true;
			c->buffer = std::string();
			if (!sendNow(*c, "HTTP/1.1 " +
				std::to_string(c->refusal) + " " +
				httplib::status_message(c->refusal) +
				"\r\nConnection: close\r\n"
				"Content-Length: 0\r\n\r\n")) {
				drop(std::move(c));
				return;
			}
			if (c->ssl) {
				ERR_clear_error();
				SSL_shutdown(c->ssl);
				ERR_clear_error();
			}
			::shutdown(c->fd, SHUT_WR);
			c->events = POLLIN;
		}
		/* the bytes of TLS as they are; not for long at a time */
		char data[4096];
		ssize_t n = 1;
		for (int i = 0; i < 16 && n > 0; i++)
			n = ::recv(c->fd, data, sizeof data, 0);
		if (n > 0 || (n < 0 && (errno == EAGAIN ||
				errno == EWOULDBLOCK || errno == EINTR)))
			park(std::move(c));
		else
			drop(std::move(c));
	}

	static std::string clientOf(X509 *cert, const std::string &group)
	{
		unsigned char md[EVP_MAX_MD_SIZE];
		unsigned int len = 0;
		if (!cert || !X509_digest(cert, EVP_sha256(), md, &len))
			return "peer:" + group;
		return "cert:" + std::string(
				reinterpret_cast<const char *>(md), len);
	}

	/* A /v1/health without a body: its answer waits for the peer only,
	 * so it needs no share of the workers while the peer reads */
	static bool isHealth(const Connection &c)
	{
		std::string head = c.buffer.substr(0,
					c.buffer.find("\r\n\r\n"));
		if (head.compare(0, 15, "GET /v1/health ") &&
		    head.compare(0, 16, "HEAD /v1/health "))
			return false;
		std::transform(head.begin(), head.end(), head.begin(),
			[](unsigned char ch) { return char(std::tolower(ch)); });
		return head.find("\ncontent-length") == std::string::npos &&
			head.find("\ntransfer-encoding") == std::string::npos;
	}

	/* on a worker, in the state request: the header, then the request if
	 * its client has a share left */
	void serve(std::unique_ptr<Connection> c)
	{
		if (c->refused) {
			refuse(std::move(c));
			return;
		}
		Collected got = collect(*c);
		if (got == incomplete) {
			park(std::move(c));
			return;
		}
		if (got == gone) {
			drop(std::move(c));
			return;
		}
		if (c->refusal) {
			refuse(std::move(c));
			return;
		}
		bool counted = !rest || !isHealth(*c) || !writable(c->fd);
		if (counted) {
			std::lock_guard<std::mutex> lock(mutex);
			c->whole = true;
			c->queued = Clock::now();
			if (!stopping && !mayRun(*c)) {
				queueLocked(std::move(c));
				return;
			}
			beginRequest(*c);
		}
		answer(std::move(c), counted);
	}

	/* on a worker: one request with its whole header (on EST and HTTP with
	 * its body); counted: it has a share, which ends here */
	void answer(std::unique_ptr<Connection> c, bool counted)
	{
		waited = c->whole && Clock::now() - c->queued > jobTimeout;
		Stream strm(*c, stopPipe[0], stopping, writeTimeout, !rest);
		/* also after a long wait for this worker the bytes that are
		 * there are read */
		strm.begin(std::max(c->deadline,
				Clock::now() + std::chrono::seconds(1)));
		const size_t max = server.keep_alive_max_count_;
		bool last = max && c->served + 1 >= max;
		bool closed = false;
		bool ok = server.serve_guarded([&]() {
			return server.process_request(strm, c->peer,
				c->peerPort, c->local, c->localPort, last,
				closed, [&](httplib::Request &req) {
					req.ssl = c->ssl;
					/* examine() has answered it */
					if (!rest)
						req.headers.erase("Expect");
				});
		});
		const bool agreed = strm.agreed();
		c->whole = false;
		c->need = 0;
		if (counted)
			endRequest(*c);
		c->served++;
		if (!ok || closed || last || stopping || !agreed) {
			drop(std::move(c));
			return;
		}
		/* a pipelined request is read already */
		bool more = c->hasBuffered() || c->pending();
		if (!more) {
			c->state = Connection::idle;
			c->events = POLLIN;
		}
		expire(*c, more ? readTimeout : idleTimeout);
		{
			std::lock_guard<std::mutex> lock(mutex);
			c->number = ++numbers;
			if (more && !stopping) {
				/* behind those that wait */
				queueLocked(std::move(c));
				return;
			}
		}
		park(std::move(c));
	}

	ListenerServer &server;
	const bool rest;
	/* more without the end of a header is not a request */
	const size_t headerCap;
	const std::chrono::seconds readTimeout;
	const std::chrono::seconds jobTimeout;
	/* the workers all requests, and those of one client, may hold. With
	 * one or two workers there is no share */
	const size_t maxRequests;
	const size_t maxPerClient;
	const std::chrono::seconds maxCredit;
	const std::chrono::seconds writeTimeout;
	const std::chrono::seconds idleTimeout;
	Throttled full;
	Throttled peerFull;
	int wakePipe[2]{ -1, -1 };
	int stopPipe[2]{ -1, -1 };

	/* guards what follows; stopping is also read without it */
	std::mutex mutex{};
	std::condition_variable cv{};
	std::atomic<bool> stopping{};
	/* the connections no worker has: at the gate, and waiting for a
	 * worker, first come first served */
	Held waiting{};
	Held ready{};
	/* by peerGroup(), and all of them */
	std::map<std::string, size_t> peers{};
	size_t open{};
	/* the requests that have a worker, all and by client */
	size_t requests{};
	std::map<std::string, size_t> running{};
	unsigned long long numbers{};

	std::thread gate{};
	std::vector<std::thread> workers{};
};

void FreeTlsContext::operator()(SSL_CTX *ctx) const
{
	httplib::tls::free_context(ctx);
}

TlsContext makeTlsContext(const std::function<bool(SSL_CTX *)> &setup)
{
	TlsContext ctx(static_cast<SSL_CTX *>(
				httplib::tls::create_server_context()));
	if (ctx && !setup(ctx.get()))
		ctx.reset();
	return ctx;
}

ListenerServer::ListenerServer(Listener listener, const Limits &limits,
		TlsContext context)
	: kind(listener), ctx(std::move(context)),
	  threads(size_t(limits.workerThreads)),
	  queue(size_t(limits.acceptQueueMax)),
	  perPeer(size_t(limits.connectionsPerPeerMax)),
	  headerMax(size_t(limits.headerMaxBytes)),
	  jobTimeout(limits.jobTimeoutS)
{
	new_task_queue = [this]() { return new Front(*this); };
}

ListenerServer::~ListenerServer() = default;

thread_local bool ListenerServer::waited;

bool ListenerServer::waitedTooLong()
{
	return waited;
}

bool ListenerServer::is_valid() const
{
	std::lock_guard<std::mutex> lock(ctxMutex);
	return (ctx || kind == Listener::http) && httplib::Server::is_valid();
}

bool ListenerServer::setContext(TlsContext context)
{
	if (!context)
		return false;
	/* the old one is freed after the lock is released */
	std::lock_guard<std::mutex> lock(ctxMutex);
	ctx.swap(context);
	return true;
}

size_t ListenerServer::waitingRequests() const
{
	return front ? front->waitingRequests() : 0;
}

SSL *ListenerServer::newSession(int fd)
{
	/* the session takes a reference of its own */
	std::lock_guard<std::mutex> lock(ctxMutex);
	return static_cast<SSL *>(httplib::tls::create_session(ctx.get(), fd));
}

bool ListenerServer::process_and_close_socket(socket_t sock)
{
	front->admit(sock);
	return true;
}

RestServer::RestServer(const Limits &limits, TlsContext context)
	: ListenerServer(Listener::rest, limits, std::move(context))
{
}

static void setLimits(httplib::Server &srv, const Limits &limits)
{
	srv.set_payload_max_length(size_t(limits.payloadMaxBytes));
	srv.set_socket_options(exclusivePort);
	srv.set_read_timeout(time_t(limits.readTimeoutS), 0);
	srv.set_write_timeout(time_t(limits.writeTimeoutS), 0);
	srv.set_keep_alive_max_count(size_t(limits.keepAliveMaxCount));
}

EstServer::EstServer(const Limits &limits, TlsContext context)
	: ListenerServer(Listener::est, limits, std::move(context))
{
	setLimits(*this, limits);
}

HttpServer::HttpServer(const Limits &limits)
	: ListenerServer(Listener::http, limits, nullptr)
{
	setLimits(*this, limits);
}

}
