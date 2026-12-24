/* vi: set sw=4 ts=4:
 *
 * The connections of xca-server (BTD-304), see connections.h.
 */

#include "connections.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <map>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/err.h>

#include <QObject>

#include "lib/json_report.h"

#include "config.h"

namespace xcaserver {

namespace {

using Clock = std::chrono::steady_clock;

/* A log line of the refused connections at most once a second, with their
 * number: an attacker decides how often it happens */
class Throttled
{
  public:
	Throttled(const char *c, const QString &t) : code(c), text(t) { }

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
		JsonReport::write(stderr, JsonReport::error(code, d));
		count = 0;
		next = now + std::chrono::seconds(1);
	}

	const char *code;
	const QString text;
	std::mutex mutex{};
	QString last{};
	qulonglong count{};
	Clock::time_point next{};
};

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

/* One accepted connection, owned by one thread at a time: the gate while it
 * waits for the peer, else a worker */
class TlsServer::Connection
{
  public:
	enum State { handshake, idle, request };

	int fd{ -1 };
	SSL *ssl{};
	std::string peer{};
	int peerPort{};
	std::string local{};
	int localPort{};
	State state{ handshake };
	short events{ POLLIN };
	/* the order of the accepts */
	unsigned long long number{};
	/* listed as evictable, see Front::evictable */
	bool evictable{};
	/* when the gate closes it, set by expire() */
	Clock::time_point deadline{};
	/* how much later than that the waits for a worker may make it */
	Clock::duration credit{};
	size_t served{};
	/* plaintext read ahead of the parser, from offset on */
	std::string buffer{};
	size_t offset{};
	/* no end of a header starts before this */
	size_t scanned{};

	bool hasBuffered() const { return offset < buffer.size(); }
};

/* The stream of one request and its response over the non-blocking
 * connection, with a deadline for all reads and one for all writes */
class TlsServer::Stream final : public httplib::Stream
{
  public:
	Stream(Connection &conn, int stop, std::chrono::seconds write)
		: c(conn), stopFd(stop), writeTimeout(write)
	{
	}
	using httplib::Stream::write;

	void begin(Clock::time_point deadline)
	{
		start = Clock::now();
		readDeadline = deadline;
		writeDeadline = Clock::time_point();
		error_ = httplib::Error::Success;
	}

	bool is_readable() const override
	{
		return c.hasBuffered() || SSL_pending(c.ssl) > 0;
	}
	bool wait_readable() const override
	{
		return is_readable() ||
			waitFor(c.fd, POLLIN, readDeadline, stopFd);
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
		if (c.hasBuffered()) {
			size_t n = std::min(size_t(len),
					c.buffer.size() - c.offset);
			c.buffer.copy(ptr, n, c.offset);
			c.offset += n;
			return ssize_t(n);
		}
		for (;;) {
			ERR_clear_error();
			int n = SSL_read(c.ssl, ptr, len);
			if (n > 0)
				return n;
			int err = SSL_get_error(c.ssl, n);
			if (err == SSL_ERROR_ZERO_RETURN) {
				error_ = httplib::Error::ConnectionClosed;
				return 0;
			}
			short want = err == SSL_ERROR_WANT_READ ? POLLIN :
				err == SSL_ERROR_WANT_WRITE ? POLLOUT : 0;
			if (!want) {
				error_ = httplib::Error::Read;
				return -1;
			}
			/* the deadline is checked before every wait, so it
			 * ends a peer that sends a byte at a time */
			if (!waitFor(c.fd, want, readDeadline, stopFd)) {
				error_ = httplib::Error::Timeout;
				return -1;
			}
		}
	}

	ssize_t write(const char *ptr, size_t size) override
	{
		Clock::time_point end = writeEnd();
		int len = int(std::min<size_t>(size, 1 << 20));
		for (;;) {
			if (Clock::now() >= end)
				return -1;
			ERR_clear_error();
			int n = SSL_write(c.ssl, ptr, len);
			if (n > 0)
				return n;
			int err = SSL_get_error(c.ssl, n);
			short want = err == SSL_ERROR_WANT_WRITE ? POLLOUT :
				err == SSL_ERROR_WANT_READ ? POLLIN : 0;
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
	time_t duration() const override
	{
		return time_t(std::chrono::duration_cast<
			std::chrono::milliseconds>(Clock::now() - start)
			.count());
	}
	/* set_max_timeout is not overridden: the deadline of begin() covers
	 * the headers and the body */

  private:
	/* the response deadline starts with its first write */
	Clock::time_point writeEnd() const
	{
		if (writeDeadline == Clock::time_point())
			writeDeadline = Clock::now() + writeTimeout;
		return writeDeadline;
	}

	Connection &c;
	const int stopFd;
	const std::chrono::seconds writeTimeout;
	Clock::time_point start{};
	Clock::time_point readDeadline{};
	mutable Clock::time_point writeDeadline{};
};

/* The task queue the library's accept loop sees: its job (the call of
 * process_and_close_socket) runs on the accept thread and only admits the
 * connection; the workers and the gate are here */
class TlsServer::Front final : public httplib::TaskQueue
{
  public:
	explicit Front(TlsServer &s)
		: server(s),
		  headerCap(std::max<size_t>(2 * s.headerMax, 65536)),
		  readTimeout(s.read_timeout_sec_),
		  maxCredit(s.read_timeout_sec_ *
				  time_t((2 * s.threads + s.queue - 1) /
					 s.threads)),
		  writeTimeout(s.write_timeout_sec_),
		  idleTimeout(s.keep_alive_timeout_sec_),
		  full("accept_queue_full", QObject::tr("{n} connection(s) "
			"closed: all %1 open connections (limits.worker_threads "
			"and limits.accept_queue_max) are in use")
			.arg(s.threads + s.queue)),
		  peerFull("peer_connections_full", QObject::tr(
			"{n} connection(s) closed: the peer {peer} has %1 open "
			"connections (limits.connections_per_peer_max)")
			.arg(s.perPeer)),
		  pool(s.threads, s.threads)
	{
		if (!makePipe(wakePipe) || !makePipe(stopPipe))
			throw std::runtime_error("pipe");
		gate = std::thread([this]() { loop(); });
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
		gate.join();
		pool.shutdown();
		full.flush(true);
		peerFull.flush(true);
		server.front = nullptr;
	}

	/* on the accept thread */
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
		Throttled *refused = nullptr;
		bool evicted = false;
		{
			std::lock_guard<std::mutex> lock(mutex);
			auto it = peers.find(c->peer);
			if (it != peers.end() && it->second >= server.perPeer) {
				refused = &peerFull;
			} else if (open >= server.threads + server.queue &&
				   evictable.empty()) {
				refused = &full;
			} else {
				/* full: the oldest connection of a peer that
				 * has proved nothing makes room, so silent
				 * connections of many peers do not lock the
				 * others out */
				if (open >= server.threads + server.queue) {
					auto oldest = evictable.begin();
					::shutdown(oldest->second.fd, SHUT_RDWR);
					release(oldest->second.peer);
					evictable.erase(oldest);
					evicted = true;
				}
				open++;
				peers[c->peer]++;
				c->number = ++accepted;
				evictable[c->number] = { fd, c->peer };
				c->evictable = true;
			}
		}
		if (refused) {
			refused->hit(refused == &peerFull ?
				QString::fromStdString(c->peer) : QString());
			httplib::detail::shutdown_socket(fd);
			httplib::detail::close_socket(fd);
			return;
		}
		if (evicted)
			full.hit();
		httplib::detail::get_local_ip_and_port(fd, c->local,
							c->localPort);
		httplib::detail::set_nonblocking(fd, true);
		c->ssl = static_cast<SSL *>(httplib::tls::create_session(
				server.ctx, fd));
		if (!c->ssl) {
			drop(std::move(c));
			return;
		}
		SSL_set_accept_state(c->ssl);
		expire(*c, readTimeout);
		park(std::move(c));
	}

  private:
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
		{
			/* before the close: admit() shuts down the fd of a
			 * listed connection under this lock. One that was
			 * evicted is released already */
			std::lock_guard<std::mutex> lock(mutex);
			if (!c->evictable || evictable.erase(c->number))
				release(c->peer);
		}
		httplib::detail::shutdown_socket(c->fd);
		httplib::detail::close_socket(c->fd);
	}

	/* one connection less; the mutex is held */
	void release(const std::string &peer)
	{
		open--;
		auto it = peers.find(peer);
		if (it != peers.end() && !--it->second)
			peers.erase(it);
	}

	/* takes a connection off the list of the evictable ones; false if
	 * it was evicted */
	bool claim(Connection &c)
	{
		std::lock_guard<std::mutex> lock(mutex);
		if (!c.evictable)
			return true;
		if (!evictable.erase(c.number))
			return false;
		c.evictable = false;
		return true;
	}

	/* lists a claimed connection again */
	void offer(Connection &c)
	{
		std::lock_guard<std::mutex> lock(mutex);
		evictable[c.number] = { c.fd, c.peer };
		c.evictable = true;
	}

	/* a client certificate that passed the verification */
	static bool hasCertificate(const Connection &c)
	{
		return SSL_get0_peer_certificate(c.ssl) != nullptr;
	}

	/* hands a connection that waits for its peer to the gate */
	void park(std::unique_ptr<Connection> c)
	{
		{
			std::lock_guard<std::mutex> lock(mutex);
			if (!stopping) {
				inbox.push_back(std::move(c));
				signal(wakePipe[1]);
				return;
			}
		}
		drop(std::move(c));
	}

	/* the gate thread */
	void loop()
	{
		std::vector<std::unique_ptr<Connection>> waiting;
		std::vector<pollfd> fds;
		for (;;) {
			{
				std::lock_guard<std::mutex> lock(mutex);
				if (stopping)
					break;
				for (auto &c : inbox)
					waiting.push_back(std::move(c));
				inbox.clear();
			}
			full.flush(false);
			peerFull.flush(false);

			Clock::time_point now = Clock::now();
			Clock::time_point next = now + std::chrono::seconds(1);
			fds.assign(1, pollfd{ wakePipe[0], POLLIN, 0 });
			for (const auto &c : waiting) {
				fds.push_back(pollfd{ c->fd, c->events, 0 });
				next = std::min(next, c->deadline);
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

			now = Clock::now();
			size_t kept = 0;
			for (size_t i = 0; i < waiting.size(); i++) {
				std::unique_ptr<Connection> &c = waiting[i];
				/* the deadline first: bytes do not extend it */
				if (now >= c->deadline)
					drop(std::move(c));
				else if (fds[i + 1].revents)
					dispatch(std::move(c));
				else if (kept++ != i)
					waiting[kept - 1] = std::move(c);
			}
			waiting.resize(kept);
		}
		for (auto &c : waiting)
			drop(std::move(c));
		std::vector<std::unique_ptr<Connection>> left;
		{
			std::lock_guard<std::mutex> lock(mutex);
			left.swap(inbox);
		}
		for (auto &c : left)
			drop(std::move(c));
	}

	/* a new deadline; a full queue ahead, each entry a read_timeout_s
	 * long, is the longest wait for a worker it is credited with */
	void expire(Connection &c, std::chrono::seconds in)
	{
		c.deadline = Clock::now() + in;
		c.credit = maxCredit;
	}

	void dispatch(std::unique_ptr<Connection> c)
	{
		/* a std::function is copied, so not a unique_ptr; the pool
		 * runs every job, also at its shutdown */
		Connection *p = c.release();
		Clock::time_point queued = Clock::now();
		if (!pool.enqueue([this, p, queued]() {
			    /* the wait for a worker is the server's time,
			     * not the peer's. Limited: a peer that sends a
			     * byte at a time is queued for each one */
			    Clock::duration wait = std::min(p->credit,
					    Clock::now() - queued);
			    p->deadline += wait;
			    p->credit -= wait;
			    run(std::unique_ptr<Connection>(p));
		    }))
			drop(std::unique_ptr<Connection>(p));
	}

	bool isStopping()
	{
		std::lock_guard<std::mutex> lock(mutex);
		return stopping;
	}

	/* on a worker: bytes have arrived (or room to send) */
	void run(std::unique_ptr<Connection> c)
	{
		if (isStopping()) {
			drop(std::move(c));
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
			 * waits */
			if (hasCertificate(*c) && !claim(*c)) {
				drop(std::move(c));
				return;
			}
			c->state = Connection::idle;
			c->events = POLLIN;
			expire(*c, readTimeout);
			if (!SSL_has_pending(c->ssl)) {
				park(std::move(c));
				return;
			}
		}
		if (c->state == Connection::idle) {
			/* the request starts with its first byte */
			c->state = Connection::request;
			expire(*c, readTimeout);
		}
		serve(std::move(c));
	}

	enum Collected { ready, incomplete, gone };

	/* Reads what has arrived, without waiting: a request goes to the
	 * parser only with its whole header, so a peer that stops or drips
	 * in the request line or the headers holds no thread */
	Collected collect(Connection &c)
	{
		if (c.offset) {
			c.buffer.erase(0, c.offset);
			c.offset = 0;
			c.scanned = 0;
		}
		for (;;) {
			/* only what is new, so dripped bytes cost little */
			if (c.buffer.find("\r\n\r\n", c.scanned) !=
					std::string::npos)
				return ready;
			c.scanned = c.buffer.size() < 3 ? 0 :
					c.buffer.size() - 3;
			if (c.buffer.size() > headerCap)
				return gone;
			char data[4096];
			ERR_clear_error();
			int n = SSL_read(c.ssl, data, sizeof data);
			if (n > 0) {
				c.buffer.append(data, size_t(n));
				continue;
			}
			int err = SSL_get_error(c.ssl, n);
			ERR_clear_error();
			c.events = err == SSL_ERROR_WANT_WRITE ? POLLOUT :
						POLLIN;
			return err == SSL_ERROR_WANT_READ ||
				err == SSL_ERROR_WANT_WRITE ?
				incomplete : gone;
		}
	}

	/* on a worker, in the state request */
	void serve(std::unique_ptr<Connection> c)
	{
		Stream strm(*c, stopPipe[0], writeTimeout);
		const size_t max = server.keep_alive_max_count_;
		for (;;) {
			Collected got = collect(*c);
			if (got == incomplete) {
				if (!hasCertificate(*c) && !c->evictable)
					offer(*c);
				park(std::move(c));
				return;
			}
			/* not evicted while the request is handled */
			if (got == gone || !claim(*c))
				break;
			strm.begin(c->deadline);
			bool last = max && c->served + 1 >= max;
			bool closed = false;
			bool ok = server.serve_guarded([&]() {
				return server.process_request(strm, c->peer,
					c->peerPort, c->local, c->localPort,
					last, closed,
					[&](httplib::Request &req) {
						req.ssl = c->ssl;
					});
			});
			c->served++;
			if (!ok || closed || last || isStopping())
				break;
			expire(*c, readTimeout);
			/* a pipelined request is read already */
			if (!c->hasBuffered() && !SSL_has_pending(c->ssl)) {
				c->state = Connection::idle;
				c->events = POLLIN;
				expire(*c, idleTimeout);
				if (!hasCertificate(*c))
					offer(*c);
				park(std::move(c));
				return;
			}
		}
		drop(std::move(c));
	}

	TlsServer &server;
	/* more without the end of a header is not a request */
	const size_t headerCap;
	const std::chrono::seconds readTimeout;
	const std::chrono::seconds maxCredit;
	const std::chrono::seconds writeTimeout;
	const std::chrono::seconds idleTimeout;
	Throttled full;
	Throttled peerFull;
	int wakePipe[2]{ -1, -1 };
	int stopPipe[2]{ -1, -1 };

	/* guards what follows */
	std::mutex mutex{};
	bool stopping{};
	std::vector<std::unique_ptr<Connection>> inbox{};
	std::map<std::string, size_t> peers{};
	size_t open{};
	unsigned long long accepted{};
	/* the connections an eviction may close, oldest first: in their
	 * handshake, or waiting without a client certificate */
	struct Pending
	{
		int fd;
		std::string peer;
	};
	std::map<unsigned long long, Pending> evictable{};

	/* bounded by the admitted connections, one job each */
	httplib::ThreadPool pool;
	std::thread gate{};
};

TlsServer::TlsServer(const Limits &limits,
		const std::function<bool(SSL_CTX *)> &setup)
	: threads(size_t(limits.workerThreads)),
	  queue(size_t(limits.acceptQueueMax)),
	  perPeer(size_t(limits.connectionsPerPeerMax)),
	  headerMax(size_t(limits.headerMaxBytes))
{
	ctx = static_cast<SSL_CTX *>(httplib::tls::create_server_context());
	if (ctx && !setup(ctx)) {
		httplib::tls::free_context(ctx);
		ctx = nullptr;
	}
	new_task_queue = [this]() { return new Front(*this); };
}

TlsServer::~TlsServer()
{
	if (ctx)
		httplib::tls::free_context(ctx);
}

bool TlsServer::is_valid() const
{
	return ctx && httplib::Server::is_valid();
}

bool TlsServer::process_and_close_socket(socket_t sock)
{
	front->admit(sock);
	return true;
}

}
