/* vi: set sw=4 ts=4:
 *
 * The connections of xca-server (BTD-304).
 *
 * cpp-httplib runs the TLS handshake and every read on a pool thread and
 * bounds each wait on the socket, not their sum, so a few silent or slow
 * clients hold every thread. ListenerServer is an httplib::Server that keeps
 * the routing and the HTTP parser of the library and owns the connections.
 * What follows is the REST listener (TlsServer); the differences of the EST
 * and the HTTP listener (BTD-357) are at the end.
 *
 *   accept thread  admits the connection or closes it: at most
 *                  worker_threads + accept_queue_max open connections
 *                  (accept_queue_full), at most connections_per_peer_max
 *                  of one peer (peer_connections_full), where a peer is an
 *                  IPv4 address or an IPv6 /64 (peer_group.h). At a limit a connection
 *                  that has proved nothing is closed for the new one: one
 *                  that waits without a client certificate, for its peer
 *                  or to go on with its handshake; of the same peer at its
 *                  limit, else of the peer with the most such connections,
 *                  there the oldest. If there is none, the new one is refused.
 *                  A connection counts until its descriptor is closed
 *   gate thread    polls every connection that waits for the peer: for the
 *                  handshake, for a request, between two requests
 *   workers        worker_threads of them; a connection gets one when
 *                  bytes have arrived: for one non-blocking handshake step,
 *                  or to read what is there of a request. It is handled
 *                  once its whole header has arrived; until then it waits
 *                  at the gate. A silent peer, or one that drips the
 *                  request line or the headers, holds no worker. A worker
 *                  waits only for the body of an authenticated request (a
 *                  refused one is answered without it, the role check comes
 *                  after it), and for the peer to take the response. After
 *                  each request the connection goes behind those that wait.
 *                  With three or more workers at most worker_threads - 1
 *                  of them handle requests, half of worker_threads those
 *                  of one client (its certificate, without one its peer);
 *                  a request beyond that waits in the queue and holds no
 *                  worker. So one client whose requests wait for the
 *                  database stops neither the handshakes nor /v1/health,
 *                  which is not counted unless its peer leaves earlier
 *                  answers unread (BTD-156). With one or two workers it can.
 *                  A request whose client has gone while it waited for its
 *                  share is not run
 *                  A refused handshake does not wait for the DB worker,
 *                  which writes its auth.denied entry
 *
 * Deadlines, each over all the bytes, however they are spread:
 *   TLS handshake                     limits.read_timeout_s
 *   first byte after the handshake    limits.read_timeout_s
 *   one request: line, headers, body  limits.read_timeout_s
 *   one response                      limits.write_timeout_s
 *   idle between two requests         the keep-alive timeout of the library
 * A request starts with its first byte. The time the server takes itself
 * before it reads the body (auth.login) is added to its deadline.
 *
 * So is the time a connection waits for a worker, per request at most
 * R * read_timeout_s, where R = ceil((worker_threads + accept_queue_max) /
 * worker_threads) is the number of rounds of a full queue. The longest a
 * request that never completes keeps its connection, from its first byte:
 *   read_timeout_s * (1 + R)   its deadline with all of that credit
 *   + R * J                    one last wait that began before it
 *   + 1 s                      a worker that begins a request with its
 *                              whole header reads for at least that long,
 *                              so that bytes that arrived in time are read
 * where J is the longest a worker is busy with one job: read_timeout_s for
 * a body and write_timeout_s for a response of a slow peer, and the
 * server's own time. A job never gets more read time than read_timeout_s,
 * the credit only makes up for the waiting. With bodies that do not come,
 * J is read_timeout_s: read_timeout_s * (1 + 2 R) + 1 s in all.
 * The wait of a request with its whole header for the share of its client is
 * added in full and not part of this bound. A request that has waited longer
 * than job_timeout_s for its share is answered 503 at its turn (routes.cpp).
 *
 * A stop closes every waiting connection at once and ends a read in
 * progress; a request that is being handled gets its response.
 *
 * EstServer and HttpServer (BTD-357): their clients prove nothing before the
 * body is there (HTTP Basic, CMP), so a worker must not wait for it.
 *   The whole request, its body too, is taken in like the header above: a
 *   connection gets a worker for what has arrived, and is handled once
 *   everything is there. The parser then reads only from this buffer; a read
 *   that finds it empty fails at once and the connection is closed. So no
 *   request makes a worker wait, whatever the parser thinks of its length.
 *   These are answered from the header, without a body, and the connection
 *   is closed, before the parser sees them:
 *     431  a header over limits.header_max_bytes
 *     400  more than one Content-Length line, also with equal values, one
 *          that is not a number, or a line that ends without CR
 *     411  a Transfer-Encoding
 *     413  a Content-Length over limits.payload_max_bytes
 *   What the client still sends is read and forgotten until it closes its
 *   side or the request ends at its deadline, so that it gets the answer.
 *   "Expect: 100-continue" is answered when the header is there.
 *   No connection has proved anything: on EST anybody can make a client
 *   certificate, so it neither keeps its connection from being closed for a
 *   new one nor gives it a share of its own. The share is the peer's.
 *   HttpServer has no TLS and no handshake.
 * A whole request that waits for its share is never closed for a new
 * connection. So a client that fills the listener with whole requests keeps
 * others out until these are answered (503 after job_timeout_s).
 */

#ifndef __XCA_SERVER_CONNECTIONS_H
#define __XCA_SERVER_CONNECTIONS_H

#include <functional>
#include <memory>
#include <mutex>

#include <openssl/ssl.h>

#include <httplib.h>

#include <QString>

#include "listener.h"

namespace xcaserver {

class Limits;

/* Raises the soft limit of file descriptors to what the connections of
 * limits need; false with the reason if the hard limit does not allow it */
bool reserveDescriptors(const Limits &limits, QString *why);

class FreeTlsContext
{
  public:
	void operator()(SSL_CTX *ctx) const;
};
using TlsContext = std::unique_ptr<SSL_CTX, FreeTlsContext>;
/* A new TLS context that setup has accepted, else nullptr */
TlsContext makeTlsContext(const std::function<bool(SSL_CTX *)> &setup);

class ListenerServer : public httplib::Server
{
  public:
	~ListenerServer() override;
	bool is_valid() const override;
	/* In a handler: whether the request waited longer than
	 * limits.job_timeout_s for its share of the workers */
	static bool waitedTooLong();
	/* The requests that have arrived and wait for the share of their
	 * client; only while the server runs */
	size_t waitingRequests() const;

  protected:
	ListenerServer(Listener listener, const Limits &limits,
			TlsContext context);
	/* New connections get context from now on, also while the server
	 * runs; those that are open keep the one they have. Without one
	 * (makeTlsContext() has failed) nothing changes, and it is false. It
	 * must be one for this listener: setupTls() for REST, setupEstTls()
	 * for EST. Any thread */
	bool setContext(TlsContext context);

  private:
	class Connection;
	class Stream;
	class Front;

	bool process_and_close_socket(socket_t sock) override;

	SSL *newSession(int fd);

	const Listener kind;
	/* guards ctx: a reload replaces it while admit() uses it */
	mutable std::mutex ctxMutex{};
	TlsContext ctx;
	const size_t threads;
	const size_t queue;
	const size_t perPeer;
	const size_t headerMax;
	const long long jobTimeout;
	static thread_local bool waited;
	/* the task queue of the running listen, owned by the library */
	Front *front{};
};

/* The REST listener */
class TlsServer final : public ListenerServer
{
  public:
	/* setup gets the new TLS context; false makes the server invalid.
	 * The limits of the requests are set on the server as usual
	 * (set_read_timeout, ...) before it listens. */
	TlsServer(const Limits &limits,
			const std::function<bool(SSL_CTX *)> &setup);
	using ListenerServer::setContext;
};

/* The EST listener; its context is one of setupEstTls() (tls.h). Has all of
 * its limits */
class EstServer final : public ListenerServer
{
  public:
	EstServer(const Limits &limits, TlsContext context);
	using ListenerServer::setContext;
};

/* The HTTP listener, without TLS. Has all of its limits */
class HttpServer final : public ListenerServer
{
  public:
	explicit HttpServer(const Limits &limits);
};

}

#endif
