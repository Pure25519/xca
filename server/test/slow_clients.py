"""The checks of server_slow.sh (BTD-304), see there.

slow_clients.py <xca-server> <config> <port> <pki dir> <server stderr file>
                <config without connections_per_peer_max> <config with API keys>
                <config for the stop> <config for the queue credit>

The attacking connections come from 127.0.0.2 and up, the valid client from
127.0.0.1. The config has read_timeout_s 5, worker_threads 2,
accept_queue_max 14 and connections_per_peer_max 6; the second one has
accept_queue_max 64 and leaves connections_per_peer_max to its default; the
one for the stop has read_timeout_s 60, the one for the queue credit
worker_threads 1, accept_queue_max 5 and read_timeout_s 2. A section that counts the
connections of a peer uses addresses of its own: a closed connection is
counted until the server has handled its end.
"""
import os
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time

SERVER, CONFIG, PORT, PKI, LOG = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5]
READ_TIMEOUT = 5
SLACK = 2.5
PER_PEER = 6
STOP_READ_TIMEOUT = 60
fails = []


def check(ok, what):
    print(("ok " if ok else "FAIL: ") + what, file=sys.stderr, flush=True)
    if not ok:
        fails.append(what)


def context(cert=True):
    c = ssl.create_default_context(cafile=PKI + "/ca.pem")
    c.check_hostname = False
    # the test PKI of openssl has no key identifiers
    c.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
    if cert:
        c.load_cert_chain(PKI + "/client.pem", PKI + "/client.key")
    return c


def tcp(src="127.0.0.1", timeout=20):
    return socket.create_connection(("127.0.0.1", PORT), timeout, source_address=(src, 0))


REQUEST = b"GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\n"


def read_all(t):
    data = b""
    try:
        while True:
            d = t.recv(4096)
            if not d:
                return data
            data += d
    except (OSError, ssl.SSLError):
        return data


def health(limit):
    """True if /v1/health is answered with 200 within limit seconds."""
    start = time.time()
    try:
        with context().wrap_socket(tcp(timeout=limit)) as t:
            t.sendall(REQUEST + b"Connection: close\r\n\r\n")
            ok = read_all(t).startswith(b"HTTP/1.1 200")
    except (OSError, ssl.SSLError):
        return False
    return ok and time.time() - start <= limit


def closed_after(s, limit):
    """Seconds until the server closes s, None if it is still open after limit."""
    start = time.time()
    s.settimeout(0.2)
    while time.time() - start < limit:
        try:
            if s.recv(65536) == b"":
                return time.time() - start
        except socket.timeout:
            pass
        except OSError:
            return time.time() - start
    return None


class Tls:
    """A TLS client over memory BIOs, to send the records in pieces."""

    def __init__(self, src="127.0.0.1", cert=True):
        self.s = tcp(src)
        self.i, self.o = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.t = context(cert).wrap_bio(self.i, self.o)

    def handshake(self):
        while True:
            try:
                self.t.do_handshake()
                self.s.sendall(self.o.read())
                return
            except ssl.SSLWantReadError:
                d = self.o.read()
                if d:
                    self.s.sendall(d)
                self.i.write(self.s.recv(65536))

    def record(self, data):
        self.t.write(data)
        return self.o.read()


def answer(c, limit):
    """What the server sends on a Tls connection until it closes it."""
    c.s.settimeout(limit)
    data = b""
    try:
        while True:
            try:
                d = c.t.read(65536)
                if not d:
                    return data
                data += d
            except ssl.SSLWantReadError:
                raw = c.s.recv(65536)
                if not raw:
                    return data
                c.i.write(raw)
    except (OSError, ssl.SSLError):
        return data


def launch(config, what, mode="ab"):
    """The server with config, once it answers; limit per try: 2 s."""
    server = subprocess.Popen([SERVER, "--config", config], stderr=open(LOG, mode),
                              stdout=subprocess.DEVNULL)
    for _ in range(100):
        if server.poll() is not None:
            break
        if health(2):
            return server
        time.sleep(0.2)
    print(open(LOG, errors="replace").read(), file=sys.stderr)
    server.kill()
    sys.exit("FAIL: xca-server does not answer /v1/health (%s)" % what)


def stop(server, what):
    server.send_signal(signal.SIGTERM)
    check(server.wait(30) == 0, "stop of " + what)


def drip(s, pieces, limit, step=1.0):
    """Sends one piece every step seconds; seconds until the server closes,
    None if it is still open after limit."""
    start = time.time()
    for p in pieces:
        if time.time() - start >= limit:
            break
        try:
            s.sendall(p)
        except OSError:
            return time.time() - start
        t = closed_after(s, step)
        if t is not None:
            return time.time() - start
    return None


def held(n, src):
    return [tcp(src) for _ in range(n)]


def close(socks):
    for s in socks:
        s.close()


def log_lines(code):
    with open(LOG, errors="replace") as f:
        return sum(1 for line in f if code in line)


server = launch(CONFIG, "first", "wb")
try:
    # 1. worker_threads silent connections, and more, one valid client
    for n, src in ((2, "127.0.0.10"), (PER_PEER, "127.0.0.11")):
        silent = held(n, src)
        time.sleep(0.3)
        check(health(2), "%d silent connections, worker_threads 2: a valid client is served" % n)
        close(silent)
        time.sleep(0.3)

    # 2.-5. total deadlines: silent, dripping handshake, header and body
    results = {}

    def silent_one():
        results["silent connection"] = closed_after(tcp("127.0.0.3"), READ_TIMEOUT + SLACK)

    def hello():
        i, o = ssl.MemoryBIO(), ssl.MemoryBIO()
        t = context().wrap_bio(i, o)
        try:
            t.do_handshake()
        except ssl.SSLWantReadError:
            pass
        raw = o.read()
        results["handshake dripped a byte a second"] = drip(
            tcp("127.0.0.4"), [raw[n:n + 1] for n in range(len(raw))], READ_TIMEOUT + SLACK)

    def header():
        c = Tls()
        c.handshake()
        raw = c.record(REQUEST + b"X-A: " + b"a" * 100)
        results["request header dripped a byte a second"] = drip(
            c.s, [raw[n:n + 1] for n in range(len(raw))], READ_TIMEOUT + SLACK)

    def body():
        c = Tls()
        c.handshake()
        c.s.sendall(c.record(b"POST /v1/reload HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                             b"Content-Length: 100\r\n\r\n"))
        records = [c.record(b"a") for _ in range(100)]
        results["request body dripped a byte a second"] = drip(c.s, records, READ_TIMEOUT + SLACK)

    threads = [threading.Thread(target=f) for f in (silent_one, hello, header, body)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    for what in ("silent connection", "handshake dripped a byte a second",
                 "request header dripped a byte a second",
                 "request body dripped a byte a second"):
        t = results.get(what)
        check(t is not None and t >= READ_TIMEOUT - 1.5,
              "%s: closed after %s s, read_timeout_s %d" %
              (what, "more than %.1f" % (READ_TIMEOUT + SLACK) if t is None else "%.1f" % t,
               READ_TIMEOUT))
    check(health(2), "served after the dripping clients")

    # 6. the limit per peer, and 7. its log line at most once a second
    silent = held(PER_PEER, "127.0.0.20")
    time.sleep(0.3)
    none = log_lines("peer_connections_full")
    more = tcp("127.0.0.20")
    t = closed_after(more, 2)
    check(t is not None and t < 1, "connection %d of one peer is closed at once" % (PER_PEER + 1))
    check(health(2), "another peer is served while one is at its limit")
    first = log_lines("peer_connections_full")
    start_time = time.time()
    for _ in range(100):
        s = tcp("127.0.0.20")
        closed_after(s, 1)
        s.close()
    time.sleep(1.5)
    lines = log_lines("peer_connections_full") - first
    seconds = time.time() - start_time
    check(first - none == 1 and lines <= seconds + 1,
          "peer_connections_full logged at most once a second (%d for the first, %d for 100 more in %.1f s)"
          % (first - none, lines, seconds))

    # 16 silent connections of three peers fill worker_threads 2 +
    # accept_queue_max 14: the oldest one makes room for the next
    silent += held(6, "127.0.0.21") + held(4, "127.0.0.22")
    time.sleep(0.3)
    check(health(2), "all 16 connections silent in the handshake: a valid client is served")
    t = closed_after(silent[0], 1)
    check(t is not None, "the oldest silent connection was closed for it")
    check(log_lines("accept_queue_full") >= 1, "accept_queue_full logged")
    close(silent)
    time.sleep(0.5)

    # 16 connections past the handshake: nothing makes room, refused
    done = []
    for n in range(16):
        c = Tls("127.0.0.%d" % (30 + n // 6))
        c.handshake()
        done.append(c.s)
    time.sleep(0.3)
    t = closed_after(tcp("127.0.0.33"), 2)
    check(t is not None and t < 1, "connection 17 beside 16 established ones is closed at once")
    close(done)
    time.sleep(0.5)

    # 8. keep-alive and pipelining
    with context().wrap_socket(tcp()) as c:
        c.settimeout(5)
        one = REQUEST + b"\r\n"

        def answers(data, n):
            try:
                while data.count(b"HTTP/1.1 200") < n or not data.endswith(b"}"):
                    d = c.recv(4096)
                    if not d:
                        break
                    data += d
            except OSError:
                pass
            return data.count(b"HTTP/1.1 200")

        c.sendall(one)
        check(answers(b"", 1) == 1, "keep-alive: first request")
        time.sleep(1)
        c.sendall(one)
        check(answers(b"", 1) == 1, "keep-alive: second request on the connection after a pause")
        c.sendall(one + one)
        check(answers(b"", 2) == 2, "two pipelined requests in one record")
        c.sendall(one)
        c.sendall(one)
        check(answers(b"", 2) == 2, "two requests in two records sent at once")

    # the time a connection waits for a worker is not the peer's: both
    # workers wait for bodies twice, longer than read_timeout_s
    blockers = []
    for n in range(4):
        c = Tls("127.0.0.40")
        c.handshake()
        blockers.append(c)
    for c in blockers:
        c.s.sendall(c.record(b"POST /v1/reload HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                             b"Content-Length: 100\r\n\r\n"))
    time.sleep(0.3)
    start = time.time()
    ok = health(3 * READ_TIMEOUT)
    took = time.time() - start
    check(ok and took > READ_TIMEOUT,
          "a handshake that waits for a worker longer than read_timeout_s is served (%s after %.1f s)"
          % (ok, took))
    close([c.s for c in blockers])
    time.sleep(0.5)

    stop(server, "the first server")

    # 9. stop with silent connections and a half request pending: none of
    # them keeps the server until its deadline. The stop itself takes what
    # the audit entry and the database need on this host
    server = launch(sys.argv[8], "for the stop")
    silent = held(6, "127.0.0.2") + held(6, "127.0.0.3")
    stalled = Tls()
    stalled.handshake()
    stalled.s.sendall(stalled.record(REQUEST))
    time.sleep(0.5)
    start_time = time.time()
    server.send_signal(signal.SIGTERM)
    try:
        rc = server.wait(STOP_READ_TIMEOUT / 3)
    except subprocess.TimeoutExpired:
        rc = None
        server.kill()
        server.wait()
    took = time.time() - start_time
    check(rc == 0,
          "stop with 12 silent connections and a half request pending: exit %s after %.1f s, read_timeout_s %d"
          % (rc, took, STOP_READ_TIMEOUT))
    close(silent)

    # 10. the default of connections_per_peer_max
    server = launch(sys.argv[6], "without connections_per_peer_max")
    silent = held(32, "127.0.0.2")
    time.sleep(0.3)
    t = closed_after(tcp("127.0.0.2"), 2)
    check(t is not None and t < 1, "default connections_per_peer_max: connection 33 of a peer is closed")
    check(closed_after(silent[31], 1) is None, "default connections_per_peer_max: connection 32 is open")
    close(silent)
    stop(server, "the server with the default")

    # 11. API keys: a handshake without a certificate keeps no place
    server = launch(sys.argv[7], "with API keys")
    anonymous = []
    for n in range(16):
        c = Tls("127.0.0.%d" % (50 + n // 6), cert=False)
        c.handshake()
        anonymous.append(c.s)
    time.sleep(0.3)
    check(health(2), "16 idle connections without a certificate: a client is served")
    check(closed_after(anonymous[0], 1) is not None, "the oldest of them was closed for it")
    close(anonymous)
    time.sleep(0.5)

    # ... also not with a started request: no worker waits for its header
    half = []
    for n in range(16):
        c = Tls("127.0.0.%d" % (60 + n // 6), cert=False)
        c.handshake()
        c.s.sendall(c.record(REQUEST))
        half.append(c.s)
    time.sleep(0.3)
    check(health(2), "16 half requests without a certificate: a client is served")
    close(half)
    time.sleep(0.5)

    # ... and no worker waits for the body of an unauthenticated request:
    # each one is refused, and a client is served, in less than the
    # read_timeout_s a worker would wait for a body. Each refusal writes its
    # audit entry first
    bodies = []
    for n in range(4):
        c = Tls("127.0.0.%d" % (70 + n), cert=False)
        c.handshake()
        bodies.append(c)
    start_time = time.time()
    for c in bodies:
        c.s.sendall(c.record(b"POST /v1/reload HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                             b"Content-Length: 100\r\n\r\n"))
    refused = sum(answer(c, READ_TIMEOUT).startswith(b"HTTP/1.1 401") for c in bodies)
    took = time.time() - start_time
    check(refused == 4 and took < READ_TIMEOUT - 1,
          "4 unauthenticated requests without their body: %d refused after %.1f s" % (refused, took))
    check(health(READ_TIMEOUT - 1), "a client is served after them")
    close([c.s for c in bodies])
    stop(server, "the server with API keys")

    # 12. the credit for waits in the queue has a limit. One worker, always
    # busy with a body that never comes, and others waiting for it: a
    # request that sends a byte at a time waits for the worker with every
    # byte, and gets at most (worker_threads + accept_queue_max) reads of
    # read_timeout_s back
    server = launch(sys.argv[9], "for the queue credit")
    slow = Tls("127.0.0.80")
    slow.handshake()
    done = threading.Event()

    def block():
        while not done.is_set():
            try:
                c = Tls("127.0.0.81")
                c.handshake()
                c.s.sendall(c.record(b"POST /v1/reload HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                                     b"Content-Length: 100\r\n\r\n"))
                answer(c, 20)
                c.s.close()
            except (OSError, ssl.SSLError):
                time.sleep(0.1)

    blockers = [threading.Thread(target=block) for _ in range(3)]
    for t in blockers:
        t.start()
    time.sleep(1)
    rt = 2
    # 6 rounds of the queue: the deadline and its credit, then at most one
    # full queue ahead of the last byte, each job a read_timeout_s long
    limit = rt * (1 + 6) + rt * 6
    raw = REQUEST + b"X-A: " + b"a" * 1000
    pieces = (slow.record(raw[n:n + 1]) for n in range(len(raw)))
    took = drip(slow.s, pieces, 2 * limit, 0.1)
    done.set()
    check(took is not None and 2 * rt < took < limit,
          "a dripped request behind a busy worker: closed after %s s, read_timeout_s %d, limit %d s"
          % ("more than %d" % (2 * limit) if took is None else "%.1f" % took, rt, limit))
    slow.s.close()
    for t in blockers:
        t.join()
    stop(server, "the server for the queue credit")
finally:
    if server.poll() is None:
        server.kill()
        server.wait()

if fails:
    sys.exit("FAIL: %d check(s)" % len(fails))
