"""The checks of server_slow.sh (BTD-304), see there.

slow_clients.py <xca-server> <config> <port> <pki dir> <server stderr file>
                <config without connections_per_peer_max> <config with API keys>
                <config for the stop> <config for the queue credit>
                <config for a proxy> <config for late bodies> <database>
                <config for one worker and short deadlines>
                <config for answers that are not read>

The attacking connections come from 127.0.0.2 and up, the valid client from
127.0.0.1. The config has read_timeout_s 5, worker_threads 2,
accept_queue_max 14 and connections_per_peer_max 6; the second one has
accept_queue_max 64 and leaves connections_per_peer_max to its default; the
one for the stop has read_timeout_s 60, the one for the queue credit
worker_threads 1, accept_queue_max 5 and read_timeout_s 2; the one for a
proxy has connections_per_peer_max = worker_threads + accept_queue_max, the
one for late bodies write_timeout_s 1; the next one worker_threads 1,
accept_queue_max 1 and read_timeout_s 3; the last one worker_threads 4 and
write_timeout_s 30. The limits of the connections are
checked on the server for the stop: nothing there expires while a check
prepares its connections. A closed connection is counted until the server
has handled its end: a check that counts waits for that (settle).
"""
import os
import resource
import signal
import socket
import sqlite3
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


def health(limit, src="127.0.0.1"):
    """True if /v1/health is answered with 200 within limit seconds."""
    start = time.time()
    try:
        with context().wrap_socket(tcp(src, limit)) as t:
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
                self.receive()

    def receive(self):
        """Feeds what the server sent; its close ends a handshake with an
        error, not a wait for more that never comes."""
        data = self.s.recv(65536)
        if data:
            self.i.write(data)
        else:
            self.i.write_eof()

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


def read_until(c, mark, limit):
    """What the server sends on a Tls connection up to mark."""
    c.s.settimeout(limit)
    data = b""
    try:
        while mark not in data:
            try:
                d = c.t.read(65536)
                if not d:
                    break
                data += d
            except ssl.SSLWantReadError:
                raw = c.s.recv(65536)
                if not raw:
                    break
                c.i.write(raw)
    except (OSError, ssl.SSLError):
        pass
    return data


def post(length, extra=b""):
    return (b"POST /v1/reload HTTP/1.1\r\nHost: 127.0.0.1\r\n" + extra +
            b"Content-Length: %d\r\n\r\n" % length)


def established(src, cert=True):
    c = Tls(src, cert)
    c.handshake()
    return c


def wait(condition, what, limit=10):
    """Waits for a state a check builds on. A fixed sleep does not prove it
    on a loaded host."""
    end = time.time() + limit
    while not condition():
        if time.time() > end:
            check(False, "preparation: " + what)
            return
        time.sleep(0.01)


def endpoint(address):
    """An IPv4 address and port as /proc/net/tcp writes them."""
    return "%s:%04X" % (socket.inet_aton(address[0])[::-1].hex().upper(), address[1])


def tcp_table():
    """Local and remote end, state and the two queues of every TCP socket."""
    with open("/proc/net/tcp") as f:
        for line in f.readlines()[1:]:
            _, local, remote, state, queues = line.split()[:5]
            tx, rx = (int(q, 16) for q in queues.split(":"))
            yield local, remote, state, tx, rx


def drained(c):
    """True once the server has read all that c has sent."""
    client = endpoint(c.s.getsockname())
    server = endpoint(("127.0.0.1", PORT))
    unacked = unread = None
    for local, remote, _, tx, rx in tcp_table():
        if (local, remote) == (client, server):
            unacked = tx
        elif (local, remote) == (server, client):
            unread = rx
    return unacked == 0 and unread == 0


def received(c):
    wait(lambda: drained(c), "the server read what %s:%d sent" % c.s.getsockname())


def proven(src):
    """A connection that is past its handshake for the server too: in TLS 1.3
    the client is done before the server has seen its certificate. The server
    reads a byte of a request only after that."""
    c = established(src)
    c.s.sendall(c.record(b"G"))
    received(c)
    return c


def sockets(server):
    """How many sockets the server process holds, whatever their state."""
    n = 0
    for fd in os.listdir("/proc/%d/fd" % server.pid):
        try:
            n += os.readlink("/proc/%d/fd/%s" % (server.pid, fd)).startswith("socket:")
        except OSError:
            pass  # closed meanwhile
    return n


def settle():
    """Waits until the server has closed every connection; the client has
    closed them all. A closed connection is counted until a worker has handled
    its end. Two conditions: /proc/net/tcp shows the ones the server has not
    accepted yet, but not one whose client answered the alert of a broken
    handshake with a reset, while the server still writes its auth.denied
    entry; the server's own descriptors show that one. The pause covers the
    server between close() and its count."""
    end = endpoint(("127.0.0.1", PORT))
    # established, or closed by the client only
    wait(lambda: not any(local == end and state in ("01", "08")
                         for local, _, state, _, _ in tcp_table()) and
         sockets(server) <= 1,
         "the server closed the connections of the last check")
    time.sleep(0.1)


def descriptors(server):
    return len(os.listdir("/proc/%d/fd" % server.pid))


def launch(config, what, mode="ab", preexec=None):
    """The server with config, once it answers; limit per try: 2 s."""
    server = subprocess.Popen([SERVER, "--config", config], stderr=open(LOG, mode),
                              stdout=subprocess.DEVNULL, preexec_fn=preexec)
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
    wait(lambda: sum(drained(c) for c in blockers) >= 2,
         "both workers took a request")
    start = time.time()
    ok = health(3 * READ_TIMEOUT)
    took = time.time() - start
    check(ok and took > READ_TIMEOUT,
          "a handshake that waits for a worker longer than read_timeout_s is served (%s after %.1f s)"
          % (ok, took))
    close([c.s for c in blockers])
    time.sleep(0.5)

    stop(server, "the first server")

    # the limits, then the stop, on the server with read_timeout_s 60
    server = launch(sys.argv[8], "for the limits and the stop")

    # 6. the limit per peer: a peer that is at it loses its own oldest
    # silent connection
    silent = held(PER_PEER, "127.0.0.20")
    more = tcp("127.0.0.20")
    check(closed_after(silent[0], 10) is not None and closed_after(more, 0.5) is None,
          "connection %d of one peer takes the place of its oldest silent one" % (PER_PEER + 1))
    check(health(20, "127.0.0.20"), "the peer at its limit is served itself")
    close(silent + [more])
    # two evictions were logged, the second one up to a second later, and
    # the next line may follow that one only after another second
    time.sleep(2.5)

    # ... and is refused if it has none to lose, and 7. the log line of that
    # at most once a second
    own = [proven("127.0.0.23").s for _ in range(PER_PEER)]
    none = log_lines("peer_connections_full")
    check(closed_after(tcp("127.0.0.23"), 10) is not None,
          "connection %d of one peer beside established ones is closed at once" % (PER_PEER + 1))
    check(health(20), "another peer is served while one is at its limit")
    first = log_lines("peer_connections_full")
    start_time = time.time()
    for _ in range(100):
        s = tcp("127.0.0.23")
        closed_after(s, 1)
        s.close()
    time.sleep(1.5)
    lines = log_lines("peer_connections_full") - first
    seconds = time.time() - start_time
    check(first - none == 1 and lines <= seconds + 1,
          "peer_connections_full logged at most once a second (%d for the first, %d for 100 more in %.1f s)"
          % (first - none, lines, seconds))
    close(own)
    settle()

    # 16 silent connections of three peers fill worker_threads 2 +
    # accept_queue_max 14: the oldest one makes room for the next
    silent = held(6, "127.0.0.20") + held(6, "127.0.0.21") + held(4, "127.0.0.22")
    check(health(20), "all 16 connections silent in the handshake: a valid client is served")
    check(closed_after(silent[0], 10) is not None, "the oldest silent connection was closed for it")
    check(log_lines("accept_queue_full") >= 1, "accept_queue_full logged")
    close(silent)
    settle()

    # ... of the peer that holds the most places, not of one that has only
    # one, although that is the oldest
    lone = tcp("127.0.0.24")
    silent = held(6, "127.0.0.25") + held(6, "127.0.0.26") + held(3, "127.0.0.27")
    check(health(20), "served beside 16 silent connections of four peers")
    check(closed_after(silent[0], 10) is not None and closed_after(lone, 0.5) is None,
          "the oldest of a peer with the most connections was closed for it")
    close(silent + [lone])
    settle()

    # 16 connections past the handshake: nothing makes room, refused
    done = []
    for n in range(16):
        done.append(proven("127.0.0.%d" % (30 + n // 6)).s)
    check(closed_after(tcp("127.0.0.33"), 10) is not None, "connection 17 beside 16 established ones is closed at once")
    close(done)
    settle()

    # ... counted by the connections it could lose: established ones of a
    # peer do not make its one handshake the first to go
    own = [proven("127.0.0.120").s for _ in range(5)]
    silent = held(4, "127.0.0.121") + held(4, "127.0.0.122") + held(2, "127.0.0.123")
    paused = Tls("127.0.0.120")
    try:
        paused.t.do_handshake()
    except ssl.SSLWantReadError:
        pass
    paused.s.sendall(paused.o.read())
    while True:
        paused.receive()
        try:
            paused.t.do_handshake()
            break
        except ssl.SSLWantReadError:
            pass
    silent.append(tcp("127.0.0.124"))
    check(closed_after(silent[0], 10) is not None,
          "a newcomer takes the place of the oldest silent connection")
    paused.s.sendall(paused.o.read() + paused.record(REQUEST + b"Connection: close\r\n\r\n"))
    reply = answer(paused, 10)
    check(reply.startswith(b"HTTP/1.1 200"),
          "the handshake of a peer with 5 established connections survives a newcomer: %r" % reply[:30])
    close(silent + own + [paused.s])
    settle()

    # 9. stop with silent connections and a half request pending: none of
    # them keeps the server until its deadline. The stop itself takes what
    # the audit entry and the database need on this host
    silent = held(6, "127.0.0.2") + held(6, "127.0.0.3")
    stalled = Tls()
    stalled.handshake()
    stalled.s.sendall(stalled.record(REQUEST))
    # ... and a worker that waits for a body
    reading = established("127.0.0.4")
    reading.s.sendall(reading.record(post(100)))
    received(stalled)
    received(reading)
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
          "stop with 12 silent connections, a half request and a body pending: exit %s after %.1f s, read_timeout_s %d"
          % (rc, took, STOP_READ_TIMEOUT))
    close(silent)

    # a stop also ends a body that keeps coming: one byte per record, more
    # of them than the worker has read when the stop arrives
    server = launch(sys.argv[8], "for the stop of a flood")
    flood = established("127.0.0.5")
    n = 1500000
    records = flood.record(post(n)) + b"".join(flood.record(b"a") for _ in range(n))

    def send():
        try:
            flood.s.sendall(records)
        except OSError:
            pass

    sender = threading.Thread(target=send)
    sender.start()
    time.sleep(0.2)
    server.send_signal(signal.SIGTERM)
    reply = answer(flood, 20)
    check(server.wait(30) == 0, "stop during a flooded body")
    sender.join()
    check(b" 403 " not in reply, "the stop ended the flooded body: %r" % reply[:30])

    # no descriptor beyond the open connections, also with every worker busy
    server = launch(sys.argv[8], "for the descriptors")
    blockers = [established("127.0.0.90") for _ in range(2)]
    for c in blockers:
        c.s.sendall(c.record(post(100)))
        received(c)
    base = descriptors(server)
    i, o = ssl.MemoryBIO(), ssl.MemoryBIO()
    try:
        context().wrap_bio(i, o).do_handshake()
    except ssl.SSLWantReadError:
        pass
    client_hello = o.read()
    flood = []
    for n in range(300):
        s = tcp("127.0.0.%d" % (91 + n % 3))
        try:
            s.sendall(client_hello)
        except OSError:
            pass
        flood.append(s)
        time.sleep(0.005)
    # while the server is accepting, the newcomer has a descriptor before the
    # one that makes room for it is closed
    bound = base + 16 - len(blockers)
    wait(lambda: descriptors(server) <= bound, "the server accepted the flood", 5)
    now = descriptors(server)
    check(now <= bound,
          "300 connections from 3 addresses, workers busy: %d descriptors, %d before, at most 16 connections"
          % (now, base))
    close(flood + [c.s for c in blockers])
    time.sleep(0.5)
    stop(server, "the server for the descriptors")

    # connections_per_peer_max = worker_threads + accept_queue_max, as behind
    # a proxy: silent connections do not lock the others out
    server = launch(sys.argv[10], "behind a proxy")
    silent = held(16, "127.0.0.2")
    time.sleep(0.3)
    check(health(2, "127.0.0.2"), "16 silent connections of the only peer: a client of it is served")
    close(silent)
    stop(server, "the server behind a proxy")

    # the response deadline does not start with "100 Continue", and the time
    # the server takes to write auth.login is not the client's
    server = launch(sys.argv[11], "for late bodies")
    c = established("127.0.0.6")
    c.s.sendall(c.record(post(10, b"Expect: 100-continue\r\n")))
    interim = read_until(c, b"\r\n\r\n", 3)
    time.sleep(2)
    c.s.sendall(c.record(b"a" * 10))
    reply = answer(c, 5)
    check(interim.startswith(b"HTTP/1.1 100") and b" 200 " in interim + reply,
          "a body 2 s after 100 Continue, write_timeout_s 1: %r" % reply[:30])
    c.s.close()

    # ... also with nothing to read after "100 Continue": the job of the
    # request takes longer than write_timeout_s, here the reload that waits
    # for the writer of a FIFO in the place of its configuration
    with open(sys.argv[11], "rb") as f:
        config = f.read()
    os.rename(sys.argv[11], sys.argv[11] + ".kept")
    os.mkfifo(sys.argv[11])
    c = established("127.0.0.8")
    c.s.sendall(c.record(post(0, b"Expect: 100-continue\r\n")))
    interim = read_until(c, b"\r\n\r\n", 10)
    time.sleep(3)
    with open(sys.argv[11], "wb") as f:
        f.write(config)
    os.replace(sys.argv[11] + ".kept", sys.argv[11])
    reply = interim + answer(c, 5)
    check(interim.startswith(b"HTTP/1.1 100") and b" 200 " in reply,
          "no body after 100 Continue, the job takes 3 s, write_timeout_s 1: %r" % reply[:60])
    c.s.close()

    c = established("127.0.0.7")
    db = sqlite3.connect(sys.argv[12], isolation_level=None)
    db.execute("BEGIN IMMEDIATE")
    c.s.sendall(c.record(post(10)))
    received(c)
    time.sleep(READ_TIMEOUT + 1)
    db.execute("COMMIT")
    db.close()
    time.sleep(0.5)
    c.s.sendall(c.record(b"a" * 10))
    reply = answer(c, 5)
    check(b" 200 " in reply,
          "auth.login held back %d s, read_timeout_s %d, then the body: %r"
          % (READ_TIMEOUT + 1, READ_TIMEOUT, reply[:30]))
    c.s.close()
    stop(server, "the server for late bodies")

    # the deadline also ends a body that is there to read: the server is
    # held while the body arrives and its deadline passes
    server = launch(sys.argv[13], "for short deadlines")
    c = established("127.0.0.9")
    c.s.sendall(c.record(post(2000)))
    received(c)
    # once the request has read a byte of the body, what the server did
    # before that is counted and its deadline is fixed
    c.s.sendall(c.record(b"a"))
    received(c)
    server.send_signal(signal.SIGSTOP)
    c.s.sendall(b"".join(c.record(b"a") for _ in range(1999)))
    time.sleep(4)
    server.send_signal(signal.SIGCONT)
    reply = answer(c, 5)
    check(b" 403 " not in reply,
          "a body read after read_timeout_s 3 is refused: %r" % reply[:30])
    c.s.close()
    time.sleep(0.5)

    # one worker, held by a login longer than a request's deadline with all
    # of its credit (read_timeout_s 3 and 2 rounds of the queue: 9 s): a body
    # sent at once is still read
    first, second = established("127.0.0.10"), established("127.0.0.11")
    db = sqlite3.connect(sys.argv[12], isolation_level=None)
    db.execute("BEGIN IMMEDIATE")
    first.s.sendall(first.record(post(10)))
    received(first)
    second.s.sendall(second.record(post(10)) + second.record(b"a" * 10))
    start_time = time.time()
    time.sleep(11)
    db.execute("COMMIT")
    db.close()
    reply = answer(second, 5)
    took = time.time() - start_time
    check(b" 403 " in reply and took > 10,
          "a body that arrived in time, read after %.1f s: %r" % (took, reply[:30]))
    close([first.s, second.s])
    stop(server, "the server for short deadlines")

    # a client that asks for /v1/health and does not read the answers: they
    # take no share of the workers only while they can be sent at once
    server = launch(sys.argv[14], "for answers that are not read")
    unread = []
    for _ in range(4):
        s = socket.socket()
        # small segments and a small window keep the send buffer small
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, 536)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2048)
        s.settimeout(10)
        s.bind(("127.0.0.12", 0))
        s.connect(("127.0.0.1", PORT))
        c = Tls.__new__(Tls)
        c.s, c.i, c.o = s, ssl.MemoryBIO(), ssl.MemoryBIO()
        c.t = context().wrap_bio(c.i, c.o)
        c.handshake()
        unread.append(c)
        # at once: an idle connection is closed after a few seconds
        c.s.settimeout(2)
        try:
            for _ in range(200):
                c.s.sendall(c.record((REQUEST + b"\r\n") * 100))
        except OSError:
            pass  # the server reads no more
    end = endpoint(("127.0.0.1", PORT))
    wait(lambda: sum(1 for local, _, _, tx, _ in tcp_table()
                     if local == end and tx > 0) == 4, "4 connections with unread answers")
    check(health(5), "4 clients that do not read /v1/health do not hold 4 workers")
    close([c.s for c in unread])
    stop(server, "the server for answers that are not read")

    # 10. the default of connections_per_peer_max, and a soft limit of
    # descriptors that is raised
    hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
    server = launch(sys.argv[6], "without connections_per_peer_max",
                    preexec=lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (64, hard)))
    with open("/proc/%d/limits" % server.pid) as f:
        soft = [int(line.split()[3]) for line in f if line.startswith("Max open files")]
    check(soft and soft[0] >= 66, "the soft descriptor limit 64 was raised to %s" % soft)
    silent = held(32, "127.0.0.2")
    time.sleep(0.3)
    more = tcp("127.0.0.2")
    check(closed_after(silent[0], 2) is not None,
          "default connections_per_peer_max: connection 33 of a peer takes the place of its first")
    check(closed_after(silent[1], 0.5) is None and closed_after(more, 0.5) is None,
          "default connections_per_peer_max: connections 2 and 33 are open")
    more.close()
    close(silent)
    stop(server, "the server with the default")

    # 11. API keys: a handshake without a certificate keeps no place
    server = launch(sys.argv[7], "with API keys")
    anonymous = []
    for n in range(16):
        c = Tls("127.0.0.%d" % (50 + n // 6), cert=False)
        c.handshake()
        received(c)
        anonymous.append(c.s)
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
        received(c)
        half.append(c.s)
    check(health(2), "16 half requests without a certificate: a client is served")
    close(half)
    time.sleep(0.5)

    # ... a request that has arrived and waits for a worker is not closed
    # for a newcomer
    blockers = [established("127.0.0.75") for _ in range(2)]
    waits = established("127.0.0.76", cert=False)
    received(waits)
    for c in blockers:
        c.s.sendall(c.record(post(100)))
        received(c)
    waits.s.sendall(waits.record(REQUEST + b"Connection: close\r\n\r\n"))
    wait(lambda: drained(waits), "the server received the request that waits")
    # nothing outside the server shows that its gate has queued it
    time.sleep(1)
    silent = []
    for n in range(20):
        # one each, so that the waiting request is the oldest of equals
        silent.append(tcp("127.0.0.%d" % (100 + n)))
    time.sleep(0.3)
    close([c.s for c in blockers])
    reply = answer(waits, READ_TIMEOUT)
    check(reply.startswith(b"HTTP/1.1 "),
          "a complete request that waited for a worker is answered: %r" % reply[:30])
    close(silent + [waits.s])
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
    # one worker: a connection that always has its next request ready, each
    # one with a body byte it sends late, lets the others have their turn
    chain = established("127.0.0.82")
    part = REQUEST + b"Content-Length: 1\r\n\r\n"
    chain.s.sendall(chain.record(part))
    done = threading.Event()

    def feed():
        for _ in range(9):
            if done.wait(1.2):
                return
            try:
                chain.s.sendall(chain.record(b"x" + part))
            except OSError:
                return

    feeder = threading.Thread(target=feed)
    feeder.start()
    time.sleep(0.5)
    check(health(6, "127.0.0.83"), "served beside a connection that keeps its next request ready")
    done.set()
    feeder.join()
    chain.s.close()
    settle()

    done = threading.Event()
    sent = threading.Semaphore(0)

    def block():
        while not done.is_set():
            try:
                c = Tls("127.0.0.81")
                c.handshake()
                c.s.sendall(c.record(b"POST /v1/reload HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                                     b"Content-Length: 100\r\n\r\n"))
                sent.release()
                answer(c, 20)
                c.s.close()
            except (OSError, ssl.SSLError):
                time.sleep(0.1)

    blockers = [threading.Thread(target=block) for _ in range(3)]
    for t in blockers:
        t.start()
    for _ in blockers:
        sent.acquire(timeout=20)
    slow = established("127.0.0.80")
    rt = 2
    # the bound of connections.h: R = 6 rounds of the queue, and the workers
    # are busy with bodies that do not come. Only 3 blockers queue here, not
    # the 5 of a full queue, which leaves 6 s for the server's own time
    limit = rt * (1 + 2 * 6) + 1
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
