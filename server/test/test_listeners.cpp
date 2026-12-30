/* vi: set sw=4 ts=4:
 *
 * The connections of the EST and the HTTP listener of xca-server (BTD-357):
 * they take in the whole request before a worker has it, answer 400, 411,
 * 413 and 431 from the header, accept any client certificate, and get a new
 * TLS context while clients connect. The handlers are those of the test: a
 * POST to /echo gets its body back, one to /slow waits as for a database job.
 */

#include <atomic>
#include <chrono>
#include <functional>
#include <future>
#include <memory>
#include <stdexcept>
#include <thread>
#include <vector>

#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

#include <QDeadlineTimer>
#include <QTemporaryDir>
#include <QTest>

#include "config.h"
#include "connections.h"
#include "public_paths.h"
#include "tls.h"
#include "lib/Passwd.h"

using namespace xcaserver;

namespace {

/* no request has to be fast, whatever else runs on the machine: only one that
 * is never answered fails */
const int timeoutMs = 60000;

/* A certificate with its key */
class TestCert
{
  public:
	EVP_PKEY *key{};
	X509 *cert{};

	/* valid from now + from to now + to, in seconds; without an issuer
	 * self-signed */
	TestCert(const char *cn, const TestCert *issuer = nullptr,
			long from = -3600, long to = 3600)
		: key(EVP_EC_gen("P-256")), cert(X509_new())
	{
		static long serial = 0;
		X509_set_version(cert, X509_VERSION_3);
		ASN1_INTEGER_set(X509_get_serialNumber(cert), ++serial);
		X509_gmtime_adj(X509_getm_notBefore(cert), from);
		X509_gmtime_adj(X509_getm_notAfter(cert), to);
		X509_NAME *name = X509_NAME_new();
		X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
			reinterpret_cast<const unsigned char *>(cn),
			-1, -1, 0);
		X509_set_subject_name(cert, name);
		X509_set_issuer_name(cert, issuer ?
			X509_get_subject_name(issuer->cert) : name);
		X509_NAME_free(name);
		X509_set_pubkey(cert, key);
		X509_sign(cert, issuer ? issuer->key : key, EVP_sha256());
	}
	~TestCert()
	{
		X509_free(cert);
		EVP_PKEY_free(key);
	}
	TestCert(const TestCert &) = delete;
	TestCert &operator=(const TestCert &) = delete;

	bool write(const QString &certFile, const QString &keyFile) const
	{
		BIO *c = BIO_new_file(certFile.toLocal8Bit(), "w");
		BIO *k = BIO_new_file(keyFile.toLocal8Bit(), "w");
		bool ok = c && k && PEM_write_bio_X509(c, cert) == 1 &&
			PEM_write_bio_PrivateKey(k, key, nullptr, nullptr, 0,
						nullptr, nullptr) == 1;
		BIO_free(c);
		BIO_free(k);
		return ok;
	}
};

QByteArray commonName(X509 *cert)
{
	if (!cert)
		return "none";
	const X509_NAME *name = X509_get_subject_name(cert);
	const ASN1_STRING *cn = X509_NAME_ENTRY_get_data(X509_NAME_get_entry(
		name, X509_NAME_get_index_by_NID(name, NID_commonName, -1)));
	return QByteArray(reinterpret_cast<const char *>(
			ASN1_STRING_get0_data(cn)),
			qsizetype(ASN1_STRING_get_length(cn)));
}

/* A client connection from the address 127.0.0.<host> */
class Client
{
	int fd{ -1 };
	SSL_CTX *ctx{};
	SSL *ssl{};
	QByteArray in{};

	/* what one read gives; empty at the end or after the time */
	QByteArray more(int ms)
	{
		char buf[4096];
		int n;
		errno = 0;
		if (ssl) {
			ERR_clear_error();
			n = SSL_read(ssl, buf, sizeof buf);
		} else {
			pollfd p{ fd, POLLIN, 0 };
			if (poll(&p, 1, ms) <= 0) {
				timedOut = true;
				return QByteArray();
			}
			n = int(::recv(fd, buf, sizeof buf, 0));
		}
		if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
			timedOut = true;
		return n > 0 ? QByteArray(buf, n) : QByteArray();
	}

  public:
	/* the last read ended without an end of the connection */
	bool timedOut{};

	Client(int port, int host)
	{
		fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
		timeval tv{ timeoutMs / 1000, 0 };
		setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
		setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
		sockaddr_in a{};
		a.sin_family = AF_INET;
		a.sin_addr.s_addr = htonl(0x7f000000u + unsigned(host));
		if (::bind(fd, reinterpret_cast<sockaddr *>(&a), sizeof a))
			qFatal("bind to 127.0.0.%d", host);
		a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		a.sin_port = htons(uint16_t(port));
		if (::connect(fd, reinterpret_cast<sockaddr *>(&a), sizeof a))
			qFatal("connect to port %d", port);
	}
	~Client()
	{
		/* without it the session can never be resumed */
		if (ssl)
			SSL_shutdown(ssl);
		SSL_free(ssl);
		SSL_CTX_free(ctx);
		::close(fd);
	}
	Client(const Client &) = delete;
	Client &operator=(const Client &) = delete;

	/* the handshake, and for TLS 1.3 only the client's half of it */
	bool tls(const TestCert *id = nullptr, int version = TLS1_3_VERSION,
			SSL_SESSION *session = nullptr, bool verify = false)
	{
		ctx = SSL_CTX_new(TLS_client_method());
		SSL_CTX_set_min_proto_version(ctx, version);
		SSL_CTX_set_max_proto_version(ctx, version);
		if (id && (SSL_CTX_use_certificate(ctx, id->cert) != 1 ||
			   SSL_CTX_use_PrivateKey(ctx, id->key) != 1))
			return false;
		/* it trusts nobody, so it sends an alert */
		if (verify)
			SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
		ssl = SSL_new(ctx);
		SSL_set_fd(ssl, fd);
		if (session)
			SSL_set_session(ssl, session);
		return SSL_connect(ssl) == 1;
	}
	SSL_SESSION *session() const { return SSL_get1_session(ssl); }
	bool resumed() const { return SSL_session_reused(ssl) == 1; }
	QByteArray serverName() const
	{
		return commonName(SSL_get0_peer_certificate(ssl));
	}

	bool send(const QByteArray &data)
	{
		if (ssl)
			return SSL_write(ssl, data.constData(),
					int(data.size())) == data.size();
		return ::send(fd, data.constData(), size_t(data.size()),
				MSG_NOSIGNAL) == data.size();
	}
	/* a header up to its empty line, or what came instead */
	QByteArray header(int ms = timeoutMs)
	{
		timedOut = false;
		while (!in.contains("\r\n\r\n")) {
			QByteArray d = more(ms);
			if (d.isEmpty()) {
				QByteArray rest = in;
				in.clear();
				return rest;
			}
			in += d;
		}
		qsizetype end = in.indexOf("\r\n\r\n") + 4;
		QByteArray head = in.left(end);
		in.remove(0, end);
		return head;
	}
	/* the status, 0 without an answer; its body goes to body */
	int answer(QByteArray *body = nullptr, int ms = timeoutMs)
	{
		QByteArray head = header(ms);
		if (!head.startsWith("HTTP/1.1 "))
			return 0;
		qsizetype at = head.toLower().indexOf("content-length: ");
		int length = at < 0 ? 0 : head.mid(at + 16,
				head.indexOf('\r', at) - at - 16).toInt();
		while (in.size() < length) {
			QByteArray d = more(ms);
			if (d.isEmpty())
				return 0;
			in += d;
		}
		if (body)
			*body = in.left(length);
		in.remove(0, length);
		return head.mid(9, 3).toInt();
	}
	/* the server has closed the connection, and sent nothing more */
	bool ended(int ms = timeoutMs)
	{
		timedOut = false;
		return in.isEmpty() && more(ms).isEmpty() && !timedOut;
	}
};

QByteArray post(const QByteArray &path, const QByteArray &body,
		const QByteArray &header = QByteArray())
{
	return "POST " + path + " HTTP/1.1\r\nHost: x\r\n" + header +
		"Content-Length: " + QByteArray::number(body.size()) +
		"\r\n\r\n" + body;
}

Limits testLimits()
{
	Limits l;
	l.payloadMaxBytes = 131072;
	l.headerMaxBytes = 8192;
	l.readTimeoutS = 600;
	l.writeTimeoutS = 600;
	l.keepAliveMaxCount = 10;
	l.jobTimeoutS = 600;
	l.queueMax = 100;
	l.workerThreads = 4;
	l.acceptQueueMax = 16;
	l.connectionsPerPeerMax = 1000;
	return l;
}

/* A server that runs on a free port, with the handlers of the test */
class Running
{
	httplib::Server &srv;
	std::thread thread{};
	std::promise<void> release{};
	std::shared_future<void> released{ release.get_future().share() };
	bool freed{};

  public:
	int port{};
	/* requests that are in the handler of /slow */
	std::atomic<int> slow{ 0 };
	/* requests that came to the routing at all */
	std::atomic<int> routed{ 0 };

	/* before: what else the server gets before it listens */
	explicit Running(httplib::Server &s,
			const std::function<void()> &before = nullptr) : srv(s)
	{
		srv.set_keep_alive_timeout(600);
		srv.set_pre_routing_handler([this](const httplib::Request &,
						httplib::Response &res) {
			routed++;
			if (!ListenerServer::waitedTooLong())
				return httplib::Server::HandlerResponse::
								Unhandled;
			res.status = 503;
			return httplib::Server::HandlerResponse::Handled;
		});
		srv.Post("/echo", [](const httplib::Request &req,
						httplib::Response &res) {
			res.set_content(req.body, "text/plain");
		});
		srv.Post("/slow", [this](const httplib::Request &req,
						httplib::Response &res) {
			slow++;
			released.wait();
			slow--;
			res.set_content(req.body, "text/plain");
		});
		/* the certificate of the client, as EST would look at it */
		srv.Get("/who", [](const httplib::Request &req,
						httplib::Response &res) {
			X509 *cert = req.ssl ? SSL_get0_peer_certificate(
				static_cast<const SSL *>(req.ssl)) : nullptr;
			res.set_content(commonName(cert).toStdString(),
					"text/plain");
		});
		if (before)
			before();
		port = srv.bind_to_any_port("127.0.0.1");
		if (port <= 0)
			qFatal("no port");
		thread = std::thread([this]() { srv.listen_after_bind(); });
		srv.wait_until_ready();
	}
	~Running()
	{
		finish();
		srv.stop();
		thread.join();
	}
	void stop() { srv.stop(); }
	/* ends the jobs of /slow */
	void finish()
	{
		if (!freed)
			release.set_value();
		freed = true;
	}
	bool waitForSlow(int n)
	{
		return QTest::qWaitFor([this, n]() { return slow >= n; },
					timeoutMs);
	}
};

}

class test_listeners: public QObject
{
	Q_OBJECT

	QTemporaryDir dir{};
	std::unique_ptr<TestCert> foreignCa{};

	/* the EST context with a server certificate of this name */
	TlsContext context(const QString &name);
	QString file(const QString &name) const
	{
		return dir.filePath(name);
	}

  private slots:
	void initTestCase();
	void refusedFromTheHeader_data();
	void refusedFromTheHeader();
	void refusedWhileItSends_data();
	void refusedWhileItSends();
	void bodyByteByByte();
	void stopWithHalfARequest();
	void stopDuringARequest_data();
	void stopDuringARequest();
	void expectContinue();
	void pipelined();
	void strangersDoNotKeepOthersOut();
	void refusedClientMakesRoom();
	void onlyListedPaths();
	void wholeRequestsDuringALongJob();
	void anyClientCertificate_data();
	void anyClientCertificate();
	void resumptionWouldBeSeen();
	void refusalNamesTheListener();
	void contextNeedsItsKey();
	void newContextWhileClientsConnect();
};

TlsContext test_listeners::context(const QString &name)
{
	QString pointer, message;
	TlsContext ctx = makeTlsContext([&](SSL_CTX *c) {
		return setupEstTls(c, file(name + ".pem"), file(name + ".key"),
				Passwd(), &pointer, &message);
	});
	if (!ctx)
		qWarning() << pointer << message;
	return ctx;
}

void test_listeners::initTestCase()
{
	QVERIFY(dir.isValid());
	for (const char *name : { "server-a", "server-b" })
		QVERIFY(TestCert(name).write(
				file(QString(name) + ".pem"),
				file(QString(name) + ".key")));
	foreignCa.reset(new TestCert("foreign CA"));
}

void test_listeners::refusedFromTheHeader_data()
{
	QTest::addColumn<QByteArray>("lines");
	QTest::addColumn<int>("status");

	/* none of them comes with a body */
	QTest::newRow("too long") <<
		QByteArray("Content-Length: 131073\r\n") << 413;
	QTest::newRow("too long, waits for 100 Continue") << QByteArray(
		"Expect: 100-continue\r\nContent-Length: 131073\r\n") << 413;
	QTest::newRow("longer than any number") << QByteArray(
		"Content-Length: 99999999999999999999999999\r\n") << 413;
	QTest::newRow("chunked") <<
		QByteArray("Transfer-Encoding: chunked\r\n") << 411;
	QTest::newRow("chunked, other case") <<
		QByteArray("tRANSFER-eNCODING:chunked\r\n") << 411;
	QTest::newRow("chunked and a length") << QByteArray(
		"Transfer-Encoding: chunked\r\nContent-Length: 5\r\n") << 411;
	QTest::newRow("two equal lengths") << QByteArray(
		"Content-Length: 5\r\ncontent-length: 5\r\n") << 400;
	QTest::newRow("two lengths") << QByteArray(
		"Content-Length: 5\r\nContent-Length: 6\r\n") << 400;
	QTest::newRow("a list") << QByteArray(
		"Content-Length: 5, 5\r\n") << 400;
	QTest::newRow("no number") << QByteArray(
		"Content-Length: 5x\r\n") << 400;
	QTest::newRow("a sign") << QByteArray(
		"Content-Length: +5\r\n") << 400;
	QTest::newRow("empty length") << QByteArray(
		"Content-Length:\r\n") << 400;
	QTest::newRow("a line without CR") << QByteArray(
		"X-A: b\nContent-Length: 5\r\n") << 400;
	QTest::newRow("a space before the colon") << QByteArray(
		"Content-Length : 5\r\n") << 400;
	QTest::newRow("long header") << QByteArray(
		"X-A: " + QByteArray(8200, 'a') + "\r\n") << 431;
	QTest::newRow("header without an end in sight") << QByteArray(
		"X-A: " + QByteArray(100000, 'a') + "\r\n") << 431;
}

/* the answer comes without the body, while other requests run on every
 * worker that may have one */
void test_listeners::refusedFromTheHeader()
{
	QFETCH(QByteArray, lines);
	QFETCH(int, status);
	HttpServer srv(testLimits());
	Running run(srv);
	std::vector<std::unique_ptr<Client>> busy;
	for (int host : { 2, 2, 3 }) {
		busy.emplace_back(new Client(run.port, host));
		QVERIFY(busy.back()->send(post("/slow", "job")));
	}
	QVERIFY(run.waitForSlow(3));

	Client c(run.port, 4);
	QVERIFY(c.send("POST /echo HTTP/1.1\r\nHost: x\r\n" + lines + "\r\n"));
	if (QByteArray(QTest::currentDataTag()) == "a space before the colon") {
		/* the parser refuses this one, so it needs a worker */
		run.finish();
	}
	QCOMPARE(c.answer(), status);
	QVERIFY(c.ended());
	/* not even the check before the routing has seen it */
	QCOMPARE(run.routed.load(), 3);

	run.finish();
	for (auto &b : busy) {
		QByteArray body;
		QCOMPARE(b->answer(&body), 200);
		QCOMPARE(body, QByteArray("job"));
	}
}

void test_listeners::refusedWhileItSends_data()
{
	QTest::addColumn<bool>("tls");
	QTest::addColumn<QByteArray>("line");
	QTest::addColumn<int>("status");

	for (bool tls : { false, true }) {
		const char *t = tls ? "EST" : "HTTP";
		QTest::newRow(qPrintable(QString("%1, too long").arg(t))) <<
			tls << QByteArray("Content-Length: 8000000\r\n") <<
			413;
		QTest::newRow(qPrintable(QString("%1, chunked").arg(t))) <<
			tls << QByteArray("Transfer-Encoding: chunked\r\n") <<
			411;
	}
}

/* the client sends all of its body, more than any socket buffer holds, and
 * then finds the answer: the connection is not reset under it */
void test_listeners::refusedWhileItSends()
{
	QFETCH(bool, tls);
	QFETCH(QByteArray, line);
	QFETCH(int, status);
	std::unique_ptr<httplib::Server> srv;
	if (tls)
		srv.reset(new EstServer(testLimits(), context("server-a")));
	else
		srv.reset(new HttpServer(testLimits()));
	Running run(*srv);
	Client c(run.port, 2);
	QVERIFY(!tls || c.tls());
	QVERIFY(c.send("POST /echo HTTP/1.1\r\nHost: x\r\n" + line + "\r\n"));
	const QByteArray part(100000, 'b');
	for (int i = 0; i < 80; i++)
		QVERIFY2(c.send(part), qPrintable(QString::number(i)));
	QCOMPARE(c.answer(), status);
	QVERIFY(c.ended());
	QCOMPARE(run.routed.load(), 0);
}

/* bodies that come a byte at a time, more than there are workers, from three
 * peers: the requests of a fourth are answered meanwhile. A worker that waits
 * for a body would do so for the read timeout, far longer than the client */
void test_listeners::bodyByteByByte()
{
	HttpServer srv(testLimits());
	Running run(srv);
	const QByteArray body = "0123456789abcdef";
	std::vector<std::unique_ptr<Client>> slow;
	for (int host : { 2, 2, 3, 3, 4, 4 }) {
		slow.emplace_back(new Client(run.port, host));
		QVERIFY(slow.back()->send(post("/echo", body).chopped(
						body.size())));
	}
	for (char ch : body) {
		Client c(run.port, 5);
		QByteArray got;
		QVERIFY(c.send(post("/echo", "quick")));
		QCOMPARE(c.answer(&got), 200);
		QCOMPARE(got, QByteArray("quick"));
		for (auto &s : slow)
			QVERIFY(s->send(QByteArray(1, ch)));
	}
	for (auto &s : slow) {
		QByteArray got;
		QCOMPARE(s->answer(&got), 200);
		QCOMPARE(got, body);
	}
	/* one that never comes ends at the read timeout, without an answer */
	Limits limits = testLimits();
	limits.readTimeoutS = 1;
	HttpServer shortSrv(limits);
	Running shortRun(shortSrv);
	Client c(shortRun.port, 2);
	QVERIFY(c.send(post("/echo", body).chopped(1)));
	QVERIFY(c.ended());
}

/* a stop does not wait for the rest of a request */
void test_listeners::stopWithHalfARequest()
{
	HttpServer srv(testLimits());
	std::unique_ptr<Running> run(new Running(srv));
	Client c(run->port, 2);
	QVERIFY(c.send(post("/echo", "0123456789",
				"Expect: 100-continue\r\n").chopped(10)));
	QCOMPARE(c.header(), QByteArray("HTTP/1.1 100 Continue\r\n\r\n"));
	QVERIFY(c.send("01234"));
	run.reset();
	QVERIFY(c.ended());
}

void test_listeners::stopDuringARequest_data()
{
	QTest::addColumn<bool>("tls");
	QTest::newRow("est") << true;
	QTest::newRow("http") << false;
}

/* a request that is being handled gets its answer, nobody else gets in */
void test_listeners::stopDuringARequest()
{
	QFETCH(bool, tls);
	std::unique_ptr<ListenerServer> srv;
	if (tls)
		srv.reset(new EstServer(testLimits(), context("server-a")));
	else
		srv.reset(new HttpServer(testLimits()));
	Running run(*srv);
	Client c(run.port, 2), idle(run.port, 3);
	QVERIFY(!tls || (c.tls() && idle.tls()));
	QVERIFY(c.send(post("/slow", "job")));
	QVERIFY(run.waitForSlow(1));
	run.stop();
	QVERIFY(idle.ended());
	run.finish();
	QByteArray got;
	QCOMPARE(c.answer(&got), 200);
	QCOMPARE(got, QByteArray("job"));
	QVERIFY(c.ended());
}

void test_listeners::expectContinue()
{
	HttpServer srv(testLimits());
	Running run(srv);
	const QByteArray body(100000, 'b');
	Client c(run.port, 2);
	/* twice, the second on the connection that was kept */
	for (int i = 0; i < 2; i++) {
		QByteArray request = post("/echo", body,
						"Expect: 100-Continue\r\n");
		QVERIFY(c.send(request.chopped(body.size())));
		QCOMPARE(c.header(), QByteArray("HTTP/1.1 100 Continue\r\n\r\n"));
		QVERIFY(c.send(body));
		QByteArray got;
		QCOMPARE(c.answer(&got), 200);
		QCOMPARE(got, body);
	}
	/* with its body at once, and with HTTP/1.0, there is nothing to say */
	QVERIFY(c.send(post("/echo", "abc", "Expect: 100-continue\r\n")));
	QCOMPARE(c.answer(), 200);
	Client old(run.port, 2);
	QVERIFY(old.send("POST /echo HTTP/1.0\r\nExpect: 100-continue\r\n"
			"Content-Length: 3\r\n\r\n"));
	QCOMPARE(old.header(500), QByteArray());
	QVERIFY(old.timedOut);
	QVERIFY(old.send("abc"));
	QCOMPARE(old.answer(), 200);
}

/* two requests in one packet get their own bodies; so does one whose body
 * nobody has read */
void test_listeners::pipelined()
{
	HttpServer srv(testLimits());
	Running run(srv);
	Client c(run.port, 2);
	QVERIFY(c.send(post("/echo", "first") + post("/echo", "second") +
		"GET /who HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nxyz"
		+ post("/echo", "last")));
	for (const char *want : { "first", "second", "none", "last" }) {
		QByteArray got;
		QCOMPARE(c.answer(&got), 200);
		QCOMPARE(got, QByteArray(want));
	}
}

/* anybody can make a certificate, so it does not keep the connection */
void test_listeners::strangersDoNotKeepOthersOut()
{
	EstServer srv(testLimits(), context("server-a"));
	Running run(srv);
	TestCert self("self-signed");
	std::vector<std::unique_ptr<Client>> strangers;
	for (int i = 0; i < 200; i++) {
		strangers.emplace_back(new Client(run.port, 2));
		QVERIFY(strangers.back()->tls(&self));
	}
	Client c(run.port, 3);
	QVERIFY(c.tls());
	QVERIFY(c.send("GET /who HTTP/1.1\r\nHost: x\r\n\r\n"));
	QCOMPARE(c.answer(), 200);
}

/* what a refused client still sends waits for a worker like a request, but the
 * connection has had its answer: it is closed for a new one. The only worker is
 * busy meanwhile */
void test_listeners::refusedClientMakesRoom()
{
	Limits limits = testLimits();
	limits.workerThreads = 1;
	limits.acceptQueueMax = 1;
	HttpServer srv(limits);
	Running run(srv);
	Client refused(run.port, 2);
	QVERIFY(refused.send("POST /echo HTTP/1.1\r\nHost: x\r\n"
			"Content-Length: 999999\r\n\r\n"));
	QCOMPARE(refused.answer(), 413);
	Client busy(run.port, 3);
	QVERIFY(busy.send(post("/slow", "job")));
	QVERIFY(run.waitForSlow(1));
	QVERIFY(refused.send(QByteArray(1000, 'x')));
	/* the gate has seen it: nobody reads it before the worker is free */
	QTest::qWait(500);
	Client late(run.port, 4);
	QVERIFY(late.send(post("/echo", "late")));
	QTest::qWait(500);
	run.finish();
	QCOMPARE(busy.answer(), 200);
	QByteArray got;
	QCOMPARE(late.answer(&got), 200);
	QCOMPARE(got, QByteArray("late"));
}

/* a path that is not in the list is 404 without a body whatever the library
 * would do with it, another method 405; the library decodes a path before it
 * is compared */
void test_listeners::onlyListedPaths()
{
	HttpServer srv(testLimits());
	/* handlers that are not in the list, before and after it */
	srv.Get("/v1/health", [](const httplib::Request &,
			httplib::Response &res) { res.status = 200; });
	Running run(srv, [&srv]() {
		PublicPaths paths(srv);
		paths.get("/crl/[a-z]+\\.crl", [](const httplib::Request &,
				httplib::Response &res) {
			res.set_content("list", "text/plain");
		});
		paths.post("/pkix/", [](const httplib::Request &,
				httplib::Response &) {
			throw std::runtime_error("secret of the server");
		});
	});
	const struct {
		const char *request;
		int status;
		const char *allow;
	} cases[] {
		{ "GET /crl/ca.crl", 200, "" }, { "GET /crl/%63a.crl", 200, "" },
		{ "GET /crl/ca.crl?x=/v1/health", 200, "" },
		{ "GET /v1/health", 404, "" }, { "POST /echo", 404, "" },
		{ "GET /", 404, "" }, { "GET /crl/", 404, "" },
		{ "GET /crl/../v1/health", 404, "" },
		{ "GET /crl/ca.crl/", 404, "" }, { "OPTIONS /", 404, "" },
		{ "POST /crl/ca.crl", 405, "GET, HEAD" },
		{ "OPTIONS /crl/ca.crl", 405, "GET, HEAD" },
		{ "GET /pkix/", 405, "POST" }, { "HEAD /pkix/", 405, "POST" },
		{ "POST /pkix/", 500, "" },
	};
	for (const auto &t : cases) {
		Client c(run.port, 2);
		QVERIFY(c.send(QByteArray(t.request) + " HTTP/1.1\r\n"
				"Host: x\r\nContent-Length: 0\r\n\r\n"));
		QByteArray head = c.header();
		QVERIFY2(head.startsWith("HTTP/1.1 " +
			QByteArray::number(t.status) + " "),
			t.request + QByteArray(": ") + head);
		const QByteArray allow(t.allow);
		QVERIFY2(allow.isEmpty() ? !head.contains("Allow:") :
			head.contains("Allow: " + allow + "\r\n"), head);
		if (t.status != 200)
			QVERIFY2(head.contains("Content-Length: 0\r\n"), head);
		QVERIFY2(!head.contains("secret"), head);
	}
	Client c(run.port, 2);
	QVERIFY(c.send("HEAD /crl/ca.crl HTTP/1.1\r\nHost: x\r\n\r\n"));
	QByteArray head = c.header();
	QVERIFY2(head.startsWith("HTTP/1.1 200 ") &&
			head.contains("Content-Length: 4\r\n"), head);
}

/* whole requests that wait for their share keep others out, but neither
 * another listener nor for longer than the job and the job timeout */
void test_listeners::wholeRequestsDuringALongJob()
{
	Limits limits = testLimits();
	limits.jobTimeoutS = 3;
	EstServer srv(limits, context("server-a"));
	/* the 503 is the one of the product, the handlers are those of run */
	Running run(srv, [&srv]() {
		PublicPaths paths(srv);
		paths.post("/slow", nullptr);
		paths.get("/who", nullptr);
	});
	RestServer rest(testLimits(), context("server-b"));
	Running restRun(rest);
	std::vector<std::unique_ptr<Client>> flood;
	/* threads + queue, all of them open */
	for (int i = 0; i < 20; i++) {
		flood.emplace_back(new Client(run.port, 2));
		QVERIFY(flood.back()->tls());
		QVERIFY(flood.back()->send(post("/slow", "job")));
	}
	QVERIFY(run.waitForSlow(2));
	/* all the others are there, and then wait for too long */
	QVERIFY(QTest::qWaitFor([&srv]() {
			return srv.waitingRequests() == 18; }, timeoutMs));
	QTest::qWait(4500);
	for (int i = 0; i < 180; i++) {
		Client c(run.port, 2);
		QVERIFY(!c.tls());
	}
	{
		Client c(run.port, 3);
		QVERIFY(!c.tls());
	}
	Client other(restRun.port, 3);
	QVERIFY(other.tls());
	QVERIFY(other.send("GET /who HTTP/1.1\r\nHost: x\r\n\r\n"));
	QCOMPARE(other.answer(), 200);

	run.finish();
	int answered = 0, late = 0;
	for (auto &f : flood) {
		int status = f->answer();
		answered += status == 200;
		late += status == 503;
	}
	/* the share of one client is two of the four workers */
	QCOMPARE(answered, 2);
	QCOMPARE(late, 18);
	Client c(run.port, 3);
	QVERIFY(c.tls());
	QVERIFY(c.send("GET /who HTTP/1.1\r\nHost: x\r\n\r\n"));
	QCOMPARE(c.answer(), 200);
}

void test_listeners::anyClientCertificate_data()
{
	QTest::addColumn<QByteArray>("name");
	QTest::addColumn<bool>("foreign");
	QTest::addColumn<int>("from");
	QTest::addColumn<int>("to");
	QTest::addColumn<int>("version");

	for (int v : { TLS1_2_VERSION, TLS1_3_VERSION }) {
		const char *t = v == TLS1_2_VERSION ? "1.2" : "1.3";
		auto row = [t](const char *what) -> QTestData & {
			return QTest::newRow(qPrintable(QString("%1, TLS %2")
				.arg(what, t)));
		};
		row("none") << QByteArray() << false << 0 << 0 << v;
		row("self-signed") << QByteArray("self") << false <<
			-3600 << 3600 << v;
		row("expired") << QByteArray("expired") << false <<
			-7200 << -3600 << v;
		row("not yet valid") << QByteArray("early") << false <<
			3600 << 7200 << v;
		row("foreign CA") << QByteArray("foreign") << true <<
			-3600 << 3600 << v;
	}
}

/* The handshake goes on, and the handler sees the certificate; no session is
 * resumed. A revoked one is no other case here: nothing looks at it */
void test_listeners::anyClientCertificate()
{
	QFETCH(QByteArray, name);
	QFETCH(bool, foreign);
	QFETCH(int, from);
	QFETCH(int, to);
	QFETCH(int, version);
	EstServer srv(testLimits(), context("server-a"));
	Running run(srv);
	std::unique_ptr<TestCert> id;
	if (!name.isEmpty())
		id.reset(new TestCert(name, foreign ? foreignCa.get() :
						nullptr, from, to));
	SSL_SESSION *session = nullptr;
	for (int i = 0; i < 2; i++) {
		Client c(run.port, 2);
		QVERIFY(c.tls(id.get(), version, session));
		QVERIFY(!c.resumed());
		QVERIFY(c.send("GET /who HTTP/1.1\r\nHost: x\r\n\r\n"));
		QByteArray got;
		QCOMPARE(c.answer(&got), 200);
		QCOMPARE(got, id ? name : QByteArray("none"));
		SSL_SESSION_free(session);
		session = c.session();
	}
	SSL_SESSION_free(session);
}

/* The control of anyClientCertificate(): with a context that does not turn it
 * off, the same client does resume its session */
void test_listeners::resumptionWouldBeSeen()
{
	EstServer srv(testLimits(), makeTlsContext([this](SSL_CTX *c) {
		return SSL_CTX_use_certificate_chain_file(c,
				file("server-a.pem").toLocal8Bit()) == 1 &&
			SSL_CTX_use_PrivateKey_file(c,
				file("server-a.key").toLocal8Bit(),
				SSL_FILETYPE_PEM) == 1;
	}));
	Running run(srv);
	for (int version : { TLS1_2_VERSION, TLS1_3_VERSION }) {
		SSL_SESSION *session = nullptr;
		for (int i = 0; i < 2; i++) {
			Client c(run.port, 2);
			QVERIFY(c.tls(nullptr, version, session));
			QCOMPARE(c.resumed(), i == 1);
			QVERIFY(c.send("GET /who HTTP/1.1\r\nHost: x\r\n"
					"\r\n"));
			QCOMPARE(c.answer(), 200);
			SSL_SESSION_free(session);
			session = c.session();
		}
		SSL_SESSION_free(session);
	}
}

/* a client that breaks off the handshake on EST is reported as one of EST */
void test_listeners::refusalNamesTheListener()
{
	std::atomic<int> est{ 0 }, others{ 0 };
	bool connected, reported;
	setRefusalHook([&est, &others](const HandshakeRefusal &r) {
		(r.listener == Listener::est ? est : others)++;
	});
	{
		EstServer srv(testLimits(), context("server-a"));
		Running run(srv);
		Client c(run.port, 2);
		connected = c.tls(nullptr, TLS1_3_VERSION, nullptr, true);
		reported = QTest::qWaitFor([&est, &others]() {
					return est + others > 0; }, timeoutMs);
	}
	setRefusalHook(nullptr);
	QVERIFY(!connected);
	QVERIFY(reported);
	QCOMPARE(est.load(), 1);
	QCOMPARE(others.load(), 0);
}

/* a certificate and a key that do not belong together, with the pointer */
void test_listeners::contextNeedsItsKey()
{
	QString pointer, message;
	TlsContext ctx = makeTlsContext([&](SSL_CTX *c) {
		return setupEstTls(c, file("server-a.pem"),
			file("server-b.key"), Passwd(), &pointer, &message);
	});
	QVERIFY(!ctx);
	QCOMPARE(pointer, QString("/est/tls/key"));
	EstServer srv(testLimits(), std::move(ctx));
	QVERIFY(!srv.is_valid());
}

void test_listeners::newContextWhileClientsConnect()
{
	Limits limits = testLimits();
	limits.acceptQueueMax = 64;
	limits.keepAliveMaxCount = 1000;
	EstServer srv(limits, context("server-a"));
	Running run(srv);
	Client before(run.port, 2);
	QVERIFY(before.tls());
	QCOMPARE(before.serverName(), QByteArray("server-a"));

	std::atomic<bool> stop{ false };
	std::atomic<int> served{ 0 }, failed{ 0 };
	std::vector<std::thread> clients;
	for (int i = 0; i < 4; i++)
		clients.emplace_back([&run, &stop, &served, &failed, i]() {
			while (!stop) {
				Client c(run.port, 3 + i);
				bool ok = c.tls() && c.send("GET /who "
					"HTTP/1.1\r\nHost: x\r\n\r\n") &&
					c.answer() == 200;
				(ok ? served : failed)++;
			}
		});
	/* however slow the clients are */
	QDeadlineTimer end(timeoutMs);
	for (int i = 0; i < 300 || (served <= 20 && !end.hasExpired()); i++) {
		srv.setContext(context(i % 2 ? "server-a" : "server-b"));
		std::this_thread::sleep_for(std::chrono::milliseconds(2));
	}
	bool replaced = srv.setContext(context("server-b"));
	/* none is no context: the server keeps the one it has */
	bool emptied = srv.setContext(nullptr);
	stop = true;
	for (std::thread &t : clients)
		t.join();
	QVERIFY(replaced);
	QVERIFY(!emptied);
	QCOMPARE(failed.load(), 0);
	QVERIFY(served > 20);

	/* a new connection has the new certificate, the open one goes on */
	Client after(run.port, 2);
	QVERIFY(after.tls());
	QCOMPARE(after.serverName(), QByteArray("server-b"));
	QVERIFY(before.send("GET /who HTTP/1.1\r\nHost: x\r\n\r\n"));
	QCOMPARE(before.answer(), 200);
}

QTEST_GUILESS_MAIN(test_listeners)
#include "test_listeners.moc"
