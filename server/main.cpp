/* vi: set sw=4 ts=4:
 *
 * xca-server (BTD-154): the REST server of the bxc-pki fork.
 *
 *   xca-server --config <xca-server.json>            start
 *   xca-server --config <xca-server.json> --check-config
 *   xca-server --version
 *
 * Start: the configuration is checked, the API keys of the roles and the
 * password of an encrypted TLS key are read (BTD-155), the CRLs of the
 * client CAs are loaded and checked (BTD-313: one per client CA, signed
 * by it, not expired; else invalid_config /tls/client_crl), the lock
 * <database>.lock is taken (database_in_use if another process holds it),
 * the TLS server is set up (tls.h: TLS 1.2 at least, the client CAs; mTLS:
 * no handshake without a client certificate of those CAs unless API keys
 * are on) and bound, the DB worker opens the database and writes
 * server.start, then the server answers until SIGTERM or SIGINT. The
 * optional health listener (BTD-163) answers from before the open until the
 * last request is done. Stop:
 * no new connections, the running job finishes, the summaries of the
 * rate-limited auth.denied entries are written, the worker writes
 * server.stop and closes the database, the lock is released, exit 0.
 *
 * SIGHUP is the reload of POST /v1/reload without a client: the way back in
 * after a client CRL has expired, when the clients of its CA get no handshake
 * any more (BTD-313). The expiry and the result of the SIGHUP go to stderr. One that
 * comes while the server starts is done after the start.
 *
 * The CRL scheduler (BTD-355, crl_scheduler.h) issues the CRLs of the CAs that
 * are due, at the start and while the server runs.
 *
 * Exit codes: 0 ok, 1 an error at run time, 2 a refused configuration or
 * command line and database_in_use. Errors are one JSON error object on
 * stderr (the form of bxc-pki), e.g. {"code":"invalid_config",
 * "detail":"/limits/queue_max: required member is missing",...}.
 */

#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <ctime>
#include <memory>
#include <thread>

#include <QCoreApplication>
#include <QJsonObject>
#include <QStringList>

#include <openssl/crypto.h>
#include <openssl/provider.h>
#include <openssl/ui.h>

#include "local.h"
#include "lib/audit.h"
#include "lib/database_lock.h"
#include "lib/debug_info.h"
#include "lib/func.h"
#include "lib/exception.h"
#include "lib/func_base.h"
#include "lib/json_report.h"
#include "lib/Passwd.h"
#include "lib/pki_export.h"
#include "lib/PwDialogCore.h"

#include "auth.h"
#include "config.h"
#include "connections.h"
#include "crl_scheduler.h"
#include "health.h"
#include "metrics.h"
#include "session.h"
#include "tls.h"
#include "worker.h"
/* last: sys/param.h of the header redefines MIN of lib/base.h, which
 * is quiet only in this order (system header) */
#include "routes.h"

using namespace xcaserver;

namespace {

const int exitOk = 0;
const int exitFailure = 1;
const int exitConfig = 2;

std::atomic<int> stopSignal{ 0 };
std::atomic<bool> reloadSignal{ false };

extern "C" void onStopSignal(int sig)
{
	stopSignal = sig;
}

extern "C" void onReloadSignal(int)
{
	reloadSignal = true;
}

int fail(const QString &code, const QString &detail, int rc = exitFailure)
{
	JsonReport::write(stderr, JsonReport::error(code, detail));
	return rc;
}

int configError(const ConfigError &e)
{
	return fail(e.code, e.detail(), exitConfig);
}

int uiwriter(UI *, UI_STRING *)
{
	/* OpenSSL never prompts on a server */
	return 1;
}

QString httpLibrary()
{
	return QString("cpp-httplib %1").arg(CPPHTTPLIB_VERSION);
}

QString usage()
{
	return QObject::tr("usage: xca-server --config <xca-server.json> "
			"[--check-config] | --version");
}

/* The reload of SIGHUP, on the watcher thread, which also handles the stop
 * signals: it waits a few seconds at most, the job itself is not cut short */
void reloadOnSignal(DbWorker &worker, const Config &config,
		std::shared_ptr<const ClientCas> cas, RoleHolder &roles)
{
	JobResult r = reloadConfiguration(worker, config, cas, roles, QString(),
			nullptr, std::min<qint64>(config.limits.jobTimeoutS, 5));
	if (r.state == JobResult::done && !r.body.contains("invalid_config"))
		JsonReport::write(stderr, QJsonObject{
			{ "event", "config_reload" }, { "trigger", "SIGHUP" },
			{ "crl_next_update", r.body["crl_next_update"] } });
	else if (r.state == JobResult::done)
		fail(r.body["code"].toString(), QObject::tr(
			"SIGHUP: nothing changed: %1")
			.arg(r.body["detail"].toString()));
	else if (r.state == JobResult::timedOut)
		fail("job_timeout", QObject::tr("SIGHUP: the reload is still "
			"waiting for the database worker; config.reload in the "
			"audit log has its result"));
	else
		fail(r.code.isEmpty() ? QString("reload_failed") : r.code,
			QObject::tr("SIGHUP: nothing changed: %1").arg(
			r.state == JobResult::queueFull ? QObject::tr(
			"the job queue of the database is full") : r.detail));
}

int serve(const Config &config, const OperationTable &operations)
{
	std::shared_ptr<const RoleTable> roles;
	std::shared_ptr<const ClientCas> clientCas;
	Passwd keyPassword;
	/* first: its default would end the process, and a CRL put in place
	 * during the start would not be loaded */
	std::signal(SIGHUP, onReloadSignal);
	try {
		config.checkFiles();
		/* the API keys: each one read, at least 32 bytes, kept as
		 * HMAC only */
		roles = RoleTable::build(config);
		QString error;
		clientCas = loadClientCas(config.tlsClientCa, &error);
		if (!clientCas)
			throw ConfigError("/tls/client_ca", error);
		std::shared_ptr<const ClientCrls> crls = loadClientCrls(
			config.tlsClientCrl, *clientCas, nullptr, &error);
		if (!crls)
			throw ConfigError("/tls/client_crl", error);
		setClientCrls(crls);
		if (!config.tlsKeyPassword.isEmpty()) {
			try {
				keyPassword = PwDialogHeadless::readSource(
						config.tlsKeyPassword);
			} catch (errorEx &e) {
				throw ConfigError("/tls/key_password",
						e.getString());
			}
		}
	} catch (ConfigError &e) {
		return configError(e);
	}
	/* the database belongs to this process until it stops; the kernel
	 * releases the lock when the process ends, also after SIGKILL
	 * (BTD-302) */
	std::unique_ptr<DatabaseLock> lock;
	try {
		lock.reset(new DatabaseLock(config.databasePath,
				DatabaseLock::Exclusive));
	} catch (serviceError &e) {
		/* database_in_use or database_lock_unavailable */
		return fail(e.code, e.getString(), exitConfig);
	} catch (errorEx &e) {
		return fail("database_lock_unavailable", e.getString(),
			exitConfig);
	}

	QString tlsPointer, tlsMessage;
	TlsServer srv(config.limits, [&](SSL_CTX *ctx) {
		return setupTls(ctx, config, *clientCas, keyPassword,
				&tlsPointer, &tlsMessage);
	});
	keyPassword.cleanse();
	if (!srv.is_valid())
		return configError(tlsPointer.isEmpty() ? ConfigError("/tls",
			QObject::tr("the certificate, key or client CA cannot "
			"be loaded")) : ConfigError(tlsPointer, tlsMessage));
	DbWorker worker(config.databasePassword,
			size_t(config.limits.queueMax));
	RoleHolder roleHolder(roles);
	CrlScheduler scheduler(worker, config.crlCheckIntervalS);
	AuthAudit audit(worker, config);
	Metrics metrics(config.metrics, scheduler);
	installRoutes(srv, worker, config, operations, clientCas, roleHolder,
			audit, metrics);
	if (!srv.bind_to_port(config.listenAddress.toStdString(),
				config.listenPort))
		return fail("listen_failed", QObject::tr("Cannot listen on "
			"%1:%2").arg(config.listenAddress)
			.arg(config.listenPort));
	/* the optional health listener, plain HTTP (BTD-163) */
	Readiness readiness(worker, config.limits.jobTimeoutS);
	std::unique_ptr<httplib::Server> health;
	if (config.health.enabled) {
		health = healthServer(readiness, worker, config.limits,
				scheduler);
		if (!health->bind_to_port(config.health.address.toStdString(),
					config.health.port))
			return fail("listen_failed", QObject::tr("Cannot "
				"listen on %1:%2 (health)")
				.arg(config.health.address)
				.arg(config.health.port));
	}

	/* a stop signal during the open stops right after it */
	std::signal(SIGTERM, onStopSignal);
	std::signal(SIGINT, onStopSignal);
	/* the probes are answered while the database is opened */
	std::thread healthThread;
	if (health)
		healthThread = std::thread([&health]() {
			health->listen_after_bind();
		});
	auto stopHealth = [&health, &healthThread]() {
		if (!healthThread.joinable())
			return;
		health->stop();
		healthThread.join();
	};
	worker.start();
	JobResult opened = worker.call([&config]() {
		return openSession(config, httpLibrary());
	});
	if (opened.state != JobResult::done) {
		worker.shutdown([]() { return closeSession(); });
		stopHealth();
		return fail(opened.code, opened.detail,
			opened.code == "role_needs_sha256" ? exitConfig :
							exitFailure);
	}
	for (const QJsonValue &v : opened.body["cannot_sign"].toArray()) {
		QJsonObject o = v.toObject();
		o["event"] = "ca_cannot_sign";
		JsonReport::write(stderr, o);
	}

	/* refused handshakes: auth.denied without an actor */
	setRefusalHook([&audit](const HandshakeRefusal &r) {
		DeniedEvent e(r.listener);
		e.errorCode = "tls_handshake_failed";
		e.objectType = "connection";
		e.params["peer_address"] = r.peer;
		e.params["tls_alert"] = r.alert;
		/* revoked, crl_missing, ... (BTD-313), else the OpenSSL
		 * text of the verification error or the alert */
		e.params["reason"] = !r.reason.isEmpty() ? r.reason :
			r.verifyError.isEmpty() ? r.alert : r.verifyError;
		if (!r.verifyError.isEmpty())
			e.params["verify_error"] = r.verifyError;
		if (!r.subject.isEmpty()) {
			e.params["subject"] = r.subject;
			e.params["issuer"] = r.issuer;
		}
		audit.denied(e, false);
	});

	readiness.setStarted(true);
	/* the first check now: a CRL may have come due while no server ran */
	if (!stopSignal)
		scheduler.start();

	std::atomic<bool> listening{ true };
	/* stop() is not async-signal-safe: a thread watches the flag; it
	 * also ends the minutes of the auth.denied rate limit, runs the
	 * reload of SIGHUP and names each CRL
	 * that has expired, once and after every reload that keeps it so */
	std::thread watcher([&]() {
		std::shared_ptr<const ClientCrls> crls;
		time_t checked = 0;
		auto tick = std::chrono::steady_clock::now();
		while (listening && !stopSignal) {
			std::this_thread::sleep_for(
				std::chrono::milliseconds(50));
			auto now = std::chrono::steady_clock::now();
			if (now - tick >= std::chrono::seconds(1)) {
				tick = now;
				audit.tick();
				if (crls != clientCrls()) {
					crls = clientCrls();
					checked = 0;
				}
				time_t t = std::time(nullptr);
				for (const auto &i : crls->issuers) {
					if (i.expires <= checked ||
					    i.expires > t)
						continue;
					fail("client_crl_expired", QObject::tr(
						"the CRL of '%1' in "
						"tls.client_crl expired at %2: "
						"the client certificates of "
						"this CA are refused until a "
						"new one is loaded (put it in "
						"place, then send this process "
						"SIGHUP)").arg(i.name,
						i.nextUpdate));
				}
				checked = t;
			}
			if (reloadSignal.exchange(false))
				reloadOnSignal(worker, config, clientCas,
						roleHolder);
		}
		readiness.setStarted(false);
		/* before the running requests end, not after them */
		scheduler.requestStop();
		srv.stop();
	});
	bool ok = srv.listen_after_bind();
	listening = false;
	watcher.join();
	/* a signature that has begun is finished */
	scheduler.stop();
	setRefusalHook(nullptr);
	std::signal(SIGTERM, SIG_DFL);
	std::signal(SIGINT, SIG_DFL);
	/* too late for a reload, and no reason to end without server.stop */
	std::signal(SIGHUP, SIG_IGN);
	/* the entries the rate limit held back, before server.stop */
	audit.flush();

	JobResult closed = worker.shutdown([]() { return closeSession(); });
	/* the entries above may wait for the database: until they are written
	 * the process is alive for its probes, and not ready */
	stopHealth();
	lock.reset();
	if (closed.state != JobResult::done)
		return fail(closed.code, closed.detail);
	if (!ok && !stopSignal)
		return fail("listen_failed", QObject::tr("The server stopped "
			"listening on %1:%2").arg(config.listenAddress)
			.arg(config.listenPort));
	return exitOk;
}

int run(const QStringList &args)
{
	QString file;
	bool check = false;
	for (int i = 0; i < args.size(); i++) {
		const QString &a = args[i];
		if (a == "--version") {
			console_write(stdout, QString("xca-server %1 (%2, %3)\n")
				.arg(version_str(false)).arg(httpLibrary())
				.arg(OpenSSL_version(OPENSSL_VERSION)).toUtf8());
			return exitOk;
		} else if (a == "--help" || a == "-h") {
			console_write(stdout, (usage() + "\n").toUtf8());
			return exitOk;
		} else if (a == "--check-config") {
			check = true;
		} else if (a == "--config" && i + 1 < args.size()) {
			file = args[++i];
		} else if (a.startsWith("--config=")) {
			file = a.mid(9);
		} else {
			return fail("usage", QObject::tr("Unknown argument "
				"'%1'; %2").arg(a).arg(usage()), exitConfig);
		}
	}
	if (file.isEmpty())
		return fail("usage", usage(), exitConfig);
	OperationTable operations;
	QString error;
	if (!operations.parse(QByteArray(rolesJson), &error))
		return fail("internal_error", error);
	Config config;
	try {
		config = Config::load(file);
	} catch (ConfigError &e) {
		return configError(e);
	}
	/* also for --check-config: the start would fail */
	if (!reserveDescriptors(config.limits, &error))
		return configError(ConfigError("/limits/accept_queue_max",
					error));
	if (check)
		return exitOk;
	return serve(config, operations);
}

}

int main(int argc, char *argv[])
{
	debug_info::init();
	QCoreApplication app(argc, argv);
	/* the data and settings directories of XCA (oids.txt, eku.txt) */
	app.setApplicationName("de.hohnstaedt.xca");
	app.setOrganizationDomain("hohnstaedt.de");
	app.setApplicationVersion(XCA_VERSION);

	OSSL_PROVIDER_try_load(nullptr, "legacy", 1);
	ign_openssl_error();
	UI_METHOD *ui = UI_create_method("xca-server");
	UI_method_set_writer(ui, uiwriter);
	UI_set_default_method(ui);
	installHooks();
	JsonReport::setActive(true);

	int ret = run(app.arguments().mid(1));

	pki_export::free_elements();
	RoleTable::wipeProcessKey();
	UI_set_default_method(UI_OpenSSL());
	UI_destroy_method(ui);
	return ret;
}
