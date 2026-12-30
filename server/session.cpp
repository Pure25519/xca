/* vi: set sw=4 ts=4:
 *
 * The database session of xca-server (BTD-154, BTD-155), see session.h. Runs on
 * the DB worker only.
 */

#include "session.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QMap>
#include <QObject>
#include <QRegularExpression>
#include <QSet>
#include <QStringList>

#include "lib/audit.h"
#include "lib/database_model.h"
#include "lib/exception.h"
#include "lib/index_check.h"
#include "lib/issuer_state.h"
#include "lib/oid.h"
#include "lib/pass_info.h"
#include "lib/pki_export.h"
#include "lib/pki_x509.h"
#include "lib/settings.h"
#include "lib/sql.h"
#include "lib/XcaProgress.h"
#include "lib/XcaWarningCore.h"

#include "config.h"
#include "enrollment_start.h"
#include "tls.h"
#include "worker.h"

namespace xcaserver {

namespace {

/* Messages of lib/ go to stderr as text, like the command line's;
 * collects the errors of the OID initialisation */
class ServerWarning: public xcaWarningCore
{
  public:
	static QStringList *collect;

	void error(const QString &msg) override
	{
		if (collect)
			*collect << msg;
		print_cmdline(COL_RED "Error", msg);
	}
};
QStringList *ServerWarning::collect;

/* No spinner on a server */
class SilentProgress: public XcaProgress_i
{
  public:
	void start(const QString &, int) override { }
	void stop() override { }
	void increment() override { }
};

void initObjects()
{
	QStringList errors;
	ServerWarning::collect = &errors;
	try {
		initOIDs();
	} catch (errorEx &err) {
		errors << err.getString();
	}
	ServerWarning::collect = nullptr;
	if (!errors.isEmpty())
		throw serviceError("oid_init_failed", QObject::tr(
			"The OID initialisation failed: %1")
			.arg(errors.join("; ")));
}

ServiceContext serverContext()
{
	return ServiceContext::localUser(ServiceContext::rest);
}

qint64 count(const QString &sql)
{
	XSqlQuery q;
	SQL_PREPARE(q, sql);
	execOrThrow(q, "status");
	return q.next() ? q.value(0).toLongLong() : 0;
}

qint64 countItems(const QList<enum pki_type> &types)
{
	QStringList t;
	for (enum pki_type type : types)
		t << QString::number(int(type));
	return count(QString("SELECT COUNT(*) FROM items WHERE del=0 AND "
			"type IN (%1)").arg(t.join(",")));
}

}

QMap<QString, qint64> bootstrapCas()
{
	QMap<QString, qint64> cas;
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT value FROM settings" + noIndex() +
		" WHERE key_ LIKE 'bootstrap_%'");
	execOrThrow(q, "CA scope");
	while (nextOrThrow(q, "CA scope")) {
		QJsonObject row = QJsonDocument::fromJson(
			q.value(0).toString().toUtf8()).object();
		if (row.value("kind").toString() == "ca")
			cas.insert(row.value("bootstrap_id").toString(),
				qint64(row.value("item").toDouble()));
	}
	return cas;
}

QList<qint64> caItems(const QStringList &ids)
{
	return caItems(ids, bootstrapCas());
}

QList<qint64> caItems(const QStringList &ids, const QMap<QString, qint64> &cas)
{
	QList<qint64> items;
	for (const QString &id : ids) {
		pki_x509 *ca = dynamic_cast<pki_x509 *>(
				Store.find(quint64(cas.value(id))));
		for (const QVariant &v : IssuerState::ids(ca))
			if (!items.contains(v.toLongLong()))
				items << v.toLongLong();
	}
	return items;
}

void installHooks()
{
	xcaWarning::setGui(new ServerWarning());
	XcaProgress::setGui(new SilentProgress());
}

/* The earliest nextUpdate of the client CRLs in use (BTD-313) */
static QString crlNextUpdate()
{
	std::shared_ptr<const ClientCrls> crls = clientCrls();
	return crls ? crls->nextUpdate : QString();
}

QJsonObject openSession(const Config &config, const QString &httpLibrary)
{
	initObjects();
	Settings.clear();
	if (!QFileInfo::exists(config.databasePath))
		throw serviceError("no_database", QObject::tr(
			"The database '%1' does not exist; bxc-pki init "
			"creates it").arg(config.databasePath));
	/* entries without a caller, e.g. an upgrade baseline */
	ServiceContext::processChannel = ServiceContext::rest;
	database_model::open_without_password = false;
	/* the database never decides which code runs here (BTD-370) */
	database_model::token_libraries = false;
	try {
		Database.open(config.databasePath);
	} catch (enum open_result r) {
		if (r == open_abort)
			throw serviceError("no_database", QObject::tr(
				"The database '%1' was not opened")
				.arg(config.databasePath));
		throw secretError(secretError::missing, QObject::tr(
			"The password input for '%1' was cancelled")
			.arg(config.databasePath),
			pass_info::DatabasePassword);
	}
	if (database_model::read_only) {
		Database.close();
		throw serviceError("read_only_database", QObject::tr(
			"The database '%1' is read-only; xca-server needs to "
			"write its audit entries").arg(config.databasePath));
	}
	/* it would answer its lists as complete and sign nothing */
	if (database_model::load_incomplete) {
		Database.close();
		throw serviceError("database_damaged", QObject::tr(
			"Items of the database '%1' could not be loaded. "
			"Export the keys with bxc-pki or XCA, then repair the "
			"database or restore a backup")
			.arg(config.databasePath));
	}
	QJsonArray cannotSign;
	try {
		/* it would refuse one signature after the other (BTD-372) */
		if (!IndexCheck::problems().isEmpty())
			IndexCheck::refuse(XSqlQuery::programTables());
		try {
			checkEnrollmentRoles(config);
		} catch (ConfigError &e) {
			throw serviceError(e.code, e.detail());
		}
		for (const QString &r : IssuerState::heal(serverContext()))
			qWarning() << "Revocation restored or released:" << r;
		cannotSign = casThatCannotSign();
		QStringList ids;
		for (const QJsonValue &ca : cannotSign)
			ids << QString::number(ca["ca_id"].toInteger());
		AuditParams params;
		if (!ids.isEmpty())
			params.set("cannot_sign", ids.join(' '));
		if (config.est.enabled)
			params.set("est_port", config.est.port);
		if (config.http.enabled)
			params.set("http_port", config.http.port);
		AuditLog::append(serverContext(), AuditLog::actionServerStart,
			"database", QString(), params
				.set("listen_address", config.listenAddress)
				.set("listen_port", config.listenPort)
				.set("http_library", httpLibrary)
				.set("pid", QCoreApplication::applicationPid())
				.set("crl_next_update", crlNextUpdate()));
	} catch (...) {
		Database.close();
		throw;
	}
	return QJsonObject{ { "database", Database.name() },
		{ "cannot_sign", cannotSign } };
}

QJsonObject statusJob(const QString &actor, const CaScope &scope)
{
	if (!Database.isOpen())
		throw serviceError("no_database",
			QObject::tr("No database is open"));
	QJsonObject status {
		{ "actor", actor },
		{ "channel", ServiceContext::channelName(
					ServiceContext::rest) },
		{ "on_worker", DbWorker::isWorkerThread() },
		{ "database", Database.name() },
		{ "schema_version", XSqlQuery::schemaVersion() },
		{ "bxc_schema_version", count("SELECT value FROM settings" +
				noIndex() + " WHERE key_='bxc_schema'") },
		{ "read_only", database_model::read_only },
	};
	if (scope.all) {
		status["ca_scope"] = QJsonArray{ "*" };
		status["objects"] = QJsonObject {
			{ "keys", countItems({ asym_key, smartCard }) },
			{ "requests", countItems({ x509_req }) },
			{ "certificates", countItems({ x509 }) },
			{ "crls", countItems({ revocation }) },
			{ "templates", countItems({ tmpl }) },
		};
		status["audit_entries"] = count("SELECT COUNT(*) FROM audit_log");
		return status;
	}
	/* item ids from the database only: numbers */
	QStringList items;
	for (qint64 item : caItems(scope.cas))
		items << QString::number(item);
	QString in = items.isEmpty() ? QString("NULL") : items.join(',');
	QString ofCas = QString("items.del = 0 AND (certs.item IN (%1) OR "
			"certs.issuer IN (%1))").arg(in);
	status["ca_scope"] = QJsonArray::fromStringList(scope.cas);
	status["objects"] = QJsonObject {
		{ "keys", count("SELECT COUNT(DISTINCT x509super.pkey) FROM "
			"certs JOIN items ON items.id = certs.item JOIN "
			"x509super ON x509super.item = certs.item JOIN items k "
			"ON k.id = x509super.pkey WHERE k.del = 0 AND " +
			ofCas) },
		{ "certificates", count("SELECT COUNT(*) FROM certs JOIN items "
			"ON items.id = certs.item WHERE " + ofCas) },
		{ "crls", count(QString("SELECT COUNT(*) FROM crls JOIN items "
			"ON items.id = crls.item WHERE items.del = 0 AND "
			"crls.issuer IN (%1)").arg(in)) },
	};
	return status;
}

/* Whether the last audit entry of the server was written (BTD-163); on the
 * DB worker only */
static bool auditWritten = true;

/* A shorter wait for the lock of another process than the connection has. The
 * pragma is SQLite's; the server opens only SQLite files */
class ShortBusyTimeout
{
	static void set(int ms)
	{
		if (QSqlDatabase::database().driverName() != "QSQLITE")
			return;
		XSqlQuery q;
		if (!q.exec(QString("PRAGMA busy_timeout = %1").arg(ms)))
			qWarning() << "PRAGMA busy_timeout:"
				<< q.lastError().text();
	}

  public:
	explicit ShortBusyTimeout(int ms)
	{
		set(ms);
	}
	~ShortBusyTimeout()
	{
		set(DbTransaction::busyTimeoutMs);
	}
	ShortBusyTimeout(const ShortBusyTimeout &) = delete;
	ShortBusyTimeout &operator=(const ShortBusyTimeout &) = delete;
};

QJsonObject readyJob()
{
	if (!Database.isOpen())
		throw serviceError("no_database",
			QObject::tr("No database is open"));
	database_model::refuseIncomplete();
	/* the probe has given up after two seconds; the requests behind it
	 * need the worker. Declared first: restored after the transaction */
	ShortBusyTimeout shortWait(1000);
	/* the write lock an audit entry needs; waits at most the busy
	 * timeout while another process holds it. A
	 * read-only database gets no lock and no error here, read_only tells */
	Transaction;
	TransThrow();
	if (auditWritten) {
		TransRollback();
	} else {
		/* not only the lock: a real write, down to the file */
		XSqlQuery q;
		SQL_PREPARE(q, "INSERT INTO settings (key_, value) "
			"VALUES ('xca_server_ready', '')");
		execOrThrow(q, "readiness");
		SQL_PREPARE(q, "DELETE FROM settings" + noIndex() +
			" WHERE key_='xca_server_ready'");
		execOrThrow(q, "readiness");
		TransCommitThrow();
		auditWritten = true;
	}
	return QJsonObject{ { "read_only", database_model::read_only } };
}

QJsonObject appendEntry(const QString &actor, const QString &action,
		const QString &objectType, const QString &objectId,
		const QVariantMap &params, const QString &result,
		const QString &errorCode)
{
	if (!Database.isOpen())
		throw serviceError("no_database",
			QObject::tr("No database is open"));
	ServiceContext ctx = actor.isEmpty() ? serverContext() :
			ServiceContext::remoteUser(ServiceContext::rest, actor);
	try {
		AuditEntry e = AuditLog::append(ctx, action, objectType,
				objectId, AuditParams::fromMap(params), result,
				errorCode);
		/* inside the transaction of a caller the entry is written
		 * with its COMMIT, or lost with it */
		DbTransaction::onRollback([]() { auditWritten = false; });
		DbTransaction::afterCommit([]() { auditWritten = true; });
		return QJsonObject{ { "seq", e.seq } };
	} catch (...) {
		auditWritten = false;
		throw;
	}
}

QJsonObject caScopeJob(const QJsonValue &reference, bool issuerOf)
{
	static const QRegularExpression digits("^[0-9]{1,18}$");
	static const QRegularExpression hex("^[0-9a-f]{64}$");
	if (!Database.isOpen())
		throw serviceError("no_database",
			QObject::tr("No database is open"));
	QString text = reference.isDouble() ?
		QString::number(qint64(reference.toDouble())) :
		reference.toString();
	QSet<qint64> hits;
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT items.id, items.name, certs.cert FROM items "
		"JOIN certs ON certs.item = items.id WHERE items.del = 0");
	execOrThrow(q, "CA scope");
	QString fingerprint = text.toLower().remove(':');
	bool byId = digits.match(text).hasMatch();
	bool byFingerprint = !reference.isDouble() &&
				hex.match(fingerprint).hasMatch();
	while (nextOrThrow(q, "CA scope")) {
		qint64 id = q.value(0).toLongLong();
		if ((byId && QString::number(id) == text) ||
		    (!reference.isDouble() && q.value(1).toString() == text)) {
			hits << id;
			continue;
		}
		if (byFingerprint) {
			QByteArray der = QByteArray::fromBase64(
					q.value(2).toByteArray());
			if (QString::fromLatin1(QCryptographicHash::hash(der,
				QCryptographicHash::Sha256).toHex()) ==
			    fingerprint)
				hits << id;
		}
	}
	if (hits.isEmpty())
		throw serviceError("unknown_reference", QObject::tr(
			"No certificate with the id, name or fingerprint "
			"'%1'").arg(text));
	if (hits.size() > 1)
		throw serviceError("ambiguous_reference", QObject::tr(
			"'%1' names more than one certificate").arg(text));
	qint64 item = *hits.begin();
	if (issuerOf) {
		SQL_PREPARE(q, "SELECT issuer FROM certs WHERE item = ?");
		q.bindValue(0, item);
		execOrThrow(q, "CA scope");
		if (!q.next() || q.value(0).isNull())
			throw serviceError("unknown_reference", QObject::tr(
				"The issuer of certificate %1 is not in the "
				"database").arg(item));
		item = q.value(0).toLongLong();
	}
	QJsonArray ids;
	for (const QString &id : bootstrapCas().keys())
		if (caItems({ id }).contains(item))
			ids << id;
	return QJsonObject{ { "item", item }, { "bootstrap_ids", ids } };
}

QJsonObject closeSession()
{
	if (!Database.isOpen())
		return QJsonObject{ { "stop_entry", false } };
	try {
		AuditLog::append(serverContext(), AuditLog::actionServerStop,
			"database", QString(), AuditParams()
				.set("pid", QCoreApplication::applicationPid()));
	} catch (...) {
		Database.close();
		pki_export::free_elements();
		throw;
	}
	Database.close();
	pki_export::free_elements();
	return QJsonObject{ { "stop_entry", true } };
}

}
