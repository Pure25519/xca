/* vi: set sw=4 ts=4:
 *
 * The metrics of xca-server (BTD-163), see metrics.h and METRICS.md.
 */

#include "metrics.h"

#include <algorithm>
#include <ctime>
#include <limits>
#include <optional>

#include <openssl/asn1.h>
#include <openssl/x509.h>

#include <QCryptographicHash>
#include <QDateTime>
#include <QHash>
#include <QMap>
#include <QSet>
#include <QStringList>

#include "lib/database_model.h"
#include "lib/exception.h"
#include "lib/pki_lookup.h"
#include "lib/pki_x509.h"
#include "lib/sql.h"

#include "crl_scheduler.h"
#include "session.h"
#include "tls.h"
#include "worker.h"

namespace xcaserver {

const std::vector<double> Metrics::latencyBuckets{ 0.005, 0.01, 0.025, 0.05,
	0.1, 0.25, 0.5, 1, 2.5, 5, 10 };

namespace {

/* A label value of the text format: backslash, quote and newline escaped */
QString label(const QString &value)
{
	QString v = value;
	v.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n");
	return "\"" + v + "\"";
}

/* 99991231235959Z: no well-defined expiration date (RFC 5280, 4.1.2.5) */
const qint64 noExpiry = 253402300799;

/* The HELP and TYPE lines of a family */
void family(QStringList &out, const char *name, const char *type,
		const char *help)
{
	out << QString("# HELP %1 %2").arg(name, help)
	    << QString("# TYPE %1 %2").arg(name, type);
}

QString number(double v)
{
	if (v == std::numeric_limits<double>::infinity())
		return "+Inf";
	return QString::number(v, 'g', 15);
}

}

void Metrics::observe(const QString &operationId, double seconds)
{
	std::lock_guard<std::mutex> lock(latencyMutex);
	Histogram &h = latency[operationId];
	if (h.buckets.empty())
		h.buckets.assign(latencyBuckets.size(), 0);
	for (size_t i = 0; i < latencyBuckets.size(); i++)
		if (seconds <= latencyBuckets[i])
			h.buckets[i]++;
	h.count++;
	h.sum += seconds;
}

void Metrics::refreshAudit()
{
	auto now = std::chrono::steady_clock::now();
	if (auditCounted && now - auditAt <
			std::chrono::seconds(limits.auditCacheS))
		return;
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT MAX(seq) FROM audit_log");
	execOrThrow(q, "audit size");
	qint64 last = q.next() ? q.value(0).toLongLong() : 0;
	if (last < auditSeq) {
		/* another database or a rewritten log: count again */
		audit.clear();
		restored.clear();
		auditSeq = 0;
	}
	/* the log is append-only: only the entries after the last count */
	SQL_PREPARE(q, "SELECT action, channel, result, COUNT(*), MAX(seq), "
		"SUM(CASE WHEN action = 'certificate.revoke' AND "
		"(params LIKE '%\"restored_from\":\"sibling\"%' OR "
		"params LIKE '%\"restored_from\":\"audit\"%') THEN 1 ELSE 0 END) "
		"FROM audit_log WHERE seq > ? GROUP BY action, channel, result");
	q.bindValue(0, auditSeq);
	execOrThrow(q, "audit counters");
	qint64 seen = auditSeq;
	while (q.next()) {
		Key k{ q.value(0).toString(), q.value(1).toString(),
			q.value(2).toString() };
		audit[k] += q.value(3).toLongLong();
		if (std::get<2>(k) == "success")
			restored[std::get<1>(k)] += q.value(5).toLongLong();
		seen = std::max(seen, q.value(4).toLongLong());
	}
	auditSeq = seen;
	auditCounted = true;
	auditAt = now;
}

const Metrics::Certificate &Metrics::certificate(const pki_x509 *c)
{
	Certificate &e = certificates[c->getSqlItemId().toLongLong()];
	if (e.object == c)
		return e;
	e = Certificate();
	e.object = c;
	e.ca = c->isCA();
	/* not a1time: it takes 0.1 ms, for 100000 certificates ten seconds of
	 * the DB worker */
	const ASN1_TIME *notAfter = X509_get0_notAfter(c->getCert());
	struct tm tm;
	/* without a time ASN1_TIME_to_tm() returns now */
	if (!notAfter || ASN1_TIME_to_tm(notAfter, &tm) != 1)
		e.expiry = Certificate::unreadable;
	else if ((e.notAfter = timegm(&tm)) == noExpiry)
		e.expiry = Certificate::never;
	return e;
}

QString Metrics::fingerprint(const pki_x509 *c)
{
	Certificate &e = certificates[c->getSqlItemId().toLongLong()];
	if (e.fingerprint.isEmpty())
		e.fingerprint = QString::fromLatin1(QCryptographicHash::hash(
			c->i2d(), QCryptographicHash::Sha256).toHex());
	return e.fingerprint;
}

QString Metrics::databaseText()
{
	if (!Database.isOpen())
		throw serviceError("no_database",
			QObject::tr("No database is open"));
	QStringList out;

	/* the counters of the audit log */
	refreshAudit();
	family(out, "xca_audit_entries_total", "counter",
		"Audit log entries by action, channel and result.");
	std::map<QString, qint64> issued, revoked;
	std::map<std::pair<QString, QString>, qint64> errors;
	for (const auto &e : audit) {
		const QString &action = std::get<0>(e.first);
		const QString &channel = std::get<1>(e.first);
		const QString &result = std::get<2>(e.first);
		out << QString("xca_audit_entries_total{action=%1,channel=%2,"
			"result=%3} %4").arg(label(action), label(channel),
			label(result)).arg(e.second);
		if (result == "success" && (action == "certificate.issue" ||
				action == "certificate.renew"))
			issued[channel] += e.second;
		if (result == "success" && action == "certificate.revoke")
			revoked[channel] += e.second;
		if (result != "success")
			errors[{ channel, action }] += e.second;
	}
	/* rows copied to another generation of the CA or repaired from the
	 * log: these revocations are in the log already (IssuerState) */
	for (auto &e : revoked)
		e.second -= restored[e.first];
	family(out, "xca_issuances_total", "counter",
		"Certificates issued, by channel (audit actions certificate.issue and certificate.renew).");
	for (const auto &e : issued)
		out << QString("xca_issuances_total{channel=%1} %2")
			.arg(label(e.first)).arg(e.second);
	family(out, "xca_revocations_total", "counter",
		"Certificates revoked, by channel (audit action certificate.revoke, "
		"without copies for other generations of a CA).");
	for (const auto &e : revoked)
		out << QString("xca_revocations_total{channel=%1} %2")
			.arg(label(e.first)).arg(e.second);
	family(out, "xca_errors_total", "counter",
		"Audit entries with result failure or denied, by channel and action.");
	for (const auto &e : errors)
		out << QString("xca_errors_total{channel=%1,action=%2} %3")
			.arg(label(e.first.first), label(e.first.second))
			.arg(e.second);

	/* the remaining lifetime; a CA is named by its bootstrap id, which
	 * all its certificates share (caItems()), else by its item id */
	QHash<qint64, QString> bootstrapIds;
	const QMap<QString, qint64> bootstrap = bootstrapCas();
	for (const QString &id : bootstrap.keys())
		for (qint64 item : caItems({ id }, bootstrap))
			if (!bootstrapIds.contains(item))
				bootstrapIds[item] = id;
	auto caId = [&bootstrapIds](const pki_x509 *ca) {
		if (!ca)
			return QString("none");
		qint64 item = ca->getSqlItemId().toLongLong();
		return bootstrapIds.value(item, QString("item-%1").arg(item));
	};
	/* the values per issuing CA, and where those of an issuer are: its id
	 * is looked up once, not for each of its certificates */
	class Issuer
	{
	  public:
		qint64 count{}, unreadable{}, within7{}, within30{};
		std::optional<qint64> minimum{};
	};
	std::map<QString, Issuer> issuers;
	QHash<const pki_x509 *, std::map<QString, Issuer>::iterator> issuerOf;
	const qint64 now = QDateTime::currentSecsSinceEpoch();
	QList<pki_x509 *> certs = Store.getAll<pki_x509>();
	bool limited = qint64(certs.size()) > limits.certificatesMax;
	QStringList caLines, certLines;
	for (const pki_x509 *c : certs) {
		const pki_x509 *signer = c->getSigner();
		auto known = issuerOf.constFind(signer);
		if (known == issuerOf.constEnd())
			known = issuerOf.insert(signer,
				issuers.try_emplace(caId(signer)).first);
		const QString &issuerId = known.value()->first;
		Issuer &issuer = known.value()->second;
		issuer.count++;
		const Certificate &cert = certificate(c);
		if (cert.expiry == Certificate::unreadable)
			issuer.unreadable++;
		if (cert.expiry != Certificate::at)
			continue;
		qint64 left = cert.notAfter - now;
		/* what still has to be renewed: neither expired nor revoked */
		if (left >= 0 && !c->isRevoked()) {
			if (left <= 7 * 86400)
				issuer.within7++;
			if (left <= 30 * 86400)
				issuer.within30++;
			if (!issuer.minimum || left < *issuer.minimum)
				issuer.minimum = left;
		}
		if (cert.ca)
			caLines << QString("xca_ca_certificate_expiry_seconds{"
				"ca_id=%1,fingerprint=%2} %3").arg(label(caId(c)),
				label(fingerprint(c))).arg(left);
		if (!limited)
			certLines << QString("xca_certificate_expiry_seconds{"
				"ca_id=%1,serial=%2,fingerprint=%3} %4")
				.arg(label(issuerId),
				label(c->getSerial().toHex()),
				label(fingerprint(c))).arg(left);
	}
	/* every one of certs has its entry: more are of deleted ones */
	if (certificates.size() > certs.size()) {
		QSet<qint64> present;
		for (const pki_x509 *c : certs)
			present << c->getSqlItemId().toLongLong();
		certificates.removeIf([&present](
				QHash<qint64, Certificate>::iterator it) {
			return !present.contains(it.key());
		});
	}
	family(out, "xca_ca_certificate_expiry_seconds", "gauge",
		"Seconds until the CA certificate expires (negative: expired).");
	out << caLines;
	family(out, "xca_certificate_expiry_seconds", "gauge",
		"Seconds until the certificate expires, by issuing CA, serial and "
		"fingerprint; "
		"only up to metrics.certificates_max certificates.");
	out << certLines;
	family(out, "xca_metrics_certificates_limited", "gauge",
		"1 when there are more certificates than metrics.certificates_max "
		"and only the per-CA values are given.");
	out << QString("xca_metrics_certificates_limited %1").arg(limited ? 1 : 0);
	family(out, "xca_certificates", "gauge",
		"Certificates by issuing CA.");
	for (const auto &e : issuers)
		out << QString("xca_certificates{ca_id=%1} %2")
			.arg(label(e.first)).arg(e.second.count);
	family(out, "xca_certificates_unreadable_expiry", "gauge",
		"Certificates whose notAfter cannot be read, by issuing CA: they "
		"are in no other value of the lifetime.");
	for (const auto &e : issuers)
		out << QString("xca_certificates_unreadable_expiry{ca_id=%1} %2")
			.arg(label(e.first)).arg(e.second.unreadable);
	family(out, "xca_certificates_expiring", "gauge",
		"Certificates that expire within 7 or 30 days and are not revoked, "
		"by issuing CA.");
	for (const auto &e : issuers) {
		out << QString("xca_certificates_expiring{ca_id=%1,within=\"7d\"} %2")
			.arg(label(e.first)).arg(e.second.within7);
		out << QString("xca_certificates_expiring{ca_id=%1,within=\"30d\"} %2")
			.arg(label(e.first)).arg(e.second.within30);
	}
	family(out, "xca_certificate_min_expiry_seconds", "gauge",
		"The shortest remaining lifetime of the certificates of a CA that "
		"are neither expired nor revoked.");
	for (const auto &e : issuers)
		if (e.second.minimum)
			out << QString("xca_certificate_min_expiry_seconds{"
				"ca_id=%1} %2").arg(label(e.first))
				.arg(*e.second.minimum);

	/* the last audit checkpoint (BTD-148) */
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT created FROM audit_log WHERE action = "
		"'audit.checkpoint' ORDER BY seq DESC LIMIT 1");
	execOrThrow(q, "audit checkpoint");
	if (q.next()) {
		QDateTime at = QDateTime::fromString(q.value(0).toString(),
							Qt::ISODate);
		if (at.isValid()) {
			family(out, "xca_audit_checkpoint_age_seconds", "gauge",
				"Seconds since the last audit checkpoint entry.");
			out << QString("xca_audit_checkpoint_age_seconds %1")
				.arg(now - at.toSecsSinceEpoch());
		}
	}
	return out.join('\n') + '\n';
}

QString Metrics::processText(DbWorker &worker)
{
	QStringList out;
	family(out, "xca_http_request_duration_seconds", "histogram",
		"Time from the role check to the answer, by operation id.");
	{
		std::lock_guard<std::mutex> lock(latencyMutex);
		for (const auto &e : latency) {
			QString op = label(e.first);
			for (size_t i = 0; i < latencyBuckets.size(); i++)
				out << QString("xca_http_request_duration_seconds_bucket"
					"{operation_id=%1,le=\"%2\"} %3").arg(op,
					number(latencyBuckets[i]))
					.arg(e.second.buckets[i]);
			out << QString("xca_http_request_duration_seconds_bucket"
				"{operation_id=%1,le=\"+Inf\"} %2").arg(op)
				.arg(e.second.count);
			out << QString("xca_http_request_duration_seconds_sum"
				"{operation_id=%1} %2").arg(op,
				number(e.second.sum));
			out << QString("xca_http_request_duration_seconds_count"
				"{operation_id=%1} %2").arg(op).arg(e.second.count);
		}
	}
	family(out, "xca_client_crl_expiry_seconds", "gauge",
		"Seconds until the nextUpdate of the CRL in use for a client CA, by "
		"its fingerprint (negative: its clients are refused).");
	if (std::shared_ptr<const ClientCrls> crls = clientCrls())
		for (const auto &i : crls->issuers)
			out << QString("xca_client_crl_expiry_seconds{"
				"fingerprint=%1} %2").arg(label(
				certSha256(i.ca))).arg(qint64(i.expires) -
				qint64(std::time(nullptr)));
	QStringList expiry, blocked, seconds;
	const qint64 now = QDateTime::currentSecsSinceEpoch();
	for (const CrlScheduler::CaState &s : crls.caStates()) {
		QString id = label(s.label);
		if (s.nextUpdate)
			expiry << QString("xca_ca_crl_expiry_seconds{ca_id=%1} "
				"%2").arg(id).arg(*s.nextUpdate - now);
		if (!s.code.isEmpty())
			blocked << QString("xca_ca_crl_blocked{ca_id=%1,"
				"reason=%2} 1").arg(id, label(s.code));
		if (s.issueSeconds)
			seconds << QString("xca_ca_crl_issue_seconds{ca_id=%1} "
				"%2").arg(id, number(*s.issueSeconds));
	}
	family(out, "xca_ca_crl_expiry_seconds", "gauge",
		"Seconds until the nextUpdate of the latest CRL of a CA "
		"(negative: expired).");
	out << expiry;
	family(out, "xca_ca_crl_blocked", "gauge",
		"1 for a CA without the CRL it needs, by the error code.");
	out << blocked;
	family(out, "xca_ca_crl_issue_seconds", "gauge",
		"The time the last CRL took that this process issued for a CA.");
	out << seconds;
	if (std::optional<double> age = crls.checkAge()) {
		family(out, "xca_ca_crl_check_age_seconds", "gauge",
			"Seconds since the last check of the CRLs of all CAs.");
		out << QString("xca_ca_crl_check_age_seconds %1")
			.arg(number(*age));
	}
	family(out, "xca_db_queue_length", "gauge",
		"Jobs waiting for the database worker.");
	out << QString("xca_db_queue_length %1").arg(worker.queued());
	family(out, "xca_db_jobs_total", "counter",
		"Calls of the database worker, by how they ended.");
	static const std::pair<enum JobResult::state, const char *> states[] = {
		{ JobResult::done, "done" }, { JobResult::failed, "failed" },
		{ JobResult::queueFull, "queue_full" },
		{ JobResult::timedOut, "timed_out" },
		{ JobResult::stopping, "stopping" } };
	for (const auto &s : states)
		out << QString("xca_db_jobs_total{state=\"%1\"} %2")
			.arg(s.second).arg(worker.calls(s.first));
	return out.join('\n') + '\n';
}

}
