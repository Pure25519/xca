/* vi: set sw=4 ts=4:
 *
 * The metrics of xca-server (BTD-163): GET /v1/metrics in the Prometheus
 * text format 0.0.4. Names and labels: server/METRICS.md.
 *
 * Two parts:
 * - databaseText() runs on the DB worker: the counters of the audit log
 *   (cached for metrics.audit_cache_s; after the first full count only
 *   the entries after the last counted seq are read, the log is
 *   append-only), the remaining lifetime of the certificates and the age
 *   of the last audit checkpoint. A certificate does not change: what is
 *   parsed, encoded or hashed of it is kept, so a scrape only goes over
 *   the list and asks for the issuer and the revocation;
 * - processText() runs on the request thread: request latency per
 *   operation, the time to the nextUpdate of the client CRLs, what the last
 *   check of the CRL scheduler found (BTD-355), the DB queue
 *   length and how the worker calls ended.
 * Labels hold ids, serials and fingerprints only, never a subject.
 */

#ifndef __XCA_SERVER_METRICS_H
#define __XCA_SERVER_METRICS_H

#include <chrono>
#include <map>
#include <mutex>
#include <tuple>
#include <vector>

#include <QHash>
#include <QString>

#include "config.h"

class pki_x509;

namespace xcaserver {

class CrlScheduler;
class DbWorker;

class Metrics
{
	const MetricsLimits limits;
	const CrlScheduler &crls;

	/* request latency, one histogram per operation id; any thread */
	class Histogram
	{
	  public:
		std::vector<qint64> buckets{};
		qint64 count{};
		double sum{};
	};
	std::mutex latencyMutex{};
	std::map<QString, Histogram> latency{};

	/* the audit counters; on the DB worker only */
	using Key = std::tuple<QString, QString, QString>;  // action, channel, result
	std::map<Key, qint64> audit{};
	/* certificate.revoke entries that repeat another one, by channel */
	std::map<QString, qint64> restored{};
	qint64 auditSeq{};
	bool auditCounted{};
	std::chrono::steady_clock::time_point auditAt{};

	/* what does not change of a certificate, by item id; on the DB worker
	 * only */
	class Certificate
	{
	  public:
		enum Expiry { at, never, unreadable };
		/* another object with this item id is another certificate */
		const pki_x509 *object{};
		enum Expiry expiry{ at };
		qint64 notAfter{};
		bool ca{};
		/* empty until it is printed */
		QString fingerprint{};
	};
	QHash<qint64, Certificate> certificates{};

	void refreshAudit();
	const Certificate &certificate(const pki_x509 *c);
	/* SHA-256 of c, lowercase hex */
	QString fingerprint(const pki_x509 *c);

  public:
	static const std::vector<double> latencyBuckets;

	Metrics(const MetricsLimits &l, const CrlScheduler &s) : limits(l),
		crls(s)
	{
	}
	/* One request of operationId took seconds; any thread */
	void observe(const QString &operationId, double seconds);
	/* The values that need the database; on the DB worker only */
	QString databaseText();
	/* The values of this process; any thread */
	QString processText(DbWorker &worker);
};

}

#endif
