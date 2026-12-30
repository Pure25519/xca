/* vi: set sw=4 ts=4:
 *
 * The CRL scheduler of xca-server (BTD-355), see crl_scheduler.h.
 */

#include "crl_scheduler.h"

#include <algorithm>
#include <cstdio>
#include <exception>
#include <limits>

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QObject>
#include <QSet>
#include <QTimeZone>

#include "lib/audit.h"
#include "lib/crl_policy.h"
#include "lib/database_model.h"
#include "lib/db_crl.h"
#include "lib/exception.h"
#include "lib/index_check.h"
#include "lib/issuer_state.h"
#include "lib/json_report.h"
#include "lib/pki_crl.h"
#include "lib/pki_key.h"
#include "lib/pki_x509.h"
#include "lib/sql.h"

#include "session.h"
#include "worker.h"

namespace xcaserver {

namespace {

/* No revocation is missing, but the first CRL is a decision of a person: an
 * imported CA may have CRLs with higher numbers elsewhere */
const char crlMissing[] = "crl_missing";

/* A signature that takes longer lets the readiness probe fail (health.h) */
const double slowSeconds = 2;

void event(const char *name, const pki_x509 *ca, QJsonObject o)
{
	o["event"] = name;
	o["ca_id"] = ca->getSqlItemId().toLongLong();
	o["ca_name"] = ca->getIntName();
	JsonReport::write(stderr, o);
}

/* As the other metrics name a CA (METRICS.md) */
QString caLabel(const pki_x509 *ca)
{
	const QMap<QString, qint64> cas = bootstrapCas();
	const qint64 item = ca->getSqlItemId().toLongLong();
	for (const QString &id : cas.keys())
		if (caItems({ id }, cas).contains(item))
			return id;
	return QString("item-%1").arg(item);
}

}

QDateTime CrlScheduler::systemTime()
{
	return QDateTime::fromSecsSinceEpoch(
			QDateTime::currentSecsSinceEpoch(), QTimeZone::utc());
}

CrlScheduler::CrlScheduler(DbWorker &w, qint64 intervalS, Clock clock)
	: worker(w), interval(intervalS), now(std::move(clock))
{
}

CrlScheduler::~CrlScheduler()
{
	stop();
}

void CrlScheduler::start()
{
	thread = std::thread([this]() { run(); });
}

void CrlScheduler::requestStop()
{
	{
		std::lock_guard<std::mutex> lock(mutex);
		stopping = true;
	}
	cv.notify_all();
}

void CrlScheduler::stop()
{
	requestStop();
	if (thread.joinable())
		thread.join();
}

bool CrlScheduler::stopped() const
{
	std::lock_guard<std::mutex> lock(mutex);
	return stopping;
}

void CrlScheduler::run()
{
	for (;;) {
		pass();
		std::unique_lock<std::mutex> lock(mutex);
		if (cv.wait_for(lock, interval, [this]() { return stopping; }))
			return;
	}
}

void CrlScheduler::pass()
{
	/* beyondMax: only one job of the scheduler waits at a time, and a
	 * full queue must not let a CRL expire */
	auto job = [this](const std::function<QJsonObject()> &work) {
		return worker.call(work, 0, true);
	};
	QJsonArray items;
	JobResult r = job([this]() {
		QJsonArray a;
		for (qint64 item : issuers())
			a << item;
		return QJsonObject{ { "items", a } };
	});
	if (r.state == JobResult::done)
		items = r.body["items"].toArray();
	for (const QJsonValue &item : items) {
		if (stopped())
			return;
		/* it reports its own errors */
		JobResult c = job([this, item]() {
			check(item.toInteger());
			return QJsonObject();
		});
		if (c.state != JobResult::done)
			r = c;
	}
	if (r.state == JobResult::stopping || stopped())
		return;
	std::lock_guard<std::mutex> lock(mutex);
	if (r.state == JobResult::done)
		checkedAt = std::chrono::steady_clock::now();
	else if (passCode != r.code)
		JsonReport::write(stderr, QJsonObject{
			{ "event", "crl_check_failed" }, { "code", r.code },
			{ "detail", r.detail } });
	passCode = r.code;
}

QList<qint64> CrlScheduler::issuers()
{
	if (!Database.isOpen())
		throw serviceError("no_database",
			QObject::tr("No database is open"));
	/* a CA or a CRL may be among the items that are not loaded */
	database_model::refuseIncomplete();
	QList<QPair<qint64, qint64> > cas;
	for (const auto &issuer : IssuerState::issuers()) {
		/* the same generation each time, as long as it exists */
		qint64 oldest = std::numeric_limits<qint64>::max();
		for (const pki_x509 *g : IssuerState::generations(issuer.first))
			oldest = std::min(oldest,
					g->getSqlItemId().toLongLong());
		pki_crl *latest = CrlPolicy::latestCrl(issuer.first);
		cas << qMakePair(latest ? QDateTime(latest->getNextUpdate())
				.toSecsSinceEpoch() :
				std::numeric_limits<qint64>::max(),
			oldest);
	}
	std::sort(cas.begin(), cas.end());
	QList<qint64> items;
	for (const auto &ca : cas)
		items << ca.second;

	/* a CA whose certificate does not decode: no check() knows it. The
	 * opening wrote database.rows_skipped */
	const QList<QPair<qint64, QString> > unreadable =
						CrlPolicy::unreadableCas();
	QSet<qint64> present(items.begin(), items.end());
	QMap<qint64, CaState> before = caStates(), broken;
	for (const auto &ca : unreadable) {
		CaState s;
		s.label = QString("item-%1").arg(ca.first);
		s.code = "database_damaged";
		if (before.value(ca.first).code != s.code)
			JsonReport::write(stderr, QJsonObject{
				{ "event", "crl_not_issued" },
				{ "ca_id", ca.first }, { "ca_name", ca.second },
				{ "code", s.code }, { "detail", QObject::tr(
					"The certificate is in the database "
					"but cannot be read") } });
		broken[ca.first] = s;
	}
	std::lock_guard<std::mutex> lock(mutex);
	states.removeIf([&present](QMap<qint64, CaState>::iterator it) {
		return !present.contains(it.key());
	});
	states.insert(broken);
	return items;
}

/* The latest entry of a CRL of ca is the failure code already. The log is
 * asked each time: it knows what was written before a restart, and that an
 * entry was lost. One that cannot be read gets no entry with each check */
bool CrlScheduler::audited(const pki_x509 *ca, const QString &code)
try {
	QSet<qint64> members;
	for (const QVariant &id : IssuerState::ids(ca))
		members << id.toLongLong();
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT params, result, error_code FROM audit_log" +
		IndexCheck::avoidIndex() + " WHERE action=? ORDER BY seq DESC");
	q.bindValue(0, AuditLog::actionCrlGenerate);
	execOrThrow(q, "CRL scheduler");
	while (nextOrThrow(q, "CRL scheduler")) {
		QJsonObject p = QJsonDocument::fromJson(
				q.value(0).toString().toUtf8()).object();
		if (members.contains(p["ca_id"].toInteger()))
			return q.value(1).toString() == "failure" &&
				q.value(2).toString() == code;
	}
	return false;
} catch (errorEx &err) {
	qWarning() << "CRL scheduler:" << err.getString();
	return true;
}

/* The failure entry of a CA that newCrl() wrote none for */
void CrlScheduler::auditFailure(const CrlCheck &c, const QString &code)
{
	AuditParams params;
	params.set("ca_id", c.ca->getSqlItemId().toLongLong());
	if (!c.reason.isEmpty())
		params.set("trigger", c.reason);
	AuditLog::appendFailure(ServiceContext::localUser(ServiceContext::rest),
		AuditLog::actionCrlGenerate, "crl", QString(), params, code);
}

void CrlScheduler::issue(const CrlCheck &c, CaState &state, bool wasGood,
		std::chrono::steady_clock::time_point begin)
{
	/* what a rollback of an earlier job left out of the store */
	pki_base::freeUnstored();
	const ServiceContext ctx = ServiceContext::localUser(
						ServiceContext::rest);
	/* newCrl() writes a failure entry each time it fails; here it is held
	 * back until it is known to be a new one */
	AuditFailureCapture capture;
	auto failure = [&](const QString &code) {
		if (wasGood || !audited(c.ca, code)) {
			if (capture.size() == 0)
				auditFailure(c, code);
			else
				capture.replayFailures();
		}
		capture.discard();
	};
	pki_crl *crl = nullptr;
	try {
		/* before the transaction (BTD-273) */
		KeyUnlock unlock;
		unlock.add(c.ca->getRefKey());
		Transaction;
		TransThrow();
		crl = Database.model<db_crl>()->newCrl(ctx,
				c.policy.job(c.ca, now(), c.reason));
		TransCommitThrow();
		capture.discard();
	} catch (errorEx &err) {
		failure(JsonReport::error(err)["code"].toString());
		throw;
	} catch (...) {
		failure("internal_error");
		throw;
	}
	double seconds = std::chrono::duration<double>(
			std::chrono::steady_clock::now() - begin).count();
	state.issueSeconds = seconds;
	state.nextUpdate = QDateTime(crl->getNextUpdate()).toSecsSinceEpoch();
	QJsonObject o {
		{ "crl_id", crl->getSqlItemId().toLongLong() },
		{ "reason", c.reason }, { "revocations", crl->numRev() },
		{ "next_update", JsonReport::timestamp(crl->getNextUpdate()) },
		{ "seconds", seconds } };
	event("crl_issued", c.ca, o);
	if (seconds > slowSeconds) {
		o["code"] = "crl_issue_slow";
		o["detail"] = QObject::tr("The CRL took longer than the %1 "
			"seconds that /ready waits for the database worker")
			.arg(slowSeconds);
		event("warning", c.ca, o);
	}
}

/* One line for each cause; the state is that of the last check */
void CrlScheduler::failed(const pki_x509 *ca, CaState &state,
		const QString &code, const QString &detail)
{
	if (state.code != code)
		event("crl_not_issued", ca, QJsonObject{ { "code", code },
			{ "detail", detail } });
	state.code = code;
}

void CrlScheduler::check(qint64 item)
{
	auto begin = std::chrono::steady_clock::now();
	/* the stop came while this job was queued */
	if (stopped())
		return;
	pki_x509 *ca = dynamic_cast<pki_x509 *>(Store.find(quint64(item)));
	/* deleted since issuers() */
	if (!ca)
		return;
	const QMap<qint64, CaState> before = caStates();
	CaState state = before.value(item);
	/* a failure after that is a new one, also with the code of the last */
	const bool wasGood = before.contains(item) && state.code.isEmpty();
	/* the messages name the generation that signs: a command with the id
	 * of an expired one would be refused */
	const pki_x509 *signer = ca;
	try {
		state.label = caLabel(ca);
		CrlCheck c = CrlPolicy::check(ca, now());
		if (c.ca)
			signer = c.ca;
		state.nextUpdate.reset();
		if (c.latest)
			state.nextUpdate = QDateTime(c.latest->getNextUpdate())
						.toSecsSinceEpoch();
		switch (c.state) {
		case CrlCheck::due:
			if (stopped())
				return;
			issue(c, state, wasGood, begin);
			state.code.clear();
			break;
		case CrlCheck::blocked:
			if (wasGood || !audited(c.ca, c.code))
				auditFailure(c, c.code);
			failed(signer, state, c.code, c.detail);
			break;
		case CrlCheck::missing:
			failed(signer, state, crlMissing, QObject::tr(
				"The CA has no CRL; the first one is not issued "
				"automatically, 'bxc-pki crl --ca %1' does it")
				.arg(signer->getSqlItemId().toLongLong()));
			break;
		case CrlCheck::notDue:
		case CrlCheck::skipped:
			state.code.clear();
			break;
		}
	} catch (errorEx &err) {
		failed(signer, state, JsonReport::error(err)["code"]
				.toString(), err.getString());
	} catch (std::exception &err) {
		failed(signer, state, "internal_error", err.what());
	}
	std::lock_guard<std::mutex> lock(mutex);
	states[item] = state;
}

QMap<qint64, CrlScheduler::CaState> CrlScheduler::caStates() const
{
	std::lock_guard<std::mutex> lock(mutex);
	return states;
}

std::optional<double> CrlScheduler::checkAge() const
{
	std::lock_guard<std::mutex> lock(mutex);
	if (!checkedAt)
		return std::nullopt;
	return std::chrono::duration<double>(std::chrono::steady_clock::now() -
						*checkedAt).count();
}

bool CrlScheduler::attention() const
{
	std::lock_guard<std::mutex> lock(mutex);
	return !passCode.isEmpty() || std::any_of(states.begin(), states.end(),
		[](const CaState &s) {
			return !s.code.isEmpty() && s.code != crlMissing;
		});
}

}
