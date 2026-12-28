/* vi: set sw=4 ts=4:
 *
 * CRL lifecycle settings of a CA (BTD-42), see crl_policy.h.
 */

#include "crl_policy.h"
#include "issuer_state.h"

#include <algorithm>
#include <climits>
#include <cmath>

#include <QDebug>
#include <QJsonDocument>
#include <QJsonValue>
#include <QMap>
#include <QSet>
#include <QStringList>
#include <QRegularExpression>

#include "audit.h"
#include "database_model.h"
#include "exception.h"
#include "func.h"
#include "issuance_checks.h"
#include "index_check.h"
#include "pki_crl.h"
#include "pki_evp.h"
#include "pki_key.h"
#include "pki_x509.h"
#include "sql.h"

const char CrlPolicy::defaultValidity[] = "P7D";
const double CrlPolicy::defaultReissueFraction = 1.0 / 3.0;
const qint64 CrlPolicy::defaultSizeBudget = 4096;
const qint64 CrlPolicy::defaultTrustListBudget = 65535;
const qint64 CrlPolicy::minSizeBudget = 512;
const char CrlPolicy::actionSettings[] = "ca.crl_settings";

static const char oldPrefix[] = "crlpolicy_";

/* settings.key_ is CHAR(20) */
static QString keyOf(const QString &issuerId)
{
	return "crlset_" + issuerId.left(13);
}

static QString oldKey(const QVariant &item)
{
	return oldPrefix + QString::number(item.toLongLong());
}

static bool readRow(const QString &key, QString *value)
{
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT value FROM settings" + noIndex() +
			" WHERE key_=?");
	q.bindValue(0, key);
	execOrThrow(q);
	if (!q.first())
		return false;
	*value = q.value(0).toString();
	return true;
}

static void deleteRow(const QString &key, const QString &what = QString())
{
	XSqlQuery q;
	SQL_PREPARE(q, "DELETE FROM settings" + noIndex() + " WHERE key_=?");
	q.bindValue(0, key);
	execOrThrow(q, what);
}

static bool hasRow(const pki_x509 *ca)
{
	QString value;
	return readRow(keyOf(IssuerState::issuerId(ca)), &value);
}

CrlPolicy::CrlPolicy()
	: validity(IsoDuration::parse(defaultValidity))
{
}

/* A stored row that is not a valid setting: an error naming the CA and
 * the member, never the defaults (BTD-211) */
static serviceError settingsInvalid(const pki_x509 *ca, const QString &key,
			const QString &member, const QString &why)
{
	return serviceError("crl_settings_invalid", QObject::tr(
		"The stored CRL settings of the CA '%1' (settings row %2) are "
		"invalid: %3 %4; 'bxc-pki crl' with all of --crl-validity, "
		"--crl-reissue-fraction and --crl-size-budget replaces them")
		.arg(ca->getIntName(), key, member, why));
}

/* The setting in the row key; issuerId: empty for a row of an older build */
static CrlPolicy parseRow(const pki_x509 *ca, const QString &key,
			const QString &value, const QString &issuerId)
{
	QStringList members { "validity", "reissue_fraction", "size_budget" };
	CrlPolicy p;
	auto invalid = [&](const QString &member, const QString &why) {
		return settingsInvalid(ca, key, member, why);
	};
	QJsonParseError pe;
	QJsonDocument doc = QJsonDocument::fromJson(value.toUtf8(), &pe);
	if (pe.error != QJsonParseError::NoError)
		throw invalid("value", QObject::tr(
			"is no JSON (%1 at offset %2)").arg(pe.errorString())
			.arg(pe.offset));
	if (!doc.isObject())
		throw invalid("value", QObject::tr("is no JSON object"));
	QJsonObject o = doc.object();
	if (!issuerId.isEmpty()) {
		members << "issuer_id";
		if (o.contains("issuer_id") &&
		    o["issuer_id"].toString() != issuerId)
			throw invalid("issuer_id",
				QObject::tr("names another issuer"));
	}
	for (const QString &k : o.keys())
		if (!members.contains(k))
			throw invalid(k,
				QObject::tr("is no member of the setting"));
	for (const QString &k : members)
		if (!o.contains(k))
			throw invalid(k, QObject::tr("is missing"));

	/* the checks of the command line options (cli/lifecycle.cpp) */
	QString why;
	IsoDuration v;
	if (!o["validity"].isString())
		why = QObject::tr("is no string");
	else
		v = IsoDuration::parse(o["validity"].toString(), &why);
	if (why.isEmpty())
		why = CrlPolicy::validityError(v);
	if (!why.isEmpty())
		throw invalid("validity", why);
	p.validity = v;

	QJsonValue f = o["reissue_fraction"];
	if (!f.isDouble() || !(f.toDouble() > 0 && f.toDouble() < 0.5))
		throw invalid("reissue_fraction", QObject::tr(
			"must be a number greater than 0 and below 1/2"));
	p.reissueFraction = f.toDouble();

	/* an integer that a double holds exactly */
	QJsonValue b = o["size_budget"];
	double bd = b.toDouble();
	if (!b.isDouble() || bd != std::floor(bd) || bd < CrlPolicy::minSizeBudget ||
	    bd > 9007199254740992.0)
		throw invalid("size_budget", QObject::tr(
			"must be a whole number of bytes, at least %1")
			.arg(CrlPolicy::minSizeBudget));
	p.sizeBudget = (qint64)bd;
	return p;
}

static CrlPolicy ofDays(int days)
{
	CrlPolicy p;
	if (days > 0)
		p.validity = IsoDuration::parse(QString("P%1D").arg(days));
	return p;
}

namespace {
/* What older builds stored for the generations of ca, and which of it holds */
class OldSetting
{
	QString value{};
	int days{};                 // -1: crlDays is no number

	static QString daysText(int d)
	{
		return d < 0 ? QString("invalid") : QString("P%1D").arg(d);
	}

  public:
	QVariant from{};            // the generation it is from; invalid: none
	QString key{};              // its row, empty: crlDays
	QString own{};              // as text, "<item>=<setting>"
	QStringList discarded{};    // the others, and crlDays beside a row

	OldSetting(const pki_x509 *ca)
	{
		QList<QVariant> ids = IssuerState::ids(ca);
		std::sort(ids.begin(), ids.end(),
			[](const QVariant &a, const QVariant &b) {
				return a.toLongLong() > b.toLongLong();
			});
		QMap<qint64, QString> rows;
		QMap<qint64, int> dayValues, allDays;
		XSqlQuery q;
		SQL_PREPARE(q, "SELECT crlDays FROM authority" +
			IndexCheck::avoidIndex() + " WHERE item=?");
		for (const QVariant &id : ids) {
			QString v;
			if (readRow(oldKey(id), &v))
				rows[id.toLongLong()] = v;
			q.bindValue(0, id);
			execOrThrow(q);
			int d = 0;
			if (q.first() && !q.value(0).isNull()) {
				/* SQLite keeps a text or 64 bits */
				bool number;
				qint64 l = q.value(0).toLongLong(&number);
				d = !number || l > INT_MAX ? -1 :
						(int)qMax<qint64>(0, l);
			}
			if (d)
				allDays[id.toLongLong()] = d;
			if (d && d != pki_x509::defaultCrlDays)
				dayValues[id.toLongLong()] = d;
		}
		if (!rows.isEmpty()) {
			from = rows.lastKey();
			key = oldKey(from);
			value = rows.last();
		} else if (!dayValues.isEmpty()) {
			from = dayValues.lastKey();
			days = dayValues.last();
		}
		for (const QVariant &id : ids) {
			qint64 i = id.toLongLong();
			QString text;
			/* what the dialogs used beside the row */
			int beside = 0;
			if (rows.contains(i)) {
				try {
					CrlPolicy p = parseRow(ca, oldKey(id),
						rows[i], QString());
					text = QString("%1,%2,%3").arg(
						p.validity.toString(),
						CrlPolicy::fractionText(
							p.reissueFraction),
						QString::number(p.sizeBudget));
					if (allDays.value(i) != p.wholeDays())
						beside = allDays.value(i);
				} catch (serviceError &) {
					text = "invalid";
					beside = dayValues.value(i);
				}
			} else if (dayValues.contains(i)) {
				text = daysText(dayValues[i]);
			}
			if (text.isEmpty())
				continue;
			text = QString("%1=%2").arg(i).arg(text);
			if (i == from.toLongLong())
				own = text;
			else
				discarded << text;
			if (beside)
				discarded << QString("%1=%2").arg(i)
							.arg(daysText(beside));
		}
	}
	/* throws crl_settings_invalid */
	CrlPolicy policy(const pki_x509 *ca) const
	{
		if (days < 0)
			throw settingsInvalid(ca, "authority.crlDays",
				"value", QObject::tr("is no number of days"));
		return key.isEmpty() ? ofDays(days) :
			parseRow(ca, key, value, QString());
	}
};
}

CrlPolicy CrlPolicy::of(const pki_x509 *ca)
{
	if (!ca)
		return CrlPolicy();
	if (!ca->getSqlItemId().isValid() || !ca->countsAsCA() ||
	    !QSqlDatabase::database().isOpen())
		return ofDays(const_cast<pki_x509 *>(ca)->getCrlDays());
	QString id = IssuerState::issuerId(ca), value;
	if (readRow(keyOf(id), &value))
		return parseRow(ca, keyOf(id), value, id);
	return OldSetting(ca).policy(ca);
}

int CrlPolicy::days(const pki_x509 *ca)
{
	try {
		return of(ca).wholeDays();
	} catch (errorEx &err) {
		qWarning() << err.getString();
		/* 0 for a text; a CRL must not end when it begins */
		int d = const_cast<pki_x509 *>(ca)->getCrlDays();
		return d > 0 ? d : pki_x509::defaultCrlDays;
	}
}

QString CrlPolicy::problem(const pki_x509 *ca)
{
	try {
		of(ca);
	} catch (errorEx &err) {
		return err.getString();
	}
	return QString();
}

/* The validity is whole days (checkValidity()) */
int CrlPolicy::wholeDays() const
{
	QDateTime t0(QDate(2000, 1, 1), QTime(0, 0), Qt::UTC);
	return (int)qMax<qint64>(1, t0.secsTo(validity.addTo(t0)) / 86400);
}

QJsonObject CrlPolicy::toJson() const
{
	QJsonObject o;
	o["validity"] = validity.toString();
	o["reissue_fraction"] = reissueFraction;
	o["size_budget"] = sizeBudget;
	return o;
}

AuditParams CrlPolicy::auditParams(const pki_x509 *ca) const
{
	AuditParams params;
	if (ca) {
		params.set("ca_id", ca->getSqlItemId().toLongLong());
		params.set("name", ca->getIntName());
	}
	params.set("crl_validity", validity.toString());
	params.set("reissue_fraction", fractionText(reissueFraction));
	params.set("size_budget", sizeBudget);
	return params;
}

void CrlPolicy::store(const ServiceContext &ctx, pki_x509 *ca) const
{
	QString id = ca ? ca->getSqlItemId().toString() : QString();
	auditedTransaction(ctx, actionSettings, "certificate", id,
			auditParams(ca), [&]() {
		storeIn(ctx, ca);
	});
}

void CrlPolicy::storeIn(const ServiceContext &ctx, pki_x509 *ca) const
{
	if (!ca || !ca->isCA() || !ca->getSqlItemId().isValid())
		throw serviceError("issuer_not_ca", QObject::tr(
			"CRL settings need a CA certificate of the "
			"database"));
	AuditParams params = auditParams(ca);
	QString id = IssuerState::issuerId(ca), value;
	if (readRow(keyOf(id), &value)) {
		try {
			parseRow(ca, keyOf(id), value, id);
		} catch (serviceError &) {
			params.set("discarded_settings", "invalid");
		}
	} else {
		/* those that adoptOld() left, the one that held first */
		OldSetting old(ca);
		if (!old.own.isEmpty())
			params.set("discarded_settings", (QStringList(old.own)
					+ old.discarded).join(" "));
	}
	write(ca);
	AuditLog::append(ctx, actionSettings, "certificate",
			ca->getSqlItemId().toString(), params);
}

static void setDays(const QVariant &item, int days, const QString &what)
{
	XSqlQuery q;
	/* an unchanged row gets no new stamp */
	SQL_PREPARE(q, "SELECT crlDays FROM authority" +
			IndexCheck::avoidIndex() + " WHERE item=?");
	q.bindValue(0, item);
	execOrThrow(q, what);
	if (!nextOrThrow(q) || q.value(0).isNull() ||
	    q.value(0).toLongLong() != days) {
		SQL_PREPARE(q, "UPDATE authority" + IndexCheck::avoidIndex() +
				" SET crlDays=? WHERE item=?");
		q.bindValue(0, days);
		q.bindValue(1, item);
		AffectedItems(item);
		execOrThrow(q, what);
	}
	pki_x509 *ca = dynamic_cast<pki_x509 *>(Store.find(item.toULongLong()));
	if (!ca)
		return;
	int old = ca->getCrlDays();
	ca->setCrlDays(days);
	DbTransaction::onRollback([ca, old]() {
		ca->setCrlDays(old);
	});
}

void CrlPolicy::write(pki_x509 *ca) const
{
	QString what = QObject::tr("The CRL settings of the CA "
		"'%1' could not be stored").arg(ca->getIntName());
	QString id = IssuerState::issuerId(ca);
	QJsonObject o = toJson();
	o["issuer_id"] = id;
	QSqlError e = storeSettingsRow(keyOf(id), QString::fromUtf8(
			QJsonDocument(o).toJson(QJsonDocument::Compact)));
	if (e.isValid())
		throwSqlError(e, what);
	for (const QVariant &item : IssuerState::ids(ca)) {
		deleteRow(oldKey(item), what);
		setDays(item, wholeDays(), what);
	}
}

/* One CA per issuer that has a setting of an older build and none of its
 * own; a damaged one is left out */
static QList<pki_x509 *> withOldSetting()
{
	QList<pki_x509 *> list;
	QSet<QString> seen;
	QList<quint64> items;
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT key_ FROM settings" + noIndex() +
			" WHERE key_ LIKE 'crlpolicy%'");
	execOrThrow(q);
	while (nextOrThrow(q))
		items << q.value(0).toString().trimmed()
				.mid(sizeof oldPrefix - 1).toULongLong();
	SQL_PREPARE(q, "SELECT item FROM authority" + IndexCheck::avoidIndex() +
			" WHERE crlDays > 0 AND crlDays <> ?");
	q.bindValue(0, pki_x509::defaultCrlDays);
	execOrThrow(q);
	while (nextOrThrow(q))
		items << q.value(0).toULongLong();
	for (quint64 item : items) {
		pki_x509 *ca = dynamic_cast<pki_x509 *>(Store.find(item));
		if (!ca || !ca->countsAsCA())
			continue;
		QString id = IssuerState::issuerId(ca);
		if (seen.contains(id))
			continue;
		seen << id;
		if (hasRow(ca))
			continue;
		try {
			OldSetting old(ca);
			old.policy(ca);
			if (old.from.isValid())
				list << ca;
		} catch (serviceError &err) {
			if (err.code != "crl_settings_invalid")
				throw;
			qWarning().noquote() << err.getString();
		}
	}
	return list;
}

void CrlPolicy::adoptOld()
{
	/* the newest generation may be the one that is not in memory */
	if (database_model::load_incomplete)
		return;
	try {
		/* no write lock when there is nothing to do */
		if (withOldSetting().isEmpty())
			return;
		Transaction;
		TransThrow();
		/* again: another process may have been quicker */
		for (pki_x509 *ca : withOldSetting()) {
			OldSetting old(ca);
			CrlPolicy p = old.policy(ca);
			AuditParams params = p.auditParams(ca);
			params.set("settings_from", old.from.toLongLong());
			if (!old.discarded.isEmpty())
				params.set("discarded_settings",
						old.discarded.join(" "));
			p.write(ca);
			AuditLog::append(ServiceContext::localUser(
					ServiceContext::processChannel),
				actionSettings, "certificate",
				ca->getSqlItemId().toString(), params);
		}
		TransCommitThrow();
	} catch (errorEx &err) {
		qWarning().noquote() << "The CRL settings of an older version "
			"stay as they are:" << err.getString();
	}
}

void CrlPolicy::certificateStored(pki_x509 *ca)
{
	if (!ca->countsAsCA())
		return;
	/* item ids are used again: the row of a deleted CA */
	deleteRow(oldKey(ca->getSqlItemId()));
	QString value, id = IssuerState::issuerId(ca);
	if (!readRow(keyOf(id), &value))
		return;
	try {
		setDays(ca->getSqlItemId(), parseRow(ca, keyOf(id), value, id)
			.wholeDays(), QString());
	} catch (serviceError &err) {
		/* the error of every command that reads the setting */
		if (err.code != "crl_settings_invalid")
			throw;
	}
}

bool CrlPolicy::inherit(const ServiceContext &ctx, const pki_x509 *from,
			pki_x509 *to)
{
	/* an issuer the database has already keeps its own, also the
	 * defaults or one of an older build that is damaged */
	if (IssuerState::ids(to).size() > 1 || hasRow(to) ||
	    (!hasRow(from) && !OldSetting(from).from.isValid()))
		return true;
	CrlPolicy p;
	try {
		p = of(from);
	} catch (serviceError &err) {
		if (err.code != "crl_settings_invalid")
			throw;
		return false;
	}
	AuditParams params = p.auditParams(to);
	params.set("predecessor_id", from->getSqlItemId().toLongLong());
	p.write(to);
	AuditLog::append(ctx, actionSettings, "certificate",
			to->getSqlItemId().toString(), params);
	return true;
}

void CrlPolicy::remove(const pki_x509 *ca, bool last)
{
	if (last)
		deleteRow(keyOf(IssuerState::issuerId(ca)));
	deleteRow(oldKey(ca->getSqlItemId()));
}

void CrlPolicy::deletionParams(const pki_x509 *ca, bool last,
			AuditParams &params)
{
	if (!last) {
		if (hasRow(ca))
			return;
		/* not taken over: what this generation had goes with it */
		OldSetting old(ca);
		QString item = ca->getSqlItemId().toString() + "=";
		QStringList gone;
		for (const QString &s : QStringList(old.own) + old.discarded)
			if (s.startsWith(item))
				gone << s;
		if (!gone.isEmpty())
			params.set("discarded_settings", gone.join(" "));
		return;
	}
	try {
		if (!hasRow(ca) && !OldSetting(ca).from.isValid())
			return;
		CrlPolicy p = of(ca);
		params.set("crl_validity", p.validity.toString());
		params.set("reissue_fraction", fractionText(p.reissueFraction));
		params.set("size_budget", p.sizeBudget);
	} catch (serviceError &err) {
		params.warn(err.code);
	}
}

QDateTime CrlPolicy::nextUpdate(const QDateTime &thisUpdate) const
{
	return validity.addTo(thisUpdate);
}

crljob CrlPolicy::job(pki_x509 *ca, const QDateTime &thisUpdate,
		const QString &trigger) const
{
	crljob j(ca);
	j.trigger = trigger;
	j.lastUpdate = a1time(thisUpdate);
	j.nextUpdate = a1time(nextUpdate(thisUpdate));
	const pki_key *key = ca->getRefKey();
	/* EdDSA, ML-DSA, SLH-DSA */
	if (key && keytype::byType(key->getKeyType()).fixed())
		j.hashAlgo = digest(QString());
	return j;
}

QDateTime CrlPolicy::reissueAt(const pki_crl *crl) const
{
	QDateTime t = crl->getLastUpdate(), n = crl->getNextUpdate();
	qint64 span = t.secsTo(n);
	return t.addSecs((qint64)std::floor(span * reissueFraction));
}

bool CrlPolicy::reissueDue(const pki_crl *crl, const QDateTime &now) const
{
	return now >= reissueAt(crl);
}

bool CrlPolicy::expired(const pki_crl *crl, const QDateTime &now)
{
	return now >= (QDateTime)crl->getNextUpdate();
}

QString CrlPolicy::reissueReason(const pki_x509 *ca, pki_crl *latest,
			const QDateTime &now) const
{
	return !latest ? "missing" :
		IssuerState::lacksEntries(ca, latest) ? "incomplete" :
		reissueDue(latest, now) ? "reissue_due" : "";
}

/* Later end first; a certificate without one ends last */
static bool endsLater(pki_x509 *a, pki_x509 *b)
{
	a1time ea = a->getNotAfter(), eb = b->getNotAfter();
	if (ea.isUndefined() || eb.isUndefined())
		return ea.isUndefined() && !eb.isUndefined();
	return (QDateTime)ea > (QDateTime)eb;
}

/* Code and text why newCrl() signs for no CA, or empty (gateCrl() says which
 * tables it looks at). The rule for a new
 * CRL passes over a damaged revocation row (BTD-371), and a trigger may have
 * deleted one (BTD-372): "not due" would hide a revocation */
static QPair<QString, QString> refusedForAll()
{
	try {
		IndexCheck::gateCrl();
		IssuerState::refuseDamagedRows();
	} catch (serviceError &err) {
		if (err.code != "database_damaged" &&
		    err.code != "database_index_damaged" &&
		    err.code != "database_index_unchecked")
			throw;
		return { err.code, err.getString() };
	}
	return {};
}

/* An item that is not in memory was left out on loading because its row does
 * not decode, or another process has added it since */
template <class T> static bool decodes(const QVariant &b64)
{
	T pki;
	QByteArray der = QByteArray::fromBase64(b64.toByteArray());
	try {
		pki.d2i(der);
	} catch (errorEx &) {
		ign_openssl_error();
		return false;
	}
	return true;
}

/* No CA without a key: the certificate names one that does not decode */
static bool keyUnreadable(const pki_x509 *ca)
{
	XSqlQuery q;
	QString raw = IndexCheck::avoidIndex();
	SQL_PREPARE(q, "SELECT x509super.pkey, public_keys.\"public\" "
		"FROM x509super" + raw + " LEFT JOIN public_keys" + raw +
		" ON public_keys.item=x509super.pkey WHERE x509super.item=?");
	q.bindValue(0, ca->getSqlItemId());
	execOrThrow(q);
	return q.first() && q.value(0).toULongLong() &&
		!decodes<pki_evp>(q.value(1));
}

/* A generation that is not loaded because it does not decode: it may be the
 * one that is still valid */
static bool generationUnreadable(const pki_x509 *ca)
{
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT cert FROM certs" + IndexCheck::avoidIndex() +
			" WHERE item=?");
	for (const QVariant &id : IssuerState::ids(ca)) {
		if (Store.find(id.toULongLong()))
			continue;
		q.bindValue(0, id);
		execOrThrow(q);
		if (q.first() && !decodes<pki_x509>(q.value(0)))
			return true;
	}
	return false;
}

/* None of the CRLs in the database decodes, and there is one */
static bool crlsUnreadable(const pki_x509 *ca)
{
	bool found = false;
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT crl FROM crls" + IndexCheck::avoidIndex() +
			" WHERE issuer=?");
	for (const QVariant &id : IssuerState::ids(ca)) {
		q.bindValue(0, id);
		execOrThrow(q);
		while (nextOrThrow(q)) {
			if (decodes<pki_crl>(q.value(0)))
				return false;
			found = true;
		}
	}
	return found;
}

CrlCheck CrlPolicy::check(const pki_x509 *ca, const QDateTime &now)
{
	return check(ca, now, refusedForAll());
}

CrlCheck CrlPolicy::check(const pki_x509 *ca, const QDateTime &now,
			const QPair<QString, QString> &refused)
{
	CrlCheck c;
	c.latest = latestCrl(ca);
	auto because = [&c](const serviceError &err, CrlCheck::State s) {
		c.state = s;
		c.code = err.code;
		c.detail = err.getString();
	};

	/* the generation that signs, or why none does */
	static const char noKey[] = "no_private_signing_key";
	QList<pki_x509 *> gens = IssuerState::generations(ca);
	std::stable_sort(gens.begin(), gens.end(), endsLater);
	c.ca = gens.value(0);
	bool signs = false;
	for (pki_x509 *g : gens) {
		pki_key *key = g->getRefKey();
		try {
			if (!key && keyUnreadable(g))
				throw serviceError("database_damaged",
					QObject::tr("The key of '%1' is in the "
					"database but cannot be read")
					.arg(g->getIntName()));
			if (!key || key->isPubKey())
				throw serviceError(noKey, QObject::tr(
					"There is no private key for '%1'")
					.arg(g->getIntName()));
			AuditParams params;
			IssuanceChecks::crlIssuer(g, key, crljob(g).hashAlgo,
					params);
			c.ca = g;
			signs = true;
			break;
		} catch (serviceError &err) {
			if (c.code.isEmpty() || c.code == noKey)
				because(err, CrlCheck::blocked);
		}
	}
	if (!c.ca)
		return c;
	if (signs) {
		c.code.clear();
		c.detail.clear();
	} else if (c.code == "issuer_expired" && generationUnreadable(ca)) {
		because(serviceError("database_damaged", QObject::tr(
			"The certificates of '%1' that can be read are "
			"expired, another one is in the database but cannot "
			"be read").arg(c.ca->getIntName())), CrlCheck::blocked);
		return c;
	} else if (c.code == noKey || c.code == "issuer_expired") {
		c.state = CrlCheck::skipped;
		return c;
	} else if (c.code == "database_damaged") {
		return c;
	}
	try {
		c.policy = of(c.ca);
	} catch (serviceError &err) {
		if (err.code != "crl_settings_invalid")
			throw;
		because(err, CrlCheck::blocked);
		return c;
	}
	if (c.latest && !refused.first.isEmpty()) {
		because(serviceError(refused.first, refused.second),
			CrlCheck::blocked);
		c.everyCa = true;
		return c;
	}
	if (!c.latest && crlsUnreadable(ca)) {
		because(serviceError("database_damaged", QObject::tr(
			"The CRL of '%1' is in the database but cannot be read")
			.arg(c.ca->getIntName())), CrlCheck::blocked);
		return c;
	}
	c.reason = c.policy.reissueReason(ca, c.latest, now);
	if (!c.latest) {
		c.state = CrlCheck::missing;
	} else if (now.secsTo(c.latest->getLastUpdate()) > clockSkew) {
		/* a CRL of now would be older than the published one, and
		 * with a wrong clock expired at once */
		because(serviceError("clock_behind", QObject::tr(
			"The latest CRL of '%1' is dated %2, the clock says %3")
			.arg(c.ca->getIntName(),
				c.latest->getLastUpdate().toPrettyGMT(),
				a1time(now).toPrettyGMT())), CrlCheck::blocked);
	} else if (c.reason.isEmpty()) {
		c.state = CrlCheck::notDue;
		c.code.clear();
		c.detail.clear();
	} else {
		c.state = signs ? CrlCheck::due : CrlCheck::blocked;
	}
	return c;
}

QList<CrlCheck> CrlPolicy::checkAll(const QDateTime &now)
{
	QList<CrlCheck> list;
	const QPair<QString, QString> refused = refusedForAll();
	for (const auto &issuer : IssuerState::issuers())
		list << check(issuer.first, now, refused);
	std::stable_sort(list.begin(), list.end(),
		[](const CrlCheck &a, const CrlCheck &b) {
			if (!a.latest || !b.latest)
				return a.latest && !b.latest;
			return (QDateTime)a.latest->getNextUpdate() <
				(QDateTime)b.latest->getNextUpdate();
		});
	return list;
}

QList<QPair<qint64, QString> > CrlPolicy::unreadableCas()
{
	struct Row { qint64 id; QString name, issuer; };
	QList<Row> rows;
	QSet<QString> known;
	XSqlQuery q;
	QString raw = IndexCheck::avoidIndex();
	SQL_PREPARE(q, "SELECT certs.item, items.name, certs.cert, "
		"x509super.subj_hash, x509super.key_hash FROM certs" + raw +
		" JOIN items" + raw + " ON items.id=certs.item "
		"LEFT JOIN x509super" + raw + " ON x509super.item=certs.item "
		"WHERE certs.ca=1 AND items.del=0 ORDER BY certs.item");
	execOrThrow(q);
	while (nextOrThrow(q)) {
		QString issuer = q.value(3).toString() + ":" +
				q.value(4).toString();
		if (Store.find(q.value(0).toULongLong()))
			known << issuer;
		else if (!decodes<pki_x509>(q.value(2)))
			rows << Row{ q.value(0).toLongLong(),
				q.value(1).toString(), issuer };
	}
	/* check() of a loaded generation answers for the issuer */
	QList<QPair<qint64, QString> > list;
	for (const Row &r : rows)
		if (r.issuer == ":" || !known.contains(r.issuer))
			list << qMakePair(r.id, r.name);
	return list;
}

bool CrlPolicy::issuedElsewhere(const pki_x509 *ca)
{
	a1int known(0L);
	pki_crl *latest = latestCrl(ca);
	if (latest)
		latest->getCrlNumber(&known);
	QList<QVariant> unseen;
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT item FROM crls" + IndexCheck::avoidIndex() +
			" WHERE issuer=?");
	for (const QVariant &id : IssuerState::ids(ca)) {
		q.bindValue(0, id);
		execOrThrow(q);
		while (nextOrThrow(q))
			if (!Store.find(q.value(0).toULongLong()))
				unseen << q.value(0);
	}
	SQL_PREPARE(q, "SELECT crl FROM crls" + IndexCheck::avoidIndex() +
			" WHERE item=?");
	for (const QVariant &item : unseen) {
		q.bindValue(0, item);
		execOrThrow(q);
		if (!q.first())
			continue;
		QByteArray der = QByteArray::fromBase64(
					q.value(0).toByteArray());
		pki_crl crl;
		a1int number(0L);
		try {
			crl.d2i(der);
		} catch (errorEx &) {
			/* a damaged row, left out on loading, too */
			ign_openssl_error();
			continue;
		}
		if (crl.getCrlNumber(&number) && number > known)
			return true;
	}
	return false;
}

double CrlPolicy::parseFraction(const QString &text, const QString &option)
{
	static const QRegularExpression ratio("^([0-9]+)/([0-9]+)$");
	static const QRegularExpression dec("^0?\\.[0-9]+$");
	double f = -1;
	QRegularExpressionMatch m = ratio.match(text);
	if (m.hasMatch() && m.captured(2).toLongLong() > 0)
		f = m.captured(1).toDouble() / m.captured(2).toDouble();
	else if (dec.match(text).hasMatch())
		f = text.toDouble();
	if (!(f > 0 && f < 0.5))
		throw serviceError("invalid_value", QObject::tr(
			"--%1 '%2' must be a fraction such as 1/3 or 0.25, "
			"greater than 0 and below 1/2 (IDIAL replaces a CRL "
			"after half of its lifetime)").arg(option, text));
	return f;
}

QString CrlPolicy::validityError(const IsoDuration &d)
{
	if (!d.isValid())
		return QObject::tr("is no ISO 8601 duration");
	/* years and months have no fixed number of days */
	qint64 secs = (d.weeks * 7 + d.days) * 86400 + d.hours * 3600 +
		d.minutes * 60 + d.seconds;
	if (d.years || d.months || secs < 86400 || secs % 86400)
		return QObject::tr("must be a whole number of days, at least "
			"P1D, e.g. P7D or P1W: the GUI issues the CRLs of the "
			"CA for its CRL days (no years, months or parts of a "
			"day)");
	if (secs / 86400 > INT_MAX)
		return QObject::tr("is too long");
	return QString();
}

IsoDuration CrlPolicy::checkValidity(const IsoDuration &d,
			const QString &option)
{
	QString why = validityError(d);
	if (!why.isEmpty())
		throw serviceError("invalid_validity",
			QString("--%1 '%2' %3").arg(option)
			.arg(d.isValid() ? d.toString() : QString(), why));
	return d;
}

QString CrlPolicy::fractionText(double f)
{
	if (std::fabs(f - 1.0 / 3.0) < 1e-12)
		return "1/3";
	return QString::number(f, 'g', 6);
}

pki_crl *CrlPolicy::latestCrl(const pki_x509 *ca)
{
	pki_crl *best = nullptr;
	a1int bestNo;
	if (!ca)
		return nullptr;
	QList<pki_x509 *> gens = IssuerState::generations(ca);
	for (pki_crl *crl : Store.getAll<pki_crl>()) {
		if (crl->getIssuer() != ca && !gens.contains(crl->getIssuer()))
			continue;
		/* without a CRL number: 0 */
		a1int no(0L);
		crl->getCrlNumber(&no);
		if (!best || no > bestNo || (no == bestNo &&
		    crl->getLastUpdate() > best->getLastUpdate())) {
			best = crl;
			bestNo = no;
		}
	}
	return best;
}

QString CrlPolicy::durationText(qint64 seconds)
{
	if (seconds <= 0)
		return "PT0S";
	IsoDuration d;
	d.valid = true;
	d.days = seconds / 86400;
	d.hours = (seconds % 86400) / 3600;
	d.minutes = (seconds % 3600) / 60;
	d.seconds = seconds % 60;
	return d.toString();
}
