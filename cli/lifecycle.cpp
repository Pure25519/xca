/* vi: set sw=4 ts=4:
 *
 * The CRL lifecycle of bxc-pki part 2 (BTD-42): the commands revoke,
 * crl and ca-urls (BTD-354), and the CRL helpers that init, sign and export share (rule 7 and 8
 * of bxc-pki PLAN.md 8.4, PLAN.md 14.6). The handlers work on the service
 * layer only and run inside the runner's transaction (cli.h).
 */

#include <QJsonArray>
#include <QRegularExpression>
#ifdef BXC_PKI_FAULTS
#include <QFile>
#include <QThread>
#endif

#include <openssl/evp.h>

#include "lib/issuer_state.h"
#include "lib/index_check.h"
#include "lib/database_model.h"
#include "lib/db_crl.h"
#include "lib/db_x509.h"
#include "lib/func.h"
#include "lib/issuance_checks.h"
#include "lib/json_report.h"
#include "lib/pki_crl.h"
#include "lib/pki_key.h"
#include "lib/pki_x509.h"
#include "lib/x509rev.h"
#include "cli.h"

namespace bxcpki {

/* --- CRL settings ------------------------------------------------------- */

QList<OptionSpec> crlOptions(const QString &scope)
{
	return QList<OptionSpec> {
		opt("crl-validity", OptionSpec::duration, "<duration>",
			QObject::tr("CRL validity, nextUpdate - thisUpdate "
			"(default %1)%2").arg(CrlPolicy::defaultValidity)
			.arg(scope)),
		opt("crl-reissue-fraction", OptionSpec::string, "<fraction>",
			QObject::tr("a new CRL is issued once this fraction of "
			"its validity has passed, e.g. 1/3 or 0.25, below 1/2 "
			"(default 1/3)%1").arg(scope)),
		opt("crl-size-budget", OptionSpec::integer, "<bytes>",
			QObject::tr("DER size budget of one CRL, at least 512 "
			"(default %1)%2").arg(CrlPolicy::defaultSizeBudget)
			.arg(scope)),
	};
}

bool hasCrlOptions(const Options &o)
{
	return o.has("crl-validity") || o.has("crl-reissue-fraction") ||
		o.has("crl-size-budget");
}

CrlPolicy crlPolicy(const Options &o, const pki_x509 *ca)
{
	/* all three given: the stored setting is not read, so that they
	 * replace one that is invalid (crl_settings_invalid, BTD-211) */
	bool all = o.has("crl-validity") && o.has("crl-reissue-fraction") &&
		o.has("crl-size-budget");
	CrlPolicy p = all ? CrlPolicy() : CrlPolicy::of(ca);
	/* wrong values are usage errors (exit code 2) */
	try {
		if (o.has("crl-validity"))
			p.validity = CrlPolicy::checkValidity(parseDuration(
				o.value("crl-validity"), "crl-validity"),
				"crl-validity");
		if (o.has("crl-reissue-fraction"))
			p.reissueFraction = CrlPolicy::parseFraction(
				o.value("crl-reissue-fraction"),
				"crl-reissue-fraction");
	} catch (usageError &) {
		throw;
	} catch (serviceError &err) {
		usageError e(err.code, err.getString());
		e.details = err.details;
		throw e;
	}
	if (o.has("crl-size-budget")) {
		qint64 b = o.value("crl-size-budget").toLongLong();
		if (b < CrlPolicy::minSizeBudget)
			throw usageError("invalid_value", QObject::tr(
				"--crl-size-budget must be at least %1")
				.arg(CrlPolicy::minSizeBudget));
		p.sizeBudget = b;
	}
	return p;
}

/* --- URLs of a CA (BTD-354) ---------------------------------------------- */

static const QList<QPair<enum CaUrls::kind, QString> > urlOptionNames {
	{ CaUrls::crl, "crl-url" }, { CaUrls::caIssuers, "ca-issuers-url" },
	{ CaUrls::ocsp, "ocsp-url" } };

QList<OptionSpec> caUrlOptions(const QString &scope)
{
	return QList<OptionSpec> {
		opt("crl-url", OptionSpec::string, "<url>", QObject::tr(
			"where the CRL of the CA is published, "
			"http://host/path/name.crl: the CRL distribution point "
			"of the certificates the CA issues%1").arg(scope), true),
		opt("ca-issuers-url", OptionSpec::string, "<url>", QObject::tr(
			"where the certificate of the CA is published, "
			"http://host/path/name.cer or .crt: caIssuers of their "
			"authorityInfoAccess%1").arg(scope), true),
		opt("ocsp-url", OptionSpec::string, "<url>", QObject::tr(
			"the OCSP responder of the CA, http://host[/path]: OCSP "
			"of their authorityInfoAccess%1").arg(scope), true),
	};
}

bool hasCaUrlOptions(const Options &o)
{
	for (const auto &n : urlOptionNames)
		if (o.has(n.second))
			return true;
	return false;
}

CaUrls caUrls(const Options &o, CaUrls urls)
{
	for (const auto &n : urlOptionNames) {
		if (!o.has(n.second))
			continue;
		QStringList l = o.all(n.second);
		QString field = "--" + n.second;
		if (l == QStringList { QString() })
			l.clear();
		else if (l.contains(QString()))
			throw usageError("invalid_value", QObject::tr(
				"%1 \"\" removes the URLs and cannot stand "
				"beside another %1").arg(field))
				.with("field", field);
		try {
			urls.set(n.first, l);
		} catch (serviceError &err) {
			throw usageError(err.code, QString("%1: %2").arg(field,
				err.getString())).with("field", field);
		}
	}
	return urls;
}

void warnCaUrls(CommandContext &ctx, const CaUrlNotes &notes,
		const QString &name)
{
	if (notes.noCdp)
		ctx.result->warning("no_cdp", QObject::tr(
			"The certificate '%1' names no CRL distribution point, "
			"so nobody finds the CRL by it; 'bxc-pki ca-urls --ca "
			"<ca> --crl-url <url>' sets one for the CA").arg(name));
	for (const CaUrlNotes::Replaced &r : notes.replaced)
		ctx.result->warning("ca_url_replaced", QObject::tr(
			"%1 of '%2' has the URLs of the CA now: %3 (before: %4)")
			.arg(r.extension, name, r.now, r.before));
	for (const CaUrlNotes::Replaced &k : notes.kept)
		ctx.result->warning("ca_url_kept", QObject::tr(
			"%1 of '%2' was kept from the previous certificate, the "
			"CA has no value for this one: %3").arg(k.extension, name, k.before));
	if (!notes.dropped.isEmpty())
		ctx.result->warning("csr_extensions_ignored", QObject::tr(
			"The request of '%1' asks for %2; not taken, the CA "
			"decides them").arg(name, notes.dropped.join(", ")));
	if (notes.notInherited)
		ctx.result->warning("ca_urls_not_inherited", QObject::tr(
			"'%1' has a new key and no URLs: those of its "
			"predecessor serve what the old key signed. Set new ones "
			"with 'bxc-pki ca-urls'").arg(name));
	if (notes.crlSettingsLost)
		ctx.result->warning("crl_settings_not_inherited", QObject::tr(
			"'%1' has a new key and the default CRL settings: those "
			"of its predecessor are damaged. Set them with "
			"'bxc-pki crl --ca'").arg(name));
}

static QJsonObject caUrlsReport(const pki_x509 *ca, const CaUrls &urls)
{
	QJsonObject o;
	o["ca_id"] = ca->getSqlItemId().toLongLong();
	o["ca_name"] = ca->getIntName();
	o["issuer_id"] = IssuerState::issuerId(ca);
	for (enum CaUrls::kind k : CaUrls::kinds)
		o[CaUrls::kindName(k)] = QJsonArray::fromStringList(
							urls.urls(k));
	return o;
}

static pki_x509 *urlCa(const Options &o)
{
	pki_x509 *ca = resolveAs<pki_x509>(o.value("ca"), "certificate",
					"--ca");
	if (!ca->isCA())
		throw serviceError("issuer_not_ca", QObject::tr(
			"'%1' is no CA certificate").arg(ca->getIntName()))
			.with("field", "--ca");
	return ca;
}

static void setCaUrls(CommandContext &ctx)
{
	const Options &o = ctx.opts;
	pki_x509 *ca = urlCa(o);
	CaUrls urls, old;
	bool damaged = false;
	try {
		old = CaUrls::of(ca);
	} catch (serviceError &err) {
		if (err.code != "ca_urls_invalid")
			throw;
		/* the way out of a damaged row: the new values replace it */
		damaged = true;
		ctx.result->warning(err.code, err.getString());
	}
	if (!o.has("clear"))
		urls = caUrls(o, old);
	ctx.step = QObject::tr("URLs of '%1'").arg(ca->getIntName());
	bool changed = damaged || urls != old;
	if (!ctx.plan)
		urls.store(ctx.svc, ca);
	else if (changed)
		urls.checkNames(ca);
	QJsonObject r = caUrlsReport(ca, urls);
	r["changed"] = changed;
	ctx.result->set("ca_urls", r);
}

static void cmdCaUrls(CommandContext &ctx)
{
	if (ctx.opts.has("clear") || hasCaUrlOptions(ctx.opts)) {
		runInTransaction(ctx, { setCaUrls });
		return;
	}
	if (ctx.plan)
		throw usageError("conflicting_options", QObject::tr(
			"--plan needs --crl-url, --ca-issuers-url, --ocsp-url "
			"or --clear")).with("field", "--plan");
	/* only shows: no transaction, no write lock */
	pki_x509 *ca = urlCa(ctx.opts);
	QJsonObject r = caUrlsReport(ca, CaUrls::of(ca));
	r["changed"] = false;
	ctx.result->set("ca_urls", r);
}

/* --- CRL issue and report ------------------------------------------------ */

QJsonObject crlReport(const pki_crl *crl, const CrlPolicy &policy,
		const QDateTime &now)
{
	QJsonObject r;
	pki_x509 *ca = crl->getIssuer();
	if (ca) {
		r["ca_id"] = ca->getSqlItemId().toLongLong();
		r["ca_name"] = ca->getIntName();
	}
	r["crl_id"] = crl->getSqlItemId().isValid() ?
		QJsonValue(crl->getSqlItemId().toLongLong()) : QJsonValue();
	r["crl_name"] = crl->getIntName();
	a1int no(0L);
	if (crl->getCrlNumber(&no))
		r["crl_number"] = no.toDec().toLongLong();
	r["revoked_count"] = crl->numRev();
	r["this_update"] = JsonReport::timestamp(crl->getLastUpdate());
	r["next_update"] = JsonReport::timestamp(crl->getNextUpdate());
	r["reissue_fraction"] = policy.reissueFraction;
	r["reissue_at"] = JsonReport::timestamp(
				a1time(policy.reissueAt(crl)));
	/* 0 once expired, like remaining_validity PT0S: a CRL issued
	 * expired with --allow-stale-crl (BTD-220) */
	qint64 left = qMax(qint64(0), now.secsTo(crl->getNextUpdate()));
	r["remaining_seconds"] = left;
	r["remaining_validity"] = CrlPolicy::durationText(left);
	r["reissue_due"] = policy.reissueDue(crl, now);
	r["expired"] = CrlPolicy::expired(crl, now);
	qint64 size = crl->i2d().size();
	r["der_size"] = size;
	r["size_budget"] = policy.sizeBudget;
	r["within_budget"] = size <= policy.sizeBudget;
	return r;
}

static void budgetWarning(CommandContext &ctx, const QJsonObject &r)
{
	if (r["within_budget"].toBool(true))
		return;
	ctx.result->warning("budget_exceeded", QObject::tr(
		"The CRL of '%1' has %2 bytes, more than its budget of %3")
		.arg(r["ca_name"].toString())
		.arg(r["der_size"].toVariant().toString())
		.arg(r["size_budget"].toVariant().toString()));
}

pki_crl *issueCrl(CommandContext &ctx, pki_x509 *ca, const CrlPolicy &policy,
		const QString &trigger, const QDateTime &thisUpdate, bool report,
		const QString &allowStale)
{
	crljob job(ca);
	job.trigger = trigger;
	job.allowStale = allowStale;
	QDateTime t = thisUpdate.isValid() ? thisUpdate : nowSeconds();
	job.lastUpdate = a1time(t);
	job.nextUpdate = a1time(policy.nextUpdate(t));
	pki_key *signkey = ca->getRefKey();
	/* --hash, or none for a key type without digest (EdDSA, ML-DSA,
	 * SLH-DSA); else the default as the CA's key allows */
	if (ctx.opts.has("hash") || (signkey &&
			keytype::byType(signkey->getKeyType()).fixed()))
		job.hashAlgo = hashFrom(ctx.opts, signkey);
	QString step = ctx.step;
	ctx.step = QObject::tr("CRL of '%1'").arg(ca->getIntName());

	if (ctx.plan) {
		/* the checks of db_crl::newCrl() that need no signature */
		if (!signkey || signkey->isPubKey())
			throw serviceError(ca->isCA() ? "no_private_signing_key" :
				"issuer_not_ca", QObject::tr(
				"There is no private key for '%1'")
				.arg(ca->getIntName()));
		AuditParams params;
		IssuanceChecks::crlIssuer(ca, signkey, job.hashAlgo, params);
		IndexCheck::gateCrl();
		IssuerState::refuseDamagedRows();
		unlockCheck(signkey);
		ctx.result->planned("crl", ca->getIntName());
		QJsonObject r;
		r["ca_id"] = ca->getSqlItemId().toLongLong();
		r["ca_name"] = ca->getIntName();
		r["crl_id"] = QJsonValue();
		r["this_update"] = JsonReport::timestamp(job.lastUpdate);
		r["next_update"] = JsonReport::timestamp(job.nextUpdate);
		r["reissue_fraction"] = policy.reissueFraction;
		r["size_budget"] = policy.sizeBudget;
		r["trigger"] = trigger;
		if (report)
			ctx.result->append("crls", r);
		ctx.step = step;
		return nullptr;
	}
	pki_crl *crl = Database.model<db_crl>()->newCrl(ctx.svc, job);
	ctx.result->written(crl);
	QJsonObject r = crlReport(crl, policy, nowSeconds());
	r["trigger"] = trigger;
	if (report) {
		ctx.result->append("crls", r);
		budgetWarning(ctx, r);
	}
	ctx.step = step;
	return crl;
}

pki_crl *reissueIfDue(CommandContext &ctx, pki_x509 *ca,
		const CrlPolicy &policy)
{
	pki_crl *latest = CrlPolicy::latestCrl(ca);
	if (!latest)
		return nullptr;
	QString reason = policy.reissueReason(ca, latest, nowSeconds());
	if (reason.isEmpty())
		return nullptr;
	pki_key *key = ca->getRefKey();
	if (!key || key->isPubKey())
		return nullptr;
	return issueCrl(ctx, ca, policy, reason);
}

/* --- crl --if-due (BTD-355) ---------------------------------------------- */

#ifdef BXC_PKI_FAULTS
/* Test build only: the run stands here, with the CRL found due and without a
 * lock, from the creation of the file BXC_PKI_DUE_WAIT until it is gone */
static void waitBeforeIssue()
{
	QString name = qEnvironmentVariable("BXC_PKI_DUE_WAIT");
	QFile f(name);
	if (name.isEmpty() || !f.open(QIODevice::WriteOnly))
		return;
	f.close();
	while (QFile::exists(name))
		QThread::msleep(100);
}
#else
static void waitBeforeIssue() { }
#endif

/* The CRL of one CA in a transaction of its own; the entry r gets result
 * and code. A failure leaves the other CAs alone */
static void issueDue(CommandContext &ctx, const CrlCheck &c, QJsonObject &r)
{
	/* a rolled back CRL is not reported */
	const ResultCollector before = *ctx.result;
	r["result"] = ctx.plan ? "would_issue" : "issued";
	try {
		if (ctx.plan) {
			issueCrl(ctx, c.ca, c.policy, c.reason);
			return;
		}
		/* r says the new state only once it is committed */
		QJsonObject done = r;
		waitBeforeIssue();
		runInTransaction(ctx, { [&](CommandContext &) {
			if (CrlPolicy::issuedElsewhere(c.ca)) {
				done["result"] = "already_issued";
				/* the CRL this process knew is not the latest */
				for (const char *m : { "crl_id", "reissue_at",
						"next_update" })
					done.remove(m);
				return;
			}
			/* another process may have changed or damaged it */
			CrlPolicy policy;
			try {
				policy = CrlPolicy::of(c.ca);
			} catch (errorEx &err) {
				AuditParams params;
				params.set("ca_id",
					c.ca->getSqlItemId().toLongLong());
				params.set("trigger", c.reason);
				auditRefusal(ctx, ctx.auditAction, nullptr,
					params, JsonReport::error(err)["code"]
						.toString());
				throw;
			}
			pki_crl *crl = issueCrl(ctx, c.ca, policy, c.reason);
			done["crl_id"] = crl->getSqlItemId().toLongLong();
			done["reissue_at"] = JsonReport::timestamp(a1time(
						policy.reissueAt(crl)));
			done["next_update"] = JsonReport::timestamp(
						crl->getNextUpdate());
		} });
		r = done;
	} catch (errorEx &err) {
		*ctx.result = before;
		ctx.step.clear();
		r["result"] = "failed";
		r["code"] = JsonReport::error(err)["code"].toString();
		r["detail"] = err.getString();
	}
}

static void notIssued(CommandContext &ctx, const QJsonObject &r)
{
	ctx.result->warning("crl_not_issued", QObject::tr(
		"No new CRL of '%1' [%2]: %3").arg(r["ca_name"].toString(),
			r["code"].toString(), r["detail"].toString()));
}

/* One CA; returns whether it is without the CRL it needs. audited:
 * the failure entry for what blocks every CA is written */
static bool checkOne(CommandContext &ctx, const CrlCheck &c, bool named,
		bool *audited)
{
	QJsonObject r;
	bool failed = false;
	r["ca_id"] = c.ca->getSqlItemId().toLongLong();
	r["ca_name"] = c.ca->getIntName();
	r["reason"] = c.reason;
	if (c.latest) {
		r["crl_id"] = c.latest->getSqlItemId().toLongLong();
		if (c.state == CrlCheck::notDue || c.state == CrlCheck::due)
			r["reissue_at"] = JsonReport::timestamp(a1time(
					c.policy.reissueAt(c.latest)));
		r["next_update"] = JsonReport::timestamp(
					c.latest->getNextUpdate());
	}
	switch (c.state) {
	case CrlCheck::notDue:
		r["result"] = "not_due";
		break;
	case CrlCheck::skipped:
		r["result"] = "skipped";
		r["code"] = c.code;
		r["detail"] = c.detail;
		failed = named;
		break;
	case CrlCheck::missing:
		/* an imported CA may have CRLs with higher numbers elsewhere */
		r["result"] = "skipped";
		r["code"] = "crl_missing";
		r["detail"] = QObject::tr("The CA '%1' has no CRL; the first "
			"one is not issued automatically, 'bxc-pki crl --ca %2' "
			"does it").arg(c.ca->getIntName(),
				c.ca->getSqlItemId().toString());
		ctx.result->warning("crl_missing", r["detail"].toString());
		failed = named;
		break;
	case CrlCheck::due:
		issueDue(ctx, c, r);
		break;
	case CrlCheck::blocked: {
		r["result"] = "failed";
		r["code"] = c.code;
		r["detail"] = c.detail;
		if (c.everyCa && *audited)
			break;
		*audited = *audited || c.everyCa;
		AuditParams params;
		params.set("ca_id", c.ca->getSqlItemId().toLongLong());
		if (!c.reason.isEmpty())
			params.set("trigger", c.reason);
		auditRefusal(ctx, ctx.auditAction, nullptr, params, c.code);
		break;
	}
	}
	if (r["result"].toString() == "failed") {
		failed = true;
		notIssued(ctx, r);
	}
	ctx.result->append("crl_checks", r);
	return failed;
}

static void crlIfDue(CommandContext &ctx)
{
	const Options &o = ctx.opts;
	bool named = o.has("ca");
	QList<CrlCheck> checks;
	/* a CA or a CRL may be among the items that are not loaded */
	try {
		database_model::refuseIncomplete();
	} catch (serviceError &err) {
		AuditParams params;
		params.set("command", ctx.command);
		auditRefusal(ctx, ctx.auditAction, nullptr, params, err.code);
		throw;
	}
	/* an empty list, too, says that every CA was looked at */
	ctx.result->set("crl_checks", QJsonArray());
	/* the check needs the revocations of every generation, as the other
	 * commands do: complete them first (BTD-342) */
	if (!ctx.plan)
		runInTransaction(ctx, {});
	/* where heal() restores nothing, "not due" would hide what the latest
	 * CRL lacks. Only a full heal looks into old CRLs and the audit log,
	 * so a CA set it has not seen says nothing about them */
	bool restores = ServiceContext::processPasswordVerified &&
			!database_model::read_only && !IndexCheck::anyProblem();
	try {
		bool open = false;
		if (ctx.plan || !restores) {
			ReadTransaction;
			TransThrow();
			open = !IssuerState::markerCurrent() ||
				IssuerState::incomplete();
			TransRollback();
		}
		if (open) {
			ctx.result->warning("revocations_incomplete", restores ?
				QObject::tr("The revocations of the CAs may "
				"not be complete; the run without --plan "
				"completes them first and may find more CRLs "
				"due") :
				QObject::tr("The revocations of the CAs may "
				"not be complete and cannot be completed now: "
				"a CRL may be due that is not shown. Run the "
				"command with the password of the database and "
				"write access to it, and repair a damaged "
				"database first"));
			if (!restores)
				ctx.status = exitFailure;
		}
		if (named)
			checks << CrlPolicy::check(urlCa(o), nowSeconds());
		else
			checks = CrlPolicy::checkAll(nowSeconds());
	} catch (errorEx &err) {
		AuditParams params;
		params.set("command", ctx.command);
		auditRefusal(ctx, ctx.auditAction, nullptr, params,
			JsonReport::error(err)["code"].toString());
		throw;
	}
	bool audited = false;
	for (const CrlCheck &c : checks)
		if (checkOne(ctx, c, named, &audited))
			ctx.status = exitFailure;
	if (named)
		return;
	/* no failure entry: the opening wrote database.rows_skipped */
	for (const auto &ca : CrlPolicy::unreadableCas()) {
		QJsonObject r;
		r["ca_id"] = ca.first;
		r["ca_name"] = ca.second;
		r["result"] = "failed";
		r["reason"] = "";
		r["code"] = "database_damaged";
		r["detail"] = QObject::tr("The certificate is in the database "
			"but cannot be read");
		notIssued(ctx, r);
		ctx.result->append("crl_checks", r);
		ctx.status = exitFailure;
	}
}

/* --- revoke ------------------------------------------------------------- */

/* The RFC 5280 names in the order of x509rev::crlreasons(), which holds
 * the display names ("Key Compromise") that x509rev::setReason() takes.
 * removeFromCRL belongs to delta CRLs only and is refused. */
static const QStringList rfcReasons { "unspecified", "keyCompromise",
	"CACompromise", "affiliationChanged", "superseded",
	"cessationOfOperation", "certificateHold", "removeFromCRL",
	"privilegeWithdrawn", "AACompromise" };

/* The display name for x509rev; *rfc receives the RFC 5280 name */
static QString reasonName(const QString &given, QString *rfc)
{
	QStringList display = x509rev::crlreasons();
	for (int i = 0; i < rfcReasons.size() && i < display.size(); i++) {
		if (rfcReasons[i] == "removeFromCRL")
			continue;
		if (rfcReasons[i].compare(given, Qt::CaseInsensitive) == 0 ||
		    display[i].compare(given, Qt::CaseInsensitive) == 0) {
			*rfc = rfcReasons[i];
			return display[i];
		}
	}
	QStringList l = rfcReasons;
	l.removeAll("removeFromCRL");
	throw usageError("invalid_reason", QObject::tr(
		"--reason '%1' is not one of %2").arg(given, l.join(", ")));
}

static QString hexOnly(QString s)
{
	return s.remove(':').toUpper();
}

static pki_x509 *byFingerprint(const QString &given)
{
	static const QRegularExpression sha256("^[0-9A-F]{64}$");
	QString fp = hexOnly(given.trimmed());
	if (fp.startsWith("SHA256", Qt::CaseInsensitive))
		fp = fp.mid(6);
	if (!sha256.match(fp).hasMatch())
		throw usageError("invalid_fingerprint", QObject::tr(
			"--fingerprint '%1' is no SHA-256 fingerprint (64 hex "
			"digits, colons allowed)").arg(given));
	QList<pki_x509 *> hits;
	for (pki_x509 *c : Store.getAll<pki_x509>())
		if (hexOnly(c->fingerprint(EVP_sha256())) == fp)
			hits << c;
	if (hits.isEmpty())
		throw serviceError("unknown_reference", QObject::tr(
			"--fingerprint: no certificate with the SHA-256 "
			"fingerprint %1").arg(given));
	/* the same DER twice cannot be stored; kept for safety */
	if (hits.size() > 1) {
		QJsonArray candidates;
		for (pki_x509 *c : hits)
			candidates << JsonReport::objectRef(c);
		throw serviceError("ambiguous_reference", QObject::tr(
			"--fingerprint %1 matches %2 certificates")
			.arg(given).arg(hits.size()))
			.with("candidates", candidates)
			.with("field", "--fingerprint");
	}
	return hits[0];
}

void checkCertificateSelectors(const Options &o, const QString &command)
{
	int selectors = (o.args().isEmpty() ? 0 : 1) +
		(o.has("serial") ? 1 : 0) + (o.has("fingerprint") ? 1 : 0);
	if (selectors == 0)
		throw usageError("missing_argument", QObject::tr(
			"%1 needs a certificate, --serial with --ca or "
			"--fingerprint").arg(command));
	if (selectors > 1)
		throw usageError("conflicting_options", QObject::tr(
			"%1 takes one of a certificate reference, --serial "
			"and --fingerprint").arg(command));
	if (o.has("serial") && !o.has("ca"))
		throw usageError("missing_option", QObject::tr(
			"--serial needs --ca: a serial number is unique per "
			"issuer only"));
}

pki_x509 *selectedCertificate(const Options &o, pki_x509 **ca)
{
	db_x509 *certs = Database.model<db_x509>();
	pki_x509 *cert;
	if (o.has("ca"))
		*ca = resolveAs<pki_x509>(o.value("ca"), "certificate",
					"--ca");
	if (o.has("serial"))
		/* hex (digits only too) or dec:<decimal>; unknown_serial */
		cert = certs->certBySerial(*ca, o.value("serial"));
	else if (o.has("fingerprint"))
		cert = byFingerprint(o.value("fingerprint"));
	else
		cert = resolveAs<pki_x509>(o.args()[0], "certificate",
					"<certificate>");
	pki_x509 *issuer = cert->getSigner();
	if (*ca && issuer != *ca)
		throw serviceError("wrong_issuer", QObject::tr(
			"'%1' is issued by %2, not by --ca '%3'")
			.arg(cert->getIntName())
			.arg(issuer ? QString("'%1'").arg(
				issuer->getIntName()) :
				QObject::tr("a CA outside the database"))
			.arg((*ca)->getIntName()));
	return cert;
}

void selectorParams(const Options &o, const pki_x509 *ca, AuditParams &p)
{
	for (const QString &n : { QString("serial"), QString("fingerprint") })
		if (o.has(n))
			p.set(n, o.value(n));
	if (!o.args().isEmpty())
		p.set("name", o.args()[0]);
	if (ca)
		p.set("issuer", ca->getIntName());
}

static void cmdRevoke(CommandContext &ctx)
{
	const Options &o = ctx.opts;
	checkCertificateSelectors(o, "revoke");
	QString rfcReason;
	QString reason = reasonName(o.value("reason"), &rfcReason);
	checkOutOptions(ctx, false);

	pki_x509 *ca = nullptr, *cert = nullptr, *issuer = nullptr;
	db_x509 *certs = Database.model<db_x509>();
	/* the revocation date is now; the key cannot be compromised after
	 * it (RFC 5280 5.3.2), BTD-211 */
	QDateTime revDate = nowSeconds();
	a1time inval;
	try {
		if (o.has("invalidity-date")) {
			inval = parseTimestamp(o.value("invalidity-date"),
						"invalidity-date");
			if ((QDateTime)inval > revDate)
				throw usageError("invalid_invalidity_date",
					QObject::tr("--invalidity-date %1 is "
					"after the revocation date %2 (now)")
					.arg(inval.toPrettyGMT())
					.arg(a1time(revDate).toPrettyGMT()));
		}
		cert = selectedCertificate(o, &ca);
		issuer = cert->getSigner();
	} catch (serviceError &err) {
		AuditParams p;
		p.set("reason", reason);
		selectorParams(o, ca, p);
		if (o.has("invalidity-date"))
			p.set("invalidity_date", o.value("invalidity-date"));
		auditRefusal(ctx, "certificate.revoke", cert, p, err.code);
		throw;
	}

	x509rev rev;
	rev.setReason(reason);
	rev.setDate(a1time(revDate));
	if (o.has("invalidity-date"))
		rev.setInvalDate(inval);
	ctx.step = QObject::tr("revocation of '%1'").arg(cert->getIntName());

	QJsonObject r;
	r["certificate_id"] = cert->getSqlItemId().toLongLong();
	r["certificate_name"] = cert->getIntName();
	r["serial"] = JsonReport::serial(cert->getSerial());
	r["reason"] = rfcReason;
	if (issuer) {
		r["ca_id"] = issuer->getSqlItemId().toLongLong();
		r["ca_name"] = issuer->getIntName();
	}
	if (ctx.plan) {
		/* the checks of db_x509::revoke() */
		if (!issuer)
			throw serviceError("unknown_issuer", QObject::tr(
				"The issuer of '%1' is not in the database")
				.arg(cert->getIntName()));
		if (issuer == cert)
			throw serviceError("self_signed", QObject::tr(
				"The self-signed certificate '%1' has no issuer "
				"to revoke it").arg(cert->getIntName()));
		/* isRevoked(): the rows of every generation of the issuer,
		 * as db_x509::revoke() decides */
		if (cert->isRevoked() ||
		    IssuerState::isRevoked(issuer, cert->getSerial()))
			throw serviceError("already_revoked", QObject::tr(
				"The certificate '%1' is already revoked")
				.arg(cert->getIntName()));
		ctx.result->set("revocation", r);
		issueCrl(ctx, issuer, CrlPolicy::of(issuer), "revoke");
		writeOut(ctx, nullptr, "crl", issuer->getIntName());
		return;
	}
	certs->revoke(ctx.svc, cert, rev);
	r["revocation_date"] = JsonReport::timestamp(
				cert->getRevocation().getDate());
	ctx.result->set("revocation", r);
	/* the CRL of the issuing CA at once, through the same key unlock
	 * as sign and crl */
	pki_crl *crl = nullptr;
	const QString revocation = ctx.step;
	try {
		crl = issueCrl(ctx, issuer, CrlPolicy::of(issuer), "revoke");
	} catch (...) {
		/* one transaction: a refused CRL leaves no revocation, and
		 * the message must say that (BTD-371) */
		ctx.step = revocation;
		throw;
	}
	writeOut(ctx, crl, "crl");
}

/* --- crl ---------------------------------------------------------------- */

/* --this-update: not in the future (beyond the clock skew); not before
 * the thisUpdate of the CA's latest CRL and no CRL that is expired when
 * it is issued, unless --allow-stale-crl (BTD-211). A rule the flag
 * overrides is a warning of the result; the comma list of the overridden
 * rules is returned for the audit entry of the CRL (BTD-220). */
static QString checkThisUpdate(CommandContext &ctx, pki_x509 *ca,
		const CrlPolicy &policy, const QDateTime &thisUpdate)
{
	bool allow = ctx.opts.has("allow-stale-crl");
	QStringList overridden;
	QDateTime now = nowSeconds();
	QString given = a1time(thisUpdate).toPrettyGMT();
	if (thisUpdate > now.addSecs(CrlPolicy::clockSkew))
		throw usageError("invalid_this_update", QObject::tr(
			"--this-update %1 is more than %2 minutes in the "
			"future").arg(given).arg(CrlPolicy::clockSkew / 60));
	QDateTime next = policy.nextUpdate(thisUpdate);
	if (now >= next) {
		QString why = QObject::tr("--this-update %1 gives a CRL that "
			"expired on %2").arg(given)
			.arg(a1time(next).toPrettyGMT());
		if (!allow)
			throw usageError("invalid_this_update", why + QObject::tr(
				" (--allow-stale-crl issues it anyway)"));
		ctx.result->warning("crl_expired_at_issue",
			why + QObject::tr(", issued with --allow-stale-crl"));
		overridden << "expired_at_issue";
	}
	pki_crl *latest = CrlPolicy::latestCrl(ca);
	if (latest && thisUpdate < (QDateTime)latest->getLastUpdate()) {
		a1int no(0L);
		latest->getCrlNumber(&no);
		QString why = QObject::tr("--this-update %1 is before the "
			"thisUpdate %2 of the latest CRL (number %3) of '%4'")
			.arg(given).arg(latest->getLastUpdate().toPrettyGMT())
			.arg(no.toDec()).arg(ca->getIntName());
		if (!allow)
			throw usageError("invalid_this_update", why + QObject::tr(
				" (--allow-stale-crl issues it anyway)"));
		ctx.result->warning("crl_this_update_before_latest",
			why + QObject::tr(", issued with --allow-stale-crl"));
		overridden << "this_update_before_latest";
	}
	return overridden.join(",");
}

static void crlOfCa(CommandContext &ctx)
{
	const Options &o = ctx.opts;
	if (o.has("allow-stale-crl") && !o.has("this-update"))
		throw usageError("conflicting_options", QObject::tr(
			"--allow-stale-crl needs --this-update"));
	checkOutOptions(ctx, false);
	pki_x509 *ca = resolveAs<pki_x509>(o.value("ca"), "certificate",
					"--ca");
	CrlPolicy policy = crlPolicy(o, ca);
	QDateTime thisUpdate;
	QString allowStale;
	if (o.has("this-update")) {
		thisUpdate = parseTimestamp(o.value("this-update"),
					"this-update");
		allowStale = checkThisUpdate(ctx, ca, policy, thisUpdate);
	}
	/* the given settings become the CA's */
	if (hasCrlOptions(o) && !ctx.plan) {
		ctx.step = QObject::tr("CRL settings of '%1'")
				.arg(ca->getIntName());
		policy.store(ctx.svc, ca);
	}
	pki_crl *crl = issueCrl(ctx, ca, policy, "command", thisUpdate, true,
				allowStale);
	writeOut(ctx, crl, "crl", ca->getIntName());
}

static void cmdCrl(CommandContext &ctx)
{
	if (ctx.opts.has("if-due"))
		crlIfDue(ctx);
	else
		runInTransaction(ctx, { crlOfCa });
}

/* --- Registration ------------------------------------------------------- */

void registerLifecycleCommands(Registry &r)
{
	Command c;
	c.name = "revoke";
	c.usage = "[<certificate>]";
	c.summary = QObject::tr("revoke a certificate and issue the new CRL "
				"of its CA");
	c.description = QObject::tr(
		"  The certificate is a database id or a unique name (an "
		"ambiguous name is refused\n  with the candidates), or "
		"--serial (hex as XCA shows it, with or without 0x\n  and "
		"colons, also digits only; decimal as dec:<digits>) with "
		"--ca, or\n  --fingerprint (SHA-256). --reason is "
		"required; with --ca the issuer must be that\n  CA. The "
		"CRL of the issuing CA is issued at once (rule 8 of PLAN.md "
		"8.4).");
	c.options = QList<OptionSpec> {
		opt("reason", OptionSpec::string, "<reason>", QObject::tr(
			"RFC 5280 reason: unspecified, keyCompromise, "
			"CACompromise, affiliationChanged, superseded, "
			"cessationOfOperation, certificateHold, "
			"privilegeWithdrawn, AACompromise"), false, true),
		opt("serial", OptionSpec::string, "<serial>", QObject::tr(
			"the serial number of the certificate, hex or "
			"dec:<digits> (needs --ca)")),
		opt("fingerprint", OptionSpec::string, "<sha256>",
			QObject::tr("the SHA-256 fingerprint of the "
			"certificate")),
		opt("ca", OptionSpec::reference, "<ca>", QObject::tr(
			"the issuing CA; the certificate must be one of its")),
		opt("invalidity-date", OptionSpec::timestamp, "<date-time>",
			QObject::tr("RFC 3339: since when the key is known or "
			"suspected to be compromised; not after now (the "
			"revocation date)")),
	} + outOptions(false);
	c.maxArgs = 1;
	c.writes = true;
	c.auditAction = "certificate.revoke";
	c.auditObject = "certificate";
	c.handler = cmdRevoke;
	r.add(c);

	c = Command();
	c.name = "crl";
	c.summary = QObject::tr("issue a new CRL of a CA");
	c.description = QObject::tr(
		"  Next CRL number, nextUpdate = thisUpdate + the CRL validity "
		"of the CA. Given\n  --crl-* options become the CA's stored "
		"CRL settings. Publishing to targets\n  is Phase 4.\n"
		"  --if-due is for a scheduled job without xca-server: every "
		"CA (or --ca) whose\n  CRL lacks a revocation or is past its "
		"re-issue point gets a new one, each in\n  a transaction of "
		"its own; crl_checks of the result names every CA. Exit code\n"
		"  0: nothing was due or all were issued; 1: a CA got none, or\n  "
		"revocations may be missing and cannot be restored (no "
		"password). A CA without\n  any CRL is only a warning, with "
		"--ca exit code 1. --plan shows what would\n  happen.");
	c.options = QList<OptionSpec> {
		opt("ca", OptionSpec::reference, "<ca>",
			QObject::tr("the CA certificate"), false, true),
		opt("if-due", OptionSpec::flag, QString(), QObject::tr(
			"only a CRL that is due; without --ca of every CA")),
		opt("this-update", OptionSpec::timestamp, "<date-time>",
			QObject::tr("thisUpdate, RFC 3339 (default: now); at "
			"most 5 minutes in the future, not before the CA's "
			"latest CRL, no CRL expired at issue")),
		opt("allow-stale-crl", OptionSpec::flag, QString(),
			QObject::tr("with --this-update: also issue a CRL that "
			"is expired or older than the CA's latest CRL (lab and "
			"test CRLs)")),
		opt("hash", OptionSpec::string, "<digest>", QObject::tr(
			"signature digest (default: the database default; "
			"none for EdDSA, ML-DSA and SLH-DSA)")),
	} + crlOptions(QObject::tr("; stored as the CA's setting")) +
		outOptions(false);
	c.options[0].unless = "if-due";
	for (const OptionSpec &s : c.options)
		if (s.name != "ca" && s.name != "if-due")
			c.conflicts << qMakePair(QString("if-due"), s.name);
	c.writes = true;
	c.ownTransaction = true;
	c.auditAction = "crl.generate";
	c.auditObject = "crl";
	c.handler = cmdCrl;
	r.add(c);

	c = Command();
	c.name = "ca-urls";
	c.summary = QObject::tr("show or set the CRL, caIssuers and OCSP URLs "
				"of a CA");
	c.description = QObject::tr(
		"  The URLs a CA puts into every certificate it issues from now "
		"on; issued\n  certificates keep theirs until they are renewed. "
		"They belong to name and key of\n  the CA: a renewed CA "
		"certificate keeps them, one with a new key has none. An\n  "
		"extension of the template wins over them.\n  Without an option "
		"the URLs are shown. Each option replaces the URLs of its\n  "
		"kind and leaves the others alone; an empty value (--ocsp-url "
		"\"\") removes that\n  kind, --clear removes all. Several URLs "
		"of one kind: repeat the option (at\n  most %1). Only http. The "
		"last part of a URL is the name of the published file:\n  no "
		"other CA of the database may have the same.")
		.arg(CaUrls::maxCount);
	c.options = QList<OptionSpec> {
		opt("ca", OptionSpec::reference, "<ca>",
			QObject::tr("the CA certificate"), false, true),
	} + caUrlOptions(QString());
	for (OptionSpec &s : c.options)
		s.emptyAllowed = s.name.endsWith("-url");
	c.options << opt("clear", OptionSpec::flag, QString(),
			QObject::tr("remove all URLs of the CA"));
	for (const auto &n : urlOptionNames)
		c.conflicts << qMakePair(QString("clear"), n.second);
	c.writes = true;
	c.ownTransaction = true;
	c.auditAction = CaUrls::actionUrls;
	c.auditObject = "certificate";
	c.handler = cmdCaUrls;
	r.add(c);
}

} // namespace bxcpki
