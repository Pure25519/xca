/* vi: set sw=4 ts=4:
 *
 * Result collector, transaction runner and object references of the
 * bxc-pki command line (BTD-41), see cli.h and cli/README.md.
 */

#include <algorithm>

#include <QDebug>
#include <QDir>
#include <QJsonDocument>
#include <QRegularExpression>

#include "lib/database_model.h"
#include "lib/issuer_state.h"
#include "lib/db_temp.h"
#include "lib/json_report.h"
#include "lib/pki_key.h"
#include "lib/pki_temp.h"
#include "lib/pki_x509.h"
#include "lib/pki_x509req.h"
#include "lib/func.h"
#include "lib/sql.h"
#include "lib/staged_file.h"
#include "cli.h"

namespace bxcpki {

/* --- Result ----------------------------------------------------------- */

QJsonObject ResultCollector::entry(const pki_base *pki) const
{
	QJsonObject o;
	o["type"] = JsonReport::objectType(pki);
	o["id"] = pki->getSqlItemId().toLongLong();
	o["name"] = pki->getIntName();
	o["document"] = JsonReport::object(pki);
	return o;
}

/* What the certificate alone does not say */
static void addIssuance(QJsonObject &o, const IssuanceSpec &spec)
{
	bool capped = false;
	spec.effectiveNotAfter(&capped);
	a1time requested = spec.requestedNotAfter();
	/* the profile's validity.max comes first, as in the audit entry */
	if (spec.profileCappedFrom.isValid()) {
		capped = true;
		requested = a1time(spec.profileCappedFrom);
	}
	o["validity_capped"] = capped;
	if (capped)
		o["requested_not_after"] = JsonReport::timestamp(requested);
	if (spec.profileVersion) {
		o["profile"] = spec.profile;
		o["profile_version"] = spec.profileVersion;
	}
}

void ResultCollector::written(const pki_base *pki)
{
	objects.append(entry(pki));
}

void ResultCollector::writtenCertificate(const pki_x509 *cert,
				const IssuanceSpec &spec)
{
	QJsonObject o = entry(cert);
	addIssuance(o, spec);
	objects.append(o);
}

/* --plan: nothing exists, nothing is signed, so there is no document */
void ResultCollector::planned(const QString &type, const QString &name)
{
	QJsonObject o;
	o["type"] = type;
	o["id"] = QJsonValue();
	o["name"] = name;
	o["document"] = QJsonValue();
	objects.append(o);
}

void ResultCollector::plannedCertificate(const IssuanceSpec &spec,
				const extList *extensions)
{
	planned("certificate", spec.name);
	QJsonObject o = objects.last().toObject();
	addIssuance(o, spec);
	if (spec.profileVersion)
		o["subject"] = JsonReport::dn(spec.issuedSubject());
	if (extensions) {
		STACK_OF(X509_EXTENSION) *sk = extensions->getStack();
		o["extensions"] = JsonReport::extensionList(sk);
		sk_X509_EXTENSION_pop_free(sk, X509_EXTENSION_free);
	}
	objects.replace(objects.size() - 1, o);
}

QStringList ResultCollector::plannedObjects() const
{
	QStringList l;
	for (const QJsonValue &v : objects)
		l << QString("%1:%2").arg(v.toObject()["type"].toString())
			.arg(v.toObject()["name"].toString());
	if (extra.contains("query"))
		l << "query:" + extra["query"].toObject()["name"].toString();
	return l;
}

QJsonObject ResultCollector::document() const
{
	QJsonObject o;
	o["schema"] = QString("urn:bxc-pki:schema:cli-result:v1");
	o["command"] = command;
	o["plan"] = plan;
	o["objects"] = objects;
	for (auto i = extra.constBegin(); i != extra.constEnd(); ++i)
		o[i.key()] = i.value();
	return o;
}

void ResultCollector::set(const QString &member, const QJsonValue &v)
{
	extra[member] = v;
}

void ResultCollector::append(const QString &member, const QJsonValue &v)
{
	QJsonArray a = extra[member].toArray();
	a.append(v);
	extra[member] = a;
}

void ResultCollector::warning(const QString &code, const QString &detail)
{
	QJsonObject w;
	w["code"] = code;
	w["detail"] = detail;
	append("warnings", w);
	textWarnings << QString("%1 [%2]").arg(detail, code);
	console_write(stderr, QObject::tr("Warning: %1 [%2]\n")
			.arg(detail, code).toUtf8());
}

QString ResultCollector::storedText() const
{
	QStringList l;
	for (const QJsonValue &v : objects) {
		QJsonObject o = v.toObject();
		if (o["id"].isNull())
			continue;
		l << QString("%1 %2 '%3'").arg(o["type"].toString())
			.arg(o["id"].toVariant().toString())
			.arg(o["name"].toString());
	}
	return l.join(", ");
}

QJsonArray ResultCollector::storedObjects() const
{
	QJsonArray a;
	for (const QJsonValue &v : objects) {
		QJsonObject o = v.toObject();
		if (o["id"].isNull())
			continue;
		a << QJsonObject{ { "type", o["type"] }, { "id", o["id"] },
				  { "name", o["name"] } };
	}
	return a;
}

QString ResultCollector::text() const
{
	QString s;
	QString verb = plan ? QObject::tr("would write") :
				QObject::tr("written");
	for (const QJsonValue &v : objects) {
		QJsonObject o = v.toObject();
		QJsonObject d = o["document"].toObject();
		s += QString("%1 %2 %3 '%4'").arg(verb)
			.arg(o["type"].toString())
			.arg(o["id"].isNull() ? QString("-") :
				o["id"].toVariant().toString())
			.arg(o["name"].toString());
		if (d.contains("serial"))
			s += QString(" serial %1").arg(d["serial"].toString());
		if (d.contains("not_after"))
			s += QString(" until %1").arg(d["not_after"].toString());
		if (o["validity_capped"].toBool())
			s += QObject::tr(" (capped at the issuer chain or "
				"the profile, requested %1)")
				.arg(o["requested_not_after"].toString());
		if (o.contains("profile"))
			s += QObject::tr(" profile %1 version %2")
				.arg(o["profile"].toString())
				.arg(o["profile_version"].toInt());
		s += "\n";
		for (const QJsonValue &x : o["extensions"].toArray()) {
			QJsonObject e = x.toObject();
			/* a value of a foreign request: no line break or
			 * escape sequence reaches the terminal */
			static const QRegularExpression control(
				"[\\x00-\\x1f\\x7f-\\x9f]");
			s += QString("  %1%2: %3\n").arg(e["name"].toString(),
				e["critical"].toBool() ? " critical" : "",
				e["value"].toString().replace(control, " "));
		}
	}
	/* query-save and query-delete (BTD-162) */
	QString query = extra["query"].toObject()["name"].toString();
	if (!query.isEmpty()) {
		if (command == "query-delete")
			verb = plan ? QObject::tr("would delete") :
					QObject::tr("deleted");
		s += QObject::tr("%1 query '%2'").arg(verb, query) + "\n";
	}
	QJsonObject b = extra["bootstrap"].toObject();
	/* bootstrap reports its objects in its own member, not in objects:
	 * the generic line would contradict that list (BTD-235) */
	if (objects.isEmpty() && extra["files"].toArray().isEmpty() &&
	    b.isEmpty() && query.isEmpty() && !extra.contains("ca_urls"))
		s += QObject::tr("nothing written") + "\n";
	for (const QJsonValue &v : extra["files"].toArray()) {
		QJsonObject f = v.toObject();
		s += QString("%1 file %2 (%3, %4 bytes)\n").arg(plan ?
			QObject::tr("would write") : QObject::tr("written"))
			.arg(f["path"].toString()).arg(f["kind"].toString())
			.arg(f["size"].toVariant().toString());
	}
	for (const QJsonValue &v : extra["crls"].toArray()) {
		QJsonObject c = v.toObject();
		if (c["crl_id"].isNull())
			continue;
		s += QObject::tr("CRL %1 of '%2': number %3, %4 bytes, "
			"next update %5, re-issue at %6, remaining %7\n")
			.arg(c["crl_id"].toVariant().toString())
			.arg(c["ca_name"].toString())
			.arg(c["crl_number"].toVariant().toString())
			.arg(c["der_size"].toVariant().toString())
			.arg(c["next_update"].toString())
			.arg(c["reissue_at"].toString())
			.arg(c["remaining_validity"].toString());
	}
	/* crl --if-due (BTD-355) */
	for (const QJsonValue &v : extra["crl_checks"].toArray()) {
		QJsonObject c = v.toObject();
		QStringList why;
		for (const char *m : { "reason", "code" })
			if (!c[m].toString().isEmpty())
				why << c[m].toString();
		s += QObject::tr("CA %1 '%2': %3").arg(
			c["ca_id"].toVariant().toString(),
			c["ca_name"].toString(), c["result"].toString());
		if (!why.isEmpty())
			s += QString(" (%1)").arg(why.join(", "));
		if (!c["reissue_at"].toString().isEmpty())
			s += QObject::tr(", re-issue at %1, next update %2")
				.arg(c["reissue_at"].toString(),
					c["next_update"].toString());
		s += "\n";
	}
	/* ca-urls (BTD-354) */
	QJsonObject cu = extra["ca_urls"].toObject();
	if (!cu.isEmpty()) {
		s += QObject::tr("URLs of CA %1 '%2'%3").arg(
			cu["ca_id"].toVariant().toString(),
			cu["ca_name"].toString(), !cu["changed"].toBool() ?
			QString() : plan ? QObject::tr(" (would change)") :
			QObject::tr(" (changed)")) + "\n";
		for (enum CaUrls::kind k : CaUrls::kinds) {
			QStringList l;
			for (const QJsonValue &v :
					cu[CaUrls::kindName(k)].toArray())
				l << v.toString();
			s += QString("  %1: %2\n").arg(CaUrls::kindName(k),
				l.isEmpty() ? QString("-") : l.join(" "));
		}
	}
	QJsonObject tl = extra["trust_list"].toObject();
	if (!tl.isEmpty())
		s += QObject::tr("trust list %1: %2 of %3 bytes\n")
			.arg(tl["target_format"].toString())
			.arg(tl["size"].toVariant().toString())
			.arg(tl["budget"].toVariant().toString());
	/* renew (BTD-56): predecessor and successor */
	QJsonObject rn = extra["renewal"].toObject();
	if (!rn.isEmpty()) {
		auto ref = [](const QJsonObject &c) {
			return QString("certificate %1 '%2' serial %3")
				.arg(c["id"].toVariant().toString())
				.arg(c["name"].toString())
				.arg(c["serial"].toString());
		};
		QJsonObject succ = rn["successor"].toObject();
		s += QObject::tr("renewal of %1").arg(ref(
				rn["predecessor"].toObject()));
		if (!succ.isEmpty())
			s += QObject::tr(" by %1").arg(ref(succ));
		if (rn["rekey"].toBool())
			s += QObject::tr(", new key");
		s += "\n";
	}
	for (const QString &w : textWarnings)
		s += QObject::tr("warning: %1").arg(w) + "\n";
	if (!b.isEmpty()) {
		if (plan)
			s += QObject::tr("plan: nothing written") + "\n";
		s += bootstrapText(b);
	}
	return s;
}

/* bootstrap (BTD-166): the counts, one line per object (kind, bootstrap
 * id, action, database id: the item id of a CA, the id of a registration,
 * the version of a profile or policy; "-" while there is none), the skipped elements and, with
 * --plan, the unchecked steps */
QString ResultCollector::bootstrapText(const QJsonObject &b)
{
	auto text = [](const QJsonValue &v) {
		return v.isNull() || v.isUndefined() ? QString("-") :
			v.toVariant().toString();
	};
	QJsonObject c = b["counts"].toObject();
	QString s = QObject::tr("bootstrap %1: created %2, kept %3, updated "
		"%4, removed %5, skipped %6, errors %7\n")
		.arg(b["file"].toString())
		.arg(text(c["created"]), text(c["kept"]), text(c["updated"]),
			text(c["removed"]), text(c["skipped"]),
			text(c["errors"]));
	for (const QJsonValue &v : b["entries"].toArray()) {
		QJsonObject e = v.toObject();
		QString kind = e["kind"].toString();
		s += QString("%1 %2: %3").arg(kind, e["bootstrap_id"].toString(),
				e["action"].toString());
		if (kind == "ca" || kind == "registration")
			s += QObject::tr(", id %1").arg(text(e["id"]));
		else if (kind != "secret" && kind != "enrollment")
			s += QObject::tr(", version %1").arg(text(e["version"]));
		QStringList changed;
		for (const QJsonValue &m : e["changed"].toArray())
			changed << m.toString();
		if (!changed.isEmpty())
			s += QObject::tr(" (changed: %1)").arg(changed.join(", "));
		if (e.contains("reason"))
			s += "; " + e["reason"].toString();
		QJsonObject err = e["error"].toObject();
		if (!err.isEmpty())
			s += QString("; %1: %2").arg(err["code"].toString(),
					err["detail"].toString());
		s += "\n";
	}
	for (const QJsonValue &v : b["skipped"].toArray())
		s += QObject::tr("skipped %1: %2\n")
			.arg(v.toObject()["element"].toString(),
				v.toObject()["reason"].toString());
	for (const QJsonValue &v : b["unchecked"].toArray())
		s += QObject::tr("unchecked %1: %2\n")
			.arg(v.toObject()["object"].toString(),
				v.toObject()["check"].toString());
	return s;
}

/* --- Runner ----------------------------------------------------------- */

/* --plan (BTD-41 review of xca#54): the handlers check and sign nothing;
 * the transaction only guards against a write. One audit entry cli.plan
 * records the run, success or failure, after the rollback. */
QString incompleteText()
{
	return QObject::tr("CA certificates with the same name and key do "
		"not hold the same revocations; the next command that writes "
		"completes them");
}

static void runPlan(CommandContext &ctx,
		const QList<std::function<void(CommandContext &)> > &steps)
{
	AuditFailureCapture capture;
	auto params = [&ctx]() {
		AuditParams p;
		p.set("command", ctx.command);
		p.set("planned", ctx.result->plannedObjects().join(","));
		p.set("count", ctx.result->plannedObjects().size());
		return p;
	};
	auto failed = [&](const QString &code) {
		/* after the rollback: the entries of service calls first,
		 * then the plan's own; best effort, the error wins */
		try {
			capture.replay();
		} catch (errorEx &err) {
			qWarning() << "Audit failure entries lost:"
				<< err.getString();
		}
		AuditLog::appendFailure(ctx.svc, "cli.plan", "object",
				QString(), params(), code);
	};
	try {
		/* writes nothing: no write lock, so a plan runs beside a
		 * writing process and on a read-only database (BTD-274) */
		ReadTransaction;
		TransThrow();
		if (IssuerState::incomplete())
			ctx.result->warning("revocations_incomplete",
				incompleteText());
		for (const auto &step : steps)
			step(ctx);
		TransRollback();
	} catch (errorEx &err) {
		failed(JsonReport::error(err)["code"].toString());
		throw;
	} catch (...) {
		failed("internal_error");
		throw;
	}
	capture.discard();
	AuditLog::append(ctx.svc, "cli.plan", "object", QString(), params());
	if (ctx.files && !ctx.files->isEmpty())
		ctx.result->set("files", ctx.files->json());
}

/* After the commit (BTD-42, rule 11): the staged files become visible.
 * A failure leaves the stored objects stored; the error names them, so
 * the caller exports them again instead of issuing twice, and a failure
 * entry of object.export follows the success entries an export wrote
 * before the commit ("handed to the file layer"). */
static void publishFiles(CommandContext &ctx)
{
	if (!ctx.files || ctx.files->isEmpty())
		return;
	ctx.step.clear();
	try {
		ctx.files->publish();
	} catch (serviceError &err) {
		QStringList missing;
		for (const OutputFiles::entry &f : ctx.files->all()) {
			if (ctx.files->written(f))
				continue;
			missing << f.path;
			AuditParams p;
			p.set("file", f.path);
			if (!f.objectName.isEmpty())
				p.set("name", f.objectName);
			AuditLog::appendFailure(ctx.svc, "object.export",
				f.objectType.isEmpty() ? QString("object") :
					f.objectType,
				f.objectId ? QString::number(f.objectId) :
					QString(), p, err.code);
		}
		ctx.files->discard();
		QString stored = ctx.result->storedText();
		serviceError e("publish_failed", QObject::tr(
			"The database is committed, but not every file was "
			"written (%1: %2). Stored: %3. Not written: %4. Export "
			"the stored objects again with 'bxc-pki export' instead "
			"of issuing them twice.").arg(err.code, err.getString(),
			stored.isEmpty() ? QObject::tr("nothing") : stored,
			missing.join(", ")));
		/* what is stored, as data (BTD-153) */
		QJsonArray objects = ctx.result->storedObjects();
		if (!objects.isEmpty())
			e.with("stored_objects", objects);
		throw e;
	}
	for (const auto &w : ctx.files->warnings())
		ctx.result->warning(w.first, w.second);
	if (!ctx.files->leftover().isEmpty())
		ctx.result->warning("cleanup_incomplete", QObject::tr(
			"Files appeared in the replaced directory during the "
			"run; they are kept in '%1': check and remove it")
			.arg(QDir::toNativeSeparators(ctx.files->leftover())));
	ctx.result->set("files", ctx.files->json());
}

/* After the rollback of a failed command: the transaction took the
 * failure entries of the service calls with it, they are written again,
 * outside of it. A command that failed before any of them, on an option,
 * a reference or a check of its own, writes the failure entry of the
 * action it would have audited (BTD-106). Best effort: the error of the
 * command wins. */
static void rolledBack(CommandContext &ctx, AuditFailureCapture &capture,
		const QString &code)
{
	if (ctx.files)
		ctx.files->discard();
	bool audited = capture.size() > 0;
	try {
		capture.replay();
	} catch (errorEx &err) {
		qWarning() << "Audit failure entries lost:"
			<< err.getString();
	}
	if (audited || ctx.auditAction.isEmpty())
		return;
	AuditParams params;
	params.set("command", ctx.command);
	AuditLog::appendFailure(ctx.svc, ctx.auditAction, ctx.auditObject,
			QString(), params, code);
}

static void healIssuers(CommandContext &ctx)
{
	if (database_model::read_only ||
	    !ServiceContext::processPasswordVerified)
		return;
	QStringList restored = IssuerState::heal(ctx.svc);
	if (restored.isEmpty() || !ctx.result)
		return;
	ctx.result->warning("revocations_restored",
			IssuerState::restoredText(restored));
	ctx.result->set("restored_revocations",
			QJsonArray::fromStringList(restored));
}

void runInTransaction(CommandContext &ctx,
		const QList<std::function<void(CommandContext &)> > &steps)
{
	if (ctx.plan) {
		runPlan(ctx, steps);
		return;
	}
	/* what a rollback of an earlier request left out of the store
	 * (BTD-228); none of it is used any more */
	pki_base::freeUnstored();
	AuditFailureCapture capture;
	try {
		Transaction;
		TransThrow();
		/* the first opening that may write repairs, before the
		 * command reads what it works on (BTD-342) */
		healIssuers(ctx);
		for (const auto &step : steps)
			step(ctx);
		TransCommitThrow();
		/* committed with the objects */
		capture.discard();
	} catch (errorEx &err) {
		rolledBack(ctx, capture,
			JsonReport::error(err)["code"].toString());
		throw;
	} catch (...) {
		rolledBack(ctx, capture, "internal_error");
		throw;
	}
	publishFiles(ctx);
}

/* --- References ------------------------------------------------------- */

void auditRefusal(const CommandContext &ctx, const QString &action,
		const pki_base *pki, const AuditParams &params,
		const QString &code)
{
	if (ctx.plan)
		return;
	AuditLog::appendFailure(ctx.svc, action, pki ?
		JsonReport::objectType(pki) : QString("object"), pki ?
		pki->getSqlItemId().toString() : QString(), params, code);
}

static QString describe(const pki_base *pki)
{
	QString type = JsonReport::objectType(pki);
	const pki_temp *t = dynamic_cast<const pki_temp *>(pki);
	if (t && t->isPreDefined())
		return QString("%1 '%2' (predefined)").arg(type)
			.arg(t->comboText());
	return QString("%1 %2 '%3'").arg(type)
		.arg(pki->getSqlItemId().toString()).arg(pki->getIntName());
}

pki_base *resolve(const QString &ref, const QStringList &kinds,
		const QString &option)
{
	static const QRegularExpression number("^[0-9]+$");
	QList<pki_base *> all = Store.getAll<pki_base>(), hits;
	auto wanted = [&kinds](const pki_base *pki) {
		return kinds.isEmpty() ||
			kinds.contains(JsonReport::objectType(pki));
	};
	QList<pki_temp *> predefs;
	if (kinds.isEmpty() || kinds.contains("template"))
		predefs = Database.model<db_temp>()->getPredefs();

	/* An id and a name are equal candidates: "7" that is the id of
	 * one object and the name of another is ambiguous (review of
	 * xca#54) */
	bool numeric = number.match(ref).hasMatch();
	for (pki_base *pki : all) {
		if (!wanted(pki))
			continue;
		if ((numeric && pki->getSqlItemId().toString() == ref) ||
		    pki->getIntName() == ref)
			hits << pki;
	}
	/* predefined templates: "TLS_server" or "[default] TLS_server" */
	for (pki_temp *t : predefs)
		if (t->getIntName() == ref || t->comboText() == ref)
			hits << t;
	QString what = kinds.isEmpty() ? QObject::tr("object") :
				kinds.join(QObject::tr(" or "));
	if (hits.isEmpty())
		throw serviceError("unknown_reference", QObject::tr(
			"%1: no %2 with the id or name '%3'")
			.arg(option).arg(what).arg(ref))
			.with("field", option);
	if (hits.size() > 1) {
		QStringList c;
		QJsonArray candidates;
		std::sort(hits.begin(), hits.end(),
			[](pki_base *a, pki_base *b) {
				return a->getSqlItemId().toLongLong() <
					b->getSqlItemId().toLongLong();
			});
		for (pki_base *pki : hits) {
			c << describe(pki);
			candidates << JsonReport::objectRef(pki);
		}
		/* the candidates as data, so a client picks one by id
		 * without parsing the message (BTD-153) */
		throw serviceError("ambiguous_reference", QObject::tr(
			"%1: the name '%2' matches more than one %3: %4; use "
			"the id%5").arg(option).arg(ref).arg(what)
			.arg(c.join(", ")).arg(kinds.size() == 1 ? QString() :
				QObject::tr(" or --type")))
			.with("candidates", candidates).with("field", option);
	}
	return hits[0];
}

} // namespace bxcpki
