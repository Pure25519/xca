/* vi: set sw=4 ts=4:
 *
 * Profiles and name policies as stored documents (BTD-167), see
 * profile_store.h.
 */

#include "profile_store.h"

#include <algorithm>
#include <functional>
#include <optional>

#include <QCoreApplication>
#include <QFile>
#include <QJsonDocument>

#include "audit.h"
#include "database_model.h"
#include "db_x509.h"
#include "exception.h"
#include "index_check.h"
#include "issuance.h"
#include "issuance_checks.h"
#include "issuer_state.h"
#include "pki_key.h"
#include "pki_x509.h"
#include "pki_x509req.h"
#include "policy.h"
#include "profile.h"
#include "sql.h"
#include "template.h"

static QString tr(const char *text)
{
	return QCoreApplication::translate("ProfileStore", text);
}

static void throwOnError(XSqlQuery &q)
{
	QSqlError e = q.lastError();
	if (e.isValid())
		throwSqlError(e, tr("The profile store could not be read "
			"or written"));
}

/* The table of a kind; anything else is refused before it reaches SQL */
static QString table(const QString &kind)
{
	if (kind == "profile")
		return "profiles";
	if (kind == "policy")
		return "policies";
	throw serviceError("invalid_kind",
		tr("'%1' is neither profile nor policy").arg(kind));
}

/* The name of a document that passes the checks of its kind */
static QString checked(const QString &kind, const QJsonObject &doc)
{
	if (table(kind) == "profiles")
		return Profile::fromJson(doc).id;
	return Policy::fromJson(doc).id;
}

static QString json(const QJsonObject &doc)
{
	return QString::fromUtf8(QJsonDocument(doc).toJson(QJsonDocument::Compact));
}

static ProfileStore::Document read(XSqlQuery &q, const QString &kind)
{
	ProfileStore::Document d;
	d.kind = kind;
	d.name = q.value(0).toString();
	d.version = q.value(1).toInt();
	d.document = QJsonDocument::fromJson(q.value(2).toString().toUtf8()).object();
	d.created = q.value(3).toString();
	d.retired = q.value(4).toInt();
	return d;
}

/* A stored document as rules. One that an earlier build stored with a
 * mistake is refused wherever it would decide (policies BTD-347, profiles
 * BTD-374); show(), update(), retire() and unassign() do not ask for it.
 * update() is the way out, for a retired profile or one assigned nowhere as
 * well; only one whose id is wrong has none, and bootstrap never assigned
 * such a profile, so it issued nothing. */
template <class Rules> static Rules rules(const ProfileStore::Document &d)
{
	try {
		return Rules::fromJson(d.document);
	} catch (serviceError &err) {
		QString text = d.kind == "profile" ?
			tr("The stored %1 '%2' (version %3) is faulty, store a corrected version of it: %4") :
			tr("The stored %1 '%2' (version %3) is faulty, replace or unassign it: %4");
		serviceError e(err.code, text.arg(d.kind, d.name)
			.arg(d.version).arg(err.getString()));
		e.details = err.details;
		throw e;
	}
}

Policy ProfileStore::policy(const QString &name)
{
	return rules<Policy>(show("policy", name));
}

Profile ProfileStore::profile(const QString &name, int version)
{
	return rules<Profile>(show("profile", name, version));
}

static int newestVersion(const QString &kind, const QString &name)
{
	XSqlQuery q;
	SQL_PREPARE(q, QString("SELECT MAX(version) FROM %1%2 WHERE name=?")
			.arg(table(kind), noIndex()));
	q.bindValue(0, name);
	q.exec();
	throwOnError(q);
	return q.next() ? q.value(0).toInt() : 0;
}

static void signatureFits(const QJsonObject &profile, pki_x509 *ca);

/* A new version of a profile fits the key of every CA it is assigned to,
 * as the assignment checked (BTD-201): refused naming the CA, before it
 * is stored, instead of failing later at issuance */
static void fitsAssignedCas(const QJsonObject &profile)
{
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT owner FROM assignments WHERE owner_type='ca' "
			"AND kind='profile' AND name=?");
	q.bindValue(0, profile["id"].toString());
	execOrThrow(q);
	while (nextOrThrow(q)) {
		pki_x509 *ca = Store.lookupPki<pki_x509>(q.value(0));
		if (ca)
			signatureFits(profile, ca);
	}
}

static ProfileStore::Document store(const ServiceContext &ctx,
		const QString &kind, const QJsonObject &doc, const QString &action,
		bool newName, const QString &file = QString(),
		const QString &templateName = QString(),
		const QStringList &dropped = QStringList())
{
	ProfileStore::Document d;
	d.dropped = dropped;
	AuditParams params;
	params.set("name", doc["id"].toString());
	if (!file.isEmpty())
		params.set("file", file);
	if (!templateName.isEmpty())
		params.set("template", templateName);
	if (!dropped.isEmpty())
		params.set("dropped_extensions", dropped.join(","));
	auditedTransaction(ctx, kind + "." + action, kind, doc["id"].toString(),
			params, [&]() {
		d.kind = kind;
		d.name = checked(kind, doc);
		int newest = newestVersion(kind, d.name);
		if (newName && newest)
			throw serviceError("document_exists",
				tr("The %1 '%2' exists already; update it for a new version")
				.arg(kind, d.name));
		if (!newName && !newest)
			throw serviceError("document_not_found",
				tr("There is no %1 '%2' to update").arg(kind, d.name));
		if (!newName && kind == "profile")
			fitsAssignedCas(doc);
		d.version = newest + 1;
		d.document = doc;
		d.created = AuditLog::rfc3339(QDateTime::currentDateTimeUtc());
		XSqlQuery q;
		SQL_PREPARE(q, QString("INSERT INTO %1 (name, version, document, "
			"created, retired) VALUES (?, ?, ?, ?, 0)").arg(table(kind)));
		q.bindValue(0, d.name);
		q.bindValue(1, d.version);
		q.bindValue(2, json(doc));
		q.bindValue(3, d.created);
		q.exec();
		throwOnError(q);
		params.set("version", d.version);
		AuditLog::append(ctx, kind + "." + action, kind, d.name, params);
	});
	return d;
}

ProfileStore::Document ProfileStore::create(const ServiceContext &ctx,
		const QString &kind, const QJsonObject &document)
{
	return store(ctx, kind, document, "create", true);
}

ProfileStore::Document ProfileStore::importFile(const ServiceContext &ctx,
		const QString &kind, const QString &path)
{
	QFile f(path);
	QJsonParseError err;
	QJsonDocument d;
	if (f.open(QIODevice::ReadOnly))
		d = QJsonDocument::fromJson(f.readAll(), &err);
	if (!f.isOpen() || err.error != QJsonParseError::NoError ||
	    !d.isObject()) {
		QString code = table(kind) == "profiles" ? "invalid_profile" :
							   "invalid_policy";
		AuditParams params;
		params.set("file", path);
		AuditLog::appendFailure(ctx, kind + ".import", kind, QString(),
				params, code);
		throw serviceError(code, tr("The file '%1' holds no JSON object")
				.arg(path));
	}
	return store(ctx, kind, d.object(), "import", true, path);
}

ProfileStore::Document ProfileStore::migrateTemplate(const ServiceContext &ctx,
		const TemplateSpec &t, const QString &id)
{
	QJsonObject doc;
	try {
		doc = Profile::fromTemplate(t, id);
	} catch (serviceError &err) {
		AuditParams params;
		params.set("template", t.name);
		AuditLog::appendFailure(ctx, "profile.migrate", "profile",
				QString(), params, err.code);
		throw;
	}
	return store(ctx, "profile", doc, "migrate", true, QString(), t.name,
			Profile::droppedFromTemplate(t));
}

ProfileStore::Document ProfileStore::update(const ServiceContext &ctx,
		const QString &kind, const QJsonObject &document)
{
	return store(ctx, kind, document, "update", false);
}

void ProfileStore::retire(const ServiceContext &ctx, const QString &kind,
		const QString &name)
{
	AuditParams params;
	params.set("name", name);
	auditedTransaction(ctx, kind + ".retire", kind, name, params, [&]() {
		if (!newestVersion(kind, name))
			throw serviceError("document_not_found",
				tr("There is no %1 '%2'").arg(kind, name));
		XSqlQuery q;
		SQL_PREPARE(q, QString("UPDATE %1%2 SET retired=1 WHERE name=?")
				.arg(table(kind), IndexCheck::avoidIndex()));
		q.bindValue(0, name);
		q.exec();
		throwOnError(q);
		AuditLog::append(ctx, kind + ".retire", kind, name, params);
	});
}

void ProfileStore::remove(const ServiceContext &ctx, const QString &kind,
		const QString &name, int version)
{
	AuditParams params;
	params.set("name", name);
	params.set("version", version);
	auditedTransaction(ctx, kind + ".delete", kind, name, params, [&]() {
		IndexCheck::gateDeletion();
		show(kind, name, version);
		/* a version that issued a certificate stays */
		XSqlQuery q;
		if (kind == "profile") {
			SQL_PREPARE(q, "SELECT COUNT(*) FROM issued_profiles "
				"WHERE profile=? AND version=?");
			q.bindValue(0, name);
			q.bindValue(1, version);
		} else {
			/* policies are recorded by name only: any issuance
			 * under the name keeps every version */
			SQL_PREPARE(q, "SELECT policy_names FROM issued_profiles");
		}
		q.exec();
		throwOnError(q);
		int used = 0;
		while (nextOrThrow(q)) {
			used += kind == "profile" ? q.value(0).toInt() :
				q.value(0).toString().split(',').contains(name);
		}
		if (used)
			throw serviceError("profile_in_use",
				tr("Version %1 of the %2 '%3' issued %4 certificates and is kept; retire it instead")
				.arg(version).arg(kind, name).arg(used));
		SQL_PREPARE(q, QString("DELETE FROM %1 WHERE name=? AND version=?")
				.arg(table(kind)));
		q.bindValue(0, name);
		q.bindValue(1, version);
		q.exec();
		throwOnError(q);
		AuditLog::append(ctx, kind + ".delete", kind, name, params);
	});
}

QList<ProfileStore::Document> ProfileStore::list(const QString &kind)
{
	QList<Document> docs;
	XSqlQuery q;
	SQL_PREPARE(q, QString("SELECT name, version, document, created, retired "
		"FROM %1 t WHERE version=(SELECT MAX(version) FROM %1 "
		"WHERE name=t.name) ORDER BY name").arg(table(kind)));
	q.exec();
	throwOnError(q);
	while (q.next())
		docs << read(q, kind);
	throwOnError(q);
	return docs;
}

ProfileStore::Document ProfileStore::show(const QString &kind,
		const QString &name, int version)
{
	if (!version)
		version = newestVersion(kind, name);
	XSqlQuery q;
	SQL_PREPARE(q, QString("SELECT name, version, document, created, retired "
		"FROM %1 WHERE name=? AND version=?").arg(table(kind)));
	q.bindValue(0, name);
	q.bindValue(1, version);
	q.exec();
	throwOnError(q);
	if (!q.next())
		throw serviceError("document_not_found",
			tr("There is no version %1 of the %2 '%3'")
			.arg(version).arg(kind, name));
	return read(q, kind);
}

/* The hash a profile names for the key of a CA, empty when it names
 * none; digest-less keys need none (BTD-164) */
static void signatureFits(const QJsonObject &profile, pki_x509 *ca)
{
	const EVP_PKEY *pkey = X509_get0_pubkey(ca->getCert());
	QString type = Profile::keyType(pkey);
	QJsonObject sig = profile["signature"].toObject();
	bool fits;
	if (type.startsWith("rsa-"))
		fits = sig.contains("rsa");
	else if (type.startsWith("ec-"))
		fits = sig["ec"].toObject()["hash_by_curve"].toObject().contains(type);
	else
		fits = true;  // digest-less keys: the digest is ignored, BTD-164
	if (!fits)
		throw serviceError("profile_signature_mismatch",
			tr("The profile '%1' has no signature for the %2 key of the CA '%3'")
			.arg(profile["id"].toString(), type, ca->getIntName()));
}

/* The owners whose assignments count for ca: every generation of the
 * issuer, i.e. every CA item with its name and key (BTD-344), its own
 * item first */
static QStringList caOwners(const pki_x509 *ca)
{
	QString own = ca->getSqlItemId().toString();
	QStringList owners { own };
	for (const QVariant &id : IssuerState::ids(ca))
		if (id.toString() != own)
			owners << id.toString();
	return owners;
}

static bool isAssigned(const QString &ownerType, const QString &owner,
		const QString &kind, const QString &name)
{
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT COUNT(*) FROM assignments WHERE owner_type=? "
		"AND owner=? AND kind=? AND name=?");
	q.bindValue(0, ownerType);
	q.bindValue(1, owner);
	q.bindValue(2, kind);
	q.bindValue(3, name);
	q.exec();
	throwOnError(q);
	return q.next() && q.value(0).toInt() > 0;
}

/* owners: what counts as one owner; a new assignment goes to the first,
 * one taken back goes from all of them */
static void setAssigned(const ServiceContext &ctx, const QString &ownerType,
		const QString &owner, const QString &kind,
		const QString &name, bool on, std::function<void()> check,
		const pki_x509 *ca = nullptr)
{
	QString action = kind + (on ? ".assign" : ".unassign");
	AuditParams params;
	params.set("name", name);
	if (ownerType == "ca")
		params.set("ca_id", owner.toLongLong());
	else
		params.set("profile", owner);
	auditedTransaction(ctx, action, kind, name, params, [&]() {
		/* a retired document never takes effect: issue() refuses a
		 * retired profile, policyNamesFor() leaves a retired policy out
		 * (BTD-232); unassign stays possible */
		if (ProfileStore::show(kind, name).retired && on)
			throw serviceError("document_retired",
				tr("The %1 '%2' is retired").arg(kind, name));
		if (on && check)
			check();
		/* read in the transaction: another process may have added
		 * a generation */
		const QStringList owners = ca ? caOwners(ca) :
						QStringList { owner };
		bool assigned = false;
		for (const QString &o : owners)
			assigned |= isAssigned(ownerType, o, kind, name);
		if (on == assigned)
			throw serviceError(on ? "already_assigned" : "not_assigned",
				tr("The %1 '%2' is %3 assigned").arg(kind, name,
					on ? tr("already") : tr("not")));
		XSqlQuery q;
		if (on)
			SQL_PREPARE(q, "INSERT INTO assignments (owner_type, owner, "
				"kind, name) VALUES (?, ?, ?, ?)");
		else
			SQL_PREPARE(q, "DELETE FROM assignments" +
				IndexCheck::avoidIndex() + " WHERE owner_type=? "
				"AND owner=? AND kind=? AND name=?");
		for (const QString &o : on ? QStringList(owner) : owners) {
			q.bindValue(0, ownerType);
			q.bindValue(1, o);
			q.bindValue(2, kind);
			q.bindValue(3, name);
			q.exec();
			throwOnError(q);
		}
		AuditLog::append(ctx, action, kind, name, params);
	});
}

void ProfileStore::assign(const ServiceContext &ctx, pki_x509 *ca,
		const QString &kind, const QString &name)
{
	table(kind);
	setAssigned(ctx, "ca", ca->getSqlItemId().toString(), kind, name, true,
		[&]() {
			if (kind == "policy") {
				policy(name);
				return;
			}
			profile(name);
			signatureFits(show(kind, name).document, ca);
		}, ca);
}

void ProfileStore::unassign(const ServiceContext &ctx, pki_x509 *ca,
		const QString &kind, const QString &name)
{
	table(kind);
	setAssigned(ctx, "ca", ca->getSqlItemId().toString(), kind, name,
			false, nullptr, ca);
}

void ProfileStore::assignToProfile(const ServiceContext &ctx,
		const QString &profile, const QString &policy)
{
	setAssigned(ctx, "profile", profile, "policy", policy, true, [&]() {
		show("profile", profile);
		ProfileStore::policy(policy);
	});
}

static QStringList assignedTo(const QString &ownerType, const QString &owner,
		const QString &kind)
{
	QStringList names;
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT name FROM assignments WHERE owner_type=? "
		"AND owner=? AND kind=? ORDER BY name");
	q.bindValue(0, ownerType);
	q.bindValue(1, owner);
	q.bindValue(2, kind);
	execOrThrow(q);
	while (nextOrThrow(q))
		names << q.value(0).toString();
	return names;
}

QStringList ProfileStore::assigned(const pki_x509 *ca, const QString &kind)
{
	QStringList names;
	for (const QString &owner : caOwners(ca))
		names += assignedTo("ca", owner, kind);
	names.removeDuplicates();
	names.sort();
	return names;
}

void ProfileStore::inherit(const ServiceContext &ctx, const pki_x509 *from,
		pki_x509 *to)
{
	for (const QString &kind : { QString("profile"), QString("policy") }) {
		QStringList has = assigned(to, kind);
		for (const QString &name : assigned(from, kind)) {
			if (has.contains(name))
				continue;
			AuditParams params;
			params.set("name", name);
			params.set("ca_id", to->getSqlItemId().toLongLong());
			/* a profile the new key cannot sign under would only
			 * block its later versions (fitsAssignedCas()); a
			 * policy is a restriction and always goes along */
			if (kind == "profile") {
				try {
					signatureFits(show(kind, name).document,
							to);
				} catch (serviceError &err) {
					AuditLog::append(ctx, kind + ".assign",
						kind, name, params, "failure",
						err.code);
					continue;
				}
			}
			XSqlQuery q;
			SQL_PREPARE(q, "INSERT INTO assignments (owner_type, "
				"owner, kind, name) VALUES ('ca', ?, ?, ?)");
			q.bindValue(0, to->getSqlItemId().toString());
			q.bindValue(1, kind);
			q.bindValue(2, name);
			q.exec();
			throwOnError(q);
			AuditLog::append(ctx, kind + ".assign", kind, name,
					params);
		}
	}
}

QStringList ProfileStore::policyNamesFor(const pki_x509 *ca,
		const QString &profile)
{
	QStringList names;
	if (!ca)
		return names;
	QStringList all = assigned(ca, "policy");
	if (!profile.isEmpty())
		all += assignedTo("profile", profile, "policy");
	all.removeDuplicates();
	for (const QString &name : all)
		if (!show("policy", name).retired)
			names << name;
	return names;
}

QMap<QString, QList<const pki_x509 *> > ProfileStore::assignedCas(
		const QString &kind)
{
	QMap<QString, QList<const pki_x509 *> > cas;
	table(kind);
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT name, owner FROM assignments WHERE "
		"owner_type='ca' AND kind=?");
	q.bindValue(0, kind);
	execOrThrow(q);
	while (nextOrThrow(q)) {
		const pki_x509 *ca = Store.lookupPki<pki_x509>(q.value(1));
		if (!ca)
			continue;
		QList<const pki_x509 *> &list = cas[q.value(0).toString()];
		for (const QString &id : caOwners(ca)) {
			const pki_x509 *c = Store.lookupPki<pki_x509>(id);
			if (c && !list.contains(c))
				list << c;
		}
	}
	for (QList<const pki_x509 *> &list : cas)
		std::sort(list.begin(), list.end(),
			[](const pki_x509 *a, const pki_x509 *b) {
				return a->getSqlItemId().toLongLong() <
					b->getSqlItemId().toLongLong();
			});
	return cas;
}

QMap<QString, QStringList> ProfileStore::policyProfiles()
{
	QMap<QString, QStringList> profiles;
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT name, owner FROM assignments WHERE "
		"owner_type='profile' AND kind='policy' ORDER BY owner");
	execOrThrow(q);
	while (nextOrThrow(q))
		profiles[q.value(0).toString()] << q.value(1).toString();
	return profiles;
}

QStringList ProfileStore::csrProfiles(const pki_x509 *ca)
{
	QStringList names;
	for (const QString &name : assigned(ca, "profile")) {
		Document d = show("profile", name);
		if (!d.retired && d.document["key_source"].toString() == "csr")
			names << name;
	}
	return names;
}

ProfileStore::Issuance ProfileStore::specFor(pki_x509 *ca,
		const QString &profile, pki_x509req *request, pki_key *key,
		const Registration &reg)
{
	if (!ca || !assigned(ca, "profile").contains(profile)) {
		QStringList usable;
		if (ca)
			usable = csrProfiles(ca);
		throw serviceError("profile_not_assigned",
			tr("The profile '%1' is not assigned to the CA '%2', which has: %3")
			.arg(profile, ca ? ca->getIntName() : QString(),
			usable.isEmpty() ? tr("none") : usable.join(", ")));
	}
	Document d = show("profile", profile);
	if (d.retired)
		throw serviceError("profile_not_assigned",
			tr("The profile '%1' is retired").arg(profile));
	Profile p = rules<Profile>(d);
	QStringList unused;
	if (reg.refuseUnused)
		unused = p.unusedValues(reg);
	if (!unused.isEmpty())
		throw serviceError("profile_option_unused",
			tr("The profile '%1' has no use for: %2")
			.arg(profile, unused.join(", ")))
			.with("field", unused.first());
	Issuance i;
	i.spec = p.apply(request, key, reg, ca);
	/* the policies follow in db_x509::newCert() (policyNamesFor()) */
	i.spec.profileVersion = d.version;
	i.deviceWarnings = p.deviceWarnings();
	return i;
}

pki_x509 *ProfileStore::issue(const ServiceContext &ctx, pki_x509 *ca,
		const QString &profile, pki_x509req *request, pki_key *key,
		const Registration &reg, Issuance *info)
{
	AuditParams params;
	params.set("profile", profile);
	if (ca)
		params.set("ca_id", ca->getSqlItemId().toLongLong());
	params.set("name", !reg.name.isEmpty() || !request ? reg.name :
					request->getIntName());
	params.set("subject", (request ? request->getSubject() :
					reg.subject).rfc4514());
	if (!reg.alias.isEmpty()) {
		params.set("protocol", reg.protocol);
		params.set("alias", reg.alias);
		if (reg.id)
			params.set("registration_id", reg.id);
		if (reg.replaces) {
			params.set("predecessor_id",
				reg.replaces->getSqlItemId().toLongLong());
			params.set("predecessor_serial",
				reg.replaces->getSerial().toHex());
		}
	}

	/* newCert() writes its failure entry inside this transaction: kept
	 * and written again after the rollback, unless the transaction of a
	 * caller (the command line) does that with its own capture */
	std::optional<AuditFailureCapture> capture;
	if (!DbTransaction::active())
		capture.emplace();
	/* newCert() threw: that failure has its entry. Any other one, up to
	 * a COMMIT that takes the success entry back, gets it here */
	bool newCertFailed = false;
	auto failed = [&](const QString &code) {
		if (capture)
			capture->replayFailures();
		if (!newCertFailed)
			AuditLog::appendFailure(ctx, "certificate.issue",
				"certificate", QString(), params, code);
	};
	try {
		Issuance i = specFor(ca, profile, request, key, reg);
		params.set("profile_version", i.spec.profileVersion);
		IssuanceChecks::preflight(i.spec, params);
		/* no prompt while the database is locked (BTD-273) */
		KeyUnlock unlock;
		unlock.add(ca->getRefKey());
		Transaction;
		TransThrow();
		i = specFor(ca, profile, request, key, reg);
		newCertFailed = true;
		pki_x509 *cert = Database.model<db_x509>()->newCert(ctx,
							i.spec, &i.notes);
		newCertFailed = false;
		TransCommitThrow();
		if (info)
			*info = i;
		return cert;
	} catch (serviceError &err) {
		failed(err.code);
		throw;
	} catch (...) {
		failed("internal_error");
		throw;
	}
}
