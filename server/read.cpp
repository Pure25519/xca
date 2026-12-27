/* vi: set sw=4 ts=4:
 *
 * The read resources of xca-server (BTD-156), see read.h.
 */

#include "read.h"

#include <memory>

#include <QDateTime>
#include <QJsonArray>
#include <QMap>
#include <QObject>
#include <QSet>
#include <QStringList>

#include "lib/audit.h"
#include "lib/cert_index.h"
#include "lib/database_model.h"
#include "lib/exception.h"
#include "lib/inventory_filter.h"
#include "lib/json_report.h"
#include "lib/pkcs11.h"
#include "lib/pki_base.h"
#include "lib/pki_key.h"
#include "lib/pki_x509.h"
#include "lib/pki_x509req.h"
#include "lib/profile_store.h"
#include "lib/saved_queries.h"
#include "lib/sql.h"

namespace xcaserver {

const char outsideScope[] = "outside_scope";

namespace {

void needDatabase()
{
	if (!Database.isOpen())
		throw serviceError("no_database",
			QObject::tr("No database is open"));
}

/* the item types of a collection of the spec */
QList<enum pki_type> typesOf(const QString &collection)
{
	if (collection == "keys")
		return { asym_key, smartCard };
	if (collection == "requests")
		return { x509_req };
	if (collection == "certificates")
		return { x509 };
	if (collection == "crls")
		return { revocation };
	throw serviceError("invalid_value", QObject::tr("'%1' is no "
		"collection (keys, requests, certificates, crls)")
		.arg(collection));
}

/* A CaScope with the item ids of its CA certificates, looked up once per job */
class Scope
{
  public:
	const bool all;
	const QList<qint64> items;
	/* items as SQL list; only numbers from the database, so they are
	 * safe in a statement */
	QString in{ "NULL" };

	explicit Scope(const CaScope &scope)
		: all(scope.all), items(all ? QList<qint64>() :
						caItems(scope.cas))
	{
		QStringList l;
		for (qint64 item : items)
			l << QString::number(item);
		if (!l.isEmpty())
			in = l.join(',');
	}
	/* The certificates the scope sees, as SELECT of their item ids */
	QString certs() const
	{
		return QString("SELECT c.item FROM certs c JOIN items ci ON "
			"ci.id = c.item WHERE ci.del = 0 AND (c.item IN (%1) "
			"OR c.issuer IN (%1))").arg(in);
	}
};

/* An SQL condition on items.id: the objects of the collection the scope
 * sees (read.h); empty for every CA. For requests only the hash of the
 * public key is compared, inScope() has the last word. */
QString scopeCondition(const QString &collection, const Scope &scope)
{
	if (scope.all)
		return QString();
	QString certs = scope.certs();
	if (collection == "certificates")
		return QString("items.id IN (%1)").arg(certs);
	if (collection == "crls")
		return QString("items.id IN (SELECT item FROM crls WHERE issuer "
			"IN (%1))").arg(scope.in);
	if (collection == "keys")
		return QString("items.id IN (SELECT x.pkey FROM x509super x "
			"WHERE x.item IN (%1))").arg(certs);
	return QString("items.id IN (SELECT r.item FROM x509super r JOIN "
		"requests ON requests.item = r.item WHERE r.key_hash IN "
		"(SELECT x.key_hash FROM x509super x WHERE x.item IN (%1)))")
		.arg(certs);
}

QList<qint64> ids(const QString &sql, const QList<QVariant> &values)
{
	XSqlQuery q;
	SQL_PREPARE(q, sql);
	for (int i = 0; i < values.size(); i++)
		q.bindValue(i, values[i]);
	execOrThrow(q, "read");
	QList<qint64> out;
	while (nextOrThrow(q, "read"))
		out << q.value(0).toLongLong();
	return out;
}

QSet<qint64> idSet(const QString &sql, const QList<QVariant> &values)
{
	QSet<qint64> out;
	for (qint64 id : ids(sql, values))
		out << id;
	return out;
}

/* The certificates of the scope with the public key of the request */
int visibleCerts(const pki_x509req *req, const Scope &scope)
{
	std::unique_ptr<pki_key> key(req->getPubKey());
	if (!key)
		return 0;
	int n = 0;
	/* from the few certificates with the hash, not from the scope */
	for (qint64 id : ids(QString("SELECT x.item FROM x509super x JOIN "
			"certs c ON c.item = x.item JOIN items ci ON ci.id = "
			"c.item WHERE x.key_hash = ? AND ci.del = 0 AND "
			"(c.item IN (%1) OR c.issuer IN (%1))").arg(scope.in),
			{ req->pubHash() })) {
		pki_x509 *cert = Store.lookupPki<pki_x509>(QVariant(id));
		if (cert && cert->compareRefKey(key.get()))
			n++;
	}
	return n;
}

/* Whether the scope sees an object that scopeCondition() selected */
bool inScope(const pki_base *pki, const Scope &scope)
{
	const pki_x509req *req = dynamic_cast<const pki_x509req *>(pki);
	return scope.all || !req || visibleCerts(req, scope) > 0;
}

/* The filter of a list: the fields given, or the saved query of that name.
 * A restricted scope must not learn whether the CA of a saved query is
 * outside or gone: both match nothing (*nothing). */
InventoryFilter filterOf(const QString &collection, const ListFilter &given,
		const Scope &scope, bool *nothing)
{
	InventoryFilter filter;
	filter.collection = collection;
	if (!given.byQuery) {
		if (!given.fields.isEmpty())
			filter = InventoryFilter::fromText(collection,
							given.fields);
	} else {
		try {
			filter = SavedQueries::get(given.query).filter;
		} catch (serviceError &e) {
			if (scope.all || e.code != "unknown_reference")
				throw;
			*nothing = true;
			filter.collection = SavedQueries::collectionOf(
							given.query);
		}
		if (filter.collection != collection)
			throw serviceError("invalid_filter", QObject::tr(
				"The saved query '%1' does not list %2")
				.arg(given.query, collection));
	}
	/* a certificate can be visible although its issuer is not (a CA below
	 * another one): the filter must not name that issuer */
	if (!scope.all && filter.fields.contains("ca") &&
	    !scope.items.contains(filter.fields["ca"].toInteger()))
		*nothing = true;
	return filter;
}

/* The certificates the scope sees that a filter may miss, because their
 * filter columns are not written (filter_index_incomplete of bxc-pki list) */
int missingInIndex(const Scope &scope)
{
	QList<qint64> missing = CertIndex::missingItems();
	if (missing.isEmpty())
		return 0;
	QSet<qint64> seen;
	if (!scope.all)
		seen = idSet(scope.certs(), {});
	int n = 0;
	for (qint64 id : missing)
		/* one that did not load is in no list */
		if ((scope.all || seen.contains(id)) &&
		    Store.lookupPki<pki_base>(QVariant(id)))
			n++;
	return n;
}

/* The document of an object without what lies outside the scope */
QJsonObject scopedDocument(const pki_base *pki, const Scope &scope)
{
	QJsonObject o = JsonReport::object(pki);
	if (scope.all)
		return o;
	QJsonObject issuer = o["issuer_item"].toObject();
	if (!issuer.isEmpty() && ids(QString("SELECT items.id FROM items WHERE "
			"items.id = ? AND %1").arg(scopeCondition(
			"certificates", scope)), { issuer["id"].toVariant() })
			.isEmpty())
		o["issuer_item"] = QJsonValue();
	if (const pki_x509req *req = dynamic_cast<const pki_x509req *>(pki))
		o["certificate_count"] = visibleCerts(req, scope);
	/* "Signed on ... by '<CA>'", in any language and editable: a line of
	 * another CA cannot be told apart, and it outlives the certificate */
	if (dynamic_cast<const pki_x509req *>(pki) ||
	    dynamic_cast<const pki_key *>(pki))
		o["comment"] = QString();
	/* the nextUpdate of a CRL, which only a CA of the scope shows */
	if (o.contains("crl_expiration") &&
	    !scope.items.contains(pki->getSqlItemId().toLongLong()))
		o["crl_expiration"] = QJsonValue();
	/* the requests with a visible key are all visible */
	if (dynamic_cast<const pki_key *>(pki))
		o["use_count"] = int(ids(QString("SELECT x.item FROM x509super x "
			"WHERE x.pkey = ? AND (x.item IN (%1) OR x.item IN "
			"(SELECT item FROM requests))").arg(scope.certs()),
			{ pki->getSqlItemId() }).size());
	return o;
}

/* The CAs (item ids of their certificates) the profiles and policies are
 * bound to: assigned to a CA, assigned to a profile that is bound, or a
 * certificate was issued under it. Read once per job. */
class Bindings
{
	const Scope &scope;
	/* kind -> name -> CAs */
	QMap<QString, QMap<QString, QSet<qint64>>> cas{};

  public:
	explicit Bindings(const Scope &s) : scope(s)
	{
		if (scope.all)
			return;
		XSqlQuery q;
		/* a deleted certificate or issuer: CA 0, bound to no CA of
		 * any scope */
		SQL_PREPARE(q, "SELECT DISTINCT c.issuer, ip.profile, "
			"ip.policy_names FROM issued_profiles ip LEFT JOIN certs c "
			"ON c.item = ip.item");
		execOrThrow(q, "read");
		while (nextOrThrow(q, "read")) {
			qint64 ca = q.value(0).toLongLong();
			cas["profile"][q.value(1).toString()] << ca;
			for (const QString &p :
					q.value(2).toString().split(','))
				cas["policy"][p] << ca;
		}
		QList<QPair<QString, QString>> ofProfiles;
		SQL_PREPARE(q, "SELECT owner_type, owner, kind, name FROM "
			"assignments");
		execOrThrow(q, "read");
		while (nextOrThrow(q, "read")) {
			QString owner = q.value(1).toString();
			QString name = q.value(3).toString();
			if (q.value(0).toString() == "ca")
				cas[q.value(2).toString()][name]
					<< owner.toLongLong();
			else if (q.value(2).toString() == "policy")
				ofProfiles << qMakePair(owner, name);
		}
		for (const auto &p : ofProfiles)
			cas["policy"][p.second] +=
				cas["profile"].value(p.first);
	}
	bool sees(const QString &kind, const QString &name) const
	{
		QSet<qint64> bound = cas.value(kind).value(name);
		if (scope.all || bound.isEmpty())
			return true;
		for (qint64 item : scope.items)
			if (bound.contains(item))
				return true;
		return false;
	}
};

}

QJsonObject listObjectsJob(const QString &collection, const CaScope &cas,
		qint64 after, int limit, const ListFilter &given)
{
	needDatabase();
	typesOf(collection);	/* invalid_value for no collection */
	Scope scope(cas);
	bool nothing = false;
	InventoryFilter filter = filterOf(collection, given, scope, &nothing);
	QString cond = scopeCondition(collection, scope);
	/* nor the profile an issuer outside used for a certificate */
	if (!scope.all && filter.fields.contains("profile"))
		cond += QString(" AND items.id IN (SELECT item FROM certs "
			"WHERE issuer IN (%1))").arg(scope.in);
	qint64 now = QDateTime::currentSecsSinceEpoch();
	QList<pki_base *> items;
	qint64 last = after;
	bool rows = !nothing;
	/* one visible object more than asked: whether a next page exists. Not
	 * a row that inScope() drops, next would tell of it; so fill up from
	 * the next rows */
	while (rows && items.size() <= limit) {
		int wanted = limit + 1 - int(items.size());
		QList<qint64> page = filter.page(last, wanted, cond, now);
		rows = page.size() == wanted;
		for (qint64 id : page) {
			pki_base *pki = Store.lookupPki<pki_base>(QVariant(id));
			if (pki && inScope(pki, scope))
				items << pki;
			last = id;
		}
	}
	bool more = items.size() > limit;
	if (more)
		items.removeLast();
	QJsonObject list = JsonReport::itemList(items);
	list["next"] = more ? QJsonValue(items.last()->getSqlItemId()
					.toLongLong()) : QJsonValue();
	QJsonObject o{ { "list", list } };
	if (collection == "certificates" && !filter.fields.isEmpty() && !nothing)
		o["index_missing"] = missingInIndex(scope);
	return o;
}

QJsonObject listQueriesJob()
{
	needDatabase();
	QStringList unreadable;
	QJsonArray a;
	for (const SavedQueries::Query &q : SavedQueries::list(&unreadable))
		a.append(q.toJson());
	return QJsonObject{ { "list", JsonReport::queryList(a) },
		{ "unreadable", int(unreadable.size()) } };
}

QJsonObject getQueryJob(const QString &name)
{
	needDatabase();
	return JsonReport::savedQuery(SavedQueries::get(name).toJson());
}

QJsonObject createQueryJob(const QString &actor, const QString &name,
		const QString &collection, const QJsonObject &filter)
{
	needDatabase();
	/* first: a bad name is invalid_query_name, as on the CLI */
	SavedQueries::checkName(name);
	SavedQueries::save(ServiceContext(ServiceContext::rest, actor), name,
			InventoryFilter::fromJson(collection, filter));
	return getQueryJob(name);
}

QJsonObject deleteQueryJob(const QString &actor, const QString &name)
{
	needDatabase();
	/* what is no name goes into no audit entry, it can be of any length */
	SavedQueries::checkName(name);
	return JsonReport::savedQuery(SavedQueries::remove(ServiceContext(
		ServiceContext::rest, actor), name).toJson());
}

QJsonObject getObjectJob(const QString &collection, qint64 id,
		const CaScope &cas)
{
	needDatabase();
	Scope scope(cas);
	QList<enum pki_type> types = typesOf(collection);
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT type FROM items WHERE id = ? AND del = 0");
	q.bindValue(0, id);
	execOrThrow(q, "read");
	bool exists = q.next();
	bool ofCollection = exists && types.contains(
			static_cast<enum pki_type>(q.value(0).toInt()));
	/* before the type, so that a restricted identity learns nothing of
	 * an object outside the scope; the scope is read for a missing one
	 * too, else the time would tell */
	serviceError hidden(ofCollection ? outsideScope : "unknown_reference",
		QObject::tr("No object with the id %1").arg(id));
	QString cond = scopeCondition(collection, scope);
	if (!cond.isEmpty() && ids(QString("SELECT items.id FROM (SELECT ? "
			"AS id) items WHERE %1").arg(cond), { id }).isEmpty())
		throw hidden;
	if (!exists)
		throw serviceError("unknown_reference", QObject::tr(
			"No object with the id %1").arg(id));
	if (!ofCollection)
		throw serviceError("wrong_object_type", QObject::tr(
			"The object %1 is not in %2").arg(id).arg(collection));
	pki_base *pki = Store.lookupPki<pki_base>(QVariant(id));
	if (!pki)
		throw serviceError("unknown_reference", QObject::tr(
			"No object with the id %1").arg(id));
	if (!inScope(pki, scope))
		throw hidden;
	return scopedDocument(pki, scope);
}

QJsonObject listDocumentsJob(const QString &kind, const CaScope &cas)
{
	needDatabase();
	Scope scope(cas);
	Bindings bindings(scope);
	QJsonArray docs;
	for (const ProfileStore::Document &d : ProfileStore::list(kind))
		if (bindings.sees(kind, d.name))
			docs.append(d.document);
	return QJsonObject{ { "documents", docs } };
}

QJsonObject getDocumentJob(const QString &kind, const QString &name,
		const CaScope &cas)
{
	needDatabase();
	Scope scope(cas);
	Bindings bindings(scope);
	QString code = "document_not_found";
	for (const ProfileStore::Document &d : ProfileStore::list(kind))
		if (d.name == name) {
			if (bindings.sees(kind, name))
				return d.document;
			code = outsideScope;
		}
	throw serviceError(code, QObject::tr(
		"There is no %1 '%2'").arg(kind, name));
}

QJsonObject indexJob(bool hierarchy, const CaScope &cas)
{
	needDatabase();
	Scope scope(cas);
	if (scope.all)
		return hierarchy ? JsonReport::hierarchy() : JsonReport::index();
	QSet<qint64> visible = idSet(QString("SELECT items.id FROM items WHERE "
		"%1").arg(scopeCondition("certificates", scope)), {});
	try {
		return hierarchy ? JsonReport::hierarchy(&visible) :
				JsonReport::index(&visible);
	} catch (serviceError &err) {
		if (err.code != "database_damaged")
			throw;
		/* the CA and serial of the row may lie outside the scope */
		throw serviceError(err.code, QObject::tr("The table "
			"revocations of the database is damaged. Repair the "
			"database or restore a backup"));
	}
}

QJsonObject tokensJob()
{
	needDatabase();
	QJsonArray slotArray;
	if (pkcs11::libraries.loaded()) {
		pkcs11 p11;
		for (const slotid &slot : pkcs11::getSlotList()) {
			tkInfo ti;
			QJsonObject s{ { "slot", qint64(slot.id) } };
			if (p11.tokenInfo(slot, &ti) == CKR_OK) {
				s["label"] = ti.label().trimmed();
				s["manufacturer"] = ti.manufacturerID().trimmed();
				s["model"] = ti.model().trimmed();
				s["serial"] = ti.serial().trimmed();
				s["initialized"] = ti.tokenInitialized();
			} else {
				/* a slot without a token */
				s["label"] = s["manufacturer"] = s["model"] =
					s["serial"] = QString();
				s["initialized"] = false;
			}
			slotArray.append(s);
		}
	}
	return QJsonObject{ { "slots", slotArray } };
}

QJsonObject verifyAuditJob()
{
	needDatabase();
	try {
		return QJsonObject{ { "report", QString::fromUtf8(
			AuditLog::verify().toJson()) } };
	} catch (errorEx &err) {
		/* the error form of the report, as --audit-verify writes it */
		QVariantMap m{ { "ok", false }, { "error", err.getString() } };
		return QJsonObject{ { "report", QString::fromUtf8(
			AuditLog::canonicalJson(m)) } };
	}
}

QJsonObject exportAuditJob(const QString &actor, qint64 after, qint64 limit,
		QByteArray *lines, const std::atomic<bool> &givenUp)
{
	needDatabase();
	AuditRange r;
	auto failed = [&actor, after](const QString &code) {
		appendEntry(actor, AuditLog::actionExport, "database", QString(),
			QVariantMap{ { "after", after } }, "failure", code);
	};
	try {
		r = AuditLog::exportRange(after, limit);
	} catch (errorEx &err) {
		failed(JsonReport::error(err)["code"].toString());
		throw;
	}
	{
		/* the wait for the write lock counts, too */
		Transaction;
		TransThrow();
		if (givenUp)
			failed("job_timeout");
		else
			appendEntry(actor, AuditLog::actionExport, "database",
				QString(), QVariantMap{ { "after", after },
				{ "first_seq", r.first }, { "last_seq", r.last },
				{ "count", r.count },
				{ "unanchored_entries", r.unanchored } },
				"success", QString());
		TransCommitThrow();
	}
	*lines = r.lines;
	return QJsonObject{ { "unanchored", r.unanchored },
		{ "next", r.more ? QJsonValue(r.last) : QJsonValue() } };
}

}
