/* vi: set sw=4 ts=4:
 *
 * Saved queries (BTD-162), see saved_queries.h.
 */

#include "saved_queries.h"

#include <QDateTime>
#include <QJsonDocument>
#include <QRegularExpression>

#include "audit.h"
#include "exception.h"
#include "index_check.h"
#include "issuer_state.h"
#include "pki_lookup.h"
#include "pki_x509.h"
#include "sql.h"

namespace SavedQueries {

void checkName(const QString &name)
{
	static const QRegularExpression re(QRegularExpression::anchoredPattern(
		"[a-z0-9][a-z0-9._-]{0,63}"));
	if (!re.match(name).hasMatch())
		throw serviceError("invalid_query_name", QObject::tr(
			"'%1' is no query name (1 to 64 of a-z, 0-9, '.', '_', "
			"'-', starting with a letter or digit)").arg(name.left(80)));
}

namespace {

bool exists(const QString &name)
{
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT count(*) FROM saved_queries" + noIndex() +
			" WHERE name = ?");
	q.bindValue(0, name);
	q.exec();
	if (q.lastError().isValid())
		throw serviceError("database_error", q.lastError().text());
	return q.first() && q.value(0).toInt() > 0;
}

const char columns[] = "SELECT name, collection, filter, created, "
	"created_by, ca_issuer FROM saved_queries ";

/* The id of a CA certificate of the issuer; id itself while it is one.
 * SQLite gives the id of a deleted item to a new one. */
qint64 currentCa(qint64 id, const QString &issuer, const QString &name)
{
	pki_x509 *saved = dynamic_cast<pki_x509 *>(Store.find(id));
	if (saved && IssuerState::issuerId(saved) == issuer)
		return id;
	qint64 found = 0;
	for (pki_x509 *c : Store.getAll<pki_x509>()) {
		qint64 item = c->getSqlItemId().toLongLong();
		if (c->isCA() && (!found || item < found) &&
		    IssuerState::issuerId(c) == issuer)
			found = item;
	}
	if (!found)
		throw serviceError("unknown_reference", QObject::tr(
			"The database holds no certificate of the CA of the "
			"saved query '%1' any more").arg(name));
	return found;
}

Query fromRow(const XSqlQuery &q)
{
	Query r;
	r.name = q.value(0).toString();
	QJsonParseError err;
	QJsonDocument d = QJsonDocument::fromJson(q.value(2).toByteArray(), &err);
	if (err.error != QJsonParseError::NoError || !d.isObject())
		throw serviceError("invalid_filter", QObject::tr(
			"The saved query '%1' holds no filter object").arg(r.name));
	/* checked again: a row changed behind the lib's back */
	r.filter = InventoryFilter::fromJson(q.value(1).toString(), d.object());
	if (r.filter.fields.contains("ca"))
		r.filter.fields["ca"] = currentCa(
			r.filter.fields["ca"].toInteger(),
			q.value(5).toString(), r.name);
	r.created = q.value(3).toString();
	r.createdBy = q.value(4).toString();
	return r;
}

/* positioned on the row of name; unknown_query */
XSqlQuery select(const QString &name)
{
	XSqlQuery q;
	SQL_PREPARE(q, QString(columns) + "WHERE name = ?");
	q.bindValue(0, name);
	q.exec();
	if (q.lastError().isValid())
		throw serviceError("database_error", q.lastError().text());
	if (!q.next())
		throw serviceError("unknown_query", QObject::tr(
			"No saved query '%1'").arg(name.left(80)));
	return q;
}

} // namespace

QJsonObject Query::toJson() const
{
	return QJsonObject {
		{ "name", name }, { "collection", filter.collection },
		{ "filter", filter.toJson() }, { "created", created },
		{ "created_by", createdBy },
	};
}

void save(const ServiceContext &ctx, const QString &name,
	  const InventoryFilter &filter)
{
	AuditParams params = AuditParams().set("name", name)
		.set("collection", filter.collection);
	auditedTransaction(ctx, AuditLog::actionQuerySave, "query", name,
			params, []() {}, [&]() {
		checkName(name);
		if (exists(name))
			throw serviceError("query_exists", QObject::tr(
				"A saved query '%1' exists already").arg(name));
		QString issuer;
		if (filter.fields.contains("ca")) {
			pki_x509 *ca = dynamic_cast<pki_x509 *>(
				Store.find(filter.fields["ca"].toInteger()));
			if (!ca)
				throw serviceError("unknown_reference", QObject::tr(
					"No certificate has the id %1 of the "
					"filter ca").arg(filter.fields["ca"]
					.toInteger()));
			issuer = IssuerState::issuerId(ca);
		}
		XSqlQuery q;
		SQL_PREPARE(q, "INSERT INTO saved_queries (name, collection, "
			"filter, created, created_by, ca_issuer) "
			"VALUES (?, ?, ?, ?, ?, ?)");
		q.bindValue(0, name);
		q.bindValue(1, filter.collection);
		q.bindValue(2, QString::fromUtf8(QJsonDocument(filter.toJson())
				.toJson(QJsonDocument::Compact)));
		q.bindValue(3, AuditLog::rfc3339(QDateTime::currentDateTimeUtc()));
		q.bindValue(4, ctx.actor());
		q.bindValue(5, issuer);
		q.exec();
		if (q.lastError().isValid())
			throw serviceError("database_error", q.lastError().text());
		AuditLog::append(ctx, AuditLog::actionQuerySave, "query", name,
				 params);
	});
}

Query remove(const ServiceContext &ctx, const QString &name)
{
	AuditParams params = AuditParams().set("name", name);
	Query old;
	auditedTransaction(ctx, AuditLog::actionQueryDelete, "query", name,
			params, []() {}, [&]() {
		IndexCheck::gateDeletion();
		XSqlQuery q = select(name);
		old.name = name;
		old.filter.collection = q.value(1).toString();
		old.filter.fields = QJsonDocument::fromJson(
				q.value(2).toByteArray()).object();
		old.created = q.value(3).toString();
		old.createdBy = q.value(4).toString();
		q.finish();
		params.set("collection", old.filter.collection);
		SQL_PREPARE(q, "DELETE FROM saved_queries WHERE name = ?");
		q.bindValue(0, name);
		q.exec();
		if (q.lastError().isValid())
			throw serviceError("database_error", q.lastError().text());
		AuditLog::append(ctx, AuditLog::actionQueryDelete, "query", name,
				 params);
	});
	return old;
}

QList<Query> list(QStringList *unreadable)
{
	XSqlQuery q;
	SQL_PREPARE(q, QString(columns) + "ORDER BY name");
	q.exec();
	if (q.lastError().isValid())
		throw serviceError("database_error", q.lastError().text());
	QList<Query> out;
	while (nextOrThrow(q, "saved queries")) {
		try {
			out << fromRow(q);
		} catch (serviceError &e) {
			if (unreadable)
				*unreadable << QString("%1: %2").arg(
					q.value(0).toString(), e.getString());
		}
	}
	return out;
}

Query get(const QString &name)
{
	return fromRow(select(name));
}

QString collectionOf(const QString &name)
{
	return select(name).value(1).toString();
}

}
