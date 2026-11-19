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
#include "sql.h"

namespace SavedQueries {

void checkName(const QString &name)
{
	static const QRegularExpression re("^[a-z0-9][a-z0-9._-]{0,63}$");
	if (!re.match(name).hasMatch())
		throw serviceError("invalid_query_name", QObject::tr(
			"'%1' is no query name (1 to 64 of a-z, 0-9, '.', '_', "
			"'-', starting with a letter or digit)").arg(name.left(80)));
}

namespace {

bool exists(const QString &name)
{
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT count(*) FROM saved_queries WHERE name = ?");
	q.bindValue(0, name);
	q.exec();
	if (q.lastError().isValid())
		throw serviceError("database_error", q.lastError().text());
	return q.first() && q.value(0).toInt() > 0;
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
	r.created = q.value(3).toString();
	r.createdBy = q.value(4).toString();
	return r;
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
		XSqlQuery q;
		SQL_PREPARE(q, "INSERT INTO saved_queries (name, collection, "
			"filter, created, created_by) VALUES (?, ?, ?, ?, ?)");
		q.bindValue(0, name);
		q.bindValue(1, filter.collection);
		q.bindValue(2, QString::fromUtf8(QJsonDocument(filter.toJson())
				.toJson(QJsonDocument::Compact)));
		q.bindValue(3, AuditLog::rfc3339(QDateTime::currentDateTimeUtc()));
		q.bindValue(4, ctx.actor());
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
		old = get(name);
		params.set("collection", old.filter.collection);
		XSqlQuery q;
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

QList<Query> list()
{
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT name, collection, filter, created, created_by "
		"FROM saved_queries ORDER BY name");
	q.exec();
	if (q.lastError().isValid())
		throw serviceError("database_error", q.lastError().text());
	QList<Query> out;
	while (q.next())
		out << fromRow(q);
	return out;
}

Query get(const QString &name)
{
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT name, collection, filter, created, created_by "
		"FROM saved_queries WHERE name = ?");
	q.bindValue(0, name);
	q.exec();
	if (q.lastError().isValid())
		throw serviceError("database_error", q.lastError().text());
	if (!q.next())
		throw serviceError("unknown_query", QObject::tr(
			"No saved query '%1'").arg(name.left(80)));
	return fromRow(q);
}

}
