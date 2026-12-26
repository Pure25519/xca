/* vi: set sw=4 ts=4:
 *
 * Saved queries of the inventory filters (BTD-162): a name for the
 * canonical filter of a collection (lib/inventory_filter.h), in the table
 * saved_queries of bxc_schema 6, shared by REST and the command line.
 * Saving and deleting are audited (query.save, query.delete; object type
 * query, params name and collection); a refused call writes its failure
 * entry. A saved query is global: the CA scope of whoever runs it applies
 * when it runs, so it never widens what a role sees.
 *
 * Names: 1 to 64 of a-z, 0-9, '.', '_', '-', starting with a letter or
 * digit (invalid_query_name). A name that exists is query_exists, one that
 * does not is unknown_query. The filter is checked again when it is read,
 * so a row changed behind the lib's back is invalid_filter, not a wrong
 * list; it can still be deleted.
 *
 * The ca of a filter means the issuer (BTD-342), so its identity is saved
 * too: when the CA certificate it was saved with is gone, the query reads
 * back with another generation; without any it is unknown_reference.
 */

#ifndef __SAVED_QUERIES_H
#define __SAVED_QUERIES_H

#include <QJsonObject>
#include <QList>
#include <QString>
#include <QStringList>

#include "inventory_filter.h"

class ServiceContext;

namespace SavedQueries {

struct Query
{
	QString name{};
	InventoryFilter filter{};
	QString created{};      // RFC 3339, UTC
	QString createdBy{};    // the actor of the save
	/* name, collection, filter, created, created_by */
	QJsonObject toJson() const;
};

/* invalid_query_name for a name that does not fit */
void checkName(const QString &name);
void save(const ServiceContext &ctx, const QString &name,
	  const InventoryFilter &filter);
/* returns the deleted query, its filter as stored and not checked */
Query remove(const ServiceContext &ctx, const QString &name);
/* by name; "name: reason" of each that get() refuses in *unreadable */
QList<Query> list(QStringList *unreadable = nullptr);
Query get(const QString &name);
/* the collection of the query, also of one get() refuses; unknown_query */
QString collectionOf(const QString &name);

}

#endif
