/* vi: set sw=4 ts=4:
 *
 * Saved queries (BTD-162), see saved_queries.h. Not implemented yet: the
 * red tests of test_service_saved_queries run against this.
 */

#include "saved_queries.h"

namespace SavedQueries {

QJsonObject Query::toJson() const
{
	return QJsonObject();
}

void save(const ServiceContext &, const QString &, const InventoryFilter &)
{
}

void remove(const ServiceContext &, const QString &)
{
}

QList<Query> list()
{
	return QList<Query>();
}

Query get(const QString &)
{
	return Query();
}

}
