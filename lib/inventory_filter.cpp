/* vi: set sw=4 ts=4:
 *
 * The filter model of the inventory filters (BTD-162), see
 * inventory_filter.h. Not implemented yet: the red tests of
 * test_service_inventory_filter run against this.
 */

#include "inventory_filter.h"

InventoryFilter InventoryFilter::fromJson(const QString &collection,
					  const QJsonObject &o)
{
	InventoryFilter f;
	f.collection = collection;
	f.fields = o;
	return f;
}

QStringList InventoryFilter::fieldsOf(const QString &)
{
	return QStringList();
}

QJsonObject InventoryFilter::toJson() const
{
	return fields;
}

QList<qint64> InventoryFilter::page(qint64, int, const QString &, qint64) const
{
	return QList<qint64>();
}
