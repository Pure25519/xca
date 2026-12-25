/* vi: set sw=4 ts=4:
 *
 * The filter model of the inventory filters (BTD-162): one canonical
 * filter JSON for REST (query parameters), the bxc-pki list options and
 * saved queries. Every field present must hold; absent fields do not
 * filter (AND of plain fields, no query language).
 *
 *   certificates  expires_before, expires_after (RFC 3339; not_after is
 *                 before / at or after the time), ca (item id of a CA
 *                 certificate; means the issuer, subject name and key,
 *                 so every generation of a renewed CA, see
 *                 IssuerState::ids()), profile (issued under it),
 *                 status (array of valid, expired, revoked, not_yet_valid;
 *                 revoked wins, the others compare with now), key_type
 *                 (array of key type names), key_bits_min, subject (exact,
 *                 canonical RFC 4514), subject_contains (case-insensitive
 *                 part of the RFC 4514 subject), san (exact value of a
 *                 dNSName, iPAddress, rfc822Name or URI)
 *   keys          key_type, key_bits_min, used (a certificate uses it)
 *   requests      key_type, key_bits_min, subject, subject_contains
 *   crls          ca, next_update_before
 *
 * A field that does not apply to the collection, an unknown field or a
 * value of the wrong form is invalid_filter. The caller normalizes subject
 * and san to their canonical text and resolves ca to an item id.
 * Certificates are filtered in SQL over the indexed columns of bxc_schema 6
 * (cert_index.h); the few requests and CRLs also by their loaded objects.
 */

#ifndef __INVENTORY_FILTER_H
#define __INVENTORY_FILTER_H

#include <QJsonObject>
#include <QList>
#include <QMap>
#include <QString>
#include <QStringList>

class InventoryFilter
{
  public:
	QString collection{};
	QJsonObject fields{};

	/* Checks o for collection and returns the canonical filter
	 * (sorted arrays without duplicates); throws invalid_filter */
	static InventoryFilter fromJson(const QString &collection,
					const QJsonObject &o);
	/* The filter of text values, as query parameters and command line
	 * options give them (field name -> text): comma lists for status
	 * and key_type, integers for ca and key_bits_min, true or false for
	 * used; any other text stays text, so that fromJson refuses it with
	 * the same invalid_filter for REST and the CLI */
	static InventoryFilter fromText(const QString &collection,
					const QMap<QString, QString> &values);
	/* The fields a collection accepts, and those of all collections */
	static QStringList fieldsOf(const QString &collection);
	static QStringList allFields();
	QJsonObject toJson() const;

	/* The item ids of the collection that match, ascending, the first
	 * limit after the id after. scope is an SQL condition on items.id
	 * (the CA scope of xca-server), empty for none. now: UTC seconds
	 * since the epoch the status compares with. */
	QList<qint64> page(qint64 after, int limit, const QString &scope,
			   qint64 now) const;
};

#endif
