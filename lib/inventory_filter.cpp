/* vi: set sw=4 ts=4:
 *
 * The filter model of the inventory filters (BTD-162), see
 * inventory_filter.h.
 */

#include "inventory_filter.h"

#include <QDateTime>
#include <QJsonArray>
#include <QMap>
#include <QRegularExpression>
#include <QVariant>

#include <openssl/x509.h>

#include "audit.h"
#include "cert_index.h"
#include "dn_text.h"
#include "exception.h"
#include "issuer_state.h"
#include "pki_crl.h"
#include "pki_key.h"
#include "pki_lookup.h"
#include "pki_x509.h"
#include "pki_x509req.h"
#include "sql.h"
#include "x509name.h"

namespace {

enum Kind { Time, Id, Text, Names, Bits, Bool, Status };

const QMap<QString, Kind> &kinds()
{
	static const QMap<QString, Kind> k {
		{ "expires_before", Time }, { "expires_after", Time },
		{ "next_update_before", Time }, { "ca", Id },
		{ "profile", Text }, { "subject", Text },
		{ "subject_contains", Text }, { "san", Text },
		{ "key_type", Names }, { "status", Status },
		{ "key_bits_min", Bits }, { "used", Bool },
	};
	return k;
}

const QStringList statuses { "expired", "not_yet_valid", "revoked", "valid" };

[[noreturn]] void bad(const QString &why)
{
	throw serviceError("invalid_filter", why);
}

/* The last second of 9999: RFC 3339 has no later time, and a certificate
 * without an expiry ends there (99991231235959Z) */
const qint64 lastSecond = Q_INT64_C(253402300799);
/* The longest text of a filter */
const int maxText = 4096;

/* RFC 3339 date-time with a zone (Z or an offset) in UTC seconds. Validity
 * has whole seconds: a fraction rounds up, so that "before" and "at or
 * after" the time stay exact. */
qint64 rfc3339(const QString &field, const QJsonValue &v)
{
	static const QRegularExpression form(QRegularExpression::anchoredPattern(
		"(\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2})(\\.\\d+)?"
		"(Z|[+-]\\d{2}:\\d{2})"));
	static const QRegularExpression nonZero("[1-9]");
	QRegularExpressionMatch m = form.match(v.toString().toUpper());
	QDateTime t = QDateTime::fromString(m.captured(1) + m.captured(3),
					    Qt::ISODate);
	qint64 s = t.toSecsSinceEpoch() +
		(m.captured(2).contains(nonZero) ? 1 : 0);
	if (!v.isString() || !m.hasMatch() || !t.isValid() ||
	    t.toUTC().date().year() < 1)
		bad(QObject::tr("%1 must be an RFC 3339 date-time with a zone, "
			"not '%2'").arg(field, v.toVariant().toString().left(80)));
	return qMin(s, lastSecond);
}

QString rfc3339(qint64 seconds)
{
	return AuditLog::rfc3339(QDateTime::fromSecsSinceEpoch(seconds));
}

/* The LIKE pattern of a literal text, ESCAPE '!': a backslash would
 * escape the closing quote on MariaDB */
QString enc(QString s)
{
	return s.replace("!", "!!").replace("%", "!%").replace("_", "!_");
}

/* subject in the canonical form of searchText(), so that any spelling of
 * the same DN matches (AC1) */
QString canonicalSubject(const QString &text)
{
	QString dn;
	try {
		dn = dntext::parseSearchDn(text, "subject").searchText();
	} catch (serviceError &e) {
		bad(e.getString());
	}
	return dn;
}

/* san in the form cert_san stores: an IP address by RFC 5952, a DNS name
 * in lower case; anything else as written, certificates of other PKIs
 * hold more than the checks for new names allow */
QString canonicalSan(const QString &san)
{
	const QString text = CertIndex::withoutNul(san);
	auto ok = [&](QString (*check)(const QString &, const QString &)) {
		try {
			check(text, "san");
			return true;
		} catch (serviceError &) {
			return false;
		}
	};
	if (ok(dntext::checkIp))
		return dntext::canonicalIp(text, "san");
	return ok(dntext::checkDns) ? text.toLower() : text;
}

/* The names a key type can have (keyType of schemas/list.schema.json):
 * those of XCA, those OpenSSL gives the types XCA does not know, and
 * unknown for a key OpenSSL cannot read */
const QStringList &keyTypes()
{
	static const QStringList names = []() {
		QStringList l;
		for (const keytype &t : keytype::types())
			l << t.name;
		return l << "RSA-PSS" << "X25519" << "X448" << "ML-KEM-512"
			<< "ML-KEM-768" << "ML-KEM-1024" << "DH" << "DHX"
			<< "SM2" << "unknown";
	}();
	return names;
}

QList<enum pki_type> typesOf(const QString &collection)
{
	if (collection == "keys")
		return { asym_key, smartCard };
	if (collection == "requests")
		return { x509_req };
	if (collection == "certificates")
		return { x509 };
	return { revocation };
}

QString typeList(const QString &collection)
{
	QStringList t;
	for (enum pki_type type : typesOf(collection))
		t << QString::number(int(type));
	return t.join(',');
}

QString placeholders(int n)
{
	QStringList p;
	for (int i = 0; i < n; i++)
		p << "?";
	return p.join(", ");
}

QString idList(const QList<qint64> &ids)
{
	QStringList l;
	for (qint64 id : ids)
		l << QString::number(id);
	return l.join(", ");
}

/* The item ids of every generation of the CA id (BTD-342); an id that is
 * no CA certificate stays alone */
QString generationsOf(const QJsonValue &ca)
{
	qint64 id = ca.toInteger();
	QList<qint64> ids;
	for (const QVariant &v : IssuerState::ids(
				Store.lookupPki<pki_x509>(QVariant(id))))
		ids << v.toLongLong();
	return idList(ids.isEmpty() ? QList<qint64>{ id } : ids);
}

/* SQL conditions on items.id with their values */
class Sql
{
  public:
	QStringList where{};
	QList<QVariant> values{};

	void add(const QString &cond, const QList<QVariant> &v = {})
	{
		where << cond;
		values << v;
	}
};

QList<QVariant> variants(const QJsonArray &a)
{
	QList<QVariant> v;
	for (const QJsonValue &x : a)
		v << x.toString();
	return v;
}

void certificateSql(const QJsonObject &f, qint64 now, Sql &s)
{
	QStringList c;
	QList<QVariant> v;
	auto cond = [&](const QString &sql, const QList<QVariant> &vals = {}) {
		c << sql;
		v << vals;
	};
	if (f.contains("expires_before"))
		cond("x.not_after < ?", { rfc3339("expires_before",
						f["expires_before"]) });
	if (f.contains("expires_after"))
		cond("x.not_after >= ?", { rfc3339("expires_after",
						f["expires_after"]) });
	if (f.contains("ca"))
		cond(QString("c.issuer IN (%1)").arg(generationsOf(f["ca"])));
	if (f.contains("profile"))
		cond("c.item IN (SELECT item FROM issued_profiles WHERE "
			"profile = ?)", { f["profile"].toString() });
	if (f.contains("key_type")) {
		QJsonArray t = f["key_type"].toArray();
		cond(QString("x.key_type IN (%1)").arg(placeholders(t.size())),
			variants(t));
	}
	if (f.contains("key_bits_min"))
		cond("x.key_bits >= ?", { f["key_bits_min"].toInt() });
	if (f.contains("subject")) {
		QString subject = f["subject"].toString();
		cond("x.subject_hash = ? AND x.subject = ?",
			{ CertIndex::hash(subject), subject });
	}
	if (f.contains("subject_contains"))
		cond("x.subject_lower LIKE ? ESCAPE '!'", { "%" +
			enc(f["subject_contains"].toString().toLower()) + "%" });
	if (f.contains("san")) {
		QString san = f["san"].toString();
		/* DNS names are stored in lower case */
		QString dns = san.toLower();
		cond("c.item IN (SELECT item FROM cert_san WHERE (value_hash = ? "
			"AND value = ?) OR (value_hash = ? AND value = ? AND "
			"type = 'dns'))", { CertIndex::hash(san), san,
			CertIndex::hash(dns), dns });
	}
	if (f.contains("status")) {
		/* a reader does not complete the generations of an issuer */
		QList<qint64> elsewhere = IssuerState::revokedElsewhere();
		const QString revoked = QString("(EXISTS (SELECT 1 FROM "
			"%2 r WHERE r.caId = c.issuer AND "
			"r.serial = c.serial)%1)").arg(elsewhere.isEmpty() ?
			QString() : QString(" OR c.item IN (%1)")
				.arg(idList(elsewhere)),
			IssuerState::searchableTable());
		QStringList any;
		QList<QVariant> av;
		for (const QJsonValue &st : f["status"].toArray()) {
			QString name = st.toString();
			if (name == "revoked") {
				any << revoked;
			} else if (name == "expired") {
				any << QString("(NOT %1 AND x.not_after < ?)").arg(revoked);
				av << now;
			} else if (name == "not_yet_valid") {
				any << QString("(NOT %1 AND x.not_before > ?)").arg(revoked);
				av << now;
			} else {
				any << QString("(NOT %1 AND x.not_before <= ? AND "
					"x.not_after >= ?)").arg(revoked);
				av << now << now;
			}
		}
		cond("(" + any.join(" OR ") + ")", av);
	}
	if (c.isEmpty())
		return;
	/* LEFT: a certificate without its row still has an issuer, a profile
	 * and a revocation; the columns of the row match nothing */
	s.add(QString("items.id IN (SELECT c.item FROM certs c LEFT JOIN cert_index x "
		"ON x.item = c.item WHERE %1)").arg(c.join(" AND ")), v);
}

void keySql(const QJsonObject &f, Sql &s)
{
	if (f.contains("key_type")) {
		QJsonArray t = f["key_type"].toArray();
		s.add(QString("items.id IN (SELECT item FROM public_keys WHERE "
			"type IN (%1) OR type IS NULL OR type = '')")
			.arg(placeholders(t.size())), variants(t));
	}
	if (f.contains("key_bits_min"))
		s.add("items.id IN (SELECT item FROM public_keys WHERE len >= ?)",
			{ f["key_bits_min"].toInt() });
	if (f.contains("used"))
		s.add(QString("%1 EXISTS (SELECT 1 FROM x509super u JOIN certs uc "
			"ON uc.item = u.item JOIN items ui ON ui.id = u.item "
			"WHERE ui.del = 0 AND u.pkey = items.id)")
			.arg(f["used"].toBool() ? "" : "NOT"));
}

/* The fields the SQL cannot see, on the loaded object */
bool matchesObject(const QString &collection, const QJsonObject &f,
		   qint64 id)
{
	if (collection == "keys") {
		/* public_keys.type is empty for a type XCA had no name for
		 * when it stored the key */
		pki_key *key = dynamic_cast<pki_key *>(Store.find(id));
		return key && f["key_type"].toArray().contains(
				QJsonValue(CertIndex::keyType(key->getEvpKey())));
	}
	if (collection == "requests") {
		pki_x509req *req = Store.lookupPki<pki_x509req>(QVariant(id));
		if (!req)
			return false;
		const EVP_PKEY *pkey = X509_REQ_get0_pubkey(req->getReq());
		if (f.contains("key_type") && (!pkey || !f["key_type"].toArray()
				.contains(QJsonValue(CertIndex::keyType(pkey)))))
			return false;
		if (f.contains("key_bits_min") && (!pkey ||
				EVP_PKEY_get_bits(pkey) < f["key_bits_min"].toInt()))
			return false;
		QString subject = req->getSubject().searchText();
		if (f.contains("subject") && subject != f["subject"].toString())
			return false;
		if (f.contains("subject_contains") && !subject.toLower().contains(
				f["subject_contains"].toString().toLower()))
			return false;
		return true;
	}
	if (collection == "crls" && f.contains("next_update_before")) {
		pki_crl *crl = Store.lookupPki<pki_crl>(QVariant(id));
		/* without a nextUpdate a CRL is never due */
		std::optional<qint64> next = crl ? CertIndex::seconds(
			X509_CRL_get0_nextUpdate(crl->getCrl())) : std::nullopt;
		return next && *next < rfc3339("next_update_before",
					f["next_update_before"]);
	}
	return true;
}

} // namespace

QStringList InventoryFilter::fieldsOf(const QString &collection)
{
	static const QMap<QString, QStringList> fields {
		{ "certificates", { "ca", "expires_after", "expires_before",
			"key_bits_min", "key_type", "profile", "san", "status",
			"subject", "subject_contains" } },
		{ "keys", { "key_bits_min", "key_type", "used" } },
		{ "requests", { "key_bits_min", "key_type", "subject",
			"subject_contains" } },
		{ "crls", { "ca", "next_update_before" } },
	};
	return fields.value(collection);
}

InventoryFilter InventoryFilter::fromJson(const QString &collection,
					  const QJsonObject &o)
{
	QStringList allowed = fieldsOf(collection);
	if (allowed.isEmpty())
		bad(QObject::tr("'%1' is no collection with filters (keys, "
			"requests, certificates, crls)").arg(collection));
	InventoryFilter f;
	f.collection = collection;
	for (auto it = o.begin(); it != o.end(); ++it) {
		const QString &field = it.key();
		const QJsonValue &v = it.value();
		if (!allowed.contains(field))
			bad(QObject::tr("'%1' is no filter of %2 (%3)").arg(field,
				collection, allowed.join(", ")));
		switch (kinds()[field]) {
		case Time:
			f.fields[field] = rfc3339(rfc3339(field, v));
			break;
		case Id:
			if (!v.isDouble() || v.toDouble() != double(v.toInteger())
					|| v.toInteger() < 1)
				bad(QObject::tr("%1 must be the item id of a CA "
					"certificate").arg(field));
			f.fields[field] = v.toInteger();
			break;
		case Text:
			if (!v.isString() || v.toString().isEmpty())
				bad(QObject::tr("%1 must be a non-empty text")
					.arg(field));
			if (v.toString().size() > maxText)
				bad(QObject::tr("%1 is longer than %2 characters")
					.arg(field).arg(maxText));
			if (field == "subject")
				f.fields[field] = canonicalSubject(v.toString());
			else if (field == "san")
				f.fields[field] = canonicalSan(v.toString());
			else
				f.fields[field] = CertIndex::withoutNul(v.toString());
			/* escapes make it longer; a saved query has to read
			 * it again */
			if (f.fields[field].toString().size() > maxText)
				bad(QObject::tr("%1 is longer than %2 characters")
					.arg(field).arg(maxText));
			break;
		case Bits:
			if (!v.isDouble() || v.toDouble() != double(v.toInt()) ||
					v.toInt() < 1)
				bad(QObject::tr("%1 must be a positive integer")
					.arg(field));
			f.fields[field] = v.toInt();
			break;
		case Bool:
			if (!v.isBool())
				bad(QObject::tr("%1 must be true or false").arg(field));
			f.fields[field] = v;
			break;
		case Names:
		case Status: {
			if (!v.isArray() || v.toArray().isEmpty())
				bad(QObject::tr("%1 must be a non-empty list")
					.arg(field));
			const QStringList &known = kinds()[field] == Status ?
					statuses : keyTypes();
			QStringList names;
			for (const QJsonValue &x : v.toArray()) {
				/* key types in any case, as --key takes them */
				qsizetype i = known.indexOf(x.toString(), 0,
					kinds()[field] == Status ?
					Qt::CaseSensitive : Qt::CaseInsensitive);
				if (!x.isString() || i < 0)
					bad(QObject::tr("%1: '%2' is not one of %3")
						.arg(field, x.toVariant().toString()
						.left(80), known.join(", ")));
				const QString &n = known[i];
				if (!names.contains(n))
					names << n;
			}
			names.sort();
			f.fields[field] = QJsonArray::fromStringList(names);
			break;
		}
		}
	}
	return f;
}

QStringList InventoryFilter::allFields()
{
	return kinds().keys();
}

InventoryFilter InventoryFilter::fromText(const QString &collection,
					  const QMap<QString, QString> &values)
{
	QJsonObject o;
	for (auto it = values.begin(); it != values.end(); ++it) {
		const QString &v = it.value();
		bool isInt = false;
		qlonglong n = v.toLongLong(&isInt);
		switch (kinds().value(it.key(), Text)) {
		case Names:
		case Status:
			o[it.key()] = QJsonArray::fromStringList(v.split(','));
			break;
		case Id:
		case Bits:
			o[it.key()] = isInt ? QJsonValue(n) : QJsonValue(v);
			break;
		case Bool:
			o[it.key()] = v == "true" ? QJsonValue(true) :
				v == "false" ? QJsonValue(false) : QJsonValue(v);
			break;
		default:
			o[it.key()] = v;
		}
	}
	return fromJson(collection, o);
}

QJsonObject InventoryFilter::toJson() const
{
	return fields;
}

QList<qint64> InventoryFilter::page(qint64 after, int limit,
				    const QString &scope, qint64 now) const
{
	if (limit < 1)
		return {};
	Sql s;
	if (collection == "certificates")
		certificateSql(fields, now, s);
	else if (collection == "keys")
		keySql(fields, s);
	else if (collection == "crls" && fields.contains("ca"))
		s.add(QString("items.id IN (SELECT item FROM crls WHERE "
			"issuer IN (%1))").arg(generationsOf(fields["ca"])));
	if (!scope.isEmpty())
		s.add(scope);
	bool inMemory = collection == "requests" ||
		(collection == "keys" && fields.contains("key_type")) ||
		(collection == "crls" && fields.contains("next_update_before"));

	QList<qint64> out;
	qint64 cursor = after;
	for (;;) {
		XSqlQuery q;
		SQL_PREPARE(q, QString("SELECT items.id FROM items WHERE "
			"items.del = 0 AND items.type IN (%1) AND items.id > ? %2 "
			"ORDER BY items.id LIMIT ?").arg(typeList(collection),
			s.where.isEmpty() ? QString() : "AND " + s.where.join(" AND ")));
		int i = 0;
		q.bindValue(i++, cursor);
		for (const QVariant &v : s.values)
			q.bindValue(i++, v);
		int chunk = inMemory ? qMax(limit, 100) : limit;
		q.bindValue(i++, chunk);
		if (!q.exec())
			throw serviceError("database_error", q.lastError().text());
		int rows = 0;
		while (nextOrThrow(q, "list")) {
			rows++;
			cursor = q.value(0).toLongLong();
			if (inMemory && !matchesObject(collection, fields, cursor))
				continue;
			out << cursor;
			if (out.size() == limit)
				return out;
		}
		if (rows < chunk)
			return out;
	}
}
