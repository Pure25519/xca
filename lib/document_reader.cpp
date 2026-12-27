/* vi: set sw=4 ts=4:
 *
 * The checks of a JSON document against its schema, see document_reader.h.
 */

#include "document_reader.h"

#include <QCoreApplication>
#include <QRegularExpression>

static QString tr(const char *text)
{
	return QCoreApplication::translate("DocumentReader", text);
}

serviceError DocumentReader::invalid(const QString &field,
		const QString &why) const
{
	QString t = text.arg(field);
	serviceError err(code, why.isEmpty() ? t : t + ": " + why);
	/* a member "" at the top has no path */
	return field.isEmpty() ? err : err.with("rule", field);
}

QString DocumentReader::member(const QString &where, const QString &name)
{
	return where.isEmpty() ? name : where + "." + name;
}

bool DocumentReader::full(const char *pattern, const QString &text)
{
	return QRegularExpression(QRegularExpression::anchoredPattern(pattern))
		.match(text).hasMatch();
}

QJsonObject DocumentReader::object(const QJsonValue &v, const QString &where,
		const QStringList &known, const QStringList &required,
		int min) const
{
	if (!v.isObject())
		throw invalid(where, tr("it is no JSON object"));
	QJsonObject o = v.toObject();
	for (const QString &key : o.keys())
		if (!known.contains(key))
			throw invalid(member(where, key), tr("it is unknown"));
	for (const QString &key : required)
		if (!o.contains(key))
			throw invalid(member(where, key), tr("it is missing"));
	if (o.size() < min)
		throw invalid(where, tr("it is empty"));
	return o;
}

QJsonArray DocumentReader::array(const QJsonValue &v, const QString &where,
		int min) const
{
	if (!v.isArray())
		throw invalid(where, tr("it is no JSON array"));
	if (v.toArray().size() < min)
		throw invalid(where, tr("it is empty"));
	return v.toArray();
}

QString DocumentReader::string(const QJsonValue &v, const QString &where) const
{
	if (!v.isString() || v.toString().isEmpty())
		throw invalid(where, tr("it is no text"));
	return v.toString();
}

void DocumentReader::boolean(const QJsonObject &o, const QString &where,
		const char *key) const
{
	if (o.contains(key) && !o[key].isBool())
		throw invalid(member(where, key), tr("it is neither true nor false"));
}

int DocumentReader::integer(const QJsonValue &v, const QString &where,
		int min) const
{
	/* toInt() gives the default for a fraction and beyond an int */
	int n = v.toInt(min - 1);
	if (n < min)
		throw invalid(where, tr("it is no whole number from %1 up").arg(min));
	return n;
}

void DocumentReader::oneOf(const QJsonValue &v, const QString &where,
		const QStringList &known) const
{
	if (!v.isString() || !known.contains(v.toString()))
		throw invalid(where, tr("it is none of %1").arg(known.join(", ")));
}

void DocumentReader::words(const QJsonValue &v, const QString &where,
		const QStringList &known, int min, bool entries) const
{
	QStringList seen;
	for (const QJsonValue &w : array(v, where, min)) {
		QString at = entries ? QString("%1[%2]").arg(where)
					.arg(seen.size()) : where;
		oneOf(w, at, known);
		if (seen.contains(w.toString()))
			throw invalid(at, tr("it names %1 twice").arg(w.toString()));
		seen << w.toString();
	}
}
