/* vi: set sw=4 ts=4:
 *
 * The checks of a JSON document against its schema (BTD-347 for policies,
 * BTD-374 for profiles): the same members and values, so that no misspelled
 * member or value is taken for a rule that is off. The JSON types of
 * QJsonValue convert silently (toObject() of an array is an empty object,
 * toInt() of a text is 0), so every value is read through one of these; each
 * names the member it refuses, e.g. names.dns.deny[0].value, in the text and
 * as "rule".
 */

#ifndef __DOCUMENT_READER_H
#define __DOCUMENT_READER_H

#include <QJsonArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>

#include "exception.h"

class DocumentReader
{
	QString code, text;

  public:
	/* code and text of the errors, %1 in text is the member */
	DocumentReader(const QString &c, const QString &t)
		: code(c), text(t) { }

	serviceError invalid(const QString &field,
			const QString &why = QString()) const;

	static QString member(const QString &where, const QString &name);
	/* the pattern matches the whole text, no final line feed left out */
	static bool full(const char *pattern, const QString &text);

	/* An object of the known members, the required ones included, with
	 * at least min */
	QJsonObject object(const QJsonValue &v, const QString &where,
			const QStringList &known,
			const QStringList &required = {}, int min = 1) const;
	QJsonArray array(const QJsonValue &v, const QString &where,
			int min) const;
	/* not empty */
	QString string(const QJsonValue &v, const QString &where) const;
	/* true or false, if the member is there */
	void boolean(const QJsonObject &o, const QString &where,
			const char *key) const;
	/* a whole number from min that fits an int */
	int integer(const QJsonValue &v, const QString &where, int min) const;
	void oneOf(const QJsonValue &v, const QString &where,
			const QStringList &known) const;
	/* A list without repetition of known words, at least min; the error
	 * names the list, or with entries the entry */
	void words(const QJsonValue &v, const QString &where,
			const QStringList &known, int min = 1,
			bool entries = false) const;
};

#endif
