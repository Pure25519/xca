/* vi: set sw=4 ts=4:
 *
 * The integrity of an SQLite database (BTD-372). An index or a trigger must
 * not make the program decide on other data than the tables hold: each table
 * of the program passes "PRAGMA integrity_check", its names belong to tables
 * and the file has no trigger. PostgreSQL and MariaDB are not checked.
 */

#ifndef __INDEX_CHECK_H
#define __INDEX_CHECK_H

#include <QList>
#include <QString>
#include <QStringList>

namespace IndexCheck
{
	struct Problem
	{
		/* empty: the whole file, the rule for the schema */
		QString table{};
		/* database_index_damaged, or database_index_unchecked if
		 * another program held the database */
		QString code{};
		QString message{};
	};

	/* Forgets everything: another database is opened */
	void reset();
	/* Checks the schema and every table of the program */
	void checkAll();
	/* What is known to be wrong; it stays until reset() */
	QList<Problem> problems();
	/* Throws serviceError for a problem of one of the tables or of the
	 * whole file. A table that is clean is checked again after a commit
	 * of another program; own commits keep its indexes right. */
	void refuse(const QStringList &tables);
	/* Warns once about problems(), after the opening */
	void report();
}

#endif
