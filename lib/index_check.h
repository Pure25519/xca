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
	/* A finding or a table that was not checked: nothing rewrites what
	 * the database holds */
	bool anyProblem();
	/* noIndex() while there is a problem, else nothing: what reads or
	 * writes one row of a damaged database reads the table */
	QString avoidIndex();
	/* Under the write lock: checks the tables with a problem again */
	void recheck();

	enum Repair { nothing, failed, repaired };
	/* REINDEX of the damaged tables inside the transaction of the
	 * caller, and a check of everything. After "failed" the caller must
	 * roll back: an index that shares a page with another table destroys
	 * that one. After "repaired" the problems stay known until
	 * committed() */
	Repair repair();
	/* what repair() has repaired */
	struct Repaired
	{
		QStringList tables{};
		QStringList findings{};
	};
	Repaired lastRepair();
	/* The repair of repair() is committed: the database is clean */
	void committed();
	/* Throws serviceError for a problem of one of the tables or of the
	 * whole file. A table that is clean is checked again after a commit
	 * of another program; own commits keep its indexes right. */
	void refuse(const QStringList &tables);
	/* Warns once about problems(), after the opening */
	void report();
	/* For an audit verification: every table and the schema are checked
	 * now, "table: message" per finding. The known problems stay as they
	 * are. Throws serviceError database_index_unchecked if a check
	 * cannot run */
	QStringList inspect();
	/* The gate before a signature (BTD-372), inside its transaction:
	 * database_damaged for a half loaded database, then refuse() for the
	 * tables whose indexes can change what is signed. Not listed tables
	 * only warn */
	void gateCrl();
	void gateCertificate();
	/* The gate before every deletion of an object, a saved query, a
	 * profile or a policy: any problem refuses */
	void gateDeletion();
}

#endif
