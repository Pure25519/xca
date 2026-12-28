/* vi: set sw=4 ts=4:
 *
 * The integrity of an SQLite database (BTD-372), see index_check.h
 */

#include "index_check.h"
#include "XcaWarningCore.h"
#include "base.h"
#include "database_model.h"
#include "exception.h"
#include "func.h"
#include "issuer_state.h"
#include "sql.h"
#include "test_seams.h"

#include <QHash>
#include <QSqlDatabase>
#include <QSqlError>
#include <QSqlQuery>

namespace
{
struct State
{
	/* "PRAGMA data_version" read before the last clean check */
	qint64 version{};
	IndexCheck::Problem problem{};
};
}

/* table to its state; the empty name is the whole file */
static QHash<QString, State> states;

/* of the last repair(), and whether it is committed */
static IndexCheck::Repaired lastRepaired;
static bool reindexed;
/* what stands in the way of a repair: a trigger of the file, or the data
 * that the repair met */
static QString trigger;
static bool tried;

static const char damaged[] = "database_index_damaged";
static const char unchecked[] = "database_index_unchecked";

static bool isSqlite()
{
	return QSqlDatabase::database().driverName() == "QSQLITE";
}

/* A damaged file says so, any other error means that nobody knows */
static QString codeOf(const QSqlError &e)
{
	switch (e.nativeErrorCode().toInt() & 0xff) {
	case 1:		/* SQLITE_ERROR */
	case 11:	/* SQLITE_CORRUPT */
	case 26:	/* SQLITE_NOTADB */
		return damaged;
	}
	return unchecked;
}

/* The file names indexes and triggers as it likes: no line breaks or escape
 * sequences on stderr, and nothing a message box takes for rich text */
static QString printable(const QString &message)
{
	QString text = message.left(200);
	for (QChar &c : text)
		if (!c.isPrint() || c == '<' || c == '&')
			c = '?';
	return text;
}

/* the error is valid if the database cannot be read */
static qint64 dataVersion(QSqlError *error)
{
	QSqlQuery q(QSqlDatabase::database());
	if (q.exec("PRAGMA data_version") && q.next())
		return q.value(0).toLongLong();
	*error = q.lastError();
	return -1;
}

static void store(const QString &table, qint64 version, const QString &code,
		const QString &message)
{
	states[table] = State{ version,
		IndexCheck::Problem{ table, code, printable(message) } };
}

/* Runs statement to its end: the code and message of what is wrong, else
 * two empty strings. Every row but "ok" is a finding. */
static QPair<QString, QString> run(const QString &statement)
{
	QSqlQuery q(QSqlDatabase::database());
	QStringList rows;
	q.setForwardOnly(true);
	if (q.exec(statement)) {
		while (q.next()) {
			QString row = q.value(0).toString();
			if (row != "ok" && rows.size() < 3)
				rows << row;
		}
	}
	if (q.lastError().isValid())
		return { codeOf(q.lastError()), q.lastError().databaseText() };
	if (rows.isEmpty())
		return {};
	return { damaged, rows.join("; ") };
}

static QPair<QString, QString> checkTable(const QString &table)
{
#ifdef BXC_PKI_TEST_SEAMS
	if (TestSeams::checkFails(table)) {
		QSqlQuery q(QSqlDatabase::database());
		q.exec("ROLLBACK");
		return { unchecked, "disk I/O error" };
	}
#endif
	return run(QString("PRAGMA main.integrity_check(\"%1\")")
			.arg(XSqlQuery::tablePrefix() + table));
}

/* A program table name belongs to a table, and there is no trigger */
static QPair<QString, QString> checkSchema()
{
	QSqlQuery q(QSqlDatabase::database());
	QStringList names;
	for (const QString &t : XSqlQuery::programTables())
		names << (XSqlQuery::tablePrefix() + t).toLower();
	q.setForwardOnly(true);
	QString broken;
	if (q.exec("SELECT lower(type), lower(name), name "
			"FROM main.sqlite_master")) {
		while (q.next()) {
			QString type = q.value(0).toString();
			if (type == "trigger") {
				trigger = q.value(2).toString();
				broken = QString("trigger '%1'").arg(trigger);
			}
			else if (type != "table" &&
				 names.contains(q.value(1).toString()))
				broken = QString("'%1' is no table")
						.arg(q.value(2).toString());
		}
	}
	if (q.lastError().isValid())
		return { codeOf(q.lastError()), q.lastError().databaseText() };
	if (broken.isEmpty())
		return {};
	return { damaged, broken };
}

/* Checks the schema and the tables, those with a known problem excepted.
 * After the first that could not be checked the others are not tried:
 * each one would wait for the busy timeout. */
static void check(const QStringList &tables)
{
	QStringList todo = QStringList(QString()) + tables;
	QSqlError error;
	qint64 version = dataVersion(&error);
	/* the message of the first table that could not be checked */
	QString busy = error.isValid() ? error.databaseText() : QString();

	for (const QString &table : todo) {
		if (!states.value(table).problem.code.isEmpty())
			continue;
		if (!busy.isNull()) {
			store(table, version, unchecked, busy);
			continue;
		}
		QPair<QString, QString> result = table.isEmpty() ?
			checkSchema() : checkTable(table);
		if (result.first == unchecked)
			busy = result.second.isNull() ? QString("") :
							result.second;
		store(table, version, result.first, result.second);
	}
}

/* The tables of the program that the database has */
static QStringList existing(const QStringList &tables)
{
	QSqlQuery q(QSqlDatabase::database());
	QStringList have, list;
	if (q.exec("SELECT lower(name) FROM main.sqlite_master "
			"WHERE lower(type)='table'"))
		while (q.next())
			have << q.value(0).toString();
	/* unreadable: check them all, each one reports it */
	if (q.lastError().isValid())
		return tables;
	for (const QString &t : tables)
		if (have.contains((XSqlQuery::tablePrefix() + t).toLower()))
			list << t;
	return list;
}

void IndexCheck::reset()
{
	states.clear();
	lastRepaired = Repaired();
	reindexed = false;
	trigger.clear();
	tried = false;
}

void IndexCheck::checkAll()
{
	if (isSqlite())
		check(existing(XSqlQuery::programTables()));
}

void IndexCheck::recheck()
{
	QStringList tables;
	for (const Problem &p : problems()) {
		if (!p.table.isEmpty())
			tables << p.table;
		states.remove(p.table);
	}
	check(existing(tables));
}

IndexCheck::Repair IndexCheck::repair()
{
	Repaired todo;
	for (const Problem &p : problems()) {
		/* a trigger or a view is nothing REINDEX removes. A table
		 * that was not checked cannot be checked afterwards either,
		 * and after an I/O error SQLite has ended the transaction: a
		 * REINDEX would be committed at once */
		if ((p.table.isEmpty() && p.code == damaged) ||
		    p.code == unchecked)
			return nothing;
		if (p.code == damaged) {
			todo.tables << p.table;
			todo.findings << p.table + ": " + p.message;
		}
	}
	if (todo.tables.isEmpty())
		return nothing;

	QSqlQuery q(QSqlDatabase::database());
	for (const QString &table : todo.tables) {
		if (!q.exec(QString("REINDEX main.\"%1\"")
				.arg(XSqlQuery::tablePrefix() + table))) {
			int native = q.lastError().nativeErrorCode().toInt()
					& 0xff;
			/* the data, not a full disk or a busy file */
			tried = native == 19 ||	/* SQLITE_CONSTRAINT */
				native == 11 ||	/* SQLITE_CORRUPT */
				/* SQLITE_ERROR: an index of another program */
				native == 1;
			qWarning() << "REINDEX of" << table << "failed:"
				<< q.lastError().databaseText();
			return failed;
		}
	}
	/* all tables: the repair of one can have destroyed another */
	for (const QString &table : existing(XSqlQuery::programTables())) {
		QString code = checkTable(table).first;
		if (!code.isEmpty()) {
			tried = code == damaged;
			qWarning() << "The table" << table
				<< "is damaged after REINDEX";
			return failed;
		}
	}
	/* the pages of the file and the tables of other programs: only this
	 * check sees a page that REINDEX freed. A check that fails says
	 * nothing about them, so it counts, too */
	QPair<QString, QString> file = run("PRAGMA main.integrity_check");
	if (!file.first.isEmpty()) {
		tried = file.first == damaged;
		qWarning() << "The database is damaged after REINDEX:"
			<< file.second;
		return failed;
	}
	lastRepaired = todo;
	return repaired;
}

IndexCheck::Repaired IndexCheck::lastRepair()
{
	return lastRepaired;
}

void IndexCheck::committed()
{
	/* also of tables that were not checked before: repair() has checked
	 * every one */
	for (State &s : states)
		s.problem = Problem();
	reindexed = true;
	tried = false;
}

bool IndexCheck::anyProblem()
{
	for (const State &s : states)
		if (!s.problem.code.isEmpty())
			return true;
	return false;
}

QString IndexCheck::avoidIndex()
{
	return anyProblem() ? noIndex() : QString();
}

QList<IndexCheck::Problem> IndexCheck::problems()
{
	QList<Problem> list;
	/* the whole file first, then in the order of the tables */
	for (const QString &table : QStringList(QString()) +
					XSqlQuery::programTables()) {
		Problem p = states.value(table).problem;
		if (!p.code.isEmpty())
			list << p;
	}
	return list;
}

/* What the user can do about p */
static QString wayOut(const IndexCheck::Problem &p)
{
	if (p.code == unchecked)
		return QObject::tr("Another program held the database: open "
			"it again.");
	if (!trigger.isEmpty())
		return QObject::tr("Remove the trigger with DROP TRIGGER "
			"\"%1\" and open the database again.")
			.arg(printable(trigger).replace("\"", "\"\""));
	if (p.table.isEmpty())
		return QObject::tr("Restore a backup.");
	if (tried)
		return QObject::tr("The repair failed: restore a backup, or "
			"remove the duplicate as the documentation says.");
	QString open = QObject::tr("Open the database with its password, "
		"writable and while no other program uses it, to repair it.");
	if (database_model::refuse_schema_upgrade)
		return QObject::tr("An audit check does not repair.") + " " +
			open;
	return open;
}

static QString finding(const IndexCheck::Problem &p)
{
	if (p.code == unchecked)
		return p.table.isEmpty() ?
			QObject::tr("The database could not be checked (%1)")
				.arg(p.message) :
			QObject::tr("The table %1 of the database could not be "
				"checked (%2)").arg(p.table, p.message);
	return p.table.isEmpty() ?
		QObject::tr("The database is damaged (%1)").arg(p.message) :
		QObject::tr("The table %1 of the database is damaged (%2)")
			.arg(p.table, p.message);
}

static QString describe(const IndexCheck::Problem &p)
{
	return finding(p) + ". " + wayOut(p);
}

void IndexCheck::refuse(const QStringList &tables)
{
	if (!isSqlite())
		return;
	QSqlError error;
	qint64 version = dataVersion(&error);
	if (error.isValid())
		throwSqlError(error, QObject::tr("The database cannot be read"));
	QStringList stale;
	for (const QString &table : tables) {
		if (!states.contains(table) ||
		    states.value(table).version != version)
			stale << table;
	}
	if (!stale.isEmpty()) {
		QHash<QString, State> before = states;
		check(existing(stale));
		/* A deletion holds no lock while its tables are checked:
		 * what was clean and could not be checked now is refused
		 * this time and checked again the next */
		Problem lost{};
		for (const QString &table : QStringList(QString()) + stale) {
			if (!before.value(table).problem.code.isEmpty() ||
			    states.value(table).problem.code != unchecked)
				continue;
			if (lost.code.isEmpty())
				lost = states.value(table).problem;
			if (before.contains(table))
				states[table] = before.value(table);
			else
				states.remove(table);
		}
		if (!lost.code.isEmpty())
			throw serviceError(lost.code, describe(lost));
	}
	for (const QString &table : QStringList(QString()) + tables) {
		Problem p = states.value(table).problem;
		if (!p.code.isEmpty())
			throw serviceError(p.code, describe(p));
	}
}

static void warnUser(const QString &code, const QString &text)
{
	/* the status bar would cut it off */
	if (IS_GUI_APP)
		XCA_WARN(text);
	else
		xcaWarning::codeWarning(code, text);
}

/* What was repaired and what to do about it. Never throws: it is part of an
 * opening that has succeeded */
static QString repairedText()
{
	QString text = QObject::tr("Damaged indexes of the database were "
		"repaired: tables %1.").arg(lastRepaired.tables.join(", "));
	/* a CRL signed while an index hid a revocation lacks it */
	try {
		/* half loaded: the CAs cannot be told */
		if (database_model::load_incomplete)
			text += " " + QObject::tr("The database was not loaded "
				"completely: issue and publish every CRL again.");
		QStringList cas = database_model::load_incomplete ?
			QStringList() : IssuerState::casWithWrongCrl();
		if (!cas.isEmpty())
			text += " " + QObject::tr("Issue and publish the CRL "
				"of these CAs again: %1.").arg(cas.join(", "));
	} catch (errorEx &err) {
		qWarning() << "The CRLs were not compared:" << err.getString();
		text += " " + QObject::tr("The CRLs could not be compared: "
			"issue and publish every CRL again.");
	}
	if (lastRepaired.tables.contains("revocations"))
		text += " " + QObject::tr("Run xca --audit-verify before the "
			"next CRL: a revocation that is lost in the table "
			"leaves no trace after the repair.");
	return text;
}

void IndexCheck::report()
{
	if (reindexed)
		warnUser("database_reindexed", repairedText());
	for (const char *code : { damaged, unchecked }) {
		QStringList lines;
		for (const Problem &p : problems())
			if (p.code == code)
				lines << describe(p);
		if (lines.isEmpty())
			continue;
		warnUser(code, lines.join(" "));
	}
}

QStringList IndexCheck::inspect()
{
	QStringList findings;
	if (QSqlDatabase::database().driverName() != "QSQLITE")
		return findings;
	for (const QString &table : QStringList{ "" } +
			existing(XSqlQuery::programTables())) {
		QPair<QString, QString> result = table.isEmpty() ?
			checkSchema() : checkTable(table);
		if (result.first == unchecked)
			throw serviceError(unchecked, describe(Problem{ table,
				result.first, printable(result.second) }));
		if (!result.first.isEmpty())
			findings << (table.isEmpty() ? QString() : table + ": ") +
				printable(result.second);
	}
	return findings;
}

static QStringList crlTables()
{
	/* settings: of two rows for one key nobody knows which holds, and
	 * the CRL settings say how long a CRL is valid (BTD-355) */
	return { "certs", "x509super", "authority", "revocations",
		"private_keys", "tokens", "settings" };
}

void IndexCheck::gateCrl()
{
	database_model::refuseIncomplete();
	refuse(crlTables());
}

void IndexCheck::gateCertificate()
{
	database_model::refuseIncomplete();
	refuse(crlTables() + QStringList{ "policies", "profiles",
		"issued_profiles", "assignments", "enroll_aliases",
		"enroll_registrations", "enroll_issued" });
}

void IndexCheck::gateDeletion()
{
	refuse(XSqlQuery::programTables());
}
