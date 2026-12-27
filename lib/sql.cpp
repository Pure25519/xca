/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2017 Christian Hohnstaedt.
 *
 * All rights reserved.
 */

#include <QString>
#include <QRegularExpression>
#include <QDebug>
#include "base.h"
#include "index_check.h"
#include "sql.h"
#include "test_seams.h"
#include "settings.h"
#include "XcaWarningCore.h"
#include "exception.h"

int DbTransaction::mutex;
int DbTransaction::error;
bool DbTransaction::hasTransaction;
QString DbTransaction::firstRollback;
QSqlError DbTransaction::failure;
QList<quint64> DbTransaction::items;
QList<std::function<void()> > DbTransaction::undoActions;
QList<std::function<void()> > DbTransaction::commitActions;

quint64 DbTransaction::DatabaseStamp;

static QString location(const char *file, int line)
{
	return QString("%1(%2)").arg(file + QString(file).lastIndexOf("/") +1)
			.arg(line);
}

void DbTransaction::debug(const char *func, const char *file, int line)
{
	qDebug() << QString("%1 Transaction: %2 Level %3, E:%4 ")
			.arg(location(file, line))
			.arg(func).arg(mutex).arg(error);
}

DbTransaction::~DbTransaction()
{
	if (has_begun)
		rollback("Destructor", 0);
}

static bool noSuchTable(const QSqlDatabase &db, const QSqlError &e)
{
	QString native = e.nativeErrorCode();
	return db.driverName() == "QPSQL" ? native == "42P01" :
		native == "1146";      /* ER_NO_SUCH_TABLE */
}

/* The BEGIN of the outermost transaction (BTD-274). Qt's transaction()
 * is a deferred BEGIN on SQLite, so a write transaction sends BEGIN
 * IMMEDIATE itself; the commit and rollback of Qt end it. On a database
 * file that cannot be written SQLite refuses BEGIN IMMEDIATE with
 * SQLITE_READONLY: there is no lock to wait for, the deferred BEGIN lets
 * the reads run and the first write fails typed (read_only_database), as
 * before. On the other drivers a no-op update locks the settings row; an
 * empty database has none yet, there the transaction that creates the
 * tables runs without (BTD-346). */
static bool beginOutermost(QSqlDatabase &db, bool read, QSqlError *e)
{
	if (db.driverName() != "QSQLITE") {
		if (!db.transaction()) {
			*e = db.lastError();
			return false;
		}
		XSqlQuery q;
		if (read) {
			/* PostgreSQL shows each statement the latest commits
			 * otherwise (READ COMMITTED); it takes the level only
			 * before the first query of the transaction */
			if (db.driverName() != "QPSQL" || q.exec("SET TRANSACTION "
					"ISOLATION LEVEL REPEATABLE READ"))
				return true;
			*e = q.lastError();
			q.finish();
			db.rollback();
			return false;
		}
		/* not prepared: Qt prepares on the PostgreSQL server, and after
		 * a failed PREPARE exec() reports only that there is none */
		if (q.exec("UPDATE settings SET value=value WHERE key_='schema'"))
			return true;
		*e = q.lastError();
		q.finish();
		db.rollback();
		if (!noSuchTable(db, *e))
			return false;
		/* PostgreSQL takes nothing more in the failed transaction */
		if (db.transaction())
			return true;
		*e = db.lastError();
		return false;
	}
	QSqlQuery q(db);
	if (q.exec(read ? "BEGIN" : "BEGIN IMMEDIATE"))
		return true;
	/* SQLITE_READONLY */
	if (!read && q.lastError().nativeErrorCode() == "8" && q.exec("BEGIN"))
		return true;
	*e = q.lastError();
	return false;
}

bool DbTransaction::begin(const char *file, int line)
{
	mutex++;
	has_begun = true;
	beginFile = file;
	beginLine = line;
	debug("Begin", file, line);
	if (mutex > 1 || !hasTransaction)
		return true;

	failure = QSqlError();
	QSqlDatabase db = QSqlDatabase::database();
	QSqlError e;
	bool ret = beginOutermost(db, kind == read, &e);
	if (!ret) {
		failure = e;
		/* TransThrow() throws it typed, no message box first */
		qWarning() << "BEGIN failed:" << failure.databaseText();
		/* Not begun: the level as before, and the destructor ends
		 * no transaction this object did not start (BTD-172) */
		mutex--;
		has_begun = false;
	}
	return ret;
}

/* The stamp tells other processes which items changed */
QSqlError DbTransaction::setStamps()
{
	mutex++;
	XSqlQuery q;
	/* a damaged i_items_stamp must not keep the database from opening
	 * (BTD-372) */
	SQL_PREPARE(q, "SELECT MAX(stamp) +1 from items" +
			IndexCheck::avoidIndex());
	q.exec();
	/* no row: a database without the table items yet */
	QSqlError e;
	if (q.first()) {
		DatabaseStamp = q.value(0).toULongLong();

		SQL_PREPARE(q, "UPDATE items" + IndexCheck::avoidIndex() +
				" SET stamp=? WHERE stamp=0");
		q.bindValue(0, DatabaseStamp);
		q.exec();
		e = q.lastError();

		SQL_PREPARE(q, "UPDATE items" + IndexCheck::avoidIndex() +
				" SET stamp=? WHERE id=?");
		q.bindValue(0, DatabaseStamp);
		foreach(quint64 id, DbTransaction::items) {
			if (e.isValid())
				break;
			q.bindValue(1, id);
			q.exec();
			e = q.lastError();
		}
	}
	mutex--;
	return e;
}

bool DbTransaction::finish(bool commit, const char *file, int line)
{
	const char *oper = commit ? "Commit" : "Rollback";

	if (!has_begun)
		return true;
	if (mutex > 0)
		mutex--;
	else
		qCritical() << "Unbalanced DB Transaction in " << oper;
	debug(oper, file, line);
	has_begun = false;
	if (mutex > 0)
		return true;

	QSqlDatabase db = QSqlDatabase::database();
	if (error) {
		error = 0;
		items.clear();
		bool ret = hasTransaction ? db.rollback() : true;
		commitActions.clear();
		runActions(undoActions, true);
		if (!commit)
			return ret;
		/* An inner transaction rolled back, so everything did: the
		 * commit failed. Before BTD-142 the caller got the result
		 * of the rollback, true, and reported success. */
		qWarning() << "Commit at" << location(file, line)
			<< "rolled back after the rollback at" << firstRollback;
		return false;
	}
	/* a read transaction changed nothing, and SQLite refuses it the write
	 * lock at once, without the busy timeout, while another process has
	 * it (BTD-346) */
	QSqlError stampError;
	if (kind != read)
		stampError = setStamps();
	items.clear();

	/* nothing can have changed in a read-only database */
	if (sqlErrorCode(db.driverName(), stampError.nativeErrorCode()) ==
			"read_only_database")
		stampError = QSqlError();
	/* the stamp tells other processes about the change: without it the
	 * transaction fails like a failed COMMIT (BTD-350) */
	bool ret = !stampError.isValid() &&
			(hasTransaction ? db.commit() : true);
	if (!ret) {
		failure = stampError.isValid() ? stampError : db.lastError();
		/* TransCommitThrow() throws it typed */
		qWarning() << "COMMIT failed:" << failure.databaseText();
		/* SQLite keeps the transaction open after a failed COMMIT
		 * (busy, deferred constraint): every later write would end
		 * up in it and be lost on close (BTD-114) */
		db.rollback();
		commitActions.clear();
		runActions(undoActions, true);
		return false;
	}
	undoActions.clear();
	runActions(commitActions, false);
	return true;
}

void DbTransaction::runActions(QList<std::function<void()> > &list,
			bool lastFirst)
{
	/* an action may start a transaction of its own and register more */
	QList<std::function<void()> > run;
	run.swap(list);
	for (qsizetype i = 0; i < run.size(); i++) {
		try {
			run[lastFirst ? run.size() - 1 - i : i]();
		} catch (...) {
			/* may run while an exception unwinds the stack */
			qCritical() << "DbTransaction: a memory action threw";
		}
	}
}

void DbTransaction::onRollback(std::function<void()> undo)
{
	if (mutex > 0)
		undoActions << undo;
}

void DbTransaction::afterCommit(std::function<void()> action)
{
	if (mutex > 0)
		commitActions << action;
	else
		action();
}

bool DbTransaction::commit(const char *file, int line)
{
#ifdef BXC_PKI_TEST_SEAMS
	if (has_begun && mutex > 1 && TestSeams::nestedCommitRollsBack()) {
		rollback(file, line);
		return true;
	}
#endif
	return finish(true, file, line);
}

bool DbTransaction::rollback(const char *file, int line)
{
	/* A stray rollback after the commit must not fail the next
	 * transaction (BTD-142) */
	if (!has_begun)
		return true;
	/* The first rollback names the cause of a failed outer commit; the
	 * destructor names where its transaction began */
	if (!error++)
		firstRollback = line ? location(file, line) :
			location(beginFile, beginLine) + " (left without commit)";
	return finish(false, file, line);
}

bool DbTransaction::done(QSqlError e, const char *file, int line)
{
	return e.isValid() ? rollback(file, line) : commit(file, line);
}

QString sqlErrorCode(const QString &driver, const QString &native)
{
	static const QString readOnly("read_only_database"),
		full("disk_full"), other("database_error");
	if (driver == "QSQLITE") {
		/* primary result codes; an extended code keeps them in its
		 * low byte, e.g. SQLITE_READONLY_DBMOVED (file removed) */
		switch (native.toInt() & 0xff) {
		case 8: return readOnly;        /* SQLITE_READONLY */
		case 13: return full;           /* SQLITE_FULL */
		}
		return other;
	}
	if (driver == "QPSQL") {
		if (native == "25006")          /* read_only_sql_transaction */
			return readOnly;
		if (native == "53100")          /* disk_full */
			return full;
		return other;
	}
	if (driver == "QMYSQL" || driver == "QMARIADB") {
		switch (native.toInt()) {
		case 1036:      /* ER_OPEN_AS_READONLY */
		case 1290:      /* ER_OPTION_PREVENTS_STATEMENT (read_only) */
		case 1792:      /* ER_CANT_EXECUTE_IN_READ_ONLY_TRANSACTION */
			return readOnly;
		case 1021:      /* ER_DISK_FULL */
		case 1114:      /* ER_RECORD_FILE_FULL */
			return full;
		}
	}
	return other;
}

void throwSqlError(const QSqlError &e, const QString &what)
{
	QString code = sqlErrorCode(QSqlDatabase::database(
			QSqlDatabase::defaultConnection, false).driverName(),
			e.nativeErrorCode());
	qDebug() << "SQL error:" << code << what << e.text();
	/* The reason of the database only: a driver text may carry the
	 * statement and its bound values, which may be a tls-auth key or
	 * an encrypted private key (review of xca#68); XSqlQuery logs them
	 * instead (BTD-189) */
	QString reason = e.databaseText().trimmed();
	throw serviceError(code, reason.isEmpty() ? what :
				QString("%1: %2").arg(what, reason));
}

QSqlError storeSettingsRow(const QString &key, const QString &value)
{
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT 1 FROM settings" + noIndex() + " WHERE key_=?");
	q.bindValue(0, key);
	bool stored = q.exec() && q.next();
	if (q.lastError().isValid())
		return q.lastError();
	SQL_PREPARE(q, stored ?
		"UPDATE settings" + noIndex() + " SET value=? WHERE key_=?" :
		QString("INSERT INTO settings (value, key_) VALUES (?, ?)"));
	q.bindValue(0, value);
	q.bindValue(1, key);
	q.exec();
	return q.lastError();
}

QString noIndex()
{
	return QSqlDatabase::database().driverName() == "QSQLITE" ?
			" NOT INDEXED" : "";
}

void execOrThrow(XSqlQuery &q, const QString &what)
{
	if (!q.exec())
		throwSqlError(q.lastError(), what.isEmpty() ?
				QObject::tr("Database error") : what);
}

bool nextOrThrow(XSqlQuery &q, const QString &what)
{
	if (q.next())
		return true;
	QSqlError e = q.lastError();
	if (e.isValid())
		throwSqlError(e, what.isEmpty() ?
				QObject::tr("Database error") : what);
	return false;
}

QString XSqlQuery::table_prefix;

bool XSqlQuery::hasSettings()
{
	QSqlDatabase db = QSqlDatabase::database();
	if (db.driverName() != "QSQLITE")
		return db.tables().contains(table_prefix + "settings");
	QSqlQuery q(db);
	/* SQLite takes names without regard to case (BTD-372) */
	if (!q.prepare("SELECT 1 FROM sqlite_master WHERE lower(type)='table' "
			"AND lower(name)=lower(?)"))
		throwSqlError(q.lastError(),
			QObject::tr("The database cannot be read"));
	q.addBindValue(table_prefix + "settings");
	if (!q.exec())
		throwSqlError(q.lastError(),
			QObject::tr("The database cannot be read"));
	return q.next();
}

int XSqlQuery::schemaVersion()
{
	qDebug() << "table_prefix:" << table_prefix;;
	return hasSettings() ? Settings["schema"] : 0;
}

const QStringList &XSqlQuery::programTables()
{
	static const QStringList tables {
		"items" , "crls" , "private_keys" , "public_keys" ,
		"tokens" , "token_mechanism" , "templates" , "certs" ,
		"authority" , "revocations" , "requests" , "x509super" ,
		"settings" , "takeys", "audit_log", "audit_keys",
		"profiles", "policies", "assignments", "issued_profiles",
		"renewals", "cert_index", "cert_san", "saved_queries",
		"enroll_aliases", "enroll_registrations", "enroll_issued",
		"enroll_keys",
	};
	return tables;
}

QString XSqlQuery::rewriteQuery(QString _q)
{
	static const QStringList tables = programTables() + QStringList {
		"view_public_keys" , "view_certs" , "view_requests" ,
		"view_crls" , "view_templates" , "view_private",
	};

	lastq = query = _q;
	if (table_prefix.isEmpty())
		return query;

	QString m = tables.join("|") + "|i_" + tables.join("|i_");
	m = QString("\\b(%1)").arg(m);
	query = query.replace(QRegularExpression(m), table_prefix + "\\1");

	return query;
}

QString XSqlQuery::query_details()
{
	QString lq = lastq;
#if (QT_VERSION >= QT_VERSION_CHECK(6, 0, 0))
	QVariantList list = boundValues();
#else
	QVariantList list = boundValues().values();
#endif
	QStringList sl;

	if (query != lastq) {
		lq = QString("%1 (PREFIX[%2]: %3)").arg(lastq)
				.arg(table_prefix).arg(query);
	}
	for (int i = 0; i < list.size(); ++i)
		sl << list.at(i).toString();
	if (sl.size())
		lq += QString("[%1]").arg(sl.join(", "));
	return QString("%1:%2 (%3)").arg(file).arg(line).arg(lq);
}

QSqlError XSqlQuery::lastError()
{
	QSqlError e = QSqlQuery::lastError();
	/* The statement, its bound values and the source location are for
	 * the debug log only: the text of the error reaches service errors,
	 * the CLI, REST and message boxes (BTD-189) */
	if (e.isValid())
		qDebug() << "SQL error:" << e.text() << "-" << query_details();
	return e;
}

XSqlQuery::XSqlQuery() : QSqlQuery()
{
}

XSqlQuery::XSqlQuery(QString q) : QSqlQuery()
{
	exec(q);
}

bool XSqlQuery::exec(QString q)
{
	q = rewriteQuery(q);
	file = ""; line = 0;
	return QSqlQuery::exec(q);
}

bool XSqlQuery::exec()
{
	QString res;
	setForwardOnly(true);
	bool r = QSqlQuery::exec();
	if (isSelect()) {
		res = QString("Rows selected: %1").arg(size());
	} else {
		res = QString("Rows affected: %1").arg(numRowsAffected());
		if (!DbTransaction::active()) {
			 qCritical("########## MISSING Transaction in %s(%d)",
				file, line);
		}
	}
	qDebug() << QString("QUERY: %1 - %2").arg(query_details()).arg(res);
	return r;
}

bool XSqlQuery::prepare(QString q)
{
	q = rewriteQuery(q);
	setForwardOnly(true);
	return QSqlQuery::prepare(q);
}

void XSqlQuery::location(const char *f, int l)
{
	file = f + QString(f).lastIndexOf("/") +1;
	line = l;
}
