/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2020 Christian Hohnstaedt.
 *
 * All rights reserved.
 */

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QTemporaryFile>
#include <QDebug>

#include "XcaWarningCore.h"
#include "PwDialogCore.h"

#include "exception.h"
#include "database_model.h"
#include "database_lock.h"
#include "pki_temp.h"
#include "pki_x509req.h"
#include "pki_evp.h"
#include "pki_scard.h"
#include "pki_multi.h"
#include "pki_pkcs12.h"
#include "entropy.h"
#include "db_base.h"
#include "sql.h"
#include "func.h"
#include "settings.h"
#include "entropy.h"
#include "pass_info.h"

#include "db_key.h"
#include "db_x509.h"
#include "db_crl.h"
#include "db_x509req.h"
#include "db_temp.h"
#include "audit.h"
#include "cert_index.h"
#include "crl_policy.h"
#include "index_check.h"
#include "staged_file.h"
#include "test_seams.h"

#ifdef Q_OS_WIN
#include <io.h>
#else
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

xca_db Database;

bool database_model::refuse_schema_upgrade = false;
bool database_model::create_remote_tables = false;
bool database_model::token_libraries = true;
bool database_model::open_without_password = false;
bool database_model::read_only = false;
bool database_model::load_incomplete = false;

/* of the first failed load, until reportLoadFailure() has shown it */
static QString unreportedLoadFailure;
/* the first damaged revocation row of this opening */
static QString damagedRevocationRow;
static bool damagedRevocationShown;

void database_model::damagedRevocation(const QString &caId,
		const QString &serial)
{
	if (damagedRevocationRow.isEmpty())
	{
		/* both are whatever the file holds: no line breaks or escape
		 * sequences on stderr */
		QString row = tr("CA '%1', serial '%2'")
				.arg(caId.left(40), serial.left(40));
		for (QChar &c : row)
			/* '<' and '&': the message box would take the text
			 * for rich text */
			if (!c.isPrint() || c == '<' || c == '&')
				c = '?';
		damagedRevocationRow = row;
	}
}

void database_model::loadFailed(const QString &reason)
{
	qWarning() << "Items could not be loaded:" << reason;
	if (!load_incomplete)
		unreportedLoadFailure = reason;
	load_incomplete = true;
}

void database_model::reportLoadFailure()
{
	QString reason;
	reason.swap(unreportedLoadFailure);
	if (!damagedRevocationRow.isEmpty() && !damagedRevocationShown) {
		damagedRevocationShown = true;
		QString text = tr(
			"A row of the table revocations cannot be read (%1). A "
			"certificate that this row revokes may be shown as not "
			"revoked. Until the database is repaired no CRL is "
			"created and no certificate is renewed with the same "
			"key.").arg(damagedRevocationRow);
		/* the status bar would cut it off */
		if (IS_GUI_APP)
			XCA_WARN(text);
		else
			xcaWarning::codeWarning("database_damaged", text);
	}
	if (load_incomplete && !reason.isEmpty())
		XCA_WARN(tr("Items of the database could not be loaded: %1\n"
			"Nothing is signed until the database is opened "
			"again. Repair the database or restore a backup.")
			.arg(reason));
}

void database_model::refuseIncomplete()
{
	if (load_incomplete)
		throw serviceError("database_damaged", tr(
			"Items of the database could not be loaded: nothing "
			"is signed. Repair the database or restore a backup"));
}

/* Whether this connection may write (BTD-214). SQLite takes the write
 * lock with BEGIN IMMEDIATE, which a read-only file still grants, so a
 * write that touches no row follows; both are rolled back, nothing
 * changes. A lock that another process holds (SQLITE_BUSY after the busy
 * timeout) is no reason to call the database read-only. PostgreSQL and
 * MariaDB report their read-only mode (not tested before BTD-79). */
static bool probeReadOnly()
{
	QSqlDatabase db = QSqlDatabase::database();
	QString driver = db.driverName();
	QSqlQuery q(db);

	if (driver == "QSQLITE") {
		if (!q.exec("BEGIN IMMEDIATE"))
			return sqlErrorCode(driver,
				q.lastError().nativeErrorCode()) ==
				"read_only_database";
		bool writable = q.exec("DELETE FROM settings WHERE 0");
		QString native = q.lastError().nativeErrorCode();
		q.exec("ROLLBACK");
		return !writable &&
			sqlErrorCode(driver, native) == "read_only_database";
	}
	if (driver == "QPSQL")
		return q.exec("SHOW transaction_read_only") && q.next() &&
			q.value(0).toString() == "on";
	if (driver == "QMYSQL" || driver == "QMARIADB")
		return q.exec("SELECT @@global.read_only") && q.next() &&
			q.value(0).toInt() != 0;
	return false;
}

const QString &database_model::detect_provider()
{
	// Since we may access the database via ODBC, we need to ask
	// the backend engine directly.
	static const QList<QStringList> db_probes {
		{ "SELECT sqlite_version()", "3", "SQLITE" },
		{ "SELECT version()", "postgresql", "POSTGRES" },
		{ "SELECT @@version", "mysql", "MARIADB" },
		{ "SELECT @@version", "mariadb", "MARIADB" },
		/* over ODBC; the version of MySQL is a mere "8.4.7" */
		{ "SELECT @@version_comment", "mysql", "MARIADB" },
		{ "SELECT @@version", "microsoft", "MICROSOFT" },
	};
	if (db_provider.isEmpty()) {
		QSqlDatabase db = QSqlDatabase::database();
		if (!db.isOpen())
			return db_provider;

		if (db.driverName() == "QMYSQL" || db.driverName() == "QMARIADB") {
			db_provider = "MARIADB";
			return db_provider;
		}
		db_provider = "UNKNOWN";
		XSqlQuery q;
		foreach(QStringList probe, db_probes) {
			qDebug() << probe[0];
			if (q.exec(probe[0]) && !q.lastError().isValid() && q.next()) {
				QString id = q.value(0).toString().simplified();
				qDebug() << probe[1] << id;
				if (id.contains(probe[1], Qt::CaseInsensitive)) {
					db_provider = probe[2];
					break;
				}
			}
		}
	}
	qDebug() << "db_provider:" << db_provider;
	return db_provider;
}

static unsigned bxcSchemaVersion()
{
	XSqlQuery q;

	SQL_PREPARE(q, "SELECT value FROM settings" + noIndex() +
			" WHERE key_='bxc_schema'");
	execOrThrow(q);
	return nextOrThrow(q) ? q.value(0).toUInt() : 0;
}

/* The data of an open file on the disk; the reason if that fails */
static QString syncFile(QFile &file)
{
#ifdef Q_OS_WIN
	if (::_commit(file.handle()) == 0)
		return QString();
#else
	if (::fsync(file.handle()) == 0)
		return QString();
#endif
	return QString::fromLocal8Bit(strerror(errno));
}

#ifndef Q_OS_WIN
/* The copy holds the keys: for the users of the database and nobody else
 * (BTD-346). Without its group, or with an ACL that says who they are, for
 * the owner of the copy only. Nothing here stops the migration. */
static void shareCopy(QFile &source, QFile &file, const QString &name)
{
	struct stat db, st;
	if (::fstat(source.handle(), &db) != 0 ||
	    ::fstat(file.handle(), &st) != 0)
		return;
	bool group = st.st_gid == db.st_gid;
	if ((!group || st.st_uid != db.st_uid) &&
	    !StagedFile::faultAt(StagedFile::owner_check, name))
		group = ::fchown(file.handle(), db.st_uid, db.st_gid) == 0 ||
			::fchown(file.handle(), uid_t(-1), db.st_gid) == 0 ||
			group;
	mode_t mode = db.st_mode & 0777;
	if (!group || DatabaseLock::hasAcl(source.fileName()))
		mode = (mode & 0700) | 0600;
	if (StagedFile::faultAt(StagedFile::recheck, name) ||
	    ::fchmod(file.handle(), mode) != 0)
		qWarning().noquote() << "The copy" << name
			<< "of the database stays readable for its owner only";
}

/* The new name on the disk, best effort: some file systems refuse it */
static void syncDirectoryOf(const QString &name)
{
	int fd = ::open(QFile::encodeName(QFileInfo(name).absolutePath())
			.constData(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0)
		return;
	(void)::fsync(fd);
	::close(fd);
}
#endif

/* A copy of the SQLite file before its schema is migrated, next to it
 * as <file>.bak-<UTC time> (BTD-70): no migration without the copy, which
 * is on the disk before the first change of the database. Returns its
 * name; the caller removes it if the migration is not committed.
 * Remote databases are migrated as before.
 * It runs under the write lock of the migration. source is the open
 * database file and belongs to the caller, who closes it only after the
 * transaction: POSIX drops all locks of the process on a file as soon as
 * any descriptor of that file is closed, also those of SQLite, and then
 * another process writes in the middle of the migration (BTD-346). For
 * the same reason nothing else may open and close the file until then. */
QString database_model::backupBeforeMigration(QFile &source)
{
	if (isRemoteDB(dbName))
		return QString();
	QString copy = QString("%1.bak-%2").arg(dbName).arg(
		QDateTime::currentDateTimeUtc().toString("yyyyMMddTHHmmss"));
	/* readable for the owner only until it is complete and has its name;
	 * rename() refuses an existing file */
	QTemporaryFile file(dbName + ".XXXXXX.tmp");
	auto failed = [&](const QString &reason) {
		throw errorEx(tr("No copy of the database '%1' could be written "
			"to '%2' before its schema upgrade; it was not "
			"upgraded: %3").arg(dbName, copy, reason));
	};
	if (!source.open(QIODevice::ReadOnly))
		failed(source.errorString());
	if (!file.open())
		failed(file.errorString());
	while (!source.atEnd()) {
		QByteArray part = source.read(1 << 20);
		if (part.isEmpty())
			failed(source.errorString());
		if (file.write(part) != part.size())
			failed(file.errorString());
	}
	if (!file.flush())
		failed(file.errorString());
	if (file.size() != source.size())
		failed(tr("it is incomplete"));
#ifdef Q_OS_WIN
	(void)file.setPermissions(source.permissions());
#else
	shareCopy(source, file, copy);
#endif
	QString reason = StagedFile::faultAt(StagedFile::sync, copy) ?
		QString("EIO") : syncFile(file);
	if (!reason.isEmpty())
		failed(reason);
	if (!file.rename(copy))
		failed(file.errorString());
	file.setAutoRemove(false);
#ifndef Q_OS_WIN
	syncDirectoryOf(copy);
#endif
	qInfo().noquote() << "Database copied to" << copy
		<< "before the schema upgrade";
	return copy;
}

static bool schemaUpgradeNeeded();

QSqlError database_model::initSqlDB()
{
#define MAX_SCHEMAS 8
/* The initial SQL creation data creates a version "7"
 * database. Then an update to Version 8 by creating "takeys"
 * is executed.
 */
#define INITIAL_SCHEMA_VERSION "7"
/* Migrations of the bxc-pki fork, counted in settings 'bxc_schema' */
#define BXC_MAX_SCHEMAS 6

	QStringList schemas[MAX_SCHEMAS];
	QStringList bxc_schemas[BXC_MAX_SCHEMAS];

#include "database_schema.cpp"

	XSqlQuery q;
	QSqlDatabase db = QSqlDatabase::database();
	QStringList tables;
	unsigned int i;

	if (!db.isOpen())
		return QSqlError();

	QString b64_blob = "TEXT";
	if (detect_provider() == "MARIADB")
		b64_blob = "LONGTEXT";

	/* before the transaction, so closed after it: backupBeforeMigration() */
	QFile source(dbName);
	/* The copy of a migration that was rolled back: the database is as
	 * it was, and a server that is started again and again would fill
	 * the disk with copies (BTD-346) */
	struct UnusedCopy {
		QString name{};
		~UnusedCopy()
		{
			if (!name.isEmpty())
				QFile::remove(name);
		}
	} copy;
	Transaction;
	/* Another process keeps the write lock: no reason to refuse a
	 * database that needs no migration */
	if (!TransBegin())
		return schemaUpgradeNeeded() ? DbTransaction::lastFailure() :
			QSqlError();
	/* The settings were read before this process had the write lock;
	 * another one may have migrated them since (BTD-346) */
	Settings.clear();

	bool existing = XSqlQuery::schemaVersion() > 0;
	bool auditCreated = false;
	bool older = existing && (XSqlQuery::schemaVersion() < MAX_SCHEMAS ||
			 bxcSchemaVersion() < BXC_MAX_SCHEMAS);
	bool reindexed = false;

	/* An older database: an audit check does not migrate what it
	 * checks; any other open keeps a copy of the old file (BTD-70) */
	if (older) {
		if (refuse_schema_upgrade) {
			TransRollback();
			throw serviceError("schema_upgrade_required", tr(
				"The database has an older schema (upstream %1, "
				"bxc-pki %2); an audit check does not upgrade it. "
				"Open it once with a writing command or the GUI.")
				.arg(XSqlQuery::schemaVersion())
				.arg(bxcSchemaVersion()));
		}
		copy.name = backupBeforeMigration(source);
#ifdef BXC_PKI_TEST_SEAMS
		if (TestSeams::duringMigration)
			TestSeams::duringMigration();
#endif
	}

	/* The indexes of the tables with a problem are built anew, before
	 * anything is read through them or migrated (BTD-372). Checked again
	 * under the write lock: clean tables count as checked, the objects
	 * are loaded later */
	if (existing && !IndexCheck::problems().isEmpty()) {
		IndexCheck::recheck();
		IndexCheck::Repair repair = IndexCheck::nothing;
		if (ServiceContext::processPasswordVerified && !read_only &&
		    !refuse_schema_upgrade)
			repair = IndexCheck::repair();
		reindexed = repair == IndexCheck::repaired;
		if (!reindexed && !IndexCheck::problems().isEmpty()) {
			/* an older one is not upgraded */
			if (older)
				IndexCheck::refuse(XSqlQuery::programTables());
			/* a current one opens with what it has, and nothing
			 * is committed: after an I/O error there is no
			 * transaction to commit */
			TransRollback();
			return QSqlError();
		}
	}

	/* an audit check writes nothing: the commit would stamp the rows
	 * that have no stamp (BTD-372). An older schema is refused above */
	if (existing && refuse_schema_upgrade) {
		TransRollback();
		return QSqlError();
	}

	for (;;) {
		i = XSqlQuery::schemaVersion();
		if (i >= ARRAY_SIZE(schemas))
			break;
		foreach(QString sql, schemas[i]) {
			sql.replace("_B64_BLOB_", b64_blob);
			qDebug("EXEC[%d]: '%s'", i, CCHAR(sql));
			if (!q.exec(sql) || q.lastError().isValid()) {
				TransRollback();
				return q.lastError();
			}
		}
		/* a step that does not raise the version read back would be
		 * run again for ever: the check below refuses (BTD-372) */
		if (static_cast<unsigned>(XSqlQuery::schemaVersion()) <= i)
			break;
	}

	if (i < MAX_SCHEMAS)
		throw errorEx(QObject::tr("Failed to update the database schema to the current version"));

	for (;;) {
		i = bxcSchemaVersion();
		if (i >= ARRAY_SIZE(bxc_schemas))
			break;
		foreach(QString sql, bxc_schemas[i]) {
			sql.replace("_B64_BLOB_", b64_blob);
			/* MySQL knows no IF NOT EXISTS for an index, MariaDB does:
			 * for both, one that a stopped run left behind is fine */
			bool index = detect_provider() == "MARIADB" &&
				sql.startsWith("CREATE INDEX IF NOT EXISTS ");
			if (index)
				sql.remove("IF NOT EXISTS ");
			qDebug("EXEC[bxc %d]: '%s'", i, CCHAR(sql));
			if (!q.exec(sql) || q.lastError().isValid()) {
				if (index && q.lastError().nativeErrorCode() ==
						"1061")    /* ER_DUP_KEYNAME */
					continue;
				TransRollback();
				return q.lastError();
			}
		}
		if (i == 0)
			auditCreated = true;
		/* as above: the step writes the row through the index, the
		 * version is read from the table */
		if (bxcSchemaVersion() <= i)
			break;
	}

	if (i < BXC_MAX_SCHEMAS)
		throw errorEx(QObject::tr("Failed to update the database schema to the current version"));

	/* A database that existed before the audit log: record its
	 * revocations, so that rows added later without an entry show */
	if (auditCreated && existing)
		AuditLog::writeBaseline();
	/* a current database opens without the repair if it cannot be
	 * stored, with its findings */
	if (reindexed) {
		IndexCheck::Repaired done = IndexCheck::lastRepair();
		try {
			AuditLog::append(ServiceContext::localUser(
					ServiceContext::processChannel),
				AuditLog::actionReindex, "database", QString(),
				AuditParams()
					.set("tables", done.tables.join(","))
					.set("findings",
						done.findings.join("; "))
					.set("count",
						(qint64)done.tables.size()));
		} catch (errorEx &err) {
			if (older)
				throw;
			qWarning() << "Repair not stored:" << err.getString();
			TransRollback();
			return QSqlError();
		}
	}

	if (!TransCommit())
		return reindexed && !older ? QSqlError() :
			QSqlError(DbTransaction::lastFailure().databaseText(),
			QObject::tr("Failed to commit the database schema "
			"update"), QSqlError::TransactionError);
	copy.name.clear();
	if (reindexed)
		IndexCheck::committed();
	return QSqlError();
}

/* An existing database below the current upstream or fork schema: opening
 * it writes the migration (and the audit baseline) */
static bool schemaUpgradeNeeded()
{
	return XSqlQuery::schemaVersion() < MAX_SCHEMAS ||
		bxcSchemaVersion() < BXC_MAX_SCHEMAS;
}

bool database_model::checkForOldDbFormat(const QString &dbfile) const
{
	// 0x ca db 19 69
	static const unsigned char magic[] = { 0xca, 0xdb, 0x19, 0x69 };
	char head[4];

	XFile file(dbfile);
	if (!file.exists())
		return 0;
	if (!file.open(QIODevice::ReadOnly))
		return 0;
	return file.read(head, sizeof head) == (qint64)sizeof head &&
		!memcmp(head, magic, sizeof head);
}

/* Until BTD-52 PBE-SHA1-3DES was the compiled PKCS#12 default, and the
 * Options dialog stored it on every OK: in an existing database it is no
 * choice. Once per database, after the unlock, it becomes AES-256-CBC
 * with an audit entry, and the user is told that legacy can be chosen
 * again. pkcs12_keep_legacy is a choice: the user confirmed the legacy
 * algorithm in the warning, so it stays. A new database only gets the
 * marker, so that a legacy algorithm chosen later is kept.
 * Algorithm, audit entry and marker are one transaction: a failure
 * leaves the database and memory as they were, the open goes on and
 * the next one tries again. */
static void migratePkcs12Default(bool existing)
{
	if (Settings["pkcs12_migrated"])
		return;
	bool migrate = false;
	QString algo = encAlgo::getBuiltinDefault().name();
	try {
		Transaction;
		if (!TransBegin())
			return;
		/* as they are under the write lock: another process may
		 * have been quicker (BTD-346) */
		Settings.clear();
		if (Settings["pkcs12_migrated"]) {
			TransRollback();
			return;
		}
		QString old = Settings["pkcs12_enc_algo"];
		migrate = existing && !Settings["pkcs12_keep_legacy"] &&
			encAlgo(old).getEncAlgoNid() ==
				NID_pbe_WithSHA1And3_Key_TripleDES_CBC;
		if (migrate) {
			Settings["pkcs12_enc_algo"] = algo;
			AuditLog::append(ServiceContext::localUser(
					ServiceContext::processChannel),
				AuditLog::actionSettingsMigrate, "database",
				QString(), AuditParams()
					.set("old_pkcs12_algorithm", old)
					.set("pkcs12_algorithm", algo));
		}
		Settings["pkcs12_migrated"] = true;
		if (!TransCommit()) {
			qWarning() << "PKCS#12 default migration rolled back";
			return;
		}
	} catch (errorEx &err) {
		qWarning() << "PKCS#12 default migration failed:"
			<< err.getString();
		return;
	}
	if (!migrate)
		return;
	QString msg = QObject::tr("The PKCS#12 export algorithm of this "
		"database was the old default PBE-SHA1-3DES and is now %1. "
		"A legacy algorithm can be chosen again in the Options.")
		.arg(algo);
	qInfo().noquote() << msg;
	XCA_INFO(msg);
}

/* Rows the models left out on loading (BTD-95): one message naming
 * each, and after the unlock an audit entry, so that rows that vanish
 * from the views leave a trace in the log (BTD-209). One entry per
 * change of the skipped set, not per open: the newest entry decides,
 * compared as a set, and the first open with every row loaded again
 * closes it with count 0 (BTD-221). The entry is best effort: a
 * failure is logged, the open goes on. */
static void reportSkippedRows(bool unlocked)
{
	QList<db_base::SkippedRow> rows = db_base::takeSkippedRows();
	if (unlocked) {
		QStringList items;
		for (const db_base::SkippedRow &r : rows)
			items << r.type + ":" + r.id;
		items.sort();
		try {
			Transaction;
			TransThrow();
			QStringList last = AuditLog::lastParams(
				AuditLog::actionRowsSkipped)
				.value("skipped_items").toString()
				.split(",", Qt::SkipEmptyParts);
			last.sort();
			if (items != last) {
				AuditParams params;
				params.set("count", (qint64)rows.size())
					.set("skipped_items", items.join(","));
				if (!rows.isEmpty())
					params.warn("rows_skipped");
				AuditLog::append(ServiceContext::localUser(
						ServiceContext::processChannel),
					AuditLog::actionRowsSkipped, "database",
					QString(), params);
				if (!TransCommit())
					qWarning() << "Audit entry of the "
						"skipped rows rolled back";
			}
		} catch (errorEx &err) {
			qWarning() << "Audit entry of the skipped rows failed:"
				<< err.getString();
		}
	}
	if (!rows.isEmpty())
		XCA_WARN(db_base::skippedRowsText(rows));
}

/* The file change counter of an SQLite file (bytes 24 to 27 of its
 * header): every committed write increments it, a read or a rolled-back
 * transaction does not. -1 if the file cannot be read. */
static qint64 fileChangeCounter(const QString &file)
{
	QFile f(file);
	if (!f.open(QIODevice::ReadOnly))
		return -1;
	QByteArray h = f.read(28);
	if (h.size() < 28 || !h.startsWith("SQLite format 3"))
		return -1;
	const uchar *p = reinterpret_cast<const uchar *>(h.constData()) + 24;
	return (qint64(p[0]) << 24) | (p[1] << 16) | (p[2] << 8) | p[3];
}

database_model::database_model(const QString &name, const Passwd &pass)
{
	enum open_result result;
	QSqlError err;

	read_only = false;
	load_incomplete = false;
	IndexCheck::reset();
	damagedRevocationRow.clear();
	damagedRevocationShown = false;
#ifndef APPSTORE_COMPLIANT
	dbName = name;
#else
	(void)name;
	dbName = "default.xdb";
#endif

	if (dbName.isEmpty())
		dbName = get_default_db();

	if (dbName.isEmpty())
		throw open_abort;
	/* xca-server owns its database while it runs (BTD-154): the GUI
	 * and the CLI hold the lock shared while the database is open, so
	 * neither opens it while the server runs nor does the server start
	 * while one of them has it open (BTD-303). The server's own worker
	 * opens it under the server's exclusive lock. */
	if (!isRemoteDB(dbName) && !DatabaseLock::heldExclusive(dbName))
		lock.reset(new DatabaseLock(dbName, DatabaseLock::Shared));

	Passwd passwd(pass);
	pass_info p(XCA_TITLE, QString());
	p.setPurpose(pass_info::SqlPassword);
	do {
		try {
			openDatabase(dbName, passwd);
			break;
		} catch (errorEx &err) {
			if (!isRemoteDB(dbName))
				throw err;
			if (!passwd.isEmpty())
				XCA_ERROR(err);
			DbMap params = splitRemoteDbName(dbName);
			p.setDescription(tr("Please enter the password to access the database server %2 as user '%1'.")
					.arg(params["user"]).arg(params["host"]));
			result = PwDialogCore::execute(&p, &passwd);
			if (result != pw_ok)
				throw result;
		}
	} while (1);
	if (!isRemoteDB(dbName))
		openChangeCounter = fileChangeCounter(dbName);
	AuditLog::resetCheckpointNotices();

	/* A failed schema update stops the open (BTD-142) */
	auto initSchema = [this]() {
		QSqlError e = initSqlDB();
		if (e.isValid())
			throw errorEx(tr("Failed to update the database schema: %1")
				.arg(e.text()));
	};
	/* The key context of this session from the unlock on; every
	 * failure below ends it again (BTD-72) */
	KeyContext::current = &keys;
	try {
		Entropy::seed_rng();
		/* An existing database is unlocked before the schema upgrade
		 * and the audit baseline write to it, so a rejected password
		 * leaves it as it was. A new one needs its tables before the
		 * new password can be stored. (BTD-117) */
		bool existing = XSqlQuery::schemaVersion() > 0;
		if (!existing && isRemoteDB(dbName) && !create_remote_tables)
			throw serviceError("no_database", tr(
				"The database '%1' has no tables of this program; "
				"check its name and prefix. bxc-pki init, bxc-pki "
				"bootstrap or the GUI creates them.").arg(dbName));
		if (!existing)
			initSchema();
		result = initPass(dbName, Settings["pwhash"]);
		if (result == pw_exit)
			throw pw_exit;
		if (result != pw_ok && Settings["pwhash"].empty())
			throw open_abort;
		/* Nothing is written without the verified password: GUI
		 * Cancel and xca --no-gui without a password source open a
		 * current database read-only, an old one not at all, since
		 * its upgrade and audit baseline would write (BTD-137) */
		bool verified = ServiceContext::processPasswordVerified;
		/* A read-only database opens for reading; one that needs
		 * its upgrade (and audit baseline) cannot be read by this
		 * version and is not opened (BTD-214) */
		read_only = existing && probeReadOnly();
		if (read_only && schemaUpgradeNeeded())
			throw serviceError("read_only_database", tr(
				"The database %1 has to be upgraded to the current "
				"version, which needs write access, but it is "
				"read-only.").arg(compressFilename(dbName)));
		if (existing && !verified && schemaUpgradeNeeded())
			throw serviceError("schema_upgrade_needs_password", tr(
				"The database %1 has to be upgraded to the current "
				"version, which needs the database password. Open "
				"it with its password.")
				.arg(compressFilename(dbName)));
		/* before anything is read through an index (BTD-372) */
		if (existing)
			IndexCheck::checkAll();
		if (existing)
			initSchema();
		/* an audit check writes nothing (BTD-372) */
		if (verified && !read_only && !refuse_schema_upgrade) {
			Settings.migrateOptionflags();
			migratePkcs12Default(existing);
		}
#ifdef BXC_PKI_TEST_SEAMS
		if (TestSeams::openFailsAfterUnlock())
			throw errorEx("test seam: the open fails after the unlock "
				"(BTD-296)");
#endif

		/* Assure initialisation order:
		 * keys first, followed by x509[req], and crls last.
		 * Templates don't care.
		 */
		db_key *dbkey = new db_key();
		models << dbkey;
		models << new db_x509req();
		models << new db_x509();
		models << new db_crl();
		models << new db_temp();

		/* nothing is rewritten in a damaged database (BTD-372) */
		if (dbkey && !read_only && !refuse_schema_upgrade &&
		    !IndexCheck::anyProblem())
			dbkey->updateKeyEncryptionScheme();
		/* Certificates without their filter columns (BTD-162): of a
		 * database before bxc_schema 6, or stored by an older fork
		 * build or upstream XCA. Batches of their own transactions, so
		 * a large database is not locked for long; an audit check and
		 * an unverified or read-only open write nothing. */
		if (ServiceContext::processPasswordVerified && !read_only &&
		    !refuse_schema_upgrade && !IndexCheck::anyProblem() &&
		    CertIndex::missing() > 0) {
			int n = CertIndex::backfill();
			if (n > 0)
				qInfo().noquote() << "Filter columns written for"
					<< n << "certificates";
		}
		/* the CRL settings of a build before BTD-355; they are read by
		 * the same rule while a damaged database keeps them */
		if (ServiceContext::processPasswordVerified && !read_only &&
		    !refuse_schema_upgrade && !IndexCheck::anyProblem())
			CrlPolicy::adoptOld();
		reportSkippedRows(ServiceContext::processPasswordVerified &&
				  !read_only && !refuse_schema_upgrade);
		reportLoadFailure();
		IndexCheck::report();

		foreach(db_base *m, models) {
			Q_CHECK_PTR(m);
			connect(m, SIGNAL(pkiChanged(pki_base*)),
				this, SLOT(pkiChangedSlot(pki_base*)));
		}

#ifdef BXC_PKI_TEST_SEAMS
		if (TestSeams::openFailsAfterModels())
			throw errorEx("test seam: the open fails after the models "
				"(BTD-299)");
#endif
		QString tokenLibs = Settings["pkcs11path"];
		if (token_libraries)
			pkcs11::libraries.load(tokenLibs);
		else if (!tokenLibs.isEmpty())
			qWarning("The PKCS#11 libraries that the database names "
				"are not loaded");
	} catch (...) {
		/* No destructor runs for a failed constructor: undo here
		 * what the destructor would, or the next open() inherits the
		 * connection, the models and their objects, and the settings
		 * (BTD-299). Every step of the open is inside this block. */
		qDeleteAll(models);
		models.clear();
		Store.flush();
		pki_base::freeUnstored();
		DbTransaction::setHasTransaction(false);
		read_only = false;
		load_incomplete = false;
		IndexCheck::reset();
		QString connName = QSqlDatabase::database().connectionName();
		QSqlDatabase::database().close();
		endKeySession();
		QSqlDatabase::removeDatabase(connName);
		Settings.clear();
		XSqlQuery::clearTablePrefix();
		throw;
	}
	restart_timer();
}

db_base *database_model::modelForPki(const pki_base *pki) const
{
	if (dynamic_cast<const pki_x509*>(pki))
		return model<db_x509>();
	if (dynamic_cast<const pki_key*>(pki))
		return model<db_key>();
	if (dynamic_cast<const pki_x509req*>(pki))
		return model<db_x509req>();
	if (dynamic_cast<const pki_crl*>(pki))
		return model<db_crl>();
	if (dynamic_cast<const pki_temp*>(pki))
		return model<db_temp>();
	return NULL;
}

pki_base *database_model::insert(pki_base *pki)
{
	db_base *db = modelForPki(pki);
	if (db)
		return db->insert(pki);
	pki_multi *multi = dynamic_cast<pki_multi*>(pki);
	if (multi) {
		QList<pki_base *> items = multi->pull();
		while (!items.isEmpty()) {
			pki_base *i = items.takeFirst();
			try {
				insert(i);
			} catch (...) {
				/* insert() left it with us (BTD-50); one still
				 * in the store is freed by its unstore() */
				db_base *m = modelForPki(i);
				if (!m || !m->isStored(i))
					delete i;
				qDeleteAll(items);
				delete pki;
				throw;
			}
		}
	}
	delete pki;
	return NULL;
}

void database_model::restart_timer()
{
	if (!IS_GUI_APP)
		return;
	killTimer(dbTimer);
	dbTimer = startTimer(1500);
	foreach(db_base *m, models)
		m->restart_timer();
}

void database_model::timerEvent(QTimerEvent *event)
{
	quint64 stamp;
	if (event->timerId() != dbTimer)
		return;
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT MAX(stamp) from items" +
			IndexCheck::avoidIndex());
	q.exec();
	bool found = q.first();
	/* a read that fails changes nothing: the next tick asks again
	 * (BTD-372) */
	if (q.lastError().isValid()) {
		qWarning() << "Database changes not read:"
				<< q.lastError().text();
		return;
	}
	if (!found)
		return;
	stamp = q.value(0).toULongLong();
	q.finish();

	if (stamp > DbTransaction::DatabaseStamp) {
		SQL_PREPARE(q, "SELECT DISTINCT type FROM items" +
				IndexCheck::avoidIndex() + " WHERE stamp=?");
		q.bindValue(0, stamp);
		q.exec();

		QList<enum pki_type> typelist;
		while (q.next())
			typelist << (enum pki_type)q.value(0).toInt();
		/* neither a reload of a part of the types nor the stamp */
		if (q.lastError().isValid()) {
			qWarning() << "Database changes not read:"
					<< q.lastError().text();
			return;
		}

		q.finish();
		qDebug() << "CHANGED" << typelist;
		foreach(db_base *model, models)
			model->reloadContainer(typelist);
	}
	DbTransaction::DatabaseStamp = stamp;
}

/* The database password for the time of a dump: the session is as locked
 * afterwards as it was before */
class SessionUnlock
{
	KeyContext *keys{ KeyContext::session() };
	Passwd before{};

  public:
	explicit SessionUnlock(const Passwd &pass)
	{
		before = keys->password;
		keys->password = pass;
	}
	SessionUnlock(const SessionUnlock &) = delete;
	SessionUnlock &operator=(const SessionUnlock &) = delete;
	~SessionUnlock()
	{
		keys->password = before;
	}
};

static QList<pki_evp *> privateKeys()
{
	QList<pki_evp *> list;
	for (pki_evp *key : Store.getAll<pki_evp>())
		if (key->isPrivKey())
			list << key;
	return list;
}

void database_model::dump_database(const QString &dirname) const
{
	if (dirname.isEmpty())
		return;
	/* like an export: nothing leaves without its audit entry */
	if (read_only)
		throw serviceError("read_only_database", tr("The database is "
			"read-only. A dump needs an entry in its audit log"));

	ServiceContext ctx = ServiceContext::localUser(
				ServiceContext::processChannel);
	AuditParams params;
	params.set("file", dirname);
	QString failure = "cancelled";
	try {
		/* The verified password encrypts the private keys. Asked for
		 * once and before anything is written (BTD-349) */
		std::unique_ptr<SessionUnlock> unlock;
		if (!privateKeys().isEmpty())
			unlock.reset(new SessionUnlock(
						pki_evp::dumpPassword()));
		failure = "incomplete_dump";

		QDir d(dirname);
		if (!d.exists() && !d.mkdir(dirname))
			throw errorEx(tr("Could not create directory %1")
					.arg(nativeSeparator(dirname)));

		/* The entries first: they may name a key that is not written
		 * then, and a failure entry follows, but none is missing.
		 * The keys as they are after the prompt */
		{
			Transaction;
			TransThrow();
			AuditParams all = params;
			all.set("count",
				(qint64)Store.getAll<pki_base>().size());
			AuditLog::append(ctx, "database.dump", "database",
					QString(), all);
			for (pki_evp *key : privateKeys()) {
				AuditParams p = params;
				p.set("name", key->getIntName());
				p.set("fingerprint",
					key->fingerprint("der sha256"));
				p.set("encrypted", true);
				AuditLog::append(ctx, "key.export_private",
					"key", key->getSqlItemId().toString(),
					p);
			}
			TransCommitThrow();
		}

		qDebug() << "Dumping to" << dirname;
		bool complete = true;
		foreach(db_base *model, models)
			complete &= model->dump(dirname);
		if (!complete)
			AuditLog::appendFailure(ctx, "database.dump",
				"database", QString(), params, failure);
	} catch (serviceError &err) {
		AuditLog::appendFailure(ctx, "database.dump", "database",
				QString(), params, err.code);
		throw;
	} catch (...) {
		AuditLog::appendFailure(ctx, "database.dump", "database",
				QString(), params, failure);
		throw;
	}
}

QString database_model::get_default_db() const
{
	if (QSqlDatabase::database().isOpen())
		return QString();

	QString dbfile = GlobalSettings().value("defaultdb").toString();

	if (QFile::exists(dbfile) || isRemoteDB(dbfile))
		return dbfile;
	return QString();
}

void database_model::as_default_database(const QString &db)
{
	if (db.isEmpty())
		GlobalSettings().remove("defaultdb");
	else
		GlobalSettings().setValue("defaultdb", db);
}

database_model::~database_model()
{
	QByteArray ba;
	QString connName =  QSqlDatabase::database().connectionName();

	/* no transactions on a connection that is gone (review of
	 * xca#68): begin() would run on the removed connection */
	DbTransaction::setHasTransaction(false);
	read_only = false;
	load_incomplete = false;
	/* a damaged file is not rewritten (BTD-372) */
	bool damaged = IndexCheck::anyProblem();
	IndexCheck::reset();
	if (!QSqlDatabase::database().isOpen()) {
		endKeySession();
		QSqlDatabase::removeDatabase(connName);
		Settings.clear();
		return;
	}
	killTimer(dbTimer);

	qDeleteAll(models);
	models.clear();
	Store.flush();
	pki_base::freeUnstored();

	/* VACUUM only after a run that committed a write (BTD-225): every
	 * close rewrote the whole file, also after read-only commands such
	 * as list, --plan or --audit-verify, so its bytes and mtime changed
	 * and a read-only file failed the VACUUM unnoticed. A remote
	 * database keeps the VACUUM it had. Best effort: a failure is
	 * logged, the close goes on. */
	bool wrote = true;
	if (!isRemoteDB(dbName)) {
		qint64 now = fileChangeCounter(dbName);
		wrote = openChangeCounter < 0 || now < 0 ||
			now != openChangeCounter;
	}
	if (wrote && !damaged) {
		XSqlQuery v;
		if (!v.exec("VACUUM"))
			qWarning() << "VACUUM after the writes of this run "
				"failed:" << v.lastError().text();
	}

	QSqlDatabase::database().close();
	endKeySession();

	pkcs11::libraries.remove_libs();
	QSqlDatabase::removeDatabase(connName);
	Settings.clear();
	XSqlQuery::clearTablePrefix();
}

#define NUM_PARAM 6
#define NUM_PARAM_LEAST 5

DbMap database_model::splitRemoteDbName(const QString &db)
{
	static const char * const names[NUM_PARAM] =
		{ "all", "user", "host", "type", "dbname", "prefix" };
	DbMap map;
	auto match = QRegularExpression("(.*)@(.*)/(.*):([^#]*)#?([^#]*)")
					.match(db);
	QStringList list = match.capturedTexts();

	if (match.hasMatch() && list.size() >= NUM_PARAM_LEAST) {
		if (list.size() == NUM_PARAM_LEAST)
			list[NUM_PARAM_LEAST] = "";
		list[NUM_PARAM_LEAST] = list[NUM_PARAM_LEAST].toLower();
		for (int i=0; i < NUM_PARAM; i++) {
			map[names[i]] = list[i];
		}
		qDebug() << "SPLIT DB:" << map;
	}
	return map;
}

bool database_model::isRemoteDB(const QString &db)
{
	DbMap remote_param = splitRemoteDbName(db);
	return remote_param.size() == NUM_PARAM;
}

void database_model::openRemoteDatabase(const QString &connName,
				const DbMap &params, const Passwd &pass)
{
	QSqlDatabase db = QSqlDatabase::database(connName, false);

	db.setDatabaseName(params["dbname"]);
	QStringList hostport = params["host"].split(":");
	if (hostport.size() > 0)
		db.setHostName(hostport[0]);
	if (hostport.size() > 1)
		db.setPort(hostport[1].toInt());
	db.setUserName(params["user"]);
	db.setPassword(pass);

	const QStringList sql_opt_sections = {
		QString("%1-%2").arg(db.driverName()).arg(params["host"]),
		QString("%1").arg(db.driverName())
	};
	QSettings s = GlobalSettings();
	for (const QString &section : sql_opt_sections) {
		QStringList options;
		s.beginGroup(section);
		QStringList keys = s.childKeys();
		qDebug() << "TRYING" << section << "Entries:" << keys.size();
		if (!keys.isEmpty()) {
			for (const QString &key : keys) {
				QString value = s.value(key).toString();
				qDebug() << "KEY" << key << value;
				if (!value.isEmpty())
					options << QString("%1=%2").arg(key).arg(value);
			}
		}
		s.endGroup();
		db.setConnectOptions(options.join(";"));
	}
	QString envvar(QString("XCA_%1_OPTIONS").arg(db.driverName()));
	const char *opts = getenv(envvar.toLatin1());
	if (opts)
		db.setConnectOptions(opts);

	XSqlQuery::setTablePrefix(params["prefix"]);
	db.open();
	QSqlError e = db.lastError();

	if (e.isValid() || !db.isOpen()) {
		XSqlQuery::clearTablePrefix();
		db.close();
		throw errorEx(e);
	}
	/* This is MySQL specific. Execute it always, because
	 * dbType() could return "ODBC" but connect to MariaDB
	 */
	XSqlQuery q("SET SESSION SQL_MODE='ANSI'");
	q.exec("PRAGMA secure_delete = 'true'");
}

void database_model::openLocalDatabase(const QString &connName,
					const QString &descriptor)
{
	QSqlDatabase db = QSqlDatabase::database(connName);
	XFile f(descriptor);
	qDebug() << connName << descriptor;
	if (!f.exists(descriptor)) {
		f.open(QIODevice::WriteOnly);
		f.setPermissions(QFile::WriteOwner | QFile::ReadOwner);
	}

	if (f.size() != 0) {
		f.open(QIODevice::ReadOnly);
		QByteArray ba = f.read(6);
		qDebug() << "FILE:" << f.fileName() << ba;
		if (ba != "SQLite") {
			throw errorEx(tr("The file '%1' is not an XCA database")
					.arg(f.fileName()));
		}
	}
	f.close();

	db.setDatabaseName(descriptor);
	/* how long a write transaction waits for the write lock of another
	 * process at BEGIN IMMEDIATE (BTD-274), set here rather than left to
	 * the default of the Qt driver */
	db.setConnectOptions(QString("QSQLITE_BUSY_TIMEOUT=%1")
			.arg(DbTransaction::busyTimeoutMs));
	db.open();
	QSqlError e = db.lastError();
	if (e.isValid()) {
		db.close();
		throw errorEx(e);
	}
}

void database_model::openDatabase(const QString &descriptor, const Passwd &pass)
{
	DbMap params = splitRemoteDbName(descriptor);
	bool isRemote = params.size() == NUM_PARAM;
	QString connName, type = isRemote ? params["type"] : QString("QSQLITE");

	qDebug() << "IS REMOTE?" << params.size() << NUM_PARAM << type << params;
	try {
		QSqlDatabase db = QSqlDatabase::addDatabase(type);
		connName = db.connectionName();
		if (!isRemote) {
			if (!db.isDriverAvailable("QSQLITE"))
				throw errorEx(tr("No SqLite3 driver available. Please install the qt-sqlite package of your distribution"));
			openLocalDatabase(connName, descriptor);
		} else {
			openRemoteDatabase(connName, params, pass);
		}
		DbTransaction::setHasTransaction(
			db.driver()->hasFeature(QSqlDriver::Transactions));
	} catch (errorEx &err) {
		QSqlDatabase::removeDatabase(connName);
		throw err;
	}
}

KeyContext *KeyContext::current = nullptr;

/* Cleanses the password and pwhash of this session; nothing of them stays
 * in the process after the close or a failed open (BTD-72) */
void database_model::endKeySession()
{
	keys.cleanse();
	if (KeyContext::current == &keys)
		KeyContext::current = nullptr;
}

void database_model::pwhashUpgrade()
{
	/* the form of the password that encrypts the private keys, from
	 * here on the password of the session (BTD-348) */
	bool fits = pki_evp::fitsHash(keys.password, keys.passHash);

	/* Start automatic update from sha512 to sha512*8000
	 * if the password is correct. The old sha512 hash does
	 * start with 'S', while the new hash starts with T. */

	/* Start automatic update from md5 to salted sha512*8000
	 * if the password is correct. The md5 hash does not
	 * start with 'S' or 'T, but with a hex-digit */
	if (keys.passHash.startsWith("T")) {
		/* Fine, current hash function used. */
		return;
	}
	if (fits) {
		QString salt = Entropy::makeSalt();
		keys.passHash = pki_evp::sha512passwT(keys.password, salt);
	}
}

/* The password of a new database. Another process may have created the same
 * one while this one asked: its password counts, and a different one here
 * would encrypt keys that nobody can open (BTD-346). */
void database_model::storeNewPass()
{
	Transaction;
	TransThrow();
	Settings.clear();
	QString stored = Settings["pwhash"];
	if (!stored.isEmpty()) {
		TransRollback();
		if (!pki_evp::fitsHash(keys.password, stored))
			throw secretError(secretError::rejected, tr(
				"Another program has just created the database "
				"'%1' with a different password; nothing was "
				"changed").arg(compressFilename(dbName)),
				pass_info::DatabasePassword);
		keys.passHash = stored;
		return;
	}
	Settings["pwhash"] = keys.passHash;
	TransCommitThrow();
}

enum open_result database_model::initPass(const QString &dbName, const QString &passhash)
{
	QString salt, pass;
	enum open_result result = pw_cancel;

	pass_info p(tr("New Password"), tr("Please enter a password, "
			"that will be used to encrypt your private keys "
			"in the database:\n%1").
			arg(compressFilename(dbName)));
	p.setPurpose(pass_info::DatabasePassword);

	ServiceContext::processPasswordVerified = false;
	keys.passHash = passhash;
	/* Without a password source the empty password is tried: if it
	 * is the database's password, the open is verified (BTD-246) */
	bool checked = !open_without_password || passhash.isEmpty() ||
		pki_evp::sha512passwT(QByteArray(""), passhash) == passhash;
	if (keys.passHash.isEmpty()) {
		result = PwDialogCore::execute(&p, &keys.password, true, true);
		if (result != pw_ok)
			return result;
		salt = Entropy::makeSalt();
		keys.passHash = pki_evp::sha512passwT(keys.password, salt);
		storeNewPass();
	} else if (!open_without_password) {
		/* A given password is read and compared even if the current
		 * one (empty at first) already matches: on a database with an
		 * empty password any given one passed unread (BTD-117) */
		bool given = PwDialogCore::hasSource(p.getPurpose());
		pwhashUpgrade();
		while (given || pki_evp::sha512passwT(keys.password,
				keys.passHash) != keys.passHash)
		{
			given = false;
			if (result == pw_ok)
				PwDialogCore::passwordRetry(p.getPurpose());
			p.setTitle(tr("Password"));
			p.setDescription(tr("Please enter the password for unlocking the database:\n%1").arg(compressFilename(dbName)));
			result = PwDialogCore::execute(&p, &keys.password,
						false, true);
			if (result != pw_ok) {
				keys.password.cleanse();
				keys.password = QByteArray();
				return result;
			}
			pwhashUpgrade();
		}
	}
	/* The password is new or matched pwhash (BTD-78) */
	ServiceContext::processPasswordVerified = checked;
	open_without_password = false;
	if (keys.password.isNull())
		keys.password = "";
	return pw_ok;
}

void database_model::pkiChangedSlot(pki_base *pki)
{
	emit pkiChanged(pki);
}
