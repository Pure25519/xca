/* vi: set sw=4 ts=4:
 *
 * The indexed certificate columns of the inventory filters (BTD-162):
 * bxc_schema 6 adds cert_index (validity, key type and size, subject in
 * RFC 4514 form), cert_san (one row per subjectAltName entry) and
 * saved_queries, with indexes on the filtered columns. The lib writes the
 * rows of a certificate when it stores it and removes them when it
 * deletes it; certificates without a row (an older database, or one an
 * older fork build or upstream XCA wrote to) get theirs after the open,
 * in batches of their own transactions.
 */

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QSqlError>
#include <QSqlQuery>
#include <QSqlRecord>

#include <openssl/obj_mac.h>

#include "lib/audit.h"
#include "lib/cert_index.h"
#include "lib/database_model.h"
#include "lib/db_key.h"
#include "lib/db_x509.h"
#include "lib/exception.h"
#include "lib/issuance.h"
#include "lib/pki_evp.h"
#include "lib/pki_x509.h"

#include "ServiceTestCase.h"

class test_service_cert_index : public ServiceTestCase
{
	Q_OBJECT

	ServiceContext ctx{ ServiceContext::cli, "os:service-test" };

	static db_x509 *certs()
	{
		return Database.model<db_x509>();
	}
	static pki_key *newKey(const QString &name, const QString &job)
	{
		return Database.model<db_key>()->newKey(keyjob(job), name);
	}
	pki_x509 *issue(IssuanceSpec &spec);
	pki_x509 *rootCa(const QString &cn, const QString &job = "EC:prime256v1");
	pki_x509 *leaf(const QString &cn, pki_x509 *ca, const QString &san,
			const QString &job = "EC:prime256v1", int days = 90);
	static QStringList rows(const QString &statement);
	static QVariant value(const QString &statement);
	static void exec(const QString &statement);
	void loadDump(const QString &name);

  private slots:
	void schemaHasTablesAndIndexes();
	void storedCertificateGetsItsRow();
	void sanRowsPerEntry();
	void deletedCertificateLosesItsRows();
	void rsaKeyTypeAndSize();
	void backfillInBatches();
	void openBackfillsMissingRows();
	void auditCheckOpenWritesNoRows();
	void forkDumpMigratesWithBackup();
	void newerForkSchemaStillOpens();
};

pki_x509 *test_service_cert_index::issue(IssuanceSpec &spec)
{
	try {
		return certs()->newCert(ctx, spec);
	} catch (errorEx &err) {
		qWarning() << "newCert failed:" << err.getString();
		return nullptr;
	}
}

pki_x509 *test_service_cert_index::rootCa(const QString &cn, const QString &job)
{
	IssuanceSpec spec;
	spec.name = cn;
	spec.subject.addEntryByNid(NID_organizationName, "BxC Security");
	spec.subject.addEntryByNid(NID_commonName, cn);
	spec.key = newKey(cn + " key", job);
	spec.notBefore = a1time(QDateTime::currentDateTimeUtc().addDays(-1));
	spec.notAfter = a1time(QDateTime::currentDateTimeUtc().addDays(3650));
	spec.hashAlgo = digest(NID_sha256);
	spec.extensions.basicCA = ExtensionSpec::bc_ca;
	spec.extensions.basicCritical = true;
	spec.extensions.subjectKeyId = true;
	spec.extensions.keyUsage << "keyCertSign" << "cRLSign";
	spec.extensions.keyUsageCritical = true;
	return issue(spec);
}

pki_x509 *test_service_cert_index::leaf(const QString &cn, pki_x509 *ca,
			const QString &san, const QString &job, int days)
{
	IssuanceSpec spec;
	spec.name = cn;
	spec.subject.addEntryByNid(NID_organizationName, "BxC Security");
	spec.subject.addEntryByNid(NID_commonName, cn);
	spec.key = newKey(cn + " key", job);
	spec.signer = ca;
	spec.notBefore = a1time(QDateTime::currentDateTimeUtc().addDays(-1));
	spec.notAfter = a1time(QDateTime::currentDateTimeUtc().addDays(days));
	spec.hashAlgo = digest(NID_sha256);
	spec.extensions.basicCA = ExtensionSpec::bc_not_ca;
	spec.extensions.subjectKeyId = true;
	spec.extensions.authorityKeyId = true;
	spec.extensions.keyUsage << "digitalSignature";
	spec.extensions.subjectAltName = san;
	return issue(spec);
}

QStringList test_service_cert_index::rows(const QString &statement)
{
	QStringList out;
	QSqlQuery q(QSqlDatabase::database());
	if (!q.exec(statement)) {
		qWarning() << q.lastError().text() << statement;
		return QStringList() << "<error>";
	}
	while (q.next()) {
		QStringList cols;
		for (int i = 0; i < q.record().count(); i++)
			cols << q.value(i).toString();
		out << cols.join("|");
	}
	out.sort();
	return out;
}

QVariant test_service_cert_index::value(const QString &statement)
{
	QSqlQuery q(QSqlDatabase::database());
	if (!q.exec(statement) || !q.next())
		return QVariant();
	return q.value(0);
}

void test_service_cert_index::exec(const QString &statement)
{
	QSqlQuery q(QSqlDatabase::database());
	QVERIFY2(q.exec(statement), CCHAR(q.lastError().text() + ": " + statement));
}

/* Replaces service.xdb with a dump of an older database (data/README.md) */
void test_service_cert_index::loadDump(const QString &name)
{
	Database.close();
	QVERIFY(QFile::remove(dbFile));
	{
		QFile dump(QString(SERVICE_TEST_DATA "/") + name);
		QVERIFY(dump.open(QIODevice::ReadOnly));
		QSqlDatabase db = QSqlDatabase::addDatabase("QSQLITE", "fixture");
		db.setDatabaseName(dbFile);
		QVERIFY(db.open());
		QSqlQuery q(db);
		QString statement;
		while (!dump.atEnd()) {
			statement += QString::fromUtf8(dump.readLine());
			if (!statement.trimmed().endsWith(';'))
				continue;
			QVERIFY2(q.exec(statement), CCHAR(q.lastError().text()));
			statement.clear();
		}
		db.close();
	}
	QSqlDatabase::removeDatabase("fixture");
}

void test_service_cert_index::schemaHasTablesAndIndexes()
{
	QCOMPARE(value("SELECT value FROM settings WHERE key_='bxc_schema'")
			.toString(), QString("6"));
	QStringList tables = rows("SELECT name FROM sqlite_master WHERE "
			"type='table' AND name IN ('cert_index', 'cert_san', "
			"'saved_queries')");
	QCOMPARE(tables, QStringList() << "cert_index" << "cert_san"
			<< "saved_queries");
	QStringList indexes = rows("SELECT name FROM sqlite_master WHERE "
			"type='index' AND name LIKE 'i\\_%' ESCAPE '\\' AND tbl_name IN "
			"('cert_index', 'cert_san', 'issued_profiles', 'saved_queries')");
	for (const char *i : { "i_cert_index_not_after", "i_cert_index_not_before",
			"i_cert_index_key_type", "i_cert_index_subject",
			"i_cert_san_item", "i_cert_san_value",
			"i_issued_profiles_profile" })
		QVERIFY2(indexes.contains(i), i);
	/* one row per certificate, one saved query per name */
	QSqlQuery q(QSqlDatabase::database());
	QVERIFY(q.exec("INSERT INTO cert_index (item) VALUES (999)"));
	QVERIFY2(!q.exec("INSERT INTO cert_index (item) VALUES (999)"),
			"one row per certificate");
	QVERIFY(q.exec("INSERT INTO saved_queries (name, collection, filter, "
			"created, created_by) VALUES ('q', 'certificates', '{}', "
			"'now', 'x')"));
	QVERIFY2(!q.exec("INSERT INTO saved_queries (name, collection, filter, "
			"created, created_by) VALUES ('q', 'keys', '{}', 'now', 'x')"),
			"one saved query per name");
}

void test_service_cert_index::storedCertificateGetsItsRow()
{
	pki_x509 *ca = rootCa("Index Root");
	QVERIFY(ca);
	pki_x509 *c = leaf("index-leaf.example", ca, "DNS:index-leaf.example");
	QVERIFY(c);
	QString row = QString("%1|%2|%3|EC|256|%4")
		.arg(c->getSqlItemId().toLongLong())
		.arg(c->getNotBefore().toSecsSinceEpoch())
		.arg(c->getNotAfter().toSecsSinceEpoch())
		.arg(c->getSubject().rfc4514());
	QCOMPARE(rows(QString("SELECT item, not_before, not_after, key_type, "
			"key_bits, subject FROM cert_index WHERE item = %1")
			.arg(c->getSqlItemId().toLongLong())), QStringList() << row);
	QCOMPARE(rows("SELECT count(*) FROM cert_index"), QStringList() << "2");
	QVERIFY(c->getSubject().rfc4514().startsWith("CN=index-leaf.example,"));
	QCOMPARE(CertIndex::missing(), 0);
}

void test_service_cert_index::sanRowsPerEntry()
{
	pki_x509 *ca = rootCa("San Root");
	pki_x509 *c = leaf("san.example", ca, "DNS:san.example, DNS:www.san.example, "
			"IP:10.0.0.10, IP:2001:db8::1, email:ops@san.example, "
			"URI:urn:bxc:san");
	QVERIFY(c);
	QCOMPARE(rows(QString("SELECT type, value FROM cert_san WHERE item = %1")
			.arg(c->getSqlItemId().toLongLong())), QStringList()
		<< "dns|san.example" << "dns|www.san.example"
		<< "email|ops@san.example" << "ip|10.0.0.10" << "ip|2001:db8::1"
		<< "uri|urn:bxc:san");
	/* DNS names compare without case (RFC 4343): stored in lower case,
	 * so a filter in lower case finds them */
	pki_x509 *mixed = leaf("mixed.example", ca, "DNS:Mixed.San.Example");
	QVERIFY(mixed);
	QCOMPARE(rows(QString("SELECT type, value FROM cert_san WHERE item = %1")
			.arg(mixed->getSqlItemId().toLongLong())), QStringList()
		<< "dns|mixed.san.example");
	/* the CA has no subjectAltName */
	QCOMPARE(value(QString("SELECT count(*) FROM cert_san WHERE item = %1")
			.arg(ca->getSqlItemId().toLongLong())).toInt(), 0);
}

void test_service_cert_index::deletedCertificateLosesItsRows()
{
	pki_x509 *ca = rootCa("Delete Root");
	pki_x509 *c = leaf("delete.example", ca, "DNS:delete.example");
	QVERIFY(c);
	qint64 item = c->getSqlItemId().toLongLong();
	/* the rows exist before the delete, or this test would pass on a
	 * database without the tables */
	QCOMPARE(value(QString("SELECT count(*) FROM cert_index WHERE item = %1")
			.arg(item)).toInt(), 1);
	QCOMPARE(value(QString("SELECT count(*) FROM cert_san WHERE item = %1")
			.arg(item)).toInt(), 1);
	certs()->deleteItems(ctx, { c });
	QCOMPARE(value(QString("SELECT count(*) FROM cert_index WHERE item = %1")
			.arg(item)).toInt(), 0);
	QCOMPARE(value(QString("SELECT count(*) FROM cert_san WHERE item = %1")
			.arg(item)).toInt(), 0);
}

void test_service_cert_index::rsaKeyTypeAndSize()
{
	pki_x509 *ca = rootCa("Rsa Root", "RSA:2048");
	QVERIFY(ca);
	QCOMPARE(rows(QString("SELECT key_type, key_bits FROM cert_index WHERE "
			"item = %1").arg(ca->getSqlItemId().toLongLong())),
			QStringList() << "RSA|2048");
}

void test_service_cert_index::backfillInBatches()
{
	pki_x509 *ca = rootCa("Batch Root");
	for (int i = 0; i < 6; i++)
		QVERIFY(leaf(QString("b%1.example").arg(i), ca,
				QString("DNS:b%1.example").arg(i)));
	QStringList before = rows("SELECT * FROM cert_index");
	QStringList sansBefore = rows("SELECT * FROM cert_san");
	exec("DELETE FROM cert_index");
	exec("DELETE FROM cert_san");
	QCOMPARE(CertIndex::missing(), 7);
	int batches = 0;
	QCOMPARE(CertIndex::backfill(3, &batches), 7);
	QCOMPARE(batches, 3);
	QCOMPARE(CertIndex::missing(), 0);
	QCOMPARE(rows("SELECT * FROM cert_index"), before);
	QCOMPARE(rows("SELECT * FROM cert_san"), sansBefore);
	/* nothing missing: nothing written */
	QCOMPARE(CertIndex::backfill(3, &batches), 0);
	QCOMPARE(batches, 0);
}

/* An older fork build or upstream XCA stores certificates without rows:
 * the next open of this build adds them */
void test_service_cert_index::openBackfillsMissingRows()
{
	pki_x509 *ca = rootCa("Open Root");
	QVERIFY(leaf("open.example", ca, "DNS:open.example"));
	QStringList before = rows("SELECT * FROM cert_index");
	exec("DELETE FROM cert_index");
	exec("DELETE FROM cert_san");
	reopenDatabase();
	QCOMPARE(rows("SELECT * FROM cert_index"), before);
	QCOMPARE(value("SELECT count(*) FROM cert_san").toInt(), 1);
}

/* An audit check writes nothing (BTD-115): no backfill either */
void test_service_cert_index::auditCheckOpenWritesNoRows()
{
	pki_x509 *ca = rootCa("Audit Root");
	QVERIFY(ca);
	exec("DELETE FROM cert_index");
	Database.close();
	database_model::refuse_schema_upgrade = true;
	openDatabase();
	database_model::refuse_schema_upgrade = false;
	QCOMPARE(CertIndex::missing(), 1);
	reopenDatabase();
	QCOMPARE(CertIndex::missing(), 0);
}

/* The schema 8 dump of a bxc_schema 3 database (an imported CA): the open
 * migrates it to bxc_schema 6 after a copy of the file (BTD-70), and its
 * certificate gets its row */
void test_service_cert_index::forkDumpMigratesWithBackup()
{
	loadDump("schema8-bxc3.sql");
	QDir dir = QFileInfo(dbFile).dir();
	QStringList backupsBefore = dir.entryList(
		QStringList() << QFileInfo(dbFile).fileName() + ".bak-*");
	openDatabase();
	QCOMPARE(value("SELECT value FROM settings WHERE key_='bxc_schema'")
			.toString(), QString("6"));
	QStringList backups = dir.entryList(
		QStringList() << QFileInfo(dbFile).fileName() + ".bak-*");
	QCOMPARE(backups.size(), backupsBefore.size() + 1);
	QCOMPARE(value("SELECT count(*) FROM certs").toInt(), 1);
	QCOMPARE(CertIndex::missing(), 0);
	QCOMPARE(value("SELECT key_bits > 0 FROM cert_index").toInt(), 1);
}

/* A database of a newer fork build (bxc_schema above this build's): it
 * opens as before, nothing is migrated and no copy is made. This is the
 * path an older fork build takes with a bxc_schema 6 database; upstream
 * XCA ignores bxc_schema and the fork tables altogether. */
void test_service_cert_index::newerForkSchemaStillOpens()
{
	exec("UPDATE settings SET value='7' WHERE key_='bxc_schema'");
	QDir dir = QFileInfo(dbFile).dir();
	int backups = dir.entryList(
		QStringList() << QFileInfo(dbFile).fileName() + ".bak-*").size();
	reopenDatabase();
	QCOMPARE(value("SELECT value FROM settings WHERE key_='bxc_schema'")
			.toString(), QString("7"));
	QCOMPARE(dir.entryList(QStringList() << QFileInfo(dbFile).fileName()
			+ ".bak-*").size(), backups);
}

XCA_SERVICE_TEST_MAIN(test_service_cert_index)
#include "test_service_cert_index.moc"
