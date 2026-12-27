/* vi: set sw=4 ts=4:
 *
 * CRLs come from the revocations table itself (BTD-371): an index that
 * lacks a row does not hide it, a damaged row refuses every CRL and is
 * reported by the audit verification, a read that fails part way is an
 * error, and a database that could not be loaded completely signs
 * nothing.
 *
 * Read faults are injected by views whose one row raises "integer
 * overflow" while it is fetched: the rows before it arrive, as with a
 * damaged page.
 */

#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QScopeGuard>
#include <QSqlError>
#include <QSqlQuery>

#include <openssl/evp.h>
#include <openssl/x509.h>

#include "lib/audit.h"
#include "lib/database_model.h"
#include "lib/db_crl.h"
#include "lib/db_key.h"
#include "lib/db_x509.h"
#include "lib/exception.h"
#include "lib/issuance.h"
#include "lib/issuer_state.h"
#include "lib/pki_crl.h"
#include "lib/pki_evp.h"
#include "lib/pki_x509.h"
#include "lib/policy.h"
#include "lib/profile_store.h"
#include "ServiceTestCase.h"

static const char overflow[] = "abs(-9223372036854775808)";

static const char uniquePolicy[] = "{\"schema\":\"urn:bxc-pki:schema:policy:v1\","
	"\"id\":\"unique\",\"description\":\"test\",\"uniqueness\":{\"fields\":"
	"[\"subject_dn\"],\"scope\":\"issuer\",\"status\":[\"valid\"]}}";

class test_service_revocation_table : public ServiceTestCase
{
	Q_OBJECT

	ServiceContext ctx{ ServiceContext::cli, "os:service-test" };

	static db_x509 *certs()
	{
		return Database.model<db_x509>();
	}
	static db_crl *crls()
	{
		return Database.model<db_crl>();
	}
	qint64 failed{};
	static bool sql(const QString &statement)
	{
		QSqlQuery q;
		if (q.exec(statement))
			return true;
		qCritical() << statement << q.lastError().text();
		return false;
	}
	static qint64 number(const QString &statement)
	{
		QSqlQuery q(statement);
		return q.next() ? q.value(0).toLongLong() : -1;
	}
	static pki_key *newKey(const QString &name)
	{
		return Database.model<db_key>()->newKey(
				keyjob("EC:prime256v1"), name);
	}
	pki_x509 *issue(const QString &cn, pki_x509 *signer,
			pki_key *key = nullptr);
	/* revoke and return the serial as the table stores it */
	QString revoke(pki_x509 *cert);
	/* The number of entries of a new CRL, or "error: <code> <text>" */
	QString crl(pki_x509 *ca);
	/* a view replaces the table, for this connection only */
	bool failingRevocations(const QString &serial);
	/* the column cert of one row fails: certificates load partly */
	bool failingCertificateColumn(qint64 item);
	/* the column as before */
	bool workingCertificateColumn();
	/* a view hides the table certs; reading column of item fails */
	bool failingCertificates(const QString &column, pki_x509 *item);
	template<class F> static QString errorCode(F f);

  private slots:
	void indexLacksRow();
	void damagedRow_data();
	void damagedRow();
	void acceptedSerialNotations();
	void forgedExpiredCertificate();
	void failingReadOfRevocations();
	void failingBaseline();
	void failingProfileOfRenewal();
	void failingReadOfSettings();
	void loadFailureRefusesSignatures();
	void reloadFailureKeepsObjects();
	void reloadFailureKeepsTree();
	void importRefusedAfterLoadFailure();
	void damagedRowPerDriver();
	void failingReadOfDecidingReaders_data();
	void failingReadOfDecidingReaders();
};

pki_x509 *test_service_revocation_table::issue(const QString &cn,
					pki_x509 *signer, pki_key *key)
{
	QDateTime now = QDateTime::currentDateTimeUtc();
	IssuanceSpec spec;
	spec.name = cn;
	spec.subject.addEntryByNid(NID_commonName, cn);
	spec.key = key ? key : newKey(cn + " key");
	spec.signer = signer;
	spec.notBefore = a1time(now.addDays(-30));
	spec.notAfter = a1time(now.addDays(signer ? 90 : 3650));
	spec.hashAlgo = digest(NID_sha256);
	spec.extensions.subjectKeyId = true;
	spec.extensions.authorityKeyId = true;
	if (signer) {
		spec.extensions.basicCA = ExtensionSpec::bc_not_ca;
		spec.extensions.keyUsage << "digitalSignature";
	} else {
		spec.extensions.basicCA = ExtensionSpec::bc_ca;
		spec.extensions.basicCritical = true;
		spec.extensions.keyUsage << "keyCertSign" << "cRLSign";
	}
	return certs()->newCert(ctx, spec);
}

QString test_service_revocation_table::revoke(pki_x509 *cert)
{
	certs()->revoke(ctx, cert, x509rev());
	return cert->getSerial().toHex();
}

QString test_service_revocation_table::crl(pki_x509 *ca)
{
	try {
		pki_crl *c = crls()->newCrl(ctx, crljob(ca));
		return QString::number(c->numRev());
	} catch (serviceError &err) {
		return "error: " + err.code + " " + err.getString();
	}
}

template<class F> QString test_service_revocation_table::errorCode(F f)
{
	try {
		f();
	} catch (serviceError &err) {
		return err.code;
	} catch (errorEx &err) {
		return "errorEx: " + err.getString();
	}
	return "no error";
}

bool test_service_revocation_table::failingCertificates(const QString &column,
							pki_x509 *item)
{
	QStringList columns { "item", "hash", "iss_hash", "serial", "issuer",
				"ca", "cert" };
	for (QString &c : columns) {
		if (c == column)
			c = QString("CASE WHEN item=%1 THEN %2 ELSE %3 END AS %3")
				.arg(item->getSqlItemId().toLongLong())
				.arg(overflow, c);
	}
	return sql("CREATE TEMP VIEW certs AS SELECT " + columns.join(", ") +
			" FROM main.certs");
}

/* The index has every row but one, and says it has all of them */
void test_service_revocation_table::indexLacksRow()
{
	pki_x509 *ca = issue("Root", nullptr);
	QString serial = revoke(issue("alice", ca));
	QCOMPARE(crl(ca), QString("1"));

	QSqlQuery q("SELECT sql FROM sqlite_master "
		"WHERE name='i_revocations_caId_serial'");
	QVERIFY(q.next());
	QString declared = q.value(0).toString();
	q.finish();
	QVERIFY(sql("DROP INDEX i_revocations_caId_serial"));
	QVERIFY(sql(declared + QString(" WHERE serial<>'%1'").arg(serial)));
	QVERIFY(sql("PRAGMA writable_schema=ON"));
	QVERIFY(sql(QString("UPDATE sqlite_master SET sql='%1' WHERE "
		"name='i_revocations_caId_serial'")
		.arg(QString(declared).replace("'", "''"))));
	/* read the schema again; a close would VACUUM and rebuild it */
	QVERIFY(sql("PRAGMA writable_schema=RESET"));
	/* the index is the damaged one */
	QCOMPARE(number("SELECT COUNT(*) FROM revocations INDEXED BY "
		"i_revocations_caId_serial WHERE caId IS NOT NULL"), 0LL);

	QCOMPARE(crl(ca), QString("1"));
}

void test_service_revocation_table::damagedRow_data()
{
	QTest::addColumn<QString>("damage");

	QTest::newRow("caId REAL") << "caId = caId + 0.25";
	QTest::newRow("caId BLOB") << "caId = CAST(caId AS BLOB)";
	QTest::newRow("caId NULL") << "caId = NULL";
	QTest::newRow("serial not hex") << "serial = serial || 'Z'";
	QTest::newRow("serial empty") << "serial = ''";
	QTest::newRow("serial BLOB") << "serial = CAST(serial AS BLOB)";
}

void test_service_revocation_table::damagedRow()
{
	QFETCH(QString, damage);
	pki_x509 *ca = issue("Root", nullptr);
	pki_x509 *other = issue("Other Root", nullptr);
	revoke(issue("alice", ca));
	QVERIFY(sql("UPDATE revocations SET " + damage));

	/* every CA: the row belongs to none for certain */
	for (pki_x509 *signer : { ca, other }) {
		QString result = crl(signer);
		QVERIFY2(result.startsWith("error: database_damaged "),
			CCHAR(result));
		QVERIFY2(result.contains("revocations"), CCHAR(result));
		QVERIFY2(result.contains("row with CA '"), CCHAR(result));
	}
	QCOMPARE(number("SELECT COUNT(*) FROM crls"), 0LL);
	QVERIFY(!AuditLog::verify().ok());
	/* revoking and reading stay possible */
	revoke(issue("bob", ca));
	QVERIFY(!ca->getRevList().isEmpty());
	/* and the damaged row is not rewritten or dropped */
	QCOMPARE(number("SELECT COUNT(*) FROM revocations"), 2LL);
}

/* What older versions wrote and imported CRLs carry is no damage */
void test_service_revocation_table::acceptedSerialNotations()
{
	pki_x509 *ca = issue("Root", nullptr);
	QString serial = revoke(issue("alice", ca));
	QVERIFY(sql(QString("UPDATE revocations SET serial='00%1'")
		.arg(serial.toLower())));
	QCOMPARE(crl(ca), QString("1"));
	QVERIFY(sql("UPDATE revocations SET serial='-7F'"));
	QCOMPARE(crl(ca), QString("1"));
}

/* An expired certificate leaves the CRL only if a key of the CA signed
 * it: the date of a certificate that anybody can write is not proof */
void test_service_revocation_table::forgedExpiredCertificate()
{
	pki_x509 *ca = issue("Root", nullptr);
	pki_x509 *alice = issue("alice", ca);
	revoke(alice);
	QCOMPARE(crl(ca), QString("1"));

	X509 *x = X509_dup(alice->getCert());
	QVERIFY(x);
	QVERIFY(ASN1_TIME_set(X509_getm_notAfter(x), time(nullptr) - 86400));
	EVP_PKEY *foreign = EVP_EC_gen("prime256v1");
	QVERIFY(X509_sign(x, foreign, EVP_sha256()) > 0);
	EVP_PKEY_free(foreign);
	unsigned char *der = nullptr;
	int len = i2d_X509(x, &der);
	X509_free(x);
	QVERIFY(len > 0);
	QString b64 = QByteArray((const char *)der, len).toBase64();
	OPENSSL_free(der);
	QVERIFY(sql(QString("UPDATE certs SET cert='%1' WHERE item=%2")
		.arg(b64).arg(alice->getSqlItemId().toLongLong())));
	reopenDatabase();
	ca = static_cast<pki_x509 *>(certs()->getByName("Root"));
	QVERIFY(ca);

	QCOMPARE(crl(ca), QString("1"));
}

bool test_service_revocation_table::failingRevocations(const QString &serial)
{
	return sql(QString("CREATE TEMP VIEW revocations AS SELECT caId, "
		"serial, date, CASE WHEN serial='%1' THEN %2 ELSE invaldate "
		"END AS invaldate, crlNo, reasonBit FROM main.revocations")
		.arg(serial, overflow));
}

/* A read that fails after some rows is no shorter list */
void test_service_revocation_table::failingReadOfRevocations()
{
	pki_x509 *ca = issue("Root", nullptr);
	revoke(issue("alice", ca));
	QString bob = revoke(issue("bob", ca));
	QVERIFY(failingRevocations(bob));

	QCOMPARE(errorCode([ca] { ca->getRevList(); }),
		QString("database_error"));
	x509revList more;
	x509rev rev;
	rev.setSerial(a1int(77L));
	rev.setDate(a1time(QDateTime::currentDateTimeUtc()));
	more << rev;
	QCOMPARE(errorCode([ca, &more] { ca->mergeRevList(more); }),
		QString("database_error"));
	QString result = crl(ca);
	QVERIFY2(result.startsWith("error: database_error "), CCHAR(result));

	QVERIFY(sql("DROP VIEW temp.revocations"));
	QCOMPARE(number("SELECT COUNT(*) FROM revocations"), 2LL);
}

void test_service_revocation_table::failingBaseline()
{
	pki_x509 *ca = issue("Root", nullptr);
	revoke(issue("alice", ca));
	revoke(issue("bob", ca));
	QSqlQuery last("SELECT MAX(serial) FROM revocations");
	QVERIFY(last.next());
	QString bob = last.value(0).toString();
	last.finish();
	qint64 entries = number("SELECT COUNT(*) FROM audit_log");
	QVERIFY(failingRevocations(bob));

	QCOMPARE(errorCode([] { AuditLog::writeBaseline(); }),
		QString("database_error"));
	QVERIFY(sql("DROP VIEW temp.revocations"));
	QCOMPARE(number("SELECT COUNT(*) FROM audit_log"), entries);
}

/* A renewal must not forget the profile of the certificate it replaces */
void test_service_revocation_table::failingProfileOfRenewal()
{
	pki_x509 *ca = issue("Root", nullptr);
	pki_x509 *alice = issue("alice", ca);
	QVERIFY(sql(QString("CREATE TEMP VIEW issued_profiles AS SELECT "
		"%1 AS item, %2 AS profile, 1 AS version, '' AS policy_names")
		.arg(alice->getSqlItemId().toLongLong()).arg(overflow)));

	RenewalSpec spec;
	spec.predecessor = alice;
	QCOMPARE(errorCode([&spec] { spec.issuanceSpec(); }),
		QString("database_error"));
	QVERIFY(sql("DROP VIEW temp.issued_profiles"));
}

/* Settings decide what is signed and how: a part of them is an error */
void test_service_revocation_table::failingReadOfSettings()
{
	QVERIFY(sql("INSERT INTO settings (key_, value) "
		"VALUES ('zz_fault', '')"));
	QVERIFY(sql(QString("CREATE TEMP VIEW settings AS SELECT key_, CASE "
		"WHEN key_='zz_fault' THEN %1 ELSE value END AS value "
		"FROM main.settings").arg(overflow)));

	QCOMPARE(errorCode([] { Settings.clear(); }),
		QString("database_error"));
	QVERIFY(sql("DROP VIEW temp.settings"));
	Settings.clear();
}

/* The declaration of the table certs, and that of the one with a column
 * cert that fails on one row; the stored values are those of the old one.
 * Kept in the file, so it holds after the database is opened again */
static const char certColumn[] = "cert TEXT";

static QString failingColumn(qint64 item)
{
	return QString("cert_raw TEXT, cert TEXT AS (CASE WHEN item=%1 THEN "
		"%2 ELSE cert_raw END)").arg(item).arg(overflow);
}

static bool replaceInSchema(const QString &from, const QString &to)
{
	auto quoted = [](QString s) { return "'" + s.replace("'", "''") + "'"; };
	QSqlQuery q;
	return q.exec("PRAGMA writable_schema=ON") &&
		q.exec(QString("UPDATE sqlite_master SET sql=replace(sql, %1, %2) "
			"WHERE type='table' AND name='certs'")
			.arg(quoted(from), quoted(to))) &&
		q.exec("PRAGMA writable_schema=RESET");
}

bool test_service_revocation_table::failingCertificateColumn(qint64 item)
{
	failed = item;
	return replaceInSchema(certColumn, failingColumn(item));
}

bool test_service_revocation_table::workingCertificateColumn()
{
	return replaceInSchema(failingColumn(failed), certColumn);
}

/* The database opens and the keys can be saved, but nothing is signed
 * with a part of the certificates */
void test_service_revocation_table::loadFailureRefusesSignatures()
{
	pki_x509 *ca = issue("Root", nullptr);
	issue("alice", ca);
	pki_x509 *bob = issue("bob", ca);
	QVERIFY(failingCertificateColumn(bob->getSqlItemId().toLongLong()));

	warning->expectMessage("could not be loaded");
	reopenDatabase();
	QVERIFY(Database.isOpen());
	ca = static_cast<pki_x509 *>(certs()->getByName("Root"));
	QVERIFY(ca);
	pki_evp *key = static_cast<pki_evp *>(
		Database.model<db_key>()->getByName("Root key"));
	QVERIFY(key);
	EVP_PKEY *pkey = key->decryptKey();
	QVERIFY(pkey);
	EVP_PKEY_free(pkey);

	QString result = crl(ca);
	QVERIFY2(result.startsWith("error: database_damaged "), CCHAR(result));
	QCOMPARE(errorCode([this, ca] { issue("carol", ca); }),
		QString("database_damaged"));
	/* the checks after each test read every certificate */
	QVERIFY(workingCertificateColumn());
}

void test_service_revocation_table::reloadFailureKeepsObjects()
{
	pki_x509 *ca = issue("Root", nullptr);
	issue("alice", ca);
	pki_x509 *bob = issue("bob", ca);
	auto count = [] {
		return Store.getAll<pki_x509>().size();
	};
	int before = count();
	QCOMPARE(before, 3);
	QVERIFY(failingCertificates("cert", bob));

	/* the message must not come while the model is being reset: a
	 * dialog there lets the views paint a part of it */
	int inReset = 0, reportedInReset = -1;
	auto begun = connect(certs(), &db_base::modelAboutToBeReset,
			[&inReset] { inReset++; });
	auto ended = connect(certs(), &db_base::modelReset,
			[&inReset] { inReset--; });
	warning->onMessage = [&] { reportedInReset = inReset; };
	warning->expectMessage("could not be loaded");
	certs()->reloadContainer(QList<enum pki_type>() << x509);
	warning->onMessage = nullptr;
	disconnect(begun);
	disconnect(ended);

	QCOMPARE(reportedInReset, 0);
	QCOMPARE(count(), before);
	QCOMPARE(certs()->getByName("bob"), static_cast<pki_base *>(bob));
	QString result = crl(ca);
	QVERIFY2(result.startsWith("error: database_damaged "), CCHAR(result));
	QVERIFY(sql("DROP VIEW temp.certs"));
}

/* The objects that a failed reload keeps stay where the tree had them */
void test_service_revocation_table::reloadFailureKeepsTree()
{
	pki_x509 *ca = issue("Root", nullptr);
	pki_x509 *alice = issue("alice", ca);
	pki_x509 *bob = issue("bob", ca);
	QVERIFY(failingCertificates("cert", alice));

	warning->expectMessage("could not be loaded");
	certs()->reloadContainer(QList<enum pki_type>() << x509);

	QCOMPARE(certs()->rowCount(QModelIndex()), 1);
	QModelIndex root = certs()->index(0, 0, QModelIndex());
	QCOMPARE(certs()->rowCount(root), 2);
	for (pki_x509 *c : { alice, bob }) {
		QCOMPARE(c->getParent(), static_cast<pki_base *>(ca));
		QCOMPARE(certs()->parent(certs()->index(c)), root);
	}
	QVERIFY(sql("DROP VIEW temp.certs"));
}

/* A CRL or certificate that comes in while a part is missing may find no
 * CA, and its revocations would never reach the table */
void test_service_revocation_table::importRefusedAfterLoadFailure()
{
	pki_x509 *ca = issue("Root", nullptr);
	pki_x509 *alice = issue("alice", ca);
	revoke(alice);
	pki_crl *stored = crls()->newCrl(ctx, crljob(ca));
	QByteArray der = stored->i2d();
	QByteArray certDer = alice->i2d();
	QVERIFY(failingCertificateColumn(alice->getSqlItemId().toLongLong()));
	warning->expectMessage("could not be loaded");
	reopenDatabase();

	pki_crl *again = new pki_crl("again");
	again->d2i(der);
	QCOMPARE(errorCode([again] { crls()->insert(again); }),
		QString("database_damaged"));
	delete again;
	pki_x509 *cert = new pki_x509();
	cert->d2i(certDer);
	QCOMPARE(errorCode([cert] { certs()->insert(cert); }),
		QString("database_damaged"));
	delete cert;
	QVERIFY(workingCertificateColumn());
}

/* SQLite alone has storage classes of its own; MariaDB hands out the text
 * of a column with a binary collation as bytes */
void test_service_revocation_table::damagedRowPerDriver()
{
	QVERIFY(IssuerState::damagedRow(1, QByteArray("0A"), true));
	QVERIFY(!IssuerState::damagedRow(1, QByteArray("0A"), false));
	QVERIFY(!IssuerState::damagedRow(1, QString("-0a"), true));
	QVERIFY(IssuerState::damagedRow(QVariant(), QString("0A"), false));
	QVERIFY(IssuerState::damagedRow(1, QByteArray("0Z"), false));
}

/* Each reader that decides something reports a read that fails part way.
 * The view fails on its second row. */
void test_service_revocation_table::failingReadOfDecidingReaders_data()
{
	QTest::addColumn<QString>("reader");

	for (const char *reader : { "lookup", "searchIssuer", "assignments",
				"ids", "caSet", "revokedElsewhere",
				"policy revocations", "policy certificates",
				"issuer load", "removeSigner",
				"profile update", "policy remove", "layout" })
		QTest::newRow(reader) << reader;
}

void test_service_revocation_table::failingReadOfDecidingReaders()
{
	QFETCH(QString, reader);
	pki_x509 *ca = issue("Root", nullptr);
	pki_x509 *alice = issue("alice", ca);
	const QString fault = QString("CASE WHEN n=2 THEN %1 ELSE 0 END")
				.arg(overflow);
	QString code;
	/* the checks after each test read the tables themselves */
	auto restore = qScopeGuard([] {
		for (const char *view : { "certs", "settings", "revocations",
					"assignments", "issued_profiles" }) {
			QSqlQuery q;
			q.exec(QString("DROP VIEW IF EXISTS temp.%1")
					.arg(view));
		}
	});

	if (reader == "assignments") {
		QVERIFY(sql(QString("CREATE TEMP VIEW assignments AS SELECT "
			"'ca' AS owner_type, '%1' AS owner, 'policy' AS kind, "
			"'p' || n || %2 AS name FROM (SELECT 1 AS n UNION ALL "
			"SELECT 2)").arg(ca->getSqlItemId().toLongLong())
			.arg(fault)));
		code = errorCode([ca] {
			ProfileStore::assigned(ca, "policy");
		});
	} else if (reader == "lookup") {
		QVERIFY(sql(QString("CREATE TEMP VIEW takeys AS SELECT "
			"%1 AS item, %2 AS value FROM (SELECT 1 AS n UNION ALL "
			"SELECT 2)").arg(ca->getSqlItemId().toLongLong())
			.arg(fault)));
		code = errorCode([] {
			Store.sqlSELECTpki<pki_x509>(
				"SELECT item, value FROM takeys");
		});
	} else if (reader == "searchIssuer") {
		/* a second CA of the same name: the search fails at its
		 * row, the second one it reads */
		pki_x509 *twin = issue("Root", nullptr);
		QVERIFY(failingCertificates("ca", twin));
		code = errorCode([alice] { alice->searchIssuer(); });
	} else if (reader == "ids" || reader == "removeSigner") {
		/* a second generation of the CA: name and key alike */
		pki_x509 *twin = issue("Root", nullptr, ca->getRefKey());
		QVERIFY(failingCertificates("ca", twin));
		if (reader == "ids") {
			code = errorCode([ca] { IssuerState::ids(ca); });
		} else {
			/* runs in handlers: nothing is thrown, but nothing
			 * is signed any more */
			QCOMPARE(errorCode([ca] { crls()->removeSigner(ca); }),
				QString("no error"));
			QVERIFY(database_model::load_incomplete);
			return;
		}
	} else if (reader == "caSet") {
		/* markerCurrent() reads the certificates for the CA set
		 * only, so no later reader reports instead of it */
		pki_x509 *twin = issue("Root", nullptr);
		QVERIFY(failingCertificates("ca", twin));
		code = errorCode([] { IssuerState::markerCurrent(nullptr); });
	} else if (reader == "revokedElsewhere") {
		pki_x509 *bob = issue("bob", ca);
		pki_x509 *twin = issue("Root", nullptr, ca->getRefKey());
		revoke(alice);
		revoke(bob);
		/* both revoked for the other generation only, not for the
		 * one their row names as issuer */
		QVERIFY(sql(QString("DELETE FROM revocations WHERE caId IN "
			"(SELECT issuer FROM certs WHERE item IN (%1, %2))")
			.arg(alice->getSqlItemId().toLongLong())
			.arg(bob->getSqlItemId().toLongLong())));
		QVERIFY(twin);
		QCOMPARE(IssuerState::revokedElsewhere().size(), 2);
		QVERIFY(failingCertificates("serial", bob));
		code = errorCode([] { IssuerState::revokedElsewhere(); });
	} else if (reader == "issuer load") {
		QVERIFY(failingCertificates("issuer", alice));
		warning->expectMessage("could not be loaded");
		certs()->reloadContainer(QList<enum pki_type>() << x509);
		QVERIFY(database_model::load_incomplete);
		return;
	} else if (reader == "policy remove") {
		ProfileStore::create(ctx, "policy",
				QJsonDocument::fromJson(uniquePolicy).object());
		QVERIFY(sql(QString("CREATE TEMP VIEW issued_profiles "
			"AS SELECT 'x' || n || %1 AS policy_names "
			"FROM (SELECT 1 AS n UNION ALL SELECT 2)")
			.arg(fault)));
		code = errorCode([this] {
			ProfileStore::remove(ctx, "policy", "unique", 1);
		});
	} else if (reader.startsWith("policy ")) {
		/* the check alone: an issuance reads the same tables again
		 * and would report instead of it */
		revoke(issue("carol", ca));
		pki_x509 *bob = issue("bob", ca);
		revoke(bob);
		Policy policy = Policy::fromJson(
			QJsonDocument::fromJson(uniquePolicy).object());
		IssuanceSpec spec;
		spec.signer = ca;
		spec.predecessor = alice;
		auto check = [&] { policy.check(spec, alice, { ca }); };
		QCOMPARE(errorCode(check), QString("no error"));
		if (reader == "policy revocations")
			/* a column the check reads, in the second row */
			QVERIFY(sql(QString("CREATE TEMP VIEW revocations "
				"AS SELECT caId, CASE WHEN serial='%1' THEN %2 "
				"ELSE serial END AS serial, date, invaldate, "
				"crlNo, reasonBit FROM main.revocations")
				.arg(bob->getSerial().toHex()).arg(overflow)));
		else
			QVERIFY(failingCertificates("cert", bob));
		code = errorCode(check);
	} else if (reader == "profile update") {
		QFile f(SERVICE_TEST_DATA "/profiles/generic/xca-tls-client.json");
		QVERIFY(f.open(QIODevice::ReadOnly));
		QJsonObject doc = QJsonDocument::fromJson(f.readAll()).object();
		ProfileStore::create(ctx, "profile", doc);
		QVERIFY(sql(QString("CREATE TEMP VIEW assignments AS SELECT "
			"'ca' AS owner_type, CASE WHEN n=2 THEN %1 ELSE '%2' END "
			"AS owner, 'profile' AS kind, '%3' AS name FROM "
			"(SELECT 1 AS n UNION ALL SELECT 2)").arg(overflow)
			.arg(ca->getSqlItemId().toLongLong())
			.arg(doc["id"].toString())));
		code = errorCode([this, doc] {
			ProfileStore::update(ctx, "profile", doc);
		});
	} else {
		/* the column layout, saved also by the destructor */
		QVERIFY(sql(QString("CREATE TEMP VIEW settings AS SELECT "
			"'k' || n || %1 AS key_, '' AS value FROM (SELECT 1 AS n "
			"UNION ALL SELECT 2)").arg(fault)));
		/* forgets the settings and cannot read them again */
		QCOMPARE(errorCode([] { Settings.clear(); }),
			QString("database_error"));
		QCOMPARE(errorCode([] { certs()->saveHeaderState(); }),
			QString("no error"));
		QVERIFY(sql("DROP VIEW settings"));
		Settings.clear();
		return;
	}
	QCOMPARE(code, QString("database_error"));
}

XCA_SERVICE_TEST_MAIN(test_service_revocation_table)
#include "test_service_revocation_table.moc"
