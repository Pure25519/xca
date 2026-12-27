/* vi: set sw=4 ts=4:
 *
 * The program reads its objects with its own SELECT, not through the views
 * of the database file, and loads an item once even if a joined table has
 * a second row for it (BTD-372).
 */

#include <QSqlError>
#include <QSqlQuery>

#include <openssl/evp.h>
#include <openssl/x509.h>

#include "lib/audit.h"
#include "lib/database_model.h"
#include "lib/db_crl.h"
#include "lib/db_key.h"
#include "lib/db_x509.h"
#include "lib/issuance.h"
#include "lib/pki_crl.h"
#include "lib/pki_evp.h"
#include "lib/pki_x509.h"
#include "ServiceTestCase.h"

class test_service_views : public ServiceTestCase
{
	Q_OBJECT

	ServiceContext ctx{ ServiceContext::cli, "os:service-test" };

	static db_x509 *certs()
	{
		return Database.model<db_x509>();
	}
	static bool sql(const QString &statement)
	{
		QSqlQuery q;
		if (q.exec(statement))
			return true;
		qCritical() << statement << q.lastError().text();
		return false;
	}
	/* the view as the schema made it, but its result is empty, or
	 * lacks the objects with the name */
	static bool hideInView(const QString &view, const QString &name);
	pki_x509 *issue(const QString &cn, pki_x509 *signer);

  private slots:
	void cleanup();
	void alteredViewHidesNothing_data();
	void alteredViewHidesNothing();
	void secondRowOfAnItem_data();
	void secondRowOfAnItem();
	void unreadableFirstRow();
};

pki_x509 *test_service_views::issue(const QString &cn, pki_x509 *signer)
{
	QDateTime now = QDateTime::currentDateTimeUtc();
	IssuanceSpec spec;
	spec.name = cn;
	spec.subject.addEntryByNid(NID_commonName, cn);
	spec.key = Database.model<db_key>()->newKey(
			keyjob("EC:prime256v1"), cn + " key");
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

bool test_service_views::hideInView(const QString &view, const QString &name)
{
	QSqlQuery q(QString("SELECT sql FROM sqlite_master WHERE name='%1'")
			.arg(view));
	if (!q.next())
		return false;
	QString create = q.value(0).toString();
	q.finish();
	QString body = create.mid(create.indexOf(" AS ",
			0, Qt::CaseInsensitive) + 4);
	/* every view has the column name, the fifth of them */
	return sql("DROP VIEW " + view) && sql(QString(
		"CREATE VIEW %1 AS SELECT * FROM (%2) WHERE name<>'%3'")
		.arg(view, body, name));
}

void test_service_views::cleanup()
{
	database_model::refuse_schema_upgrade = false;
	ServiceTestCase::cleanup();
}

void test_service_views::alteredViewHidesNothing_data()
{
	QTest::addColumn<QString>("view");
	QTest::addColumn<QString>("hidden");
	QTest::addColumn<bool>("auditCheck");

	QTest::newRow("certificate") << "view_certs" << "bob" << false;
	QTest::newRow("certificate, audit check")
			<< "view_certs" << "bob" << true;
	QTest::newRow("key") << "view_public_keys" << "bob key" << false;
	QTest::newRow("CRL") << "view_crls" << "Root" << false;
}

void test_service_views::alteredViewHidesNothing()
{
	QFETCH(QString, view);
	QFETCH(QString, hidden);
	QFETCH(bool, auditCheck);
	pki_x509 *ca = issue("Root", nullptr);
	issue("bob", ca);
	Database.model<db_crl>()->newCrl(ctx, crljob(ca));
	QVERIFY(hideInView(view, hidden));

	database_model::refuse_schema_upgrade = auditCheck;
	reopenDatabase();
	pki_base *found = view == "view_certs" ?
			certs()->getByName(hidden) :
		view == "view_crls" ?
			Database.model<db_crl>()->getByName(hidden) :
			Database.model<db_key>()->getByName(hidden);
	QVERIFY(found);
}

void test_service_views::secondRowOfAnItem_data()
{
	QTest::addColumn<QString>("table");

	QTest::newRow("revocation") << "revocations";
	QTest::newRow("authority") << "authority";
	QTest::newRow("certificate, another issuer") << "certs";
}

/* A second row of a joined table makes a second row of the view result */
void test_service_views::secondRowOfAnItem()
{
	QFETCH(QString, table);
	pki_x509 *ca = issue("Root", nullptr);
	pki_x509 *alice = issue("alice", ca);
	certs()->revoke(ctx, alice, x509rev());
	qint64 id = alice->getSqlItemId().toLongLong();
	if (table == "certs") {
		qint64 other = issue("Other", nullptr)->getSqlItemId()
				.toLongLong();
		QVERIFY(sql("CREATE TEMP TABLE zz AS SELECT * FROM certs "
			"WHERE item=" + QString::number(id)));
		QVERIFY(sql("UPDATE zz SET issuer=" + QString::number(other)));
		QVERIFY(sql("INSERT INTO certs SELECT * FROM zz"));
	} else {
		QVERIFY(sql(QString("INSERT INTO %1 SELECT * FROM %1")
				.arg(table)));
	}
	if (table == "authority")
		QVERIFY(sql(QString("INSERT INTO authority (item) VALUES (%1), "
			"(%1)").arg(id)));

	reopenDatabase();
	ca = static_cast<pki_x509 *>(certs()->getByName("Root"));
	alice = static_cast<pki_x509 *>(certs()->getByName("alice"));
	QVERIFY(ca);
	QVERIFY(alice);
	const int certificates = table == "certs" ? 3 : 2;
	QVERIFY(alice->isRevoked());
	QCOMPARE(Store.getAll<pki_x509>().size(), certificates);
	QCOMPARE(alice->getParent(), static_cast<pki_base *>(ca));
	/* and after a reload */
	certs()->reloadContainer(QList<enum pki_type>() << x509);
	QCOMPARE(Store.getAll<pki_x509>().size(), certificates);
	QCOMPARE(alice->getParent(), static_cast<pki_base *>(ca));
}

/* The first of two rows of a certificate does not decode: the second one is
 * loaded */
void test_service_views::unreadableFirstRow()
{
	pki_x509 *ca = issue("Root", nullptr);
	pki_x509 *alice = issue("alice", ca);
	QString id = alice->getSqlItemId().toString();
	QVERIFY(sql("INSERT INTO certs SELECT * FROM certs WHERE item=" + id));
	QVERIFY(sql("UPDATE certs SET cert='AAAA' WHERE rowid=(SELECT "
		"MIN(rowid) FROM certs WHERE item=" + id + ")"));
	warning->expectMessage("cannot be read");
	reopenDatabase();
	QVERIFY(certs()->getByName("alice"));
}

XCA_SERVICE_TEST_MAIN(test_service_views)
#include "test_service_views.moc"
