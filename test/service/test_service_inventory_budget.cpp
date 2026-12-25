/* vi: set sw=4 ts=4:
 *
 * The time budget of the inventory filters (BTD-162, decision 8): over
 * 10,000 certificates the backfill of their filter columns takes under 60 s
 * and the first page (limit 100) of every single-field filter and of a
 * combined one under 200 ms. The certificates are copies of one issued
 * certificate (rows of items and certs), the filter columns then spread
 * over validity, key types and revocations, so that every filter selects a
 * part. The times are printed (stdout, "budget ...") for the run record.
 *
 * BXC_INVENTORY_BUDGET_N sets another count (100000 for the recorded
 * measurement of decision 8: printed, not asserted). Under ASan
 * (BXC_TEST_TIME_FACTOR) the budgets scale with the factor, over 1,000
 * certificates.
 */

#include <cstdio>

#include <QElapsedTimer>
#include <QJsonDocument>
#include <QSqlError>
#include <QSqlQuery>

#include <openssl/obj_mac.h>

#include "lib/audit.h"
#include "lib/cert_index.h"
#include "lib/db_key.h"
#include "lib/db_x509.h"
#include "lib/exception.h"
#include "lib/inventory_filter.h"
#include "lib/issuance.h"
#include "lib/pki_evp.h"
#include "lib/pki_x509.h"

#include "ServiceTestCase.h"

/* 1000 in the AddressSanitizer run: with the slow unwinder of dev.py the
 * backfill of 10,000 took 108 s alone and 438 s under parallel load, with
 * the fast one 8 s (5 s without ASan). What it measures there is the
 * unwinder; the memory checks need no more than two batches. */
#if defined(__SANITIZE_ADDRESS__)
static const int certCount = 1000;
#else
static const int certCount = 10000;
#endif

class test_service_inventory_budget : public ServiceTestCase
{
	Q_OBJECT

	ServiceContext ctx{ ServiceContext::cli, "os:service-test" };

	pki_x509 *issue(const QString &cn, pki_x509 *signer);
	static void exec(const QString &sql)
	{
		QSqlQuery q(QSqlDatabase::database());
		QVERIFY2(q.exec(sql), qPrintable(q.lastError().text() + ": " + sql));
	}
	static qint64 value(const QString &sql)
	{
		QSqlQuery q(QSqlDatabase::database());
		if (!q.exec(sql) || !q.next())
			return -1;
		return q.value(0).toLongLong();
	}

	/* one line of the run record on stdout (the harness drops qInfo) */
	static void record(const QString &line)
	{
		std::printf("%s\n", qPrintable(line));
		std::fflush(stdout);
	}

  private slots:
	void budget();
};

pki_x509 *test_service_inventory_budget::issue(const QString &cn, pki_x509 *signer)
{
	IssuanceSpec spec;
	spec.name = cn;
	spec.subject.addEntryByNid(NID_commonName, cn);
	spec.key = Database.model<db_key>()->newKey(keyjob("EC:prime256v1"),
						     cn + " key");
	spec.signer = signer;
	spec.notBefore = a1time(QDateTime::currentDateTimeUtc().addDays(-1));
	spec.notAfter = a1time(QDateTime::currentDateTimeUtc().addDays(400));
	spec.hashAlgo = digest(NID_sha256);
	spec.extensions.basicCA = signer ? ExtensionSpec::bc_not_ca :
					   ExtensionSpec::bc_ca;
	if (!signer)
		spec.extensions.keyUsage << "keyCertSign" << "cRLSign";
	if (signer)
		spec.extensions.subjectAltName = "DNS:" + cn;
	try {
		return Database.model<db_x509>()->newCert(ctx, spec);
	} catch (errorEx &e) {
		qWarning() << e.getString();
		return nullptr;
	}
}

void test_service_inventory_budget::budget()
{
	int n = qEnvironmentVariableIsSet("BXC_INVENTORY_BUDGET_N") ?
		qEnvironmentVariableIntValue("BXC_INVENTORY_BUDGET_N") : certCount;
	int factor = qMax(1, qEnvironmentVariableIntValue("BXC_TEST_TIME_FACTOR"));
	bool assertBudget = n <= 10000;
	pki_x509 *ca = issue("Budget CA", nullptr);
	pki_x509 *leaf = issue("budget.example", ca);
	QVERIFY(ca && leaf);
	qint64 leafId = leaf->getSqlItemId().toLongLong();
	qint64 caId = ca->getSqlItemId().toLongLong();

	/* n copies of the leaf, without filter columns */
	exec("BEGIN");
	exec(QString("WITH RECURSIVE k(i) AS (SELECT 1 UNION ALL SELECT i + 1 "
		"FROM k WHERE i < %1) INSERT INTO items (name, type, source, date, "
		"comment, stamp, del) SELECT 'bulk-' || i, 3, 0, date, '', 0, 0 "
		"FROM k, (SELECT date FROM items WHERE id = %2)").arg(n).arg(leafId));
	exec(QString("INSERT INTO certs (item, hash, iss_hash, serial, issuer, ca, "
		"cert) SELECT i.id, c.hash, c.iss_hash, printf('%X', i.id), "
		"c.issuer, 0, c.cert FROM items i, (SELECT * FROM certs WHERE "
		"item = %1) c WHERE i.name LIKE 'bulk-%'").arg(leafId));
	exec("COMMIT");
	QCOMPARE(CertIndex::missing(), n);

	QElapsedTimer t;
	t.start();
	int batches = 0;
	QCOMPARE(CertIndex::backfill(500, &batches), n);
	qint64 backfillMs = t.elapsed();
	record(QString("budget backfill n=%1 ms=%2 batches=%3")
		.arg(n).arg(backfillMs).arg(batches));
	if (assertBudget)
		QVERIFY2(backfillMs < 60000 * factor, qPrintable(
			QString("backfill of %1 took %2 ms").arg(n).arg(backfillMs)));

	/* spread the columns: validity over 1000 days, three key types and
	 * sizes, every 50th revoked */
	qint64 now = QDateTime::currentDateTimeUtc().toSecsSinceEpoch();
	exec("BEGIN");
	exec(QString("UPDATE cert_index SET not_after = %1 + (item % 1000 - 500) "
		"* 86400, key_type = CASE item % 3 WHEN 0 THEN 'RSA' WHEN 1 THEN "
		"'EC' ELSE 'ED25519' END, key_bits = CASE item % 3 WHEN 0 THEN "
		"2048 WHEN 1 THEN 256 ELSE 256 END WHERE item IN (SELECT id FROM "
		"items WHERE name LIKE 'bulk-%')").arg(now));
	exec(QString("INSERT INTO revocations (caId, serial, date, invaldate, "
		"crlNo, reasonBit) SELECT %1, serial, '', '', 0, 0 FROM certs "
		"WHERE item IN (SELECT id FROM items WHERE name LIKE 'bulk-%') AND "
		"item % 50 = 0").arg(caId));
	exec("COMMIT");

	QDateTime nowDt = QDateTime::currentDateTimeUtc();
	QList<QPair<QString, QByteArray>> filters {
		{ "status valid", "{\"status\": [\"valid\"]}" },
		{ "status expired", "{\"status\": [\"expired\"]}" },
		{ "status revoked", "{\"status\": [\"revoked\"]}" },
		{ "expires before +30d", QString("{\"expires_before\": \"%1\"}")
			.arg(nowDt.addDays(30).toString(Qt::ISODate)).toUtf8() },
		{ "expires after +300d", QString("{\"expires_after\": \"%1\"}")
			.arg(nowDt.addDays(300).toString(Qt::ISODate)).toUtf8() },
		{ "ca", QString("{\"ca\": %1}").arg(caId).toUtf8() },
		{ "key type RSA", "{\"key_type\": [\"RSA\"]}" },
		{ "key bits 2048", "{\"key_bits_min\": 2048}" },
		{ "subject", "{\"subject\": \"CN=budget.example\"}" },
		{ "subject contains", "{\"subject_contains\": \"budget\"}" },
		{ "san", "{\"san\": \"budget.example\"}" },
		{ "profile", "{\"profile\": \"none\"}" },
		{ "combined", QString("{\"ca\": %1, \"status\": [\"valid\"], "
			"\"key_type\": [\"RSA\"], \"expires_before\": \"%2\"}")
			.arg(caId).arg(nowDt.addDays(200).toString(Qt::ISODate))
			.toUtf8() },
	};
	for (const auto &f : filters) {
		InventoryFilter filter = InventoryFilter::fromJson("certificates",
			QJsonDocument::fromJson(f.second).object());
		t.restart();
		QList<qint64> page = filter.page(0, 100, QString(), now);
		qint64 ms = t.elapsed();
		record(QString("budget filter '%1' n=%2 ms=%3 "
			"first_page=%4").arg(f.first).arg(n).arg(ms).arg(page.size()));
		if (assertBudget)
			QVERIFY2(ms < 200 * factor, qPrintable(QString(
				"filter '%1' took %2 ms over %3 certificates")
				.arg(f.first).arg(ms).arg(n)));
	}
	/* the whole list: page by page as REST reads it, each page a new
	 * query, and at once as the command line does (review of xca#220, L2) */
	InventoryFilter valid = InventoryFilter::fromJson("certificates",
		QJsonDocument::fromJson("{\"status\": [\"valid\"]}").object());
	t.restart();
	QList<qint64> paged, part;
	do {
		part = valid.page(paged.isEmpty() ? 0 : paged.last(), 100,
				QString(), now);
		paged << part;
	} while (part.size() == 100);
	qint64 pagedMs = t.restart();
	QCOMPARE(valid.page(0, 0x7fffffff, QString(), now), paged);
	record(QString("budget list n=%1 found=%2 paged_ms=%3 at_once_ms=%4")
		.arg(n).arg(paged.size()).arg(pagedMs).arg(t.elapsed()));
	/* the filters select what the spread says */
	QCOMPARE(InventoryFilter::fromJson("certificates", QJsonDocument::fromJson(
		"{\"status\": [\"revoked\"]}").object()).page(0, 1000000,
		QString(), now).size(), int(value("SELECT count(*) FROM revocations "
		"WHERE serial IN (SELECT serial FROM certs WHERE item IN (SELECT id "
		"FROM items WHERE name LIKE 'bulk-%'))")));
}

XCA_SERVICE_TEST_MAIN(test_service_inventory_budget)
#include "test_service_inventory_budget.moc"
