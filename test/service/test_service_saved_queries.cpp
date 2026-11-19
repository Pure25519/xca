/* vi: set sw=4 ts=4:
 *
 * Saved queries of the inventory filters (BTD-162): save, list, get, run
 * and delete, their audit entries, and the refusals (invalid_query_name,
 * query_exists, unknown_query, invalid_filter), each with its failure
 * entry and nothing stored.
 */

#include <QJsonArray>
#include <QJsonDocument>
#include <QSqlQuery>

#include "lib/audit.h"
#include "lib/exception.h"
#include "lib/inventory_filter.h"
#include "lib/saved_queries.h"

#include "ServiceTestCase.h"

class test_service_saved_queries : public ServiceTestCase
{
	Q_OBJECT

	ServiceContext ctx{ ServiceContext::cli, "os:service-test" };

	static InventoryFilter filter(const QString &collection, const char *json)
	{
		return InventoryFilter::fromJson(collection,
				QJsonDocument::fromJson(json).object());
	}
	template <class F>
	static QString code(F f)
	{
		try {
			f();
			return "<ok>";
		} catch (serviceError &e) {
			return e.code;
		}
	}
	static int rows()
	{
		QSqlQuery q(QSqlDatabase::database());
		q.exec("SELECT count(*) FROM saved_queries");
		return q.next() ? q.value(0).toInt() : -1;
	}

  private slots:
	void saveListGetDelete();
	void auditEntries();
	void refusals_data();
	void refusals();
	void duplicateAndUnknown();
	void changedRowIsInvalidFilter();
};

void test_service_saved_queries::saveListGetDelete()
{
	SavedQueries::save(ctx, "expiring-rsa", filter("certificates",
		"{\"key_type\": [\"RSA\"], \"status\": [\"valid\"]}"));
	SavedQueries::save(ctx, "unused-keys", filter("keys", "{\"used\": false}"));
	QList<SavedQueries::Query> all = SavedQueries::list();
	QCOMPARE(all.size(), 2);
	QCOMPARE(all[0].name, QString("expiring-rsa"));
	QCOMPARE(all[1].name, QString("unused-keys"));
	QJsonObject j = all[0].toJson();
	QCOMPARE(j["collection"].toString(), QString("certificates"));
	QCOMPARE(QJsonDocument(j["filter"].toObject()).toJson(QJsonDocument::Compact),
		QByteArray("{\"key_type\":[\"RSA\"],\"status\":[\"valid\"]}"));
	QCOMPARE(j["created_by"].toString(), QString("os:service-test"));
	QVERIFY(j["created"].toString().endsWith("Z"));
	SavedQueries::Query q = SavedQueries::get("unused-keys");
	QCOMPARE(q.filter.collection, QString("keys"));
	QCOMPARE(q.filter.toJson()["used"].toBool(), false);
	SavedQueries::remove(ctx, "unused-keys");
	QCOMPARE(SavedQueries::list().size(), 1);
	QCOMPARE(rows(), 1);
}

void test_service_saved_queries::auditEntries()
{
	SavedQueries::save(ctx, "q1", filter("crls", "{}"));
	AuditEntry save = AuditLog::entries().last();
	QCOMPARE(save.action, QString("query.save"));
	QCOMPARE(save.objectType, QString("query"));
	QCOMPARE(save.objectId, QString("q1"));
	QCOMPARE(save.result, QString("success"));
	QCOMPARE(save.params.value("name").toString(), QString("q1"));
	QCOMPARE(save.params.value("collection").toString(), QString("crls"));
	SavedQueries::remove(ctx, "q1");
	AuditEntry del = AuditLog::entries().last();
	QCOMPARE(del.action, QString("query.delete"));
	QCOMPARE(del.objectId, QString("q1"));
	QCOMPARE(del.result, QString("success"));
	AuditVerifyResult r = AuditLog::verify();
	QVERIFY2(r.ok(), r.toJson().constData());
}

void test_service_saved_queries::refusals_data()
{
	QTest::addColumn<QString>("name");
	QTest::newRow("empty") << "";
	QTest::newRow("upper case") << "Expiring";
	QTest::newRow("space") << "a b";
	QTest::newRow("leading dash") << "-a";
	QTest::newRow("too long") << QString(65, 'a');
	QTest::newRow("slash") << "a/b";
}

void test_service_saved_queries::refusals()
{
	QFETCH(QString, name);
	int entries = AuditLog::entries().size();
	QCOMPARE(code([&]() { SavedQueries::save(ctx, name,
		filter("keys", "{}")); }), QString("invalid_query_name"));
	QCOMPARE(rows(), 0);
	QCOMPARE(AuditLog::entries().size(), entries + 1);
	QCOMPARE(AuditLog::entries().last().result, QString("failure"));
	QCOMPARE(AuditLog::entries().last().errorCode, QString("invalid_query_name"));
}

void test_service_saved_queries::duplicateAndUnknown()
{
	SavedQueries::save(ctx, "dup", filter("keys", "{}"));
	QCOMPARE(code([&]() { SavedQueries::save(ctx, "dup",
		filter("crls", "{}")); }), QString("query_exists"));
	QCOMPARE(SavedQueries::get("dup").filter.collection, QString("keys"));
	QCOMPARE(code([&]() { SavedQueries::remove(ctx, "none"); }),
		 QString("unknown_query"));
	QCOMPARE(AuditLog::entries().last().errorCode, QString("unknown_query"));
	QCOMPARE(code([&]() { SavedQueries::get("none"); }),
		 QString("unknown_query"));
	QCOMPARE(rows(), 1);
	/* the longest name */
	QCOMPARE(code([&]() { SavedQueries::save(ctx, QString(64, 'z'),
		filter("keys", "{}")); }), QString("<ok>"));
}

/* A row changed behind the lib's back is checked again when it is read */
void test_service_saved_queries::changedRowIsInvalidFilter()
{
	SavedQueries::save(ctx, "edited", filter("keys", "{}"));
	QSqlQuery q(QSqlDatabase::database());
	QVERIFY(q.exec("UPDATE saved_queries SET filter = '{\"colour\": 1}' "
		"WHERE name = 'edited'"));
	QCOMPARE(code([&]() { SavedQueries::get("edited"); }),
		 QString("invalid_filter"));
}

XCA_SERVICE_TEST_MAIN(test_service_saved_queries)
#include "test_service_saved_queries.moc"
