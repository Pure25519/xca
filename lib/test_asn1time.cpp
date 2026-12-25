/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2023 Christian Hohnstaedt.
 *
 * All rights reserved.
 */

#include <QTest>
#include <QLocale>
#include <QTimeZone>

#include "asn1time.h"

#include <stdlib.h>
       #include <time.h>
class test_asn1time: public QObject
{
    Q_OBJECT
    static QString withoutZone(const QString &pretty);
private slots:
    void construct_op();
    void output();
    void reassigned();
};

void test_asn1time::construct_op()
{
	a1time b, a("20191125153015Z");
	QVERIFY(a.isValid());
	QVERIFY(!a.isUndefined());
	QVERIFY(b != a);
	QVERIFY(b > a);
	b = a;
	QCOMPARE(b , a);
	a1time c(a.get());
	QCOMPARE(c , a);
	a1time d(a.get_utc());
	QCOMPARE(d , a.toUTC());
}

/* the ASN1_TIME an a1time handed out must not survive an assignment */
void test_asn1time::reassigned()
{
	a1time t("20260101000000Z");
	QVERIFY(t.get());
	t = a1time("20270101000000Z");
	/* with the dangling pointer this used and freed it again */
	a1time u(t.get());
	QCOMPARE(u, t);
	t = a1time("20280101000000Z");
}

void test_asn1time::output()
{
	QLocale::setDefault(QLocale::C);
#if !defined(Q_OS_WIN32)
	setenv("TZ","UTC", 1);
	tzset();
#endif

	a1time a("20191125153015Z");

	QCOMPARE(a.toString("yyyy MM"), "2019 11");
	QCOMPARE(a.toSortable(), "2019-11-25");

	QCOMPARE(a.toPlain(),  "20191125153015Z");
	QCOMPARE(a.toPlainUTC(), "191125153015Z");

#if !defined(Q_OS_WIN32)
	a.setTimeZone(QTimeZone("UTC"));
	QCOMPARE(withoutZone(a.toPretty()), "Monday, 25 November 2019 15:30:15");

	a.setTimeZone(QTimeZone("Europe/Berlin"));
	QCOMPARE(withoutZone(a.toPretty()), "Monday, 25 November 2019 14:30:15");

	a.setTimeZone(QTimeZone("UTC+07:00"));
	QCOMPARE(withoutZone(a.toPretty()), "Monday, 25 November 2019 08:30:15");
#endif
}

/* The abbreviation of the UTC zone is "GMT" or "UTC",
 * depending on the Qt and ICU versions. Accept both. */
QString test_asn1time::withoutZone(const QString &pretty)
{
	if (pretty.endsWith(" GMT") || pretty.endsWith(" UTC"))
		return pretty.chopped(4);
	return pretty;
}

QTEST_MAIN(test_asn1time)
#include "test_asn1time.moc"
