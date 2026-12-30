/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2023 Christian Hohnstaedt.
 *
 * All rights reserved.
 */

#include <QScopeGuard>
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
    void plainIsUtc();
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

/* BTD-355: the text is UTC in every zone; 02:30 on 28 March 2027 does not
 * exist in the local time of Berlin */
void test_asn1time::plainIsUtc()
{
#if !defined(Q_OS_WIN32)
	const QByteArray zone = qgetenv("TZ");
	setenv("TZ", "Europe/Berlin", 1);
	tzset();
	auto restore = qScopeGuard([&zone]() {
		if (zone.isNull())
			unsetenv("TZ");
		else
			setenv("TZ", zone.constData(), 1);
		tzset();
	});
	/* without the time zone data the test would prove nothing. On
	 * Windows it proves something only in a zone that skips one of
	 * the times below */
	QCOMPARE(QDateTime(QDate(2027, 7, 1), QTime(12, 0)).offsetFromUtc(),
		7200);
#endif
	for (const char *t : { "20270328023000Z", "20271031023000Z",
			"20270701120000Z", "19500101000000Z" }) {
		a1time a{ QString(t) };
		QVERIFY(a.isValid());
		QCOMPARE(a.toPlain(), QString(t));
		QCOMPARE(a1time(a.get()).toPlain(), QString(t));
	}
	QCOMPARE(a1time(QString("20270328023000Z")).toSecsSinceEpoch(),
		Q_INT64_C(1806201000));
	QVERIFY(a1time(QString("99991231235959Z")).isUndefined());
	for (const char *t : { "", "20270328", "20270328023000", "junk",
			"20270328023000ZZ", "20271328023000Z",
			"20270328253000Z", "270328023000Z", "2027032802300 Z",
			"20270230023000Z", "20270328240000Z",
			"20270328023060Z", "+0270328023000Z",
			"20270328+23000Z", "20270328023000z",
			"\u0662\u0660270328023000Z" }) {
		a1time a;
		QCOMPARE(a.fromPlain(QString::fromUtf8(t)), -1);
		QVERIFY2(!a.isValid(), t);
	}
	a1time a;
	QCOMPARE(a.fromPlain("20270328023000Z"), 0);
	QCOMPARE(a.fromPlain("99991231235959Z"), 0);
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
