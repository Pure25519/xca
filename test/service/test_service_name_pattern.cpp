/* vi: set sw=4 ts=4:
 *
 * The name patterns of enrollment registrations (BTD-356), without a
 * database: what NamePattern refuses to read and what a pattern matches.
 */

#include <QElapsedTimer>
#include <QtTest>

#include "lib/name_pattern.h"

static NamePattern parse(const QString &kind, const QString &pattern)
{
	if (kind == "uri")
		return NamePattern::ofUri(pattern);
	if (kind == "host")
		return NamePattern::ofHost(pattern);
	if (kind == "ip")
		return NamePattern::ofIp(pattern);
	return NamePattern::ofEmail(pattern);
}

class test_service_name_pattern : public QObject
{
	Q_OBJECT

  private slots:
	void parsing_data();
	void parsing();
	void matching_data();
	void matching();
	void everyName();
	void urisInCommon();
	void refusedMatchesNothing();
	void hostileValue();
};

void test_service_name_pattern::parsing_data()
{
	QTest::addColumn<QString>("kind");
	QTest::addColumn<QString>("pattern");
	QTest::addColumn<bool>("accepted");
	QString kind;
	auto row = [&](const QString &pattern, bool accepted) {
		QTest::addRow("%s '%s' (%d)", qPrintable(kind),
			qPrintable(pattern.left(60)), int(pattern.size()))
			<< kind << pattern << accepted;
	};

	kind = "uri";
	row("urn:bxc:lab:*", true);
	row("urn:bxc:lab:plc10", true);
	row("https://plc.example.org/a/*?q=*#*", true);
	row("urn:bxc:a%2a*", true);
	row("", false);
	row("*", false);
	row("no scheme*", false);
	row("*:bxc:lab", false);
	row("ur*:bxc:lab", false);
	row("urn:*", false);
	row("urn:*:lab", false);
	row("URN:bx*:lab", false);
	row("http://*.example.org/", false);
	row("http://plc*/a", false);
	row("http://plc.example.org:*/a", false);
	row("http://*@plc.example.org/", false);
	/* no normal form */
	row("urn:bxc:%41*", false);
	row("urn:bxc:%2*", false);
	row("urn:bxc:a b*", false);
	row("http://plc.example.org/../*", false);
	row("urn:x:" + QString("*-").repeated(8), true);
	row("urn:x:" + QString("*-").repeated(9), false);
	row("urn:x:" + QString("a").repeated(1018), true);
	row("urn:x:" + QString("a").repeated(1019), false);
	row("urn:x:*" + QString("a").repeated(1017), true);
	row("urn:x:*" + QString("a").repeated(1018), false);

	kind = "host";
	row("plc10.lab.example.org", true);
	row("*.lab.example.org", true);
	row("plc.*.example.org", true);
	row("*", true);
	row("", false);
	row("p*.example.org", false);
	row("**.example.org", false);
	row("lab.example.org.", false);
	row("*..example.org", false);
	row("web_1.example.org", false);
	row("*.10", false);
	row(QString("*.").repeated(8) + "org", true);
	row(QString("*.").repeated(9) + "org", false);

	kind = "ip";
	row("192.0.2.1", true);
	row("192.0.2.*", true);
	row("*.*.*.*", true);
	row("0.0.0.0/0", true);
	row("192.0.2.0/32", true);
	row("2001:db8::1", true);
	row("2001:db8::/128", true);
	row("", false);
	row("plc", false);
	row("192.0.2", false);
	row("192.0.*", false);
	row("192.0.2.1*", false);
	row("192.0.2.256", false);
	row("192.000.2.1", false);
	row("192.0.2.1 ", false);
	row("192.0.2.*/24", false);
	row("192.0.2.0/", false);
	row("192.0.2.0/08", false);
	row("192.0.2.0/+8", false);
	row("192.0.2.0/-0", false);
	row("192.0.2.0/33", false);
	row("2001:db8::/129", false);
	row("2001:db8::*", false);
	row("::ffff:192.0.2.*", false);

	kind = "email";
	row("alice@example.org", true);
	row("", false);
	row("*@example.org", false);
	row("a*@example.org", false);
	row("alice@*.example.org", false);
	row("alice", false);
	row("alice@@example.org", false);
}

void test_service_name_pattern::parsing()
{
	QFETCH(QString, kind);
	QFETCH(QString, pattern);
	QFETCH(bool, accepted);
	NamePattern p = parse(kind, pattern);
	QCOMPARE(p.ok(), accepted);
	QCOMPARE(p.why.isEmpty(), accepted);
}

void test_service_name_pattern::matching_data()
{
	QTest::addColumn<QString>("kind");
	QTest::addColumn<QString>("pattern");
	QTest::addColumn<QString>("value");
	QTest::addColumn<bool>("match");
	QString kind, pattern;
	int n = 0;
	auto row = [&](const QString &value, bool match) {
		QTest::addRow("%d %s %s '%s'", n++, qPrintable(kind),
			qPrintable(pattern), qPrintable(value))
			<< kind << pattern << value << match;
	};

	kind = "uri";
	pattern = "urn:bxc:lab:*";
	row("urn:bxc:lab:a", true);
	row("urn:bxc:lab:Plc-10.a_b~c", true);
	row("URN:BXC:lab:a", true);
	row("urn:bxc:LAB:a", false);
	row("urn:bxc:lab:", false);
	row("urn:bxc:lab", false);
	row("urn:bxc:lab:a:b", false);
	row("urn:bxc:lab:a/b", false);
	row("urn:bxc:lab:a?b", false);
	row("urn:bxc:lab:a#b", false);
	row("urn:bxc:lab:a%20b", false);
	row("urn:bxc:lab:%2A", false);
	row("urn:bxc:lab:*", false);
	row("urn:bxc:lab:a!", false);
	row("urn:bxc:lab:a b", false);
	row("urn:bxc:lab:ä", false);
	row(QString("urn:bxc:lab:a") + QChar(0), false);
	row("xurn:bxc:lab:a", false);
	row("", false);
	/* percent-encoding is compared in upper case */
	pattern = "urn:bxc:a%2ab:*";
	row("urn:bxc:a%2Ab:x", true);
	row("urn:bxc:a%2ab:x", true);
	row("urn:bxc:a*b:x", false);
	pattern = "urn:bxc:*-*-end";
	row("urn:bxc:a-b-end", true);
	row("urn:bxc:a-b-c-end", true);
	row("urn:bxc:--end", false);
	row("urn:bxc:a-b-end-", false);
	pattern = "urn:bxc:*ab";
	row("urn:bxc:abab", true);
	row("urn:bxc:ab", false);
	pattern = "urn:bxc:**";
	row("urn:bxc:ab", true);
	row("urn:bxc:a", false);
	pattern = "https://PLC.example.org:443/a/*";
	row("https://plc.example.org/a/b", true);
	row("https://plc.example.org:443/a/b", true);
	row("https://plc.example.org:8443/a/b", false);
	row("https://plc.example.org.evil.org/a/b", false);
	row("https://plc.example.org/a/..", false);
	row("https://plc.example.org/a/b/c", false);
	row("https://plc.example.org/a/", false);
	/* without '*': the same bytes, not the same normal form */
	pattern = "urn:bxc:Lab:plc";
	row("urn:bxc:Lab:plc", true);
	row("URN:bxc:Lab:plc", false);
	row("urn:BXC:Lab:plc", false);
	row("urn:bxc:lab:plc", false);
	row("urn:bxc:Lab:plc1", false);
	row("", false);

	kind = "host";
	pattern = "*.Lab.example.org";
	row("plc.lab.example.org", true);
	row("PLC.LAB.Example.ORG", true);
	row("lab.example.org", false);
	row("a.b.lab.example.org", false);
	row("plc.evillab.example.org", false);
	row("plc.lab.example.org.evil.org", false);
	row("*.lab.example.org", false);
	row("plc.lab.example.org.", false);
	row("web_1.lab.example.org", false);
	row(".lab.example.org", false);
	row("", false);
	pattern = "plc.*.example.org";
	row("plc.lab.example.org", true);
	row("hmi.lab.example.org", false);
	pattern = "*.münchen.example";
	row("a.xn--mnchen-3ya.example", true);
	row("a.MÜNCHEN.example", true);
	row("a.muenchen.example", false);
	pattern = "plc.example.org";
	row("PLC.example.org", true);
	row("plc1.example.org", false);

	kind = "ip";
	pattern = "192.0.2.*";
	row("192.0.2.0", true);
	row("192.0.2.255", true);
	row("::ffff:192.0.2.7", true);
	row("192.0.3.1", false);
	row("192.0.2.256", false);
	row("192.0.2.010", false);
	row("::ffff:192.0.2.010", false);
	row("192.0.2.1 ", false);
	row("192.0.2.*", false);
	row("2001:db8::1", false);
	row("", false);
	pattern = "10.*.0.*";
	row("10.9.0.8", true);
	row("10.9.1.8", false);
	pattern = "192.0.2.0/25";
	row("192.0.2.127", true);
	row("192.0.2.128", false);
	pattern = "0.0.0.0/0";
	row("203.0.113.9", true);
	row("2001:db8::1", false);
	pattern = "2001:db8::/32";
	row("2001:db8:ffff::1", true);
	row("2001:db9::", false);
	row("192.0.2.1", false);
	pattern = "2001:db8::1";
	row("2001:0DB8:0:0:0:0:0:1", true);
	row("2001:db8::2", false);
	pattern = "::ffff:192.0.2.0/120";
	row("192.0.2.9", true);
	row("192.0.3.9", false);
	pattern = "::/0";
	row("2001:db8::1", true);
	row("192.0.2.1", false);

	kind = "email";
	pattern = "Alice@Example.org";
	row("Alice@example.ORG", true);
	row("alice@example.org", false);
	row("Alice@sub.example.org", false);
	row("*@example.org", false);
	row("", false);
}

void test_service_name_pattern::matching()
{
	QFETCH(QString, kind);
	QFETCH(QString, pattern);
	QFETCH(QString, value);
	QFETCH(bool, match);
	NamePattern p = parse(kind, pattern);
	QVERIFY2(p.ok(), qPrintable(p.why));
	QCOMPARE(p.matches(value), match);
}

/* any(): what bootstrap warns of (BTD-356) */
void test_service_name_pattern::everyName()
{
	auto any = [](const char *kind, const char *pattern) {
		NamePattern p = parse(kind, pattern);
		return p.ok() ? int(p.any()) : -1;
	};
	for (const char *all : { "*", "*.*" })
		QCOMPARE(any("host", all), 1);
	for (const char *all : { "0.0.0.0/0", "*.*.*.*", "::/0", "10.1.2.3/0" })
		QCOMPARE(any("ip", all), 1);
	for (const char *some : { "*.org", "plc" })
		QCOMPARE(any("host", some), 0);
	for (const char *some : { "0.0.0.0", "::", "0.0.0.0/1", "*.*.*.1" })
		QCOMPARE(any("ip", some), 0);
	QCOMPARE(any("uri", "urn:bxc:*"), 0);
	QCOMPARE(any("email", "a@example.org"), 0);
	QVERIFY(!NamePattern().any());
}

void test_service_name_pattern::urisInCommon()
{
	auto meet = [](const char *a, const char *b) {
		NamePattern p = NamePattern::ofUri(a), q = NamePattern::ofUri(b);
		bool both = p.meets(q);
		return p.ok() && q.ok() && both == q.meets(p) ? int(both) : -1;
	};
	QCOMPARE(meet("urn:bxc:lab:*", "urn:bxc:lab:*"), 1);
	QCOMPARE(meet("urn:bxc:lab:*", "urn:bxc:lab:plc*"), 1);
	QCOMPARE(meet("urn:bxc:lab:*", "urn:bxc:lab:plc1"), 1);
	QCOMPARE(meet("urn:bxc:*:a", "urn:bxc:lab:*"), 1);
	QCOMPARE(meet("urn:bxc:lab:*", "urn:bxc:hall:*"), 0);
	QCOMPARE(meet("urn:bxc:*:a", "urn:bxc:*:b"), 0);
	QCOMPARE(meet("urn:bxc:lab:*", "urn:bxc:hall:plc1"), 0);
	QVERIFY(!NamePattern().meets(NamePattern::ofUri("urn:bxc:*")));
	QVERIFY(!NamePattern::ofHost("*").meets(NamePattern::ofHost("*")));
}

void test_service_name_pattern::refusedMatchesNothing()
{
	for (const NamePattern &p : { NamePattern(), NamePattern::ofUri(""),
			NamePattern::ofHost("p*"), NamePattern::ofIp("plc"),
			NamePattern::ofEmail("*@example.org") }) {
		QVERIFY(!p.ok());
		for (const char *value : { "", "urn:bxc:lab:a", "plc",
				"192.0.2.1", "a@example.org" })
			QVERIFY(!p.matches(value));
	}
}

/* 8 '*' against a value that almost fits: backtracking would not end */
void test_service_name_pattern::hostileValue()
{
	NamePattern p = NamePattern::ofUri("urn:bxc:" +
				QString("*a").repeated(8) + "b");
	QVERIFY(p.ok());
	QString value = "urn:bxc:" + QString("a").repeated(4000);
	QElapsedTimer timer;
	timer.start();
	QVERIFY(!p.matches(value));
	QVERIFY(timer.elapsed() < 10000);
	/* the value is not refused for its length */
	QVERIFY(p.matches(value + "b"));
}

QTEST_GUILESS_MAIN(test_service_name_pattern)
#include "test_service_name_pattern.moc"
