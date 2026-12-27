/* vi: set sw=4 ts=4:
 *
 * lib/dn_text (BTD-162): the RFC 4514 parser and the SAN checks, which
 * xca-server now applies to query parameters from the network. Besides
 * the forms, hostile input: very long text, deep escapes, invalid UTF-8,
 * NUL bytes and a deterministic fuzz run. Every input either parses or
 * throws serviceError with its code; under ASan (dev.py asan) a memory
 * error fails the run.
 */

#include <QElapsedTimer>
#include <QRandomGenerator>
#include <QTest>

#include "dn_text.h"
#include "exception.h"

class test_dn_text : public QObject
{
	Q_OBJECT

	static QString code(const std::function<void()> &f)
	{
		try {
			f();
			return "<ok>";
		} catch (serviceError &e) {
			return e.code;
		}
	}
	static QString dnCode(const QString &dn)
	{
		return code([&]() { dntext::parseDn(dn, "subject"); });
	}

  private slots:
	void canonicalForm_data();
	void canonicalForm();
	void rejected_data();
	void rejected();
	void messageNamesTheSource();
	void veryLongInput();
	void deepEscapes();
	void invalidUtf8AndNul();
	void fuzz();
	void searchForm_data();
	void searchForm();
	void searchFormIsAFixedPoint();
	void sanChecks();
	void canonicalIp_data();
	void canonicalIp();
};

void test_dn_text::canonicalForm_data()
{
	QTest::addColumn<QString>("input");
	QTest::addColumn<QString>("canonical");
	QTest::newRow("as printed") << "CN=a.example,O=BxC" << "CN=a.example,O=BxC";
	QTest::newRow("lower case types and spaces")
		<< "cn = a.example , o=BxC" << "CN=a.example,O=BxC";
	QTest::newRow("descriptor alias") << "emailaddress=a@b.example,CN=x"
		<< "emailAddress=a@b.example,CN=x";
	/* two UTF-16 units: were lost in issued names (R2, xca#220) */
	QTest::newRow("outside the BMP")
		<< QString::fromUtf8("CN=\xf0\xa0\xae\xb7\xe7\x94\xb0,O=x")
		<< QString::fromUtf8("CN=\xf0\xa0\xae\xb7\xe7\x94\xb0,O=x");
	QTest::newRow("escaped comma") << "CN=a\\,b,O=BxC" << "CN=a\\,b,O=BxC";
	QTest::newRow("multi-valued RDN") << "CN=a+OU=b,O=BxC"
		<< dntext::parseDn("CN=a+OU=b,O=BxC", "s").rfc4514();
	QTest::newRow("hex escape UTF-8") << "CN=\\C3\\A4,O=BxC"
		<< QString::fromUtf8("CN=\xc3\xa4,O=BxC");
}

void test_dn_text::canonicalForm()
{
	QFETCH(QString, input);
	QFETCH(QString, canonical);
	QCOMPARE(dntext::parseDn(input, "subject").rfc4514(), canonical);
	/* the canonical form parses to itself */
	QCOMPARE(dntext::parseDn(canonical, "subject").rfc4514(), canonical);
}

void test_dn_text::rejected_data()
{
	QTest::addColumn<QString>("input");
	QTest::newRow("empty") << "";
	QTest::newRow("no '='") << "CN";
	QTest::newRow("empty value") << "CN=";
	QTest::newRow("unknown type") << "XYZ=a";
	QTest::newRow("trailing comma") << "CN=a,";
	QTest::newRow("trailing plus") << "CN=a+";
	QTest::newRow("backslash at the end") << "CN=a\\";
	QTest::newRow("invalid escape") << "CN=a\\x";
	QTest::newRow("hex value") << "CN=#0403";
	QTest::newRow("unescaped quote") << "CN=a\"b";
	QTest::newRow("country of three letters") << "C=DEU";
}

void test_dn_text::rejected()
{
	QFETCH(QString, input);
	QCOMPARE(dnCode(input), QString("invalid_subject"));
}

void test_dn_text::messageNamesTheSource()
{
	try {
		dntext::parseDn("CN", "subject");
		QFAIL("accepted");
	} catch (serviceError &e) {
		QVERIFY2(e.getString().startsWith("subject 'CN' is no RFC 4514"),
			 qPrintable(e.getString()));
	}
	try {
		dntext::checkDns("a b", "san");
		QFAIL("accepted");
	} catch (serviceError &e) {
		QCOMPARE(e.code, QString("invalid_dns"));
		QVERIFY2(e.getString().startsWith("san 'a b'"),
			 qPrintable(e.getString()));
	}
}

void test_dn_text::veryLongInput()
{
	QElapsedTimer t;
	t.start();
	/* one huge value: parses or is refused by OpenSSL's size limits */
	QString huge = "CN=" + QString(1 << 20, 'a');
	QStringList ok { "<ok>", "invalid_subject" };
	QVERIFY(ok.contains(dnCode(huge)));
	/* many RDNs */
	QStringList rdns;
	for (int i = 0; i < 20000; i++)
		rdns << QString("OU=u%1").arg(i);
	QVERIFY(ok.contains(dnCode(rdns.join(','))));
	/* a long run of separators */
	QCOMPARE(dnCode(QString(100000, ',')), QString("invalid_subject"));
	QCOMPARE(dnCode("CN=a" + QString(100000, '+')), QString("invalid_subject"));
	QVERIFY2(t.elapsed() < 30000, qPrintable(QString("%1 ms").arg(t.elapsed())));
}

void test_dn_text::deepEscapes()
{
	QString backslashes;
	for (int i = 0; i < 50000; i++)
		backslashes += "\\\\";
	QStringList ok { "<ok>", "invalid_subject" };
	QVERIFY(ok.contains(dnCode("CN=" + backslashes)));
	QString hexes;
	for (int i = 0; i < 50000; i++)
		hexes += "\\41";
	QVERIFY(ok.contains(dnCode("CN=" + hexes)));
	QCOMPARE(dnCode("CN=" + backslashes + "\\"), QString("invalid_subject"));
}

void test_dn_text::invalidUtf8AndNul()
{
	/* an escaped byte that is no UTF-8 */
	QCOMPARE(dnCode("CN=\\FF\\FE"), QString("invalid_subject"));
	QCOMPARE(dnCode("CN=\\C3"), QString("invalid_subject"));
	/* text that was invalid UTF-8 before it became a QString */
	QString replaced = QString::fromUtf8(QByteArray("CN=\xff\xfe\xc3", 6));
	QStringList ok { "<ok>", "invalid_subject" };
	QVERIFY(ok.contains(dnCode(replaced)));
	/* NUL, escaped and raw */
	QVERIFY(ok.contains(dnCode("CN=a\\00b")));
	QVERIFY(ok.contains(dnCode(QString("CN=a") + QChar(0) + "b")));
	/* lone surrogates have no UTF-8; '?' would be another name */
	for (const QString &s : { QString(QChar(0xd842)),
			QString(QChar(0xd842)) + "x", QString(QChar(0xdfb7)),
			QString(QChar(0xdfb7)) + QChar(0xd842),
			QString(QChar(0xd842)) + QChar(0xd842) + QChar(0xdfb7) })
		QCOMPARE(dnCode("CN=" + s), QString("invalid_subject"));
}

void test_dn_text::fuzz()
{
	QRandomGenerator rng(162);
	const QString alphabet = QString::fromUtf8("=,+\\\"#<>; aZ09.-_C\xc3\xa4");
	QStringList ok { "<ok>", "invalid_subject" };
	for (int n = 0; n < 5000; n++) {
		QString s;
		int len = rng.bounded(64);
		for (int i = 0; i < len; i++)
			s += alphabet[rng.bounded(alphabet.size())];
		if (rng.bounded(2))
			s = "CN=" + s;
		QString c = dnCode(s);
		QVERIFY2(ok.contains(c), qPrintable(s + ": " + c));
		for (auto check : { &dntext::checkIp, &dntext::checkDns,
				    &dntext::checkUri, &dntext::checkEmail }) {
			QString sc = code([&]() { check(s, "san"); });
			QVERIFY2(sc == "<ok>" || sc.startsWith("invalid_"),
				 qPrintable(s + ": " + sc));
		}
	}
}

/* The DN to search for (BTD-162): no rules for new names; the hex form
 * gives the text of a string of any type */
void test_dn_text::searchForm_data()
{
	QTest::addColumn<QString>("input");
	QTest::addColumn<QString>("text");
	QTest::newRow("empty value") << "OU=,CN=x" << "OU=,CN=x";
	QTest::newRow("country of three letters") << "C=DEU" << "C=DEU";
	QTest::newRow("private attribute") << "1.2.3.4=foo" << "1.2.3.4=foo";
	QTest::newRow("hex UTF8String") << "1.2.3.4=#0C03666F6F,CN=x"
		<< "1.2.3.4=foo,CN=x";
	QTest::newRow("hex PrintableString, spaces, lower case")
		<< "1.2.3.4=#1303666f6f , CN=x" << "1.2.3.4=foo,CN=x";
	QTest::newRow("outside the BMP")
		<< QString::fromUtf8("CN=\xf0\xa0\xae\xb7")
		<< QString::fromUtf8("CN=\xf0\xa0\xae\xb7");
	/* values that are no string are printed as their DER (R5) */
	QTest::newRow("BIT STRING") << "x500UniqueIdentifier=#030204b0,CN=x"
		<< "x500UniqueIdentifier=#030204B0,CN=x";
	QTest::newRow("BIT STRING with zero bits at the end")
		<< "CN=x+2.5.4.45=#03020080" << "CN=x+x500UniqueIdentifier=#03020080";
	QTest::newRow("SEQUENCE") << "1.2.3.4=#3000" << "1.2.3.4=#3000";
	/* the order inside an RDN does not come from the DER (R6) */
	QTest::newRow("multi-valued RDN")
		<< "serialNumber=123+CN=ab,O=x" << "CN=ab+serialNumber=123,O=x";
	QTest::newRow("only #") << "CN=\\#,O=x" << "CN=#,O=x";
	QTest::newRow("only #, as printed") << "CN=#,O=x" << "CN=#,O=x";
	QTest::newRow("escaped #") << "CN=\\#0C03" << "CN=\\#0C03";
	for (const char *hex : { "0", "0C", "0C0366", "0C03666F6F00",
			"0201FF", "0101FF", "0500", "xx", "0C84FFFFFFFF",
			"0C02FFFE" })
		QTest::newRow(qPrintable(QString("refused #%1").arg(hex)))
			<< QString("1.2.3.4=#%1").arg(hex) << "<invalid_subject>";
}

void test_dn_text::searchForm()
{
	QFETCH(QString, input);
	QFETCH(QString, text);
	QString got;
	QString c = code([&]() {
		got = dntext::parseSearchDn(input, "subject").searchText();
	});
	QCOMPARE(c == "<ok>" ? got : "<" + c + ">", text);
}

/* A saved query keeps the text and reads it again */
void test_dn_text::searchFormIsAFixedPoint()
{
	QRandomGenerator rng(220);
	const QString alphabet = QString::fromUtf8("=,+\\\"#<>; aZ09.-_C\n\xc3\xa4");
	int accepted = 0;
	for (int n = 0; n < 5000; n++) {
		QString s = "CN=";
		int len = rng.bounded(12);
		for (int i = 0; i < len; i++)
			s += rng.bounded(12) ?
				QString(alphabet[rng.bounded(alphabet.size())]) :
				QString::fromUtf8("\xf0\xa0\xae\xb7");
		QString once;
		if (code([&]() { once = dntext::parseSearchDn(s, "subject")
				.searchText(); }) != "<ok>")
			continue;
		accepted++;
		QString twice;
		QString c = code([&]() { twice = dntext::parseSearchDn(once,
				"subject").searchText(); });
		QVERIFY2(c == "<ok>" && twice == once, qPrintable(QString(
			"'%1' gives '%2', that gives '%3' %4")
			.arg(s, once, twice, c)));
	}
	QVERIFY2(accepted > 200, qPrintable(QString::number(accepted)));
}

void test_dn_text::sanChecks()
{
	QCOMPARE(code([]() { dntext::checkIp("10.0.0.010", "san"); }),
		 QString("invalid_ip"));
	QCOMPARE(code([]() { dntext::checkDns("10.0.0.1", "san"); }),
		 QString("invalid_dns"));
	QCOMPARE(code([]() { dntext::checkUri("no uri", "san"); }),
		 QString("invalid_uri"));
	QCOMPARE(code([]() { dntext::checkEmail("@x", "san"); }),
		 QString("invalid_email"));
	QCOMPARE(dntext::checkDns("*.a.example", "san"), QString("*.a.example"));
	/* the whole text: "$" of a pattern matches before a final line feed */
	QCOMPARE(code([]() { dntext::checkIp("10.0.0.1\n", "san"); }),
		 QString("invalid_ip"));
	QCOMPARE(code([]() { dntext::checkIp("2001:db8::1\n", "san"); }),
		 QString("invalid_ip"));
	QCOMPARE(code([]() { dntext::checkDns("a.example\n", "san"); }),
		 QString("invalid_dns"));
	QCOMPARE(code([]() { dntext::checkUri("urn:bxc:plc10\n", "san"); }),
		 QString("invalid_uri"));
	QCOMPARE(code([]() { dntext::checkEmail("a@a.example\n", "san"); }),
		 QString("invalid_email"));
	QCOMPARE(code([]() { dntext::checkEmail("a\n@a.example", "san"); }),
		 QString("invalid_email"));
}

void test_dn_text::canonicalIp_data()
{
	QTest::addColumn<QString>("input");
	QTest::addColumn<QString>("canonical");
	QTest::newRow("IPv4") << "10.0.0.5" << "10.0.0.5";
	QTest::newRow("full IPv6") << "2001:DB8:0:0:0:0:0:1" << "2001:db8::1";
	QTest::newRow("compressed") << "2001:db8::1" << "2001:db8::1";
	QTest::newRow("leading zeros") << "2001:0db8:0000:0000:0001:0000:0000:0001"
		<< "2001:db8::1:0:0:1";
	QTest::newRow("all zero") << "::" << "::";
	QTest::newRow("v4 tail") << "::ffff:10.0.0.1" << "::ffff:a00:1";
	QTest::newRow("single zero group stays") << "1:0:2:3:4:5:6:7" << "1:0:2:3:4:5:6:7";
}

void test_dn_text::canonicalIp()
{
	QFETCH(QString, input);
	QFETCH(QString, canonical);
	QCOMPARE(dntext::canonicalIp(input, "san"), canonical);
	QCOMPARE(code([]() { dntext::canonicalIp("1::2::3", "san"); }),
		 QString("invalid_ip"));
}

QTEST_MAIN(test_dn_text)
#include "test_dn_text.moc"
