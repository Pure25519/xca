/* vi: set sw=4 ts=4:
 *
 * A policy document and the names it is compared with (BTD-347), without a
 * database: Policy::fromJson() accepts what schemas/policy.schema.json of
 * bxc-pki accepts and names the member it refuses; NameForm gives two
 * spellings of a name one form and a name without a clean one none.
 */

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QtTest>

#include "lib/base.h"
#include "lib/exception.h"
#include "lib/name_form.h"
#include "lib/policy.h"

class test_service_policy_document : public QObject
{
	Q_OBJECT

	static Policy policy(const QString &id)
	{
		return Policy::fromFile(QString(SERVICE_TEST_DATA "/policies/%1.json")
					.arg(id));
	}

  private slots:
	void faultyPolicy_data();
	void faultyPolicy();
	void normalForms_data();
	void normalForms();
};

/* BTD-347: a policy that does not fit schemas/policy.schema.json is refused
 * and the error names the member. Each row is one change of a valid
 * document: the members of the path separated by '/', the JSON value it
 * gets ("-" removes it) and the member of the error, "" if it is valid. */
void test_service_policy_document::faultyPolicy_data()
{
	QTest::addColumn<QString>("path");
	QTest::addColumn<QString>("value");
	QTest::addColumn<QString>("member");
	auto row = [](const char *path, const char *value, const char *member) {
		QTest::addRow("%s = %s", path, value) << path << value << member;
	};

	row("description", "\"other\"", "");
	row("description", "-", "description");
	row("description", "\"\"", "description");
	row("id", "\"No Id\"", "id");
	row("id", "\"a\\n\"", "id");
	row("name", "{}", "name");
	row("$comment", "\"x\"", "$comment");
	/* a wrong type is no empty rule set */
	for (const char *section : { "names", "uniqueness", "content", "issuer",
			"names/dns", "names/ip", "names/uri", "names/email",
			"names/dn", "names/dn/O" }) {
		QString member = QString(section).replace('/', '.');
		for (const char *value : { "[]", "\"evil.com\"", "null", "true" })
			row(section, value, CCHAR(member));
		/* an empty one misses its first member, or any */
		row(section, "{}", member == "uniqueness" ?
			"uniqueness.fields" : CCHAR(member));
		row(CCHAR(QString(section) + "/extra"), "[]",
			CCHAR(member + ".extra"));
	}
	/* rule lists */
	row("names/dns/allow", "[]", "");
	row("names/dns/deny", "[]", "names.dns.deny");
	row("names/dns/deny", "{}", "names.dns.deny");
	row("names/dns/deny", "[\"evil.com\"]", "names.dns.deny[0]");
	auto deny = [&](const char *form, const char *rule, const char *member) {
		QString at = QString("names.%1.deny[0]").arg(QString(form)
					.replace('/', '.'));
		row(CCHAR(QString("names/%1/deny").arg(form)),
			CCHAR(QString("[%1]").arg(rule)),
			!member ? "" : CCHAR(at + member));
	};
	deny("dns", R"({"type":"exact","value":"evil.com"})", nullptr);
	deny("dns", R"({"type":"Exact","value":"evil.com"})", ".type");
	deny("dns", R"({"value":"evil.com"})", ".type");
	deny("dns", R"({"type":"exact"})", ".value");
	deny("dns", R"({"type":"exact","value":"evil"})", ".value");
	deny("dns", R"({"type":"exact","value":"Evil.com"})", ".value");
	deny("dns", R"({"type":"exact","value":"evil.com."})", ".value");
	deny("dns", R"({"type":"exact","value":"evil.com\n"})", ".value");
	deny("dns", R"({"type":"exact","value":"10.0.0.1"})", ".value");
	deny("dns", R"({"type":"exact","value":"xn--zz.com"})", ".value");
	deny("dns", R"({"type":"exact","value":"evil.com","wildcard":true})",
		".wildcard");
	deny("dns", R"({"type":"subtree","value":"evil.com","wildcard":1})",
		".wildcard");
	deny("dns", R"({"type":"single-label","value":"evil"})", ".value");
	/* regular expressions of both dialects only */
	deny("dns", R"({"type":"single-label","pattern":"(?:a|b)\\d+[^x-z\\]]{1,3}a{2}b{3,}"})",
		nullptr);
	for (const char *re : { "", "(?i)evil", "(*ACCEPT)", "a++", "\\\\Qx\\\\E",
			"[[:alpha:]]", "(", "(?<=a)b", "a{,3}",
			"a{ 1,2 }", "a{1}+", "a}" })
		deny("dns", CCHAR(QString(R"({"type":"single-label","pattern":"%1"})")
				.arg(re)), ".pattern");
	deny("ip", "\"10.0.0.0/8\"", nullptr);
	deny("ip", "\"2001:db8::/32\"", nullptr);
	for (const char *net : { "\"10.0.0.0\"", "\"10.0.0.0/08\"",
			"\"10.0.0.0/+8\"", "\"10.0.0/8\"", "\"10.0.0.0/33\"",
			"\"010.0.0.0/8\"", "\"::/129\"", "8" })
		deny("ip", net, "");
	deny("uri", R"({"type":"prefix","value":"urn:"})", nullptr);
	deny("uri", R"({"type":"prefix","value":"https://"})", nullptr);
	deny("uri", R"({"type":"exact","value":"URN:evil"})", ".value");
	deny("uri", R"({"type":"prefix","value":"https://a b"})", ".value");
	deny("uri", R"({"type":"prefix","value":"https://evil.com."})", ".value");
	deny("uri", R"({"type":"host","value":"https://evil.com"})", ".value");
	deny("email", R"({"type":"mailbox","value":"root@evil.com"})", nullptr);
	deny("email", R"({"type":"mailbox","value":"root@Evil.com"})", ".value");
	deny("email", R"({"type":"mailbox","value":"root"})", ".value");
	deny("dn/CN", R"({"type":"exact","value":"M\u00fcller & Co"})", nullptr);
	deny("dn/CN", R"({"type":"exact","value":""})", ".value");
	deny("dn/CN", R"({"type":"exact","value":"a\nb"})", ".value");
	deny("dn/CN", R"({"type":"subtree","value":"a"})", ".type");
	/* the other sections */
	row("uniqueness/fields", "[\"subject_dn\",\"san\"]", "");
	row("uniqueness/fields", "[\"subject\"]", "uniqueness.fields");
	row("uniqueness/fields", "[\"san\",\"san\"]", "uniqueness.fields");
	row("uniqueness/fields", "[]", "uniqueness.fields");
	row("uniqueness/fields", "-", "uniqueness.fields");
	row("uniqueness/scope", "\"Issuer\"", "uniqueness.scope");
	row("uniqueness/status", "[\"Valid\"]", "uniqueness.status");
	row("uniqueness/status", "\"valid\"", "uniqueness.status");
	row("content/require_extension", "true", "content.require_extension");
	row("content/require_extensions", "\"true\"", "content.require_extensions");
	row("content/required_dn_attributes", "[\"Organization\"]",
		"content.required_dn_attributes");
	row("content/required_dn_attributes", "[]",
		"content.required_dn_attributes");
	row("issuer/require_key_usage", "1", "issuer.require_key_usage");
}

static QJsonObject changed(QJsonObject o, QStringList path, const QString &json)
{
	QString key = path.takeFirst();
	if (!path.isEmpty())
		o[key] = changed(o[key].toObject(), path, json);
	else if (json == "-")
		o.remove(key);
	else
		o[key] = QJsonDocument::fromJson("[" + json.toUtf8() + "]")
				.array().first();
	return o;
}

void test_service_policy_document::faultyPolicy()
{
	QFETCH(QString, path);
	QFETCH(QString, value);
	QFETCH(QString, member);
	QJsonObject doc = policy("ot-lab-names").document();
	QJsonObject strict = policy("strict-content").document();
	for (const char *section : { "uniqueness", "content", "issuer" })
		doc[section] = strict[section];
	QCOMPARE(Policy::fromJson(doc).id, QString("ot-lab-names"));
	doc = changed(doc, path.split('/'), value);
	try {
		Policy::fromJson(doc);
		QCOMPARE(QString(), member);
	} catch (serviceError &err) {
		QCOMPARE(err.code, QString("invalid_policy"));
		QCOMPARE(err.details["rule"].toString(), member);
		QVERIFY2(err.getString().contains("'" + member + "'"),
			CCHAR(err.getString()));
	}
}

/* BTD-347: the normal form of every name type; "" is refused */
void test_service_policy_document::normalForms_data()
{
	QTest::addColumn<QString>("type");
	QTest::addColumn<QString>("name");
	QTest::addColumn<QString>("form");
	auto row = [](const char *type, const QString &name, const QString &form) {
		QTest::addRow("%s %s", type, name.toUtf8().toPercentEncoding(
			" :/@%?#[]").constData()) << type << name << form;
	};
	QString u = QString::fromUtf8("m\u00fcnchen");

	row("host", "PLC10.Example.com", "plc10.example.com");
	row("host", u + ".org", "xn--mnchen-3ya.org");
	row("host", u.toUpper() + ".ORG", "xn--mnchen-3ya.org");
	row("host", "XN--MNCHEN-3YA.org", "xn--mnchen-3ya.org");
	/* what IDNA would map or drop is no other spelling, it is refused:
	 * full-width letters, ideographic full stop, soft hyphen */
	for (const char *bad : { "\uff45vil.com", "evil\u3002com",
			"ev\u00adil.com", "ev\u200bil.com" })
		row("host", QString::fromUtf8(bad), "");
	for (const char *bad : { "", "evil.com.", "evil..com", "evil com",
			"evil%2ecom", "evil\\com", "evil.com\n", "*.com.org",
			"xn--zz.com", "1.2.3.4", "e_vil.com" })
		row("host", bad, "");

	row("uri", "HTTPS://EVIL.com/A?b#C", "https://evil.com/A?b#C");
	row("uri", "https://evil.com", "https://evil.com/");
	row("uri", "https://evil.com?x", "https://evil.com/?x");
	row("uri", "https://evil.com:443/x", "https://evil.com/x");
	row("uri", "https://evil.com:8443", "https://evil.com:8443/");
	row("uri", "opc.tcp://plc10:4840", "opc.tcp://plc10/");
	row("uri", "https://xn--mnchen-3ya.org/", "https://xn--mnchen-3ya.org/");
	row("uri", "https://evil.com/%c3%a4", "https://evil.com/%C3%A4");
	row("uri", "URN:BXC:Lab:X", "urn:bxc:Lab:X");
	row("uri", "https://192.0.2.1/", "https://192.0.2.1/");
	row("uri", "https://[2001:DB8::1]/", "https://[2001:db8:0:0:0:0:0:1]/");
	row("uri", "https://[::ffff:192.0.2.1]/", "https://192.0.2.1/");
	row("uri", "opc.tcp://PLC_1:4840/", "opc.tcp://plc_1/");
	row("uri", "opc.tcp://_x/", "opc.tcp://_x/");
	row("uri", "mailto:a@b.org", "mailto:a@b.org");
	row("uri", "file:///etc/x", "file:///etc/x");
	for (const char *bad : { "", "evil.com", "https://evil.com./",
			"https://evil%2ecom/", "https://evil.com /", "https://a b/",
			"https://u@evil.com/", "https://evil.com\\@b.org/",
			"https:evil.com", "https:/evil.com", "https:///evil.com",
			"https://evil.com:/", "https://evil.com:0443/",
			"https://evil.com:99999/", "https://0x7f000001/",
			"https://2130706433/", "https://127.1/", "https://127.0.0.01/",
			"https://[::1", "https://[::1]x/", "https://[fe80::1%25a]/",
			"https://b.org/a/../c", "https://b.org/%2e%2e/c",
			"https://b.org/%41", "https://b.org/..%2fx",
			"urn:bxc%3Aa:b", "urn:bxc:a%23f", "urn:bxc:a%3Fb",
			"https://b.org/%0a", "https://b.org/%5c",
			"https://b.org/%4", "https://b.org/a\n", "https://b.org/#a#b",
			"https://*.evil.com/", "urn:a b", "urn:a\"b" })
		row("uri", bad, "");
	row("uri", QString("urn:bxc:a") + QChar(0) + "b", "");

	row("email", "Bob@EVIL.com", "Bob@evil.com");
	row("email", "bob@" + u + ".org", "bob@xn--mnchen-3ya.org");
	for (const char *bad : { "bob", "@evil.com", "bob@", "bob@evil.com.",
			"a@b@evil.com", "\"bob\"@evil.com", "b ob@evil.com",
			"bob\n@evil.com", "bob@[192.0.2.1]", ".bob@evil.com",
			"bob@*.evil.com" })
		row("email", bad, "");
	row("email", QString("bob") + QChar(0) + "@evil.com", "");

	row("dn", u + " & Co. (OT), 2", u + " & Co. (OT), 2");
	row("dn", "PLC 10", "PLC 10");
	for (const char *good : { "Fl\u00e4che m\u00b2", "SIMATIC\u2122 PLC",
			"\uff45vil" })
		row("dn", QString::fromUtf8(good), QString::fromUtf8(good));
	for (const char *bad : { "a\nb", "a\tb", "a\\u", " a", "a ", "a  b" })
		row("dn", bad, QString(bad) == "a\\u" ? bad : "");
	for (const char *bad : { "a\u200bb", "a\u00a0b", "a\u2028b", "a\u00adb",
			"a\u2800", "a\uffa0", "u\u0308", "a\ufffd", "a\ufe0f", "a\u202eb",
			"a\u3164" })
		row("dn", QString::fromUtf8(bad), "");
	row("dn", QString("a") + QChar(0), "");
	row("dn", QString(QChar(0xfeff)) + "a", "");
}

void test_service_policy_document::normalForms()
{
	QFETCH(QString, type);
	QFETCH(QString, name);
	QFETCH(QString, form);
	auto of = [&](const QString &n) {
		return type == "host" ? NameForm::ofHost(n) :
			type == "uri" ? NameForm::ofUri(n) :
			type == "email" ? NameForm::ofEmail(n) : NameForm::ofDn(n);
	};
	NameForm f = of(name);
	QCOMPARE(f.ok(), !form.isEmpty());
	QCOMPARE(f.text, form);
	QCOMPARE(f.why.isEmpty(), f.ok());
	/* the form of a form is itself */
	if (f.ok())
		QCOMPARE(of(f.text).text, f.text);
}

QTEST_GUILESS_MAIN(test_service_policy_document)
#include "test_service_policy_document.moc"
