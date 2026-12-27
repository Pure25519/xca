/* vi: set sw=4 ts=4:
 *
 * A profile document (BTD-374), without a database: Profile::fromJson()
 * accepts what schemas/profile.schema.json of bxc-pki accepts and names the
 * member it refuses. The schema itself judges the same documents here
 * (class Schema), so that a check forgotten in the engine shows up.
 */

#include <cmath>
#include <functional>

#include <QDir>
#include <QFile>
#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QSet>
#include <QtTest>

#include "lib/base.h"
#include "lib/exception.h"
#include "lib/profile.h"
#include "lib/template.h"

#define SCHEMA_DATA SERVICE_TEST_DATA "/profile-schema"

static QJsonObject load(const QString &path)
{
	QFile f(path);
	if (!f.open(QIODevice::ReadOnly))
		qFatal("%s", CCHAR(path));
	return QJsonDocument::fromJson(f.readAll()).object();
}

/* The keywords of JSON Schema 2020-12 that the profile schema uses; any other
 * one ends the test instead of being passed over */
class Schema
{
	const QJsonObject root;

	static QString typeOf(const QJsonValue &v)
	{
		switch (v.type()) {
		case QJsonValue::Object: return "object";
		case QJsonValue::Array: return "array";
		case QJsonValue::String: return "string";
		case QJsonValue::Bool: return "boolean";
		case QJsonValue::Double:
			return v.toDouble() == std::floor(v.toDouble()) ?
				"integer" : "number";
		default: return "null";
		}
	}
	bool holds(const QString &key, const QJsonValue &k, const QJsonObject &s,
			const QJsonValue &v) const
	{
		const QJsonObject o = v.toObject();
		const QJsonArray a = v.toArray();
		if (key == "$ref") {
			QJsonValue t = root;
			for (const QString &part : k.toString().mid(2).split('/'))
				t = t.toObject()[part];
			return t.isObject() && valid(t.toObject(), v);
		}
		if (key == "type")
			return typeOf(v) == k.toString();
		if (key == "enum")
			return k.toArray().contains(v);
		if (key == "const")
			return k == v;
		if (key == "allOf" || key == "anyOf") {
			int n = 0;
			for (const QJsonValue &sub : k.toArray())
				n += valid(sub.toObject(), v);
			return key == "allOf" ? n == k.toArray().size() : n > 0;
		}
		if (key == "not")
			return !valid(k.toObject(), v);
		if (key == "if") {
			const char *branch = valid(k.toObject(), v) ? "then" : "else";
			return !s.contains(branch) ||
				valid(s[branch].toObject(), v);
		}
		if (key == "properties") {
			const QJsonObject p = k.toObject();
			for (auto m = p.begin(); m != p.end(); ++m)
				if (o.contains(m.key()) &&
				    !valid(m.value().toObject(), o[m.key()]))
					return false;
			return true;
		}
		if (key == "additionalProperties" && k == QJsonValue(false)) {
			for (const QString &m : o.keys())
				if (!s["properties"].toObject().contains(m))
					return false;
			return true;
		}
		if (key == "required") {
			for (const QJsonValue &m : k.toArray())
				if (v.isObject() && !o.contains(m.toString()))
					return false;
			return true;
		}
		if (key == "minProperties")
			return !v.isObject() || o.size() >= k.toInt();
		if (key == "items" || key == "contains") {
			int n = 0;
			for (const QJsonValue &i : a)
				n += valid(k.toObject(), i);
			return !v.isArray() || (key == "items" ? n == a.size() :
								n > 0);
		}
		if (key == "minItems")
			return !v.isArray() || a.size() >= k.toInt();
		if (key == "uniqueItems") {
			for (int i = 0; i < a.size(); i++)
				for (int j = 0; j < i; j++)
					if (a[i] == a[j])
						return false;
			return true;
		}
		if (key == "minimum")
			return !v.isDouble() || v.toDouble() >= k.toDouble();
		if (key == "minLength")
			return !v.isString() || v.toString().size() >= k.toInt();
		if (key == "pattern") {
			/* "$" of ECMA-262 is the end, no line feed before it */
			QString re = k.toString();
			if (re.endsWith('$'))
				re = re.chopped(1) + "\\z";
			static QHash<QString, QRegularExpression> known;
			if (!known.contains(re))
				known[re] = QRegularExpression(re);
			return !v.isString() || v.toString().contains(known[re]);
		}
		static const QStringList silent { "description", "title", "$id",
			"$schema", "$defs", "then", "else" };
		if (!silent.contains(key))
			qFatal("unknown schema keyword %s", CCHAR(key));
		return true;
	}

  public:
	explicit Schema(const QJsonObject &doc) : root(doc) { }

	bool valid(const QJsonObject &s, const QJsonValue &v) const
	{
		for (auto k = s.begin(); k != s.end(); ++k)
			if (!holds(k.key(), k.value(), s, v))
				return false;
		return true;
	}
	bool valid(const QJsonObject &doc) const
	{
		return valid(root, doc);
	}
	/* every text an enum or a const of the schema names */
	static void words(const QJsonValue &s, QSet<QString> *list)
	{
		const QJsonObject o = s.toObject();
		for (const QJsonValue &w : o["enum"].toArray())
			if (w.isString())
				*list << w.toString();
		if (o["const"].isString())
			*list << o["const"].toString();
		for (const QJsonValue &sub : o)
			words(sub, list);
		for (const QJsonValue &sub : s.toArray())
			words(sub, list);
	}
};

/* What the engine says: "" if it accepts the document, else the member */
static QString refused(const QJsonObject &doc)
{
	try {
		Profile::fromJson(doc);
	} catch (serviceError &err) {
		QString rule = err.details["rule"].toString();
		if (err.code != "invalid_profile" || rule.isEmpty() ||
		    !err.getString().contains("'" + rule + "'"))
			return "without member: " + err.getString();
		return rule;
	}
	return QString();
}

class test_service_profile_document : public QObject
{
	Q_OBJECT

	/* one change at one place of a document */
	class Change
	{
	  public:
		QJsonObject doc;
		QString path;       // san.uri.count, key_types[0]
		QString what;
		bool exact;         // the engine must name path itself
	};
	QList<Change> changes(const QJsonObject &doc) const;

	const Schema schema{ load(SCHEMA_DATA "/profile.schema.json") };

  private slots:
	void examples_data();
	void examples();
	void silentMistakes_data();
	void silentMistakes();
	void sameVerdictAsSchema_data();
	void sameVerdictAsSchema();
	void templateWithNamedEku();
};

/* Every shipped, lab and example profile is accepted, every file of
 * tests/schemas/invalid/profile of bxc-pki is refused */
void test_service_profile_document::examples_data()
{
	QTest::addColumn<QString>("path");
	QTest::addColumn<bool>("accepted");
	auto rows = [](const char *dir, int count, bool accepted) {
		QStringList names = QDir(dir).entryList({ "*.json" });
		names.removeAll("PROVENANCE.json");
		if (names.size() != count)
			qFatal("%s: %d files", dir, int(names.size()));
		for (const QString &n : names)
			QTest::newRow(CCHAR(QDir(dir).dirName() + "/" + n)) <<
				QDir(dir).filePath(n) << accepted;
	};
	rows(SERVICE_TEST_DATA "/profiles", 8, true);
	rows(SERVICE_TEST_DATA "/profiles/generic", 6, true);
	rows(SCHEMA_DATA "/examples", 2, true);
	rows(XCA_SOURCE_DIR "/cli/test/data/bootstrap/profiles", 3, true);
	rows(SCHEMA_DATA "/invalid", 20, false);
}

void test_service_profile_document::examples()
{
	QFETCH(QString, path);
	QFETCH(bool, accepted);
	QJsonObject doc = load(path);
	QCOMPARE(schema.valid(doc), accepted);
	QString member = refused(doc);
	QVERIFY2(member.isEmpty() == accepted, CCHAR(member));
	QVERIFY2(!member.startsWith("without"), CCHAR(member));
}

/* The mistakes of the audit of 2026-12-24 that switched a rule off, and the
 * combinations of the schema: the member that is named */
void test_service_profile_document::silentMistakes_data()
{
	QTest::addColumn<QString>("file");
	QTest::addColumn<QString>("path");
	QTest::addColumn<QString>("value");
	QTest::addColumn<QString>("member");
	auto row = [](const char *file, const char *path, const char *value,
			const char *member) {
		QTest::addRow("%s: %s = %s", file, path, value) <<
			file << path << value << member;
	};
	const char *opc = "profiles/opcua-server", *web = "profiles/tls-server-web",
		*ca = "profiles/generic/xca-sub-ca",
		*keygen = "profiles/opcua-server-keygen",
		*eku = "profile-schema/examples/tls-eku-from-csr";

	row(ca, "basic_constraints/pathlen", "0", "basic_constraints.pathlen");
	row(opc, "subject/forbidden_character", "[]",
		"subject.forbidden_character");
	row(opc, "san/uri/count", "\"1\"", "san.uri.count");
	row(opc, "subject/cn_source", "\"User\"", "subject.cn_source");
	row(opc, "ku_by_key_type/ec/optional_bits", "[\"keyCertSign\"]",
		"ku_by_key_type.ec.optional_bits[0]");
	row(eku, "csr_eku", "\"ignore\"", "csr_eku");

	/* numbers and texts toInt(), toBool() and "$" would let through */
	row(opc, "san/dns/max", "4294967296", "san.dns.max");
	row(opc, "san/dns/max", "1.5", "san.dns.max");
	row(opc, "san/dns_from_cn", "\"true\"", "san.dns_from_cn");
	row(opc, "id", "\"opcua-server\\n\"", "id");
	row(opc, "validity/max", "\"P2Y\\n\"", "validity.max");
	row(opc, "validity/backdate", "-", "validity.backdate");
	row(web, "eku/purposes", "[\"serverauth\"]", "eku.purposes[0]");
	row(web, "eku/purposes", "[\"serverAuth\",\"serverAuth\"]",
		"eku.purposes[1]");
	row(web, "eku/purposes", "[\"1.3.6.01\"]", "eku.purposes[0]");
	row(web, "eku/purposes", "[\"1.3.6.1.4.1.311.20.2.2\"]", "");
	/* the combinations */
	row(web, "csr_eku", "\"allowed\"", "csr_eku");
	row(web, "eku", "-", "eku");
	row(web, "base_profile", "\"tls-server-web\"", "base_profile");
	row(web, "opc_certificate_type", "{\"rsa\":\"HttpsCertificateType\"}",
		"opc_certificate_type");
	row(web, "signature/rsa/padding", "\"pss\"", "");
	row(opc, "signature/rsa/padding", "\"pss\"", "signature.rsa.padding");
	row(opc, "signature/ec", "-", "signature.ec");
	row(opc, "ku_by_key_type/rsa", "-", "ku_by_key_type.rsa");
	row(opc, "opc_certificate_type", "-", "opc_certificate_type");
	row(opc, "san/uri/source", "-", "san.uri.source");
	row(opc, "san/uri/count", "0", "san.uri.source");
	row(keygen, "base_profile", "-", "base_profile");
	row(ca, "schema", "\"urn:bxc-pki:schema:profile:v1\"", "schema");
	row(ca, "basic_constraints/ca", "false", "basic_constraints.path_len");
	/* any backdate, and the longest maximum */
	for (const char *v : { "\"PT0S\"", "\"P30D\"", "\"P5Y\"" })
		row(opc, "validity/backdate", v, "");
	row(opc, "validity/max", "\"P999999999D\"", "");
	/* stricter than the schema */
	row(opc, "validity/default", "\"P0D\"", "validity.default");
	row(opc, "validity/default", "\"P100Y\"", "validity.default");
	row(opc, "validity/max", "\"P99999999999Y\"", "validity.max");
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

void test_service_profile_document::silentMistakes()
{
	QFETCH(QString, file);
	QFETCH(QString, path);
	QFETCH(QString, value);
	QFETCH(QString, member);
	QJsonObject doc = load(SERVICE_TEST_DATA "/" + file + ".json");
	QCOMPARE(refused(doc), QString());
	QCOMPARE(refused(changed(doc, path.split('/'), value)), member);
}

/* Every member and list entry removed and replaced by values of every type
 * and by every word of the schema, every object with an unknown member */
QList<test_service_profile_document::Change>
	test_service_profile_document::changes(const QJsonObject &doc) const
{
	static const QJsonArray values = []() {
		QJsonArray v { QJsonValue::Null, true, false, 0, 1, -1, 1.5, 511,
			"", "x", "P1D", "PT0S", "1.2.3", QJsonArray(),
			QJsonArray{ "" }, QJsonObject() };
		QSet<QString> words;
		Schema::words(load(SCHEMA_DATA "/profile.schema.json"), &words);
		for (const QString &w : words)
			v << w;
		return v;
	}();
	QList<Change> list;
	std::function<void(const QJsonValue &, const QString &,
		std::function<QJsonObject(const QJsonValue &)>)> walk =
		[&](const QJsonValue &v, const QString &path,
			std::function<QJsonObject(const QJsonValue &)> with) {
		if (!path.isEmpty())
			for (const QJsonValue &n : values)
				list << Change{ with(n), path,
					QString::fromUtf8(QJsonDocument(QJsonArray{ n })
					.toJson(QJsonDocument::Compact)),
					n.type() != v.type() };
		if (v.isObject()) {
			const QJsonObject o = v.toObject();
			auto put = [=](const QString &key, const QJsonValue &n) {
				QJsonObject c = o;
				if (n.isUndefined())
					c.remove(key);
				else
					c[key] = n;
				return with(c);
			};
			QString at = path.isEmpty() ? path : path + ".";
			list << Change{ put("extra", 1), at + "extra", "new", true };
			for (const QString &key : o.keys()) {
				list << Change{ put(key, QJsonValue::Undefined),
					at + key, "removed", false };
				walk(o[key], at + key, [=](const QJsonValue &n) {
					return put(key, n); });
			}
		} else if (v.isArray()) {
			const QJsonArray a = v.toArray();
			for (int i = 0; i < a.size(); i++) {
				QString at = QString("%1[%2]").arg(path).arg(i);
				QJsonArray twice = a;
				twice << a[i];
				list << Change{ with(twice), at, "twice", false };
				walk(a[i], at, [=](const QJsonValue &n) {
					QJsonArray c = a;
					c[i] = n;
					return with(c);
				});
			}
		}
	};
	walk(doc, QString(), [](const QJsonValue &v) { return v.toObject(); });
	return list;
}

void test_service_profile_document::sameVerdictAsSchema_data()
{
	QTest::addColumn<QJsonObject>("doc");
	const QString dir(SERVICE_TEST_DATA "/");
	QJsonObject opc = load(dir + "profiles/opcua-server-keygen.json");
	QJsonObject only = load(dir + "profiles/opcua-server-only.json");
	/* one document has every optional member of the OT families, and
	 * short lists, so that every entry is walked through in time */
	opc["warnings"] = QJsonArray{ QJsonObject{ { "id", "w" },
		{ "devices", "d" }, { "text", "t" },
		{ "references", QJsonArray{ "r" } } } };
	opc["crl_size_budget"] = 4096;
	QJsonObject ku = opc["ku_by_key_type"].toObject();
	QJsonObject ec = ku["ec"].toObject();
	ec["optional_bits"] = QJsonArray{ "keyAgreement" };
	ku["ec"] = ec;
	opc["ku_by_key_type"] = ku;
	QJsonObject subject = opc["subject"].toObject();
	subject["forbidden_characters"] = QJsonArray{ QJsonObject{
		{ "device_class", "c" }, { "characters", "/" },
		{ "reference", "" } } };
	opc["subject"] = subject;
	QTest::newRow("opcua, every member") << opc;
	QTest::newRow("tls, EKU of the CSR") <<
		load(SCHEMA_DATA "/examples/tls-eku-from-csr.json");
	QTest::newRow("generic, key types without a hash") <<
		load(SCHEMA_DATA "/examples/pqc-tls-client.json");
	QTest::newRow("generic, CA with path_len") <<
		load(dir + "profiles/generic/xca-sub-ca.json");
	QTest::newRow("generic, e-mail") <<
		load(dir + "profiles/generic/email.json");
}

/* The members the allOf blocks of the schema ask for */
static bool deciding(const QString &path)
{
	static const QStringList members { "schema", "family", "key_source",
		"key_types", "eku_default", "csr_eku", "basic_constraints.ca",
		"san.uri.count" };
	return members.contains(path.section('[', 0, 0));
}

void test_service_profile_document::sameVerdictAsSchema()
{
	QFETCH(QJsonObject, doc);
	QVERIFY(schema.valid(doc));
	QCOMPARE(refused(doc), QString());
	QStringList wrong;
	int valid = 0, invalid = 0;
	for (const Change &c : changes(doc)) {
		bool good = schema.valid(c.doc);
		(good ? valid : invalid)++;
		QString member = refused(c.doc);
		/* the error names the changed member or one in it, for an
		 * entry that repeats another one the later of the two;
		 * another member only where the changed one decides about it */
		QString list = c.path.endsWith(']') ?
			c.path.left(c.path.lastIndexOf('[')) : c.path;
		bool here = member == c.path || (!c.exact &&
			(member.startsWith(c.path + ".") ||
			 member.startsWith(list + "[")));
		/* the validity must also make sense (profile.cpp) */
		bool stricter = c.path.startsWith("validity.") &&
			(here || member == "validity.default");
		if (good ? !member.isEmpty() && !stricter :
			   !here && (c.exact || !deciding(c.path) ||
				member.isEmpty() || member.startsWith("without")))
			wrong << QString("%1 %2: the schema %3 it, the engine names '%4'")
				.arg(c.path, c.what, good ? "accepts" : "refuses",
					member);
	}
	qInfo("%d valid and %d invalid documents", valid, invalid);
	QVERIFY(valid > 50 && invalid > 1000);
	QVERIFY2(wrong.isEmpty(), CCHAR(QString("%1 wrong\n%2").arg(wrong.size())
		.arg(QStringList(wrong.mid(0, 40)).join("\n"))));
}

/* The migration of a template writes no profile the schema refuses: it names
 * six purposes, any other one is an OID there */
void test_service_profile_document::templateWithNamedEku()
{
	TemplateSpec t;
	t.name = "Smart card";
	t.validity = 1;
	t.extensions.basicCA = ExtensionSpec::bc_not_ca;
	t.extensions.subjectKeyId = t.extensions.authorityKeyId = true;
	t.extensions.keyUsage << "digitalSignature";
	t.extensions.extKeyUsage << "clientAuth" << "msSmartcardLogin" <<
		"1.3.6.1.5.5.7.3.17";
	QJsonObject doc = Profile::fromTemplate(t);
	QCOMPARE(doc["eku"].toObject()["purposes"].toArray(), (QJsonArray{
		"clientAuth", "1.3.6.1.4.1.311.20.2.2", "1.3.6.1.5.5.7.3.17" }));
	QVERIFY(schema.valid(doc));
	QCOMPARE(refused(doc), QString());

	TemplateSpec unknown = t, big = t;
	unknown.extensions.extKeyUsage << "no such purpose";
	big.extensions.basicCA = ExtensionSpec::bc_ca;
	big.extensions.pathLen = "4294967296";
	for (const auto &c : { std::make_pair(unknown, "no such purpose"),
			std::make_pair(big, "pathLen") }) {
		try {
			Profile::fromTemplate(c.first);
			QFAIL("migrated");
		} catch (serviceError &err) {
			QCOMPARE(err.code, QString("template_not_migratable"));
			QVERIFY(err.getString().contains(c.second));
		}
	}
}

QTEST_GUILESS_MAIN(test_service_profile_document)
#include "test_service_profile_document.moc"
