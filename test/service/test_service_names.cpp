/* vi: set sw=4 ts=4:
 *
 * The names of a certificate before it is signed (BTD-167): the syntax of
 * every dNSName (the fuzz table of step-ca #2714), the name constraints of
 * every CA up to the root, the EKU as a subset of the issuers' EKU and the
 * name policies of bxc-pki (schemas/policy.schema.json, examples copied
 * to data/policies/). A refused name is a typed error that names the rule
 * and the value, audited as a failure; no row is stored and no serial is
 * drawn.
 */

#include <QJsonArray>
#include <QJsonDocument>
#include <QSqlError>
#include <QSqlQuery>
#include <QSqlRecord>

#include <openssl/err.h>

#include "lib/audit.h"
#include "lib/database_model.h"
#include "lib/db_key.h"
#include "lib/db_x509.h"
#include "lib/exception.h"
#include "lib/issuance.h"
#include "lib/pki_x509.h"
#include "lib/policy.h"
#include "lib/x509rev.h"

#include "ServiceTestCase.h"

class test_service_names : public ServiceTestCase
{
	Q_OBJECT

	ServiceContext ctx{ ServiceContext::cli, "os:service-test" };

	static pki_key *newKey(const QString &name)
	{
		return Database.model<db_key>()->newKey(keyjob("EC:prime256v1"), name);
	}
	static x509name dn(const QString &cn, const QString &o = "BxC Security")
	{
		x509name n;
		n.addEntryByNid(NID_countryName, "DE");
		if (!o.isEmpty())
			n.addEntryByNid(NID_organizationName, o);
		n.addEntryByNid(NID_commonName, cn);
		return n;
	}
	static IssuanceSpec caSpec(const QString &cn, pki_x509 *signer);
	static IssuanceSpec leafSpec(const QString &san, pki_x509 *signer);
	static Policy policy(const QString &id)
	{
		return Policy::fromFile(QString(SERVICE_TEST_DATA "/policies/%1.json")
					.arg(id));
	}
	pki_x509 *issue(const IssuanceSpec &spec);
	/* the code, "" when issued; a refusal must store nothing. rule:
	 * the rule member of the error (BTD-153) */
	QString attempt(const IssuanceSpec &spec, QString *message = nullptr,
			QString *rule = nullptr);

  private slots:
	void dnsSyntax_data();
	void dnsSyntax();
	void nameConstraintsOverTheChain();
	void ekuSubsetOfIssuer();
	void policyNames_data();
	void policyNames();
	void policyIsTyped();
	void minimumContent();
	void strictIssuerKeyUsage();
	void uniquenessWithStatusFilter();
	void uniquenessSelfSignedScope();
	void uniquenessNotYetValid();
	void uniquenessReadsDatabase();
	void invalidPolicy();
	void otherNameForms_data();
	void otherNameForms();
	void ruleBoundaries_data();
	void ruleBoundaries();
	void spellings_data();
	void spellings();
	void uncheckableNames();
};

IssuanceSpec test_service_names::caSpec(const QString &cn, pki_x509 *signer)
{
	IssuanceSpec spec;
	spec.name = cn;
	spec.subject = dn(cn);
	spec.key = newKey(cn);
	spec.signer = signer;
	spec.notBefore = a1time();
	spec.notAfter = a1time(QDateTime::currentDateTimeUtc().addDays(
				signer ? 1825 : 3650));
	spec.hashAlgo = digest(NID_sha256);
	spec.extensions.basicCA = ExtensionSpec::bc_ca;
	spec.extensions.basicCritical = true;
	spec.extensions.subjectKeyId = true;
	spec.extensions.authorityKeyId = true;
	spec.extensions.keyUsage << "keyCertSign" << "cRLSign";
	spec.extensions.keyUsageCritical = true;
	return spec;
}

IssuanceSpec test_service_names::leafSpec(const QString &san, pki_x509 *signer)
{
	IssuanceSpec spec;
	spec.name = "leaf " + san;
	spec.subject = dn("leaf");
	spec.key = newKey(spec.name);
	spec.signer = signer;
	spec.notBefore = a1time();
	spec.notAfter = a1time(QDateTime::currentDateTimeUtc().addDays(90));
	spec.hashAlgo = digest(NID_sha256);
	spec.extensions.basicCA = ExtensionSpec::bc_not_ca;
	spec.extensions.basicCritical = true;
	spec.extensions.subjectKeyId = true;
	spec.extensions.authorityKeyId = true;
	spec.extensions.keyUsage << "digitalSignature";
	spec.extensions.extKeyUsage << "serverAuth";
	spec.extensions.subjectAltName = san;
	return spec;
}

pki_x509 *test_service_names::issue(const IssuanceSpec &spec)
{
	try {
		return Database.model<db_x509>()->newCert(ctx, spec);
	} catch (errorEx &err) {
		qWarning() << "newCert failed:" << err.getString();
		return nullptr;
	}
}

QString test_service_names::attempt(const IssuanceSpec &spec, QString *message,
		QString *rule)
{
	int stored = Store.getAll<pki_x509>().size();
	int audit = AuditLog::entries().size();
	QSqlQuery q;
	q.exec("SELECT COUNT(*) FROM certs");
	int rows = q.next() ? q.value(0).toInt() : -1;
	try {
		Database.model<db_x509>()->newCert(ctx, spec);
		return QString();
	} catch (serviceError &err) {
		if (message)
			*message = err.getString();
		if (rule)
			*rule = err.details.value("rule").toString();
		/* refused before the serial: nothing stored, one failure entry */
		if (Store.getAll<pki_x509>().size() != stored)
			return "<stored>";
		q.exec("SELECT COUNT(*) FROM certs");
		if (!q.next() || q.value(0).toInt() != rows)
			return "<row>";
		QList<AuditEntry> e = AuditLog::entries();
		if (e.size() != audit + 1 || e.last().result != "failure" ||
		    e.last().errorCode != err.code)
			return "<audit>";
		return err.code;
	} catch (errorEx &err) {
		return "<errorEx: " + err.getString() + ">";
	}
}

/* The fuzz table: what a dNSName must look like, with or without policy */
void test_service_names::dnsSyntax_data()
{
	QTest::addColumn<QString>("san");
	QTest::addColumn<QString>("code");

	QTest::newRow("host name") << "DNS:plc10.plant.example" << "";
	QTest::newRow("single label without policy") << "DNS:plc10" << "";
	QTest::newRow("wildcard") << "DNS:*.plant.example" << "";
	QTest::newRow("A-label") << "DNS:xn--mnchen-3ya.example" << "";
	QTest::newRow("empty label") << "DNS:plc10..example" << "invalid_dns_name";
	QTest::newRow("trailing dot") << "DNS:plc10.example." << "invalid_dns_name";
	QTest::newRow("U-label") << "DNS:münchen.example" << "invalid_dns_name";
	QTest::newRow("invalid A-label") << "DNS:xn--zz.example" << "invalid_dns_name";
	QTest::newRow("wildcard inside") << "DNS:www.*.example" << "invalid_dns_name";
	QTest::newRow("hyphen first") << "DNS:-plc.example" << "invalid_dns_name";
	QTest::newRow("underscore") << "DNS:plc_10.example" << "invalid_dns_name";
	QTest::newRow("wildcard on a TLD") << "DNS:*.com" << "invalid_dns_name";
	QTest::newRow("IP address as name") << "DNS:10.0.0.1" << "invalid_dns_name";
	QTest::newRow("longer than 253") << "DNS:" + QString("a.").repeated(127) + "example"
		<< "invalid_dns_name";
}

void test_service_names::dnsSyntax()
{
	QFETCH(QString, san);
	QFETCH(QString, code);
	pki_x509 *ca = issue(caSpec("Root CA", nullptr));
	QVERIFY(ca);
	QString message;
	QCOMPARE(attempt(leafSpec(san, ca), &message), code);
	if (!code.isEmpty())
		QVERIFY2(message.contains(san.mid(4)), CCHAR(message));
}

/* A SAN the intermediate permits but the root excludes is refused, and
 * the error names the root */
void test_service_names::nameConstraintsOverTheChain()
{
	IssuanceSpec r = caSpec("Plant Root", nullptr);
	r.extensions.nameConstraints =
		"critical, permitted;DNS:plant.example, excluded;DNS:secret.plant.example";
	pki_x509 *root = issue(r);
	QVERIFY(root);
	IssuanceSpec m = caSpec("Line CA", root);
	m.extensions.nameConstraints = "critical, permitted;DNS:plant.example";
	pki_x509 *mid = issue(m);
	QVERIFY(mid);

	QCOMPARE(attempt(leafSpec("DNS:plc10.line.plant.example", mid)), QString());
	QString message;
	QCOMPARE(attempt(leafSpec("DNS:plc11.secret.plant.example", mid), &message),
		QString("name_constraints_violation"));
	QVERIFY2(message.contains("Plant Root") && !message.contains("'Line CA'"),
		CCHAR(message));
	QCOMPARE(attempt(leafSpec("DNS:plc12.other.example", mid), &message),
		QString("name_constraints_violation"));
	QVERIFY2(message.contains("Line CA"), CCHAR(message));
	/* a CN that looks like a host name counts when there is no SAN
	 * (review of xca#56, NAME_CONSTRAINTS_check_CN) */
	IssuanceSpec cnOnly = leafSpec("", mid);
	cnOnly.subject = dn("plc13.secret.plant.example");
	QCOMPARE(attempt(cnOnly, &message), QString("name_constraints_violation"));
}

/* step-ca #2536: an end entity cannot have purposes its CA does not */
void test_service_names::ekuSubsetOfIssuer()
{
	IssuanceSpec c = caSpec("TLS Server CA", nullptr);
	c.extensions.extKeyUsage << "serverAuth";
	pki_x509 *ca = issue(c);
	QVERIFY(ca);
	QCOMPARE(attempt(leafSpec("DNS:www.example", ca)), QString());
	IssuanceSpec both = leafSpec("DNS:both.example", ca);
	both.extensions.extKeyUsage << "clientAuth";
	QString message;
	QCOMPARE(attempt(both, &message), QString("eku_not_in_issuer"));
	QVERIFY2(message.contains("clientAuth") && message.contains("TLS Server CA"),
		CCHAR(message));

	IssuanceSpec any = caSpec("Any CA", nullptr);
	any.extensions.extKeyUsage << "anyExtendedKeyUsage";
	pki_x509 *anyCa = issue(any);
	QVERIFY(anyCa);
	IssuanceSpec leaf = leafSpec("DNS:any.example", anyCa);
	leaf.extensions.extKeyUsage << "clientAuth" << "codeSigning";
	QCOMPARE(attempt(leaf), QString());
}

void test_service_names::policyNames_data()
{
	QTest::addColumn<QString>("policy");
	QTest::addColumn<QString>("san");
	QTest::addColumn<QString>("o");
	QTest::addColumn<QString>("code");

	QString lab = "ot-lab-names", web = "web-wildcard", O = "BxC Security";
	QTest::newRow("lab subtree") << lab << "DNS:plc10.lab.example.org" << O << "";
	QTest::newRow("lab single label") << lab << "DNS:plc10" << O << "";
	QTest::newRow("lab single label, other pattern") << lab << "DNS:scalance" << O << "";
	QTest::newRow("single label without explicit rule") << lab << "DNS:switch" << O
		<< "policy_name_not_allowed";
	QTest::newRow("single label not matching") << lab << "DNS:plc10x" << O
		<< "policy_name_not_allowed";
	QTest::newRow("denied exact") << lab << "DNS:ca.lab.example.org" << O
		<< "policy_name_denied";
	QTest::newRow("outside the subtree") << lab << "DNS:www.example.com" << O
		<< "policy_name_not_allowed";
	/* it covers the denied ca.lab.example.org */
	QTest::newRow("wildcard without flag") << lab << "DNS:*.lab.example.org" << O
		<< "policy_name_denied";
	QTest::newRow("wildcard without flag, nothing denied below") << lab
		<< "DNS:*.line1.lab.example.org" << O << "policy_name_not_allowed";
	QTest::newRow("lab network") << lab << "IP:192.0.2.10" << O << "";
	QTest::newRow("outside the networks") << lab << "IP:172.16.0.1" << O
		<< "policy_name_not_allowed";
	QTest::newRow("urn prefix") << lab << "URI:urn:bxc:lab:plc10" << O << "";
	QTest::newRow("other urn") << lab << "URI:urn:other:plc10" << O
		<< "policy_name_not_allowed";
	QTest::newRow("no e-mail at all") << lab << "email:ops@example.org" << O
		<< "policy_name_not_allowed";
	QTest::newRow("other organisation") << lab << "DNS:plc10" << "Other"
		<< "policy_name_not_allowed";

	QTest::newRow("wildcard covering a denied subtree") << web << "DNS:*.example.com"
		<< O << "policy_name_denied";
	QTest::newRow("wildcard allowed") << web << "DNS:*.www.example.com" << O << "";
	QTest::newRow("wildcard in denied subtree") << web << "DNS:*.internal.example.com"
		<< O << "policy_name_denied";
	QTest::newRow("host in denied subtree") << web << "DNS:db.internal.example.com"
		<< O << "policy_name_denied";
	QTest::newRow("wildcard elsewhere") << web << "DNS:*.example.org" << O
		<< "policy_name_not_allowed";
	QTest::newRow("IPv6 network") << web << "IP:2001:db8::1" << O << "";
	QTest::newRow("IPv6 denied") << web << "IP:2001:db8:ffff::1" << O
		<< "policy_name_denied";
	QTest::newRow("URI host subtree") << web << "URI:https://www.example.com/x" << O << "";
	QTest::newRow("URI other host") << web << "URI:https://example.org/" << O
		<< "policy_name_not_allowed";
	QTest::newRow("mailbox at the host") << web << "email:bob@example.com" << O << "";
	QTest::newRow("denied mailbox") << web << "email:root@example.com" << O
		<< "policy_name_denied";
	QTest::newRow("mailbox below the host") << web << "email:bob@mail.example.com" << O
		<< "policy_name_not_allowed";
}

void test_service_names::policyNames()
{
	QFETCH(QString, policy);
	QFETCH(QString, san);
	QFETCH(QString, o);
	QFETCH(QString, code);
	pki_x509 *ca = issue(caSpec("Policy CA", nullptr));
	QVERIFY(ca);
	IssuanceSpec spec = leafSpec(san, ca);
	spec.subject = dn("leaf", o);
	spec.policies << test_service_names::policy(policy);
	QString message, rule;
	QCOMPARE(attempt(spec, &message, &rule), code);
	if (!code.isEmpty()) {
		QVERIFY2(message.contains(policy), CCHAR(message));
		/* the deciding member of the policy as data (BTD-153) */
		QVERIFY2(rule.startsWith("names."), CCHAR(rule));
		if (code == "policy_name_denied")
			QVERIFY2(rule.endsWith(".deny"), CCHAR(rule));
	}
}

/* The error names the policy, the rule and the value */
void test_service_names::policyIsTyped()
{
	pki_x509 *ca = issue(caSpec("Policy CA", nullptr));
	IssuanceSpec spec = leafSpec("DNS:ca.lab.example.org", ca);
	spec.policies << policy("ot-lab-names");
	QString message, rule;
	QCOMPARE(attempt(spec, &message, &rule), QString("policy_name_denied"));
	QCOMPARE(rule, QString("names.dns.deny"));
	QVERIFY2(message.contains("ot-lab-names") &&
		 message.contains("ca.lab.example.org") &&
		 message.contains("\"type\":\"exact\""), CCHAR(message));
	/* without the policy the same name is issued */
	spec.policies.clear();
	QCOMPARE(attempt(spec), QString());
}

/* A certificate without extensions and one without the required O are
 * refused only under a policy that asks for them */
void test_service_names::minimumContent()
{
	pki_x509 *ca = issue(caSpec("Content CA", nullptr));
	IssuanceSpec bare;
	bare.name = "bare";
	bare.subject = dn("bare");
	bare.key = newKey("bare");
	bare.signer = ca;
	bare.notBefore = a1time();
	bare.notAfter = a1time(QDateTime::currentDateTimeUtc().addDays(30));
	bare.hashAlgo = digest(NID_sha256);
	bare.policies << policy("strict-content");
	QCOMPARE(attempt(bare), QString("policy_no_extensions"));
	bare.policies.clear();
	QCOMPARE(attempt(bare), QString());

	IssuanceSpec noO = leafSpec("DNS:no-o.example", ca);
	noO.subject = dn("no-o", QString());
	noO.policies << policy("strict-content");
	QString message;
	QCOMPARE(attempt(noO, &message), QString("policy_missing_dn_attribute"));
	QVERIFY2(message.contains("O ") || message.contains(" O"), CCHAR(message));
	noO.policies.clear();
	QCOMPARE(attempt(noO), QString());
}

/* Strict mode refuses an issuer without key usage; the default lets it
 * sign with a warning (BTD-55) */
void test_service_names::strictIssuerKeyUsage()
{
	IssuanceSpec c = caSpec("No KU CA", nullptr);
	c.extensions.keyUsage.clear();
	pki_x509 *ca = issue(c);
	QVERIFY(ca);
	IssuanceSpec leaf = leafSpec("DNS:strict.example", ca);
	leaf.policies << policy("strict-content");
	QCOMPARE(attempt(leaf), QString("policy_issuer_key_usage"));
	leaf.policies.clear();
	QCOMPARE(attempt(leaf), QString());
	QVERIFY(AuditLog::entries().last().params.value("warning").toString()
		.contains("issuer_without_key_usage"));
}

/* Only valid certificates count: after the revocation the same subject
 * can be issued again */
void test_service_names::uniquenessWithStatusFilter()
{
	pki_x509 *ca = issue(caSpec("Unique CA", nullptr));
	IssuanceSpec first = leafSpec("DNS:unique.example", ca);
	first.policies << policy("strict-content");
	pki_x509 *cert = issue(first);
	QVERIFY(cert);
	IssuanceSpec second = leafSpec("DNS:other.example", ca);
	second.policies << policy("strict-content");
	QString message;
	QCOMPARE(attempt(second, &message), QString("policy_not_unique"));
	QVERIFY2(message.contains("subject_dn"), CCHAR(message));

	/* another CA is another scope */
	pki_x509 *other = issue(caSpec("Other CA", nullptr));
	IssuanceSpec elsewhere = leafSpec("DNS:elsewhere.example", other);
	elsewhere.policies << policy("strict-content");
	QCOMPARE(attempt(elsewhere), QString());

	x509rev rev;
	rev.setReason("Key Compromise");
	Database.model<db_x509>()->revoke(ctx, cert, rev);
	QCOMPARE(attempt(second), QString());
}

/* BTD-201: with scope issuer, the scope of a self-signed certificate is
 * the self-signed certificates of the same key. Two roots with the same
 * subject and different keys are separate scopes; a root issued again
 * with the same key is in the scope of the first. Before, a root was in
 * no other root's scope (its signer is itself, spec.signer was nullptr),
 * so the root issued again was accepted. */
void test_service_names::uniquenessSelfSignedScope()
{
	IssuanceSpec first = caSpec("Same Root", nullptr);
	first.policies << policy("strict-content");
	pki_x509 *root = issue(first);
	QVERIFY(root);
	IssuanceSpec other = caSpec("Same Root", nullptr);
	other.name = "Same Root (new key)";
	other.policies << policy("strict-content");
	QCOMPARE(attempt(other), QString());

	IssuanceSpec again = caSpec("Same Root", nullptr);
	again.name = "Same Root (same key)";
	again.key = first.key;
	again.policies << policy("strict-content");
	QString message;
	QCOMPARE(attempt(again, &message), QString("policy_not_unique"));
	QVERIFY2(message.contains("subject_dn"), CCHAR(message));
}

/* BTD-201: the uniqueness rule reads the certificates of the database,
 * not the store of this process. A certificate another process stored
 * after this one loaded the database is in the database only; here it
 * is made so by deleting it (out of the store and the database) and
 * writing its rows back behind the store's back. */
void test_service_names::uniquenessReadsDatabase()
{
	pki_x509 *ca = issue(caSpec("Shared CA", nullptr));
	IssuanceSpec first = leafSpec("DNS:first.example", ca);
	first.policies << policy("strict-content");
	pki_x509 *other = issue(first);
	QVERIFY(other);
	QVariant id = other->getSqlItemId();
	QSqlQuery q;
	q.prepare("SELECT hash, iss_hash, serial, issuer, ca, cert FROM certs "
		"WHERE item=?");
	q.addBindValue(id);
	QVERIFY2(q.exec() && q.next(), CCHAR(q.lastError().text()));
	QSqlRecord row = q.record();
	Database.model<db_x509>()->deleteItems(ctx, { other });
	q.prepare("UPDATE items SET del=0 WHERE id=?");
	q.addBindValue(id);
	QVERIFY2(q.exec(), CCHAR(q.lastError().text()));
	q.prepare("INSERT INTO certs (item, hash, iss_hash, serial, issuer, ca, "
		"cert) VALUES (?, ?, ?, ?, ?, ?, ?)");
	q.addBindValue(id);
	for (int i = 0; i < row.count(); i++)
		q.addBindValue(row.value(i));
	QVERIFY2(q.exec(), CCHAR(q.lastError().text()));
	QVERIFY(!Store.lookupPki<pki_x509>(id));

	IssuanceSpec again = leafSpec("DNS:again.example", ca);
	again.policies << policy("strict-content");
	QString message;
	QCOMPARE(attempt(again, &message), QString("policy_not_unique"));
	QVERIFY2(message.contains("subject_dn"), CCHAR(message));
}

/* BTD-201: a certificate whose notBefore is in the future has the status
 * not_yet_valid, not valid: a rule on valid certificates lets the same
 * subject be issued, a rule that names not_yet_valid does not */
void test_service_names::uniquenessNotYetValid()
{
	pki_x509 *ca = issue(caSpec("Future CA", nullptr));
	IssuanceSpec future = leafSpec("DNS:future.example", ca);
	future.notBefore = a1time(QDateTime::currentDateTimeUtc().addDays(10));
	future.notAfter = a1time(QDateTime::currentDateTimeUtc().addDays(40));
	future.policies << policy("strict-content");
	QVERIFY(issue(future));
	IssuanceSpec now = leafSpec("DNS:now.example", ca);
	now.policies << policy("strict-content");
	QCOMPARE(attempt(now), QString());

	QJsonObject doc = policy("strict-content").document();
	QJsonObject u = doc["uniqueness"].toObject();
	u["status"] = QJsonArray{ "valid", "not_yet_valid" };
	doc["uniqueness"] = u;
	doc["id"] = "strict-future";
	IssuanceSpec blocked = leafSpec("DNS:blocked.example", ca);
	blocked.policies << Policy::fromJson(doc);
	QCOMPARE(attempt(blocked), QString("policy_not_unique"));
}

void test_service_names::invalidPolicy()
{
	QJsonObject doc = policy("ot-lab-names").document();
	QCOMPARE(Policy::fromJson(doc).id, QString("ot-lab-names"));
	QJsonObject v2 = doc;
	v2["schema"] = "urn:bxc-pki:schema:policy:v2";
	QJsonObject empty;
	empty["schema"] = doc["schema"];
	empty["id"] = "empty";
	QJsonObject regex = doc;
	QJsonObject names = regex["names"].toObject();
	QJsonObject dns = names["dns"].toObject();
	dns["allow"] = QJsonArray{ QJsonObject{ { "type", "single-label" },
					{ "pattern", "plc[0-9" } } };
	names["dns"] = dns;
	regex["names"] = names;
	QList<QJsonObject> bad { v2, empty, regex };
	/* every rule as the schema has it (review of xca#56, blocker 5) */
	auto with = [&](const char *form, const char *list, const QJsonValue &rule) {
		QJsonObject d = doc;
		QJsonObject n = d["names"].toObject();
		QJsonObject f = n[form].toObject();
		f[list] = QJsonArray{ rule };
		n[form] = f;
		d["names"] = n;
		return d;
	};
	bad << with("ip", "allow", "192.0.2.10")
	    << with("ip", "deny", "10.0.0.0/33")
	    << with("ip", "deny", QJsonObject{ { "network", "10.0.0.0/8" } })
	    << with("dns", "deny", QJsonObject{ { "type", "subtree " },
					{ "value", "example.com" } })
	    << with("dns", "deny", QJsonObject{ { "type", "exact" },
					{ "value", ".example.com" } })
	    << with("dns", "allow", QJsonObject{ { "type", "subtree" },
					{ "value", "example.com" }, { "extra", 1 } })
	    << with("email", "deny", QJsonObject{ { "type", "mailbox" },
					{ "value", "a@b@example.com" } })
	    << with("uri", "deny", QJsonObject{ { "type", "starts-with" },
					{ "value", "urn:" } })
	    << with("dn", "allow", QJsonObject{ { "type", "exact" } });
	for (const QJsonObject &b : bad) {
		try {
			Policy::fromJson(b);
			QFAIL(QJsonDocument(b["names"].toObject()).toJson().constData());
		} catch (serviceError &err) {
			QCOMPARE(err.code, QString("invalid_policy"));
		}
	}
}

/* Blocker 4: names of other forms and the subject emailAddress do not
 * pass a policy that rules on names */
void test_service_names::otherNameForms_data()
{
	QTest::addColumn<QString>("san");
	QTest::addColumn<QString>("email");
	QTest::addColumn<QString>("code");
	QTest::newRow("otherName") << "DNS:plc10, otherName:1.3.6.1.4.1.311.20.2.3;UTF8:ceo@evil.org"
		<< "" << "policy_name_not_allowed";
	QTest::newRow("registeredID") << "DNS:plc10, RID:1.2.3.4" << ""
		<< "policy_name_not_allowed";
	QTest::newRow("subject emailAddress") << "DNS:plc10" << "ceo@evil.org"
		<< "policy_name_not_allowed";
	QTest::newRow("only allowed names") << "DNS:plc10" << "" << "";
}

void test_service_names::otherNameForms()
{
	QFETCH(QString, san);
	QFETCH(QString, email);
	QFETCH(QString, code);
	pki_x509 *ca = issue(caSpec("Policy CA", nullptr));
	IssuanceSpec spec = leafSpec(san, ca);
	if (!email.isEmpty()) {
		x509name n = dn("leaf");
		n.addEntryByNid(NID_pkcs9_emailAddress, email);
		spec.subject = n;
	}
	spec.policies << policy("ot-lab-names");
	QCOMPARE(attempt(spec), code);
}

/* Minors 7 and 8: a URI prefix ends at a boundary, an IPv4-mapped IPv6
 * address is an IPv4 address */
void test_service_names::ruleBoundaries_data()
{
	QTest::addColumn<QString>("san");
	QTest::addColumn<QString>("code");
	QTest::newRow("URI below the prefix") << "URI:https://plc.example.com/opc"
		<< "";
	QTest::newRow("URI host continues") << "URI:https://plc.example.com.evil.org/"
		<< "policy_name_not_allowed";
	QTest::newRow("URI user part") << "URI:https://plc.example.com@evil.org/"
		<< "policy_name_not_allowed";
	QTest::newRow("IPv4") << "IP:192.168.1.5" << "";
	QTest::newRow("IPv4 denied") << "IP:10.1.2.3" << "policy_name_denied";
	QTest::newRow("IPv4-mapped denied") << "IP:::ffff:10.1.2.3" << "policy_name_denied";
}

void test_service_names::ruleBoundaries()
{
	QFETCH(QString, san);
	QFETCH(QString, code);
	QJsonObject doc {
		{ "schema", "urn:bxc-pki:schema:policy:v1" },
		{ "id", "boundaries" },
		{ "description", "URI prefix and IP rules" },
		{ "names", QJsonObject{
			{ "uri", QJsonObject{ { "allow", QJsonArray{ QJsonObject{
				{ "type", "prefix" },
				{ "value", "https://plc.example.com" } } } } } },
			{ "ip", QJsonObject{ { "deny", QJsonArray{ "10.0.0.0/8" } } } },
		} },
	};
	pki_x509 *ca = issue(caSpec("Policy CA", nullptr));
	IssuanceSpec spec = leafSpec(san, ca);
	spec.policies << Policy::fromJson(doc);
	QCOMPARE(attempt(spec), code);
}

/* BTD-347: a name under one deny and one allow rule. Both columns are the
 * code of the refusal, "" if issued. */
void test_service_names::spellings_data()
{
	QTest::addColumn<QString>("form");
	QTest::addColumn<QString>("rule");
	QTest::addColumn<QString>("name");
	QTest::addColumn<QString>("deny");
	QTest::addColumn<QString>("allow");
	QString denied = "policy_name_denied", no = "policy_name_not_allowed";
	int n = 0;
	auto row = [&](const char *form, const char *rule, const QString &name,
			const QString &deny, const QString &allow) {
		QTest::addRow("%d %s", ++n, name.toUtf8().toPercentEncoding(
			" :/@").constData())
			<< form << rule << name << deny << allow;
	};
	QString u = QString::fromUtf8("m\u00fcnchen");

	const char *single = R"({"type":"single-label","pattern":"PLC[0-9]+"})";
	row("dns", single, "DNS:plc10", denied, "");
	row("dns", single, "DNS:PLC10", denied, "");
	row("dns", single, "DNS:plcx", "", no);
	const char *exact = R"({"type":"exact","value":"a.evil.com"})";
	row("dns", exact, "DNS:A.EVIL.com", denied, "");
	row("dns", exact, "DNS:*.evil.com", denied, no);

	row("ip", "\"10.0.0.0/8\"", "IP:::ffff:10.1.2.3", denied, "");
	row("ip", "\"::ffff:a00:0/104\"", "IP:10.1.2.3", denied, "");
	row("ip", "\"::ffff:a00:0/104\"", "IP:11.1.2.3", "", no);
	row("ip", "\"::/0\"", "IP:::ffff:10.1.2.3", denied, no);
	row("ip", "\"::/0\"", "IP:10.1.2.3", "", no);

	const char *host = R"({"type":"prefix","value":"https://evil.com"})";
	row("uri", host, "URI:https://evil.com", denied, "");
	row("uri", host, "URI:https://evil.com:443/x", denied, "");
	row("uri", host, "URI:https://evil.com?x", denied, "");
	row("uri", host, "URI:https://evil.com:8443/x", denied, no);
	row("uri", host, "URI:https://evil.com.b.org/", denied, no);
	row("uri", host, "URI:http://evil.com/", "", no);
	const char *urn = R"({"type":"prefix","value":"urn:bxc:lab"})";
	row("uri", urn, "URI:URN:BXC:lab", denied, "");
	row("uri", urn, "URI:urn:bxc:lab:1", denied, no);
	row("uri", urn, "URI:urn:bxc:LAB", denied, no);
	row("uri", urn, "URI:urn:bxc%3Alab", no, no);
	const char *one = R"({"type":"exact","value":"urn:bxc:one"})";
	for (const char *same : { "urn:bxc:one?=a", "urn:bxc:one?+a",
			"urn:bxc:one#f", "urn:bxc:ONE" })
		row("uri", one, QString("URI:") + same, denied, no);
	row("uri", one, "URI:urn:bxc:one2", "", no);
	const char *port = R"({"type":"prefix","value":"opc.tcp://plc1:4840"})";
	row("uri", port, "URI:opc.tcp://plc1:4840/x", denied, "");
	row("uri", port, "URI:opc.tcp://plc1:4841/", "", no);
	row("uri", port, "URI:opc.tcp://plc10:4840/", "", no);
	/* a URI that hides its host from a host rule */
	const char *sub = R"({"type":"host-subtree","value":"evil.com"})";
	for (const char *hidden : { "sip:evil.com", "mailto:a@evil.com",
			"file:////evil.com/x", "view-source:https://evil.com/" })
		row("uri", sub, QString("URI:") + hidden, no, no);
	row("uri", sub, "URI:urn:evil:com", "", no);
	const char *all = R"({"type":"prefix","value":"https://"})";
	row("uri", all, "URI:HTTPS://a.org/", denied, "");

	const char *box = R"({"type":"mailbox","value":"root@evil.com"})";
	row("email", box, "email:root@EVIL.com", denied, "");
	row("email", box, "email:Root@evil.com", denied, no);
	/* the e-mail address of the subject can have a Unicode host */
	const char *idn = R"({"type":"host","value":"xn--mnchen-3ya.org"})";
	row("email", idn, "subject:bob@" + u + ".org", denied, "");
	row("email", idn, "subject:bob@xn--mnchen-3ya.org", denied, "");

	const char *cn = R"({"type":"exact","value":"Evil Corp"})";
	row("dn", cn, "CN:Evil Corp", denied, "");
	row("dn", cn, "CN:EVIL CORP", denied, no);
	row("dn", cn, QString::fromUtf8("CN:Evil\u00a0Corp"), no, no);
	row("dn", cn, QString::fromUtf8("CN:\ufeffEvil Corp"), no, no);
	row("dn", cn, QString::fromUtf8("CN:\uff25vil Corp"), denied, no);
	const char *re = R"({"type":"pattern","pattern":"evil.*"})";
	row("dn", re, "CN:evil corp", denied, "");
	row("dn", re, "CN:Evil corp", denied, no);
	/* a compatibility character in the pattern, another case */
	row("dn", "{\"type\":\"pattern\",\"pattern\":\"simatic\xe2\x84\xa2.*\"}",
		QString::fromUtf8("CN:SIMATIC\u2122 PLC"), denied, no);
	row("dn", re, QString::fromUtf8("CN:\uff45vil corp"), denied, no);
	row("dn", R"({"type":"pattern","pattern":"[^A-Z]+"})", "CN:evil", denied, "");
}

void test_service_names::spellings()
{
	QFETCH(QString, form);
	QFETCH(QString, rule);
	QFETCH(QString, name);
	QFETCH(QString, deny);
	QFETCH(QString, allow);
	pki_x509 *ca = issue(caSpec("Policy CA", nullptr));
	QVERIFY(ca);
	QString kind = name.section(':', 0, 0), value = name.section(':', 1);
	for (const char *list : { "deny", "allow" }) {
		IssuanceSpec spec = leafSpec(kind == "CN" || kind == "subject" ?
					QString() : name, ca);
		if (kind == "CN" || kind == "subject") {
			X509_NAME *raw = X509_NAME_new();
			QByteArray utf8 = value.toUtf8();
			X509_NAME_add_entry_by_NID(raw, kind == "CN" ?
				NID_commonName : NID_pkcs9_emailAddress,
				V_ASN1_UTF8STRING, (const unsigned char *)
				utf8.constData(), utf8.size(), -1, 0);
			spec.subject = x509name(raw);
			X509_NAME_free(raw);
		}
		QJsonObject rules { { list, QJsonDocument::fromJson(
			"[" + rule.toUtf8() + "]").array() } };
		spec.policies << Policy::fromJson(QJsonObject{
			{ "schema", "urn:bxc-pki:schema:policy:v1" },
			{ "id", "spelling" }, { "description", "BTD-347" },
			{ "names", QJsonObject{ { form, form == "dn" ?
				QJsonObject{ { "CN", rules } } : rules } } } });
		QCOMPARE(attempt(spec), QString(list) == "deny" ? deny : allow);
	}
}

/* BTD-347: what cannot be decided is refused. The request checks stop
 * these before a policy sees them, so Policy::check() gets them here. */
void test_service_names::uncheckableNames()
{
	auto policy = [](const QJsonObject &names) {
		return Policy::fromJson(QJsonObject{
			{ "schema", "urn:bxc-pki:schema:policy:v1" },
			{ "id", "uncheckable" }, { "description", "BTD-347" },
			{ "names", names } });
	};
	auto code = [](const Policy &p, X509 *x) {
		pki_x509 cert(x);
		try {
			p.check(IssuanceSpec(), &cert, {});
		} catch (serviceError &err) {
			return err.code;
		}
		return QString();
	};
	auto withCn = [](const QByteArray &cn) {
		X509 *x = X509_new();
		X509_NAME *n = X509_NAME_new();
		X509_NAME_add_entry_by_NID(n, NID_commonName, V_ASN1_UTF8STRING,
			(const unsigned char *)cn.constData(), cn.size(), -1, 0);
		X509_set_subject_name(x, n);
		X509_NAME_free(n);
		return x;
	};
	auto cn = [&](const char *list, const char *pattern) {
		return policy({ { "dn", QJsonObject{ { "CN", QJsonObject{
			{ list, QJsonArray{ QJsonObject{ { "type", "pattern" },
				{ "pattern", pattern } } } } } } } } });
	};
	/* the evaluation runs into the step limit */
	QByteArray slow = QByteArray(60, 'a');
	QCOMPARE(code(cn("deny", "(a+)+[bc]"), withCn(slow)),
		QString("policy_name_denied"));
	QCOMPARE(code(cn("allow", "(a+)+[bc]|.*"), withCn(slow)),
		QString("policy_name_not_allowed"));

	/* a DN value that does not decode (BMPString of three octets) gets
	 * into no certificate */
	X509 *bmp = X509_new();
	X509_NAME *n = X509_NAME_new();
	X509_NAME_ENTRY *odd = X509_NAME_ENTRY_new();
	X509_NAME_ENTRY_set_object(odd, OBJ_nid2obj(NID_commonName));
	X509_NAME_ENTRY_set_data(odd, V_ASN1_BMPSTRING,
			(const unsigned char *)"\0a\0", 3);
	X509_NAME_add_entry(n, odd, -1, 0);
	X509_NAME_ENTRY_free(odd);
	QCOMPARE(X509_set_subject_name(bmp, n), 0);
	ERR_clear_error();
	X509_NAME_free(n);
	X509_free(bmp);

	/* a subjectAltName that does not decode */
	X509 *x = withCn("plc1");
	ASN1_OCTET_STRING *o = ASN1_OCTET_STRING_new();
	ASN1_OCTET_STRING_set(o, (const unsigned char *)"\x30\x06\x86\x04", 4);
	X509_EXTENSION *e = X509_EXTENSION_create_by_NID(nullptr,
				NID_subject_alt_name, 0, o);
	QVERIFY(X509_add_ext(x, e, -1));
	X509_EXTENSION_free(e);
	ASN1_OCTET_STRING_free(o);
	QCOMPARE(code(cn("deny", "evil"), x), QString("policy_name_not_allowed"));
}

XCA_SERVICE_TEST_MAIN(test_service_names)
#include "test_service_names.moc"
