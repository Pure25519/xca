/* vi: set sw=4 ts=4:
 *
 * Issuing for EST and CMP (BTD-356): which registration a request belongs
 * to, the names it may get, renewal by client certificate, the repeated
 * request and the repeated CMP message, one-time registrations, compromised
 * keys, damaged revocations, and one audit entry for every refusal.
 */

#include <QCryptographicHash>
#include <QDebug>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QSqlError>
#include <QSqlQuery>
#include <QTemporaryDir>

#include <memory>

#include <openssl/evp.h>
#include <openssl/pem.h>

#include "lib/audit.h"
#include "lib/database_model.h"
#include "lib/db_key.h"
#include "lib/db_x509.h"
#include "lib/enrollment.h"
#include "lib/enrollment_rules.h"
#include "lib/exception.h"
#include "lib/issuance.h"
#include "lib/issuer_state.h"
#include "lib/pki_evp.h"
#include "lib/pki_x509.h"
#include "lib/pki_x509req.h"
#include "lib/profile.h"
#include "lib/profile_store.h"

#include "ServiceTestCase.h"

static const char secretA[] = "Correct-Horse-0001";
static const char secretB[] = "Battery-Staple-0002";

/* indexes of x509rev::crlreasons() */
static const int keyCompromise = 1, superseded = 4;

static const char plcRow[] = "{\"application_uri\":\"urn:bxc:lab:plc10\","
	"\"allowed_names\":[\"plc10\",\"plc11\"]}";
static const char plcSan[] = "URI:urn:bxc:lab:plc10,DNS:plc10";

typedef std::unique_ptr<pki_x509req> Request;

class test_service_enrollment_issue : public ServiceTestCase
{
	Q_OBJECT

	const ServiceContext ctx{ ServiceContext::est, "device" };
	QTemporaryDir dir{};
	int files{};
	QString keyFile{};              // of the last csr()

	pki_x509 *root{};               // the CA of prepare()
	Enrollment::Answer last{};      // of the last attempt()
	AuditEntry entry{};             // its entry

	static QString exec(const QString &statement)
	{
		QSqlQuery q(QSqlDatabase::database());
		return q.exec(statement) ? QString() : q.lastError().text();
	}
	static QString value(const QString &statement)
	{
		QSqlQuery q(QSqlDatabase::database());
		if (!q.exec(statement) || !q.next())
			return "<error>";
		return q.isNull(0) ? "<null>" : q.value(0).toString();
	}
	static QString uses(qint64 id)
	{
		return value(QString("SELECT uses FROM enroll_registrations "
				"WHERE id=%1").arg(id));
	}
	static QByteArray message(const char *text)
	{
		return QCryptographicHash::hash(text, QCryptographicHash::Sha256);
	}
	static db_x509 *certs()
	{
		return Database.model<db_x509>();
	}
	pki_x509 *ca(const QString &name, const QString &job = "EC:prime256v1",
			int days = 1000);
	void assignPolicy(const QString &name);
	void storeAlias(const QString &protocol, const QString &label,
			QJsonObject change = QJsonObject(), bool enabled = true);
	void prepare();
	qint64 add(const QByteArray &document, const QString &label = "opcua",
			const QString &protocol = "est",
			const char *secret = secretA);
	/* key: the file of another request, else a new key */
	Request csr(const QString &subject, const QString &san = QString(),
			const QString &key = QString());
	static Enrollment::Login basic(const QString &label = "opcua",
			const QString &protocol = "est",
			const char *secret = secretA);
	static Enrollment::Login by(const pki_x509 *cert,
			const QString &label = "opcua");
	/* The code the client gets, "" with a certificate in last. A refusal
	 * and a new certificate have one audit entry, a repeated one none;
	 * otherwise the result says so */
	QString attempt(const Enrollment::Login &login, const Request &req,
			const QByteArray &hash = QByteArray());
	void revoke(pki_x509 *cert, int reason);
	static void age(int seconds);

  private slots:
	void values_data();
	void values();
	void exactBytesOfThePattern();
	void overlaps_data();
	void overlaps();
	void applicationAndWebWithOneLogin();
	void secondRowOfTheName();
	void rowOfTheHost();
	void ambiguous();
	void faultyRowOfTheName();
	void secretOfTheOtherRow();
	void names_data();
	void names();
	void namesFromAPolicy_data();
	void namesFromAPolicy();
	void checkedForEveryAliasOnly();
	void commonNameAndPolicy_data();
	void commonNameAndPolicy();
	void renewalUnderANewPolicy();
	void denyBeatsRegistration();
	void loginRefused();
	void configurationFaults_data();
	void configurationFaults();
	void caWithPasswordOfItsOwn();
	void caByKeyType();
	void newestGenerationSigns();
	void supersededGenerationSignsNothing();
	void renewal();
	void renewalRefused_data();
	void renewalRefused();
	void wrongSignature();
	void renewalKeepsThePlaceOfAName();
	void renewalIsNotForeign();
	void renewalNeedsItsProfile();
	void renewalAndUniqueness();
	void renewalAddsWhatTheProfileAdds();
	void repeatedRequest();
	void repeatedRequestSignedAgain();
	void repeatedRequestIsRevoked();
	void repeatedRequestOfAChangedAlias();
	void requestsWithoutALength();
	void repeatedRequestOfAnotherItem();
	void repeatedRenewal();
	void oneTime();
	void oneTimeFromTwoProcesses();
	void failedCommitUsesNothing();
	void compromisedKey();
	void repeatedMessage();
	void damagedRevocations_data();
	void damagedRevocations();
	void aliasDocument_data();
	void aliasDocument();
	void registrationDocument_data();
	void registrationDocument();
};

pki_x509 *test_service_enrollment_issue::ca(const QString &name,
		const QString &job, int days)
{
	IssuanceSpec s;
	s.name = name;
	s.subject.addEntryByNid(NID_organizationName, "BxC Security");
	s.subject.addEntryByNid(NID_commonName, name);
	s.key = Database.model<db_key>()->newKey(keyjob(job), name);
	s.notBefore = a1time(QDateTime::currentDateTimeUtc().addDays(-10));
	s.notAfter = a1time(QDateTime::currentDateTimeUtc().addDays(days));
	s.hashAlgo = digest(NID_sha256);
	s.extensions.basicCA = ExtensionSpec::bc_ca;
	s.extensions.basicCritical = true;
	s.extensions.subjectKeyId = true;
	s.extensions.keyUsage << "keyCertSign" << "cRLSign";
	s.extensions.keyUsageCritical = true;
	pki_x509 *cert = certs()->newCert(ctx, s);
	for (const char *p : { "opcua-server", "opcua-https", "opcua-user",
			"tls-server-web" })
		ProfileStore::assign(ctx, cert, "profile", p);
	return cert;
}

void test_service_enrollment_issue::assignPolicy(const QString &name)
{
	ProfileStore::importFile(ctx, "policy",
		QString(SERVICE_TEST_DATA "/policies/%1.json").arg(name));
	ProfileStore::assign(ctx, root, "policy", name);
}

void test_service_enrollment_issue::storeAlias(const QString &protocol,
		const QString &label, QJsonObject change, bool enabled)
{
	QJsonObject doc {
		{ "ca", IssuerState::issuerId(root) },
		{ "profile", "opcua-server" },
		{ "auth", protocol == "cmp" ? QJsonValue("pbm") :
			QJsonValue(QJsonArray{ "basic", "tls-client-cert" }) },
	};
	for (auto it = change.constBegin(); it != change.constEnd(); ++it)
		doc[it.key()] = it.value();
	Enrollment::Alias a;
	a.protocol = protocol;
	a.label = label;
	a.document = QJsonDocument(doc).toJson(QJsonDocument::Compact);
	a.enabled = enabled;
	Enrollment::store(ctx, a);
}

/* The CA with the profiles, the aliases opcua of EST and CMP and the EST
 * alias other */
void test_service_enrollment_issue::prepare()
{
	for (const char *p : { "opcua-server", "opcua-https", "opcua-user",
			"tls-server-web" })
		ProfileStore::importFile(ctx, "profile",
			QString(SERVICE_TEST_DATA "/profiles/%1.json").arg(p));
	root = ca("Enroll CA");
	storeAlias("est", "opcua");
	storeAlias("est", "other");
	storeAlias("cmp", "opcua");
}

qint64 test_service_enrollment_issue::add(const QByteArray &document,
		const QString &label, const QString &protocol,
		const char *secret)
{
	Enrollment::Registration r;
	r.protocol = protocol;
	r.label = label;
	r.name = "device";
	r.document = document;
	return Enrollment::add(ctx, r, Passwd(secret));
}

/* not stored in the database, as the server gets it */
Request test_service_enrollment_issue::csr(const QString &subject,
		const QString &san, const QString &key)
{
#ifndef OPENSSL_PROGRAM
	Q_UNUSED(subject); Q_UNUSED(san); Q_UNUSED(key);
	return Request();
#else
	QString out = dir.filePath(QString("enroll-%1.csr").arg(++files));
	QStringList args { "req", "-new", "-utf8", "-out", out, "-subj",
			subject };
	keyFile = key.isEmpty() ? out + ".key" : key;
	if (key.isEmpty())
		args << "-newkey" << "ec" << "-pkeyopt"
			<< "ec_paramgen_curve:P-256" << "-nodes" << "-keyout"
			<< keyFile;
	else
		args << "-key" << key;
	if (!san.isEmpty())
		args << "-addext" << "subjectAltName=" + san;
	QProcess proc;
	proc.start(OPENSSL_PROGRAM, args);
	if (!proc.waitForFinished(30000) || proc.exitCode() != 0) {
		qWarning() << proc.readAllStandardError();
		return Request();
	}
	Request req(new pki_x509req("device request"));
	req->fload(out);
	return req;
#endif
}

Enrollment::Login test_service_enrollment_issue::basic(const QString &label,
		const QString &protocol, const char *secret)
{
	Enrollment::Login l;
	l.protocol = protocol;
	l.label = label;
	l.name = "device";
	l.secret = Passwd(secret);
	return l;
}

Enrollment::Login test_service_enrollment_issue::by(const pki_x509 *cert,
		const QString &label)
{
	Enrollment::Login l;
	l.protocol = "est";
	l.label = label;
	l.certificate = cert->i2d();
	return l;
}

QString test_service_enrollment_issue::attempt(const Enrollment::Login &login,
		const Request &req, const QByteArray &hash)
{
	last = Enrollment::Answer();
	entry = AuditEntry();
	if (!req)
		return "<no request>";
	int before = AuditLog::entries().size();
	int stored = Store.getAll<pki_x509>().size();
	QString code;
	try {
		last = Enrollment::issue(ctx, login, req.get(), hash);
	} catch (serviceError &err) {
		code = err.code;
	}
	QList<AuditEntry> e = AuditLog::entries().mid(before);
	int now = Store.getAll<pki_x509>().size();
	bool issued = last.cert && !last.repeated;
	if (now != stored + issued)
		return QString("<%1> %2 more certificates").arg(code)
				.arg(now - stored);
	if (e.size() != (last.repeated ? 0 : 1))
		return QString("<%1> %2 audit entries").arg(code).arg(e.size());
	if (last.repeated)
		return code;
	entry = e.first();
	if (entry.action != "certificate.issue" ||
	    entry.objectType != "certificate" ||
	    entry.result != (issued ? "success" : "failure") ||
	    entry.params["protocol"].toString() != login.protocol ||
	    entry.params["alias"].toString() != login.label)
		return QString("<%1> wrong audit entry %2 %3").arg(code,
				entry.action, entry.result);
	return code;
}

void test_service_enrollment_issue::revoke(pki_x509 *cert, int reason)
{
	x509rev rev;
	rev.setReason(x509rev::crlreasons().value(reason));
	certs()->revoke(ctx, cert, rev);
}

/* Everything was issued that long ago */
void test_service_enrollment_issue::age(int seconds)
{
	QCOMPARE(exec("UPDATE enroll_issued SET created='" + AuditLog::rfc3339(
		QDateTime::currentDateTimeUtc().addSecs(-seconds)) + "'"),
		QString());
}

/* Every value of a registration against every profile, and the ones a
 * profile needs missing */
void test_service_enrollment_issue::values_data()
{
	QTest::addColumn<QString>("document");
	QTest::addColumn<QString>("subject");
	QTest::addColumn<QString>("san");
	QTest::addColumn<QString>("code");
	QTest::addColumn<QString>("issued");    // the subject, if checked

	const QString uri("\"application_uri\":\"urn:bxc:lab:plc10\"");
	const QString names(",\"allowed_names\":[\"plc10\"]");
	const QString any("\"application_uri\":{\"pattern\":\"urn:bxc:lab:*\"}");
	QTest::newRow("server") << uri + names << "/CN=plc10" << plcSan << ""
		<< "CN=plc10";
	QTest::newRow("server, no URI in the request") << uri + names
		<< "/CN=plc10" << "DNS:plc10" << "" << "";
	QTest::newRow("server, other URI") << uri + names << "/CN=plc10"
		<< "URI:urn:bxc:lab:plc1,DNS:plc10" << "csr_uri_mismatch" << "";
	QTest::newRow("server, URI in capitals") << uri + names << "/CN=plc10"
		<< "URI:URN:bxc:lab:plc10,DNS:plc10" << "csr_uri_mismatch"
		<< "";
	QTest::newRow("server, second URI") << uri + names << "/CN=plc10"
		<< "URI:urn:bxc:lab:plc10,URI:urn:evil,DNS:plc10"
		<< "csr_uri_mismatch" << "";
	QTest::newRow("pattern") << any + names << "/CN=plc10" << plcSan << ""
		<< "";
	QTest::newRow("pattern, other URI") << any + names << "/CN=plc10"
		<< "URI:urn:bxc:labor:plc10,DNS:plc10" << "csr_uri_mismatch"
		<< "";
	QTest::newRow("pattern, no URI") << any + names << "/CN=plc10"
		<< "DNS:plc10" << "registration_no_match" << "";
	QTest::newRow("nothing registered") << "\"reusable\":true"
		<< "/CN=plc10" << plcSan << "profile_registration_uri" << "";
	/* the profile makes no use of the O: compared all the same */
	QTest::newRow("server, O") << uri + names + ",\"organization\":\"BxC\""
		<< "/O=BxC/CN=plc10" << plcSan << "" << "";
	QTest::newRow("server, foreign O") << uri + names +
		",\"organization\":\"BxC\"" << "/O=Evil/CN=plc10" << plcSan
		<< "csr_o_mismatch" << "";
	QTest::newRow("server, second O") << uri + names +
		",\"organization\":\"BxC\"" << "/O=BxC/O=Evil/CN=plc10"
		<< plcSan << "csr_o_mismatch" << "";
	QTest::newRow("server, foreign CN") << uri + names +
		",\"user\":\"plc10\"" << "/CN=plc11" << plcSan
		<< "csr_cn_mismatch" << "";

	const QString user("\"profile\":\"opcua-user\"");
	const QString bxc(",\"organization\":\"BxC Security\"");
	QTest::newRow("user") << user + bxc + ",\"user\":\"operator\""
		<< "/CN=operator" << "" << "" << "CN=operator,O=BxC Security";
	QTest::newRow("user like a host name") << user + bxc +
		",\"user\":\"alice.smith\"" << "/O=BxC Security/CN=alice.smith"
		<< "" << "" << "CN=alice.smith,O=BxC Security";
	QTest::newRow("user, other CN") << user + bxc +
		",\"user\":\"operator\"" << "/CN=admin" << ""
		<< "csr_cn_mismatch" << "";
	QTest::newRow("user, second CN") << user + bxc +
		",\"user\":\"operator\"" << "/CN=operator/CN=admin" << ""
		<< "csr_cn_mismatch" << "";
	QTest::newRow("user, other O") << user + bxc +
		",\"user\":\"operator\"" << "/O=Evil/CN=operator" << ""
		<< "csr_o_mismatch" << "";
	QTest::newRow("user with a URI") << user + bxc +
		",\"user\":\"operator\"" << "/CN=operator" << "URI:urn:a"
		<< "csr_uri_not_allowed" << "";
	QTest::newRow("no user") << user + bxc << "/CN=operator" << ""
		<< "profile_registration_missing" << "";
	QTest::newRow("no organization") << user + ",\"user\":\"operator\""
		<< "/CN=operator" << "" << "profile_registration_missing" << "";

	const QString https("\"profile\":\"opcua-https\"");
	const QString host(",\"https_host\":\"plc10.lab.example.org\"");
	QTest::newRow("https") << https + bxc + host
		<< "/CN=plc10.lab.example.org" << "DNS:plc10.lab.example.org"
		<< "" << "";
	QTest::newRow("https, capitals") << https + bxc + host
		<< "/CN=plc10.lab.example.org" << "DNS:PLC10.lab.example.org"
		<< "" << "";
	QTest::newRow("https, other host") << https + bxc + host
		<< "/CN=plc10.lab.example.org" << "DNS:plc11.lab.example.org"
		<< "csr_host_mismatch" << "";
	QTest::newRow("https, one host too many") << https + bxc + host
		<< "/CN=plc10.lab.example.org"
		<< "DNS:plc10.lab.example.org,DNS:www.example.org"
		<< "san_not_registered" << "";
	QTest::newRow("https, no host") << https + bxc
		<< "/CN=plc10.lab.example.org" << "DNS:plc10.lab.example.org"
		<< "profile_registration_missing" << "";
	QTest::newRow("https, no organization") << https + host
		<< "/CN=plc10.lab.example.org" << "DNS:plc10.lab.example.org"
		<< "profile_registration_missing" << "";
}

void test_service_enrollment_issue::values()
{
	QFETCH(QString, document);
	QFETCH(QString, subject);
	QFETCH(QString, san);
	QFETCH(QString, code);
	QFETCH(QString, issued);
	prepare();
	qint64 id = add("{" + document.toUtf8() + "}");
	Request req = csr(subject, san);
	QCOMPARE(attempt(basic(), req), code);
	QCOMPARE(entry.params["registration_id"].toLongLong(), id);
	QCOMPARE(entry.errorCode, code);
	QCOMPARE(uses(id), QString(code.isEmpty() ? "1" : "0"));
	QCOMPARE(value("SELECT count(*) FROM enroll_issued"), uses(id));
	if (!issued.isEmpty()) {
		QStringList want = issued.split(','), got = last.cert->
			getSubject().rfc4514().split(',');
		want.sort();
		got.sort();
		QCOMPARE(got, want);
	}
	if (code.isEmpty() && document.contains("application_uri"))
		QCOMPARE(EnrollmentNames::of(last.cert->getCert()).uris,
			QStringList("urn:bxc:lab:plc10"));
	QVERIFY(AuditLog::verify().ok());
}

/* Whether one request can fit two registrations: bootstrap warns of it */
void test_service_enrollment_issue::overlaps_data()
{
	QTest::addColumn<QString>("profiles");
	QTest::addColumn<QString>("a");
	QTest::addColumn<QString>("b");
	QTest::addColumn<bool>("both");
	auto uri = [](const char *u) {
		return QString("{\"application_uri\":\"%1\"}").arg(u);
	};
	auto pattern = [](const char *u) {
		return QString("{\"application_uri\":{\"pattern\":\"%1\"}}")
			.arg(u);
	};
	const QString server("opcua-server opcua-server");
	QTest::newRow("two URIs") << server << uri("urn:a") << uri("urn:b")
		<< false;
	QTest::newRow("URI in its pattern") << server << uri("urn:lab:a")
		<< pattern("urn:lab:*") << true;
	QTest::newRow("URI beside the pattern") << server << uri("urn:a")
		<< pattern("urn:lab:*") << false;
	QTest::newRow("two patterns") << server << pattern("urn:lab:*")
		<< pattern("urn:lab:plc*") << true;
	QTest::newRow("two prefixes") << server << pattern("urn:lab:*")
		<< pattern("urn:hall:*") << false;
	/* a user has no URI, the server needs one */
	QTest::newRow("server and user") << "opcua-server opcua-user"
		<< pattern("urn:lab:*") << "{\"user\":\"op\"}" << false;
	const QString user("opcua-user opcua-user");
	QTest::newRow("two users") << user << "{\"user\":\"a\"}"
		<< "{\"user\":\"b\"}" << false;
	QTest::newRow("one user, two organizations") << user
		<< "{\"user\":\"a\",\"organization\":\"X\"}"
		<< "{\"user\":\"a\",\"organization\":\"Y\"}" << false;
	QTest::newRow("one user, one without organization") << user
		<< "{\"user\":\"a\",\"organization\":\"X\"}"
		<< "{\"user\":\"a\"}" << true;
	const QString https("opcua-https opcua-https");
	QTest::newRow("two hosts") << https << "{\"https_host\":\"a.example\"}"
		<< "{\"https_host\":\"b.example\"}" << false;
	QTest::newRow("one host") << https << "{\"https_host\":\"a.example\"}"
		<< "{\"https_host\":\"A.example\"}" << true;
	/* the names are checked after the registration was found */
	QTest::newRow("only other names") << "tls-server-web tls-server-web"
		<< "{\"allowed_names\":[\"a.example\"]}"
		<< "{\"allowed_names\":[\"b.example\"]}" << true;
}

void test_service_enrollment_issue::overlaps()
{
	QFETCH(QString, profiles);
	QFETCH(QString, a);
	QFETCH(QString, b);
	QFETCH(bool, both);
	auto profile = [&](int n) {
		return Profile::fromFile(QString(SERVICE_TEST_DATA
			"/profiles/%1.json").arg(profiles.section(' ', n, n)));
	};
	RegistrationRules first = RegistrationRules::fromJson(a.toUtf8()),
			second = RegistrationRules::fromJson(b.toUtf8());
	QCOMPARE(first.overlaps(profile(0), second, profile(1)), both);
	QCOMPARE(second.overlaps(profile(1), first, profile(0)), both);
}

/* The pattern is compared in the normal form, the certificate gets what the
 * request has */
void test_service_enrollment_issue::exactBytesOfThePattern()
{
	prepare();
	add("{\"application_uri\":{\"pattern\":\"urn:bxc:a%2Ab:*\"},"
		"\"allowed_names\":[\"plc10\"]}");
	QCOMPARE(attempt(basic(), csr("/CN=plc10",
		"URI:URN:bxc:a%2ab:Plc10,DNS:plc10")), QString());
	QCOMPARE(EnrollmentNames::of(last.cert->getCert()).uris,
		QStringList("URN:bxc:a%2ab:Plc10"));
}

/* An S7 asks for its application and its web server certificate with one
 * login: the URI decides */
void test_service_enrollment_issue::applicationAndWebWithOneLogin()
{
	prepare();
	qint64 app = add(plcRow);
	qint64 web = add("{\"profile\":\"tls-server-web\","
		"\"allowed_names\":[\"plc10\"]}");
	QCOMPARE(attempt(basic(), csr("/CN=plc10", plcSan)), QString());
	QCOMPARE(entry.params["registration_id"].toLongLong(), app);
	QCOMPARE(entry.params["profile"].toString(), QString("opcua-server"));
	QCOMPARE(attempt(basic(), csr("/CN=plc10", "DNS:plc10")), QString());
	QCOMPARE(entry.params["registration_id"].toLongLong(), web);
	QCOMPARE(entry.params["profile"].toString(), QString("tls-server-web"));
	QCOMPARE(uses(app), QString("1"));
	QCOMPARE(uses(web), QString("1"));
	QCOMPARE(attempt(basic(), csr("/CN=plc10",
		"URI:urn:bxc:lab:plc11,DNS:plc10")),
		QString("registration_no_match"));
	/* two rows had the secret: neither is named */
	QVERIFY(!entry.params.contains("registration_id"));
}

/* Without a URI the request may be of the device of the second row, also
 * one with another secret */
void test_service_enrollment_issue::secondRowOfTheName()
{
	prepare();
	add(plcRow);
	QCOMPARE(attempt(basic(), csr("/CN=plc10", "DNS:plc10")), QString());
	qint64 second = add("{\"application_uri\":\"urn:bxc:lab:plc11\"}",
		"opcua", "est", secretB);
	QCOMPARE(attempt(basic(), csr("/CN=plc10", "DNS:plc10")),
		QString("registration_no_match"));
	QCOMPARE(attempt(basic(), csr("/CN=plc10", plcSan)), QString());
	for (Enrollment::Registration r :
			Enrollment::registrations("est", "opcua")) {
		r.retired = r.id == second;
		if (r.retired)
			Enrollment::update(ctx, r);
	}
	QCOMPARE(attempt(basic(), csr("/CN=plc10", "DNS:plc10")), QString());
}

/* Two web servers with one login: the host name decides */
void test_service_enrollment_issue::rowOfTheHost()
{
	prepare();
	const QByteArray row("{\"profile\":\"opcua-https\",\"organization\":"
		"\"BxC Security\",\"https_host\":\"plc1%.lab.example.org\"}");
	add(QByteArray(row).replace("%", "0"));
	qint64 second = add(QByteArray(row).replace("%", "1"));
	QCOMPARE(attempt(basic(), csr("/CN=plc11.lab.example.org",
		"DNS:plc11.lab.example.org")), QString());
	QCOMPARE(entry.params["registration_id"].toLongLong(), second);
}

void test_service_enrollment_issue::ambiguous()
{
	prepare();
	add(plcRow);
	add("{\"application_uri\":{\"pattern\":\"urn:bxc:lab:*\"}}");
	QCOMPARE(attempt(basic(), csr("/CN=plc10", plcSan)),
		QString("registration_ambiguous"));
	QVERIFY(!entry.params.contains("registration_id"));
	QCOMPARE(value("SELECT sum(uses) FROM enroll_registrations"),
		QString("0"));
}

/* One name for many devices: a registration that cannot be used is not in
 * the way of the others */
void test_service_enrollment_issue::faultyRowOfTheName()
{
	prepare();
	qint64 good = add(plcRow);
	qint64 bad = add("{\"application_uri\":\"urn:bxc:lab:plc11\","
		"\"profile\":\"nothing\"}");
	QCOMPARE(attempt(basic(), csr("/CN=plc10", plcSan)), QString());
	QCOMPARE(entry.params["registration_id"].toLongLong(), good);
	pki_x509 *cert = last.cert;
	QCOMPARE(attempt(basic(), csr("/CN=plc11", "URI:urn:bxc:lab:plc11")),
		QString("enrollment_unavailable"));
	QCOMPARE(entry.errorCode, QString("document_not_found"));
	QCOMPARE(entry.params["registration_id"].toLongLong(), bad);
	/* a renewal looks for its profile in every row */
	storeAlias("est", "opcua", { { "profile", "tls-server-web" } });
	QCOMPARE(attempt(by(cert), csr("/CN=plc10", plcSan)),
		QString("enrollment_unavailable"));
	add("{\"unknown\":1}");
	add("{\"profile\":\"opcua-server\"}");
	QCOMPARE(attempt(by(cert), csr("/CN=plc10", plcSan)), QString());
}

/* What the row of the other secret allows is no help */
void test_service_enrollment_issue::secretOfTheOtherRow()
{
	prepare();
	add(plcRow);
	add("{\"application_uri\":{\"pattern\":\"urn:evil:*\"}}", "opcua",
		"est", secretB);
	QCOMPARE(attempt(basic(), csr("/CN=plc10",
		"URI:urn:evil:a,DNS:plc10")), QString("csr_uri_mismatch"));
}

/* allowed_names alone decides, without and with a policy */
void test_service_enrollment_issue::names_data()
{
	QTest::addColumn<QString>("allowed");
	QTest::addColumn<QString>("subject");
	QTest::addColumn<QString>("san");
	QTest::addColumn<bool>("covered");

	const QString uri("URI:urn:bxc:lab:plc10,");
	QTest::newRow("host") << "\"*.lab.example.org\"" << "/CN=plc10"
		<< uri + "DNS:plc10.lab.example.org" << true;
	QTest::newRow("host, two labels") << "\"*.lab.example.org\""
		<< "/CN=plc10" << uri + "DNS:a.plc10.lab.example.org" << false;
	QTest::newRow("empty list") << "" << "/CN=plc10" << uri + "DNS:plc10"
		<< false;
	QTest::newRow("address") << "\"192.0.2.0/24\"" << "/CN=plc10"
		<< uri + "IP:192.0.2.10" << true;
	QTest::newRow("other address") << "\"192.0.2.0/24\"" << "/CN=plc10"
		<< uri + "IP:192.0.3.10" << false;
	QTest::newRow("IPv6") << "\"2001:db8::/32\"" << "/CN=plc10"
		<< uri + "IP:2001:db8::1" << true;
	QTest::newRow("address is no host") << "\"plc10\"" << "/CN=plc10"
		<< uri + "DNS:plc10,IP:192.0.2.10" << false;
	/* the CN */
	const QString ip("\"192.0.2.10\"");
	const QString san(uri + "IP:192.0.2.10");
	QTest::newRow("CN with @") << ip << "/CN=TcOpcUaServer@WIN-1" << san
		<< true;
	QTest::newRow("CN with colons") << ip
		<< "/CN=SIMATIC.S7-1500.OPC-UA.Application:plc10" << san
		<< true;
	QTest::newRow("CN is a foreign host") << ip
		<< "/CN=www.victim.example.org" << san << false;
	QTest::newRow("CN is a listed host") << ip +
		",\"www.lab.example.org\"" << "/CN=www.lab.example.org" << san
		<< true;
	QTest::newRow("CN is a wildcard") << ip + ",\"*.victim.example.org\""
		<< "/CN=*.victim.example.org" << san << false;
	QTest::newRow("CN with an underscore") << ip +
		",\"*.victim.example.org\"" << "/CN=web_1.victim.example.org"
		<< san << false;
	QTest::newRow("CN with a dot at the end") << ip +
		",\"www.lab.example.org\"" << "/CN=www.lab.example.org."
		<< san << false;
	QTest::newRow("CN with a space at the end") << ip +
		",\"www.lab.example.org\"" << "/CN=www.lab.example.org " << san
		<< false;
	QTest::newRow("CN with an invisible character") << ip
		<< QString("/CN=www.victim.example.org") + QChar(0x200b)
		<< san << false;
	QTest::newRow("CN with an accent and two spaces") << ip
		<< QString("/CN=Pumpe  S") + QChar(0xfc) + "d" << san << true;
	QTest::newRow("CN is the address") << ip << "/CN=192.0.2.10" << san
		<< true;
	QTest::newRow("CN is the address and a space") << ip
		<< "/CN=192.0.2.10 " << san << false;
	QTest::newRow("CN is a foreign address") << ip << "/CN=192.0.2.11"
		<< san << false;
	QTest::newRow("CN is an address with a leading zero")
		<< ip + ",\"0.0.0.0/0\"" << "/CN=010.0.0.1" << san << false;
	/* a mailbox */
	QTest::newRow("emailAddress") << ip
		<< "/CN=plc10/emailAddress=root@example.org" << san << false;
	QTest::newRow("listed emailAddress") << ip + ",\"root@example.org\""
		<< "/CN=plc10/emailAddress=root@example.org" << san << true;
}

void test_service_enrollment_issue::names()
{
	QFETCH(QString, allowed);
	QFETCH(QString, subject);
	QFETCH(QString, san);
	QFETCH(bool, covered);
	prepare();
	qint64 id = add("{\"application_uri\":\"urn:bxc:lab:plc10\","
		"\"allowed_names\":[" + allowed.toUtf8() + "]}");
	QCOMPARE(attempt(basic(), csr(subject, san)),
		QString(covered ? "" : "san_not_registered"));
	QCOMPARE(uses(id), QString(covered ? "1" : "0"));
}

/* Without allowed_names the allow rules of the policies count */
void test_service_enrollment_issue::namesFromAPolicy_data()
{
	QTest::addColumn<QString>("policy");
	QTest::addColumn<QString>("san");
	QTest::addColumn<QString>("code");

	const QString uri("URI:urn:bxc:lab:plc10,");
	QTest::newRow("no policy") << "" << uri + "DNS:plc10"
		<< "san_not_registered";
	QTest::newRow("no rule for names") << "strict-content"
		<< uri + "DNS:plc10" << "san_not_registered";
	QTest::newRow("allowed") << "ot-lab-names" << uri + "DNS:plc10" << "";
	QTest::newRow("not allowed") << "ot-lab-names"
		<< uri + "DNS:www.example.org" << "san_not_registered";
	QTest::newRow("allowed address") << "ot-lab-names"
		<< uri + "IP:192.0.2.10" << "";
	QTest::newRow("denied") << "ot-lab-names"
		<< uri + "DNS:ca.lab.example.org" << "policy_name_denied";
}

/* A CN that looks like a host name or an address obeys the rules for these:
 * no list and no registered value overrides them */
void test_service_enrollment_issue::commonNameAndPolicy_data()
{
	QTest::addColumn<QString>("members");
	QTest::addColumn<QString>("cn");
	QTest::addColumn<QString>("code");

	const QString denied("policy_name_denied"), no("policy_name_not_allowed");
	QTest::newRow("allowed") << "" << "www.lab.example.org" << "";
	QTest::newRow("no host") << "" << "PLC 10" << "";
	QTest::newRow("denied") << "" << "ca.lab.example.org" << denied;
	QTest::newRow("denied, listed")
		<< ",\"allowed_names\":[\"*.lab.example.org\",\"plc10\"]"
		<< "ca.lab.example.org" << denied;
	QTest::newRow("listed, not allowed")
		<< ",\"allowed_names\":[\"www.example.org\",\"plc10\"]"
		<< "www.example.org" << no;
	QTest::newRow("listed address, not allowed")
		<< ",\"allowed_names\":[\"203.0.113.1\",\"plc10\"]"
		<< "203.0.113.1" << no;
	QTest::newRow("user") << ",\"user\":\"alice.smith\""
		<< "alice.smith" << "";
	QTest::newRow("user, no host name") << ",\"user\":\"alice_b.smith\""
		<< "alice_b.smith" << "";
	/* the registered value fits, but it is not the name of one host */
	QTest::newRow("user is a wildcard")
		<< ",\"user\":\"*.lab.example.org\"" << "*.lab.example.org"
		<< "san_not_registered";
	QTest::newRow("user, denied") << ",\"user\":\"ca.lab.example.org\""
		<< "ca.lab.example.org" << denied;
}

void test_service_enrollment_issue::commonNameAndPolicy()
{
	QFETCH(QString, members);
	QFETCH(QString, cn);
	QFETCH(QString, code);
	prepare();
	assignPolicy("ot-lab-names");
	add("{\"application_uri\":\"urn:bxc:lab:plc10\"" + members.toUtf8() +
		"}");
	const QString subject("/O=BxC Security/CN=" + cn);
	QCOMPARE(attempt(basic(), csr(subject, plcSan)), code);
	if (!code.isEmpty())
		return;
	/* who got the certificate can renew it, also after the registration
	 * was retired */
	QCOMPARE(attempt(by(last.cert), csr(subject, plcSan)), code);
	Enrollment::Registration r =
			Enrollment::registrations("est", "opcua").first();
	r.retired = true;
	Enrollment::update(ctx, r);
	QCOMPARE(attempt(by(last.cert), csr(subject, plcSan)), code);
}

/* A host name in the CN that a new policy does not allow is not renewed */
void test_service_enrollment_issue::renewalUnderANewPolicy()
{
	prepare();
	add("{\"application_uri\":\"urn:bxc:lab:plc10\","
		"\"allowed_names\":[\"www.example.org\",\"plc10\"]}");
	const QString subject("/O=BxC Security/CN=www.example.org");
	QCOMPARE(attempt(basic(), csr(subject, plcSan)), QString());
	pki_x509 *cert = last.cert;
	QCOMPARE(attempt(by(cert), csr(subject, plcSan)), QString());
	assignPolicy("ot-lab-names");
	QCOMPARE(attempt(by(cert), csr(subject, plcSan)),
		QString("policy_name_not_allowed"));
}

void test_service_enrollment_issue::namesFromAPolicy()
{
	QFETCH(QString, policy);
	QFETCH(QString, san);
	QFETCH(QString, code);
	prepare();
	if (!policy.isEmpty())
		assignPolicy(policy);
	add("{\"application_uri\":\"urn:bxc:lab:plc10\"}");
	QCOMPARE(attempt(basic(), csr("/O=BxC Security/CN=device", san)), code);
}

/* The check of the names is on for every way through an alias: EST, CMP, the
 * renewal, the repeated request and the repeated message. It is off for
 * CLI, REST and GUI, where a person decides */
void test_service_enrollment_issue::checkedForEveryAliasOnly()
{
	prepare();
	const QString bad("san_not_registered");
	const QString foreign("URI:urn:bxc:lab:plc10,DNS:www.example.org");
	qint64 est = add(plcRow);
	qint64 cmp = add(plcRow, "opcua", "cmp");
	QCOMPARE(attempt(basic(), csr("/CN=plc10", foreign)), bad);
	QCOMPARE(attempt(basic("opcua", "cmp"), csr("/CN=plc10", foreign),
		message("a")), bad);

	QCOMPARE(attempt(basic(), csr("/CN=plc10", plcSan)), QString());
	QCOMPARE(attempt(by(last.cert), csr("/CN=plc10", foreign)), bad);

	/* the registration loses the name after the first answer */
	Request a = csr("/CN=plc10", "URI:urn:bxc:lab:plc10,DNS:plc11");
	Request b = csr("/CN=plc10", "URI:urn:bxc:lab:plc10,DNS:plc11");
	QCOMPARE(attempt(basic(), a), QString());
	QCOMPARE(attempt(basic("opcua", "cmp"), b, message("b")), QString());
	QCOMPARE(attempt(basic(), a), QString());
	QVERIFY(last.repeated);
	QCOMPARE(attempt(basic("opcua", "cmp"), b, message("b")), QString());
	QVERIFY(last.repeated);
	for (const char *protocol : { "est", "cmp" }) {
		for (Enrollment::Registration r :
				Enrollment::registrations(protocol, "opcua")) {
			r.document.replace(",\"plc11\"", "");
			Enrollment::update(ctx, r);
		}
	}
	QCOMPARE(attempt(basic(), a), bad);
	QCOMPARE(attempt(basic("opcua", "cmp"), b, message("b")), bad);
	QCOMPARE(attempt(basic("opcua", "cmp"), b, message("c")), bad);
	QCOMPARE(uses(est), QString("2"));
	QCOMPARE(uses(cmp), QString("1"));

	::Registration person;
	person.applicationUri = "urn:bxc:lab:plc10";
	Request c = csr("/CN=www.victim.example.org", foreign);
	QVERIFY(c);
	QVERIFY(ProfileStore::issue(ctx, root, "opcua-server", c.get(),
				nullptr, person));
}

void test_service_enrollment_issue::denyBeatsRegistration()
{
	prepare();
	assignPolicy("ot-lab-names");
	add("{\"application_uri\":\"urn:bxc:lab:plc10\","
		"\"allowed_names\":[\"ca.lab.example.org\"]}");
	QCOMPARE(attempt(basic(), csr("/O=BxC Security/CN=device",
		"URI:urn:bxc:lab:plc10,DNS:ca.lab.example.org")),
		QString("policy_name_denied"));
}

/* authenticate() gives the same codes and writes nothing */
void test_service_enrollment_issue::loginRefused()
{
	prepare();
	qint64 id = add(plcRow);
	add(plcRow, "opcua", "cmp");
	storeAlias("est", "off", QJsonObject(), false);
	storeAlias("est", "certonly",
		QJsonObject{ { "auth", QJsonArray{ "tls-client-cert" } } });
	add(plcRow, "certonly");
	Request req = csr("/CN=plc10", plcSan);
	QCOMPARE(attempt(basic(), req), QString());
	pki_x509 *cert = last.cert;
	Enrollment::Login stranger = basic();
	stranger.name = "stranger";
	Enrollment::Login overCmp = by(cert);
	overCmp.protocol = "cmp";

	auto check = [&](const Enrollment::Login &l, const QString &code) {
		QString got;
		int before = AuditLog::entries().size();
		try {
			Enrollment::authenticate(l);
		} catch (serviceError &err) {
			got = err.code;
		}
		if (AuditLog::entries().size() != before)
			got += " and an entry";
		return got == code && (code.isEmpty() ||
				attempt(l, req, l.protocol == "cmp" ?
				message("a") : QByteArray()) == code);
	};
	QVERIFY(check(basic(), ""));
	QVERIFY(check(by(cert), ""));
	QVERIFY(check(basic("opcua", "cmp"), ""));
	QVERIFY(check(basic("nothing"), "enrollment_alias_unknown"));
	QVERIFY(check(basic("off"), "enrollment_alias_unknown"));
	QVERIFY(check(basic("opcua", "est", secretB), "registration_denied"));
	QVERIFY(check(stranger, "registration_denied"));
	QVERIFY(check(basic("other"), "registration_denied"));
	QVERIFY(check(basic("certonly"), "registration_denied"));
	QVERIFY(check(by(cert, "other"), "renewal_denied"));
	QVERIFY(check(by(root), "renewal_denied"));
	QVERIFY(check(overCmp, "renewal_denied"));
	/* not with a certificate of this alias either */
	QCOMPARE(attempt(basic("opcua", "cmp"), req, message("b")), QString());
	overCmp.certificate = last.cert->i2d();
	QVERIFY(check(overCmp, "renewal_denied"));
	revoke(cert, superseded);
	QVERIFY(check(by(cert), "renewal_denied"));

	Enrollment::Registration r =
			Enrollment::registrations("est", "opcua").first();
	QCOMPARE(r.id, id);
	r.retired = true;
	Enrollment::update(ctx, r);
	QVERIFY(check(basic(), "registration_denied"));
}

/* The client gets one code for every fault of the configuration, the audit
 * entry the cause */
void test_service_enrollment_issue::configurationFaults_data()
{
	QTest::addColumn<QString>("fault");
	QTest::addColumn<QString>("cause");

	QTest::newRow("profile not assigned") << "unassign"
		<< "profile_not_assigned";
	QTest::newRow("profile retired") << "retire" << "profile_not_assigned";
	QTest::newRow("no such profile") << "profile" << "document_not_found";
	QTest::newRow("no such CA") << "ca" << "enrollment_unavailable";
	QTest::newRow("CA expired") << "expired" << "enrollment_unavailable";
	QTest::newRow("CA revoked") << "revoked" << "enrollment_unavailable";
	QTest::newRow("CA above revoked") << "above"
		<< "enrollment_unavailable";
	QTest::newRow("alias unreadable") << "alias" << "invalid_enrollment";
	QTest::newRow("registration unreadable") << "registration"
		<< "invalid_enrollment";
}

void test_service_enrollment_issue::configurationFaults()
{
	QFETCH(QString, fault);
	QFETCH(QString, cause);
	prepare();
	add(fault == "registration" ? "{\"unknown\":1}" : plcRow);
	if (fault == "unassign")
		ProfileStore::unassign(ctx, root, "profile", "opcua-server");
	else if (fault == "retire")
		ProfileStore::retire(ctx, "profile", "opcua-server");
	else if (fault == "profile")
		storeAlias("est", "opcua", { { "profile", "nothing" } });
	else if (fault == "ca")
		storeAlias("est", "opcua", { { "ca", "0123" } });
	else if (fault == "expired")
		storeAlias("est", "opcua", { { "ca", IssuerState::issuerId(
			ca("Expired CA", "EC:prime256v1", -1)) } });
	else if (fault == "alias")
		storeAlias("est", "opcua", { { "unknown", 1 } });
	else if (fault == "above") {
		IssuanceSpec s;
		s.name = "Enroll Sub CA";
		s.subject.addEntryByNid(NID_commonName, s.name);
		s.key = Database.model<db_key>()->newKey(
				keyjob("EC:prime256v1"), s.name);
		s.signer = root;
		s.notBefore = a1time(QDateTime::currentDateTimeUtc());
		s.notAfter = a1time(QDateTime::currentDateTimeUtc().addDays(99));
		s.hashAlgo = digest(NID_sha256);
		s.extensions.basicCA = ExtensionSpec::bc_ca;
		s.extensions.basicCritical = true;
		s.extensions.subjectKeyId = true;
		s.extensions.authorityKeyId = true;
		s.extensions.keyUsage << "keyCertSign" << "cRLSign";
		s.extensions.keyUsageCritical = true;
		pki_x509 *sub = certs()->newCert(ctx, s);
		ProfileStore::assign(ctx, sub, "profile", "opcua-server");
		storeAlias("est", "opcua", { { "ca",
			IssuerState::issuerId(sub) } });
		QCOMPARE(attempt(basic(), csr("/CN=plc10", plcSan)),
			QString());
	}
	if (fault == "revoked" || fault == "above")
		QCOMPARE(exec(QString("INSERT INTO revocations (caId, serial, "
			"date, reasonBit) SELECT %1, '%2', '20260101000000Z', "
			"1").arg(root->getSqlItemId().toString(),
			root->getSerial().toHex())), QString());
	QCOMPARE(attempt(basic(), csr("/CN=plc10", plcSan)),
		QString("enrollment_unavailable"));
	QCOMPARE(entry.errorCode, cause);
}

/* Nobody is asked for the password: any prompt fails the test */
void test_service_enrollment_issue::caWithPasswordOfItsOwn()
{
	prepare();
	add(plcRow);
	pki_evp *key = dynamic_cast<pki_evp *>(root->getRefKey());
	QVERIFY(key);
	QCOMPARE(IssuerState::signingObstacle(root), QString());
	pwdialog->expect("own-356");
	key->setOwnPass(pki_key::ptPrivate);
	QCOMPARE(IssuerState::signingObstacle(root),
		QString("key_password_required"));
	QCOMPARE(attempt(basic(), csr("/CN=plc10", plcSan)),
		QString("enrollment_unavailable"));
}

void test_service_enrollment_issue::caByKeyType()
{
	prepare();
	pki_x509 *rsa = ca("Enroll RSA CA", "RSA:2048");
	storeAlias("est", "opcua", { { "ca", QJsonObject{
		{ "rsa", IssuerState::issuerId(rsa) },
		{ "EccNistP256ApplicationCertificateType",
			IssuerState::issuerId(root) } } } });
	add(plcRow);
	QCOMPARE(attempt(basic(), csr("/CN=plc10", plcSan)), QString());
	QCOMPARE(last.cert->getSigner(), root);

	auto key = [&](const QString &algorithm, const QString &option) {
		QString out = dir.filePath(option.mid(option.indexOf(':') + 1));
		QProcess p;
#ifdef OPENSSL_PROGRAM
		p.start(OPENSSL_PROGRAM, { "genpkey", "-algorithm", algorithm,
			"-pkeyopt", option, "-out", out });
		p.waitForFinished(30000);
#endif
		return out;
	};
	QCOMPARE(attempt(basic(), csr("/CN=plc10", plcSan,
		key("RSA", "rsa_keygen_bits:2048"))), QString());
	QCOMPARE(last.cert->getSigner(), rsa);
	QCOMPARE(attempt(basic(), csr("/CN=plc10", plcSan,
		key("EC", "ec_paramgen_curve:P-384"))),
		QString("no_matching_ca"));
}

/* The alias names the issuer, not a certificate: a renewed CA goes on */
void test_service_enrollment_issue::newestGenerationSigns()
{
	prepare();
	add(plcRow);
	RenewalSpec r;
	r.predecessor = root;
	r.notBefore = a1time(QDateTime::currentDateTimeUtc().addSecs(-60));
	r.notAfter = a1time(QDateTime::currentDateTimeUtc().addDays(2000));
	r.hashAlgo = digest(NID_sha256);
	pki_x509 *next = certs()->renew(ctx, { r }).value(0);
	QVERIFY(next);
	QCOMPARE(IssuerState::issuerId(next), IssuerState::issuerId(root));
	QCOMPARE(attempt(basic(), csr("/CN=plc10", plcSan)), QString());
	QCOMPARE(entry.params["ca_id"].toLongLong(),
		next->getSqlItemId().toLongLong());
}

/* Revoked, and the certificate that replaces it is not valid yet: nobody
 * signs */
void test_service_enrollment_issue::supersededGenerationSignsNothing()
{
	prepare();
	add(plcRow);
	RenewalSpec r;
	r.predecessor = root;
	r.notBefore = a1time(QDateTime::currentDateTimeUtc().addDays(1));
	r.notAfter = a1time(QDateTime::currentDateTimeUtc().addDays(2000));
	r.hashAlgo = digest(NID_sha256);
	QVERIFY(certs()->renew(ctx, { r }).value(0));
	QCOMPARE(attempt(basic(), csr("/CN=plc10", plcSan)), QString());
	QCOMPARE(exec(QString("INSERT INTO revocations (caId, serial, date, "
		"reasonBit) VALUES (%1, '%2', '20260101000000Z', 4)")
		.arg(root->getSqlItemId().toString(),
		root->getSerial().toHex())), QString());
	QCOMPARE(attempt(basic(), csr("/CN=plc10", plcSan)),
		QString("enrollment_unavailable"));
}

/* Unchanged, under a CA without any allow rule, without a registration; and
 * with fewer names */
void test_service_enrollment_issue::renewal()
{
	prepare();
	qint64 id = add("{\"application_uri\":\"urn:bxc:lab:plc10\","
		"\"allowed_names\":[\"plc10\",\"192.0.2.10\"]}");
	const QString subject("/O=BxC Security/OU=Line 1/CN=plc10");
	QCOMPARE(attempt(basic(), csr(subject, QString(plcSan) +
		",IP:192.0.2.10")), QString());
	pki_x509 *first = last.cert;
	/* rebuilt by the client, in another order */
	QCOMPARE(attempt(by(first), csr("/CN=plc10/OU=Line 1/O=BxC Security",
		QString(plcSan) + ",IP:192.0.2.10")), QString());
	QVERIFY(!entry.params.contains("registration_id"));
	QCOMPARE(entry.params["profile"].toString(), QString("opcua-server"));
	pki_x509 *second = last.cert;
	QVERIFY(second != first);
	QCOMPARE(EnrollmentNames::of(second->getCert()).uris,
		QStringList("urn:bxc:lab:plc10"));
	QCOMPARE(attempt(by(second), csr(subject, plcSan)), QString());
	/* a name once left out does not come back */
	QCOMPARE(attempt(by(last.cert), csr(subject, QString(plcSan) +
		",IP:192.0.2.10")), QString("san_not_registered"));
	QCOMPARE(uses(id), QString("1"));
	QCOMPARE(value("SELECT count(*) FROM enroll_issued WHERE registration "
		"IS NULL"), QString("2"));
	QVERIFY(AuditLog::verify().ok());
}

void test_service_enrollment_issue::renewalRefused_data()
{
	QTest::addColumn<QString>("subject");
	QTest::addColumn<QString>("san");
	QTest::addColumn<QString>("code");

	const QString same("/O=BxC Security/OU=Line 1/CN=plc10");
	/* the policy allows plc11: no help */
	QTest::newRow("name of a policy") << same
		<< QString(plcSan) + ",DNS:plc11" << "san_not_registered";
	QTest::newRow("other URI") << same
		<< "URI:urn:bxc:lab:plc11,DNS:plc10" << "csr_uri_mismatch";
	QTest::newRow("other CN") << "/O=BxC Security/OU=Line 1/CN=plc11"
		<< plcSan << "renewal_mismatch";
	QTest::newRow("no OU") << "/O=BxC Security/CN=plc10" << plcSan
		<< "renewal_mismatch";
	QTest::newRow("no O") << "/OU=Line 1/CN=plc10" << plcSan
		<< "renewal_mismatch";
	QTest::newRow("OU twice")
		<< "/O=BxC Security/OU=Line 1/OU=Line 1/CN=plc10" << plcSan
		<< "renewal_mismatch";
	QTest::newRow("O and OU swapped")
		<< "/O=Line 1/OU=BxC Security/CN=plc10" << plcSan
		<< "renewal_mismatch";
}

void test_service_enrollment_issue::renewalRefused()
{
	QFETCH(QString, subject);
	QFETCH(QString, san);
	QFETCH(QString, code);
	prepare();
	/* rules for O, URI and host names, none for an OU */
	assignPolicy("ot-lab-names");
	add("{\"application_uri\":\"urn:bxc:lab:plc10\"}");
	QCOMPARE(attempt(basic(), csr("/O=BxC Security/OU=Line 1/CN=plc10",
		plcSan)), QString());
	pki_x509 *cert = last.cert;
	QCOMPARE(attempt(by(cert), csr(subject, san)), code);
	QCOMPARE(entry.params["profile"].toString(), QString("opcua-server"));
	QCOMPARE(entry.params["predecessor_id"].toLongLong(),
		cert->getSqlItemId().toLongLong());
	QCOMPARE(value("SELECT count(*) FROM enroll_issued"), QString("1"));
}

/* Nothing of the request counts without its signature; the entry of a
 * renewal names the certificate all the same */
void test_service_enrollment_issue::wrongSignature()
{
	prepare();
	add(plcRow);
	QCOMPARE(attempt(basic(), csr("/CN=plc10", plcSan)), QString());
	pki_x509 *cert = last.cert;
	/* the URI is wrong too: the signature is looked at first */
	Request good = csr("/CN=plc10", "URI:urn:evil,DNS:plc10");
	QVERIFY(good);
	QCOMPARE(attempt(basic(), good), QString("csr_uri_mismatch"));
	QByteArray der = good->i2d();
	der[der.size() - 1] = char(der[der.size() - 1] ^ 1);
	Request bad(new pki_x509req("wrong signature"));
	bad->d2i(der);
	const QString code("invalid_csr_signature");
	QCOMPARE(attempt(basic(), bad), code);
	QVERIFY(!entry.params.contains("predecessor_id"));
	QCOMPARE(attempt(by(cert), bad), code);
	QCOMPARE(entry.params["predecessor_id"].toLongLong(),
		cert->getSqlItemId().toLongLong());

	/* the entry ProfileStore::issue() writes itself */
	::Registration device;
	device.protocol = "est";
	device.alias = "opcua";
	device.applicationUri = "urn:evil";
	device.replaces = cert;
	QString got;
	try {
		ProfileStore::issue(ctx, root, "opcua-server", bad.get(),
				nullptr, device);
	} catch (serviceError &err) {
		got = err.code;
	}
	QCOMPARE(got, code);
	AuditEntry e = AuditLog::entries().last();
	QCOMPARE(e.errorCode, code);
	QCOMPARE(e.params["predecessor_id"].toLongLong(),
		cert->getSqlItemId().toLongLong());
	QCOMPARE(e.params["predecessor_serial"].toString(),
		cert->getSerial().toHex());
}

/* What only the CN had does not become a name of the SAN */
void test_service_enrollment_issue::renewalKeepsThePlaceOfAName()
{
	prepare();
	add("{\"application_uri\":\"urn:bxc:lab:plc10\","
		"\"user\":\"hmi.example.org\",\"allowed_names\":[\"plc10\"]}");
	const QString subject("/CN=hmi.example.org");
	const QString more(QString(plcSan) + ",DNS:hmi.example.org");
	const QString bad("san_not_registered");
	QCOMPARE(attempt(basic(), csr(subject, more)), bad);
	QCOMPARE(attempt(basic(), csr(subject, plcSan)), QString());
	pki_x509 *cert = last.cert;
	QCOMPARE(attempt(by(cert), csr(subject, more)), bad);
	QCOMPARE(entry.params["predecessor_id"].toLongLong(),
		cert->getSqlItemId().toLongLong());
	QCOMPARE(attempt(by(cert), csr(subject, plcSan)), QString());
	/* a stolen key: what was renewed with it can be found */
	QCOMPARE(entry.params["predecessor_id"].toLongLong(),
		cert->getSqlItemId().toLongLong());
	QCOMPARE(entry.params["predecessor_serial"].toString(),
		cert->getSerial().toHex());
}

/* A certificate a person issued is in no alias */
void test_service_enrollment_issue::renewalIsNotForeign()
{
	prepare();
	Request req = csr("/CN=plc10", plcSan);
	QVERIFY(req);
	::Registration person;
	person.applicationUri = "urn:bxc:lab:plc10";
	pki_x509 *cert = ProfileStore::issue(ctx, root, "opcua-server",
				req.get(), nullptr, person);
	QCOMPARE(attempt(by(cert), csr("/CN=plc10", plcSan)),
		QString("renewal_denied"));
}

/* Its profile left the alias: neither the default nor of a registration in
 * use */
void test_service_enrollment_issue::renewalNeedsItsProfile()
{
	prepare();
	add("{\"profile\":\"tls-server-web\",\"allowed_names\":[\"plc10\"]}");
	QCOMPARE(attempt(basic(), csr("/CN=plc10", "DNS:plc10")), QString());
	pki_x509 *cert = last.cert;
	QCOMPARE(attempt(by(cert), csr("/CN=plc10", "DNS:plc10")), QString());
	Enrollment::Registration r =
			Enrollment::registrations("est", "opcua").first();
	r.retired = true;
	Enrollment::update(ctx, r);
	QCOMPARE(attempt(by(cert), csr("/CN=plc10", "DNS:plc10")),
		QString("enrollment_unavailable"));
	storeAlias("est", "opcua", { { "profile", "tls-server-web" } });
	QCOMPARE(attempt(by(cert), csr("/CN=plc10", "DNS:plc10")), QString());
}

/* The renewed certificate does not count, for a login by name it does */
void test_service_enrollment_issue::renewalAndUniqueness()
{
	prepare();
	assignPolicy("strict-content");
	add(plcRow);
	const QString subject("/O=BxC Security/CN=plc10");
	QCOMPARE(attempt(basic(), csr(subject, plcSan)), QString());
	pki_x509 *cert = last.cert;
	QCOMPARE(attempt(basic(), csr(subject, plcSan)),
		QString("policy_not_unique"));
	QCOMPARE(attempt(by(cert), csr(subject, plcSan)), QString());
}

/* The CN and the O of a user certificate come from the old one */
void test_service_enrollment_issue::renewalAddsWhatTheProfileAdds()
{
	prepare();
	add("{\"profile\":\"opcua-user\",\"user\":\"alice.smith\","
		"\"organization\":\"BxC Security\"}");
	QCOMPARE(attempt(basic(), csr("/CN=alice.smith")), QString());
	pki_x509 *cert = last.cert;
	QCOMPARE(attempt(by(cert), csr("/CN=alice.smith")), QString());
	QCOMPARE(last.cert->getSubject().rfc4514(),
		cert->getSubject().rfc4514());
	QCOMPARE(attempt(by(cert), csr("/CN=bob.smith")),
		QString("renewal_mismatch"));
	QCOMPARE(attempt(by(cert), csr("/O=BxC Security")), QString());
	QCOMPARE(last.cert->getSubject().rfc4514(),
		cert->getSubject().rfc4514());
}

void test_service_enrollment_issue::repeatedRequest()
{
	prepare();
	qint64 id = add(plcRow);
	add(plcRow, "other");
	Request req = csr("/CN=plc10", plcSan);
	QCOMPARE(attempt(basic(), req), QString());
	pki_x509 *first = last.cert;
	age(590);
	QCOMPARE(attempt(basic(), req), QString());
	QVERIFY(last.repeated);
	QCOMPARE(last.cert, first);
	QCOMPARE(uses(id), QString("1"));
	/* each alias has its own answers */
	QCOMPARE(attempt(basic("other"), req), QString());
	QVERIFY(!last.repeated);
	/* PT10M is over */
	age(601);
	QCOMPARE(attempt(basic(), req), QString());
	QVERIFY(!last.repeated);
	QVERIFY(last.cert != first);
	QCOMPARE(uses(id), QString("2"));
	/* a clock that was set back */
	age(-3600);
	QCOMPARE(attempt(basic(), req), QString());
	QVERIFY(!last.repeated);
	/* another window, and none */
	storeAlias("est", "opcua", { { "repeat_window", "PT2H" } });
	age(7100);
	QCOMPARE(attempt(basic(), req), QString());
	QVERIFY(last.repeated);
	storeAlias("est", "opcua", { { "repeat_window", "PT0S" } });
	age(0);
	QCOMPARE(attempt(basic(), req), QString());
	QVERIFY(!last.repeated);
}

/* Another ECDSA signature, the same signed part; another subject with the
 * same key is another request */
void test_service_enrollment_issue::repeatedRequestSignedAgain()
{
	prepare();
	add(plcRow);
	Request req = csr("/CN=plc10", plcSan);
	QCOMPARE(attempt(basic(), req), QString());
	pki_x509 *first = last.cert;
	Request again = csr("/CN=plc10", plcSan, keyFile);
	QVERIFY(again);
	QVERIFY(again->i2d() != req->i2d());
	QCOMPARE(attempt(basic(), again), QString());
	QVERIFY(last.repeated);
	QCOMPARE(last.cert, first);
	QCOMPARE(attempt(basic(), csr("/CN=PLC 10", plcSan, keyFile)),
		QString());
	QVERIFY(!last.repeated);
}

void test_service_enrollment_issue::repeatedRequestIsRevoked()
{
	prepare();
	add(plcRow);
	Request req = csr("/CN=plc10", plcSan);
	QCOMPARE(attempt(basic(), req), QString());
	pki_x509 *first = last.cert;
	revoke(first, superseded);
	/* the table counts, not the object */
	first->setRevoked(x509rev());
	QCOMPARE(attempt(basic(), req), QString());
	QVERIFY(!last.repeated);
	pki_x509 *second = last.cert;
	certs()->deleteItems(ctx, QList<pki_base *>{ second });
	/* not the older one either */
	QCOMPARE(attempt(basic(), req), QString());
	QVERIFY(!last.repeated);
}

/* The alias would issue something else now */
void test_service_enrollment_issue::repeatedRequestOfAChangedAlias()
{
	prepare();
	pki_x509 *second = ca("Enroll CA 2");
	add("{\"allowed_names\":[\"plc10\"]}");
	storeAlias("est", "opcua", { { "profile", "tls-server-web" } });
	Request req = csr("/CN=plc10", "DNS:plc10");
	QCOMPARE(attempt(basic(), req), QString());
	QCOMPARE(attempt(basic(), req), QString());
	QVERIFY(last.repeated);
	storeAlias("est", "opcua", { { "profile", "tls-server-web" },
		{ "ca", IssuerState::issuerId(second) } });
	QCOMPARE(attempt(basic(), req), QString());
	QVERIFY(!last.repeated);
	QCOMPARE(last.cert->getSigner(), second);
	/* another profile */
	QCOMPARE(exec("UPDATE issued_profiles SET profile='opcua-server'"),
		QString());
	QCOMPARE(attempt(basic(), req), QString());
	QVERIFY(!last.repeated);
}

/* A BER request whose signed part has no length: OpenSSL accepts it, and
 * every such part begins with the same two bytes */
void test_service_enrollment_issue::requestsWithoutALength()
{
	prepare();
	add("{\"application_uri\":{\"pattern\":\"urn:bxc:lab:*\"},"
		"\"allowed_names\":[\"plc10\"]}");
	auto ber = [this]() {
		Request req = csr("/CN=plc10", plcSan);
		if (!req)
			return req;
		QByteArray der = req->i2d();
		const unsigned char *p = (const unsigned char *)der.constData();
		const unsigned char *end = p + der.size();
		long len;
		int tag, xclass;
		ASN1_get_object(&p, &len, &tag, &xclass, end - p);
		ASN1_get_object(&p, &len, &tag, &xclass, end - p);
		QByteArray info = QByteArray("\x30\x80", 2) +
			QByteArray((const char *)p, len) + QByteArray(2, 0);
		p += len;
		ASN1_get_object(&p, &len, &tag, &xclass, end - p);
		QByteArray algorithm = QByteArray::fromHex("300a06082a8648ce3d040302");
		QFile file(keyFile);
		if (!file.open(QIODevice::ReadOnly))
			return Request();
		QByteArray pem = file.readAll();
		BIO *bio = BIO_new_mem_buf(pem.constData(), pem.size());
		EVP_PKEY *key = PEM_read_bio_PrivateKey(bio, nullptr, nullptr,
							nullptr);
		BIO_free(bio);
		EVP_MD_CTX *md = EVP_MD_CTX_new();
		size_t size = 256;
		QByteArray sig(size, 0);
		bool ok = EVP_DigestSignInit(md, nullptr, EVP_sha256(), nullptr,
				key) == 1 && EVP_DigestSign(md,
				(unsigned char *)sig.data(), &size,
				(const unsigned char *)info.constData(),
				info.size()) == 1;
		EVP_MD_CTX_free(md);
		EVP_PKEY_free(key);
		sig.truncate(size);
		QByteArray bits = QByteArray("\x03") + char(size + 1) +
				QByteArray(1, 0) + sig;
		QByteArray all = QByteArray("\x30\x80", 2) + info + algorithm +
				bits + QByteArray(2, 0);
		req.reset(new pki_x509req("BER request"));
		if (ok)
			req->d2i(all);
		return ok ? std::move(req) : Request();
	};
	Request a = ber(), b = ber();
	QVERIFY(a && b);
	QVERIFY(a->verify() && b->verify());
	QCOMPARE(attempt(basic(), a), QString());
	pki_x509 *first = last.cert;
	QCOMPARE(attempt(basic(), b), QString());
	QVERIFY(!last.repeated);
	QVERIFY(last.cert != first);
	QCOMPARE(attempt(basic(), a), QString());
	QVERIFY(last.repeated);
	QCOMPARE(last.cert, first);
}

/* The id of a deleted certificate may be given again */
void test_service_enrollment_issue::repeatedRequestOfAnotherItem()
{
	prepare();
	add(plcRow);
	Request req = csr("/CN=plc10", plcSan);
	/* of the same CA and profile: only the fingerprint tells them apart */
	QCOMPARE(attempt(basic(), csr("/CN=plc10", plcSan)), QString());
	pki_x509 *another = last.cert;
	QCOMPARE(attempt(basic(), req), QString());
	QCOMPARE(exec("UPDATE enroll_issued SET item=" +
		another->getSqlItemId().toString()), QString());
	QCOMPARE(attempt(basic(), req), QString());
	QVERIFY(!last.repeated);
}

/* Enroll A, renew to B, renew with B, with one key and one request. The
 * retry of a renewal still comes with the old certificate */
void test_service_enrollment_issue::repeatedRenewal()
{
	prepare();
	add(plcRow);
	Request req = csr("/CN=plc10", plcSan);
	QCOMPARE(attempt(basic(), req), QString());
	pki_x509 *a = last.cert;
	QCOMPARE(attempt(by(a), req), QString());
	QVERIFY(!last.repeated);
	pki_x509 *b = last.cert;
	QCOMPARE(attempt(by(a), req), QString());
	QVERIFY(last.repeated);
	QCOMPARE(last.cert, b);
	QCOMPARE(attempt(by(b), req), QString());
	QVERIFY(!last.repeated);
	pki_x509 *c = last.cert;
	QCOMPARE(attempt(by(b), req), QString());
	QCOMPARE(last.cert, c);
	QCOMPARE(QSet<pki_x509 *>({ a, b, c }).size(), 3);
}

void test_service_enrollment_issue::oneTime()
{
	prepare();
	QByteArray doc(plcRow);
	doc.replace("{\"app", "{\"reusable\":false,\"app");
	qint64 id = add(doc);
	/* a refused request uses nothing up */
	QCOMPARE(attempt(basic(), csr("/CN=plc10",
		"URI:urn:bxc:lab:plc10,DNS:evil")),
		QString("san_not_registered"));
	Request req = csr("/CN=plc10", plcSan);
	QCOMPARE(attempt(basic(), req), QString());
	pki_x509 *cert = last.cert;
	QCOMPARE(attempt(basic(), req), QString());
	QVERIFY(last.repeated);
	QCOMPARE(attempt(basic(), csr("/CN=plc10", plcSan)),
		QString("registration_used"));
	age(601);
	QCOMPARE(attempt(basic(), req), QString("registration_used"));
	QCOMPARE(entry.params["registration_id"].toLongLong(), id);
	QCOMPARE(uses(id), QString("1"));
	/* a renewal needs no registration */
	QCOMPARE(attempt(by(cert), csr("/CN=plc10", plcSan)), QString());
	QCOMPARE(uses(id), QString("1"));
}

/* Another process uses the registration while this one waits for the write
 * lock: without the lock it still saw it unused */
void test_service_enrollment_issue::oneTimeFromTwoProcesses()
{
	prepare();
	QByteArray doc(plcRow);
	doc.replace("{\"app", "{\"reusable\":false,\"app");
	qint64 id = add(doc);
	Request req = csr("/CN=plc10", plcSan);
	QVERIFY(req);
	QProcess other;
	other.start(QCoreApplication::applicationDirPath() + "/sql_exec",
		{ dbFile, "-c", "BEGIN IMMEDIATE", "-c",
		  "UPDATE enroll_registrations SET uses=uses+1",
		  "-c", "SELECT 'locked'", "--sleep", "2", "-c", "COMMIT" });
	QVERIFY(other.waitForReadyRead(10000));
	QVERIFY(other.readAllStandardOutput().contains("locked"));
	QCOMPARE(uses(id), QString("0"));
	QString code = attempt(basic(), req);
	QVERIFY(other.waitForFinished(10000));
	QCOMPARE(other.exitCode(), 0);
	QCOMPARE(code, QString("registration_used"));
	QCOMPARE(uses(id), QString("1"));
	QCOMPARE(value("SELECT count(*) FROM enroll_issued"), QString("0"));
}

/* The certificate, its row and the use come together or not at all */
void test_service_enrollment_issue::failedCommitUsesNothing()
{
	prepare();
	qint64 id = add(plcRow);
	Request req = csr("/CN=plc10", plcSan);
	QCOMPARE(exec("CREATE TEMP TRIGGER btd356 BEFORE UPDATE OF uses ON "
		"enroll_registrations BEGIN SELECT RAISE(ABORT, 'full'); END"),
		QString());
	QString code = attempt(basic(), req);
	QCOMPARE(exec("DROP TRIGGER temp.btd356"), QString());
	QCOMPARE(code, QString("database_error"));

	/* an error inside newCert(), after which the database takes no audit
	 * entry until the rollback, as PostgreSQL does */
	QCOMPARE(exec("CREATE TEMP TABLE broken (x)"), QString());
	QCOMPARE(exec("CREATE TEMP TRIGGER btd356 BEFORE INSERT ON certs BEGIN "
		"INSERT INTO broken VALUES (1); SELECT RAISE(FAIL, 'full'); END"),
		QString());
	QCOMPARE(exec("CREATE TEMP TRIGGER btd356log BEFORE INSERT ON audit_log "
		"WHEN (SELECT count(*) FROM broken) > 0 BEGIN "
		"SELECT RAISE(ABORT, 'aborted'); END"), QString());
	code = attempt(basic(), req);
	QCOMPARE(value("SELECT count(*) FROM broken"), QString("0"));
	QCOMPARE(exec("DROP TRIGGER temp.btd356"), QString());
	QCOMPARE(exec("DROP TRIGGER temp.btd356log"), QString());
	QCOMPARE(code, QString("database_error"));
	QCOMPARE(entry.params["registration_id"].toLongLong(), id);
	QCOMPARE(value("SELECT count(*) FROM enroll_issued"), QString("0"));
	QCOMPARE(attempt(basic(), req), QString());
	QCOMPARE(uses(id), QString("1"));
	QVERIFY(AuditLog::verify().ok());
}

/* A key of any certificate here that was revoked because of its key, by
 * whichever CA; another reason says nothing about the key */
void test_service_enrollment_issue::compromisedKey()
{
	prepare();
	pki_x509 *second = ca("Enroll CA 2");
	storeAlias("est", "other", { { "ca", IssuerState::issuerId(second) } });
	add(plcRow);
	add(plcRow, "other");
	add(plcRow, "opcua", "cmp");
	QCOMPARE(attempt(basic(), csr("/CN=plc10", plcSan)), QString());
	pki_x509 *cert = last.cert;
	const QString key = keyFile;
	revoke(cert, superseded);
	QCOMPARE(attempt(basic(), csr("/CN=PLC 1", plcSan, key)), QString());
	pki_x509 *renewed = last.cert;
	certs()->unrevoke(ctx, cert);
	revoke(cert, keyCompromise);

	const QString bad("key_compromised");
	QCOMPARE(attempt(basic(), csr("/CN=PLC 2", plcSan, key)), bad);
	QCOMPARE(attempt(basic("other"), csr("/CN=PLC 3", plcSan, key)), bad);
	QCOMPARE(attempt(basic("opcua", "cmp"), csr("/CN=PLC 4", plcSan, key),
		message("a")), bad);
	QCOMPARE(attempt(by(renewed), csr("/CN=PLC 1", plcSan, key)), bad);
	/* the same key with a compressed point */
#ifdef OPENSSL_PROGRAM
	const QString compressed = key + ".compressed";
	QCOMPARE(QProcess::execute(OPENSSL_PROGRAM, { "ec", "-in", key,
		"-conv_form", "compressed", "-out", compressed }), 0);
	Request c = csr("/CN=PLC 5", plcSan, compressed);
	QVERIFY(c);
	QVERIFY(c->pubHash() != cert->pubHash());
	QCOMPARE(attempt(basic(), c), bad);
#endif
	/* a reason that cannot be read is the worse one */
	QCOMPARE(exec("UPDATE revocations SET reasonBit='x'"), QString());
	QCOMPARE(attempt(basic(), csr("/CN=PLC 6", plcSan, key)), bad);
	QCOMPARE(attempt(by(renewed), csr("/CN=PLC 1", plcSan)), QString());
}

/* A CMP message seen before: its own certificate or nothing */
void test_service_enrollment_issue::repeatedMessage()
{
	prepare();
	storeAlias("cmp", "second");
	qint64 id = add(plcRow, "opcua", "cmp");
	add(plcRow, "second", "cmp");
	const Enrollment::Login login = basic("opcua", "cmp");
	const QString replayed("request_replayed");
	Request req = csr("/CN=plc10", plcSan);

	/* a refused message leaves nothing behind */
	QCOMPARE(attempt(basic("opcua", "cmp", secretB), req, message("a")),
		QString("registration_denied"));
	QCOMPARE(attempt(login, req, message("a")), QString());
	pki_x509 *cert = last.cert;
	QCOMPARE(attempt(login, req, message("a")), QString());
	QVERIFY(last.repeated);
	QCOMPARE(last.cert, cert);
	QCOMPARE(attempt(login, csr("/CN=plc10", plcSan), message("a")),
		replayed);
	QCOMPARE(attempt(basic("second", "cmp"), req, message("a")), replayed);

	/* the request in a new message: the same certificate, and this
	 * message counts as seen; the window goes on from the first one */
	age(500);
	QCOMPARE(attempt(login, req, message("b")), QString());
	QVERIFY(last.repeated);
	QCOMPARE(last.cert, cert);
	QCOMPARE(value("SELECT count(DISTINCT created) FROM enroll_issued"),
		QString("1"));
	QCOMPARE(uses(id), QString("1"));

	age(601);
	QCOMPARE(attempt(login, req, message("a")), replayed);
	QCOMPARE(attempt(login, req, message("b")), replayed);
	QCOMPARE(attempt(login, req, message("c")), QString());
	QVERIFY(!last.repeated);
	revoke(last.cert, superseded);
	QCOMPARE(attempt(login, req, message("c")), replayed);
	QCOMPARE(attempt(login, req, message("d")), QString());
	certs()->deleteItems(ctx, QList<pki_base *>{ last.cert });
	QCOMPARE(attempt(login, req, message("d")), replayed);
	/* no hash of a message */
	QCOMPARE(attempt(login, req, "short"), QString("internal_error"));
	QCOMPARE(attempt(login, req), QString("internal_error"));
}

/* No revocation can be denied while a row of the table is damaged: nothing
 * is issued and nothing handed out again (BTD-357, decision G) */
void test_service_enrollment_issue::damagedRevocations_data()
{
	QTest::addColumn<QString>("damage");
	QTest::addColumn<QString>("repair");

	QTest::newRow("serial as a blob")
		<< "UPDATE revocations SET serial=CAST(serial AS BLOB)"
		<< "UPDATE revocations SET serial=CAST(serial AS TEXT)";
	QTest::newRow("caId is no number")
		<< "UPDATE revocations SET caId='x' || caId"
		<< "UPDATE revocations SET caId=substr(caId, 2)";
}

void test_service_enrollment_issue::damagedRevocations()
{
	QFETCH(QString, damage);
	QFETCH(QString, repair);
	prepare();
	qint64 est = add(plcRow), cmp = add(plcRow, "opcua", "cmp");
	QCOMPARE(attempt(basic(), csr("/CN=plc11", plcSan)), QString());
	revoke(last.cert, superseded);
	Request req = csr("/CN=plc10", plcSan);
	Request message1 = csr("/CN=plc10", plcSan);
	QCOMPARE(attempt(basic(), req), QString());
	pki_x509 *cert = last.cert;
	QCOMPARE(attempt(basic("opcua", "cmp"), message1, message("a")),
		QString());
	Request fresh = csr("/CN=plc10", plcSan);
	Request renew = csr("/CN=plc10", plcSan);
	Request other = csr("/CN=plc10", plcSan);

	QCOMPARE(exec(damage), QString());
	const QString bad("database_damaged");
	QCOMPARE(attempt(basic(), fresh), bad);
	QCOMPARE(attempt(basic(), req), bad);
	QCOMPARE(attempt(by(cert), renew), bad);
	QCOMPARE(attempt(basic("opcua", "cmp"), message1, message("a")), bad);
	QCOMPARE(attempt(basic("opcua", "cmp"), other, message("b")), bad);
	QCOMPARE(uses(est), QString("2"));
	QCOMPARE(uses(cmp), QString("1"));

	QCOMPARE(exec(repair), QString());
	QCOMPARE(attempt(basic(), fresh), QString());
	QCOMPARE(attempt(basic(), req), QString());
	QVERIFY(last.repeated);
	QCOMPARE(attempt(by(cert), renew), QString());
	QCOMPARE(attempt(basic("opcua", "cmp"), message1, message("a")),
		QString());
	QVERIFY(last.repeated);
	QCOMPARE(attempt(basic("opcua", "cmp"), other, message("b")),
		QString());
	QCOMPARE(uses(est), QString("3"));
	QCOMPARE(uses(cmp), QString("2"));
	QVERIFY(AuditLog::verify().ok());
}

/* rule: the member the error names, empty for a good document */
void test_service_enrollment_issue::aliasDocument_data()
{
	QTest::addColumn<QString>("protocol");
	QTest::addColumn<QByteArray>("document");
	QTest::addColumn<QString>("rule");

	const QByteArray rest(",\"profile\":\"p\",\"auth\":\"basic\"");
	auto row = [](const char *name, const QByteArray &members,
			const char *rule, const char *protocol = "est") {
		QTest::newRow(name) << protocol
			<< QByteArray("{" + members + "}") << rule;
	};
	row("minimum", "\"ca\":\"a\"" + rest, "");
	row("everything", "\"ca\":\"a\",\"profile\":\"p\",\"auth\":[\"basic\","
		"\"tls-client-cert\"],\"repeat_window\":\"PT1H\","
		"\"min_secret_length\":12,\"trusted_client_cas\":[],"
		"\"path_alias\":\"x\"", "");
	row("cmp", "\"ca\":\"a\",\"profile\":\"p\",\"auth\":\"pbm\"", "",
		"cmp");
	row("unknown member", "\"ca\":\"a\",\"x\":1" + rest, "x");
	row("no ca", "\"profile\":\"p\",\"auth\":\"basic\"", "ca");
	row("empty ca", "\"ca\":\"\"" + rest, "ca");
	row("no CA in the map", "\"ca\":{}" + rest, "ca");
	row("unknown key type", "\"ca\":{\"dsa\":\"a\"}" + rest, "ca.dsa");
	row("CA is a number", "\"ca\":{\"rsa\":1}" + rest, "ca.rsa");
	row("one key type, two CAs", "\"ca\":{\"rsa\":\"a\","
		"\"RsaSha256ApplicationCertificateType\":\"b\"}" + rest,
		"ca.rsa");
	row("one key type, one CA", "\"ca\":{\"rsa\":\"a\","
		"\"RsaSha256ApplicationCertificateType\":\"a\"}" + rest, "");
	row("pbm over EST", "\"ca\":\"a\",\"profile\":\"p\",\"auth\":\"pbm\"",
		"auth");
	row("basic over CMP", "\"ca\":\"a\"" + rest, "auth", "cmp");
	row("no auth", "\"ca\":\"a\",\"profile\":\"p\",\"auth\":[]", "auth");
	row("window", "\"ca\":\"a\",\"repeat_window\":\"10 min\"" + rest,
		"repeat_window");
}

void test_service_enrollment_issue::aliasDocument()
{
	QFETCH(QString, protocol);
	QFETCH(QByteArray, document);
	QFETCH(QString, rule);
	QString code, got;
	try {
		AliasRules::fromJson(protocol, document);
	} catch (serviceError &err) {
		code = err.code;
		got = err.details["rule"].toString();
	}
	QCOMPARE(got, rule);
	QCOMPARE(code, QString(rule.isEmpty() ? "" : "invalid_enrollment"));
}

void test_service_enrollment_issue::registrationDocument_data()
{
	QTest::addColumn<QByteArray>("document");
	QTest::addColumn<QString>("rule");

	QTest::newRow("empty") << QByteArray("{}") << "";
	QTest::newRow("everything") << QByteArray("{\"application_uri\":"
		"\"urn:a:b\",\"organization\":\"O\",\"user\":\"u\","
		"\"https_host\":\"h.example\",\"profile\":\"p\","
		"\"reusable\":false,\"allowed_names\":[\"*.example\","
		"\"10.0.0.0/8\",\"2001:db8::/32\",\"urn:a:*\","
		"\"a@example.org\"]}") << "";
	/* very broad, but the decision of whoever writes it */
	QTest::newRow("broad") << QByteArray("{\"allowed_names\":[\"*\","
		"\"0.0.0.0/0\",\"::/0\"]}") << "";
	QTest::newRow("unknown member") << QByteArray("{\"uri\":\"urn:a\"}")
		<< "uri";
	QTest::newRow("URI without a scheme")
		<< QByteArray("{\"application_uri\":\"plc10\"}")
		<< "application_uri";
	QTest::newRow("pattern from the start")
		<< QByteArray("{\"application_uri\":{\"pattern\":\"*\"}}")
		<< "application_uri";
	QTest::newRow("pattern with more")
		<< QByteArray("{\"application_uri\":{\"pattern\":\"urn:a:*\","
			"\"x\":1}}") << "application_uri.x";
	QTest::newRow("host") << QByteArray("{\"https_host\":\"a_b.example\"}")
		<< "https_host";
	QTest::newRow("reusable") << QByteArray("{\"reusable\":\"no\"}")
		<< "reusable";
	QTest::newRow("name") << QByteArray("{\"allowed_names\":[\"a.example\","
		"\"a*.example\"]}") << "allowed_names[1]";
	QTest::newRow("names are text") << QByteArray("{\"allowed_names\":"
		"\"a.example\"}") << "allowed_names";
}

void test_service_enrollment_issue::registrationDocument()
{
	QFETCH(QByteArray, document);
	QFETCH(QString, rule);
	QString code, got;
	try {
		RegistrationRules r = RegistrationRules::fromJson(document);
		if (document.contains("2001")) {
			QCOMPARE(r.cover.hosts.size(), 1);
			QCOMPARE(r.cover.addresses.size(), 2);
			QCOMPARE(r.cover.uris.size(), 1);
			QCOMPARE(r.cover.mailboxes.size(), 1);
			QVERIFY(!r.reusable);
		}
	} catch (serviceError &err) {
		code = err.code;
		got = err.details["rule"].toString();
	}
	QCOMPARE(got, rule);
	QCOMPARE(code, QString(rule.isEmpty() ? "" : "invalid_enrollment"));
}

XCA_SERVICE_TEST_MAIN(test_service_enrollment_issue)
#include "test_service_enrollment_issue.moc"
