/* vi: set sw=4 ts=4:
 *
 * Profiles and name policies as stored, versioned, audited documents
 * (BTD-167): every profile and policy of bxc-pki imports, is listed and
 * shown with its version; an update makes a new version; a version that
 * issued a certificate is kept; a profile is assigned to a CA only when
 * its signature fits the CA key; the issued certificate's audit entry
 * names profile, version, policies and the policy result.
 */

#include <QDir>
#include <QJsonArray>
#include <QProcess>
#include <QSqlError>
#include <QSqlQuery>
#include <QTemporaryDir>

#include "lib/audit.h"
#include "lib/database_model.h"
#include "lib/db_key.h"
#include "lib/db_x509.h"
#include "lib/db_x509req.h"
#include "lib/exception.h"
#include "lib/issuance.h"
#include "lib/pki_evp.h"
#include "lib/pki_x509.h"
#include "lib/pki_x509req.h"
#include "lib/policy.h"
#include "lib/profile.h"
#include "lib/profile_store.h"

#include "ServiceTestCase.h"

/* Runs f when a password is asked for, then answers with pass */
class PromptHook : public StrictPwDialog
{
  public:
	std::function<void()> f{};
	QByteArray pass{};
	int prompts{};

	enum open_result execute(pass_info *, Passwd *passwd, bool, bool) override
	{
		prompts++;
		if (f)
			f();
		*passwd = pass;
		return pw_ok;
	}
};

class test_service_profile_store : public ServiceTestCase
{
	Q_OBJECT

	ServiceContext ctx{ ServiceContext::cli, "os:service-test" };
	QTemporaryDir dir{};

	static QStringList files(const QString &sub)
	{
		QDir d(QString(SERVICE_TEST_DATA "/") + sub);
		QStringList list;
		for (const QString &f : d.entryList({ "*.json" }, QDir::Files))
			if (f != "PROVENANCE.json")
				list << d.filePath(f);
		return list;
	}
	pki_x509 *ca(const QString &job);
	pki_x509req *csr(const QString &subject, const QString &san);
	/* the error code of f, "" when it succeeded */
	template <class F> static QString code(F f)
	{
		try {
			f();
			return QString();
		} catch (serviceError &err) {
			return err.code;
		}
	}

  private slots:
	void importAndVersions();
	void invalidImport();
	void faultyStoredPolicy();
	void faultyStoredProfile();
	void faultyProfileRenewal_data();
	void faultyProfileRenewal();
	void versionInUseIsKept();
	void assignmentChecksSignature();
	void retiredIsNotAssigned();
	void issuedUnderProfileAndPolicy();
	void deletedCertificateKeepsVersion();
	void caOnlyPolicyIsRecorded();
	void updateChecksAssignedCas();
	void oneFailureEntry_data();
	void oneFailureEntry();
	void failureNamesSubjectOfRequest();
	void failedCommitIsAudited();
	void wrongKeyPassword();
	void retiredWhileAskingForPassword();
	void policyOfProfileInPlan();
	void renewedCaKeepsProfile();
	void csrProfiles();
	void issuanceInfo();
};

/* Every failure of issue() is one entry that names the request, whoever
 * found it (BTD-353) */
void test_service_profile_store::oneFailureEntry_data()
{
	QTest::addColumn<QString>("profile");
	QTest::addColumn<QString>("san");
	QTest::addColumn<QString>("reg");
	QTest::addColumn<QString>("code");
	const QString dns("DNS:plc10");
	QTest::newRow("unknown") << "nothing" << dns << ""
		<< "profile_not_assigned";
	QTest::newRow("not assigned, unused value") << "opcua-client" << dns
		<< "user" << "profile_not_assigned";
	QTest::newRow("retired, unused value") << "opcua-server-only" << dns
		<< "user" << "profile_not_assigned";
	QTest::newRow("unused value") << "tls-server-web" << dns << "user"
		<< "profile_option_unused";
	QTest::newRow("apply()") << "opcua-server" << dns << ""
		<< "profile_registration_uri";
	QTest::newRow("key source") << "tls-server-web-keygen" << dns << ""
		<< "profile_key_source";
	/* newCert() */
	QTest::newRow("request()") << "tls-server-web" << "URI:urn:a" << ""
		<< "csr_uri_not_allowed";
	QTest::newRow("policy of the CA") << "tls-server-web"
		<< "DNS:www.example.com" << "" << "policy_name_not_allowed";
}

void test_service_profile_store::oneFailureEntry()
{
	QFETCH(QString, profile);
	QFETCH(QString, san);
	QFETCH(QString, reg);
	QFETCH(QString, code);
	pki_x509 *c = ca("EC:prime256v1");
	ProfileStore::importFile(ctx, "policy",
		SERVICE_TEST_DATA "/policies/ot-lab-names.json");
	ProfileStore::assign(ctx, c, "policy", "ot-lab-names");
	for (const char *p : { "tls-server-web", "opcua-server",
			"opcua-server-only", "tls-server-web-keygen" }) {
		ProfileStore::importFile(ctx, "profile",
			QString(SERVICE_TEST_DATA "/profiles/%1.json").arg(p));
		ProfileStore::assign(ctx, c, "profile", p);
	}
	ProfileStore::retire(ctx, "profile", "opcua-server-only");
	pki_x509req *req = csr("/O=BxC Security/CN=plc10", san);
	QVERIFY(req);
	Registration r;
	r.name = "device certificate";
	r.refuseUnused = true;
	if (reg == "user")
		r.userName = "operator";
	int certs = Store.getAll<pki_x509>().size();
	int before = AuditLog::entries().size();
	QCOMPARE(this->code([&]() { ProfileStore::issue(ctx, c, profile, req,
				nullptr, r); }), code);
	QList<AuditEntry> e = AuditLog::entries().mid(before);
	QCOMPARE(e.size(), 1);
	QCOMPARE(e[0].action, QString("certificate.issue"));
	QCOMPARE(e[0].objectType, QString("certificate"));
	QCOMPARE(e[0].result, QString("failure"));
	QCOMPARE(e[0].errorCode, code);
	QCOMPARE(e[0].params["profile"].toString(), profile);
	QCOMPARE(e[0].params["ca_id"].toLongLong(),
		c->getSqlItemId().toLongLong());
	QCOMPARE(e[0].params["name"].toString(), r.name);
	/* found after the profile was read: by which version of it */
	if (code.startsWith("csr_") || code.startsWith("policy_"))
		QCOMPARE(e[0].params["profile_version"].toInt(), 1);
	QCOMPARE(e[0].params["subject"].toString(),
		req->getSubject().rfc4514());
	QCOMPARE(Store.getAll<pki_x509>().size(), certs);
	QVERIFY(AuditLog::verify().ok());
}

/* opcua-user replaces the CN: the failure entry of a policy, found by
 * newCert(), still has the subject of the request */
void test_service_profile_store::failureNamesSubjectOfRequest()
{
	pki_x509 *c = ca("EC:prime256v1");
	ProfileStore::importFile(ctx, "policy",
		SERVICE_TEST_DATA "/policies/ot-lab-names.json");
	ProfileStore::assign(ctx, c, "policy", "ot-lab-names");
	ProfileStore::importFile(ctx, "profile",
		SERVICE_TEST_DATA "/profiles/opcua-user.json");
	ProfileStore::assign(ctx, c, "profile", "opcua-user");
	pki_x509req *req = csr("/CN=whoever", QString());
	QVERIFY(req);
	Registration r;
	r.userName = "operator";
	r.organization = "Nobody";
	int before = AuditLog::entries().size();
	QCOMPARE(code([&]() { ProfileStore::issue(ctx, c, "opcua-user", req,
				nullptr, r); }),
		QString("policy_name_not_allowed"));
	QList<AuditEntry> e = AuditLog::entries().mid(before);
	QCOMPARE(e.size(), 1);
	QCOMPARE(e[0].params["subject"].toString(), QString("CN=whoever"));
}

/* The COMMIT of issue() fails: the success entry of newCert() is gone with
 * it, the failure has its own */
void test_service_profile_store::failedCommitIsAudited()
{
	ProfileStore::importFile(ctx, "profile",
		SERVICE_TEST_DATA "/profiles/tls-server-web.json");
	pki_x509 *c = ca("EC:prime256v1");
	ProfileStore::assign(ctx, c, "profile", "tls-server-web");
	pki_x509req *req = csr("/CN=plc10", "DNS:plc10");
	QVERIFY(req);
	QSqlQuery q;
	for (const char *s : { "PRAGMA foreign_keys=ON",
		"CREATE TEMP TABLE btd353_parent (id INTEGER PRIMARY KEY)",
		"CREATE TEMP TABLE btd353_child (p INTEGER REFERENCES "
			"btd353_parent(id) DEFERRABLE INITIALLY DEFERRED)",
		"CREATE TEMP TRIGGER btd353 AFTER INSERT ON certs BEGIN "
			"INSERT INTO btd353_child VALUES (42); END" })
		QVERIFY2(q.exec(s), CCHAR(q.lastError().text()));
	int before = AuditLog::entries().size();
	int certs = Store.getAll<pki_x509>().size();
	QCOMPARE(code([&]() { ProfileStore::issue(ctx, c, "tls-server-web",
				req, nullptr, Registration()); }),
		QString("database_error"));
	QVERIFY(q.exec("DROP TRIGGER temp.btd353"));
	QList<AuditEntry> e = AuditLog::entries().mid(before);
	QCOMPARE(e.size(), 1);
	QCOMPARE(e[0].errorCode, QString("database_error"));
	QCOMPARE(e[0].params["profile"].toString(), QString("tls-server-web"));
	QCOMPARE(e[0].params["ca_id"].toLongLong(),
		c->getSqlItemId().toLongLong());
	QCOMPARE(Store.getAll<pki_x509>().size(), certs);
	QVERIFY(AuditLog::verify().ok());
}

/* A CA key with a password of its own: asked for once the checks passed,
 * and a wrong one is one entry */
void test_service_profile_store::wrongKeyPassword()
{
	ProfileStore::importFile(ctx, "profile",
		SERVICE_TEST_DATA "/profiles/tls-server-web.json");
	pki_x509 *c = ca("EC:prime256v1");
	ProfileStore::assign(ctx, c, "profile", "tls-server-web");
	pki_evp *key = dynamic_cast<pki_evp *>(c->getRefKey());
	QVERIFY(key);
	pwdialog->expect("own-353");
	key->setOwnPass(pki_key::ptPrivate);

	PromptHook &hook = *new PromptHook;   // owned by pwdialog
	hook.pass = "wrong";
	pwdialog->delegateTo(&hook);
	int before = AuditLog::entries().size();
	pki_x509req *evil = csr("/CN=plc10", "URI:urn:a");
	Registration r;
	r.userName = "operator";
	r.refuseUnused = true;
	QCOMPARE(code([&]() { ProfileStore::issue(ctx, c, "tls-server-web",
				evil, nullptr, r); }),
		QString("profile_option_unused"));
	/* nor for a request the profile refuses */
	QCOMPARE(code([&]() { ProfileStore::issue(ctx, c, "tls-server-web",
				evil, nullptr, Registration()); }),
		QString("csr_uri_not_allowed"));
	QCOMPARE(hook.prompts, 0);

	pki_x509req *req = csr("/CN=plc10", "DNS:plc10");
	bool thrown = false;
	try {
		ProfileStore::issue(ctx, c, "tls-server-web", req, nullptr,
				Registration());
	} catch (errorEx &) {
		thrown = true;
	}
	QVERIFY(thrown);
	QVERIFY(hook.prompts > 0);
	QList<AuditEntry> e = AuditLog::entries().mid(before);
	QCOMPARE(e.size(), 3);
	e.removeFirst();
	QCOMPARE(e[1].result, QString("failure"));
	QCOMPARE(e[1].errorCode, QString("internal_error"));
	QCOMPARE(e[1].params["profile"].toString(), QString("tls-server-web"));
	QCOMPARE(e[1].params["name"].toString(), req->getIntName());
	pwdialog->reset();
	warning->reset();
}

/* Another process retires the profile while the password is typed: the
 * check under the write lock counts */
void test_service_profile_store::retiredWhileAskingForPassword()
{
	ProfileStore::importFile(ctx, "profile",
		SERVICE_TEST_DATA "/profiles/tls-server-web.json");
	pki_x509 *c = ca("EC:prime256v1");
	ProfileStore::assign(ctx, c, "profile", "tls-server-web");
	pki_evp *key = dynamic_cast<pki_evp *>(c->getRefKey());
	QVERIFY(key);
	pwdialog->expect("own-353");
	key->setOwnPass(pki_key::ptPrivate);
	pki_x509req *req = csr("/CN=plc10", "DNS:plc10");

	PromptHook &hook = *new PromptHook;   // owned by pwdialog
	hook.pass = "own-353";
	bool inTransaction = false;
	hook.f = [&]() {
		inTransaction |= DbTransaction::active();
		if (hook.prompts == 1)
			ProfileStore::retire(ctx, "profile", "tls-server-web");
	};
	pwdialog->delegateTo(&hook);
	int certs = Store.getAll<pki_x509>().size();
	int before = AuditLog::entries().size();
	QCOMPARE(code([&]() { ProfileStore::issue(ctx, c, "tls-server-web",
				req, nullptr, Registration()); }),
		QString("profile_not_assigned"));
	int failures = 0;
	for (const AuditEntry &e : AuditLog::entries().mid(before))
		failures += e.action == "certificate.issue" &&
			e.result == "failure" &&
			e.errorCode == "profile_not_assigned";
	QCOMPARE(failures, 1);
	QCOMPARE(AuditLog::entries().size(), before + 2);   // and the retirement
	QCOMPARE(hook.prompts, 1);
	QVERIFY(!inTransaction);
	QCOMPARE(Store.getAll<pki_x509>().size(), certs);
	pwdialog->reset();
}

/* A policy of the profile, not of the CA, counts for the plan as well: it
 * is found by profile and version of the spec */
void test_service_profile_store::policyOfProfileInPlan()
{
	ProfileStore::importFile(ctx, "profile",
		SERVICE_TEST_DATA "/profiles/tls-server-web.json");
	ProfileStore::importFile(ctx, "policy",
		SERVICE_TEST_DATA "/policies/ot-lab-names.json");
	ProfileStore::assignToProfile(ctx, "tls-server-web", "ot-lab-names");
	pki_x509 *c = ca("EC:prime256v1");
	ProfileStore::assign(ctx, c, "profile", "tls-server-web");
	pki_x509req *req = csr("/O=BxC Security/CN=www", "DNS:www.example.com");
	QVERIFY(req);
	int before = AuditLog::entries().size();
	QCOMPARE(code([&]() {
		ProfileStore::Issuance i = ProfileStore::specFor(c,
			"tls-server-web", req, nullptr, Registration());
		Database.model<db_x509>()->plannedExtensions(i.spec, &i.notes);
	}), QString("policy_name_not_allowed"));
	QCOMPARE(AuditLog::entries().size(), before);
	QCOMPARE(code([&]() { ProfileStore::issue(ctx, c, "tls-server-web",
				req, nullptr, Registration()); }),
		QString("policy_name_not_allowed"));
	QCOMPARE(AuditLog::entries().size(), before + 1);
	QCOMPARE(ProfileStore::policyProfiles()["ot-lab-names"],
		QStringList{ "tls-server-web" });
}

/* An assignment counts for every generation of the CA: both sign with the
 * profile, both are listed (COMP-9) */
void test_service_profile_store::renewedCaKeepsProfile()
{
	ProfileStore::importFile(ctx, "profile",
		SERVICE_TEST_DATA "/profiles/tls-server-web.json");
	pki_x509 *old = ca("EC:prime256v1");
	ProfileStore::assign(ctx, old, "profile", "tls-server-web");
	RenewalSpec r;
	r.predecessor = old;
	r.name = "renewed";
	r.notBefore = a1time(QDateTime::currentDateTimeUtc().addSecs(-60));
	r.notAfter = a1time(QDateTime::currentDateTimeUtc().addDays(2000));
	r.hashAlgo = digest(NID_sha256);
	pki_x509 *nu = Database.model<db_x509>()->renew(ctx, { r })[0];
	QVERIFY(nu);
	for (pki_x509 *c : { old, nu }) {
		pki_x509req *req = csr("/CN=plc10", "DNS:plc10");
		QVERIFY(req);
		QVERIFY(ProfileStore::issue(ctx, c, "tls-server-web", req,
				nullptr, Registration()));
	}
	QList<const pki_x509 *> both { old, nu };
	QCOMPARE(ProfileStore::assignedCas("profile")["tls-server-web"], both);
	QVERIFY(ProfileStore::assignedCas("policy").isEmpty());
}

/* What sign can use: not a retired profile, not one for a generated key */
void test_service_profile_store::csrProfiles()
{
	pki_x509 *c = ca("EC:prime256v1");
	for (const char *p : { "tls-server-web", "opcua-server",
			"tls-server-web-keygen" }) {
		ProfileStore::importFile(ctx, "profile",
			QString(SERVICE_TEST_DATA "/profiles/%1.json").arg(p));
		ProfileStore::assign(ctx, c, "profile", p);
	}
	QCOMPARE(ProfileStore::csrProfiles(c),
		QStringList({ "opcua-server", "tls-server-web" }));
	ProfileStore::retire(ctx, "profile", "opcua-server");
	QCOMPARE(ProfileStore::csrProfiles(c), QStringList{ "tls-server-web" });
	try {
		ProfileStore::specFor(c, "nothing", nullptr, nullptr,
				Registration());
		QFAIL("found");
	} catch (serviceError &err) {
		QVERIFY(err.getString().endsWith("tls-server-web"));
		QVERIFY(!err.getString().contains("opcua-server"));
	}
}

/* What the caller tells the user: the spec with version and cap, the
 * device warnings with their text, the notes of the CA URLs */
void test_service_profile_store::issuanceInfo()
{
	ProfileStore::importFile(ctx, "profile",
		SERVICE_TEST_DATA "/profiles/opcua-server-only.json");
	pki_x509 *c = ca("EC:prime256v1");
	ProfileStore::assign(ctx, c, "profile", "opcua-server-only");
	pki_x509req *req = csr("/CN=plc10", "DNS:plc10");
	Registration r;
	r.applicationUri = "urn:bxc:lab:plc10";
	r.validity = "P90Y";
	r.name = "plc10 server";
	ProfileStore::Issuance i;
	pki_x509 *cert = ProfileStore::issue(ctx, c, "opcua-server-only", req,
				nullptr, r, &i);
	QVERIFY(cert);
	QCOMPARE(cert->getIntName(), r.name);
	QCOMPARE(i.spec.profileVersion, 1);
	QVERIFY(i.spec.profileCappedFrom.isValid());
	QVERIFY(i.notes.noCdp);
	QJsonArray w = ProfileStore::show("profile", "opcua-server-only")
				.document["warnings"].toArray();
	QVERIFY(!w.isEmpty());
	QCOMPARE(i.deviceWarnings, w);
	QVERIFY(!w[0].toObject()["text"].toString().isEmpty());
}

pki_x509 *test_service_profile_store::ca(const QString &job)
{
	IssuanceSpec s;
	s.name = "Store CA " + job;
	x509name n;
	n.addEntryByNid(NID_organizationName, "BxC Security");
	n.addEntryByNid(NID_commonName, s.name);
	s.subject = n;
	s.key = Database.model<db_key>()->newKey(keyjob(job), s.name);
	s.notBefore = a1time(QDateTime::currentDateTimeUtc().addDays(-1));
	s.notAfter = a1time(QDateTime::currentDateTimeUtc().addDays(1000));
	s.hashAlgo = digest(NID_sha256);
	s.extensions.basicCA = ExtensionSpec::bc_ca;
	s.extensions.basicCritical = true;
	s.extensions.subjectKeyId = true;
	s.extensions.keyUsage << "keyCertSign" << "cRLSign";
	s.extensions.keyUsageCritical = true;
	return Database.model<db_x509>()->newCert(ctx, s);
}

pki_x509req *test_service_profile_store::csr(const QString &subject,
			const QString &san)
{
#ifndef OPENSSL_PROGRAM
	Q_UNUSED(subject); Q_UNUSED(san);
	return nullptr;
#else
	static int n = 0;
	QString out = dir.filePath(QString("store-%1.csr").arg(++n));
	QStringList args { "req", "-new", "-newkey", "ec", "-pkeyopt",
		"ec_paramgen_curve:P-256", "-nodes", "-keyout", out + ".key",
		"-out", out, "-subj", subject };
	if (!san.isEmpty())
		args << "-addext" << "subjectAltName=" + san;
	QProcess proc;
	proc.start(OPENSSL_PROGRAM, args);
	if (!proc.waitForFinished(30000) || proc.exitCode() != 0)
		return nullptr;
	pki_x509req *req = new pki_x509req(subject);
	req->fload(out);
	return dynamic_cast<pki_x509req *>(
			Database.model<db_x509req>()->insert(req));
#endif
}

void test_service_profile_store::importAndVersions()
{
	int before = AuditLog::entries().size();
	QStringList profiles = files("profiles") + files("profiles/generic");
	QCOMPARE(profiles.size(), 14);
	for (const QString &f : profiles)
		QCOMPARE(ProfileStore::importFile(ctx, "profile", f).version, 1);
	for (const QString &f : files("policies"))
		QCOMPARE(ProfileStore::importFile(ctx, "policy", f).version, 1);

	QList<ProfileStore::Document> list = ProfileStore::list("profile");
	QCOMPARE(list.size(), 14);
	QCOMPARE(ProfileStore::list("policy").size(), 3);
	ProfileStore::Document web = ProfileStore::show("profile", "tls-server-web");
	QCOMPARE(web.version, 1);
	QCOMPARE(Profile::fromJson(web.document).id, QString("tls-server-web"));
	QVERIFY(!web.created.isEmpty());

	/* an update is the next version, the old one stays readable */
	QJsonObject changed = web.document;
	changed["description"] = "Web servers, second version";
	QCOMPARE(ProfileStore::update(ctx, "profile", changed).version, 2);
	QCOMPARE(ProfileStore::show("profile", "tls-server-web").version, 2);
	QCOMPARE(ProfileStore::show("profile", "tls-server-web", 1)
		.document["description"], web.document["description"]);
	QCOMPARE(ProfileStore::list("profile").size(), 14);
	QCOMPARE(code([&]() { ProfileStore::create(ctx, "profile", changed); }),
		QString("document_exists"));
	QJsonObject unknown = changed;
	unknown["id"] = "unknown-profile";
	QCOMPARE(code([&]() { ProfileStore::update(ctx, "profile", unknown); }),
		QString("document_not_found"));

	/* one entry per change, the chain verifies */
	QList<AuditEntry> e = AuditLog::entries().mid(before);
	QStringList actions;
	for (const AuditEntry &a : e)
		actions << a.action + ":" + a.result;
	QCOMPARE(actions.count("profile.import:success"), 14);
	QCOMPARE(actions.count("policy.import:success"), 3);
	QCOMPARE(actions.count("profile.update:success"), 1);
	QCOMPARE(actions.count("profile.create:failure"), 1);
	QCOMPARE(actions.count("profile.update:failure"), 1);
	AuditEntry update = e[e.size() - 3];
	QCOMPARE(update.objectId, QString("tls-server-web"));
	QCOMPARE(update.params.value("version").toInt(), 2);
	QCOMPARE(update.actor, QString("os:service-test"));
	QVERIFY(AuditLog::verify().ok());
}

/* BTD-347: a policy an earlier build stored with a mistake. It decides
 * nothing: assignment and issuance are refused naming policy and member,
 * the audit log has no pass. It can be read, taken away and replaced. */
void test_service_profile_store::faultyStoredPolicy()
{
	ProfileStore::importFile(ctx, "policy",
		SERVICE_TEST_DATA "/policies/ot-lab-names.json");
	QJsonObject good = ProfileStore::show("policy", "ot-lab-names").document;
	pki_x509 *c = ca("EC:prime256v1");
	pki_x509 *other = ca("EC:prime256v1");
	ProfileStore::assign(ctx, c, "policy", "ot-lab-names");
	QJsonObject bad = good;
	bad.remove("names");
	bad["name"] = good["names"];
	bad["content"] = QJsonObject{ { "require_extensions", true } };
	XSqlQuery q;
	SQL_PREPARE(q, "UPDATE policies SET document=?");
	q.bindValue(0, QString::fromUtf8(QJsonDocument(bad).toJson()));
	QVERIFY(q.exec());

	pki_x509req *req = csr("/CN=evil", "DNS:evil.com");
	QVERIFY(req);
	IssuanceSpec spec;
	spec.name = "evil";
	spec.extensions.sanMerge = ExtensionSpec::merge_request;
	spec.subject = req->getSubject();
	spec.request = req;
	spec.signer = c;
	spec.notBefore = a1time();
	spec.notAfter = a1time(QDateTime::currentDateTimeUtc().addDays(30));
	spec.hashAlgo = digest(NID_sha256);
	auto refused = [&](std::function<void()> f) {
		try {
			f();
		} catch (serviceError &err) {
			return err.code == "invalid_policy" &&
				err.details["rule"].toString() == "name" &&
				err.getString().contains("ot-lab-names");
		}
		return false;
	};
	int before = AuditLog::entries().size();
	auto issue = [&]() { Database.model<db_x509>()->newCert(ctx, spec); };
	QVERIFY(refused(issue));
	QList<AuditEntry> e = AuditLog::entries().mid(before);
	QCOMPARE(e.size(), 1);
	QCOMPARE(e.last().result, QString("failure"));
	QCOMPARE(e.last().errorCode, QString("invalid_policy"));
	QVERIFY(!e.last().params.contains("policy_result"));
	QCOMPARE(e.last().params["policies"].toString(),
		QString("ot-lab-names"));
	QVERIFY(refused([&]() {
		ProfileStore::assign(ctx, other, "policy", "ot-lab-names"); }));
	ProfileStore::importFile(ctx, "profile",
		SERVICE_TEST_DATA "/profiles/generic/xca-tls-client.json");
	QVERIFY(refused([&]() { ProfileStore::assignToProfile(ctx,
		"xca-tls-client", "ot-lab-names"); }));

	QCOMPARE(ProfileStore::show("policy", "ot-lab-names").document, bad);
	QCOMPARE(ProfileStore::list("policy").size(), 1);
	/* retired it applies to nothing, as any retired policy */
	ProfileStore::retire(ctx, "policy", "ot-lab-names");
	QCOMPARE(code(issue), QString());
	e = AuditLog::entries();
	QCOMPARE(e.last().result, QString("success"));
	QVERIFY(!e.last().params.contains("policies"));
	QVERIFY(!e.last().params.contains("policy_result"));
	ProfileStore::unassign(ctx, c, "policy", "ot-lab-names");
	QCOMPARE(ProfileStore::update(ctx, "policy", good).version, 2);
	ProfileStore::assign(ctx, c, "policy", "ot-lab-names");
	QCOMPARE(code(issue), QString("policy_name_not_allowed"));
}

/* BTD-374: the same for a profile. The misspelled path_len was ignored, the
 * profile made a CA without a path length. */
void test_service_profile_store::faultyStoredProfile()
{
	const QString name("xca-sub-ca");
	ProfileStore::importFile(ctx, "profile",
		SERVICE_TEST_DATA "/profiles/generic/xca-sub-ca.json");
	QJsonObject good = ProfileStore::show("profile", name).document;
	pki_x509 *c = ca("EC:prime256v1");
	pki_x509 *other = ca("EC:prime256v1");
	ProfileStore::assign(ctx, c, "profile", name);
	pki_x509req *req = csr("/CN=Sub CA", "");
	QVERIFY(req);
	QJsonObject bad = good;
	QJsonObject bc = bad["basic_constraints"].toObject();
	bc["pathlen"] = bc.take("path_len");
	bad["basic_constraints"] = bc;
	XSqlQuery q;
	SQL_PREPARE(q, "UPDATE profiles SET document=?");
	q.bindValue(0, QString::fromUtf8(QJsonDocument(bad).toJson()));
	QVERIFY(q.exec());

	auto refused = [&](std::function<void()> f) {
		try {
			f();
		} catch (serviceError &err) {
			return err.code == "invalid_profile" &&
				err.details["rule"].toString() ==
					"basic_constraints.pathlen" &&
				err.getString().contains("'" + name + "'");
		}
		return false;
	};
	auto issue = [&]() {
		ProfileStore::issue(ctx, c, name, req, nullptr, Registration());
	};
	int before = AuditLog::entries().size();
	int certs = Store.getAll<pki_x509>().size();
	QVERIFY(refused([&]() { ProfileStore::specFor(c, name, req, nullptr,
				Registration()); }));
	QCOMPARE(AuditLog::entries().size(), before);
	QVERIFY(refused(issue));
	QCOMPARE(Store.getAll<pki_x509>().size(), certs);
	QList<AuditEntry> e = AuditLog::entries().mid(before);
	QCOMPARE(e.size(), 1);
	QCOMPARE(e.last().action, QString("certificate.issue"));
	QCOMPARE(e.last().result, QString("failure"));
	QCOMPARE(e.last().errorCode, QString("invalid_profile"));
	QCOMPARE(e.last().params["profile"].toString(), name);
	QVERIFY(refused([&]() {
		ProfileStore::assign(ctx, other, "profile", name); }));
	QCOMPARE(ProfileStore::show("profile", name).document, bad);
	QCOMPARE(ProfileStore::list("profile").size(), 1);
	QCOMPARE(ProfileStore::csrProfiles(c), QStringList{ name });
	/* taken away and replaced */
	ProfileStore::unassign(ctx, c, "profile", name);
	QCOMPARE(code([&]() { ProfileStore::update(ctx, "profile", bad); }),
		QString("invalid_profile"));
	QCOMPARE(ProfileStore::update(ctx, "profile", good).version, 2);
	ProfileStore::assign(ctx, c, "profile", name);
	QCOMPARE(code(issue), QString());
}

/* A certificate issued under a profile version with a mistake: not renewed
 * while the newest version has one, renewed with a warning afterwards */
void test_service_profile_store::faultyProfileRenewal_data()
{
	QTest::addColumn<QString>("name");
	QTest::addColumn<bool>("isCa");
	QTest::newRow("end entity") << "xca-tls-client" << false;
	QTest::newRow("CA") << "xca-sub-ca" << true;
}

void test_service_profile_store::faultyProfileRenewal()
{
#ifndef OPENSSL_PROGRAM
	QSKIP("openssl program not found");
#else
	QFETCH(QString, name);
	QFETCH(bool, isCa);
	const QString member("basic_constraints.pathlen");
	ProfileStore::importFile(ctx, "profile", QString(SERVICE_TEST_DATA
		"/profiles/generic/%1.json").arg(name));
	const QJsonObject good = ProfileStore::show("profile", name).document;
	pki_x509 *c = ca("EC:prime256v1");
	ProfileStore::assign(ctx, c, "profile", name);
	pki_x509req *req = csr("/CN=renewed", "");
	QVERIFY(req);
	pki_x509 *old = ProfileStore::issue(ctx, c, name, req, nullptr,
			Registration());
	QVERIFY(old);
	QCOMPARE(old->isCA(), isCa);

	auto damage = [&](int version, const QString &section,
			const QString &key, const QJsonValue &value) {
		QJsonObject bad = good;
		if (section.isEmpty()) {
			bad[key] = value;
		} else {
			QJsonObject s = bad[section].toObject();
			s[key] = value;
			bad[section] = s;
		}
		XSqlQuery q;
		SQL_PREPARE(q, "UPDATE profiles SET document=? "
				"WHERE name=? AND version=?");
		q.bindValue(0, QString::fromUtf8(QJsonDocument(bad).toJson()));
		q.bindValue(1, name);
		q.bindValue(2, version);
		return q.exec() && q.numRowsAffected() == 1;
	};
	RenewalSpec r;
	r.predecessor = old;
	r.notBefore = old->getNotBefore();
	r.notAfter = old->getNotAfter();
	r.hashAlgo = digest(NID_sha256);
	/* the renewed certificate, or nullptr and the error in err */
	serviceError err("", "");
	auto renew = [&]() -> pki_x509 * {
		try {
			return Database.model<db_x509>()->renew(ctx, { r })[0];
		} catch (serviceError &e) {
			err = e;
		}
		return nullptr;
	};
	/* refused with nothing written but the failure entry */
	auto refused = [&](const QString &rule) {
		int entries = AuditLog::entries().size();
		int certs = Store.getAll<pki_x509>().size();
		if (renew() || err.code != "invalid_profile" ||
		    err.details["rule"].toString() != rule)
			return false;
		QList<AuditEntry> e = AuditLog::entries().mid(entries);
		return Store.getAll<pki_x509>().size() == certs &&
			e.size() == 1 && e[0].action == "certificate.renew" &&
			e[0].result == "failure" &&
			e[0].errorCode == "invalid_profile";
	};
	/* renewed with the same key, recorded under version 1 again */
	auto renewed = [&](const QString &fault) {
		pki_x509 *n = renew();
		if (!n || n->isCA() != isCa || EVP_PKEY_eq(
				X509_get0_pubkey(n->getCert()),
				X509_get0_pubkey(old->getCert())) != 1)
			return false;
		AuditEntry e = AuditLog::entries().last();
		XSqlQuery q;
		SQL_PREPARE(q, "SELECT profile, version FROM issued_profiles "
				"WHERE item=?");
		q.bindValue(0, n->getSqlItemId());
		return q.exec() && q.next() && q.value(0) == name &&
			q.value(1).toInt() == 1 &&
			e.action == "certificate.renew" && e.result == "success" &&
			e.params["profile"].toString() == name &&
			e.params["profile_version"].toInt() == 1 &&
			e.params["warning"].toString() ==
				(fault.isEmpty() ? "" : "profile_version_faulty") &&
			e.params["profile_fault"].toString() == fault &&
			r.issuanceSpec().profileFault == fault;
	};
	QVERIFY(renewed(""));

	/* not corrected; assigned nowhere and retired as well */
	QVERIFY(damage(1, "basic_constraints", "pathlen", 0));
	QVERIFY(refused(member));
	QVERIFY(err.getString().contains("store a corrected version"));
	ProfileStore::unassign(ctx, c, "profile", name);
	QVERIFY(refused(member));
	ProfileStore::retire(ctx, "profile", name);
	QVERIFY(refused(member));

	/* corrected: the way out the message names works for that one too */
	QCOMPARE(ProfileStore::update(ctx, "profile", good).version, 2);
	QVERIFY(renewed(member));
	/* retired after that: the certificates of it are still renewed */
	ProfileStore::retire(ctx, "profile", name);
	QVERIFY(renewed(member));

	/* the newest version counts, also when the recorded one is right */
	QVERIFY(damage(2, "san", "keep_csr_order", "yes"));
	QVERIFY(refused("san.keep_csr_order"));
	QCOMPARE(ProfileStore::update(ctx, "profile", good).version, 3);
	QVERIFY(renewed(member));

	/* the chain rules follow the family of the recorded version */
	QCOMPARE(r.issuanceSpec().chainRules, IssuanceSpec().chainRules);
	QVERIFY(damage(1, "", "family", "opcua"));
	QCOMPARE(r.issuanceSpec().chainRules, IssuanceSpec::chain_opcua);
	QVERIFY(damage(1, "", "family", "opc"));
	QVERIFY(refused("family"));
	QVERIFY(err.getString().contains("issue a new certificate"));
#endif
}

/* A document that fails its checks is not stored */
void test_service_profile_store::invalidImport()
{
	QFile f(SERVICE_TEST_DATA "/profiles/opcua-server.json");
	QVERIFY(f.open(QIODevice::ReadOnly));
	QJsonObject doc = QJsonDocument::fromJson(f.readAll()).object();
	doc["eku_default"] = QJsonArray{ "clientAuth" };
	QCOMPARE(code([&]() { ProfileStore::create(ctx, "profile", doc); }),
		QString("invalid_profile"));
	QCOMPARE(ProfileStore::list("profile").size(), 0);
	QFile bad(dir.filePath("bad.json"));
	QVERIFY(bad.open(QIODevice::WriteOnly));
	bad.write("{ no json");
	bad.close();
	QCOMPARE(code([&]() { ProfileStore::importFile(ctx, "policy", bad.fileName()); }),
		QString("invalid_policy"));
	QCOMPARE(code([&]() { ProfileStore::list("template"); }),
		QString("invalid_kind"));
	QCOMPARE(AuditLog::entries().last().action, QString("policy.import"));
	QCOMPARE(AuditLog::entries().last().result, QString("failure"));
}

/* A version that issued a certificate is never deleted; an unused one is */
void test_service_profile_store::versionInUseIsKept()
{
	ProfileStore::importFile(ctx, "profile",
		SERVICE_TEST_DATA "/profiles/generic/xca-tls-client.json");
	pki_x509 *c = ca("EC:prime256v1");
	ProfileStore::assign(ctx, c, "profile", "xca-tls-client");
	pki_x509req *req = csr("/CN=client", "");
	QVERIFY(req);
	pki_x509 *cert = ProfileStore::issue(ctx, c, "xca-tls-client", req,
				nullptr, Registration());
	QVERIFY(cert);
	QCOMPARE(code([&]() { ProfileStore::remove(ctx, "profile", "xca-tls-client", 1); }),
		QString("profile_in_use"));
	ProfileStore::Document v2 = ProfileStore::update(ctx, "profile",
		ProfileStore::show("profile", "xca-tls-client").document);
	QCOMPARE(v2.version, 2);
	QCOMPARE(code([&]() { ProfileStore::remove(ctx, "profile", "xca-tls-client", 2); }),
		QString());
	QCOMPARE(ProfileStore::show("profile", "xca-tls-client").version, 1);
	QCOMPARE(AuditLog::entries().last().action, QString("profile.delete"));

	/* retired: listed, but it issues no more */
	ProfileStore::retire(ctx, "profile", "xca-tls-client");
	QVERIFY(ProfileStore::show("profile", "xca-tls-client").retired);
	pki_x509req *again = csr("/CN=client2", "");
	QCOMPARE(code([&]() { ProfileStore::issue(ctx, c, "xca-tls-client", again,
				nullptr, Registration()); }),
		QString("profile_not_assigned"));
}

/* BTD-201: the record of an issuance outlives the certificate. Deleting
 * the only certificate of a profile version left it deletable, because
 * the delete removed the issued_profiles row. */
void test_service_profile_store::deletedCertificateKeepsVersion()
{
	ProfileStore::importFile(ctx, "profile",
		SERVICE_TEST_DATA "/profiles/generic/xca-tls-client.json");
	pki_x509 *c = ca("EC:prime256v1");
	ProfileStore::assign(ctx, c, "profile", "xca-tls-client");
	pki_x509req *req = csr("/CN=deleted-client", "");
	QVERIFY(req);
	pki_x509 *cert = ProfileStore::issue(ctx, c, "xca-tls-client", req,
				nullptr, Registration());
	QVERIFY(cert);
	Database.model<db_x509>()->deleteItems(ctx, { cert });
	QCOMPARE(code([&]() { ProfileStore::remove(ctx, "profile",
				"xca-tls-client", 1); }),
		QString("profile_in_use"));
}

/* BTD-201: an issuance under policies but without a stored profile (the
 * policies of the CA only) is recorded with the policy names, so a used
 * policy cannot be deleted */
void test_service_profile_store::caOnlyPolicyIsRecorded()
{
	ProfileStore::importFile(ctx, "policy",
		SERVICE_TEST_DATA "/policies/strict-content.json");
	pki_x509 *c = ca("EC:prime256v1");
	IssuanceSpec s;
	s.name = "policy only";
	x509name n;
	n.addEntryByNid(NID_organizationName, "BxC Security");
	n.addEntryByNid(NID_commonName, "policy only");
	s.subject = n;
	s.key = Database.model<db_key>()->newKey(keyjob("EC:prime256v1"),
						s.name);
	s.signer = c;
	s.notBefore = a1time(QDateTime::currentDateTimeUtc().addDays(-1));
	s.notAfter = a1time(QDateTime::currentDateTimeUtc().addDays(30));
	s.hashAlgo = digest(NID_sha256);
	s.extensions.basicCA = ExtensionSpec::bc_not_ca;
	s.extensions.subjectKeyId = true;
	s.extensions.keyUsage << "digitalSignature";
	/* assigned to the CA, not named by the spec */
	ProfileStore::assign(ctx, c, "policy", "strict-content");
	pki_x509 *cert = Database.model<db_x509>()->newCert(ctx, s);
	QVERIFY(cert);
	QCOMPARE(code([&]() { ProfileStore::remove(ctx, "policy",
				"strict-content", 1); }),
		QString("profile_in_use"));

	/* the record has no profile; a renewal does not look one up */
	RenewalSpec r;
	r.predecessor = cert;
	r.notBefore = a1time(QDateTime::currentDateTimeUtc());
	r.validity = IsoDuration::parse("P1Y");
	r.hashAlgo = digest(NID_sha256);
	QCOMPARE(code([&]() { Database.model<db_x509>()->renew(ctx, { r }); }),
		QString());
}

/* BTD-201: an update of an assigned profile is checked against the key
 * of every CA it is assigned to, like the assignment (OpenXPKI #960); an
 * RSA-PSS-only version on an EC CA is refused, naming the CA */
void test_service_profile_store::updateChecksAssignedCas()
{
	ProfileStore::importFile(ctx, "profile",
		SERVICE_TEST_DATA "/profiles/generic/xca-tls-client.json");
	pki_x509 *ec = ca("EC:prime256v1");
	ProfileStore::assign(ctx, ec, "profile", "xca-tls-client");
	QJsonObject pss = ProfileStore::show("profile", "xca-tls-client").document;
	pss["key_types"] = QJsonArray{ "rsa-2048" };
	pss["signature"] = QJsonObject{ { "rsa", QJsonObject{
		{ "padding", "pss" }, { "hashes", QJsonArray{ "sha256" } } } } };
	QString message;
	try {
		ProfileStore::update(ctx, "profile", pss);
	} catch (serviceError &err) {
		message = err.code + ": " + err.getString();
	}
	QVERIFY2(message.startsWith("profile_signature_mismatch"),
		CCHAR(message));
	QVERIFY2(message.contains(ec->getIntName()), CCHAR(message));
	QCOMPARE(ProfileStore::show("profile", "xca-tls-client").version, 1);
	/* a fitting update still works */
	QCOMPARE(ProfileStore::update(ctx, "profile",
		ProfileStore::show("profile", "xca-tls-client").document).version, 2);
}

/* OpenXPKI #960: a profile whose signature does not fit the CA key is
 * refused when it is assigned, not when it issues */
void test_service_profile_store::assignmentChecksSignature()
{
	QFile f(SERVICE_TEST_DATA "/profiles/generic/xca-tls-client.json");
	QVERIFY(f.open(QIODevice::ReadOnly));
	QJsonObject pss = QJsonDocument::fromJson(f.readAll()).object();
	pss["id"] = "rsa-pss-client";
	pss["key_types"] = QJsonArray{ "rsa-2048", "rsa-3072" };
	QJsonObject ku = pss["ku_by_key_type"].toObject();
	ku.remove("ec");
	pss["ku_by_key_type"] = ku;
	pss["signature"] = QJsonObject{ { "rsa", QJsonObject{
		{ "padding", "pss" }, { "hashes", QJsonArray{ "sha256" } } } } };
	ProfileStore::create(ctx, "profile", pss);
	ProfileStore::importFile(ctx, "profile",
		SERVICE_TEST_DATA "/profiles/tls-server-web.json");

	pki_x509 *ec = ca("EC:prime256v1");
	int before = AuditLog::entries().size();
	QCOMPARE(code([&]() { ProfileStore::assign(ctx, ec, "profile", "rsa-pss-client"); }),
		QString("profile_signature_mismatch"));
	QCOMPARE(AuditLog::entries().size(), before + 1);
	QCOMPARE(AuditLog::entries().last().result, QString("failure"));
	QVERIFY(ProfileStore::assigned(ec, "profile").isEmpty());

	pki_x509 *rsa = ca("RSA:2048");
	QCOMPARE(code([&]() { ProfileStore::assign(ctx, rsa, "profile", "rsa-pss-client"); }),
		QString());
	QCOMPARE(code([&]() { ProfileStore::assign(ctx, ec, "profile", "tls-server-web"); }),
		QString());
	QCOMPARE(code([&]() { ProfileStore::assign(ctx, ec, "profile", "tls-server-web"); }),
		QString("already_assigned"));
	QCOMPARE(ProfileStore::assigned(ec, "profile"), QStringList{ "tls-server-web" });

	/* only an assigned profile issues; the profile is chosen by name */
	pki_x509req *req = csr("/CN=plc10", "DNS:plc10");
	QCOMPARE(code([&]() { ProfileStore::issue(ctx, rsa, "tls-server-web", req,
				nullptr, Registration()); }),
		QString("profile_not_assigned"));
	QCOMPARE(AuditLog::entries().last().errorCode, QString("profile_not_assigned"));
	ProfileStore::unassign(ctx, ec, "profile", "tls-server-web");
	QVERIFY(ProfileStore::assigned(ec, "profile").isEmpty());
}

/* A retired profile or policy is refused when it is assigned, to a CA or
 * to a profile: it would never take effect, issue() refuses a retired
 * profile and policyNamesFor() leaves a retired policy out (BTD-232) */
void test_service_profile_store::retiredIsNotAssigned()
{
	ProfileStore::importFile(ctx, "profile",
		SERVICE_TEST_DATA "/profiles/tls-server-web.json");
	ProfileStore::importFile(ctx, "policy",
		SERVICE_TEST_DATA "/policies/ot-lab-names.json");
	ProfileStore::retire(ctx, "profile", "tls-server-web");
	ProfileStore::retire(ctx, "policy", "ot-lab-names");
	pki_x509 *c = ca("EC:prime256v1");

	int before = AuditLog::entries().size();
	QCOMPARE(code([&]() { ProfileStore::assign(ctx, c, "profile", "tls-server-web"); }),
		QString("document_retired"));
	QCOMPARE(AuditLog::entries().size(), before + 1);
	QCOMPARE(AuditLog::entries().last().action, QString("profile.assign"));
	QCOMPARE(AuditLog::entries().last().result, QString("failure"));
	QCOMPARE(AuditLog::entries().last().errorCode, QString("document_retired"));
	QVERIFY(ProfileStore::assigned(c, "profile").isEmpty());

	QCOMPARE(code([&]() { ProfileStore::assign(ctx, c, "policy", "ot-lab-names"); }),
		QString("document_retired"));
	QCOMPARE(AuditLog::entries().last().errorCode, QString("document_retired"));
	QVERIFY(ProfileStore::assigned(c, "policy").isEmpty());

	ProfileStore::importFile(ctx, "profile",
		SERVICE_TEST_DATA "/profiles/generic/xca-tls-client.json");
	QCOMPARE(code([&]() { ProfileStore::assignToProfile(ctx, "xca-tls-client",
				"ot-lab-names"); }),
		QString("document_retired"));

	/* a new version is not retired: it is assigned again */
	ProfileStore::update(ctx, "profile",
		ProfileStore::show("profile", "tls-server-web").document);
	QCOMPARE(code([&]() { ProfileStore::assign(ctx, c, "profile", "tls-server-web"); }),
		QString());
}

/* The audit entry of the certificate names profile, version, policies and
 * the result; a name outside the policy is refused before signing */
void test_service_profile_store::issuedUnderProfileAndPolicy()
{
	ProfileStore::importFile(ctx, "profile",
		SERVICE_TEST_DATA "/profiles/tls-server-web.json");
	ProfileStore::importFile(ctx, "policy",
		SERVICE_TEST_DATA "/policies/ot-lab-names.json");
	ProfileStore::importFile(ctx, "policy",
		SERVICE_TEST_DATA "/policies/strict-content.json");
	pki_x509 *c = ca("EC:prime256v1");
	ProfileStore::assign(ctx, c, "profile", "tls-server-web");
	ProfileStore::assign(ctx, c, "policy", "ot-lab-names");
	ProfileStore::assignToProfile(ctx, "tls-server-web", "strict-content");

	pki_x509req *req = csr("/O=BxC Security/CN=plc10", "DNS:plc10");
	QVERIFY(req);
	pki_x509 *cert = ProfileStore::issue(ctx, c, "tls-server-web", req,
				nullptr, Registration());
	QVERIFY(cert);
	AuditEntry e = AuditLog::entries().last();
	QCOMPARE(e.action, QString("certificate.issue"));
	QCOMPARE(e.params.value("profile").toString(), QString("tls-server-web"));
	QCOMPARE(e.params.value("profile_version").toInt(), 1);
	QCOMPARE(e.params.value("policies").toString(),
		QString("ot-lab-names,strict-content"));
	QCOMPARE(e.params.value("policy_result").toString(), QString("pass"));
	QSqlQuery q;
	QVERIFY(q.exec(QString("SELECT profile, version, policy_names FROM "
		"issued_profiles WHERE item=%1").arg(cert->getSqlItemId().toLongLong())));
	QVERIFY(q.next());
	QCOMPARE(q.value(0).toString() + "|" + q.value(1).toString() + "|" +
		q.value(2).toString(),
		QString("tls-server-web|1|ot-lab-names,strict-content"));

	int stored = Store.getAll<pki_x509>().size();
	pki_x509req *outside = csr("/O=BxC Security/CN=www", "DNS:www.example.com");
	QCOMPARE(code([&]() { ProfileStore::issue(ctx, c, "tls-server-web", outside,
				nullptr, Registration()); }),
		QString("policy_name_not_allowed"));
	QCOMPARE(Store.getAll<pki_x509>().size(), stored);
	QCOMPARE(AuditLog::entries().last().params.value("policies").toString(),
		QString("ot-lab-names,strict-content"));

	/* a policy that issued is kept as well */
	QCOMPARE(code([&]() { ProfileStore::remove(ctx, "policy", "ot-lab-names", 1); }),
		QString("profile_in_use"));
	QVERIFY(AuditLog::verify().ok());
}

XCA_SERVICE_TEST_MAIN(test_service_profile_store)
#include "test_service_profile_store.moc"
