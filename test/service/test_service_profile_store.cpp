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
#include <QSqlQuery>
#include <QTemporaryDir>

#include "lib/audit.h"
#include "lib/database_model.h"
#include "lib/db_key.h"
#include "lib/db_x509.h"
#include "lib/db_x509req.h"
#include "lib/exception.h"
#include "lib/issuance.h"
#include "lib/pki_x509.h"
#include "lib/pki_x509req.h"
#include "lib/policy.h"
#include "lib/profile.h"
#include "lib/profile_store.h"

#include "ServiceTestCase.h"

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
	void versionInUseIsKept();
	void assignmentChecksSignature();
	void retiredIsNotAssigned();
	void issuedUnderProfileAndPolicy();
	void deletedCertificateKeepsVersion();
	void caOnlyPolicyIsRecorded();
	void updateChecksAssignedCas();
};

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
