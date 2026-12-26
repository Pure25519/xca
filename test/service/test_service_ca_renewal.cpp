/* vi: set sw=4 ts=4:
 *
 * What a renewal must not lose or accept (BTD-344): only a certificate
 * whose signature verifies with the issuer's key is renewed, the
 * policies and profiles assigned to a CA hold for every generation of
 * the issuer (same name and key), and the authority key identifier of a
 * renewed certificate names the certificate that signs now.
 */

#include <QFile>
#include <QJsonDocument>
#include <QTemporaryDir>

#include <QJsonArray>

#include <functional>
#include <memory>

#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include "lib/audit.h"
#include "lib/database_model.h"
#include "lib/db_key.h"
#include "lib/db_x509.h"
#include "lib/exception.h"
#include "lib/importexport.h"
#include "lib/issuance.h"
#include "lib/issuer_state.h"
#include "lib/pki_evp.h"
#include "lib/pki_x509.h"
#include "lib/profile_store.h"

#include "ServiceTestCase.h"

using X509Ptr = std::unique_ptr<X509, decltype(&X509_free)>;
using PKeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

class test_service_ca_renewal : public ServiceTestCase
{
	Q_OBJECT

	ServiceContext ctx{ ServiceContext::cli, "os:service-test" };
	QTemporaryDir dir{};
	int files{};

	static db_x509 *certs()
	{
		return Database.model<db_x509>();
	}
	static pki_key *newKey(const QString &name,
			const QString &job = "EC:prime256v1")
	{
		return Database.model<db_key>()->newKey(keyjob(job), name);
	}
	static IssuanceSpec caSpec(const QString &cn,
			pki_x509 *signer = nullptr,
			const QString &job = "EC:prime256v1");
	static IssuanceSpec leafSpec(const QString &cn, pki_x509 *ca,
			const QString &dns);
	pki_x509 *issue(const IssuanceSpec &spec);
	QString issueCode(const IssuanceSpec &spec);
	QString renewCode(pki_x509 *old, pki_x509 **renewed = nullptr,
			pki_key *key = nullptr,
			const QString &validity = "P1Y");
	pki_x509 *import(X509 *x);
	static X509Ptr forged(pki_x509 *ca, const QString &cn,
			const QString &type);
	pki_x509 *externalRenewal(pki_x509 *ca, pki_x509 *root);
	/* template re-issued by signer's key: a new serial, changed by
	 * edit, and imported */
	pki_x509 *reissued(pki_x509 *template_, pki_x509 *signer,
			const std::function<void(X509 *)> &edit = nullptr);
	void policy(pki_x509 *ca, const QString &json);
	static QByteArray akiSerial(pki_x509 *c);
	static QString verifyChain(pki_x509 *c, pki_x509 *anchor);

  private slots:
	void unverifiableSignature_data();
	void unverifiableSignature();
	void renewedCaKeepsPolicies();
	void rekeyedCaKeepsAssignments();
	void importedGenerationKeepsAssignments();
	void deletionSeesGenerationsOfOthers();
	void uniquenessCountsAllGenerations();
	void rootAkiOfIssuerSerialForm();
	void rekeyedRootAkiOfIssuerSerialForm();
	void subCaAkiFollowsIssuer();
	void replacedIssuerIsStillFound();
	void otherKeyIdentifierOfTheNewGeneration();
	void generationNotYetValidDoesNotSign();
	void brokenRenewedRootIsSelfSigned();
	void uniquenessAfterReplace();
	void profileThatCannotFitIsNotInherited();
	void rekeyRootWithoutUsableSki_data();
	void rekeyRootWithoutUsableSki();
	void movedAssignmentsAreAudited();
	void damagedGenerationDoesNotBypass();
};

static const char labOnly[] = "{\"schema\":\"urn:bxc-pki:schema:policy:v1\","
	"\"id\":\"labonly\",\"description\":\"test\",\"names\":{\"dns\":{\"allow\":"
	"[{\"type\":\"subtree\",\"value\":\"lab.example\"}]}}}";

static QByteArray integer(const ASN1_INTEGER *i)
{
	if (!i)
		return QByteArray();
	return QByteArray((const char *)ASN1_STRING_get0_data(i),
			ASN1_STRING_get_length(i));
}

IssuanceSpec test_service_ca_renewal::caSpec(const QString &cn,
			pki_x509 *signer, const QString &job)
{
	IssuanceSpec spec;
	spec.name = cn;
	spec.subject.addEntryByNid(NID_commonName, cn);
	spec.key = newKey(cn + " key", job);
	spec.signer = signer;
	spec.notBefore = a1time(QDateTime::currentDateTimeUtc().addDays(-1));
	spec.notAfter = a1time(QDateTime::currentDateTimeUtc()
				.addYears(signer ? 5 : 10));
	spec.hashAlgo = digest(NID_sha256);
	spec.extensions.basicCA = ExtensionSpec::bc_ca;
	spec.extensions.basicCritical = true;
	spec.extensions.subjectKeyId = true;
	spec.extensions.authorityKeyId = true;
	spec.extensions.keyUsage << "keyCertSign" << "cRLSign";
	spec.extensions.keyUsageCritical = true;
	return spec;
}

IssuanceSpec test_service_ca_renewal::leafSpec(const QString &cn,
			pki_x509 *ca, const QString &dns)
{
	IssuanceSpec spec;
	spec.name = cn;
	spec.subject.addEntryByNid(NID_commonName, cn);
	spec.key = newKey(cn + " key");
	spec.signer = ca;
	/* not before a CA that was renewed just now */
	spec.notBefore = a1time(QDateTime::currentDateTimeUtc());
	spec.notAfter = a1time(QDateTime::currentDateTimeUtc().addDays(90));
	spec.hashAlgo = digest(NID_sha256);
	spec.extensions.basicCA = ExtensionSpec::bc_not_ca;
	spec.extensions.subjectKeyId = true;
	spec.extensions.authorityKeyId = true;
	spec.extensions.subjectAltName = "DNS:" + dns;
	return spec;
}

pki_x509 *test_service_ca_renewal::issue(const IssuanceSpec &spec)
{
	try {
		return certs()->newCert(ctx, spec);
	} catch (errorEx &err) {
		qWarning() << "newCert failed:" << err.getString();
		return nullptr;
	}
}

QString test_service_ca_renewal::issueCode(const IssuanceSpec &spec)
{
	try {
		certs()->newCert(ctx, spec);
		return "<issued>";
	} catch (serviceError &err) {
		return err.code;
	}
}

QString test_service_ca_renewal::renewCode(pki_x509 *old, pki_x509 **renewed,
			pki_key *key, const QString &validity)
{
	RenewalSpec r;
	r.predecessor = old;
	r.newKey = key;
	r.notBefore = a1time(QDateTime::currentDateTimeUtc());
	r.validity = IsoDuration::parse(validity);
	r.hashAlgo = digest(NID_sha256);
	try {
		pki_x509 *nu = certs()->renew(ctx, { r })[0];
		if (renewed)
			*renewed = nu;
		return "<renewed>";
	} catch (serviceError &err) {
		return err.code;
	}
}

/* x as PEM file through the import: the object of the store */
pki_x509 *test_service_ca_renewal::import(X509 *x)
{
	QString file = dir.filePath(QString("import-%1.pem").arg(++files));
	BIO *bio = BIO_new_file(QFile::encodeName(file).constData(), "w");
	bool written = bio && PEM_write_bio_X509(bio, x);
	BIO_free(bio);
	if (!written)
		return nullptr;
	ImportSpec spec;
	spec.files << file;
	try {
		Database.importItems(ctx, spec);
	} catch (errorEx &err) {
		qWarning() << "import failed:" << err.getString();
		return nullptr;
	}
	for (pki_x509 *c : Store.getAll<pki_x509>()) {
		if (X509_cmp(c->getCert(), x) == 0)
			return c;
	}
	return nullptr;
}

/* A sub CA for a foreign key in the name of ca: names and key identifier
 * as ca would write them, signed with the attacker's own key */
X509Ptr test_service_ca_renewal::forged(pki_x509 *ca, const QString &cn,
			const QString &type)
{
	PKeyPtr key(type == "RSA" ? EVP_RSA_gen(2048) : EVP_EC_gen("P-256"),
			EVP_PKEY_free);
	X509Ptr x(X509_new(), X509_free);
	X509_set_version(x.get(), 2);
	ASN1_INTEGER_set(X509_get_serialNumber(x.get()), 0x4711);
	X509_set_issuer_name(x.get(), X509_get_subject_name(ca->getCert()));
	X509_NAME *name = X509_NAME_new();
	QByteArray utf8 = cn.toUtf8();
	X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_UTF8,
		(const unsigned char *)utf8.constData(), -1, -1, 0);
	X509_set_subject_name(x.get(), name);
	X509_NAME_free(name);
	X509_gmtime_adj(X509_getm_notBefore(x.get()), -3600);
	X509_gmtime_adj(X509_getm_notAfter(x.get()), 365 * 24 * 3600);
	X509_set_pubkey(x.get(), key.get());
	X509V3_CTX v3;
	X509V3_set_ctx_nodb(&v3);
	X509V3_set_ctx(&v3, ca->getCert(), x.get(), nullptr, nullptr, 0);
	const QList<QPair<const char *, const char *>> extensions {
		{ "basicConstraints", "critical,CA:TRUE" },
		{ "keyUsage", "critical,keyCertSign,cRLSign" },
		{ "subjectKeyIdentifier", "hash" },
		{ "authorityKeyIdentifier", "keyid" },
	};
	for (const auto &e : extensions) {
		X509_EXTENSION *ext = X509V3_EXT_conf(nullptr, &v3,
				e.first, e.second);
		X509_add_ext(x.get(), ext, -1);
		X509_EXTENSION_free(ext);
	}
	X509_sign(x.get(), key.get(), EVP_sha256());
	return x;
}

/* ca renewed outside the database: same name and key, a new serial,
 * signed by root's key, ending later, and imported */
pki_x509 *test_service_ca_renewal::externalRenewal(pki_x509 *ca,
			pki_x509 *root)
{
	X509Ptr x(X509_dup(ca->getCert()), X509_free);
	ASN1_INTEGER_set(X509_get_serialNumber(x.get()), 0x1000 + ++files);
	X509_gmtime_adj(X509_getm_notAfter(x.get()), 8L * 365 * 24 * 3600);
	pki_evp *key = dynamic_cast<pki_evp *>(root->getRefKey());
	PKeyPtr priv(key ? key->decryptKey() : nullptr, EVP_PKEY_free);
	if (!priv || !X509_sign(x.get(), priv.get(), EVP_sha256()))
		return nullptr;
	return import(x.get());
}

pki_x509 *test_service_ca_renewal::reissued(pki_x509 *template_,
		pki_x509 *signer, const std::function<void(X509 *)> &edit)
{
	X509Ptr x(X509_dup(template_->getCert()), X509_free);
	ASN1_INTEGER_set(X509_get_serialNumber(x.get()), 0x2000 + ++files);
	if (edit)
		edit(x.get());
	pki_evp *key = dynamic_cast<pki_evp *>(signer->getRefKey());
	PKeyPtr priv(key ? key->decryptKey() : nullptr, EVP_PKEY_free);
	if (!priv || !X509_sign(x.get(), priv.get(), EVP_sha256()))
		return nullptr;
	return import(x.get());
}

void test_service_ca_renewal::policy(pki_x509 *ca, const QString &json)
{
	QJsonObject doc = QJsonDocument::fromJson(json.toUtf8()).object();
	ProfileStore::create(ctx, "policy", doc);
	ProfileStore::assign(ctx, ca, "policy", doc["id"].toString());
}

QByteArray test_service_ca_renewal::akiSerial(pki_x509 *c)
{
	return integer(X509_get0_authority_serial(c->getCert()));
}

/* "ok" if c verifies with anchor as the only trust anchor */
QString test_service_ca_renewal::verifyChain(pki_x509 *c, pki_x509 *anchor)
{
	X509_STORE *store = X509_STORE_new();
	X509_STORE_add_cert(store, anchor->getCert());
	X509_STORE_CTX *sctx = X509_STORE_CTX_new();
	X509_STORE_CTX_init(sctx, store, c->getCert(), nullptr);
	QString result = X509_verify_cert(sctx) == 1 ? QString("ok") :
		QString(X509_verify_cert_error_string(
				X509_STORE_CTX_get_error(sctx)));
	X509_STORE_CTX_free(sctx);
	X509_STORE_free(store);
	ERR_clear_error();
	return result;
}

void test_service_ca_renewal::unverifiableSignature_data()
{
	QTest::addColumn<QString>("type");
	/* X509_verify() returns -1: the ECDSA signature is no DER */
	QTest::newRow("unparsable ECDSA signature") << "EC";
	/* -1 too: the build has no MD2 */
	QTest::newRow("algorithm the build does not know") << "RSA";
	/* an OID OpenSSL cannot match to any issuer */
	QTest::newRow("unknown signature OID") << "OID";
}

/* AC 1: shown under the issuer it names, but never renewed */
void test_service_ca_renewal::unverifiableSignature()
{
	QFETCH(QString, type);
	pki_x509 *ca = issue(caSpec("Target CA", nullptr,
			type == "EC" ? "EC:prime256v1" : "RSA:2048"));
	QVERIFY(ca);
	X509Ptr x = forged(ca, "Evil Sub CA", type);
	if (type == "EC") {
		const ASN1_BIT_STRING *sig = nullptr;
		X509_get0_signature(&sig, nullptr, x.get());
		const_cast<unsigned char *>(ASN1_STRING_get0_data(sig))[0] ^= 1;
	} else {
		const X509_ALGOR *outer = nullptr;
		X509_get0_signature(nullptr, &outer, x.get());
		ASN1_OBJECT *alg = type == "OID" ?
			OBJ_txt2obj("1.3.6.1.4.1.99999.1", 1) :
			OBJ_nid2obj(NID_md2WithRSAEncryption);
		for (const X509_ALGOR *a : { outer,
				X509_get0_tbs_sigalg(x.get()) })
			X509_ALGOR_set0(const_cast<X509_ALGOR *>(a),
				OBJ_dup(alg), V_ASN1_NULL, nullptr);
		ASN1_OBJECT_free(alg);
		QVERIFY(i2d_re_X509_tbs(x.get(), nullptr) > 0);
	}
	QCOMPARE(X509_verify(x.get(), X509_get0_pubkey(ca->getCert())), -1);
	ERR_clear_error();
	pki_x509 *evil = import(x.get());
	QVERIFY(evil);
	/* with an unknown OID the database does not even name an issuer */
	QCOMPARE(evil->getSigner(), type == "OID" ? nullptr : ca);
	QString code = type == "OID" ? "unknown_issuer" :
					"signature_not_verified";

	int before = Store.getAll<pki_x509>().size();
	QCOMPARE(renewCode(evil), code);
	/* a re-key copies its extensions, CA:TRUE included */
	QCOMPARE(renewCode(evil, nullptr, newKey("another")), code);
	QCOMPARE(Store.getAll<pki_x509>().size(), before);
	QCOMPARE(AuditLog::entries().last().errorCode, code);
}

/* AC 2: a renewal with the same key keeps the rules of the CA */
void test_service_ca_renewal::renewedCaKeepsPolicies()
{
	pki_x509 *ca = issue(caSpec("Policy Root"));
	QVERIFY(ca);
	policy(ca, labOnly);
	ProfileStore::importFile(ctx, "profile",
		SERVICE_TEST_DATA "/profiles/generic/xca-tls-client.json");
	ProfileStore::assign(ctx, ca, "profile", "xca-tls-client");
	QCOMPARE(issueCode(leafSpec("evil", ca, "plc.other.example")),
		QString("policy_name_not_allowed"));

	/* one that ends before the old one, too: the certificates stay
	 * with the old one then */
	for (const char *validity : { "P20Y", "P2Y" }) {
		pki_x509 *nu = nullptr;
		QCOMPARE(renewCode(ca, &nu, nullptr, validity),
			QString("<renewed>"));
		QCOMPARE(ProfileStore::assigned(nu, "policy"),
			QStringList{ "labonly" });
		QCOMPARE(ProfileStore::assigned(nu, "profile"),
			QStringList{ "xca-tls-client" });
		QCOMPARE(issueCode(leafSpec(QString("evil %1").arg(validity),
				nu, "plc.other.example")),
			QString("policy_name_not_allowed"));
	}
}

/* AC 2: a renewal with a new key copies the assignments */
void test_service_ca_renewal::rekeyedCaKeepsAssignments()
{
	pki_x509 *ca = issue(caSpec("Rekey Root"));
	QVERIFY(ca);
	policy(ca, labOnly);
	ProfileStore::importFile(ctx, "profile",
		SERVICE_TEST_DATA "/profiles/generic/xca-tls-client.json");
	ProfileStore::assign(ctx, ca, "profile", "xca-tls-client");
	int before = AuditLog::entries().size();

	pki_x509 *nu = nullptr;
	QCOMPARE(renewCode(ca, &nu, newKey("Rekey Root new")),
		QString("<renewed>"));
	QCOMPARE(ProfileStore::assigned(nu, "policy"),
		QStringList{ "labonly" });
	QCOMPARE(ProfileStore::assigned(nu, "profile"),
		QStringList{ "xca-tls-client" });
	QCOMPARE(ProfileStore::assigned(ca, "policy"),
		QStringList{ "labonly" });
	QCOMPARE(issueCode(leafSpec("evil", nu, "plc.other.example")),
		QString("policy_name_not_allowed"));

	QStringList actions;
	for (const AuditEntry &e : AuditLog::entries().mid(before))
		actions << e.action;
	QVERIFY(actions.contains("policy.assign"));
	QVERIFY(actions.contains("profile.assign"));
	QVERIFY(AuditLog::verify().ok());
}

/* AC 5 (GASSIGN-01) */
void test_service_ca_renewal::importedGenerationKeepsAssignments()
{
	pki_x509 *root = issue(caSpec("Offline Root"));
	QVERIFY(root);
	pki_x509 *sub = issue(caSpec("Issuing", root));
	QVERIFY(sub);
	pki_x509 *old = issue(leafSpec("old", sub, "old.other.example"));
	QVERIFY(old);
	policy(sub, labOnly);
	QCOMPARE(renewCode(old), QString("policy_name_not_allowed"));

	pki_x509 *next = externalRenewal(sub, root);
	QVERIFY(next);
	QCOMPARE(old->getSigner(), next);
	QCOMPARE(renewCode(old), QString("policy_name_not_allowed"));
	QCOMPARE(issueCode(leafSpec("evil", next, "plc.other.example")),
		QString("policy_name_not_allowed"));

	/* the generation that holds the row goes: the rule stays */
	certs()->deleteItems(ctx, { sub });
	QCOMPARE(ProfileStore::assigned(next, "policy"),
		QStringList{ "labonly" });
	QCOMPARE(renewCode(old), QString("policy_name_not_allowed"));

	/* and it can still be taken back */
	ProfileStore::unassign(ctx, next, "policy", "labonly");
	QCOMPARE(renewCode(old), QString("<renewed>"));
}

/* a generation another process stored is not in memory yet: deleting
 * the old one must not take the rules with it */
void test_service_ca_renewal::deletionSeesGenerationsOfOthers()
{
	pki_x509 *ca = issue(caSpec("Shared Root"));
	QVERIFY(ca);
	policy(ca, labOnly);
	pki_x509 *nu = nullptr;
	QCOMPARE(renewCode(ca, &nu, nullptr, "P2Y"), QString("<renewed>"));
	QVariant id = nu->getSqlItemId();
	Store.remove(id);
	certs()->deleteItems(ctx, { ca });
	Store.add(id, nu);
	QCOMPARE(ProfileStore::assigned(nu, "policy"),
		QStringList{ "labonly" });
}

/* uniqueness of the scope issuer is one of the CA's rules, too */
void test_service_ca_renewal::uniquenessCountsAllGenerations()
{
	pki_x509 *ca = issue(caSpec("Unique Root"));
	QVERIFY(ca);
	policy(ca, "{\"schema\":\"urn:bxc-pki:schema:policy:v1\","
		"\"id\":\"unique-dn\",\"description\":\"test\",\"uniqueness\":{\"fields\":"
		"[\"subject_dn\"],\"scope\":\"issuer\",\"status\":[\"valid\"]}}");
	QVERIFY(issue(leafSpec("twin", ca, "twin.example")));
	pki_x509 *nu = nullptr;
	/* ends before the old one, which keeps the certificates */
	QCOMPARE(renewCode(ca, &nu, nullptr, "P2Y"), QString("<renewed>"));
	QCOMPARE(issueCode(leafSpec("twin", nu, "twin.example")),
		QString("policy_not_unique"));
}

/* AC 3 */
void test_service_ca_renewal::rootAkiOfIssuerSerialForm()
{
	IssuanceSpec spec = caSpec("Easy Root");
	spec.extensions.authorityKeyIdIssuer = true;
	pki_x509 *root = issue(spec);
	QVERIFY(root);
	QCOMPARE(akiSerial(root), integer(X509_get0_serialNumber(
						root->getCert())));

	pki_x509 *nu = nullptr;
	QCOMPARE(renewCode(root, &nu), QString("<renewed>"));
	QCOMPARE(akiSerial(nu), integer(X509_get0_serialNumber(nu->getCert())));
	QCOMPARE(verifyChain(nu, nu), QString("ok"));
	QCOMPARE(nu->getSigner(), nu);
	pki_x509 *below = issue(leafSpec("below", nu, "below.example"));
	QVERIFY(below);
	QCOMPARE(verifyChain(below, nu), QString("ok"));
}

void test_service_ca_renewal::rekeyedRootAkiOfIssuerSerialForm()
{
	IssuanceSpec spec = caSpec("Easy Rekey Root");
	spec.extensions.authorityKeyIdIssuer = true;
	pki_x509 *root = issue(spec);
	QVERIFY(root);

	pki_x509 *nu = nullptr;
	QCOMPARE(renewCode(root, &nu, newKey("Easy Rekey new")),
		QString("<renewed>"));
	QCOMPARE(akiSerial(nu), integer(X509_get0_serialNumber(nu->getCert())));
	QCOMPARE(verifyChain(nu, nu), QString("ok"));
}

/* a sub CA that names its issuer by serial stays stored under that
 * generation of the root; its renewal is signed by the current one and
 * names it */
void test_service_ca_renewal::subCaAkiFollowsIssuer()
{
	pki_x509 *root = issue(caSpec("AKI Root"));
	QVERIFY(root);
	IssuanceSpec spec = caSpec("AKI Sub", root);
	spec.extensions.authorityKeyIdIssuer = true;
	pki_x509 *sub = issue(spec);
	QVERIFY(sub);
	QCOMPARE(akiSerial(sub), integer(X509_get0_serialNumber(
						root->getCert())));
	pki_x509 *root2 = nullptr, *sub2 = nullptr;
	QCOMPARE(renewCode(root, &root2, nullptr, "P20Y"),
		QString("<renewed>"));
	QCOMPARE(sub->getSigner(), root);
	QCOMPARE(renewCode(sub, &sub2), QString("<renewed>"));
	QCOMPARE(akiSerial(sub2), integer(X509_get0_serialNumber(
						root2->getCert())));
	QCOMPARE(sub2->getSigner(), root2);
	QCOMPARE(verifyChain(sub2, root2), QString("ok"));
}

/* 'Replace' deleted the generation the AKI names */
void test_service_ca_renewal::replacedIssuerIsStillFound()
{
	pki_x509 *root = issue(caSpec("Gone Root"));
	QVERIFY(root);
	IssuanceSpec spec = caSpec("Gone Sub", root);
	spec.extensions.authorityKeyIdIssuer = true;
	pki_x509 *sub = issue(spec);
	QVERIFY(sub);
	pki_x509 *root2 = nullptr, *sub2 = nullptr;
	QCOMPARE(renewCode(root, &root2, nullptr, "P20Y"),
		QString("<renewed>"));
	certs()->deleteItems(ctx, { root });
	QCOMPARE(sub->getSigner(), nullptr);
	QCOMPARE(renewCode(sub, &sub2), QString("<renewed>"));
	QCOMPARE(akiSerial(sub2), integer(X509_get0_serialNumber(
						root2->getCert())));
	QCOMPARE(verifyChain(sub2, root2), QString("ok"));
}

/* an external renewal may compute the key identifier another way */
void test_service_ca_renewal::otherKeyIdentifierOfTheNewGeneration()
{
	pki_x509 *root = issue(caSpec("Ski Root"));
	QVERIFY(root);
	pki_x509 *leaf = issue(leafSpec("ski leaf", root, "ski.example"));
	QVERIFY(leaf);
	pki_x509 *root2 = reissued(root, root, [](X509 *x) {
		X509_gmtime_adj(X509_getm_notBefore(x), -3600);
		for (int nid : { NID_authority_key_identifier,
				NID_subject_key_identifier }) {
			int i = X509_get_ext_by_NID(x, nid, -1);
			X509_EXTENSION_free(X509_delete_ext(x, i));
		}
		ASN1_OCTET_STRING *id = ASN1_OCTET_STRING_new();
		ASN1_OCTET_STRING_set(id,
			(const unsigned char *)"another identifier", 18);
		X509_add1_ext_i2d(x, NID_subject_key_identifier, id, 0, 0);
		ASN1_OCTET_STRING_free(id);
	});
	QVERIFY(root2);
	pki_x509 *leaf2 = nullptr;
	QCOMPARE(renewCode(leaf, &leaf2, nullptr, "P30D"),
		QString("<renewed>"));
	QCOMPARE(verifyChain(leaf2, root2), QString("ok"));
}

void test_service_ca_renewal::generationNotYetValidDoesNotSign()
{
	pki_x509 *root = issue(caSpec("Future Root"));
	QVERIFY(root);
	pki_x509 *leaf = issue(leafSpec("now", root, "now.example"));
	QVERIFY(leaf);
	pki_x509 *next = reissued(root, root, [](X509 *x) {
		X509_gmtime_adj(X509_getm_notBefore(x), 30 * 24 * 3600);
		X509_gmtime_adj(X509_getm_notAfter(x), 20L * 365 * 24 * 3600);
	});
	QVERIFY(next);
	pki_x509 *nu = nullptr;
	QCOMPARE(renewCode(leaf, &nu, nullptr, "P30D"), QString("<renewed>"));
}

/* a root renewed before BTD-344: its AKI names the serial of the
 * predecessor, so the database stored it below that one */
void test_service_ca_renewal::brokenRenewedRootIsSelfSigned()
{
	IssuanceSpec spec = caSpec("Broken Root");
	spec.extensions.authorityKeyIdIssuer = true;
	pki_x509 *root = issue(spec);
	QVERIFY(root);
	pki_x509 *broken = reissued(root, root);
	QVERIFY(broken);
	QCOMPARE(broken->getSigner(), root);

	for (bool deleted : { false, true }) {
		if (deleted)
			certs()->deleteItems(ctx, { root });
		pki_x509 *nu = nullptr;
		QCOMPARE(renewCode(broken, &nu), QString("<renewed>"));
		QCOMPARE(nu->getSigner(), nu);
		QCOMPARE(akiSerial(nu), integer(X509_get0_serialNumber(
							nu->getCert())));
		QCOMPARE(verifyChain(nu, nu), QString("ok"));
	}
}

/* the certificate whose AKI names the deleted generation has no issuer
 * column any more, it still counts */
void test_service_ca_renewal::uniquenessAfterReplace()
{
	pki_x509 *ca = issue(caSpec("Replaced Unique Root"));
	QVERIFY(ca);
	policy(ca, "{\"schema\":\"urn:bxc-pki:schema:policy:v1\","
		"\"id\":\"unique-dn\",\"description\":\"test\",\"uniqueness\":{\"fields\":"
		"[\"subject_dn\"],\"scope\":\"issuer\",\"status\":[\"valid\"]}}");
	IssuanceSpec twin = leafSpec("twin", ca, "twin.example");
	twin.extensions.authorityKeyIdIssuer = true;
	pki_x509 *first = issue(twin);
	QVERIFY(first);
	pki_x509 *nu = nullptr;
	QCOMPARE(renewCode(ca, &nu, nullptr, "P20Y"), QString("<renewed>"));
	certs()->deleteItems(ctx, { ca });
	QCOMPARE(first->getSigner(), nullptr);
	QCOMPARE(issueCode(leafSpec("twin", nu, "twin.example")),
		QString("policy_not_unique"));
}

void test_service_ca_renewal::profileThatCannotFitIsNotInherited()
{
	QFile f(SERVICE_TEST_DATA "/profiles/generic/xca-tls-client.json");
	QVERIFY(f.open(QIODevice::ReadOnly));
	QJsonObject doc = QJsonDocument::fromJson(f.readAll()).object();
	doc["id"] = "rsa-only";
	doc["key_types"] = QJsonArray{ "rsa-2048" };
	for (const char *member : { "signature", "ku_by_key_type" }) {
		QJsonObject o = doc[member].toObject();
		o.remove("ec");
		doc[member] = o;
	}
	ProfileStore::create(ctx, "profile", doc);
	pki_x509 *ca = issue(caSpec("RSA Root", nullptr, "RSA:2048"));
	QVERIFY(ca);
	ProfileStore::assign(ctx, ca, "profile", "rsa-only");
	policy(ca, labOnly);

	pki_x509 *nu = nullptr;
	QCOMPARE(renewCode(ca, &nu, newKey("RSA Root EC")),
		QString("<renewed>"));
	QCOMPARE(ProfileStore::assigned(nu, "profile"), QStringList());
	QCOMPARE(ProfileStore::assigned(nu, "policy"),
		QStringList{ "labonly" });
	bool logged = false;
	for (const AuditEntry &e : AuditLog::entries())
		logged |= e.action == "profile.assign" &&
			e.result == "failure" &&
			e.errorCode == "profile_signature_mismatch";
	QVERIFY(logged);
	/* and a later version of the profile is not blocked */
	doc["description"] = "version 2";
	ProfileStore::update(ctx, "profile", doc);
	QCOMPARE(ProfileStore::show("profile", "rsa-only").version, 2);
}

void test_service_ca_renewal::rekeyRootWithoutUsableSki_data()
{
	QTest::addColumn<bool>("withSki");
	/* issuer and serial only, no subject key identifier */
	QTest::newRow("no SKI") << false;
	/* the AKI before the SKI */
	QTest::newRow("AKI before SKI") << true;
}

void test_service_ca_renewal::rekeyRootWithoutUsableSki()
{
	QFETCH(bool, withSki);
	PKeyPtr key(EVP_EC_gen("P-256"), EVP_PKEY_free);
	X509Ptr x(X509_new(), X509_free);
	X509_set_version(x.get(), 2);
	ASN1_INTEGER_set(X509_get_serialNumber(x.get()), 0x77);
	X509_NAME *name = X509_NAME_new();
	X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_UTF8,
		(const unsigned char *)(withSki ? "Order Root" : "Bare Root"),
		-1, -1, 0);
	X509_set_subject_name(x.get(), name);
	X509_set_issuer_name(x.get(), name);
	X509_NAME_free(name);
	X509_gmtime_adj(X509_getm_notBefore(x.get()), -3600);
	X509_gmtime_adj(X509_getm_notAfter(x.get()), 365 * 24 * 3600);
	X509_set_pubkey(x.get(), key.get());
	X509V3_CTX v3;
	X509V3_set_ctx_nodb(&v3);
	X509V3_set_ctx(&v3, x.get(), x.get(), nullptr, nullptr, 0);
	auto add = [&](const char *ext_name, const char *value) {
		X509_EXTENSION *ext = X509V3_EXT_conf(nullptr, &v3,
				ext_name, value);
		X509_add_ext(x.get(), ext, -1);
		X509_EXTENSION_free(ext);
	};
	add("basicConstraints", "critical,CA:TRUE");
	if (withSki) {
		add("subjectKeyIdentifier", "hash");
		add("authorityKeyIdentifier", "keyid:always");
		int i = X509_get_ext_by_NID(x.get(),
				NID_subject_key_identifier, -1);
		X509_EXTENSION *ski = X509_delete_ext(x.get(), i);
		X509_add_ext(x.get(), ski, -1);
		X509_EXTENSION_free(ski);
	} else {
		add("authorityKeyIdentifier", "issuer:always");
	}
	QVERIFY(X509_sign(x.get(), key.get(), EVP_sha256()));
	ERR_clear_error();
	pki_x509 *root = import(x.get());
	QVERIFY(root);

	pki_x509 *nu = nullptr;
	QCOMPARE(renewCode(root, &nu, newKey("new root key")),
		QString("<renewed>"));
	QCOMPARE(verifyChain(nu, nu), QString("ok"));
	QCOMPARE(X509_get_ext_count(nu->getCert()),
		X509_get_ext_count(root->getCert()));
	for (int i = 0; i < X509_get_ext_count(root->getCert()); i++)
		QCOMPARE(OBJ_obj2nid(X509_EXTENSION_get_object(
				X509_get_ext(nu->getCert(), i))),
			OBJ_obj2nid(X509_EXTENSION_get_object(
				X509_get_ext(root->getCert(), i))));
}

void test_service_ca_renewal::movedAssignmentsAreAudited()
{
	pki_x509 *ca = issue(caSpec("Logged Root"));
	QVERIFY(ca);
	policy(ca, labOnly);
	pki_x509 *nu = nullptr;
	QCOMPARE(renewCode(ca, &nu, nullptr, "P2Y"), QString("<renewed>"));
	certs()->deleteItems(ctx, { ca });
	AuditEntry e = AuditLog::entries().last();
	QCOMPARE(e.action, QString("object.delete"));
	QCOMPARE(e.params.value("policies").toString(), QString("labonly"));
	QCOMPARE(e.params.value("ca_id").toLongLong(),
		nu->getSqlItemId().toLongLong());
}

/* A second CA certificate with the same name and key and an extension that
 * does not decode: it signs nothing, no renewal picks it, and the rules of
 * the issuer keep holding (review D1, BTD-345) */
void test_service_ca_renewal::damagedGenerationDoesNotBypass()
{
	pki_x509 *root = issue(caSpec("Guarded Root"));
	QVERIFY(root);
	/* a sub CA: a self-named certificate that is no root is skipped
	 * anyway */
	pki_x509 *ca = issue(caSpec("Guarded Sub", root));
	QVERIFY(ca);
	policy(ca, labOnly);
	pki_x509 *leaf = issue(leafSpec("guarded leaf", ca, "a.lab.example"));
	QVERIFY(leaf);
	/* newer than ca, no key usage, a subjectAltName of NULL */
	pki_x509 *damaged = reissued(ca, root, [](X509 *x) {
		X509_EXTENSION_free(X509_delete_ext(x,
			X509_get_ext_by_NID(x, NID_key_usage, -1)));
		ASN1_OCTET_STRING *value = ASN1_OCTET_STRING_new();
		ASN1_OCTET_STRING_set(value,
				(const unsigned char *)"\x05\x00", 2);
		X509_EXTENSION *san = X509_EXTENSION_create_by_NID(nullptr,
				NID_subject_alt_name, 0, value);
		X509_add_ext(x, san, -1);
		X509_EXTENSION_free(san);
		ASN1_OCTET_STRING_free(value);
		X509_gmtime_adj(X509_getm_notBefore(x), -3600);
	});
	QVERIFY(damaged);
	QVERIFY(!damaged->isCA());

	QVERIFY(IssuerState::ids(damaged).contains(ca->getSqlItemId()));
	QCOMPARE(issueCode(leafSpec("bypass", damaged, "evil.example")),
		QString("issuer_damaged"));
	QCOMPARE(issueCode(leafSpec("refused", ca, "evil.example")),
		QString("policy_name_not_allowed"));
	QCOMPARE(RenewalSpec::issuerOf(leaf), ca);
	pki_x509 *renewed = nullptr;
	QCOMPARE(renewCode(leaf, &renewed), QString("<renewed>"));
	QCOMPARE(renewed->getSigner(), ca);

	/* a healthy generation takes over before the damaged one */
	pki_x509 *next = reissued(ca, root);
	QVERIFY(next);
	QCOMPARE(IssuerState::heir(ca), next->getSqlItemId());
	certs()->deleteItems(ctx, { ca, next });
	QCOMPARE(ProfileStore::assigned(damaged, "policy"),
		QStringList({ "labonly" }));
}

XCA_SERVICE_TEST_MAIN(test_service_ca_renewal)
#include "test_service_ca_renewal.moc"
