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
};

static const char labOnly[] = "{\"schema\":\"urn:bxc-pki:schema:policy:v1\","
	"\"id\":\"labonly\",\"names\":{\"dns\":{\"allow\":"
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
		"\"id\":\"unique-dn\",\"uniqueness\":{\"fields\":"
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

/* a sub CA that names its issuer by serial stays under that generation
 * of the root, and its renewal names the certificate that signs it */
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
	QCOMPARE(renewCode(sub, &sub2), QString("<renewed>"));
	pki_x509 *signer = sub2->getSigner();
	QCOMPARE(signer, sub->getSigner());
	QCOMPARE(akiSerial(sub2), integer(X509_get0_serialNumber(
						signer->getCert())));
	QCOMPARE(verifyChain(sub2, signer), QString("ok"));
}

XCA_SERVICE_TEST_MAIN(test_service_ca_renewal)
#include "test_service_ca_renewal.moc"
