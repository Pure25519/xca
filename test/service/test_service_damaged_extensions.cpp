/* vi: set sw=4 ts=4:
 *
 * Damaged foreign objects (BTD-345): a certificate, request or CRL whose
 * extension or attribute does not decode, or decodes to another type than
 * the reader expects, is refused with an error or is stored and stays
 * readable. It never ends the process and never shows foreign memory.
 *
 * Before, caAndPathLen() used the BASIC_CONSTRAINTS of an undecodable
 * value unchecked, name_constraint_check() and the request attributes did
 * the same with theirs, an otherName was read as a string whatever its
 * type, and OBJ_obj2QString() read behind its buffer for a long OID. The
 * existing tests had valid extensions of OpenSSL only, or unknown OIDs,
 * which no reader decodes.
 */

#include <functional>

#include <QJsonArray>
#include <QJsonObject>

#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include "lib/BioByteArray.h"
#include "lib/audit.h"
#include "lib/database_model.h"
#include "lib/db_crl.h"
#include "lib/db_key.h"
#include "lib/db_x509.h"
#include "lib/db_x509req.h"
#include "lib/exception.h"
#include "lib/func_base.h"
#include "lib/importexport.h"
#include "lib/issuance.h"
#include "lib/issuance_checks.h"
#include "lib/issuer_state.h"
#include "lib/json_report.h"
#include "lib/pki_crl.h"
#include "lib/pki_export.h"
#include "lib/pki_temp.h"
#include "lib/pki_x509.h"
#include "lib/pki_x509req.h"
#include "lib/sql.h"
#include "lib/template.h"
#include "lib/x509rev.h"
#include "lib/x509v3ext.h"

#include "ServiceTestCase.h"

class test_service_damaged_extensions : public ServiceTestCase
{
	Q_OBJECT

	ServiceContext ctx{ ServiceContext::cli, "os:service-test" };

	/* the extension of nid with these bytes as its value */
	static X509_EXTENSION *raw(int nid, const QByteArray &value);
	static QByteArray cert(X509_EXTENSION *ext, const char *cn = "damaged",
			bool ca = false,
			const std::function<void(X509 *)> &edit = nullptr);
	static QByteArray request(X509_EXTENSION *ext, X509_ATTRIBUTE *att);
	/* imports each PEM on its own; the stored objects are read
	 * afterwards, also from the reopened database. All values of one
	 * extension share a database: opening one is what takes time */
	void importAndRead(const QMap<QString, QByteArray> &pems);
	template <class Db, class Pki> void readAll();
	pki_x509 *importCa(const QByteArray &pem);
	IssuanceSpec leaf(pki_x509 *signer);
	QString lastText{};
	QString codeOf(const std::function<void()> &f);

  private slots:
	void extension_data();
	void extension();
	void crl_data();
	void crl();
	void csrAttribute_data();
	void csrAttribute();
	void otherName_data();
	void otherName();
	void damagedIsNoCa();
	void issuerNameConstraints();
	void damagedCaLimits_data();
	void damagedCaLimits();
	void caWithoutReadableEnd();
	void damagedGeneration_data();
	void damagedGeneration();
	void newCertificateDecodes_data();
	void newCertificateDecodes();
	void damagedHasNoPurpose();
	void unreadableKeyAsJwk();
	void keyUsageStaysInTemplate();
	void longOid_data();
	void longOid();
};

static EVP_PKEY *testKey()
{
	static EVP_PKEY *k = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
	return k;
}

static X509_NAME *testName(const char *cn)
{
	X509_NAME *n = X509_NAME_new();
	X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC,
		(const unsigned char *)cn, -1, -1, 0);
	return n;
}

X509_EXTENSION *test_service_damaged_extensions::raw(int nid,
				const QByteArray &value)
{
	ASN1_OCTET_STRING *s = ASN1_OCTET_STRING_new();
	ASN1_OCTET_STRING_set(s, (const unsigned char *)value.constData(),
			value.size());
	X509_EXTENSION *e = X509_EXTENSION_create_by_NID(nullptr, nid, 0, s);
	ASN1_OCTET_STRING_free(s);
	return e;
}

QByteArray test_service_damaged_extensions::cert(X509_EXTENSION *ext,
				const char *cn, bool ca,
				const std::function<void(X509 *)> &edit)
{
	X509 *x = X509_new();
	X509_NAME *n = testName(cn);
	X509_set_version(x, X509_VERSION_3);
	ASN1_INTEGER_set(X509_get_serialNumber(x), 345);
	X509_set_pubkey(x, testKey());
	X509_set_subject_name(x, n);
	X509_set_issuer_name(x, n);
	X509_gmtime_adj(X509_getm_notBefore(x), 0);
	X509_gmtime_adj(X509_getm_notAfter(x), 86400);
	if (ca) {
		X509_EXTENSION *bc = raw(NID_basic_constraints,
				QByteArray::fromHex("30030101ff"));
		X509_add_ext(x, bc, -1);
		X509_EXTENSION_free(bc);
	}
	if (ext)
		X509_add_ext(x, ext, -1);
	if (edit)
		edit(x);
	X509_sign(x, testKey(), EVP_sha256());
	BioByteArray pem;
	PEM_write_bio_X509(pem, x);
	X509_free(x);
	X509_NAME_free(n);
	X509_EXTENSION_free(ext);
	return pem.byteArray();
}

QByteArray test_service_damaged_extensions::request(X509_EXTENSION *ext,
				X509_ATTRIBUTE *att)
{
	X509_REQ *req = X509_REQ_new();
	X509_NAME *n = testName("damaged request");
	X509_REQ_set_pubkey(req, testKey());
	X509_REQ_set_subject_name(req, n);
	if (ext) {
		STACK_OF(X509_EXTENSION) *sk = sk_X509_EXTENSION_new_null();
		sk_X509_EXTENSION_push(sk, ext);
		X509_REQ_add_extensions(req, sk);
		sk_X509_EXTENSION_pop_free(sk, X509_EXTENSION_free);
	}
	if (att) {
		X509_REQ_add1_attr(req, att);
		X509_ATTRIBUTE_free(att);
	}
	X509_REQ_sign(req, testKey(), EVP_sha256());
	BioByteArray pem;
	PEM_write_bio_X509_REQ(pem, req);
	X509_REQ_free(req);
	X509_NAME_free(n);
	return pem.byteArray();
}

/* what the list, the details, the reports and the exports read */
static void readObject(pki_base *p, const dbheaderList &headers)
{
	for (const dbheader *h : headers)
		p->column_data(h);
	JsonReport::object(p);
	BioByteArray text;
	p->print(text, pki_base::print_openssl_txt);
	p->print(text, pki_base::print_pem);
	QVERIFY(text.byteArray().size() > 0);

	extList el;
	if (pki_x509super *s = dynamic_cast<pki_x509super *>(p)) {
		el = s->getV3ext();
		extList notPorted;
		TemplateSpec::fromObject(s, &notPorted);
	}
	for (const x509v3ext &e : el) {
		e.getHtml();
		e.getConsole("");
	}
}

template <class Db, class Pki> void test_service_damaged_extensions::readAll()
{
	Db *db = Database.model<Db>();
	db->updateHeaders();
	QVERIFY(db->getAllHeaders().size() > 0);
	for (Pki *p : Store.getAll<Pki>())
		readObject(p, db->getAllHeaders());
}

void test_service_damaged_extensions::importAndRead(
				const QMap<QString, QByteArray> &pems)
{
	int stored = 0;
	for (auto i = pems.begin(); i != pems.end(); ++i) {
		qInfo() << "import" << i.key();
		ImportSpec spec;
		spec.data = i.value();
		spec.dataName = "damaged.pem";
		bool refused = false;
		try {
			refused = Database.importItems(ctx, spec).created
							.isEmpty();
		} catch (errorEx &err) {
			refused = true;
			QVERIFY2(!err.getString().isEmpty(), CCHAR(i.key()));
		}
		if (!refused)
			stored++;
		/* refused: the message names the file, nothing is stored */
		for (const QString &m : ServiceViolations::take())
			QVERIFY2(refused && m.contains("damaged.pem"),
				CCHAR(i.key() + ": " + m));
		QCOMPARE(Store.getAll<pki_base>().size(), stored);
	}
	try {
		readAll<db_x509, pki_x509>();
		readAll<db_x509req, pki_x509req>();
		readAll<db_crl, pki_crl>();
		reopenDatabase();
		QCOMPARE(Store.getAll<pki_base>().size(), stored);
		readAll<db_x509, pki_x509>();
		readAll<db_x509req, pki_x509req>();
		readAll<db_crl, pki_crl>();
	} catch (errorEx &err) {
		QFAIL(CCHAR(QString("stored, but not readable: ") +
				err.getString()));
	}
}

static const QMap<QString, QByteArray> &damagedValues()
{
	static const QMap<QString, QByteArray> v{
		{ "null", QByteArray::fromHex("0500") },
		{ "no data", QByteArray() },
		{ "empty sequence", QByteArray::fromHex("3000") },
		{ "boolean", QByteArray::fromHex("0101ff") },
		{ "octets", QByteArray::fromHex("0400") },
		{ "truncated", QByteArray::fromHex("300501") },
		{ "garbage", QByteArray::fromHex("ffffff") },
		{ "nested null", QByteArray::fromHex("30020500") },
		{ "trailing data", QByteArray::fromHex("30000500") },
	};
	return v;
}

/* every extension some reader of XCA decodes */
static const QList<int> &decodedNids()
{
	static const QList<int> n{ NID_basic_constraints, NID_key_usage,
		NID_ext_key_usage, NID_subject_alt_name, NID_issuer_alt_name,
		NID_subject_key_identifier, NID_authority_key_identifier,
		NID_crl_distribution_points, NID_freshest_crl,
		NID_issuing_distribution_point, NID_certificate_policies,
		NID_policy_mappings, NID_policy_constraints,
		NID_inhibit_any_policy, NID_name_constraints, NID_info_access,
		NID_sinfo_access, NID_tlsfeature, NID_id_pkix_OCSP_noCheck,
		NID_netscape_cert_type, NID_netscape_comment, NID_crl_number,
		NID_private_key_usage_period };
	return n;
}


void test_service_damaged_extensions::extension_data()
{
	QTest::addColumn<int>("nid");
	for (int nid : decodedNids()) {
		QTest::addRow("%s", OBJ_nid2sn(nid)) << nid;
	}
}

void test_service_damaged_extensions::extension()
{
	QFETCH(int, nid);
	QMap<QString, QByteArray> pems;
	const QMap<QString, QByteArray> &v = damagedValues();
	for (auto i = v.begin(); i != v.end(); ++i) {
		pems["certificate, " + i.key()] = cert(raw(nid, i.value()));
		pems["request, " + i.key()] = request(raw(nid, i.value()),
							nullptr);
	}
	importAndRead(pems);
}



void test_service_damaged_extensions::crl_data()
{
	QTest::addColumn<int>("nid");
	QTest::addColumn<bool>("entry");
	for (int nid : { NID_crl_number, NID_delta_crl,
			NID_authority_key_identifier,
			NID_issuing_distribution_point })
		QTest::addRow("%s", OBJ_nid2sn(nid)) << nid << false;
	for (int nid : { NID_crl_reason, NID_invalidity_date,
			NID_certificate_issuer })
		QTest::addRow("entry %s", OBJ_nid2sn(nid)) << nid << true;
}

static QByteArray crlPem(X509_EXTENSION *ext, bool entry)
{
	X509_CRL *c = X509_CRL_new();
	X509_NAME *n = testName("damaged CRL");
	ASN1_TIME *t = X509_gmtime_adj(nullptr, 0);
	X509_CRL_set_version(c, X509_CRL_VERSION_2);
	X509_CRL_set_issuer_name(c, n);
	X509_CRL_set1_lastUpdate(c, t);
	X509_REVOKED *r = X509_REVOKED_new();
	ASN1_INTEGER *serial = ASN1_INTEGER_new();
	ASN1_INTEGER_set(serial, 345);
	X509_REVOKED_set_serialNumber(r, serial);
	X509_REVOKED_set_revocationDate(r, t);
	if (entry)
		X509_REVOKED_add_ext(r, ext, -1);
	else
		X509_CRL_add_ext(c, ext, -1);
	X509_CRL_add0_revoked(c, r);
	X509_gmtime_adj(t, 86400);
	X509_CRL_set1_nextUpdate(c, t);
	X509_CRL_sign(c, testKey(), EVP_sha256());
	BioByteArray pem;
	PEM_write_bio_X509_CRL(pem, c);
	X509_CRL_free(c);
	X509_NAME_free(n);
	X509_EXTENSION_free(ext);
	ASN1_INTEGER_free(serial);
	ASN1_TIME_free(t);
	return pem.byteArray();
}

void test_service_damaged_extensions::crl()
{
	QFETCH(int, nid);
	QFETCH(bool, entry);
	QMap<QString, QByteArray> pems;
	const QMap<QString, QByteArray> &v = damagedValues();
	for (auto i = v.begin(); i != v.end(); ++i)
		pems[i.key()] = crlPem(raw(nid, i.value()), entry);
	importAndRead(pems);
}

void test_service_damaged_extensions::csrAttribute_data()
{
	QTest::addColumn<int>("nid");
	for (int nid : { NID_pkcs9_challengePassword,
			NID_pkcs9_unstructuredName, NID_pkcs9_contentType })
		QTest::addRow("%s", OBJ_nid2sn(nid)) << nid;
}

/* an ASN1_TYPE of type; the caller frees it */
static ASN1_TYPE *anyValue(int type)
{
	static const QMap<int, QByteArray> der{
		{ V_ASN1_NULL, QByteArray::fromHex("0500") },
		{ V_ASN1_BOOLEAN, QByteArray::fromHex("0101ff") },
		{ V_ASN1_OBJECT, QByteArray::fromHex("06022a03") },
		{ V_ASN1_INTEGER, QByteArray::fromHex("020105") },
		{ V_ASN1_SEQUENCE, QByteArray::fromHex("30020500") },
		{ V_ASN1_UTF8STRING, QByteArray::fromHex("0c0161") },
	};
	const QByteArray d = der[type];
	const unsigned char *p = (const unsigned char *)d.constData();
	return d2i_ASN1_TYPE(nullptr, &p, d.size());
}

void test_service_damaged_extensions::csrAttribute()
{
	QFETCH(int, nid);
	QMap<QString, QByteArray> pems;

	for (int type : { V_ASN1_NULL, V_ASN1_BOOLEAN, V_ASN1_OBJECT,
			V_ASN1_INTEGER, V_ASN1_SEQUENCE }) {
		/* the value goes in as DER: set1_data() takes strings only */
		ASN1_TYPE *v = anyValue(type);
		QVERIFY(v);
		QByteArray value = i2d_bytearray(I2D_VOID(i2d_ASN1_TYPE), v);
		ASN1_TYPE_free(v);
		ASN1_OBJECT *o = OBJ_nid2obj(nid);
		QByteArray oid = i2d_bytearray(I2D_VOID(i2d_ASN1_OBJECT), o);
		QByteArray set = QByteArray(1, 0x31) + char(value.size()) + value;
		QByteArray der = QByteArray(1, 0x30) + char(oid.size() + set.size()) +
				oid + set;
		const unsigned char *p = (const unsigned char *)der.constData();
		X509_ATTRIBUTE *att = d2i_X509_ATTRIBUTE(nullptr, &p, der.size());
		QVERIFY(att);

		QByteArray pem = request(nullptr, att);
		pems[ASN1_tag2str(type)] = pem;
		pki_x509req req;
		req.fromPEMbyteArray(pem, "attribute.pem");
		/* the value as in the JSON report: '#' and its DER */
		QCOMPARE(req.getAttribute(nid),
			"#" + QString::fromLatin1(value.toHex()).toUpper());
	}
	importAndRead(pems);
}

void test_service_damaged_extensions::otherName_data()
{
	QTest::addColumn<int>("nid");
	for (int nid : { NID_subject_alt_name, NID_issuer_alt_name,
			NID_name_constraints })
		QTest::addRow("%s", OBJ_nid2sn(nid)) << nid;
}

/* GCONFINJECT-3: also valid certificates have an otherName that is no
 * string. The template keeps the extension byte for byte. */
void test_service_damaged_extensions::otherName()
{
	QFETCH(int, nid);
	QMap<QString, QByteArray> pems;

	for (int type : { V_ASN1_NULL, V_ASN1_BOOLEAN, V_ASN1_OBJECT,
			V_ASN1_SEQUENCE, V_ASN1_UTF8STRING }) {
		GENERAL_NAME *g = GENERAL_NAME_new();
		GENERAL_NAME_set0_othername(g, OBJ_txt2obj("1.2.3.4", 1),
				anyValue(type));
		X509_EXTENSION *ext;
		if (nid == NID_name_constraints) {
			NAME_CONSTRAINTS *nc = NAME_CONSTRAINTS_new();
			GENERAL_SUBTREE *st = GENERAL_SUBTREE_new();
			GENERAL_NAME_free(st->base);
			st->base = g;
			nc->permittedSubtrees = sk_GENERAL_SUBTREE_new_null();
			sk_GENERAL_SUBTREE_push(nc->permittedSubtrees, st);
			ext = X509V3_EXT_i2d(nid, 0, nc);
			NAME_CONSTRAINTS_free(nc);
		} else {
			GENERAL_NAMES *names = sk_GENERAL_NAME_new_null();
			sk_GENERAL_NAME_push(names, g);
			ext = X509V3_EXT_i2d(nid, 0, names);
			GENERAL_NAMES_free(names);
		}
		QVERIFY(ext);
		const ASN1_OCTET_STRING *s = X509_EXTENSION_get_data(ext);
		QByteArray want((const char *)ASN1_STRING_get0_data(s),
				ASN1_STRING_get_length(s));
		QByteArray pem = cert(ext);
		pems[ASN1_tag2str(type)] = pem;

		pki_x509 crt;
		crt.fromPEMbyteArray(pem, "othername.pem");
		extList notPorted;
		TemplateSpec t = TemplateSpec::fromObject(&crt, &notPorted);
		QCOMPARE(notPorted.size(), 0);
		QString text = t.extensions.advanced + t.extensions.subjectAltName +
				t.extensions.issuerAltName;
		if (type == V_ASN1_UTF8STRING && nid != NID_name_constraints)
			QVERIFY2(text.contains("otherName:"), CCHAR(text));
		else if (type != V_ASN1_UTF8STRING && type != V_ASN1_SEQUENCE)
			QVERIFY2(text.remove(':').contains(
				QString::fromLatin1(want.toHex()), Qt::CaseInsensitive),
				CCHAR(text));
	}
	importAndRead(pems);
}

/* A basicConstraints that does not decode makes no CA */
void test_service_damaged_extensions::damagedIsNoCa()
{
	pki_x509 crt;
	crt.fromPEMbyteArray(cert(raw(NID_basic_constraints,
		damagedValues()["null"])), "bc.pem");
	bool ca = true, hasLen = true;
	a1int len;
	QVERIFY(!crt.caAndPathLen(&ca, &len, &hasLen));
	QVERIFY(!crt.isCA());
	QJsonObject o = JsonReport::certificate(&crt);
	QCOMPARE(o["ca"], QJsonValue(false));
	/* the extension stays visible, with its OID and a value */
	QJsonArray exts = o["extensions"].toArray();
	QCOMPARE(exts.size(), 1);
	QCOMPARE(exts[0].toObject()["oid"], QJsonValue("2.5.29.19"));
	QVERIFY(!exts[0].toObject()["value"].toString().isEmpty());
}

/* Constraints of an issuer that do not decode are not fulfilled */
void test_service_damaged_extensions::issuerNameConstraints()
{
	pki_x509 issuer, leaf;
	issuer.fromPEMbyteArray(cert(raw(NID_name_constraints,
		damagedValues()["null"]), "issuer"), "issuer.pem");
	leaf.fromPEMbyteArray(cert(raw(NID_netscape_comment,
		QByteArray::fromHex("160161")), "leaf"), "leaf.pem");
	QCOMPARE(leaf.name_constraint_check(&issuer),
		X509_V_ERR_UNSUPPORTED_CONSTRAINT_SYNTAX);
}

/* A certificate with this name and the key testKey(), with its key */
pki_x509 *test_service_damaged_extensions::importCa(const QByteArray &pem)
{
	BioByteArray keyPem;
	PEM_write_bio_PrivateKey(keyPem, testKey(), nullptr, nullptr, 0,
			nullptr, nullptr);
	QList<pki_x509 *> before = Store.getAll<pki_x509>();
	ImportSpec in;
	in.data = pem;
	if (Store.getAll<pki_key>().isEmpty())
		in.data += keyPem.byteArray();
	in.dataName = "ca.pem";
	Database.importItems(ctx, in);
	for (pki_x509 *x : Store.getAll<pki_x509>()) {
		if (!before.contains(x) && x->getRefKey())
			return x;
	}
	return nullptr;
}

/* The error code of f, its text in lastText */
QString test_service_damaged_extensions::codeOf(const std::function<void()> &f)
{
	lastText.clear();
	try {
		f();
	} catch (serviceError &err) {
		lastText = err.getString();
		return err.code;
	} catch (errorEx &err) {
		return "errorEx: " + err.getString();
	}
	return QString();
}

IssuanceSpec test_service_damaged_extensions::leaf(pki_x509 *signer)
{
	IssuanceSpec spec;
	spec.name = "leaf";
	spec.subject.addEntryByNid(NID_commonName, "leaf");
	spec.key = Database.model<db_key>()->newKey(ctx,
			keyjob("EC:prime256v1"), "leaf key");
	spec.signer = signer;
	spec.notBefore = a1time(QDateTime::currentDateTimeUtc());
	spec.notAfter = a1time(QDateTime::currentDateTimeUtc().addSecs(3600));
	spec.hashAlgo = digest(NID_sha256);
	spec.extensions.basicCA = ExtensionSpec::bc_not_ca;
	return spec;
}

void test_service_damaged_extensions::damagedCaLimits_data()
{
	QTest::addColumn<int>("nid");
	for (int nid : { NID_basic_constraints, NID_key_usage,
			NID_name_constraints, NID_ext_key_usage,
			NID_subject_key_identifier, NID_subject_alt_name,
			NID_authority_key_identifier,
			NID_crl_distribution_points }) {
		QTest::addRow("%s", OBJ_nid2sn(nid)) << nid;
	}
}

/* A limit of the CA that does not decode is no missing limit: the CA signs
 * no certificate, no CA and no CRL. OpenSSL reports no key usage and no
 * path length for a certificate with any extension it cannot read. */
void test_service_damaged_extensions::damagedCaLimits()
{
	QFETCH(int, nid);
	pki_x509 *ca = importCa(cert(raw(nid, damagedValues()["null"]),
			"limited CA", nid != NID_basic_constraints));
	QVERIFY(ca);

	IssuanceSpec spec = leaf(ca);
	db_x509 *certs = Database.model<db_x509>();
	QCOMPARE(codeOf([&]() { certs->newCert(ctx, spec); }),
		QString("issuer_damaged"));
	QVERIFY2(lastText.contains("limited CA"), CCHAR(lastText));
	spec.extensions.basicCA = ExtensionSpec::bc_ca;
	QCOMPARE(codeOf([&]() { certs->newCert(ctx, spec); }),
		QString("issuer_damaged"));
	AuditParams params;
	QCOMPARE(codeOf([&]() { IssuanceChecks::preflight(spec, params); }),
		QString("issuer_damaged"));
	QCOMPARE(codeOf([&]() {
		Database.model<db_crl>()->newCrl(ctx, crljob(ca));
	}), QString("issuer_damaged"));
	QVERIFY2(lastText.contains("limited CA"), CCHAR(lastText));
	QCOMPARE(Store.getAll<pki_x509>().size(), 1);
	QCOMPARE(Store.getAll<pki_crl>().size(), 0);
}

/* The same for a CA whose end is no time: it counted as one without end */
void test_service_damaged_extensions::caWithoutReadableEnd()
{
	pki_x509 *ca = importCa(cert(nullptr, "endless CA", true, [](X509 *x) {
		ASN1_STRING_set1_data(X509_getm_notAfter(x),
			(const uint8_t *)"269901010000Z", 13);
	}));
	QVERIFY(ca);
	QVERIFY(!ca->getNotAfter().isValid());
	IssuanceSpec spec = leaf(ca);
	AuditParams params;
	QCOMPARE(codeOf([&]() { IssuanceChecks::preflight(spec, params); }),
		QString("invalid_validity"));
	QCOMPARE(codeOf([&]() {
		Database.model<db_crl>()->newCrl(ctx, crljob(ca));
	}), QString("invalid_validity"));
	QCOMPARE(Store.getAll<pki_crl>().size(), 0);
}

void test_service_damaged_extensions::damagedGeneration_data()
{
	QTest::addColumn<int>("nid");
	QTest::newRow("basicConstraints") << int(NID_basic_constraints);
	QTest::newRow("keyUsage") << int(NID_key_usage);
	QTest::newRow("subjectAltName") << int(NID_subject_alt_name);
}

/* A CA certificate with a damaged extension stays a generation of its
 * issuer (name and key): what is stored for the one counts for the other.
 * Before, it had no generations at all, not even itself: its CRL was empty
 * and the policies of the issuer did not hold for it (BTD-344). */
void test_service_damaged_extensions::damagedGeneration()
{
	QFETCH(int, nid);
	auto idsOf = [](const pki_x509 *c) {
		QStringList l;
		for (const QVariant &v : IssuerState::ids(c))
			l << v.toString();
		l.sort();
		return l;
	};
	auto serials = [](const pki_x509 *c) {
		QStringList l;
		for (const x509rev &r : IssuerState::crlEntries(c))
			l << r.getSerial().toHex();
		l.sort();
		return l;
	};
	auto rev = [](const char *hex) {
		x509rev r;
		a1int serial;
		serial.setHex(hex);
		r.setSerial(serial);
		/* whole seconds, as db_x509 stores them */
		r.setDate(a1time(QDateTime::fromSecsSinceEpoch(
			QDateTime::currentSecsSinceEpoch())));
		return r;
	};
	pki_x509 *damaged = importCa(cert(raw(nid, damagedValues()["null"]),
			"two CAs", nid != NID_basic_constraints));
	QVERIFY(damaged);
	QCOMPARE(idsOf(damaged), QStringList(damaged->getSqlItemId()
						.toString()));
	Transaction;
	TransThrow();
	IssuerState::revoke(ctx, damaged, rev("0A01"), nullptr);
	TransCommitThrow();
	QVERIFY(IssuerState::isRevoked(damaged, rev("0A01").getSerial()));
	QCOMPARE(serials(damaged), QStringList("0A01"));

	/* the healthy certificate takes over what stands under the other,
	 * and a revocation under it holds for both */
	pki_x509 *ca = importCa(cert(nullptr, "two CAs", true, [](X509 *x) {
		ASN1_INTEGER_set(X509_get_serialNumber(x), 346);
	}));
	QVERIFY(ca);
	QCOMPARE(idsOf(ca).size(), 2);
	QCOMPARE(idsOf(ca), idsOf(damaged));
	QCOMPARE(serials(ca), QStringList("0A01"));
	{
		Transaction;
		TransThrow();
		IssuerState::revoke(ctx, ca, rev("0A02"), nullptr);
		TransCommitThrow();
	}
	QCOMPARE(serials(damaged), (QStringList { "0A01", "0A02" }));
	QCOMPARE(serials(ca), (QStringList { "0A01", "0A02" }));
	QVERIFY(!IssuerState::incomplete());

	/* no CA: neither healthy nor damaged */
	pki_x509 *noCa = importCa(cert(raw(NID_subject_alt_name,
		damagedValues()["null"]), "two CAs", false, [](X509 *x) {
		ASN1_INTEGER_set(X509_get_serialNumber(x), 347);
	}));
	QVERIFY(noCa);
	QCOMPARE(idsOf(noCa), QStringList());
	QCOMPARE(idsOf(ca).size(), 2);
	int id = damaged->getSqlItemId().toInt();
	Database.close();
	openDatabase();
	damaged = Store.lookupPki<pki_x509>(id);
	QVERIFY(damaged);
	QCOMPARE(idsOf(damaged).size(), 2);
	QCOMPARE(serials(damaged), (QStringList { "0A01", "0A02" }));
	AuditVerifyResult audit = AuditLog::verify();
	QVERIFY2(audit.ok(), audit.toJson().constData());
}

void test_service_damaged_extensions::newCertificateDecodes_data()
{
	QTest::addColumn<QString>("line");
	for (const char *name : { "keyUsage", "extendedKeyUsage",
			"subjectAltName", "crlDistributionPoints" })
		QTest::newRow(name) << QString("%1=DER:05:00").arg(name);
}

/* Every check of the names and the usage reads the extensions of the new
 * certificate: one that does not decode was not checked and was signed */
void test_service_damaged_extensions::newCertificateDecodes()
{
	QFETCH(QString, line);
	pki_x509 *ca = importCa(cert(nullptr, "good CA", true));
	QVERIFY(ca);
	IssuanceSpec spec = leaf(ca);
	spec.extensions.advanced = line;
	QCOMPARE(codeOf([&]() {
		Database.model<db_x509>()->newCert(ctx, spec);
	}), QString("invalid_extension"));
	QCOMPARE(Store.getAll<pki_x509>().size(), 1);
}

/* OpenSSL accepts such a certificate for no purpose; -1 was taken for yes */
void test_service_damaged_extensions::damagedHasNoPurpose()
{
	pki_x509 crt, good;
	crt.fromPEMbyteArray(cert(raw(NID_key_usage,
		damagedValues()["null"])), "ku.pem");
	QCOMPARE(crt.purposes().size(), 0);
	good.fromPEMbyteArray(cert(nullptr), "good.pem");
	QVERIFY(good.purposes().size() > 0);
}

/* A public key of an unknown algorithm: no JSON Web Key, and no crash */
void test_service_damaged_extensions::unreadableKeyAsJwk()
{
	QByteArray der = QByteArray::fromBase64(cert(nullptr).split('-')[10]);
	QVERIFY(der.size() > 100);
	/* id-ecPublicKey 1.2.840.10045.2.1 becomes ...2.9 */
	int at = der.indexOf(QByteArray::fromHex("2a8648ce3d0201"));
	QVERIFY(at > 0);
	der[at + 6] = 9;
	importAndRead({ { "key", "-----BEGIN CERTIFICATE-----\n" +
		der.toBase64() + "\n-----END CERTIFICATE-----\n" } });
	QList<pki_x509 *> all = Store.getAll<pki_x509>();
	QCOMPARE(all.size(), 1);
	QVERIFY(!all[0]->getPubKey());
	QVERIFY(Database.model<db_x509>()->exportFlags(all[0]) & F_JWK);
	QCOMPARE(codeOf([&]() {
		QJsonObject json;
		all[0]->fillJWK(json, pki_export::by_id(42));
	}), QString("format_not_applicable"));
}

/* A key usage that does not decode was dropped without a word */
void test_service_damaged_extensions::keyUsageStaysInTemplate()
{
	pki_x509 crt;
	crt.fromPEMbyteArray(cert(raw(NID_key_usage,
		damagedValues()["null"])), "ku.pem");
	extList notPorted;
	TemplateSpec t = TemplateSpec::fromObject(&crt, &notPorted);
	QVERIFY2(t.extensions.keyUsage.isEmpty(),
		CCHAR(t.extensions.keyUsage.join(",")));
	QVERIFY2(t.extensions.advanced.contains("05:00") ||
		!notPorted.isEmpty(), CCHAR(t.extensions.advanced));
}

void test_service_damaged_extensions::longOid_data()
{
	QTest::addColumn<int>("arcs");
	/* 511 characters fit into the former buffer; OpenSSL writes an OID
	 * of up to 586 bytes, d2i takes any length */
	for (int arcs : { 1, 126, 127, 128, 130, 500, 585, 586, 2000 })
		QTest::addRow("%d arcs", arcs) << arcs;
}

/* GREPORTS-1: up to 1.8 KB of the stack were in the report */
void test_service_damaged_extensions::longOid()
{
	QFETCH(int, arcs);
	/* 1.2 and arcs times 127 (one byte each) */
	QByteArray body = QByteArray(1, 0x2a) + QByteArray(arcs, 0x7f);
	QByteArray der(1, 0x06);
	if (body.size() < 0x80)
		der += char(body.size());
	else
		der += QByteArray(1, char(0x82)) + char(body.size() >> 8) +
			char(body.size() & 0xff);
	der += body;
	const unsigned char *p = (const unsigned char *)der.constData();
	ASN1_OBJECT *o = d2i_ASN1_OBJECT(nullptr, &p, der.size());
	QVERIFY(o);
	QString want = "1.2" + QString(".127").repeated(arcs);
	QCOMPARE(OBJ_obj2QString(o, 1), arcs > 585 ? QString() : want);
	if (arcs > 585)
		want = "<INVALID>";

	ASN1_OCTET_STRING *s = ASN1_OCTET_STRING_new();
	ASN1_OCTET_STRING_set(s, (const unsigned char *)"\5\0", 2);
	X509_EXTENSION *e = X509_EXTENSION_create_by_OBJ(nullptr, o, 0, s);
	ASN1_OCTET_STRING_free(s);
	ASN1_OBJECT_free(o);
	QByteArray pem = cert(e);
	pki_x509 crt;
	crt.fromPEMbyteArray(pem, "oid.pem");
	QJsonArray exts = JsonReport::certificate(&crt)["extensions"].toArray();
	QCOMPARE(exts.size(), 1);
	QCOMPARE(exts[0].toObject()["oid"].toString(), want);
	importAndRead({ { "long OID", pem } });
}

XCA_SERVICE_TEST_MAIN(test_service_damaged_extensions)
#include "test_service_damaged_extensions.moc"
