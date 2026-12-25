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
#include "lib/json_report.h"
#include "lib/pki_crl.h"
#include "lib/pki_temp.h"
#include "lib/pki_x509.h"
#include "lib/pki_x509req.h"
#include "lib/template.h"
#include "lib/x509v3ext.h"

#include "ServiceTestCase.h"

class test_service_damaged_extensions : public ServiceTestCase
{
	Q_OBJECT

	ServiceContext ctx{ ServiceContext::cli, "os:service-test" };

	/* the extension of nid with these bytes as its value */
	static X509_EXTENSION *raw(int nid, const QByteArray &value);
	static QByteArray cert(X509_EXTENSION *ext, const char *cn = "damaged",
			bool ca = false);
	static QByteArray request(X509_EXTENSION *ext, X509_ATTRIBUTE *att);
	/* imports pem; a stored object is read afterwards, also from the
	 * reopened database */
	void importAndRead(const QByteArray &pem);
	template <class Db, class Pki> void readAll();

  private slots:
	void certificate_data();
	void certificate();
	void csr_data();
	void csr();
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
				const char *cn, bool ca)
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
	X509_add_ext(x, ext, -1);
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

void test_service_damaged_extensions::importAndRead(const QByteArray &pem)
{
	ImportSpec spec;
	spec.data = pem;
	spec.dataName = "damaged.pem";
	QString error;
	try {
		if (Database.importItems(ctx, spec).created.isEmpty())
			error = "nothing imported";
	} catch (errorEx &err) {
		error = err.getString();
		QVERIFY(!error.isEmpty());
	}
	if (!error.isEmpty()) {
		/* refused: the message names the file, nothing is stored */
		for (const QString &m : ServiceViolations::take())
			QVERIFY2(m.contains("damaged.pem"), CCHAR(m));
		QCOMPARE(Store.getAll<pki_base>().size(), 0);
		return;
	}
	try {
		readAll<db_x509, pki_x509>();
		readAll<db_x509req, pki_x509req>();
		readAll<db_crl, pki_crl>();
		reopenDatabase();
		QCOMPARE(Store.getAll<pki_base>().size(), 1);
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

static void extensionRows()
{
	QTest::addColumn<int>("nid");
	QTest::addColumn<QByteArray>("value");
	for (int nid : decodedNids()) {
		for (auto i = damagedValues().begin();
				i != damagedValues().end(); ++i)
			QTest::addRow("%s %s", OBJ_nid2sn(nid),
				CCHAR(i.key())) << nid << i.value();
	}
}

void test_service_damaged_extensions::certificate_data()
{
	extensionRows();
}

void test_service_damaged_extensions::certificate()
{
	QFETCH(int, nid);
	QFETCH(QByteArray, value);
	importAndRead(cert(raw(nid, value)));
}

void test_service_damaged_extensions::csr_data()
{
	extensionRows();
}

void test_service_damaged_extensions::csr()
{
	QFETCH(int, nid);
	QFETCH(QByteArray, value);
	importAndRead(request(raw(nid, value), nullptr));
}

void test_service_damaged_extensions::crl_data()
{
	QTest::addColumn<int>("nid");
	QTest::addColumn<bool>("entry");
	QTest::addColumn<QByteArray>("value");
	for (auto i = damagedValues().begin(); i != damagedValues().end(); ++i) {
		for (int nid : { NID_crl_number, NID_delta_crl,
				NID_authority_key_identifier,
				NID_issuing_distribution_point })
			QTest::addRow("%s %s", OBJ_nid2sn(nid), CCHAR(i.key()))
				<< nid << false << i.value();
		for (int nid : { NID_crl_reason, NID_invalidity_date,
				NID_certificate_issuer })
			QTest::addRow("entry %s %s", OBJ_nid2sn(nid),
				CCHAR(i.key())) << nid << true << i.value();
	}
}

void test_service_damaged_extensions::crl()
{
	QFETCH(int, nid);
	QFETCH(bool, entry);
	QFETCH(QByteArray, value);

	X509_EXTENSION *ext = raw(nid, value);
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
	importAndRead(pem.byteArray());
}

void test_service_damaged_extensions::csrAttribute_data()
{
	QTest::addColumn<int>("nid");
	QTest::addColumn<int>("type");
	for (int nid : { NID_pkcs9_challengePassword,
			NID_pkcs9_unstructuredName, NID_pkcs9_contentType }) {
		QTest::addRow("%s NULL", OBJ_nid2sn(nid)) << nid << V_ASN1_NULL;
		QTest::addRow("%s BOOLEAN", OBJ_nid2sn(nid))
			<< nid << V_ASN1_BOOLEAN;
		QTest::addRow("%s OBJECT", OBJ_nid2sn(nid))
			<< nid << V_ASN1_OBJECT;
		QTest::addRow("%s INTEGER", OBJ_nid2sn(nid))
			<< nid << V_ASN1_INTEGER;
		QTest::addRow("%s SEQUENCE", OBJ_nid2sn(nid))
			<< nid << V_ASN1_SEQUENCE;
	}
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
	QFETCH(int, type);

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
	importAndRead(pem);
	pki_x509req req;
	req.fromPEMbyteArray(pem, "attribute.pem");
	/* the value as in the JSON report: '#' and its DER */
	QCOMPARE(req.getAttribute(nid),
		"#" + QString::fromLatin1(value.toHex()).toUpper());
}

void test_service_damaged_extensions::otherName_data()
{
	QTest::addColumn<int>("nid");
	QTest::addColumn<int>("type");
	for (int nid : { NID_subject_alt_name, NID_issuer_alt_name,
			NID_name_constraints }) {
		QTest::addRow("%s NULL", OBJ_nid2sn(nid)) << nid << V_ASN1_NULL;
		QTest::addRow("%s BOOLEAN", OBJ_nid2sn(nid))
			<< nid << V_ASN1_BOOLEAN;
		QTest::addRow("%s OBJECT", OBJ_nid2sn(nid))
			<< nid << V_ASN1_OBJECT;
		QTest::addRow("%s SEQUENCE", OBJ_nid2sn(nid))
			<< nid << V_ASN1_SEQUENCE;
		QTest::addRow("%s UTF8String", OBJ_nid2sn(nid))
			<< nid << V_ASN1_UTF8STRING;
	}
}

/* GCONFINJECT-3: also valid certificates have an otherName that is no
 * string. The template keeps the extension byte for byte. */
void test_service_damaged_extensions::otherName()
{
	QFETCH(int, nid);
	QFETCH(int, type);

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
	importAndRead(pem);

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

void test_service_damaged_extensions::damagedCaLimits_data()
{
	QTest::addColumn<int>("nid");
	for (int nid : { NID_name_constraints, NID_ext_key_usage }) {
		QTest::addRow("%s", OBJ_nid2sn(nid)) << nid;
	}
}

/* A limit of the CA that does not decode is no missing limit: nothing is
 * issued under it */
void test_service_damaged_extensions::damagedCaLimits()
{
	QFETCH(int, nid);
	BioByteArray keyPem;
	PEM_write_bio_PrivateKey(keyPem, testKey(), nullptr, nullptr, 0,
			nullptr, nullptr);
	ImportSpec in;
	in.data = cert(raw(nid, damagedValues()["null"]), "limited CA", true) +
			keyPem.byteArray();
	in.dataName = "ca.pem";
	Database.importItems(ctx, in);
	QCOMPARE(Store.getAll<pki_x509>().size(), 1);
	pki_x509 *ca = Store.getAll<pki_x509>().first();
	QVERIFY(ca->getRefKey());

	IssuanceSpec spec;
	spec.name = "leaf";
	spec.subject.addEntryByNid(NID_commonName, "leaf");
	spec.key = Database.model<db_key>()->newKey(ctx,
			keyjob("EC:prime256v1"), "leaf key");
	spec.signer = ca;
	spec.notBefore = a1time(QDateTime::currentDateTimeUtc());
	spec.notAfter = a1time(QDateTime::currentDateTimeUtc().addSecs(3600));
	spec.hashAlgo = digest(NID_sha256);
	spec.extensions.basicCA = ExtensionSpec::bc_not_ca;
	QString code, text;
	try {
		Database.model<db_x509>()->newCert(ctx, spec);
	} catch (serviceError &err) {
		code = err.code;
		text = err.getString();
	}
	QCOMPARE(code, nid == NID_name_constraints ?
		"name_constraints_violation" : "eku_not_in_issuer");
	QVERIFY2(text.contains("limited CA"), CCHAR(text));
	QCOMPARE(Store.getAll<pki_x509>().size(), 1);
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
	importAndRead(pem);
}

XCA_SERVICE_TEST_MAIN(test_service_damaged_extensions)
#include "test_service_damaged_extensions.moc"
