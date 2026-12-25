/* vi: set sw=4 ts=4:
 *
 * Values of foreign certificates and requests stay values (BTD-369).
 * The path is the one of "Transform > Template" and "Similar
 * certificate": TemplateSpec::fromObject, newTemplate, applyTo, newCert.
 * The existing template tests used harmless names only and compared no
 * DER with the source, so a value that left its value, or was expanded
 * by NCONF, went unnoticed.
 */

#include <functional>

#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include "lib/audit.h"
#include "lib/database_model.h"
#include "lib/db_key.h"
#include "lib/db_temp.h"
#include "lib/db_x509.h"
#include "lib/exception.h"
#include "lib/func_base.h"
#include "lib/issuance.h"
#include "lib/pki_temp.h"
#include "lib/pki_x509.h"
#include "lib/pki_x509req.h"
#include "lib/template.h"
#include "lib/BioByteArray.h"

#include <QBuffer>
#include "ServiceTestCase.h"

/* breaks out of a section and asks for a CA */
static const char inject[] = "x\n[default]\n"
	"basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n[z]";
/* expanded by NCONF to the value of the variable */
static const char envRef[] = "http://x.example/$ENV::BXC_369_PROBE";
static const char envValue[] = "Probe-Value-369";

class test_service_foreign_values : public ServiceTestCase
{
	Q_OBJECT

	ServiceContext ctx{ ServiceContext::cli, "os:service-test" };

	static x509name dn(const QString &cn)
	{
		x509name n;
		n.addEntryByNid(NID_commonName, cn);
		return n;
	}
	pki_key *key(const QString &name)
	{
		return Database.model<db_key>()->newKey(ctx,
			keyjob("EC:prime256v1"), name);
	}
	IssuanceSpec baseSpec(const QString &cn, pki_key *k)
	{
		IssuanceSpec spec;
		spec.name = cn;
		spec.subject = dn(cn);
		spec.key = k;
		spec.notBefore = a1time(QDateTime::currentDateTimeUtc());
		spec.notAfter = a1time(
			QDateTime::currentDateTimeUtc().addDays(30));
		spec.hashAlgo = digest(NID_sha256);
		return spec;
	}
	pki_x509 *root()
	{
		IssuanceSpec spec = baseSpec("BTD-369 CA", key("ca key"));
		spec.extensions.basicCA = ExtensionSpec::bc_ca;
		spec.extensions.keyUsage << "keyCertSign" << "cRLSign";
		return Database.model<db_x509>()->newCert(ctx, spec);
	}
	static QByteArray der(const X509 *x, int nid)
	{
		int i = X509_get_ext_by_NID(x, nid, -1);
		if (i < 0)
			return QByteArray();
		unsigned char *p = nullptr;
		int len = i2d_X509_EXTENSION(
			const_cast<X509_EXTENSION *>(X509_get_ext(x, i)), &p);
		QByteArray ret((const char *)p, len);
		OPENSSL_free(p);
		return ret;
	}
	static QByteArray certDer(const X509 *x)
	{
		unsigned char *p = nullptr;
		int len = i2d_X509(const_cast<X509 *>(x), &p);
		QByteArray ret((const char *)p, len);
		OPENSSL_free(p);
		return ret;
	}
	/* a foreign certificate or request with the one extension */
	pki_x509super *foreign(bool request, int nid, void *value);
	static void expectInvalid(std::function<void()> call);

  private slots:
	void foreignValue_data();
	void foreignValue();
	void configRefused_data();
	void configRefused();
	void configAccepted_data();
	void configAccepted();
	void hiddenLine_data();
	void hiddenLine();
	void requestCa_data();
	void requestCa();
	void caOnlyWhenAsked_data();
	void caOnlyWhenAsked();
	void planned();
	void copyCn_data();
	void copyCn();
	void opensslExport();
};

static GENERAL_NAME *dirName(const char *value)
{
	X509_NAME *n = X509_NAME_new();
	/* description: a CN holds 64 characters only, too few */
	int ok = X509_NAME_add_entry_by_NID(n, NID_description,
		MBSTRING_UTF8, (const unsigned char *)value, -1, -1, 0);
	Q_ASSERT(ok);
	Q_UNUSED(ok);
	GENERAL_NAME *g = GENERAL_NAME_new();
	g->type = GEN_DIRNAME;
	g->d.directoryName = n;
	return g;
}

static GENERAL_NAME *uri(const char *text)
{
	ASN1_IA5STRING *s = ASN1_IA5STRING_new();
	ASN1_STRING_set1_string(s, text);
	GENERAL_NAME *g = GENERAL_NAME_new();
	g->type = GEN_URI;
	g->d.uniformResourceIdentifier = s;
	return g;
}

static GENERAL_NAMES *names(std::initializer_list<GENERAL_NAME *> list)
{
	GENERAL_NAMES *s = sk_GENERAL_NAME_new_null();
	for (GENERAL_NAME *g : list)
		sk_GENERAL_NAME_push(s, g);
	return s;
}

/* The extension values of the sources, built with the OpenSSL API: no
 * configuration text is involved */
static void *foreignExtension(const QString &which, int *nid)
{
	if (which == "san-dirName" || which == "ian-dirName") {
		*nid = which.startsWith("san") ? NID_subject_alt_name :
						 NID_issuer_alt_name;
		return names({ dirName(inject) });
	}
	if (which == "san-uri-env-comma") {
		*nid = NID_subject_alt_name;
		return names({ uri("http://x.example/a,b/$ENV::BXC_369_PROBE"),
			uri(envRef) });
	}
	if (which == "aia-dirName" || which == "aia-env") {
		*nid = NID_info_access;
		AUTHORITY_INFO_ACCESS *aia = sk_ACCESS_DESCRIPTION_new_null();
		for (int i = 0; i < 2; i++) {
			ACCESS_DESCRIPTION *d = ACCESS_DESCRIPTION_new();
			ASN1_OBJECT_free(d->method);
			d->method = OBJ_nid2obj(NID_ad_OCSP);
			GENERAL_NAME_free(d->location);
			d->location = which == "aia-env" ? uri(envRef) :
				dirName(inject);
			sk_ACCESS_DESCRIPTION_push(aia, d);
		}
		return aia;
	}
	if (which.startsWith("crldp")) {
		*nid = NID_crl_distribution_points;
		CRL_DIST_POINTS *points = sk_DIST_POINT_new_null();
		DIST_POINT *p = DIST_POINT_new();
		p->distpoint = DIST_POINT_NAME_new();
		if (which == "crldp-relativename") {
			p->distpoint->type = 1;
			p->distpoint->name.relativename =
				sk_X509_NAME_ENTRY_new_null();
			sk_X509_NAME_ENTRY_push(p->distpoint->name.relativename,
				X509_NAME_ENTRY_create_by_NID(nullptr,
					NID_description, MBSTRING_UTF8,
					(const unsigned char *)inject, -1));
		} else {
			p->distpoint->type = 0;
			p->distpoint->name.fullname = names({ uri(
				which == "crldp-env" ? envRef :
					"http://pki.lab/ca.crl") });
			if (which == "crldp-crlissuer")
				p->CRLissuer = names({ dirName(inject) });
		}
		sk_DIST_POINT_push(points, p);
		return points;
	}
	/* certificate policies with CPS and user notice */
	*nid = NID_certificate_policies;
	CERTIFICATEPOLICIES *pols = sk_POLICYINFO_new_null();
	POLICYINFO *pol = POLICYINFO_new();
	ASN1_OBJECT_free(pol->policyid);
	pol->policyid = OBJ_txt2obj("1.3.6.1.4.1.99999.1", 1);
	pol->qualifiers = sk_POLICYQUALINFO_new_null();
	POLICYQUALINFO *q = POLICYQUALINFO_new();
	if (which == "cps-env") {
		q->pqualid = OBJ_nid2obj(NID_id_qt_cps);
		q->d.cpsuri = ASN1_IA5STRING_new();
		ASN1_STRING_set1_string(q->d.cpsuri, envRef);
	} else {
		q->pqualid = OBJ_nid2obj(NID_id_qt_unotice);
		q->d.usernotice = USERNOTICE_new();
		q->d.usernotice->exptext = ASN1_UTF8STRING_new();
		ASN1_STRING_set1_string(q->d.usernotice->exptext,
			which == "notice-env" ? envRef : inject);
	}
	sk_POLICYQUALINFO_push(pol->qualifiers, q);
	sk_POLICYINFO_push(pols, pol);
	return pols;
}

pki_x509super *test_service_foreign_values::foreign(bool request, int nid,
			void *value)
{
	EVP_PKEY *k = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
	X509_EXTENSION *ext = X509V3_EXT_i2d(nid, 0, value);
	Q_ASSERT(k && ext);
	X509_NAME *n = X509_NAME_new();
	X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC,
		(const unsigned char *)"foreign.example", -1, -1, 0);
	BioByteArray pem;
	pki_x509super *obj;

	if (request) {
		X509_REQ *req = X509_REQ_new();
		X509_REQ_set_pubkey(req, k);
		X509_REQ_set_subject_name(req, n);
		STACK_OF(X509_EXTENSION) *exts = sk_X509_EXTENSION_new_null();
		sk_X509_EXTENSION_push(exts, ext);
		X509_REQ_add_extensions(req, exts);
		sk_X509_EXTENSION_free(exts);
		X509_REQ_sign(req, k, EVP_sha256());
		PEM_write_bio_X509_REQ(pem, req);
		X509_REQ_free(req);
		obj = new pki_x509req("foreign request");
	} else {
		X509 *x = X509_new();
		X509_set_version(x, X509_VERSION_3);
		ASN1_INTEGER_set(X509_get_serialNumber(x), 369);
		X509_set_pubkey(x, k);
		X509_set_subject_name(x, n);
		X509_set_issuer_name(x, n);
		X509_gmtime_adj(X509_getm_notBefore(x), 0);
		X509_gmtime_adj(X509_getm_notAfter(x), 86400);
		X509_add_ext(x, ext, -1);
		X509_sign(x, k, EVP_sha256());
		PEM_write_bio_X509(pem, x);
		X509_free(x);
		obj = new pki_x509("foreign certificate");
	}
	X509_NAME_free(n);
	X509_EXTENSION_free(ext);
	EVP_PKEY_free(k);
	obj->fromPEMbyteArray(pem.byteArray(), "foreign.pem");
	return obj;
}

void test_service_foreign_values::expectInvalid(std::function<void()> call)
{
	QString code;
	try {
		call();
	} catch (serviceError &e) {
		code = e.code;
	}
	QCOMPARE(code, QString("invalid_extension"));
}

void test_service_foreign_values::foreignValue_data()
{
	QTest::addColumn<bool>("request");
	for (const char *which : { "san-dirName", "ian-dirName",
			"aia-dirName", "crldp-crlissuer", "crldp-relativename",
			"san-uri-env-comma", "aia-env", "crldp-env", "cps-env",
			"notice-inject", "notice-env" }) {
		QTest::addRow("%s certificate", which) << false;
		QTest::addRow("%s request", which) << true;
	}
}

/* The issued certificate carries the source's extension byte for byte:
 * nothing added, nothing expanded, nothing changed */
void test_service_foreign_values::foreignValue()
{
	QFETCH(bool, request);
	qputenv("BXC_369_PROBE", envValue);
	const QString which = QString(QTest::currentDataTag()).section(' ', 0, 0);

	int nid = 0;
	void *value = foreignExtension(which, &nid);
	pki_x509super *src = foreign(request, nid, value);
	ASN1_item_free((ASN1_VALUE *)value,
		ASN1_ITEM_ptr(X509V3_EXT_get_nid(nid)->it));
	extList el = src->getV3ext();
	QCOMPARE(el.size(), 1);
	X509_EXTENSION *want = el[0].get();
	unsigned char *p = nullptr;
	int len = i2d_X509_EXTENSION(want, &p);
	QByteArray wanted((const char *)p, len);
	OPENSSL_free(p);
	X509_EXTENSION_free(want);

	TemplateSpec t = TemplateSpec::fromObject(src);
	delete src;
	t.name = which;
	pki_temp *temp = Database.model<db_temp>()->newTemplate(ctx, t);
	QVERIFY(temp);

	pki_x509 *ca = root();
	QVERIFY(ca);
	IssuanceSpec spec = baseSpec("leaf", key("leaf key"));
	a1time from = spec.notBefore, to = spec.notAfter;
	TemplateSpec::fromTemplate(temp).applyTo(spec);
	/* the period of the source does not matter here */
	spec.notBefore = from;
	spec.notAfter = to;
	spec.validity = IsoDuration();
	spec.extensions.netscape = false;
	spec.subject = dn("leaf");
	spec.signer = ca;
	pki_x509 *cert = Database.model<db_x509>()->newCert(ctx, spec);
	QVERIFY(cert);
	const X509 *x = cert->getCert();

	QCOMPARE(der(x, nid), wanted);
	QCOMPARE(X509_get_ext_count(x), 1);
	QVERIFY(!(X509_get_extension_flags(const_cast<X509 *>(x)) & EXFLAG_CA));
	QVERIFY(!certDer(x).contains(envValue));
}

void test_service_foreign_values::configRefused_data()
{
	QTest::addColumn<QString>("text");
	QTest::newRow("env") << "nsComment=$ENV::BXC_369_PROBE";
	QTest::newRow("env braces") << "nsComment=${ENV::BXC_369_PROBE}";
	QTest::newRow("env in section") <<
		"nsComment=a\n[ENV]\nx=$BXC_369_PROBE";
	QTest::newRow("local variable") << "a=b\nnsComment=$a";
	QTest::newRow("include") << ".include /etc/hostname";
	QTest::newRow("include =") << "  .include=/etc/hostname";
	QTest::newRow("include in section") << "x::.include /etc/hostname";
	QTest::newRow("include continued") << ".inc\\\nlude /etc/hostname";
	QTest::newRow("include after BOM") <<
		QString::fromLatin1("\xef\xbb\xbf.include /etc/hostname");
	QTest::newRow("pragma") << ".pragma dollarid:true";
	QTest::newRow("lone CR") << "nsComment=a\r.include /etc/hostname";
	QTest::newRow("not Latin-1") << QString("nsComment=a") + QChar(0x20ac);
}

void test_service_foreign_values::configRefused()
{
	QFETCH(QString, text);
	qputenv("BXC_369_PROBE", envValue);
	ExtensionSpec e;
	e.advanced = text;
	X509V3_CTX v3{};
	X509V3_set_ctx(&v3, nullptr, nullptr, nullptr, nullptr, 0);
	expectInvalid([&] { e.advancedExts(&v3); });
}

void test_service_foreign_values::configAccepted_data()
{
	QTest::addColumn<QString>("text");
	QTest::addColumn<QString>("value");
	QTest::newRow("escaped dollar") << "nsComment=a \\$ENV::x" <<
		"a $ENV::x";
	QTest::newRow("quoted dollar") << "nsComment='a $b'" << "a $b";
	QTest::newRow("comment") << "# $ENV::x .include\nnsComment=c" << "c";
	QTest::newRow("section") <<
		"nsComment=d\n[unused]\nx=1\n" << "d";
}

void test_service_foreign_values::configAccepted()
{
	QFETCH(QString, text);
	QFETCH(QString, value);
	ExtensionSpec e;
	e.advanced = text;
	X509V3_CTX v3{};
	X509V3_set_ctx(&v3, nullptr, nullptr, nullptr, nullptr, 0);
	extList el = e.advancedExts(&v3);
	QCOMPARE(el.size(), 1);
	const ASN1_OCTET_STRING *d = el[0].getData();
	const unsigned char *p = ASN1_STRING_get0_data(d);
	ASN1_IA5STRING *s = d2i_ASN1_IA5STRING(nullptr, &p,
				(long)ASN1_STRING_get_length(d));
	QVERIFY(s);
	QCOMPARE(asn1ToQString(s), value);
	ASN1_IA5STRING_free(s);
}

/* OpenSSL reads lines in chunks of 510 bytes. A comment line of about
 * that length, ending in a backslash and CR LF, ended the line for
 * OpenSSL where the check joined the next one: that line was parsed
 * unchecked */
void test_service_foreign_values::hiddenLine_data()
{
	QTest::addColumn<QString>("text");
	for (const char *eol : { "\r\n", "\n" }) {
		for (int len = 500; len <= 520; len++) {
			const QString first = "#" + QString(len - 2 -
				(int)qstrlen(eol), 'x') + "\\" + eol;
			const char *kind = eol[0] == '\r' ? "CRLF" : "LF";
			QTest::addRow("%s %d variable", kind, len) <<
				first + "nsComment=$ENV::BXC_369_PROBE";
			QTest::addRow("%s %d include", kind, len) <<
				first + ".include /etc/hostname";
		}
	}
}

void test_service_foreign_values::hiddenLine()
{
	QFETCH(QString, text);
	qputenv("BXC_369_PROBE", envValue);
	ExtensionSpec e;
	e.advanced = text;
	X509V3_CTX v3{};
	X509V3_set_ctx(&v3, nullptr, nullptr, nullptr, nullptr, 0);
	expectInvalid([&] { e.advancedExts(&v3); });
}

void test_service_foreign_values::requestCa_data()
{
	QTest::addColumn<int>("basic");
	QTest::addColumn<QString>("code");
	QTest::newRow("CA") << (int)ExtensionSpec::bc_ca << QString();
	QTest::newRow("not a CA") << (int)ExtensionSpec::bc_not_ca <<
		"csr_keycertsign_not_ca";
}

/* A sub-CA request with cA=TRUE, its extensions taken over */
void test_service_foreign_values::requestCa()
{
	QFETCH(int, basic);
	QFETCH(QString, code);
	BASIC_CONSTRAINTS *bc = BASIC_CONSTRAINTS_new();
	bc->ca = 1;
	pki_x509super *src = foreign(true, NID_basic_constraints, bc);
	BASIC_CONSTRAINTS_free(bc);

	pki_x509 *ca = root();
	QVERIFY(ca);
	IssuanceSpec spec = baseSpec("sub CA", nullptr);
	spec.request = dynamic_cast<pki_x509req *>(src);
	spec.signer = ca;
	spec.copyRequestExtensions = true;
	spec.extensions.basicCA = (ExtensionSpec::basicConstraints)basic;
	spec.extensions.keyUsage << "keyCertSign" << "cRLSign";

	QString got;
	pki_x509 *cert = nullptr;
	try {
		cert = Database.model<db_x509>()->newCert(ctx, spec);
	} catch (serviceError &err) {
		got = err.code;
	}
	delete src;
	QCOMPARE(got, code);
	if (!code.isEmpty())
		return;
	QVERIFY(cert);
	const X509 *x = cert->getCert();
	int first = X509_get_ext_by_NID(x, NID_basic_constraints, -1);
	QVERIFY(first >= 0);
	QCOMPARE(X509_get_ext_by_NID(x, NID_basic_constraints, first), -1);
	QVERIFY(X509_get_extension_flags(const_cast<X509 *>(x)) & EXFLAG_CA);
}

void test_service_foreign_values::caOnlyWhenAsked_data()
{
	QTest::addColumn<int>("basic");
	QTest::addColumn<QString>("advanced");
	QTest::newRow("absent") << (int)ExtensionSpec::bc_absent <<
		"basicConstraints=critical,CA:TRUE";
	QTest::newRow("DER") << (int)ExtensionSpec::bc_absent <<
		"2.5.29.19=critical,DER:30:03:01:01:FF";
}

void test_service_foreign_values::caOnlyWhenAsked()
{
	QFETCH(int, basic);
	QFETCH(QString, advanced);
	pki_x509 *ca = root();
	QVERIFY(ca);
	IssuanceSpec spec = baseSpec("leaf", key("leaf key"));
	spec.signer = ca;
	spec.extensions.basicCA = (ExtensionSpec::basicConstraints)basic;
	spec.extensions.advanced = advanced;
	int before = Store.getAll<pki_x509>().size();
	expectInvalid([&] { Database.model<db_x509>()->newCert(ctx, spec); });
	QCOMPARE(Store.getAll<pki_x509>().size(), before);
}

/* --plan lists what an issuance would put into the certificate */
void test_service_foreign_values::planned()
{
	pki_x509 *ca = root();
	QVERIFY(ca);
	IssuanceSpec spec = baseSpec("leaf", key("leaf key"));
	spec.signer = ca;
	spec.extensions.basicCA = ExtensionSpec::bc_not_ca;
	spec.extensions.subjectKeyId = true;
	spec.extensions.advanced = "nsComment=planned";
	int before = Store.getAll<pki_x509>().size();
	extList plan = Database.model<db_x509>()->plannedExtensions(spec);
	QCOMPARE(Store.getAll<pki_x509>().size(), before);
	pki_x509 *cert = Database.model<db_x509>()->newCert(ctx, spec);
	QVERIFY(cert);
	QCOMPARE(plan.size(), X509_get_ext_count(cert->getCert()));
	for (int i = 0; i < plan.size(); i++)
		QCOMPARE(plan[i].getValue(), x509v3ext(
			X509_get_ext(cert->getCert(), i)).getValue());
}

/* DNS:copycn gives one name per CN; a CN cannot add names */
void test_service_foreign_values::copyCn_data()
{
	QTest::addColumn<QString>("cn");
	QTest::addColumn<QString>("code");
	QTest::newRow("name") << "plc.example" << QString();
	QTest::newRow("entries") <<
		"plc, DNS:admin.example, IP:10.0.0.1" << "invalid_extension";
	QTest::newRow("entries no space") << "plc,DNS:admin.example"
		<< "invalid_extension";
	/* refused by the name check before */
	QTest::newRow("line break") << "plc\nadmin" << "invalid_dns_name";
}

void test_service_foreign_values::copyCn()
{
	QFETCH(QString, cn);
	QFETCH(QString, code);
	pki_x509 *ca = root();
	QVERIFY(ca);
	IssuanceSpec spec = baseSpec(cn, key("leaf key"));
	spec.name = "leaf";
	spec.signer = ca;
	spec.extensions.subjectAltName = "DNS:copycn";
	if (!code.isEmpty()) {
		QString got;
		try {
			Database.model<db_x509>()->newCert(ctx, spec);
		} catch (serviceError &e) {
			got = e.code;
		}
		QCOMPARE(got, code);
		return;
	}
	pki_x509 *cert = Database.model<db_x509>()->newCert(ctx, spec);
	QVERIFY(cert);
	GENERAL_NAMES *names = (GENERAL_NAMES *)X509_get_ext_d2i(
		cert->getCert(), NID_subject_alt_name, nullptr, nullptr);
	QCOMPARE(sk_GENERAL_NAME_num(names), 1);
	QCOMPARE(asn1ToQString(sk_GENERAL_NAME_value(names, 0)->d.dNSName),
		cn);
	GENERAL_NAMES_free(names);
}

/* "%1" in a name must not receive another part of the OpenSSL config */
void test_service_foreign_values::opensslExport()
{
	pki_x509 *ca = root();
	QVERIFY(ca);
	IssuanceSpec spec = baseSpec("a%1b%2c$ENV::x", key("leaf key"));
	spec.name = "leaf";
	spec.signer = ca;
	spec.extensions.subjectAltName = "URI:http://x.example/%2F";
	pki_x509 *cert = Database.model<db_x509>()->newCert(ctx, spec);
	QVERIFY(cert);
	QBuffer out;
	out.open(QIODevice::WriteOnly);
	cert->opensslConf(out);
	QVERIFY(out.data().contains("a%1b%2c\\$ENV::x"));
	QVERIFY(out.data().contains("http://x.example/%2F"));
	QVERIFY(!out.data().contains("%3"));
}

XCA_SERVICE_TEST_MAIN(test_service_foreign_values)
#include "test_service_foreign_values.moc"
