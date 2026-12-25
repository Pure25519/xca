/* vi: set sw=4 ts=4:
 *
 * The details dialog shows a certificate whose basicConstraints does not
 * decode and a request whose attribute is no string (BTD-345). The second
 * one ended the GUI, as did a public key of an unknown algorithm; of the
 * first only the list and the reports did.
 */

#include <QLabel>

#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include "lib/BioByteArray.h"
#include "lib/pki_x509.h"
#include "lib/pki_x509req.h"
#include "ui_CertDetail.h"
#include "widgets/CertDetail.h"
#include "widgets/MainWindow.h"

#include "main.h"

void test_main::damagedCertificateDetails()
{
	EVP_PKEY *key = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
	X509 *x = X509_new();
	X509_set_version(x, X509_VERSION_3);
	ASN1_INTEGER_set(X509_get_serialNumber(x), 345);
	X509_set_pubkey(x, key);
	X509_gmtime_adj(X509_getm_notBefore(x), 0);
	X509_gmtime_adj(X509_getm_notAfter(x), 86400);
	ASN1_OCTET_STRING *null = ASN1_OCTET_STRING_new();
	ASN1_OCTET_STRING_set(null, (const unsigned char *)"\5\0", 2);
	X509_EXTENSION *ext = X509_EXTENSION_create_by_NID(nullptr,
			NID_basic_constraints, 0, null);
	X509_add_ext(x, ext, -1);
	X509_EXTENSION_free(ext);
	ASN1_OCTET_STRING_free(null);
	X509_sign(x, key, EVP_sha256());
	BioByteArray pem;
	PEM_write_bio_X509(pem, x);
	X509_free(x);
	EVP_PKEY_free(key);

	pki_x509 cert("damaged");
	cert.fromPEMbyteArray(pem.byteArray(), "damaged.pem");
	CertDetail dlg(mainwin);
	dlg.setX509super(&cert);
	QCOMPARE(dlg.windowTitle().isEmpty(), false);
}

/* A public key of an unknown algorithm: the dialog says that there is none.
 * It wrote the name of the certificate through a null pointer. */
void test_main::unreadableKeyDetails()
{
	EVP_PKEY *key = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
	X509 *x = X509_new();
	X509_set_version(x, X509_VERSION_3);
	X509_set_pubkey(x, key);
	X509_gmtime_adj(X509_getm_notBefore(x), 0);
	X509_gmtime_adj(X509_getm_notAfter(x), 86400);
	X509_sign(x, key, EVP_sha256());
	EVP_PKEY_free(key);
	unsigned char *buf = nullptr;
	int len = i2d_X509(x, &buf);
	QByteArray der((const char *)buf, len);
	OPENSSL_free(buf);
	X509_free(x);
	/* id-ecPublicKey 1.2.840.10045.2.1 becomes ...2.9 */
	int at = der.indexOf(QByteArray::fromHex("2a8648ce3d0201"));
	QVERIFY(at > 0);
	der[at + 6] = 9;

	pki_x509 cert("unknown key");
	cert.fromPEMbyteArray("-----BEGIN CERTIFICATE-----\n" + der.toBase64() +
		"\n-----END CERTIFICATE-----\n", "key.pem");
	CertDetail dlg(mainwin);
	dlg.setX509super(&cert);
	QStringList texts;
	for (const QLabel *l : dlg.findChildren<QLabel *>())
		texts << l->text();
	QVERIFY2(texts.contains(CertDetail::tr("Not available")),
		CCHAR(texts.join("|")));
}

void test_main::requestAttributeNoString()
{
	/* unstructuredName: BOOLEAN TRUE */
	static const unsigned char der[] = { 0x30, 0x10, 0x06, 0x09, 0x2a, 0x86,
		0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x02, 0x31, 0x03, 0x01,
		0x01, 0xff };
	const unsigned char *p = der;
	X509_ATTRIBUTE *att = d2i_X509_ATTRIBUTE(nullptr, &p, sizeof der);
	QVERIFY(att);
	EVP_PKEY *key = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
	X509_REQ *r = X509_REQ_new();
	X509_REQ_set_pubkey(r, key);
	X509_REQ_add1_attr(r, att);
	X509_ATTRIBUTE_free(att);
	X509_REQ_sign(r, key, EVP_sha256());
	BioByteArray pem;
	PEM_write_bio_X509_REQ(pem, r);
	X509_REQ_free(r);
	EVP_PKEY_free(key);

	pki_x509req req("attribute");
	req.fromPEMbyteArray(pem.byteArray(), "attribute.pem");
	CertDetail dlg(mainwin);
	dlg.setX509super(&req);
	QStringList texts;
	for (const QLabel *l : dlg.findChildren<QLabel *>())
		texts << l->text();
	QVERIFY2(texts.contains("#0101FF"), CCHAR(texts.join("|")));
}
