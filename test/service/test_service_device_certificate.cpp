/* vi: set sw=4 ts=4:
 *
 * DeviceCertificate::check(): which client certificate authenticates a
 * device, and why another one does not (BTD-357).
 */

#include <QSqlError>
#include <QSqlQuery>
#include <QTemporaryDir>

#include <functional>
#include <memory>

#include <openssl/ec.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

#include "lib/audit.h"
#include "lib/database_model.h"
#include "lib/db_key.h"
#include "lib/db_x509.h"
#include "lib/device_certificate.h"
#include "lib/issuance.h"
#include "lib/importexport.h"
#include "lib/pki_evp.h"
#include "lib/pki_x509.h"
#include "ServiceTestCase.h"

using X509Ptr = std::unique_ptr<X509, decltype(&X509_free)>;
using PKeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

class test_service_device_certificate : public ServiceTestCase
{
	Q_OBJECT

	ServiceContext ctx{ ServiceContext::cli, "os:service-test" };

	static db_x509 *certs()
	{
		return Database.model<db_x509>();
	}
	static bool sql(const QString &statement)
	{
		QSqlQuery q;
		if (q.exec(statement))
			return true;
		qCritical() << statement << q.lastError().text();
		return false;
	}
	static pki_x509 *cert(const QString &name)
	{
		return dynamic_cast<pki_x509 *>(certs()->getByName(name));
	}
	static QString id(const QString &name)
	{
		return cert(name)->getSqlItemId().toString();
	}
	static IssuanceSpec caSpec();
	static IssuanceSpec deviceSpec();
	pki_x509 *issue(const QString &name, pki_x509 *signer,
			IssuanceSpec spec, const QString &cn = QString());
	/* Root, Sub below it and the device alice below Sub */
	void chain();
	void revoke(const QString &name, int reason);
	QTemporaryDir dir{};
	int files{};
	/* import what write puts into the file */
	bool import(const std::function<int(BIO *)> &write);
	/* the certificate changed and signed again, imported; without a key
	 * of the database by an issuer nobody knows. Its DER */
	QByteArray reissue(const QString &name, const QString &signer,
			const std::function<void(X509 *)> &edit);
	/* the reason, the code of an error, "<accepted>" */
	static QString check(const QByteArray &der);
	static QString check(const char *name)
	{
		return check(cert(name)->i2d());
	}

  private slots:
	void accepted();
	void otherBytesAreUnknown();
	void sameHashIsNotEnough();
	void nameOfTheIssuerIsNotEnough();
	void issuerWithoutPrivateKeyIsUnknown();
	void selfSignedIsUnknown_data();
	void selfSignedIsUnknown();
	void damagedExtension();
	void dates();
	void caCertificates();
	void keyUsage();
	void revokedIsReadFromTheTable_data();
	void revokedIsReadFromTheTable();
	void issuerRevoked_data();
	void issuerRevoked();
	void replacedGenerationOfTheIssuer_data();
	void replacedGenerationOfTheIssuer();
	void crossSignedIssuer();
	void unreadableGenerationOfTheIssuer();
	void issuerWithNewKey();
	void expiredGenerationReplacesNothing();
	void wrongIssuerOfTheIssuer();
	void issuerIsNoCaByItsExtensions();
	void incompleteDatabase();
	void damagedTable_data();
	void damagedTable();
};

IssuanceSpec test_service_device_certificate::caSpec()
{
	IssuanceSpec spec;
	spec.notBefore = a1time(QDateTime::currentDateTimeUtc().addDays(-2));
	spec.notAfter = a1time(QDateTime::currentDateTimeUtc().addDays(3650));
	spec.extensions.basicCA = ExtensionSpec::bc_ca;
	spec.extensions.basicCritical = true;
	spec.extensions.keyUsage << "keyCertSign" << "cRLSign";
	return spec;
}

IssuanceSpec test_service_device_certificate::deviceSpec()
{
	IssuanceSpec spec;
	spec.notBefore = a1time(QDateTime::currentDateTimeUtc().addDays(-1));
	spec.notAfter = a1time(QDateTime::currentDateTimeUtc().addDays(90));
	spec.extensions.basicCA = ExtensionSpec::bc_not_ca;
	spec.extensions.keyUsage << "digitalSignature";
	return spec;
}

pki_x509 *test_service_device_certificate::issue(const QString &name,
		pki_x509 *signer, IssuanceSpec spec, const QString &cn)
{
	spec.name = name;
	spec.subject.addEntryByNid(NID_commonName, cn.isEmpty() ? name : cn);
	if (!spec.key)
		spec.key = Database.model<db_key>()->newKey(
			keyjob("EC:prime256v1"), name + " key");
	spec.signer = signer;
	spec.hashAlgo = digest(NID_sha256);
	spec.extensions.subjectKeyId = true;
	spec.extensions.authorityKeyId = true;
	return certs()->newCert(ctx, spec);
}

void test_service_device_certificate::chain()
{
	pki_x509 *root = issue("Root", nullptr, caSpec());
	issue("alice", issue("Sub", root, caSpec()), deviceSpec());
}

void test_service_device_certificate::revoke(const QString &name, int reason)
{
	x509rev rev;
	rev.setReason(x509rev::crlreasons().value(reason));
	certs()->revoke(ctx, cert(name), rev);
}

bool test_service_device_certificate::import(
		const std::function<int(BIO *)> &write)
{
	QString file = dir.filePath(QString("import-%1.pem").arg(++files));
	BIO *bio = BIO_new_file(QFile::encodeName(file).constData(), "w");
	bool written = bio && write(bio);
	BIO_free(bio);
	ImportSpec spec;
	spec.files << file;
	if (written)
		Database.importItems(ctx, spec);
	return written;
}

QByteArray test_service_device_certificate::reissue(const QString &name,
		const QString &signer, const std::function<void(X509 *)> &edit)
{
	X509Ptr x(X509_dup(cert(name)->getCert()), X509_free);
	ASN1_INTEGER_set(X509_get_serialNumber(x.get()), 0x2000 + files);
	edit(x.get());
	PKeyPtr key(signer.isEmpty() ? EVP_EC_gen("P-256") :
		dynamic_cast<pki_evp *>(cert(signer)->getRefKey())->decryptKey(),
		EVP_PKEY_free);
	if (signer.isEmpty()) {
		X509_NAME *n = X509_NAME_new();
		X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC,
			(const unsigned char *)"Elsewhere", -1, -1, 0);
		X509_set_issuer_name(x.get(), n);
		X509_NAME_free(n);
	}
	if (!X509_sign(x.get(), key.get(), EVP_sha256()) ||
	    !import([&x](BIO *b) { return PEM_write_bio_X509(b, x.get()); }))
		return QByteArray();
	unsigned char *der = nullptr;
	int len = i2d_X509(x.get(), &der);
	QByteArray out(reinterpret_cast<char *>(der), len);
	OPENSSL_free(der);
	return out;
}

QString test_service_device_certificate::check(const QByteArray &der)
{
	try {
		DeviceCertificate d = DeviceCertificate::check(der);
		if (!d.cert)
			return d.reason;
		return d.reason.isEmpty() && d.cert->i2d() == der ?
			"<accepted>" : "<wrong certificate>";
	} catch (serviceError &err) {
		return err.code;
	}
}

void test_service_device_certificate::accepted()
{
	chain();
	QCOMPARE(check("alice"), QString("<accepted>"));

	/* the certificate a broker renews with */
	IssuanceSpec server = deviceSpec();
	server.extensions.extKeyUsage << "serverAuth";
	issue("broker", cert("Sub"), server);
	QCOMPARE(check("broker"), QString("<accepted>"));

	IssuanceSpec plain = deviceSpec();
	plain.extensions.keyUsage.clear();
	issue("plain", cert("Root"), plain);
	QCOMPARE(check("plain"), QString("<accepted>"));

	/* and after a restart, and next to a revoked one */
	revoke("plain", 1);
	reopenDatabase();
	QCOMPARE(check("alice"), QString("<accepted>"));
	QCOMPARE(check("plain"), QString("revoked"));
}

void test_service_device_certificate::otherBytesAreUnknown()
{
	chain();
	QByteArray der = cert("alice")->i2d();
	QCOMPARE(check(der + '\0'), QString("unknown"));
	QCOMPARE(check(der.left(der.size() - 1)), QString("unknown"));
	QCOMPARE(check(QByteArray()), QString("unknown"));
	der[der.size() - 1] = char(der[der.size() - 1] ^ 1);
	QCOMPARE(check(der), QString("unknown"));
	/* issued here, but deleted */
	der = cert("alice")->i2d();
	QVERIFY(sql("DELETE FROM certs WHERE item=" + id("alice")));
	QCOMPARE(check(der), QString("unknown"));
}

/* the hash of the table has 31 bits: anybody can make a certificate with
 * the hash of another one */
void test_service_device_certificate::sameHashIsNotEnough()
{
	chain();
	issue("bob", cert("Sub"), deviceSpec());
	QByteArray der = cert("alice")->i2d();
	QVERIFY(sql(QString("UPDATE certs SET hash=(SELECT hash FROM certs "
		"WHERE item=%1) WHERE item=%2").arg(id("alice"), id("bob"))));
	QCOMPARE(check(der), QString("<accepted>"));
	QVERIFY(sql("UPDATE certs SET hash=0 WHERE item=" + id("alice")));
	QCOMPARE(check(der), QString("unknown"));
}

/* two CAs of one name; the database says the wrong one is the issuer */
void test_service_device_certificate::nameOfTheIssuerIsNotEnough()
{
	pki_x509 *here = issue("Here", nullptr, caSpec(), "Root");
	pki_x509 *other = issue("Other", nullptr, caSpec(), "Root");
	issue("mallory", other, deviceSpec());
	QCOMPARE(check("mallory"), QString("<accepted>"));
	QVERIFY(sql(QString("UPDATE certs SET issuer=%1 WHERE item=%2")
		.arg(here->getSqlItemId().toString(), id("mallory"))));
	reopenDatabase();
	QCOMPARE(cert("mallory")->getSigner(), cert("Here"));
	QCOMPARE(check("mallory"), QString("unknown"));
}

void test_service_device_certificate::issuerWithoutPrivateKeyIsUnknown()
{
	chain();
	Database.model<db_key>()->deleteItems(ctx,
		QList<pki_base *>{ cert("Sub")->getRefKey() });
	QVERIFY(!cert("Sub")->canSign());
	QCOMPARE(cert("alice")->getSigner(), cert("Sub"));
	QCOMPARE(check("alice"), QString("unknown"));
	/* only the public key */
	QVERIFY(import([](BIO *b) { return PEM_write_bio_PUBKEY(b,
		X509_get0_pubkey(cert("Sub")->getCert())); }));
	QVERIFY(cert("Sub")->getRefKey());
	QCOMPARE(check("alice"), QString("unknown"));
}

void test_service_device_certificate::selfSignedIsUnknown_data()
{
	QTest::addColumn<int>("ca");
	QTest::newRow("CA:FALSE") << int(ExtensionSpec::bc_not_ca);
	QTest::newRow("no basicConstraints") << int(ExtensionSpec::bc_absent);
}

/* a server certificate made here signs itself with a key that is here, and
 * nobody can revoke it */
void test_service_device_certificate::selfSignedIsUnknown()
{
	QFETCH(int, ca);
	IssuanceSpec spec = deviceSpec();
	spec.extensions.basicCA = decltype(spec.extensions.basicCA)(ca);
	QVERIFY(issue("web", nullptr, spec));
	QCOMPARE(check("web"), QString("unknown"));
}

/* CA:TRUE in basicConstraints that OpenSSL refuses to read */
void test_service_device_certificate::damagedExtension()
{
	chain();
	QByteArray der = reissue("alice", "Sub", [](X509 *x) {
		const unsigned char bad[] = { 0x30, 6, 1, 1, 0xff, 2, 1, 0xff };
		X509_EXTENSION *e = X509_delete_ext(x, X509_get_ext_by_NID(
			x, NID_basic_constraints, -1));
		ASN1_OCTET_STRING *v = ASN1_OCTET_STRING_new();
		ASN1_OCTET_STRING_set(v, bad, sizeof bad);
		X509_EXTENSION_set_data(e, v);
		ASN1_OCTET_STRING_free(v);
		X509_add_ext(x, e, -1);
		X509_EXTENSION_free(e);
	});
	QCOMPARE(check(der), QString("not_end_entity"));
}

void test_service_device_certificate::dates()
{
	QDateTime now = QDateTime::currentDateTimeUtc();
	chain();
	IssuanceSpec spec = deviceSpec();
	spec.notAfter = a1time(now.addSecs(-60));
	issue("over", cert("Sub"), spec);
	spec = deviceSpec();
	spec.notBefore = a1time(now.addDays(1));
	issue("early", cert("Sub"), spec);
	QCOMPARE(check("over"), QString("expired"));
	QCOMPARE(check("early"), QString("expired"));
}

void test_service_device_certificate::caCertificates()
{
	chain();
	QCOMPARE(check("Sub"), QString("not_end_entity"));
	QCOMPARE(check("Root"), QString("not_end_entity"));
	/* no basicConstraints, but it may sign certificates */
	IssuanceSpec spec = deviceSpec();
	spec.extensions.basicCA = ExtensionSpec::bc_absent;
	spec.extensions.keyUsage << "keyCertSign";
	issue("signer", cert("Sub"), spec);
	QCOMPARE(check("signer"), QString("not_end_entity"));
}

void test_service_device_certificate::keyUsage()
{
	chain();
	IssuanceSpec spec = deviceSpec();
	spec.extensions.keyUsage = QStringList{ "keyAgreement" };
	issue("agree", cert("Sub"), spec);
	QCOMPARE(check("agree"), QString("key_usage"));
	spec.extensions.keyUsage << "digitalSignature";
	issue("both", cert("Sub"), spec);
	QCOMPARE(check("both"), QString("<accepted>"));
	/* an extension that cannot be read */
	QByteArray der = reissue("both", "Sub", [](X509 *x) {
		ASN1_OCTET_STRING *v = ASN1_OCTET_STRING_new();
		ASN1_OCTET_STRING_set(v, (const unsigned char *)"\x04", 1);
		X509_EXTENSION *e = X509_EXTENSION_create_by_NID(nullptr,
			NID_subject_alt_name, 0, v);
		X509_add_ext(x, e, -1);
		X509_EXTENSION_free(e);
		ASN1_OCTET_STRING_free(v);
	});
	QCOMPARE(check(der), QString("key_usage"));
}

void test_service_device_certificate::revokedIsReadFromTheTable_data()
{
	QTest::addColumn<QString>("change");

	QTest::newRow("as written") << QString();
	QTest::newRow("serial in lower case")
		<< "UPDATE revocations SET serial=lower(serial)";
	QTest::newRow("serial with leading zeros")
		<< "UPDATE revocations SET serial='00' || serial";
}

void test_service_device_certificate::revokedIsReadFromTheTable()
{
	QFETCH(QString, change);
	chain();
	issue("bob", cert("Sub"), deviceSpec());
	QCOMPARE(check("alice"), QString("<accepted>"));
	/* a hold counts like every other reason */
	revoke("alice", 6);
	if (!change.isEmpty())
		QVERIFY(sql(change));
	/* the object in memory says nothing */
	cert("alice")->setRevoked(x509rev());
	QCOMPARE(check("alice"), QString("revoked"));
	QCOMPARE(check("bob"), QString("<accepted>"));
}

void test_service_device_certificate::issuerRevoked_data()
{
	QTest::addColumn<QString>("name");

	QTest::newRow("issuer") << "Sub";
	QTest::newRow("two levels up") << "Mid";
	QTest::newRow("root, by itself") << "Root";
}

void test_service_device_certificate::issuerRevoked()
{
	QFETCH(QString, name);
	pki_x509 *root = issue("Root", nullptr, caSpec());
	pki_x509 *mid = issue("Mid", root, caSpec());
	issue("alice", issue("Sub", mid, caSpec()), deviceSpec());
	issue("bob", root, deviceSpec());
	QCOMPARE(check("alice"), QString("<accepted>"));
	if (name == "Root")
		/* revoke() refuses a self-signed certificate, another program
		 * may have stored the row */
		QVERIFY(sql(QString("INSERT INTO revocations (caId, serial, date, "
			"invaldate, crlNo, reasonBit) VALUES (%1, '%2', "
			"'20200101000000Z', '', 0, 5)").arg(root->getSqlItemId()
			.toString(), root->getSerial().toHex())));
	else
		revoke(name, 5);
	cert(name)->setRevoked(x509rev());
	QCOMPARE(check("alice"), QString("issuer_revoked"));
	QCOMPARE(check("bob"), name == "Root" ?
		QString("issuer_revoked") : QString("<accepted>"));
}

void test_service_device_certificate::replacedGenerationOfTheIssuer_data()
{
	QTest::addColumn<QString>("reason");
	QTest::addColumn<QString>("result");

	QTest::newRow("superseded") << "4" << "<accepted>";
	QTest::newRow("unspecified") << "0" << "issuer_revoked";
	QTest::newRow("key compromise") << "1" << "issuer_revoked";
	QTest::newRow("hold") << "6" << "issuer_revoked";
	QTest::newRow("damaged") << "'x'" << "issuer_revoked";
}

/* Sub was renewed with its key. The old certificate of it may be revoked
 * as superseded, for no other reason */
void test_service_device_certificate::replacedGenerationOfTheIssuer()
{
	QFETCH(QString, reason);
	QFETCH(QString, result);
	chain();
	IssuanceSpec spec = caSpec();
	spec.key = cert("Sub")->getRefKey();
	spec.notBefore = a1time(QDateTime::currentDateTimeUtc().addDays(-1));
	issue("Sub 2", cert("Root"), spec, "Sub");
	revoke("Sub", 4);
	QVERIFY(sql("UPDATE revocations SET reasonBit=" + reason));
	QCOMPARE(check("alice"), result);
	if (reason != "4")
		return;
	/* the new one, too: none is left */
	revoke("Sub 2", 4);
	QCOMPARE(check("alice"), QString("issuer_revoked"));
}

/* Sub has a newer certificate of a CA nobody knows here. The CAs above the
 * other one still count */
void test_service_device_certificate::crossSignedIssuer()
{
	pki_x509 *mid = issue("Mid", issue("Root", nullptr, caSpec()), caSpec());
	issue("alice", issue("Sub", mid, caSpec()), deviceSpec());
	QVERIFY(!reissue("Sub", QString(), [](X509 *x) {
		X509_gmtime_adj(X509_getm_notBefore(x), -3600);
	}).isEmpty());
	pki_x509 *current = RenewalSpec::issuerOf(cert("alice"));
	QVERIFY(current && current != cert("Sub"));
	QVERIFY(!RenewalSpec::issuerOf(current));
	QCOMPARE(check("alice"), QString("<accepted>"));
	revoke("Mid", 5);
	QCOMPARE(check("alice"), QString("issuer_revoked"));
}

/* the newer certificate of Sub leads to Root; the older one, which cannot
 * be read, was revoked for a compromise */
void test_service_device_certificate::unreadableGenerationOfTheIssuer()
{
	pki_x509 *mid = issue("Mid", issue("Root", nullptr, caSpec()), caSpec());
	issue("alice", issue("Sub", mid, caSpec()), deviceSpec());
	IssuanceSpec spec = caSpec();
	spec.key = cert("Sub")->getRefKey();
	issue("Sub 2", cert("Root"), spec, "Sub");
	QCOMPARE(check("alice"), QString("<accepted>"));
	revoke("Sub", 1);
	QCOMPARE(check("alice"), QString("issuer_revoked"));
	QVERIFY(sql("UPDATE certs SET cert='AAAA' WHERE item=" + id("Sub")));
	warning->expectMessage("were left out");
	reopenDatabase();
	QVERIFY(!cert("Sub"));
	QCOMPARE(check("alice"), QString("database_damaged"));
}

/* Mid was replaced by a CA with a new key, which certified Sub again. The
 * old certificates are superseded: the devices stay */
void test_service_device_certificate::issuerWithNewKey()
{
	pki_x509 *root = issue("Root", nullptr, caSpec());
	pki_x509 *mid = issue("Mid", root, caSpec());
	issue("alice", issue("Sub", mid, caSpec()), deviceSpec());
	IssuanceSpec spec = caSpec();
	spec.key = cert("Sub")->getRefKey();
	issue("Sub 2", issue("Mid 2", root, caSpec()), spec, "Sub");
	revoke("Sub", 4);
	revoke("Mid", 4);
	QCOMPARE(check("alice"), QString("<accepted>"));
	/* Mid did not only go out of service */
	QVERIFY(sql("UPDATE revocations SET reasonBit=1 WHERE serial='" +
		cert("Mid")->getSerial().toHex() + "'"));
	QCOMPARE(check("alice"), QString("issuer_revoked"));
	QVERIFY(sql("UPDATE revocations SET reasonBit=4"));
	QCOMPARE(check("alice"), QString("<accepted>"));
	/* no path is left */
	revoke("Mid 2", 4);
	QCOMPARE(check("alice"), QString("issuer_revoked"));
}

void test_service_device_certificate::expiredGenerationReplacesNothing()
{
	QDateTime now = QDateTime::currentDateTimeUtc();
	IssuanceSpec spec = caSpec();
	spec.notBefore = a1time(now.addDays(-2));
	issue("Root", nullptr, spec);
	spec.notAfter = a1time(now.addDays(-1));
	issue("Sub", cert("Root"), spec);
	spec = caSpec();
	spec.key = cert("Sub")->getRefKey();
	issue("Sub 2", cert("Root"), spec, "Sub");
	issue("alice", cert("Sub 2"), deviceSpec());
	QCOMPARE(check("alice"), QString("<accepted>"));
	revoke("Sub 2", 4);
	QCOMPARE(check("alice"), QString("issuer_revoked"));

	/* the valid certificate is good, but not its issuer */
	issue("Mid", cert("Root"), caSpec());
	spec.key = nullptr;
	spec.notBefore = a1time(now.addDays(-2));
	spec.notAfter = a1time(now.addDays(-1));
	issue("Low", cert("Root"), spec);
	spec = caSpec();
	spec.key = cert("Low")->getRefKey();
	issue("bob", issue("Low 2", cert("Mid"), spec, "Low"), deviceSpec());
	QCOMPARE(check("bob"), QString("<accepted>"));
	revoke("Mid", 4);
	QCOMPARE(check("bob"), QString("issuer_revoked"));
}

/* two CAs of one name above Sub; the database says the wrong one is its
 * issuer, so the revocation by the right one is not found */
void test_service_device_certificate::wrongIssuerOfTheIssuer()
{
	pki_x509 *here = issue("Here", nullptr, caSpec(), "Root");
	pki_x509 *other = issue("Other", nullptr, caSpec(), "Root");
	issue("alice", issue("Sub", other, caSpec()), deviceSpec());
	revoke("Sub", 1);
	QCOMPARE(check("alice"), QString("issuer_revoked"));
	QVERIFY(sql(QString("UPDATE certs SET issuer=%1 WHERE item=%2")
		.arg(here->getSqlItemId().toString(), id("Sub"))));
	reopenDatabase();
	QCOMPARE(cert("Sub")->getSigner(), cert("Here"));
	QCOMPARE(check("alice"), QString("database_damaged"));
}

/* An old root without basicConstraints, imported after the CA below it */
void test_service_device_certificate::issuerIsNoCaByItsExtensions()
{
	chain();
	X509Ptr x(X509_dup(cert("Root")->getCert()), X509_free);
	PKeyPtr key(dynamic_cast<pki_evp *>(cert("Root")->getRefKey())
			->decryptKey(), EVP_PKEY_free);
	X509_EXTENSION_free(X509_delete_ext(x.get(), X509_get_ext_by_NID(
			x.get(), NID_basic_constraints, -1)));
	QVERIFY(X509_sign(x.get(), key.get(), EVP_sha256()));
	certs()->deleteItems(ctx, QList<pki_base *>{ cert("Root") });
	QVERIFY(!cert("Sub")->getSigner());
	QVERIFY(import([&x](BIO *b) { return PEM_write_bio_X509(b, x.get()); }));
	pki_x509 *old = cert("Sub")->getSigner();
	QVERIFY(old && !old->countsAsCA());
	QCOMPARE(check("alice"), QString("<accepted>"));
	revoke("Sub", 1);
	QCOMPARE(check("alice"), QString("issuer_revoked"));
}

/* the CA above may be what was not loaded */
void test_service_device_certificate::incompleteDatabase()
{
	pki_x509 *mid = issue("Mid", issue("Root", nullptr, caSpec()), caSpec());
	issue("alice", issue("Sub", mid, caSpec()), deviceSpec());
	revoke("Sub", 1);
	QVERIFY(sql("UPDATE certs SET cert='AAAA' WHERE item=" + id("Mid")));
	warning->expectMessage("were left out");
	reopenDatabase();
	QVERIFY(!cert("Mid"));
	QCOMPARE(check("alice"), QString("database_damaged"));
	/* deleted, it is a CA nobody knows here */
	QVERIFY(sql("UPDATE certs SET issuer=NULL WHERE item=" + id("Sub")));
	QVERIFY(sql("DELETE FROM revocations"));
	QCOMPARE(check("alice"), QString("<accepted>"));
	/* the items were not read to the end */
	database_model::load_incomplete = true;
	QString code = check("alice");
	database_model::load_incomplete = false;
	QCOMPARE(code, QString("database_damaged"));
}

void test_service_device_certificate::damagedTable_data()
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

/* the row of alice, or the one of a CA that has nothing to do with bob */
void test_service_device_certificate::damagedTable()
{
	QFETCH(QString, damage);
	QFETCH(QString, repair);
	chain();
	issue("bob", issue("Root 2", nullptr, caSpec()), deviceSpec());
	revoke("alice", 1);
	cert("alice")->setRevoked(x509rev());
	QVERIFY(sql(damage));
	QCOMPARE(check("alice"), QString("database_damaged"));
	QCOMPARE(check("bob"), QString("database_damaged"));
	/* a stranger learns nothing of it */
	QCOMPARE(check(QByteArray("stranger")), QString("unknown"));
	QVERIFY(sql(repair));
	QCOMPARE(check("alice"), QString("revoked"));
	QCOMPARE(check("bob"), QString("<accepted>"));
}

XCA_SERVICE_TEST_MAIN(test_service_device_certificate)
#include "test_service_device_certificate.moc"
