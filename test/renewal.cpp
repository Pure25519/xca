/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2024 Christian Hohnstaedt.
 *
 * All rights reserved.
 */

#include <QTest>
#include <QThread>
#include <QDialog>
#include <QCheckBox>
#include <QPushButton>

#include "widgets/MainWindow.h"
#include "ui_MainWindow.h"
#include "widgets/ImportMulti.h"
#include "ui_ImportMulti.h"
#include "widgets/CertExtend.h"
#include "lib/audit.h"
#include "ui_CertExtend.h"
#include "widgets/RevocationList.h"
#include "ui_RevocationList.h"
#include "ui_Revoke.h"

#include "lib/pki_multi.h"

#include "widgets/XcaWarning.h"
#include "lib/db_key.h"
#include "lib/db_x509.h"
#include "lib/pki_evp.h"

#include <openssl/pem.h>
#include <openssl/x509.h>
#include "lib/issuance.h"
#include <QMessageBox>
#include "lib/XcaWarningCore.h"
#include "main.h"

#define ZERO_SECS "yyyyMMddHHmm'00Z'"
a1time not_after = a1time::now(3*356*24*60*60);

/* The dialog drivers run in the dialog's event loop (whenShown(), BTD-180) */
static void revoke_and_renew(CertExtend *dlg)
{
	dlg->replace->setCheckState(Qt::Checked);
	dlg->revoke->setCheckState(Qt::Checked);
	dlg->notAfter->setDate(not_after);
	/* the revocation dialog opens once this one is accepted */
	whenShown<Revocation>("Revoke", [](Revocation *rev) {
		rev->buttonBox->button(QDialogButtonBox::Ok)->click();
	});
	dlg->buttonBox->button(QDialogButtonBox::Ok)->click();
}

static void renew(CertExtend *dlg)
{
	dlg->validNumber->setText("1");
	dlg->validRange->setCurrentIndex(1);
	dlg->applyTime->click();
	not_after = dlg->notAfter->getDate();
	dlg->replace->setCheckState(Qt::Unchecked);
	dlg->revoke->setCheckState(Qt::Unchecked);
	dlg->buttonBox->button(QDialogButtonBox::Ok)->click();
}

static void renew_del_keep_serial(CertExtend *dlg)
{
	dlg->replace->setCheckState(Qt::Checked);
	dlg->revoke->setCheckState(Qt::Unchecked);
	dlg->noWellDefinedExpDate->setCheckState(Qt::Checked);
	dlg->keepSerial->setCheckState(Qt::Checked);
	/* the undefined end outlives the finite Root CA: the dialog warns
	 * since BTD-118; "Adjust date and continue" takes the CA's end */
	whenShown<xcaWarningBox>("dlg_warning", [](xcaWarningBox *box) {
		box->button(QMessageBox::Yes)->click();
	});
	dlg->buttonBox->button(QDialogButtonBox::Ok)->click();
}

QList<pki_x509*> getcerts(const QString &name)
{
	QList<pki_x509*> l;
	foreach(pki_x509 *pki, Store.getAll<pki_x509>()) {
        if (pki->getIntName() == name)
			l << pki;
	}
	return l;
}

static QStringList renewErrors;

/* testxca answers like the command line (xcaWarningCore); this one also
 * keeps the error messages the renewal reports */
class renewalErrors : public xcaWarningCore
{
  public:
	void error(const QString &msg) override
	{
		renewErrors << msg;
	}
};

/* Accepts the renewal dialog as it is */
static void renewAsIs(CertExtend *dlg)
{
	dlg->replace->setCheckState(Qt::Unchecked);
	dlg->revoke->setCheckState(Qt::Unchecked);
	dlg->buttonBox->button(QDialogButtonBox::Ok)->click();
}

/* BTD-181: the renewal signs with the issuer's key and the digest of the
 * old certificate; when that signature fails (an RSA-512 CA key with
 * SHA-512), the dialog shows the error and stores nothing, never a
 * certificate with an empty DER (BTD-171). Since BTD-56 the renewal runs
 * the issuer checks first: the swapped CA key is refused before any
 * signature (issuer_key_mismatch); a failing signature itself is covered
 * by test_service_signing_failure. */
void test_main::renewalSigningFails()
{
	try {
		openDB();
		ServiceContext ctx(ServiceContext::cli, "os:test");
		db_key *keys = Database.model<db_key>();
		db_x509 *certs = Database.model<db_x509>();
		pki_key *caKey = keys->newKey(keyjob("RSA:2048"), "CA");
		/* XCA asks before it makes a key that small */
		xcaWarningCore::setConfirmations(false, { "key.size" });
		pki_key *small = keys->newKey(keyjob("RSA:512"), "small");
		xcaWarningCore::setConfirmations(false, {});
		pki_key *eeKey = keys->newKey(keyjob("EC:prime256v1"), "EE");
		QVERIFY(caKey && small && eeKey);
		x509name n;
		n.addEntryByNid(NID_commonName, "Renew CA");
		IssuanceSpec spec;
		spec.name = "Renew CA";
		spec.subject = n;
		spec.key = caKey;
		spec.notBefore = a1time(QDateTime::currentDateTimeUtc().addDays(-1));
		spec.notAfter = a1time(QDateTime::currentDateTimeUtc().addYears(2));
		spec.hashAlgo = digest(NID_sha256);
		spec.extensions.basicCA = ExtensionSpec::bc_ca;
		spec.extensions.keyUsage << "keyCertSign" << "cRLSign";
		pki_x509 *ca = certs->newCert(ctx, spec);
		QVERIFY(ca);
		x509name en;
		en.addEntryByNid(NID_commonName, "renew.example");
		IssuanceSpec ee;
		ee.name = "renew leaf";
		ee.subject = en;
		ee.key = eeKey;
		ee.signer = ca;
		ee.notBefore = a1time();
		ee.notAfter = a1time(QDateTime::currentDateTimeUtc().addDays(30));
		ee.hashAlgo = digest(NID_sha512);
		ee.extensions.basicCA = ExtensionSpec::bc_not_ca;
		pki_x509 *leaf = certs->newCert(ctx, ee);
		QVERIFY(leaf);
		int before = Store.getAll<pki_x509>().size();

		/* the CA now signs with a key too small for SHA-512 */
		ca->setRefKey(small);
		renewErrors.clear();
		xcaWarning::setGui(new renewalErrors());
		whenShown<CertExtend>("CertExtend", renewAsIs);
		mainwin->certView->renewal({ certs->index(leaf) });
		xcaWarning::setGui(new xcaWarningCore());

		QCOMPARE(renewErrors.size(), 1);
		QVERIFY2(renewErrors[0].contains("does not belong to"),
			CCHAR(renewErrors[0]));
		QCOMPARE(Store.getAll<pki_x509>().size(), before);
		QCOMPARE(getcerts("renew leaf").size(), 1);
	} catch (errorEx &err) {
		QVERIFY2(false, CCHAR(err.getString()));
	}
}

/* The certificate of pki signed again with md, as an import brings it */
static pki_x509 *signedWith(pki_x509 *pki, pki_key *caKey, const EVP_MD *md,
		const QString &name)
{
	X509 *x = X509_dup(pki->getCert());
	pki_evp *key = dynamic_cast<pki_evp *>(caKey);
	EVP_PKEY *priv = key ? key->decryptKey() : nullptr;
	BIO *bio = BIO_new(BIO_s_mem());
	pki_x509 *copy = nullptr;
	/* another serial: the database keeps one certificate once */
	ASN1_INTEGER_set(X509_get_serialNumber(x), 0x51);
	if (priv && X509_sign(x, priv, md) && PEM_write_bio_X509(bio, x)) {
		copy = new pki_x509();
		copy->fromPEM_BIO(bio, name);
		copy->setIntName(name);
		copy = dynamic_cast<pki_x509 *>(
				Database.model<db_x509>()->insert(copy));
	}
	BIO_free(bio);
	EVP_PKEY_free(priv);
	X509_free(x);
	return copy;
}

void test_main::renewalDigest_data()
{
	QTest::addColumn<QString>("caKey");
	QTest::addColumn<int>("oldDigest");
	/* what the user picks in the dialog, empty: nothing */
	QTest::addColumn<QString>("choice");
	/* the default digest of the database */
	QTest::addColumn<QString>("configured");
	QTest::addColumn<int>("signature");
	QTest::newRow("SHA-1 is not taken over")
		<< "RSA:2048" << (int)NID_sha1 << "" << "SHA256"
		<< (int)NID_sha256WithRSAEncryption;
	QTest::newRow("MD5 is not taken over")
		<< "RSA:2048" << (int)NID_md5 << "" << "SHA256"
		<< (int)NID_sha256WithRSAEncryption;
	QTest::newRow("the default digest of an EC key")
		<< "EC:secp384r1" << (int)NID_sha384 << "" << "SHA256"
		<< (int)NID_ecdsa_with_SHA256;
	QTest::newRow("an insecure default is not preselected")
		<< "RSA:2048" << (int)NID_sha256 << "" << "SHA1"
		<< (int)NID_sha256WithRSAEncryption;
	QTest::newRow("an explicit choice")
		<< "EC:secp384r1" << (int)NID_sha256 << "SHA384" << "SHA256"
		<< (int)NID_ecdsa_with_SHA384;
}

/* BTD-344: the dialog renews with the default digest of the signing
 * key, never with the digest of the old certificate */
void test_main::renewalDigest()
{
	QFETCH(QString, caKey);
	QFETCH(int, oldDigest);
	QFETCH(QString, choice);
	QFETCH(QString, configured);
	QFETCH(int, signature);
	try {
		openDB();
		ServiceContext ctx(ServiceContext::cli, "os:test");
		db_key *keys = Database.model<db_key>();
		db_x509 *certs = Database.model<db_x509>();
		pki_key *signKey = keys->newKey(keyjob(caKey), "digest CA");
		pki_key *eeKey = keys->newKey(keyjob("EC:prime256v1"), "EE");
		QVERIFY(signKey && eeKey);
		IssuanceSpec spec;
		spec.name = "Digest CA";
		spec.subject.addEntryByNid(NID_commonName, spec.name);
		spec.key = signKey;
		spec.notBefore = a1time(QDateTime::currentDateTimeUtc().addDays(-1));
		spec.notAfter = a1time(QDateTime::currentDateTimeUtc().addYears(2));
		spec.hashAlgo = digest(NID_sha256);
		spec.extensions.basicCA = ExtensionSpec::bc_ca;
		spec.extensions.keyUsage << "keyCertSign" << "cRLSign";
		pki_x509 *ca = certs->newCert(ctx, spec);
		QVERIFY(ca);
		IssuanceSpec ee;
		ee.name = "digest template";
		ee.subject.addEntryByNid(NID_commonName, "digest.example");
		ee.key = eeKey;
		ee.signer = ca;
		ee.notBefore = a1time();
		ee.notAfter = a1time(QDateTime::currentDateTimeUtc().addDays(30));
		ee.hashAlgo = digest(NID_sha256);
		ee.extensions.basicCA = ExtensionSpec::bc_not_ca;
		pki_x509 *made = certs->newCert(ctx, ee);
		QVERIFY(made);
		pki_x509 *old = signedWith(made, signKey,
				EVP_get_digestbynid(oldDigest), "digest leaf");
		QVERIFY(old);
		QCOMPARE(old->getSigner(), ca);

		digest::setDefault(configured);
		whenShown<CertExtend>("CertExtend", [choice](CertExtend *dlg) {
			if (!choice.isEmpty())
				dlg->hashAlgo->setCurrent(digest(choice));
			renewAsIs(dlg);
		});
		mainwin->certView->renewal({ certs->index(old) });
		digest::setDefault("SHA256");

		QList<pki_x509 *> l = getcerts("digest leaf");
		QCOMPARE(l.size(), 2);
		pki_x509 *nu = l[0] == old ? l[1] : l[0];
		QCOMPARE(X509_get_signature_nid(nu->getCert()), signature);
	} catch (errorEx &err) {
		QVERIFY2(false, CCHAR(err.getString()));
	}
}

void test_main::revoke()
{
	try {

	ign_openssl_error();
	openDB();
	dbstatus();
	pki_multi *pem = new pki_multi();
	pem->fromPEMbyteArray(pemdata["Inter CA 1"].toUtf8(), QString());
	pem->fromPEMbyteArray(pemdata["Root CA"].toUtf8(), QString());
	pem->fromPEMbyteArray(pemdata["Root CA Key"].toUtf8(), QString());
	Database.insert(pem);
	dbstatus();

	QList<pki_x509*> l;
	db_x509 *certs = Database.model<db_x509>();
	pki_x509 *cert;
	a1int serial;

	// Revoke and renew
	cert = dynamic_cast<pki_x509*>(certs->getByName("Inter CA 1"));
	serial = cert->getSerial();
	whenShown<CertExtend>("CertExtend", revoke_and_renew);
	mainwin->certView->renewal({ certs->index(cert) });
	dbstatus();
	l = getcerts("Inter CA 1");
	QCOMPARE(1, l.size());

	bool found = false;
	x509revList revs = dynamic_cast<pki_x509*>(certs->getByName("Root CA"))->getRevList();
	for (x509rev r : revs) {
		if (r.getSerial() != serial)
			continue;
		found = true;
		/* BTD-206: the dialog left as it opens gives no invalidity
		 * date, so the CRL entry gets no Invalidity Date */
		QVERIFY2(r.getInvalDate().isUndefined(),
			CCHAR(r.getInvalDate().toPlain()));
	}
	QVERIFY2(found, "Revoked serial not found");

	// renew
	whenShown<CertExtend>("CertExtend", renew);
	mainwin->certView->renewal({ certs->index(certs->getByName("Inter CA 1")) });
	dbstatus();
	l = getcerts("Inter CA 1");
	QCOMPARE(2, l.size());
	// Delete one of the certs
	if (l.size() > 0)
		certs->deleteItems(ServiceContext::localUser(
				ServiceContext::cli), { l[0] });
	l = getcerts("Inter CA 1");
	QCOMPARE(1, l.size());

	// renew, keep serial
	cert = dynamic_cast<pki_x509*>(certs->getByName("Inter CA 1"));
	serial = cert->getSerial();

	whenShown<CertExtend>("CertExtend", renew_del_keep_serial);
	mainwin->certView->renewal({ certs->index(certs->getByName("Inter CA 1")) });
	dbstatus();
	l = getcerts("Inter CA 1");
	QCOMPARE(1, l.size());
	/* "no well-defined expiration" ends with the issuer since BTD-56:
	 * a renewal never outlives its CA (BTD-51) */
	if (l.size() > 0)
		QCOMPARE(l[0]->getNotAfter().toPlain(), dynamic_cast<pki_x509*>(
			certs->getByName("Root CA"))->getNotAfter().toPlain());

	} catch (...) {
		QVERIFY2(false, "Exception thrown");
	}
}
