/* vi: set sw=4 ts=4:
 *
 * The Validate page of the New Certificate dialog names the URLs the CA
 * puts into the certificate (BTD-354): for a CA with and without values, a
 * CDP of the dialog, a self-signed certificate and a request.
 */

#include <QPushButton>

#include "lib/audit.h"
#include "lib/ca_urls.h"
#include "lib/db_key.h"
#include "lib/db_x509.h"
#include "lib/db_x509req.h"
#include "lib/issuance.h"
#include "lib/pki_x509.h"
#include "lib/pki_x509req.h"
#include "lib/request.h"
#include "widgets/MainWindow.h"
#include "widgets/NewX509.h"

#include "main.h"

static const char crlUrl[] = "http://pki.lab/crl/root.crl";
static const char ownUrl[] = "http://own.lab/own.crl";
static const char evilUrl[] = "http://evil.lab/e.crl";

/* The text of the Validate page, which is left again */
static QString validated(NewX509 *dlg)
{
	dlg->adv_validate->click();
	QString text = dlg->nconf_data->toPlainText();
	dlg->adv_validate->click();
	return text;
}

void test_main::caUrlsInValidatePage()
{
	try {
		openDB();
		ServiceContext ctx(ServiceContext::cli, "os:test");
		db_key *keys = Database.model<db_key>();
		IssuanceSpec spec;
		spec.name = "Validate CA";
		spec.subject.addEntryByNid(NID_commonName, spec.name);
		spec.key = keys->newKey(keyjob("EC:prime256v1"), "validate ca");
		spec.notBefore = a1time(QDateTime::currentDateTimeUtc()
						.addDays(-1));
		spec.notAfter = a1time(QDateTime::currentDateTimeUtc()
						.addYears(5));
		spec.hashAlgo = digest(NID_sha256);
		spec.extensions.basicCA = ExtensionSpec::bc_ca;
		spec.extensions.subjectKeyId = true;
		spec.extensions.keyUsage << "keyCertSign" << "cRLSign";
		pki_x509 *ca = Database.model<db_x509>()->newCert(ctx, spec);
		QVERIFY(ca);
		pki_key *leafKey = keys->newKey(keyjob("EC:prime256v1"),
						"validate leaf");
		RequestSpec r;
		r.name = "validate request";
		r.subject.addEntryByNid(NID_commonName, r.name);
		r.key = keys->newKey(keyjob("EC:prime256v1"), r.name);
		r.hashAlgo = digest(NID_sha256);
		r.extensions.advanced = QString(
			"crlDistributionPoints=URI:%1\n").arg(evilUrl);
		pki_x509req *req = Database.model<db_x509req>()
						->newRequest(ctx, r);
		QVERIFY(req);

		NewX509 *dlg = new NewX509(mainwin);
		dlg->setCert();
		dlg->defineSigner(ca, false);
		dlg->usedKeysToo->setChecked(true);
		QVERIFY(dlg->keyList->setCurrentPkiItem(leafKey) != -1);
		QCOMPARE(dlg->getSelectedSigner(), ca);

		/* the CA has no values */
		QString text = validated(dlg);
		QVERIFY2(!text.contains("From the CA"), CCHAR(text));

		CaUrls urls;
		urls.set(CaUrls::crl, { crlUrl });
		QVERIFY(urls.store(ctx, ca));
		text = validated(dlg);
		QVERIFY2(text.contains("From the CA"), CCHAR(text));
		QCOMPARE(text.count(crlUrl), 1);

		/* the dialog has its own */
		dlg->crlDist->setText(QString("URI:%1").arg(ownUrl));
		text = validated(dlg);
		QVERIFY2(text.contains(ownUrl) && !text.contains(crlUrl),
			CCHAR(text));
		dlg->crlDist->clear();

		/* another certificate of the CA itself, signed by it, and a
		 * self-signed one */
		dlg->setX509name(ca->getSubject());
		QVERIFY(dlg->keyList->setCurrentPkiItem(spec.key) != -1);
		text = validated(dlg);
		QVERIFY2(!text.contains(crlUrl), CCHAR(text));
		QVERIFY(dlg->keyList->setCurrentPkiItem(leafKey) != -1);
		text = validated(dlg);
		QVERIFY2(text.contains(crlUrl), CCHAR(text));
		dlg->selfSignRB->setChecked(true);
		text = validated(dlg);
		QVERIFY2(!text.contains(crlUrl), CCHAR(text));
		dlg->foreignSignRB->setChecked(true);

		/* the CDP of a request is left out and named */
		dlg->defineRequest(req);
		dlg->copyReqExtCB->setChecked(true);
		text = validated(dlg);
		QVERIFY2(text.contains(crlUrl) && !text.contains(evilUrl) &&
			text.contains("Not taken from the request"),
			CCHAR(text));

		delete dlg;
	} catch (errorEx &err) {
		QVERIFY2(false, CCHAR(err.getString()));
	}
}
