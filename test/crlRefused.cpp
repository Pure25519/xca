/* vi: set sw=4 ts=4:
 *
 * The CRL dialog shows the typed error of the issuer checks (BTD-188):
 * a CA whose key usage lacks cRLSign signs no CRL. Damaged CRL settings are
 * told before it opens with a fallback for the days (BTD-355).
 */

#include <QSqlDatabase>
#include <QSqlQuery>
#include <QThread>

#include "widgets/MainWindow.h"
#include "ui_NewCrl.h"
#include "widgets/NewCrl.h"
#include <QDialog>
#include "lib/XcaWarningCore.h"
#include "lib/audit.h"
#include "lib/db_crl.h"
#include "lib/db_key.h"
#include "lib/db_x509.h"
#include "lib/issuance.h"
#include "lib/pki_crl.h"
#include "lib/pki_x509.h"

#include "main.h"

static QStringList crlErrors, crlWarned;

/* testxca answers like the command line; this one keeps the errors */
class crlWarnings : public xcaWarningCore
{
  public:
	void error(const QString &msg) override
	{
		crlErrors << msg;
	}
	void warning(const QString &msg) override
	{
		crlWarned << msg;
	}
};

/* runs in the dialog's event loop (whenShown(), BTD-180) */
static void acceptCrlDialog(QDialog *dlg)
{
	dlg->accept();
}

void test_main::crlRefusedWithoutCrlSign()
{
	try {
		openDB();
		ServiceContext ctx(ServiceContext::cli, "os:test");
		x509name n;
		n.addEntryByNid(NID_commonName, "No cRLSign CA");
		IssuanceSpec spec;
		spec.name = "No cRLSign CA";
		spec.subject = n;
		spec.key = Database.model<db_key>()->newKey(keyjob("EC:prime256v1"),
				"No cRLSign key");
		spec.notBefore = a1time(QDateTime::currentDateTimeUtc().addDays(-1));
		spec.notAfter = a1time(QDateTime::currentDateTimeUtc().addYears(2));
		spec.hashAlgo = digest(NID_sha256);
		spec.extensions.basicCA = ExtensionSpec::bc_ca;
		spec.extensions.keyUsage << "keyCertSign";
		pki_x509 *ca = Database.model<db_x509>()->newCert(ctx, spec);
		QVERIFY(ca);
		int crls = Store.getAll<pki_crl>().size();

		crlErrors.clear();
		xcaWarning::setGui(new crlWarnings());
		whenShown<QDialog>("XcaDialog", acceptCrlDialog);
		NewCrl::newCrl(mainwin, ca);
		xcaWarning::setGui(new xcaWarningCore());

		QCOMPARE(crlErrors.size(), 1);
		QVERIFY2(crlErrors[0].contains("cRLSign"), CCHAR(crlErrors[0]));
		QCOMPARE(Store.getAll<pki_crl>().size(), crls);
	} catch (errorEx &err) {
		QVERIFY2(false, CCHAR(err.getString()));
	}
}

static int warnedBeforeTheDialog;

static void cancelCrlDialog(QDialog *dlg)
{
	warnedBeforeTheDialog = crlWarned.size();
	dlg->reject();
}

void test_main::crlDamagedSettingsWarned()
{
	try {
		openDB();
		ServiceContext ctx(ServiceContext::cli, "os:test");
		IssuanceSpec spec;
		spec.name = "Damaged settings CA";
		spec.subject.addEntryByNid(NID_commonName, spec.name);
		spec.key = Database.model<db_key>()->newKey(
				keyjob("EC:prime256v1"), "Damaged settings key");
		spec.notBefore = a1time(QDateTime::currentDateTimeUtc().addDays(-1));
		spec.notAfter = a1time(QDateTime::currentDateTimeUtc().addYears(2));
		spec.hashAlgo = digest(NID_sha256);
		spec.extensions.basicCA = ExtensionSpec::bc_ca;
		spec.extensions.keyUsage << "keyCertSign" << "cRLSign";
		pki_x509 *ca = Database.model<db_x509>()->newCert(ctx, spec);
		QVERIFY(ca);

		auto open = [&]() {
			crlWarned.clear();
			warnedBeforeTheDialog = -1;
			xcaWarning::setGui(new crlWarnings());
			whenShown<QDialog>("XcaDialog", cancelCrlDialog);
			NewCrl::newCrl(mainwin, ca);
			xcaWarning::setGui(new xcaWarningCore());
		};
		open();
		QCOMPARE(warnedBeforeTheDialog, 0);

		QSqlQuery q(QSqlDatabase::database());
		q.prepare("UPDATE authority SET crlDays='abc' WHERE item=?");
		q.addBindValue(ca->getSqlItemId());
		QVERIFY(q.exec());
		open();
		QCOMPARE(warnedBeforeTheDialog, 1);
		QVERIFY2(crlWarned[0].contains(ca->getIntName()),
			CCHAR(crlWarned[0]));
	} catch (errorEx &err) {
		QVERIFY2(false, CCHAR(err.getString()));
	}
}
