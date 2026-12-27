/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2023 Christian Hohnstaedt.
 *
 * All rights reserved.
 */

#ifndef __MAIN_H
#define __MAIN_H

#include "lib/entropy.h"
#include "lib/pki_evp.h"

#include "PwDialogMock.h"

#include <QTest>
#include <QTimer>
#include <QApplication>
#include <functional>
#include <QtGlobal>

class test_main: public QObject
{
	Q_OBJECT

	Entropy *entropy {};
	PwDialogMock *pwdialog{};

	void openDB();
	void dbstatus();
	class ImportMulti *importDialog();
	static const QMap<QString, QString> pemdata;

  public:
	static void initMain();

  private slots:
	/* test lifecycle, main.cpp */
	void initTestCase();
	void cleanupTestCase();
	void cleanup();
	/* One block per test file, sorted by file name (BTD-256): a new
	 * test file adds its own block at its place, so branches that add
	 * tests do not edit the same lines. QTest runs the slots in this
	 * order. */

	/* auditVerify.cpp */
	void auditVerifyIntactAndBroken();
	void auditVerifyAdopt();

	/* automationIds.cpp */
	void automationIds();
	void keyboardContextMenu();

	/* crlRefused.cpp */
	void crlRefusedWithoutCrlSign();
	void crlDamagedSettingsWarned();

	/* damagedExtensions.cpp */
	void damagedCertificateDetails();
	void unreadableKeyDetails();
	void requestAttributeNoString();

	/* dialogParent.cpp */
	void passwordDialogParent();
	void helpWithoutCollection();

	/* passwordEncoding.cpp */
	void passwordDialogEncoding();
	void changeOldFormPassword();

	/* pinHexOption.cpp */
	void pinHexOption();

	/* dumpDatabase.cpp */
	void dumpAfterCancelledPassword();
	void changeStalePassword();

	/* dnBounds.cpp */
	void dnUpperBounds();

	/* ekuRows.cpp */
	void ekuRows_data();
	void ekuRows();
	void ekuOwnOidAndReplace();
	void ekuBuiltInList();

	/* export.cpp */
	void exportFormat();

	/* exportMlDsa.cpp */
	void exportMlDsaEncoding();

	/* exportPkcs12Mac.cpp */
	void exportPkcs12Mac();

	/* caUrlsValidate.cpp */
	void caUrlsInValidatePage();

	/* importPEM.cpp */
	void importPEM();
	void importLockedKeepsItems();
	void importOneFailingItem();
	void importAuditFailureKeepsItem();
	void importCommitFailsKeepsItems();
	void importFailuresKeepRows();
	void tokenDialogClosedDatabase();

	/* issuanceExt.cpp */
	void issuanceExtensions();
	void lineExtensionTyping();

	/* issueInAccept.cpp */
	void issueInAccept_data();
	void issueInAccept();

	/* kuByKeyType.cpp */
	void keyUsageByKeyType_data();
	void keyUsageByKeyType();

	/* newKey.cpp */
	void newKey();
	void keyDetailFixed();
	void digestLessSigner();

	/* nullHandlers.cpp */
	void tokenHandlersWithoutToken();

	/* storeOnToken.cpp */
	void storeOnTokenReplacesKey();
	void storeOnTokenFailureKeepsKey();

	/* optionsChanged.cpp */
	void optionsStoreChangedOnly();
	void optionsAudited();

	/* pkcs11Library.cpp */
	void foreignLibraryNotLoaded();
	void relativeLibraryNotLoaded();
	void acceptedLibraryLoaded();
	void optionsAcceptLibrary();
	void libraryNamesAreNoMarkup();
	void fewLibraryQuestions();
	void longLibraryNameKeepsWindow();
	void noticesAreCollected();

	/* policy.cpp */
	void issueRefusedByPolicy();

	/* readOnlyDb.cpp */
	void readOnlyDatabaseActions();

	/* renewal.cpp */
	void revoke();
	void renewalSigningFails();
	void renewalDigest_data();
	void renewalDigest();

	/* renewalService.cpp */
	void renewalThroughService();
	void renewalAllOrNothing();

	/* revokeInvalidity.cpp */
	void revokeInvalidityDate();

	/* staleReload.cpp */
	void staleReloadInDelete();
	void reloadProxyRows();

	/* templateMergeDialog.cpp */
	void templateMergeShownAndSaved();
	void templateMergeLegacyKept();
	void templateMergeDefaultRefused();
	void templateEkuUnknownRefused_data();
	void templateEkuUnknownRefused();
	void templateMergeNoDuplicate();

	/* templateRoundTrip.cpp */
	void templateMergeRoundTrip();

	/* validity.cpp */
	void testValidity();
	void proposalUnderUnlimitedCa();
	void issueBelowExpiredCa();
	void issueMidnightBelowTodaysCa();
	void signerCapWithoutContinue();
	void renewalCapWithoutContinue();
	void undefinedEndUnderFiniteCa();
	void issueRefusedInsideDialog();

  public:
	template <class T> static T *findWindow(const QString &name)
	{
		T *ret = nullptr;
		for (int i=0; i < 200; i++) {
			foreach (QWidget *w, QApplication::allWidgets()) {
				T *dest = dynamic_cast<T*>(w);
				if (dest && name == dest->objectName() && dest->isVisible()) {
					qDebug() << "Widget found:" << name << dest << i << dest->isVisible();
					ret = dest;
				}
			}
			if (ret) {
				if (!QTest::qWaitForWindowActive(ret))
					return nullptr;
				return ret;
			}
			QThread::msleep(50);
		}
		qWarning() << "Widget not found:" << name;
		return nullptr;
	}
};

/* BTD-180: dialogs are driven from the GUI thread only. A worker thread
 * that clicks in a dialog races with the GUI thread (Qt widgets are not
 * thread-safe) and crashed testxca now and then (test_main::revoke).
 * whenShown() runs action in the event loop of the modal dialog that
 * opens next: a timer looks every 10 ms for a visible widget of type T
 * with that object name, for at most ten seconds. test_main::cleanup()
 * ends the timers of a test, so none acts on a later test's dialog. */
extern int dialogDriverRun;
/* extkeyuse_nid as initOIDs() left it, without eku.txt (BTD-215) */
extern QList<int> ekuListAtStart;

template <class T> static T *visibleWidget(const QString &name)
{
	for (QWidget *w : QApplication::allWidgets()) {
		T *t = dynamic_cast<T *>(w);
		if (t && t->objectName() == name && t->isVisible())
			return t;
	}
	return nullptr;
}

template <class T> static void whenShown(const QString &name,
				std::function<void(T *)> action,
				int tries = 1000)
{
	int run = dialogDriverRun;
	QTimer::singleShot(10, [name, action, tries, run]() {
		if (run != dialogDriverRun)
			return;
		T *w = visibleWidget<T>(name);
		if (w)
			action(w);
		else if (tries > 0)
			whenShown<T>(name, action, tries - 1);
		else
			qWarning() << "Widget not shown:" << name;
	});
}


#endif
