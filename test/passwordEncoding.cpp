/* vi: set sw=4 ts=4:
 *
 * The password dialog passes on the UTF-8 bytes of what is typed, like
 * env: and file: do (BTD-348). It passed Latin-1, with a question mark for
 * every other character. A token PIN stays as it was.
 */

#include "ui_PwDialog.h"
#include "widgets/MainWindow.h"
#include "widgets/PwDialog.h"
#include "lib/database_model.h"
#include "lib/db_key.h"
#include "lib/pass_info.h"
#include "lib/pki_evp.h"
#include "lib/PwDialogCore.h"

#include "main.h"

static QByteArray typed(pass_info *pi, const QString &text)
{
	PwDialog dialog(pi, true);
	dialog.passA->setText(text);
	dialog.passB->setText(text);
	dialog.accept();
	return dialog.result() == QDialog::Accepted ?
		QByteArray(dialog.getPass()) : QByteArray("not accepted");
}

void test_main::passwordDialogEncoding()
{
	for (const QString &text : { QString("Plain 1"),
			QString::fromUtf8("M\u00fcller"),
			QString::fromUtf8("\u043f\u0430\u0440\u043e\u043b\u044c") }) {
		pass_info pi("Password", "database password");
		pi.setPurpose(pass_info::DatabasePassword);
		QCOMPARE(typed(&pi, text), text.toUtf8());
		QCOMPARE(typed(&pi, text), QByteArray(
			PwDialogHeadless::readSource("pass:" + text)));
	}
	pass_info pin("PIN", "token PIN");
	pin.setPin();
	QCOMPARE(typed(&pin, QString::fromUtf8("M\u00fcller")),
		QByteArray("M\xfcller"));
}

/* Extra > Change DataBase password accepts the current password in the form
 * the old version stored: the only way to end that form */
void test_main::changeOldFormPassword()
{
	const QByteArray now = QString::fromUtf8("M\u00fcller").toUtf8();
	try {
		openDB();
		Database.model<db_key>()->changeDatabasePassword(
			Passwd(QByteArray("M\xfcller")));
		pwdialog->setExpectations(QList<pw_expect*>{
			new pw_expect(now.constData(), pw_ok),
			new pw_expect(now.constData(), pw_ok),
		});
		mainwin->changeDbPass();
		QCOMPARE(QByteArray(pki_evp::sessionPassword()), now);
		Passwd old(QByteArray("M\xfcller"));
		QVERIFY(!pki_evp::validateDatabasePassword(old));
	} catch (errorEx &err) {
		QFAIL(CCHAR(err.getString()));
	}
}
