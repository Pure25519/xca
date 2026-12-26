/* vi: set sw=4 ts=4:
 *
 * Extra > Dump DataBase after the password prompt of the database was
 * cancelled (BTD-349): the private keys were written unencrypted. Now the
 * dump asks for the password first and writes nothing without it.
 */

#include <QAction>
#include <QApplication>
#include <QDir>
#include <QFileDialog>
#include <QSqlQuery>
#include <QTemporaryDir>
#include <QTimer>

#include "widgets/MainWindow.h"
#include "lib/database_model.h"
#include "lib/db_key.h"
#include "lib/exception.h"
#include "lib/pki_evp.h"
#include "lib/XcaWarningCore.h"

#include "main.h"

/* The menu entry, with dir chosen in the file dialog */
static void dumpTo(MainWindow *mainwin, const QString &dir)
{
	QAction *a = mainwin->findChild<QAction *>("act_extra_dumpDatabase");
	QVERIFY(a);
	QTimer choose;
	QObject::connect(&choose, &QTimer::timeout, [&]() {
		for (QWidget *w : QApplication::topLevelWidgets()) {
			QFileDialog *dlg = qobject_cast<QFileDialog *>(w);
			if (!dlg || !dlg->isVisible())
				continue;
			choose.stop();
			dlg->setDirectory(dir);
			static_cast<QDialog *>(dlg)->accept();
		}
	});
	choose.start(50);
	a->trigger();
}

void test_main::dumpAfterCancelledPassword()
{
	try {
		openDB();
		Database.model<db_key>()->newKey(keyjob("EC:prime256v1"),
						"dump key");
		pwdialog->setExpectations(QList<pw_expect*>{
			new pw_expect("", pw_cancel),    /* open */
			new pw_expect("", pw_cancel),    /* first dump */
			new pw_expect("testdbpass", pw_ok),
		});
		Database.close();
		Database.open("testdb.xdb");
		mainwin->setup_open_database();
		QVERIFY(Database.isOpen());

		QTemporaryDir dir;
		QVERIFY(dir.isValid());
		dumpTo(mainwin, dir.path());
		QCOMPARE(QDir(dir.path()).entryList(QDir::AllEntries |
			QDir::NoDotAndDotDot), QStringList());

		dumpTo(mainwin, dir.path());
		QDir keys(dir.path() + "/keys");
		QStringList files = keys.entryList(QDir::Files);
		QCOMPARE(files.size(), 1);
		QFile f(keys.filePath(files[0]));
		QVERIFY(f.open(QIODevice::ReadOnly));
		QVERIFY(f.readAll().contains("BEGIN ENCRYPTED PRIVATE KEY"));
	} catch (errorEx &err) {
		QFAIL(CCHAR(err.getString()));
	}
}

class errorTexts : public xcaWarningCore
{
	QStringList &texts;
  public:
	explicit errorTexts(QStringList &t) : texts(t) { }
	void error(const QString &msg) override { texts << msg; }
};

/* Extra > Change DataBase password after another program changed the password:
 * said before the questions, not after the new password was typed */
void test_main::changeStalePassword()
{
	QStringList texts;
	openDB();
	QSqlQuery q;
	q.prepare("UPDATE settings SET value=? WHERE key_='pwhash'");
	q.addBindValue(pki_evp::sha512passwT("other", pki_evp::sessionHash()));
	QVERIFY(q.exec());
	pwdialog->setExpectations(QList<pw_expect*>{});
	xcaWarning::setGui(new errorTexts(texts));
	mainwin->changeDbPass();
	xcaWarning::setGui(new xcaWarningCore());
	QCOMPARE(texts.size(), 1);
	QVERIFY2(texts[0].contains("Another program"), CCHAR(texts[0]));
}
