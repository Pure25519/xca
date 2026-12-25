/* vi: set sw=4 ts=4:
 *
 * PKCS#11 libraries named in the settings of a database (BTD-370). The
 * library PKCS11_MARKER creates the file XCA_TEST_LIBRARY_MARKER when it
 * is loaded.
 */

#include <QDir>
#include <QFile>
#include <QMessageBox>
#include <QPushButton>
#include <QSqlQuery>
#include <QTemporaryDir>
#include <QTest>
#include <QTimer>

#include "lib/database_model.h"
#include "lib/exception.h"
#include "widgets/MainWindow.h"
#include "widgets/XcaWarning.h"

#include "main.h"

/* Answers every message box while it lives, in the GUI thread, and
 * records its text and its default button */
class BoxDriver : public QTimer
{
  public:
	QStringList texts{}, defaults{};
	QMessageBox::StandardButton answer{ QMessageBox::NoButton };

	BoxDriver()
	{
		connect(this, &QTimer::timeout, this, [this]() {
			QMessageBox *box = qobject_cast<QMessageBox *>(
					QApplication::activeModalWidget());
			if (!box)
				return;
			texts << box->text();
			QPushButton *def = box->defaultButton();
			defaults << (def ? box->standardButton(def) ==
				QMessageBox::No ? "No" : "other" : "none");
			QAbstractButton *b = box->button(answer);
			if (b)
				b->click();
			else
				box->reject();
		});
		start(20);
	}
};

/* A marker file of its own for each test */
class LoadMarker
{
	QTemporaryDir dir{};

  public:
	LoadMarker()
	{
		qputenv("XCA_TEST_LIBRARY_MARKER",
			QFile::encodeName(dir.filePath("marker")));
	}
	~LoadMarker()
	{
		qunsetenv("XCA_TEST_LIBRARY_MARKER");
	}
	/* loaded since the last call */
	bool loaded()
	{
		return QFile::remove(dir.filePath("marker"));
	}
	QString path(const QString &name) const
	{
		return dir.filePath(name);
	}
};

/* Closes the test database, names libraries in it and opens it with the
 * dialogs of the GUI */
static bool reopenWith(PwDialogMock *pwdialog, const QString &libraries)
{
	QSqlQuery q;
	bool ok = q.exec("DELETE FROM settings WHERE key_ LIKE 'pkcs11path%'")
		&& q.prepare("INSERT INTO settings (key_, value) "
			"VALUES ('pkcs11path', ?)");
	q.addBindValue(libraries);
	ok = ok && q.exec();
	q = QSqlQuery();
	mainwin->close_database();
	pwdialog->setExpectations(QList<pw_expect*>{
		new pw_expect("testdbpass", pw_ok),
	});
	xcaWarning::setGui(new xcaWarningGui());
	try {
		Database.open("testdb.xdb");
	} catch (...) {
		ok = false;
	}
	xcaWarning::setGui(new xcaWarningCore());
	return ok && Database.isOpen();
}

/* Escape or Enter in a dialog that appears loads nothing */
void test_main::foreignLibraryNotLoaded()
{
	LoadMarker marker;
	BoxDriver driver;

	openDB();
	QVERIFY(reopenWith(pwdialog, "1:" PKCS11_MARKER));
	QVERIFY2(!marker.loaded(), "a library named in the database was loaded");
}

void test_main::relativeLibraryNotLoaded()
{
	LoadMarker marker;
	BoxDriver driver;

	QFile::remove("local.so");
	QVERIFY(QFile::copy(PKCS11_MARKER, "local.so"));
	openDB();
	bool plain = reopenWith(pwdialog, "1:local.so") && !marker.loaded();
	bool dot = reopenWith(pwdialog, "./local.so") && !marker.loaded();
	QFile::remove("local.so");
	QVERIFY2(plain && dot, "a library of the current directory was loaded");
}
