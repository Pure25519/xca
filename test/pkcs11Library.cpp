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
#include "lib/pkcs11.h"
#include "lib/pkcs11_accept.h"
#include "lib/settings.h"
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

/* One question with the full path, the default is No; Escape loads
 * nothing, and it is asked again with the next open */
void test_main::foreignLibraryNotLoaded()
{
	LoadMarker marker;
	BoxDriver driver;

	QFile::remove(AcceptedLibraries::fileName());
	openDB();
	for (int i = 1; i <= 2; i++) {
		QVERIFY(reopenWith(pwdialog, "1:" PKCS11_MARKER));
		QVERIFY2(!marker.loaded(),
			"a library named in the database was loaded");
		QCOMPARE(driver.texts.size(), i);
		QCOMPARE(driver.defaults.last(), QString("No"));
		QVERIFY(driver.texts.last().contains(
			QFileInfo(PKCS11_MARKER).canonicalFilePath()));
		driver.answer = QMessageBox::No;
	}
	QVERIFY(!QFile::exists(AcceptedLibraries::fileName()));
	/* the row of the database stays */
	QCOMPARE((QString)Settings["pkcs11path"], QString("1:" PKCS11_MARKER));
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
	/* nothing to decide: no question */
	QVERIFY2(driver.texts.isEmpty(), CCHAR(driver.texts.join("; ")));
}

/* Yes loads the library now and later, without another question */
void test_main::acceptedLibraryLoaded()
{
	LoadMarker marker;
	BoxDriver driver;

	QFile::remove(AcceptedLibraries::fileName());
	openDB();
	driver.answer = QMessageBox::Yes;
	QVERIFY(reopenWith(pwdialog, "1:" PKCS11_MARKER));
	QVERIFY(marker.loaded());
	QCOMPARE(driver.texts.size(), 1);
	QVERIFY(reopenWith(pwdialog, "1:" PKCS11_MARKER));
	QVERIFY(marker.loaded());
	QCOMPARE(driver.texts.size(), 1);

	/* a declined one is not asked again by the options of this session */
	QString copy = marker.path("copy.so");
	QVERIFY(QFile::copy(PKCS11_MARKER, copy));
	driver.answer = QMessageBox::No;
	QVERIFY(reopenWith(pwdialog, copy));
	QCOMPARE(driver.texts.size(), 2);
	xcaWarning::setGui(new xcaWarningGui());
	pkcs11::libraries.load("0:" + copy);
	pkcs11::libraries.load("1:" + copy);
	QModelIndex row = pkcs11::libraries.index(0);
	QCOMPARE(driver.texts.size(), 2);
	/* ticking it is a wish of the user: asked, No leaves it unticked */
	pkcs11::libraries.load("0:" + copy);
	row = pkcs11::libraries.index(0);
	bool ticked = pkcs11::libraries.setData(row, Qt::Checked,
						Qt::CheckStateRole);
	QString no = pkcs11::libraries.getPkcs11Provider();
	bool loadedNo = marker.loaded();
	driver.answer = QMessageBox::Yes;
	bool tickedYes = pkcs11::libraries.setData(row, Qt::Checked,
						Qt::CheckStateRole);
	bool loadedYes = marker.loaded();
	xcaWarning::setGui(new xcaWarningCore());
	QVERIFY(!ticked && !loadedNo);
	QCOMPARE(no, "0:" + copy);
	QVERIFY(tickedYes && loadedYes);
	QCOMPARE(driver.texts.size(), 4);
	QFile::remove(AcceptedLibraries::fileName());
}

/* Adding a library in the options accepts it, also one that the database
 * already names; a relative name is refused */
void test_main::optionsAcceptLibrary()
{
	LoadMarker marker;
	BoxDriver driver;

	QFile::remove(AcceptedLibraries::fileName());
	openDB();
	driver.answer = QMessageBox::No;
	QVERIFY(reopenWith(pwdialog, "1:" PKCS11_MARKER));
	QVERIFY(!marker.loaded());
	QCOMPARE(pkcs11::libraries.rowCount(), 1);

	pkcs11_lib *l = pkcs11::libraries.add_lib(PKCS11_MARKER);
	QVERIFY(l && l->filename() == PKCS11_MARKER);
	QVERIFY(marker.loaded());
	QCOMPARE(pkcs11::libraries.rowCount(), 1);
	QCOMPARE(driver.texts.size(), 1);

	QString code;
	try {
		pkcs11::libraries.add_lib("local.so");
	} catch (serviceError &err) {
		code = err.code;
	}
	QCOMPARE(code, QString("token_library_refused"));
	QCOMPARE(pkcs11::libraries.rowCount(), 1);

	QVERIFY(reopenWith(pwdialog, "1:" PKCS11_MARKER));
	QVERIFY(marker.loaded());
	QCOMPARE(driver.texts.size(), 1);
	QFile::remove(AcceptedLibraries::fileName());
}
