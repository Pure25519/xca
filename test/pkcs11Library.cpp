/* vi: set sw=4 ts=4:
 *
 * PKCS#11 libraries named in the settings of a database (BTD-370). The
 * library PKCS11_MARKER creates the file XCA_TEST_LIBRARY_MARKER when it
 * is loaded.
 */

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QLabel>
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
#include "ui_Options.h"
#include "ui_SearchPkcs11.h"
#include "widgets/Options.h"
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
	int asked = driver.texts.size();
	/* ticking it is a wish of the user: asked, No leaves it unticked */
	pkcs11::libraries.load("0:" + copy);
	QModelIndex row = pkcs11::libraries.index(0);
	bool ticked = pkcs11::libraries.setData(row, Qt::Checked,
						Qt::CheckStateRole);
	QString no = pkcs11::libraries.getPkcs11Provider();
	bool loadedNo = marker.loaded();
	driver.answer = QMessageBox::Yes;
	bool tickedYes = pkcs11::libraries.setData(row, Qt::Checked,
						Qt::CheckStateRole);
	bool loadedYes = marker.loaded();
	xcaWarning::setGui(new xcaWarningCore());
	QCOMPARE(asked, 2);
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

	Options *dlg = new Options(mainwin);
	QTimer::singleShot(0, dlg, [dlg]() {
		QMetaObject::invokeMethod(dlg, "addLib",
				Q_ARG(QString, PKCS11_MARKER));
		/* refused with an error, the dialog goes on */
		QMetaObject::invokeMethod(dlg, "addLib",
				Q_ARG(QString, "local.so"));
		dlg->accept();
	});
	xcaWarning::setGui(new xcaWarningGui());
	int r = dlg->exec();
	xcaWarning::setGui(new xcaWarningCore());
	delete dlg;
	pkcs11::libraries.load(Settings["pkcs11path"]);
	QCOMPARE(r, (int)QDialog::Accepted);
	/* the question of the open and the refusal of local.so */
	QCOMPARE(driver.texts.size(), 2);
	QVERIFY(driver.texts.last().contains("local.so"));
	QVERIFY(marker.loaded());
	QCOMPARE(pkcs11::libraries.rowCount(), 1);
	QCOMPARE(driver.texts.size(), 2);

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
	QCOMPARE(driver.texts.size(), 2);
	QFile::remove(AcceptedLibraries::fileName());
}

/* A name of the database is shown as it is: no HTML, which could load a
 * file, no extra lines, no hidden end */
void test_main::libraryNamesAreNoMarkup()
{
	const QString name = "<img src=\"none.png\">";

	openDB();
	QVERIFY(reopenWith(pwdialog, name));
	QLabel *l = mainwin->findChild<QLabel *>("dlg_main_auditNotice");
	QVERIFY(l && l->text().contains(name));
	QCOMPARE(l->textFormat(), Qt::PlainText);
	QVERIFY(l->toolTip().contains("&lt;img"));
	QVERIFY(!l->toolTip().contains("<img"));
	QString tip = pkcs11::libraries.index(0).data(Qt::ToolTipRole)
					.toString();
	QVERIFY2(tip.contains("&lt;img") && !tip.contains("<img"), CCHAR(tip));

	QCOMPARE(AcceptedLibraries::printable(
			QString("/a b") + QChar(0x2028) + QChar(0x202e) +
			QChar(0xa0) + "\n.so"),
		QString("/a b\\u2028\\u202e\\u00a0\\u000a.so"));

	QString code;
	try {
		AcceptedLibraries::canonical(
			QString(PKCS11_MARKER) + QChar(0) + "x");
	} catch (serviceError &err) {
		code = err.code;
	}
	QCOMPARE(code, QString("token_library_refused"));
}

/* A long list in the database: three times No is enough */
void test_main::fewLibraryQuestions()
{
	LoadMarker marker;
	BoxDriver driver;
	QStringList names;

	QFile::remove(AcceptedLibraries::fileName());
	openDB();
	for (int i = 0; i < 6; i++) {
		names << marker.path(QString("lib%1.so").arg(i));
		QVERIFY(QFile::copy(PKCS11_MARKER, names.last()));
	}
	driver.answer = QMessageBox::No;
	QVERIFY(reopenWith(pwdialog, names.join("\n")));
	QCOMPARE(driver.texts.size(), 3);
	QVERIFY(!marker.loaded());
}

/* The length of a name in the database does not widen the main window,
 * and the tooltip stays readable */
void test_main::longLibraryNameKeepsWindow()
{
	openDB();
	QLabel *l = mainwin->findChild<QLabel *>("dlg_main_auditNotice");
	QVERIFY(l);
	int window = mainwin->minimumSizeHint().width();
	int limit = 70 * l->fontMetrics().averageCharWidth() + 50;
	QVERIFY(reopenWith(pwdialog, QString(20000, 'x')));
	QVERIFY(!l->isHidden());
	QVERIFY2(l->minimumSizeHint().width() < limit,
		CCHAR(QString::number(l->minimumSizeHint().width())));
	QCoreApplication::processEvents();
	QVERIFY2(mainwin->minimumSizeHint().width() < window + limit + 50,
		CCHAR(QString::number(mainwin->minimumSizeHint().width())));
	QVERIFY2(l->toolTip().size() < 2000,
		CCHAR(QString::number(l->toolTip().size())));
	/* the start of the message and its end */
	QVERIFY(l->toolTip().contains("xxx"));
	QVERIFY(l->toolTip().contains("token_library_refused"));
}

/* A notice does not replace an earlier one of the same open database */
void test_main::noticesAreCollected()
{
	openDB();
	QLabel *l = mainwin->findChild<QLabel *>("dlg_main_auditNotice");
	QVERIFY(l);
	QVERIFY(reopenWith(pwdialog, "one.so\ntwo.so"));
	QVERIFY(l->toolTip().contains("one.so"));
	QVERIFY(l->toolTip().contains("two.so"));
	QVERIFY2(l->text().contains("one.so") && l->text().endsWith("(+1)"),
		CCHAR(l->text()));

	/* the same one again is no new one */
	mainwin->showAuditNotice("Audit checkpoint skipped");
	mainwin->showAuditNotice("Audit checkpoint skipped");
	QVERIFY2(l->text().endsWith("(+2)"), CCHAR(l->text()));
	QVERIFY(l->toolTip().contains("one.so"));
	QVERIFY(l->toolTip().contains("Audit checkpoint skipped"));

	/* a long list: the tooltip names the first and the last ones and the
	 * number of the others */
	for (int i = 0; i < 1000; i++)
		mainwin->showAuditNotice(QString("notice %1").arg(i));
	QVERIFY(l->text().endsWith("(+1002)"));
	QVERIFY(l->toolTip().contains("one.so"));
	QVERIFY(l->toolTip().contains("notice 999"));
	QVERIFY(l->toolTip().contains("(+993)"));
	QVERIFY(l->toolTip().size() < 20000);

	mainwin->close_database();
	QVERIFY(l->isHidden() && l->text().isEmpty());
	QVERIFY(l->toolTip().isEmpty());

	/* nor of one that could not be opened */
	mainwin->showAuditNotice("failed open");
	mainwin->close_database();
	QVERIFY(l->isHidden());

	/* nothing of the last database is left */
	pwdialog->setExpectations(QList<pw_expect*>{
		new pw_expect("testdbpass", pw_ok),
	});
	Database.open("testdb.xdb");
	mainwin->showAuditNotice("later");
	QCOMPARE(l->text(), QString("later"));
}
