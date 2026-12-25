/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2018 Christian Hohnstaedt.
 *
 * All rights reserved.
 */

#include "XcaWarning.h"
#include "XcaDialog.h"
#include "MainWindow.h"
#include "lib/func.h"
#include "lib/pkcs11_accept.h"

#include <QApplication>
#include <QClipboard>
#include <QPushButton>
#include <QDebug>
#include <QSqlDatabase>
#include <QTextEdit>

xcaWarningBox::xcaWarningBox(QWidget *w, const QString &txt,
				QMessageBox::Icon icn)
	: QMessageBox(icn, XCA_TITLE, txt, QMessageBox::NoButton, w)
{
	setObjectName("dlg_warning");
	setTextFormat(Qt::PlainText);
}

void xcaWarningBox::addButton(QMessageBox::StandardButton button,
				const QString &text)
{
	QPushButton *b = QMessageBox::addButton(button);
	if (b && !text.isEmpty())
		b->setText(text);
}

int xcaWarningGui::showBox(const QString &txt, QMessageBox::Icon icn,
			QMessageBox::StandardButtons b)
{
	QMessageBox w(icn, XCA_TITLE, txt, b, nullptr);
	w.setObjectName("dlg_message");
	return w.exec();
}

void xcaWarningGui::information(const QString &msg)
{
	showBox(msg, QMessageBox::Information, QMessageBox::Ok);
}

void xcaWarningGui::warning(const QString &msg)
{
	showBox(msg, QMessageBox::Warning, QMessageBox::Ok);
}

/* No dialog: a notice must not interrupt the work (BTD-148). It stays
 * in the status bar until the database is closed. */
void xcaWarningGui::notice(const QString &msg)
{
	if (mainwin)
		mainwin->showAuditNotice(msg);
	else
		qWarning().noquote() << msg;
}

bool xcaWarningGui::yesno(const QString &id, const QString &msg)
{
	(void)id;
	return showBox(msg, QMessageBox::Question,
		QMessageBox::Yes | QMessageBox::No) == QMessageBox::Yes;
}

bool xcaWarningGui::acceptLibrary(const QString &path)
{
	/* plain text: the path comes from the database */
	QMessageBox w(QMessageBox::Warning, XCA_TITLE, QString(),
			QMessageBox::Yes | QMessageBox::No, nullptr);
	w.setObjectName("dlg_message");
	w.setTextFormat(Qt::PlainText);
	w.setText(tr("The database names a PKCS#11 library that has not been "
		"accepted on this computer yet:\n\n%1\n\nIts code runs with your "
		"rights as soon as it is loaded. Accept it only if you know "
		"this library and it belongs to your security token.\n\n"
		"Accept and load this library?").arg(nativeSeparator(
			AcceptedLibraries::printable(path))));
	w.setDefaultButton(QMessageBox::No);
	w.setEscapeButton(QMessageBox::No);
	return w.exec() == QMessageBox::Yes;
}

bool xcaWarningGui::okcancel(const QString &id, const QString &msg)
{
	(void)id;
	return showBox(msg, QMessageBox::Warning,
		QMessageBox::Ok | QMessageBox::Cancel) == QMessageBox::Ok;
}

void xcaWarningGui::sqlerror(QSqlError err)
{
	qCritical() << "SQL ERROR:" << err.text();
}

void xcaWarningGui::error(const QString &msg)
{
	xcaWarningBox box(NULL, msg);
	box.addButton(QMessageBox::Apply, tr("Copy to Clipboard"));
	box.addButton(QMessageBox::Ok);
	if (box.exec() == QMessageBox::Apply) {
		QClipboard *cb = QApplication::clipboard();
		cb->setText(msg);
		if (cb->supportsSelection())
			cb->setText(msg, QClipboard::Selection);
	}
}

void xcaWarningGui::warningv3(const QString &msg, const extList &el)
{
	QString etext = QString("<h3>") + msg +
		QString("</h3><hr>") + el.getHtml("<br>");

	QTextEdit *textbox = new QTextEdit(etext);
	textbox->setObjectName("dlg_warningV3_text");
	XcaDialog *d = new XcaDialog(NULL, x509, textbox,
				QString(), QString());
	d->aboutDialog(QPixmap(":certImg"));
	d->exec();
	delete d;
}
