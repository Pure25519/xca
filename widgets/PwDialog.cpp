/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2014 Christian Hohnstaedt.
 *
 * All rights reserved.
 */

#include "lib/func.h"
#include "lib/base.h"
#include "lib/Passwd.h"
#include "lib/exception.h"
#include "XcaWarning.h"
#include "PwDialog.h"
#include "MainWindow.h"
#include "ui_SelectToken.h"

#include <QDebug>
#include <QPushButton>
#include <QThread>
#include <QApplication>
#include <QInputDialog>

static int hex2bin(QString &x, Passwd *final)
{
	bool ok = false;
	int len = x.length();

	if (len % 2)
		return -1;
	len /= 2;

	final->clear();

	for (int i=0; i<len; i++) {
		final->append((x.mid(i*2, 2).toInt(&ok, 16)) & 0xff);
		if (!ok)
			return -1;
	}
	return len;
}

enum open_result PwDialogUI::execute(pass_info *p, Passwd *passwd,
					bool write, bool abort)
{
	PwDialog *dlg = new PwDialog(p, write);
	if (abort)
		dlg->addAbortButton();
	enum open_result result = (enum open_result)dlg->exec();
	*passwd = dlg->getPass();
	delete dlg;
	if (result == pw_exit)
		throw pw_exit;
	return result;
}

/* The parent of the dialogs created here: the active window of XCA, the
 * main window while XCA has no focus (BTD-177). Without a parent the
 * dialog is not modal to XCA, not centred on it and may open behind it. */
static QWidget *dialogParent()
{
	QWidget *active = qApp->activeWindow();
	return active ? active : mainwin;
}

int PwDialogUI::selectToken(const QStringList &names)
{
	Ui::SelectToken ui;
	QDialog *select_slot = new QDialog(dialogParent());
	ui.setupUi(select_slot);
	ui.image->setPixmap(QPixmap(":scardImg"));
	ui.tokenBox->addItems(names);
	ui.buttonBox->button(QDialogButtonBox::Ok)->setText(QObject::tr("Select"));
	select_slot->setWindowTitle(XCA_TITLE);
	if (select_slot->exec() == 0) {
		delete select_slot;
		return -1;
	}
	int selected = ui.tokenBox->currentIndex();
	delete select_slot;
	return selected;
}

int PwDialogUI::selectKeySlot(const QString &label, const QStringList &names)
{
	/* Cancel returns the first slot, as the dialog always did */
	QString name = QInputDialog::getItem(nullptr, XCA_TITLE,
			QCoreApplication::translate("pki_scard",
				"Select Slot of %1").arg(label),
			names, 0, false);
	return names.indexOf(name);
}

static QDialog *newPinPadBox()
{
	QDialog *box = new QDialog(NULL, Qt::WindowStaysOnTopHint);
	box->setWindowTitle(XCA_TITLE);
	QHBoxLayout *h = new QHBoxLayout(box);
	QLabel *l = new QLabel();
	l->setPixmap(QPixmap(":scardImg"));
	l->setMaximumSize(QSize(95, 40));
	l->setScaledContents(true);
	h->addWidget(l);
	l = new QLabel(QObject::tr("Please enter the PIN on the PinPad"));
	h->addWidget(l);
	return box;
}

void PwDialogUI::pinPadLogin(pass_info *p, QThread *login)
{
	(void)p;
	QDialog *pinpadbox = newPinPadBox();
	pinpadbox->show();
	login->start();
	while(!login->wait(20)) {
		qApp->processEvents();
		pinpadbox->raise();
	}
	delete pinpadbox;
}

PwDialog::PwDialog(pass_info *p, bool write)
	:QDialog(dialogParent()), pi(p)
{
	pi = p;
	setupUi(this);
	image->setPixmap(QPixmap(pi->getImage()));
	description->setText(pi->getDescription());
	title->setText(pi->getType());
	if (!pi->getTitle().isEmpty())
		setWindowTitle(pi->getTitle());
	else
		setWindowTitle(XCA_TITLE);
	if (!pi->isPin())
		takeHex->hide();
	setRW(write);
}

void PwDialog::setRW(bool write)
{
	wrDialog = write;
	if (write) {
		label->setText(pi->getType());
		repeatLabel->setText(tr("Repeat %1").arg(pi->getType()));
		label->show();
		passA->show();
	} else {
		repeatLabel->setText(pi->getType());
		label->hide();
		passA->hide();
	}
}

void PwDialog::accept()
{
	if (wrDialog && (passA->text() != passB->text())) {
		XCA_WARN(tr("%1 mismatch").arg(pi->getType()));
		return;
	}
	QString pw = passB->text();
	if (takeHex->isChecked()) {
		int ret = hex2bin(pw, &final);
		if (ret == -1) {
			XCA_WARN(tr("Hex password must only contain the characters '0' - '9' and 'a' - 'f' and it must consist of an even number of characters"));
			return;
		}
	} else {
		/* a PIN stays Latin-1, see PwDialogHeadless::readSource() */
		final = pi->isPin() ? Passwd(pw.toLatin1()) : passwordBytes(pw);
	}
	QDialog::accept();
}

void PwDialog::buttonPress(QAbstractButton *but)
{
	qDebug() << "buttonBox->standardButton(but)" << buttonBox->buttonRole(but) << QDialogButtonBox::DestructiveRole;
	switch (buttonBox->buttonRole(but)) {
	case QDialogButtonBox::AcceptRole:
		accept();
		break;
	case QDialogButtonBox::RejectRole:
		reject();
		break;
	case QDialogButtonBox::ResetRole:
		done(pw_exit);
		break;
	default:
		break;
	}
}

void PwDialog::addAbortButton()
{
	buttonBox->addButton(tr("Exit"), QDialogButtonBox::ResetRole);
}
