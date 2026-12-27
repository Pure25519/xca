/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2001 - 2014 Christian Hohnstaedt.
 *
 * All rights reserved.
 */


#include "CertExtend.h"
#include "CertTreeView.h"
#include "RevocationList.h"
#include "lib/audit.h"
#include "lib/base.h"
#include "lib/ca_urls.h"
#include "lib/db_x509.h"
#include "lib/func.h"
#include "lib/issuance.h"
#include "lib/pki_key.h"
#include "lib/pki_x509.h"
#include "lib/sql.h"
#include "widgets/validity.h"
#include "widgets/XcaWarning.h"
#include <QLabel>
#include <QLineEdit>
#include <QComboBox>
#include <QCheckBox>
#include <QMessageBox>


CertExtend::CertExtend(QWidget *parent, pki_x509 *s)
	:QDialog(parent)
{
	setupUi(this);
	setWindowTitle(XCA_TITLE);
	image->setPixmap(QPixmap(":certImg"));
	validNumber->setText("1");
	validRange->setCurrentIndex(2);
	on_applyTime_clicked();
	signer = s;
	notAfter->setEndDate(true);
}

void CertExtend::setSignKey(pki_key *key)
{
	hashAlgo->setupHashes(key->possibleHashNids());
	hashAlgo->setDefaultHash();
	/* a configured default the key does not offer leaves the first
	 * entry of the box: never preselect SHA-1 or MD5. A token that
	 * offers nothing else keeps it shown and the service refuses it
	 * (signature_hash_not_allowed) */
	if (hashAlgo->current().isInsecure())
		hashAlgo->setCurrent(digest::getBuiltinDefault());
}

digest CertExtend::hashFor(const pki_key *key) const
{
	if (key && key->digestLess())
		return digest(QString());
	digest d = hashAlgo->current();
	/* empty after a key without a digest */
	return d.MD() ? d : digest::getDefault();
}

void CertExtend::on_applyTime_clicked()
{
	notAfter->setDiff(notBefore, validNumber->text().toInt(),
				     validRange->currentIndex());
}

void CertExtend::on_keepSerial_toggled(bool checked)
{
	if (checked) {
		old_revoke = revoke->isChecked();
		revoke->setEnabled(false);
		revoke->setChecked(false);

		old_replace = replace->isChecked();
		replace->setEnabled(false);
		replace->setChecked(true);
	} else {
		revoke->setEnabled(true);
		revoke->setChecked(old_revoke);

		replace->setEnabled(true);
		replace->setChecked(old_replace);
	}
}

void CertExtend::accept()
{
	if (signer && notBefore->getDate() < signer->getNotBefore()) {
		QString text = tr("The certificate will be earlier valid than the signer. This is probably not what you want.");
		xcaWarningBox msg(this, text);
		msg.addButton(QMessageBox::Ok, tr("Edit dates"));
		msg.addButton(QMessageBox::Close, tr("Abort rollout"));
		msg.addButton(QMessageBox::Apply, tr("Continue rollout"));
		msg.addButton(QMessageBox::Yes, tr("Adjust date and continue"));
		switch (msg.exec())
		{
			case QMessageBox::Ok:
			case QMessageBox::Cancel:
				return;
			case QMessageBox::Close:
				reject();
				return;
			case QMessageBox::Apply:
				break;
			case QMessageBox::Yes:
				notBefore->setDate(signer->getNotBefore());
		}
	}
	/* a signer with the undefined notAfter caps nothing (BTD-51); "No
	 * well-defined expiration" is an undefined end, which a finite signer
	 * caps as well: warn as NewX509 does (BTD-118) */
	a1time requestedEnd = notAfter->getDate();
	if (noWellDefinedExpDate->isChecked())
		requestedEnd.setUndefined();
	bool capped = false;
	a1time cappedEnd = IssuanceSpec::cappedNotAfter(requestedEnd,
							signer, &capped);
	if (capped) {
		QString text = tr("The certificate will be longer valid than the signer. This is probably not what you want.");
		xcaWarningBox msg(this, text);
		msg.addButton(QMessageBox::Ok, tr("Edit dates"));
		msg.addButton(QMessageBox::Close, tr("Abort rollout"));
		/* no "Continue rollout": the renewal caps the end at the
		 * issuer chain anyway (db_x509::renew(), BTD-56), so it would
		 * promise an uncapped certificate that is never issued
		 * (BTD-107) */
		msg.addButton(QMessageBox::Yes, tr("Adjust date and continue"));
		switch (msg.exec())
		{
			case QMessageBox::Ok:
			case QMessageBox::Cancel:
				return;
			case QMessageBox::Close:
				reject();
				return;
			case QMessageBox::Yes:
				noWellDefinedExpDate->setChecked(false);
				notAfter->setDate(cappedEnd);
		}
	}
	QDialog::accept();
}

/* GUI glue of the certificate renewal, moved from lib/db_x509.cpp
 * (BTD-33) and into the certificate view (BTD-36). All selected
 * certificates are renewed by db_x509::renew() in one transaction,
 * through the checks and the audit of every issuance (BTD-56); only
 * then are the old ones revoked (db_x509::revoke()) or deleted. */
void CertTreeView::renewal(QModelIndexList indexes)
{
	if (!basemodel)
		return;
	db_x509 *certs = this->certs();
	pki_x509 *oldcert = NULL, *signer = NULL;
	pki_key *signkey = NULL;
	CertExtend *dlg = NULL;
	x509rev r;
	bool doRevoke = false;
	bool doReplace = false;

	if (indexes.size() == 0)
		return;
	QModelIndex idx = indexes[0];

	try {
		oldcert = db_base::fromIndex<pki_x509>(idx);
		if (!oldcert || !(signer = RenewalSpec::issuerOf(oldcert)) ||
				!(signkey = signer->getRefKey()) ||
				signkey->isPubKey())
			return;
		bool renew_myself = signer == oldcert;
		dlg = new CertExtend(NULL, renew_myself ? NULL : signer);
		dlg->revoke->setEnabled(!renew_myself);
		dlg->setSignKey(signkey);
		if (!dlg->exec()) {
			delete dlg;
			return;
		}
		if (dlg->revoke->isChecked() && !renew_myself) {
			Revocation *revoke = new Revocation(indexes);
			doRevoke = revoke->exec();
			r = revoke->getRevocation();
			delete revoke;
		}
		doReplace = dlg->replace->isChecked();
		QList<RenewalSpec> specs;
		foreach(idx, indexes) {
			oldcert = db_base::fromIndex<pki_x509>(idx);
			if (!oldcert)
				continue;
			RenewalSpec spec;
			spec.predecessor = oldcert;
			spec.notBefore = dlg->notBefore->getDate();
			if (dlg->noWellDefinedExpDate->isChecked())
				spec.notAfter.setUndefined();
			else
				spec.notAfter = dlg->notAfter->getDate();
			pki_x509 *s = RenewalSpec::issuerOf(oldcert);
			spec.hashAlgo = dlg->hashFor(s ? s->getRefKey() : nullptr);
			spec.keepSerial = dlg->keepSerial->isChecked();
			specs << spec;
		}
		ServiceContext ctx = ServiceContext::localUser(
					ServiceContext::gui);
		/* Renewal, revocation and "replace" are one transaction,
		 * so that no other writer comes in between (BTD-342); the
		 * signing keys before it */
		KeyUnlock unlock;
		certs->unlockRenewalKeys(ctx, specs, unlock);
		/* the failure entries are rolled back with it */
		AuditFailureCapture capture;
		QList<pki_x509 *> renewed;
		QList<CaUrlNotes> notes;
		QStringList remarks;
		try {
			Transaction;
			TransThrow();
			renewed = certs->renew(ctx, specs, &notes);
			/* before the old certificates are deleted (BTD-374) */
			for (const RenewalSpec &r : specs) {
				IssuanceSpec s = r.issuanceSpec();
				if (!s.profileFault.isEmpty())
					remarks << tr("'%1' was issued under version %2 of the profile '%3', in which '%4' is wrong; its names and extensions are copied, also what the corrected profile would refuse")
						.arg(r.predecessor->getIntName(),
							QString::number(s.profileVersion),
							s.profile, s.profileFault);
			}
			if (doRevoke) {
				foreach(idx, indexes) {
					oldcert = db_base::fromIndex<pki_x509>(idx);
					if (oldcert && !oldcert->isRevoked())
						certs->revoke(ctx, oldcert, r);
				}
			}

			// delete old certificates if requested
			if (doReplace) {
				QList<pki_base *> old;
				foreach(idx, indexes) {
					if (db_base::fromIndex<pki_x509>(idx))
						old << db_base::fromIndex(idx);
				}
				certs->deleteItems(ctx, old);
			}
			TransCommitThrow();
			capture.discard();
		} catch (...) {
			capture.replay();
			throw;
		}
		for (pki_x509 *newcert : renewed)
			certs->createSuccess(newcert);
		/* the URLs of the CA are no silent change (BTD-354) */
		for (int i = 0; i < notes.size(); i++)
			for (const CaUrlNotes::Replaced &u : notes[i].replaced)
				remarks << tr("%1 of '%2' has the URLs of the CA now: %3 (before: %4)")
					.arg(u.extension, renewed[i]->getIntName(),
						u.now, u.before);
		if (!remarks.isEmpty())
			XCA_INFO(remarks.join("\n"));
	}
	catch (errorEx &err) {
		XCA_ERROR(err);
	}
	delete dlg;
	emit certs->columnsContentChanged();
}
