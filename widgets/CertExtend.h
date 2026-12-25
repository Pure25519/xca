/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2001 - 2010 Christian Hohnstaedt.
 *
 * All rights reserved.
 */

#ifndef __CERTEXTEND_H
#define __CERTEXTEND_H

#include "ui_CertExtend.h"
#include "lib/digest.h"
#include "lib/pki_x509.h"

class pki_key;

class CertExtend: public QDialog, public Ui::CertExtend
{
	Q_OBJECT

	pki_x509 *signer{};
	bool old_replace{};
	bool old_revoke{};

   public:
	CertExtend(QWidget *parent, pki_x509 *s);
	/* The digests the box offers, the default one selected */
	void setSignKey(pki_key *key);
	/* What a renewal signed with key uses: the choice of the box, never
	 * the digest of the old certificate (BTD-344) */
	digest hashFor(const pki_key *key) const;

   public slots:
	void on_applyTime_clicked();
	void on_keepSerial_toggled(bool);
	void accept();

};
#endif
