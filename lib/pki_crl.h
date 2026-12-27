/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2001 - 2020 Christian Hohnstaedt.
 *
 * All rights reserved.
 */


#ifndef __PKI_CRL_H
#define __PKI_CRL_H

#include <openssl/bio.h>
#include "pki_x509.h"
#include "pki_key.h"
#include "x509name.h"

#define VIEW_crls_num 6
#define VIEW_crls_issuer 7
#define VIEW_crls_crl 8

#include "digest.h"

/* Input of db_crl::newCrl() (BTD-33). The defaults come from the CA:
 * next CRL number, nextUpdate = lastUpdate + its CRL days. Every CRL
 * carries the authority key identifier and a CRL number (certstrap
 * rule 7, OPC UA), so neither is optional. */
class crljob
{
	/* of every generation of the issuer (BTD-342) */
	static a1int lastNumber(pki_x509 *issuer);
	/* the CRL setting of the issuer (BTD-355), a fallback for a damaged
	 * one: without a person who sees it ask CrlPolicy::of() first */
	static int daysOf(const pki_x509 *issuer);

  public:
	pki_x509 *issuer{};
	bool withReason{};
	bool subAltName{};          // issuerAltName copied from the CA
	a1int crlNumber{};          // must exceed the CA's last CRL number
	int crlDays{};
    digest hashAlgo{};
	a1time lastUpdate{};
	a1time nextUpdate{};
	/* Why the CRL is issued, the audit param trigger of crl.generate
	 * (BTD-42): command, init, revoke, reissue_due, incomplete,
	 * missing; empty
	 * for the GUI */
	QString trigger{};
	/* The checks of thisUpdate that bxc-pki crl --allow-stale-crl
	 * overrode, the audit param allow_stale (BTD-220): a comma list of
	 * expired_at_issue, this_update_before_latest; empty for none */
	QString allowStale{};

	crljob(pki_x509 *x = nullptr) : issuer(x),
		withReason(true),
		subAltName(true),
		crlNumber(lastNumber(issuer)),
		crlDays(daysOf(issuer)),
		hashAlgo(digest::getDefault()),
		nextUpdate(lastUpdate.addDays(crlDays))
	{
		crlNumber++;
		if (x) {
			pki_key *key = x->getPubKey();
			if (key)
				hashAlgo.adjust(key->possibleHashNids());
			delete key;
		}
	}
};

class pki_crl: public pki_x509name
{
		Q_OBJECT
	friend class pki_x509;
	protected:
		QVariant issuerSqlId{};
		X509_CRL *crl{};
		extList extensions() const;
		void collect_properties(QMap<QString, QString> &prp) const;
	public:
		pki_crl(const QString &name = QString());
		~pki_crl();
		void fromPEM_BIO(BIO *bio, const QString &name);
		void fromBytes(const QByteArray &ba, const QString &fname);
		QString getSigAlg() const;
		void writeDefault(const QString &dirname) const;
		void createCrl(const QString d, pki_x509 *iss);
		void addRev(const x509rev &rev, bool withReason=true);
		void addExt(int nid, QString value);
		/* step names the extension in the error (BTD-198) */
		void addV3ext(const x509v3ext &e, const char *step = "extension");
		/* crl_build_failed if the CRL does not list exactly serials
		 * (hex), number, and the AKI when expected (BTD-198) */
		void checkContent(const QStringList &serials,
				const a1int &number, bool akiExpected) const;
		void sign(pki_key *key, const digest &digest);
		void writeCrl(QIODevice &file, bool pem = true) const;
		pki_x509 *getIssuer() const;
		QString getIssuerName() const;
		void setIssuer(pki_x509 *iss);
		x509name getSubject() const;
		const X509_CRL *getCrl() const
		{
			return crl;
		}
		void setLastUpdate(const a1time &t);
		void setNextUpdate(const a1time &t);
		a1time getNextUpdate() const;
		a1time getLastUpdate() const;
		bool verify(pki_x509 *issuer);
		int numRev() const;
		x509revList getRevList();
		QString printV3ext();
		x509v3ext getExtByNid(int nid);
		a1int getVersion();
		QVariant column_data(const dbheader *hd) const;
		QVariant getIcon(const dbheader *hd) const;
		a1time column_a1time(const dbheader *hd) const;
		QString getMsg(msg_type msg, int n = 1) const;
		void d2i(QByteArray &ba);
		QByteArray i2d() const;
		void setCrlNumber(a1int num);
		bool getCrlNumber(a1int *num) const;
		a1int getCrlNumber() const;
		bool pem(BioByteArray &b, const ExportOptions &opts);
		bool visible() const;
		QSqlError lookupIssuer();
		QSqlError insertSqlData();
		QSqlError deleteSqlData();
		void restoreSql(const QSqlRecord &rec);
		QStringList icsVEVENT() const;
		void print(BioByteArray &b, enum print_opt opt) const;
};

#endif
