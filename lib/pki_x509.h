/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2001 - 2020 Christian Hohnstaedt.
 *
 * All rights reserved.
 */

#ifndef __PKI_X509_H
#define __PKI_X509_H

#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/pem.h>
#include "database_model.h"
#include "pki_x509super.h"
#include "x509rev.h"
#include "x509v3ext.h"
#include "pkcs11.h"

#define VIEW_x509_serial 7
#define VIEW_x509_issuer 8
#define VIEW_x509_ca 9
#define VIEW_x509_cert 10
#define VIEW_x509_auth_template 11
#define VIEW_x509_auth_crlExpire 12
#define VIEW_x509_auth_crlNo 13
#define VIEW_x509_auth_crlDays 14
#define VIEW_x509_auth_dnPolicy_UNUSED 15
#define VIEW_x509_revocation 16

class pki_key;

class pki_x509 : public pki_x509super
{
		Q_OBJECT
	public:
		/* CRL validity of a CA without own setting: P7D (BTD-33).
		 * Each CA keeps its own value (CA Properties, authority
		 * table); a CRL takes it from there. */
		static const int defaultCrlDays = 7;
	private:
		QVariant issuerSqlId{};
		a1time crlExpire{};
		a1int crlNumber{};
		int crlDays{ defaultCrlDays };
		QVariant caTemplateSqlId{};
		X509 *cert{};
		x509rev revocation{};
		void init();
		void resetX509ReqCount() const;

	protected:
		int sigAlg() const;
		void collect_properties(QMap<QString, QString> &prp) const;

	public:
		pki_x509(X509 *c);
		pki_x509(const pki_x509 *crt);
		pki_x509(const QString &name = QString());
		~pki_x509();

		void setSigner(pki_x509 *s)
		{
			issuerSqlId = s ? s->getSqlItemId() : QVariant();
		}
		void fromBytes(const QByteArray &ba, const QString &fname);
		void load_token(pkcs11 &p11, CK_OBJECT_HANDLE object);
		void store_token(bool alwaysSelect);
		void fromPEM_BIO(BIO *bio, const QString &name);
		void writeDefault(const QString &dirname) const;
		a1int hashInfo(const EVP_MD *md) const;
		void setSerial(const a1int &serial);
		a1int getSerial() const;
		void setNotBefore(const a1time &a);
		void setNotAfter(const a1time &a);
		a1time getNotBefore() const;
		a1time getNotAfter() const;
		x509name getSubject() const;
		x509name getIssuerName() const;
		void setSubject(const x509name &n);
		void setIssuer(const x509name &n);
		bool caAndPathLen(bool *ca, a1int *pathlen, bool *hasLen) const;

		bool isCA() const;
		/* A CA, or a certificate with a damaged extension that
		 * basicConstraints calls a CA or that has unreadable
		 * basicConstraints. OpenSSL calls it no CA, and it signs
		 * nothing, but the revocations and assignments stored for it
		 * count for its issuer (BTD-345) */
		bool countsAsCA() const;
		bool canSign() const;
		void writeCert(QIODevice &file, bool PEM) const;
		void fillJWK(QJsonObject &json, const pki_export *xport) const;
		QString getIndexEntry();
		bool verify(pki_x509 *signer);
		bool verify_only(const pki_x509 *signer) const;
		/* The signature verifies with the key of signer, positively:
		 * one that cannot be checked does not (BTD-344) */
		bool signatureVerifies(const pki_x509 *signer) const;
		pki_key *getPubKey() const;
		void setPubKey(pki_key *key);
		pki_x509 *getSigner() const;
		void delSigner(pki_base *s);
		QString fingerprint(const EVP_MD *digest) const;
		extList getV3ext() const;
		bool checkDate();
		bool addV3ext(const x509v3ext &e, bool skip_existing = false);
		void sign(pki_key *signkey, const digest &digest);
		pki_x509 *findIssuer();
		/* The newest CA certificate of the database that signed this
		 * one; neither the signer nor the links change */
		pki_x509 *searchIssuer() const;
		X509 *getCert() const
		{
			return cert;
		}
		void setRevoked(bool rev, a1time inval = a1time(),
				QString reason = QString());
		void setRevoked(const x509rev &revok);
		bool isRevoked() const;
		pki_x509 *getBySerial(const a1int &a) const;
		a1int getCrlNumber() const
		{
			return crlNumber;
		}
		void setCrlNumber(a1int n)
		{
			if (n > crlNumber)
				crlNumber = n;
		}
		void setTemplateSqlId(QVariant sqlId)
		{
			caTemplateSqlId = sqlId;
		}
		QVariant getTemplateSqlId()
		{
			return caTemplateSqlId;
		}
		void setCrlDays(int s)
		{
			if (s > 0)
				crlDays = s;
		}
		int getCrlDays()
		{
			return crlDays;
		}
		x509rev getRevocation() const
		{
			return revocation;
		}
		/* nextUpdate of the newest CRL of this CA (authority table) */
		a1time getCrlExpire() const
		{
			return crlExpire;
		}
		pk11_attlist objectAttributes();
		bool hasExtension(int nid) const;
		bool cmpIssuerAndSerial(pki_x509 *refcert);
		bool visible() const;
		bool unusable() const;
		void updateView();
		void print(BioByteArray &b, enum print_opt opt) const;
		x509v3ext getExtByNid(int nid) const;
		QVariant column_data(const dbheader *hd) const;
		QVariant getIcon(const dbheader *hd) const;
		a1time column_a1time(const dbheader *hd) const;
		QByteArray i2d() const;
		void d2i(QByteArray &ba);
		TokenDeletion prepareTokenDeletion();
		TokenDeletion prepareTokenDeletion(const slotid &slot);
		QString getMsg(msg_type msg, int n = 1) const;
		TokenRename prepareTokenRename(const slotid &slot,
				const QString &name);
		bool pem(BioByteArray &b, const ExportOptions &opts);
		QVariant bg_color(const dbheader *hd) const;
		void mergeRevList(x509revList &l);
		void setRevocations(const x509revList &rl);
		x509revList getRevList() const;
		bool compareNameAndKey(pki_x509 *other);
		void setCrlExpire(a1time a)
		{
			crlExpire = a;
		}
		QSqlError insertSqlData();
		QSqlError deleteSqlData();
		void restoreSql(const QSqlRecord &rec);
		QStringList icsVEVENT() const;
		QStringList icsVEVENT_ca() const;
		/* The objects of icsVEVENT_ca(): the CA, its valid issued
		 * certificates and its latest CRL */
		QList<pki_base *> vcalendarObjects() const;
		/* The certificate whose tls-auth key getTaKey() returns: an
		 * end-entity certificate shares the one of its issuer */
		pki_x509 *taKeyOwner();
		QString getTaKey();
		bool importTaKey(const QByteArray &takey);
		QList<int> ossl_verify() const;
		bool check_ca() const;
		QList<X509_PURPOSE *> purposes() const;
		int name_constraint_check(pki_x509 *issuer) const;
};

Q_DECLARE_METATYPE(pki_x509 *);
#endif
