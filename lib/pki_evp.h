/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2001 - 2020 Christian Hohnstaedt.
 *
 * All rights reserved.
 */

#ifndef __PKI_EVP_H
#define __PKI_EVP_H

#include <QString>
#include <openssl/pem.h>
#include <openssl/evp.h>
#include "pki_key.h"
#include "Passwd.h"
#include "key_context.h"

#define VIEW_private_ownpass 9

class pass_info;

class pki_evp: public pki_key
{
		Q_OBJECT
		QByteArray encKey;
		/* the password hash that encKey, encrypted with the common
		 * password, belongs to; empty if the caller gave the
		 * password (BTD-349) */
		QString encHash{};
		void checkPasswordHash() const;
		void forgetEncKey();
		void init();
		QByteArray getEncKey() const;
		QString encKey_b64()
		{
			return QString::fromLatin1(encKey.toBase64());
		}
		static QString _sha512passwd(QByteArray pass, QString salt,
						int size, int repeat);
		/* input and pass: the bytes the key was read from and the
		 * password used, for the seed check of ML-DSA (BTD-204) */
		void set_EVP_PKEY(EVP_PKEY *pkey, QString name = QString(),
				const QByteArray *input = nullptr,
				const Passwd *pass = nullptr);

	protected:
		/* decrypted: the password callback answered for this read,
		 * so a decoding error is a wrong password too (BTD-294) */
		bool openssl_pw_error(bool decrypted = false) const;
		/* After a PEM key was not read: true to read it again, with
		 * another form of the password or a new one; false if it is
		 * refused for rec.reason */
		bool readAgain(struct RecordedPass &rec, bool decrypted) const;

	public:
		/* The database password and its hash of the open session
		 * (KeyContext, BTD-72); empty without an open database */
		static Passwd sessionPassword();
		static QString sessionHash();
		/* The database password of the session or, if it is not the
		 * one of the database now, asked for with the description
		 * (BTD-349). In a transaction it does not ask because
		 * another process has changed the password, but throws
		 * database_password_changed. hash: the stored hash that the
		 * password fits */
		static Passwd databasePassword(const QString &description,
				QString *hash = nullptr);
		/* serviceError database_password_changed if the password
		 * of the session is no longer the one of the database */
		static void checkSessionPassword();
		/* After a setOwnPass() that was not stored: the row is as it
		 * was, and so is this object */
		void revertOwnPass(enum passType stored);
		[[noreturn]] static void throwPasswordChanged();
		static QString md5passwd(QByteArray pass);
		static QString sha512passwd(QByteArray pass, QString salt);
		static QString sha512passwT(QByteArray pass, QString salt);
		/* Whether the password is the one of the stored hash, in the
		 * form given or in its legacy form (fitPassword()); passwd is
		 * the form that encrypts the private keys afterwards */
		static bool fitsHash(Passwd &passwd, const QString &hash);
		static bool validateDatabasePassword(Passwd &passwd);
		/* only checked, never used for a key */
		static bool validateDatabasePassword(Passwd &&passwd)
		{
			return validateDatabasePassword(passwd);
		}

		pki_evp(const QString &n = QString(), int type = EVP_PKEY_RSA);
		pki_evp(const pki_evp *pkey);
		pki_evp(EVP_PKEY *pkey);
		virtual ~pki_evp();

		void generate(const keyjob &task);
		void setOwnPass(enum passType);
		void set_evp_key(EVP_PKEY *pkey);
		void encryptKey(const char *password = NULL);
		void bogusEncryptKey();
		bool updateLegacyEncryption();
		EVP_PKEY *decryptKey() const;
		/* decryptKey() in the ML-DSA private key encoding of the
		 * options, which record it; other keys as they are (BTD-183) */
		EVP_PKEY *decryptKeyForExport(
			const ExportOptions &opts = ExportOptions()) const;
		EVP_PKEY *tryDecryptKey() const;
		EVP_PKEY *legacyDecryptKey(QByteArray &myencKey,
					const Passwd &ownPassBuf) const;
		EVP_PKEY *priv2pub(EVP_PKEY* key);
		static QString removeTypeFromIntName(QString n);
		static bool isLegacyBlob(const QByteArray &blob);
		/* serviceError private_key_unreadable: the row is damaged */
		[[noreturn]] void throwUnreadable() const;

		/* ML-DSA private key encodings of RFC 9881 (BTD-16): "both"
		 * (seed and expanded key), "seed", "expanded" */
		static const QStringList mlDsaFormats;
		static bool isMlDsa(int keytype);
		void fromPEMbyteArray(const QByteArray &ba, const QString &name);
		void fromBytes(const QByteArray &ba, const QString &fname);
		virtual bool pem(BioByteArray &b, const pki_export *xport,
				const ExportOptions &opts);
		EVP_PKEY *load_ssh_ed25519_privatekey(const QByteArray &ba,
						const pass_info &p);
		static Passwd dumpPassword();
		void writeDefault(const QString &dirname) const;
		/* enc NULL: unencrypted, pass is ignored. No prompt: the
		 * caller provides the password (BTD-34). An ML-DSA key in
		 * the encoding of the options */
		void writeKey(QIODevice &file, const EVP_CIPHER *enc,
				const Passwd &pass, bool pem,
				const ExportOptions &opts = ExportOptions()) const;
		void writePKCS8(QIODevice &file, const EVP_CIPHER *enc,
				const Passwd &pass, bool pem,
				const ExportOptions &opts = ExportOptions()) const;
		void writePVKprivate(QIODevice &file) const;
		void writeSSH2private(QIODevice &file) const;
		void write_SSH2_ed25519_private(BIO *b, const EVP_PKEY *pkey) const;
		void fillJWK(QJsonObject &json, const pki_export *xport) const;
		bool verify(EVP_PKEY *pkey) const;
		QVariant getIcon(const dbheader *hd) const;
		/* false: no encrypted key to store; a failed write throws
		 * (BTD-50) */
		bool sqlUpdatePrivateKey();
		QSqlError insertSqlData();
		QSqlError deleteSqlData();
		void restoreSql(const QSqlRecord &rec);
};

#endif
