/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2001 - 2020 Christian Hohnstaedt.
 *
 * All rights reserved.
 */

#ifndef __PKI_BASE_H
#define __PKI_BASE_H

#include <functional>

#include <QString>
#include <QRegularExpression>
#include <QVariant>
#include <QByteArray>
#include "BioByteArray.h"
#include "asn1time.h"
#include "pkcs11_lib.h"
#include "base.h"
#include "pki_lookup.h"
#include "headerlist.h"
#include "sql.h"
#include "xfile.h"
#include "pki_export.h"

#define pki_openssl_error() _openssl_error(*this, __FILE__, __LINE__)
#define pki_ign_openssl_error() _ign_openssl_error(*this, __FILE__, __LINE__)
/* An OpenSSL decoder returned nothing: _openssl_error() only prints
 * (BTD-95), so the loader throws the reason itself instead of keeping an
 * object without content */
#define throw_unreadable(what) throw errorEx(QString("%1\n%2") \
	.arg(what, take_openssl_errors()))

enum pki_source {
	unknown,
	imported,
	generated,
	transformed,
	token,
	legacy_db,
	renewed
};

#define VIEW_item_id 0
#define VIEW_item_name 1
#define VIEW_item_type 2
#define VIEW_item_date 3
#define VIEW_item_source 4
#define VIEW_item_comment 5

extern pki_lookup Store;

/* Deleting an object on its token in two steps (BTD-272): prepare asks
 * the user and logs in to the token and finds the objects; destroy()
 * deletes them and throws errorEx on a failure. deleteItems() prepares
 * before its database transaction and destroys after the COMMIT, so no
 * prompt or PIN dialog runs inside the transaction (BTD-273) and a
 * rollback leaves the token as it was. destroy() needs no pki_base
 * object: it keeps the token session and the object handles itself.
 * found is false when nothing is on a token or the user declined. */
struct TokenDeletion
{
	bool found{};
	std::function<void()> destroy{};
};

/* Renaming an object on its token in two steps (BTD-273): prepare
 * logs in to the token and finds the objects, before the database
 * transaction; apply() writes the label, inside the transaction after
 * the database, and throws errorEx on a failure. apply() keeps the token
 * session (and so the login) itself. found is false when the object is
 * not on the token or the login failed. */
struct TokenRename
{
	bool found{};
	std::function<void()> apply{};
};

class pki_base : public QObject
{
		Q_OBJECT

		mutable unsigned hashcache{};

	public: /* static */
		static QRegularExpression limitPattern;
		static QString rmslashdot(const QString &fname);
		static unsigned hash(const QByteArray &ba);
		static bool pem_comment;
		/* Objects a rollback took out of the store (BTD-228): they
		 * belong to the database until someone deletes or claims
		 * them. freeUnstored() runs where no caller holds one: at
		 * the start of a request (bxc-pki runInTransaction) and when
		 * the database closes. A deleted object leaves the list by
		 * itself. */
		static void addUnstored(pki_base *pki);
		static void claimUnstored(pki_base *pki);
		static void freeUnstored();
		static int count;

	protected:
		QVariant sqlItemId{};
		QString desc{}, comment{};
		a1time insertion_date{};
		enum pki_type pkiType{ none };
		/* model data */
		pki_base *parent{};
		QString filename{};
		QList<pki_base*> childItems{};
		mutable QRegularExpression lastPattern{};
		int iamvisible{ 1 };

		void my_error(const QString &error) const;
		virtual QByteArray PEM_comment() const;
		virtual void collect_properties(QMap<QString, QString> &) const;

	public:
		enum msg_type {
			msg_import,
			msg_delete,
			msg_create,
		};
		enum print_opt {
			print_openssl_txt,
			print_pem,
			print_coloured,
		};
		enum pki_source pkiSource{ unknown };

		pki_base(const QString &d = QString());
		pki_base(const pki_base *p);
		virtual ~pki_base();

		QList<pki_base*> getChildItems() const;
		void clear();
		void recheckVisibility()
		{
			lastPattern = QRegularExpression();
		}
		/* The object in an error text: its internal name, quoted */
		QString what() const
		{
			return QString("'%1'").arg(getIntName());
		}
		QString getIntName() const
		{
			return desc;
		}
		void setFilename(const QString &s)
		{
			recheckVisibility();
			filename = s;
		}
		QString getFilename() const
		{
			return filename;
		}
		void inheritFilename(pki_base *pki) const
		{
			pki->setFilename(getFilename());
		}
		virtual QString comboText() const;
		virtual void print(BioByteArray &b, enum print_opt opt) const;
		QString getUnderlinedName() const;
		void setIntName(const QString &d)
		{
			recheckVisibility();
			desc = d;
		}
		virtual void autoIntName(const QString &file);
		QString getComment() const
		{
			return comment;
		}
		void setComment(const QString &c)
		{
			recheckVisibility();
			comment = c;
		}
		QVariant getSqlItemId() const
		{
			return sqlItemId;
		}
		/* Not stored after all: its insert was rolled back */
		void clearSqlItemId()
		{
			sqlItemId = QVariant();
		}
		enum pki_type getType() const
		{
			return pkiType;
		}
		QString getTypeString() const;
		QString i2d_b64() const
		{
			return QString::fromLatin1(i2d().toBase64());
		}
		QString base64UrlEncode(const BIGNUM *bn, int bits = 0) const;
		a1time getInsertionDate() const
		{
			return insertion_date;
		}
		virtual QByteArray i2d() const;
		virtual bool compare(const pki_base *) const;
		virtual QString getMsg(msg_type msg, int n = 1) const;
		virtual const char *getClassName() const;

		/* Tree View management */
		void setParent(pki_base *p);
		pki_base *getParent() const;
		pki_base *child(int row);
		void insert(pki_base *item);
		void insertAt(int row, pki_base *item);
		int childCount() const;
		void takeChild(pki_base *pki);
		pki_base *takeFirst();
		int indexOf(const pki_base *child) const;

		/* Token handling */
		/* true if objects were deleted on a token; false if there
		 * was none or the user declined (BTD-128); prepares and
		 * destroys at once */
		bool deleteFromToken();
		bool deleteFromToken(const slotid &slot);
		/* the first step of deleting on the token, see TokenDeletion */
		virtual TokenDeletion prepareTokenDeletion();
		virtual TokenDeletion prepareTokenDeletion(const slotid &);
		/* 1 if the object was renamed on the token; prepares and
		 * applies at once */
		int renameOnToken(const slotid &slot, const QString &name);
		/* the first step of renaming on the token, see TokenRename */
		virtual TokenRename prepareTokenRename(const slotid &,
				const QString &name);

		/* Import / Export management */
		/* The text form in opts.clipboardFormat, without it the public
		 * part alone (BTD-341); a private key with the ML-DSA encoding
		 * of the options, which record it (BTD-183) */
		virtual bool pem(BioByteArray &b, const ExportOptions &opts);
		virtual void fromPEM_BIO(BIO *, const QString &);
		virtual void fromPEMbyteArray(const QByteArray &, const QString &);
		/* Reads the file and parses it with fromBytes() */
		virtual void fload(const QString &fname);
		/* Parses one object from the content of a file (BTD-34);
		 * name: the file name or another description of the source */
		virtual void fromBytes(const QByteArray &ba, const QString &name);
		virtual void writeDefault(const QString&) const;
		virtual void fillJWK(QJsonObject &, const pki_export *) const { };
		void exportToJWK(QIODevice &file, const pki_export *xport) const;

		/* Qt Model-View methods */
		virtual QVariant bg_color(const dbheader *) const
		{
			return QVariant();
		}
		virtual QVariant column_data(const dbheader *hd) const;
		virtual QVariant getIcon(const dbheader *hd) const;
		virtual QVariant column_tooltip(const dbheader *hd) const;
		virtual a1time column_a1time(const dbheader *hd) const;
		virtual bool visible() const;
		virtual bool unusable() const
		{
			return false;
		}
		int isVisible();
		bool childVisible() const;

		/* SQL management methods */
		QSqlError insertSql();
		virtual QSqlError insertSqlData()
		{
			return QSqlError();
		}
		QSqlError deleteSql();
		virtual QSqlError deleteSqlData()
		{
			return QSqlError();
		}
		virtual void restoreSql(const QSqlRecord &rec);
		QSqlError sqlItemNotFound(QVariant sqlId) const;
		unsigned hash() const;
		QString pki_source_name() const;
		QString get_dump_filename(const QString &dirname,
					  const QString &ext) const;
		void selfComment(QString msg);
		QStringList icsVEVENT(const a1time &expires,
		    const QString &summary, const QString &description) const;
		operator QString() const
		{
			return QString("(%1[%2]:%3)").arg(getClassName())
				.arg(getSqlItemId().toString()).arg(getIntName());
		}
};

Q_DECLARE_METATYPE(pki_base *);
#endif
