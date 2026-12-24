/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2001 - 2010 Christian Hohnstaedt.
 *
 * All rights reserved.
 */

#ifndef __DB_KEY_H
#define __DB_KEY_H

#include "pki_export.h"
#include "db_base.h"
#include "pki_key.h"
#include "xfile.h"

class QModelIndex;
class QContextMenuEvent;
class AuditParams;
class ServiceContext;

class db_key: public db_base
{
	Q_OBJECT

		pki_key *generate(const keyjob &task, const QString &name,
				AuditParams &params, const ServiceContext &ctx);
	protected:
		virtual dbheaderList getHeaders();
	public:
		db_key();
		QList<pki_key*> getUnusedKeys();
		QList<pki_key*> getAllKeys();
		pki_base *newPKI(enum pki_type type = none);
		void inToCont(pki_base *pki);
		void remFromCont(pki_base *pki);
		pki_base* insert(pki_base *item);
		/* Stores lkey without a message; oldkey: the public key of the
		 * database that lkey completes (it takes over its name and
		 * comment and replaces it). NULL if storing failed. */
		pki_key *insertKey(pki_key *lkey, pki_key *oldkey);
		/* Replaces the software key by its copy on a token (card,
		 * written by pki_scard::store_token() before): deletes key
		 * and stores card, whose certificates and requests then
		 * link to it (BTD-217). Throws the typed error of the store
		 * step; card stays with the caller then. A card with another
		 * public key than key is refused with token_key_mismatch,
		 * one the token has not signed with (store_token()) with
		 * token_key_unproven, before anything changes (BTD-334). */
		pki_key *replaceWithToken(const ServiceContext &ctx,
				pki_key *key, pki_key *card);
		void setOwnPass(QModelIndex idx, enum pki_key::passType);
		void loadContainer();
		/* Generates one key pair (BTD-32). Throws serviceError for a
		 * rejected job and errorEx for anything else; writes exactly
		 * one audit entry key.generate either way (error code
		 * internal_error for anything but a serviceError). No question
		 * or message; call it outside a transaction. */
		pki_key *newKey(const ServiceContext &ctx, const keyjob &task,
				const QString &name);
		/* GUI and command line: asks before an unusual RSA/DSA size,
		 * reports success or the error, returns NULL on failure; with
		 * reportErrors false the error is thrown instead (xca
		 * --keygen, BTD-41: typed code and exit code 1) */
		pki_key *newKey(const keyjob &task, const QString &name,
				bool reportErrors = true);
		/* Audit parameters key_type, key_size, curve of a key */
		static void keyParams(AuditParams &params, pki_key *key);
		int exportFlags(pki_base *pki) const;
		void writeItem(pki_base *pki, const pki_export *xport,
			QIODevice &file, const Passwd &pass,
			const ExportOptions &opts) const;
		const pki_export *clipboardFormat() const;
		void updateKeyEncryptionScheme();
		/* The database password becomes pass: re-encrypts the private
		 * keys without a password of their own and the audit keys,
		 * stores the hash of pass. Throws errorEx when it was not
		 * stored. */
		void changeDatabasePassword(const Passwd &pass);

	signals:
		void delKey(pki_key *delkey);
		void newKey(pki_key *newkey);
		void keyDone(pki_key *nkey);
};

#endif
