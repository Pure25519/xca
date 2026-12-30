/* vi: set sw=4 ts=4:
 *
 * Enrollment aliases and registrations of EST and CMP (BTD-356), in the
 * tables enroll_* of bxc_schema 7. An alias is an EST label or a CMP path;
 * a registration belongs to an alias and says who may ask for what. This
 * unit stores both and checks a presented secret; the documents are JSON
 * that the callers read and write.
 *
 * The secrets are encrypted, not hashed: the MAC of a CMP message needs
 * them. AES-256-GCM under one random key per database, which is encrypted
 * with the database password. Alias, id, name, document, not_after and
 * retired of the row are authenticated with the secret: a row changed
 * without the password does not decrypt and is never used. Not protected:
 * uses and created, the deletion of a row (the id of the last one is given
 * again then), an older copy of a row.
 *
 * A program that does not know the tables (XCA, an older build) leaves the
 * key under the old password when it changes the password: no secret can be
 * read then.
 *
 * Which registration a request belongs to and what it may get is decided by
 * lib/enrollment_rules.h and issue().
 */

#ifndef __ENROLLMENT_H
#define __ENROLLMENT_H

#include <QByteArray>
#include <QList>
#include <QMap>
#include <QString>

#include <optional>

#include "Passwd.h"

class pki_x509;
class pki_x509req;
class ServiceContext;

class Enrollment
{
  public:
	/* Characters (Unicode code points) of a secret: the default, and the
	 * lowest an alias may set. CMP runs over plain HTTP, a recorded
	 * message can be attacked offline */
	static const int secretLength = 16;
	static const int secretLengthLowest = 12;

	struct Alias
	{
		QString protocol{};     // est or cmp
		QString label{};
		QByteArray document{};  // JSON
		bool enabled{ true };
		QString created{};      // RFC 3339, set when it is stored
	};

	struct Registration
	{
		qint64 id{};            // set when it is stored, never reused
		QString protocol{};
		QString label{};
		QString name{};         // what the client logs in with
		QByteArray document{};  // JSON
		QString notAfter{};     // RFC 3339 UTC, empty: no end
		qint64 uses{};
		QString created{};      // RFC 3339; empty: when it is stored
		bool retired{};
	};

	/* The secret is UTF-8 with at least minimum characters, and never
	 * fewer than secretLengthLowest. Throws serviceError
	 * registration_secret_invalid or registration_secret_too_short */
	static void checkSecret(const Passwd &secret,
			int minimum = secretLength);

	/* --- aliases */
	static QList<Alias> aliases();
	/* Adds the alias or replaces document and enabled of the stored one.
	 * Throws serviceError invalid_enrollment for a value the table
	 * cannot hold, or a label that differs from a stored one only in
	 * upper and lower case. removed: the alias goes, and is audited so:
	 * its row stays, disabled */
	static void store(const ServiceContext &ctx, const Alias &alias,
			bool removed = false);

	/* --- registrations: never deleted, only retired */
	/* All rows of an alias in the order of their ids, as stored: whether
	 * they are genuine shows only their secret */
	static QList<Registration> registrations(const QString &protocol,
			const QString &label);
	/* Returns the id. minimum: for checkSecret(), if the alias sets
	 * another one. Throws serviceError invalid_enrollment, also without
	 * the alias, or enrollment_unavailable if the key of the secrets is
	 * missing or does not open with the database password. */
	static qint64 add(const ServiceContext &ctx, const Registration &reg,
			const Passwd &secret, int minimum = secretLength);
	/* Changes document, notAfter and retired of the row with reg.id; its
	 * alias, name and secret stay. A row whose secret does not decrypt
	 * can only be retired, it loses the secret; otherwise serviceError
	 * registration_unreadable. secret: such a row gets this one; it is
	 * no way to change a secret that can be read (invalid_enrollment) */
	static void update(const ServiceContext &ctx, const Registration &reg,
			const Passwd *secret = nullptr);

	/* --- for a writer that has the secrets (bootstrap) */
	struct Presented
	{
		QString protocol{};
		QString label{};
		QString name{};
		Passwd secret{};
	};
	enum SecretState { sameSecret, otherSecret, unreadableSecret };
	/* How the presented secret compares with that of every row of its
	 * name, retired and expired ones included, by id. All of them are
	 * unreadable if the key is missing or does not open */
	static QMap<qint64, SecretState> compare(
			const QList<Presented> &secrets);
	/* A new key in place of one that does not open: every secret under
	 * the old one is lost, the rows stay. False: nothing to do */
	static bool replaceLostKey(const ServiceContext &ctx);

	/* --- the login. Neither function asks for a password, nor whether
	 * the alias exists and is enabled: the caller does that first. */
	/* The rows of name that are in use: not retired, not expired, with a
	 * secret that decrypts for its row and is the presented one. A row
	 * that does not decrypt is left out, its id goes to unreadable. The
	 * same answer for an unknown name and a wrong secret, on the same
	 * path; each further row of a name costs a decryption more. Throws
	 * serviceError enrollment_unavailable if the key does
	 * not open: before the name is looked up. */
	static QList<Registration> candidates(const QString &protocol,
			const QString &label, const QString &name,
			const Passwd &presented,
			QList<qint64> *unreadable = nullptr);
	/* For the MAC of CMP: the secret of the newest of these rows. Without
	 * one the caller must refuse, and do the work of a MAC all the same:
	 * this function returns sooner then. Throws like candidates() */
	static std::optional<Passwd> secretFor(const QString &protocol, const QString &label,
			const QString &name,
			QList<qint64> *unreadable = nullptr);

	/* --- issuing (lib/enrollment_issue.cpp) */
	/* Who asks at which alias: a name with its secret, for CMP the one
	 * of secretFor() after the MAC was checked, or the client certificate
	 * TLS has proved the private key of (simplereenroll) */
	struct Login
	{
		QString protocol{};
		QString label{};
		QString name{};
		Passwd secret{};
		QByteArray certificate{};  // DER; empty: name and secret
	};
	struct Answer
	{
		pki_x509 *cert{};
		bool repeated{};        // issued before, handed out again
	};

	/* Whether login may ask at all. It writes no audit entry: before the
	 * authentication the caller does that, with the address and within
	 * its limit. Rows that do not decrypt go to unreadable. serviceError:
	 *   enrollment_alias_unknown  also a disabled one
	 *   registration_denied       name, secret, expired, retired
	 *   renewal_denied            the certificate, "reason" says why
	 *   enrollment_unavailable    the alias or its key cannot be used
	 *   database_damaged
	 * The texts are for the log, not for the client */
	static void authenticate(const Login &login,
			QList<qint64> *unreadable = nullptr);
	/* The certificate for request: a new one, or for the same request
	 * within repeat_window of the alias the one it got. Checks login
	 * again under the write lock. Every error is one audit entry
	 * certificate.issue with alias and registration, which has the cause
	 * where the client only gets enrollment_unavailable. messageHash: of
	 * a CMP message, which must have one, the SHA-256 of its protected
	 * part; a message seen
	 * before never leads to another certificate. serviceError, besides
	 * those above and those of ProfileStore::issue():
	 *   registration_no_match, registration_ambiguous, no_matching_ca,
	 *   registration_used, request_replayed, key_compromised,
	 *   renewal_mismatch, san_not_registered, csr_* */
	static Answer issue(const ServiceContext &ctx, const Login &login,
			pki_x509req *request,
			const QByteArray &messageHash = QByteArray());

	/* Encrypts the key of the secrets with the new database password,
	 * in the transaction that changes it. A key that did not open before
	 * stays as it is: false */
	static bool reencrypt(const Passwd &newPass);
};

#endif
