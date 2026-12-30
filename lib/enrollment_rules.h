/* vi: set sw=4 ts=4:
 *
 * What the documents of enrollment aliases and registrations say (BTD-356),
 * and whether a certificate signing request agrees with a registration. The
 * documents are read strictly: an unknown member is an error, never a rule
 * that silently does not apply. Errors are serviceError invalid_enrollment.
 *
 * Alias:
 *   ca             the issuer (IssuerState::issuerId()), or an object from
 *                  key type to issuer; the names of the bootstrap file
 *   profile        the profile without one in the registration
 *   auth           EST: a list of basic and tls-client-cert or one of
 *                  them; CMP: pbm
 *   repeat_window  ISO 8601 duration, PT10M without it
 *   min_secret_length, trusted_client_cas, path_alias, pbm: not read here
 * Registration, every member optional:
 *   application_uri  the exact URI, or {"pattern": "urn:x:*"}
 *   organization, user, https_host
 *   profile          instead of the one of the alias
 *   allowed_names    list of name patterns (lib/name_pattern.h)
 *   reusable         false: for one certificate only
 */

#ifndef __ENROLLMENT_RULES_H
#define __ENROLLMENT_RULES_H

#include <QByteArray>
#include <QList>
#include <QMap>
#include <QString>
#include <QStringList>

#include <openssl/x509v3.h>

#include "issuance.h"
#include "name_pattern.h"

class Profile;

class AliasRules
{
	/* key type to issuer; the empty one: every key */
	QMap<QString, QString> cas{};

  public:
	QString profile{};
	bool secretLogin{};         // basic or pbm
	IsoDuration repeatWindow{};

	static AliasRules fromJson(const QString &protocol,
			const QByteArray &document);
	/* The issuer for a key (Profile::keyType()), empty: none */
	QString issuerFor(const QString &keyType) const;
	QStringList issuers() const;
};

/* The names of a request or certificate a registration is compared with */
class EnrollmentNames
{
  public:
	QStringList uris{};         // as in the SAN
	QStringList hosts{};
	QStringList commonNames{};
	QStringList organizations{};

	/* Throws serviceError csr_san_invalid or csr_duplicate_extension */
	static EnrollmentNames of(X509_REQ *request);
	static EnrollmentNames of(const X509 *cert);

  private:
	void add(const GENERAL_NAMES *san, const X509_NAME *subject);
};

class RegistrationRules
{
  public:
	QString applicationUri{};   // exact
	NamePattern uriPattern{};   // or a pattern
	QString organization{};
	QString user{};
	QString httpsHost{};
	QString profile{};
	bool reusable{ true };
	/* allowed_names, sorted by kind; the rest of it is filled in by the
	 * enrollment */
	NameCover cover{};
	/* the patterns of allowed_names that match every name of their kind,
	 * as they are written */
	QStringList broad{};

	static RegistrationRules fromJson(const QByteArray &document);

	/* Why the request does not fit, as a serviceError code; empty: it
	 * fits. Every value the registration sets is compared, whether the
	 * profile p uses it or not. onlyRow: the login has no other
	 * registration in the alias that is not retired; only then a request
	 * without the URI its profile needs gets the registered one, with two
	 * rows it could be the URI of another device */
	QString mismatch(const EnrollmentNames &names, const Profile &p,
			bool onlyRow) const;
	/* Whether one request can fit both: it is refused then as
	 * registration_ambiguous. p and q: the profiles of the two. Patterns
	 * are compared by the text before their first and after their last
	 * '*' only. Two values of user, organization or https_host that
	 * differ count as separate, although a request without a CN or an O,
	 * or with both hosts, fits both */
	bool overlaps(const Profile &p, const RegistrationRules &other,
			const Profile &q) const;
};

#endif
