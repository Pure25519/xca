/* vi: set sw=4 ts=4:
 *
 * Name policies of bxc-pki (BTD-167): a document of
 * schemas/policy.schema.json checked against the certificate to be signed,
 * after the profile built it and before the serial and the signature
 * (IssuanceChecks::names()), so that GUI, CLI, REST, EST and CMP share it.
 *
 * Per name form (dNSName, iPAddress, URI, rfc822Name, subject DN
 * attribute): without allow rules every name passes the allow step, with
 * allow rules a name must match one (an empty list admits none); a name
 * matching a deny rule is refused in any case. A name is never rewritten
 * (EJBCA #803): it is compared in the normal form of its type, one for deny
 * and allow rules (lib/name_form.h, BTD-347), and refused when it has rules
 * but no normal form. Where the case of letters may matter (values of the
 * DN, mailboxes) a deny rule ignores it and an allow rule does not. A
 * dNSName without a dot matches only a single-label rule (step-ca #2318).
 * The syntax of a dNSName (empty label, trailing dot, non-ASCII, invalid
 * A-label) is checked for every issuance, with or without a policy.
 *
 * Further rules: uniqueness with a status filter (EJBCA D#1084), a minimum
 * content (extensions present, DN attributes) and the strict issuer key
 * usage. Each violation is a serviceError naming the policy, the rule and
 * the value.
 */

#ifndef __POLICY_H
#define __POLICY_H

#include <QJsonObject>
#include <QList>
#include <QString>

class IssuanceSpec;
class NameCover;
class pki_x509;

class Policy
{
	QJsonObject doc{};

  public:
	QString id{};

	/* Throws serviceError invalid_policy naming the member: accepts the
	 * members and values of schemas/policy.schema.json, no others */
	static Policy fromJson(const QJsonObject &doc);
	static Policy fromFile(const QString &path);
	QJsonObject document() const
	{
		return doc;
	}

	/* Throws serviceError policy_name_not_allowed, policy_name_denied,
	 * policy_no_extensions, policy_missing_dn_attribute,
	 * policy_issuer_key_usage or policy_not_unique */
	void check(const IssuanceSpec &spec, const pki_x509 *cert,
			const QList<const pki_x509 *> &chain) const;

	/* An enrollment (BTD-356): every name of the certificate that needs
	 * cover has it (class NameCover), policies are those of the issuance.
	 * Throws serviceError san_not_registered with the name */
	static void checkCovered(const NameCover &cover, const pki_x509 *cert,
			const QList<Policy> &policies);
};

#endif
