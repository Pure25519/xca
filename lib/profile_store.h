/* vi: set sw=4 ts=4:
 *
 * Profiles and name policies as stored, versioned, audited documents
 * (BTD-167), in the tables profiles and policies of bxc_schema 4.
 *
 * Every document has a name (its id), a version and the JSON text. An
 * import or create makes version 1, an update the next version; the
 * newest version that is not retired is the one issuance uses. A version
 * that issued a certificate is never deleted (profile_in_use); retire
 * takes a name out of use instead. Each change writes an audit entry
 * profile.* or policy.* with the channel and actor of the ServiceContext.
 * Documents are checked with Profile::fromJson() or Policy::fromJson()
 * before they are stored.
 *
 * A CA lists the profiles and policies it may use, a profile the
 * policies that apply to it (table assignments). issue() selects the
 * profile by its name, never by CSR content (BTD-64), checks the
 * assignment, applies the profile (BTD-54) with the policies of the CA
 * and of the profile, and records profile version and policies of the
 * certificate (table issued_profiles).
 *
 * Kinds are "profile" and "policy". Errors are serviceError:
 * invalid_profile, invalid_policy, invalid_kind, document_exists,
 * document_not_found, profile_in_use, profile_not_assigned,
 * profile_signature_mismatch, already_assigned, not_assigned,
 * profile_option_unused.
 */

#ifndef __PROFILE_STORE_H
#define __PROFILE_STORE_H

#include <QJsonArray>
#include <QJsonObject>
#include <QList>
#include <QMap>
#include <QString>
#include <QStringList>

#include "ca_urls.h"
#include "issuance.h"

class pki_key;
class pki_x509;
class pki_x509req;
class Registration;
class ServiceContext;
class Policy;
class Profile;
class TemplateSpec;

namespace ProfileStore
{
	class Document
	{
	  public:
		QString kind{};
		QString name{};
		int version{};
		QJsonObject document{};
		QString created{};
		bool retired{};
		/* migrateTemplate(): the extensions of the template that a
		 * profile does not carry (Netscape), in the audit entry too */
		QStringList dropped{};
	};

	/* An issuance under a profile */
	class Issuance
	{
	  public:
		IssuanceSpec spec{};
		/* of the profile version in spec: id, devices, text */
		QJsonArray deviceWarnings{};
		CaUrlNotes notes{};         // issue() only
	};

	Document create(const ServiceContext &ctx, const QString &kind,
			const QJsonObject &document);
	Document importFile(const ServiceContext &ctx, const QString &kind,
			const QString &path);
	/* The next version of the document with the same id */
	Document update(const ServiceContext &ctx, const QString &kind,
			const QJsonObject &document);
	void retire(const ServiceContext &ctx, const QString &kind,
			const QString &name);
	void remove(const ServiceContext &ctx, const QString &kind,
			const QString &name, int version);

	/* The explicit migration of a template (Profile::fromTemplate());
	 * audited as profile.migrate, the template stays as it is */
	Document migrateTemplate(const ServiceContext &ctx,
			const TemplateSpec &t, const QString &id = QString());

	/* The newest version of every name, retired ones included */
	QList<Document> list(const QString &kind);
	/* version 0: the newest one */
	Document show(const QString &kind, const QString &name,
			int version = 0);

	/* A profile is refused when its signature section has nothing for
	 * the key of the CA (OpenXPKI #960): an RSA-only profile on an EC
	 * CA, a curve the profile names no hash for. Keys without a digest
	 * (Ed25519, ML-DSA) sign as BTD-164 decided. */
	void assign(const ServiceContext &ctx, pki_x509 *ca,
			const QString &kind, const QString &name);
	void unassign(const ServiceContext &ctx, pki_x509 *ca,
			const QString &kind, const QString &name);
	void assignToProfile(const ServiceContext &ctx, const QString &profile,
			const QString &policy);
	/* The assignments of the issuer: the union over every CA item with
	 * the name and key of ca (BTD-344); assign() and unassign() see the
	 * same */
	QStringList assigned(const pki_x509 *ca, const QString &kind);
	/* The renewal of a CA with a new key: to gets the assignments of
	 * from, with an audit entry each. A profile without a signature for
	 * the new key is left behind, with a "failure" entry
	 * profile_signature_mismatch. In the caller's transaction */
	void inherit(const ServiceContext &ctx, const pki_x509 *from,
			pki_x509 *to);
	/* The CA items each document of kind counts for, by the name of the
	 * document: every item for which assigned() has it, by id */
	QMap<QString, QList<const pki_x509 *> > assignedCas(const QString &kind);
	/* The profiles each policy is assigned to */
	QMap<QString, QStringList> policyProfiles();
	/* The assigned profiles that can sign a CSR now: not retired,
	 * key_source csr */
	QStringList csrProfiles(const pki_x509 *ca);
	/* The names of the policies db_x509::newCert() checks for every issuance under
	 * ca (GUI, CLI, REST, EST, CMP): those assigned to the CA and, for a
	 * stored profile, to the profile; retired ones are left out. Empty
	 * before bxc_schema 4 or without assignments: today's behaviour. */
	QStringList policyNamesFor(const pki_x509 *ca, const QString &profile);
	/* The newest version as rules; invalid_policy with the policy and the
	 * member if it was stored with a mistake (BTD-347) */
	Policy policy(const QString &name);
	/* The same for a profile, version 0: the newest one (BTD-374) */
	Profile profile(const QString &name, int version = 0);

	/* What issue() would hand to db_x509::newCert(); only reads (--plan).
	 * Throws profile_not_assigned, profile_option_unused and the errors
	 * of Profile::apply() */
	Issuance specFor(pki_x509 *ca, const QString &profile,
			pki_x509req *request, pki_key *key,
			const Registration &reg);
	/* The one way to a certificate under a stored profile, for every
	 * channel. The profile, the issuer chain and the request are checked
	 * before the password or PIN of the CA key is asked for, and again
	 * under the write lock, where the name policies follow: a profile
	 * retired or changed by another process meanwhile counts (BTD-353). Every
	 * failure is one entry certificate.issue with profile, ca_id, name
	 * and subject. info: what was issued and what to tell the user */
	pki_x509 *issue(const ServiceContext &ctx, pki_x509 *ca,
			const QString &profile, pki_x509req *request,
			pki_key *key, const Registration &reg,
			Issuance *info = nullptr);
}

#endif
