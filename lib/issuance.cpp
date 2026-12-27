/* vi: set sw=4 ts=4:
 *
 * Copyright (C) 2001 - 2020 Christian Hohnstaedt.
 *
 * All rights reserved.
 *
 * Extension building of the New Certificate dialog, moved here from
 * the dialog code NewX509_ext.cpp (BTD-31) so that it works on an ExtensionSpec.
 */

#include "issuance.h"
#include "issuer_state.h"

#include <QCoreApplication>
#include <QRegularExpression>

#include <openssl/conf.h>

#include "BioByteArray.h"
#include "func_base.h"
#include "pki_x509.h"
#include "profile.h"
#include "profile_store.h"
#include "sql.h"

/* Drop the "<token>:copy" entry that only means something in a
 * certificate. splitSanEntries() keeps commas inside single values. */
static QString stripCopyToken(const QString &s, const QString &token)
{
	QStringList sn, sl = splitSanEntries(s);
	foreach (QString str, sl) {
		if (str.trimmed() != token)
			sn += str.trimmed();
	}
	return sn.join(", ");
}

void ExtensionSpec::checkEkuNames() const
{
	const QList<QPair<const char *, const QStringList *> > fields {
		{ "ekuAllowed", &ekuAllowed }, { "ekuDefault", &ekuDefault },
	};
	for (const auto &f : fields) {
		for (const QString &name : *f.second) {
			ASN1_OBJECT *o = OBJ_txt2obj(CCHAR(name), 0);
			ASN1_OBJECT_free(o);
			ign_openssl_error();
			if (!o)
				throw serviceError("template_eku_unknown",
					QCoreApplication::translate("ExtensionSpec",
					"%1: '%2' is no known extended key usage (a short name, long name or OID)")
					.arg(f.first, name));
		}
	}
	if (ekuAllowed.isEmpty())
		return;
	for (const QString &name : ekuDefault) {
		ASN1_OBJECT *d = OBJ_txt2obj(CCHAR(name), 0);
		bool in = false;
		for (const QString &a : ekuAllowed) {
			ASN1_OBJECT *o = OBJ_txt2obj(CCHAR(a), 0);
			in |= !OBJ_cmp(d, o);
			ASN1_OBJECT_free(o);
		}
		ASN1_OBJECT_free(d);
		ign_openssl_error();
		if (!in)
			throw serviceError("template_eku_default_not_allowed",
				QCoreApplication::translate("ExtensionSpec",
				"ekuDefault: '%1' is not in ekuAllowed (%2)")
				.arg(name, ekuAllowed.join(", ")));
	}
}

x509v3ext ExtensionSpec::basicConstraintsExt(X509V3_CTX *ctx) const
{
	QStringList cont;
	x509v3ext ext;
	if (basicCA == bc_ca || basicCA == bc_not_ca) {
		if (basicCritical)
			cont << "critical";
		cont << (basicCA == bc_ca ? "CA:TRUE" : "CA:FALSE");
		/* IssuanceChecks::spec() rejects anything but a number;
		 * OpenSSL refuses the rest instead of reading it as 0 */
		if (basicCA == bc_ca && !pathLen.isEmpty())
			cont << QString("pathlen:") + pathLen;
		ext.create(NID_basic_constraints, cont.join(", "), ctx);
	}
	return ext;
}

x509v3ext ExtensionSpec::subjectKeyIdExt(X509V3_CTX *ctx) const
{
	x509v3ext ext;
	if (subjectKeyId)
		ext.create(NID_subject_key_identifier, "hash", ctx);
	return ext;
}

x509v3ext ExtensionSpec::ocspMustStapleExt(X509V3_CTX *ctx) const
{
	x509v3ext ext;
	if (ocspMustStaple)
		ext.create(NID_tlsfeature, "status_request", ctx);
	return ext;
}

x509v3ext ExtensionSpec::authorityKeyIdExt(X509V3_CTX *ctx,
					bool selfSigned) const
{
	x509v3ext ext;
	/* a self-signed certificate too (OPC 10000-6 6.2.4, BTD-48), with
	 * its own SKI as key identifier: without SKI it has none, as
	 * before. OpenSSL leaves the AKI of a self-signed certificate out
	 * unless "always" is given */
	if (!authorityKeyId || (selfSigned && !subjectKeyId))
		return ext;

	ext.create(NID_authority_key_identifier, authorityKeyIdIssuer ?
			"keyid:always,issuer:always" :
			selfSigned ? "keyid:always" : "keyid,issuer", ctx);
	return ext;
}

x509v3ext ExtensionSpec::keyUsageExt(X509V3_CTX *ctx) const
{
	QStringList cont = keyUsage;
	if (keyUsageCritical && cont.count() > 0)
		cont.prepend("critical");

	return x509v3ext(NID_key_usage, cont.join(", "), ctx);
}

x509v3ext ExtensionSpec::extKeyUsageExt(X509V3_CTX *ctx) const
{
	QStringList cont = extKeyUsage;
	if (extKeyUsageCritical && cont.count() > 0)
		cont.prepend("critical");

	return x509v3ext(NID_ext_key_usage, cont.join(", "), ctx);
}

x509v3ext ExtensionSpec::nameConstraintsExt(X509V3_CTX *ctx) const
{
	return x509v3ext(NID_name_constraints, nameConstraints, ctx);
}

x509v3ext ExtensionSpec::subjectAltNameExt(X509V3_CTX *ctx,
					bool forRequest) const
{
	QString s = subjectAltName;
	if (forRequest)
		s = stripCopyToken(s, "email:copy");
	return x509v3ext(NID_subject_alt_name, s, ctx);
}

x509v3ext ExtensionSpec::issuerAltNameExt(X509V3_CTX *ctx,
					bool forRequest) const
{
	QString s = issuerAltName;
	if (forRequest)
		s = stripCopyToken(s, "issuer:copy");
	return x509v3ext(NID_issuer_alt_name, s, ctx);
}

x509v3ext ExtensionSpec::crlDistPointsExt(X509V3_CTX *ctx) const
{
	return x509v3ext(NID_crl_distribution_points, crlDistPoints, ctx);
}

x509v3ext ExtensionSpec::authInfoAccessExt(X509V3_CTX *ctx) const
{
	return x509v3ext(NID_info_access, authInfoAccess, ctx);
}

extList ExtensionSpec::advancedExts(X509V3_CTX *ctx) const
{
	CONF *conf;
	extList elist;
	long err_line=0;
	STACK_OF(X509_EXTENSION) **sk, *sk_tmp = NULL;
	const STACK_OF(X509_EXTENSION) *csk;
	const char *ext_name = "default";
	int ret, start;

	if (advanced.isEmpty())
		return elist;

	const QByteArray bytes = confBytes(advanced, true);
	conf = NCONF_new(NULL);
	ret = NCONF_load_bio(conf, BioByteArray(bytes).ro(),
				&err_line);
	if (ret != 1) {
		NCONF_free(conf);
		/* before: printed, and the whole block was dropped (BTD-197);
		 * translation context of the dialog the code came from */
		throw serviceError("invalid_extension", QString("%1\n%2")
			.arg(QCoreApplication::translate("NewX509",
				"Configfile error on line %1\n").arg(err_line)
				.trimmed(), take_openssl_errors()));
	}

	if (ctx->subject_cert) {
		csk = X509_get0_extensions(ctx->subject_cert);
		start = csk? sk_X509_EXTENSION_num(csk): 0;
	} else {
		sk = &sk_tmp;
		start = 0;
	}

	X509V3_set_nconf(ctx, conf);

	/* 1 is success: the check was inverted, and a failure passed
	 * (BTD-197) */
	ret = ctx->subject_cert ?
		X509V3_EXT_add_nconf(conf, ctx, (char *)ext_name,
					ctx->subject_cert) :
		X509V3_EXT_add_nconf_sk(conf, ctx, (char *)ext_name, sk);
	if (ret != 1) {
		QString reason = take_openssl_errors();
		X509V3_set_nconf(ctx, NULL);
		NCONF_free(conf);
		if (!ctx->subject_cert)
			sk_X509_EXTENSION_pop_free(sk_tmp, X509_EXTENSION_free);
		throw serviceError("invalid_extension", QString("%1\n%2")
			.arg(QCoreApplication::translate("NewX509",
				"The advanced extensions cannot be built."),
				reason));
	}
	csk = ctx->subject_cert ? X509_get0_extensions(ctx->subject_cert) :
				*sk;

	elist.setStack(csk, start);
	if (!ctx->subject_cert)
		sk_X509_EXTENSION_pop_free(sk_tmp, X509_EXTENSION_free);

	X509V3_set_nconf(ctx, NULL);
	NCONF_free(conf);
	openssl_error();
	return elist;
}

extList ExtensionSpec::standardExts(X509V3_CTX *ctx, bool selfSigned,
					bool forRequest) const
{
	extList ne;

	ne << basicConstraintsExt(ctx);
	ne << subjectKeyIdExt(ctx);
	ne << authorityKeyIdExt(ctx, selfSigned);
	ne << keyUsageExt(ctx);
	ne << extKeyUsageExt(ctx);
	ne << nameConstraintsExt(ctx);
	ne << subjectAltNameExt(ctx, forRequest);
	ne << issuerAltNameExt(ctx, forRequest);
	ne << crlDistPointsExt(ctx);
	ne << authInfoAccessExt(ctx);
	ne << ocspMustStapleExt(ctx);
	openssl_error();
	return ne;
}

extList ExtensionSpec::netscapeExts(X509V3_CTX *ctx) const
{
	x509v3ext ext;
	extList el;

	el << x509v3ext(NID_netscape_cert_type, nsCertType.join(", "), ctx);
	el << ext.create_ia5(NID_netscape_base_url, nsBaseUrl, ctx);
	el << ext.create_ia5(NID_netscape_revocation_url, nsRevocationUrl, ctx);
	el << ext.create_ia5(NID_netscape_ca_revocation_url, nsCARevocationUrl, ctx);
	el << ext.create_ia5(NID_netscape_renewal_url, nsRenewalUrl, ctx);
	el << ext.create_ia5(NID_netscape_ca_policy_url, nsCaPolicyUrl, ctx);
	el << ext.create_ia5(NID_netscape_ssl_server_name, nsSslServerName, ctx);
	el << ext.create_ia5(NID_netscape_comment, nsComment, ctx);
	return el;
}

extList ExtensionSpec::build(X509V3_CTX *ctx, bool selfSigned,
				bool forRequest) const
{
	extList ne;
	ne = standardExts(ctx, selfSigned, forRequest);
	ne += advancedExts(ctx);
	if (netscape)
		ne += netscapeExts(ctx);
	ne.delInvalid();
	return ne;
}

a1time IssuanceSpec::cappedNotAfter(const a1time &requested,
			const pki_x509 *signer, bool *capped)
{
	a1time end(requested);
	bool cut = false;
	QList<const pki_x509 *> seen;

	/* a root is its own signer; seen also stops a broken chain */
	for (const pki_x509 *ca = signer; ca && !seen.contains(ca);
	     ca = ca->getSigner()) {
		seen << ca;
		a1time caEnd = ca->getNotAfter();
		if (caEnd.isUndefined() || !caEnd.isValid())
			continue;
		if (end.isUndefined() || end > caEnd) {
			end = caEnd;
			cut = true;
		}
	}
	if (capped)
		*capped = cut;
	return end;
}

a1time IssuanceSpec::requestedNotAfter() const
{
	if (!validity.isValid())
		return notAfter;
	return a1time(validity.addTo(notBefore));
}

IsoDuration IsoDuration::parse(const QString &text, QString *error)
{
	/* the whole text: "$" would let a final line feed through */
	static const QRegularExpression re(QRegularExpression::anchoredPattern(
		"P(?:(\\d+)Y)?(?:(\\d+)M)?(?:(\\d+)W)?(?:(\\d+)D)?"
		"(?:T(?:(\\d+)H)?(?:(\\d+)M)?(?:(\\d+)S)?)?"));
	IsoDuration d;
	QRegularExpressionMatch m = re.match(text);
	QString why;

	if (!m.hasMatch()) {
		why = QObject::tr("'%1' is no ISO 8601 duration such as P20Y, "
			"P1Y6M, P90D or PT12H (no fractions, no sign)").arg(text);
	} else if (text == "P" || text.endsWith('T')) {
		why = QObject::tr("'%1' has no component").arg(text);
	} else {
		qint64 *parts[] = { &d.years, &d.months, &d.weeks, &d.days,
				&d.hours, &d.minutes, &d.seconds };
		for (int i = 0; i < 7; i++) {
			QString c = m.captured(i + 1);
			bool ok = true;
			*parts[i] = c.isEmpty() ? 0 : c.toLongLong(&ok);
			/* QDateTime::addYears()/addMonths() take an int; the
			 * end itself is checked by the caller against
			 * 9999-12-31T23:59:59Z (lastEnd()) */
			if (!ok || *parts[i] > 999999999) {
				why = QObject::tr("'%1' is too large").arg(text);
				break;
			}
		}
	}
	if (!why.isEmpty()) {
		if (error)
			*error = why;
		return IsoDuration();
	}
	d.valid = true;
	return d;
}

QDateTime IsoDuration::addTo(const QDateTime &t) const
{
	return t.addYears(years).addMonths(months)
		.addDays(weeks * 7 + days)
		.addSecs(hours * 3600 + minutes * 60 + seconds);
}

QDateTime IsoDuration::subtractFrom(const QDateTime &t) const
{
	return t.addSecs(-(hours * 3600 + minutes * 60 + seconds))
		.addDays(-(weeks * 7 + days))
		.addMonths(-months).addYears(-years);
}

QDateTime IsoDuration::lastEnd()
{
	return QDateTime(QDate(9999, 12, 31), QTime(23, 59, 59), Qt::UTC);
}

QString IsoDuration::toString() const
{
	if (!valid)
		return QString();
	QString s("P"), t;
	if (years) s += QString("%1Y").arg(years);
	if (months) s += QString("%1M").arg(months);
	if (weeks) s += QString("%1W").arg(weeks);
	if (days) s += QString("%1D").arg(days);
	if (hours) t += QString("%1H").arg(hours);
	if (minutes) t += QString("%1M").arg(minutes);
	if (seconds) t += QString("%1S").arg(seconds);
	if (!t.isEmpty())
		s += "T" + t;
	return s == "P" ? QString("PT0S") : s;
}

x509name IssuanceSpec::issuedSubject() const
{
	x509name s(subject);
	const QString &o = csrPolicy.missingO;
	if (csrPolicy.profile && !o.isEmpty() &&
	    X509_NAME_get_index_by_NID(s.get0(), NID_organizationName, -1) < 0)
		s.addEntryByNid(NID_organizationName, o);
	return s;
}

bool RenewalSpec::rekey() const
{
	return newKey && predecessor && EVP_PKEY_eq(newKey->getPubKey(),
			X509_get0_pubkey(predecessor->getCert())) != 1;
}

/* The bits of a key usage extension by their OpenSSL names */
static QStringList keyUsageNames(X509 *x)
{
	static const char *names[] = { "digitalSignature", "nonRepudiation",
		"keyEncipherment", "dataEncipherment", "keyAgreement",
		"keyCertSign", "cRLSign", "encipherOnly", "decipherOnly" };
	QStringList bits;
	ASN1_BIT_STRING *ku = (ASN1_BIT_STRING *)X509_get_ext_d2i(x,
			NID_key_usage, nullptr, nullptr);
	for (int b = 0; ku && b < 9; b++) {
		if (ASN1_BIT_STRING_get_bit(ku, b))
			bits << names[b];
	}
	ASN1_BIT_STRING_free(ku);
	return bits;
}

static bool selfNamed(const pki_x509 *cert)
{
	return X509_NAME_cmp(X509_get_subject_name(cert->getCert()),
			X509_get_issuer_name(cert->getCert())) == 0;
}

/* positively: -1 (cannot be checked) is not enough */
static bool verifies(const pki_x509 *cert, const pki_x509 *signer)
{
	EVP_PKEY *pub = X509_get0_pubkey(signer->getCert());
	bool ok = pub && X509_verify(cert->getCert(), pub) == 1;
	ign_openssl_error();
	return ok;
}

/* The newest CA certificate with the name and key of stored that may sign,
 * is valid now and not revoked; stored when there is none */
static pki_x509 *currentGeneration(pki_x509 *stored)
{
	QDateTime now = QDateTime::currentDateTimeUtc();
	pki_x509 *best = nullptr;
	for (pki_x509 *g : IssuerState::generations(stored)) {
		/* isCA(): a damaged one is a generation, but signs
		 * nothing (BTD-345) */
		if (!g->isCA() || g->isRevoked() || g->getNotBefore() > now ||
		    g->getNotAfter() < now)
			continue;
		/* a root renewed with the AKI of its predecessor is stored
		 * below that one and is no trust anchor */
		if (selfNamed(g) && g->getSigner() != g)
			continue;
		if (!best || g->getNotBefore() > best->getNotBefore() ||
		    (g->getNotBefore() == best->getNotBefore() &&
		     g->getNotAfter() > best->getNotAfter()))
			best = g;
	}
	return best ? best : stored;
}

pki_x509 *RenewalSpec::issuerOf(pki_x509 *cert)
{
	if (!cert)
		return nullptr;
	if (selfNamed(cert) && verifies(cert, cert))
		return cert;
	pki_x509 *stored = cert->getSigner();
	if (stored)
		return stored == cert ? cert : currentGeneration(stored);
	/* the generation its AKI names is gone */
	for (pki_x509 *ca : Store.getAll<pki_x509>()) {
		if (ca != cert && ca->isCA() &&
		    X509_NAME_cmp(X509_get_subject_name(ca->getCert()),
				X509_get_issuer_name(cert->getCert())) == 0 &&
		    verifies(cert, ca))
			return currentGeneration(ca);
	}
	return nullptr;
}

IssuanceSpec RenewalSpec::issuanceSpec() const
{
	if (!predecessor)
		throw serviceError("missing_certificate",
			QCoreApplication::translate("RenewalSpec",
			"No certificate given"));
	pki_x509 *signer = issuerOf(predecessor);
	if (!signer)
		throw serviceError("unknown_issuer",
			QCoreApplication::translate("RenewalSpec",
			"The issuer of '%1' is not in the database")
			.arg(predecessor->getIntName()));
	/* the issuer of the database is a match of names and key
	 * identifiers: a signature that cannot be checked (-1: not DER,
	 * unknown or disabled algorithm) keeps its certificate there, but
	 * only a positively verified one is renewed (BTD-344) */
	if (!verifies(predecessor, signer))
		throw serviceError("signature_not_verified",
			QCoreApplication::translate("RenewalSpec",
			"The signature of '%1' does not verify with the key of its issuer '%2'; such a certificate is never renewed")
			.arg(predecessor->getIntName(), signer->getIntName()));
	/* From the table, not from the object in memory, and a damaged row
	 * may be the one of this certificate (BTD-372) */
	if (!rekey()) {
		if (IssuerState::keyCompromised(signer,
						predecessor->getSerial()))
			throw serviceError("key_compromised",
				QCoreApplication::translate("RenewalSpec",
				"'%1' is revoked for a compromise of its key; it is not renewed with that key, only a re-key renews it")
				.arg(predecessor->getIntName()));
		IssuerState::refuseDamagedRows();
	}

	IssuanceSpec spec;
	spec.name = name.isEmpty() ? predecessor->getIntName() : name;
	spec.subject = predecessor->getSubject();
	/* the predecessor's key, if it is in the database; its public key
	 * otherwise (db_x509::issue()) */
	spec.key = newKey ? newKey : predecessor->getRefKey();
	spec.signer = signer == predecessor ? nullptr : signer;
	spec.notBefore = notBefore;
	spec.notAfter = notAfter;
	spec.validity = validity;
	spec.hashAlgo = hashAlgo;
	spec.source = renewed;
	spec.predecessor = predecessor;
	spec.keepSerial = keepSerial;

	/* what the checks read from the spec */
	ExtensionSpec &e = spec.extensions;
	bool ca = false, hasLen = false;
	a1int pathLen;
	if (predecessor->caAndPathLen(&ca, &pathLen, &hasLen)) {
		e.basicCA = ca ? ExtensionSpec::bc_ca : ExtensionSpec::bc_not_ca;
		if (ca && hasLen)
			e.pathLen = pathLen.toDec();
	}
	e.keyUsage = keyUsageNames(predecessor->getCert());

	/* the stored profile the predecessor was issued under: its
	 * policies and, for family opcua, the OPC UA chain rules apply
	 * again, and the successor records it (BTD-167); an issuance under
	 * CA-only policies is recorded without a profile (BTD-201) */
	XSqlQuery q;
	SQL_PREPARE(q, "SELECT profile, version FROM issued_profiles "
			"WHERE item=?");
	q.bindValue(0, predecessor->getSqlItemId());
	execOrThrow(q);
	if (nextOrThrow(q) && !q.value(0).isNull()) {
		spec.profile = q.value(0).toString();
		spec.profileVersion = q.value(1).toInt();
		/* a profile with a mistake issues nothing until a newer
		 * version is right; then a certificate of the faulty version
		 * is renewed with a warning, since the names and extensions
		 * it copies were issued without that rule (BTD-374) */
		ProfileStore::profile(spec.profile);
		try {
			ProfileStore::profile(spec.profile, spec.profileVersion);
		} catch (serviceError &err) {
			if (err.code != "invalid_profile")
				throw;
			spec.profileFault = err.details["rule"].toString("?");
		}
		/* the family on its own: it decides the chain rules */
		QString family = ProfileStore::show("profile", spec.profile,
			spec.profileVersion).document["family"].toString();
		if (family == "opcua")
			spec.chainRules = IssuanceSpec::chain_opcua;
		else if (family != "tls" && family != "generic")
			throw serviceError("invalid_profile",
				QCoreApplication::translate("RenewalSpec",
				"Version %1 of the profile '%2' names no family, so '%3' cannot be renewed; issue a new certificate instead")
				.arg(spec.profileVersion).arg(spec.profile,
					predecessor->getIntName()))
				.with("rule", "family");
	}
	return spec;
}
