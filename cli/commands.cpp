/* vi: set sw=4 ts=4:
 *
 * The commands of bxc-pki part 1 (BTD-41): init, request-cert, sign,
 * list, show. Each handler works on the service layer only and can run
 * inside a caller-owned transaction (cli.h, runInTransaction()).
 */

#include <algorithm>
#include <limits>
#include <memory>

#include <QDateTime>
#include <QDir>
#include <QJsonArray>

#include <openssl/evp.h>
#include <openssl/objects.h>

#include "lib/index_check.h"
#include "lib/BioByteArray.h"
#include "lib/cert_index.h"
#include "lib/crl_policy.h"
#include "lib/database_model.h"
#include "lib/db_key.h"
#include "lib/db_temp.h"
#include "lib/db_x509.h"
#include "lib/db_x509req.h"
#include "lib/digest.h"
#include "lib/func.h"
#include "lib/inventory_filter.h"
#include "lib/saved_queries.h"
#include "lib/issuance.h"
#include "lib/issuance_checks.h"
#include "lib/issuer_state.h"
#include "lib/json_report.h"
#include "lib/pkcs11_accept.h"
#include "lib/pki_crl.h"
#include "lib/pki_evp.h"
#include "lib/pki_key.h"
#include "lib/PwDialogCore.h"
#include "lib/pki_multi.h"
#include "lib/pki_temp.h"
#include "lib/pki_x509.h"
#include "lib/profile.h"
#include "lib/profile_store.h"
#include "lib/pki_x509req.h"
#include "lib/request.h"
#include "lib/template.h"
#include "lib/x509name.h"
#include "cli.h"

namespace bxcpki {

OptionSpec opt(const QString &name, enum OptionSpec::kind type,
		const QString &valueName, const QString &help,
		bool repeatable, bool required)
{
	OptionSpec o;
	o.name = name;
	o.type = type;
	o.valueName = valueName;
	o.help = help;
	o.repeatable = repeatable;
	o.required = required;
	return o;
}

/* --- Shared pieces ---------------------------------------------------- */

static x509name commonName(const QString &cn)
{
	x509name n;
	X509_NAME *name = X509_NAME_new();
	QByteArray v = cn.toUtf8();
	X509_NAME_add_entry_by_NID(name, NID_commonName, V_ASN1_UTF8STRING,
		(const unsigned char *)v.constData(), v.size(), -1, 0);
	n = x509name(name);
	X509_NAME_free(name);
	return n;
}

/* --cn or --subject; empty if neither (CN never from IP or URI) */
static x509name subjectFrom(const Options &o)
{
	if (o.has("subject"))
		return parseDn(o.value("subject"));
	if (o.has("cn"))
		return commonName(o.value("cn"));
	return x509name();
}

digest hashFrom(const Options &o, const pki_key *signKey)
{
	if (!o.has("hash")) {
		/* Key types without size or curve (EdDSA, ML-DSA, SLH-DSA)
		 * sign without a separate digest; the dialogs' digest list
		 * keeps SHA-256 for ML-DSA/SLH-DSA until BTD-164 */
		if (signKey && keytype::byType(signKey->getKeyType()).fixed())
			return digest(QString());
		return digest::getDefault();
	}
	QString name = o.value("hash");
	int nid = OBJ_txt2nid(name.toLatin1().constData());
	ign_openssl_error();
	if (!digest::all_digests.contains(nid))
		throw usageError("invalid_hash", QObject::tr(
			"--hash '%1' is not one of the digests XCA signs with")
			.arg(name));
	return digest(nid);
}

QDateTime nowSeconds()
{
	QDateTime t = QDateTime::currentDateTimeUtc();
	t.setTime(QTime(t.time().hour(), t.time().minute(),
			t.time().second()));
	return t;
}

/* Rule 6: --not-before or now - --backdate; --not-after or a duration
 * (--validity, else the template's period, else def) */
static void applyValidity(const Options &o, IssuanceSpec &spec,
		const IsoDuration &def, bool fromTemplate)
{
	/* the period of a template, kept for the new start: a template
	 * starts at the minute (or midnight), which may be before the
	 * start of a CA made in the same minute (issuer_not_yet_valid) */
	a1time tmplStart = spec.notBefore, tmplEnd = spec.notAfter;

	if (o.has("not-before"))
		spec.notBefore = parseTimestamp(o.value("not-before"),
					"not-before");
	else if (o.has("backdate"))
		spec.notBefore = a1time(parseDuration(o.value("backdate"),
				"backdate").subtractFrom(nowSeconds()));
	else
		spec.notBefore = a1time(nowSeconds());

	if (o.has("not-after")) {
		spec.notAfter = parseTimestamp(o.value("not-after"),
					"not-after");
		spec.validity = IsoDuration();
	} else if (o.has("validity")) {
		spec.validity = parseDuration(o.value("validity"), "validity");
	} else if (!fromTemplate) {
		spec.validity = def;
	} else if (!tmplEnd.isUndefined()) {
		spec.notAfter = a1time(((QDateTime)spec.notBefore).addSecs(
			((QDateTime)tmplStart).secsTo(tmplEnd)));
	}
	a1time end = spec.requestedNotAfter();
	/* no certificate ends after 9999 (review of xca#54: P10000Y) */
	if (!end.isValid() || (!end.isUndefined() &&
			(QDateTime)end > IsoDuration::lastEnd()))
		throw usageError("invalid_validity", QObject::tr(
			"The certificate would end after %1")
			.arg(IsoDuration::lastEnd().toString(Qt::ISODate)));
	if (!end.isUndefined() && end <= spec.notBefore)
		throw usageError("invalid_validity", QObject::tr(
			"The certificate would end on %1, not after its start "
			"on %2").arg(end.toPrettyGMT())
			.arg(spec.notBefore.toPrettyGMT()));
}

static QList<OptionSpec> validityOptions(const QString &def)
{
	return QList<OptionSpec> {
		opt("validity", OptionSpec::duration, "<duration>", QObject::tr(
			"validity period as ISO 8601 duration, e.g. P20Y, P1Y6M, "
			"P90D (default %1); the end is capped at the issuer "
			"chain and the cap is reported (validity_capped)")
			.arg(def)),
		opt("not-before", OptionSpec::timestamp, "<date-time>",
			QObject::tr("start, RFC 3339 (default: now)")),
		opt("not-after", OptionSpec::timestamp, "<date-time>",
			QObject::tr("end, RFC 3339, instead of --validity")),
		opt("backdate", OptionSpec::duration, "<duration>",
			QObject::tr("start this long before now, e.g. PT5M "
			"(default PT0S)")),
		opt("hash", OptionSpec::string, "<digest>", QObject::tr(
			"signature digest, e.g. sha256, sha384, sha512 (default: "
			"the database default; none for Ed25519)")),
	};
}

static QList<QPair<QString, QString> > validityConflicts()
{
	return QList<QPair<QString, QString> > {
		{ "validity", "not-after" }, { "not-before", "backdate" },
	};
}

/* The key of a new object: --use-key <ref>, --key-file <file> (not
 * stored) or a new key of type --key. A new key is written and recorded. */
static pki_key *obtainKey(CommandContext &ctx, const QString &name,
		const QString &defaultType, pki_multi *fileItems)
{
	const Options &o = ctx.opts;
	if (o.has("use-key")) {
		pki_key *key = resolveAs<pki_key>(o.value("use-key"), "key",
						"--use-key");
		if (!key || key->isPubKey())
			throw serviceError("no_private_key", QObject::tr(
				"--use-key '%1' has no private key")
				.arg(o.value("use-key")));
		return key;
	}
	if (o.has("key-file")) {
		fileItems->probeAnything(o.value("key-file"));
		for (pki_base *pki : fileItems->get()) {
			pki_key *key = dynamic_cast<pki_key *>(pki);
			if (key && !key->isPubKey())
				return key;
		}
		throw serviceError("no_private_key", QObject::tr(
			"--key-file '%1' holds no private key")
			.arg(o.value("key-file")));
	}
	keyjob job(keyJobText(o.value("key", defaultType)));
	ctx.step = QObject::tr("key '%1'").arg(name);
	if (ctx.plan) {
		/* --plan generates nothing; the name fixes a valid job */
		ctx.result->planned("key", name);
		return nullptr;
	}
	pki_key *key = Database.model<db_key>()->newKey(ctx.svc, job, name);
	ctx.result->written(key);
	return key;
}

/* --plan: the key would sign; decrypting it checks its password (or
 * PIN) without making a signature */
void unlockCheck(const pki_key *key)
{
	/* the run refuses every signature then, and so does its plan */
	database_model::refuseIncomplete();
	IndexCheck::refuse({ "private_keys", "tokens" });
	if (!key)
		return;
	EVP_PKEY *pkey = key->decryptKey();
	EVP_PKEY_free(pkey);
}

/* --plan of an issuance: the checks of db_x509::issue() that need no
 * signature (IssuanceChecks::preflight(): spec, issuer chain, CSR), the
 * private key of the signer, its unlock and the validity cap; the
 * extension checks run only when the certificate is built. Nothing is
 * signed, so the result has no document (review of xca#54). */
static CaUrlNotes planCertificate(CommandContext &ctx, IssuanceSpec &spec)
{
	CaUrlNotes notes;
	AuditParams params;
	pki_key *signkey = spec.signer ? spec.signer->getRefKey() : spec.key;
	if (spec.signer && (!signkey || signkey->isPubKey()))
		throw serviceError("no_private_signing_key", QObject::tr(
			"The key you selected for signing is not a private one."));
	IssuanceChecks::preflight(spec, params);
	IndexCheck::gateCertificate();
	unlockCheck(signkey);
	bool capped;
	a1time end = spec.effectiveNotAfter(&capped);
	if (capped && end <= spec.notBefore)
		throw serviceError("invalid_validity", QObject::tr(
			"The issuer chain ends on %1, not after the start of the "
			"certificate on %2").arg(end.toPrettyGMT())
			.arg(spec.notBefore.toPrettyGMT()));
	/* sign: the extensions that would be issued (BTD-369). init has no
	 * key or issuer to build them with yet */
	if (spec.request) {
		const extList built = Database.model<db_x509>()->
					plannedExtensions(spec, &notes);
		ctx.result->plannedCertificate(spec, &built);
	} else {
		ctx.result->plannedCertificate(spec);
		notes.noCdp = spec.signer && CaUrls::of(spec.signer)
					.urls(CaUrls::crl).isEmpty();
	}
	return notes;
}

static QList<OptionSpec> keyOptions(const QString &def, bool withFile)
{
	QList<OptionSpec> l {
		opt("key", OptionSpec::string, "<type>", QObject::tr(
			"type of the new key, the names of the bootstrap file: "
			"%1 (default %2)")
			.arg(supportedKeyTypes().join(", ")).arg(def)),
		opt("use-key", OptionSpec::reference, "<key>", QObject::tr(
			"use this key of the database instead of a new one")),
	};
	if (withFile)
		l << opt("key-file", OptionSpec::string, "<file>", QObject::tr(
			"use the private key of this file (PEM, DER, PKCS#8; "
			"encrypted: --import-pass); it is not stored"));
	return l;
}

static QString nameFrom(const Options &o, const x509name &subject,
		const QStringList &sans)
{
	if (o.has("name"))
		return o.value("name");
	QString cn = subject.getEntryByNid(NID_commonName);
	if (!cn.isEmpty())
		return cn;
	if (subject.entryCount() > 0)
		return subject.getEntry(subject.entryCount() - 1);
	return sans.isEmpty() ? QString() : sans.first().section(':', 1);
}

/* --- init ------------------------------------------------------------- */

/* bootstrap (BTD-166): the password source of a key; the database
 * password unless the key has one of its own */
static void keySource(const CaExtras &x, const QString &own)
{
	if (x.passwords)
		PwDialogCore::headless()->setSource(pass_info::KeyPassword,
			own.isEmpty() ? x.defaultPassword : own);
}

/* An XCA "own password" (ptPrivate) for a new key, from the source of
 * x.keyPassword; the key is re-encrypted and its row updated in the
 * caller's transaction */
static void ownPassword(const CaExtras &x, pki_key *key)
{
	pki_evp *evp = dynamic_cast<pki_evp *>(key);
	if (!x.passwords || x.keyPassword.isEmpty() || !evp)
		return;
	keySource(x, x.keyPassword);
	evp->setOwnPass(pki_key::ptPrivate);
	if (evp->getOwnPass() != pki_key::ptPrivate ||
	    !evp->sqlUpdatePrivateKey())
		throw serviceError("database_error", QObject::tr(
			"The key '%1' did not get its own password")
			.arg(key->getIntName()));
}

CaCreated createCa(CommandContext &ctx, const CaExtras &x)
{
	const Options &o = ctx.opts;
	IssuanceSpec spec;
	pki_x509 *parent = x.parent;
	CaCreated made;

	spec.subject = x.subject.entryCount() > 0 ? x.subject :
			subjectFrom(o);
	if (spec.subject.entryCount() == 0)
		throw usageError("missing_option",
			QObject::tr("init needs --cn or --subject"));
	if (!parent && o.has("parent"))
		parent = resolveAs<pki_x509>(o.value("parent"), "certificate",
						"--parent");
	spec.signer = parent;
	spec.name = nameFrom(o, spec.subject, QStringList());
	applyValidity(o, spec, parseDuration(parent ? "P5Y" : "P10Y",
				"validity"), false);

	ExtensionSpec &e = spec.extensions;
	e.basicCA = ExtensionSpec::bc_ca;
	e.basicCritical = true;
	/* rule 1: only explicit; absent means no constraint, never 0 */
	if (o.has("path-len"))
		e.pathLen = QString::number(o.value("path-len").toInt());
	e.subjectKeyId = true;
	e.authorityKeyId = true;
	if (x.keyUsage.isEmpty())
		e.keyUsage << "keyCertSign" << "cRLSign";
	else
		e.keyUsage = x.keyUsage;
	e.keyUsageCritical = true;
	e.nameConstraints = x.nameConstraints;
	e.netscape = false;

	/* the CRL settings, URLs and --out before anything is generated */
	CrlPolicy policy = x.hasCrlPolicy ? x.crlPolicy : crlPolicy(o, nullptr);
	CaUrls urls = x.hasUrls ? x.urls : caUrls(o, CaUrls());
	bool givenKey = o.has("use-key") || o.has("key-file");
	if (!givenKey)
		urls.checkNames(nullptr, x.sameRun);
	checkOutOptions(ctx, true);

	pki_multi fileItems;
	spec.key = obtainKey(ctx, spec.name, "ec-p384", &fileItems);
	if (givenKey) {
		/* another certificate of an issuer the database has shares
		 * its CRL settings and URLs: what is not given stays */
		const pki_x509 *same = nullptr;
		QString id = IssuerState::issuerId(spec.subject,
						spec.key->getPubKey());
		for (const pki_x509 *c : Store.getAll<pki_x509>())
			if (c->countsAsCA() && IssuerState::issuerId(c) == id)
				same = c;
		if (!x.hasCrlPolicy)
			policy = crlPolicy(o, same);
		if (hasCaUrlOptions(o)) {
			urls = caUrls(o, CaUrls::of(same));
			urls.checkNames(same);
		}
	}
	spec.hashAlgo = hashFrom(o, parent ? parent->getRefKey() : spec.key);
	ctx.step = QObject::tr("certificate '%1'").arg(spec.name);
	if (ctx.plan) {
		made.notes = planCertificate(ctx, spec);
		/* rule 7: the empty CRL of the new CA */
		IssuerState::refuseDamagedRows();
		ctx.result->planned("crl", spec.name);
		writeOut(ctx, spec.key, "key", spec.name);
		writeOut(ctx, nullptr, "crt", spec.name);
		writeOut(ctx, nullptr, "crl", spec.name);
		return made;
	}
	made.key = spec.key;
	ownPassword(x, spec.key);
	keySource(x, parent ? x.signerPassword : x.keyPassword);
	pki_x509 *cert = Database.model<db_x509>()->newCert(ctx.svc, spec,
							&made.notes);
	made.cert = cert;
	ctx.result->writtenCertificate(cert, spec);
	ctx.step = QObject::tr("CRL settings of '%1'").arg(spec.name);
	/* again: another process may have added the issuer */
	if (!x.hasCrlPolicy)
		policy = crlPolicy(o, cert);
	if (x.hasCrlPolicy || hasCrlOptions(o))
		policy.store(ctx.svc, cert);
	if (x.hasUrls || hasCaUrlOptions(o)) {
		ctx.step = QObject::tr("URLs of '%1'").arg(spec.name);
		/* again: another process may have added the issuer */
		if (!x.hasUrls)
			urls = caUrls(o, CaUrls::of(cert));
		urls.store(ctx.svc, cert, x.sameRun);
	}
	/* rule 7: a new CA issues its empty CRL at once; a CA that is not
	 * valid now (--not-before in the future, --not-after in the past)
	 * cannot sign one (IssuanceChecks::crlIssuer) */
	pki_crl *crl = nullptr;
	QDateTime now = nowSeconds();
	keySource(x, x.keyPassword);
	if ((QDateTime)cert->getNotBefore() <= now &&
	    now < (QDateTime)cert->getNotAfter())
		crl = issueCrl(ctx, cert, policy, "init");
	else
		ctx.result->warning("crl_not_issued", QObject::tr(
			"The CA '%1' is not valid now (%2 to %3); it issues "
			"its first CRL with 'bxc-pki crl --ca' while it is")
			.arg(cert->getIntName())
			.arg(cert->getNotBefore().toPrettyGMT())
			.arg(cert->getNotAfter().toPrettyGMT()));
	keySource(x, QString());
	made.crl = crl;
	writeOut(ctx, spec.key, "key");
	writeOut(ctx, cert, "crt");
	if (crl)
		writeOut(ctx, crl, "crl");
	return made;
}

static void cmdInit(CommandContext &ctx)
{
	CaCreated made = createCa(ctx);
	warnCaUrls(ctx, made.notes, ctx.opts.value("name",
			made.cert ? made.cert->getIntName() :
			ctx.opts.value("cn", ctx.opts.value("subject"))));
}

/* --- request-cert ----------------------------------------------------- */

static void cmdRequestCert(CommandContext &ctx)
{
	const Options &o = ctx.opts;
	RequestSpec spec;
	QStringList sans;

	spec.subject = subjectFrom(o);
	for (const QString &v : o.all("dns"))
		sans << "DNS:" + checkDns(v);
	for (const QString &v : o.all("ip"))
		sans << "IP:" + checkIp(v);
	for (const QString &v : o.all("uri"))
		sans << "URI:" + checkUri(v);
	for (const QString &v : o.all("email"))
		sans << "email:" + checkEmail(v);
	if (spec.subject.entryCount() == 0 && sans.isEmpty())
		throw usageError("missing_option", QObject::tr(
			"request-cert needs --cn, --subject or a SAN (--dns, "
			"--ip, --uri, --email)"));
	/* RFC 5280 4.2.1.6: without a subject the SAN is critical */
	if (!sans.isEmpty())
		spec.extensions.subjectAltName =
			(spec.subject.entryCount() == 0 ? "critical, " : "") +
			sans.join(", ");
	spec.extensions.netscape = false;
	spec.name = nameFrom(o, spec.subject, sans);
	if (spec.name.isEmpty())
		throw usageError("missing_option",
			QObject::tr("request-cert needs --name"));

	checkOutOptions(ctx, !o.has("key-file"));

	pki_multi fileItems;
	spec.key = obtainKey(ctx, spec.name, "ec-p256", &fileItems);
	spec.hashAlgo = hashFrom(o, spec.key);
	ctx.step = QObject::tr("request '%1'").arg(spec.name);
	if (ctx.plan) {
		/* the key that would sign the request must unlock */
		unlockCheck(spec.key);
		ctx.result->planned("request", spec.name);
		if (!o.has("key-file"))
			writeOut(ctx, spec.key, "key", spec.name);
		writeOut(ctx, nullptr, "csr", spec.name);
		return;
	}
	pki_x509req *req = Database.model<db_x509req>()->newRequest(ctx.svc,
								spec);
	ctx.result->written(req);
	/* a --key-file key is not stored, so it is not written either */
	if (!o.has("key-file"))
		writeOut(ctx, spec.key, "key");
	writeOut(ctx, req, "csr");
}

/* --- sign ------------------------------------------------------------- */

/* The values of the registration (lib/profile.h) by the names the lib uses
 * for them, with their options */
static const QMap<QString, QString> &registrationOptions()
{
	static const QMap<QString, QString> options {
		{ "application_uri", "application-uri" },
		{ "organization", "organization" },
		{ "user", "user" }, { "https_host", "https-host" },
	};
	return options;
}

/* sign --profile (BTD-353): the profile decides everything but the key,
 * the subject and the SAN; the options are what the registration of the
 * device or user would know. ProfileStore::issue() does the rest, as for
 * every other channel. */
static void signWithProfile(CommandContext &ctx, pki_x509req *req,
			pki_x509 *ca)
{
	const Options &o = ctx.opts;
	QString profile = o.value("profile");
	Registration reg;

	reg.name = o.value("name", req->getIntName());
	if (o.has("application-uri"))
		reg.applicationUri = checkUri(o.value("application-uri"),
					"--application-uri");
	if (o.has("https-host"))
		reg.httpsHost = checkDns(o.value("https-host"), "--https-host");
	reg.organization = o.value("organization");
	reg.userName = o.value("user");
	reg.validity = o.value("validity");
	reg.refuseUnused = true;
	checkOutOptions(ctx, false);
	ctx.step = QObject::tr("certificate '%1'").arg(reg.name);

	ProfileStore::Issuance i;
	pki_x509 *cert = nullptr;
	try {
		if (ctx.plan)
			i = ProfileStore::specFor(ca, profile, req, nullptr, reg);
		else
			cert = ProfileStore::issue(ctx.svc, ca, profile, req,
						nullptr, reg, &i);
	} catch (serviceError &err) {
		QString option = registrationOptions().value(
				err.details["field"].toString());
		if (!option.isEmpty())
			err.with("field", "--" + option);
		throw;
	}
	if (ctx.plan)
		i.notes = planCertificate(ctx, i.spec);
	else
		ctx.result->writtenCertificate(cert, i.spec);
	for (const QJsonValue &w : i.deviceWarnings)
		ctx.result->warning("profile_warning", QString("%1 (%2): %3")
			.arg(w["id"].toString(), w["devices"].toString(),
				w["text"].toString()));
	warnCaUrls(ctx, i.notes, reg.name);
	writeOut(ctx, cert, "crt", reg.name);
	reissueIfDue(ctx, ca, CrlPolicy::of(ca));
}

/* The CA has profiles, and this certificate follows none of them */
static void warnProfileNotUsed(CommandContext &ctx, const pki_x509 *ca)
{
	QStringList profiles = ProfileStore::csrProfiles(ca);
	if (!profiles.isEmpty())
		ctx.result->warning("profile_not_used", QObject::tr(
			"The CA '%1' has profiles, and no --profile was given: %2")
			.arg(ca->getIntName(), profiles.join(", ")));
}

static void cmdSign(CommandContext &ctx)
{
	const Options &o = ctx.opts;
	IssuanceSpec spec;

	for (const QString &option : registrationOptions())
		if (o.has(option) && !o.has("profile"))
			throw usageError("conflicting_options", QObject::tr(
				"--%1 needs --profile").arg(option));
	pki_x509req *req = resolveAs<pki_x509req>(o.args().value(0),
					"request", "<request>");
	pki_x509 *ca = resolveAs<pki_x509>(o.value("ca"), "certificate",
					"--ca");
	if (o.has("profile")) {
		signWithProfile(ctx, req, ca);
		return;
	}
	bool fromTemplate = o.has("template");
	if (fromTemplate) {
		pki_temp *t = resolveAs<pki_temp>(o.value("template"),
					"template", "--template");
		/* subject, extensions and period of the template */
		TemplateSpec::fromTemplate(t).applyTo(spec, a1time(nowSeconds()));
	} else {
		/* rule 3: no EKU unless a template has one; no
		 * keyEncipherment but for RSA */
		ExtensionSpec &e = spec.extensions;
		e.basicCA = ExtensionSpec::bc_not_ca;
		e.basicCritical = true;
		e.subjectKeyId = true;
		e.authorityKeyId = true;
		e.keyUsage << "digitalSignature";
		pki_key *pub = req->getPubKey();
		if (pub && pub->getKeyType() == EVP_PKEY_RSA)
			e.keyUsage << "keyEncipherment";
		delete pub;
		e.keyUsageCritical = true;
	}
	spec.extensions.netscape = false;
	/* the subject of the request, never the template's */
	spec.subject = req->getSubject();
	spec.request = req;
	spec.signer = ca;
	/* Rules 3 and 4 with the merge modes of BTD-54: no other CSR
	 * extension is copied; the CSR's SAN is taken (the template's
	 * only without one); key usage and EKU as the template's merge
	 * settings say, without a template from the template part alone */
	ExtensionSpec &m = spec.extensions;
	spec.copyRequestExtensions = false;
	if (m.sanMerge == ExtensionSpec::merge_legacy)
		m.sanMerge = ExtensionSpec::merge_request;
	if (!fromTemplate)
		m.kuMerge = m.ekuMerge = ExtensionSpec::merge_template;
	spec.name = o.value("name", req->getIntName());
	applyValidity(o, spec, parseDuration("P1Y", "validity"),
			fromTemplate);
	spec.hashAlgo = hashFrom(o, ca->getRefKey());
	checkOutOptions(ctx, false);
	ctx.step = QObject::tr("certificate '%1'").arg(spec.name);
	if (ctx.plan) {
		warnCaUrls(ctx, planCertificate(ctx, spec), spec.name);
		warnProfileNotUsed(ctx, ca);
		writeOut(ctx, nullptr, "crt", spec.name);
		reissueIfDue(ctx, ca, CrlPolicy::of(ca));
		return;
	}
	CaUrlNotes notes;
	pki_x509 *cert = Database.model<db_x509>()->newCert(ctx.svc, spec,
							&notes);
	ctx.result->writtenCertificate(cert, spec);
	warnCaUrls(ctx, notes, cert->getIntName());
	warnProfileNotUsed(ctx, ca);
	writeOut(ctx, cert, "crt");
	/* rule 7: a CRL of the CA past its re-issue point is renewed */
	reissueIfDue(ctx, ca, CrlPolicy::of(ca));
}

/* --- renew ------------------------------------------------------------ */

/* The profiles a re-key of a CA could not take along (BTD-344) */
static void warnLeftBehind(CommandContext &ctx, const pki_x509 *old,
			const pki_x509 *cert)
{
	if (!cert->isCA())
		return;
	QStringList left = ProfileStore::assigned(old, "profile");
	for (const QString &name : ProfileStore::assigned(cert, "profile"))
		left.removeAll(name);
	if (!left.isEmpty())
		ctx.result->warning("profile_not_inherited", QObject::tr(
			"No signature for the new key, so not assigned to the "
			"new CA: %1").arg(left.join(", ")));
}

/* The predecessor was issued under a profile version with a mistake that a
 * newer version corrects (BTD-374) */
static void warnFaultyVersion(CommandContext &ctx, const IssuanceSpec &spec)
{
	if (spec.profileFault.isEmpty())
		return;
	ctx.result->warning("profile_version_faulty", QObject::tr(
		"'%1' was issued under version %2 of the profile '%3', in which "
		"'%4' is wrong; its names and extensions are copied, also what "
		"the corrected profile would refuse").arg(
		spec.predecessor->getIntName(),
		QString::number(spec.profileVersion), spec.profile,
		spec.profileFault));
}

/* BTD-56: subject, extensions and issuer of the predecessor through
 * db_x509::renew(); the predecessor stays (revoke is its own command) */
static void cmdRenew(CommandContext &ctx)
{
	const Options &o = ctx.opts;
	checkCertificateSelectors(o, "renew");
	if (o.has("key") && !o.has("rekey"))
		throw usageError("missing_option", QObject::tr(
			"--key needs --rekey"));
	bool rekey = o.has("rekey") || o.has("use-key");
	checkOutOptions(ctx, o.has("rekey"));

	pki_x509 *ca = nullptr, *old = nullptr;
	try {
		old = selectedCertificate(o, &ca);
	} catch (serviceError &err) {
		AuditParams p;
		selectorParams(o, ca, p);
		auditRefusal(ctx, "certificate.renew", old, p, err.code);
		throw;
	}
	RenewalSpec r;
	r.predecessor = old;
	r.name = o.value("name", old->getIntName());
	/* rule 6 as sign; without options the period of the predecessor */
	IssuanceSpec period;
	period.notBefore = old->getNotBefore();
	period.notAfter = old->getNotAfter();
	applyValidity(o, period, IsoDuration(), true);
	r.notBefore = period.notBefore;
	r.notAfter = period.notAfter;
	r.validity = period.validity;
	pki_x509 *issuer = RenewalSpec::issuerOf(old);

	pki_multi fileItems;
	/* --plan of a re-key: the new key is made in memory only, never
	 * stored, so the plan runs every check of the real run on it */
	std::unique_ptr<pki_evp> probe;
	if (rekey) {
		QString type = o.value("key", keyTypeOf(X509_get0_pubkey(
						old->getCert())));
		if (type.isEmpty() && !o.has("use-key"))
			throw usageError("missing_option", QObject::tr(
				"The key type of '%1' has no --key name; give "
				"--key").arg(old->getIntName()));
		r.newKey = obtainKey(ctx, r.name, type, &fileItems);
		if (!r.newKey) {
			probe.reset(new pki_evp(r.name));
			probe->generate(keyjob(keyJobText(type)));
			r.newKey = probe.get();
		}
	}
	/* the default digest of the key that signs: the issuer's, or the
	 * subject key of a self-signed certificate */
	r.hashAlgo = hashFrom(o, issuer != old ? (issuer ?
			issuer->getRefKey() : nullptr) :
			r.newKey ? r.newKey : old->getRefKey());

	QJsonObject renewal;
	QList<CaUrlNotes> notes;
	auto ref = [](const pki_x509 *c) {
		QJsonObject j;
		j["id"] = c->getSqlItemId().toLongLong();
		j["name"] = c->getIntName();
		j["serial"] = JsonReport::serial(c->getSerial());
		return j;
	};
	renewal["predecessor"] = ref(old);
	renewal["rekey"] = r.rekey();
	ctx.step = QObject::tr("renewal of '%1'").arg(old->getIntName());
	if (old->isRevoked() && r.rekey() && IssuerState::compromisesKey(
			old->getRevocation().getReasonBit()))
		ctx.result->warning("predecessor_key_compromised", QObject::tr(
			"'%1' is revoked for a compromise of its key; it is "
			"renewed with a new key").arg(old->getIntName()));
	if (ctx.plan) {
		/* every check of the real run (review of the CLI chain on
		 * BTD-56: a green plan must not fail for real): renew() runs
		 * inside the transaction --plan rolls back; the result
		 * carries no document */
		IssuanceSpec spec = r.issuanceSpec();
		warnFaultyVersion(ctx, spec);
		warnLeftBehind(ctx, old,
			Database.model<db_x509>()->renew(ctx.svc, { r },
							&notes)[0]);
		warnCaUrls(ctx, notes[0], r.name);
		ctx.result->plannedCertificate(spec);
		renewal["successor"] = QJsonValue();
		ctx.result->set("renewal", renewal);
		if (o.has("rekey"))
			writeOut(ctx, nullptr, "key", r.name);
		writeOut(ctx, nullptr, "crt", r.name);
		if (spec.signer)
			reissueIfDue(ctx, spec.signer,
					CrlPolicy::of(spec.signer));
		return;
	}
	pki_x509 *cert = Database.model<db_x509>()->renew(ctx.svc, { r },
							&notes)[0];
	/* the spec it was issued from, for the cap (validity_capped) */
	IssuanceSpec spec = r.issuanceSpec();
	ctx.result->writtenCertificate(cert, spec);
	warnFaultyVersion(ctx, spec);
	warnLeftBehind(ctx, old, cert);
	warnCaUrls(ctx, notes[0], cert->getIntName());
	renewal["successor"] = ref(cert);
	ctx.result->set("renewal", renewal);
	if (o.has("rekey"))
		writeOut(ctx, r.newKey, "key");
	writeOut(ctx, cert, "crt");
	/* rule 7 as sign */
	if (spec.signer)
		reissueIfDue(ctx, spec.signer, CrlPolicy::of(spec.signer));
}

/* --- list and show (read only) --------------------------------------- */

static const QStringList objectTypes { "key", "certificate", "request",
					"crl", "template" };

static void checkType(const Options &o)
{
	if (o.has("type") && !objectTypes.contains(o.value("type")))
		throw usageError("invalid_value", QObject::tr(
			"--type '%1' is not one of %2").arg(o.value("type"))
			.arg(objectTypes.join(", ")));
}

/* The filter options of list (BTD-162): option name, field of the
 * canonical filter (lib/inventory_filter.h). Values go to the filter as
 * text, so that it refuses them with invalid_filter like REST does. */
static const QList<QPair<QString, QString>> filterOptions {
	{ "expires-before", "expires_before" },
	{ "expires-after", "expires_after" },
	{ "next-update-before", "next_update_before" },
	{ "ca", "ca" }, { "profile", "profile" }, { "status", "status" },
	{ "key-type", "key_type" }, { "key-bits-min", "key_bits_min" },
	{ "subject", "subject" }, { "subject-contains", "subject_contains" },
	{ "san", "san" }, { "used", "used" },
};

static QString collectionOf(const QString &type)
{
	if (type == "key" || type == "certificate" || type == "request" ||
	    type == "crl")
		return type + "s";
	return type;
}

/* The filter fields of the options (field -> text), empty without any;
 * --ca is a reference and becomes the item id */
static QMap<QString, QString> filterText(const Options &o)
{
	QMap<QString, QString> f;
	for (const auto &p : filterOptions) {
		if (!o.has(p.first))
			continue;
		QString v = o.value(p.first);
		if (p.second == "ca")
			v = resolveAs<pki_x509>(v, "certificate", "--ca")
				->getSqlItemId().toString();
		f[p.second] = v;
	}
	return f;
}

/* The filter of the options of list and query-save; --type is required
 * and every refused value is a usage error (exit code 2) */
static InventoryFilter optionFilter(const Options &o)
{
	if (!o.has("type"))
		throw usageError("missing_option", QObject::tr(
			"the filter options need --type"));
	try {
		return InventoryFilter::fromText(collectionOf(o.value("type")),
						 filterText(o));
	} catch (serviceError &e) {
		usageError u(e.code, e.getString());
		u.details = e.details;
		throw u;
	}
}

static void cmdQuerySave(CommandContext &ctx)
{
	const QString name = ctx.opts.args().value(0);
	try {
		SavedQueries::checkName(name);
	} catch (serviceError &e) {
		throw usageError(e.code, e.getString());
	}
	InventoryFilter f = optionFilter(ctx.opts);
	SavedQueries::save(ctx.svc, name, f);
	ctx.result->set("query", SavedQueries::get(name).toJson());
}

static void cmdQueryDelete(CommandContext &ctx)
{
	/* remove() audits an unknown name too */
	ctx.result->set("query", SavedQueries::remove(ctx.svc,
				ctx.opts.args().value(0)).toJson());
}

void readerWarning(const QString &code, const QString &detail)
{
	console_write(stderr, QString("warning %1: %2\n").arg(code, detail)
			.toUtf8());
}

static void cmdQueryList(CommandContext &ctx)
{
	QJsonArray a;
	QStringList unreadable;
	for (const SavedQueries::Query &q : SavedQueries::list(&unreadable))
		a.append(q.toJson());
	for (const QString &u : unreadable)
		readerWarning("query_unreadable", u);
	if (!ctx.text) {
		JsonReport::write(stdout, JsonReport::queryList(a));
		return;
	}
	QString s;
	for (const QJsonValue &v : a)
		s += QString("%1 %2\n").arg(v["name"].toString(), -24)
			.arg(v["collection"].toString());
	console_write(stdout, s.toUtf8());
}

static void cmdQueryShow(CommandContext &ctx)
{
	JsonReport::write(stdout, JsonReport::savedQuery(SavedQueries::get(
		ctx.opts.args().value(0)).toJson()));
}

/* The user accepts a PKCS#11 library on this computer (BTD-370); no
 * database and no result document */
static void cmdTokenLibraryAccept(CommandContext &ctx)
{
	QString path, name = ctx.opts.args().value(0);

	try {
		/* portable: a relative name would mean the program directory */
		if (QDir::isRelativePath(name))
			throw serviceError("token_library_refused", QObject::tr(
				"The path of the library must be absolute"));
		path = AcceptedLibraries::canonical(name);
	} catch (serviceError &err) {
		throw usageError(err.code, err.getString());
	}
	AcceptedLibraries::add(path);
	console_write(stderr, QObject::tr("Accepted PKCS#11 library: %1")
			.arg(AcceptedLibraries::printable(path)).toUtf8() + '\n');
}

static void cmdList(CommandContext &ctx)
{
	checkType(ctx.opts);
	QMap<QString, QString> filter = filterText(ctx.opts);
	QList<pki_base *> items;
	InventoryFilter saved;
	if (ctx.opts.has("query")) {
		if (!filter.isEmpty())
			throw usageError("conflicting_options", QObject::tr(
				"--query runs a saved filter; it takes no filter "
				"options"));
		saved = SavedQueries::get(ctx.opts.value("query")).filter;
		if (ctx.opts.has("type") &&
		    collectionOf(ctx.opts.value("type")) != saved.collection)
			throw usageError("conflicting_options", QObject::tr(
				"the saved query '%1' lists %2, not --type %3")
				.arg(ctx.opts.value("query"), saved.collection,
				ctx.opts.value("type")));
	}
	if (filter.isEmpty() && !ctx.opts.has("query")) {
		for (pki_base *pki : Store.getAll<pki_base>())
			if (!ctx.opts.has("type") || JsonReport::objectType(pki) ==
							ctx.opts.value("type"))
				items << pki;
		std::sort(items.begin(), items.end(), [](pki_base *a, pki_base *b) {
			return a->getSqlItemId().toLongLong() <
				b->getSqlItemId().toLongLong();
		});
	} else {
		InventoryFilter f = ctx.opts.has("query") ? saved :
					optionFilter(ctx.opts);
		qint64 now = QDateTime::currentDateTimeUtc().toSecsSinceEpoch();
		for (qint64 id : f.page(0, std::numeric_limits<int>::max(),
					QString(), now)) {
			pki_base *pki = Store.find(id);
			if (pki)
				items << pki;
		}
		QStringList missing;
		if (f.collection == "certificates" && !f.fields.isEmpty())
			for (qint64 id : CertIndex::missingItems())
				/* one that did not load is in no list */
				if (Store.find(id))
					missing << QString::number(id);
		if (!missing.isEmpty()) {
			/* the open of a writing command has tried already */
			bool tried = ServiceContext::processPasswordVerified &&
				!database_model::read_only;
			QString ids = missing.mid(0, 10).join(", ") +
				(missing.size() > 10 ? ", ..." : "");
			readerWarning("filter_index_incomplete", (
				IndexCheck::anyProblem() ?
				QObject::tr("%1 certificates (%2) have no filter "
				"columns, the list may lack them; they are not "
				"written while the database has a problem") :
				tried ?
				QObject::tr("%1 certificates (%2) have no filter "
				"columns, the list may lack them; writing them "
				"failed") :
				QObject::tr("%1 certificates (%2) have no filter "
				"columns yet, the list may lack them; a command "
				"with the database password writes them"))
				.arg(missing.size()).arg(ids));
		}
	}
	if (!ctx.text) {
		JsonReport::write(stdout, JsonReport::itemList(items));
		return;
	}
	QString s;
	for (pki_base *pki : items)
		s += QString("%1 %2 %3\n").arg(pki->getSqlItemId().toString(), 6)
			.arg(JsonReport::objectType(pki), -12)
			.arg(pki->getIntName());
	console_write(stdout, s.toUtf8());
}

static void showItem(CommandContext &ctx, pki_base *pki)
{
	if (!ctx.text) {
		QJsonObject doc = JsonReport::object(pki);
		if (doc.isEmpty())
			throw serviceError("unsupported_type", QObject::tr(
				"No JSON document for '%1'")
				.arg(pki->getIntName()));
		JsonReport::write(stdout, doc);
		return;
	}
	BioByteArray bba;
	pki->print(bba, pki_base::print_openssl_txt);
	console_write(stdout, bba.byteArray());
}

static void cmdShow(CommandContext &ctx)
{
	const Options &o = ctx.opts;
	checkType(o);
	if (o.has("file")) {
		if (!o.args().isEmpty())
			throw usageError("conflicting_options", QObject::tr(
				"show takes a reference or --file, not both"));
		pki_multi items;
		items.probeAnything(o.value("file"));
		if (items.get().isEmpty())
			throw serviceError("no_pki_data", QObject::tr(
				"'%1' holds no certificate, key, request, CRL "
				"or template").arg(o.value("file")));
		for (pki_base *pki : items.get())
			showItem(ctx, pki);
		return;
	}
	if (o.args().isEmpty())
		throw usageError("missing_argument",
			QObject::tr("show needs a reference or --file"));
	ctx.openDatabase();
	QStringList kinds;
	if (o.has("type"))
		kinds << o.value("type");
	for (const QString &ref : o.args())
		showItem(ctx, resolve(ref, kinds, "<reference>"));
}

/* --- Registration ----------------------------------------------------- */

void registerCommands(Registry &r)
{
	Command c;
	c.name = "init";
	c.summary = QObject::tr("create a root CA, or with --parent an "
				"intermediate CA (key and certificate)");
	c.description = QObject::tr(
		"  basicConstraints CA:TRUE critical, keyUsage keyCertSign and "
		"cRLSign critical,\n  subject and authority key identifier. "
		"Without --path-len the path length is\n  not constrained "
		"(never an implicit 0). Default validity P10Y, P5Y with "
		"--parent.\n  The empty CRL of the new CA is issued at once "
		"(rule 7).");
	c.options = QList<OptionSpec> {
		opt("cn", OptionSpec::string, "<name>",
			QObject::tr("subject CN (UTF8String)")),
		opt("subject", OptionSpec::string, "<RFC 4514 DN>",
			QObject::tr("full subject, e.g. \"CN=BxC Root,O=BxC,"
			"DC=lab,DC=example\"; order kept, '+' for multi-valued "
			"RDNs")),
		opt("name", OptionSpec::string, "<name>", QObject::tr(
			"internal name of key and certificate (default: CN)")),
		opt("parent", OptionSpec::reference, "<ca>", QObject::tr(
			"issuing CA: creates an intermediate CA")),
		opt("path-len", OptionSpec::integer, "<n>", QObject::tr(
			"basicConstraints pathLenConstraint; only when given")),
	} + keyOptions("ec-p384", false) + validityOptions("P10Y") +
		crlOptions(QObject::tr("; stored as the CA's setting")) +
		caUrlOptions(QObject::tr("; stored for the CA, see ca-urls")) +
		outOptions(true);
	c.conflicts = QList<QPair<QString, QString> > {
		{ "cn", "subject" }, { "key", "use-key" },
		{ "key-unencrypted", "no-key-file" } } +
		validityConflicts();
	c.writes = true;
	c.auditAction = "certificate.issue";
	c.auditObject = "certificate";
	c.createsDatabase = true;
	c.handler = cmdInit;
	r.add(c);

	c = Command();
	c.name = "request-cert";
	c.summary = QObject::tr("create a key and a certificate signing "
				"request");
	c.description = QObject::tr(
		"  SANs from --dns, --ip, --uri and --email; a request with a "
		"URI only is allowed.\n  The CN is never taken from an IP "
		"address or URI. No keyUsage or extended key\n  usage in the "
		"request: they come from the template when signing.");
	c.options = QList<OptionSpec> {
		opt("cn", OptionSpec::string, "<name>",
			QObject::tr("subject CN (UTF8String)")),
		opt("subject", OptionSpec::string, "<RFC 4514 DN>",
			QObject::tr("full subject, see init")),
		opt("dns", OptionSpec::string, "<name>",
			QObject::tr("SAN dNSName"), true),
		opt("ip", OptionSpec::string, "<address>",
			QObject::tr("SAN iPAddress, IPv4 or IPv6"), true),
		opt("uri", OptionSpec::string, "<uri>", QObject::tr(
			"SAN uniformResourceIdentifier, e.g. the OPC UA "
			"ApplicationUri urn:..."), true),
		opt("email", OptionSpec::string, "<address>",
			QObject::tr("SAN rfc822Name"), true),
		opt("name", OptionSpec::string, "<name>", QObject::tr(
			"internal name of key and request (default: CN, else "
			"the first SAN)")),
		opt("hash", OptionSpec::string, "<digest>", QObject::tr(
			"signature digest of the request (default: the database "
			"default; none for Ed25519)")),
	} + keyOptions("ec-p256", true) + outOptions(true);
	c.conflicts = QList<QPair<QString, QString> > {
		{ "cn", "subject" }, { "key", "use-key" },
		{ "use-key", "key-file" }, { "key", "key-file" },
		{ "key-unencrypted", "no-key-file" } };
	c.writes = true;
	c.auditAction = "request.create";
	c.auditObject = "request";
	c.handler = cmdRequestCert;
	r.add(c);

	c = Command();
	c.name = "sign";
	c.usage = "<request>";
	c.summary = QObject::tr("issue a certificate for a request with a CA");
	c.description = QObject::tr(
		"  Subject and SAN from the request; keyUsage and extended key "
		"usage only from\n  --template. Without a template: CA:FALSE, "
		"keyUsage digitalSignature (and\n  keyEncipherment for RSA), "
		"no extended key usage. Default validity P1Y, or\n  the "
		"period of the template.\n"
		"  With --profile the profile of the CA decides extensions, "
		"validity and digest;\n  the options of the registration say "
		"what the request must match: a wrong,\n  missing or unused "
		"one is refused.");
	c.options = QList<OptionSpec> {
		opt("ca", OptionSpec::reference, "<ca>",
			QObject::tr("issuing CA certificate"), false, true),
		opt("template", OptionSpec::reference, "<template>",
			QObject::tr("template of the database or a predefined "
			"one (CA, TLS_server, TLS_client)")),
		opt("profile", OptionSpec::string, "<profile>", QObject::tr(
			"certificate profile assigned to the CA (see "
			"profile-list), instead of --template")),
		opt("application-uri", OptionSpec::string, "<uri>",
			QObject::tr("with --profile: the registered "
			"ApplicationUri; the request has it or none")),
		opt("organization", OptionSpec::string, "<name>", QObject::tr(
			"with --profile: the registered O, added if the "
			"request has none")),
		opt("user", OptionSpec::string, "<name>", QObject::tr(
			"with --profile: the registered user, the CN of the "
			"certificate")),
		opt("https-host", OptionSpec::string, "<name>", QObject::tr(
			"with --profile: the registered host; CN and a DNS "
			"name of the request must be it")),
		opt("name", OptionSpec::string, "<name>", QObject::tr(
			"internal name of the certificate (default: the "
			"request's)")),
	} + validityOptions("P1Y") + outOptions(false);
	c.conflicts = validityConflicts();
	/* the profile sets them; --validity is capped at its maximum */
	for (const char *other : { "template", "not-before", "not-after",
			"backdate", "hash" })
		c.conflicts << qMakePair(QString("profile"), QString(other));
	c.minArgs = c.maxArgs = 1;
	c.writes = true;
	c.auditAction = "certificate.issue";
	c.auditObject = "certificate";
	c.handler = cmdSign;
	r.add(c);

	c = Command();
	c.name = "renew";
	c.usage = "[<certificate>]";
	c.summary = QObject::tr("renew a certificate, with --rekey for a new "
				"key");
	c.description = QObject::tr(
		"  Subject, extensions and issuer of the predecessor, a new "
		"serial; the same\n  checks as sign. The certificate is "
		"chosen as by revoke: a reference, --serial\n  with --ca, or "
		"--fingerprint. Default validity: the period of the "
		"predecessor,\n  from now. A certificate revoked for "
		"keyCompromise,\n  cACompromise or aACompromise is not renewed with its key: "
		"--rekey.\n  The predecessor stays; revoke "
		"it with 'bxc-pki revoke'.");
	c.options = QList<OptionSpec> {
		opt("serial", OptionSpec::string, "<serial>", QObject::tr(
			"the serial number of the certificate, hex or "
			"dec:<digits> (needs --ca)")),
		opt("fingerprint", OptionSpec::string, "<sha256>",
			QObject::tr("the SHA-256 fingerprint of the "
			"certificate")),
		opt("ca", OptionSpec::reference, "<ca>", QObject::tr(
			"the issuing CA; the certificate must be one of its")),
		opt("rekey", OptionSpec::flag, QString(), QObject::tr(
			"a new key of the type --key (default: the type of "
			"the predecessor's key)")),
		opt("name", OptionSpec::string, "<name>", QObject::tr(
			"internal name of the new certificate (default: the "
			"predecessor's)")),
	} + keyOptions(QObject::tr("the predecessor's"), false) +
		validityOptions(QObject::tr("the predecessor's period")) +
		outOptions(true);
	for (OptionSpec &s : c.options)
		if (s.name == "use-key")
			s.help = QObject::tr("re-key with this key of the "
				"database instead of a new one");
	c.conflicts = QList<QPair<QString, QString> > {
		{ "rekey", "use-key" }, { "key", "use-key" },
		{ "key-unencrypted", "no-key-file" } } + validityConflicts();
	c.maxArgs = 1;
	c.writes = true;
	c.auditAction = "certificate.renew";
	c.auditObject = "certificate";
	c.handler = cmdRenew;
	r.add(c);

	registerLifecycleCommands(r);
	registerExportCommands(r);
	registerBootstrapCommand(r);
	registerMtcCommands(r);
	registerProfileCommands(r);

	c = Command();
	c.name = "token-library-accept";
	c.usage = "<absolute path>";
	c.summary = QObject::tr("allow a PKCS#11 library to be loaded on this "
				"computer");
	c.description = QObject::tr(
		"  A database names the PKCS#11 libraries of its tokens. XCA "
		"and bxc-pki load\n  only those that you accepted once on this "
		"computer, here or in the options of\n  XCA. Accept only a "
		"library you trust: it runs with your rights.");
	c.minArgs = c.maxArgs = 1;
	c.needsDatabase = false;
	c.handler = cmdTokenLibraryAccept;
	r.add(c);

	c = Command();
	c.name = "list";
	c.summary = QObject::tr("list the objects of the database");
	c.options = QList<OptionSpec> {
		opt("type", OptionSpec::string, "<type>",
			QObject::tr("only %1").arg(objectTypes.join(", "))),
		/* the inventory filters (BTD-162); they need --type */
		opt("expires-before", OptionSpec::string, "<RFC 3339>",
			QObject::tr("certificates whose notAfter is before the time")),
		opt("expires-after", OptionSpec::string, "<RFC 3339>",
			QObject::tr("certificates whose notAfter is at or after the "
				"time")),
		opt("next-update-before", OptionSpec::string, "<RFC 3339>",
			QObject::tr("CRLs whose nextUpdate is before the time")),
		opt("ca", OptionSpec::string, "<reference>",
			QObject::tr("certificates and CRLs issued by this CA, by "
				"any of its certificates with the same subject "
				"name and key (a renewed CA)")),
		opt("profile", OptionSpec::string, "<name>",
			QObject::tr("certificates issued under this profile")),
		opt("status", OptionSpec::string, "<status,...>",
			QObject::tr("certificates in any of valid, expired, revoked, "
				"not_yet_valid")),
		opt("key-type", OptionSpec::string, "<type,...>",
			QObject::tr("objects with any of these key types")),
		opt("key-bits-min", OptionSpec::string, "<bits>",
			QObject::tr("objects with a key of at least this size")),
		opt("subject", OptionSpec::string, "<RFC 4514 DN>",
			QObject::tr("certificates and requests with this subject")),
		opt("subject-contains", OptionSpec::string, "<text>",
			QObject::tr("subject contains the text (any case)")),
		opt("san", OptionSpec::string, "<value>",
			QObject::tr("certificates with this DNS name, IP address, "
				"email address or URI")),
		opt("used", OptionSpec::string, "<true|false>",
			QObject::tr("keys a certificate uses, or not")),
		opt("query", OptionSpec::string, "<name>",
			QObject::tr("run a saved query (query-save)")),
	};
	c.handler = cmdList;
	r.add(c);

	/* saved queries (BTD-162) */
	c = Command();
	c.name = "query-save";
	c.usage = "<name>";
	c.summary = QObject::tr("save the filter options of list under a name");
	c.options = QList<OptionSpec> {
		opt("type", OptionSpec::string, "<type>", QObject::tr(
			"the object type the query lists (key, certificate, "
			"request, crl)")),
	};
	for (const auto &p : filterOptions)
		for (const OptionSpec &o : r.find("list")->options)
			if (o.name == p.first)
				c.options << o;
	c.minArgs = c.maxArgs = 1;
	c.writes = true;
	c.auditAction = "query.save";
	c.auditObject = "query";
	c.handler = cmdQuerySave;
	r.add(c);

	c = Command();
	c.name = "query-delete";
	c.usage = "<name>";
	c.summary = QObject::tr("delete a saved query");
	c.minArgs = c.maxArgs = 1;
	c.writes = true;
	c.auditAction = "query.delete";
	c.auditObject = "query";
	c.handler = cmdQueryDelete;
	r.add(c);

	c = Command();
	c.name = "query-list";
	c.summary = QObject::tr("list the saved queries");
	c.handler = cmdQueryList;
	r.add(c);

	c = Command();
	c.name = "query-show";
	c.usage = "<name>";
	c.summary = QObject::tr("show a saved query as JSON");
	c.minArgs = c.maxArgs = 1;
	c.handler = cmdQueryShow;
	r.add(c);

	c = Command();
	c.name = "show";
	c.usage = "<reference>...";
	c.summary = QObject::tr("show objects as JSON documents (or text)");
	c.options = QList<OptionSpec> {
		opt("type", OptionSpec::string, "<type>", QObject::tr(
			"the reference names a %1").arg(objectTypes.join(", "))),
		opt("file", OptionSpec::string, "<file>", QObject::tr(
			"show the objects of a file instead (encrypted: "
			"--import-pass); nothing is stored")),
	};
	c.maxArgs = 100;
	/* --file reads no database */
	c.needsDatabase = false;
	c.handler = cmdShow;
	r.add(c);
}

} // namespace bxcpki
