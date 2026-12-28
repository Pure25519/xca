/* vi: set sw=4 ts=4:
 *
 * The documents of enrollment aliases and registrations (BTD-356), see
 * enrollment_rules.h
 */

#include "enrollment_rules.h"

#include <QCoreApplication>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

#include "document_reader.h"
#include "exception.h"
#include "func_base.h"
#include "name_form.h"
#include "profile.h"

static QString tr(const char *text)
{
	return QCoreApplication::translate("EnrollmentRules", text);
}

static DocumentReader reader()
{
	return DocumentReader("invalid_enrollment",
			tr("The enrollment has no valid '%1'"));
}

static QJsonObject parse(const QByteArray &document)
{
	QJsonParseError error;
	QJsonDocument doc = QJsonDocument::fromJson(document, &error);
	if (!doc.isObject())
		throw reader().invalid("document", error.errorString());
	return doc.object();
}

/* The names of the bootstrap file: a key type, a family of them or an OPC
 * UA CertificateType (OPC 10000-12 7.8.4) */
static QStringList keyTypesOf(const QString &name)
{
	static const QMap<QString, QStringList> types {
		{ "rsa", { "rsa" } },
		{ "RsaMinApplicationCertificateType", { "rsa" } },
		{ "RsaSha256ApplicationCertificateType", { "rsa" } },
		{ "ec-p256", { "ec-p256" } },
		{ "EccNistP256ApplicationCertificateType", { "ec-p256" } },
		{ "ec-p384", { "ec-p384" } },
		{ "EccNistP384ApplicationCertificateType", { "ec-p384" } },
		{ "brainpool", { "ec-brainpoolp256r1", "ec-brainpoolp384r1",
			"ec-brainpoolp512r1" } },
		{ "EccBrainpoolP256r1ApplicationCertificateType",
			{ "ec-brainpoolp256r1" } },
		{ "EccBrainpoolP384r1ApplicationCertificateType",
			{ "ec-brainpoolp384r1" } },
		{ "ed25519", { "ed25519" } },
		{ "EccCurve25519ApplicationCertificateType", { "ed25519" } },
		{ "EccCurve448ApplicationCertificateType", { "ed448" } },
	};
	return types.value(name);
}

AliasRules AliasRules::fromJson(const QString &protocol,
		const QByteArray &document)
{
	const DocumentReader r = reader();
	const QJsonObject doc = r.object(parse(document), QString(), { "ca", "profile",
		"auth", "repeat_window", "min_secret_length",
		"trusted_client_cas", "path_alias", "pbm" },
		{ "ca", "profile", "auth" });
	AliasRules a;

	if (doc["ca"].isObject()) {
		const QJsonObject map = doc["ca"].toObject();
		if (map.isEmpty())
			throw r.invalid("ca");
		for (auto it = map.begin(); it != map.end(); ++it) {
			QString where = DocumentReader::member("ca", it.key());
			QString issuer = r.string(it.value(), where);
			QStringList types = keyTypesOf(it.key());
			if (types.isEmpty())
				throw r.invalid(where, tr("it is no known key type"));
			for (const QString &t : types) {
				if (a.cas.value(t, issuer) != issuer)
					throw r.invalid(where,
						tr("another entry names another CA for %1")
						.arg(t));
				a.cas[t] = issuer;
			}
		}
	} else {
		a.cas[QString()] = r.string(doc["ca"], "ca");
	}
	a.profile = r.string(doc["profile"], "profile");

	const QStringList known = protocol == "cmp" ? QStringList{ "pbm" } :
				QStringList{ "basic", "tls-client-cert" };
	QJsonArray auth = doc["auth"].isArray() ? doc["auth"].toArray() :
				QJsonArray{ doc["auth"] };
	r.words(auth, "auth", known);
	a.secretLogin = auth.contains(known.first());

	a.repeatWindow = IsoDuration::parse(doc.contains("repeat_window") ?
		r.string(doc["repeat_window"], "repeat_window") :
		QString("PT10M"));
	if (!a.repeatWindow.isValid())
		throw r.invalid("repeat_window");
	return a;
}

QStringList AliasRules::issuers() const
{
	return cas.values();
}

QString AliasRules::issuerFor(const QString &keyType) const
{
	return cas.value(QString(), cas.value(
			keyType.startsWith("rsa") ? "rsa" : keyType));
}

static QString valueText(const ASN1_STRING *s)
{
	return QString::fromUtf8((const char *)ASN1_STRING_get0_data(s),
				ASN1_STRING_get_length(s));
}

void EnrollmentNames::add(const GENERAL_NAMES *san, const X509_NAME *subject)
{
	for (int i = 0; i < sk_GENERAL_NAME_num(san); i++) {
		const GENERAL_NAME *gn = sk_GENERAL_NAME_value(san, i);
		if (gn->type == GEN_URI)
			uris << valueText(gn->d.uniformResourceIdentifier);
		else if (gn->type == GEN_DNS)
			hosts << valueText(gn->d.dNSName);
	}
	for (int i = 0; i < X509_NAME_entry_count(subject); i++) {
		const X509_NAME_ENTRY *e = X509_NAME_get_entry(subject, i);
		int nid = OBJ_obj2nid(X509_NAME_ENTRY_get_object(e));
		QString value = NameForm::dnText(X509_NAME_ENTRY_get_data(e));
		if (nid == NID_commonName)
			commonNames << value;
		else if (nid == NID_organizationName)
			organizations << value;
	}
}

EnrollmentNames EnrollmentNames::of(X509_REQ *request)
{
	EnrollmentNames n;
	int found = 0;
	STACK_OF(X509_EXTENSION) *exts = X509_REQ_get_extensions(request);
	GENERAL_NAMES *san = (GENERAL_NAMES *)X509V3_get_d2i(exts,
			NID_subject_alt_name, &found, nullptr);
	sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
	ign_openssl_error();
	/* -1: none, -2: more than one */
	if (!san && found != -1)
		throw serviceError(found == -2 ? "csr_duplicate_extension" :
				"csr_san_invalid",
			tr("The subject alternative name of the request cannot be read"));
	n.add(san, X509_REQ_get_subject_name(request));
	GENERAL_NAMES_free(san);
	return n;
}

EnrollmentNames EnrollmentNames::of(const X509 *cert)
{
	EnrollmentNames n;
	GENERAL_NAMES *san = (GENERAL_NAMES *)X509_get_ext_d2i(cert,
			NID_subject_alt_name, nullptr, nullptr);
	ign_openssl_error();
	n.add(san, X509_get_subject_name(cert));
	GENERAL_NAMES_free(san);
	return n;
}

RegistrationRules RegistrationRules::fromJson(const QByteArray &document)
{
	const DocumentReader r = reader();
	const QJsonObject doc = r.object(parse(document), QString(),
		{ "application_uri", "organization", "user", "https_host",
		  "profile", "allowed_names", "reusable" }, {}, 0);
	RegistrationRules reg;

	QJsonValue uri = doc["application_uri"];
	if (uri.isObject()) {
		const QString where = "application_uri";
		const QJsonObject o = r.object(uri, where, { "pattern" },
				{ "pattern" });
		reg.uriPattern = NamePattern::ofUri(r.string(o["pattern"],
				DocumentReader::member(where, "pattern")));
		if (!reg.uriPattern.ok())
			throw r.invalid(where, reg.uriPattern.why);
	} else if (doc.contains("application_uri")) {
		reg.applicationUri = r.string(uri, "application_uri");
		NameForm f = NameForm::ofUri(reg.applicationUri);
		if (!f.ok())
			throw r.invalid("application_uri", f.why);
	}
	auto text = [&](const char *member, NameForm (*form)(const QString &)) {
		if (!doc.contains(member))
			return QString();
		QString value = r.string(doc[member], member);
		NameForm f = form(value);
		if (!f.ok())
			throw r.invalid(member, f.why);
		return value;
	};
	reg.organization = text("organization", NameForm::ofDn);
	reg.user = text("user", NameForm::ofDn);
	reg.httpsHost = text("https_host", [](const QString &host) {
			return NameForm::ofHost(host); });
	if (doc.contains("profile"))
		reg.profile = r.string(doc["profile"], "profile");
	r.boolean(doc, QString(), "reusable");
	reg.reusable = doc["reusable"].toBool(true);

	reg.cover.listed = doc.contains("allowed_names");
	if (!reg.cover.listed)
		return reg;
	int n = 0;
	for (const QJsonValue &v : r.array(doc["allowed_names"],
					"allowed_names", 0)) {
		QString where = QString("allowed_names[%1]").arg(n++);
		QString name = r.string(v, where);
		/* an IPv6 address has colons, a URI always has one, a host
		 * name and a mailbox never */
		NamePattern p = NamePattern::ofIp(name);
		QList<NamePattern> *list = &reg.cover.addresses;
		if (!p.ok() && name.contains(':')) {
			p = NamePattern::ofUri(name);
			list = &reg.cover.uris;
		} else if (!p.ok() && name.contains('@')) {
			p = NamePattern::ofEmail(name);
			list = &reg.cover.mailboxes;
		} else if (!p.ok()) {
			p = NamePattern::ofHost(name);
			list = &reg.cover.hosts;
		}
		if (!p.ok())
			throw r.invalid(where, p.why);
		if (p.any() && !reg.broad.contains(name))
			reg.broad << name;
		*list << p;
	}
	return reg;
}

/* In the normal form of the name policies; a value without one is never
 * equal */
static bool allAre(const QStringList &values, const QString &registered)
{
	NameForm want = NameForm::ofDn(registered);
	for (const QString &value : values) {
		NameForm got = NameForm::ofDn(value);
		if (!got.ok() || !want.ok() || got.text != want.text)
			return false;
	}
	return true;
}

static bool hasHost(const QStringList &hosts, const QString &registered)
{
	NameForm want = NameForm::ofHost(registered);
	for (const QString &host : hosts) {
		NameForm got = NameForm::ofHost(host);
		if (got.ok() && want.ok() && got.text == want.text)
			return true;
	}
	return false;
}

QString RegistrationRules::mismatch(const EnrollmentNames &names,
		const Profile &p, bool onlyRow) const
{
	bool needsUri = p.uriFromRegistration();
	if (!needsUri && !names.uris.isEmpty())
		return "csr_uri_not_allowed";
	for (const QString &uri : names.uris) {
		if (uriPattern.ok() ? !uriPattern.matches(uri) :
		    !applicationUri.isEmpty() && uri != applicationUri)
			return "csr_uri_mismatch";
	}
	if (needsUri && names.uris.isEmpty() &&
	    (applicationUri.isEmpty() || !onlyRow))
		return "registration_no_match";
	/* a profile may make the dNSName from the CN */
	if (!httpsHost.isEmpty() && !hasHost(names.hosts, httpsHost) &&
	    !(names.hosts.isEmpty() && p.dnsFromCn() &&
	      hasHost(names.commonNames, httpsHost)))
		return "csr_host_mismatch";
	/* a request without a CN or an O claims nobody else's: the profile
	 * fills it in or refuses the request */
	if (!user.isEmpty() && !allAre(names.commonNames, user))
		return "csr_cn_mismatch";
	if (!organization.isEmpty() && !allAre(names.organizations, organization))
		return "csr_o_mismatch";
	return QString();
}

/* Whether two URI rules of registrations can name the same URI */
static bool sameUri(const RegistrationRules &a, const RegistrationRules &b)
{
	if (a.uriPattern.ok() && b.uriPattern.ok())
		return a.uriPattern.meets(b.uriPattern);
	if (a.uriPattern.ok())
		return b.applicationUri.isEmpty() ||
			a.uriPattern.matches(b.applicationUri);
	if (b.uriPattern.ok())
		return sameUri(b, a);
	return a.applicationUri.isEmpty() || b.applicationUri.isEmpty() ||
		a.applicationUri == b.applicationUri;
}

bool RegistrationRules::overlaps(const Profile &p,
		const RegistrationRules &other, const Profile &q) const
{
	bool needsUri = p.uriFromRegistration();
	if (needsUri != q.uriFromRegistration() ||
	    (needsUri && !sameUri(*this, other)))
		return false;
	/* a value only one of them has is no difference */
	auto agree = [](const QString &a, const QString &b) {
		return a.isEmpty() || b.isEmpty() || allAre({ a }, b);
	};
	return agree(user, other.user) &&
		agree(organization, other.organization) &&
		(httpsHost.isEmpty() || other.httpsHost.isEmpty() ||
		 hasHost({ httpsHost }, other.httpsHost));
}
