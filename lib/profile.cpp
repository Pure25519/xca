/* vi: set sw=4 ts=4:
 *
 * Certificate profiles of bxc-pki (BTD-54), see profile.h.
 */

#include "profile.h"

#include <QCoreApplication>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>

#include <openssl/x509v3.h>

#include "dn_text.h"
#include "exception.h"
#include "issuance_checks.h"
#include "key_types.h"
#include "name_form.h"
#include "pki_key.h"
#include "pki_x509.h"
#include "pki_x509req.h"
#include "template.h"

static QString tr(const char *text)
{
	return QCoreApplication::translate("Profile", text);
}

static serviceError invalid(const QString &field)
{
	return serviceError("invalid_profile",
		tr("The profile has no valid '%1'").arg(field));
}

/* The key usage bits a profile may name: every bit for the family generic
 * (schema v1.1), the end-entity bits of the key family for opcua and tls
 * (never keyEncipherment on EC keys, PLAN.md 8.4 rule 3). Keys that only
 * sign (EdDSA, ML-DSA, SLH-DSA) never get an encryption or key agreement
 * bit (BTD-237). */
static bool kuBitsAllowed(const QJsonObject &ku, bool generic)
{
	static const QStringList signing { "digitalSignature", "nonRepudiation" };
	static const QMap<QString, QStringList> ot {
		{ "rsa", { "digitalSignature", "nonRepudiation",
			   "keyEncipherment", "dataEncipherment" } },
		{ "ec", { "digitalSignature", "nonRepudiation", "keyAgreement" } },
	};
	static const QStringList all { "digitalSignature", "nonRepudiation",
		"keyEncipherment", "dataEncipherment", "keyAgreement",
		"keyCertSign", "cRLSign", "encipherOnly", "decipherOnly" };
	static const QStringList signingCa = signing +
		QStringList{ "keyCertSign", "cRLSign" };
	for (auto f = ku.begin(); f != ku.end(); ++f) {
		if (!keyFamilies().contains(f.key()))
			return false;
		bool sigOnly = signatureOnlyFamily(f.key());
		const QStringList &allowed = generic ?
			(sigOnly ? signingCa : all) :
			(sigOnly ? signing : ot[f.key()]);
		const QJsonArray bits = f.value().toObject()["bits"].toArray();
		if (bits.isEmpty())
			return false;
		for (const QJsonValue &b : bits) {
			if (!allowed.contains(b.toString()))
				return false;
		}
	}
	return true;
}

/* A duration of the profile's validity section */
static IsoDuration duration(const QJsonObject &validity, const char *member,
		const QString &def = QString())
{
	IsoDuration d = IsoDuration::parse(validity[member].toString(def));
	if (!d.isValid())
		throw invalid("validity");
	return d;
}

/* The keys of profile.schema.json v1/v1.1 */
static const QStringList &profileKeys()
{
	static const QStringList keys {
		"schema", "id", "description", "family", "opc_certificate_type",
		"key_source", "base_profile", "key_types", "ku_by_key_type",
		"eku", "eku_default", "csr_eku", "csr_basic_constraints",
		"csr_aki_ski", "basic_constraints", "san", "subject", "aki",
		"signature", "validity", "csr_sha1", "keycertsign_request",
		"crl_size_budget", "warnings",
	};
	return keys;
}

Profile Profile::fromJson(const QJsonObject &doc)
{
	/* every key known, the constants as the schema has them (BTD-167) */
	for (auto k = doc.begin(); k != doc.end(); ++k) {
		if (!profileKeys().contains(k.key()))
			throw serviceError("invalid_profile",
				tr("The profile has the unknown key '%1'").arg(k.key()));
	}
	for (const char *ignored : { "csr_basic_constraints", "csr_aki_ski" }) {
		if (doc[ignored].toString() != "ignore")
			throw invalid(ignored);
	}
	/* "allowed": a CSR EKU within eku.purposes, else eku_default */
	if (doc["csr_eku"].toString() != "ignore" &&
	    (doc["csr_eku"].toString() != "allowed" || !doc.contains("eku_default")))
		throw invalid("csr_eku");
	if (doc.contains("crl_size_budget") &&
	    (!doc["crl_size_budget"].isDouble() ||
	     doc["crl_size_budget"].toInt() < 512))
		throw invalid("crl_size_budget");
	Profile p;
	p.doc = doc;
	QString schema = doc["schema"].toString();
	if (schema != "urn:bxc-pki:schema:profile:v1" &&
	    schema != "urn:bxc-pki:schema:profile:v1.1")
		throw invalid("schema");
	p.id = doc["id"].toString();
	if (p.id.isEmpty())
		throw invalid("id");
	p.family = doc["family"].toString();
	if (p.family != "opcua" && p.family != "tls" && p.family != "generic")
		throw invalid("family");
	/* the family generic is new in schema v1.1 (BTD-167) */
	bool generic = p.family == "generic";
	if (generic && schema != "urn:bxc-pki:schema:profile:v1.1")
		throw invalid("schema");
	p.keySource = doc["key_source"].toString();
	if (p.keySource != "csr" && p.keySource != "server")
		throw invalid("key_source");
	if (!doc["key_types"].isArray() || doc["key_types"].toArray().isEmpty())
		throw invalid("key_types");
	/* the names of the bootstrap vocabulary only (BTD-237) */
	const QJsonArray types = doc["key_types"].toArray();
	for (int i = 0; i < types.size(); i++) {
		if (!keyTypeNames().contains(types[i].toString()))
			throw serviceError("invalid_profile",
				tr("The profile has the unknown key type %1 at "
				"/key_types/%2").arg(QString::fromUtf8(
				QJsonDocument(QJsonArray{ types[i] }).toJson(
				QJsonDocument::Compact)).mid(1).chopped(1))
				.arg(i));
	}
	for (const char *object : { "ku_by_key_type", "basic_constraints",
			"san", "subject", "aki", "signature", "validity" }) {
		if (!doc[object].isObject())
			throw invalid(object);
	}
	/* a generic profile without EKU issues none (CA profiles) */
	if (!generic || doc.contains("eku")) {
		if (!doc["eku"].isObject())
			throw invalid("eku");
		if (doc["eku"].toObject()["purposes"].toArray().isEmpty())
			throw invalid("eku.purposes");
	}
	if (!kuBitsAllowed(doc["ku_by_key_type"].toObject(), generic))
		throw invalid("ku_by_key_type");
	/* every key family of key_types has its key usage */
	for (const QJsonValue &t : types) {
		QString f = keyTypeFamily(t.toString());
		if (!doc["ku_by_key_type"].toObject().contains(f))
			throw serviceError("invalid_profile",
				tr("The profile allows %1 keys, but ku_by_key_type "
				"has no entry '%2'").arg(t.toString(), f));
	}
	/* opcua and tls: end entity, critical; generic: pathLen only for a CA */
	QJsonObject bc = doc["basic_constraints"].toObject();
	if (!bc["ca"].isBool() || !bc["critical"].isBool() ||
	    (!generic && (bc["ca"].toBool() || !bc["critical"].toBool() ||
			  bc.contains("path_len"))) ||
	    (bc.contains("path_len") && (!bc["ca"].toBool() ||
			!bc["path_len"].isDouble() ||
			bc["path_len"].toInt(-1) < 0)))
		throw invalid("basic_constraints");
	/* the CN as dNSName and e-mail addresses only in generic profiles */
	QJsonObject san = doc["san"].toObject();
	if (!generic && (san["dns_from_cn"].toBool() || san.contains("email")))
		throw invalid("san");
	/* Nexus-style default only outside OPC UA (PLAN.md 14.2 rule 5) */
	if (doc.contains("eku_default") && p.family != "tls")
		throw invalid("eku_default");
	if (doc["csr_sha1"].toString() != "accept-with-warning" &&
	    doc["csr_sha1"].toString() != "reject")
		throw invalid("csr_sha1");
	if (doc["keycertsign_request"].toString() != "reject" &&
	    doc["keycertsign_request"].toString() != "override")
		throw invalid("keycertsign_request");
	if (!san["keep_csr_order"].toBool())
		throw invalid("keep_csr_order");
	/* the durations parse, the default is not above the maximum */
	QDateTime now = QDateTime::currentDateTimeUtc();
	QJsonObject validity = doc["validity"].toObject();
	QDateTime start = duration(validity, "backdate", "PT0S").subtractFrom(now);
	QDateTime byDefault = duration(validity, "default").addTo(now);
	QDateTime max = duration(validity, "max").addTo(now);
	if (!start.isValid() || !byDefault.isValid() || !max.isValid() ||
	    byDefault <= now || byDefault > max)
		throw invalid("validity");
	return p;
}

static serviceError notMigratable(const TemplateSpec &t, const QString &field)
{
	return serviceError("template_not_migratable",
		tr("The template '%1' cannot become a profile: a profile has no %2")
		.arg(t.name, field));
}

QStringList Profile::droppedFromTemplate(const TemplateSpec &t)
{
	const ExtensionSpec &e = t.extensions;
	QStringList dropped;
	const QList<std::pair<const char *, bool>> netscape {
		{ "nsCertType", !e.nsCertType.isEmpty() },
		{ "nsComment", !e.nsComment.isEmpty() },
		{ "nsBaseUrl", !e.nsBaseUrl.isEmpty() },
		{ "nsRevocationUrl", !e.nsRevocationUrl.isEmpty() },
		{ "nsCARevocationUrl", !e.nsCARevocationUrl.isEmpty() },
		{ "nsRenewalUrl", !e.nsRenewalUrl.isEmpty() },
		{ "nsCaPolicyUrl", !e.nsCaPolicyUrl.isEmpty() },
		{ "nsSslServerName", !e.nsSslServerName.isEmpty() },
	};
	for (const auto &n : netscape) {
		if (n.second)
			dropped << n.first;
	}
	return dropped;
}

/* The migration rule of XCA templates (BTD-167), see profile.h */
QJsonObject Profile::fromTemplate(const TemplateSpec &t, const QString &id)
{
	const ExtensionSpec &e = t.extensions;
	/* fixed values a profile cannot hold: refused, never dropped */
	if (t.subject.entryCount() > 0)
		throw notMigratable(t, "subject");
	const QList<std::pair<QString, bool>> fixed {
		{ "subjectAltName", !e.subjectAltName.isEmpty() &&
			e.subjectAltName.simplified() != "DNS:copycn" },
		{ "nameConstraints", !e.nameConstraints.isEmpty() },
		{ "issuerAltName", !e.issuerAltName.isEmpty() },
		{ "crlDistPoints", !e.crlDistPoints.isEmpty() },
		{ "authInfoAccess", !e.authInfoAccess.isEmpty() },
		{ "ocspMustStaple", e.ocspMustStaple },
		{ "advanced", !e.advanced.trimmed().isEmpty() },
		{ "basicConstraints", e.basicCA == ExtensionSpec::bc_absent },
		{ "keyUsage", e.keyUsage.isEmpty() },
		{ "subjectKeyIdentifier", !e.subjectKeyId },
		{ "authorityKeyIdentifier", !e.authorityKeyId },
		{ "ekuDefault", !e.ekuDefault.isEmpty() || !e.ekuAllowed.isEmpty() },
		{ "midnight", t.midnight },
		/* merge modes: a profile takes the CSR's SAN by its own rules */
		{ "reqSan", e.sanMerge != ExtensionSpec::merge_legacy },
		{ "reqKu", e.kuMerge != ExtensionSpec::merge_legacy },
		{ "reqEku", e.ekuMerge != ExtensionSpec::merge_legacy },
		{ "pathLen", e.basicCA == ExtensionSpec::bc_ca &&
			!e.pathLen.isEmpty() &&
			!QRegularExpression(QRegularExpression::anchoredPattern(
				"[0-9]+")).match(e.pathLen).hasMatch() },
		{ "noWellDefinedExpDate", t.noWellDefinedExpDate },
	};
	for (const auto &f : fixed) {
		if (f.second)
			throw notMigratable(t, f.first);
	}

	QString name = id;
	if (name.isEmpty()) {
		name = "xca-" + t.name.toLower();
		name.replace(QRegularExpression("[^a-z0-9]+"), "-");
		name.remove(QRegularExpression("-+$"));
		name = name.left(63);
	}
	QJsonArray bits;
	for (const QString &b : e.keyUsage)
		bits << b;
	QJsonObject ku { { "bits", bits }, { "critical", e.keyUsageCritical } };
	QJsonObject bc { { "ca", e.basicCA == ExtensionSpec::bc_ca },
			 { "critical", e.basicCritical } };
	if (e.basicCA == ExtensionSpec::bc_ca && !e.pathLen.isEmpty())
		bc["path_len"] = e.pathLen.toInt();
	static const char *units[] = { "D", "M", "Y" };
	QString period = QString("P%1%2").arg(t.validity).arg(units[t.unit]);
	QJsonObject count { { "min", 0 }, { "max", 16 } };

	QJsonObject doc {
		{ "schema", "urn:bxc-pki:schema:profile:v1.1" },
		{ "id", name },
		{ "description", tr("Migrated from the XCA template '%1'%2")
			.arg(t.name, t.comment.isEmpty() ? QString() :
				": " + t.comment) },
		{ "family", "generic" },
		{ "key_source", "csr" },
		{ "key_types", QJsonArray{ "rsa-2048", "rsa-3072", "rsa-4096",
					"ec-p256", "ec-p384" } },
		{ "ku_by_key_type", QJsonObject{ { "rsa", ku }, { "ec", ku } } },
		{ "csr_eku", "ignore" },
		{ "csr_basic_constraints", "ignore" },
		{ "csr_aki_ski", "ignore" },
		{ "basic_constraints", bc },
		{ "san", QJsonObject{
			{ "uri", QJsonObject{ { "count", 0 } } },
			{ "dns", count }, { "ip", count }, { "email", count },
			{ "dns_or_ip_min", 0 }, { "keep_csr_order", true },
			{ "dns_from_cn", !e.subjectAltName.isEmpty() },
			{ "critical", false } } },
		{ "subject", QJsonObject{ { "copy", "byte-faithful" },
			{ "required_attributes", QJsonArray() },
			{ "add_missing_o", false }, { "cn_source", "csr" } } },
		{ "aki", QJsonObject{ { "form", e.authorityKeyIdIssuer ?
				"key-id-issuer-serial" : "key-id" } } },
		{ "signature", QJsonObject{
			{ "rsa", QJsonObject{ { "padding", "pkcs1v15" },
				{ "hashes", QJsonArray{ "sha256" } } } },
			{ "ec", QJsonObject{ { "hash_by_curve", QJsonObject{
				{ "ec-p256", "sha256" },
				{ "ec-p384", "sha384" } } } } } } },
		{ "validity", QJsonObject{ { "default", period },
			{ "max", period }, { "backdate", "PT0S" } } },
		{ "csr_sha1", "accept-with-warning" },
		{ "keycertsign_request", "override" },
		{ "warnings", QJsonArray() },
	};
	if (!e.extKeyUsage.isEmpty()) {
		QJsonArray purposes;
		for (const QString &p : e.extKeyUsage)
			purposes << p;
		doc["eku"] = QJsonObject{ { "purposes", purposes },
				{ "critical", e.extKeyUsageCritical } };
	}
	return doc;
}

Profile Profile::fromFile(const QString &path)
{
	QFile f(path);
	if (!f.open(QIODevice::ReadOnly))
		throw serviceError("invalid_profile",
			tr("The profile file '%1' cannot be read").arg(path));
	QJsonParseError err;
	QJsonDocument d = QJsonDocument::fromJson(f.readAll(), &err);
	if (err.error != QJsonParseError::NoError || !d.isObject())
		throw serviceError("invalid_profile",
			tr("The profile file '%1' is no JSON object: %2")
			.arg(path, err.errorString()));
	return fromJson(d.object());
}

QString Profile::keyType(const EVP_PKEY *pkey)
{
	if (!pkey)
		return QString();
	/* a name of the vocabulary; else the best name for a message */
	QString name = keyTypeOf(pkey);
	if (!name.isEmpty())
		return name;
	if (EVP_PKEY_is_a(pkey, "RSA"))
		return QString("rsa-%1").arg(EVP_PKEY_get_bits(pkey));
	if (EVP_PKEY_is_a(pkey, "EC")) {
		char group[80];
		size_t len = 0;
		if (!EVP_PKEY_get_group_name(pkey, group, sizeof group, &len))
			return "ec";
		static const QMap<QString, QString> curves {
			{ "prime256v1", "ec-p256" }, { "P-256", "ec-p256" },
			{ "secp384r1", "ec-p384" }, { "P-384", "ec-p384" },
			{ "secp521r1", "ec-p521" }, { "P-521", "ec-p521" },
		};
		return curves.value(QString::fromLatin1(group, len), "ec");
	}
	const char *typeName = EVP_PKEY_get0_type_name(pkey);
	return typeName ? QString(typeName).toLower() : QString();
}

static QStringList strings(const QJsonValue &v)
{
	QStringList list;
	for (const QJsonValue &s : v.toArray())
		list << s.toString();
	return list;
}

QList<QPair<QString, QString> > Profile::caMismatches(const QString &keyType,
		int pathLen, const QDateTime &notBefore,
		const QDateTime &notAfter) const
{
	QList<QPair<QString, QString> > m;
	QJsonObject bc = doc["basic_constraints"].toObject();
	if (!bc["ca"].toBool())
		m << qMakePair(QString("basic_constraints.ca"),
			tr("the profile '%1' issues no CA certificates "
			"(basic_constraints.ca false)").arg(id));
	else if (bc.contains("path_len") && bc["path_len"].toInt() != pathLen)
		m << qMakePair(QString("basic_constraints.path_len"),
			tr("the profile '%1' fixes path_len %2, the CA has %3")
			.arg(id).arg(bc["path_len"].toInt())
			.arg(pathLen < 0 ? tr("none") : QString::number(pathLen)));
	if (!strings(doc["key_types"]).contains(keyType))
		m << qMakePair(QString("key_types"),
			tr("the profile '%1' does not allow %2 keys")
			.arg(id, keyType));
	QJsonObject validity = doc["validity"].toObject();
	QString max = validity["max"].toString();
	if (notAfter > duration(validity, "max").addTo(notBefore))
		m << qMakePair(QString("validity.max"),
			tr("the CA is valid until %1, longer than validity.max "
			"%2 of the profile '%3' allows")
			.arg(notAfter.toString(Qt::ISODate), max, id));
	return m;
}

/* The first value of attribute nid in name, or a null string */
static QString entry(const x509name &name, int nid)
{
	int i = X509_NAME_get_index_by_NID(name.get0(), nid, -1);
	return i < 0 ? QString() : name.getEntry(i);
}

QStringList Profile::unusedValues(const Registration &reg) const
{
	QJsonObject subj = doc["subject"].toObject();
	QString cnSource = subj["cn_source"].toString();
	QStringList unused;
	if (!reg.applicationUri.isEmpty() &&
	    doc["san"].toObject()["uri"].toObject()["count"].toInt() != 1)
		unused << "application_uri";
	if (!reg.organization.isEmpty() && !subj["add_missing_o"].toBool())
		unused << "organization";
	if (!reg.userName.isEmpty() && cnSource != "user")
		unused << "user";
	if (!reg.httpsHost.isEmpty() && cnSource != "https-host")
		unused << "https_host";
	return unused;
}

/* A registered value that goes into the subject has a normal form, as a
 * name policy wants it: no invisible character, no NUL that would cut it */
static void checkRegistered(const QString &value, const char *field,
			const QString &label)
{
	NameForm f = NameForm::ofDn(value);
	if (!f.ok())
		throw serviceError("profile_registration_invalid",
			tr("%1 '%2' cannot be used: %3")
			.arg(label, value, f.why)).with("field", field);
}

IssuanceSpec Profile::apply(pki_x509req *request, pki_key *key,
			const Registration &reg, pki_x509 *signer) const
{
	IssuanceSpec spec;
	ExtensionSpec &e = spec.extensions;
	CsrPolicy &policy = spec.csrPolicy;

	/* the key and where it comes from */
	EVP_PKEY *pkey = nullptr;
	if (keySource == "csr") {
		if (!request || key)
			throw serviceError("profile_key_source",
				tr("The profile '%1' signs a certificate signing request").arg(id));
		pkey = X509_REQ_get0_pubkey(request->getReq());
		spec.request = request;
		spec.name = reg.name.isEmpty() ? request->getIntName() :
						reg.name;
	} else {
		if (!key || request)
			throw serviceError("profile_key_source",
				tr("The profile '%1' signs a key generated by bxc-pki").arg(id));
		pkey = key->getPubKey();
		spec.key = key;
		spec.name = reg.name;
	}
	QString type = keyType(pkey);
	if (!strings(doc["key_types"]).contains(type))
		throw serviceError("profile_key_type",
			tr("The profile '%1' does not allow a %2 key").arg(id, type));
	QString keyFamily = keyTypeFamily(type);
	/* OPC UA: a CertificateType for the key (OPC 10000-12 7.8.4) */
	if (family == "opcua" && !doc["opc_certificate_type"].toObject()
			.contains(keyFamily == "rsa" ? QString("rsa") : type))
		throw serviceError("profile_key_type",
			tr("The profile '%1' has no OPC UA CertificateType for a %2 key")
			.arg(id, type));

	/* subject: the device's own, byte for byte, or normalized */
	QJsonObject subj = doc["subject"].toObject();
	x509name subject = request ? request->getSubject() : reg.subject;
	QString cnSource = subj["cn_source"].toString("csr");
	QString cn = cnSource == "user" ? reg.userName :
			cnSource == "https-host" ? reg.httpsHost : QString();
	/* never the CN of the CSR in its place: nobody checked that one */
	if (cnSource != "csr" && cn.isEmpty())
		throw serviceError("profile_registration_missing",
			cnSource == "user" ?
			tr("The profile '%1' needs the registered user").arg(id) :
			tr("The profile '%1' needs the registered HTTPS host").arg(id))
			.with("field", cnSource == "user" ? "user" : "https_host");
	bool addO = subj["add_missing_o"].toBool();
	QStringList required = strings(subj["required_attributes"]);
	/* nor the O of the CSR, for the same reason */
	if (addO && required.contains("O") && reg.organization.isEmpty())
		throw serviceError("profile_registration_missing",
			tr("The profile '%1' needs the registered organization").arg(id))
			.with("field", "organization");
	if (cnSource == "user")
		checkRegistered(cn, "user", tr("The registered user"));
	if (addO)
		checkRegistered(reg.organization, "organization",
				tr("The registered organization"));
	if (cnSource == "https-host")
		policy.registeredHost = dntext::checkDns(cn,
					tr("The registered HTTPS host"));
	if (subj["copy"].toString() == "normalized") {
		x509name n;
		QString o = entry(subject, NID_organizationName);
		if (!cn.isEmpty())
			n.addEntryByNid(NID_commonName, cn);
		else if (!entry(subject, NID_commonName).isEmpty())
			n.addEntryByNid(NID_commonName,
					entry(subject, NID_commonName));
		if (!o.isEmpty())
			n.addEntryByNid(NID_organizationName, o);
		subject = n;
	} else {
		policy.registeredCn = cn;
	}
	if (addO)
		policy.missingO = reg.organization;
	static const QMap<QString, int> attributes {
		{ "CN", NID_commonName }, { "O", NID_organizationName },
		{ "OU", NID_organizationalUnitName }, { "DC", NID_domainComponent },
		{ "C", NID_countryName }, { "L", NID_localityName },
		{ "ST", NID_stateOrProvinceName },
	};
	for (const QString &a : required) {
		bool added = a == "O" && !policy.missingO.isEmpty();
		if (entry(subject, attributes.value(a)).isEmpty() && !added)
			throw serviceError("csr_subject_missing_attribute",
				tr("The profile '%1' needs the subject attribute %2")
				.arg(id, a));
	}
	for (const QJsonValue &f : subj["forbidden_characters"].toArray())
		policy.forbiddenCharacters += f.toObject()["characters"].toString();
	spec.subject = subject;

	/* the extensions the profile fixes */
	QJsonObject bc = doc["basic_constraints"].toObject();
	e.basicCA = bc["ca"].toBool() ? ExtensionSpec::bc_ca :
					ExtensionSpec::bc_not_ca;
	e.basicCritical = bc["critical"].toBool();
	if (bc.contains("path_len"))
		e.pathLen = QString::number(bc["path_len"].toInt());
	QJsonObject ku = doc["ku_by_key_type"].toObject()[keyFamily].toObject();
	if (ku.isEmpty())
		throw serviceError("profile_key_type",
			tr("The profile '%1' has no key usage for %2 keys").arg(id, keyFamily));
	e.keyUsage = strings(ku["bits"]);
	/* the table of every issuance (BTD-195) */
	IssuanceChecks::keyUsageFits(pkey, e.keyUsage + strings(ku["optional_bits"]),
			tr("profile '%1'").arg(id));
	if (request && ku.contains("optional_bits")) {
		/* only the bits the device asked for */
		STACK_OF(X509_EXTENSION) *exts =
			X509_REQ_get_extensions(request->getReq());
		ASN1_BIT_STRING *asked = (ASN1_BIT_STRING *)X509V3_get_d2i(
				exts, NID_key_usage, nullptr, nullptr);
		sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
		static const QMap<QString, int> bits {
			{ "keyAgreement", 4 }, { "nonRepudiation", 1 },
		};
		for (const QString &b : strings(ku["optional_bits"])) {
			if (asked && ASN1_BIT_STRING_get_bit(asked, bits.value(b, 9)))
				e.keyUsage << b;
		}
		ASN1_BIT_STRING_free(asked);
	}
	e.keyUsageCritical = ku["critical"].toBool();
	e.extKeyUsage = strings(doc["eku"].toObject()["purposes"]);  // none: no EKU
	e.extKeyUsageCritical = doc["eku"].toObject()["critical"].toBool();
	if (doc.contains("eku_default")) {
		e.ekuDefault = strings(doc["eku_default"]);
		e.ekuMerge = ExtensionSpec::merge_request;
		e.ekuAllowed = e.extKeyUsage;
		e.extKeyUsage = e.ekuDefault;
	}
	e.subjectKeyId = true;
	e.authorityKeyId = true;
	e.authorityKeyIdIssuer =
		doc["aki"].toObject()["form"].toString() == "key-id-issuer-serial";

	/* SAN: the CSR's (BTD-65) or, without a CSR, the registration's */
	QJsonObject san = doc["san"].toObject();
	policy.profile = true;
	if (san["uri"].toObject()["count"].toInt() == 1) {
		policy.registeredUri = reg.applicationUri;
		if (reg.applicationUri.isEmpty())
			throw serviceError("profile_registration_uri",
				tr("The profile '%1' needs the registered ApplicationUri").arg(id))
				.with("field", "application_uri");
		dntext::checkUri(reg.applicationUri,
				tr("The registered ApplicationUri"));
	}
	policy.dnsFromCn = san["dns_from_cn"].toBool();
	/* the SAN, a CSR's or the registration's of a server-side key, is
	 * checked by IssuanceChecks::request() against these rules (BTD-65,
	 * BTD-191) */
	auto range = [&](const char *type) {
		QJsonObject c = san[type].toObject();
		return qMakePair(c["min"].toInt(), c["max"].toInt());
	};
	policy.sanCounts[GEN_DNS] = range("dns");
	policy.sanCounts[GEN_IPADD] = range("ip");
	/* e-mail addresses only where a generic profile counts them; a
	 * generic profile (an XCA template) has no wildcard rule */
	if (family == "generic" && san.contains("email"))
		policy.sanCounts[GEN_EMAIL] = range("email");
	policy.sanWildcard = family == "generic";
	policy.dnsOrIpMin = san["dns_or_ip_min"].toInt();
	policy.sanCritical = san["critical"].toBool();
	if (!request) {
		e.subjectAltName = reg.subjectAltName;
		if (!policy.registeredUri.isEmpty())
			e.subjectAltName = "URI:" + policy.registeredUri +
				(reg.subjectAltName.isEmpty() ? QString() :
					", " + reg.subjectAltName);
		if (policy.sanCritical && !e.subjectAltName.isEmpty())
			e.subjectAltName = "critical, " + e.subjectAltName;
	}

	/* the CSR rules of BTD-65, the chain rules of BTD-55 */
	policy.csrSha1 = doc["csr_sha1"].toString() == "reject" ?
		CsrPolicy::sha1_reject : CsrPolicy::sha1_accept_with_warning;
	policy.keyCertSignRequest =
		doc["keycertsign_request"].toString() == "reject" ?
		CsrPolicy::keycertsign_reject : CsrPolicy::keycertsign_override;
	if (family == "opcua")
		spec.chainRules = IssuanceSpec::chain_opcua;

	/* signature: the hash the profile names for the issuing key */
	spec.signer = signer;
	QString caType = signer ? keyType(X509_get0_pubkey(signer->getCert())) :
				type;
	/* a digest-less issuer (EdDSA, ML-DSA, SLH-DSA) signs without a
	 * hash of the profile; the digest is ignored (BTD-164, BTD-237) */
	bool digestLess = signatureOnlyFamily(keyTypeFamily(caType));
	QString hash = digestLess ? QString() : caType.startsWith("rsa") ?
		doc["signature"].toObject()["rsa"].toObject()["hashes"].toArray().first().toString() :
		doc["signature"].toObject()["ec"].toObject()["hash_by_curve"].toObject()[caType].toString();
	/* RSA-PSS is not implemented: refused, never signed as PKCS#1 v1.5 */
	if (caType.startsWith("rsa") &&
	    doc["signature"].toObject()["rsa"].toObject()["padding"].toString("pkcs1v15") != "pkcs1v15")
		throw serviceError("profile_signature_padding",
			tr("The profile '%1' asks for RSA padding '%2', which is not supported; only pkcs1v15")
			.arg(id, doc["signature"].toObject()["rsa"].toObject()["padding"].toString()));
	int md = hash.isEmpty() ? NID_undef : OBJ_sn2nid(CCHAR(hash.toUpper()));
	if (md == NID_undef && !digestLess)
		throw serviceError("profile_signature",
			tr("The profile '%1' names no signature hash for a %2 CA").arg(id, caType));
	if (!digestLess)
		spec.hashAlgo = digest(md);

	/* validity relative to now, backdated for device clocks */
	QDateTime now = QDateTime::currentDateTimeUtc();
	QJsonObject validity = doc["validity"].toObject();
	spec.notBefore = a1time(duration(validity, "backdate", "PT0S")
					.subtractFrom(now));
	/* the backdating is a default for device clocks: it ends at the
	 * start of the issuer, which IssuanceChecks::issuers() requires */
	if (signer && spec.notBefore < signer->getNotBefore())
		spec.notBefore = signer->getNotBefore();
	/* the requested validity, at most validity.max; a cap is reported */
	IsoDuration asked = reg.validity.isEmpty() ?
		duration(validity, "default") : IsoDuration::parse(reg.validity);
	if (!asked.isValid())
		throw serviceError("invalid_validity",
			tr("The requested validity '%1' is no ISO 8601 duration")
			.arg(reg.validity));
	QDateTime notAfter = asked.addTo(now);
	/* not capped: no certificate and no report can name such an end */
	if (!notAfter.isValid() || notAfter > IsoDuration::lastEnd())
		throw serviceError("invalid_validity",
			tr("The certificate would end after %1")
			.arg(IsoDuration::lastEnd().toString(Qt::ISODate)));
	if (notAfter <= now)
		throw serviceError("invalid_validity",
			tr("The requested validity '%1' ends before it starts")
			.arg(reg.validity));
	QDateTime max = duration(validity, "max").addTo(now);
	if (notAfter > max) {
		spec.profileCappedFrom = notAfter;
		notAfter = max;
	}
	spec.notAfter = a1time(notAfter);

	/* the device warnings of the profile, named in the audit entry */
	for (const QJsonValue &w : doc["warnings"].toArray())
		spec.profileWarnings << w.toObject()["id"].toString();

	/* the order of the golden files of BTD-64; a generic profile keeps
	 * the order XCA builds, as the template it came from did */
	if (family != "generic")
		spec.extensionOrder = { NID_basic_constraints, NID_key_usage,
		NID_ext_key_usage, NID_subject_alt_name,
		NID_subject_key_identifier, NID_authority_key_identifier,
		NID_crl_distribution_points, NID_info_access };
	spec.profile = id;
	return spec;
}
