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
#include "document_reader.h"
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

static QStringList strings(const QJsonValue &v)
{
	QStringList list;
	for (const QJsonValue &s : v.toArray())
		list << s.toString();
	return list;
}

static DocumentReader reader()
{
	return DocumentReader("invalid_profile",
		tr("The profile has no valid '%1'"));
}

/* The key usage bits a profile may name: every bit for the family generic
 * (schema v1.1), the end-entity bits of the key family for opcua and tls
 * (never keyEncipherment on EC keys, PLAN.md 8.4 rule 3). Keys that only
 * sign (EdDSA, ML-DSA, SLH-DSA) never get an encryption or key agreement
 * bit (BTD-237). */
static QStringList keyUsageBits(const QString &keyFamily, bool generic)
{
	QStringList bits { "digitalSignature", "nonRepudiation" };
	bool sigOnly = signatureOnlyFamily(keyFamily);
	if (generic)
		bits << "keyCertSign" << "cRLSign";
	if (!sigOnly && (generic || keyFamily == "rsa"))
		bits << "keyEncipherment" << "dataEncipherment";
	if (!sigOnly && (generic || keyFamily == "ec"))
		bits << "keyAgreement";
	if (!sigOnly && generic)
		bits << "encipherOnly" << "decipherOnly";
	return bits;
}

/* The purposes the schema has a name for; any other one is an OID */
static const QStringList &ekuNames()
{
	static const QStringList names { "serverAuth", "clientAuth",
		"codeSigning", "emailProtection", "timeStamping",
		"OCSPSigning" };
	return names;
}

/* A duration of the profile's validity section */
static IsoDuration duration(const QJsonObject &validity, const char *member)
{
	IsoDuration d = IsoDuration::parse(validity[member].toString());
	if (!d.isValid())
		throw reader().invalid(QString("validity.%1").arg(member));
	return d;
}

static void checkId(const QJsonValue &v, const QString &where)
{
	if (!DocumentReader::full("[a-z0-9][a-z0-9-]{0,62}", v.toString()))
		throw reader().invalid(where);
}

static void checkPurposes(const QJsonValue &v, const QString &where)
{
	const DocumentReader r = reader();
	const QJsonArray a = r.array(v, where, 1);
	for (int i = 0; i < a.size(); i++)
		if (!ekuNames().contains(a[i].toString()) &&
		    !DocumentReader::full("[0-2](\\.(0|[1-9][0-9]*))+",
				a[i].toString()))
			throw r.invalid(QString("%1[%2]").arg(where).arg(i),
				tr("it is neither an OID nor one of %1")
				.arg(ekuNames().join(", ")));
	r.words(v, where, strings(v), 1, true);  // no repetition
}

static void checkKeyUsage(const QJsonValue &v, const QStringList &keyTypes,
		bool generic)
{
	const DocumentReader r = reader();
	QStringList needed;
	for (const QString &t : keyTypes)
		needed << keyTypeFamily(t);
	const QString where("ku_by_key_type");
	const QJsonObject families = r.object(v, where, keyFamilies(), needed);
	for (const QString &f : families.keys()) {
		QString at = DocumentReader::member(where, f);
		QStringList known { "bits", "critical" };
		if (f == "ec")
			known << "optional_bits";
		QJsonObject ku = r.object(families[f], at, known,
				{ "bits", "critical" });
		r.words(ku["bits"], at + ".bits", keyUsageBits(f, generic),
				1, true);
		if (ku.contains("optional_bits"))
			r.words(ku["optional_bits"], at + ".optional_bits",
				{ "keyAgreement" }, 0, true);
		r.boolean(ku, at, "critical");
	}
}

/* opcua and tls: end entity, critical; generic: path_len only for a CA */
static void checkBasicConstraints(const QJsonValue &v, bool generic)
{
	const DocumentReader r = reader();
	const QString where("basic_constraints");
	QJsonObject bc = r.object(v, where, { "ca", "critical", "path_len" },
			{ "ca", "critical" });
	r.boolean(bc, where, "ca");
	r.boolean(bc, where, "critical");
	if (!generic && bc["ca"].toBool())
		throw r.invalid(where + ".ca");
	if (!generic && !bc["critical"].toBool())
		throw r.invalid(where + ".critical");
	if (bc.contains("path_len")) {
		r.integer(bc["path_len"], where + ".path_len", 0);
		if (!bc["ca"].toBool())
			throw r.invalid(where + ".path_len",
				tr("the profile issues no CA certificates"));
	}
}

static void checkSan(const QJsonValue &v, bool generic)
{
	const DocumentReader r = reader();
	const QString where("san");
	const QStringList required { "uri", "dns", "ip", "dns_or_ip_min",
		"keep_csr_order", "dns_from_cn", "critical" };
	QJsonObject san = r.object(v, where, required + QStringList("email"),
			required);
	QJsonObject uri = r.object(san["uri"], "san.uri",
			{ "count", "source" }, { "count" });
	int count = r.integer(uri["count"], "san.uri.count", 0);
	if (count > 1)
		throw r.invalid("san.uri.count", tr("it is more than 1"));
	if (uri.contains("source") != (count == 1) ||
	    (count == 1 && uri["source"].toString() != "registration"))
		throw r.invalid("san.uri.source");
	/* the CN as dNSName and e-mail addresses only in generic profiles */
	if (!generic && san.contains("email"))
		throw r.invalid("san.email");
	for (const char *type : { "dns", "ip", "email" }) {
		if (!san.contains(type))
			continue;
		QString at = DocumentReader::member(where, type);
		QJsonObject c = r.object(san[type], at, { "min", "max" },
				{ "min", "max" });
		r.integer(c["min"], at + ".min", 0);
		r.integer(c["max"], at + ".max", 0);
	}
	r.integer(san["dns_or_ip_min"], "san.dns_or_ip_min", 0);
	for (const char *flag : { "keep_csr_order", "dns_from_cn", "critical" })
		r.boolean(san, where, flag);
	if (!san["keep_csr_order"].toBool())
		throw r.invalid("san.keep_csr_order");
	if (!generic && san["dns_from_cn"].toBool())
		throw r.invalid("san.dns_from_cn");
}

static void checkSubject(const QJsonValue &v)
{
	const DocumentReader r = reader();
	const QString where("subject");
	QJsonObject s = r.object(v, where, { "copy", "required_attributes",
			"add_missing_o", "cn_source", "forbidden_characters" },
			{ "copy", "required_attributes", "add_missing_o" });
	r.oneOf(s["copy"], "subject.copy", { "byte-faithful", "normalized" });
	r.words(s["required_attributes"], "subject.required_attributes",
		{ "CN", "O", "OU", "DC", "C", "L", "ST" }, 0, true);
	r.boolean(s, where, "add_missing_o");
	if (s.contains("cn_source"))
		r.oneOf(s["cn_source"], "subject.cn_source",
			{ "csr", "user", "https-host" });
	if (!s.contains("forbidden_characters"))
		return;
	const QJsonArray a = r.array(s["forbidden_characters"],
			"subject.forbidden_characters", 0);
	for (int i = 0; i < a.size(); i++) {
		QString at = QString("subject.forbidden_characters[%1]").arg(i);
		QJsonObject f = r.object(a[i], at,
			{ "device_class", "characters", "reference" },
			{ "device_class", "characters" });
		r.string(f["device_class"], at + ".device_class");
		r.string(f["characters"], at + ".characters");
		if (f.contains("reference") && !f["reference"].isString())
			throw r.invalid(at + ".reference");
	}
}

static void checkSignature(const QJsonValue &v, const QStringList &keyTypes,
		bool opcua)
{
	static const QStringList hashes { "sha256", "sha384", "sha512" };
	const DocumentReader r = reader();
	QStringList needed, curves;
	for (const QString &t : keyTypes)
		if (!signatureOnlyFamily(keyTypeFamily(t)))
			needed << keyTypeFamily(t);
	for (const QString &t : keyTypeNames())
		if (keyTypeFamily(t) == "ec")
			curves << t;
	QJsonObject s = r.object(v, "signature", { "rsa", "ec" }, needed, 0);
	if (s.contains("rsa")) {
		QJsonObject rsa = r.object(s["rsa"], "signature.rsa",
			{ "padding", "hashes" }, { "padding", "hashes" });
		r.oneOf(rsa["padding"], "signature.rsa.padding", opcua ?
			QStringList{ "pkcs1v15" } :
			QStringList{ "pkcs1v15", "pss" });
		r.words(rsa["hashes"], "signature.rsa.hashes", hashes, 1, true);
	}
	if (s.contains("ec")) {
		const QString where("signature.ec.hash_by_curve");
		QJsonObject ec = r.object(s["ec"], "signature.ec",
			{ "hash_by_curve" }, { "hash_by_curve" });
		QJsonObject byCurve = r.object(ec["hash_by_curve"], where, curves);
		for (const QString &c : byCurve.keys())
			r.oneOf(byCurve[c], DocumentReader::member(where, c),
				hashes);
	}
}

/* Beyond the schema: each duration is one the engine can add, the default
 * is positive and not above the maximum */
static void checkValidity(const QJsonValue &v)
{
	const DocumentReader r = reader();
	const QStringList all { "default", "max", "backdate" };
	QJsonObject validity = r.object(v, "validity", all, all);
	QDateTime now = QDateTime::currentDateTimeUtc();
	if (!duration(validity, "backdate").subtractFrom(now).isValid())
		throw r.invalid("validity.backdate");
	QDateTime max = duration(validity, "max").addTo(now);
	if (!max.isValid())
		throw r.invalid("validity.max");
	QDateTime byDefault = duration(validity, "default").addTo(now);
	if (!byDefault.isValid() || byDefault <= now)
		throw r.invalid("validity.default");
	if (byDefault > max)
		throw r.invalid("validity.default",
			tr("it is longer than validity.max"));
}

static void checkWarnings(const QJsonValue &v)
{
	const DocumentReader r = reader();
	const QJsonArray a = r.array(v, "warnings", 0);
	for (int i = 0; i < a.size(); i++) {
		QString at = QString("warnings[%1]").arg(i);
		QJsonObject w = r.object(a[i], at,
			{ "id", "devices", "text", "references" },
			{ "id", "devices", "text" });
		checkId(w["id"], at + ".id");
		r.string(w["devices"], at + ".devices");
		r.string(w["text"], at + ".text");
		if (!w.contains("references"))
			continue;
		const QJsonArray refs = r.array(w["references"],
				at + ".references", 0);
		for (int j = 0; j < refs.size(); j++)
			r.string(refs[j], QString("%1.references[%2]")
					.arg(at).arg(j));
	}
}

static void checkCertificateType(const QJsonValue &v)
{
	static const QMap<QString, QString> application {
		{ "rsa", "RsaSha256ApplicationCertificateType" },
		{ "ec-p256", "EccNistP256ApplicationCertificateType" },
		{ "ec-p384", "EccNistP384ApplicationCertificateType" },
	};
	const DocumentReader r = reader();
	const QString where("opc_certificate_type");
	QJsonObject types = r.object(v, where, application.keys());
	for (const QString &key : types.keys())
		r.oneOf(types[key], DocumentReader::member(where, key),
			{ application[key], "HttpsCertificateType",
			  "UserCredentialCertificateType" });
}

/* Refuses a member the document must not have, or misses one it must */
static void checkPresence(const QJsonObject &doc, const char *key, bool wanted)
{
	if (doc.contains(key) != wanted)
		throw reader().invalid(key, wanted ? tr("it is missing") :
			tr("the other members of the profile rule it out"));
}

/* The checks of schemas/profile.schema.json v1/v1.1 of bxc-pki (BTD-374): the
 * same members, values and combinations (document_reader.h), so that a
 * mistake never switches a rule off. Beyond the schema: whole numbers fit an
 * int, a duration has at most 9 digits per part, and checkValidity(). */
Profile Profile::fromJson(const QJsonObject &doc)
{
	const DocumentReader r = reader();
	const QStringList required { "schema", "id", "description", "family",
		"key_source", "key_types", "ku_by_key_type", "csr_eku",
		"csr_basic_constraints", "csr_aki_ski", "basic_constraints",
		"san", "subject", "aki", "signature", "validity", "csr_sha1",
		"keycertsign_request", "warnings" };
	r.object(doc, QString(), required + QStringList{ "opc_certificate_type",
		"base_profile", "eku", "eku_default", "crl_size_budget" },
		required);
	Profile p;
	p.doc = doc;
	p.id = doc["id"].toString();
	p.family = doc["family"].toString();
	p.keySource = doc["key_source"].toString();

	const QString v1("urn:bxc-pki:schema:profile:v1");
	r.oneOf(doc["schema"], "schema", { v1, v1 + ".1" });
	checkId(doc["id"], "id");
	r.string(doc["description"], "description");
	r.oneOf(doc["family"], "family", { "opcua", "tls", "generic" });
	bool generic = p.family == "generic", opcua = p.family == "opcua";
	/* the family generic is new in schema v1.1 (BTD-167) */
	if (generic && doc["schema"].toString() == v1)
		throw r.invalid("schema", tr("the family generic needs v1.1"));
	r.oneOf(doc["key_source"], "key_source", { "csr", "server" });
	checkPresence(doc, "base_profile", p.keySource == "server");
	if (doc.contains("base_profile"))
		checkId(doc["base_profile"], "base_profile");
	checkPresence(doc, "opc_certificate_type", opcua);
	if (opcua)
		checkCertificateType(doc["opc_certificate_type"]);
	/* the names of the bootstrap vocabulary only (BTD-237) */
	r.words(doc["key_types"], "key_types", keyTypeNames(), 1, true);
	const QStringList types = strings(doc["key_types"]);
	checkKeyUsage(doc["ku_by_key_type"], types, generic);

	/* a generic profile without EKU issues none (CA profiles) */
	if (!generic)
		checkPresence(doc, "eku", true);
	if (doc.contains("eku")) {
		QJsonObject eku = r.object(doc["eku"], "eku",
			{ "purposes", "critical" }, { "purposes", "critical" });
		checkPurposes(eku["purposes"], "eku.purposes");
		r.boolean(eku, "eku", "critical");
	}
	/* Nexus-style default only outside OPC UA (PLAN.md 14.2 rule 5) */
	if (p.family != "tls")
		checkPresence(doc, "eku_default", false);
	if (doc.contains("eku_default"))
		checkPurposes(doc["eku_default"], "eku_default");
	/* "allowed": a CSR EKU within eku.purposes, else eku_default */
	r.oneOf(doc["csr_eku"], "csr_eku",
		{ doc.contains("eku_default") ? "allowed" : "ignore" });
	r.oneOf(doc["csr_basic_constraints"], "csr_basic_constraints",
		{ "ignore" });
	r.oneOf(doc["csr_aki_ski"], "csr_aki_ski", { "ignore" });

	checkBasicConstraints(doc["basic_constraints"], generic);
	checkSan(doc["san"], generic);
	checkSubject(doc["subject"]);
	r.oneOf(r.object(doc["aki"], "aki", { "form" }, { "form" })["form"],
		"aki.form", { "key-id", "key-id-issuer-serial" });
	checkSignature(doc["signature"], types, opcua);
	checkValidity(doc["validity"]);
	r.oneOf(doc["csr_sha1"], "csr_sha1", { "accept-with-warning", "reject" });
	r.oneOf(doc["keycertsign_request"], "keycertsign_request",
		{ "reject", "override" });
	if (doc.contains("crl_size_budget"))
		r.integer(doc["crl_size_budget"], "crl_size_budget", 512);
	checkWarnings(doc["warnings"]);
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

/* The dotted form of an OID or of a name OpenSSL knows, else empty */
static QString oidOf(const QString &name)
{
	char oid[256];
	ASN1_OBJECT *o = OBJ_txt2obj(CCHAR(name), 0);
	int len = o ? OBJ_obj2txt(oid, sizeof oid, o, 1) : 0;
	ASN1_OBJECT_free(o);
	ign_openssl_error();
	return len > 0 && len < (int)sizeof oid ? QString(oid) : QString();
}

/* The migration rule of XCA templates (BTD-167), see profile.h */
QJsonObject Profile::fromTemplate(const TemplateSpec &t, const QString &id)
{
	const ExtensionSpec &e = t.extensions;
	/* fixed values a profile cannot hold: refused, never dropped */
	if (t.subject.entryCount() > 0)
		throw notMigratable(t, "subject");
	bool isInt;
	e.pathLen.toInt(&isInt);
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
			(!isInt || !DocumentReader::full("[0-9]+", e.pathLen)) },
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
		for (const QString &p : e.extKeyUsage) {
			QString purpose = ekuNames().contains(p) ? p : oidOf(p);
			if (purpose.isEmpty())
				throw notMigratable(t,
					QString("extKeyUsage '%1'").arg(p));
			if (!purposes.contains(purpose))
				purposes << purpose;
		}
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
	QStringList unused;
	if (!reg.applicationUri.isEmpty() && !uriFromRegistration())
		unused << "application_uri";
	if (!reg.organization.isEmpty() && !addsOrganization())
		unused << "organization";
	if (!reg.userName.isEmpty() && cnSource() != "user")
		unused << "user";
	if (!reg.httpsHost.isEmpty() && cnSource() != "https-host")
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

void Profile::checkRegistration(const Registration &reg,
			bool uriPattern) const
{
	const QString cnSource = this->cnSource();
	const QStringList required = strings(doc["subject"].toObject()
				["required_attributes"]);
	auto as = [](const char *field, auto check) {
		try {
			check();
		} catch (serviceError &err) {
			throw err.with("field", field);
		}
	};
	/* never the CN of the CSR in its place: nobody checked that one */
	if (cnSource == "user" && reg.userName.isEmpty())
		throw serviceError("profile_registration_missing",
			tr("The profile '%1' needs the registered user").arg(id))
			.with("field", "user");
	if (cnSource == "https-host" && reg.httpsHost.isEmpty())
		throw serviceError("profile_registration_missing",
			tr("The profile '%1' needs the registered HTTPS host").arg(id))
			.with("field", "https_host");
	/* nor the O of the CSR, for the same reason */
	if (addsOrganization() && required.contains("O") &&
	    reg.organization.isEmpty())
		throw serviceError("profile_registration_missing",
			tr("The profile '%1' needs the registered organization").arg(id))
			.with("field", "organization");
	if (cnSource == "user")
		checkRegistered(reg.userName, "user", tr("The registered user"));
	if (addsOrganization())
		checkRegistered(reg.organization, "organization",
				tr("The registered organization"));
	if (cnSource == "https-host")
		as("https_host", [&]() { dntext::checkDns(reg.httpsHost,
				tr("The registered HTTPS host")); });
	if (!uriFromRegistration() || uriPattern)
		return;
	if (reg.applicationUri.isEmpty())
		throw serviceError("profile_registration_uri",
			tr("The profile '%1' needs the registered ApplicationUri").arg(id))
			.with("field", "application_uri");
	as("application_uri", [&]() { dntext::checkUri(reg.applicationUri,
				tr("The registered ApplicationUri")); });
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
	const QString cnSource = this->cnSource();
	QString cn = cnSource == "user" ? reg.userName :
			cnSource == "https-host" ? reg.httpsHost : QString();
	checkRegistration(reg);
	bool addO = addsOrganization();
	QStringList required = strings(subj["required_attributes"]);
	if (cnSource == "https-host")
		policy.registeredHost = cn;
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

	/* an enrollment */
	spec.cover = reg.cover;
	spec.replaces = reg.replaces;
	spec.protocol = reg.protocol;
	spec.alias = reg.alias;
	spec.registration = reg.id;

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
		/* the one bit the schema allows here, no table of names: an
		 * unknown name must never stand for a bit (BTD-374) */
		if (asked && ASN1_BIT_STRING_get_bit(asked, 4) &&
		    strings(ku["optional_bits"]).contains("keyAgreement"))
			e.keyUsage << "keyAgreement";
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
	if (uriFromRegistration())
		policy.registeredUri = reg.applicationUri;
	policy.dnsFromCn = dnsFromCn();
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
	spec.notBefore = a1time(duration(validity, "backdate")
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
