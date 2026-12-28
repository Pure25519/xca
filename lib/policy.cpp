/* vi: set sw=4 ts=4:
 *
 * Name policies of bxc-pki (BTD-167), see policy.h.
 */

#include "policy.h"

#include <QCoreApplication>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QMap>
#include <QRegularExpression>
#include <QSet>

#include <openssl/err.h>
#include <openssl/x509v3.h>

#include "document_reader.h"
#include "exception.h"
#include "issuance.h"
#include "issuer_state.h"
#include "name_form.h"
#include "name_pattern.h"
#include "pki_base.h"
#include "pki_x509.h"
#include "sql.h"

static QString tr(const char *text)
{
	return QCoreApplication::translate("Policy", text);
}

static DocumentReader reader()
{
	return DocumentReader("invalid_policy", tr("The policy has no valid '%1'"));
}

static const QMap<QString, int> &dnAttributes()
{
	static const QMap<QString, int> attributes {
		{ "CN", NID_commonName }, { "O", NID_organizationName },
		{ "OU", NID_organizationalUnitName }, { "DC", NID_domainComponent },
		{ "C", NID_countryName }, { "L", NID_localityName },
		{ "ST", NID_stateOrProvinceName }, { "serialNumber", NID_serialNumber },
	};
	return attributes;
}

/* An IP network as address and prefix */
static bool cidr(const QString &text, QByteArray *net, int *prefix)
{
	bool ok = false;
	*prefix = text.section('/', 1).toInt(&ok);
	ASN1_OCTET_STRING *a = a2i_IPADDRESS(CCHAR(text.section('/', 0, 0)));
	if (!a) {
		ERR_clear_error();
		return false;
	}
	*net = QByteArray((const char *)ASN1_STRING_get0_data(a),
			ASN1_STRING_get_length(a));
	ASN1_OCTET_STRING_free(a);
	return ok && *prefix >= 0 && *prefix <= 8 * net->size();
}

/* The checks of schemas/policy.schema.json of bxc-pki (BTD-347): the same
 * members and values (document_reader.h). Beyond the schema: a rule value
 * has a normal form (lib/name_form.h) and a regular expression compiles. */

static void fqdn(const QJsonValue &v, const QString &where)
{
	const DocumentReader r = reader();
	QString name = r.string(v, where);
	if (!DocumentReader::full("[a-z0-9-]+(\\.[a-z0-9-]+)+", name))
		throw r.invalid(where, tr("it is no domain name in lower case with two labels"));
	NameForm f = NameForm::ofHost(name);
	if (!f.ok())
		throw r.invalid(where, f.why);
}

/* A regular expression both dialects read alike: that of the schema
 * (ECMA-262) and PCRE2. Groups are plain, (?:, (?= or (?!; no inline
 * option, verb or possessive quantifier; a bracket inside a class is
 * escaped */
static void regex(const QJsonValue &v, const QString &where)
{
	const DocumentReader r = reader();
#define ESCAPE "\\\\([dDwWsSbBtnrfv^$\\\\.*+?()\\[\\]{}|/-]|x[0-9A-Fa-f]{2})"
	QString pattern = r.string(v, where);
	if (!QRegularExpression(pattern).isValid())
		throw r.invalid(where, tr("it is no regular expression"));
	if (!DocumentReader::full("(" ESCAPE
		"|\\[\\^?(" ESCAPE "|[^\\[\\]\\\\])+\\]"
		"|\\((?!\\*|\\?(?![:=!]))"
		"|([*+?]|\\{[0-9]+(,[0-9]*)?\\})(?!\\+)"
		"|[^\\\\(\\[*+?{}])*", pattern))
		throw r.invalid(where, tr("the regular expression uses syntax that ECMA-262 and PCRE2 do not share (inline option, Unicode or POSIX class, back reference, look-behind)"));
#undef ESCAPE
}

static void rule(const QString &form, const QJsonValue &v, const QString &where)
{
	const DocumentReader r = reader();
	if (form == "ip") {
		static const char *const net =
			"((25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\\.(?!/)|(?=/))){4}"
			"/(3[0-2]|[12]?[0-9])"
			"|[0-9A-Fa-f:]*:[0-9A-Fa-f:]*/(12[0-8]|1[01][0-9]|[1-9]?[0-9])";
		QByteArray n;
		int prefix;
		if (!DocumentReader::full(net, r.string(v, where)) ||
		    !cidr(v.toString(), &n, &prefix))
			throw r.invalid(where, tr("it is no IP network (address/prefix)"));
		return;
	}
	/* the types of the form, the member that holds the value */
	static const QMap<QString, QStringList> types {
		{ "dns", { "exact", "subtree", "single-label" } },
		{ "uri", { "exact", "prefix", "host", "host-subtree" } },
		{ "email", { "mailbox", "host", "host-subtree" } },
		{ "dn", { "exact", "pattern" } },
	};
	if (!v.isObject())
		throw r.invalid(where, tr("it is no JSON object"));
	r.oneOf(v.toObject()["type"], where + ".type", types[form]);
	QString type = v.toObject()["type"].toString();
	QString key = type == "single-label" || type == "pattern" ?
			"pattern" : "value";
	QStringList known { "type", key };
	if (type == "subtree")
		known << "wildcard";
	QJsonObject o = r.object(v, where, known, { "type", key });
	r.boolean(o, where, "wildcard");
	QString at = DocumentReader::member(where, key);
	if (key == "pattern")
		return regex(o[key], at);
	QString value = r.string(o[key], at);
	NameForm f;
	if (form == "dn")
		f = NameForm::ofDn(value);
	else if (type == "mailbox")
		f = NameForm::ofEmail(value);
	else if (type == "prefix" || (form == "uri" && type == "exact"))
		f = NameForm::ofUri(value, type == "prefix");
	else
		return fqdn(o[key], at);
	if (!f.ok())
		throw r.invalid(at, f.why);
	if (type == "mailbox")
		fqdn(value.section('@', 1), at);
	/* the schema has the scheme in lower case */
	if (form == "uri" && !value.startsWith(f.text.section(':', 0, 0) + ":"))
		throw r.invalid(at, tr("its scheme is not in lower case"));
}

static void rules(const QString &form, const QJsonValue &v, const QString &where)
{
	const DocumentReader r = reader();
	QJsonObject o = r.object(v, where, { "allow", "deny" });
	for (const QString &list : o.keys()) {
		/* an empty allow list admits none, an empty deny list says
		 * nothing */
		QString at = DocumentReader::member(where, list);
		QJsonArray a = r.array(o[list], at, list == "deny");
		for (int i = 0; i < a.size(); i++)
			rule(form, a[i], QString("%1[%2]").arg(at).arg(i));
	}
}

Policy Policy::fromJson(const QJsonObject &doc)
{
	const DocumentReader r = reader();
	QStringList attributes = dnAttributes().keys();
	Policy p;
	p.doc = doc;
	if (doc["schema"].toString() != "urn:bxc-pki:schema:policy:v1")
		throw r.invalid("schema");
	if (!DocumentReader::full("[a-z0-9][a-z0-9-]{0,62}", doc["id"].toString()))
		throw r.invalid("id");
	p.id = doc["id"].toString();
	r.object(doc, QString(), { "schema", "id", "description", "names",
		"uniqueness", "content", "issuer" }, { "description" });
	r.string(doc["description"], "description");
	if (doc.size() == 3)
		throw r.invalid("names", tr("the policy has no rules"));
	if (doc.contains("names")) {
		QJsonObject names = r.object(doc["names"], "names",
				{ "dns", "ip", "uri", "email", "dn" });
		for (const QString &form : names.keys())
			if (form != "dn")
				rules(form, names[form], "names." + form);
		if (names.contains("dn")) {
			QJsonObject dn = r.object(names["dn"], "names.dn", attributes);
			for (const QString &a : dn.keys())
				rules("dn", dn[a], "names.dn." + a);
		}
	}
	if (doc.contains("uniqueness")) {
		QStringList all { "fields", "scope", "status" };
		QJsonObject u = r.object(doc["uniqueness"], "uniqueness", all, all);
		r.words(u["fields"], "uniqueness.fields",
			{ "subject_dn", "public_key", "san" });
		r.oneOf(u["scope"], "uniqueness.scope", { "issuer", "database" });
		r.words(u["status"], "uniqueness.status",
			{ "valid", "not_yet_valid", "expired", "revoked" });
	}
	if (doc.contains("content")) {
		QJsonObject c = r.object(doc["content"], "content",
			{ "require_extensions", "required_dn_attributes" });
		r.boolean(c, "content", "require_extensions");
		if (c.contains("required_dn_attributes"))
			r.words(c["required_dn_attributes"],
				"content.required_dn_attributes", attributes);
	}
	if (doc.contains("issuer"))
		r.boolean(r.object(doc["issuer"], "issuer", { "require_key_usage" }),
			"issuer", "require_key_usage");
	return p;
}

Policy Policy::fromFile(const QString &path)
{
	QFile f(path);
	if (!f.open(QIODevice::ReadOnly))
		throw serviceError("invalid_policy",
			tr("The policy file '%1' cannot be read").arg(path));
	QJsonParseError err;
	QJsonDocument d = QJsonDocument::fromJson(f.readAll(), &err);
	if (err.error != QJsonParseError::NoError || !d.isObject())
		throw serviceError("invalid_policy",
			tr("The policy file '%1' is no JSON object: %2")
			.arg(path, err.errorString()));
	return fromJson(d.object());
}

namespace {

/* One name of the certificate: the form the policy names it by, its value as
 * in the certificate (IP addresses also as bytes) and its normal form */
struct Name {
	QString form;
	QString value;
	QByteArray ip{};
	NameForm normal{};
	bool isUser{};              // the registered user of an enrollment
};

QString ia5(const ASN1_IA5STRING *s)
{
	return QString::fromLatin1((const char *)ASN1_STRING_get0_data(s),
				ASN1_STRING_get_length(s));
}

QList<Name> sanNames(X509 *x)
{
	QList<Name> list;
	int found = 0;
	GENERAL_NAMES *san = (GENERAL_NAMES *)X509_get_ext_d2i(x,
			NID_subject_alt_name, &found, nullptr);
	/* -1: none. Names that do not decode are names no rule fits */
	if (!san && found != -1) {
		ERR_clear_error();
		list << Name{ "other", tr("unreadable subjectAltName") };
	}
	for (int i = 0; i < sk_GENERAL_NAME_num(san); i++) {
		GENERAL_NAME *gn = sk_GENERAL_NAME_value(san, i);
		switch (gn->type) {
		case GEN_DNS:
			list << Name{ "dns", ia5(gn->d.dNSName) };
			break;
		case GEN_URI:
			list << Name{ "uri", ia5(gn->d.uniformResourceIdentifier) };
			break;
		case GEN_EMAIL:
			list << Name{ "email", ia5(gn->d.rfc822Name) };
			break;
		case GEN_IPADD: {
			QByteArray b((const char *)ASN1_STRING_get0_data(gn->d.iPAddress),
				ASN1_STRING_get_length(gn->d.iPAddress));
			list << Name{ "ip", NameForm::ipText(NameForm::unmapped(b)), b };
			break;
		}
		default: {
			/* otherName, directoryName, registeredID, x400Address,
			 * ediPartyName: no rule form of the policy fits them */
			BIO *bio = BIO_new(BIO_s_mem());
			GENERAL_NAME_print(bio, gn);
			char *data;
			long len = BIO_get_mem_data(bio, &data);
			list << Name{ "other", QString::fromUtf8(data, len) };
			BIO_free(bio);
		}
		}
	}
	GENERAL_NAMES_free(san);
	return list;
}

bool inSubtree(const QString &name, const QString &domain)
{
	return name == domain || name.endsWith("." + domain);
}

/* The rule as text for an error message */
QString ruleText(const QJsonValue &r)
{
	return r.isString() ? r.toString() : QString::fromUtf8(
		QJsonDocument(r.toObject()).toJson(QJsonDocument::Compact));
}

/* The whole value matches the pattern. A match that ends with an error
 * (too many steps) is one for a deny rule and none for an allow rule. */
bool fullMatch(const QString &pattern, const QString &value, bool deny,
		bool ignoreCase)
{
	QRegularExpression re(QRegularExpression::anchoredPattern(pattern),
		ignoreCase ? QRegularExpression::CaseInsensitiveOption :
			     QRegularExpression::NoPatternOption);
	QRegularExpressionMatch m = re.match(value);
	return m.isValid() ? m.hasMatch() : deny;
}

/* Where the case or a compatibility character (full-width letter,
 * superscript) may matter to one reader and not to another, a deny rule
 * ignores the difference and an allow rule takes the value as written
 * (BTD-347) */
QString compatible(const QString &s)
{
	return s.normalized(QString::NormalizationForm_KC);
}

bool same(const QString &a, const QString &b, bool deny)
{
	return deny ? compatible(a).toCaseFolded() ==
		compatible(b).toCaseFolded() : a == b;
}

bool patternMatch(const QString &pattern, const QString &value, bool deny)
{
	return fullMatch(pattern, value, deny, false) ||
		(deny && (fullMatch(pattern, value, deny, true) ||
			  fullMatch(pattern, compatible(value), deny, true)));
}

/* The rule values of hosts are normal forms (Policy::fromJson()) */
bool dnsMatch(const QJsonObject &r, const QString &name, bool deny)
{
	QString type = r["type"].toString();
	QString value = r["value"].toString();
	bool wildcard = name.startsWith("*.");
	QString base = wildcard ? name.mid(2) : name;
	/* host names have no case: a pattern in capitals matches as well */
	if (type == "single-label")
		return !wildcard && !name.contains('.') &&
			(fullMatch(r["pattern"].toString(), name, deny, true) ||
			 (deny && fullMatch(r["pattern"].toString(), name, deny,
						false)));
	if (!name.contains('.'))
		return false;
	/* For a deny rule a wildcard *.B is denied when it lies in a denied
	 * subtree, whatever the wildcard flag says, and when it covers a
	 * denied name: a rule value one label below B (review of xca#56) */
	if (deny && wildcard)
		return value.section('.', 1) == base ||
			(type == "subtree" && inSubtree(base, value));
	if (type == "exact")
		return !wildcard && name == value;
	return inSubtree(base, value) && (!wildcard || r["wildcard"].toBool());
}

bool inNetwork(const QByteArray &net, int prefix, const QByteArray &address)
{
	if (net.size() != address.size())
		return false;
	for (int bit = 0; bit < prefix; bit++) {
		unsigned char m = 0x80 >> (bit % 8);
		if ((net[bit / 8] & m) != (address[bit / 8] & m))
			return false;
	}
	return true;
}

/* An IPv4-mapped IPv6 address or network is the IPv4 one; a deny rule for an
 * IPv6 network applies to the mapped address as well */
bool ipMatch(const QString &rule, const QByteArray &address, bool deny)
{
	QByteArray net;
	int prefix;
	if (!cidr(rule, &net, &prefix))
		return deny;
	if (deny && inNetwork(net, prefix, address))
		return true;
	QByteArray v4 = NameForm::unmapped(net);
	if (v4.size() != net.size() && prefix >= 96) {
		net = v4;
		prefix -= 96;
	}
	return inNetwork(net, prefix, NameForm::unmapped(address));
}

bool uriMatch(const QJsonObject &r, const NameForm &uri, bool deny)
{
	QString type = r["type"].toString();
	QString value = r["value"].toString();
	if (type == "host")
		return uri.host == value;
	if (type == "host-subtree")
		return inSubtree(uri.host, value);
	value = NameForm::ofUri(value, type == "prefix").text;
	if (deny) {
		value = value.toLower();
		QString text = uri.text.toLower();
		if (type == "prefix")
			return text.startsWith(value);
		/* the fragment names a part of the same resource, the r- and
		 * q-component of a URN is not part of the name (RFC 8141 3) */
		return text == value || text.startsWith(value + "#") ||
			(value.startsWith("urn:") &&
			 (text.startsWith(value + "?+") ||
			  text.startsWith(value + "?=")));
	}
	if (type == "exact")
		return uri.text == value;
	/* the prefix of an allow rule ends at a boundary:
	 * https://plc.example.com does not admit
	 * https://plc.example.com.evil.org */
	return uri.text.startsWith(value) && (
		uri.text.size() == value.size() ||
		QString("/:?#").contains(value.back()) ||
		QString("/?#").contains(uri.text.at(value.size())));
}

bool emailMatch(const QJsonObject &r, const NameForm &email, bool deny)
{
	QString type = r["type"].toString();
	QString value = r["value"].toString();
	if (type == "mailbox")
		return same(email.text, value, deny);
	return type == "host" ? email.host == value :
				inSubtree(email.host, value);
}

bool matches(const QString &form, const QJsonValue &rule, const Name &n,
		bool deny)
{
	QJsonObject r = rule.toObject();
	if (form == "ip")
		return ipMatch(rule.toString(), n.ip, deny);
	if (form == "dns")
		return dnsMatch(r, n.normal.text, deny);
	if (form == "uri")
		return uriMatch(r, n.normal, deny);
	if (form == "email")
		return emailMatch(r, n.normal, deny);
	if (r["type"].toString() == "exact")
		return same(n.normal.text, r["value"].toString(), deny);
	return patternMatch(r["pattern"].toString(), n.normal.text, deny);
}

/* The normal form the rules of this form compare (lib/name_form.h) */
NameForm normalForm(const QString &form, const Name &n,
		const QJsonObject &rules)
{
	if (form == "dns")
		return NameForm::ofHost(n.value, true);
	if (form == "uri") {
		NameForm f = NameForm::ofUri(n.value);
		if (!f.ok() || !f.host.isEmpty() || f.text.startsWith("urn:"))
			return f;
		/* sip:evil.com, mailto:, file:////evil.com: it may name a host
		 * that this form does not show; only a URN has none */
		for (const QJsonValue &r : rules["deny"].toArray())
			if (r.toObject()["type"].toString().startsWith("host"))
				f.why = tr("it shows no host a deny rule for hosts could be compared with");
		return f;
	}
	if (form == "email")
		return NameForm::ofEmail(n.value);
	return form == "dn" ? NameForm::ofDn(n.value) : NameForm();
}

const QMap<QString, QString> &formNames()
{
	static const QMap<QString, QString> names {
		{ "dns", "dNSName" }, { "ip", "iPAddress" },
		{ "uri", "URI" }, { "email", "rfc822Name" },
	};
	return names;
}

/* The certificate's status as the uniqueness rule names it. A notBefore
 * in the future is not_yet_valid, not valid (BTD-201): a rule that wants
 * such certificates counted names that status. */
static QString status(X509 *c, bool revoked)
{
	if (revoked)
		return "revoked";
	a1time now;
	if (a1time(X509_get0_notAfter(c)) < now)
		return "expired";
	return a1time(X509_get0_notBefore(c)) > now ? "not_yet_valid" : "valid";
}

/* A certificate that signed itself */
static bool selfSigned(X509 *c)
{
	return X509_check_issued(c, c) == X509_V_OK;
}

bool sameSan(X509 *a, X509 *b)
{
	GENERAL_NAMES *x = (GENERAL_NAMES *)X509_get_ext_d2i(a,
			NID_subject_alt_name, nullptr, nullptr);
	GENERAL_NAMES *y = (GENERAL_NAMES *)X509_get_ext_d2i(b,
			NID_subject_alt_name, nullptr, nullptr);
	bool same = false;
	for (int i = 0; !same && i < sk_GENERAL_NAME_num(x); i++) {
		for (int j = 0; !same && j < sk_GENERAL_NAME_num(y); j++)
			same = !GENERAL_NAME_cmp(sk_GENERAL_NAME_value(x, i),
					sk_GENERAL_NAME_value(y, j));
	}
	GENERAL_NAMES_free(x);
	GENERAL_NAMES_free(y);
	return same;
}

/* A name of the subject that a client may take for a host name, an address or
 * a mailbox, in the form of the SAN; form is empty for any other. Spaces
 * around it do not hide it */
Name subjectName(const X509_NAME_ENTRY *e)
{
	int nid = OBJ_obj2nid(X509_NAME_ENTRY_get_object(e));
	QString value = NameForm::dnText(X509_NAME_ENTRY_get_data(e));
	if (nid == NID_pkcs9_emailAddress)
		return Name{ "email", value };
	QString text = value.trimmed();
	if (nid != NID_commonName || text.isEmpty())
		return Name{ QString(), value };
	QByteArray net;
	int prefix;
	if (DocumentReader::full("[0-9A-Fa-f:.]+", text) &&
	    cidr(text + "/0", &net, &prefix))
		/* 010.0.0.1: readers do not agree which address it is */
		return Name{ net.size() == 4 && NameForm::ipText(net) != text ?
				"other" : "ip", value, net };
	bool host = (text.contains('.') || text.contains('*')) &&
		DocumentReader::full("[A-Za-z0-9._*-]+", text);
	return Name{ host ? "dns" : QString(), value };
}

/* The same name in the normal form of its kind */
bool sameName(const Name &a, const Name &b)
{
	if (a.form != b.form || a.form == "other")
		return false;
	if (a.form == "ip")
		return NameForm::unmapped(a.ip) == NameForm::unmapped(b.ip);
	NameForm x = normalForm(a.form, a, QJsonObject());
	NameForm y = normalForm(b.form, b, QJsonObject());
	return x.ok() && y.ok() && x.text == y.text;
}

/* The same text in the normal form of the subject */
bool sameText(const QString &a, const QString &b)
{
	NameForm x = NameForm::ofDn(a), y = NameForm::ofDn(b);
	return x.ok() && y.ok() && x.text == y.text;
}

/* A CN that is not taken for a host name although it may look like one: the
 * registered user, and in a renewal what the old certificate has as its CN,
 * which may be a user, too */
bool isUserName(const NameCover &cover, const QString &cn)
{
	if (!cover.renewed)
		return sameText(cover.user, cn) && !cn.isEmpty();
	const X509_NAME *s = X509_get_subject_name(cover.renewed->getCert());
	for (int i = 0; i < X509_NAME_entry_count(s); i++) {
		const X509_NAME_ENTRY *e = X509_NAME_get_entry(s, i);
		if (OBJ_obj2nid(X509_NAME_ENTRY_get_object(e)) ==
							NID_commonName &&
		    sameText(NameForm::dnText(X509_NAME_ENTRY_get_data(e)), cn))
			return true;
	}
	return false;
}

bool anyMatches(const QList<NamePattern> &patterns, const QString &value)
{
	for (const NamePattern &p : patterns)
		if (p.matches(value))
			return true;
	return false;
}

/* An allow rule for this kind of name admits it. A policy without allow
 * rules for the kind says nothing about it */
bool admits(const QJsonObject &names, Name n)
{
	if (n.form == "other" ||
	    (n.form == "ip" && n.ip.size() != 4 && n.ip.size() != 16))
		return false;
	QJsonObject rules = names[n.form].toObject();
	n.normal = normalForm(n.form, n, rules);
	if (!n.normal.ok())
		return false;
	for (const QJsonValue &r : rules["allow"].toArray())
		if (matches(n.form, r, n, false))
			return true;
	return false;
}

} // namespace

void Policy::checkCovered(const NameCover &cover, const pki_x509 *cert,
			const QList<Policy> &policies)
{
	if (!cover.active)
		return;
	QList<Name> registered;
	/* for a name of the subject only; a CN is compared as text, it need
	 * not be a host name */
	QList<Name> inSubject;
	if (cover.renewed) {
		X509 *old = cover.renewed->getCert();
		registered = sanNames(old);
		const X509_NAME *s = X509_get_subject_name(old);
		for (int i = 0; i < X509_NAME_entry_count(s); i++) {
			const X509_NAME_ENTRY *e = X509_NAME_get_entry(s, i);
			inSubject << subjectName(e);
		}
	} else {
		if (!cover.host.isEmpty())
			registered << Name{ "dns", cover.host };
	}

	enum { san, email, cn };
	auto covered = [&](const Name &n, int place) {
		for (const Name &r : place == san ? registered :
						registered + inSubject)
			if (sameName(r, n))
				return true;
		if (place == cn && isUserName(cover, n.value))
			return true;
		if (cover.renewed)
			return false;
		/* the bytes that were compared with the registration */
		if (n.form == "uri" && !cover.uri.isEmpty() &&
		    n.value == cover.uri)
			return true;
		if (n.form == "ip" && n.ip.size() != 4 && n.ip.size() != 16)
			return false;
		if (cover.listed)
			return anyMatches(n.form == "dns" ? cover.hosts :
				n.form == "ip" ? cover.addresses :
				n.form == "uri" ? cover.uris :
				n.form == "email" ? cover.mailboxes :
				QList<NamePattern>(), n.form == "ip" ?
				NameForm::ipText(NameForm::unmapped(n.ip)) :
				n.value);
		for (const Policy &p : policies)
			if (admits(p.doc["names"].toObject(), n))
				return true;
		return false;
	};
	auto refuse = [](const QString &value) {
		throw serviceError("san_not_registered",
			tr("The name '%1' is not registered").arg(value));
	};

	X509 *x = cert->getCert();
	for (const Name &n : sanNames(x))
		if (!covered(n, san))
			refuse(n.value);
	const X509_NAME *subject = X509_get_subject_name(x);
	for (int i = 0; i < X509_NAME_entry_count(subject); i++) {
		const X509_NAME_ENTRY *e = X509_NAME_get_entry(subject, i);
		Name n = subjectName(e);
		bool isCn = OBJ_obj2nid(X509_NAME_ENTRY_get_object(e)) ==
							NID_commonName;
		/* a NUL or an invisible character: people and old programs
		 * read another name. Unusual spaces and accents are visible */
		if (isCn && !NameForm::ofDn(n.value.simplified().normalized(
				QString::NormalizationForm_C)).ok())
			refuse(n.value);
		if (n.form.isEmpty())
			continue;
		/* a wildcard in the CN is nobody's name, whatever a rule says;
		 * nor is one with spaces around it */
		if ((isCn && (n.value.contains('*') ||
			      n.value != n.value.trimmed())) ||
		    !covered(n, isCn ? cn : email))
			refuse(n.value);
	}
}

/* The first field of a uniqueness rule in which two certificates are
 * equal, empty if none */
static QString sameField(const QStringList &fields, X509 *a, X509 *b)
{
	if (fields.contains("subject_dn") && !X509_NAME_cmp(
			X509_get_subject_name(a), X509_get_subject_name(b)))
		return "subject_dn";
	if (fields.contains("public_key") &&
	    EVP_PKEY_eq(X509_get0_pubkey(a), X509_get0_pubkey(b)) == 1)
		return "public_key";
	if (fields.contains("san") && sameSan(a, b))
		return "san";
	return QString();
}

void Policy::check(const IssuanceSpec &spec, const pki_x509 *cert,
			const QList<const pki_x509 *> &chain) const
{
	X509 *x = cert->getCert();

	/* names: deny first, then the allow list of the name form */
	QList<Name> names = sanNames(x);
	const X509_NAME *subject = X509_get_subject_name(x);
	QJsonObject policyNames = doc["names"].toObject();
	for (int i = 0; i < X509_NAME_entry_count(subject); i++) {
		const X509_NAME_ENTRY *e = X509_NAME_get_entry(subject, i);
		int nid = OBJ_obj2nid(X509_NAME_ENTRY_get_object(e));
		QString attr = dnAttributes().key(nid);
		QString value = NameForm::dnText(X509_NAME_ENTRY_get_data(e));
		/* a CN a client may take for a host name or an address obeys
		 * the rules for these, too: in an enrollment nobody looks at
		 * it before it is signed */
		if (nid == NID_commonName && spec.cover.active) {
			Name n = subjectName(e);
			n.isUser = isUserName(spec.cover, value);
			if (n.form == "dns" || n.form == "ip")
				names << n;
		}
		/* the e-mail address of the subject is an e-mail address */
		if (nid == NID_pkcs9_emailAddress)
			names << Name{ "email", value };
		else if (!attr.isEmpty())
			names << Name{ "dn:" + attr, value };
		else if (policyNames.contains("dn"))
			throw serviceError("policy_name_not_allowed",
				tr("Policy '%1' has no rule for the subject attribute %2 '%3'")
				.arg(id, OBJ_nid2sn(nid), value))
				.with("rule", "names.dn");
	}
	for (Name &n : names) {
		/* a policy that rules on names admits no name it cannot rule on */
		if (n.form == "other" ||
		    (n.form == "ip" && n.ip.size() != 4 && n.ip.size() != 16) ||
		    (n.form == "email" && n.value.count('@') != 1)) {
			if (policyNames.isEmpty())
				continue;
			throw serviceError("policy_name_not_allowed",
				tr("Policy '%1' has no rule for the name '%2'")
				.arg(id, n.value))
				.with("rule", "names." + n.form);
		}
		bool dn = n.form.startsWith("dn:");
		QString form = dn ? "dn" : n.form;
		QJsonObject rules = dn ?
			policyNames["dn"].toObject()[n.form.mid(3)].toObject() :
			policyNames[form].toObject();
		QString what = dn ? n.form.mid(3) : formNames().value(form);
		/* the member of the policy that decides, e.g. names.dns or
		 * names.dn.CN (bxc-pki error.schema.json rule, BTD-153) */
		QString rulePath = dn ? "names.dn." + n.form.mid(3) :
					"names." + form;
		/* a name without a normal form is refused, never repaired: no
		 * rule could be compared with it (BTD-347) */
		if (rules.isEmpty())
			continue;
		n.normal = normalForm(form, n, rules);
		/* a person: alice.smith only looks like a host name. A deny
		 * rule holds all the same */
		if (!n.normal.ok() && n.isUser)
			continue;
		if (!n.normal.ok())
			throw serviceError("policy_name_not_allowed",
				tr("Policy '%1' cannot compare the %2 '%3': %4")
				.arg(id, what, n.value, n.normal.why))
				.with("rule", rulePath);
		for (const QJsonValue &r : rules["deny"].toArray()) {
			if (matches(form, r, n, true))
				throw serviceError("policy_name_denied",
					tr("Policy '%1': the %2 '%3' is denied by the rule %4")
					.arg(id, what, n.value, ruleText(r)))
					.with("rule", rulePath + ".deny");
		}
		if (!rules.contains("allow") || n.isUser)
			continue;
		bool allowed = false;
		for (const QJsonValue &r : rules["allow"].toArray())
			allowed |= matches(form, r, n, false);
		if (!allowed)
			throw serviceError("policy_name_not_allowed",
				tr("Policy '%1': no allow rule admits the %2 '%3'")
				.arg(id, what, n.value))
				.with("rule", rulePath + ".allow");
	}

	/* the minimum content */
	QJsonObject content = doc["content"].toObject();
	if (content["require_extensions"].toBool() && X509_get_ext_count(x) == 0)
		throw serviceError("policy_no_extensions",
			tr("Policy '%1': a certificate without any extension is not issued (rule content.require_extensions)")
			.arg(id))
			.with("rule", "content.require_extensions");
	for (const QJsonValue &a : content["required_dn_attributes"].toArray()) {
		if (X509_NAME_get_index_by_NID(subject,
				dnAttributes().value(a.toString()), -1) < 0)
			throw serviceError("policy_missing_dn_attribute",
				tr("Policy '%1': the subject has no %2 (rule content.required_dn_attributes)")
				.arg(id, a.toString()))
				.with("rule", "content.required_dn_attributes");
	}

	/* strict issuer key usage; the default lets an issuer without key
	 * usage sign with a warning (RFC 5280 6.1.4 (n), BTD-55) */
	if (doc["issuer"].toObject()["require_key_usage"].toBool() &&
	    !chain.isEmpty() &&
	    !(X509_get_extension_flags(chain.first()->getCert()) & EXFLAG_KUSAGE))
		throw serviceError("policy_issuer_key_usage",
			tr("Policy '%1': the issuer '%2' has no key usage extension (rule issuer.require_key_usage)")
			.arg(id, chain.first()->getSubject().oneLine()))
			.with("rule", "issuer.require_key_usage");

	/* uniqueness among the certificates of the scope with a status */
	QJsonObject u = doc["uniqueness"].toObject();
	if (u.isEmpty())
		return;
	QStringList fields, statuses;
	for (const QJsonValue &v : u["fields"].toArray())
		fields << v.toString();
	for (const QJsonValue &v : u["status"].toArray())
		statuses << v.toString();
	bool byIssuer = u["scope"].toString() == "issuer";
	/* the certificates of the database, not the store of this process:
	 * another process may have stored one since this one loaded the
	 * database. The issuance holds the write lock of its transaction
	 * (BTD-274), so none is stored between this read and the insert
	 * (BTD-201). */
	QSet<QString> revoked;
	XSqlQuery q;
	/* a damaged row may revoke a certificate that counts (BTD-372) */
	if (statuses.contains("revoked"))
		IssuerState::refuseDamagedRows();
	SQL_PREPARE(q, "SELECT caId, serial FROM revocations" + noIndex());
	execOrThrow(q);
	while (nextOrThrow(q)) {
		if (IssuerState::damagedRow(q.value(0), q.value(1)))
			continue;
		revoked << QString::number(q.value(0).toLongLong()) + ":" +
			IssuerState::normalized(q.value(1).toString());
	}
	const pki_x509 *replaced = spec.predecessor ? spec.predecessor :
						spec.replaces;
	qlonglong predecessor = replaced ?
			replaced->getSqlItemId().toLongLong() : 0;
	/* the issuer is every CA item with the name and key of the signer:
	 * a renewal of the CA does not empty the scope (BTD-344) */
	QSet<qlonglong> signers;
	if (spec.signer) {
		signers << spec.signer->getSqlItemId().toLongLong();
		for (const QVariant &id : IssuerState::ids(spec.signer))
			signers << id.toLongLong();
	}
	SQL_PREPARE(q, "SELECT c.item, c.issuer, c.cert, i.name "
			"FROM certs c" + noIndex() + " JOIN items i" +
			noIndex() + " ON i.id = c.item WHERE i.del = 0");
	execOrThrow(q);
	while (nextOrThrow(q)) {
		/* the certificate a renewal or rekey replaces does not count
		 * (schema policy, uniqueness; BTD-201) */
		if (predecessor && q.value(0).toLongLong() == predecessor)
			continue;
		/* the scope of a CA's certificate: its issuer column. It is
		 * empty when the generation its AKI names was deleted */
		bool orphan = q.value(1).isNull();
		if (byIssuer && spec.signer && !orphan &&
		    !signers.contains(q.value(1).toLongLong()))
			continue;
		QByteArray der = QByteArray::fromBase64(q.value(2).toByteArray());
		const unsigned char *p =
			reinterpret_cast<const unsigned char *>(der.constData());
		X509 *o = d2i_X509(nullptr, &p, der.size());
		if (!o)
			continue;
		const QString serial = a1int(X509_get0_serialNumber(o)).toHex();
		bool isRevoked = revoked.contains(
			QString::number(q.value(1).toLongLong()) + ":" +
			serial);
		if (byIssuer && spec.signer && orphan) {
			X509 *ca = spec.signer->getCert();
			/* -1, cannot be checked, counts: the stricter way */
			if (X509_NAME_cmp(X509_get_issuer_name(o),
					X509_get_subject_name(ca)) != 0 ||
			    X509_verify(o, X509_get0_pubkey(ca)) == 0) {
				ign_openssl_error();
				X509_free(o);
				continue;
			}
			ign_openssl_error();
			for (qlonglong id : signers)
				isRevoked |= revoked.contains(
					QString::number(id) + ":" + serial);
		}
		QString st = status(o, isRevoked);
		/* the scope of a self-signed certificate is itself: the roots
		 * of the same key (a root issued again), not every certificate
		 * whose signer is unknown (BTD-201) */
		bool counted = statuses.contains(st) && (!byIssuer ||
			spec.signer || (selfSigned(o) && EVP_PKEY_eq(
				X509_get0_pubkey(o), X509_get0_pubkey(x)) == 1));
		QString field = counted ? sameField(fields, o, x) : QString();
		X509_free(o);
		if (!field.isEmpty())
			throw serviceError("policy_not_unique",
				tr("Policy '%1': '%2' (%3) has the same %4 (rule uniqueness)")
				.arg(id, q.value(3).toString(), st, field))
				.with("rule", "uniqueness");
	}
}
