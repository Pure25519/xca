/* vi: set sw=4 ts=4:
 *
 * Text input of distinguished names and SAN values (BTD-41, moved to the
 * lib by BTD-162 so that xca-server parses filters like the command line):
 * RFC 4514 (rule 12) and the SAN checks (rule 4). Strict: a value that does
 * not fit is an error, never corrected silently. The input may come from
 * the network (REST filter parameters): every error is a serviceError,
 * never a crash; test_dn_text runs it under ASan with hostile input.
 */

#include <cstring>

#include <QMap>
#include <QRegularExpression>

#include <openssl/objects.h>
#include <openssl/x509.h>

#include "dn_text.h"
#include "exception.h"
#include "func.h"

namespace dntext {

/* The longest DN text parseDn() reads */
static const int maxDnLength = 4096;

/* --- RFC 4514 ------------------------------------------------------- */

namespace {

struct Attr
{
	QString type;
	QByteArray value;     // UTF-8
	QByteArray der;       // of a value that is no string, instead
};

int hexValue(QChar c)
{
	if (c >= '0' && c <= '9')
		return c.unicode() - '0';
	if (c >= 'a' && c <= 'f')
		return c.unicode() - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c.unicode() - 'A' + 10;
	return -1;
}

/* The DN and where it comes from: an option (--subject) or a JSON
 * pointer of the bootstrap file, which gets a ':' after it as in every
 * bootstrap error */
class DnText
{
  public:
	QString text{};
	QString source{};
};

[[noreturn]] void badDn(const DnText &where, const QString &why)
{
	QString source = where.source.startsWith('/') ?
			where.source + ":" : where.source;
	throw serviceError("invalid_subject", QObject::tr(
		"%1 '%2' is no RFC 4514 distinguished name: %3")
		.arg(source, where.text, why));
}

/* The attribute type: a descriptor of RFC 4514 or known to OpenSSL
 * (case-insensitive), or a dotted OID */
ASN1_OBJECT *attributeType(const DnText &where, const QString &type)
{
	static const QRegularExpression oid("^[0-9]+(\\.[0-9]+)+$");
	static const QRegularExpression descr("^[A-Za-z][A-Za-z0-9-]*$");
	static const QMap<QString, QString> rfc4514 {
		{ "cn", "CN" }, { "l", "L" }, { "st", "ST" }, { "o", "O" },
		{ "ou", "OU" }, { "c", "C" }, { "street", "street" },
		{ "dc", "DC" }, { "uid", "UID" },
		{ "emailaddress", "emailAddress" },
		{ "serialnumber", "serialNumber" },
	};
	ASN1_OBJECT *obj = nullptr;

	if (oid.match(type).hasMatch()) {
		obj = OBJ_txt2obj(type.toLatin1().constData(), 1);
	} else if (descr.match(type).hasMatch()) {
		QString name = rfc4514.value(type.toLower(), type);
		int nid = OBJ_txt2nid(name.toLatin1().constData());
		if (nid == NID_undef)
			nid = OBJ_ln2nid(name.toLatin1().constData());
		if (nid != NID_undef)
			obj = OBJ_dup(OBJ_nid2obj(nid));
	}
	ign_openssl_error();
	if (!obj)
		badDn(where, QObject::tr("unknown attribute type '%1'")
			.arg(type));
	return obj;
}

/* RFC 5280: countryName, serialNumber and dnQualifier are
 * PrintableString, domainComponent and emailAddress IA5String; every
 * other attribute is a UTF8String (rule 12) */
int stringType(const DnText &where, int nid, const QByteArray &value)
{
	static const QRegularExpression printable(
		"^[A-Za-z0-9 '()+,\\-./:=?]*$");
	switch (nid) {
	case NID_countryName:
		if (value.size() != 2)
			badDn(where, QObject::tr("C needs two letters, not '%1'")
				.arg(QString::fromUtf8(value)));
		/* fall through */
	case NID_serialNumber:
	case NID_dnQualifier:
		if (!printable.match(QString::fromUtf8(value)).hasMatch())
			badDn(where, QObject::tr("'%1' is no PrintableString")
				.arg(QString::fromUtf8(value)));
		return V_ASN1_PRINTABLESTRING;
	case NID_domainComponent:
	case NID_pkcs9_emailAddress:
		for (char c : value)
			if ((unsigned char)c > 0x7f)
				badDn(where, QObject::tr("'%1' is no IA5String")
					.arg(QString::fromUtf8(value)));
		return V_ASN1_IA5STRING;
	}
	return V_ASN1_UTF8STRING;
}

/* A hex encoded value (RFC 4514 2.4): the text of a string type as UTF-8,
 * the DER itself of the other types a name can hold (BIT STRING, ...), which
 * OpenSSL prints this way */
void hexValue(const DnText &where, const QString &hex, Attr &a)
{
	static const QRegularExpression form(
		QRegularExpression::anchoredPattern("([0-9A-Fa-f]{2})+"));
	QByteArray der = form.match(hex).hasMatch() ?
			QByteArray::fromHex(hex.toLatin1()) : QByteArray();
	const unsigned char *p = reinterpret_cast<const unsigned char *>(
			der.constData());
	const unsigned char *end = p + der.size();
	ASN1_STRING *s = d2i_ASN1_PRINTABLE(nullptr, &p, der.size());
	unsigned char *utf8 = nullptr;
	bool ok = s && p == end;
	int len = ok ? ASN1_STRING_to_UTF8(&utf8, s) : -1;
	int type = ok ? ASN1_STRING_type(s) : V_ASN1_UNDEF;
	ASN1_STRING_free(s);
	ign_openssl_error();
	if (len >= 0) {
		a.value = QByteArray(reinterpret_cast<char *>(utf8), len);
		OPENSSL_free(utf8);
	} else if (type == V_ASN1_BIT_STRING || type == V_ASN1_SEQUENCE) {
		a.der = der;
	} else {
		badDn(where, QObject::tr("'#%1' is not the DER of a value")
			.arg(hex));
	}
}

/* AttributeTypeAndValue of a value given as DER */
X509_NAME_ENTRY *entryOfDer(const ASN1_OBJECT *obj, const QByteArray &value)
{
	int oidLen = i2d_ASN1_OBJECT(obj, nullptr);
	if (oidLen < 1)
		return nullptr;
	int content = oidLen + value.size();
	QByteArray der(ASN1_object_size(1, content, V_ASN1_SEQUENCE), 0);
	unsigned char *w = reinterpret_cast<unsigned char *>(der.data());
	ASN1_put_object(&w, 1, content, V_ASN1_SEQUENCE, V_ASN1_UNIVERSAL);
	i2d_ASN1_OBJECT(obj, &w);
	memcpy(w, value.constData(), value.size());
	const unsigned char *p = reinterpret_cast<const unsigned char *>(
			der.constData());
	return d2i_X509_NAME_ENTRY(nullptr, &p, der.size());
}

x509name parse(const QString &dn, const QString &source, bool search)
{
	const DnText where{ dn, source };
	static const QString special("\"+,;<>\\=# ");
	QList<QList<Attr> > rdns;
	QList<Attr> rdn;
	int i = 0, n = dn.size();

	if (dn.trimmed().isEmpty())
		badDn(where, QObject::tr("it is empty"));
	/* Input may come from the network (REST filters, BTD-162). A DN of
	 * a few MiB made X509_NAME_dup fail in x509name, whose Q_CHECK_PTR
	 * threw std::bad_alloc and ended the process; no real DN comes near
	 * this bound. */
	if (dn.size() > maxDnLength)
		badDn(where, QObject::tr("it is longer than %1 characters")
			.arg(maxDnLength));
	while (i < n) {
		Attr a;
		while (i < n && dn[i] == ' ')
			i++;
		int start = i;
		while (i < n && dn[i] != '=' && dn[i] != ',' && dn[i] != '+')
			i++;
		if (i >= n || dn[i] != '=')
			badDn(where, QObject::tr("'=' missing after '%1'")
				.arg(dn.mid(start, i - start)));
		a.type = dn.mid(start, i - start).trimmed();
		i++;
		if (i < n && dn[i] == '#') {
			if (!search)
				badDn(where, QObject::tr("hex encoded values "
					"(#...) are not supported"));
			start = ++i;
			while (i < n && dn[i] != ',' && dn[i] != '+')
				i++;
			QString hex = dn.mid(start, i - start).trimmed();
			/* OpenSSL prints the value "#" without an escape */
			if (hex.isEmpty())
				a.value = "#";
			else
				hexValue(where, hex, a);
		}
		int trailingSpaces = 0;
		while (i < n && dn[i] != ',' && dn[i] != '+') {
			QChar c = dn[i];
			if (c == '\\') {
				if (i + 1 >= n)
					badDn(where, QObject::tr("'\\' at the end"));
				QChar e = dn[i + 1];
				if (special.contains(e)) {
					a.value += QString(e).toUtf8();
					i += 2;
				} else if (i + 2 < n && hexValue(e) >= 0 &&
					   hexValue(dn[i + 2]) >= 0) {
					a.value += (char)(hexValue(e) * 16 +
							hexValue(dn[i + 2]));
					i += 3;
				} else {
					badDn(where, QObject::tr("invalid escape "
						"'\\%1'").arg(e));
				}
				trailingSpaces = 0;
				continue;
			}
			if (c == '"' || c == ';' || c == '<' || c == '>')
				badDn(where, QObject::tr("'%1' must be escaped")
					.arg(c));
			if (c == ' ' && a.value.isEmpty()) {
				i++;    /* space after '=' */
				continue;
			}
			trailingSpaces = c == ' ' ? trailingSpaces + 1 : 0;
			/* a character outside the BMP is two QChars */
			int units = c.isHighSurrogate() && i + 1 < n &&
					dn[i + 1].isLowSurrogate() ? 2 : 1;
			if (c.isSurrogate() && units == 1)
				badDn(where, QObject::tr("the value of %1 is no "
					"valid Unicode text").arg(a.type));
			a.value += dn.mid(i, units).toUtf8();
			i += units;
		}
		a.value.chop(trailingSpaces);
		if (a.value.isEmpty() && !search)
			badDn(where, QObject::tr("the value of %1 is empty")
				.arg(a.type));
		if (QString::fromUtf8(a.value).toUtf8() != a.value)
			badDn(where, QObject::tr("the value of %1 is no UTF-8")
				.arg(a.type));
		rdn << a;
		if (i < n && dn[i] == '+') {
			i++;
			continue;
		}
		rdns << rdn;
		rdn.clear();
		if (i < n) {   /* ',' */
			i++;
			if (i >= n)
				badDn(where, QObject::tr("',' at the end"));
		}
	}
	if (!rdn.isEmpty())
		badDn(where, QObject::tr("'+' at the end"));

	/* RFC 4514 writes the last RDN of the sequence first */
	X509_NAME *name = X509_NAME_new();
	Q_CHECK_PTR(name);
	for (int r = rdns.size() - 1; r >= 0; r--) {
		for (int k = 0; k < rdns[r].size(); k++) {
			const Attr &a = rdns[r][k];
			ASN1_OBJECT *obj = nullptr;
			try {
				obj = attributeType(where, a.type);
				int type = search ? V_ASN1_UTF8STRING :
					stringType(where, OBJ_obj2nid(obj), a.value);
				X509_NAME_ENTRY *ne = !a.der.isEmpty() ?
					entryOfDer(obj, a.der) :
					X509_NAME_ENTRY_create_by_OBJ(
					nullptr, obj, type,
					(const unsigned char *)a.value.constData(),
					a.value.size());
				/* set 0: a new RDN, -1: into the previous one */
				if (!ne || !X509_NAME_add_entry(name, ne, -1,
							k == 0 ? 0 : -1)) {
					X509_NAME_ENTRY_free(ne);
					ign_openssl_error();
					badDn(where, QObject::tr("%1 is not accepted")
						.arg(a.type));
				}
				X509_NAME_ENTRY_free(ne);
				ASN1_OBJECT_free(obj);
			} catch (...) {
				ASN1_OBJECT_free(obj);
				X509_NAME_free(name);
				throw;
			}
		}
	}
	/* x509name copies the name; a copy that fails is an invalid DN,
	 * never a std::bad_alloc that ends the process */
	X509_NAME *copy = X509_NAME_dup(name);
	X509_NAME_free(name);
	if (!copy) {
		ign_openssl_error();
		badDn(where, QObject::tr("it cannot be encoded"));
	}
	x509name result(copy);
	X509_NAME_free(copy);
	return result;
}

} // namespace

x509name parseDn(const QString &dn, const QString &source)
{
	return parse(dn, source, false);
}

x509name parseSearchDn(const QString &dn, const QString &source)
{
	return parse(dn, source, true);
}

/* --- SAN values (rule 4) -------------------------------------------- */

/* The whole text: "$" would let a final line feed through */
static QRegularExpression whole(const char *pattern)
{
	return QRegularExpression(QRegularExpression::anchoredPattern(pattern));
}

static bool ipv4(const QString &s)
{
	static const QRegularExpression re = whole(
		"(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])"
		"(\\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}");
	return re.match(s).hasMatch();
}

static bool ipv6(const QString &s)
{
	static const QRegularExpression group = whole("[0-9A-Fa-f]{1,4}");
	if (s.count("::") > 1 || s.contains(":::"))
		return false;
	QStringList halves = s.split("::");
	int groups = 0;
	bool v4tail = false;
	for (int h = 0; h < halves.size(); h++) {
		if (halves[h].isEmpty())
			continue;
		QStringList parts = halves[h].split(':');
		for (int p = 0; p < parts.size(); p++) {
			bool last = h == halves.size() - 1 &&
				p == parts.size() - 1;
			if (last && parts[p].contains('.')) {
				if (!ipv4(parts[p]))
					return false;
				groups += 2;
				v4tail = true;
			} else if (group.match(parts[p]).hasMatch()) {
				groups++;
			} else {
				return false;
			}
		}
	}
	(void)v4tail;
	return halves.size() == 2 ? groups <= 7 : groups == 8;
}

QString checkIp(const QString &ip, const QString &source)
{
	if (ipv4(ip) || (ip.contains(':') && ipv6(ip)))
		return ip;
	throw serviceError("invalid_ip", QObject::tr(
		"%1 '%2' is no IPv4 address in dotted decimal without leading "
		"zeros or IPv6 address (no prefix length, no zone)")
		.arg(source, ip));
}

QString checkDns(const QString &dns, const QString &source)
{
	static const QRegularExpression label = whole(
		"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?");
	QString name = dns.startsWith("*.") ? dns.mid(2) : dns;
	bool ok = !name.isEmpty() && dns.size() <= 253;
	for (const QString &l : name.split('.'))
		ok = ok && label.match(l).hasMatch();
	if (ok && ipv4(dns))
		throw serviceError("invalid_dns", QObject::tr(
			"%1 '%2' is an IP address; use --ip").arg(source, dns));
	if (!ok)
		throw serviceError("invalid_dns", QObject::tr(
			"%1 '%2' is no DNS name (letters, digits and '-' per "
			"label, at most 63 per label and 253 in all, optional "
			"leading '*.')").arg(source, dns));
	return dns;
}

QString checkUri(const QString &uri, const QString &source)
{
	/* RFC 3986: scheme ":" and only URI characters, %HH escapes */
	static const QRegularExpression re = whole(
		"[A-Za-z][A-Za-z0-9+.\\-]*:"
		"([A-Za-z0-9\\-._~!$&'()*+,;=:@/?#\\[\\]]|%[0-9A-Fa-f]{2})+");
	/* x509v3ext splits the SAN text before these keywords */
	static const QRegularExpression keyword(
		",(DNS|IP|email|URI|RID|otherName|dirName|issuer|UPN):");
	QString why;
	if (!re.match(uri).hasMatch())
		why = QObject::tr("no absolute URI of RFC 3986 (scheme, ':', "
			"no spaces or other unescaped characters)");
	else if (uri.section(':', 1).startsWith("//") &&
		 uri.section(':', 1).mid(2).section('/', 0, 0).isEmpty())
		why = QObject::tr("the authority after '//' is empty");
	else if (keyword.match(uri).hasMatch())
		why = QObject::tr("',' before a SAN type keyword must be "
			"percent-encoded (%2C)");
	if (!why.isEmpty())
		throw serviceError("invalid_uri",
			QObject::tr("%1 '%2': %3").arg(source, uri, why));
	return uri;
}

QString checkEmail(const QString &email, const QString &source)
{
	static const QRegularExpression local = whole(
		"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~\\-]+");
	int at = email.lastIndexOf('@');
	bool ok = at > 0 && local.match(email.left(at)).hasMatch();
	if (ok) {
		try {
			checkDns(email.mid(at + 1), source);
		} catch (serviceError &) {
			ok = false;
		}
	}
	if (!ok)
		throw serviceError("invalid_email", QObject::tr(
			"%1 '%2' is no mail address local@domain").arg(source, email));
	return email;
}

/* --- canonical IP text ---------------------------------------------- */

QString ipText(const unsigned char *p, int len)
{
	if (len == 4)
		return QString("%1.%2.%3.%4").arg(p[0]).arg(p[1]).arg(p[2])
			.arg(p[3]);
	if (len != 16)
		return QString(QByteArray(reinterpret_cast<const char *>(p), len)
				.toHex());
	/* RFC 5952: lower case, leading zeros dropped, the longest run of
	 * two or more zero groups (the first of equal ones) as "::" */
	int groups[8];
	for (int i = 0; i < 8; i++)
		groups[i] = (p[2 * i] << 8) | p[2 * i + 1];
	int best = -1, bestLen = 0;
	for (int i = 0; i < 8;) {
		if (groups[i]) {
			i++;
			continue;
		}
		int j = i;
		while (j < 8 && !groups[j])
			j++;
		if (j - i > bestLen && j - i >= 2) {
			best = i;
			bestLen = j - i;
		}
		i = j;
	}
	QString out;
	for (int i = 0; i < 8; i++) {
		if (i == best) {
			out += "::";
			i += bestLen - 1;
			continue;
		}
		if (!out.isEmpty() && !out.endsWith(':'))
			out += ':';
		out += QString::number(groups[i], 16);
	}
	return out;
}

QString canonicalIp(const QString &ip, const QString &source)
{
	checkIp(ip, source);
	if (!ip.contains(':'))
		return ip;
	/* the 16 bytes of a checked IPv6 address */
	unsigned char b[16] = {};
	QStringList halves = ip.split("::");
	QList<int> head, tail;
	for (int h = 0; h < halves.size(); h++) {
		QList<int> &groups = h == 0 ? head : tail;
		if (halves[h].isEmpty())
			continue;
		for (const QString &part : halves[h].split(':')) {
			if (part.contains('.')) {
				QStringList q = part.split('.');
				groups << ((q[0].toInt() << 8) | q[1].toInt())
					<< ((q[2].toInt() << 8) | q[3].toInt());
			} else {
				groups << part.toInt(nullptr, 16);
			}
		}
	}
	QList<int> all = head;
	for (int i = head.size() + tail.size(); i < 8; i++)
		all << 0;
	all << tail;
	for (int i = 0; i < 8 && i < all.size(); i++) {
		b[2 * i] = all[i] >> 8;
		b[2 * i + 1] = all[i] & 0xff;
	}
	return ipText(b, 16);
}


} // namespace dntext
