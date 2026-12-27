/* vi: set sw=4 ts=4:
 *
 * The normal form of a name (BTD-347), see name_form.h.
 */

#include "name_form.h"

#include <QCoreApplication>
#include <QRegularExpression>
#include <QStringList>
#include <QUrl>

#include <openssl/err.h>
#include <openssl/x509v3.h>

#include "base.h"

static QString tr(const char *text)
{
	return QCoreApplication::translate("NameForm", text);
}

static NameForm refused(const QString &why)
{
	NameForm f;
	f.why = why;
	return f;
}

static bool full(const char *pattern, const QString &text)
{
	return QRegularExpression(QRegularExpression::anchoredPattern(pattern))
		.match(text).hasMatch();
}

/* A dNSName as RFC 5280 4.2.1.6 and the preferred name syntax want it:
 * ASCII labels of letters, digits and hyphens, none empty, no trailing
 * dot, a wildcard only as the whole leftmost label, an A-label that
 * decodes and encodes back to itself; never converted (no blind IDNA,
 * step-ca #2318, #2714). Returns why it is not, or a null string. */
QString NameForm::dnsError(const QString &name)
{
	static const QRegularExpression ldh(
		QRegularExpression::anchoredPattern(
			"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"));
	if (name.isEmpty())
		return tr("it is empty");
	if (name.endsWith('.'))
		return tr("it ends with a dot");
	if (name.size() > 253)
		return tr("it is longer than 253 characters");
	QStringList labels = name.split('.');
	if (labels.first() == "*" && labels.size() < 3)
		return tr("a wildcard needs at least two labels after it");
	static const QRegularExpression numeric(
		QRegularExpression::anchoredPattern("[0-9]+"));
	if (numeric.match(labels.last()).hasMatch())
		return tr("its last label is a number; an IP address belongs into iPAddress");
	for (int i = 0; i < labels.size(); i++) {
		const QString &l = labels[i];
		if (l.isEmpty())
			return tr("it has an empty label");
		if (l == "*" && i == 0 && labels.size() > 1)
			continue;
		for (QChar c : l) {
			if (c.unicode() > 127)
				return tr("it is not ASCII; IDNs are written as A-labels (xn--)");
		}
		if (!ldh.match(l).hasMatch())
			return tr("the label '%1' is no host name label").arg(l);
		if (l.startsWith("xn--", Qt::CaseInsensitive)) {
			QString u = QUrl::fromAce(l.toLatin1(),
					QUrl::IgnoreIDNWhitelist);
			if (u.isEmpty() || u.compare(l, Qt::CaseInsensitive) == 0 ||
			    QString::fromLatin1(QUrl::toAce(u,
				QUrl::IgnoreIDNWhitelist)).compare(l,
					Qt::CaseInsensitive))
				return tr("'%1' is no valid A-label").arg(l);
		}
	}
	return QString();
}

NameForm NameForm::ofHost(const QString &name, bool wildcard)
{
	bool wild = wildcard && name.startsWith("*.");
	QString base = wild ? name.mid(2) : name;
	/* only here, before the check: a dNSName is ASCII anyway, the host
	 * of a subject e-mail address may be Unicode */
	for (QChar c : base) {
		if (c.unicode() <= 127)
			continue;
		/* IDNA maps or drops these: another name for other readers */
		if (c.unicode() == 0x3002 || !ofDn(base).ok() || base !=
		    base.normalized(QString::NormalizationForm_KC))
			return refused(tr("its host has a character no host name has"));
		base = QString::fromLatin1(QUrl::toAce(base,
					QUrl::IgnoreIDNWhitelist));
		if (base.isEmpty())
			return refused(tr("its host has no A-label form"));
		break;
	}
	if (base.contains('*'))
		return refused(tr("a wildcard is no host"));
	QString why = dnsError(wild ? "*." + base : base);
	if (!why.isNull())
		return refused(why);
	NameForm f;
	f.host = base.toLower();
	f.text = wild ? "*." + f.host : f.host;
	return f;
}

QString NameForm::ipText(const QByteArray &b)
{
	QStringList parts;
	if (b.size() == 4) {
		for (char c : b)
			parts << QString::number((unsigned char)c);
		return parts.join('.');
	}
	for (int i = 0; i + 1 < b.size(); i += 2)
		parts << QString::number(((unsigned char)b[i] << 8) |
					(unsigned char)b[i + 1], 16);
	return parts.join(':');
}

QByteArray NameForm::unmapped(const QByteArray &b)
{
	return b.size() == 16 && b.startsWith(QByteArray(10, 0) +
			QByteArray(2, (char)0xff)) ? b.mid(12) : b;
}

/* The host of a URI: a name, an IPv4 address in its usual spelling or an
 * IPv6 address in brackets */
static NameForm uriHost(const QString &host)
{
	static const char *const v4 =
		"((25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\\.(?=.)|$)){4}";
	NameForm f;
	if (host.startsWith('[')) {
		ASN1_OCTET_STRING *a = full("\\[[0-9A-Fa-f:.]+\\]", host) ?
			a2i_IPADDRESS(CCHAR(host.mid(1, host.size() - 2))) :
			nullptr;
		QByteArray ip;
		if (a)
			ip = QByteArray((const char *)ASN1_STRING_get0_data(a),
					ASN1_STRING_get_length(a));
		ASN1_OCTET_STRING_free(a);
		ERR_clear_error();
		if (ip.size() != 16)
			return refused(tr("its host is no IPv6 address"));
		ip = NameForm::unmapped(ip);
		f.host = NameForm::ipText(ip);
		if (ip.size() == 16)
			f.host = "[" + f.host + "]";
		return f;
	}
	if (full(v4, host)) {
		f.host = host;
		return f;
	}
	/* 0x0a000001 is an address for many readers */
	if (full("0[xX][0-9A-Fa-f]*", host.section('.', -1)))
		return refused(tr("its host is an unusual spelling of an address"));
	/* a registered name may have an underscore (Windows, PLC names), a
	 * dNSName may not */
	NameForm h = NameForm::ofHost(QString(host).replace('_', 'x'));
	if (h.ok())
		h.host = host.toLower();
	return h;
}

NameForm NameForm::ofUri(const QString &uri, bool prefix)
{
	/* scheme, then the characters of RFC 3986 only */
	if (!full("[A-Za-z][A-Za-z0-9+.-]*:"
		"([A-Za-z0-9._~:/?#\\[\\]@!$&'()*+,;=-]|%[0-9A-Fa-f]{2})*", uri))
		return refused(tr("it has a character that no URI has, or no scheme"));
	QString scheme = uri.section(':', 0, 0).toLower();
	QString rest = uri.section(':', 1);
	for (int i = rest.indexOf('%'); i >= 0; i = rest.indexOf('%', i + 3)) {
		int c = rest.mid(i + 1, 2).toInt(nullptr, 16);
		if (c < 0x20 || c == 0x7f || c == '\\' ||
		    c == '/' || c == ':' || c == '?' || c == '#' || (c < 0x7f &&
		    full("[A-Za-z0-9._~-]", QString(QChar(c)))))
			return refused(tr("it has the percent-encoded character %1")
					.arg(rest.mid(i, 3)));
		rest.replace(i, 3, rest.mid(i, 3).toUpper());
	}

	NameForm f;
	/* the default port says nothing, a reader adds it */
	static const struct {
		const char *scheme;
		const char *port;
	} withHost[] = {
		{ "http", "80" }, { "https", "443" }, { "ws", "80" },
		{ "wss", "443" }, { "ftp", "21" }, { "opc.tcp", "4840" },
		{ "opc.https", "443" }, { "opc.wss", "443" },
	};
	QString defaultPort;
	for (const auto &w : withHost)
		if (scheme == w.scheme)
			defaultPort = w.port;

	QString authority;
	if (rest.startsWith("//")) {
		int end = 2;
		while (end < rest.size() && !QString("/?#").contains(rest[end]))
			end++;
		authority = rest.mid(2, end - 2);
		rest = rest.mid(end);
		if (authority.contains('@') || authority.contains('%'))
			return refused(tr("its host has a user part or is percent-encoded"));
		int colon = authority.indexOf(':', authority.lastIndexOf(']') + 1);
		QString port = colon < 0 ? QString() : authority.mid(colon + 1);
		if (colon >= 0 && (!full("[1-9][0-9]{0,4}", port) ||
				port.toInt() > 65535))
			return refused(tr("its port is not valid"));
		QString host = colon < 0 ? authority : authority.left(colon);
		bool open = prefix && authority.isEmpty() && rest.isEmpty();
		if (host.isEmpty() && !open &&
		    (colon >= 0 || !defaultPort.isEmpty()))
			return refused(tr("it has no host"));
		if (!host.isEmpty()) {
			NameForm h = uriHost(host);
			if (!h.ok())
				return h;
			f.host = h.host;
			/* an empty path is "/"; a prefix may end before it, but
			 * one that names a port ends with this port */
			if (!rest.startsWith('/') && !(prefix &&
					rest.isEmpty() && port.isEmpty()))
				rest.prepend('/');
		}
		authority = "//" + f.host + (port.isEmpty() ||
				port == defaultPort ? QString() : ":" + port);
	} else if (!defaultPort.isEmpty() && !(prefix && rest.isEmpty())) {
		/* https:evil.org is https://evil.org for many readers */
		return refused(tr("it has no host"));
	}
	if (!full("[^#\\[\\]]*(#[^#\\[\\]]*)?", rest))
		return refused(tr("it has a bracket or a second # after the host"));
	QString path = rest.section('#', 0, 0).section('?', 0, 0);
	for (const QString &segment : path.split('/'))
		if (segment == "." || segment == "..")
			return refused(tr("its path has the segment '%1'").arg(segment));
	/* RFC 8141 3.1: the namespace identifier ignores the case */
	if (scheme == "urn") {
		int end = rest.indexOf(':');
		rest = rest.left(end).toLower() + (end < 0 ? QString() : rest.mid(end));
	}
	f.text = scheme + ":" + authority + rest;
	return f;
}

NameForm NameForm::ofEmail(const QString &email)
{
	if (email.count('@') != 1)
		return refused(tr("it is not one mailbox and one host"));
	QString local = email.section('@', 0, 0);
	if (!full("[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+"
		"(\\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*", local))
		return refused(tr("its mailbox is quoted or has a character no mailbox has"));
	NameForm f = ofHost(email.section('@', 1));
	if (f.ok())
		f.text = local + "@" + f.host;
	return f;
}

QString NameForm::dnText(const ASN1_STRING *value)
{
	unsigned char *utf8 = nullptr;
	int len = ASN1_STRING_to_UTF8(&utf8, value);
	if (len < 0) {
		ERR_clear_error();
		return QString(QChar::ReplacementCharacter);
	}
	/* QString::fromUtf8() drops a leading U+FEFF: a character in front.
	 * With the size: Qt 5 ends a QByteArray at the first NUL */
	QByteArray b = "x" + QByteArray((char *)utf8, len);
	OPENSSL_free(utf8);
	return QString::fromUtf8(b.constData(), b.size()).mid(1);
}

NameForm NameForm::ofDn(const QString &value)
{
	for (uint c : value.toUcs4()) {
		bool bad = c == 0xfffd;
		switch (QChar::category(c)) {
		case QChar::Other_Control:
		case QChar::Other_Format:
		case QChar::Other_Surrogate:
		case QChar::Other_PrivateUse:
		case QChar::Other_NotAssigned:
		case QChar::Separator_Line:
		case QChar::Separator_Paragraph:
			bad = true;
			break;
		/* no-break space and the like */
		case QChar::Separator_Space:
			bad = c != ' ';
			break;
		default:
			break;
		}
		/* invisible letters and marks (Default_Ignorable_Code_Point) */
		bad |= c == 0x34f || c == 0x115f || c == 0x1160 ||
			c == 0x2800 || c == 0x3164 || c == 0xffa0 ||
			c == 0x17b4 || c == 0x17b5 || (c >= 0x180b && c <= 0x180f) ||
			(c >= 0xfe00 && c <= 0xfe0f) || (c >= 0xe0100 && c <= 0xe01ef);
		if (bad)
			return refused(tr("it has the character U+%1")
				.arg(c, 4, 16, QChar('0')));
	}
	if (value != value.normalized(QString::NormalizationForm_C))
		return refused(tr("it is not in the Unicode form NFC"));
	if (value != value.simplified())
		return refused(tr("it has leading, trailing or doubled spaces"));
	NameForm f;
	f.text = value;
	return f;
}
