/* vi: set sw=4 ts=4:
 *
 * Name patterns of enrollment registrations (BTD-356), see name_pattern.h.
 */

#include "name_pattern.h"

#include <QCoreApplication>
#include <QStringList>

#include <openssl/err.h>
#include <openssl/x509v3.h>

#include "base.h"
#include "name_form.h"

static QString tr(const char *text)
{
	return QCoreApplication::translate("NamePattern", text);
}

static NamePattern refused(const QString &why)
{
	NamePattern p;
	p.why = why;
	return p;
}

/* The limits of every pattern, they bound the work of a match */
static QString limits(const QString &pattern)
{
	if (pattern.size() > 1024)
		return tr("it is longer than 1024 characters");
	if (pattern.count('*') > 8)
		return tr("it has more than 8 '*'");
	return QString();
}

/* The bytes of an address, empty if the text is none. a2i_IPADDRESS()
 * alone accepts trailing text and reads 010 as 10 */
static QByteArray address(const QString &text)
{
	for (QChar c : text)
		if (!QString("0123456789abcdefABCDEF:.").contains(c))
			return QByteArray();
	ASN1_OCTET_STRING *a = a2i_IPADDRESS(CCHAR(text));
	if (!a) {
		ERR_clear_error();
		return QByteArray();
	}
	QByteArray b((const char *)ASN1_STRING_get0_data(a),
			ASN1_STRING_get_length(a));
	ASN1_OCTET_STRING_free(a);
	/* an IPv4 part only in its usual spelling */
	if (text.contains('.') &&
	    NameForm::ipText(b.right(4)) != text.section(':', -1))
		return QByteArray();
	return b;
}

/* What '*' covers in a URI: no delimiter and no percent-encoding */
static bool starTakes(QChar c)
{
	return c.unicode() < 128 &&
		(c.isLetterOrNumber() || QString("._~-").contains(c));
}

/* reach[i]: the pattern read so far matches the first i characters. Work is
 * pattern length times value length, whatever the value is */
static bool glob(const QString &pattern, const QString &value)
{
	int n = value.size();
	QByteArray reach(n + 1, 0);
	reach[0] = 1;
	for (QChar p : pattern) {
		QByteArray next(n + 1, 0);
		for (int i = 1; i <= n; i++) {
			QChar c = value[i - 1];
			next[i] = p == '*' ?
				starTakes(c) && (reach.at(i - 1) || next.at(i - 1)) :
				c == p && reach.at(i - 1);
		}
		reach = next;
	}
	return reach.at(n);
}

NamePattern NamePattern::ofUri(const QString &pattern)
{
	QString why = limits(pattern);
	if (!why.isNull())
		return refused(why);

	/* the parts that say who is meant */
	QString scheme = pattern.section(':', 0, 0);
	QString rest = pattern.section(':', 1);
	QString fixed;
	if (rest.startsWith("//")) {
		int end = 2;
		while (end < rest.size() && !QString("/?#").contains(rest[end]))
			end++;
		fixed = rest.left(end);
	} else if (!scheme.compare("urn", Qt::CaseInsensitive)) {
		fixed = rest.section(':', 0, 0);
	}
	if (scheme.contains('*') || fixed.contains('*'))
		return refused(tr("'*' is not allowed in the scheme, the host "
				"or the URN namespace"));

	/* '*' is a URI character: the normal form keeps it */
	NameForm f = NameForm::ofUri(pattern);
	if (!f.ok())
		return refused(f.why);
	NamePattern p;
	p.kind = uri;
	p.text = pattern.contains('*') ? f.text : pattern;
	return p;
}

NamePattern NamePattern::ofHost(const QString &pattern)
{
	QString why = limits(pattern);
	if (!why.isNull())
		return refused(why);

	/* a letter stands in for '*' while the name is normalised */
	QStringList labels = pattern.split('.');
	QList<int> stars;
	for (int i = 0; i < labels.size(); i++) {
		if (labels[i] == "*") {
			stars << i;
			labels[i] = "x";
		} else if (labels[i].contains('*')) {
			return refused(tr("'*' stands for a whole label only"));
		}
	}
	NameForm f = NameForm::ofHost(labels.join('.'));
	if (!f.ok())
		return refused(f.why);
	labels = f.text.split('.');
	for (int i : stars)
		labels[i] = "*";
	NamePattern p;
	p.kind = host;
	p.text = labels.join('.');
	return p;
}

NamePattern NamePattern::ofIp(const QString &pattern)
{
	QString why = limits(pattern);
	if (!why.isNull())
		return refused(why);

	const QString invalid = tr("it is no IP address, network or IPv4 pattern");
	NamePattern p;
	p.kind = ip;
	if (pattern.contains('/')) {
		QString length = pattern.section('/', 1);
		int bits = length.toInt();
		p.net = address(pattern.section('/', 0, 0));
		if (p.net.isEmpty() || length != QString::number(bits) ||
		    bits < 0 || bits > 8 * p.net.size())
			return refused(invalid);
		p.mask = QByteArray(p.net.size(), 0);
		for (int i = 0; i < bits; i++)
			p.mask[i / 8] = p.mask.at(i / 8) | (0x80 >> (i % 8));
	} else {
		QStringList parts = pattern.split('.');
		QList<int> stars;
		for (int i = 0; i < parts.size(); i++) {
			if (parts[i] == "*") {
				stars << i;
				parts[i] = "0";
			}
		}
		p.net = address(parts.join('.'));
		if (p.net.isEmpty() || (!stars.isEmpty() && p.net.size() != 4))
			return refused(invalid);
		p.mask = QByteArray(p.net.size(), (char)0xff);
		for (int i : stars)
			p.mask[i] = 0;
	}
	/* an IPv4-mapped address or network is the IPv4 one, as in the
	 * name policies */
	if (NameForm::unmapped(p.net).size() != p.net.size() &&
	    p.mask.left(12) == QByteArray(12, (char)0xff)) {
		p.net = p.net.mid(12);
		p.mask = p.mask.mid(12);
	}
	return p;
}

NamePattern NamePattern::ofEmail(const QString &pattern)
{
	QString why = limits(pattern);
	if (!why.isNull())
		return refused(why);
	if (pattern.contains('*'))
		return refused(tr("a mailbox has no pattern"));
	NameForm f = NameForm::ofEmail(pattern);
	if (!f.ok())
		return refused(f.why);
	NamePattern p;
	p.kind = email;
	p.text = f.text;
	return p;
}

bool NamePattern::any() const
{
	if (kind == host)
		return text.count('*') == text.count('.') + 1;
	return kind == ip && mask.count('\0') == mask.size();
}

bool NamePattern::matches(const QString &value) const
{
	switch (kind) {
	case uri: {
		NameForm f = NameForm::ofUri(value);
		if (!f.ok())
			return false;
		/* an exact URI is the same bytes, as the certificate gets them */
		return text.contains('*') ? glob(text, f.text) : value == text;
	}
	case host: {
		/* refuses a wildcard value */
		NameForm f = NameForm::ofHost(value);
		if (!f.ok())
			return false;
		QStringList want = text.split('.'), got = f.text.split('.');
		if (want.size() != got.size())
			return false;
		for (int i = 0; i < want.size(); i++)
			if (want[i] != "*" && want[i] != got[i])
				return false;
		return true;
	}
	case ip: {
		QByteArray b = NameForm::unmapped(address(value));
		if (b.size() != net.size())
			return false;
		for (int i = 0; i < b.size(); i++)
			if ((b.at(i) ^ net.at(i)) & mask.at(i))
				return false;
		return true;
	}
	case email: {
		NameForm f = NameForm::ofEmail(value);
		return f.ok() && f.text == text;
	}
	case none:
		break;
	}
	return false;
}

bool NamePattern::meets(const NamePattern &other) const
{
	if (kind != uri || other.kind != uri)
		return false;
	if (!text.contains('*'))
		return other.matches(text);
	if (!other.text.contains('*'))
		return matches(other.text);
	QString a = text.section('*', 0, 0), b = other.text.section('*', 0, 0);
	QString c = text.section('*', -1), d = other.text.section('*', -1);
	return (a.startsWith(b) || b.startsWith(a)) &&
		(c.endsWith(d) || d.endsWith(c));
}
