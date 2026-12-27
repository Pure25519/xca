/* vi: set sw=4 ts=4:
 *
 * The normal form of a name (BTD-347): one per name type, used by the
 * syntax check of every dNSName (IssuanceChecks::names()) and by the name
 * policies (Policy::check()) for deny and allow rules alike. Two spellings
 * of one name have the same form; a name that has no clean one is not
 * repaired, NameForm::why says why and the caller refuses it. The form is
 * for comparing only, the certificate keeps the name as requested.
 *
 * host:  lower-case A-labels, checked like a dNSName; a Unicode host gives
 *        the form of its A-labels, unless IDNA would map or drop characters
 * uri:   the characters of RFC 3986; scheme, host and URN namespace in lower
 *        case, percent-encoding in upper case, no default port, "/" for an
 *        empty path. Refused: user part, percent-encoded letters, digits,
 *        control characters, backslash, slash, colon, ? or #, dot segments, an address or port in
 *        an unusual spelling
 * email: an unquoted local part and the host as above
 * dn:    a value without control, format or other invisible characters, in
 *        NFC, without leading, trailing or doubled spaces
 */

#ifndef __NAME_FORM_H
#define __NAME_FORM_H

#include <QByteArray>
#include <QString>

#include <openssl/asn1.h>

struct NameForm
{
	QString text{};
	/* of a URI or an e-mail address: its host, empty if it has none */
	QString host{};
	/* null when the name has a normal form */
	QString why{};

	bool ok() const
	{
		return why.isNull();
	}

	/* A dNSName as RFC 5280 4.2.1.6 wants it, wildcard included: why it
	 * is not, or a null string */
	static QString dnsError(const QString &name);

	/* name may start with a wildcard label if the caller allows it */
	static NameForm ofHost(const QString &name, bool wildcard = false);
	/* prefix: the start of a URI, as a prefix rule has it */
	static NameForm ofUri(const QString &uri, bool prefix = false);
	static NameForm ofEmail(const QString &email);
	static NameForm ofDn(const QString &value);
	/* A DN value of a certificate or request for ofDn(): every character
	 * of it, a leading U+FEFF too, which x509name::getEntry() drops; one
	 * that does not decode becomes U+FFFD, which has no normal form */
	static QString dnText(const ASN1_STRING *value);

	/* 192.0.2.10 or 2001:db8:0:0:0:0:0:1 */
	static QString ipText(const QByteArray &address);
	/* An IPv4-mapped IPv6 address is the IPv4 address */
	static QByteArray unmapped(const QByteArray &address);
};

#endif
