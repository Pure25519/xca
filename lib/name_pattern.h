/* vi: set sw=4 ts=4:
 *
 * A registered name pattern of an enrollment registration (BTD-356). No
 * regular expression: '*' is the only special character and the whole
 * value must match. Both sides are compared in their normal form
 * (lib/name_form.h); a value without one matches nothing, a pattern without
 * one is refused. At most 8 '*' and 1024 characters.
 *
 * uri:   '*' is one or more of A-Z a-z 0-9 . _ ~ -, not in the scheme, the
 *        host or the URN namespace. A pattern without '*' matches only the
 *        same bytes
 * host:  '*' is exactly one whole label; a wildcard value never matches
 * ip:    an address, a network as address/prefix, or an IPv4 address with
 *        '*' for whole numbers
 * email: exact only
 */

#ifndef __NAME_PATTERN_H
#define __NAME_PATTERN_H

#include <QByteArray>
#include <QString>

class NamePattern
{
	enum Kind { none, uri, host, ip, email };

	/* none: refused or never parsed, it matches nothing */
	Kind kind{ none };
	QString text{};
	/* of an IP pattern: the address and the bits that count */
	QByteArray net{};
	QByteArray mask{};

  public:
	/* why the pattern was refused, null otherwise */
	QString why{};

	bool ok() const
	{
		return kind != none;
	}

	static NamePattern ofUri(const QString &pattern);
	static NamePattern ofHost(const QString &pattern);
	static NamePattern ofIp(const QString &pattern);
	static NamePattern ofEmail(const QString &pattern);

	/* It matches every name of its kind: '*' for a host (a name of so
	 * many labels), a network of all addresses */
	bool any() const;
	/* value: as the request has it, an IP address as text */
	bool matches(const QString &value) const;
	/* false: no value matches both URI patterns, told by the text before
	 * the first and after the last '*' */
	bool meets(const NamePattern &other) const;
};

#endif
