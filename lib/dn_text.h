/* vi: set sw=4 ts=4:
 *
 * Text input of distinguished names and SAN values, shared by the bxc-pki
 * command line and xca-server (BTD-41, in the lib since BTD-162). Every
 * check throws serviceError with the code named here; the command line
 * turns it into a usage error (exit code 2). source names where the text
 * comes from (an option, a JSON pointer, a query parameter) and starts the
 * message.
 */

#ifndef __DN_TEXT_H
#define __DN_TEXT_H

#include <QString>

#include "x509name.h"

namespace dntext {

/* RFC 4514 distinguished name; order kept, multi-valued RDNs (+),
 * UTF8String for directory strings; invalid_subject. A source starting
 * with '/' (a JSON pointer) gets a ':' after it. */
x509name parseDn(const QString &rfc4514, const QString &source);
/* The DN of a certificate to search for, which need not follow the rules
 * for new names: no check of the string types (every value becomes a
 * UTF8String), an empty value and the hex form (#...) of a string are
 * fine. Compare x509name::searchText(); invalid_subject */
x509name parseSearchDn(const QString &rfc4514, const QString &source);
/* Strict checks of the SAN values: invalid_ip, invalid_dns, invalid_uri,
 * invalid_email; the value is returned as given */
QString checkIp(const QString &ip, const QString &source);
QString checkDns(const QString &dns, const QString &source);
QString checkUri(const QString &uri, const QString &source);
QString checkEmail(const QString &email, const QString &source);
/* The canonical text of a checked address: IPv4 as given, IPv6 by
 * RFC 5952 (lower case, no leading zeros, the longest zero run as ::) */
QString canonicalIp(const QString &ip, const QString &source);
/* The text of the 4 or 16 bytes of an iPAddress (RFC 5952 for IPv6) */
QString ipText(const unsigned char *bytes, int len);

}

#endif
