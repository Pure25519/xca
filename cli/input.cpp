/* vi: set sw=4 ts=4:
 *
 * Input checks of the bxc-pki command line (BTD-41): RFC 4514 subject
 * (rule 12), SAN values (rule 4), RFC 3339 dates and ISO 8601 durations
 * (rule 6), key types. Strict: a value that does not fit is an error,
 * never corrected silently.
 */

#include <QDateTime>
#include <QRegularExpression>

#include <openssl/objects.h>
#include <openssl/x509.h>

#include "lib/dn_text.h"
#include "lib/func.h"
#include "lib/pki_key.h"
#include "lib/x509name.h"
#include "cli.h"

namespace bxcpki {

/* --- RFC 4514 and SAN values: lib/dn_text, as usage errors ------------ */

/* The checks moved to lib/dn_text (BTD-162) throw serviceError; on the
 * command line they stay usage errors (exit code 2) */
template <class F>
static auto asUsage(F check) -> decltype(check())
{
	try {
		return check();
	} catch (usageError &) {
		throw;
	} catch (serviceError &e) {
		usageError u(e.code, e.getString());
		u.details = e.details;
		throw u;
	}
}

x509name parseDn(const QString &dn, const QString &source)
{
	return asUsage([&]() { return dntext::parseDn(dn, source); });
}

QString checkIp(const QString &ip)
{
	return asUsage([&]() { return dntext::checkIp(ip, "--ip"); });
}

QString checkDns(const QString &dns, const QString &option)
{
	return asUsage([&]() { return dntext::checkDns(dns, option); });
}

QString checkUri(const QString &uri, const QString &option)
{
	return asUsage([&]() { return dntext::checkUri(uri, option); });
}

QString checkEmail(const QString &email)
{
	return asUsage([&]() { return dntext::checkEmail(email, "--email"); });
}

/* --- Dates and durations (rule 6) ---------------------------------- */

a1time parseTimestamp(const QString &text, const QString &option)
{
	static const QRegularExpression re(
		"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
		"(Z|[+-][0-9]{2}:[0-9]{2})$");
	QDateTime t;
	QString upper = text.toUpper();
	if (re.match(upper).hasMatch())
		t = QDateTime::fromString(upper, Qt::ISODate);
	if (!t.isValid())
		throw usageError("invalid_value", QObject::tr(
			"--%1 '%2' is no RFC 3339 date-time with seconds and "
			"zone, e.g. 2026-10-29T12:00:00Z").arg(option).arg(text));
	return a1time(t.toUTC());
}

IsoDuration parseDuration(const QString &text, const QString &option)
{
	QString why;
	IsoDuration d = IsoDuration::parse(text, &why);
	if (!d.isValid())
		throw usageError("invalid_value",
			QString("--%1: %2").arg(option).arg(why));
	return d;
}

} // namespace bxcpki
