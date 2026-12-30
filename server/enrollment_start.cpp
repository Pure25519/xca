/* vi: set sw=4 ts=4:
 *
 * What xca-server checks for the enrollment once the database is open
 * (BTD-356), see enrollment_start.h.
 */

#include "enrollment_start.h"

#include <QDebug>
#include <QJsonObject>
#include <QObject>
#include <QSet>
#include <QString>

#include "lib/database_model.h"
#include "lib/enrollment.h"
#include "lib/enrollment_rules.h"
#include "lib/exception.h"
#include "lib/issuance.h"
#include "lib/issuer_state.h"
#include "lib/pki_x509.h"

#include "config.h"
#include "tls.h"

namespace xcaserver {

namespace {

/* IssuerState::issuerId() of the CAs of the enabled aliases */
QSet<QString> aliasIssuers()
{
	QSet<QString> issuers;
	for (const Enrollment::Alias &a : Enrollment::aliases()) {
		if (!a.enabled)
			continue;
		try {
			for (const QString &i : AliasRules::fromJson(
					a.protocol, a.document).issuers())
				issuers << i;
		} catch (serviceError &err) {
			/* it issues nothing: every request is refused for the
			 * same reason */
			qWarning() << "Enrollment alias" << a.protocol
				<< a.label << err.getString();
		}
	}
	return issuers;
}

}

void checkEnrollmentRoles(const Config &config)
{
	const QSet<QString> issuers = aliasIssuers();
	if (issuers.isEmpty())
		return;
	/* the text the login compares with ClientCertRule::issuer */
	QSet<QString> names;
	for (pki_x509 *ca : Store.getAll<pki_x509>())
		if (ca->countsAsCA() &&
		    issuers.contains(IssuerState::issuerId(ca)))
			names << rfc4514(X509_get_subject_name(ca->getCert()));

	for (int i = 0; i < config.roles.size(); i++) {
		const QList<ClientCertRule> &certs = config.roles[i].clientCerts;
		for (int k = 0; k < certs.size(); k++) {
			if (!certs[k].sha256.isEmpty() ||
			    !names.contains(certs[k].issuer))
				continue;
			throw ConfigError(QString("/roles/%1/client_certs/%2")
				.arg(i).arg(k), QObject::tr("needs sha256: "
				"devices enroll at the CA '%1', and one could "
				"get a certificate with this subject")
				.arg(certs[k].issuer), "role_needs_sha256");
		}
	}
}

QJsonArray casThatCannotSign()
{
	const QSet<QString> used = aliasIssuers();
	QSet<QString> seen;
	QJsonArray list;
	for (pki_x509 *c : Store.getAll<pki_x509>()) {
		if (!c->countsAsCA())
			continue;
		const QString issuer = IssuerState::issuerId(c);
		if (seen.contains(issuer))
			continue;
		seen << issuer;
		pki_x509 *ca = RenewalSpec::currentGeneration(c);
		const QString code = IssuerState::signingObstacle(ca);
		if (code.isEmpty() ||
		    (code == "no_private_key" && !used.contains(issuer)))
			continue;
		list << QJsonObject {
			{ "ca_id", ca->getSqlItemId().toLongLong() },
			{ "ca_name", ca->getIntName() }, { "code", code } };
	}
	return list;
}

}
