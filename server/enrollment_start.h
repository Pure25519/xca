/* vi: set sw=4 ts=4:
 *
 * What xca-server checks for the enrollment once the database is open
 * (BTD-356). On the DB worker only.
 */

#ifndef __SERVER_ENROLLMENT_START_H
#define __SERVER_ENROLLMENT_START_H

#include <QJsonArray>

namespace xcaserver {

class Config;

/* A role must name a client certificate also by its sha256 if the issuer is
 * a CA of an enabled enrollment alias: a device could enroll the subject of
 * an administrator there. Throws ConfigError role_needs_sha256. Also for
 * every reload. */
void checkEnrollmentRoles(const Config &config);

/* The CAs that cannot sign, because nobody types a password or a PIN in the
 * server: {ca_id, ca_name, code} with a code of
 * IssuerState::signingObstacle(). One entry per issuer, its current
 * generation. A CA without a private key is named only if an enabled alias
 * uses it; the certificate of a foreign CA is no fault. */
QJsonArray casThatCannotSign();

}

#endif
