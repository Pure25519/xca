/* vi: set sw=4 ts=4:
 *
 * The indexed certificate columns of the inventory filters (BTD-162).
 *
 * cert_index holds per certificate what a filter compares and the certs
 * table does not have: notBefore and notAfter (UTC seconds since the
 * epoch), the key type (keytype names, BTD-237, else OpenSSL's) and size,
 * and the subject in RFC 4514 form; cert_san one row per subjectAltName
 * entry (type dns, ip, email or uri, value as written). Both are derived
 * data of the certificate: store() writes them in the transaction that
 * stores the certificate, pki_x509::deleteSqlData() removes them.
 *
 * Certificates without a row come from a database before bxc_schema 6 or
 * from a build that does not know the tables (an older fork build,
 * upstream XCA). backfill() writes their rows after the open, a batch of
 * certificates per transaction, so a large database is never locked for
 * long.
 */

#ifndef __CERT_INDEX_H
#define __CERT_INDEX_H

#include <QSqlError>
#include <QString>

class pki_x509;

namespace CertIndex {

/* 31-bit hash of a text a filter matches exactly (subject, SAN value) */
qint64 hash(const QString &text);
/* The rows of cert (its item id must be set); replaces existing ones */
QSqlError store(const pki_x509 *cert);
/* The number of certificates without a cert_index row */
int missing();
/* Writes the rows of the certificates without one, batchSize per
 * transaction; the number written, and in *batches the transactions */
int backfill(int batchSize = 500, int *batches = nullptr);

}

#endif
