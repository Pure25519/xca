/* vi: set sw=4 ts=4:
 *
 * Inventory filter columns (BTD-162), see cert_index.h. Not implemented
 * yet: the red tests of test_service_cert_index run against this.
 */

#include "cert_index.h"

namespace CertIndex {

QSqlError store(const pki_x509 *)
{
	return QSqlError();
}

int missing()
{
	return -1;
}

int backfill(int, int *batches)
{
	if (batches)
		*batches = -1;
	return -1;
}

}
