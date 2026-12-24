/* vi: set sw=4 ts=4:
 *
 * Offline verification of Merkle Tree Certificates (BTD-337). Stub for
 * the red run of the tests: it verifies nothing.
 */

#include "mtc_verify.h"

namespace mtc
{

QString reasonCode(Reason)
{
	return QString();
}

QStringList notChecked()
{
	return QStringList();
}

bool loadCa(const QByteArray &, CaConfig &, QString *)
{
	return false;
}

VerifyResult verifyCertificate(const CaConfig &, const QByteArray &, int64_t)
{
	return VerifyResult();
}

QByteArray certificateBytes(const QByteArray &)
{
	return QByteArray();
}

}
