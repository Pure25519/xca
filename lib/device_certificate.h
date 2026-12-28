/* vi: set sw=4 ts=4:
 *
 * Does a client certificate authenticate a device? Decided for each
 * request, not in the TLS handshake (BTD-357): EST renewal and the
 * enrollment under the write lock ask the same function.
 */

#ifndef __DEVICE_CERTIFICATE_H
#define __DEVICE_CERTIFICATE_H

#include <QByteArray>
#include <QString>

class pki_x509;

class DeviceCertificate
{
  public:
	/* The certificate in the database; nullptr if it does not count */
	pki_x509 *cert{};
	/* Why it does not count:
	 * unknown         not byte for byte among the certificates this
	 *                 process has loaded, or not signed
	 *                 by a CA whose private key is here; also
	 *                 self-signed
	 * expired         not valid now, also before its start
	 * not_end_entity  a CA certificate
	 * key_usage       a key usage without digitalSignature, or an
	 *                 extension that cannot be read
	 * revoked         for any reason
	 * issuer_revoked  a CA above it is revoked: each CA in the database
	 *                 that certified one of the generations of the CA
	 *                 below. Superseded certificates of these CAs do
	 *                 not count while others replace them up to the top
	 * An expired CA is no reason. The extended key usage is not looked
	 * at: a device renews a certificate for serverAuth with that
	 * certificate. */
	QString reason{};

	/* der: the certificate TLS has proved the private key of. Throws
	 * serviceError database_damaged while a row of the revocations or a
	 * CA above it cannot be read, never taken for "not revoked"; also
	 * other errors of the database. The certificate and the revocations are
	 * read from the tables at each call, the CAs and their keys are those
	 * in memory. For an issuance call it inside the write transaction. */
	static DeviceCertificate check(const QByteArray &der);
	/* ca or a CA above it is revoked, as for issuer_revoked. Rows of the
	 * revocations that cannot be read are not seen: the caller refuses
	 * them */
	static bool issuerRevoked(pki_x509 *ca);
};

#endif
