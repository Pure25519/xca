/* vi: set sw=4 ts=4:
 *
 * Offline verification of a Merkle Tree Certificate against one CA
 * certificate, draft-ietf-plants-merkle-tree-certs-09 section 7.2
 * (BTD-337). Experimental. No database, no network, no trusted
 * subtrees: only the CA cosignature is required, so the result gives no
 * transparency.
 *
 * Every input is untrusted except the choice of the CA certificate. A
 * result is valid only if every check ran and succeeded.
 */

#ifndef __MTC_VERIFY_H
#define __MTC_VERIFY_H

#include <cstdint>
#include <memory>
#include <optional>

#include <openssl/types.h>

#include <QByteArray>
#include <QList>
#include <QString>
#include <QStringList>

#include "mtc_format.h"

namespace mtc
{

enum class Reason {
	notDer,
	trailingData,
	unsignedEndEntity,
	wrongSignatureAlgorithm,
	signatureAlgorithmParameters,
	unusedBits,
	proofMalformed,
	serialNegative,
	serialTooLarge,
	logNumberZero,
	issuerMismatch,
	serialOutOfRange,
	entryTooLarge,
	unsupportedAlgorithm,
	caSignatureMissing,
	signatureInvalid,
	unhandledCriticalExtension,
	notYetValid,
	expired
};

/* The code of schemas/mtc-verify.schema.json */
QString reasonCode(Reason reason);

struct CosignerResult
{
	enum Status { notChecked, unknown, valid, invalid };
	QByteArray id{};
	Status status{ notChecked };
};

struct VerifyResult
{
	/* set by one statement only, the last of verifyCertificate() */
	bool valid{ false };
	/* the first check that failed; meaningless when valid */
	Reason reason{ Reason::notDer };
	QString detail{};
	/* magnitude octets; empty if negative or not read */
	QByteArray serial{};
	/* empty if 0 */
	std::optional<uint64_t> logNumber{};
	/* empty if 2^48-1 */
	std::optional<uint64_t> index{};
	/* set once the inclusion proof evaluated */
	std::optional<Subtree> subtree{};
	QByteArray leafHash{};
	/* set once the MTCProof decoded */
	std::optional<QList<CosignerResult> > cosigners{};
};

/* Filled by loadCa(); a default constructed one verifies nothing */
struct CaConfig
{
	QByteArray caId{};
	CaParameters params{};
	/* DER AlgorithmIdentifier of the CA key */
	QByteArray spkiAlgorithm{};
	/* DER Validity of the CA certificate */
	QByteArray validity{};
	std::shared_ptr<X509> cert{};
};

/* "der" is the DER of the CA certificate. False if it is no usable
 * configuration; "error" says why. */
bool loadCa(const QByteArray &der, CaConfig &ca, QString *error = nullptr);

/* "der" is the DER of one certificate, "time" seconds since the epoch.
 * Never throws for bad input. */
VerifyResult verifyCertificate(const CaConfig &ca, const QByteArray &der,
				int64_t time);

/* DER as it is, or the contents of the CERTIFICATE blocks of a PEM
 * file; empty if there is none or a block is broken */
QByteArray certificateBytes(const QByteArray &file);

/* The checks of the draft that are never done, in the order of the
 * result document */
QStringList notChecked();

}

#endif
