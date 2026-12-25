/* vi: set sw=4 ts=4:
 *
 * Encodings of Merkle Tree Certificates,
 * draft-ietf-plants-merkle-tree-certs-09 sections 5.1, 5.2.1, 5.3.1,
 * 5.5 and 6.2, with the trust anchor IDs of
 * draft-ietf-tls-trust-anchor-ids-08 section 4 (BTD-336). Experimental.
 *
 * Pure functions on bytes: no database, no key, no OpenSSL object
 * registration. Every decoder takes untrusted input: it checks each
 * length before it reads, does not recurse, and accepts only the whole
 * input in its one canonical encoding. A function that returns bool
 * returns false for input it rejects and, if "error" is given, says why
 * there; the output is then unspecified.
 */

#ifndef __MTC_FORMAT_H
#define __MTC_FORMAT_H

#include <cstdint>

#include <QByteArray>
#include <QList>
#include <QString>

#include "mtc_tree.h"

namespace mtc
{

/* The one place that names the version of the draft */
constexpr const char *draftVersion = "09";
constexpr const char *draftName =
		"draft-ietf-plants-merkle-tree-certs-09";

/* id-alg-mtcProof (section 6.2) */
constexpr const char *oidAlgMtcProof = "1.3.6.1.5.5.7.6.67";
/* id-pe-mtcCertificationAuthority-SHA256 (section 5.5) */
constexpr const char *oidPeMtcCaSha256 = "1.3.6.1.5.5.7.1.38";
/* id-rdna-trustAnchorID (trust anchor IDs, section 4.1) */
constexpr const char *oidRdnaTrustAnchorId = "1.3.6.1.5.5.7.25.3";

constexpr int maxTrustAnchorIdSize = 32;
constexpr int maxLogEntrySize = 65535;
constexpr uint64_t maxLogNumber = 65535;
/* A log holds at most 2^48-1 entries (section 5.2) */
constexpr uint64_t maxLogIndex = (uint64_t{1} << 48) - 2;

/*
 * Trust anchor IDs. The binary form is the contents octets of the
 * relative OID below 1.3.6.1.4.1, 1 to 32 bytes; the ASCII form is the
 * dotted decimal notation. Components above 2^64-1 are rejected.
 */
bool trustAnchorIdFromAscii(const QString &ascii, QByteArray &id);
bool trustAnchorIdToAscii(const QByteArray &id, QString &ascii);

/* {caID logs(0) logNumber} (section 5.2) */
bool logId(const QByteArray &caId, uint64_t logNumber, QByteArray &id);

/* The DER Name that stands for a CA ID: one RDN with the attribute
 * id-rdna-trustAnchorID, its value a RELATIVE-OID (section 5.1) */
bool caIdName(const QByteArray &caId, QByteArray &der);
bool parseCaIdName(const QByteArray &der, QByteArray &caId);

/* Serial number (log_number << 48) | index (section 6.2) */
bool serialNumber(uint64_t logNumber, uint64_t index, uint64_t &serial);
bool splitSerialNumber(uint64_t serial, uint64_t &logNumber, uint64_t &index);
/* The serial as DER INTEGER, 7 to 9 contents octets */
QByteArray derInteger(uint64_t value);

/*
 * Log entries (section 5.2.1)
 */
struct Extension
{
	uint16_t type{};
	QByteArray data{};
};

struct LogEntry
{
	static constexpr uint16_t nullEntry = 0;
	static constexpr uint16_t tbsCertEntry = 1;

	QList<Extension> extensions{};
	uint16_t type{ nullEntry };
	/* tbs_cert_entry_data, or the body of an unknown type */
	QByteArray data{};

	bool isKnownType() const
	{
		return type == nullEntry || type == tbsCertEntry;
	}
	/* What a CA cosigner may sign (section 5.4). No extension type
	 * is defined yet, so every extension is unknown. */
	bool isRecognized() const
	{
		return isKnownType() && extensions.isEmpty();
	}
};

/* MTCLogEntry. Entries above 65535 bytes are refused. */
bool encodeLogEntry(const LogEntry &entry, QByteArray &out,
				QString *error = nullptr);
bool decodeLogEntry(const QByteArray &in, LogEntry &entry,
				QString *error = nullptr);

/*
 * TBSCertificateLogEntry. The members hold complete DER elements (tag,
 * length, contents), empty for an absent optional field. "version" is
 * the [0] EXPLICIT element, absent for v1.
 */
struct TbsCertEntry
{
	QByteArray version{};
	QByteArray issuer{};
	QByteArray validity{};
	QByteArray subject{};
	QByteArray subjectPublicKeyAlgorithm{};
	QByteArray subjectPublicKeyInfoHash{};
	QByteArray issuerUniqueId{};
	QByteArray subjectUniqueId{};
	QByteArray extensions{};
};

/* Sets the two public key fields from a DER SubjectPublicKeyInfo: the
 * algorithm is copied unchanged, the hash is SHA-256 over all of it. */
bool setSubjectPublicKey(TbsCertEntry &entry, const QByteArray &spki,
				QString *error = nullptr);
/* tbs_cert_entry_data: the fields one after the other, without the
 * outer SEQUENCE header */
bool encodeTbsCertEntry(const TbsCertEntry &entry, QByteArray &data,
				QString *error = nullptr);
bool decodeTbsCertEntry(const QByteArray &data, TbsCertEntry &entry,
				QString *error = nullptr);

/* The certificate of section 6.2 from tbs_cert_entry_data, the subject's
 * SubjectPublicKeyInfo, the serial number and the encoded MTCProof.
 * Refuses a key that does not fit the entry. */
bool buildCertificate(const QByteArray &entryData, const QByteArray &spki,
				uint64_t serial, const QByteArray &proof,
				QByteArray &certificate,
				QString *error = nullptr);

/* CosignedSubtree, the message a cosigner signs (section 5.3.1). A
 * non-zero timestamp requires start = 0. */
bool cosignedSubtree(const QByteArray &cosignerId, uint64_t timestamp,
				const QByteArray &logIdentifier,
				uint64_t start, uint64_t end,
				const QByteArray &subtreeHash,
				QByteArray &message,
				QString *error = nullptr);

/*
 * MTCProof (section 6.2). The decoder checks the structure; whether
 * [start, end) is a subtree and the signatures are valid is for the
 * verifier (section 7.2).
 *
 * The decoder takes every cosigner ID the wire type holds, 1 to 255
 * bytes: an unknown cosigner is ignored, not fatal (BTD-337). The
 * encoder writes trust anchor IDs only, 1 to 32 bytes.
 */
struct Cosignature
{
	QByteArray cosignerId{};
	QByteArray signature{};
};

struct MtcProof
{
	QList<Extension> extensions{};
	uint64_t start{};
	uint64_t end{};
	HashList inclusionProof{};
	/* ordered by cosigner ID, shorter first, then bytewise */
	QList<Cosignature> signatures{};
};

/* The order of section 6.2: true if a comes before b */
bool cosignerIdLess(const QByteArray &a, const QByteArray &b);

bool encodeMtcProof(const MtcProof &proof, QByteArray &out,
				QString *error = nullptr);
bool decodeMtcProof(const QByteArray &in, MtcProof &proof,
				QString *error = nullptr);

/*
 * The CA extension (section 5.5)
 */
struct CaParameters
{
	/* DER AlgorithmIdentifier of the CA cosigner's signature */
	QByteArray sigAlg{};
	uint64_t minSerial{};
	uint64_t maxSerial{};
};

/* The extension value, MTCCertificationAuthority */
bool encodeCaParameters(const CaParameters &params, QByteArray &der,
				QString *error = nullptr);
bool decodeCaParameters(const QByteArray &der, CaParameters &params,
				QString *error = nullptr);
/* The whole critical Extension with that value */
bool encodeCaExtension(const CaParameters &params, QByteArray &der,
				QString *error = nullptr);

}

#endif
