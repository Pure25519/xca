/* vi: set sw=4 ts=4:
 *
 * Offline verification of Merkle Tree Certificates,
 * draft-ietf-plants-merkle-tree-certs-09 section 7.2 (BTD-337).
 * Experimental.
 *
 * The received bytes are walked with an own strict reader before OpenSSL
 * parses them, and the log entry hash is computed over those bytes, never
 * over a re-encoding. The entry builder of lib/mtc_format is not used, so
 * that it can later be checked against this verifier.
 *
 * Order of section 7.2: log number (step 5) and issuer (step 6) come
 * before the serial range (step 4). A range belongs to one CA, and log
 * number 0 is always below minSerial, so it could never be reported.
 */

#include "mtc_verify.h"

#include <QSet>
#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include "mtc_der.h"

namespace mtc
{

using namespace der;

namespace
{

/* id-alg-unsigned (RFC 9925), contents octets */
const char oidAlgUnsignedDer[] = "\x2b\x06\x01\x05\x05\x07\x06\x24";
/* the certificate extensions the verifier handles */
const char oidKeyUsageDer[] = "\x55\x1d\x0f";
const char oidSubjectAltNameDer[] = "\x55\x1d\x11";
const char oidBasicConstraintsDer[] = "\x55\x1d\x13";
const char oidExtKeyUsageDer[] = "\x55\x1d\x25";

constexpr uint64_t indexMask = (uint64_t{1} << 48) - 1;

/* The accepted CA cosigner algorithms: signature AlgorithmIdentifier,
 * key AlgorithmIdentifier, digest (nullptr: none). Compared as bytes,
 * so parameters and a curve that does not fit the digest are refused. */
struct Algorithm
{
	const char *signature;
	const char *key;
	const char *digest;
};

const Algorithm algorithms[] = {
	/* ML-DSA-44, -65, -87 */
	{ "300b0609608648016503040311", "300b0609608648016503040311",
		nullptr },
	{ "300b0609608648016503040312", "300b0609608648016503040312",
		nullptr },
	{ "300b0609608648016503040313", "300b0609608648016503040313",
		nullptr },
	/* ecdsa-with-SHA256 with P-256, ecdsa-with-SHA384 with P-384 */
	{ "300a06082a8648ce3d040302",
		"301306072a8648ce3d020106082a8648ce3d030107", "SHA256" },
	{ "300a06082a8648ce3d040303",
		"301006072a8648ce3d020106052b81040022", "SHA384" },
	/* Ed25519 */
	{ "300506032b6570", "300506032b6570", nullptr },
};

struct CertExtension
{
	QByteArray oid{};
	bool critical{};
	QByteArray value{};
};

/* The direct fields of a certificate, each as received */
struct Certificate
{
	QByteArray version{};
	/* contents octets of serialNumber */
	QByteArray serial{};
	QByteArray signature{};
	QByteArray issuer{};
	QByteArray validity{};
	QByteArray subject{};
	QByteArray spki{};
	QByteArray spkiAlgorithm{};
	QByteArray issuerUniqueId{};
	/* everything behind the SPKI up to the end of the TBS */
	QByteArray rest{};
	QByteArray outerAlgorithm{};
	/* contents of signatureValue: unused bits, then the bytes */
	QByteArray signatureValue{};
	QList<CertExtension> extensions{};
	std::shared_ptr<X509> x509{};
};

QByteArray oidBytes(const char *contents)
{
	return QByteArray(contents);
}

QByteArray algorithmIdentifier(const char *oidContents)
{
	return element(tagSequence, element(tagOid, oidBytes(oidContents)));
}

/* The OID of an AlgorithmIdentifier, empty if it has none */
QByteArray algorithmOid(const QByteArray &tlv)
{
	QByteArray body, oid;
	if (!single(tlv, tagSequence, body))
		return QByteArray();
	Reader r(body);
	return r.element(tagOid, oid) ? oid : QByteArray();
}

bool parseExtensions(const QByteArray &tlv, QList<CertExtension> &list,
			QString &why)
{
	QByteArray explicitTag, all, extension, critical;

	if (!single(tlv, tagExtensions, explicitTag) ||
	    !single(explicitTag, tagSequence, all)) {
		why = "extensions";
		return false;
	}
	if (all.isEmpty()) {
		/* Extensions is SIZE (1..MAX) */
		why = "an empty extension list";
		return false;
	}
	Reader r(all);
	/* a set: the number of extensions is the input's choice */
	QSet<QByteArray> seen;
	while (!r.atEnd()) {
		CertExtension e;
		if (!r.element(tagSequence, extension)) {
			why = "extension";
			return false;
		}
		Reader x(extension);
		if (!x.element(tagOid, e.oid)) {
			why = "extension";
			return false;
		}
		if (x.peek() == tagBoolean) {
			/* DER leaves the default FALSE out */
			if (!x.element(tagBoolean, critical) ||
			    critical != QByteArray(1, '\xff')) {
				why = "extension criticality";
				return false;
			}
			e.critical = true;
		}
		if (!x.element(tagOctetString, e.value) || !x.atEnd()) {
			why = "extension value";
			return false;
		}
		if (seen.contains(e.oid)) {
			why = "an extension appears twice";
			return false;
		}
		seen.insert(e.oid);
		list << e;
	}
	return true;
}

/* Strict DER of the outer structure, one certificate and nothing behind
 * it, then OpenSSL's parser over the same bytes. BER deeper inside a
 * field is not judged here: the field is hashed as received. */
bool parseCertificate(const QByteArray &in, Certificate &c, Reason &reason,
			QString &why)
{
	QByteArray cert, tbs, contents, key, spki, extensions;

	reason = Reason::notDer;
	Reader top(in);
	if (!top.element(tagSequence, cert)) {
		why = "Certificate";
		return false;
	}
	if (!top.atEnd()) {
		reason = Reason::trailingData;
		why = "data after the certificate";
		return false;
	}
	Reader outer(cert);
	if (!outer.element(tagSequence, tbs)) {
		why = "tbsCertificate";
		return false;
	}
	if (!outer.element(tagSequence, contents, &c.outerAlgorithm) ||
	    !algorithmOk(c.outerAlgorithm)) {
		why = "signatureAlgorithm";
		return false;
	}
	if (!outer.element(tagBitString, c.signatureValue) || !outer.atEnd()) {
		why = "signatureValue";
		return false;
	}

	Reader r(tbs);
	if (!optionalElement(r, tagVersion, c.version)) {
		why = "version";
		return false;
	}
	if (!r.element(tagInteger, c.serial) || c.serial.isEmpty() ||
	    (c.serial.size() > 1 &&
	     ((c.serial.at(0) == '\0' && !(c.serial.at(1) & 0x80)) ||
	      (c.serial.at(0) == '\xff' && (c.serial.at(1) & 0x80))))) {
		why = "serialNumber";
		return false;
	}
	if (!r.element(tagSequence, contents, &c.signature) ||
	    !algorithmOk(c.signature)) {
		why = "signature";
		return false;
	}
	if (!r.element(tagSequence, contents, &c.issuer)) {
		why = "issuer";
		return false;
	}
	if (!r.element(tagSequence, contents, &c.validity)) {
		why = "validity";
		return false;
	}
	if (!r.element(tagSequence, contents, &c.subject)) {
		why = "subject";
		return false;
	}
	if (!r.element(tagSequence, spki, &c.spki)) {
		why = "subjectPublicKeyInfo";
		return false;
	}
	Reader k(spki);
	if (!k.element(tagSequence, contents, &c.spkiAlgorithm) ||
	    !algorithmOk(c.spkiAlgorithm) ||
	    !k.element(tagBitString, key) || !k.atEnd()) {
		why = "subjectPublicKeyInfo";
		return false;
	}
	QByteArray subjectUniqueId;
	if (!optionalElement(r, tagIssuerUniqueId, c.issuerUniqueId) ||
	    !optionalElement(r, tagSubjectUniqueId, subjectUniqueId) ||
	    !optionalElement(r, tagExtensions, extensions) || !r.atEnd()) {
		why = "tbsCertificate";
		return false;
	}
	c.rest = c.issuerUniqueId + subjectUniqueId + extensions;
	/* RFC 5280 4.1.2: v1 is the DEFAULT and left out, then v2 and
	 * v3; unique IDs from v2 on, extensions in v3 */
	const bool v3 = c.version == QByteArray::fromHex("a003020102");
	if (!c.version.isEmpty() && !v3 &&
	    c.version != QByteArray::fromHex("a003020101")) {
		why = "version";
		return false;
	}
	if (c.version.isEmpty() &&
	    (!c.issuerUniqueId.isEmpty() || !subjectUniqueId.isEmpty())) {
		why = "unique identifier in version 1";
		return false;
	}
	if (!extensions.isEmpty() && !v3) {
		why = "extensions outside version 3";
		return false;
	}
	if (!extensions.isEmpty() &&
	    !parseExtensions(extensions, c.extensions, why))
		return false;

	const unsigned char *begin =
		reinterpret_cast<const unsigned char *>(in.constData());
	const unsigned char *p = begin;
	ERR_set_mark();
	c.x509 = std::shared_ptr<X509>(d2i_X509(nullptr, &p, in.size()),
					X509_free);
	bool ok = c.x509 && p == begin + in.size() &&
		!(X509_get_extension_flags(c.x509.get()) & EXFLAG_INVALID);
	ERR_pop_to_mark();
	if (!ok) {
		why = "OpenSSL refuses the certificate";
		return false;
	}
	return true;
}

QString dottedOid(const QByteArray &contents)
{
	QByteArray tlv = element(tagOid, contents);
	const unsigned char *p =
		reinterpret_cast<const unsigned char *>(tlv.constData());
	char buf[256] = "";

	ERR_set_mark();
	ASN1_OBJECT *o = d2i_ASN1_OBJECT(nullptr, &p, tlv.size());
	if (o)
		OBJ_obj2txt(buf, sizeof buf, o, 1);
	ASN1_OBJECT_free(o);
	ERR_pop_to_mark();
	return buf[0] ? QString::fromLatin1(buf) :
			QString::fromLatin1(contents.toHex());
}

/* -1, 0 or 1 as "time" (a DER Time element) is before, at or after t;
 * -2 if "time" cannot be read */
int compareTime(const QByteArray &time, int64_t t)
{
	const unsigned char *p =
		reinterpret_cast<const unsigned char *>(time.constData());
	int ret = -2;
	struct tm tm;

	ERR_set_mark();
	ASN1_TIME *a = d2i_ASN1_TIME(nullptr, &p, time.size());
	if (a && ASN1_TIME_to_tm(a, &tm) == 1) {
		ret = ASN1_TIME_cmp_time_t(a, static_cast<time_t>(t));
		/* the time is good, t is outside the years an ASN.1
		 * time has: before all of them or after all of them */
		if (ret == -2)
			ret = t < 0 ? 1 : -1;
	}
	ASN1_TIME_free(a);
	ERR_pop_to_mark();
	return ret;
}

/* The two times of a Validity; false if they cannot be read */
bool validityTimes(const QByteArray &validity, QByteArray &notBefore,
			QByteArray &notAfter)
{
	QByteArray body, contents;

	if (!validityOk(validity) || !single(validity, tagSequence, body))
		return false;
	Reader r(body);
	return r.element(r.peek(), contents, &notBefore) &&
		r.element(r.peek(), contents, &notAfter) &&
		compareTime(notBefore, 0) != -2 &&
		compareTime(notAfter, 0) != -2;
}

/* True if "validity" covers "time", both bounds included */
bool checkValidity(const QByteArray &validity, int64_t time, const char *who,
			Reason &reason, QString &detail)
{
	QByteArray notBefore, notAfter;

	detail = who;
	reason = Reason::notDer;
	if (!validityTimes(validity, notBefore, notAfter))
		return false;
	int before = compareTime(notBefore, time);
	int after = compareTime(notAfter, time);
	if (before > 0) {
		reason = Reason::notYetValid;
		return false;
	}
	if (after < 0) {
		reason = Reason::expired;
		return false;
	}
	return true;
}

bool verifySignature(EVP_PKEY *key, const char *digest,
			const QByteArray &message, const QByteArray &signature)
{
	ERR_set_mark();
	std::shared_ptr<EVP_MD_CTX> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
	bool ok = ctx && EVP_DigestVerifyInit_ex(ctx.get(), nullptr, digest,
				nullptr, nullptr, key, nullptr) == 1 &&
		EVP_DigestVerify(ctx.get(),
			reinterpret_cast<const unsigned char *>(
					signature.constData()),
			signature.size(),
			reinterpret_cast<const unsigned char *>(
					message.constData()),
			message.size()) == 1;
	ERR_pop_to_mark();
	return ok;
}

bool refuse(QString *error, const QString &why)
{
	if (error)
		*error = why;
	return false;
}

}

QString reasonCode(Reason reason)
{
	switch (reason) {
	case Reason::notDer: return "not_der";
	case Reason::trailingData: return "trailing_data";
	case Reason::unsignedEndEntity: return "unsigned_end_entity";
	case Reason::wrongSignatureAlgorithm:
		return "wrong_signature_algorithm";
	case Reason::signatureAlgorithmParameters:
		return "signature_algorithm_parameters";
	case Reason::unusedBits: return "unused_bits";
	case Reason::proofMalformed: return "proof_malformed";
	case Reason::serialNegative: return "serial_negative";
	case Reason::serialTooLarge: return "serial_too_large";
	case Reason::logNumberZero: return "log_number_zero";
	case Reason::issuerMismatch: return "issuer_mismatch";
	case Reason::serialOutOfRange: return "serial_out_of_range";
	case Reason::entryTooLarge: return "entry_too_large";
	case Reason::unsupportedAlgorithm: return "unsupported_algorithm";
	case Reason::caSignatureMissing: return "ca_signature_missing";
	case Reason::signatureInvalid: return "signature_invalid";
	case Reason::unhandledCriticalExtension:
		return "unhandled_critical_extension";
	case Reason::notYetValid: return "not_yet_valid";
	case Reason::expired: return "expired";
	}
	return QString();
}

QStringList notChecked()
{
	return { "revocation", "trusted_subtrees", "external_cosigners",
		"ca_certificate_signature", "names", "key_usage" };
}

bool loadCa(const QByteArray &der, CaConfig &ca, QString *error)
{
	Certificate c;
	Reason reason;
	QString why;
	CaConfig out;

	ca = CaConfig();
	if (!parseCertificate(der, c, reason, why))
		return refuse(error, QString("not a DER certificate: %1")
					.arg(why));
	if (!parseCaIdName(c.subject, out.caId))
		return refuse(error, "the subject is no CA ID of at most "
					"32 bytes");

	const CertExtension *mtcExtension = nullptr;
	for (const CertExtension &e : c.extensions) {
		if (e.oid == oidBytes(oidPeMtcCaDer)) {
			mtcExtension = &e;
		} else if (e.critical && e.oid != oidBytes(oidKeyUsageDer) &&
			   e.oid != oidBytes(oidBasicConstraintsDer)) {
			return refuse(error, QString("unhandled critical "
				"extension %1").arg(dottedOid(e.oid)));
		}
	}
	if (!mtcExtension)
		return refuse(error, "no MTC certification authority "
					"extension");
	if (!mtcExtension->critical)
		return refuse(error, "the MTC extension is not critical");
	if (!decodeCaParameters(mtcExtension->value, out.params, &why))
		return refuse(error, QString("MTC extension: %1").arg(why));

	uint32_t flags = X509_get_extension_flags(c.x509.get());
	if (!(flags & EXFLAG_KUSAGE))
		return refuse(error, "no keyUsage extension");
	if (!(X509_get_key_usage(c.x509.get()) & KU_KEY_CERT_SIGN))
		return refuse(error, "keyUsage without keyCertSign");
	if (!(flags & EXFLAG_BCONS))
		return refuse(error, "no basicConstraints extension");
	if (!(flags & EXFLAG_CA))
		return refuse(error, "basicConstraints without cA");
	ERR_set_mark();
	bool hasKey = X509_get0_pubkey(c.x509.get()) != nullptr;
	ERR_pop_to_mark();
	if (!hasKey)
		return refuse(error, "the public key cannot be read");

	QByteArray notBefore, notAfter;
	if (!validityTimes(c.validity, notBefore, notAfter))
		return refuse(error, "the validity cannot be read");

	QByteArray lowestLog;
	if (!logId(out.caId, out.params.minSerial >> 48, lowestLog))
		return refuse(error, "no log ID of the serial range fits "
					"into 32 bytes");

	const QByteArray unsignedOid = oidBytes(oidAlgUnsignedDer);
	if (algorithmOid(c.signature) == unsignedOid ||
	    algorithmOid(c.outerAlgorithm) == unsignedOid) {
		const QByteArray plain =
				algorithmIdentifier(oidAlgUnsignedDer);
		if (c.signature != plain || c.outerAlgorithm != plain)
			return refuse(error, "id-alg-unsigned must be in both "
				"fields and without parameters");
		if (c.signatureValue != QByteArray(1, '\0'))
			return refuse(error, "an unsigned certificate has an "
				"empty signature");
		if (!c.issuerUniqueId.isEmpty())
			return refuse(error, "an unsigned certificate has no "
				"issuerUniqueID");
	}

	out.spkiAlgorithm = c.spkiAlgorithm;
	out.validity = c.validity;
	out.cert = c.x509;
	ca = out;
	return true;
}

VerifyResult verifyCertificate(const CaConfig &ca, const QByteArray &in,
				int64_t time)
{
	VerifyResult res;
	Certificate c;
	auto failed = [&res](Reason reason, const QString &detail) {
		res.reason = reason;
		res.detail = detail;
		return res;
	};

	if (!ca.cert)
		return failed(Reason::notDer, "no CA configuration");

	/* input, section 12.6: strict DER, one certificate */
	Reason reason;
	QString why;
	if (!parseCertificate(in, c, reason, why))
		return failed(reason, why);

	/* step 1, and section 6.2 for the outer field */
	const QByteArray mtcProof = algorithmIdentifier(oidAlgMtcProofDer);
	const QList<QPair<QString, QByteArray> > fields {
		{ "signature", c.signature },
		{ "signatureAlgorithm", c.outerAlgorithm } };
	for (const auto &field : fields) {
		if (field.second == mtcProof)
			continue;
		QByteArray oid = algorithmOid(field.second);
		if (oid == oidBytes(oidAlgUnsignedDer))
			return failed(Reason::unsignedEndEntity, field.first);
		return failed(oid == oidBytes(oidAlgMtcProofDer) ?
				Reason::signatureAlgorithmParameters :
				Reason::wrongSignatureAlgorithm, field.first);
	}

	/* step 2 */
	if (c.signatureValue.isEmpty() || c.signatureValue.at(0) != '\0')
		return failed(Reason::unusedBits,
				"signatureValue has unused bits");
	const QByteArray proofBytes = c.signatureValue.mid(1);
	MtcProof proof;
	if (!decodeMtcProof(proofBytes, proof, &why))
		return failed(Reason::proofMalformed, why);
	res.cosigners = QList<CosignerResult>();
	for (const Cosignature &s : proof.signatures)
		res.cosigners->append({ s.cosignerId,
			s.cosignerId == ca.caId ? CosignerResult::notChecked :
						CosignerResult::unknown });

	/* step 3 */
	if (c.serial.at(0) & 0x80)
		return failed(Reason::serialNegative, "the serial number is "
						"negative");
	res.serial = c.serial.size() > 1 && c.serial.at(0) == '\0' ?
			c.serial.mid(1) : c.serial;
	if (res.serial.size() > 8)
		return failed(Reason::serialTooLarge, "the serial number is "
						"above 2^64-1");
	uint64_t serial = 0;
	for (char b : res.serial)
		serial = serial << 8 | static_cast<uint8_t>(b);

	/* step 5 */
	const uint64_t logNumber = serial >> 48;
	const uint64_t index = serial & indexMask;
	if (index != indexMask)
		res.index = index;
	if (!logNumber)
		return failed(Reason::logNumberZero, "log number 0");
	res.logNumber = logNumber;

	/* step 6, on the received issuer */
	QByteArray issuerId;
	if (!parseCaIdName(c.issuer, issuerId) || issuerId != ca.caId)
		return failed(Reason::issuerMismatch,
				"the issuer is not the CA ID");

	/* step 4 */
	if (serial < ca.params.minSerial || serial > ca.params.maxSerial)
		return failed(Reason::serialOutOfRange, "the serial number is "
				"outside minSerial and maxSerial");
	QByteArray logIdentifier;
	if (!logId(ca.caId, logNumber, logIdentifier))
		return failed(Reason::serialOutOfRange,
				"the log ID is longer than 32 bytes");

	/* steps 7 to 9: the TBSCertificateLogEntry in one pass over the
	 * received bytes */
	const int extensionsSize = 2 +
		(static_cast<uint8_t>(proofBytes.at(0)) << 8 |
		 static_cast<uint8_t>(proofBytes.at(1)));
	QByteArray entry = proofBytes.left(extensionsSize);
	entry += QByteArray("\x00\x01", 2);
	entry += c.version + c.issuer + c.validity + c.subject +
		c.spkiAlgorithm;
	entry += element(tagOctetString, sha256(c.spki));
	entry += c.rest;
	if (entry.size() > maxLogEntrySize)
		return failed(Reason::entryTooLarge,
				"the log entry is longer than 65535 bytes");
	res.leafHash = leafHash(entry);

	/* step 10 */
	if (!isValidSubtree(proof.start, proof.end))
		return failed(Reason::proofMalformed, "invalid subtree");
	if (index < proof.start || index >= proof.end)
		return failed(Reason::proofMalformed,
				"index outside the subtree");
	QByteArray hash;
	if (!evaluateInclusionProof(proof.inclusionProof, index, proof.start,
				proof.end, res.leafHash, hash))
		return failed(Reason::proofMalformed, "wrong number of hashes");
	res.subtree = Subtree{ proof.start, proof.end };

	/* step 11: no trusted subtrees. Step 12: the CA cosignature */
	const Algorithm *algorithm = nullptr;
	for (const Algorithm &a : algorithms) {
		if (ca.params.sigAlg == QByteArray::fromHex(a.signature) &&
		    ca.spkiAlgorithm == QByteArray::fromHex(a.key))
			algorithm = &a;
	}
	if (!algorithm)
		return failed(Reason::unsupportedAlgorithm, "the sigAlg of the "
			"CA and its key are no accepted pair");

	int own = -1;
	for (int i = 0; i < proof.signatures.size(); i++) {
		if (proof.signatures[i].cosignerId == ca.caId)
			own = i;
	}
	if (own < 0)
		return failed(Reason::caSignatureMissing,
			proof.signatures.isEmpty() ?
			"no cosignature; a landmark-relative certificate "
			"needs trusted subtrees" :
			"no cosignature of the CA");

	QByteArray message;
	ERR_set_mark();
	EVP_PKEY *key = X509_get0_pubkey(ca.cert.get());
	ERR_pop_to_mark();
	bool ok = key &&
		cosignedSubtree(ca.caId, 0, logIdentifier, proof.start,
				proof.end, hash, message) &&
		verifySignature(key, algorithm->digest, message,
				proof.signatures[own].signature);
	(*res.cosigners)[own].status = ok ? CosignerResult::valid :
					CosignerResult::invalid;
	if (!ok)
		return failed(Reason::signatureInvalid,
				"the CA cosignature does not verify");

	/* critical extensions, then validity */
	for (const CertExtension &e : c.extensions) {
		if (e.critical && e.oid != oidBytes(oidKeyUsageDer) &&
		    e.oid != oidBytes(oidExtKeyUsageDer) &&
		    e.oid != oidBytes(oidBasicConstraintsDer) &&
		    e.oid != oidBytes(oidSubjectAltNameDer))
			return failed(Reason::unhandledCriticalExtension,
					dottedOid(e.oid));
	}
	if (!checkValidity(c.validity, time, "certificate", reason, why) ||
	    !checkValidity(ca.validity, time, "CA certificate", reason, why))
		return failed(reason, why);

	res.valid = true;
	return res;
}

QByteArray certificateBytes(const QByteArray &file)
{
	/* A DER certificate is longer than 127 bytes, and the second
	 * byte of a text file is below 0x80. DER is never searched for
	 * PEM text. */
	if (file.size() >= 2 && file.at(0) == 0x30 &&
	    static_cast<uint8_t>(file.at(1)) >= 0x80)
		return file;

	QByteArray out;
	ERR_set_mark();
	std::shared_ptr<BIO> bio(BIO_new_mem_buf(file.constData(),
						file.size()), BIO_free_all);
	for (;;) {
		char *name = nullptr, *header = nullptr;
		unsigned char *data = nullptr;
		long len = 0;

		if (!bio || !PEM_read_bio(bio.get(), &name, &header, &data,
					&len)) {
			/* anything but "no further block" is a broken one */
			if (!bio || ERR_GET_REASON(ERR_peek_last_error()) !=
						PEM_R_NO_START_LINE)
				out.clear();
			break;
		}
		if (QByteArray(name) == PEM_STRING_X509)
			out.append(reinterpret_cast<const char *>(data),
					static_cast<int>(len));
		OPENSSL_free(name);
		OPENSSL_free(header);
		OPENSSL_free(data);
	}
	ERR_pop_to_mark();
	return out;
}

}
