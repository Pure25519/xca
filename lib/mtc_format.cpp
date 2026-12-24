/* vi: set sw=4 ts=4:
 *
 * Encodings of Merkle Tree Certificates,
 * draft-ietf-plants-merkle-tree-certs-09 (BTD-336). Experimental.
 */

#include "mtc_format.h"

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#include <QStringList>

#include "exception.h"

namespace mtc
{

namespace
{

/* DER tags used here */
constexpr uint8_t tagBoolean = 0x01;
constexpr uint8_t tagInteger = 0x02;
constexpr uint8_t tagBitString = 0x03;
constexpr uint8_t tagOctetString = 0x04;
constexpr uint8_t tagOid = 0x06;
constexpr uint8_t tagRelativeOid = 0x0d;
constexpr uint8_t tagUtcTime = 0x17;
constexpr uint8_t tagGeneralizedTime = 0x18;
constexpr uint8_t tagSequence = 0x30;
constexpr uint8_t tagSet = 0x31;
constexpr uint8_t tagVersion = 0xa0;
constexpr uint8_t tagIssuerUniqueId = 0x81;
constexpr uint8_t tagSubjectUniqueId = 0x82;
constexpr uint8_t tagExtensions = 0xa3;

/* The contents octets of the three OIDs */
const char oidAlgMtcProofDer[] = "\x2b\x06\x01\x05\x05\x07\x06\x43";
const char oidPeMtcCaDer[] = "\x2b\x06\x01\x05\x05\x07\x01\x26";
const char oidRdnaDer[] = "\x2b\x06\x01\x05\x05\x07\x19\x03";

/* cosigner_name and log_origin start with this (section 5.3.1) */
const char oidNamePrefix[] = "oid/1.3.6.1.4.1.";

bool fail(QString *error, const char *reason)
{
	if (error)
		*error = QString::fromLatin1(reason);
	return false;
}

QByteArray literal(const char *bytes, int size)
{
	return QByteArray(bytes, size);
}

/* Reads from a byte string; every read checks what is left first */
class Reader
{
	const QByteArray data;
	int pos{};

  public:
	explicit Reader(const QByteArray &d) : data(d) { }

	int left() const
	{
		return data.size() - pos;
	}
	bool atEnd() const
	{
		return left() == 0;
	}
	bool take(uint64_t n, QByteArray &out)
	{
		if (n > static_cast<uint64_t>(left()))
			return false;
		out = data.mid(pos, static_cast<int>(n));
		pos += static_cast<int>(n);
		return true;
	}
	/* big-endian number of "bytes" octets */
	bool number(int bytes, uint64_t &v)
	{
		if (bytes > left())
			return false;
		v = 0;
		for (int i = 0; i < bytes; i++)
			v = v << 8 | static_cast<uint8_t>(data.at(pos++));
		return true;
	}
	/* TLS vector with a length prefix of "lengthBytes" octets */
	bool vector(int lengthBytes, QByteArray &out)
	{
		uint64_t n;
		return number(lengthBytes, n) && take(n, out);
	}
	/* The tag of the next DER element, -1 at the end */
	int peek() const
	{
		return atEnd() ? -1 : static_cast<uint8_t>(data.at(pos));
	}
	/* The next DER element with a definite, minimal length */
	bool element(uint8_t tag, QByteArray &contents,
			QByteArray *tlv = nullptr)
	{
		int begin = pos;
		uint64_t t, first, length;

		/* no end-of-contents and no high tag number: neither
		 * occurs in a certificate */
		if (!number(1, t) || t != tag || !t || (t & 0x1f) == 0x1f ||
		    !number(1, first))
			return false;
		if (first < 0x80) {
			length = first;
		} else {
			int n = first & 0x7f;
			if (n < 1 || n > 4 || !number(n, length))
				return false;
			/* minimal: short form below 128, no zero octet */
			if (length < 0x80 || length >> (8 * (n - 1)) == 0)
				return false;
		}
		if (!take(length, contents))
			return false;
		if (tlv)
			*tlv = data.mid(begin, pos - begin);
		return true;
	}
};

void appendNumber(QByteArray &out, uint64_t v, int bytes)
{
	for (int i = bytes - 1; i >= 0; i--)
		out += static_cast<char>(v >> (8 * i) & 0xff);
}

bool appendVector(QByteArray &out, const QByteArray &data, int lengthBytes)
{
	if (static_cast<uint64_t>(data.size()) >=
	    uint64_t{1} << (8 * lengthBytes))
		return false;
	appendNumber(out, data.size(), lengthBytes);
	out += data;
	return true;
}

QByteArray element(uint8_t tag, const QByteArray &contents)
{
	QByteArray out(1, static_cast<char>(tag));
	uint64_t n = contents.size();

	if (n < 0x80) {
		out += static_cast<char>(n);
	} else {
		int bytes = 1;
		while (bytes < 4 && n >> (8 * bytes))
			bytes++;
		out += static_cast<char>(0x80 | bytes);
		appendNumber(out, n, bytes);
	}
	return out + contents;
}

/* One element of the given tag that fills the whole input */
bool single(const QByteArray &in, uint8_t tag, QByteArray &contents)
{
	Reader r(in);
	return r.element(tag, contents) && r.atEnd();
}

/* A non-negative DER INTEGER up to 2^64-1, minimal */
bool unsignedInteger(Reader &r, uint64_t &v)
{
	QByteArray c;
	if (!r.element(tagInteger, c) || c.isEmpty() || c.size() > 9)
		return false;
	uint8_t first = c.at(0);
	if (first & 0x80)
		return false;
	if (c.size() > 1 && first == 0 && !(static_cast<uint8_t>(c.at(1)) & 0x80))
		return false;
	if (c.size() == 9 && first != 0)
		return false;
	v = 0;
	for (char b : c)
		v = v << 8 | static_cast<uint8_t>(b);
	return true;
}

/* Appends one subidentifier in base 128, most significant first */
void appendArc(QByteArray &out, uint64_t arc)
{
	int shift = 0;
	while (shift < 63 && arc >> (shift + 7))
		shift += 7;
	for (; shift > 0; shift -= 7)
		out += static_cast<char>(0x80 | (arc >> shift & 0x7f));
	out += static_cast<char>(arc & 0x7f);
}

bool parseArcs(const QByteArray &id, QList<uint64_t> &arcs)
{
	uint64_t arc = 0;
	bool inArc = false;

	arcs.clear();
	if (id.isEmpty() || id.size() > maxTrustAnchorIdSize)
		return false;
	for (char c : id) {
		uint8_t b = c;
		/* no leading zero digit, no overflow */
		if (!inArc && b == 0x80)
			return false;
		if (arc >> 57)
			return false;
		arc = arc << 7 | (b & 0x7f);
		inArc = b & 0x80;
		if (!inArc) {
			arcs << arc;
			arc = 0;
		}
	}
	return !inArc;
}

QByteArray sha256(const QByteArray &data)
{
	QByteArray md(EVP_MAX_MD_SIZE, 0);
	unsigned int len = 0;
	if (!EVP_Digest(data.constData(), data.size(),
			reinterpret_cast<unsigned char *>(md.data()), &len,
			EVP_sha256(), nullptr) || len != hashSize)
		throw errorEx(QStringLiteral("SHA-256 failed"));
	md.resize(hashSize);
	return md;
}

/* MTCLogEntryExtension extensions<0..2^16-1> */
bool appendExtensions(QByteArray &out, const QList<Extension> &list,
			QString *error)
{
	QByteArray body;
	int last = -1;

	for (const Extension &e : list) {
		if (e.type <= last)
			return fail(error, "extensions not in ascending order");
		last = e.type;
		appendNumber(body, e.type, 2);
		if (!appendVector(body, e.data, 2) || body.size() > 0xffff)
			return fail(error, "extensions too long");
	}
	appendNumber(out, body.size(), 2);
	out += body;
	return true;
}

bool readExtensions(Reader &r, QList<Extension> &list, QString *error)
{
	QByteArray body;
	int last = -1;

	list.clear();
	if (!r.vector(2, body))
		return fail(error, "truncated extensions");
	Reader ext(body);
	while (!ext.atEnd()) {
		uint64_t type;
		Extension e;
		if (!ext.number(2, type) || !ext.vector(2, e.data))
			return fail(error, "truncated extension");
		if (static_cast<int>(type) <= last)
			return fail(error, "extensions not in ascending order");
		last = static_cast<int>(type);
		e.type = static_cast<uint16_t>(type);
		list << e;
	}
	return true;
}

/* The AlgorithmIdentifier of the certificate signature (section 6.2) */
QByteArray mtcProofAlgorithm()
{
	return element(tagSequence,
			element(tagOid, literal(oidAlgMtcProofDer, 8)));
}

/* An optional field of TBSCertificateLogEntry */
bool optionalElement(Reader &r, uint8_t tag, QByteArray &tlv)
{
	QByteArray contents;
	tlv.clear();
	return r.peek() != tag || r.element(tag, contents, &tlv);
}

/* The contents of an OBJECT IDENTIFIER: complete, minimal subidentifiers */
bool oidOk(const QByteArray &oid)
{
	bool inArc = false;

	for (char c : oid) {
		uint8_t b = c;
		if (!inArc && b == 0x80)
			return false;
		inArc = b & 0x80;
	}
	return !oid.isEmpty() && !inArc;
}

/* AlgorithmIdentifier: an OID and at most one element of parameters */
bool algorithmOk(const QByteArray &tlv)
{
	QByteArray body, oid, parameters;
	if (!single(tlv, tagSequence, body))
		return false;
	Reader r(body);
	if (!r.element(tagOid, oid) || !oidOk(oid))
		return false;
	return r.atEnd() ||
		(r.element(r.peek(), parameters) && r.atEnd());
}

/* The contents of a DER BIT STRING: unused bits count, zero padding */
bool bitStringOk(const QByteArray &contents)
{
	if (contents.isEmpty())
		return false;
	int unused = static_cast<uint8_t>(contents.at(0));
	if (unused > 7 || (contents.size() == 1 && unused))
		return false;
	return !(static_cast<uint8_t>(contents.back()) &
			((1 << unused) - 1));
}

/* Name ::= SEQUENCE OF SET OF SEQUENCE { type OID, value ANY } */
bool nameOk(const QByteArray &tlv)
{
	QByteArray body, set, attribute, oid, value;

	if (!single(tlv, tagSequence, body))
		return false;
	Reader name(body);
	while (!name.atEnd()) {
		if (!name.element(tagSet, set) || set.isEmpty())
			return false;
		Reader rdn(set);
		while (!rdn.atEnd()) {
			if (!rdn.element(tagSequence, attribute))
				return false;
			Reader r(attribute);
			if (!r.element(tagOid, oid) || !oidOk(oid) ||
			    !r.element(r.peek(), value) || !r.atEnd())
				return false;
		}
	}
	return true;
}

/* Validity ::= SEQUENCE { notBefore Time, notAfter Time } */
bool validityOk(const QByteArray &tlv)
{
	QByteArray body, time;

	if (!single(tlv, tagSequence, body))
		return false;
	Reader r(body);
	for (int i = 0; i < 2; i++) {
		int tag = r.peek();
		/* YYMMDDHHMMSSZ or YYYYMMDDHHMMSSZ (RFC 5280) */
		int size = tag == tagUtcTime ? 13 : 15;
		if ((tag != tagUtcTime && tag != tagGeneralizedTime) ||
		    !r.element(tag, time) || time.size() != size ||
		    time.back() != 'Z')
			return false;
		for (int k = 0; k < size - 1; k++) {
			if (time.at(k) < '0' || time.at(k) > '9')
				return false;
		}
	}
	return r.atEnd();
}

/* [3] EXPLICIT SEQUENCE SIZE (1..MAX) OF Extension */
bool extensionsOk(const QByteArray &tlv)
{
	QByteArray explicitTag, list, extension, oid, critical, value;

	if (!single(tlv, tagExtensions, explicitTag) ||
	    !single(explicitTag, tagSequence, list) || list.isEmpty())
		return false;
	Reader all(list);
	QList<QByteArray> seen;
	while (!all.atEnd()) {
		if (!all.element(tagSequence, extension))
			return false;
		Reader r(extension);
		if (!r.element(tagOid, oid) || !oidOk(oid) ||
		    seen.contains(oid))
			return false;
		seen << oid;
		/* DER leaves the default FALSE out */
		if (r.peek() == tagBoolean &&
		    (!r.element(tagBoolean, critical) ||
		     critical != QByteArray(1, '\xff')))
			return false;
		if (!r.element(tagOctetString, value) || !r.atEnd())
			return false;
	}
	return true;
}

/* An absent unique identifier, or an IMPLICIT BIT STRING */
bool uniqueIdOk(const QByteArray &tlv, uint8_t tag)
{
	QByteArray contents;
	return tlv.isEmpty() ||
		(single(tlv, tag, contents) && bitStringOk(contents));
}

/* SubjectPublicKeyInfo ::= SEQUENCE { algorithm, subjectPublicKey } */
bool splitSpki(const QByteArray &spki, QByteArray &algorithm)
{
	QByteArray body, contents, key;

	if (!single(spki, tagSequence, body))
		return false;
	Reader r(body);
	return r.element(tagSequence, contents, &algorithm) &&
		algorithmOk(algorithm) && r.element(tagBitString, key) &&
		bitStringOk(key) && r.atEnd();
}

/* [0] EXPLICIT Version: v2 or v3, DER omits the default v1 */
bool versionOk(const QByteArray &tlv)
{
	QByteArray contents;
	if (tlv.isEmpty())
		return true;
	if (!single(tlv, tagVersion, contents))
		return false;
	Reader r(contents);
	uint64_t v;
	return unsignedInteger(r, v) && r.atEnd() && (v == 1 || v == 2);
}

}

bool trustAnchorIdFromAscii(const QString &ascii, QByteArray &id)
{
	/* 32 bytes hold at most 32 components of at most 20 digits */
	if (ascii.isEmpty() || ascii.size() > 32 * 21)
		return false;
	const QStringList parts = ascii.split(QChar('.'));
	QByteArray out;

	for (const QString &part : parts) {
		if (part.isEmpty() || part.size() > 20 ||
		    (part.size() > 1 && part.at(0) == QChar('0')))
			return false;
		for (QChar c : part) {
			if (c < QChar('0') || c > QChar('9'))
				return false;
		}
		bool ok = false;
		uint64_t arc = part.toULongLong(&ok);
		if (!ok)
			return false;
		appendArc(out, arc);
		if (out.size() > maxTrustAnchorIdSize)
			return false;
	}
	id = out;
	return true;
}

bool trustAnchorIdToAscii(const QByteArray &id, QString &ascii)
{
	QList<uint64_t> arcs;
	if (!parseArcs(id, arcs))
		return false;
	QStringList parts;
	for (uint64_t arc : arcs)
		parts << QString::number(static_cast<qulonglong>(arc));
	ascii = parts.join(QChar('.'));
	return true;
}

bool logId(const QByteArray &caId, uint64_t logNumber, QByteArray &id)
{
	QList<uint64_t> arcs;
	if (!parseArcs(caId, arcs) || logNumber < 1 ||
	    logNumber > maxLogNumber)
		return false;
	QByteArray out = caId;
	appendArc(out, 0);
	appendArc(out, logNumber);
	if (out.size() > maxTrustAnchorIdSize)
		return false;
	id = out;
	return true;
}

bool caIdName(const QByteArray &caId, QByteArray &der)
{
	QList<uint64_t> arcs;
	if (!parseArcs(caId, arcs))
		return false;
	der = element(tagSequence, element(tagSet, element(tagSequence,
			element(tagOid, literal(oidRdnaDer, 8)) +
			element(tagRelativeOid, caId))));
	return true;
}

bool parseCaIdName(const QByteArray &der, QByteArray &caId)
{
	QByteArray rdns, rdn, attribute, type, value;
	QList<uint64_t> arcs;

	if (!single(der, tagSequence, rdns) || !single(rdns, tagSet, rdn) ||
	    !single(rdn, tagSequence, attribute))
		return false;
	Reader r(attribute);
	if (!r.element(tagOid, type) || type != literal(oidRdnaDer, 8) ||
	    !r.element(tagRelativeOid, value) || !r.atEnd() ||
	    !parseArcs(value, arcs))
		return false;
	caId = value;
	return true;
}

bool serialNumber(uint64_t logNumber, uint64_t index, uint64_t &serial)
{
	if (logNumber < 1 || logNumber > maxLogNumber || index > maxLogIndex)
		return false;
	serial = logNumber << 48 | index;
	return true;
}

bool splitSerialNumber(uint64_t serial, uint64_t &logNumber, uint64_t &index)
{
	uint64_t n = serial >> 48;
	uint64_t i = serial & ((uint64_t{1} << 48) - 1);
	if (n < 1 || i > maxLogIndex)
		return false;
	logNumber = n;
	index = i;
	return true;
}

QByteArray derInteger(uint64_t value)
{
	QByteArray contents;
	int bytes = 1;
	while (bytes < 8 && value >> (8 * bytes))
		bytes++;
	appendNumber(contents, value, bytes);
	if (static_cast<uint8_t>(contents.at(0)) & 0x80)
		contents.prepend('\0');
	return element(tagInteger, contents);
}

bool encodeLogEntry(const LogEntry &entry, QByteArray &out, QString *error)
{
	QByteArray bytes;

	if (entry.type == LogEntry::nullEntry && !entry.data.isEmpty())
		return fail(error, "a null_entry has no data");
	if (entry.data.size() > maxLogEntrySize)
		return fail(error, "log entry above 65535 bytes");
	if (!appendExtensions(bytes, entry.extensions, error))
		return false;
	appendNumber(bytes, entry.type, 2);
	if (bytes.size() + entry.data.size() > maxLogEntrySize)
		return fail(error, "log entry above 65535 bytes");
	out = bytes + entry.data;
	return true;
}

bool decodeLogEntry(const QByteArray &in, LogEntry &entry, QString *error)
{
	if (in.size() > maxLogEntrySize)
		return fail(error, "log entry above 65535 bytes");
	Reader r(in);
	uint64_t type;

	if (!readExtensions(r, entry.extensions, error))
		return false;
	if (!r.number(2, type))
		return fail(error, "truncated log entry");
	entry.type = static_cast<uint16_t>(type);
	if (entry.type == LogEntry::nullEntry && !r.atEnd())
		return fail(error, "data after a null_entry");
	r.take(r.left(), entry.data);
	return true;
}

bool setSubjectPublicKey(TbsCertEntry &entry, const QByteArray &spki,
				QString *error)
{
	QByteArray algorithm;
	if (!splitSpki(spki, algorithm))
		return fail(error, "not a SubjectPublicKeyInfo");
	entry.subjectPublicKeyAlgorithm = algorithm;
	entry.subjectPublicKeyInfoHash = element(tagOctetString, sha256(spki));
	return true;
}

static bool checkTbsCertEntry(const TbsCertEntry &e, QString *error)
{
	QByteArray hash, caId;

	if (!versionOk(e.version))
		return fail(error, "invalid version");
	if (!parseCaIdName(e.issuer, caId))
		return fail(error, "the issuer is no CA ID");
	if (!validityOk(e.validity) || !nameOk(e.subject) ||
	    !algorithmOk(e.subjectPublicKeyAlgorithm))
		return fail(error, "missing or invalid field");
	if (!single(e.subjectPublicKeyInfoHash, tagOctetString, hash) ||
	    hash.size() != hashSize)
		return fail(error, "invalid public key hash");
	/* RFC 5280 4.1.2: unique IDs from v2 on, extensions in v3 */
	const bool v1 = e.version.isEmpty();
	const bool v3 = !v1 && e.version.back() == 2;
	if ((v1 && !(e.issuerUniqueId + e.subjectUniqueId).isEmpty()) ||
	    !uniqueIdOk(e.issuerUniqueId, tagIssuerUniqueId) ||
	    !uniqueIdOk(e.subjectUniqueId, tagSubjectUniqueId) ||
	    (!e.extensions.isEmpty() &&
	     (!v3 || !extensionsOk(e.extensions))))
		return fail(error, "invalid optional field");
	return true;
}

bool encodeTbsCertEntry(const TbsCertEntry &e, QByteArray &data,
				QString *error)
{
	if (!checkTbsCertEntry(e, error))
		return false;
	data = e.version + e.issuer + e.validity + e.subject +
		e.subjectPublicKeyAlgorithm + e.subjectPublicKeyInfoHash +
		e.issuerUniqueId + e.subjectUniqueId + e.extensions;
	return true;
}

bool decodeTbsCertEntry(const QByteArray &data, TbsCertEntry &e,
				QString *error)
{
	Reader r(data);
	QByteArray c;

	if (!optionalElement(r, tagVersion, e.version) ||
	    !r.element(tagSequence, c, &e.issuer) ||
	    !r.element(tagSequence, c, &e.validity) ||
	    !r.element(tagSequence, c, &e.subject) ||
	    !r.element(tagSequence, c, &e.subjectPublicKeyAlgorithm) ||
	    !r.element(tagOctetString, c, &e.subjectPublicKeyInfoHash) ||
	    !optionalElement(r, tagIssuerUniqueId, e.issuerUniqueId) ||
	    !optionalElement(r, tagSubjectUniqueId, e.subjectUniqueId) ||
	    !optionalElement(r, tagExtensions, e.extensions) || !r.atEnd())
		return fail(error, "not a TBSCertificateLogEntry");
	return checkTbsCertEntry(e, error);
}

bool buildCertificate(const QByteArray &entryData, const QByteArray &spki,
				uint64_t serial, const QByteArray &proof,
				QByteArray &certificate, QString *error)
{
	TbsCertEntry entry, key;
	uint64_t logNumber, index;

	if (!decodeTbsCertEntry(entryData, entry, error) ||
	    !setSubjectPublicKey(key, spki, error))
		return false;
	if (key.subjectPublicKeyAlgorithm != entry.subjectPublicKeyAlgorithm ||
	    key.subjectPublicKeyInfoHash != entry.subjectPublicKeyInfoHash)
		return fail(error, "the public key does not fit the entry");
	if (!splitSerialNumber(serial, logNumber, index))
		return fail(error, "not a serial number of an issuance log");
	QByteArray tbs = element(tagSequence, entry.version +
			derInteger(serial) + mtcProofAlgorithm() +
			entry.issuer + entry.validity + entry.subject + spki +
			entry.issuerUniqueId + entry.subjectUniqueId +
			entry.extensions);
	QByteArray built = element(tagSequence, tbs + mtcProofAlgorithm() +
			element(tagBitString, QByteArray(1, '\0') + proof));
	/* never hand out what the certificate parser refuses, e.g. a
	 * name with a broken string */
	const unsigned char *p = reinterpret_cast<const unsigned char *>(
						built.constData());
	ERR_set_mark();
	X509 *x509 = d2i_X509(nullptr, &p, built.size());
	X509_free(x509);
	ERR_pop_to_mark();
	if (!x509)
		return fail(error, "the entry gives no parsable certificate");
	certificate = built;
	return true;
}

bool cosignedSubtree(const QByteArray &cosignerId, uint64_t timestamp,
				const QByteArray &logIdentifier,
				uint64_t start, uint64_t end,
				const QByteArray &subtreeHash,
				QByteArray &message, QString *error)
{
	QString cosigner, log;

	if (!trustAnchorIdToAscii(cosignerId, cosigner) ||
	    !trustAnchorIdToAscii(logIdentifier, log))
		return fail(error, "invalid trust anchor ID");
	if (!isValidSubtree(start, end))
		return fail(error, "not a subtree");
	if (timestamp && start)
		return fail(error, "a timestamped subtree starts at 0");
	if (subtreeHash.size() != hashSize)
		return fail(error, "invalid subtree hash");

	/* label: "subtree/v1", newline, NUL */
	QByteArray out("subtree/v1\n", 12);
	if (!appendVector(out, oidNamePrefix + cosigner.toLatin1(), 1))
		return fail(error, "cosigner name too long");
	appendNumber(out, timestamp, 8);
	if (!appendVector(out, oidNamePrefix + log.toLatin1(), 1))
		return fail(error, "log origin too long");
	appendNumber(out, start, 8);
	appendNumber(out, end, 8);
	message = out + subtreeHash;
	return true;
}

bool cosignerIdLess(const QByteArray &a, const QByteArray &b)
{
	return a.size() != b.size() ? a.size() < b.size() : a < b;
}

static bool cosignerIdOk(const QByteArray &id)
{
	return !id.isEmpty() && id.size() <= maxTrustAnchorIdSize;
}

bool encodeMtcProof(const MtcProof &proof, QByteArray &out, QString *error)
{
	constexpr uint64_t max48 = (uint64_t{1} << 48) - 1;
	QByteArray bytes, hashes, signatures;

	if (proof.start > max48 || proof.end > max48)
		return fail(error, "subtree beyond 48 bit");
	if (!appendExtensions(bytes, proof.extensions, error))
		return false;
	appendNumber(bytes, proof.start, 6);
	appendNumber(bytes, proof.end, 6);
	for (const QByteArray &h : proof.inclusionProof) {
		if (h.size() != hashSize)
			return fail(error, "invalid proof hash");
		hashes += h;
		if (hashes.size() > 0xffff)
			return fail(error, "inclusion proof too long");
	}
	appendVector(bytes, hashes, 2);
	QByteArray last;
	for (const Cosignature &c : proof.signatures) {
		if (!cosignerIdOk(c.cosignerId))
			return fail(error, "invalid cosigner ID");
		if (!last.isEmpty() && !cosignerIdLess(last, c.cosignerId))
			return fail(error, "cosigners duplicate or unordered");
		last = c.cosignerId;
		appendVector(signatures, c.cosignerId, 1);
		if (!appendVector(signatures, c.signature, 2) ||
		    signatures.size() > 0xffffff)
			return fail(error, "signature too long");
	}
	appendVector(bytes, signatures, 3);
	out = bytes;
	return true;
}

bool decodeMtcProof(const QByteArray &in, MtcProof &proof, QString *error)
{
	Reader r(in);
	QByteArray hashes, signatures, last;

	proof = MtcProof();
	if (!readExtensions(r, proof.extensions, error))
		return false;
	if (!r.number(6, proof.start) || !r.number(6, proof.end) ||
	    !r.vector(2, hashes) || !r.vector(3, signatures))
		return fail(error, "truncated MTCProof");
	if (!r.atEnd())
		return fail(error, "data after the MTCProof");
	if (hashes.size() % hashSize)
		return fail(error, "proof length not a multiple of 32");
	for (int i = 0; i < hashes.size(); i += hashSize)
		proof.inclusionProof << hashes.mid(i, hashSize);

	Reader s(signatures);
	while (!s.atEnd()) {
		Cosignature c;
		if (!s.vector(1, c.cosignerId) || !s.vector(2, c.signature))
			return fail(error, "truncated cosignature");
		if (!cosignerIdOk(c.cosignerId))
			return fail(error, "invalid cosigner ID");
		if (!last.isEmpty() && !cosignerIdLess(last, c.cosignerId))
			return fail(error, "cosigners duplicate or unordered");
		last = c.cosignerId;
		proof.signatures << c;
	}
	return true;
}

/* minSerial and maxSerial are in (2^48 .. 2^64-1) */
static bool serialRangeOk(uint64_t min, uint64_t max)
{
	return min >= uint64_t{1} << 48 && min <= max;
}

bool encodeCaParameters(const CaParameters &params, QByteArray &der,
				QString *error)
{
	if (!algorithmOk(params.sigAlg))
		return fail(error, "invalid sigAlg");
	if (!serialRangeOk(params.minSerial, params.maxSerial))
		return fail(error, "invalid serial range");
	der = element(tagSequence, params.sigAlg +
			derInteger(params.minSerial) +
			derInteger(params.maxSerial));
	return true;
}

bool decodeCaParameters(const QByteArray &der, CaParameters &params,
				QString *error)
{
	QByteArray body, c;

	if (!single(der, tagSequence, body))
		return fail(error, "not an MTCCertificationAuthority");
	Reader r(body);
	if (!r.element(tagSequence, c, &params.sigAlg) ||
	    !algorithmOk(params.sigAlg) ||
	    !unsignedInteger(r, params.minSerial) ||
	    !unsignedInteger(r, params.maxSerial) || !r.atEnd())
		return fail(error, "not an MTCCertificationAuthority");
	if (!serialRangeOk(params.minSerial, params.maxSerial))
		return fail(error, "invalid serial range");
	return true;
}

bool encodeCaExtension(const CaParameters &params, QByteArray &der,
				QString *error)
{
	QByteArray value;
	if (!encodeCaParameters(params, value, error))
		return false;
	/* critical: BOOLEAN TRUE */
	der = element(tagSequence,
			element(tagOid, literal(oidPeMtcCaDer, 8)) +
			literal("\x01\x01\xff", 3) +
			element(tagOctetString, value));
	return true;
}

}
