/* vi: set sw=4 ts=4:
 *
 * DER reading and writing shared by lib/mtc_format and lib/mtc_verify
 * (BTD-337). Internal: no other code includes it. The reader checks each
 * length before it reads and takes only definite, minimal lengths.
 */

#ifndef __MTC_DER_H
#define __MTC_DER_H

#include <cstdint>

#include <openssl/evp.h>

#include <QByteArray>
#include <QList>

#include "exception.h"
#include "mtc_tree.h"

namespace mtc
{
namespace der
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
constexpr char oidAlgMtcProofDer[] = "\x2b\x06\x01\x05\x05\x07\x06\x43";
constexpr char oidPeMtcCaDer[] = "\x2b\x06\x01\x05\x05\x07\x01\x26";
constexpr char oidRdnaDer[] = "\x2b\x06\x01\x05\x05\x07\x19\x03";

inline QByteArray literal(const char *bytes, int size)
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

inline void appendNumber(QByteArray &out, uint64_t v, int bytes)
{
	for (int i = bytes - 1; i >= 0; i--)
		out += static_cast<char>(v >> (8 * i) & 0xff);
}

inline QByteArray element(uint8_t tag, const QByteArray &contents)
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
inline bool single(const QByteArray &in, uint8_t tag, QByteArray &contents)
{
	Reader r(in);
	return r.element(tag, contents) && r.atEnd();
}

inline QByteArray sha256(const QByteArray &data)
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

/* An optional field of TBSCertificateLogEntry */
inline bool optionalElement(Reader &r, uint8_t tag, QByteArray &tlv)
{
	QByteArray contents;
	tlv.clear();
	return r.peek() != tag || r.element(tag, contents, &tlv);
}

/* The contents of an OBJECT IDENTIFIER: complete, minimal subidentifiers */
inline bool oidOk(const QByteArray &oid)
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
inline bool algorithmOk(const QByteArray &tlv)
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
inline bool bitStringOk(const QByteArray &contents)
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
inline bool nameOk(const QByteArray &tlv)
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
inline bool validityOk(const QByteArray &tlv)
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

}
}

#endif
