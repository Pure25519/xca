/* vi: set sw=4 ts=4:
 *
 * lib/mtc_format against fixed byte vectors (data/mtc/byte-vectors.json,
 * generated independently of the library, see data/mtc/PROVENANCE.json)
 * and against OpenSSL's own parser (BTD-336). Robustness: every
 * truncation and seeded mutations of the input of each decoder; an input
 * a decoder accepts must be exactly the encoding of what it decoded.
 */

#include <functional>
#include <random>

#include <openssl/asn1.h>
#include <openssl/objects.h>
#include <openssl/x509.h>

#include <QCryptographicHash>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTest>

#include "lib/mtc_format.h"

using namespace mtc;

class test_service_mtc_format : public QObject
{
	Q_OBJECT

	QJsonObject vectors{};

	QByteArray bytes(const char *name) const
	{
		QByteArray v = QByteArray::fromHex(
				vectors[name].toString().toLatin1());
		if (v.isEmpty())
			qFatal("vector %s missing", name);
		return v;
	}
	QByteArray caId() const
	{
		return bytes("ca_id_binary");
	}
	static QByteArray oidTlv(const char *oid)
	{
		ASN1_OBJECT *o = OBJ_txt2obj(oid, 1);
		unsigned char *der = nullptr;
		int len = o ? i2d_ASN1_OBJECT(o, &der) : 0;
		QByteArray out(reinterpret_cast<char *>(der),
				len > 0 ? len : 0);
		OPENSSL_free(der);
		ASN1_OBJECT_free(o);
		return out;
	}
	CaParameters caParameters() const
	{
		return { bytes("sig_alg_ml_dsa_44"), uint64_t{1} << 48,
			(uint64_t{1} << 52) - 1 };
	}
	MtcProof smallProof() const
	{
		MtcProof p;
		p.start = 4;
		p.end = 8;
		for (const QJsonValue &v : vectors["proof_hashes"].toArray())
			p.inclusionProof << QByteArray::fromHex(
						v.toString().toLatin1());
		p.signatures << Cosignature{ caId(), "signature" };
		return p;
	}
	static MtcProof largeProof(const QByteArray &ca)
	{
		MtcProof p;
		p.start = 0;
		p.end = 4096;
		for (int i = 0; i < 12; i++)
			p.inclusionProof << QByteArray(hashSize, char(i));
		QByteArray signature(2420, 0);
		for (int i = 0; i < signature.size(); i++)
			signature[i] = char(i % 251);
		p.signatures << Cosignature{ ca, signature };
		return p;
	}

	static bool parses(const QByteArray &cert)
	{
		const unsigned char *p =
			reinterpret_cast<const unsigned char *>(
						cert.constData());
		X509 *x = d2i_X509(nullptr, &p, cert.size());
		bool ok = x && p == reinterpret_cast<const unsigned char *>(
				cert.constData()) + cert.size();
		X509_free(x);
		return ok;
	}

	/* Every truncation and "rounds" seeded mutations of "valid".
	 * "accepts" decodes its argument and, if it accepts it, checks
	 * that encoding the result gives the argument again. */
	static void fuzz(const QByteArray &valid,
		const std::function<bool(const QByteArray &)> &accepts,
		bool truncationsAreRejected, unsigned seed)
	{
		QVERIFY(accepts(valid));
		for (int n = 0; n < valid.size(); n++) {
			bool ok = accepts(valid.left(n));
			QVERIFY2(!ok || !truncationsAreRejected,
				qPrintable(QStringLiteral("cut to %1").arg(n)));
		}
		std::mt19937 rnd(seed);
		auto pick = [&rnd](int n) { return int(rnd() % unsigned(n)); };
		for (int round = 0; round < 10000; round++) {
			QByteArray m = valid;
			for (int k = pick(4); k >= 0; k--) {
				int at = pick(m.size() + 1);
				switch (pick(6)) {
				case 0:
					if (at < m.size())
						m[at] = m[at] ^ (1 << pick(8));
					break;
				case 1:
					if (at < m.size())
						m[at] = char(rnd());
					break;
				case 2:
					m.insert(at, char(rnd()));
					break;
				case 3:
					m.remove(at, 1 + pick(8));
					break;
				case 4:
					if (at < m.size())
						m[at] = '\xff';
					break;
				default:
					m.insert(at, m.mid(pick(m.size() + 1),
							pick(40)));
				}
			}
			accepts(m);
			if (QTest::currentTestFailed())
				return;
		}
	}

  private slots:
	void initTestCase()
	{
		QFile f(SERVICE_TEST_DATA "/mtc/byte-vectors.json");
		QVERIFY(f.open(QIODevice::ReadOnly));
		vectors = QJsonDocument::fromJson(f.readAll()).object();
		QVERIFY(!vectors.isEmpty());
	}

	void draftNumber()
	{
		QCOMPARE(QByteArray(draftVersion), QByteArray("09"));
		QVERIFY(QByteArray(draftName).endsWith(draftVersion));
	}

	void oids()
	{
		/* the constants, the vectors and OpenSSL agree */
		QCOMPARE(oidTlv(oidAlgMtcProof), bytes("oid_alg_mtc_proof"));
		QCOMPARE(oidTlv(oidPeMtcCaSha256),
				bytes("oid_pe_mtc_ca_sha256"));
		QVERIFY(bytes("certificate").contains(
				oidTlv(oidAlgMtcProof)));
		QVERIFY(bytes("ca_extension").contains(
				oidTlv(oidPeMtcCaSha256)));
		QVERIFY(bytes("ca_id_name").contains(
				oidTlv(oidRdnaTrustAnchorId)));
	}

	void trustAnchorIds()
	{
		QByteArray id;
		QString ascii;
		QVERIFY(trustAnchorIdFromAscii("32473.1", id));
		QCOMPARE(id, caId());
		QCOMPARE(id.toHex(), QByteArray("81fd5901"));
		QVERIFY(trustAnchorIdToAscii(id, ascii));
		QCOMPARE(ascii, vectors["ca_id_ascii"].toString());

		QVERIFY(logId(id, 1, id));
		QCOMPARE(id, bytes("log_id_1_binary"));

		/* the largest component: 2^64-1 */
		QVERIFY(trustAnchorIdFromAscii("18446744073709551615.0", id));
		QVERIFY(trustAnchorIdToAscii(id, ascii));
		QCOMPARE(ascii, QString("18446744073709551615.0"));

		for (const char *bad : { "", ".", "1.", ".1", "1..2", "01",
				"1.00", "-1", "+1", " 1", "1 ", "a",
				"18446744073709551616" })
			QVERIFY2(!trustAnchorIdFromAscii(bad, id), bad);

		/* 32 bytes pass, 33 are refused */
		QString max = QString("1.").repeated(31) + "1";
		QVERIFY(trustAnchorIdFromAscii(max, id));
		QCOMPARE(id.size(), maxTrustAnchorIdSize);
		QVERIFY(!trustAnchorIdFromAscii(max + ".1", id));
		QVERIFY(trustAnchorIdToAscii(QByteArray(32, 1), ascii));
		QVERIFY(!trustAnchorIdToAscii(QByteArray(33, 1), ascii));
		QVERIFY(!trustAnchorIdToAscii(QByteArray(), ascii));
		/* leading zero digit, unterminated, above 2^64-1 */
		for (const char *bad : { "8001", "81", "0181",
				"82808080808080808000" })
			QVERIFY2(!trustAnchorIdToAscii(
				QByteArray::fromHex(bad), ascii), bad);
		/* a log ID needs room and a valid number */
		QVERIFY(!logId(QByteArray(31, 1), 1, id));
		QVERIFY(!logId(caId(), 0, id));
		QVERIFY(!logId(caId(), maxLogNumber + 1, id));
		QVERIFY(logId(caId(), maxLogNumber, id));
	}

	void caIdNames()
	{
		QByteArray der, back;
		QVERIFY(caIdName(caId(), der));
		QCOMPARE(der, bytes("ca_id_name"));
		QVERIFY(der.endsWith(QByteArray::fromHex("0d0481fd5901")));
		QVERIFY(parseCaIdName(der, back));
		QCOMPARE(back, caId());
		QVERIFY(!caIdName(QByteArray(), der));

		/* OpenSSL reads it as a name with one attribute */
		QByteArray name = bytes("ca_id_name");
		const unsigned char *p =
			reinterpret_cast<const unsigned char *>(
						name.constData());
		X509_NAME *n = d2i_X509_NAME(nullptr, &p, name.size());
		QVERIFY(n);
		QCOMPARE(X509_NAME_entry_count(n), 1);
		X509_NAME_free(n);
	}

	void cosignedSubtrees()
	{
		QByteArray log, msg;
		QVERIFY(logId(caId(), 1, log));
		QByteArray hash = bytes("cosigned_subtree_hash");

		QVERIFY(cosignedSubtree(caId(), 0, log, 4, 8, hash, msg));
		QCOMPARE(msg.size(), 120);
		QCOMPARE(msg, bytes("cosigned_subtree"));

		QByteArray checkpoint = bytes("cosigned_checkpoint");
		QVERIFY(cosignedSubtree(caId(), 0x0102030405060708ULL, log,
				0, 8, checkpoint.right(hashSize), msg));
		QCOMPARE(msg, checkpoint);

		QString why;
		QVERIFY(!cosignedSubtree(caId(), 1, log, 4, 8, hash, msg, &why));
		QVERIFY(why.contains("starts at 0"));
		QVERIFY(!cosignedSubtree(caId(), 0, log, 1, 3, hash, msg));
		QVERIFY(!cosignedSubtree(caId(), 0, log, 4, 8,
				hash.left(31), msg));
		QVERIFY(!cosignedSubtree(QByteArray(), 0, log, 4, 8, hash,
				msg));
	}

	void serialNumbers()
	{
		uint64_t serial, number, index;
		QVERIFY(serialNumber(1, 5, serial));
		QCOMPARE(QString::number(qulonglong(serial)),
				vectors["serial"].toString());
		QCOMPARE(derInteger(serial), bytes("serial_der"));
		QVERIFY(splitSerialNumber(serial, number, index));
		QCOMPARE(number, uint64_t{1});
		QCOMPARE(index, uint64_t{5});

		/* 7 to 9 contents octets */
		QCOMPARE(derInteger(uint64_t{1} << 48).size(), 2 + 7);
		QCOMPARE(derInteger(UINT64_MAX).size(), 2 + 9);
		QVERIFY(serialNumber(maxLogNumber, maxLogIndex, serial));
		QVERIFY(!serialNumber(0, 0, serial));
		QVERIFY(!serialNumber(maxLogNumber + 1, 0, serial));
		QVERIFY(!serialNumber(1, maxLogIndex + 1, serial));
		QVERIFY(!splitSerialNumber(5, number, index));
		QVERIFY(!splitSerialNumber(UINT64_MAX, number, index));
		QCOMPARE(derInteger(0), QByteArray::fromHex("020100"));
		QCOMPARE(derInteger(128), QByteArray::fromHex("02020080"));
	}

	void logEntries()
	{
		QByteArray out;
		LogEntry entry;

		QVERIFY(decodeLogEntry(QByteArray(4, 0), entry));
		QCOMPARE(entry.type, LogEntry::nullEntry);
		QVERIFY(entry.isRecognized());
		QVERIFY(encodeLogEntry(LogEntry(), out));
		QCOMPARE(out, QByteArray(4, 0));
		QVERIFY(!decodeLogEntry(QByteArray(5, 0), entry));

		QByteArray vector = bytes("log_entry");
		QVERIFY(decodeLogEntry(vector, entry));
		QCOMPARE(entry.type, LogEntry::tbsCertEntry);
		QCOMPARE(entry.data, bytes("tbs_cert_entry_data"));
		QVERIFY(encodeLogEntry(entry, out));
		QCOMPARE(out, vector);

		/* unknown type and extensions are kept and reported */
		QByteArray unknown = QByteArray::fromHex(
				"000a" "0001" "0001" "aa" "0007" "0000"
				"00ff" "0102");
		QVERIFY2(!decodeLogEntry(unknown, entry), "wrong length");
		unknown[1] = 9;
		QVERIFY(decodeLogEntry(unknown, entry));
		QVERIFY(!entry.isKnownType());
		QVERIFY(!entry.isRecognized());
		QCOMPARE(entry.type, uint16_t(0x00ff));
		QCOMPARE(entry.extensions.size(), 2);
		QCOMPARE(entry.data, QByteArray("\x01\x02", 2));
		QVERIFY(encodeLogEntry(entry, out));
		QCOMPARE(out, unknown);
		/* a known type with an extension is not recognized */
		entry.type = LogEntry::nullEntry;
		entry.data.clear();
		QVERIFY(entry.isKnownType() && !entry.isRecognized());

		/* unsorted and duplicate extensions */
		for (const char *bad : {
				"0008" "0002" "0000" "0001" "0000" "0000",
				"0008" "0001" "0000" "0001" "0000" "0000" })
			QVERIFY2(!decodeLogEntry(QByteArray::fromHex(bad),
					entry), bad);
		LogEntry e;
		e.extensions << Extension{ 2, {} } << Extension{ 1, {} };
		QVERIFY(!encodeLogEntry(e, out));
		e.extensions = { Extension{ 1, {} }, Extension{ 1, {} } };
		QVERIFY(!encodeLogEntry(e, out));
	}

	/* 65535 bytes pass, 65536 are refused */
	void logEntrySize()
	{
		LogEntry entry, back;
		QByteArray out;

		entry.type = LogEntry::tbsCertEntry;
		entry.data = QByteArray(65535 - 4, 'x');
		QVERIFY(encodeLogEntry(entry, out));
		QCOMPARE(out.size(), 65535);
		QVERIFY(decodeLogEntry(out, back));
		QCOMPARE(back.data, entry.data);

		QString why;
		QVERIFY(!decodeLogEntry(out + 'x', back, &why));
		QVERIFY(why.contains("65535"));
		entry.data += 'x';
		QVERIFY(!encodeLogEntry(entry, out, &why));
		QVERIFY(why.contains("65535"));
	}

	void tbsCertEntries()
	{
		QByteArray data = bytes("tbs_cert_entry_data");
		QByteArray spki = bytes("spki");
		QByteArray out;
		TbsCertEntry entry, key;

		QVERIFY(decodeTbsCertEntry(data, entry));
		QCOMPARE(entry.issuer, bytes("ca_id_name"));
		QVERIFY(setSubjectPublicKey(key, spki));
		QCOMPARE(key.subjectPublicKeyAlgorithm,
				entry.subjectPublicKeyAlgorithm);
		QCOMPARE(key.subjectPublicKeyInfoHash,
				entry.subjectPublicKeyInfoHash);
		QVERIFY(encodeTbsCertEntry(entry, out));
		QCOMPARE(out, data);

		/* DER omits version v1; no unknown fields */
		TbsCertEntry bad = entry;
		bad.version = QByteArray::fromHex("a003020100");
		QVERIFY(!encodeTbsCertEntry(bad, out));
		bad = entry;
		bad.subject.clear();
		QVERIFY(!encodeTbsCertEntry(bad, out));
		QVERIFY(!decodeTbsCertEntry(data + QByteArray::fromHex("0500"),
				entry));
		QVERIFY(!setSubjectPublicKey(key, spki + '\0'));
		QVERIFY(!setSubjectPublicKey(key, spki.left(20)));
	}

	void certificates()
	{
		QByteArray data = bytes("tbs_cert_entry_data");
		QByteArray spki = bytes("spki");
		QByteArray proof = bytes("mtc_proof");
		uint64_t serial = (uint64_t{1} << 48) | 5;
		QByteArray cert;

		QVERIFY(buildCertificate(data, spki, serial, proof, cert));
		QCOMPARE(cert, bytes("certificate"));

		/* OpenSSL parses it and finds the parts */
		const unsigned char *p =
			reinterpret_cast<const unsigned char *>(
						cert.constData());
		X509 *x = d2i_X509(nullptr, &p, cert.size());
		QVERIFY(x);
		const ASN1_BIT_STRING *sig = nullptr;
		const X509_ALGOR *alg = nullptr;
		X509_get0_signature(&sig, &alg, x);
		char oid[64];
		OBJ_obj2txt(oid, sizeof oid, alg->algorithm, 1);
		QCOMPARE(QByteArray(oid), QByteArray(oidAlgMtcProof));
		QCOMPARE(QByteArray(reinterpret_cast<const char *>(
				ASN1_STRING_get0_data(sig)),
				int(ASN1_STRING_get_length(sig))), proof);
		uint64_t got = 0;
		QVERIFY(ASN1_INTEGER_get_uint64(&got,
				X509_get0_serialNumber(x)));
		QCOMPARE(got, serial);
		X509_free(x);

		QString why;
		QByteArray other = spki;
		other[other.size() - 1] = other.at(other.size() - 1) ^ 1;
		QVERIFY(!buildCertificate(data, other, serial, proof, cert,
				&why));
		QVERIFY(why.contains("does not fit"));
		QVERIFY(!buildCertificate(data, spki, 5, proof, cert));
	}

	/* Fields of the entry that are no valid DER of RFC 5280, and an
	 * issuer other than a CA ID (section 6.2) */
	void strictEntryFields()
	{
		QByteArray data = bytes("tbs_cert_entry_data");
		QByteArray spki = bytes("spki");
		QByteArray out;
		TbsCertEntry good;
		QVERIFY(decodeTbsCertEntry(data, good));
		auto hex = [](const char *h) {
			return QByteArray::fromHex(h);
		};
		TbsCertEntry scratch;
		auto refused = [&](const TbsCertEntry &e) {
			return !encodeTbsCertEntry(e, out) &&
				!decodeTbsCertEntry(e.version + e.issuer +
					e.validity + e.subject +
					e.subjectPublicKeyAlgorithm +
					e.subjectPublicKeyInfoHash +
					e.issuerUniqueId + e.subjectUniqueId +
					e.extensions, scratch);
		};

#define REFUSED(field, value) do { \
		TbsCertEntry bad = good; \
		bad.field = value; \
		QVERIFY2(refused(bad), #field " " #value); \
	} while (0)
#define ACCEPTED(field, value) do { \
		TbsCertEntry ok = good; \
		ok.field = value; \
		QVERIFY2(encodeTbsCertEntry(ok, out), #field " " #value); \
		QVERIFY2(decodeTbsCertEntry(out, scratch), #field " " #value); \
	} while (0)

		/* issuer: the CA ID name only */
		REFUSED(issuer, hex("3000"));
		REFUSED(issuer, hex("3001ff"));
		REFUSED(issuer, good.subject);
		/* validity: two times */
		REFUSED(validity, hex("3000"));
		REFUSED(validity, hex("3001ff"));
		REFUSED(validity, hex("300f170d3236313232343030303030305a"));
		REFUSED(validity, hex("3006020100020101"));
		/* subject: a Name, which may be empty */
		ACCEPTED(subject, hex("3000"));
		REFUSED(subject, hex("3001ff"));
		REFUSED(subject, hex("30023100"));
		REFUSED(subject, hex("300431023000"));
		/* AlgorithmIdentifier */
		ACCEPTED(subjectPublicKeyAlgorithm, hex("300706032b65700500"));
		REFUSED(subjectPublicKeyAlgorithm, hex("3003060180"));
		REFUSED(subjectPublicKeyAlgorithm, hex("3004060280" "01"));
		REFUSED(subjectPublicKeyAlgorithm, hex("300706032b65700000"));
		REFUSED(subjectPublicKeyAlgorithm, hex("300706032b65701f00"));
		/* unique IDs and extensions need their version */
		ACCEPTED(issuerUniqueId, hex("810200ff"));
		REFUSED(issuerUniqueId, hex("8100"));
		REFUSED(issuerUniqueId, hex("810101"));
		REFUSED(subjectUniqueId, hex("82020101"));
		REFUSED(extensions, hex("a300"));
		REFUSED(extensions, hex("a3023000"));
		REFUSED(extensions, hex("a30430023000"));
		/* one instance of an extension only (RFC 5280 4.2) */
		REFUSED(extensions, hex("a3143012" "30070603551d110400"
				"30070603551d110400"));
		ACCEPTED(extensions, hex("a3143012" "30070603551d110400"
				"30070603551d130400"));
		/* critical FALSE is the default and left out in DER */
		REFUSED(extensions, hex("a30e300c300a0603551d110101000400"));
		ACCEPTED(extensions, hex("a30e300c300a0603551d110101ff0400"));
		REFUSED(version, QByteArray());
		/* non-minimal length */
		REFUSED(subject, hex("308100"));
#undef REFUSED
#undef ACCEPTED

		/* a subject public key that is no BIT STRING */
		TbsCertEntry key;
		/* algorithm without OID, BIT STRING without its count */
		QVERIFY(!setSubjectPublicKey(key, hex("300430000300")));
		QVERIFY(!setSubjectPublicKey(key,
				hex("3009300506032b657003" "00")));
		QVERIFY(!setSubjectPublicKey(key,
				hex("300a300506032b657003" "0101")));
		QVERIFY(setSubjectPublicKey(key,
				hex("300a300506032b657003" "0100")));
	}

	void caParameterRejects()
	{
		CaParameters p;
		QByteArray alg = bytes("sig_alg_ml_dsa_44");
		auto value = [&](const char *integers) {
			QByteArray body = alg + QByteArray::fromHex(integers);
			return QByteArray(1, '\x30') + char(body.size()) + body;
		};
		/* 2^48 and 2^48 */
		QVERIFY(decodeCaParameters(value("020701000000000000"
				"020701000000000000"), p));
		/* min below 2^48, max below min */
		QVERIFY(!decodeCaParameters(value("020700ffffffffffff"
				"020701000000000000"), p));
		QVERIFY(!decodeCaParameters(value("020701000000000001"
				"020701000000000000"), p));
		/* non-minimal and negative INTEGER, trailing element */
		QVERIFY(!decodeCaParameters(value("02080001000000000000"
				"020701000000000000"), p));
		QVERIFY(!decodeCaParameters(value("020701000000000000"
				"0207ff000000000000"), p));
		QVERIFY(!decodeCaParameters(value("020701000000000000"
				"020701000000000000" "0500"), p));
		/* non-minimal length */
		QByteArray ok = value("020701000000000000"
				"020701000000000000");
		ok.insert(1, '\x81');
		QVERIFY(!decodeCaParameters(ok, p));
	}

	void proofs()
	{
		QByteArray out;
		MtcProof back;

		QVERIFY(encodeMtcProof(smallProof(), out));
		QCOMPARE(out, bytes("mtc_proof"));
		QVERIFY(decodeMtcProof(out, back));
		QCOMPARE(back.start, uint64_t{4});
		QCOMPARE(back.end, uint64_t{8});
		QCOMPARE(back.inclusionProof, smallProof().inclusionProof);
		QCOMPARE(back.signatures.size(), 1);
		QCOMPARE(back.signatures.first().cosignerId, caId());
		QCOMPARE(back.signatures.first().signature,
				QByteArray("signature"));

		/* 12 hashes and one ML-DSA-44 cosignature */
		QVERIFY(encodeMtcProof(largeProof(caId()), out));
		QCOMPARE(out.size(), 2830);
		QCOMPARE(out.size(), vectors["large_proof_size"].toInt());
		QCOMPARE(QCryptographicHash::hash(out,
				QCryptographicHash::Sha256),
				bytes("large_proof_sha256"));
		QByteArray again;
		QVERIFY(decodeMtcProof(out, back));
		QVERIFY(encodeMtcProof(back, again));
		QCOMPARE(again, out);

		QVERIFY(!decodeMtcProof(out + '\0', back));
	}

	void proofRejects()
	{
		QByteArray out;
		MtcProof p = smallProof(), back;
		const QByteArray shorter("z"), a("aa"), b("ab");

		/* shorter IDs first, then bytewise */
		QVERIFY(cosignerIdLess(shorter, a));
		QVERIFY(cosignerIdLess(a, b));
		QVERIFY(!cosignerIdLess(a, a));
		p.signatures = { { shorter, "1" }, { a, "2" }, { b, "3" } };
		QVERIFY(encodeMtcProof(p, out));
		QVERIFY(decodeMtcProof(out, back));
		QCOMPARE(back.signatures.size(), 3);

		for (const QList<Cosignature> &list :
				{ QList<Cosignature>{ { a, "1" }, { a, "2" } },
				  QList<Cosignature>{ { b, "1" }, { a, "2" } },
				  QList<Cosignature>{ { a, "1" },
						{ shorter, "2" } } }) {
			p.signatures = list;
			QVERIFY(!encodeMtcProof(p, out));
			/* the same on the wire */
			QByteArray wire = QByteArray::fromHex(
				"0000" "000000000000" "000000000001" "0000");
			QByteArray sigs;
			for (const Cosignature &c : list)
				sigs += char(c.cosignerId.size()) +
					c.cosignerId +
					QByteArray::fromHex("0001") +
					c.signature;
			wire += QByteArray::fromHex("0000") +
					char(sigs.size()) + sigs;
			QVERIFY(!decodeMtcProof(wire, back));
		}

		p = smallProof();
		/* the encoder takes IDs of 1 to 32 bytes, the decoder all
		 * the wire type holds, 1 to 255: an unknown cosigner is
		 * ignored, not fatal (BTD-337) */
		for (int size : { 0, 33, 255 }) {
			p.signatures = { { QByteArray(size, 'i'), "1" } };
			QVERIFY(!encodeMtcProof(p, out));
			QByteArray sigs = char(size) + QByteArray(size, 'i') +
					QByteArray::fromHex("000131");
			QByteArray wire = QByteArray::fromHex("0000"
				"000000000000" "000000000001" "0000" "00");
			wire += char(sigs.size() >> 8);
			wire += char(sigs.size() & 0xff);
			wire += sigs;
			QCOMPARE(decodeMtcProof(wire, back), size > 0);
		}
		p.signatures = { { QByteArray(32, 'i'), "1" } };
		QVERIFY(encodeMtcProof(p, out));
		QVERIFY(decodeMtcProof(out, back));

		/* a proof of 31 and of 33 bytes */
		for (int size : { 31, 33 }) {
			QByteArray wire = QByteArray::fromHex("0000"
				"000000000000" "000000000001" "00");
			wire += char(size) + QByteArray(size, 'h') +
					QByteArray(3, 0);
			QString why;
			QVERIFY(!decodeMtcProof(wire, back, &why));
			QVERIFY(why.contains("multiple of 32"));
		}
		p = smallProof();
		p.inclusionProof << QByteArray(31, 'h');
		QVERIFY(!encodeMtcProof(p, out));
		p = smallProof();
		p.end = uint64_t{1} << 48;
		QVERIFY(!encodeMtcProof(p, out));
		p = smallProof();
		p.extensions = { { 2, "x" }, { 1, "y" } };
		QVERIFY(!encodeMtcProof(p, out));
		QVERIFY(!decodeMtcProof(QByteArray::fromHex("0008"
			"0002" "0000" "0001" "0000" "000000000000"
			"000000000001" "0000" "000000"), back));
		p.extensions = { { 1, "y" }, { 2, "x" } };
		QVERIFY(encodeMtcProof(p, out));
		QVERIFY(decodeMtcProof(out, back));
		QCOMPARE(back.extensions.size(), 2);
	}

	void caExtension()
	{
		QByteArray value, extension;
		CaParameters back;

		QVERIFY(encodeCaParameters(caParameters(), value));
		QCOMPARE(value, bytes("ca_extension_value"));
		QVERIFY(decodeCaParameters(value, back));
		QCOMPARE(back.sigAlg, caParameters().sigAlg);
		QCOMPARE(back.minSerial, caParameters().minSerial);
		QCOMPARE(back.maxSerial, caParameters().maxSerial);
		QVERIFY(encodeCaExtension(caParameters(), extension));
		QCOMPARE(extension, bytes("ca_extension"));

		const unsigned char *p =
			reinterpret_cast<const unsigned char *>(
						extension.constData());
		X509_EXTENSION *x = d2i_X509_EXTENSION(nullptr, &p,
						extension.size());
		QVERIFY(x);
		QCOMPARE(X509_EXTENSION_get_critical(x), 1);
		X509_EXTENSION_free(x);

		CaParameters bad = caParameters();
		bad.minSerial = (uint64_t{1} << 48) - 1;
		QVERIFY(!encodeCaParameters(bad, value));
		bad = caParameters();
		bad.maxSerial = bad.minSerial - 1;
		QVERIFY(!encodeCaParameters(bad, value));
		bad = caParameters();
		bad.sigAlg = QByteArray::fromHex("3000");
		QVERIFY(!encodeCaParameters(bad, value));
		bad = caParameters();
		bad.maxSerial = UINT64_MAX;
		QVERIFY(encodeCaParameters(bad, value));
		QVERIFY(decodeCaParameters(value, back));
		QCOMPARE(back.maxSerial, UINT64_MAX);
	}

	void robustnessLogEntry()
	{
		fuzz(bytes("log_entry"), [](const QByteArray &in) {
			LogEntry e;
			QByteArray out;
			if (!decodeLogEntry(in, e))
				return false;
			[&] { QVERIFY(encodeLogEntry(e, out));
			      QCOMPARE(out, in); }();
			return true;
		}, false, 1);
	}

	void robustnessTbsCertEntry()
	{
		fuzz(bytes("tbs_cert_entry_data"), [](const QByteArray &in) {
			TbsCertEntry e;
			QByteArray out;
			if (!decodeTbsCertEntry(in, e))
				return false;
			[&] { QVERIFY(encodeTbsCertEntry(e, out));
			      QCOMPARE(out, in); }();
			return true;
		}, false, 2);
	}

	void robustnessSpki()
	{
		fuzz(bytes("spki"), [](const QByteArray &in) {
			TbsCertEntry e;
			return setSubjectPublicKey(e, in);
		}, true, 3);
	}

	void robustnessMtcProof()
	{
		QByteArray large;
		QVERIFY(encodeMtcProof(largeProof(caId()), large));
		for (const QByteArray &valid : { bytes("mtc_proof"), large }) {
			fuzz(valid, [](const QByteArray &in) {
				MtcProof p;
				QByteArray out;
				if (!decodeMtcProof(in, p))
					return false;
				/* the encoder writes no longer cosigner ID */
				for (const Cosignature &c : p.signatures)
					if (c.cosignerId.size() >
					    maxTrustAnchorIdSize)
						return true;
				[&] { QVERIFY(encodeMtcProof(p, out));
				      QCOMPARE(out, in); }();
				return true;
			}, true, 4);
		}
	}

	void robustnessNames()
	{
		fuzz(bytes("ca_id_name"), [](const QByteArray &in) {
			QByteArray id, out;
			if (!parseCaIdName(in, id))
				return false;
			[&] { QVERIFY(caIdName(id, out));
			      QCOMPARE(out, in); }();
			return true;
		}, true, 5);
		fuzz(caId(), [](const QByteArray &in) {
			QString ascii;
			QByteArray out;
			if (!trustAnchorIdToAscii(in, ascii))
				return false;
			[&] { QVERIFY(trustAnchorIdFromAscii(ascii, out));
			      QCOMPARE(out, in); }();
			return true;
		}, false, 6);
	}

	void robustnessCaParameters()
	{
		fuzz(bytes("ca_extension_value"), [](const QByteArray &in) {
			CaParameters p;
			QByteArray out;
			if (!decodeCaParameters(in, p))
				return false;
			[&] { QVERIFY(encodeCaParameters(p, out));
			      QCOMPARE(out, in); }();
			return true;
		}, true, 7);
	}

	void robustnessBuildCertificate()
	{
		const QByteArray data = bytes("tbs_cert_entry_data");
		const QByteArray spki = bytes("spki");
		const QByteArray proof = bytes("mtc_proof");
		const uint64_t serial = (uint64_t{1} << 48) | 5;

		fuzz(data, [&](const QByteArray &in) {
			QByteArray cert;
			if (!buildCertificate(in, spki, serial, proof, cert))
				return false;
			[&] { QVERIFY(parses(cert)); }();
			return true;
		}, false, 8);
		fuzz(spki, [&](const QByteArray &in) {
			QByteArray cert;
			if (!buildCertificate(data, in, serial, proof, cert))
				return false;
			[&] { QVERIFY(parses(cert)); }();
			return true;
		}, true, 9);
	}
};

QTEST_GUILESS_MAIN(test_service_mtc_format)
#include "test_service_mtc_format.moc"
