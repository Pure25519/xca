/* vi: set sw=4 ts=4:
 *
 * lib/mtc_verify, the offline verifier of draft-09 section 7.2 (BTD-337).
 *
 * Own certificates are built here, field by field: the log entry is put
 * together in the test itself, so that a certificate can be wrong in any
 * one way. Every negative is one change to the control certificate, which
 * is checked to be valid first, and every row compares reason and detail.
 *
 * The corpus of BoringSSL (data/mtc/boringssl, see data/mtc/PROVENANCE.json)
 * has a table with the expected result of every certificate.
 */

#include <functional>
#include <random>

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/x509.h>

#include <QCryptographicHash>
#include <QDateTime>
#include <QDirIterator>
#include <QElapsedTimer>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTest>
#include <QTimeZone>

#include "lib/mtc_der.h"
#include "lib/mtc_verify.h"

using namespace mtc;
using mtc::der::element;
using mtc::der::appendNumber;

namespace
{

QByteArray hex(const char *h)
{
	return QByteArray::fromHex(h);
}

QByteArray seq(const QByteArray &c) { return element(0x30, c); }
QByteArray oid(const char *contentsHex) { return element(0x06, hex(contentsHex)); }
QByteArray octets(const QByteArray &c) { return element(0x04, c); }
QByteArray bits(const QByteArray &c, char unused = 0)
{
	return element(0x03, QByteArray(1, unused) + c);
}

const char oidMtcProof[] = "2b06010505070643";
const char oidUnsigned[] = "2b06010505070624";
const char oidMtcCa[] = "2b06010505070126";
const char oidKeyUsage[] = "551d0f";
const char oidBasic[] = "551d13";

QByteArray algorithm(const char *oidHex) { return seq(oid(oidHex)); }

/* The six accepted signature algorithms */
struct Alg
{
	const char *name;
	const char *sigAlg;
	const char *keyType;
	const char *group;
	const char *digest;
};

const Alg ed25519 = { "Ed25519", "300506032b6570", "ED25519", nullptr, nullptr };
const Alg mlDsa44 = { "ML-DSA-44", "300b0609608648016503040311",
	"ML-DSA-44", nullptr, nullptr };
const Alg mlDsa65 = { "ML-DSA-65", "300b0609608648016503040312",
	"ML-DSA-65", nullptr, nullptr };
const Alg mlDsa87 = { "ML-DSA-87", "300b0609608648016503040313",
	"ML-DSA-87", nullptr, nullptr };
const Alg p256 = { "P-256", "300a06082a8648ce3d040302", "EC", "P-256",
	"SHA256" };
const Alg p384 = { "P-384", "300a06082a8648ce3d040303", "EC", "P-384",
	"SHA384" };

typedef std::shared_ptr<EVP_PKEY> Key;

Key newKey(const Alg &a)
{
	EVP_PKEY *k = a.group ?
		EVP_PKEY_Q_keygen(nullptr, nullptr, a.keyType, a.group) :
		EVP_PKEY_Q_keygen(nullptr, nullptr, a.keyType);
	if (!k)
		qFatal("no %s key", a.name);
	return Key(k, EVP_PKEY_free);
}

QByteArray spkiOf(const Key &key)
{
	unsigned char *p = nullptr;
	int len = i2d_PUBKEY(key.get(), &p);
	QByteArray out(reinterpret_cast<char *>(p), len > 0 ? len : 0);
	OPENSSL_free(p);
	return out;
}

QByteArray sign(const Key &key, const char *digest, const QByteArray &message,
		const QByteArray &context = QByteArray())
{
	std::shared_ptr<EVP_MD_CTX> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
	QByteArray copy = context;
	OSSL_PARAM params[] = {
		OSSL_PARAM_construct_octet_string("context-string",
				copy.data(), copy.size()),
		OSSL_PARAM_construct_end() };
	size_t len = 0;
	const unsigned char *m =
		reinterpret_cast<const unsigned char *>(message.constData());
	if (EVP_DigestSignInit_ex(ctx.get(), nullptr, digest, nullptr,
			nullptr, key.get(),
			context.isEmpty() ? nullptr : params) != 1 ||
	    EVP_DigestSign(ctx.get(), nullptr, &len, m, message.size()) != 1)
		qFatal("signing failed");
	QByteArray sig(static_cast<int>(len), 0);
	if (EVP_DigestSign(ctx.get(),
			reinterpret_cast<unsigned char *>(sig.data()), &len,
			m, message.size()) != 1)
		qFatal("signing failed");
	sig.resize(static_cast<int>(len));
	return sig;
}

QByteArray name(const QByteArray &caId)
{
	QByteArray der;
	if (!caIdName(caId, der))
		qFatal("bad CA ID");
	return der;
}

QByteArray commonName(const QByteArray &cn)
{
	return seq(element(0x31, seq(oid("550403") + element(0x0c, cn))));
}

QByteArray utc(const char *t) { return element(0x17, QByteArray(t)); }

QByteArray period(const QByteArray &from, const QByteArray &to)
{
	return seq(from + to);
}

int64_t at(int year, int month, int day, int h = 0, int m = 0, int s = 0)
{
	return QDateTime(QDate(year, month, day), QTime(h, m, s),
			QTimeZone::UTC).toSecsSinceEpoch();
}

const int64_t now = at(2026, 6, 1);

struct Ext
{
	QByteArray oid;
	bool critical;
	QByteArray value;

	QByteArray der() const
	{
		return seq(element(0x06, oid) +
			(critical ? element(0x01, QByteArray(1, '\xff')) :
				QByteArray()) + octets(value));
	}
};

QByteArray extensions(const QList<Ext> &list)
{
	QByteArray all;
	for (const Ext &e : list)
		all += e.der();
	return list.isEmpty() ? QByteArray() : element(0xa3, seq(all));
}

const QByteArray caId32473 = hex("81fd5901");

/* The CA certificate, unsigned unless said otherwise */
struct CaSpec
{
	QByteArray caId{ caId32473 };
	QByteArray sigAlg{ QByteArray::fromHex(ed25519.sigAlg) };
	uint64_t minSerial{ uint64_t{1} << 48 };
	uint64_t maxSerial{ (uint64_t{1} << 52) - 1 };
	QByteArray spki{};
	QByteArray subject{}, issuer{};
	QByteArray inner{ algorithm(oidUnsigned) };
	QByteArray outer{ algorithm(oidUnsigned) };
	QByteArray signature{ bits(QByteArray()) };
	QByteArray validity{ period(utc("250101000000Z"),
					utc("270101000000Z")) };
	bool mtcCritical{ true };
	/* [1] issuerUniqueID, a whole element */
	QByteArray issuerUniqueId{};
	/* further extensions; "std" adds the usual three before them */
	QList<Ext> exts{};
	bool std{ true };

	QList<Ext> standard() const
	{
		return { { hex(oidKeyUsage), true, hex("03020204") },
			{ hex(oidBasic), true, hex("30030101ff") },
			{ hex(oidMtcCa), mtcCritical,
				seq(sigAlg + derInteger(minSerial) +
					derInteger(maxSerial)) } };
	}
	QByteArray der() const
	{
		QByteArray s = subject.isEmpty() ? name(caId) : subject;
		QByteArray tbs = seq(element(0xa0, derInteger(2)) +
			derInteger(1) + inner +
			(issuer.isEmpty() ? s : issuer) + validity + s + spki +
			issuerUniqueId + extensions((std ? standard() : QList<Ext>()) + exts));
		return seq(tbs + outer + signature);
	}
};

struct Sig
{
	QByteArray id;
	QByteArray signature;
};

/* An end entity certificate with its MTCProof */
struct EeSpec
{
	uint64_t logNumber{ 1 };
	uint64_t index{ 5 };
	uint64_t start{ 0 };
	uint64_t end{ 8 };
	QByteArray caId{ caId32473 };
	/* contents of serialNumber; empty: from logNumber and index */
	QByteArray serial{};
	QByteArray version{ element(0xa0, derInteger(2)) };
	QByteArray inner{ algorithm(oidMtcProof) };
	QByteArray outer{ algorithm(oidMtcProof) };
	QByteArray issuer{};
	QByteArray validity{ period(utc("260101000000Z"),
					utc("261231235959Z")) };
	QByteArray subject{ commonName("device.example.org") };
	QByteArray spki{};
	QList<Ext> exts{ { hex("551d11"), false,
		hex("30148212") + "device.example.org" } };
	QByteArray entryExtensions{ hex("0000") };
	/* [1] issuerUniqueID, a whole element */
	QByteArray uniqueId{};
	/* the [3] element as it is, instead of one made from exts */
	QByteArray extensionsTlv{};
	QByteArray allExtensions() const
	{
		return uniqueId + (extensionsTlv.isEmpty() ?
				extensions(exts) : extensionsTlv);
	}
	/* cosigners other than the CA, in wire order with it */
	QList<Sig> before{}, after{};
	bool caSigns{ true };
	uint64_t timestamp{ 0 };
	uint64_t signedLog{ 0 };
	Key key{};
	const char *digest{ nullptr };
	QByteArray context{};
	/* changes to the proof after signing */
	std::function<void(HashList &)> editHashes{};
	std::function<void(QByteArray &)> editSignature{};
	std::function<void(QByteArray &)> editProof{};
	char unused{ 0 };

	uint64_t serialValue() const { return logNumber << 48 | index; }
	QByteArray issuerName() const
	{
		return issuer.isEmpty() ? name(caId) : issuer;
	}
	/* TBSCertificateLogEntry behind its extensions, written out here
	 * independently of both the entry builder and the verifier */
	QByteArray entry() const
	{
		mtc::der::Reader r(spki);
		QByteArray body, algorithmTlv, c;
		r.element(0x30, body);
		mtc::der::Reader k(body);
		k.element(0x30, c, &algorithmTlv);
		return entryExtensions + hex("0001") + version + issuerName() +
			validity + subject + algorithmTlv +
			octets(QCryptographicHash::hash(spki,
				QCryptographicHash::Sha256)) +
			allExtensions();
	}
	QByteArray entryHash() const { return leafHash(entry()); }

	QByteArray proof() const
	{
		HashList leaves, path;
		QByteArray root, logIdentifier, message;
		const QByteArray mine = entryHash();

		if (end <= 64 && start <= index && index < end &&
		    isValidSubtree(start, end)) {
			for (uint64_t i = 0; i < end; i++)
				leaves << (i == index ? mine :
					leafHash(QByteArray(1, char(i))));
			path = inclusionProof(leaves, index, start, end);
			root = subtreeHash(leaves, start, end);
		} else {
			root = mine;
		}
		QByteArray signature(64, 's');
		if (caSigns && logId(caId, signedLog ? signedLog : logNumber,
				logIdentifier) &&
		    cosignedSubtree(caId, timestamp, logIdentifier, start, end,
				root, message))
			signature = sign(key, digest, message, context);
		if (editSignature)
			editSignature(signature);
		if (editHashes)
			editHashes(path);

		QList<Sig> all = before;
		if (caSigns)
			all << Sig{ caId, signature };
		all << after;
		QByteArray out = entryExtensions, hashes, sigs;
		appendNumber(out, start, 6);
		appendNumber(out, end, 6);
		for (const QByteArray &h : path)
			hashes += h;
		appendNumber(out, hashes.size(), 2);
		out += hashes;
		for (const Sig &s : all) {
			appendNumber(sigs, s.id.size(), 1);
			sigs += s.id;
			appendNumber(sigs, s.signature.size(), 2);
			sigs += s.signature;
		}
		appendNumber(out, sigs.size(), 3);
		out += sigs;
		if (editProof)
			editProof(out);
		return out;
	}
	QByteArray tbs() const
	{
		return seq(version + (serial.isEmpty() ?
				derInteger(serialValue()) :
				element(0x02, serial)) +
			inner + issuerName() + validity + subject + spki +
			allExtensions());
	}
	QByteArray der() const
	{
		return seq(tbs() + outer + bits(proof(), unused));
	}
};

/* A CA and a certificate it issued */
struct Pki
{
	Key caKey;
	CaSpec ca;
	EeSpec ee;

	explicit Pki(const Alg &a = ed25519) : caKey(newKey(a))
	{
		static const Key subjectKey = newKey(p256);
		ca.spki = spkiOf(caKey);
		ca.sigAlg = QByteArray::fromHex(a.sigAlg);
		ee.spki = spkiOf(subjectKey);
		ee.key = caKey;
		ee.digest = a.digest;
	}
};

CaConfig load(const CaSpec &spec)
{
	CaConfig ca;
	QString error;
	if (!loadCa(spec.der(), ca, &error))
		qWarning("CA refused: %s", qPrintable(error));
	return ca;
}

QString outcome(const VerifyResult &r)
{
	return r.valid ? QString("valid") :
		reasonCode(r.reason) + ": " + r.detail;
}

/* "tlv" with the length of the element at "path" re-encoded in a longer
 * form, the parents rebuilt around it */
QByteArray longLength(const QByteArray &tlv, QList<int> path)
{
	mtc::der::Reader r(tlv);
	QByteArray contents;
	const uint8_t tag = static_cast<uint8_t>(tlv.at(0));

	if (!r.element(tag, contents))
		qFatal("bad element");
	if (path.isEmpty()) {
		QByteArray out(1, char(tag));
		out += '\x83';
		appendNumber(out, contents.size(), 3);
		return out + contents;
	}
	mtc::der::Reader children(contents);
	QByteArray rebuilt;
	const int wanted = path.takeFirst();
	for (int i = 0; !children.atEnd(); i++) {
		QByteArray c, child;
		if (!children.element(uint8_t(children.peek()), c, &child))
			qFatal("bad child");
		rebuilt += i == wanted ? longLength(child, path) : child;
	}
	return element(tag, rebuilt);
}

struct Case
{
	QString name;
	std::function<void(Pki &)> change;
	QString expected;
};

/* Each case changes the control; the control must be valid */
void table(const QList<Case> &cases, const Alg &a = ed25519)
{
	for (const Case &c : cases) {
		Pki p(a);
		QCOMPARE(outcome(verifyCertificate(load(p.ca), p.ee.der(),
						now)), QString("valid"));
		c.change(p);
		QString got = outcome(verifyCertificate(load(p.ca),
						p.ee.der(), now));
		QCOMPARE(c.name + ": " + got, c.name + ": " + c.expected);
	}
}

QByteArray readFile(const QString &path)
{
	QFile f(path);
	if (!f.open(QIODevice::ReadOnly))
		qFatal("cannot read %s", qPrintable(path));
	return f.readAll();
}

/* committed files, so that a seed reproduces a failure */
QByteArray corpus(const QString &name)
{
	return certificateBytes(readFile(
			SERVICE_TEST_DATA "/mtc/boringssl/" + name));
}

QByteArray pem(const char *label, const QByteArray &der)
{
	return QByteArray("-----BEGIN ") + label + "-----\n" +
		der.toBase64() + "\n-----END " + label + "-----\n";
}

/* The parts of a certificate that no mutation may change: the
 * TBSCertificate, the outer signatureAlgorithm, the unused bits, the
 * MTCProof without its signatures and the cosignature of the CA. Free
 * are only the cosignatures of other cosigners, which section 7.2 step 12
 * says to ignore. Empty if "der" has no such parts. */
QByteArray bound(const QByteArray &der, const QByteArray &caId)
{
	QByteArray cert, tbs, tbsTlv, alg, algTlv, sig, out;
	if (!mtc::der::single(der, 0x30, cert))
		return QByteArray();
	mtc::der::Reader r(cert);
	MtcProof proof;
	if (!r.element(0x30, tbs, &tbsTlv) ||
	    !r.element(0x30, alg, &algTlv) || !r.element(0x03, sig) ||
	    !r.atEnd() || !decodeMtcProof(sig.mid(1), proof))
		return QByteArray();
	QList<Cosignature> own;
	for (const Cosignature &c : proof.signatures) {
		if (c.cosignerId == caId)
			own << c;
	}
	proof.signatures = own;
	if (!encodeMtcProof(proof, out))
		return QByteArray();
	return tbsTlv + algTlv + sig.left(1) + out;
}

struct Row
{
	const char *file;
	/* "valid", a reason code, or "refused" for the CA */
	const char *expected;
	/* why the result differs from the one of BoringSSL */
	const char *deviation;
};

/* The certificates and what x509_test.cc and the tests of pki/ of
 * BoringSSL expect of them, at 2025-01-01T00:00:00Z */
QList<Row> corpusTable()
{
	const char *sha1 = "BoringSSL accepts a SHA-1 cosigner by default; "
			"BTD-337 refuses SHA-1";
	const char *ed = "BoringSSL's pki library refuses it because it has "
			"no Ed25519; BTD-337 requires Ed25519";
	const char *ku = "BoringSSL accepts a CA without keyUsage; draft-09 "
			"section 5.5 requires keyCertSign";
	const char *v = "valid";
	const char *range = "serial_out_of_range";
	const char *proof = "proof_malformed";
	const char *wrong = "wrong_signature_algorithm";
	const char *no = "refused";
	return {
	{ "cert_10_0", v, nullptr }, { "cert_10_1", v, nullptr },
	{ "cert_32_0", v, nullptr }, { "cert_33_0", v, nullptr },
	{ "cert_33_1", v, nullptr }, { "cert_2034_0", v, nullptr },
	{ "cert_2035_0", v, nullptr }, { "cert_33_11", v, nullptr },
	{ "cert_34_0", v, nullptr },
	{ "serial_at_min_and_max/cert_1_0", v, nullptr },
	{ "ca_unknown_sigalg/cert_1_0", v, ed },
	{ "cert_2_0", range, nullptr }, { "cert_5036_0", range, nullptr },
	{ "serial_below_min/cert_1_0", range, nullptr },
	{ "serial_above_max/cert_1_0", range, nullptr },
	{ "cert_33_2", "signature_invalid", nullptr },
	{ "cert_33_3", "unused_bits", nullptr },
	{ "cert_33_4", "ca_signature_missing", nullptr },
	{ "cert_33_5", proof, nullptr }, { "cert_33_6", proof, nullptr },
	{ "cert_33_7", proof, nullptr }, { "cert_35_0", proof, nullptr },
	{ "cert_36_0", proof, nullptr }, { "cert_37_0", proof, nullptr },
	{ "cert_33_8", wrong, nullptr }, { "cert_33_9", wrong, nullptr },
	{ "cert_33_10", wrong, nullptr },
	{ "ca_sha1_cosigner/cert_1_0", "unsupported_algorithm", sha1 },
	{ "ca_ext_oid_wrong/cert_1_0", no, nullptr },
	{ "old_draft_version/cert_1_0", no, nullptr },
	{ "ca_ext_trailing_data/cert_1_0", no, nullptr },
	{ "ca_id_too_long/cert_1_0", no, nullptr },
	{ "ca_min_serial_too_low/cert_1_0", no, nullptr },
	{ "ca_no_basic_constraints/cert_1_0", no, nullptr },
	{ "ca_no_key_cert_sign/cert_1_0", no, nullptr },
	{ "ca_not_ca/cert_1_0", no, nullptr },
	{ "ca_no_key_usage/cert_1_0", no, ku },
	};
}

QString caOf(const QString &file)
{
	const int slash = file.lastIndexOf('/');
	return (slash < 0 ? QString() : file.left(slash + 1)) + "ca_cert.pem";
}

/* Every truncation and 10000 seeded mutations of "valid" */
void mutate(const QByteArray &valid, unsigned seed,
		const std::function<void(const QByteArray &)> &use)
{
	for (int n = 0; n < valid.size(); n++)
		use(valid.left(n));
	std::mt19937 rnd(seed);
	auto pick = [&rnd](int n) { return int(rnd() % unsigned(n)); };
	for (int round = 0; round < 10000; round++) {
		QByteArray m = valid;
		for (int k = pick(4); k >= 0; k--) {
			int i = pick(m.size() + 1);
			switch (pick(6)) {
			case 0:
				if (i < m.size())
					m[i] = m[i] ^ (1 << pick(8));
				break;
			case 1:
				if (i < m.size())
					m[i] = char(rnd());
				break;
			case 2:
				m.insert(i, char(rnd()));
				break;
			case 3:
				m.remove(i, 1 + pick(8));
				break;
			case 4:
				if (i < m.size())
					m[i] = '\xff';
				break;
			default:
				m.insert(i, m.mid(pick(m.size() + 1),
						pick(40)));
			}
		}
		use(m);
		if (QTest::currentTestFailed())
			return;
	}
}

}

class test_service_mtc_verify : public QObject
{
	Q_OBJECT

  private slots:
	void reasonCodes()
	{
		QStringList codes;
		for (int i = 0; i <= int(Reason::expired); i++)
			codes << reasonCode(Reason(i));
		QCOMPARE(codes.join(' '), QString("not_der trailing_data "
			"unsigned_end_entity wrong_signature_algorithm "
			"signature_algorithm_parameters unused_bits "
			"proof_malformed serial_negative serial_too_large "
			"log_number_zero issuer_mismatch serial_out_of_range "
			"entry_too_large unsupported_algorithm "
			"ca_signature_missing signature_invalid "
			"unhandled_critical_extension not_yet_valid expired"));
	}

	void ownCertificateIsValid()
	{
		Pki p;
		VerifyResult r = verifyCertificate(load(p.ca), p.ee.der(), now);
		QCOMPARE(outcome(r), QString("valid"));
		QCOMPARE(r.serial.toHex(), QByteArray("01000000000005"));
		QCOMPARE(r.logNumber.value_or(0), uint64_t{1});
		QCOMPARE(r.index.value_or(0), uint64_t{5});
		QVERIFY(r.subtree);
		QCOMPARE(r.subtree->end, uint64_t{8});
		QCOMPARE(r.leafHash, p.ee.entryHash());
		QVERIFY(r.cosigners);
		QCOMPARE(r.cosigners->size(), 1);
		QCOMPARE(r.cosigners->first().id, caId32473);
		QCOMPARE(int(r.cosigners->first().status),
				int(CosignerResult::valid));
	}

	void caAccepted()
	{
		const QList<QPair<QString, std::function<void(Pki &)> > > cases {
		{ "issuerEqualsSubject", [](Pki &) { } },
		{ "unsignedPlaceholderIssuer", [](Pki &p) {
			p.ca.issuer = seq(element(0x31, seq(
				oid("2b06010505071901") +
				/* RFC 9925 3.2: an empty UTF8String */
				element(0x0c, QByteArray())))); } },
		{ "signedByOtherCa", [](Pki &p) {
			p.ca.issuer = commonName("Other CA");
			p.ca.inner = p.ca.outer = hex(p256.sigAlg);
			p.ca.signature = bits(QByteArray(70, 'x')); } },
		{ "withAkiAndIssuerAltName", [](Pki &p) {
			p.ca.exts << Ext{ hex("551d23"), false,
					hex("3003800101") }
				  << Ext{ hex("551d12"), false,
					hex("3003820161") }; } },
		{ "thirtyByteCaId", [](Pki &p) {
			p.ca.caId = p.ee.caId = QByteArray(30, 1); } },
		};
		for (const auto &c : cases) {
			Pki p;
			c.second(p);
			QString got = outcome(verifyCertificate(load(p.ca),
						p.ee.der(), now));
			QCOMPARE(c.first + ": " + got,
					c.first + ": valid");
		}
	}

	void caRefused()
	{
		const auto standard = [](Pki &p,
				const std::function<void(QList<Ext> &)> &f) {
			p.ca.exts = p.ca.standard();
			p.ca.std = false;
			f(p.ca.exts);
		};
		const QList<Case> cases {
		{ "noExtension", [&](Pki &p) { standard(p,
			[](QList<Ext> &l) { l.removeAt(2); }); },
			"no MTC certification authority extension" },
		{ "extensionNotCritical", [](Pki &p) {
			p.ca.mtcCritical = false; },
			"the MTC extension is not critical" },
		{ "extensionTwice", [&](Pki &p) { standard(p,
			[](QList<Ext> &l) { l << l.last(); }); },
			"not a DER certificate: an extension appears twice" },
		{ "extensionTrailingData", [&](Pki &p) { standard(p,
			[](QList<Ext> &l) { l[2].value += '\0'; }); },
			"MTC extension: not an MTCCertificationAuthority" },
		{ "minAboveMax", [](Pki &p) {
			p.ca.maxSerial = p.ca.minSerial - 1; },
			"MTC extension: invalid serial range" },
		{ "minBelow2p48", [](Pki &p) {
			p.ca.minSerial = (uint64_t{1} << 48) - 1; },
			"MTC extension: invalid serial range" },
		{ "subjectCommonName", [](Pki &p) {
			p.ca.subject = commonName("CA"); },
			"the subject is no CA ID of at most 32 bytes" },
		{ "caIdTooLong", [](Pki &p) {
			p.ca.subject = seq(element(0x31, seq(
				oid("2b06010505071903") +
				element(0x0d, QByteArray(33, 1))))); },
			"the subject is no CA ID of at most 32 bytes" },
		{ "noRoomForLogId", [](Pki &p) {
			p.ca.caId = QByteArray(31, 1); },
			"no log ID of the serial range fits into 32 bytes" },
		{ "noKeyUsage", [&](Pki &p) { standard(p,
			[](QList<Ext> &l) { l.removeAt(0); }); },
			"no keyUsage extension" },
		{ "noKeyCertSign", [&](Pki &p) { standard(p,
			[](QList<Ext> &l) { l[0].value = hex("03020780"); }); },
			"keyUsage without keyCertSign" },
		{ "noBasicConstraints", [&](Pki &p) { standard(p,
			[](QList<Ext> &l) { l.removeAt(1); }); },
			"no basicConstraints extension" },
		{ "notCa", [&](Pki &p) { standard(p,
			[](QList<Ext> &l) { l[1].value = hex("3000"); }); },
			"basicConstraints without cA" },
		{ "otherCriticalExtension", [](Pki &p) {
			p.ca.exts << Ext{ hex("551d1e"), true, hex("3000") }; },
			"unhandled critical extension 2.5.29.30" },
		{ "duplicateBehindMtcExtension", [](Pki &p) {
			Ext e{ hex("883703"), false, hex("0500") };
			p.ca.exts << e << e; },
			"not a DER certificate: an extension appears twice" },
		{ "unsignedWithSignature", [](Pki &p) {
			p.ca.signature = bits(QByteArray(1, 'x')); },
			"an unsigned certificate has an empty signature" },
		{ "unsignedWithIssuerUniqueId", [](Pki &p) {
			p.ca.issuerUniqueId = hex("810200aa"); },
			"an unsigned certificate has no issuerUniqueID" },
		{ "validityMonth13", [](Pki &p) {
			p.ca.validity = period(utc("250101000000Z"),
					utc("261331235959Z")); },
			"the validity cannot be read" },
		{ "unsignedWithParameters", [](Pki &p) {
			p.ca.inner = p.ca.outer = seq(oid(oidUnsigned) +
					element(0x05, QByteArray())); },
			"id-alg-unsigned must be in both fields and without "
			"parameters" },
		};
		for (const Case &c : cases) {
			Pki p;
			CaConfig ca;
			QString error;
			QVERIFY(loadCa(p.ca.der(), ca, &error));
			c.change(p);
			QVERIFY2(!loadCa(p.ca.der(), ca, &error),
					qPrintable(c.name));
			QCOMPARE(c.name + ": " + error,
					c.name + ": " + c.expected);
			QVERIFY(!ca.cert);
		}
		Pki p;
		CaConfig ca;
		QString error;
		QVERIFY(!loadCa(p.ca.der() + '\0', ca, &error));
		QCOMPARE(error, QString("not a DER certificate: data after "
					"the certificate"));
	}

	void unloadedConfigurationIsInvalid()
	{
		Pki p;
		QCOMPARE(outcome(verifyCertificate(CaConfig(), p.ee.der(),
				now)), QString("not_der: no CA configuration"));
	}

	void notDer()
	{
		Pki p;
		const CaConfig ca = load(p.ca);
		const QByteArray good = p.ee.der();
		QCOMPARE(outcome(verifyCertificate(ca, good, now)),
				QString("valid"));
		/* indices: certificate {tbs, algorithm, signature}; tbs
		 * {version, serial, signature, issuer, validity, subject,
		 * spki, extensions} */
		QByteArray c, tbs, tbsTlv;
		mtc::der::Reader top(good);
		QVERIFY(top.element(0x30, c));
		mtc::der::Reader body(c);
		QVERIFY(body.element(0x30, tbs, &tbsTlv));
		const QByteArray indefinite = seq(hex("3080") + tbs +
				hex("0000") + c.mid(tbsTlv.size()));
		EeSpec padded = p.ee;
		padded.serial = hex("00") +
				derInteger(padded.serialValue()).mid(2);
		EeSpec twice = p.ee;
		twice.exts << twice.exts.first();
		const QList<QPair<QByteArray, QString> > rows {
		{ QByteArray(), "Certificate" },
		{ QByteArray("garbage"), "Certificate" },
		{ good.left(good.size() - 1), "Certificate" },
		{ longLength(good, {}), "Certificate" },
		{ longLength(good, { 0 }), "tbsCertificate" },
		{ indefinite, "tbsCertificate" },
		{ padded.der(), "serialNumber" },
		{ longLength(good, { 0, 2 }), "signature" },
		{ longLength(good, { 0, 6 }), "subjectPublicKeyInfo" },
		{ longLength(good, { 2 }), "signatureValue" },
		{ twice.der(), "an extension appears twice" },
		};
		for (const auto &r : rows)
			QCOMPARE(outcome(verifyCertificate(ca, r.first, now)),
					"not_der: " + r.second);
		QCOMPARE(certificateBytes(pem("PUBLIC KEY", "abc")),
				QByteArray());
	}

	void trailingData()
	{
		Pki p;
		const CaConfig ca = load(p.ca);
		const QByteArray der = p.ee.der();
		const QString expected("trailing_data: data after the "
					"certificate");
		QCOMPARE(outcome(verifyCertificate(ca, der + '\0', now)),
				expected);
		const QByteArray two = pem("CERTIFICATE", der) +
					pem("CERTIFICATE", der);
		QCOMPARE(outcome(verifyCertificate(ca, certificateBytes(two),
				now)), expected);
	}

	void pemInput()
	{
		Pki p;
		const CaConfig ca = load(p.ca);
		const QByteArray der = p.ee.der();
		const QByteArray cert = pem("CERTIFICATE", der);
		const QByteArray other = pem("CERTIFICATE PROPERTIES", "abc");

		QCOMPARE(certificateBytes(cert), der);
		QCOMPARE(certificateBytes(other + cert), der);
		QCOMPARE(certificateBytes("text\n" + cert + other), der);
		QCOMPARE(certificateBytes(der), der);
		/* a broken block behind a good one */
		QCOMPARE(certificateBytes(cert + "-----BEGIN CERTIFICATE-----"
				"\nAAAA\n"), QByteArray());
		/* a DER file is never searched for PEM text */
		EeSpec inside = p.ee;
		inside.index = 1;
		EeSpec e = p.ee;
		e.subject = commonName("\n" + pem("CERTIFICATE",
							inside.der()));
		VerifyResult r = verifyCertificate(ca,
				certificateBytes(e.der()), now);
		QCOMPARE(outcome(r), QString("valid"));
		QCOMPARE(r.index.value_or(0), uint64_t{5});
	}

	void signatureAlgorithm()
	{
		const QByteArray ecdsa = hex(p256.sigAlg);
		const QByteArray withNull = seq(oid(oidMtcProof) +
					element(0x05, QByteArray()));
		table({
		{ "inner", [&](Pki &p) { p.ee.inner = ecdsa; },
			"wrong_signature_algorithm: signature" },
		{ "outer", [&](Pki &p) { p.ee.outer = ecdsa; },
			"wrong_signature_algorithm: signatureAlgorithm" },
		{ "both", [&](Pki &p) { p.ee.inner = p.ee.outer = ecdsa; },
			"wrong_signature_algorithm: signature" },
		{ "innerNull", [&](Pki &p) { p.ee.inner = withNull; },
			"signature_algorithm_parameters: signature" },
		{ "outerNull", [&](Pki &p) { p.ee.outer = withNull; },
			"signature_algorithm_parameters: signatureAlgorithm" },
		{ "unsignedEndEntity", [](Pki &p) {
			p.ee.inner = p.ee.outer = algorithm(oidUnsigned); },
			"unsigned_end_entity: signature" },
		});
		/* a classic signature by the cosigner key never verifies */
		Pki p;
		p.ee.inner = p.ee.outer = hex(ed25519.sigAlg);
		const QByteArray tbs = p.ee.tbs();
		const QByteArray cert = seq(tbs + p.ee.outer +
				bits(sign(p.caKey, nullptr, tbs)));
		QCOMPARE(outcome(verifyCertificate(load(p.ca), cert, now)),
			QString("wrong_signature_algorithm: signature"));
	}

	void unusedBits()
	{
		table({ { "one", [](Pki &p) {
			p.ee.unused = 1;
			p.ee.editProof = [](QByteArray &b) {
				b[b.size() - 1] = char(b.back() & 0xfe); };
			}, "unused_bits: signatureValue has unused bits" } });
	}

	void proofDoesNotDecode()
	{
		const auto proof = [](std::function<void(QByteArray &)> f) {
			return [f](Pki &p) { p.ee.editProof = f; };
		};
		const Sig a{ "a", "x" }, b{ "b", "x" };
		table({
		{ "emptySignatureValue",
			proof([](QByteArray &o) { o.clear(); }),
			"proof_malformed: truncated extensions" },
		{ "truncated", proof([](QByteArray &o) { o.chop(1); }),
			"proof_malformed: truncated MTCProof" },
		{ "dataAfterProof", proof([](QByteArray &o) { o += 'x'; }),
			"proof_malformed: data after the MTCProof" },
		{ "hashLengthNotMultiple", proof([](QByteArray &o) {
			o = hex("0000" "000000000000" "000000000008" "0001" "00"
				"000000"); }),
			"proof_malformed: proof length not a multiple of 32" },
		{ "cosignersUnordered", [&](Pki &p) {
			p.ee.before = { b, a }; },
			"proof_malformed: cosigners duplicate or unordered" },
		{ "cosignerTwice", [&](Pki &p) { p.ee.before = { a, a }; },
			"proof_malformed: cosigners duplicate or unordered" },
		{ "cosignerIdEmpty", [](Pki &p) {
			p.ee.before = { Sig{ QByteArray(), "x" } }; },
			"proof_malformed: invalid cosigner ID" },
		{ "extensionsUnordered", [](Pki &p) {
			p.ee.entryExtensions = hex("0008" "0002" "0000"
						"0001" "0000"); },
			"proof_malformed: extensions not in ascending order" },
		{ "extensionTwice", [](Pki &p) {
			p.ee.entryExtensions = hex("0008" "0001" "0000"
						"0001" "0000"); },
			"proof_malformed: extensions not in ascending order" },
		});
	}

	void serialNumbers()
	{
		table({
		{ "negative", [](Pki &p) { p.ee.serial = hex("ff"); },
			"serial_negative: the serial number is negative" },
		{ "tooLarge", [](Pki &p) {
			p.ee.serial = hex("010000000000000000"); },
			"serial_too_large: the serial number is above 2^64-1" },
		{ "logNumberZero", [](Pki &p) { p.ee.serial = hex("05"); },
			"log_number_zero: log number 0" },
		{ "indexAboveMaximum", [](Pki &p) {
			p.ee.index = (uint64_t{1} << 48) - 1; },
			"proof_malformed: index outside the subtree" },
		});

		Pki p;
		const CaConfig ca = load(p.ca);
		p.ee.serial = hex("ff");
		VerifyResult r = verifyCertificate(ca, p.ee.der(), now);
		QVERIFY(r.serial.isEmpty() && !r.logNumber && !r.index);
		p.ee.serial = hex("05");
		r = verifyCertificate(ca, p.ee.der(), now);
		QVERIFY(!r.logNumber && r.index);
		p.ee.serial = QByteArray();
		p.ee.index = (uint64_t{1} << 48) - 1;
		r = verifyCertificate(ca, p.ee.der(), now);
		QVERIFY(r.logNumber && !r.index && !r.subtree);

		/* the largest valid serial: log 65535, index 2^48-2 */
		Pki big;
		big.ca.maxSerial = ~uint64_t{0};
		big.ee.logNumber = 65535;
		big.ee.index = (uint64_t{1} << 48) - 2;
		big.ee.start = big.ee.index;
		big.ee.end = big.ee.index + 1;
		QCOMPARE(outcome(verifyCertificate(load(big.ca), big.ee.der(),
				now)), QString("valid"));
	}

	void issuerMismatch()
	{
		const QString expected("issuer_mismatch: "
					"the issuer is not the CA ID");
		table({
		{ "otherCaId", [](Pki &p) {
			p.ee.issuer = name(hex("81fd5902")); }, expected },
		{ "commonName", [](Pki &p) {
			p.ee.issuer = commonName("CA"); }, expected },
		{ "otherCaIdSerialOutOfRange", [](Pki &p) {
			p.ee.issuer = name(hex("81fd5902"));
			p.ca.maxSerial = p.ca.minSerial; }, expected },
		});
	}

	void serialRange()
	{
		const QString outside("serial_out_of_range: the serial number "
				"is outside minSerial and maxSerial");
		table({
		{ "belowMin", [](Pki &p) {
			p.ca.minSerial = p.ee.serialValue() + 1; }, outside },
		{ "aboveMax", [](Pki &p) {
			p.ca.maxSerial = p.ee.serialValue() - 1; }, outside },
		{ "atMin", [](Pki &p) {
			p.ca.minSerial = p.ee.serialValue(); }, "valid" },
		{ "atMax", [](Pki &p) {
			p.ca.maxSerial = p.ee.serialValue(); }, "valid" },
		});
		/* a CA ID of 30 bytes: log 128 has no log ID */
		Pki p;
		p.ca.caId = p.ee.caId = QByteArray(30, 1);
		p.ca.maxSerial = ~uint64_t{0};
		QCOMPARE(outcome(verifyCertificate(load(p.ca), p.ee.der(),
				now)), QString("valid"));
		p.ee.logNumber = 128;
		QCOMPARE(outcome(verifyCertificate(load(p.ca), p.ee.der(),
				now)), QString("serial_out_of_range: "
				"the log ID is longer than 32 bytes"));
	}

	void entryHashMatchesBuilder()
	{
		Pki p;
		TbsCertEntry t;
		t.version = p.ee.version;
		t.issuer = p.ee.issuerName();
		t.validity = p.ee.validity;
		t.subject = p.ee.subject;
		QVERIFY(setSubjectPublicKey(t, p.ee.spki));
		t.extensions = extensions(p.ee.exts);
		LogEntry entry;
		entry.type = LogEntry::tbsCertEntry;
		QByteArray bytes;
		QVERIFY(encodeTbsCertEntry(t, entry.data));
		QVERIFY(encodeLogEntry(entry, bytes));
		VerifyResult r = verifyCertificate(load(p.ca), p.ee.der(), now);
		QCOMPARE(r.leafHash, leafHash(bytes));
	}

	void entryHashCoversEveryField()
	{
		Pki p;
		const CaConfig ca = load(p.ca);
		const EeSpec control = p.ee;
		const QByteArray signedProof = control.proof();
		const QList<QPair<QString, std::function<void(EeSpec &)> > >
				changes {
		{ "validity", [](EeSpec &e) {
			e.validity = period(utc("260101000001Z"),
					utc("261231235959Z")); } },
		{ "subject", [](EeSpec &e) {
			e.subject = commonName("other.example.org"); } },
		{ "spkiAlgorithm", [](EeSpec &e) {
			e.spki = spkiOf(newKey(ed25519)); } },
		{ "publicKey", [](EeSpec &e) { e.spki = spkiOf(newKey(p256)); } },
		{ "extensions", [](EeSpec &e) {
			e.exts.first().critical = true; } },
		};
		const QString invalid("signature_invalid: the CA cosignature "
					"does not verify");
		for (const auto &c : changes) {
			EeSpec e = control;
			c.second(e);
			QVERIFY2(e.entryHash() != control.entryHash(),
					qPrintable(c.first));
			/* the changed certificate with the control's proof */
			VerifyResult r = verifyCertificate(ca,
				seq(e.tbs() + e.outer + bits(signedProof)),
				now);
			QCOMPARE(c.first + ": " + outcome(r),
					c.first + ": " + invalid);
			/* a new public key changes the key hash only */
			if (c.first != "publicKey" && c.first != "spkiAlgorithm")
				QCOMPARE(r.leafHash, e.entryHash());
		}
		/* version 2 is only possible without extensions */
		EeSpec bare = control;
		bare.exts.clear();
		const QByteArray bareProof = bare.proof();
		EeSpec v2 = bare;
		v2.version = element(0xa0, derInteger(1));
		QCOMPARE(outcome(verifyCertificate(ca, seq(bare.tbs() +
				bare.outer + bits(bareProof)), now)),
				QString("valid"));
		VerifyResult old = verifyCertificate(ca,
				seq(v2.tbs() + v2.outer + bits(bareProof)),
				now);
		QCOMPARE(outcome(old), invalid);
		QCOMPARE(old.leafHash, v2.entryHash());

		/* the issuer is compared before the hash; an entry
		 * extension is part of the proof */
		EeSpec e = control;
		e.entryExtensions = hex("0004" "0009" "0000");
		QVERIFY(e.entryHash() != control.entryHash());
		const QByteArray proof = e.entryExtensions + signedProof.mid(2);
		VerifyResult r = verifyCertificate(ca,
				seq(e.tbs() + e.outer + bits(proof)), now);
		QCOMPARE(r.leafHash, e.entryHash());
		QCOMPARE(outcome(r), invalid);
	}

	void verifierDoesNotUseTheEntryBuilder()
	{
		const QByteArray source = readFile(
				XCA_SOURCE_DIR "/lib/mtc_verify.cpp");
		QVERIFY(source.contains("verifyCertificate"));
		for (const char *builder : { "encodeTbsCertEntry",
				"encodeLogEntry", "setSubjectPublicKey",
				"decodeTbsCertEntry", "buildCertificate" })
			QVERIFY2(!source.contains(builder), builder);
	}

	void entrySize()
	{
		Pki p;
		const auto sized = [&p](int size) {
			EeSpec e = p.ee;
			e.exts = { Ext{ hex("883703"), false,
					QByteArray(60000, 'x') } };
			e.exts.first().value +=
				QByteArray(size - e.entry().size(), 'x');
			if (e.entry().size() != size)
				qFatal("size %d", int(e.entry().size()));
			return e;
		};
		const CaConfig ca = load(p.ca);
		QCOMPARE(outcome(verifyCertificate(ca, sized(65535).der(), now)),
				QString("valid"));
		QCOMPARE(outcome(verifyCertificate(ca, sized(65536).der(), now)),
			QString("entry_too_large: "
				"the log entry is longer than 65535 bytes"));
	}

	void inclusionProofs()
	{
		const QString count("proof_malformed: wrong number of hashes");
		const QString outside("proof_malformed: "
					"index outside the subtree");
		table({
		{ "invalidSubtree", [](Pki &p) { p.ee.start = 2; },
			"proof_malformed: invalid subtree" },
		{ "startAboveEnd", [](Pki &p) {
			p.ee.start = 16; p.ee.end = 8; },
			"proof_malformed: invalid subtree" },
		{ "indexBeforeStart", [](Pki &p) {
			p.ee.start = 8; p.ee.end = 16; }, outside },
		{ "indexAtEnd", [](Pki &p) { p.ee.end = 4; p.ee.index = 4; },
			outside },
		{ "missingHash", [](Pki &p) { p.ee.editHashes =
			[](HashList &h) { h.removeLast(); }; }, count },
		{ "extraHash", [](Pki &p) { p.ee.editHashes =
			[](HashList &h) { h << h.first(); }; }, count },
		{ "alteredHash", [](Pki &p) { p.ee.editHashes =
			[](HashList &h) { h[0][0] = h[0][0] ^ 1; }; },
			"signature_invalid: the CA cosignature does not "
			"verify" },
		});
	}

	void noTrustedSubtrees()
	{
		Pki p;
		p.ee.caSigns = false;
		VerifyResult r = verifyCertificate(load(p.ca), p.ee.der(), now);
		QCOMPARE(outcome(r), QString("ca_signature_missing: no "
			"cosignature; a landmark-relative certificate needs "
			"trusted subtrees"));
		QCOMPARE(notChecked().join(' '), QString("revocation "
			"trusted_subtrees external_cosigners "
			"ca_certificate_signature names key_usage"));
	}

	void algorithms()
	{
		for (const Alg &a : { ed25519, mlDsa44, mlDsa65, mlDsa87, p256,
				p384 }) {
			Pki p(a);
			QString got = outcome(verifyCertificate(load(p.ca),
						p.ee.der(), now));
			QCOMPARE(a.name + QString(": ") + got,
					a.name + QString(": valid"));
		}
	}

	void unsupportedAlgorithm()
	{
		const QString expected("unsupported_algorithm: the sigAlg of "
				"the CA and its key are no accepted pair");
		const auto pair = [](const Alg &key, const char *sigAlg,
				const char *digest) {
			Pki p(key);
			p.ca.sigAlg = QByteArray::fromHex(sigAlg);
			p.ee.digest = digest;
			return outcome(verifyCertificate(load(p.ca),
						p.ee.der(), now));
		};
		/* ecdsa-with-SHA1 */
		QCOMPARE(pair(p256, "300906072a8648ce3d0401", "SHA1"),
				expected);
		/* ecdsa-with-SHA256 with NULL parameters */
		QCOMPARE(pair(p256, "300c06082a8648ce3d0403020500", "SHA256"),
				expected);
		QCOMPARE(pair(p256, p384.sigAlg, "SHA384"), expected);
		QCOMPARE(pair(mlDsa44, mlDsa65.sigAlg, nullptr), expected);
		/* sha256WithRSAEncryption, an unknown OID */
		QCOMPARE(pair(p256, "300d06092a864886f70d01010b0500", "SHA256"),
				expected);
		QCOMPARE(pair(ed25519, "3005060388370f", nullptr), expected);
	}

	void cosigners()
	{
		const Sig a{ "a", "x" };
		table({
		{ "onlyUnknownCosigners", [&](Pki &p) {
			p.ee.caSigns = false; p.ee.before = { a }; },
			"ca_signature_missing: no cosignature of the CA" },
		{ "garbageSignature", [&](Pki &p) { p.ee.before = { a }; },
			"valid" },
		{ "emptySignature", [](Pki &p) {
			p.ee.before = { Sig{ "a", QByteArray() } }; }, "valid" },
		{ "idThatIsNoTrustAnchorId", [](Pki &p) {
			p.ee.before = { Sig{ hex("80"), "x" } }; }, "valid" },
		{ "id33Bytes", [](Pki &p) {
			p.ee.after = { Sig{ QByteArray(33, 1), "x" } }; },
			"valid" },
		{ "id255Bytes", [](Pki &p) {
			p.ee.after = { Sig{ QByteArray(255, 1), "x" } }; },
			"valid" },
		{ "idWithComponent2p64", [](Pki &p) {
			p.ee.after = { Sig{
				hex("81fd59834882808080808080808000"), "x" } };
			}, "valid" },
		});
		Pki p;
		p.ee.before = { a };
		VerifyResult r = verifyCertificate(load(p.ca), p.ee.der(), now);
		QVERIFY(r.cosigners);
		QCOMPARE(r.cosigners->size(), 2);
		QCOMPARE(int(r.cosigners->at(0).status),
				int(CosignerResult::unknown));
		QCOMPARE(int(r.cosigners->at(1).status),
				int(CosignerResult::valid));

		/* several valid encodings of one TBSCertificate: the result
		 * and the leaf hash are the same, the bytes are not */
		Pki plain;
		const VerifyResult one = verifyCertificate(load(plain.ca),
						plain.ee.der(), now);
		QVERIFY(one.valid && r.valid);
		QCOMPARE(r.leafHash, one.leafHash);
		QVERIFY(p.ee.der() != plain.ee.der());
	}

	void signatureInvalid()
	{
		const QString expected("signature_invalid: the CA cosignature "
					"does not verify");
		const auto edit = [](std::function<void(QByteArray &)> f) {
			return [f](Pki &p) { p.ee.editSignature = f; };
		};
		for (const Alg &a : { ed25519, mlDsa44, p256 }) {
			table({
			{ "bitFlip", edit([](QByteArray &s) {
				s[s.size() / 2] = s[s.size() / 2] ^ 1; }),
				expected },
			{ "otherKey", [&](Pki &p) { p.ee.key = newKey(a); },
				expected },
			{ "emptySignature",
				edit([](QByteArray &s) { s.clear(); }),
				expected },
			{ "trailingByte",
				edit([](QByteArray &s) { s += '\0'; }),
				expected },
			}, a);
		}
		table({ { "mlDsaWithContext", [](Pki &p) {
			p.ee.context = "context"; }, expected } }, mlDsa44);
		/* both verify over their own message, not over the one of
		 * the certificate (timestamp 0, its log) */
		table({
		{ "timestampedSignature", [](Pki &p) {
			p.ee.timestamp = 1782000000; }, expected },
		{ "signatureOfOtherLog", [](Pki &p) {
			p.ee.signedLog = 2; }, expected },
		});
		Pki p;
		p.ee.editSignature = [](QByteArray &s) { s.clear(); };
		VerifyResult r = verifyCertificate(load(p.ca), p.ee.der(), now);
		QVERIFY(r.cosigners && !r.cosigners->isEmpty());
		QCOMPARE(int(r.cosigners->first().status),
				int(CosignerResult::invalid));
	}

	void criticalExtensions()
	{
		const auto with = [](const char *id, const char *value) {
			return [id, value](Pki &p) {
				p.ee.exts = { Ext{ hex(id), true, hex(value) } };
			};
		};
		table({
		{ "unknownOid", with("883703", "0500"),
			"unhandled_critical_extension: 2.999.3" },
		{ "nameConstraints", with("551d1e", "3000"),
			"unhandled_critical_extension: 2.5.29.30" },
		{ "mtcCaExtension", with(oidMtcCa, "3000"),
			"unhandled_critical_extension: 1.3.6.1.5.5.7.1.38" },
		{ "keyUsage", with(oidKeyUsage, "03020780"), "valid" },
		{ "extKeyUsage", with("551d25", "300a06082b06010505070301"),
			"valid" },
		{ "basicConstraints", with(oidBasic, "3000"), "valid" },
		{ "subjectAltName", with("551d11", "3003820161"), "valid" },
		});
	}

	/* RFC 5280 4.1.2: versions 1 to 3, unique IDs from v2 on,
	 * extensions in v3 and never an empty list. Signed as they are. */
	void versionAndExtensions()
	{
		const auto version = [](const char *v) {
			return [v](Pki &p) { p.ee.version = hex(v); };
		};
		table({
		{ "v3", version("a003020102"), "valid" },
		{ "v2WithExtensions", version("a003020101"),
			"not_der: extensions outside version 3" },
		{ "v1WithExtensions", version(""),
			"not_der: extensions outside version 3" },
		{ "v2", [](Pki &p) { p.ee.version = hex("a003020101");
			p.ee.exts.clear(); }, "valid" },
		{ "v1", [](Pki &p) { p.ee.version.clear();
			p.ee.exts.clear(); }, "valid" },
		{ "v1WithUniqueId", [](Pki &p) { p.ee.version.clear();
			p.ee.exts.clear(); p.ee.uniqueId = hex("810200aa"); },
			"not_der: unique identifier in version 1" },
		{ "v1Encoded", version("a003020100"), "not_der: version" },
		{ "version7", version("a003020107"), "not_der: version" },
		{ "noExtensionList", [](Pki &p) {
			p.ee.extensionsTlv = hex("a3023000"); },
			"not_der: an empty extension list" },
		});
	}

	/* The search for a repeated extension must not grow with the
	 * square of their number: about 1 MiB of them, the last a repeat,
	 * so that nothing but that search runs */
	void manyExtensions()
	{
		Pki p;
		const CaConfig ca = load(p.ca);
		QByteArray all;
		const int count = 115000;
		for (int i = 0; i <= count; i++) {
			const int n = i == count ? 0 : i;
			all += hex("30070603") + char(n >> 16) +
				char(n >> 8) + char(n) + hex("0400");
		}
		p.ee.extensionsTlv = element(0xa3, seq(all));
		const QByteArray der = seq(p.ee.tbs() + p.ee.outer +
				bits(QByteArray()));
		QElapsedTimer timer;
		timer.start();
		QCOMPARE(outcome(verifyCertificate(ca, der, now)),
			QString("not_der: an extension appears twice"));
#ifndef __SANITIZE_ADDRESS__
		/* a set takes a fraction of a second; the generous bound
		 * holds on a loaded host */
		const qint64 ms = timer.elapsed();
		QVERIFY2(ms < 10000, QByteArray::number(ms));
#endif
	}

	void validityPeriods()
	{
		Pki p;
		const CaConfig ca = load(p.ca);
		const QByteArray der = p.ee.der();
		const auto check = [&](int64_t t) {
			return outcome(verifyCertificate(ca, der, t));
		};
		const int64_t from = at(2026, 1, 1);
		const int64_t to = at(2026, 12, 31, 23, 59, 59);
		QCOMPARE(check(from - 1),
				QString("not_yet_valid: certificate"));
		QCOMPARE(check(from), QString("valid"));
		QCOMPARE(check(to), QString("valid"));
		QCOMPARE(check(to + 1), QString("expired: certificate"));
		/* a time no ASN.1 time can express is not a broken
		 * certificate: years 10000 and -1 */
		QCOMPARE(check(at(9999, 12, 31, 23, 59, 59) + 3600),
				QString("expired: certificate"));
		QCOMPARE(check(at(1, 1, 1) - 63 * 366 * 86400LL),
				QString("not_yet_valid: certificate"));

		table({
		{ "caNotYetValid", [](Pki &p) {
			p.ca.validity = period(utc("260701000000Z"),
					utc("270101000000Z")); },
			"not_yet_valid: CA certificate" },
		{ "caExpired", [](Pki &p) {
			p.ca.validity = period(utc("250101000000Z"),
					utc("260101000000Z")); },
			"expired: CA certificate" },
		{ "malformedNotBefore", [](Pki &p) {
			p.ee.validity = period(utc("2601010000Z"),
					utc("261231235959Z")); },
			"not_der: OpenSSL refuses the certificate" },
		{ "malformedNotAfter", [](Pki &p) {
			p.ee.validity = period(utc("260101000000Z"),
					utc("261331235959Z")); },
			"not_der: certificate" },
		});
	}

	/* ---- robustness (ASan and UBSan) ---------------------------- */

	/* Every byte of a certificate is bound but the cosignatures of
	 * cosigners other than the CA */
	void everyByteIsBoundOrFree()
	{
		CaConfig ca;
		QVERIFY(loadCa(corpus("ca_cert.pem"), ca));
		const int64_t t = at(2025, 1, 1);
		const QByteArray der = corpus("cert_10_0.pem");
		QVERIFY(verifyCertificate(ca, der, t).valid);

		QByteArray cert, tbs, alg, sig;
		QVERIFY(mtc::der::single(der, 0x30, cert));
		mtc::der::Reader r(cert);
		QVERIFY(r.element(0x30, tbs) && r.element(0x30, alg) &&
			r.element(0x03, sig));
		MtcProof proof;
		QVERIFY(decodeMtcProof(sig.mid(1), proof));
		QVector<int> freeId(der.size()), freeSignature(der.size());
		int others = 0;
		for (const Cosignature &c : proof.signatures) {
			if (c.cosignerId == ca.caId)
				continue;
			const int pos = der.indexOf(c.signature);
			QVERIFY(pos > 0);
			for (int i = 0; i < c.signature.size(); i++)
				freeSignature[pos + i] = 1;
			/* opaque<1..2^8-1> ID, opaque<0..2^16-1> signature */
			const int id = pos - 2 - c.cosignerId.size();
			QCOMPARE(der.mid(id, c.cosignerId.size()),
					c.cosignerId);
			for (int i = 0; i < c.cosignerId.size(); i++)
				freeId[id + i] = 1;
			others++;
		}
		QVERIFY(others > 0);

		/* every bound byte; of the free signatures, thousands of
		 * equal bytes, a sample (the time under ASan) */
		for (int i = 0; i < der.size(); i++) {
			if (freeSignature[i] && i % 97)
				continue;
			for (int bit : { 0x01, 0x80 }) {
				QByteArray m = der;
				m[i] = char(m.at(i) ^ bit);
				const bool valid =
					verifyCertificate(ca, m, t).valid;
				const QByteArray where = "byte " +
					QByteArray::number(i);
				if (freeSignature[i])
					QVERIFY2(valid, where);
				else if (!freeId[i])
					QVERIFY2(!valid, where);
			}
		}
	}

	void mutatedCertificates()
	{
		CaConfig ca;
		QVERIFY(loadCa(corpus("ca_cert.pem"), ca));
		const int64_t t = at(2025, 1, 1);
		const QByteArray valid = corpus("cert_10_0.pem");
		QVERIFY(verifyCertificate(ca, valid, t).valid);
		const QByteArray kept = bound(valid, ca.caId);
		QVERIFY(!kept.isEmpty());
		int otherEncodings = 0;
		mutate(valid, 337, [&](const QByteArray &m) {
			if (m == valid || !verifyCertificate(ca, m, t).valid)
				return;
			QVERIFY2(bound(m, ca.caId) == kept,
					m.toHex().constData());
			otherEncodings++;
		});
		/* the free fields are reached */
		QVERIFY(otherEncodings > 0);
	}

	void mutatedCaCertificates()
	{
		CaConfig original;
		const QByteArray caDer = corpus("ca_cert.pem");
		QVERIFY(loadCa(caDer, original));
		const int64_t t = at(2025, 1, 1);
		const QByteArray cert = corpus("cert_10_0.pem");
		const VerifyResult control = verifyCertificate(original, cert,
								t);
		QVERIFY(control.valid);
		uint64_t serial = 0;
		for (char b : control.serial)
			serial = serial << 8 | static_cast<uint8_t>(b);
		/* bytes of the CA certificate that no check covers may
		 * change; what the result rests on may not */
		mutate(caDer, 338, [&](const QByteArray &m) {
			CaConfig ca;
			if (!loadCa(m, ca) ||
			    !verifyCertificate(ca, cert, t).valid)
				return;
			QCOMPARE(ca.caId, original.caId);
			QCOMPARE(ca.params.sigAlg, original.params.sigAlg);
			QCOMPARE(ca.spkiAlgorithm, original.spkiAlgorithm);
			QVERIFY(serial >= ca.params.minSerial &&
				serial <= ca.params.maxSerial);
		});
	}

	/* ---- BoringSSL corpus ----------------------------------------- */

	void corpusFiles()
	{
		const QString dir(SERVICE_TEST_DATA "/mtc/boringssl/");
		QStringList known;
		for (const Row &row : corpusTable()) {
			const QString file = QString(row.file) + ".pem";
			known << file << caOf(file);
		}
		/* the directory with no certificate */
		known << "ca_widest_validity/ca_cert.pem" << "README.txt"
			<< "LICENSE";
		known.removeDuplicates();
		QDirIterator it(dir, QDir::Files,
				QDirIterator::Subdirectories);
		int files = 0;
		while (it.hasNext()) {
			const QString f = it.next().mid(dir.size());
			QVERIFY2(known.contains(f),
					qPrintable(f + " has no row"));
			files++;
		}
		QCOMPARE(files, known.size());
		QCOMPARE(corpusTable().size(), 37);
	}

	void corpusProvenance()
	{
		const QJsonObject doc = QJsonDocument::fromJson(readFile(
			SERVICE_TEST_DATA "/mtc/PROVENANCE.json")).object();
		int checked = 0;
		for (const QJsonValue &v : doc["files"].toArray()) {
			const QString file = v.toObject()["file"].toString();
			if (!file.startsWith("boringssl/"))
				continue;
			const QByteArray data = readFile(
				SERVICE_TEST_DATA "/mtc/" + file);
			QCOMPARE(file + " " + QString::fromLatin1(
				QCryptographicHash::hash(data,
					QCryptographicHash::Sha256).toHex()),
				file + " " + v.toObject()["sha256"].toString());
			checked++;
		}
		QCOMPARE(checked, 55);
	}

	void corpusResults()
	{
		const int64_t t = at(2025, 1, 1);
		for (const Row &row : corpusTable()) {
			const QString file = QString(row.file) + ".pem";
			CaConfig ca;
			QString got("refused");
			if (loadCa(corpus(caOf(file)), ca)) {
				VerifyResult r = verifyCertificate(ca,
						corpus(file), t);
				got = r.valid ? QString("valid") :
						reasonCode(r.reason);
			}
			QCOMPARE(file + " " + got,
					file + " " + QString(row.expected));
		}
		CaConfig ca;
		QVERIFY(loadCa(corpus("ca_widest_validity/ca_cert.pem"), ca));
		QCOMPARE(outcome(verifyCertificate(ca, corpus("cert_10_0.pem"),
				t)), QString("valid"));
	}

	/* every valid corpus certificate is rebuilt byte for byte from
	 * entry, SPKI, serial number and proof */
	void corpusRebuilt()
	{
		int rebuilt = 0;
		for (const Row &row : corpusTable()) {
			if (QByteArray(row.expected) != "valid")
				continue;
			const QByteArray der = corpus(QString(row.file) +
							".pem");
			QByteArray cert, tbs, c, tlv, signature, number;
			QList<QByteArray> fields;
			QVERIFY(mtc::der::single(der, 0x30, cert));
			mtc::der::Reader outer(cert);
			QVERIFY(outer.element(0x30, tbs));
			QVERIFY(outer.element(0x30, c));
			QVERIFY(outer.element(0x03, signature));
			mtc::der::Reader r(tbs);
			while (!r.atEnd()) {
				QVERIFY(r.element(uint8_t(r.peek()), c, &tlv));
				fields << tlv;
			}
			/* version, serial, signature, issuer, validity,
			 * subject, spki, then the optional fields */
			QVERIFY(fields.size() >= 7);
			TbsCertEntry entry;
			entry.version = fields[0];
			entry.issuer = fields[3];
			entry.validity = fields[4];
			entry.subject = fields[5];
			QVERIFY(setSubjectPublicKey(entry, fields[6]));
			for (const QByteArray &f : fields.mid(7)) {
				if (f.at(0) == '\x81')
					entry.issuerUniqueId = f;
				else if (f.at(0) == '\x82')
					entry.subjectUniqueId = f;
				else
					entry.extensions = f;
			}
			QByteArray data, again;
			QString error;
			QVERIFY(encodeTbsCertEntry(entry, data));
			uint64_t serial = 0;
			QVERIFY(mtc::der::single(fields[1], 0x02, number));
			for (char b : number)
				serial = serial << 8 | static_cast<uint8_t>(b);
			QVERIFY2(buildCertificate(data, fields[6], serial,
					signature.mid(1), again, &error),
					qPrintable(error));
			QVERIFY2(again == der, row.file);
			rebuilt++;
		}
		QCOMPARE(rebuilt, 11);
	}
};

QTEST_GUILESS_MAIN(test_service_mtc_verify)
#include "test_service_mtc_verify.moc"
