/* vi: set sw=4 ts=4:
 *
 * lib/mtc_tree against the test vectors of
 * draft-ietf-plants-merkle-tree-certs-09 Appendix C (BTD-336). The
 * expected values are those of the draft (data/mtc/), not output of the
 * code under test.
 */

#include <QCryptographicHash>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTest>

#include "lib/exception.h"
#include "lib/mtc_tree.h"

using namespace mtc;

/* Under AddressSanitizer the three accumulated tests of Appendix C.1 run a
 * sample of the tree sizes and do not compare the draft's hash over all of
 * them: every size takes above ten minutes there on a loaded host
 * (BTD-337). The normal build runs and compares all sizes. */
#ifdef __SANITIZE_ADDRESS__
static constexpr bool everySize = false;
#else
static constexpr bool everySize = true;
#endif

class test_service_mtc_tree : public QObject
{
	Q_OBJECT

	QJsonObject vectors{};
	HashList leaves{};
	int maxSize{};

	QByteArray expected(const char *name) const
	{
		return vectors["accumulated"].toObject()[name].toString()
			.toLatin1();
	}
	static QByteArray range(uint64_t start, uint64_t end)
	{
		return "[" + QByteArray::number(qulonglong(start)) + ", " +
			QByteArray::number(qulonglong(end)) + ")";
	}
	static QByteArray hexLine(const HashList &proof)
	{
		QByteArray line;
		for (const QByteArray &h : proof)
			line += " " + h.toHex();
		return line + "\n";
	}
	bool sampled(int n) const
	{
		return everySize || n <= 17 || n % 32 <= 1 || n >= maxSize - 1;
	}
	static QByteArray flipped(QByteArray h)
	{
		h[7] = h[7] ^ 0x10;
		return h;
	}
	/* Appendix C.1.2 steps 3 and 4, C.1.3 steps 3 and 4: truncated
	 * and extended by one byte and by a full hash */
	static QList<HashList> mutations(const HashList &proof)
	{
		QList<HashList> list;
		QByteArray extra(hashSize, '\x5a');

		if (!proof.isEmpty()) {
			HashList cut = proof;
			cut.removeLast();
			list << cut;
			cut = proof;
			cut.last().chop(1);
			list << cut;
		}
		HashList more = proof;
		more << extra;
		list << more;
		more = proof;
		more << QByteArray(1, '\x5a');
		list << more;
		if (!proof.isEmpty()) {
			more = proof;
			more.last() += '\x5a';
			list << more;
		}
		return list;
	}
	static QJsonArray large(const char *file)
	{
		QFile f(QString(SERVICE_TEST_DATA "/mtc/") + file);
		if (!f.open(QIODevice::ReadOnly))
			qFatal("cannot read %s", file);
		return QJsonDocument::fromJson(f.readAll()).array();
	}
	static QByteArray base64(const QJsonValue &v)
	{
		return QByteArray::fromBase64(v.toString().toLatin1());
	}
	/* The hashes of a proof, concatenated in the file */
	static HashList hashes(const QJsonValue &v)
	{
		QByteArray all = base64(v);
		HashList list;
		if (all.size() % hashSize)
			qFatal("broken proof");
		for (int i = 0; i < all.size(); i += hashSize)
			list << all.mid(i, hashSize);
		return list;
	}
	static uint64_t number(const QJsonValue &v)
	{
		return v.toString().toULongLong();
	}

  private slots:
	void initTestCase()
	{
		QFile f(SERVICE_TEST_DATA "/mtc/draft09-appendix-c.json");
		QVERIFY(f.open(QIODevice::ReadOnly));
		vectors = QJsonDocument::fromJson(f.readAll()).object();
		maxSize = vectors["accumulated"].toObject()["max_tree_size"]
			.toInt();
		QCOMPARE(maxSize, 130);
		/* d[0] = 0x00, d[1] = 0x01, ... */
		for (int i = 0; i < maxSize; i++)
			leaves << leafHash(QByteArray(1, char(i)));
	}

	void hashes()
	{
		/* SHA-256 of the empty string (FIPS 180-4) */
		QCOMPARE(emptyHash().toHex(), QByteArray("e3b0c44298fc1c149a"
			"fbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
		QCOMPARE(leafHash("x"), QCryptographicHash::hash(
			QByteArray("\0x", 2), QCryptographicHash::Sha256));
		QCOMPARE(nodeHash("a", "b"), QCryptographicHash::hash(
			"\1ab", QCryptographicHash::Sha256));
	}

	/* C.1.1 */
	void accumulatedSubtreeHashes()
	{
		QCryptographicHash h(QCryptographicHash::Sha256);
		for (int end = 0; end <= maxSize; end++) {
			if (!sampled(end))
				continue;
			for (int start = 0; start <= end; start++) {
				if (!isValidSubtree(start, end))
					continue;
				h.addData(range(start, end) + " " +
					subtreeHash(leaves, start, end)
						.toHex() + "\n");
			}
		}
		if (everySize)
			QCOMPARE(h.result().toHex(),
					expected("subtree_hashes"));
	}

	/* C.1.2 */
	void accumulatedInclusionProofs()
	{
		QCryptographicHash h(QCryptographicHash::Sha256);
		for (int end = 0; end <= maxSize; end++) {
		if (!sampled(end))
			continue;
		for (int start = 0; start <= end; start++) {
			if (!isValidSubtree(start, end))
				continue;
			QByteArray root = subtreeHash(leaves, start, end);
			for (int i = start; i < end; i++) {
				HashList p = inclusionProof(leaves, i,
							start, end);
				h.addData(QByteArray::number(i) + " " +
					range(start, end) + hexLine(p));

				QByteArray got;
				QVERIFY(evaluateInclusionProof(p, i, start,
						end, leaves.at(i), got));
				QCOMPARE(got, root);
				QVERIFY(verifyInclusionProof(p, i, start, end,
						leaves.at(i), root));
				for (const HashList &bad : mutations(p)) {
					QByteArray out;
					QVERIFY(!evaluateInclusionProof(bad, i,
						start, end, leaves.at(i), out));
				}
				QVERIFY(!verifyInclusionProof(p, i, start, end,
						flipped(leaves.at(i)), root));
				QVERIFY(!verifyInclusionProof(p, i, start, end,
						leaves.at(i), flipped(root)));
			}
		}}
		if (everySize)
			QCOMPARE(h.result().toHex(),
					expected("inclusion_proofs"));
	}

	/* C.1.3 */
	void accumulatedConsistencyProofs()
	{
		QCryptographicHash h(QCryptographicHash::Sha256);
		for (int n = 0; n <= maxSize; n++) {
		if (!sampled(n))
			continue;
		QByteArray root = subtreeHash(leaves, 0, n);
		for (int end = 0; end <= n; end++) {
		for (int start = 0; start <= end; start++) {
			if (!isValidSubtree(start, end))
				continue;
			HashList p = consistencyProof(leaves, n, start, end);
			h.addData(range(start, end) + " " +
				QByteArray::number(n) + hexLine(p));

			QByteArray node = subtreeHash(leaves, start, end);
			QVERIFY(verifyConsistencyProof(start, end, n, p,
						node, root));
			for (const HashList &bad : mutations(p))
				QVERIFY(!verifyConsistencyProof(start, end, n,
						bad, node, root));
			QVERIFY(!verifyConsistencyProof(start, end, n, p,
						flipped(node), root));
			if (start != end)
				QVERIFY(!verifyConsistencyProof(start, end, n,
						p, node, flipped(root)));
		}}}
		if (everySize)
			QCOMPARE(h.result().toHex(),
					expected("consistency_proofs"));
	}

	/* C.1.4 */
	void accumulatedCoveringSubtrees()
	{
		QCryptographicHash h(QCryptographicHash::Sha256);
		for (int end = 0; end <= maxSize; end++) {
			for (int start = 0; start <= end; start++) {
				Subtree l, r;
				QVERIFY(coveringSubtrees(start, end, l, r));
				h.addData(range(l.start, l.end) + " " +
					range(r.start, r.end) + "\n");
			}
		}
		QCOMPARE(h.result().toHex(), expected("covering_subtrees"));
	}

	/* Proofs of trees with up to about 2^48 entries, produced by the
	 * working group's demo (data/mtc/PROVENANCE.json) */
	void largeInclusionProofs()
	{
		const QJsonArray cases = large("large_inclusion_proofs.json");
		QCOMPARE(cases.size(), 24);
		for (const QJsonValue &v : cases) {
			QJsonObject o = v.toObject();
			uint64_t index = number(o["Index"]);
			uint64_t start = number(o["Start"]);
			uint64_t end = number(o["End"]);
			QByteArray entry = base64(o["EntryHash"]);
			QByteArray root = base64(o["SubtreeHash"]);
			HashList p = hashes(o["Proof"]);

			QVERIFY(verifyInclusionProof(p, index, start, end,
						entry, root));
			for (const HashList &bad : mutations(p))
				QVERIFY(!verifyInclusionProof(bad, index, start,
						end, entry, root));
			QVERIFY(!verifyInclusionProof(p, index, start, end,
						flipped(entry), root));
			QVERIFY(!verifyInclusionProof(p, index, start, end,
						entry, flipped(root)));
		}
	}

	void largeConsistencyProofs()
	{
		const QJsonArray cases =
				large("large_consistency_proofs.json");
		QCOMPARE(cases.size(), 21);
		for (const QJsonValue &v : cases) {
			QJsonObject o = v.toObject();
			uint64_t start = number(o["Start"]);
			uint64_t end = number(o["End"]);
			uint64_t n = number(o["TreeSize"]);
			QByteArray node = base64(o["SubtreeHash"]);
			QByteArray root = base64(o["TreeHash"]);
			HashList p = hashes(o["Proof"]);

			QVERIFY(verifyConsistencyProof(start, end, n, p,
						node, root));
			for (const HashList &bad : mutations(p))
				QVERIFY(!verifyConsistencyProof(start, end, n,
						bad, node, root));
			QVERIFY(!verifyConsistencyProof(start, end, n, p,
						flipped(node), root));
			if (start != end)
				QVERIFY(!verifyConsistencyProof(start, end, n,
						p, node, flipped(root)));
		}
	}

	/* An empty tree has the hash of the empty string as its root;
	 * any other root is refused (rule after -09) */
	void emptyTree()
	{
		QByteArray empty = emptyHash();
		QByteArray other(hashSize, '\x11');

		QVERIFY(verifyConsistencyProof(0, 0, 0, {}, empty, empty));
		QVERIFY(!verifyConsistencyProof(0, 0, 0, {}, empty, other));
		QVERIFY(!verifyConsistencyProof(0, 0, 0, {}, other, empty));
		QVERIFY(!verifyConsistencyProof(0, 0, 0, { empty },
					empty, empty));
	}

	/* C.2.1, up to 2^64-1 */
	void largeSubtreeValidity()
	{
		const QJsonArray valid = vectors["valid_subtrees"].toArray();
		const QJsonArray invalid =
				vectors["invalid_subtrees"].toArray();
		QCOMPARE(valid.size(), 6);
		QCOMPARE(invalid.size(), 6);
		for (const QJsonValue &v : valid)
			QVERIFY(isValidSubtree(number(v.toArray()[0]),
					number(v.toArray()[1])));
		for (const QJsonValue &v : invalid)
			QVERIFY(!isValidSubtree(number(v.toArray()[0]),
					number(v.toArray()[1])));
		QVERIFY(!isValidSubtree(1, 0));
		QVERIFY(isValidSubtree(UINT64_MAX, UINT64_MAX));
	}

	/* C.2.4 */
	void largeCoveringSubtrees()
	{
		const QJsonArray list = vectors["covering_subtrees"].toArray();
		QCOMPARE(list.size(), 15);
		for (const QJsonValue &v : list) {
			QJsonObject o = v.toObject();
			Subtree l, r;
			QVERIFY(coveringSubtrees(number(o["range"].toArray()[0]),
				number(o["range"].toArray()[1]), l, r));
			QCOMPARE(l.start, number(o["left"].toArray()[0]));
			QCOMPARE(l.end, number(o["left"].toArray()[1]));
			QCOMPARE(r.start, number(o["right"].toArray()[0]));
			QCOMPARE(r.end, number(o["right"].toArray()[1]));
			QVERIFY(isValidSubtree(l.start, l.end));
			QVERIFY(isValidSubtree(r.start, r.end));
		}
		Subtree l, r;
		QVERIFY(!coveringSubtrees(2, 1, l, r));
	}

	/* Huge numbers from untrusted input: rejected without overflow
	 * (the UBSan run of the gate covers this) */
	void hugeArgumentsOfTheChecks()
	{
		QByteArray h(hashSize, '\x22');
		QByteArray out;
		HashList long_(200, h);
		const uint64_t values[] = { 0, 1, uint64_t{1} << 47,
			uint64_t{1} << 63, UINT64_MAX - 1, UINT64_MAX };

		for (uint64_t start : values) {
			for (uint64_t end : values) {
				for (uint64_t n : values) {
					QVERIFY(!verifyConsistencyProof(start,
						end, n, long_, h, h));
				}
				QVERIFY(!evaluateInclusionProof(long_, start,
						start, end, h, out));
			}
		}
		/* the last entry of the largest subtree: one hash per bit
		 * set in the index, 63 */
		HashList p(63, h);
		QVERIFY(evaluateInclusionProof(p, UINT64_MAX - 1, 0,
					UINT64_MAX, h, out));
	}

	void producerRefusesBadArguments()
	{
		QVERIFY_THROWS_EXCEPTION(errorEx,
					subtreeHash(leaves, 0, 131));
		QVERIFY_THROWS_EXCEPTION(errorEx,
					subtreeHash(leaves, 1, 3));
		QVERIFY_THROWS_EXCEPTION(errorEx,
					subtreeHash(leaves, 3, 2));
		QVERIFY_THROWS_EXCEPTION(errorEx,
					inclusionProof(leaves, 8, 4, 8));
		QVERIFY_THROWS_EXCEPTION(errorEx,
					consistencyProof(leaves, 3, 0, 4));
		QVERIFY_THROWS_EXCEPTION(errorEx,
					consistencyProof(leaves, 131, 0, 4));
	}
};

QTEST_GUILESS_MAIN(test_service_mtc_tree)
#include "test_service_mtc_tree.moc"
