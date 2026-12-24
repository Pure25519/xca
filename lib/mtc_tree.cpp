/* vi: set sw=4 ts=4:
 *
 * Subtrees of a Merkle Tree, draft-ietf-plants-merkle-tree-certs-09
 * section 4 (BTD-336). Experimental.
 */

#include "mtc_tree.h"

#include <openssl/evp.h>

#include "exception.h"

namespace mtc
{

/* Number of bits of v: 0 for 0, 64 for 2^63 and above */
static int bitWidth(uint64_t v)
{
	int width = 0;
	while (v) {
		v >>= 1;
		width++;
	}
	return width;
}

/* The low "bits" bits set, for 0 <= bits <= 64 */
static uint64_t lowMask(int bits)
{
	return bits >= 64 ? ~uint64_t{0} : (uint64_t{1} << bits) - 1;
}

bool isValidSubtree(uint64_t start, uint64_t end)
{
	if (start > end)
		return false;
	uint64_t size = end - start;
	/* BIT_CEIL of a size above 2^63 is 2^64 */
	if (size > (uint64_t{1} << 63))
		return start == 0;
	/* BIT_CEIL(size) - 1; 0 for the sizes 0 and 1 */
	uint64_t mask = size <= 1 ? 0 : lowMask(bitWidth(size - 1));
	return (start & mask) == 0;
}

bool coveringSubtrees(uint64_t start, uint64_t end,
				Subtree &left, Subtree &right)
{
	if (start > end)
		return false;
	if (end - start <= 1) {
		left = { start, end };
		right = { end, end };
		return true;
	}
	uint64_t last = end - 1;
	/* end - start >= 2, so start and last differ and split >= 0 */
	int split = bitWidth(start ^ last) - 1;
	uint64_t mask = lowMask(split);
	uint64_t mid = last & ~mask;
	int leftSplit = bitWidth(~start & mask);
	uint64_t leftStart = start & ~lowMask(leftSplit);
	left = { leftStart, mid };
	right = { mid, end };
	return true;
}

static QByteArray sha256(const QByteArray &prefix, const QByteArray &a,
				const QByteArray &b)
{
	QByteArray data = prefix + a + b;
	QByteArray md(EVP_MAX_MD_SIZE, 0);
	unsigned int len = 0;
	if (!EVP_Digest(data.constData(), data.size(),
			reinterpret_cast<unsigned char *>(md.data()), &len,
			EVP_sha256(), nullptr) || len != hashSize)
		throw errorEx(QStringLiteral("SHA-256 failed"));
	md.resize(hashSize);
	return md;
}

QByteArray emptyHash()
{
	return sha256(QByteArray(), QByteArray(), QByteArray());
}

QByteArray leafHash(const QByteArray &entry)
{
	return sha256(QByteArray(1, '\x00'), entry, QByteArray());
}

QByteArray nodeHash(const QByteArray &left, const QByteArray &right)
{
	return sha256(QByteArray(1, '\x01'), left, right);
}

/* The largest power of two smaller than n, for n > 1 */
static uint64_t splitPoint(uint64_t n)
{
	return uint64_t{1} << (bitWidth(n - 1) - 1);
}

/* MTH(D[start:end]). The recursion depth is at most the logarithm of the
 * number of leaves in memory. */
static QByteArray mth(const HashList &leaves, uint64_t start, uint64_t end)
{
	uint64_t n = end - start;
	if (n == 0)
		return emptyHash();
	if (n == 1)
		return leaves.at(static_cast<int>(start));
	uint64_t k = splitPoint(n);
	return nodeHash(mth(leaves, start, start + k),
			mth(leaves, start + k, end));
}

static void requireSubtree(const HashList &leaves, uint64_t start,
				uint64_t end, uint64_t n)
{
	if (n > static_cast<uint64_t>(leaves.size()) || end > n ||
	    !isValidSubtree(start, end))
		throw errorEx(QStringLiteral("Not a subtree of the tree"));
}

QByteArray subtreeHash(const HashList &leaves, uint64_t start, uint64_t end)
{
	requireSubtree(leaves, start, end, leaves.size());
	return mth(leaves, start, end);
}

/* RFC 9162 section 2.1.3.1, PATH(m, D[start:end]) */
static void path(const HashList &leaves, uint64_t m, uint64_t start,
			uint64_t end, HashList &out)
{
	uint64_t n = end - start;
	if (n <= 1)
		return;
	uint64_t k = splitPoint(n);
	if (m < k) {
		path(leaves, m, start, start + k, out);
		out << mth(leaves, start + k, end);
	} else {
		path(leaves, m - k, start + k, end, out);
		out << mth(leaves, start, start + k);
	}
}

HashList inclusionProof(const HashList &leaves, uint64_t index,
				uint64_t start, uint64_t end)
{
	requireSubtree(leaves, start, end, leaves.size());
	if (index < start || index >= end)
		throw errorEx(QStringLiteral("Entry outside of the subtree"));
	HashList out;
	path(leaves, index - start, start, end, out);
	return out;
}

/* SUBTREE_SUBPROOF(start, end, D[offset:offset+n], known) of section
 * 4.4.1, start and end relative to offset */
static void subproof(const HashList &leaves, uint64_t start, uint64_t end,
			uint64_t offset, uint64_t n, bool known, HashList &out)
{
	if (start == 0 && end == n) {
		if (!known)
			out << mth(leaves, offset, offset + n);
		return;
	}
	uint64_t k = splitPoint(n);
	if (end <= k) {
		subproof(leaves, start, end, offset, k, known, out);
		out << mth(leaves, offset + k, offset + n);
	} else if (k <= start) {
		subproof(leaves, start - k, end - k, offset + k, n - k,
				known, out);
		out << mth(leaves, offset, offset + k);
	} else {
		/* start < k < end, which implies start = 0 */
		subproof(leaves, 0, end - k, offset + k, n - k, false, out);
		out << mth(leaves, offset, offset + k);
	}
}

HashList consistencyProof(const HashList &leaves, uint64_t n,
				uint64_t start, uint64_t end)
{
	requireSubtree(leaves, start, end, n);
	HashList out;
	if (start != end)
		subproof(leaves, start, end, 0, n, true, out);
	return out;
}

static bool hashesOk(const HashList &list)
{
	for (const QByteArray &h : list) {
		if (h.size() != hashSize)
			return false;
	}
	return true;
}

bool evaluateInclusionProof(const HashList &proof, uint64_t index,
				uint64_t start, uint64_t end,
				const QByteArray &entryHash, QByteArray &result)
{
	if (!isValidSubtree(start, end) || index < start || index >= end ||
	    entryHash.size() != hashSize || !hashesOk(proof))
		return false;
	uint64_t fn = index - start;
	uint64_t sn = end - start - 1;
	QByteArray r = entryHash;
	for (const QByteArray &p : proof) {
		if (sn == 0)
			return false;
		if ((fn & 1) || fn == sn) {
			r = nodeHash(p, r);
			while (!(fn & 1) && fn) {
				fn >>= 1;
				sn >>= 1;
			}
		} else {
			r = nodeHash(r, p);
		}
		fn >>= 1;
		sn >>= 1;
	}
	if (sn != 0)
		return false;
	result = r;
	return true;
}

bool verifyInclusionProof(const HashList &proof, uint64_t index,
				uint64_t start, uint64_t end,
				const QByteArray &entryHash,
				const QByteArray &subtreeHash)
{
	QByteArray expected;
	return evaluateInclusionProof(proof, index, start, end,
				entryHash, expected) &&
		expected == subtreeHash;
}

bool verifyConsistencyProof(uint64_t start, uint64_t end, uint64_t n,
				const HashList &proof,
				const QByteArray &nodeHashValue,
				const QByteArray &rootHash)
{
	if (!isValidSubtree(start, end) || end > n ||
	    nodeHashValue.size() != hashSize ||
	    rootHash.size() != hashSize || !hashesOk(proof))
		return false;
	if (n == 0 && rootHash != emptyHash())
		return false;
	if (start == end)
		return proof.isEmpty() && nodeHashValue == emptyHash();

	uint64_t fn = start;
	uint64_t sn = end - 1;
	uint64_t tn = n - 1;
	if (sn == tn) {
		while (fn != sn) {
			fn >>= 1;
			sn >>= 1;
			tn >>= 1;
		}
	} else {
		while (fn != sn && (sn & 1)) {
			fn >>= 1;
			sn >>= 1;
			tn >>= 1;
		}
	}
	int i = 0;
	QByteArray fr, sr;
	if (fn == sn) {
		fr = sr = nodeHashValue;
	} else {
		if (proof.isEmpty())
			return false;
		fr = sr = proof.at(i++);
	}
	for (; i < proof.size(); i++) {
		const QByteArray &c = proof.at(i);
		if (tn == 0)
			return false;
		if ((sn & 1) || sn == tn) {
			if (fn < sn)
				fr = nodeHash(c, fr);
			sr = nodeHash(c, sr);
			while (!(sn & 1) && sn) {
				fn >>= 1;
				sn >>= 1;
				tn >>= 1;
			}
		} else {
			sr = nodeHash(sr, c);
		}
		fn >>= 1;
		sn >>= 1;
		tn >>= 1;
	}
	return tn == 0 && fr == nodeHashValue && sr == rootHash;
}

}
