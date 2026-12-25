/* vi: set sw=4 ts=4:
 *
 * Subtrees of a Merkle Tree, draft-ietf-plants-merkle-tree-certs-09
 * section 4 (BTD-336). Experimental.
 *
 * Pure functions, hash SHA-256. Indices and sizes are unsigned 64 bit
 * numbers. The functions that check or evaluate a proof take untrusted
 * input: they check every size before they use it and report failure as
 * false, they never throw for bad input.
 */

#ifndef __MTC_TREE_H
#define __MTC_TREE_H

#include <cstdint>

#include <QByteArray>
#include <QList>

namespace mtc
{

/* HASH_SIZE of the SHA-256 tree (section 5) */
constexpr int hashSize = 32;

typedef QList<QByteArray> HashList;

struct Subtree
{
	uint64_t start{};
	uint64_t end{};
};

/* Section 4.1: 0 <= start <= end and start is a multiple of
 * BIT_CEIL(end - start). Holds for every end up to 2^64-1. */
bool isValidSubtree(uint64_t start, uint64_t end);

/* Section 4.5.1: two subtrees that cover [start, end). Requires
 * start <= end; returns false otherwise. */
bool coveringSubtrees(uint64_t start, uint64_t end,
				Subtree &left, Subtree &right);

/* RFC 9162 section 2.1.1: HASH(), HASH(0x00 || entry) and
 * HASH(0x01 || left || right) */
QByteArray emptyHash();
QByteArray leafHash(const QByteArray &entry);
QByteArray nodeHash(const QByteArray &left, const QByteArray &right);

/*
 * Producing side. "leaves" are the leaf hashes of the whole tree D_n in
 * order. All of them throw errorEx if the arguments do not name a valid
 * subtree of the tree: the caller owns the tree and the numbers.
 */

/* MTH(D[start:end]) */
QByteArray subtreeHash(const HashList &leaves, uint64_t start, uint64_t end);

/* Section 4.3: inclusion proof of entry "index" in [start, end) */
HashList inclusionProof(const HashList &leaves, uint64_t index,
				uint64_t start, uint64_t end);

/* Section 4.4.1: consistency proof of [start, end) with the tree of the
 * first n entries */
HashList consistencyProof(const HashList &leaves, uint64_t n,
				uint64_t start, uint64_t end);

/*
 * Checking side (untrusted input)
 */

/* Section 4.3.2: the subtree hash that the proof implies for the entry
 * with hash "entryHash". False if the evaluation fails. */
bool evaluateInclusionProof(const HashList &proof, uint64_t index,
				uint64_t start, uint64_t end,
				const QByteArray &entryHash, QByteArray &result);

/* Section 4.3.3 */
bool verifyInclusionProof(const HashList &proof, uint64_t index,
				uint64_t start, uint64_t end,
				const QByteArray &entryHash,
				const QByteArray &subtreeHash);

/* Section 4.4.3. Also requires, as the editors' text after -09 does,
 * rootHash = HASH() for n = 0. */
bool verifyConsistencyProof(uint64_t start, uint64_t end, uint64_t n,
				const HashList &proof,
				const QByteArray &nodeHash,
				const QByteArray &rootHash);

}

#endif
