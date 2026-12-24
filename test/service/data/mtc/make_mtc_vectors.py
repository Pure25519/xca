#!/usr/bin/env python3
"""Fixed byte vectors of lib/mtc_format (BTD-336).

Writes byte-vectors.json. Written from the text of
draft-ietf-plants-merkle-tree-certs-09 and, for trust anchor IDs, of
draft-ietf-tls-trust-anchor-ids-08; it shares no code with the library it
checks and needs the Python standard library only:

    python3 make_mtc_vectors.py > byte-vectors.json

32473 is the private enterprise number for documentation (RFC 5612), used
here as in the draft. The public key in the certificate vector is not a
key: 64 fixed bytes in the shape of an EC P-256 SubjectPublicKeyInfo.
"""
import hashlib
import json
import struct
import sys


def sha256(data):
    return hashlib.sha256(data).digest()


def arc(n):
    out = [n & 0x7F]
    while n >> 7:
        n >>= 7
        out.append(0x80 | (n & 0x7F))
    return bytes(reversed(out))


def relative_oid(dotted):
    return b"".join(arc(int(part)) for part in dotted.split("."))


def der(tag, contents):
    n = len(contents)
    if n < 0x80:
        length = bytes([n])
    else:
        octets = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(octets)]) + octets
    return bytes([tag]) + length + contents


def der_oid(dotted):
    first, second, *rest = (int(part) for part in dotted.split("."))
    return der(0x06, arc(40 * first + second) + b"".join(map(arc, rest)))


def der_int(value):
    return der(0x02, value.to_bytes(value.bit_length() // 8 + 1, "big"))


def seq(*parts):
    return der(0x30, b"".join(parts))


def vector(data, length_bytes):
    return len(data).to_bytes(length_bytes, "big") + data


def mth(leaves):
    """RFC 9162 section 2.1.1"""
    if not leaves:
        return sha256(b"")
    if len(leaves) == 1:
        return sha256(b"\x00" + leaves[0])
    k = 1
    while 2 * k < len(leaves):
        k *= 2
    return sha256(b"\x01" + mth(leaves[:k]) + mth(leaves[k:]))


CA_ID = "32473.1"
ALG_MTC_PROOF = "1.3.6.1.5.5.7.6.67"
PE_MTC_CA = "1.3.6.1.5.5.7.1.38"
RDNA_TRUST_ANCHOR_ID = "1.3.6.1.5.5.7.25.3"
ML_DSA_44 = "2.16.840.1.101.3.4.3.17"

ca_id = relative_oid(CA_ID)
ca_name = seq(der(0x31, seq(der_oid(RDNA_TRUST_ANCHOR_ID), der(0x0D, ca_id))))

# CosignedSubtree of subtree [4, 8) of log 1, over the leaves of C.1
subtree_hash = mth([bytes([i]) for i in range(4, 8)])
cosigned = (b"subtree/v1\n\x00"
            + vector(b"oid/1.3.6.1.4.1." + CA_ID.encode(), 1)
            + struct.pack(">Q", 0)
            + vector(b"oid/1.3.6.1.4.1." + CA_ID.encode() + b".0.1", 1)
            + struct.pack(">QQ", 4, 8) + subtree_hash)
timestamped = (b"subtree/v1\n\x00"
               + vector(b"oid/1.3.6.1.4.1." + CA_ID.encode(), 1)
               + struct.pack(">Q", 0x0102030405060708)
               + vector(b"oid/1.3.6.1.4.1." + CA_ID.encode() + b".0.1", 1)
               + struct.pack(">QQ", 0, 8)
               + mth([bytes([i]) for i in range(8)]))

# The CA extension for ML-DSA-44, logs 1 to 15
sig_alg = seq(der_oid(ML_DSA_44))
ca_value = seq(sig_alg, der_int(2 ** 48), der_int(2 ** 52 - 1))
ca_extension = seq(der_oid(PE_MTC_CA), b"\x01\x01\xff", der(0x04, ca_value))

# A log entry and the certificate built from it
spki_alg = seq(der_oid("1.2.840.10045.2.1"), der_oid("1.2.840.10045.3.1.7"))
spki = seq(spki_alg, der(0x03, b"\x00\x04" + bytes(range(64))))
version = der(0xA0, der_int(2))
validity = seq(der(0x17, b"261224000000Z"), der(0x17, b"270324000000Z"))
subject = seq(der(0x31, seq(der_oid("2.5.4.3"), der(0x0C, b"device.example"))))
san = seq(der_oid("2.5.29.17"),
          der(0x04, seq(der(0x82, b"device.example"))))
extensions = der(0xA3, seq(san))
entry_data = b"".join([version, ca_name, validity, subject, spki_alg,
                       der(0x04, sha256(spki)), extensions])
log_entry = vector(b"", 2) + struct.pack(">H", 1) + entry_data

serial = (1 << 48) | 5
proof_hashes = [sha256(b"proof %d" % i) for i in range(2)]
small_proof = (vector(b"", 2) + (4).to_bytes(6, "big") + (8).to_bytes(6, "big")
               + vector(b"".join(proof_hashes), 2)
               + vector(vector(ca_id, 1) + vector(b"signature", 2), 3))
algorithm = seq(der_oid(ALG_MTC_PROOF))
tbs = seq(version, der_int(serial), algorithm, ca_name, validity, subject,
          spki, extensions)
certificate = seq(tbs, algorithm, der(0x03, b"\x00" + small_proof))

# MTCProof with 12 hashes and one ML-DSA-44 cosignature (2420 bytes)
large_hashes = [bytes([i]) * 32 for i in range(12)]
large_signature = bytes(i % 251 for i in range(2420))
large_proof = (vector(b"", 2) + (0).to_bytes(6, "big")
               + (4096).to_bytes(6, "big")
               + vector(b"".join(large_hashes), 2)
               + vector(vector(ca_id, 1) + vector(large_signature, 2), 3))

vectors = {
    "ca_id_ascii": CA_ID,
    "ca_id_binary": ca_id.hex(),
    "ca_id_name": ca_name.hex(),
    "log_id_1_binary": relative_oid(CA_ID + ".0.1").hex(),
    "oid_alg_mtc_proof": der_oid(ALG_MTC_PROOF).hex(),
    "oid_pe_mtc_ca_sha256": der_oid(PE_MTC_CA).hex(),
    "cosigned_subtree": cosigned.hex(),
    "cosigned_subtree_hash": subtree_hash.hex(),
    "cosigned_checkpoint": timestamped.hex(),
    "sig_alg_ml_dsa_44": sig_alg.hex(),
    "ca_extension_value": ca_value.hex(),
    "ca_extension": ca_extension.hex(),
    "spki": spki.hex(),
    "tbs_cert_entry_data": entry_data.hex(),
    "log_entry": log_entry.hex(),
    "serial": str(serial),
    "serial_der": der_int(serial).hex(),
    "proof_hashes": [h.hex() for h in proof_hashes],
    "mtc_proof": small_proof.hex(),
    "certificate": certificate.hex(),
    "large_proof_size": len(large_proof),
    "large_proof_sha256": sha256(large_proof).hex(),
}
sys.stdout.buffer.write((json.dumps(vectors, indent=1) + "\n").encode())
