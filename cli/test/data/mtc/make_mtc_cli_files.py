#!/usr/bin/env python3
"""Input files of the CLI test cli_mtc_verify (BTD-337).

Writes ca.pem, valid1.pem, valid2.pem and invalid.pem beside this script.
Written from the text of draft-ietf-plants-merkle-tree-certs-09; it shares
no code with the library it checks. It needs the Python standard library
and the openssl program (3.x), which makes a throwaway Ed25519 key in a
temporary directory; the key is never written into the tree:

    python3 make_mtc_cli_files.py

32473 is the private enterprise number for documentation (RFC 5612).
"""
import base64
import hashlib
import os
import struct
import subprocess
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
CA_ID = bytes.fromhex("81fd5901")          # relative OID 32473.1
CA_ID_TEXT = "32473.1"


def der(tag, contents):
    n = len(contents)
    if n < 0x80:
        length = bytes([n])
    else:
        octets = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(octets)]) + octets
    return bytes([tag]) + length + contents


def seq(*parts):
    return der(0x30, b"".join(parts))


def oid(contents_hex):
    return der(0x06, bytes.fromhex(contents_hex))


def integer(value):
    return der(0x02, value.to_bytes(value.bit_length() // 8 + 1, "big"))


def sha256(data):
    return hashlib.sha256(data).digest()


def node(left, right):
    return sha256(b"\x01" + left + right)


def ext(oid_hex, critical, value):
    return seq(oid(oid_hex), der(0x01, b"\xff") if critical else b"",
               der(0x04, value))


def vector(data, length_bytes):
    return len(data).to_bytes(length_bytes, "big") + data


def pem(data):
    text = base64.encodebytes(data).decode().replace("\r", "")
    return "-----BEGIN CERTIFICATE-----\n%s-----END CERTIFICATE-----\n" % text


def openssl(*args):
    return subprocess.run(["openssl", *args], check=True,
                          capture_output=True).stdout


VERSION = der(0xA0, integer(2))
VALIDITY = seq(der(0x17, b"250101000000Z"), der(0x17, b"491231235959Z"))
ED25519 = seq(oid("2b6570"))
UNSIGNED = seq(oid("2b06010505070624"))
MTC_PROOF = seq(oid("2b06010505070643"))
CA_NAME = seq(der(0x31, seq(oid("2b06010505071903"), der(0x0D, CA_ID))))


def main():
    with tempfile.TemporaryDirectory() as tmp:
        key = os.path.join(tmp, "key.pem")
        openssl("genpkey", "-algorithm", "ED25519", "-out", key)
        spki = openssl("pkey", "-in", key, "-pubout", "-outform", "DER")

        def sign(message):
            path = os.path.join(tmp, "message")
            with open(path, "wb") as f:
                f.write(message)
            return openssl("pkeyutl", "-sign", "-inkey", key, "-rawin",
                           "-in", path)

        extensions = der(0xA3, seq(
            ext("551d0f", True, bytes.fromhex("03020204")),
            ext("551d13", True, bytes.fromhex("30030101ff")),
            ext("2b06010505070126", True,
                seq(ED25519, integer(1 << 48), integer((1 << 52) - 1)))))
        ca = seq(seq(VERSION, integer(1), UNSIGNED, CA_NAME, VALIDITY,
                     CA_NAME, spki, extensions),
                 UNSIGNED, der(0x03, b"\x00"))

        def fields(number):
            subject = seq(der(0x31, seq(
                oid("550403"),
                der(0x0C, b"device%d.example.org" % number))))
            return subject

        # one log with 8 entries, two of them certificates
        indexes = {5: 1, 2: 2}
        leaves = [sha256(b"\x00" + bytes([i])) for i in range(8)]
        entries = {}
        for index, number in indexes.items():
            subject = fields(number)
            algorithm = spki[2:2 + 2 + spki[3]]
            entry = (struct.pack(">HH", 0, 1) + VERSION + CA_NAME +
                     VALIDITY + subject + algorithm +
                     der(0x04, sha256(spki)))
            entries[index] = subject
            leaves[index] = sha256(b"\x00" + entry)
        level = [leaves]
        while len(level[-1]) > 1:
            below = level[-1]
            level.append([node(below[i], below[i + 1])
                          for i in range(0, len(below), 2)])
        root = level[-1][0]
        log_name = b"oid/1.3.6.1.4.1." + (CA_ID_TEXT + ".0.1").encode()
        message = (b"subtree/v1\n\x00" +
                   vector(b"oid/1.3.6.1.4.1." + CA_ID_TEXT.encode(), 1) +
                   struct.pack(">Q", 0) + vector(log_name, 1) +
                   struct.pack(">QQ", 0, 8) + root)
        signature = sign(message)

        def certificate(index, sig):
            path = b"".join(level[h][(index >> h) ^ 1] for h in range(3))
            proof = (b"\x00\x00" + (0).to_bytes(6, "big") +
                     (8).to_bytes(6, "big") + vector(path, 2) +
                     vector(vector(CA_ID, 1) + vector(sig, 2), 3))
            tbs = seq(VERSION, integer(1 << 48 | index), MTC_PROOF, CA_NAME,
                      VALIDITY, entries[index], spki)
            return seq(tbs, MTC_PROOF, der(0x03, b"\x00" + proof))

        broken = bytes([signature[0] ^ 1]) + signature[1:]
        files = {"ca.pem": ca,
                 "valid1.pem": certificate(5, signature),
                 "valid2.pem": certificate(2, signature),
                 "invalid.pem": certificate(5, broken)}
        for name, data in files.items():
            with open(os.path.join(HERE, name), "w", newline="\n") as f:
                f.write(pem(data))


if __name__ == "__main__":
    main()
