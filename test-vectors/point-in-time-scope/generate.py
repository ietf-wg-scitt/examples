#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Generate the scope vectors (v1): what a complete tree and a time-stamp token say about a time T.

Usage: python3 generate.py <empty-dir>        (proofbundle 7.0.1, cryptography >= 45)

The output is deterministic: each generated key is derived from a published label (TEST-ONLY), Ed25519 and the P-256
signatures here are deterministic, and every time is fixed. The beacon round is a real, public drand round.
"""
import datetime as dt
import hashlib
import json
import os
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

import proofbundle
from proofbundle import checkpoint as cp
from proofbundle import merkle

HERE = os.path.dirname(os.path.abspath(__file__))
ORIGIN, WITNESS = "example.test/log", "witness.example"
FIVE_AT = 1797811000      # 2026-12-20T23:56:40Z, cosignature on size 5, and genTime of both tokens
T = 1797811140            # 2026-12-20T23:59:00Z
EIGHT_AT = 1797811500     # 2026-12-21T00:05:00Z, cosignature on size 8
ACCURACY_S = 1

with open(os.path.join(HERE, "beacon-round.json"), encoding="utf-8") as f:
    ROUND = json.load(f)  # drand default chain, round 6746006, scheduled for 2026-12-21T00:00:00Z
with open(os.path.join(HERE, "beacon-chain.json"), encoding="utf-8") as f:
    CHAIN = json.load(f)

ENTRIES = [b"entry-%d" % i for i in range(8)]
ENTRIES[5] = json.dumps({"beacon": {"chain": CHAIN["hash"], **{k: ROUND[k] for k in ("round", "previous_signature", "signature")}},
                         "entry": "entry-5"}, sort_keys=True, separators=(",", ":")).encode()
SOUGHT = b"entry-x"       # never registered in this log


def seed(label):
    return hashlib.sha256(("point-in-time scope vectors v1 :: " + label).encode()).digest()


LOG, WIT = (Ed25519PrivateKey.from_private_bytes(seed(x)) for x in ("log key", "witness key"))


def public(key):
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def signed(leaves):
    return cp.sign_checkpoint(ORIGIN, len(leaves), merkle.merkle_tree_hash(leaves), LOG, ORIGIN)


def cosigned(leaves, at):
    return cp.cosign_checkpoint(signed(leaves), WIT, WITNESS, at)


# --- a time-stamp token (RFC 3161, CMS SignedData), written out as DER -------------------------------------------

def tlv(tag, *content):
    body = b"".join(content)
    size = len(body)
    if size < 0x80:
        return bytes((tag, size)) + body
    octets = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes((tag, 0x80 | len(octets))) + octets + body


def sequence(*content):
    return tlv(0x30, *content)


def whole(value):
    return tlv(0x02, value.to_bytes(value.bit_length() // 8 + 1, "big"))


def dotted(text):
    first, second, *arcs = (int(x) for x in text.split("."))
    body = [40 * first + second]
    for arc in arcs:
        groups = [arc & 0x7F]
        while arc > 0x7F:
            arc >>= 7
            groups.insert(0, 0x80 | arc & 0x7F)
        body += groups
    return tlv(0x06, bytes(body))


SHA256 = sequence(dotted("2.16.840.1.101.3.4.2.1"))
TST_INFO = dotted("1.2.840.113549.1.9.16.1.4")


def test_key(label):
    return ec.derive_private_key(int.from_bytes(seed(label), "big") % (2 ** 255), ec.SECP256R1())


def certificate(name, key, issuer, issuer_key, serial, *extensions):
    b = x509.CertificateBuilder(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)]),
                                x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]), key.public_key(), serial,
                                dt.datetime(2026, 1, 1), dt.datetime(2036, 1, 1))
    for extension in extensions:
        b = b.add_extension(extension, True)
    return b.sign(issuer_key, hashes.SHA256(), ecdsa_deterministic=True)


ROOT_SIGNER, TSA_SIGNER = test_key("root key"), test_key("tsa key")
ROOT = certificate("root.example", ROOT_SIGNER, "root.example", ROOT_SIGNER, 1, x509.BasicConstraints(True, None))
TSA = certificate("tsa.example", TSA_SIGNER, "root.example", ROOT_SIGNER, 2, x509.BasicConstraints(False, None),
                  x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]))


def token(stamped, serial):
    """A granted TimeStampResp over the bytes `stamped`, genTime FIVE_AT, accuracy ACCURACY_S."""
    gen_time = dt.datetime.fromtimestamp(FIVE_AT, dt.timezone.utc).strftime("%Y%m%d%H%M%SZ").encode()
    info = sequence(whole(1), dotted("1.3.6.1.4.1.32473.1"), sequence(SHA256, tlv(0x04, hashlib.sha256(stamped).digest())),
                    whole(serial), tlv(0x18, gen_time), sequence(whole(ACCURACY_S)))
    cert = TSA.public_bytes(Encoding.DER)
    ess = sequence(sequence(sequence(tlv(0x04, hashlib.sha256(cert).digest()))))
    attributes = b"".join(sorted(sequence(dotted(kind), tlv(0x31, value)) for kind, value in (
        ("1.2.840.113549.1.9.3", TST_INFO),
        ("1.2.840.113549.1.9.4", tlv(0x04, hashlib.sha256(info).digest())),
        ("1.2.840.113549.1.9.16.2.47", ess))))
    signature = TSA_SIGNER.sign(tlv(0x31, attributes), ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    signer = sequence(whole(1), sequence(TSA.issuer.public_bytes(), whole(TSA.serial_number)), SHA256, tlv(0xA0, attributes),
                      sequence(dotted("1.2.840.10045.4.3.2")), tlv(0x04, signature))
    content = sequence(whole(3), tlv(0x31, SHA256), sequence(TST_INFO, tlv(0xA0, tlv(0x04, info))), tlv(0xA0, cert), tlv(0x31, signer))
    return sequence(sequence(whole(0)), sequence(dotted("1.2.840.113549.1.7.2"), tlv(0xA0, content)))


# --- the four cases ----------------------------------------------------------------------------------------------

def hexes(items):
    return [x.hex() for x in items]


def cases():
    five, eight = cosigned(ENTRIES[:5], FIVE_AT), cosigned(ENTRIES, EIGHT_AT)
    grown = {"5": hexes(merkle.consistency_proof(ENTRIES, 5))}
    absent = {"question": "was the entry in the log at T?", "entry_index": None, "entry_hex": SOUGHT.hex(), "T": T, "tolerance": 0,
              "leaves_hex": hexes(ENTRIES[:5])}
    yield "absent-gap-open", "All five leaves of the tree of size 5 are at hand and the entry is not among them. Nothing covers the time from there to T.", {
        "checkpoint-5.txt": five, "evidence.json": absent}
    yield "absent-gap-closed", "If the signature at index 5 was unknown before its scheduled time after T, this log had at most five leaves at T.", {
        "checkpoint-5.txt": five, "checkpoint-8.txt": eight, "evidence.json": {
            **absent, "next_leaf": {"index": 5, "leaf_hex": ENTRIES[5].hex(), "inclusion_proof_size_8": hexes(merkle.inclusion_proof(ENTRIES, 5))},
            "consistency_proofs": grown}}
    present = {"question": "was the entry in the log at T?", "entry_index": 3, "entry_hex": ENTRIES[3].hex(), "T": T, "tolerance": 0,
               "inclusion_proofs": {"5": hexes(merkle.inclusion_proof(ENTRIES[:5], 3)), "8": hexes(merkle.inclusion_proof(ENTRIES, 3))},
               "consistency_proofs": grown}
    # The checkpoint of size 5 has the log's signature and no cosignature: by itself it carries no time.
    files = {"checkpoint-5.txt": signed(ENTRIES[:5]), "checkpoint-8.txt": eight, "root.pem": ROOT.public_bytes(Encoding.PEM), "evidence.json": present}
    yield "token-over-entry", "The token stamps the bytes of the entry. They existed before T; the earliest time supplied for the entry in the log is the cosignature on size 8, after T.", {
        **files, "token.tsr": token(ENTRIES[3], 7)}
    yield "token-over-checkpoint", "The same time, stamped over the checkpoint of size 5, which includes the entry.", {
        **files, "token.tsr": token(signed(ENTRIES[:5]).encode(), 8)}


def dump(value):
    return (json.dumps(value, indent=2) + "\n").encode()


def main(out):
    sys.path.insert(0, HERE)
    from check import evaluate
    index = []
    for name, shows, files in cases():
        folder = os.path.join(out, "v1", name)
        os.makedirs(folder)
        files = {"log.vkey": cp.vkey(ORIGIN, public(LOG)) + "\n", "witness.vkey": cp.cosign_vkey(WITNESS, public(WIT)) + "\n", **files}
        for file, data in files.items():
            with open(os.path.join(folder, file), "xb") as f:
                f.write(data if isinstance(data, bytes) else data.encode() if isinstance(data, str) else dump(data))
        expected = {"description": shows, **evaluate(folder)}
        with open(os.path.join(folder, "expected.json"), "xb") as f:
            f.write(dump(expected))
        index.append({"id": name, "dir": "v1/" + name, "description": shows,
                      "expected": {k: expected[k] for k in ("held_at_T", "not_held_at_T")}})
    with open(os.path.join(out, "manifest.json"), "xb") as f:
        f.write(dump({"set": "point-in-time-scope", "version": "v1", "stability": "append-only",
                      "generator": "generate.py with proofbundle %s; deterministic, see README.md" % proofbundle.__version__, "vectors": index}))


if __name__ == "__main__":
    if len(sys.argv) != 2 or os.path.isdir(sys.argv[1]) and os.listdir(sys.argv[1]):
        sys.exit("usage: generate.py <empty-dir>")
    if proofbundle.__version__ != "7.0.1":
        sys.exit("generate.py expects proofbundle 7.0.1, found %s" % proofbundle.__version__)
    main(sys.argv[1])
