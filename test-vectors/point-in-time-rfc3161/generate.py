# SPDX-License-Identifier: Apache-2.0
"""generate.py <empty-dir>: writes v1/ and manifest.json, the same bytes at every run (cryptography >= 45).

TEST-ONLY keys: each P-256 private key is SHA-256(label), so anyone can rebuild the vectors."""
import datetime as dt
import hashlib
import json
import os
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ENTRY = b"entry-3"
ABSENT = ("20261226120000Z", None)
FRACTION = ("20261225235959.999997Z", (1, 5, 9))   # seconds, millis, micros
CASES = {   # id: (token, T, tolerance of the verifier in seconds or None, what the case shows)
    "accuracy-absent-T120030": (ABSENT, "2026-12-26T12:00:30Z", 60, "The token has no accuracy: the tolerance is the verifier's, 60 s. An absent field read as zero answers true."),
    "accuracy-absent-T120100": (ABSENT, "2026-12-26T12:01:00Z", 60, "The same token, at the latest time itself."),
    "accuracy-fraction-T000000.5": (FRACTION, "2026-12-26T00:00:00.5Z", None, "The latest time is 00:00:01.005006Z. A reader that drops the fraction of genTime has 00:00:00.005009Z and answers true."),
    "accuracy-fraction-T000001.005006": (FRACTION, "2026-12-26T00:00:01.005006Z", None, "The same token, at the latest time itself."),
}


def der(tag, *parts):
    v = b"".join(parts)
    n = len(v)
    return bytes([tag]) + (bytes([n]) if n < 128 else (lambda b: bytes([128 | len(b)]) + b)(n.to_bytes((n.bit_length() + 7) // 8, "big"))) + v


def integer(n, tag=2):
    return der(tag, n.to_bytes(n.bit_length() // 8 + 1, "big"))


def oid(dotted):
    a, b, *rest = map(int, dotted.split("."))
    out = bytearray([40 * a + b])
    for n in rest:
        part = [n & 127]
        while n := n >> 7:
            part.append(128 | n & 127)
        out += bytes(reversed(part))
    return der(6, bytes(out))


def key(label):
    return ec.derive_private_key(int.from_bytes(hashlib.sha256(label.encode()).digest(), "big"), ec.SECP256R1())


def certificate(name, subject_key, issuer, issuer_key, serial, tsa):
    b = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
         .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)])).public_key(subject_key.public_key())
         .serial_number(serial).not_valid_before(dt.datetime(2026, 1, 1)).not_valid_after(dt.datetime(2036, 1, 1))
         .add_extension(x509.BasicConstraints(not tsa, None), True))
    if tsa:
        b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), True)
    return b.sign(issuer_key, hashes.SHA256(), ecdsa_deterministic=True)


ROOT_KEY, TSA_KEY = key("point-in-time rfc3161 v1 root"), key("point-in-time rfc3161 v1 tsa")
ROOT = certificate("root.example", ROOT_KEY, "root.example", ROOT_KEY, 1, False)
TSA = certificate("tsa.example", TSA_KEY, "root.example", ROOT_KEY, 2, True)


def token(gen_time, accuracy):
    """A TimeStampResp (RFC 3161, Section 2.4.2) over ENTRY."""
    sha256 = der(0x30, oid("2.16.840.1.101.3.4.2.1"))
    fields = [integer(1), oid("1.3.6.1.4.1.32473.1"), der(0x30, sha256, der(4, hashlib.sha256(ENTRY).digest())), integer(7),
              der(0x18, gen_time.encode())]
    if accuracy:
        fields.append(der(0x30, *(integer(n, tag) for n, tag in zip(accuracy, (2, 0x80, 0x81)))))
    info = der(0x30, *fields)
    cert = TSA.public_bytes(serialization.Encoding.DER)
    attributes = [der(0x30, oid(t), der(0x31, v)) for t, v in (
        ("1.2.840.113549.1.9.3", oid("1.2.840.113549.1.9.16.1.4")),
        ("1.2.840.113549.1.9.4", der(4, hashlib.sha256(info).digest())),
        ("1.2.840.113549.1.9.16.2.47", der(0x30, der(0x30, der(0x30, der(4, hashlib.sha256(cert).digest()))))))]
    attributes = b"".join(sorted(attributes))
    signature = TSA_KEY.sign(der(0x31, attributes), ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    signer = der(0x30, integer(1), der(0x30, TSA.issuer.public_bytes(), integer(TSA.serial_number)), sha256, der(0xA0, attributes),
                 der(0x30, oid("1.2.840.10045.4.3.2")), der(4, signature))
    signed = der(0x30, integer(3), der(0x31, sha256), der(0x30, oid("1.2.840.113549.1.9.16.1.4"), der(0xA0, der(4, info))),
                 der(0xA0, cert), der(0x31, signer))
    return der(0x30, der(0x30, integer(0)), der(0x30, oid("1.2.840.113549.1.7.2"), der(0xA0, signed)))


def utc(t):
    return t.isoformat(timespec="microseconds") + "Z"


def main(out):
    index = []
    for name, ((gen_time, accuracy), at, tolerance, shows) in CASES.items():
        gen = dt.datetime.strptime(gen_time[:-1] + ("" if "." in gen_time else ".0"), "%Y%m%d%H%M%S.%f")
        stated = dt.timedelta(seconds=accuracy[0], milliseconds=accuracy[1], microseconds=accuracy[2]) if accuracy else None
        latest = gen + (stated if accuracy else dt.timedelta(seconds=tolerance))
        t = dt.datetime.strptime(at[:-1] + ("" if "." in at else ".0"), "%Y-%m-%dT%H:%M:%S.%f")
        expected = {
            "description": shows,
            "token_verified": True,
            "gen_time": utc(gen),
            "accuracy_us": stated // dt.timedelta(microseconds=1) if accuracy else None,
            "not_after": {"time": utc(latest), "basis": "genTime + accuracy stated in the token" if accuracy
                          else "genTime + tolerance of the verifier's convention"},
            "existed_by_T": latest <= t,
        }
        evidence = {"entry": ENTRY.decode(), "T": at, "verifier_tolerance_s": tolerance}
        d = os.path.join(out, "v1", name)
        os.makedirs(d)
        for file, data in (("token.tsr", token(gen_time, accuracy)), ("root.pem", ROOT.public_bytes(serialization.Encoding.PEM)),
                           ("evidence.json", evidence), ("expected.json", expected)):
            with open(os.path.join(d, file), "wb") as f:
                f.write(data if isinstance(data, bytes) else (json.dumps(data, indent=2) + "\n").encode())
        index.append({"id": name, "existed_by_T": expected["existed_by_T"]})
    with open(os.path.join(out, "manifest.json"), "wb") as f:
        f.write((json.dumps({"set": "point-in-time-rfc3161", "version": 1, "vectors": index}, indent=2) + "\n").encode())


if __name__ == "__main__":
    if len(sys.argv) != 2 or os.path.isdir(sys.argv[1]) and os.listdir(sys.argv[1]):
        sys.exit("usage: generate.py <empty-dir>")
    main(sys.argv[1])
