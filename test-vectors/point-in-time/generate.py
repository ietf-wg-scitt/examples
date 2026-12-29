#!/usr/bin/env python3
"""Generate the point-in-time test vectors (v1) with the public API of proofbundle 7.0.0.

Usage: python3 generate.py <output-dir>

The output is deterministic: the keys come from fixed, published seeds (TEST-ONLY, see SEED_LABELS),
Ed25519 signatures are deterministic (RFC 8032), and every time is a fixed integer on a synthetic clock.
Running this twice gives byte-identical files, so the committed bytes can be rebuilt and diffed.

The log has 8 entries. Checkpoints of sizes 3, 5 and 8 are signed by the log (C2SP tlog-checkpoint) and
cosigned by one witness (C2SP tlog-cosignature, Ed25519 cosignature/v1) at times 450, 1000 and 2000.
In a second view the log silently rewrites entry 3 and signs a new size 8 checkpoint, cosigned at 2100.
The log serves every inclusion and consistency proof from its current leaves.
"""
import hashlib
import json
import os
import shutil
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import proofbundle
from proofbundle import checkpoint as cp
from proofbundle import merkle

ORIGIN = "example.test/log"
WITNESS = "witness.example"
SEED_LABELS = {
    "log": b"point-in-time test vectors v1 :: log key",
    "witness": b"point-in-time test vectors v1 :: witness key",
}
ENTRIES = [("entry-%d" % i).encode() for i in range(8)]
REWRITTEN = list(ENTRIES)
REWRITTEN[3] = b"entry-3-rewritten"
REGISTRATION = {i: 100 * (i + 1) for i in range(8)}   # the service's own claim, per entry
CHECKPOINTS = [(3, 450), (5, 1000), (8, 2000)]       # (tree size, witness time)
REWRITE_TIME = 2100
CASES = [
    # id, entry index, T, rewritten view, description
    ("entry3-T900", 3, 900, False,
     "Entry 3 at T = 900. The first witnessed checkpoint that includes it is the size 5 checkpoint at 1000, after T."),
    ("entry3-T1500", 3, 1500, False,
     "Entry 3 at T = 1500. The size 5 checkpoint at 1000 includes it and lies before T."),
    ("entry3-T2500", 3, 2500, False,
     "Entry 3 at T = 2500. Checkpoints at 1000 and 2000 include it; there is no witnessed checkpoint at or after T."),
    ("rewritten-entry3-T900", 3, 900, True,
     "Entry 3 at T = 900 after the log rewrote entry 3 and signed a new size 8 checkpoint at 2100."),
    ("rewritten-entry1-T400", 1, 400, True,
     "Entry 1 at T = 400 in the rewritten view. Only the size 3 checkpoint at 450 still verifies for it."),
]
OMISSION_SUFFIX = "-without-checkpoint-5"
OMISSIONS = {
    "entry3-T1500": "Entry 3 at T = 1500 without checkpoint-5.txt. The earliest qualifying observation supplied is at 2000. Presence by 1500 is unestablished. This gives no evidence of absence.",
    "entry3-T2500": "Entry 3 at T = 2500 without checkpoint-5.txt. The earliest qualifying observation supplied is at 2000. It still establishes presence by 2500.",
}
TOLERANCE = 0


def key(label):
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(SEED_LABELS[label]).digest())


def raw(k):
    return k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


LOG_SIGNER, WITNESS_SIGNER = key("log"), key("witness")
LOG_VERIFIER = cp.vkey(ORIGIN, raw(LOG_SIGNER))
WITNESS_VERIFIER = cp.cosign_vkey(WITNESS, raw(WITNESS_SIGNER))


def witnessed(leaves, time):
    note = cp.sign_checkpoint(ORIGIN, len(leaves), merkle.merkle_tree_hash(leaves), LOG_SIGNER, ORIGIN)
    return cp.cosign_checkpoint(note, WITNESS_SIGNER, WITNESS, time)


def write(path, data):
    with open(path, "xb") as f:
        f.write(data if isinstance(data, bytes) else data.encode("utf-8"))


def dump(obj):
    return json.dumps(obj, indent=2, sort_keys=False) + "\n"


def build(out):
    anchored = {size: witnessed(ENTRIES[:size], time) for size, time in CHECKPOINTS}
    current_honest = anchored[8]
    current_rewritten = witnessed(REWRITTEN, REWRITE_TIME)
    for case_id, index, t, rewritten, _ in CASES:
        d = os.path.join(out, "v1", case_id)
        os.makedirs(d)
        served = REWRITTEN if rewritten else ENTRIES        # the leaves the log serves proofs from now
        current = current_rewritten if rewritten else current_honest
        write(os.path.join(d, "log.vkey"), LOG_VERIFIER + "\n")
        write(os.path.join(d, "witness.vkey"), WITNESS_VERIFIER + "\n")
        for size, _ in CHECKPOINTS:
            write(os.path.join(d, "checkpoint-%d.txt" % size), anchored[size])
        write(os.path.join(d, "current.txt"), current)
        evidence = {
            "entry_index": index,
            "entry_hex": ENTRIES[index].hex(),
            "T": t,
            "tolerance": TOLERANCE,
            "service_registration_time": REGISTRATION[index],
            "inclusion_proofs": {str(size): [h.hex() for h in merkle.inclusion_proof(served[:size], index)]
                                 for size, _ in CHECKPOINTS if size > index},
            "consistency_proofs": {str(size): ([h.hex() for h in merkle.consistency_proof(served, size)]
                                               if size < len(served) else [])
                                   for size, _ in CHECKPOINTS},
        }
        write(os.path.join(d, "evidence.json"), dump(evidence))
        if case_id in OMISSIONS:
            # Copy the inputs before writing expected.json. Keep even the size 5 proofs.
            shutil.copytree(d, d + OMISSION_SUFFIX, ignore=shutil.ignore_patterns("checkpoint-5.txt"))


def expectations(out):
    """expected.json and manifest.json, derived from the files just written by check.evaluate."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("check", os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                                        "check.py"))
    check = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(check)
    vectors = []
    omitted = [(cid + OMISSION_SUFFIX, index, t, rewritten, OMISSIONS[cid])
               for cid, index, t, rewritten, _ in CASES if cid in OMISSIONS]
    for case_id, index, t, _, description in CASES + omitted:
        d = os.path.join("v1", case_id)
        expected = {"description": description}
        expected.update(check.evaluate(os.path.join(out, d)))
        write(os.path.join(out, d, "expected.json"), dump(expected))
        vectors.append({"id": case_id, "dir": d, "description": description,
                        "query": {"entry_index": index, "T": t, "tolerance": TOLERANCE},
                        "expected": {k: expected[k] for k in ("not_after", "not_before", "held_at_T",
                                                              "view_consistent", "at_or_after_T_answer")}})
    manifest = {
        "version": "v1",
        "stability": "append-only",
        "generator": "generate.py with proofbundle %s from PyPI; deterministic, see README.md" % proofbundle.__version__,
        "log": {"origin": ORIGIN, "entries": len(ENTRIES), "entry_data": "ASCII entry-<i>, leaf hash per RFC 9162",
                "witness": WITNESS, "checkpoints": [{"tree_size": s, "witness_time": w} for s, w in CHECKPOINTS],
                "rewritten_view": {"entry_index": 3, "entry_data": "ASCII entry-3-rewritten", "witness_time": REWRITE_TIME}},
        "vectors": vectors,
    }
    write(os.path.join(out, "manifest.json"), dump(manifest))


if __name__ == "__main__":
    if proofbundle.__version__ != "7.0.0":
        sys.exit("generate.py expects proofbundle 7.0.0, found %s" % proofbundle.__version__)
    build(sys.argv[1])
    expectations(sys.argv[1])
