#!/usr/bin/env python3
"""Check the point-in-time test vectors (v1) with the public API of proofbundle 7.0.0.

Usage: python3 check.py <suite-dir>          (exit 0 when every vector agrees with its expected.json)

For each vector the script reads the signed notes, the vkeys and evidence.json, verifies every
checkpoint (log signature and witness cosignature), every inclusion proof and every consistency proof,
derives the fields described in README.md and compares them with expected.json. It needs no network.
"""
import json
import os
import sys

import proofbundle
from proofbundle import checkpoint as cp
from proofbundle import merkle


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def verify_note(note, log_vkey, witness_vkey):
    w = cp.verify_witnessed_checkpoint(note, log_vkey, [witness_vkey], threshold=1)
    c = cp.verify_cosignature(note, witness_vkey)
    return {"tree_size": w["tree_size"], "root": w["root"], "witness_time": c["timestamp"],
            "log_signature_valid": bool(w["log_ok"]), "cosignature_valid": bool(c["ok"])}


def evaluate(case_dir):
    log_vkey = read(os.path.join(case_dir, "log.vkey")).strip()
    witness_vkey = read(os.path.join(case_dir, "witness.vkey")).strip()
    ev = json.loads(read(os.path.join(case_dir, "evidence.json")))
    index, t, tol = ev["entry_index"], ev["T"], ev["tolerance"]
    entry = bytes.fromhex(ev["entry_hex"])
    current = verify_note(read(os.path.join(case_dir, "current.txt")), log_vkey, witness_vkey)
    names = sorted((n for n in os.listdir(case_dir) if n.startswith("checkpoint-")),
                   key=lambda n: int(n[len("checkpoint-"):-len(".txt")]))
    cps = []
    for name in names:
        c = verify_note(read(os.path.join(case_dir, name)), log_vkey, witness_vkey)
        size = c["tree_size"]
        proof = ev["inclusion_proofs"].get(str(size))
        verified = (proof is not None and c["log_signature_valid"] and c["cosignature_valid"]
                    and merkle.verify_inclusion(entry, index, size, [bytes.fromhex(h) for h in proof], c["root"]))
        consistent = merkle.verify_consistency(size, current["tree_size"],
                                               [bytes.fromhex(h) for h in ev["consistency_proofs"][str(size)]],
                                               c["root"], current["root"])
        cps.append({"file": name, "tree_size": size, "witness_time": c["witness_time"],
                    "log_signature_valid": c["log_signature_valid"], "cosignature_valid": c["cosignature_valid"],
                    "inclusion_verified": bool(verified), "consistent_with_current": bool(consistent)})
    including = [c for c in cps if c["inclusion_verified"]]
    first = min(including, key=lambda c: c["witness_time"]) if including else None
    view_ok = current["log_signature_valid"] and current["cosignature_valid"]
    # The rule of our list message of 20 December 2026: refuse if the current view does not verify, else take
    # the first verified checkpoint at or after max(T, registration time) whose tree covers the index, then
    # inclusion there and consistency to now.
    later = sorted((c for c in cps if c["log_signature_valid"] and c["cosignature_valid"]
                    and c["witness_time"] >= max(t, ev["service_registration_time"]) and c["tree_size"] > index),
                   key=lambda c: c["witness_time"])
    if not view_ok:
        at_or_after = "refused, current view not authenticated"
    elif not later:
        at_or_after = "registered, not yet pinned"
    elif later[0]["inclusion_verified"] and later[0]["consistent_with_current"]:
        at_or_after = "unchanged since pinned"
    else:
        at_or_after = "changed"
    return {
        "checkpoints": cps,
        "current": {"file": "current.txt", "tree_size": current["tree_size"],
                    "witness_time": current["witness_time"],
                    "log_signature_valid": current["log_signature_valid"],
                    "cosignature_valid": current["cosignature_valid"]},
        "not_after": ({"time": first["witness_time"], "checkpoint": first["file"], "basis": "witness cosignature"}
                      if first else None),
        "not_before": {"time": ev["service_registration_time"], "basis": "service claim"},
        "held_at_T": any(c["witness_time"] <= t - tol for c in including),
        "view_consistent": bool(view_ok and all(c["consistent_with_current"] for c in cps)),
        "at_or_after_T_answer": at_or_after,
    }


def main(suite):
    manifest = json.loads(read(os.path.join(suite, "manifest.json")))
    bad = 0
    for v in manifest["vectors"]:
        d = os.path.join(suite, v["dir"])
        want = json.loads(read(os.path.join(d, "expected.json")))
        got = evaluate(d)
        diff = [k for k in got if got[k] != want.get(k)]
        print("%-24s %s" % (v["id"], "agrees" if not diff else "DIFFERS in " + ", ".join(diff)))
        bad += bool(diff)
    print("%d of %d vectors agree (proofbundle %s)" % (len(manifest["vectors"]) - bad, len(manifest["vectors"]),
                                                     proofbundle.__version__))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
