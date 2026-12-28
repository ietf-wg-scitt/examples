#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Recompute the expected results of the scope vectors (v1).

Usage: python3 check.py [suite-dir]           (exit 0 when every vector agrees with its expected.json)

Notes, inclusion and consistency are checked with the public API of proofbundle 7.0.1, the token with the `openssl ts`
command of OpenSSL 3, the beacon signature with py_ecc. No network is needed.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone

from proofbundle import checkpoint as cp
from proofbundle import merkle

HERE = os.path.dirname(os.path.abspath(__file__))
DRAND_DEFAULT = "8990e7a9aaed2ffed73dbd7092123d6f289930540d7651336225dc172e51b2ce"  # the trust anchor for the beacon


def read(folder, name, mode="r"):
    path = os.path.join(folder, name)
    if not os.path.exists(path):
        return None
    with open(path, mode) as f:
        return f.read()


def note(folder, name, log_vkey, witness_vkey):
    """Tree size and root of a note the log signed, with the time of a verified cosignature if it carries one."""
    text = read(folder, name)
    if text is None:
        return None
    log = cp.verify_checkpoint(text, log_vkey)
    seen = cp.verify_cosignature(text, witness_vkey) if text.count("\n\u2014 ") > 1 else {"ok": False}
    return {"file": name, "tree_size": log["tree_size"], "root": log["root"], "log_signature_valid": bool(log["ok"]),
            "witness_time": seen["timestamp"] if seen["ok"] else None}


def drand_chain():
    """The parameters of the drand default chain. Its hash covers the period, the genesis time and the public key."""
    chain = json.loads(read(HERE, "beacon-chain.json"))
    covered = (chain["period"].to_bytes(4, "big") + chain["genesis_time"].to_bytes(8, "big") +
               bytes.fromhex(chain["public_key"]) + bytes.fromhex(chain["group_hash"]))
    if hashlib.sha256(covered).hexdigest() != DRAND_DEFAULT:
        raise ValueError("beacon-chain.json does not match the hash of the drand default chain")
    return chain


def round_time(leaf):
    """The scheduled time of the beacon round a leaf carries, or None: no beacon, another chain, or a bad signature."""
    from py_ecc.bls import G2Basic
    try:
        beacon = json.loads(leaf)["beacon"]
    except (ValueError, KeyError, TypeError):
        return None
    if beacon["chain"] != DRAND_DEFAULT:
        return None
    chain = drand_chain()
    message = hashlib.sha256(bytes.fromhex(beacon["previous_signature"]) + beacon["round"].to_bytes(8, "big")).digest()
    if not G2Basic.Verify(bytes.fromhex(chain["public_key"]), message, bytes.fromhex(beacon["signature"])):
        return None
    return chain["genesis_time"] + (beacon["round"] - 1) * chain["period"]


def stamped(folder, data):
    """The latest time (genTime + accuracy, Unix seconds) of token.tsr if it verifies over `data`, else None."""
    def ts(*args):
        return subprocess.run(["openssl", "ts", *args], input=data, capture_output=True)
    tsr = os.path.join(folder, "token.tsr")
    text = ts("-reply", "-in", tsr, "-text").stdout.decode()
    made = datetime.strptime(re.search(r"^Time stamp: (.*) GMT$", text, re.M).group(1), "%b %d %H:%M:%S %Y").replace(tzinfo=timezone.utc)
    seconds = re.search(r"^Accuracy: (0x[0-9A-F]+|[0-9]+) seconds, unspecified millis, unspecified micros$", text, re.M).group(1)
    ok = ts("-verify", "-in", tsr, "-data", "/dev/stdin", "-CAfile", os.path.join(folder, "root.pem"), "-attime", str(int(made.timestamp())))
    return int(made.timestamp()) + int(seconds, 0) if ok.returncode == 0 else None


def evaluate(folder):
    ev = json.loads(read(folder, "evidence.json"))
    entry, t, tolerance = bytes.fromhex(ev["entry_hex"]), ev["T"], ev["tolerance"]
    if type(t) is not int or type(tolerance) is not int or tolerance < 0:
        raise ValueError("T must be an integer and tolerance a non-negative integer")
    keys = read(folder, "log.vkey").strip(), read(folder, "witness.vkey").strip()
    five, eight = (note(folder, "checkpoint-%d.txt" % n, *keys) for n in (5, 8))
    notes = [n for n in (five, eight) if n]
    proof = ev.get("consistency_proofs", {}).get("5")
    one_history = None if eight is None else bool(proof is not None and five["log_signature_valid"] and eight["log_signature_valid"] and
                                                  merkle.verify_consistency(five["tree_size"], eight["tree_size"], [bytes.fromhex(h) for h in proof], five["root"], eight["root"]))

    # Presence: a time counts for the entry in the log only if it is a time of a signed tree that includes the entry.
    over_entry = over_five = None
    if read(folder, "token.tsr", "rb") is not None:
        over_entry, over_five = stamped(folder, entry), stamped(folder, read(folder, "checkpoint-5.txt", "rb"))
    bounds = []
    for n in notes:
        path = ev.get("inclusion_proofs", {}).get(str(n["tree_size"]))
        n["inclusion_verified"] = bool(path is not None and n["log_signature_valid"] and merkle.verify_inclusion(
            entry, ev["entry_index"], n["tree_size"], [bytes.fromhex(h) for h in path], n["root"]))
        if n["inclusion_verified"]:
            if n["witness_time"] is not None:
                bounds.append({"time": n["witness_time"], "checkpoint": n["file"], "basis": "witness cosignature"})
            if n is five and over_five is not None:
                bounds.append({"time": over_five, "checkpoint": n["file"], "basis": "token over the checkpoint"})
    first = min(bounds, key=lambda b: b["time"]) if bounds else None

    # Absence: every leaf of the tree of size 5, and a time before which no later leaf can have been there.
    complete = found = None
    if "leaves_hex" in ev:
        leaves = [bytes.fromhex(x) for x in ev["leaves_hex"]]
        complete = bool(five["log_signature_valid"] and len(leaves) == five["tree_size"] and merkle.merkle_tree_hash(leaves) == five["root"])
        found = entry in leaves
    gap_closed = None
    if "next_leaf" in ev:
        leaf = ev["next_leaf"]
        data = bytes.fromhex(leaf["leaf_hex"])
        if one_history and leaf["index"] == five["tree_size"] and merkle.verify_inclusion(
                data, leaf["index"], eight["tree_size"], [bytes.fromhex(h) for h in leaf["inclusion_proof_size_8"]], eight["root"]):
            gap_closed = round_time(data)

    for n in notes:
        del n["root"]
    return {
        "checkpoints": notes,
        "consistent_5_to_8": one_history,
        "entry_bytes_not_after": {"time": over_entry, "basis": "token over the entry"} if over_entry is not None else None,
        "not_after": first,
        "tree_of_size_5": None if complete is None else {"all_leaves_at_hand": complete, "entry_among_them": found},
        "no_leaf_from_index_5_before": {"time": gap_closed, "basis": "beacon round inside leaf 5"} if gap_closed is not None else None,
        "held_at_T": bool(first and first["time"] <= t - tolerance),
        "not_held_at_T": bool(complete and not found and gap_closed is not None and t + tolerance < gap_closed),
    }


def main(suite):
    vectors = json.loads(read(suite, "manifest.json"))["vectors"]
    bad = 0
    for v in vectors:
        want = json.loads(read(os.path.join(suite, v["dir"]), "expected.json"))
        got = evaluate(os.path.join(suite, v["dir"]))
        differs = [k for k in got if got[k] != want.get(k)] + [k for k in v["expected"] if v["expected"][k] is not got[k]]
        print("%-22s %s" % (v["id"], "agrees" if not differs else "DIFFERS in " + ", ".join(differs)))
        bad += bool(differs)
    print("%d of %d vectors agree" % (len(vectors) - bad, len(vectors)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else HERE))
