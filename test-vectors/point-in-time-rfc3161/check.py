# SPDX-License-Identifier: Apache-2.0
"""check.py [dir]: recomputes every expected.json from the other files. Python 3.9 or later and the openssl command.

The signature, the chain and the imprint are checked by `openssl ts -verify`, the times are read by `openssl ts -reply -text`."""
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta

ATTIME = "1798243200"   # 2026-12-26T00:00:00Z, the day of the tokens: the check does not depend on today


def openssl(*args):
    return subprocess.run(["openssl", "ts", *args], capture_output=True, text=True)


def utc(t):
    return t.isoformat(timespec="microseconds") + "Z"


def check(d):
    with open(os.path.join(d, "evidence.json"), encoding="utf-8") as f:
        evidence = json.load(f)
    with open(os.path.join(d, "expected.json"), encoding="utf-8") as f:
        expected = json.load(f)
    tsr = os.path.join(d, "token.tsr")
    with tempfile.TemporaryDirectory() as tmp:
        entry = os.path.join(tmp, "entry")
        with open(entry, "wb") as f:
            f.write(evidence["entry"].encode())
        verified = openssl("-verify", "-in", tsr, "-data", entry, "-CAfile", os.path.join(d, "root.pem"), "-attime", ATTIME).returncode == 0
    text = openssl("-reply", "-in", tsr, "-text").stdout
    stamp = re.search(r"^Time stamp: ([A-Za-z]{3}) +([0-9]+) ([0-9]{2}:[0-9]{2}:[0-9]{2})(\.[0-9]{1,6})? ([0-9]{4}) GMT$", text, re.M)
    gen = datetime.strptime("{0} {1} {4} {2}{3}".format(*(g or ".0" for g in stamp.groups())), "%b %d %Y %H:%M:%S.%f")
    line = re.search(r"^Accuracy: (.*)$", text, re.M).group(1)
    accuracy = None
    if line != "unspecified":
        parts = re.fullmatch(r"(unspecified|0x[0-9A-F]+|[0-9]+) seconds, (unspecified|0x[0-9A-F]+|[0-9]+) millis, (unspecified|0x[0-9A-F]+|[0-9]+) micros", line).groups()
        accuracy = sum(0 if p == "unspecified" else int(p, 0) * u for p, u in zip(parts, (10 ** 6, 1000, 1)))
    tolerance = accuracy if accuracy is not None else evidence["verifier_tolerance_s"] * 10 ** 6
    latest = gen + timedelta(microseconds=tolerance)
    at = evidence["T"][:-1]
    at = datetime.strptime(at if "." in at else at + ".0", "%Y-%m-%dT%H:%M:%S.%f")
    found = {
        "token_verified": verified,
        "gen_time": utc(gen),
        "accuracy_us": accuracy,
        "not_after": {"time": utc(latest), "basis": "genTime + accuracy stated in the token" if accuracy is not None
                      else "genTime + tolerance of the verifier's convention"},
        "existed_by_T": verified and latest <= at,
    }
    expected.pop("description")
    return found == expected, found


def main(root):
    with open(os.path.join(root, "manifest.json"), encoding="utf-8") as f:
        answers = {v["id"]: v["existed_by_T"] for v in json.load(f)["vectors"]}
    names = list(answers)
    if sorted(names) != sorted(os.listdir(os.path.join(root, "v1"))):
        sys.exit("manifest.json and v1/ name different vectors")
    bad = 0
    for name in names:
        ok, found = check(os.path.join(root, "v1", name))
        ok = ok and answers[name] is found["existed_by_T"]   # the answer in manifest.json is the recomputed one too
        bad += not ok
        print("agree   " if ok else "DIFFERS ", name, "" if ok else json.dumps(found))
    print(f"{len(names) - bad} of {len(names)} vectors agree")
    return bad > 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__))))
