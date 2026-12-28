<!-- SPDX-License-Identifier: Apache-2.0 -->
# Point-in-time test vectors: the `accuracy` field of an RFC 3161 token (v1)

Two synthetic time-stamp tokens over the same entry, each asked at two times T (issue #9). They cover two ways to get a not-after bound too early.

A not-after bound is `genTime` plus the tolerance. The tolerance is the token's `accuracy` ([RFC 3161, Section 2.4.2](https://www.rfc-editor.org/rfc/rfc3161#section-2.4.2)). When the token has no `accuracy`, the same section says that it "may be available through other means, e.g., the TSAPolicyId"; without such a source the verifier has to bring its own.

| id | genTime | accuracy | T | not after | existed by T | a reader that gets it wrong |
|---|---|---|---|---|---|---|
| `accuracy-absent-T120030` | 12:00:00 | absent | 12:00:30 | 12:01:00 | false | reads the absent field as zero: true |
| `accuracy-absent-T120100` | 12:00:00 | absent | 12:01:00 | 12:01:00 | true | |
| `accuracy-fraction-T000000.5` | 23:59:59.999997 | 1 s, 5 ms, 9 µs | 00:00:00.5 | 00:00:01.005006 | false | drops the fraction of `genTime`: true |
| `accuracy-fraction-T000001.005006` | 23:59:59.999997 | 1 s, 5 ms, 9 µs | 00:00:01.005006 | 00:00:01.005006 | true | |

Times are UTC on 26 December 2026, except the second `genTime`, on 25 December. `false` means that the evidence does not establish that the entry existed by T; it does not mean that it did not.

- The 60 seconds of the first two cases are the convention of these vectors, given in `evidence.json` as `verifier_tolerance_s`. RFC 3161 sets no default for an absent `accuracy` (only its missing parts are zero).
- The bound is inclusive: at T equal to the latest time the answer is true.
- The token stamps the bytes of the entry, so the answer is `existed_by_T`: those bytes existed by T. Whether a log held the entry by T is another question (`held_at_T` in #10): it takes a signed checkpoint with its own not-after bound and an inclusion proof, which this set does not have.

## Files

```
manifest.json   the vectors and their answers
SHA256SUMS      digest of every other file
generate.py     rebuilds v1/ and manifest.json byte for byte (cryptography >= 45)
check.py        recomputes every expected.json and the answers of manifest.json
                (Python 3.9 or later; the openssl command of OpenSSL 3, run with 3.0.22)
.gitattributes  no end-of-line conversion: the bytes are pinned by SHA256SUMS
v1/<id>/        token.tsr, root.pem, evidence.json, expected.json
```

From the repository root:

```
( cd test-vectors/point-in-time-rfc3161 && shasum -a 256 -c SHA256SUMS )
python3 test-vectors/point-in-time-rfc3161/check.py
```

The keys are for tests only: each is the SHA-256 of a label in `generate.py`. The policy OID is under the example arc 1.3.6.1.4.1.32473 (RFC 5612).
