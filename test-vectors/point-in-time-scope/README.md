<!-- SPDX-License-Identifier: Apache-2.0 -->
# Point-in-time test vectors: what a complete tree and a token cover (v1)

Two pairs for the design team on point-in-time verification (issue #9), next to the vectors in `test-vectors/point-in-time` (#10). In each pair the question and the time T stay the same and one piece of evidence changes. No new format and no new structure is involved: signed checkpoints and witness cosignatures as in #10, a beacon round as in #11, an RFC 3161 token as in #13.

## The log

| | |
|---|---|
| Origin | `example.test/log` (C2SP tlog-checkpoint, signed by the log) |
| Witness | `witness.example` (C2SP tlog-cosignature, Ed25519 cosignature/v1) |
| Leaves | 8; leaf `i` is the ASCII string `entry-<i>`, except leaf 5, a JSON object that carries drand round 6746006 |
| Tree of size 5 | time 2026-12-20T23:56:40Z (1797811000) |
| T | 2026-12-20T23:59:00Z (1797811140) |
| Beacon round | scheduled for 2026-12-21T00:00:00Z (1797811200) |
| Tree of size 8 | cosigned 2026-12-21T00:05:00Z (1797811500) |

## The cases

| id | evidence | held at T | not held at T |
|---|---|---|---|
| `absent-gap-open` | all five leaves of the tree of size 5, cosigned 23:56:40; `entry-x` is not among them | not established | not established |
| `absent-gap-closed` | the same, and leaf 5 with the beacon round | not established | **yes** |
| `token-over-entry` | token at 23:56:40, accuracy 1 s, over the bytes of `entry-3` | not established | not established |
| `token-over-checkpoint` | token at the same time over the checkpoint of size 5, which includes `entry-3` | **yes** | not established |

### A complete tree, and a later T

The list of five leaves is complete for the tree of size 5 and for nothing else. A log that adds `entry-x` as leaf 5 at 23:58 and a log that never adds it have the same checkpoint of size 5 and the same five leaves, so the files of `absent-gap-open` are the same bytes in both. No rule can tell them apart from these files.

In `absent-gap-closed`, the proofs link the two signed trees and place the drand signature at index 5 in the tree of size 8. If the signature was unknown before its scheduled time of 00:00 UTC, this history had at most five leaves at T. None is `entry-x`. Neither witness time is needed.

The cosignature at 23:56:40 does not help here: it says that the tree of size 5 existed by then, not that the log had nothing else.

### One time, two objects

Both folders hold the same files except `token.tsr` and `expected.json`. The token over the entry bounds the bytes of the entry. The earliest time supplied for the entry in the log is then the cosignature on the tree of size 8, after T. The entry may have been in the log sooner, but nothing here shows it. The token over the checkpoint bounds a signed tree that includes the entry, so it bounds the entry in the log too.

The checkpoint of size 5 has no cosignature in this pair, so the token is the only evidence before T.

## Fields of `expected.json`

| field | meaning |
|---|---|
| `checkpoints[]` | per checkpoint, its tree size, whether the log signature verifies, the time of a verified cosignature or `null`, and whether the entry's inclusion proof verifies |
| `consistent_5_to_8` | the tree of size 8 extends the tree of size 5; `null` without a second tree |
| `entry_bytes_not_after` | `genTime` + `accuracy` of a token over the bytes of the entry |
| `not_after` | the earliest supplied time of a signed tree that includes the entry, with its basis |
| `tree_of_size_5` | whether the supplied leaves recompute the signed root, and whether the entry is among them |
| `no_leaf_from_index_5_before` | the scheduled time of the round in the leaf at index 5, if both checkpoint signatures, the consistency proof, the leaf's inclusion proof at that index, and the BLS signature verify |
| `held_at_T` | `not_after` is at or before T − tolerance; as in #10 this needs verified inclusion |
| `not_held_at_T` | the leaves are complete, the entry is not among them, and T + tolerance is before `no_leaf_from_index_5_before` |

`false` means that the evidence does not establish the answer. It is no evidence for the opposite.

## Limits

- The answers hold for the history these checkpoints belong to. They say nothing about another view of the same log.
- "Not held at T" is about these exact bytes, not about the same content in another entry.
- The beacon bound assumes that the round's signature was not known before its scheduled time.
- A log that never adds another leaf cannot close the gap this way. Which other evidence would do is open in #9.
- The keys of the log and the witness and the root certificate of the token are given, as the keys in #10 are: they are what the relying party trusts. For the beacon it is the hash of the drand default chain in `check.py`. That hash covers the public key, the genesis time and the period, and `check.py` recomputes it.
- No key rotation is modelled. OpenSSL checks the token certificate chain at `genTime`.

## Verify

```
( cd test-vectors/point-in-time-scope && shasum -a 256 -c SHA256SUMS )
pip install "proofbundle==7.0.1" py_ecc
python3 test-vectors/point-in-time-scope/check.py
```

`check.py` also needs the `openssl` command of OpenSSL 3. No network is used after the install. `generate.py <empty-dir>` writes the same bytes again.

## Files

```
beacon-chain.json   parameters of the drand default chain, bound by its hash
beacon-round.json   round 6746006 (published is the scheduled time)
generate.py         rebuilds v1/ and manifest.json
check.py            recomputes the results in each expected.json
manifest.json       the vectors and their answers
SHA256SUMS          digest of every other file
v1/<id>/            log.vkey, witness.vkey, checkpoint-5.txt, evidence.json, expected.json, and where used
                    checkpoint-8.txt, token.tsr and the root certificate of the token
```

The log, witness, CA and TSA keys are TEST-ONLY and derived from labels in generate.py.
