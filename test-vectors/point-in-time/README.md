<!-- SPDX-License-Identifier: Apache-2.0 -->
# Point-in-time test vectors (v1)

Seven small cases for the design team on point-in-time verification (issue #9). Each case asks what a relying party can establish about one log entry at a time T, using only signed checkpoints, witness cosignatures and RFC 9162 inclusion and consistency proofs. No receipt format, no time-stamping service and no new structure is involved.

The expected results do not pick an outcome vocabulary, which is still open in #9. Each `expected.json` records the evidence facts, the bounds with their basis, the answer under point 3 of the chairs' summary, the state of the log view under our reading of point 5, and the answer under the earlier "first checkpoint at or after T" rule, so the two rules can be compared case by case.

## The log

| | |
|---|---|
| Origin | `example.test/log` (C2SP tlog-checkpoint, signed by the log) |
| Witness | `witness.example` (C2SP tlog-cosignature, Ed25519 cosignature/v1, the timestamp is the anchor time) |
| Entries | 8, entry `i` is the ASCII string `entry-<i>`, leaf hash `SHA-256(0x00 \|\| entry)` per RFC 9162 |
| Witnessed checkpoints | size 3 at 450, size 5 at 1000, size 8 at 2000 |
| Rewritten view | the log replaces entry 3 by `entry-3-rewritten` and signs a new size 8 checkpoint, cosigned at 2100 |
| Service registration time | `100 * (i + 1)` for entry `i`, the service's own claim |

Times are integers on a synthetic clock. The tolerance is 0 in every case. The log serves every proof from the leaves it holds now, so in the rewritten view all proofs come from the rewritten leaves.

## The cases

| id | entry | T | not after | held at T (point 3) | log view (point 5) | at or after T rule |
|---|---|---|---|---|---|---|
| `entry3-T900` | 3 | 900 | 1000, size 5 | false | consistent | unchanged since pinned |
| `entry3-T1500` | 3 | 1500 | 1000, size 5 | true | consistent | unchanged since pinned |
| `entry3-T2500` | 3 | 2500 | 1000, size 5 | true | consistent | registered, not yet pinned |
| `rewritten-entry3-T900` | 3 | 900 | 1000, size 5 | false | inconsistent at sizes 5 and 8 | changed |
| `rewritten-entry1-T400` | 1 | 400 | 450, size 3 | false | inconsistent at sizes 5 and 8 | unchanged since pinned |
| `entry3-T1500-without-checkpoint-5` | 3 | 1500 | 2000, size 8 | false | consistent | unchanged since pinned |
| `entry3-T2500-without-checkpoint-5` | 3 | 2500 | 2000, size 8 | true | consistent | registered, not yet pinned |

In `rewritten-entry1-T400` the inclusion proofs that the rewritten log serves for entry 1 do not verify against the original size 5 and size 8 checkpoints, because they pass through the rewritten entry. A proof that does not verify shows that the log's answer is inconsistent, not that the entry is absent from those trees.

### Omitting one observation

Compare each `-without-checkpoint-5` case with its original. The only input omitted is `checkpoint-5.txt`. The two keys, the other checkpoints, `current.txt` and `evidence.json` are byte for byte identical within each pair. The proofs for size 5 remain in `evidence.json`. On their own they supply no witness time. Each case has its own `expected.json`.

At zero tolerance the earliest qualifying observation supplied to the verifier moves from size 5 at 1000 to size 8 at 2000. At T = 1500, `held_at_T` changes from true to false. The remaining evidence leaves presence by 1500 unresolved and gives no evidence of absence. At T = 2500, the weaker bound still establishes presence. The log view stays consistent in all four runs.

## Fields of `expected.json`

| field | meaning |
|---|---|
| `checkpoints[]` | per witnessed checkpoint, its `tree_size`, its `witness_time` (the cosignature timestamp), whether the log signature and the cosignature verify, `inclusion_verified` (both signatures verify and the inclusion proof in `evidence.json` verifies the entry at its index under the checkpoint's root and size) and `consistent_with_current` (the consistency proof verifies from this checkpoint to `current.txt`) |
| `current` | the file, `tree_size` and `witness_time` of the log's current view, and whether its log signature and cosignature verify |
| `not_after` | the earliest `witness_time` among the supplied checkpoints with `inclusion_verified`, with that checkpoint, basis "witness cosignature"; `null` if there is none |
| `not_before` | the service registration time, basis "service claim"; this set has no independent not-before evidence, so no case can answer "not held at T" |
| `held_at_T` | point 3 of the summary in #9, read as some checkpoint with `inclusion_verified` has `witness_time <= T - tolerance` |
| `view_consistent` | our reading of point 5 of the summary for these vectors: the current view verifies and every checkpoint is consistent with it. The summary does not say which checkpoints a verifier has to check |
| `at_or_after_T_answer` | the earlier rule, as in our run of 20 December 2026: if the current view does not verify, "refused, current view not authenticated"; else the first checkpoint by witness time whose signatures verify, with `witness_time >= max(T, registration time)` and a tree that covers the index; none gives "registered, not yet pinned", a verified inclusion there and consistency to the current view give "unchanged since pinned", anything else gives "changed". In the original five cases every note verifies and the answers equal those of that run. The run also compared its own leaves with the signed current root, a check these vectors cannot make because they carry no leaves |

## Layout

```
README.md          this file
manifest.json      index of the vectors, with the expected answers inline
SHA256SUMS         digest of every file under v1/ and of manifest.json, generate.py and check.py
generate.py        rebuilds every file under v1/ (proofbundle 7.0.0)
check.py           recomputes every expected.json from the other files (proofbundle 7.0.0)
v1/<id>/
  log.vkey         C2SP verifier key of the log
  witness.vkey     C2SP verifier key of the witness
  checkpoint-3.txt, checkpoint-5.txt, checkpoint-8.txt
                   the supplied signed notes (checkpoint-5.txt is absent in the two omission cases)
  current.txt      the log's current view, a witnessed checkpoint of size 8
  evidence.json    entry index and data, T, tolerance, registration claim, inclusion and consistency proofs
  expected.json    the expected facts and answers
```

## Verify

Run these from the repository root. The checksum command covers all seven cases. After installing the dependency, the checker should report `7 of 7 vectors agree`.

```
( cd test-vectors/point-in-time && shasum -a 256 -c SHA256SUMS )
pip install "proofbundle==7.0.0"
python3 test-vectors/point-in-time/check.py test-vectors/point-in-time
```

`generate.py <empty-dir>` writes the same bytes again, so the vectors can be rebuilt and diffed. No network access is needed after the install. Neither script is needed to use the vectors; any verifier of C2SP notes and RFC 9162 proofs can recompute the facts from the files.

## Keys

Both keys are TEST-ONLY. Each private key is the Ed25519 seed `SHA-256(label)` with the label in `generate.py`, published so that anyone can rebuild the vectors. Never use them elsewhere.

### Trust assumptions in v1

The checker accepts the supplied test keys for the log and the witness throughout each case. It checks both signatures and the inclusion proof before using a checkpoint. The witness timestamp supplies the upper bound under the clock assumption in these examples. The cases model neither key rotation nor validity periods.

In `entry3-T1500`, the earliest qualifying observation supplied is the checkpoint of size 5 at 1000. With zero tolerance it establishes presence by 1500 under those assumptions. An auditor who requires independent evidence that the log key was authorised for that checkpoint would need an additional input. An auditor who explicitly trusts this witness to authenticate checkpoints for this origin and accepts its clock may instead report presence by 1000 on that stated basis. The Ed25519 cosignature does not identify which log key the witness checked.
