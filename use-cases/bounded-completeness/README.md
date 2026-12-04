# Bounded completeness: a supplied count and a fixed checkpoint

Author: Mikhail Sergeev

Status: informative worked example. No executable fixture, new test run or
Transparency Service interoperability result is supplied by this note.

## Purpose and source scope

[Common-layer -00, Section 7][common-layer] separates per-record inclusion from
coverage of a committed interval. This note makes that distinction concrete by
adapting the examples proposed in [AAC PR #429][aac-pr]. It adds no record
format, verification algorithm or common-layer requirement.

The property names and statuses below belong to [AAC interop profile v0,
Sections 6.7.1-6.7.3][aac-profile] at the pinned revision. They are not a new
SCITT-wide result vocabulary. The source proposal is pinned at
`c4d6179290d98530d6c139f5089a694435416b12`; its profile baseline is
`1d1752bf3956a9800d66b13f129d419d7252fa6d`.

## Fixed inputs and assumptions

The receiver selects checkpoint K before the holder responds. For this example,
K commits to stream S and three record occurrences: R1 at position 0, R2 at
position 1 and R3 at position 2. K stays the same in every case. These are
symbolic inputs and stated premises, not supplied cryptographic test vectors.

The declaration has `kind = stream_interval`, `rule = all_records`, and
`interval = {from: null, to: K}`. Every answer has `anchor.digest = K`. The
live set has one entry for S, with `checkpoint = K`, `start = 0`, and the
`count` shown below. The requested population is all occurrences in that
stream from its beginning through K, not every action the holder performed.

Assume each supplied occurrence has valid inclusion evidence at K, the
declaration is otherwise well formed, and the ordinary applicable envelope
checks pass. Inclusion of the supplied occurrences does not establish that
none were withheld, or that the holder's declared count is committed by K.

## Three cases, with expected AAC v0 results

| Case | Supplied occurrences | Declared count | What changes |
| --- | --- | --- | --- |
| A: count-mismatch control | R1, R2 | 3 | R3 is withheld; the count is retained. |
| B: self-consistent omission | R1, R2 | 2 | R3 is withheld and the count is reduced. |
| C: full-population companion | R1, R2, R3 | 3 | All three occurrences are supplied. |

The table gives expected results under the pinned source rules and assumptions,
not observations from executing a verifier.

| AAC property | A | B | C |
| --- | --- | --- | --- |
| `coverage_declaration_form` | `PASS` | `PASS` | `PASS` |
| `coverage_declaration_anchor` | `PASS` | `PASS` | `PASS` |
| `coverage_declaration_population` | `FAIL` | `PASS` | `PASS` |
| `coverage_declaration_commitment` | `NOT_CHECKED` | `NOT_CHECKED` | `NOT_CHECKED` |

A detects a mismatch between the supplied population and the declaration. It
does not isolate the commitment gap: B removes that mismatch while keeping K.
Anchor equality checks agreement with the named anchor; it does not check
whether K authenticates the declared stream set, start and count.

Under Section 6.7.3, B and C may be reported as complete relative to the live
set the holder opened, with an explicit statement that the live set was not
checked against the anchor. Neither establishes completeness against K under
this revision. Its commitment property lacks a registered verification material
and remains `NOT_CHECKED`, even in C.

If an applicable completeness-dependent requirement would otherwise be
`SATISFIED`, Section 6.7.3 lowers it to `INSUFFICIENT` for A and `UNKNOWN` for
B or C, with verdict `not_evaluable`. If the verifier cannot interpret the
requirement's condition, P-48 already yields `UNKNOWN`; this example does not
make that condition executable or override an existing refusal.

## What a later positive check would need

C is a starting point for a possible full-disclosure method, not that method's
implementation. In addition to the ordinary checks, such a method would need:

- Authentication of the receiver-selected K under a fixed key and log policy,
  including its committed size and exact stream scope S.
- Defined record encodings, leaf hashing, tree construction and position rules.
  The opening must cover exactly positions 0 through 2, once each; equal content
  at different committed positions must not be collapsed into one occurrence.
- An authenticated opening that reconstructs K's committed value and binds the
  complete live set, checkpoint, start and count to that same K.

An implemented method meeting those conditions would have to distinguish B
from C. Comparing the returned records with a new checkpoint chosen by the
holder would change the question. Supplying all three records alone does not
turn the AAC v0 commitment property into `PASS`.

Even a later positive bounded result would only remove the completeness gate;
it would not by itself satisfy another contract condition. An invalid opening,
missing evidence, an unsupported method and a resource limit remain distinct
outcomes under the applicable verification rules.

## Limits

The bounded population is S through K under `all_records`. This note does not
establish that K is latest, exclude another log branch, prove that every
relevant action was recorded, or establish that a reported action executed.
Those conclusions need evidence beyond inclusion and interval completeness.
Record semantics remain outside this common-layer illustration, consistent
with [Appendix A of common-layer -00][record-scope].

[common-layer]: https://datatracker.ietf.org/doc/html/draft-mih-scitt-common-layer-00#section-7
[record-scope]: https://datatracker.ietf.org/doc/html/draft-mih-scitt-common-layer-00#appendix-A
[aac-pr]: https://github.com/action-state-group/agent-action-capsule/blob/c4d6179290d98530d6c139f5089a694435416b12/spec/coverage-completeness-examples.md
[aac-profile]: https://github.com/action-state-group/agent-action-capsule/blob/1d1752bf3956a9800d66b13f129d419d7252fa6d/spec/interop-profile-v0.md#67-coverage-declaration
