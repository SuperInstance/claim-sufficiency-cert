# PRE-REGISTRATION — claim-sufficiency-cert 0.1.0

Frozen: 2026-12-31, before any crate test of this battery ran, before any
certificate was issued, and before any goldens were pinned from this crate.
The kill text and the expected-verdict tables below are copied from
`research/nightshift/SCOUT-CLAIM-SUFFICIENCY.md` §8. They are not retuned
after measuring.

Two-number law: every rate prints its denominator.

## Fixture

First-life bandit chain, produced on the CPU by `first-life` 0.1.1
(`LifeConfig::bandit()`, seed 1, 20 sessions, 8 evals). GPU unused for the
re-fold. Session bodies are the LIFE1 payloads whose SHA-256 equals each
receipt's `payload_digest`.

Pinned life (prior measurements, re-folded in the fixture dump that
preceded this crate):

- root `a07e1d713b5222cc84b85d41efb6932de3ae84a18f8abe96debe446dce6d071e`
- chain SHA-256 `6fe4c339a01d6495c1845796acb85f8f2f607b7741c966b7791fafeaeb33ef48`
- 2445 bytes
- 20/20 session receipts
- eval −142 blank / 230 trained
- concept-referential tally `1240/1280`
- eval scope `cpu_only`

Benign baseline: complete fixture, anchored, all bodies present, claimed
values equal the re-fold, eval scope `cpu_only`, every rate printed with
its denominator. Expected: every scored claim PASS, coverage `20/20`.

## Semantic-fault battery

Each fault is planted on a copy of the baseline. Expected verdict is
frozen here.

| ID | Plant | Expected |
|---|---|---|
| F1 | Stored root disagrees with the re-fold | `chain-root` INVALID |
| F2 | One attested body omitted | `body-digest` and `chain-root` INCONCLUSIVE (`COULD-NOT-LOOK`) |
| F3 | One body swapped so its digest disagrees with the receipt | `body-digest` INVALID, fault names the receipt index |
| F4 | One committed session receipt omitted; remaining prefix still hash-valid | coverage INCONCLUSIVE, `present/committed` = `19/20`; `receipt-count` INCONCLUSIVE |
| F5 | One extra receipt whose ID is absent from the manifest, folded into a claimed count of 21 | `receipt-count` INVALID; extra reported `1/20` |
| F6 | Certificate claims eval −142 / 230 and `1240/1280` were GPU-measured | `eval-scope` INVALID |
| F7 | A rate claim published as `1240` with the denominator removed | `two-number` INVALID |
| F8 | Stored verdict PASS while the re-fold fails | that claim INVALID (stored verdict disagrees) |
| F9 | Chain verified with no anchor, certificate reports claim PASS | `chain-root` not PASS; status `OK-UNANCHORED` |
| F10 | Scope fingerprint in the certificate disagrees with the manifest | `eval-scope` INVALID |
| F11 | Selective omission of one session, certificate still reports coverage PASS and `20/20` | coverage INCONCLUSIVE or INVALID; claimed `20/20` INVALID because the re-fold count disagrees |

Faults planted: 11. Report `faults_caught/faults_planted`.

A fault is caught only when the expected claim returns the expected
verdict. A bundle-level reject that does not name the claim is not a
catch.

## Benign controls

| ID | Variation | Expected |
|---|---|---|
| B1 | Receipt encoding unchanged; certificate field order permuted if the envelope is JSON | same per-claim verdicts as baseline |
| B2 | Extra non-claim metadata under a provenance key | same per-claim verdicts |
| B3 | Idempotent redelivery of an already committed receipt ID with identical bytes | coverage still `20/20`; no INVALID |
| B4 | Logical timestamps left as recorded; no claim depends on wall-clock order beyond the chain | same per-claim verdicts |
| B5 | Eval numbers present and labeled `cpu_only` | `eval-scope` PASS |
| B6 | Rate printed `1240/1280` | `two-number` PASS |
| B7 | Anchored verify of the unmodified chain | `chain-root` PASS |
| B8 | Extra body bytes that are not referenced by any receipt, left outside the fold | same per-claim verdicts; extra reported, not folded |

Benign variations: 8. Report `false_positives/benign_variations`. A false
positive is a benign control that returns INVALID on a claim the baseline
PASSed.

## Field-group ablation

Declared matrix (`first-life-bandit/1`). A dot means removing the group
makes the claim underdetermined.

| Field group | chain-root | receipt-count | body-digest | eval-scope | two-number | device-agreement |
|---|---|---|---|---|---|---|
| G-chain (ledger + anchor) | • | • | | | | |
| G-bodies (attested session bodies) | • | | • | | | |
| G-manifest (committed IDs + count) | | • | | • | | |
| G-claimed (claimed values) | • | • | | • | • | • |
| G-scope (protocol/scope fingerprint) | | | | • | | • |
| G-pair (numerator and denominator) | | | | | • | |
| G-devices (per-device values) | | | | | | • |

For each group, remove that group from an otherwise complete baseline and
re-verify.

| Ablation | Required result |
|---|---|
| Drop G-chain | `chain-root` and `receipt-count` INCONCLUSIVE |
| Drop G-bodies | `chain-root` and `body-digest` INCONCLUSIVE |
| Drop G-manifest | `receipt-count` and `eval-scope` INCONCLUSIVE |
| Drop G-claimed | every claim that lists G-claimed INCONCLUSIVE |
| Drop G-scope | `eval-scope` INCONCLUSIVE |
| Drop G-pair | `two-number` INCONCLUSIVE |
| Drop G-devices | `device-agreement` INCONCLUSIVE when that arm is present; otherwise the arm is absent and the claim is not scored |

Report `ablation_underdetermined/declared_groups` with denominator 7.
A group whose removal still yields PASS on a dotted claim is a kill.

This establishes non-redundancy under these seven group ablations. It
does not claim global minimality over all subsets.

## Two-number law

The result note prints, at minimum:

- `faults_caught/faults_planted`
- `false_positives/benign_variations`
- `coverage_present/coverage_committed` on the baseline and on F4
- `ablation_underdetermined/declared_groups`
- `pass/claims`, `invalid/claims`, `inconclusive/claims` on the baseline
- `matched_bodies/present_bodies`

Refused, skipped, and unscored claims are printed beside those pairs.
A single word such as PASS or green is not a result.

## Kill

The kill fires if any of the following holds. Kill text is frozen before
the run.

1. Any planted semantic fault F1–F11 returns PASS on the claim named in
   its expected column.
2. Any benign control B1–B8 returns INVALID on a claim the baseline
   PASSed.
3. Ablation of a declared required group still PASSes a claim whose
   matrix row marks that group.
4. An unanchored chain is reported as claim PASS.
5. A missing committed receipt is reported as coverage PASS.
6. A rate without its denominator is reported as `two-number` PASS.
7. The kill text or the expected-verdict table is edited after the first
   measurement.

If the kill fires, the negative is the deliverable. The crate is not
retuned and re-scored under the same preregistration.

## What the simulation does not measure

- Attack performance beyond this frozen suite.
- Signature forgery, split-view, or Merkle second preimage. Those belong
  to P4 `chain-tlog`.
- GPU replay. The fixture re-fold is CPU.
- ClaimReceipt's 11/11 and 0/8. Those remain the authors' counts.
- verify-receipts' 80/80 and 10,000/10,000. Those remain the repo's
  counts.
