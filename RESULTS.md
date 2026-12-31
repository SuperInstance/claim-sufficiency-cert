# claim-sufficiency-cert 0.1.0 — RESULTS

Prototype. `publish = false`. Nothing was published. Main was not touched.

## 0. Pre-registration

`PRE-REGISTRATION.md` sha256
`d3a9d657050bf5266a46dfd9749f1e392b0bfcc69925f018143a1c80daf13fbd`,
frozen 2026-12-31 before any crate test of this battery ran. Hash
re-checked after the run: unchanged. Kill text was not re-tuned.

## 1. Gates

| gate | result |
|---|---|
| `cargo test` stable 1.99.1 | **30/30** passed (4 unit, 24 integration, 2 doctest) |
| `cargo clippy --all-targets -- -D warnings` | clean |
| `cargo fmt --check` | clean |
| MSRV `cargo +1.75.0 test` | **30/30** passed (4 unit, 24 integration, 2 doctest) |
| `#![forbid(unsafe_code)]` | present |
| third-party crates | 0; tree is receipt-ledger 0.1.0, honest-core 0.1.2, determinism-cert 0.1.3 |

Lowest installed toolchain `>= 1.75` is 1.75.0. MSRV is inherited from
`determinism-cert` 0.1.3.

## 2. Measured campaign

[measured] CPU re-fold of the pinned first-life bandit fixture. GPU unused.

Baseline (`examples/summary.rs`):

```text
pass/claims 6/6; invalid/claims 0/6; inconclusive/claims 0/6
coverage_present/coverage_committed 20/20; extra/committed 0/20; coverage PASS
matched_bodies/present_bodies 20/20; extra bodies 0/20; chain ANCHORED
qualification: verified_only_within_committed_manifest
```

Pinned life, re-folded in the fixture:

- root `a07e1d713b5222cc84b85d41efb6932de3ae84a18f8abe96debe446dce6d071e`
- chain SHA-256 `6fe4c339a01d6495c1845796acb85f8f2f607b7741c966b7791fafeaeb33ef48`
- 2445 bytes, 20/20 session receipts
- eval −142 / 230, tally `1240/1280`, scope `cpu_only`

## 3. Frozen battery

| metric | value |
|---|---|
| faults_caught / faults_planted | **11/11** |
| false_positives / benign_variations | **0/8** |
| coverage_present / coverage_committed, baseline | **20/20** |
| coverage_present / coverage_committed, F4 | **19/20** |
| ablation_underdetermined / declared_groups | **7/7** |
| pass/claims, baseline | **6/6** |
| invalid/claims, baseline | **0/6** |
| inconclusive/claims, baseline | **0/6** |
| matched_bodies / present_bodies, baseline | **20/20** |

A fault is caught only when the named claim returns the frozen expected
verdict. F1 `chain-root` INVALID. F2 `body-digest` and `chain-root`
INCONCLUSIVE (`COULD-NOT-LOOK`). F3 `body-digest` INVALID, fault names
receipt 3. F4 coverage INCONCLUSIVE `19/20`, `receipt-count`
INCONCLUSIVE, prefix hash-valid. F5 `receipt-count` INVALID, extra
`1/20`. F6 `eval-scope` INVALID. F7 `two-number` INVALID. F8 stored
PASS while the re-fold fails: `chain-root` INVALID. F9 `chain-root` not
PASS, status `OK-UNANCHORED`. F10 `eval-scope` INVALID. F11 coverage
INVALID, claimed `20/20` INVALID.

Benign B1–B8 returned the baseline per-claim verdicts. No baseline PASS
became INVALID.

Each of the seven declared group ablations made every dotted claim
INCONCLUSIVE.

## 4. Kill status

| kill | observed |
|---|---|
| 1. F1–F11 PASS on the named claim | **NOT TRIGGERED** (0/11) |
| 2. B1–B8 INVALID on a baseline PASS | **NOT TRIGGERED** (0/8) |
| 3. required-group ablation still PASSes a dotted claim | **NOT TRIGGERED** (0/7) |
| 4. unanchored chain reported as claim PASS | **NOT TRIGGERED** |
| 5. missing committed receipt reported as coverage PASS | **NOT TRIGGERED** |
| 6. rate without denominator reported as `two-number` PASS | **NOT TRIGGERED** |
| 7. kill text or expected-verdict table edited after freeze | **NOT TRIGGERED** |

## 5. What this run does not show

- Attack performance beyond this frozen suite.
- Signature forgery, split-view, or Merkle second preimage (P4 `chain-tlog`).
- GPU replay. The fixture re-fold is CPU.
- ClaimReceipt's 11/11 and 0/8. Those remain the authors' counts.
- verify-receipts' 80/80 and 10,000/10,000. Those remain the repo's counts.
- L4 external truth. Every PASS stays qualified
  `verified_only_within_committed_manifest`.
