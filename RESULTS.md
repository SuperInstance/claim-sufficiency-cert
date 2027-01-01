# claim-sufficiency-cert 0.2.0 — RESULTS

Candidate session. Nothing was published in that session. Main was not touched. The crate was subsequently published on crates.io (max 0.2.0 at this prose correction).

## 0. Pre-registration

`PRE-REGISTRATION.md` sha256
`d3a9d657050bf5266a46dfd9749f1e392b0bfcc69925f018143a1c80daf13fbd`,
unchanged from 0.1.0. The 0.1.0 kill text was not edited.

`PRE-REGISTRATION-0.2.0.md` sha256
`c22d98f6c8249b280c9dc9d66b14ab04a7fdad2b73472668080f522c64a880a2`,
frozen 2027-01-01T02:17:35Z before any crate test of this battery ran.
Hash re-checked after the run: unchanged. Kill text was not re-tuned.

## 1. Gates

| gate | result |
|---|---|
| `cargo test --locked` stable 1.99.1 | **42/42** passed (4 unit, 24 battery, 11 refine, 3 doctest) |
| 0.1.0 suite re-fire | **30/30** (4 unit, 24 battery, 2 original doctests) |
| `cargo +1.101.0 clippy --all-targets --locked -- -D warnings` | clean |
| `cargo fmt --check` | clean |
| MSRV `cargo +1.75.0 test --locked` | **42/42** passed (4 unit, 24 battery, 11 refine, 3 doctest) |
| `#![forbid(unsafe_code)]` | present |
| third-party crates | 0; tree is receipt-ledger 0.2.0, honest-core 0.1.2, determinism-cert 0.1.3, weight-journal 0.1.2 |

Lowest installed toolchain `>= 1.75` is 1.75.0. MSRV is inherited from
`determinism-cert` 0.1.3. The lockfile is version 3. `cargo +1.75.0 test
--locked` read it. The pre-registered lock-aside procedure was not used.

Caret requirements `honest-core 0.1.2` and `determinism-cert 0.1.3` would
now resolve to honest-core 0.1.4 and determinism-cert 0.1.4. The measured
manifest pins `=0.1.2` and `=0.1.3`, and `receipt-ledger =0.2.0`. That pin
was set before the first test. determinism-cert 0.1.4 and honest-core
0.1.4 were not composed. The signature arm stays `[design]` until
determinism-cert 0.2.

No fmt or clippy repair of the 0.1.0 sources was required. `tests/battery.rs`,
`PRE-REGISTRATION.md`, the fixture bytes, and the two-number summary path
are byte-identical to the published 0.1.0 tarball.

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

[measured] Decode of `data/life-chain.bin` with genesis `first-life/v1`
re-encoded to the same 2445 bytes and the same root. Issue and verify on
that decoded ledger returned pass/claims 6/6 and
coverage_present/coverage_committed 20/20.

## 3. Frozen 0.1.0 battery

The 0.1.0 battery source is unchanged. It passed 24/24. Those assertions
are the re-fire of the frozen metrics:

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

## 4. 0.2.0 plants

| plant | observed |
|---|---|
| D1 pinned image decode and re-verify | pass/claims 6/6; coverage 20/20 |
| D2 `Ledger::from_bytes` on the pinned image | refused; `record 0 stored head does not match the chain`; index 0 |
| D3 XOR byte 493, record 3 stored head | refused; `record_index()` `Some(3)`; `record 3 stored head does not match the chain` |
| D4 verify against the D3 image | pass/claims 0/6; detail names record 3; chain FAULT |
| U1 certificate class `unknown-class/1` | pass/claims 0/6; detail names `unknown-class/1` |
| U2 issue with manifest class `unknown-class/1` | refused; `unknown claim class unknown-class/1` |
| U3 register `caller-class/1`, repeat U1 | still refused; pass/claims 0/6 |
| U4 issue registered class `caller-class/1` | refused; class is not re-folded by this crate |
| U5 empty id, duplicate builtin, duplicate caller class | 3/3 refused |
| C1 coverage line | baseline and decode path both print `coverage_present/coverage_committed 20/20` |

U1 rewrote only the certificate class. The supplied manifest still named
`first-life-bandit/1`. The measured refusal is
`certificate claim class unknown-class/1 disagrees with manifest claim class first-life-bandit/1`.
The unknown class was refused. It was not accepted.

Decode-path refusal summary, D4:

```text
pass/claims 0/6; invalid/claims 6/6; inconclusive/claims 0/6
coverage_present/coverage_committed 0/0; extra/committed 0/0; coverage INVALID
matched_bodies/present_bodies 0/0; extra bodies 0/0; chain FAULT
detail: record 3 stored head does not match the chain
```

The 0/0 pairs are the refusal report before a re-fold. They still print
denominators.

## 5. Kill status

0.1.0 kills, re-fired by the unchanged battery:

| kill | observed |
|---|---|
| 1. F1–F11 PASS on the named claim | **NOT TRIGGERED** (0/11) |
| 2. B1–B8 INVALID on a baseline PASS | **NOT TRIGGERED** (0/8) |
| 3. required-group ablation still PASSes a dotted claim | **NOT TRIGGERED** (0/7) |
| 4. unanchored chain reported as claim PASS | **NOT TRIGGERED** |
| 5. missing committed receipt reported as coverage PASS | **NOT TRIGGERED** |
| 6. rate without denominator reported as `two-number` PASS | **NOT TRIGGERED** |
| 7. kill text or expected-verdict table edited after freeze | **NOT TRIGGERED** |

0.2.0 kills:

| kill | observed |
|---|---|
| 1. 0.1.0 suite not 30/30, or baseline verdicts change | **NOT TRIGGERED** (30/30) |
| 2. tampered persisted ledger accepted, or index 3 not named | **NOT TRIGGERED** (D3 and D4 name record 3) |
| 3. unknown claim class accepted, or a claim PASSes | **NOT TRIGGERED** (U1, U2, U3 refused; U1 and U3 pass/claims 0/6) |
| 4. coverage rate printed without its denominator | **NOT TRIGGERED** (C1 `20/20`) |
| 5. 0.2.0 kill text edited after freeze | **NOT TRIGGERED** |
| 6. `PRE-REGISTRATION.md` hash changed | **NOT TRIGGERED** |

## 6. Blast radius

[measured] crates.io reverse dependencies of claim-sufficiency-cert:
1. The consumer is proof-statement-cert 0.1.0, requirement `=0.1.0`.
That pin does not select 0.2.0.

Published proof-statement-cert 0.1.0, scratch copy, no patch:
`cargo test --locked` **20/20** (0 unit, 18 integration, 2 doctest) on
claim-sufficiency-cert 0.1.0 and receipt-ledger 0.1.0.

Scratch copy with `[patch.crates-io]` pointing at this candidate, and
with the `=0.1.0` pins widened to `=0.2.0` only in that scratch copy:
**20/20** on stable 1.99.1 and **20/20** on rustc 1.75.0. The estate tree
and the published consumer tree were not edited.

## 7. What stayed [design]

- Signature issue and signature verify. determinism-cert 0.2 has not
  landed. This crate remains unsigned.
- A re-fold for any claim class other than `first-life-bandit/1`.
  Registration records the id. It does not add claims or a verdict
  function.
- Recovering a non-default genesis from the image. Genesis is not in the
  receipt-ledger image. The caller supplies it.

## 8. What this run does not show

- Attack performance beyond the frozen 0.1.0 suite and the 0.2.0 plants.
- Signature forgery, split-view, or Merkle second preimage.
- GPU replay. The fixture re-fold is CPU.
- That the published proof-statement-cert 0.1.0 manifest, left at
  `=0.1.0`, compiles against this candidate. It does not select 0.2.0.
- L4 external truth. Every PASS stays qualified
  `verified_only_within_committed_manifest`.
