# PRE-REGISTRATION — claim-sufficiency-cert 0.2.0

Frozen: 2027-01-01T02:17:35Z, before any crate test of this 0.2.0 battery
ran, before the claim-class registry was implemented, and before any
decode of the pinned image was executed by this crate.

`PRE-REGISTRATION.md` (0.1.0) stays byte-identical. Its sha256 remains
`d3a9d657050bf5266a46dfd9749f1e392b0bfcc69925f018143a1c80daf13fbd`.
The 0.1.0 kill text is not edited and not re-tuned.

Two-number law: every rate prints its denominator.

## Scope frozen here

- Claim class `first-life-bandit/1` stays the only class this crate
  re-folds. Its six claims, goldens, and verdicts stay unchanged.
- A registry starts with that builtin class. Callers may register a
  further class id. An empty id is refused. A duplicate id is refused.
- A registered class that is not `first-life-bandit/1` is known and is
  not re-folded by this crate. Issue refuses it. Verify does not PASS it.
- An unknown claim class is refused on issue and on verify. It is never
  silently accepted, and no claim PASSes.
- A persisted receipt-ledger image is accepted through
  `Ledger::from_bytes` (default genesis) and
  `Ledger::from_bytes_with_genesis`. The pinned life chain was written
  over genesis `first-life/v1`, which is not the receipt-ledger default,
  so the pinned image is decoded with the explicit genesis.
- A strict decode fault that is tied to a record names the exact 0-based
  index.
- Two-number sufficiency and coverage reporting stay. Signature arm stays
  `[design]` until determinism-cert 0.2 lands. This crate keeps
  determinism-cert 0.1.3.

## Fixture

Same pinned first-life bandit chain as 0.1.0:

- genesis bytes `first-life/v1`
- root `a07e1d713b5222cc84b85d41efb6932de3ae84a18f8abe96debe446dce6d071e`
- chain SHA-256 `6fe4c339a01d6495c1845796acb85f8f2f607b7741c966b7791fafeaeb33ef48`
- 2445 bytes, 20 records
- RLDG version 1
- record 3 stored head begins at byte offset 493
- eval −142 / 230, tally `1240/1280`, scope `cpu_only`

The offset is the published layout, not a measurement of this crate:
header 45 bytes; each record is `row_len` u64 LE, then the row, then a
32-byte head. Records 0, 1, and 2 each occupy 120 bytes. Record 3 head
starts at 45 + 3×120 + 8 + 80 = 493.

## 0.1.0 suite

The original battery in `tests/battery.rs` is not edited. After the
0.2.0 change, that suite plus the two doctests must still pass 30/30:
4 unit, 24 integration, 2 doctest. The frozen 0.1.0 metrics stay:

- faults_caught/faults_planted 11/11
- false_positives/benign_variations 0/8
- ablation_underdetermined/declared_groups 7/7
- baseline pass/claims 6/6
- baseline coverage_present/coverage_committed 20/20
- F4 coverage_present/coverage_committed 19/20

## New plants

| ID | Plant | Expected |
|---|---|---|
| D1 | Decode `data/life-chain.bin` with genesis `first-life/v1` | ledger re-encodes to the same 2445 bytes; root equals the pinned root; issue and verify on that ledger return pass/claims 6/6 and coverage 20/20 |
| D2 | `Ledger::from_bytes` on the unmodified pinned image (default genesis) | refused; the pinned root is not returned |
| D3 | Copy the pinned image; XOR `0xff` into byte 493 (record 3 stored head); decode with genesis `first-life/v1` | refused; `record_index()` is `Some(3)`; the fault text names record 3 |
| D4 | Verify the issued baseline certificate against the D3 tampered image | refused; no claim PASS; the report detail names record 3 |
| U1 | Rewrite certificate `claim_class` to `unknown-class/1` and re-seal; verify with the builtin registry | refused; pass/claims 0/n; detail names `unknown-class/1` |
| U2 | Set manifest `claim_class` to `unknown-class/1`; issue | `Err`; the error names `unknown-class/1` |
| U3 | Register `caller-class/1`; repeat U1 | still refused; registering a different class does not accept `unknown-class/1` |
| U4 | Register `caller-class/1`; issue with manifest `claim_class` `caller-class/1` | refused; this crate does not re-fold that class and does not issue a PASS certificate |
| U5 | Register an empty id; register `first-life-bandit/1` again; register `caller-class/1` twice | each of those three calls is refused |
| C1 | Baseline summary, and the D1 decode-path summary | each contains `coverage_present/coverage_committed` followed by a `present/committed` pair; baseline pair is `20/20` |

Decode plants: 4. Unknown-class and registry plants: 5. Coverage print
plant: 1.

## Kill

The kill fires if any of the following holds. Kill text is frozen before
the run.

1. The 0.1.0 suite does not re-fire 30/30, or any 0.1.0 kill clause
   fires, or the `first-life-bandit/1` baseline verdicts change.
2. The D3 tampered persisted ledger is accepted, or the refusal does not
   name record index 3.
3. An unknown claim class is accepted, or any claim PASSes on U1, U2, or
   U3.
4. A coverage rate is printed without its denominator, or C1 fails.
5. This kill text or the expected-verdict table is edited after the first
   measurement.
6. `PRE-REGISTRATION.md` is no longer sha256
   `d3a9d657050bf5266a46dfd9749f1e392b0bfcc69925f018143a1c80daf13fbd`.

If the kill fires, the negative is the deliverable. The crate is not
retuned and re-scored under this preregistration.

## MSRV lock procedure

Declared MSRV is 1.75. The gate is `cargo +1.75.0 test --locked`.

If cargo 1.75 cannot read the lockfile because the lock version is newer
than that cargo understands:

1. Record the sha256 of `Cargo.lock`.
2. Move `Cargo.lock` aside to `Cargo.lock.msrv-aside`.
3. Run `cargo +1.75.0 test`.
4. Move `Cargo.lock.msrv-aside` back to `Cargo.lock`.
5. Recompute the sha256 and require it equals the recorded digest.

The aside copy is restored byte-identical. It is not deleted.

## What this registration does not measure

- A re-fold for any claim class other than `first-life-bandit/1`.
- Signature issuance or signature verification. That arm stays `[design]`
  until determinism-cert 0.2.
- Attack performance beyond these plants and the frozen 0.1.0 suite.
- GPU replay.
