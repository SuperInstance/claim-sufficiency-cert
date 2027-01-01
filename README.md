# claim-sufficiency-cert

A stranger holding a receipt chain can already ask whether the retained
bytes changed. This crate answers two further questions, per claim:

1. **Sufficiency.** Can the claimed value be recomputed from the retained
   evidence?
2. **Coverage.** Do the retained records cover the committed experiment
   set?

`issue` writes an unsigned certificate. `verify` re-derives every claim
verdict from the evidence. The stored verdict is checked against that
re-derivation and is never trusted. An altered document fails the
integrity digest before any of its contents are believed.

Each claim returns `PASS`, `INVALID`, or `INCONCLUSIVE`. The bundle is
not collapsed to one adjective. Every rate is printed with its
denominator. A `PASS` is qualified
`verified_only_within_committed_manifest`. An unanchored chain cannot
produce that qualification.

## Using it

The fixture below is the first-life bandit chain: 20 session receipts,
root `a07e1d71…`, eval −142 / 230, tally `1240/1280`, scope `cpu_only`.

```rust
use claim_sufficiency_cert::{issue, pinned_fixture, verify, ClaimId, ClaimVerdict};

let fixture = pinned_fixture();
let certificate = issue(
    &fixture.manifest,
    &fixture.ledger,
    &fixture.bodies,
    &fixture.claimed,
    Some(&fixture.devices),
)
.expect("the pinned fixture issues");
let report = verify(
    &certificate,
    &fixture.manifest,
    &fixture.ledger,
    &fixture.bodies,
    Some(&fixture.devices),
);
assert_eq!(
    report.claim(ClaimId::ChainRoot).unwrap().verdict,
    ClaimVerdict::Pass
);
assert!(report.summary().contains("20/20"));
println!("{}", report.summary());
```

## What is checked

Verification order is fixed. A later step does not run as if an earlier
step had passed.

- Manifest binding: the certificate digest equals the supplied manifest.
- Chain: `receipt-ledger` verify against the manifest anchor. A fault
  names the first bad record. `OK-UNANCHORED` cannot become claim `PASS`.
- Bodies: each retained body hashes to its receipt digest. A missing
  body is `INCONCLUSIVE` (`COULD-NOT-LOOK`). A mismatch is `INVALID`.
- Coverage: retained IDs versus the committed manifest. A missing
  committed ID is coverage `INCONCLUSIVE`. Extra IDs are reported, not
  folded into the committed count.
- Sufficiency: each claim is re-folded from the bodies and the manifest.
- Stored verdict: disagreement with the re-derived verdict is `INVALID`.
- Scope: eval −142 / 230 and tally `1240/1280` stay `cpu_only`. A
  GPU-measured reading of those numbers is `INVALID`.
- Two-number: a rate published without its denominator is `INVALID`.

Claim class `first-life-bandit/1` ships six claims: `chain-root`,
`receipt-count`, `body-digest`, `eval-scope`, `two-number`, and optional
`device-agreement` delegated to `determinism-cert`.

## Claim classes

`ClaimClassRegistry::builtin()` starts with `first-life-bandit/1`.
`register` adds another class id. An empty id is refused. A duplicate id
is refused.

This crate re-folds only `first-life-bandit/1`. A registered class that
it does not re-fold is refused at issue, and verify does not `PASS` it.
An unknown class is refused. It is not treated as the builtin class.

`issue` and `verify` use the builtin registry. `issue_with_registry` and
`verify_with_registry` use a caller registry.

## Persisted ledger

A caller can hand over the bytes `Ledger::to_bytes` wrote.

```rust
use claim_sufficiency_cert::{
    pinned_fixture, pinned_ledger_from_image, verify_from_bytes_with_genesis, ClaimVerdict,
};
use claim_sufficiency_cert::golden;

let fixture = pinned_fixture();
let ledger = pinned_ledger_from_image().expect("the pinned image decodes");
assert_eq!(ledger.to_bytes(), golden::CHAIN_BYTES);
let certificate = claim_sufficiency_cert::issue_from_bytes_with_genesis(
    &fixture.manifest,
    golden::GENESIS,
    golden::CHAIN_BYTES,
    &fixture.bodies,
    &fixture.claimed,
    Some(&fixture.devices),
)
.expect("the pinned image issues");
let report = verify_from_bytes_with_genesis(
    &certificate,
    &fixture.manifest,
    golden::GENESIS,
    golden::CHAIN_BYTES,
    &fixture.bodies,
    Some(&fixture.devices),
);
assert_eq!(
    report.claim(claim_sufficiency_cert::ClaimId::ChainRoot).unwrap().verdict,
    ClaimVerdict::Pass
);
assert!(report.summary().contains("coverage_present/coverage_committed 20/20"));
```

`ledger_from_bytes` calls `Ledger::from_bytes`, which assumes the
receipt-ledger default genesis. Genesis is not stored in the image. The
pinned life chain was written over `first-life/v1`, so that image is
decoded with `ledger_from_bytes_with_genesis`. A decode fault tied to a
record names the exact index. A tampered image is refused before any
claim is re-derived.

## Composition

This crate composes published organs by version. It does not reimplement
the hash chain, the refusal vocabulary, or the device-agreement judge.

| crate | version | contribution |
|---|---|---|
| receipt-ledger | 0.2.0 | chain, receipts, payload digest, first-bad index, `OK-UNANCHORED`, `from_bytes` |
| honest-core | 0.1.2 | `Verdict`, closed refusals, SHA-256 |
| determinism-cert | 0.1.3 | cert envelope, stored-verdict check, device-agreement arm |

MSRV 1.75, inherited from `determinism-cert` 0.1.3. Zero third-party
dependencies. `#![forbid(unsafe_code)]`.

## What this does not do

- It is unsigned. Authorship is out of scope. The signature arm stays
  open until determinism-cert 0.2.
- It does not re-fold a registered class other than `first-life-bandit/1`.
- External truth stays open. Completeness is relative to the committed
  manifest.
- A retrospective manifest cannot license a prospective coverage `PASS`.
- `Ledger::from_bytes` does not recover a non-default genesis. The caller
  supplies those genesis bytes.

## Licence

MIT OR Apache-2.0.
