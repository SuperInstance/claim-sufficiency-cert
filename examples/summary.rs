//! Issue the pinned fixture, re-derive every claim, and print the two-number summary.

use claim_sufficiency_cert::{issue, pinned_fixture, verify};

fn main() {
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
    print!("{}", report.summary());
}
