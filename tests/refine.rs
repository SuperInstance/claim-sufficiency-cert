//! 0.2.0 plants from PRE-REGISTRATION-0.2.0.md.
//!
//! The 0.1.0 battery stays in tests/battery.rs and is not edited here.

use claim_sufficiency_cert::golden;
use claim_sufficiency_cert::{
    issue, issue_from_bytes, issue_with_registry, ledger_from_bytes,
    ledger_from_bytes_with_genesis, pinned_fixture, pinned_ledger_from_image, seal, verify,
    verify_from_bytes_with_genesis, ClaimClassRegistry, ClaimVerdict, RegistryError,
};
use determinism_cert::json::Json;
use receipt_ledger::{digest_hex, payload_sha256};

const PREREG_0_1_0: &str = "d3a9d657050bf5266a46dfd9749f1e392b0bfcc69925f018143a1c80daf13fbd";
const PREREG_0_2_0: &str = "c22d98f6c8249b280c9dc9d66b14ab04a7fdad2b73472668080f522c64a880a2";

fn get_mut<'a>(document: &'a mut Json, key: &str) -> &'a mut Json {
    match document {
        Json::Obj(fields) => fields
            .iter_mut()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
            .unwrap_or_else(|| panic!("no field {key}")),
        _ => panic!("not an object"),
    }
}

fn issued() -> (claim_sufficiency_cert::Fixture, Json) {
    let fixture = pinned_fixture();
    let cert = issue(
        &fixture.manifest,
        &fixture.ledger,
        &fixture.bodies,
        &fixture.claimed,
        Some(&fixture.devices),
    )
    .expect("the pinned fixture issues");
    (fixture, cert)
}

fn coverage_pair(summary: &str) -> &str {
    let line = summary
        .lines()
        .find(|line| line.starts_with("coverage_present/coverage_committed "))
        .unwrap_or_else(|| panic!("coverage line missing: {summary}"));
    let pair = line
        .split_whitespace()
        .nth(1)
        .unwrap_or_else(|| panic!("coverage pair missing: {line}"));
    let pair = pair.trim_end_matches(';');
    assert!(
        pair.contains('/'),
        "coverage rate printed without a denominator: {line}"
    );
    pair
}

#[test]
fn preregistration_hashes_are_unchanged() {
    let old = std::fs::read("PRE-REGISTRATION.md").expect("PRE-REGISTRATION.md");
    assert_eq!(golden::hex(&payload_sha256(&old)), PREREG_0_1_0);
    let new = std::fs::read("PRE-REGISTRATION-0.2.0.md").expect("PRE-REGISTRATION-0.2.0.md");
    assert_eq!(
        golden::hex(&payload_sha256(&new)),
        PREREG_0_2_0,
        "kill 5: the 0.2.0 kill text was edited after freeze"
    );
    let recorded = std::fs::read_to_string("PRE-REGISTRATION-0.2.0.sha256").expect("sha256 file");
    assert!(recorded.starts_with(PREREG_0_2_0));
}

#[test]
fn d1_pinned_image_decodes_and_reverifies_the_baseline() {
    let ledger = pinned_ledger_from_image().expect("D1: pinned image decodes");
    assert_eq!(ledger.to_bytes(), golden::CHAIN_BYTES);
    assert_eq!(ledger.len(), golden::RECEIPTS);
    assert_eq!(digest_hex(&ledger.root()), golden::CHAIN_ROOT_HEX);

    let fixture = pinned_fixture();
    let cert = issue_from_bytes_with_genesis_helper(&fixture, golden::CHAIN_BYTES);
    let report = verify_from_bytes_with_genesis(
        &cert,
        &fixture.manifest,
        golden::GENESIS,
        golden::CHAIN_BYTES,
        &fixture.bodies,
        Some(&fixture.devices),
    );
    assert_eq!(report.pass_count(), 6);
    assert_eq!(report.claim_count(), 6);
    assert_eq!(report.coverage_present, 20);
    assert_eq!(report.coverage_committed, 20);
    assert_eq!(report.coverage_status, ClaimVerdict::Pass);
    assert_eq!(coverage_pair(&report.summary()), "20/20");
    assert!(report.summary().contains("6/6"));
    assert!(report.summary().contains("1240/1280"));
}

fn issue_from_bytes_with_genesis_helper(
    fixture: &claim_sufficiency_cert::Fixture,
    image: &[u8],
) -> Json {
    claim_sufficiency_cert::issue_from_bytes_with_genesis(
        &fixture.manifest,
        golden::GENESIS,
        image,
        &fixture.bodies,
        &fixture.claimed,
        Some(&fixture.devices),
    )
    .expect("D1: pinned image issues")
}

#[test]
fn d2_default_genesis_refuses_the_pinned_image() {
    let decoded = ledger_from_bytes(golden::CHAIN_BYTES);
    assert!(
        decoded.is_err(),
        "D2: Ledger::from_bytes must refuse the first-life image"
    );
    if let Ok(ledger) = decoded {
        assert_ne!(digest_hex(&ledger.root()), golden::CHAIN_ROOT_HEX);
    }
    let fixture = pinned_fixture();
    let err = issue_from_bytes(
        &fixture.manifest,
        golden::CHAIN_BYTES,
        &fixture.bodies,
        &fixture.claimed,
        Some(&fixture.devices),
    )
    .expect_err("D2: issue_from_bytes uses the default genesis");
    assert!(!err.is_empty());
}

#[test]
fn d3_tampered_record_3_is_refused_at_that_index() {
    let mut image = golden::CHAIN_BYTES.to_vec();
    assert_eq!(image.len(), 2445);
    image[493] ^= 0xff;
    let err = ledger_from_bytes_with_genesis(golden::GENESIS, &image)
        .expect_err("D3: tampered image must be refused");
    assert_eq!(err.record_index(), Some(3), "D3: fault must name index 3");
    let text = err.to_string();
    assert!(
        text.contains("record 3"),
        "D3: fault text must name record 3, got {text}"
    );
}

#[test]
fn d4_verify_refuses_the_tampered_image_and_names_record_3() {
    let (fixture, cert) = issued();
    let mut image = golden::CHAIN_BYTES.to_vec();
    image[493] ^= 0xff;
    let report = verify_from_bytes_with_genesis(
        &cert,
        &fixture.manifest,
        golden::GENESIS,
        &image,
        &fixture.bodies,
        Some(&fixture.devices),
    );
    assert_eq!(report.pass_count(), 0, "D4: no claim may PASS");
    assert!(
        report.detail.contains("record 3"),
        "D4: detail must name record 3, got {}",
        report.detail
    );
    assert_ne!(report.chain_status, "ANCHORED");
}

#[test]
fn u1_unknown_certificate_class_is_refused() {
    let (fixture, mut cert) = issued();
    *get_mut(&mut cert, "claim_class") = Json::Str("unknown-class/1".into());
    let cert = seal(&cert);
    let report = verify(
        &cert,
        &fixture.manifest,
        &fixture.ledger,
        &fixture.bodies,
        Some(&fixture.devices),
    );
    assert_eq!(report.pass_count(), 0, "U1: unknown class must not PASS");
    assert!(
        report.detail.contains("unknown-class/1"),
        "U1: detail must name the class, got {}",
        report.detail
    );
    assert!(report.qualification.is_none());
}

#[test]
fn u2_unknown_manifest_class_is_refused_at_issue() {
    let mut fixture = pinned_fixture();
    fixture.manifest.claim_class = "unknown-class/1".into();
    let err = issue(
        &fixture.manifest,
        &fixture.ledger,
        &fixture.bodies,
        &fixture.claimed,
        Some(&fixture.devices),
    )
    .expect_err("U2: unknown class must not issue");
    assert!(
        err.contains("unknown-class/1"),
        "U2: error must name the class, got {err}"
    );
}

#[test]
fn u3_registering_another_class_does_not_accept_an_unknown_class() {
    let (fixture, mut cert) = issued();
    let mut registry = ClaimClassRegistry::builtin();
    registry
        .register("caller-class/1")
        .expect("caller class registers");
    *get_mut(&mut cert, "claim_class") = Json::Str("unknown-class/1".into());
    let cert = seal(&cert);
    let report = claim_sufficiency_cert::verify_with_registry(
        &registry,
        &cert,
        &fixture.manifest,
        &fixture.ledger,
        &fixture.bodies,
        Some(&fixture.devices),
    );
    assert_eq!(report.pass_count(), 0, "U3: unknown class must not PASS");
    assert!(report.detail.contains("unknown-class/1"));
}

#[test]
fn u4_registered_class_is_not_silently_refolded() {
    let mut fixture = pinned_fixture();
    let mut registry = ClaimClassRegistry::builtin();
    registry
        .register("caller-class/1")
        .expect("caller class registers");
    fixture.manifest.claim_class = "caller-class/1".into();
    let err = issue_with_registry(
        &registry,
        &fixture.manifest,
        &fixture.ledger,
        &fixture.bodies,
        &fixture.claimed,
        Some(&fixture.devices),
    )
    .expect_err("U4: a class this crate does not re-fold must not issue");
    assert!(err.contains("caller-class/1"), "{err}");
    assert!(err.contains("not re-folded"), "{err}");
}

#[test]
fn u5_empty_and_duplicate_registration_are_refused() {
    let mut registry = ClaimClassRegistry::builtin();
    assert_eq!(registry.register(""), Err(RegistryError::Empty));
    assert_eq!(
        registry.register("first-life-bandit/1"),
        Err(RegistryError::Duplicate)
    );
    registry
        .register("caller-class/1")
        .expect("first registration of caller-class/1");
    assert_eq!(
        registry.register("caller-class/1"),
        Err(RegistryError::Duplicate)
    );
    assert_eq!(registry.len(), 2);
}

#[test]
fn c1_coverage_rates_print_their_denominators() {
    let (fixture, cert) = issued();
    let report = verify(
        &cert,
        &fixture.manifest,
        &fixture.ledger,
        &fixture.bodies,
        Some(&fixture.devices),
    );
    assert_eq!(coverage_pair(&report.summary()), "20/20");

    let decoded = verify_from_bytes_with_genesis(
        &cert,
        &fixture.manifest,
        golden::GENESIS,
        golden::CHAIN_BYTES,
        &fixture.bodies,
        Some(&fixture.devices),
    );
    assert_eq!(coverage_pair(&decoded.summary()), "20/20");
}
