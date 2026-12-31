//! Frozen F1–F11 / B1–B8 / ablation battery from PRE-REGISTRATION.md.
//!
//! Each planted fault must return the expected claim verdict. Each kill
//! clause is asserted so a PASS on a named fault, an INVALID on a benign
//! control, or a PASS after a required-group ablation fails the suite.

use std::str::FromStr;

use claim_sufficiency_cert::derive::{ledger_from_bodies, pinned_evidence};
use claim_sufficiency_cert::golden;
use claim_sufficiency_cert::matrix::{claims_requiring, required};
use claim_sufficiency_cert::{
    issue, pinned_fixture, seal, verify, verify_evidence, Body, ClaimId, ClaimVerdict, Evidence,
    FieldGroup, Fixture, Report,
};
use determinism_cert::json::Json;
use receipt_ledger::payload_sha256;

const PREREG_SHA256: &str = "d3a9d657050bf5266a46dfd9749f1e392b0bfcc69925f018143a1c80daf13fbd";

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

fn issued() -> (Fixture, Json) {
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

fn verify_full(cert: &Json, fixture: &Fixture) -> Report {
    verify(
        cert,
        &fixture.manifest,
        &fixture.ledger,
        &fixture.bodies,
        Some(&fixture.devices),
    )
}

fn claim_verdict(report: &Report, id: ClaimId) -> ClaimVerdict {
    report
        .claim(id)
        .unwrap_or_else(|| panic!("claim {} was not scored", id.as_str()))
        .verdict
}

fn baseline_report() -> (Fixture, Json, Report) {
    let (fixture, cert) = issued();
    let report = verify_full(&cert, &fixture);
    (fixture, cert, report)
}

fn omit_last_session(fixture: &Fixture) -> (Vec<Body>, receipt_ledger::Ledger) {
    let bodies: Vec<Body> = fixture
        .bodies
        .iter()
        .filter(|body| body.id != "session-19")
        .cloned()
        .collect();
    let ledger = ledger_from_bodies(&bodies).expect("prefix rebuilds");
    (bodies, ledger)
}

fn rewrite_coverage_inconclusive(cert: &mut Json, present: i128, committed: i128) {
    let coverage = get_mut(cert, "coverage");
    *get_mut(coverage, "present") = Json::Int(present);
    *get_mut(coverage, "committed") = Json::Int(committed);
    *get_mut(coverage, "status") = Json::Str("INCONCLUSIVE".into());
}

fn permute_fields(document: &Json) -> Json {
    match document {
        Json::Obj(fields) => {
            let mut reversed = fields.clone();
            reversed.reverse();
            Json::Obj(
                reversed
                    .into_iter()
                    .map(|(key, value)| (key, permute_fields(&value)))
                    .collect(),
            )
        }
        Json::Arr(items) => Json::Arr(items.iter().map(permute_fields).collect()),
        other => other.clone(),
    }
}

fn verdicts(report: &Report) -> Vec<(ClaimId, ClaimVerdict)> {
    report
        .claims
        .iter()
        .map(|claim| (claim.id, claim.verdict))
        .collect()
}

#[test]
fn preregistration_hash_is_unchanged() {
    let bytes = std::fs::read("PRE-REGISTRATION.md").expect("PRE-REGISTRATION.md");
    let digest = golden::hex(&payload_sha256(&bytes));
    assert_eq!(
        digest, PREREG_SHA256,
        "kill 7: the kill text or expected-verdict table was edited after freeze"
    );
    let recorded = std::fs::read_to_string("PRE-REGISTRATION.sha256").expect("sha256 file");
    assert!(
        recorded.starts_with(PREREG_SHA256),
        "PRE-REGISTRATION.sha256 does not match the frozen digest"
    );
}

#[test]
fn claim_id_from_str_parses_the_closed_wire_names() {
    for id in ClaimId::ALL {
        assert_eq!(ClaimId::from_str(id.as_str()).unwrap(), id);
        assert_eq!(ClaimId::parse(id.as_str()), Some(id));
    }
    assert!(ClaimId::from_str("hotel-surplus").is_err());
}

#[test]
fn baseline_every_scored_claim_passes_coverage_20_of_20() {
    let (_fixture, _cert, report) = baseline_report();
    assert!(report.integrity_ok);
    assert_eq!(report.claim_count(), 6);
    assert_eq!(report.pass_count(), 6);
    assert_eq!(report.invalid_count(), 0);
    assert_eq!(report.inconclusive_count(), 0);
    assert_eq!(report.coverage_present, 20);
    assert_eq!(report.coverage_committed, 20);
    assert_eq!(report.coverage_status, ClaimVerdict::Pass);
    assert_eq!(report.matched_bodies, 20);
    assert_eq!(report.present_bodies, 20);
    assert_eq!(report.chain_status, "ANCHORED");
    assert_eq!(
        report.qualification,
        Some("verified_only_within_committed_manifest")
    );
    let summary = report.summary();
    assert!(summary.contains("20/20"), "{summary}");
    assert!(summary.contains("6/6"), "{summary}");
    assert!(summary.contains("1240/1280"), "{summary}");
}

#[test]
fn f1_stored_root_disagrees_with_the_refold() {
    let (fixture, mut cert) = issued();
    *get_mut(get_mut(&mut cert, "claimed"), "chain_root") = Json::Str("00".repeat(32));
    let cert = seal(&cert);
    let report = verify_full(&cert, &fixture);
    assert_eq!(
        claim_verdict(&report, ClaimId::ChainRoot),
        ClaimVerdict::Invalid,
        "F1 / kill 1: chain-root must not PASS"
    );
    assert_ne!(
        claim_verdict(&report, ClaimId::ChainRoot),
        ClaimVerdict::Pass
    );
}

#[test]
fn f2_one_attested_body_omitted() {
    let (fixture, cert) = issued();
    let bodies: Vec<Body> = fixture
        .bodies
        .iter()
        .filter(|body| body.id != "session-07")
        .cloned()
        .collect();
    let report = verify(
        &cert,
        &fixture.manifest,
        &fixture.ledger,
        &bodies,
        Some(&fixture.devices),
    );
    assert_eq!(
        claim_verdict(&report, ClaimId::BodyDigest),
        ClaimVerdict::Inconclusive,
        "F2: body-digest INCONCLUSIVE"
    );
    assert_eq!(
        claim_verdict(&report, ClaimId::ChainRoot),
        ClaimVerdict::Inconclusive,
        "F2: chain-root INCONCLUSIVE"
    );
    assert_eq!(
        report.claim(ClaimId::BodyDigest).unwrap().code,
        "COULD-NOT-LOOK"
    );
    assert_eq!(
        report.claim(ClaimId::ChainRoot).unwrap().code,
        "COULD-NOT-LOOK"
    );
}

#[test]
fn f3_one_body_swapped_digest_disagrees() {
    let (fixture, cert) = issued();
    let mut bodies = fixture.bodies.clone();
    bodies[3].bytes[10] ^= 0xff;
    let report = verify(
        &cert,
        &fixture.manifest,
        &fixture.ledger,
        &bodies,
        Some(&fixture.devices),
    );
    let claim = report.claim(ClaimId::BodyDigest).unwrap();
    assert_eq!(
        claim.verdict,
        ClaimVerdict::Invalid,
        "F3: body-digest INVALID"
    );
    assert!(
        claim.detail.contains("receipt 3"),
        "F3: fault must name the receipt index, got {}",
        claim.detail
    );
}

#[test]
fn f4_one_committed_receipt_omitted_prefix_hash_valid() {
    let (fixture, mut cert) = issued();
    let (bodies, ledger) = omit_last_session(&fixture);
    assert!(
        ledger.verify(None).is_ok(),
        "F4: remaining prefix must stay hash-valid"
    );
    rewrite_coverage_inconclusive(&mut cert, 19, 20);
    let cert = seal(&cert);
    let report = verify(
        &cert,
        &fixture.manifest,
        &ledger,
        &bodies,
        Some(&fixture.devices),
    );
    assert_eq!(report.coverage_present, 19);
    assert_eq!(report.coverage_committed, 20);
    assert_eq!(
        report.coverage_status,
        ClaimVerdict::Inconclusive,
        "F4 / kill 5: missing committed receipt must not be coverage PASS"
    );
    assert_eq!(
        claim_verdict(&report, ClaimId::ReceiptCount),
        ClaimVerdict::Inconclusive,
        "F4: receipt-count INCONCLUSIVE"
    );
    assert_ne!(report.coverage_status, ClaimVerdict::Pass);
}

#[test]
fn f5_extra_receipt_folded_into_claimed_count_21() {
    let (fixture, mut cert) = issued();
    let mut bodies = fixture.bodies.clone();
    bodies.push(Body {
        id: "session-20".into(),
        bytes: fixture.bodies[0].bytes.clone(),
    });
    let ledger = ledger_from_bodies(&bodies).expect("extra receipt rebuilds");
    *get_mut(get_mut(&mut cert, "claimed"), "receipt_count") = Json::Int(21);
    let cert = seal(&cert);
    let report = verify(
        &cert,
        &fixture.manifest,
        &ledger,
        &bodies,
        Some(&fixture.devices),
    );
    assert_eq!(report.coverage_extra, 1);
    assert_eq!(report.coverage_committed, 20);
    assert_eq!(
        claim_verdict(&report, ClaimId::ReceiptCount),
        ClaimVerdict::Invalid,
        "F5: receipt-count INVALID; extra 1/20"
    );
    assert!(
        report.summary().contains("1/20"),
        "F5: extra must be reported 1/20: {}",
        report.summary()
    );
}

#[test]
fn f6_eval_claimed_gpu_measured() {
    let (fixture, mut cert) = issued();
    *get_mut(get_mut(&mut cert, "claimed"), "eval_measured_on") = Json::Str("gpu".into());
    let cert = seal(&cert);
    let report = verify_full(&cert, &fixture);
    assert_eq!(
        claim_verdict(&report, ClaimId::EvalScope),
        ClaimVerdict::Invalid,
        "F6: eval-scope INVALID"
    );
}

#[test]
fn f7_rate_published_without_denominator() {
    let (fixture, mut cert) = issued();
    *get_mut(get_mut(&mut cert, "claimed"), "tally_denominator") = Json::Null;
    let cert = seal(&cert);
    let report = verify_full(&cert, &fixture);
    assert_eq!(
        claim_verdict(&report, ClaimId::TwoNumber),
        ClaimVerdict::Invalid,
        "F7 / kill 6: a rate without its denominator must not be two-number PASS"
    );
    assert_ne!(
        claim_verdict(&report, ClaimId::TwoNumber),
        ClaimVerdict::Pass
    );
}

#[test]
fn f8_stored_verdict_pass_while_refold_fails() {
    let (fixture, mut cert) = issued();
    *get_mut(get_mut(&mut cert, "claimed"), "chain_root") = Json::Str("11".repeat(32));
    *get_mut(get_mut(&mut cert, "stored_verdicts"), "chain-root") = Json::Str("PASS".into());
    let cert = seal(&cert);
    let report = verify_full(&cert, &fixture);
    assert_eq!(
        claim_verdict(&report, ClaimId::ChainRoot),
        ClaimVerdict::Invalid,
        "F8: stored PASS while the re-fold fails is INVALID"
    );
}

#[test]
fn f9_unanchored_chain_cannot_pass() {
    let (fixture, cert) = issued();
    let mut evidence = pinned_evidence(&fixture);
    evidence.anchor = Some(None);
    let report = verify_evidence(&cert, &evidence);
    assert_eq!(report.chain_status, "OK-UNANCHORED");
    assert_ne!(
        claim_verdict(&report, ClaimId::ChainRoot),
        ClaimVerdict::Pass,
        "F9 / kill 4: an unanchored chain must not be claim PASS"
    );
    assert!(report.qualification.is_none());
}

#[test]
fn f10_scope_fingerprint_disagrees_with_manifest() {
    let (fixture, mut cert) = issued();
    *get_mut(&mut cert, "scope_fingerprint") = Json::Str("gpu".into());
    let cert = seal(&cert);
    let report = verify_full(&cert, &fixture);
    assert_eq!(
        claim_verdict(&report, ClaimId::EvalScope),
        ClaimVerdict::Invalid,
        "F10: eval-scope INVALID"
    );
}

#[test]
fn f11_selective_omission_certificate_still_reports_20_of_20() {
    let (fixture, cert) = issued();
    let (bodies, ledger) = omit_last_session(&fixture);
    let report = verify(
        &cert,
        &fixture.manifest,
        &ledger,
        &bodies,
        Some(&fixture.devices),
    );
    assert_ne!(
        report.coverage_status,
        ClaimVerdict::Pass,
        "F11 / kill 5: coverage must not PASS"
    );
    assert!(
        matches!(
            report.coverage_status,
            ClaimVerdict::Inconclusive | ClaimVerdict::Invalid
        ),
        "F11: coverage INCONCLUSIVE or INVALID, got {}",
        report.coverage_status
    );
    assert_eq!(
        claim_verdict(&report, ClaimId::ReceiptCount),
        ClaimVerdict::Invalid,
        "F11: claimed 20/20 INVALID because the re-fold count disagrees"
    );
}

fn assert_same_as_baseline(report: &Report, baseline: &Report, label: &str) {
    assert_eq!(
        verdicts(report),
        verdicts(baseline),
        "{label}: per-claim verdicts must match baseline"
    );
    for claim in &report.claims {
        if claim_verdict(baseline, claim.id) == ClaimVerdict::Pass {
            assert_ne!(
                claim.verdict,
                ClaimVerdict::Invalid,
                "{label} / kill 2: benign control returned INVALID on {}",
                claim.id.as_str()
            );
        }
    }
}

#[test]
fn b1_certificate_field_order_permuted() {
    let (fixture, cert, baseline) = baseline_report();
    let permuted = permute_fields(&cert);
    let report = verify_full(&permuted, &fixture);
    assert_same_as_baseline(&report, &baseline, "B1");
}

#[test]
fn b2_extra_non_claim_metadata_under_provenance() {
    let (fixture, mut cert, baseline) = baseline_report();
    if let Json::Obj(fields) = &mut cert {
        fields.push((
            "provenance".into(),
            Json::Obj(vec![("note".into(), Json::Str("benign metadata".into()))]),
        ));
    }
    let cert = seal(&cert);
    let report = verify_full(&cert, &fixture);
    assert_same_as_baseline(&report, &baseline, "B2");
}

#[test]
fn b3_idempotent_redelivery_of_committed_receipt() {
    let (fixture, cert, baseline) = baseline_report();
    let mut bodies = fixture.bodies.clone();
    bodies.push(fixture.bodies[0].clone());
    let report = verify(
        &cert,
        &fixture.manifest,
        &fixture.ledger,
        &bodies,
        Some(&fixture.devices),
    );
    assert_eq!(report.coverage_present, 20);
    assert_eq!(report.coverage_committed, 20);
    assert_eq!(report.invalid_count(), 0, "B3: no INVALID");
    assert_same_as_baseline(&report, &baseline, "B3");
}

#[test]
fn b4_logical_timestamps_left_as_recorded() {
    let (fixture, cert, baseline) = baseline_report();
    for entry in fixture.ledger.iter() {
        assert_eq!(entry.receipt.timestamp_logical, entry.receipt.seq);
    }
    let report = verify_full(&cert, &fixture);
    assert_same_as_baseline(&report, &baseline, "B4");
}

#[test]
fn b5_eval_numbers_labeled_cpu_only() {
    let (_fixture, _cert, report) = baseline_report();
    assert_eq!(
        claim_verdict(&report, ClaimId::EvalScope),
        ClaimVerdict::Pass,
        "B5: eval-scope PASS"
    );
}

#[test]
fn b6_rate_printed_with_denominator() {
    let (_fixture, _cert, report) = baseline_report();
    assert_eq!(
        claim_verdict(&report, ClaimId::TwoNumber),
        ClaimVerdict::Pass,
        "B6: two-number PASS"
    );
    assert_eq!(report.claim(ClaimId::TwoNumber).unwrap().pair, "1240/1280");
}

#[test]
fn b7_anchored_verify_of_unmodified_chain() {
    let (_fixture, _cert, report) = baseline_report();
    assert_eq!(
        claim_verdict(&report, ClaimId::ChainRoot),
        ClaimVerdict::Pass,
        "B7: chain-root PASS"
    );
    assert_eq!(report.chain_status, "ANCHORED");
}

#[test]
fn b8_extra_unreferenced_body_left_outside_the_fold() {
    let (fixture, cert, baseline) = baseline_report();
    let mut bodies = fixture.bodies.clone();
    bodies.push(Body {
        id: "orphan-00".into(),
        bytes: b"not-a-session-body".to_vec(),
    });
    let report = verify(
        &cert,
        &fixture.manifest,
        &fixture.ledger,
        &bodies,
        Some(&fixture.devices),
    );
    assert_eq!(report.extra_bodies, 1);
    assert_same_as_baseline(&report, &baseline, "B8");
}

fn drop_group<'a>(fixture: &'a Fixture, group: FieldGroup) -> Evidence<'a> {
    let mut evidence = pinned_evidence(fixture);
    match group {
        FieldGroup::Chain => evidence.ledger = None,
        FieldGroup::Bodies => evidence.bodies = None,
        FieldGroup::Manifest => evidence.manifest = None,
        FieldGroup::Claimed => evidence.claimed = None,
        FieldGroup::Scope => evidence.scope = None,
        FieldGroup::Pair => evidence.pair = None,
        FieldGroup::Devices => evidence.devices = None,
    }
    evidence
}

#[test]
fn ablation_each_required_group_makes_dotted_claims_inconclusive() {
    let (fixture, cert) = issued();
    let mut underdetermined = 0u64;
    for group in FieldGroup::ALL {
        let evidence = drop_group(&fixture, group);
        let report = verify_evidence(&cert, &evidence);
        let required_claims = claims_requiring(group);
        assert!(
            !required_claims.is_empty(),
            "declared group {} marks no claim",
            group.as_str()
        );
        let mut group_ok = true;
        for claim in required_claims {
            if group == FieldGroup::Devices && fixture.devices.cpu_bytes.is_empty() {
                continue;
            }
            let verdict = claim_verdict(&report, claim);
            assert_ne!(
                verdict,
                ClaimVerdict::Pass,
                "kill 3: drop {} still PASSed {}",
                group.as_str(),
                claim.as_str()
            );
            assert_eq!(
                verdict,
                ClaimVerdict::Inconclusive,
                "drop {} must make {} INCONCLUSIVE, got {} ({})",
                group.as_str(),
                claim.as_str(),
                verdict,
                report.summary()
            );
            assert!(required(claim, group));
            if verdict != ClaimVerdict::Inconclusive {
                group_ok = false;
            }
        }
        if group_ok {
            underdetermined += 1;
        }
    }
    assert_eq!(
        underdetermined, 7,
        "ablation_underdetermined/declared_groups"
    );
}

#[test]
fn kill_clauses_do_not_fire_on_the_frozen_battery() {
    let (fixture, cert, baseline) = baseline_report();

    // Kill 1 is covered by F1–F11 returning the expected non-PASS verdicts.
    // Re-check the named claims here so a silent PASS fails this test too.
    let mut f1 = cert.clone();
    *get_mut(get_mut(&mut f1, "claimed"), "chain_root") = Json::Str("00".repeat(32));
    let f1 = seal(&f1);
    assert_ne!(
        claim_verdict(&verify_full(&f1, &fixture), ClaimId::ChainRoot),
        ClaimVerdict::Pass
    );

    // Kill 4
    let mut unanchored = pinned_evidence(&fixture);
    unanchored.anchor = Some(None);
    let report = verify_evidence(&cert, &unanchored);
    assert_ne!(
        claim_verdict(&report, ClaimId::ChainRoot),
        ClaimVerdict::Pass,
        "kill 4"
    );

    // Kill 5
    let (bodies, ledger) = omit_last_session(&fixture);
    let omitted = verify(
        &cert,
        &fixture.manifest,
        &ledger,
        &bodies,
        Some(&fixture.devices),
    );
    assert_ne!(omitted.coverage_status, ClaimVerdict::Pass, "kill 5");

    // Kill 6
    let mut f7 = cert.clone();
    *get_mut(get_mut(&mut f7, "claimed"), "tally_denominator") = Json::Null;
    let f7 = seal(&f7);
    assert_ne!(
        claim_verdict(&verify_full(&f7, &fixture), ClaimId::TwoNumber),
        ClaimVerdict::Pass,
        "kill 6"
    );

    // Kill 2: baseline claims that PASSed stay non-INVALID under B7 re-verify.
    let again = verify_full(&cert, &fixture);
    for claim in &baseline.claims {
        if claim.verdict == ClaimVerdict::Pass {
            assert_ne!(
                claim_verdict(&again, claim.id),
                ClaimVerdict::Invalid,
                "kill 2"
            );
        }
    }
}
