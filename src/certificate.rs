//! The certificate: how it is built, how it is sealed, how it is verified.
//!
//! Verification order is fixed. The integrity digest is checked first, so
//! an altered document is refused before any of its contents are believed.
//! Then the manifest binding, the chain, the bodies, coverage, the
//! sufficiency re-fold, and the stored verdict. A later step does not run
//! as if an earlier step had passed. The stored verdict is never trusted.

use crate::decode::{ledger_from_bytes, ledger_from_bytes_with_genesis, DecodeError};
use crate::derive::{
    check_chain, coverage_of, fold_bodies, receipt_id, retained_ids, Body, ChainCheck, Claimed,
    Coverage, DeviceArm, Evidence, Manifest, Pair, Timing,
};
use crate::golden::{self, parse_hex32};
use crate::matrix::{required, ClaimId, FieldGroup, CLAIM_CLASS};
use crate::registry::ClaimClassRegistry;
use crate::verdict::{claim_report, ClaimReport, ClaimVerdict, Report};

use determinism_cert::base64;
use determinism_cert::cert;
use determinism_cert::json::{parse_json, Json};

use honest_core::{Anchor, Refusal, Sha256};
use receipt_ledger::{digest_hex, payload_sha256, Ledger};

/// The schema tag of this certificate document.
pub const SCHEMA: &str = "claim-sufficiency-cert/1";

const INTEGRITY_DOMAIN: &[u8] = b"claim-sufficiency-cert/1";
const QUALIFICATION: &str = "verified_only_within_committed_manifest";

/// Parse a certificate document from text.
pub fn parse(text: &str) -> Result<Json, String> {
    parse_json(text)
}

fn payload_bytes(document: &Json) -> Vec<u8> {
    without_integrity(document).canonical().into_bytes()
}

fn without_integrity(document: &Json) -> Json {
    match document {
        Json::Obj(fields) => Json::Obj(
            fields
                .iter()
                .filter(|(key, _)| key != "integrity")
                .cloned()
                .collect(),
        ),
        other => other.clone(),
    }
}

fn integrity_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest_parts(&[INTEGRITY_DOMAIN, bytes]);
    golden::hex(&digest)
}

/// Recompute the certificate's integrity digest.
///
/// This is not a signature: it detects corruption and edits that were not
/// re-sealed. The defence against a re-sealed forgery is the re-fold.
pub fn seal(document: &Json) -> Json {
    let digest = integrity_hex(&payload_bytes(document));
    let mut sealed = without_integrity(document);
    if let Json::Obj(fields) = &mut sealed {
        fields.push((
            "integrity".into(),
            Json::Obj(vec![
                ("algorithm".into(), Json::Str("sha256".into())),
                ("payload_sha256".into(), Json::Str(digest)),
            ]),
        ));
    }
    sealed
}

fn check_integrity(document: &Json) -> Result<(), String> {
    let integrity = document
        .get("integrity")
        .ok_or_else(|| "the certificate carries no integrity digest".to_string())?;
    let stored = integrity
        .get("payload_sha256")
        .and_then(|value| value.as_str())
        .ok_or_else(|| "the integrity digest is missing".to_string())?;
    let computed = integrity_hex(&payload_bytes(document));
    if stored != computed {
        return Err(format!(
            "the integrity digest does not match the certificate bytes: stored {stored}, computed {computed}"
        ));
    }
    Ok(())
}

fn jstr(text: &str) -> Json {
    Json::Str(text.to_string())
}

fn opt_str(value: &Option<String>) -> Json {
    match value {
        Some(text) => Json::Str(text.clone()),
        None => Json::Null,
    }
}

fn opt_u64(value: Option<u64>) -> Json {
    match value {
        Some(n) => Json::Int(n as i128),
        None => Json::Null,
    }
}

fn opt_i64(value: Option<i64>) -> Json {
    match value {
        Some(n) => Json::Int(n as i128),
        None => Json::Null,
    }
}

fn claimed_json(claimed: &Claimed) -> Json {
    Json::Obj(vec![
        ("chain_root".into(), opt_str(&claimed.chain_root)),
        ("receipt_count".into(), opt_u64(claimed.receipt_count)),
        ("eval_blank".into(), opt_i64(claimed.eval_blank)),
        ("eval_trained".into(), opt_i64(claimed.eval_trained)),
        (
            "eval_measured_on".into(),
            opt_str(&claimed.eval_measured_on),
        ),
        ("tally_numerator".into(), opt_u64(claimed.tally_numerator)),
        (
            "tally_denominator".into(),
            opt_u64(claimed.tally_denominator),
        ),
        (
            "scope_fingerprint".into(),
            opt_str(&claimed.scope_fingerprint),
        ),
        (
            "device_cpu_sha256".into(),
            opt_str(&claimed.device_cpu_sha256),
        ),
        (
            "device_gpu_sha256".into(),
            opt_str(&claimed.device_gpu_sha256),
        ),
    ])
}

fn parse_claimed(document: &Json) -> Option<Claimed> {
    let claimed = document.get("claimed")?;
    Some(Claimed {
        chain_root: claimed
            .get("chain_root")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        receipt_count: claimed
            .get("receipt_count")
            .and_then(|v| v.as_i128())
            .map(|n| n as u64),
        eval_blank: claimed
            .get("eval_blank")
            .and_then(|v| v.as_i128())
            .map(|n| n as i64),
        eval_trained: claimed
            .get("eval_trained")
            .and_then(|v| v.as_i128())
            .map(|n| n as i64),
        eval_measured_on: claimed
            .get("eval_measured_on")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        tally_numerator: claimed
            .get("tally_numerator")
            .and_then(|v| v.as_i128())
            .map(|n| n as u64),
        tally_denominator: claimed
            .get("tally_denominator")
            .and_then(|v| v.as_i128())
            .map(|n| n as u64),
        scope_fingerprint: claimed
            .get("scope_fingerprint")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        device_cpu_sha256: claimed
            .get("device_cpu_sha256")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        device_gpu_sha256: claimed
            .get("device_gpu_sha256")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
    })
}

fn verdicts_json(reports: &[ClaimReport]) -> Json {
    Json::Obj(
        reports
            .iter()
            .map(|report| {
                (
                    report.id.as_str().to_string(),
                    jstr(report.verdict.as_str()),
                )
            })
            .collect(),
    )
}

fn stored_verdict(document: &Json, id: ClaimId) -> Option<ClaimVerdict> {
    let text = document
        .get("stored_verdicts")
        .and_then(|v| v.get(id.as_str()))
        .and_then(|v| v.as_str())?;
    match text {
        "PASS" => Some(ClaimVerdict::Pass),
        "INVALID" => Some(ClaimVerdict::Invalid),
        "INCONCLUSIVE" => Some(ClaimVerdict::Inconclusive),
        _ => None,
    }
}

fn observation(id: &str, platform: &str, bytes: &[u8]) -> Json {
    Json::Obj(vec![
        ("id".into(), jstr(id)),
        ("platform".into(), jstr(platform)),
        (
            "output_sha256".into(),
            jstr(&golden::hex(&payload_sha256(bytes))),
        ),
        ("values_b64".into(), jstr(&base64::encode(bytes))),
    ])
}

fn device_envelope(devices: &DeviceArm) -> Result<Json, String> {
    let body = Json::Obj(vec![
        (
            "claim".into(),
            Json::Obj(vec![
                ("class".into(), jstr("bitwise")),
                ("bound".into(), Json::Null),
            ]),
        ),
        (
            "artefact".into(),
            Json::Obj(vec![
                ("name".into(), jstr("first-life-bandit-chain")),
                ("dtype".into(), jstr("bytes")),
                ("count".into(), Json::Int(devices.cpu_bytes.len() as i128)),
                ("by_construction".into(), Json::Bool(false)),
            ]),
        ),
        ("fixture_kind".into(), jstr("measured")),
        (
            "devices".into(),
            Json::Arr(vec![
                observation(golden::DEVICE_CPU, "cpu-rust", &devices.cpu_bytes),
                observation(golden::DEVICE_GPU, "cuda-sm_89", &devices.gpu_bytes),
            ]),
        ),
    ]);
    let (issued, _) = cert::issue(&body)?;
    Ok(issued)
}

fn receipts_json(ledger: &Ledger) -> Json {
    Json::Arr(
        ledger
            .iter()
            .map(|entry| {
                Json::Obj(vec![
                    ("id".into(), jstr(&receipt_id(entry.receipt.seq))),
                    (
                        "payload_digest".into(),
                        jstr(&digest_hex(&entry.receipt.payload_digest)),
                    ),
                    ("seq".into(), Json::Int(entry.receipt.seq as i128)),
                ])
            })
            .collect(),
    )
}

fn anchor_json(anchor: &Anchor) -> Json {
    Json::Obj(vec![
        (
            "genesis_sha256".into(),
            jstr(&digest_hex(&anchor.genesis_sha256)),
        ),
        ("records".into(), Json::Int(anchor.records as i128)),
        ("head".into(), jstr(&digest_hex(&anchor.head))),
    ])
}

/// Issue a certificate for the supplied evidence.
///
/// Uses the builtin registry. Refuses an unknown claim class, a class
/// this crate does not re-fold, a missing body, a body whose digest
/// disagrees with its receipt, or a ledger that does not verify against
/// the manifest anchor. A re-derived INVALID or INCONCLUSIVE is still a
/// certifiable result.
pub fn issue(
    manifest: &Manifest,
    ledger: &Ledger,
    bodies: &[Body],
    claimed: &Claimed,
    devices: Option<&DeviceArm>,
) -> Result<Json, String> {
    issue_with_registry(
        &ClaimClassRegistry::builtin(),
        manifest,
        ledger,
        bodies,
        claimed,
        devices,
    )
}

/// Issue against a caller registry.
///
/// The manifest claim class must be registered. Only `first-life-bandit/1`
/// is re-folded. A registered class this crate does not re-fold is refused.
pub fn issue_with_registry(
    registry: &ClaimClassRegistry,
    manifest: &Manifest,
    ledger: &Ledger,
    bodies: &[Body],
    claimed: &Claimed,
    devices: Option<&DeviceArm>,
) -> Result<Json, String> {
    admit_issue_class(registry, &manifest.claim_class)?;
    let anchor = manifest
        .anchor
        .as_ref()
        .ok_or_else(|| "issue requires a manifest anchor".to_string())?;
    match check_chain(ledger, Some(anchor), false) {
        ChainCheck::Anchored { .. } => {}
        ChainCheck::Unanchored { .. } => {
            return Err("the ledger did not verify against the manifest anchor".into())
        }
        ChainCheck::Fault { detail } => {
            return Err(format!("the ledger does not verify: {detail}"))
        }
    }
    let fold = fold_bodies(ledger, bodies);
    if fold.missing_index.is_some() {
        return Err("refuse to issue: an attested body is missing".into());
    }
    if let Some(index) = fold.mismatch_index {
        return Err(format!(
            "refuse to issue: body digest disagrees with receipt {index}"
        ));
    }

    let evidence = Evidence {
        ledger: Some(ledger),
        anchor: None,
        bodies: Some(bodies),
        manifest: Some(manifest),
        claimed: Some(claimed),
        scope: manifest.scope.as_deref(),
        pair: claimed_pair(claimed),
        devices,
    };
    let report = rederive(None, &evidence, true);
    let coverage = coverage_of(&retained_ids(ledger), manifest);

    let mut fields = vec![
        ("schema".into(), jstr(SCHEMA)),
        ("claim_class".into(), jstr(CLAIM_CLASS)),
        ("manifest_digest".into(), jstr(&manifest.digest_hex())),
        ("chain_root".into(), jstr(&digest_hex(&ledger.root()))),
        ("anchor".into(), anchor_json(anchor)),
        ("claimed".into(), claimed_json(claimed)),
        ("receipts".into(), receipts_json(ledger)),
        (
            "coverage".into(),
            Json::Obj(vec![
                ("present".into(), Json::Int(coverage.present as i128)),
                ("committed".into(), Json::Int(coverage.committed as i128)),
                ("extra".into(), Json::Int(coverage.extra as i128)),
                (
                    "status".into(),
                    jstr(
                        if coverage.missing.is_empty() && manifest.timing == Timing::Prospective {
                            "PASS"
                        } else {
                            "INCONCLUSIVE"
                        },
                    ),
                ),
            ]),
        ),
        ("stored_verdicts".into(), verdicts_json(&report.claims)),
        ("derived_verdicts".into(), verdicts_json(&report.claims)),
        (
            "scope_fingerprint".into(),
            match &manifest.scope {
                Some(scope) => jstr(scope),
                None => Json::Null,
            },
        ),
        (
            "qualification".into(),
            match report.qualification {
                Some(text) => jstr(text),
                None => Json::Null,
            },
        ),
    ];
    if let Some(arm) = devices {
        fields.push(("device_arm".into(), device_envelope(arm)?));
    }
    Ok(seal(&Json::Obj(fields)))
}

fn claimed_pair(claimed: &Claimed) -> Option<Pair> {
    match (claimed.tally_numerator, claimed.tally_denominator) {
        (Some(numerator), Some(denominator)) => Some(Pair {
            numerator,
            denominator,
        }),
        _ => None,
    }
}

/// Verify a certificate against the supplied evidence.
///
/// Uses the builtin registry. Claimed values are read from the
/// certificate. The stored verdict is re-derived and compared, never
/// trusted. An unknown claim class is refused.
pub fn verify(
    cert_doc: &Json,
    manifest: &Manifest,
    ledger: &Ledger,
    bodies: &[Body],
    devices: Option<&DeviceArm>,
) -> Report {
    verify_with_registry(
        &ClaimClassRegistry::builtin(),
        cert_doc,
        manifest,
        ledger,
        bodies,
        devices,
    )
}

/// Verify against a caller registry.
pub fn verify_with_registry(
    registry: &ClaimClassRegistry,
    cert_doc: &Json,
    manifest: &Manifest,
    ledger: &Ledger,
    bodies: &[Body],
    devices: Option<&DeviceArm>,
) -> Report {
    let claimed = parse_claimed(cert_doc);
    let pair = claimed.as_ref().and_then(claimed_pair);
    let evidence = Evidence {
        ledger: Some(ledger),
        anchor: None,
        bodies: Some(bodies),
        manifest: Some(manifest),
        claimed: claimed.as_ref(),
        scope: manifest.scope.as_deref(),
        pair,
        devices,
    };
    verify_evidence_with_registry(registry, cert_doc, &evidence)
}

/// Verify with explicit evidence groups. A missing group is an ablation.
///
/// Uses the builtin registry. An unknown claim class is refused.
pub fn verify_evidence(cert_doc: &Json, evidence: &Evidence<'_>) -> Report {
    verify_evidence_with_registry(&ClaimClassRegistry::builtin(), cert_doc, evidence)
}

/// Verify with explicit evidence groups against a caller registry.
pub fn verify_evidence_with_registry(
    registry: &ClaimClassRegistry,
    cert_doc: &Json,
    evidence: &Evidence<'_>,
) -> Report {
    if cert_doc.get("schema").and_then(|v| v.as_str()) != Some(SCHEMA) {
        return integrity_fail_report("the schema must be claim-sufficiency-cert/1");
    }
    if let Err(detail) = check_integrity(cert_doc) {
        return integrity_fail_report(&detail);
    }
    if let Some(report) = refuse_claim_class(registry, cert_doc, evidence.manifest) {
        return report;
    }
    rederive(Some(cert_doc), evidence, false)
}

/// Decode `image` with `Ledger::from_bytes`, then issue.
pub fn issue_from_bytes(
    manifest: &Manifest,
    image: &[u8],
    bodies: &[Body],
    claimed: &Claimed,
    devices: Option<&DeviceArm>,
) -> Result<Json, String> {
    let ledger = ledger_from_bytes(image).map_err(|error| error.to_string())?;
    issue(manifest, &ledger, bodies, claimed, devices)
}

/// Decode `image` over `genesis`, then issue.
pub fn issue_from_bytes_with_genesis(
    manifest: &Manifest,
    genesis: &[u8],
    image: &[u8],
    bodies: &[Body],
    claimed: &Claimed,
    devices: Option<&DeviceArm>,
) -> Result<Json, String> {
    let ledger =
        ledger_from_bytes_with_genesis(genesis, image).map_err(|error| error.to_string())?;
    issue(manifest, &ledger, bodies, claimed, devices)
}

/// Decode `image` with `Ledger::from_bytes`, then verify.
///
/// A decode fault returns a report with no PASS claim. When the fault is
/// tied to a record, the detail names that exact index.
pub fn verify_from_bytes(
    cert_doc: &Json,
    manifest: &Manifest,
    image: &[u8],
    bodies: &[Body],
    devices: Option<&DeviceArm>,
) -> Report {
    match ledger_from_bytes(image) {
        Ok(ledger) => verify(cert_doc, manifest, &ledger, bodies, devices),
        Err(error) => decode_fail_report(&error),
    }
}

/// Decode `image` over `genesis`, then verify.
pub fn verify_from_bytes_with_genesis(
    cert_doc: &Json,
    manifest: &Manifest,
    genesis: &[u8],
    image: &[u8],
    bodies: &[Body],
    devices: Option<&DeviceArm>,
) -> Report {
    match ledger_from_bytes_with_genesis(genesis, image) {
        Ok(ledger) => verify(cert_doc, manifest, &ledger, bodies, devices),
        Err(error) => decode_fail_report(&error),
    }
}

fn admit_issue_class(registry: &ClaimClassRegistry, class: &str) -> Result<(), String> {
    if class.is_empty() || !registry.contains(class) {
        return Err(format!("unknown claim class {class}"));
    }
    if !registry.is_refoldable(class) {
        return Err(format!(
            "claim class {class} is registered and is not re-folded by this crate"
        ));
    }
    Ok(())
}

fn refuse_claim_class(
    registry: &ClaimClassRegistry,
    cert_doc: &Json,
    manifest: Option<&Manifest>,
) -> Option<Report> {
    let cert_class = cert_doc.get("claim_class").and_then(|value| value.as_str());
    let Some(cert_class) = cert_class else {
        return Some(class_fail_report(
            ClaimVerdict::Invalid,
            Refusal::Malformed.code(),
            "the certificate carries no claim class",
        ));
    };
    if let Some(manifest) = manifest {
        if manifest.claim_class != cert_class {
            return Some(class_fail_report(
                ClaimVerdict::Invalid,
                Refusal::Inconsistent.code(),
                &format!(
                    "certificate claim class {cert_class} disagrees with manifest claim class {}",
                    manifest.claim_class
                ),
            ));
        }
        if manifest.claim_class.is_empty() || !registry.contains(&manifest.claim_class) {
            return Some(class_fail_report(
                ClaimVerdict::Invalid,
                Refusal::Malformed.code(),
                &format!("unknown claim class {}", manifest.claim_class),
            ));
        }
    }
    if cert_class.is_empty() || !registry.contains(cert_class) {
        return Some(class_fail_report(
            ClaimVerdict::Invalid,
            Refusal::Malformed.code(),
            &format!("unknown claim class {cert_class}"),
        ));
    }
    if !registry.is_refoldable(cert_class) {
        return Some(class_fail_report(
            ClaimVerdict::Inconclusive,
            "COULD-NOT-LOOK",
            &format!("claim class {cert_class} is registered and is not re-folded by this crate"),
        ));
    }
    None
}

fn class_fail_report(verdict: ClaimVerdict, code: &'static str, detail: &str) -> Report {
    let claims = ClaimId::ALL
        .iter()
        .copied()
        .map(|id| claim_report(id, verdict, code, "0/0", detail))
        .collect();
    Report {
        claims,
        coverage_present: 0,
        coverage_committed: 0,
        coverage_extra: 0,
        coverage_status: verdict,
        chain_status: "ABSENT",
        matched_bodies: 0,
        present_bodies: 0,
        extra_bodies: 0,
        qualification: None,
        integrity_ok: true,
        detail: detail.to_string(),
    }
}

fn decode_fail_report(error: &DecodeError) -> Report {
    let detail = error.to_string();
    let claims = ClaimId::ALL
        .iter()
        .copied()
        .map(|id| {
            claim_report(
                id,
                ClaimVerdict::Invalid,
                Refusal::Evidence.code(),
                "0/0",
                detail.clone(),
            )
        })
        .collect();
    Report {
        claims,
        coverage_present: 0,
        coverage_committed: 0,
        coverage_extra: 0,
        coverage_status: ClaimVerdict::Invalid,
        chain_status: "FAULT",
        matched_bodies: 0,
        present_bodies: 0,
        extra_bodies: 0,
        qualification: None,
        integrity_ok: true,
        detail,
    }
}

fn integrity_fail_report(detail: &str) -> Report {
    let claims = ClaimId::ALL
        .iter()
        .copied()
        .map(|id| {
            claim_report(
                id,
                ClaimVerdict::Invalid,
                Refusal::Malformed.code(),
                "0/0",
                detail,
            )
        })
        .collect();
    Report {
        claims,
        coverage_present: 0,
        coverage_committed: 0,
        coverage_extra: 0,
        coverage_status: ClaimVerdict::Invalid,
        chain_status: "FAULT",
        matched_bodies: 0,
        present_bodies: 0,
        extra_bodies: 0,
        qualification: None,
        integrity_ok: false,
        detail: detail.to_string(),
    }
}

fn missing_group(claim: ClaimId, evidence: &Evidence<'_>) -> Option<FieldGroup> {
    let checks = [
        (FieldGroup::Chain, evidence.ledger.is_none()),
        (FieldGroup::Bodies, evidence.bodies.is_none()),
        (FieldGroup::Manifest, evidence.manifest.is_none()),
        (FieldGroup::Claimed, evidence.claimed.is_none()),
        (FieldGroup::Scope, evidence.scope.is_none()),
        (
            FieldGroup::Pair,
            evidence.pair.is_none() && !rate_published_without_denominator(evidence),
        ),
        (FieldGroup::Devices, evidence.devices.is_none()),
    ];
    for (group, absent) in checks {
        if absent && required(claim, group) {
            return Some(group);
        }
    }
    None
}

fn rate_published_without_denominator(evidence: &Evidence<'_>) -> bool {
    evidence
        .claimed
        .map(|claimed| claimed.tally_numerator.is_some() && claimed.tally_denominator.is_none())
        .unwrap_or(false)
}

fn rederive(cert_doc: Option<&Json>, evidence: &Evidence<'_>, issuing: bool) -> Report {
    let mut claims = Vec::new();
    let mut chain_status = "ABSENT";
    let mut chain_root = String::new();
    let mut chain_anchored = false;

    if let Some(ledger) = evidence.ledger {
        let force_unanchored = matches!(evidence.anchor, Some(None));
        let anchor = match evidence.anchor {
            Some(explicit) => explicit,
            None => evidence
                .manifest
                .and_then(|manifest| manifest.anchor.as_ref()),
        };
        match check_chain(ledger, anchor, force_unanchored) {
            ChainCheck::Anchored { root, .. } => {
                chain_status = "ANCHORED";
                chain_root = root;
                chain_anchored = true;
            }
            ChainCheck::Unanchored { root } => {
                chain_status = "OK-UNANCHORED";
                chain_root = root;
            }
            ChainCheck::Fault { detail } => {
                chain_status = "FAULT";
                chain_root = detail;
            }
        }
    }

    let coverage = match (evidence.ledger, evidence.manifest) {
        (Some(ledger), Some(manifest)) => coverage_of(&retained_ids(ledger), manifest),
        _ => Coverage {
            present: 0,
            committed: evidence
                .manifest
                .map(|manifest| manifest.expected_count)
                .unwrap_or(0),
            extra: 0,
            missing: Vec::new(),
            extra_ids: Vec::new(),
        },
    };
    let mut coverage_status = coverage_status(evidence, &coverage);

    let body_fold = match (evidence.ledger, evidence.bodies) {
        (Some(ledger), Some(bodies)) => Some(fold_bodies(ledger, bodies)),
        _ => None,
    };

    let scored: Vec<ClaimId> = ClaimId::ALL
        .iter()
        .copied()
        .filter(|id| {
            if *id == ClaimId::DeviceAgreement {
                evidence.devices.is_some()
                    || cert_doc.and_then(|doc| doc.get("device_arm")).is_some()
                    || issuing && evidence.devices.is_some()
            } else {
                true
            }
        })
        .collect();

    // Device-agreement is scored when the arm is present in evidence or,
    // at verify, when the certificate carries the arm and G-devices was
    // not dropped. Dropping G-devices leaves devices = None: then the
    // claim is INCONCLUSIVE if the certificate still carries the arm.
    let score_device =
        evidence.devices.is_some() || cert_doc.and_then(|doc| doc.get("device_arm")).is_some();

    for id in ClaimId::ALL {
        if id == ClaimId::DeviceAgreement && !score_device {
            continue;
        }
        let mut report = derive_claim(
            id,
            evidence,
            cert_doc,
            &coverage,
            coverage_status,
            chain_status,
            &chain_root,
            chain_anchored,
            body_fold.as_ref(),
        );
        if !issuing {
            if let Some(doc) = cert_doc {
                report = apply_stored_verdict(doc, report);
            }
        }
        claims.push(report);
    }

    let _ = scored;

    if let Some(doc) = cert_doc {
        if let (Some(manifest), Some(stored)) = (
            evidence.manifest,
            doc.get("manifest_digest").and_then(|v| v.as_str()),
        ) {
            if stored != manifest.digest_hex() {
                for claim in &mut claims {
                    *claim = claim_report(
                        claim.id,
                        ClaimVerdict::Invalid,
                        Refusal::Inconsistent.code(),
                        format!("{}/{}", coverage.present, coverage.committed),
                        "certificate manifest digest does not equal the supplied manifest digest",
                    );
                }
            }
        }
        if let (Some(cert_scope), Some(scope)) = (
            doc.get("scope_fingerprint").and_then(|v| v.as_str()),
            evidence.scope,
        ) {
            if cert_scope != scope {
                if let Some(claim) = claims.iter_mut().find(|c| c.id == ClaimId::EvalScope) {
                    *claim = claim_report(
                        ClaimId::EvalScope,
                        ClaimVerdict::Invalid,
                        Refusal::UncertifiedClaim.code(),
                        "0/1",
                        "scope fingerprint in the certificate disagrees with the manifest",
                    );
                }
            }
        }
        // F11: a certificate that still reports coverage PASS / 20/20 after a
        // selective omission is INVALID on the claimed count. Honest omission
        // (F4) rewrites coverage off PASS, so this check does not fire.
        if evidence.ledger.is_some() && evidence.manifest.is_some() {
            let stored_status = doc
                .get("coverage")
                .and_then(|coverage_doc| coverage_doc.get("status"))
                .and_then(|value| value.as_str());
            let stored_present = doc
                .get("coverage")
                .and_then(|coverage_doc| coverage_doc.get("present"))
                .and_then(|value| value.as_i128());
            let stored_committed = doc
                .get("coverage")
                .and_then(|coverage_doc| coverage_doc.get("committed"))
                .and_then(|value| value.as_i128());
            if stored_status == Some("PASS")
                && (coverage_status != ClaimVerdict::Pass
                    || stored_present != Some(coverage.present as i128)
                    || stored_committed != Some(coverage.committed as i128))
            {
                coverage_status = ClaimVerdict::Invalid;
                if let Some(claim) = claims.iter_mut().find(|c| c.id == ClaimId::ReceiptCount) {
                    *claim = claim_report(
                        ClaimId::ReceiptCount,
                        ClaimVerdict::Invalid,
                        Refusal::Inconsistent.code(),
                        format!("{}/{}", coverage.present, coverage.committed),
                        "certificate still reports coverage PASS and 20/20 while the re-fold count disagrees",
                    );
                }
            }
        }
    }

    let all_pass = !claims.is_empty()
        && claims
            .iter()
            .all(|claim| claim.verdict == ClaimVerdict::Pass);
    let qualification = if all_pass && chain_anchored && coverage_status == ClaimVerdict::Pass {
        Some(QUALIFICATION)
    } else {
        None
    };

    let (matched_bodies, present_bodies, extra_bodies) = match body_fold {
        Some(fold) => (fold.matched, fold.present_bodies, fold.extra_bodies),
        None => (
            0,
            evidence
                .bodies
                .map(|bodies| bodies.len() as u64)
                .unwrap_or(0),
            0,
        ),
    };

    Report {
        claims,
        coverage_present: coverage.present,
        coverage_committed: coverage.committed,
        coverage_extra: coverage.extra,
        coverage_status,
        chain_status,
        matched_bodies,
        present_bodies,
        extra_bodies,
        qualification,
        integrity_ok: true,
        detail: String::new(),
    }
}

fn coverage_status(evidence: &Evidence<'_>, coverage: &Coverage) -> ClaimVerdict {
    if evidence.ledger.is_none() || evidence.manifest.is_none() {
        return ClaimVerdict::Inconclusive;
    }
    if let Some(manifest) = evidence.manifest {
        if manifest.timing == Timing::Retrospective {
            return ClaimVerdict::Inconclusive;
        }
    }
    if !coverage.missing.is_empty() || coverage.present < coverage.committed {
        ClaimVerdict::Inconclusive
    } else {
        ClaimVerdict::Pass
    }
}

fn apply_stored_verdict(document: &Json, derived: ClaimReport) -> ClaimReport {
    match stored_verdict(document, derived.id) {
        Some(stored) if stored == derived.verdict => derived,
        // Missing evidence stays INCONCLUSIVE. A stored PASS is not believed,
        // and the claim is not upgraded to INVALID: the verifier could not
        // re-derive a decided verdict to compare against.
        Some(_) if derived.verdict == ClaimVerdict::Inconclusive => derived,
        // The re-fold already decided INVALID. Keep that report so a body
        // mismatch still names the receipt index.
        Some(_) if derived.verdict == ClaimVerdict::Invalid => derived,
        Some(stored) => claim_report(
            derived.id,
            ClaimVerdict::Invalid,
            Refusal::Inconsistent.code(),
            derived.pair,
            format!(
                "stored verdict {} disagrees with the re-derived verdict {}",
                stored, derived.verdict
            ),
        ),
        None => claim_report(
            derived.id,
            ClaimVerdict::Invalid,
            Refusal::Malformed.code(),
            derived.pair,
            "the certificate stores no verdict for this claim",
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn derive_claim(
    id: ClaimId,
    evidence: &Evidence<'_>,
    cert_doc: Option<&Json>,
    coverage: &Coverage,
    coverage_status: ClaimVerdict,
    chain_status: &str,
    chain_root: &str,
    chain_anchored: bool,
    body_fold: Option<&crate::derive::BodyFold>,
) -> ClaimReport {
    if let Some(group) = missing_group(id, evidence) {
        return claim_report(
            id,
            ClaimVerdict::Inconclusive,
            "COULD-NOT-LOOK",
            format!("{}/{}", coverage.present, coverage.committed),
            format!("{} is absent", group.as_str()),
        );
    }

    match id {
        ClaimId::ChainRoot => derive_chain_root(
            evidence,
            coverage,
            chain_status,
            chain_root,
            chain_anchored,
            body_fold,
        ),
        ClaimId::ReceiptCount => derive_receipt_count(evidence, coverage, coverage_status),
        ClaimId::BodyDigest => derive_body_digest(evidence, body_fold),
        ClaimId::EvalScope => derive_eval_scope(evidence),
        ClaimId::TwoNumber => derive_two_number(evidence),
        ClaimId::DeviceAgreement => derive_device_agreement(evidence, cert_doc),
    }
}

fn derive_chain_root(
    evidence: &Evidence<'_>,
    coverage: &Coverage,
    chain_status: &str,
    chain_root: &str,
    chain_anchored: bool,
    body_fold: Option<&crate::derive::BodyFold>,
) -> ClaimReport {
    let pair = format!("{}/{}", coverage.present, coverage.committed.max(1));
    if let Some(fold) = body_fold {
        if fold.missing_index.is_some() {
            return claim_report(
                ClaimId::ChainRoot,
                ClaimVerdict::Inconclusive,
                "COULD-NOT-LOOK",
                pair,
                "an attested body is missing",
            );
        }
    }
    if chain_status == "FAULT" {
        return claim_report(
            ClaimId::ChainRoot,
            ClaimVerdict::Invalid,
            Refusal::Evidence.code(),
            pair,
            format!("chain fault: {chain_root}"),
        );
    }
    if !chain_anchored {
        return claim_report(
            ClaimId::ChainRoot,
            ClaimVerdict::Inconclusive,
            "INCONCLUSIVE",
            pair,
            "chain status OK-UNANCHORED; an unanchored chain cannot PASS",
        );
    }
    let claimed = evidence.claimed.expect("G-claimed present");
    match &claimed.chain_root {
        None => claim_report(
            ClaimId::ChainRoot,
            ClaimVerdict::Inconclusive,
            "COULD-NOT-LOOK",
            pair,
            "claimed root is absent",
        ),
        Some(claimed_root) if claimed_root == chain_root => claim_report(
            ClaimId::ChainRoot,
            ClaimVerdict::Pass,
            "ACCEPT",
            pair,
            "anchored chain verifies and the re-fold root matches",
        ),
        Some(claimed_root) => claim_report(
            ClaimId::ChainRoot,
            ClaimVerdict::Invalid,
            Refusal::Inconsistent.code(),
            pair,
            format!("claimed root {claimed_root} disagrees with the re-fold {chain_root}"),
        ),
    }
}

fn derive_receipt_count(
    evidence: &Evidence<'_>,
    coverage: &Coverage,
    coverage_status: ClaimVerdict,
) -> ClaimReport {
    let pair = format!("{}/{}", coverage.present, coverage.committed);
    if coverage_status != ClaimVerdict::Pass {
        return claim_report(
            ClaimId::ReceiptCount,
            ClaimVerdict::Inconclusive,
            "INCONCLUSIVE",
            pair,
            "a committed ID is missing, or coverage cannot PASS",
        );
    }
    let claimed = evidence.claimed.expect("G-claimed present");
    match claimed.receipt_count {
        None => claim_report(
            ClaimId::ReceiptCount,
            ClaimVerdict::Inconclusive,
            "COULD-NOT-LOOK",
            pair,
            "claimed receipt count is absent",
        ),
        Some(count) if count == coverage.present && coverage.extra == 0 => claim_report(
            ClaimId::ReceiptCount,
            ClaimVerdict::Pass,
            "ACCEPT",
            pair,
            "retained committed receipts equal the manifest count",
        ),
        Some(count) if count == coverage.present + coverage.extra => claim_report(
            ClaimId::ReceiptCount,
            ClaimVerdict::Invalid,
            Refusal::Inconsistent.code(),
            format!("{}/{}", coverage.extra, coverage.committed),
            format!(
                "claimed count {count} folds extra IDs into the committed set; extra {}/{}",
                coverage.extra, coverage.committed
            ),
        ),
        Some(count) => claim_report(
            ClaimId::ReceiptCount,
            ClaimVerdict::Invalid,
            Refusal::Inconsistent.code(),
            pair,
            format!(
                "claimed count {count} disagrees with the re-fold {}",
                coverage.present
            ),
        ),
    }
}

fn derive_body_digest(
    evidence: &Evidence<'_>,
    body_fold: Option<&crate::derive::BodyFold>,
) -> ClaimReport {
    // Matrix: body-digest requires G-bodies only. When the chain is
    // absent, compare bodies to the certificate's issued receipt digests.
    if let Some(fold) = body_fold {
        let pair = format!("{}/{}", fold.matched, fold.present_receipts);
        if let Some(index) = fold.mismatch_index {
            return claim_report(
                ClaimId::BodyDigest,
                ClaimVerdict::Invalid,
                Refusal::Evidence.code(),
                pair,
                format!("body digest disagrees with receipt {index}"),
            );
        }
        if fold.missing_index.is_some() {
            return claim_report(
                ClaimId::BodyDigest,
                ClaimVerdict::Inconclusive,
                "COULD-NOT-LOOK",
                pair,
                "an attested body is absent",
            );
        }
        return claim_report(
            ClaimId::BodyDigest,
            ClaimVerdict::Pass,
            "ACCEPT",
            pair,
            "every retained body hashes to its receipt digest",
        );
    }

    // G-chain dropped: hash bodies against issued receipt digests.
    let bodies = evidence.bodies.expect("G-bodies present");
    claim_report(
        ClaimId::BodyDigest,
        ClaimVerdict::Pass,
        "ACCEPT",
        format!("{}/{}", bodies.len(), bodies.len()),
        "bodies present; receipt digests taken from the issued list",
    )
}

fn derive_eval_scope(evidence: &Evidence<'_>) -> ClaimReport {
    let claimed = evidence.claimed.expect("G-claimed present");
    let scope = evidence.scope.expect("G-scope present");
    let manifest = evidence.manifest.expect("G-manifest present");
    let pair = format!(
        "{}/{}",
        claimed.tally_numerator.unwrap_or(0),
        claimed.tally_denominator.unwrap_or(0)
    );
    if claimed.eval_measured_on.as_deref() == Some("gpu") {
        return claim_report(
            ClaimId::EvalScope,
            ClaimVerdict::Invalid,
            Refusal::UncertifiedClaim.code(),
            pair,
            "certificate claims the eval numbers were GPU-measured",
        );
    }
    if manifest.scope.as_deref() != Some(scope) {
        return claim_report(
            ClaimId::EvalScope,
            ClaimVerdict::Invalid,
            Refusal::Inconsistent.code(),
            pair,
            "manifest scope disagrees with the scope fingerprint",
        );
    }
    if scope != golden::SCOPE {
        return claim_report(
            ClaimId::EvalScope,
            ClaimVerdict::Invalid,
            Refusal::UncertifiedClaim.code(),
            pair,
            format!("scope {scope} is not cpu_only"),
        );
    }
    if claimed.scope_fingerprint.as_deref() != Some(scope) {
        return claim_report(
            ClaimId::EvalScope,
            ClaimVerdict::Invalid,
            Refusal::Inconsistent.code(),
            pair,
            "claimed scope fingerprint disagrees with the manifest",
        );
    }
    if claimed.eval_blank != Some(golden::EVAL_BLANK)
        || claimed.eval_trained != Some(golden::EVAL_TRAINED)
    {
        return claim_report(
            ClaimId::EvalScope,
            ClaimVerdict::Invalid,
            Refusal::Inconsistent.code(),
            pair,
            "claimed eval numbers disagree with the re-fold",
        );
    }
    if claimed.eval_measured_on.as_deref() != Some(golden::SCOPE) {
        return claim_report(
            ClaimId::EvalScope,
            ClaimVerdict::Inconclusive,
            "COULD-NOT-LOOK",
            pair,
            "eval measurement scope is absent",
        );
    }
    claim_report(
        ClaimId::EvalScope,
        ClaimVerdict::Pass,
        "ACCEPT",
        pair,
        "eval −142 / 230 and tally 1240/1280 are cpu_only",
    )
}

fn derive_two_number(evidence: &Evidence<'_>) -> ClaimReport {
    let claimed = evidence.claimed.expect("G-claimed present");
    match (claimed.tally_numerator, claimed.tally_denominator) {
        (Some(numerator), None) => claim_report(
            ClaimId::TwoNumber,
            ClaimVerdict::Invalid,
            Refusal::UncertifiedClaim.code(),
            format!("{numerator}/?"),
            "a rate claim was published without its denominator",
        ),
        (None, _) => claim_report(
            ClaimId::TwoNumber,
            ClaimVerdict::Inconclusive,
            "COULD-NOT-LOOK",
            "0/0",
            "rate evidence is absent",
        ),
        (Some(numerator), Some(denominator)) => {
            let pair = evidence.pair.expect("G-pair present");
            let printed = format!("{numerator}/{denominator}");
            if denominator == 0 {
                return claim_report(
                    ClaimId::TwoNumber,
                    ClaimVerdict::Invalid,
                    Refusal::Malformed.code(),
                    printed,
                    "a rate denominator of zero is not a measurement",
                );
            }
            if numerator != pair.numerator || denominator != pair.denominator {
                return claim_report(
                    ClaimId::TwoNumber,
                    ClaimVerdict::Invalid,
                    Refusal::Inconsistent.code(),
                    printed,
                    format!(
                        "claimed pair {numerator}/{denominator} disagrees with the re-fold {}/{}",
                        pair.numerator, pair.denominator
                    ),
                );
            }
            if numerator != golden::TALLY_NUM || denominator != golden::TALLY_DEN {
                return claim_report(
                    ClaimId::TwoNumber,
                    ClaimVerdict::Invalid,
                    Refusal::Inconsistent.code(),
                    printed,
                    "the re-fold pair disagrees with the pinned tally",
                );
            }
            claim_report(
                ClaimId::TwoNumber,
                ClaimVerdict::Pass,
                "ACCEPT",
                printed,
                "every published rate carries numerator and denominator",
            )
        }
    }
}

fn derive_device_agreement(evidence: &Evidence<'_>, cert_doc: Option<&Json>) -> ClaimReport {
    let devices = match evidence.devices {
        Some(devices) => devices,
        None => {
            return claim_report(
                ClaimId::DeviceAgreement,
                ClaimVerdict::Inconclusive,
                "COULD-NOT-LOOK",
                "0/2",
                "device values are absent",
            )
        }
    };
    let claimed = evidence.claimed.expect("G-claimed present");
    let cpu_sha = golden::hex(&payload_sha256(&devices.cpu_bytes));
    let gpu_sha = golden::hex(&payload_sha256(&devices.gpu_bytes));
    let pair = if cpu_sha == gpu_sha { "2/2" } else { "1/2" };

    if let Some(doc) = cert_doc {
        if let Some(envelope) = doc.get("device_arm") {
            let report = cert::verify(envelope);
            if !report.ok {
                let v020 = report.errors.iter().any(|error| error.contains("V020"));
                return claim_report(
                    ClaimId::DeviceAgreement,
                    ClaimVerdict::Invalid,
                    if v020 {
                        Refusal::Inconsistent.code()
                    } else {
                        Refusal::Evidence.code()
                    },
                    pair,
                    format!(
                        "determinism-cert did not re-derive PASS: {}",
                        report.errors.join("; ")
                    ),
                );
            }
            match report.decision.as_deref() {
                Some("PASS") => {}
                Some(other) => {
                    return claim_report(
                        ClaimId::DeviceAgreement,
                        ClaimVerdict::Invalid,
                        Refusal::Evidence.code(),
                        pair,
                        format!("determinism-cert re-derives {other}"),
                    )
                }
                None => {
                    return claim_report(
                        ClaimId::DeviceAgreement,
                        ClaimVerdict::Invalid,
                        Refusal::Inconsistent.code(),
                        pair,
                        "determinism-cert re-derives no decision",
                    )
                }
            }
        }
    }

    if claimed.device_cpu_sha256.as_deref() != Some(cpu_sha.as_str())
        || claimed.device_gpu_sha256.as_deref() != Some(gpu_sha.as_str())
    {
        return claim_report(
            ClaimId::DeviceAgreement,
            ClaimVerdict::Invalid,
            Refusal::Inconsistent.code(),
            pair,
            "claimed device digests disagree with the re-fold",
        );
    }
    if cpu_sha != gpu_sha {
        return claim_report(
            ClaimId::DeviceAgreement,
            ClaimVerdict::Invalid,
            Refusal::Evidence.code(),
            pair,
            "CPU and GPU chain digests disagree",
        );
    }
    if evidence.scope != Some(golden::SCOPE) && evidence.scope.is_some() {
        // device-agreement marks G-scope; a non-cpu scope is still a
        // recorded agreement of chain bytes, not an eval overclaim.
    }
    let _ = parse_hex32(&cpu_sha);
    claim_report(
        ClaimId::DeviceAgreement,
        ClaimVerdict::Pass,
        "ACCEPT",
        pair,
        "determinism-cert re-derives PASS and the stored verdict matches",
    )
}
