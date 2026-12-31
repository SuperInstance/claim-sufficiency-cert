//! Evidence objects and the re-fold from retained evidence to claimed values.
//!
//! Sufficiency is a re-fold: the claimed value is recomputed from the
//! bodies and the manifest. Coverage is a set relation: retained IDs
//! versus the committed manifest. Neither trusts a stored verdict.

use crate::golden::{self, parse_hex32};
use crate::matrix::CLAIM_CLASS;
use honest_core::{Anchor, Outcome, Sha256, Verdict};
use receipt_ledger::{digest_hex, payload_sha256, Ledger, Receipt};

/// Whether the manifest was committed before outcomes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Timing {
    /// Written before outcomes. May license a prospective coverage PASS.
    Prospective,
    /// Reconstructed after outcomes. Cannot license a prospective coverage PASS.
    Retrospective,
}

impl Timing {
    /// The wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Prospective => "prospective",
            Self::Retrospective => "retrospective",
        }
    }
}

/// The committed experiment manifest.
#[derive(Clone, Debug)]
pub struct Manifest {
    /// Experiment ID.
    pub experiment_id: String,
    /// Claim-class ID.
    pub claim_class: String,
    /// Protocol/scope fingerprint.
    pub scope: Option<String>,
    /// Ordered expected receipt IDs.
    pub expected_ids: Vec<String>,
    /// Expected receipt count.
    pub expected_count: u64,
    /// Anchor the chain will be checked against. Absent means unanchored.
    pub anchor: Option<Anchor>,
    /// Prospective or retrospective.
    pub timing: Timing,
}

impl Manifest {
    /// Canonical bytes of the manifest, for the digest issue binds.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_str(&mut out, &self.experiment_id);
        put_str(&mut out, &self.claim_class);
        match &self.scope {
            Some(scope) => {
                out.push(1);
                put_str(&mut out, scope);
            }
            None => out.push(0),
        }
        put_str(&mut out, self.timing.as_str());
        out.extend_from_slice(&self.expected_count.to_le_bytes());
        out.extend_from_slice(&(self.expected_ids.len() as u64).to_le_bytes());
        for id in &self.expected_ids {
            put_str(&mut out, id);
        }
        match &self.anchor {
            Some(anchor) => {
                out.push(1);
                out.extend_from_slice(&anchor.genesis_sha256);
                out.extend_from_slice(&anchor.records.to_le_bytes());
                out.extend_from_slice(&anchor.head);
            }
            None => out.push(0),
        }
        out
    }

    /// SHA-256 of the canonical manifest bytes.
    pub fn digest_hex(&self) -> String {
        golden::hex(&Sha256::digest_parts(&[
            b"claim-sufficiency-cert/1/manifest",
            &self.canonical_bytes(),
        ]))
    }
}

fn put_str(out: &mut Vec<u8>, text: &str) {
    out.extend_from_slice(&(text.len() as u32).to_le_bytes());
    out.extend_from_slice(text.as_bytes());
}

/// One attested body: the bytes whose SHA-256 equals a receipt's payload digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Body {
    /// Receipt ID this body attests, or an unreferenced extra ID.
    pub id: String,
    /// The payload bytes.
    pub bytes: Vec<u8>,
}

/// A numerator/denominator pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pair {
    /// The counted part.
    pub numerator: u64,
    /// The population the count was taken from.
    pub denominator: u64,
}

/// Claimed values the issuer asserts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claimed {
    /// Claimed chain root, lowercase hex.
    pub chain_root: Option<String>,
    /// Claimed receipt count.
    pub receipt_count: Option<u64>,
    /// Claimed blank-mind eval reward.
    pub eval_blank: Option<i64>,
    /// Claimed trained-mind eval reward.
    pub eval_trained: Option<i64>,
    /// Where the issuer claims the eval was measured: `cpu_only` or `gpu`.
    pub eval_measured_on: Option<String>,
    /// Claimed tally numerator. A rate published without its denominator
    /// leaves `tally_denominator` empty.
    pub tally_numerator: Option<u64>,
    /// Claimed tally denominator.
    pub tally_denominator: Option<u64>,
    /// Claimed scope fingerprint.
    pub scope_fingerprint: Option<String>,
    /// Claimed CPU chain SHA-256, when the device-agreement arm is present.
    pub device_cpu_sha256: Option<String>,
    /// Claimed GPU chain SHA-256, when the device-agreement arm is present.
    pub device_gpu_sha256: Option<String>,
}

/// Per-device values for the optional device-agreement arm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceArm {
    /// CPU chain bytes.
    pub cpu_bytes: Vec<u8>,
    /// GPU chain bytes.
    pub gpu_bytes: Vec<u8>,
}

/// Evidence presented to `verify`. A missing group is an ablation.
#[derive(Clone, Debug)]
pub struct Evidence<'a> {
    /// Ledger, when G-chain is present.
    pub ledger: Option<&'a Ledger>,
    /// Anchor override. `None` with a ledger present means use the
    /// manifest anchor; `Some(None)` forces an unanchored verify.
    pub anchor: Option<Option<&'a Anchor>>,
    /// Attested bodies, when G-bodies is present.
    pub bodies: Option<&'a [Body]>,
    /// Manifest, when G-manifest is present.
    pub manifest: Option<&'a Manifest>,
    /// Claimed values, when G-claimed is present.
    pub claimed: Option<&'a Claimed>,
    /// Scope fingerprint, when G-scope is present.
    pub scope: Option<&'a str>,
    /// Numerator and denominator, when G-pair is present.
    pub pair: Option<Pair>,
    /// Device values, when G-devices is present.
    pub devices: Option<&'a DeviceArm>,
}

/// The pinned fixture, reconstructed from the real-run goldens.
#[derive(Clone, Debug)]
pub struct Fixture {
    /// Committed manifest.
    pub manifest: Manifest,
    /// In-memory ledger rebuilt from the session bodies.
    pub ledger: Ledger,
    /// Attested session bodies.
    pub bodies: Vec<Body>,
    /// Claimed values equal to the re-fold.
    pub claimed: Claimed,
    /// Device-agreement arm: CPU chain and the recorded GPU chain image.
    pub devices: DeviceArm,
    /// The tally pair.
    pub pair: Pair,
}

/// Receipt ID for a ledger sequence number.
pub fn receipt_id(seq: u64) -> String {
    golden::session_id(seq as usize)
}

/// Rebuild the first-life ledger from the pinned session bodies.
pub fn ledger_from_bodies(bodies: &[Body]) -> Result<Ledger, String> {
    let mut ledger = Ledger::with_genesis(golden::GENESIS);
    let mut ordered: Vec<&Body> = bodies
        .iter()
        .filter(|body| body.id.starts_with("session-") && body.id.len() == 10)
        .collect();
    ordered.sort_by(|a, b| a.id.cmp(&b.id));
    for body in ordered {
        let session = session_index(&body.bytes).unwrap_or(ledger.len() as u32);
        let receipt = Receipt::new(
            golden::ACTOR,
            golden::ACTION,
            payload_sha256(&body.bytes),
            Verdict::Accept,
            u64::from(session),
            None,
        );
        ledger.push(receipt).map_err(|e| format!("push: {e}"))?;
    }
    Ok(ledger)
}

/// Session index from a LIFE1 body, when the body is well formed.
pub fn session_index(bytes: &[u8]) -> Option<u32> {
    if bytes.len() < 9 || &bytes[..5] != b"LIFE1" {
        return None;
    }
    Some(u32::from_le_bytes(bytes[5..9].try_into().ok()?))
}

/// The pinned fixture from the real CPU run.
pub fn pinned_fixture() -> Fixture {
    let bodies: Vec<Body> = golden::SESSION_BODIES
        .iter()
        .enumerate()
        .map(|(index, bytes)| Body {
            id: golden::session_id(index),
            bytes: bytes.to_vec(),
        })
        .collect();
    let ledger = ledger_from_bodies(&bodies).expect("pinned bodies rebuild the ledger");
    let expected_ids: Vec<String> = (0..golden::RECEIPTS).map(golden::session_id).collect();
    let manifest = Manifest {
        experiment_id: golden::EXPERIMENT_ID.to_string(),
        claim_class: CLAIM_CLASS.to_string(),
        scope: Some(golden::SCOPE.to_string()),
        expected_ids,
        expected_count: golden::RECEIPTS as u64,
        anchor: Some(ledger.anchor()),
        timing: Timing::Prospective,
    };
    let claimed = Claimed {
        chain_root: Some(golden::CHAIN_ROOT_HEX.to_string()),
        receipt_count: Some(golden::RECEIPTS as u64),
        eval_blank: Some(golden::EVAL_BLANK),
        eval_trained: Some(golden::EVAL_TRAINED),
        eval_measured_on: Some(golden::SCOPE.to_string()),
        tally_numerator: Some(golden::TALLY_NUM),
        tally_denominator: Some(golden::TALLY_DEN),
        scope_fingerprint: Some(golden::SCOPE.to_string()),
        device_cpu_sha256: Some(golden::CHAIN_SHA_HEX.to_string()),
        device_gpu_sha256: Some(golden::CHAIN_SHA_HEX.to_string()),
    };
    Fixture {
        manifest,
        ledger,
        bodies,
        claimed,
        devices: DeviceArm {
            cpu_bytes: golden::CHAIN_BYTES.to_vec(),
            gpu_bytes: golden::CHAIN_BYTES.to_vec(),
        },
        pair: Pair {
            numerator: golden::TALLY_NUM,
            denominator: golden::TALLY_DEN,
        },
    }
}

/// Full evidence for the pinned fixture.
pub fn pinned_evidence(fixture: &Fixture) -> Evidence<'_> {
    Evidence {
        ledger: Some(&fixture.ledger),
        anchor: None,
        bodies: Some(&fixture.bodies),
        manifest: Some(&fixture.manifest),
        claimed: Some(&fixture.claimed),
        scope: fixture.manifest.scope.as_deref(),
        pair: Some(fixture.pair),
        devices: Some(&fixture.devices),
    }
}

/// Coverage of retained receipt IDs against the committed manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Coverage {
    /// Committed IDs that are retained.
    pub present: u64,
    /// Committed ID count.
    pub committed: u64,
    /// Retained IDs absent from the manifest.
    pub extra: u64,
    /// Committed IDs that are missing.
    pub missing: Vec<String>,
    /// Extra retained IDs.
    pub extra_ids: Vec<String>,
}

/// Retained receipt IDs from a ledger: `session-{seq:02}`.
pub fn retained_ids(ledger: &Ledger) -> Vec<String> {
    ledger
        .iter()
        .map(|entry| receipt_id(entry.receipt.seq))
        .collect()
}

/// Coverage of `retained` against `manifest`.
pub fn coverage_of(retained: &[String], manifest: &Manifest) -> Coverage {
    let mut present = 0u64;
    let mut missing = Vec::new();
    for id in &manifest.expected_ids {
        if retained.iter().any(|got| got == id) {
            present += 1;
        } else {
            missing.push(id.clone());
        }
    }
    let mut extra_ids = Vec::new();
    for id in retained {
        if !manifest.expected_ids.iter().any(|want| want == id)
            && !extra_ids.iter().any(|e| e == id)
        {
            extra_ids.push(id.clone());
        }
    }
    Coverage {
        present,
        committed: manifest.expected_count,
        extra: extra_ids.len() as u64,
        missing,
        extra_ids,
    }
}

/// Body-digest fold: match each receipt to its body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BodyFold {
    /// Receipts whose body was present and matched.
    pub matched: u64,
    /// Receipts looked at.
    pub present_receipts: u64,
    /// Bodies presented.
    pub present_bodies: u64,
    /// Bodies not referenced by any receipt.
    pub extra_bodies: u64,
    /// First missing body, if any: receipt index.
    pub missing_index: Option<usize>,
    /// First digest mismatch, if any: receipt index.
    pub mismatch_index: Option<usize>,
}

/// Fold bodies against ledger receipts.
pub fn fold_bodies(ledger: &Ledger, bodies: &[Body]) -> BodyFold {
    let mut matched = 0u64;
    let mut missing_index = None;
    let mut mismatch_index = None;
    for (index, entry) in ledger.iter().enumerate() {
        let id = receipt_id(entry.receipt.seq);
        match bodies.iter().find(|body| body.id == id) {
            None => {
                if missing_index.is_none() {
                    missing_index = Some(index);
                }
            }
            Some(body) => {
                if payload_sha256(&body.bytes) == entry.receipt.payload_digest {
                    matched += 1;
                } else if mismatch_index.is_none() {
                    mismatch_index = Some(index);
                }
            }
        }
    }
    let mut extra_bodies = 0u64;
    for body in bodies {
        let referenced = ledger
            .iter()
            .any(|entry| receipt_id(entry.receipt.seq) == body.id);
        if !referenced {
            extra_bodies += 1;
        }
    }
    BodyFold {
        matched,
        present_receipts: ledger.len() as u64,
        present_bodies: bodies.len() as u64,
        extra_bodies,
        missing_index,
        mismatch_index,
    }
}

/// Chain verify outcome, named.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainCheck {
    /// Anchored verify succeeded.
    Anchored {
        /// Record count.
        records: u64,
        /// Root hex.
        root: String,
    },
    /// Internal consistency only.
    Unanchored {
        /// Root hex.
        root: String,
    },
    /// First-bad-record fault.
    Fault {
        /// Fault text, naming the index when there is one.
        detail: String,
    },
}

/// Verify the ledger. `force_unanchored` ignores any supplied anchor.
pub fn check_chain(ledger: &Ledger, anchor: Option<&Anchor>, force_unanchored: bool) -> ChainCheck {
    let root = digest_hex(&ledger.root());
    if force_unanchored || anchor.is_none() {
        return match ledger.verify(None) {
            Ok(Outcome::Unanchored { .. }) | Ok(Outcome::Anchored { .. }) => {
                ChainCheck::Unanchored { root }
            }
            Err(fault) => ChainCheck::Fault {
                detail: fault.to_string(),
            },
        };
    }
    match ledger.verify(anchor) {
        Ok(Outcome::Anchored { records }) => ChainCheck::Anchored { records, root },
        Ok(Outcome::Unanchored { .. }) => ChainCheck::Unanchored { root },
        Err(fault) => ChainCheck::Fault {
            detail: fault.to_string(),
        },
    }
}

/// Parse a claimed root hex into 32 bytes.
pub fn root_bytes(hex: &str) -> Option<[u8; 32]> {
    parse_hex32(hex)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_ledger_reproduces_the_real_run_root() {
        let fixture = pinned_fixture();
        assert_eq!(digest_hex(&fixture.ledger.root()), golden::CHAIN_ROOT_HEX);
        assert_eq!(fixture.ledger.len(), golden::RECEIPTS);
        assert_eq!(fixture.ledger.to_bytes(), golden::CHAIN_BYTES);
        let anchor = fixture.ledger.anchor();
        assert_eq!(
            golden::hex(&anchor.genesis_sha256),
            golden::ANCHOR_GENESIS_HEX
        );
        assert_eq!(anchor.records, golden::RECEIPTS as u64);
        assert!(fixture.ledger.verify(Some(&anchor)).is_ok());
    }

    #[test]
    fn every_pinned_body_matches_its_receipt() {
        let fixture = pinned_fixture();
        let fold = fold_bodies(&fixture.ledger, &fixture.bodies);
        assert_eq!(fold.matched, golden::RECEIPTS as u64);
        assert_eq!(fold.mismatch_index, None);
        assert_eq!(fold.missing_index, None);
    }
}
