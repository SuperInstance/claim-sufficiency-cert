//! # claim-sufficiency-cert
//!
//! Issue and verify a certificate that a declared claim class is
//! recomputable from retained evidence and that the retained evidence
//! covers a committed manifest.
//!
//! The verifier **re-derives** every claim verdict from the evidence. The
//! stored verdict is checked against the re-derived one and a mismatch is
//! a refusal. The integrity digest is checked first, so an altered
//! document is refused before any of its contents are believed.
//!
//! Two questions, answered per claim:
//!
//! - **Sufficiency.** A re-fold from the retained evidence recomputes the
//!   claimed value.
//! - **Coverage.** The retained evidence set covers the committed manifest.
//!
//! Each claim returns PASS, INVALID, or INCONCLUSIVE. The bundle is not
//! collapsed to one verdict. PASS is qualified
//! `verified_only_within_committed_manifest`. An unanchored chain cannot
//! produce that qualification.
//!
//! ## Composition
//!
//! - `receipt-ledger` 0.2.0: chain, receipts, payload digest, first-bad
//!   index, `OK-UNANCHORED`, and strict `Ledger::from_bytes` decode;
//! - `honest-core` 0.1.2: `Verdict`, closed refusals, SHA-256 studs;
//! - `determinism-cert` 0.1.3: issue/verify envelope, V020 stored-verdict
//!   check, optional device-agreement arm.
//!
//! Callers may register a claim class beyond `first-life-bandit/1`.
//! This crate re-folds only that builtin class. An unknown class is
//! refused. A persisted ledger image is decoded before the re-fold.
//!
//! ## What this does not do
//!
//! - It is unsigned. Authorship is out of scope. The signature arm stays
//!   open until determinism-cert 0.2.
//! - It does not re-fold a registered class other than
//!   `first-life-bandit/1`.
//! - L4 external truth stays open.
//!
//! ```rust
//! use claim_sufficiency_cert::{issue, pinned_fixture, verify, ClaimVerdict};
//!
//! let fixture = pinned_fixture();
//! let certificate = issue(
//!     &fixture.manifest,
//!     &fixture.ledger,
//!     &fixture.bodies,
//!     &fixture.claimed,
//!     Some(&fixture.devices),
//! )
//! .expect("the pinned fixture issues");
//! let report = verify(
//!     &certificate,
//!     &fixture.manifest,
//!     &fixture.ledger,
//!     &fixture.bodies,
//!     Some(&fixture.devices),
//! );
//! assert_eq!(
//!     report.claim(claim_sufficiency_cert::ClaimId::ChainRoot).unwrap().verdict,
//!     ClaimVerdict::Pass
//! );
//! assert!(report.summary().contains("20/20"));
//! ```
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod certificate;
pub mod decode;
pub mod derive;
pub mod golden;
pub mod matrix;
pub mod registry;
pub mod verdict;

pub use certificate::{
    issue, issue_from_bytes, issue_from_bytes_with_genesis, issue_with_registry, parse, seal,
    verify, verify_evidence, verify_evidence_with_registry, verify_from_bytes,
    verify_from_bytes_with_genesis, verify_with_registry, SCHEMA,
};
pub use decode::{
    ledger_from_bytes, ledger_from_bytes_with_genesis, pinned_ledger_from_image, DecodeError,
};
pub use derive::{
    pinned_evidence, pinned_fixture, Body, Claimed, DeviceArm, Evidence, Fixture, Manifest, Pair,
    Timing,
};
pub use matrix::{ClaimId, ClaimIdParseError, FieldGroup, CLAIM_CLASS};
pub use registry::{ClaimClassRegistry, RegistryError};
pub use verdict::{ClaimReport, ClaimVerdict, Rate, Report};

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
pub struct ReadmeDoctests;
