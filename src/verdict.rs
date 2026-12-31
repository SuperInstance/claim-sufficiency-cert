//! Per-claim verdicts, the two-number rate, and the verify report.

use crate::matrix::ClaimId;

/// The three-way verdict a claim returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ClaimVerdict {
    /// Re-fold agrees, coverage for that claim holds, chain anchored where required.
    Pass,
    /// Evidence is present and disagrees, or a stored verdict disagrees.
    Invalid,
    /// The verifier looked and could not decide, or the required input was absent.
    Inconclusive,
}

impl ClaimVerdict {
    /// The wire name of the verdict.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Invalid => "INVALID",
            Self::Inconclusive => "INCONCLUSIVE",
        }
    }
}

impl core::fmt::Display for ClaimVerdict {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A count paired with the count it is a count of.
///
/// A rate without its denominator is a claim, not a measurement. This type
/// makes the denominator impossible to drop.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Rate {
    numerator: u64,
    denominator: u64,
}

impl Rate {
    /// A rate of `numerator` out of `denominator`.
    pub const fn new(numerator: u64, denominator: u64) -> Self {
        Self {
            numerator,
            denominator,
        }
    }

    /// The counted part.
    pub const fn numerator(self) -> u64 {
        self.numerator
    }

    /// The population the count was taken from.
    pub const fn denominator(self) -> u64 {
        self.denominator
    }

    /// The rate as `numerator/denominator`.
    pub fn as_ratio(self) -> String {
        format!("{}/{}", self.numerator, self.denominator)
    }
}

impl core::fmt::Display for Rate {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} of {}", self.numerator, self.denominator)
    }
}

/// What the verifier re-derived about one claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimReport {
    /// The claim ID.
    pub id: ClaimId,
    /// PASS, INVALID, or INCONCLUSIVE.
    pub verdict: ClaimVerdict,
    /// honest-core wire code: ACCEPT, a refusal code, INCONCLUSIVE, or COULD-NOT-LOOK.
    pub code: &'static str,
    /// The pair that decided the claim, with its denominator.
    pub pair: String,
    /// One line saying why.
    pub detail: String,
}

/// The outcome of verifying a certificate. The bundle is not collapsed to
/// one verdict: each claim keeps its own.
#[derive(Clone, Debug)]
pub struct Report {
    /// Per-claim re-derived verdicts, in claim-class order.
    pub claims: Vec<ClaimReport>,
    /// Coverage present count.
    pub coverage_present: u64,
    /// Coverage committed count.
    pub coverage_committed: u64,
    /// Extra retained IDs absent from the manifest.
    pub coverage_extra: u64,
    /// Coverage status: PASS, INCONCLUSIVE, or INVALID.
    pub coverage_status: ClaimVerdict,
    /// Chain status: ANCHORED, OK-UNANCHORED, FAULT, or ABSENT.
    pub chain_status: &'static str,
    /// Bodies whose digest matched a receipt.
    pub matched_bodies: u64,
    /// Bodies presented for the fold.
    pub present_bodies: u64,
    /// Extra bodies not referenced by any receipt.
    pub extra_bodies: u64,
    /// `verified_only_within_committed_manifest` when every scored claim PASSed
    /// on an anchored chain; otherwise absent.
    pub qualification: Option<&'static str>,
    /// Whether the integrity digest matched.
    pub integrity_ok: bool,
    /// Bundle-level detail when integrity or schema failed before claims ran.
    pub detail: String,
}

impl Report {
    /// The report for one claim, by ID.
    pub fn claim(&self, id: ClaimId) -> Option<&ClaimReport> {
        self.claims.iter().find(|claim| claim.id == id)
    }

    /// How many scored claims PASSed.
    pub fn pass_count(&self) -> u64 {
        self.claims
            .iter()
            .filter(|claim| claim.verdict == ClaimVerdict::Pass)
            .count() as u64
    }

    /// How many scored claims were INVALID.
    pub fn invalid_count(&self) -> u64 {
        self.claims
            .iter()
            .filter(|claim| claim.verdict == ClaimVerdict::Invalid)
            .count() as u64
    }

    /// How many scored claims were INCONCLUSIVE.
    pub fn inconclusive_count(&self) -> u64 {
        self.claims
            .iter()
            .filter(|claim| claim.verdict == ClaimVerdict::Inconclusive)
            .count() as u64
    }

    /// How many claims were scored.
    pub fn claim_count(&self) -> u64 {
        self.claims.len() as u64
    }

    /// Whether every scored claim PASSed.
    pub fn all_pass(&self) -> bool {
        self.integrity_ok
            && !self.claims.is_empty()
            && self
                .claims
                .iter()
                .all(|claim| claim.verdict == ClaimVerdict::Pass)
    }

    /// The re-derived verdict, line by line, with every rate beside its
    /// denominator. A single green adjective is not a result.
    pub fn summary(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "pass/claims {}/{}; invalid/claims {}/{}; inconclusive/claims {}/{}\n",
            self.pass_count(),
            self.claim_count(),
            self.invalid_count(),
            self.claim_count(),
            self.inconclusive_count(),
            self.claim_count()
        ));
        out.push_str(&format!(
            "coverage_present/coverage_committed {}/{}; extra/committed {}/{}; coverage {}\n",
            self.coverage_present,
            self.coverage_committed,
            self.coverage_extra,
            self.coverage_committed,
            self.coverage_status
        ));
        out.push_str(&format!(
            "matched_bodies/present_bodies {}/{}; extra bodies {}/{}; chain {}\n",
            self.matched_bodies,
            self.present_bodies,
            self.extra_bodies,
            self.present_bodies,
            self.chain_status
        ));
        for claim in &self.claims {
            out.push_str(&format!(
                "{}: {} ({}) - {} - {}\n",
                claim.id.as_str(),
                claim.verdict,
                claim.code,
                claim.pair,
                claim.detail
            ));
        }
        if let Some(qualification) = self.qualification {
            out.push_str(&format!("qualification: {qualification}\n"));
        }
        if !self.detail.is_empty() {
            out.push_str(&format!("detail: {}\n", self.detail));
        }
        out
    }
}

/// Build a claim report.
pub fn claim_report(
    id: ClaimId,
    verdict: ClaimVerdict,
    code: &'static str,
    pair: impl Into<String>,
    detail: impl Into<String>,
) -> ClaimReport {
    ClaimReport {
        id,
        verdict,
        code,
        pair: pair.into(),
        detail: detail.into(),
    }
}
