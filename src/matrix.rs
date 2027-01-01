//! The frozen field-to-claim matrix for `first-life-bandit/1`.
//!
//! Declared before any ablation. A required group is one whose removal
//! makes the claim underdetermined.

/// The claim class this crate re-folds. Unchanged from 0.1.0.
pub const CLAIM_CLASS: &str = "first-life-bandit/1";

/// Closed list of claim IDs in `first-life-bandit/1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ClaimId {
    /// Re-folded root equals the claimed root.
    ChainRoot,
    /// Retained committed receipts equal the manifest count.
    ReceiptCount,
    /// Every retained body hashes to its receipt digest.
    BodyDigest,
    /// Eval −142 / 230 and tally `1240/1280` are `cpu_only`.
    EvalScope,
    /// Every published rate carries numerator and denominator.
    TwoNumber,
    /// Optional device-agreement arm, delegated to determinism-cert.
    DeviceAgreement,
}

impl ClaimId {
    /// Every claim ID, in declaration order.
    pub const ALL: [ClaimId; 6] = [
        Self::ChainRoot,
        Self::ReceiptCount,
        Self::BodyDigest,
        Self::EvalScope,
        Self::TwoNumber,
        Self::DeviceAgreement,
    ];

    /// The wire name of the claim.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ChainRoot => "chain-root",
            Self::ReceiptCount => "receipt-count",
            Self::BodyDigest => "body-digest",
            Self::EvalScope => "eval-scope",
            Self::TwoNumber => "two-number",
            Self::DeviceAgreement => "device-agreement",
        }
    }

    /// Parse a wire name.
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|id| id.as_str() == name)
    }
}

impl core::str::FromStr for ClaimId {
    type Err = ClaimIdParseError;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Self::parse(name).ok_or(ClaimIdParseError)
    }
}

/// A wire name that is not one of the six `first-life-bandit/1` claim IDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClaimIdParseError;

impl core::fmt::Display for ClaimIdParseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("unknown claim id")
    }
}

impl std::error::Error for ClaimIdParseError {}

/// A field group in the frozen matrix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FieldGroup {
    /// Ledger plus anchor.
    Chain,
    /// Attested session bodies.
    Bodies,
    /// Committed IDs and count.
    Manifest,
    /// Claimed values.
    Claimed,
    /// Protocol/scope fingerprint.
    Scope,
    /// Numerator and denominator.
    Pair,
    /// Per-device values.
    Devices,
}

impl FieldGroup {
    /// Every declared group, in matrix order.
    pub const ALL: [FieldGroup; 7] = [
        Self::Chain,
        Self::Bodies,
        Self::Manifest,
        Self::Claimed,
        Self::Scope,
        Self::Pair,
        Self::Devices,
    ];

    /// The wire name of the group.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Chain => "G-chain",
            Self::Bodies => "G-bodies",
            Self::Manifest => "G-manifest",
            Self::Claimed => "G-claimed",
            Self::Scope => "G-scope",
            Self::Pair => "G-pair",
            Self::Devices => "G-devices",
        }
    }
}

/// Whether removing `group` makes `claim` underdetermined.
pub fn required(claim: ClaimId, group: FieldGroup) -> bool {
    matches!(
        (claim, group),
        (
            ClaimId::ChainRoot,
            FieldGroup::Chain | FieldGroup::Bodies | FieldGroup::Claimed
        ) | (
            ClaimId::ReceiptCount,
            FieldGroup::Chain | FieldGroup::Manifest | FieldGroup::Claimed
        ) | (ClaimId::BodyDigest, FieldGroup::Bodies)
            | (
                ClaimId::EvalScope,
                FieldGroup::Manifest | FieldGroup::Claimed | FieldGroup::Scope
            )
            | (ClaimId::TwoNumber, FieldGroup::Claimed | FieldGroup::Pair)
            | (
                ClaimId::DeviceAgreement,
                FieldGroup::Claimed | FieldGroup::Scope | FieldGroup::Devices
            )
    )
}

/// Claims whose matrix row marks `group`.
pub fn claims_requiring(group: FieldGroup) -> Vec<ClaimId> {
    ClaimId::ALL
        .iter()
        .copied()
        .filter(|claim| required(*claim, group))
        .collect()
}
