//! Decode a persisted `receipt-ledger` image.
//!
//! `Ledger::from_bytes` decodes an image written over the receipt-ledger
//! default genesis. Genesis bytes are not stored in the image. The pinned
//! first-life chain was written over `first-life/v1`, so that image is
//! decoded with [`ledger_from_bytes_with_genesis`].
//!
//! A record fault names the exact 0-based index.

use receipt_ledger::Ledger;

pub use receipt_ledger::DecodeError;

/// Strict decode of an image written by `Ledger::to_bytes` over the
/// receipt-ledger default genesis.
pub fn ledger_from_bytes(bytes: &[u8]) -> Result<Ledger, DecodeError> {
    Ledger::from_bytes(bytes)
}

/// Strict decode of an image written over `genesis`.
pub fn ledger_from_bytes_with_genesis(genesis: &[u8], bytes: &[u8]) -> Result<Ledger, DecodeError> {
    Ledger::from_bytes_with_genesis(genesis, bytes)
}

/// Decode the pinned first-life chain image.
///
/// The image is `data/life-chain.bin`. Its genesis is `first-life/v1`.
pub fn pinned_ledger_from_image() -> Result<Ledger, DecodeError> {
    ledger_from_bytes_with_genesis(crate::golden::GENESIS, crate::golden::CHAIN_BYTES)
}
