//! The first-life bandit fixture, pinned from a real CPU run.
//!
//! Session bodies were dumped by re-running `first-life` 0.1.1
//! `LifeConfig::bandit()` and reconstructing each LIFE1 payload from the
//! same dianoia session reports. Every payload digest matched the receipt
//! `first-life` wrote: 20/20. The chain image matches `data/life-chain.bin`
//! of the published crate, SHA-256
//! `6fe4c339a01d6495c1845796acb85f8f2f607b7741c966b7791fafeaeb33ef48`.
//!
//! Nothing here is a target. This module is what the life did.

/// Ledger genesis first-life writes.
pub const GENESIS: &[u8] = b"first-life/v1";
/// Actor label on every session receipt.
pub const ACTOR: &str = "mind";
/// Action kind on every session receipt.
pub const ACTION: &str = "train-session";
/// Number of session receipts.
pub const RECEIPTS: usize = 20;
/// Canonical `to_bytes` length of the life chain.
pub const CHAIN_LEN: usize = 2445;
/// LIFE1 payload length of one session body.
pub const BODY_LEN: usize = 93;

/// The pinned chain root.
pub const CHAIN_ROOT_HEX: &str = "a07e1d713b5222cc84b85d41efb6932de3ae84a18f8abe96debe446dce6d071e";
/// The pinned SHA-256 of the 2445-byte chain image.
pub const CHAIN_SHA_HEX: &str = "6fe4c339a01d6495c1845796acb85f8f2f607b7741c966b7791fafeaeb33ef48";
/// SHA-256 of the genesis bytes `first-life/v1`.
pub const ANCHOR_GENESIS_HEX: &str =
    "7917ce4fcfd9866f6c3bac353cf34f1783dfd8e151545bface74e3722efd368c";

/// Frozen eval reward sum of the blank mind. CPU-only.
pub const EVAL_BLANK: i64 = -142;
/// Frozen eval reward sum of the trained mind. CPU-only.
pub const EVAL_TRAINED: i64 = 230;
/// Concept-referential steps. CPU-only.
pub const TALLY_NUM: u64 = 1240;
/// Decision steps the tally is a tally of.
pub const TALLY_DEN: u64 = 1280;
/// Eval scope of the pinned life.
pub const SCOPE: &str = "cpu_only";
/// Experiment ID of the pinned fixture.
pub const EXPERIMENT_ID: &str = "first-life-bandit-seed-1";

/// The GPU replay of this chain matched the CPU image byte for byte
/// (prior grok3 measurement: 0 divergent of 100 launches). The
/// device-agreement arm carries that recorded pair.
pub const DEVICE_CPU: &str = "cpu-rust";
/// The recorded GPU platform of the whole-life replay.
pub const DEVICE_GPU: &str = "cuda-sm_89";

/// The 2445-byte chain image from the real run.
pub const CHAIN_BYTES: &[u8] = include_bytes!("../data/life-chain.bin");

/// The twenty LIFE1 session bodies from the real run.
pub const SESSION_BODIES: [&[u8]; RECEIPTS] = [
    include_bytes!("../data/bodies/session-00.bin"),
    include_bytes!("../data/bodies/session-01.bin"),
    include_bytes!("../data/bodies/session-02.bin"),
    include_bytes!("../data/bodies/session-03.bin"),
    include_bytes!("../data/bodies/session-04.bin"),
    include_bytes!("../data/bodies/session-05.bin"),
    include_bytes!("../data/bodies/session-06.bin"),
    include_bytes!("../data/bodies/session-07.bin"),
    include_bytes!("../data/bodies/session-08.bin"),
    include_bytes!("../data/bodies/session-09.bin"),
    include_bytes!("../data/bodies/session-10.bin"),
    include_bytes!("../data/bodies/session-11.bin"),
    include_bytes!("../data/bodies/session-12.bin"),
    include_bytes!("../data/bodies/session-13.bin"),
    include_bytes!("../data/bodies/session-14.bin"),
    include_bytes!("../data/bodies/session-15.bin"),
    include_bytes!("../data/bodies/session-16.bin"),
    include_bytes!("../data/bodies/session-17.bin"),
    include_bytes!("../data/bodies/session-18.bin"),
    include_bytes!("../data/bodies/session-19.bin"),
];

/// Receipt ID for session `index`.
pub fn session_id(index: usize) -> String {
    format!("session-{index:02}")
}

/// The lowercase-hex rendering of a byte slice.
pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Decode a 64-character lowercase hex digest.
pub fn parse_hex32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let bytes = text.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use receipt_ledger::payload_sha256;

    #[test]
    fn the_pinned_chain_is_the_pinned_length_and_sha() {
        assert_eq!(CHAIN_BYTES.len(), CHAIN_LEN);
        assert_eq!(hex(&payload_sha256(CHAIN_BYTES)), CHAIN_SHA_HEX);
    }

    #[test]
    fn every_session_body_is_life1_and_the_pinned_length() {
        for (index, body) in SESSION_BODIES.iter().enumerate() {
            assert_eq!(body.len(), BODY_LEN);
            assert_eq!(&body[..5], b"LIFE1");
            let session = u32::from_le_bytes(body[5..9].try_into().unwrap());
            assert_eq!(session as usize, index);
        }
    }
}
