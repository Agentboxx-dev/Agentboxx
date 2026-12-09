//! Ed25519 signature verification with strict checks and low-order point rejection.

use ed25519_dalek::{Signature, VerifyingKey};

const SMALL_ORDER_Y: [[u8; 32]; 5] = [
    [0u8; 32],
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
];

/// Returns true if `pub_bytes` encodes a small-order Ed25519 point (reduced mod p = 2^255 - 19).
pub fn is_small_order(pub_bytes: &[u8; 32]) -> bool {
    let mut y = *pub_bytes;
    y[31] &= 0x7f;
    if y[31] == 0x7f && y[1..31].iter().all(|&b| b == 0xff) && y[0] >= 0xed {
        let rem = y[0] - 0xed;
        y = [0u8; 32];
        y[0] = rem;
    }
    SMALL_ORDER_Y.iter().any(|p| p == &y)
}

pub enum Ed25519Failure {
    LowOrderPublicKey,
    MalformedPublicKey,
    InvalidSignature,
}

pub fn verify_ed25519_strict(
    pub_bytes: &[u8; 32],
    sig_bytes: &[u8; 64],
    msg: &[u8],
) -> Result<(), Ed25519Failure> {
    if is_small_order(pub_bytes) {
        return Err(Ed25519Failure::LowOrderPublicKey);
    }
    let vk = VerifyingKey::from_bytes(pub_bytes).map_err(|_| Ed25519Failure::MalformedPublicKey)?;
    if vk.is_weak() {
        return Err(Ed25519Failure::LowOrderPublicKey);
    }
    let sig = Signature::from_bytes(sig_bytes);
    vk.verify_strict(msg, &sig)
        .map_err(|_| Ed25519Failure::InvalidSignature)
}
