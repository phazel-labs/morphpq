//! Cross-language cryptographic interoperability proof between:
//! - Go Control Plane (`backend/internal/crypto/blindschnorr.go`)
//! - Rust Edge Node & Mobile FFI (`morphpq-auth`)
//!
//! Verifies byte-for-byte identity of `BLAKE3_DERIVE_KEY` XOF -> Ristretto255 scalar
//! reduction, epoch keypair derivation, and offline 64-byte Blind-Schnorr verification.

#![forbid(unsafe_code)]

use morphpq_auth::{verify_blind_token, AuthError, EpochVerifier, IssuerKeypair};

fn decode_hex<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), N * 2);
    let bytes = s.as_bytes();
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = (bytes[i * 2] as char).to_digit(16).unwrap() as u8;
        let lo = (bytes[i * 2 + 1] as char).to_digit(16).unwrap() as u8;
        out[i] = (hi << 4) | lo;
    }
    out
}

#[test]
fn rust_verifies_go_control_plane_epoch_key_and_blind_token() {
    const EPOCH_ID: u32 = 20_794;
    let seed = [0x42u8; 32];

    // Exact 32-byte public key emitted by Go backend/internal/crypto.NewIssuerKeypairFromSeed
    let go_issuer_pk =
        decode_hex::<32>("36865dec1cd93e0dfc226264a31c5186eb837e0342bf8165cce2127c853e8e1e");
    // Exact 64-byte Blind-Schnorr token issued & unblinded by Go backend/internal/crypto
    let go_blind_token = decode_hex::<64>(
        "7e7cf36cfc96691aea3cd38dfd260b1643065a8db00f771092cfe11ae3980561\
         dd2ef9a28f51b93e5aed7f49e63442340eb26496ef75b6270a02d66154091a01",
    );

    // 1. Deterministic epoch public key derivation must match Go bit-for-bit
    let rust_issuer = IssuerKeypair::from_seed(EPOCH_ID, seed).expect("from_seed");
    assert_eq!(
        rust_issuer.public_key_bytes(),
        go_issuer_pk,
        "Go and Rust Ristretto255 issuer public keys diverged!"
    );

    // 2. Offline public-key verification of the Go-issued 64-byte blind token
    verify_blind_token(EPOCH_ID, &go_issuer_pk, &go_blind_token)
        .expect("Rust morphpq-auth failed to verify Go Control Plane blind token!");

    // 3. RAM-only Edge Node EpochVerifier accepts once and rejects replay
    let mut verifier = EpochVerifier::new(EPOCH_ID, go_issuer_pk, 1024).expect("verifier");
    verifier
        .verify_and_spend(EPOCH_ID, &go_blind_token)
        .expect("first spend must succeed");
    assert_eq!(
        verifier.verify_and_spend(EPOCH_ID, &go_blind_token),
        Err(AuthError::TokenAlreadySpent),
        "double spend must be rejected"
    );
}
