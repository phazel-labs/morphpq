//! Cross-language cryptographic interoperability proof between:
//! - Go Control Plane (`backend/internal/crypto/directory_sign.go` — Ed25519 + CIRCL ML-DSA-87)
//! - Rust Mobile FFI (`morphpq-ffi::verify_signed_directory` — ed25519-dalek + fips204 ML-DSA-87)
//!
//! Ensures the Android/iOS client verifies Go Control Plane signed node directories
//! bit-for-bit with strict AND composition (Zero RSA, Zero unsafe).

#![forbid(unsafe_code)]

use ed25519_dalek::{Signer as EdSigner, SigningKey as EdSigningKey};
use fips204::ml_dsa_87::KG as MlDsa87Kg;
use fips204::traits::{KeyGen, SerDes, Signer as MlDsaSigner};
use morphpq_ffi::{
    directory::DIRECTORY_SIGN_DOMAIN, verify_signed_directory, verify_signed_directory_fresh,
    FfiError,
};

fn decode_hex(s: &str) -> Vec<u8> {
    let s = s.trim();
    assert_eq!(s.len() % 2, 0);
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..b.len()).step_by(2) {
        let hi = (b[i] as char).to_digit(16).expect("hex hi") as u8;
        let lo = (b[i + 1] as char).to_digit(16).expect("hex lo") as u8;
        out.push((hi << 4) | lo);
    }
    out
}

fn load_fixture() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let raw = include_str!("fixtures/go_directory_vector.txt");
    let mut ed_pk = None;
    let mut pq_pk = None;
    let mut ed_sig = None;
    let mut pq_sig = None;
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "ED25519_PK" => ed_pk = Some(decode_hex(v)),
                "MLDSA87_PK" => pq_pk = Some(decode_hex(v)),
                "ED25519_SIG" => ed_sig = Some(decode_hex(v)),
                "MLDSA87_SIG" => pq_sig = Some(decode_hex(v)),
                _ => {}
            }
        }
    }
    (
        ed_pk.expect("ED25519_PK"),
        pq_pk.expect("MLDSA87_PK"),
        ed_sig.expect("ED25519_SIG"),
        pq_sig.expect("MLDSA87_SIG"),
    )
}

#[test]
fn rust_ffi_verifies_go_control_plane_hybrid_ed25519_mldsa87_directory() {
    let (ed_pk, pq_pk, ed_sig, pq_sig) = load_fixture();
    let payload = br#"{"version":1,"suite":"MorphPQ-Suite-1","nodes":[{"node_id":"eu-de-fra-01"}]}"#.to_vec();

    assert_eq!(ed_pk.len(), 32);
    assert_eq!(pq_pk.len(), 2592);
    assert_eq!(ed_sig.len(), 64);
    assert_eq!(pq_sig.len(), 4627);

    // 1. Valid Go Control Plane hybrid signature MUST verify in Rust FFI
    assert!(
        verify_signed_directory(
            ed_pk.clone(),
            pq_pk.clone(),
            payload.clone(),
            ed_sig.clone(),
            pq_sig.clone(),
        ),
        "Rust morphpq-ffi failed to verify Go Control Plane Ed25519 + ML-DSA-87 signature!"
    );

    // 2. Tampering 1 byte of canonical payload MUST fail
    let mut bad_payload = payload.clone();
    bad_payload[10] ^= 0x01;
    assert!(!verify_signed_directory(
        ed_pk.clone(),
        pq_pk.clone(),
        bad_payload,
        ed_sig.clone(),
        pq_sig.clone(),
    ));

    // 3. Tampering 1 bit of Ed25519 signature MUST fail (strict AND)
    let mut bad_ed = ed_sig.clone();
    bad_ed[0] ^= 0x80;
    assert!(!verify_signed_directory(
        ed_pk.clone(),
        pq_pk.clone(),
        payload.clone(),
        bad_ed,
        pq_sig.clone(),
    ));

    // 4. Tampering 1 bit of ML-DSA-87 signature MUST fail (strict AND)
    let mut bad_pq = pq_sig.clone();
    bad_pq[100] ^= 0x01;
    assert!(!verify_signed_directory(
        ed_pk.clone(),
        pq_pk.clone(),
        payload.clone(),
        ed_sig.clone(),
        bad_pq,
    ));

    // 5. Truncated key/signature MUST fail cleanly without panic
    assert!(!verify_signed_directory(
        vec![0u8; 16],
        pq_pk,
        payload,
        ed_sig,
        pq_sig,
    ));
}

fn sign_test_directory(payload: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let ed_sk = EdSigningKey::from_bytes(&[0x33u8; 32]);
    let ed_pk = ed_sk.verifying_key().to_bytes().to_vec();
    let (pq_pk_obj, pq_sk_obj) = MlDsa87Kg::keygen_from_seed(&[0x44u8; 32]);
    let pq_pk = pq_pk_obj.into_bytes().to_vec();

    let mut hasher = blake3::Hasher::new_derive_key(DIRECTORY_SIGN_DOMAIN);
    hasher.update(payload);
    let mut digest = [0u8; 64];
    hasher.finalize_xof().fill(&mut digest);

    let ed_sig = ed_sk.sign(&digest).to_bytes().to_vec();
    let pq_sig = pq_sk_obj
        .try_sign_with_seed(&[0x55u8; 32], &digest, DIRECTORY_SIGN_DOMAIN.as_bytes())
        .expect("ml-dsa-87 deterministic sign")
        .to_vec();
    (ed_pk, pq_pk, ed_sig, pq_sig)
}

#[test]
fn verify_signed_directory_fresh_enforces_serial_expires_at_skew_suite_and_epochs() {
    // 2026-12-08T12:00:00Z = 1796731200, +15m = 2026-12-08T12:15:00Z = 1796732100.
    // 32-byte issuer_pk [0x11; 32] in standard base64 = "ERERERERERERERERERERERERERERERERERERERERERE=".
    let valid_payload = br#"{"version":1,"serial":1796731201,"suite":"MorphPQ-Suite-1","generated_at":"2026-12-08T12:00:00Z","expires_at":"2026-12-08T12:15:00Z","epochs":[{"epoch_id":20261208,"issuer_pk_b64":"ERERERERERERERERERERERERERERERERERERERERERE="}],"nodes":[]}"#;
    let (ed_pk, pq_pk, ed_sig, pq_sig) = sign_test_directory(valid_payload);
    let now_unix = 1_796_731_260u64;

    // 1. Valid fresh directory passes and extracts exact serial, timestamps, and 32-byte epoch key!
    let info = verify_signed_directory_fresh(
        ed_pk.clone(),
        pq_pk.clone(),
        valid_payload.to_vec(),
        ed_sig.clone(),
        pq_sig.clone(),
        1_796_731_201,
        now_unix,
    )
    .expect("valid fresh directory must pass");
    assert_eq!(info.serial, 1_796_731_201);
    assert_eq!(info.generated_at_unix, 1_796_731_200);
    assert_eq!(info.expires_at_unix, 1_796_732_100);
    assert_eq!(info.epochs.len(), 1);
    assert_eq!(info.epochs[0].epoch_id, 20261208);
    assert_eq!(info.epochs[0].issuer_pk, vec![0x11u8; 32]);

    // 2. Rollback (serial < min_serial) MUST fail closed!
    let rollback_err = verify_signed_directory_fresh(
        ed_pk.clone(),
        pq_pk.clone(),
        valid_payload.to_vec(),
        ed_sig.clone(),
        pq_sig.clone(),
        1_796_731_202,
        now_unix,
    )
    .expect_err("rollback serial must fail");
    assert_eq!(
        rollback_err,
        FfiError::CryptoRejected {
            detail: "directory_serial_rollback".to_string()
        }
    );

    // 3. Stale/expired directory (now_unix > expires_at_unix) MUST fail closed!
    let expired_err = verify_signed_directory_fresh(
        ed_pk.clone(),
        pq_pk.clone(),
        valid_payload.to_vec(),
        ed_sig.clone(),
        pq_sig.clone(),
        0,
        1_796_732_101,
    )
    .expect_err("expired directory must fail");
    assert_eq!(
        expired_err,
        FfiError::CryptoRejected {
            detail: "directory_expired".to_string()
        }
    );

    // 4. Future generated_at (> now_unix + 300s) MUST fail closed!
    let future_err = verify_signed_directory_fresh(
        ed_pk,
        pq_pk,
        valid_payload.to_vec(),
        ed_sig,
        pq_sig,
        0,
        1_796_730_800,
    )
    .expect_err("future generated_at beyond 300s skew must fail");
    assert_eq!(
        future_err,
        FfiError::CryptoRejected {
            detail: "directory_future_timestamp".to_string()
        }
    );

    // 5. Window > 24h (86,400s) MUST fail closed even with a valid signature!
    let wide_payload = br#"{"version":1,"serial":1796731205,"suite":"MorphPQ-Suite-1","generated_at":"2026-12-08T12:00:00Z","expires_at":"2026-12-10T12:00:00Z","epochs":[]}"#;
    let (ed2, pq2, eds2, pqs2) = sign_test_directory(wide_payload);
    let wide_err =
        verify_signed_directory_fresh(ed2, pq2, wide_payload.to_vec(), eds2, pqs2, 0, now_unix)
            .expect_err("window > 24h must fail");
    assert_eq!(
        wide_err,
        FfiError::CryptoRejected {
            detail: "directory_window_too_large".to_string()
        }
    );

    // 6. Wrong suite MUST fail closed even with a valid signature!
    let bad_suite = br#"{"version":1,"serial":1796731206,"suite":"MorphPQ-RSA-Fake","generated_at":"2026-12-08T12:00:00Z","expires_at":"2026-12-08T12:15:00Z","epochs":[]}"#;
    let (ed3, pq3, eds3, pqs3) = sign_test_directory(bad_suite);
    let suite_err =
        verify_signed_directory_fresh(ed3, pq3, bad_suite.to_vec(), eds3, pqs3, 0, now_unix)
            .expect_err("wrong suite must fail");
    assert_eq!(
        suite_err,
        FfiError::CryptoRejected {
            detail: "directory_suite_invalid".to_string()
        }
    );
}
