#![no_main]

use libfuzzer_sys::fuzz_target;
use morphpq_wire::{
    build_tls13_server_hello_flight, compute_ja4_fingerprint, compute_ja4s_fingerprint,
    decode_tls_app_data, encode_tls_app_data, verify_client_hello_split_ech, DecoyTlsProfile,
    KnockReplayCache, ObfsKey, Tls13KnockVerifier, KNOCK_REPLAY_TTL, SERVER_ENC_HANDSHAKE_MIN_LEN,
};
use std::time::{Duration, Instant};

struct DeterministicRng(u64);

impl rand_core::RngCore for DeterministicRng {
    fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl rand_core::CryptoRng for DeterministicRng {}

fuzz_target!(|data: &[u8]| {
    let obfs_key = if data.len() >= 32 {
        let mut k = [0u8; 32];
        k.copy_from_slice(&data[..32]);
        ObfsKey::from_bytes(k)
    } else {
        ObfsKey::from_bytes([0x5A; 32])
    };
    let verifier = Tls13KnockVerifier::with_obfs_key(&obfs_key);

    // 1. Raw untrusted knock (legacy & Split-SNI HPKE ECH), JA4/JA4S, 0x11EC share, & AppData parsing.
    let _ = verifier.verify_client_hello_at(data, 1_750_000_000);
    let _ = verify_client_hello_split_ech(&verifier, data);
    let _ = decode_tls_app_data(data);
    let _ = compute_ja4_fingerprint(data);
    let _ = compute_ja4s_fingerprint(data);
    let _ = morphpq_wire::extract_client_hello_hybrid_key_share(data);
    let _ = morphpq_wire::extract_server_hello_hybrid_key_share(data);
    let _ = DecoyTlsProfile::synthetic_openssl35_default();

    // 2. Structure-aware SNI + full-record knock MAC + X25519MLKEM768 + Split-SNI HPKE ECH + JA4/JA4S.
    if let Ok(sni) = core::str::from_utf8(data) {
        let mut rng = DeterministicRng(0x0102_0304_0506_0708);
        if let Ok(ch) = verifier.build_client_hello(&mut rng, sni, 1_750_000_000) {
            let sid = verifier
                .verify_client_hello_at(&ch, 1_750_000_000)
                .expect("fresh valid knock must pass");
            assert!(morphpq_wire::extract_client_hello_hybrid_key_share(&ch).is_some());
            assert!(compute_ja4_fingerprint(&ch)
                .is_some_and(|j| j.starts_with("t13d1516h2_8daaf6152771_")));

            // Full-record knock MAC covers every byte of ClientHello (SNI, GREASE, padding).
            let mut tampered = ch.clone();
            let idx = (data.first().copied().unwrap_or(0) as usize) % tampered.len();
            tampered[idx] ^= 0x01;
            assert!(verifier.verify_client_hello_at(&tampered, 1_750_000_000).is_none());

            // KnockReplayCache MUST accept once, reject immediate replay, and purge after 90s TTL.
            let mut cache = KnockReplayCache::new(KNOCK_REPLAY_TTL, 16);
            let t0 = Instant::now();
            assert!(cache.check_and_record(&ch, t0));
            assert!(!cache.check_and_record(&ch, t0 + Duration::from_secs(10)));
            assert!(cache.check_and_record(&ch, t0 + KNOCK_REPLAY_TTL + Duration::from_secs(1)));

            // Server encrypted handshake flight MUST meet minimum realistic TLS 1.3 size, 0x11EC share & JA4S.
            let flight = build_tls13_server_hello_flight(&mut rng, &sid);
            assert!(flight.len() >= SERVER_ENC_HANDSHAKE_MIN_LEN);
            let sh_len = u16::from_be_bytes([flight[3], flight[4]]) as usize;
            assert!(
                morphpq_wire::extract_server_hello_hybrid_key_share(&flight[5..5 + sh_len])
                    .is_some()
            );
            assert!(compute_ja4s_fingerprint(&flight[..5 + sh_len])
                .is_some_and(|js| js.starts_with("t130200_1301_")));
            let th = morphpq_wire::compute_shell2_outer_transcript_hash(&ch, &flight[..5 + sh_len]);
            let _ = verifier.derive_x25519_mlkem768_flight_keys(&[0x11; 32], &[0x22; 32], &th);
        }

        let mut rng_ech = DeterministicRng(0x8877_6655_4433_2211);
        if let Ok((ch_ech, _)) = verifier.build_client_hello_split_ech_with_hybrid_secret(
            &mut rng_ech,
            sni,
            None,
            1_750_000_000,
        ) {
            assert!(verifier.verify_client_hello_at(&ch_ech, 1_750_000_000).is_some());
            assert!(verify_client_hello_split_ech(&verifier, &ch_ech).is_some());
        }
    }

    if !data.is_empty() && data.len() <= 16_384 {
        if let Ok(rec) = encode_tls_app_data(data) {
            let decoded = decode_tls_app_data(&rec).expect("valid TLS AppData must decode");
            assert_eq!(decoded, data);
        }
    }
});
