// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-MorphPQ-Commercial

//! Deterministic Cross-Platform Adversarial Parser Fuzzing Suite (`#![forbid(unsafe_code)]`).
//!
//! Exercises 25,000+ mutated, truncated, bit-flipped, out-of-order, smuggling, and
//! memory-flooding inputs across all untrusted MorphPQ network parsers:
//! 1. `ReassemblyRing` (zero-alloc pre-MAC rejection, slot/RAM ceilings, TTL expiry, conflicting duplicates)
//! 2. Shell 1 `QuicV1Mask` (RFC 9000 Short Header validation, wire-tag tamper, round-trip)
//! 3. Shell 2 `Tls13KnockVerifier` + `decode_tls_app_data` (constant-time knock tamper, SNI injection)
//! 4. Shell 3 HTTP/1.1 Upgrade & RFC 6455 WebSocket (request smuggling, non-minimal lengths, masking)
//! 5. `morphpq-core` & `morphpq-auth` (`AuthPayload`, `ServerMeta`, `CookieReply`, `Blind-Schnorr`,
//!    `open_transport_packet`, `PaddingProfile` overflow safety, `ReplayWindow` extremes)

#![forbid(unsafe_code)]

use morphpq_auth::{
    encode_epoch_shard, verify_blind_token, verify_node_bound_blind_token, ClientBlindSession,
    EpochVerifier, IssuerKeypair, BLIND_TOKEN_LEN,
};
use morphpq_core::{
    fragment_handshake, open_transport_packet, parse_handshake_fragment,
    seal_path_challenge_probe, seal_transport_packet, server_respond, server_respond_with_psk,
    verify_direct_psk, AuthPayload, ClientHandshake, MorphError, PaddingProfile, ReplayWindow,
    ServerMeta, ServerPublicBundle, StaticServerKeypair, AUTH_MODE_DIRECT_PSK,
    AUTH_MODE_DIRECT_PSK_MUTUAL, AUTH_MODE_VOPRF_BOUND, AUTH_PAYLOAD_LEN, CLIENT_FRAG_COUNT,
    CLIENT_HELLO_LEN, FRAME_FLAG_PATH_CHALLENGE, MTU_SAFE_PAD_CEILING, SERVER_FRAG_COUNT,
    SERVER_HELLO_LEN, SERVER_META_LEN, TRANSPORT_OVERHEAD, WIRE_CLIENT_FRAG, WIRE_SERVER_FRAG,
};
use morphpq_wire::{
    build_http_upgrade_request, build_http_upgrade_response, build_tls13_server_hello_flight,
    compute_cookie_mac2, compute_ja4_fingerprint, compute_shell2_outer_transcript_hash,
    decode_tls_app_data, decode_ws_binary_frame, decrypt_cookie_reply,
    decrypt_cookie_reply_with_obfs, decrypt_rfc9001_initial, derive_rfc9001_initial_secrets,
    encode_tls_app_data, encode_ws_binary_frame, extract_client_hello_hybrid_key_share,
    extract_server_hello_hybrid_key_share, parse_http_upgrade_request,
    verify_http_upgrade_response, CookieGenerator, KnockReplayCache, ObfsKey, QuicV1Mask,
    RawUdpShell, ReassemblyRing, ShellId, Tls13KnockVerifier, WireError, WssEndpointTarget,
    WssFrameStream, WssReadEvent, COOKIE_REPLY_LEN, DEFAULT_TTL, KNOCK_REPLAY_TTL,
    MAX_CONSECUTIVE_PINGS, MAX_WS_CONTROL_PAYLOAD_LEN, QUIC_CLIENT_INITIAL_MIN_DATAGRAM,
    QUIC_HANDSHAKE_MTU_CEILING,
};
use rand_core::{CryptoRng, RngCore};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

/// Deterministic SplitMix64 PRNG so every fuzz run is 100% reproducible across OSes and CI.
struct FuzzRng {
    state: u64,
}

impl FuzzRng {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64_inner(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        if upper == 0 {
            return 0;
        }
        (self.next_u64_inner() as usize) % upper
    }

    fn random_vec(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.gen_range(max_len + 1);
        let mut out = vec![0u8; len];
        self.fill_bytes(&mut out);
        out
    }

    fn mutate(&mut self, base: &[u8]) -> Vec<u8> {
        let mut out = base.to_vec();
        let mode = self.gen_range(6);
        match mode {
            0 if !out.is_empty() => {
                // Single or multi bit flip
                let flips = 1 + self.gen_range(4);
                for _ in 0..flips {
                    let idx = self.gen_range(out.len());
                    let bit = 1u8 << self.gen_range(8);
                    out[idx] ^= bit;
                }
            }
            1 if !out.is_empty() => {
                // Truncation
                let new_len = self.gen_range(out.len());
                out.truncate(new_len);
            }
            2 => {
                // Append garbage bytes
                let extra = 1 + self.gen_range(64);
                let start = out.len();
                out.resize(start + extra, 0);
                self.fill_bytes(&mut out[start..]);
            }
            3 if !out.is_empty() => {
                // Interesting boundary byte overwrite
                const BOUNDARY: &[u8] = &[0x00, 0x01, 0x7F, 0x80, 0xFE, 0xFF, b'\r', b'\n', b':'];
                let idx = self.gen_range(out.len());
                out[idx] = BOUNDARY[self.gen_range(BOUNDARY.len())];
            }
            4 if out.len() >= 4 => {
                // Splice / duplicate sub-slice
                let a = self.gen_range(out.len());
                let b = self.gen_range(out.len());
                let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
                let slice = out[lo..hi].to_vec();
                let pos = self.gen_range(out.len() + 1);
                out.splice(pos..pos, slice);
            }
            _ => {
                // Pure random payload
                out = self.random_vec(2048);
            }
        }
        out
    }
}

impl RngCore for FuzzRng {
    fn next_u32(&mut self) -> u32 {
        (self.next_u64_inner() >> 32) as u32
    }
    fn next_u64(&mut self) -> u64 {
        self.next_u64_inner()
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(8) {
            let v = self.next_u64_inner().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for FuzzRng {}

#[test]
fn fuzz_reassembly_ring_6000_adversarial_inputs_and_flood_bounds() {
    let mut rng = FuzzRng::new(0xFA13_0001);
    let kp = StaticServerKeypair::generate(&mut rng).expect("keygen");
    let bundle = kp.public_bundle();

    let max_slots = 32usize;
    let max_ram = 128 * 1024usize;
    let mut ring = ReassemblyRing::with_config(
        &bundle,
        max_slots,
        max_ram,
        DEFAULT_TTL,
        Some(WIRE_CLIENT_FRAG),
    );
    let base = Instant::now();

    // Seed valid fragments to mutate from.
    let valid_payload = vec![0xA5u8; CLIENT_HELLO_LEN];
    let hid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let valid_frags =
        fragment_handshake(&bundle, WIRE_CLIENT_FRAG, &hid, &valid_payload, CLIENT_FRAG_COUNT)
            .expect("valid fragmentation");

    // 1. 4,000 random / mutated untrusted datagrams MUST fail pre-MAC with zero slots allocated.
    for i in 0..4_000usize {
        let raw = if i % 2 == 0 {
            rng.random_vec(1_600)
        } else {
            let base_frag = &valid_frags[i % valid_frags.len()];
            let mut mutated = rng.mutate(base_frag);
            if mutated == *base_frag {
                mutated[0] ^= 0x01;
            }
            mutated
        };
        let res = ring.insert_at(&raw, base + Duration::from_millis(i as u64));
        assert!(
            res.is_err(),
            "forged/mutated fragment unexpectedly passed MAC at iter {i}"
        );
        assert_eq!(ring.active_slots(), 0);
        assert_eq!(ring.buffered_payload_bytes(), 0);
    }

    // 2. 2,000 valid-MAC partial-handshake flood frames (simulating distributed MAC1 holders)
    // MUST never exceed `max_slots` or `max_ram`.
    for i in 0..2_000u64 {
        let mut flood_hid = [0u8; 8];
        flood_hid.copy_from_slice(&i.to_le_bytes());
        let frags = fragment_handshake(
            &bundle,
            WIRE_CLIENT_FRAG,
            &flood_hid,
            &valid_payload,
            CLIENT_FRAG_COUNT,
        )
        .expect("flood fragment");
        let now = base + Duration::from_millis(i * 3);
        let res = ring.insert_at(&frags[0], now).expect("valid partial insert");
        assert!(res.is_none());
        assert!(ring.active_slots() <= max_slots);
        assert!(ring.buffered_payload_bytes() <= max_ram);
    }

    // 3. After TTL expires, purging reclaims 100% of slots and payload RAM.
    ring.purge_expired(base + Duration::from_secs(30));
    assert_eq!(ring.active_slots(), 0);
    assert_eq!(ring.buffered_payload_bytes(), 0);
}

#[test]
fn fuzz_shell1_quic_mask_5000_mutations_and_roundtrips() {
    let mut rng = FuzzRng::new(0xFA13_0002);
    let bundle = StaticServerKeypair::generate(&mut rng)
        .expect("keygen")
        .public_bundle();
    let mask = QuicV1Mask::new(&bundle);
    let raw_shell = RawUdpShell::new();

    let seed_frame = vec![0x5Cu8; 1_122];
    let valid_wrapped = mask.wrap(&seed_frame).expect("valid shell1 wrap");

    for i in 0..5_000usize {
        let input = match i % 4 {
            0 => rng.random_vec(2_048),
            1 => {
                let mut m = rng.mutate(&valid_wrapped);
                if m == valid_wrapped {
                    let pos = i % m.len();
                    m[pos] ^= 0x80;
                }
                m
            }
            2 => {
                // Force valid RFC 9000 Short Header prefix + random body
                let mut d = rng.random_vec(1_500);
                if !d.is_empty() {
                    d[0] = (d[0] & 0x3F) | 0x40;
                }
                d
            }
            _ => {
                // Valid roundtrip across arbitrary payload sizes (1..1400 B)
                let len = 1 + rng.gen_range(1_400);
                let mut payload = vec![0u8; len];
                rng.fill_bytes(&mut payload);
                let wrapped = mask.wrap(&payload).expect("wrap");
                assert_eq!(wrapped[0] & 0xC0, 0x40);
                let (dcid, unwrapped) = mask.unwrap(&wrapped).expect("unwrap");
                assert_eq!(unwrapped, payload);
                assert_eq!(QuicV1Mask::peek_dcid(&wrapped), Some(dcid));
                let _ = raw_shell.unwrap(&payload);
                continue;
            }
        };

        let _ = QuicV1Mask::peek_dcid(&input);
        assert_eq!(
            mask.unwrap(&input),
            Err(WireError::SilentDrop),
            "tampered Shell 1 datagram passed verification at iter {i}"
        );
    }
}

#[test]
fn fuzz_shell2_tls13_knock_and_appdata_5000_mutations() {
    let mut rng = FuzzRng::new(0xFA13_0003);
    let bundle = StaticServerKeypair::generate(&mut rng)
        .expect("keygen")
        .public_bundle();
    let verifier = Tls13KnockVerifier::new(&bundle);
    let now_unix = 1_750_000_000u64;

    let valid_ch = verifier
        .build_client_hello(&mut rng, "cdn.cloudflare.net", now_unix)
        .expect("valid TLS 1.3 ClientHello");
    assert!(verifier.verify_client_hello_at(&valid_ch, now_unix).is_some());

    let valid_app = encode_tls_app_data(&[0x42u8; 256]).expect("valid AppData");
    assert_eq!(decode_tls_app_data(&valid_app).expect("decode").len(), 256);

    // Malformed / injection SNI values MUST be rejected.
    for bad_sni in [
        "",
        "bad host",
        "evil.com\r\nX-Injected: 1",
        "bad\0null.com",
        &"a".repeat(256),
    ] {
        assert!(verifier
            .build_client_hello(&mut rng, bad_sni, now_unix)
            .is_err());
    }

    for i in 0..5_000usize {
        // Tamper ClientHello knock bytes (random, mutated, or expired bucket).
        let candidate_ch = if i % 3 == 0 {
            rng.random_vec(1_024)
        } else {
            let mut m = rng.mutate(&valid_ch);
            // Flip within authenticated knock region [0..76] if still equal to valid_ch
            if m.len() >= 76 && m[..76] == valid_ch[..76] {
                let idx = 11 + (i % 65);
                m[idx] ^= 0x01;
            }
            m
        };
        // Full-ClientHello MAC covers the ENTIRE record (`AUD-04`); any mutation inside
        // `[0..valid_ch.len()]` (including SNI, ciphers, key_share, extensions) MUST fail!
        let verified = verifier.verify_client_hello_at(&candidate_ch, now_unix);
        if candidate_ch.get(..valid_ch.len()) != Some(valid_ch.as_slice()) {
            assert!(
                verified.is_none(),
                "forged/mutated TLS 1.3 knock accepted at iter {i}"
            );
        }

        // Expired timestamp (> +-1 bucket = > 60s away) MUST reject valid ClientHello.
        if i == 0 {
            assert!(verifier
                .verify_client_hello_at(&valid_ch, now_unix + 90)
                .is_none());
            assert!(verifier
                .verify_client_hello_at(&valid_ch, now_unix - 90)
                .is_none());
        }

        // Fuzz AppData record parser.
        let candidate_app = if i % 2 == 0 {
            rng.random_vec(2_048)
        } else {
            rng.mutate(&valid_app)
        };
        let _ = decode_tls_app_data(&candidate_app);
    }
}

#[test]
fn fuzz_shell3_http_upgrade_smuggling_and_rfc6455_5000_mutations() {
    let mut rng = FuzzRng::new(0xFA13_0004);
    let ws_key = "dGhlIHNhbXBsZSBub25jZQ==";
    let valid_req =
        build_http_upgrade_request("edge.morphpq.org", "/ws/v1", ws_key).expect("valid req");
    let valid_resp = build_http_upgrade_response(ws_key);
    assert!(parse_http_upgrade_request(&valid_req).is_ok());
    assert!(verify_http_upgrade_response(&valid_resp, ws_key).is_ok());

    // Explicit HTTP smuggling & truncation regressions hardened in Faz 1.3:
    let truncated_req = b"GET /ws HTTP/1.1\r\nHost: a.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: abc\r\nSec-WebSocket-Version: 13";
    assert_eq!(
        parse_http_upgrade_request(truncated_req),
        Err(WireError::SilentDrop)
    );

    let duplicate_host_req = b"GET /ws HTTP/1.1\r\nHost: a.com\r\nHost: evil.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: abc\r\nSec-WebSocket-Version: 13\r\n\r\n";
    assert_eq!(
        parse_http_upgrade_request(duplicate_host_req),
        Err(WireError::SilentDrop)
    );

    let duplicate_accept_resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\nSec-WebSocket-Accept: {}\r\n\r\n",
        morphpq_wire::compute_ws_accept_key(ws_key),
        morphpq_wire::compute_ws_accept_key(ws_key)
    );
    assert_eq!(
        verify_http_upgrade_response(duplicate_accept_resp.as_bytes(), ws_key),
        Err(WireError::SilentDrop)
    );

    // Explicit RFC 6455 non-minimal payload length encodings MUST be rejected (`SilentDrop`):
    // len7 = 126 with 16-bit len = 5 (< 126)
    let non_minimal_16 = [0x82u8, 126, 0x00, 0x05, 1, 2, 3, 4, 5];
    assert_eq!(
        decode_ws_binary_frame(&non_minimal_16, false),
        Err(WireError::SilentDrop)
    );
    // len7 = 127 with 64-bit len = 200 (<= 65535)
    let mut non_minimal_64 = vec![0x82u8, 127, 0, 0, 0, 0, 0, 0, 0x00, 0xC8];
    non_minimal_64.resize(10 + 200, 0xAA);
    assert_eq!(
        decode_ws_binary_frame(&non_minimal_64, false),
        Err(WireError::SilentDrop)
    );
    // len7 = 127 with MSB set (bit 63 = 1)
    let msb_set_64 = [0x82u8, 127, 0x80, 0, 0, 0, 0, 1, 0, 0];
    assert_eq!(
        decode_ws_binary_frame(&msb_set_64, false),
        Err(WireError::SilentDrop)
    );

    let valid_frame = encode_ws_binary_frame(&[0x77u8; 300], Some([1, 2, 3, 4])).expect("ws");

    for i in 0..5_000usize {
        let mut_req = if i % 2 == 0 {
            rng.random_vec(1_024)
        } else {
            rng.mutate(&valid_req)
        };
        let _ = parse_http_upgrade_request(&mut_req);

        let mut_resp = if i % 2 == 0 {
            rng.random_vec(512)
        } else {
            rng.mutate(&valid_resp)
        };
        let _ = verify_http_upgrade_response(&mut_resp, ws_key);

        let mut_frame = if i % 2 == 0 {
            rng.random_vec(1_024)
        } else {
            rng.mutate(&valid_frame)
        };
        let _ = decode_ws_binary_frame(&mut_frame, true);
        let _ = decode_ws_binary_frame(&mut_frame, false);
    }
}

#[test]
fn fuzz_core_auth_cookie_padding_and_replay_5000_mutations() {
    let mut rng = FuzzRng::new(0xFA13_0005);
    let kp = StaticServerKeypair::generate(&mut rng).expect("keygen");
    let bundle = kp.public_bundle();
    let issuer = IssuerKeypair::generate(&mut rng, 42);
    let issuer_pk = issuer.public_key_bytes();
    let mut verifier = EpochVerifier::new(42, issuer_pk, 256).expect("verifier");

    // Issue one authentic Blind-Schnorr token and confirm it verifies once and rejects replay.
    let (nonce, r_bytes) = issuer.start_signing(&mut rng).expect("start signing");
    let (blind_sess, c_bytes) =
        ClientBlindSession::blind(&mut rng, 42, &issuer_pk, &r_bytes).expect("blind");
    let s_bytes = issuer.sign_blinded(nonce, c_bytes).expect("sign");
    let valid_token = blind_sess.unblind_and_verify(&s_bytes).expect("unblind");
    assert!(verify_blind_token(42, &issuer_pk, valid_token.as_bytes()).is_ok());

    // Build a valid CookieReply + transport packet for mutation bases.
    let mut cookie_gen = CookieGenerator::new(&mut rng, &bundle);
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)), 54321);
    let hid = [0xAA; 8];
    let mac1 = [0xBB; 16];
    let valid_cookie_reply = cookie_gen
        .build_cookie_reply(&mut rng, peer, &hid, &mac1, Instant::now())
        .expect("cookie reply");
    assert_eq!(valid_cookie_reply.len(), COOKIE_REPLY_LEN);

    let key = [0x33u8; 32];
    let hp_key = [0x55u8; 32];
    let sid = [0x44u8; 8];
    let valid_pkt = seal_transport_packet(
        &mut rng,
        &key,
        &hp_key,
        &sid,
        7,
        0,
        b"morphpq-fuzz-payload",
        PaddingProfile::MaxPrivacy,
    )
    .expect("seal");

    // Explicit overflow-safety regression for `PaddingProfile::target_padded_len` (Faz 1.3):
    for edge in [
        0usize,
        1,
        63,
        64,
        255,
        256,
        1200,
        u16::MAX as usize,
        usize::MAX - 63,
        usize::MAX - 1,
        usize::MAX,
    ] {
        for profile in [
            PaddingProfile::Gaming,
            PaddingProfile::Balanced,
            PaddingProfile::MaxPrivacy,
        ] {
            let padded = profile.target_padded_len(edge);
            assert!(padded >= edge);
        }
    }

    // Extreme counter replay window stress (0, u64::MAX - 10, u64::MAX, duplicates).
    let mut rw = ReplayWindow::new();
    for ctr in [
        0u64,
        1,
        2047,
        2048,
        u64::MAX - 10,
        u64::MAX - 2050,
        u64::MAX - 5,
        u64::MAX,
        u64::MAX,
    ] {
        let _ = rw.check_and_record(ctr);
    }

    for i in 0..5_000usize {
        let raw = rng.random_vec(256);

        // AuthPayload / ServerMeta / ServerPublicBundle length, reserved-zero, & decode fuzzing
        let ap = AuthPayload::from_bytes(&raw);
        assert_eq!(ap.is_ok(), raw.len() == AUTH_PAYLOAD_LEN && raw[14..16] == [0, 0]);
        let sm = ServerMeta::from_bytes(&raw);
        assert_eq!(sm.is_ok(), raw.len() == SERVER_META_LEN && raw[36..40] == [0; 4]);
        let _ = ServerPublicBundle::from_bytes(&raw);
        let _ = parse_handshake_fragment(&bundle, &raw);

        // Tampered CookieReply MUST fail authentication
        let mut mut_cookie = rng.mutate(&valid_cookie_reply);
        if mut_cookie == valid_cookie_reply {
            mut_cookie[i % COOKIE_REPLY_LEN] ^= 0x01;
        }
        assert_eq!(
            decrypt_cookie_reply(&bundle, &hid, &mac1, &mut_cookie),
            Err(WireError::SilentDrop)
        );

        // Tampered transport packet MUST fail authentication
        let mut mut_pkt = rng.mutate(&valid_pkt);
        if mut_pkt == valid_pkt {
            let idx = i % mut_pkt.len();
            mut_pkt[idx] ^= 0x01;
        }
        assert!(open_transport_packet(&key, &hp_key, &sid, &mut_pkt).is_err());

        // Forged / mutated 64-byte Blind-Schnorr tokens MUST never pass verification
        // (1,000 full Ristretto255 verifications keep debug CI runs fast while hitting all paths).
        if i < 1_000 {
            let mut forged_tok = [0u8; BLIND_TOKEN_LEN];
            if i % 2 == 0 {
                rng.fill_bytes(&mut forged_tok);
            } else {
                forged_tok = valid_token.to_bytes();
                forged_tok[i % BLIND_TOKEN_LEN] ^= 0x01;
            }
            assert!(
                verifier.verify_and_spend(42, &forged_tok).is_err(),
                "forged blind token passed at iter {i}"
            );
        }
    }

    // Authentic token still spends exactly once and is rejected on replay.
    assert!(verifier.verify_and_spend(42, valid_token.as_bytes()).is_ok());
    assert!(verifier.verify_and_spend(42, valid_token.as_bytes()).is_err());
}

#[test]
fn structure_aware_reassembly_multi_subnet_conflicts_and_eviction() {
    let mut rng = FuzzRng::new(0xFA13_0006);
    let kp = StaticServerKeypair::generate(&mut rng).expect("keygen");
    let bundle = kp.public_bundle();

    let max_slots = 12usize;
    let max_per_subnet = 3usize;
    let max_ram = 64 * 1024usize;
    let mut ring = ReassemblyRing::with_config(&bundle, max_slots, max_ram, DEFAULT_TTL, None)
        .with_per_subnet_limit(max_per_subnet);
    let base = Instant::now();

    // 1. Conflicting frag_idx payloads sharing the exact same handshake_id MUST tear down the
    //    poisoned slot (`AUD-39`) with SilentDrop, while identical duplicates remain idempotent.
    let conflict_hid = [0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04];
    let payload_a = vec![0xAAu8; CLIENT_HELLO_LEN];
    let payload_b = vec![0xBBu8; CLIENT_HELLO_LEN];
    let frags_a =
        fragment_handshake(&bundle, WIRE_CLIENT_FRAG, &conflict_hid, &payload_a, CLIENT_FRAG_COUNT)
            .expect("frags a");
    let frags_b =
        fragment_handshake(&bundle, WIRE_CLIENT_FRAG, &conflict_hid, &payload_b, CLIENT_FRAG_COUNT)
            .expect("frags b");
    let peer_v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
    assert!(ring
        .insert_from_peer_at(peer_v4, &frags_a[0], base)
        .expect("frag 0")
        .is_none());
    // Identical duplicate frag_idx=0 is idempotent (Ok(None)) and keeps the slot alive.
    assert!(ring
        .insert_from_peer_at(peer_v4, &frags_a[0], base)
        .expect("idempotent dup")
        .is_none());
    // Conflicting duplicate frag_idx=0 tears down the poisoned slot with SilentDrop.
    assert_eq!(
        ring.insert_from_peer_at(peer_v4, &frags_b[0], base),
        Err(WireError::SilentDrop)
    );
    assert_eq!(ring.active_slots(), 0);

    // Fresh handshake completes cleanly after poisoned-slot teardown.
    let clean_hid = [0xCA, 0xFE, 0xBA, 0xBE, 0x01, 0x02, 0x03, 0x04];
    let clean_frags =
        fragment_handshake(&bundle, WIRE_CLIENT_FRAG, &clean_hid, &payload_a, CLIENT_FRAG_COUNT)
            .expect("clean frags");
    assert!(ring.insert_from_peer_at(peer_v4, &clean_frags[0], base).unwrap().is_none());
    assert!(ring.insert_from_peer_at(peer_v4, &clean_frags[1], base).unwrap().is_none());
    let done = ring
        .insert_from_peer_at(peer_v4, &clean_frags[2], base)
        .expect("frag 2")
        .expect("reassembled");
    assert_eq!(done.payload, payload_a);

    // 2. Flood from one IPv4 /24 subnet MUST be capped at max_per_subnet without evicting
    //    innocent IPv4 /24 and IPv6 /48 peers.
    let innocent_v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x0042, 0, 0, 0, 0, 1));
    let innocent_hid = [0x77; 8];
    let innocent_payload = vec![0x33u8; SERVER_HELLO_LEN];
    let innocent_frags = fragment_handshake(
        &bundle,
        WIRE_SERVER_FRAG,
        &innocent_hid,
        &innocent_payload,
        SERVER_FRAG_COUNT,
    )
    .expect("innocent frags");
    assert!(ring
        .insert_from_peer_at(innocent_v6, &innocent_frags[0], base)
        .expect("innocent frag 0")
        .is_none());

    for i in 0..40u32 {
        let mut hid = [0u8; 8];
        hid[..4].copy_from_slice(&i.to_le_bytes());
        let peer = if i % 4 == 0 {
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, (i % 6) as u16, 0, 0, 0, 0, 9))
        } else {
            IpAddr::V4(Ipv4Addr::new(203, 0, (i % 5) as u8, (i as u8).wrapping_mul(3)))
        };
        let frags = fragment_handshake(&bundle, WIRE_CLIENT_FRAG, &hid, &payload_a, CLIENT_FRAG_COUNT)
            .expect("flood frags");
        let now = base + Duration::from_millis(u64::from(i) * 10);
        let _ = ring.insert_from_peer_at(peer, &frags[(i as usize) % 3], now);
        assert!(ring.active_slots() <= max_slots);
        assert!(ring.subnet_active_slots(peer) <= max_per_subnet);
        assert!(ring.buffered_payload_bytes() <= max_ram);
    }

    // Innocent IPv6 /48 slot MUST survive the flood and complete cleanly before TTL expiry!
    let completed_v6 = ring
        .insert_from_peer_at(innocent_v6, &innocent_frags[1], base + Duration::from_millis(500))
        .expect("innocent frag 1")
        .expect("innocent v6 handshake must survive other-subnet flood");
    assert_eq!(completed_v6.payload, innocent_payload);

    // 3. Advancing past TTL (2.0s) MUST purge all stale partial slots.
    let stale_hid = [0xEE; 8];
    let stale_frags =
        fragment_handshake(&bundle, WIRE_CLIENT_FRAG, &stale_hid, &payload_a, CLIENT_FRAG_COUNT)
            .expect("stale frags");
    let _ = ring.insert_from_peer_at(peer_v4, &stale_frags[0], base + Duration::from_secs(5));
    assert_eq!(ring.active_slots(), 1);
}

#[test]
fn structure_aware_post_aead_transport_and_post_mac1_client_hello() {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};

    let mut rng = FuzzRng::new(0xFA13_0007);
    let kp = StaticServerKeypair::generate(&mut rng).expect("keygen");
    let bundle = kp.public_bundle();
    let psk = [0x91u8; 32];

    // 1. Structure-aware post-AEAD inner framing: craft validly encrypted & hp_key-masked packets
    //    whose inner plaintext has malformed length (pt.len() < 3 or 3 + inner_len > pt.len()).
    let key = [0x44u8; 32];
    let hp_key = [0x55u8; 32];
    let sid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let cipher = XChaCha20Poly1305::new((&key).into());

    let craft_valid_aead_pkt = |counter: u64, raw_pt: &[u8]| -> Vec<u8> {
        let ctr_le = counter.to_le_bytes();
        let mut aad = [0u8; 16];
        aad[..8].copy_from_slice(&sid);
        aad[8..16].copy_from_slice(&ctr_le);
        let mut nonce = [0u8; 24];
        nonce[16..24].copy_from_slice(&ctr_le);
        let ct = cipher
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: raw_pt, aad: &aad })
            .expect("encrypt");
        let tag = &ct[ct.len() - 16..];
        let mut h = blake3::Hasher::new_keyed(&hp_key);
        h.update(b"morphpq.v1.hp");
        h.update(&sid);
        h.update(tag);
        let digest = h.finalize();
        let hp_mask = &digest.as_bytes()[..8];
        let mut masked_ctr = [0u8; 8];
        for i in 0..8 {
            masked_ctr[i] = ctr_le[i] ^ hp_mask[i];
        }
        let mut pkt = Vec::with_capacity(16 + ct.len());
        pkt.extend_from_slice(&sid);
        pkt.extend_from_slice(&masked_ctr);
        pkt.extend_from_slice(&ct);
        pkt
    };

    // Valid AEAD + hp_key packet with truncated 2-byte inner plaintext -> SilentDrop!
    let short_pt_pkt = craft_valid_aead_pkt(1, &[0x00, 0x05]);
    assert_eq!(
        open_transport_packet(&key, &hp_key, &sid, &short_pt_pkt),
        Err(MorphError::SilentDrop)
    );
    // Valid AEAD + hp_key packet where inner_len = 500 > available 4 bytes -> SilentDrop!
    let oob_len_pkt = craft_valid_aead_pkt(2, &[0x00, 0xF4, 0x01, 0xAA, 0xBB, 0xCC, 0xDD]);
    assert_eq!(
        open_transport_packet(&key, &hp_key, &sid, &oob_len_pkt),
        Err(MorphError::SilentDrop)
    );
    // Valid AEAD + hp_key packet with wrong hp_key -> SilentDrop!
    let ok_pkt = seal_transport_packet(
        &mut rng,
        &key,
        &hp_key,
        &sid,
        3,
        0x02,
        b"inner-ok",
        PaddingProfile::Balanced,
    )
    .expect("seal");
    let mut wrong_hp = hp_key;
    wrong_hp[31] ^= 0x80;
    assert_eq!(
        open_transport_packet(&key, &wrong_hp, &sid, &ok_pkt),
        Err(MorphError::SilentDrop)
    );
    assert_eq!(
        open_transport_packet(&key, &hp_key, &sid, &ok_pkt).expect("open"),
        (3, 0x03, b"inner-ok".to_vec())
    );

    // 2. Structure-aware post-mac1 ClientHello mutations driving server_respond deep paths:
    let auth = AuthPayload {
        auth_mode: AUTH_MODE_DIRECT_PSK,
        epoch_id: 0,
        client_ts: 1_796_630_000,
        morph_caps: 0x0F,
        credential: [0u8; 64],
        client_sender_idx: [0x22; 8],
    };
    let (_hs, base_ch) =
        ClientHandshake::initiate(&mut rng, bundle.clone(), auth, Some(&psk), None).expect("init");
    let meta = ServerMeta {
        server_session_id: [0x99; 8],
        assigned_tun_v4: [10, 66, 0, 2],
        assigned_tun_v6: [0xfd, 0x70, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
        keepalive_sec: 25,
        active_shell: 0,
        padding_profile: PaddingProfile::Balanced,
        rekey_mb: 512,
    };

    // (a) Small-order all-zero X25519 e_c_pk with VALID mac1 MUST be rejected by was_contributory().
    let mut low_order_ch = base_ch.clone();
    low_order_ch[12..44].fill(0u8);
    let m1 = bundle.compute_mac1(&low_order_ch[..CLIENT_HELLO_LEN - 32]);
    low_order_ch[CLIENT_HELLO_LEN - 32..CLIENT_HELLO_LEN - 16].copy_from_slice(&m1);
    assert_eq!(
        server_respond(&mut rng, &kp, &low_order_ch, meta.clone(), |_, _| Ok(())).err(),
        Some(MorphError::SilentDrop)
    );

    // (b) 256 targeted post-mac1 mutations across prefix [0..4], handshake_id, e_c_pk,
    //     ct_pq_s, and enc_auth_epq MUST all fail cleanly with zero panics.
    for i in 0..256usize {
        let mut ch = base_ch.clone();
        let pos = match i % 5 {
            0 => i % 4,
            1 => 4 + (i % 8),
            2 => 12 + (i % 32),
            3 => 44 + ((i * 19) % 1568),
            _ => 1612 + ((i * 23) % 1672),
        };
        ch[pos] ^= 0x01;
        let recomputed_mac1 = bundle.compute_mac1(&ch[..CLIENT_HELLO_LEN - 32]);
        ch[CLIENT_HELLO_LEN - 32..CLIENT_HELLO_LEN - 16].copy_from_slice(&recomputed_mac1);
        assert!(
            server_respond(&mut rng, &kp, &ch, meta.clone(), |_, _| Ok(())).is_err(),
            "mutated post-mac1 ClientHello unexpectedly succeeded at offset {pos}"
        );
    }

    // (c) Verify KnockReplayCache + rotatable ObfsKey CookieReply integration.
    let obfs = ObfsKey::from_bytes([0x6Du8; 32]);
    let s2 = Tls13KnockVerifier::with_obfs_key(&obfs);
    let ch2 = s2
        .build_client_hello(&mut rng, "edge.morphpq.org", 1_750_000_000)
        .expect("s2 ch");
    let mut kcache = KnockReplayCache::new(KNOCK_REPLAY_TTL, 8);
    let now = Instant::now();
    assert!(kcache.check_and_record(&ch2, now));
    assert!(!kcache.check_and_record(&ch2, now + Duration::from_secs(30)));
    assert!(kcache.check_and_record(&ch2, now + KNOCK_REPLAY_TTL + Duration::from_secs(1)));

    let mut cgen = CookieGenerator::with_obfs_key(&mut rng, &obfs);
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)), 44321);
    let reply = cgen
        .build_cookie_reply(&mut rng, peer, &[0x11; 8], &[0x22; 16], now)
        .expect("cookie reply");
    let cookie = decrypt_cookie_reply_with_obfs(&obfs, &[0x11; 8], &[0x22; 16], &reply)
        .expect("decrypt cookie");
    let _mac2 = compute_cookie_mac2(&cookie, &base_ch[..CLIENT_HELLO_LEN - 16]);
}

#[tokio::test]
async fn structure_aware_shell3_wss_reader_events_and_endpoint_parser() {
    use tokio::io::AsyncWriteExt;

    // 1. WssEndpointTarget::parse adversarial & security-boundary checks.
    assert!(WssEndpointTarget::parse("wss://cdn.morphpq.org/ws", None, "/ws").is_ok());
    assert!(WssEndpointTarget::parse("ws://127.0.0.1:8443/ws", None, "/ws").is_ok());
    assert!(
        WssEndpointTarget::parse("ws://cdn.morphpq.org/ws", None, "/ws").is_err(),
        "non-loopback plaintext ws:// MUST be rejected"
    );
    for bad in [
        "",
        "http://cdn.morphpq.org/ws",
        "wss://",
        "wss://evil.com:99999/ws",
        "wss://[::1/ws",
    ] {
        assert!(
            WssEndpointTarget::parse(bad, None, "/ws").is_err(),
            "malformed endpoint '{bad}' must fail"
        );
    }

    // 2. Async WssFrameReader::read_event & read_frame_with_pong covering PING, CLOSE,
    //    >125 B control frames, fragmented FIN=0 frames, and PING flood rejection.
    let ws_key = "dGhlIHNhbXBsZSBub25jZQ==";
    let upgrade = build_http_upgrade_request("cdn.morphpq.org", "/ws", ws_key).expect("req");

    // Case A: PING -> Binary -> CLOSE sequence.
    {
        let (mut client_io, server_io) = tokio::io::duplex(4096);
        let srv_task = tokio::spawn(async move {
            let (stream, _req) = WssFrameStream::server_handshake(server_io, Some("/ws"))
                .await
                .expect("handshake");
            let (mut reader, _writer) = stream.into_split();
            let ev1 = reader.read_event().await.expect("ping event");
            let ev2 = reader.read_event().await.expect("binary event");
            let ev3 = reader.read_event().await.expect("close event");
            (ev1, ev2, ev3)
        });

        client_io.write_all(&upgrade).await.unwrap();
        // Masked client PING ("hi"), masked Binary ("ok"), masked CLOSE (1000).
        let mask = [0x11, 0x22, 0x33, 0x44];
        let mut ping_frame = vec![0x89u8, 0x80 | 2];
        ping_frame.extend_from_slice(&mask);
        ping_frame.extend_from_slice(&[b'h' ^ mask[0], b'i' ^ mask[1]]);
        let bin_frame = encode_ws_binary_frame(b"ok", Some(mask)).unwrap();
        let mut close_frame = vec![0x88u8, 0x80 | 2];
        close_frame.extend_from_slice(&mask);
        close_frame.extend_from_slice(&[0x03 ^ mask[0], 0xE8 ^ mask[1]]);

        client_io.write_all(&ping_frame).await.unwrap();
        client_io.write_all(&bin_frame).await.unwrap();
        client_io.write_all(&close_frame).await.unwrap();
        client_io.flush().await.unwrap();

        let (ev1, ev2, ev3) = srv_task.await.unwrap();
        assert_eq!(ev1, WssReadEvent::Ping(b"hi".to_vec()));
        assert_eq!(ev2, WssReadEvent::Binary(b"ok".to_vec()));
        assert_eq!(ev3, WssReadEvent::Close(vec![0x03, 0xE8]));
    }

    // Case B: Stray continuation frame (opcode=0x00 without FIN=0 BINARY), fragmented control
    //         frame (FIN=0 PING), and >125 B control frame MUST all be rejected with SilentDrop.
    for bad_frame in [
        // Stray masked continuation frame (FIN=1, opcode=0x00, len=2) with no prior FIN=0 BINARY
        vec![0x80, 0x82, 1, 2, 3, 4, 0xAA, 0xBB],
        // Fragmented masked PING control frame (FIN=0, opcode=0x09, len=2) violates RFC 6455 §5.5
        vec![0x09, 0x82, 1, 2, 3, 4, 0xAA, 0xBB],
        // >125 B masked PING control frame (opcode=0x89, len7=126, len16=126)
        {
            let mut f = vec![0x89, 0x80 | 126, 0x00, (MAX_WS_CONTROL_PAYLOAD_LEN + 1) as u8, 1, 2, 3, 4];
            f.resize(8 + MAX_WS_CONTROL_PAYLOAD_LEN + 1, 0x55);
            f
        },
    ] {
        let (mut client_io, server_io) = tokio::io::duplex(4096);
        let srv_task = tokio::spawn(async move {
            let (stream, _) = WssFrameStream::server_handshake(server_io, Some("/ws"))
                .await
                .expect("handshake");
            let (mut reader, _writer) = stream.into_split();
            reader.read_event().await
        });
        client_io.write_all(&upgrade).await.unwrap();
        client_io.write_all(&bad_frame).await.unwrap();
        client_io.flush().await.unwrap();
        assert_eq!(srv_task.await.unwrap(), Err(WireError::SilentDrop));
    }

    // Case C: Consecutive PING flood exceeding MAX_CONSECUTIVE_PINGS MUST trigger SilentDrop.
    {
        let (mut client_io, server_io) = tokio::io::duplex(8192);
        let srv_task = tokio::spawn(async move {
            let (stream, _) = WssFrameStream::server_handshake(server_io, Some("/ws"))
                .await
                .expect("handshake");
            let (mut reader, writer) = stream.into_split();
            let writer_lock = tokio::sync::Mutex::new(writer);
            reader.read_frame_with_pong(&writer_lock).await
        });
        client_io.write_all(&upgrade).await.unwrap();
        for _ in 0..=(MAX_CONSECUTIVE_PINGS + 1) {
            client_io
                .write_all(&[0x89, 0x80, 0x01, 0x02, 0x03, 0x04])
                .await
                .unwrap();
        }
        client_io.flush().await.unwrap();
        assert_eq!(srv_task.await.unwrap(), Err(WireError::SilentDrop));
    }
}

#[test]
fn deterministic_blind_schnorr_and_cookie_conformance_vector() {
    struct Blake3Drbg {
        seed: [u8; 32],
        counter: u64,
    }
    impl Blake3Drbg {
        fn new(label: &[u8]) -> Self {
            Self {
                seed: *blake3::hash(label).as_bytes(),
                counter: 0,
            }
        }
    }
    impl RngCore for Blake3Drbg {
        fn next_u32(&mut self) -> u32 {
            let mut b = [0u8; 4];
            self.fill_bytes(&mut b);
            u32::from_le_bytes(b)
        }
        fn next_u64(&mut self) -> u64 {
            let mut b = [0u8; 8];
            self.fill_bytes(&mut b);
            u64::from_le_bytes(b)
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            let mut h = blake3::Hasher::new_keyed(&self.seed);
            h.update(&self.counter.to_le_bytes());
            self.counter += 1;
            h.finalize_xof().fill(dest);
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }
    impl CryptoRng for Blake3Drbg {}

    let epoch_id = 20_794u32;
    let issuer = IssuerKeypair::from_seed(epoch_id, [0x77; 32]).expect("issuer seed");
    let issuer_pk = issuer.public_key_bytes();
    let mut issuer_rng = Blake3Drbg::new(b"morphpq-v1-test-vector-blind-issuer");
    let mut client_rng = Blake3Drbg::new(b"morphpq-v1-test-vector-blind-client");

    let (nonce, r_bytes) = issuer.start_signing(&mut issuer_rng).expect("start");
    let (sess, blinded_c) =
        ClientBlindSession::blind(&mut client_rng, epoch_id, &issuer_pk, &r_bytes).expect("blind");
    let s_bytes = issuer.sign_blinded(nonce, blinded_c).expect("sign");
    let token = sess.unblind_and_verify(&s_bytes).expect("unblind");
    assert!(verify_blind_token(epoch_id, &issuer_pk, token.as_bytes()).is_ok());

    let mut bad_tok = token.to_bytes();
    bad_tok[0] ^= 0x01;
    assert!(verify_blind_token(epoch_id, &issuer_pk, &bad_tok).is_err());

    let to_hex = |b: &[u8]| -> String { b.iter().map(|x| format!("{x:02x}")).collect() };
    assert_eq!(
        to_hex(&issuer_pk),
        "62fa8813a0f4499014f2d68a19179dfb88a0914b84bc44086b9abbd06ddd3d59"
    );
    assert_eq!(
        to_hex(token.as_bytes()),
        "3c07f405cf500b1fd4d8c437444560af4fe95f2dbb353050ebbeb7de3abb4e6d857b4cacd00f05c96a829feab9fb3ba8865f01a9cae40172a88145d033501c08"
    );

    // Cross-verify the deterministic CookieReply vector in suite1_vectors.json bit-for-bit!
    let from_hex = |s: &str| -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    };
    let obfs = ObfsKey::from_bytes([0x55u8; 32]);
    let hid: [u8; 8] = from_hex("d61b090e3b81ab48").try_into().unwrap();
    let mac1: [u8; 16] = from_hex("1b57709c70176cd1cb0ae25e58efc2d7").try_into().unwrap();
    let cookie_reply = from_hex(
        "03000000d61b090e3b81ab48424242424242424242424242424242424242424242424242ed283d61f89fd5947a1d9b6d0eedb6d6079960ca8ebee3a5281c53646bac7f4f176f965d9cf95770",
    );
    let decrypted_cookie = decrypt_cookie_reply_with_obfs(&obfs, &hid, &mac1, &cookie_reply)
        .expect("suite1_vectors.json CookieReply MUST decrypt via morphpq-wire");
    assert_eq!(to_hex(&decrypted_cookie), "da8f533731ac8c54759ecadf743c8e99");
}

#[test]
fn esik4_conformance_vectors_cross_shell_transcript_binding_and_x25519mlkem768_anti_downgrade() {
    struct Blake3Drbg {
        seed: [u8; 32],
        counter: u64,
    }
    impl Blake3Drbg {
        fn new(label: &[u8]) -> Self {
            Self {
                seed: *blake3::hash(label).as_bytes(),
                counter: 0,
            }
        }
    }
    impl RngCore for Blake3Drbg {
        fn next_u32(&mut self) -> u32 {
            let mut b = [0u8; 4];
            self.fill_bytes(&mut b);
            u32::from_le_bytes(b)
        }
        fn next_u64(&mut self) -> u64 {
            let mut b = [0u8; 8];
            self.fill_bytes(&mut b);
            u64::from_le_bytes(b)
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            let mut h = blake3::Hasher::new_keyed(&self.seed);
            h.update(&self.counter.to_le_bytes());
            self.counter += 1;
            h.finalize_xof().fill(dest);
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }
    impl CryptoRng for Blake3Drbg {}
    let to_hex = |b: &[u8]| -> String { b.iter().map(|x| format!("{x:02x}")).collect() };

    // 1. Canonical Suite-1 ServerPublicBundle from suite1_vectors.json seeds.
    let server_kp = StaticServerKeypair::from_seed([0x11; 32], [0x22; 32], [0x33; 32]);
    let bundle = server_kp.public_bundle();
    let bundle_digest = bundle.blake3_digest();
    assert_eq!(
        to_hex(&bundle_digest),
        "10a14c20dd3388924cd8b63b0d2c03dfc43f637dc92eb64ac8f741f85f387019"
    );

    // 2. Direct-PSK-Mutual (0x03) strict Shell 1 transcript binding & cross-shell anti-downgrade.
    let psk = [0xAAu8; 32];
    let client_ts = 1_796_630_000u64;
    let shell1_caps =
        AuthPayload::encode_morph_caps_for_shell(ShellId::QuicV1Mask.as_u8(), PaddingProfile::Balanced)
            .expect("shell 1 caps");
    assert_eq!(shell1_caps, 0x12);
    let mut c_rng_psk = Blake3Drbg::new(b"morphpq-v1-test-vector-psk-mutual-shell1-client");
    let mut s_rng_psk = Blake3Drbg::new(b"morphpq-v1-test-vector-psk-mutual-shell1-server");
    let auth_psk_s1 = AuthPayload {
        auth_mode: AUTH_MODE_DIRECT_PSK_MUTUAL,
        epoch_id: 0,
        client_ts,
        morph_caps: shell1_caps,
        credential: [0u8; 64],
        client_sender_idx: [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80],
    };
    let (chs_s1, ch_s1) =
        ClientHandshake::initiate(&mut c_rng_psk, bundle.clone(), auth_psk_s1, Some(&psk), None)
            .expect("initiate mutual psk shell1");

    // Relaying this Shell 1 ClientHello onto Shell 0, Shell 2, or Shell 3 MUST fail AuthRejected!
    for wrong_shell in [ShellId::RawUdp, ShellId::Tls13Decoy, ShellId::WssCdn] {
        let err = server_respond_with_psk(&mut s_rng_psk, &server_kp, &ch_s1, Some(&psk), |a, h3| {
            a.validate_for_shell(wrong_shell.as_u8())?;
            verify_direct_psk(&psk, a, h3)?;
            Ok(ServerMeta {
                server_session_id: [0x11; 8],
                assigned_tun_v4: [10, 66, 0, 2],
                assigned_tun_v6: [0xfd, 0x70, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
                keepalive_sec: 25,
                active_shell: wrong_shell.as_u8(),
                padding_profile: PaddingProfile::Balanced,
                rekey_mb: 512,
            })
        })
        .err()
        .expect("cross-shell MITM relay MUST be rejected");
        assert_eq!(err, MorphError::AuthRejected);
    }

    // If a rogue/downgrading server replies with ServerMeta.active_shell != 1, client rejects
    // non-destructively while keeping ClientHandshake intact for the genuine Shell 1 reply!
    let mut s_rng_bad = Blake3Drbg::new(b"morphpq-v1-test-vector-psk-mutual-shell1-bad-srv");
    let (_a_bad, _m_bad, sh_wrong_shell, _k_bad) =
        server_respond_with_psk(&mut s_rng_bad, &server_kp, &ch_s1, Some(&psk), |a, h3| {
            verify_direct_psk(&psk, a, h3)?;
            Ok(ServerMeta {
                server_session_id: [0x11; 8],
                assigned_tun_v4: [10, 66, 0, 2],
                assigned_tun_v6: [0xfd, 0x70, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
                keepalive_sec: 25,
                active_shell: ShellId::RawUdp.as_u8(),
                padding_profile: PaddingProfile::Balanced,
                rekey_mb: 512,
            })
        })
        .expect("server_respond wrong active_shell");
    assert_eq!(
        chs_s1
            .try_finalize_for_shell(&sh_wrong_shell, ShellId::QuicV1Mask.as_u8())
            .err(),
        Some(MorphError::SilentDrop)
    );

    // Authentic Shell 1 ServerHello succeeds and derives identical mutual-PSK PQ-FS session keys.
    let mut s_rng_psk_ok = Blake3Drbg::new(b"morphpq-v1-test-vector-psk-mutual-shell1-server");
    let (_rx_a, _rx_m, sh_s1, s_keys_s1) =
        server_respond_with_psk(&mut s_rng_psk_ok, &server_kp, &ch_s1, Some(&psk), |a, h3| {
            let prof = a.validate_for_shell(ShellId::QuicV1Mask.as_u8())?;
            assert_eq!(prof, PaddingProfile::Balanced);
            verify_direct_psk(&psk, a, h3)?;
            Ok(ServerMeta {
                server_session_id: [0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x08],
                assigned_tun_v4: [10, 66, 0, 2],
                assigned_tun_v6: [0xfd, 0x70, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
                keepalive_sec: 25,
                active_shell: ShellId::QuicV1Mask.as_u8(),
                padding_profile: prof,
                rekey_mb: 512,
            })
        })
        .expect("authentic shell 1 mutual psk");
    let (c_meta_s1, c_keys_s1) = chs_s1
        .finalize_for_shell(&sh_s1, ShellId::QuicV1Mask.as_u8())
        .expect("finalize shell 1");
    assert_eq!(c_meta_s1.active_shell, 1);
    assert_eq!(c_keys_s1.tx_c2s, s_keys_s1.tx_c2s);
    assert_eq!(c_keys_s1.tx_s2c, s_keys_s1.tx_s2c);

    // 3. Node-Bound Blind-Schnorr (0x04) + 64-shard packed epoch_id + Shell 2 binding.
    let base_epoch = 20_794u32;
    let shard_id = 7u8;
    let encoded_epoch = encode_epoch_shard(base_epoch, shard_id).expect("encode shard 7");
    assert_eq!(encoded_epoch, 469_782_842);
    let mut shard_pks = Vec::with_capacity(8);
    let mut shard7_issuer = None;
    for s in 0..8u8 {
        let ep_s = encode_epoch_shard(base_epoch, s).unwrap();
        let kp_s = IssuerKeypair::from_seed(ep_s, [0x70 + s; 32]).unwrap();
        shard_pks.push(kp_s.public_key_bytes());
        if s == shard_id {
            shard7_issuer = Some(kp_s);
        }
    }
    let shard7_issuer = shard7_issuer.unwrap();
    let shard7_pk = shard7_issuer.public_key_bytes();
    let mut b_iss_rng = Blake3Drbg::new(b"morphpq-v1-test-vector-bound-shard7-issuer");
    let mut b_cli_rng = Blake3Drbg::new(b"morphpq-v1-test-vector-bound-shard7-client");
    let (b_nonce, b_r) = shard7_issuer.start_signing(&mut b_iss_rng).expect("start bound");
    let (b_sess, b_c) = ClientBlindSession::blind_for_server(
        &mut b_cli_rng,
        encoded_epoch,
        &shard7_pk,
        &b_r,
        &bundle_digest,
    )
    .expect("blind_for_server");
    let b_s = shard7_issuer.sign_blinded(b_nonce, b_c).expect("sign bound");
    let bound_token = b_sess.unblind_and_verify(&b_s).expect("unblind bound");
    assert!(
        verify_node_bound_blind_token(encoded_epoch, &shard7_pk, &bundle_digest, bound_token.as_bytes())
            .is_ok()
    );

    let mut verifier_sharded =
        EpochVerifier::new_sharded(base_epoch, shard_pks, 128).expect("sharded verifier");
    verifier_sharded.set_require_node_bound(true);

    let shell2_caps =
        AuthPayload::encode_morph_caps_for_shell(ShellId::Tls13Decoy.as_u8(), PaddingProfile::MaxPrivacy)
            .unwrap();
    assert_eq!(shell2_caps, 0x24);
    let auth_bound_s2 = AuthPayload {
        auth_mode: AUTH_MODE_VOPRF_BOUND,
        epoch_id: encoded_epoch,
        client_ts,
        morph_caps: shell2_caps,
        credential: bound_token.to_bytes(),
        client_sender_idx: [0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98],
    };
    // Cross-shell replay onto Shell 0 fails BEFORE EpochVerifier spends the single-use token!
    assert_eq!(
        auth_bound_s2.validate_for_shell(ShellId::RawUdp.as_u8()),
        Err(MorphError::AuthRejected)
    );
    assert_eq!(verifier_sharded.spent_count(), 0);
    // Cross-node replay onto another node's S_bundle digest fails without spending!
    let other_digest = [0xEEu8; 32];
    assert_eq!(
        verifier_sharded.verify_auth_payload_for_server(
            &auth_bound_s2,
            &[0x42; 32],
            &other_digest,
            None,
            client_ts,
        ),
        Err(MorphError::AuthRejected)
    );
    assert_eq!(verifier_sharded.spent_count(), 0);
    // Authentic Shell 2 + target node S_bundle digest succeeds and spends once.
    assert_eq!(
        auth_bound_s2.validate_for_shell(ShellId::Tls13Decoy.as_u8()),
        Ok(PaddingProfile::MaxPrivacy)
    );
    assert!(verifier_sharded
        .verify_auth_payload_for_server(&auth_bound_s2, &[0x42; 32], &bundle_digest, None, client_ts)
        .is_ok());
    assert_eq!(verifier_sharded.spent_count(), 1);

    // 4. Deterministic PMTU Roaming PATH_CHALLENGE probe vector (1,212 B frame -> 1,231 B Shell 1).
    let probe_sid = c_keys_s1.rotating_sid(0);
    let probe_token = [0xCA, 0xFE, 0xBA, 0xBE, 0x01, 0x02, 0x03, 0x04];
    let probe_pkt = seal_path_challenge_probe(
        &c_keys_s1.tx_c2s,
        &c_keys_s1.hp_key,
        &probe_sid,
        1,
        0,
        &probe_token,
    )
    .expect("seal_path_challenge_probe");
    assert_eq!(probe_pkt.len(), MTU_SAFE_PAD_CEILING + TRANSPORT_OVERHEAD);
    let (p_ctr, p_flags, p_inner) =
        open_transport_packet(&c_keys_s1.tx_c2s, &c_keys_s1.hp_key, &probe_sid, &probe_pkt)
            .expect("open probe");
    assert_eq!(p_ctr, 1);
    assert_eq!(p_flags & FRAME_FLAG_PATH_CHALLENGE, FRAME_FLAG_PATH_CHALLENGE);
    assert_eq!(p_inner, probe_token);

    // 5. Shell 1 RFC 9001 Initial secrets + zero-key Wireshark/Zeek decryption.
    let sample_dcid = [0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8];
    let (_c_dir, c_init_key, c_init_iv, c_init_hp) =
        derive_rfc9001_initial_secrets(&sample_dcid, true).expect("c_init_sec");
    let (_s_dir, s_init_key, s_init_iv, s_init_hp) =
        derive_rfc9001_initial_secrets(&sample_dcid, false).expect("s_init_sec");
    let obfs = ObfsKey::from_bytes([0x55u8; 32]);
    let qmask = QuicV1Mask::with_obfs_key(&bundle, &obfs);
    let s1_frags = fragment_handshake(
        &bundle,
        WIRE_CLIENT_FRAG,
        ch_s1[4..12].try_into().unwrap(),
        &ch_s1,
        CLIENT_FRAG_COUNT,
    )
    .unwrap();
    let s1_flight = qmask.wrap_client_flight(&s1_frags).expect("shell1 wrap flight");
    assert_eq!(s1_flight.len(), morphpq_wire::QUIC_CLIENT_FLIGHT_DATAGRAMS);
    for pkt in &s1_flight {
        assert!((QUIC_CLIENT_INITIAL_MIN_DATAGRAM..=QUIC_HANDSHAKE_MTU_CEILING).contains(&pkt.len()));
    }
    let s1_wire_dcid: [u8; 8] = s1_flight[0][6..14].try_into().unwrap();
    assert!(decrypt_rfc9001_initial(&s1_flight[0], &s1_wire_dcid, true).is_ok());
    assert!(decrypt_rfc9001_initial(&s1_flight[1], &s1_wire_dcid, true).is_ok());
    assert!(morphpq_wire::decrypt_rfc9001_0rtt_with_obfs(&s1_flight[2], &obfs, &s1_wire_dcid).is_ok());

    // 6. Shell 2 X25519MLKEM768 (0x11EC) outer transcript binding & anti-downgrade.
    let s2_verifier = Tls13KnockVerifier::with_obfs_key(&obfs);
    let mut s2_cli_rng = Blake3Drbg::new(b"morphpq-v1-test-vector-shell2-client");
    let (s2_ch, _s2_secret) = s2_verifier
        .build_client_hello_with_hybrid_secret(&mut s2_cli_rng, "cdn.cloudflare.net", client_ts)
        .expect("s2 hybrid ch");
    let ja4 = compute_ja4_fingerprint(&s2_ch).expect("ja4");
    assert!(ja4.starts_with("t13d1516h2_8daaf6152771_"), "unexpected JA4: {ja4}");
    assert!(extract_client_hello_hybrid_key_share(&s2_ch).is_some());

    let mut s2_srv_rng = Blake3Drbg::new(b"morphpq-v1-test-vector-shell2-server");
    let s2_flight = build_tls13_server_hello_flight(&mut s2_srv_rng, s2_ch[44..76].try_into().unwrap());
    let s2_sh_len = u16::from_be_bytes([s2_flight[3], s2_flight[4]]) as usize;
    let s2_sh_body = &s2_flight[5..5 + s2_sh_len];
    assert!(extract_server_hello_hybrid_key_share(s2_sh_body).is_some());

    // Classical 0x001D downgrade in ServerHello MUST be rejected by extract_server_hello_hybrid_key_share!
    let mut downgraded_sh = Vec::new();
    downgraded_sh.extend_from_slice(&s2_sh_body[..74]);
    let fake_exts: [u8; 46] = [
        0x00, 0x2B, 0x00, 0x02, 0x03, 0x04, // supported_versions = TLS 1.3
        0x00, 0x33, 0x00, 0x24, 0x00, 0x1D, 0x00, 0x20, // key_share = 0x001D (32 B classical!)
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
        17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
    ];
    downgraded_sh.extend_from_slice(&(fake_exts.len() as u16).to_be_bytes());
    downgraded_sh.extend_from_slice(&fake_exts);
    assert!(
        extract_server_hello_hybrid_key_share(&downgraded_sh).is_none(),
        "classical 0x001D ServerHello downgrade MUST be rejected"
    );

    let outer_th = compute_shell2_outer_transcript_hash(&s2_ch, &s2_flight[..5 + s2_sh_len]);
    let (s2c_k, s2c_n, c2s_k, c2s_n) =
        s2_verifier.derive_x25519_mlkem768_flight_keys(&[0x41; 32], &[0x42; 32], &outer_th);

    // Cross-assert every deterministic vector against official test-vectors/suite1_vectors.json!
    let vectors_json = include_str!("../../../test-vectors/suite1_vectors.json");
    for (label, computed) in [
        ("ch_s1_b3", to_hex(blake3::hash(&ch_s1).as_bytes())),
        ("sh_s1_b3", to_hex(blake3::hash(&sh_s1).as_bytes())),
        ("s1_c2s", to_hex(&c_keys_s1.tx_c2s)),
        ("s1_s2c", to_hex(&c_keys_s1.tx_s2c)),
        ("shard7_pk", to_hex(&shard7_pk)),
        ("bound_tok", to_hex(bound_token.as_bytes())),
        ("probe_b3", to_hex(blake3::hash(&probe_pkt).as_bytes())),
        ("c_init_k", to_hex(&c_init_key)),
        ("c_init_iv", to_hex(&c_init_iv)),
        ("c_init_hp", to_hex(&c_init_hp)),
        ("s_init_k", to_hex(&s_init_key)),
        ("s_init_iv", to_hex(&s_init_iv)),
        ("s_init_hp", to_hex(&s_init_hp)),
        ("ja4", ja4),
        ("s2_ch_b3", to_hex(blake3::hash(&s2_ch).as_bytes())),
        ("outer_th", to_hex(&outer_th)),
        ("s2c_k", to_hex(s2c_k.as_ref())),
        ("s2c_n", to_hex(&s2c_n)),
        ("c2s_k", to_hex(c2s_k.as_ref())),
        ("c2s_n", to_hex(&c2s_n)),
    ] {
        assert!(
            vectors_json.contains(&computed),
            "suite1_vectors.json drift detected for {label}: missing {computed}"
        );
    }
}

#[test]
fn fuzz_esik4_rfc9001_shell1_x25519mlkem768_shell2_sharded_bound_auth_and_shell_binding_10000_mutations() {
    let mut rng = FuzzRng::new(0xFA13_0008);
    let kp = StaticServerKeypair::generate(&mut rng).expect("keygen");
    let bundle = kp.public_bundle();
    let bundle_digest = bundle.blake3_digest();
    let obfs = ObfsKey::from_bytes([0x5Cu8; 32]);
    let qmask = QuicV1Mask::with_obfs_key(&bundle, &obfs);
    let s2_verifier = Tls13KnockVerifier::with_obfs_key(&obfs);
    let psk = [0x6Eu8; 32];
    let now_unix = 1_796_630_000u64;

    // Prepare valid Shell 1 RFC 9001 Long-Header Initial, Shell 2 X25519MLKEM768 ClientHello/
    // ServerHello, Shell-bound Handshake, and 64-shard Node-Bound Blind-Schnorr verifier.
    let auth_s1 = AuthPayload {
        auth_mode: AUTH_MODE_DIRECT_PSK_MUTUAL,
        epoch_id: 0,
        client_ts: now_unix,
        morph_caps: AuthPayload::encode_morph_caps_for_shell(1, PaddingProfile::Balanced).unwrap(),
        credential: [0u8; 64],
        client_sender_idx: [0x33; 8],
    };
    let (chs_s1, ch_s1) =
        ClientHandshake::initiate(&mut rng, bundle.clone(), auth_s1, Some(&psk), None).unwrap();
    let (_a, _m, sh_s1, keys_s1) =
        server_respond_with_psk(&mut rng, &kp, &ch_s1, Some(&psk), |a, h3| {
            let prof = a.validate_for_shell(1)?;
            verify_direct_psk(&psk, a, h3)?;
            Ok(ServerMeta {
                server_session_id: [0x77; 8],
                assigned_tun_v4: [10, 66, 0, 9],
                assigned_tun_v6: [0xfd, 0x70, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9],
                keepalive_sec: 25,
                active_shell: 1,
                padding_profile: prof,
                rekey_mb: 512,
            })
        })
        .unwrap();
    let hid_s1: [u8; 8] = ch_s1[4..12].try_into().unwrap();
    let frags_s1 =
        fragment_handshake(&bundle, WIRE_CLIENT_FRAG, &hid_s1, &ch_s1, CLIENT_FRAG_COUNT).unwrap();
    let valid_s1_flight = qmask.wrap_client_flight(&frags_s1).unwrap();
    let valid_s1_initial = valid_s1_flight[0].clone();
    let valid_s1_0rtt = valid_s1_flight[2].clone();
    let valid_s2_ch = s2_verifier
        .build_client_hello(&mut rng, "cdn.cloudflare.net", now_unix)
        .unwrap();
    let valid_s2_flight =
        build_tls13_server_hello_flight(&mut rng, valid_s2_ch[44..76].try_into().unwrap());
    let valid_s2_sh_len = u16::from_be_bytes([valid_s2_flight[3], valid_s2_flight[4]]) as usize;
    let valid_s2_sh_body = valid_s2_flight[5..5 + valid_s2_sh_len].to_vec();

    let base_ep = 9_001u32;
    let shard_ep = encode_epoch_shard(base_ep, 63).unwrap();
    let mut shard_pks = vec![[0u8; 32]; 64];
    let mut shard63_issuer = None;
    for (idx, slot) in shard_pks.iter_mut().enumerate() {
        let ep = encode_epoch_shard(base_ep, idx as u8).unwrap();
        let ikp = IssuerKeypair::from_seed(ep, [0xA0u8.wrapping_add(idx as u8); 32]).unwrap();
        *slot = ikp.public_key_bytes();
        if idx == 63 {
            shard63_issuer = Some(ikp);
        }
    }
    let shard63_issuer = shard63_issuer.unwrap();
    let shard63_pk = shard63_issuer.public_key_bytes();
    let (n63, r63) = shard63_issuer.start_signing(&mut rng).unwrap();
    let (bs63, c63) =
        ClientBlindSession::blind_for_server(&mut rng, shard_ep, &shard63_pk, &r63, &bundle_digest)
            .unwrap();
    let s63 = shard63_issuer.sign_blinded(n63, c63).unwrap();
    let valid_bound_tok = bs63.unblind_and_verify(&s63).unwrap();
    let mut verifier = EpochVerifier::new_sharded(base_ep, shard_pks, 256).unwrap();
    verifier.set_require_node_bound(true);

    let probe_sid = keys_s1.rotating_sid(0);
    let valid_probe = seal_path_challenge_probe(
        &keys_s1.tx_c2s,
        &keys_s1.hp_key,
        &probe_sid,
        1,
        0,
        &[1, 2, 3, 4, 5, 6, 7, 8],
    )
    .unwrap();

    // 10,000 adversarial mutations across Shell 1 RFC 9001 Initial, Shell 2 X25519MLKEM768,
    // morph_caps shell binding, ServerHello shell binding, PMTU probes, and 64-shard bound tokens.
    for i in 0..10_000usize {
        match i % 5 {
            0 => {
                // Mutate RFC 9001 QUIC Initial & 0-RTT datagrams: inner QuicV1Mask MUST reject any tamper.
                let base_pkt = if (i / 5) & 1 == 0 { &valid_s1_initial } else { &valid_s1_0rtt };
                let mut m = rng.mutate(base_pkt);
                if &m == base_pkt {
                    let pos = i % m.len();
                    m[pos] ^= 0x01;
                }
                let dcid_slice = if m.len() >= 14 { &m[6..14] } else { &[0u8; 8][..] };
                let _ = decrypt_rfc9001_initial(&m, dcid_slice, i & 1 == 0);
                assert_eq!(qmask.unwrap(&m), Err(WireError::SilentDrop));
            }
            1 => {
                // Mutate Shell 2 X25519MLKEM768 ClientHello / ServerHello & JA4 parser.
                let m_ch = if i & 1 == 0 {
                    rng.mutate(&valid_s2_ch)
                } else {
                    rng.random_vec(1_600)
                };
                let _ = compute_ja4_fingerprint(&m_ch);
                let _ = extract_client_hello_hybrid_key_share(&m_ch);

                let m_sh = rng.mutate(&valid_s2_sh_body);
                let _ = extract_server_hello_hybrid_key_share(&m_sh);
            }
            2 => {
                // Fuzz morph_caps reserved bit (0x80), Shell 4 bit (0x40), profile (0x30), and Shell 0..=3 bitmask (0x0F).
                let caps = (rng.next_u32() & 0xFF) as u8;
                let shell = ((rng.next_u32() >> 8) & 0x07) as u8;
                let ap = AuthPayload {
                    auth_mode: AUTH_MODE_DIRECT_PSK_MUTUAL,
                    epoch_id: 0,
                    client_ts: now_unix,
                    morph_caps: caps,
                    credential: [0u8; 64],
                    client_sender_idx: [0; 8],
                };
                let expected_ok = shell <= 4
                    && (caps & 0x80) == 0
                    && ((caps >> 4) & 0x03) <= 2
                    && if shell == 4 {
                        (caps & 0x40) != 0 && (caps & 0x0F) == 0
                    } else {
                        (caps & 0x40) == 0 && (caps & (1u8 << shell)) != 0
                    };
                assert_eq!(ap.validate_for_shell(shell).is_ok(), expected_ok);
            }
            3 => {
                // Fuzz try_finalize_for_shell with mutated ServerHello & wrong expected_shell.
                let mut m_sh = rng.mutate(&sh_s1);
                if m_sh == sh_s1 {
                    m_sh[i % SERVER_HELLO_LEN] ^= 0x01;
                }
                assert!(chs_s1.try_finalize_for_shell(&m_sh, 1).is_err());
                // Authentic ServerHello for Shell 1 MUST always fail when expected_shell != 1.
                let wrong_shell = [0u8, 2, 3, 4][i % 4];
                assert!(chs_s1.try_finalize_for_shell(&sh_s1, wrong_shell).is_err());
                assert!(chs_s1.try_finalize_for_shell(&sh_s1, 1).is_ok());

                // Fuzz PMTU probe opening.
                let mut m_probe = rng.mutate(&valid_probe);
                if m_probe == valid_probe {
                    m_probe[i % valid_probe.len()] ^= 0x80;
                }
                assert!(open_transport_packet(&keys_s1.tx_c2s, &keys_s1.hp_key, &probe_sid, &m_probe).is_err());
            }
            _ => {
                // Fuzz 64-shard node-bound Blind-Schnorr verification (cap heavy EC checks to 500).
                if i < 2_500 {
                    let mut forged = valid_bound_tok.to_bytes();
                    if i & 1 == 0 {
                        forged[(i / 5) % BLIND_TOKEN_LEN] ^= 0x01;
                        assert!(
                            verifier
                                .verify_and_spend_for_server(shard_ep, &bundle_digest, &forged)
                                .is_err()
                        );
                    } else {
                        // Valid token presented with wrong shard or wrong server digest MUST fail
                        // without entering spent_set!
                        let bad_shard_ep = encode_epoch_shard(base_ep, ((i / 5) % 63) as u8).unwrap();
                        assert!(
                            verifier
                                .verify_and_spend_for_server(
                                    bad_shard_ep,
                                    &bundle_digest,
                                    valid_bound_tok.as_bytes()
                                )
                                .is_err()
                        );
                        assert_eq!(verifier.spent_count(), 0);
                    }
                }
            }
        }
    }

    // After 10,000 adversarial mutations, the authentic shard-63 node-bound token still spends once!
    assert!(verifier
        .verify_and_spend_for_server(shard_ep, &bundle_digest, valid_bound_tok.as_bytes())
        .is_ok());
    assert_eq!(verifier.spent_count(), 1);
}
