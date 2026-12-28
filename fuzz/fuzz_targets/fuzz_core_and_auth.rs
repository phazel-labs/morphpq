// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-MorphPQ-Commercial

#![no_main]

use libfuzzer_sys::fuzz_target;
use morphpq_auth::{verify_blind_token, EpochVerifier, IssuerKeypair, BLIND_TOKEN_LEN};
use morphpq_core::{
    open_transport_packet, open_transport_packet_with_replay, parse_handshake_fragment,
    seal_transport_packet, server_respond, server_respond_with_psk, verify_direct_psk, AuthPayload,
    ClientHandshake, PaddingProfile, ReplayWindow, ServerMeta, ServerPublicBundle,
    StaticServerKeypair, AUTH_MODE_DIRECT_PSK, AUTH_MODE_DIRECT_PSK_MUTUAL, CLIENT_HELLO_LEN,
    SERVER_HELLO_LEN,
};
use morphpq_wire::{
    compute_cookie_mac2, decrypt_cookie_reply, decrypt_cookie_reply_with_obfs, CookieGenerator,
    ObfsKey,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::OnceLock;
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

struct CoreFixtures {
    server_kp: StaticServerKeypair,
    bundle: ServerPublicBundle,
    issuer_pk: [u8; 32],
    issuer_pk_next: [u8; 32],
    psk: [u8; 32],
    base_client_hs: ClientHandshake,
    base_client_hello: Vec<u8>,
    base_server_hello: Vec<u8>,
}

fn fixtures() -> &'static CoreFixtures {
    static FIX: OnceLock<CoreFixtures> = OnceLock::new();
    FIX.get_or_init(|| {
        let mut rng = DeterministicRng(0x0D15_EA5E_5EED_F00D);
        let server_kp = StaticServerKeypair::generate(&mut rng).expect("keygen");
        let bundle = server_kp.public_bundle();
        let issuer = IssuerKeypair::from_seed(10, [0x42; 32]).expect("valid seed");
        let issuer_next = IssuerKeypair::from_seed(11, [0x43; 32]).expect("valid seed next");
        let psk = [0xAAu8; 32];
        let auth = AuthPayload {
            auth_mode: AUTH_MODE_DIRECT_PSK,
            epoch_id: 0,
            client_ts: 1_796_630_000,
            morph_caps: 0x0F,
            credential: [0u8; 64],
            client_sender_idx: [0x11; 8],
        };
        let (base_client_hs, base_client_hello) =
            ClientHandshake::initiate(&mut rng, bundle.clone(), auth, Some(&psk), None)
                .expect("base client hello");
        let meta = ServerMeta {
            server_session_id: [0x99; 8],
            assigned_tun_v4: [10, 66, 0, 2],
            assigned_tun_v6: [0xfd, 0x70, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            keepalive_sec: 25,
            active_shell: 0,
            padding_profile: PaddingProfile::Balanced,
            rekey_mb: 512,
        };
        let (_, base_server_hello, _) =
            server_respond(&mut rng, &server_kp, &base_client_hello, meta, |a, h3| {
                verify_direct_psk(&psk, a, h3)
            })
            .expect("base server hello");
        CoreFixtures {
            server_kp,
            bundle,
            issuer_pk: issuer.public_key_bytes(),
            issuer_pk_next: issuer_next.public_key_bytes(),
            psk,
            base_client_hs,
            base_client_hello,
            base_server_hello,
        }
    })
}

fuzz_target!(|data: &[u8]| {
    let fix = fixtures();
    let bundle = &fix.bundle;
    let issuer_pk = &fix.issuer_pk;

    // 1. Raw untrusted parsers.
    let _ = AuthPayload::from_bytes(data);
    let _ = ServerMeta::from_bytes(data);
    let _ = ServerPublicBundle::from_bytes(data);
    let _ = parse_handshake_fragment(bundle, data);
    let _ = open_transport_packet(&[0x5Au8; 32], &[0x6Bu8; 32], &[0x11u8; 8], data);
    let _ = decrypt_cookie_reply(bundle, &[0x22u8; 8], &[0x33u8; 16], data);

    // 2. Structure-aware transport packet path: valid key + hp_key sealing, header-protection
    //    unmasking, inner framing (`inner_len`, padding profile, flags), and targeted bit flips.
    if data.len() >= 12 {
        let mut rng = DeterministicRng(u64::from_le_bytes(data[0..8].try_into().unwrap()));
        let key = [0x5Au8; 32];
        let hp_key = [0x6Bu8; 32];
        let sid = [data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7]];
        let profile = PaddingProfile::from_u8(data[8]);
        let frame_flags = data[9];
        let counter = u64::from(data[10]);
        let inner = &data[12..data.len().min(12 + 1_400)];

        if let Ok(pkt) =
            seal_transport_packet(&mut rng, &key, &hp_key, &sid, counter, frame_flags, inner, profile)
        {
            let (out_ctr, _out_flags, out_inner) =
                open_transport_packet(&key, &hp_key, &sid, &pkt).expect("valid seal must open");
            assert_eq!(out_ctr, counter);
            assert_eq!(out_inner.as_slice(), inner);

            // Wrong hp_key MUST fail header-protection unmasking + AEAD.
            let mut wrong_hp = hp_key;
            wrong_hp[0] ^= 0xFF;
            assert!(open_transport_packet(&key, &wrong_hp, &sid, &pkt).is_err());

            // Pre-AEAD replay helper must accept once and reject immediate replay.
            let mut single_rw = ReplayWindow::new();
            let _ = open_transport_packet_with_replay(&key, &hp_key, &sid, &pkt, &mut single_rw);
            assert!(open_transport_packet_with_replay(&key, &hp_key, &sid, &pkt, &mut single_rw).is_err());

            // Single-bit tamper in masked_counter [8..16], ciphertext, or tag MUST fail.
            let mut tampered = pkt;
            let idx = (data[11] as usize) % tampered.len();
            tampered[idx] ^= 0x01;
            assert!(open_transport_packet(&key, &hp_key, &sid, &tampered).is_err());
        }
    }

    // 3. Structure-aware post-mac1 ClientHello + ClientHandshake::try_finalize (`CRIT-02`, `CRIT-07`):
    if data.len() >= 4 {
        let mut ch = fix.base_client_hello.clone();
        let offset = u16::from_le_bytes([data[0], data[1]]) as usize % (CLIENT_HELLO_LEN - 32);
        let patch = &data[2..data.len().min(2 + 64)];
        let end = (offset + patch.len()).min(CLIENT_HELLO_LEN - 32);
        ch[offset..end].copy_from_slice(&patch[..end - offset]);
        let valid_mac1 = bundle.compute_mac1(&ch[..CLIENT_HELLO_LEN - 32]);
        ch[CLIENT_HELLO_LEN - 32..CLIENT_HELLO_LEN - 16].copy_from_slice(&valid_mac1);

        let mut srng = DeterministicRng(0x9E37_79B9_7F4A_7C15);
        let meta = ServerMeta {
            server_session_id: [0x99; 8],
            assigned_tun_v4: [10, 66, 0, 2],
            assigned_tun_v6: [0xfd, 0x70, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            keepalive_sec: 25,
            active_shell: 0,
            padding_profile: PaddingProfile::Balanced,
            rekey_mb: 512,
        };
        let _ = server_respond(&mut srng, &fix.server_kp, &ch, meta.clone(), |a, h3| {
            verify_direct_psk(&fix.psk, a, h3)
        });
        let _ = server_respond_with_psk(&mut srng, &fix.server_kp, &ch, Some(&fix.psk), |a, h3| {
            verify_direct_psk(&fix.psk, a, h3)?;
            Ok(meta.clone())
        });

        // Fuzz ClientHandshake::try_finalize with raw and post-mac1 mutated ServerHello bytes!
        let _ = fix.base_client_hs.try_finalize(data);
        let mut sh = fix.base_server_hello.clone();
        let sh_off = u16::from_le_bytes([data[0], data[1]]) as usize % (SERVER_HELLO_LEN - 16);
        let sh_end = (sh_off + patch.len()).min(SERVER_HELLO_LEN - 16);
        sh[sh_off..sh_end].copy_from_slice(&patch[..sh_end - sh_off]);
        let sh_mac1 = bundle.compute_mac1(&sh[..SERVER_HELLO_LEN - 16]);
        sh[SERVER_HELLO_LEN - 16..].copy_from_slice(&sh_mac1);
        let _ = fix.base_client_hs.try_finalize(&sh);
        // Authentic ServerHello MUST ALWAYS continue to succeed on the intact ClientHandshake!
        assert!(fix.base_client_hs.try_finalize(&fix.base_server_hello).is_ok());
    }

    // 4. Structure-aware CookieGenerator + rotatable ObfsKey + mac2 verification path.
    if data.len() >= 32 {
        let mut obfs_bytes = [0u8; 32];
        obfs_bytes.copy_from_slice(&data[..32]);
        let obfs_key = ObfsKey::from_bytes(obfs_bytes);
        let mut crng = DeterministicRng(0xC00B_1E55_AA55_1234);
        let mut cgen = CookieGenerator::with_obfs_key(&mut crng, &obfs_key);
        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, data[0])), 44321);
        let hid: [u8; 8] = data[0..8].try_into().unwrap();
        let mac1: [u8; 16] = data[8..24].try_into().unwrap();
        if let Ok(reply) = cgen.build_cookie_reply(&mut crng, peer, &hid, &mac1, Instant::now()) {
            let cookie = decrypt_cookie_reply_with_obfs(&obfs_key, &hid, &mac1, &reply)
                .expect("valid cookie reply must decrypt");
            let _ = compute_cookie_mac2(&cookie, &fix.base_client_hello[..CLIENT_HELLO_LEN - 16]);
        }
        let _ = cgen.verify_client_hello_mac2(peer, data);
    }

    // 5. Stateful EpochVerifier fuzzing: rotate_epoch, set_grace_epoch, expire_grace_epoch,
    //    verify_and_spend, rollback_spend, and verify_auth_payload (`CRIT-07`, `HIGH-11`).
    if let Ok(mut verifier) = EpochVerifier::new(10, *issuer_pk, 64) {
        let base_mono = Instant::now();
        let mut mono_offset = 0u64;
        for op in data.chunks(16) {
            if op.is_empty() {
                break;
            }
            match op[0] % 6 {
                0 => {
                    let target_ep = 8u32 + u32::from(op[0] % 8);
                    let pk = if op[0] & 1 == 0 {
                        *issuer_pk
                    } else {
                        fix.issuer_pk_next
                    };
                    let _ = verifier.rotate_epoch(target_ep, pk);
                }
                1 => {
                    let grace_ep = 7u32 + u32::from(op[0] % 6);
                    let pk = if op[0] & 1 == 0 {
                        *issuer_pk
                    } else {
                        fix.issuer_pk_next
                    };
                    let _ = verifier.set_grace_epoch(grace_ep, pk);
                }
                2 => verifier.expire_grace_epoch(),
                3 if data.len() >= BLIND_TOKEN_LEN => {
                    let mut tok = [0u8; BLIND_TOKEN_LEN];
                    tok.copy_from_slice(&data[..BLIND_TOKEN_LEN]);
                    let ep = 9u32 + u32::from(op[0] % 4);
                    let _ = verify_blind_token(ep, issuer_pk, &tok);
                    let _ = morphpq_auth::verify_node_bound_blind_token(
                        ep,
                        issuer_pk,
                        &bundle.blake3_digest(),
                        &tok,
                    );
                    let _ = verifier.verify_and_spend(ep, &tok);
                }
                4 if data.len() >= BLIND_TOKEN_LEN => {
                    let mut tok = [0u8; BLIND_TOKEN_LEN];
                    tok.copy_from_slice(&data[..BLIND_TOKEN_LEN]);
                    let _ = verifier.rollback_spend(10, &tok);
                }
                _ => {
                    mono_offset = mono_offset.saturating_add(u64::from(op[0]) + 1);
                    let now_unix = 1_796_630_000u64.wrapping_add(u64::from(op[0]) * 30);
                    let auth = AuthPayload {
                        auth_mode: if op[0] & 1 == 0 {
                            AUTH_MODE_DIRECT_PSK
                        } else {
                            AUTH_MODE_DIRECT_PSK_MUTUAL
                        },
                        epoch_id: 10,
                        client_ts: now_unix,
                        morph_caps: op.get(1).copied().unwrap_or(0x0F),
                        credential: [0u8; 64],
                        client_sender_idx: [0x11; 8],
                    };
                    let _ = auth.validate_for_shell(op[0] & 0x07);
                    let _ = verifier.verify_auth_payload_with_monotonic(
                        &auth,
                        &[op[0]; 32],
                        Some(&fix.psk),
                        now_unix,
                        base_mono + Duration::from_secs(mono_offset),
                    );
                }
            }
        }
    }

    if data.len() >= 10 {
        let profile = PaddingProfile::from_u8(data[0]);
        let raw_len = usize::from_le_bytes([
            data[1], data[2], data[3], data[4], data[5], data[6], data[7], data[8],
        ]);
        let padded = profile.target_padded_len(raw_len);
        assert!(padded >= raw_len);
        let jittered = profile.target_padded_len_jittered(raw_len, data[9]);
        assert!(jittered >= raw_len);
        let _ = fix
            .base_client_hs
            .try_finalize_for_shell(&fix.base_server_hello, data[9] & 0x07);
        let _ = morphpq_core::seal_path_challenge_probe(
            &[0x5Au8; 32],
            &[0x6Bu8; 32],
            &[0x11u8; 8],
            1,
            0,
            &[1, 2, 3, 4, 5, 6, 7, 8],
        );
    }

    let mut rw = ReplayWindow::new();
    for chunk in data.chunks_exact(8) {
        let ctr = u64::from_le_bytes(chunk.try_into().unwrap());
        let _ = rw.check_and_record(ctr);
    }
});
