// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-MorphPQ-Commercial

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use morphpq_core::{
    fragment_handshake, open_transport_packet, parse_handshake_fragment, seal_transport_packet,
    server_respond, verify_direct_psk, AuthPayload, ClientHandshake, PaddingProfile, ServerMeta,
    StaticServerKeypair, AUTH_MODE_DIRECT_PSK, CLIENT_FRAG_COUNT, CLIENT_HELLO_LEN,
    SERVER_FRAG_COUNT, SERVER_HELLO_LEN, WIRE_CLIENT_FRAG, WIRE_SERVER_FRAG,
};
use morphpq_wire::{
    build_http_upgrade_request, build_http_upgrade_response, build_tls13_client_hello,
    compute_ws_accept_key, connect_shell2, decode_tls_app_data, decode_ws_binary_frame,
    decrypt_cookie_reply, encode_tls_app_data, encode_ws_binary_frame, parse_http_upgrade_request,
    peek_or_splice_decoy, verify_http_upgrade_response, CookieGenerator, InspectOutcome,
    QuicV1Mask, RawUdpShell, ReassemblyRing, ShellId, Tls13KnockVerifier, WireError,
    WssFrameStream, COOKIE_REPLY_LEN, DEFAULT_TTL, QUIC_MASK_OVERHEAD,
};
use rand_core::OsRng;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn sample_auth() -> AuthPayload {
    AuthPayload {
        auth_mode: AUTH_MODE_DIRECT_PSK,
        epoch_id: 0,
        client_ts: 1_796_630_000,
        morph_caps: 0x0F,
        credential: [0u8; 64],
        client_sender_idx: [1, 2, 3, 4, 5, 6, 7, 8],
    }
}

fn sample_server_meta(active_shell: u8) -> ServerMeta {
    ServerMeta {
        server_session_id: [9, 8, 7, 6, 5, 4, 3, 2],
        assigned_tun_v4: [10, 66, 0, 2],
        assigned_tun_v6: [0xfd, 0x70, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
        keepalive_sec: 25,
        active_shell,
        padding_profile: PaddingProfile::MaxPrivacy,
        rekey_mb: 512,
    }
}

#[test]
fn reassembly_ring_out_of_order_ttl_eviction_and_silent_drop() {
    let mut rng = OsRng;
    let kp = StaticServerKeypair::generate(&mut rng).unwrap();
    let bundle = kp.public_bundle();
    let psk = [0x5Au8; 32];

    let (client_hs, ch_bytes) =
        ClientHandshake::initiate(&mut rng, bundle.clone(), sample_auth(), Some(&psk), None)
            .unwrap();
    let hid: [u8; 8] = ch_bytes[4..12].try_into().unwrap();
    let frags =
        fragment_handshake(&bundle, WIRE_CLIENT_FRAG, &hid, &ch_bytes, CLIENT_FRAG_COUNT).unwrap();
    assert_eq!(frags.len(), 3);

    let mut ring = ReassemblyRing::for_server(&bundle);
    let t0 = Instant::now();

    // Verify zero-alloc parser matches morphpq-core parser bit-for-bit AND wire chunk is masked (`CRIT-01`).
    for f in &frags {
        let core_parsed = parse_handshake_fragment(&bundle, f).unwrap();
        let zero_alloc = ring.verify_fragment_zero_alloc(f).unwrap();
        assert_eq!(zero_alloc.wire_type, core_parsed.0);
        assert_eq!(zero_alloc.frag_idx, core_parsed.1);
        assert_eq!(zero_alloc.frag_total, core_parsed.2);
        assert_eq!(zero_alloc.handshake_id, core_parsed.3);
        assert_ne!(zero_alloc.chunk, core_parsed.4.as_slice());
        assert_eq!(ring.unmask_verified_chunk(&zero_alloc), core_parsed.4);
    }

    // Tampered fragment triggers immediate SilentDrop with ZERO slot allocation.
    let mut tampered = frags[0].clone();
    tampered[32] ^= 0x80;
    assert_eq!(ring.insert_at(&tampered, t0), Err(WireError::SilentDrop));
    assert_eq!(ring.active_slots(), 0);
    assert_eq!(ring.buffered_payload_bytes(), 0);

    // Random garbage triggers SilentDrop with ZERO slot allocation.
    assert_eq!(ring.insert_at(&[0xDE; 64], t0), Err(WireError::SilentDrop));
    assert_eq!(ring.active_slots(), 0);

    // Out-of-order 3-frame assembly: [2, 0, duplicate 0, conflicting 0 -> SilentDrop, 1] -> exact ClientHello.
    assert_eq!(ring.insert_at(&frags[2], t0).unwrap(), None);
    assert_eq!(ring.active_slots(), 1);
    assert_eq!(ring.insert_at(&frags[0], t0).unwrap(), None);
    // Identical duplicate fragment is idempotent.
    assert_eq!(ring.insert_at(&frags[0], t0).unwrap(), None);
    // Conflicting duplicate fragment with valid MAC for same handshake_id & index tears down the
    // poisoned slot (`AUD-39`) and triggers SilentDrop.
    let mut alt_ch = ch_bytes.clone();
    alt_ch[20] ^= 0xFF;
    let alt_frags =
        fragment_handshake(&bundle, WIRE_CLIENT_FRAG, &hid, &alt_ch, CLIENT_FRAG_COUNT).unwrap();
    assert_eq!(ring.insert_at(&alt_frags[0], t0), Err(WireError::SilentDrop));
    assert_eq!(ring.active_slots(), 0);
    assert_eq!(ring.buffered_payload_bytes(), 0);

    // Clean out-of-order reassembly [2, 0, 1] produces exact ClientHello.
    assert_eq!(ring.insert_at(&frags[2], t0).unwrap(), None);
    assert_eq!(ring.insert_at(&frags[0], t0).unwrap(), None);
    let assembled = ring.insert_at(&frags[1], t0).unwrap().unwrap();
    assert_eq!(assembled.wire_type, WIRE_CLIENT_FRAG);
    assert_eq!(assembled.handshake_id, hid);
    assert_eq!(assembled.payload, ch_bytes);
    assert_eq!(ring.active_slots(), 0);
    assert_eq!(ring.buffered_payload_bytes(), 0);

    // Complete server response + 2-frame out-of-order client reassembly.
    let (_auth, sh_bytes, _skeys) = server_respond(
        &mut rng,
        &kp,
        &assembled.payload,
        sample_server_meta(ShellId::RawUdp.as_u8()),
        |a, h3| verify_direct_psk(&psk, a, h3),
    )
    .unwrap();
    assert_eq!(sh_bytes.len(), SERVER_HELLO_LEN);
    let sh_frags =
        fragment_handshake(&bundle, WIRE_SERVER_FRAG, &hid, &sh_bytes, SERVER_FRAG_COUNT).unwrap();
    let mut client_ring = ReassemblyRing::for_client(&bundle);
    assert_eq!(client_ring.insert_at(&sh_frags[1], t0).unwrap(), None);
    let sh_assembled = client_ring.insert_at(&sh_frags[0], t0).unwrap().unwrap();
    assert_eq!(sh_assembled.payload, sh_bytes);
    client_hs.finalize(&sh_assembled.payload).unwrap();

    // TTL expiry (2.0s): partial fragments expire and do NOT reassemble with late frame.
    let (_, ch2) =
        ClientHandshake::initiate(&mut rng, bundle.clone(), sample_auth(), Some(&psk), None)
            .unwrap();
    let hid2: [u8; 8] = ch2[4..12].try_into().unwrap();
    let frags2 =
        fragment_handshake(&bundle, WIRE_CLIENT_FRAG, &hid2, &ch2, CLIENT_FRAG_COUNT).unwrap();

    assert_eq!(ring.insert_at(&frags2[0], t0).unwrap(), None);
    assert_eq!(
        ring.insert_at(&frags2[1], t0 + Duration::from_millis(500))
            .unwrap(),
        None
    );
    assert_eq!(ring.active_slots(), 1);
    // Arrive after 2.0s TTL: old slot evicted, late fragment starts fresh incomplete slot.
    let after_ttl = t0 + DEFAULT_TTL + Duration::from_millis(1);
    assert_eq!(ring.insert_at(&frags2[2], after_ttl).unwrap(), None);
    assert_eq!(ring.active_slots(), 1);
    assert_eq!(
        ring.purge_expired(after_ttl + DEFAULT_TTL + Duration::from_millis(1)),
        1
    );
    assert_eq!(ring.active_slots(), 0);

    // Bounded capacity eviction + under-load indicator (>50% occupancy).
    let mut small_ring = ReassemblyRing::new(&bundle, 4, DEFAULT_TTL);
    for i in 0..8u8 {
        let mut fake_payload = vec![0xAB; CLIENT_HELLO_LEN];
        let fake_hid = [i; 8];
        fake_payload[4..12].copy_from_slice(&fake_hid);
        let f = fragment_handshake(&bundle, WIRE_CLIENT_FRAG, &fake_hid, &fake_payload, 3).unwrap();
        assert_eq!(
            small_ring
                .insert_at(&f[0], t0 + Duration::from_millis(i as u64))
                .unwrap(),
            None
        );
        assert!(small_ring.active_slots() <= 4);
    }
    assert_eq!(small_ring.active_slots(), 4);
    assert!(small_ring.is_under_load());
}

#[test]
fn cookie_reply_round_trip_rotation_and_ip_mismatch() {
    let mut rng = OsRng;
    let kp = StaticServerKeypair::generate(&mut rng).unwrap();
    let bundle = kp.public_bundle();
    let wrong_kp = StaticServerKeypair::generate(&mut rng).unwrap();
    let wrong_bundle = wrong_kp.public_bundle();
    let psk = [0x33u8; 32];

    let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)), 51820);
    let other_ip = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 43)), 51820);
    let other_port = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)), 51821);

    let t0 = Instant::now();
    let mut cookies = CookieGenerator::with_interval(&mut rng, &bundle, Duration::from_secs(120), t0);

    // Initial ClientHello without cookie.
    let (_hs1, ch1) =
        ClientHandshake::initiate(&mut rng, bundle.clone(), sample_auth(), Some(&psk), None)
            .unwrap();
    let hid1: [u8; 8] = ch1[4..12].try_into().unwrap();
    let mac1: [u8; 16] = ch1[CLIENT_HELLO_LEN - 32..CLIENT_HELLO_LEN - 16]
        .try_into()
        .unwrap();

    // mac2 is zero -> rejected under load.
    assert_eq!(
        cookies.verify_client_hello_mac2(client_addr, &ch1),
        Err(WireError::SilentDrop)
    );

    // Server issues 76-byte encrypted CookieReply.
    let reply = cookies
        .build_cookie_reply(&mut rng, client_addr, &hid1, &mac1, t0)
        .unwrap();
    assert_eq!(reply.len(), COOKIE_REPLY_LEN);

    // Wrong bundle, wrong mac1, wrong handshake_id, or tampered ciphertext -> SilentDrop.
    assert_eq!(
        decrypt_cookie_reply(&wrong_bundle, &hid1, &mac1, &reply),
        Err(WireError::SilentDrop)
    );
    let mut bad_mac1 = mac1;
    bad_mac1[0] ^= 0x01;
    assert_eq!(
        decrypt_cookie_reply(&bundle, &hid1, &bad_mac1, &reply),
        Err(WireError::SilentDrop)
    );
    let mut bad_reply = reply;
    bad_reply[40] ^= 0xFF;
    assert_eq!(
        decrypt_cookie_reply(&bundle, &hid1, &mac1, &bad_reply),
        Err(WireError::SilentDrop)
    );

    // Authentic client decrypts cookie and retries ClientHello with mac2 computed by morphpq-core!
    let decrypted_cookie = decrypt_cookie_reply(&bundle, &hid1, &mac1, &reply).unwrap();
    let (_hs2, ch2) = ClientHandshake::initiate(
        &mut rng,
        bundle.clone(),
        sample_auth(),
        Some(&psk),
        Some(&decrypted_cookie),
    )
    .unwrap();

    // Exact match on original client IP:port.
    assert!(cookies.verify_client_hello_mac2(client_addr, &ch2).is_ok());
    // Rejected on IP mismatch or port mismatch!
    assert_eq!(
        cookies.verify_client_hello_mac2(other_ip, &ch2),
        Err(WireError::SilentDrop)
    );
    assert_eq!(
        cookies.verify_client_hello_mac2(other_port, &ch2),
        Err(WireError::SilentDrop)
    );

    // 2-minute rotation grace window: valid after 1 rotation, rejected after 2 rotations.
    assert!(cookies.rotate_if_needed(&mut rng, t0 + Duration::from_secs(120)));
    assert!(cookies.verify_client_hello_mac2(client_addr, &ch2).is_ok());
    assert!(cookies.rotate_if_needed(&mut rng, t0 + Duration::from_secs(240)));
    assert_eq!(
        cookies.verify_client_hello_mac2(client_addr, &ch2),
        Err(WireError::SilentDrop)
    );
}

#[test]
fn shell0_and_shell1_round_trip_rfc9000_and_silent_drop() {
    let mut rng = OsRng;
    let kp = StaticServerKeypair::generate(&mut rng).unwrap();
    let bundle = kp.public_bundle();
    let other_bundle = StaticServerKeypair::generate(&mut rng)
        .unwrap()
        .public_bundle();

    // Build a real morphpq-core transport packet + max-size handshake fragment.
    let sid = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
    let key = [0x77u8; 32];
    let hp_key = [0x88u8; 32];
    let transport_pkt = seal_transport_packet(
        &mut rng,
        &key,
        &hp_key,
        &sid,
        42,
        0,
        b"IPv6-MorphPQ-Shell-Test-Packet",
        PaddingProfile::Balanced,
    )
    .unwrap();

    // Shell 0 (RawUdp)
    let shell0 = RawUdpShell::new();
    let s0_wire = shell0.wrap(&transport_pkt).unwrap();
    assert_eq!(shell0.unwrap(&s0_wire).unwrap(), transport_pkt.as_slice());
    assert_eq!(shell0.unwrap(&[]), Err(WireError::SilentDrop));

    // Shell 1 (QuicV1Mask — flow-stable independent DCID, never leaks rotating_sid)
    let shell1 = QuicV1Mask::new(&bundle);
    let server_shell1 = QuicV1Mask::new(&bundle);
    let other_shell1 = QuicV1Mask::new(&other_bundle);

    let s1_wire = shell1.wrap(&transport_pkt).unwrap();
    let s1_wire_s2c = server_shell1.wrap(&transport_pkt).unwrap();
    assert!(
        s1_wire.len() >= transport_pkt.len() + QUIC_MASK_OVERHEAD
            && s1_wire.len() <= 1_232,
        "Shell 1 transport packet must stay within [overhead, 1232] B: {}",
        s1_wire.len()
    );
    // RFC 9000 Short Header check (`DPI-04`): Header Form = 0 (bit 7), Fixed Bit = 1 (bit 6), Spin Bit = 0 (bit 5)!
    assert_eq!(s1_wire[0] & 0xE0, 0x40);
    // AUDIT-FIX-5: Outer QUIC DCID MUST NOT expose inner rotating_sid AND c2s != s2c!
    let c2s_dcid = shell1.connection_dcid();
    assert_ne!(&s1_wire[1..9], &sid);
    assert_eq!(QuicV1Mask::peek_dcid(&s1_wire), Some(c2s_dcid));
    assert_ne!(
        QuicV1Mask::peek_dcid(&s1_wire),
        QuicV1Mask::peek_dcid(&s1_wire_s2c)
    );
    // Rotating connection DCID on path migration (RFC 9000 §9.5) changes outer DCID.
    let migrated_dcid = shell1.rotate_connection_dcid();
    assert_ne!(migrated_dcid, c2s_dcid);

    let (rx_dcid, rx_frame) = server_shell1.unwrap(&s1_wire).unwrap();
    assert_eq!(rx_dcid, c2s_dcid);
    assert_eq!(rx_frame, transport_pkt);

    // MTU safety + anti-DPI DCID check on real 3+2 handshake fragments:
    // - All 3 client fragments + 2 server fragments of ONE handshake share one uniform random DCID.
    // - Two distinct handshakes to the same server have distinct DCID[0..4] (zero static prefix!).
    let psk = [0x99u8; 32];
    let (_hs_a, ch_a) =
        ClientHandshake::initiate(&mut rng, bundle.clone(), sample_auth(), Some(&psk), None)
            .unwrap();
    let hid_a: [u8; 8] = ch_a[4..12].try_into().unwrap();
    let frags_a =
        fragment_handshake(&bundle, WIRE_CLIENT_FRAG, &hid_a, &ch_a, CLIENT_FRAG_COUNT).unwrap();

    let (_hs_b, ch_b) =
        ClientHandshake::initiate(&mut rng, bundle.clone(), sample_auth(), Some(&psk), None)
            .unwrap();
    let hid_b: [u8; 8] = ch_b[4..12].try_into().unwrap();
    let frags_b =
        fragment_handshake(&bundle, WIRE_CLIENT_FRAG, &hid_b, &ch_b, CLIENT_FRAG_COUNT).unwrap();

    let wrapped_a = shell1.wrap_client_flight(&frags_a).unwrap();
    let wrapped_b = shell1.wrap_client_flight(&frags_b).unwrap();
    assert_eq!(wrapped_a.len(), morphpq_wire::QUIC_CLIENT_FLIGHT_DATAGRAMS);

    let dcid_a0 = QuicV1Mask::peek_dcid(&wrapped_a[0]).unwrap();
    let dcid_b0 = QuicV1Mask::peek_dcid(&wrapped_b[0]).unwrap();
    for pkt in &wrapped_a {
        assert_eq!(QuicV1Mask::peek_dcid(pkt).unwrap(), dcid_a0);
        assert_eq!(&pkt[1..5], &[0x00, 0x00, 0x00, 0x01]);
        assert!((1_200..=1_232).contains(&pkt.len()));
    }
    assert_ne!(dcid_a0[..4], dcid_b0[..4]);
    assert_ne!(dcid_a0, hid_a);
    for init_pkt in &wrapped_a[..2] {
        assert_eq!(init_pkt[0] & 0xF0, 0xC0);
        let (rx_d, rx_f) = server_shell1.unwrap_server(init_pkt).unwrap();
        assert_eq!(rx_d, dcid_a0);
        assert!(rx_f.is_empty());
    }
    assert!(server_shell1.has_completed_initial_for_handshake(&hid_a));
    for (orig, zrtt_pkt) in frags_a.iter().zip(wrapped_a[2..].iter()) {
        assert_eq!(zrtt_pkt[0] & 0xF0, 0xD0);
        let (rx_d, rx_f) = server_shell1.unwrap_server(zrtt_pkt).unwrap();
        assert_eq!(rx_d, dcid_a0);
        assert_eq!(&rx_f, orig);
    }

    // ServerHello 2-frame fragments for handshake A share a uniform s2c DCID that is STRICTLY
    // distinct from ClientHello c2s DCID (`AUDIT-FIX-5`: eliminates c2s.dcid == s2c.dcid DPI rule).
    let (_auth, sh_a, _skeys) = server_respond(
        &mut rng,
        &kp,
        &ch_a,
        sample_server_meta(ShellId::QuicV1Mask.as_u8()),
        |a, h3| verify_direct_psk(&psk, a, h3),
    )
    .unwrap();
    let sh_frags_a =
        fragment_handshake(&bundle, WIRE_SERVER_FRAG, &hid_a, &sh_a, SERVER_FRAG_COUNT).unwrap();
    let mut sh_dcids = Vec::new();
    for sh_f in &sh_frags_a {
        let w = shell1.wrap(sh_f).unwrap();
        let sh_d = QuicV1Mask::peek_dcid(&w).unwrap();
        assert_ne!(sh_d, dcid_a0, "s2c handshake DCID must differ from c2s DCID");
        sh_dcids.push(sh_d);
        let (_, u) = shell1.unwrap(&w).unwrap();
        assert_eq!(&u, sh_f);
    }
    assert_eq!(sh_dcids[0], sh_dcids[1]);

    // Wrong key or any bit tamper -> SilentDrop.
    assert_eq!(other_shell1.unwrap(&s1_wire), Err(WireError::SilentDrop));
    for idx in [0, 1, 9, 13, 18, s1_wire.len() - 1] {
        let mut bad = s1_wire.clone();
        bad[idx] ^= 0x01;
        assert_eq!(shell1.unwrap(&bad), Err(WireError::SilentDrop));
    }
    // Non-short-header QUIC byte -> SilentDrop.
    let mut long_hdr = s1_wire.clone();
    long_hdr[0] |= 0x80;
    assert_eq!(shell1.unwrap(&long_hdr), Err(WireError::SilentDrop));
}

#[test]
fn shell2_tls13_knock_structure_and_app_data_framing() {
    let mut rng = OsRng;
    let kp = StaticServerKeypair::generate(&mut rng).unwrap();
    let bundle = kp.public_bundle();
    let verifier = Tls13KnockVerifier::new(&bundle);
    let wrong_verifier = Tls13KnockVerifier::new(
        &StaticServerKeypair::generate(&mut rng)
            .unwrap()
            .public_bundle(),
    );

    let now_unix = 1_796_630_100u64;
    let sni = "cdn.morphpq.org";
    let ch = verifier
        .build_client_hello(&mut rng, sni, now_unix)
        .unwrap();

    // Realistic Chrome 133+ PQ+ECH TLS 1.3 ClientHello wire inspection (`DPI-01`, `P0-05`).
    assert_eq!(&ch[0..3], &[0x16, 0x03, 0x01]);
    assert_eq!(ch[5], 0x01); // ClientHello
    assert_eq!(&ch[9..11], &[0x03, 0x03]); // legacy_version TLS 1.2
    assert_eq!(ch[43], 32); // 32-byte legacy_session_id
    let rec_payload_len = u16::from_be_bytes([ch[3], ch[4]]) as usize;
    assert_eq!(ch.len(), 5 + rec_payload_len);
    assert!(
        (1_680..=2_048).contains(&ch.len()),
        "Chrome 133+ PQ+ECH ClientHello expected in [1680, 2048] B, got {}",
        ch.len()
    );
    assert!(ch.windows(sni.len()).any(|w| w == sni.as_bytes()));
    // Contains X25519MLKEM768 (0x11EC) in supported_groups & updated ALPS codepoint 0x44CD & ECH 0xFE0D (zero legacy 0x4469 ALPS ext).
    assert!(ch.windows(2).any(|w| w == [0x11, 0xEC]));
    assert!(ch.windows(9).any(|w| w == [0x44, 0xCD, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2']));
    assert!(ch.windows(2).any(|w| w == [0xFE, 0x0D]));
    assert!(!ch.windows(9).any(|w| w == [0x44, 0x69, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2']));
    // Contains supported_versions (0x002B, len 7, list_len 6, GREASE + TLS 1.3 0x0304 + TLS 1.2 0x0303).
    assert!(ch
        .windows(11)
        .any(|w| w[0..5] == [0x00, 0x2B, 0x00, 0x07, 0x06] && w[7..11] == [0x03, 0x04, 0x03, 0x03]));
    // Contains exact Chrome 133+ hybrid key_share (0x0033, len 1227 = 0x04CB, shares_len 1225 = 0x04C9,
    // GREASE 1B + single 0x11EC 1,216B (0x04C0) — zero duplicate 0x001D third key_share).
    assert!(ch
        .windows(15)
        .any(|w| w[0..6] == [0x00, 0x33, 0x04, 0xCB, 0x04, 0xC9]
            && w[8..11] == [0x00, 0x01, 0x00]
            && w[11..15] == [0x11, 0xEC, 0x04, 0xC0]));
    // Per-handshake extension permutation produces distinct wire layouts across handshakes.
    let ch_other = verifier
        .build_client_hello(&mut rng, sni, now_unix)
        .unwrap();
    assert_ne!(ch[76..], ch_other[76..]);
    // RFC 8446 §4.4.4 Client Finished under 0x1301 is strictly 53 B (`DPI-02`).
    assert_eq!(morphpq_wire::CLIENT_FINISHED_RECORD_LEN, 53);

    // Valid within [-1, 0, +1] 30-second buckets.
    assert!(verifier.verify_client_hello_at(&ch, now_unix).is_some());
    assert!(verifier
        .verify_client_hello_at(&ch, now_unix - 30)
        .is_some());
    assert!(verifier
        .verify_client_hello_at(&ch, now_unix + 30)
        .is_some());
    // Expired outside bucket window -> rejected.
    assert!(verifier
        .verify_client_hello_at(&ch, now_unix + 90)
        .is_none());
    // Wrong bundle -> rejected.
    assert!(wrong_verifier
        .verify_client_hello_at(&ch, now_unix)
        .is_none());
    // Tampered knock tag -> rejected.
    let mut bad_ch = ch.clone();
    bad_ch[65] ^= 0x04;
    assert!(verifier.verify_client_hello_at(&bad_ch, now_unix).is_none());

    // TLS Application Data record framing (0x17 0x03 0x03 <len>).
    let frame = vec![0x42u8; 512];
    let rec = encode_tls_app_data(&frame).unwrap();
    assert_eq!(&rec[0..3], &[0x17, 0x03, 0x03]);
    assert_eq!(decode_tls_app_data(&rec).unwrap(), frame.as_slice());
    let mut bad_rec = rec.clone();
    bad_rec[0] = 0x15; // alert instead of app data
    assert_eq!(decode_tls_app_data(&bad_rec), Err(WireError::SilentDrop));
}

#[tokio::test]
async fn shell3_wss_cdn_rfc6455_and_async_framing() {
    // Official RFC 6455 §1.3 test vector for Sec-WebSocket-Accept.
    assert_eq!(
        compute_ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );

    // Sync HTTP upgrade + binary frame codec tests.
    let key = "dGhlIHNhbXBsZSBub25jZQ==";
    let req = build_http_upgrade_request("cdn.morphpq.org", "/v1/ws", key).unwrap();
    let parsed = parse_http_upgrade_request(&req).unwrap();
    assert_eq!(parsed.host, "cdn.morphpq.org");
    assert_eq!(parsed.path, "/v1/ws");
    assert_eq!(parsed.ws_key, key);

    let resp = build_http_upgrade_response(key);
    verify_http_upgrade_response(&resp, key).unwrap();
    assert_eq!(
        verify_http_upgrade_response(&resp, "wrongKey=="),
        Err(WireError::SilentDrop)
    );

    let big_payload = vec![0x9Au8; CLIENT_HELLO_LEN];
    let masked = encode_ws_binary_frame(&big_payload, Some([0x12, 0x34, 0x56, 0x78])).unwrap();
    let (decoded, consumed) = decode_ws_binary_frame(&masked, true).unwrap();
    assert_eq!(consumed, masked.len());
    assert_eq!(decoded, big_payload);
    // Server must reject unmasked client frames per RFC 6455 §5.1.
    let unmasked = encode_ws_binary_frame(&big_payload, None).unwrap();
    assert_eq!(
        decode_ws_binary_frame(&unmasked, true),
        Err(WireError::SilentDrop)
    );

    // Full async WssFrameStream handshake + bidirectional MorphPQ binary frame exchange.
    let (client_io, server_io) = tokio::io::duplex(16_384);
    let server_task = tokio::spawn(async move {
        let (mut ws, req) = WssFrameStream::server_handshake(server_io, Some("/morphpq"))
            .await
            .unwrap();
        assert_eq!(req.host, "edge.morphpq.org");
        let rx = ws.read_frame().await.unwrap();
        ws.write_frame(&rx).await.unwrap();
    });

    let mut client_ws =
        WssFrameStream::client_handshake(client_io, "edge.morphpq.org", "/morphpq")
            .await
            .unwrap();
    client_ws.write_frame(&big_payload).await.unwrap();
    let echoed = client_ws.read_frame().await.unwrap();
    assert_eq!(echoed, big_payload);
    server_task.await.unwrap();
}

#[tokio::test]
async fn live_localhost_tcp_shell2_transparent_decoy_fallback_and_encrypted_morphpq_same_port() {
    let mut rng = OsRng;
    let server_kp = Arc::new(StaticServerKeypair::generate(&mut rng).unwrap());
    let server_bundle = server_kp.public_bundle();
    let psk = [0xA5u8; 32];

    const DECOY_HTTP_RESPONSE: &[u8] =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 27\r\nConnection: close\r\n\r\nAuthentic Decoy Web Server!";
    const DECOY_TLS_SENTINEL: &[u8] = b"DECOY_RECEIVED_FOREIGN_TLS_CH:";

    // 1. Spawn a real localhost decoy server handling both HTTP probes and foreign TLS probes.
    let decoy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let decoy_addr = decoy_listener.local_addr().unwrap();
    let decoy_task = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut sock, _) = decoy_listener.accept().await.unwrap();
            let mut req = vec![0u8; 2048];
            let n = sock.read(&mut req).await.unwrap();
            req.truncate(n);
            if req.starts_with(b"GET ") {
                sock.write_all(DECOY_HTTP_RESPONSE).await.unwrap();
            } else {
                // Echo a sentinel + exact received foreign TLS ClientHello length/prefix.
                let mut reply = Vec::new();
                reply.extend_from_slice(DECOY_TLS_SENTINEL);
                reply.extend_from_slice(&(req.len() as u32).to_be_bytes());
                reply.extend_from_slice(&req[..req.len().min(16)]);
                sock.write_all(&reply).await.unwrap();
            }
            let _ = sock.shutdown().await;
        }
    });

    // 2. Spawn MorphPQ Shell 2 TCP server on a single port serving 3 connections:
    //    (a) foreign HTTP probe -> Transparent Decoy Fallback
    //    (b) foreign TLS 1.3 ClientHello probe -> Transparent Decoy Fallback
    //    (c) valid MorphPQ Shell 2 client -> Full True PQ-FS handshake + encrypted data echo!
    let shell2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let shell2_addr = shell2_listener.local_addr().unwrap();
    let server_kp_clone = Arc::clone(&server_kp);
    let bundle_for_srv = server_bundle.clone();

    let shell2_task = tokio::spawn(async move {
        let mut decoy_splices = 0usize;
        let mut morphpq_sessions = 0usize;

        for _ in 0..3 {
            let (sock, _) = shell2_listener.accept().await.unwrap();
            let outcome = peek_or_splice_decoy(sock, &bundle_for_srv, decoy_addr)
                .await
                .unwrap();

            match outcome {
                InspectOutcome::SplicedToDecoy {
                    bytes_to_decoy,
                    bytes_from_decoy,
                } => {
                    assert!(bytes_to_decoy > 0);
                    assert!(bytes_from_decoy > 0);
                    decoy_splices += 1;
                }
                InspectOutcome::MorphPq(mut stream) => {
                    // Complete real morphpq-core True PQ-FS handshake over Shell 2!
                    let ch_bytes = stream.read_frame().await.unwrap();
                    let (_auth, sh_bytes, server_keys) = server_respond(
                        &mut OsRng,
                        &server_kp_clone,
                        &ch_bytes,
                        sample_server_meta(ShellId::Tls13Decoy.as_u8()),
                        |a, h3| verify_direct_psk(&psk, a, h3),
                    )
                    .unwrap();
                    stream.write_frame(&sh_bytes).await.unwrap();

                    // Decrypt incoming XChaCha20-Poly1305 transport packet and echo encrypted reply.
                    let sid = server_keys.rotating_sid(1);
                    let enc_pkt = stream.read_frame().await.unwrap();
                    let (ctr, _flags, pt) = open_transport_packet(
                        &server_keys.tx_c2s,
                        &server_keys.hp_key,
                        &sid,
                        &enc_pkt,
                    )
                    .unwrap();
                    assert_eq!(ctr, 1);

                    let mut reply_pt = b"ECHO:".to_vec();
                    reply_pt.extend_from_slice(&pt);
                    let enc_reply = seal_transport_packet(
                        &mut OsRng,
                        &server_keys.tx_s2c,
                        &server_keys.hp_key,
                        &sid,
                        1,
                        0,
                        &reply_pt,
                        PaddingProfile::MaxPrivacy,
                    )
                    .unwrap();
                    stream.write_frame(&enc_reply).await.unwrap();
                    morphpq_sessions += 1;
                }
            }
        }

        (decoy_splices, morphpq_sessions)
    });

    // --- Test A: Foreign HTTP probe on Shell 2 port gets authentic decoy response ---
    {
        let mut http_probe = tokio::net::TcpStream::connect(shell2_addr).await.unwrap();
        http_probe
            .write_all(b"GET / HTTP/1.1\r\nHost: decoy.local\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        http_probe.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, DECOY_HTTP_RESPONSE);
    }

    // --- Test B: Foreign TLS 1.3 ClientHello (wrong bundle / real browser) gets spliced verbatim ---
    {
        let unrelated_bundle = StaticServerKeypair::generate(&mut OsRng)
            .unwrap()
            .public_bundle();
        let foreign_ch =
            build_tls13_client_hello(&mut OsRng, &unrelated_bundle, "www.cloudflare.com").unwrap();

        let mut tls_probe = tokio::net::TcpStream::connect(shell2_addr).await.unwrap();
        tls_probe.write_all(&foreign_ch).await.unwrap();
        let mut resp = Vec::new();
        tls_probe.read_to_end(&mut resp).await.unwrap();

        let mut expected = Vec::new();
        expected.extend_from_slice(DECOY_TLS_SENTINEL);
        expected.extend_from_slice(&(foreign_ch.len() as u32).to_be_bytes());
        expected.extend_from_slice(&foreign_ch[..16]);
        assert_eq!(resp, expected);
    }

    // --- Test C: Valid MorphPQ Shell 2 client establishes encrypted PQ tunnel on the SAME port ---
    {
        let mut s2_client = connect_shell2(shell2_addr, &server_bundle, "cdn.morphpq.org")
            .await
            .unwrap();

        let (client_hs, ch_bytes) = ClientHandshake::initiate(
            &mut OsRng,
            server_bundle.clone(),
            sample_auth(),
            Some(&psk),
            None,
        )
        .unwrap();
        s2_client.write_frame(&ch_bytes).await.unwrap();

        let sh_bytes = s2_client.read_frame().await.unwrap();
        let (rx_meta, client_keys) = client_hs.finalize(&sh_bytes).unwrap();
        assert_eq!(rx_meta.active_shell, ShellId::Tls13Decoy.as_u8());

        let sid = client_keys.rotating_sid(1);
        let secret_msg = b"MorphPQ-True-PQ-FS-Over-Shell2-Same-Port-443";
        let enc_pkt = seal_transport_packet(
            &mut OsRng,
            &client_keys.tx_c2s,
            &client_keys.hp_key,
            &sid,
            1,
            0,
            secret_msg,
            PaddingProfile::MaxPrivacy,
        )
        .unwrap();
        s2_client.write_frame(&enc_pkt).await.unwrap();

        let enc_reply = s2_client.read_frame().await.unwrap();
        let (ctr, _flags, pt) = open_transport_packet(
            &client_keys.tx_s2c,
            &client_keys.hp_key,
            &sid,
            &enc_reply,
        )
        .unwrap();
        assert_eq!(ctr, 1);
        let mut expected_echo = b"ECHO:".to_vec();
        expected_echo.extend_from_slice(secret_msg);
        assert_eq!(pt, expected_echo);
    }

    decoy_task.await.unwrap();
    let (decoy_splices, morphpq_sessions) = shell2_task.await.unwrap();
    assert_eq!(decoy_splices, 2);
    assert_eq!(morphpq_sessions, 1);
}

#[tokio::test]
async fn shell2_empty_fin_does_not_dial_decoy() {
    let kp = StaticServerKeypair::generate(&mut OsRng).unwrap();
    let bundle = kp.public_bundle();

    // Decoy listener that must NOT receive any connection on a 0-byte connect+FIN.
    let decoy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let decoy_addr = decoy_listener.local_addr().unwrap();

    let shell2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let shell2_addr = shell2_listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        let (sock, _) = shell2_listener.accept().await.unwrap();
        peek_or_splice_decoy(sock, &bundle, decoy_addr).await
    });

    // Connect and immediately drop (0 bytes sent -> FIN).
    let client = tokio::net::TcpStream::connect(shell2_addr).await.unwrap();
    drop(client);

    let outcome = srv.await.unwrap();
    assert!(matches!(outcome, Err(WireError::Closed)));

    // Confirm decoy received zero connections.
    let decoy_accept =
        tokio::time::timeout(Duration::from_millis(50), decoy_listener.accept()).await;
    assert!(decoy_accept.is_err(), "0-byte FIN must not dial decoy_addr");
}

#[test]
fn reassembly_ring_per_subnet_quota_isolates_5000_packet_flood_from_legitimate_client() {
    use std::net::Ipv6Addr;

    let mut rng = OsRng;
    let kp = StaticServerKeypair::generate(&mut rng).unwrap();
    let bundle = kp.public_bundle();
    let psk = [0xA7u8; 32];

    let (_client_hs, ch_bytes) =
        ClientHandshake::initiate(&mut rng, bundle.clone(), sample_auth(), Some(&psk), None)
            .unwrap();
    let legit_hid: [u8; 8] = ch_bytes[4..12].try_into().unwrap();
    let legit_frags = fragment_handshake(
        &bundle,
        WIRE_CLIENT_FRAG,
        &legit_hid,
        &ch_bytes,
        CLIENT_FRAG_COUNT,
    )
    .unwrap();

    let mut ring = ReassemblyRing::for_server(&bundle);
    let t0 = Instant::now();
    let legit_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));

    // Legitimate client starts a 3-fragment handshake (fragments 0 and 2 arrive first).
    assert_eq!(ring.insert_from_peer_at(legit_ip, &legit_frags[0], t0).unwrap(), None);
    assert_eq!(ring.insert_from_peer_at(legit_ip, &legit_frags[2], t0).unwrap(), None);
    assert_eq!(ring.subnet_active_slots(legit_ip), 1);

    // Cross-subnet AND same-CGNAT-/24 conflicting fragment spoofing of the same handshake_id
    // from another SocketAddr is strictly isolated into its own SocketAddr-keyed slot (`AUDIT-FIX-5`)
    // and can NEVER poison or drop `legit_ip`'s active slot!
    let legit_addr = SocketAddr::new(legit_ip, 51000);
    let cgnat_attacker = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)), 52000);
    let mut alt_ch = ch_bytes.clone();
    alt_ch[20] ^= 0xFF;
    let alt_frags = fragment_handshake(
        &bundle,
        WIRE_CLIENT_FRAG,
        &legit_hid,
        &alt_ch,
        CLIENT_FRAG_COUNT,
    )
    .unwrap();
    // Attacker behind the SAME /24 injects conflicting frag[0] with identical handshake_id:
    assert_eq!(
        ring.insert_from_peer_addr_at(cgnat_attacker, &alt_frags[0], t0)
            .unwrap(),
        None
    );
    // Legitimate client on a distinct SocketAddr inside the same /24 is completely unaffected!
    assert_eq!(
        ring.insert_from_peer_addr_at(legit_addr, &legit_frags[0], t0)
            .unwrap(),
        None
    );
    assert_eq!(
        ring.insert_from_peer_addr_at(legit_addr, &legit_frags[2], t0)
            .unwrap(),
        None
    );
    let cgnat_ok = ring
        .insert_from_peer_addr_at(legit_addr, &legit_frags[1], t0)
        .unwrap()
        .expect("legitimate handshake behind CGNAT /24 must not be poisoned by neighbor");
    assert_eq!(cgnat_ok.payload, ch_bytes);
    // Clean up cgnat_attacker's incomplete slot by letting the test's existing `legit_ip:0` continue:
    assert_eq!(ring.subnet_active_slots(legit_ip), 2); // legit_ip:0 + cgnat_attacker
    let rogue_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
    assert_eq!(
        ring.insert_from_peer_at(rogue_ip, &legit_frags[1], t0)
            .unwrap(),
        None
    );

    // Flood 5,000 forged valid-MAC frag_idx=0/3 packets from various IPs in attacker /24 subnet.
    // Even though 5,000 > DEFAULT_MAX_SLOTS (4,096), attacker subnet is capped at 64 slots
    // and can ONLY recycle its own oldest partial slots without ever evicting legit_ip!
    let dummy_payload = vec![0x42u8; CLIENT_HELLO_LEN];
    for seq in 0u64..5_000 {
        let mut fake_hid = seq.to_le_bytes();
        fake_hid[7] ^= 0xAA;
        if fake_hid == legit_hid {
            fake_hid[0] ^= 0xFF;
        }
        let fake_frags = fragment_handshake(
            &bundle,
            WIRE_CLIENT_FRAG,
            &fake_hid,
            &dummy_payload,
            CLIENT_FRAG_COUNT,
        )
        .unwrap();
        let attacker_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, (seq % 250 + 1) as u8));
        assert_eq!(
            ring.insert_from_peer_at(attacker_ip, &fake_frags[0], t0).unwrap(),
            None
        );
    }

    let attacker_sample_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
    assert_eq!(ring.subnet_active_slots(attacker_sample_ip), ring.max_slots_per_subnet());
    assert_eq!(ring.subnet_active_slots(legit_ip), 2);
    assert_eq!(ring.active_slots(), ring.max_slots_per_subnet() + 2);

    // Legitimate client's final fragment 1 arrives and MUST reassemble cleanly without eviction!
    let completed = ring
        .insert_from_peer_at(legit_ip, &legit_frags[1], t0)
        .unwrap()
        .expect("legitimate handshake must survive attacker /24 flood");
    assert_eq!(completed.handshake_id, legit_hid);
    assert_eq!(completed.payload, ch_bytes);
    assert_eq!(ring.subnet_active_slots(legit_ip), 1); // only cgnat_attacker's incomplete slot remains

    // Also verify IPv6 /48 subnet bucketing isolates floods across IPv6 prefixes.
    let legit_v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x1111, 0, 0, 0, 0, 1));
    assert_eq!(ring.insert_from_peer_at(legit_v6, &legit_frags[0], t0).unwrap(), None);
    for seq in 0u64..200 {
        let fake_hid = (seq + 100_000).to_le_bytes();
        let fake_frags = fragment_handshake(
            &bundle,
            WIRE_CLIENT_FRAG,
            &fake_hid,
            &dummy_payload,
            CLIENT_FRAG_COUNT,
        )
        .unwrap();
        let flood_v6 = IpAddr::V6(Ipv6Addr::new(
            0x2001,
            0x0db8,
            0x9999,
            (seq & 0xFFFF) as u16,
            0,
            0,
            0,
            2,
        ));
        assert_eq!(
            ring.insert_from_peer_at(flood_v6, &fake_frags[0], t0).unwrap(),
            None
        );
    }
    let flood_v6_sample = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x9999, 0, 0, 0, 0, 2));
    assert_eq!(ring.subnet_active_slots(flood_v6_sample), ring.max_slots_per_subnet());
    assert_eq!(ring.insert_from_peer_at(legit_v6, &legit_frags[1], t0).unwrap(), None);
    let v6_done = ring
        .insert_from_peer_at(legit_v6, &legit_frags[2], t0)
        .unwrap()
        .expect("IPv6 legitimate handshake must survive attacker /48 flood");
    assert_eq!(v6_done.payload, ch_bytes);
    assert_eq!(ring.subnet_active_slots(legit_v6), 0);
}

#[test]
fn reassembly_ring_fair_global_eviction_protects_single_slot_subnets_and_validates_per_frag_len() {
    let mut rng = OsRng;
    let kp = StaticServerKeypair::generate(&mut rng).unwrap();
    let bundle = kp.public_bundle();
    let t0 = Instant::now();

    // 1. Per-frag_idx chunk length validation rejects a ClientHello fragment with wrong chunk len.
    let mut ring = ReassemblyRing::for_server(&bundle);
    let short_payload = vec![0xAAu8; 300];
    let bad_frags =
        fragment_handshake(&bundle, WIRE_CLIENT_FRAG, &[7u8; 8], &short_payload, 3).unwrap();
    assert_eq!(ring.insert_at(&bad_frags[0], t0), Err(WireError::SilentDrop));
    assert_eq!(ring.active_slots(), 0);

    // 2. Fair global eviction (`AUD-15`): fill ring (max_slots = 4) with 4 honest 1-slot subnets.
    let mut small = ReassemblyRing::with_config(
        &bundle,
        4,
        1024 * 1024,
        DEFAULT_TTL,
        Some(WIRE_CLIENT_FRAG),
    );
    let payload = vec![0x55u8; CLIENT_HELLO_LEN];
    for s in 1u8..=4 {
        let hid = [s; 8];
        let frags = fragment_handshake(&bundle, WIRE_CLIENT_FRAG, &hid, &payload, 3).unwrap();
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, s, 10));
        assert_eq!(small.insert_from_peer_at(ip, &frags[0], t0).unwrap(), None);
    }
    assert_eq!(small.active_slots(), 4);

    // A 5th subnet arriving when ALL existing subnets hold <= 1 slot MUST fall back to evicting
    // the globally oldest incomplete slot (`DOS-01`), NEVER deadlocking the ring!
    let frags5 = fragment_handshake(&bundle, WIRE_CLIENT_FRAG, &[5u8; 8], &payload, 3).unwrap();
    let ip5 = IpAddr::V4(Ipv4Addr::new(198, 51, 5, 10));
    assert_eq!(
        small
            .insert_from_peer_at(ip5, &frags5[0], t0 + Duration::from_millis(10))
            .unwrap(),
        None
    );
    assert_eq!(small.active_slots(), 4);
    assert_eq!(small.subnet_active_slots(ip5), 1);
    assert_eq!(
        small.subnet_active_slots(IpAddr::V4(Ipv4Addr::new(198, 51, 1, 10))),
        0
    );

    // 3. When one heavy subnet holds 3 slots and one honest subnet holds 1 slot, a new subnet
    //    MUST evict ONLY from the heavy subnet (never the honest 1-slot subnet).
    let mut mixed = ReassemblyRing::with_config(
        &bundle,
        4,
        1024 * 1024,
        DEFAULT_TTL,
        Some(WIRE_CLIENT_FRAG),
    );
    let honest_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 10, 1));
    let heavy_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
    let newcomer_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

    let fh = fragment_handshake(&bundle, WIRE_CLIENT_FRAG, &[10u8; 8], &payload, 3).unwrap();
    assert_eq!(
        mixed
            .insert_from_peer_at(honest_ip, &fh[0], t0)
            .unwrap(),
        None
    );
    for k in 1u8..=3 {
        let f = fragment_handshake(&bundle, WIRE_CLIENT_FRAG, &[20 + k; 8], &payload, 3).unwrap();
        assert_eq!(
            mixed
                .insert_from_peer_at(heavy_ip, &f[0], t0 + Duration::from_millis(k as u64))
                .unwrap(),
            None
        );
    }
    let fnw = fragment_handshake(&bundle, WIRE_CLIENT_FRAG, &[99u8; 8], &payload, 3).unwrap();
    assert_eq!(
        mixed
            .insert_from_peer_at(newcomer_ip, &fnw[0], t0 + Duration::from_millis(10))
            .unwrap(),
        None
    );
    assert_eq!(mixed.subnet_active_slots(honest_ip), 1);
    assert_eq!(mixed.subnet_active_slots(heavy_ip), 2);
    assert_eq!(mixed.subnet_active_slots(newcomer_ip), 1);
}

#[test]
fn obfs_key_separation_and_cookie_double_interval_wipes_both_secrets() {
    use morphpq_wire::{decrypt_cookie_reply_with_obfs, ObfsKey};

    let mut rng = OsRng;
    let kp = StaticServerKeypair::generate(&mut rng).unwrap();
    let bundle = kp.public_bundle();
    let obfs_a = ObfsKey::from_bytes([0x41u8; 32]);
    let obfs_b = ObfsKey::from_bytes([0x42u8; 32]);
    assert!(format!("{obfs_a:?}").contains("REDACTED"));

    // Shell 1 ObfsKey separation: bundle fallback cannot unwrap explicit ObfsKey datagrams.
    let q_obfs = QuicV1Mask::with_obfs_key(&bundle, &obfs_a);
    let q_fallback = QuicV1Mask::new(&bundle);
    let q_other = QuicV1Mask::with_obfs_key(&bundle, &obfs_b);
    let sample_pkt = vec![0x7Au8; 128];
    let wrapped = q_obfs.wrap(&sample_pkt).unwrap();
    assert_eq!(q_obfs.unwrap(&wrapped).unwrap().1, sample_pkt);
    assert_eq!(q_fallback.unwrap(&wrapped), Err(WireError::SilentDrop));
    assert_eq!(q_other.unwrap(&wrapped), Err(WireError::SilentDrop));

    // Shell 2 ObfsKey separation.
    let v_obfs = Tls13KnockVerifier::with_obfs_key(&obfs_a);
    let v_fallback = Tls13KnockVerifier::new(&bundle);
    let ch = v_obfs
        .build_client_hello(&mut rng, "cdn.morphpq.org", 1_796_630_100)
        .unwrap();
    assert!(v_obfs.verify_client_hello_at(&ch, 1_796_630_100).is_some());
    assert!(v_fallback
        .verify_client_hello_at(&ch, 1_796_630_100)
        .is_none());

    // Cookie ObfsKey separation + double-interval rotation wipes BOTH current and previous (`AUD-38`).
    let t0 = Instant::now();
    let mut cookies = CookieGenerator::with_interval_and_obfs_key(
        &mut rng,
        &obfs_a,
        Duration::from_secs(120),
        t0,
    );
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)), 44444);
    let hid = [0x11u8; 8];
    let mac1 = [0x22u8; 16];
    let reply = cookies
        .build_cookie_reply(&mut rng, peer, &hid, &mac1, t0)
        .unwrap();
    assert_eq!(
        decrypt_cookie_reply(&bundle, &hid, &mac1, &reply),
        Err(WireError::SilentDrop)
    );
    let cookie = decrypt_cookie_reply_with_obfs(&obfs_a, &hid, &mac1, &reply).unwrap();
    assert!(cookies.verify_cookie(peer, &cookie).is_ok());

    // Jump forward >= 2 * rotation_interval (e.g. 5 minutes idle): BOTH secrets refresh immediately!
    assert!(cookies.rotate_if_needed(&mut rng, t0 + Duration::from_secs(300)));
    assert_eq!(
        cookies.verify_cookie(peer, &cookie),
        Err(WireError::SilentDrop)
    );
}

#[test]
fn shell1_non_deterministic_retransmit_and_variable_handshake_padding() {
    let mut rng = OsRng;
    let kp = StaticServerKeypair::generate(&mut rng).unwrap();
    let bundle = kp.public_bundle();
    let psk = [0x5Cu8; 32];
    let mask = QuicV1Mask::new(&bundle);

    let (_hs, ch) =
        ClientHandshake::initiate(&mut rng, bundle.clone(), sample_auth(), Some(&psk), None)
            .unwrap();
    let hid: [u8; 8] = ch[4..12].try_into().unwrap();
    let frags = fragment_handshake(&bundle, WIRE_CLIENT_FRAG, &hid, &ch, CLIENT_FRAG_COUNT).unwrap();

    // Wrapping the exact same handshake fragment twice MUST produce distinct wire bytes (non-deterministic PN)
    // and variable padded lengths within `(1141..=1232]`, while unwrapping back identically.
    let mut observed_lengths = std::collections::HashSet::new();
    let first = mask.wrap(&frags[0]).unwrap();
    let second = mask.wrap(&frags[0]).unwrap();
    assert_ne!(first, second, "retransmitted Shell 1 packet must not repeat wire bytes");
    assert_eq!(mask.unwrap(&first).unwrap().1, frags[0]);
    assert_eq!(mask.unwrap(&second).unwrap().1, frags[0]);

    for _ in 0..32 {
        let w = mask.wrap(&frags[0]).unwrap();
        assert!(w.len() > frags[0].len() + QUIC_MASK_OVERHEAD);
        assert!(w.len() <= 1_232);
        observed_lengths.insert(w.len());
        assert_eq!(mask.unwrap(&w).unwrap().1, frags[0]);
    }
    assert!(
        observed_lengths.len() >= 3,
        "handshake fragment lengths must vary to break fixed 1141/1141/1139 fingerprint"
    );
}

#[tokio::test]
async fn shell2_full_client_hello_mac_knock_replay_decoy_flight_and_empty_timeout_splice() {
    use morphpq_wire::{
        build_tls13_server_hello_flight, peek_or_splice_decoy_with_obfs_and_replay,
        peek_or_splice_decoy_with_timeout, KnockReplayCache, SERVER_ENC_HANDSHAKE_MAX_LEN,
        SERVER_ENC_HANDSHAKE_MIN_LEN,
    };
    use std::sync::Mutex;

    let mut rng = OsRng;
    let kp = StaticServerKeypair::generate(&mut rng).unwrap();
    let bundle = kp.public_bundle();
    let verifier = Tls13KnockVerifier::new(&bundle);
    let now_unix = 1_796_630_100u64;

    // 1. Mutating SNI or padding bytes (past offset 76) MUST invalidate full-ClientHello knock MAC.
    let ch = verifier
        .build_client_hello(&mut rng, "cdn.morphpq.org", now_unix)
        .unwrap();
    assert!(verifier.verify_client_hello_at(&ch, now_unix).is_some());
    let mut tampered_sni = ch.clone();
    let sni_pos = tampered_sni
        .windows(15)
        .position(|w| w == b"cdn.morphpq.org")
        .unwrap();
    tampered_sni[sni_pos] = b'x';
    assert!(
        verifier
            .verify_client_hello_at(&tampered_sni, now_unix)
            .is_none(),
        "SNI mutation past offset 76 must fail full-ClientHello MAC"
    );

    // 2. Server flight includes 1,600..=2,600 B synthetic encrypted TLS 1.3 handshake record.
    let flight = build_tls13_server_hello_flight(&mut rng, &[0xAB; 32]);
    let sh_len = u16::from_be_bytes([flight[3], flight[4]]) as usize;
    let ccs_off = 5 + sh_len;
    assert_eq!(&flight[ccs_off..ccs_off + 6], &[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    let enc_off = ccs_off + 6;
    assert_eq!(&flight[enc_off..enc_off + 3], &[0x17, 0x03, 0x03]);
    let enc_len = u16::from_be_bytes([flight[enc_off + 3], flight[enc_off + 4]]) as usize;
    assert!((SERVER_ENC_HANDSHAKE_MIN_LEN..=SERVER_ENC_HANDSHAKE_MAX_LEN).contains(&enc_len));
    assert_eq!(flight.len(), enc_off + 5 + enc_len);

    // 3. Replaying an authentic Shell 2 ClientHello knock splices the replay to decoy_addr (`AUD-04`).
    let decoy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let decoy_addr = decoy_listener.local_addr().unwrap();
    let decoy_task = tokio::spawn(async move {
        // Conn A: replayed knock arrives with buffered ClientHello bytes; read before reply
        // so Windows TCP closes cleanly with FIN instead of an unread-buffer RST.
        {
            let (mut sock, _) = decoy_listener.accept().await.unwrap();
            let mut req = [0u8; 2048];
            let n = sock.read(&mut req).await.unwrap();
            assert!(n > 0, "replayed knock bytes must be forwarded verbatim to decoy");
            sock.write_all(b"DECOY_OK").await.unwrap();
            let _ = sock.shutdown().await;
        }
        // Conn B: empty-probe inspect timeout (0 buffered bytes) receives decoy banner.
        {
            let (mut sock, _) = decoy_listener.accept().await.unwrap();
            sock.write_all(b"DECOY_OK").await.unwrap();
            let _ = sock.shutdown().await;
        }
    });

    let shell2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let shell2_addr = shell2_listener.local_addr().unwrap();
    let replay_cache = Arc::new(Mutex::new(KnockReplayCache::default()));
    let verifier_srv = verifier.clone();
    let cache_srv = Arc::clone(&replay_cache);

    let srv_task = tokio::spawn(async move {
        // Conn 1: first valid knock -> MorphPq.
        let (s1, _) = shell2_listener.accept().await.unwrap();
        let o1 = peek_or_splice_decoy_with_obfs_and_replay(
            s1,
            &verifier_srv,
            Some(&cache_srv),
            decoy_addr,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert!(matches!(o1, InspectOutcome::MorphPq(_)));

        // Conn 2: exact replay of Conn 1's knock -> SplicedToDecoy!
        let (s2, _) = shell2_listener.accept().await.unwrap();
        let o2 = peek_or_splice_decoy_with_obfs_and_replay(
            s2,
            &verifier_srv,
            Some(&cache_srv),
            decoy_addr,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert!(matches!(o2, InspectOutcome::SplicedToDecoy { .. }));

        // Conn 3: silent empty TCP probe timing out -> SplicedToDecoy (`AUD-24`)!
        let (s3, _) = shell2_listener.accept().await.unwrap();
        let o3 = peek_or_splice_decoy_with_timeout(
            s3,
            &bundle,
            decoy_addr,
            Duration::from_millis(80),
        )
        .await
        .unwrap();
        assert!(matches!(o3, InspectOutcome::SplicedToDecoy { .. }));
    });

    let live_ch = build_tls13_client_hello(&mut OsRng, &kp.public_bundle(), "cdn.morphpq.org")
        .unwrap();
    // Conn 1: first use succeeds and receives ServerHello + CCS + encrypted handshake flight.
    {
        let mut c1 = tokio::net::TcpStream::connect(shell2_addr).await.unwrap();
        c1.write_all(&live_ch).await.unwrap();
        let mut hdr = [0u8; 5];
        c1.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], 0x16);
    }
    // Conn 2: replaying exact same knock bytes receives decoy banner instead of ServerHello!
    {
        let mut c2 = tokio::net::TcpStream::connect(shell2_addr).await.unwrap();
        c2.write_all(&live_ch).await.unwrap();
        let mut out = Vec::new();
        c2.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"DECOY_OK");
    }
    // Conn 3: empty probe holds socket open past 80ms inspect_timeout -> spliced to decoy!
    {
        let mut c3 = tokio::net::TcpStream::connect(shell2_addr).await.unwrap();
        let mut out = Vec::new();
        c3.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"DECOY_OK");
    }

    srv_task.await.unwrap();
    decoy_task.await.unwrap();
}

#[tokio::test]
async fn shell3_404_wrong_path_oversized_control_ping_flood_and_close_reply() {
    use morphpq_wire::MAX_CONSECUTIVE_PINGS;

    // 1. Wrong path returns HTTP 404 Not Found instead of silent close (`AUD-25`).
    let (mut client_io, server_io) = tokio::io::duplex(4096);
    let srv = tokio::spawn(async move {
        WssFrameStream::server_handshake(server_io, Some("/secret-ws")).await
    });
    let req = build_http_upgrade_request("cdn.morphpq.org", "/wrong", "dGhlIHNhbXBsZSBub25jZQ==")
        .unwrap();
    client_io.write_all(&req).await.unwrap();
    let mut resp = Vec::new();
    client_io.read_to_end(&mut resp).await.unwrap();
    assert!(
        std::str::from_utf8(&resp)
            .unwrap()
            .starts_with("HTTP/1.1 404 Not Found\r\n"),
        "wrong path must reply HTTP 404"
    );
    assert!(matches!(srv.await.unwrap(), Err(WireError::SilentDrop)));

    // 2. Oversized control frame (> 125 B PING) rejected per RFC 6455 §5.5 (`AUD-40`).
    let (mut c_ctrl, s_ctrl) = tokio::io::duplex(4096);
    let srv_ctrl = tokio::spawn(async move {
        let (mut ws, _) = WssFrameStream::server_handshake(s_ctrl, Some("/ws"))
            .await
            .unwrap();
        ws.read_frame().await
    });
    let client_ws = WssFrameStream::client_handshake(&mut c_ctrl, "cdn.morphpq.org", "/ws")
        .await
        .unwrap();
    let raw_c = client_ws.into_inner();
    // Masked PING (0x89) with 126-byte payload (len7 = 126, u16_be = 126) -> invalid control len!
    let mut bad_ping = vec![0x89u8, 0x80 | 126, 0x00, 126, 0x11, 0x22, 0x33, 0x44];
    bad_ping.resize(bad_ping.len() + 126, 0x55);
    raw_c.write_all(&bad_ping).await.unwrap();
    assert_eq!(srv_ctrl.await.unwrap(), Err(WireError::SilentDrop));

    // 3. Consecutive PING flood (> MAX_CONSECUTIVE_PINGS) triggers SilentDrop (`AUD-40`).
    let (c_ping, s_ping) = tokio::io::duplex(16_384);
    let srv_ping = tokio::spawn(async move {
        let (mut ws, _) = WssFrameStream::server_handshake(s_ping, Some("/ws"))
            .await
            .unwrap();
        ws.read_frame().await
    });
    let client_ping = WssFrameStream::client_handshake(c_ping, "cdn.morphpq.org", "/ws")
        .await
        .unwrap();
    let mut raw_ping = client_ping.into_inner();
    // Send MAX_CONSECUTIVE_PINGS + 1 masked PING frames (2B payload each).
    let single_ping = [0x89u8, 0x82, 0x10, 0x20, 0x30, 0x40, 0x11, 0x21];
    for _ in 0..=MAX_CONSECUTIVE_PINGS {
        raw_ping.write_all(&single_ping).await.unwrap();
    }
    raw_ping.flush().await.unwrap();
    assert_eq!(srv_ping.await.unwrap(), Err(WireError::SilentDrop));

    // 4. CLOSE frame receives a CLOSE reply before returning WireError::Closed.
    let (c_close, s_close) = tokio::io::duplex(4096);
    let srv_close = tokio::spawn(async move {
        let (mut ws, _) = WssFrameStream::server_handshake(s_close, Some("/ws"))
            .await
            .unwrap();
        ws.read_frame().await
    });
    let client_close = WssFrameStream::client_handshake(c_close, "cdn.morphpq.org", "/ws")
        .await
        .unwrap();
    let mut raw_close = client_close.into_inner();
    // Masked CLOSE (0x88) with 2-byte status 1000 (0x03, 0xE8) masked with [0,0,0,0].
    raw_close
        .write_all(&[0x88, 0x82, 0x00, 0x00, 0x00, 0x00, 0x03, 0xE8])
        .await
        .unwrap();
    raw_close.flush().await.unwrap();
    assert_eq!(srv_close.await.unwrap(), Err(WireError::Closed));
    let mut reply = [0u8; 4];
    raw_close.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [0x88, 0x02, 0x03, 0xE8]);
}

#[test]
fn dos01_reassembly_ring_honest_client_succeeds_under_4096_distinct_slash24_flood() {
    let mut rng = OsRng;
    let kp = StaticServerKeypair::generate(&mut rng).unwrap();
    let bundle = kp.public_bundle();
    let psk = [0x4Cu8; 32];
    let mut ring = ReassemblyRing::for_server(&bundle);
    let t0 = Instant::now();

    // Fill 100% of DEFAULT_MAX_SLOTS (4,096) with 4,096 spoofed 1-fragment packets from 4,096
    // distinct IPv4 /24 prefixes (previously triggered permanent global deadlock!).
    let spoof_payload = vec![0x77u8; CLIENT_HELLO_LEN];
    for seq in 0u32..4_096 {
        let mut hid = [0u8; 8];
        hid[..4].copy_from_slice(&seq.to_le_bytes());
        let frags =
            fragment_handshake(&bundle, WIRE_CLIENT_FRAG, &hid, &spoof_payload, CLIENT_FRAG_COUNT)
                .unwrap();
        let b1 = ((seq >> 8) & 0xFF) as u8;
        let b2 = (seq & 0xFF) as u8;
        let spoof_ip = IpAddr::V4(Ipv4Addr::new(100, b1, b2, 1));
        let now = t0 + Duration::from_micros(u64::from(seq));
        assert_eq!(ring.insert_from_peer_at(spoof_ip, &frags[0], now).unwrap(), None);
    }
    assert_eq!(ring.active_slots(), 4_096);

    // An honest client from a brand-new /24 MUST NOT deadlock and MUST complete all 3 fragments!
    let (_hs, honest_ch) =
        ClientHandshake::initiate(&mut rng, bundle.clone(), sample_auth(), Some(&psk), None)
            .unwrap();
    let honest_hid: [u8; 8] = honest_ch[4..12].try_into().unwrap();
    let honest_frags = fragment_handshake(
        &bundle,
        WIRE_CLIENT_FRAG,
        &honest_hid,
        &honest_ch,
        CLIENT_FRAG_COUNT,
    )
    .unwrap();
    let honest_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)), 54321);
    let t1 = t0 + Duration::from_millis(50);
    assert_eq!(ring.insert_from_peer_addr_at(honest_addr, &honest_frags[0], t1).unwrap(), None);
    assert_eq!(ring.insert_from_peer_addr_at(honest_addr, &honest_frags[2], t1).unwrap(), None);

    // P0-08: Even if 4,096 MORE 1-fragment botnet packets arrive from new distinct /24s while the
    // honest client is at 2/3 fragments (waiting for frag[1] over WAN RTT), single-fragment
    // eviction priority MUST protect the progressing 2/3-complete honest slot!
    for seq in 4_096u32..8_192 {
        let mut hid = [0u8; 8];
        hid[..4].copy_from_slice(&seq.to_le_bytes());
        let frags =
            fragment_handshake(&bundle, WIRE_CLIENT_FRAG, &hid, &spoof_payload, CLIENT_FRAG_COUNT)
                .unwrap();
        let b1 = ((seq >> 8) & 0xFF) as u8;
        let b2 = (seq & 0xFF) as u8;
        let spoof_ip = IpAddr::V4(Ipv4Addr::new(101, b1, b2, 1));
        let now = t1 + Duration::from_micros(u64::from(seq));
        assert_eq!(ring.insert_from_peer_at(spoof_ip, &frags[0], now).unwrap(), None);
    }

    let completed = ring
        .insert_from_peer_addr_at(honest_addr, &honest_frags[1], t1 + Duration::from_millis(20))
        .unwrap()
        .expect("2/3-complete honest client must survive 4,096 new single-fragment subnet flood");
    assert_eq!(completed.payload, honest_ch);
}

#[test]
fn dpi04_shell1_spin_bit_zero_per_handshake_cookie_dcid_and_transport_jitter() {
    let mut rng = OsRng;
    let kp = StaticServerKeypair::generate(&mut rng).unwrap();
    let bundle = kp.public_bundle();
    let mask = QuicV1Mask::new(&bundle);
    let global_dcid = mask.connection_dcid();

    // 1. CookieReply uses per-handshake DCID (NEVER global conn_dcid, distinct across handshakes,
    //    variable padded size > 95 B).
    let mut cookies = CookieGenerator::new(&mut rng, &bundle);
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)), 44444);
    let r1 = cookies
        .build_cookie_reply(&mut rng, peer, &[0x11; 8], &[0xAA; 16], Instant::now())
        .unwrap();
    let r2 = cookies
        .build_cookie_reply(&mut rng, peer, &[0x22; 8], &[0xBB; 16], Instant::now())
        .unwrap();
    let w1 = mask.wrap(&r1).unwrap();
    let w2 = mask.wrap(&r2).unwrap();
    let d1 = QuicV1Mask::peek_dcid(&w1).unwrap();
    let d2 = QuicV1Mask::peek_dcid(&w2).unwrap();
    assert_ne!(d1, global_dcid, "CookieReply must NEVER reuse server-global conn_dcid");
    assert_ne!(d2, global_dcid);
    assert_ne!(d1, d2, "distinct handshakes must get distinct CookieReply DCIDs");
    assert_eq!(w1.len(), morphpq_wire::QUIC_RETRY_COOKIE_DATAGRAM_LEN);
    assert_eq!(w1[0] & 0xF0, 0xF0);
    assert_eq!(mask.unwrap_client(&w1).unwrap().1, r1.to_vec());
    assert_eq!(mask.unwrap_client(&w2).unwrap().1, r2.to_vec());

    // 2. Spin bit (bit 5) MUST be 0 on 100% of packets AND transport jitter eliminates len % 64 == 51!
    let sample_transport = vec![0x5Au8; 96]; // 96 + 19 = 115 -> 115 % 64 == 51 without jitter
    let mut residues = [false; 64];
    for _ in 0..128 {
        let w = mask.wrap(&sample_transport).unwrap();
        assert_eq!(w[0] & 0xE0, 0x40, "RFC 9000 spin bit (bit 5) must stay 0");
        assert!(w.len() <= 1_232);
        residues[w.len() % 64] = true;
        let (_, unwrapped) = mask.unwrap(&w).unwrap();
        assert_eq!(unwrapped, sample_transport);
    }
    let distinct = residues.iter().filter(|&&b| b).count();
    assert!(distinct >= 20, "Shell 1 transport jitter must break udp_len % 64 == 51 (got {distinct})");
}

#[tokio::test]
async fn dpi03_shell2_decoy_splice_does_not_kill_active_keepalive_past_idle_timeout() {
    use morphpq_wire::splice_to_decoy_bounded;

    // Decoy server echoes 4 keep-alive pings spaced 60ms apart (total 240ms > 100ms idle_timeout).
    let decoy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let decoy_addr = decoy_listener.local_addr().unwrap();
    let decoy_task = tokio::spawn(async move {
        let (mut sock, _) = decoy_listener.accept().await.unwrap();
        let mut buf = [0u8; 64];
        for _ in 0..4 {
            let n = sock.read(&mut buf).await.unwrap();
            assert!(n > 0);
            sock.write_all(&buf[..n]).await.unwrap();
        }
        let _ = sock.shutdown().await;
    });

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_task = tokio::spawn(async move {
        let (sock, _) = proxy_listener.accept().await.unwrap();
        splice_to_decoy_bounded(
            sock,
            Vec::new(),
            decoy_addr,
            Duration::from_secs(2),
            Duration::from_millis(120), // idle timeout only — must NOT kill active keepalive at 120ms!
        )
        .await
        .unwrap()
    });

    let mut client = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    for round in 0..4u8 {
        tokio::time::sleep(Duration::from_millis(55)).await;
        let msg = [b'K', round];
        client.write_all(&msg).await.unwrap();
        let mut reply = [0u8; 2];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, msg);
    }
    let _ = client.shutdown().await;
    decoy_task.await.unwrap();
    let outcome = proxy_task.await.unwrap();
    assert!(matches!(
        outcome,
        InspectOutcome::SplicedToDecoy {
            bytes_to_decoy: 8,
            bytes_from_decoy: 8
        }
    ));
}

#[test]
fn esik2_shell1_wireshark_zeek_rfc9001_initial_decryption_cid_pairing_and_prober_rejection() {
    use morphpq_wire::{decrypt_rfc9001_initial, derive_rfc9001_initial_secrets, ObfsKey};

    let mut rng = OsRng;
    let kp = StaticServerKeypair::generate(&mut rng).unwrap();
    let bundle = kp.public_bundle();
    let obfs = ObfsKey::from_bytes([0x63u8; 32]);
    let mask = QuicV1Mask::with_obfs_key(&bundle, &obfs);
    let psk = [0x91u8; 32];

    let (_hs, ch_bytes) = ClientHandshake::initiate(
        &mut rng,
        bundle.clone(),
        sample_auth(),
        Some(&psk),
        None,
    )
    .unwrap();
    let hid: [u8; 8] = ch_bytes[4..12].try_into().unwrap();
    let ch_mac1: [u8; 16] = ch_bytes[CLIENT_HELLO_LEN - 32..CLIENT_HELLO_LEN - 16]
        .try_into()
        .unwrap();
    let ch_frags =
        fragment_handshake(&bundle, WIRE_CLIENT_FRAG, &hid, &ch_bytes, CLIENT_FRAG_COUNT).unwrap();

    // 1. Client flight: 2 × Initial (0xC0) decrypted by zero-key Wireshark/Zeek + 3 × 0-RTT (0xD0).
    let wrapped_ch = mask.wrap_client_flight(&ch_frags).unwrap();
    assert_eq!(wrapped_ch.len(), morphpq_wire::QUIC_CLIENT_FLIGHT_DATAGRAMS);
    let c_dcid = QuicV1Mask::peek_dcid(&wrapped_ch[0]).unwrap();
    let c_scid = QuicV1Mask::peek_scid(&wrapped_ch[0]).unwrap();
    assert_ne!(c_dcid, c_scid);

    let mut expected_crypto_off = 0usize;
    for (idx, w) in wrapped_ch[..2].iter().enumerate() {
        assert_eq!(w[0] & 0xF0, 0xC0);
        assert!((1_200..=1_232).contains(&w.len()));
        assert_eq!(QuicV1Mask::peek_dcid(w).unwrap(), c_dcid);
        assert_eq!(QuicV1Mask::peek_scid(w).unwrap(), c_scid);

        let (_pn, quic_pt) = decrypt_rfc9001_initial(w, &c_dcid, true)
            .expect("Wireshark/Zeek must decrypt Client Initial cleanly via RFC 9001 salt");
        assert_eq!(quic_pt[0], 0x06, "must start with RFC 9000 CRYPTO frame");
        let (parsed_off, off_vlen) = if (quic_pt[1] & 0xC0) == 0x00 {
            (quic_pt[1] as usize, 1usize)
        } else {
            (
                (((quic_pt[1] & 0x3F) as usize) << 8) | (quic_pt[2] as usize),
                2usize,
            )
        };
        assert_eq!(
            parsed_off, expected_crypto_off,
            "contiguous CRYPTO offset on Initial {idx}"
        );
        let crypto_len =
            (((quic_pt[1 + off_vlen] & 0x3F) as usize) << 8) | (quic_pt[2 + off_vlen] as usize);
        let crypto_end = 1 + off_vlen + 2 + crypto_len;
        assert!(quic_pt[crypto_end..].iter().all(|&b| b == 0x00));
        expected_crypto_off += crypto_len;
        assert!(mask.unwrap_server(w).unwrap().1.is_empty());
    }
    assert!(mask.has_completed_initial_for_handshake(&hid));
    for (idx, w) in wrapped_ch[2..].iter().enumerate() {
        assert_eq!(w[0] & 0xF0, 0xD0);
        assert!((1_200..=1_232).contains(&w.len()));
        assert_eq!(mask.unwrap_server(w).unwrap().1, ch_frags[idx]);
    }

    // 2. CookieReply travels in a 115 B RFC 9000 §17.2.5 QUIC Retry (0xF0) packet with
    //    official RFC 9001 AES-128-GCM Integrity Tag!
    let mut cookies = CookieGenerator::with_obfs_key(&mut rng, &obfs);
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12)), 54321);
    let cookie_raw = cookies
        .build_cookie_reply(&mut rng, peer, &hid, &ch_mac1, Instant::now())
        .unwrap();
    let wrapped_cookie = mask.wrap(&cookie_raw).unwrap();
    assert_eq!(wrapped_cookie[0] & 0xF0, 0xF0);
    assert_eq!(wrapped_cookie.len(), morphpq_wire::QUIC_RETRY_COOKIE_DATAGRAM_LEN);
    assert_eq!(QuicV1Mask::peek_dcid(&wrapped_cookie).unwrap(), c_scid);
    let cookie_s_scid = QuicV1Mask::peek_scid(&wrapped_cookie).unwrap();
    assert_ne!(cookie_s_scid, c_dcid);
    assert_ne!(cookie_s_scid, c_scid);
    assert!(morphpq_wire::verify_quic_retry_integrity_tag(
        morphpq_wire::QUIC_VERSION_1,
        &c_dcid,
        &wrapped_cookie,
    ));
    assert_eq!(mask.unwrap_client(&wrapped_cookie).unwrap().1, cookie_raw.to_vec());

    // 3. ServerHello fragments: legal ServerHello (0xC0) + coalesced [Initial PN=1 || 0xE0 Handshake]!
    let (_auth, sh_bytes, _skeys) = server_respond(
        &mut rng,
        &kp,
        &ch_bytes,
        sample_server_meta(ShellId::QuicV1Mask.as_u8()),
        |a, h3| verify_direct_psk(&psk, a, h3),
    )
    .unwrap();
    let sh_frags =
        fragment_handshake(&bundle, WIRE_SERVER_FRAG, &hid, &sh_bytes, SERVER_FRAG_COUNT).unwrap();
    for (idx, sf) in sh_frags.iter().enumerate() {
        let w = mask.wrap(sf).unwrap();
        assert_eq!(w[0] & 0xF0, 0xC0);
        assert_eq!(QuicV1Mask::peek_dcid(&w).unwrap(), c_scid);
        assert_eq!(QuicV1Mask::peek_scid(&w).unwrap(), cookie_s_scid);
        let (_spn, sq_pt) = decrypt_rfc9001_initial(&w, &c_dcid, false)
            .expect("Wireshark/Zeek must decrypt ServerHello Server Initial");
        assert_eq!(sq_pt[0], 0x06);
        assert_eq!(mask.unwrap_client(&w).unwrap().1, *sf, "server frag {idx} roundtrip");
    }

    // 4. Active prober / foreign Chrome browser sending a 100% valid RFC 9001 QUIC Initial packet
    //    WITHOUT knowing `ObfsKey` MUST be rejected in constant time (`SilentDrop`).
    let wrong_obfs_mask = QuicV1Mask::with_obfs_key(&bundle, &ObfsKey::from_bytes([0x99u8; 32]));
    let foreign_flight = wrong_obfs_mask.wrap_client_flight(&ch_frags).unwrap();
    let foreign_valid_quic_initial = &foreign_flight[0];
    let prober_c_dcid = QuicV1Mask::peek_dcid(foreign_valid_quic_initial).unwrap();
    let _ = derive_rfc9001_initial_secrets(&prober_c_dcid, true).unwrap();
    assert!(decrypt_rfc9001_initial(foreign_valid_quic_initial, &prober_c_dcid, true).is_ok());
    assert_eq!(
        mask.unwrap_server(foreign_valid_quic_initial),
        Err(WireError::SilentDrop)
    );
}

#[tokio::test]
async fn esik2_shell2_ja4_chrome133_parity_immediate_slowloris_splice_and_shell3_ua() {
    use morphpq_wire::{
        compute_ja4_fingerprint, inspect_shell2_initial_flight, KnockReplayCache, ObfsKey,
        Shell2InitialFlight,
    };
    use std::sync::Mutex;

    let mut rng = OsRng;
    let obfs = ObfsKey::from_bytes([0x51u8; 32]);
    let verifier = Tls13KnockVerifier::with_obfs_key(&obfs);

    // 1. Every Fisher-Yates permuted Shell 2 ClientHello MUST produce the exact canonical
    //    Chrome 133+ JA4 fingerprint (`t13d1516h2_8daaf6152771_<chrome133_ja4c>`).
    let first_ch = verifier
        .build_client_hello(&mut rng, "cdn.cloudflare.net", 1_796_630_100)
        .unwrap();
    let canonical_ja4 = compute_ja4_fingerprint(&first_ch).expect("valid JA4");
    assert!(
        canonical_ja4.starts_with("t13d1516h2_8daaf6152771_"),
        "unexpected JA4 prefix (must match Chrome 133+ 15-cipher / 16-ext h2): {canonical_ja4}"
    );
    for _ in 0..32 {
        let ch = verifier
            .build_client_hello(&mut rng, "edge.morphpq.org", 1_796_630_100)
            .unwrap();
        assert_eq!(
            compute_ja4_fingerprint(&ch).as_deref(),
            Some(canonical_ja4.as_str()),
            "extension permutation must preserve invariant Chrome 133+ JA4 fingerprint"
        );
    }

    // 2. Immediate early-byte (`<= 44 B`) Slowloris handoff: oversized record declaration or
    //    44-byte `sid_len = 0` header keeping TCP open (no FIN) MUST splice immediately (`< 250 ms`).
    for partial_probe in [
        vec![0x16, 0x03, 0x01, 0x30, 0x00],
        {
            let mut p = vec![0x16, 0x03, 0x01, 0x07, 0x00, 0x01, 0x00, 0x06, 0xFC, 0x03, 0x03];
            p.resize(43, 0xAA);
            p.push(0x00); // byte 43: legacy_session_id_len = 0 (!= 32)
            p
        },
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let v_clone = verifier.clone();
        let srv = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let t0 = Instant::now();
            let res =
                inspect_shell2_initial_flight(sock, &v_clone, None, Duration::from_secs(5))
                    .await
                    .unwrap();
            (res, t0.elapsed())
        });
        let mut slow_client = tokio::net::TcpStream::connect(addr).await.unwrap();
        slow_client.write_all(&partial_probe).await.unwrap();
        slow_client.flush().await.unwrap();
        let (flight, elapsed) = srv.await.unwrap();
        assert!(
            elapsed < Duration::from_millis(250),
            "Slowloris divergent header stalled for {elapsed:?} instead of immediate decoy splice"
        );
        match flight {
            Shell2InitialFlight::DecoyFallback {
                buffered,
                timed_out,
                ..
            } => {
                assert!(!timed_out);
                assert_eq!(buffered, partial_probe);
            }
            Shell2InitialFlight::MorphPq(_) => panic!("divergent probe must never upgrade"),
        }
        drop(slow_client);
    }

    // 3. Constant-work invalid-MAC vs. replayed-MAC evaluation & timing parity.
    let cache = Arc::new(Mutex::new(KnockReplayCache::default()));
    let live_valid = verifier
        .build_client_hello(
            &mut rng,
            "cdn.cloudflare.net",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap();
    assert!(cache
        .lock()
        .unwrap()
        .check_and_record(&live_valid, Instant::now()));
    let mut invalid_mac_ch = live_valid.clone();
    invalid_mac_ch[64] ^= 0x5A;

    let mut replay_durs = Vec::with_capacity(16);
    let mut invalid_durs = Vec::with_capacity(16);
    for round in 0..16usize {
        for (is_replay, payload) in [(true, &live_valid), (false, &invalid_mac_ch)] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let v_c = verifier.clone();
            let c_c = Arc::clone(&cache);
            let srv = tokio::spawn(async move {
                let (sock, _) = listener.accept().await.unwrap();
                let t0 = Instant::now();
                let res = inspect_shell2_initial_flight(
                    sock,
                    &v_c,
                    Some(&c_c),
                    Duration::from_secs(2),
                )
                .await
                .unwrap();
                (res, t0.elapsed())
            });
            let mut cli = tokio::net::TcpStream::connect(addr).await.unwrap();
            cli.write_all(payload).await.unwrap();
            cli.flush().await.unwrap();
            let (res, dur) = srv.await.unwrap();
            match res {
                Shell2InitialFlight::DecoyFallback {
                    replayed_knock, ..
                } => assert_eq!(replayed_knock, is_replay, "round {round}"),
                Shell2InitialFlight::MorphPq(_) => panic!("must fall back to decoy"),
            }
            if is_replay {
                replay_durs.push(dur);
            } else {
                invalid_durs.push(dur);
            }
        }
    }
    replay_durs.sort_unstable();
    invalid_durs.sort_unstable();
    let med_replay = replay_durs[replay_durs.len() / 2];
    let med_invalid = invalid_durs[invalid_durs.len() / 2];
    let delta = med_replay.abs_diff(med_invalid);
    assert!(
        delta < Duration::from_millis(5),
        "median decoy decision timing diverged ({med_replay:?} vs {med_invalid:?})"
    );

    // 4. Shell 3 HTTP Upgrade request uses realistic Chromium 133 headers (zero static WebSocket-Client/13.0).
    let upgrade =
        build_http_upgrade_request("cdn.morphpq.org", "/ws", "dGhlIHNhbXBsZSBub25jZQ==").unwrap();
    let upgrade_str = std::str::from_utf8(&upgrade).unwrap();
    assert!(upgrade_str.contains("Chrome/133.0.0.0 Safari/537.36"));
    assert!(!upgrade_str.contains("WebSocket-Client/13.0"));
}

fn test_der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(tag);
    if body.len() < 128 {
        out.push(body.len() as u8);
    } else if body.len() < 256 {
        out.push(0x81);
        out.push(body.len() as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

fn build_self_signed_ed25519_cert_and_pkcs8(dns_name: &str) -> (Vec<u8>, Vec<u8>) {
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    let pkcs8_doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let pkcs8_bytes = pkcs8_doc.as_ref().to_vec();
    let kp = Ed25519KeyPair::from_pkcs8(&pkcs8_bytes).unwrap();
    let pub_bytes = kp.public_key().as_ref();

    let ed_alg = test_der_tlv(0x30, &test_der_tlv(0x06, &[0x2B, 0x65, 0x70]));
    let cn_atv = test_der_tlv(
        0x30,
        &[
            test_der_tlv(0x06, &[0x55, 0x04, 0x03]),
            test_der_tlv(0x0C, dns_name.as_bytes()),
        ]
        .concat(),
    );
    let name = test_der_tlv(0x30, &test_der_tlv(0x31, &cn_atv));
    let mut bs = Vec::with_capacity(1 + pub_bytes.len());
    bs.push(0x00);
    bs.extend_from_slice(pub_bytes);
    let spki = test_der_tlv(0x30, &[ed_alg.clone(), test_der_tlv(0x03, &bs)].concat());
    let san_ext = test_der_tlv(
        0x30,
        &[
            test_der_tlv(0x06, &[0x55, 0x1D, 0x11]),
            test_der_tlv(
                0x04,
                &test_der_tlv(0x30, &test_der_tlv(0x82, dns_name.as_bytes())),
            ),
        ]
        .concat(),
    );
    let tbs = test_der_tlv(
        0x30,
        &[
            test_der_tlv(0xA0, &test_der_tlv(0x02, &[0x02])),
            test_der_tlv(0x02, &[0x01]),
            ed_alg.clone(),
            name.clone(),
            test_der_tlv(
                0x30,
                &[
                    test_der_tlv(0x17, b"250101000000Z"),
                    test_der_tlv(0x17, b"350101000000Z"),
                ]
                .concat(),
            ),
            name,
            spki,
            test_der_tlv(0xA3, &test_der_tlv(0x30, &san_ext)),
        ]
        .concat(),
    );
    let sig = kp.sign(&tbs);
    let mut sig_bs = Vec::with_capacity(1 + sig.as_ref().len());
    sig_bs.push(0x00);
    sig_bs.extend_from_slice(sig.as_ref());
    let cert = test_der_tlv(0x30, &[tbs, ed_alg, test_der_tlv(0x03, &sig_bs)].concat());
    (cert, pkcs8_bytes)
}

#[tokio::test]
async fn v33_live_rustls_decoy_calibration_ja4s_hrr_flight_mirroring_and_alert_parity() {
    use morphpq_wire::{
        compute_ja4s_fingerprint, peek_or_splice_decoy_with_profile, DecoyKeyShareMode,
        DecoyTlsProfile, KnockReplayCache, ObfsKey, SHELL2_ENCRYPTED_FATAL_ALERT_WIRE_LEN,
        TLS13_HRR_RANDOM,
    };
    use std::sync::Mutex;

    // 1. Spawn a REAL TLS 1.3 decoy HTTPS server (`tokio_rustls::TlsAcceptor`, cipher 0x1302
    //    `TLS_AES_256_GCM_SHA384`, classical `X25519 0x001D` -> triggers HRR on PQ ClientHello!).
    let (cert_der, key_pkcs8) = build_self_signed_ed25519_cert_and_pkcs8("decoy.example.org");
    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    provider.cipher_suites = vec![rustls::crypto::ring::cipher_suite::TLS13_AES_256_GCM_SHA384];
    let mut srv_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(cert_der)],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key_pkcs8.into()),
        )
        .unwrap();
    srv_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    srv_cfg.send_tls13_tickets = 2;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));

    let decoy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let decoy_addr = decoy_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((sock, _)) = decoy_listener.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acc.accept(sock).await {
                    let _ = tls.write_all(b"HTTP/1.1 200 OK\r\n\r\nREAL_TLS_DECOY").await;
                    let _ = tls.flush().await;
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });

    // 2. Live-calibrate `DecoyTlsProfile` from the running `tokio_rustls` origin!
    let profile = DecoyTlsProfile::calibrate_from_origin(
        decoy_addr,
        "decoy.example.org",
        Duration::from_secs(3),
    )
    .await;
    assert!(profile.calibrated_live_tls);
    assert_eq!(profile.cipher_suite, 0x1302);
    assert_eq!(
        profile.key_share_mode,
        DecoyKeyShareMode::ClassicalX25519 {
            hrr_on_pq_only: true
        }
    );
    assert!(!profile.server_flight_records.is_empty());
    assert!(!profile.post_finished_nst_records.is_empty());

    // 3. Put a passive wire tap in front of MorphPQ Shell 2 serving BOTH:
    //    (a) a foreign Chrome 133 PQ probe (spliced to `decoy_addr`)
    //    (b) an authentic MorphPQ Shell 2 client
    //    and prove their raw wire HRR JA4S fingerprints are 100% IDENTICAL!
    let obfs = ObfsKey::from_bytes([0x6Du8; 32]);
    let verifier = Tls13KnockVerifier::with_obfs_key(&obfs);
    let shell2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let shell2_addr = shell2_listener.local_addr().unwrap();
    let v_srv = verifier.clone();
    let p_srv = profile.clone();

    let srv_task = tokio::spawn(async move {
        let cache = Mutex::new(KnockReplayCache::default());
        let cache = Arc::new(cache);
        let mut conn_tasks = Vec::new();
        for _ in 0..3 {
            let (sock, _) = shell2_listener.accept().await.unwrap();
            let v_c = v_srv.clone();
            let p_c = p_srv.clone();
            let c_c = Arc::clone(&cache);
            conn_tasks.push(tokio::spawn(async move {
                if let Ok(InspectOutcome::MorphPq(mut s)) = peek_or_splice_decoy_with_profile(
                    sock,
                    &v_c,
                    Some(&c_c),
                    &p_c,
                    decoy_addr,
                    Duration::from_secs(3),
                )
                .await
                {
                    if let Ok(msg) = s.read_frame().await {
                        s.write_frame(&msg).await.unwrap();
                        let _ = s.read_frame().await;
                    }
                }
            }));
        }
        for t in conn_tasks {
            let _ = t.await;
        }
    });

    // 3a. Foreign Chrome 133 PQ probe (invalid knock tag) -> spliced to real rustls decoy -> capture Decoy HRR JA4S!
    let mut foreign_ch = verifier
        .build_client_hello(&mut OsRng, "decoy.example.org", 1_796_635_000)
        .unwrap();
    foreign_ch[62] ^= 0xFF;
    let decoy_hrr_ja4s = {
        let mut probe = tokio::net::TcpStream::connect(shell2_addr).await.unwrap();
        probe.write_all(&foreign_ch).await.unwrap();
        let mut hdr = [0u8; 5];
        probe.read_exact(&mut hdr).await.unwrap();
        let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        let mut rec = vec![0u8; 5 + rlen];
        rec[..5].copy_from_slice(&hdr);
        probe.read_exact(&mut rec[5..]).await.unwrap();
        assert_eq!(&rec[11..43], &TLS13_HRR_RANDOM);
        let mut drain = [0u8; 64];
        let _ = tokio::time::timeout(Duration::from_millis(20), probe.read(&mut drain)).await;
        let _ = probe.shutdown().await;
        compute_ja4s_fingerprint(&rec).unwrap()
    };

    // 3b. Authentic MorphPQ knock -> handled by Shell 2 -> capture MorphPQ HRR JA4S and prove equality!
    let authentic_ch = morphpq_wire::build_tls13_client_hello_with_obfs(
        &mut OsRng,
        &obfs,
        "decoy.example.org",
    )
    .unwrap();
    let morphpq_hrr_ja4s = {
        let mut probe = tokio::net::TcpStream::connect(shell2_addr).await.unwrap();
        probe.write_all(&authentic_ch).await.unwrap();
        let mut hdr = [0u8; 5];
        probe.read_exact(&mut hdr).await.unwrap();
        let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        let mut rec = vec![0u8; 5 + rlen];
        rec[..5].copy_from_slice(&hdr);
        probe.read_exact(&mut rec[5..]).await.unwrap();
        assert_eq!(&rec[11..43], &TLS13_HRR_RANDOM);
        let mut drain = [0u8; 64];
        let _ = tokio::time::timeout(Duration::from_millis(20), probe.read(&mut drain)).await;
        let _ = probe.shutdown().await;
        compute_ja4s_fingerprint(&rec).unwrap()
    };
    assert_eq!(
        morphpq_hrr_ja4s, decoy_hrr_ja4s,
        "MorphPQ Shell 2 HRR JA4S must match calibrated live decoy origin 1:1"
    );

    // 3c. Full end-to-end MorphPQ client connect over calibrated HRR + 0x1302 + NST + 24 B Alert teardown:
    let mut live_cli =
        morphpq_wire::connect_shell2_with_obfs(shell2_addr, &obfs, "decoy.example.org")
            .await
            .unwrap();
    live_cli.write_frame(b"calibrated-live-parity").await.unwrap();
    let echoed = live_cli.read_frame().await.unwrap();
    assert_eq!(echoed, b"calibrated-live-parity");

    let mut raw = live_cli.into_inner();
    raw.write_all(&[0x17, 0x03, 0x03, 0x00, 0x20, 0xAA, 0xBB, 0xCC, 0xDD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut alert_out = Vec::new();
    raw.read_to_end(&mut alert_out).await.unwrap();
    assert_eq!(alert_out.len(), SHELL2_ENCRYPTED_FATAL_ALERT_WIRE_LEN);
    srv_task.await.unwrap();
}
