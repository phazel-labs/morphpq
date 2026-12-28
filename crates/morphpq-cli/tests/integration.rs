// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-MorphPQ-Commercial

//! End-to-end localhost socket integration tests for MorphPQ v1.0 (`morphpq-cli`).

#![forbid(unsafe_code)]

use morphpq_auth::{BlindToken, ClientBlindSession, EpochVerifier, IssuerKeypair, DEFAULT_MAX_SPENT};
use morphpq_cli::bench::run_benchmarks;
use morphpq_cli::cli::{BenchArgs, ClientShellSelection, ServerMode, UdpShellMode};
use morphpq_cli::client::{ClientAuth, ClientConfig, MorphClientSession};
use morphpq_cli::dataplane::{build_ipv4_packet, build_ipv6_packet, InMemoryTun, DEFAULT_TUN_MTU};
use morphpq_cli::decoy::{DecoyServerHandle, DEFAULT_DECOY_BODY};
use morphpq_cli::ipam::IpamConfig;
use morphpq_cli::keygen::{EpochReloadSpec, PskSecret};
use morphpq_cli::server::{MorphServerHandle, ServerConfig};
use morphpq_core::{PaddingProfile, StaticServerKeypair, TRANSPORT_OVERHEAD};
use morphpq_wire::ShellId;
use rand_core::OsRng;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

/// Issue a fresh zero-RSA 64-byte Blind-Schnorr Ristretto255 token via full blind protocol.
fn issue_blind_token(issuer: &IssuerKeypair) -> BlindToken {
    let mut rng = OsRng;
    let (nonce, r_bytes) = issuer.start_signing(&mut rng).unwrap();
    let pk = issuer.public_key_bytes();
    let (client_session, blinded_c) =
        ClientBlindSession::blind(&mut rng, issuer.epoch_id(), &pk, &r_bytes).unwrap();
    let s_bytes = issuer.sign_blinded(nonce, blinded_c).unwrap();
    client_session.unblind_and_verify(&s_bytes).unwrap()
}

#[tokio::test]
async fn e2e_shell0_and_shell1_blind_token_echo_roaming_and_double_spend_reject() {
    let epoch_id = 20_429u32;
    let issuer = IssuerKeypair::generate(&mut OsRng, epoch_id);
    let server_kp = Arc::new(StaticServerKeypair::generate(&mut OsRng).unwrap());

    // Server holds ONLY the public epoch key `issuer_pk_epoch` (never the secret key!).
    let verifier = Arc::new(Mutex::new(
        EpochVerifier::new(epoch_id, issuer.public_key_bytes(), DEFAULT_MAX_SPENT).unwrap(),
    ));

    let mut srv_cfg = ServerConfig::new(Arc::clone(&server_kp), Arc::clone(&verifier));
    srv_cfg.udp_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.udp_shell = UdpShellMode::Auto;

    let server = MorphServerHandle::spawn(srv_cfg).await.unwrap();
    let udp_addr = server.udp_addr.unwrap();
    let bundle = server.public_bundle.clone();

    // --- Part A: Shell 0 (RawUdp) + Blind Token + Live UDP Port Roaming ---
    let token_s0 = issue_blind_token(&issuer);
    let cfg_s0 = ClientConfig {
        server_udp: Some(udp_addr),
        server_tcp: None,
        server_wss: None,
        server_bundle: bundle.clone(),
        obfs_key: None,
        auth: ClientAuth::BlindToken {
            epoch_id,
            token: token_s0.clone(),
        },
        shell: ClientShellSelection::Shell0RawUdp,
        profile: PaddingProfile::Balanced,
        timeout: Duration::from_secs(2),
        sni_host: "cdn.example.com".to_string(),
        wss_path: "/ws".to_string(),
    };

    let mut sess_s0 = MorphClientSession::connect(&cfg_s0).await.unwrap();
    assert_eq!(sess_s0.active_shell(), ShellId::RawUdp);

    let (echo1, _rtt1, _) = sess_s0.echo(b"shell0-before-roam-packet-1").await.unwrap();
    assert_eq!(echo1, b"shell0-before-roam-packet-1");

    // Mid-session live UDP roaming: bind a brand-new local UDP source port without re-handshaking!
    let (old_s0, new_s0) = sess_s0.roam_udp().await.unwrap();
    assert_ne!(old_s0, new_s0);

    for i in 0..4 {
        let msg = format!("shell0-after-roam-zero-loss-{i}");
        let (echoed, _, _) = sess_s0.echo(msg.as_bytes()).await.unwrap();
        assert_eq!(echoed, msg.as_bytes());
    }
    assert_eq!(server.stats.roaming_events.load(Ordering::Relaxed), 1);

    // Double-spend replay of token_s0 MUST be rejected by RAM-only EpochVerifier!
    let mut replay_cfg = cfg_s0.clone();
    replay_cfg.timeout = Duration::from_millis(250);
    let replay_res = MorphClientSession::connect(&replay_cfg).await;
    assert!(
        replay_res.is_err(),
        "reused blind token must be rejected by server spent_set"
    );
    assert!(server.stats.handshakes_rejected.load(Ordering::Relaxed) >= 1);

    // --- Part B: Shell 1 (QuicV1Mask) + Fresh Blind Token + Live UDP Port Roaming ---
    let token_s1 = issue_blind_token(&issuer);
    let cfg_s1 = ClientConfig {
        server_udp: Some(udp_addr),
        server_tcp: None,
        server_wss: None,
        server_bundle: bundle,
        obfs_key: None,
        auth: ClientAuth::BlindToken {
            epoch_id,
            token: token_s1,
        },
        shell: ClientShellSelection::Shell1QuicV1,
        profile: PaddingProfile::MaxPrivacy,
        timeout: Duration::from_secs(2),
        sni_host: "cdn.example.com".to_string(),
        wss_path: "/ws".to_string(),
    };

    let mut sess_s1 = MorphClientSession::connect(&cfg_s1).await.unwrap();
    assert_eq!(sess_s1.active_shell(), ShellId::QuicV1Mask);

    let (echo_q1, _, _) = sess_s1.echo(b"shell1-quic-before-roam").await.unwrap();
    assert_eq!(echo_q1, b"shell1-quic-before-roam");

    let (old_s1, new_s1) = sess_s1.roam_udp().await.unwrap();
    assert_ne!(old_s1, new_s1);

    for i in 0..4 {
        let msg = format!("shell1-quic-after-roam-zero-loss-{i}");
        let (echoed, _, _) = sess_s1.echo(msg.as_bytes()).await.unwrap();
        assert_eq!(echoed, msg.as_bytes());
    }

    assert_eq!(server.stats.roaming_events.load(Ordering::Relaxed), 2);
    assert_eq!(server.stats.handshakes_completed.load(Ordering::Relaxed), 2);
    assert_eq!(verifier.lock().unwrap().spent_count(), 2);

    server.stop().await;
}

#[tokio::test]
async fn e2e_shell2_same_port_valid_morphpq_and_transparent_decoy_fallback() {
    let epoch_id = 20_430u32;
    let issuer = IssuerKeypair::generate(&mut OsRng, epoch_id);
    let server_kp = Arc::new(StaticServerKeypair::generate(&mut OsRng).unwrap());
    let decoy = DecoyServerHandle::spawn("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();

    let verifier = Arc::new(Mutex::new(
        EpochVerifier::new(epoch_id, issuer.public_key_bytes(), DEFAULT_MAX_SPENT).unwrap(),
    ));
    let mut srv_cfg = ServerConfig::new(Arc::clone(&server_kp), verifier);
    srv_cfg.udp_listen = None;
    srv_cfg.tcp_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.decoy_addr = Some(decoy.addr);

    let server = MorphServerHandle::spawn(srv_cfg).await.unwrap();
    let shared_tcp_port = server.tcp_addr.unwrap();

    // 1. Foreign HTTP active probe hitting the MorphPQ Shell 2 TCP port receives authentic decoy HTTP!
    {
        let mut probe = TcpStream::connect(shared_tcp_port).await.unwrap();
        probe
            .write_all(b"GET /index.html HTTP/1.1\r\nHost: decoy.example\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        probe.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8(resp).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK"));
        assert!(text.contains(DEFAULT_DECOY_BODY));
    }

    // 2. Valid MorphPQ Shell 2 client (with Blind Token) establishes encrypted tunnel on EXACT SAME port!
    let token = issue_blind_token(&issuer);
    let client_cfg = ClientConfig {
        server_udp: None,
        server_tcp: Some(shared_tcp_port),
        server_wss: None,
        server_bundle: server.public_bundle.clone(),
        obfs_key: None,
        auth: ClientAuth::BlindToken { epoch_id, token },
        shell: ClientShellSelection::Shell2Tls13Decoy,
        profile: PaddingProfile::MaxPrivacy,
        timeout: Duration::from_secs(2),
        sni_host: "edge.morphpq.example".to_string(),
        wss_path: "/ws".to_string(),
    };

    let mut session = MorphClientSession::connect(&client_cfg).await.unwrap();
    assert_eq!(session.active_shell(), ShellId::Tls13Decoy);

    for i in 0..5 {
        let msg = format!("shell2-tls13-encrypted-tunnel-frame-{i}");
        let (echoed, _, _) = session.echo(msg.as_bytes()).await.unwrap();
        assert_eq!(echoed, msg.as_bytes());
    }

    assert_eq!(server.stats.decoy_splices.load(Ordering::Relaxed), 1);
    assert_eq!(server.stats.handshakes_completed.load(Ordering::Relaxed), 1);
    assert_eq!(server.stats.packets_echoed.load(Ordering::Relaxed), 5);

    server.stop().await;
    decoy.stop().await;
}

#[tokio::test]
async fn e2e_adaptive_escalation_shell0_to_shell1_and_shell2() {
    let server_kp = Arc::new(StaticServerKeypair::generate(&mut OsRng).unwrap());
    let psk = PskSecret::generate(&mut OsRng);

    // Case A: UDP server enforces Shell 1 (QuicV1Mask) ONLY -> AdaptiveAuto escalates 0 -> 1!
    {
        let mut srv_cfg = ServerConfig::new(
            Arc::clone(&server_kp),
            Arc::new(Mutex::new(EpochVerifier::psk_only())),
        );
        srv_cfg.udp_listen = Some("127.0.0.1:0".parse().unwrap());
        srv_cfg.udp_shell = UdpShellMode::QuicV1Mask;
        srv_cfg.psk = Some(psk.clone());

        let server = MorphServerHandle::spawn(srv_cfg).await.unwrap();
        let cfg = ClientConfig {
            server_udp: server.udp_addr,
            server_tcp: None,
            server_wss: None,
            server_bundle: server.public_bundle.clone(),
            obfs_key: None,
            auth: ClientAuth::DirectPsk(psk.clone()),
            shell: ClientShellSelection::AdaptiveAuto,
            profile: PaddingProfile::Gaming,
            timeout: Duration::from_millis(180),
            sni_host: "adaptive.example".to_string(),
            wss_path: "/ws".to_string(),
        };

        let mut sess = MorphClientSession::connect(&cfg).await.unwrap();
        assert_eq!(sess.active_shell(), ShellId::QuicV1Mask);
        let (echoed, _, _) = sess.echo(b"escalated-to-shell1").await.unwrap();
        assert_eq!(echoed, b"escalated-to-shell1");
        server.stop().await;
    }

    // Case B: UDP blackholed (all UDP dropped), TCP Shell 2 open -> AdaptiveAuto escalates 0 -> 1 -> 2!
    {
        let blackhole_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let blackhole_addr = blackhole_udp.local_addr().unwrap();
        let decoy = DecoyServerHandle::spawn("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();

        let mut srv_cfg = ServerConfig::new(
            Arc::clone(&server_kp),
            Arc::new(Mutex::new(EpochVerifier::psk_only())),
        );
        srv_cfg.udp_listen = None;
        srv_cfg.tcp_listen = Some("127.0.0.1:0".parse().unwrap());
        srv_cfg.decoy_addr = Some(decoy.addr);
        srv_cfg.psk = Some(psk.clone());

        let server = MorphServerHandle::spawn(srv_cfg).await.unwrap();
        let cfg = ClientConfig {
            server_udp: Some(blackhole_addr),
            server_tcp: server.tcp_addr,
            server_wss: None,
            server_bundle: server.public_bundle.clone(),
            obfs_key: None,
            auth: ClientAuth::DirectPsk(psk),
            shell: ClientShellSelection::AdaptiveAuto,
            profile: PaddingProfile::Balanced,
            timeout: Duration::from_millis(180),
            sni_host: "adaptive.example".to_string(),
            wss_path: "/ws".to_string(),
        };

        let mut sess = MorphClientSession::connect(&cfg).await.unwrap();
        assert_eq!(sess.active_shell(), ShellId::Tls13Decoy);
        let (echoed, _, _) = sess.echo(b"escalated-to-shell2-tls13").await.unwrap();
        assert_eq!(echoed, b"escalated-to-shell2-tls13");

        drop(blackhole_udp);
        server.stop().await;
        decoy.stop().await;
    }
}

#[tokio::test]
async fn e2e_shell3_wss_cookie_challenge_and_padding_profiles() {
    let server_kp = Arc::new(StaticServerKeypair::generate(&mut OsRng).unwrap());
    let psk = PskSecret::generate(&mut OsRng);

    let mut srv_cfg = ServerConfig::new(
        Arc::clone(&server_kp),
        Arc::new(Mutex::new(EpochVerifier::psk_only())),
    );
    srv_cfg.udp_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.wss_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.udp_shell = UdpShellMode::RawUdp;
    srv_cfg.psk = Some(psk.clone());
    srv_cfg.require_cookie = true; // Force 76-byte BLAKE3 CookieReply challenge!

    let server = MorphServerHandle::spawn(srv_cfg).await.unwrap();

    // 1. UDP Shell 0 with CookieReply challenge + MaxPrivacy 256B bucket verification.
    let udp_cfg = ClientConfig {
        server_udp: server.udp_addr,
        server_tcp: None,
        server_wss: None,
        server_bundle: server.public_bundle.clone(),
        obfs_key: None,
        auth: ClientAuth::DirectPsk(psk.clone()),
        shell: ClientShellSelection::Shell0RawUdp,
        profile: PaddingProfile::MaxPrivacy,
        timeout: Duration::from_secs(2),
        sni_host: "cdn.example.com".to_string(),
        wss_path: "/ws".to_string(),
    };
    let mut udp_sess = MorphClientSession::connect(&udp_cfg).await.unwrap();
    assert_eq!(server.stats.cookie_challenges_sent.load(Ordering::Relaxed), 1);

    let (echoed, _, wire_len) = udp_sess.echo(b"short-payload").await.unwrap();
    assert_eq!(echoed, b"short-payload");
    assert!(
        (256 + TRANSPORT_OVERHEAD..=256 + 63 + TRANSPORT_OVERHEAD).contains(&wire_len),
        "MaxPrivacy must pad short packet into jittered 256..=319B bucket + 32B overhead, got {wire_len}"
    );

    // 2. Shell 3 (WssCdn) end-to-end handshake + encrypted echo.
    let wss_cfg = ClientConfig {
        server_udp: None,
        server_tcp: None,
        server_wss: server.wss_addr,
        server_bundle: server.public_bundle.clone(),
        obfs_key: None,
        auth: ClientAuth::DirectPsk(psk),
        shell: ClientShellSelection::Shell3WssCdn,
        profile: PaddingProfile::Gaming,
        timeout: Duration::from_secs(2),
        sni_host: "cdn.morphpq.example".to_string(),
        wss_path: "/ws".to_string(),
    };
    let mut wss_sess = MorphClientSession::connect(&wss_cfg).await.unwrap();
    assert_eq!(wss_sess.active_shell(), ShellId::WssCdn);
    let (wss_echo, _, _) = wss_sess.echo(b"shell3-wss-cdn-payload").await.unwrap();
    assert_eq!(wss_echo, b"shell3-wss-cdn-payload");

    server.stop().await;
}

#[tokio::test]
async fn e2e_bench_subcommand_runs_and_measures_real_values() {
    let report = run_benchmarks(&BenchArgs {
        handshake_runs: 5,
        throughput_packets: 1_000,
        decoy_runs: 5,
    })
    .await
    .unwrap();

    assert_eq!(report.handshake_udp.samples, 5);
    assert!(report.handshake_udp.min_ms > 0.0);
    assert!(report.handshake_udp.p50_ms <= report.handshake_udp.p95_ms);
    assert!(report.handshake_udp.p95_ms <= report.handshake_udp.max_ms);

    assert!(report.transport_seal_only.mbps > 0.0);
    assert!(report.transport_roundtrip.mbps > 0.0);
    assert!(report.transport_balanced_seal_only.mbps > 0.0);
    assert!(report.transport_balanced_roundtrip.mbps > 0.0);

    assert_eq!(report.decoy_fallback.samples, 5);
    assert!(report.decoy_fallback.min_ms > 0.0);

    let table = report.format_table();
    assert!(table.contains("True PQ-FS"));
    assert!(table.contains("XChaCha20-Poly1305"));
    assert!(table.contains("In-Memory Crypto Microbenchmark — No Socket/TUN I/O"));
    assert!(table.contains("[Gaming profile]"));
    assert!(table.contains("[Balanced profile]"));
    assert!(table.contains("Transparent Decoy Fallback"));
}

#[tokio::test]
async fn e2e_in_memory_tun_dual_client_udp_and_tcp_bidirectional_ipv4_ipv6_and_anti_spoof() {
    let epoch_id = 20_600u32;
    let issuer = IssuerKeypair::generate(&mut OsRng, epoch_id);
    let server_kp = Arc::new(StaticServerKeypair::generate(&mut OsRng).unwrap());
    let decoy = DecoyServerHandle::spawn("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();

    let (tun_dev, mut tun_peer) = InMemoryTun::pair("morphpq-e2e0", DEFAULT_TUN_MTU);
    let verifier = Arc::new(Mutex::new(
        EpochVerifier::new(epoch_id, issuer.public_key_bytes(), DEFAULT_MAX_SPENT).unwrap(),
    ));

    let mut srv_cfg = ServerConfig::new(Arc::clone(&server_kp), verifier);
    srv_cfg.mode = ServerMode::Tun;
    srv_cfg.tun_device = Some(tun_dev);
    srv_cfg.ipam_config = IpamConfig::default();
    srv_cfg.udp_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.tcp_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.wss_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.decoy_addr = Some(decoy.addr);
    srv_cfg.udp_shell = UdpShellMode::Auto;

    let server = MorphServerHandle::spawn(srv_cfg).await.unwrap();
    let bundle = server.public_bundle.clone();

    // Client A connects over UDP Shell 1 (QuicV1Mask).
    let mut client_udp = MorphClientSession::connect(&ClientConfig {
        server_udp: server.udp_addr,
        server_tcp: None,
        server_wss: None,
        server_bundle: bundle.clone(),
        obfs_key: None,
        auth: ClientAuth::BlindToken {
            epoch_id,
            token: issue_blind_token(&issuer),
        },
        shell: ClientShellSelection::Shell1QuicV1,
        profile: PaddingProfile::Balanced,
        timeout: Duration::from_secs(2),
        sni_host: "cdn.example.com".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .unwrap();

    // Client B connects concurrently over TCP Shell 2 (Tls13Decoy).
    let mut client_tcp = MorphClientSession::connect(&ClientConfig {
        server_udp: None,
        server_tcp: server.tcp_addr,
        server_wss: None,
        server_bundle: bundle.clone(),
        obfs_key: None,
        auth: ClientAuth::BlindToken {
            epoch_id,
            token: issue_blind_token(&issuer),
        },
        shell: ClientShellSelection::Shell2Tls13Decoy,
        profile: PaddingProfile::MaxPrivacy,
        timeout: Duration::from_secs(2),
        sni_host: "edge.morphpq.example".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .unwrap();

    // Client C connects concurrently over TCP Shell 3 (WssCdn).
    let mut client_wss = MorphClientSession::connect(&ClientConfig {
        server_udp: None,
        server_tcp: None,
        server_wss: server.wss_addr,
        server_bundle: bundle,
        obfs_key: None,
        auth: ClientAuth::BlindToken {
            epoch_id,
            token: issue_blind_token(&issuer),
        },
        shell: ClientShellSelection::Shell3WssCdn,
        profile: PaddingProfile::Gaming,
        timeout: Duration::from_secs(2),
        sni_host: "cdn.morphpq.example".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .unwrap();

    let udp_v4 = Ipv4Addr::from(client_udp.server_meta().assigned_tun_v4);
    let udp_v6 = Ipv6Addr::from(client_udp.server_meta().assigned_tun_v6);
    let tcp_v4 = Ipv4Addr::from(client_tcp.server_meta().assigned_tun_v4);
    let tcp_v6 = Ipv6Addr::from(client_tcp.server_meta().assigned_tun_v6);
    let wss_v4 = Ipv4Addr::from(client_wss.server_meta().assigned_tun_v4);
    let wss_v6 = Ipv6Addr::from(client_wss.server_meta().assigned_tun_v6);

    // Every client MUST receive a unique IPv4 and IPv6 lease from RAM IPAM.
    assert_ne!(udp_v4, tcp_v4);
    assert_ne!(udp_v4, wss_v4);
    assert_ne!(tcp_v4, wss_v4);
    assert_ne!(udp_v6, tcp_v6);
    assert_ne!(tcp_v6, wss_v6);
    assert_eq!(server.ipam.lock().unwrap().allocated_count(), 3);

    let ext_v4 = Ipv4Addr::new(1, 1, 1, 1);
    let ext_v6 = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);

    // 0. Authenticated empty keepalive frames (FRAME_FLAG_KEEPALIVE = 0x08) on UDP, TCP Shell 2,
    //    and WSS Shell 3 MUST be silently absorbed in TUN mode without incrementing spoof_drops.
    client_udp.send_keepalive().await.unwrap();
    client_tcp.send_keepalive().await.unwrap();
    client_wss.send_keepalive().await.unwrap();
    let keepalive_tun =
        tokio::time::timeout(Duration::from_millis(60), tun_peer.recv_from_tun()).await;
    assert!(
        keepalive_tun.is_err(),
        "empty keepalive frames must never be injected into TUN"
    );
    assert_eq!(
        server.stats.spoof_drops.load(Ordering::Relaxed),
        0,
        "empty keepalive frames must not increment spoof_drops"
    );

    // 1. Anti-spoofing test: Client A sends IPv4 packet claiming Client B's source IP -> MUST Silent Drop!
    let spoofed_v4 = build_ipv4_packet(tcp_v4, ext_v4, 17, b"spoofed-from-udp");
    client_udp.send_packet(&spoofed_v4).await.unwrap();
    // Client B sends spoofed IPv6 packet claiming Client A's source IPv6 -> MUST Silent Drop!
    let spoofed_v6 = build_ipv6_packet(udp_v6, ext_v6, 17, b"spoofed-from-tcp");
    client_tcp.send_packet(&spoofed_v6).await.unwrap();

    let unexpected =
        tokio::time::timeout(Duration::from_millis(80), tun_peer.recv_from_tun()).await;
    assert!(
        unexpected.is_err(),
        "spoofed L3 packets must never reach the TUN interface"
    );
    assert_eq!(server.stats.spoof_drops.load(Ordering::Relaxed), 2);

    // 2. Uplink: UDP (IPv4 + IPv6), TCP Shell 2 (IPv4 + IPv6), WSS Shell 3 (IPv4) -> TUN.
    let udp_out_v4 = build_ipv4_packet(udp_v4, ext_v4, 17, b"udp-uplink-v4");
    let udp_out_v6 = build_ipv6_packet(udp_v6, ext_v6, 17, b"udp-uplink-v6");
    let tcp_out_v4 = build_ipv4_packet(tcp_v4, ext_v4, 6, b"tcp-uplink-v4");
    let tcp_out_v6 = build_ipv6_packet(tcp_v6, ext_v6, 6, b"tcp-uplink-v6");
    let wss_out_v4 = build_ipv4_packet(wss_v4, ext_v4, 17, b"wss-uplink-v4");

    client_udp.send_packet(&udp_out_v4).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), tun_peer.recv_from_tun())
            .await
            .unwrap()
            .unwrap(),
        udp_out_v4
    );

    client_udp.send_packet(&udp_out_v6).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), tun_peer.recv_from_tun())
            .await
            .unwrap()
            .unwrap(),
        udp_out_v6
    );

    client_tcp.send_packet(&tcp_out_v4).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), tun_peer.recv_from_tun())
            .await
            .unwrap()
            .unwrap(),
        tcp_out_v4
    );

    client_tcp.send_packet(&tcp_out_v6).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), tun_peer.recv_from_tun())
            .await
            .unwrap()
            .unwrap(),
        tcp_out_v6
    );

    client_wss.send_packet(&wss_out_v4).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), tun_peer.recv_from_tun())
            .await
            .unwrap()
            .unwrap(),
        wss_out_v4
    );
    assert_eq!(
        server.stats.packets_forwarded_to_tun.load(Ordering::Relaxed),
        5
    );

    // 3. Downlink: Inject return IPv4 & IPv6 packets into TUN -> reverse-routed to exact client!
    let udp_in_v4 = build_ipv4_packet(ext_v4, udp_v4, 17, b"udp-downlink-v4");
    let udp_in_v6 = build_ipv6_packet(ext_v6, udp_v6, 17, b"udp-downlink-v6");
    let tcp_in_v4 = build_ipv4_packet(ext_v4, tcp_v4, 6, b"tcp-downlink-v4");
    let tcp_in_v6 = build_ipv6_packet(ext_v6, tcp_v6, 6, b"tcp-downlink-v6");
    let wss_in_v6 = build_ipv6_packet(ext_v6, wss_v6, 17, b"wss-downlink-v6");

    tun_peer.send_to_tun(udp_in_v4.clone()).await.unwrap();
    tun_peer.send_to_tun(udp_in_v6.clone()).await.unwrap();
    tun_peer.send_to_tun(tcp_in_v4.clone()).await.unwrap();
    tun_peer.send_to_tun(tcp_in_v6.clone()).await.unwrap();
    tun_peer.send_to_tun(wss_in_v6.clone()).await.unwrap();

    assert_eq!(client_udp.recv_packet().await.unwrap(), udp_in_v4);
    assert_eq!(client_udp.recv_packet().await.unwrap(), udp_in_v6);
    assert_eq!(client_tcp.recv_packet().await.unwrap(), tcp_in_v4);
    assert_eq!(client_tcp.recv_packet().await.unwrap(), tcp_in_v6);
    assert_eq!(client_wss.recv_packet().await.unwrap(), wss_in_v6);
    assert_eq!(
        server
            .stats
            .packets_forwarded_from_tun
            .load(Ordering::Relaxed),
        5
    );

    // Dropping TCP/WSS clients releases their IPAM leases back into the RAM pool cleanly.
    drop(client_tcp);
    drop(client_wss);
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(server.ipam.lock().unwrap().allocated_count(), 1);
    assert_eq!(
        server.ipam.lock().unwrap().lookup_ip(IpAddr::V4(tcp_v4)),
        None
    );
    assert_eq!(
        server.ipam.lock().unwrap().lookup_ip(IpAddr::V4(wss_v4)),
        None
    );

    server.stop().await;
    decoy.stop().await;
}

#[tokio::test]
async fn e2e_live_reload_epochs_preserves_active_sessions_and_accepts_grace_and_new_tokens() {
    let epoch_old = 20_700u32;
    let epoch_new = 20_701u32;
    let issuer_old = IssuerKeypair::generate(&mut OsRng, epoch_old);
    let issuer_new = IssuerKeypair::generate(&mut OsRng, epoch_new);
    let server_kp = Arc::new(StaticServerKeypair::generate(&mut OsRng).unwrap());

    let verifier = Arc::new(Mutex::new(
        EpochVerifier::new(epoch_old, issuer_old.public_key_bytes(), DEFAULT_MAX_SPENT).unwrap(),
    ));
    let mut srv_cfg = ServerConfig::new(Arc::clone(&server_kp), verifier);
    srv_cfg.udp_listen = Some("127.0.0.1:0".parse().unwrap());
    let server = MorphServerHandle::spawn(srv_cfg).await.unwrap();

    // 1. Live Client 1 connects under epoch_old.
    let token_old_1 = issue_blind_token(&issuer_old);
    let mut live_client = MorphClientSession::connect(&ClientConfig {
        server_udp: server.udp_addr,
        server_tcp: None,
        server_wss: None,
        server_bundle: server.public_bundle.clone(),
        obfs_key: None,
        auth: ClientAuth::BlindToken {
            epoch_id: epoch_old,
            token: token_old_1.clone(),
        },
        shell: ClientShellSelection::Shell0RawUdp,
        profile: PaddingProfile::Balanced,
        timeout: Duration::from_secs(2),
        sni_host: "cdn.example.com".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .unwrap();
    assert_eq!(
        live_client.echo(b"before-reload").await.unwrap().0,
        b"before-reload"
    );

    // 2. Live SIGHUP / reload_epochs rotates to epoch_new while demoting epoch_old to grace.
    server
        .reload_epochs(EpochReloadSpec {
            epoch_id: epoch_new,
            issuer_pk: issuer_new.public_key_bytes(),
            grace_epoch_id: None,
            grace_issuer_pk: None,
            ..Default::default()
        })
        .unwrap();

    // 3. Existing live session MUST remain unbroken after epoch rotation!
    assert_eq!(
        live_client.echo(b"after-reload-still-alive").await.unwrap().0,
        b"after-reload-still-alive"
    );

    // 4. Fresh token from demoted grace epoch (epoch_old) MUST still be accepted.
    let token_old_2 = issue_blind_token(&issuer_old);
    let mut grace_client = MorphClientSession::connect(&ClientConfig {
        server_udp: server.udp_addr,
        server_tcp: None,
        server_wss: None,
        server_bundle: server.public_bundle.clone(),
        obfs_key: None,
        auth: ClientAuth::BlindToken {
            epoch_id: epoch_old,
            token: token_old_2,
        },
        shell: ClientShellSelection::Shell0RawUdp,
        profile: PaddingProfile::Gaming,
        timeout: Duration::from_secs(2),
        sni_host: "cdn.example.com".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .unwrap();
    assert_eq!(
        grace_client.echo(b"grace-epoch-ok").await.unwrap().0,
        b"grace-epoch-ok"
    );

    // 5. Replaying token_old_1 MUST STILL be rejected (spent_set preserved across live reload!).
    let replay_res = MorphClientSession::connect(&ClientConfig {
        server_udp: server.udp_addr,
        server_tcp: None,
        server_wss: None,
        server_bundle: server.public_bundle.clone(),
        obfs_key: None,
        auth: ClientAuth::BlindToken {
            epoch_id: epoch_old,
            token: token_old_1,
        },
        shell: ClientShellSelection::Shell0RawUdp,
        profile: PaddingProfile::Gaming,
        timeout: Duration::from_millis(200),
        sni_host: "cdn.example.com".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await;
    assert!(
        replay_res.is_err(),
        "spent token from grace epoch must remain blocked after live reload"
    );

    // 6. Fresh token from new active epoch (epoch_new) MUST be accepted.
    let mut new_client = MorphClientSession::connect(&ClientConfig {
        server_udp: server.udp_addr,
        server_tcp: None,
        server_wss: None,
        server_bundle: server.public_bundle.clone(),
        obfs_key: None,
        auth: ClientAuth::BlindToken {
            epoch_id: epoch_new,
            token: issue_blind_token(&issuer_new),
        },
        shell: ClientShellSelection::Shell1QuicV1,
        profile: PaddingProfile::Balanced,
        timeout: Duration::from_secs(2),
        sni_host: "cdn.example.com".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .unwrap();
    assert_eq!(
        new_client.echo(b"new-epoch-ok").await.unwrap().0,
        b"new-epoch-ok"
    );

    server.stop().await;
}

#[tokio::test]
async fn e2e_tcp_shell2_and_shell3_slowloris_timeout_and_semaphore_permit_recovery() {
    let server_kp = Arc::new(StaticServerKeypair::generate(&mut OsRng).unwrap());
    let psk = PskSecret::generate(&mut OsRng);
    let decoy = DecoyServerHandle::spawn("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();

    let mut srv_cfg = ServerConfig::new(
        Arc::clone(&server_kp),
        Arc::new(Mutex::new(EpochVerifier::psk_only())),
    );
    srv_cfg.udp_listen = None;
    srv_cfg.tcp_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.wss_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.decoy_addr = Some(decoy.addr);
    srv_cfg.psk = Some(psk.clone());
    srv_cfg.max_sessions = 2;
    srv_cfg.max_pre_auth_conns = 1;
    srv_cfg.handshake_timeout = Duration::from_millis(180);

    let server = MorphServerHandle::spawn(srv_cfg).await.unwrap();
    let s2_addr = server.tcp_addr.unwrap();
    let s3_addr = server.wss_addr.unwrap();

    // Open 1 silent Slowloris socket on Shell 2 and 1 partial HTTP upgrade on Shell 3,
    // filling each shell's isolated pre-auth semaphore (`max_pre_auth_conns = 1`).
    let slow_s2 = TcpStream::connect(s2_addr).await.unwrap();
    let mut slow_s3 = TcpStream::connect(s3_addr).await.unwrap();
    // Send only partial HTTP upgrade header on Shell 3 and stall.
    slow_s3.write_all(b"GET /ws HTTP/1.1\r\n").await.unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;

    // 2nd pre-auth TCP connection on Shell 3 while its pre-auth permit is occupied MUST be rejected!
    {
        let mut excess = TcpStream::connect(s3_addr).await.unwrap();
        let mut probe_buf = [0u8; 16];
        let _ = excess.write_all(b"GET /ws HTTP/1.1\r\n\r\n").await;
        let read_res =
            tokio::time::timeout(Duration::from_millis(120), excess.read(&mut probe_buf)).await;
        assert!(
            matches!(read_res, Ok(Ok(0)) | Ok(Err(_))),
            "excess pre-auth connection beyond max_pre_auth_conns must be dropped immediately"
        );
    }
    assert!(
        server.stats.tcp_connections_rejected.load(Ordering::Relaxed) >= 1,
        "pre-auth semaphore cap must record rejected TCP connections"
    );

    // Wait past handshake_timeout (180ms): both Slowloris sockets MUST time out and release permits!
    tokio::time::sleep(Duration::from_millis(280)).await;
    drop(slow_s2);
    drop(slow_s3);
    assert!(
        server.stats.handshake_timeouts.load(Ordering::Relaxed) >= 2,
        "both stalled Shell 2 and Shell 3 handshakes must trigger handshake_timeouts"
    );

    // Permits recovered: authentic Shell 2 and Shell 3 clients MUST now connect cleanly!
    let mut good_s2 = MorphClientSession::connect(&ClientConfig {
        server_udp: None,
        server_tcp: Some(s2_addr),
        server_wss: None,
        server_bundle: server.public_bundle.clone(),
        obfs_key: None,
        auth: ClientAuth::DirectPsk(psk.clone()),
        shell: ClientShellSelection::Shell2Tls13Decoy,
        profile: PaddingProfile::Gaming,
        timeout: Duration::from_secs(2),
        sni_host: "edge.morphpq.example".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .unwrap();
    assert_eq!(good_s2.echo(b"recovered-s2").await.unwrap().0, b"recovered-s2");

    let mut good_s3 = MorphClientSession::connect(&ClientConfig {
        server_udp: None,
        server_tcp: None,
        server_wss: Some(s3_addr),
        server_bundle: server.public_bundle.clone(),
        obfs_key: None,
        auth: ClientAuth::DirectPsk(psk),
        shell: ClientShellSelection::Shell3WssCdn,
        profile: PaddingProfile::Gaming,
        timeout: Duration::from_secs(2),
        sni_host: "cdn.morphpq.example".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .unwrap();
    assert_eq!(good_s3.echo(b"recovered-s3").await.unwrap().0, b"recovered-s3");

    server.stop().await;
    decoy.stop().await;
}

#[tokio::test]
async fn e2e_direct_psk_client_hello_replay_rejected_by_server() {
    use morphpq_core::{
        fragment_handshake, AuthPayload, ClientHandshake, AUTH_MODE_DIRECT_PSK, CLIENT_FRAG_COUNT,
        WIRE_CLIENT_FRAG,
    };
    use morphpq_wire::ReassemblyRing;
    use std::time::{SystemTime, UNIX_EPOCH};

    let server_kp = Arc::new(StaticServerKeypair::generate(&mut OsRng).unwrap());
    let psk = PskSecret::generate(&mut OsRng);

    let mut srv_cfg = ServerConfig::new(
        Arc::clone(&server_kp),
        Arc::new(Mutex::new(EpochVerifier::psk_only())),
    );
    srv_cfg.udp_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.udp_shell = UdpShellMode::RawUdp;
    srv_cfg.psk = Some(psk.clone());

    let server = MorphServerHandle::spawn(srv_cfg).await.unwrap();
    let udp_addr = server.udp_addr.unwrap();
    let bundle = server.public_bundle.clone();

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let auth = AuthPayload {
        auth_mode: AUTH_MODE_DIRECT_PSK,
        epoch_id: 0,
        client_ts: now_unix,
        morph_caps: 0x0F,
        credential: [0u8; 64],
        client_sender_idx: [0x44; 8],
    };
    let (client_hs, ch_bytes) =
        ClientHandshake::initiate(&mut OsRng, bundle.clone(), auth, Some(psk.as_bytes()), None)
            .unwrap();
    let hid: [u8; 8] = ch_bytes[4..12].try_into().unwrap();
    let frags =
        fragment_handshake(&bundle, WIRE_CLIENT_FRAG, &hid, &ch_bytes, CLIENT_FRAG_COUNT).unwrap();

    // 1. Send authentic Direct-PSK ClientHello fragments over UDP -> succeeds and returns ServerHello.
    let sock1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for f in &frags {
        sock1.send_to(f, udp_addr).await.unwrap();
    }
    let mut ring = ReassemblyRing::for_client(&bundle);
    let mut buf = vec![0u8; 2048];
    let sh = loop {
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock1.recv_from(&mut buf))
            .await
            .expect("first handshake ServerHello")
            .unwrap();
        if let Ok(Some(done)) = ring.insert(&buf[..n]) {
            break done.payload;
        }
    };
    client_hs.finalize(&sh).unwrap();
    assert_eq!(server.stats.handshakes_completed.load(Ordering::Relaxed), 1);

    // 2. Replay the exact same 3 Direct-PSK ClientHello fragments within +-30s -> MUST be rejected!
    let sock2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for f in &frags {
        sock2.send_to(f, udp_addr).await.unwrap();
    }
    let replay_reply =
        tokio::time::timeout(Duration::from_millis(200), sock2.recv_from(&mut buf)).await;
    assert!(
        replay_reply.is_err(),
        "replayed Direct-PSK ClientHello must receive zero ServerHello response"
    );
    assert_eq!(server.stats.handshakes_completed.load(Ordering::Relaxed), 1);
    assert!(server.stats.handshakes_rejected.load(Ordering::Relaxed) >= 1);

    server.stop().await;
}

#[tokio::test]
async fn e2e_unauthenticated_flood_allocates_zero_ipam_leases_and_rate_guard_triggers_cookie() {
    use morphpq_core::{
        fragment_handshake, AuthPayload, ClientHandshake, AUTH_MODE_DIRECT_PSK, CLIENT_FRAG_COUNT,
        WIRE_CLIENT_FRAG,
    };
    use morphpq_wire::{COOKIE_REPLY_LEN, MSG_COOKIE_REPLY};
    use std::time::{SystemTime, UNIX_EPOCH};

    let server_kp = Arc::new(StaticServerKeypair::generate(&mut OsRng).unwrap());
    let real_psk = PskSecret::generate(&mut OsRng);
    let wrong_psk = PskSecret::generate(&mut OsRng);
    let (tun_dev, _tun_peer) = InMemoryTun::pair("morphpq-flood0", DEFAULT_TUN_MTU);

    let mut srv_cfg = ServerConfig::new(
        Arc::clone(&server_kp),
        Arc::new(Mutex::new(EpochVerifier::psk_only())),
    );
    srv_cfg.mode = ServerMode::Tun;
    srv_cfg.tun_device = Some(tun_dev);
    srv_cfg.udp_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.udp_shell = UdpShellMode::RawUdp;
    srv_cfg.psk = Some(real_psk);
    srv_cfg.require_cookie = false;
    srv_cfg.handshake_cookie_rate_threshold = 3; // Trigger CookieReply automatically on 4th handshake/sec!

    let server = MorphServerHandle::spawn(srv_cfg).await.unwrap();
    let udp_addr = server.udp_addr.unwrap();
    let bundle = server.public_bundle.clone();

    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // Send 8 complete 3-fragment ClientHellos with WRONG PSK (active_slots stays 0 after each).
    for seq in 0u8..8 {
        let auth = AuthPayload {
            auth_mode: AUTH_MODE_DIRECT_PSK,
            epoch_id: 0,
            client_ts: now_unix,
            morph_caps: 0x0F,
            credential: [0u8; 64],
            client_sender_idx: [seq; 8],
        };
        let (_hs, ch) = ClientHandshake::initiate(
            &mut OsRng,
            bundle.clone(),
            auth,
            Some(wrong_psk.as_bytes()),
            None,
        )
        .unwrap();
        let hid: [u8; 8] = ch[4..12].try_into().unwrap();
        let frags =
            fragment_handshake(&bundle, WIRE_CLIENT_FRAG, &hid, &ch, CLIENT_FRAG_COUNT).unwrap();
        for f in &frags {
            sock.send_to(f, udp_addr).await.unwrap();
        }
    }

    // Receive at least one stateless 76-byte CookieReply triggered by HandshakeRateGuard (>3/sec)!
    let mut buf = [0u8; 256];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
        .await
        .expect("HandshakeRateGuard must trigger CookieReply on flood")
        .unwrap();
    assert_eq!(n, COOKIE_REPLY_LEN);
    assert_eq!(buf[0], MSG_COOKIE_REPLY);

    // Give background blocking workers a brief moment to finish rejecting the first 3 wrong-PSK handshakes.
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        server.ipam.lock().unwrap().allocated_count(),
        0,
        "unauthenticated ClientHello flood must NEVER allocate IPAM leases"
    );
    assert_eq!(
        server.ipam.lock().unwrap().quarantined_count(),
        0,
        "unauthenticated ClientHello flood must NEVER touch or quarantine IPAM leases"
    );
    assert!(server.stats.cookie_challenges_sent.load(Ordering::Relaxed) >= 1);

    server.stop().await;
}

#[tokio::test]
async fn e2e_rotatable_obfs_key_shell1_shell2_and_knock_replay_decoy_splice() {
    use morphpq_wire::{build_tls13_client_hello_with_obfs, ObfsKey};

    let server_kp = Arc::new(StaticServerKeypair::generate(&mut OsRng).unwrap());
    let psk = PskSecret::generate(&mut OsRng);
    let obfs_key = ObfsKey::from_bytes([0x6Du8; 32]);
    let decoy = DecoyServerHandle::spawn("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();

    let mut srv_cfg = ServerConfig::new(
        Arc::clone(&server_kp),
        Arc::new(Mutex::new(EpochVerifier::psk_only())),
    );
    srv_cfg.udp_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.tcp_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.decoy_addr = Some(decoy.addr);
    srv_cfg.udp_shell = UdpShellMode::QuicV1Mask;
    srv_cfg.psk = Some(psk.clone());
    srv_cfg.obfs_key = Some(obfs_key.clone());
    srv_cfg.require_cookie = true;

    let server = MorphServerHandle::spawn(srv_cfg).await.unwrap();

    // 1. Client with fallback ObfsKey (None) MUST fail Shell 1 + CookieReply against custom ObfsKey node!
    let wrong_udp_res = MorphClientSession::connect(&ClientConfig {
        server_udp: server.udp_addr,
        server_tcp: None,
        server_wss: None,
        server_bundle: server.public_bundle.clone(),
        obfs_key: None,
        auth: ClientAuth::DirectPsk(psk.clone()),
        shell: ClientShellSelection::Shell1QuicV1,
        profile: PaddingProfile::Gaming,
        timeout: Duration::from_millis(180),
        sni_host: "edge.morphpq.example".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await;
    assert!(wrong_udp_res.is_err());

    // 2. Client with matching ObfsKey succeeds on Shell 1 (+ CookieReply) AND Shell 2 (1600..2600B flight).
    let mut good_s1 = MorphClientSession::connect(&ClientConfig {
        server_udp: server.udp_addr,
        server_tcp: None,
        server_wss: None,
        server_bundle: server.public_bundle.clone(),
        obfs_key: Some(obfs_key.clone()),
        auth: ClientAuth::DirectPsk(psk.clone()),
        shell: ClientShellSelection::Shell1QuicV1,
        profile: PaddingProfile::Balanced,
        timeout: Duration::from_secs(2),
        sni_host: "edge.morphpq.example".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .unwrap();
    assert_eq!(good_s1.echo(b"obfs-s1-ok").await.unwrap().0, b"obfs-s1-ok");

    let mut good_s2 = MorphClientSession::connect(&ClientConfig {
        server_udp: None,
        server_tcp: server.tcp_addr,
        server_wss: None,
        server_bundle: server.public_bundle.clone(),
        obfs_key: Some(obfs_key.clone()),
        auth: ClientAuth::DirectPsk(psk),
        shell: ClientShellSelection::Shell2Tls13Decoy,
        profile: PaddingProfile::MaxPrivacy,
        timeout: Duration::from_secs(2),
        sni_host: "edge.morphpq.example".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .unwrap();
    assert_eq!(good_s2.echo(b"obfs-s2-ok").await.unwrap().0, b"obfs-s2-ok");

    // 3. Replaying a valid Shell 2 knock hits KnockReplayCache and splices to decoy!
    let tcp_addr = server.tcp_addr.unwrap();
    let captured_ch =
        build_tls13_client_hello_with_obfs(&mut OsRng, &obfs_key, "edge.morphpq.example").unwrap();
    {
        let mut first = TcpStream::connect(tcp_addr).await.unwrap();
        first.write_all(&captured_ch).await.unwrap();
        let mut hdr = [0u8; 5];
        first.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], 0x16); // ServerHello received on first valid knock
    }
    {
        let mut replay = TcpStream::connect(tcp_addr).await.unwrap();
        replay.write_all(&captured_ch).await.unwrap();
        let _ = replay.shutdown().await;
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), replay.read_to_end(&mut out)).await;
        assert!(
            !out.starts_with(&[0x16, 0x03, 0x03]),
            "replayed knock must NOT receive MorphPQ ServerHello"
        );
    }
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(server.stats.knock_replays_spliced.load(Ordering::Relaxed) >= 1);

    server.stop().await;
    decoy.stop().await;
}

#[tokio::test]
async fn e2e_tun_destination_isolation_drops_peer_imds_loopback_private_and_sweeps_idle_leases() {
    let server_kp = Arc::new(StaticServerKeypair::generate(&mut OsRng).unwrap());
    let psk = PskSecret::generate(&mut OsRng);
    let (tun_dev, mut tun_peer) = InMemoryTun::pair("morphpq-iso0", DEFAULT_TUN_MTU);

    let mut srv_cfg = ServerConfig::new(
        Arc::clone(&server_kp),
        Arc::new(Mutex::new(EpochVerifier::psk_only())),
    );
    srv_cfg.mode = ServerMode::Tun;
    srv_cfg.tun_device = Some(tun_dev);
    srv_cfg.udp_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.udp_shell = UdpShellMode::RawUdp;
    srv_cfg.psk = Some(psk.clone());
    srv_cfg.idle_timeout = Duration::from_millis(120); // Fast idle timeout to verify periodic sweep!

    let server = MorphServerHandle::spawn(srv_cfg).await.unwrap();

    let mut c1 = MorphClientSession::connect(&ClientConfig {
        server_udp: server.udp_addr,
        server_tcp: None,
        server_wss: None,
        server_bundle: server.public_bundle.clone(),
        obfs_key: None,
        auth: ClientAuth::DirectPsk(psk.clone()),
        shell: ClientShellSelection::Shell0RawUdp,
        profile: PaddingProfile::Gaming,
        timeout: Duration::from_secs(2),
        sni_host: "cdn.example.com".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .unwrap();

    let c2 = MorphClientSession::connect(&ClientConfig {
        server_udp: server.udp_addr,
        server_tcp: None,
        server_wss: None,
        server_bundle: server.public_bundle.clone(),
        obfs_key: None,
        auth: ClientAuth::DirectPsk(psk),
        shell: ClientShellSelection::Shell0RawUdp,
        profile: PaddingProfile::Gaming,
        timeout: Duration::from_secs(2),
        sni_host: "cdn.example.com".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .unwrap();

    let c1_v4 = Ipv4Addr::from(c1.server_meta().assigned_tun_v4);
    let c1_v6 = Ipv6Addr::from(c1.server_meta().assigned_tun_v6);
    let c2_v4 = Ipv4Addr::from(c2.server_meta().assigned_tun_v4);
    let c2_v6 = Ipv6Addr::from(c2.server_meta().assigned_tun_v6);

    // Send 5 forbidden egress packets (client-to-client IPv4 & IPv6, IMDS, loopback, RFC1918).
    let blocked_pkts = vec![
        build_ipv4_packet(c1_v4, c2_v4, 17, b"lateral-v4"),
        build_ipv6_packet(c1_v6, c2_v6, 17, b"lateral-v6"),
        build_ipv4_packet(c1_v4, Ipv4Addr::new(169, 254, 169, 254), 6, b"imds"),
        build_ipv4_packet(c1_v4, Ipv4Addr::new(127, 0, 0, 1), 6, b"loopback"),
        build_ipv4_packet(c1_v4, Ipv4Addr::new(10, 0, 0, 1), 6, b"rfc1918"),
    ];
    for pkt in &blocked_pkts {
        c1.send_packet(pkt).await.unwrap();
    }

    // Also send 1 legitimate public packet so we can prove the uplink is live and ONLY it arrives.
    let public_pkt = build_ipv4_packet(c1_v4, Ipv4Addr::new(1, 1, 1, 1), 17, b"public-ok");
    c1.send_packet(&public_pkt).await.unwrap();

    let arrived = tokio::time::timeout(Duration::from_secs(1), tun_peer.recv_from_tun())
        .await
        .expect("public packet timeout")
        .expect("public packet");
    assert_eq!(arrived, public_pkt);
    assert_eq!(
        server.stats.forbidden_dst_drops.load(Ordering::Relaxed),
        5,
        "all 5 forbidden destinations must be silently dropped"
    );

    // Wait past idle_timeout (120ms) + sweep interval -> periodic idle sweep reclaims both IPAM leases!
    tokio::time::sleep(Duration::from_millis(320)).await;
    assert_eq!(
        server.ipam.lock().unwrap().allocated_count(),
        0,
        "periodic idle sweep must reclaim idle UDP IPAM leases"
    );
    assert_eq!(server.sessions.lock().unwrap().len(), 0);

    drop(c1);
    drop(c2);
    server.stop().await;
}

#[tokio::test]
async fn e2e_separate_decoy_semaphore_prevents_shell2_shell3_session_starvation() {
    use tokio::net::TcpListener;

    let server_kp = Arc::new(StaticServerKeypair::generate(&mut OsRng).unwrap());
    let psk = PskSecret::generate(&mut OsRng);

    // Slow decoy listener that accepts probes and holds them open (simulating slow-read decoy traffic).
    let slow_decoy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_decoy_addr = slow_decoy.local_addr().unwrap();
    let decoy_holder = tokio::spawn(async move {
        let mut held = Vec::new();
        for _ in 0..4 {
            if let Ok((sock, _)) = slow_decoy.accept().await {
                held.push(sock);
            }
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
        drop(held);
    });

    let mut srv_cfg = ServerConfig::new(
        Arc::clone(&server_kp),
        Arc::new(Mutex::new(EpochVerifier::psk_only())),
    );
    srv_cfg.udp_listen = None;
    srv_cfg.tcp_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.wss_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.decoy_addr = Some(slow_decoy_addr);
    srv_cfg.psk = Some(psk.clone());
    srv_cfg.max_sessions = 2;
    srv_cfg.max_decoy_splices = 16;

    let server = MorphServerHandle::spawn(srv_cfg).await.unwrap();
    let s2_addr = server.tcp_addr.unwrap();
    let s3_addr = server.wss_addr.unwrap();

    // Open 4 foreign HTTP probes (> max_sessions = 2!) that stay open in decoy splice!
    let mut decoy_probes = Vec::new();
    for _ in 0..4 {
        let mut p = TcpStream::connect(s2_addr).await.unwrap();
        p.write_all(b"GET /slow HTTP/1.1\r\nHost: decoy.local\r\n\r\n")
            .await
            .unwrap();
        decoy_probes.push(p);
    }
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Because decoy splices release tcp_semaphore immediately and move to decoy_semaphore,
    // authentic Shell 2 AND Shell 3 clients MUST still connect with zero starvation!
    let mut good_s2 = MorphClientSession::connect(&ClientConfig {
        server_udp: None,
        server_tcp: Some(s2_addr),
        server_wss: None,
        server_bundle: server.public_bundle.clone(),
        obfs_key: None,
        auth: ClientAuth::DirectPsk(psk.clone()),
        shell: ClientShellSelection::Shell2Tls13Decoy,
        profile: PaddingProfile::Gaming,
        timeout: Duration::from_secs(2),
        sni_host: "edge.morphpq.example".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .unwrap();
    assert_eq!(good_s2.echo(b"no-starve-s2").await.unwrap().0, b"no-starve-s2");

    let mut good_s3 = MorphClientSession::connect(&ClientConfig {
        server_udp: None,
        server_tcp: None,
        server_wss: Some(s3_addr),
        server_bundle: server.public_bundle.clone(),
        obfs_key: None,
        auth: ClientAuth::DirectPsk(psk),
        shell: ClientShellSelection::Shell3WssCdn,
        profile: PaddingProfile::Gaming,
        timeout: Duration::from_secs(2),
        sni_host: "cdn.morphpq.example".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .unwrap();
    assert_eq!(good_s3.echo(b"no-starve-s3").await.unwrap().0, b"no-starve-s3");

    drop(decoy_probes);
    decoy_holder.abort();
    server.stop().await;
}

#[tokio::test]
async fn e2e_epoch_reload_rejects_rollback_and_preserves_grace_spent_tokens() {
    let ep_old = 20_800u32;
    let ep_new = 20_801u32;
    let issuer_old = IssuerKeypair::generate(&mut OsRng, ep_old);
    let issuer_new = IssuerKeypair::generate(&mut OsRng, ep_new);
    let server_kp = Arc::new(StaticServerKeypair::generate(&mut OsRng).unwrap());

    let verifier = Arc::new(Mutex::new(
        EpochVerifier::new(ep_old, issuer_old.public_key_bytes(), DEFAULT_MAX_SPENT).unwrap(),
    ));
    let mut srv_cfg = ServerConfig::new(Arc::clone(&server_kp), verifier);
    srv_cfg.udp_listen = Some("127.0.0.1:0".parse().unwrap());
    let server = MorphServerHandle::spawn(srv_cfg).await.unwrap();

    // Spend one token under ep_old.
    let tok_old = issue_blind_token(&issuer_old);
    let _c1 = MorphClientSession::connect(&ClientConfig {
        server_udp: server.udp_addr,
        server_tcp: None,
        server_wss: None,
        server_bundle: server.public_bundle.clone(),
        obfs_key: None,
        auth: ClientAuth::BlindToken {
            epoch_id: ep_old,
            token: tok_old.clone(),
        },
        shell: ClientShellSelection::Shell0RawUdp,
        profile: PaddingProfile::Gaming,
        timeout: Duration::from_secs(2),
        sni_host: "cdn.example.com".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .unwrap();

    // Rotate forward to ep_new with explicit grace = ep_old.
    let spec_new = EpochReloadSpec {
        epoch_id: ep_new,
        issuer_pk: issuer_new.public_key_bytes(),
        grace_epoch_id: Some(ep_old),
        grace_issuer_pk: Some(issuer_old.public_key_bytes()),
        ..Default::default()
    };
    server.reload_epochs(spec_new.clone()).unwrap();

    // Repeated SIGHUP reload with the same spec MUST succeed AND NOT wipe grace spent tokens!
    server.reload_epochs(spec_new).unwrap();
    let replay_after_sighup = MorphClientSession::connect(&ClientConfig {
        server_udp: server.udp_addr,
        server_tcp: None,
        server_wss: None,
        server_bundle: server.public_bundle.clone(),
        obfs_key: None,
        auth: ClientAuth::BlindToken {
            epoch_id: ep_old,
            token: tok_old,
        },
        shell: ClientShellSelection::Shell0RawUdp,
        profile: PaddingProfile::Gaming,
        timeout: Duration::from_millis(200),
        sni_host: "cdn.example.com".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await;
    assert!(
        replay_after_sighup.is_err(),
        "repeated SIGHUP reload must never wipe grace spent set"
    );

    // Attempting to roll back to ep_old MUST be rejected!
    let rollback_res = server.reload_epochs(EpochReloadSpec {
        epoch_id: ep_old,
        issuer_pk: issuer_old.public_key_bytes(),
        grace_epoch_id: None,
        grace_issuer_pk: None,
        ..Default::default()
    });
    assert!(rollback_res.is_err(), "epoch rollback must be rejected");

    server.stop().await;
}

#[tokio::test]
async fn e2e_udp_server_hello_10s_retry_cache_prevents_blind_token_burn() {
    use morphpq_core::{
        fragment_handshake, open_transport_packet, seal_transport_packet, AuthPayload,
        ClientHandshake, AUTH_MODE_VOPRF, CLIENT_FRAG_COUNT, WIRE_CLIENT_FRAG,
    };
    use morphpq_wire::ReassemblyRing;
    use std::time::{SystemTime, UNIX_EPOCH};

    let epoch_id = 20_900u32;
    let issuer = IssuerKeypair::generate(&mut OsRng, epoch_id);
    let server_kp = Arc::new(StaticServerKeypair::generate(&mut OsRng).unwrap());
    let verifier = Arc::new(Mutex::new(
        EpochVerifier::new(epoch_id, issuer.public_key_bytes(), DEFAULT_MAX_SPENT).unwrap(),
    ));

    let mut srv_cfg = ServerConfig::new(Arc::clone(&server_kp), verifier);
    srv_cfg.udp_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.udp_shell = UdpShellMode::RawUdp;
    let server = MorphServerHandle::spawn(srv_cfg).await.unwrap();
    let udp_addr = server.udp_addr.unwrap();
    let bundle = server.public_bundle.clone();

    let tok = issue_blind_token(&issuer);
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let auth = AuthPayload {
        auth_mode: AUTH_MODE_VOPRF,
        epoch_id,
        client_ts: now_unix,
        morph_caps: 0x0F,
        credential: tok.to_bytes(),
        client_sender_idx: [0x77; 8],
    };
    let (client_hs, ch_bytes) =
        ClientHandshake::initiate(&mut OsRng, bundle.clone(), auth, None, None).unwrap();
    let hid: [u8; 8] = ch_bytes[4..12].try_into().unwrap();
    let frags =
        fragment_handshake(&bundle, WIRE_CLIENT_FRAG, &hid, &ch_bytes, CLIENT_FRAG_COUNT).unwrap();

    // 1. Send ClientHello fragments from sock1; discard the first ServerHello flight (simulating UDP loss!).
    let sock1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for f in &frags {
        sock1.send_to(f, udp_addr).await.unwrap();
    }
    let mut discard_buf = vec![0u8; 2048];
    for _ in 0..2 {
        let _ = tokio::time::timeout(Duration::from_secs(2), sock1.recv_from(&mut discard_buf))
            .await
            .expect("first ServerHello fragment (simulated drop)")
            .unwrap();
    }
    assert_eq!(server.stats.handshakes_completed.load(Ordering::Relaxed), 1);
    assert_eq!(server.ipam.lock().unwrap().allocated_count(), 1);

    // 2. Retransmit the EXACT same ClientHello fragments from sock1 within 10s ->
    //    MUST receive cached ServerHello fragments WITHOUT burning token or allocating a 2nd lease!
    for f in &frags {
        sock1.send_to(f, udp_addr).await.unwrap();
    }
    let mut ring = ReassemblyRing::for_client(&bundle);
    let mut buf = vec![0u8; 2048];
    let sh_bytes = loop {
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock1.recv_from(&mut buf))
            .await
            .expect("cached ServerHello retry response")
            .unwrap();
        if let Ok(Some(done)) = ring.insert(&buf[..n]) {
            break done.payload;
        }
    };
    let (_meta, keys) = client_hs.finalize(&sh_bytes).expect("finalize cached ServerHello");
    assert_eq!(server.stats.handshakes_completed.load(Ordering::Relaxed), 1);
    assert_eq!(server.stats.handshakes_rejected.load(Ordering::Relaxed), 0);
    assert_eq!(server.ipam.lock().unwrap().allocated_count(), 1);

    // Confirm the recovered session exchanges encrypted echo traffic cleanly.
    let sid_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / 60;
    let sid = keys.rotating_sid(sid_epoch);
    let tx_pkt = seal_transport_packet(
        &mut OsRng,
        &keys.tx_c2s,
        &keys.hp_key,
        &sid,
        0,
        0,
        b"aud17-recovered-session",
        PaddingProfile::Gaming,
    )
    .unwrap();
    sock1.send_to(&tx_pkt, udp_addr).await.unwrap();
    let (rx_n, _) = tokio::time::timeout(Duration::from_secs(2), sock1.recv_from(&mut buf))
        .await
        .expect("echo reply")
        .unwrap();
    let (_, _, plain) =
        open_transport_packet(&keys.tx_s2c, &keys.hp_key, &sid, &buf[..rx_n]).unwrap();
    assert_eq!(plain, b"aud17-recovered-session");

    // 3. Replaying the exact same ClientHello from a DIFFERENT peer address (sock2) MUST fail!
    let sock2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for f in &frags {
        sock2.send_to(f, udp_addr).await.unwrap();
    }
    let other_peer = tokio::time::timeout(Duration::from_millis(200), sock2.recv_from(&mut buf)).await;
    assert!(
        other_peer.is_err(),
        "different peer replaying ClientHello must never receive cached ServerHello"
    );
    assert!(server.stats.handshakes_rejected.load(Ordering::Relaxed) >= 1);

    // 4. Sending a DIFFERENT ClientHello (fresh ephemeral keys) reusing the SAME spent token MUST fail!
    let auth_reuse = AuthPayload {
        auth_mode: AUTH_MODE_VOPRF,
        epoch_id,
        client_ts: now_unix,
        morph_caps: 0x0F,
        credential: tok.to_bytes(),
        client_sender_idx: [0x88; 8],
    };
    let (_hs2, ch2) =
        ClientHandshake::initiate(&mut OsRng, bundle.clone(), auth_reuse, None, None).unwrap();
    let hid2: [u8; 8] = ch2[4..12].try_into().unwrap();
    let frags2 =
        fragment_handshake(&bundle, WIRE_CLIENT_FRAG, &hid2, &ch2, CLIENT_FRAG_COUNT).unwrap();
    for f in &frags2 {
        sock1.send_to(f, udp_addr).await.unwrap();
    }
    let reuse_reply =
        tokio::time::timeout(Duration::from_millis(200), sock1.recv_from(&mut buf)).await;
    assert!(
        reuse_reply.is_err(),
        "new ClientHello reusing spent Blind-Schnorr token must be rejected"
    );
    assert_eq!(server.stats.handshakes_rejected.load(Ordering::Relaxed), 2);

    server.stop().await;
}

#[test]
fn property_fuzz_parse_l3_verify_egress_and_epoch_reload_spec() {
    use morphpq_cli::dataplane::{parse_l3_packet, verify_egress_packet, DataPlaneError};
    use morphpq_cli::ipam::{Ipv4Cidr, Ipv6Cidr};

    let expected_v4 = Ipv4Addr::new(10, 66, 0, 42);
    let expected_v6 = Ipv6Addr::new(0xfd70, 0, 0, 0, 0, 0, 0, 42);
    let pool_v4 = Ipv4Cidr::parse("10.66.0.0/16").unwrap();
    let pool_v6 = Ipv6Cidr::parse("fd70::/64").unwrap();

    // 1. Explicit L3 egress security matrix: public allowed, spoofed/peer/IMDS/loopback/RFC1918/ULA blocked.
    let valid_pub_v4 = build_ipv4_packet(expected_v4, Ipv4Addr::new(1, 1, 1, 1), 17, b"dns");
    assert!(verify_egress_packet(&valid_pub_v4, expected_v4, expected_v6, pool_v4, pool_v6, false).is_ok());

    let valid_pub_v6 = build_ipv6_packet(
        expected_v6,
        Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
        17,
        b"dns6",
    );
    assert!(verify_egress_packet(&valid_pub_v6, expected_v4, expected_v6, pool_v4, pool_v6, false).is_ok());

    let spoofed_v4 = build_ipv4_packet(Ipv4Addr::new(10, 66, 0, 99), Ipv4Addr::new(1, 1, 1, 1), 17, b"x");
    assert_eq!(
        verify_egress_packet(&spoofed_v4, expected_v4, expected_v6, pool_v4, pool_v6, false),
        Err(DataPlaneError::SpoofedSource)
    );

    for forbidden_v4 in [
        Ipv4Addr::new(10, 66, 0, 1),      // VPN gateway
        Ipv4Addr::new(10, 66, 0, 55),     // VPN peer lateral movement
        Ipv4Addr::new(169, 254, 169, 254), // Cloud IMDS
        Ipv4Addr::new(127, 0, 0, 1),      // Loopback
        Ipv4Addr::new(224, 0, 0, 1),      // Multicast
        Ipv4Addr::new(192, 168, 1, 1),    // RFC 1918 private (default blocked)
    ] {
        let pkt = build_ipv4_packet(expected_v4, forbidden_v4, 17, b"probe");
        assert_eq!(
            verify_egress_packet(&pkt, expected_v4, expected_v6, pool_v4, pool_v6, false),
            Err(DataPlaneError::ForbiddenDestination),
            "IPv4 dst {forbidden_v4} must be blocked"
        );
    }
    // RFC 1918 allowed ONLY when allow_private_egress = true, while IMDS & VPN pool STAY blocked!
    let rfc1918_pkt = build_ipv4_packet(expected_v4, Ipv4Addr::new(192, 168, 1, 1), 17, b"lan");
    assert!(verify_egress_packet(&rfc1918_pkt, expected_v4, expected_v6, pool_v4, pool_v6, true).is_ok());
    let imds_pkt = build_ipv4_packet(expected_v4, Ipv4Addr::new(169, 254, 169, 254), 17, b"imds");
    assert_eq!(
        verify_egress_packet(&imds_pkt, expected_v4, expected_v6, pool_v4, pool_v6, true),
        Err(DataPlaneError::ForbiddenDestination)
    );

    for forbidden_v6 in [
        Ipv6Addr::new(0xfd70, 0, 0, 0, 0, 0, 0, 99),          // VPN pool peer
        Ipv6Addr::LOCALHOST,                                  // ::1
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),           // Link-local
        Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1),           // ULA
        Ipv4Addr::new(169, 254, 169, 254).to_ipv6_mapped(),   // ::ffff:169.254.169.254 IMDS bypass
    ] {
        let pkt = build_ipv6_packet(expected_v6, forbidden_v6, 17, b"probe6");
        assert_eq!(
            verify_egress_packet(&pkt, expected_v4, expected_v6, pool_v4, pool_v6, false),
            Err(DataPlaneError::ForbiddenDestination),
            "IPv6 dst {forbidden_v6} must be blocked"
        );
    }

    // 2. Deterministic L3 parser fuzzing across 2,000 arbitrary/truncated/boundary byte sequences.
    let mut state = 0xD1B5_4A32_D192_ED03u64;
    let mut next_u64 = || -> u64 {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };
    for i in 0..2_000usize {
        let len = (next_u64() as usize) % 96;
        let mut buf = vec![0u8; len];
        for b in &mut buf {
            *b = (next_u64() & 0xFF) as u8;
        }
        if !buf.is_empty() && i % 3 == 0 {
            buf[0] = if i % 2 == 0 { 0x45 } else { 0x60 };
        }
        let _ = parse_l3_packet(&buf);
        let _ = verify_egress_packet(&buf, expected_v4, expected_v6, pool_v4, pool_v6, i % 2 == 0);
    }

    // 3. EpochReloadSpec::parse_content deterministic property & adversarial fuzzing.
    let valid_pk_hex = "11".repeat(32);
    let valid_kv = format!(
        "# comment\nepoch_id = 20794\nissuer_pk_hex = {valid_pk_hex}\ngrace_epoch_id = 20793\ngrace_issuer_pk_hex = {}\n",
        "22".repeat(32)
    );
    let spec_kv = EpochReloadSpec::parse_content(&valid_kv).expect("valid kv");
    assert_eq!(spec_kv.epoch_id, 20794);
    assert_eq!(spec_kv.grace_epoch_id, Some(20793));

    let valid_json = format!(
        "{{\"epoch_id\": 20794, \"issuer_pk_hex\": \"{valid_pk_hex}\"}}"
    );
    let spec_json = EpochReloadSpec::parse_content(&valid_json).expect("valid json");
    assert_eq!(spec_json.epoch_id, 20794);
    assert_eq!(spec_json.grace_epoch_id, None);

    // Half-specified grace epoch, missing fields, bad hex, and malformed JSON MUST fail.
    for bad in [
        "",
        "   # only comment\n",
        "epoch_id = 10\n",
        &format!("epoch_id = 10\nissuer_pk_hex = {valid_pk_hex}\ngrace_epoch_id = 9\n"),
        &format!("epoch_id = 10\nissuer_pk_hex = {}\n", "zz".repeat(32)),
        "{not-json",
        "{\"epoch_id\": \"nan\", \"issuer_pk_hex\": \"11\"}",
        "no_equals_sign_here",
    ] {
        assert!(
            EpochReloadSpec::parse_content(bad).is_err(),
            "malformed EpochReloadSpec must fail: {bad:?}"
        );
    }
    for _ in 0..500 {
        let len = (next_u64() as usize) % 128;
        let s: String = (0..len)
            .map(|_| (32 + (next_u64() % 95) as u8) as char)
            .collect();
        let _ = EpochReloadSpec::parse_content(&s);
    }
}

#[tokio::test]
async fn e2e_cross_shell_unconfirmed_blind_token_handover_and_post_traffic_lock() {
    let server_kp = Arc::new(StaticServerKeypair::generate(&mut OsRng).unwrap());
    let epoch_id = 20_799u32;
    let issuer = IssuerKeypair::generate(&mut OsRng, epoch_id);
    let token = issue_blind_token(&issuer);
    let decoy = DecoyServerHandle::spawn("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();

    let mut srv_cfg = ServerConfig::new(
        Arc::clone(&server_kp),
        Arc::new(Mutex::new(
            EpochVerifier::new(epoch_id, issuer.public_key_bytes(), DEFAULT_MAX_SPENT).unwrap(),
        )),
    );
    srv_cfg.udp_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.tcp_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.wss_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.decoy_addr = Some(decoy.addr);

    let server = MorphServerHandle::spawn(srv_cfg).await.unwrap();

    // 1. Complete handshake on Shell 0 (RawUdp), simulating dropped ServerHello (client sends 0 packets).
    let _unconfirmed_s0 = MorphClientSession::connect(&ClientConfig {
        server_udp: server.udp_addr,
        server_tcp: None,
        server_wss: None,
        server_bundle: server.public_bundle.clone(),
        obfs_key: None,
        auth: ClientAuth::BlindToken {
            epoch_id,
            token: token.clone(),
        },
        shell: ClientShellSelection::Shell0RawUdp,
        profile: PaddingProfile::Gaming,
        timeout: Duration::from_secs(2),
        sni_host: "edge.morphpq.example".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .unwrap();
    assert_eq!(server.sessions.lock().unwrap().len(), 1);

    // 2. Escalate to Shell 2 (Tls13Decoy) within 10s using the EXACT SAME single BlindToken!
    // Must succeed, tear down unconfirmed Shell 0 session, and free its lease without quarantine.
    let mut escalated_s2 = MorphClientSession::connect(&ClientConfig {
        server_udp: None,
        server_tcp: server.tcp_addr,
        server_wss: None,
        server_bundle: server.public_bundle.clone(),
        obfs_key: None,
        auth: ClientAuth::BlindToken {
            epoch_id,
            token: token.clone(),
        },
        shell: ClientShellSelection::Shell2Tls13Decoy,
        profile: PaddingProfile::Gaming,
        timeout: Duration::from_secs(2),
        sni_host: "edge.morphpq.example".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .expect("unconfirmed same-token forward cross-shell escalation MUST succeed");
    assert_eq!(
        server.sessions.lock().unwrap().len(),
        0,
        "unconfirmed Shell 0 UDP session must be torn down on handover"
    );

    // 3. Send 1 authenticated transport packet on Shell 2 -> permanently confirms token!
    let (echoed, _, _) = escalated_s2.echo(b"handover-confirmed").await.unwrap();
    assert_eq!(echoed, b"handover-confirmed");

    // 4. Attempting to escalate to Shell 3 AFTER traffic was confirmed MUST fail as replay!
    let replay_s3 = MorphClientSession::connect(&ClientConfig {
        server_udp: None,
        server_tcp: None,
        server_wss: server.wss_addr,
        server_bundle: server.public_bundle.clone(),
        obfs_key: None,
        auth: ClientAuth::BlindToken { epoch_id, token },
        shell: ClientShellSelection::Shell3WssCdn,
        profile: PaddingProfile::Gaming,
        timeout: Duration::from_millis(250),
        sni_host: "cdn.morphpq.example".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await;
    assert!(
        replay_s3.is_err(),
        "confirmed blind token must NEVER be accepted on another shell"
    );

    server.stop().await;
    decoy.stop().await;
}

#[tokio::test]
async fn e2e_tcp_shell2_authenticated_idle_deadline_and_consecutive_tamper_drop() {
    use morphpq_core::{AuthPayload, ClientHandshake, AUTH_MODE_DIRECT_PSK};
    use morphpq_wire::{connect_shell2_with_obfs, ObfsKey};

    let server_kp = Arc::new(StaticServerKeypair::generate(&mut OsRng).unwrap());
    let psk = PskSecret::generate(&mut OsRng);
    let decoy = DecoyServerHandle::spawn("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();

    let mut srv_cfg = ServerConfig::new(
        Arc::clone(&server_kp),
        Arc::new(Mutex::new(EpochVerifier::psk_only())),
    );
    srv_cfg.udp_listen = None;
    srv_cfg.tcp_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.decoy_addr = Some(decoy.addr);
    srv_cfg.psk = Some(psk.clone());
    srv_cfg.idle_timeout = Duration::from_millis(240);

    let server = MorphServerHandle::spawn(srv_cfg).await.unwrap();
    let s2_addr = server.tcp_addr.unwrap();
    let bundle = server.public_bundle.clone();
    let obfs = ObfsKey::from_bundle_fallback(&bundle);

    // Helper: complete Shell 2 + MorphPQ handshake returning raw Tls13FrameStream.
    let open_raw_s2 = || async {
        let mut tls = connect_shell2_with_obfs(s2_addr, &obfs, "edge.morphpq.example")
            .await
            .unwrap();
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let auth = AuthPayload {
            auth_mode: AUTH_MODE_DIRECT_PSK,
            epoch_id: 0,
            client_ts: now_unix,
            morph_caps: 0x0F,
            credential: [0u8; 64],
            client_sender_idx: [0x11; 8],
        };
        let (chs, ch) =
            ClientHandshake::initiate(&mut OsRng, bundle.clone(), auth, Some(psk.as_bytes()), None)
                .unwrap();
        tls.write_frame(&ch).await.unwrap();
        let sh = tls.read_frame().await.unwrap();
        chs.finalize(&sh).unwrap();
        tls
    };

    // Case A: Sending 8 consecutive tampered AEAD frames MUST immediately drop the stream.
    let mut tamper_tls = open_raw_s2().await;
    for _ in 0..8 {
        let _ = tamper_tls.write_frame(&[0xDE; 64]).await;
    }
    let read_after_tamper =
        tokio::time::timeout(Duration::from_millis(200), tamper_tls.read_frame()).await;
    assert!(
        matches!(read_after_tamper, Ok(Err(_))),
        "8 consecutive invalid AEAD frames must terminate TCP Shell 2 immediately"
    );

    // Case B: Sending invalid frames (<8) MUST NOT refresh idle_timeout (240ms).
    let mut idle_tls = open_raw_s2().await;
    tokio::time::sleep(Duration::from_millis(120)).await;
    let _ = idle_tls.write_frame(&[0xAA; 64]).await;
    tokio::time::sleep(Duration::from_millis(180)).await;
    // Total elapsed >= 300ms > 240ms idle_timeout with 0 valid frames -> server MUST have closed it.
    let read_after_idle =
        tokio::time::timeout(Duration::from_millis(200), idle_tls.read_frame()).await;
    assert!(
        matches!(read_after_idle, Ok(Err(_))),
        "invalid frames must NOT extend TCP Shell 2 idle_timeout"
    );

    server.stop().await;
    decoy.stop().await;
}

#[tokio::test]
async fn e2e_shell2_pre_auth_isolation_from_slowloris_flood() {
    let server_kp = Arc::new(StaticServerKeypair::generate(&mut OsRng).unwrap());
    let psk = PskSecret::generate(&mut OsRng);
    let decoy = DecoyServerHandle::spawn("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();

    let mut srv_cfg = ServerConfig::new(
        Arc::clone(&server_kp),
        Arc::new(Mutex::new(EpochVerifier::psk_only())),
    );
    srv_cfg.udp_listen = None;
    srv_cfg.tcp_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.wss_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.decoy_addr = Some(decoy.addr);
    srv_cfg.psk = Some(psk.clone());
    srv_cfg.max_sessions = 2;
    srv_cfg.max_pre_auth_conns = 16;
    srv_cfg.handshake_timeout = Duration::from_secs(2);

    let server = MorphServerHandle::spawn(srv_cfg).await.unwrap();
    let s2_addr = server.tcp_addr.unwrap();
    let s3_addr = server.wss_addr.unwrap();

    // Open 6 silent Slowloris sockets on Shell 2 (3x max_sessions = 2!).
    let mut slowloris = Vec::new();
    for _ in 0..6 {
        slowloris.push(TcpStream::connect(s2_addr).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Authenticated Shell 2 and Shell 3 clients MUST still connect with ZERO starvation!
    let mut good_s2 = MorphClientSession::connect(&ClientConfig {
        server_udp: None,
        server_tcp: Some(s2_addr),
        server_wss: None,
        server_bundle: server.public_bundle.clone(),
        obfs_key: None,
        auth: ClientAuth::DirectPsk(psk.clone()),
        shell: ClientShellSelection::Shell2Tls13Decoy,
        profile: PaddingProfile::Gaming,
        timeout: Duration::from_secs(2),
        sni_host: "edge.morphpq.example".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .expect("pre-auth Slowloris flood must NEVER starve legitimate Shell 2 clients");
    assert_eq!(good_s2.echo(b"isolated-s2").await.unwrap().0, b"isolated-s2");

    let mut good_s3 = MorphClientSession::connect(&ClientConfig {
        server_udp: None,
        server_tcp: None,
        server_wss: Some(s3_addr),
        server_bundle: server.public_bundle.clone(),
        obfs_key: None,
        auth: ClientAuth::DirectPsk(psk),
        shell: ClientShellSelection::Shell3WssCdn,
        profile: PaddingProfile::Gaming,
        timeout: Duration::from_secs(2),
        sni_host: "cdn.morphpq.example".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .expect("pre-auth Slowloris flood on Shell 2 must NEVER starve Shell 3 clients");
    assert_eq!(good_s3.echo(b"isolated-s3").await.unwrap().0, b"isolated-s3");

    drop(slowloris);
    server.stop().await;
    decoy.stop().await;
}

#[tokio::test]
async fn e2e_shell3_pre_auth_upgrade_flood_never_starves_max_sessions() {
    use morphpq_wire::build_http_upgrade_request;

    let server_kp = Arc::new(StaticServerKeypair::generate(&mut OsRng).unwrap());
    let psk = PskSecret::generate(&mut OsRng);
    let decoy = DecoyServerHandle::spawn("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();

    let mut srv_cfg = ServerConfig::new(
        Arc::clone(&server_kp),
        Arc::new(Mutex::new(EpochVerifier::psk_only())),
    );
    srv_cfg.udp_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.tcp_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.wss_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.decoy_addr = Some(decoy.addr);
    srv_cfg.psk = Some(psk.clone());
    srv_cfg.max_sessions = 2;
    srv_cfg.max_pre_auth_conns = 16;
    srv_cfg.handshake_timeout = Duration::from_secs(2);

    let server = MorphServerHandle::spawn(srv_cfg).await.unwrap();
    let udp_addr = server.udp_addr.unwrap();
    let s2_addr = server.tcp_addr.unwrap();
    let s3_addr = server.wss_addr.unwrap();

    // Open 6 unauthenticated Shell 3 connections (3x max_sessions = 2!), complete HTTP 101
    // WebSocket Upgrade on EVERY one of them, and then stall without sending ClientHello (`DOS-03`).
    let mut stalled_wss = Vec::new();
    for _ in 0..6 {
        let mut s = TcpStream::connect(s3_addr).await.unwrap();
        let req = build_http_upgrade_request("cdn.morphpq.example", "/ws", "dGhlIHNhbXBsZSBub25jZQ==")
            .unwrap();
        s.write_all(&req).await.unwrap();
        let mut hdr = [0u8; 256];
        let n = tokio::time::timeout(Duration::from_secs(1), s.read(&mut hdr))
            .await
            .expect("upgrade response timeout")
            .unwrap();
        let resp = String::from_utf8_lossy(&hdr[..n]);
        assert!(
            resp.starts_with("HTTP/1.1 101"),
            "expected HTTP 101 Switching Protocols, got: {resp:?}"
        );
        stalled_wss.push(s);
    }

    // Legitimate UDP Shell 0 AND TCP Shell 2 clients MUST still connect with ZERO max_sessions starvation!
    let mut good_udp = MorphClientSession::connect(&ClientConfig {
        server_udp: Some(udp_addr),
        server_tcp: None,
        server_wss: None,
        server_bundle: server.public_bundle.clone(),
        obfs_key: None,
        auth: ClientAuth::DirectPsk(psk.clone()),
        shell: ClientShellSelection::Shell0RawUdp,
        profile: PaddingProfile::Gaming,
        timeout: Duration::from_secs(2),
        sni_host: "edge.morphpq.example".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .expect("unauthenticated Shell 3 GET /ws flood must NEVER starve UDP Shell 0 sessions");
    assert_eq!(good_udp.echo(b"udp-unstarved").await.unwrap().0, b"udp-unstarved");

    let mut good_s2 = MorphClientSession::connect(&ClientConfig {
        server_udp: None,
        server_tcp: Some(s2_addr),
        server_wss: None,
        server_bundle: server.public_bundle.clone(),
        obfs_key: None,
        auth: ClientAuth::DirectPsk(psk),
        shell: ClientShellSelection::Shell2Tls13Decoy,
        profile: PaddingProfile::Gaming,
        timeout: Duration::from_secs(2),
        sni_host: "edge.morphpq.example".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .expect("unauthenticated Shell 3 GET /ws flood must NEVER starve Shell 2 sessions");
    assert_eq!(good_s2.echo(b"s2-unstarved").await.unwrap().0, b"s2-unstarved");

    drop(stalled_wss);
    drop(good_udp);
    drop(good_s2);
    server.stop().await;
    decoy.stop().await;
}

#[tokio::test]
async fn e2e_tcp_shell2_to_shell3_atomic_handover_at_max_sessions_1_and_30s_ttl() {
    use morphpq_cli::server::HANDSHAKE_RETRY_CACHE_TTL;

    assert_eq!(
        HANDSHAKE_RETRY_CACHE_TTL,
        Duration::from_secs(30),
        "HANDSHAKE_RETRY_CACHE_TTL must be 30s for AdaptiveAuto Shell 0->1->2->3 handover"
    );

    let server_kp = Arc::new(StaticServerKeypair::generate(&mut OsRng).unwrap());
    let epoch_id = 20_888u32;
    let issuer = IssuerKeypair::generate(&mut OsRng, epoch_id);
    let token = issue_blind_token(&issuer);
    let decoy = DecoyServerHandle::spawn("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let (tun_dev, mut tun_peer) = InMemoryTun::pair("mpq_ho0", DEFAULT_TUN_MTU);

    let mut srv_cfg = ServerConfig::new(
        Arc::clone(&server_kp),
        Arc::new(Mutex::new(
            EpochVerifier::new(epoch_id, issuer.public_key_bytes(), DEFAULT_MAX_SPENT).unwrap(),
        )),
    );
    srv_cfg.mode = ServerMode::Tun;
    srv_cfg.tun_device = Some(tun_dev);
    srv_cfg.udp_listen = None;
    srv_cfg.tcp_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.wss_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.decoy_addr = Some(decoy.addr);
    srv_cfg.max_sessions = 1;

    let server = MorphServerHandle::spawn(srv_cfg).await.unwrap();

    // 1. Connect on Shell 2 without sending any L3 traffic (unconfirmed).
    let mut s2_unconfirmed = MorphClientSession::connect(&ClientConfig {
        server_udp: None,
        server_tcp: server.tcp_addr,
        server_wss: None,
        server_bundle: server.public_bundle.clone(),
        obfs_key: None,
        auth: ClientAuth::BlindToken {
            epoch_id,
            token: token.clone(),
        },
        shell: ClientShellSelection::Shell2Tls13Decoy,
        profile: PaddingProfile::Gaming,
        timeout: Duration::from_secs(2),
        sni_host: "edge.morphpq.example".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .unwrap();
    let s2_v4 = Ipv4Addr::from(s2_unconfirmed.server_meta().assigned_tun_v4);

    // 2. Escalate to Shell 3 with the EXACT SAME BlindToken even at `max_sessions == 1`!
    // Atomic CAS transitions Shell 2 `UNCONFIRMED -> HANDING_OVER`, Shell 2 exits and releases
    // its own unconfirmed lease via SessionLeaseGuard, and Shell 3 acquires the session cleanly.
    let mut s3_escalated = MorphClientSession::connect(&ClientConfig {
        server_udp: None,
        server_tcp: None,
        server_wss: server.wss_addr,
        server_bundle: server.public_bundle.clone(),
        obfs_key: None,
        auth: ClientAuth::BlindToken { epoch_id, token },
        shell: ClientShellSelection::Shell3WssCdn,
        profile: PaddingProfile::Gaming,
        timeout: Duration::from_secs(2),
        sni_host: "cdn.morphpq.example".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .expect("atomic Shell 2 -> Shell 3 handover must succeed cleanly even at max_sessions = 1");
    let s3_v4 = Ipv4Addr::from(s3_escalated.server_meta().assigned_tun_v4);

    // Cancelled Shell 2 task must never route traffic into TUN after handover.
    let stale_pkt = build_ipv4_packet(s2_v4, Ipv4Addr::new(1, 1, 1, 1), 17, b"stale-s2");
    let _ = s2_unconfirmed.send_packet(&stale_pkt).await;

    // Shell 3 routes real L3 packets through TUN cleanly.
    let live_pkt = build_ipv4_packet(s3_v4, Ipv4Addr::new(1, 1, 1, 1), 17, b"live-s3");
    s3_escalated.send_packet(&live_pkt).await.unwrap();
    let arrived = tokio::time::timeout(Duration::from_secs(1), tun_peer.recv_from_tun())
        .await
        .expect("TUN recv timeout")
        .expect("TUN packet");
    assert_eq!(arrived, live_pkt);
    assert_eq!(
        server.ipam.lock().unwrap().quarantined_count(),
        0,
        "unconfirmed Shell 2 lease handed over to Shell 3 must not enter quarantine"
    );

    drop(s2_unconfirmed);
    drop(s3_escalated);
    server.stop().await;
    decoy.stop().await;
}

#[tokio::test]
async fn e2e_shell2_and_shell3_into_split_full_duplex_and_ws_pong_integrity() {
    use morphpq_cli::session::{current_sid_clock, StreamRatchetState};
    use morphpq_core::{AuthPayload, ClientHandshake, ReplayWindow, AUTH_MODE_DIRECT_PSK};
    use morphpq_wire::{
        encode_ws_binary_frame, WssFrameStream, MAX_CONSECUTIVE_PINGS,
    };

    let server_kp = Arc::new(StaticServerKeypair::generate(&mut OsRng).unwrap());
    let psk = PskSecret::generate(&mut OsRng);
    let decoy = DecoyServerHandle::spawn("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let (tun_dev, mut tun_peer) = InMemoryTun::pair("mpq_split0", DEFAULT_TUN_MTU);

    let mut srv_cfg = ServerConfig::new(
        Arc::clone(&server_kp),
        Arc::new(Mutex::new(EpochVerifier::psk_only())),
    );
    srv_cfg.mode = ServerMode::Tun;
    srv_cfg.tun_device = Some(tun_dev);
    srv_cfg.udp_listen = None;
    srv_cfg.tcp_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.wss_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.decoy_addr = Some(decoy.addr);
    srv_cfg.psk = Some(psk.clone());

    let server = MorphServerHandle::spawn(srv_cfg).await.unwrap();

    // --- Part A: Shell 2 (`Tls13FrameStream::into_split`) concurrent full-duplex TUN traffic ---
    let mut s2_client = MorphClientSession::connect(&ClientConfig {
        server_udp: None,
        server_tcp: server.tcp_addr,
        server_wss: None,
        server_bundle: server.public_bundle.clone(),
        obfs_key: None,
        auth: ClientAuth::DirectPsk(psk.clone()),
        shell: ClientShellSelection::Shell2Tls13Decoy,
        profile: PaddingProfile::Gaming,
        timeout: Duration::from_secs(2),
        sni_host: "edge.morphpq.example".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .unwrap();
    let s2_v4 = Ipv4Addr::from(s2_client.server_meta().assigned_tun_v4);

    // Enqueue 16 downlink packets into TUN AND send 16 uplink packets simultaneously.
    for i in 0..16u8 {
        let dl = build_ipv4_packet(Ipv4Addr::new(8, 8, 8, 8), s2_v4, 17, &[0xB0, i]);
        tun_peer.send_to_tun(dl).await.unwrap();
        let ul = build_ipv4_packet(s2_v4, Ipv4Addr::new(1, 1, 1, 1), 17, &[0xA0, i]);
        s2_client.send_packet(&ul).await.unwrap();
    }
    for i in 0..16u8 {
        let expected_ul = build_ipv4_packet(s2_v4, Ipv4Addr::new(1, 1, 1, 1), 17, &[0xA0, i]);
        let got_ul = tokio::time::timeout(Duration::from_secs(2), tun_peer.recv_from_tun())
            .await
            .expect("Shell 2 uplink timeout")
            .expect("Shell 2 uplink packet");
        assert_eq!(got_ul, expected_ul);

        let expected_dl = build_ipv4_packet(Ipv4Addr::new(8, 8, 8, 8), s2_v4, 17, &[0xB0, i]);
        let got_dl = s2_client.recv_packet().await.unwrap();
        assert_eq!(got_dl, expected_dl);
    }
    drop(s2_client);

    // --- Part B: Shell 3 (`WssFrameStream::into_split`) concurrent PING/PONG + downlink ---
    let raw_tcp = TcpStream::connect(server.wss_addr.unwrap()).await.unwrap();
    let mut ws = WssFrameStream::client_handshake(raw_tcp, "cdn.morphpq.example", "/ws")
        .await
        .unwrap();
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let auth = AuthPayload {
        auth_mode: AUTH_MODE_DIRECT_PSK,
        epoch_id: 0,
        client_ts: now_unix,
        morph_caps: 0x0F,
        credential: [0u8; 64],
        client_sender_idx: [0x44; 8],
    };
    let (chs, ch_bytes) = ClientHandshake::initiate(
        &mut OsRng,
        server.public_bundle.clone(),
        auth,
        Some(psk.as_bytes()),
        None,
    )
    .unwrap();
    ws.write_frame(&ch_bytes).await.unwrap();
    let sh_bytes = ws.read_frame().await.unwrap();
    let (meta, keys) = chs.finalize(&sh_bytes).unwrap();
    let s3_v4 = Ipv4Addr::from(meta.assigned_tun_v4);
    let mut client_ratchet = StreamRatchetState::new_client(keys);
    let mut client_replay = ReplayWindow::new();
    let mut client_tx_ctr = 1u64;

    // Access raw TCP socket to send masked RFC 6455 PING frames interleaved with downlink BINARY frames!
    let mut raw_stream = ws.into_inner();
    let build_masked_ping = |payload: &[u8]| -> Vec<u8> {
        let mask = [0x12u8, 0x34, 0x56, 0x78];
        let mut frame = Vec::with_capacity(6 + payload.len());
        frame.push(0x89); // FIN=1, opcode=PING (0x09)
        frame.push(0x80 | (payload.len() as u8));
        frame.extend_from_slice(&mask);
        for (idx, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[idx & 3]);
        }
        frame
    };

    // Inject 12 downlink L3 packets into TUN while sending 4 interleaved PINGs + 1 uplink packet!
    for i in 0..12u8 {
        let dl = build_ipv4_packet(Ipv4Addr::new(9, 9, 9, 9), s3_v4, 17, &[0xC0, i]);
        tun_peer.send_to_tun(dl).await.unwrap();
    }
    for p in 0..4u8 {
        raw_stream
            .write_all(&build_masked_ping(&[0x50, 0x49, 0x4E, p]))
            .await
            .unwrap();
    }
    let (sid_epoch, _) = current_sid_clock();
    let ul_l3 = build_ipv4_packet(s3_v4, Ipv4Addr::new(1, 1, 1, 1), 17, b"s3-split-ul");
    let sealed_ul = client_ratchet
        .seal_outbound(
            &mut OsRng,
            &mut client_tx_ctr,
            0,
            &ul_l3,
            PaddingProfile::Gaming,
            sid_epoch,
            std::time::Instant::now(),
        )
        .unwrap();
    let ws_bin = encode_ws_binary_frame(&sealed_ul, Some([0x12, 0x34, 0x56, 0x78])).unwrap();
    raw_stream.write_all(&ws_bin).await.unwrap();
    raw_stream.flush().await.unwrap();

    // Parse all raw server-to-client WebSocket frames (unmasked) and verify ZERO corruption:
    // we must receive all 12 decrypted downlink L3 packets AND all 4 exact PONG frames!
    let mut rx_buf = Vec::new();
    let mut pongs_seen = Vec::new();
    let mut dl_seen = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while pongs_seen.len() < 4 || dl_seen.len() < 12 {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(!rem.is_zero(), "timed out waiting for Shell 3 PONGs ({}) and downlink ({})", pongs_seen.len(), dl_seen.len());
        let mut tmp = [0u8; 4096];
        let n = tokio::time::timeout(rem, raw_stream.read(&mut tmp))
            .await
            .expect("WS read timeout")
            .unwrap();
        assert!(n > 0, "unexpected EOF while reading Shell 3 PONGs & downlink");
        rx_buf.extend_from_slice(&tmp[..n]);

        loop {
            if rx_buf.len() < 2 {
                break;
            }
            let b0 = rx_buf[0];
            let b1 = rx_buf[1];
            assert_eq!(b0 & 0xF0, 0x80, "corrupted WS frame header byte0={b0:#x}");
            assert_eq!(b1 & 0x80, 0, "server-to-client WS frame must not be masked");
            let opcode = b0 & 0x0F;
            let len7 = (b1 & 0x7F) as usize;
            let (hdr_len, payload_len) = if len7 < 126 {
                (2, len7)
            } else if len7 == 126 {
                if rx_buf.len() < 4 {
                    break;
                }
                (4, u16::from_be_bytes([rx_buf[2], rx_buf[3]]) as usize)
            } else {
                panic!("unexpected 64-bit WS frame length");
            };
            if rx_buf.len() < hdr_len + payload_len {
                break;
            }
            let frame_payload = rx_buf[hdr_len..hdr_len + payload_len].to_vec();
            rx_buf.drain(..hdr_len + payload_len);
            match opcode {
                0x0A => pongs_seen.push(frame_payload),
                0x02 => {
                    let (ep, sec) = current_sid_clock();
                    let (_c, _f, pt, _r) = client_ratchet
                        .open_inbound(
                            &mut client_replay,
                            &frame_payload,
                            ep,
                            sec,
                            std::time::Instant::now(),
                        )
                        .expect("every binary downlink frame must decrypt without corruption");
                    dl_seen.push(pt);
                }
                other => panic!("unexpected WS opcode {other:#x}"),
            }
        }
    }
    assert_eq!(
        pongs_seen,
        vec![
            vec![0x50, 0x49, 0x4E, 0],
            vec![0x50, 0x49, 0x4E, 1],
            vec![0x50, 0x49, 0x4E, 2],
            vec![0x50, 0x49, 0x4E, 3],
        ]
    );
    assert_eq!(dl_seen.len(), 12);
    let got_s3_ul = tokio::time::timeout(Duration::from_secs(1), tun_peer.recv_from_tun())
        .await
        .expect("Shell 3 uplink timeout")
        .expect("Shell 3 uplink");
    assert_eq!(got_s3_ul, ul_l3);

    // Now verify `MAX_CONSECUTIVE_PINGS` is NOT reset by concurrent TUN downlink (`DOS-04`)!
    for idx in 0..=(MAX_CONSECUTIVE_PINGS + 2) {
        let dl = build_ipv4_packet(Ipv4Addr::new(9, 9, 9, 9), s3_v4, 17, &[0xDD, idx as u8]);
        let _ = tun_peer.send_to_tun(dl).await;
        if raw_stream
            .write_all(&build_masked_ping(&[0xEE, idx as u8]))
            .await
            .is_err()
        {
            break;
        }
    }
    let _ = raw_stream.flush().await;
    // Drain until the server closes the TCP stream for exceeding MAX_CONSECUTIVE_PINGS.
    let mut closed = false;
    let close_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let mut drain_buf = [0u8; 4096];
    while tokio::time::Instant::now() < close_deadline {
        let rem = close_deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(rem, raw_stream.read(&mut drain_buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) => {
                closed = true;
                break;
            }
            Ok(Ok(_)) => continue,
            Err(_) => break,
        }
    }
    assert!(
        closed,
        "exceeding MAX_CONSECUTIVE_PINGS during active downlink MUST terminate Shell 3 stream"
    );

    server.stop().await;
    decoy.stop().await;
}

#[tokio::test]
async fn e2e_keepalive_only_sessions_never_trigger_ipam_quarantine_across_all_shells() {
    let server_kp = Arc::new(StaticServerKeypair::generate(&mut OsRng).unwrap());
    let psk = PskSecret::generate(&mut OsRng);
    let decoy = DecoyServerHandle::spawn("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let (tun_dev, mut tun_peer) = InMemoryTun::pair("mpq_ka0", DEFAULT_TUN_MTU);

    let mut srv_cfg = ServerConfig::new(
        Arc::clone(&server_kp),
        Arc::new(Mutex::new(EpochVerifier::psk_only())),
    );
    srv_cfg.mode = ServerMode::Tun;
    srv_cfg.tun_device = Some(tun_dev);
    // Tiny /29 pool (5 client IPs total): keepalive-only churn would immediately exhaust it if quarantined!
    srv_cfg.ipam_config = IpamConfig::from_cidrs("10.98.0.0/29", "fd78::/120").unwrap();
    srv_cfg.udp_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.tcp_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.wss_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.decoy_addr = Some(decoy.addr);
    srv_cfg.psk = Some(psk.clone());
    srv_cfg.idle_timeout = Duration::from_millis(140);

    let server = MorphServerHandle::spawn(srv_cfg).await.unwrap();

    // 1. Churn 8 keepalive-only sessions (> pool size 5!) across Shell 2 and Shell 3.
    for round in 0..8usize {
        let is_shell2 = round % 2 == 0;
        let mut client = MorphClientSession::connect(&ClientConfig {
            server_udp: None,
            server_tcp: if is_shell2 { server.tcp_addr } else { None },
            server_wss: if is_shell2 { None } else { server.wss_addr },
            server_bundle: server.public_bundle.clone(),
            obfs_key: None,
            auth: ClientAuth::DirectPsk(psk.clone()),
            shell: if is_shell2 {
                ClientShellSelection::Shell2Tls13Decoy
            } else {
                ClientShellSelection::Shell3WssCdn
            },
            profile: PaddingProfile::Gaming,
            timeout: Duration::from_secs(2),
            sni_host: "edge.morphpq.example".to_string(),
            wss_path: "/ws".to_string(),
        })
        .await
        .expect("keepalive-only sessions must never exhaust IPAM pool via 120s quarantine");

        client.send_keepalive().await.unwrap();
        client.send_keepalive().await.unwrap();
        drop(client);
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        server.ipam.lock().unwrap().quarantined_count(),
        0,
        "empty keepalives on Shell 2 / Shell 3 MUST NOT trigger 120s IPAM quarantine"
    );

    // 2. UDP keepalive-only session evicted by idle sweeper MUST also NOT trigger 120s quarantine!
    let mut udp_ka = MorphClientSession::connect(&ClientConfig {
        server_udp: server.udp_addr,
        server_tcp: None,
        server_wss: None,
        server_bundle: server.public_bundle.clone(),
        obfs_key: None,
        auth: ClientAuth::DirectPsk(psk.clone()),
        shell: ClientShellSelection::Shell0RawUdp,
        profile: PaddingProfile::Gaming,
        timeout: Duration::from_secs(2),
        sni_host: "edge.morphpq.example".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .unwrap();
    udp_ka.send_keepalive().await.unwrap();
    drop(udp_ka);
    tokio::time::sleep(Duration::from_millis(320)).await;
    assert_eq!(server.ipam.lock().unwrap().allocated_count(), 0);
    assert_eq!(
        server.ipam.lock().unwrap().quarantined_count(),
        0,
        "empty keepalives on UDP MUST NOT trigger 120s IPAM quarantine"
    );

    // 3. Routing 1 real L3 IP packet to TUN MUST trigger 120s IPAM quarantine on disconnect!
    let mut real_s2 = MorphClientSession::connect(&ClientConfig {
        server_udp: None,
        server_tcp: server.tcp_addr,
        server_wss: None,
        server_bundle: server.public_bundle.clone(),
        obfs_key: None,
        auth: ClientAuth::DirectPsk(psk),
        shell: ClientShellSelection::Shell2Tls13Decoy,
        profile: PaddingProfile::Gaming,
        timeout: Duration::from_secs(2),
        sni_host: "edge.morphpq.example".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .unwrap();
    let v4 = Ipv4Addr::from(real_s2.server_meta().assigned_tun_v4);
    let real_pkt = build_ipv4_packet(v4, Ipv4Addr::new(1, 1, 1, 1), 17, b"real-l3");
    real_s2.send_packet(&real_pkt).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), tun_peer.recv_from_tun())
            .await
            .unwrap()
            .unwrap(),
        real_pkt
    );
    drop(real_s2);
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(
        server.ipam.lock().unwrap().quarantined_count(),
        1,
        "session that actually forwarded an L3 packet to TUN MUST enter 120s IPAM quarantine"
    );

    server.stop().await;
    decoy.stop().await;
}

#[tokio::test]
async fn e2e_wildcard_bind_populates_blocked_host_ips_and_fails_closed_without_obfs_key() {
    use morphpq_cli::dataplane::detect_local_host_ips;

    let server_kp = Arc::new(StaticServerKeypair::generate(&mut OsRng).unwrap());
    let psk = PskSecret::generate(&mut OsRng);

    // 1. Public `0.0.0.0:0` Shell 1/Auto bind without `obfs_key` and without `allow_public_fallback_obfs`
    //    MUST fail closed (`DPI-07`).
    let mut fail_closed_cfg = ServerConfig::new(
        Arc::clone(&server_kp),
        Arc::new(Mutex::new(EpochVerifier::psk_only())),
    );
    fail_closed_cfg.udp_listen = Some("0.0.0.0:0".parse().unwrap());
    fail_closed_cfg.udp_shell = UdpShellMode::Auto;
    fail_closed_cfg.psk = Some(psk.clone());
    assert!(
        MorphServerHandle::spawn(fail_closed_cfg).await.is_err(),
        "public wildcard Shell 1/Auto bind without obfs_key must fail closed"
    );

    // 2. Wildcard `0.0.0.0:0` bind with explicit `--blocked-host-ip` and opt-in populates
    //    both explicit and auto-detected local host IPs into `blocked_host_ips` and `own_listen_addrs` (`DOS-06`).
    let (tun_dev, mut tun_peer) = InMemoryTun::pair("mpq_wild0", DEFAULT_TUN_MTU);
    let explicit_host_ip: IpAddr = "203.0.113.77".parse().unwrap();

    let mut srv_cfg = ServerConfig::new(
        Arc::clone(&server_kp),
        Arc::new(Mutex::new(EpochVerifier::psk_only())),
    );
    srv_cfg.mode = ServerMode::Tun;
    srv_cfg.tun_device = Some(tun_dev);
    srv_cfg.udp_listen = Some("0.0.0.0:0".parse().unwrap());
    srv_cfg.udp_shell = UdpShellMode::Auto;
    srv_cfg.psk = Some(psk.clone());
    srv_cfg.allow_public_fallback_obfs = true;
    srv_cfg.blocked_host_ips = vec![explicit_host_ip];

    let server = MorphServerHandle::spawn(srv_cfg).await.unwrap();
    let udp_port = server.udp_addr.unwrap().port();
    assert!(server.blocked_host_ips.contains(&explicit_host_ip));
    for detected in detect_local_host_ips() {
        assert!(
            server.blocked_host_ips.contains(&detected),
            "wildcard bind must auto-block detected local host IP {detected}"
        );
    }
    assert!(server
        .own_listen_addrs
        .contains(&std::net::SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            udp_port
        )));
    assert!(server
        .own_listen_addrs
        .contains(&std::net::SocketAddr::new(explicit_host_ip, udp_port)));

    // 3. Inner TUN egress packet targeting explicit blocked host IP MUST be silently dropped!
    let connect_addr = std::net::SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), udp_port);
    let mut client = MorphClientSession::connect(&ClientConfig {
        server_udp: Some(connect_addr),
        server_tcp: None,
        server_wss: None,
        server_bundle: server.public_bundle.clone(),
        obfs_key: None,
        auth: ClientAuth::DirectPsk(psk),
        shell: ClientShellSelection::Shell0RawUdp,
        profile: PaddingProfile::Gaming,
        timeout: Duration::from_secs(2),
        sni_host: "edge.morphpq.example".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .unwrap();
    let c_v4 = Ipv4Addr::from(client.server_meta().assigned_tun_v4);
    let to_host = build_ipv4_packet(c_v4, Ipv4Addr::new(203, 0, 113, 77), 6, b"self-tunnel");
    client.send_packet(&to_host).await.unwrap();

    let to_public = build_ipv4_packet(c_v4, Ipv4Addr::new(1, 1, 1, 1), 17, b"public-ok");
    client.send_packet(&to_public).await.unwrap();

    let arrived = tokio::time::timeout(Duration::from_secs(1), tun_peer.recv_from_tun())
        .await
        .expect("TUN timeout")
        .expect("TUN packet");
    assert_eq!(arrived, to_public);
    assert_eq!(server.stats.forbidden_dst_drops.load(Ordering::Relaxed), 1);

    drop(client);
    server.stop().await;
}

#[tokio::test]
async fn e2e_client_udp_silent_drops_forged_datagrams_in_echo_and_recv_packet() {
    use morphpq_cli::session::current_sid_clock;
    use morphpq_core::{
        fragment_handshake, open_transport_packet, seal_transport_packet, server_respond_with_psk,
        verify_direct_psk, ServerMeta, SERVER_FRAG_COUNT, WIRE_SERVER_FRAG,
    };
    use morphpq_wire::{ObfsKey, QuicV1Mask, ReassemblyRing};

    let server_kp = Arc::new(StaticServerKeypair::generate(&mut OsRng).unwrap());
    let bundle = server_kp.public_bundle();
    let psk = PskSecret::generate(&mut OsRng);
    let obfs = ObfsKey::from_bundle_fallback(&bundle);

    let mock_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_sock.local_addr().unwrap();

    let kp_task = Arc::clone(&server_kp);
    let psk_task = psk.clone();
    let obfs_task = obfs.clone();
    let mock_task = tokio::spawn(async move {
        let bundle = kp_task.public_bundle();
        let quic = QuicV1Mask::with_obfs_key(&bundle, &obfs_task);
        let mut ring = ReassemblyRing::for_server(&bundle);
        let mut buf = [0u8; 4096];

        // 1. Reassemble Shell 1 ClientHello from client.
        let (client_addr, hid, ch_bytes) = loop {
            let (n, peer) = mock_sock.recv_from(&mut buf).await.unwrap();
            let (_dcid, frame) = quic.unwrap(&buf[..n]).unwrap();
            if let Ok(Some(done)) = ring.insert(&frame) {
                break (peer, done.handshake_id, done.payload);
            }
        };
        let meta = ServerMeta {
            server_session_id: [0x22; 8],
            assigned_tun_v4: [10, 66, 0, 2],
            assigned_tun_v6: [0xfd, 0x70, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            keepalive_sec: 25,
            active_shell: 1,
            padding_profile: PaddingProfile::Gaming,
            rekey_mb: 512,
        };
    let (_auth, _meta, sh_bytes, keys) = server_respond_with_psk(
            &mut OsRng,
            &kp_task,
            &ch_bytes,
            Some(psk_task.as_bytes()),
            |a, h3| {
                verify_direct_psk(psk_task.as_bytes(), a, h3)?;
                Ok(meta.clone())
            },
        )
        .unwrap();
        let frags = fragment_handshake(&bundle, WIRE_SERVER_FRAG, &hid, &sh_bytes, SERVER_FRAG_COUNT)
            .unwrap();
        for f in &frags {
            let w = quic.wrap(f).unwrap();
            mock_sock.send_to(&w, client_addr).await.unwrap();
        }

        // 2. Receive echo request, blast 3 forged datagrams FIRST, then send genuine encrypted echo!
        let (n, peer) = mock_sock.recv_from(&mut buf).await.unwrap();
        let (_dcid, raw_req) = quic.unwrap(&buf[..n]).unwrap();
        let (sid_epoch, _) = current_sid_clock();
        let sid = keys.rotating_sid(sid_epoch);
        let (_ctr, _flags, pt) =
            open_transport_packet(&keys.tx_c2s, &keys.hp_key, &sid, &raw_req).unwrap();

        let genuine_echo = seal_transport_packet(
            &mut OsRng,
            &keys.tx_s2c,
            &keys.hp_key,
            &sid,
            1,
            0,
            &pt,
            PaddingProfile::Gaming,
        )
        .unwrap();
        let mut tampered_aead = genuine_echo.clone();
        let last = tampered_aead.len() - 1;
        tampered_aead[last] ^= 0xFF;

        // Forged #1: truncated garbage; #2: invalid Shell 1 tag; #3: valid Shell 1 wrapper + bad AEAD tag.
        mock_sock.send_to(&[0x01, 0x02, 0x03], peer).await.unwrap();
        mock_sock.send_to(&[0x40; 64], peer).await.unwrap();
        mock_sock
            .send_to(&quic.wrap(&tampered_aead).unwrap(), peer)
            .await
            .unwrap();
        mock_sock
            .send_to(&quic.wrap(&genuine_echo).unwrap(), peer)
            .await
            .unwrap();

        // 3. Also test `recv_packet()`: blast 3 forged datagrams before sending genuine downlink packet!
        let genuine_dl = seal_transport_packet(
            &mut OsRng,
            &keys.tx_s2c,
            &keys.hp_key,
            &sid,
            2,
            0,
            b"downlink-after-forged",
            PaddingProfile::Gaming,
        )
        .unwrap();
        let mut tampered_dl = genuine_dl.clone();
        let last_dl = tampered_dl.len() - 1;
        tampered_dl[last_dl] ^= 0xAA;

        mock_sock.send_to(&[0xFF; 5], peer).await.unwrap();
        mock_sock.send_to(&[0x41; 80], peer).await.unwrap();
        mock_sock
            .send_to(&quic.wrap(&tampered_dl).unwrap(), peer)
            .await
            .unwrap();
        mock_sock
            .send_to(&quic.wrap(&genuine_dl).unwrap(), peer)
            .await
            .unwrap();
    });

    let mut client = MorphClientSession::connect(&ClientConfig {
        server_udp: Some(mock_addr),
        server_tcp: None,
        server_wss: None,
        server_bundle: bundle,
        obfs_key: Some(obfs),
        auth: ClientAuth::DirectPsk(psk),
        shell: ClientShellSelection::Shell1QuicV1,
        profile: PaddingProfile::Gaming,
        timeout: Duration::from_secs(2),
        sni_host: "edge.morphpq.example".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .unwrap();

    // `echo()` MUST silently drop all 3 forged packets and return the genuine echo!
    let (echoed, _, _) = client
        .echo(b"echo-survives-spoof")
        .await
        .expect("UDP echo must SilentDrop forged datagrams instead of aborting");
    assert_eq!(echoed, b"echo-survives-spoof");

    // `recv_packet()` MUST also silently drop all 3 forged packets and return the genuine downlink!
    let received = client
        .recv_packet()
        .await
        .expect("UDP recv_packet must SilentDrop forged datagrams instead of aborting");
    assert_eq!(received, b"downlink-after-forged");

    mock_task.await.unwrap();
}

#[tokio::test]
async fn e2e_audit_fix7_roam_path_validation_obfs_auto_guard_and_node_bound_blind_token() {
    use morphpq_wire::ObfsKey;

    let mut rng = OsRng;
    let epoch_id = 51_000u32;
    let issuer = IssuerKeypair::generate(&mut rng, epoch_id);
    let obfs = ObfsKey::from_bytes([0xC7u8; 32]);

    // Spawn Node A (require_node_bound = true + explicit ObfsKey + UdpShellMode::Auto)
    let kp_a = Arc::new(StaticServerKeypair::generate(&mut rng).unwrap());
    let bundle_a = kp_a.public_bundle();
    let digest_a = bundle_a.blake3_digest();
    let verifier_a = Arc::new(Mutex::new(
        EpochVerifier::new(epoch_id, issuer.public_key_bytes(), DEFAULT_MAX_SPENT)
            .unwrap()
            .with_require_node_bound(true),
    ));
    let mut cfg_a = ServerConfig::new(kp_a, verifier_a);
    cfg_a.mode = ServerMode::EchoBench;
    cfg_a.obfs_key = Some(obfs.clone());
    cfg_a.udp_shell = UdpShellMode::Auto;
    let server_a = MorphServerHandle::spawn(cfg_a).await.unwrap();

    // Spawn Node B (distinct StaticServerKeypair) to test cross-node stolen token replay rejection
    let kp_b = Arc::new(StaticServerKeypair::generate(&mut rng).unwrap());
    let bundle_b = kp_b.public_bundle();
    let verifier_b = Arc::new(Mutex::new(
        EpochVerifier::new(epoch_id, issuer.public_key_bytes(), DEFAULT_MAX_SPENT)
            .unwrap()
            .with_require_node_bound(true),
    ));
    let mut cfg_b = ServerConfig::new(kp_b, verifier_b);
    cfg_b.mode = ServerMode::EchoBench;
    cfg_b.obfs_key = Some(obfs.clone());
    cfg_b.udp_shell = UdpShellMode::Auto;
    let server_b = MorphServerHandle::spawn(cfg_b).await.unwrap();

    // Issue a Zero-Trust Node-Bound (0x04) blind token strictly bound to Node A's S_bundle
    let (nonce, r_bytes) = issuer.start_signing(&mut rng).unwrap();
    let (bs, blinded_c) = ClientBlindSession::blind_for_server(
        &mut rng,
        epoch_id,
        &issuer.public_key_bytes(),
        &r_bytes,
        &digest_a,
    )
    .unwrap();
    let s_bytes = issuer.sign_blinded(nonce, blinded_c).unwrap();
    let bound_token = bs.unblind_and_verify(&s_bytes).unwrap();

    // 1. P1-03: With explicit ObfsKey on Server A (`UdpShellMode::Auto`), raw Shell 0 probe MUST fail!
    let raw_probe = MorphClientSession::connect(&ClientConfig {
        server_udp: server_a.udp_addr,
        server_tcp: None,
        server_wss: None,
        server_bundle: bundle_a.clone(),
        obfs_key: Some(obfs.clone()),
        auth: ClientAuth::BoundBlindToken {
            epoch_id,
            token: bound_token.clone(),
        },
        shell: ClientShellSelection::Shell0RawUdp,
        profile: PaddingProfile::Balanced,
        timeout: Duration::from_millis(250),
        sni_host: "edge.morphpq.example".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await;
    assert!(raw_probe.is_err(), "UdpShellMode::Auto MUST NOT accept RawUdp when secret ObfsKey is active");

    // 2. P1-01: Replaying Node A's bound token against Node B MUST be rejected!
    let stolen_to_b = MorphClientSession::connect(&ClientConfig {
        server_udp: server_b.udp_addr,
        server_tcp: None,
        server_wss: None,
        server_bundle: bundle_b,
        obfs_key: Some(obfs.clone()),
        auth: ClientAuth::BoundBlindToken {
            epoch_id,
            token: bound_token.clone(),
        },
        shell: ClientShellSelection::Shell1QuicV1,
        profile: PaddingProfile::Balanced,
        timeout: Duration::from_millis(350),
        sni_host: "edge.morphpq.example".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await;
    assert!(stolen_to_b.is_err(), "Node A bound token MUST NOT authenticate on Node B");

    // 3. Legitimate client connects to Node A via AdaptiveAuto (automatically skips Shell 0 -> uses Shell 1!)
    let mut client = MorphClientSession::connect(&ClientConfig {
        server_udp: server_a.udp_addr,
        server_tcp: None,
        server_wss: None,
        server_bundle: bundle_a,
        obfs_key: Some(obfs),
        auth: ClientAuth::BoundBlindToken {
            epoch_id,
            token: bound_token,
        },
        shell: ClientShellSelection::AdaptiveAuto,
        profile: PaddingProfile::Balanced,
        timeout: Duration::from_secs(2),
        sni_host: "edge.morphpq.example".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .unwrap();
    assert_eq!(client.active_shell(), ShellId::QuicV1Mask);
    assert_eq!(client.ratchet_epoch(), 0);

    // 4. P0-02 & P0-03: Roam UDP socket -> ratchet advances (`rotating_sid` rotates immediately!)
    //    AND PATH_CHALLENGE/PATH_RESPONSE confirms the new path, lifting `roam_unvalidated`!
    client.roam_udp().await.unwrap();
    assert_eq!(client.ratchet_epoch(), 1, "roam_udp must rotate symmetric ratchet / rotating_sid");
    let (echo1, _, _) = client.echo(b"roam-trigger").await.unwrap();
    assert_eq!(echo1, b"roam-trigger");
    let (echo2, _, _) = client.echo(b"post-challenge-confirmed").await.unwrap();
    assert_eq!(echo2, b"post-challenge-confirmed");

    {
        let guard = server_a.sessions.lock().unwrap();
        let entry = guard.get(1).expect("active session 1");
        assert!(!entry.roam_unvalidated, "PATH_RESPONSE must confirm roamed path and lift 3x cap");
    }

    drop(server_a);
    drop(server_b);
}

#[tokio::test]
async fn esik3_harsh_15pct_loss_reordering_1280_mtu_mss_clamping_and_shell2_codel_head_drop() {
    use morphpq_cli::dataplane::{
        build_ipv4_packet, effective_inner_mtu_for_shell, InMemoryTun, DEFAULT_OUTER_PATH_MTU,
        DEFAULT_TUN_MTU,
    };
    use morphpq_cli::keygen::ServerSecretSeed;
    use morphpq_wire::ObfsKey;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::UdpSocket;

    let mut rng = OsRng;
    let seed = ServerSecretSeed::generate(&mut rng);
    let server_kp = Arc::new(seed.to_keypair());
    let bundle = server_kp.public_bundle();
    let psk = PskSecret::generate(&mut rng);
    let obfs = ObfsKey::from_bytes([0x73u8; 32]);
    let verifier = Arc::new(Mutex::new(EpochVerifier::psk_only()));
    let (tun_dev, mut tun_peer) = InMemoryTun::pair("morphpq-esik3-0", DEFAULT_TUN_MTU);

    let decoy = DecoyServerHandle::spawn("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let mut srv_cfg = ServerConfig::new(server_kp, verifier);
    srv_cfg.udp_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.tcp_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.decoy_addr = Some(decoy.addr);
    srv_cfg.udp_shell = UdpShellMode::QuicV1Mask;
    srv_cfg.obfs_key = Some(obfs.clone());
    srv_cfg.psk = Some(psk.clone());
    srv_cfg.mode = ServerMode::Tun;
    srv_cfg.tun_device = Some(tun_dev);
    srv_cfg.allow_private_egress = true;
    let server = MorphServerHandle::spawn(srv_cfg).await.unwrap();
    let real_udp = server.udp_addr.unwrap();

    // 1. Spawn a harsh narrow-MTU (`<= 1,232 B` outer IPv6 UDP payload = 1,280 B link MTU - 48 B),
    //    out-of-order (`[2, 0, 1]`), and 15%-packet-loss UDP link simulator.
    let mtu_blackhole_drops = Arc::new(AtomicUsize::new(0));
    let bh_c2s = Arc::clone(&mtu_blackhole_drops);
    let bh_s2c = Arc::clone(&mtu_blackhole_drops);

    let proxy_addr = {
        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let p_addr = front.local_addr().unwrap();
        let client_slot: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));

        let front_rx = Arc::clone(&front);
        let back_tx = Arc::clone(&back);
        let slot_w = Arc::clone(&client_slot);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let mut hs_hold: Vec<Vec<u8>> = Vec::new();
            let mut data_seq = 0usize;
            let mut delayed_pkt: Option<Vec<u8>> = None;
            while let Ok((n, src)) = front_rx.recv_from(&mut buf).await {
                *slot_w.lock().unwrap() = Some(src);
                if n > 1_232 {
                    // Hard 1,280 B IPv6 / CGNAT outer MTU blackhole!
                    bh_c2s.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let pkt = buf[..n].to_vec();
                // Reorder the initial 5 ClientHello Long-Header datagrams (2x 0xC0 Initial + 3x 0xD0 0-RTT)
                // as [4, 2, 1, 3, 0] so 0-RTT arrives before Initial PN=0 (exercising InitialGateSketch)!
                let lh_type = pkt[0] & 0xF0;
                if (lh_type == 0xC0 || lh_type == 0xD0) && hs_hold.len() < 5 {
                    hs_hold.push(pkt);
                    if hs_hold.len() == 5 {
                        for idx in [4usize, 2, 1, 3, 0] {
                            let _ = back_tx.send_to(&hs_hold[idx], real_udp).await;
                        }
                    }
                    continue;
                }
                data_seq += 1;
                // Deterministic ~15% packet loss on transport frames (drop 3 out of every 20 after first 4)
                if data_seq > 4 && (data_seq % 20 == 7 || data_seq % 20 == 13 || data_seq % 20 == 19) {
                    continue;
                }
                // Out-of-order swap on every 5th packet!
                if data_seq > 4 && data_seq % 5 == 0 && delayed_pkt.is_none() {
                    delayed_pkt = Some(pkt);
                    continue;
                }
                let _ = back_tx.send_to(&pkt, real_udp).await;
                if let Some(prev) = delayed_pkt.take() {
                    let _ = back_tx.send_to(&prev, real_udp).await;
                }
            }
        });

        let front_tx = Arc::clone(&front);
        let back_rx = Arc::clone(&back);
        let slot_r = Arc::clone(&client_slot);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok((n, _)) = back_rx.recv_from(&mut buf).await {
                if n > 1_232 {
                    bh_s2c.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let maybe_c = *slot_r.lock().unwrap();
                if let Some(c_addr) = maybe_c {
                    let _ = front_tx.send_to(&buf[..n], c_addr).await;
                }
            }
        });
        p_addr
    };

    // Connect Shell 1 client across the reordering + 1,232B-clamped link!
    let mut s1_client = MorphClientSession::connect(&ClientConfig {
        server_udp: Some(proxy_addr),
        server_tcp: None,
        server_wss: None,
        server_bundle: bundle.clone(),
        obfs_key: Some(obfs.clone()),
        auth: ClientAuth::DirectPsk(psk.clone()),
        shell: ClientShellSelection::Shell1QuicV1,
        profile: PaddingProfile::MaxPrivacy,
        timeout: Duration::from_secs(3),
        sni_host: "cdn.cloudflare.net".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .expect("Shell 1 handshake must succeed under [2, 0, 1] fragment reordering and <= 1,232 B MTU");
    let s1_v4 = Ipv4Addr::from(s1_client.server_meta().assigned_tun_v4);

    // Build an IPv4 TCP SYN advertising oversized Ethernet MSS = 1,460 B and send uplink:
    let build_syn = |src: Ipv4Addr, dst: Ipv4Addr, flags: u8, mss: u16| -> Vec<u8> {
        let mut tcp = Vec::with_capacity(24);
        tcp.extend_from_slice(&50100u16.to_be_bytes());
        tcp.extend_from_slice(&443u16.to_be_bytes());
        tcp.extend_from_slice(&1u32.to_be_bytes());
        tcp.extend_from_slice(&1u32.to_be_bytes());
        tcp.push(6u8 << 4); // 24-byte TCP header
        tcp.push(flags);
        tcp.extend_from_slice(&64_240u16.to_be_bytes());
        tcp.extend_from_slice(&[0, 0, 0, 0]); // checksum + urgent
        tcp.extend_from_slice(&[0x02, 0x04]);
        tcp.extend_from_slice(&mss.to_be_bytes());
        // RFC 793 TCP pseudo-header checksum
        let mut sum = 0u32;
        for b in src.octets().chunks_exact(2) {
            sum += u32::from(u16::from_be_bytes([b[0], b[1]]));
        }
        for b in dst.octets().chunks_exact(2) {
            sum += u32::from(u16::from_be_bytes([b[0], b[1]]));
        }
        sum += 6u32 + (tcp.len() as u32);
        for b in tcp.chunks_exact(2) {
            sum += u32::from(u16::from_be_bytes([b[0], b[1]]));
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        let csum = !(sum as u16);
        tcp[16..18].copy_from_slice(&csum.to_be_bytes());
        build_ipv4_packet(src, dst, 6, &tcp)
    };

    let remote_v4 = Ipv4Addr::new(198, 51, 100, 80);
    let syn_up = build_syn(s1_v4, remote_v4, 0x02, 1_460);
    s1_client.send_packet(&syn_up).await.unwrap();
    let tun_rx_syn = tokio::time::timeout(Duration::from_secs(2), tun_peer.recv_from_tun())
        .await
        .unwrap()
        .unwrap();
    let expected_s1_eff =
        effective_inner_mtu_for_shell(DEFAULT_OUTER_PATH_MTU, DEFAULT_TUN_MTU, ShellId::QuicV1Mask);
    assert_eq!(expected_s1_eff, 1_178);
    assert_eq!(
        u16::from_be_bytes([tun_rx_syn[42], tun_rx_syn[43]]),
        1_138,
        "server TUN uplink must clamp Shell 1 IPv4 SYN MSS to 1,138 B"
    );

    // Downlink SYN-ACK advertising MSS = 1,460 B MUST also be clamped to 1,138 B!
    let syn_ack_down = build_syn(remote_v4, s1_v4, 0x12, 1_460);
    tun_peer.send_to_tun(syn_ack_down).await.unwrap();
    let cli_rx_synack = s1_client.recv_packet().await.unwrap();
    assert_eq!(
        u16::from_be_bytes([cli_rx_synack[42], cli_rx_synack[43]]),
        1_138,
        "server TUN downlink must clamp Shell 1 IPv4 SYN-ACK MSS to 1,138 B"
    );

    // Transmit 40 full-MSS (`20 B IPv4 + 20 B TCP + 1,138 B data = 1,178 B` L3) packets across the
    // 15%-lossy + reordering + 1,232B-clamped UDP link: ZERO packets may exceed 1,232 B on wire,
    // and ReplayWindow must cleanly accept all surviving out-of-order packets (`~85%` delivered)!
    let mut delivered_s1 = 0usize;
    for seq in 0..40u8 {
        let mut l4_plus_data = vec![seq; 20 + 1_138];
        l4_plus_data[12] = 5 << 4; // 20B non-SYN TCP data segment
        l4_plus_data[13] = 0x10; // ACK
        let full_mss_pkt = build_ipv4_packet(s1_v4, remote_v4, 6, &l4_plus_data);
        assert_eq!(full_mss_pkt.len(), 1_178);
        s1_client.send_packet(&full_mss_pkt).await.unwrap();
    }
    while let Ok(Some(p)) =
        tokio::time::timeout(Duration::from_millis(120), tun_peer.recv_from_tun()).await
    {
        assert_eq!(p.len(), 1_178);
        delivered_s1 += 1;
    }
    assert_eq!(
        mtu_blackhole_drops.load(Ordering::Relaxed),
        0,
        "clamped 1,178 B inner packets + MaxPrivacy padding must NEVER exceed 1,232 B outer IPv6 UDP ceiling"
    );
    assert!(
        (30..=36).contains(&delivered_s1),
        "expected ~85% survival across 15%-loss reordering link, got {delivered_s1}/40"
    );

    // 2. TCP-over-TCP (`Shell 2` TUN) outer-TCP stall & burst overload: pause S2C reads via an
    //    outer TCP stall proxy so kernel TCP buffers saturate (`SO_SNDBUF` backpressure), forcing
    //    `TcpDownlinkQueue` CoDel + Head-Drop to evict stale head packets (`aqm_head_drops > 0`)
    //    and deliver the freshest tail packet (`#last_seq`) as soon as the outer stall lifts!
    let stall_s2c = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stall_flag = Arc::clone(&stall_s2c);
    let real_tcp = server.tcp_addr.unwrap();
    let tcp_proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_proxy_addr = tcp_proxy_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let Ok((client_sock, _)) = tcp_proxy_listener.accept().await else {
            return;
        };
        let Ok(raw_sock) = tokio::net::TcpSocket::new_v4() else {
            return;
        };
        let _ = raw_sock.set_recv_buffer_size(32 * 1024);
        let Ok(server_sock) = raw_sock.connect(real_tcp).await else {
            return;
        };
        let (mut c_rx, mut c_tx) = tokio::io::split(client_sock);
        let (mut s_rx, mut s_tx) = tokio::io::split(server_sock);
        let c2s = tokio::spawn(async move {
            let _ = tokio::io::copy(&mut c_rx, &mut s_tx).await;
        });
        let s2c = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut buf = [0u8; 8192];
            loop {
                while stall_flag.load(Ordering::Relaxed) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                let Ok(n) = s_rx.read(&mut buf).await else {
                    break;
                };
                if n == 0 || c_tx.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        });
        let _ = tokio::join!(c2s, s2c);
    });

    let mut s2_client = MorphClientSession::connect(&ClientConfig {
        server_udp: None,
        server_tcp: Some(tcp_proxy_addr),
        server_wss: None,
        server_bundle: bundle,
        obfs_key: Some(obfs),
        auth: ClientAuth::DirectPsk(psk),
        shell: ClientShellSelection::Shell2Tls13Decoy,
        profile: PaddingProfile::Balanced,
        timeout: Duration::from_secs(4),
        sni_host: "cdn.cloudflare.net".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .expect("Shell 2 TUN connect via proxy");
    let s2_v4 = Ipv4Addr::from(s2_client.server_meta().assigned_tun_v4);

    // Confirm Shell 2 uplink SYN MSS clamps to `1,150 - 40 = 1,110 B`!
    let s2_syn = build_syn(s2_v4, remote_v4, 0x02, 1_460);
    s2_client.send_packet(&s2_syn).await.unwrap();
    let s2_tun_syn = tokio::time::timeout(Duration::from_secs(2), tun_peer.recv_from_tun())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(u16::from_be_bytes([s2_tun_syn[42], s2_tun_syn[43]]), 1_110);
    assert!(server.stats.tcp_mss_clamped.load(Ordering::Relaxed) >= 3);

    // Freeze outer S2C TCP forwarding and push 1,100 B downlink packets until real TCP socket
    // backpressure overflows the 128 KiB user-space CoDel/Head-Drop queue!
    stall_s2c.store(true, Ordering::Relaxed);
    let mut last_injected_seq = 0u16;
    for seq in 0u16..16_000 {
        let mut body = vec![0x55u8; 1_080];
        body[0..2].copy_from_slice(&seq.to_be_bytes());
        let dl = build_ipv4_packet(remote_v4, s2_v4, 17, &body);
        tun_peer.send_to_tun(dl).await.unwrap();
        last_injected_seq = seq;
        if seq % 32 == 31 {
            tokio::task::yield_now().await;
            if server.stats.aqm_head_drops.load(Ordering::Relaxed) >= 16 {
                break;
            }
        }
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        server.stats.aqm_head_drops.load(Ordering::Relaxed) > 0,
        "outer TCP stall + downlink burst must trigger CoDel/Head-Drop instead of unbounded buffering"
    );

    // Unpause outer S2C TCP link and drain: Head-Drop MUST have preserved `last_injected_seq`!
    stall_s2c.store(false, Ordering::Relaxed);
    let mut last_seen_seq = 0u16;
    let mut rx_count = 0usize;
    while let Ok(Ok(pkt)) =
        tokio::time::timeout(Duration::from_millis(150), s2_client.recv_packet()).await
    {
        let seq = u16::from_be_bytes([pkt[20], pkt[21]]);
        last_seen_seq = seq;
        rx_count += 1;
        if seq == last_injected_seq {
            break;
        }
    }
    assert!(rx_count > 0);
    assert_eq!(
        last_seen_seq, last_injected_seq,
        "Head-Drop queue MUST preserve the freshest packet (#{last_injected_seq}) instead of Tail-Dropping it"
    );

    server.stop().await;
    decoy.stop().await;
}

#[tokio::test]
async fn esik4_live_cross_shell_mitm_relay_mixed_udp_fragments_and_post_handshake_shell_pinning() {
    use morphpq_auth::encode_epoch_shard;
    use morphpq_core::{
        fragment_handshake_with_rng, seal_transport_packet, AuthPayload, ClientHandshake,
        AUTH_MODE_VOPRF_BOUND, CLIENT_FRAG_COUNT, WIRE_CLIENT_FRAG,
    };
    use morphpq_wire::{connect_shell2_with_obfs, ObfsKey, QuicV1Mask, ReassemblyRing};

    let base_epoch = 25_001u32;
    let shard_id = 3u8;
    let encoded_epoch = encode_epoch_shard(base_epoch, shard_id).unwrap();
    let mut shard_pks = Vec::with_capacity(4);
    let mut shard3_issuer = None;
    for s in 0..4u8 {
        let ep = encode_epoch_shard(base_epoch, s).unwrap();
        let kp = IssuerKeypair::generate(&mut OsRng, ep);
        shard_pks.push(kp.public_key_bytes());
        if s == shard_id {
            shard3_issuer = Some(kp);
        }
    }
    let shard3_issuer = shard3_issuer.unwrap();

    let server_kp = Arc::new(StaticServerKeypair::generate(&mut OsRng).unwrap());
    let bundle = server_kp.public_bundle();
    let bundle_digest = bundle.blake3_digest();

    let mut verifier_inner =
        EpochVerifier::new_sharded(base_epoch, shard_pks, DEFAULT_MAX_SPENT).unwrap();
    verifier_inner.set_require_node_bound(true);
    let verifier = Arc::new(Mutex::new(verifier_inner));

    let decoy = DecoyServerHandle::spawn("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();

    // Auto UDP (both Shell 0 & Shell 1 open on loopback when no explicit obfs_key is set) + Shell 2 TCP.
    let mut srv_cfg = ServerConfig::new(Arc::clone(&server_kp), Arc::clone(&verifier));
    srv_cfg.udp_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.tcp_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.decoy_addr = Some(decoy.addr);
    srv_cfg.udp_shell = UdpShellMode::Auto;
    srv_cfg.mode = ServerMode::EchoBench;
    let server = MorphServerHandle::spawn(srv_cfg).await.unwrap();
    let udp_addr = server.udp_addr.unwrap();
    let tcp_addr = server.tcp_addr.unwrap();
    let fallback_obfs = ObfsKey::from_bundle_fallback(&bundle);
    let quic_mask = QuicV1Mask::with_obfs_key(&bundle, &fallback_obfs);

    // Mint a single-use Zero-Trust Node-Bound Blind-Schnorr token (0x04) on shard 3.
    let (nonce, r_bytes) = shard3_issuer.start_signing(&mut OsRng).unwrap();
    let pk3 = shard3_issuer.public_key_bytes();
    let (bsess, blinded_c) = ClientBlindSession::blind_for_server(
        &mut OsRng,
        encoded_epoch,
        &pk3,
        &r_bytes,
        &bundle_digest,
    )
    .unwrap();
    let s_bytes = shard3_issuer.sign_blinded(nonce, blinded_c).unwrap();
    let single_use_token = bsess.unblind_and_verify(&s_bytes).unwrap();

    // Build a ClientHello strictly bound to Shell 1 (`morph_caps = 1 << 1 | Balanced`).
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let auth_s1 = AuthPayload {
        auth_mode: AUTH_MODE_VOPRF_BOUND,
        epoch_id: encoded_epoch,
        client_ts: now_unix,
        morph_caps: AuthPayload::encode_morph_caps_for_shell(
            ShellId::QuicV1Mask.as_u8(),
            PaddingProfile::Balanced,
        )
        .unwrap(),
        credential: single_use_token.to_bytes(),
        client_sender_idx: [0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8],
    };
    let (client_hs, ch_bytes) =
        ClientHandshake::initiate(&mut OsRng, bundle.clone(), auth_s1, None, None).unwrap();
    let hid: [u8; 8] = ch_bytes[4..12].try_into().unwrap();
    let raw_frags = fragment_handshake_with_rng(
        &mut OsRng,
        &bundle,
        WIRE_CLIENT_FRAG,
        &hid,
        &ch_bytes,
        CLIENT_FRAG_COUNT,
    )
    .unwrap();

    // 1. Active MITM Cross-Shell Downgrade Relay (Shell 1 -> Shell 0 RawUdp):
    //    MITM unwraps the 3 fragments and injects them directly on Shell 0.
    //    Server MUST reject with AuthRejected AND MUST NOT burn `single_use_token`!
    let mitm_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for f in &raw_frags {
        mitm_udp.send_to(f, udp_addr).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(server.stats.handshakes_rejected.load(Ordering::Relaxed) >= 1);
    assert_eq!(
        verifier.lock().unwrap().spent_count(),
        0,
        "MITM cross-shell downgrade relay to Shell 0 MUST NOT burn single-use Blind-Schnorr token"
    );

    // 2. Active MITM Cross-Shell Relay (Shell 1 -> Shell 2 Tls13Decoy):
    //    MITM completes an outer Shell 2 X25519MLKEM768 knock and replays the Shell 1 ClientHello
    //    fragments inside TLS 1.3 AppData records. Server MUST reject WITHOUT burning the token!
    let mut mitm_s2 = connect_shell2_with_obfs(tcp_addr, &fallback_obfs, "cdn.cloudflare.net")
        .await
        .expect("outer shell2 knock");
    for f in &raw_frags {
        mitm_s2.write_frame(f).await.unwrap();
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(300), mitm_s2.read_frame())
            .await
            .map(|r| r.is_err())
            .unwrap_or(true),
        "Shell 2 cross-shell relay of Shell 1 ClientHello must be dropped without ServerHello"
    );
    assert_eq!(
        verifier.lock().unwrap().spent_count(),
        0,
        "MITM cross-shell relay to Shell 2 MUST NOT burn single-use Blind-Schnorr token"
    );

    // 3a. InitialGateSketch Enforcement: sending ONLY the 3x 0-RTT fragments without the 2x Initial
    //     cover packets MUST be silently dropped without spending the single-use token!
    let honest_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut rx_buf = vec![0u8; 4096];
    let mut gate_hid = hid;
    gate_hid[0] ^= 0xFF;
    let gate_frags = fragment_handshake_with_rng(
        &mut OsRng,
        &bundle,
        WIRE_CLIENT_FRAG,
        &gate_hid,
        &ch_bytes,
        CLIENT_FRAG_COUNT,
    )
    .unwrap();
    let gate_flight = quic_mask.wrap_client_flight(&gate_frags).unwrap();
    for pkt in &gate_flight[2..5] {
        honest_udp.send_to(pkt, udp_addr).await.unwrap();
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(120), honest_udp.recv_from(&mut rx_buf))
            .await
            .is_err(),
        "0-RTT-only Shell 1 fragments without Initial cover MUST be dropped by InitialGateSketch"
    );
    assert_eq!(verifier.lock().unwrap().spent_count(), 0);

    // 3b. Mixed-Shell UDP Fragment Smuggling (`2x Initial + frag[0..2]` on Shell 1 + `frag[2]` on Shell 0):
    //     Isolated `reassembly_s0` and `reassembly_s1` MUST prevent completion!
    let mixed_frags = fragment_handshake_with_rng(
        &mut OsRng,
        &bundle,
        WIRE_CLIENT_FRAG,
        &hid,
        &ch_bytes,
        CLIENT_FRAG_COUNT,
    )
    .unwrap();
    let mixed_flight = quic_mask.wrap_client_flight(&mixed_frags).unwrap();
    for pkt in &mixed_flight[0..4] {
        honest_udp.send_to(pkt, udp_addr).await.unwrap();
    }
    // Send 3rd fragment unwrapped on Shell 0 instead of Shell 1!
    honest_udp.send_to(&mixed_frags[2], udp_addr).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(120), honest_udp.recv_from(&mut rx_buf))
            .await
            .is_err(),
        "mixed Shell 1 + Shell 0 fragments MUST NOT merge in UdpShellMode::Auto"
    );
    assert_eq!(verifier.lock().unwrap().spent_count(), 0);

    // 4. Sending the genuine 3rd 0-RTT fragment on Shell 1 completes the handshake cleanly and
    //    spends the single-use token!
    honest_udp.send_to(&mixed_flight[4], udp_addr).await.unwrap();
    let mut rx_ring = ReassemblyRing::for_client(&bundle);
    let keys = loop {
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), honest_udp.recv_from(&mut rx_buf))
            .await
            .expect("ServerHello timeout")
            .unwrap();
        let (_dcid, inner) = quic_mask.unwrap_client(&rx_buf[..n]).expect("shell1 unwrap");
        if let Some(done) = rx_ring.insert(&inner).unwrap() {
            let (meta, k) = client_hs
                .finalize_for_shell(&done.payload, ShellId::QuicV1Mask.as_u8())
                .expect("finalize_for_shell Shell 1");
            assert_eq!(meta.active_shell, ShellId::QuicV1Mask.as_u8());
            break k;
        }
    };
    assert_eq!(verifier.lock().unwrap().spent_count(), 1);

    // 5. Post-Handshake UDP Shell Pinning (`process_client_packet_for_shell`):
    //    Injecting a valid AEAD-encrypted transport packet unwrapped on Shell 0 for this Shell 1
    //    session MUST be silently dropped WITHOUT consuming its ReplayWindow counter (`ctr = 1`),
    //    so the genuine Shell 1-wrapped packet (`ctr = 1`) still echoes cleanly!
    let sid_epoch = now_unix / 60;
    let sid = keys.rotating_sid(sid_epoch);
    let pkt1 = seal_transport_packet(
        &mut OsRng,
        &keys.tx_c2s,
        &keys.hp_key,
        &sid,
        1,
        0,
        b"shell1-pinned-payload",
        PaddingProfile::Balanced,
    )
    .unwrap();
    // Send raw `pkt1` on Shell 0 (unwrapped): server MUST drop before ReplayWindow!
    honest_udp.send_to(&pkt1, udp_addr).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(120), honest_udp.recv_from(&mut rx_buf))
            .await
            .is_err(),
        "post-handshake Shell 0 packet for a Shell 1 session MUST be silently dropped"
    );
    // Now send the exact same `pkt1` (`ctr = 1`) wrapped in Shell 1 `0x40` Short Header:
    honest_udp
        .send_to(&quic_mask.wrap(&pkt1).unwrap(), udp_addr)
        .await
        .unwrap();
    let (echo_n, _) =
        tokio::time::timeout(Duration::from_secs(2), honest_udp.recv_from(&mut rx_buf))
            .await
            .expect("Shell 1 transport echo")
            .unwrap();
    let (_echo_dcid, echo_frame) = quic_mask.unwrap(&rx_buf[..echo_n]).expect("shell1 echo unwrap");
    let (_ctr, _flags, pt) =
        morphpq_core::open_transport_packet(&keys.tx_s2c, &keys.hp_key, &sid, &echo_frame)
            .expect("decrypt echoed Shell 1 packet");
    assert_eq!(pt, b"shell1-pinned-payload");

    server.stop().await;
    decoy.stop().await;
}

#[tokio::test]
async fn asama2_require_node_bound_and_zero_ip_stats_file_lifecycle() {
    let mut rng = OsRng;
    let epoch_id = 52_100u32;
    let issuer = IssuerKeypair::generate(&mut rng, epoch_id);
    let server_kp = Arc::new(StaticServerKeypair::generate(&mut rng).unwrap());
    let bundle = server_kp.public_bundle();
    let digest = bundle.blake3_digest();

    let stats_path = std::env::temp_dir().join(format!(
        "morphpq-stats-asama2-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));

    let verifier = Arc::new(Mutex::new(
        EpochVerifier::new(epoch_id, issuer.public_key_bytes(), DEFAULT_MAX_SPENT)
            .unwrap()
            .with_require_node_bound(true),
    ));
    let mut srv_cfg = ServerConfig::new(server_kp, verifier);
    srv_cfg.mode = ServerMode::EchoBench;
    srv_cfg.udp_shell = UdpShellMode::QuicV1Mask;
    srv_cfg.stats_file = Some(stats_path.clone());
    srv_cfg.stats_flush_interval = Duration::from_millis(60);

    let server = MorphServerHandle::spawn(srv_cfg).await.unwrap();
    assert!(
        stats_path.exists(),
        "initial aggregate stats snapshot must be created on server spawn"
    );

    // 1. Unbound legacy 0x02 BlindToken MUST be rejected when require_node_bound = true!
    let (n_unb, r_unb) = issuer.start_signing(&mut rng).unwrap();
    let (bs_unb, c_unb) =
        ClientBlindSession::blind(&mut rng, epoch_id, &issuer.public_key_bytes(), &r_unb).unwrap();
    let s_unb = issuer.sign_blinded(n_unb, c_unb).unwrap();
    let unbound_tok = bs_unb.unblind_and_verify(&s_unb).unwrap();

    let unbound_attempt = MorphClientSession::connect(&ClientConfig {
        server_udp: server.udp_addr,
        server_tcp: None,
        server_wss: None,
        server_bundle: bundle.clone(),
        obfs_key: None,
        auth: ClientAuth::BlindToken {
            epoch_id,
            token: unbound_tok,
        },
        shell: ClientShellSelection::Shell1QuicV1,
        profile: PaddingProfile::Balanced,
        timeout: Duration::from_millis(300),
        sni_host: "edge.morphpq.example".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await;
    assert!(
        unbound_attempt.is_err(),
        "require_node_bound=true MUST reject unbound 0x02 BlindToken"
    );

    // 2. Node-Bound 0x04 BoundBlindToken MUST succeed and update aggregate zero-IP stats.json!
    let (n_bnd, r_bnd) = issuer.start_signing(&mut rng).unwrap();
    let (bs_bnd, c_bnd) = ClientBlindSession::blind_for_server(
        &mut rng,
        epoch_id,
        &issuer.public_key_bytes(),
        &r_bnd,
        &digest,
    )
    .unwrap();
    let s_bnd = issuer.sign_blinded(n_bnd, c_bnd).unwrap();
    let bound_tok = bs_bnd.unblind_and_verify(&s_bnd).unwrap();

    let mut client = MorphClientSession::connect(&ClientConfig {
        server_udp: server.udp_addr,
        server_tcp: None,
        server_wss: None,
        server_bundle: bundle,
        obfs_key: None,
        auth: ClientAuth::BoundBlindToken {
            epoch_id,
            token: bound_tok,
        },
        shell: ClientShellSelection::Shell1QuicV1,
        profile: PaddingProfile::Balanced,
        timeout: Duration::from_secs(2),
        sni_host: "edge.morphpq.example".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .expect("0x04 BoundBlindToken connect");

    client.roam_udp().await.unwrap();
    let (echoed, _, _) = client.echo(b"asama2-stats-check").await.unwrap();
    assert_eq!(echoed, b"asama2-stats-check");
    assert_eq!(server.active_session_count(), 1);

    tokio::time::sleep(Duration::from_millis(120)).await;
    let raw_stats = std::fs::read_to_string(&stats_path).expect("read stats.json");
    assert!(raw_stats.contains("\"active_sessions\":1"), "stats={raw_stats}");
    assert!(raw_stats.contains("\"handshakes_completed\":1"), "stats={raw_stats}");
    assert!(raw_stats.contains("\"roaming_events\":1"), "stats={raw_stats}");
    assert!(raw_stats.contains("\"aqm_head_drops\":0"), "stats={raw_stats}");
    assert!(raw_stats.contains("\"tcp_mss_clamped\":0"), "stats={raw_stats}");
    assert!(
        !raw_stats.contains("127.0.0.1"),
        "stats.json MUST NOT contain any IP addresses: {raw_stats}"
    );

    drop(client);
    server.stop().await;
    assert!(
        !stats_path.exists(),
        "stats.json must be scrubbed and removed on server.stop()"
    );
}

#[tokio::test]
async fn e2e_faz_b_daita_bidirectional_chaff_shield_udp_tcp_and_quarantine_safety() {
    use morphpq_core::ShaperMode;
    use morphpq_wire::ObfsKey;

    let mut rng = OsRng;
    let psk = PskSecret::generate(&mut rng);
    let obfs = ObfsKey::from_bytes([0xB2u8; 32]);
    let server_kp = Arc::new(StaticServerKeypair::generate(&mut rng).unwrap());
    let bundle = server_kp.public_bundle();
    let verifier = Arc::new(Mutex::new(EpochVerifier::psk_only()));
    let (tun_dev, mut tun_peer) = InMemoryTun::pair("morphpq-fazb-0", DEFAULT_TUN_MTU);
    let decoy = DecoyServerHandle::spawn("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();

    let mut srv_cfg = ServerConfig::new(server_kp, verifier);
    srv_cfg.mode = ServerMode::Tun;
    srv_cfg.tun_device = Some(tun_dev);
    srv_cfg.udp_shell = UdpShellMode::QuicV1Mask;
    srv_cfg.tcp_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.decoy_addr = Some(decoy.addr);
    srv_cfg.obfs_key = Some(obfs.clone());
    srv_cfg.psk = Some(psk.clone());
    srv_cfg.daita_mode = ShaperMode::AdaptiveDaita;
    let server = MorphServerHandle::spawn(srv_cfg).await.unwrap();

    let mut udp_client = MorphClientSession::connect(&ClientConfig {
        server_udp: server.udp_addr,
        server_tcp: None,
        server_wss: None,
        server_bundle: bundle.clone(),
        obfs_key: Some(obfs.clone()),
        auth: ClientAuth::DirectPsk(psk.clone()),
        shell: ClientShellSelection::Shell1QuicV1,
        profile: PaddingProfile::MaxPrivacy,
        timeout: Duration::from_secs(2),
        sni_host: "edge.morphpq.example".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .unwrap();
    udp_client.set_shaper_mode(ShaperMode::Paranoid);

    let ext_v4 = Ipv4Addr::new(1, 1, 1, 1);
    let client_v4 = Ipv4Addr::from(udp_client.server_meta().assigned_tun_v4);

    // 1. Send 6 small 48-byte interactive L3 packets + explicit variable-length chaff on UDP Shell 1:
    udp_client.send_chaff(777).await.unwrap();
    for idx in 0..6u8 {
        let up = build_ipv4_packet(client_v4, ext_v4, 17, &[0xDA, idx, 1, 2, 3, 4]);
        udp_client.send_packet(&up).await.unwrap();
        let tun_rx = tokio::time::timeout(Duration::from_secs(2), tun_peer.recv_from_tun())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(tun_rx, up);

        let down = build_ipv4_packet(ext_v4, client_v4, 17, &[0xDB, idx, 9, 8]);
        tun_peer.send_to_tun(down.clone()).await.unwrap();
        let client_rx = tokio::time::timeout(Duration::from_secs(2), udp_client.recv_packet())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(client_rx, down);
    }
    // Drain any trailing server->client chaff via one extra real downlink packet:
    let tail_down = build_ipv4_packet(ext_v4, client_v4, 17, b"daita-tail-verify");
    tun_peer.send_to_tun(tail_down.clone()).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), udp_client.recv_packet())
            .await
            .unwrap()
            .unwrap(),
        tail_down
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(60), tun_peer.recv_from_tun())
            .await
            .is_err(),
        "FRAME_FLAG_CHAFF cover frames MUST NEVER leak into L3 TUN"
    );
    assert!(udp_client.chaff_tx_count() >= 4);
    assert!(server.stats.chaff_frames_absorbed.load(Ordering::Relaxed) >= 4);
    assert!(server.stats.chaff_frames_sent.load(Ordering::Relaxed) >= 2);
    assert!(udp_client.chaff_rx_count() >= 1);
    assert_eq!(server.stats.spoof_drops.load(Ordering::Relaxed), 0);

    // 2. TCP Shell 2 chaff-only client (`[DISC-12]`): chaff absorbed cleanly, 0 IPAM quarantine!
    let mut tcp_client = MorphClientSession::connect(&ClientConfig {
        server_udp: None,
        server_tcp: server.tcp_addr,
        server_wss: None,
        server_bundle: bundle,
        obfs_key: Some(obfs),
        auth: ClientAuth::DirectPsk(psk),
        shell: ClientShellSelection::Shell2Tls13Decoy,
        profile: PaddingProfile::Balanced,
        timeout: Duration::from_secs(2),
        sni_host: "edge.morphpq.example".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .unwrap();
    let before_abs = server.stats.chaff_frames_absorbed.load(Ordering::Relaxed);
    for len in [141usize, 519, 987, 1179] {
        tcp_client.send_chaff(len).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(
        server.stats.chaff_frames_absorbed.load(Ordering::Relaxed),
        before_abs + 4
    );
    assert_eq!(server.stats.spoof_drops.load(Ordering::Relaxed), 0);
    drop(tcp_client);
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(
        server.ipam.lock().unwrap().quarantined_count(),
        0,
        "chaff-only session MUST NOT pollute IPAM quarantine (`[DISC-09]` / `[DISC-12]`)"
    );

    drop(udp_client);
    server.stop().await;
    decoy.stop().await;
}

#[tokio::test]
async fn e2e_faz_c1_in_band_pq_rekey_heals_live_udp_and_tcp_tunnels() {
    use morphpq_wire::ObfsKey;

    let mut rng = OsRng;
    let psk = PskSecret::generate(&mut rng);
    let obfs = ObfsKey::from_bytes([0xC1u8; 32]);
    let server_kp = Arc::new(StaticServerKeypair::generate(&mut rng).unwrap());
    let bundle = server_kp.public_bundle();
    let verifier = Arc::new(Mutex::new(EpochVerifier::psk_only()));
    let (tun_dev, mut tun_peer) = InMemoryTun::pair("morphpq-fazc1-0", DEFAULT_TUN_MTU);
    let decoy = DecoyServerHandle::spawn("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();

    let mut srv_cfg = ServerConfig::new(server_kp, verifier);
    srv_cfg.mode = ServerMode::Tun;
    srv_cfg.tun_device = Some(tun_dev);
    srv_cfg.udp_shell = UdpShellMode::QuicV1Mask;
    srv_cfg.tcp_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.decoy_addr = Some(decoy.addr);
    srv_cfg.obfs_key = Some(obfs.clone());
    srv_cfg.psk = Some(psk.clone());
    let server = MorphServerHandle::spawn(srv_cfg).await.unwrap();

    let mut udp_client = MorphClientSession::connect(&ClientConfig {
        server_udp: server.udp_addr,
        server_tcp: None,
        server_wss: None,
        server_bundle: bundle.clone(),
        obfs_key: Some(obfs.clone()),
        auth: ClientAuth::DirectPsk(psk.clone()),
        shell: ClientShellSelection::Shell1QuicV1,
        profile: PaddingProfile::Balanced,
        timeout: Duration::from_secs(2),
        sni_host: "edge.morphpq.example".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .unwrap();
    let mut tcp_client = MorphClientSession::connect(&ClientConfig {
        server_udp: None,
        server_tcp: server.tcp_addr,
        server_wss: None,
        server_bundle: bundle,
        obfs_key: Some(obfs),
        auth: ClientAuth::DirectPsk(psk),
        shell: ClientShellSelection::Shell2Tls13Decoy,
        profile: PaddingProfile::Balanced,
        timeout: Duration::from_secs(2),
        sni_host: "edge.morphpq.example".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .unwrap();

    let ext_v4 = Ipv4Addr::new(1, 1, 1, 1);
    let udp_v4 = Ipv4Addr::from(udp_client.server_meta().assigned_tun_v4);
    let tcp_v4 = Ipv4Addr::from(tcp_client.server_meta().assigned_tun_v4);

    // Queue an in-flight downlink packet BEFORE rekey_pq (`[DISC-20]` zero-loss check):
    let pre_down = build_ipv4_packet(ext_v4, udp_v4, 17, b"inflight-before-pq-rekey");
    tun_peer.send_to_tun(pre_down.clone()).await.unwrap();

    assert_eq!(udp_client.ratchet_epoch(), 0);
    assert_eq!(udp_client.rekey_pq().await.unwrap(), 1);
    assert_eq!(udp_client.rekey_pq().await.unwrap(), 2);
    assert_eq!(Ipv4Addr::from(udp_client.server_meta().assigned_tun_v4), udp_v4);

    // In-flight packet queued before rekey_pq MUST be preserved in FIFO order!
    assert_eq!(udp_client.recv_packet().await.unwrap(), pre_down);

    // Post-rekey bidirectional traffic over post-quantum healed epoch-2 keys + new rotating_sid:
    let post_up_udp = build_ipv4_packet(udp_v4, ext_v4, 17, b"post-pq-rekey-udp-e2");
    udp_client.send_packet(&post_up_udp).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), tun_peer.recv_from_tun())
            .await
            .unwrap()
            .unwrap(),
        post_up_udp
    );
    let post_down_udp = build_ipv4_packet(ext_v4, udp_v4, 17, b"post-pq-rekey-down-e2");
    tun_peer.send_to_tun(post_down_udp.clone()).await.unwrap();
    assert_eq!(udp_client.recv_packet().await.unwrap(), post_down_udp);

    // TCP Shell 2 full-duplex TUN session (`[DISC-19]` mpsc FIFO channel) live PQ-PCS healing:
    assert_eq!(tcp_client.rekey_pq().await.unwrap(), 1);
    let post_up_tcp = build_ipv4_packet(tcp_v4, ext_v4, 6, b"post-pq-rekey-tcp-e1");
    tcp_client.send_packet(&post_up_tcp).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), tun_peer.recv_from_tun())
            .await
            .unwrap()
            .unwrap(),
        post_up_tcp
    );
    let post_down_tcp = build_ipv4_packet(ext_v4, tcp_v4, 6, b"post-pq-rekey-tcp-down-e1");
    tun_peer.send_to_tun(post_down_tcp.clone()).await.unwrap();
    assert_eq!(tcp_client.recv_packet().await.unwrap(), post_down_tcp);

    assert_eq!(server.stats.pq_rekeys_completed.load(Ordering::Relaxed), 3);
    assert_eq!(server.stats.spoof_drops.load(Ordering::Relaxed), 0);

    drop(udp_client);
    drop(tcp_client);
    server.stop().await;
    decoy.stop().await;
}

#[tokio::test]
async fn e2e_faz_c2_zero_trust_multihop_relay_dual_node_bound_tokens_cross_transport_and_open_relay_block() {
    use morphpq_cli::relay::encode_relay_capsule;
    use morphpq_wire::{ObfsKey, ShellId};

    let mut rng = OsRng;
    let epoch_id = 77_200u32;
    let issuer = IssuerKeypair::generate(&mut rng, epoch_id);
    let mint_bound = |iss: &IssuerKeypair, digest: &[u8; 32]| {
        let mut r = OsRng;
        let (nonce_id, r_pub) = iss.start_signing(&mut r).unwrap();
        let (bs, c) = ClientBlindSession::blind_for_server(
            &mut r,
            epoch_id,
            &iss.public_key_bytes(),
            &r_pub,
            digest,
        )
        .unwrap();
        let s = iss.sign_blinded(nonce_id, c).unwrap();
        bs.unblind_and_verify(&s).unwrap()
    };

    // 1. Spawn Exit node (`ServerMode::Tun` + `require_node_bound(true)`):
    let exit_kp = Arc::new(StaticServerKeypair::generate(&mut rng).unwrap());
    let exit_bundle = exit_kp.public_bundle();
    let exit_digest = exit_bundle.blake3_digest();
    let exit_obfs = ObfsKey::from_bytes([0xE2u8; 32]);
    let exit_verifier = Arc::new(Mutex::new(
        EpochVerifier::new(epoch_id, issuer.public_key_bytes(), DEFAULT_MAX_SPENT)
            .unwrap()
            .with_require_node_bound(true),
    ));
    let (tun_dev, mut tun_peer) = InMemoryTun::pair("morphpq-fazc2-0", DEFAULT_TUN_MTU);
    let mut exit_srv_cfg = ServerConfig::new(exit_kp, exit_verifier);
    exit_srv_cfg.mode = ServerMode::Tun;
    exit_srv_cfg.tun_device = Some(tun_dev);
    exit_srv_cfg.udp_shell = UdpShellMode::QuicV1Mask;
    exit_srv_cfg.obfs_key = Some(exit_obfs.clone());
    let exit_srv = MorphServerHandle::spawn(exit_srv_cfg).await.unwrap();
    let exit_udp = exit_srv.udp_addr.unwrap();

    // 2. Spawn zero-TUN userspace Entry relay (`ServerMode::RelayEntry`, UDP Shell 1 + TCP Shell 2):
    let decoy = DecoyServerHandle::spawn("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let entry_kp = Arc::new(StaticServerKeypair::generate(&mut rng).unwrap());
    let entry_bundle = entry_kp.public_bundle();
    let entry_digest = entry_bundle.blake3_digest();
    let entry_obfs = ObfsKey::from_bytes([0xE1u8; 32]);
    let entry_verifier = Arc::new(Mutex::new(
        EpochVerifier::new(epoch_id, issuer.public_key_bytes(), DEFAULT_MAX_SPENT)
            .unwrap()
            .with_require_node_bound(true),
    ));
    let mut entry_srv_cfg = ServerConfig::new(entry_kp, entry_verifier);
    entry_srv_cfg.mode = ServerMode::RelayEntry;
    entry_srv_cfg.allowed_relay_exits = vec![exit_udp];
    entry_srv_cfg.udp_shell = UdpShellMode::QuicV1Mask;
    entry_srv_cfg.tcp_listen = Some("127.0.0.1:0".parse().unwrap());
    entry_srv_cfg.decoy_addr = Some(decoy.addr);
    entry_srv_cfg.obfs_key = Some(entry_obfs.clone());
    let entry_srv = MorphServerHandle::spawn(entry_srv_cfg).await.unwrap();

    // 3. Security Gate A (`[DISC-21]`): Unlisted Exit endpoint MUST be blocked (zero open-relay SSRF):
    let rogue_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let rogue_addr = rogue_sock.local_addr().unwrap();
    let mut probe_outer = MorphClientSession::connect(&ClientConfig {
        server_udp: entry_srv.udp_addr,
        server_tcp: None,
        server_wss: None,
        server_bundle: entry_bundle.clone(),
        obfs_key: Some(entry_obfs.clone()),
        auth: ClientAuth::BoundBlindToken {
            epoch_id,
            token: mint_bound(&issuer, &entry_digest),
        },
        shell: ClientShellSelection::Shell1QuicV1,
        profile: PaddingProfile::Balanced,
        timeout: Duration::from_millis(600),
        sni_host: "entry.morphpq.example".to_string(),
        wss_path: "/ws".to_string(),
    })
    .await
    .unwrap();
    let bad_cap = encode_relay_capsule(rogue_addr, b"open-relay-ssrf-probe").unwrap();
    probe_outer.send_packet(&bad_cap).await.unwrap();
    let mut rbuf = [0u8; 64];
    assert!(
        tokio::time::timeout(Duration::from_millis(150), rogue_sock.recv_from(&mut rbuf))
            .await
            .is_err()
    );
    assert!(entry_srv.stats.relay_capsules_rejected.load(Ordering::Relaxed) >= 1);
    drop(probe_outer);

    // 4. Security Gate B: Entry-bound token substituted on Exit leg MUST be rejected:
    assert!(
        MorphClientSession::connect_multihop(
            &ClientConfig {
                server_udp: entry_srv.udp_addr,
                server_tcp: None,
                server_wss: None,
                server_bundle: entry_bundle.clone(),
                obfs_key: Some(entry_obfs.clone()),
                auth: ClientAuth::BoundBlindToken {
                    epoch_id,
                    token: mint_bound(&issuer, &entry_digest),
                },
                shell: ClientShellSelection::Shell1QuicV1,
                profile: PaddingProfile::Balanced,
                timeout: Duration::from_millis(450),
                sni_host: "entry.morphpq.example".to_string(),
                wss_path: "/ws".to_string(),
            },
            &ClientConfig {
                server_udp: Some(exit_udp),
                server_tcp: None,
                server_wss: None,
                server_bundle: exit_bundle.clone(),
                obfs_key: Some(exit_obfs.clone()),
                auth: ClientAuth::BoundBlindToken {
                    epoch_id,
                    token: mint_bound(&issuer, &entry_digest),
                },
                shell: ClientShellSelection::Shell1QuicV1,
                profile: PaddingProfile::Balanced,
                timeout: Duration::from_millis(450),
                sni_host: "exit.morphpq.example".to_string(),
                wss_path: "/ws".to_string(),
            },
        )
        .await
        .is_err()
    );

    // 5. Full UDP Multi-Hop (`Shell 1 -> Entry -> Shell 1 -> Exit`) + Roam Privacy (`[DISC-28]`) + PQ-PCS:
    let mut mh_udp = MorphClientSession::connect_multihop(
        &ClientConfig {
            server_udp: entry_srv.udp_addr,
            server_tcp: None,
            server_wss: None,
            server_bundle: entry_bundle.clone(),
            obfs_key: Some(entry_obfs.clone()),
            auth: ClientAuth::BoundBlindToken {
                epoch_id,
                token: mint_bound(&issuer, &entry_digest),
            },
            shell: ClientShellSelection::Shell1QuicV1,
            profile: PaddingProfile::Balanced,
            timeout: Duration::from_secs(2),
            sni_host: "entry.morphpq.example".to_string(),
            wss_path: "/ws".to_string(),
        },
        &ClientConfig {
            server_udp: Some(exit_udp),
            server_tcp: None,
            server_wss: None,
            server_bundle: exit_bundle.clone(),
            obfs_key: Some(exit_obfs.clone()),
            auth: ClientAuth::BoundBlindToken {
                epoch_id,
                token: mint_bound(&issuer, &exit_digest),
            },
            shell: ClientShellSelection::Shell1QuicV1,
            profile: PaddingProfile::Balanced,
            timeout: Duration::from_secs(2),
            sni_host: "exit.morphpq.example".to_string(),
            wss_path: "/ws".to_string(),
        },
    )
    .await
    .unwrap();
    assert!(mh_udp.is_multihop());
    assert_eq!(mh_udp.outer_active_shell(), Some(ShellId::QuicV1Mask));
    assert_eq!(mh_udp.active_shell(), ShellId::QuicV1Mask);

    let ext_v4 = Ipv4Addr::new(1, 1, 1, 1);
    let mh_udp_v4 = Ipv4Addr::from(mh_udp.server_meta().assigned_tun_v4);
    let (old_local, new_local) = mh_udp.roam_udp().await.unwrap();
    assert_ne!(old_local, new_local);

    let up1 = build_ipv4_packet(mh_udp_v4, ext_v4, 17, b"multihop-udp-roamed-uplink");
    mh_udp.send_packet(&up1).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), tun_peer.recv_from_tun())
            .await
            .unwrap()
            .unwrap(),
        up1
    );
    // Entry saw the client roam, while Exit saw ZERO roaming events (`[DISC-28]` IP & timing isolation):
    assert!(entry_srv.stats.roaming_events.load(Ordering::Relaxed) >= 1);
    assert_eq!(exit_srv.stats.roaming_events.load(Ordering::Relaxed), 0);

    // Live in-band PQ-PCS heals inner Client <-> Exit tunnel while Entry remains 100% blind:
    assert_eq!(mh_udp.rekey_pq().await.unwrap(), 1);
    assert_eq!(exit_srv.stats.pq_rekeys_completed.load(Ordering::Relaxed), 1);
    assert_eq!(entry_srv.stats.pq_rekeys_completed.load(Ordering::Relaxed), 0);

    let down1 = build_ipv4_packet(ext_v4, mh_udp_v4, 17, b"multihop-udp-post-pq-downlink");
    tun_peer.send_to_tun(down1.clone()).await.unwrap();
    assert_eq!(mh_udp.recv_packet().await.unwrap(), down1);

    // 6. Cross-Transport De-TCP-ification (`[DISC-25]`: `TCP Shell 2 TLS 1.3 -> Entry -> UDP Shell 1 -> Exit`):
    let mut mh_tcp = MorphClientSession::connect_multihop(
        &ClientConfig {
            server_udp: None,
            server_tcp: entry_srv.tcp_addr,
            server_wss: None,
            server_bundle: entry_bundle,
            obfs_key: Some(entry_obfs),
            auth: ClientAuth::BoundBlindToken {
                epoch_id,
                token: mint_bound(&issuer, &entry_digest),
            },
            shell: ClientShellSelection::Shell2Tls13Decoy,
            profile: PaddingProfile::Balanced,
            timeout: Duration::from_secs(2),
            sni_host: "entry.morphpq.example".to_string(),
            wss_path: "/ws".to_string(),
        },
        &ClientConfig {
            server_udp: Some(exit_udp),
            server_tcp: None,
            server_wss: None,
            server_bundle: exit_bundle,
            obfs_key: Some(exit_obfs),
            auth: ClientAuth::BoundBlindToken {
                epoch_id,
                token: mint_bound(&issuer, &exit_digest),
            },
            shell: ClientShellSelection::Shell1QuicV1,
            profile: PaddingProfile::Balanced,
            timeout: Duration::from_secs(2),
            sni_host: "exit.morphpq.example".to_string(),
            wss_path: "/ws".to_string(),
        },
    )
    .await
    .unwrap();
    assert_eq!(mh_tcp.outer_active_shell(), Some(ShellId::Tls13Decoy));
    assert_eq!(mh_tcp.active_shell(), ShellId::QuicV1Mask);

    let mh_tcp_v4 = Ipv4Addr::from(mh_tcp.server_meta().assigned_tun_v4);
    let up2 = build_ipv4_packet(mh_tcp_v4, ext_v4, 6, b"multihop-tcp-shell2-to-udp-exit");
    mh_tcp.send_packet(&up2).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), tun_peer.recv_from_tun())
            .await
            .unwrap()
            .unwrap(),
        up2
    );
    let down2 = build_ipv4_packet(ext_v4, mh_tcp_v4, 6, b"multihop-udp-exit-to-tcp-shell2");
    tun_peer.send_to_tun(down2.clone()).await.unwrap();
    assert_eq!(mh_tcp.recv_packet().await.unwrap(), down2);

    assert!(entry_srv.stats.relay_capsules_forwarded.load(Ordering::Relaxed) >= 8);
    assert!(entry_srv.stats.relay_capsules_returned.load(Ordering::Relaxed) >= 6);
    assert_eq!(entry_srv.stats.packets_forwarded_to_tun.load(Ordering::Relaxed), 0);

    drop(mh_udp);
    drop(mh_tcp);
    entry_srv.stop().await;
    exit_srv.stop().await;
    decoy.stop().await;
}

#[tokio::test]
async fn e2e_faz_a_multi_worker_concurrent_tun_burst_roaming_and_out_of_order_handshake() {
    use morphpq_wire::ObfsKey;

    let mut rng = OsRng;
    let epoch_id = 64_100u32;
    let issuer = IssuerKeypair::generate(&mut rng, epoch_id);
    let server_kp = Arc::new(StaticServerKeypair::generate(&mut rng).unwrap());
    let bundle = server_kp.public_bundle();
    let digest = bundle.blake3_digest();
    let obfs = ObfsKey::from_bytes([0xA4u8; 32]);

    let verifier = Arc::new(Mutex::new(
        EpochVerifier::new(epoch_id, issuer.public_key_bytes(), DEFAULT_MAX_SPENT)
            .unwrap()
            .with_require_node_bound(true),
    ));
    let (tun_dev, mut tun_peer) = InMemoryTun::pair("morphpq-faza-0", DEFAULT_TUN_MTU);

    let mut srv_cfg = ServerConfig::new(server_kp, verifier);
    srv_cfg.mode = ServerMode::Tun;
    srv_cfg.tun_device = Some(tun_dev);
    srv_cfg.udp_shell = UdpShellMode::QuicV1Mask;
    srv_cfg.obfs_key = Some(obfs.clone());
    srv_cfg.data_plane_workers = 4;
    let server = MorphServerHandle::spawn(srv_cfg).await.unwrap();
    let real_udp = server.udp_addr.unwrap();

    // 1. Out-of-order `[2, 0, 1]` ClientHello proxy in front of 4-worker server (`[DISC-04]`):
    let proxy_addr = {
        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let p_addr = front.local_addr().unwrap();
        let client_slot: Arc<Mutex<Option<std::net::SocketAddr>>> = Arc::new(Mutex::new(None));

        let front_rx = Arc::clone(&front);
        let back_tx = Arc::clone(&back);
        let slot_w = Arc::clone(&client_slot);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let mut hs_hold = Vec::new();
            while let Ok((n, src)) = front_rx.recv_from(&mut buf).await {
                *slot_w.lock().unwrap() = Some(src);
                let pkt = buf[..n].to_vec();
                if (pkt[0] & 0xF0) == 0xC0 && hs_hold.len() < 3 {
                    hs_hold.push(pkt);
                    if hs_hold.len() == 3 {
                        for idx in [2usize, 0, 1] {
                            let _ = back_tx.send_to(&hs_hold[idx], real_udp).await;
                        }
                    }
                    continue;
                }
                let _ = back_tx.send_to(&pkt, real_udp).await;
            }
        });
        let back_rx = Arc::clone(&back);
        let front_tx = Arc::clone(&front);
        let slot_r = Arc::clone(&client_slot);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok((n, _)) = back_rx.recv_from(&mut buf).await {
                let dst = *slot_r.lock().unwrap();
                if let Some(c_addr) = dst {
                    let _ = front_tx.send_to(&buf[..n], c_addr).await;
                }
            }
        });
        p_addr
    };

    let issue_bound = || {
        let mut r = OsRng;
        let (n_id, r_pt) = issuer.start_signing(&mut r).unwrap();
        let (bs, c) = ClientBlindSession::blind_for_server(
            &mut r,
            epoch_id,
            &issuer.public_key_bytes(),
            &r_pt,
            &digest,
        )
        .unwrap();
        let s = issuer.sign_blinded(n_id, c).unwrap();
        bs.unblind_and_verify(&s).unwrap()
    };

    let mut clients = Vec::new();
    for idx in 0..6usize {
        let target = if idx == 0 { proxy_addr } else { real_udp };
        let c = MorphClientSession::connect(&ClientConfig {
            server_udp: Some(target),
            server_tcp: None,
            server_wss: None,
            server_bundle: bundle.clone(),
            obfs_key: Some(obfs.clone()),
            auth: ClientAuth::BoundBlindToken {
                epoch_id,
                token: issue_bound(),
            },
            shell: ClientShellSelection::Shell1QuicV1,
            profile: PaddingProfile::Balanced,
            timeout: Duration::from_secs(3),
            sni_host: "edge.morphpq.example".to_string(),
            wss_path: "/ws".to_string(),
        })
        .await
        .expect("connect multi-worker client");
        clients.push(c);
    }
    assert_eq!(server.active_session_count(), 6);

    let ext_v4 = Ipv4Addr::new(1, 1, 1, 1);
    let ext_v6 = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);

    // 2. Burst 24 uplink + 24 batched downlink L3 packets across all 6 sharded sessions:
    for round in 0..4u8 {
        for (i, c) in clients.iter_mut().enumerate() {
            let v4 = Ipv4Addr::from(c.server_meta().assigned_tun_v4);
            let up = build_ipv4_packet(v4, ext_v4, 17, &[0xFA, i as u8, round]);
            c.send_packet(&up).await.unwrap();
        }
    }
    for _ in 0..24 {
        let rx = tokio::time::timeout(Duration::from_secs(2), tun_peer.recv_from_tun())
            .await
            .unwrap()
            .unwrap();
        assert!(!rx.is_empty());
    }

    // Queue 12 return IPv4 + IPv6 packets into TUN simultaneously to exercise `recv_batch` + `ShardedDownlinkDirectory`:
    for (i, c) in clients.iter().enumerate() {
        let v4 = Ipv4Addr::from(c.server_meta().assigned_tun_v4);
        let v6 = Ipv6Addr::from(c.server_meta().assigned_tun_v6);
        tun_peer
            .send_to_tun(build_ipv4_packet(ext_v4, v4, 17, &[0xD4, i as u8]))
            .await
            .unwrap();
        tun_peer
            .send_to_tun(build_ipv6_packet(ext_v6, v6, 17, &[0xD6, i as u8]))
            .await
            .unwrap();
    }
    for c in &mut clients {
        let p1 = tokio::time::timeout(Duration::from_secs(2), c.recv_packet())
            .await
            .unwrap()
            .unwrap();
        let p2 = tokio::time::timeout(Duration::from_secs(2), c.recv_packet())
            .await
            .unwrap()
            .unwrap();
        assert!(!p1.is_empty() && !p2.is_empty());
    }

    // 3. Live roaming on direct client 1 across 4-worker UDP pool:
    clients[1].roam_udp().await.unwrap();
    let v4_1 = Ipv4Addr::from(clients[1].server_meta().assigned_tun_v4);
    let roamed_up = build_ipv4_packet(v4_1, ext_v4, 17, b"post-roam-4worker");
    clients[1].send_packet(&roamed_up).await.unwrap();
    let tun_rx = tokio::time::timeout(Duration::from_secs(2), tun_peer.recv_from_tun())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(tun_rx, roamed_up);
    assert!(server.stats.roaming_events.load(Ordering::Relaxed) >= 1);

    drop(clients);
    server.stop().await;
}
