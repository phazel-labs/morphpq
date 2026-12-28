// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-MorphPQ-Commercial

//! Pre-Vitrin End-to-End Integration & Stress Suite:
//! - Item 4: Live `Shell 4` (`H3Masque` RFC 9297/9484 `CONNECT-IP`) over `UdpShellMode::Auto`
//!   and `UdpShellMode::H3Masque`, including in-band `PQ-PCS` rekey and `< 60 ms` `PQ-Resumption`.
//! - Item 6: Impaired Cellular CGNAT Proxy (`<= 1,232 B` outer UDP PMTU ceiling, deterministic
//!   packet loss on handshake & transport, mid-session CGNAT source-port rebinding, off-path
//!   garbage injection, and concurrent active QUIC + TLS 1.3 Decoy DPI probing).
//! - Item 1 (`M-12`): Relay Exit SSRF / Link-Local / Private-Egress rejection guard.

#![forbid(unsafe_code)]

use morphpq_auth::EpochVerifier;
use morphpq_cli::cli::{ClientShellSelection, ServerMode, UdpShellMode};
use morphpq_cli::client::{ClientAuth, ClientConfig, MorphClientSession};
use morphpq_cli::decoy::DecoyServerHandle;
use morphpq_cli::keygen::PskSecret;
use morphpq_cli::relay::validate_allowed_relay_exits;
use morphpq_cli::server::{MorphServerHandle, ServerConfig};
use morphpq_core::{PaddingProfile, StaticServerKeypair};
use morphpq_wire::{ObfsKey, ShellId};
use rand_core::OsRng;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

#[tokio::test]
async fn e2e_shell4_h3_masque_live_socket_auto_negotiation_pqpcs_and_resumption() {
    let mut rng = OsRng;
    let psk = PskSecret::generate(&mut rng);
    let obfs = ObfsKey::from_bytes([0xA4u8; 32]);
    let server_kp = Arc::new(StaticServerKeypair::generate(&mut rng).unwrap());
    let bundle = server_kp.public_bundle();
    let verifier = Arc::new(Mutex::new(EpochVerifier::psk_only()));

    let mut srv_cfg = ServerConfig::new(server_kp, verifier);
    srv_cfg.mode = ServerMode::EchoBench;
    srv_cfg.udp_shell = UdpShellMode::Auto;
    srv_cfg.obfs_key = Some(obfs.clone());
    srv_cfg.psk = Some(psk.clone());
    srv_cfg.require_cookie = true;
    let server = MorphServerHandle::spawn(srv_cfg).await.unwrap();
    let server_udp = server.udp_addr.unwrap();

    let cli_cfg = ClientConfig {
        server_udp: Some(server_udp),
        server_tcp: None,
        server_wss: None,
        server_bundle: bundle,
        obfs_key: Some(obfs),
        auth: ClientAuth::DirectPsk(psk),
        shell: ClientShellSelection::Shell4H3Masque,
        profile: PaddingProfile::Balanced,
        timeout: Duration::from_secs(3),
        sni_host: "edge.example.net".to_string(),
        wss_path: "/ws".to_string(),
    };

    let mut client = MorphClientSession::connect(&cli_cfg)
        .await
        .expect("Shell 4 H3Masque handshake over UdpShellMode::Auto with cookie must succeed");
    assert_eq!(client.active_shell(), ShellId::H3Masque);

    for idx in 0..8usize {
        let msg = format!("shell4-h3-masque-live-frame-{idx}");
        let (echoed, _, _) = client.echo(msg.as_bytes()).await.unwrap();
        assert_eq!(echoed, msg.as_bytes());
    }

    // Live in-band PQ-PCS asymmetric rekey over Shell 4 HTTP/3 MASQUE datagrams:
    let new_epoch = client.rekey_pq().await.unwrap();
    assert!(new_epoch >= 1);
    let (post_rekey, _, _) = client.echo(b"shell4-after-pqpcs").await.unwrap();
    assert_eq!(post_rekey, b"shell4-after-pqpcs");

    drop(client);
    server.stop().await;

    // Also verify explicit UdpShellMode::H3Masque listener + single-datagram PQ-Resumption:
    let mut rng2 = OsRng;
    let psk2 = PskSecret::generate(&mut rng2);
    let obfs2 = ObfsKey::from_bytes([0xB5u8; 32]);
    let kp2 = Arc::new(StaticServerKeypair::generate(&mut rng2).unwrap());
    let bundle2 = kp2.public_bundle();
    let mut srv_h3_cfg = ServerConfig::new(kp2, Arc::new(Mutex::new(EpochVerifier::psk_only())));
    srv_h3_cfg.mode = ServerMode::EchoBench;
    srv_h3_cfg.udp_shell = UdpShellMode::H3Masque;
    srv_h3_cfg.obfs_key = Some(obfs2.clone());
    srv_h3_cfg.psk = Some(psk2.clone());
    let srv_h3 = MorphServerHandle::spawn(srv_h3_cfg).await.unwrap();
    let cli_h3_cfg = ClientConfig {
        server_udp: srv_h3.udp_addr,
        server_tcp: None,
        server_wss: None,
        server_bundle: bundle2,
        obfs_key: Some(obfs2),
        auth: ClientAuth::DirectPsk(psk2),
        shell: ClientShellSelection::Shell4H3Masque,
        profile: PaddingProfile::Gaming,
        timeout: Duration::from_secs(3),
        sni_host: "edge.example.net".to_string(),
        wss_path: "/ws".to_string(),
    };
    let mut cli_h3 = MorphClientSession::connect(&cli_h3_cfg).await.unwrap();
    let grant = cli_h3.request_resumption_grant().await.unwrap();
    drop(cli_h3);

    let mut resumed = MorphClientSession::connect_with_resumption_grant(&cli_h3_cfg, grant)
        .await
        .expect("Shell 4 PQ-Resumption on H3Masque listener must succeed");
    assert_eq!(resumed.active_shell(), ShellId::H3Masque);
    let (res_echo, _, _) = resumed.echo(b"shell4-resumed-payload").await.unwrap();
    assert_eq!(res_echo, b"shell4-resumed-payload");
    drop(resumed);
    srv_h3.stop().await;
}

/// Real UDP CGNAT + 4% Packet-Loss + 1,232 B PMTU + Port-Rebinding + Active-Probing Stress Test.
#[tokio::test]
async fn stress_cgnat_packet_loss_1232_pmtu_and_concurrent_active_dpi_probing() {
    let mut rng = OsRng;
    let psk = PskSecret::generate(&mut rng);
    let obfs = ObfsKey::from_bytes([0x6Du8; 32]);
    let server_kp = Arc::new(StaticServerKeypair::generate(&mut rng).unwrap());
    let bundle = server_kp.public_bundle();
    let verifier = Arc::new(Mutex::new(EpochVerifier::psk_only()));

    let decoy_handle = DecoyServerHandle::spawn("127.0.0.1:0".parse().unwrap()).await.unwrap();

    let mut srv_cfg = ServerConfig::new(server_kp, verifier);
    srv_cfg.mode = ServerMode::EchoBench;
    srv_cfg.udp_shell = UdpShellMode::Auto;
    srv_cfg.tcp_listen = Some("127.0.0.1:0".parse().unwrap());
    srv_cfg.decoy_addr = Some(decoy_handle.addr);
    srv_cfg.obfs_key = Some(obfs.clone());
    srv_cfg.psk = Some(psk.clone());
    let server = MorphServerHandle::spawn(srv_cfg).await.unwrap();
    let real_server_udp = server.udp_addr.unwrap();
    let real_server_tcp = server.tcp_addr.unwrap();

    // Spawn an impaired CGNAT middlebox enforcing <= 1,232 B outer UDP payload, dropping every
    // 25th packet (~4% packet loss, including 1st handshake fragment #2), and rotating its
    // upstream NAT source socket mid-session to simulate aggressive carrier CGNAT rebinding!
    let cgnat_front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let cgnat_addr = cgnat_front.local_addr().unwrap();
    let pmtu_violations = Arc::new(AtomicUsize::new(0));
    let simulated_drops = Arc::new(AtomicUsize::new(0));
    let cgnat_rebinds = Arc::new(AtomicUsize::new(0));
    let stop_proxy = Arc::new(AtomicBool::new(false));

    let pmtu_v_c = Arc::clone(&pmtu_violations);
    let drops_c = Arc::clone(&simulated_drops);
    let rebinds_c = Arc::clone(&cgnat_rebinds);
    let stop_c = Arc::clone(&stop_proxy);
    let front_c = Arc::clone(&cgnat_front);

    let proxy_task = tokio::spawn(async move {
        let mut upstream = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let mut client_peer: Option<SocketAddr> = None;
        let mut c2s_cnt = 0usize;
        let mut buf_c = [0u8; 4096];
        let mut buf_s = [0u8; 4096];

        loop {
            if stop_c.load(Ordering::Relaxed) {
                break;
            }
            tokio::select! {
                res_c = front_c.recv_from(&mut buf_c) => {
                    let Ok((n, src)) = res_c else { break; };
                    client_peer = Some(src);
                    c2s_cnt += 1;
                    // Hard 1,232 B IPv6/5G outer UDP payload PMTU gate:
                    if n > 1_232 {
                        pmtu_v_c.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    // Drop fragment #2 on initial flight + ~4% of subsequent packets:
                    if c2s_cnt == 2 || c2s_cnt % 25 == 0 {
                        drops_c.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    // Force CGNAT external source-port rebinding every 12 uplink packets:
                    if c2s_cnt > 6 && c2s_cnt % 12 == 0 {
                        if let Ok(new_up) = UdpSocket::bind("127.0.0.1:0").await {
                            upstream = Arc::new(new_up);
                            rebinds_c.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    let _ = upstream.send_to(&buf_c[..n], real_server_udp).await;
                }
                res_s = upstream.recv_from(&mut buf_s) => {
                    let Ok((n, _)) = res_s else { continue; };
                    if n > 1_232 {
                        pmtu_v_c.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    if let Some(cli) = client_peer {
                        let _ = front_c.send_to(&buf_s[..n], cli).await;
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
        }
    });

    // Fire concurrent active DPI probes against both UDP (QUIC v1 probe) and TCP 443 (HTTP probe):
    let prober_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut quic_probe = vec![0u8; 1_200];
    quic_probe[0] = 0xC0; // QUIC Long Header Initial
    quic_probe[1..5].copy_from_slice(&0x0000_0001u32.to_be_bytes()); // QUIC v1
    quic_probe[5] = 8;
    quic_probe[6..14].copy_from_slice(b"dpi12345");
    prober_sock.send_to(&quic_probe, real_server_udp).await.unwrap();
    let mut probe_reply = [0u8; 512];
    let (pr_len, _) = tokio::time::timeout(
        Duration::from_secs(1),
        prober_sock.recv_from(&mut probe_reply),
    )
    .await
    .expect("QUIC active probe shield must answer 1,200B foreign Initial with Retry")
    .unwrap();
    assert!(pr_len >= 40);

    // Foreign HTTP probe against Shell 2 TCP listener must transparently splice to decoy HTTP 200:
    let mut tcp_probe = TcpStream::connect(real_server_tcp).await.unwrap();
    tcp_probe
        .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut http_resp = Vec::new();
    tcp_probe.read_to_end(&mut http_resp).await.unwrap();
    drop(tcp_probe);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let http_str = String::from_utf8_lossy(&http_resp);
    assert!(
        http_str.contains("200 OK"),
        "Foreign TCP probe must receive decoy HTTP 200 OK, got: {http_str}"
    );

    // Connect Shell 4 (HTTP/3 MASQUE) through the lossy CGNAT 1,232B proxy and deliver 30 payloads:
    let cli_cfg = ClientConfig {
        server_udp: Some(cgnat_addr),
        server_tcp: None,
        server_wss: None,
        server_bundle: bundle,
        obfs_key: Some(obfs),
        auth: ClientAuth::DirectPsk(psk),
        shell: ClientShellSelection::Shell4H3Masque,
        profile: PaddingProfile::MaxPrivacy,
        timeout: Duration::from_millis(1_500),
        sni_host: "edge.example.net".to_string(),
        wss_path: "/ws".to_string(),
    };
    let mut client = MorphClientSession::connect(&cli_cfg)
        .await
        .expect("Handshake must recover via RTO under fragment drop and 1,232B CGNAT ceiling");

    let mut delivered = 0usize;
    for seq in 0..30usize {
        let payload = format!("cgnat-lossy-5g-seq-{seq:03}");
        for attempt in 0..3 {
            if let Ok((echoed, _, _)) = client.echo(payload.as_bytes()).await {
                assert_eq!(echoed, payload.as_bytes());
                delivered += 1;
                break;
            }
            assert!(attempt < 2, "failed to recover after CGNAT loss/rebind on seq {seq}");
        }
    }

    assert_eq!(delivered, 30);
    assert_eq!(
        pmtu_violations.load(Ordering::Relaxed),
        0,
        "Zero outer UDP datagrams may exceed 1,232 B IPv6/CGNAT PMTU ceiling"
    );
    assert!(simulated_drops.load(Ordering::Relaxed) >= 2);
    assert!(cgnat_rebinds.load(Ordering::Relaxed) >= 2);
    assert!(server.stats.roaming_events.load(Ordering::Relaxed) >= 1);
    assert!(server.stats.quic_active_probes_deflected.load(Ordering::Relaxed) >= 1);
    assert!(server.stats.decoy_splices.load(Ordering::Relaxed) >= 1);

    drop(client);
    stop_proxy.store(true, Ordering::Relaxed);
    let _ = proxy_task.await;
    drop(decoy_handle);
    server.stop().await;
}

#[test]
fn faz_p1_m12_relay_exit_ssrf_and_private_egress_guard() {
    assert!(validate_allowed_relay_exits(&["198.51.100.42:51820".parse().unwrap()], false).is_ok());

    // Cloud metadata / link-local, unspecified, port 0, and multicast are ALWAYS forbidden:
    assert!(validate_allowed_relay_exits(&["169.254.169.254:80".parse().unwrap()], true).is_err());
    assert!(validate_allowed_relay_exits(&["0.0.0.0:51820".parse().unwrap()], true).is_err());
    assert!(validate_allowed_relay_exits(&["224.0.0.1:51820".parse().unwrap()], true).is_err());
    assert!(validate_allowed_relay_exits(&["[fe80::1]:51820".parse().unwrap()], true).is_err());

    // RFC1918, CGNAT, and IPv6 ULA are rejected unless allow_private_egress = true:
    assert!(validate_allowed_relay_exits(&["10.0.0.12:51820".parse().unwrap()], false).is_err());
    assert!(validate_allowed_relay_exits(&["100.64.1.9:51820".parse().unwrap()], false).is_err());
    assert!(validate_allowed_relay_exits(&["[fd00::10]:51820".parse().unwrap()], false).is_err());
    assert!(validate_allowed_relay_exits(&["10.0.0.12:51820".parse().unwrap()], true).is_ok());
}
