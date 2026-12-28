//! End-to-end UniFFI bridge integration tests (`#![forbid(unsafe_code)]`).
//!
//! Spawns a genuine `MorphServerHandle` (RAM-only reference node) and drives the exact
//! UniFFI public surface (`BlindTokenClient`, `MorphTunnel`, `TunnelStateListener`,
//! `server_bundle_fingerprint`, `morphpq_protocol_id`) across:
//! - Zero-RSA Blind-Schnorr over Ristretto255 issuance + offline node verification
//! - Shell 0 (`RawUdp`), Shell 1 (`QuicV1Mask`), Shell 2 (`Tls13Decoy`), Shell 3 (`WssCdn`),
//!   and `AdaptiveAuto` (`0 -> 1 -> 2 -> 3`) escalation
//! - Live Phazel 4-Mode switching (`Gaming`, `Surf`, `Workflow`, `MaxPrivacy`)
//! - Zero-drop UDP `roam_network()` handover + symmetric ratchet epoch increment
//! - Push UI state notifications (`TunnelStateListener`) + telemetry counters

#![forbid(unsafe_code)]

use morphpq_auth::{EpochVerifier, IssuerKeypair, DEFAULT_MAX_SPENT};
use morphpq_cli::cli::UdpShellMode;
use morphpq_cli::decoy::DecoyServerHandle;
use morphpq_cli::encoding::hex_encode;
use morphpq_cli::keygen::{PskSecret, ServerSecretSeed};
use morphpq_cli::server::{MorphServerHandle, ServerConfig};
use morphpq_ffi::{
    morphpq_protocol_id, server_bundle_fingerprint, verify_cached_blind_token, ActiveShell,
    BlindTokenClient, FfiAuthConfig, FfiError, FfiTunnelConfig, MorphTunnel, ShellPreference,
    TelemetrySnapshot, TunnelState, TunnelStateListener, VpnMode,
};
use rand_core::OsRng;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

struct RecordingListener {
    events: Arc<Mutex<Vec<TunnelState>>>,
}

impl TunnelStateListener for RecordingListener {
    fn on_state_changed(&self, snapshot: TelemetrySnapshot) {
        if let Ok(mut g) = self.events.lock() {
            g.push(snapshot.state);
        }
    }
}

fn spawn_test_server(
    udp_shell: UdpShellMode,
    require_cookie: bool,
) -> (
    tokio::runtime::Runtime,
    MorphServerHandle,
    DecoyServerHandle,
    Vec<u8>,
    IssuerKeypair,
    String,
) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("server tokio runtime");

    let seed = ServerSecretSeed::generate(&mut OsRng);
    let server_kp = Arc::new(seed.to_keypair());
    let bundle_bytes = server_kp.public_bundle().to_bytes();

    let issuer = IssuerKeypair::generate(&mut OsRng, 20261207);
    let verifier = EpochVerifier::new(20261207, issuer.public_key_bytes(), DEFAULT_MAX_SPENT)
        .expect("verifier");

    let psk = PskSecret::generate(&mut OsRng);
    let psk_hex = hex_encode(psk.as_bytes());

    let (server, decoy) = rt.block_on(async {
        let decoy = DecoyServerHandle::spawn(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("decoy server");

        let mut cfg = ServerConfig::new(server_kp, Arc::new(Mutex::new(verifier)));
        cfg.udp_listen = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        cfg.tcp_listen = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        cfg.wss_listen = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        cfg.decoy_addr = Some(decoy.addr);
        cfg.udp_shell = udp_shell;
        cfg.psk = Some(psk);
        cfg.require_cookie = require_cookie;

        let handle = MorphServerHandle::spawn(cfg).await.expect("spawn server");
        (handle, decoy)
    });

    (rt, server, decoy, bundle_bytes, issuer, psk_hex)
}

#[test]
fn ffi_blind_token_client_and_quic_shell1_roam_telemetry() {
    let (_rt, server, _decoy, bundle_bytes, issuer, _psk_hex) =
        spawn_test_server(UdpShellMode::QuicV1Mask, true);

    assert!(morphpq_protocol_id().contains("MLKEM1024"));
    let fp = server_bundle_fingerprint(bundle_bytes.clone()).expect("fingerprint");
    assert_eq!(fp.len(), 16);

    // 1. Acquire a mathematically unlinkable 64-byte Blind-Schnorr token through the FFI client.
    let (nonce, r_bytes) = issuer.start_signing(&mut OsRng).expect("start signing");
    let blind_client = BlindTokenClient::prepare(
        issuer.epoch_id(),
        issuer.public_key_bytes().to_vec(),
        r_bytes.to_vec(),
    )
    .expect("prepare blind session");

    let challenge = blind_client.challenge();
    assert_eq!(challenge.epoch_id, issuer.epoch_id());
    assert_eq!(challenge.blinded_challenge.len(), 32);

    let c_arr: [u8; 32] = challenge.blinded_challenge.try_into().unwrap();
    let s_bytes = issuer.sign_blinded(nonce, c_arr).expect("issuer sign");
    let token_bytes = blind_client
        .finalize(s_bytes.to_vec())
        .expect("unblind and verify");
    assert_eq!(token_bytes.len(), 64);
    assert!(verify_cached_blind_token(
        issuer.epoch_id(),
        issuer.public_key_bytes().to_vec(),
        token_bytes.clone()
    ));

    // Re-consuming the single-use blind session MUST fail.
    assert!(matches!(
        blind_client.finalize(s_bytes.to_vec()),
        Err(FfiError::InvalidCredential { .. })
    ));

    // 2. Connect via Shell 1 (`QuicV1Mask`) with cookie challenge enabled + Blind Token auth.
    let cfg = FfiTunnelConfig {
        udp_endpoint: Some(server.udp_addr.unwrap().to_string()),
        tcp_endpoint: Some(server.tcp_addr.unwrap().to_string()),
        wss_endpoint: Some(server.wss_addr.unwrap().to_string()),
        server_public_bundle: bundle_bytes,
        auth: FfiAuthConfig::BlindToken {
            epoch_id: issuer.epoch_id(),
            token_bytes,
        },
        shell_preference: ShellPreference::QuicV1Mask,
        mode: VpnMode::Gaming,
        timeout_ms: 3_000,
        sni_host: "cdn.cloudflare.net".to_string(),
        wss_path: "/ws".to_string(),
        obfs_key: None,
        fallback_blind_tokens: Vec::new(),
    };

    let tunnel = MorphTunnel::new(cfg).expect("tunnel init");
    let events = Arc::new(Mutex::new(Vec::new()));
    tunnel.set_state_listener(Some(Box::new(RecordingListener {
        events: Arc::clone(&events),
    })));

    let connected = tunnel.connect().expect("Shell 1 blind-token connect");
    assert_eq!(connected.state, TunnelState::Connected);
    assert_eq!(connected.active_shell, ActiveShell::QuicV1Mask);
    assert_eq!(connected.mode, VpnMode::Gaming);
    assert!(!connected.assigned_ipv4.is_empty());

    // 3. Exchange encrypted packets in Gaming mode, switch live to MaxPrivacy, roam UDP socket,
    //    and confirm zero-drop continuity.
    let probe1 = tunnel
        .echo_probe(b"phazel-gaming-frame-01".to_vec())
        .expect("echo 1");
    assert_eq!(probe1, b"phazel-gaming-frame-01");

    let mode_snap = tunnel.set_mode(VpnMode::MaxPrivacy);
    assert_eq!(mode_snap.mode, VpnMode::MaxPrivacy);

    let roamed = tunnel.roam_network().expect("roam Wi-Fi -> 5G");
    assert_eq!(roamed.roam_count, 1);
    assert_eq!(roamed.ratchet_epoch, 1, "roam_network must immediately rotate symmetric ratchet / rotating_sid");

    // Send & receive via split packet API (matches Android VpnService TUN loop).
    let tx_len = tunnel
        .send_ip_packet(b"phazel-maxprivacy-roamed-packet".to_vec())
        .expect("send_ip_packet");
    // MaxPrivacy buckets minimum 256B padded inner + 32B transport + 19B Shell 1 overhead.
    assert!(tx_len >= 256 + 32 + 19);
    let rx_plain = tunnel.recv_ip_packet(3_000).expect("recv_ip_packet");
    assert_eq!(rx_plain, b"phazel-maxprivacy-roamed-packet");

    // 3b. Concurrent full-duplex UDP proof: thread A blocks in recv_ip_packet(3000) while
    //     thread B concurrently transmits via send_ip_packet without blocking or deadlocking.
    let tunnel = Arc::new(tunnel);
    let rx_tunnel = Arc::clone(&tunnel);
    let reader = std::thread::spawn(move || rx_tunnel.recv_ip_packet(3_000));
    std::thread::sleep(std::time::Duration::from_millis(60));
    let tx_len_concurrent = tunnel
        .send_ip_packet(b"phazel-full-duplex-concurrent".to_vec())
        .expect("concurrent send_ip_packet while reader is waiting");
    assert!(tx_len_concurrent >= 256 + 32 + 19);
    let rx_concurrent = reader
        .join()
        .expect("reader thread join")
        .expect("concurrent recv_ip_packet");
    assert_eq!(rx_concurrent, b"phazel-full-duplex-concurrent");

    // Ratchet epoch advances cleanly (1 -> 2 after roam's 0 -> 1 ratchet).
    let epoch = tunnel.force_ratchet().expect("force ratchet");
    assert_eq!(epoch, 2);

    let final_snap = tunnel.telemetry();
    assert_eq!(final_snap.tx_packets, 3);
    assert_eq!(final_snap.rx_packets, 3);
    assert_eq!(final_snap.replay_drops, 0);
    assert_eq!(final_snap.ratchet_epoch, 2);

    let disc = tunnel.disconnect();
    assert_eq!(disc.state, TunnelState::Disconnected);
    assert_eq!(disc.active_shell, ActiveShell::None);

    let seen = events.lock().unwrap();
    assert!(seen.contains(&TunnelState::Connecting));
    assert!(seen.contains(&TunnelState::Connected));
    assert_eq!(*seen.last().unwrap(), TunnelState::Disconnected);
}

#[test]
fn ffi_adaptive_escalation_to_shell2_tls13_and_shell3_wss() {
    let (_rt, server, _decoy, bundle_bytes, _issuer, psk_hex) =
        spawn_test_server(UdpShellMode::RawUdp, false);

    // 1. AdaptiveAuto with unreachable UDP port escalates seamlessly to Shell 2 (`Tls13Decoy`).
    let cfg_adaptive = FfiTunnelConfig {
        udp_endpoint: Some("127.0.0.1:1".to_string()),
        tcp_endpoint: Some(server.tcp_addr.unwrap().to_string()),
        wss_endpoint: Some(server.wss_addr.unwrap().to_string()),
        server_public_bundle: bundle_bytes.clone(),
        auth: FfiAuthConfig::DirectPsk {
            psk_hex: psk_hex.clone(),
        },
        shell_preference: ShellPreference::AdaptiveAuto,
        mode: VpnMode::Workflow,
        timeout_ms: 600,
        sni_host: "api.morphpq.org".to_string(),
        wss_path: "/ws".to_string(),
        obfs_key: None,
        fallback_blind_tokens: Vec::new(),
    };

    let tunnel2 = MorphTunnel::new(cfg_adaptive).expect("adaptive init");
    let snap2 = tunnel2.connect().expect("escalated Shell 2 connect");
    assert_eq!(snap2.active_shell, ActiveShell::Tls13Decoy);
    assert_eq!(snap2.mode, VpnMode::Workflow);
    let echo2 = tunnel2
        .echo_probe(b"tls13-decoy-workflow".to_vec())
        .expect("shell 2 echo");
    assert_eq!(echo2, b"tls13-decoy-workflow");
    // UDP roaming is cleanly reported as unsupported on TCP shells.
    assert!(matches!(
        tunnel2.roam_network(),
        Err(FfiError::RoamUnsupported { .. })
    ));
    tunnel2.disconnect();

    // 2. Direct Shell 3 (`WssCdn`) in `Surf` mode.
    let cfg_wss = FfiTunnelConfig {
        udp_endpoint: None,
        tcp_endpoint: None,
        wss_endpoint: Some(server.wss_addr.unwrap().to_string()),
        server_public_bundle: bundle_bytes,
        auth: FfiAuthConfig::DirectPsk { psk_hex },
        shell_preference: ShellPreference::WssCdn,
        mode: VpnMode::Surf,
        timeout_ms: 2_000,
        sni_host: "edge.morphpq.org".to_string(),
        wss_path: "/ws".to_string(),
        obfs_key: None,
        fallback_blind_tokens: Vec::new(),
    };

    let tunnel3 = MorphTunnel::new(cfg_wss).expect("shell 3 init");
    let snap3 = tunnel3.connect().expect("Shell 3 connect");
    assert_eq!(snap3.active_shell, ActiveShell::WssCdn);
    let echo3 = tunnel3
        .echo_probe(b"wss-cdn-surf".to_vec())
        .expect("shell 3 echo");
    assert_eq!(echo3, b"wss-cdn-surf");
    tunnel3.disconnect();
}

#[test]
fn ffi_tcp_shell2_and_shell3_full_duplex_non_blocking_concurrent_io() {
    let (_rt, server, _decoy, bundle_bytes, _issuer, psk_hex) =
        spawn_test_server(UdpShellMode::RawUdp, false);

    // 1. Shell 2 (`Tls13Decoy`): concurrent recv_ip_packet(3000) MUST NOT block send_ip_packet.
    let tunnel2 = Arc::new(
        MorphTunnel::new(FfiTunnelConfig {
            udp_endpoint: None,
            tcp_endpoint: Some(server.tcp_addr.unwrap().to_string()),
            wss_endpoint: None,
            server_public_bundle: bundle_bytes.clone(),
            auth: FfiAuthConfig::DirectPsk {
                psk_hex: psk_hex.clone(),
            },
            shell_preference: ShellPreference::Tls13Decoy,
            mode: VpnMode::Gaming,
            timeout_ms: 3_000,
            sni_host: "edge.morphpq.org".to_string(),
            wss_path: "/ws".to_string(),
            obfs_key: None,
            fallback_blind_tokens: Vec::new(),
        })
        .expect("shell 2 init"),
    );
    let snap2 = tunnel2.connect().expect("shell 2 connect");
    assert_eq!(snap2.active_shell, ActiveShell::Tls13Decoy);

    let rx_t2 = Arc::clone(&tunnel2);
    let reader2 = std::thread::spawn(move || rx_t2.recv_ip_packet(3_000));
    std::thread::sleep(std::time::Duration::from_millis(80));
    let send_t0 = std::time::Instant::now();
    tunnel2
        .send_ip_packet(b"shell2-full-duplex-nonblocking".to_vec())
        .expect("shell 2 concurrent send");
    assert!(
        send_t0.elapsed() < std::time::Duration::from_millis(800),
        "Shell 2 send_ip_packet stalled behind blocked recv_ip_packet"
    );
    let rx2 = reader2
        .join()
        .expect("shell 2 reader join")
        .expect("shell 2 concurrent recv");
    assert_eq!(rx2, b"shell2-full-duplex-nonblocking");
    tunnel2.disconnect();

    // 2. Shell 3 (`WssCdn`): concurrent recv_ip_packet(3000) MUST NOT block send_ip_packet.
    let tunnel3 = Arc::new(
        MorphTunnel::new(FfiTunnelConfig {
            udp_endpoint: None,
            tcp_endpoint: None,
            wss_endpoint: Some(server.wss_addr.unwrap().to_string()),
            server_public_bundle: bundle_bytes,
            auth: FfiAuthConfig::DirectPsk { psk_hex },
            shell_preference: ShellPreference::WssCdn,
            mode: VpnMode::Gaming,
            timeout_ms: 3_000,
            sni_host: "cdn.morphpq.org".to_string(),
            wss_path: "/ws".to_string(),
            obfs_key: None,
            fallback_blind_tokens: Vec::new(),
        })
        .expect("shell 3 init"),
    );
    let snap3 = tunnel3.connect().expect("shell 3 connect");
    assert_eq!(snap3.active_shell, ActiveShell::WssCdn);

    let rx_t3 = Arc::clone(&tunnel3);
    let reader3 = std::thread::spawn(move || rx_t3.recv_ip_packet(3_000));
    std::thread::sleep(std::time::Duration::from_millis(80));
    let send3_t0 = std::time::Instant::now();
    tunnel3
        .send_ip_packet(b"shell3-full-duplex-nonblocking".to_vec())
        .expect("shell 3 concurrent send");
    assert!(
        send3_t0.elapsed() < std::time::Duration::from_millis(800),
        "Shell 3 send_ip_packet stalled behind blocked recv_ip_packet"
    );
    let rx3 = reader3
        .join()
        .expect("shell 3 reader join")
        .expect("shell 3 concurrent recv");
    assert_eq!(rx3, b"shell3-full-duplex-nonblocking");
    tunnel3.disconnect();
}

#[test]
fn ffi_in_band_force_ratchet_consecutive_udp_and_tcp_shell2() {
    let (_rt, server, _decoy, bundle_bytes, _issuer, psk_hex) =
        spawn_test_server(UdpShellMode::RawUdp, false);

    // 1. UDP (Shell 0) consecutive force_ratchet() x2 + forged datagram injection guard.
    let udp_tunnel = MorphTunnel::new(FfiTunnelConfig {
        udp_endpoint: Some(server.udp_addr.unwrap().to_string()),
        tcp_endpoint: None,
        wss_endpoint: None,
        server_public_bundle: bundle_bytes.clone(),
        auth: FfiAuthConfig::DirectPsk {
            psk_hex: psk_hex.clone(),
        },
        shell_preference: ShellPreference::RawUdp,
        mode: VpnMode::Gaming,
        timeout_ms: 2_000,
        sni_host: "edge.morphpq.org".to_string(),
        wss_path: "/ws".to_string(),
        obfs_key: None,
        fallback_blind_tokens: Vec::new(),
    })
    .expect("udp tunnel init");
    udp_tunnel.connect().expect("udp connect");
    assert_eq!(
        udp_tunnel.echo_probe(b"udp-epoch0".to_vec()).expect("udp e0"),
        b"udp-epoch0"
    );

    assert_eq!(udp_tunnel.force_ratchet().expect("udp ratchet 1"), 1);
    assert_eq!(
        udp_tunnel.echo_probe(b"udp-epoch1".to_vec()).expect("udp e1"),
        b"udp-epoch1"
    );

    assert_eq!(udp_tunnel.force_ratchet().expect("udp ratchet 2"), 2);
    assert_eq!(
        udp_tunnel.echo_probe(b"udp-epoch2".to_vec()).expect("udp e2"),
        b"udp-epoch2"
    );

    // Inject forged/tampered UDP packets directly to the server socket; must NOT advance or break ratchet!
    let attacker = std::net::UdpSocket::bind("127.0.0.1:0").expect("attacker udp");
    let forged_pkt = [0xDEu8; 96];
    let _ = attacker.send_to(&forged_pkt, server.udp_addr.unwrap());
    std::thread::sleep(std::time::Duration::from_millis(30));

    assert_eq!(
        udp_tunnel
            .echo_probe(b"udp-after-forged".to_vec())
            .expect("udp post-forged"),
        b"udp-after-forged"
    );
    assert_eq!(udp_tunnel.telemetry().ratchet_epoch, 2);
    udp_tunnel.disconnect();

    // 2. TCP Shell 2 (`Tls13Decoy`) consecutive force_ratchet() x2 with uninterrupted traffic.
    let tcp_tunnel = MorphTunnel::new(FfiTunnelConfig {
        udp_endpoint: None,
        tcp_endpoint: Some(server.tcp_addr.unwrap().to_string()),
        wss_endpoint: None,
        server_public_bundle: bundle_bytes,
        auth: FfiAuthConfig::DirectPsk { psk_hex },
        shell_preference: ShellPreference::Tls13Decoy,
        mode: VpnMode::Surf,
        timeout_ms: 2_000,
        sni_host: "edge.morphpq.org".to_string(),
        wss_path: "/ws".to_string(),
        obfs_key: None,
        fallback_blind_tokens: Vec::new(),
    })
    .expect("tcp tunnel init");
    tcp_tunnel.connect().expect("tcp connect");
    assert_eq!(
        tcp_tunnel.echo_probe(b"tcp-epoch0".to_vec()).expect("tcp e0"),
        b"tcp-epoch0"
    );

    assert_eq!(tcp_tunnel.force_ratchet().expect("tcp ratchet 1"), 1);
    assert_eq!(
        tcp_tunnel.echo_probe(b"tcp-epoch1".to_vec()).expect("tcp e1"),
        b"tcp-epoch1"
    );

    assert_eq!(tcp_tunnel.force_ratchet().expect("tcp ratchet 2"), 2);
    assert_eq!(
        tcp_tunnel.echo_probe(b"tcp-epoch2".to_vec()).expect("tcp e2"),
        b"tcp-epoch2"
    );
    assert_eq!(tcp_tunnel.telemetry().ratchet_epoch, 2);
    tcp_tunnel.disconnect();
}

// --- Pure-Rust Zero-RSA Ed25519 X.509 v3 DER Chain Generator (strictly for local TLS 1.3 E2E test) ---

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 5);
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(content);
    out
}

fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(0x00); // zero unused bits
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_name_cn(cn: &str) -> Vec<u8> {
    // OID 2.5.4.3 (commonName) = 06 03 55 04 03
    let oid_cn = der_tlv(0x06, &[0x55, 0x04, 0x03]);
    let val = der_tlv(0x0C, cn.as_bytes()); // UTF8String
    let atv = der_seq(&[oid_cn, val]);
    let rdn = der_tlv(0x31, &atv); // SET
    der_seq(&[rdn])
}

fn der_ed25519_alg_id() -> Vec<u8> {
    // RFC 8410 id-Ed25519 = OID 1.3.101.112 (no parameters)
    der_seq(&[der_tlv(0x06, &[0x2B, 0x65, 0x70])])
}

fn der_ed25519_spki(pubkey: &[u8; 32]) -> Vec<u8> {
    der_seq(&[der_ed25519_alg_id(), der_bit_string(pubkey)])
}

fn der_ed25519_pkcs8_v1(seed: &[u8; 32]) -> Vec<u8> {
    let version = der_tlv(0x02, &[0x00]);
    let alg = der_ed25519_alg_id();
    let inner_key = der_tlv(0x04, seed);
    let priv_octet = der_tlv(0x04, &inner_key);
    der_seq(&[version, alg, priv_octet])
}

fn der_extension(oid_bytes: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let mut parts = vec![der_tlv(0x06, oid_bytes)];
    if critical {
        parts.push(der_tlv(0x01, &[0xFF])); // BOOLEAN TRUE
    }
    parts.push(der_tlv(0x04, value_der));
    der_seq(&parts)
}

fn sign_x509_v3_ed25519(
    issuer_key: &ed25519_dalek::SigningKey,
    serial: u8,
    issuer_cn: &str,
    subject_cn: &str,
    subject_pub: &[u8; 32],
    extensions: Vec<Vec<u8>>,
) -> Vec<u8> {
    use ed25519_dalek::Signer;
    let version_v3 = der_tlv(0xA0, &der_tlv(0x02, &[0x02])); // [0] EXPLICIT INTEGER 2
    let serial_der = der_tlv(0x02, &[serial]);
    let sig_alg = der_ed25519_alg_id();
    let issuer = der_name_cn(issuer_cn);
    let validity = der_seq(&[
        der_tlv(0x17, b"250101000000Z"), // UTCTime 2025-01-01
        der_tlv(0x17, b"350101000000Z"), // UTCTime 2035-01-01
    ]);
    let subject = der_name_cn(subject_cn);
    let spki = der_ed25519_spki(subject_pub);
    let exts_seq = der_seq(&extensions);
    let exts_tagged = der_tlv(0xA3, &exts_seq); // [3] EXPLICIT SEQUENCE

    let tbs = der_seq(&[
        version_v3,
        serial_der,
        sig_alg.clone(),
        issuer,
        validity,
        subject,
        spki,
        exts_tagged,
    ]);
    let sig = issuer_key.sign(&tbs).to_bytes();
    der_seq(&[tbs, sig_alg, der_bit_string(&sig)])
}

/// Generate a fresh ephemeral Zero-RSA Ed25519 Root CA + Server Leaf certificate chain
/// for `dns_name`. Returns `(ca_cert_der, leaf_cert_der, leaf_key_pkcs8_der)`.
fn generate_ephemeral_ed25519_ca_and_leaf(dns_name: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    use rand_core::RngCore;
    let mut ca_seed = [0u8; 32];
    let mut leaf_seed = [0u8; 32];
    OsRng.fill_bytes(&mut ca_seed);
    OsRng.fill_bytes(&mut leaf_seed);
    let ca_key = ed25519_dalek::SigningKey::from_bytes(&ca_seed);
    let leaf_key = ed25519_dalek::SigningKey::from_bytes(&leaf_seed);

    // Root CA extensions: BasicConstraints(cA=TRUE, critical) + KeyUsage(keyCertSign, critical)
    let bc_ca = der_seq(&[der_tlv(0x01, &[0xFF])]);
    let ku_ca = der_tlv(0x03, &[0x02, 0x04]); // BIT STRING: bit 5 = keyCertSign
    let ca_cert = sign_x509_v3_ed25519(
        &ca_key,
        0x01,
        "MorphPQ Ephemeral Test Root CA",
        "MorphPQ Ephemeral Test Root CA",
        &ca_key.verifying_key().to_bytes(),
        vec![
            der_extension(&[0x55, 0x1D, 0x13], true, &bc_ca),
            der_extension(&[0x55, 0x1D, 0x0F], true, &ku_ca),
        ],
    );

    // Leaf extensions: BasicConstraints(cA=FALSE), EKU(id-kp-serverAuth), SAN(dNSName = dns_name)
    let bc_leaf = der_seq(&[]);
    let eku_server = der_seq(&[der_tlv(0x06, &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01])]);
    let san_dns = der_seq(&[der_tlv(0x82, dns_name.as_bytes())]); // [2] IMPLICIT IA5String
    let leaf_cert = sign_x509_v3_ed25519(
        &ca_key,
        0x02,
        "MorphPQ Ephemeral Test Root CA",
        dns_name,
        &leaf_key.verifying_key().to_bytes(),
        vec![
            der_extension(&[0x55, 0x1D, 0x13], true, &bc_leaf),
            der_extension(&[0x55, 0x1D, 0x25], false, &eku_server),
            der_extension(&[0x55, 0x1D, 0x11], false, &san_dns),
        ],
    );

    (ca_cert, leaf_cert, der_ed25519_pkcs8_v1(&leaf_seed))
}

#[test]
fn ffi_shell3_live_zero_rsa_tls13_wss_ed25519_e2e() {
    let (rt, server, _decoy, bundle_bytes, _issuer, psk_hex) =
        spawn_test_server(UdpShellMode::RawUdp, false);
    let backend_wss_addr = server.wss_addr.expect("backend wss listener");

    // 1. Build ephemeral Ed25519 (Zero-RSA) cert chain + TLS 1.3-only terminator proxying to Shell 3.
    let (ca_cert_der, leaf_cert_der, leaf_key_pkcs8_der) =
        generate_ephemeral_ed25519_ca_and_leaf("cdn.morphpq.org");

    let provider = Arc::new(morphpq_wire::build_zero_rsa_tls13_provider());
    let mut server_tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls 1.3 versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(leaf_cert_der)],
            rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key_pkcs8_der.into()),
        )
        .expect("ed25519 server cert");
    server_tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls_cfg));

    let tls_addr = rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("tls listener bind");
        let addr = listener.local_addr().expect("tls local addr");
        tokio::spawn(async move {
            while let Ok((tcp_in, _)) = listener.accept().await {
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls_stream) = acc.accept(tcp_in).await {
                        if let Ok(mut backend) = tokio::net::TcpStream::connect(backend_wss_addr).await {
                            let _ = tokio::io::copy_bidirectional(&mut tls_stream, &mut backend).await;
                        }
                    }
                });
            }
        });
        addr
    });

    let wss_url = format!("wss://127.0.0.1:{}", tls_addr.port());
    let base_cfg = FfiTunnelConfig {
        udp_endpoint: None,
        tcp_endpoint: None,
        wss_endpoint: Some(wss_url),
        server_public_bundle: bundle_bytes,
        auth: FfiAuthConfig::DirectPsk { psk_hex },
        shell_preference: ShellPreference::WssCdn,
        mode: VpnMode::Workflow,
        timeout_ms: 3_000,
        sni_host: "cdn.morphpq.org".to_string(),
        wss_path: "/ws".to_string(),
        obfs_key: None,
        fallback_blind_tokens: Vec::new(),
    };

    // 2. Untrusted root MUST fail TLS 1.3 verification and MUST NOT silently downgrade to plaintext ws://!
    let untrusted_tunnel = MorphTunnel::new(base_cfg.clone()).expect("untrusted init");
    assert!(
        untrusted_tunnel.connect().is_err(),
        "wss:// with untrusted cert must fail closed (never downgrade to ws://)"
    );

    // 3. Trusted Ed25519 root succeeds over live Zero-RSA TLS 1.3 wss:// with full-duplex bidirectional traffic!
    let trusted_tunnel = Arc::new(
        MorphTunnel::new_with_extra_tls_roots(base_cfg, vec![ca_cert_der]).expect("trusted init"),
    );
    let snap = trusted_tunnel
        .connect()
        .expect("live Zero-RSA TLS 1.3 wss:// connect");
    assert_eq!(snap.state, TunnelState::Connected);
    assert_eq!(snap.active_shell, ActiveShell::WssCdn);

    let echoed = trusted_tunnel
        .echo_probe(b"zero-rsa-tls13-ed25519-wss-payload".to_vec())
        .expect("wss tls13 echo");
    assert_eq!(echoed, b"zero-rsa-tls13-ed25519-wss-payload");

    // Full-duplex concurrent recv + send over real TLS 1.3 wss://
    let rx_handle = Arc::clone(&trusted_tunnel);
    let reader = std::thread::spawn(move || rx_handle.recv_ip_packet(3_000));
    std::thread::sleep(std::time::Duration::from_millis(80));
    trusted_tunnel
        .send_ip_packet(b"tls13-wss-full-duplex-frame".to_vec())
        .expect("tls13 wss concurrent send");
    let rx_payload = reader
        .join()
        .expect("tls13 wss reader join")
        .expect("tls13 wss concurrent recv");
    assert_eq!(rx_payload, b"tls13-wss-full-duplex-frame");

    trusted_tunnel.disconnect();
}

#[test]
fn ffi_reentrant_listener_calling_disconnect_and_telemetry_never_deadlocks_or_panics() {
    use std::sync::Weak;

    struct ReentrantDisconnectingListener {
        tunnel: Mutex<Option<Weak<MorphTunnel>>>,
        events: Arc<Mutex<Vec<TunnelState>>>,
    }

    impl TunnelStateListener for ReentrantDisconnectingListener {
        fn on_state_changed(&self, snapshot: TelemetrySnapshot) {
            self.events.lock().unwrap().push(snapshot.state);
            let maybe_tunnel = self
                .tunnel
                .lock()
                .unwrap()
                .as_ref()
                .and_then(Weak::upgrade);
            if let Some(t) = maybe_tunnel {
                // Re-entrant read during Connecting AND re-entrant disconnect() during Connected!
                let _ = t.telemetry();
                if snapshot.state == TunnelState::Connected {
                    let _ = t.disconnect();
                }
            }
        }
    }

    let (_rt, server, _decoy, bundle_bytes, _issuer, psk_hex) =
        spawn_test_server(UdpShellMode::RawUdp, false);

    let tunnel = Arc::new(
        MorphTunnel::new(FfiTunnelConfig {
            udp_endpoint: Some(server.udp_addr.unwrap().to_string()),
            tcp_endpoint: None,
            wss_endpoint: None,
            server_public_bundle: bundle_bytes,
            auth: FfiAuthConfig::DirectPsk { psk_hex },
            shell_preference: ShellPreference::RawUdp,
            mode: VpnMode::Gaming,
            timeout_ms: 2_000,
            sni_host: "edge.morphpq.org".to_string(),
            wss_path: "/ws".to_string(),
            obfs_key: None,
            fallback_blind_tokens: Vec::new(),
        })
        .expect("tunnel init"),
    );

    let events = Arc::new(Mutex::new(Vec::new()));
    let listener = ReentrantDisconnectingListener {
        tunnel: Mutex::new(Some(Arc::downgrade(&tunnel))),
        events: Arc::clone(&events),
    };
    tunnel.set_state_listener(Some(Box::new(listener)));

    // Run connect() inside a thread with bounded wait so any deadlock fails fast instead of hanging.
    let t_clone = Arc::clone(&tunnel);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let res = t_clone.connect();
        let _ = tx.send(res);
    });
    let snap = rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("re-entrant listener must NEVER deadlock or panic")
        .expect("connect must succeed before re-entrant disconnect");
    assert_eq!(snap.state, TunnelState::Connected);
    // Re-entrant disconnect() ran cleanly inside on_state_changed(Connected)!
    assert_eq!(tunnel.telemetry().state, TunnelState::Disconnected);
    let seen = events.lock().unwrap();
    assert!(seen.contains(&TunnelState::Connecting));
    assert!(seen.contains(&TunnelState::Connected));
    assert_eq!(*seen.last().unwrap(), TunnelState::Disconnected);
}

#[test]
fn ffi_pinned_blind_token_rejects_key_tagging_and_debug_redacts_secrets() {
    let issuer = IssuerKeypair::generate(&mut OsRng, 20261208);
    let pinned_pk = issuer.public_key_bytes().to_vec();
    let (nonce, r_bytes) = issuer.start_signing(&mut OsRng).expect("start_signing");

    // 1. Mismatched response_issuer_pk (1-bit flipped) MUST fail closed with issuer_pk_pin_mismatch!
    let mut evil_pk = pinned_pk.clone();
    evil_pk[0] ^= 0x01;
    let err = BlindTokenClient::prepare_pinned(
        issuer.epoch_id(),
        pinned_pk.clone(),
        evil_pk,
        r_bytes.to_vec(),
    )
    .err()
    .expect("mismatched issuer_pk must be rejected");
    assert_eq!(
        err,
        FfiError::CryptoRejected {
            detail: "issuer_pk_pin_mismatch".to_string()
        }
    );

    // 2. Matching pinned issuer_pk succeeds and produces an offline-verifiable 64-byte token!
    let client = BlindTokenClient::prepare_pinned(
        issuer.epoch_id(),
        pinned_pk.clone(),
        pinned_pk.clone(),
        r_bytes.to_vec(),
    )
    .expect("pinned prepare must succeed");
    let ch = client.challenge();
    let c_arr: [u8; 32] = ch.blinded_challenge.try_into().unwrap();
    let s_bytes = issuer.sign_blinded(nonce, c_arr).expect("sign_blinded");
    let token = client.finalize(s_bytes.to_vec()).expect("finalize");
    assert!(verify_cached_blind_token(
        issuer.epoch_id(),
        pinned_pk,
        token.clone()
    ));

    // 3. Debug formatting of FfiAuthConfig and FfiTunnelConfig MUST redact all secrets!
    let secret_psk = "deadbeefcafebabe0123456789abcdefdeadbeefcafebabe0123456789abcdef";
    let psk_dbg = format!(
        "{:?}",
        FfiAuthConfig::DirectPsk {
            psk_hex: secret_psk.to_string()
        }
    );
    assert!(psk_dbg.contains("[REDACTED]"));
    assert!(!psk_dbg.contains("deadbeef"));

    let tok_dbg = format!(
        "{:?}",
        FfiAuthConfig::BlindToken {
            epoch_id: 20261208,
            token_bytes: token.clone(),
        }
    );
    assert!(tok_dbg.contains("[REDACTED]"));
    assert!(tok_dbg.contains("20261208"));

    let cfg_dbg = format!(
        "{:?}",
        FfiTunnelConfig {
            udp_endpoint: Some("203.0.113.42:51820".to_string()),
            tcp_endpoint: None,
            wss_endpoint: None,
            server_public_bundle: vec![0u8; 1600],
            auth: FfiAuthConfig::DirectPsk {
                psk_hex: secret_psk.to_string()
            },
            shell_preference: ShellPreference::RawUdp,
            mode: VpnMode::Gaming,
            timeout_ms: 2_000,
            sni_host: "edge.morphpq.org".to_string(),
            wss_path: "/ws".to_string(),
            obfs_key: Some(vec![0xABu8; 32]),
            fallback_blind_tokens: vec![token],
        }
    );
    assert!(cfg_dbg.contains("[REDACTED]"));
    assert!(!cfg_dbg.contains("deadbeef"));
    assert!(!cfg_dbg.contains("203.0.113.42"));
    assert!(!cfg_dbg.contains("171, 171"));
}

#[test]
fn ffi_adaptive_dns_escalation_obfs_key_fallback_tokens_and_no_logs_errors() {
    use morphpq_wire::ObfsKey;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("server rt");
    let seed = ServerSecretSeed::generate(&mut OsRng);
    let server_kp = Arc::new(seed.to_keypair());
    let bundle_bytes = server_kp.public_bundle().to_bytes();
    let custom_obfs = [0x5Au8; 32];

    let issuer = IssuerKeypair::generate(&mut OsRng, 20261209);
    let verifier = EpochVerifier::new(20261209, issuer.public_key_bytes(), DEFAULT_MAX_SPENT)
        .expect("verifier");

    let (server, _decoy) = rt.block_on(async {
        let decoy = DecoyServerHandle::spawn(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("decoy");
        let mut cfg = ServerConfig::new(server_kp, Arc::new(Mutex::new(verifier)));
        cfg.udp_listen = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        cfg.tcp_listen = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        cfg.decoy_addr = Some(decoy.addr);
        cfg.udp_shell = UdpShellMode::QuicV1Mask;
        cfg.obfs_key = Some(ObfsKey::from_bytes(custom_obfs));
        cfg.require_cookie = true;
        let handle = MorphServerHandle::spawn(cfg).await.expect("spawn server");
        (handle, decoy)
    });

    let mint_tok = || {
        let (nonce, r) = issuer.start_signing(&mut OsRng).unwrap();
        let c = BlindTokenClient::prepare_pinned(
            issuer.epoch_id(),
            issuer.public_key_bytes().to_vec(),
            issuer.public_key_bytes().to_vec(),
            r.to_vec(),
        )
        .unwrap();
        let chal: [u8; 32] = c.challenge().blinded_challenge.try_into().unwrap();
        let s = issuer.sign_blinded(nonce, chal).unwrap();
        c.finalize(s.to_vec()).unwrap()
    };
    let tok1 = mint_tok();
    let tok2 = mint_tok();

    // 1. Strict No-Logs error check: DNS failure on a secret hostname MUST NOT leak hostname or port!
    let bad_dns_tunnel = MorphTunnel::new(FfiTunnelConfig {
        udp_endpoint: Some("secret-customer-node.invalid:51820".to_string()),
        tcp_endpoint: None,
        wss_endpoint: None,
        server_public_bundle: bundle_bytes.clone(),
        auth: FfiAuthConfig::BlindToken {
            epoch_id: issuer.epoch_id(),
            token_bytes: tok1.clone(),
        },
        shell_preference: ShellPreference::RawUdp,
        mode: VpnMode::Surf,
        timeout_ms: 1_000,
        sni_host: "edge.morphpq.org".to_string(),
        wss_path: "/ws".to_string(),
        obfs_key: Some(custom_obfs.to_vec()),
        fallback_blind_tokens: Vec::new(),
    })
    .expect("bad dns init");
    let dns_err = bad_dns_tunnel
        .connect()
        .expect_err("unresolvable host must fail");
    let err_str = dns_err.to_string();
    assert!(
        !err_str.contains("secret-customer-node") && !err_str.contains("51820"),
        "No-Logs violation: raw hostname/port leaked into FfiError: {err_str}"
    );

    // 2. AdaptiveAuto with failing UDP DNS MUST NOT abort escalation; it continues to Shell 2
    //    with rotatable ObfsKey and succeeds with Blind-Schnorr auth!
    let escalated = MorphTunnel::new(FfiTunnelConfig {
        udp_endpoint: Some("nonexistent-udp-node.invalid:51820".to_string()),
        tcp_endpoint: Some(server.tcp_addr.unwrap().to_string()),
        wss_endpoint: None,
        server_public_bundle: bundle_bytes,
        auth: FfiAuthConfig::BlindToken {
            epoch_id: issuer.epoch_id(),
            token_bytes: tok1,
        },
        shell_preference: ShellPreference::AdaptiveAuto,
        mode: VpnMode::Workflow,
        timeout_ms: 2_000,
        sni_host: "edge.morphpq.org".to_string(),
        wss_path: "/ws".to_string(),
        obfs_key: Some(custom_obfs.to_vec()),
        fallback_blind_tokens: vec![tok2],
    })
    .expect("adaptive dns init");
    let snap = escalated
        .connect()
        .expect("AdaptiveAuto must escalate past UDP DNS failure to Shell 2");
    assert_eq!(snap.active_shell, ActiveShell::Tls13Decoy);
    assert_eq!(
        escalated
            .echo_probe(b"obfs-adaptive-dns-ok".to_vec())
            .expect("echo"),
        b"obfs-adaptive-dns-ok"
    );
    escalated.disconnect();
}

#[test]
fn ffi_force_ratchet_e_plus_2_lock_send_keepalive_and_single_token_cross_shell_handover() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("server rt");
    let seed = ServerSecretSeed::generate(&mut OsRng);
    let server_kp = Arc::new(seed.to_keypair());
    let bundle_bytes = server_kp.public_bundle().to_bytes();

    let issuer = IssuerKeypair::generate(&mut OsRng, 20261213);
    let verifier = EpochVerifier::new(20261213, issuer.public_key_bytes(), DEFAULT_MAX_SPENT)
        .expect("verifier");

    let (server, _decoy) = rt.block_on(async {
        let decoy = DecoyServerHandle::spawn(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("decoy");
        let mut cfg = ServerConfig::new(server_kp, Arc::new(Mutex::new(verifier)));
        cfg.udp_listen = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        cfg.tcp_listen = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        cfg.decoy_addr = Some(decoy.addr);
        let handle = MorphServerHandle::spawn(cfg).await.expect("spawn server");
        (handle, decoy)
    });

    let mint_tok = || {
        let (nonce, r) = issuer.start_signing(&mut OsRng).unwrap();
        let c = BlindTokenClient::prepare_pinned(
            issuer.epoch_id(),
            issuer.public_key_bytes().to_vec(),
            issuer.public_key_bytes().to_vec(),
            r.to_vec(),
        )
        .unwrap();
        let chal: [u8; 32] = c.challenge().blinded_challenge.try_into().unwrap();
        let s = issuer.sign_blinded(nonce, chal).unwrap();
        c.finalize(s.to_vec()).unwrap()
    };

    // 1. E+2 ratchet runaway lock + send_keepalive on Shell 1 (QuicV1Mask) + roam DCID rotation.
    let tok_a = mint_tok();
    let tunnel = MorphTunnel::new(FfiTunnelConfig {
        udp_endpoint: Some(server.udp_addr.unwrap().to_string()),
        tcp_endpoint: None,
        wss_endpoint: None,
        server_public_bundle: bundle_bytes.clone(),
        auth: FfiAuthConfig::BlindToken {
            epoch_id: issuer.epoch_id(),
            token_bytes: tok_a,
        },
        shell_preference: ShellPreference::QuicV1Mask,
        mode: VpnMode::Gaming,
        timeout_ms: 2_000,
        sni_host: "edge.morphpq.org".to_string(),
        wss_path: "/ws".to_string(),
        obfs_key: None,
        fallback_blind_tokens: Vec::new(),
    })
    .expect("tunnel init");
    tunnel.connect().expect("connect shell1");

    // Calling force_ratchet 3 times consecutively without peer RX MUST stay locked at epoch 1!
    assert_eq!(tunnel.force_ratchet().expect("ratchet 1"), 1);
    assert_eq!(tunnel.force_ratchet().expect("ratchet 2"), 1);
    assert_eq!(tunnel.force_ratchet().expect("ratchet 3"), 1);
    // Session must survive (no E+2 suicide) and synchronize cleanly with server!
    assert_eq!(
        tunnel.echo_probe(b"post-e-plus-2-lock".to_vec()).expect("echo"),
        b"post-e-plus-2-lock"
    );
    // Now that peer confirmed epoch 1, the next force_ratchet advances cleanly to epoch 2.
    assert_eq!(tunnel.force_ratchet().expect("ratchet 4"), 2);
    assert_eq!(
        tunnel.echo_probe(b"epoch-2-ok".to_vec()).expect("echo2"),
        b"epoch-2-ok"
    );

    // send_keepalive must transmit an authenticated empty keepalive frame cleanly, and
    // recv_ip_packet must filter out echoed empty keepalives and return the real next frame!
    let ka_bytes = tunnel.send_keepalive().expect("send_keepalive");
    assert!(ka_bytes > 0);
    // In EchoBench mode, server echoes the empty keepalive back; recv_ip_packet MUST skip it
    // and seamlessly return the next non-empty packet!
    tunnel
        .send_ip_packet(b"real-l3-after-keepalive".to_vec())
        .expect("send real");
    let got = tunnel.recv_ip_packet(2_000).expect("recv after keepalive");
    assert_eq!(got, b"real-l3-after-keepalive");

    // Roaming on Shell 1 must rotate outer DCID and keep session alive!
    tunnel.roam_network().expect("roam shell1");
    assert_eq!(
        tunnel.echo_probe(b"post-roam-dcid".to_vec()).expect("echo roam"),
        b"post-roam-dcid"
    );
    tunnel.disconnect();

    // 2. Single-token AdaptiveAuto escalation across UDP blackhole -> Shell 2 (3-frag ClientHello).
    let blackhole_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let blackhole_addr = blackhole_udp.local_addr().unwrap();
    let tok_b = mint_tok();
    let escalated = MorphTunnel::new(FfiTunnelConfig {
        udp_endpoint: Some(blackhole_addr.to_string()),
        tcp_endpoint: Some(server.tcp_addr.unwrap().to_string()),
        wss_endpoint: None,
        server_public_bundle: bundle_bytes,
        auth: FfiAuthConfig::BlindToken {
            epoch_id: issuer.epoch_id(),
            token_bytes: tok_b,
        },
        shell_preference: ShellPreference::AdaptiveAuto,
        mode: VpnMode::Surf,
        timeout_ms: 500,
        sni_host: "edge.morphpq.org".to_string(),
        wss_path: "/ws".to_string(),
        obfs_key: None,
        fallback_blind_tokens: Vec::new(),
    })
    .expect("escalated init");
    let snap = escalated
        .connect()
        .expect("single-token AdaptiveAuto must escalate to Shell 2");
    assert_eq!(snap.active_shell, ActiveShell::Tls13Decoy);
    assert_eq!(
        escalated
            .echo_probe(b"shell2-3frag-single-token".to_vec())
            .expect("echo s2"),
        b"shell2-3frag-single-token"
    );
    escalated.disconnect();
    drop(blackhole_udp);
}

#[test]
fn ffi_node_bound_blind_token_wan_obfs_guard_and_commercial_license_gate() {
    use morphpq_ffi::verify_cached_node_bound_blind_token;

    let (_rt, server, _decoy, bundle_bytes, issuer, psk_hex) =
        spawn_test_server(UdpShellMode::QuicV1Mask, false);

    // 1. P1-04: Non-loopback WAN Shell 1 / Shell 2 without explicit obfs_key MUST fail closed!
    let wan_no_obfs = MorphTunnel::new(FfiTunnelConfig {
        udp_endpoint: Some("203.0.113.10:51820".to_string()),
        tcp_endpoint: None,
        wss_endpoint: None,
        server_public_bundle: bundle_bytes.clone(),
        auth: FfiAuthConfig::DirectPsk {
            psk_hex: psk_hex.clone(),
        },
        shell_preference: ShellPreference::QuicV1Mask,
        mode: VpnMode::Surf,
        timeout_ms: 500,
        sni_host: "cdn.cloudflare.net".to_string(),
        wss_path: "/ws".to_string(),
        obfs_key: None,
        fallback_blind_tokens: Vec::new(),
    })
    .unwrap();
    assert!(matches!(
        wan_no_obfs.connect(),
        Err(FfiError::InvalidConfig { ref detail }) if detail == "obfs_key_required_for_non_loopback_shell1"
    ));

    // 2. Zero-Trust Node-Bound BlindTokenClient::prepare_for_server (`0x04`) end-to-end via FFI.
    let (nonce, r_bytes) = issuer.start_signing(&mut OsRng).unwrap();
    let pk_vec = issuer.public_key_bytes().to_vec();
    let bc = BlindTokenClient::prepare_for_server(
        issuer.epoch_id(),
        pk_vec.clone(),
        pk_vec.clone(),
        r_bytes.to_vec(),
        bundle_bytes.clone(),
    )
    .unwrap();
    let chal: [u8; 32] = bc.challenge().blinded_challenge.try_into().unwrap();
    let s = issuer.sign_blinded(nonce, chal).unwrap();
    let bound_tok = bc.finalize(s.to_vec()).unwrap();
    assert!(verify_cached_node_bound_blind_token(
        issuer.epoch_id(),
        pk_vec,
        bundle_bytes.clone(),
        bound_tok.clone(),
    ));

    let bound_tunnel = MorphTunnel::new(FfiTunnelConfig {
        udp_endpoint: Some(server.udp_addr.unwrap().to_string()),
        tcp_endpoint: None,
        wss_endpoint: None,
        server_public_bundle: bundle_bytes,
        auth: FfiAuthConfig::BoundBlindToken {
            epoch_id: issuer.epoch_id(),
            token_bytes: bound_tok,
        },
        shell_preference: ShellPreference::QuicV1Mask,
        mode: VpnMode::Surf,
        timeout_ms: 2_000,
        sni_host: "cdn.cloudflare.net".to_string(),
        wss_path: "/ws".to_string(),
        obfs_key: None,
        fallback_blind_tokens: Vec::new(),
    })
    .unwrap();
    let snap = bound_tunnel.connect().expect("node-bound FFI connect");
    assert_eq!(snap.active_shell, ActiveShell::QuicV1Mask);
    assert_eq!(
        bound_tunnel.echo_probe(b"ffi-bound-ok".to_vec()).unwrap(),
        b"ffi-bound-ok"
    );
    bound_tunnel.disconnect();
}

#[test]
fn ffi_roam_network_updates_downlink_immediately_without_uplink_and_rotates_s2c_dcid() {
    use morphpq_cli::dataplane::{build_ipv4_packet, InMemoryTun};
    use morphpq_cli::server::ServerMode;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("server runtime");

    let seed = ServerSecretSeed::generate(&mut OsRng);
    let server_kp = Arc::new(seed.to_keypair());
    let bundle_bytes = server_kp.public_bundle().to_bytes();
    let psk = PskSecret::generate(&mut OsRng);
    let psk_hex = hex_encode(psk.as_bytes());
    let verifier = Arc::new(Mutex::new(EpochVerifier::psk_only()));
    let (tun_dev, tun_peer) = InMemoryTun::pair("morphpq-ffi-roam0", 1_280);

    let server = rt.block_on(async {
        let mut cfg = ServerConfig::new(server_kp, verifier);
        cfg.udp_listen = Some("127.0.0.1:0".parse().unwrap());
        cfg.tcp_listen = None;
        cfg.wss_listen = None;
        cfg.udp_shell = UdpShellMode::QuicV1Mask;
        cfg.psk = Some(psk);
        cfg.mode = ServerMode::Tun;
        cfg.tun_device = Some(tun_dev);
        MorphServerHandle::spawn(cfg).await.expect("spawn TUN server")
    });

    let tunnel = MorphTunnel::new(FfiTunnelConfig {
        udp_endpoint: Some(server.udp_addr.unwrap().to_string()),
        tcp_endpoint: None,
        wss_endpoint: None,
        server_public_bundle: bundle_bytes,
        auth: FfiAuthConfig::DirectPsk { psk_hex },
        shell_preference: ShellPreference::QuicV1Mask,
        mode: VpnMode::MaxPrivacy,
        timeout_ms: 2_500,
        sni_host: "cdn.cloudflare.net".to_string(),
        wss_path: "/ws".to_string(),
        obfs_key: None,
        fallback_blind_tokens: Vec::new(),
    })
    .expect("init tunnel");

    let snap = tunnel.connect().expect("connect Shell 1 TUN");
    let client_v4: Ipv4Addr = snap.assigned_ipv4.parse().expect("assigned IPv4");

    let (orig_peer, orig_s2c_dcid) = {
        let g = server.sessions.lock().unwrap();
        let e = g.get(1).expect("session 1");
        (e.peer_addr, e.quic_s2c_dcid)
    };

    // Switch live client mode from MaxPrivacy -> Gaming (43 B compact frames) and roam immediately
    // WITHOUT transmitting any subsequent uplink L3 packet!
    tunnel.set_mode(VpnMode::Gaming);
    let roamed_snap = tunnel.roam_network().expect("roam Wi-Fi -> 5G");
    assert_eq!(roamed_snap.roam_count, 1);
    assert_eq!(roamed_snap.ratchet_epoch, 1);

    // Wait briefly for the in-band 8-byte PATH_CHALLENGE probe emitted by roam_network() to land.
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
    let (new_peer, new_s2c_dcid) = loop {
        let (p, d) = {
            let g = server.sessions.lock().unwrap();
            let e = g.get(1).expect("session 1");
            (e.peer_addr, e.quic_s2c_dcid)
        };
        if p != orig_peer {
            break (p, d);
        }
        assert!(
            std::time::Instant::now() < deadline,
            "server peer_addr was not updated by roam_network() PATH_CHALLENGE probe"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    assert_ne!(new_peer, orig_peer);
    assert_ne!(
        new_s2c_dcid, orig_s2c_dcid,
        "server Shell 1 quic_s2c_dcid must rotate across IP/port roaming"
    );

    // Inject a downlink-only L3 IPv4 packet from the internet side of TUN (still zero uplink L3 packets sent!).
    let downlink_pkt = build_ipv4_packet(
        Ipv4Addr::new(1, 1, 1, 1),
        client_v4,
        17,
        b"downlink-right-after-idle-roam",
    );
    rt.block_on(async {
        tun_peer
            .send_to_tun(downlink_pkt.clone())
            .await
            .expect("inject downlink TUN packet");
    });

    // Client recv_ip_packet MUST transparently answer server PATH_CHALLENGE, skip PATH_RESPONSE,
    // and deliver the downlink L3 IPv4 packet on the new 5G socket!
    let received = tunnel
        .recv_ip_packet(2_000)
        .expect("receive downlink packet after idle roam");
    assert_eq!(received, downlink_pkt);

    // Server path validation must complete cleanly once client's automatic PATH_RESPONSE arrives.
    let val_deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
    loop {
        let validated = {
            let g = server.sessions.lock().unwrap();
            !g.get(1).expect("session 1").roam_unvalidated
        };
        if validated {
            break;
        }
        assert!(
            std::time::Instant::now() < val_deadline,
            "roamed UDP path must become validated after automatic PATH_RESPONSE"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }

    tunnel.disconnect();
    rt.block_on(server.stop());
}

#[test]
fn ffi_udp_handshake_recovers_from_fragment_loss_and_forged_packets_on_single_blind_token() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::UdpSocket;

    let (rt, server, _decoy, bundle_bytes, issuer, _psk_hex) =
        spawn_test_server(UdpShellMode::QuicV1Mask, false);
    let real_server_udp = server.udp_addr.expect("server UDP");

    // Mint strictly ONE blind token (zero fallback tokens).
    let (nonce, r_bytes) = issuer.start_signing(&mut OsRng).unwrap();
    let pk_vec = issuer.public_key_bytes().to_vec();
    let bc = BlindTokenClient::prepare_pinned(
        issuer.epoch_id(),
        pk_vec.clone(),
        pk_vec,
        r_bytes.to_vec(),
    )
    .unwrap();
    let chal: [u8; 32] = bc.challenge().blinded_challenge.try_into().unwrap();
    let s = issuer.sign_blinded(nonce, chal).unwrap();
    let single_token = bc.finalize(s.to_vec()).unwrap();

    // Spawn a lossy + adversarial UDP proxy that:
    // - Drops the 2nd C2S datagram (1 of 3 initial ClientHello fragments lost!)
    // - Drops the 1st S2C datagram (1 of 2 initial ServerHello fragments lost!)
    // - Injects forged UDP garbage packets back toward the client!
    let c2s_seen = Arc::new(AtomicUsize::new(0));
    let s2c_seen = Arc::new(AtomicUsize::new(0));
    let c2s_c = Arc::clone(&c2s_seen);
    let s2c_c = Arc::clone(&s2c_seen);

    let proxy_addr = rt.block_on(async move {
        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let back = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let p_addr = front.local_addr().unwrap();
        let client_slot: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));

        let front_rx = Arc::clone(&front);
        let back_tx = Arc::clone(&back);
        let slot_w = Arc::clone(&client_slot);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok((n, src)) = front_rx.recv_from(&mut buf).await {
                *slot_w.lock().unwrap() = Some(src);
                let idx = c2s_c.fetch_add(1, Ordering::Relaxed);
                if idx == 1 {
                    // Drop fragment #1 of the first ClientHello flight!
                    continue;
                }
                let _ = back_tx.send_to(&buf[..n], real_server_udp).await;
            }
        });

        let front_tx = Arc::clone(&front);
        let back_rx = Arc::clone(&back);
        let slot_r = Arc::clone(&client_slot);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok((n, _from)) = back_rx.recv_from(&mut buf).await {
                let Some(c_addr) = *slot_r.lock().unwrap() else {
                    continue;
                };
                let idx = s2c_c.fetch_add(1, Ordering::Relaxed);
                // Inject an off-path forged QUIC Short-Header datagram from proxy_addr!
                let mut forged = vec![0x43u8; 96];
                forged[10] ^= (idx as u8).wrapping_mul(37);
                let _ = front_tx.send_to(&forged, c_addr).await;
                if idx == 0 {
                    // Drop fragment #0 of the first ServerHello flight!
                    continue;
                }
                let _ = front_tx.send_to(&buf[..n], c_addr).await;
            }
        });

        p_addr
    });

    let tunnel = MorphTunnel::new(FfiTunnelConfig {
        udp_endpoint: Some(proxy_addr.to_string()),
        tcp_endpoint: None,
        wss_endpoint: None,
        server_public_bundle: bundle_bytes,
        auth: FfiAuthConfig::BlindToken {
            epoch_id: issuer.epoch_id(),
            token_bytes: single_token,
        },
        shell_preference: ShellPreference::QuicV1Mask,
        mode: VpnMode::Surf,
        timeout_ms: 2_500,
        sni_host: "cdn.cloudflare.net".to_string(),
        wss_path: "/ws".to_string(),
        obfs_key: None,
        fallback_blind_tokens: Vec::new(),
    })
    .expect("init lossy tunnel");

    let snap = tunnel
        .connect()
        .expect("intra-attempt UDP retransmission + ServerHello retry cache must recover on 1 token");
    assert_eq!(snap.active_shell, ActiveShell::QuicV1Mask);
    assert!(
        c2s_seen.load(Ordering::Relaxed) >= 6,
        "client must have retransmitted ClientHello fragments after loss"
    );

    // echo_probe MUST silently drop the proxy's injected forged UDP packets and return the authentic echo!
    let echoed = tunnel
        .echo_probe(b"survives-loss-and-forged-udp".to_vec())
        .expect("echo probe through adversarial UDP proxy");
    assert_eq!(echoed, b"survives-loss-and-forged-udp");

    tunnel.disconnect();
    rt.block_on(server.stop());
}

#[test]
fn ffi_v1_effective_mtu_sharded_epoch_bundle_digest_and_strict_zero_rsa_exports() {
    use morphpq_ffi::{
        decode_sharded_epoch_id, encode_sharded_epoch_id, recommended_inner_mtu_for_shell,
        server_bundle_blake3_digest, server_bundle_fingerprint,
    };

    // 1. Stateless shell-aware effective inner L3 MTU table over 1,280 B IPv6/CGNAT outer link.
    assert_eq!(recommended_inner_mtu_for_shell(ActiveShell::None), 1_280);
    assert_eq!(recommended_inner_mtu_for_shell(ActiveShell::RawUdp), 1_197);
    assert_eq!(recommended_inner_mtu_for_shell(ActiveShell::QuicV1Mask), 1_178);
    assert_eq!(recommended_inner_mtu_for_shell(ActiveShell::Tls13Decoy), 1_150);
    assert_eq!(recommended_inner_mtu_for_shell(ActiveShell::WssCdn), 1_143);

    // 2. 64-shard horizontal ROS-safe epoch_id packing/unpacking across UniFFI.
    let encoded = encode_sharded_epoch_id(20_794, 7).expect("encode shard 7");
    assert_eq!(encoded, 469_782_842);
    let decoded = decode_sharded_epoch_id(encoded);
    assert_eq!(decoded.base_epoch_id, 20_794);
    assert_eq!(decoded.shard_id, 7);
    assert!(encode_sharded_epoch_id(20_794, 64).is_err());

    // 3. Full 32-byte BLAKE3(S_bundle) digest + live TelemetrySnapshot.effective_inner_mtu.
    let (rt, server, _decoy, bundle_bytes, _issuer, psk_hex) =
        spawn_test_server(UdpShellMode::QuicV1Mask, false);
    let digest = server_bundle_blake3_digest(bundle_bytes.clone()).expect("bundle digest");
    assert_eq!(digest.len(), 32);
    let fp = server_bundle_fingerprint(bundle_bytes.clone()).expect("bundle fp");
    assert_eq!(fp, hex_encode(&digest[..8]));

    let tunnel = MorphTunnel::new(FfiTunnelConfig {
        udp_endpoint: Some(server.udp_addr.unwrap().to_string()),
        tcp_endpoint: Some(server.tcp_addr.unwrap().to_string()),
        wss_endpoint: None,
        server_public_bundle: bundle_bytes,
        auth: FfiAuthConfig::DirectPsk { psk_hex },
        shell_preference: ShellPreference::Tls13Decoy,
        mode: VpnMode::Workflow,
        timeout_ms: 2_500,
        sni_host: "cdn.cloudflare.net".to_string(),
        wss_path: "/ws".to_string(),
        obfs_key: None,
        fallback_blind_tokens: Vec::new(),
    })
    .expect("init tunnel");

    assert!(!tunnel.strict_zero_rsa_tls());
    tunnel.set_strict_zero_rsa_tls(true);
    assert!(tunnel.strict_zero_rsa_tls());
    assert_eq!(tunnel.recommended_inner_mtu(), 1_280);
    assert_eq!(tunnel.telemetry().effective_inner_mtu, 1_280);

    let snap = tunnel.connect().expect("connect Shell 2 X25519MLKEM768");
    assert_eq!(snap.active_shell, ActiveShell::Tls13Decoy);
    assert_eq!(snap.effective_inner_mtu, 1_150);
    assert_eq!(tunnel.recommended_inner_mtu(), 1_150);

    let disc = tunnel.disconnect();
    assert_eq!(disc.effective_inner_mtu, 1_280);
    rt.block_on(server.stop());
}

#[test]
fn ffi_faz_k_inband_pq_pcs_morphology_and_multihop_mpr2() {
    use morphpq_cli::server::ServerMode;
    use morphpq_core::ShaperMode;
    use morphpq_ffi::{FfiMultiHopExitConfig, FfiShaperProfile};

    // 1. Spawn Exit node (EchoBench UDP Shell 1) and zero-TUN RelayEntry node (TCP Shell 2 + UDP Shell 1).
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("multihop ffi runtime");

    let exit_kp = Arc::new(ServerSecretSeed::generate(&mut OsRng).to_keypair());
    let exit_bundle = exit_kp.public_bundle().to_bytes();
    let exit_issuer = IssuerKeypair::generate(&mut OsRng, 20261221);
    let exit_ver = EpochVerifier::new(20261221, exit_issuer.public_key_bytes(), DEFAULT_MAX_SPENT).unwrap();
    let exit_psk = PskSecret::generate(&mut OsRng);
    let exit_psk_hex = hex_encode(exit_psk.as_bytes());

    let entry_kp = Arc::new(ServerSecretSeed::generate(&mut OsRng).to_keypair());
    let entry_bundle = entry_kp.public_bundle().to_bytes();
    let entry_issuer = IssuerKeypair::generate(&mut OsRng, 20261221);
    let entry_ver = EpochVerifier::new(20261221, entry_issuer.public_key_bytes(), DEFAULT_MAX_SPENT).unwrap();
    let entry_psk = PskSecret::generate(&mut OsRng);
    let entry_psk_hex = hex_encode(entry_psk.as_bytes());

    let (exit_srv, entry_srv, _decoy) = rt.block_on(async {
        let decoy = DecoyServerHandle::spawn(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .unwrap();
        let mut e_cfg = ServerConfig::new(exit_kp, Arc::new(Mutex::new(exit_ver)));
        e_cfg.udp_listen = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        e_cfg.udp_shell = UdpShellMode::QuicV1Mask;
        e_cfg.psk = Some(exit_psk);
        e_cfg.daita_mode = ShaperMode::InteractiveRtc;
        let exit_h = MorphServerHandle::spawn(e_cfg).await.unwrap();

        let mut r_cfg = ServerConfig::new(entry_kp, Arc::new(Mutex::new(entry_ver)));
        r_cfg.mode = ServerMode::RelayEntry;
        r_cfg.allowed_relay_exits = vec![exit_h.udp_addr.unwrap()];
        r_cfg.tcp_listen = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        r_cfg.decoy_addr = Some(decoy.addr);
        r_cfg.psk = Some(entry_psk);
        r_cfg.daita_mode = ShaperMode::InteractiveRtc;
        let entry_h = MorphServerHandle::spawn(r_cfg).await.unwrap();
        (exit_h, entry_h, decoy)
    });

    // 2. Connect FFI MorphTunnel::new_multihop (Cross-Transport TCP Shell 2 Entry -> MPR2 -> UDP Shell 1 Exit)
    let mh_tunnel = MorphTunnel::new_multihop(
        FfiTunnelConfig {
            udp_endpoint: None,
            tcp_endpoint: Some(entry_srv.tcp_addr.unwrap().to_string()),
            wss_endpoint: None,
            server_public_bundle: entry_bundle,
            auth: FfiAuthConfig::DirectPsk {
                psk_hex: entry_psk_hex,
            },
            shell_preference: ShellPreference::Tls13Decoy,
            mode: VpnMode::MaxPrivacy,
            timeout_ms: 4_000,
            sni_host: "cloudflare-ech.com".to_string(),
            wss_path: "/ws".to_string(),
            obfs_key: None,
            fallback_blind_tokens: Vec::new(),
        },
        FfiMultiHopExitConfig {
            exit_udp_endpoint: exit_srv.udp_addr.unwrap().to_string(),
            exit_public_bundle: exit_bundle,
            exit_auth: FfiAuthConfig::DirectPsk {
                psk_hex: exit_psk_hex,
            },
            exit_obfs_key: None,
            use_quic_inner_mask: true,
            isochronous_cells: true,
        },
    )
    .expect("construct multihop FFI tunnel");

    assert!(mh_tunnel.is_multihop());
    let snap0 = mh_tunnel.connect().expect("connect multihop FFI");
    assert_eq!(snap0.ratchet_epoch, 0);

    // Dual-capsule inner L3 MTU must account for TCP Shell 2 (130B) + MPR2 V4 (11B) + Inner Shell 1 (54B) = 1,085 B!
    let mh_mtu = mh_tunnel.recommended_inner_mtu();
    assert!((1_040..=1_100).contains(&mh_mtu), "unexpected multihop MTU {mh_mtu}");

    // 3. Switch live Application Morphology Profile + send hop-local MPR2 cover cell absorbed at Entry!
    mh_tunnel.set_shaper_profile(FfiShaperProfile::InteractiveRtc);
    let cov_bytes = mh_tunnel.send_hop_cover_cell().expect("send hop cover cell");
    assert!(cov_bytes >= 1_180);

    let echoed1 = mh_tunnel
        .echo_probe(b"pre-pqpcs-multihop-payload".to_vec())
        .expect("echo before PQ-PCS");
    assert_eq!(echoed1, b"pre-pqpcs-multihop-payload");
    assert!(
        entry_srv
            .stats
            .relay_cover_cells_absorbed
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1
    );

    // 4. Execute live zero-loss In-Band PQ-PCS (0x80) asymmetric ML-KEM-1024 + X25519 rekey across Multi-Hop!
    let new_epoch = mh_tunnel.trigger_pq_rekey().expect("FFI trigger_pq_rekey");
    assert!(new_epoch >= 1);
    assert_eq!(mh_tunnel.telemetry().ratchet_epoch, new_epoch);

    let echoed2 = mh_tunnel
        .echo_probe(b"post-pqpcs-quantum-healed-payload".to_vec())
        .expect("echo after PQ-PCS");
    assert_eq!(echoed2, b"post-pqpcs-quantum-healed-payload");

    mh_tunnel.disconnect();
    rt.block_on(async {
        entry_srv.stop().await;
        exit_srv.stop().await;
    });
}