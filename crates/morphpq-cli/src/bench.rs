// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-MorphPQ-Commercial

//! Reproducible localhost benchmarks for MorphPQ v1.0:
//! (a) Full `True PQ-FS` 1-RTT handshake latency over localhost UDP (p50/p95 across 20 runs)
//! (b) `XChaCha20-Poly1305` in-memory crypto microbenchmark for 1,200B packets (`Gaming` & `Balanced`)
//! (c) Shell 2 Transparent Decoy Fallback latency over localhost TCP

use crate::cli::{BenchArgs, ClientShellSelection, UdpShellMode};
use crate::client::{ClientAuth, ClientConfig, MorphClientSession};
use crate::decoy::{DecoyServerHandle, DEFAULT_DECOY_BODY};
use crate::keygen::PskSecret;
use crate::server::{MorphServerHandle, ServerConfig};
use crate::stats::{LatencySummary, ThroughputSummary};
use morphpq_auth::EpochVerifier;
use morphpq_core::arena::PacketArena;
use morphpq_core::{
    open_transport_packet, open_transport_packet_in_place, seal_transport_packet,
    seal_transport_packet_into, server_respond, verify_direct_psk, AuthPayload, ClientHandshake,
    PaddingProfile, ReplayWindow, ServerMeta, StaticServerKeypair, AUTH_MODE_DIRECT_PSK,
};
use rand_core::OsRng;
use std::hint::black_box;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub const BENCH_PACKET_PAYLOAD_BYTES: usize = 1_200;

#[derive(Debug, Clone)]
pub struct BenchReport {
    pub handshake_udp: LatencySummary,
    pub pq_resumption_single_dgram: LatencySummary,
    pub transport_seal_only: ThroughputSummary,
    pub transport_roundtrip: ThroughputSummary,
    pub transport_balanced_seal_only: ThroughputSummary,
    pub transport_balanced_roundtrip: ThroughputSummary,
    pub arena_seal_only: ThroughputSummary,
    pub arena_roundtrip: ThroughputSummary,
    pub sans_io_in_place_roundtrip: ThroughputSummary,
    pub shell4_masque_roundtrip: ThroughputSummary,
    pub pq_cohort_verify_ops_per_sec: f64,
    pub decoy_fallback: LatencySummary,
    pub shell2_handshake: LatencySummary,
}

impl BenchReport {
    pub fn format_table(&self) -> String {
        format!(
            "\
MorphPQ v1.0 Reproducible Localhost Benchmark Report
================================================================================
Suite: X25519 + ML-KEM-1024 (True PQ-FS) + XChaCha20-Poly1305 + BLAKE3 (0% RSA)
--------------------------------------------------------------------------------
(a) Full True PQ-FS 1-RTT Handshake Latency (Localhost UDP, 3+2 Frags, {} runs)
    min  : {:>8.3} ms
    p50  : {:>8.3} ms
    p95  : {:>8.3} ms
    max  : {:>8.3} ms
    mean : {:>8.3} ms

(b) XChaCha20-Poly1305 In-Memory Crypto Microbenchmark — No Socket/TUN I/O ({} x {}B packets)
    [Gaming profile] (Heap Vec<u8> baseline)
      Seal (TX encrypt)      : {:>9.2} Mbps ({:.3} Gbps) | {:>7.1} kpps ({:.3}s)
      Seal + Open + Replay   : {:>9.2} Mbps ({:.3} Gbps) | {:>7.1} kpps ({:.3}s)
    [Balanced profile] (Heap Vec<u8> baseline)
      Seal (TX encrypt)      : {:>9.2} Mbps ({:.3} Gbps) | {:>7.1} kpps ({:.3}s)
      Seal + Open + Replay   : {:>9.2} Mbps ({:.3} Gbps) | {:>7.1} kpps ({:.3}s)
    [PacketArena<64> Zero-Alloc Data Plane — 0 heap allocs/pkt]
      Arena Seal In-Place    : {:>9.2} Mbps ({:.3} Gbps) | {:>7.1} kpps ({:.3}s)
      Arena Seal+Open+Replay : {:>9.2} Mbps ({:.3} Gbps) | {:>7.1} kpps ({:.3}s)

(c) Shell 2 Transparent Decoy Fallback Latency (Foreign HTTP Probe, {} runs)
    min  : {:>8.3} ms
    p50  : {:>8.3} ms
    p95  : {:>8.3} ms
    max  : {:>8.3} ms
    mean : {:>8.3} ms

(d) Shell 2 Valid MorphPQ TLS 1.3 Knock + True PQ-FS Handshake ({} runs)
    p50  : {:>8.3} ms | p95 : {:>8.3} ms | min : {:>8.3} ms | max : {:>8.3} ms

(e) Faz S 1+1 Single-Datagram Unlinkable PQ-Resumption (1,212B -> 120B, {} runs)
    p50  : {:>8.3} ms | p95 : {:>8.3} ms | min : {:>8.3} ms | max : {:>8.3} ms

(f) Faz R/T Zero-Tokio Sans-I/O & Shell 4 HTTP/3 MASQUE Zero-Alloc Roundtrip
    Sans-I/O (#![no_std])  : {:>9.2} Mbps ({:.3} Gbps) | {:>7.1} kpps ({:.3}s)
    Shell 4 H3 MASQUE      : {:>9.2} Mbps ({:.3} Gbps) | {:>7.1} kpps ({:.3}s)

(g) Faz T CRQC-Resistant ML-DSA-87 Cohort 64B Reveal Verification (Mode 0x05)
    Edge Node Verify Rate  : {:>10.0} auths/sec (2^10 = 1,024 cohort)
================================================================================",
            self.handshake_udp.samples,
            self.handshake_udp.min_ms,
            self.handshake_udp.p50_ms,
            self.handshake_udp.p95_ms,
            self.handshake_udp.max_ms,
            self.handshake_udp.mean_ms,
            self.transport_seal_only.packets,
            self.transport_seal_only.payload_bytes_per_packet,
            self.transport_seal_only.mbps,
            self.transport_seal_only.gbps,
            self.transport_seal_only.kpps,
            self.transport_seal_only.elapsed_secs,
            self.transport_roundtrip.mbps,
            self.transport_roundtrip.gbps,
            self.transport_roundtrip.kpps,
            self.transport_roundtrip.elapsed_secs,
            self.transport_balanced_seal_only.mbps,
            self.transport_balanced_seal_only.gbps,
            self.transport_balanced_seal_only.kpps,
            self.transport_balanced_seal_only.elapsed_secs,
            self.transport_balanced_roundtrip.mbps,
            self.transport_balanced_roundtrip.gbps,
            self.transport_balanced_roundtrip.kpps,
            self.transport_balanced_roundtrip.elapsed_secs,
            self.arena_seal_only.mbps,
            self.arena_seal_only.gbps,
            self.arena_seal_only.kpps,
            self.arena_seal_only.elapsed_secs,
            self.arena_roundtrip.mbps,
            self.arena_roundtrip.gbps,
            self.arena_roundtrip.kpps,
            self.arena_roundtrip.elapsed_secs,
            self.decoy_fallback.samples,
            self.decoy_fallback.min_ms,
            self.decoy_fallback.p50_ms,
            self.decoy_fallback.p95_ms,
            self.decoy_fallback.max_ms,
            self.decoy_fallback.mean_ms,
            self.shell2_handshake.samples,
            self.shell2_handshake.p50_ms,
            self.shell2_handshake.p95_ms,
            self.shell2_handshake.min_ms,
            self.shell2_handshake.max_ms,
            self.pq_resumption_single_dgram.samples,
            self.pq_resumption_single_dgram.p50_ms,
            self.pq_resumption_single_dgram.p95_ms,
            self.pq_resumption_single_dgram.min_ms,
            self.pq_resumption_single_dgram.max_ms,
            self.sans_io_in_place_roundtrip.mbps,
            self.sans_io_in_place_roundtrip.gbps,
            self.sans_io_in_place_roundtrip.kpps,
            self.sans_io_in_place_roundtrip.elapsed_secs,
            self.shell4_masque_roundtrip.mbps,
            self.shell4_masque_roundtrip.gbps,
            self.shell4_masque_roundtrip.kpps,
            self.shell4_masque_roundtrip.elapsed_secs,
            self.pq_cohort_verify_ops_per_sec,
        )
    }
}

pub async fn run_benchmarks(args: &BenchArgs) -> Result<BenchReport, String> {
    let server_kp = Arc::new(
        StaticServerKeypair::generate(&mut OsRng)
            .map_err(|e| format!("server keygen failed: {e:?}"))?,
    );
    let psk = PskSecret::generate(&mut OsRng);

    // Spawn localhost decoy HTTP origin + MorphPQ server (UDP Shell 0 + TCP Shell 2).
    let decoy = DecoyServerHandle::spawn("127.0.0.1:0".parse().unwrap())
        .await
        .map_err(|e| format!("decoy server spawn failed: {e}"))?;

    let mut server_cfg = ServerConfig::new(
        Arc::clone(&server_kp),
        Arc::new(Mutex::new(EpochVerifier::psk_only())),
    );
    server_cfg.udp_listen = Some("127.0.0.1:0".parse().unwrap());
    server_cfg.tcp_listen = Some("127.0.0.1:0".parse().unwrap());
    server_cfg.decoy_addr = Some(decoy.addr);
    server_cfg.udp_shell = UdpShellMode::RawUdp;
    server_cfg.psk = Some(psk.clone());
    server_cfg.max_sessions = (args.handshake_runs + 64).max(256);

    let server = MorphServerHandle::spawn(server_cfg)
        .await
        .map_err(|e| format!("MorphPQ server spawn failed: {e}"))?;
    let udp_addr = server.udp_addr.unwrap();
    let tcp_addr = server.tcp_addr.unwrap();
    let bundle = server.public_bundle.clone();

    // (a) Full True PQ-FS 1-RTT Handshake Latency over localhost UDP (warmup + measured runs).
    let udp_client_cfg = ClientConfig {
        server_udp: Some(udp_addr),
        server_tcp: None,
        server_wss: None,
        server_bundle: bundle.clone(),
        obfs_key: None,
        auth: ClientAuth::DirectPsk(psk.clone()),
        shell: ClientShellSelection::Shell0RawUdp,
        profile: PaddingProfile::Gaming,
        timeout: Duration::from_secs(3),
        sni_host: "bench.morphpq.local".to_string(),
        wss_path: "/ws".to_string(),
    };

    for _ in 0..2 {
        let _ = MorphClientSession::connect(&udp_client_cfg).await?;
    }
    let mut hs_samples = Vec::with_capacity(args.handshake_runs);
    let mut resume_samples = Vec::with_capacity(args.handshake_runs);
    for _ in 0..args.handshake_runs {
        let mut sess = MorphClientSession::connect(&udp_client_cfg).await?;
        hs_samples.push(sess.handshake_duration());
        let grant = sess.request_resumption_grant().await?;
        drop(sess);
        let resumed = MorphClientSession::connect_with_resumption_grant(&udp_client_cfg, grant).await?;
        resume_samples.push(resumed.handshake_duration());
    }
    let handshake_udp = LatencySummary::from_durations(&hs_samples);
    let pq_resumption_single_dgram = LatencySummary::from_durations(&resume_samples);

    // (b) XChaCha20-Poly1305 In-Memory Crypto Microbenchmark (1200B inner packets, Heap vs Zero-Alloc PacketArena).
    let (transport_seal_only, transport_roundtrip) =
        bench_xchacha20_transport(args.throughput_packets, PaddingProfile::Gaming)?;
    let (transport_balanced_seal_only, transport_balanced_roundtrip) =
        bench_xchacha20_transport(args.throughput_packets, PaddingProfile::Balanced)?;
    let (arena_seal_only, arena_roundtrip) =
        bench_xchacha20_arena_in_place(args.throughput_packets, PaddingProfile::Gaming)?;
    let (sans_io_in_place_roundtrip, shell4_masque_roundtrip) =
        bench_sans_io_and_masque_in_place(args.throughput_packets)?;
    let pq_cohort_verify_ops_per_sec = bench_pq_cohort_verifier_ops_per_sec()?;

    // (c) Shell 2 Transparent Decoy Fallback Latency (foreign HTTP probe on Shell 2 port).
    for _ in 0..2 {
        let _ = probe_decoy_http(tcp_addr).await?;
    }
    let mut decoy_samples = Vec::with_capacity(args.decoy_runs);
    for _ in 0..args.decoy_runs {
        decoy_samples.push(probe_decoy_http(tcp_addr).await?);
    }
    let decoy_fallback = LatencySummary::from_durations(&decoy_samples);

    // (d) Shell 2 Valid MorphPQ Client Handshake Latency on the exact same TCP port.
    let shell2_cfg = ClientConfig {
        server_udp: None,
        server_tcp: Some(tcp_addr),
        server_wss: None,
        server_bundle: bundle,
        obfs_key: None,
        auth: ClientAuth::DirectPsk(psk),
        shell: ClientShellSelection::Shell2Tls13Decoy,
        profile: PaddingProfile::Gaming,
        timeout: Duration::from_secs(3),
        sni_host: "bench.morphpq.local".to_string(),
        wss_path: "/ws".to_string(),
    };
    let shell2_runs = args.decoy_runs.clamp(5, 20);
    let mut shell2_samples = Vec::with_capacity(shell2_runs);
    for _ in 0..shell2_runs {
        let sess = MorphClientSession::connect(&shell2_cfg).await?;
        shell2_samples.push(sess.handshake_duration());
    }
    let shell2_handshake = LatencySummary::from_durations(&shell2_samples);

    server.stop().await;
    decoy.stop().await;

    Ok(BenchReport {
        handshake_udp,
        pq_resumption_single_dgram,
        transport_seal_only,
        transport_roundtrip,
        transport_balanced_seal_only,
        transport_balanced_roundtrip,
        arena_seal_only,
        arena_roundtrip,
        sans_io_in_place_roundtrip,
        shell4_masque_roundtrip,
        pq_cohort_verify_ops_per_sec,
        decoy_fallback,
        shell2_handshake,
    })
}

fn bench_xchacha20_transport(
    packets: usize,
    profile: PaddingProfile,
) -> Result<(ThroughputSummary, ThroughputSummary), String> {
    let mut rng = OsRng;
    let kp = StaticServerKeypair::generate(&mut rng)
        .map_err(|e| format!("keygen failed: {e:?}"))?;
    let psk = [0x5Au8; 32];
    let auth = AuthPayload {
        auth_mode: AUTH_MODE_DIRECT_PSK,
        epoch_id: 0,
        client_ts: 1_800_000_000,
        morph_caps: 0x0F,
        credential: [0u8; 64],
        client_sender_idx: [1; 8],
    };
    let (chs, ch) =
        ClientHandshake::initiate(&mut rng, kp.public_bundle(), auth, Some(&psk), None)
            .map_err(|e| format!("initiate failed: {e:?}"))?;
    let meta = ServerMeta {
        server_session_id: [2; 8],
        assigned_tun_v4: [10, 66, 0, 2],
        assigned_tun_v6: [0; 16],
        keepalive_sec: 25,
        active_shell: 0,
        padding_profile: profile,
        rekey_mb: 512,
    };
    let (_a, sh, server_keys) =
        server_respond(&mut rng, &kp, &ch, meta, |a, h3| verify_direct_psk(&psk, a, h3))
            .map_err(|e| format!("server_respond failed: {e:?}"))?;
    let (_m, client_keys) = chs
        .finalize(&sh)
        .map_err(|e| format!("finalize failed: {e:?}"))?;

    let sid = client_keys.rotating_sid(1);
    let payload = vec![0xABu8; BENCH_PACKET_PAYLOAD_BYTES];

    // 1. Seal-only (TX) throughput.
    let mut checksum = 0u64;
    let t_seal = Instant::now();
    for ctr in 1..=(packets as u64) {
        let pkt = seal_transport_packet(
            &mut rng,
            &client_keys.tx_c2s,
            &client_keys.hp_key,
            &sid,
            ctr,
            0,
            black_box(&payload),
            profile,
        )
        .map_err(|e| format!("seal failed: {e:?}"))?;
        checksum = checksum.wrapping_add(pkt[pkt.len() - 1] as u64);
    }
    let seal_elapsed = t_seal.elapsed();
    black_box(checksum);

    // 2. Full Seal + Open + 2048-bit ReplayWindow round-trip throughput.
    let mut replay = ReplayWindow::new();
    let mut rt_checksum = 0u64;
    let t_rt = Instant::now();
    for ctr in 1..=(packets as u64) {
        let pkt = seal_transport_packet(
            &mut rng,
            &client_keys.tx_c2s,
            &client_keys.hp_key,
            &sid,
            ctr,
            0,
            black_box(&payload),
            profile,
        )
        .map_err(|e| format!("seal failed: {e:?}"))?;
        let (rx_ctr, _flags, pt) =
            open_transport_packet(&server_keys.tx_c2s, &server_keys.hp_key, &sid, &pkt)
                .map_err(|e| format!("open failed: {e:?}"))?;
        replay
            .check_and_record(rx_ctr)
            .map_err(|e| format!("replay failed: {e:?}"))?;
        rt_checksum = rt_checksum.wrapping_add(pt.len() as u64);
    }
    let rt_elapsed = t_rt.elapsed();
    black_box(rt_checksum);

    let seal_summary = ThroughputSummary::compute(packets, BENCH_PACKET_PAYLOAD_BYTES, seal_elapsed);
    let rt_summary = ThroughputSummary::compute(packets, BENCH_PACKET_PAYLOAD_BYTES, rt_elapsed);
    Ok((seal_summary, rt_summary))
}

fn bench_xchacha20_arena_in_place(
    packets: usize,
    profile: PaddingProfile,
) -> Result<(ThroughputSummary, ThroughputSummary), String> {
    let mut rng = OsRng;
    let kp = StaticServerKeypair::generate(&mut rng)
        .map_err(|e| format!("keygen failed: {e:?}"))?;
    let psk = [0x5Au8; 32];
    let auth = AuthPayload {
        auth_mode: AUTH_MODE_DIRECT_PSK,
        epoch_id: 0,
        client_ts: 1_800_000_000,
        morph_caps: 0x0F,
        credential: [0u8; 64],
        client_sender_idx: [1; 8],
    };
    let (chs, ch) =
        ClientHandshake::initiate(&mut rng, kp.public_bundle(), auth, Some(&psk), None)
            .map_err(|e| format!("initiate failed: {e:?}"))?;
    let meta = ServerMeta {
        server_session_id: [2; 8],
        assigned_tun_v4: [10, 66, 0, 2],
        assigned_tun_v6: [0; 16],
        keepalive_sec: 25,
        active_shell: 0,
        padding_profile: profile,
        rekey_mb: 512,
    };
    let (_a, sh, server_keys) =
        server_respond(&mut rng, &kp, &ch, meta, |a, h3| verify_direct_psk(&psk, a, h3))
            .map_err(|e| format!("server_respond failed: {e:?}"))?;
    let (_m, client_keys) = chs
        .finalize(&sh)
        .map_err(|e| format!("finalize failed: {e:?}"))?;

    let sid = client_keys.rotating_sid(1);
    let payload = [0xABu8; BENCH_PACKET_PAYLOAD_BYTES];
    let mut arena: PacketArena<64> = PacketArena::new();

    // 1. Zero-allocation PacketArena in-place TX seal throughput.
    let mut checksum = 0u64;
    let t_seal = Instant::now();
    for ctr in 1..=(packets as u64) {
        let slot = arena.acquire().ok_or_else(|| "arena exhausted".to_string())?;
        let buf = arena.slot_mut(slot).ok_or_else(|| "bad slot".to_string())?;
        let written = seal_transport_packet_into(
            &client_keys.tx_c2s,
            &client_keys.hp_key,
            &sid,
            ctr,
            0,
            black_box(&payload),
            profile,
            buf,
        )
        .map_err(|e| format!("arena seal failed: {e:?}"))?;
        checksum = checksum.wrapping_add(u64::from(buf[written - 1]));
        arena.mark_written(slot, written);
        let _ = arena.release(slot);
    }
    let seal_elapsed = t_seal.elapsed();
    black_box(checksum);
    let mut replay = ReplayWindow::new();
    let mut rt_checksum = 0u64;
    let t_rt = Instant::now();
    for ctr in 1..=(packets as u64) {
        let slot = arena.acquire().ok_or_else(|| "arena exhausted".to_string())?;
        let buf = arena.slot_mut(slot).ok_or_else(|| "bad slot".to_string())?;
        let written = seal_transport_packet_into(
            &client_keys.tx_c2s,
            &client_keys.hp_key,
            &sid,
            ctr,
            0,
            black_box(&payload),
            profile,
            buf,
        )
        .map_err(|e| format!("arena seal failed: {e:?}"))?;
        let pt_len = open_transport_packet_in_place(
            &server_keys.tx_c2s, &server_keys.hp_key, &sid,
            &mut buf[..written], Some(&mut replay),
        )
        .map_err(|e| format!("arena open failed: {e:?}"))?
        .2.len();
        rt_checksum = rt_checksum.wrapping_add(pt_len as u64);
        arena.mark_written(slot, written);
        let _ = arena.release(slot);
    }
    let rt_elapsed = t_rt.elapsed();
    black_box(rt_checksum);

    let seal_summary = ThroughputSummary::compute(packets, BENCH_PACKET_PAYLOAD_BYTES, seal_elapsed);
    let rt_summary = ThroughputSummary::compute(packets, BENCH_PACKET_PAYLOAD_BYTES, rt_elapsed);
    Ok((seal_summary, rt_summary))
}

async fn probe_decoy_http(target: std::net::SocketAddr) -> Result<Duration, String> {
    let started = Instant::now();
    let mut stream = TcpStream::connect(target)
        .await
        .map_err(|e| format!("decoy probe connect failed: {e}"))?;
    let _ = stream.set_nodelay(true);
    let req = b"GET / HTTP/1.1\r\nHost: decoy.morphpq.local\r\nConnection: close\r\n\r\n";
    stream
        .write_all(req)
        .await
        .map_err(|e| format!("decoy probe write failed: {e}"))?;
    let mut resp = Vec::with_capacity(512);
    stream
        .read_to_end(&mut resp)
        .await
        .map_err(|e| format!("decoy probe read failed: {e}"))?;
    let elapsed = started.elapsed();

    let text = String::from_utf8_lossy(&resp);
    if !text.starts_with("HTTP/1.1 200 OK") || !text.contains(DEFAULT_DECOY_BODY) {
        return Err(format!("unexpected decoy HTTP response: {text:?}"));
    }
    Ok(elapsed)
}

fn bench_sans_io_and_masque_in_place(
    packets: usize,
) -> Result<(ThroughputSummary, ThroughputSummary), String> {
    use morphpq_core::{SansIoClient, SansIoDecapEvent, SansIoServerSession, ShaperMode};
    use morphpq_wire::{H3MasqueDatagramCodec, ObfsKey, QuicV1Mask};

    let mut rng = OsRng;
    let kp = StaticServerKeypair::generate(&mut rng)
        .map_err(|e| format!("keygen failed: {e:?}"))?;
    let bundle = kp.public_bundle();
    let psk = [0x7Bu8; 32];
    let auth = AuthPayload {
        auth_mode: AUTH_MODE_DIRECT_PSK,
        epoch_id: 0,
        client_ts: 1_800_000_000,
        morph_caps: AuthPayload::encode_morph_caps_for_shell(1, PaddingProfile::Gaming)
            .map_err(|e| format!("caps failed: {e:?}"))?,
        credential: [0u8; 64],
        client_sender_idx: [9; 8],
    };
    let (mut c_engine, ch_frags) = SansIoClient::initiate(
        &mut rng,
        bundle.clone(),
        auth,
        Some(&psk),
        None,
        PaddingProfile::Gaming,
        ShaperMode::Off,
    )
    .map_err(|e| format!("sans_io initiate failed: {e:?}"))?;

    let mut s_ring = morphpq_wire::ReassemblyRing::for_server(&bundle);
    let mut ch_full = None;
    let mut hid = [0u8; 8];
    for f in &ch_frags {
        if let Some(done) = s_ring
            .insert(f)
            .map_err(|e| format!("reassemble failed: {e:?}"))?
        {
            hid = done.handshake_id;
            ch_full = Some(done.payload);
        }
    }
    let meta = ServerMeta {
        server_session_id: [4; 8],
        assigned_tun_v4: [10, 66, 1, 2],
        assigned_tun_v6: [0; 16],
        keepalive_sec: 25,
        active_shell: 1,
        padding_profile: PaddingProfile::Gaming,
        rekey_mb: 512,
    };
    let (_rx_auth, sh_bytes, s_keys) =
        server_respond(&mut rng, &kp, &ch_full.unwrap(), meta, |a, h3| {
            verify_direct_psk(&psk, a, h3)
        })
        .map_err(|e| format!("server_respond failed: {e:?}"))?;
    let mut s_engine =
        SansIoServerSession::from_established(s_keys, PaddingProfile::Gaming, ShaperMode::Off, 0);
    let sh_frags = morphpq_core::fragment_handshake_with_rng(
        &mut rng,
        &bundle,
        morphpq_core::WIRE_SERVER_FRAG,
        &hid,
        &sh_bytes,
        morphpq_core::SERVER_FRAG_COUNT,
    )
    .map_err(|e| format!("frag sh failed: {e:?}"))?;
    for sf in &sh_frags {
        let _ = c_engine
            .ingest_handshake_frame(sf, 0)
            .map_err(|e| format!("ingest sh failed: {e:?}"))?;
    }
    if !c_engine.is_established() {
        return Err("SansIoClient failed to establish".to_string());
    }

    // 1. Zero-Tokio `#![no_std]` Sans-I/O in-place roundtrip (`encapsulate_in_place` + `decapsulate_uplink_in_place`):
    let mut buf = [0u8; 2_048];
    let payload = [0x5Cu8; BENCH_PACKET_PAYLOAD_BYTES];
    let sid_epoch = 1_800_000_000 / 60;
    let mut acc = 0u64;
    let t_sans = Instant::now();
    for i in 0..packets {
        let now_ms = (i as u64) / 64;
        let wire_len = c_engine
            .encapsulate_in_place(black_box(&payload), 0, sid_epoch, now_ms, &mut buf)
            .map_err(|e| format!("sans_io encaps failed: {e:?}"))?;
        match s_engine
            .decapsulate_uplink_in_place(&mut rng, &mut buf[..wire_len], sid_epoch, now_ms, None)
            .map_err(|e| format!("sans_io decaps failed: {e:?}"))?
        {
            SansIoDecapEvent::L3Packet { payload: pt, .. } => {
                acc = acc.wrapping_add(pt.len() as u64);
            }
            _ => return Err("unexpected non-L3 Sans-I/O event".to_string()),
        }
    }
    let sans_elapsed = t_sans.elapsed();
    black_box(acc);

    // 2. Shell 4 HTTP/3 MASQUE (`H3MasqueDatagramCodec` over `QuicV1Mask`) zero-alloc roundtrip:
    let obfs = ObfsKey::from_bytes([0x44u8; 32]);
    let qmask = QuicV1Mask::with_obfs_key(&bundle, &obfs);
    let masque = H3MasqueDatagramCodec::new(qmask, 0)
        .map_err(|e| format!("masque init failed: {e:?}"))?;
    let dcid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let mut scratch_h3 = [0u8; 1_500];
    let mut out_wire = [0u8; 1_600];
    let mut m_acc = 0u64;
    let t_masque = Instant::now();
    for _ in 0..packets {
        let wlen = masque
            .wrap_with_dcid_into(&dcid, black_box(&payload), &mut scratch_h3, &mut out_wire)
            .map_err(|e| format!("masque wrap failed: {e:?}"))?;
        let (_rx_dcid, rx_pt) = masque
            .unwrap_server_in_place(&mut out_wire[..wlen])
            .map_err(|e| format!("masque unwrap failed: {e:?}"))?;
        m_acc = m_acc.wrapping_add(rx_pt.len() as u64);
    }
    let masque_elapsed = t_masque.elapsed();
    black_box(m_acc);

    Ok((
        ThroughputSummary::compute(packets, BENCH_PACKET_PAYLOAD_BYTES, sans_elapsed),
        ThroughputSummary::compute(packets, BENCH_PACKET_PAYLOAD_BYTES, masque_elapsed),
    ))
}

fn bench_pq_cohort_verifier_ops_per_sec() -> Result<f64, String> {
    use morphpq_auth::{
        PqClientCommitmentSecret, PqCohortIssuerKeypair, PqCohortVerifier, PqSubscriberPass,
        AUTH_MODE_PQ_COHORT_PASS,
    };

    let mut rng = OsRng;
    let issuer = PqCohortIssuerKeypair::generate(&mut rng)
        .map_err(|e| format!("mldsa87 keygen failed: {e:?}"))?;
    let epoch_id = 99_001u32;
    let digest = [0x37u8; 32];
    let cohort_size = 1_024usize; // 2^10 anonymous subscribers
    let mut secrets = Vec::with_capacity(cohort_size);
    let mut commits = Vec::with_capacity(cohort_size);
    for _ in 0..cohort_size {
        let (sec, c) = PqClientCommitmentSecret::generate(&mut rng, epoch_id, digest);
        secrets.push(sec);
        commits.push(c);
    }
    let (cohort_bundle, paths) = issuer
        .sign_cohort(&mut rng, epoch_id, digest, commits)
        .map_err(|e| format!("sign_cohort failed: {e:?}"))?;
    let mut verifier =
        PqCohortVerifier::new(issuer.public_key_bytes(), digest, cohort_size + 64)
            .map_err(|e| format!("verifier init failed: {e:?}"))?;
    verifier
        .register_cohort(cohort_bundle.clone())
        .map_err(|e| format!("register_cohort failed: {e:?}"))?;

    let now = 1_800_000_200u64;
    let mut payloads = Vec::with_capacity(cohort_size);
    for (idx, sec) in secrets.into_iter().enumerate() {
        let pass = PqSubscriberPass::assemble_and_verify(
            sec,
            issuer.public_key_bytes(),
            idx as u16,
            cohort_bundle.merkle_root,
            cohort_bundle.mldsa87_sig,
            paths[idx].clone(),
        )
        .map_err(|e| format!("assemble_and_verify failed: {e:?}"))?;
        payloads.push(AuthPayload {
            auth_mode: AUTH_MODE_PQ_COHORT_PASS,
            epoch_id,
            client_ts: now,
            morph_caps: AuthPayload::encode_morph_caps_for_shell(1, PaddingProfile::Gaming)
                .unwrap(),
            credential: pass.to_compact_credential(),
            client_sender_idx: [0u8; 8],
        });
    }

    let t0 = Instant::now();
    for auth in &payloads {
        verifier
            .verify_auth_payload(black_box(auth), now + 1)
            .map_err(|e| format!("verify_auth_payload failed: {e:?}"))?;
    }
    let secs = t0.elapsed().as_secs_f64().max(1e-9);
    Ok((cohort_size as f64) / secs)
}
