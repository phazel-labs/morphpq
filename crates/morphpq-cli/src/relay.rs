// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-MorphPQ-Commercial

//! Protocol-Native Zero-Trust `64`-Sharded Isochronous Multi-Hop Relay (`MorphPQ-Relay v2`,
//! `Faz C.2` + `Faz I`, `CAT-04`, `CAT-10`).
//!
//! Architectural Guarantees (`Entry != Exit`):
//! - Outer relay frames are dispatched **exclusively** via the AEAD-authenticated
//!   [`morphpq_core::FRAME_FLAG_RELAY`] (`0x04`) flag and `MPR2` (`0xA2`) cells (`0%` in-band
//!   `0x4D` IPv4 `IHL=13` version-nibble collision risk).
//! - `RelaySessionManager` partitions active relay bindings across [`RELAY_SHARD_COUNT`] (`64`)
//!   independent shard locks (`splitmix64(session_key) & 63`), eliminating single-`Mutex`
//!   contention across `1..=64` data-plane workers while bounding global FDs via `AtomicUsize`
//!   and opportunistic per-shard idle reaping.
//! - Absorbs `RELAY_CELL_FLAG_COVER` (`0x01`) hop-local cover cells at `Entry` (`0` egress to
//!   `Exit`) and supports optional `4 ms` isochronous quantum pacing (`Entry -> Exit`) + constant
//!   `1,177 B` (`1,180 B` outer inner-frame) cell quantization to defeat `1:1` Tier-1 ISP packet
//!   count, size, and microsecond arrival-time correlation.

use morphpq_core::{
    decode_relay_cell, encode_relay_cell_into, RelayEndpoint, ISOCHRONOUS_RELAY_CELL_LEN,
    LEGACY_MPR1_MAGIC, MAX_RELAY_INNER_DATAGRAM_LEN, RELAY_CELL_V4_HDR_LEN, RELAY_CELL_V6_HDR_LEN,
};
use morphpq_wire::ShellId;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch, Notify};
use tokio::task::JoinHandle;

/// Legacy v1 magic re-exported for backwards-compatible unit assertions inside `FRAME_FLAG_RELAY`.
pub const RELAY_CAPSULE_MAGIC: [u8; 4] = LEGACY_MPR1_MAGIC;
pub const RELAY_HDR_V4_LEN: usize = RELAY_CELL_V4_HDR_LEN;
pub const RELAY_HDR_V6_LEN: usize = RELAY_CELL_V6_HDR_LEN;
pub const MAX_RELAY_DATAGRAM_LEN: usize = MAX_RELAY_INNER_DATAGRAM_LEN;

/// Lock-free shard fan-out matching `SESSION_SHARD_COUNT` (`64`, power of two).
pub const RELAY_SHARD_COUNT: usize = 64;
pub const MAX_RELAY_BINDINGS: usize = 4_096;
pub const RELAY_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// Default micro-window quantum grid (`4,000 us` = `4 ms`) applied on `Entry -> Exit` forwarding
/// when `isochronous_pacing` is active (`--daita paranoid | interactive-rtc | http3-stream | isochronous`).
pub const ISOCHRONOUS_MICRO_WINDOW_US: u64 = 4_000;
/// Bounded per-binding non-blocking burst queue capacity (`C53-05`: prevents inline worker stalls).
const MAX_PACING_BURST_QUEUE: usize = 512;
/// Maximum queued cells flushed per quantum tick (`64 * 1,200 B / 1..4 ms` = `153..614 Mbps` per binding).
const PACING_DRAIN_BATCH: usize = 64;
/// Quiet gap (`12 ms`) after a downlink return cell before emitting burst-tail `RELAY_CELL_FLAG_COVER` cells.
const RETURN_COVER_QUIET_GAP_US: u64 = 12_000;
/// Active burst-tail window (`250 ms`) for downlink packet-count decorrelation cover cells.
const RETURN_COVER_TAIL_WINDOW_US: u64 = 250_000;
/// Maximum synthetic return hop-cover cells injected per quiet burst tail (bounded bandwidth overhead).
const MAX_TAIL_COVER_CELLS_PER_BURST: u32 = 4;

#[inline]
pub fn socket_to_relay_endpoint(addr: SocketAddr) -> RelayEndpoint {
    match addr {
        SocketAddr::V4(v4) => RelayEndpoint::V4 {
            ip: v4.ip().octets(),
            port: v4.port(),
        },
        SocketAddr::V6(v6) => RelayEndpoint::V6 {
            ip: v6.ip().octets(),
            port: v6.port(),
        },
    }
}

#[inline]
pub fn relay_endpoint_to_socket(ep: RelayEndpoint) -> SocketAddr {
    match ep {
        RelayEndpoint::V4 { ip, port } => SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port),
        RelayEndpoint::V6 { ip, port } => SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), port),
    }
}

/// Compute the effective inner L3 MTU for a double-encapsulated `Client -> Entry -> Exit` tunnel
/// over a `1,280 B` IPv6/5G outer link (`[DISC-22]`, `CAT-10`).
pub const fn recommended_multihop_inner_mtu(
    outer_shell: ShellId,
    inner_shell: ShellId,
    exit_is_ipv6: bool,
) -> u16 {
    let outer_overhead: u16 = match outer_shell {
        ShellId::RawUdp => 48 + 35,
        ShellId::QuicV1Mask => 48 + 54,
        ShellId::Tls13Decoy => 68 + 62,
        ShellId::WssCdn => 68 + 69,
        ShellId::H3Masque => 48 + 59,
    };
    let capsule_hdr: u16 = if exit_is_ipv6 {
        RELAY_HDR_V6_LEN as u16
    } else {
        RELAY_HDR_V4_LEN as u16
    };
    let inner_overhead: u16 = match inner_shell {
        ShellId::RawUdp => 35,
        ShellId::QuicV1Mask => 54,
        ShellId::Tls13Decoy => 62,
        ShellId::WssCdn => 69,
        ShellId::H3Masque => 59,
    };
    1_280u16
        .saturating_sub(outer_overhead)
        .saturating_sub(capsule_hdr)
        .saturating_sub(inner_overhead)
}

/// Validate `--allow-relay-exit` endpoints against SSRF / metadata / link-local / private egress abuse (`Faz P1` `M-12`).
pub fn validate_allowed_relay_exits(
    exits: &[SocketAddr],
    allow_private_egress: bool,
) -> Result<(), String> {
    for addr in exits {
        if addr.port() == 0 || addr.ip().is_unspecified() || addr.ip().is_multicast() {
            return Err(format!(
                "forbidden --allow-relay-exit '{addr}': unspecified, port 0, or multicast address"
            ));
        }
        match addr.ip() {
            IpAddr::V4(v4) => {
                let oct = v4.octets();
                let is_link_local_or_bcast = oct[0] == 169 && oct[1] == 254 || v4.is_broadcast();
                if is_link_local_or_bcast {
                    return Err(format!(
                        "forbidden --allow-relay-exit '{addr}': link-local/metadata or broadcast IPv4"
                    ));
                }
                let is_rfc1918_or_cgnat = v4.is_private() || (oct[0] == 100 && (oct[1] & 0xC0) == 64);
                if is_rfc1918_or_cgnat && !allow_private_egress {
                    return Err(format!(
                        "private/CGNAT --allow-relay-exit '{addr}' requires --allow-private-egress"
                    ));
                }
            }
            IpAddr::V6(v6) => {
                let seg0 = v6.segments()[0];
                let is_link_local = (seg0 & 0xffc0) == 0xfe80;
                if is_link_local {
                    return Err(format!(
                        "forbidden --allow-relay-exit '{addr}': link-local IPv6"
                    ));
                }
                let is_ula = (seg0 & 0xfe00) == 0xfc00;
                if is_ula && !allow_private_egress {
                    return Err(format!(
                        "ULA --allow-relay-exit '{addr}' requires --allow-private-egress"
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Encode `(exit_addr, inner_datagram)` into an `MPR2` (`0xA2`) relay cell with configurable
/// constant-envelope `1,177 B` quantization (`isochronous`) and hop-local cover bit (`is_cover`).
pub fn encode_relay_capsule_ex(
    exit_addr: SocketAddr,
    inner_datagram: &[u8],
    isochronous: bool,
    is_cover: bool,
) -> Result<Vec<u8>, &'static str> {
    let ep = socket_to_relay_endpoint(exit_addr);
    let max_out = (ep.header_len() + inner_datagram.len()).max(ISOCHRONOUS_RELAY_CELL_LEN);
    let mut out = vec![0u8; max_out];
    let written = encode_relay_cell_into(ep, inner_datagram, isochronous, is_cover, &mut out)
        .map_err(|_| "invalid relay cell datagram length")?;
    out.truncate(written);
    Ok(out)
}

/// Encode a standard non-cover `MPR2` relay capsule (`isochronous = false`).
pub fn encode_relay_capsule(
    exit_addr: SocketAddr,
    inner_datagram: &[u8],
) -> Result<Vec<u8>, &'static str> {
    encode_relay_capsule_ex(exit_addr, inner_datagram, false, false)
}

/// Decode an authenticated [`morphpq_core::FRAME_FLAG_RELAY`] payload into `(exit_addr, is_cover, inner_datagram)`.
pub fn decode_relay_capsule_ex(capsule: &[u8]) -> Result<(SocketAddr, bool, &[u8]), &'static str> {
    let dec = decode_relay_cell(capsule).map_err(|_| "invalid MPR2/MPR1 relay cell")?;
    Ok((
        relay_endpoint_to_socket(dec.endpoint),
        dec.is_cover,
        dec.inner_datagram,
    ))
}

/// Decode a data-carrying (`!is_cover`) relay capsule into `(exit_addr, inner_datagram)`.
pub fn decode_relay_capsule(capsule: &[u8]) -> Result<(SocketAddr, &[u8]), &'static str> {
    let (addr, is_cover, inner) = decode_relay_capsule_ex(capsule)?;
    if is_cover || inner.is_empty() {
        return Err("hop-cover relay cell carries no inner datagram");
    }
    Ok((addr, inner))
}

/// Zero-allocation direct UDP downlink return sealer bypassing shared `mpsc` channels (`Faz P` `C53-05`).
pub trait DirectUdpRelaySink: Send + Sync {
    /// Seal `capsule` (`FRAME_FLAG_RELAY`) into `raw_scratch` and wrap outer Shell 0/1 into `wire_out`.
    fn seal_relay_return_into(
        &self,
        session_id: u64,
        capsule: &[u8],
        raw_scratch: &mut [u8],
        wire_out: &mut [u8],
    ) -> Option<(SocketAddr, usize)>;

    /// Worker-owned `UdpSocket` used to transmit return cells directly without cross-task queueing.
    fn udp_socket(&self) -> &UdpSocket;

    /// Update telemetry counters and emit optional DAITA chaff bursts for real (`!is_cover`) cells.
    fn on_relay_return_sent(&self, session_id: u64, capsule_len: usize, is_cover: bool);
}

/// Downlink return sink for an `Exit -> Entry -> Client` relay response capsule.
#[derive(Clone)]
pub enum RelayReplySink {
    Udp {
        session_id: u64,
        tx: mpsc::Sender<(u64, Vec<u8>)>,
    },
    UdpDirect {
        session_id: u64,
        sink: Arc<dyn DirectUdpRelaySink>,
    },
    Tcp(mpsc::Sender<Vec<u8>>),
}

struct RelayReturnCoverState {
    last_real_return_us: AtomicU64,
    last_cover_emit_us: AtomicU64,
    remaining_tail_cells: AtomicU32,
}

impl RelayReturnCoverState {
    const fn new() -> Self {
        Self {
            last_real_return_us: AtomicU64::new(0),
            last_cover_emit_us: AtomicU64::new(0),
            remaining_tail_cells: AtomicU32::new(0),
        }
    }
}

struct RelayBinding {
    exit_addr: SocketAddr,
    sock: Arc<UdpSocket>,
    uplink_queue: Arc<Mutex<VecDeque<Vec<u8>>>>,
    uplink_notify: Arc<Notify>,
    last_active_secs: Arc<AtomicU64>,
    reader_task: JoinHandle<()>,
    pacer_task: JoinHandle<()>,
}

impl RelayBinding {
    fn abort_tasks(&self) {
        self.reader_task.abort();
        self.pacer_task.abort();
    }
}

struct RelayShard {
    map: Mutex<HashMap<u64, Arc<RelayBinding>>>,
}

impl RelayShard {
    fn new() -> Self {
        Self {
            map: Mutex::new(HashMap::new()),
        }
    }
}

#[inline]
const fn relay_shard_idx(session_key: u64) -> usize {
    let mut z = session_key.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    ((z ^ (z >> 31)) as usize) & (RELAY_SHARD_COUNT - 1)
}

/// Outcome of processing an authenticated `FRAME_FLAG_RELAY` cell on an `Entry` node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayForwardOutcome {
    /// Forwarded (or enqueued into the non-blocking isochronous pacing wheel) for pinned `Exit`.
    ForwardedToExit,
    /// Absorbed `RELAY_CELL_FLAG_COVER` hop-local cover cell at `Entry` (`0` egress packets).
    AbsorbedHopCover,
}

/// `64`-Sharded Zero-Trust userspace relay manager for `Entry` nodes (`Faz I` + `Faz P` `C53-05`).
pub struct RelaySessionManager {
    allowed_exits: Arc<Vec<SocketAddr>>,
    shards: Arc<[RelayShard; RELAY_SHARD_COUNT]>,
    total_bindings: Arc<AtomicUsize>,
    isochronous_return: Arc<AtomicBool>,
    pacing_quantum_us: Arc<AtomicU64>,
    pub cover_cells_absorbed: AtomicU64,
    pub cover_cells_emitted: Arc<AtomicU64>,
    epoch: Instant,
    shutdown_rx: watch::Receiver<bool>,
}

impl RelaySessionManager {
    pub fn new(allowed_exits: Vec<SocketAddr>, shutdown_rx: watch::Receiver<bool>) -> Self {
        Self {
            allowed_exits: Arc::new(allowed_exits),
            shards: Arc::new(std::array::from_fn(|_| RelayShard::new())),
            total_bindings: Arc::new(AtomicUsize::new(0)),
            isochronous_return: Arc::new(AtomicBool::new(false)),
            pacing_quantum_us: Arc::new(AtomicU64::new(0)),
            cover_cells_absorbed: AtomicU64::new(0),
            cover_cells_emitted: Arc::new(AtomicU64::new(0)),
            epoch: Instant::now(),
            shutdown_rx,
        }
    }

    /// Enable constant-envelope `1,177 B` return cells, non-blocking `quantum_us` (`<= 8_000 us`)
    /// departure pacing wheel, and active burst-tail `RELAY_CELL_FLAG_COVER` downlink cover cells.
    pub fn set_isochronous_correlation_shield(&self, enabled: bool, quantum_us: u64) {
        self.isochronous_return.store(enabled, Ordering::Relaxed);
        let clamped = if enabled { quantum_us.min(8_000) } else { 0 };
        self.pacing_quantum_us.store(clamped, Ordering::Relaxed);
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        !self.allowed_exits.is_empty()
    }

    #[inline]
    pub fn active_bindings(&self) -> usize {
        self.total_bindings.load(Ordering::Relaxed)
    }

    pub fn remove_session(&self, session_key: u64) {
        let idx = relay_shard_idx(session_key);
        if let Ok(mut guard) = self.shards[idx].map.lock() {
            if let Some(binding) = guard.remove(&session_key) {
                self.total_bindings.fetch_sub(1, Ordering::Relaxed);
                binding.abort_tasks();
            }
        }
    }

    fn reap_expired_in_shard(&self, idx: usize, now_secs: u64) {
        let idle_limit = RELAY_IDLE_TIMEOUT.as_secs();
        if let Ok(mut guard) = self.shards[idx].map.lock() {
            let before = guard.len();
            guard.retain(|_, b| {
                let expired =
                    now_secs.saturating_sub(b.last_active_secs.load(Ordering::Relaxed)) >= idle_limit;
                if expired {
                    b.abort_tasks();
                }
                !expired
            });
            let removed = before.saturating_sub(guard.len());
            if removed > 0 {
                self.total_bindings.fetch_sub(removed, Ordering::Relaxed);
            }
        }
    }

    /// Decode an authenticated `FRAME_FLAG_RELAY` cell, absorb hop-local cover cells in `O(1)`
    /// without touching `Exit`, or enqueue/forward real inner datagrams to the pinned `Exit`
    /// with zero inline `sleep` stalls on the caller worker (`Faz P` `C53-05`).
    pub async fn process_relay_cell(
        &self,
        session_key: u64,
        cell_payload: &[u8],
        reply_sink: RelayReplySink,
    ) -> Result<RelayForwardOutcome, &'static str> {
        let (exit_addr, is_cover, inner_datagram) = decode_relay_capsule_ex(cell_payload)?;
        if !self.allowed_exits.contains(&exit_addr) {
            return Err("exit endpoint not in allowed_relay_exits");
        }
        if is_cover {
            self.cover_cells_absorbed.fetch_add(1, Ordering::Relaxed);
            return Ok(RelayForwardOutcome::AbsorbedHopCover);
        }
        self.forward_to_exit(session_key, exit_addr, inner_datagram, reply_sink)
            .await?;
        Ok(RelayForwardOutcome::ForwardedToExit)
    }

    pub async fn forward_to_exit(
        &self,
        session_key: u64,
        exit_addr: SocketAddr,
        inner_datagram: &[u8],
        reply_sink: RelayReplySink,
    ) -> Result<(), &'static str> {
        if !self.allowed_exits.contains(&exit_addr) {
            return Err("exit endpoint not in allowed_relay_exits");
        }
        if inner_datagram.is_empty() || inner_datagram.len() > MAX_RELAY_DATAGRAM_LEN {
            return Err("invalid inner datagram size");
        }
        let now_secs = self.epoch.elapsed().as_secs();
        let idx = relay_shard_idx(session_key);
        let existing = self.shards[idx]
            .map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&session_key)
            .cloned();
        let binding = match existing {
            Some(b) => {
                if b.exit_addr != exit_addr {
                    return Err("relay session pinned to initial exit endpoint");
                }
                b.last_active_secs.store(now_secs, Ordering::Relaxed);
                b
            }
            None => {
                self.get_or_create_binding(idx, session_key, exit_addr, reply_sink, now_secs)
                    .await?
            }
        };

        let quantum_us = self.pacing_quantum_us.load(Ordering::Relaxed);
        if quantum_us >= 500 {
            let overflow_immediate = {
                let mut q = binding
                    .uplink_queue
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let evicted = if q.len() >= MAX_PACING_BURST_QUEUE {
                    q.pop_front()
                } else {
                    None
                };
                q.push_back(inner_datagram.to_vec());
                evicted
            };
            binding.uplink_notify.notify_one();
            if let Some(head_pkt) = overflow_immediate {
                let _ = binding.sock.send_to(&head_pkt, exit_addr).await;
            }
            Ok(())
        } else {
            binding
                .sock
                .send_to(inner_datagram, exit_addr)
                .await
                .map_err(|_| "relay exit UDP send failed")?;
            Ok(())
        }
    }

    async fn get_or_create_binding(
        &self,
        idx: usize,
        session_key: u64,
        exit_addr: SocketAddr,
        reply_sink: RelayReplySink,
        now_secs: u64,
    ) -> Result<Arc<RelayBinding>, &'static str> {
        if self.total_bindings.load(Ordering::Relaxed) >= MAX_RELAY_BINDINGS {
            self.reap_expired_in_shard(idx, now_secs);
            if self.total_bindings.load(Ordering::Relaxed) >= MAX_RELAY_BINDINGS {
                return Err("relay binding table full");
            }
        }
        let bind_addr: SocketAddr = if exit_addr.is_ipv6() {
            ([0u16; 8], 0).into()
        } else {
            ([0u8; 4], 0).into()
        };
        let new_sock = Arc::new(
            UdpSocket::bind(bind_addr)
                .await
                .map_err(|_| "ephemeral relay UDP bind failed")?,
        );
        let mut guard = self.shards[idx]
            .map
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(raced) = guard.get(&session_key) {
            if raced.exit_addr != exit_addr {
                return Err("relay session pinned to initial exit endpoint");
            }
            raced.last_active_secs.store(now_secs, Ordering::Relaxed);
            return Ok(Arc::clone(raced));
        }
        if self.total_bindings.load(Ordering::Relaxed) >= MAX_RELAY_BINDINGS {
            return Err("relay binding table full");
        }
        self.total_bindings.fetch_add(1, Ordering::Relaxed);
        let last_active = Arc::new(AtomicU64::new(now_secs));
        let uplink_queue = Arc::new(Mutex::new(VecDeque::with_capacity(64)));
        let uplink_notify = Arc::new(Notify::new());
        let cover_state = Arc::new(RelayReturnCoverState::new());

        let pacer_task = spawn_relay_pacer(
            exit_addr,
            Arc::clone(&new_sock),
            Arc::clone(&uplink_queue),
            Arc::clone(&uplink_notify),
            Arc::clone(&self.pacing_quantum_us),
            Arc::clone(&self.isochronous_return),
            Arc::clone(&cover_state),
            Arc::clone(&self.cover_cells_emitted),
            self.epoch,
            reply_sink.clone(),
            self.shutdown_rx.clone(),
        );
        let reader_task = spawn_relay_return_reader(
            idx,
            session_key,
            exit_addr,
            Arc::clone(&new_sock),
            Arc::clone(&last_active),
            self.epoch,
            reply_sink,
            Arc::clone(&self.shards),
            Arc::clone(&self.total_bindings),
            Arc::clone(&self.isochronous_return),
            cover_state,
            self.shutdown_rx.clone(),
        );
        let binding = Arc::new(RelayBinding {
            exit_addr,
            sock: Arc::clone(&new_sock),
            uplink_queue,
            uplink_notify,
            last_active_secs: last_active,
            reader_task,
            pacer_task,
        });
        guard.insert(session_key, Arc::clone(&binding));
        Ok(binding)
    }
}

async fn deliver_return_capsule(
    reply_sink: &RelayReplySink,
    capsule: &[u8],
    is_cover: bool,
    raw_scratch: &mut [u8; 2_048],
    wire_scratch: &mut [u8; 2_048],
) -> bool {
    match reply_sink {
        RelayReplySink::UdpDirect { session_id, sink } => {
            if let Some((peer_addr, wire_len)) =
                sink.seal_relay_return_into(*session_id, capsule, raw_scratch, wire_scratch)
            {
                if sink
                    .udp_socket()
                    .send_to(&wire_scratch[..wire_len], peer_addr)
                    .await
                    .is_ok()
                {
                    sink.on_relay_return_sent(*session_id, capsule.len(), is_cover);
                }
            }
            true
        }
        RelayReplySink::Udp { session_id, tx } => {
            let _ = tx.try_send((*session_id, capsule.to_vec()));
            !tx.is_closed()
        }
        RelayReplySink::Tcp(tx) => !(tx.try_send(capsule.to_vec()).is_err() && tx.is_closed()),
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_relay_pacer(
    pinned_exit_addr: SocketAddr,
    sock_tx: Arc<UdpSocket>,
    uplink_queue: Arc<Mutex<VecDeque<Vec<u8>>>>,
    uplink_notify: Arc<Notify>,
    pacing_quantum_us: Arc<AtomicU64>,
    isochronous_return: Arc<AtomicBool>,
    cover_state: Arc<RelayReturnCoverState>,
    cover_cells_emitted: Arc<AtomicU64>,
    epoch: Instant,
    reply_sink: RelayReplySink,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let ep = socket_to_relay_endpoint(pinned_exit_addr);
        let mut cover_capsule = [0u8; ISOCHRONOUS_RELAY_CELL_LEN];
        let cover_len = encode_relay_cell_into(ep, &[], true, true, &mut cover_capsule)
            .unwrap_or(ISOCHRONOUS_RELAY_CELL_LEN);
        let mut raw_scratch = [0u8; 2_048];
        let mut wire_scratch = [0u8; 2_048];
        let mut batch = Vec::with_capacity(PACING_DRAIN_BATCH);

        loop {
            let q_us = pacing_quantum_us.load(Ordering::Relaxed);
            let has_tail_cover = cover_state.remaining_tail_cells.load(Ordering::Relaxed) > 0
                && isochronous_return.load(Ordering::Relaxed);
            let has_queued = uplink_queue
                .lock()
                .map(|g| !g.is_empty())
                .unwrap_or(false);

            if !has_queued && !has_tail_cover {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = uplink_notify.notified() => {}
                }
            }

            let step_us = q_us.clamp(1_000, 8_000);
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = tokio::time::sleep(Duration::from_micros(step_us)) => {}
            }

            batch.clear();
            {
                let mut g = uplink_queue.lock().unwrap_or_else(|e| e.into_inner());
                for _ in 0..PACING_DRAIN_BATCH {
                    let Some(pkt) = g.pop_front() else {
                        break;
                    };
                    batch.push(pkt);
                }
            }
            for pkt in batch.drain(..) {
                let _ = sock_tx.send_to(&pkt, pinned_exit_addr).await;
            }

            if isochronous_return.load(Ordering::Relaxed) {
                let rem = cover_state.remaining_tail_cells.load(Ordering::Relaxed);
                if rem > 0 {
                    let now_us = epoch.elapsed().as_micros() as u64;
                    let last_real = cover_state.last_real_return_us.load(Ordering::Relaxed);
                    let last_cov = cover_state.last_cover_emit_us.load(Ordering::Relaxed);
                    let since_real = now_us.saturating_sub(last_real);
                    let since_cov = now_us.saturating_sub(last_cov);
                    if since_real > RETURN_COVER_TAIL_WINDOW_US {
                        cover_state.remaining_tail_cells.store(0, Ordering::Relaxed);
                    } else if since_real >= RETURN_COVER_QUIET_GAP_US
                        && since_cov >= RETURN_COVER_QUIET_GAP_US
                        && cover_state
                            .remaining_tail_cells
                            .compare_exchange(rem, rem - 1, Ordering::Relaxed, Ordering::Relaxed)
                            .is_ok()
                    {
                        cover_state.last_cover_emit_us.store(now_us, Ordering::Relaxed);
                        if !deliver_return_capsule(
                            &reply_sink,
                            &cover_capsule[..cover_len],
                            true,
                            &mut raw_scratch,
                            &mut wire_scratch,
                        )
                        .await
                        {
                            break;
                        }
                        cover_cells_emitted.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
    })
}

#[allow(clippy::too_many_arguments)]
fn spawn_relay_return_reader(
    shard_idx: usize,
    session_key: u64,
    pinned_exit_addr: SocketAddr,
    sock_rx: Arc<UdpSocket>,
    last_active_rx: Arc<AtomicU64>,
    epoch: Instant,
    reply_sink: RelayReplySink,
    shards: Arc<[RelayShard; RELAY_SHARD_COUNT]>,
    total_bindings: Arc<AtomicUsize>,
    isochronous_return: Arc<AtomicBool>,
    cover_state: Arc<RelayReturnCoverState>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let ep = socket_to_relay_endpoint(pinned_exit_addr);
        let mut buf = vec![0u8; MAX_RELAY_DATAGRAM_LEN + 64];
        let mut capsule_buf =
            vec![0u8; (ep.header_len() + MAX_RELAY_DATAGRAM_LEN).max(ISOCHRONOUS_RELAY_CELL_LEN)];
        let mut raw_scratch = [0u8; 2_048];
        let mut wire_scratch = [0u8; 2_048];

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                res = tokio::time::timeout(Duration::from_secs(30), sock_rx.recv_from(&mut buf)) => {
                    match res {
                        Ok(Ok((n, from))) => {
                            if from != pinned_exit_addr || n == 0 || n > MAX_RELAY_DATAGRAM_LEN {
                                continue;
                            }
                            let elapsed = epoch.elapsed();
                            last_active_rx.store(elapsed.as_secs(), Ordering::Relaxed);
                            let iso = isochronous_return.load(Ordering::Relaxed);
                            if iso {
                                let now_us = elapsed.as_micros() as u64;
                                cover_state.last_real_return_us.store(now_us, Ordering::Relaxed);
                                cover_state
                                    .remaining_tail_cells
                                    .store(MAX_TAIL_COVER_CELLS_PER_BURST, Ordering::Relaxed);
                            }
                            if let Ok(cap_len) = encode_relay_cell_into(
                                ep,
                                &buf[..n],
                                iso,
                                false,
                                &mut capsule_buf,
                            ) {
                                if !deliver_return_capsule(
                                    &reply_sink,
                                    &capsule_buf[..cap_len],
                                    false,
                                    &mut raw_scratch,
                                    &mut wire_scratch,
                                )
                                .await
                                {
                                    break;
                                }
                            }
                        }
                        Ok(Err(_)) => continue,
                        Err(_) => {
                            let idle = epoch
                                .elapsed()
                                .as_secs()
                                .saturating_sub(last_active_rx.load(Ordering::Relaxed));
                            if idle >= RELAY_IDLE_TIMEOUT.as_secs() {
                                break;
                            }
                        }
                    }
                }
            }
        }
        if let Ok(mut guard) = shards[shard_idx].map.lock() {
            let should_remove = guard
                .get(&session_key)
                .is_some_and(|b| Arc::ptr_eq(&b.sock, &sock_rx));
            if should_remove {
                if let Some(removed) = guard.remove(&session_key) {
                    removed.pacer_task.abort();
                    total_bindings.fetch_sub(1, Ordering::Relaxed);
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mpr2_capsule_v4_v6_isochronous_and_hop_cover_roundtrip() {
        let v4: SocketAddr = "198.51.100.42:41820".parse().unwrap();
        let cap4 = encode_relay_capsule_ex(v4, b"inner-pq-pkt", true, false).unwrap();
        assert_eq!(cap4.len(), ISOCHRONOUS_RELAY_CELL_LEN);
        let (dec4, payload4) = decode_relay_capsule(&cap4).unwrap();
        assert_eq!(dec4, v4);
        assert_eq!(payload4, b"inner-pq-pkt");

        let v6: SocketAddr = "[2001:db8::99]:51820".parse().unwrap();
        let cap6 = encode_relay_capsule(v6, b"inner-v6-pkt").unwrap();
        let (dec6, payload6) = decode_relay_capsule(&cap6).unwrap();
        assert_eq!(dec6, v6);
        assert_eq!(payload6, b"inner-v6-pkt");

        let cov = encode_relay_capsule_ex(v4, &[], true, true).unwrap();
        assert_eq!(cov.len(), ISOCHRONOUS_RELAY_CELL_LEN);
        let (cov_ep, is_cov, cov_inner) = decode_relay_capsule_ex(&cov).unwrap();
        assert_eq!(cov_ep, v4);
        assert!(is_cov);
        assert!(cov_inner.is_empty());

        let mtu = recommended_multihop_inner_mtu(ShellId::QuicV1Mask, ShellId::QuicV1Mask, false);
        assert!((1_040..=1_160).contains(&mtu));
    }

    #[tokio::test]
    async fn sharded_64_relay_manager_absorbs_hop_cover_and_enforces_exit_pinning() {
        let exit_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let exit_addr = exit_sock.local_addr().unwrap();
        let rogue_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let rogue_addr = rogue_sock.local_addr().unwrap();

        let (_sd_tx, sd_rx) = watch::channel(false);
        let mgr = RelaySessionManager::new(vec![exit_addr], sd_rx);
        mgr.set_isochronous_correlation_shield(true, 1_000);
        let (ret_tx, mut ret_rx) = mpsc::channel(8);
        let sink = RelayReplySink::Udp {
            session_id: 77,
            tx: ret_tx,
        };

        // Hop-cover cell MUST be absorbed at Entry without creating Exit egress.
        let cover_cell = encode_relay_capsule_ex(exit_addr, &[], true, true).unwrap();
        let cov_res = mgr
            .process_relay_cell(77, &cover_cell, sink.clone())
            .await
            .unwrap();
        assert_eq!(cov_res, RelayForwardOutcome::AbsorbedHopCover);
        assert_eq!(mgr.cover_cells_absorbed.load(Ordering::Relaxed), 1);

        // Unlisted exit must be rejected ([DISC-21]).
        assert!(mgr
            .forward_to_exit(77, rogue_addr, b"probe", sink.clone())
            .await
            .is_err());

        // Real MPR2 cell forwards to Exit and returns an isochronous 1,177 B cell!
        let real_cell = encode_relay_capsule_ex(exit_addr, b"hello-exit", true, false).unwrap();
        let fwd_res = mgr
            .process_relay_cell(77, &real_cell, sink)
            .await
            .unwrap();
        assert_eq!(fwd_res, RelayForwardOutcome::ForwardedToExit);
        assert_eq!(mgr.active_bindings(), 1);

        let mut buf = [0u8; 256];
        let (n, entry_ephemeral) = exit_sock.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello-exit");

        rogue_sock
            .send_to(b"spoofed-inject", entry_ephemeral)
            .await
            .unwrap();
        exit_sock
            .send_to(b"legit-reply", entry_ephemeral)
            .await
            .unwrap();

        let (sid, cap) = tokio::time::timeout(Duration::from_secs(2), ret_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sid, 77);
        assert_eq!(cap.len(), ISOCHRONOUS_RELAY_CELL_LEN);
        let (from_exit, inner) = decode_relay_capsule(&cap).unwrap();
        assert_eq!(from_exit, exit_addr);
        assert_eq!(inner, b"legit-reply");
        mgr.remove_session(77);
        assert_eq!(mgr.active_bindings(), 0);
    }

    #[tokio::test]
    async fn non_blocking_pacing_wheel_burst_and_bidirectional_hop_cover_shield() {
        let exit_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let exit_addr = exit_sock.local_addr().unwrap();

        let (_sd_tx, sd_rx) = watch::channel(false);
        let mgr = RelaySessionManager::new(vec![exit_addr], sd_rx);
        mgr.set_isochronous_correlation_shield(true, 4_000);

        let (ret_tx, mut ret_rx) = mpsc::channel(64);
        let sink = RelayReplySink::Udp {
            session_id: 901,
            tx: ret_tx,
        };

        // Enqueue a 32-cell burst with 4 ms pacing active: non-blocking wheel must accept all 32
        // cells without stalling the caller for 32 * 4 ms = 128 ms (`C53-05` fix).
        let burst_count = 32usize;
        let t0 = Instant::now();
        for idx in 0..burst_count {
            let payload = format!("burst-pkt-{idx:02}");
            let cell = encode_relay_capsule_ex(exit_addr, payload.as_bytes(), true, false).unwrap();
            let out = mgr
                .process_relay_cell(901, &cell, sink.clone())
                .await
                .unwrap();
            assert_eq!(out, RelayForwardOutcome::ForwardedToExit);
        }
        assert!(
            t0.elapsed() < Duration::from_millis(60),
            "process_relay_cell must enqueue non-blockingly without inline sleep stalls"
        );

        let mut buf = [0u8; 256];
        let mut entry_ephemeral = None;
        for _ in 0..burst_count {
            let (n, src) = tokio::time::timeout(Duration::from_secs(2), exit_sock.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert!(buf[..n].starts_with(b"burst-pkt-"));
            entry_ephemeral = Some(src);
        }

        // Trigger one real downlink response, then let the 12 ms..250 ms active burst-tail emit
        // constant-size 1,177 B RELAY_CELL_FLAG_COVER return cells toward the client.
        exit_sock
            .send_to(b"downlink-head", entry_ephemeral.unwrap())
            .await
            .unwrap();

        let (_sid, first_cap) = tokio::time::timeout(Duration::from_secs(2), ret_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let (_, first_is_cov, first_inner) = decode_relay_capsule_ex(&first_cap).unwrap();
        assert!(!first_is_cov);
        assert_eq!(first_inner, b"downlink-head");

        let (_sid2, tail_cap) = tokio::time::timeout(Duration::from_millis(400), ret_rx.recv())
            .await
            .expect("expected active burst-tail idle hop-cover return cell")
            .unwrap();
        assert_eq!(tail_cap.len(), ISOCHRONOUS_RELAY_CELL_LEN);
        let (cov_addr, tail_is_cov, tail_inner) = decode_relay_capsule_ex(&tail_cap).unwrap();
        assert_eq!(cov_addr, exit_addr);
        assert!(tail_is_cov);
        assert!(tail_inner.is_empty());
        assert!(mgr.cover_cells_emitted.load(Ordering::Relaxed) >= 1);

        mgr.remove_session(901);
        assert_eq!(mgr.active_bindings(), 0);
    }
}
