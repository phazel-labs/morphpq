// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-MorphPQ-Commercial

//! Async RAM-only MorphPQ v1.0 reference server node.
//!
//! Supports:
//! - Two explicit data-plane modes:
//!   - `ServerMode::Tun`: Real L3 TUN + RAM-only dual-stack IPAM (`10.66.0.0/16`, `fd70::/64`)
//!     + source-IP anti-spoofing + bidirectional UDP/TCP <-> TUN packet routing.
//!   - `ServerMode::EchoBench`: Authenticated echo loop strictly for localhost benchmarks/tests.
//! - UDP listener: Shell 0 (`RawUdp`), Shell 1 (`QuicV1Mask`), or `Auto`, with per-subnet bounded
//!   RAM `ReassemblyRing`, stateless 2-minute rotating `CookieGenerator` / `CookieReply`,
//!   `EpochVerifier` (Blind-Schnorr Ristretto255 + Direct-PSK), 60s `Rotating Session ID`
//!   roaming table, and 2048-bit `ReplayWindow`.
//! - TCP Shell 2 listener: `max_sessions` semaphore + handshake timeout + constant-time TLS 1.3
//!   `ClientHello` knock inspection with Transparent Decoy Fallback.
//! - Optional TCP Shell 3 listener: `max_sessions` semaphore + handshake timeout + RFC 6455 binary
//!   WebSocket (`WssCdn`) for CDN fronting.

pub use crate::cli::ServerMode;
use crate::cli::UdpShellMode;
use crate::dataplane::{
    build_icmp_packet_too_big, clamp_tcp_mss_for_shell, detect_local_host_ips,
    effective_inner_mtu_for_shell, is_valid_outer_peer_addr, parse_l3_packet, validate_tun_mtu,
    verify_egress_packet_with_host_ips, DataPlaneError, TcpDownlinkQueue, TunConfig, TunDevice,
    DEFAULT_OUTER_PATH_MTU, DEFAULT_TUN_BATCH_SIZE, DEFAULT_TUN_MTU, DEFAULT_TUN_NAME,
};
use crate::ipam::{IpLease, IpamConfig, IpamPool, Ipv4Cidr, Ipv6Cidr};
use crate::keygen::{EpochReloadSpec, PskSecret};
use crate::relay::{
    validate_allowed_relay_exits, DirectUdpRelaySink, RelayForwardOutcome, RelayReplySink,
    RelaySessionManager, ISOCHRONOUS_MICRO_WINDOW_US,
};
use crate::session::{
    current_sid_clock, ShardedSessionTable, StreamRatchetState, DEFAULT_IDLE_TIMEOUT,
    DEFAULT_MAX_SESSIONS, SESSION_SHARD_COUNT,
};
use morphpq_auth::EpochVerifier;
use morphpq_core::{
    fragment_handshake_with_rng, is_pq_resume_init_frame, peek_handshake_fragment_meta_with_keys,
    server_respond_with_psk, AuthPayload, MorphError, PacketArena, PaddingProfile,
    PqRekeyServerOutcome, ReplayWindow, ServerMeta, ServerPqResumptionAuthority,
    ServerPublicBundle, ShaperMode, StaticServerKeypair, AUTH_MODE_VOPRF, AUTH_MODE_VOPRF_BOUND,
    CLIENT_HELLO_LEN, FRAME_FLAG_CHAFF, FRAME_FLAG_KEEPALIVE, FRAME_FLAG_PATH_CHALLENGE,
    FRAME_FLAG_PATH_RESPONSE, FRAME_FLAG_PQ_REKEY, FRAME_FLAG_RELAY, MORPH_CAPS_SHELL4_BIT,
    MSG_CLIENT_HELLO, PACKET_ARENA_SLOT_LEN, PATH_TOKEN_LEN, PQ_REKEY_FRAME_LEN,
    PQ_RESUME_INIT_LEN, PQ_RESUME_RESP_LEN, SERVER_FRAG_COUNT, WIRE_CLIENT_FRAG, WIRE_SERVER_FRAG,
};
#[cfg(feature = "commercial-oem-gate")]
use morphpq_gate::{
    enforce_runtime_license_gate, RuntimeLicenseMode, CAP_LAYER2_CLI_SERVER,
    CAP_LAYER2_WIRE_SHELLS,
};
use morphpq_wire::{
    inspect_shell2_initial_flight_with_profile, splice_to_decoy_bounded,
    strip_h3_masque_datagram_frame, CookieGenerator, DecoyTlsProfile, H3MasqueDatagramCodec,
    KnockReplayCache, ObfsKey, QuicActiveProbeResponder, QuicV1Mask, RawUdpShell, ReassemblyRing,
    Shell2InitialFlight, ShellId, Tls13FrameStream, Tls13KnockVerifier, WireError, WssFrameStream,
    COOKIE_REPLY_LEN, DEFAULT_DECOY_CONNECT_TIMEOUT, DEFAULT_DECOY_SPLICE_TIMEOUT,
    DEFAULT_MAX_SLOTS_PER_SUBNET, H3_MASQUE_DEFAULT_QSID, MSG_COOKIE_REPLY,
};
use rand_core::{OsRng, RngCore};
use std::collections::{HashMap, VecDeque};
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{watch, Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

/// Default sliding-window threshold (handshakes/sec) that activates stateless `CookieReply`
/// challenges even when `ReassemblyRing` occupancy is low (`UNIF-05`).
pub const DEFAULT_HANDSHAKE_COOKIE_RATE_THRESHOLD: u32 = 100;
/// Maximum concurrent `spawn_blocking` ML-KEM-1024 UDP handshake workers (`UNIF-05`).
pub const DEFAULT_MAX_CONCURRENT_HANDSHAKES: usize = 32;
/// Separate bounded concurrency cap for Shell 2 Transparent Decoy Fallback splices (`AUD-05` / `AUDIT-FIX-5`).
pub const DEFAULT_MAX_DECOY_SPLICES: usize = 1_024;
/// Isolated pre-auth concurrency budget per TCP shell (Shell 2 / Shell 3) so unauthenticated
/// Slowloris or DPI probing floods can never starve authenticated VPN session slots (`AUDIT-FIX-5`).
pub const DEFAULT_MAX_PRE_AUTH_CONNS: usize = 2_048;
/// Consecutive invalid/tampered AEAD frames on an established TCP Shell 2/3 stream before teardown (`AUDIT-FIX-5`).
const MAX_CONSECUTIVE_INVALID_STREAM_FRAMES: u32 = 8;
/// Write timeout on established TCP Shell 2 / Shell 3 streams (`AUD-42`).
pub const DEFAULT_TCP_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// TTL for UDP `ServerHello` fragment retry cache and cross-shell unconfirmed handover window
/// preventing lost `ServerHello` or `AdaptiveAuto` `0 -> 1 -> 2 -> 3` escalation from burning
/// a client's single-use Blind-Schnorr token (`AUD-17` / `DOS-03`).
pub const HANDSHAKE_RETRY_CACHE_TTL: Duration = Duration::from_secs(30);
/// Upper bound on cached UDP `ServerHello` retry entries in RAM (`AUD-17`).
pub const HANDSHAKE_RETRY_CACHE_MAX_ENTRIES: usize = 1_024;

/// Atomic cross-shell handover state machine (`DOS-03`):
/// - `0` (`UNCONFIRMED`): session has not yet processed confirmed traffic; eligible for handover.
/// - `1` (`CONFIRMED`): session has routed/confirmed traffic; handover permanently forbidden.
/// - `2` (`HANDING_OVER`): another shell won the CAS race; owning task must exit without touching TUN.
const HANDOVER_STATE_UNCONFIRMED: u8 = 0;
const HANDOVER_STATE_CONFIRMED: u8 = 1;
const HANDOVER_STATE_HANDING_OVER: u8 = 2;

const IDLE_SWEEP_INTERVAL: Duration = Duration::from_secs(10);
const LISTENER_IO_BACKOFF: Duration = Duration::from_millis(20);
/// Default interval for flushing zero-client-IP aggregate JSON stats to RAM tmpfs (`--stats-file`).
pub const DEFAULT_STATS_FLUSH_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct HandshakeRetryKey {
    src_addr: SocketAddr,
    shell_id: ShellId,
    handshake_id: [u8; 8],
    ch_hash: [u8; 32],
}

struct HandshakeRetryEntry {
    created_at: Instant,
    sh_frags: Vec<Vec<u8>>,
}

/// Bounded RAM cache mapping `(src_addr, handshake_id, BLAKE3(ch_bytes))` -> `ServerHello`
/// fragments for `30s` (`HANDSHAKE_RETRY_CACHE_TTL`, max `1,024` entries, FIFO eviction).
struct HandshakeRetryCache {
    entries: HashMap<HandshakeRetryKey, HandshakeRetryEntry>,
    order: VecDeque<HandshakeRetryKey>,
    ttl: Duration,
    max_entries: usize,
}

impl HandshakeRetryCache {
    fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            ttl,
            max_entries: max_entries.max(1),
        }
    }

    fn purge_expired(&mut self, now: Instant) {
        while let Some(&front_key) = self.order.front() {
            match self.entries.get(&front_key) {
                Some(entry) if now.saturating_duration_since(entry.created_at) <= self.ttl => {
                    break;
                }
                _ => {
                    self.order.pop_front();
                    self.entries.remove(&front_key);
                }
            }
        }
    }

    fn get(&mut self, key: &HandshakeRetryKey, now: Instant) -> Option<Vec<Vec<u8>>> {
        self.purge_expired(now);
        let entry = self.entries.get(key)?;
        if now.saturating_duration_since(entry.created_at) <= self.ttl {
            Some(entry.sh_frags.clone())
        } else {
            self.entries.remove(key);
            None
        }
    }

    fn insert(&mut self, key: HandshakeRetryKey, sh_frags: Vec<Vec<u8>>, now: Instant) {
        self.purge_expired(now);
        if let std::collections::hash_map::Entry::Occupied(mut e) = self.entries.entry(key) {
            e.insert(HandshakeRetryEntry {
                created_at: now,
                sh_frags,
            });
            return;
        }
        while self.entries.len() >= self.max_entries {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            } else {
                break;
            }
        }
        self.entries.insert(
            key,
            HandshakeRetryEntry {
                created_at: now,
                sh_frags,
            },
        );
        self.order.push_back(key);
    }
}

struct PendingHandoverEntry {
    session_id: u64,
    epoch_id: u32,
    shell_id: ShellId,
    created_at: Instant,
    is_tcp: bool,
    tcp_cancel_tx: Option<watch::Sender<bool>>,
    handover_state: Option<Arc<AtomicU8>>,
}

/// Bounded RAM cache supporting `30s` unconfirmed same-token cross-shell escalation handover
/// (`AdaptiveAuto` Shell `0 -> 1 -> 2 -> 3`, `AUDIT-FIX-5` / `DOS-03`). Once a session confirms
/// traffic (`HANDOVER_STATE_CONFIRMED`), handover is permanently disallowed and token reuse fails as replay.
struct PendingTokenHandoverCache {
    entries: HashMap<[u8; 32], PendingHandoverEntry>,
    order: VecDeque<[u8; 32]>,
    ttl: Duration,
    max_entries: usize,
}

impl PendingTokenHandoverCache {
    fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            ttl,
            max_entries: max_entries.max(1),
        }
    }

    fn purge_expired(&mut self, now: Instant) {
        while let Some(&front_key) = self.order.front() {
            match self.entries.get(&front_key) {
                Some(entry) if now.saturating_duration_since(entry.created_at) <= self.ttl => {
                    break;
                }
                _ => {
                    self.order.pop_front();
                    self.entries.remove(&front_key);
                }
            }
        }
    }

    fn insert(&mut self, token_hash: [u8; 32], entry: PendingHandoverEntry, now: Instant) {
        self.purge_expired(now);
        if let std::collections::hash_map::Entry::Occupied(mut e) = self.entries.entry(token_hash) {
            e.insert(entry);
            return;
        }
        while self.entries.len() >= self.max_entries {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            } else {
                break;
            }
        }
        self.entries.insert(token_hash, entry);
        self.order.push_back(token_hash);
    }

    fn take_if_valid(
        &mut self,
        token_hash: &[u8; 32],
        epoch_id: u32,
        current_shell: ShellId,
        now: Instant,
    ) -> Option<PendingHandoverEntry> {
        self.purge_expired(now);
        // Strictly monotonic forward shell escalation (`0 -> 1 -> 2 -> 3`): same-shell or
        // backward token replay is ALWAYS rejected as ReplayDetected (`AUDIT-FIX-5`).
        let matches = self.entries.get(token_hash).is_some_and(|e| {
            e.epoch_id == epoch_id
                && current_shell.as_u8() > e.shell_id.as_u8()
                && now.saturating_duration_since(e.created_at) <= self.ttl
        });
        if matches {
            self.entries.remove(token_hash)
        } else {
            None
        }
    }
}

type HandoverCache = Arc<Mutex<PendingTokenHandoverCache>>;

struct ActiveTcpSessionGuard(Arc<AtomicUsize>);

impl ActiveTcpSessionGuard {
    fn new(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(counter)
    }
}

impl Drop for ActiveTcpSessionGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// RAII IPAM lease and downlink cleanup guard owned strictly by a TCP session task (`DOS-03` / `DOS-07`).
///
/// Ensures `release_unconfirmed_lease` or `release_lease` is NEVER invoked until the owning task
/// (and all of its split RX/TX child tasks) have completely exited, preventing dual-session IP collision.
struct SessionLeaseGuard {
    ipam: Arc<Mutex<IpamPool>>,
    downlink_router: DownlinkRouter,
    session_id: u64,
    confirmed_rx: Arc<AtomicU64>,
}

impl SessionLeaseGuard {
    fn new(
        ipam: Arc<Mutex<IpamPool>>,
        downlink_router: DownlinkRouter,
        session_id: u64,
        confirmed_rx: Arc<AtomicU64>,
    ) -> Self {
        Self {
            ipam,
            downlink_router,
            session_id,
            confirmed_rx,
        }
    }
}

impl Drop for SessionLeaseGuard {
    fn drop(&mut self) {
        unregister_downlink(&self.downlink_router, self.session_id);
        if self.confirmed_rx.load(Ordering::Acquire) == 0 {
            release_unconfirmed_lease(&self.ipam, self.session_id);
        } else {
            release_lease(&self.ipam, self.session_id);
        }
    }
}

/// Ensures spawned split RX/TX subtasks are aborted if the owning session task is aborted.
struct TaskAbortGuard(Option<JoinHandle<()>>);

impl TaskAbortGuard {
    fn new(handle: JoinHandle<()>) -> Self {
        Self(Some(handle))
    }

    async fn join(mut self) {
        if let Some(handle) = self.0.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for TaskAbortGuard {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

/// Lock-free 1-second tumbling-window handshake rate detector triggering stateless `CookieReply`
/// challenges against full 3-fragment `ClientHello` floods across parallel UDP workers (`Faz A`).
struct AtomicHandshakeRateGuard {
    base: Instant,
    packed_window: AtomicU64,
    threshold: u32,
}

impl AtomicHandshakeRateGuard {
    fn new(threshold: u32) -> Self {
        Self {
            base: Instant::now(),
            packed_window: AtomicU64::new(0),
            threshold: threshold.max(1),
        }
    }

    fn record_and_is_under_load(&self, now: Instant) -> bool {
        let sec = now.saturating_duration_since(self.base).as_secs() & 0xFFFF_FFFF;
        let mut cur = self.packed_window.load(Ordering::Acquire);
        loop {
            let cur_sec = cur >> 32;
            let cur_cnt = (cur & 0xFFFF_FFFF) as u32;
            let new_count = if sec != cur_sec {
                1
            } else {
                cur_cnt.saturating_add(1)
            };
            let next = (sec << 32) | u64::from(new_count);
            match self.packed_window.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return new_count > self.threshold,
                Err(actual) => cur = actual,
            }
        }
    }
}

/// Shared RAM-only runtime counters for observability and integration assertions.
#[derive(Default)]
pub struct ServerStats {
    pub handshakes_completed: AtomicU64,
    pub handshakes_rejected: AtomicU64,
    pub packets_echoed: AtomicU64,
    pub packets_forwarded_to_tun: AtomicU64,
    pub packets_forwarded_from_tun: AtomicU64,
    pub spoof_drops: AtomicU64,
    pub forbidden_dst_drops: AtomicU64,
    pub roaming_events: AtomicU64,
    pub decoy_splices: AtomicU64,
    pub knock_replays_spliced: AtomicU64,
    pub cookie_challenges_sent: AtomicU64,
    pub tcp_connections_rejected: AtomicU64,
    pub handshake_timeouts: AtomicU64,
    pub io_errors: AtomicU64,
    pub aqm_head_drops: AtomicU64,
    pub tcp_mss_clamped: AtomicU64,
    pub icmp_ptb_sent: AtomicU64,
    pub chaff_frames_absorbed: AtomicU64,
    pub chaff_frames_sent: AtomicU64,
    pub pq_rekeys_completed: AtomicU64,
    pub pq_resumptions_completed: AtomicU64,
    pub pq_resumption_tickets_issued: AtomicU64,
    pub relay_capsules_forwarded: AtomicU64,
    pub relay_capsules_returned: AtomicU64,
    pub relay_capsules_rejected: AtomicU64,
    pub relay_cover_cells_absorbed: AtomicU64,
    pub quic_active_probes_deflected: AtomicU64,
    pub configured_daita_mode: std::sync::atomic::AtomicU8,
}

#[derive(Clone)]
struct ServerRelayContext {
    mgr: Arc<RelaySessionManager>,
}

/// Bind `1..=worker_count` UDP listener sockets (`4 MiB` kernel buffers + `SO_REUSEPORT` per-worker
/// kernel RX/TX queues on Unix when `bind.port() != 0`, eliminating single-FD `sk_lock` contention;
/// `Faz P` `C53-03`, `#![forbid(unsafe_code)]`).
fn bind_udp_worker_sockets(
    bind: SocketAddr,
    worker_count: usize,
) -> io::Result<(Vec<Arc<UdpSocket>>, SocketAddr)> {
    const UDP_KERNEL_SOCKET_BUF_BYTES: usize = 4 * 1024 * 1024;

    let build_one = |target: SocketAddr, reuse_port: bool| -> io::Result<Arc<UdpSocket>> {
        let domain = socket2::Domain::for_address(target);
        let sock2 = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
        if target.is_ipv6() {
            let _ = sock2.set_only_v6(true);
        }
        if reuse_port {
            sock2.set_reuse_address(true)?;
            #[cfg(all(
                unix,
                not(any(
                    target_os = "solaris",
                    target_os = "illumos",
                    target_os = "cygwin",
                    target_os = "nuttx",
                    target_os = "wasi"
                ))
            ))]
            {
                sock2.set_reuse_port(true)?;
            }
        }
        let _ = sock2.set_recv_buffer_size(UDP_KERNEL_SOCKET_BUF_BYTES);
        let _ = sock2.set_send_buffer_size(UDP_KERNEL_SOCKET_BUF_BYTES);
        sock2.set_nonblocking(true)?;
        sock2.bind(&socket2::SockAddr::from(target))?;
        let std_sock = std::net::UdpSocket::from(sock2);
        Ok(Arc::new(UdpSocket::from_std(std_sock)?))
    };

    #[cfg(all(
        unix,
        not(any(
            target_os = "solaris",
            target_os = "illumos",
            target_os = "cygwin",
            target_os = "nuttx",
            target_os = "wasi"
        ))
    ))]
    if bind.port() != 0 && worker_count > 1 {
        let mut sockets = Vec::with_capacity(worker_count);
        let first = build_one(bind, true)?;
        let local = first.local_addr()?;
        sockets.push(first);
        for _ in 1..worker_count {
            sockets.push(build_one(local, true)?);
        }
        return Ok((sockets, local));
    }

    let _ = worker_count;
    let single = build_one(bind, false)?;
    let local = single.local_addr()?;
    Ok((vec![single], local))
}

#[derive(Clone)]
enum DownlinkTarget {
    Udp,
    Tcp(ShellId, Arc<TcpDownlinkQueue>),
}

/// 64-way read-sharded TUN downlink directory (`Faz A`, `[DISC-03]`):
/// Eliminates dual global mutex locking (`ipam.lock()` + `router.lock()`) on every TUN downlink
/// packet by indexing `Ipv4Addr` / `Ipv6Addr` directly into `64` `RwLock` shards alongside
/// immutable gateway addresses (`gw_v4`, `gw_v6`).
struct ShardedDownlinkDirectory {
    gw_v4: Ipv4Addr,
    gw_v6: Ipv6Addr,
    v4_shards: Vec<RwLock<HashMap<Ipv4Addr, (u64, DownlinkTarget)>>>,
    v6_shards: Vec<RwLock<HashMap<Ipv6Addr, (u64, DownlinkTarget)>>>,
    by_session: Vec<Mutex<HashMap<u64, (Ipv4Addr, Ipv6Addr)>>>,
}

impl ShardedDownlinkDirectory {
    fn new(gw_v4: Ipv4Addr, gw_v6: Ipv6Addr) -> Self {
        let mut v4_shards = Vec::with_capacity(SESSION_SHARD_COUNT);
        let mut v6_shards = Vec::with_capacity(SESSION_SHARD_COUNT);
        let mut by_session = Vec::with_capacity(SESSION_SHARD_COUNT);
        for _ in 0..SESSION_SHARD_COUNT {
            v4_shards.push(RwLock::new(HashMap::new()));
            v6_shards.push(RwLock::new(HashMap::new()));
            by_session.push(Mutex::new(HashMap::new()));
        }
        Self {
            gw_v4,
            gw_v6,
            v4_shards,
            v6_shards,
            by_session,
        }
    }

    #[inline]
    fn v4_idx(ip: Ipv4Addr) -> usize {
        let o = ip.octets();
        (usize::from(o[3]) ^ (usize::from(o[2]) << 3)) & (SESSION_SHARD_COUNT - 1)
    }

    #[inline]
    fn v6_idx(ip: Ipv6Addr) -> usize {
        let o = ip.octets();
        (usize::from(o[15]) ^ (usize::from(o[14]) << 3)) & (SESSION_SHARD_COUNT - 1)
    }

    #[inline]
    const fn sess_idx(session_id: u64) -> usize {
        (session_id as usize) & (SESSION_SHARD_COUNT - 1)
    }

    #[inline]
    fn gateway_ips(&self) -> (Ipv4Addr, Ipv6Addr) {
        (self.gw_v4, self.gw_v6)
    }

    fn register(&self, session_id: u64, lease: IpLease, target: DownlinkTarget) {
        let prev = self.by_session[Self::sess_idx(session_id)]
            .lock()
            .ok()
            .and_then(|mut m| m.insert(session_id, (lease.ipv4, lease.ipv6)));
        if let Some((old_v4, old_v6)) = prev {
            if old_v4 != lease.ipv4 {
                if let Ok(mut g) = self.v4_shards[Self::v4_idx(old_v4)].write() {
                    if g.get(&old_v4).map(|(id, _)| *id) == Some(session_id) {
                        g.remove(&old_v4);
                    }
                }
            }
            if old_v6 != lease.ipv6 {
                if let Ok(mut g) = self.v6_shards[Self::v6_idx(old_v6)].write() {
                    if g.get(&old_v6).map(|(id, _)| *id) == Some(session_id) {
                        g.remove(&old_v6);
                    }
                }
            }
        }
        if let Ok(mut g) = self.v4_shards[Self::v4_idx(lease.ipv4)].write() {
            g.insert(lease.ipv4, (session_id, target.clone()));
        }
        if let Ok(mut g) = self.v6_shards[Self::v6_idx(lease.ipv6)].write() {
            g.insert(lease.ipv6, (session_id, target));
        }
    }

    fn unregister(&self, session_id: u64) -> Option<DownlinkTarget> {
        let (v4, v6) = self.by_session[Self::sess_idx(session_id)]
            .lock()
            .ok()
            .and_then(|mut m| m.remove(&session_id))?;
        let mut removed_target = None;
        if let Ok(mut g) = self.v4_shards[Self::v4_idx(v4)].write() {
            if g.get(&v4).map(|(id, _)| *id) == Some(session_id) {
                removed_target = g.remove(&v4).map(|(_, t)| t);
            }
        }
        if let Ok(mut g) = self.v6_shards[Self::v6_idx(v6)].write() {
            if g.get(&v6).map(|(id, _)| *id) == Some(session_id) {
                let t6 = g.remove(&v6).map(|(_, t)| t);
                if removed_target.is_none() {
                    removed_target = t6;
                }
            }
        }
        removed_target
    }

    fn lookup_ip(&self, ip: IpAddr) -> Option<(u64, DownlinkTarget)> {
        match ip {
            IpAddr::V4(v4) => self.v4_shards[Self::v4_idx(v4)]
                .read()
                .ok()?
                .get(&v4)
                .cloned(),
            IpAddr::V6(v6) => self.v6_shards[Self::v6_idx(v6)]
                .read()
                .ok()?
                .get(&v6)
                .cloned(),
        }
    }
}

type DownlinkRouter = Arc<ShardedDownlinkDirectory>;

pub struct ServerConfig {
    pub server_kp: Arc<StaticServerKeypair>,
    pub udp_listen: Option<SocketAddr>,
    /// Additional agility UDP bind ports sharing the same 64-sharded session table (`Faz S`).
    pub extra_udp_listen: Vec<SocketAddr>,
    pub tcp_listen: Option<SocketAddr>,
    pub wss_listen: Option<SocketAddr>,
    pub decoy_addr: Option<SocketAddr>,
    pub udp_shell: UdpShellMode,
    pub psk: Option<PskSecret>,
    pub obfs_key: Option<ObfsKey>,
    pub auth_verifier: Arc<Mutex<EpochVerifier>>,
    pub require_cookie: bool,
    pub allow_private_egress: bool,
    pub max_sessions: usize,
    pub wss_path: Option<String>,
    pub mode: ServerMode,
    pub tun_name: String,
    pub tun_mtu: u16,
    pub ipam_config: IpamConfig,
    pub tun_device: Option<TunDevice>,
    pub handshake_timeout: Duration,
    pub max_slots_per_subnet: usize,
    pub handshake_cookie_rate_threshold: u32,
    pub max_concurrent_handshakes: usize,
    pub max_decoy_splices: usize,
    pub max_pre_auth_conns: usize,
    pub idle_timeout: Duration,
    /// Additional host IPs explicitly blocked from client TUN egress & outer peer spoofing (`DOS-06`).
    pub blocked_host_ips: Vec<IpAddr>,
    /// Explicit opt-in to run public Shell 1/2 binds without a secret out-of-band `obfs_key` (`DPI-07`).
    pub allow_public_fallback_obfs: bool,
    /// Offline runtime license mode (`OpenSourceAgplv3` default vs `CommercialOem` hybrid PQ grant).
    #[cfg(feature = "commercial-oem-gate")]
    pub license_mode: RuntimeLicenseMode,
    /// Optional `0600` tmpfs path receiving periodic zero-client-IP aggregate JSON worker telemetry.
    pub stats_file: Option<PathBuf>,
    /// Periodic flush cadence when `stats_file` is configured (default `2s`).
    pub stats_flush_interval: Duration,
    /// Parallel UDP + multi-queue TUN data-plane worker tasks (`1..=64`, `Faz A`).
    pub data_plane_workers: usize,
    /// DAITA-class server-to-client traffic-analysis shaper mode (`Faz B`).
    pub daita_mode: ShaperMode,
    /// Whitelisted Exit endpoints permitted when acting as a Multi-Hop `Entry` relay (`Faz C.2`).
    pub allowed_relay_exits: Vec<SocketAddr>,
}

fn default_data_plane_workers() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get().clamp(2, 8))
        .unwrap_or(2)
}

impl ServerConfig {
    pub fn new(server_kp: Arc<StaticServerKeypair>, auth_verifier: Arc<Mutex<EpochVerifier>>) -> Self {
        Self {
            server_kp,
            udp_listen: Some("127.0.0.1:0".parse().unwrap()),
            extra_udp_listen: Vec::new(),
            tcp_listen: None,
            wss_listen: None,
            decoy_addr: None,
            udp_shell: UdpShellMode::Auto,
            psk: None,
            obfs_key: None,
            auth_verifier,
            require_cookie: false,
            allow_private_egress: false,
            max_sessions: DEFAULT_MAX_SESSIONS,
            wss_path: Some("/ws".to_string()),
            mode: ServerMode::EchoBench,
            tun_name: DEFAULT_TUN_NAME.to_string(),
            tun_mtu: DEFAULT_TUN_MTU,
            ipam_config: IpamConfig::default(),
            tun_device: None,
            handshake_timeout: Duration::from_secs(5),
            max_slots_per_subnet: DEFAULT_MAX_SLOTS_PER_SUBNET,
            handshake_cookie_rate_threshold: DEFAULT_HANDSHAKE_COOKIE_RATE_THRESHOLD,
            max_concurrent_handshakes: DEFAULT_MAX_CONCURRENT_HANDSHAKES,
            max_decoy_splices: DEFAULT_MAX_DECOY_SPLICES,
            max_pre_auth_conns: DEFAULT_MAX_PRE_AUTH_CONNS,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            blocked_host_ips: Vec::new(),
            allow_public_fallback_obfs: false,
            #[cfg(feature = "commercial-oem-gate")]
            license_mode: RuntimeLicenseMode::default(),
            stats_file: None,
            stats_flush_interval: DEFAULT_STATS_FLUSH_INTERVAL,
            data_plane_workers: default_data_plane_workers(),
            daita_mode: ShaperMode::Off,
            allowed_relay_exits: Vec::new(),
        }
    }
}

/// Running handle to the async RAM-only MorphPQ reference node.
pub struct MorphServerHandle {
    pub udp_addr: Option<SocketAddr>,
    pub extra_udp_addrs: Vec<SocketAddr>,
    pub tcp_addr: Option<SocketAddr>,
    pub wss_addr: Option<SocketAddr>,
    pub public_bundle: ServerPublicBundle,
    pub stats: Arc<ServerStats>,
    pub auth_verifier: Arc<Mutex<EpochVerifier>>,
    pub sessions: Arc<ShardedSessionTable>,
    pub tcp_active_sessions: Arc<AtomicUsize>,
    pub ipam: Arc<Mutex<IpamPool>>,
    pub blocked_host_ips: Vec<IpAddr>,
    pub own_listen_addrs: Vec<SocketAddr>,
    stats_file: Option<PathBuf>,
    shutdown_tx: Option<watch::Sender<bool>>,
    tasks: Vec<JoinHandle<()>>,
}

impl MorphServerHandle {
    pub async fn spawn(config: ServerConfig) -> io::Result<Self> {
        #[cfg(feature = "commercial-oem-gate")]
        enforce_runtime_license_gate(
            &config.license_mode,
            CAP_LAYER2_WIRE_SHELLS | CAP_LAYER2_CLI_SERVER,
            0,
            current_unix_secs(),
        )
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("MorphPQ runtime license gate rejected startup: {e}"),
            )
        })?;
        validate_tun_mtu(config.tun_mtu)
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;

        let has_public_obfs_shell = config
            .udp_listen
            .into_iter()
            .chain(config.extra_udp_listen.iter().copied())
            .any(|a| {
                !a.ip().is_loopback()
                    && matches!(
                        config.udp_shell,
                        UdpShellMode::QuicV1Mask | UdpShellMode::H3Masque | UdpShellMode::Auto
                    )
            })
            || config.tcp_listen.is_some_and(|a| !a.ip().is_loopback());
        if has_public_obfs_shell && config.obfs_key.is_none() {
            if !config.allow_public_fallback_obfs {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "refusing public Shell 1/2 bind without secret obfs_key (pass --obfs-key-file or --allow-public-fallback-obfs for testing)",
                ));
            }
            eprintln!(
                "WARNING: public Shell 1/2 bind is using public-bundle fallback ObfsKey (--allow-public-fallback-obfs); configure a secret --obfs-key-file in production!"
            );
        }

        let public_bundle = config.server_kp.public_bundle();
        let has_explicit_obfs_key = config.obfs_key.is_some();
        let effective_obfs_key = config
            .obfs_key
            .clone()
            .unwrap_or_else(|| ObfsKey::from_bundle_fallback(&public_bundle));
        let stats = Arc::new(ServerStats::default());
        let ipam_pool = IpamPool::new_randomized(config.ipam_config);
        let pool_v4_net = ipam_pool.v4_cidr();
        let pool_v6_net = ipam_pool.v6_cidr();
        let ipam_capacity = ipam_pool.capacity().max(1);
        let max_sessions = config.max_sessions.max(1).min(ipam_capacity);
        let worker_count = config.data_plane_workers.clamp(1, SESSION_SHARD_COUNT);
        let sessions = Arc::new(ShardedSessionTable::new(max_sessions, config.idle_timeout));
        sessions.set_shaper_mode(config.daita_mode);
        stats
            .configured_daita_mode
            .store(config.daita_mode as u8, Ordering::Relaxed);
        let ipam = Arc::new(Mutex::new(ipam_pool));
        let next_session_id = Arc::new(AtomicU64::new(1));
        let downlink_router: DownlinkRouter = Arc::new(ShardedDownlinkDirectory::new(
            pool_v4_net.server_addr(),
            pool_v6_net.server_addr(),
        ));
        let handover_cache: HandoverCache = Arc::new(Mutex::new(PendingTokenHandoverCache::new(
            HANDSHAKE_RETRY_CACHE_TTL,
            HANDSHAKE_RETRY_CACHE_MAX_ENTRIES,
        )));
        let tcp_active_sessions = Arc::new(AtomicUsize::new(0));
        let global_session_sem = Arc::new(Semaphore::new(max_sessions.min(Semaphore::MAX_PERMITS)));
        let shell2_pre_auth_sem = Arc::new(Semaphore::new(
            config
                .max_pre_auth_conns
                .clamp(1, Semaphore::MAX_PERMITS),
        ));
        let shell3_pre_auth_sem = Arc::new(Semaphore::new(
            config
                .max_pre_auth_conns
                .clamp(1, Semaphore::MAX_PERMITS),
        ));
        let decoy_semaphore = Arc::new(Semaphore::new(
            config
                .max_decoy_splices
                .clamp(1, Semaphore::MAX_PERMITS),
        ));
        let handshake_worker_sem = Arc::new(Semaphore::new(
            config
                .max_concurrent_handshakes
                .clamp(1, Semaphore::MAX_PERMITS),
        ));
        let knock_replay = Arc::new(Mutex::new(KnockReplayCache::default()));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tasks = Vec::new();

        // Bind UDP, TCP Shell 2, and TCP Shell 3 listeners UPFRONT so every listener SocketAddr
        // and non-unspecified host IP is registered in the anti-self-tunneling policy (`AUDIT-FIX-5`).
        let bound_udp = if let Some(bind) = config.udp_listen {
            Some(bind_udp_worker_sockets(bind, worker_count)?)
        } else {
            None
        };
        let mut bound_extra_udp = Vec::with_capacity(config.extra_udp_listen.len());
        for &extra_bind in &config.extra_udp_listen {
            bound_extra_udp.push(bind_udp_worker_sockets(extra_bind, worker_count)?);
        }
        let bound_tcp = if let Some(bind) = config.tcp_listen {
            let decoy = config.decoy_addr.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "tcp_listen (Shell 2) requires decoy_addr for Transparent Decoy Fallback",
                )
            })?;
            let listener = TcpListener::bind(bind).await?;
            let local = listener.local_addr()?;
            Some((listener, local, decoy))
        } else {
            None
        };
        let bound_wss = if let Some(bind) = config.wss_listen {
            let listener = TcpListener::bind(bind).await?;
            let local = listener.local_addr()?;
            Some((listener, local))
        } else {
            None
        };

        let mut listen_addrs_vec = Vec::new();
        let mut blocked_host_ips_vec = vec![
            IpAddr::V4(pool_v4_net.server_addr()),
            IpAddr::V6(pool_v6_net.server_addr()),
        ];
        for ip in &config.blocked_host_ips {
            if !ip.is_unspecified() && !blocked_host_ips_vec.contains(ip) {
                blocked_host_ips_vec.push(*ip);
            }
        }
        let mut bound_addrs: Vec<SocketAddr> = [
            bound_udp.as_ref().map(|(_, a)| *a),
            bound_tcp.as_ref().map(|(_, a, _)| *a),
            bound_wss.as_ref().map(|(_, a)| *a),
        ]
        .into_iter()
        .flatten()
        .collect();
        for &(_, extra_local) in &bound_extra_udp {
            bound_addrs.push(extra_local);
        }
        let has_wildcard_bind = bound_addrs.iter().any(|a| a.ip().is_unspecified());
        if has_wildcard_bind {
            for ip in detect_local_host_ips() {
                if !blocked_host_ips_vec.contains(&ip) {
                    blocked_host_ips_vec.push(ip);
                }
            }
        }
        for &addr in &bound_addrs {
            if !listen_addrs_vec.contains(&addr) {
                listen_addrs_vec.push(addr);
            }
            let ip = addr.ip();
            if !ip.is_unspecified() && !blocked_host_ips_vec.contains(&ip) {
                blocked_host_ips_vec.push(ip);
            }
        }
        // Expand wildcard (`0.0.0.0:P` / `[::]:P`) listeners against loopback and all detected/configured
        // host IPs so anti-self-tunneling guards work on wildcard VPS binds (`DOS-06`).
        for &addr in &bound_addrs {
            if !addr.ip().is_unspecified() {
                continue;
            }
            let port = addr.port();
            let lo_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
            if !listen_addrs_vec.contains(&lo_v4) {
                listen_addrs_vec.push(lo_v4);
            }
            if addr.is_ipv6() {
                let lo_v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port);
                if !listen_addrs_vec.contains(&lo_v6) {
                    listen_addrs_vec.push(lo_v6);
                }
            }
            for &host_ip in &blocked_host_ips_vec {
                let family_matches = addr.is_ipv6() || host_ip.is_ipv4();
                if family_matches {
                    let expanded = SocketAddr::new(host_ip, port);
                    if !listen_addrs_vec.contains(&expanded) {
                        listen_addrs_vec.push(expanded);
                    }
                }
            }
        }
        sessions.set_outer_peer_policy(
            Some(pool_v4_net),
            Some(pool_v6_net),
            listen_addrs_vec.clone(),
            blocked_host_ips_vec.clone(),
        );
        let own_listen_addrs = Arc::new(listen_addrs_vec);
        let blocked_host_ips = Arc::new(blocked_host_ips_vec);

        // Periodic 10s idle session sweeper releasing expired leases into IPAM quarantine (`AUD-20`).
        if config.mode == ServerMode::RelayEntry && config.allowed_relay_exits.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ServerMode::RelayEntry requires non-empty allowed_relay_exits",
            ));
        }
        if !config.allowed_relay_exits.is_empty() {
            validate_allowed_relay_exits(&config.allowed_relay_exits, config.allow_private_egress)
                .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
        }
        let relay_mgr = Arc::new(RelaySessionManager::new(
            config.allowed_relay_exits.clone(),
            shutdown_rx.clone(),
        ));
        relay_mgr.set_isochronous_correlation_shield(
            config.daita_mode != ShaperMode::Off,
            ISOCHRONOUS_MICRO_WINDOW_US,
        );
        {
            let sess_c = Arc::clone(&sessions);
            let ipam_c = Arc::clone(&ipam);
            let router_c = Arc::clone(&downlink_router);
            let relay_sweep = Arc::clone(&relay_mgr);
            let sweep_interval = config
                .idle_timeout
                .clamp(Duration::from_millis(50), IDLE_SWEEP_INTERVAL);
            let rx = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                run_idle_sweep_loop(sess_c, ipam_c, router_c, relay_sweep, sweep_interval, rx)
                    .await;
            }));
        }

        let relay_ctx = ServerRelayContext {
            mgr: Arc::clone(&relay_mgr),
        };

        let tun_queues: Vec<TunDevice> = match config.mode {
            ServerMode::EchoBench | ServerMode::RelayEntry => Vec::new(),
            ServerMode::Tun => match config.tun_device {
                Some(dev) => vec![dev],
                None => {
                    let tun_cfg = {
                        let guard = ipam
                            .lock()
                            .map_err(|_| io::Error::other("ipam mutex poisoned"))?;
                        TunConfig {
                            name: config.tun_name.clone(),
                            mtu: config.tun_mtu,
                            ipv4: guard.server_ipv4(),
                            ipv4_prefix: guard.v4_prefix_len(),
                            ipv6: guard.server_ipv6(),
                            ipv6_prefix: guard.v6_prefix_len(),
                        }
                    };
                    TunDevice::open_os_queues(&tun_cfg, worker_count)?
                }
            },
        };
        let tun_opt = tun_queues.first().cloned();

        let mut shared_udp_sock: Option<Arc<UdpSocket>> = None;
        let shared_pre_auth_pool = if bound_udp.is_some() || !bound_extra_udp.is_empty() {
            Some(Arc::new(UdpPreAuthPool::new(
                &public_bundle,
                &effective_obfs_key,
                config.max_slots_per_subnet,
                config.handshake_cookie_rate_threshold,
            )))
        } else {
            None
        };
        let mut all_udp_groups: Vec<(Vec<Arc<UdpSocket>>, SocketAddr, bool)> = Vec::new();
        if let Some((socks, local)) = bound_udp {
            all_udp_groups.push((socks, local, true));
        }
        let mut extra_udp_addrs = Vec::with_capacity(bound_extra_udp.len());
        for (socks, local) in bound_extra_udp {
            extra_udp_addrs.push(local);
            all_udp_groups.push((socks, local, false));
        }
        let mut udp_addr = None;
        for (udp_sockets, local, is_primary) in all_udp_groups {
            if is_primary {
                udp_addr = Some(local);
            }
            if shared_udp_sock.is_none() {
                shared_udp_sock = udp_sockets.first().cloned();
            }
            let pre_auth_pool = shared_pre_auth_pool.as_ref().expect("pre_auth_pool");
            for w in 0..worker_count {
                let sock_w = Arc::clone(&udp_sockets[w % udp_sockets.len()]);
                let pre_auth_w = Arc::clone(pre_auth_pool);
                let kp = Arc::clone(&config.server_kp);
                let verifier = Arc::clone(&config.auth_verifier);
                let psk = config.psk.clone();
                let obfs = effective_obfs_key.clone();
                let sess = Arc::clone(&sessions);
                let ipam_c = Arc::clone(&ipam);
                let next_sid_c = Arc::clone(&next_session_id);
                let router_c = Arc::clone(&downlink_router);
                let handover_c = Arc::clone(&handover_cache);
                let tcp_active_c = Arc::clone(&tcp_active_sessions);
                let listen_c = Arc::clone(&own_listen_addrs);
                let host_ips_c = Arc::clone(&blocked_host_ips);
                let hs_sem_c = Arc::clone(&handshake_worker_sem);
                let st = Arc::clone(&stats);
                let mode = config.udp_shell;
                let srv_mode = config.mode;
                let tun_c = if tun_queues.is_empty() {
                    None
                } else {
                    tun_queues.get(w % tun_queues.len()).cloned()
                };
                let relay_c = relay_ctx.clone();
                let require_cookie = config.require_cookie;
                let allow_priv = config.allow_private_egress;
                let rx = shutdown_rx.clone();
                tasks.push(tokio::spawn(async move {
                    run_udp_worker(
                        sock_w, pre_auth_w, kp, verifier, psk, obfs, has_explicit_obfs_key,
                        sess, ipam_c, pool_v4_net, pool_v6_net, allow_priv, max_sessions,
                        listen_c, host_ips_c, next_sid_c, router_c, handover_c, tcp_active_c,
                        hs_sem_c, st, mode, srv_mode, tun_c, relay_c, require_cookie, rx,
                    )
                    .await;
                }));
            }
        }

        for tun_dev in tun_queues {
            let router_c = Arc::clone(&downlink_router);
            let sess_c = Arc::clone(&sessions);
            let udp_c = shared_udp_sock.clone();
            let bundle_c = public_bundle.clone();
            let obfs_c = effective_obfs_key.clone();
            let st_c = Arc::clone(&stats);
            let rx = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                run_tun_downlink_loop(
                    tun_dev, router_c, sess_c, udp_c, bundle_c, obfs_c, st_c, rx,
                )
                .await;
            }));
        }

        let tcp_addr = if let Some((listener, local, decoy)) = bound_tcp {
            let kp = Arc::clone(&config.server_kp);
            let verifier = Arc::clone(&config.auth_verifier);
            let psk = config.psk.clone();
            let obfs = effective_obfs_key.clone();
            let sess_c = Arc::clone(&sessions);
            let ipam_c = Arc::clone(&ipam);
            let next_sid_c = Arc::clone(&next_session_id);
            let router_c = Arc::clone(&downlink_router);
            let handover_c = Arc::clone(&handover_cache);
            let tcp_active_c = Arc::clone(&tcp_active_sessions);
            let listen_c = Arc::clone(&own_listen_addrs);
            let host_ips_c = Arc::clone(&blocked_host_ips);
            let pre_auth_c = Arc::clone(&shell2_pre_auth_sem);
            let session_sem_c = Arc::clone(&global_session_sem);
            let decoy_sem_c = Arc::clone(&decoy_semaphore);
            let hs_sem_c = Arc::clone(&handshake_worker_sem);
            let replay_c = Arc::clone(&knock_replay);
            let st = Arc::clone(&stats);
            let srv_mode = config.mode;
            let tun_c = tun_opt.clone();
            let relay_c = relay_ctx.clone();
            let allow_priv = config.allow_private_egress;
            let hs_timeout = config.handshake_timeout;
            let idle_timeout = config.idle_timeout;
            let rx = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                run_tcp_shell2_loop(
                    listener,
                    decoy,
                    kp,
                    verifier,
                    psk,
                    obfs,
                    sess_c,
                    ipam_c,
                    pool_v4_net,
                    pool_v6_net,
                    allow_priv,
                    max_sessions,
                    listen_c,
                    host_ips_c,
                    next_sid_c,
                    router_c,
                    handover_c,
                    tcp_active_c,
                    pre_auth_c,
                    session_sem_c,
                    decoy_sem_c,
                    hs_sem_c,
                    replay_c,
                    st,
                    srv_mode,
                    tun_c,
                    relay_c,
                    hs_timeout,
                    idle_timeout,
                    rx,
                )
                .await;
            }));
            Some(local)
        } else {
            None
        };

        let wss_addr = if let Some((listener, local)) = bound_wss {
            let kp = Arc::clone(&config.server_kp);
            let verifier = Arc::clone(&config.auth_verifier);
            let psk = config.psk.clone();
            let sess_c = Arc::clone(&sessions);
            let ipam_c = Arc::clone(&ipam);
            let next_sid_c = Arc::clone(&next_session_id);
            let router_c = Arc::clone(&downlink_router);
            let handover_c = Arc::clone(&handover_cache);
            let tcp_active_c = Arc::clone(&tcp_active_sessions);
            let listen_c = Arc::clone(&own_listen_addrs);
            let host_ips_c = Arc::clone(&blocked_host_ips);
            let pre_auth_c = Arc::clone(&shell3_pre_auth_sem);
            let session_sem_c = Arc::clone(&global_session_sem);
            let hs_sem_c = Arc::clone(&handshake_worker_sem);
            let st = Arc::clone(&stats);
            let wss_path = config.wss_path.clone();
            let srv_mode = config.mode;
            let tun_c = tun_opt.clone();
            let relay_c = relay_ctx.clone();
            let allow_priv = config.allow_private_egress;
            let hs_timeout = config.handshake_timeout;
            let idle_timeout = config.idle_timeout;
            let rx = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                run_tcp_shell3_loop(
                    listener,
                    wss_path,
                    kp,
                    verifier,
                    psk,
                    sess_c,
                    ipam_c,
                    pool_v4_net,
                    pool_v6_net,
                    allow_priv,
                    max_sessions,
                    listen_c,
                    host_ips_c,
                    next_sid_c,
                    router_c,
                    handover_c,
                    tcp_active_c,
                    pre_auth_c,
                    session_sem_c,
                    hs_sem_c,
                    st,
                    srv_mode,
                    tun_c,
                    relay_c,
                    hs_timeout,
                    idle_timeout,
                    rx,
                )
                .await;
            }));
            Some(local)
        } else {
            None
        };

        if let Some(stats_path) = config.stats_file.clone() {
            write_aggregate_stats_snapshot(
                &stats_path,
                &stats,
                &sessions,
                &tcp_active_sessions,
                max_sessions,
            )?;
            let st_c = Arc::clone(&stats);
            let sess_c = Arc::clone(&sessions);
            let tcp_c = Arc::clone(&tcp_active_sessions);
            let flush_every = config
                .stats_flush_interval
                .clamp(Duration::from_millis(50), Duration::from_secs(60));
            let rx = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                run_stats_flush_loop(stats_path, st_c, sess_c, tcp_c, max_sessions, flush_every, rx)
                    .await;
            }));
        }

        Ok(Self {
            udp_addr,
            extra_udp_addrs,
            tcp_addr,
            wss_addr,
            public_bundle,
            stats,
            auth_verifier: config.auth_verifier,
            sessions,
            tcp_active_sessions,
            ipam,
            blocked_host_ips: (*blocked_host_ips).clone(),
            own_listen_addrs: (*own_listen_addrs).clone(),
            stats_file: config.stats_file,
            shutdown_tx: Some(shutdown_tx),
            tasks,
        })
    }

    /// Total live authenticated VPN sessions across UDP (Shell 0/1) and TCP (Shell 2/3).
    pub fn active_session_count(&self) -> usize {
        let udp_count = self.sessions.len();
        let tcp_count = self.tcp_active_sessions.load(Ordering::Relaxed);
        udp_count.saturating_add(tcp_count)
    }

    /// Atomically update active and optional grace Blind-Schnorr epoch public keys in RAM
    /// WITHOUT dropping any live VPN sessions or clearing spent-token replay protection (`AUD-18`).
    ///
    /// Strictly enforces monotonic forward rotation (`new_epoch_id > current_epoch_id`), treats
    /// identical `(epoch_id, issuer_pk)` reloads as idempotent no-ops, and never overwrites an
    /// existing grace slot's `spent` set on repeated `SIGHUP`.
    pub fn reload_epochs(&self, spec: EpochReloadSpec) -> Result<(), String> {
        let mut guard = self
            .auth_verifier
            .lock()
            .map_err(|_| "auth_verifier mutex poisoned".to_string())?;

        guard
            .rotate_epoch_shards(spec.epoch_id, spec.active_shards())
            .map_err(|e| format!("failed to rotate active epoch: {e}"))?;

        if let Some((gid, gshards)) = spec.grace_shards() {
            guard
                .set_grace_epoch_shards(gid, gshards)
                .map_err(|e| format!("failed to set explicit grace epoch: {e}"))?;
        }
        if let Some((nid, nshards)) = spec.next_shards() {
            guard
                .set_next_epoch_shards(nid, nshards)
                .map_err(|e| format!("failed to pre-stage next epoch: {e}"))?;
        }
        Ok(())
    }

    pub async fn stop(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        for handle in self.tasks.drain(..) {
            let _ = handle.await;
        }
        if let Some(path) = self.stats_file.take() {
            scrub_stats_file(&path);
        }
    }
}

impl Drop for MorphServerHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        for handle in &self.tasks {
            handle.abort();
        }
        if let Some(path) = self.stats_file.take() {
            scrub_stats_file(&path);
        }
    }
}

fn write_aggregate_stats_snapshot(
    path: &Path,
    stats: &ServerStats,
    sessions: &ShardedSessionTable,
    tcp_active_sessions: &AtomicUsize,
    max_sessions: usize,
) -> io::Result<()> {
    let udp_sessions = sessions.len();
    let tcp_sessions = tcp_active_sessions.load(Ordering::Relaxed);
    let active_sessions = udp_sessions.saturating_add(tcp_sessions);
    let updated_at_unix = current_unix_secs();

    let payload = format!(
        "{{\"active_sessions\":{},\"max_sessions\":{},\"handshakes_completed\":{},\"handshakes_rejected\":{},\"roaming_events\":{},\"decoy_splices\":{},\"cookie_challenges_sent\":{},\"aqm_head_drops\":{},\"tcp_mss_clamped\":{},\"icmp_ptb_sent\":{},\"updated_at_unix\":{}}}\n",
        active_sessions,
        max_sessions,
        stats.handshakes_completed.load(Ordering::Relaxed),
        stats.handshakes_rejected.load(Ordering::Relaxed),
        stats.roaming_events.load(Ordering::Relaxed),
        stats.decoy_splices.load(Ordering::Relaxed),
        stats.cookie_challenges_sent.load(Ordering::Relaxed),
        stats.aqm_head_drops.load(Ordering::Relaxed),
        stats.tcp_mss_clamped.load(Ordering::Relaxed),
        stats.icmp_ptb_sent.load(Ordering::Relaxed),
        updated_at_unix,
    );

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_name = format!(
        "{}.tmp.{}.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("morphpq-stats.json"),
        std::process::id(),
        nanos
    );
    let tmp_path = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            std::fs::create_dir_all(parent)?;
            parent.join(tmp_name)
        }
        _ => PathBuf::from(tmp_name),
    };

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let write_res = (|| -> io::Result<()> {
        let mut f = opts.open(&tmp_path)?;
        f.write_all(payload.as_bytes())?;
        f.flush()
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

async fn run_stats_flush_loop(
    path: PathBuf,
    stats: Arc<ServerStats>,
    sessions: Arc<ShardedSessionTable>,
    tcp_active_sessions: Arc<AtomicUsize>,
    max_sessions: usize,
    interval: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut tick = tokio::time::interval(interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = tick.tick() => {
                let _ = write_aggregate_stats_snapshot(
                    &path,
                    &stats,
                    &sessions,
                    &tcp_active_sessions,
                    max_sessions,
                );
            }
        }
    }
}

fn scrub_stats_file(path: &Path) {
    if let Ok(meta) = std::fs::metadata(path) {
        let len = usize::try_from(meta.len()).unwrap_or(256).min(4096);
        let zeros = vec![0u8; len];
        let _ = std::fs::write(path, &zeros);
    }
    let _ = std::fs::remove_file(path);
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn extract_requested_profile(auth: &AuthPayload) -> PaddingProfile {
    PaddingProfile::from_u8((auth.morph_caps >> 4) & 0x03)
}

fn build_server_meta(
    active_shell: ShellId,
    default_profile: PaddingProfile,
    lease: IpLease,
) -> ServerMeta {
    let mut sid = [0u8; 8];
    OsRng.fill_bytes(&mut sid);
    ServerMeta {
        server_session_id: sid,
        assigned_tun_v4: lease.ipv4.octets(),
        assigned_tun_v6: lease.ipv6.octets(),
        keepalive_sec: 25,
        active_shell: active_shell.as_u8(),
        padding_profile: default_profile,
        rekey_mb: 512,
    }
}

fn allocate_lease(ipam: &Arc<Mutex<IpamPool>>, session_id: u64) -> Option<IpLease> {
    ipam.lock().ok()?.allocate(session_id).ok()
}

fn release_evicted_sessions(
    ipam: &Arc<Mutex<IpamPool>>,
    downlink_router: &DownlinkRouter,
    evicted: Vec<(u64, u64)>,
) {
    for (old_id, confirmed_rx) in evicted {
        unregister_downlink(downlink_router, old_id);
        if confirmed_rx == 0 {
            release_unconfirmed_lease(ipam, old_id);
        } else {
            release_lease(ipam, old_id);
        }
    }
}

fn allocate_lease_with_idle_sweep(
    ipam: &Arc<Mutex<IpamPool>>,
    sessions: &Arc<ShardedSessionTable>,
    downlink_router: &DownlinkRouter,
    session_id: u64,
) -> Option<IpLease> {
    if let Some(lease) = allocate_lease(ipam, session_id) {
        return Some(lease);
    }
    let evicted = sessions.evict_idle_with_confirmed(Instant::now());
    release_evicted_sessions(ipam, downlink_router, evicted);
    allocate_lease(ipam, session_id)
}

async fn run_idle_sweep_loop(
    sessions: Arc<ShardedSessionTable>,
    ipam: Arc<Mutex<IpamPool>>,
    downlink_router: DownlinkRouter,
    relay_mgr: Arc<RelaySessionManager>,
    sweep_interval: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut ticker = tokio::time::interval(sweep_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => break,
            _ = ticker.tick() => {
                let evicted = sessions.evict_idle_with_confirmed(Instant::now());
                for (sid, _) in &evicted {
                    relay_mgr.remove_session(*sid);
                }
                release_evicted_sessions(&ipam, &downlink_router, evicted);
            }
        }
    }
}

fn release_lease(ipam: &Arc<Mutex<IpamPool>>, session_id: u64) {
    if let Ok(mut guard) = ipam.lock() {
        let _ = guard.release(session_id);
    }
}

fn release_unconfirmed_lease(ipam: &Arc<Mutex<IpamPool>>, session_id: u64) {
    if let Ok(mut guard) = ipam.lock() {
        let _ = guard.release_unconfirmed(session_id);
    }
}

fn rollback_voprf_spend(
    auth_verifier: &Arc<Mutex<EpochVerifier>>,
    spent: Option<(u32, [u8; 64])>,
) {
    if let Some((epoch_id, cred)) = spent {
        if let Ok(mut guard) = auth_verifier.lock() {
            let _ = guard.rollback_spend(epoch_id, &cred);
        }
    }
}

fn has_global_session_capacity(
    sessions: &Arc<ShardedSessionTable>,
    tcp_active_sessions: &Arc<AtomicUsize>,
    ipam: &Arc<Mutex<IpamPool>>,
    downlink_router: &DownlinkRouter,
    max_sessions: usize,
) -> bool {
    let tcp_active = tcp_active_sessions.load(Ordering::Relaxed);
    if sessions.len().saturating_add(tcp_active) < max_sessions {
        return true;
    }
    let evicted = sessions.evict_idle_with_confirmed(Instant::now());
    let has_room = sessions.len().saturating_add(tcp_active) < max_sessions;
    release_evicted_sessions(ipam, downlink_router, evicted);
    has_room
}

/// Authenticate a handshake `AuthPayload`, supporting `30s` unconfirmed same-token cross-shell
/// escalation handover (`AdaptiveAuto` Shell `0 -> 1 -> 2 -> 3`, `AUDIT-FIX-5` / `DOS-03`).
#[allow(clippy::too_many_arguments)]
fn verify_auth_with_handover(
    auth_verifier: &Arc<Mutex<EpochVerifier>>,
    handover_cache: &HandoverCache,
    sessions: &Arc<ShardedSessionTable>,
    ipam: &Arc<Mutex<IpamPool>>,
    downlink_router: &DownlinkRouter,
    current_shell: ShellId,
    server_bundle_digest: &[u8; 32],
    auth: &AuthPayload,
    h3: &[u8; 32],
    psk_bytes: Option<&[u8; 32]>,
    now_unix: u64,
) -> Result<bool, MorphError> {
    // Enforce transcript-authenticated wire-shell binding BEFORE spending any single-use
    // Blind-Schnorr token or inspecting HandoverCache (`ESIK-04`).
    let _validated_profile = auth.validate_for_shell(current_shell.as_u8())?;
    let first_res = {
        let mut guard = auth_verifier.lock().map_err(|_| MorphError::CryptoFailure)?;
        guard.verify_auth_payload_for_server(auth, h3, server_bundle_digest, psk_bytes, now_unix)
    };
    if first_res.is_ok() {
        return Ok(false);
    }
    let is_blind_mode = matches!(auth.auth_mode, AUTH_MODE_VOPRF | AUTH_MODE_VOPRF_BOUND);
    if first_res != Err(MorphError::ReplayDetected) || !is_blind_mode {
        return first_res.map(|()| false);
    }

    let token_hash = *blake3::hash(&auth.credential).as_bytes();
    let candidate = handover_cache.lock().ok().and_then(|mut g| {
        g.take_if_valid(&token_hash, auth.epoch_id, current_shell, Instant::now())
    });
    let Some(entry) = candidate else {
        return Err(MorphError::ReplayDetected);
    };

    // Only allow cross-shell handover if the earlier session NEVER confirmed traffic.
    let mut handed_over_tcp = false;
    let torn_down = if !entry.is_tcp {
        let removed = sessions.remove_unconfirmed_session(entry.session_id);
        if removed {
            unregister_downlink(downlink_router, entry.session_id);
            release_unconfirmed_lease(ipam, entry.session_id);
        }
        removed
    } else {
        // Atomic CAS (`UNCONFIRMED -> HANDING_OVER`, `DOS-03`): guarantees the cancelled TCP
        // task can never confirm or write to TUN after handover wins. NEVER call
        // `release_unconfirmed_lease` here — the cancelled owning task's `SessionLeaseGuard`
        // releases its own lease strictly after its RX/TX tasks exit!
        let won_handover = entry.handover_state.as_ref().is_some_and(|state| {
            state
                .compare_exchange(
                    HANDOVER_STATE_UNCONFIRMED,
                    HANDOVER_STATE_HANDING_OVER,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
        });
        if won_handover {
            handed_over_tcp = true;
            if let Some(cancel_tx) = entry.tcp_cancel_tx {
                let _ = cancel_tx.send(true);
            }
            unregister_downlink(downlink_router, entry.session_id);
        }
        won_handover
    };

    if !torn_down {
        return Err(MorphError::ReplayDetected);
    }

    let mut guard = auth_verifier.lock().map_err(|_| MorphError::CryptoFailure)?;
    if !guard.rollback_spend(auth.epoch_id, &auth.credential) {
        return Err(MorphError::ReplayDetected);
    }
    guard
        .verify_auth_payload_for_server(auth, h3, server_bundle_digest, psk_bytes, now_unix)
        .map(|()| handed_over_tcp)
}

fn register_downlink(
    router: &DownlinkRouter,
    session_id: u64,
    lease: IpLease,
    target: DownlinkTarget,
) {
    router.register(session_id, lease, target);
}

fn unregister_downlink(router: &DownlinkRouter, session_id: u64) {
    if let Some(DownlinkTarget::Tcp(_, queue)) = router.unregister(session_id) {
        queue.close();
    }
}

#[allow(clippy::too_many_arguments)]
fn try_accept_pq_resumption_datagram(
    pre_auth: &UdpPreAuthPool,
    sessions: &Arc<ShardedSessionTable>,
    ipam: &Arc<Mutex<IpamPool>>,
    downlink_router: &DownlinkRouter,
    tcp_active_sessions: &Arc<AtomicUsize>,
    next_session_id: &AtomicU64,
    max_sessions: usize,
    src_addr: SocketAddr,
    shell_id: ShellId,
    raw_frame: &[u8],
) -> Option<[u8; PQ_RESUME_RESP_LEN]> {
    let session_id = next_session_id.fetch_add(1, Ordering::Relaxed);
    let now_unix = current_unix_secs();
    let mut allocated_lease: Option<IpLease> = None;

    let accept_res = {
        let mut auth_guard = pre_auth.resumption_auth.lock().ok()?;
        auth_guard.accept_resumption(&mut OsRng, raw_frame, now_unix, || {
            if !has_global_session_capacity(
                sessions,
                tcp_active_sessions,
                ipam,
                downlink_router,
                max_sessions,
            ) {
                return Err(MorphError::AuthRejected);
            }
            let lease = allocate_lease_with_idle_sweep(ipam, sessions, downlink_router, session_id)
                .ok_or(MorphError::AuthRejected)?;
            allocated_lease = Some(lease);
            Ok(build_server_meta(shell_id, PaddingProfile::Balanced, lease))
        })
    };

    let (_meta, resp_bytes, keys) = match accept_res {
        Ok(ok) => ok,
        Err(_) => {
            if allocated_lease.is_some() {
                release_unconfirmed_lease(ipam, session_id);
            }
            return None;
        }
    };
    let lease = allocated_lease?;
    let (sid_epoch, secs_into_epoch) = current_sid_clock();
    match sessions.insert_with_id_and_lease_detailed(
        session_id,
        keys,
        src_addr,
        shell_id.as_u8(),
        PaddingProfile::Balanced,
        lease,
        sid_epoch,
        secs_into_epoch,
    ) {
        Ok((assigned_id, evicted_entries)) => {
            release_evicted_sessions(ipam, downlink_router, evicted_entries);
            register_downlink(downlink_router, assigned_id, lease, DownlinkTarget::Udp);
            Some(resp_bytes)
        }
        Err(_) => {
            release_unconfirmed_lease(ipam, session_id);
            None
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_in_band_resumption_ticket(
    socket: &UdpSocket,
    pre_auth: &UdpPreAuthPool,
    sessions: &ShardedSessionTable,
    quic_mask: &QuicV1Mask,
    stats: &ServerStats,
    shell_id: ShellId,
    session_id: u64,
    sid_epoch: u64,
) {
    let grant_frames = {
        let Ok(mut auth_guard) = pre_auth.resumption_auth.lock() else {
            return;
        };
        let Ok(grant) = auth_guard.mint_grant(&mut OsRng, current_unix_secs()) else {
            return;
        };
        let gid = (pre_auth.next_grant_id.fetch_add(1, Ordering::Relaxed) & 0xFFFF) as u16;
        grant.to_in_band_frames(gid)
    };

    let mut sent_all = true;
    for frame in &grant_frames {
        if let Ok((target_addr, _sh, quic_s2c_dcid, raw_pkt)) = sessions
            .seal_server_reply_with_shell_and_dcid(
                &mut OsRng,
                session_id,
                FRAME_FLAG_KEEPALIVE,
                frame,
                sid_epoch,
            )
        {
            if let Some(wire) =
                wrap_udp_frame_with_dcid(shell_id, quic_mask, &quic_s2c_dcid, &raw_pkt)
            {
                if socket.send_to(&wire, target_addr).await.is_err() {
                    sent_all = false;
                }
            } else {
                sent_all = false;
            }
        } else {
            sent_all = false;
        }
    }
    if sent_all {
        stats
            .pq_resumption_tickets_issued
            .fetch_add(1, Ordering::Relaxed);
    }
}

async fn wait_for_shell1_initial_gate(
    shell: ShellId,
    quic_mask: &QuicV1Mask,
    handshake_id: &[u8; 8],
) -> bool {
    if !shell.is_quic_family() || quic_mask.has_completed_initial_for_handshake(handshake_id) {
        return true;
    }
    for _ in 0..8 {
        tokio::time::sleep(Duration::from_millis(5)).await;
        if quic_mask.has_completed_initial_for_handshake(handshake_id) {
            return true;
        }
    }
    false
}

fn wrap_udp_frame(shell: ShellId, quic_mask: &QuicV1Mask, raw: &[u8]) -> Option<Vec<u8>> {
    match shell {
        ShellId::RawUdp => RawUdpShell::new().wrap(raw).ok(),
        ShellId::QuicV1Mask => quic_mask.wrap(raw).ok(),
        ShellId::H3Masque => {
            let is_ctrl_or_hs = (raw.len() == COOKIE_REPLY_LEN && raw[0] == MSG_COOKIE_REPLY)
                || raw.len() == PQ_RESUME_RESP_LEN
                || raw.len() > 800;
            // `ServerHello` fragments & `CookieReply` & `PQ_RESUME_RESP` use QuicV1Mask long/short frames
            if is_ctrl_or_hs {
                quic_mask.wrap(raw).ok()
            } else {
                H3MasqueDatagramCodec::new(quic_mask.clone(), H3_MASQUE_DEFAULT_QSID)
                    .and_then(|c| c.wrap(raw))
                    .ok()
            }
        }
        _ => None,
    }
}

fn wrap_udp_frame_with_dcid(
    shell: ShellId,
    quic_mask: &QuicV1Mask,
    dcid: &[u8; 8],
    raw: &[u8],
) -> Option<Vec<u8>> {
    match shell {
        ShellId::RawUdp => RawUdpShell::new().wrap(raw).ok(),
        ShellId::QuicV1Mask => quic_mask.wrap_with_dcid(dcid, raw).ok(),
        ShellId::H3Masque => H3MasqueDatagramCodec::new(quic_mask.clone(), H3_MASQUE_DEFAULT_QSID)
            .and_then(|c| c.wrap_with_dcid(dcid, raw))
            .ok(),
        _ => None,
    }
}

#[inline]
fn wrap_udp_frame_with_dcid_into(
    shell: ShellId,
    quic_mask: &QuicV1Mask,
    dcid: &[u8; 8],
    raw: &[u8],
    out_buf: &mut [u8],
) -> Option<usize> {
    match shell {
        ShellId::RawUdp => {
            if raw.is_empty() || out_buf.len() < raw.len() {
                None
            } else {
                out_buf[..raw.len()].copy_from_slice(raw);
                Some(raw.len())
            }
        }
        ShellId::QuicV1Mask => quic_mask.wrap_with_dcid_into(dcid, raw, out_buf).ok(),
        ShellId::H3Masque => {
            let mut scratch_h3 = [0u8; 2_048];
            H3MasqueDatagramCodec::new(quic_mask.clone(), H3_MASQUE_DEFAULT_QSID)
                .and_then(|c| c.wrap_with_dcid_into(dcid, raw, &mut scratch_h3, out_buf))
                .ok()
        }
        _ => None,
    }
}

/// RAII `PacketArena` slot checkout guard that automatically zeroizes & returns the slot on `Drop` (`Faz P` `C53-03`).
struct ArenaSlotGuard<'a, const SLOTS: usize> {
    arena: &'a mut PacketArena<SLOTS>,
    slot_idx: u16,
}

impl<'a, const SLOTS: usize> ArenaSlotGuard<'a, SLOTS> {
    #[inline]
    fn acquire(arena: &'a mut PacketArena<SLOTS>) -> Option<Self> {
        let slot_idx = arena.acquire()?;
        Some(Self { arena, slot_idx })
    }

    #[inline]
    fn buf(&self) -> &[u8; PACKET_ARENA_SLOT_LEN] {
        self.arena
            .slot(self.slot_idx)
            .expect("active ArenaSlotGuard must reference an in-use slot")
    }

    #[inline]
    fn buf_mut(&mut self) -> &mut [u8; PACKET_ARENA_SLOT_LEN] {
        self.arena
            .slot_mut(self.slot_idx)
            .expect("active ArenaSlotGuard must reference an in-use slot")
    }

    #[inline]
    fn mark_written(&mut self, written_len: usize) {
        self.arena.mark_written(self.slot_idx, written_len);
    }
}

impl<const SLOTS: usize> Drop for ArenaSlotGuard<'_, SLOTS> {
    #[inline]
    fn drop(&mut self) {
        let _ = self.arena.release(self.slot_idx);
    }
}

/// Per-worker direct UDP relay return encryptor eliminating the shared `2,048` `mpsc` bottleneck (`Faz P` `C53-05`).
struct WorkerUdpRelaySink {
    socket: Arc<UdpSocket>,
    sessions: Arc<ShardedSessionTable>,
    quic_mask: QuicV1Mask,
    stats: Arc<ServerStats>,
}

impl DirectUdpRelaySink for WorkerUdpRelaySink {
    fn seal_relay_return_into(
        &self,
        session_id: u64,
        capsule: &[u8],
        raw_scratch: &mut [u8],
        wire_out: &mut [u8],
    ) -> Option<(SocketAddr, usize)> {
        let (sid_epoch, _) = current_sid_clock();
        let (peer_addr, active_shell, quic_s2c_dcid, raw_len) = self
            .sessions
            .seal_server_reply_into(session_id, FRAME_FLAG_RELAY, capsule, sid_epoch, raw_scratch)
            .ok()?;
        let shell_id = ShellId::from_u8(active_shell).ok()?;
        let wire_len = wrap_udp_frame_with_dcid_into(
            shell_id,
            &self.quic_mask,
            &quic_s2c_dcid,
            &raw_scratch[..raw_len],
            wire_out,
        )?;
        Some((peer_addr, wire_len))
    }

    fn udp_socket(&self) -> &UdpSocket {
        &self.socket
    }

    fn on_relay_return_sent(&self, session_id: u64, capsule_len: usize, is_cover: bool) {
        self.stats
            .relay_capsules_returned
            .fetch_add(1, Ordering::Relaxed);
        if is_cover {
            return;
        }
        let (sid_epoch, _) = current_sid_clock();
        let mut wire_scratch = [0u8; PACKET_ARENA_SLOT_LEN];
        for (cp, csh, cdcid, cpkt) in
            self.sessions
                .seal_server_downlink_chaff_burst(session_id, capsule_len, sid_epoch)
        {
            if let Ok(csh_id) = ShellId::from_u8(csh) {
                if let Some(cw_len) = wrap_udp_frame_with_dcid_into(
                    csh_id,
                    &self.quic_mask,
                    &cdcid,
                    &cpkt,
                    &mut wire_scratch,
                ) {
                    if self
                        .socket
                        .try_send_to(&wire_scratch[..cw_len], cp)
                        .is_ok()
                    {
                        self.stats
                            .chaff_frames_sent
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_tun_downlink_loop(
    tun: TunDevice,
    router: DownlinkRouter,
    sessions: Arc<ShardedSessionTable>,
    udp_socket: Option<Arc<UdpSocket>>,
    bundle: ServerPublicBundle,
    obfs_key: ObfsKey,
    stats: Arc<ServerStats>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let quic_mask = QuicV1Mask::with_obfs_key(&bundle, &obfs_key);
    let mut tx_raw_arena = Box::new(PacketArena::<8>::new());
    let mut tx_wire_arena = Box::new(PacketArena::<8>::new());
    let buf_cap = (usize::from(tun.mtu()) + 256).max(65_535);
    let mut batch_bufs: Vec<Vec<u8>> = (0..DEFAULT_TUN_BATCH_SIZE)
        .map(|_| vec![0u8; buf_cap])
        .collect();
    let mut batch_lens = [0usize; DEFAULT_TUN_BATCH_SIZE];
    let tun_mtu = tun.mtu();
    let (gw_v4, gw_v6) = router.gateway_ips();

    loop {
        let recv_res = tokio::select! {
            _ = shutdown_rx.changed() => break,
            r = tun.recv_batch(&mut batch_bufs, &mut batch_lens) => r,
        };
        let batch_count = match recv_res {
            Ok(c) => c,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(_) => {
                stats.io_errors.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(LISTENER_IO_BACKOFF).await;
                continue;
            }
        };

        for idx in 0..batch_count {
            let n = batch_lens[idx];
            let pkt = &mut batch_bufs[idx][..n];
            let Ok(meta) = parse_l3_packet(pkt) else {
                continue;
            };
            let Some((session_id, route)) = router.lookup_ip(meta.dst) else {
                continue;
            };

            match route {
                DownlinkTarget::Udp => {
                    let Some(sock) = udp_socket.as_ref() else {
                        continue;
                    };
                    let Some(sh) = sessions
                        .active_shell_of(session_id)
                        .and_then(|s| ShellId::from_u8(s).ok())
                    else {
                        continue;
                    };
                    if clamp_tcp_mss_for_shell(pkt, tun_mtu, sh).is_some() {
                        stats.tcp_mss_clamped.fetch_add(1, Ordering::Relaxed);
                    }
                    let eff_mtu =
                        effective_inner_mtu_for_shell(DEFAULT_OUTER_PATH_MTU, tun_mtu, sh);
                    if pkt.len() > usize::from(eff_mtu) {
                        if let Some(ptb) = build_icmp_packet_too_big(pkt, gw_v4, gw_v6, eff_mtu) {
                            if tun.send_packet(&ptb).await.is_ok() {
                                stats.icmp_ptb_sent.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        continue;
                    }
                    let (sid_epoch, _) = current_sid_clock();
                    let mut sent_via_arena = false;
                    if pkt.len() <= PACKET_ARENA_SLOT_LEN.saturating_sub(128) {
                        let mut raw_g = ArenaSlotGuard::acquire(&mut tx_raw_arena);
                        let mut wire_g = ArenaSlotGuard::acquire(&mut tx_wire_arena);
                        if let (Some(ref mut ro), Some(ref mut wo)) = (&mut raw_g, &mut wire_g) {
                            if let Ok((peer_addr, active_shell, quic_s2c_dcid, raw_len)) = sessions
                                .seal_server_reply_into(
                                    session_id,
                                    0,
                                    pkt,
                                    sid_epoch,
                                    ro.buf_mut(),
                                )
                            {
                                ro.mark_written(raw_len);
                                if let Ok(shell_id) = ShellId::from_u8(active_shell) {
                                    if let Some(wire_len) = wrap_udp_frame_with_dcid_into(
                                        shell_id,
                                        &quic_mask,
                                        &quic_s2c_dcid,
                                        &ro.buf()[..raw_len],
                                        wo.buf_mut(),
                                    ) {
                                        wo.mark_written(wire_len);
                                        if sock
                                            .send_to(&wo.buf()[..wire_len], peer_addr)
                                            .await
                                            .is_ok()
                                        {
                                            stats
                                                .packets_forwarded_from_tun
                                                .fetch_add(1, Ordering::Relaxed);
                                        }
                                        sent_via_arena = true;
                                    }
                                }
                            }
                        }
                    }
                    if !sent_via_arena {
                        if let Ok((peer_addr, active_shell, quic_s2c_dcid, raw_pkt)) = sessions
                            .seal_server_reply_with_shell_and_dcid(
                                &mut OsRng, session_id, 0, pkt, sid_epoch,
                            )
                        {
                            if let Ok(shell_id) = ShellId::from_u8(active_shell) {
                                if let Some(wire) = wrap_udp_frame_with_dcid(
                                    shell_id,
                                    &quic_mask,
                                    &quic_s2c_dcid,
                                    &raw_pkt,
                                ) {
                                    if sock.send_to(&wire, peer_addr).await.is_ok() {
                                        stats
                                            .packets_forwarded_from_tun
                                            .fetch_add(1, Ordering::Relaxed);
                                        sent_via_arena = true;
                                    }
                                }
                            }
                        }
                    }
                    if sent_via_arena {
                        for (cp, csh, cdcid, cpkt) in sessions.seal_server_downlink_chaff_burst(
                            session_id,
                            pkt.len(),
                            sid_epoch,
                        ) {
                            if let Ok(csh_id) = ShellId::from_u8(csh) {
                                if let Some(cw) =
                                    wrap_udp_frame_with_dcid(csh_id, &quic_mask, &cdcid, &cpkt)
                                {
                                    if sock.send_to(&cw, cp).await.is_ok() {
                                        stats.chaff_frames_sent.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            }
                        }
                    }
                }
                DownlinkTarget::Tcp(shell_id, queue) => {
                    if clamp_tcp_mss_for_shell(pkt, tun_mtu, shell_id).is_some() {
                        stats.tcp_mss_clamped.fetch_add(1, Ordering::Relaxed);
                    }
                    let eff_mtu =
                        effective_inner_mtu_for_shell(DEFAULT_OUTER_PATH_MTU, tun_mtu, shell_id);
                    if pkt.len() > usize::from(eff_mtu) {
                        if let Some(ptb) = build_icmp_packet_too_big(pkt, gw_v4, gw_v6, eff_mtu) {
                            if tun.send_packet(&ptb).await.is_ok() {
                                stats.icmp_ptb_sent.fetch_add(1, Ordering::Relaxed);
                            }
                            continue;
                        }
                    }
                    // Non-blocking CoDel + Head-Drop enqueue: never stalls the TUN reader
                    // and evicts stale head segments on overflow instead of tail-dropping fresh ACKs.
                    let head_drops = queue.enqueue(pkt.to_vec());
                    if head_drops > 0 {
                        stats
                            .aqm_head_drops
                            .fetch_add(head_drops as u64, Ordering::Relaxed);
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
const UDP_PRE_AUTH_SHARDS: usize = 16;

struct UdpPreAuthShard {
    reassembly_s0: ReassemblyRing,
    reassembly_s1: ReassemblyRing,
    retry_cache: HandshakeRetryCache,
    /// Per-subnet-shard ML-KEM-1024 decapsulation burst ceiling (`Faz P1` `M-11`).
    subnet_hs_rate: AtomicHandshakeRateGuard,
}

/// 16-way `/24` (IPv4) and `/48` (IPv6) subnet-affine UDP pre-auth pool (`Faz A`, `[DISC-04]`):
/// Preserves exact global per-subnet slot limits and out-of-order `[2, 0, 1]` fragment reassembly
/// across `N` parallel UDP workers while eliminating global pre-auth lock contention.
struct UdpPreAuthPool {
    shards: Vec<Mutex<UdpPreAuthShard>>,
    cookie_gen: RwLock<CookieGenerator>,
    hs_rate: AtomicHandshakeRateGuard,
    resumption_auth: Mutex<ServerPqResumptionAuthority>,
    next_grant_id: AtomicU64,
    fmask_key: Zeroizing<[u8; 32]>,
    mac1_key: Zeroizing<[u8; 32]>,
    quic_mask: QuicV1Mask,
}

impl UdpPreAuthPool {
    fn new(
        bundle: &ServerPublicBundle,
        obfs_key: &ObfsKey,
        max_slots_per_subnet: usize,
        hs_rate_threshold: u32,
    ) -> Self {
        let shard_slots = 256usize.max(max_slots_per_subnet);
        let shard_ram = (1024 * 1024).max(shard_slots.saturating_mul(4_096));
        let shard_retry_cap = (HANDSHAKE_RETRY_CACHE_MAX_ENTRIES / UDP_PRE_AUTH_SHARDS).max(16);
        let per_shard_hs_ceiling = hs_rate_threshold.saturating_mul(4).max(128);
        let mut shards = Vec::with_capacity(UDP_PRE_AUTH_SHARDS);
        for _ in 0..UDP_PRE_AUTH_SHARDS {
            let reassembly_s0 = ReassemblyRing::with_config(
                bundle,
                shard_slots,
                shard_ram,
                Duration::from_secs(2),
                Some(WIRE_CLIENT_FRAG),
            )
            .with_per_subnet_limit(max_slots_per_subnet);
            let reassembly_s1 = ReassemblyRing::with_config(
                bundle,
                shard_slots,
                shard_ram,
                Duration::from_secs(2),
                Some(WIRE_CLIENT_FRAG),
            )
            .with_per_subnet_limit(max_slots_per_subnet);
            shards.push(Mutex::new(UdpPreAuthShard {
                reassembly_s0,
                reassembly_s1,
                retry_cache: HandshakeRetryCache::new(HANDSHAKE_RETRY_CACHE_TTL, shard_retry_cap),
                subnet_hs_rate: AtomicHandshakeRateGuard::new(per_shard_hs_ceiling),
            }));
        }
        let resumption_auth = ServerPqResumptionAuthority::new(
            &mut OsRng,
            bundle.clone(),
            current_unix_secs(),
        )
        .expect("ML-KEM-768 resumption subkey generation must succeed");
        Self {
            shards,
            cookie_gen: RwLock::new(CookieGenerator::with_obfs_key(&mut OsRng, obfs_key)),
            hs_rate: AtomicHandshakeRateGuard::new(hs_rate_threshold),
            resumption_auth: Mutex::new(resumption_auth),
            next_grant_id: AtomicU64::new(1),
            fmask_key: Zeroizing::new(bundle.fmask_key()),
            mac1_key: Zeroizing::new(bundle.mac1_key()),
            quic_mask: QuicV1Mask::with_obfs_key(bundle, obfs_key),
        }
    }

    #[inline]
    fn shard_idx(addr: SocketAddr) -> usize {
        let h = match addr.ip() {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                usize::from(o[0]).wrapping_mul(31)
                    ^ usize::from(o[1]).wrapping_mul(17)
                    ^ usize::from(o[2])
            }
            IpAddr::V6(v6) => {
                let o = v6.octets();
                usize::from(o[0]).wrapping_mul(31)
                    ^ usize::from(o[1]).wrapping_mul(17)
                    ^ usize::from(o[2]).wrapping_mul(13)
                    ^ usize::from(o[3]).wrapping_mul(7)
                    ^ usize::from(o[4]).wrapping_mul(3)
                    ^ usize::from(o[5])
            }
        };
        h & (UDP_PRE_AUTH_SHARDS - 1)
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_udp_worker(
    socket: Arc<UdpSocket>,
    pre_auth: Arc<UdpPreAuthPool>,
    server_kp: Arc<StaticServerKeypair>,
    auth_verifier: Arc<Mutex<EpochVerifier>>,
    psk: Option<PskSecret>,
    obfs_key: ObfsKey,
    has_explicit_obfs_key: bool,
    sessions: Arc<ShardedSessionTable>,
    ipam: Arc<Mutex<IpamPool>>,
    pool_v4_net: Ipv4Cidr,
    pool_v6_net: Ipv6Cidr,
    allow_private_egress: bool,
    max_sessions: usize,
    own_listen_addrs: Arc<Vec<SocketAddr>>,
    blocked_host_ips: Arc<Vec<IpAddr>>,
    next_session_id: Arc<AtomicU64>,
    downlink_router: DownlinkRouter,
    handover_cache: HandoverCache,
    tcp_active_sessions: Arc<AtomicUsize>,
    handshake_worker_sem: Arc<Semaphore>,
    stats: Arc<ServerStats>,
    mode: UdpShellMode,
    server_mode: ServerMode,
    tun_device: Option<TunDevice>,
    relay_ctx: ServerRelayContext,
    require_cookie: bool,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let bundle = server_kp.public_bundle();
    let raw_shell = RawUdpShell::new();
    let quic_mask = pre_auth.quic_mask.clone();
    let probe_shield = QuicActiveProbeResponder::with_subnet_limit(
        blake3::derive_key("morphpq.v2.udp.active.probe.shield", obfs_key.as_bytes()),
        4_096,
        32,
    );
    let direct_relay_sink: Arc<dyn DirectUdpRelaySink> = Arc::new(WorkerUdpRelaySink {
        socket: Arc::clone(&socket),
        sessions: Arc::clone(&sessions),
        quic_mask: quic_mask.clone(),
        stats: Arc::clone(&stats),
    });
    let mut rx_arena = Box::new(PacketArena::<16>::new());
    let mut tx_raw_arena = Box::new(PacketArena::<16>::new());
    let mut tx_wire_arena = Box::new(PacketArena::<16>::new());
    let mut buf = vec![0u8; 65_535];

    loop {
        let first_recv = tokio::select! {
            _ = shutdown_rx.changed() => break,
            r = socket.recv_from(&mut buf) => r,
        };
        let mut first_pair = match first_recv {
            Ok(pair) => Some(pair),
            Err(_) => {
                stats.io_errors.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(LISTENER_IO_BACKOFF).await;
                continue;
            }
        };

        for _burst_idx in 0..DEFAULT_TUN_BATCH_SIZE {
            let (len, src_addr) = match first_pair.take() {
                Some(pair) => pair,
                None => match socket.try_recv_from(&mut buf) {
                    Ok(pair) => pair,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                },
            };
            if !is_valid_outer_peer_addr(
                src_addr,
                Some(pool_v4_net),
                Some(pool_v6_net),
                &own_listen_addrs,
                &blocked_host_ips,
            ) {
                continue;
            }
            let datagram = &buf[..len];

            // 1. Zero-Allocation `PacketArena` in-place wire shell unwrapping (`Faz P` `C53-03`).
            let mut rx_guard = if len <= PACKET_ARENA_SLOT_LEN {
                ArenaSlotGuard::acquire(&mut rx_arena)
            } else {
                None
            };
            let mut heap_raw_frame: Option<Vec<u8>> = None;

            let (shell_id, frame_off, frame_len): (ShellId, usize, usize) =
                if let Some(ref mut guard) = rx_guard {
                    guard.buf_mut()[..len].copy_from_slice(datagram);
                    guard.mark_written(len);
                    match mode {
                        UdpShellMode::RawUdp => match raw_shell.unwrap(&guard.buf()[..len]) {
                            Ok(s) => (ShellId::RawUdp, 0, s.len()),
                            Err(_) => continue,
                        },
                        UdpShellMode::QuicV1Mask => {
                            let is_short = (datagram[0] & 0xE0) == 0x40;
                            match quic_mask.unwrap_server_in_place(&mut guard.buf_mut()[..len]) {
                                Ok((_dcid, slice)) => {
                                    let flen = slice.len();
                                    let foff = if is_short { 15 } else { 0 };
                                    (ShellId::QuicV1Mask, foff, flen)
                                }
                                Err(_) => {
                                    if let Some(decoy_pkt) = probe_shield
                                        .respond_to_foreign_probe(datagram, src_addr.ip())
                                    {
                                        if socket.send_to(&decoy_pkt, src_addr).await.is_ok() {
                                            stats
                                                .quic_active_probes_deflected
                                                .fetch_add(1, Ordering::Relaxed);
                                        }
                                    }
                                    continue;
                                }
                            }
                        }
                        UdpShellMode::H3Masque => {
                            let is_short = (datagram[0] & 0xE0) == 0x40;
                            match quic_mask.unwrap_server_in_place(&mut guard.buf_mut()[..len]) {
                                Ok((_dcid, slice)) => {
                                    if !is_short || slice.len() == PQ_RESUME_INIT_LEN {
                                        let flen = slice.len();
                                        let foff = if is_short { 15 } else { 0 };
                                        (ShellId::H3Masque, foff, flen)
                                    } else if let Ok(inner) = strip_h3_masque_datagram_frame(
                                        slice,
                                        H3_MASQUE_DEFAULT_QSID,
                                        0x00,
                                    ) {
                                        let prefix = slice.len().saturating_sub(inner.len());
                                        (ShellId::H3Masque, 15 + prefix, inner.len())
                                    } else {
                                        continue;
                                    }
                                }
                                Err(_) => {
                                    if let Some(decoy_pkt) = probe_shield
                                        .respond_to_foreign_probe(datagram, src_addr.ip())
                                    {
                                        if socket.send_to(&decoy_pkt, src_addr).await.is_ok() {
                                            stats
                                                .quic_active_probes_deflected
                                                .fetch_add(1, Ordering::Relaxed);
                                        }
                                    }
                                    continue;
                                }
                            }
                        }
                        UdpShellMode::Auto => {
                            let is_short = (datagram[0] & 0xE0) == 0x40;
                            if let Ok((_dcid, slice)) =
                                quic_mask.unwrap_server_in_place(&mut guard.buf_mut()[..len])
                            {
                                if is_short {
                                    if let Ok(inner) = strip_h3_masque_datagram_frame(
                                        slice,
                                        H3_MASQUE_DEFAULT_QSID,
                                        0x00,
                                    ) {
                                        let prefix = slice.len().saturating_sub(inner.len());
                                        (ShellId::H3Masque, 15 + prefix, inner.len())
                                    } else {
                                        (ShellId::QuicV1Mask, 15, slice.len())
                                    }
                                } else {
                                    (ShellId::QuicV1Mask, 0, slice.len())
                                }
                            } else if let Some(decoy_pkt) =
                                probe_shield.respond_to_foreign_probe(datagram, src_addr.ip())
                            {
                                if socket.send_to(&decoy_pkt, src_addr).await.is_ok() {
                                    stats
                                        .quic_active_probes_deflected
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                                continue;
                            } else if !has_explicit_obfs_key {
                                guard.buf_mut()[..len].copy_from_slice(datagram);
                                if let Ok(s) = raw_shell.unwrap(&guard.buf()[..len]) {
                                    (ShellId::RawUdp, 0, s.len())
                                } else {
                                    continue;
                                }
                            } else {
                                continue;
                            }
                        }
                    }
                } else {
                    match mode {
                        UdpShellMode::RawUdp => match raw_shell.unwrap(datagram) {
                            Ok(slice) => {
                                let v = slice.to_vec();
                                let l = v.len();
                                heap_raw_frame = Some(v);
                                (ShellId::RawUdp, 0, l)
                            }
                            Err(_) => continue,
                        },
                        UdpShellMode::QuicV1Mask => match quic_mask.unwrap_server(datagram) {
                            Ok((_dcid, frame)) => {
                                let l = frame.len();
                                heap_raw_frame = Some(frame);
                                (ShellId::QuicV1Mask, 0, l)
                            }
                            Err(_) => {
                                if let Some(decoy_pkt) =
                                    probe_shield.respond_to_foreign_probe(datagram, src_addr.ip())
                                {
                                    if socket.send_to(&decoy_pkt, src_addr).await.is_ok() {
                                        stats
                                            .quic_active_probes_deflected
                                            .fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                                continue;
                            }
                        },
                        UdpShellMode::H3Masque => match quic_mask.unwrap_server(datagram) {
                            Ok((_dcid, frame)) => {
                                let is_short = (datagram[0] & 0xE0) == 0x40;
                                if !is_short || frame.len() == PQ_RESUME_INIT_LEN {
                                    let l = frame.len();
                                    heap_raw_frame = Some(frame);
                                    (ShellId::H3Masque, 0, l)
                                } else if let Ok(inner) = strip_h3_masque_datagram_frame(
                                    &frame,
                                    H3_MASQUE_DEFAULT_QSID,
                                    0x00,
                                ) {
                                    let v = inner.to_vec();
                                    let l = v.len();
                                    heap_raw_frame = Some(v);
                                    (ShellId::H3Masque, 0, l)
                                } else {
                                    continue;
                                }
                            }
                            Err(_) => {
                                if let Some(decoy_pkt) =
                                    probe_shield.respond_to_foreign_probe(datagram, src_addr.ip())
                                {
                                    if socket.send_to(&decoy_pkt, src_addr).await.is_ok() {
                                        stats
                                            .quic_active_probes_deflected
                                            .fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                                continue;
                            }
                        },
                        UdpShellMode::Auto => {
                            if let Ok((_dcid, frame)) = quic_mask.unwrap_server(datagram) {
                                let is_short = (datagram[0] & 0xE0) == 0x40;
                                if is_short {
                                    if let Ok(inner) = strip_h3_masque_datagram_frame(
                                        &frame,
                                        H3_MASQUE_DEFAULT_QSID,
                                        0x00,
                                    ) {
                                        let v = inner.to_vec();
                                        let l = v.len();
                                        heap_raw_frame = Some(v);
                                        (ShellId::H3Masque, 0, l)
                                    } else {
                                        let l = frame.len();
                                        heap_raw_frame = Some(frame);
                                        (ShellId::QuicV1Mask, 0, l)
                                    }
                                } else {
                                    let l = frame.len();
                                    heap_raw_frame = Some(frame);
                                    (ShellId::QuicV1Mask, 0, l)
                                }
                            } else if let Some(decoy_pkt) =
                                probe_shield.respond_to_foreign_probe(datagram, src_addr.ip())
                            {
                                if socket.send_to(&decoy_pkt, src_addr).await.is_ok() {
                                    stats
                                        .quic_active_probes_deflected
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                                continue;
                            } else if !has_explicit_obfs_key {
                                if let Ok(slice) = raw_shell.unwrap(datagram) {
                                    let v = slice.to_vec();
                                    let l = v.len();
                                    heap_raw_frame = Some(v);
                                    (ShellId::RawUdp, 0, l)
                                } else {
                                    continue;
                                }
                            } else {
                                continue;
                            }
                        }
                    }
                };

            let raw_frame: &mut [u8] = if let Some(ref mut guard) = rx_guard {
                &mut guard.buf_mut()[frame_off..frame_off + frame_len]
            } else {
                &mut heap_raw_frame.as_mut().unwrap()[..frame_len]
            };
            if raw_frame.is_empty() {
                continue;
            }

            // 2. Zero-lock stack fragment MAC pre-filter (`[DISC-05]`): 99.99% of transport
            //    datagrams skip pre-auth shard locking altogether.
            let is_client_frag = peek_handshake_fragment_meta_with_keys(
                &pre_auth.fmask_key,
                &pre_auth.mac1_key,
                raw_frame,
            )
            .is_ok_and(|m| m.wire_type == WIRE_CLIENT_FRAG);

            if is_client_frag {
                let shard_idx = UdpPreAuthPool::shard_idx(src_addr);
                let (insert_res, ring_under_load) = {
                    let Ok(mut shard) = pre_auth.shards[shard_idx].lock() else {
                        continue;
                    };
                    let res = if shell_id.is_quic_family() {
                        shard.reassembly_s1.insert_from_peer_addr(src_addr, raw_frame)
                    } else {
                        shard.reassembly_s0.insert_from_peer_addr(src_addr, raw_frame)
                    };
                    let under_load =
                        shard.reassembly_s0.is_under_load() || shard.reassembly_s1.is_under_load();
                    (res, under_load)
                };

                match insert_res {
                    Ok(None) => continue,
                    Err(_) => {}
                    Ok(Some(reassembled)) => {
                        let ch = reassembled.payload;
                        let handshake_id = reassembled.handshake_id;
                        if ch.len() != CLIENT_HELLO_LEN || ch[0] != MSG_CLIENT_HELLO {
                            stats.handshakes_rejected.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        let expected_mac1 = bundle.compute_mac1(&ch[..CLIENT_HELLO_LEN - 32]);
                        let received_mac1 = &ch[CLIENT_HELLO_LEN - 32..CLIENT_HELLO_LEN - 16];
                        if expected_mac1.ct_eq(received_mac1).unwrap_u8() != 1 {
                            stats.handshakes_rejected.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }

                        let now = Instant::now();
                        let rate_under_load = pre_auth.hs_rate.record_and_is_under_load(now);
                        let cookie_challenge = {
                            if let Ok(mut cg) = pre_auth.cookie_gen.write() {
                                cg.rotate_if_needed(&mut OsRng, now);
                                if (require_cookie || ring_under_load || rate_under_load)
                                    && cg.verify_client_hello_mac2(src_addr, &ch).is_err()
                                {
                                    let mut mac1_arr = [0u8; 16];
                                    mac1_arr.copy_from_slice(received_mac1);
                                    cg.build_cookie_reply(
                                        &mut OsRng,
                                        src_addr,
                                        &handshake_id,
                                        &mac1_arr,
                                        now,
                                    )
                                    .ok()
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        };
                        if let Some(cookie_reply) = cookie_challenge {
                            if !shell_id.is_quic_family()
                                || quic_mask.has_completed_initial_for_handshake(&handshake_id)
                            {
                                if let Some(wire) =
                                    wrap_udp_frame(shell_id, &quic_mask, &cookie_reply)
                                {
                                    let _ = socket.send_to(&wire, src_addr).await;
                                    stats.cookie_challenges_sent.fetch_add(1, Ordering::Relaxed);
                                }
                            } else {
                                let qm = quic_mask.clone();
                                let sock = Arc::clone(&socket);
                                let st = Arc::clone(&stats);
                                tokio::spawn(async move {
                                    if wait_for_shell1_initial_gate(shell_id, &qm, &handshake_id)
                                        .await
                                    {
                                        if let Some(wire) =
                                            wrap_udp_frame(shell_id, &qm, &cookie_reply)
                                        {
                                            let _ = sock.send_to(&wire, src_addr).await;
                                            st.cookie_challenges_sent
                                                .fetch_add(1, Ordering::Relaxed);
                                        }
                                    }
                                });
                            }
                            continue;
                        }

                        let retry_key = HandshakeRetryKey {
                            src_addr,
                            shell_id,
                            handshake_id,
                            ch_hash: *blake3::hash(&ch).as_bytes(),
                        };
                        let cached_sh_frags = pre_auth.shards[shard_idx]
                            .lock()
                            .ok()
                            .and_then(|mut s| s.retry_cache.get(&retry_key, now));
                        if let Some(cached_frags) = cached_sh_frags {
                            if !shell_id.is_quic_family()
                                || quic_mask.has_completed_initial_for_handshake(&handshake_id)
                            {
                                for frag in &cached_frags {
                                    if let Some(wire) = wrap_udp_frame(shell_id, &quic_mask, frag) {
                                        let _ = socket.send_to(&wire, src_addr).await;
                                    }
                                }
                            } else {
                                let qm = quic_mask.clone();
                                let sock = Arc::clone(&socket);
                                tokio::spawn(async move {
                                    if wait_for_shell1_initial_gate(shell_id, &qm, &handshake_id)
                                        .await
                                    {
                                        for frag in &cached_frags {
                                            if let Some(wire) = wrap_udp_frame(shell_id, &qm, frag)
                                            {
                                                let _ = sock.send_to(&wire, src_addr).await;
                                            }
                                        }
                                    }
                                });
                            }
                            continue;
                        }

                        // M-11: Enforce per-subnet-shard ML-KEM-1024 decapsulation burst ceiling
                        // before acquiring global `handshake_worker_sem` (`spawn_blocking` pool).
                        let subnet_flooded = pre_auth.shards[shard_idx]
                            .lock()
                            .map(|s| s.subnet_hs_rate.record_and_is_under_load(now))
                            .unwrap_or(true);
                        if subnet_flooded {
                            stats.handshakes_rejected.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }

                        let Ok(hs_permit) = Arc::clone(&handshake_worker_sem).try_acquire_owned()
                        else {
                            stats.handshakes_rejected.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };

                        let kp_c = Arc::clone(&server_kp);
                        let verifier_c = Arc::clone(&auth_verifier);
                        let psk_c = psk.clone();
                        let sessions_c = Arc::clone(&sessions);
                        let ipam_c = Arc::clone(&ipam);
                        let next_sid_c = Arc::clone(&next_session_id);
                        let router_c = Arc::clone(&downlink_router);
                        let handover_c = Arc::clone(&handover_cache);
                        let tcp_active_c = Arc::clone(&tcp_active_sessions);
                        let pre_auth_c = Arc::clone(&pre_auth);
                        let stats_c = Arc::clone(&stats);
                        let socket_c = Arc::clone(&socket);
                        let bundle_c = bundle.clone();
                        let quic_mask_c = quic_mask.clone();

                        tokio::spawn(async move {
                    let _permit = hs_permit;
                    if !wait_for_shell1_initial_gate(shell_id, &quic_mask_c, &handshake_id).await {
                        stats_c.handshakes_rejected.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    let blocking_res = tokio::task::spawn_blocking(move || {
                        let session_id = next_sid_c.fetch_add(1, Ordering::Relaxed);
                        let now_unix = current_unix_secs();
                        let psk_bytes = psk_c.as_ref().map(|p| p.as_bytes());
                        let mut allocated_lease: Option<IpLease> = None;
                        let mut voprf_spent: Option<(u32, [u8; 64])> = None;
                        let mut negotiated_shell = shell_id;

                        let bundle_digest = kp_c.public_bundle().blake3_digest();
                        let respond_res = server_respond_with_psk(
                            &mut OsRng,
                            &kp_c,
                            &ch,
                            psk_bytes,
                            |auth, h3| {
                                let candidate_shell = if mode == UdpShellMode::Auto
                                    && shell_id == ShellId::QuicV1Mask
                                    && (auth.morph_caps & MORPH_CAPS_SHELL4_BIT) != 0
                                {
                                    ShellId::H3Masque
                                } else {
                                    shell_id
                                };
                                verify_auth_with_handover(
                                    &verifier_c,
                                    &handover_c,
                                    &sessions_c,
                                    &ipam_c,
                                    &router_c,
                                    candidate_shell,
                                    &bundle_digest,
                                    auth,
                                    h3,
                                    psk_bytes,
                                    now_unix,
                                )?;
                                negotiated_shell = candidate_shell;
                                if matches!(auth.auth_mode, AUTH_MODE_VOPRF | AUTH_MODE_VOPRF_BOUND)
                                {
                                    voprf_spent = Some((auth.epoch_id, auth.credential));
                                }
                                if !has_global_session_capacity(
                                    &sessions_c,
                                    &tcp_active_c,
                                    &ipam_c,
                                    &router_c,
                                    max_sessions,
                                ) {
                                    return Err(MorphError::AuthRejected);
                                }
                                // Allocate IPAM lease STRICTLY AFTER client auth passes (`UNIF-05`)!
                                let lease = allocate_lease_with_idle_sweep(
                                    &ipam_c, &sessions_c, &router_c, session_id,
                                )
                                .ok_or(MorphError::AuthRejected)?;
                                allocated_lease = Some(lease);
                                Ok(build_server_meta(
                                    candidate_shell,
                                    extract_requested_profile(auth),
                                    lease,
                                ))
                            });

                        let (rx_auth, _meta, sh_bytes, keys) = match respond_res {
                            Ok(ok) => ok,
                            Err(_) => {
                                rollback_voprf_spend(&verifier_c, voprf_spent);
                                if allocated_lease.is_some() {
                                    release_unconfirmed_lease(&ipam_c, session_id);
                                }
                                return None;
                            }
                        };
                        let lease = match allocated_lease {
                            Some(l) => l,
                            None => {
                                rollback_voprf_spend(&verifier_c, voprf_spent);
                                return None;
                            }
                        };
                        let client_profile = extract_requested_profile(&rx_auth);
                        let (sid_epoch, secs_into_epoch) = current_sid_clock();
                        let inserted = sessions_c.insert_with_id_and_lease_detailed(
                            session_id,
                            keys,
                            src_addr,
                            negotiated_shell.as_u8(),
                            client_profile,
                            lease,
                            sid_epoch,
                            secs_into_epoch,
                        );
                        match inserted {
                            Ok((assigned_id, evicted_entries)) => {
                                release_evicted_sessions(&ipam_c, &router_c, evicted_entries);
                                register_downlink(
                                    &router_c,
                                    assigned_id,
                                    lease,
                                    DownlinkTarget::Udp,
                                );
                                if let Some((epoch_id, cred)) = voprf_spent {
                                    if let Ok(mut hc) = handover_c.lock() {
                                        hc.insert(
                                            *blake3::hash(&cred).as_bytes(),
                                            PendingHandoverEntry {
                                                session_id: assigned_id,
                                                epoch_id,
                                                shell_id: negotiated_shell,
                                                created_at: Instant::now(),
                                                is_tcp: false,
                                                tcp_cancel_tx: None,
                                                handover_state: None,
                                            },
                                            Instant::now(),
                                        );
                                    }
                                }
                                Some((sh_bytes, negotiated_shell))
                            }
                            Err(_) => {
                                rollback_voprf_spend(&verifier_c, voprf_spent);
                                release_unconfirmed_lease(&ipam_c, session_id);
                                None
                            }
                        }
                    })
                    .await;

                    match blocking_res {
                        Ok(Some((sh_bytes, eff_shell))) => {
                            if let Ok(sh_frags) = fragment_handshake_with_rng(
                                &mut OsRng,
                                &bundle_c,
                                WIRE_SERVER_FRAG,
                                &handshake_id,
                                &sh_bytes,
                                SERVER_FRAG_COUNT,
                            ) {
                                if let Ok(mut shard) = pre_auth_c.shards[shard_idx].lock() {
                                    shard.retry_cache.insert(
                                        retry_key,
                                        sh_frags.clone(),
                                        Instant::now(),
                                    );
                                }
                                for frag in &sh_frags {
                                    if let Some(wire) =
                                        wrap_udp_frame(eff_shell, &quic_mask_c, frag)
                                    {
                                        let _ = socket_c.send_to(&wire, src_addr).await;
                                    }
                                }
                                stats_c
                                    .handshakes_completed
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        _ => {
                            stats_c.handshakes_rejected.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                });
                        continue;
                    }
                }
            }

            // 2b. Single-Datagram `< 60 ms` Unlinkable `PQ-Resumption` (`Faz S`, `1,212 B -> 120 B`).
            if raw_frame.len() == PQ_RESUME_INIT_LEN
                && is_pq_resume_init_frame(&pre_auth.fmask_key, raw_frame)
            {
                if let Ok(_hs_permit) = handshake_worker_sem.try_acquire() {
                    if let Some(resp_bytes) = try_accept_pq_resumption_datagram(
                        &pre_auth,
                        &sessions,
                        &ipam,
                        &downlink_router,
                        &tcp_active_sessions,
                        &next_session_id,
                        max_sessions,
                        src_addr,
                        shell_id,
                        raw_frame,
                    ) {
                        if let Some(wire) = wrap_udp_frame(shell_id, &quic_mask, &resp_bytes) {
                            if socket.send_to(&wire, src_addr).await.is_ok() {
                                stats
                                    .pq_resumptions_completed
                                    .fetch_add(1, Ordering::Relaxed);
                                stats.handshakes_completed.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    } else {
                        stats.handshakes_rejected.fetch_add(1, Ordering::Relaxed);
                    }
                } else {
                    stats.handshakes_rejected.fetch_add(1, Ordering::Relaxed);
                }
                continue;
            }

            // 3. Zero-Allocation `PacketArena` Transport Data Plane (`Faz P` `C53-03` & `C53-05`).
            let (sid_epoch, secs_into_epoch) = current_sid_clock();
            match server_mode {
                ServerMode::EchoBench => {
                    if raw_frame.len() <= PACKET_ARENA_SLOT_LEN.saturating_sub(96) {
                        let mut tx_raw_guard = ArenaSlotGuard::acquire(&mut tx_raw_arena);
                        let mut tx_wire_guard = ArenaSlotGuard::acquire(&mut tx_wire_arena);
                        if let (Some(ref mut raw_out), Some(ref mut wire_out)) =
                            (&mut tx_raw_guard, &mut tx_wire_guard)
                        {
                            let Ok((dec, chal_opt, path_resp_opt, reply_opt)) = sessions
                                .process_client_packet_in_place_for_shell(
                                    src_addr,
                                    shell_id.as_u8(),
                                    raw_frame,
                                    sid_epoch,
                                    secs_into_epoch,
                                    Some(raw_out.buf_mut()),
                                )
                            else {
                                continue;
                            };
                            if dec.roamed {
                                stats.roaming_events.fetch_add(1, Ordering::Relaxed);
                            }
                            if dec.is_chaff {
                                stats.chaff_frames_absorbed.fetch_add(1, Ordering::Relaxed);
                            }
                            if !dec.pq_rekey_replies.is_empty() {
                                for (target_addr, _sh, quic_s2c_dcid, rk_pkt) in
                                    &dec.pq_rekey_replies
                                {
                                    if let Some(wire) = wrap_udp_frame_with_dcid(
                                        shell_id,
                                        &quic_mask,
                                        quic_s2c_dcid,
                                        rk_pkt,
                                    ) {
                                        let _ = socket.send_to(&wire, *target_addr).await;
                                    }
                                }
                                stats.pq_rekeys_completed.fetch_add(1, Ordering::Relaxed);
                            }
                            if let Some((target_addr, _sh, quic_s2c_dcid, chal_pkt)) = chal_opt {
                                if let Some(wire) = wrap_udp_frame_with_dcid(
                                    shell_id,
                                    &quic_mask,
                                    &quic_s2c_dcid,
                                    &chal_pkt,
                                ) {
                                    let _ = socket.send_to(&wire, target_addr).await;
                                }
                            }
                            if let Some((target_addr, _sh, quic_s2c_dcid, resp_pkt)) = path_resp_opt
                            {
                                if let Some(wire) = wrap_udp_frame_with_dcid(
                                    shell_id,
                                    &quic_mask,
                                    &quic_s2c_dcid,
                                    &resp_pkt,
                                ) {
                                    let _ = socket.send_to(&wire, target_addr).await;
                                }
                            }
                            if dec.is_ticket_request {
                                send_in_band_resumption_ticket(
                                    &socket,
                                    &pre_auth,
                                    &sessions,
                                    &quic_mask,
                                    &stats,
                                    shell_id,
                                    dec.session_id,
                                    sid_epoch,
                                )
                                .await;
                                continue;
                            }
                            if let Some((target_addr, _active_shell, quic_s2c_dcid, reply_len)) =
                                reply_opt
                            {
                                raw_out.mark_written(reply_len);
                                if let Some(wire_len) = wrap_udp_frame_with_dcid_into(
                                    shell_id,
                                    &quic_mask,
                                    &quic_s2c_dcid,
                                    &raw_out.buf()[..reply_len],
                                    wire_out.buf_mut(),
                                ) {
                                    wire_out.mark_written(wire_len);
                                    if socket
                                        .send_to(&wire_out.buf()[..wire_len], target_addr)
                                        .await
                                        .is_ok()
                                    {
                                        stats.packets_echoed.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            }
                            continue;
                        }
                    }

                    // Jumbo (> 1,952 B) fallback path.
                    let Ok((dec, chal_opt, path_resp_opt, reply_opt)) = sessions
                        .process_client_packet_with_replies_for_shell(
                            src_addr,
                            shell_id.as_u8(),
                            raw_frame,
                            sid_epoch,
                            secs_into_epoch,
                            true,
                        )
                    else {
                        continue;
                    };
                    if dec.roamed {
                        stats.roaming_events.fetch_add(1, Ordering::Relaxed);
                    }
                    if dec.is_chaff {
                        stats.chaff_frames_absorbed.fetch_add(1, Ordering::Relaxed);
                    }
                    if !dec.pq_rekey_replies.is_empty() {
                        for (target_addr, _sh, quic_s2c_dcid, rk_pkt) in &dec.pq_rekey_replies {
                            if let Some(wire) = wrap_udp_frame_with_dcid(
                                shell_id,
                                &quic_mask,
                                quic_s2c_dcid,
                                rk_pkt,
                            ) {
                                let _ = socket.send_to(&wire, *target_addr).await;
                            }
                        }
                        stats.pq_rekeys_completed.fetch_add(1, Ordering::Relaxed);
                    }
                    if let Some((target_addr, _sh, quic_s2c_dcid, chal_pkt)) = chal_opt {
                        if let Some(wire) = wrap_udp_frame_with_dcid(
                            shell_id,
                            &quic_mask,
                            &quic_s2c_dcid,
                            &chal_pkt,
                        ) {
                            let _ = socket.send_to(&wire, target_addr).await;
                        }
                    }
                    if let Some((target_addr, _sh, quic_s2c_dcid, resp_pkt)) = path_resp_opt {
                        if let Some(wire) = wrap_udp_frame_with_dcid(
                            shell_id,
                            &quic_mask,
                            &quic_s2c_dcid,
                            &resp_pkt,
                        ) {
                            let _ = socket.send_to(&wire, target_addr).await;
                        }
                    }
                    if dec.is_ticket_request {
                        send_in_band_resumption_ticket(
                            &socket,
                            &pre_auth,
                            &sessions,
                            &quic_mask,
                            &stats,
                            shell_id,
                            dec.session_id,
                            sid_epoch,
                        )
                        .await;
                        continue;
                    }
                    if let Some((target_addr, _active_shell, quic_s2c_dcid, reply_pkt)) = reply_opt
                    {
                        if let Some(wire) = wrap_udp_frame_with_dcid(
                            shell_id,
                            &quic_mask,
                            &quic_s2c_dcid,
                            &reply_pkt,
                        ) {
                            if socket.send_to(&wire, target_addr).await.is_ok() {
                                stats.packets_echoed.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }
                ServerMode::Tun | ServerMode::RelayEntry => {
                    let Ok((dec, chal_opt, path_resp_opt, _)) = sessions
                        .process_client_packet_in_place_for_shell(
                            src_addr,
                            shell_id.as_u8(),
                            raw_frame,
                            sid_epoch,
                            secs_into_epoch,
                            None,
                        )
                    else {
                        continue;
                    };
                    if let Some((target_addr, _sh, quic_s2c_dcid, chal_pkt)) = chal_opt {
                        if let Some(wire) = wrap_udp_frame_with_dcid(
                            shell_id,
                            &quic_mask,
                            &quic_s2c_dcid,
                            &chal_pkt,
                        ) {
                            let _ = socket.send_to(&wire, target_addr).await;
                        }
                    }
                    if let Some((target_addr, _sh, quic_s2c_dcid, resp_pkt)) = path_resp_opt {
                        if let Some(wire) = wrap_udp_frame_with_dcid(
                            shell_id,
                            &quic_mask,
                            &quic_s2c_dcid,
                            &resp_pkt,
                        ) {
                            let _ = socket.send_to(&wire, target_addr).await;
                        }
                    }
                    if dec.roamed {
                        stats.roaming_events.fetch_add(1, Ordering::Relaxed);
                    }
                    if dec.is_pq_rekey {
                        if !dec.pq_rekey_replies.is_empty() {
                            for (target_addr, _sh, quic_s2c_dcid, rk_pkt) in &dec.pq_rekey_replies {
                                if let Some(wire) = wrap_udp_frame_with_dcid(
                                    shell_id,
                                    &quic_mask,
                                    quic_s2c_dcid,
                                    rk_pkt,
                                ) {
                                    let _ = socket.send_to(&wire, *target_addr).await;
                                }
                            }
                            stats.pq_rekeys_completed.fetch_add(1, Ordering::Relaxed);
                        }
                        continue;
                    }
                    if dec.is_chaff {
                        stats.chaff_frames_absorbed.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    if dec.is_ticket_request {
                        send_in_band_resumption_ticket(
                            &socket,
                            &pre_auth,
                            &sessions,
                            &quic_mask,
                            &stats,
                            shell_id,
                            dec.session_id,
                            sid_epoch,
                        )
                        .await;
                        continue;
                    }
                    let payload_slice =
                        &mut raw_frame[dec.payload_offset..dec.payload_offset + dec.payload_len];
                    if dec.is_path_control
                        || ((dec.frame_flags & FRAME_FLAG_KEEPALIVE) != 0
                            && payload_slice.is_empty())
                    {
                        continue;
                    }
                    if (dec.frame_flags & FRAME_FLAG_RELAY) != 0 {
                        if relay_ctx.mgr.is_enabled() {
                            match relay_ctx
                                .mgr
                                .process_relay_cell(
                                    dec.session_id,
                                    payload_slice,
                                    RelayReplySink::UdpDirect {
                                        session_id: dec.session_id,
                                        sink: Arc::clone(&direct_relay_sink),
                                    },
                                )
                                .await
                            {
                                Ok(RelayForwardOutcome::ForwardedToExit) => {
                                    sessions.record_confirmed_tun_rx(dec.session_id);
                                    stats
                                        .relay_capsules_forwarded
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                                Ok(RelayForwardOutcome::AbsorbedHopCover) => {
                                    sessions.record_confirmed_tun_rx(dec.session_id);
                                    stats
                                        .relay_cover_cells_absorbed
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                                Err(_) => {
                                    stats
                                        .relay_capsules_rejected
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        } else {
                            stats
                                .relay_capsules_rejected
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        continue;
                    }
                    if matches!(server_mode, ServerMode::RelayEntry) {
                        stats
                            .relay_capsules_rejected
                            .fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    match verify_egress_packet_with_host_ips(
                        payload_slice,
                        dec.assigned_v4,
                        dec.assigned_v6,
                        pool_v4_net,
                        pool_v6_net,
                        allow_private_egress,
                        &blocked_host_ips,
                    ) {
                        Ok(_) => {}
                        Err(DataPlaneError::ForbiddenDestination) => {
                            stats.forbidden_dst_drops.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        Err(_) => {
                            stats.spoof_drops.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                    }
                    if let Some(ref tun) = tun_device {
                        if clamp_tcp_mss_for_shell(payload_slice, tun.mtu(), shell_id).is_some() {
                            stats.tcp_mss_clamped.fetch_add(1, Ordering::Relaxed);
                        }
                        if tun.send_packet(payload_slice).await.is_ok() {
                            sessions.record_confirmed_tun_rx(dec.session_id);
                            stats
                                .packets_forwarded_to_tun
                                .fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_tcp_shell2_loop(
    listener: TcpListener,
    decoy_addr: SocketAddr,
    server_kp: Arc<StaticServerKeypair>,
    auth_verifier: Arc<Mutex<EpochVerifier>>,
    psk: Option<PskSecret>,
    obfs_key: ObfsKey,
    sessions: Arc<ShardedSessionTable>,
    ipam: Arc<Mutex<IpamPool>>,
    pool_v4_net: Ipv4Cidr,
    pool_v6_net: Ipv6Cidr,
    allow_private_egress: bool,
    max_sessions: usize,
    own_listen_addrs: Arc<Vec<SocketAddr>>,
    blocked_host_ips: Arc<Vec<IpAddr>>,
    next_session_id: Arc<AtomicU64>,
    downlink_router: DownlinkRouter,
    handover_cache: HandoverCache,
    tcp_active_sessions: Arc<AtomicUsize>,
    pre_auth_semaphore: Arc<Semaphore>,
    global_session_sem: Arc<Semaphore>,
    decoy_semaphore: Arc<Semaphore>,
    handshake_worker_sem: Arc<Semaphore>,
    knock_replay: Arc<Mutex<KnockReplayCache>>,
    stats: Arc<ServerStats>,
    server_mode: ServerMode,
    tun_device: Option<TunDevice>,
    relay_ctx: ServerRelayContext,
    handshake_timeout: Duration,
    idle_timeout: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let knock_verifier = Arc::new(Tls13KnockVerifier::with_obfs_key(&obfs_key));
    let boot_profile =
        DecoyTlsProfile::calibrate_from_origin(decoy_addr, "example.com", Duration::from_millis(750))
            .await;
    let decoy_profile = Arc::new(RwLock::new(boot_profile));
    {
        let dp_refresh = Arc::clone(&decoy_profile);
        let mut refresh_shut = shutdown_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = refresh_shut.changed() => break,
                    _ = tokio::time::sleep(Duration::from_secs(300)) => {
                        let refreshed = DecoyTlsProfile::calibrate_from_origin(
                            decoy_addr,
                            "example.com",
                            Duration::from_millis(1_000),
                        )
                        .await;
                        if let Ok(mut g) = dp_refresh.write() {
                            *g = refreshed;
                        }
                    }
                }
            }
        });
    }
    loop {
        let accept_res = tokio::select! {
            _ = shutdown_rx.changed() => break,
            r = listener.accept() => r,
        };
        let (stream, peer) = match accept_res {
            Ok(pair) => pair,
            Err(_) => {
                stats.io_errors.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(LISTENER_IO_BACKOFF).await;
                continue;
            }
        };
        if !is_valid_outer_peer_addr(
            peer,
            Some(pool_v4_net),
            Some(pool_v6_net),
            &own_listen_addrs,
            &blocked_host_ips,
        ) {
            drop(stream);
            continue;
        }
        let Ok(pre_auth_permit) = Arc::clone(&pre_auth_semaphore).try_acquire_owned() else {
            drop(stream);
            stats
                .tcp_connections_rejected
                .fetch_add(1, Ordering::Relaxed);
            stats.handshakes_rejected.fetch_add(1, Ordering::Relaxed);
            continue;
        };

        let kp = Arc::clone(&server_kp);
        let verifier = Arc::clone(&auth_verifier);
        let psk_c = psk.clone();
        let kv_c = Arc::clone(&knock_verifier);
        let dp_c = Arc::clone(&decoy_profile);
        let sess_c = Arc::clone(&sessions);
        let ipam_c = Arc::clone(&ipam);
        let host_ips_c = Arc::clone(&blocked_host_ips);
        let next_sid_c = Arc::clone(&next_session_id);
        let router_c = Arc::clone(&downlink_router);
        let handover_c = Arc::clone(&handover_cache);
        let tcp_active_c = Arc::clone(&tcp_active_sessions);
        let session_sem_c = Arc::clone(&global_session_sem);
        let decoy_sem_c = Arc::clone(&decoy_semaphore);
        let hs_sem_c = Arc::clone(&handshake_worker_sem);
        let replay_c = Arc::clone(&knock_replay);
        let st = Arc::clone(&stats);
        let tun_c = tun_device.clone();
        let relay_c = relay_ctx.clone();
        let shut_c = shutdown_rx.clone();
        tokio::spawn(async move {
            handle_tcp_shell2_conn(
                stream,
                decoy_addr,
                kp,
                verifier,
                psk_c,
                kv_c,
                dp_c,
                sess_c,
                ipam_c,
                pool_v4_net,
                pool_v6_net,
                allow_private_egress,
                max_sessions,
                host_ips_c,
                next_sid_c,
                router_c,
                handover_c,
                tcp_active_c,
                pre_auth_permit,
                session_sem_c,
                decoy_sem_c,
                hs_sem_c,
                replay_c,
                st,
                server_mode,
                tun_c,
                relay_c,
                handshake_timeout,
                idle_timeout,
                shut_c,
            )
            .await;
        });
    }
}

struct TcpHandshakeOutcome {
    session_id: u64,
    rx_auth: AuthPayload,
    sh_bytes: Vec<u8>,
    keys: morphpq_core::SessionKeys,
    lease: IpLease,
    voprf_spent: Option<(u32, [u8; 64])>,
    _session_permit: OwnedSemaphorePermit,
    _active_tcp_guard: ActiveTcpSessionGuard,
}

/// Offload TCP Shell 2 / Shell 3 ML-KEM-1024 handshake computation onto `tokio::task::spawn_blocking`
/// gated by `handshake_worker_sem` (`DOS-02`), acquiring `global_session_sem` + `ActiveTcpSessionGuard`
/// STRICTLY AFTER `verify_auth_with_handover` succeeds (`DOS-03`).
#[allow(clippy::too_many_arguments)]
async fn complete_tcp_handshake_blocking(
    shell_id: ShellId,
    ch_bytes: Vec<u8>,
    server_kp: Arc<StaticServerKeypair>,
    auth_verifier: Arc<Mutex<EpochVerifier>>,
    psk: Option<PskSecret>,
    sessions: Arc<ShardedSessionTable>,
    ipam: Arc<Mutex<IpamPool>>,
    downlink_router: DownlinkRouter,
    handover_cache: HandoverCache,
    tcp_active_sessions: Arc<AtomicUsize>,
    global_session_sem: Arc<Semaphore>,
    handshake_worker_sem: Arc<Semaphore>,
    next_session_id: Arc<AtomicU64>,
    max_sessions: usize,
    stats: &Arc<ServerStats>,
) -> Option<TcpHandshakeOutcome> {
    let Ok(hs_permit) = Arc::clone(&handshake_worker_sem).try_acquire_owned() else {
        stats.handshakes_rejected.fetch_add(1, Ordering::Relaxed);
        return None;
    };

    let blocking_res = tokio::task::spawn_blocking(move || {
        let session_id = next_session_id.fetch_add(1, Ordering::Relaxed);
        let now_unix = current_unix_secs();
        let psk_bytes = psk.as_ref().map(|p| p.as_bytes());
        let mut allocated_lease: Option<IpLease> = None;
        let mut voprf_spent: Option<(u32, [u8; 64])> = None;
        let mut acquired_slot: Option<(OwnedSemaphorePermit, ActiveTcpSessionGuard)> = None;
        let mut rejected_capacity = false;

        let bundle_digest = server_kp.public_bundle().blake3_digest();
        let respond_res = server_respond_with_psk(
            &mut OsRng,
            &server_kp,
            &ch_bytes,
            psk_bytes,
            |auth, h3| {
                let handed_over_tcp = verify_auth_with_handover(
                    &auth_verifier,
                    &handover_cache,
                    &sessions,
                    &ipam,
                    &downlink_router,
                    shell_id,
                    &bundle_digest,
                    auth,
                    h3,
                    psk_bytes,
                    now_unix,
                )?;
                if matches!(auth.auth_mode, AUTH_MODE_VOPRF | AUTH_MODE_VOPRF_BOUND) {
                    voprf_spent = Some((auth.epoch_id, auth.credential));
                }
            // Acquire global_session_sem + ActiveTcpSessionGuard STRICTLY AFTER auth succeeds (`DOS-03`).
            // If we just cancelled an unconfirmed TCP peer during handover, allow a brief bounded
            // window (<= 50ms) for the cancelled task's RAII guards to unwind cleanly even when `max_sessions == 1`.
            let max_attempts = if handed_over_tcp { 25 } else { 1 };
            let mut acquired: Option<(OwnedSemaphorePermit, ActiveTcpSessionGuard, IpLease)> = None;
            for attempt in 0..max_attempts {
                if let Ok(session_permit) = Arc::clone(&global_session_sem).try_acquire_owned() {
                    if has_global_session_capacity(
                        &sessions,
                        &tcp_active_sessions,
                        &ipam,
                        &downlink_router,
                        max_sessions,
                    ) {
                        let active_tcp_guard =
                            ActiveTcpSessionGuard::new(Arc::clone(&tcp_active_sessions));
                        if let Some(lease) = allocate_lease_with_idle_sweep(
                            &ipam,
                            &sessions,
                            &downlink_router,
                            session_id,
                        ) {
                            acquired = Some((session_permit, active_tcp_guard, lease));
                            break;
                        }
                    }
                }
                if attempt + 1 < max_attempts {
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
            let Some((session_permit, active_tcp_guard, lease)) = acquired else {
                rejected_capacity = true;
                return Err(MorphError::AuthRejected);
            };
            allocated_lease = Some(lease);
            acquired_slot = Some((session_permit, active_tcp_guard));
            Ok(build_server_meta(
                shell_id,
                extract_requested_profile(auth),
                lease,
            ))
        });

        let (rx_auth, _meta, sh_bytes, keys) = match respond_res {
            Ok(ok) => ok,
            Err(_) => {
                rollback_voprf_spend(&auth_verifier, voprf_spent);
                if allocated_lease.is_some() {
                    release_unconfirmed_lease(&ipam, session_id);
                }
                return Err(rejected_capacity);
            }
        };
        let (Some(lease), Some((session_permit, active_tcp_guard))) =
            (allocated_lease, acquired_slot)
        else {
            rollback_voprf_spend(&auth_verifier, voprf_spent);
            if allocated_lease.is_some() {
                release_unconfirmed_lease(&ipam, session_id);
            }
            return Err(rejected_capacity);
        };

        Ok(TcpHandshakeOutcome {
            session_id,
            rx_auth,
            sh_bytes,
            keys,
            lease,
            voprf_spent,
            _session_permit: session_permit,
            _active_tcp_guard: active_tcp_guard,
        })
    })
    .await;

    drop(hs_permit);

    match blocking_res {
        Ok(Ok(outcome)) => Some(outcome),
        Ok(Err(rejected_capacity)) => {
            if rejected_capacity {
                stats
                    .tcp_connections_rejected
                    .fetch_add(1, Ordering::Relaxed);
            }
            stats.handshakes_rejected.fetch_add(1, Ordering::Relaxed);
            None
        }
        Err(_) => {
            stats.handshakes_rejected.fetch_add(1, Ordering::Relaxed);
            None
        }
    }
}



#[allow(clippy::too_many_arguments)]
async fn handle_tcp_shell2_conn(
    stream: TcpStream,
    decoy_addr: SocketAddr,
    server_kp: Arc<StaticServerKeypair>,
    auth_verifier: Arc<Mutex<EpochVerifier>>,
    psk: Option<PskSecret>,
    knock_verifier: Arc<Tls13KnockVerifier>,
    decoy_profile: Arc<RwLock<DecoyTlsProfile>>,
    sessions: Arc<ShardedSessionTable>,
    ipam: Arc<Mutex<IpamPool>>,
    pool_v4_net: Ipv4Cidr,
    pool_v6_net: Ipv6Cidr,
    allow_private_egress: bool,
    max_sessions: usize,
    blocked_host_ips: Arc<Vec<IpAddr>>,
    next_session_id: Arc<AtomicU64>,
    downlink_router: DownlinkRouter,
    handover_cache: HandoverCache,
    tcp_active_sessions: Arc<AtomicUsize>,
    pre_auth_permit: OwnedSemaphorePermit,
    global_session_sem: Arc<Semaphore>,
    decoy_semaphore: Arc<Semaphore>,
    handshake_worker_sem: Arc<Semaphore>,
    knock_replay: Arc<Mutex<KnockReplayCache>>,
    stats: Arc<ServerStats>,
    server_mode: ServerMode,
    tun_device: Option<TunDevice>,
    relay_ctx: ServerRelayContext,
    handshake_timeout: Duration,
    idle_timeout: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let bundle = server_kp.public_bundle();
    let active_decoy_profile = decoy_profile
        .read()
        .map(|g| g.clone())
        .unwrap_or_else(|_| DecoyTlsProfile::synthetic_openssl35_default());
    let initial = match inspect_shell2_initial_flight_with_profile(
        stream,
        &knock_verifier,
        Some(&knock_replay),
        &active_decoy_profile,
        handshake_timeout,
    )
    .await
    {
        Ok(i) => i,
        Err(_) => {
            drop(pre_auth_permit);
            return;
        }
    };

    let mut tls_stream: Tls13FrameStream<TcpStream> = match initial {
        Shell2InitialFlight::DecoyFallback {
            client_stream,
            buffered,
            timed_out,
            replayed_knock,
        } => {
            drop(pre_auth_permit);
            if timed_out {
                stats.handshake_timeouts.fetch_add(1, Ordering::Relaxed);
            }
            if replayed_knock {
                stats.knock_replays_spliced.fetch_add(1, Ordering::Relaxed);
            }
            let Ok(_decoy_permit) = Arc::clone(&decoy_semaphore).try_acquire_owned() else {
                stats
                    .tcp_connections_rejected
                    .fetch_add(1, Ordering::Relaxed);
                return;
            };
            if splice_to_decoy_bounded(
                client_stream,
                buffered,
                decoy_addr,
                DEFAULT_DECOY_CONNECT_TIMEOUT,
                DEFAULT_DECOY_SPLICE_TIMEOUT,
            )
            .await
            .is_ok()
            {
                stats.decoy_splices.fetch_add(1, Ordering::Relaxed);
            }
            return;
        }
        Shell2InitialFlight::MorphPq(s) => s,
    };

    // Keep holding `pre_auth_permit` throughout `read_tls_client_hello` and authentication (`DOS-03`),
    // so unauthenticated Shell 2 peers NEVER consume `global_session_sem` or `tcp_active_sessions`.
    let ch_bytes =
        match tokio::time::timeout(handshake_timeout, read_tls_client_hello(&bundle, &mut tls_stream))
            .await
        {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                stats.handshakes_rejected.fetch_add(1, Ordering::Relaxed);
                tls_stream.send_fatal_alert_and_close(20).await;
                drop(pre_auth_permit);
                return;
            }
            Err(_) => {
                stats.handshake_timeouts.fetch_add(1, Ordering::Relaxed);
                stats.handshakes_rejected.fetch_add(1, Ordering::Relaxed);
                let _ = tokio::io::AsyncWriteExt::shutdown(&mut tls_stream.into_inner()).await;
                drop(pre_auth_permit);
                return;
            }
        };

    let outcome = complete_tcp_handshake_blocking(
        ShellId::Tls13Decoy,
        ch_bytes,
        server_kp,
        auth_verifier,
        psk,
        sessions,
        Arc::clone(&ipam),
        Arc::clone(&downlink_router),
        Arc::clone(&handover_cache),
        tcp_active_sessions,
        global_session_sem,
        handshake_worker_sem,
        next_session_id,
        max_sessions,
        &stats,
    )
    .await;

    let Some(TcpHandshakeOutcome {
        session_id,
        rx_auth,
        sh_bytes,
        keys,
        lease,
        voprf_spent,
        _session_permit,
        _active_tcp_guard,
    }) = outcome
    else {
        let max_j = (handshake_timeout.as_millis() as u64 / 2).clamp(5, 110);
        let min_j = 25u64.min(max_j);
        let jitter_ms = min_j + (OsRng.next_u64() % (max_j.saturating_sub(min_j) + 1));
        tokio::time::sleep(Duration::from_millis(jitter_ms)).await;
        tls_stream.send_fatal_alert_and_close(20).await;
        drop(pre_auth_permit);
        return;
    };
    drop(pre_auth_permit);

    let confirmed_rx = Arc::new(AtomicU64::new(0));
    let _lease_guard = SessionLeaseGuard::new(
        Arc::clone(&ipam),
        Arc::clone(&downlink_router),
        session_id,
        Arc::clone(&confirmed_rx),
    );
    let handover_state = Arc::new(AtomicU8::new(HANDOVER_STATE_UNCONFIRMED));

    match tokio::time::timeout(handshake_timeout, tls_stream.write_frame(&sh_bytes)).await {
        Ok(Ok(())) => {}
        Ok(Err(_)) => {
            // Do NOT rollback spent Blind-Schnorr token on write failure (`DOS-03`), preventing
            // infinite TCP Window=0 / RST ML-KEM churn. Register a single forward handover slot
            // (`Shell 2 -> Shell 3`) so legitimate DPI-RST `AdaptiveAuto` escalation still works.
            if let Some((epoch_id, cred)) = voprf_spent {
                if let Ok(mut hc) = handover_cache.lock() {
                    hc.insert(
                        *blake3::hash(&cred).as_bytes(),
                        PendingHandoverEntry {
                            session_id,
                            epoch_id,
                            shell_id: ShellId::Tls13Decoy,
                            created_at: Instant::now(),
                            is_tcp: true,
                            tcp_cancel_tx: None,
                            handover_state: Some(Arc::clone(&handover_state)),
                        },
                        Instant::now(),
                    );
                }
            }
            return;
        }
        Err(_) => {
            if let Some((epoch_id, cred)) = voprf_spent {
                if let Ok(mut hc) = handover_cache.lock() {
                    hc.insert(
                        *blake3::hash(&cred).as_bytes(),
                        PendingHandoverEntry {
                            session_id,
                            epoch_id,
                            shell_id: ShellId::Tls13Decoy,
                            created_at: Instant::now(),
                            is_tcp: true,
                            tcp_cancel_tx: None,
                            handover_state: Some(Arc::clone(&handover_state)),
                        },
                        Instant::now(),
                    );
                }
            }
            stats.handshake_timeouts.fetch_add(1, Ordering::Relaxed);
            return;
        }
    }
    stats.handshakes_completed.fetch_add(1, Ordering::Relaxed);

    let (handover_cancel_tx, mut handover_cancel_rx) = watch::channel(false);
    if let Some((epoch_id, cred)) = voprf_spent {
        if let Ok(mut hc) = handover_cache.lock() {
            hc.insert(
                *blake3::hash(&cred).as_bytes(),
                PendingHandoverEntry {
                    session_id,
                    epoch_id,
                    shell_id: ShellId::Tls13Decoy,
                    created_at: Instant::now(),
                    is_tcp: true,
                    tcp_cancel_tx: Some(handover_cancel_tx),
                    handover_state: Some(Arc::clone(&handover_state)),
                },
                Instant::now(),
            );
        }
    }

    let profile = extract_requested_profile(&rx_auth);

    match server_mode {
        ServerMode::EchoBench => {
            let mut ratchet = StreamRatchetState::new_server(keys);
            let mut rx_replay = ReplayWindow::new();
            let mut tx_counter = 1u64;
            let mut last_valid_uplink = tokio::time::Instant::now();

            loop {
                let idle_deadline = last_valid_uplink + idle_timeout;
                let frame = tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = handover_cancel_rx.changed() => break,
                    _ = tokio::time::sleep_until(idle_deadline) => break,
                    res = tls_stream.read_frame() => match res {
                        Ok(f) => f,
                        Err(_) => break,
                    },
                };
                let Some((is_control, is_pq_rekey, out_frames)) = process_stream_transport_frame(
                    &mut ratchet,
                    &mut rx_replay,
                    &mut tx_counter,
                    profile,
                    &frame,
                ) else {
                    // Shell 2 TLS 1.3 strict 1-strike fail-closed parity: emit encrypted Alert(2, 20) + FIN!
                    tls_stream.send_fatal_alert_and_close(20).await;
                    break;
                };
                last_valid_uplink = tokio::time::Instant::now();
                if is_pq_rekey {
                    let mut write_ok = true;
                    for rf in &out_frames {
                        if !matches!(
                            tokio::time::timeout(DEFAULT_TCP_WRITE_TIMEOUT, tls_stream.write_frame(rf))
                                .await,
                            Ok(Ok(()))
                        ) {
                            write_ok = false;
                            break;
                        }
                    }
                    if !write_ok {
                        break;
                    }
                    if out_frames.len() == 2 {
                        stats.pq_rekeys_completed.fetch_add(1, Ordering::Relaxed);
                    }
                    continue;
                }
                let Some(reply) = out_frames.first() else {
                    stats.chaff_frames_absorbed.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                if !is_control {
                    match handover_state.compare_exchange(
                        HANDOVER_STATE_UNCONFIRMED,
                        HANDOVER_STATE_CONFIRMED,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) | Err(HANDOVER_STATE_CONFIRMED) => {}
                        Err(_) => break,
                    }
                }
                if !matches!(
                    tokio::time::timeout(DEFAULT_TCP_WRITE_TIMEOUT, tls_stream.write_frame(reply))
                        .await,
                    Ok(Ok(()))
                ) {
                    break;
                }
                stats.packets_echoed.fetch_add(1, Ordering::Relaxed);
            }
        }
        ServerMode::Tun | ServerMode::RelayEntry => {
            // Full-duplex split (`DOS-04`) + CoDel/Head-Drop AQM preventing TCP-over-TCP bufferbloat.
            let dl_queue = Arc::new(TcpDownlinkQueue::with_defaults());
            register_downlink(
                &downlink_router,
                session_id,
                lease,
                DownlinkTarget::Tcp(ShellId::Tls13Decoy, Arc::clone(&dl_queue)),
            );

            let (mut tls_reader, mut tls_writer) = tls_stream.into_split();
            let stream_shaper_mode =
                ShaperMode::from_u8(stats.configured_daita_mode.load(Ordering::Relaxed));
            let ratchet = Arc::new(Mutex::new(StreamRatchetState::new_server_with_shaper(
                keys,
                stream_shaper_mode,
            )));
            let (session_stop_tx, session_stop_rx) = watch::channel(false);
            let (fatal_alert_tx, mut fatal_alert_rx) = tokio::sync::mpsc::channel::<u8>(1);
            let (pq_ctrl_tx, mut pq_ctrl_rx) =
                tokio::sync::mpsc::channel::<PqRekeyServerOutcome>(2);
            let (relay_ret_tx, mut relay_ret_rx) =
                tokio::sync::mpsc::channel::<Vec<u8>>(256);

            let tx_queue = Arc::clone(&dl_queue);
            let tx_ratchet = Arc::clone(&ratchet);
            let tx_stats = Arc::clone(&stats);
            let mut tx_shutdown_rx = shutdown_rx.clone();
            let mut tx_handover_rx = handover_cancel_rx.clone();
            let mut tx_stop_rx = session_stop_rx.clone();
            let tx_stop_tx = session_stop_tx.clone();
            let tx_guard = TaskAbortGuard::new(tokio::spawn(async move {
                let mut tx_counter = 1u64;
                loop {
                    let (maybe_down, codel_drops, is_rcap) = tokio::select! {
                        biased;
                        Some(alert_desc) = fatal_alert_rx.recv() => {
                            tls_writer.send_fatal_alert_and_close(alert_desc).await;
                            break;
                        }
                        _ = tx_shutdown_rx.changed() => break,
                        _ = tx_handover_rx.changed() => break,
                        _ = tx_stop_rx.changed() => break,
                        Some(pq_done) = pq_ctrl_rx.recv() => {
                            let frames = tx_ratchet.lock().ok().and_then(|mut r| {
                                seal_and_apply_stream_pq_rekey(&mut r, &mut tx_counter, profile, pq_done)
                            });
                            let Some([f0, f1]) = frames else { break; };
                            if !matches!(tokio::time::timeout(DEFAULT_TCP_WRITE_TIMEOUT, tls_writer.write_frame(&f0)).await, Ok(Ok(()))) {
                                break;
                            }
                            if !matches!(tokio::time::timeout(DEFAULT_TCP_WRITE_TIMEOUT, tls_writer.write_frame(&f1)).await, Ok(Ok(()))) {
                                break;
                            }
                            tx_stats.pq_rekeys_completed.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        Some(rcap) = relay_ret_rx.recv() => (Some(rcap), 0, true),
                        res = tx_queue.recv() => (res.0, res.1, false),
                        _ = tokio::time::sleep(Duration::from_millis(15)), if stream_shaper_mode != ShaperMode::Off => {
                            let due_chaff = {
                                let Ok(mut r) = tx_ratchet.lock() else { break; };
                                let (sid_epoch, _) = current_sid_clock();
                                r.poll_and_seal_due_chaff(&mut tx_counter, sid_epoch, Instant::now())
                            };
                            if let Some(cf) = due_chaff {
                                if !matches!(tokio::time::timeout(DEFAULT_TCP_WRITE_TIMEOUT, tls_writer.write_frame(&cf)).await, Ok(Ok(()))) {
                                    break;
                                }
                                tx_stats.chaff_frames_sent.fetch_add(1, Ordering::Relaxed);
                            }
                            continue;
                        }
                    };
                    if codel_drops > 0 {
                        tx_stats
                            .aqm_head_drops
                            .fetch_add(codel_drops as u64, Ordering::Relaxed);
                    }
                    let Some(ip_pkt) = maybe_down else {
                        break;
                    };
                    let dl_flags = if is_rcap { FRAME_FLAG_RELAY } else { 0 };
                    let (sealed, chaff_burst) = {
                        let Ok(mut r) = tx_ratchet.lock() else {
                            break;
                        };
                        let Some(s) = seal_stream_downlink_frame_flagged(
                            &mut r,
                            &mut tx_counter,
                            dl_flags,
                            profile,
                            &ip_pkt,
                        ) else {
                            break;
                        };
                        let (sid_epoch, _) = current_sid_clock();
                        let cb = r.seal_on_real_tx_chaff_burst(
                            &mut tx_counter,
                            ip_pkt.len(),
                            sid_epoch,
                            Instant::now(),
                        );
                        (s, cb)
                    };
                    let write_res = tokio::select! {
                        _ = tx_shutdown_rx.changed() => break,
                        _ = tx_handover_rx.changed() => break,
                        _ = tx_stop_rx.changed() => break,
                        res = tokio::time::timeout(
                            DEFAULT_TCP_WRITE_TIMEOUT,
                            tls_writer.write_frame(&sealed),
                        ) => res,
                    };
                    if !matches!(write_res, Ok(Ok(()))) {
                        break;
                    }
                    if is_rcap {
                        tx_stats
                            .relay_capsules_returned
                            .fetch_add(1, Ordering::Relaxed);
                    } else {
                        tx_stats
                            .packets_forwarded_from_tun
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    for cf in &chaff_burst {
                        if !matches!(tokio::time::timeout(DEFAULT_TCP_WRITE_TIMEOUT, tls_writer.write_frame(cf)).await, Ok(Ok(()))) {
                            break;
                        }
                        tx_stats.chaff_frames_sent.fetch_add(1, Ordering::Relaxed);
                    }
                }
                let _ = tx_stop_tx.send(true);
            }));

            let rx_ratchet = Arc::clone(&ratchet);
            let rx_stats = Arc::clone(&stats);
            let rx_confirmed = Arc::clone(&confirmed_rx);
            let rx_handover_state = Arc::clone(&handover_state);
            let rx_blocked_host_ips = Arc::clone(&blocked_host_ips);
            let rx_relay = relay_ctx.clone();
            let mut rx_stop_rx = session_stop_rx;
            let rx_stop_tx = session_stop_tx;
            let rx_guard = TaskAbortGuard::new(tokio::spawn(async move {
                let mut rx_replay = ReplayWindow::new();
                let mut last_valid_uplink = tokio::time::Instant::now();

                loop {
                    let idle_deadline = last_valid_uplink + idle_timeout;
                    let frame = tokio::select! {
                        _ = shutdown_rx.changed() => break,
                        _ = handover_cancel_rx.changed() => break,
                        _ = rx_stop_rx.changed() => break,
                        _ = tokio::time::sleep_until(idle_deadline) => break,
                        frame_res = tls_reader.read_frame() => match frame_res {
                            Ok(f) => f,
                            Err(WireError::SilentDrop) => {
                                let _ = fatal_alert_tx.send(20).await;
                                break;
                            }
                            Err(_) => break,
                        },
                    };
                    let opened = {
                        let Ok(mut r) = rx_ratchet.lock() else {
                            break;
                        };
                        open_stream_uplink_frame(&mut r, &mut rx_replay, &frame)
                    };
                    let Some((frame_flags, mut payload)) = opened else {
                        let _ = fatal_alert_tx.send(20).await;
                        break;
                    };
                    last_valid_uplink = tokio::time::Instant::now();
                    // Control frames (empty keepalives and path probes) refresh idle deadline ONLY — NEVER mark `confirmed_rx` (`DOS-07`).
                    if (frame_flags & FRAME_FLAG_PQ_REKEY) != 0 {
                        let pq_res = rx_ratchet
                            .lock()
                            .ok()
                            .and_then(|mut r| r.pq_rekey.ingest_init_frag(&mut OsRng, &payload).ok());
                        let Some(opt_done) = pq_res else {
                            let _ = fatal_alert_tx.send(20).await;
                            break;
                        };
                        if let Some(done) = opt_done {
                            let _ = pq_ctrl_tx.send(done).await;
                        }
                        continue;
                    }
                    if (frame_flags & FRAME_FLAG_CHAFF) != 0 {
                        rx_stats.chaff_frames_absorbed.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    if ((frame_flags & FRAME_FLAG_KEEPALIVE) != 0 && payload.is_empty())
                        || ((frame_flags & (FRAME_FLAG_PATH_CHALLENGE | FRAME_FLAG_PATH_RESPONSE)) != 0
                            && payload.len() == PATH_TOKEN_LEN)
                    {
                        continue;
                    }
                    if (frame_flags & FRAME_FLAG_RELAY) != 0 {
                        if rx_relay.mgr.is_enabled() {
                            match rx_handover_state.compare_exchange(
                                HANDOVER_STATE_UNCONFIRMED,
                                HANDOVER_STATE_CONFIRMED,
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            ) {
                                Ok(_) | Err(HANDOVER_STATE_CONFIRMED) => {}
                                Err(_) => break,
                            }
                            match rx_relay
                                .mgr
                                .process_relay_cell(
                                    session_id,
                                    &payload,
                                    RelayReplySink::Tcp(relay_ret_tx.clone()),
                                )
                                .await
                            {
                                Ok(RelayForwardOutcome::ForwardedToExit) => {
                                    rx_confirmed.fetch_add(1, Ordering::Release);
                                    rx_stats
                                        .relay_capsules_forwarded
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                                Ok(RelayForwardOutcome::AbsorbedHopCover) => {
                                    rx_confirmed.fetch_add(1, Ordering::Release);
                                    rx_stats
                                        .relay_cover_cells_absorbed
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                                Err(_) => {
                                    rx_stats
                                        .relay_capsules_rejected
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        } else {
                            rx_stats
                                .relay_capsules_rejected
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        continue;
                    }
                    if matches!(server_mode, ServerMode::RelayEntry) {
                        rx_stats
                            .relay_capsules_rejected
                            .fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    match verify_egress_packet_with_host_ips(
                        &payload,
                        lease.ipv4,
                        lease.ipv6,
                        pool_v4_net,
                        pool_v6_net,
                        allow_private_egress,
                        &rx_blocked_host_ips,
                    ) {
                        Ok(_) => {}
                        Err(DataPlaneError::ForbiddenDestination) => {
                            rx_stats
                                .forbidden_dst_drops
                                .fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        Err(_) => {
                            rx_stats.spoof_drops.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                    }
                    // Atomic handover CAS (`DOS-03`): abort immediately if another shell won handover!
                    match rx_handover_state.compare_exchange(
                        HANDOVER_STATE_UNCONFIRMED,
                        HANDOVER_STATE_CONFIRMED,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) | Err(HANDOVER_STATE_CONFIRMED) => {}
                        Err(_) => break,
                    }
                    if let Some(ref tun) = tun_device {
                        if clamp_tcp_mss_for_shell(&mut payload, tun.mtu(), ShellId::Tls13Decoy)
                            .is_some()
                        {
                            rx_stats.tcp_mss_clamped.fetch_add(1, Ordering::Relaxed);
                        }
                        if tun.send_packet(&payload).await.is_ok() {
                            rx_confirmed.fetch_add(1, Ordering::Release);
                            rx_stats
                                .packets_forwarded_to_tun
                                .fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                dl_queue.close();
                let _ = rx_stop_tx.send(true);
            }));

            tokio::join!(rx_guard.join(), tx_guard.join());
            relay_ctx.mgr.remove_session(session_id);
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_tcp_shell3_loop(
    listener: TcpListener,
    wss_path: Option<String>,
    server_kp: Arc<StaticServerKeypair>,
    auth_verifier: Arc<Mutex<EpochVerifier>>,
    psk: Option<PskSecret>,
    sessions: Arc<ShardedSessionTable>,
    ipam: Arc<Mutex<IpamPool>>,
    pool_v4_net: Ipv4Cidr,
    pool_v6_net: Ipv6Cidr,
    allow_private_egress: bool,
    max_sessions: usize,
    own_listen_addrs: Arc<Vec<SocketAddr>>,
    blocked_host_ips: Arc<Vec<IpAddr>>,
    next_session_id: Arc<AtomicU64>,
    downlink_router: DownlinkRouter,
    handover_cache: HandoverCache,
    tcp_active_sessions: Arc<AtomicUsize>,
    pre_auth_semaphore: Arc<Semaphore>,
    global_session_sem: Arc<Semaphore>,
    handshake_worker_sem: Arc<Semaphore>,
    stats: Arc<ServerStats>,
    server_mode: ServerMode,
    tun_device: Option<TunDevice>,
    relay_ctx: ServerRelayContext,
    handshake_timeout: Duration,
    idle_timeout: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        let accept_res = tokio::select! {
            _ = shutdown_rx.changed() => break,
            r = listener.accept() => r,
        };
        let (stream, peer) = match accept_res {
            Ok(pair) => pair,
            Err(_) => {
                stats.io_errors.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(LISTENER_IO_BACKOFF).await;
                continue;
            }
        };
        if !is_valid_outer_peer_addr(
            peer,
            Some(pool_v4_net),
            Some(pool_v6_net),
            &own_listen_addrs,
            &blocked_host_ips,
        ) {
            drop(stream);
            continue;
        }
        let Ok(pre_auth_permit) = Arc::clone(&pre_auth_semaphore).try_acquire_owned() else {
            drop(stream);
            stats
                .tcp_connections_rejected
                .fetch_add(1, Ordering::Relaxed);
            stats.handshakes_rejected.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        let _ = stream.set_nodelay(true);
        let kp = Arc::clone(&server_kp);
        let verifier = Arc::clone(&auth_verifier);
        let psk_c = psk.clone();
        let sess_c = Arc::clone(&sessions);
        let ipam_c = Arc::clone(&ipam);
        let host_ips_c = Arc::clone(&blocked_host_ips);
        let next_sid_c = Arc::clone(&next_session_id);
        let router_c = Arc::clone(&downlink_router);
        let handover_c = Arc::clone(&handover_cache);
        let tcp_active_c = Arc::clone(&tcp_active_sessions);
        let session_sem_c = Arc::clone(&global_session_sem);
        let hs_sem_c = Arc::clone(&handshake_worker_sem);
        let st = Arc::clone(&stats);
        let path_c = wss_path.clone();
        let tun_c = tun_device.clone();
        let relay_c = relay_ctx.clone();
        let shut_c = shutdown_rx.clone();
        tokio::spawn(async move {
            handle_tcp_shell3_conn(
                stream,
                path_c,
                kp,
                verifier,
                psk_c,
                sess_c,
                ipam_c,
                pool_v4_net,
                pool_v6_net,
                allow_private_egress,
                max_sessions,
                host_ips_c,
                next_sid_c,
                router_c,
                handover_c,
                tcp_active_c,
                pre_auth_permit,
                session_sem_c,
                hs_sem_c,
                st,
                server_mode,
                tun_c,
                relay_c,
                handshake_timeout,
                idle_timeout,
                shut_c,
            )
            .await;
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_tcp_shell3_conn(
    stream: TcpStream,
    wss_path: Option<String>,
    server_kp: Arc<StaticServerKeypair>,
    auth_verifier: Arc<Mutex<EpochVerifier>>,
    psk: Option<PskSecret>,
    sessions: Arc<ShardedSessionTable>,
    ipam: Arc<Mutex<IpamPool>>,
    pool_v4_net: Ipv4Cidr,
    pool_v6_net: Ipv6Cidr,
    allow_private_egress: bool,
    max_sessions: usize,
    blocked_host_ips: Arc<Vec<IpAddr>>,
    next_session_id: Arc<AtomicU64>,
    downlink_router: DownlinkRouter,
    handover_cache: HandoverCache,
    tcp_active_sessions: Arc<AtomicUsize>,
    pre_auth_permit: OwnedSemaphorePermit,
    global_session_sem: Arc<Semaphore>,
    handshake_worker_sem: Arc<Semaphore>,
    stats: Arc<ServerStats>,
    server_mode: ServerMode,
    tun_device: Option<TunDevice>,
    relay_ctx: ServerRelayContext,
    handshake_timeout: Duration,
    idle_timeout: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let bundle = server_kp.public_bundle();
    let (mut ws_stream, _req) = match tokio::time::timeout(
        handshake_timeout,
        WssFrameStream::server_handshake(stream, wss_path.as_deref()),
    )
    .await
    {
        Ok(Ok(pair)) => pair,
        Ok(Err(_)) => {
            drop(pre_auth_permit);
            return;
        }
        Err(_) => {
            drop(pre_auth_permit);
            stats.handshake_timeouts.fetch_add(1, Ordering::Relaxed);
            stats.handshakes_rejected.fetch_add(1, Ordering::Relaxed);
            return;
        }
    };

    // Keep holding `pre_auth_permit` throughout `read_wss_client_hello` and authentication (`DOS-03`),
    // so unauthenticated `GET /ws` floods NEVER touch `global_session_sem` or `tcp_active_sessions`!
    let ch_bytes = match tokio::time::timeout(
        handshake_timeout,
        read_wss_client_hello(&bundle, &mut ws_stream),
    )
    .await
    {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            drop(pre_auth_permit);
            stats.handshakes_rejected.fetch_add(1, Ordering::Relaxed);
            return;
        }
        Err(_) => {
            drop(pre_auth_permit);
            stats.handshake_timeouts.fetch_add(1, Ordering::Relaxed);
            stats.handshakes_rejected.fetch_add(1, Ordering::Relaxed);
            return;
        }
    };

    let outcome = complete_tcp_handshake_blocking(
        ShellId::WssCdn,
        ch_bytes,
        server_kp,
        auth_verifier,
        psk,
        sessions,
        Arc::clone(&ipam),
        Arc::clone(&downlink_router),
        Arc::clone(&handover_cache),
        tcp_active_sessions,
        global_session_sem,
        handshake_worker_sem,
        next_session_id,
        max_sessions,
        &stats,
    )
    .await;
    drop(pre_auth_permit);

    let Some(TcpHandshakeOutcome {
        session_id,
        rx_auth,
        sh_bytes,
        keys,
        lease,
        voprf_spent,
        _session_permit,
        _active_tcp_guard,
    }) = outcome
    else {
        return;
    };

    let confirmed_rx = Arc::new(AtomicU64::new(0));
    let _lease_guard = SessionLeaseGuard::new(
        Arc::clone(&ipam),
        Arc::clone(&downlink_router),
        session_id,
        Arc::clone(&confirmed_rx),
    );
    let handover_state = Arc::new(AtomicU8::new(HANDOVER_STATE_UNCONFIRMED));

    match tokio::time::timeout(handshake_timeout, ws_stream.write_frame(&sh_bytes)).await {
        Ok(Ok(())) => {}
        Ok(Err(_)) => {
            // Never unspend Blind-Schnorr token on Shell 3 write failure (`DOS-03`).
            return;
        }
        Err(_) => {
            stats.handshake_timeouts.fetch_add(1, Ordering::Relaxed);
            return;
        }
    }
    stats.handshakes_completed.fetch_add(1, Ordering::Relaxed);

    let (handover_cancel_tx, mut handover_cancel_rx) = watch::channel(false);
    if let Some((epoch_id, cred)) = voprf_spent {
        if let Ok(mut hc) = handover_cache.lock() {
            hc.insert(
                *blake3::hash(&cred).as_bytes(),
                PendingHandoverEntry {
                    session_id,
                    epoch_id,
                    shell_id: ShellId::WssCdn,
                    created_at: Instant::now(),
                    is_tcp: true,
                    tcp_cancel_tx: Some(handover_cancel_tx),
                    handover_state: Some(Arc::clone(&handover_state)),
                },
                Instant::now(),
            );
        }
    }

    let profile = extract_requested_profile(&rx_auth);

    match server_mode {
        ServerMode::EchoBench => {
            let mut ratchet = StreamRatchetState::new_server(keys);
            let mut rx_replay = ReplayWindow::new();
            let mut tx_counter = 1u64;
            let mut last_valid_uplink = tokio::time::Instant::now();
            let mut consecutive_invalid: u32 = 0;

            loop {
                let idle_deadline = last_valid_uplink + idle_timeout;
                let frame = tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = handover_cancel_rx.changed() => break,
                    _ = tokio::time::sleep_until(idle_deadline) => break,
                    res = ws_stream.read_frame() => match res {
                        Ok(f) => f,
                        Err(_) => break,
                    },
                };
                let Some((is_control, is_pq_rekey, out_frames)) = process_stream_transport_frame(
                    &mut ratchet,
                    &mut rx_replay,
                    &mut tx_counter,
                    profile,
                    &frame,
                ) else {
                    consecutive_invalid += 1;
                    if consecutive_invalid >= MAX_CONSECUTIVE_INVALID_STREAM_FRAMES {
                        break;
                    }
                    continue;
                };
                consecutive_invalid = 0;
                last_valid_uplink = tokio::time::Instant::now();
                if is_pq_rekey {
                    let mut write_ok = true;
                    for rf in &out_frames {
                        if !matches!(
                            tokio::time::timeout(DEFAULT_TCP_WRITE_TIMEOUT, ws_stream.write_frame(rf))
                                .await,
                            Ok(Ok(()))
                        ) {
                            write_ok = false;
                            break;
                        }
                    }
                    if !write_ok {
                        break;
                    }
                    if out_frames.len() == 2 {
                        stats.pq_rekeys_completed.fetch_add(1, Ordering::Relaxed);
                    }
                    continue;
                }
                let Some(reply) = out_frames.first() else {
                    stats.chaff_frames_absorbed.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                if !is_control {
                    match handover_state.compare_exchange(
                        HANDOVER_STATE_UNCONFIRMED,
                        HANDOVER_STATE_CONFIRMED,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) | Err(HANDOVER_STATE_CONFIRMED) => {}
                        Err(_) => break,
                    }
                }
                if !matches!(
                    tokio::time::timeout(DEFAULT_TCP_WRITE_TIMEOUT, ws_stream.write_frame(reply))
                        .await,
                    Ok(Ok(()))
                ) {
                    break;
                }
                stats.packets_echoed.fetch_add(1, Ordering::Relaxed);
            }
        }
        ServerMode::Tun | ServerMode::RelayEntry => {
            // Full-duplex WebSocket split (`DOS-04`) + CoDel/Head-Drop AQM preventing TCP-over-TCP bufferbloat.
            let dl_queue = Arc::new(TcpDownlinkQueue::with_defaults());
            register_downlink(
                &downlink_router,
                session_id,
                lease,
                DownlinkTarget::Tcp(ShellId::WssCdn, Arc::clone(&dl_queue)),
            );

            let (mut ws_reader, ws_writer_raw) = ws_stream.into_split();
            let ws_writer = Arc::new(AsyncMutex::new(ws_writer_raw));
            let stream_shaper_mode =
                ShaperMode::from_u8(stats.configured_daita_mode.load(Ordering::Relaxed));
            let ratchet = Arc::new(Mutex::new(StreamRatchetState::new_server_with_shaper(
                keys,
                stream_shaper_mode,
            )));
            let (session_stop_tx, session_stop_rx) = watch::channel(false);
            let (pq_ctrl_tx, mut pq_ctrl_rx) =
                tokio::sync::mpsc::channel::<PqRekeyServerOutcome>(2);
            let (relay_ret_tx, mut relay_ret_rx) =
                tokio::sync::mpsc::channel::<Vec<u8>>(256);

            let tx_queue = Arc::clone(&dl_queue);
            let tx_writer = Arc::clone(&ws_writer);
            let tx_ratchet = Arc::clone(&ratchet);
            let tx_stats = Arc::clone(&stats);
            let mut tx_shutdown_rx = shutdown_rx.clone();
            let mut tx_handover_rx = handover_cancel_rx.clone();
            let mut tx_stop_rx = session_stop_rx.clone();
            let tx_stop_tx = session_stop_tx.clone();
            let tx_guard = TaskAbortGuard::new(tokio::spawn(async move {
                let mut tx_counter = 1u64;
                loop {
                    let (maybe_down, codel_drops, is_rcap) = tokio::select! {
                        biased;
                        _ = tx_shutdown_rx.changed() => break,
                        _ = tx_handover_rx.changed() => break,
                        _ = tx_stop_rx.changed() => break,
                        Some(pq_done) = pq_ctrl_rx.recv() => {
                            let frames = tx_ratchet.lock().ok().and_then(|mut r| {
                                seal_and_apply_stream_pq_rekey(&mut r, &mut tx_counter, profile, pq_done)
                            });
                            let Some([f0, f1]) = frames else { break; };
                            let ok = tokio::time::timeout(DEFAULT_TCP_WRITE_TIMEOUT, async {
                                let mut w = tx_writer.lock().await;
                                w.write_frame(&f0).await?;
                                w.write_frame(&f1).await
                            }).await;
                            if !matches!(ok, Ok(Ok(()))) {
                                break;
                            }
                            tx_stats.pq_rekeys_completed.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        Some(rcap) = relay_ret_rx.recv() => (Some(rcap), 0, true),
                        res = tx_queue.recv() => (res.0, res.1, false),
                        _ = tokio::time::sleep(Duration::from_millis(15)), if stream_shaper_mode != ShaperMode::Off => {
                            let due_chaff = {
                                let Ok(mut r) = tx_ratchet.lock() else { break; };
                                let (sid_epoch, _) = current_sid_clock();
                                r.poll_and_seal_due_chaff(&mut tx_counter, sid_epoch, Instant::now())
                            };
                            if let Some(cf) = due_chaff {
                                let ok = tokio::time::timeout(DEFAULT_TCP_WRITE_TIMEOUT, async {
                                    let mut w = tx_writer.lock().await;
                                    w.write_frame(&cf).await
                                }).await;
                                if !matches!(ok, Ok(Ok(()))) {
                                    break;
                                }
                                tx_stats.chaff_frames_sent.fetch_add(1, Ordering::Relaxed);
                            }
                            continue;
                        }
                    };
                    if codel_drops > 0 {
                        tx_stats
                            .aqm_head_drops
                            .fetch_add(codel_drops as u64, Ordering::Relaxed);
                    }
                    let Some(ip_pkt) = maybe_down else {
                        break;
                    };
                    let dl_flags = if is_rcap { FRAME_FLAG_RELAY } else { 0 };
                    let (sealed, chaff_burst) = {
                        let Ok(mut r) = tx_ratchet.lock() else {
                            break;
                        };
                        let Some(s) = seal_stream_downlink_frame_flagged(
                            &mut r,
                            &mut tx_counter,
                            dl_flags,
                            profile,
                            &ip_pkt,
                        ) else {
                            break;
                        };
                        let (sid_epoch, _) = current_sid_clock();
                        let cb = r.seal_on_real_tx_chaff_burst(
                            &mut tx_counter,
                            ip_pkt.len(),
                            sid_epoch,
                            Instant::now(),
                        );
                        (s, cb)
                    };
                    let write_res = tokio::select! {
                        _ = tx_shutdown_rx.changed() => break,
                        _ = tx_handover_rx.changed() => break,
                        _ = tx_stop_rx.changed() => break,
                        res = tokio::time::timeout(DEFAULT_TCP_WRITE_TIMEOUT, async {
                            let mut w = tx_writer.lock().await;
                            w.write_frame(&sealed).await
                        }) => res,
                    };
                    if !matches!(write_res, Ok(Ok(()))) {
                        break;
                    }
                    if is_rcap {
                        tx_stats
                            .relay_capsules_returned
                            .fetch_add(1, Ordering::Relaxed);
                    } else {
                        tx_stats
                            .packets_forwarded_from_tun
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    for cf in &chaff_burst {
                        let cw = tokio::time::timeout(DEFAULT_TCP_WRITE_TIMEOUT, async {
                            let mut w = tx_writer.lock().await;
                            w.write_frame(cf).await
                        }).await;
                        if !matches!(cw, Ok(Ok(()))) {
                            break;
                        }
                        tx_stats.chaff_frames_sent.fetch_add(1, Ordering::Relaxed);
                    }
                }
                let _ = tx_stop_tx.send(true);
            }));

            let rx_writer = Arc::clone(&ws_writer);
            let rx_ratchet = Arc::clone(&ratchet);
            let rx_stats = Arc::clone(&stats);
            let rx_confirmed = Arc::clone(&confirmed_rx);
            let rx_handover_state = Arc::clone(&handover_state);
            let rx_blocked_host_ips = Arc::clone(&blocked_host_ips);
            let rx_relay = relay_ctx.clone();
            let mut rx_stop_rx = session_stop_rx;
            let rx_stop_tx = session_stop_tx;
            let rx_guard = TaskAbortGuard::new(tokio::spawn(async move {
                let mut rx_replay = ReplayWindow::new();
                let mut last_valid_uplink = tokio::time::Instant::now();
                let mut consecutive_invalid: u32 = 0;

                loop {
                    let idle_deadline = last_valid_uplink + idle_timeout;
                    let frame = tokio::select! {
                        _ = shutdown_rx.changed() => break,
                        _ = handover_cancel_rx.changed() => break,
                        _ = rx_stop_rx.changed() => break,
                        _ = tokio::time::sleep_until(idle_deadline) => break,
                        frame_res = ws_reader.read_frame_with_pong(&rx_writer) => match frame_res {
                            Ok(f) => f,
                            Err(_) => break,
                        },
                    };
                    let opened = {
                        let Ok(mut r) = rx_ratchet.lock() else {
                            break;
                        };
                        open_stream_uplink_frame(&mut r, &mut rx_replay, &frame)
                    };
                    let Some((frame_flags, mut payload)) = opened else {
                        consecutive_invalid += 1;
                        if consecutive_invalid >= MAX_CONSECUTIVE_INVALID_STREAM_FRAMES {
                            break;
                        }
                        continue;
                    };
                    consecutive_invalid = 0;
                    last_valid_uplink = tokio::time::Instant::now();
                    if (frame_flags & FRAME_FLAG_PQ_REKEY) != 0 {
                        let pq_res = rx_ratchet
                            .lock()
                            .ok()
                            .and_then(|mut r| r.pq_rekey.ingest_init_frag(&mut OsRng, &payload).ok());
                        let Some(opt_done) = pq_res else {
                            break;
                        };
                        if let Some(done) = opt_done {
                            let _ = pq_ctrl_tx.send(done).await;
                        }
                        continue;
                    }
                    if (frame_flags & FRAME_FLAG_CHAFF) != 0 {
                        rx_stats.chaff_frames_absorbed.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    if ((frame_flags & FRAME_FLAG_KEEPALIVE) != 0 && payload.is_empty())
                        || ((frame_flags & (FRAME_FLAG_PATH_CHALLENGE | FRAME_FLAG_PATH_RESPONSE)) != 0
                            && payload.len() == PATH_TOKEN_LEN)
                    {
                        continue;
                    }
                    if (frame_flags & FRAME_FLAG_RELAY) != 0 {
                        if rx_relay.mgr.is_enabled() {
                            match rx_handover_state.compare_exchange(
                                HANDOVER_STATE_UNCONFIRMED,
                                HANDOVER_STATE_CONFIRMED,
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            ) {
                                Ok(_) | Err(HANDOVER_STATE_CONFIRMED) => {}
                                Err(_) => break,
                            }
                            match rx_relay
                                .mgr
                                .process_relay_cell(
                                    session_id,
                                    &payload,
                                    RelayReplySink::Tcp(relay_ret_tx.clone()),
                                )
                                .await
                            {
                                Ok(RelayForwardOutcome::ForwardedToExit) => {
                                    rx_confirmed.fetch_add(1, Ordering::Release);
                                    rx_stats
                                        .relay_capsules_forwarded
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                                Ok(RelayForwardOutcome::AbsorbedHopCover) => {
                                    rx_confirmed.fetch_add(1, Ordering::Release);
                                    rx_stats
                                        .relay_cover_cells_absorbed
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                                Err(_) => {
                                    rx_stats
                                        .relay_capsules_rejected
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        } else {
                            rx_stats
                                .relay_capsules_rejected
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        continue;
                    }
                    if matches!(server_mode, ServerMode::RelayEntry) {
                        rx_stats
                            .relay_capsules_rejected
                            .fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    match verify_egress_packet_with_host_ips(
                        &payload,
                        lease.ipv4,
                        lease.ipv6,
                        pool_v4_net,
                        pool_v6_net,
                        allow_private_egress,
                        &rx_blocked_host_ips,
                    ) {
                        Ok(_) => {}
                        Err(DataPlaneError::ForbiddenDestination) => {
                            rx_stats
                                .forbidden_dst_drops
                                .fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        Err(_) => {
                            rx_stats.spoof_drops.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                    }
                    // Atomic handover CAS (`DOS-03`): abort immediately if another shell won handover!
                    match rx_handover_state.compare_exchange(
                        HANDOVER_STATE_UNCONFIRMED,
                        HANDOVER_STATE_CONFIRMED,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) | Err(HANDOVER_STATE_CONFIRMED) => {}
                        Err(_) => break,
                    }
                    if let Some(ref tun) = tun_device {
                        if clamp_tcp_mss_for_shell(&mut payload, tun.mtu(), ShellId::WssCdn)
                            .is_some()
                        {
                            rx_stats.tcp_mss_clamped.fetch_add(1, Ordering::Relaxed);
                        }
                        if tun.send_packet(&payload).await.is_ok() {
                            rx_confirmed.fetch_add(1, Ordering::Release);
                            rx_stats
                                .packets_forwarded_to_tun
                                .fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                dl_queue.close();
                let _ = rx_stop_tx.send(true);
            }));

            tokio::join!(rx_guard.join(), tx_guard.join());
            relay_ctx.mgr.remove_session(session_id);
        }
    }
}

async fn read_tls_client_hello(
    bundle: &ServerPublicBundle,
    stream: &mut Tls13FrameStream<TcpStream>,
) -> Option<Vec<u8>> {
    let first = stream.read_frame().await.ok()?;
    if first.len() == CLIENT_HELLO_LEN && first[0] == MSG_CLIENT_HELLO {
        return Some(first);
    }
    let mut ring = ReassemblyRing::for_server(bundle);
    if let Some(done) = ring.insert(&first).ok()? {
        return Some(done.payload);
    }
    for _ in 0..4 {
        let next = stream.read_frame().await.ok()?;
        if let Some(done) = ring.insert(&next).ok()? {
            return Some(done.payload);
        }
    }
    None
}

async fn read_wss_client_hello(
    bundle: &ServerPublicBundle,
    stream: &mut WssFrameStream<TcpStream>,
) -> Option<Vec<u8>> {
    let first = stream.read_frame().await.ok()?;
    if first.len() == CLIENT_HELLO_LEN && first[0] == MSG_CLIENT_HELLO {
        return Some(first);
    }
    let mut ring = ReassemblyRing::for_server(bundle);
    if let Some(done) = ring.insert(&first).ok()? {
        return Some(done.payload);
    }
    for _ in 0..4 {
        let next = stream.read_frame().await.ok()?;
        if let Some(done) = ring.insert(&next).ok()? {
            return Some(done.payload);
        }
    }
    None
}

fn open_stream_uplink_frame(
    ratchet: &mut StreamRatchetState,
    rx_replay: &mut ReplayWindow,
    raw_pkt: &[u8],
) -> Option<(u8, Vec<u8>)> {
    let (sid_epoch, secs_into_epoch) = current_sid_clock();
    let (_counter, frame_flags, payload, _ratcheted) = ratchet
        .open_inbound(rx_replay, raw_pkt, sid_epoch, secs_into_epoch, Instant::now())
        .ok()?;
    if (frame_flags & FRAME_FLAG_PQ_REKEY) != 0
        && (payload.len() != PQ_REKEY_FRAME_LEN
            || (frame_flags
                & (FRAME_FLAG_CHAFF
                    | FRAME_FLAG_KEEPALIVE
                    | FRAME_FLAG_PATH_CHALLENGE
                    | FRAME_FLAG_PATH_RESPONSE))
                != 0)
    {
        return None;
    }
    if (frame_flags & FRAME_FLAG_CHAFF) != 0
        && (frame_flags
            & (FRAME_FLAG_KEEPALIVE | FRAME_FLAG_PATH_CHALLENGE | FRAME_FLAG_PATH_RESPONSE))
            != 0
    {
        return None;
    }
    Some((frame_flags, payload))
}

fn seal_and_apply_stream_pq_rekey(
    ratchet: &mut StreamRatchetState,
    tx_counter: &mut u64,
    profile: PaddingProfile,
    outcome: PqRekeyServerOutcome,
) -> Option<[Vec<u8>; 2]> {
    let (rekey_id, resp_frags, ss_hybrid, bind) = outcome;
    let now = Instant::now();
    let (sid_epoch, _) = current_sid_clock();
    let f0 = ratchet
        .seal_outbound(
            &mut OsRng,
            tx_counter,
            FRAME_FLAG_PQ_REKEY,
            &resp_frags[0],
            profile,
            sid_epoch,
            now,
        )
        .ok()?;
    let f1 = ratchet
        .seal_outbound(
            &mut OsRng,
            tx_counter,
            FRAME_FLAG_PQ_REKEY,
            &resp_frags[1],
            profile,
            sid_epoch,
            now,
        )
        .ok()?;
    ratchet.apply_pq_rekey(rekey_id, &ss_hybrid, &bind, now);
    Some([f0, f1])
}

fn seal_stream_downlink_frame_flagged(
    ratchet: &mut StreamRatchetState,
    tx_counter: &mut u64,
    base_flags: u8,
    profile: PaddingProfile,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let (sid_epoch, _) = current_sid_clock();
    ratchet
        .seal_outbound(
            &mut OsRng,
            tx_counter,
            base_flags,
            payload,
            profile,
            sid_epoch,
            Instant::now(),
        )
        .ok()
}

fn process_stream_transport_frame(
    ratchet: &mut StreamRatchetState,
    rx_replay: &mut ReplayWindow,
    tx_counter: &mut u64,
    profile: PaddingProfile,
    raw_pkt: &[u8],
) -> Option<(bool, bool, Vec<Vec<u8>>)> {
    let (frame_flags, payload) = open_stream_uplink_frame(ratchet, rx_replay, raw_pkt)?;
    if (frame_flags & FRAME_FLAG_CHAFF) != 0 {
        return Some((true, false, Vec::new()));
    }
    if (frame_flags & FRAME_FLAG_PQ_REKEY) != 0 {
        let outcome = ratchet
            .pq_rekey
            .ingest_init_frag(&mut OsRng, &payload)
            .ok()?;
        return match outcome {
            Some(done) => {
                let [f0, f1] = seal_and_apply_stream_pq_rekey(ratchet, tx_counter, profile, done)?;
                Some((true, true, vec![f0, f1]))
            }
            None => Some((true, true, Vec::new())),
        };
    }
    let is_empty_keepalive = (frame_flags & FRAME_FLAG_KEEPALIVE) != 0 && payload.is_empty();
    let is_path_challenge =
        (frame_flags & FRAME_FLAG_PATH_CHALLENGE) != 0 && payload.len() == PATH_TOKEN_LEN;
    let is_control = is_empty_keepalive
        || is_path_challenge
        || ((frame_flags & FRAME_FLAG_PATH_RESPONSE) != 0 && payload.len() == PATH_TOKEN_LEN);
    let out_flags = if is_path_challenge {
        FRAME_FLAG_PATH_RESPONSE
    } else {
        frame_flags & FRAME_FLAG_KEEPALIVE
    };
    let (sid_epoch, _) = current_sid_clock();
    let reply = ratchet
        .seal_outbound(
            &mut OsRng,
            tx_counter,
            out_flags,
            &payload,
            profile,
            sid_epoch,
            Instant::now(),
        )
        .ok()?;
    Some((is_control, false, vec![reply]))
}
