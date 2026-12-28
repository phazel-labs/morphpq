// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-MorphPQ-Commercial

//! Bounded RAM `ReassemblyRing` for MorphPQ `3+2` handshake micro-fragmentation (`SPEC.md` §4.1).
//!
//! Security properties:
//! - Zero heap allocation before `frag_mac` verification passes (`SilentDrop` on any forged/corrupt UDP packet).
//! - Precomputes `fmask` and `mac1_key` from `ServerPublicBundle` once at construction.
//! - Strictly bounded slot count and RAM ceiling (default 4,096 slots / 16 MiB) with ring eviction.
//! - Enforces `2.0s` TTL expiry so stale partial handshakes are purged and cannot reassemble across windows.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use morphpq_core::{
    peek_handshake_fragment_meta_with_keys, unmask_handshake_fragment_chunk, ServerPublicBundle,
    CLIENT_FRAG_COUNT, CLIENT_HELLO_LEN, FRAG_HEADER_LEN, FRAG_NONCE_LEN, SERVER_FRAG_COUNT,
    SERVER_HELLO_LEN, WIRE_CLIENT_FRAG, WIRE_SERVER_FRAG,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::WireError;

/// Default maximum concurrent in-flight handshakes (`SPEC.md` §4.1).
pub const DEFAULT_MAX_SLOTS: usize = 4_096;
/// Default maximum concurrent in-flight handshakes per source subnet (`/24` IPv4 or `/48` IPv6).
pub const DEFAULT_MAX_SLOTS_PER_SUBNET: usize = 64;
/// Default maximum concurrent in-flight handshakes per single source `IpAddr` inside a subnet
/// (`AUDIT-FIX-5`: prevents one host behind a carrier CGNAT `/24` from starving all 64 slots).
pub const DEFAULT_MAX_SLOTS_PER_IP: usize = 16;
/// Default RAM ceiling in bytes (`16 MiB`, `SPEC.md` §4.1).
pub const DEFAULT_MAX_RAM_BYTES: usize = 16 * 1024 * 1024;
/// Default fragment reassembly timeout (`2.0s`, `SPEC.md` §4.1).
pub const DEFAULT_TTL: Duration = Duration::from_secs(2);

/// Maximum chunk size for a `ClientHello` fragment (`ceil(3316 / 3) = 1106 B`).
pub const MAX_CLIENT_FRAG_PAYLOAD: usize = 1_106;
/// Maximum chunk size for a `ServerHello` fragment (`1684 / 2 = 842 B`).
pub const MAX_SERVER_FRAG_PAYLOAD: usize = 842;

/// Conservative per-slot RAM accounting (3316B payload + Vec/Slot/Map overhead).
const ESTIMATED_SLOT_BYTES: usize = 3_840;

/// Keyed by `(peer_addr_opt, handshake_id, wire_type)` (`AUDIT-FIX-5`) so a peer sharing a
/// carrier CGNAT `/24` can NEVER poison another peer's active `(handshake_id, wire_type)` slot.
type SlotKey = (Option<SocketAddr>, [u8; 8], u8);

/// Volatile RAM-only subnet prefix bucket (`/24` for IPv4, `/48` for IPv6).
/// Never logged or persisted; removed immediately once its active slot count reaches zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SubnetKey {
    V4([u8; 3]),
    V6([u8; 6]),
    Global,
}

fn subnet_key_from_ip(ip: IpAddr) -> SubnetKey {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            SubnetKey::V4([o[0], o[1], o[2]])
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            SubnetKey::V6([o[0], o[1], o[2], o[3], o[4], o[5]])
        }
    }
}

/// Borrowed, MAC-verified handshake fragment produced with zero heap allocations.
///
/// Note (`CRIT-01`): `chunk` borrows the authenticated wire-masked payload bytes directly from the
/// incoming frame; call [`ReassemblyRing::unmask_verified_chunk`] to obtain the plaintext chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedFragment<'a> {
    pub wire_type: u8,
    pub frag_idx: u8,
    pub frag_total: u8,
    pub handshake_id: [u8; 8],
    pub frag_nonce: [u8; FRAG_NONCE_LEN],
    pub chunk: &'a [u8],
}

/// Completed, reassembled handshake message (`ClientHello` or `ServerHello`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReassembledHandshake {
    pub wire_type: u8,
    pub handshake_id: [u8; 8],
    pub payload: Vec<u8>,
}

struct ReassemblySlot {
    created_at: Instant,
    frag_total: u8,
    received_mask: u8,
    total_bytes: usize,
    subnet: SubnetKey,
    peer_ip: Option<IpAddr>,
    chunks: [Option<Vec<u8>>; CLIENT_FRAG_COUNT],
}

impl ReassemblySlot {
    fn new(now: Instant, frag_total: u8, subnet: SubnetKey, peer_ip: Option<IpAddr>) -> Self {
        Self {
            created_at: now,
            frag_total,
            received_mask: 0,
            total_bytes: 0,
            subnet,
            peer_ip,
            chunks: [None, None, None],
        }
    }

    fn is_complete(&self) -> bool {
        let full_mask = (1u8 << self.frag_total) - 1;
        self.received_mask == full_mask
    }
}

/// Fixed-capacity bounded RAM ring buffer for out-of-order `3+2` handshake micro-fragmentation.
pub struct ReassemblyRing {
    fmask_key: [u8; 32],
    mac1_key: [u8; 32],
    max_slots: usize,
    max_slots_per_subnet: usize,
    max_slots_per_ip: usize,
    max_ram_bytes: usize,
    ttl: Duration,
    expected_wire_type: Option<u8>,
    slots: HashMap<SlotKey, ReassemblySlot>,
    fifo_order: VecDeque<(SlotKey, Instant)>,
    single_frag_fifo: VecDeque<(SlotKey, Instant)>,
    subnet_counts: HashMap<SubnetKey, usize>,
    multi_slot_subnets: HashSet<SubnetKey>,
    subnet_fifos: HashMap<SubnetKey, VecDeque<(SlotKey, Instant)>>,
    ip_counts: HashMap<IpAddr, usize>,
    ip_fifos: HashMap<IpAddr, VecDeque<(SlotKey, Instant)>>,
    used_payload_bytes: usize,
}

impl Drop for ReassemblyRing {
    fn drop(&mut self) {
        self.fmask_key.zeroize();
        self.mac1_key.zeroize();
    }
}

impl ReassemblyRing {
    /// Create a `ReassemblyRing` accepting both `WIRE_CLIENT_FRAG` and `WIRE_SERVER_FRAG`.
    pub fn new(bundle: &ServerPublicBundle, max_slots: usize, ttl: Duration) -> Self {
        Self::with_config(bundle, max_slots, DEFAULT_MAX_RAM_BYTES, ttl, None)
    }

    /// Create a server-side `ReassemblyRing` (4,096 slots, 16 MiB cap, 2.0s TTL, client fragments only).
    pub fn for_server(bundle: &ServerPublicBundle) -> Self {
        Self::with_config(
            bundle,
            DEFAULT_MAX_SLOTS,
            DEFAULT_MAX_RAM_BYTES,
            DEFAULT_TTL,
            Some(WIRE_CLIENT_FRAG),
        )
    }

    /// Create a client-side `ReassemblyRing` (64 slots, 2.0s TTL, server fragments only).
    pub fn for_client(bundle: &ServerPublicBundle) -> Self {
        Self::with_config(
            bundle,
            64,
            256 * 1024,
            DEFAULT_TTL,
            Some(WIRE_SERVER_FRAG),
        )
    }

    /// Create a `ReassemblyRing` with explicit slot count, RAM byte limit, TTL, and optional wire type filter.
    pub fn with_config(
        bundle: &ServerPublicBundle,
        max_slots: usize,
        max_ram_bytes: usize,
        ttl: Duration,
        expected_wire_type: Option<u8>,
    ) -> Self {
        let ram_slot_cap = (max_ram_bytes / ESTIMATED_SLOT_BYTES).max(1);
        let effective_max_slots = max_slots.max(1).min(ram_slot_cap);
        let default_per_subnet = DEFAULT_MAX_SLOTS_PER_SUBNET.min(effective_max_slots).max(1);
        let default_per_ip = DEFAULT_MAX_SLOTS_PER_IP.min(default_per_subnet).max(1);
        Self {
            fmask_key: bundle.fmask_key(),
            mac1_key: bundle.mac1_key(),
            max_slots: effective_max_slots,
            max_slots_per_subnet: default_per_subnet,
            max_slots_per_ip: default_per_ip,
            max_ram_bytes: max_ram_bytes.max(CLIENT_HELLO_LEN),
            ttl,
            expected_wire_type,
            slots: HashMap::new(),
            fifo_order: VecDeque::new(),
            single_frag_fifo: VecDeque::new(),
            subnet_counts: HashMap::new(),
            multi_slot_subnets: HashSet::new(),
            subnet_fifos: HashMap::new(),
            ip_counts: HashMap::new(),
            ip_fifos: HashMap::new(),
            used_payload_bytes: 0,
        }
    }

    /// Override the maximum concurrent incomplete handshakes permitted per `/24` (IPv4) or `/48` (IPv6) subnet.
    pub fn with_per_subnet_limit(mut self, max_slots_per_subnet: usize) -> Self {
        self.max_slots_per_subnet = max_slots_per_subnet.max(1).min(self.max_slots);
        self.max_slots_per_ip = self.max_slots_per_ip.min(self.max_slots_per_subnet).max(1);
        self
    }

    /// Override the maximum concurrent incomplete handshakes permitted per single source `IpAddr`.
    pub fn with_per_ip_limit(mut self, max_slots_per_ip: usize) -> Self {
        self.max_slots_per_ip = max_slots_per_ip.max(1).min(self.max_slots_per_subnet);
        self
    }

    /// Maximum concurrent incomplete handshakes permitted per source subnet.
    pub fn max_slots_per_subnet(&self) -> usize {
        self.max_slots_per_subnet
    }

    /// Maximum concurrent incomplete handshakes permitted per single source IP address.
    pub fn max_slots_per_ip(&self) -> usize {
        self.max_slots_per_ip
    }

    /// Current active incomplete handshakes tracked for a single source IP address.
    pub fn ip_active_slots(&self, peer_ip: IpAddr) -> usize {
        self.ip_counts.get(&peer_ip).copied().unwrap_or(0)
    }

    /// Current active incomplete handshakes tracked for the subnet containing `peer_ip`.
    pub fn subnet_active_slots(&self, peer_ip: IpAddr) -> usize {
        let subnet = subnet_key_from_ip(peer_ip);
        self.subnet_counts.get(&subnet).copied().unwrap_or(0)
    }

    /// Verify a raw fragment header and 8-byte Encrypt-then-MAC `frag_mac` on the stack with
    /// ZERO heap allocations (`CRIT-01`).
    ///
    /// Matches `morphpq_core::peek_handshake_fragment_meta` bit-for-bit and additionally enforces
    /// `3+2` protocol bounds (`CLIENT_FRAG_COUNT` / `SERVER_FRAG_COUNT` and chunk size caps).
    pub fn verify_fragment_zero_alloc<'a>(
        &self,
        frame: &'a [u8],
    ) -> Result<VerifiedFragment<'a>, WireError> {
        let meta = peek_handshake_fragment_meta_with_keys(&self.fmask_key, &self.mac1_key, frame)
            .map_err(|_| WireError::SilentDrop)?;

        if let Some(expected) = self.expected_wire_type {
            if meta.wire_type != expected {
                return Err(WireError::SilentDrop);
            }
        }

        let (expected_total, expected_total_bytes) = match meta.wire_type {
            WIRE_CLIENT_FRAG => (CLIENT_FRAG_COUNT as u8, CLIENT_HELLO_LEN),
            WIRE_SERVER_FRAG => (SERVER_FRAG_COUNT as u8, SERVER_HELLO_LEN),
            _ => return Err(WireError::SilentDrop),
        };

        if meta.frag_total != expected_total || meta.frag_idx >= meta.frag_total {
            return Err(WireError::SilentDrop);
        }

        // Exact per-frag_idx chunk length matching `morphpq_core::fragment_handshake` (`AUD-39`).
        let base_chunk = expected_total_bytes / (meta.frag_total as usize);
        let rem = expected_total_bytes % (meta.frag_total as usize);
        let expected_chunk_len = base_chunk + usize::from((meta.frag_idx as usize) < rem);
        let chunk = &frame[FRAG_HEADER_LEN..];
        if meta.chunk_len != chunk.len() || meta.chunk_len != expected_chunk_len {
            return Err(WireError::SilentDrop);
        }

        Ok(VerifiedFragment {
            wire_type: meta.wire_type,
            frag_idx: meta.frag_idx,
            frag_total: meta.frag_total,
            handshake_id: meta.handshake_id,
            frag_nonce: meta.frag_nonce,
            chunk,
        })
    }

    /// Unmask the payload chunk of a verified fragment returned by [`Self::verify_fragment_zero_alloc`].
    pub fn unmask_verified_chunk(&self, frag: &VerifiedFragment<'_>) -> Vec<u8> {
        unmask_handshake_fragment_chunk(&self.fmask_key, &frag.frag_nonce, frag.chunk)
    }

    /// Insert a raw incoming fragment using `Instant::now()`.
    ///
    /// Invalid or tampered fragments trigger immediate `WireError::SilentDrop` before any allocation.
    pub fn insert(&mut self, frame: &[u8]) -> Result<Option<ReassembledHandshake>, WireError> {
        self.insert_internal(None, SubnetKey::Global, frame, Instant::now())
    }

    /// Insert a raw incoming fragment at an explicit monotonic timestamp `now` (for deterministic TTL testing).
    pub fn insert_at(
        &mut self,
        frame: &[u8],
        now: Instant,
    ) -> Result<Option<ReassembledHandshake>, WireError> {
        self.insert_internal(None, SubnetKey::Global, frame, now)
    }

    /// Insert a raw incoming fragment tagged with its source peer IP for pre-cookie per-subnet
    /// DoS isolation (`/24` IPv4, `/48` IPv6) using `Instant::now()`.
    pub fn insert_from_peer(
        &mut self,
        peer_ip: IpAddr,
        frame: &[u8],
    ) -> Result<Option<ReassembledHandshake>, WireError> {
        self.insert_from_peer_addr_at(SocketAddr::new(peer_ip, 0), frame, Instant::now())
    }

    /// Insert a raw incoming fragment tagged with its source peer IP at an explicit monotonic
    /// timestamp `now` (for deterministic per-subnet DoS and TTL tests).
    pub fn insert_from_peer_at(
        &mut self,
        peer_ip: IpAddr,
        frame: &[u8],
        now: Instant,
    ) -> Result<Option<ReassembledHandshake>, WireError> {
        self.insert_from_peer_addr_at(SocketAddr::new(peer_ip, 0), frame, now)
    }

    /// Insert a raw incoming fragment keyed by its full `SocketAddr` (`IP:port`) with BOTH
    /// per-subnet (`/24` / `/48`) AND per-single-IP sub-quota isolation (`AUDIT-FIX-5`).
    pub fn insert_from_peer_addr(
        &mut self,
        peer_addr: SocketAddr,
        frame: &[u8],
    ) -> Result<Option<ReassembledHandshake>, WireError> {
        self.insert_from_peer_addr_at(peer_addr, frame, Instant::now())
    }

    /// Deterministic timestamp variant of [`Self::insert_from_peer_addr`].
    pub fn insert_from_peer_addr_at(
        &mut self,
        peer_addr: SocketAddr,
        frame: &[u8],
        now: Instant,
    ) -> Result<Option<ReassembledHandshake>, WireError> {
        self.insert_internal(Some(peer_addr), subnet_key_from_ip(peer_addr.ip()), frame, now)
    }

    fn insert_internal(
        &mut self,
        peer_addr: Option<SocketAddr>,
        subnet: SubnetKey,
        frame: &[u8],
        now: Instant,
    ) -> Result<Option<ReassembledHandshake>, WireError> {
        // 1. Constant-time MAC verification with ZERO allocations.
        let frag = self.verify_fragment_zero_alloc(frame)?;
        let key: SlotKey = (peer_addr, frag.handshake_id, frag.wire_type);
        let peer_ip = peer_addr.map(|a| a.ip());
        let idx = frag.frag_idx as usize;

        // 2. If an existing slot for this key has expired, remove it before processing.
        let existing_expired = self
            .slots
            .get(&key)
            .map(|slot| now.saturating_duration_since(slot.created_at) >= self.ttl)
            .unwrap_or(false);
        if existing_expired {
            self.remove_slot(&key);
        }

        // 3. If this is a new slot, enforce TTL purge, per-IP sub-quota, per-subnet quota, and global caps.
        if !self.slots.contains_key(&key) {
            self.purge_expired(now);

            // Enforce per-single-IP sub-quota BEFORE touching the subnet quota so one host behind
            // a shared CGNAT `/24` can never starve all 64 slots of its neighbors (`AUDIT-FIX-5`).
            if let Some(ip) = peer_ip {
                while self.ip_counts.get(&ip).copied().unwrap_or(0) >= self.max_slots_per_ip {
                    if !self.evict_oldest_in_ip(ip) {
                        return Err(WireError::SilentDrop);
                    }
                }
            }

            // Enforce per-subnet quota BEFORE touching global FIFO so a flooding subnet
            // can only recycle its own oldest partial handshake and NEVER evict other subnets.
            if subnet != SubnetKey::Global {
                while self.subnet_counts.get(&subnet).copied().unwrap_or(0)
                    >= self.max_slots_per_subnet
                {
                    if !self.evict_oldest_in_subnet(subnet) {
                        return Err(WireError::SilentDrop);
                    }
                }
            }

            while self.slots.len() >= self.max_slots
                || self.used_payload_bytes.saturating_add(frag.chunk.len()) > self.max_ram_bytes
            {
                if subnet != SubnetKey::Global {
                    // Fair global eviction (`AUD-15`): first recycle the incoming subnet's own
                    // slot if it already occupies one; otherwise evict ONLY from the heaviest
                    // active subnet with count > 1. Never evict single-slot honest subnets!
                    let evicted_own = self.subnet_counts.get(&subnet).copied().unwrap_or(0) >= 1
                        && self.evict_oldest_in_subnet(subnet);
                    if !evicted_own && !self.evict_oldest_from_heaviest_subnet(None) {
                        return Err(WireError::SilentDrop);
                    }
                } else if !self.evict_oldest() {
                    return Err(WireError::SilentDrop);
                }
            }
            self.slots
                .insert(key, ReassemblySlot::new(now, frag.frag_total, subnet, peer_ip));
            self.fifo_order.push_back((key, now));
            self.single_frag_fifo.push_back((key, now));
            let sub_cnt = self.subnet_counts.entry(subnet).or_insert(0);
            *sub_cnt += 1;
            if subnet != SubnetKey::Global && *sub_cnt > 1 {
                self.multi_slot_subnets.insert(subnet);
            }
            if subnet != SubnetKey::Global {
                let q = self.subnet_fifos.entry(subnet).or_default();
                q.push_back((key, now));
                if q.len() > self.max_slots_per_subnet.saturating_mul(2) {
                    let slots = &self.slots;
                    q.retain(|(k, ts)| {
                        slots
                            .get(k)
                            .map(|s| s.created_at == *ts && s.subnet == subnet)
                            .unwrap_or(false)
                    });
                }
            }
            if let Some(ip) = peer_ip {
                *self.ip_counts.entry(ip).or_insert(0) += 1;
                let iq = self.ip_fifos.entry(ip).or_default();
                iq.push_back((key, now));
                if iq.len() > self.max_slots_per_ip.saturating_mul(2) {
                    let slots = &self.slots;
                    iq.retain(|(k, ts)| {
                        slots
                            .get(k)
                            .map(|s| s.created_at == *ts && s.peer_ip == Some(ip))
                            .unwrap_or(false)
                    });
                }
            }
        }

        // 4. Store the verified chunk (idempotent on identical duplicate; SilentDrop on conflicting duplicate).
        let bit = 1u8 << idx;
        let expected_final_len = match frag.wire_type {
            WIRE_CLIENT_FRAG => CLIENT_HELLO_LEN,
            WIRE_SERVER_FRAG => SERVER_HELLO_LEN,
            _ => return Err(WireError::SilentDrop),
        };

        // Unmask the verified chunk strictly AFTER pre-MAC verification and slot admission.
        let unmasked_chunk = self.unmask_verified_chunk(&frag);

        let (poisoned_conflict, already_present) = {
            let slot = self.slots.get(&key).ok_or(WireError::SilentDrop)?;
            if slot.subnet != SubnetKey::Global
                && subnet != SubnetKey::Global
                && slot.subnet != subnet
            {
                return Err(WireError::SilentDrop);
            }
            if (slot.received_mask & bit) != 0 {
                let conflict = slot
                    .chunks[idx]
                    .as_ref()
                    .map(|existing| {
                        existing.len() != unmasked_chunk.len()
                            || existing.ct_eq(&unmasked_chunk).unwrap_u8() != 1
                    })
                    .unwrap_or(true);
                (conflict, true)
            } else {
                (false, false)
            }
        };

        if already_present {
            if poisoned_conflict {
                // Conflicting duplicate fragment for an active slot: tear down poisoned slot (`AUD-39`).
                self.remove_slot(&key);
                return Err(WireError::SilentDrop);
            }
            return Ok(None);
        }

        // Enforce RAM ceiling before inserting an additional fragment into an existing slot.
        while self.used_payload_bytes.saturating_add(unmasked_chunk.len()) > self.max_ram_bytes {
            let freed = if subnet != SubnetKey::Global {
                self.evict_oldest_from_heaviest_subnet(Some(key))
            } else {
                self.evict_oldest_excluding(key)
            };
            if !freed {
                return Err(WireError::SilentDrop);
            }
        }

        let complete = {
            let slot = self.slots.get_mut(&key).ok_or(WireError::SilentDrop)?;
            if slot.total_bytes.saturating_add(unmasked_chunk.len()) > expected_final_len {
                // Malformed length combination: drop slot cleanly.
                self.remove_slot(&key);
                return Err(WireError::SilentDrop);
            }

            let chunk_len = unmasked_chunk.len();
            slot.chunks[idx] = Some(unmasked_chunk);
            slot.received_mask |= bit;
            slot.total_bytes += chunk_len;
            self.used_payload_bytes += chunk_len;
            slot.is_complete()
        };

        if !complete {
            return Ok(None);
        }

        // 5. Reassemble fragments in index order 0..frag_total and release the slot immediately.
        let slot = self.remove_slot(&key).ok_or(WireError::SilentDrop)?;
        if slot.total_bytes != expected_final_len {
            return Err(WireError::SilentDrop);
        }

        let mut payload = Vec::with_capacity(expected_final_len);
        for chunk_opt in slot.chunks.into_iter().take(slot.frag_total as usize) {
            let chunk = chunk_opt.ok_or(WireError::SilentDrop)?;
            payload.extend_from_slice(&chunk);
        }

        Ok(Some(ReassembledHandshake {
            wire_type: frag.wire_type,
            handshake_id: frag.handshake_id,
            payload,
        }))
    }

    /// Purge all expired in-flight handshake slots (and leading tombstones) as of `now`.
    /// Returns the number of expired active slots removed.
    pub fn purge_expired(&mut self, now: Instant) -> usize {
        let mut removed = 0usize;
        while let Some(&(key, pushed_at)) = self.fifo_order.front() {
            match self.slots.get(&key) {
                None => {
                    // Already completed or evicted tombstone.
                    self.fifo_order.pop_front();
                }
                Some(slot) if slot.created_at != pushed_at => {
                    // Superseded tombstone.
                    self.fifo_order.pop_front();
                }
                Some(_) if now.saturating_duration_since(pushed_at) >= self.ttl => {
                    self.fifo_order.pop_front();
                    self.remove_slot(&key);
                    removed += 1;
                }
                Some(_) => break,
            }
        }
        // Keep FIFO metadata strictly bounded even under rapid burst completions within TTL.
        if self.fifo_order.len() > self.max_slots.saturating_mul(2) {
            let slots = &self.slots;
            self.fifo_order.retain(|(k, ts)| {
                slots
                    .get(k)
                    .map(|s| s.created_at == *ts)
                    .unwrap_or(false)
            });
        }
        if self.single_frag_fifo.len() > self.max_slots.saturating_mul(2) {
            let slots = &self.slots;
            self.single_frag_fifo.retain(|(k, ts)| {
                slots
                    .get(k)
                    .map(|s| s.created_at == *ts && s.received_mask.count_ones() <= 1)
                    .unwrap_or(false)
            });
        }
        removed
    }

    /// Number of currently active incomplete handshakes in the ring.
    pub fn active_slots(&self) -> usize {
        self.slots.len()
    }

    /// Maximum concurrent incomplete handshakes permitted by this ring.
    pub fn capacity(&self) -> usize {
        self.max_slots
    }

    /// Current occupancy ratio in `[0.0, 1.0]`.
    pub fn occupancy_ratio(&self) -> f32 {
        self.slots.len() as f32 / self.max_slots as f32
    }

    /// Returns `true` when ring occupancy exceeds `50%`, signaling DoS cookie enforcement (`SPEC.md` §4.1).
    pub fn is_under_load(&self) -> bool {
        self.slots.len() * 2 > self.max_slots
    }

    /// Current payload bytes buffered across active incomplete slots.
    pub fn buffered_payload_bytes(&self) -> usize {
        self.used_payload_bytes
    }

    fn remove_slot(&mut self, key: &SlotKey) -> Option<ReassemblySlot> {
        let removed = self.slots.remove(key);
        if let Some(ref slot) = removed {
            self.used_payload_bytes = self.used_payload_bytes.saturating_sub(slot.total_bytes);
            if let Some(cnt) = self.subnet_counts.get_mut(&slot.subnet) {
                *cnt = cnt.saturating_sub(1);
                if *cnt <= 1 {
                    self.multi_slot_subnets.remove(&slot.subnet);
                }
                if *cnt == 0 {
                    self.subnet_counts.remove(&slot.subnet);
                    self.subnet_fifos.remove(&slot.subnet);
                }
            }
            if let Some(ip) = slot.peer_ip {
                if let Some(cnt) = self.ip_counts.get_mut(&ip) {
                    *cnt = cnt.saturating_sub(1);
                    if *cnt == 0 {
                        self.ip_counts.remove(&ip);
                        self.ip_fifos.remove(&ip);
                    }
                }
            }
        }
        removed
    }

    fn evict_oldest_in_ip(&mut self, ip: IpAddr) -> bool {
        let mut evicted = false;
        loop {
            let popped = self.ip_fifos.get_mut(&ip).and_then(VecDeque::pop_front);
            let Some((key, pushed_at)) = popped else {
                break;
            };
            if let Some(slot) = self.slots.get(&key) {
                if slot.created_at == pushed_at && slot.peer_ip == Some(ip) {
                    self.remove_slot(&key);
                    evicted = true;
                    break;
                }
            }
        }
        if !evicted && self.ip_counts.get(&ip).copied().unwrap_or(0) == 0 {
            self.ip_fifos.remove(&ip);
        }
        evicted
    }

    fn evict_oldest_in_subnet(&mut self, subnet: SubnetKey) -> bool {
        self.evict_oldest_in_subnet_excluding(subnet, None)
    }

    fn evict_oldest_in_subnet_excluding(
        &mut self,
        subnet: SubnetKey,
        skip_key: Option<SlotKey>,
    ) -> bool {
        let mut skipped: Vec<(SlotKey, Instant)> = Vec::new();
        let mut evicted = false;
        loop {
            let popped = self
                .subnet_fifos
                .get_mut(&subnet)
                .and_then(VecDeque::pop_front);
            let Some((key, pushed_at)) = popped else {
                break;
            };
            if let Some(slot) = self.slots.get(&key) {
                if slot.created_at == pushed_at && slot.subnet == subnet {
                    if skip_key == Some(key) {
                        skipped.push((key, pushed_at));
                        continue;
                    }
                    self.remove_slot(&key);
                    evicted = true;
                    break;
                }
            }
        }
        if !skipped.is_empty() {
            if let Some(q) = self.subnet_fifos.get_mut(&subnet) {
                for entry in skipped.into_iter().rev() {
                    q.push_front(entry);
                }
            }
        }
        if !evicted && self.subnet_counts.get(&subnet).copied().unwrap_or(0) == 0 {
            self.subnet_fifos.remove(&subnet);
        }
        evicted
    }

    /// Evict the oldest slot from the subnet holding the highest number of active slots (`cnt > 1`),
    /// falling back first to evicting 1-fragment (`received_mask.count_ones() <= 1`) slots before
    /// touching progressing `2/3`-complete handshakes so a distributed 1-packet-per-subnet botnet
    /// flood neither deadlocks the ring NOR starves in-flight multi-fragment clients (`DOS-01`, `P0-08`).
    fn evict_oldest_from_heaviest_subnet(&mut self, skip_key: Option<SlotKey>) -> bool {
        // AUDIT-10: Scan ONLY subnets holding `cnt > 1` (`multi_slot_subnets`), completing in
        // O(1) (zero iterations) under a 4,096-subnet 1-slot-per-subnet spoofed flood.
        let mut heaviest: Option<(SubnetKey, usize)> = None;
        for &sub in &self.multi_slot_subnets {
            let cnt = self.subnet_counts.get(&sub).copied().unwrap_or(0);
            if cnt <= 1 {
                continue;
            }
            if heaviest.map(|(_, best)| cnt > best).unwrap_or(true) {
                heaviest = Some((sub, cnt));
            }
        }
        match heaviest {
            Some((sub, _)) => self.evict_oldest_in_subnet_excluding(sub, skip_key),
            None => {
                if self.evict_oldest_single_frag_excluding(skip_key) {
                    true
                } else {
                    match skip_key {
                        Some(sk) => self.evict_oldest_excluding(sk),
                        None => self.evict_oldest(),
                    }
                }
            }
        }
    }

    fn evict_oldest_single_frag_excluding(&mut self, skip_key: Option<SlotKey>) -> bool {
        // AUDIT-10: Amortized O(1), zero-heap-allocation eviction via dedicated `single_frag_fifo`.
        // Progressed (`count_ones() > 1`) or completed slots are permanently discarded as tombstones
        // instead of draining and re-pushing 4,096 entries of `fifo_order` on every packet.
        let mut saved_skip: Option<(SlotKey, Instant)> = None;
        let mut evicted = false;
        while let Some((key, pushed_at)) = self.single_frag_fifo.pop_front() {
            if let Some(slot) = self.slots.get(&key) {
                if slot.created_at == pushed_at && slot.received_mask.count_ones() <= 1 {
                    if skip_key == Some(key) {
                        saved_skip = Some((key, pushed_at));
                        continue;
                    }
                    self.remove_slot(&key);
                    evicted = true;
                    break;
                }
            }
        }
        if let Some(entry) = saved_skip {
            self.single_frag_fifo.push_front(entry);
        }
        evicted
    }

    fn evict_oldest(&mut self) -> bool {
        while let Some((key, pushed_at)) = self.fifo_order.pop_front() {
            if let Some(slot) = self.slots.get(&key) {
                if slot.created_at == pushed_at {
                    self.remove_slot(&key);
                    return true;
                }
            }
        }
        false
    }

    fn evict_oldest_excluding(&mut self, skip_key: SlotKey) -> bool {
        let mut skipped = Vec::new();
        let mut evicted = false;
        while let Some((key, pushed_at)) = self.fifo_order.pop_front() {
            if let Some(slot) = self.slots.get(&key) {
                if slot.created_at == pushed_at {
                    if key == skip_key {
                        skipped.push((key, pushed_at));
                        continue;
                    }
                    self.remove_slot(&key);
                    evicted = true;
                    break;
                }
            }
        }
        for entry in skipped.into_iter().rev() {
            self.fifo_order.push_front(entry);
        }
        evicted
    }
}
