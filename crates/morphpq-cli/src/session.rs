// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-MorphPQ-Commercial

//! RAM-only Session Table with 60s `Rotating Session ID` roaming & 2048-bit `ReplayWindow`.
//!
//! Per `SPEC.md` §5.3 and §5.4:
//! - Sessions are keyed strictly by `rotating_sid`, never by client IP:port.
//! - Roaming updates `peer_addr` atomically ONLY after AEAD decryption + 2048-bit replay verification pass.
//! - `rotating_sid` rotates every 60 seconds and accepts `[-1, 0, +1]` clock-skew epochs (`+-30s` tolerant).
//! - Fast symmetric ratchet triggers at 120 seconds or 512 MiB transferred (locked against `E+2` runaway
//!   while `ratchet_sync_pending == true`), advancing all 5 keys including `sid_key` and `hp_key` so
//!   incoming `rotating_sid` selects `E`, `E+1`, or `E-1` in O(1) with strictly 1 AEAD attempt.

use crate::dataplane::is_valid_outer_peer_addr;
use crate::ipam::{IpLease, Ipv4Cidr, Ipv6Cidr};
use morphpq_core::{
    open_transport_packet, open_transport_packet_in_place, rotating_sid_from_key,
    seal_chaff_packet, seal_path_challenge_probe, seal_transport_packet,
    seal_transport_packet_into, BurstShaper, MorphError, PaddingProfile, ReplayWindow,
    ServerPqRekeyResponder, SessionKeys, ShaperConfig, ShaperMode, FRAME_FLAG_CHAFF,
    FRAME_FLAG_KEEPALIVE, FRAME_FLAG_PATH_CHALLENGE, FRAME_FLAG_PATH_RESPONSE,
    FRAME_FLAG_PQ_REKEY, FRAME_FLAG_RATCHET_SYNC, PATH_TOKEN_LEN, PQ_REKEY_FRAME_LEN,
    PQ_TICKET_REQUEST_MAGIC,
};
use rand_core::{CryptoRng, OsRng, RngCore};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Rotating Session ID epoch duration (`SPEC.md` §5.4).
pub const SID_ROTATION_SECS: u64 = 60;
/// Grace window accepting previous epoch SID after rotation boundary (`SPEC.md` §5.4).
pub const SID_GRACE_SECS: u64 = 5;
/// Fast symmetric ratchet intervals (`SPEC.md` §5.3).
pub const RATCHET_INTERVAL_SECS: u64 = 120;
pub const RATCHET_BYTES_LIMIT: u64 = 512 * 1024 * 1024;
/// Grace window retaining the previous epoch's RX key in `Zeroizing` RAM for out-of-order packets.
pub const PREV_RX_KEY_TTL: Duration = Duration::from_secs(10);
/// Default maximum concurrent sessions in RAM.
pub const DEFAULT_MAX_SESSIONS: usize = 4096;
/// Idle session timeout before RAM eviction.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(180);
/// Sustained per-session UDP roaming refill interval (max 1 roam per 2s, `DOS-05`).
pub const ROAM_REFILL_INTERVAL: Duration = Duration::from_secs(2);
/// Per-session UDP roaming token-bucket burst capacity (`DOS-05`).
pub const ROAM_BURST_MAX: u32 = 3;
/// Strict RFC 9000 §8.1 anti-amplification factor (`3x`) for unvalidated roamed UDP paths (`DOS-05`).
pub const ROAM_AMPLIFICATION_FACTOR: u64 = 3;
/// Upper bound on rotating SIDs indexed per session (`3` clock epochs x `3` ratchet slots).
const MAX_SESSION_INDEXED_SIDS: usize = 9;

/// Returns current `(sid_epoch, secs_into_epoch)` derived from wall-clock Unix time.
pub fn current_sid_clock() -> (u64, u64) {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    (now_secs / SID_ROTATION_SECS, now_secs % SID_ROTATION_SECS)
}

/// Returns the unique 60-second SID clock epochs `[-1, 0, +1]` around `sid_epoch`
/// (matches the `+-30s` handshake clock-skew window and eliminates minute-boundary drops).
pub fn sid_epoch_window(sid_epoch: u64) -> ([u64; 3], usize) {
    if sid_epoch == 0 {
        ([0, 1, 0], 2)
    } else {
        ([sid_epoch - 1, sid_epoch, sid_epoch.saturating_add(1)], 3)
    }
}

fn match_sid_in_window(
    sid_key: &[u8; 32],
    sid_epoch: u64,
    incoming_sid: &[u8; 8],
) -> Option<[u8; 8]> {
    let (epochs, len) = sid_epoch_window(sid_epoch);
    for &ep in &epochs[..len] {
        let cand = rotating_sid_from_key(sid_key, ep);
        if cand.ct_eq(incoming_sid).unwrap_u8() == 1 {
            return Some(cand);
        }
    }
    None
}

/// Ratchet epoch slot determined in O(1) directly from the 8-byte `rotating_sid` prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SidRatchetSlot {
    /// Current ratchet epoch `E`.
    Current,
    /// 1-step forward lookahead ratchet epoch `E+1` (committed only after AEAD + replay succeed).
    Next,
    /// Previous ratchet epoch `E-1` within `PREV_RX_KEY_TTL` (10s out-of-order grace).
    Previous,
}

/// Previous ratchet epoch `E-1` RX state retained for `PREV_RX_KEY_TTL` (10s) for out-of-order
/// packets, with all secret material wrapped in `Zeroizing<[u8; 32]>` (zero plain stack copies).
pub struct PrevRatchetState {
    pub rx_key: Zeroizing<[u8; 32]>,
    pub hp_key: Zeroizing<[u8; 32]>,
    pub sid_key: Zeroizing<[u8; 32]>,
    pub saved_at: Instant,
}

impl PrevRatchetState {
    pub fn capture(keys: &SessionKeys, is_server: bool, now: Instant) -> Self {
        let mut rx_key = Zeroizing::new([0u8; 32]);
        rx_key.copy_from_slice(if is_server { &keys.tx_c2s } else { &keys.tx_s2c });
        let mut hp_key = Zeroizing::new([0u8; 32]);
        hp_key.copy_from_slice(&keys.hp_key);
        let mut sid_key = Zeroizing::new([0u8; 32]);
        sid_key.copy_from_slice(keys.sid_key());
        Self {
            rx_key,
            hp_key,
            sid_key,
            saved_at: now,
        }
    }

    pub fn is_expired(&self, now: Instant) -> bool {
        now.duration_since(self.saved_at) > PREV_RX_KEY_TTL
    }
}

pub struct SessionEntry {
    pub id: u64,
    pub keys: SessionKeys,
    pub prev_ratchet: Option<PrevRatchetState>,
    pub ratchet_sync_pending: bool,
    pub rx_replay: ReplayWindow,
    pub tx_counter: u64,
    pub peer_addr: SocketAddr,
    pub validated_peer_addr: SocketAddr,
    pub active_shell: u8,
    pub padding_profile: PaddingProfile,
    pub assigned_v4: Ipv4Addr,
    pub assigned_v6: Ipv6Addr,
    pub bytes_since_ratchet: u64,
    pub rx_packets: u64,
    pub confirmed_rx: u64,
    pub quic_s2c_dcid: [u8; 8],
    pub roam_count: u64,
    pub roam_rate_limited: u64,
    pub roam_unvalidated: bool,
    pub roam_challenge: [u8; PATH_TOKEN_LEN],
    pub roam_rx_bytes: u64,
    pub roam_tx_bytes: u64,
    pub created_at: Instant,
    pub last_ratchet: Instant,
    pub last_activity: Instant,
    roam_tokens: u32,
    last_roam_refill: Instant,
    next_sid_key: Zeroizing<[u8; 32]>,
    indexed_sids: [[u8; 8]; MAX_SESSION_INDEXED_SIDS],
    indexed_sids_len: u8,
    pub shaper: BurstShaper,
    pub pq_rekey: ServerPqRekeyResponder,
}

impl SessionEntry {
    pub fn current_sid(&self, sid_epoch: u64) -> [u8; 8] {
        self.keys.rotating_sid(sid_epoch)
    }

    fn refresh_next_sid_key(&mut self) {
        let next = self.keys.peek_next_ratchet();
        self.next_sid_key.copy_from_slice(next.sid_key.as_slice());
    }

    fn indexed_sids_slice(&self) -> &[[u8; 8]] {
        &self.indexed_sids[..usize::from(self.indexed_sids_len)]
    }

    /// Snapshot current `E` keys into `10s` `PrevRatchetState` grace and inject fresh `PQ-PCS` entropy (`[DISC-18]`).
    pub fn apply_pq_rekey(
        &mut self,
        rekey_id: u32,
        ss_hybrid: &[u8; 64],
        bind: &[u8; 32],
        now: Instant,
    ) {
        self.prev_ratchet = Some(PrevRatchetState::capture(&self.keys, true, now));
        self.keys.inject_pq_rekey(rekey_id, ss_hybrid, bind);
        self.bytes_since_ratchet = 0;
        self.last_ratchet = now;
        self.ratchet_sync_pending = false;
        self.refresh_next_sid_key();
    }

    /// Drop and zeroize the `E-1` grace state once `PREV_RX_KEY_TTL` (10s) has elapsed.
    pub fn scrub_expired_prev(&mut self, now: Instant) -> bool {
        if self
            .prev_ratchet
            .as_ref()
            .is_some_and(|prev| prev.is_expired(now))
        {
            self.prev_ratchet = None;
            true
        } else {
            false
        }
    }

    /// Periodic ratchet check with `E+2` runaway lock: never initiates a second local ratchet
    /// while `ratchet_sync_pending == true` (awaiting a verified peer packet at epoch `E`).
    pub fn should_ratchet(&self, now: Instant) -> bool {
        !self.ratchet_sync_pending
            && (self.bytes_since_ratchet >= RATCHET_BYTES_LIMIT
                || now.duration_since(self.last_ratchet).as_secs() >= RATCHET_INTERVAL_SECS)
    }

    pub fn ratchet_if_due(&mut self, now: Instant) -> bool {
        if self.should_ratchet(now) {
            advance_local_ratchet(
                &mut self.keys,
                &mut self.prev_ratchet,
                &mut self.last_ratchet,
                &mut self.bytes_since_ratchet,
                &mut self.ratchet_sync_pending,
                true,
                now,
            );
            self.refresh_next_sid_key();
            true
        } else {
            false
        }
    }

    /// Force a local ratchet step while enforcing the `E+2` runaway lock (`AUDIT-FIX-5`).
    /// Idempotent while `ratchet_sync_pending == true` until the peer confirms epoch `E`.
    pub fn force_ratchet(&mut self, now: Instant) -> u64 {
        if self.ratchet_sync_pending {
            return self.keys.ratchet_epoch;
        }
        let epoch = advance_local_ratchet(
            &mut self.keys,
            &mut self.prev_ratchet,
            &mut self.last_ratchet,
            &mut self.bytes_since_ratchet,
            &mut self.ratchet_sync_pending,
            true,
            now,
        );
        self.refresh_next_sid_key();
        epoch
    }
}

/// Reusable in-band symmetric PFS ratchet state for stream (TCP Shell 2/3) and client sessions.
pub struct StreamRatchetState {
    pub keys: SessionKeys,
    pub prev_ratchet: Option<PrevRatchetState>,
    pub last_ratchet: Instant,
    pub bytes_since_ratchet: u64,
    pub ratchet_sync_pending: bool,
    pub pq_rekey: ServerPqRekeyResponder,
    pub shaper: BurstShaper,
    shaper_anchor: Instant,
    is_server: bool,
}

impl StreamRatchetState {
    pub fn new_server(keys: SessionKeys) -> Self {
        let seed = blake3::derive_key("morphpq.v2.stream.s2c.shaper", &keys.hp_key);
        Self {
            keys,
            prev_ratchet: None,
            last_ratchet: Instant::now(),
            bytes_since_ratchet: 0,
            ratchet_sync_pending: false,
            pq_rekey: ServerPqRekeyResponder::new(),
            shaper: BurstShaper::new(seed, ShaperConfig::off(), 0),
            shaper_anchor: Instant::now(),
            is_server: true,
        }
    }

    pub fn new_server_with_shaper(keys: SessionKeys, mode: ShaperMode) -> Self {
        let mut st = Self::new_server(keys);
        st.set_shaper_mode(mode);
        st
    }

    pub fn new_client(keys: SessionKeys) -> Self {
        let seed = blake3::derive_key("morphpq.v2.stream.c2s.shaper", &keys.hp_key);
        Self {
            keys,
            prev_ratchet: None,
            last_ratchet: Instant::now(),
            bytes_since_ratchet: 0,
            ratchet_sync_pending: false,
            pq_rekey: ServerPqRekeyResponder::new(),
            shaper: BurstShaper::new(seed, ShaperConfig::off(), 0),
            shaper_anchor: Instant::now(),
            is_server: false,
        }
    }

    pub fn set_shaper_mode(&mut self, mode: ShaperMode) {
        let now_us = self.shaper_anchor.elapsed().as_micros() as u64;
        self.shaper.set_mode(mode, now_us);
    }

    /// Notify stream shaper of an outbound real frame and seal `0..=2` immediate `FRAME_FLAG_CHAFF` frames (`CAT-03`).
    pub fn seal_on_real_tx_chaff_burst(
        &mut self,
        tx_counter: &mut u64,
        real_len: usize,
        sid_epoch: u64,
        now: Instant,
    ) -> Vec<Vec<u8>> {
        if self.shaper.mode() == ShaperMode::Off {
            return Vec::new();
        }
        let now_us = self.shaper_anchor.elapsed().as_micros() as u64;
        let imm = self.shaper.on_real_tx(real_len, now_us, false);
        let mut out = Vec::with_capacity(usize::from(imm.count));
        for &tlen in imm
            .target_inner_lens
            .iter()
            .take(usize::from(imm.count).min(2))
        {
            if let Ok(c) = self.seal_outbound_chaff(tx_counter, usize::from(tlen), sid_epoch, now) {
                out.push(c);
            }
        }
        out
    }

    /// Poll and seal a cadence-due `FRAME_FLAG_CHAFF` cover frame for TCP/WSS downlink streams (`CAT-03`).
    pub fn poll_and_seal_due_chaff(
        &mut self,
        tx_counter: &mut u64,
        sid_epoch: u64,
        now: Instant,
    ) -> Option<Vec<u8>> {
        if self.shaper.mode() == ShaperMode::Off {
            return None;
        }
        let now_us = self.shaper_anchor.elapsed().as_micros() as u64;
        let tlen = self.shaper.poll_due(now_us, false)?;
        self.seal_outbound_chaff(tx_counter, usize::from(tlen), sid_epoch, now)
            .ok()
    }

    pub fn apply_pq_rekey(
        &mut self,
        rekey_id: u32,
        ss_hybrid: &[u8; 64],
        bind: &[u8; 32],
        now: Instant,
    ) -> u64 {
        self.prev_ratchet = Some(PrevRatchetState::capture(&self.keys, self.is_server, now));
        self.keys.inject_pq_rekey(rekey_id, ss_hybrid, bind);
        self.bytes_since_ratchet = 0;
        self.last_ratchet = now;
        self.ratchet_sync_pending = false;
        self.keys.ratchet_epoch
    }

    pub fn ratchet_epoch(&self) -> u64 {
        self.keys.ratchet_epoch
    }

    pub fn scrub_expired_prev(&mut self, now: Instant) -> bool {
        if self
            .prev_ratchet
            .as_ref()
            .is_some_and(|prev| prev.is_expired(now))
        {
            self.prev_ratchet = None;
            true
        } else {
            false
        }
    }

    /// Force a local ratchet step while enforcing the `E+2` runaway lock (`AUDIT-FIX-5`).
    /// Idempotent while `ratchet_sync_pending == true` until the peer confirms epoch `E`.
    pub fn force_ratchet(&mut self, now: Instant) -> u64 {
        if self.ratchet_sync_pending {
            return self.keys.ratchet_epoch;
        }
        advance_local_ratchet(
            &mut self.keys,
            &mut self.prev_ratchet,
            &mut self.last_ratchet,
            &mut self.bytes_since_ratchet,
            &mut self.ratchet_sync_pending,
            self.is_server,
            now,
        )
    }

    /// Periodic TX ratchet trigger with `E+2` lock (`!self.ratchet_sync_pending`) and TX-path `prev_ratchet` scrub.
    pub fn maybe_ratchet_for_tx(&mut self, now: Instant) -> bool {
        self.scrub_expired_prev(now);
        if !self.ratchet_sync_pending
            && (self.bytes_since_ratchet >= RATCHET_BYTES_LIMIT
                || now.duration_since(self.last_ratchet).as_secs() >= RATCHET_INTERVAL_SECS)
        {
            self.force_ratchet(now);
            true
        } else {
            false
        }
    }

    pub fn open_inbound(
        &mut self,
        rx_replay: &mut ReplayWindow,
        raw_packet: &[u8],
        sid_epoch: u64,
        _secs_into_epoch: u64,
        now: Instant,
    ) -> Result<(u64, u8, Vec<u8>, bool), MorphError> {
        let res = open_packet_with_ratchet(
            &mut self.keys,
            &mut self.prev_ratchet,
            &mut self.last_ratchet,
            &mut self.bytes_since_ratchet,
            &mut self.ratchet_sync_pending,
            rx_replay,
            self.is_server,
            raw_packet,
            sid_epoch,
            now,
        )?;
        self.bytes_since_ratchet = self
            .bytes_since_ratchet
            .saturating_add(raw_packet.len() as u64);
        if self.shaper.mode() != ShaperMode::Off
            && (res.1 & (FRAME_FLAG_CHAFF | FRAME_FLAG_PQ_REKEY | FRAME_FLAG_KEEPALIVE)) == 0
        {
            let now_us = self.shaper_anchor.elapsed().as_micros() as u64;
            self.shaper.on_real_rx(res.2.len(), now_us);
        }
        Ok(res)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn seal_outbound<R: RngCore + CryptoRng>(
        &mut self,
        rng: &mut R,
        tx_counter: &mut u64,
        base_flags: u8,
        payload: &[u8],
        profile: PaddingProfile,
        sid_epoch: u64,
        now: Instant,
    ) -> Result<Vec<u8>, MorphError> {
        self.maybe_ratchet_for_tx(now);
        let sid = self.keys.rotating_sid(sid_epoch);
        let counter = *tx_counter;
        *tx_counter = tx_counter.checked_add(1).ok_or(MorphError::CryptoFailure)?;
        let flags = if self.ratchet_sync_pending {
            base_flags | FRAME_FLAG_RATCHET_SYNC
        } else {
            base_flags
        };
        let tx_key = if self.is_server {
            &self.keys.tx_s2c
        } else {
            &self.keys.tx_c2s
        };
        let pkt = if !self.is_server
            && (base_flags & FRAME_FLAG_PATH_CHALLENGE) != 0
            && payload.len() == PATH_TOKEN_LEN
        {
            let token: &[u8; PATH_TOKEN_LEN] = payload.try_into().unwrap();
            seal_path_challenge_probe(tx_key, &self.keys.hp_key, &sid, counter, flags, token)?
        } else {
            seal_transport_packet(
                rng,
                tx_key,
                &self.keys.hp_key,
                &sid,
                counter,
                flags,
                payload,
                profile,
            )?
        };
        self.bytes_since_ratchet = self.bytes_since_ratchet.saturating_add(pkt.len() as u64);
        Ok(pkt)
    }

    /// Seal an authenticated variable-length DAITA cover frame (`FRAME_FLAG_CHAFF`, `Faz B`).
    pub fn seal_outbound_chaff(
        &mut self,
        tx_counter: &mut u64,
        target_inner_len: usize,
        sid_epoch: u64,
        now: Instant,
    ) -> Result<Vec<u8>, MorphError> {
        self.maybe_ratchet_for_tx(now);
        let sid = self.keys.rotating_sid(sid_epoch);
        let counter = *tx_counter;
        *tx_counter = tx_counter.checked_add(1).ok_or(MorphError::CryptoFailure)?;
        let extra_flags = if self.ratchet_sync_pending {
            FRAME_FLAG_RATCHET_SYNC
        } else {
            0
        };
        let tx_key = if self.is_server {
            &self.keys.tx_s2c
        } else {
            &self.keys.tx_c2s
        };
        let pkt = seal_chaff_packet(
            tx_key,
            &self.keys.hp_key,
            &sid,
            counter,
            extra_flags,
            target_inner_len,
        )?;
        self.bytes_since_ratchet = self.bytes_since_ratchet.saturating_add(pkt.len() as u64);
        Ok(pkt)
    }
}

/// Save current RX/HP/SID keys into the short-lived `Zeroizing` grace slot and advance the symmetric ratchet.
pub fn advance_local_ratchet(
    keys: &mut SessionKeys,
    prev_ratchet: &mut Option<PrevRatchetState>,
    last_ratchet: &mut Instant,
    bytes_since_ratchet: &mut u64,
    ratchet_sync_pending: &mut bool,
    is_server: bool,
    now: Instant,
) -> u64 {
    *prev_ratchet = Some(PrevRatchetState::capture(keys, is_server, now));
    keys.ratchet_forward();
    *bytes_since_ratchet = 0;
    *last_ratchet = now;
    *ratchet_sync_pending = true;
    keys.ratchet_epoch
}

/// Perform strictly ONE AEAD decryption for the O(1)-matched ratchet epoch slot.
#[allow(clippy::too_many_arguments)]
fn open_packet_for_slot(
    keys: &mut SessionKeys,
    prev_ratchet: &mut Option<PrevRatchetState>,
    last_ratchet: &mut Instant,
    bytes_since_ratchet: &mut u64,
    ratchet_sync_pending: &mut bool,
    rx_replay: &mut ReplayWindow,
    is_server: bool,
    slot: SidRatchetSlot,
    matched_sid: &[u8; 8],
    raw_packet: &[u8],
    now: Instant,
) -> Result<(u64, u8, Vec<u8>, bool), MorphError> {
    match slot {
        SidRatchetSlot::Current => {
            let rx_key = if is_server { &keys.tx_c2s } else { &keys.tx_s2c };
            let (counter, frame_flags, payload) =
                open_transport_packet(rx_key, &keys.hp_key, matched_sid, raw_packet)?;
            rx_replay.check_and_record(counter)?;
            *ratchet_sync_pending = false;
            Ok((counter, frame_flags, payload, false))
        }
        SidRatchetSlot::Next => {
            let next = keys.peek_next_ratchet();
            let next_rx_key = if is_server { &next.tx_c2s } else { &next.tx_s2c };
            let (counter, frame_flags, payload) =
                open_transport_packet(next_rx_key, &next.hp_key, matched_sid, raw_packet)?;
            rx_replay.check_and_record(counter)?;
            *prev_ratchet = Some(PrevRatchetState::capture(keys, is_server, now));
            keys.ratchet_forward();
            *bytes_since_ratchet = 0;
            *last_ratchet = now;
            *ratchet_sync_pending = false;
            Ok((counter, frame_flags, payload, true))
        }
        SidRatchetSlot::Previous => {
            let prev = prev_ratchet.as_ref().ok_or(MorphError::SilentDrop)?;
            let (counter, frame_flags, payload) =
                open_transport_packet(&prev.rx_key, &prev.hp_key, matched_sid, raw_packet)?;
            rx_replay.check_and_record(counter)?;
            Ok((counter, frame_flags, payload, false))
        }
    }
}

/// Zero-allocation in-place variant of [`open_packet_for_slot`] (`Faz P` `C53-03`).
/// Performs strictly ONE AEAD decryption in place inside `packet_buf` (`0` heap allocations),
/// updating `rx_replay` strictly after AEAD verification succeeds (`AUDIT-14`).
#[allow(clippy::too_many_arguments)]
fn open_packet_for_slot_in_place(
    keys: &mut SessionKeys,
    prev_ratchet: &mut Option<PrevRatchetState>,
    last_ratchet: &mut Instant,
    bytes_since_ratchet: &mut u64,
    ratchet_sync_pending: &mut bool,
    rx_replay: &mut ReplayWindow,
    is_server: bool,
    slot: SidRatchetSlot,
    matched_sid: &[u8; 8],
    packet_buf: &mut [u8],
    now: Instant,
) -> Result<(u64, u8, usize, usize, bool), MorphError> {
    match slot {
        SidRatchetSlot::Current => {
            let rx_key = if is_server { &keys.tx_c2s } else { &keys.tx_s2c };
            let (counter, frame_flags, inner) = open_transport_packet_in_place(
                rx_key,
                &keys.hp_key,
                matched_sid,
                packet_buf,
                Some(rx_replay),
            )?;
            let inner_len = inner.len();
            *ratchet_sync_pending = false;
            Ok((counter, frame_flags, 19, inner_len, false))
        }
        SidRatchetSlot::Next => {
            let next = keys.peek_next_ratchet();
            let next_rx_key = if is_server { &next.tx_c2s } else { &next.tx_s2c };
            let (counter, frame_flags, inner) = open_transport_packet_in_place(
                next_rx_key,
                &next.hp_key,
                matched_sid,
                packet_buf,
                Some(rx_replay),
            )?;
            let inner_len = inner.len();
            *prev_ratchet = Some(PrevRatchetState::capture(keys, is_server, now));
            keys.ratchet_forward();
            *bytes_since_ratchet = 0;
            *last_ratchet = now;
            *ratchet_sync_pending = false;
            Ok((counter, frame_flags, 19, inner_len, true))
        }
        SidRatchetSlot::Previous => {
            let prev = prev_ratchet.as_ref().ok_or(MorphError::SilentDrop)?;
            let (counter, frame_flags, inner) = open_transport_packet_in_place(
                &prev.rx_key,
                &prev.hp_key,
                matched_sid,
                packet_buf,
                Some(rx_replay),
            )?;
            let inner_len = inner.len();
            Ok((counter, frame_flags, 19, inner_len, false))
        }
    }
}

/// Open an incoming transport packet with O(1) SID-guided epoch dispatch and atomic in-band PFS ratchet sync.
///
/// Because `sid_key` advances on every ratchet step, `raw_packet[..8]` uniquely identifies whether
/// the packet belongs to `Current (E)`, `Previous (E-1, 10s grace)`, or `Next (E+1)` across the
/// `[-1, 0, +1]` clock-skew window — performing at most **1** AEAD decryption attempt (zero 3x
/// AEAD/XOF amplification on forged packets).
#[allow(clippy::too_many_arguments)]
pub fn open_packet_with_ratchet(
    keys: &mut SessionKeys,
    prev_ratchet: &mut Option<PrevRatchetState>,
    last_ratchet: &mut Instant,
    bytes_since_ratchet: &mut u64,
    ratchet_sync_pending: &mut bool,
    rx_replay: &mut ReplayWindow,
    is_server: bool,
    raw_packet: &[u8],
    sid_epoch: u64,
    now: Instant,
) -> Result<(u64, u8, Vec<u8>, bool), MorphError> {
    if raw_packet.len() < 8 {
        return Err(MorphError::SilentDrop);
    }
    // Scrub expired E-1 state on EVERY inbound packet (including fast-path current-epoch traffic).
    if prev_ratchet
        .as_ref()
        .is_some_and(|prev| prev.is_expired(now))
    {
        *prev_ratchet = None;
    }

    let mut incoming_sid = [0u8; 8];
    incoming_sid.copy_from_slice(&raw_packet[..8]);

    // 1. Current epoch E ([-1, 0, +1] clock-skew SIDs)
    if let Some(matched) = match_sid_in_window(keys.sid_key(), sid_epoch, &incoming_sid) {
        return open_packet_for_slot(
            keys,
            prev_ratchet,
            last_ratchet,
            bytes_since_ratchet,
            ratchet_sync_pending,
            rx_replay,
            is_server,
            SidRatchetSlot::Current,
            &matched,
            raw_packet,
            now,
        );
    }

    // 2. Previous epoch E-1 grace window (10s TTL) for out-of-order UDP packets
    if let Some(prev) = prev_ratchet.as_ref() {
        if let Some(matched) = match_sid_in_window(&prev.sid_key, sid_epoch, &incoming_sid) {
            return open_packet_for_slot(
                keys,
                prev_ratchet,
                last_ratchet,
                bytes_since_ratchet,
                ratchet_sync_pending,
                rx_replay,
                is_server,
                SidRatchetSlot::Previous,
                &matched,
                raw_packet,
                now,
            );
        }
    }

    // 3. 1-step forward lookahead E+1: commit ONLY after AEAD AND replay check succeed
    let next = keys.peek_next_ratchet();
    if let Some(matched) = match_sid_in_window(&next.sid_key, sid_epoch, &incoming_sid) {
        let next_rx_key = if is_server { &next.tx_c2s } else { &next.tx_s2c };
        let (counter, frame_flags, payload) =
            open_transport_packet(next_rx_key, &next.hp_key, &matched, raw_packet)?;
        rx_replay.check_and_record(counter)?;
        *prev_ratchet = Some(PrevRatchetState::capture(keys, is_server, now));
        keys.ratchet_forward();
        *bytes_since_ratchet = 0;
        *last_ratchet = now;
        *ratchet_sync_pending = false;
        return Ok((counter, frame_flags, payload, true));
    }

    Err(MorphError::SilentDrop)
}

/// Result of authenticating, replay-checking, and decrypting a client-to-server packet.
pub struct DecryptedClientPacket {
    pub session_id: u64,
    pub counter: u64,
    pub frame_flags: u8,
    pub payload: Vec<u8>,
    pub roamed: bool,
    pub roam_challenge_to_send: Option<[u8; PATH_TOKEN_LEN]>,
    pub path_response_to_send: Option<[u8; PATH_TOKEN_LEN]>,
    pub is_path_control: bool,
    pub is_chaff: bool,
    pub is_pq_rekey: bool,
    pub is_ticket_request: bool,
    pub pq_rekey_replies: Vec<(SocketAddr, u8, [u8; 8], Vec<u8>)>,
    pub peer_addr: SocketAddr,
    pub padding_profile: PaddingProfile,
    pub active_shell: u8,
    pub assigned_v4: Ipv4Addr,
    pub assigned_v6: Ipv6Addr,
}

/// Zero-allocation in-place metadata returned when decrypting directly inside a [`PacketArena`] slot
/// (`Faz P` `C53-03`); the plaintext inner payload resides at `packet_buf[payload_offset..payload_offset + payload_len]`.
pub struct DecryptedClientPacketMeta {
    pub session_id: u64,
    pub counter: u64,
    pub frame_flags: u8,
    pub payload_offset: usize,
    pub payload_len: usize,
    pub roamed: bool,
    pub roam_challenge_to_send: Option<[u8; PATH_TOKEN_LEN]>,
    pub path_response_to_send: Option<[u8; PATH_TOKEN_LEN]>,
    pub is_path_control: bool,
    pub is_chaff: bool,
    pub is_pq_rekey: bool,
    pub is_ticket_request: bool,
    pub pq_rekey_replies: Vec<(SocketAddr, u8, [u8; 8], Vec<u8>)>,
    pub peer_addr: SocketAddr,
    pub padding_profile: PaddingProfile,
    pub active_shell: u8,
    pub assigned_v4: Ipv4Addr,
    pub assigned_v6: Ipv6Addr,
}

/// RAM-only session table indexed by 60s `Rotating Session ID` across `[-1, 0, +1]` clock epochs
/// and `{E, E+1, E-1}` ratchet epochs for O(1) single-AEAD dispatch.
pub struct SessionTable {
    next_id: u64,
    max_sessions: usize,
    idle_timeout: Duration,
    shaper_mode: ShaperMode,
    sessions: HashMap<u64, SessionEntry>,
    /// Maps active `rotating_sid` -> `(internal session ID, ratchet epoch slot)`.
    sid_index: HashMap<[u8; 8], (u64, SidRatchetSlot)>,
    indexed_epoch: Option<u64>,
    pool_v4_net: Option<Ipv4Cidr>,
    pool_v6_net: Option<Ipv6Cidr>,
    blocked_listen_addrs: Vec<SocketAddr>,
    blocked_host_ips: Vec<IpAddr>,
}

impl SessionTable {
    pub fn new(max_sessions: usize) -> Self {
        Self {
            next_id: 1,
            max_sessions: max_sessions.max(1),
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            shaper_mode: ShaperMode::Off,
            sessions: HashMap::new(),
            sid_index: HashMap::new(),
            indexed_epoch: None,
            pool_v4_net: None,
            pool_v6_net: None,
            blocked_listen_addrs: Vec::new(),
            blocked_host_ips: Vec::new(),
        }
    }

    pub fn set_shaper_mode(&mut self, mode: ShaperMode) {
        self.shaper_mode = mode;
    }

    /// Configure server outer peer address validation policy (virtual TUN CIDRs, server listen
    /// sockets, and host public IPs) to reject self-tunneling / roaming poisoning (`AUDIT-FIX-5`).
    pub fn set_outer_peer_policy(
        &mut self,
        pool_v4_net: Option<Ipv4Cidr>,
        pool_v6_net: Option<Ipv6Cidr>,
        blocked_listen_addrs: Vec<SocketAddr>,
        blocked_host_ips: Vec<IpAddr>,
    ) {
        self.pool_v4_net = pool_v4_net;
        self.pool_v6_net = pool_v6_net;
        self.blocked_listen_addrs = blocked_listen_addrs;
        self.blocked_host_ips = blocked_host_ips;
    }

    /// Return the authenticated uplink packet count for `session_id` (used for 10s unconfirmed
    /// same-token cross-shell escalation handover, `AUDIT-FIX-5`).
    pub fn session_rx_packets(&self, session_id: u64) -> Option<u64> {
        self.sessions.get(&session_id).map(|e| e.rx_packets)
    }

    /// Remove a session by ID and scrub all of its indexed rotating SIDs immediately.
    pub fn remove_session(&mut self, session_id: u64) -> bool {
        if let Some(old) = self.sessions.remove(&session_id) {
            self.remove_session_sids_from_index(session_id, old.indexed_sids_slice());
            true
        } else {
            false
        }
    }

    /// Record an actual L3 IP packet forwarded to TUN for `session_id` (excluding empty keepalives, `DOS-07`).
    pub fn record_confirmed_tun_rx(&mut self, session_id: u64) {
        if let Some(entry) = self.sessions.get_mut(&session_id) {
            entry.confirmed_rx = entry.confirmed_rx.saturating_add(1);
        }
    }

    /// Mark the session's current `peer_addr` as path-validated, lifting the `3x` roaming
    /// anti-amplification budget (`DOS-05`).
    pub fn confirm_roam_path(&mut self, session_id: u64) -> bool {
        if let Some(entry) = self.sessions.get_mut(&session_id) {
            entry.validated_peer_addr = entry.peer_addr;
            entry.roam_unvalidated = false;
            entry.roam_challenge = [0u8; PATH_TOKEN_LEN];
            entry.roam_rx_bytes = 0;
            entry.roam_tx_bytes = 0;
            true
        } else {
            false
        }
    }

    /// Override the idle session timeout (default `180s`).
    pub fn with_idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle_timeout = timeout;
        self
    }

    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    pub fn get(&self, session_id: u64) -> Option<&SessionEntry> {
        self.sessions.get(&session_id)
    }

    pub fn get_mut(&mut self, session_id: u64) -> Option<&mut SessionEntry> {
        self.sessions.get_mut(&session_id)
    }

    /// O(1) lookup of `(session_id, SidRatchetSlot)` directly by incoming 8-byte `rotating_sid`.
    pub fn by_sid(&self, sid: &[u8; 8]) -> Option<(u64, SidRatchetSlot)> {
        self.sid_index.get(sid).copied()
    }

    fn collect_session_sids_with_window(
        entry: &SessionEntry,
        epochs: &[u64; 3],
        epoch_len: usize,
        now: Instant,
    ) -> ([([u8; 8], SidRatchetSlot); MAX_SESSION_INDEXED_SIDS], usize) {
        let mut out = [([0u8; 8], SidRatchetSlot::Current); MAX_SESSION_INDEXED_SIDS];
        let mut count = 0usize;
        // Insert Previous first, then Next, then Current so Current always wins on any 2^-64 collision.
        if let Some(prev) = entry.prev_ratchet.as_ref() {
            if !prev.is_expired(now) {
                for &ep in &epochs[..epoch_len] {
                    out[count] = (
                        rotating_sid_from_key(&prev.sid_key, ep),
                        SidRatchetSlot::Previous,
                    );
                    count += 1;
                }
            }
        }
        for &ep in &epochs[..epoch_len] {
            out[count] = (
                rotating_sid_from_key(&entry.next_sid_key, ep),
                SidRatchetSlot::Next,
            );
            count += 1;
        }
        for &ep in &epochs[..epoch_len] {
            out[count] = (entry.keys.rotating_sid(ep), SidRatchetSlot::Current);
            count += 1;
        }
        (out, count)
    }

    fn remove_session_sids_from_index(&mut self, session_id: u64, old_sids: &[[u8; 8]]) {
        for sid in old_sids {
            if self
                .sid_index
                .get(sid)
                .is_some_and(|&(owner, _)| owner == session_id)
            {
                self.sid_index.remove(sid);
            }
        }
    }

    /// O(1) zero-allocation per-session SID index update (called on insert, ratchet transition, or prev-state expiry).
    pub fn reindex_session_sids(&mut self, session_id: u64, sid_epoch: u64, now: Instant) {
        let (epochs, epoch_len) = sid_epoch_window(sid_epoch);
        let (old_sids, old_len, pairs, count) = {
            let Some(entry) = self.sessions.get_mut(&session_id) else {
                return;
            };
            let old_sids = entry.indexed_sids;
            let old_len = usize::from(entry.indexed_sids_len);
            let (pairs, count) =
                Self::collect_session_sids_with_window(entry, &epochs, epoch_len, now);
            for (idx, &(sid, _)) in pairs[..count].iter().enumerate() {
                entry.indexed_sids[idx] = sid;
            }
            entry.indexed_sids_len = count as u8;
            (old_sids, old_len, pairs, count)
        };
        self.remove_session_sids_from_index(session_id, &old_sids[..old_len]);
        for &(sid, slot) in &pairs[..count] {
            self.sid_index.insert(sid, (session_id, slot));
        }
    }

    /// Force a local ratchet on a session inside the table and immediately refresh its O(1) SID index.
    pub fn force_session_ratchet(
        &mut self,
        session_id: u64,
        sid_epoch: u64,
        now: Instant,
    ) -> Option<u64> {
        let new_epoch = {
            let entry = self.sessions.get_mut(&session_id)?;
            entry.force_ratchet(now)
        };
        let idx_epoch = self.indexed_epoch.unwrap_or(sid_epoch);
        self.reindex_session_sids(session_id, idx_epoch, now);
        Some(new_epoch)
    }

    /// Insert a newly handshaked session into the RAM-only table (auto-generates an internal ID).
    pub fn insert(
        &mut self,
        keys: SessionKeys,
        peer_addr: SocketAddr,
        active_shell: u8,
        padding_profile: PaddingProfile,
        sid_epoch: u64,
        secs_into_epoch: u64,
    ) -> Result<u64, MorphError> {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let default_lease = IpLease {
            ipv4: Ipv4Addr::new(10, 66, 0, 2),
            ipv6: Ipv6Addr::new(0xfd70, 0, 0, 0, 0, 0, 0, 2),
        };
        let (assigned_id, _evicted) = self.insert_with_id_and_lease(
            id,
            keys,
            peer_addr,
            active_shell,
            padding_profile,
            default_lease,
            sid_epoch,
            secs_into_epoch,
        )?;
        Ok(assigned_id)
    }

    /// Insert a newly handshaked session with an explicit `session_id` and IPAM-assigned dual-stack lease.
    /// Returns `(session_id, evicted_idle_session_ids)` so callers can release evicted IPAM leases.
    #[allow(clippy::too_many_arguments)]
    pub fn insert_with_id_and_lease(
        &mut self,
        id: u64,
        keys: SessionKeys,
        peer_addr: SocketAddr,
        active_shell: u8,
        padding_profile: PaddingProfile,
        lease: IpLease,
        sid_epoch: u64,
        secs_into_epoch: u64,
    ) -> Result<(u64, Vec<u64>), MorphError> {
        let (assigned, evicted) = self.insert_with_id_and_lease_detailed(
            id,
            keys,
            peer_addr,
            active_shell,
            padding_profile,
            lease,
            sid_epoch,
            secs_into_epoch,
        )?;
        Ok((assigned, evicted.into_iter().map(|(eid, _)| eid).collect()))
    }

    /// Detailed variant returning `(session_id, Vec<(evicted_session_id, confirmed_rx)>)` so callers
    /// can quarantine ONLY evicted leases that actually forwarded L3 packets to TUN (`DOS-07`).
    #[allow(clippy::too_many_arguments)]
    pub fn insert_with_id_and_lease_detailed(
        &mut self,
        id: u64,
        keys: SessionKeys,
        peer_addr: SocketAddr,
        active_shell: u8,
        padding_profile: PaddingProfile,
        lease: IpLease,
        sid_epoch: u64,
        _secs_into_epoch: u64,
    ) -> Result<(u64, Vec<(u64, u64)>), MorphError> {
        if !is_valid_outer_peer_addr(
            peer_addr,
            self.pool_v4_net,
            self.pool_v6_net,
            &self.blocked_listen_addrs,
            &self.blocked_host_ips,
        ) {
            return Err(MorphError::SilentDrop);
        }
        let now = Instant::now();
        let mut evicted = Vec::new();
        if self.sessions.len() >= self.max_sessions {
            evicted = self.evict_idle_with_confirmed(now);
            if self.sessions.len() >= self.max_sessions {
                return Err(MorphError::SilentDrop);
            }
        }

        let mut quic_s2c_dcid = [0u8; 8];
        OsRng.fill_bytes(&mut quic_s2c_dcid);
        let mut next_sid_key = Zeroizing::new([0u8; 32]);
        next_sid_key.copy_from_slice(keys.peek_next_ratchet().sid_key.as_slice());
        let shaper = BurstShaper::new(
            keys.derive_shaper_seed(false),
            ShaperConfig::for_mode(self.shaper_mode),
            0,
        );

        let entry = SessionEntry {
            id,
            keys,
            prev_ratchet: None,
            ratchet_sync_pending: false,
            rx_replay: ReplayWindow::new(),
            tx_counter: 1,
            peer_addr,
            validated_peer_addr: peer_addr,
            active_shell,
            padding_profile,
            assigned_v4: lease.ipv4,
            assigned_v6: lease.ipv6,
            bytes_since_ratchet: 0,
            rx_packets: 0,
            confirmed_rx: 0,
            quic_s2c_dcid,
            roam_count: 0,
            roam_rate_limited: 0,
            roam_unvalidated: false,
            roam_challenge: [0u8; PATH_TOKEN_LEN],
            roam_rx_bytes: 0,
            roam_tx_bytes: 0,
            created_at: now,
            last_ratchet: now,
            last_activity: now,
            roam_tokens: ROAM_BURST_MAX,
            last_roam_refill: now,
            next_sid_key,
            indexed_sids: [[0u8; 8]; MAX_SESSION_INDEXED_SIDS],
            indexed_sids_len: 0,
            shaper,
            pq_rekey: ServerPqRekeyResponder::new(),
        };

        if let Some(old) = self.sessions.insert(id, entry) {
            self.remove_session_sids_from_index(id, old.indexed_sids_slice());
        }
        if self.indexed_epoch == Some(sid_epoch) {
            self.reindex_session_sids(id, sid_epoch, now);
        } else {
            self.refresh_sid_index_at(sid_epoch, now);
        }
        Ok((id, evicted))
    }

    /// Rebuild the `rotating_sid` lookup index when crossing a 60s `sid_epoch` boundary.
    pub fn refresh_sid_index(&mut self, sid_epoch: u64, _secs_into_epoch: u64) {
        self.refresh_sid_index_at(sid_epoch, Instant::now());
    }

    /// Deterministic timestamp variant of [`Self::refresh_sid_index`].
    ///
    /// Zero per-session heap allocations (`DOS-02`): reuses the existing `sid_index` backing
    /// allocation, writes fixed stack arrays in-place, and uses cached `next_sid_key`.
    pub fn refresh_sid_index_at(&mut self, sid_epoch: u64, now: Instant) {
        if self.indexed_epoch == Some(sid_epoch) {
            return;
        }
        let (epochs, epoch_len) = sid_epoch_window(sid_epoch);
        self.sid_index.clear();
        let target_cap = self.sessions.len().saturating_mul(epoch_len * 2);
        if self.sid_index.capacity() < target_cap {
            self.sid_index.reserve(target_cap);
        }
        for (&id, entry) in &mut self.sessions {
            entry.scrub_expired_prev(now);
            let (pairs, count) =
                Self::collect_session_sids_with_window(entry, &epochs, epoch_len, now);
            for (idx, &(sid, slot)) in pairs[..count].iter().enumerate() {
                entry.indexed_sids[idx] = sid;
                self.sid_index.insert(sid, (id, slot));
            }
            entry.indexed_sids_len = count as u8;
        }
        self.indexed_epoch = Some(sid_epoch);
    }

    /// Open a client-to-server transport packet looked up in O(1) by `rotating_sid`.
    /// Updates `peer_addr` atomically ONLY after AEAD authentication and 2048-bit replay check pass.
    /// Supports in-band symmetric PFS ratchet sync (`E`, `E+1` post-AEAD+replay, `E-1` 10s grace)
    /// across `[-1, 0, +1]` SID clock-skew epochs with strictly 1 AEAD attempt per packet.
    pub fn process_client_packet(
        &mut self,
        src_addr: SocketAddr,
        raw_packet: &[u8],
        sid_epoch: u64,
        secs_into_epoch: u64,
    ) -> Result<DecryptedClientPacket, MorphError> {
        self.process_client_packet_at(
            src_addr,
            raw_packet,
            sid_epoch,
            secs_into_epoch,
            Instant::now(),
        )
    }

    /// Shell-pinned variant of [`Self::process_client_packet`]: rejects post-handshake UDP packets
    /// arriving on a wire shell (`Shell 0` vs `Shell 1`) that differs from the session's
    /// transcript-negotiated `active_shell` (`ESIK-04`).
    pub fn process_client_packet_for_shell(
        &mut self,
        src_addr: SocketAddr,
        incoming_shell: u8,
        raw_packet: &[u8],
        sid_epoch: u64,
        secs_into_epoch: u64,
    ) -> Result<DecryptedClientPacket, MorphError> {
        self.process_client_packet_inner_at(
            src_addr,
            Some(incoming_shell),
            raw_packet,
            sid_epoch,
            secs_into_epoch,
            Instant::now(),
        )
    }

    /// Deterministic timestamp variant of [`Self::process_client_packet`] for unit tests.
    pub fn process_client_packet_at(
        &mut self,
        src_addr: SocketAddr,
        raw_packet: &[u8],
        sid_epoch: u64,
        secs_into_epoch: u64,
        now: Instant,
    ) -> Result<DecryptedClientPacket, MorphError> {
        self.process_client_packet_inner_at(
            src_addr,
            None,
            raw_packet,
            sid_epoch,
            secs_into_epoch,
            now,
        )
    }

    fn process_client_packet_inner_at(
        &mut self,
        src_addr: SocketAddr,
        expected_shell: Option<u8>,
        raw_packet: &[u8],
        sid_epoch: u64,
        _secs_into_epoch: u64,
        now: Instant,
    ) -> Result<DecryptedClientPacket, MorphError> {
        if raw_packet.len() < 8 {
            return Err(MorphError::SilentDrop);
        }
        if !is_valid_outer_peer_addr(
            src_addr,
            self.pool_v4_net,
            self.pool_v6_net,
            &self.blocked_listen_addrs,
            &self.blocked_host_ips,
        ) {
            return Err(MorphError::SilentDrop);
        }
        self.refresh_sid_index_at(sid_epoch, now);

        let mut incoming_sid = [0u8; 8];
        incoming_sid.copy_from_slice(&raw_packet[..8]);

        let (session_id, slot) = self.by_sid(&incoming_sid).ok_or(MorphError::SilentDrop)?;

        let (scrubbed, open_res) = {
            let entry = self
                .sessions
                .get_mut(&session_id)
                .ok_or(MorphError::SilentDrop)?;
            if let Some(sh) = expected_shell {
                if entry.active_shell != sh {
                    return Err(MorphError::SilentDrop);
                }
            }
            let scrubbed = entry.scrub_expired_prev(now);
            let res = open_packet_for_slot(
                &mut entry.keys,
                &mut entry.prev_ratchet,
                &mut entry.last_ratchet,
                &mut entry.bytes_since_ratchet,
                &mut entry.ratchet_sync_pending,
                &mut entry.rx_replay,
                true,
                slot,
                &incoming_sid,
                raw_packet,
                now,
            );
            (scrubbed, res)
        };

        let (counter, frame_flags, payload, ratcheted) = match open_res {
            Ok(ok) => ok,
            Err(e) => {
                if scrubbed {
                    self.reindex_session_sids(session_id, sid_epoch, now);
                }
                return Err(e);
            }
        };

        if ratcheted {
            if let Some(entry) = self.sessions.get_mut(&session_id) {
                entry.refresh_next_sid_key();
            }
        }
        if ratcheted || scrubbed {
            self.reindex_session_sids(session_id, sid_epoch, now);
        }

        let entry = self
            .sessions
            .get_mut(&session_id)
            .ok_or(MorphError::SilentDrop)?;

        // Authenticated + non-replayed + validated outer peer addr:
        // Enforce DOS-05 roaming hardening:
        // 1. Returning to the already-validated endpoint restores full downlink immediately.
        // 2. Empty keepalive frames NEVER trigger a peer_addr roam (blocks single-keepalive redirection).
        // 3. New endpoints are gated by a per-session token bucket (max 1 roam / 2s, burst 3) and
        //    placed under a strict 3x RFC 9000 anti-amplification downlink byte budget.
        let is_pq_rekey = (frame_flags & FRAME_FLAG_PQ_REKEY) != 0;
        if is_pq_rekey
            && (payload.len() != PQ_REKEY_FRAME_LEN
                || (frame_flags
                    & (FRAME_FLAG_CHAFF
                        | FRAME_FLAG_KEEPALIVE
                        | FRAME_FLAG_PATH_CHALLENGE
                        | FRAME_FLAG_PATH_RESPONSE))
                    != 0)
        {
            return Err(MorphError::SilentDrop);
        }
        let is_chaff = (frame_flags & FRAME_FLAG_CHAFF) != 0;
        if is_chaff
            && (frame_flags
                & (FRAME_FLAG_KEEPALIVE | FRAME_FLAG_PATH_CHALLENGE | FRAME_FLAG_PATH_RESPONSE))
                != 0
        {
            return Err(MorphError::SilentDrop);
        }
        let is_empty_keepalive = (frame_flags & FRAME_FLAG_KEEPALIVE) != 0 && payload.is_empty();
        let is_ticket_request =
            (frame_flags & FRAME_FLAG_KEEPALIVE) != 0 && payload.as_slice() == PQ_TICKET_REQUEST_MAGIC;
        let is_cover_only = is_empty_keepalive || is_ticket_request || is_chaff || is_pq_rekey;
        let is_path_response =
            (frame_flags & FRAME_FLAG_PATH_RESPONSE) != 0 && payload.len() == PATH_TOKEN_LEN;
        let is_path_challenge =
            (frame_flags & FRAME_FLAG_PATH_CHALLENGE) != 0 && payload.len() == PATH_TOKEN_LEN;
        let is_path_control = is_path_response || is_path_challenge;
        let mut roamed = false;
        let mut roam_challenge_to_send = None;
        if entry.peer_addr != src_addr {
            if src_addr == entry.validated_peer_addr {
                entry.peer_addr = src_addr;
                OsRng.fill_bytes(&mut entry.quic_s2c_dcid);
                entry.roam_count = entry.roam_count.saturating_add(1);
                entry.roam_unvalidated = false;
                entry.roam_challenge = [0u8; PATH_TOKEN_LEN];
                entry.roam_rx_bytes = 0;
                entry.roam_tx_bytes = 0;
                roamed = true;
            } else if !is_cover_only {
                let refill_secs = ROAM_REFILL_INTERVAL.as_secs().max(1);
                let elapsed_steps = now
                    .saturating_duration_since(entry.last_roam_refill)
                    .as_secs()
                    / refill_secs;
                if elapsed_steps > 0 {
                    let add = u32::try_from(elapsed_steps).unwrap_or(u32::MAX);
                    entry.roam_tokens = entry.roam_tokens.saturating_add(add).min(ROAM_BURST_MAX);
                    entry.last_roam_refill +=
                        Duration::from_secs(elapsed_steps.saturating_mul(refill_secs));
                }
                if entry.roam_tokens > 0 {
                    entry.roam_tokens -= 1;
                    entry.peer_addr = src_addr;
                    OsRng.fill_bytes(&mut entry.quic_s2c_dcid);
                    entry.roam_count = entry.roam_count.saturating_add(1);
                    entry.roam_unvalidated = true;
                    OsRng.fill_bytes(&mut entry.roam_challenge);
                    roam_challenge_to_send = Some(entry.roam_challenge);
                    entry.roam_rx_bytes = raw_packet.len() as u64;
                    entry.roam_tx_bytes = 0;
                    roamed = true;
                } else {
                    entry.roam_rate_limited = entry.roam_rate_limited.saturating_add(1);
                }
            }
        } else if entry.roam_unvalidated {
            if is_path_response
                && entry.roam_challenge != [0u8; PATH_TOKEN_LEN]
                && payload.ct_eq(&entry.roam_challenge).unwrap_u8() == 1
            {
                entry.validated_peer_addr = entry.peer_addr;
                entry.roam_unvalidated = false;
                entry.roam_challenge = [0u8; PATH_TOKEN_LEN];
                entry.roam_rx_bytes = 0;
                entry.roam_tx_bytes = 0;
            } else if !is_cover_only {
                entry.roam_rx_bytes = entry
                    .roam_rx_bytes
                    .saturating_add(raw_packet.len() as u64);
            }
        }
        let path_response_to_send = if is_path_challenge && entry.peer_addr == src_addr {
            let mut tok = [0u8; PATH_TOKEN_LEN];
            tok.copy_from_slice(&payload[..PATH_TOKEN_LEN]);
            Some(tok)
        } else {
            None
        };
        entry.last_activity = now;
        if !is_cover_only && !is_path_control {
            entry.rx_packets = entry.rx_packets.saturating_add(1);
            let now_us = now.saturating_duration_since(entry.created_at).as_micros() as u64;
            entry.shaper.on_real_rx(payload.len(), now_us);
        }
        entry.bytes_since_ratchet = entry
            .bytes_since_ratchet
            .saturating_add(raw_packet.len() as u64);

        Ok(DecryptedClientPacket {
            session_id,
            counter,
            frame_flags,
            payload,
            roamed,
            roam_challenge_to_send,
            path_response_to_send,
            is_path_control,
            is_chaff,
            is_pq_rekey,
            is_ticket_request,
            pq_rekey_replies: Vec::new(),
            peer_addr: entry.peer_addr,
            padding_profile: entry.padding_profile,
            active_shell: entry.active_shell,
            assigned_v4: entry.assigned_v4,
            assigned_v6: entry.assigned_v6,
        })
    }

    /// Zero-allocation in-place inbound transport authenticator & decryptor (`Faz P` `C53-03`).
    fn process_client_packet_in_place_at(
        &mut self,
        src_addr: SocketAddr,
        expected_shell: Option<u8>,
        packet_buf: &mut [u8],
        sid_epoch: u64,
        _secs_into_epoch: u64,
        now: Instant,
    ) -> Result<DecryptedClientPacketMeta, MorphError> {
        let raw_len = packet_buf.len();
        if raw_len < 8 {
            return Err(MorphError::SilentDrop);
        }
        if !is_valid_outer_peer_addr(
            src_addr,
            self.pool_v4_net,
            self.pool_v6_net,
            &self.blocked_listen_addrs,
            &self.blocked_host_ips,
        ) {
            return Err(MorphError::SilentDrop);
        }
        self.refresh_sid_index_at(sid_epoch, now);

        let mut incoming_sid = [0u8; 8];
        incoming_sid.copy_from_slice(&packet_buf[..8]);

        let (session_id, slot) = self.by_sid(&incoming_sid).ok_or(MorphError::SilentDrop)?;

        let (scrubbed, open_res) = {
            let entry = self
                .sessions
                .get_mut(&session_id)
                .ok_or(MorphError::SilentDrop)?;
            if let Some(sh) = expected_shell {
                if entry.active_shell != sh {
                    return Err(MorphError::SilentDrop);
                }
            }
            let scrubbed = entry.scrub_expired_prev(now);
            let res = open_packet_for_slot_in_place(
                &mut entry.keys,
                &mut entry.prev_ratchet,
                &mut entry.last_ratchet,
                &mut entry.bytes_since_ratchet,
                &mut entry.ratchet_sync_pending,
                &mut entry.rx_replay,
                true,
                slot,
                &incoming_sid,
                packet_buf,
                now,
            );
            (scrubbed, res)
        };

        let (counter, frame_flags, payload_offset, payload_len, ratcheted) = match open_res {
            Ok(ok) => ok,
            Err(e) => {
                if scrubbed {
                    self.reindex_session_sids(session_id, sid_epoch, now);
                }
                return Err(e);
            }
        };

        if ratcheted {
            if let Some(entry) = self.sessions.get_mut(&session_id) {
                entry.refresh_next_sid_key();
            }
        }
        if ratcheted || scrubbed {
            self.reindex_session_sids(session_id, sid_epoch, now);
        }

        let entry = self
            .sessions
            .get_mut(&session_id)
            .ok_or(MorphError::SilentDrop)?;

        let payload = &packet_buf[payload_offset..payload_offset + payload_len];
        let is_pq_rekey = (frame_flags & FRAME_FLAG_PQ_REKEY) != 0;
        if is_pq_rekey
            && (payload_len != PQ_REKEY_FRAME_LEN
                || (frame_flags
                    & (FRAME_FLAG_CHAFF
                        | FRAME_FLAG_KEEPALIVE
                        | FRAME_FLAG_PATH_CHALLENGE
                        | FRAME_FLAG_PATH_RESPONSE))
                    != 0)
        {
            return Err(MorphError::SilentDrop);
        }
        let is_chaff = (frame_flags & FRAME_FLAG_CHAFF) != 0;
        if is_chaff
            && (frame_flags
                & (FRAME_FLAG_KEEPALIVE | FRAME_FLAG_PATH_CHALLENGE | FRAME_FLAG_PATH_RESPONSE))
                != 0
        {
            return Err(MorphError::SilentDrop);
        }
        let is_empty_keepalive = (frame_flags & FRAME_FLAG_KEEPALIVE) != 0 && payload_len == 0;
        let is_ticket_request =
            (frame_flags & FRAME_FLAG_KEEPALIVE) != 0 && payload == PQ_TICKET_REQUEST_MAGIC;
        let is_cover_only = is_empty_keepalive || is_ticket_request || is_chaff || is_pq_rekey;
        let is_path_response =
            (frame_flags & FRAME_FLAG_PATH_RESPONSE) != 0 && payload_len == PATH_TOKEN_LEN;
        let is_path_challenge =
            (frame_flags & FRAME_FLAG_PATH_CHALLENGE) != 0 && payload_len == PATH_TOKEN_LEN;
        let is_path_control = is_path_response || is_path_challenge;
        let mut roamed = false;
        let mut roam_challenge_to_send = None;
        if entry.peer_addr != src_addr {
            if src_addr == entry.validated_peer_addr {
                entry.peer_addr = src_addr;
                OsRng.fill_bytes(&mut entry.quic_s2c_dcid);
                entry.roam_count = entry.roam_count.saturating_add(1);
                entry.roam_unvalidated = false;
                entry.roam_challenge = [0u8; PATH_TOKEN_LEN];
                entry.roam_rx_bytes = 0;
                entry.roam_tx_bytes = 0;
                roamed = true;
            } else if !is_cover_only {
                let refill_secs = ROAM_REFILL_INTERVAL.as_secs().max(1);
                let elapsed_steps = now
                    .saturating_duration_since(entry.last_roam_refill)
                    .as_secs()
                    / refill_secs;
                if elapsed_steps > 0 {
                    let add = u32::try_from(elapsed_steps).unwrap_or(u32::MAX);
                    entry.roam_tokens = entry.roam_tokens.saturating_add(add).min(ROAM_BURST_MAX);
                    entry.last_roam_refill +=
                        Duration::from_secs(elapsed_steps.saturating_mul(refill_secs));
                }
                if entry.roam_tokens > 0 {
                    entry.roam_tokens -= 1;
                    entry.peer_addr = src_addr;
                    OsRng.fill_bytes(&mut entry.quic_s2c_dcid);
                    entry.roam_count = entry.roam_count.saturating_add(1);
                    entry.roam_unvalidated = true;
                    OsRng.fill_bytes(&mut entry.roam_challenge);
                    roam_challenge_to_send = Some(entry.roam_challenge);
                    entry.roam_rx_bytes = raw_len as u64;
                    entry.roam_tx_bytes = 0;
                    roamed = true;
                } else {
                    entry.roam_rate_limited = entry.roam_rate_limited.saturating_add(1);
                }
            }
        } else if entry.roam_unvalidated {
            if is_path_response
                && entry.roam_challenge != [0u8; PATH_TOKEN_LEN]
                && payload.ct_eq(&entry.roam_challenge).unwrap_u8() == 1
            {
                entry.validated_peer_addr = entry.peer_addr;
                entry.roam_unvalidated = false;
                entry.roam_challenge = [0u8; PATH_TOKEN_LEN];
                entry.roam_rx_bytes = 0;
                entry.roam_tx_bytes = 0;
            } else if !is_cover_only {
                entry.roam_rx_bytes = entry.roam_rx_bytes.saturating_add(raw_len as u64);
            }
        }
        let path_response_to_send = if is_path_challenge && entry.peer_addr == src_addr {
            let mut tok = [0u8; PATH_TOKEN_LEN];
            tok.copy_from_slice(&payload[..PATH_TOKEN_LEN]);
            Some(tok)
        } else {
            None
        };
        entry.last_activity = now;
        if !is_cover_only && !is_path_control {
            entry.rx_packets = entry.rx_packets.saturating_add(1);
            let now_us = now.saturating_duration_since(entry.created_at).as_micros() as u64;
            entry.shaper.on_real_rx(payload_len, now_us);
        }
        entry.bytes_since_ratchet = entry.bytes_since_ratchet.saturating_add(raw_len as u64);

        Ok(DecryptedClientPacketMeta {
            session_id,
            counter,
            frame_flags,
            payload_offset,
            payload_len,
            roamed,
            roam_challenge_to_send,
            path_response_to_send,
            is_path_control,
            is_chaff,
            is_pq_rekey,
            is_ticket_request,
            pq_rekey_replies: Vec::new(),
            peer_addr: entry.peer_addr,
            padding_profile: entry.padding_profile,
            active_shell: entry.active_shell,
            assigned_v4: entry.assigned_v4,
            assigned_v6: entry.assigned_v6,
        })
    }

    /// Seal a server-to-client reply packet using the session's `tx_s2c` + `hp_key` and current `rotating_sid`.
    pub fn seal_server_reply<R: RngCore + CryptoRng>(
        &mut self,
        rng: &mut R,
        session_id: u64,
        frame_flags: u8,
        payload: &[u8],
        sid_epoch: u64,
    ) -> Result<(SocketAddr, Vec<u8>), MorphError> {
        let (addr, _shell, _dcid, pkt) = self.seal_server_reply_with_shell_and_dcid_at(
            rng,
            session_id,
            frame_flags,
            payload,
            sid_epoch,
            Instant::now(),
        )?;
        Ok((addr, pkt))
    }

    /// Seal a server-to-client packet and return `(peer_addr, active_shell, raw_pkt)`.
    pub fn seal_server_reply_with_shell<R: RngCore + CryptoRng>(
        &mut self,
        rng: &mut R,
        session_id: u64,
        frame_flags: u8,
        payload: &[u8],
        sid_epoch: u64,
    ) -> Result<(SocketAddr, u8, Vec<u8>), MorphError> {
        let (addr, shell, _dcid, pkt) = self.seal_server_reply_with_shell_and_dcid_at(
            rng,
            session_id,
            frame_flags,
            payload,
            sid_epoch,
            Instant::now(),
        )?;
        Ok((addr, shell, pkt))
    }

    /// Seal a server-to-client packet and also return the session's stable Shell 1 `quic_s2c_dcid`
    /// (`AUDIT-FIX-5`: eliminates bidirectional DCID equality & `UTC % 60 == 0` outer tick).
    pub fn seal_server_reply_with_shell_and_dcid<R: RngCore + CryptoRng>(
        &mut self,
        rng: &mut R,
        session_id: u64,
        frame_flags: u8,
        payload: &[u8],
        sid_epoch: u64,
    ) -> Result<(SocketAddr, u8, [u8; 8], Vec<u8>), MorphError> {
        self.seal_server_reply_with_shell_and_dcid_at(
            rng,
            session_id,
            frame_flags,
            payload,
            sid_epoch,
            Instant::now(),
        )
    }

    /// Deterministic timestamp variant of [`Self::seal_server_reply_with_shell`].
    pub fn seal_server_reply_with_shell_at<R: RngCore + CryptoRng>(
        &mut self,
        rng: &mut R,
        session_id: u64,
        frame_flags: u8,
        payload: &[u8],
        sid_epoch: u64,
        now: Instant,
    ) -> Result<(SocketAddr, u8, Vec<u8>), MorphError> {
        let (addr, shell, _dcid, pkt) = self.seal_server_reply_with_shell_and_dcid_at(
            rng,
            session_id,
            frame_flags,
            payload,
            sid_epoch,
            now,
        )?;
        Ok((addr, shell, pkt))
    }

    /// Deterministic timestamp variant returning `(peer_addr, active_shell, quic_s2c_dcid, raw_pkt)`.
    ///
    /// Does NOT refresh `entry.last_activity` on downlink-only TX (`AUDIT-FIX-5`) so unsolicited
    /// TUN downlink floods or routing loops can never prevent idle session eviction.
    /// Enforces the `3x` RFC 9000 anti-amplification byte budget on unvalidated roamed paths (`DOS-05`).
    pub fn seal_server_reply_with_shell_and_dcid_at<R: RngCore + CryptoRng>(
        &mut self,
        rng: &mut R,
        session_id: u64,
        frame_flags: u8,
        payload: &[u8],
        sid_epoch: u64,
        now: Instant,
    ) -> Result<(SocketAddr, u8, [u8; 8], Vec<u8>), MorphError> {
        let (out_opt, scrubbed, ratcheted) = {
            let entry = self
                .sessions
                .get_mut(&session_id)
                .ok_or(MorphError::SilentDrop)?;

            if entry.roam_unvalidated {
                let budget = entry
                    .roam_rx_bytes
                    .saturating_mul(ROAM_AMPLIFICATION_FACTOR);
                let min_wire_len = (payload.len() as u64).saturating_add(35);
                if entry.roam_tx_bytes.saturating_add(min_wire_len) > budget {
                    return Err(MorphError::SilentDrop);
                }
            }

            let scrubbed = entry.scrub_expired_prev(now);
            let ratcheted = entry.ratchet_if_due(now);
            let out_flags = if entry.ratchet_sync_pending {
                frame_flags | FRAME_FLAG_RATCHET_SYNC
            } else {
                frame_flags
            };

            let sid = entry.keys.rotating_sid(sid_epoch);
            let counter = entry.tx_counter;
            let next_counter = counter.checked_add(1).ok_or(MorphError::CryptoFailure)?;

            let is_path_ctrl_tx =
                (frame_flags & (FRAME_FLAG_PATH_CHALLENGE | FRAME_FLAG_PATH_RESPONSE)) != 0;
            let initial_profile = if entry.roam_unvalidated && is_path_ctrl_tx {
                PaddingProfile::Gaming
            } else {
                entry.padding_profile
            };
            let mut pkt = seal_transport_packet(
                rng,
                &entry.keys.tx_s2c,
                &entry.keys.hp_key,
                &sid,
                counter,
                out_flags,
                payload,
                initial_profile,
            )?;

            if entry.roam_unvalidated {
                let budget = entry
                    .roam_rx_bytes
                    .saturating_mul(ROAM_AMPLIFICATION_FACTOR);
                if entry.roam_tx_bytes.saturating_add(pkt.len() as u64) > budget
                    && initial_profile != PaddingProfile::Gaming
                {
                    // Live client mode switch (e.g. MaxPrivacy -> Gaming) can yield a compact
                    // roam packet whose 3x budget fits the payload unpadded but not MaxPrivacy
                    // padding; clamp padding rather than starving path validation or replies.
                    pkt = seal_transport_packet(
                        rng,
                        &entry.keys.tx_s2c,
                        &entry.keys.hp_key,
                        &sid,
                        counter,
                        out_flags,
                        payload,
                        PaddingProfile::Gaming,
                    )?;
                }
                if entry.roam_tx_bytes.saturating_add(pkt.len() as u64) > budget {
                    (None, scrubbed, ratcheted)
                } else {
                    entry.roam_tx_bytes =
                        entry.roam_tx_bytes.saturating_add(pkt.len() as u64);
                    entry.tx_counter = next_counter;
                    entry.bytes_since_ratchet =
                        entry.bytes_since_ratchet.saturating_add(pkt.len() as u64);
                    (
                        Some((
                            entry.peer_addr,
                            entry.active_shell,
                            entry.quic_s2c_dcid,
                            pkt,
                        )),
                        scrubbed,
                        ratcheted,
                    )
                }
            } else {
                entry.tx_counter = next_counter;
                entry.bytes_since_ratchet =
                    entry.bytes_since_ratchet.saturating_add(pkt.len() as u64);
                (
                    Some((
                        entry.peer_addr,
                        entry.active_shell,
                        entry.quic_s2c_dcid,
                        pkt,
                    )),
                    scrubbed,
                    ratcheted,
                )
            }
        };

        if ratcheted || scrubbed {
            let idx_epoch = self.indexed_epoch.unwrap_or(sid_epoch);
            self.reindex_session_sids(session_id, idx_epoch, now);
        }

        out_opt.ok_or(MorphError::SilentDrop)
    }

    /// Zero-allocation in-place downlink sealer writing `[rotating_sid(8), masked_counter(8), ct, tag(16)]`
    /// straight into `out_buf` (`Faz P` `C53-03`: `0` heap allocations, `0` `OsRng` syscalls).
    pub fn seal_server_reply_into_at(
        &mut self,
        session_id: u64,
        frame_flags: u8,
        payload: &[u8],
        sid_epoch: u64,
        now: Instant,
        out_buf: &mut [u8],
    ) -> Result<(SocketAddr, u8, [u8; 8], usize), MorphError> {
        let (out_opt, scrubbed, ratcheted) = {
            let entry = self
                .sessions
                .get_mut(&session_id)
                .ok_or(MorphError::SilentDrop)?;

            if entry.roam_unvalidated {
                let budget = entry
                    .roam_rx_bytes
                    .saturating_mul(ROAM_AMPLIFICATION_FACTOR);
                let min_wire_len = (payload.len() as u64).saturating_add(35);
                if entry.roam_tx_bytes.saturating_add(min_wire_len) > budget {
                    return Err(MorphError::SilentDrop);
                }
            }

            let scrubbed = entry.scrub_expired_prev(now);
            let ratcheted = entry.ratchet_if_due(now);
            let out_flags = if entry.ratchet_sync_pending {
                frame_flags | FRAME_FLAG_RATCHET_SYNC
            } else {
                frame_flags
            };

            let sid = entry.keys.rotating_sid(sid_epoch);
            let counter = entry.tx_counter;
            let next_counter = counter.checked_add(1).ok_or(MorphError::CryptoFailure)?;

            let is_path_ctrl_tx =
                (frame_flags & (FRAME_FLAG_PATH_CHALLENGE | FRAME_FLAG_PATH_RESPONSE)) != 0;
            let initial_profile = if entry.roam_unvalidated && is_path_ctrl_tx {
                PaddingProfile::Gaming
            } else {
                entry.padding_profile
            };
            let mut pkt_len = seal_transport_packet_into(
                &entry.keys.tx_s2c,
                &entry.keys.hp_key,
                &sid,
                counter,
                out_flags,
                payload,
                initial_profile,
                out_buf,
            )?;

            if entry.roam_unvalidated {
                let budget = entry
                    .roam_rx_bytes
                    .saturating_mul(ROAM_AMPLIFICATION_FACTOR);
                if entry.roam_tx_bytes.saturating_add(pkt_len as u64) > budget
                    && initial_profile != PaddingProfile::Gaming
                {
                    pkt_len = seal_transport_packet_into(
                        &entry.keys.tx_s2c,
                        &entry.keys.hp_key,
                        &sid,
                        counter,
                        out_flags,
                        payload,
                        PaddingProfile::Gaming,
                        out_buf,
                    )?;
                }
                if entry.roam_tx_bytes.saturating_add(pkt_len as u64) > budget {
                    (None, scrubbed, ratcheted)
                } else {
                    entry.roam_tx_bytes = entry.roam_tx_bytes.saturating_add(pkt_len as u64);
                    entry.tx_counter = next_counter;
                    entry.bytes_since_ratchet =
                        entry.bytes_since_ratchet.saturating_add(pkt_len as u64);
                    (
                        Some((
                            entry.peer_addr,
                            entry.active_shell,
                            entry.quic_s2c_dcid,
                            pkt_len,
                        )),
                        scrubbed,
                        ratcheted,
                    )
                }
            } else {
                entry.tx_counter = next_counter;
                entry.bytes_since_ratchet =
                    entry.bytes_since_ratchet.saturating_add(pkt_len as u64);
                (
                    Some((
                        entry.peer_addr,
                        entry.active_shell,
                        entry.quic_s2c_dcid,
                        pkt_len,
                    )),
                    scrubbed,
                    ratcheted,
                )
            }
        };

        if ratcheted || scrubbed {
            let idx_epoch = self.indexed_epoch.unwrap_or(sid_epoch);
            self.reindex_session_sids(session_id, idx_epoch, now);
        }

        out_opt.ok_or(MorphError::SilentDrop)
    }

    /// Seal `0..=2` immediate + any due burst-tail DAITA `FRAME_FLAG_CHAFF` cover packets (`Faz B`).
    /// Automatically suppressed while `roam_unvalidated == true` (`[DISC-09]`).
    pub fn seal_server_downlink_chaff_burst_at(
        &mut self,
        session_id: u64,
        real_payload_len: usize,
        sid_epoch: u64,
        now: Instant,
    ) -> Vec<(SocketAddr, u8, [u8; 8], Vec<u8>)> {
        let mut out = Vec::new();
        let Some(entry) = self.sessions.get_mut(&session_id) else {
            return out;
        };
        if entry.shaper.mode() == ShaperMode::Off {
            return out;
        }
        let now_us = now.saturating_duration_since(entry.created_at).as_micros() as u64;
        let imm = entry
            .shaper
            .on_real_tx(real_payload_len, now_us, entry.roam_unvalidated);
        let mut target_lens = [0u16; 3];
        let mut count = 0usize;
        for &tlen in imm
            .target_inner_lens
            .iter()
            .take(usize::from(imm.count).min(2))
        {
            target_lens[count] = tlen;
            count += 1;
        }
        if let Some(due_len) = entry.shaper.poll_due(now_us, entry.roam_unvalidated) {
            target_lens[count] = due_len;
            count += 1;
        }
        if count == 0 || entry.roam_unvalidated {
            return out;
        }
        let sid = entry.keys.rotating_sid(sid_epoch);
        for &tlen in &target_lens[..count] {
            let Some(next_counter) = entry.tx_counter.checked_add(1) else {
                break;
            };
            let extra = if entry.ratchet_sync_pending {
                FRAME_FLAG_RATCHET_SYNC
            } else {
                0
            };
            if let Ok(pkt) = seal_chaff_packet(
                &entry.keys.tx_s2c,
                &entry.keys.hp_key,
                &sid,
                entry.tx_counter,
                extra,
                usize::from(tlen),
            ) {
                entry.tx_counter = next_counter;
                entry.bytes_since_ratchet =
                    entry.bytes_since_ratchet.saturating_add(pkt.len() as u64);
                out.push((
                    entry.peer_addr,
                    entry.active_shell,
                    entry.quic_s2c_dcid,
                    pkt,
                ));
            }
        }
        out
    }

    /// Feed an authenticated `FRAME_FLAG_PQ_REKEY` `Init` micro-fragment (`808 B`); once both
    /// fragments arrive, seal `[resp_0, resp_1]` under current epoch `E` FIRST and immediately
    /// transition the session to post-quantum healed epoch `E+1` (`[DISC-18]`).
    pub fn handle_server_pq_rekey_frag_at<R: RngCore + CryptoRng>(
        &mut self,
        rng: &mut R,
        session_id: u64,
        frag_payload: &[u8],
        sid_epoch: u64,
        now: Instant,
    ) -> Vec<(SocketAddr, u8, [u8; 8], Vec<u8>)> {
        let outcome = {
            let Some(entry) = self.sessions.get_mut(&session_id) else {
                return Vec::new();
            };
            if entry.roam_unvalidated {
                return Vec::new();
            }
            match entry.pq_rekey.ingest_init_frag(rng, frag_payload) {
                Ok(Some(v)) => v,
                _ => return Vec::new(),
            }
        };
        let (rekey_id, resp_frags, ss_hybrid, bind) = outcome;
        let mut replies = Vec::with_capacity(2);
        for rf in &resp_frags {
            if let Ok(pkt) = self.seal_server_reply_with_shell_and_dcid_at(
                rng,
                session_id,
                FRAME_FLAG_PQ_REKEY,
                rf,
                sid_epoch,
                now,
            ) {
                replies.push(pkt);
            }
        }
        if replies.len() == 2 {
            if let Some(entry) = self.sessions.get_mut(&session_id) {
                entry.apply_pq_rekey(rekey_id, &ss_hybrid, &bind, now);
            }
            let idx_epoch = self.indexed_epoch.unwrap_or(sid_epoch);
            self.reindex_session_sids(session_id, idx_epoch, now);
        }
        replies
    }

    /// Evict idle sessions to keep RAM usage strictly bounded and return `(session_id, confirmed_rx)`
    /// pairs so callers quarantine ONLY leases that forwarded real L3 traffic to TUN (`DOS-07`).
    pub fn evict_idle_with_confirmed(&mut self, now: Instant) -> Vec<(u64, u64)> {
        let timeout = self.idle_timeout;
        let evicted: Vec<(u64, u64)> = self
            .sessions
            .iter()
            .filter_map(|(&id, entry)| {
                if now.saturating_duration_since(entry.last_activity) >= timeout {
                    Some((id, entry.confirmed_rx))
                } else {
                    None
                }
            })
            .collect();
        for &(id, _) in &evicted {
            if let Some(removed) = self.sessions.remove(&id) {
                self.remove_session_sids_from_index(id, removed.indexed_sids_slice());
            }
        }
        evicted
    }

    /// Evict idle sessions to keep RAM usage strictly bounded and return their IDs.
    pub fn evict_idle_ids(&mut self, now: Instant) -> Vec<u64> {
        self.evict_idle_with_confirmed(now)
            .into_iter()
            .map(|(id, _)| id)
            .collect()
    }

    /// Evict idle sessions to keep RAM usage strictly bounded.
    pub fn evict_idle(&mut self, now: Instant) -> usize {
        self.evict_idle_ids(now).len()
    }
}

/// Number of independent session and `rotating_sid` shards (`Faz A` multi-core data plane).
pub const SESSION_SHARD_COUNT: usize = 64;
const UNINDEXED_EPOCH_SENTINEL: u64 = u64::MAX;

#[derive(Default, Clone)]
struct OuterPeerPolicy {
    pool_v4_net: Option<Ipv4Cidr>,
    pool_v6_net: Option<Ipv6Cidr>,
    blocked_listen_addrs: Vec<SocketAddr>,
    blocked_host_ips: Vec<IpAddr>,
}

/// Multi-core 64-way sharded RAM session table (`Faz A`, zero `unsafe`):
/// - Partitioned across `64` independent `Mutex<SessionTable>` session shards (`session_id & 63`)
///   and `64` read-mostly `RwLock<HashMap<[u8; 8], u64>>` `rotating_sid` lookup buckets (`sid[0] & 63`).
/// - Eliminates global `Mutex<SessionTable>` lock contention across parallel UDP/TUN worker cores.
/// - Rejects forged outer peer addresses and unknown `rotating_sid` prefixes under shared `.read()`
///   locks without touching any session `Mutex`.
pub struct ShardedSessionTable {
    max_sessions: usize,
    total_sessions: AtomicUsize,
    indexed_epoch: AtomicU64,
    epoch_refresh_lock: Mutex<()>,
    peer_policy: RwLock<OuterPeerPolicy>,
    session_shards: Vec<Mutex<SessionTable>>,
    sid_shards: Vec<RwLock<HashMap<[u8; 8], u64>>>,
}

/// Canonical-order multi-shard inspection guard keeping `.sessions.lock().unwrap()` tests working.
pub struct ShardedSessionLockGuard<'a> {
    total_len: usize,
    guards: Vec<MutexGuard<'a, SessionTable>>,
}

impl ShardedSessionLockGuard<'_> {
    pub fn len(&self) -> usize {
        self.total_len
    }

    pub fn is_empty(&self) -> bool {
        self.total_len == 0
    }

    pub fn get(&self, session_id: u64) -> Option<&SessionEntry> {
        let idx = (session_id as usize) & (SESSION_SHARD_COUNT - 1);
        self.guards.get(idx)?.get(session_id)
    }
}

impl ShardedSessionTable {
    pub fn new(max_sessions: usize, idle_timeout: Duration) -> Self {
        let cap = max_sessions.max(1);
        let mut session_shards = Vec::with_capacity(SESSION_SHARD_COUNT);
        let mut sid_shards = Vec::with_capacity(SESSION_SHARD_COUNT);
        for _ in 0..SESSION_SHARD_COUNT {
            session_shards.push(Mutex::new(
                SessionTable::new(cap).with_idle_timeout(idle_timeout),
            ));
            sid_shards.push(RwLock::new(HashMap::new()));
        }
        Self {
            max_sessions: cap,
            total_sessions: AtomicUsize::new(0),
            indexed_epoch: AtomicU64::new(UNINDEXED_EPOCH_SENTINEL),
            epoch_refresh_lock: Mutex::new(()),
            peer_policy: RwLock::new(OuterPeerPolicy::default()),
            session_shards,
            sid_shards,
        }
    }

    #[inline]
    const fn session_shard_idx(session_id: u64) -> usize {
        (session_id as usize) & (SESSION_SHARD_COUNT - 1)
    }

    #[inline]
    const fn sid_shard_idx(sid: &[u8; 8]) -> usize {
        (sid[0] as usize) & (SESSION_SHARD_COUNT - 1)
    }

    pub fn set_outer_peer_policy(
        &self,
        pool_v4_net: Option<Ipv4Cidr>,
        pool_v6_net: Option<Ipv6Cidr>,
        blocked_listen_addrs: Vec<SocketAddr>,
        blocked_host_ips: Vec<IpAddr>,
    ) {
        if let Ok(mut pol) = self.peer_policy.write() {
            *pol = OuterPeerPolicy {
                pool_v4_net,
                pool_v6_net,
                blocked_listen_addrs: blocked_listen_addrs.clone(),
                blocked_host_ips: blocked_host_ips.clone(),
            };
        }
        for shard in &self.session_shards {
            if let Ok(mut g) = shard.lock() {
                g.set_outer_peer_policy(
                    pool_v4_net,
                    pool_v6_net,
                    blocked_listen_addrs.clone(),
                    blocked_host_ips.clone(),
                );
            }
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.total_sessions.load(Ordering::Acquire)
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn lock(&self) -> Result<ShardedSessionLockGuard<'_>, &'static str> {
        let mut guards = Vec::with_capacity(SESSION_SHARD_COUNT);
        let mut total_len = 0usize;
        for shard in &self.session_shards {
            let g = shard.lock().map_err(|_| "session shard poisoned")?;
            total_len = total_len.saturating_add(g.len());
            guards.push(g);
        }
        Ok(ShardedSessionLockGuard { total_len, guards })
    }

    pub fn active_shell_of(&self, session_id: u64) -> Option<u8> {
        let g = self.session_shards[Self::session_shard_idx(session_id)]
            .lock()
            .ok()?;
        g.get(session_id).map(|e| e.active_shell)
    }

    pub fn session_rx_packets(&self, session_id: u64) -> Option<u64> {
        let g = self.session_shards[Self::session_shard_idx(session_id)]
            .lock()
            .ok()?;
        g.session_rx_packets(session_id)
    }

    pub fn record_confirmed_tun_rx(&self, session_id: u64) {
        if let Ok(mut g) = self.session_shards[Self::session_shard_idx(session_id)].lock() {
            g.record_confirmed_tun_rx(session_id);
        }
    }

    fn apply_sid_delta(
        &self,
        session_id: u64,
        old_sids: &[[u8; 8]],
        new_sids: &[[u8; 8]],
    ) {
        for sid in old_sids {
            if !new_sids.contains(sid) {
                if let Ok(mut sg) = self.sid_shards[Self::sid_shard_idx(sid)].write() {
                    if sg.get(sid) == Some(&session_id) {
                        sg.remove(sid);
                    }
                }
            }
        }
        for &sid in new_sids {
            if !old_sids.contains(&sid) {
                if let Ok(mut sg) = self.sid_shards[Self::sid_shard_idx(&sid)].write() {
                    sg.insert(sid, session_id);
                }
            }
        }
    }

    /// Monotonically advance the 64-shard `rotating_sid` index on `60s` epoch boundaries (`[DISC-27]`).
    ///
    /// Because `sid_epoch_window(E)` already indexes `[E - 1, E, E + 1]`, an in-flight worker
    /// waking microseconds after a minute boundary with `sid_epoch == E - 1` MUST NOT roll
    /// `indexed_epoch` backward or trigger unsynchronized per-shard `refresh_sid_index_at`.
    fn ensure_epoch_indexed(&self, sid_epoch: u64, now: Instant) -> u64 {
        let cur = self.indexed_epoch.load(Ordering::Acquire);
        if cur != u64::MAX && sid_epoch <= cur {
            return cur;
        }
        let Ok(_refresh_guard) = self.epoch_refresh_lock.lock() else {
            return sid_epoch;
        };
        let cur = self.indexed_epoch.load(Ordering::Acquire);
        if cur != u64::MAX && sid_epoch <= cur {
            return cur;
        }
        for shard in &self.session_shards {
            let mut deltas = Vec::new();
            if let Ok(mut g) = shard.lock() {
                if g.indexed_epoch != Some(sid_epoch) {
                    let mut before: HashMap<u64, ([[u8; 8]; MAX_SESSION_INDEXED_SIDS], usize)> =
                        HashMap::with_capacity(g.sessions.len());
                    for (&id, entry) in &g.sessions {
                        before.insert(id, (entry.indexed_sids, usize::from(entry.indexed_sids_len)));
                    }
                    g.refresh_sid_index_at(sid_epoch, now);
                    for (&id, entry) in &g.sessions {
                        let (old_arr, old_len) = before
                            .remove(&id)
                            .unwrap_or(([[0u8; 8]; MAX_SESSION_INDEXED_SIDS], 0));
                        deltas.push((
                            id,
                            old_arr,
                            old_len,
                            entry.indexed_sids,
                            usize::from(entry.indexed_sids_len),
                        ));
                    }
                }
            }
            for (id, old_arr, old_len, new_arr, new_len) in deltas {
                self.apply_sid_delta(id, &old_arr[..old_len], &new_arr[..new_len]);
            }
        }
        self.indexed_epoch.store(sid_epoch, Ordering::Release);
        sid_epoch
    }

    pub fn remove_session(&self, session_id: u64) -> bool {
        let mut removed_sids = ([[0u8; 8]; MAX_SESSION_INDEXED_SIDS], 0usize);
        let did_remove = {
            let Ok(mut g) = self.session_shards[Self::session_shard_idx(session_id)].lock() else {
                return false;
            };
            if let Some(entry) = g.get(session_id) {
                removed_sids = (entry.indexed_sids, usize::from(entry.indexed_sids_len));
            }
            g.remove_session(session_id)
        };
        if did_remove {
            self.total_sessions.fetch_sub(1, Ordering::AcqRel);
            self.apply_sid_delta(session_id, &removed_sids.0[..removed_sids.1], &[]);
        }
        did_remove
    }

    /// Atomically remove `session_id` under its single shard lock ONLY if `rx_packets == 0`
    /// (`30s` cross-shell escalation handover, `DOS-03`).
    pub fn remove_unconfirmed_session(&self, session_id: u64) -> bool {
        let mut removed_sids = ([[0u8; 8]; MAX_SESSION_INDEXED_SIDS], 0usize);
        let did_remove = {
            let Ok(mut g) = self.session_shards[Self::session_shard_idx(session_id)].lock() else {
                return false;
            };
            if g.session_rx_packets(session_id) != Some(0) {
                return false;
            }
            if let Some(entry) = g.get(session_id) {
                removed_sids = (entry.indexed_sids, usize::from(entry.indexed_sids_len));
            }
            g.remove_session(session_id)
        };
        if did_remove {
            self.total_sessions.fetch_sub(1, Ordering::AcqRel);
            self.apply_sid_delta(session_id, &removed_sids.0[..removed_sids.1], &[]);
        }
        did_remove
    }

    pub fn evict_idle_with_confirmed(&self, now: Instant) -> Vec<(u64, u64)> {
        let mut all_evicted = Vec::new();
        for shard in &self.session_shards {
            let mut shard_sids = Vec::new();
            let mut shard_evicted = Vec::new();
            if let Ok(mut g) = shard.lock() {
                let timeout = g.idle_timeout;
                for (&id, entry) in &g.sessions {
                    if now.saturating_duration_since(entry.last_activity) >= timeout {
                        shard_sids.push((
                            id,
                            entry.indexed_sids,
                            usize::from(entry.indexed_sids_len),
                        ));
                    }
                }
                shard_evicted = g.evict_idle_with_confirmed(now);
            }
            if !shard_evicted.is_empty() {
                self.total_sessions
                    .fetch_sub(shard_evicted.len(), Ordering::AcqRel);
                for (id, arr, len) in shard_sids {
                    self.apply_sid_delta(id, &arr[..len], &[]);
                }
                all_evicted.extend(shard_evicted);
            }
        }
        all_evicted
    }

    #[allow(clippy::too_many_arguments)]
    pub fn insert_with_id_and_lease_detailed(
        &self,
        id: u64,
        keys: SessionKeys,
        peer_addr: SocketAddr,
        active_shell: u8,
        padding_profile: PaddingProfile,
        lease: IpLease,
        sid_epoch: u64,
        secs_into_epoch: u64,
    ) -> Result<(u64, Vec<(u64, u64)>), MorphError> {
        let now = Instant::now();
        self.ensure_epoch_indexed(sid_epoch, now);

        let try_reserve = || {
            let mut cur = self.total_sessions.load(Ordering::Acquire);
            while cur < self.max_sessions {
                match self.total_sessions.compare_exchange_weak(
                    cur,
                    cur + 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => return true,
                    Err(actual) => cur = actual,
                }
            }
            false
        };
        let mut evicted = Vec::new();
        if !try_reserve() {
            evicted = self.evict_idle_with_confirmed(now);
            if !try_reserve() {
                return Err(MorphError::SilentDrop);
            }
        }

        let shard_idx = Self::session_shard_idx(id);
        let (res, had_prev, old_sids, new_sids) = {
            let Ok(mut g) = self.session_shards[shard_idx].lock() else {
                self.total_sessions.fetch_sub(1, Ordering::AcqRel);
                return Err(MorphError::SilentDrop);
            };
            let prev = g
                .get(id)
                .map(|e| (e.indexed_sids, usize::from(e.indexed_sids_len)));
            let r = g.insert_with_id_and_lease_detailed(
                id,
                keys,
                peer_addr,
                active_shell,
                padding_profile,
                lease,
                sid_epoch,
                secs_into_epoch,
            );
            let next = g
                .get(id)
                .map(|e| (e.indexed_sids, usize::from(e.indexed_sids_len)))
                .unwrap_or(([[0u8; 8]; MAX_SESSION_INDEXED_SIDS], 0));
            (r, prev.is_some(), prev.unwrap_or(([[0u8; 8]; MAX_SESSION_INDEXED_SIDS], 0)), next)
        };

        match res {
            Ok((assigned_id, shard_evicted)) => {
                if had_prev {
                    self.total_sessions.fetch_sub(1, Ordering::AcqRel);
                }
                if !shard_evicted.is_empty() {
                    self.total_sessions
                        .fetch_sub(shard_evicted.len(), Ordering::AcqRel);
                    evicted.extend(shard_evicted);
                }
                self.apply_sid_delta(
                    assigned_id,
                    &old_sids.0[..old_sids.1],
                    &new_sids.0[..new_sids.1],
                );
                Ok((assigned_id, evicted))
            }
            Err(e) => {
                self.total_sessions.fetch_sub(1, Ordering::AcqRel);
                Err(e)
            }
        }
    }

    /// Parallel multi-core inbound packet decrypt + control/echo reply sealer (`Faz A`):
    /// 1. Validates outer peer IP under a shared `.read()` lock (0 session mutex locks).
    /// 2. Resolves `incoming_sid -> session_id` under `1/64`th `sid_shards` `.read()` lock.
    /// 3. Acquires ONLY `1/64`th `session_shards` mutex once to decrypt, update replay/roaming,
    ///    and optionally seal `PATH_CHALLENGE`, `PATH_RESPONSE`, and `EchoBench` replies.
    #[allow(clippy::type_complexity)]
    pub fn process_client_packet_with_replies_for_shell(
        &self,
        src_addr: SocketAddr,
        incoming_shell: u8,
        raw_packet: &[u8],
        sid_epoch: u64,
        secs_into_epoch: u64,
        seal_echo: bool,
    ) -> Result<
        (
            DecryptedClientPacket,
            Option<(SocketAddr, u8, [u8; 8], Vec<u8>)>,
            Option<(SocketAddr, u8, [u8; 8], Vec<u8>)>,
            Option<(SocketAddr, u8, [u8; 8], Vec<u8>)>,
        ),
        MorphError,
    > {
        if raw_packet.len() < 8 {
            return Err(MorphError::SilentDrop);
        }
        {
            let Ok(pol) = self.peer_policy.read() else {
                return Err(MorphError::SilentDrop);
            };
            if !is_valid_outer_peer_addr(
                src_addr,
                pol.pool_v4_net,
                pol.pool_v6_net,
                &pol.blocked_listen_addrs,
                &pol.blocked_host_ips,
            ) {
                return Err(MorphError::SilentDrop);
            }
        }

        let now = Instant::now();
        let eff_epoch = self.ensure_epoch_indexed(sid_epoch, now);

        let mut incoming_sid = [0u8; 8];
        incoming_sid.copy_from_slice(&raw_packet[..8]);
        let session_id = {
            let Ok(sg) = self.sid_shards[Self::sid_shard_idx(&incoming_sid)].read() else {
                return Err(MorphError::SilentDrop);
            };
            sg.get(&incoming_sid)
                .copied()
                .ok_or(MorphError::SilentDrop)?
        };

        let shard_idx = Self::session_shard_idx(session_id);
        let (res, old_sids, new_sids) = {
            let Ok(mut g) = self.session_shards[shard_idx].lock() else {
                return Err(MorphError::SilentDrop);
            };
            let Some(old_pair) = g
                .get(session_id)
                .map(|e| (e.indexed_sids, usize::from(e.indexed_sids_len)))
            else {
                return Err(MorphError::SilentDrop);
            };
            let dec_res = g.process_client_packet_inner_at(
                src_addr,
                Some(incoming_shell),
                raw_packet,
                eff_epoch,
                secs_into_epoch,
                now,
            );
            let combined = match dec_res {
                Ok(mut dec) => {
                    let mut rng = OsRng;
                    if dec.is_pq_rekey {
                        dec.pq_rekey_replies = g.handle_server_pq_rekey_frag_at(
                            &mut rng,
                            dec.session_id,
                            &dec.payload,
                            eff_epoch,
                            now,
                        );
                    }
                    let chal = dec.roam_challenge_to_send.and_then(|tok| {
                        g.seal_server_reply_with_shell_and_dcid_at(
                            &mut rng,
                            dec.session_id,
                            FRAME_FLAG_PATH_CHALLENGE,
                            &tok,
                            eff_epoch,
                            now,
                        )
                        .ok()
                    });
                    let path_resp = dec.path_response_to_send.and_then(|tok| {
                        g.seal_server_reply_with_shell_and_dcid_at(
                            &mut rng,
                            dec.session_id,
                            FRAME_FLAG_PATH_RESPONSE,
                            &tok,
                            eff_epoch,
                            now,
                        )
                        .ok()
                    });
                    let echo =
                        if seal_echo
                            && !dec.is_path_control
                            && !dec.is_chaff
                            && !dec.is_pq_rekey
                            && !dec.is_ticket_request
                        {
                        g.seal_server_reply_with_shell_and_dcid_at(
                            &mut rng,
                            dec.session_id,
                            dec.frame_flags & 0x08,
                            &dec.payload,
                            eff_epoch,
                            now,
                        )
                        .ok()
                    } else {
                        None
                    };
                    Ok((dec, chal, path_resp, echo))
                }
                Err(e) => Err(e),
            };
            let new_pair = g
                .get(session_id)
                .map(|e| (e.indexed_sids, usize::from(e.indexed_sids_len)))
                .unwrap_or(([[0u8; 8]; MAX_SESSION_INDEXED_SIDS], 0));
            (combined, old_pair, new_pair)
        };

        if old_sids.1 != new_sids.1 || old_sids.0[..old_sids.1] != new_sids.0[..new_sids.1] {
            self.apply_sid_delta(
                session_id,
                &old_sids.0[..old_sids.1],
                &new_sids.0[..new_sids.1],
            );
        }
        res
    }

    pub fn seal_server_reply_with_shell_and_dcid<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        session_id: u64,
        frame_flags: u8,
        payload: &[u8],
        sid_epoch: u64,
    ) -> Result<(SocketAddr, u8, [u8; 8], Vec<u8>), MorphError> {
        let now = Instant::now();
        self.ensure_epoch_indexed(sid_epoch, now);
        let shard_idx = Self::session_shard_idx(session_id);
        let (res, old_sids, new_sids) = {
            let Ok(mut g) = self.session_shards[shard_idx].lock() else {
                return Err(MorphError::SilentDrop);
            };
            let Some(old_pair) = g
                .get(session_id)
                .map(|e| (e.indexed_sids, usize::from(e.indexed_sids_len)))
            else {
                return Err(MorphError::SilentDrop);
            };
            let r = g.seal_server_reply_with_shell_and_dcid_at(
                rng,
                session_id,
                frame_flags,
                payload,
                sid_epoch,
                now,
            );
            let new_pair = g
                .get(session_id)
                .map(|e| (e.indexed_sids, usize::from(e.indexed_sids_len)))
                .unwrap_or(([[0u8; 8]; MAX_SESSION_INDEXED_SIDS], 0));
            (r, old_pair, new_pair)
        };
        if old_sids.1 != new_sids.1 || old_sids.0[..old_sids.1] != new_sids.0[..new_sids.1] {
            self.apply_sid_delta(
                session_id,
                &old_sids.0[..old_sids.1],
                &new_sids.0[..new_sids.1],
            );
        }
        res
    }

    /// Zero-allocation `PacketArena`-backed inbound packet decrypt + optional echo sealer (`Faz P` `C53-03`).
    ///
    /// Decrypts `packet_buf` directly in place (`0` heap allocations on steady-state `1-RTT` transport)
    /// and optionally seals `EchoBench` replies straight into `echo_out_buf` (`0` `OsRng` syscalls).
    #[allow(clippy::type_complexity)]
    pub fn process_client_packet_in_place_for_shell(
        &self,
        src_addr: SocketAddr,
        incoming_shell: u8,
        packet_buf: &mut [u8],
        sid_epoch: u64,
        secs_into_epoch: u64,
        echo_out_buf: Option<&mut [u8]>,
    ) -> Result<
        (
            DecryptedClientPacketMeta,
            Option<(SocketAddr, u8, [u8; 8], Vec<u8>)>,
            Option<(SocketAddr, u8, [u8; 8], Vec<u8>)>,
            Option<(SocketAddr, u8, [u8; 8], usize)>,
        ),
        MorphError,
    > {
        if packet_buf.len() < 8 {
            return Err(MorphError::SilentDrop);
        }
        {
            let Ok(pol) = self.peer_policy.read() else {
                return Err(MorphError::SilentDrop);
            };
            if !is_valid_outer_peer_addr(
                src_addr,
                pol.pool_v4_net,
                pol.pool_v6_net,
                &pol.blocked_listen_addrs,
                &pol.blocked_host_ips,
            ) {
                return Err(MorphError::SilentDrop);
            }
        }

        let now = Instant::now();
        let eff_epoch = self.ensure_epoch_indexed(sid_epoch, now);

        let mut incoming_sid = [0u8; 8];
        incoming_sid.copy_from_slice(&packet_buf[..8]);
        let session_id = {
            let Ok(sg) = self.sid_shards[Self::sid_shard_idx(&incoming_sid)].read() else {
                return Err(MorphError::SilentDrop);
            };
            sg.get(&incoming_sid)
                .copied()
                .ok_or(MorphError::SilentDrop)?
        };

        let shard_idx = Self::session_shard_idx(session_id);
        let (res, old_sids, new_sids) = {
            let Ok(mut g) = self.session_shards[shard_idx].lock() else {
                return Err(MorphError::SilentDrop);
            };
            let Some(old_pair) = g
                .get(session_id)
                .map(|e| (e.indexed_sids, usize::from(e.indexed_sids_len)))
            else {
                return Err(MorphError::SilentDrop);
            };
            let dec_res = g.process_client_packet_in_place_at(
                src_addr,
                Some(incoming_shell),
                packet_buf,
                eff_epoch,
                secs_into_epoch,
                now,
            );
            let combined = match dec_res {
                Ok(mut dec) => {
                    let payload_slice =
                        &packet_buf[dec.payload_offset..dec.payload_offset + dec.payload_len];
                    let mut rng = OsRng;
                    if dec.is_pq_rekey {
                        dec.pq_rekey_replies = g.handle_server_pq_rekey_frag_at(
                            &mut rng,
                            dec.session_id,
                            payload_slice,
                            eff_epoch,
                            now,
                        );
                    }
                    let chal = dec.roam_challenge_to_send.and_then(|tok| {
                        g.seal_server_reply_with_shell_and_dcid_at(
                            &mut rng,
                            dec.session_id,
                            FRAME_FLAG_PATH_CHALLENGE,
                            &tok,
                            eff_epoch,
                            now,
                        )
                        .ok()
                    });
                    let path_resp = dec.path_response_to_send.and_then(|tok| {
                        g.seal_server_reply_with_shell_and_dcid_at(
                            &mut rng,
                            dec.session_id,
                            FRAME_FLAG_PATH_RESPONSE,
                            &tok,
                            eff_epoch,
                            now,
                        )
                        .ok()
                    });
                    let echo = match echo_out_buf {
                        Some(out_buf)
                            if !dec.is_path_control
                                && !dec.is_chaff
                                && !dec.is_pq_rekey
                                && !dec.is_ticket_request =>
                        {
                            g.seal_server_reply_into_at(
                                dec.session_id,
                                dec.frame_flags & 0x08,
                                payload_slice,
                                eff_epoch,
                                now,
                                out_buf,
                            )
                            .ok()
                        }
                        _ => None,
                    };
                    Ok((dec, chal, path_resp, echo))
                }
                Err(e) => Err(e),
            };
            let new_pair = g
                .get(session_id)
                .map(|e| (e.indexed_sids, usize::from(e.indexed_sids_len)))
                .unwrap_or(([[0u8; 8]; MAX_SESSION_INDEXED_SIDS], 0));
            (combined, old_pair, new_pair)
        };

        if old_sids.1 != new_sids.1 || old_sids.0[..old_sids.1] != new_sids.0[..new_sids.1] {
            self.apply_sid_delta(
                session_id,
                &old_sids.0[..old_sids.1],
                &new_sids.0[..new_sids.1],
            );
        }
        res
    }

    /// Zero-allocation `PacketArena`-backed server downlink packet sealer (`Faz P` `C53-03`).
    pub fn seal_server_reply_into(
        &self,
        session_id: u64,
        frame_flags: u8,
        payload: &[u8],
        sid_epoch: u64,
        out_buf: &mut [u8],
    ) -> Result<(SocketAddr, u8, [u8; 8], usize), MorphError> {
        let now = Instant::now();
        self.ensure_epoch_indexed(sid_epoch, now);
        let shard_idx = Self::session_shard_idx(session_id);
        let (res, old_sids, new_sids) = {
            let Ok(mut g) = self.session_shards[shard_idx].lock() else {
                return Err(MorphError::SilentDrop);
            };
            let Some(old_pair) = g
                .get(session_id)
                .map(|e| (e.indexed_sids, usize::from(e.indexed_sids_len)))
            else {
                return Err(MorphError::SilentDrop);
            };
            let r = g.seal_server_reply_into_at(
                session_id,
                frame_flags,
                payload,
                sid_epoch,
                now,
                out_buf,
            );
            let new_pair = g
                .get(session_id)
                .map(|e| (e.indexed_sids, usize::from(e.indexed_sids_len)))
                .unwrap_or(([[0u8; 8]; MAX_SESSION_INDEXED_SIDS], 0));
            (r, old_pair, new_pair)
        };
        if old_sids.1 != new_sids.1 || old_sids.0[..old_sids.1] != new_sids.0[..new_sids.1] {
            self.apply_sid_delta(
                session_id,
                &old_sids.0[..old_sids.1],
                &new_sids.0[..new_sids.1],
            );
        }
        res
    }

    pub fn set_shaper_mode(&self, mode: ShaperMode) {
        for shard in &self.session_shards {
            if let Ok(mut g) = shard.lock() {
                g.set_shaper_mode(mode);
            }
        }
    }

    pub fn seal_server_downlink_chaff_burst(
        &self,
        session_id: u64,
        real_payload_len: usize,
        sid_epoch: u64,
    ) -> Vec<(SocketAddr, u8, [u8; 8], Vec<u8>)> {
        let now = Instant::now();
        let shard_idx = Self::session_shard_idx(session_id);
        let Ok(mut g) = self.session_shards[shard_idx].lock() else {
            return Vec::new();
        };
        g.seal_server_downlink_chaff_burst_at(session_id, real_payload_len, sid_epoch, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use morphpq_core::{
        server_respond, verify_direct_psk, AuthPayload, ClientHandshake, ServerMeta,
        StaticServerKeypair, AUTH_MODE_DIRECT_PSK,
    };
    use rand_core::OsRng;

    fn make_session_keys() -> SessionKeys {
        let mut rng = OsRng;
        let kp = StaticServerKeypair::generate(&mut rng).unwrap();
        let psk = [0x33u8; 32];
        let auth = AuthPayload {
            auth_mode: AUTH_MODE_DIRECT_PSK,
            epoch_id: 0,
            client_ts: 1_800_000_000,
            morph_caps: 0x0F,
            credential: [0u8; 64],
            client_sender_idx: [1; 8],
        };
        let (_chs, ch) =
            ClientHandshake::initiate(&mut rng, kp.public_bundle(), auth, Some(&psk), None).unwrap();
        let meta = ServerMeta {
            server_session_id: [2; 8],
            assigned_tun_v4: [10, 66, 0, 2],
            assigned_tun_v6: [0; 16],
            keepalive_sec: 25,
            active_shell: 0,
            padding_profile: PaddingProfile::Balanced,
            rekey_mb: 512,
        };
        let (_a, _sh, skeys) =
            server_respond(&mut rng, &kp, &ch, meta, |a, h3| verify_direct_psk(&psk, a, h3))
                .unwrap();
        skeys
    }

    #[test]
    fn rotating_sid_clock_skew_window_and_authenticated_roaming() {
        let mut rng = OsRng;
        let keys = make_session_keys();
        let c2s = keys.tx_c2s;
        let hp = keys.hp_key;
        let sid_100 = keys.rotating_sid(100);
        let sid_101 = keys.rotating_sid(101);
        let sid_102 = keys.rotating_sid(102);
        let sid_104 = keys.rotating_sid(104);
        assert_ne!(sid_100, sid_101);
        assert_ne!(sid_101, sid_102);

        let mut table = SessionTable::new(16);
        let addr_wifi: SocketAddr = "127.0.0.1:40001".parse().unwrap();
        let addr_5g: SocketAddr = "127.0.0.1:50002".parse().unwrap();
        let addr_attacker: SocketAddr = "127.0.0.1:60003".parse().unwrap();

        let id = table
            .insert(keys, addr_wifi, 0, PaddingProfile::Gaming, 100, 30)
            .unwrap();

        // Packet 1 from initial Wi-Fi endpoint at epoch 100
        let p1 = seal_transport_packet(
            &mut rng,
            &c2s,
            &hp,
            &sid_100,
            1,
            0,
            b"hello-wifi",
            PaddingProfile::Gaming,
        )
        .unwrap();
        let dec1 = table.process_client_packet(addr_wifi, &p1, 100, 31).unwrap();
        assert_eq!(dec1.session_id, id);
        assert!(!dec1.roamed);
        assert_eq!(dec1.payload, b"hello-wifi");

        // Spoofed packet from attacker with tampered tag must SilentDrop and NOT roam!
        let mut spoofed = p1.clone();
        spoofed[20] ^= 0xFF;
        assert_eq!(
            table
                .process_client_packet(addr_attacker, &spoofed, 100, 32)
                .err(),
            Some(MorphError::SilentDrop)
        );
        assert_eq!(table.get(id).unwrap().peer_addr, addr_wifi);

        // Replay of packet 1 must be rejected by 2048-bit ReplayWindow
        assert_eq!(
            table.process_client_packet(addr_wifi, &p1, 100, 33).err(),
            Some(MorphError::ReplayDetected)
        );

        // Roam to 5G address using sid_100 (-1 epoch) at server sid_epoch 101 (even past 5s!)
        let p2 = seal_transport_packet(
            &mut rng,
            &c2s,
            &hp,
            &sid_100,
            2,
            0,
            b"roamed-minus1",
            PaddingProfile::Gaming,
        )
        .unwrap();
        let dec2 = table.process_client_packet(addr_5g, &p2, 101, 25).unwrap();
        assert!(dec2.roamed);
        assert_eq!(dec2.peer_addr, addr_5g);
        assert_eq!(table.get(id).unwrap().roam_count, 1);

        // Client clock ahead (+1 epoch: sid_102 at server sid_epoch 101) MUST succeed cleanly
        let p3_plus1 = seal_transport_packet(
            &mut rng,
            &c2s,
            &hp,
            &sid_102,
            3,
            0,
            b"clock-ahead-plus1",
            PaddingProfile::Gaming,
        )
        .unwrap();
        let dec3 = table
            .process_client_packet(addr_5g, &p3_plus1, 101, 26)
            .unwrap();
        assert_eq!(dec3.payload, b"clock-ahead-plus1");

        // Outside [-1, 0, +1] window (sid_100 at server sid_epoch 102, or sid_104 at 102) MUST SilentDrop
        let p4_stale = seal_transport_packet(
            &mut rng,
            &c2s,
            &hp,
            &sid_100,
            4,
            0,
            b"too-old-minus2",
            PaddingProfile::Gaming,
        )
        .unwrap();
        assert_eq!(
            table
                .process_client_packet(addr_5g, &p4_stale, 102, 1)
                .err(),
            Some(MorphError::SilentDrop)
        );

        let p5_future = seal_transport_packet(
            &mut rng,
            &c2s,
            &hp,
            &sid_104,
            5,
            0,
            b"too-far-plus2",
            PaddingProfile::Gaming,
        )
        .unwrap();
        assert_eq!(
            table
                .process_client_packet(addr_5g, &p5_future, 102, 1)
                .err(),
            Some(MorphError::SilentDrop)
        );

        // Exact current epoch sid_101 (now -1 at 102) and sid_102 (0 at 102) accepted cleanly
        let p6 = seal_transport_packet(
            &mut rng,
            &c2s,
            &hp,
            &sid_101,
            6,
            0,
            b"valid-epoch-101",
            PaddingProfile::Gaming,
        )
        .unwrap();
        let dec6 = table.process_client_packet(addr_5g, &p6, 102, 1).unwrap();
        assert_eq!(dec6.payload, b"valid-epoch-101");
    }

    #[test]
    fn in_band_ratchet_prev_ratchet_grace_o1_sid_transition_and_forged_protection() {
        let mut rng = OsRng;
        let server_keys = make_session_keys();
        let sid_100_e0 = server_keys.rotating_sid(100);
        let epoch0_c2s = server_keys.tx_c2s;
        let epoch0_hp = server_keys.hp_key;
        let epoch1 = server_keys.peek_next_ratchet();
        let sid_100_e1 = rotating_sid_from_key(&epoch1.sid_key, 100);
        assert_ne!(sid_100_e0, sid_100_e1);

        let mut table = SessionTable::new(16);
        let client_addr: SocketAddr = "127.0.0.1:41001".parse().unwrap();
        let id = table
            .insert(server_keys, client_addr, 0, PaddingProfile::Gaming, 100, 10)
            .unwrap();

        // O(1) index already maps both E and E+1 SIDs to their exact slots
        assert_eq!(table.by_sid(&sid_100_e0), Some((id, SidRatchetSlot::Current)));
        assert_eq!(table.by_sid(&sid_100_e1), Some((id, SidRatchetSlot::Next)));

        let t0 = Instant::now();

        // Client seals packet #1 under epoch 0, then ratchets to epoch 1 (new sid_key + hp_key) and seals packet #2.
        let pkt1_e0 = seal_transport_packet(
            &mut rng,
            &epoch0_c2s,
            &epoch0_hp,
            &sid_100_e0,
            1,
            0,
            b"out-of-order-epoch0",
            PaddingProfile::Gaming,
        )
        .unwrap();
        let pkt2_e1 = seal_transport_packet(
            &mut rng,
            &epoch1.tx_c2s,
            &epoch1.hp_key,
            &sid_100_e1,
            2,
            FRAME_FLAG_RATCHET_SYNC,
            b"ratcheted-epoch1",
            PaddingProfile::Gaming,
        )
        .unwrap();

        // 1. Forged / tampered E+1 packet BEFORE ratchet must NOT advance ratchet_epoch.
        let mut forged = pkt2_e1.clone();
        forged[22] ^= 0xAA;
        assert_eq!(
            table
                .process_client_packet_at(client_addr, &forged, 100, 10, t0)
                .err(),
            Some(MorphError::SilentDrop)
        );
        assert_eq!(table.get(id).unwrap().keys.ratchet_epoch, 0);

        // 2. Packet #2 (epoch 1) arrives FIRST: O(1) Next slot -> AEAD + replay pass -> atomic ratchet to E=1.
        let dec2 = table
            .process_client_packet_at(client_addr, &pkt2_e1, 100, 10, t0)
            .unwrap();
        assert_eq!(dec2.payload, b"ratcheted-epoch1");
        assert_eq!(table.get(id).unwrap().keys.ratchet_epoch, 1);
        assert!(table.get(id).unwrap().prev_ratchet.is_some());
        assert_eq!(table.by_sid(&sid_100_e1), Some((id, SidRatchetSlot::Current)));
        assert_eq!(table.by_sid(&sid_100_e0), Some((id, SidRatchetSlot::Previous)));

        // 3. Out-of-order UDP packet #1 (epoch 0) arrives 2s later within 10s prev_ratchet grace window:
        //    zero packet loss, decrypts cleanly via Previous slot WITHOUT advancing ratchet_epoch again!
        let dec1 = table
            .process_client_packet_at(
                client_addr,
                &pkt1_e0,
                100,
                12,
                t0 + Duration::from_secs(2),
            )
            .unwrap();
        assert_eq!(dec1.payload, b"out-of-order-epoch0");
        assert_eq!(table.get(id).unwrap().keys.ratchet_epoch, 1);

        // 4. Replaying packet #1 must still be rejected by 2048-bit ReplayWindow.
        assert_eq!(
            table
                .process_client_packet_at(
                    client_addr,
                    &pkt1_e0,
                    100,
                    12,
                    t0 + Duration::from_secs(2),
                )
                .err(),
            Some(MorphError::ReplayDetected)
        );

        // 5. After 10s TTL expires (t0 + 11s), fast-path current-epoch packet scrubs prev_ratchet immediately
        //    and removes E-1 SID from the O(1) index.
        let pkt3_e1 = seal_transport_packet(
            &mut rng,
            &epoch1.tx_c2s,
            &epoch1.hp_key,
            &sid_100_e1,
            3,
            0,
            b"fast-path-scrubs-prev",
            PaddingProfile::Gaming,
        )
        .unwrap();
        let dec3 = table
            .process_client_packet_at(
                client_addr,
                &pkt3_e1,
                100,
                21,
                t0 + Duration::from_secs(11),
            )
            .unwrap();
        assert_eq!(dec3.payload, b"fast-path-scrubs-prev");
        assert!(table.get(id).unwrap().prev_ratchet.is_none());
        assert_eq!(table.by_sid(&sid_100_e0), None);

        // Epoch 0 packets are now rejected with SilentDrop.
        let pkt4_e0_late = seal_transport_packet(
            &mut rng,
            &epoch0_c2s,
            &epoch0_hp,
            &sid_100_e0,
            4,
            0,
            b"expired-epoch0",
            PaddingProfile::Gaming,
        )
        .unwrap();
        assert_eq!(
            table
                .process_client_packet_at(
                    client_addr,
                    &pkt4_e0_late,
                    100,
                    22,
                    t0 + Duration::from_secs(12),
                )
                .err(),
            Some(MorphError::SilentDrop)
        );
        assert_eq!(table.get(id).unwrap().keys.ratchet_epoch, 1);
    }

    #[test]
    fn ratchet_e_plus_2_lock_prevents_runaway_and_tx_path_scrubs_prev_state() {
        let mut rng = OsRng;
        let server_keys = make_session_keys();
        let epoch1 = server_keys.peek_next_ratchet();
        let sid_100_e1 = rotating_sid_from_key(&epoch1.sid_key, 100);

        let mut table = SessionTable::new(16);
        let client_addr: SocketAddr = "127.0.0.1:42002".parse().unwrap();
        let id = table
            .insert(server_keys, client_addr, 0, PaddingProfile::Gaming, 100, 10)
            .unwrap();

        let t0 = table.get(id).unwrap().last_ratchet;

        // First local ratchet fires at t0 + 125s -> epoch 1, ratchet_sync_pending == true
        let t1 = t0 + Duration::from_secs(RATCHET_INTERVAL_SECS + 5);
        assert!(table.get(id).unwrap().should_ratchet(t1));
        let _ = table
            .seal_server_reply_with_shell_at(&mut rng, id, 0, b"tx-triggers-e1", 100, t1)
            .unwrap();
        assert_eq!(table.get(id).unwrap().keys.ratchet_epoch, 1);
        assert!(table.get(id).unwrap().ratchet_sync_pending);
        assert!(table.get(id).unwrap().prev_ratchet.is_some());

        // Second local ratchet attempt at t1 + 130s (still no confirmed peer packet at E=1!)
        // MUST BE BLOCKED by E+2 lock, while TX path STILL scrubs expired prev_ratchet (>10s)!
        let t2 = t1 + Duration::from_secs(RATCHET_INTERVAL_SECS + 10);
        assert!(!table.get(id).unwrap().should_ratchet(t2));
        let _ = table
            .seal_server_reply_with_shell_at(&mut rng, id, 0, b"tx-blocked-e2", 100, t2)
            .unwrap();
        assert_eq!(table.get(id).unwrap().keys.ratchet_epoch, 1);
        assert!(table.get(id).unwrap().ratchet_sync_pending);
        assert!(table.get(id).unwrap().prev_ratchet.is_none());

        // Peer now confirms epoch 1 with an authenticated packet -> clears ratchet_sync_pending
        let peer_e1 = seal_transport_packet(
            &mut rng,
            &epoch1.tx_c2s,
            &epoch1.hp_key,
            &sid_100_e1,
            1,
            0,
            b"peer-confirms-e1",
            PaddingProfile::Gaming,
        )
        .unwrap();
        let dec = table
            .process_client_packet_at(client_addr, &peer_e1, 100, 10, t2)
            .unwrap();
        assert_eq!(dec.payload, b"peer-confirms-e1");
        assert!(!table.get(id).unwrap().ratchet_sync_pending);

        // Now next periodic ratchet at t2 + 1s (since last_ratchet was t1, > 120s ago) unlocks -> epoch 2!
        assert!(table.get(id).unwrap().should_ratchet(t2));
        let _ = table
            .seal_server_reply_with_shell_at(&mut rng, id, 0, b"tx-triggers-e2", 100, t2)
            .unwrap();
        assert_eq!(table.get(id).unwrap().keys.ratchet_epoch, 2);
        assert!(table.get(id).unwrap().ratchet_sync_pending);

        // Also verify StreamRatchetState E+2 lock + [-1, 0, +1] SID + E->E+1 transition
        let mut s_stream = StreamRatchetState::new_server(make_session_keys());
        let st0 = s_stream.last_ratchet;
        let st1 = st0 + Duration::from_secs(RATCHET_INTERVAL_SECS + 5);
        assert!(s_stream.maybe_ratchet_for_tx(st1));
        assert_eq!(s_stream.ratchet_epoch(), 1);
        assert!(s_stream.ratchet_sync_pending);
        let st2 = st1 + Duration::from_secs(RATCHET_INTERVAL_SECS + 10);
        assert!(!s_stream.maybe_ratchet_for_tx(st2));
        assert_eq!(s_stream.ratchet_epoch(), 1);
        assert!(s_stream.prev_ratchet.is_none());

        // AUDIT-FIX-5: force_ratchet() MUST obey the E+2 lock when ratchet_sync_pending == true!
        assert_eq!(s_stream.force_ratchet(st2), 1);
        assert_eq!(table.force_session_ratchet(id, 100, t2), Some(2));
        assert_eq!(table.get(id).unwrap().keys.ratchet_epoch, 2);
    }

    #[test]
    fn outer_peer_validation_blocks_self_tunneling_and_downlink_does_not_refresh_idle() {
        let mut rng = OsRng;
        let keys = make_session_keys();
        let c2s = keys.tx_c2s;
        let hp = keys.hp_key;
        let sid_100 = keys.rotating_sid(100);

        let pool_v4 = Ipv4Cidr::parse("10.66.0.0/16").unwrap();
        let pool_v6 = Ipv6Cidr::parse("fd70::/64").unwrap();
        let srv_listen: SocketAddr = "127.0.0.1:51820".parse().unwrap();
        let srv_pub = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));

        let mut table = SessionTable::new(16).with_idle_timeout(Duration::from_secs(60));
        table.set_outer_peer_policy(Some(pool_v4), Some(pool_v6), vec![srv_listen], vec![srv_pub]);

        // Inserting a session with a virtual TUN pool IP or server listen addr MUST SilentDrop!
        assert!(table
            .insert(
                make_session_keys(),
                "10.66.0.5:51820".parse().unwrap(),
                0,
                PaddingProfile::Gaming,
                100,
                0
            )
            .is_err());
        assert!(table
            .insert(
                make_session_keys(),
                srv_listen,
                0,
                PaddingProfile::Gaming,
                100,
                0
            )
            .is_err());

        let legitimate: SocketAddr = "127.0.0.1:41111".parse().unwrap();
        let id = table
            .insert(keys, legitimate, 0, PaddingProfile::Gaming, 100, 0)
            .unwrap();
        let created = table.get(id).unwrap().last_activity;

        // Authenticated packet claiming virtual TUN pool IP MUST SilentDrop and NEVER roam!
        let p_loop = seal_transport_packet(
            &mut rng,
            &c2s,
            &hp,
            &sid_100,
            1,
            0,
            b"loop-attempt",
            PaddingProfile::Gaming,
        )
        .unwrap();
        assert_eq!(
            table
                .process_client_packet("10.66.0.99:51820".parse().unwrap(), &p_loop, 100, 1)
                .err(),
            Some(MorphError::SilentDrop)
        );
        assert_eq!(table.get(id).unwrap().peer_addr, legitimate);

        // Downlink TX past idle_timeout MUST NOT refresh last_activity -> session is evicted!
        let t_downlink = created + Duration::from_secs(50);
        let _ = table
            .seal_server_reply_with_shell_at(&mut rng, id, 0, b"downlink-only", 100, t_downlink)
            .unwrap();
        assert_eq!(table.get(id).unwrap().last_activity, created);
        let evicted = table.evict_idle_ids(created + Duration::from_secs(61));
        assert_eq!(evicted, vec![id]);
    }

    #[test]
    fn roaming_rate_limit_keepalive_guard_and_3x_anti_amplification_budget() {
        let mut rng = OsRng;
        let keys = make_session_keys();
        let c2s = keys.tx_c2s;
        let hp = keys.hp_key;
        let sid_200 = keys.rotating_sid(200);

        let mut table = SessionTable::new(16);
        let orig_addr: SocketAddr = "198.51.100.10:40000".parse().unwrap();
        let id = table
            .insert(keys, orig_addr, 0, PaddingProfile::Gaming, 200, 10)
            .unwrap();
        let t0 = table.get(id).unwrap().created_at;

        // 1. Empty keepalive from a spoofed victim IP MUST NOT roam peer_addr (`DOS-05`).
        let victim: SocketAddr = "203.0.113.55:9999".parse().unwrap();
        let ka = seal_transport_packet(
            &mut rng,
            &c2s,
            &hp,
            &sid_200,
            1,
            FRAME_FLAG_KEEPALIVE,
            &[],
            PaddingProfile::Gaming,
        )
        .unwrap();
        let dec_ka = table
            .process_client_packet_at(victim, &ka, 200, 11, t0 + Duration::from_millis(50))
            .unwrap();
        assert!(!dec_ka.roamed);
        assert_eq!(table.get(id).unwrap().peer_addr, orig_addr);
        assert_eq!(table.get(id).unwrap().rx_packets, 0);

        // 2. Real non-keepalive roam burst (3 allowed immediately), 4th immediate roam rate-limited.
        let mut ctr = 2u64;
        let addrs: [SocketAddr; 4] = [
            "198.51.100.21:41001".parse().unwrap(),
            "198.51.100.22:41002".parse().unwrap(),
            "198.51.100.23:41003".parse().unwrap(),
            "198.51.100.24:41004".parse().unwrap(),
        ];
        for (idx, &addr) in addrs.iter().enumerate() {
            let pkt = seal_transport_packet(
                &mut rng,
                &c2s,
                &hp,
                &sid_200,
                ctr,
                0,
                b"small-probe",
                PaddingProfile::Gaming,
            )
            .unwrap();
            ctr += 1;
            let dec = table
                .process_client_packet_at(
                    addr,
                    &pkt,
                    200,
                    12,
                    t0 + Duration::from_millis(100 + idx as u64 * 10),
                )
                .unwrap();
            if idx < ROAM_BURST_MAX as usize {
                assert!(dec.roamed, "burst roam #{idx} should succeed");
                assert_eq!(table.get(id).unwrap().peer_addr, addr);
            } else {
                assert!(!dec.roamed, "4th immediate roam must be rate-limited");
                assert_eq!(table.get(id).unwrap().peer_addr, addrs[2]);
                assert_eq!(table.get(id).unwrap().roam_rate_limited, 1);
            }
        }

        // 3. Unvalidated roamed path enforces strict 3x RFC 9000 anti-amplification budget!
        assert!(table.get(id).unwrap().roam_unvalidated);
        let tx_ctr_before = table.get(id).unwrap().tx_counter;
        let big_downlink = vec![0xAAu8; 1200];
        assert_eq!(
            table
                .seal_server_reply_with_shell_and_dcid_at(
                    &mut rng,
                    id,
                    0,
                    &big_downlink,
                    200,
                    t0 + Duration::from_millis(200),
                )
                .err(),
            Some(MorphError::SilentDrop),
            "oversized downlink to unvalidated roamed peer must be dropped"
        );
        assert_eq!(
            table.get(id).unwrap().tx_counter,
            tx_ctr_before,
            "dropped anti-amplification downlink must not advance tx_counter"
        );
        // Small 1:1 reply fits comfortably within 3x budget.
        let ok_reply = table
            .seal_server_reply_with_shell_and_dcid_at(
                &mut rng,
                id,
                0,
                b"small-probe",
                200,
                t0 + Duration::from_millis(205),
            )
            .unwrap();
        assert_eq!(ok_reply.0, addrs[2]);

        // 4. After ROAM_REFILL_INTERVAL (2s), 1 roam token refills so a 5th roam succeeds.
        let addr_after_refill: SocketAddr = "198.51.100.25:41005".parse().unwrap();
        let pkt_refill = seal_transport_packet(
            &mut rng,
            &c2s,
            &hp,
            &sid_200,
            ctr,
            0,
            b"after-2s",
            PaddingProfile::Gaming,
        )
        .unwrap();
        ctr += 1;
        let dec_refill = table
            .process_client_packet_at(
                addr_after_refill,
                &pkt_refill,
                200,
                14,
                t0 + ROAM_REFILL_INTERVAL + Duration::from_millis(100),
            )
            .unwrap();
        assert!(dec_refill.roamed);
        assert_eq!(table.get(id).unwrap().peer_addr, addr_after_refill);

        // 5. Returning to original validated_peer_addr restores unthrottled downlink immediately!
        let pkt_return = seal_transport_packet(
            &mut rng,
            &c2s,
            &hp,
            &sid_200,
            ctr,
            0,
            b"back-home",
            PaddingProfile::Gaming,
        )
        .unwrap();
        let dec_ret = table
            .process_client_packet_at(
                orig_addr,
                &pkt_return,
                200,
                15,
                t0 + ROAM_REFILL_INTERVAL + Duration::from_millis(120),
            )
            .unwrap();
        assert!(dec_ret.roamed);
        assert!(!table.get(id).unwrap().roam_unvalidated);
        assert!(table
            .seal_server_reply_with_shell_and_dcid_at(
                &mut rng,
                id,
                0,
                &big_downlink,
                200,
                t0 + ROAM_REFILL_INTERVAL + Duration::from_millis(130),
            )
            .is_ok());
    }

    #[test]
    fn zero_alloc_refresh_sid_index_handles_many_sessions_and_epoch_rotation() {
        let mut table = SessionTable::new(128);
        let mut expected_sids = Vec::with_capacity(64);
        for i in 0..64u16 {
            let keys = make_session_keys();
            let sid_next_epoch = keys.rotating_sid(301);
            let addr: SocketAddr = format!("127.0.0.1:{}", 45000 + i).parse().unwrap();
            let id = table
                .insert(keys, addr, 0, PaddingProfile::Gaming, 300, 0)
                .unwrap();
            expected_sids.push((id, sid_next_epoch));
        }

        // Cross 60s epoch boundary (300 -> 301 -> 302) reusing sid_index capacity with zero Vec allocs.
        let now = Instant::now();
        table.refresh_sid_index_at(301, now);
        for &(id, sid_301) in &expected_sids {
            assert_eq!(table.by_sid(&sid_301), Some((id, SidRatchetSlot::Current)));
        }
        table.refresh_sid_index_at(302, now + Duration::from_secs(60));
        for &(id, sid_301) in &expected_sids {
            // At epoch 302, epoch 301 is still indexed inside the [-1, 0, +1] window.
            assert_eq!(table.by_sid(&sid_301), Some((id, SidRatchetSlot::Current)));
        }
    }

    #[test]
    fn roam_with_client_path_challenge_rotates_s2c_dcid_and_answers_under_max_privacy() {
        let mut rng = OsRng;
        let keys = make_session_keys();
        let c2s = keys.tx_c2s;
        let s2c = keys.tx_s2c;
        let hp = keys.hp_key;
        let sid_200 = keys.rotating_sid(200);

        let mut table = SessionTable::new(16);
        let wifi_addr: SocketAddr = "198.51.100.10:40000".parse().unwrap();
        let lte_addr: SocketAddr = "203.0.113.88:52000".parse().unwrap();
        // Server configured with MaxPrivacy while client dynamically switched to Gaming (43 B roam packet)!
        let id = table
            .insert(keys, wifi_addr, 1, PaddingProfile::MaxPrivacy, 200, 10)
            .unwrap();
        let orig_s2c_dcid = table.get(id).unwrap().quic_s2c_dcid;
        let t0 = table.get(id).unwrap().created_at;

        let client_chal_tok = [0xA5u8; PATH_TOKEN_LEN];
        let roam_pkt = seal_transport_packet(
            &mut rng,
            &c2s,
            &hp,
            &sid_200,
            1,
            FRAME_FLAG_PATH_CHALLENGE,
            &client_chal_tok,
            PaddingProfile::Gaming,
        )
        .unwrap();
        assert_eq!(roam_pkt.len(), 43);

        let dec = table
            .process_client_packet_at(lte_addr, &roam_pkt, 200, 11, t0 + Duration::from_millis(50))
            .unwrap();
        assert!(dec.roamed);
        assert!(dec.is_path_control);
        assert_eq!(dec.peer_addr, lte_addr);
        assert_eq!(dec.path_response_to_send, Some(client_chal_tok));
        let srv_chal_tok = dec.roam_challenge_to_send.expect("server must issue PATH_CHALLENGE");
        let rotated_s2c_dcid = table.get(id).unwrap().quic_s2c_dcid;
        assert_ne!(rotated_s2c_dcid, orig_s2c_dcid, "Shell 1 quic_s2c_dcid must rotate on roam");

        // Both server PATH_CHALLENGE and PATH_RESPONSE MUST fit within the 3 * 43 = 129 B budget
        // even though the session's default padding profile is MaxPrivacy!
        let (a1, _sh1, dcid1, chal_wire) = table
            .seal_server_reply_with_shell_and_dcid_at(
                &mut rng,
                id,
                FRAME_FLAG_PATH_CHALLENGE,
                &srv_chal_tok,
                200,
                t0 + Duration::from_millis(51),
            )
            .unwrap();
        let (a2, _sh2, dcid2, resp_wire) = table
            .seal_server_reply_with_shell_and_dcid_at(
                &mut rng,
                id,
                FRAME_FLAG_PATH_RESPONSE,
                &client_chal_tok,
                200,
                t0 + Duration::from_millis(52),
            )
            .unwrap();
        assert_eq!(a1, lte_addr);
        assert_eq!(a2, lte_addr);
        assert_eq!(dcid1, rotated_s2c_dcid);
        assert_eq!(dcid2, rotated_s2c_dcid);
        assert!(chal_wire.len() + resp_wire.len() <= 43 * 3);

        let mut client_rw = ReplayWindow::new();
        let (c1, f1, p1) = open_transport_packet(&s2c, &hp, &sid_200, &chal_wire).unwrap();
        client_rw.check_and_record(c1).unwrap();
        assert_ne!(f1 & FRAME_FLAG_PATH_CHALLENGE, 0);
        assert_eq!(p1.as_slice(), &srv_chal_tok);
        let (c2, f2, p2) = open_transport_packet(&s2c, &hp, &sid_200, &resp_wire).unwrap();
        client_rw.check_and_record(c2).unwrap();
        assert_ne!(f2 & FRAME_FLAG_PATH_RESPONSE, 0);
        assert_eq!(p2.as_slice(), &client_chal_tok);

        // Client answers server PATH_CHALLENGE -> lifts roam_unvalidated and unlocks MaxPrivacy downlink.
        let client_resp = seal_transport_packet(
            &mut rng,
            &c2s,
            &hp,
            &sid_200,
            2,
            FRAME_FLAG_PATH_RESPONSE,
            &srv_chal_tok,
            PaddingProfile::Gaming,
        )
        .unwrap();
        let dec_resp = table
            .process_client_packet_at(lte_addr, &client_resp, 200, 12, t0 + Duration::from_millis(60))
            .unwrap();
        assert!(!table.get(id).unwrap().roam_unvalidated);
        assert!(dec_resp.is_path_control);
    }

    fn make_session_key_pair() -> (SessionKeys, SessionKeys) {
        let mut rng = OsRng;
        let kp = StaticServerKeypair::generate(&mut rng).unwrap();
        let psk = [0x33u8; 32];
        let auth = AuthPayload {
            auth_mode: AUTH_MODE_DIRECT_PSK,
            epoch_id: 0,
            client_ts: 1_800_000_000,
            morph_caps: 0x0F,
            credential: [0u8; 64],
            client_sender_idx: [1; 8],
        };
        let (chs, ch) =
            ClientHandshake::initiate(&mut rng, kp.public_bundle(), auth, Some(&psk), None).unwrap();
        let meta = ServerMeta {
            server_session_id: [2; 8],
            assigned_tun_v4: [10, 66, 0, 2],
            assigned_tun_v6: [0; 16],
            keepalive_sec: 25,
            active_shell: 0,
            padding_profile: PaddingProfile::Balanced,
            rekey_mb: 512,
        };
        let (_a, sh, skeys) =
            server_respond(&mut rng, &kp, &ch, meta, |a, h3| verify_direct_psk(&psk, a, h3))
                .unwrap();
        let (_m, ckeys) = chs.finalize(&sh).unwrap();
        (ckeys, skeys)
    }

    #[test]
    fn simultaneous_bidirectional_ratchet_crossing_converges_without_packet_loss() {
        let mut rng = OsRng;
        let (client_keys, server_keys) = make_session_key_pair();
        let mut client_stream = StreamRatchetState::new_client(client_keys);
        let mut server_stream = StreamRatchetState::new_server(server_keys);
        let mut c_tx = 1u64;
        let mut s_tx = 1u64;
        let mut c_rw = ReplayWindow::new();
        let mut s_rw = ReplayWindow::new();
        let now = Instant::now();

        // In-flight epoch 0 packets sent right before both peers simultaneously ratchet to epoch 1.
        let c_e0 = client_stream
            .seal_outbound(&mut rng, &mut c_tx, 0, b"c2s-e0-inflight", PaddingProfile::Balanced, 500, now)
            .unwrap();
        let s_e0 = server_stream
            .seal_outbound(&mut rng, &mut s_tx, 0, b"s2c-e0-inflight", PaddingProfile::Balanced, 500, now)
            .unwrap();

        // Both peers force-ratchet simultaneously before receiving the peer's E=1 frame!
        assert_eq!(client_stream.force_ratchet(now), 1);
        assert_eq!(server_stream.force_ratchet(now), 1);
        assert!(client_stream.ratchet_sync_pending);
        assert!(server_stream.ratchet_sync_pending);

        let c_e1 = client_stream
            .seal_outbound(&mut rng, &mut c_tx, 0, b"c2s-e1-crossed", PaddingProfile::Balanced, 500, now)
            .unwrap();
        let s_e1 = server_stream
            .seal_outbound(&mut rng, &mut s_tx, 0, b"s2c-e1-crossed", PaddingProfile::Balanced, 500, now)
            .unwrap();

        // Crossed E=1 frames arrive first -> both match Current (E=1) and clear ratchet_sync_pending!
        let (_ctr, _fl, p_s, r_s) = server_stream
            .open_inbound(&mut s_rw, &c_e1, 500, 1, now)
            .unwrap();
        assert_eq!(p_s, b"c2s-e1-crossed");
        assert!(!r_s);
        assert!(!server_stream.ratchet_sync_pending);

        let (_ctr, _fl, p_c, r_c) = client_stream
            .open_inbound(&mut c_rw, &s_e1, 500, 1, now)
            .unwrap();
        assert_eq!(p_c, b"s2c-e1-crossed");
        assert!(!r_c);
        assert!(!client_stream.ratchet_sync_pending);

        // Delayed E=0 frames arrive 50ms later -> both decrypt via E-1 grace window with zero loss!
        let (_ctr0_s, _, p0_s, _) = server_stream
            .open_inbound(&mut s_rw, &c_e0, 500, 1, now + Duration::from_millis(50))
            .unwrap();
        let (_ctr0_c, _, p0_c, _) = client_stream
            .open_inbound(&mut c_rw, &s_e0, 500, 1, now + Duration::from_millis(50))
            .unwrap();
        assert_eq!(p0_s, b"c2s-e0-inflight");
        assert_eq!(p0_c, b"s2c-e0-inflight");
    }

    #[test]
    fn faz_a_sharded_session_table_parallel_uplink_downlink_ratchet_and_epoch_tick() {
        use std::sync::Arc;

        let table = Arc::new(ShardedSessionTable::new(128, DEFAULT_IDLE_TIMEOUT));
        let mut clients = Vec::with_capacity(32);
        for i in 0..32u64 {
            let (ckeys, skeys) = make_session_key_pair();
            let id = i + 1;
            let addr: SocketAddr = format!("198.51.100.{}:{}", (i % 200) + 1, 40_000 + i)
                .parse()
                .unwrap();
            let lease = IpLease {
                ipv4: Ipv4Addr::new(10, 66, 0, (i as u8) + 2),
                ipv6: Ipv6Addr::new(0xfd70, 0, 0, 0, 0, 0, 0, (i as u16) + 2),
            };
            table
                .insert_with_id_and_lease_detailed(
                    id,
                    skeys,
                    addr,
                    1,
                    PaddingProfile::Balanced,
                    lease,
                    700,
                    0,
                )
                .unwrap();
            clients.push((id, addr, ckeys));
        }
        assert_eq!(table.len(), 32);

        let mut handles = Vec::new();
        while !clients.is_empty() {
            let split_at = clients.len().min(8);
            let mut chunk_vec: Vec<_> = clients.drain(..split_at).collect();
            let tbl = Arc::clone(&table);
            handles.push(std::thread::spawn(move || {
                let mut rng = OsRng;
                for step in 1..=16u64 {
                    let epoch = 700 + (step / 6);
                    for (id, addr, ckeys) in &mut chunk_vec {
                        if step == 9 {
                            ckeys.ratchet_forward();
                        }
                        let sid = ckeys.rotating_sid(epoch);
                        let pkt = seal_transport_packet(
                            &mut rng,
                            &ckeys.tx_c2s,
                            &ckeys.hp_key,
                            &sid,
                            step,
                            0,
                            b"parallel-shard-payload",
                            PaddingProfile::Balanced,
                        )
                        .unwrap();
                        let (dec, _, _, echo) = tbl
                            .process_client_packet_with_replies_for_shell(
                                *addr, 1, &pkt, epoch, 5, true,
                            )
                            .unwrap();
                        assert_eq!(dec.session_id, *id);
                        assert_eq!(dec.payload, b"parallel-shard-payload");
                        let (_peer, _sh, _dcid, s2c_wire) = echo.unwrap();
                        let wire_sid: [u8; 8] = s2c_wire[..8].try_into().unwrap();
                        assert!(
                            [epoch, epoch + 1, epoch + 2]
                                .into_iter()
                                .any(|e| ckeys.rotating_sid(e) == wire_sid),
                            "unexpected s2c rotating_sid across concurrent epoch boundary"
                        );
                        let (_ctr, _fl, pt) = open_transport_packet(
                            &ckeys.tx_s2c,
                            &ckeys.hp_key,
                            &wire_sid,
                            &s2c_wire,
                        )
                        .unwrap();
                        assert_eq!(pt, b"parallel-shard-payload");
                    }
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(table.lock().unwrap().len(), 32);
        for id in 1..=32u64 {
            assert!(table.remove_session(id));
        }
        assert_eq!(table.len(), 0);
    }
}
