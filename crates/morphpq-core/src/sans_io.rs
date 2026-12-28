// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `#![no_std]` Zero-Tokio Event-Driven `Sans-I/O` Protocol State Machine (`Faz R`).
//!
//! Designed for Tier-1 OEM integrations (`lightway-core`-class C/C++ daemons, iOS
//! `NEPacketTunnelProvider` `< 15 MB` Jetsam extensions, Android native `VpnService`,
//! router firmwares, and kernel-bypass DPDK/XDP/io_uring data planes):
//! - **Zero runtime threads, zero OS sockets, zero timers, `#![forbid(unsafe_code)]`, `#![no_std]` + `alloc`.**
//! - Caller drives raw byte slices (`PacketArena` or C/Swift/Kotlin buffers) and monotonic `now_ms`
//!   timestamps into [`SansIoClient`] and [`SansIoServerSession`].
//! - Full `MorphPQ-Suite-1` feature parity: `1-RTT` `X25519 + ML-KEM-1024` fragmented handshake
//!   (out-of-order `[1, 0]` reassembly + stateless `CookieReply` retry), `O(1)` `rotating_sid`
//!   `[-1, 0, +1]` clock-skew dispatch across `{E, E-1 (10s grace), E+1}` PFS ratchet epochs with
//!   strictly `1` AEAD attempt, `2048`-bit `ReplayWindow`, `RFC 9000` `PATH_CHALLENGE`/`PATH_RESPONSE`
//!   roaming with `3x` anti-amplification budget, `BurstShaper` DAITA chaff timer scheduling, and
//!   live zero-loss in-band `PQ-PCS` asymmetric rekeying.

use crate::{
    fragment_handshake_with_rng, open_transport_packet_in_place, parse_handshake_fragment,
    rotating_sid_from_key, seal_transport_packet_into, seal_transport_packet_into_exact,
    AuthPayload, BurstShaper, ClientHandshake, ClientPqRekey, MorphError, PaddingProfile,
    ReplayWindow, ServerMeta, ServerPqRekeyResponder, ServerPublicBundle, SessionKeys,
    ShaperConfig, ShaperMode, CLIENT_FRAG_COUNT, FRAME_FLAG_CHAFF, FRAME_FLAG_KEEPALIVE,
    FRAME_FLAG_PATH_CHALLENGE, FRAME_FLAG_PATH_RESPONSE, FRAME_FLAG_PQ_REKEY,
    FRAME_FLAG_RATCHET_SYNC, MTU_SAFE_PAD_CEILING, PATH_TOKEN_LEN, PQ_REKEY_FRAME_LEN,
    SERVER_FRAG_COUNT, SERVER_HELLO_LEN, WIRE_CLIENT_FRAG, WIRE_SERVER_FRAG,
};
use alloc::vec::Vec;
use rand_core::{CryptoRng, RngCore};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Periodic symmetric PFS ratchet interval in milliseconds (`120 s`).
pub const SANS_IO_RATCHET_INTERVAL_MS: u64 = 120_000;
/// Periodic symmetric PFS ratchet transfer volume threshold (`512 MiB`).
pub const SANS_IO_RATCHET_BYTES_LIMIT: u64 = 512 * 1024 * 1024;
/// Out-of-order `E-1` symmetric ratchet RX grace window (`10 s`).
pub const SANS_IO_PREV_RATCHET_GRACE_MS: u64 = 10_000;
/// Default tunnel keepalive cadence (`25 s`).
pub const SANS_IO_DEFAULT_KEEPALIVE_MS: u64 = 25_000;
/// RFC 9000 §8.1 `3x` anti-amplification factor enforced on unvalidated roamed server paths.
pub const SANS_IO_ROAM_AMPLIFICATION_FACTOR: u64 = 3;

#[derive(Zeroize, ZeroizeOnDrop)]
struct SansIoPrevRatchet {
    rx_key: [u8; 32],
    hp_key: [u8; 32],
    sid_key: [u8; 32],
    expires_at_ms: u64,
}

impl SansIoPrevRatchet {
    fn capture(keys: &SessionKeys, is_server: bool, now_ms: u64) -> Self {
        let rx_key = if is_server { keys.tx_c2s } else { keys.tx_s2c };
        Self {
            rx_key,
            hp_key: keys.hp_key,
            sid_key: *keys.sid_key(),
            expires_at_ms: now_ms.saturating_add(SANS_IO_PREV_RATCHET_GRACE_MS),
        }
    }

    #[inline]
    const fn is_expired(&self, now_ms: u64) -> bool {
        now_ms >= self.expires_at_ms
    }
}

fn match_sid_window_no_std(
    sid_key: &[u8; 32],
    sid_epoch: u64,
    incoming_sid: &[u8; 8],
) -> Option<[u8; 8]> {
    let candidates = if sid_epoch == 0 {
        [0, 1, 0]
    } else {
        [sid_epoch - 1, sid_epoch, sid_epoch.saturating_add(1)]
    };
    let count = if sid_epoch == 0 { 2 } else { 3 };
    for &ep in &candidates[..count] {
        let cand = rotating_sid_from_key(sid_key, ep);
        if cand.ct_eq(incoming_sid).unwrap_u8() == 1 {
            return Some(cand);
        }
    }
    None
}

/// Outcome of feeding a `WIRE_SERVER_FRAG` handshake frame into [`SansIoClient::ingest_handshake_frame`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SansIoHandshakeOutcome {
    /// Fragment verified and stored; waiting for remaining `ServerHello` fragment(s).
    NeedMoreFragments { received_mask: u8 },
    /// `1-RTT` `X25519 + ML-KEM-1024` handshake finalized; tunnel is ready for 1-RTT L3 traffic.
    Established(ServerMeta),
}

/// Zero-copy event emitted by [`SansIoClient::decapsulate_in_place`] or [`SansIoServerSession::decapsulate_uplink_in_place`].
#[derive(Debug, PartialEq, Eq)]
pub enum SansIoDecapEvent<'a> {
    /// Authenticated inner L3 IPv4/IPv6 packet decrypted in place inside `packet_buf`.
    L3Packet { flags: u8, payload: &'a mut [u8] },
    /// Absorbed `FRAME_FLAG_CHAFF` cover frame or empty `FRAME_FLAG_KEEPALIVE`.
    AbsorbedCover,
    /// Peer challenged our migrated path; an encrypted `FRAME_FLAG_PATH_RESPONSE` of `wire_len` bytes
    /// has been sealed into `control_reply_buf` and MUST be transmitted back to the peer.
    ControlReply { wire_len: usize },
    /// Peer echoed our `PATH_CHALLENGE` token, completing RFC 9000 §8.2 path validation.
    PathValidated,
    /// First of two in-band `PQ-PCS` rekey micro-fragments ingested.
    PqRekeyProgress,
    /// In-band `X25519 + ML-KEM-1024` `PQ-PCS` rekey completed! On [`SansIoServerSession`],
    /// `server_replies` contains the `2` encrypted `PQ_REKEY_KIND_RESP` transport packets sealed
    /// under epoch `E` right before transitioning to healed epoch `E+1` (`[DISC-18]`).
    PqRekeyCompleted {
        new_ratchet_epoch: u64,
        server_replies: Option<[Vec<u8>; 2]>,
    },
}

struct SansIoDataPlane {
    is_server: bool,
    keys: SessionKeys,
    prev_ratchet: Option<SansIoPrevRatchet>,
    last_ratchet_ms: u64,
    bytes_since_ratchet: u64,
    ratchet_sync_pending: bool,
    tx_counter: u64,
    rx_replay: ReplayWindow,
    profile: PaddingProfile,
    shaper: BurstShaper,
    created_at_ms: u64,
    last_tx_ms: u64,
    last_rx_ms: u64,
    keepalive_ms: u64,
    pending_path_token: Option<[u8; PATH_TOKEN_LEN]>,
    path_validated_count: u64,
    roam_unvalidated: bool,
    roam_challenge: [u8; PATH_TOKEN_LEN],
    roam_rx_bytes: u64,
    roam_tx_bytes: u64,
    next_pq_rekey_id: u32,
    active_client_rekey: Option<ClientPqRekey>,
    server_rekey: ServerPqRekeyResponder,
}

impl SansIoDataPlane {
    fn new(
        is_server: bool,
        keys: SessionKeys,
        profile: PaddingProfile,
        shaper_mode: ShaperMode,
        keepalive_sec: u16,
        now_ms: u64,
    ) -> Self {
        let seed = keys.derive_shaper_seed(!is_server);
        let keepalive_ms = if keepalive_sec == 0 {
            0
        } else {
            u64::from(keepalive_sec).saturating_mul(1_000)
        };
        Self {
            is_server,
            keys,
            prev_ratchet: None,
            last_ratchet_ms: now_ms,
            bytes_since_ratchet: 0,
            ratchet_sync_pending: false,
            tx_counter: 0,
            rx_replay: ReplayWindow::new(),
            profile,
            shaper: BurstShaper::new(seed, ShaperConfig::for_mode(shaper_mode), 0),
            created_at_ms: now_ms,
            last_tx_ms: now_ms,
            last_rx_ms: now_ms,
            keepalive_ms,
            pending_path_token: None,
            path_validated_count: 0,
            roam_unvalidated: false,
            roam_challenge: [0u8; PATH_TOKEN_LEN],
            roam_rx_bytes: 0,
            roam_tx_bytes: 0,
            next_pq_rekey_id: 1,
            active_client_rekey: None,
            server_rekey: ServerPqRekeyResponder::new(),
        }
    }

    #[inline]
    fn rel_us(&self, now_ms: u64) -> u64 {
        now_ms.saturating_sub(self.created_at_ms).saturating_mul(1_000)
    }

    fn scrub_expired_prev(&mut self, now_ms: u64) {
        if self
            .prev_ratchet
            .as_ref()
            .is_some_and(|p| p.is_expired(now_ms))
        {
            self.prev_ratchet = None;
        }
    }

    fn maybe_ratchet_tx(&mut self, now_ms: u64) {
        self.scrub_expired_prev(now_ms);
        if self.ratchet_sync_pending {
            return;
        }
        let time_due = now_ms.saturating_sub(self.last_ratchet_ms) >= SANS_IO_RATCHET_INTERVAL_MS;
        let bytes_due = self.bytes_since_ratchet >= SANS_IO_RATCHET_BYTES_LIMIT;
        if time_due || bytes_due {
            self.prev_ratchet = Some(SansIoPrevRatchet::capture(
                &self.keys,
                self.is_server,
                now_ms,
            ));
            self.keys.ratchet_forward();
            self.bytes_since_ratchet = 0;
            self.last_ratchet_ms = now_ms;
            self.ratchet_sync_pending = true;
        }
    }

    #[inline]
    fn tx_key(&self) -> &[u8; 32] {
        if self.is_server {
            &self.keys.tx_s2c
        } else {
            &self.keys.tx_c2s
        }
    }

    #[inline]
    fn rx_key(&self) -> &[u8; 32] {
        if self.is_server {
            &self.keys.tx_c2s
        } else {
            &self.keys.tx_s2c
        }
    }
    fn encapsulate_into(
        &mut self,
        inner_l3: &[u8],
        frame_flags: u8,
        exact_target_len: Option<usize>,
        sid_epoch: u64,
        now_ms: u64,
        out_buf: &mut [u8],
    ) -> Result<usize, MorphError> {
        if self.is_server && self.roam_unvalidated {
            let budget = self
                .roam_rx_bytes
                .saturating_mul(SANS_IO_ROAM_AMPLIFICATION_FACTOR);
            let min_wire = (inner_l3.len() as u64).saturating_add(35);
            if self.roam_tx_bytes.saturating_add(min_wire) > budget {
                return Err(MorphError::SilentDrop);
            }
        }

        self.maybe_ratchet_tx(now_ms);
        let out_flags = if self.ratchet_sync_pending {
            frame_flags | FRAME_FLAG_RATCHET_SYNC
        } else {
            frame_flags
        };
        let sid = self.keys.rotating_sid(sid_epoch);
        let counter = self.tx_counter;
        let next_counter = counter.checked_add(1).ok_or(MorphError::CryptoFailure)?;
        let tx_key = *self.tx_key();
        let hp_key = self.keys.hp_key;

        let is_path_ctrl =
            (frame_flags & (FRAME_FLAG_PATH_CHALLENGE | FRAME_FLAG_PATH_RESPONSE)) != 0;
        let active_profile = if self.is_server && self.roam_unvalidated && is_path_ctrl {
            PaddingProfile::Gaming
        } else {
            self.profile
        };

        let mut wire_len = match exact_target_len {
            Some(tlen) => seal_transport_packet_into_exact(
                &tx_key,
                &hp_key,
                &sid,
                counter,
                out_flags,
                inner_l3,
                tlen,
                out_buf,
            )?,
            None => seal_transport_packet_into(
                &tx_key,
                &hp_key,
                &sid,
                counter,
                out_flags,
                inner_l3,
                active_profile,
                out_buf,
            )?,
        };

        if self.is_server && self.roam_unvalidated {
            let budget = self
                .roam_rx_bytes
                .saturating_mul(SANS_IO_ROAM_AMPLIFICATION_FACTOR);
            if self.roam_tx_bytes.saturating_add(wire_len as u64) > budget
                && exact_target_len.is_none()
                && active_profile != PaddingProfile::Gaming
            {
                wire_len = seal_transport_packet_into(
                    &tx_key,
                    &hp_key,
                    &sid,
                    counter,
                    out_flags,
                    inner_l3,
                    PaddingProfile::Gaming,
                    out_buf,
                )?;
            }
            if self.roam_tx_bytes.saturating_add(wire_len as u64) > budget {
                return Err(MorphError::SilentDrop);
            }
            self.roam_tx_bytes = self.roam_tx_bytes.saturating_add(wire_len as u64);
        }

        self.tx_counter = next_counter;
        self.last_tx_ms = now_ms;
        self.bytes_since_ratchet = self.bytes_since_ratchet.saturating_add(wire_len as u64);

        let is_cover_or_ctrl = (frame_flags
            & (FRAME_FLAG_CHAFF
                | FRAME_FLAG_KEEPALIVE
                | FRAME_FLAG_PATH_CHALLENGE
                | FRAME_FLAG_PATH_RESPONSE
                | FRAME_FLAG_PQ_REKEY))
            != 0;
        if !is_cover_or_ctrl {
            let rel = self.rel_us(now_ms);
            let _ = self
                .shaper
                .on_real_tx(inner_l3.len(), rel, self.roam_unvalidated);
        }
        Ok(wire_len)
    }

    fn decrypt_one_in_place(
        &mut self,
        packet_buf: &mut [u8],
        sid_epoch: u64,
        now_ms: u64,
    ) -> Result<(u8, usize), MorphError> {
        let raw_len = packet_buf.len();
        if raw_len < 8 {
            return Err(MorphError::SilentDrop);
        }
        self.scrub_expired_prev(now_ms);

        let mut incoming_sid = [0u8; 8];
        incoming_sid.copy_from_slice(&packet_buf[..8]);

        if let Some(matched) = match_sid_window_no_std(self.keys.sid_key(), sid_epoch, &incoming_sid)
        {
            let rx_key = *self.rx_key();
            let hp_key = self.keys.hp_key;
            let (_ctr, flags, inner) = open_transport_packet_in_place(
                &rx_key,
                &hp_key,
                &matched,
                packet_buf,
                Some(&mut self.rx_replay),
            )?;
            let inner_len = inner.len();
            self.ratchet_sync_pending = false;
            self.bytes_since_ratchet = self.bytes_since_ratchet.saturating_add(raw_len as u64);
            self.last_rx_ms = now_ms;
            return Ok((flags, inner_len));
        }

        if let Some(prev) = self.prev_ratchet.as_ref() {
            if let Some(matched) = match_sid_window_no_std(&prev.sid_key, sid_epoch, &incoming_sid) {
                let prev_rx = prev.rx_key;
                let prev_hp = prev.hp_key;
                let (_ctr, flags, inner) = open_transport_packet_in_place(
                    &prev_rx,
                    &prev_hp,
                    &matched,
                    packet_buf,
                    Some(&mut self.rx_replay),
                )?;
                let inner_len = inner.len();
                self.bytes_since_ratchet = self.bytes_since_ratchet.saturating_add(raw_len as u64);
                self.last_rx_ms = now_ms;
                return Ok((flags, inner_len));
            }
        }

        let next = self.keys.peek_next_ratchet();
        if let Some(matched) = match_sid_window_no_std(&next.sid_key, sid_epoch, &incoming_sid) {
            let next_rx = if self.is_server {
                *next.tx_c2s
            } else {
                *next.tx_s2c
            };
            let (_ctr, flags, inner) = open_transport_packet_in_place(
                &next_rx,
                &next.hp_key,
                &matched,
                packet_buf,
                Some(&mut self.rx_replay),
            )?;
            let inner_len = inner.len();
            self.prev_ratchet = Some(SansIoPrevRatchet::capture(
                &self.keys,
                self.is_server,
                now_ms,
            ));
            self.keys.ratchet_forward();
            self.bytes_since_ratchet = raw_len as u64;
            self.last_ratchet_ms = now_ms;
            self.ratchet_sync_pending = false;
            self.last_rx_ms = now_ms;
            return Ok((flags, inner_len));
        }

        Err(MorphError::SilentDrop)
    }

    fn apply_pq_rekey(
        &mut self,
        rekey_id: u32,
        ss_hybrid: &[u8; 64],
        transcript_bind: &[u8; 32],
        now_ms: u64,
    ) {
        self.prev_ratchet = Some(SansIoPrevRatchet::capture(
            &self.keys,
            self.is_server,
            now_ms,
        ));
        self.keys
            .inject_pq_rekey(rekey_id, ss_hybrid, transcript_bind);
        self.bytes_since_ratchet = 0;
        self.last_ratchet_ms = now_ms;
        self.ratchet_sync_pending = false;
        let current_mode = self.shaper.mode();
        let rel = self.rel_us(now_ms);
        self.shaper = BurstShaper::new(
            self.keys.derive_shaper_seed(!self.is_server),
            ShaperConfig::for_mode(current_mode),
            rel,
        );
    }

    fn poll_timeout_ms(&self, now_ms: u64) -> Option<u64> {
        let mut earliest: Option<u64> = None;
        if self.shaper.mode() != ShaperMode::Off && !self.roam_unvalidated {
            if let Some(deadline_rel_us) = self.shaper.next_deadline_us() {
                let due_ms = self
                    .created_at_ms
                    .saturating_add(deadline_rel_us.div_ceil(1_000));
                earliest = Some(due_ms.max(now_ms));
            }
        }
        if !self.is_server && self.keepalive_ms > 0 {
            let ka_due = self.last_tx_ms.saturating_add(self.keepalive_ms);
            earliest = Some(match earliest {
                Some(cur) => cur.min(ka_due),
                None => ka_due,
            });
        }
        earliest
    }

    fn handle_timeout_into(
        &mut self,
        sid_epoch: u64,
        now_ms: u64,
        out_buf: &mut [u8],
    ) -> Result<Option<usize>, MorphError> {
        if self.shaper.mode() != ShaperMode::Off && !self.roam_unvalidated {
            let rel = self.rel_us(now_ms);
            if let Some(tlen) = self.shaper.poll_due(rel, false) {
                let clamped = usize::from(tlen).clamp(3, MTU_SAFE_PAD_CEILING);
                let n = self.encapsulate_into(
                    &[],
                    FRAME_FLAG_CHAFF,
                    Some(clamped),
                    sid_epoch,
                    now_ms,
                    out_buf,
                )?;
                return Ok(Some(n));
            }
        }
        if !self.is_server
            && self.keepalive_ms > 0
            && now_ms.saturating_sub(self.last_tx_ms) >= self.keepalive_ms
        {
            let n = self.encapsulate_into(
                &[],
                FRAME_FLAG_KEEPALIVE,
                None,
                sid_epoch,
                now_ms,
                out_buf,
            )?;
            return Ok(Some(n));
        }
        Ok(None)
    }
}

struct PendingClientHandshake {
    bundle: ServerPublicBundle,
    psk: Option<Zeroizing<[u8; 32]>>,
    expected_shell: Option<u8>,
    profile: PaddingProfile,
    shaper_mode: ShaperMode,
    handshake_id: [u8; 8],
    last_ch_mac1: [u8; 16],
    hs: ClientHandshake,
    sh_frags: [Option<Zeroizing<Vec<u8>>>; SERVER_FRAG_COUNT],
    received_mask: u8,
}

/// `#![no_std]` Zero-Tokio Event-Driven Client Protocol State Machine (`Faz R`).
pub struct SansIoClient {
    pending: Option<PendingClientHandshake>,
    dp: Option<SansIoDataPlane>,
    meta: Option<ServerMeta>,
}

impl SansIoClient {
    /// Initiate a `1-RTT` `X25519 + ML-KEM-1024` handshake and return the `3` masked `WIRE_CLIENT_FRAG`
    /// frames ready to be wrapped in `Shell 0..3` and transmitted over the caller's socket.
    #[allow(clippy::too_many_arguments)]
    pub fn initiate<R: RngCore + CryptoRng>(
        rng: &mut R,
        server_bundle: ServerPublicBundle,
        auth: AuthPayload,
        psk: Option<&[u8; 32]>,
        expected_shell: Option<u8>,
        profile: PaddingProfile,
        shaper_mode: ShaperMode,
    ) -> Result<(Self, [Vec<u8>; CLIENT_FRAG_COUNT]), MorphError> {
        let (hs, ch_bytes) =
            ClientHandshake::initiate(rng, server_bundle.clone(), auth, psk, None)?;
        let mut hid = [0u8; 8];
        hid.copy_from_slice(&ch_bytes[4..12]);
        let mut ch_mac1 = [0u8; 16];
        ch_mac1.copy_from_slice(
            &ch_bytes[crate::CLIENT_HELLO_LEN - 32..crate::CLIENT_HELLO_LEN - 16],
        );
        let mut vec_frags = fragment_handshake_with_rng(
            rng,
            &server_bundle,
            WIRE_CLIENT_FRAG,
            &hid,
            &ch_bytes,
            CLIENT_FRAG_COUNT,
        )?;
        let f2 = vec_frags.pop().ok_or(MorphError::FragmentMismatch)?;
        let f1 = vec_frags.pop().ok_or(MorphError::FragmentMismatch)?;
        let f0 = vec_frags.pop().ok_or(MorphError::FragmentMismatch)?;
        let psk_copy = psk.map(|k| Zeroizing::new(*k));

        Ok((
            Self {
                pending: Some(PendingClientHandshake {
                    bundle: server_bundle,
                    psk: psk_copy,
                    expected_shell,
                    profile,
                    shaper_mode,
                    handshake_id: hid,
                    last_ch_mac1: ch_mac1,
                    hs,
                    sh_frags: [None, None],
                    received_mask: 0,
                }),
                dp: None,
                meta: None,
            },
            [f0, f1, f2],
        ))
    }

    /// Return `(handshake_id, client_hello_mac1)` while awaiting `ServerHello` or `CookieReply`.
    #[inline]
    pub fn pending_handshake_id_and_mac1(&self) -> Option<([u8; 8], [u8; 16])> {
        self.pending
            .as_ref()
            .map(|p| (p.handshake_id, p.last_ch_mac1))
    }

    /// Re-initiate the `ClientHello` carrying a stateless `16-byte` server `CookieReply` (`mac2`).
    pub fn retry_with_cookie<R: RngCore + CryptoRng>(
        &mut self,
        rng: &mut R,
        auth: AuthPayload,
        cookie: &[u8; 16],
    ) -> Result<[Vec<u8>; CLIENT_FRAG_COUNT], MorphError> {
        let pend = self.pending.as_mut().ok_or(MorphError::InvalidLength)?;
        let psk_ref = pend.psk.as_deref();
        let (hs, ch_bytes) =
            ClientHandshake::initiate(rng, pend.bundle.clone(), auth, psk_ref, Some(cookie))?;
        let mut hid = [0u8; 8];
        hid.copy_from_slice(&ch_bytes[4..12]);
        let mut ch_mac1 = [0u8; 16];
        ch_mac1.copy_from_slice(
            &ch_bytes[crate::CLIENT_HELLO_LEN - 32..crate::CLIENT_HELLO_LEN - 16],
        );
        let mut vec_frags = fragment_handshake_with_rng(
            rng,
            &pend.bundle,
            WIRE_CLIENT_FRAG,
            &hid,
            &ch_bytes,
            CLIENT_FRAG_COUNT,
        )?;
        let f2 = vec_frags.pop().ok_or(MorphError::FragmentMismatch)?;
        let f1 = vec_frags.pop().ok_or(MorphError::FragmentMismatch)?;
        let f0 = vec_frags.pop().ok_or(MorphError::FragmentMismatch)?;
        pend.handshake_id = hid;
        pend.last_ch_mac1 = ch_mac1;
        pend.hs = hs;
        pend.sh_frags = [None, None];
        pend.received_mask = 0;
        Ok([f0, f1, f2])
    }

    /// Feed an unwrapped `WIRE_SERVER_FRAG` handshake frame (`[0, 1]` or out-of-order `[1, 0]`).
    pub fn ingest_handshake_frame(
        &mut self,
        frame: &[u8],
        now_ms: u64,
    ) -> Result<SansIoHandshakeOutcome, MorphError> {
        let pend = self.pending.as_mut().ok_or(MorphError::SilentDrop)?;
        let (wtype, idx, total, hid, chunk) = parse_handshake_fragment(&pend.bundle, frame)?;
        if wtype != WIRE_SERVER_FRAG
            || usize::from(total) != SERVER_FRAG_COUNT
            || usize::from(idx) >= SERVER_FRAG_COUNT
            || hid.ct_eq(&pend.handshake_id).unwrap_u8() != 1
        {
            return Err(MorphError::SilentDrop);
        }
        let slot = usize::from(idx);
        if pend.sh_frags[slot].is_none() {
            pend.sh_frags[slot] = Some(Zeroizing::new(chunk));
            pend.received_mask |= 1u8 << idx;
        }
        let full_mask = (1u8 << SERVER_FRAG_COUNT) - 1;
        if pend.received_mask != full_mask {
            return Ok(SansIoHandshakeOutcome::NeedMoreFragments {
                received_mask: pend.received_mask,
            });
        }

        let mut sh = Zeroizing::new(Vec::with_capacity(SERVER_HELLO_LEN));
        for frag in pend.sh_frags.iter().flatten() {
            sh.extend_from_slice(frag);
        }
        if sh.len() != SERVER_HELLO_LEN {
            return Err(MorphError::SilentDrop);
        }
        let (meta, keys) = match pend.expected_shell {
            Some(sh_id) => pend.hs.try_finalize_for_shell(&sh, sh_id)?,
            None => pend.hs.try_finalize(&sh)?,
        };
        let profile = pend.profile;
        let shaper_mode = pend.shaper_mode;
        self.pending = None;
        self.dp = Some(SansIoDataPlane::new(
            false,
            keys,
            profile,
            shaper_mode,
            meta.keepalive_sec,
            now_ms,
        ));
        self.meta = Some(meta.clone());
        Ok(SansIoHandshakeOutcome::Established(meta))
    }

    #[inline]
    pub const fn is_established(&self) -> bool {
        self.dp.is_some()
    }

    #[inline]
    pub const fn server_meta(&self) -> Option<&ServerMeta> {
        self.meta.as_ref()
    }

    #[inline]
    pub fn ratchet_epoch(&self) -> Option<u64> {
        self.dp.as_ref().map(|d| d.keys.ratchet_epoch)
    }

    #[inline]
    pub fn path_validated_count(&self) -> u64 {
        self.dp.as_ref().map_or(0, |d| d.path_validated_count)
    }

    /// Live-switch padding profile & DAITA morphology mode without reconnecting.
    pub fn set_traffic_profile(&mut self, profile: PaddingProfile, shaper_mode: ShaperMode, now_ms: u64) {
        if let Some(ref mut d) = self.dp {
            d.profile = profile;
            let rel = d.rel_us(now_ms);
            d.shaper.set_mode(shaper_mode, rel);
        }
    }

    /// Zero-allocation in-place L3 packet encapsulation (`0` heap allocations, `0` `OsRng` syscalls).
    pub fn encapsulate_in_place(
        &mut self,
        inner_l3: &[u8],
        extra_flags: u8,
        sid_epoch: u64,
        now_ms: u64,
        out_buf: &mut [u8],
    ) -> Result<usize, MorphError> {
        let d = self.dp.as_mut().ok_or(MorphError::InvalidLength)?;
        d.encapsulate_into(inner_l3, extra_flags, None, sid_epoch, now_ms, out_buf)
    }

    /// Zero-allocation in-place wire packet authentication, replay check, and decapsulation.
    pub fn decapsulate_in_place<'a>(
        &mut self,
        packet_buf: &'a mut [u8],
        sid_epoch: u64,
        now_ms: u64,
        control_reply_buf: Option<&mut [u8]>,
    ) -> Result<SansIoDecapEvent<'a>, MorphError> {
        let d = self.dp.as_mut().ok_or(MorphError::InvalidLength)?;
        let (flags, inner_len) = d.decrypt_one_in_place(packet_buf, sid_epoch, now_ms)?;
        let payload = &packet_buf[19..19 + inner_len];

        if (flags & FRAME_FLAG_PQ_REKEY) != 0 {
            if inner_len != PQ_REKEY_FRAME_LEN {
                return Err(MorphError::SilentDrop);
            }
            let Some(mut active) = d.active_client_rekey.take() else {
                return Err(MorphError::SilentDrop);
            };
            let rid = active.rekey_id();
            match active.ingest_resp_frag(payload) {
                Ok(Some((ss_hybrid, bind))) => {
                    d.apply_pq_rekey(rid, &ss_hybrid, &bind, now_ms);
                    return Ok(SansIoDecapEvent::PqRekeyCompleted {
                        new_ratchet_epoch: d.keys.ratchet_epoch,
                        server_replies: None,
                    });
                }
                Ok(None) => {
                    d.active_client_rekey = Some(active);
                    return Ok(SansIoDecapEvent::PqRekeyProgress);
                }
                Err(e) => {
                    d.active_client_rekey = Some(active);
                    return Err(e);
                }
            }
        }
        if (flags & FRAME_FLAG_CHAFF) != 0
            || ((flags & FRAME_FLAG_KEEPALIVE) != 0 && inner_len == 0)
        {
            return Ok(SansIoDecapEvent::AbsorbedCover);
        }
        if (flags & FRAME_FLAG_PATH_CHALLENGE) != 0 && inner_len == PATH_TOKEN_LEN {
            let mut tok = [0u8; PATH_TOKEN_LEN];
            tok.copy_from_slice(payload);
            if let Some(reply_buf) = control_reply_buf {
                let n = d.encapsulate_into(
                    &tok,
                    FRAME_FLAG_PATH_RESPONSE,
                    None,
                    sid_epoch,
                    now_ms,
                    reply_buf,
                )?;
                return Ok(SansIoDecapEvent::ControlReply { wire_len: n });
            }
            return Ok(SansIoDecapEvent::AbsorbedCover);
        }
        if (flags & FRAME_FLAG_PATH_RESPONSE) != 0 && inner_len == PATH_TOKEN_LEN {
            if let Some(expected) = d.pending_path_token {
                if payload.ct_eq(&expected).unwrap_u8() == 1 {
                    d.pending_path_token = None;
                    d.path_validated_count = d.path_validated_count.saturating_add(1);
                    return Ok(SansIoDecapEvent::PathValidated);
                }
            }
            return Ok(SansIoDecapEvent::AbsorbedCover);
        }

        let rel = d.rel_us(now_ms);
        d.shaper.on_real_rx(inner_len, rel);
        Ok(SansIoDecapEvent::L3Packet {
            flags,
            payload: &mut packet_buf[19..19 + inner_len],
        })
    }

    /// Return the next monotonic timer deadline (`ms`) for DAITA chaff or keepalive emission.
    pub fn poll_timeout_ms(&self, now_ms: u64) -> Option<u64> {
        self.dp.as_ref().and_then(|d| d.poll_timeout_ms(now_ms))
    }

    /// Drive due timer actions (`FRAME_FLAG_CHAFF` or `FRAME_FLAG_KEEPALIVE`) directly into `out_buf`.
    pub fn handle_timeout_into(
        &mut self,
        sid_epoch: u64,
        now_ms: u64,
        out_buf: &mut [u8],
    ) -> Result<Option<usize>, MorphError> {
        let d = self.dp.as_mut().ok_or(MorphError::InvalidLength)?;
        d.handle_timeout_into(sid_epoch, now_ms, out_buf)
    }

    /// Emit an RFC 9000 §8.2 `MTU_SAFE_PAD_CEILING` (`1,180 B` inner) `FRAME_FLAG_PATH_CHALLENGE`
    /// roaming probe directly into `out_buf` upon Wi-Fi <-> 5G interface migration.
    pub fn initiate_roam_probe_into<R: RngCore + CryptoRng>(
        &mut self,
        rng: &mut R,
        sid_epoch: u64,
        now_ms: u64,
        out_buf: &mut [u8],
    ) -> Result<usize, MorphError> {
        let d = self.dp.as_mut().ok_or(MorphError::InvalidLength)?;
        let mut tok = [0u8; PATH_TOKEN_LEN];
        rng.fill_bytes(&mut tok);
        d.pending_path_token = Some(tok);
        d.encapsulate_into(
            &tok,
            FRAME_FLAG_PATH_CHALLENGE,
            Some(MTU_SAFE_PAD_CEILING),
            sid_epoch,
            now_ms,
            out_buf,
        )
    }

    /// Initiate a zero-loss in-band `X25519 + ML-KEM-1024` `PQ-PCS` asymmetric rekey, returning
    /// the `2` encrypted `FRAME_FLAG_PQ_REKEY` transport packets ready for transmission.
    pub fn initiate_pq_rekey<R: RngCore + CryptoRng>(
        &mut self,
        rng: &mut R,
        sid_epoch: u64,
        now_ms: u64,
    ) -> Result<([Vec<u8>; 2], u32), MorphError> {
        let d = self.dp.as_mut().ok_or(MorphError::InvalidLength)?;
        let rid = d.next_pq_rekey_id;
        if rid == 0 {
            return Err(MorphError::CryptoFailure);
        }
        d.next_pq_rekey_id = rid.wrapping_add(1);
        let (rekey, raw_frags) = ClientPqRekey::initiate(rng, rid)?;
        d.active_client_rekey = Some(rekey);
        let mut sealed = [alloc::vec![0u8; 1_280], alloc::vec![0u8; 1_280]];
        for (i, frag) in raw_frags.iter().enumerate() {
            let n = d.encapsulate_into(
                frag,
                FRAME_FLAG_PQ_REKEY,
                None,
                sid_epoch,
                now_ms,
                &mut sealed[i],
            )?;
            sealed[i].truncate(n);
        }
        Ok((sealed, rid))
    }
}

/// `#![no_std]` Zero-Tokio Event-Driven Server Session State Machine (`Faz R`).
///
/// Built for kernel-bypass DPDK / XDP / `io_uring` gateways and C/C++ OEM server engines:
/// enforces RFC 9000 `3x` anti-amplification roaming budgets, single-AEAD `O(1)` `rotating_sid`
/// dispatch, `2048`-bit replay protection, `BurstShaper` DAITA chaff timers, and live zero-loss
/// `X25519 + ML-KEM-1024` `PQ-PCS` asymmetric rekeying.
pub struct SansIoServerSession {
    dp: SansIoDataPlane,
}

impl SansIoServerSession {
    pub fn from_established(
        keys: SessionKeys,
        profile: PaddingProfile,
        shaper_mode: ShaperMode,
        now_ms: u64,
    ) -> Self {
        Self {
            dp: SansIoDataPlane::new(true, keys, profile, shaper_mode, 0, now_ms),
        }
    }

    #[inline]
    pub const fn ratchet_epoch(&self) -> u64 {
        self.dp.keys.ratchet_epoch
    }

    #[inline]
    pub const fn is_roam_unvalidated(&self) -> bool {
        self.dp.roam_unvalidated
    }

    /// Notify the session that an authenticated uplink packet arrived from a new outer IP:port,
    /// activating the `3x` RFC 9000 anti-amplification budget and sealing a `FRAME_FLAG_PATH_CHALLENGE`
    /// probe directly into `challenge_out_buf`.
    pub fn begin_peer_roam_validation_into<R: RngCore + CryptoRng>(
        &mut self,
        rng: &mut R,
        initial_rx_wire_bytes: usize,
        sid_epoch: u64,
        now_ms: u64,
        challenge_out_buf: &mut [u8],
    ) -> Result<usize, MorphError> {
        let mut chal = [0u8; PATH_TOKEN_LEN];
        rng.fill_bytes(&mut chal);
        self.dp.roam_unvalidated = true;
        self.dp.roam_challenge = chal;
        self.dp.roam_rx_bytes = initial_rx_wire_bytes as u64;
        self.dp.roam_tx_bytes = 0;
        self.dp.encapsulate_into(
            &chal,
            FRAME_FLAG_PATH_CHALLENGE,
            None,
            sid_epoch,
            now_ms,
            challenge_out_buf,
        )
    }

    /// Zero-allocation in-place downlink L3 packet encapsulation (`0` heap allocs, `0` syscalls).
    pub fn encapsulate_downlink_in_place(
        &mut self,
        inner_l3: &[u8],
        extra_flags: u8,
        sid_epoch: u64,
        now_ms: u64,
        out_buf: &mut [u8],
    ) -> Result<usize, MorphError> {
        self.dp
            .encapsulate_into(inner_l3, extra_flags, None, sid_epoch, now_ms, out_buf)
    }

    /// Zero-allocation in-place uplink wire packet authentication, replay check, and decapsulation.
    pub fn decapsulate_uplink_in_place<'a, R: RngCore + CryptoRng>(
        &mut self,
        rng: &mut R,
        packet_buf: &'a mut [u8],
        sid_epoch: u64,
        now_ms: u64,
        control_reply_buf: Option<&mut [u8]>,
    ) -> Result<SansIoDecapEvent<'a>, MorphError> {
        let raw_len = packet_buf.len();
        let (flags, inner_len) = self.dp.decrypt_one_in_place(packet_buf, sid_epoch, now_ms)?;
        let payload = &packet_buf[19..19 + inner_len];

        let is_chaff = (flags & FRAME_FLAG_CHAFF) != 0;
        let is_keepalive = (flags & FRAME_FLAG_KEEPALIVE) != 0 && inner_len == 0;
        let is_pq_rekey = (flags & FRAME_FLAG_PQ_REKEY) != 0;
        let is_path_resp =
            (flags & FRAME_FLAG_PATH_RESPONSE) != 0 && inner_len == PATH_TOKEN_LEN;
        let is_path_chal =
            (flags & FRAME_FLAG_PATH_CHALLENGE) != 0 && inner_len == PATH_TOKEN_LEN;

        if self.dp.roam_unvalidated {
            if is_path_resp
                && self.dp.roam_challenge != [0u8; PATH_TOKEN_LEN]
                && payload.ct_eq(&self.dp.roam_challenge).unwrap_u8() == 1
            {
                self.dp.roam_unvalidated = false;
                self.dp.roam_challenge = [0u8; PATH_TOKEN_LEN];
                self.dp.roam_rx_bytes = 0;
                self.dp.roam_tx_bytes = 0;
                self.dp.path_validated_count = self.dp.path_validated_count.saturating_add(1);
                return Ok(SansIoDecapEvent::PathValidated);
            } else if !is_chaff && !is_keepalive && !is_pq_rekey {
                self.dp.roam_rx_bytes = self.dp.roam_rx_bytes.saturating_add(raw_len as u64);
            }
        }

        if is_pq_rekey {
            if inner_len != PQ_REKEY_FRAME_LEN || self.dp.roam_unvalidated {
                return Err(MorphError::SilentDrop);
            }
            match self.dp.server_rekey.ingest_init_frag(rng, payload)? {
                Some((rekey_id, resp_frags, ss_hybrid, bind)) => {
                    let mut replies = [alloc::vec![0u8; 1_280], alloc::vec![0u8; 1_280]];
                    for (i, rf) in resp_frags.iter().enumerate() {
                        let n = self.dp.encapsulate_into(
                            rf,
                            FRAME_FLAG_PQ_REKEY,
                            None,
                            sid_epoch,
                            now_ms,
                            &mut replies[i],
                        )?;
                        replies[i].truncate(n);
                    }
                    self.dp.apply_pq_rekey(rekey_id, &ss_hybrid, &bind, now_ms);
                    return Ok(SansIoDecapEvent::PqRekeyCompleted {
                        new_ratchet_epoch: self.dp.keys.ratchet_epoch,
                        server_replies: Some(replies),
                    });
                }
                None => return Ok(SansIoDecapEvent::PqRekeyProgress),
            }
        }

        if is_chaff || is_keepalive {
            return Ok(SansIoDecapEvent::AbsorbedCover);
        }

        if is_path_chal {
            let mut tok = [0u8; PATH_TOKEN_LEN];
            tok.copy_from_slice(payload);
            if let Some(reply_buf) = control_reply_buf {
                let n = self.dp.encapsulate_into(
                    &tok,
                    FRAME_FLAG_PATH_RESPONSE,
                    None,
                    sid_epoch,
                    now_ms,
                    reply_buf,
                )?;
                return Ok(SansIoDecapEvent::ControlReply { wire_len: n });
            }
            return Ok(SansIoDecapEvent::AbsorbedCover);
        }
        if is_path_resp {
            return Ok(SansIoDecapEvent::AbsorbedCover);
        }

        let rel = self.dp.rel_us(now_ms);
        self.dp.shaper.on_real_rx(inner_len, rel);
        Ok(SansIoDecapEvent::L3Packet {
            flags,
            payload: &mut packet_buf[19..19 + inner_len],
        })
    }

    pub fn poll_timeout_ms(&self, now_ms: u64) -> Option<u64> {
        self.dp.poll_timeout_ms(now_ms)
    }

    pub fn handle_timeout_into(
        &mut self,
        sid_epoch: u64,
        now_ms: u64,
        out_buf: &mut [u8],
    ) -> Result<Option<usize>, MorphError> {
        self.dp.handle_timeout_into(sid_epoch, now_ms, out_buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        server_respond_with_psk, verify_direct_psk, StaticServerKeypair,
        AUTH_MODE_DIRECT_PSK_MUTUAL, CLIENT_HELLO_LEN, PACKET_ARENA_SLOT_LEN,
    };
    use rand_core::OsRng;

    #[test]
    fn faz_r_sans_io_out_of_order_handshake_zero_alloc_l3_ratchet_roam_3x_and_pq_rekey() {
        let mut rng = OsRng;
        let server_kp = StaticServerKeypair::generate(&mut rng).unwrap();
        let psk = [0x77u8; 32];
        let auth = AuthPayload {
            auth_mode: AUTH_MODE_DIRECT_PSK_MUTUAL,
            epoch_id: 0,
            client_ts: 1_800_000_000,
            morph_caps: 0x01,
            credential: [0u8; 64],
            client_sender_idx: [0x12; 8],
        };

        // 1. Initiate 1-RTT client handshake with zero Tokio / zero sockets.
        let (mut client, c_frags) = SansIoClient::initiate(
            &mut rng,
            server_kp.public_bundle(),
            auth,
            Some(&psk),
            Some(0),
            PaddingProfile::Balanced,
            ShaperMode::Paranoid,
        )
        .unwrap();
        assert!(!client.is_established());

        // Reassemble client fragments out of order `[2, 0, 1]` on server side.
        let mut ch_parts: [Option<Vec<u8>>; CLIENT_FRAG_COUNT] = [None, None, None];
        let mut hid = [0u8; 8];
        for &order in &[2usize, 0, 1] {
            let (wt, idx, tot, h, chunk) =
                parse_handshake_fragment(&server_kp.public_bundle(), &c_frags[order]).unwrap();
            assert_eq!(wt, WIRE_CLIENT_FRAG);
            assert_eq!(usize::from(tot), CLIENT_FRAG_COUNT);
            hid = h;
            ch_parts[usize::from(idx)] = Some(chunk);
        }
        let mut ch = Vec::with_capacity(CLIENT_HELLO_LEN);
        for p in ch_parts.into_iter().flatten() {
            ch.extend_from_slice(&p);
        }

        let meta_cfg = ServerMeta {
            server_session_id: [0x99; 8],
            assigned_tun_v4: [10, 66, 9, 2],
            assigned_tun_v6: [0xfd, 0x70, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            keepalive_sec: 25,
            active_shell: 0,
            padding_profile: PaddingProfile::Balanced,
            rekey_mb: 512,
        };
        let (_rx_auth, _m, sh_bytes, server_keys) =
            server_respond_with_psk(&mut rng, &server_kp, &ch, Some(&psk), |a, h3| {
                verify_direct_psk(&psk, a, h3)?;
                Ok(meta_cfg.clone())
            })
            .unwrap();
        let mut server = SansIoServerSession::from_established(
            server_keys,
            PaddingProfile::Balanced,
            ShaperMode::Paranoid,
            1_000,
        );

        let s_frags = fragment_handshake_with_rng(
            &mut rng,
            &server_kp.public_bundle(),
            WIRE_SERVER_FRAG,
            &hid,
            &sh_bytes,
            SERVER_FRAG_COUNT,
        )
        .unwrap();

        // Deliver ServerHello fragments out of order `[1, 0]`.
        assert_eq!(
            client.ingest_handshake_frame(&s_frags[1], 1_005).unwrap(),
            SansIoHandshakeOutcome::NeedMoreFragments { received_mask: 0x02 }
        );
        assert_eq!(
            client.ingest_handshake_frame(&s_frags[0], 1_010).unwrap(),
            SansIoHandshakeOutcome::Established(meta_cfg)
        );
        assert!(client.is_established());

        // 2. Zero-allocation L3 uplink + downlink roundtrip inside stack buffers.
        let mut wire_buf = [0u8; PACKET_ARENA_SLOT_LEN];
        let mut ctrl_buf = [0u8; PACKET_ARENA_SLOT_LEN];
        let sample_l3 = b"ipv4-icmp-echo-sans-io-payload";
        let up_len = client
            .encapsulate_in_place(sample_l3, 0, 500, 1_020, &mut wire_buf)
            .unwrap();
        match server
            .decapsulate_uplink_in_place(&mut rng, &mut wire_buf[..up_len], 500, 1_021, None)
            .unwrap()
        {
            SansIoDecapEvent::L3Packet { payload, .. } => assert_eq!(payload, sample_l3),
            other => panic!("expected L3Packet, got {other:?}"),
        }

        // 3. Periodic 120s PFS ratchet sync across E -> E+1 with 10s E-1 grace.
        let down_len = server
            .encapsulate_downlink_in_place(b"downlink-after-125s", 0, 502, 126_500, &mut wire_buf)
            .unwrap();
        assert_eq!(server.ratchet_epoch(), 1);
        match client
            .decapsulate_in_place(&mut wire_buf[..down_len], 502, 126_505, None)
            .unwrap()
        {
            SansIoDecapEvent::L3Packet { payload, .. } => {
                assert_eq!(payload, b"downlink-after-125s")
            }
            other => panic!("expected ratcheted downlink L3Packet, got {other:?}"),
        }
        assert_eq!(client.ratchet_epoch(), Some(1));

        // 4. Server-initiated roam challenge + 3x anti-amplification budget + client PATH_RESPONSE.
        let chal_len = server
            .begin_peer_roam_validation_into(&mut rng, 120, 502, 126_600, &mut wire_buf)
            .unwrap();
        assert!(server.is_roam_unvalidated());
        // Oversized 500 B downlink exceeds 3 * 120 = 360 B budget -> MUST fail closed!
        let big_down = [0x55u8; 500];
        assert!(server
            .encapsulate_downlink_in_place(&big_down, 0, 502, 126_601, &mut ctrl_buf)
            .is_err());

        // Client decapsulates server PATH_CHALLENGE and emits encrypted PATH_RESPONSE in ctrl_buf.
        let resp_len = match client
            .decapsulate_in_place(
                &mut wire_buf[..chal_len],
                502,
                126_610,
                Some(&mut ctrl_buf),
            )
            .unwrap()
        {
            SansIoDecapEvent::ControlReply { wire_len } => wire_len,
            other => panic!("expected ControlReply, got {other:?}"),
        };
        assert_eq!(
            server
                .decapsulate_uplink_in_place(
                    &mut rng,
                    &mut ctrl_buf[..resp_len],
                    502,
                    126_615,
                    None
                )
                .unwrap(),
            SansIoDecapEvent::PathValidated
        );
        assert!(!server.is_roam_unvalidated());

        // 5. DAITA BurstShaper timer polling emits cover chaff with zero async runtime threads.
        let due_ms = client.poll_timeout_ms(126_620).expect("expected DAITA timer");
        let chaff_len = client
            .handle_timeout_into(502, due_ms + 50, &mut wire_buf)
            .unwrap()
            .expect("expected due DAITA chaff packet");
        assert_eq!(
            server
                .decapsulate_uplink_in_place(&mut rng, &mut wire_buf[..chaff_len], 502, due_ms + 55, None)
                .unwrap(),
            SansIoDecapEvent::AbsorbedCover
        );

        // 6. Live zero-loss in-band X25519 + ML-KEM-1024 PQ-PCS rekey!
        let (mut init_pkts, rid) = client.initiate_pq_rekey(&mut rng, 502, 130_000).unwrap();
        assert_eq!(rid, 1);
        assert_eq!(
            server
                .decapsulate_uplink_in_place(&mut rng, &mut init_pkts[1], 502, 130_005, None)
                .unwrap(),
            SansIoDecapEvent::PqRekeyProgress
        );
        let mut resp_pkts = match server
            .decapsulate_uplink_in_place(&mut rng, &mut init_pkts[0], 502, 130_010, None)
            .unwrap()
        {
            SansIoDecapEvent::PqRekeyCompleted {
                new_ratchet_epoch,
                server_replies: Some(replies),
            } => {
                assert_eq!(new_ratchet_epoch, 2);
                replies
            }
            other => panic!("expected server PqRekeyCompleted, got {other:?}"),
        };
        assert_eq!(
            client
                .decapsulate_in_place(&mut resp_pkts[0], 502, 130_015, None)
                .unwrap(),
            SansIoDecapEvent::PqRekeyProgress
        );
        assert_eq!(
            client
                .decapsulate_in_place(&mut resp_pkts[1], 502, 130_020, None)
                .unwrap(),
            SansIoDecapEvent::PqRekeyCompleted {
                new_ratchet_epoch: 2,
                server_replies: None,
            }
        );
        assert_eq!(client.ratchet_epoch(), Some(2));
        assert_eq!(server.ratchet_epoch(), 2);
    }
}
