// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: MIT OR Apache-2.0

//! DAITA-class & Application-Morphology Synthesis Traffic-Analysis Shield (`Faz B` + `Faz J`,
//! `#![no_std]`, `#![forbid(unsafe_code)]`, zero floating-point, zero OS syscalls).
//!
//! Goes beyond static random padding by synthesizing target application size and inter-arrival
//! envelopes (`InteractiveRtc` WebRTC SRTP cadence, `Http3AdaptiveStream` ABR burst trains, and
//! `IsochronousCells` constant-envelope quantization) bounded by a dual token-bucket + sliding
//! overhead-ratio budget (`[DISC-09]`, `[DISC-11]`).

use crate::{ZeroizingHasher, MTU_SAFE_PAD_CEILING};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Minimum inner payload target length for `FRAME_FLAG_CHAFF` cover frames (`128 B`).
pub const MIN_CHAFF_INNER_LEN: usize = 128;

/// Operating profile of the event-driven & timer-driven [`BurstShaper`] state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ShaperMode {
    /// Disabled (`0` chaff packets emitted; `100%` wire-identical to unshaped v1.0).
    Off = 0,
    /// Bandwidth-budgeted event-driven burst-tail + ACK-disguise shaping (`<= ~18%` bulk overhead).
    AdaptiveDaita = 1,
    /// High-threat burst quantization + idle micro-burst synthesis (`<= ~38%` bulk overhead).
    Paranoid = 2,
    /// WebRTC SRTP Audio/Video Conference Morphology (`20 ms` Opus `144..=248 B` + `33.3 ms` VP9/AV1 `880..=1,180 B`).
    InteractiveRtc = 3,
    /// HTTP/3 QUIC Adaptive Media & Web Stream Morphology (bimodal QPACK/ACK + `1,040..=1,180 B` `DATA` trains).
    Http3AdaptiveStream = 4,
    /// Constant-Envelope Isochronous Cell Morphology (zero size variance: every chaff cell = `1,180 B`).
    IsochronousCells = 5,
}

impl ShaperMode {
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::AdaptiveDaita,
            2 => Self::Paranoid,
            3 => Self::InteractiveRtc,
            4 => Self::Http3AdaptiveStream,
            5 => Self::IsochronousCells,
            _ => Self::Off,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::AdaptiveDaita => "adaptive",
            Self::Paranoid => "paranoid",
            Self::InteractiveRtc => "interactive-rtc",
            Self::Http3AdaptiveStream => "http3-stream",
            Self::IsochronousCells => "isochronous",
        }
    }

    pub fn parse_name(name: &str) -> Option<Self> {
        if name.eq_ignore_ascii_case("off") || name.eq_ignore_ascii_case("none") {
            Some(Self::Off)
        } else if name.eq_ignore_ascii_case("adaptive") || name.eq_ignore_ascii_case("daita") {
            Some(Self::AdaptiveDaita)
        } else if name.eq_ignore_ascii_case("paranoid") {
            Some(Self::Paranoid)
        } else if name.eq_ignore_ascii_case("interactive-rtc")
            || name.eq_ignore_ascii_case("webrtc")
            || name.eq_ignore_ascii_case("rtc")
        {
            Some(Self::InteractiveRtc)
        } else if name.eq_ignore_ascii_case("http3-stream")
            || name.eq_ignore_ascii_case("http3")
            || name.eq_ignore_ascii_case("abr")
        {
            Some(Self::Http3AdaptiveStream)
        } else if name.eq_ignore_ascii_case("isochronous")
            || name.eq_ignore_ascii_case("cells")
        {
            Some(Self::IsochronousCells)
        } else {
            None
        }
    }

    #[inline]
    pub const fn has_continuous_cadence(self) -> bool {
        matches!(
            self,
            Self::Paranoid
                | Self::InteractiveRtc
                | Self::Http3AdaptiveStream
                | Self::IsochronousCells
        )
    }
}

/// Deterministic bandwidth & timing parameters for [`BurstShaper`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShaperConfig {
    pub mode: ShaperMode,
    /// Sustained cover-traffic token refill rate (bytes/sec).
    pub refill_bytes_per_sec: u64,
    /// Maximum accumulated token-bucket burst credit (bytes).
    pub burst_capacity_bytes: u64,
    /// Guaranteed sliding-window chaff credit floor for sparse interactive flows (`[DISC-11]`).
    pub baseline_floor_bytes: u64,
    /// Maximum chaff-to-real byte percentage (`1..=200`) once `real_bytes_window` exceeds floor.
    pub max_overhead_pct: u32,
}

impl ShaperConfig {
    pub const fn off() -> Self {
        Self {
            mode: ShaperMode::Off,
            refill_bytes_per_sec: 0,
            burst_capacity_bytes: 0,
            baseline_floor_bytes: 0,
            max_overhead_pct: 0,
        }
    }

    pub const fn adaptive_daita() -> Self {
        Self {
            mode: ShaperMode::AdaptiveDaita,
            refill_bytes_per_sec: 64 * 1024,
            burst_capacity_bytes: 24 * 1024,
            baseline_floor_bytes: 8 * 1024,
            max_overhead_pct: 18,
        }
    }

    pub const fn paranoid() -> Self {
        Self {
            mode: ShaperMode::Paranoid,
            refill_bytes_per_sec: 192 * 1024,
            burst_capacity_bytes: 48 * 1024,
            baseline_floor_bytes: 24 * 1024,
            max_overhead_pct: 38,
        }
    }

    pub const fn interactive_rtc() -> Self {
        Self {
            mode: ShaperMode::InteractiveRtc,
            refill_bytes_per_sec: 128 * 1024,
            burst_capacity_bytes: 36 * 1024,
            baseline_floor_bytes: 20 * 1024,
            max_overhead_pct: 32,
        }
    }

    pub const fn http3_adaptive_stream() -> Self {
        Self {
            mode: ShaperMode::Http3AdaptiveStream,
            refill_bytes_per_sec: 160 * 1024,
            burst_capacity_bytes: 44 * 1024,
            baseline_floor_bytes: 18 * 1024,
            max_overhead_pct: 28,
        }
    }

    pub const fn isochronous_cells() -> Self {
        Self {
            mode: ShaperMode::IsochronousCells,
            refill_bytes_per_sec: 256 * 1024,
            burst_capacity_bytes: 64 * 1024,
            baseline_floor_bytes: 36 * 1024,
            max_overhead_pct: 55,
        }
    }

    pub const fn for_mode(mode: ShaperMode) -> Self {
        match mode {
            ShaperMode::Off => Self::off(),
            ShaperMode::AdaptiveDaita => Self::adaptive_daita(),
            ShaperMode::Paranoid => Self::paranoid(),
            ShaperMode::InteractiveRtc => Self::interactive_rtc(),
            ShaperMode::Http3AdaptiveStream => Self::http3_adaptive_stream(),
            ShaperMode::IsochronousCells => Self::isochronous_cells(),
        }
    }
}

/// Stack-only immediate cover-frame schedule (`0..=2` packets) returned on real TX events (`#no_std`, 0 heap alloc).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ImmediateChaff {
    pub count: u8,
    pub target_inner_lens: [u16; 2],
}

/// Event-driven and cadence-driven traffic-morphology state machine (`Faz B` + `Faz J`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct BurstShaper {
    seed: [u8; 32],
    prng_seq: u64,
    #[zeroize(skip)]
    cfg: ShaperConfig,
    token_bytes: u64,
    last_refill_us: u64,
    real_bytes_window: u64,
    chaff_bytes_window: u64,
    burst_tx_count: u32,
    last_real_tx_us: u64,
    tail_remaining: u8,
    morph_phase: u8,
    next_deadline_us: u64,
    #[zeroize(skip)]
    has_deadline: bool,
    emitted_frames: u64,
    emitted_bytes: u64,
}

impl BurstShaper {
    pub fn new(seed: [u8; 32], cfg: ShaperConfig, now_us: u64) -> Self {
        let mut s = Self {
            seed,
            prng_seq: 1,
            cfg,
            token_bytes: cfg.burst_capacity_bytes,
            last_refill_us: now_us,
            real_bytes_window: 0,
            chaff_bytes_window: 0,
            burst_tx_count: 0,
            last_real_tx_us: now_us,
            tail_remaining: 0,
            morph_phase: 0,
            next_deadline_us: 0,
            has_deadline: false,
            emitted_frames: 0,
            emitted_bytes: 0,
        };
        if cfg.mode.has_continuous_cadence() {
            s.schedule_cadence_step(now_us);
        }
        s
    }

    pub const fn mode(&self) -> ShaperMode {
        self.cfg.mode
    }

    pub const fn emitted_frames(&self) -> u64 {
        self.emitted_frames
    }

    pub const fn emitted_bytes(&self) -> u64 {
        self.emitted_bytes
    }

    pub const fn next_deadline_us(&self) -> Option<u64> {
        if self.cfg.mode as u8 != 0 && self.has_deadline {
            Some(self.next_deadline_us)
        } else {
            None
        }
    }

    pub fn set_mode(&mut self, mode: ShaperMode, now_us: u64) {
        self.cfg = ShaperConfig::for_mode(mode);
        self.token_bytes = self.cfg.burst_capacity_bytes;
        self.last_refill_us = now_us;
        self.tail_remaining = 0;
        self.morph_phase = 0;
        self.has_deadline = false;
        if mode.has_continuous_cadence() {
            self.schedule_cadence_step(now_us);
        }
    }

    fn next_rand_u64(&mut self) -> u64 {
        let seq = self.prng_seq;
        self.prng_seq = self.prng_seq.wrapping_add(1);
        let mut h = ZeroizingHasher::new_keyed(&self.seed);
        h.update(b"morphpq.v1.daita.prng");
        h.update(&seq.to_le_bytes());
        let d = h.finalize();
        let b = d.as_bytes();
        u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    }

    /// Sample a profile-authentic inner frame length in `128..=MTU_SAFE_PAD_CEILING`.
    pub fn sample_chaff_len(&mut self) -> u16 {
        let r = self.next_rand_u64();
        let band = (r & 0xFF) as u32;
        let span_rand = (r >> 8) as usize;
        let len = match self.cfg.mode {
            ShaperMode::IsochronousCells => MTU_SAFE_PAD_CEILING,
            ShaperMode::InteractiveRtc => {
                // Alternate WebRTC Opus audio packet (144..=248 B) and VP9/AV1 video slice (880..=1,180 B).
                self.morph_phase = self.morph_phase.wrapping_add(1);
                if (self.morph_phase % 3) != 0 {
                    144 + (span_rand % (248 - 144 + 1))
                } else {
                    880 + (span_rand % (MTU_SAFE_PAD_CEILING - 880 + 1))
                }
            }
            ShaperMode::Http3AdaptiveStream => {
                // Bimodal HTTP/3 QPACK/ACK control (128..=224 B, ~25%) vs QUIC DATA chunk (1,040..=1,180 B, ~75%).
                if band < 64 {
                    MIN_CHAFF_INNER_LEN + (span_rand % (224 - MIN_CHAFF_INNER_LEN + 1))
                } else {
                    1_040 + (span_rand % (MTU_SAFE_PAD_CEILING - 1_040 + 1))
                }
            }
            ShaperMode::Off | ShaperMode::AdaptiveDaita | ShaperMode::Paranoid => {
                if band < 90 {
                    MIN_CHAFF_INNER_LEN + (span_rand % (384 - MIN_CHAFF_INNER_LEN))
                } else if band < 180 {
                    384 + (span_rand % (896 - 384))
                } else {
                    896 + (span_rand % (MTU_SAFE_PAD_CEILING - 896 + 1))
                }
            }
        };
        len.clamp(MIN_CHAFF_INNER_LEN, MTU_SAFE_PAD_CEILING) as u16
    }

    fn schedule_cadence_step(&mut self, now_us: u64) {
        let r = self.next_rand_u64();
        let (delay_us, burst_cnt) = match self.cfg.mode {
            ShaperMode::InteractiveRtc => {
                // 20 ms Opus audio tick (+/- 2.5 ms jitter) or 33.3 ms video frame tick.
                let jitter = r % 5_000;
                if ((r >> 16) & 1) == 0 {
                    (17_500 + jitter, 1u8)
                } else {
                    (31_000 + jitter, 2u8)
                }
            }
            ShaperMode::Http3AdaptiveStream => {
                // ABR chunk train (2..=4 packets) separated by 55..=215 ms dwell gap.
                (55_000 + (r % 160_000), (2 + ((r >> 24) % 3)) as u8)
            }
            ShaperMode::IsochronousCells => {
                // Fixed 16 ms isochronous cell clock (+/- 1.5 ms anti-aliasing dither).
                (14_500 + (r % 3_000), 1u8)
            }
            _ => (85_000 + (r % 340_000), (1 + ((r >> 32) % 2)) as u8),
        };
        self.tail_remaining = burst_cnt;
        self.next_deadline_us = now_us.saturating_add(delay_us);
        self.has_deadline = true;
    }

    fn refill_and_try_spend(&mut self, wire_bytes: u64, now_us: u64) -> bool {
        if self.cfg.mode == ShaperMode::Off {
            return false;
        }
        let dt_us = now_us.saturating_sub(self.last_refill_us);
        if dt_us > 0 {
            let added = (u128::from(dt_us) * u128::from(self.cfg.refill_bytes_per_sec)) / 1_000_000;
            let added_u64 = u64::try_from(added).unwrap_or(u64::MAX);
            if added_u64 > 0 || dt_us >= 1_000_000 {
                self.token_bytes = self
                    .token_bytes
                    .saturating_add(added_u64)
                    .min(self.cfg.burst_capacity_bytes);
                self.last_refill_us = now_us;
            }
        }
        if self.token_bytes < wire_bytes {
            return false;
        }
        let allowed_window = self.cfg.baseline_floor_bytes.saturating_add(
            (self.real_bytes_window.saturating_mul(u64::from(self.cfg.max_overhead_pct))) / 100,
        );
        if self.chaff_bytes_window.saturating_add(wire_bytes) > allowed_window {
            return false;
        }
        self.token_bytes -= wire_bytes;
        self.chaff_bytes_window = self.chaff_bytes_window.saturating_add(wire_bytes);
        self.emitted_frames = self.emitted_frames.saturating_add(1);
        self.emitted_bytes = self.emitted_bytes.saturating_add(wire_bytes);
        true
    }

    fn record_real_window(&mut self, credit_bytes: u64) {
        self.real_bytes_window = self.real_bytes_window.saturating_add(credit_bytes);
        if self.real_bytes_window >= (1u64 << 32) {
            self.real_bytes_window >>= 1;
            self.chaff_bytes_window >>= 1;
        }
    }

    /// Notify shaper of an outbound real tunnel payload and optionally receive `0..=2` immediate
    /// variable-length `FRAME_FLAG_CHAFF` inner lengths to transmit in the same burst.
    pub fn on_real_tx(
        &mut self,
        real_payload_len: usize,
        now_us: u64,
        path_unvalidated: bool,
    ) -> ImmediateChaff {
        if self.cfg.mode == ShaperMode::Off {
            return ImmediateChaff::default();
        }
        self.record_real_window((real_payload_len as u64).saturating_add(35));
        if now_us.saturating_sub(self.last_real_tx_us) > 25_000 {
            self.burst_tx_count = 1;
        } else {
            self.burst_tx_count = self.burst_tx_count.saturating_add(1);
        }
        self.last_real_tx_us = now_us;

        let r = self.next_rand_u64();
        let tail_cnt = 1 + (r % 3) as u8;
        let tail_delay_us = match self.cfg.mode {
            ShaperMode::InteractiveRtc => 4_000 + ((r >> 8) % 14_000),
            ShaperMode::Http3AdaptiveStream => 1_800 + ((r >> 8) % 9_000),
            ShaperMode::IsochronousCells => 8_000 + ((r >> 8) % 8_000),
            _ => 2_500 + ((r >> 8) % 15_500),
        };
        self.tail_remaining = self.tail_remaining.max(tail_cnt);
        self.next_deadline_us = now_us.saturating_add(tail_delay_us);
        self.has_deadline = true;

        if path_unvalidated {
            return ImmediateChaff::default();
        }

        let roll = ((r >> 24) & 0xFF) as u32;
        let want_cnt: usize = if real_payload_len <= 160 {
            match self.cfg.mode {
                ShaperMode::Off => 0,
                ShaperMode::AdaptiveDaita => usize::from(roll < 192),
                ShaperMode::Paranoid | ShaperMode::IsochronousCells => 1 + usize::from(roll < 64),
                ShaperMode::InteractiveRtc => usize::from(roll < 140),
                ShaperMode::Http3AdaptiveStream => usize::from(roll < 176),
            }
        } else {
            match self.cfg.mode {
                ShaperMode::Off => 0,
                ShaperMode::AdaptiveDaita => usize::from(roll < 52),
                ShaperMode::Paranoid => usize::from(roll < 92),
                ShaperMode::InteractiveRtc => usize::from(roll < 72),
                ShaperMode::Http3AdaptiveStream => usize::from(roll < 110),
                ShaperMode::IsochronousCells => usize::from(roll < 96),
            }
        };

        let mut out = ImmediateChaff::default();
        for _ in 0..want_cnt.min(2) {
            let target_len = self.sample_chaff_len();
            if self.refill_and_try_spend(u64::from(target_len) + 32, now_us) {
                out.target_inner_lens[usize::from(out.count)] = target_len;
                out.count += 1;
            }
        }
        out
    }

    /// Notify shaper of an inbound real tunnel payload to schedule stochastic cross-directional cover.
    pub fn on_real_rx(&mut self, rx_payload_len: usize, now_us: u64) {
        if self.cfg.mode == ShaperMode::Off {
            return;
        }
        self.record_real_window(((rx_payload_len as u64).saturating_add(35)) / 2);
        if !self.has_deadline {
            let r = self.next_rand_u64();
            let threshold = if self.cfg.mode.has_continuous_cadence() {
                218
            } else {
                128
            };
            if ((r & 0xFF) as u32) < threshold {
                self.tail_remaining = 1;
                self.next_deadline_us = now_us.saturating_add(3_000 + ((r >> 8) % 19_000));
                self.has_deadline = true;
            }
        }
    }

    /// Poll whether a scheduled burst-tail or cadence morphology frame is due at `now_us`.
    pub fn poll_due(&mut self, now_us: u64, path_unvalidated: bool) -> Option<u16> {
        if self.cfg.mode == ShaperMode::Off || !self.has_deadline || now_us < self.next_deadline_us {
            return None;
        }
        if path_unvalidated {
            self.next_deadline_us = now_us.saturating_add(15_000);
            return None;
        }
        let target_len = self.sample_chaff_len();
        let emitted = if self.refill_and_try_spend(u64::from(target_len) + 32, now_us) {
            Some(target_len)
        } else {
            None
        };
        self.tail_remaining = self.tail_remaining.saturating_sub(1);
        if self.tail_remaining > 0 {
            let r = self.next_rand_u64();
            let intra_burst_us = match self.cfg.mode {
                ShaperMode::Http3AdaptiveStream => 900 + (r % 3_500),
                ShaperMode::InteractiveRtc => 1_500 + (r % 6_000),
                _ => 3_000 + (r % 18_000),
            };
            self.next_deadline_us = now_us.saturating_add(intra_burst_us);
            self.has_deadline = true;
        } else if self.cfg.mode.has_continuous_cadence() {
            self.schedule_cadence_step(now_us);
        } else {
            self.has_deadline = false;
        }
        emitted
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        open_transport_packet_with_replay, seal_chaff_packet, ReplayWindow, FRAME_FLAG_CHAFF,
        FRAME_FLAG_RATCHET_SYNC, TRANSPORT_OVERHEAD,
    };
    use alloc::collections::BTreeSet;

    #[test]
    fn chaff_wire_packet_is_indistinguishable_and_combinable_with_ratchet_sync() {
        let key = [0x42u8; 32];
        let hp = [0x77u8; 32];
        let sid = [0x11u8; 8];
        let pkt = seal_chaff_packet(&key, &hp, &sid, 7, FRAME_FLAG_RATCHET_SYNC, 743).unwrap();
        assert_eq!(pkt.len(), 743 + TRANSPORT_OVERHEAD);

        let mut rw = ReplayWindow::new();
        let (ctr, flags, pt) =
            open_transport_packet_with_replay(&key, &hp, &sid, &pkt, &mut rw).unwrap();
        assert_eq!(ctr, 7);
        assert_eq!(flags & FRAME_FLAG_CHAFF, FRAME_FLAG_CHAFF);
        assert_eq!(flags & FRAME_FLAG_RATCHET_SYNC, FRAME_FLAG_RATCHET_SYNC);
        assert!(pt.is_empty());
    }

    #[test]
    fn burst_shaper_enforces_anti_amplification_overhead_budget_and_multimodal_lengths() {
        let mut shaper = BurstShaper::new([0x99u8; 32], ShaperConfig::adaptive_daita(), 0);
        let imm_unval = shaper.on_real_tx(64, 1_000, true);
        assert_eq!(imm_unval.count, 0);
        assert!(shaper.poll_due(50_000, true).is_none());

        let mut distinct_lens = BTreeSet::new();
        let mut now = 100_000u64;
        let mut total_real = 0u64;
        for _ in 0..200 {
            now += 10_000;
            total_real += 1_100;
            let imm = shaper.on_real_tx(1_100, now, false);
            let take_n = usize::from(imm.count);
            for &l in imm.target_inner_lens.iter().take(take_n) {
                assert!((MIN_CHAFF_INNER_LEN as u16..=MTU_SAFE_PAD_CEILING as u16).contains(&l));
                distinct_lens.insert(l);
            }
            if let Some(dl) = shaper.poll_due(now + 20_000, false) {
                distinct_lens.insert(dl);
            }
        }
        assert!(distinct_lens.len() >= 12);
        assert!(shaper.emitted_bytes() <= 8_192 + (total_real * 25) / 100);
    }

    #[test]
    fn application_morphology_profiles_rtc_http3_and_isochronous_envelopes() {
        assert_eq!(ShaperMode::parse_name("webrtc"), Some(ShaperMode::InteractiveRtc));
        assert_eq!(ShaperMode::parse_name("http3"), Some(ShaperMode::Http3AdaptiveStream));
        assert_eq!(ShaperMode::parse_name("isochronous"), Some(ShaperMode::IsochronousCells));

        // IsochronousCells must emit strictly constant 1,180 B envelopes (zero size variance!).
        let mut iso = BurstShaper::new([0x31u8; 32], ShaperConfig::isochronous_cells(), 0);
        for _ in 0..24 {
            assert_eq!(usize::from(iso.sample_chaff_len()), MTU_SAFE_PAD_CEILING);
        }

        // InteractiveRtc must synthesize both Opus audio (144..=248 B) and VP9/AV1 video (880..=1,180 B) bands.
        let mut rtc = BurstShaper::new([0x52u8; 32], ShaperConfig::interactive_rtc(), 0);
        let mut saw_audio = false;
        let mut saw_video = false;
        for _ in 0..18 {
            let l = usize::from(rtc.sample_chaff_len());
            if (144..=248).contains(&l) {
                saw_audio = true;
            } else if (880..=MTU_SAFE_PAD_CEILING).contains(&l) {
                saw_video = true;
            } else {
                panic!("unexpected WebRTC morphology size {l}");
            }
        }
        assert!(saw_audio && saw_video);

        // Http3AdaptiveStream must synthesize bimodal QPACK/ACK (128..=224 B) + QUIC DATA (1040..=1180 B).
        let mut h3 = BurstShaper::new([0x73u8; 32], ShaperConfig::http3_adaptive_stream(), 0);
        let mut saw_ctrl = false;
        let mut saw_data = false;
        for _ in 0..40 {
            let l = usize::from(h3.sample_chaff_len());
            if (128..=224).contains(&l) {
                saw_ctrl = true;
            } else if (1_040..=MTU_SAFE_PAD_CEILING).contains(&l) {
                saw_data = true;
            } else {
                panic!("unexpected HTTP/3 morphology size {l}");
            }
        }
        assert!(saw_ctrl && saw_data);
    }
}
