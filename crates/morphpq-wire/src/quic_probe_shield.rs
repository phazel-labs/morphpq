// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-MorphPQ-Commercial

//! `Shell 1` UDP:443 Active-Probe Immunity Responder (`Faz J` `CAT-06`, hardened in `Faz O` `C53-01`).
//!
//! Defeats active QUIC differential probing (`TCP:443 HTTPS open` vs `UDP:443 silent drop`)
//! without exposing any UDP amplification surface, plaintext server uptime leak, or global
//! 65-pkt/s suppression oracle:
//! - Strictly enforces RFC 9000 §8.1 `probe.len() >= 1_200` minimum datagram gate; all emitted
//!   responses are `<= 116 B` (`< 0.10x` anti-amplification ratio).
//! - Responds to unknown/GREASE QUIC versions with an RFC 9000 §17.2.1 `Version Negotiation` packet.
//! - Responds to unauthenticated QUIC v1 (`0x00000001`) and QUIC v2 (`0x6b3343cf`) `Initial` probes
//!   (`token_len == 0`) with a cryptographically valid RFC 9000 §17.2.5 `Retry` packet carrying an
//!   authentic RFC 9001 §5.8 / RFC 9369 §3.3.3 `AES-128-GCM` Retry Integrity Tag.
//! - **Zero Uptime Leak (`C53-01`)**: `Retry` tokens (`28..=43 B` variable length) and `8 B`
//!   `server_scid` are fully encrypted + MACed under an ephemeral per-probe `8 B` CSPRNG nonce and
//!   keyed BLAKE3 XOF stream—leaking **zero bits** of process uptime or static token length.
//! - **Per-Subnet Sketch Rate Limiter (`C53-01`)**: Enforces a lock-free 256-bucket keyed BLAKE3
//!   `/24` (IPv4) / `/48` (IPv6) subnet rate cap alongside a race-free packed `(sec << 32) | count`
//!   global safety ceiling so a flood from one subnet never silences active-probe responses for
//!   independent observer subnets.

use rand_core::{OsRng, RngCore};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

pub const QUIC_VERSION_1: u32 = 0x0000_0001;
pub const QUIC_VERSION_2: u32 = 0x6b33_43cf;
pub const QUIC_MIN_PROBE_DATAGRAM_LEN: usize = 1_200;
pub const MAX_QUIC_CID_LEN: usize = 20;

/// Number of lock-free keyed subnet token-bucket slots (`256` x `8 B` = `2 KiB`).
const SUBNET_SKETCH_BUCKETS: usize = 256;
/// Minimum encrypted Retry Token byte length (`8 B` nonce + `8 B` encrypted state + `12 B` MAC = `28 B`).
pub const MIN_RETRY_TOKEN_LEN: usize = 28;
/// Maximum encrypted Retry Token byte length (`28 + 15 = 43 B`, keeping full Retry datagram `<= 94 B`).
pub const MAX_RETRY_TOKEN_LEN: usize = 43;

/// Official IETF RFC 9001 §5.8 QUIC v1 Retry Integrity `AES-128-GCM` Key & Nonce.
pub const RFC9001_RETRY_KEY_V1: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];
pub const RFC9001_RETRY_NONCE_V1: [u8; 12] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];

/// Official IETF RFC 9369 §3.3.3 QUIC v2 Retry Integrity `AES-128-GCM` Key & Nonce.
pub const RFC9369_RETRY_KEY_V2: [u8; 16] = [
    0x8f, 0xb4, 0xb0, 0x1b, 0x56, 0xac, 0x48, 0xe2, 0x60, 0xfb, 0xcb, 0xce, 0xad, 0x7c, 0xcc, 0x92,
];
pub const RFC9369_RETRY_NONCE_V2: [u8; 12] = [
    0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a,
];

fn decode_quic_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if buf.len() < len {
        return None;
    }
    let mut val = u64::from(first & 0x3F);
    for &b in &buf[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Some((val, len))
}

/// Race-free packed `(window_sec_u32 << 32) | count_u32` atomic per-second counter check.
fn try_acquire_packed_rate(slot: &AtomicU64, now_sec_u32: u32, limit: u32) -> bool {
    let mut cur = slot.load(Ordering::Relaxed);
    loop {
        let win = (cur >> 32) as u32;
        let cnt = (cur & 0xFFFF_FFFF) as u32;
        let next = if win != now_sec_u32 {
            (u64::from(now_sec_u32) << 32) | 1
        } else {
            if cnt >= limit {
                return false;
            }
            (u64::from(win) << 32) | u64::from(cnt + 1)
        };
        match slot.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
}

/// Compute the RFC 9001 §5.8 (or RFC 9369 §3.3.3) 16-byte `AES-128-GCM` Retry Integrity Tag
/// over `[odcid.len() as u8, odcid, retry_without_tag]`.
pub fn compute_quic_retry_integrity_tag(
    version: u32,
    odcid: &[u8],
    retry_without_tag: &[u8],
) -> Option<[u8; 16]> {
    if odcid.len() > MAX_QUIC_CID_LEN {
        return None;
    }
    let (key_bytes, nonce_bytes) = match version {
        QUIC_VERSION_1 => (&RFC9001_RETRY_KEY_V1, &RFC9001_RETRY_NONCE_V1),
        QUIC_VERSION_2 => (&RFC9369_RETRY_KEY_V2, &RFC9369_RETRY_NONCE_V2),
        _ => return None,
    };
    let mut pseudo = Vec::with_capacity(1 + odcid.len() + retry_without_tag.len());
    pseudo.push(odcid.len() as u8);
    pseudo.extend_from_slice(odcid);
    pseudo.extend_from_slice(retry_without_tag);

    let unbound = UnboundKey::new(&AES_128_GCM, key_bytes).ok()?;
    let key = LessSafeKey::new(unbound);
    let mut empty: [u8; 0] = [];
    let tag = key
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(*nonce_bytes),
            Aad::from(&pseudo),
            &mut empty,
        )
        .ok()?;
    let mut out = [0u8; 16];
    out.copy_from_slice(tag.as_ref());
    Some(out)
}

/// Verify an RFC 9001 §5.8 / RFC 9369 §3.3.3 Retry packet's 16-byte integrity tag against `odcid`.
pub fn verify_quic_retry_integrity_tag(
    version: u32,
    odcid: &[u8],
    full_retry_pkt: &[u8],
) -> bool {
    if full_retry_pkt.len() < 7 + 16 {
        return false;
    }
    let split = full_retry_pkt.len() - 16;
    let Some(expected) = compute_quic_retry_integrity_tag(version, odcid, &full_retry_pkt[..split])
    else {
        return false;
    };
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= expected[i] ^ full_retry_pkt[split + i];
    }
    diff == 0
}

/// Stateless, per-subnet rate-limited active-probe decoy responder for `Shell 1` UDP:443 listeners.
pub struct QuicActiveProbeResponder {
    secret: [u8; 32],
    nonce_seed: [u8; 32],
    anchor: Instant,
    boot_unix_secs: u64,
    emit_seq: AtomicU64,
    global_rate: AtomicU64,
    subnet_buckets: Box<[AtomicU64; SUBNET_SKETCH_BUCKETS]>,
    global_max_per_sec: u32,
    subnet_max_per_sec: u32,
}

impl Drop for QuicActiveProbeResponder {
    fn drop(&mut self) {
        self.secret.zeroize();
        self.nonce_seed.zeroize();
    }
}

impl QuicActiveProbeResponder {
    /// Construct a responder with `max_per_sec` global budget and an automatic per-subnet cap.
    pub fn new(secret: [u8; 32], max_per_sec: u64) -> Self {
        let clamped_global = max_per_sec.clamp(1, u64::from(u32::MAX)) as u32;
        let default_subnet = (clamped_global / 2).clamp(1, 64).min(clamped_global);
        Self::with_subnet_limit(secret, clamped_global, default_subnet)
    }

    /// Construct a responder with explicit global (`global_max_per_sec`) and per-`/24` (IPv4) /
    /// per-`/48` (IPv6) subnet (`subnet_max_per_sec`) rate limits (`C53-01`).
    pub fn with_subnet_limit(
        secret: [u8; 32],
        global_max_per_sec: u32,
        subnet_max_per_sec: u32,
    ) -> Self {
        let mut nonce_seed = [0u8; 32];
        OsRng.fill_bytes(&mut nonce_seed);
        let boot_unix_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let buckets: Vec<AtomicU64> = (0..SUBNET_SKETCH_BUCKETS)
            .map(|_| AtomicU64::new(u64::MAX))
            .collect();
        let boxed_slice = buckets.into_boxed_slice();
        let subnet_buckets: Box<[AtomicU64; SUBNET_SKETCH_BUCKETS]> = match boxed_slice.try_into() {
            Ok(arr) => arr,
            Err(_) => unreachable!("exact SUBNET_SKETCH_BUCKETS length"),
        };
        let g_max = global_max_per_sec.max(1);
        let s_max = subnet_max_per_sec.max(1).min(g_max);
        Self {
            secret,
            nonce_seed,
            anchor: Instant::now(),
            boot_unix_secs,
            emit_seq: AtomicU64::new(1),
            global_rate: AtomicU64::new(u64::MAX),
            subnet_buckets,
            global_max_per_sec: g_max,
            subnet_max_per_sec: s_max,
        }
    }

    fn subnet_bucket_index_and_tag(&self, peer_ip: IpAddr) -> (usize, [u8; 4]) {
        let mut h = blake3::Hasher::new_keyed(&self.secret);
        h.update(b"morphpq.v4.quic.probe.subnet");
        match peer_ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                h.update(&[4, o[0], o[1], o[2]]);
            }
            IpAddr::V6(v6) => {
                let o = v6.octets();
                h.update(&[6]);
                h.update(&o[..6]); // /48 IPv6 prefix
            }
        }
        let d = h.finalize();
        let db = d.as_bytes();
        let idx = usize::from(db[0]) % SUBNET_SKETCH_BUCKETS;
        let tag = [db[1], db[2], db[3], db[4]];
        (idx, tag)
    }

    fn allow_rate(&self, elapsed_secs: u64, peer_ip: IpAddr) -> Option<[u8; 4]> {
        // Shift monotonic window identifier by 1 so `0` elapsed seconds never collides with `u32::MAX` sentinel.
        let win_u32 = ((elapsed_secs & 0x7FFF_FFFE) as u32).wrapping_add(1);
        let (bucket_idx, subnet_tag) = self.subnet_bucket_index_and_tag(peer_ip);
        if !try_acquire_packed_rate(
            &self.subnet_buckets[bucket_idx],
            win_u32,
            self.subnet_max_per_sec,
        ) {
            return None;
        }
        if !try_acquire_packed_rate(&self.global_rate, win_u32, self.global_max_per_sec) {
            return None;
        }
        Some(subnet_tag)
    }

    fn derive_ephemeral_probe_nonce(&self, seq: u64, client_dcid: &[u8]) -> [u8; 8] {
        let mut h = blake3::Hasher::new_keyed(&self.nonce_seed);
        h.update(b"morphpq.v4.quic.probe.nonce");
        h.update(&seq.to_le_bytes());
        h.update(client_dcid);
        let d = h.finalize();
        let mut nonce = [0u8; 8];
        nonce.copy_from_slice(&d.as_bytes()[..8]);
        nonce
    }

    /// Inspect an unauthenticated UDP datagram that failed MorphPQ tunnel demux.
    ///
    /// Returns `Some(response_datagram)` (`<= 116 B`) ONLY for valid `>= 1,200 B` QUIC Long Header
    /// probes within the per-subnet and global rate budgets; returns `None` for short headers,
    /// undersized packets, already retried probes (`token_len > 0`), or malformed frames.
    pub fn respond_to_foreign_probe(&self, probe: &[u8], peer_ip: IpAddr) -> Option<Vec<u8>> {
        if probe.len() < QUIC_MIN_PROBE_DATAGRAM_LEN {
            return None;
        }
        let first = probe[0];
        // Require Long Header (0x80) + QUIC Fixed Bit (0x40).
        if (first & 0xC0) != 0xC0 {
            return None;
        }
        let version = u32::from_be_bytes([probe[1], probe[2], probe[3], probe[4]]);
        if version == 0 {
            // Never reply to an incoming Version Negotiation packet (RFC 9000 §6.1 anti-loop).
            return None;
        }
        let dcid_len = usize::from(probe[5]);
        if dcid_len > MAX_QUIC_CID_LEN || 6 + dcid_len >= probe.len() {
            return None;
        }
        let client_dcid = &probe[6..6 + dcid_len];
        let scid_len_pos = 6 + dcid_len;
        let scid_len = usize::from(probe[scid_len_pos]);
        let after_cids = scid_len_pos + 1 + scid_len;
        if scid_len > MAX_QUIC_CID_LEN || after_cids >= probe.len() {
            return None;
        }
        let client_scid = &probe[scid_len_pos + 1..after_cids];

        let elapsed_secs = self.anchor.elapsed().as_secs();
        let seq = self.emit_seq.fetch_add(1, Ordering::Relaxed);

        // 1. Unknown / GREASE QUIC version -> RFC 9000 §17.2.1 Version Negotiation
        if version != QUIC_VERSION_1 && version != QUIC_VERSION_2 {
            let _subnet_tag = self.allow_rate(elapsed_secs, peer_ip)?;
            let probe_nonce = self.derive_ephemeral_probe_nonce(seq, client_dcid);
            let mut h = blake3::Hasher::new_keyed(&self.secret);
            h.update(b"morphpq.v4.quic.vn.pad");
            h.update(&probe_nonce);
            h.update(client_dcid);
            let mask_byte = h.finalize().as_bytes()[0];

            let mut vn = Vec::with_capacity(7 + client_scid.len() + client_dcid.len() + 8);
            vn.push(0x80 | (mask_byte & 0x7F));
            vn.extend_from_slice(&0u32.to_be_bytes());
            vn.push(client_scid.len() as u8);
            vn.extend_from_slice(client_scid);
            vn.push(client_dcid.len() as u8);
            vn.extend_from_slice(client_dcid);
            vn.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
            vn.extend_from_slice(&QUIC_VERSION_2.to_be_bytes());
            return Some(vn);
        }

        // 2. QUIC v1 (`0xC_`) or QUIC v2 (`0xD_`) Initial packet with empty token -> RFC 9000 Retry
        let long_pkt_type = (first & 0x30) >> 4;
        let is_initial = (version == QUIC_VERSION_1 && long_pkt_type == 0x00)
            || (version == QUIC_VERSION_2 && long_pkt_type == 0x01);
        if !is_initial || client_dcid.len() < 8 {
            return None;
        }
        let (token_len, varint_bytes) = decode_quic_varint(&probe[after_cids..])?;
        if token_len != 0 || after_cids + varint_bytes >= probe.len() {
            // Do not re-issue Retry if client already echoed a Retry token (zero loop / zero amplification).
            return None;
        }
        let subnet_tag = self.allow_rate(elapsed_secs, peer_ip)?;

        // Wall-clock 2-minute bucket encrypted inside opaque AEAD-like Retry Token (`C53-01`):
        // NEVER exposes process `anchor.elapsed()` uptime or static 24-byte token size!
        let wall_unix = self.boot_unix_secs.saturating_add(elapsed_secs);
        let epoch_2m = ((wall_unix / 120) & 0xFFFF_FFFF) as u32;
        let probe_nonce = self.derive_ephemeral_probe_nonce(seq, client_dcid);

        // Derive variable token length (`28..=43 B`), fresh 8-byte `server_scid`, and stream mask:
        let mut ks_hasher = blake3::Hasher::new_keyed(&self.secret);
        ks_hasher.update(b"morphpq.v4.quic.retry.xof");
        ks_hasher.update(&probe_nonce);
        ks_hasher.update(client_dcid);
        let mut xof_buf = [0u8; 40];
        ks_hasher.finalize_xof().fill(&mut xof_buf);

        let server_scid = &xof_buf[0..8];
        let extra_pad_len = usize::from(xof_buf[8] & 0x0F); // 0..=15 B variable token padding
        let first_low4 = xof_buf[9] & 0x0F;

        // Inner 8-byte token state (`epoch_2m` || `subnet_tag`) + `0..=15 B` pseudorandom pad:
        let mut plain_state = [0u8; 23];
        plain_state[0..4].copy_from_slice(&epoch_2m.to_be_bytes());
        plain_state[4..8].copy_from_slice(&subnet_tag);
        let body_len = 8 + extra_pad_len; // 8..=23 B
        let mut masked_body = [0u8; 23];
        for i in 0..body_len {
            let p = if i < 8 { plain_state[i] } else { 0u8 };
            masked_body[i] = p ^ xof_buf[10 + i];
        }

        // Authenticate `(probe_nonce || server_scid || client_dcid || masked_body)` with 12-byte MAC:
        let mut mac_h = blake3::Hasher::new_keyed(&self.secret);
        mac_h.update(b"morphpq.v4.quic.retry.mac");
        mac_h.update(&probe_nonce);
        mac_h.update(server_scid);
        mac_h.update(client_dcid);
        mac_h.update(&masked_body[..body_len]);
        let mac_digest = mac_h.finalize();

        let retry_token_len = 8 + body_len + 12; // 28..=43 B
        debug_assert!((MIN_RETRY_TOKEN_LEN..=MAX_RETRY_TOKEN_LEN).contains(&retry_token_len));

        // QUIC v1 Retry Long Packet Type = 0x03 (`0xF0`), QUIC v2 Retry Long Packet Type = 0x00 (`0xC0`).
        let retry_type_bits = if version == QUIC_VERSION_1 {
            0x30
        } else {
            0x00
        };
        let first_retry = 0xC0 | retry_type_bits | first_low4;

        let mut retry_pkt =
            Vec::with_capacity(1 + 4 + 1 + client_scid.len() + 1 + 8 + retry_token_len + 16);
        retry_pkt.push(first_retry);
        retry_pkt.extend_from_slice(&version.to_be_bytes());
        retry_pkt.push(client_scid.len() as u8);
        retry_pkt.extend_from_slice(client_scid);
        retry_pkt.push(8);
        retry_pkt.extend_from_slice(server_scid);
        retry_pkt.extend_from_slice(&probe_nonce);
        retry_pkt.extend_from_slice(&masked_body[..body_len]);
        retry_pkt.extend_from_slice(&mac_digest.as_bytes()[..12]);

        let tag = compute_quic_retry_integrity_tag(version, client_dcid, &retry_pkt)?;
        retry_pkt.extend_from_slice(&tag);
        Some(retry_pkt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn make_v1_initial_probe(odcid: &[u8; 8]) -> Vec<u8> {
        let mut p = vec![0u8; 1_216];
        p[0] = 0xC0;
        p[1..5].copy_from_slice(&QUIC_VERSION_1.to_be_bytes());
        p[5] = 8;
        p[6..14].copy_from_slice(odcid);
        p[14] = 8;
        p[15..23].copy_from_slice(b"CSCID_99");
        p[23] = 0x00;
        p
    }

    #[test]
    fn quic_probe_shield_enforces_1200b_anti_amplification_vn_and_rfc9001_retry_tag() {
        let shield = QuicActiveProbeResponder::with_subnet_limit([0x3Cu8; 32], 128, 32);
        let peer: IpAddr = "203.0.113.19".parse().unwrap();

        // 1. Undersized (< 1200 B) UDP probe MUST produce zero response (anti-amplification).
        let mut small = vec![0xC0; 512];
        small[1..5].copy_from_slice(&QUIC_VERSION_1.to_be_bytes());
        assert!(shield.respond_to_foreign_probe(&small, peer).is_none());

        // 2. Unknown / GREASE version (0x1a2a3a4a) >= 1200 B -> RFC 9000 Version Negotiation
        let mut grease_probe = vec![0u8; 1_200];
        grease_probe[0] = 0xC3;
        grease_probe[1..5].copy_from_slice(&0x1a2a_3a4au32.to_be_bytes());
        grease_probe[5] = 8;
        grease_probe[6..14].copy_from_slice(b"CLI_DCID");
        grease_probe[14] = 8;
        grease_probe[15..23].copy_from_slice(b"CLI_SCID");

        let vn = shield.respond_to_foreign_probe(&grease_probe, peer).unwrap();
        assert!(vn.len() <= 64);
        assert_eq!(&vn[1..5], &[0, 0, 0, 0]);
        assert_eq!(vn[5], 8);
        assert_eq!(&vn[6..14], b"CLI_SCID");
        assert_eq!(vn[14], 8);
        assert_eq!(&vn[15..23], b"CLI_DCID");

        // 3. QUIC v1 Initial (>= 1200 B, token_len == 0) -> RFC 9001 §5.8 AES-128-GCM Retry!
        let v1_probe = make_v1_initial_probe(b"ODCID_88");

        let retry = shield.respond_to_foreign_probe(&v1_probe, peer).unwrap();
        assert!(retry.len() <= 116);
        assert_eq!(retry[0] & 0xF0, 0xF0);
        assert_eq!(&retry[1..5], &QUIC_VERSION_1.to_be_bytes());
        assert!(verify_quic_retry_integrity_tag(
            QUIC_VERSION_1,
            b"ODCID_88",
            &retry
        ));
        assert!(!verify_quic_retry_integrity_tag(
            QUIC_VERSION_1,
            b"WRONG_ID",
            &retry
        ));

        // 4. QUIC v2 (`0x6b3343cf`) Initial (`0xD0`) -> RFC 9369 §3.3.3 AES-128-GCM Retry!
        let mut v2_probe = v1_probe.clone();
        v2_probe[0] = 0xD0; // QUIC v2 Initial = Long Packet Type 0b01
        v2_probe[1..5].copy_from_slice(&QUIC_VERSION_2.to_be_bytes());
        let retry_v2 = shield.respond_to_foreign_probe(&v2_probe, peer).unwrap();
        assert!(retry_v2.len() <= 116);
        assert_eq!(retry_v2[0] & 0xF0, 0xC0); // QUIC v2 Retry = Long Packet Type 0b00
        assert!(verify_quic_retry_integrity_tag(
            QUIC_VERSION_2,
            b"ODCID_88",
            &retry_v2
        ));

        // 5. Initial with non-zero token_len MUST NOT trigger another Retry (anti-loop).
        let mut retried_probe = v1_probe;
        retried_probe[23] = 28;
        assert!(shield
            .respond_to_foreign_probe(&retried_probe, peer)
            .is_none());
    }

    #[test]
    fn c53_01_retry_token_eliminates_plaintext_uptime_varies_length_and_isolates_subnet_floods() {
        let shield = QuicActiveProbeResponder::with_subnet_limit([0x9Au8; 32], 256, 8);
        let noisy_ip: IpAddr = "198.51.100.44".parse().unwrap();
        let noisy_same_24: IpAddr = "198.51.100.201".parse().unwrap();
        let probe = make_v1_initial_probe(b"ODCID_01");

        let mut observed_lengths = HashSet::new();
        let mut observed_token_prefixes = HashSet::new();

        // Exhaust the /24 subnet budget (`8/sec`) for `198.51.100.0/24`:
        for _ in 0..8 {
            let pkt = shield
                .respond_to_foreign_probe(&probe, noisy_ip)
                .expect("within /24 budget");
            assert!(verify_quic_retry_integrity_tag(
                QUIC_VERSION_1,
                b"ODCID_01",
                &pkt
            ));
            // Header before token: 1 + 4 + 1 + 8 + 1 + 8 = 23 B; trailing tag = 16 B.
            let tok = &pkt[23..pkt.len() - 16];
            assert!((MIN_RETRY_TOKEN_LEN..=MAX_RETRY_TOKEN_LEN).contains(&tok.len()));
            // Fresh boot uptime is 0 (`[0, 0, 0, 0]`): encrypted token prefix MUST NOT be `[0, 0, 0, 0]`
            // and MUST vary across emissions even for identical probe bytes!
            assert_ne!(&tok[..4], &[0, 0, 0, 0]);
            observed_lengths.insert(pkt.len());
            observed_token_prefixes.insert([tok[0], tok[1], tok[2], tok[3]]);
        }

        // 9th packet from the SAME `/24` (`198.51.100.201`) is rate-limited:
        assert!(shield
            .respond_to_foreign_probe(&probe, noisy_same_24)
            .is_none());

        // Independent observer subnets (`203.0.113.0/24`, `192.0.2.0/24`, IPv6 `/48`s) MUST NOT
        // be silenced by the flood on `198.51.100.0/24` (`C53-01` suppression-oracle immunity)!
        for observer in [
            "203.0.113.7",
            "192.0.2.55",
            "2001:db8:abcd::1",
            "2001:db8:1234::9",
        ] {
            let ip: IpAddr = observer.parse().unwrap();
            let pkt = shield
                .respond_to_foreign_probe(&probe, ip)
                .expect("independent subnet must remain responsive");
            assert!(verify_quic_retry_integrity_tag(
                QUIC_VERSION_1,
                b"ODCID_01",
                &pkt
            ));
            observed_lengths.insert(pkt.len());
        }

        assert!(
            observed_token_prefixes.len() >= 8,
            "every Retry emission must carry a distinct encrypted nonce prefix"
        );
        assert!(
            observed_lengths.len() >= 2,
            "Retry packet lengths must vary organically across 28..=43 B token range"
        );
    }
}
