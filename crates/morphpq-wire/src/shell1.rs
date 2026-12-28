// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-MorphPQ-Commercial

//! Shell 1 (`QuicV1Mask`, ID `0x01`): RFC 9000 / RFC 9001 QUIC v1 HTTP/3 `2 × Initial + 3 × 0-RTT`
//! Handshake Flight, `InitialGateSketch` Anti-Probing Gate, RFC 9000 `Retry` (`0xF0`) Cookie
//! Challenge, Coalesced `ServerHello + 0xE0 Handshake`, and `1-RTT` Short-Header Wire Mask.
//!
//! ### Anti-DPI Cryptographic & Protocol Architecture (v3.3)
//! - **Client Handshake Flight (`wrap_client_flight`, 5 UDP datagrams `<= 1,232 B`)**:
//!   - **Datagrams 0 & 1 (`2 × QUIC Initial 0xC0`, `1,200..=1,232 B`)**: Carry a contiguous,
//!     non-overlapping RFC 8446 / RFC 9001 Chrome 133+ HTTP/3 `TLS 1.3 ClientHello` (`~1,690..1,800 B`)
//!     decrypted by any zero-key observer (Wireshark / Zeek / DPI) via `QUIC_V1_INITIAL_SALT`:
//!     - Genuine FIPS 203 `0x11EC` (`X25519MLKEM768`, `1,216 B`) with 100% canonical `< 3329`
//!       `ByteEncode_12` lattice coefficients (`ml_kem_768::EncapsKey::try_from_bytes` valid).
//!     - Genuine RFC 9180 Base-Mode HPKE + RFC 9849 `0xFE0D` (`ClientECH`) with `144..=240 B`
//!       ciphertext (`186..=282 B` extension body — zero `2,186 B` `0x088A` ECH anomaly).
//!     - Permuted Chrome HTTP/3 extensions (`SNI`, `ALPN "h3"`, `0x002B`, `0x000A`, `0x000D`,
//!       `0x002D`, `0x001B`, `0x44CD`, `0x002A early_data`, `0x0039 quic_transport_parameters`
//!       binding `initial_source_connection_id = c_scid`) + final `0x0029 pre_shared_key` binder.
//!   - **Datagrams 2, 3, 4 (`3 × QUIC 0-RTT 0xD0`, `1,200..=1,232 B`)**: Encrypted under
//!     [`ObfsKey`]-derived `0-RTT` packet protection (`AES-128-GCM` + `AES-128-ECB` HP), carrying
//!     the 3 `WIRE_CLIENT_FRAG` frames inside RFC 9221 `DATAGRAM_WITH_LEN (0x31)` + `PADDING`.
//! - **`InitialGateSketch` (`16 KiB` 4-way set-associative lock-free atomic sketch)**:
//!   - Tracks cryptographic verification of both `Client Initial PN=0` and `Client Initial PN=1`
//!     per `c_dcid` so servers silently withhold responses if an active censor drops `Initial` and
//!     forwards only `0-RTT` packets.
//! - **Server Flight (`ServerFrag(0)` + `ServerFrag(1)`) & `CookieReply`**:
//!   - `ServerFrag(0)`: `Server Initial (0xC0, PN=0, 1,200..=1,232 B)` carrying `CRYPTO[0..1146]`
//!     of a 100% RFC 8446 legal `1,184 B` `ServerHello` (`0x002B`, `0x0029`, `0x0033 = 0x11EC`,
//!     **zero illegal `0x0039` extension in `ServerHello`**) + `ACK` + `PADDING`.
//!   - `ServerFrag(1)`: Single coalesced UDP datagram (`<= 1,232 B`) containing leading `91 B`
//!     `Server Initial (0xC0, PN=1)` (`CRYPTO[1146..1184]` completing the `1,184 B` `ServerHello`)
//!     followed by `Server Handshake (0xE0, PN=0)` encrypted under `ObfsKey` carrying `TLS 1.3
//!     Finished` + `ServerFrag(1)` + `ACK` + `PADDING`.
//!   - `CookieReply` (`76 B`): Wrapped as a `115 B` RFC 9000 §17.2.5 `QUIC Retry (0xF0)` packet
//!     with an official `RFC9001_RETRY_KEY_V1` `AES-128-GCM` Integrity Tag; echoed automatically
//!     in the client's retried `Initial` `Token` field on `attempt == 1`.

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use fips203::ml_kem_768;
use fips203::traits::{KeyGen, SerDes};
use morphpq_core::{
    peek_handshake_fragment_meta_with_keys, ServerPublicBundle, ZeroizingHasher, CLIENT_FRAG_COUNT,
    WIRE_CLIENT_FRAG, WIRE_SERVER_FRAG,
};
use rand_core::{CryptoRng, OsRng, RngCore};
use ring::aead::{quic, Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM};
use ring::hkdf::{KeyType, Prk, Salt, HKDF_SHA256};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::{Zeroize, Zeroizing};

use crate::hpke_ech::{build_rfc9849_client_ech_extension, EchNodeConfig};
use crate::quic_probe_shield::{
    compute_quic_retry_integrity_tag, verify_quic_retry_integrity_tag, QUIC_VERSION_1,
};
use crate::{ObfsKey, WireError, COOKIE_REPLY_LEN, MSG_COOKIE_REPLY};

/// Standard QUIC v1 Connection ID length used by Shell 1 (`8 B`).
pub const QUIC_DCID_LEN: usize = 8;
/// Fixed Shell 1 1-RTT Short-Header framing overhead (`1 + 8 + 4 + 2 + 4 = 19 B`).
pub const QUIC_MASK_OVERHEAD: usize = 1 + QUIC_DCID_LEN + 4 + 2 + 4;
/// RFC 9000 §17.2.2 QUIC v1 Long-Header Initial prefix length before Packet Number when `TokenLen = 0` (`26 B`).
pub const QUIC_INITIAL_HEADER_LEN: usize = 1 + 4 + 1 + QUIC_DCID_LEN + 1 + QUIC_DCID_LEN + 1 + 2;
/// RFC 9000 §17.2.3 QUIC v1 Long-Header `0-RTT` (`0xD0..0xDF`) prefix length before Packet Number (`25 B`).
pub const QUIC_0RTT_HEADER_LEN: usize = 1 + 4 + 1 + QUIC_DCID_LEN + 1 + QUIC_DCID_LEN + 2;
/// RFC 9000 §17.2.4 QUIC v1 Long-Header `Handshake` (`0xE0..0xEF`) prefix length before Packet Number (`25 B`).
pub const QUIC_HANDSHAKE_HEADER_LEN: usize = 1 + 4 + 1 + QUIC_DCID_LEN + 1 + QUIC_DCID_LEN + 2;
/// Coalesced RFC 9000 §12.2 / §17.2.4 `Client Handshake` (`0xE0..0xEF`) `Finished + ACK` packet size (`92 B`).
pub const QUIC_COALESCED_HANDSHAKE_LEN: usize =
    QUIC_HANDSHAKE_HEADER_LEN + 2 + 3 + 36 + 5 + 5 + 16;
/// Number of UDP datagrams in a Shell 1 v3.3 client handshake flight (`2 × Initial + 3 × 0-RTT = 5`).
pub const QUIC_CLIENT_FLIGHT_DATAGRAMS: usize = 2 + CLIENT_FRAG_COUNT;
/// Exact wire length of a Shell 1 RFC 9000 §17.2.5 `QUIC Retry (0xF0)` packet carrying `CookieReply`
/// (`1 + 4 + 1 + 8 + 1 + 8 + 76 + 16 = 115 B`).
pub const QUIC_RETRY_COOKIE_DATAGRAM_LEN: usize =
    1 + 4 + 1 + QUIC_DCID_LEN + 1 + QUIC_DCID_LEN + COOKIE_REPLY_LEN + 16;
/// Base outer Shell 1 RFC 9001 Long-Header Initial AEAD + CRYPTO framing overhead (`48 B`).
pub const QUIC_INITIAL_OVERHEAD: usize = QUIC_INITIAL_HEADER_LEN + 2 + 4 + 16;
/// RFC 9000 §14.1 mandatory minimum UDP datagram payload size for client QUIC Initial packets (`1,200 B`).
pub const QUIC_CLIENT_INITIAL_MIN_DATAGRAM: usize = 1_200;
/// Maximum `0x00` `PADDING` frames permitted inside a QUIC Long-Header Initial/0-RTT/Handshake packet (`640 B`).
pub const MAX_QUIC_INITIAL_PAD: usize = 640;
/// Maximum payload accepted by Shell 1 (`16 KiB`).
pub const MAX_QUIC_PAYLOAD_LEN: usize = 16_384;
/// Maximum variable-length QUIC padding appended to Short-Header frames (`64 B`).
pub const MAX_QUIC_HANDSHAKE_PAD: usize = 64;
/// IPv6/5G UDP datagram ceiling for padded handshake fragments (`1,232 B`).
pub const QUIC_HANDSHAKE_MTU_CEILING: usize = 1_232;
/// RFC 9001 §5.2 public QUIC v1 Initial salt (`0x38762cf7f55934b34d179ae6a4c80cadccbb7f0a`).
pub const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

const UNMASKED_SHORT_FLAGS: u8 = 0x03; // Reserved=00, KeyPhase=0, PN Len=0b11 (4 bytes)
const UNMASKED_INITIAL_FIRST_BYTE_2BPN: u8 = 0xC1; // Long=1, Fixed=1, Initial=00, Reserved=00, PN=2B
const UNMASKED_0RTT_FIRST_BYTE_2BPN: u8 = 0xD1; // Long=1, Fixed=1, 0-RTT=01, Reserved=00, PN=2B
const UNMASKED_HANDSHAKE_FIRST_BYTE_2BPN: u8 = 0xE1; // Long=1, Fixed=1, Handshake=10, Reserved=00, PN=2B
const QUIC_V1_VERSION_BYTES: [u8; 4] = [0x00, 0x00, 0x00, 0x01];
const QUIC_FRAME_PADDING: u8 = 0x00;
const QUIC_FRAME_ACK: u8 = 0x02;
const QUIC_FRAME_CRYPTO: u8 = 0x06;
const QUIC_FRAME_DATAGRAM_WITH_LEN: u8 = 0x31;

const SERVER_INITIAL_ACK_FRAME: [u8; 5] = [QUIC_FRAME_ACK, 0x00, 0x00, 0x00, 0x00];
const TLS13_FINISHED_HDR: [u8; 4] = [0x14, 0x00, 0x00, 0x20];

/// Minimum/Maximum valid custom SNI length for Shell 1 QUIC Initial (`4..=19 B`).
pub const SHELL1_MIN_SNI_LEN: usize = 4;
pub const SHELL1_MAX_SNI_LEN: usize = 19;

const CH_FRAG0_RAW_LEN: usize = 1_134;
const CH_FRAGN_RAW_LEN: usize = 1_133;
const SH_FRAG_RAW_LEN: usize = 870;

/// Exact RFC 8446 legal `TLS 1.3 ServerHello` total byte length (`1,184 B`):
/// `4 B` hs_hdr + `38 B` body prefix + `2 B` exts_len (`1,140 B`) + `6 B` `0x002B` +
/// `6 B` `0x0029` + `1,128 B` `0x0033 (0x11EC, 1,120 B)` (`0` illegal `0x0039` extensions!).
const LEGAL_SH_TOTAL_LEN: usize = 1_184;
const LEGAL_SH_PART0_LEN: usize = 1_146;
const LEGAL_SH_PART1_LEN: usize = LEGAL_SH_TOTAL_LEN - LEGAL_SH_PART0_LEN; // 38 B
const LEGAL_SH_EXTS_LEN: u16 = 1_140;

const SH_SUP_VER_EXT: [u8; 6] = [0x00, 0x2B, 0x00, 0x02, 0x03, 0x04];
const SH_PSK_EXT: [u8; 6] = [0x00, 0x29, 0x00, 0x02, 0x00, 0x00];
const SH_KEY_SHARE_HDR: [u8; 8] = [0x00, 0x33, 0x04, 0x64, 0x11, 0xEC, 0x04, 0x60];

/// RFC 8701 GREASE codepoint table.
const GREASE_U16: [u16; 16] = [
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A, 0x8A8A, 0x9A9A, 0xAAAA, 0xBABA,
    0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
];

const SNI_SUB_LABELS: [&[u8]; 8] = [
    b"cdn", b"edge", b"media", b"assets", b"static", b"cache", b"stream", b"h3",
];
const SNI_ROOT_LABELS: [&[u8]; 8] = [
    b"example", b"meshnet", b"edgenet", b"quiccdn", b"webcore", b"netedge", b"anycast", b"cloudgw",
];
const SNI_TLDS: [&[u8]; 3] = [b"net", b"org", b"com"];

const INITIAL_GATE_SETS: usize = 512;
const INITIAL_GATE_WAYS: usize = 4;
const INITIAL_GATE_WORDS: usize = INITIAL_GATE_SETS * INITIAL_GATE_WAYS; // 2,048 * 8 B = 16 KiB
const INITIAL_GATE_TTL_SECS: u16 = 15;

/// Fixed `16 KiB` (`512` sets × `4` `AtomicU64` ways) lock-free set-associative sketch recording
/// cryptographic verification of `Client Initial PN=0` (`bit 0`) and `Client Initial PN=1` (`bit 1`)
/// per `client_dcid`.
///
/// Prevents active censors from dropping `Initial (0xC0)` packets and probing whether the server
/// responds to standalone `0-RTT (0xD0)` datagrams without a complete HTTP/3 `ClientHello`.
pub struct InitialGateSketch {
    key: [u8; 32],
    anchor: Instant,
    words: Box<[AtomicU64; INITIAL_GATE_WORDS]>,
}

impl Drop for InitialGateSketch {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl InitialGateSketch {
    /// Construct a new `16 KiB` lock-free `InitialGateSketch` keyed by `mask_key`.
    pub fn new(mask_key: &[u8; 32]) -> Self {
        let key = blake3::derive_key("morphpq.v5.shell1.initial.gate", mask_key);
        let vec_words: Vec<AtomicU64> = (0..INITIAL_GATE_WORDS)
            .map(|_| AtomicU64::new(0))
            .collect();
        let boxed: Box<[AtomicU64; INITIAL_GATE_WORDS]> = match vec_words.into_boxed_slice().try_into()
        {
            Ok(arr) => arr,
            Err(_) => unreachable!("exact INITIAL_GATE_WORDS length"),
        };
        Self {
            key,
            anchor: Instant::now(),
            words: boxed,
        }
    }

    #[inline]
    fn now_sec16(&self) -> u16 {
        (self.anchor.elapsed().as_secs() & 0xFFFF) as u16
    }

    #[inline]
    fn index_and_tag(&self, client_dcid: &[u8; QUIC_DCID_LEN]) -> (usize, u32) {
        let mut h = ZeroizingHasher::new_keyed(&self.key);
        h.update(client_dcid);
        let d = h.finalize();
        let b = d.as_bytes();
        let set_idx = (usize::from(u16::from_le_bytes([b[0], b[1]]))) & (INITIAL_GATE_SETS - 1);
        let tag = u32::from_le_bytes([b[2], b[3], b[4], b[5]]).max(1);
        (set_idx, tag)
    }

    /// Record verification of `part_bit` (`0x01` for `Initial` chunk 0, `0x02` for `Initial` chunk 1).
    pub fn record_verified_part(&self, client_dcid: &[u8; QUIC_DCID_LEN], part_bit: u16) {
        let (set_idx, tag) = self.index_and_tag(client_dcid);
        let base = set_idx * INITIAL_GATE_WAYS;
        let now = self.now_sec16();

        for _retry in 0..8 {
            let mut victim_way = 0usize;
            let mut victim_age = 0u16;
            let mut found_empty = false;

            for way in 0..INITIAL_GATE_WAYS {
                let slot = &self.words[base + way];
                let cur = slot.load(Ordering::Acquire);
                let cur_tag = ((cur >> 16) & 0xFFFF_FFFF) as u32;
                let cur_sec = (cur >> 48) as u16;
                let cur_flags = (cur & 0xFFFF) as u16;
                let age = now.wrapping_sub(cur_sec);

                if cur_tag == tag && age <= INITIAL_GATE_TTL_SECS {
                    let next = (u64::from(now) << 48)
                        | (u64::from(tag) << 16)
                        | u64::from(cur_flags | part_bit);
                    if slot
                        .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Relaxed)
                        .is_ok()
                    {
                        return;
                    }
                    victim_way = INITIAL_GATE_WAYS;
                    break;
                }

                if !found_empty {
                    if cur == 0 || age > INITIAL_GATE_TTL_SECS {
                        victim_way = way;
                        found_empty = true;
                    } else if age >= victim_age {
                        victim_age = age;
                        victim_way = way;
                    }
                }
            }

            if victim_way == INITIAL_GATE_WAYS {
                continue;
            }

            let slot = &self.words[base + victim_way];
            let cur = slot.load(Ordering::Acquire);
            let cur_tag = ((cur >> 16) & 0xFFFF_FFFF) as u32;
            let cur_sec = (cur >> 48) as u16;
            if cur_tag == tag && now.wrapping_sub(cur_sec) <= INITIAL_GATE_TTL_SECS {
                continue;
            }
            let next = (u64::from(now) << 48) | (u64::from(tag) << 16) | u64::from(part_bit);
            if slot
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                return;
            }
        }
    }

    /// Return `true` iff both `Client Initial` chunks (`0x01 | 0x02 == 0x03`) have been verified
    /// for `client_dcid` within the active handshake window.
    pub fn is_complete(&self, client_dcid: &[u8; QUIC_DCID_LEN]) -> bool {
        let (set_idx, tag) = self.index_and_tag(client_dcid);
        let base = set_idx * INITIAL_GATE_WAYS;
        let now = self.now_sec16();
        for way in 0..INITIAL_GATE_WAYS {
            let cur = self.words[base + way].load(Ordering::Acquire);
            let cur_tag = ((cur >> 16) & 0xFFFF_FFFF) as u32;
            let cur_sec = (cur >> 48) as u16;
            let cur_flags = (cur & 0xFFFF) as u16;
            if cur_tag == tag
                && now.wrapping_sub(cur_sec) <= INITIAL_GATE_TTL_SECS
                && (cur_flags & 0x03) == 0x03
            {
                return true;
            }
        }
        false
    }
}

struct KeyedBlake3Drbg {
    seed: [u8; 32],
    counter: u64,
    block: [u8; 64],
    pos: usize,
}

impl Drop for KeyedBlake3Drbg {
    fn drop(&mut self) {
        self.seed.zeroize();
        self.block.zeroize();
    }
}

impl KeyedBlake3Drbg {
    fn new(mask_key: &[u8; 32], domain: &[u8], c_dcid: &[u8; 8], c_scid: &[u8; 8]) -> Self {
        let mut h = ZeroizingHasher::new_keyed(mask_key);
        h.update(domain);
        h.update(c_dcid);
        h.update(c_scid);
        let seed = *h.finalize().as_bytes();
        Self {
            seed,
            counter: 0,
            block: [0u8; 64],
            pos: 64,
        }
    }

    fn refill(&mut self) {
        let mut h = ZeroizingHasher::new_keyed(&self.seed);
        h.update(&self.counter.to_le_bytes());
        self.counter = self.counter.wrapping_add(1);
        h.fill_xof(&mut self.block);
        self.pos = 0;
    }
}

impl RngCore for KeyedBlake3Drbg {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let mut off = 0usize;
        while off < dest.len() {
            if self.pos >= self.block.len() {
                self.refill();
            }
            let take = (dest.len() - off).min(self.block.len() - self.pos);
            dest[off..off + take].copy_from_slice(&self.block[self.pos..self.pos + take]);
            self.pos += take;
            off += take;
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for KeyedBlake3Drbg {}

fn synthesize_polymorphic_sni(seed_a: u8, seed_b: u8) -> ([u8; SHELL1_MAX_SNI_LEN], usize) {
    let sub = SNI_SUB_LABELS[usize::from(seed_a & 0x07)];
    let root = SNI_ROOT_LABELS[usize::from((seed_a >> 3) & 0x07)];
    let tld = SNI_TLDS[usize::from(seed_b) % SNI_TLDS.len()];
    let mut buf = [0u8; SHELL1_MAX_SNI_LEN];
    let mut pos = 0usize;
    buf[pos..pos + sub.len()].copy_from_slice(sub);
    pos += sub.len();
    buf[pos] = b'.';
    pos += 1;
    buf[pos..pos + root.len()].copy_from_slice(root);
    pos += root.len();
    buf[pos] = b'.';
    pos += 1;
    buf[pos..pos + tld.len()].copy_from_slice(tld);
    pos += tld.len();
    (buf, pos)
}

fn validate_shell1_sni(sni: &str) -> Result<(), WireError> {
    let b = sni.as_bytes();
    if !(SHELL1_MIN_SNI_LEN..=SHELL1_MAX_SNI_LEN).contains(&b.len())
        || !b.contains(&b'.')
        || b.starts_with(b".")
        || b.ends_with(b".")
        || b.starts_with(b"-")
        || b.ends_with(b"-")
    {
        return Err(WireError::InvalidConfig);
    }
    if !b
        .iter()
        .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-')
    {
        return Err(WireError::InvalidConfig);
    }
    Ok(())
}

fn push_u16_be(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn push_ext_hdr(out: &mut Vec<u8>, ext_type: u16, len: usize) {
    push_u16_be(out, ext_type);
    push_u16_be(out, len as u16);
}

#[derive(Clone, Copy)]
struct HkdfOutLen(usize);

impl KeyType for HkdfOutLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// Raw RFC 9001 §5.2 Initial secret tuple: `(directional_secret[32], quic_key[16], quic_iv[12], quic_hp[16])`.
pub type Rfc9001InitialSecrets = ([u8; 32], [u8; 16], [u8; 12], [u8; 16]);

/// Derive raw RFC 9001 §5.2 `( directional_secret[32], quic_key[16], quic_iv[12], quic_hp[16] )`
/// from `QUIC_V1_INITIAL_SALT` and `client_dcid` using TLS 1.3 `HKDF-Expand-Label` (`SHA-256`).
pub fn derive_rfc9001_initial_secrets(
    client_dcid: &[u8],
    is_client: bool,
) -> Result<Rfc9001InitialSecrets, WireError> {
    let salt = Salt::new(HKDF_SHA256, &QUIC_V1_INITIAL_SALT);
    let initial_prk = salt.extract(client_dcid);

    let dir_label: &[u8] = if is_client { b"client in" } else { b"server in" };
    let mut dir_secret = [0u8; 32];
    hkdf_expand_label(&initial_prk, dir_label, &mut dir_secret)?;

    let dir_prk = Prk::new_less_safe(HKDF_SHA256, &dir_secret);
    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 16];
    hkdf_expand_label(&dir_prk, b"quic key", &mut key)?;
    hkdf_expand_label(&dir_prk, b"quic iv", &mut iv)?;
    hkdf_expand_label(&dir_prk, b"quic hp", &mut hp)?;
    Ok((dir_secret, key, iv, hp))
}

fn hkdf_expand_label(prk: &Prk, label: &[u8], out: &mut [u8]) -> Result<(), WireError> {
    let full_label_len = 6 + label.len();
    if out.len() > u16::MAX as usize || full_label_len > 255 || 4 + full_label_len > 32 {
        return Err(WireError::CryptoFailure);
    }
    let mut info = [0u8; 32];
    let out_len_be = (out.len() as u16).to_be_bytes();
    info[0] = out_len_be[0];
    info[1] = out_len_be[1];
    info[2] = full_label_len as u8;
    info[3..9].copy_from_slice(b"tls13 ");
    info[9..9 + label.len()].copy_from_slice(label);
    info[9 + label.len()] = 0x00;
    let info_slice = &info[..10 + label.len()];
    let info_arr = [info_slice];
    let okm = prk
        .expand(&info_arr, HkdfOutLen(out.len()))
        .map_err(|_| WireError::CryptoFailure)?;
    okm.fill(out).map_err(|_| WireError::CryptoFailure)
}

struct Rfc9001PacketKeys {
    aead: LessSafeKey,
    iv: [u8; 12],
    hp: quic::HeaderProtectionKey,
}

impl Rfc9001PacketKeys {
    fn from_dir_secret(mut dir_sec: [u8; 32]) -> Result<Self, WireError> {
        let dir_prk = Prk::new_less_safe(HKDF_SHA256, &dir_sec);
        let mut key_bytes = [0u8; 16];
        let mut iv = [0u8; 12];
        let mut hp_bytes = [0u8; 16];
        let expand_res = (|| -> Result<(), WireError> {
            hkdf_expand_label(&dir_prk, b"quic key", &mut key_bytes)?;
            hkdf_expand_label(&dir_prk, b"quic iv", &mut iv)?;
            hkdf_expand_label(&dir_prk, b"quic hp", &mut hp_bytes)
        })();
        if let Err(e) = expand_res {
            dir_sec.zeroize();
            key_bytes.zeroize();
            hp_bytes.zeroize();
            return Err(e);
        }
        let unbound = UnboundKey::new(&AES_128_GCM, &key_bytes).map_err(|_| {
            dir_sec.zeroize();
            key_bytes.zeroize();
            hp_bytes.zeroize();
            WireError::CryptoFailure
        })?;
        let hp = quic::HeaderProtectionKey::new(&quic::AES_128, &hp_bytes).map_err(|_| {
            dir_sec.zeroize();
            key_bytes.zeroize();
            hp_bytes.zeroize();
            WireError::CryptoFailure
        })?;
        dir_sec.zeroize();
        key_bytes.zeroize();
        hp_bytes.zeroize();
        Ok(Self {
            aead: LessSafeKey::new(unbound),
            iv,
            hp,
        })
    }

    fn derive(client_dcid: &[u8], is_client: bool) -> Result<Self, WireError> {
        let (mut dir_sec, mut key_bytes, iv, mut hp_bytes) =
            derive_rfc9001_initial_secrets(client_dcid, is_client)?;
        let unbound = UnboundKey::new(&AES_128_GCM, &key_bytes).map_err(|_| {
            dir_sec.zeroize();
            key_bytes.zeroize();
            hp_bytes.zeroize();
            WireError::CryptoFailure
        })?;
        let hp = quic::HeaderProtectionKey::new(&quic::AES_128, &hp_bytes).map_err(|_| {
            dir_sec.zeroize();
            key_bytes.zeroize();
            hp_bytes.zeroize();
            WireError::CryptoFailure
        })?;
        dir_sec.zeroize();
        key_bytes.zeroize();
        hp_bytes.zeroize();
        Ok(Self {
            aead: LessSafeKey::new(unbound),
            iv,
            hp,
        })
    }

    fn derive_0rtt(
        mask_key: &[u8; 32],
        client_dcid: &[u8; QUIC_DCID_LEN],
    ) -> Result<Self, WireError> {
        let mut hasher = ZeroizingHasher::new_keyed(mask_key);
        hasher.update(b"quic-0rtt-c2s-v1");
        hasher.update(client_dcid);
        let dir_sec = *hasher.finalize().as_bytes();
        Self::from_dir_secret(dir_sec)
    }

    fn derive_handshake(
        mask_key: &[u8; 32],
        client_dcid: &[u8; QUIC_DCID_LEN],
        is_client: bool,
    ) -> Result<Self, WireError> {
        let mut hasher = ZeroizingHasher::new_keyed(mask_key);
        hasher.update(if is_client {
            b"quic-hs-c2s-v1"
        } else {
            b"quic-hs-s2c-v1"
        });
        hasher.update(client_dcid);
        let dir_sec = *hasher.finalize().as_bytes();
        Self::from_dir_secret(dir_sec)
    }

    fn make_nonce(&self, pn: u64) -> Nonce {
        let mut nonce = self.iv;
        let pn_be = pn.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= pn_be[i];
        }
        Nonce::assume_unique_for_key(nonce)
    }
}

fn read_quic_varint(input: &[u8]) -> Option<(u64, usize)> {
    let &b0 = input.first()?;
    let prefix = b0 >> 6;
    let len = 1usize << prefix;
    if input.len() < len {
        return None;
    }
    let mut val = u64::from(b0 & 0x3F);
    for &b in &input[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Some((val, len))
}

fn encode_quic_varint_small(val: usize, out: &mut Vec<u8>) -> Result<(), WireError> {
    if val < 64 {
        out.push(val as u8);
        Ok(())
    } else if val <= 0x3FFF {
        out.extend_from_slice(&(0x4000u16 | (val as u16)).to_be_bytes());
        Ok(())
    } else {
        Err(WireError::InvalidFrame)
    }
}

/// Public Wireshark/Zeek-equivalent RFC 9001 §5 QUIC v1 `Initial` packet decryptor requiring
/// **zero MorphPQ secret keys** (only the public `QUIC_V1_INITIAL_SALT` and `client_dcid`).
pub fn decrypt_rfc9001_initial(
    datagram: &[u8],
    client_dcid: &[u8],
    is_client: bool,
) -> Result<(u32, Vec<u8>), WireError> {
    if datagram.len() < 26 || (datagram[0] & 0xF0) != 0xC0 {
        return Err(WireError::SilentDrop);
    }
    if datagram[1..5] != QUIC_V1_VERSION_BYTES {
        return Err(WireError::SilentDrop);
    }
    let dcid_len = datagram[5] as usize;
    let mut pos = 6usize.checked_add(dcid_len).ok_or(WireError::SilentDrop)?;
    if pos >= datagram.len() {
        return Err(WireError::SilentDrop);
    }
    let scid_len = datagram[pos] as usize;
    pos = pos
        .checked_add(1 + scid_len)
        .ok_or(WireError::SilentDrop)?;
    let (tok_len, tok_vlen) = datagram
        .get(pos..)
        .and_then(read_quic_varint)
        .ok_or(WireError::SilentDrop)?;
    pos = pos
        .checked_add(tok_vlen)
        .and_then(|p| p.checked_add(usize::try_from(tok_len).ok()?))
        .ok_or(WireError::SilentDrop)?;
    let (rem_len_u64, len_vlen) = datagram
        .get(pos..)
        .and_then(read_quic_varint)
        .ok_or(WireError::SilentDrop)?;
    let pn_offset = pos.checked_add(len_vlen).ok_or(WireError::SilentDrop)?;
    let rem_len = usize::try_from(rem_len_u64).map_err(|_| WireError::SilentDrop)?;
    let pkt_end = pn_offset.checked_add(rem_len).ok_or(WireError::SilentDrop)?;
    let sample_offset = pn_offset.checked_add(4).ok_or(WireError::SilentDrop)?;
    let sample_end = sample_offset.checked_add(16).ok_or(WireError::SilentDrop)?;
    if pkt_end > datagram.len() || sample_end > pkt_end {
        return Err(WireError::SilentDrop);
    }

    let keys = Rfc9001PacketKeys::derive(client_dcid, is_client)?;
    let mask = keys
        .hp
        .new_mask(&datagram[sample_offset..sample_end])
        .map_err(|_| WireError::SilentDrop)?;

    let unmasked_first = datagram[0] ^ (mask[0] & 0x0F);
    if (unmasked_first & 0x0C) != 0 {
        return Err(WireError::SilentDrop);
    }
    let pn_len = ((unmasked_first & 0x03) as usize) + 1;
    let payload_offset = pn_offset.checked_add(pn_len).ok_or(WireError::SilentDrop)?;
    if pkt_end < payload_offset + 16 {
        return Err(WireError::SilentDrop);
    }

    let mut unmasked_hdr = datagram[..payload_offset].to_vec();
    unmasked_hdr[0] = unmasked_first;
    let mut pn_val: u32 = 0;
    for i in 0..pn_len {
        let b = datagram[pn_offset + i] ^ mask[1 + i];
        unmasked_hdr[pn_offset + i] = b;
        pn_val = (pn_val << 8) | u32::from(b);
    }

    let mut ct_and_tag = datagram[payload_offset..pkt_end].to_vec();
    let plain_len = keys
        .aead
        .open_in_place(
            keys.make_nonce(u64::from(pn_val)),
            Aad::from(&unmasked_hdr),
            &mut ct_and_tag,
        )
        .map_err(|_| WireError::SilentDrop)?
        .len();
    ct_and_tag.truncate(plain_len);
    Ok((pn_val, ct_and_tag))
}

fn decrypt_long_notoken_packet(
    datagram: &[u8],
    expected_high_nibble: u8,
    keys: &Rfc9001PacketKeys,
) -> Result<(u32, Vec<u8>, usize), WireError> {
    if datagram.len() < QUIC_HANDSHAKE_HEADER_LEN + 20
        || (datagram[0] & 0xF0) != expected_high_nibble
    {
        return Err(WireError::SilentDrop);
    }
    if datagram[1..5] != QUIC_V1_VERSION_BYTES {
        return Err(WireError::SilentDrop);
    }
    let dcid_len = datagram[5] as usize;
    let mut pos = 6usize.checked_add(dcid_len).ok_or(WireError::SilentDrop)?;
    if pos >= datagram.len() {
        return Err(WireError::SilentDrop);
    }
    let scid_len = datagram[pos] as usize;
    pos = pos
        .checked_add(1 + scid_len)
        .ok_or(WireError::SilentDrop)?;
    let (rem_len_u64, len_vlen) = datagram
        .get(pos..)
        .and_then(read_quic_varint)
        .ok_or(WireError::SilentDrop)?;
    let pn_offset = pos.checked_add(len_vlen).ok_or(WireError::SilentDrop)?;
    let rem_len = usize::try_from(rem_len_u64).map_err(|_| WireError::SilentDrop)?;
    let pkt_end = pn_offset.checked_add(rem_len).ok_or(WireError::SilentDrop)?;
    let sample_offset = pn_offset.checked_add(4).ok_or(WireError::SilentDrop)?;
    let sample_end = sample_offset.checked_add(16).ok_or(WireError::SilentDrop)?;
    if pkt_end > datagram.len() || sample_end > pkt_end {
        return Err(WireError::SilentDrop);
    }

    let mask = keys
        .hp
        .new_mask(&datagram[sample_offset..sample_end])
        .map_err(|_| WireError::SilentDrop)?;
    let unmasked_first = datagram[0] ^ (mask[0] & 0x0F);
    if (unmasked_first & 0x0C) != 0 || (unmasked_first & 0xF0) != expected_high_nibble {
        return Err(WireError::SilentDrop);
    }
    let pn_len = ((unmasked_first & 0x03) as usize) + 1;
    let payload_offset = pn_offset.checked_add(pn_len).ok_or(WireError::SilentDrop)?;
    if pkt_end < payload_offset + 16 {
        return Err(WireError::SilentDrop);
    }
    let mut unmasked_hdr = datagram[..payload_offset].to_vec();
    unmasked_hdr[0] = unmasked_first;
    let mut pn_val: u32 = 0;
    for i in 0..pn_len {
        let b = datagram[pn_offset + i] ^ mask[1 + i];
        unmasked_hdr[pn_offset + i] = b;
        pn_val = (pn_val << 8) | u32::from(b);
    }
    let mut ct_and_tag = datagram[payload_offset..pkt_end].to_vec();
    let plain_len = keys
        .aead
        .open_in_place(
            keys.make_nonce(u64::from(pn_val)),
            Aad::from(&unmasked_hdr),
            &mut ct_and_tag,
        )
        .map_err(|_| WireError::SilentDrop)?
        .len();
    ct_and_tag.truncate(plain_len);
    Ok((pn_val, ct_and_tag, pkt_end))
}

/// RFC 9000 §17.2.3 / RFC 9001 §5 QUIC v1 Long-Header `0-RTT` (`0xD0..0xDF`) decryptor
/// keyed by [`ObfsKey`], returning `(pn_val, plaintext, packet_end_offset)`.
pub fn decrypt_rfc9001_0rtt_with_obfs(
    datagram: &[u8],
    obfs_key: &ObfsKey,
    client_dcid: &[u8; QUIC_DCID_LEN],
) -> Result<(u32, Vec<u8>, usize), WireError> {
    let mut mask_key = blake3::derive_key("morphpq.v1.shell1.quic", obfs_key.as_bytes());
    let keys = Rfc9001PacketKeys::derive_0rtt(&mask_key, client_dcid);
    mask_key.zeroize();
    let keys = keys?;
    decrypt_long_notoken_packet(datagram, 0xD0, &keys)
}

/// RFC 9000 §17.2.4 / RFC 9001 §5 QUIC v1 Long-Header `Handshake` (`0xE0..0xEF`) decryptor
/// returning `(pn_val, plaintext, packet_end_offset)`.
pub fn decrypt_rfc9001_handshake_with_obfs(
    datagram: &[u8],
    obfs_key: &ObfsKey,
    client_dcid: &[u8; QUIC_DCID_LEN],
    is_client: bool,
) -> Result<(u32, Vec<u8>, usize), WireError> {
    let mut mask_key = blake3::derive_key("morphpq.v1.shell1.quic", obfs_key.as_bytes());
    let res = decrypt_rfc9001_handshake_with_mask_key(datagram, &mask_key, client_dcid, is_client);
    mask_key.zeroize();
    res
}

fn decrypt_rfc9001_handshake_with_mask_key(
    datagram: &[u8],
    mask_key: &[u8; 32],
    client_dcid: &[u8; QUIC_DCID_LEN],
    is_client: bool,
) -> Result<(u32, Vec<u8>, usize), WireError> {
    let keys = Rfc9001PacketKeys::derive_handshake(mask_key, client_dcid, is_client)?;
    decrypt_long_notoken_packet(datagram, 0xE0, &keys)
}

type ArmedClientHandshakeCids = (
    [u8; QUIC_DCID_LEN],
    [u8; QUIC_DCID_LEN],
    [u8; QUIC_DCID_LEN],
);

#[derive(Clone)]
struct ArmedRetryToken {
    bound_hid: Option<[u8; 8]>,
    token: [u8; COOKIE_REPLY_LEN],
}

impl Drop for ArmedRetryToken {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

/// Reversible RFC 9000 / RFC 9001 QUIC v1 anti-DPI wire mask keyed by a rotatable [`ObfsKey`].
#[derive(Clone)]
pub struct QuicV1Mask {
    mask_key: [u8; 32],
    fmask_key: [u8; 32],
    mac1_key: [u8; 32],
    nonce_seed: [u8; 32],
    ech_seed_key: [u8; 32],
    custom_sni: Option<Arc<str>>,
    pn_counter: Arc<AtomicU64>,
    initial_pn_counter: Arc<AtomicU32>,
    zero_rtt_pn_counter: Arc<AtomicU32>,
    handshake_pn_counter: Arc<AtomicU32>,
    conn_dcid: Arc<AtomicU64>,
    pending_client_hs: Arc<Mutex<Option<ArmedClientHandshakeCids>>>,
    pending_retry_token: Arc<Mutex<Option<ArmedRetryToken>>>,
    initial_gate: Arc<InitialGateSketch>,
}

impl Drop for QuicV1Mask {
    fn drop(&mut self) {
        self.mask_key.zeroize();
        self.fmask_key.zeroize();
        self.mac1_key.zeroize();
        self.nonce_seed.zeroize();
        self.ech_seed_key.zeroize();
    }
}

impl QuicV1Mask {
    /// Construct a `QuicV1Mask` keyed by a dedicated rotatable [`ObfsKey`] and an explicit
    /// custom HTTP/3 SNI hostname (`4..=19` ASCII chars).
    pub fn with_obfs_key_and_sni(
        bundle: &ServerPublicBundle,
        obfs_key: &ObfsKey,
        sni: &str,
    ) -> Result<Self, WireError> {
        validate_shell1_sni(sni)?;
        let mut instance = Self::with_obfs_key(bundle, obfs_key);
        instance.custom_sni = Some(Arc::from(sni));
        Ok(instance)
    }

    /// Construct a `QuicV1Mask` keyed by a dedicated rotatable [`ObfsKey`], dynamically rotating
    /// per-handshake HTTP/3 SNI, GREASE codepoints, cipher suites, and extension order.
    pub fn with_obfs_key(bundle: &ServerPublicBundle, obfs_key: &ObfsKey) -> Self {
        let mask_key = blake3::derive_key("morphpq.v1.shell1.quic", obfs_key.as_bytes());
        let ech_seed_key = blake3::derive_key("morphpq.v5.shell1.ech.knock", &mask_key);
        let mac1_key = bundle.mac1_key();
        let fmask_key = bundle.fmask_key();
        let mut nonce_seed = [0u8; 32];
        OsRng.fill_bytes(&mut nonce_seed);
        let initial_pn = u64::from(OsRng.next_u32());
        let initial_dcid = OsRng.next_u64();
        let initial_gate = Arc::new(InitialGateSketch::new(&mask_key));
        Self {
            mask_key,
            fmask_key,
            mac1_key,
            nonce_seed,
            ech_seed_key,
            custom_sni: None,
            pn_counter: Arc::new(AtomicU64::new(initial_pn)),
            initial_pn_counter: Arc::new(AtomicU32::new(0)),
            zero_rtt_pn_counter: Arc::new(AtomicU32::new(0)),
            handshake_pn_counter: Arc::new(AtomicU32::new(0)),
            conn_dcid: Arc::new(AtomicU64::new(initial_dcid)),
            pending_client_hs: Arc::new(Mutex::new(None)),
            pending_retry_token: Arc::new(Mutex::new(None)),
            initial_gate,
        }
    }

    /// Construct a `QuicV1Mask` using [`ObfsKey::from_bundle_fallback`] (backward-compatibility).
    pub fn new(bundle: &ServerPublicBundle) -> Self {
        Self::with_obfs_key(bundle, &ObfsKey::from_bundle_fallback(bundle))
    }

    /// Return this instance's current flow-stable 8-byte outer QUIC transport DCID.
    pub fn connection_dcid(&self) -> [u8; QUIC_DCID_LEN] {
        self.conn_dcid.load(Ordering::Relaxed).to_be_bytes()
    }

    /// Rotate the flow-stable 8-byte outer QUIC transport DCID (RFC 9000 §9.5 path migration).
    pub fn rotate_connection_dcid(&self) -> [u8; QUIC_DCID_LEN] {
        let next = OsRng.next_u64();
        self.conn_dcid.store(next, Ordering::Relaxed);
        next.to_be_bytes()
    }

    /// Access the shared `16 KiB` lock-free [`InitialGateSketch`].
    pub fn initial_gate(&self) -> &Arc<InitialGateSketch> {
        &self.initial_gate
    }

    /// Check whether both `Client Initial PN=0` and `Client Initial PN=1` cover datagrams have been
    /// cryptographically verified for `client_dcid`.
    pub fn has_completed_initial(&self, client_dcid: &[u8; QUIC_DCID_LEN]) -> bool {
        self.initial_gate.is_complete(client_dcid)
    }

    /// Check whether both `Client Initial` cover datagrams have been verified for `handshake_id`.
    pub fn has_completed_initial_for_handshake(&self, handshake_id: &[u8; 8]) -> bool {
        let (c_dcid, _, _) = self.derive_handshake_cid_triple(handshake_id);
        self.initial_gate.is_complete(&c_dcid)
    }

    /// Wrap a complete 3-fragment client handshake flight into **5 UDP datagrams** (`<= 1,232 B`):
    /// - Datagrams 0 & 1: `2 × QUIC Initial (0xC0)` carrying a 100% genuine Chrome 133+ HTTP/3
    ///   `ClientHello` (`ML-KEM-768` + `<= 240 B` HPKE `ClientECH`, plus echoed `Retry Token` on
    ///   `attempt == 1`).
    /// - Datagrams 2, 3, 4: `3 × QUIC 0-RTT (0xD0)` carrying `WIRE_CLIENT_FRAG[0..3]` inside
    ///   `ObfsKey`-encrypted RFC 9221 `DATAGRAM_WITH_LEN (0x31)` frames.
    pub fn wrap_client_flight(&self, raw_frags: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, WireError> {
        if raw_frags.len() != CLIENT_FRAG_COUNT {
            return Err(WireError::InvalidFrame);
        }
        let Some((wt0, _, handshake_id)) = self.detect_handshake_fragment_info(&raw_frags[0]) else {
            return Err(WireError::InvalidFrame);
        };
        if wt0 != WIRE_CLIENT_FRAG {
            return Err(WireError::InvalidFrame);
        }

        let retry_tok = self.take_or_bind_retry_token(&handshake_id);
        self.wrap_client_flight_with_token(raw_frags, retry_tok.as_ref().map(|t| t.as_slice()))
    }

    /// Wrap a 3-fragment client handshake flight with an optional explicit RFC 9000 `Initial` token.
    pub fn wrap_client_flight_with_token(
        &self,
        raw_frags: &[Vec<u8>],
        retry_token: Option<&[u8]>,
    ) -> Result<Vec<Vec<u8>>, WireError> {
        if raw_frags.len() != CLIENT_FRAG_COUNT {
            return Err(WireError::InvalidFrame);
        }
        if let Some(tok) = retry_token {
            if tok.len() != COOKIE_REPLY_LEN {
                return Err(WireError::InvalidConfig);
            }
        }
        let Some((wt0, _, handshake_id)) = self.detect_handshake_fragment_info(&raw_frags[0]) else {
            return Err(WireError::InvalidFrame);
        };
        if wt0 != WIRE_CLIENT_FRAG {
            return Err(WireError::InvalidFrame);
        }
        let mut seen_mask = 0u8;
        for frag in raw_frags {
            let Some((wt, idx, hid)) = self.detect_handshake_fragment_info(frag) else {
                return Err(WireError::InvalidFrame);
            };
            if wt != WIRE_CLIENT_FRAG || hid != handshake_id || idx >= CLIENT_FRAG_COUNT as u8 {
                return Err(WireError::InvalidFrame);
            }
            if frag.len() != if idx == 0 { CH_FRAG0_RAW_LEN } else { CH_FRAGN_RAW_LEN } {
                return Err(WireError::InvalidFrame);
            }
            seen_mask |= 1u8 << idx;
        }
        if seen_mask != 0x07 {
            return Err(WireError::InvalidFrame);
        }

        let (c_dcid, c_scid, _s_scid) = self.derive_handshake_cid_triple(&handshake_id);
        let (c0_split, full_ch) = self.build_deterministic_client_hello_cover(&c_dcid, &c_scid)?;

        let mut out = Vec::with_capacity(QUIC_CLIENT_FLIGHT_DATAGRAMS);
        out.push(self.seal_client_initial_cover_packet(
            &c_dcid,
            &c_scid,
            retry_token,
            0,
            &full_ch[..c0_split],
        )?);
        out.push(self.seal_client_initial_cover_packet(
            &c_dcid,
            &c_scid,
            retry_token,
            c0_split,
            &full_ch[c0_split..],
        )?);
        for frag in raw_frags {
            out.push(self.wrap_client_0rtt_fragment(&c_dcid, &c_scid, frag)?);
        }
        Ok(out)
    }

    fn take_or_bind_retry_token(&self, handshake_id: &[u8; 8]) -> Option<[u8; COOKIE_REPLY_LEN]> {
        let Ok(mut g) = self.pending_retry_token.lock() else {
            return None;
        };
        match g.as_mut() {
            Some(armed) => match armed.bound_hid {
                None => {
                    armed.bound_hid = Some(*handshake_id);
                    Some(armed.token)
                }
                Some(h) if h == *handshake_id => Some(armed.token),
                Some(_) => {
                    *g = None;
                    None
                }
            },
            None => None,
        }
    }

    /// Wrap a single `morphpq-core` frame:
    /// - Client handshake fragment (`WIRE_CLIENT_FRAG`): wrapped as `QUIC 0-RTT (0xD0)` (`1,200..=1,232 B`;
    ///   full handshakes should emit the 5-datagram flight via [`QuicV1Mask::wrap_client_flight`]).
    /// - Server handshake fragment (`WIRE_SERVER_FRAG`):
    ///   - `frag_idx == 0`: `Server Initial (0xC0, PN=0)` with legal `ServerHello` (`0` `0x0039`).
    ///   - `frag_idx == 1`: Coalesced `[Server Initial (0xC0, PN=1) || Server Handshake (0xE0, PN=0)]`.
    /// - `CookieReply` (`76 B`): `115 B` RFC 9000 §17.2.5 `QUIC Retry (0xF0)` with RFC 9001 Integrity Tag.
    /// - Transport / `PqResume` frames: `1-RTT` Short-Header (`0x40`, coalesced with `92 B` `Client
    ///   Handshake 0xE0` on the first outbound client transport packet).
    pub fn wrap(&self, raw_frame: &[u8]) -> Result<Vec<u8>, WireError> {
        if raw_frame.is_empty() || raw_frame.len() > MAX_QUIC_PAYLOAD_LEN {
            return Err(WireError::InvalidFrame);
        }
        if let Some((wire_type, frag_idx, handshake_id)) =
            self.detect_handshake_fragment_info(raw_frame)
        {
            let (c_dcid, c_scid, s_scid) = self.derive_handshake_cid_triple(&handshake_id);
            if wire_type == WIRE_CLIENT_FRAG {
                return self.wrap_client_0rtt_fragment(&c_dcid, &c_scid, raw_frame);
            } else {
                return self.wrap_server_handshake_fragment(
                    &c_dcid,
                    &c_scid,
                    &s_scid,
                    frag_idx,
                    raw_frame,
                );
            }
        }
        if raw_frame.len() == COOKIE_REPLY_LEN
            && raw_frame[0] == MSG_COOKIE_REPLY
            && raw_frame[1..4] == [0, 0, 0]
        {
            let mut hid = [0u8; 8];
            hid.copy_from_slice(&raw_frame[4..12]);
            let (c_dcid, c_scid, s_scid) = self.derive_handshake_cid_triple(&hid);
            return self.wrap_cookie_retry_packet(&c_dcid, &c_scid, &s_scid, raw_frame);
        }
        let dcid = self.connection_dcid();
        if QUIC_COALESCED_HANDSHAKE_LEN + QUIC_MASK_OVERHEAD + raw_frame.len()
            <= QUIC_HANDSHAKE_MTU_CEILING
        {
            let armed = self
                .pending_client_hs
                .lock()
                .ok()
                .and_then(|mut g| g.take());
            if let Some((c_dcid, s_scid, c_scid)) = armed {
                let max_short_pad = QUIC_HANDSHAKE_MTU_CEILING
                    .saturating_sub(
                        QUIC_COALESCED_HANDSHAKE_LEN + QUIC_MASK_OVERHEAD + raw_frame.len(),
                    )
                    .min(MAX_QUIC_HANDSHAKE_PAD - 1);
                let mut coalesced =
                    self.build_client_handshake_fin_packet(&c_dcid, &s_scid, &c_scid)?;
                let short_pkt = self.wrap_inner_with_max_pad(&dcid, raw_frame, max_short_pad)?;
                coalesced.extend_from_slice(&short_pkt);
                return Ok(coalesced);
            }
        }
        let max_pad = QUIC_HANDSHAKE_MTU_CEILING
            .saturating_sub(QUIC_MASK_OVERHEAD + raw_frame.len())
            .min(MAX_QUIC_HANDSHAKE_PAD - 1);
        self.wrap_inner_with_max_pad(&dcid, raw_frame, max_pad)
    }

    fn build_deterministic_client_hello_cover(
        &self,
        client_dcid: &[u8; QUIC_DCID_LEN],
        hdr_scid: &[u8; QUIC_DCID_LEN],
    ) -> Result<(usize, Vec<u8>), WireError> {
        let mut drbg =
            KeyedBlake3Drbg::new(&self.mask_key, b"morphpq.v5.shell1.ch.drbg", client_dcid, hdr_scid);

        let mut client_random = [0u8; 32];
        drbg.fill_bytes(&mut client_random);

        let sni_seed_a = (drbg.next_u32() & 0xFF) as u8;
        let sni_seed_b = (drbg.next_u32() & 0xFF) as u8;
        let (synth_sni, synth_sni_len) = synthesize_polymorphic_sni(sni_seed_a, sni_seed_b);
        let active_sni_bytes: &[u8] = self
            .custom_sni
            .as_deref()
            .map(str::as_bytes)
            .unwrap_or(&synth_sni[..synth_sni_len]);
        let active_sni_str =
            core::str::from_utf8(active_sni_bytes).map_err(|_| WireError::InvalidConfig)?;

        let g_cs = GREASE_U16[(drbg.next_u32() as usize) & 0x0F];
        let g_grp = GREASE_U16[(drbg.next_u32() as usize) & 0x0F];
        let g_ver = GREASE_U16[(drbg.next_u32() as usize) & 0x0F];
        let g_ext0 = GREASE_U16[(drbg.next_u32() as usize) & 0x0F];
        let mut g_ext1 = GREASE_U16[(drbg.next_u32() as usize) & 0x0F];
        if g_ext1 == g_ext0 {
            g_ext1 = if g_ext0 == 0xFAFA { 0x0A0A } else { 0xFAFA };
        }

        let mut cipher_suites = Vec::with_capacity(8);
        match drbg.next_u32() & 0x03 {
            0 => {
                push_u16_be(&mut cipher_suites, g_cs);
                cipher_suites.extend_from_slice(&[0x13, 0x01, 0x13, 0x02, 0x13, 0x03]);
            }
            1 => {
                push_u16_be(&mut cipher_suites, g_cs);
                cipher_suites.extend_from_slice(&[0x13, 0x03, 0x13, 0x01, 0x13, 0x02]);
            }
            2 => {
                cipher_suites.extend_from_slice(&[0x13, 0x01, 0x13, 0x02, 0x13, 0x03]);
            }
            _ => {
                push_u16_be(&mut cipher_suites, g_cs);
                cipher_suites.extend_from_slice(&[0x13, 0x01, 0x13, 0x03]);
            }
        }

        let mut seed_d = Zeroizing::new([0u8; 32]);
        let mut seed_z = Zeroizing::new([0u8; 32]);
        let mut x_seed = Zeroizing::new([0u8; 32]);
        drbg.fill_bytes(&mut *seed_d);
        drbg.fill_bytes(&mut *seed_z);
        drbg.fill_bytes(&mut *x_seed);
        let (mlkem_ek, mlkem_dk) = ml_kem_768::KG::keygen_from_seed(*seed_d, *seed_z);
        drop(mlkem_dk);
        let mlkem_ek_bytes = mlkem_ek.into_bytes();
        let x25519_pk_bytes = X25519Public::from(&X25519Secret::from(*x_seed)).to_bytes();

        let mut mid_exts: Vec<Vec<u8>> = Vec::with_capacity(12);

        // 1. server_name (0x0000)
        {
            let list_len = 3 + active_sni_bytes.len();
            let mut e = Vec::with_capacity(4 + 2 + list_len);
            push_ext_hdr(&mut e, 0x0000, 2 + list_len);
            push_u16_be(&mut e, list_len as u16);
            e.push(0x00);
            push_u16_be(&mut e, active_sni_bytes.len() as u16);
            e.extend_from_slice(active_sni_bytes);
            mid_exts.push(e);
        }

        // 2. ALPN (0x0010): "h3"
        mid_exts.push(vec![0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'3']);

        // 3. supported_versions (0x002B): GREASE + TLS 1.3 (0x0304)
        {
            let mut e = Vec::with_capacity(9);
            push_ext_hdr(&mut e, 0x002B, 5);
            e.push(0x04);
            push_u16_be(&mut e, g_ver);
            e.extend_from_slice(&[0x03, 0x04]);
            mid_exts.push(e);
        }

        // 4. supported_groups (0x000A): GREASE, X25519MLKEM768 (0x11EC), x25519, secp256r1
        {
            let mut e = Vec::with_capacity(14);
            push_ext_hdr(&mut e, 0x000A, 10);
            push_u16_be(&mut e, 8);
            push_u16_be(&mut e, g_grp);
            e.extend_from_slice(&[0x11, 0xEC, 0x00, 0x1D, 0x00, 0x17]);
            mid_exts.push(e);
        }

        // 5. signature_algorithms (0x000D)
        {
            let sigs: &[u8] = if (drbg.next_u32() & 1) == 0 {
                &[0x04, 0x03, 0x08, 0x04, 0x05, 0x03, 0x08, 0x07]
            } else {
                &[0x04, 0x03, 0x08, 0x04, 0x05, 0x03, 0x08, 0x05, 0x08, 0x07]
            };
            let mut e = Vec::with_capacity(6 + sigs.len());
            push_ext_hdr(&mut e, 0x000D, 2 + sigs.len());
            push_u16_be(&mut e, sigs.len() as u16);
            e.extend_from_slice(sigs);
            mid_exts.push(e);
        }

        // 6. psk_key_exchange_modes (0x002D): psk_dhe_ke (1)
        mid_exts.push(vec![0x00, 0x2D, 0x00, 0x02, 0x01, 0x01]);

        // 7. compress_certificate (0x001B): Brotli
        mid_exts.push(vec![0x00, 0x1B, 0x00, 0x03, 0x02, 0x00, 0x02]);

        // 8. application_settings / ALPS (0x44CD): "h3"
        mid_exts.push(vec![0x44, 0xCD, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'3']);

        // 9. early_data (0x002A): empty (RFC 8446 §4.2.10 — pairs with following 0-RTT 0xD0 flight)
        mid_exts.push(vec![0x00, 0x2A, 0x00, 0x00]);

        // 10. quic_transport_parameters (0x0039)
        {
            let grease_n = 3u16 + ((drbg.next_u32() & 0x7F) as u16);
            let grease_tp_id = 27u16 + 31u16 * grease_n;
            let grease_tp_vi = (0x4000u16 | (grease_tp_id & 0x3FFF)).to_be_bytes();
            let mut tp = Vec::with_capacity(40);
            // max_idle_timeout (0x01) = 30000 ms (4B varint 0x80007530)
            tp.extend_from_slice(&[0x01, 0x04, 0x80, 0x00, 0x75, 0x30]);
            // initial_max_data (0x04) = 1048576 (4B varint 0x80100000)
            tp.extend_from_slice(&[0x04, 0x04, 0x80, 0x10, 0x00, 0x00]);
            // initial_max_streams_bidi (0x08) = 100 (2B varint 0x4064)
            tp.extend_from_slice(&[0x08, 0x02, 0x40, 0x64]);
            // initial_source_connection_id (0x0F) = hdr_scid (8 B)
            tp.extend_from_slice(&[0x0F, 0x08]);
            tp.extend_from_slice(hdr_scid);
            // max_datagram_frame_size (0x20, RFC 9221) = 65535 (4B varint 0x8000FFFF)
            tp.extend_from_slice(&[0x20, 0x04, 0x80, 0x00, 0xFF, 0xFF]);
            // polymorphic GREASE transport parameter (0 B or 1 B value)
            tp.extend_from_slice(&grease_tp_vi);
            if (drbg.next_u32() & 1) == 0 {
                tp.push(0x00);
            } else {
                tp.push(0x01);
                tp.push((drbg.next_u32() & 0xFF) as u8);
            }
            let mut e = Vec::with_capacity(4 + tp.len());
            push_ext_hdr(&mut e, 0x0039, tp.len());
            e.extend_from_slice(&tp);
            mid_exts.push(e);
        }

        // 11. key_share (0x0033): [GREASE (1 B), 0x11EC X25519MLKEM768 (1,216 B)]
        {
            let shares_len = 5 + (4 + 1_216); // 1,225 B
            let mut e = Vec::with_capacity(4 + 2 + shares_len);
            push_ext_hdr(&mut e, 0x0033, 2 + shares_len);
            push_u16_be(&mut e, shares_len as u16);
            push_u16_be(&mut e, g_grp);
            push_u16_be(&mut e, 1);
            e.push(0x00);
            push_u16_be(&mut e, 0x11EC);
            push_u16_be(&mut e, 1_216);
            e.extend_from_slice(&mlkem_ek_bytes);
            e.extend_from_slice(&x25519_pk_bytes);
            mid_exts.push(e);
        }

        // 12. encrypted_client_hello (0xFE0D): Genuine RFC 9180 HPKE ClientECH (144..=240 B ct)
        {
            let ech_cfg = EchNodeConfig::derive_from_knock_key(&self.ech_seed_key, active_sni_str);
            let inner_sni = format!(
                "h3-{:02x}{:02x}.internal.{active_sni_str}",
                client_random[0], client_random[1]
            );
            let ech_ext = build_rfc9849_client_ech_extension(
                &mut drbg,
                &ech_cfg,
                &inner_sni,
                &client_random,
            )?;
            mid_exts.push(ech_ext);
        }

        // Fisher-Yates permutation of non-fixed middle extensions (Chrome 106+ parity)
        for i in (1..mid_exts.len()).rev() {
            let j = (drbg.next_u32() as usize) % (i + 1);
            mid_exts.swap(i, j);
        }

        // Final extension: pre_shared_key (0x0029, MUST be last per RFC 8446 §4.2.11)
        let mut ticket_id = [0u8; 32];
        drbg.fill_bytes(&mut ticket_id);
        let obfs_ticket_age = drbg.next_u32();
        // PSK body: identities_len(2=38) + id_len(2=32) + id(32) + age(4) + binders_len(2=33) + b_len(1=32) + binder(32) = 75 B
        const PSK_EXT_BODY_LEN: usize = 2 + (2 + 32 + 4) + 2 + (1 + 32);

        let mut exts = Vec::with_capacity(1_760);
        push_ext_hdr(&mut exts, g_ext0, 0);
        for ext in mid_exts {
            exts.extend_from_slice(&ext);
        }
        push_ext_hdr(&mut exts, g_ext1, 1);
        exts.push(0x00);
        push_ext_hdr(&mut exts, 0x0029, PSK_EXT_BODY_LEN);
        push_u16_be(&mut exts, 38); // identities byte len
        push_u16_be(&mut exts, 32);
        exts.extend_from_slice(&ticket_id);
        exts.extend_from_slice(&obfs_ticket_age.to_be_bytes());
        push_u16_be(&mut exts, 33); // binders byte len
        exts.push(32);
        exts.extend_from_slice(&[0u8; 32]); // binder placeholder

        let hs_len = 2 + 32 + 1 + 2 + cipher_suites.len() + 2 + 2 + exts.len();
        let mut full_ch = Vec::with_capacity(4 + hs_len);
        full_ch.push(0x01); // ClientHello
        full_ch.push(((hs_len >> 16) & 0xFF) as u8);
        full_ch.push(((hs_len >> 8) & 0xFF) as u8);
        full_ch.push((hs_len & 0xFF) as u8);
        full_ch.extend_from_slice(&[0x03, 0x03]);
        full_ch.extend_from_slice(&client_random);
        full_ch.push(0x00); // QUIC RFC 9001 §8.4 empty legacy_session_id
        push_u16_be(&mut full_ch, cipher_suites.len() as u16);
        full_ch.extend_from_slice(&cipher_suites);
        full_ch.extend_from_slice(&[0x01, 0x00]);
        push_u16_be(&mut full_ch, exts.len() as u16);
        full_ch.extend_from_slice(&exts);
        debug_assert_eq!(full_ch.len(), 4 + hs_len);

        let c0_split = self.derive_client_initial_c0_split(client_dcid, hdr_scid);

        // Authenticate RFC 8446 §4.2.11 32-byte PSK binder over PN=1 CRYPTO chunk prefix
        let binder_start = full_ch.len() - 32;
        let mut bh = ZeroizingHasher::new_keyed(&self.mask_key);
        bh.update(b"morphpq.v5.shell1.psk.binder");
        bh.update(client_dcid);
        bh.update(hdr_scid);
        bh.update(&(c0_split as u16).to_be_bytes());
        bh.update(&full_ch[c0_split..binder_start]);
        let binder = *bh.finalize().as_bytes();
        full_ch[binder_start..].copy_from_slice(&binder);

        Ok((c0_split, full_ch))
    }

    fn derive_client_initial_c0_split(
        &self,
        client_dcid: &[u8; QUIC_DCID_LEN],
        hdr_scid: &[u8; QUIC_DCID_LEN],
    ) -> usize {
        let mut h = ZeroizingHasher::new_keyed(&self.mask_key);
        h.update(b"morphpq.v5.shell1.c0.split");
        h.update(client_dcid);
        h.update(hdr_scid);
        let d = h.finalize();
        920 + (usize::from(d.as_bytes()[0]) % 73)
    }

    fn seal_client_initial_cover_packet(
        &self,
        client_dcid: &[u8; QUIC_DCID_LEN],
        hdr_scid: &[u8; QUIC_DCID_LEN],
        retry_token: Option<&[u8]>,
        crypto_offset: usize,
        crypto_data: &[u8],
    ) -> Result<Vec<u8>, WireError> {
        let pn16 = (self.initial_pn_counter.fetch_add(1, Ordering::Relaxed) & 0xFFFF) as u16;
        let tok_bytes = retry_token.unwrap_or(&[]);
        let tok_vlen = if tok_bytes.len() < 64 { 1 } else { 2 };
        let hdr_before_pn_len =
            1 + 4 + 1 + QUIC_DCID_LEN + 1 + QUIC_DCID_LEN + tok_vlen + tok_bytes.len() + 2;
        let off_vlen = if crypto_offset < 64 { 1 } else { 2 };
        let len_vlen = if crypto_data.len() < 64 { 1 } else { 2 };
        let crypto_hdr_len = 1 + off_vlen + len_vlen;
        let base_wire_before_pad =
            hdr_before_pn_len + 2 + crypto_hdr_len + crypto_data.len() + 16;
        if base_wire_before_pad > QUIC_HANDSHAKE_MTU_CEILING {
            return Err(WireError::InvalidFrame);
        }
        let pad_len = Self::sample_initial_pad_len_for_pt(base_wire_before_pad, true);

        let quic_pt_len = crypto_hdr_len + crypto_data.len() + pad_len;
        let rem_len = 2 + quic_pt_len + 16;
        let varint_rem_len = (0x4000u16 | (rem_len as u16)).to_be_bytes();

        let mut out = Vec::with_capacity(hdr_before_pn_len + rem_len);
        out.push(UNMASKED_INITIAL_FIRST_BYTE_2BPN);
        out.extend_from_slice(&QUIC_V1_VERSION_BYTES);
        out.push(QUIC_DCID_LEN as u8);
        out.extend_from_slice(client_dcid);
        out.push(QUIC_DCID_LEN as u8);
        out.extend_from_slice(hdr_scid);
        encode_quic_varint_small(tok_bytes.len(), &mut out)?;
        out.extend_from_slice(tok_bytes);
        out.extend_from_slice(&varint_rem_len);
        out.extend_from_slice(&pn16.to_be_bytes());

        let payload_offset = out.len();
        out.push(QUIC_FRAME_CRYPTO);
        encode_quic_varint_small(crypto_offset, &mut out)?;
        encode_quic_varint_small(crypto_data.len(), &mut out)?;
        out.extend_from_slice(crypto_data);
        if pad_len > 0 {
            out.resize(out.len() + pad_len, QUIC_FRAME_PADDING);
        }

        let keys = Rfc9001PacketKeys::derive(client_dcid, true)?;
        let aad_hdr = out[..payload_offset].to_vec();
        let gcm_tag = keys
            .aead
            .seal_in_place_separate_tag(
                keys.make_nonce(u64::from(pn16)),
                Aad::from(&aad_hdr),
                &mut out[payload_offset..],
            )
            .map_err(|_| WireError::CryptoFailure)?;
        out.extend_from_slice(gcm_tag.as_ref());

        let pn_offset = payload_offset - 2;
        let sample_offset = pn_offset + 4;
        let hp_mask = keys
            .hp
            .new_mask(&out[sample_offset..sample_offset + 16])
            .map_err(|_| WireError::CryptoFailure)?;
        out[0] ^= hp_mask[0] & 0x0F;
        out[pn_offset] ^= hp_mask[1];
        out[pn_offset + 1] ^= hp_mask[2];
        Ok(out)
    }

    fn build_obfs_envelope(
        &self,
        client_dcid: &[u8; QUIC_DCID_LEN],
        hdr_dcid: &[u8; QUIC_DCID_LEN],
        hdr_scid: &[u8; QUIC_DCID_LEN],
        raw_frame: &[u8],
    ) -> Zeroizing<Vec<u8>> {
        let mut obfs_nonce = [0u8; 4];
        OsRng.fill_bytes(&mut obfs_nonce);
        let mut obfs_ks = Zeroizing::new(vec![0u8; raw_frame.len()]);
        self.fill_initial_obfs_keystream(client_dcid, &obfs_nonce, &mut obfs_ks);

        let mut masked_payload = Zeroizing::new(Vec::with_capacity(raw_frame.len()));
        for (i, &b) in raw_frame.iter().enumerate() {
            masked_payload.push(b ^ obfs_ks[i]);
        }
        let inner_tag = self.compute_initial_obfs_tag(
            client_dcid,
            hdr_dcid,
            hdr_scid,
            &obfs_nonce,
            &masked_payload,
        );

        let mut envelope = Zeroizing::new(Vec::with_capacity(8 + raw_frame.len()));
        envelope.extend_from_slice(&obfs_nonce);
        envelope.extend_from_slice(&inner_tag);
        envelope.extend_from_slice(&masked_payload);
        envelope
    }

    fn open_obfs_envelope(
        &self,
        client_dcid: &[u8; QUIC_DCID_LEN],
        hdr_dcid: &[u8; QUIC_DCID_LEN],
        hdr_scid: &[u8; QUIC_DCID_LEN],
        envelope: &[u8],
    ) -> Result<Vec<u8>, WireError> {
        if envelope.len() < 9 {
            return Err(WireError::SilentDrop);
        }
        let mut obfs_nonce = [0u8; 4];
        obfs_nonce.copy_from_slice(&envelope[..4]);
        let received_tag = &envelope[4..8];
        let masked_payload = &envelope[8..];
        if masked_payload.is_empty() || masked_payload.len() > MAX_QUIC_PAYLOAD_LEN {
            return Err(WireError::SilentDrop);
        }
        let expected_tag = self.compute_initial_obfs_tag(
            client_dcid,
            hdr_dcid,
            hdr_scid,
            &obfs_nonce,
            masked_payload,
        );
        if expected_tag.ct_eq(received_tag).unwrap_u8() != 1 {
            return Err(WireError::SilentDrop);
        }
        let mut obfs_ks = Zeroizing::new(vec![0u8; masked_payload.len()]);
        self.fill_initial_obfs_keystream(client_dcid, &obfs_nonce, &mut obfs_ks);
        let mut raw_frame = Vec::with_capacity(masked_payload.len());
        for (i, &b) in masked_payload.iter().enumerate() {
            raw_frame.push(b ^ obfs_ks[i]);
        }
        Ok(raw_frame)
    }

    fn wrap_client_0rtt_fragment(
        &self,
        client_dcid: &[u8; QUIC_DCID_LEN],
        hdr_scid: &[u8; QUIC_DCID_LEN],
        raw_frame: &[u8],
    ) -> Result<Vec<u8>, WireError> {
        if raw_frame.len() != CH_FRAG0_RAW_LEN && raw_frame.len() != CH_FRAGN_RAW_LEN {
            return Err(WireError::InvalidFrame);
        }
        let pn16 = (self.zero_rtt_pn_counter.fetch_add(1, Ordering::Relaxed) & 0xFFFF) as u16;
        let envelope = self.build_obfs_envelope(client_dcid, client_dcid, hdr_scid, raw_frame);
        let env_len = envelope.len();
        let dgram_hdr_len = 1 + 2; // 0x31 DATAGRAM_WITH_LEN + 2B varint length
        let base_wire_before_pad = QUIC_0RTT_HEADER_LEN + 2 + dgram_hdr_len + env_len + 16;
        let pad_len = Self::sample_initial_pad_len_for_pt(base_wire_before_pad, true);

        let quic_pt_len = dgram_hdr_len + env_len + pad_len;
        let rem_len = 2 + quic_pt_len + 16;
        let varint_rem_len = (0x4000u16 | (rem_len as u16)).to_be_bytes();

        let mut out = Vec::with_capacity(QUIC_0RTT_HEADER_LEN + rem_len);
        out.push(UNMASKED_0RTT_FIRST_BYTE_2BPN);
        out.extend_from_slice(&QUIC_V1_VERSION_BYTES);
        out.push(QUIC_DCID_LEN as u8);
        out.extend_from_slice(client_dcid);
        out.push(QUIC_DCID_LEN as u8);
        out.extend_from_slice(hdr_scid);
        out.extend_from_slice(&varint_rem_len);
        out.extend_from_slice(&pn16.to_be_bytes());

        out.push(QUIC_FRAME_DATAGRAM_WITH_LEN);
        out.extend_from_slice(&(0x4000u16 | (env_len as u16)).to_be_bytes());
        out.extend_from_slice(&envelope);
        if pad_len > 0 {
            out.resize(out.len() + pad_len, QUIC_FRAME_PADDING);
        }

        let keys = Rfc9001PacketKeys::derive_0rtt(&self.mask_key, client_dcid)?;
        let mut aad_hdr = [0u8; 27];
        aad_hdr.copy_from_slice(&out[..27]);
        let gcm_tag = keys
            .aead
            .seal_in_place_separate_tag(
                keys.make_nonce(u64::from(pn16)),
                Aad::from(&aad_hdr),
                &mut out[27..],
            )
            .map_err(|_| WireError::CryptoFailure)?;
        out.extend_from_slice(gcm_tag.as_ref());

        let hp_mask = keys
            .hp
            .new_mask(&out[29..45])
            .map_err(|_| WireError::CryptoFailure)?;
        out[0] ^= hp_mask[0] & 0x0F;
        out[25] ^= hp_mask[1];
        out[26] ^= hp_mask[2];
        Ok(out)
    }

    fn negotiated_server_cipher(&self, client_dcid: &[u8; QUIC_DCID_LEN], hdr_scid: &[u8; QUIC_DCID_LEN]) -> [u8; 2] {
        let mut drbg =
            KeyedBlake3Drbg::new(&self.mask_key, b"morphpq.v5.shell1.ch.drbg", client_dcid, hdr_scid);
        let mut skip = [0u8; 32];
        drbg.fill_bytes(&mut skip);
        let _ = drbg.next_u32();
        let _ = drbg.next_u32();
        for _ in 0..5 {
            let _ = drbg.next_u32();
        }
        if (drbg.next_u32() & 0x03) == 1 {
            [0x13, 0x03]
        } else {
            [0x13, 0x01]
        }
    }

    fn derive_legal_sh_part1_bytes(
        &self,
        client_dcid: &[u8; QUIC_DCID_LEN],
        hdr_scid: &[u8; QUIC_DCID_LEN],
    ) -> [u8; LEGAL_SH_PART1_LEN] {
        let mut h = ZeroizingHasher::new_keyed(&self.mask_key);
        h.update(b"morphpq.v5.shell1.legal.sh.part1");
        h.update(client_dcid);
        h.update(hdr_scid);
        let mut buf = [0u8; 38];
        h.fill_xof(&mut buf);
        let mut x_seed = Zeroizing::new([0u8; 32]);
        x_seed.copy_from_slice(&buf[6..38]);
        let pk = X25519Public::from(&X25519Secret::from(*x_seed)).to_bytes();
        buf[6..38].copy_from_slice(&pk);
        buf
    }

    fn derive_legal_sh_part0_tail(
        &self,
        client_dcid: &[u8; QUIC_DCID_LEN],
        obfs_nonce: &[u8; 4],
        out: &mut [u8; 236],
    ) {
        let mut h = ZeroizingHasher::new_keyed(&self.mask_key);
        h.update(b"morphpq.v5.shell1.legal.sh.ct.tail");
        h.update(client_dcid);
        h.update(obfs_nonce);
        h.fill_xof(out);
    }

    fn wrap_server_handshake_fragment(
        &self,
        client_dcid: &[u8; QUIC_DCID_LEN],
        hdr_dcid: &[u8; QUIC_DCID_LEN],
        hdr_scid: &[u8; QUIC_DCID_LEN],
        frag_idx: u8,
        raw_frame: &[u8],
    ) -> Result<Vec<u8>, WireError> {
        if raw_frame.len() != SH_FRAG_RAW_LEN {
            return Err(WireError::InvalidFrame);
        }
        let envelope = self.build_obfs_envelope(client_dcid, hdr_dcid, hdr_scid, raw_frame);

        match frag_idx {
            0 => {
                // Server Initial PN=0 carrying CRYPTO[0..1146] of a 100% legal 1,184 B ServerHello
                // (ZERO illegal 0x0039 quic_transport_parameters extension!).
                let negotiated_cs = self.negotiated_server_cipher(client_dcid, hdr_dcid);
                let sh_hs_len = LEGAL_SH_TOTAL_LEN - 4; // 1,180 B (0x00049C)
                let mut obfs_nonce = [0u8; 4];
                obfs_nonce.copy_from_slice(&envelope[..4]);
                let mut ct_tail = [0u8; 236];
                self.derive_legal_sh_part0_tail(client_dcid, &obfs_nonce, &mut ct_tail);

                let mut crypto0 = Vec::with_capacity(LEGAL_SH_PART0_LEN);
                crypto0.push(0x02); // ServerHello
                crypto0.push(((sh_hs_len >> 16) & 0xFF) as u8);
                crypto0.push(((sh_hs_len >> 8) & 0xFF) as u8);
                crypto0.push((sh_hs_len & 0xFF) as u8);
                crypto0.extend_from_slice(&[0x03, 0x03]);
                crypto0.extend_from_slice(&envelope[..32]); // 32 B server_random
                crypto0.push(0x00); // session_id_echo len = 0
                crypto0.extend_from_slice(&negotiated_cs);
                crypto0.push(0x00); // compression = 0
                crypto0.extend_from_slice(&LEGAL_SH_EXTS_LEN.to_be_bytes());
                crypto0.extend_from_slice(&SH_SUP_VER_EXT);
                crypto0.extend_from_slice(&SH_PSK_EXT);
                crypto0.extend_from_slice(&SH_KEY_SHARE_HDR);
                crypto0.extend_from_slice(&envelope[32..]); // 846 B into mlkem768_ct[0..846]
                crypto0.extend_from_slice(&ct_tail); // 236 B into mlkem768_ct[846..1082]
                debug_assert_eq!(crypto0.len(), LEGAL_SH_PART0_LEN);

                self.seal_server_initial_packet(client_dcid, hdr_dcid, hdr_scid, 0, &crypto0, true)
            }
            1 => {
                // Leading 91 B Server Initial (PN=1) completing CRYPTO[1146..1184] of ServerHello,
                // coalesced with Server Handshake (0xE0) carrying TLS 1.3 Finished + ServerFrag(1).
                let sh_part1 = self.derive_legal_sh_part1_bytes(client_dcid, hdr_dcid);
                let mut dgram = self.seal_server_initial_packet(
                    client_dcid,
                    hdr_dcid,
                    hdr_scid,
                    LEGAL_SH_PART0_LEN,
                    &sh_part1,
                    false,
                )?;
                let hs_pkt = self.build_server_handshake_frag1_packet(
                    client_dcid,
                    hdr_dcid,
                    hdr_scid,
                    &envelope,
                )?;
                dgram.extend_from_slice(&hs_pkt);
                Ok(dgram)
            }
            _ => Err(WireError::InvalidFrame),
        }
    }

    fn seal_server_initial_packet(
        &self,
        client_dcid: &[u8; QUIC_DCID_LEN],
        hdr_dcid: &[u8; QUIC_DCID_LEN],
        hdr_scid: &[u8; QUIC_DCID_LEN],
        crypto_offset: usize,
        crypto_data: &[u8],
        with_padding: bool,
    ) -> Result<Vec<u8>, WireError> {
        let pn16 = (self.initial_pn_counter.fetch_add(1, Ordering::Relaxed) & 0xFFFF) as u16;
        let off_vlen = if crypto_offset < 64 { 1 } else { 2 };
        let len_vlen = if crypto_data.len() < 64 { 1 } else { 2 };
        let crypto_hdr_len = 1 + off_vlen + len_vlen;
        let base_wire = QUIC_INITIAL_HEADER_LEN
            + 2
            + crypto_hdr_len
            + crypto_data.len()
            + SERVER_INITIAL_ACK_FRAME.len()
            + 16;
        let pad_len = if with_padding {
            Self::sample_initial_pad_len_for_pt(base_wire, false)
        } else {
            0
        };
        let quic_pt_len =
            crypto_hdr_len + crypto_data.len() + SERVER_INITIAL_ACK_FRAME.len() + pad_len;
        let rem_len = 2 + quic_pt_len + 16;
        let varint_rem_len = (0x4000u16 | (rem_len as u16)).to_be_bytes();

        let mut out = Vec::with_capacity(QUIC_INITIAL_HEADER_LEN + rem_len);
        out.push(UNMASKED_INITIAL_FIRST_BYTE_2BPN);
        out.extend_from_slice(&QUIC_V1_VERSION_BYTES);
        out.push(QUIC_DCID_LEN as u8);
        out.extend_from_slice(hdr_dcid);
        out.push(QUIC_DCID_LEN as u8);
        out.extend_from_slice(hdr_scid);
        out.push(0x00); // Token Length = 0 on Server Initial
        out.extend_from_slice(&varint_rem_len);
        out.extend_from_slice(&pn16.to_be_bytes());

        out.push(QUIC_FRAME_CRYPTO);
        encode_quic_varint_small(crypto_offset, &mut out)?;
        encode_quic_varint_small(crypto_data.len(), &mut out)?;
        out.extend_from_slice(crypto_data);
        out.extend_from_slice(&SERVER_INITIAL_ACK_FRAME);
        if pad_len > 0 {
            out.resize(out.len() + pad_len, QUIC_FRAME_PADDING);
        }

        let keys = Rfc9001PacketKeys::derive(client_dcid, false)?;
        let mut aad_hdr = [0u8; 28];
        aad_hdr.copy_from_slice(&out[..28]);
        let gcm_tag = keys
            .aead
            .seal_in_place_separate_tag(
                keys.make_nonce(u64::from(pn16)),
                Aad::from(&aad_hdr),
                &mut out[28..],
            )
            .map_err(|_| WireError::CryptoFailure)?;
        out.extend_from_slice(gcm_tag.as_ref());

        let hp_mask = keys
            .hp
            .new_mask(&out[30..46])
            .map_err(|_| WireError::CryptoFailure)?;
        out[0] ^= hp_mask[0] & 0x0F;
        out[26] ^= hp_mask[1];
        out[27] ^= hp_mask[2];
        Ok(out)
    }

    fn build_server_handshake_frag1_packet(
        &self,
        client_dcid: &[u8; QUIC_DCID_LEN],
        hdr_dcid: &[u8; QUIC_DCID_LEN],
        hdr_scid: &[u8; QUIC_DCID_LEN],
        envelope1: &[u8],
    ) -> Result<Vec<u8>, WireError> {
        let pn16 = (self.handshake_pn_counter.fetch_add(1, Ordering::Relaxed) & 0xFFFF) as u16;
        let verify_data =
            self.derive_handshake_fin_verify_data(client_dcid, hdr_dcid, hdr_scid, false);
        let crypto_payload_len = 36 + envelope1.len(); // 36 B Finished + 878 B ServerFrag(1) = 914 B
        let crypto_hdr_len = 1 + 1 + 2; // 0x06, off=0 (1B), len=914 (2B)
        let pad_len = 5 + ((OsRng.next_u32() as usize) % 48); // 5..=52 B jitter, total coalesced <= 1,109 B
        let quic_pt_len =
            crypto_hdr_len + crypto_payload_len + SERVER_INITIAL_ACK_FRAME.len() + pad_len;
        let rem_len = 2 + quic_pt_len + 16;
        let varint_rem_len = (0x4000u16 | (rem_len as u16)).to_be_bytes();

        let mut out = Vec::with_capacity(QUIC_HANDSHAKE_HEADER_LEN + rem_len);
        out.push(UNMASKED_HANDSHAKE_FIRST_BYTE_2BPN);
        out.extend_from_slice(&QUIC_V1_VERSION_BYTES);
        out.push(QUIC_DCID_LEN as u8);
        out.extend_from_slice(hdr_dcid);
        out.push(QUIC_DCID_LEN as u8);
        out.extend_from_slice(hdr_scid);
        out.extend_from_slice(&varint_rem_len);
        out.extend_from_slice(&pn16.to_be_bytes());

        out.push(QUIC_FRAME_CRYPTO);
        out.push(0x00);
        out.extend_from_slice(&(0x4000u16 | (crypto_payload_len as u16)).to_be_bytes());
        out.extend_from_slice(&TLS13_FINISHED_HDR);
        out.extend_from_slice(&verify_data);
        out.extend_from_slice(envelope1);
        out.extend_from_slice(&SERVER_INITIAL_ACK_FRAME);
        out.resize(out.len() + pad_len, QUIC_FRAME_PADDING);

        let keys = Rfc9001PacketKeys::derive_handshake(&self.mask_key, client_dcid, false)?;
        let mut aad_hdr = [0u8; 27];
        aad_hdr.copy_from_slice(&out[..27]);
        let gcm_tag = keys
            .aead
            .seal_in_place_separate_tag(
                keys.make_nonce(u64::from(pn16)),
                Aad::from(&aad_hdr),
                &mut out[27..],
            )
            .map_err(|_| WireError::CryptoFailure)?;
        out.extend_from_slice(gcm_tag.as_ref());

        let hp_mask = keys
            .hp
            .new_mask(&out[29..45])
            .map_err(|_| WireError::CryptoFailure)?;
        out[0] ^= hp_mask[0] & 0x0F;
        out[25] ^= hp_mask[1];
        out[26] ^= hp_mask[2];
        Ok(out)
    }

    fn build_client_handshake_fin_packet(
        &self,
        client_dcid: &[u8; QUIC_DCID_LEN],
        hdr_dcid: &[u8; QUIC_DCID_LEN],
        hdr_scid: &[u8; QUIC_DCID_LEN],
    ) -> Result<Vec<u8>, WireError> {
        let pn16 = (self.handshake_pn_counter.fetch_add(1, Ordering::Relaxed) & 0xFFFF) as u16;
        let verify_data =
            self.derive_handshake_fin_verify_data(client_dcid, hdr_dcid, hdr_scid, true);
        let quic_pt_len: usize = 3 + 36 + SERVER_INITIAL_ACK_FRAME.len() + 5;
        let rem_len: usize = 2 + quic_pt_len + 16;
        let varint_rem_len = (0x4000u16 | (rem_len as u16)).to_be_bytes();

        let mut out = Vec::with_capacity(QUIC_COALESCED_HANDSHAKE_LEN);
        out.push(UNMASKED_HANDSHAKE_FIRST_BYTE_2BPN);
        out.extend_from_slice(&QUIC_V1_VERSION_BYTES);
        out.push(QUIC_DCID_LEN as u8);
        out.extend_from_slice(hdr_dcid);
        out.push(QUIC_DCID_LEN as u8);
        out.extend_from_slice(hdr_scid);
        out.extend_from_slice(&varint_rem_len);
        out.extend_from_slice(&pn16.to_be_bytes());

        out.push(QUIC_FRAME_CRYPTO);
        out.push(0x00);
        out.push(36u8);
        out.extend_from_slice(&TLS13_FINISHED_HDR);
        out.extend_from_slice(&verify_data);
        out.extend_from_slice(&SERVER_INITIAL_ACK_FRAME);
        out.resize(out.len() + 5, QUIC_FRAME_PADDING);

        let keys = Rfc9001PacketKeys::derive_handshake(&self.mask_key, client_dcid, true)?;
        let mut aad_hdr = [0u8; 27];
        aad_hdr.copy_from_slice(&out[..27]);
        let gcm_tag = keys
            .aead
            .seal_in_place_separate_tag(
                keys.make_nonce(u64::from(pn16)),
                Aad::from(&aad_hdr),
                &mut out[27..],
            )
            .map_err(|_| WireError::CryptoFailure)?;
        out.extend_from_slice(gcm_tag.as_ref());

        let hp_mask = keys
            .hp
            .new_mask(&out[29..45])
            .map_err(|_| WireError::CryptoFailure)?;
        out[0] ^= hp_mask[0] & 0x0F;
        out[25] ^= hp_mask[1];
        out[26] ^= hp_mask[2];
        debug_assert_eq!(out.len(), QUIC_COALESCED_HANDSHAKE_LEN);
        Ok(out)
    }

    fn derive_retry_token_hdr_mask(
        &self,
        client_dcid: &[u8; QUIC_DCID_LEN],
        server_scid: &[u8; QUIC_DCID_LEN],
        cookie_xnonce_24: &[u8],
    ) -> [u8; 12] {
        let mut h = ZeroizingHasher::new_keyed(&self.mask_key);
        h.update(b"morphpq.v5.shell1.retry.tok.hdr");
        h.update(client_dcid);
        h.update(server_scid);
        h.update(cookie_xnonce_24);
        let d = h.finalize();
        let mut mask = [0u8; 12];
        mask.copy_from_slice(&d.as_bytes()[..12]);
        mask
    }

    fn wrap_cookie_retry_packet(
        &self,
        client_dcid: &[u8; QUIC_DCID_LEN],
        hdr_dcid: &[u8; QUIC_DCID_LEN],
        hdr_scid: &[u8; QUIC_DCID_LEN],
        cookie_reply: &[u8],
    ) -> Result<Vec<u8>, WireError> {
        if cookie_reply.len() != COOKIE_REPLY_LEN {
            return Err(WireError::InvalidFrame);
        }
        let hdr_mask =
            self.derive_retry_token_hdr_mask(client_dcid, hdr_scid, &cookie_reply[12..36]);
        let mut masked_tok = [0u8; COOKIE_REPLY_LEN];
        for i in 0..12 {
            masked_tok[i] = cookie_reply[i] ^ hdr_mask[i];
        }
        masked_tok[12..COOKIE_REPLY_LEN].copy_from_slice(&cookie_reply[12..COOKIE_REPLY_LEN]);

        let first_byte = 0xF0 | ((OsRng.next_u32() as u8) & 0x0F);
        let mut out = Vec::with_capacity(QUIC_RETRY_COOKIE_DATAGRAM_LEN);
        out.push(first_byte);
        out.extend_from_slice(&QUIC_V1_VERSION_BYTES);
        out.push(QUIC_DCID_LEN as u8);
        out.extend_from_slice(hdr_dcid);
        out.push(QUIC_DCID_LEN as u8);
        out.extend_from_slice(hdr_scid);
        out.extend_from_slice(&masked_tok);

        let tag = compute_quic_retry_integrity_tag(QUIC_VERSION_1, client_dcid, &out)
            .ok_or(WireError::CryptoFailure)?;
        out.extend_from_slice(&tag);
        debug_assert_eq!(out.len(), QUIC_RETRY_COOKIE_DATAGRAM_LEN);
        Ok(out)
    }

    fn unwrap_cookie_retry_packet(
        &self,
        datagram: &[u8],
        expect_client_initial: Option<bool>,
    ) -> Result<([u8; QUIC_DCID_LEN], Vec<u8>), WireError> {
        if expect_client_initial == Some(true)
            || datagram.len() != QUIC_RETRY_COOKIE_DATAGRAM_LEN
            || (datagram[0] & 0xF0) != 0xF0
            || datagram[1..5] != QUIC_V1_VERSION_BYTES
            || datagram[5] != QUIC_DCID_LEN as u8
            || datagram[14] != QUIC_DCID_LEN as u8
        {
            return Err(WireError::SilentDrop);
        }
        let mut hdr_dcid = [0u8; QUIC_DCID_LEN];
        hdr_dcid.copy_from_slice(&datagram[6..14]);
        let mut hdr_scid = [0u8; QUIC_DCID_LEN];
        hdr_scid.copy_from_slice(&datagram[15..23]);

        let s2c_mask = self.derive_s2c_scid_mask(&hdr_dcid);
        let mut recovered_c_dcid = [0u8; QUIC_DCID_LEN];
        for i in 0..QUIC_DCID_LEN {
            recovered_c_dcid[i] = hdr_scid[i] ^ s2c_mask[i];
        }
        let expected_c_scid = self.compute_c2s_scid_mac(&recovered_c_dcid);
        if expected_c_scid.ct_eq(&hdr_dcid).unwrap_u8() != 1 {
            return Err(WireError::SilentDrop);
        }
        if !verify_quic_retry_integrity_tag(QUIC_VERSION_1, &recovered_c_dcid, datagram) {
            return Err(WireError::SilentDrop);
        }

        let wire_token = &datagram[23..23 + COOKIE_REPLY_LEN];
        let hdr_mask =
            self.derive_retry_token_hdr_mask(&recovered_c_dcid, &hdr_scid, &wire_token[12..36]);
        let mut cookie_reply = vec![0u8; COOKIE_REPLY_LEN];
        for i in 0..12 {
            cookie_reply[i] = wire_token[i] ^ hdr_mask[i];
        }
        cookie_reply[12..COOKIE_REPLY_LEN].copy_from_slice(&wire_token[12..COOKIE_REPLY_LEN]);

        if cookie_reply[0] != MSG_COOKIE_REPLY || cookie_reply[1..4] != [0, 0, 0] {
            return Err(WireError::SilentDrop);
        }
        let mut hid = [0u8; 8];
        hid.copy_from_slice(&cookie_reply[4..12]);
        let (check_c_dcid, _, _) = self.derive_handshake_cid_triple(&hid);
        if check_c_dcid.ct_eq(&recovered_c_dcid).unwrap_u8() != 1 {
            return Err(WireError::SilentDrop);
        }

        if expect_client_initial == Some(false) {
            if let Ok(mut g) = self.pending_retry_token.lock() {
                let mut tok_arr = [0u8; COOKIE_REPLY_LEN];
                tok_arr.copy_from_slice(wire_token);
                *g = Some(ArmedRetryToken {
                    bound_hid: None,
                    token: tok_arr,
                });
            }
        }
        Ok((hdr_dcid, cookie_reply))
    }

    fn derive_ephemeral_dcid(&self, label: &[u8], handshake_id: &[u8; 8]) -> [u8; QUIC_DCID_LEN] {
        let mut hasher = ZeroizingHasher::new_keyed(&self.mask_key);
        hasher.update(label);
        hasher.update(handshake_id);
        let digest = hasher.finalize();
        let mut id = [0u8; QUIC_DCID_LEN];
        id.copy_from_slice(&digest.as_bytes()[..QUIC_DCID_LEN]);
        id
    }

    /// Derive `c_scid` as an [`ObfsKey`]-authenticated 64-bit MAC of `c_dcid`,
    /// enabling ~20 ns zero-allocation stack verification before any RFC 9001 HKDF/AES-GCM.
    fn compute_c2s_scid_mac(&self, c_dcid: &[u8; QUIC_DCID_LEN]) -> [u8; QUIC_DCID_LEN] {
        let mut hasher = ZeroizingHasher::new_keyed(&self.mask_key);
        hasher.update(b"hs-c2s-scid-mac-v3");
        hasher.update(c_dcid);
        let digest = hasher.finalize();
        let mut c_scid = [0u8; QUIC_DCID_LEN];
        c_scid.copy_from_slice(&digest.as_bytes()[..QUIC_DCID_LEN]);
        if c_scid == *c_dcid {
            c_scid[0] ^= 0x01;
        }
        c_scid
    }

    fn derive_s2c_scid_mask(&self, c_scid: &[u8; QUIC_DCID_LEN]) -> [u8; QUIC_DCID_LEN] {
        let mut hasher = ZeroizingHasher::new_keyed(&self.mask_key);
        hasher.update(b"hs-scid-s2c-mask");
        hasher.update(c_scid);
        let digest = hasher.finalize();
        let mut mask = [0u8; QUIC_DCID_LEN];
        mask.copy_from_slice(&digest.as_bytes()[..QUIC_DCID_LEN]);
        if mask == [0u8; QUIC_DCID_LEN] {
            mask[0] = 0x01;
        }
        mask
    }

    fn derive_handshake_cid_triple(
        &self,
        handshake_id: &[u8; 8],
    ) -> (
        [u8; QUIC_DCID_LEN],
        [u8; QUIC_DCID_LEN],
        [u8; QUIC_DCID_LEN],
    ) {
        let mut c_dcid = self.derive_ephemeral_dcid(b"hs-dcid-c2s", handshake_id);
        for tweak in 0..=2u8 {
            if tweak == 1 {
                c_dcid[0] ^= 0x80;
            } else if tweak == 2 {
                c_dcid[1] ^= 0x40;
            }
            let c_scid = self.compute_c2s_scid_mac(&c_dcid);
            let s2c_mask = self.derive_s2c_scid_mask(&c_scid);
            let mut s_scid = [0u8; QUIC_DCID_LEN];
            for i in 0..QUIC_DCID_LEN {
                s_scid[i] = c_dcid[i] ^ s2c_mask[i];
            }
            if s_scid != c_scid && s_scid != c_dcid {
                return (c_dcid, c_scid, s_scid);
            }
        }
        unreachable!("3 independent PRF tweaks cannot all collide in 64-bit CID space")
    }

    fn sample_initial_pad_len_for_pt(base_wire_before_pad: usize, is_client: bool) -> usize {
        let max_pad = QUIC_HANDSHAKE_MTU_CEILING
            .saturating_sub(base_wire_before_pad)
            .min(MAX_QUIC_INITIAL_PAD);
        if max_pad == 0 {
            return 0;
        }
        let min_pad = if is_client {
            QUIC_CLIENT_INITIAL_MIN_DATAGRAM
                .saturating_sub(base_wire_before_pad)
                .min(max_pad)
        } else {
            1.min(max_pad)
        };
        let mut span_cap = max_pad;
        if !is_client {
            span_cap = span_cap.min(MAX_QUIC_HANDSHAKE_PAD);
        }
        let hi = span_cap.max(min_pad);
        let span = hi - min_pad + 1;
        min_pad + ((OsRng.next_u32() as usize) % span)
    }

    fn detect_handshake_fragment_info(&self, raw_frame: &[u8]) -> Option<(u8, u8, [u8; 8])> {
        let meta =
            peek_handshake_fragment_meta_with_keys(&self.fmask_key, &self.mac1_key, raw_frame)
                .ok()?;
        if meta.wire_type != WIRE_CLIENT_FRAG && meta.wire_type != WIRE_SERVER_FRAG {
            return None;
        }
        Some((meta.wire_type, meta.frag_idx, meta.handshake_id))
    }

    /// Wrap a raw `morphpq-core` frame using an explicit 8-byte QUIC Destination Connection ID
    /// with continuous jitter padding (`0..=63 B`, capped to `<= 1,232 B`, `0` `OsRng` syscalls).
    pub fn wrap_with_dcid(
        &self,
        dcid: &[u8; QUIC_DCID_LEN],
        raw_frame: &[u8],
    ) -> Result<Vec<u8>, WireError> {
        let max_pad = QUIC_HANDSHAKE_MTU_CEILING
            .saturating_sub(QUIC_MASK_OVERHEAD + raw_frame.len())
            .min(MAX_QUIC_HANDSHAKE_PAD - 1);
        self.wrap_inner_with_max_pad(dcid, raw_frame, max_pad)
    }

    /// Zero-allocation in-place Shell 1 `1-RTT` Short-Header wrapper writing directly into `out_buf`.
    pub fn wrap_with_dcid_into(
        &self,
        dcid: &[u8; QUIC_DCID_LEN],
        raw_frame: &[u8],
        out_buf: &mut [u8],
    ) -> Result<usize, WireError> {
        let max_pad = QUIC_HANDSHAKE_MTU_CEILING
            .saturating_sub(QUIC_MASK_OVERHEAD + raw_frame.len())
            .min(MAX_QUIC_HANDSHAKE_PAD - 1);
        self.wrap_inner_into_with_max_pad(dcid, raw_frame, max_pad, out_buf)
    }

    fn wrap_inner_into_with_max_pad(
        &self,
        dcid: &[u8; QUIC_DCID_LEN],
        raw_frame: &[u8],
        max_pad: usize,
        out_buf: &mut [u8],
    ) -> Result<usize, WireError> {
        if raw_frame.is_empty()
            || raw_frame.len() > MAX_QUIC_PAYLOAD_LEN
            || max_pad > MAX_QUIC_HANDSHAKE_PAD
        {
            return Err(WireError::InvalidFrame);
        }

        let seq = self.pn_counter.fetch_add(1, Ordering::Relaxed);
        let mut pn_hasher = ZeroizingHasher::new_keyed(&self.mask_key);
        pn_hasher.update(b"pn-v4-fast");
        pn_hasher.update(&self.nonce_seed);
        pn_hasher.update(dcid);
        pn_hasher.update(&seq.to_le_bytes());
        let pn_digest = pn_hasher.finalize();
        let db = pn_digest.as_bytes();
        let pn_nonce = [db[0], db[1], db[2], db[3]];
        let pad_len = if max_pad > 0 {
            let rnd = u16::from_le_bytes([db[4], db[5]]) as usize;
            rnd % (max_pad + 1)
        } else {
            0
        };

        let wire_len = QUIC_MASK_OVERHEAD + raw_frame.len() + pad_len;
        if out_buf.len() < wire_len {
            return Err(WireError::InvalidFrame);
        }
        let body_len = wire_len - 4;
        let ks_len = 3 + raw_frame.len() + pad_len;

        if ks_len <= 2_048 {
            let mut stack_ks = Zeroizing::new([0u8; 2_048]);
            self.fill_keystream(dcid, &pn_nonce, &mut stack_ks[..ks_len]);
            let protected_low5 = (UNMASKED_SHORT_FLAGS ^ stack_ks[0]) & 0x1F;
            out_buf[0] = 0x40 | protected_low5;
            out_buf[1..9].copy_from_slice(dcid);
            out_buf[9..13].copy_from_slice(&pn_nonce);
            let len_be = (raw_frame.len() as u16).to_be_bytes();
            out_buf[13] = len_be[0] ^ stack_ks[1];
            out_buf[14] = len_be[1] ^ stack_ks[2];
            for (i, &b) in raw_frame.iter().enumerate() {
                out_buf[15 + i] = b ^ stack_ks[3 + i];
            }
            let pad_off = 15 + raw_frame.len();
            out_buf[pad_off..pad_off + pad_len]
                .copy_from_slice(&stack_ks[3 + raw_frame.len()..ks_len]);
        } else {
            let mut heap_ks = Zeroizing::new(vec![0u8; ks_len]);
            self.fill_keystream(dcid, &pn_nonce, &mut heap_ks);
            let protected_low5 = (UNMASKED_SHORT_FLAGS ^ heap_ks[0]) & 0x1F;
            out_buf[0] = 0x40 | protected_low5;
            out_buf[1..9].copy_from_slice(dcid);
            out_buf[9..13].copy_from_slice(&pn_nonce);
            let len_be = (raw_frame.len() as u16).to_be_bytes();
            out_buf[13] = len_be[0] ^ heap_ks[1];
            out_buf[14] = len_be[1] ^ heap_ks[2];
            for (i, &b) in raw_frame.iter().enumerate() {
                out_buf[15 + i] = b ^ heap_ks[3 + i];
            }
            let pad_off = 15 + raw_frame.len();
            out_buf[pad_off..pad_off + pad_len]
                .copy_from_slice(&heap_ks[3 + raw_frame.len()..ks_len]);
        }

        let wire_tag = self.compute_wire_tag(&out_buf[..body_len]);
        out_buf[body_len..wire_len].copy_from_slice(&wire_tag);
        Ok(wire_len)
    }

    fn wrap_inner_with_max_pad(
        &self,
        dcid: &[u8; QUIC_DCID_LEN],
        raw_frame: &[u8],
        max_pad: usize,
    ) -> Result<Vec<u8>, WireError> {
        let mut out = vec![0u8; QUIC_MASK_OVERHEAD + raw_frame.len() + max_pad];
        let written = self.wrap_inner_into_with_max_pad(dcid, raw_frame, max_pad, &mut out)?;
        out.truncate(written);
        Ok(out)
    }

    fn derive_handshake_fin_verify_data(
        &self,
        client_dcid: &[u8; QUIC_DCID_LEN],
        hdr_dcid: &[u8; QUIC_DCID_LEN],
        hdr_scid: &[u8; QUIC_DCID_LEN],
        is_client: bool,
    ) -> [u8; 32] {
        let mut hasher = ZeroizingHasher::new_keyed(&self.mask_key);
        hasher.update(if is_client {
            b"quic-hs-fin-c2s-v1"
        } else {
            b"quic-hs-fin-s2c-v1"
        });
        hasher.update(client_dcid);
        hasher.update(hdr_dcid);
        hasher.update(hdr_scid);
        *hasher.finalize().as_bytes()
    }

    fn verify_coalesced_client_handshake_packet(
        &self,
        slice: &[u8],
        client_dcid: &[u8; QUIC_DCID_LEN],
        hdr_dcid: &[u8; QUIC_DCID_LEN],
        hdr_scid: &[u8; QUIC_DCID_LEN],
    ) -> Result<usize, WireError> {
        if slice.len() < QUIC_COALESCED_HANDSHAKE_LEN
            || (slice[0] & 0xF0) != 0xE0
            || slice[1..5] != QUIC_V1_VERSION_BYTES
            || slice[5] != QUIC_DCID_LEN as u8
            || slice[6..14] != *hdr_dcid
            || slice[14] != QUIC_DCID_LEN as u8
            || slice[15..23] != *hdr_scid
        {
            return Err(WireError::SilentDrop);
        }
        let (_pn, pt, pkt_end) =
            decrypt_rfc9001_handshake_with_mask_key(slice, &self.mask_key, client_dcid, true)?;
        let pt = Zeroizing::new(pt);
        if pt.len() < 3 + 36 + SERVER_INITIAL_ACK_FRAME.len()
            || pt[..3] != [QUIC_FRAME_CRYPTO, 0x00, 36u8]
            || pt[3..7] != TLS13_FINISHED_HDR
        {
            return Err(WireError::SilentDrop);
        }
        let expected_vd =
            self.derive_handshake_fin_verify_data(client_dcid, hdr_dcid, hdr_scid, true);
        if expected_vd.ct_eq(&pt[7..39]).unwrap_u8() != 1 {
            return Err(WireError::SilentDrop);
        }
        if pt[39..44] != SERVER_INITIAL_ACK_FRAME
            || pt[44..].len() > MAX_QUIC_INITIAL_PAD
            || pt[44..].iter().any(|&b| b != QUIC_FRAME_PADDING)
        {
            return Err(WireError::SilentDrop);
        }
        Ok(pkt_end)
    }

    fn unwrap_coalesced_server_frag1_handshake(
        &self,
        slice: &[u8],
        client_dcid: &[u8; QUIC_DCID_LEN],
        hdr_dcid: &[u8; QUIC_DCID_LEN],
        hdr_scid: &[u8; QUIC_DCID_LEN],
    ) -> Result<Vec<u8>, WireError> {
        let env_len = SH_FRAG_RAW_LEN + 8; // 878 B
        let crypto_payload_len = 36 + env_len; // 914 B
        if slice.len() < QUIC_HANDSHAKE_HEADER_LEN + 2 + 4 + crypto_payload_len + 5 + 16
            || (slice[0] & 0xF0) != 0xE0
            || slice[1..5] != QUIC_V1_VERSION_BYTES
            || slice[5] != QUIC_DCID_LEN as u8
            || slice[6..14] != *hdr_dcid
            || slice[14] != QUIC_DCID_LEN as u8
            || slice[15..23] != *hdr_scid
        {
            return Err(WireError::SilentDrop);
        }
        let (_pn, pt, pkt_end) =
            decrypt_rfc9001_handshake_with_mask_key(slice, &self.mask_key, client_dcid, false)?;
        if pkt_end != slice.len() {
            return Err(WireError::SilentDrop);
        }
        let pt = Zeroizing::new(pt);
        let len_vi = (0x4000u16 | (crypto_payload_len as u16)).to_be_bytes();
        let data_start = 4usize;
        let fin_end = data_start + 36;
        let env_end = fin_end + env_len;
        let ack_end = env_end + SERVER_INITIAL_ACK_FRAME.len();
        if pt.len() < ack_end
            || pt[0] != QUIC_FRAME_CRYPTO
            || pt[1] != 0x00
            || pt[2..4] != len_vi
            || pt[data_start..data_start + 4] != TLS13_FINISHED_HDR
        {
            return Err(WireError::SilentDrop);
        }
        let expected_vd =
            self.derive_handshake_fin_verify_data(client_dcid, hdr_dcid, hdr_scid, false);
        if expected_vd
            .ct_eq(&pt[data_start + 4..fin_end])
            .unwrap_u8()
            != 1
        {
            return Err(WireError::SilentDrop);
        }
        if pt[env_end..ack_end] != SERVER_INITIAL_ACK_FRAME
            || pt[ack_end..].len() > MAX_QUIC_INITIAL_PAD
            || pt[ack_end..].iter().any(|&b| b != QUIC_FRAME_PADDING)
        {
            return Err(WireError::SilentDrop);
        }
        self.open_obfs_envelope(client_dcid, hdr_dcid, hdr_scid, &pt[fin_end..env_end])
    }

    fn unwrap_client_0rtt_packet(
        &self,
        datagram: &[u8],
        expect_client_initial: Option<bool>,
    ) -> Result<([u8; QUIC_DCID_LEN], Vec<u8>), WireError> {
        if expect_client_initial == Some(false)
            || datagram.len() < QUIC_0RTT_HEADER_LEN + 20
            || datagram[1..5] != QUIC_V1_VERSION_BYTES
            || datagram[5] != QUIC_DCID_LEN as u8
            || datagram[14] != QUIC_DCID_LEN as u8
        {
            return Err(WireError::SilentDrop);
        }
        let mut hdr_dcid = [0u8; QUIC_DCID_LEN];
        hdr_dcid.copy_from_slice(&datagram[6..14]);
        let mut hdr_scid = [0u8; QUIC_DCID_LEN];
        hdr_scid.copy_from_slice(&datagram[15..23]);

        // ~20 ns pre-HKDF stack CID-MAC check before running HKDF or AES-128-GCM.
        let expected_c_scid = self.compute_c2s_scid_mac(&hdr_dcid);
        if expected_c_scid.ct_eq(&hdr_scid).unwrap_u8() != 1 {
            return Err(WireError::SilentDrop);
        }

        let keys = Rfc9001PacketKeys::derive_0rtt(&self.mask_key, &hdr_dcid)?;
        let (_pn, pt, pkt_end) = decrypt_long_notoken_packet(datagram, 0xD0, &keys)?;
        if pkt_end != datagram.len() {
            return Err(WireError::SilentDrop);
        }
        let pt = Zeroizing::new(pt);
        if pt.first().copied() != Some(QUIC_FRAME_DATAGRAM_WITH_LEN) {
            return Err(WireError::SilentDrop);
        }
        let (env_len_u64, vlen) = pt
            .get(1..)
            .and_then(read_quic_varint)
            .ok_or(WireError::SilentDrop)?;
        let env_len = usize::try_from(env_len_u64).map_err(|_| WireError::SilentDrop)?;
        if env_len != CH_FRAG0_RAW_LEN + 8 && env_len != CH_FRAGN_RAW_LEN + 8 {
            return Err(WireError::SilentDrop);
        }
        let env_start = 1 + vlen;
        let env_end = env_start
            .checked_add(env_len)
            .ok_or(WireError::SilentDrop)?;
        if env_end > pt.len() {
            return Err(WireError::SilentDrop);
        }
        let pad_slice = &pt[env_end..];
        if pad_slice.len() > MAX_QUIC_INITIAL_PAD
            || pad_slice.iter().any(|&b| b != QUIC_FRAME_PADDING)
        {
            return Err(WireError::SilentDrop);
        }
        let raw_frame =
            self.open_obfs_envelope(&hdr_dcid, &hdr_dcid, &hdr_scid, &pt[env_start..env_end])?;
        Ok((hdr_dcid, raw_frame))
    }

    /// Server-side Shell 1 unwrapper:
    /// - Verifies `Client Initial (0xC0)` cover datagrams (`PN=0, 1`), records them in
    ///   [`InitialGateSketch`], and returns `Ok((c_dcid, Vec::new()))` (absorbed cover, zero inner payload).
    /// - Unwraps `Client 0-RTT (0xD0)` handshake fragments (`WIRE_CLIENT_FRAG`).
    /// - Unwraps coalesced `Client Handshake (0xE0) + 1-RTT` and `1-RTT` Short-Header transport packets.
    pub fn unwrap_server(
        &self,
        datagram: &[u8],
    ) -> Result<([u8; QUIC_DCID_LEN], Vec<u8>), WireError> {
        self.unwrap_directional(datagram, Some(true))
    }

    /// Zero-allocation in-place server-side Shell 1 unwrapper for `PacketArena` data-plane loops.
    pub fn unwrap_server_in_place<'a>(
        &self,
        datagram_buf: &'a mut [u8],
    ) -> Result<([u8; QUIC_DCID_LEN], &'a mut [u8]), WireError> {
        if datagram_buf.len() < QUIC_MASK_OVERHEAD + 1 {
            return Err(WireError::SilentDrop);
        }
        let first_byte = datagram_buf[0];
        if matches!(first_byte & 0xF0, 0xC0 | 0xD0 | 0xE0 | 0xF0) {
            let (dcid, vec_out) = self.unwrap_directional(datagram_buf, Some(true))?;
            let out_len = vec_out.len();
            if out_len > datagram_buf.len() {
                return Err(WireError::SilentDrop);
            }
            if out_len > 0 {
                datagram_buf[..out_len].copy_from_slice(&vec_out);
            }
            return Ok((dcid, &mut datagram_buf[..out_len]));
        }
        if (first_byte & 0xE0) != 0x40 {
            return Err(WireError::SilentDrop);
        }

        let body_len = datagram_buf.len() - 4;
        let expected_tag = self.compute_wire_tag(&datagram_buf[..body_len]);
        if expected_tag.ct_eq(&datagram_buf[body_len..]).unwrap_u8() != 1 {
            return Err(WireError::SilentDrop);
        }

        let mut dcid = [0u8; QUIC_DCID_LEN];
        dcid.copy_from_slice(&datagram_buf[1..1 + QUIC_DCID_LEN]);
        let mut pn_nonce = [0u8; 4];
        pn_nonce.copy_from_slice(&datagram_buf[9..13]);

        let mut hdr_ks = [0u8; 3];
        self.fill_keystream(&dcid, &pn_nonce, &mut hdr_ks);

        let unmasked_low5 = (first_byte ^ hdr_ks[0]) & 0x1F;
        if unmasked_low5.ct_eq(&UNMASKED_SHORT_FLAGS).unwrap_u8() != 1 {
            return Err(WireError::SilentDrop);
        }

        let declared_len =
            u16::from_be_bytes([datagram_buf[13] ^ hdr_ks[1], datagram_buf[14] ^ hdr_ks[2]])
                as usize;
        let actual_payload_len = datagram_buf.len() - QUIC_MASK_OVERHEAD;
        if declared_len == 0
            || declared_len > MAX_QUIC_PAYLOAD_LEN
            || declared_len > actual_payload_len
            || (actual_payload_len - declared_len) > MAX_QUIC_HANDSHAKE_PAD
        {
            return Err(WireError::SilentDrop);
        }

        let ks_len = 3 + declared_len;
        if ks_len <= 2_048 {
            let mut stack_ks = Zeroizing::new([0u8; 2_048]);
            self.fill_keystream(&dcid, &pn_nonce, &mut stack_ks[..ks_len]);
            let payload_slice = &mut datagram_buf[15..15 + declared_len];
            for (i, b) in payload_slice.iter_mut().enumerate() {
                *b ^= stack_ks[3 + i];
            }
            Ok((dcid, payload_slice))
        } else {
            let mut heap_ks = Zeroizing::new(vec![0u8; ks_len]);
            self.fill_keystream(&dcid, &pn_nonce, &mut heap_ks);
            let payload_slice = &mut datagram_buf[15..15 + declared_len];
            for (i, b) in payload_slice.iter_mut().enumerate() {
                *b ^= heap_ks[3 + i];
            }
            Ok((dcid, payload_slice))
        }
    }

    /// Client-side Shell 1 unwrapper: accepts `Server Initial + Handshake` (`WIRE_SERVER_FRAG`),
    /// `QUIC Retry (0xF0)` (`CookieReply`), and `1-RTT` Short-Header transport datagrams.
    pub fn unwrap_client(
        &self,
        datagram: &[u8],
    ) -> Result<([u8; QUIC_DCID_LEN], Vec<u8>), WireError> {
        self.unwrap_directional(datagram, Some(false))
    }

    /// Bidirectional Shell 1 unwrapper.
    pub fn unwrap(&self, datagram: &[u8]) -> Result<([u8; QUIC_DCID_LEN], Vec<u8>), WireError> {
        self.unwrap_directional(datagram, None)
    }

    fn unwrap_directional(
        &self,
        mut datagram: &[u8],
        expect_client_initial: Option<bool>,
    ) -> Result<([u8; QUIC_DCID_LEN], Vec<u8>), WireError> {
        if datagram.len() < QUIC_MASK_OVERHEAD + 1 {
            return Err(WireError::SilentDrop);
        }
        let mut first_byte = datagram[0];
        match first_byte & 0xF0 {
            0xC0 => return self.unwrap_initial_directional(datagram, expect_client_initial),
            0xD0 => return self.unwrap_client_0rtt_packet(datagram, expect_client_initial),
            0xF0 => return self.unwrap_cookie_retry_packet(datagram, expect_client_initial),
            _ => {}
        }
        if (first_byte & 0xF0) == 0xE0 {
            if expect_client_initial == Some(false)
                || datagram.len() < QUIC_COALESCED_HANDSHAKE_LEN + QUIC_MASK_OVERHEAD + 1
                || datagram[5] != QUIC_DCID_LEN as u8
                || datagram[14] != QUIC_DCID_LEN as u8
            {
                return Err(WireError::SilentDrop);
            }
            let mut hdr_dcid = [0u8; QUIC_DCID_LEN];
            hdr_dcid.copy_from_slice(&datagram[6..14]);
            let mut hdr_scid = [0u8; QUIC_DCID_LEN];
            hdr_scid.copy_from_slice(&datagram[15..23]);
            let s2c_mask = self.derive_s2c_scid_mask(&hdr_scid);
            let mut recovered_c_dcid = [0u8; QUIC_DCID_LEN];
            for i in 0..QUIC_DCID_LEN {
                recovered_c_dcid[i] = hdr_dcid[i] ^ s2c_mask[i];
            }
            let expected_c_scid = self.compute_c2s_scid_mac(&recovered_c_dcid);
            if expected_c_scid.ct_eq(&hdr_scid).unwrap_u8() != 1 {
                return Err(WireError::SilentDrop);
            }
            let hs_end = self.verify_coalesced_client_handshake_packet(
                datagram,
                &recovered_c_dcid,
                &hdr_dcid,
                &hdr_scid,
            )?;
            datagram = &datagram[hs_end..];
            if datagram.len() < QUIC_MASK_OVERHEAD + 1 {
                return Err(WireError::SilentDrop);
            }
            first_byte = datagram[0];
        }
        if (first_byte & 0xE0) != 0x40 {
            return Err(WireError::SilentDrop);
        }

        let body_len = datagram.len() - 4;
        let expected_tag = self.compute_wire_tag(&datagram[..body_len]);
        if expected_tag.ct_eq(&datagram[body_len..]).unwrap_u8() != 1 {
            return Err(WireError::SilentDrop);
        }

        let mut dcid = [0u8; QUIC_DCID_LEN];
        dcid.copy_from_slice(&datagram[1..1 + QUIC_DCID_LEN]);
        let mut pn_nonce = [0u8; 4];
        pn_nonce.copy_from_slice(&datagram[9..13]);

        let mut hdr_ks = [0u8; 3];
        self.fill_keystream(&dcid, &pn_nonce, &mut hdr_ks);

        let unmasked_low5 = (first_byte ^ hdr_ks[0]) & 0x1F;
        if unmasked_low5.ct_eq(&UNMASKED_SHORT_FLAGS).unwrap_u8() != 1 {
            return Err(WireError::SilentDrop);
        }

        let declared_len =
            u16::from_be_bytes([datagram[13] ^ hdr_ks[1], datagram[14] ^ hdr_ks[2]]) as usize;
        let actual_payload_len = datagram.len() - QUIC_MASK_OVERHEAD;
        if declared_len == 0
            || declared_len > MAX_QUIC_PAYLOAD_LEN
            || declared_len > actual_payload_len
            || (actual_payload_len - declared_len) > MAX_QUIC_HANDSHAKE_PAD
        {
            return Err(WireError::SilentDrop);
        }

        let mut ks = Zeroizing::new(vec![0u8; 3 + declared_len]);
        self.fill_keystream(&dcid, &pn_nonce, &mut ks);

        let mut raw_frame = Vec::with_capacity(declared_len);
        let masked_payload = &datagram[15..15 + declared_len];
        for (i, &b) in masked_payload.iter().enumerate() {
            raw_frame.push(b ^ ks[3 + i]);
        }

        Ok((dcid, raw_frame))
    }

    fn unwrap_initial_directional(
        &self,
        datagram: &[u8],
        expect_client_initial: Option<bool>,
    ) -> Result<([u8; QUIC_DCID_LEN], Vec<u8>), WireError> {
        if datagram.len() < QUIC_INITIAL_OVERHEAD + 1
            || datagram[1..5] != QUIC_V1_VERSION_BYTES
            || datagram[5] != QUIC_DCID_LEN as u8
            || datagram[14] != QUIC_DCID_LEN as u8
        {
            return Err(WireError::SilentDrop);
        }
        let (tok_len_u64, tok_vlen) = datagram
            .get(23..)
            .and_then(read_quic_varint)
            .ok_or(WireError::SilentDrop)?;
        let tok_len = usize::try_from(tok_len_u64).map_err(|_| WireError::SilentDrop)?;
        if tok_len != 0 && tok_len != COOKIE_REPLY_LEN {
            return Err(WireError::SilentDrop);
        }
        let len_pos = 23usize
            .checked_add(tok_vlen + tok_len)
            .ok_or(WireError::SilentDrop)?;
        let (rem_len_u64, rem_vlen) = datagram
            .get(len_pos..)
            .and_then(read_quic_varint)
            .ok_or(WireError::SilentDrop)?;
        let declared_rem_len = usize::try_from(rem_len_u64).map_err(|_| WireError::SilentDrop)?;
        let init_end = len_pos
            .checked_add(rem_vlen)
            .and_then(|p| p.checked_add(declared_rem_len))
            .ok_or(WireError::SilentDrop)?;
        if init_end > datagram.len() {
            return Err(WireError::SilentDrop);
        }
        let init_slice = &datagram[..init_end];
        let trailing = &datagram[init_end..];

        let mut hdr_dcid = [0u8; QUIC_DCID_LEN];
        hdr_dcid.copy_from_slice(&datagram[6..14]);
        let mut hdr_scid = [0u8; QUIC_DCID_LEN];
        hdr_scid.copy_from_slice(&datagram[15..23]);

        // 1. Client -> Server Initial cover verification (`PN=0` or `PN=1`).
        if expect_client_initial != Some(false) {
            if trailing.is_empty() && datagram.len() >= QUIC_CLIENT_INITIAL_MIN_DATAGRAM {
                let expected_c_scid = self.compute_c2s_scid_mac(&hdr_dcid);
                if expected_c_scid.ct_eq(&hdr_scid).unwrap_u8() == 1
                    && self
                        .verify_and_record_client_initial_cover(init_slice, &hdr_dcid, &hdr_scid)
                        .is_ok()
                {
                    return Ok((hdr_dcid, Vec::new()));
                }
            }
            if expect_client_initial == Some(true) {
                return Err(WireError::SilentDrop);
            }
        }

        // 2. Server -> Client Initial (`ServerFrag(0)` or coalesced `[Server Initial PN=1 || Handshake 0xE0]`).
        if tok_len != 0 {
            return Err(WireError::SilentDrop);
        }
        let s2c_mask = self.derive_s2c_scid_mask(&hdr_dcid);
        let mut recovered_c_dcid = [0u8; QUIC_DCID_LEN];
        for i in 0..QUIC_DCID_LEN {
            recovered_c_dcid[i] = hdr_scid[i] ^ s2c_mask[i];
        }
        let expected_c_scid = self.compute_c2s_scid_mac(&recovered_c_dcid);
        if expected_c_scid.ct_eq(&hdr_dcid).unwrap_u8() != 1 {
            return Err(WireError::SilentDrop);
        }

        let (crypto_off, crypto_data) =
            self.decrypt_and_extract_server_initial_crypto(init_slice, &recovered_c_dcid)?;

        if trailing.is_empty() {
            // Must be ServerFrag(0) (`CRYPTO[0..1146]`).
            if crypto_off != 0 || crypto_data.len() != LEGAL_SH_PART0_LEN {
                return Err(WireError::SilentDrop);
            }
            let negotiated_cs = self.negotiated_server_cipher(&recovered_c_dcid, &hdr_dcid);
            let sh_hs_len = LEGAL_SH_TOTAL_LEN - 4;
            let expected_hdr = [
                0x02,
                ((sh_hs_len >> 16) & 0xFF) as u8,
                ((sh_hs_len >> 8) & 0xFF) as u8,
                (sh_hs_len & 0xFF) as u8,
                0x03,
                0x03,
            ];
            if crypto_data[..6] != expected_hdr
                || crypto_data[38] != 0x00
                || crypto_data[39..41] != negotiated_cs
                || crypto_data[41] != 0x00
                || crypto_data[42..44] != LEGAL_SH_EXTS_LEN.to_be_bytes()
                || crypto_data[44..50] != SH_SUP_VER_EXT
                || crypto_data[50..56] != SH_PSK_EXT
                || crypto_data[56..64] != SH_KEY_SHARE_HDR
            {
                return Err(WireError::SilentDrop);
            }
            let mut obfs_nonce = [0u8; 4];
            obfs_nonce.copy_from_slice(&crypto_data[6..10]);
            let mut expected_tail = [0u8; 236];
            self.derive_legal_sh_part0_tail(&recovered_c_dcid, &obfs_nonce, &mut expected_tail);
            if crypto_data[910..LEGAL_SH_PART0_LEN]
                .ct_eq(&expected_tail)
                .unwrap_u8()
                != 1
            {
                return Err(WireError::SilentDrop);
            }
            let mut env = Zeroizing::new(Vec::with_capacity(SH_FRAG_RAW_LEN + 8));
            env.extend_from_slice(&crypto_data[6..38]);
            env.extend_from_slice(&crypto_data[64..910]);
            let raw = self.open_obfs_envelope(&recovered_c_dcid, &hdr_dcid, &hdr_scid, &env)?;
            Ok((hdr_dcid, raw))
        } else {
            // Must be ServerFrag(1): leading Server Initial PN=1 (`CRYPTO[1146..1184]`) + trailing 0xE0 Handshake.
            if crypto_off != LEGAL_SH_PART0_LEN || crypto_data.len() != LEGAL_SH_PART1_LEN {
                return Err(WireError::SilentDrop);
            }
            let expected_part1 = self.derive_legal_sh_part1_bytes(&recovered_c_dcid, &hdr_dcid);
            if crypto_data.ct_eq(&expected_part1).unwrap_u8() != 1 {
                return Err(WireError::SilentDrop);
            }
            let raw = self.unwrap_coalesced_server_frag1_handshake(
                trailing,
                &recovered_c_dcid,
                &hdr_dcid,
                &hdr_scid,
            )?;
            if expect_client_initial == Some(false) {
                if let Ok(mut g) = self.pending_client_hs.lock() {
                    *g = Some((recovered_c_dcid, hdr_scid, hdr_dcid));
                }
            }
            Ok((hdr_dcid, raw))
        }
    }

    fn verify_and_record_client_initial_cover(
        &self,
        init_slice: &[u8],
        client_dcid: &[u8; QUIC_DCID_LEN],
        hdr_scid: &[u8; QUIC_DCID_LEN],
    ) -> Result<(), WireError> {
        let (_pn, quic_pt) = decrypt_rfc9001_initial(init_slice, client_dcid, true)?;
        let quic_pt = Zeroizing::new(quic_pt);
        if quic_pt.first().copied() != Some(QUIC_FRAME_CRYPTO) {
            return Err(WireError::SilentDrop);
        }
        let (crypto_off_u64, off_vlen) = quic_pt
            .get(1..)
            .and_then(read_quic_varint)
            .ok_or(WireError::SilentDrop)?;
        let crypto_off = usize::try_from(crypto_off_u64).map_err(|_| WireError::SilentDrop)?;
        let len_pos = 1 + off_vlen;
        let (crypto_len_u64, len_vlen) = quic_pt
            .get(len_pos..)
            .and_then(read_quic_varint)
            .ok_or(WireError::SilentDrop)?;
        let crypto_len = usize::try_from(crypto_len_u64).map_err(|_| WireError::SilentDrop)?;
        let data_start = len_pos + len_vlen;
        let data_end = data_start
            .checked_add(crypto_len)
            .ok_or(WireError::SilentDrop)?;
        if crypto_len < 64 || data_end > quic_pt.len() {
            return Err(WireError::SilentDrop);
        }
        let trailing_pad = &quic_pt[data_end..];
        if trailing_pad.len() > MAX_QUIC_INITIAL_PAD
            || trailing_pad.iter().any(|&b| b != QUIC_FRAME_PADDING)
        {
            return Err(WireError::SilentDrop);
        }

        let c0_split = self.derive_client_initial_c0_split(client_dcid, hdr_scid);
        let crypto_data = &quic_pt[data_start..data_end];
        if crypto_off == 0 && crypto_len == c0_split {
            let mut drbg = KeyedBlake3Drbg::new(
                &self.mask_key,
                b"morphpq.v5.shell1.ch.drbg",
                client_dcid,
                hdr_scid,
            );
            let mut expected_random = [0u8; 32];
            drbg.fill_bytes(&mut expected_random);
            if crypto_data[0] != 0x01
                || crypto_data[4..6] != [0x03, 0x03]
                || crypto_data[38] != 0x00
                || crypto_data[6..38].ct_eq(&expected_random).unwrap_u8() != 1
            {
                return Err(WireError::SilentDrop);
            }
            self.initial_gate.record_verified_part(client_dcid, 0x01);
            Ok(())
        } else if crypto_off == c0_split && (600..=1_024).contains(&crypto_len) {
            let binder_start = crypto_len - 32;
            if crypto_data[binder_start - 3..binder_start] != [0x00, 0x21, 0x20] {
                return Err(WireError::SilentDrop);
            }
            let mut bh = ZeroizingHasher::new_keyed(&self.mask_key);
            bh.update(b"morphpq.v5.shell1.psk.binder");
            bh.update(client_dcid);
            bh.update(hdr_scid);
            bh.update(&(c0_split as u16).to_be_bytes());
            bh.update(&crypto_data[..binder_start]);
            let expected_binder = *bh.finalize().as_bytes();
            if crypto_data[binder_start..].ct_eq(&expected_binder).unwrap_u8() != 1 {
                return Err(WireError::SilentDrop);
            }
            self.initial_gate.record_verified_part(client_dcid, 0x02);
            Ok(())
        } else {
            Err(WireError::SilentDrop)
        }
    }

    fn decrypt_and_extract_server_initial_crypto(
        &self,
        init_slice: &[u8],
        client_dcid: &[u8; QUIC_DCID_LEN],
    ) -> Result<(usize, Zeroizing<Vec<u8>>), WireError> {
        let (_pn, quic_pt) = decrypt_rfc9001_initial(init_slice, client_dcid, false)?;
        let quic_pt = Zeroizing::new(quic_pt);
        if quic_pt.first().copied() != Some(QUIC_FRAME_CRYPTO) {
            return Err(WireError::SilentDrop);
        }
        let (crypto_off_u64, off_vlen) = quic_pt
            .get(1..)
            .and_then(read_quic_varint)
            .ok_or(WireError::SilentDrop)?;
        let crypto_off = usize::try_from(crypto_off_u64).map_err(|_| WireError::SilentDrop)?;
        let len_pos = 1 + off_vlen;
        let (crypto_len_u64, len_vlen) = quic_pt
            .get(len_pos..)
            .and_then(read_quic_varint)
            .ok_or(WireError::SilentDrop)?;
        let crypto_len = usize::try_from(crypto_len_u64).map_err(|_| WireError::SilentDrop)?;
        let data_start = len_pos + len_vlen;
        let data_end = data_start
            .checked_add(crypto_len)
            .ok_or(WireError::SilentDrop)?;
        let ack_end = data_end
            .checked_add(SERVER_INITIAL_ACK_FRAME.len())
            .ok_or(WireError::SilentDrop)?;
        if ack_end > quic_pt.len() || quic_pt[data_end..ack_end] != SERVER_INITIAL_ACK_FRAME {
            return Err(WireError::SilentDrop);
        }
        let trailing_pad = &quic_pt[ack_end..];
        if trailing_pad.len() > MAX_QUIC_INITIAL_PAD
            || trailing_pad.iter().any(|&b| b != QUIC_FRAME_PADDING)
        {
            return Err(WireError::SilentDrop);
        }
        Ok((
            crypto_off,
            Zeroizing::new(quic_pt[data_start..data_end].to_vec()),
        ))
    }

    /// Inspect an RFC 9000 QUIC v1 Long-Header (`Initial 0xC0` / `0-RTT 0xD0` / `Handshake 0xE0` /
    /// `Retry 0xF0`) or Short-Header (`0x40`) datagram to extract its 8-byte DCID without unmasking.
    pub fn peek_dcid(datagram: &[u8]) -> Option<[u8; QUIC_DCID_LEN]> {
        if datagram.len() >= 23
            && matches!(datagram[0] & 0xF0, 0xC0 | 0xD0 | 0xE0 | 0xF0)
            && datagram[1..5] == QUIC_V1_VERSION_BYTES
            && datagram[5] == QUIC_DCID_LEN as u8
        {
            let mut dcid = [0u8; QUIC_DCID_LEN];
            dcid.copy_from_slice(&datagram[6..6 + QUIC_DCID_LEN]);
            return Some(dcid);
        }
        if datagram.len() < 1 + QUIC_DCID_LEN || (datagram[0] & 0xC0) != 0x40 {
            return None;
        }
        let mut dcid = [0u8; QUIC_DCID_LEN];
        dcid.copy_from_slice(&datagram[1..1 + QUIC_DCID_LEN]);
        Some(dcid)
    }

    /// Inspect an RFC 9000 QUIC v1 Long-Header (`0xC0 | 0xD0 | 0xE0 | 0xF0`) datagram to extract its 8-byte SCID.
    pub fn peek_scid(datagram: &[u8]) -> Option<[u8; QUIC_DCID_LEN]> {
        if datagram.len() >= 23
            && matches!(datagram[0] & 0xF0, 0xC0 | 0xD0 | 0xE0 | 0xF0)
            && datagram[1..5] == QUIC_V1_VERSION_BYTES
            && datagram[5] == QUIC_DCID_LEN as u8
            && datagram[14] == QUIC_DCID_LEN as u8
        {
            let mut scid = [0u8; QUIC_DCID_LEN];
            scid.copy_from_slice(&datagram[15..15 + QUIC_DCID_LEN]);
            return Some(scid);
        }
        None
    }

    fn fill_initial_obfs_keystream(
        &self,
        client_dcid: &[u8; QUIC_DCID_LEN],
        obfs_nonce: &[u8; 4],
        out: &mut [u8],
    ) {
        let mut hasher = ZeroizingHasher::new_keyed(&self.mask_key);
        hasher.update(b"init-obfs-v2");
        hasher.update(client_dcid);
        hasher.update(obfs_nonce);
        hasher.fill_xof(out);
    }

    fn compute_initial_obfs_tag(
        &self,
        client_dcid: &[u8; QUIC_DCID_LEN],
        hdr_dcid: &[u8; QUIC_DCID_LEN],
        hdr_scid: &[u8; QUIC_DCID_LEN],
        obfs_nonce: &[u8; 4],
        masked_payload: &[u8],
    ) -> [u8; 4] {
        let mut hasher = ZeroizingHasher::new_keyed(&self.mask_key);
        hasher.update(b"init-tag-v2");
        hasher.update(client_dcid);
        hasher.update(hdr_dcid);
        hasher.update(hdr_scid);
        hasher.update(obfs_nonce);
        hasher.update(masked_payload);
        let digest = hasher.finalize();
        let mut tag = [0u8; 4];
        tag.copy_from_slice(&digest.as_bytes()[..4]);
        tag
    }

    fn fill_keystream(&self, dcid: &[u8; QUIC_DCID_LEN], pn_nonce: &[u8; 4], out: &mut [u8]) {
        let mut hasher = ZeroizingHasher::new_keyed(&self.mask_key);
        hasher.update(b"mask");
        hasher.update(dcid);
        hasher.update(pn_nonce);
        hasher.fill_xof(out);
    }

    fn compute_wire_tag(&self, prefix: &[u8]) -> [u8; 4] {
        let mut hasher = ZeroizingHasher::new_keyed(&self.mask_key);
        hasher.update(b"tag");
        hasher.update(prefix);
        let digest = hasher.finalize();
        let mut tag = [0u8; 4];
        tag.copy_from_slice(&digest.as_bytes()[..4]);
        tag
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        (0..clean.len())
            .step_by(2)
            .map(|i| {
                let hi = (clean[i] as char).to_digit(16).unwrap() as u8;
                let lo = (clean[i + 1] as char).to_digit(16).unwrap() as u8;
                (hi << 4) | lo
            })
            .collect()
    }

    #[test]
    fn rfc9001_appendix_a_initial_key_derivation_and_server_initial_decryption_bit_exact() {
        let c_dcid = unhex("8394c8f03e515708");
        let (c_sec, c_key, c_iv, c_hp) =
            derive_rfc9001_initial_secrets(&c_dcid, true).expect("client initial secrets");
        assert_eq!(
            c_sec.as_slice(),
            unhex("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea").as_slice()
        );
        assert_eq!(
            c_key.as_slice(),
            unhex("1f369613dd76d5467730efcbe3b1a22d").as_slice()
        );
        assert_eq!(c_iv.as_slice(), unhex("fa044b2f42a3fd3b46fb255c").as_slice());
        assert_eq!(
            c_hp.as_slice(),
            unhex("9f50449e04a0e810283a1e9933adedd2").as_slice()
        );

        let (s_sec, s_key, s_iv, s_hp) =
            derive_rfc9001_initial_secrets(&c_dcid, false).expect("server initial secrets");
        assert_eq!(
            s_sec.as_slice(),
            unhex("3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b").as_slice()
        );
        assert_eq!(
            s_key.as_slice(),
            unhex("cf3a5331653c364c88f0f379b6067e37").as_slice()
        );
        assert_eq!(s_iv.as_slice(), unhex("0ac1493ca1905853b0bba03e").as_slice());
        assert_eq!(
            s_hp.as_slice(),
            unhex("c206b8d9b9f0f37644430b490eeaa314").as_slice()
        );

        let rfc9001_a3_server_initial = unhex(
            "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a\
             5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3\
             dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84\
             022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4\
             2158407dd074ee",
        );
        let (pn, plain) =
            decrypt_rfc9001_initial(&rfc9001_a3_server_initial, &c_dcid, false)
                .expect("decrypt official RFC 9001 Appendix A.3 Server Initial");
        assert_eq!(pn, 1);
        assert_eq!(plain[0], 0x02);
        assert_eq!(plain.len(), 99);
    }

    #[test]
    fn shell1_v33_2initial_3zerortt_real_mlkem768_hpke_ech_initial_gate_retry_and_legal_sh() {
        use morphpq_core::{
            fragment_handshake, AuthPayload, ClientHandshake, PaddingProfile, ServerMeta,
            StaticServerKeypair, AUTH_MODE_DIRECT_PSK_MUTUAL, CLIENT_FRAG_COUNT, SERVER_FRAG_COUNT,
        };
        let mut rng = OsRng;
        let kp = StaticServerKeypair::generate(&mut rng).unwrap();
        let bundle = kp.public_bundle();
        let obfs = ObfsKey::from_bytes([0xA7u8; 32]);
        let client_mask = QuicV1Mask::with_obfs_key(&bundle, &obfs);
        let server_mask = QuicV1Mask::with_obfs_key(&bundle, &obfs);
        let psk = [0x42u8; 32];

        let auth = AuthPayload {
            auth_mode: AUTH_MODE_DIRECT_PSK_MUTUAL,
            epoch_id: 0,
            client_ts: 1_796_630_000,
            morph_caps: AuthPayload::encode_morph_caps_for_shell(1, PaddingProfile::Balanced)
                .unwrap(),
            credential: [0u8; 64],
            client_sender_idx: [7; 8],
        };
        let (chs, ch_bytes) =
            ClientHandshake::initiate(&mut rng, bundle.clone(), auth, Some(&psk), None).unwrap();
        let hid: [u8; 8] = ch_bytes[4..12].try_into().unwrap();
        let c_frags =
            fragment_handshake(&bundle, WIRE_CLIENT_FRAG, &hid, &ch_bytes, CLIENT_FRAG_COUNT)
                .unwrap();

        let c_flight = client_mask.wrap_client_flight(&c_frags).unwrap();
        assert_eq!(c_flight.len(), QUIC_CLIENT_FLIGHT_DATAGRAMS);
        let c_dcid = QuicV1Mask::peek_dcid(&c_flight[0]).unwrap();
        let c_scid = QuicV1Mask::peek_scid(&c_flight[0]).unwrap();

        // 1. Zero-key DPI decrypts Initial PN=0 & PN=1 and parses 100% authentic ML-KEM-768 + <=240B HPKE ECH!
        let mut crypto_stream = Vec::new();
        for pkt in &c_flight[..2] {
            assert_eq!(pkt[0] & 0xF0, 0xC0);
            assert!((1_200..=1_232).contains(&pkt.len()));
            let (_pn, pt) = decrypt_rfc9001_initial(pkt, &c_dcid, true).unwrap();
            assert_eq!(pt[0], QUIC_FRAME_CRYPTO);
            let (off, off_vlen) = read_quic_varint(&pt[1..]).unwrap();
            assert_eq!(off as usize, crypto_stream.len());
            let (clen, len_vlen) = read_quic_varint(&pt[1 + off_vlen..]).unwrap();
            let start = 1 + off_vlen + len_vlen;
            let end = start + (clen as usize);
            assert!(pt[end..].iter().all(|&b| b == 0x00));
            crypto_stream.extend_from_slice(&pt[start..end]);
        }
        assert_eq!(crypto_stream[0], 0x01);
        let hs_len = ((crypto_stream[1] as usize) << 16)
            | ((crypto_stream[2] as usize) << 8)
            | (crypto_stream[3] as usize);
        assert_eq!(4 + hs_len, crypto_stream.len());
        assert_eq!(&crypto_stream[4..6], &[0x03, 0x03]);
        assert_eq!(crypto_stream[38], 0x00);
        let cs_len = u16::from_be_bytes([crypto_stream[39], crypto_stream[40]]) as usize;
        let comp_pos = 41 + cs_len;
        let exts_pos = comp_pos + 2;
        let exts_len =
            u16::from_be_bytes([crypto_stream[exts_pos], crypto_stream[exts_pos + 1]]) as usize;
        assert_eq!(exts_pos + 2 + exts_len, crypto_stream.len());

        let mut p = exts_pos + 2;
        let mut saw_sni = false;
        let mut saw_alpn_h3 = false;
        let mut saw_early_data = false;
        let mut saw_quic_tp = false;
        let mut saw_valid_mlkem768 = false;
        let mut saw_small_ech = false;
        let mut last_ext_type = 0u16;
        while p < crypto_stream.len() {
            let etype = u16::from_be_bytes([crypto_stream[p], crypto_stream[p + 1]]);
            let elen = u16::from_be_bytes([crypto_stream[p + 2], crypto_stream[p + 3]]) as usize;
            p += 4;
            let ebody = &crypto_stream[p..p + elen];
            last_ext_type = etype;
            match etype {
                0x0000 => saw_sni = true,
                0x0010 => saw_alpn_h3 = ebody == [0x00, 0x03, 0x02, b'h', b'3'],
                0x002A => saw_early_data = elen == 0,
                0x0039 => {
                    saw_quic_tp = ebody
                        .windows(10)
                        .any(|w| w[..2] == [0x0F, 0x08] && w[2..10] == c_scid);
                }
                0x0033 => {
                    // Verify genuine FIPS 203 ML-KEM-768 EncapsKey (every 12-bit coeff < 3329)!
                    assert_eq!(ebody.len(), 2 + 5 + 4 + 1_216);
                    let mut ek_bytes = [0u8; 1_184];
                    ek_bytes.copy_from_slice(&ebody[11..11 + 1_184]);
                    assert!(
                        ml_kem_768::EncapsKey::try_from_bytes(ek_bytes).is_ok(),
                        "Shell 1 0x11EC ML-KEM-768 key_share must pass FIPS 203 modulus check"
                    );
                    saw_valid_mlkem768 = true;
                }
                0xFE0D => {
                    // ECH body MUST be 186..=282 B (ciphertext 144..=240 B) — NEVER 2,186 B (0x088A)!
                    assert!(
                        (186..=282).contains(&elen),
                        "0xFE0D ECH extension length {elen} exceeded Chrome <=282 B ceiling"
                    );
                    let ct_len = usize::from(u16::from_be_bytes([ebody[40], ebody[41]]));
                    assert!(
                        crate::hpke_ech::ECH_CIPHERTEXT_BUCKETS.contains(&ct_len),
                        "unexpected ECH ciphertext bucket {ct_len}"
                    );
                    saw_small_ech = true;
                }
                _ => {}
            }
            p += elen;
        }
        assert_eq!(p, crypto_stream.len());
        assert_eq!(last_ext_type, 0x0029, "RFC 8446 §4.2.11 pre_shared_key must be last extension");
        assert!(
            saw_sni
                && saw_alpn_h3
                && saw_early_data
                && saw_quic_tp
                && saw_valid_mlkem768
                && saw_small_ech
        );

        // 2. InitialGateSketch remains false until BOTH Initial PN=0 and PN=1 are verified!
        assert!(!server_mask.has_completed_initial_for_handshake(&hid));
        for idx in [2usize, 4, 3] {
            assert_eq!(c_flight[idx][0] & 0xF0, 0xD0);
            assert!((1_200..=1_232).contains(&c_flight[idx].len()));
            let (_, unwrapped) = server_mask.unwrap_server(&c_flight[idx]).unwrap();
            assert_eq!(unwrapped, c_frags[idx - 2]);
        }
        // Only 0-RTT arrived so far -> gate MUST still block ServerHello!
        assert!(!server_mask.has_completed_initial_for_handshake(&hid));

        // Verify Initial PN=1 first (out-of-order), then Initial PN=0 -> gate opens!
        assert!(server_mask.unwrap_server(&c_flight[1]).unwrap().1.is_empty());
        assert!(!server_mask.has_completed_initial_for_handshake(&hid));
        assert!(server_mask.unwrap_server(&c_flight[0]).unwrap().1.is_empty());
        assert!(server_mask.has_completed_initial_for_handshake(&hid));

        // 3. CookieReply wraps into 115 B RFC 9000 QUIC Retry (0xF0) with valid RFC 9001 Integrity Tag
        //    and echoes its 76 B Retry Token in the retried client Initial flight!
        let mut fake_cookie_reply = [0xAAu8; COOKIE_REPLY_LEN];
        fake_cookie_reply[0] = MSG_COOKIE_REPLY;
        fake_cookie_reply[1..4].copy_from_slice(&[0, 0, 0]);
        fake_cookie_reply[4..12].copy_from_slice(&hid);
        let retry_wire = server_mask.wrap(&fake_cookie_reply).unwrap();
        assert_eq!(retry_wire.len(), QUIC_RETRY_COOKIE_DATAGRAM_LEN);
        assert_eq!(retry_wire[0] & 0xF0, 0xF0);
        assert!(verify_quic_retry_integrity_tag(
            QUIC_VERSION_1,
            &c_dcid,
            &retry_wire
        ));
        let (_, unwrapped_cookie) = client_mask.unwrap_client(&retry_wire).unwrap();
        assert_eq!(unwrapped_cookie.as_slice(), &fake_cookie_reply);

        // Next wrap_client_flight automatically echoes the 76 B Retry Token in Initial PN=0 & PN=1!
        let retried_flight = client_mask.wrap_client_flight(&c_frags).unwrap();
        assert_eq!(&retried_flight[0][23..25], &[0x40, 0x4C]); // 2-byte varint 76
        assert_eq!(&retried_flight[0][25..101], &retry_wire[23..99]);
        assert!(server_mask
            .unwrap_server(&retried_flight[0])
            .unwrap()
            .1
            .is_empty());
        assert!(server_mask
            .unwrap_server(&retried_flight[1])
            .unwrap()
            .1
            .is_empty());

        // 4. ServerHello flight: ZERO 0x0039 in ServerHello, complete 1,184 B ServerHello across
        //    Server Initial PN=0 + PN=1, and ServerFrag(1) inside 0xE0 Handshake!
        let (_a, _m, sh_bytes, _skeys) =
            morphpq_core::server_respond_with_psk(&mut rng, &kp, &ch_bytes, Some(&psk), |a, h3| {
                a.validate_for_shell(1)?;
                morphpq_core::verify_direct_psk(&psk, a, h3)?;
                Ok(ServerMeta {
                    server_session_id: [1; 8],
                    assigned_tun_v4: [10, 66, 0, 2],
                    assigned_tun_v6: [0xfd, 0x70, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
                    keepalive_sec: 25,
                    active_shell: 1,
                    padding_profile: PaddingProfile::Balanced,
                    rekey_mb: 512,
                })
            })
            .unwrap();
        let _ = chs.finalize_for_shell(&sh_bytes, 1).unwrap();
        let s_frags =
            fragment_handshake(&bundle, WIRE_SERVER_FRAG, &hid, &sh_bytes, SERVER_FRAG_COUNT)
                .unwrap();
        let s_wire: Vec<Vec<u8>> = s_frags.iter().map(|f| server_mask.wrap(f).unwrap()).collect();
        assert!((1_200..=1_232).contains(&s_wire[0].len()));
        assert!(s_wire[1].len() <= QUIC_HANDSHAKE_MTU_CEILING);

        let mut sh_stream = Vec::new();
        for (idx, pkt) in s_wire.iter().enumerate() {
            let (_pn, pt) = decrypt_rfc9001_initial(pkt, &c_dcid, false).unwrap();
            assert_eq!(pt[0], QUIC_FRAME_CRYPTO);
            let (off, off_vlen) = read_quic_varint(&pt[1..]).unwrap();
            assert_eq!(off as usize, sh_stream.len());
            let (clen, len_vlen) = read_quic_varint(&pt[1 + off_vlen..]).unwrap();
            let start = 1 + off_vlen + len_vlen;
            let end = start + (clen as usize);
            assert_eq!(&pt[end..end + 5], &SERVER_INITIAL_ACK_FRAME);
            sh_stream.extend_from_slice(&pt[start..end]);
            let (_, unwrapped_sf) = client_mask.unwrap_client(pkt).unwrap();
            assert_eq!(unwrapped_sf, s_frags[idx]);
        }
        assert_eq!(sh_stream.len(), LEGAL_SH_TOTAL_LEN);
        assert_eq!(sh_stream[0], 0x02);
        // Walk all ServerHello extensions and verify 0x0039 NEVER appears in ServerHello!
        let sh_exts_len = u16::from_be_bytes([sh_stream[42], sh_stream[43]]) as usize;
        assert_eq!(44 + sh_exts_len, sh_stream.len());
        let mut sp = 44usize;
        while sp < sh_stream.len() {
            let etype = u16::from_be_bytes([sh_stream[sp], sh_stream[sp + 1]]);
            let elen = u16::from_be_bytes([sh_stream[sp + 2], sh_stream[sp + 3]]) as usize;
            assert_ne!(
                etype, 0x0039,
                "RFC 9001 §8.2 forbids 0x0039 quic_transport_parameters in plaintext ServerHello"
            );
            assert!(matches!(etype, 0x002B | 0x0029 | 0x0033));
            sp += 4 + elen;
        }
        assert_eq!(sp, sh_stream.len());

        // Coalesced Client Handshake (0xE0) + first 1-RTT transport packet roundtrip:
        let first_c2s = client_mask.wrap(b"first-http3-settings-and-get").unwrap();
        assert_eq!(first_c2s[0] & 0xF0, 0xE0);
        assert!(first_c2s.len() <= QUIC_HANDSHAKE_MTU_CEILING);
        let (rx_dcid, unwrapped_first) = server_mask.unwrap_server(&first_c2s).unwrap();
        assert_eq!(rx_dcid, client_mask.connection_dcid());
        assert_eq!(unwrapped_first, b"first-http3-settings-and-get");
    }

    #[test]
    fn c53_01_shell1_polymorphic_initial_varies_sni_crypto_lengths_and_supports_custom_sni() {
        use morphpq_core::{
            fragment_handshake, AuthPayload, ClientHandshake, PaddingProfile, StaticServerKeypair,
            AUTH_MODE_DIRECT_PSK_MUTUAL, CLIENT_FRAG_COUNT,
        };
        use std::collections::HashSet;

        let mut rng = OsRng;
        let kp = StaticServerKeypair::generate(&mut rng).unwrap();
        let bundle = kp.public_bundle();
        let obfs = ObfsKey::from_bytes([0x5Cu8; 32]);
        let server_mask = QuicV1Mask::with_obfs_key(&bundle, &obfs);
        let custom_client_mask =
            QuicV1Mask::with_obfs_key_and_sni(&bundle, &obfs, "media.example.org").unwrap();
        let default_client_mask = QuicV1Mask::with_obfs_key(&bundle, &obfs);
        let psk = [0x31u8; 32];

        let mut seen_c0_lens = HashSet::new();
        let mut seen_c1_lens = HashSet::new();
        let mut seen_snis = HashSet::new();

        for iter in 0..24u64 {
            let auth = AuthPayload {
                auth_mode: AUTH_MODE_DIRECT_PSK_MUTUAL,
                epoch_id: 0,
                client_ts: 1_796_630_000 + iter,
                morph_caps: AuthPayload::encode_morph_caps_for_shell(1, PaddingProfile::Balanced)
                    .unwrap(),
                credential: [0u8; 64],
                client_sender_idx: [iter as u8; 8],
            };
            let (_chs, ch_bytes) =
                ClientHandshake::initiate(&mut rng, bundle.clone(), auth, Some(&psk), None)
                    .unwrap();
            let hid: [u8; 8] = ch_bytes[4..12].try_into().unwrap();
            let c_frags =
                fragment_handshake(&bundle, WIRE_CLIENT_FRAG, &hid, &ch_bytes, CLIENT_FRAG_COUNT)
                    .unwrap();

            let cmask = if iter == 0 {
                &custom_client_mask
            } else {
                &default_client_mask
            };
            let c_flight = cmask.wrap_client_flight(&c_frags).unwrap();
            let c_dcid = QuicV1Mask::peek_dcid(&c_flight[0]).unwrap();

            let mut full_ch = Vec::new();
            for (i_idx, pkt) in c_flight[..2].iter().enumerate() {
                assert!((1_200..=1_232).contains(&pkt.len()));
                let (_pn, pt) = decrypt_rfc9001_initial(pkt, &c_dcid, true).unwrap();
                let (_off, off_vlen) = read_quic_varint(&pt[1..]).unwrap();
                let (clen, len_vlen) = read_quic_varint(&pt[1 + off_vlen..]).unwrap();
                let clen = clen as usize;
                if i_idx == 0 {
                    seen_c0_lens.insert(clen);
                } else {
                    seen_c1_lens.insert(clen);
                }
                let start = 1 + off_vlen + len_vlen;
                full_ch.extend_from_slice(&pt[start..start + clen]);
                assert!(server_mask.unwrap_server(pkt).unwrap().1.is_empty());
            }
            assert!(server_mask.has_completed_initial_for_handshake(&hid));
            for fidx in 0..CLIENT_FRAG_COUNT {
                let (_, unwrapped) = server_mask.unwrap_server(&c_flight[2 + fidx]).unwrap();
                assert_eq!(unwrapped, c_frags[fidx]);
            }

            let cs_len = u16::from_be_bytes([full_ch[39], full_ch[40]]) as usize;
            let exts_pos = 41 + cs_len + 2;
            let mut p = exts_pos + 2;
            while p < full_ch.len() {
                let etype = u16::from_be_bytes([full_ch[p], full_ch[p + 1]]);
                let elen = u16::from_be_bytes([full_ch[p + 2], full_ch[p + 3]]) as usize;
                p += 4;
                if etype == 0x0000 {
                    let sni = core::str::from_utf8(&full_ch[p + 5..p + elen])
                        .unwrap()
                        .to_string();
                    if iter == 0 {
                        assert_eq!(sni, "media.example.org");
                    }
                    seen_snis.insert(sni);
                }
                p += elen;
            }
        }

        assert!(seen_c0_lens.len() >= 2, "CH CRYPTO0 split length must vary");
        assert!(seen_c1_lens.len() >= 2, "CH CRYPTO1 split length must vary");
        assert!(seen_snis.len() >= 4, "ClientHello SNI must rotate across handshakes");
    }
}
