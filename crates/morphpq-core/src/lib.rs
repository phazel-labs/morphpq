// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: MIT OR Apache-2.0

//! MorphPQ-Suite-1 Cryptographic Core (`SPEC.md` v1.0-draft).
//!
//! Fixed NIST Category 5 hybrid post-quantum suite with zero RSA and zero
//! cipher negotiation:
//! - Classical KEM: `X25519` (RFC 7748)
//! - Post-Quantum KEM: `ML-KEM-1024` (NIST FIPS 203, True PQ-FS)
//! - AEAD: `XChaCha20-Poly1305` (256-bit key, 192-bit nonce)
//! - Hash / KDF / MAC: `BLAKE3` (domain-separated transcript)
//! - Memory Hygiene: `zeroize` on drop + constant-time MAC verification

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use chacha20poly1305::aead::{Aead, AeadInPlace, KeyInit, Payload};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use fips203::ml_kem_1024;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use rand_core::{CryptoRng, RngCore};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub mod arena;
pub mod net_pmtu;
pub mod pq_rekey;
pub mod pq_resumption;
pub mod relay_cell;
pub mod sans_io;
pub mod shaper;
pub use arena::{
    ArenaSpan, PacketArena, PacketBatch, MAX_BATCH_PACKETS, PACKET_ARENA_SLOT_LEN,
};
pub use net_pmtu::{
    clamp_l3_tcp_mss_in_place, synthesize_icmp_ptb_into, DEFAULT_CONSERVATIVE_OUTER_MTU,
    MIN_EFFECTIVE_L3_MTU,
};
pub use pq_rekey::{
    ClientPqRekey, PqRekeyFragHeader, PqRekeyServerOutcome, ServerPqRekeyResponder,
    PQ_REKEY_BLOB_LEN, PQ_REKEY_CHUNK_LEN, PQ_REKEY_FRAG_COUNT, PQ_REKEY_FRAME_LEN,
    PQ_REKEY_HDR_LEN, PQ_REKEY_KIND_INIT, PQ_REKEY_KIND_RESP,
};
pub use pq_resumption::{
    is_pq_resume_init_frame, ClientPqResumption, ClientResumptionGrant, ClientTicketGrantAssembler,
    ServerPqResumptionAuthority, PQ_RESUME_INIT_LEN, PQ_RESUME_RESP_LEN, PQ_TICKET_FRAME_LEN,
    PQ_TICKET_GRANT_MAGIC, PQ_TICKET_RAW_BLOB_LEN, PQ_TICKET_REQUEST_MAGIC, WIRE_PQ_RESUME_INIT,
    WIRE_PQ_RESUME_RESP,
};
pub use relay_cell::{
    decode_relay_cell, encode_relay_cell_into, DecodedRelayCell, RelayEndpoint,
    ISOCHRONOUS_RELAY_CELL_LEN, LEGACY_MPR1_MAGIC, MAX_RELAY_INNER_DATAGRAM_LEN, RELAY_ADDR_V4,
    RELAY_ADDR_V6, RELAY_CELL_FLAG_COVER, RELAY_CELL_FLAG_ISOCHRONOUS, RELAY_CELL_V2_VERSION,
    RELAY_CELL_V4_HDR_LEN, RELAY_CELL_V6_HDR_LEN,
};
pub use sans_io::{
    SansIoClient, SansIoDecapEvent, SansIoHandshakeOutcome, SansIoServerSession,
    SANS_IO_DEFAULT_KEEPALIVE_MS, SANS_IO_PREV_RATCHET_GRACE_MS, SANS_IO_RATCHET_BYTES_LIMIT,
    SANS_IO_RATCHET_INTERVAL_MS, SANS_IO_ROAM_AMPLIFICATION_FACTOR,
};
pub use shaper::{BurstShaper, ImmediateChaff, ShaperConfig, ShaperMode, MIN_CHAFF_INNER_LEN};

/// Fixed domain-separated protocol identifier (`SPEC.md` §2.1).
pub const PROTOCOL_ID: &[u8] = b"MorphPQ-v1-NKpq-X25519-MLKEM1024-XChaCha20Poly1305-BLAKE3";

pub const X25519_KEY_LEN: usize = 32;
pub const MLKEM1024_PK_LEN: usize = 1568;
pub const MLKEM1024_CT_LEN: usize = 1568;
pub const SERVER_BUNDLE_LEN: usize = X25519_KEY_LEN + MLKEM1024_PK_LEN; // 1600 B

pub const AUTH_PAYLOAD_LEN: usize = 88;
pub const AUTH_BUNDLE_LEN: usize = AUTH_PAYLOAD_LEN + MLKEM1024_PK_LEN; // 1656 B
pub const ENC_AUTH_EPQ_LEN: usize = AUTH_BUNDLE_LEN + 16;               // 1672 B
pub const CLIENT_HELLO_LEN: usize = 12 + 32 + MLKEM1024_CT_LEN + ENC_AUTH_EPQ_LEN + 16 + 16; // 3316 B

pub const SERVER_META_LEN: usize = 40;
pub const ENC_META_LEN: usize = SERVER_META_LEN + 16;                   // 56 B
pub const SERVER_HELLO_LEN: usize = 12 + 32 + MLKEM1024_CT_LEN + ENC_META_LEN + 16; // 1684 B

/// Per-fragment random/derived nonce length (`8 B`, `CRIT-01`).
pub const FRAG_NONCE_LEN: usize = 8;
/// Masked fragment metadata length: `wire_type (1) || counts (1) || len (2) || hid (8) = 12 B`.
pub const FRAG_META_LEN: usize = 12;
/// Truncated Encrypt-then-MAC fragment authentication tag length (`8 B` = 64 bits, `CRIT-01`).
pub const FRAG_MAC_LEN: usize = 8;
/// Total fragment header length: `frag_nonce (8) || masked_meta (12) || frag_mac (8) = 28 B`.
pub const FRAG_HEADER_LEN: usize = FRAG_NONCE_LEN + FRAG_META_LEN + FRAG_MAC_LEN;
pub const CLIENT_FRAG_COUNT: usize = 3;
pub const SERVER_FRAG_COUNT: usize = 2;
/// Outer transport header + Poly1305 tag overhead (`8B rotating_sid + 8B counter + 16B tag = 32 B`).
/// Note: every transport frame also carries a 3-byte inner plaintext header (`flags || inner_len`),
/// so minimum wire overhead on Shell 0 is `35 B` (`54 B` on Shell 1).
pub const TRANSPORT_OVERHEAD: usize = 32;
/// Hard transport AEAD counter ceiling (`2^64 - 2^13 - 1`, WireGuard-grade nonce exhaustion guard, `HIGH-08`).
pub const MAX_TRANSPORT_COUNTER: u64 = u64::MAX - 8_192;
/// MTU-safe inner plaintext padding ceiling (`1,180 B`).
///
/// `1,180 B + 32 B (transport) + 19 B (Shell 1) = 1,231 B <= 1,232 B` IPv6/5G UDP payload ceiling.
/// Full `1,280 B` mobile/IPv6 TUN packets (`raw_inner_len = 1,283 B > 1,180 B`) receive zero
/// padding so they are NEVER inflated to `1,344 B` / `1,443 B` IPv6 blackholes (`HIGH-14`).
pub const MTU_SAFE_PAD_CEILING: usize = 1_180;

pub const PROTOCOL_VERSION: u8 = 0x01;
pub const MSG_CLIENT_HELLO: u8 = 0x01;
pub const MSG_SERVER_HELLO: u8 = 0x02;
pub const WIRE_CLIENT_FRAG: u8 = 0x10;
pub const WIRE_SERVER_FRAG: u8 = 0x11;

const CLIENT_HELLO_PREFIX: [u8; 4] = [MSG_CLIENT_HELLO, PROTOCOL_VERSION, 0x00, 0x00];
const SERVER_HELLO_PREFIX: [u8; 4] = [MSG_SERVER_HELLO, 0x00, 0x00, 0x00];

pub const AUTH_MODE_VOPRF: u8 = 0x01;
pub const AUTH_MODE_DIRECT_PSK: u8 = 0x02;
/// Mutual Noise `psk2` Direct-PSK mode: mixes `psk` directly into the handshake chaining key `ck`
/// in addition to authenticating `h3_auth_binding` (`CRIT-03`).
pub const AUTH_MODE_DIRECT_PSK_MUTUAL: u8 = 0x03;
/// Zero-Trust target-server (`S_bundle`) bound Blind-Schnorr token mode: binds the 64-byte
/// blind signature to `BLAKE3(S_bundle)` with information-theoretic issuer blindness (`AUDIT-FIX-7`).
pub const AUTH_MODE_VOPRF_BOUND: u8 = 0x04;

/// Transport inner frame bit set automatically whenever inner zero-padding (`pad_len > 0`) is appended.
pub const FRAME_FLAG_PADDED: u8 = 0x01;
/// Transport inner frame flag signaling an in-band symmetric PFS ratchet phase transition.
pub const FRAME_FLAG_RATCHET_SYNC: u8 = 0x02;
/// Transport inner frame flag marking a protocol-native Zero-Trust Multi-Hop Relay capsule (`Faz I`, `CAT-04`).
/// Eliminates in-band `0x4D` (`"MPR1"`) magic-byte sniffing and IPv4 `IHL=13` nibble collisions.
pub const FRAME_FLAG_RELAY: u8 = 0x04;
/// Transport inner frame flag marking an authenticated empty keepalive frame.
pub const FRAME_FLAG_KEEPALIVE: u8 = 0x08;
/// Transport inner frame flag carrying an 8-byte server->client roaming path challenge (`DOS-05`).
pub const FRAME_FLAG_PATH_CHALLENGE: u8 = 0x10;
/// Transport inner frame flag carrying an 8-byte client->server roaming path response (`DOS-05`).
pub const FRAME_FLAG_PATH_RESPONSE: u8 = 0x20;
/// Transport inner frame flag marking an authenticated variable-length DAITA cover frame (`Faz B`).
/// Indistinguishable on the wire from padded L3 packets; silently absorbed post-AEAD before TUN.
pub const FRAME_FLAG_CHAFF: u8 = 0x40;
/// Transport inner frame flag carrying an `808 B` in-band `X25519 + ML-KEM-1024` `PQ-PCS`
/// asymmetric rekey micro-fragment (`Faz C.1`).
pub const FRAME_FLAG_PQ_REKEY: u8 = 0x80;
/// Exact payload byte length of `FRAME_FLAG_PATH_CHALLENGE` and `FRAME_FLAG_PATH_RESPONSE`.
pub const PATH_TOKEN_LEN: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MorphError {
    /// Silent-drop condition (invalid MAC, tag, key encoding, or length).
    SilentDrop,
    InvalidLength,
    InvalidKey,
    CryptoFailure,
    ReplayDetected,
    AuthRejected,
    FragmentMismatch,
    SpentSetFull,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PaddingProfile {
    /// Gaming: zero padding, minimum latency/jitter.
    Gaming = 0,
    /// Surf / Workflow: 64-byte alignment.
    Balanced = 1,
    /// Max Privacy: fixed buckets (256/512/1024/1200 B).
    MaxPrivacy = 2,
}

impl PaddingProfile {
    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Gaming,
            2 => Self::MaxPrivacy,
            _ => Self::Balanced,
        }
    }

    /// Compute MTU-safe deterministic base padded length for `raw_inner_len` (`HIGH-14`).
    ///
    /// Guarantees `result >= raw_inner_len` (overflow-safe) and NEVER pads packets at or above
    /// [`MTU_SAFE_PAD_CEILING`] (`1,180 B`), preventing `1,280 B` mobile/IPv6 TUN packets
    /// (`raw_inner_len = 1,283 B`) from being inflated to `1,344 B` (`1,443 B` IPv6 blackhole).
    pub fn target_padded_len(self, raw_inner_len: usize) -> usize {
        let align64 = |n: usize| match n.checked_add(63) {
            Some(v) => v & !63,
            None => n,
        };
        match self {
            Self::Gaming => raw_inner_len,
            Self::Balanced => {
                if raw_inner_len >= MTU_SAFE_PAD_CEILING {
                    raw_inner_len
                } else {
                    align64(raw_inner_len).min(MTU_SAFE_PAD_CEILING)
                }
            }
            Self::MaxPrivacy => {
                if raw_inner_len <= 256 {
                    256
                } else if raw_inner_len <= 512 {
                    512
                } else if raw_inner_len <= 1024 {
                    1024
                } else if raw_inner_len <= MTU_SAFE_PAD_CEILING {
                    MTU_SAFE_PAD_CEILING
                } else {
                    raw_inner_len
                }
            }
        }
    }

    /// Compute MTU-safe continuous jitter-padded length using a uniform `jitter_seed` byte (`DPI-06`).
    ///
    /// Adds uniform `0..=63` continuous jitter above the base target (clamped strictly to
    /// [`MTU_SAFE_PAD_CEILING`] when `raw_inner_len < MTU_SAFE_PAD_CEILING`) so wire packet
    /// lengths never collapse onto a deterministic `len % 64` mathematical beacon.
    pub fn target_padded_len_jittered(self, raw_inner_len: usize, jitter_seed: u8) -> usize {
        match self {
            Self::Gaming => raw_inner_len,
            Self::Balanced | Self::MaxPrivacy => {
                if raw_inner_len >= MTU_SAFE_PAD_CEILING {
                    return raw_inner_len;
                }
                let base = self.target_padded_len(raw_inner_len);
                let headroom = MTU_SAFE_PAD_CEILING.saturating_sub(base);
                if headroom >= 63 {
                    base + ((jitter_seed & 0x3F) as usize)
                } else if headroom > 0 {
                    base + ((jitter_seed as usize) % (headroom + 1))
                } else {
                    let raw_headroom = MTU_SAFE_PAD_CEILING.saturating_sub(raw_inner_len);
                    if raw_headroom > 0 {
                        raw_inner_len + ((jitter_seed as usize) % (raw_headroom + 1).min(64))
                    } else {
                        raw_inner_len
                    }
                }
            }
        }
    }
}

/// RAII wrapper around `blake3::Hasher` that unconditionally zeroizes its ~1.9 KiB internal
/// chaining/buffer state on drop (`HIGH-10`), including across `?` early returns.
pub struct ZeroizingHasher(blake3::Hasher);

impl ZeroizingHasher {
    pub fn new() -> Self {
        Self(blake3::Hasher::new())
    }

    pub fn new_keyed(key: &[u8; 32]) -> Self {
        Self(blake3::Hasher::new_keyed(key))
    }

    pub fn new_derive_key(context: &str) -> Self {
        Self(blake3::Hasher::new_derive_key(context))
    }

    pub fn update(&mut self, input: &[u8]) -> &mut Self {
        self.0.update(input);
        self
    }

    pub fn finalize(&self) -> blake3::Hash {
        self.0.finalize()
    }

    /// Fill `out` from the BLAKE3 XOF output stream and immediately zeroize the `OutputReader`.
    pub fn fill_xof(&self, out: &mut [u8]) {
        let mut reader = self.0.finalize_xof();
        reader.fill(out);
        reader.zeroize();
    }

    /// Seek to byte `position` in the BLAKE3 XOF stream, fill `out`, and zeroize the `OutputReader`.
    pub fn fill_xof_at(&self, position: u64, out: &mut [u8]) {
        let mut reader = self.0.finalize_xof();
        reader.set_position(position);
        reader.fill(out);
        reader.zeroize();
    }
}

impl Default for ZeroizingHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for ZeroizingHasher {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Domain-separated BLAKE3 transcript state machine (`SPEC.md` §2.1).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Transcript {
    ck: [u8; 32],
    h: [u8; 32],
}

impl Transcript {
    pub fn new() -> Self {
        let ck = blake3::derive_key("morphpq.v1.ck", PROTOCOL_ID);
        let h = *blake3::hash(PROTOCOL_ID).as_bytes();
        Self { ck, h }
    }

    pub fn hash(&self) -> &[u8; 32] {
        &self.h
    }

    pub fn mix_hash(&mut self, data: &[u8]) {
        let mut hasher = ZeroizingHasher::new();
        hasher.update(&self.h);
        hasher.update(&(data.len() as u32).to_le_bytes());
        hasher.update(data);
        self.h = *hasher.finalize().as_bytes();
    }

    pub fn mix_key(&mut self, ikm: &[u8]) -> Zeroizing<[u8; 32]> {
        let mut hasher = ZeroizingHasher::new_keyed(&self.ck);
        hasher.update(b"morphpq.v1.mix");
        hasher.update(&(ikm.len() as u32).to_le_bytes());
        hasher.update(ikm);
        let mut out = Zeroizing::new([0u8; 64]);
        hasher.fill_xof(&mut *out);
        self.ck.copy_from_slice(&out[..32]);
        let mut k = Zeroizing::new([0u8; 32]);
        k.copy_from_slice(&out[32..64]);
        k
    }

    pub fn encrypt_and_hash(&mut self, key: &[u8; 32], nonce_u64: u64, pt: &[u8]) -> Result<Vec<u8>, MorphError> {
        let cipher = XChaCha20Poly1305::new(key.into());
        let nonce = counter_to_xnonce(nonce_u64);
        let ct = cipher
            .encrypt(&nonce, Payload { msg: pt, aad: &self.h })
            .map_err(|_| MorphError::CryptoFailure)?;
        self.mix_hash(&ct);
        Ok(ct)
    }

    pub fn decrypt_and_hash(&mut self, key: &[u8; 32], nonce_u64: u64, ct: &[u8]) -> Result<Vec<u8>, MorphError> {
        let cipher = XChaCha20Poly1305::new(key.into());
        let nonce = counter_to_xnonce(nonce_u64);
        let pt = cipher
            .decrypt(&nonce, Payload { msg: ct, aad: &self.h })
            .map_err(|_| MorphError::SilentDrop)?;
        self.mix_hash(ct);
        Ok(pt)
    }

    pub fn split_transport(&self) -> SessionKeys {
        let mut hasher = ZeroizingHasher::new_keyed(&self.ck);
        hasher.update(b"morphpq.v1.transport");
        hasher.update(&self.h);
        let mut out = Zeroizing::new([0u8; 160]);
        hasher.fill_xof(&mut *out);
        let mut tx_c2s = [0u8; 32];
        let mut tx_s2c = [0u8; 32];
        let mut ratch_key = [0u8; 32];
        let mut sid_key = [0u8; 32];
        let mut hp_key = [0u8; 32];
        tx_c2s.copy_from_slice(&out[0..32]);
        tx_s2c.copy_from_slice(&out[32..64]);
        ratch_key.copy_from_slice(&out[64..96]);
        sid_key.copy_from_slice(&out[96..128]);
        hp_key.copy_from_slice(&out[128..160]);
        SessionKeys {
            tx_c2s,
            tx_s2c,
            ratch_key,
            sid_key,
            hp_key,
            ratchet_epoch: 0,
        }
    }
}

impl Default for Transcript {
    fn default() -> Self {
        Self::new()
    }
}

/// Offline-distributed static hybrid server public bundle (`1,600 B`).
#[derive(Clone)]
pub struct ServerPublicBundle {
    pub x25519_pk: [u8; X25519_KEY_LEN],
    pub mlkem_pk: [u8; MLKEM1024_PK_LEN],
}

impl ServerPublicBundle {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SERVER_BUNDLE_LEN);
        out.extend_from_slice(&self.x25519_pk);
        out.extend_from_slice(&self.mlkem_pk);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, MorphError> {
        if bytes.len() != SERVER_BUNDLE_LEN {
            return Err(MorphError::InvalidLength);
        }
        let mut x25519_pk = [0u8; X25519_KEY_LEN];
        let mut mlkem_pk = [0u8; MLKEM1024_PK_LEN];
        x25519_pk.copy_from_slice(&bytes[..X25519_KEY_LEN]);
        mlkem_pk.copy_from_slice(&bytes[X25519_KEY_LEN..]);
        Ok(Self { x25519_pk, mlkem_pk })
    }

    /// Canonical 32-byte `BLAKE3(S_bundle)` digest used for Zero-Trust node-bound credentials.
    pub fn blake3_digest(&self) -> [u8; 32] {
        let mut h = ZeroizingHasher::new();
        h.update(&self.x25519_pk);
        h.update(&self.mlkem_pk);
        *h.finalize().as_bytes()
    }

    pub fn mac1_key(&self) -> [u8; 32] {
        blake3::derive_key("morphpq.v1.mac1", &self.to_bytes())
    }

    /// Derive the 32-byte per-fragment stream-masking root key (`CRIT-01`).
    pub fn fmask_key(&self) -> [u8; 32] {
        blake3::derive_key("morphpq.v1.fmask", &self.to_bytes())
    }

    /// First 16 bytes of [`Self::fmask_key`] (retained for diagnostic/test-vector display;
    /// wire framing NEVER XORs headers with a static mask — see [`fragment_handshake`]).
    pub fn fmask(&self) -> [u8; 16] {
        let full = self.fmask_key();
        let mut m = [0u8; 16];
        m.copy_from_slice(&full[..16]);
        m
    }

    pub fn compute_mac1(&self, data: &[u8]) -> [u8; 16] {
        let key = Zeroizing::new(self.mac1_key());
        let mut hasher = ZeroizingHasher::new_keyed(&key);
        hasher.update(data);
        let digest = hasher.finalize();
        let mut mac = [0u8; 16];
        mac.copy_from_slice(&digest.as_bytes()[..16]);
        mac
    }
}

/// Server long-term static hybrid keypair (rotated every 7-30 days, RAM-only).
pub struct StaticServerKeypair {
    x25519_sk: X25519Secret,
    x25519_pk: [u8; X25519_KEY_LEN],
    mlkem_dk: ml_kem_1024::DecapsKey,
    mlkem_pk: [u8; MLKEM1024_PK_LEN],
}

impl StaticServerKeypair {
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Result<Self, MorphError> {
        let mut x_bytes = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *x_bytes);
        let x25519_sk = X25519Secret::from(*x_bytes);
        let x25519_pk = X25519Public::from(&x25519_sk).to_bytes();

        let (ek, dk) = ml_kem_1024::KG::try_keygen_with_rng(rng).map_err(|_| MorphError::CryptoFailure)?;
        let mlkem_pk = ek.into_bytes();
        Ok(Self {
            x25519_sk,
            x25519_pk,
            mlkem_dk: dk,
            mlkem_pk,
        })
    }

    /// Deterministic keypair generation from 96-byte seed (for reproducible test vectors).
    pub fn from_seed(mut seed_x: [u8; 32], mut seed_d: [u8; 32], mut seed_z: [u8; 32]) -> Self {
        let x25519_sk = X25519Secret::from(seed_x);
        seed_x.zeroize();
        let x25519_pk = X25519Public::from(&x25519_sk).to_bytes();
        let (ek, dk) = ml_kem_1024::KG::keygen_from_seed(seed_d, seed_z);
        seed_d.zeroize();
        seed_z.zeroize();
        Self {
            x25519_sk,
            x25519_pk,
            mlkem_dk: dk,
            mlkem_pk: ek.into_bytes(),
        }
    }

    pub fn public_bundle(&self) -> ServerPublicBundle {
        ServerPublicBundle {
            x25519_pk: self.x25519_pk,
            mlkem_pk: self.mlkem_pk,
        }
    }
}

/// Client authorization payload (`88 B`, encrypted inside `ClientHello`, zeroized on drop).
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct AuthPayload {
    pub auth_mode: u8,
    pub epoch_id: u32,
    pub client_ts: u64,
    pub morph_caps: u8,
    pub credential: [u8; 64],
    pub client_sender_idx: [u8; 8],
}

impl AuthPayload {
    pub fn to_bytes(&self) -> [u8; AUTH_PAYLOAD_LEN] {
        let mut b = [0u8; AUTH_PAYLOAD_LEN];
        b[0] = self.auth_mode;
        b[1..5].copy_from_slice(&self.epoch_id.to_le_bytes());
        b[5..13].copy_from_slice(&self.client_ts.to_le_bytes());
        b[13] = self.morph_caps;
        b[14..16].copy_from_slice(&[0, 0]);
        b[16..80].copy_from_slice(&self.credential);
        b[80..88].copy_from_slice(&self.client_sender_idx);
        b
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, MorphError> {
        if b.len() != AUTH_PAYLOAD_LEN {
            return Err(MorphError::InvalidLength);
        }
        if b[14..16] != [0, 0] {
            return Err(MorphError::SilentDrop);
        }
        let mut cred = [0u8; 64];
        let mut idx = [0u8; 8];
        cred.copy_from_slice(&b[16..80]);
        idx.copy_from_slice(&b[80..88]);
        Ok(Self {
            auth_mode: b[0],
            epoch_id: u32::from_le_bytes(b[1..5].try_into().unwrap()),
            client_ts: u64::from_le_bytes(b[5..13].try_into().unwrap()),
            morph_caps: b[13],
            credential: cred,
            client_sender_idx: idx,
        })
    }

    /// Encode strict single-shell `morph_caps` (`(1 << shell_id) | (profile << 4)` for `0..=3`,
    /// or `MORPH_CAPS_SHELL4_BIT | (profile << 4)` for `Shell 4 = H3Masque`) so the Noise `NKpq`
    /// transcript (`enc_auth_epq` + `h3_auth_binding`) cryptographically pins the exact wire shell
    /// (`0..=4`) while preserving 100% byte-compatibility with `suite1_vectors.json` (`ESIK-04`).
    pub fn encode_morph_caps_for_shell(
        shell_id: u8,
        profile: PaddingProfile,
    ) -> Result<u8, MorphError> {
        if shell_id > MAX_SHELL_ID {
            return Err(MorphError::SilentDrop);
        }
        let shell_bit = if shell_id == 4 {
            MORPH_CAPS_SHELL4_BIT
        } else {
            1u8 << shell_id
        };
        Ok(shell_bit | (((profile as u8) & 0x03) << MORPH_CAPS_PROFILE_SHIFT))
    }

    /// Validate `morph_caps` reserved bit (`bit 7 == 0`), padding profile (`0..=2`),
    /// and strict single-shell capability mask against `active_shell` (`0..=4`).
    pub fn validate_for_shell(&self, active_shell: u8) -> Result<PaddingProfile, MorphError> {
        if active_shell > MAX_SHELL_ID || (self.morph_caps & MORPH_CAPS_RESERVED_MASK) != 0 {
            return Err(MorphError::AuthRejected);
        }
        let raw_profile = (self.morph_caps & MORPH_CAPS_PROFILE_MASK) >> MORPH_CAPS_PROFILE_SHIFT;
        if raw_profile > 2 {
            return Err(MorphError::AuthRejected);
        }
        if active_shell == 4 {
            if (self.morph_caps & MORPH_CAPS_SHELL4_BIT) == 0
                || (self.morph_caps & MORPH_CAPS_SHELL_MASK) != 0
            {
                return Err(MorphError::AuthRejected);
            }
        } else {
            let expected_bit = 1u8 << active_shell;
            if (self.morph_caps & MORPH_CAPS_SHELL4_BIT) != 0
                || (self.morph_caps & expected_bit) == 0
            {
                return Err(MorphError::AuthRejected);
            }
        }
        Ok(PaddingProfile::from_u8(raw_profile))
    }
}

/// Allowed wire-shell bitmask in `AuthPayload::morph_caps` (`bit s = Shell s` for `s in 0..=3`).
pub const MORPH_CAPS_SHELL_MASK: u8 = 0x0F;
/// Dedicated wire-shell bit (`bit 6`) in `AuthPayload::morph_caps` for `Shell 4` (`H3Masque`).
pub const MORPH_CAPS_SHELL4_BIT: u8 = 0x40;
/// Bit shift for `PaddingProfile` (`0..=2`) inside `AuthPayload::morph_caps`.
pub const MORPH_CAPS_PROFILE_SHIFT: u8 = 4;
/// Bitmask for `PaddingProfile` (`bits 4..=5`) inside `AuthPayload::morph_caps`.
pub const MORPH_CAPS_PROFILE_MASK: u8 = 0x30;
/// Reserved upper bit (`bit 7`, MUST be `0`) inside `AuthPayload::morph_caps`.
pub const MORPH_CAPS_RESERVED_MASK: u8 = 0x80;
/// Highest valid MorphPQ wire shell identifier (`Shell 4 = H3Masque`).
pub const MAX_SHELL_ID: u8 = 4;

/// Server session metadata (`40 B`, encrypted inside `ServerHello`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerMeta {
    pub server_session_id: [u8; 8],
    pub assigned_tun_v4: [u8; 4],
    pub assigned_tun_v6: [u8; 16],
    pub keepalive_sec: u16,
    pub active_shell: u8,
    pub padding_profile: PaddingProfile,
    pub rekey_mb: u32,
}

impl ServerMeta {
    pub fn to_bytes(&self) -> [u8; SERVER_META_LEN] {
        let mut b = [0u8; SERVER_META_LEN];
        b[0..8].copy_from_slice(&self.server_session_id);
        b[8..12].copy_from_slice(&self.assigned_tun_v4);
        b[12..28].copy_from_slice(&self.assigned_tun_v6);
        b[28..30].copy_from_slice(&self.keepalive_sec.to_le_bytes());
        b[30] = self.active_shell;
        b[31] = self.padding_profile as u8;
        b[32..36].copy_from_slice(&self.rekey_mb.to_le_bytes());
        b
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, MorphError> {
        if b.len() != SERVER_META_LEN {
            return Err(MorphError::InvalidLength);
        }
        if b[36..40] != [0; 4] {
            return Err(MorphError::SilentDrop);
        }
        let mut sid = [0u8; 8];
        let mut v4 = [0u8; 4];
        let mut v6 = [0u8; 16];
        sid.copy_from_slice(&b[0..8]);
        v4.copy_from_slice(&b[8..12]);
        v6.copy_from_slice(&b[12..28]);
        Ok(Self {
            server_session_id: sid,
            assigned_tun_v4: v4,
            assigned_tun_v6: v6,
            keepalive_sec: u16::from_le_bytes(b[28..30].try_into().unwrap()),
            active_shell: b[30],
            padding_profile: PaddingProfile::from_u8(b[31]),
            rekey_mb: u32::from_le_bytes(b[32..36].try_into().unwrap()),
        })
    }
}

/// Derive opaque 8-byte `Rotating Session ID` from an arbitrary `sid_key` for a 60s epoch.
pub fn rotating_sid_from_key(sid_key: &[u8; 32], sid_epoch: u64) -> [u8; 8] {
    let mut hasher = ZeroizingHasher::new_keyed(sid_key);
    hasher.update(b"morphpq.v1.sid");
    hasher.update(&sid_epoch.to_le_bytes());
    let digest = hasher.finalize();
    let mut sid = [0u8; 8];
    sid.copy_from_slice(&digest.as_bytes()[..8]);
    sid
}

/// Derive an unlinkable 8-byte `Rotating Session ID` for path-migration roaming generation
/// `roam_gen` (e.g., Wi-Fi <-> 5G handoff within the same 60s `sid_epoch`, `HIGH-09`).
pub fn rotating_sid_for_roam(sid_key: &[u8; 32], sid_epoch: u64, roam_gen: u64) -> [u8; 8] {
    let mut hasher = ZeroizingHasher::new_keyed(sid_key);
    hasher.update(b"morphpq.v1.sid.roam");
    hasher.update(&sid_epoch.to_le_bytes());
    hasher.update(&roam_gen.to_le_bytes());
    let digest = hasher.finalize();
    let mut sid = [0u8; 8];
    sid.copy_from_slice(&digest.as_bytes()[..8]);
    sid
}

/// Lookahead key material for ratchet epoch `E+1` (zeroized automatically on drop).
pub struct NextRatchetKeys {
    pub tx_c2s: Zeroizing<[u8; 32]>,
    pub tx_s2c: Zeroizing<[u8; 32]>,
    pub sid_key: Zeroizing<[u8; 32]>,
    pub hp_key: Zeroizing<[u8; 32]>,
}

/// Active transport keys with 120s/512MB one-way Ratchet PFS, Header Protection, & Rotating Session ID.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SessionKeys {
    pub tx_c2s: [u8; 32],
    pub tx_s2c: [u8; 32],
    ratch_key: [u8; 32],
    sid_key: [u8; 32],
    pub hp_key: [u8; 32],
    pub ratchet_epoch: u64,
}

impl SessionKeys {
    /// Read-only borrow of the current epoch's `sid_key` (avoids unzeroized stack copies).
    pub fn sid_key(&self) -> &[u8; 32] {
        &self.sid_key
    }

    /// Compute the next ratchet epoch's `(tx_c2s, tx_s2c, sid_key, hp_key)` WITHOUT mutating `self`.
    ///
    /// Used for in-band symmetric PFS ratchet synchronization (`SPEC.md` §5.3): callers match the
    /// incoming packet's `rotating_sid` against `sid_key`, attempt a single AEAD decryption with
    /// `(rx_key, hp_key)`, and only commit [`Self::ratchet_forward`] after AEAD + replay succeed.
    pub fn peek_next_ratchet(&self) -> NextRatchetKeys {
        let mut hasher = ZeroizingHasher::new_keyed(&self.ratch_key);
        hasher.update(b"morphpq.v1.ratchet");
        hasher.update(&self.ratchet_epoch.to_le_bytes());
        let mut out = Zeroizing::new([0u8; 160]);
        hasher.fill_xof(&mut *out);
        let mut tx_c2s = Zeroizing::new([0u8; 32]);
        let mut tx_s2c = Zeroizing::new([0u8; 32]);
        let mut sid_key = Zeroizing::new([0u8; 32]);
        let mut hp_key = Zeroizing::new([0u8; 32]);
        tx_c2s.copy_from_slice(&out[32..64]);
        tx_s2c.copy_from_slice(&out[64..96]);
        sid_key.copy_from_slice(&out[96..128]);
        hp_key.copy_from_slice(&out[128..160]);
        NextRatchetKeys {
            tx_c2s,
            tx_s2c,
            sid_key,
            hp_key,
        }
    }

    /// One-way symmetric ratchet (`SPEC.md` §5.3); advances all 5 transport keys
    /// (`ratch_key`, `tx_c2s`, `tx_s2c`, `sid_key`, `hp_key`) and overwrites old key material.
    pub fn ratchet_forward(&mut self) {
        let mut hasher = ZeroizingHasher::new_keyed(&self.ratch_key);
        hasher.update(b"morphpq.v1.ratchet");
        hasher.update(&self.ratchet_epoch.to_le_bytes());
        let mut out = Zeroizing::new([0u8; 160]);
        hasher.fill_xof(&mut *out);
        self.ratch_key.copy_from_slice(&out[0..32]);
        self.tx_c2s.copy_from_slice(&out[32..64]);
        self.tx_s2c.copy_from_slice(&out[64..96]);
        self.sid_key.copy_from_slice(&out[96..128]);
        self.hp_key.copy_from_slice(&out[128..160]);
        self.ratchet_epoch = self.ratchet_epoch.wrapping_add(1);
    }

    /// Derive opaque 8-byte `Rotating Session ID` for a 60s epoch (`SPEC.md` §5.4).
    pub fn rotating_sid(&self, sid_epoch: u64) -> [u8; 8] {
        rotating_sid_from_key(&self.sid_key, sid_epoch)
    }

    /// Derive an unlinkable roaming `Rotating Session ID` for `(sid_epoch, roam_gen)` (`HIGH-09`).
    pub fn rotating_sid_for_roam(&self, sid_epoch: u64, roam_gen: u64) -> [u8; 8] {
        rotating_sid_for_roam(&self.sid_key, sid_epoch, roam_gen)
    }

    /// Derive a domain-separated 32-byte directional `BurstShaper` PRNG seed (`Faz B`, `0` vector impact).
    pub fn derive_shaper_seed(&self, is_client: bool) -> [u8; 32] {
        let mut h = ZeroizingHasher::new_keyed(&self.ratch_key);
        h.update(b"morphpq.v1.daita.seed");
        h.update(&self.sid_key);
        h.update(&[u8::from(is_client)]);
        *h.finalize().as_bytes()
    }

    /// Inject fresh in-band `X25519 + ML-KEM-1024` hybrid entropy (`64 B`) and full `3,200 B`
    /// exchange transcript binding (`32 B`) into all 5 session keys (`Faz C.1` True `PQ-PCS`).
    pub fn inject_pq_rekey(
        &mut self,
        rekey_id: u32,
        ss_hybrid: &[u8; 64],
        transcript_bind: &[u8; 32],
    ) {
        let mut hasher = ZeroizingHasher::new_keyed(&self.ratch_key);
        hasher.update(b"morphpq.v1.pq_pcs.rekey");
        hasher.update(&self.ratchet_epoch.to_le_bytes());
        hasher.update(&rekey_id.to_le_bytes());
        hasher.update(ss_hybrid);
        hasher.update(transcript_bind);
        let mut out = Zeroizing::new([0u8; 160]);
        hasher.fill_xof(&mut *out);
        self.ratch_key.copy_from_slice(&out[0..32]);
        self.tx_c2s.copy_from_slice(&out[32..64]);
        self.tx_s2c.copy_from_slice(&out[64..96]);
        self.sid_key.copy_from_slice(&out[96..128]);
        self.hp_key.copy_from_slice(&out[128..160]);
        self.ratchet_epoch = self.ratchet_epoch.wrapping_add(1);
    }
}

/// Client-side state held during 1-RTT `MorphPQ-NKpq` handshake (`True PQ-FS`).
pub struct ClientHandshake {
    handshake_id: [u8; 8],
    server_bundle: ServerPublicBundle,
    ec_sk: X25519Secret,
    ec_pq_dk: ml_kem_1024::DecapsKey,
    transcript: Transcript,
}

impl ClientHandshake {
    pub fn initiate<R: RngCore + CryptoRng>(
        rng: &mut R,
        server_bundle: ServerPublicBundle,
        mut auth: AuthPayload,
        psk_if_direct: Option<&[u8; 32]>,
        cookie: Option<&[u8; 16]>,
    ) -> Result<(Self, Vec<u8>), MorphError> {
        let mut handshake_id = [0u8; 8];
        rng.fill_bytes(&mut handshake_id);

        let mut ec_bytes = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *ec_bytes);
        let ec_sk = X25519Secret::from(*ec_bytes);
        let ec_pk = X25519Public::from(&ec_sk).to_bytes();

        // Ephemeral ML-KEM-1024 keypair for True PQ-FS (`AUDIT-15`: zeroize stack copy on drop)
        let (ec_pq_ek, ec_pq_dk) =
            ml_kem_1024::KG::try_keygen_with_rng(rng).map_err(|_| MorphError::CryptoFailure)?;
        let ec_pq_pk_bytes = Zeroizing::new(ec_pq_ek.into_bytes());

        // Encapsulate to server static ML-KEM-1024 key
        let s_pq_ek = ml_kem_1024::EncapsKey::try_from_bytes(server_bundle.mlkem_pk)
            .map_err(|_| MorphError::InvalidKey)?;
        let (ss_pq_s, ct_pq_s) = s_pq_ek
            .try_encaps_with_rng(rng)
            .map_err(|_| MorphError::CryptoFailure)?;
        let ct_pq_s_bytes = ct_pq_s.into_bytes();
        let ss_pq_s_bytes = Zeroizing::new(ss_pq_s.into_bytes());

        // Classical X25519 with server static key (reject non-contributory / small-order keys)
        let ss_es_shared = ec_sk.diffie_hellman(&X25519Public::from(server_bundle.x25519_pk));
        if !ss_es_shared.was_contributory() {
            return Err(MorphError::SilentDrop);
        }
        let ss_es = Zeroizing::new(ss_es_shared.to_bytes());

        let mut tr = Transcript::new();
        tr.mix_hash(&server_bundle.to_bytes());
        tr.mix_hash(&CLIENT_HELLO_PREFIX);
        let mut hid_epk = [0u8; 40];
        hid_epk[..8].copy_from_slice(&handshake_id);
        hid_epk[8..40].copy_from_slice(&ec_pk);
        tr.mix_hash(&hid_epk);

        let _k1 = tr.mix_key(&*ss_es);
        tr.mix_hash(&ct_pq_s_bytes);
        let k2 = tr.mix_key(&*ss_pq_s_bytes);

        // If self-host Direct-PSK mode, bind PSK to transcript hash h3 + client_ts + morph_caps +
        // client_sender_idx + ec_pq_pk_bytes (`CRIT-03`).
        let is_direct_psk = auth.auth_mode == AUTH_MODE_DIRECT_PSK
            || auth.auth_mode == AUTH_MODE_DIRECT_PSK_MUTUAL;
        if is_direct_psk {
            let psk = psk_if_direct.ok_or(MorphError::AuthRejected)?;
            let h3_binding = compute_auth_binding_hash(tr.hash(), &auth, &ec_pq_pk_bytes);
            let tag = compute_direct_psk_tag(psk, &h3_binding);
            auth.credential = [0u8; 64];
            auth.credential[..32].copy_from_slice(&tag);
        }

        let auth_bytes = Zeroizing::new(auth.to_bytes());
        let mut auth_bundle = Zeroizing::new(Vec::with_capacity(AUTH_BUNDLE_LEN));
        auth_bundle.extend_from_slice(&*auth_bytes);
        auth_bundle.extend_from_slice(&*ec_pq_pk_bytes);

        let enc_auth_epq = tr.encrypt_and_hash(&k2, 0, &auth_bundle)?;

        // Mutual Noise `psk2`: mix PSK directly into chaining key `ck` so ServerHello `k4` and
        // `SessionKeys` cryptographically prove mutual PSK possession (`CRIT-03`).
        if auth.auth_mode == AUTH_MODE_DIRECT_PSK_MUTUAL {
            let psk = psk_if_direct.ok_or(MorphError::AuthRejected)?;
            let _k_psk = tr.mix_key(psk);
        }

        let mut msg = Vec::with_capacity(CLIENT_HELLO_LEN);
        msg.extend_from_slice(&CLIENT_HELLO_PREFIX);
        msg.extend_from_slice(&handshake_id);
        msg.extend_from_slice(&ec_pk);
        msg.extend_from_slice(&ct_pq_s_bytes);
        msg.extend_from_slice(&enc_auth_epq);

        let mac1 = server_bundle.compute_mac1(&msg);
        msg.extend_from_slice(&mac1);

        let mac2 = match cookie {
            Some(c) => compute_cookie_mac2(c, &msg),
            None => [0u8; 16],
        };
        msg.extend_from_slice(&mac2);
        debug_assert_eq!(msg.len(), CLIENT_HELLO_LEN);

        Ok((
            Self {
                handshake_id,
                server_bundle,
                ec_sk,
                ec_pq_dk,
                transcript: tr,
            },
            msg,
        ))
    }

    /// Non-destructive `ServerHello` verification and key derivation (`CRIT-02`).
    ///
    /// Operates on a `ZeroizeOnDrop` clone of `self.transcript`, leaving `self` (`ec_sk`,
    /// `ec_pq_dk`, `transcript`) completely intact if an on-path attacker injects a spoofed
    /// `ServerHello` so the client can safely continue waiting for the authentic reply.
    pub fn try_finalize(&self, server_hello: &[u8]) -> Result<(ServerMeta, SessionKeys), MorphError> {
        if server_hello.len() != SERVER_HELLO_LEN || server_hello[0..4] != SERVER_HELLO_PREFIX {
            return Err(MorphError::SilentDrop);
        }
        if server_hello[4..12].ct_eq(&self.handshake_id).unwrap_u8() != 1 {
            return Err(MorphError::SilentDrop);
        }
        let expected_mac1 = self.server_bundle.compute_mac1(&server_hello[..SERVER_HELLO_LEN - 16]);
        if expected_mac1.ct_eq(&server_hello[SERVER_HELLO_LEN - 16..]).unwrap_u8() != 1 {
            return Err(MorphError::SilentDrop);
        }

        let mut es_pk_bytes = [0u8; 32];
        es_pk_bytes.copy_from_slice(&server_hello[12..44]);
        let mut ct_pq_e_bytes = [0u8; MLKEM1024_CT_LEN];
        ct_pq_e_bytes.copy_from_slice(&server_hello[44..44 + MLKEM1024_CT_LEN]);
        let enc_meta = &server_hello[44 + MLKEM1024_CT_LEN..SERVER_HELLO_LEN - 16];

        let mut tr = self.transcript.clone();
        tr.mix_hash(&server_hello[0..4]);
        tr.mix_hash(&es_pk_bytes);
        let ss_ee_shared = self
            .ec_sk
            .diffie_hellman(&X25519Public::from(es_pk_bytes));
        if !ss_ee_shared.was_contributory() {
            return Err(MorphError::SilentDrop);
        }
        let ss_ee = Zeroizing::new(ss_ee_shared.to_bytes());
        let _k3 = tr.mix_key(&*ss_ee);

        tr.mix_hash(&ct_pq_e_bytes);
        let ct_pq_e = ml_kem_1024::CipherText::try_from_bytes(ct_pq_e_bytes)
            .map_err(|_| MorphError::SilentDrop)?;
        let ss_pq_e = Zeroizing::new(
            self.ec_pq_dk
                .try_decaps(&ct_pq_e)
                .map_err(|_| MorphError::SilentDrop)?
                .into_bytes(),
        );
        let k4 = tr.mix_key(&*ss_pq_e);

        let meta_bytes = Zeroizing::new(tr.decrypt_and_hash(&k4, 0, enc_meta)?);

        let meta = ServerMeta::from_bytes(&meta_bytes)?;
        let keys = tr.split_transport();
        Ok((meta, keys))
    }

    /// Non-destructive `ServerHello` verification that also enforces transcript-authenticated
    /// `ServerMeta::active_shell == expected_shell` (`0..=3`), preventing S2C cross-shell
    /// downgrade or context confusion (`ESIK-04`).
    pub fn try_finalize_for_shell(
        &self,
        server_hello: &[u8],
        expected_shell: u8,
    ) -> Result<(ServerMeta, SessionKeys), MorphError> {
        if expected_shell > MAX_SHELL_ID {
            return Err(MorphError::SilentDrop);
        }
        let (meta, keys) = self.try_finalize(server_hello)?;
        if meta.active_shell != expected_shell {
            return Err(MorphError::SilentDrop);
        }
        Ok((meta, keys))
    }

    /// Consuming `ServerHello` finalizer (delegates to [`Self::try_finalize`]).
    pub fn finalize(self, server_hello: &[u8]) -> Result<(ServerMeta, SessionKeys), MorphError> {
        self.try_finalize(server_hello)
    }

    /// Consuming `ServerHello` finalizer with strict `expected_shell` binding (`ESIK-04`).
    pub fn finalize_for_shell(
        self,
        server_hello: &[u8],
        expected_shell: u8,
    ) -> Result<(ServerMeta, SessionKeys), MorphError> {
        self.try_finalize_for_shell(server_hello, expected_shell)
    }
}

/// Server-side responder for `MorphPQ-NKpq` (`True PQ-FS`) with optional Direct-PSK chaining-key
/// mixing (`AUTH_MODE_DIRECT_PSK_MUTUAL`, Noise `psk2`, `CRIT-03`).
///
/// Allocates/constructs `ServerMeta` strictly AFTER cryptographic verification and
/// `verify_auth_and_build_meta` succeed (preventing unauthenticated handshake floods from
/// touching IPAM state).
pub fn server_respond_with_psk<R, F>(
    rng: &mut R,
    server_kp: &StaticServerKeypair,
    client_hello: &[u8],
    psk_if_direct: Option<&[u8; 32]>,
    verify_auth_and_build_meta: F,
) -> Result<(AuthPayload, ServerMeta, Vec<u8>, SessionKeys), MorphError>
where
    R: RngCore + CryptoRng,
    F: FnOnce(&AuthPayload, &[u8; 32]) -> Result<ServerMeta, MorphError>,
{
    if client_hello.len() != CLIENT_HELLO_LEN || client_hello[0..4] != CLIENT_HELLO_PREFIX {
        return Err(MorphError::SilentDrop);
    }
    let bundle = server_kp.public_bundle();
    let expected_mac1 = bundle.compute_mac1(&client_hello[..CLIENT_HELLO_LEN - 32]);
    if expected_mac1
        .ct_eq(&client_hello[CLIENT_HELLO_LEN - 32..CLIENT_HELLO_LEN - 16])
        .unwrap_u8()
        != 1
    {
        return Err(MorphError::SilentDrop);
    }

    let handshake_id = &client_hello[4..12];
    let mut ec_pk_bytes = [0u8; 32];
    ec_pk_bytes.copy_from_slice(&client_hello[12..44]);
    let mut ct_pq_s_bytes = [0u8; MLKEM1024_CT_LEN];
    ct_pq_s_bytes.copy_from_slice(&client_hello[44..44 + MLKEM1024_CT_LEN]);
    let enc_auth_epq = &client_hello[44 + MLKEM1024_CT_LEN..CLIENT_HELLO_LEN - 32];

    let mut tr = Transcript::new();
    tr.mix_hash(&bundle.to_bytes());
    tr.mix_hash(&client_hello[0..4]);
    let mut hid_epk = [0u8; 40];
    hid_epk[..8].copy_from_slice(handshake_id);
    hid_epk[8..40].copy_from_slice(&ec_pk_bytes);
    tr.mix_hash(&hid_epk);

    let ss_es_shared = server_kp
        .x25519_sk
        .diffie_hellman(&X25519Public::from(ec_pk_bytes));
    if !ss_es_shared.was_contributory() {
        return Err(MorphError::SilentDrop);
    }
    let ss_es = Zeroizing::new(ss_es_shared.to_bytes());
    let _k1 = tr.mix_key(&*ss_es);

    tr.mix_hash(&ct_pq_s_bytes);
    let ct_pq_s = ml_kem_1024::CipherText::try_from_bytes(ct_pq_s_bytes)
        .map_err(|_| MorphError::SilentDrop)?;
    let ss_pq_s = Zeroizing::new(
        server_kp
            .mlkem_dk
            .try_decaps(&ct_pq_s)
            .map_err(|_| MorphError::SilentDrop)?
            .into_bytes(),
    );
    let k2 = tr.mix_key(&*ss_pq_s);

    let h3_before_auth = *tr.hash();
    let auth_bundle = Zeroizing::new(tr.decrypt_and_hash(&k2, 0, enc_auth_epq)?);
    if auth_bundle.len() != AUTH_BUNDLE_LEN {
        return Err(MorphError::SilentDrop);
    }

    let auth = AuthPayload::from_bytes(&auth_bundle[..AUTH_PAYLOAD_LEN])?;
    let mut ec_pq_pk_bytes = Zeroizing::new([0u8; MLKEM1024_PK_LEN]);
    ec_pq_pk_bytes.copy_from_slice(&auth_bundle[AUTH_PAYLOAD_LEN..]);
    drop(auth_bundle);

    let ec_pq_ek = ml_kem_1024::EncapsKey::try_from_bytes(*ec_pq_pk_bytes)
        .map_err(|_| MorphError::SilentDrop)?;

    // In Direct-PSK modes, bind `client_ts`, `morph_caps`, `client_sender_idx`, and
    // `ec_pq_pk_bytes` into `h3_auth_binding` so static-key compromise cannot rewrite fields or
    // substitute `ec_pq_pk` (`CRIT-03`).
    let is_direct_psk = auth.auth_mode == AUTH_MODE_DIRECT_PSK
        || auth.auth_mode == AUTH_MODE_DIRECT_PSK_MUTUAL;
    if auth.auth_mode == AUTH_MODE_DIRECT_PSK_MUTUAL && psk_if_direct.is_none() {
        return Err(MorphError::AuthRejected);
    }
    let h3_for_auth = if is_direct_psk {
        compute_auth_binding_hash(&h3_before_auth, &auth, &ec_pq_pk_bytes)
    } else {
        h3_before_auth
    };
    drop(ec_pq_pk_bytes);

    // Authenticate client and build ServerMeta (e.g. IPAM lease) strictly AFTER all ClientHello
    // cryptography and key parsing succeed.
    let server_meta = verify_auth_and_build_meta(&auth, &h3_for_auth)?;

    // Mutual Noise `psk2`: mix PSK into chaining key `ck` before deriving `k4` and `SessionKeys`.
    if auth.auth_mode == AUTH_MODE_DIRECT_PSK_MUTUAL {
        let psk = psk_if_direct.ok_or(MorphError::AuthRejected)?;
        let _k_psk = tr.mix_key(psk);
    }

    // Generate server ephemeral X25519 + ML-KEM-1024 encaps for True PQ-FS
    let mut es_bytes = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut *es_bytes);
    let es_sk = X25519Secret::from(*es_bytes);
    let es_pk = X25519Public::from(&es_sk).to_bytes();

    let (ss_pq_e, ct_pq_e) = ec_pq_ek
        .try_encaps_with_rng(rng)
        .map_err(|_| MorphError::CryptoFailure)?;
    let ct_pq_e_bytes = ct_pq_e.into_bytes();
    let ss_pq_e_bytes = Zeroizing::new(ss_pq_e.into_bytes());

    tr.mix_hash(&SERVER_HELLO_PREFIX);
    tr.mix_hash(&es_pk);
    let ss_ee_shared = es_sk.diffie_hellman(&X25519Public::from(ec_pk_bytes));
    if !ss_ee_shared.was_contributory() {
        return Err(MorphError::SilentDrop);
    }
    let ss_ee = Zeroizing::new(ss_ee_shared.to_bytes());
    let _k3 = tr.mix_key(&*ss_ee);

    tr.mix_hash(&ct_pq_e_bytes);
    let k4 = tr.mix_key(&*ss_pq_e_bytes);

    let meta_bytes = Zeroizing::new(server_meta.to_bytes());
    let enc_meta = tr.encrypt_and_hash(&k4, 0, &*meta_bytes)?;

    let mut reply = Vec::with_capacity(SERVER_HELLO_LEN);
    reply.extend_from_slice(&SERVER_HELLO_PREFIX);
    reply.extend_from_slice(handshake_id);
    reply.extend_from_slice(&es_pk);
    reply.extend_from_slice(&ct_pq_e_bytes);
    reply.extend_from_slice(&enc_meta);
    let mac1 = bundle.compute_mac1(&reply);
    reply.extend_from_slice(&mac1);
    debug_assert_eq!(reply.len(), SERVER_HELLO_LEN);

    let keys = tr.split_transport();
    Ok((auth, server_meta, reply, keys))
}

/// Server-side responder for `MorphPQ-NKpq` (`True PQ-FS`) that allocates/constructs
/// `ServerMeta` strictly AFTER cryptographic verification and `verify_auth_and_build_meta`
/// succeed (preventing unauthenticated handshake floods from touching IPAM state).
pub fn server_respond_with_meta<R, F>(
    rng: &mut R,
    server_kp: &StaticServerKeypair,
    client_hello: &[u8],
    verify_auth_and_build_meta: F,
) -> Result<(AuthPayload, ServerMeta, Vec<u8>, SessionKeys), MorphError>
where
    R: RngCore + CryptoRng,
    F: FnOnce(&AuthPayload, &[u8; 32]) -> Result<ServerMeta, MorphError>,
{
    server_respond_with_psk(rng, server_kp, client_hello, None, verify_auth_and_build_meta)
}

/// Server-side stateless responder for `MorphPQ-NKpq` (`True PQ-FS`).
///
/// Backward-compatible wrapper around [`server_respond_with_meta`].
pub fn server_respond<R, F>(
    rng: &mut R,
    server_kp: &StaticServerKeypair,
    client_hello: &[u8],
    server_meta: ServerMeta,
    verify_auth: F,
) -> Result<(AuthPayload, Vec<u8>, SessionKeys), MorphError>
where
    R: RngCore + CryptoRng,
    F: FnOnce(&AuthPayload, &[u8; 32]) -> Result<(), MorphError>,
{
    let (auth, _meta, reply, keys) =
        server_respond_with_meta(rng, server_kp, client_hello, move |a, h3| {
            verify_auth(a, h3)?;
            Ok(server_meta)
        })?;
    Ok((auth, reply, keys))
}

/// Pre-verified, stack-only handshake fragment metadata (`CRIT-01`, zero heap allocation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeFragmentMeta {
    pub wire_type: u8,
    pub frag_idx: u8,
    pub frag_total: u8,
    pub handshake_id: [u8; 8],
    pub frag_nonce: [u8; FRAG_NONCE_LEN],
    pub chunk_len: usize,
}

fn fragment_stream_hasher(
    fmask_key: &[u8; 32],
    frag_nonce: &[u8; FRAG_NONCE_LEN],
) -> ZeroizingHasher {
    let mut h = ZeroizingHasher::new_keyed(fmask_key);
    h.update(b"morphpq.v1.fmask.v2");
    h.update(frag_nonce);
    h
}

fn compute_frag_mac(
    mac1_key: &[u8; 32],
    frag_nonce: &[u8; FRAG_NONCE_LEN],
    masked_meta: &[u8; FRAG_META_LEN],
    masked_chunk: &[u8],
) -> [u8; FRAG_MAC_LEN] {
    let mut h = ZeroizingHasher::new_keyed(mac1_key);
    h.update(b"morphpq.v1.frag.mac2");
    h.update(frag_nonce);
    h.update(masked_meta);
    h.update(masked_chunk);
    let digest = h.finalize();
    let mut mac = [0u8; FRAG_MAC_LEN];
    mac.copy_from_slice(&digest.as_bytes()[..FRAG_MAC_LEN]);
    mac
}

fn build_masked_fragment(
    fmask_key: &[u8; 32],
    mac1_key: &[u8; 32],
    frag_nonce: [u8; FRAG_NONCE_LEN],
    frag_meta: &HandshakeFragmentMeta,
    chunk: &[u8],
) -> Vec<u8> {
    let mut meta = [0u8; FRAG_META_LEN];
    meta[0] = frag_meta.wire_type;
    meta[1] = (frag_meta.frag_total << 4) | frag_meta.frag_idx;
    meta[2..4].copy_from_slice(&(chunk.len() as u16).to_le_bytes());
    meta[4..12].copy_from_slice(&frag_meta.handshake_id);

    let mut ks = Zeroizing::new(alloc::vec![0u8; FRAG_META_LEN + chunk.len()]);
    fragment_stream_hasher(fmask_key, &frag_nonce).fill_xof(&mut ks);

    let mut masked_meta = [0u8; FRAG_META_LEN];
    for i in 0..FRAG_META_LEN {
        masked_meta[i] = meta[i] ^ ks[i];
    }

    let mut frame = Vec::with_capacity(FRAG_HEADER_LEN + chunk.len());
    frame.extend_from_slice(&frag_nonce);
    frame.extend_from_slice(&masked_meta);
    // Reserve 8-byte frag_mac slot filled right after masking chunk (Encrypt-then-MAC).
    frame.extend_from_slice(&[0u8; FRAG_MAC_LEN]);
    for (i, &b) in chunk.iter().enumerate() {
        frame.push(b ^ ks[FRAG_META_LEN + i]);
    }
    let frag_mac = compute_frag_mac(mac1_key, &frag_nonce, &masked_meta, &frame[FRAG_HEADER_LEN..]);
    frame[FRAG_NONCE_LEN + FRAG_META_LEN..FRAG_HEADER_LEN].copy_from_slice(&frag_mac);
    frame
}

/// Application-layer micro-fragmentation (`3+2` frames, all `<= 1,134 B`) using fresh random
/// per-fragment nonces and per-fragment BLAKE3 XOF stream masking over both header metadata and
/// payload chunk + 64-bit Encrypt-then-MAC (`CRIT-01`).
pub fn fragment_handshake_with_rng<R: RngCore + CryptoRng>(
    rng: &mut R,
    bundle: &ServerPublicBundle,
    wire_type: u8,
    handshake_id: &[u8; 8],
    payload: &[u8],
    frag_count: usize,
) -> Result<Vec<Vec<u8>>, MorphError> {
    if frag_count == 0 || frag_count > 15 {
        return Err(MorphError::FragmentMismatch);
    }
    let fmask_key = Zeroizing::new(bundle.fmask_key());
    let mac1_key = Zeroizing::new(bundle.mac1_key());
    let base_chunk = payload.len() / frag_count;
    let rem = payload.len() % frag_count;

    let mut frames = Vec::with_capacity(frag_count);
    let mut offset = 0usize;
    for idx in 0..frag_count {
        let len = base_chunk + usize::from(idx < rem);
        let chunk = &payload[offset..offset + len];
        offset += len;

        let mut frag_nonce = [0u8; FRAG_NONCE_LEN];
        rng.fill_bytes(&mut frag_nonce);

        let frag_meta = HandshakeFragmentMeta {
            wire_type,
            frag_idx: idx as u8,
            frag_total: frag_count as u8,
            chunk_len: chunk.len(),
            handshake_id: *handshake_id,
            frag_nonce,
        };
        frames.push(build_masked_fragment(
            &fmask_key,
            &mac1_key,
            frag_nonce,
            &frag_meta,
            chunk,
        ));
    }
    Ok(frames)
}

/// Application-layer micro-fragmentation (`3+2` frames, all `<= 1,134 B`) deriving a unique
/// per-fragment 8-byte `frag_nonce` from `(fmask_key, wire_type, frag_count, idx, handshake_id,
/// BLAKE3(chunk))` so pairwise XOR NEVER cancels static `fmask` and `CLIENT_HELLO_PREFIX` /
/// `handshake_id` NEVER appear in plaintext on the wire (`CRIT-01`).
pub fn fragment_handshake(
    bundle: &ServerPublicBundle,
    wire_type: u8,
    handshake_id: &[u8; 8],
    payload: &[u8],
    frag_count: usize,
) -> Result<Vec<Vec<u8>>, MorphError> {
    if frag_count == 0 || frag_count > 15 {
        return Err(MorphError::FragmentMismatch);
    }
    let fmask_key = Zeroizing::new(bundle.fmask_key());
    let mac1_key = Zeroizing::new(bundle.mac1_key());
    let base_chunk = payload.len() / frag_count;
    let rem = payload.len() % frag_count;

    let mut frames = Vec::with_capacity(frag_count);
    let mut offset = 0usize;
    for idx in 0..frag_count {
        let len = base_chunk + usize::from(idx < rem);
        let chunk = &payload[offset..offset + len];
        offset += len;

        let chunk_digest = blake3::hash(chunk);
        let mut nh = ZeroizingHasher::new_keyed(&fmask_key);
        nh.update(b"morphpq.v1.frag.nonce");
        nh.update(&[wire_type, frag_count as u8, idx as u8]);
        nh.update(handshake_id);
        nh.update(chunk_digest.as_bytes());
        let nd = nh.finalize();
        let mut frag_nonce = [0u8; FRAG_NONCE_LEN];
        frag_nonce.copy_from_slice(&nd.as_bytes()[..FRAG_NONCE_LEN]);

        let frag_meta = HandshakeFragmentMeta {
            wire_type,
            frag_idx: idx as u8,
            frag_total: frag_count as u8,
            chunk_len: chunk.len(),
            handshake_id: *handshake_id,
            frag_nonce,
        };
        frames.push(build_masked_fragment(
            &fmask_key,
            &mac1_key,
            frag_nonce,
            &frag_meta,
            chunk,
        ));
    }
    Ok(frames)
}

/// Zero-allocation pre-MAC verification and metadata extraction using precomputed `(fmask_key, mac1_key)`.
///
/// Verifies the 64-bit Encrypt-then-MAC `frag_mac` in constant time BEFORE unmasking the 12-byte
/// header metadata on the stack (`SilentDrop` on any tamper or length violation).
pub fn peek_handshake_fragment_meta_with_keys(
    fmask_key: &[u8; 32],
    mac1_key: &[u8; 32],
    frame: &[u8],
) -> Result<HandshakeFragmentMeta, MorphError> {
    if frame.len() < FRAG_HEADER_LEN {
        return Err(MorphError::SilentDrop);
    }
    let mut frag_nonce = [0u8; FRAG_NONCE_LEN];
    frag_nonce.copy_from_slice(&frame[..FRAG_NONCE_LEN]);
    let mut masked_meta = [0u8; FRAG_META_LEN];
    masked_meta.copy_from_slice(&frame[FRAG_NONCE_LEN..FRAG_NONCE_LEN + FRAG_META_LEN]);
    let received_mac = &frame[FRAG_NONCE_LEN + FRAG_META_LEN..FRAG_HEADER_LEN];
    let masked_chunk = &frame[FRAG_HEADER_LEN..];

    let expected_mac = compute_frag_mac(mac1_key, &frag_nonce, &masked_meta, masked_chunk);
    if expected_mac.ct_eq(received_mac).unwrap_u8() != 1 {
        return Err(MorphError::SilentDrop);
    }

    let mut meta_ks = Zeroizing::new([0u8; FRAG_META_LEN]);
    fragment_stream_hasher(fmask_key, &frag_nonce).fill_xof(&mut *meta_ks);
    let mut meta = [0u8; FRAG_META_LEN];
    for i in 0..FRAG_META_LEN {
        meta[i] = masked_meta[i] ^ meta_ks[i];
    }

    let wire_type = meta[0];
    let frag_total = meta[1] >> 4;
    let frag_idx = meta[1] & 0x0F;
    let declared_len = u16::from_le_bytes([meta[2], meta[3]]) as usize;
    if declared_len != masked_chunk.len() || frag_total == 0 || frag_idx >= frag_total {
        return Err(MorphError::SilentDrop);
    }

    let mut handshake_id = [0u8; 8];
    handshake_id.copy_from_slice(&meta[4..12]);
    Ok(HandshakeFragmentMeta {
        wire_type,
        frag_idx,
        frag_total,
        handshake_id,
        frag_nonce,
        chunk_len: declared_len,
    })
}

/// Zero-allocation pre-MAC verification and metadata extraction from a `ServerPublicBundle` (`CRIT-01`).
pub fn peek_handshake_fragment_meta(
    bundle: &ServerPublicBundle,
    frame: &[u8],
) -> Result<HandshakeFragmentMeta, MorphError> {
    let fmask_key = Zeroizing::new(bundle.fmask_key());
    let mac1_key = Zeroizing::new(bundle.mac1_key());
    peek_handshake_fragment_meta_with_keys(&fmask_key, &mac1_key, frame)
}

/// Unmask the payload chunk of a pre-verified handshake fragment (`CRIT-01`).
pub fn unmask_handshake_fragment_chunk(
    fmask_key: &[u8; 32],
    frag_nonce: &[u8; FRAG_NONCE_LEN],
    masked_chunk: &[u8],
) -> Vec<u8> {
    let mut out = alloc::vec![0u8; masked_chunk.len()];
    fragment_stream_hasher(fmask_key, frag_nonce).fill_xof_at(FRAG_META_LEN as u64, &mut out);
    for (o, &m) in out.iter_mut().zip(masked_chunk.iter()) {
        *o ^= m;
    }
    out
}

/// Unmasked and MAC-verified handshake fragment tuple: `(wire_type, frag_idx, frag_total, handshake_id, chunk)`.
pub type ParsedHandshakeFragment = (u8, u8, u8, [u8; 8], Vec<u8>);

/// Verify and unmask an incoming handshake fragment before allocating state (`SilentDrop` on failure).
pub fn parse_handshake_fragment(
    bundle: &ServerPublicBundle,
    frame: &[u8],
) -> Result<ParsedHandshakeFragment, MorphError> {
    let fmask_key = Zeroizing::new(bundle.fmask_key());
    let mac1_key = Zeroizing::new(bundle.mac1_key());
    let meta = peek_handshake_fragment_meta_with_keys(&fmask_key, &mac1_key, frame)?;
    let chunk = unmask_handshake_fragment_chunk(
        &fmask_key,
        &meta.frag_nonce,
        &frame[FRAG_HEADER_LEN..],
    );
    Ok((
        meta.wire_type,
        meta.frag_idx,
        meta.frag_total,
        meta.handshake_id,
        chunk,
    ))
}

/// Derive 8-byte domain-separated header-protection mask:
/// `BLAKE3_KEYED(hp_key, "morphpq.v1.hp" || rotating_sid || poly1305_tag)[0..8]` (`HIGH-09`).
fn compute_hp_mask(hp_key: &[u8; 32], rotating_sid: &[u8; 8], poly1305_tag: &[u8]) -> [u8; 8] {
    let mut hasher = ZeroizingHasher::new_keyed(hp_key);
    hasher.update(b"morphpq.v1.hp");
    hasher.update(rotating_sid);
    hasher.update(poly1305_tag);
    let digest = hasher.finalize();
    let mut mask = [0u8; 8];
    mask.copy_from_slice(&digest.as_bytes()[..8]);
    mask
}

/// Derive a uniform per-packet padding jitter byte without any OS RNG syscall (`HIGH-13`, `DPI-06`).
fn compute_pad_jitter(hp_key: &[u8; 32], rotating_sid: &[u8; 8], counter: u64) -> u8 {
    let mut hasher = ZeroizingHasher::new_keyed(hp_key);
    hasher.update(b"morphpq.v1.pad");
    hasher.update(rotating_sid);
    hasher.update(&counter.to_le_bytes());
    hasher.finalize().as_bytes()[0]
}

/// Zero-allocation `#![no_std]` in-place transport packet sealer writing `[rotating_sid(8), masked_counter(8), ciphertext, tag(16)]`
/// directly into `out_buf` (`0` heap allocations, `0` `OsRng` syscalls, `Faz I` `CAT-09`).
#[allow(clippy::too_many_arguments)]
pub fn seal_transport_packet_into_exact(
    key: &[u8; 32],
    hp_key: &[u8; 32],
    rotating_sid: &[u8; 8],
    counter: u64,
    frame_flags: u8,
    inner_ip: &[u8],
    target_len: usize,
    out_buf: &mut [u8],
) -> Result<usize, MorphError> {
    if counter > MAX_TRANSPORT_COUNTER {
        return Err(MorphError::CryptoFailure);
    }
    if inner_ip.len() > u16::MAX as usize {
        return Err(MorphError::InvalidLength);
    }
    let raw_len = 3 + inner_ip.len();
    let pad_len = target_len.saturating_sub(raw_len);
    let pt_len = raw_len + pad_len;
    let wire_len = TRANSPORT_OVERHEAD + pt_len;
    if out_buf.len() < wire_len {
        return Err(MorphError::InvalidLength);
    }
    let flags = if pad_len > 0 {
        frame_flags | FRAME_FLAG_PADDED
    } else {
        frame_flags & !FRAME_FLAG_PADDED
    };

    out_buf[..8].copy_from_slice(rotating_sid);
    out_buf[16] = flags;
    out_buf[17..19].copy_from_slice(&(inner_ip.len() as u16).to_le_bytes());
    out_buf[19..19 + inner_ip.len()].copy_from_slice(inner_ip);
    if pad_len > 0 {
        out_buf[19 + inner_ip.len()..16 + pt_len].fill(0);
    }

    let counter_le = counter.to_le_bytes();
    let mut aad = [0u8; 16];
    aad[..8].copy_from_slice(rotating_sid);
    aad[8..16].copy_from_slice(&counter_le);

    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = counter_to_xnonce(counter);
    let tag = match cipher.encrypt_in_place_detached(&nonce, &aad, &mut out_buf[16..16 + pt_len]) {
        Ok(t) => t,
        Err(_) => {
            out_buf[..wire_len].zeroize();
            return Err(MorphError::CryptoFailure);
        }
    };
    out_buf[16 + pt_len..wire_len].copy_from_slice(tag.as_slice());

    let hp_mask = compute_hp_mask(hp_key, rotating_sid, tag.as_slice());
    for i in 0..8 {
        out_buf[8 + i] = counter_le[i] ^ hp_mask[i];
    }
    Ok(wire_len)
}

/// Zero-allocation `#![no_std]` in-place transport sealer applying `profile` padding & jitter directly inside `out_buf`.
#[allow(clippy::too_many_arguments)]
pub fn seal_transport_packet_into(
    key: &[u8; 32],
    hp_key: &[u8; 32],
    rotating_sid: &[u8; 8],
    counter: u64,
    frame_flags: u8,
    inner_ip: &[u8],
    profile: PaddingProfile,
    out_buf: &mut [u8],
) -> Result<usize, MorphError> {
    if inner_ip.len() > u16::MAX as usize {
        return Err(MorphError::InvalidLength);
    }
    let raw_len = 3 + inner_ip.len();
    let target_len = match profile {
        PaddingProfile::Balanced | PaddingProfile::MaxPrivacy => {
            let jitter = compute_pad_jitter(hp_key, rotating_sid, counter);
            profile.target_padded_len_jittered(raw_len, jitter)
        }
        PaddingProfile::Gaming => profile.target_padded_len(raw_len),
    };
    seal_transport_packet_into_exact(
        key,
        hp_key,
        rotating_sid,
        counter,
        frame_flags,
        inner_ip,
        target_len,
        out_buf,
    )
}

#[allow(clippy::too_many_arguments)]
fn seal_transport_packet_inner(
    key: &[u8; 32],
    hp_key: &[u8; 32],
    rotating_sid: &[u8; 8],
    counter: u64,
    frame_flags: u8,
    inner_ip: &[u8],
    target_len: usize,
) -> Result<Vec<u8>, MorphError> {
    if inner_ip.len() > u16::MAX as usize {
        return Err(MorphError::InvalidLength);
    }
    let raw_len = 3 + inner_ip.len();
    let pt_len = raw_len + target_len.saturating_sub(raw_len);
    let mut pkt = alloc::vec![0u8; TRANSPORT_OVERHEAD + pt_len];
    let n = seal_transport_packet_into_exact(
        key,
        hp_key,
        rotating_sid,
        counter,
        frame_flags,
        inner_ip,
        target_len,
        &mut pkt,
    )?;
    pkt.truncate(n);
    Ok(pkt)
}

/// Encrypt a tunnel payload with `XChaCha20-Poly1305` + Anti-AI MTU-safe padding + zero-overhead
/// `hp_key` counter header protection (`SPEC.md` §5.1).
///
/// - Enforces [`MAX_TRANSPORT_COUNTER`] (`HIGH-08`).
/// - Zero-fills AEAD padding with zero OS RNG syscalls (`HIGH-13`).
/// - Applies continuous `0..=63` jitter on `PaddingProfile::Balanced` to eliminate the
///   `len % 64 == 32` beacon while keeping `PaddingProfile::MaxPrivacy` buckets MTU-safe (`HIGH-14`, `DPI-06`).
#[allow(clippy::too_many_arguments)]
pub fn seal_transport_packet<R: RngCore + CryptoRng>(
    _rng: &mut R,
    key: &[u8; 32],
    hp_key: &[u8; 32],
    rotating_sid: &[u8; 8],
    counter: u64,
    frame_flags: u8,
    inner_ip: &[u8],
    profile: PaddingProfile,
) -> Result<Vec<u8>, MorphError> {
    if inner_ip.len() > u16::MAX as usize {
        return Err(MorphError::InvalidLength);
    }
    let raw_len = 3 + inner_ip.len();
    let target_len = match profile {
        PaddingProfile::Balanced | PaddingProfile::MaxPrivacy => {
            let jitter = compute_pad_jitter(hp_key, rotating_sid, counter);
            profile.target_padded_len_jittered(raw_len, jitter)
        }
        PaddingProfile::Gaming => profile.target_padded_len(raw_len),
    };
    seal_transport_packet_inner(key, hp_key, rotating_sid, counter, frame_flags, inner_ip, target_len)
}

/// Encrypt a tunnel payload with continuous `0..=63` anti-DPI jitter applied to BOTH
/// `PaddingProfile::Balanced` and `PaddingProfile::MaxPrivacy` (`DPI-06`, zero OS RNG syscalls).
#[allow(clippy::too_many_arguments)]
pub fn seal_transport_packet_jittered(
    key: &[u8; 32],
    hp_key: &[u8; 32],
    rotating_sid: &[u8; 8],
    counter: u64,
    frame_flags: u8,
    inner_ip: &[u8],
    profile: PaddingProfile,
) -> Result<Vec<u8>, MorphError> {
    if inner_ip.len() > u16::MAX as usize {
        return Err(MorphError::InvalidLength);
    }
    let raw_len = 3 + inner_ip.len();
    let jitter = compute_pad_jitter(hp_key, rotating_sid, counter);
    let target_len = profile.target_padded_len_jittered(raw_len, jitter);
    seal_transport_packet_inner(key, hp_key, rotating_sid, counter, frame_flags, inner_ip, target_len)
}

/// Encrypt a client roaming `FRAME_FLAG_PATH_CHALLENGE` (`8 B` token) expanded to
/// [`MTU_SAFE_PAD_CEILING`] (`1,180 B` inner -> `1,212 B` Shell 0 / `1,231 B` Shell 1 `<= 1,232 B`)
/// per RFC 9000 §8.2 so path migration simultaneously validates new-path `>= 1,200 B` PMTU and
/// establishes 1-RTT `3x`-bounded downlink credit without violating anti-amplification.
pub fn seal_path_challenge_probe(
    key: &[u8; 32],
    hp_key: &[u8; 32],
    rotating_sid: &[u8; 8],
    counter: u64,
    extra_flags: u8,
    path_token: &[u8; PATH_TOKEN_LEN],
) -> Result<Vec<u8>, MorphError> {
    seal_transport_packet_inner(
        key,
        hp_key,
        rotating_sid,
        counter,
        extra_flags | FRAME_FLAG_PATH_CHALLENGE,
        path_token,
        MTU_SAFE_PAD_CEILING,
    )
}

/// Encrypt a variable-length DAITA cover frame (`FRAME_FLAG_CHAFF = 0x40`, `Faz B`) padded to
/// `target_inner_len` (`3..=MTU_SAFE_PAD_CEILING`), indistinguishable on the wire from real L3 traffic.
pub fn seal_chaff_packet(
    key: &[u8; 32],
    hp_key: &[u8; 32],
    rotating_sid: &[u8; 8],
    counter: u64,
    extra_flags: u8,
    target_inner_len: usize,
) -> Result<Vec<u8>, MorphError> {
    let clamped = target_inner_len.clamp(3, MTU_SAFE_PAD_CEILING);
    seal_transport_packet_inner(
        key,
        hp_key,
        rotating_sid,
        counter,
        extra_flags | FRAME_FLAG_CHAFF,
        &[],
        clamped,
    )
}

/// Unmask header-protected counter, decrypt, and unpad an incoming transport packet (`SilentDrop` on tamper).
pub fn open_transport_packet(
    key: &[u8; 32],
    hp_key: &[u8; 32],
    expected_sid: &[u8; 8],
    packet: &[u8],
) -> Result<(u64, u8, Vec<u8>), MorphError> {
    if packet.len() < TRANSPORT_OVERHEAD + 3 {
        return Err(MorphError::SilentDrop);
    }
    if packet[..8].ct_eq(expected_sid).unwrap_u8() != 1 {
        return Err(MorphError::SilentDrop);
    }
    let poly1305_tag = &packet[packet.len() - 16..];
    let hp_mask = compute_hp_mask(hp_key, expected_sid, poly1305_tag);
    let mut raw_counter_le = [0u8; 8];
    for i in 0..8 {
        raw_counter_le[i] = packet[8 + i] ^ hp_mask[i];
    }
    let counter = u64::from_le_bytes(raw_counter_le);
    if counter > MAX_TRANSPORT_COUNTER {
        return Err(MorphError::SilentDrop);
    }

    let mut aad = [0u8; 16];
    aad[..8].copy_from_slice(&packet[..8]);
    aad[8..16].copy_from_slice(&raw_counter_le);

    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = counter_to_xnonce(counter);
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &packet[16..],
                    aad: &aad,
                },
            )
            .map_err(|_| MorphError::SilentDrop)?,
    );

    if pt.len() < 3 {
        return Err(MorphError::SilentDrop);
    }
    let flags = pt[0];
    let inner_len = u16::from_le_bytes([pt[1], pt[2]]) as usize;
    if 3 + inner_len > pt.len() {
        return Err(MorphError::SilentDrop);
    }
    let out = pt[3..3 + inner_len].to_vec();
    Ok((counter, flags, out))
}

/// Unmask header-protected counter, enforce [`MAX_TRANSPORT_COUNTER`], verify `XChaCha20-Poly1305`
/// AEAD tag (`SilentDrop` on any forged/corrupted packet so unauthenticated packets never leak a
/// `ReplayDetected` error/timing distinction, `AUDIT-14` / `SPEC.md` §5.5.2), and commit
/// `replay_window.check_and_record(counter)` strictly AFTER AEAD succeeds.
pub fn open_transport_packet_with_replay(
    key: &[u8; 32],
    hp_key: &[u8; 32],
    expected_sid: &[u8; 8],
    packet: &[u8],
    replay_window: &mut ReplayWindow,
) -> Result<(u64, u8, Vec<u8>), MorphError> {
    let (counter, flags, out) = open_transport_packet(key, hp_key, expected_sid, packet)?;
    replay_window.check_and_record(counter)?;
    Ok((counter, flags, out))
}

/// Zero-allocation `#![no_std]` in-place packet authenticator & decryptor (`Faz I`, `CAT-09`).
///
/// Decrypts `packet_buf` directly in place (`0` heap allocations), verifies AEAD strictly BEFORE
/// mutating `replay_window` (`AUDIT-14` silent-drop indistinguishability), scrubs `packet_buf`
/// via `Zeroize` on any AEAD/framing/replay rejection, and returns `(counter, frame_flags, inner_slice)`.
pub fn open_transport_packet_in_place<'a>(
    key: &[u8; 32],
    hp_key: &[u8; 32],
    expected_sid: &[u8; 8],
    packet_buf: &'a mut [u8],
    replay_window: Option<&mut ReplayWindow>,
) -> Result<(u64, u8, &'a mut [u8]), MorphError> {
    let total = packet_buf.len();
    if total < TRANSPORT_OVERHEAD + 3 {
        return Err(MorphError::SilentDrop);
    }
    if packet_buf[..8].ct_eq(expected_sid).unwrap_u8() != 1 {
        return Err(MorphError::SilentDrop);
    }
    let mut tag_bytes = [0u8; 16];
    tag_bytes.copy_from_slice(&packet_buf[total - 16..total]);
    let hp_mask = compute_hp_mask(hp_key, expected_sid, &tag_bytes);
    let mut raw_counter_le = [0u8; 8];
    for i in 0..8 {
        raw_counter_le[i] = packet_buf[8 + i] ^ hp_mask[i];
    }
    let counter = u64::from_le_bytes(raw_counter_le);
    if counter > MAX_TRANSPORT_COUNTER {
        return Err(MorphError::SilentDrop);
    }
    let mut aad = [0u8; 16];
    aad[..8].copy_from_slice(&packet_buf[..8]);
    aad[8..16].copy_from_slice(&raw_counter_le);

    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = counter_to_xnonce(counter);
    let body = &mut packet_buf[16..total - 16];
    if cipher
        .decrypt_in_place_detached(&nonce, &aad, body, Tag::from_slice(&tag_bytes))
        .is_err()
    {
        body.zeroize();
        return Err(MorphError::SilentDrop);
    }
    let flags = body[0];
    let inner_len = usize::from(u16::from_le_bytes([body[1], body[2]]));
    if 3 + inner_len > body.len() {
        body.zeroize();
        return Err(MorphError::SilentDrop);
    }
    if let Some(rw) = replay_window {
        if let Err(e) = rw.check_and_record(counter) {
            body.zeroize();
            return Err(e);
        }
    }
    Ok((counter, flags, &mut body[3..3 + inner_len]))
}

/// 2048-bit sliding replay window (WireGuard / RFC 6479 style) with fast 64-bit word clearing.
pub struct ReplayWindow {
    last: u64,
    bitmap: [u64; 32], // 32 * 64 = 2048 packets
    initialized: bool,
}

impl ReplayWindow {
    pub fn new() -> Self {
        Self {
            last: 0,
            bitmap: [0u64; 32],
            initialized: false,
        }
    }

    /// Non-mutating O(1) peek checking whether `counter` would be accepted without recording it.
    pub fn would_accept(&self, counter: u64) -> bool {
        if !self.initialized || counter > self.last {
            return true;
        }
        let diff = self.last - counter;
        if diff >= 2048 {
            return false;
        }
        let word_idx = ((counter >> 6) & 31) as usize;
        let mask = 1u64 << (counter & 63);
        (self.bitmap[word_idx] & mask) == 0
    }

    pub fn check_and_record(&mut self, counter: u64) -> Result<(), MorphError> {
        if !self.initialized {
            self.initialized = true;
            self.last = counter;
            let word_idx = ((counter >> 6) & 31) as usize;
            self.bitmap[word_idx] = 1u64 << (counter & 63);
            return Ok(());
        }
        if counter > self.last {
            let diff = counter - self.last;
            if diff >= 2048 {
                self.bitmap = [0u64; 32];
            } else {
                let old_word = self.last >> 6;
                let new_word = counter >> 6;
                let old_bit = (self.last & 63) as u32;
                let new_bit = (counter & 63) as u32;
                if old_word == new_word {
                    let span = new_bit - old_bit; // 1..=63
                    let clear_mask = ((1u64 << span) - 1) << (old_bit + 1);
                    self.bitmap[(old_word & 31) as usize] &= !clear_mask;
                } else {
                    if old_bit < 63 {
                        self.bitmap[(old_word & 31) as usize] &= (1u64 << (old_bit + 1)) - 1;
                    }
                    let mut w = old_word + 1;
                    while w < new_word {
                        self.bitmap[(w & 31) as usize] = 0;
                        w += 1;
                    }
                    if new_bit == 63 {
                        self.bitmap[(new_word & 31) as usize] = 0;
                    } else {
                        self.bitmap[(new_word & 31) as usize] &= !((1u64 << (new_bit + 1)) - 1);
                    }
                }
            }
            self.last = counter;
            let word_idx = ((counter >> 6) & 31) as usize;
            self.bitmap[word_idx] |= 1u64 << (counter & 63);
            Ok(())
        } else {
            let diff = self.last - counter;
            if diff >= 2048 {
                return Err(MorphError::ReplayDetected);
            }
            let word_idx = ((counter >> 6) & 31) as usize;
            let mask = 1u64 << (counter & 63);
            if (self.bitmap[word_idx] & mask) != 0 {
                return Err(MorphError::ReplayDetected);
            }
            self.bitmap[word_idx] |= mask;
            Ok(())
        }
    }
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

/// Compute the 32-byte Direct-PSK authentication binding digest over pre-auth transcript `h3`
/// plus `auth_mode`, `epoch_id`, `client_ts`, `morph_caps`, `client_sender_idx`, and the client's
/// ephemeral ML-KEM-1024 public key (`CRIT-03`).
pub fn compute_auth_binding_hash(
    h3_before_auth: &[u8; 32],
    auth: &AuthPayload,
    ec_pq_pk_bytes: &[u8; MLKEM1024_PK_LEN],
) -> [u8; 32] {
    let mut h = ZeroizingHasher::new_derive_key("morphpq.v1.auth.binding");
    h.update(h3_before_auth);
    h.update(&[auth.auth_mode]);
    h.update(&auth.epoch_id.to_le_bytes());
    h.update(&auth.client_ts.to_le_bytes());
    h.update(&[auth.morph_caps]);
    h.update(&auth.client_sender_idx);
    h.update(ec_pq_pk_bytes);
    *h.finalize().as_bytes()
}

/// Compute domain-separated Direct-PSK MAC tag (`BLAKE3_KEYED(psk, "morphpq.v1.psk" || h3_binding)`).
pub fn compute_direct_psk_tag(psk: &[u8; 32], transcript_h3: &[u8; 32]) -> [u8; 32] {
    let mut h = ZeroizingHasher::new_keyed(psk);
    h.update(b"morphpq.v1.psk");
    h.update(transcript_h3);
    *h.finalize().as_bytes()
}

/// Constant-time verification of a Direct-PSK `AuthPayload`, checking both the 32-byte keyed MAC
/// tag and that trailing `auth.credential[32..64]` bytes are strictly zero (`CRIT-03`).
pub fn verify_direct_psk(psk: &[u8; 32], auth: &AuthPayload, transcript_h3: &[u8; 32]) -> Result<(), MorphError> {
    if auth.auth_mode != AUTH_MODE_DIRECT_PSK && auth.auth_mode != AUTH_MODE_DIRECT_PSK_MUTUAL {
        return Err(MorphError::AuthRejected);
    }
    let zeros_ok = auth.credential[32..64].ct_eq(&[0u8; 32]);
    let expected = compute_direct_psk_tag(psk, transcript_h3);
    let tag_ok = expected.ct_eq(&auth.credential[..32]);
    if bool::from(zeros_ok & tag_ok) {
        Ok(())
    } else {
        Err(MorphError::AuthRejected)
    }
}

fn compute_cookie_mac2(cookie: &[u8; 16], data: &[u8]) -> [u8; 16] {
    let key = Zeroizing::new(blake3::derive_key("morphpq.v1.mac2", cookie));
    let mut h = ZeroizingHasher::new_keyed(&key);
    h.update(data);
    let digest = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest.as_bytes()[..16]);
    out
}

fn counter_to_xnonce(counter: u64) -> XNonce {
    let mut n = [0u8; 24];
    n[16..24].copy_from_slice(&counter.to_le_bytes());
    *XNonce::from_slice(&n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    #[test]
    fn full_true_pq_fs_handshake_and_mtu_fragmentation() {
        let mut rng = OsRng;
        let server_kp = StaticServerKeypair::generate(&mut rng).unwrap();
        let bundle = server_kp.public_bundle();
        let psk = [0x42u8; 32];

        let auth = AuthPayload {
            auth_mode: AUTH_MODE_DIRECT_PSK,
            epoch_id: 0,
            client_ts: 1_796_630_000,
            morph_caps: 0x0F,
            credential: [0u8; 64],
            client_sender_idx: [1, 2, 3, 4, 5, 6, 7, 8],
        };

        let (client_hs, ch_bytes) =
            ClientHandshake::initiate(&mut rng, bundle.clone(), auth, Some(&psk), None).unwrap();
        assert_eq!(ch_bytes.len(), CLIENT_HELLO_LEN);

        // 3-frame client micro-fragmentation (all <= 1,134 B < 1,232 B MTU ceiling)
        let ch_hid: [u8; 8] = ch_bytes[4..12].try_into().unwrap();
        let ch_frags = fragment_handshake(&bundle, WIRE_CLIENT_FRAG, &ch_hid, &ch_bytes, CLIENT_FRAG_COUNT).unwrap();
        assert_eq!(ch_frags.len(), 3);
        let mut reassembled_ch = Vec::new();
        for (i, f) in ch_frags.iter().enumerate() {
            assert!(f.len() <= 1134, "Frame exceeds 1280B MTU budget: {}", f.len());
            let meta = peek_handshake_fragment_meta(&bundle, f).unwrap();
            assert_eq!((meta.wire_type, meta.frag_idx as usize, meta.frag_total as usize, meta.handshake_id), (WIRE_CLIENT_FRAG, i, 3, ch_hid));
            let (wt, idx, total, hid, chunk) = parse_handshake_fragment(&bundle, f).unwrap();
            assert_eq!((wt, idx as usize, total as usize, hid), (WIRE_CLIENT_FRAG, i, 3, ch_hid));
            reassembled_ch.extend_from_slice(&chunk);
        }
        assert_eq!(reassembled_ch, ch_bytes);

        // CRIT-01: Verify static fmask XOR cancellation is impossible and CLIENT_HELLO_PREFIX never appears plaintext!
        assert_ne!(
            [
                ch_frags[0][0] ^ ch_frags[1][0],
                ch_frags[0][1] ^ ch_frags[1][1],
                ch_frags[0][2] ^ ch_frags[1][2],
                ch_frags[0][3] ^ ch_frags[1][3],
            ],
            [0x00, 0x01, 0x03, 0x00]
        );
        assert_ne!(
            [
                ch_frags[0][8] ^ ch_frags[1][8],
                ch_frags[0][9] ^ ch_frags[1][9],
                ch_frags[0][10] ^ ch_frags[1][10],
                ch_frags[0][11] ^ ch_frags[1][11],
            ],
            [0x00, 0x01, 0x03, 0x00]
        );
        assert_ne!(&ch_frags[0][12..20], &ch_frags[1][12..20]);
        assert_ne!(&ch_frags[0][FRAG_HEADER_LEN..FRAG_HEADER_LEN + 4], &CLIENT_HELLO_PREFIX);
        assert!(!ch_frags[0].windows(4).any(|w| w == CLIENT_HELLO_PREFIX));
        assert!(!ch_frags[0].windows(8).any(|w| w == ch_hid));

        // Tampered fragment must SilentDrop
        let mut bad_frag = ch_frags[0].clone();
        bad_frag[32] ^= 0xFF;
        assert_eq!(parse_handshake_fragment(&bundle, &bad_frag), Err(MorphError::SilentDrop));

        // Server responds
        let s_meta = ServerMeta {
            server_session_id: [9, 8, 7, 6, 5, 4, 3, 2],
            assigned_tun_v4: [10, 66, 0, 2],
            assigned_tun_v6: [0xfd, 0x70, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            keepalive_sec: 25,
            active_shell: 0,
            padding_profile: PaddingProfile::MaxPrivacy,
            rekey_mb: 512,
        };
        let (_rx_auth, sh_bytes, mut server_keys) = server_respond(
            &mut rng,
            &server_kp,
            &reassembled_ch,
            s_meta.clone(),
            |a, h3| verify_direct_psk(&psk, a, h3),
        )
        .unwrap();
        assert_eq!(sh_bytes.len(), SERVER_HELLO_LEN);

        // 2-frame server micro-fragmentation (both == 870 B, anti-amplification 0.51x)
        let sh_frags = fragment_handshake(&bundle, WIRE_SERVER_FRAG, &ch_hid, &sh_bytes, SERVER_FRAG_COUNT).unwrap();
        assert_eq!(sh_frags.len(), 2);
        assert_ne!(&sh_frags[0][FRAG_HEADER_LEN..FRAG_HEADER_LEN + 4], &SERVER_HELLO_PREFIX);
        let mut reassembled_sh = Vec::new();
        for f in &sh_frags {
            assert_eq!(f.len(), 870);
            let (_, _, _, _, chunk) = parse_handshake_fragment(&bundle, f).unwrap();
            reassembled_sh.extend_from_slice(&chunk);
        }

        // Client finalizes
        let (rx_meta, mut client_keys) = client_hs.finalize(&reassembled_sh).unwrap();
        assert_eq!(rx_meta, s_meta);
        assert_eq!(client_keys.tx_c2s, server_keys.tx_c2s);
        assert_eq!(client_keys.tx_s2c, server_keys.tx_s2c);
        assert_eq!(client_keys.hp_key, server_keys.hp_key);
        assert_eq!(client_keys.rotating_sid(100), server_keys.rotating_sid(100));

        // Transport AEAD + Header Protection + Anti-AI Padding + Replay Window
        let sid = client_keys.rotating_sid(100);
        let ip_pkt = b"IPv4-Simulated-Packet-Payload-For-MorphPQ-Test";
        let wire_pkt = seal_transport_packet(
            &mut rng,
            &client_keys.tx_c2s,
            &client_keys.hp_key,
            &sid,
            1,
            0,
            ip_pkt,
            PaddingProfile::MaxPrivacy,
        )
        .unwrap();
        assert!(
            (16 + 256 + 16..=16 + 256 + 63 + 16).contains(&wire_pkt.len()),
            "expected jittered MaxPrivacy 256..=319B bucket (+32B overhead), got {}",
            wire_pkt.len()
        );

        // Counter on wire MUST be masked (not plaintext 1u64.to_le_bytes())
        assert_ne!(&wire_pkt[8..16], &1u64.to_le_bytes());

        let (ctr, _flags, opened) =
            open_transport_packet(&server_keys.tx_c2s, &server_keys.hp_key, &sid, &wire_pkt)
                .unwrap();
        assert_eq!(ctr, 1);
        assert_eq!(opened, ip_pkt);

        let mut rw = ReplayWindow::new();
        assert!(rw.check_and_record(1).is_ok());
        assert_eq!(rw.check_and_record(1), Err(MorphError::ReplayDetected));
        assert!(rw.check_and_record(50).is_ok());
        assert!(rw.check_and_record(48).is_ok()); // valid out-of-order
        assert_eq!(rw.check_and_record(48), Err(MorphError::ReplayDetected));
        assert!(rw.check_and_record(3000).is_ok());
        assert_eq!(rw.check_and_record(500), Err(MorphError::ReplayDetected)); // outside 2048 window

        // Peek next ratchet matches ratchet_forward() across all 5 keys without mutating self
        let old_c2s = client_keys.tx_c2s;
        let old_hp = client_keys.hp_key;
        let old_sid = client_keys.rotating_sid(100);
        let peek = client_keys.peek_next_ratchet();
        assert_eq!(client_keys.ratchet_epoch, 0);
        assert_eq!(client_keys.tx_c2s, old_c2s);
        assert_eq!(client_keys.hp_key, old_hp);

        // Ratchet forward moves both peers synchronously and advances tx_c2s, tx_s2c, sid_key, hp_key
        client_keys.ratchet_forward();
        server_keys.ratchet_forward();
        assert_ne!(client_keys.tx_c2s, old_c2s);
        assert_ne!(client_keys.hp_key, old_hp);
        assert_ne!(client_keys.rotating_sid(100), old_sid);
        assert_eq!(client_keys.tx_c2s, *peek.tx_c2s);
        assert_eq!(client_keys.tx_s2c, *peek.tx_s2c);
        assert_eq!(client_keys.hp_key, *peek.hp_key);
        assert_eq!(
            client_keys.rotating_sid(100),
            rotating_sid_from_key(&peek.sid_key, 100)
        );
        assert_eq!(client_keys.tx_c2s, server_keys.tx_c2s);
        assert_eq!(client_keys.hp_key, server_keys.hp_key);
        assert_eq!(client_keys.rotating_sid(100), server_keys.rotating_sid(100));
    }

    #[test]
    fn header_protection_masks_monotone_counters_and_rejects_single_bit_tamper() {
        let mut rng = OsRng;
        let key = [0x22u8; 32];
        let hp_key = [0x77u8; 32];
        let sid = [0x11u8; 8];

        let p1 = seal_transport_packet(
            &mut rng,
            &key,
            &hp_key,
            &sid,
            10,
            0,
            b"packet-alpha",
            PaddingProfile::Gaming,
        )
        .unwrap();
        let p2 = seal_transport_packet(
            &mut rng,
            &key,
            &hp_key,
            &sid,
            11,
            0,
            b"packet-beta",
            PaddingProfile::Gaming,
        )
        .unwrap();

        let wire_c1 = u64::from_le_bytes(p1[8..16].try_into().unwrap());
        let wire_c2 = u64::from_le_bytes(p2[8..16].try_into().unwrap());
        assert_ne!(wire_c1, 10);
        assert_ne!(wire_c2, 11);
        assert_ne!(wire_c2.wrapping_sub(wire_c1), 1);

        // 1-bit flip in masked counter [8..16] MUST produce SilentDrop
        let mut bad_ctr = p1.clone();
        bad_ctr[10] ^= 0x01;
        assert_eq!(
            open_transport_packet(&key, &hp_key, &sid, &bad_ctr),
            Err(MorphError::SilentDrop)
        );

        // 1-bit flip in hp_key MUST produce SilentDrop
        let mut bad_hp = hp_key;
        bad_hp[31] ^= 0x80;
        assert_eq!(
            open_transport_packet(&key, &bad_hp, &sid, &p1),
            Err(MorphError::SilentDrop)
        );

        // Authentic open recovers exact counter and payload
        let (c1, _, pt1) = open_transport_packet(&key, &hp_key, &sid, &p1).unwrap();
        let (c2, _, pt2) = open_transport_packet(&key, &hp_key, &sid, &p2).unwrap();
        assert_eq!((c1, pt1.as_slice()), (10, b"packet-alpha".as_slice()));
        assert_eq!((c2, pt2.as_slice()), (11, b"packet-beta".as_slice()));
    }

    #[test]
    fn x25519_non_contributory_public_keys_rejected() {
        let mut rng = OsRng;
        let server_kp = StaticServerKeypair::generate(&mut rng).unwrap();
        let bundle = server_kp.public_bundle();
        let psk = [0x31u8; 32];
        let auth = AuthPayload {
            auth_mode: AUTH_MODE_DIRECT_PSK,
            epoch_id: 0,
            client_ts: 1_800_000_000,
            morph_caps: 0x0F,
            credential: [0u8; 64],
            client_sender_idx: [1; 8],
        };
        let meta = ServerMeta {
            server_session_id: [2; 8],
            assigned_tun_v4: [10, 66, 0, 2],
            assigned_tun_v6: [0; 16],
            keepalive_sec: 25,
            active_shell: 0,
            padding_profile: PaddingProfile::Gaming,
            rekey_mb: 512,
        };

        // Low-order X25519 points (RFC 7748): all-zero and order-8 point.
        let low_order_keys: [[u8; 32]; 2] = [
            [0u8; 32],
            [
                0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
                0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
                0x5f, 0x49, 0xb8, 0x00,
            ],
        ];

        for bad_pk in low_order_keys {
            // 1. Client rejects low-order server static X25519 key in initiate()
            let mut bad_bundle = bundle.clone();
            bad_bundle.x25519_pk = bad_pk;
            assert_eq!(
                ClientHandshake::initiate(&mut rng, bad_bundle, auth.clone(), Some(&psk), None)
                    .err(),
                Some(MorphError::SilentDrop)
            );

            // 2. Server rejects low-order client ephemeral X25519 key in server_respond()
            let (_chs, mut ch) =
                ClientHandshake::initiate(&mut rng, bundle.clone(), auth.clone(), Some(&psk), None)
                    .unwrap();
            ch[12..44].copy_from_slice(&bad_pk);
            let mac1 = bundle.compute_mac1(&ch[..CLIENT_HELLO_LEN - 32]);
            ch[CLIENT_HELLO_LEN - 32..CLIENT_HELLO_LEN - 16].copy_from_slice(&mac1);
            assert_eq!(
                server_respond(&mut rng, &server_kp, &ch, meta.clone(), |a, h3| {
                    verify_direct_psk(&psk, a, h3)
                })
                .err(),
                Some(MorphError::SilentDrop)
            );

            // 3. Client rejects low-order server ephemeral X25519 key in finalize()
            let (chs, ch_ok) =
                ClientHandshake::initiate(&mut rng, bundle.clone(), auth.clone(), Some(&psk), None)
                    .unwrap();
            let (_a, mut sh, _sk) =
                server_respond(&mut rng, &server_kp, &ch_ok, meta.clone(), |a, h3| {
                    verify_direct_psk(&psk, a, h3)
                })
                .unwrap();
            sh[12..44].copy_from_slice(&bad_pk);
            let smac1 = bundle.compute_mac1(&sh[..SERVER_HELLO_LEN - 16]);
            sh[SERVER_HELLO_LEN - 16..].copy_from_slice(&smac1);
            assert_eq!(chs.finalize(&sh).err(), Some(MorphError::SilentDrop));
        }
    }

    #[test]
    fn handshake_prefix_version_flags_and_reserved_bytes_strictly_validated() {
        let mut rng = OsRng;
        let server_kp = StaticServerKeypair::generate(&mut rng).unwrap();
        let bundle = server_kp.public_bundle();
        let psk = [0x44u8; 32];
        let auth = AuthPayload {
            auth_mode: AUTH_MODE_DIRECT_PSK,
            epoch_id: 0,
            client_ts: 1_800_000_000,
            morph_caps: 0x0F,
            credential: [0u8; 64],
            client_sender_idx: [7; 8],
        };
        let meta = ServerMeta {
            server_session_id: [8; 8],
            assigned_tun_v4: [10, 66, 0, 2],
            assigned_tun_v6: [0; 16],
            keepalive_sec: 25,
            active_shell: 0,
            padding_profile: PaddingProfile::Balanced,
            rekey_mb: 512,
        };

        // 1. Mutated ClientHello version_flags (ch[1..4]) with recomputed mac1 MUST fail
        let (_chs, ch) =
            ClientHandshake::initiate(&mut rng, bundle.clone(), auth.clone(), Some(&psk), None)
                .unwrap();
        for idx in 1..4 {
            let mut bad_ch = ch.clone();
            bad_ch[idx] ^= 0x01;
            let mac1 = bundle.compute_mac1(&bad_ch[..CLIENT_HELLO_LEN - 32]);
            bad_ch[CLIENT_HELLO_LEN - 32..CLIENT_HELLO_LEN - 16].copy_from_slice(&mac1);
            assert_eq!(
                server_respond(&mut rng, &server_kp, &bad_ch, meta.clone(), |a, h3| {
                    verify_direct_psk(&psk, a, h3)
                })
                .err(),
                Some(MorphError::SilentDrop)
            );
        }

        // 2. Mutated ServerHello prefix (sh[1..4]) with recomputed mac1 MUST fail
        let (chs, ch_ok) =
            ClientHandshake::initiate(&mut rng, bundle.clone(), auth.clone(), Some(&psk), None)
                .unwrap();
        let (_a, mut bad_sh, _sk) =
            server_respond(&mut rng, &server_kp, &ch_ok, meta.clone(), |a, h3| {
                verify_direct_psk(&psk, a, h3)
            })
            .unwrap();
        bad_sh[2] = 0x01;
        let smac1 = bundle.compute_mac1(&bad_sh[..SERVER_HELLO_LEN - 16]);
        bad_sh[SERVER_HELLO_LEN - 16..].copy_from_slice(&smac1);
        assert_eq!(chs.finalize(&bad_sh).err(), Some(MorphError::SilentDrop));

        // 3. Non-zero reserved bytes in AuthPayload ([14..16]) and ServerMeta ([36..40]) rejected
        let mut auth_bytes = auth.to_bytes();
        assert!(AuthPayload::from_bytes(&auth_bytes).is_ok());
        auth_bytes[14] = 0x01;
        assert_eq!(AuthPayload::from_bytes(&auth_bytes), Err(MorphError::SilentDrop));
        auth_bytes[14] = 0x00;
        auth_bytes[15] = 0x80;
        assert_eq!(AuthPayload::from_bytes(&auth_bytes), Err(MorphError::SilentDrop));

        let mut meta_bytes = meta.to_bytes();
        assert!(ServerMeta::from_bytes(&meta_bytes).is_ok());
        meta_bytes[39] = 0x01;
        assert_eq!(ServerMeta::from_bytes(&meta_bytes), Err(MorphError::SilentDrop));
    }

    #[test]
    fn deterministic_transcript_and_keypair_vector() {
        let kp = StaticServerKeypair::from_seed([0x11; 32], [0x22; 32], [0x33; 32]);
        let bundle = kp.public_bundle();
        let mut tr = Transcript::new();
        tr.mix_hash(&bundle.to_bytes());
        let h_hex: alloc::string::String = tr.hash().iter().map(|b| alloc::format!("{:02x}", b)).collect();
        assert_eq!(h_hex.len(), 64);
    }

    #[test]
    fn crit01_fragment_with_rng_eliminates_xor_invariants_and_plaintext_leaks() {
        let mut rng = OsRng;
        let kp = StaticServerKeypair::generate(&mut rng).unwrap();
        let bundle = kp.public_bundle();
        let psk = [0x19u8; 32];
        let auth = AuthPayload {
            auth_mode: AUTH_MODE_DIRECT_PSK,
            epoch_id: 0,
            client_ts: 1_800_000_000,
            morph_caps: 0x0F,
            credential: [0u8; 64],
            client_sender_idx: [0xAB; 8],
        };
        let (_hs, ch) = ClientHandshake::initiate(&mut rng, bundle.clone(), auth, Some(&psk), None).unwrap();
        let hid: [u8; 8] = ch[4..12].try_into().unwrap();
        let f_a = fragment_handshake_with_rng(&mut rng, &bundle, WIRE_CLIENT_FRAG, &hid, &ch, CLIENT_FRAG_COUNT).unwrap();
        let f_b = fragment_handshake_with_rng(&mut rng, &bundle, WIRE_CLIENT_FRAG, &hid, &ch, CLIENT_FRAG_COUNT).unwrap();
        // Same payload fragmented twice with RNG must produce completely distinct nonces & ciphertexts.
        assert_ne!(f_a[0][..8], f_b[0][..8]);
        assert_ne!(f_a[0], f_b[0]);
        let mut assembled = Vec::new();
        for f in &f_a {
            let (_, _, _, _, chunk) = parse_handshake_fragment(&bundle, f).unwrap();
            assembled.extend_from_slice(&chunk);
        }
        assert_eq!(assembled, ch);
    }

    #[test]
    fn crit02_try_finalize_survives_spoofed_server_hello_without_destroying_keys() {
        let mut rng = OsRng;
        let server_kp = StaticServerKeypair::generate(&mut rng).unwrap();
        let bundle = server_kp.public_bundle();
        let psk = [0x55u8; 32];
        let auth = AuthPayload {
            auth_mode: AUTH_MODE_DIRECT_PSK,
            epoch_id: 0,
            client_ts: 1_800_000_000,
            morph_caps: 0x0F,
            credential: [0u8; 64],
            client_sender_idx: [0x11; 8],
        };
        let meta = ServerMeta {
            server_session_id: [0x22; 8],
            assigned_tun_v4: [10, 66, 0, 2],
            assigned_tun_v6: [0; 16],
            keepalive_sec: 25,
            active_shell: 0,
            padding_profile: PaddingProfile::Balanced,
            rekey_mb: 512,
        };
        let (client_hs, ch_bytes) =
            ClientHandshake::initiate(&mut rng, bundle.clone(), auth, Some(&psk), None).unwrap();
        let (_a, real_sh, server_keys) =
            server_respond(&mut rng, &server_kp, &ch_bytes, meta.clone(), |a, h3| {
                verify_direct_psk(&psk, a, h3)
            })
            .unwrap();

        // Craft a spoofed ServerHello with valid public mac1 and matching handshake_id, but wrong enc_meta.
        let mut spoofed_sh = real_sh.clone();
        spoofed_sh[44 + MLKEM1024_CT_LEN] ^= 0xFF;
        let spoofed_mac1 = bundle.compute_mac1(&spoofed_sh[..SERVER_HELLO_LEN - 16]);
        spoofed_sh[SERVER_HELLO_LEN - 16..].copy_from_slice(&spoofed_mac1);

        // try_finalize rejects spoofed ServerHello WITHOUT consuming or corrupting client_hs!
        assert_eq!(client_hs.try_finalize(&spoofed_sh).err(), Some(MorphError::SilentDrop));
        // Authentic ServerHello arriving next succeeds cleanly on the exact same ClientHandshake!
        let (rx_meta, client_keys) = client_hs.try_finalize(&real_sh).unwrap();
        assert_eq!(rx_meta, meta);
        assert_eq!(client_keys.tx_c2s, server_keys.tx_c2s);
        assert_eq!(client_keys.tx_s2c, server_keys.tx_s2c);
    }

    #[test]
    fn crit03_direct_psk_binds_fields_checks_trailing_zeros_and_mixes_key_in_mutual_mode() {
        let mut rng = OsRng;
        let server_kp = StaticServerKeypair::generate(&mut rng).unwrap();
        let bundle = server_kp.public_bundle();
        let psk = [0x99u8; 32];
        let wrong_psk = [0x88u8; 32];
        let meta = ServerMeta {
            server_session_id: [0x33; 8],
            assigned_tun_v4: [10, 66, 0, 9],
            assigned_tun_v6: [0; 16],
            keepalive_sec: 25,
            active_shell: 0,
            padding_profile: PaddingProfile::Balanced,
            rekey_mb: 512,
        };

        // 1. Trailing credential[32..64] non-zero bytes MUST be rejected by verify_direct_psk.
        let h3 = [0x11u8; 32];
        let mut bad_auth = AuthPayload {
            auth_mode: AUTH_MODE_DIRECT_PSK,
            epoch_id: 0,
            client_ts: 1_800_000_000,
            morph_caps: 0x0F,
            credential: [0u8; 64],
            client_sender_idx: [1; 8],
        };
        bad_auth.credential[..32].copy_from_slice(&compute_direct_psk_tag(&psk, &h3));
        assert!(verify_direct_psk(&psk, &bad_auth, &h3).is_ok());
        bad_auth.credential[63] = 0x01;
        assert_eq!(verify_direct_psk(&psk, &bad_auth, &h3), Err(MorphError::AuthRejected));

        // 2. compute_auth_binding_hash binds client_ts, morph_caps, client_sender_idx, and ec_pq_pk.
        let mut auth1 = bad_auth.clone();
        auth1.credential = [0u8; 64];
        let epq_a = [0x41u8; MLKEM1024_PK_LEN];
        let mut epq_b = epq_a;
        epq_b[0] ^= 0x01;
        let b0 = compute_auth_binding_hash(&h3, &auth1, &epq_a);
        let mut auth_ts = auth1.clone();
        auth_ts.client_ts += 1;
        assert_ne!(b0, compute_auth_binding_hash(&h3, &auth_ts, &epq_a));
        let mut auth_caps = auth1.clone();
        auth_caps.morph_caps ^= 0x01;
        assert_ne!(b0, compute_auth_binding_hash(&h3, &auth_caps, &epq_a));
        let mut auth_idx = auth1.clone();
        auth_idx.client_sender_idx[0] ^= 0x01;
        assert_ne!(b0, compute_auth_binding_hash(&h3, &auth_idx, &epq_a));
        assert_ne!(b0, compute_auth_binding_hash(&h3, &auth1, &epq_b));

        // 3. AUTH_MODE_DIRECT_PSK_MUTUAL mixes PSK into chaining key `ck` (Noise psk2):
        //    a rogue server holding StaticServerKeypair WITHOUT knowing `psk` cannot forge ServerHello!
        let mutual_auth = AuthPayload {
            auth_mode: AUTH_MODE_DIRECT_PSK_MUTUAL,
            epoch_id: 0,
            client_ts: 1_800_000_000,
            morph_caps: 0x0F,
            credential: [0u8; 64],
            client_sender_idx: [0x77; 8],
        };
        let (client_hs, ch_mutual) =
            ClientHandshake::initiate(&mut rng, bundle, mutual_auth, Some(&psk), None).unwrap();

        // Rogue server skipping auth check and supplying wrong PSK produces incompatible k4 -> SilentDrop!
        let (_, _, rogue_sh, _) = server_respond_with_psk(
            &mut rng,
            &server_kp,
            &ch_mutual,
            Some(&wrong_psk),
            |_, _| Ok(meta.clone()),
        )
        .unwrap();
        assert_eq!(client_hs.try_finalize(&rogue_sh).err(), Some(MorphError::SilentDrop));

        // Server calling server_respond_with_meta (without PSK) fails closed with AuthRejected!
        assert_eq!(
            server_respond_with_meta(&mut rng, &server_kp, &ch_mutual, |_, _| Ok(meta.clone())).err(),
            Some(MorphError::AuthRejected)
        );

        // Honest server with matching PSK derives identical SessionKeys!
        let (_, _, ok_sh, server_keys) = server_respond_with_psk(
            &mut rng,
            &server_kp,
            &ch_mutual,
            Some(&psk),
            |a, h3_b| {
                verify_direct_psk(&psk, a, h3_b)?;
                Ok(meta.clone())
            },
        )
        .unwrap();
        let (rx_meta, client_keys) = client_hs.finalize(&ok_sh).unwrap();
        assert_eq!(rx_meta, meta);
        assert_eq!(client_keys.tx_c2s, server_keys.tx_c2s);
        assert_eq!(client_keys.tx_s2c, server_keys.tx_s2c);
    }

    #[test]
    fn high08_09_13_14_counter_cap_roam_sid_mtu_jitter_and_fast_replay_window() {
        let mut rng = OsRng;
        let key = [0x33u8; 32];
        let hp_key = [0x44u8; 32];
        let sid_key = [0x55u8; 32];
        let sid = rotating_sid_from_key(&sid_key, 100);

        // HIGH-08: MAX_TRANSPORT_COUNTER enforced.
        assert!(seal_transport_packet(&mut rng, &key, &hp_key, &sid, MAX_TRANSPORT_COUNTER, 0, b"ok", PaddingProfile::Gaming).is_ok());
        assert_eq!(
            seal_transport_packet(&mut rng, &key, &hp_key, &sid, MAX_TRANSPORT_COUNTER + 1, 0, b"no", PaddingProfile::Gaming),
            Err(MorphError::CryptoFailure)
        );
        assert_eq!(
            seal_transport_packet(&mut rng, &key, &hp_key, &sid, u64::MAX, 0, b"no", PaddingProfile::Gaming),
            Err(MorphError::CryptoFailure)
        );

        // HIGH-09: Roaming SID is distinct across roam generations and from base rotating_sid.
        let r0 = rotating_sid_for_roam(&sid_key, 100, 0);
        let r1 = rotating_sid_for_roam(&sid_key, 100, 1);
        assert_ne!(r0, sid);
        assert_ne!(r0, r1);

        // HIGH-14: 1,280 B mobile/IPv6 TUN packet (raw_len = 1,283) MUST NEVER be pushed to 1,344 B!
        let mtu_pkt = alloc::vec![0x60u8; 1_280];
        for profile in [PaddingProfile::Gaming, PaddingProfile::Balanced, PaddingProfile::MaxPrivacy] {
            assert_eq!(profile.target_padded_len(1_283), 1_283);
            assert_eq!(profile.target_padded_len_jittered(1_283, 0x3F), 1_283);
            let sealed = seal_transport_packet(&mut rng, &key, &hp_key, &sid, 1, 0, &mtu_pkt, profile).unwrap();
            assert_eq!(sealed.len(), 1_283 + TRANSPORT_OVERHEAD);
        }

        // DPI-06: Balanced continuous jitter spans many mod-64 residues (no len % 64 == 32 beacon!).
        let mut residues = [false; 64];
        for ctr in 0u64..128 {
            let p = seal_transport_packet(&mut rng, &key, &hp_key, &sid, ctr, 0, b"hello-balanced", PaddingProfile::Balanced).unwrap();
            assert!(p.len() <= MTU_SAFE_PAD_CEILING + TRANSPORT_OVERHEAD);
            residues[p.len() % 64] = true;
            let (c, _, pt) = open_transport_packet(&key, &hp_key, &sid, &p).unwrap();
            assert_eq!(c, ctr);
            assert_eq!(pt, b"hello-balanced");
        }
        let distinct_residues = residues.iter().filter(|&&b| b).count();
        assert!(distinct_residues >= 24, "expected broad mod-64 jitter spread, got {distinct_residues}");

        // DPI-06 / P0-03: MaxPrivacy also applies keyed 0..=63B continuous jitter (no discrete 288B spike!).
        let mut mp_lengths = alloc::collections::BTreeSet::new();
        for ctr in 0u64..128 {
            let p = seal_transport_packet(&mut rng, &key, &hp_key, &sid, ctr, 0, b"hello-max-privacy", PaddingProfile::MaxPrivacy).unwrap();
            assert!((288..=351).contains(&p.len()));
            mp_lengths.insert(p.len());
        }
        assert!(mp_lengths.len() >= 24, "expected broad MaxPrivacy jitter spread, got {}", mp_lengths.len());

        // HIGH-13: open_transport_packet_with_replay rejects replays BEFORE AEAD and preserves window on tamper.
        let mut rw = ReplayWindow::new();
        let pkt5 = seal_transport_packet(&mut rng, &key, &hp_key, &sid, 5, 0, b"five", PaddingProfile::Gaming).unwrap();
        assert!(rw.would_accept(5));
        let (c, _, pt) = open_transport_packet_with_replay(&key, &hp_key, &sid, &pkt5, &mut rw).unwrap();
        assert_eq!((c, pt.as_slice()), (5, b"five".as_slice()));
        assert!(!rw.would_accept(5));
        assert_eq!(
            open_transport_packet_with_replay(&key, &hp_key, &sid, &pkt5, &mut rw),
            Err(MorphError::ReplayDetected)
        );

        // 64-bit word-clearing ReplayWindow equivalence across edge jumps (0, 63, 64, 2047, 2048, u64::MAX).
        let mut fast = ReplayWindow::new();
        let mut seen = alloc::collections::BTreeSet::new();
        let mut last: Option<u64> = None;
        let test_seq: &[u64] = &[
            0, 1, 63, 64, 65, 50, 2097, 50, 51, 2096, 2097, 5000, 2952, 2953, 5000,
            u64::MAX - 2047, u64::MAX - 100, u64::MAX, u64::MAX - 2047, u64::MAX - 2048,
        ];
        for &ctr in test_seq {
            let expected_ok = match last {
                None => true,
                Some(l) if ctr > l => true,
                Some(l) => (l - ctr) < 2048 && !seen.contains(&ctr),
            };
            assert_eq!(fast.would_accept(ctr), expected_ok, "would_accept mismatch at ctr={ctr}");
            let res = fast.check_and_record(ctr);
            assert_eq!(res.is_ok(), expected_ok, "check_and_record mismatch at ctr={ctr}");
            if expected_ok {
                seen.insert(ctr);
                if last.map_or(true, |l| ctr > l) {
                    last = Some(ctr);
                }
            }
        }

        // AUDIT-14: Authenticated packet with counter > MAX_TRANSPORT_COUNTER MUST fail closed
        // (`SilentDrop`) on RX without freezing ReplayWindow, and tampered packets colliding with
        // an already-seen counter MUST return `SilentDrop` (never `ReplayDetected`).
        let mut rw_guard = ReplayWindow::new();
        let valid_pkt10 = seal_transport_packet(
            &mut rng,
            &key,
            &hp_key,
            &sid,
            10,
            0,
            b"ten",
            PaddingProfile::Gaming,
        )
        .unwrap();
        assert!(open_transport_packet_with_replay(&key, &hp_key, &sid, &valid_pkt10, &mut rw_guard).is_ok());

        let mut forged_ctr10 = valid_pkt10.clone();
        forged_ctr10[16] ^= 0xFF;
        assert_eq!(
            open_transport_packet_with_replay(&key, &hp_key, &sid, &forged_ctr10, &mut rw_guard),
            Err(MorphError::SilentDrop)
        );

        let poison_ctr = u64::MAX;
        let ctr_le = poison_ctr.to_le_bytes();
        let mut aad = [0u8; 16];
        aad[..8].copy_from_slice(&sid);
        aad[8..16].copy_from_slice(&ctr_le);
        let cipher = XChaCha20Poly1305::new((&key).into());
        let ct = cipher
            .encrypt(
                &counter_to_xnonce(poison_ctr),
                Payload {
                    msg: &[0u8, 1, 0, b'x'],
                    aad: &aad,
                },
            )
            .unwrap();
        let mask = compute_hp_mask(&hp_key, &sid, &ct[ct.len() - 16..]);
        let mut poison_pkt = Vec::with_capacity(16 + ct.len());
        poison_pkt.extend_from_slice(&sid);
        for i in 0..8 {
            poison_pkt.push(ctr_le[i] ^ mask[i]);
        }
        poison_pkt.extend_from_slice(&ct);
        assert_eq!(
            open_transport_packet(&key, &hp_key, &sid, &poison_pkt),
            Err(MorphError::SilentDrop)
        );
        assert_eq!(
            open_transport_packet_with_replay(&key, &hp_key, &sid, &poison_pkt, &mut rw_guard),
            Err(MorphError::SilentDrop)
        );
        let valid_pkt11 = seal_transport_packet(
            &mut rng,
            &key,
            &hp_key,
            &sid,
            11,
            0,
            b"eleven",
            PaddingProfile::Gaming,
        )
        .unwrap();
        assert!(open_transport_packet_with_replay(&key, &hp_key, &sid, &valid_pkt11, &mut rw_guard).is_ok());
    }
}
