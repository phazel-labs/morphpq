// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `#![no_std]` Unlinkable Single-Datagram Post-Quantum Session Resumption (`Faz S`).
//!
//! Achieves `< 60 ms` (`1 + 1` single-datagram) mobile/desktop reconnects within the strict
//! `1,232 B` IPv6/5G UDP PMTU ceiling (`1,212 B` inner + `19 B` Shell 1 = `1,231 B <= 1,232 B`)
//! while preserving **True Post-Quantum Forward Secrecy** and **Server-Side Unlinkability**:
//! - Ephemeral Server Subkey Ring (`Current`, `Previous`, rotated every `15 min` in volatile RAM,
//!   `ZeroizeOnDrop`): `XChaCha20-Poly1305` STEK + NIST FIPS 203 `ML-KEM-768` ephemeral keypair.
//! - Zero user/session identifier inside the `60 B` STEK ticket; issuance timestamp is quantized
//!   to coarse `15-minute` anonymity buckets (`unix_secs / 900`).
//! - Enforces One-Time-Spend via a bounded `4,096`-entry ring nullifier filter (`SilentDrop` on replay).
//! - Mixes `3` independent secrets into resumed [`crate::SessionKeys`]: `ticket_secret (32 B)` +
//!   ephemeral `X25519(ec_sk, es_pk) (32 B)` + ephemeral `ML-KEM-768 (32 B)`.

use crate::{
    MorphError, ServerMeta, ServerPublicBundle, SessionKeys, Transcript, ZeroizingHasher,
    ENC_META_LEN, SERVER_META_LEN,
};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use rand_core::{CryptoRng, RngCore};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Wire type for a single-datagram `1,212 B` client PQ-Resumption flight (`1,231 B` in Shell 1).
pub const WIRE_PQ_RESUME_INIT: u8 = 0x12;
/// Wire type for a single-datagram `120 B` server PQ-Resumption response (`139 B` in Shell 1).
pub const WIRE_PQ_RESUME_RESP: u8 = 0x13;
/// Magic prefix for in-tunnel `2 x 654 B` background ticket-provisioning micro-frames (`FRAME_FLAG_KEEPALIVE`).
pub const PQ_TICKET_GRANT_MAGIC: [u8; 4] = *b"MPQT";

pub const MLKEM768_EK_LEN: usize = 1_184;
pub const MLKEM768_CT_LEN: usize = 1_088;
pub const STEK_TICKET_LEN: usize = 60;
pub const PQ_RESUME_INIT_LEN: usize = 8 + 8 + 32 + MLKEM768_CT_LEN + STEK_TICKET_LEN + 16; // 1,212 B
pub const PQ_RESUME_RESP_LEN: usize = 8 + 8 + 32 + ENC_META_LEN + 16; // 120 B
pub const PQ_RESUMPTION_BUCKET_SECS: u64 = 900; // 15-minute coarse anonymity bucket
pub const PQ_TICKET_RAW_BLOB_LEN: usize = 8 + STEK_TICKET_LEN + 32 + MLKEM768_EK_LEN; // 1,284 B
pub const PQ_TICKET_CHUNK_LEN: usize = PQ_TICKET_RAW_BLOB_LEN / 2; // 642 B
pub const PQ_TICKET_FRAME_LEN: usize = 8 + PQ_TICKET_CHUNK_LEN; // 650 B << 1,180 B MTU ceiling

const NULLIFIER_RING_CAP: usize = 4_096;

#[derive(Zeroize, ZeroizeOnDrop)]
struct EphemeralResumeEpoch {
    slot_id: u8,
    bucket_15m: u16,
    stek_key: [u8; 32],
    mlkem768_ek: [u8; MLKEM768_EK_LEN],
    mlkem768_dk: ml_kem_768::DecapsKey,
}

impl EphemeralResumeEpoch {
    fn generate<R: RngCore + CryptoRng>(
        rng: &mut R,
        slot_id: u8,
        bucket_15m: u16,
    ) -> Result<Self, MorphError> {
        let mut stek_key = [0u8; 32];
        rng.fill_bytes(&mut stek_key);
        let (ek, dk) =
            ml_kem_768::KG::try_keygen_with_rng(rng).map_err(|_| MorphError::CryptoFailure)?;
        Ok(Self {
            slot_id,
            bucket_15m,
            stek_key,
            mlkem768_ek: ek.into_bytes(),
            mlkem768_dk: dk,
        })
    }
}
fn expand_ticket_nonce(nonce16: &[u8; 16]) -> XNonce {
    let mut h = blake3::Hasher::new_derive_key("morphpq.v1.pq_resume.xnonce");
    h.update(nonce16);
    let d = h.finalize();
    let mut x = [0u8; 24];
    x.copy_from_slice(&d.as_bytes()[..24]);
    x.into()
}

fn derive_seed_secret_and_nullifier(seed24: &[u8; 24]) -> (Zeroizing<[u8; 32]>, [u8; 16]) {
    let mut h = blake3::Hasher::new_derive_key("morphpq.v1.pq_resume.seed_expand");
    h.update(seed24);
    let mut out = Zeroizing::new([0u8; 48]);
    h.finalize_xof().fill(&mut *out);
    let mut sec = Zeroizing::new([0u8; 32]);
    sec.copy_from_slice(&out[..32]);
    let mut nul = [0u8; 16];
    nul.copy_from_slice(&out[32..48]);
    (sec, nul)
}

fn mask_resume_header(fmask_key: &[u8; 32], fnonce: &[u8; 8], hdr: &[u8; 8]) -> [u8; 8] {
    let mut h = ZeroizingHasher::new_keyed(fmask_key);
    h.update(b"morphpq.v1.resume.fmask");
    h.update(fnonce);
    let d = h.finalize();
    let mut out = [0u8; 8];
    for i in 0..8 {
        out[i] = hdr[i] ^ d.as_bytes()[i];
    }
    out
}

/// Client-held one-time unlinkable post-quantum resumption credential (`ZeroizeOnDrop`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ClientResumptionGrant {
    pub subkey_slot: u8,
    pub expires_at_unix: u64,
    pub stek_ticket: [u8; STEK_TICKET_LEN],
    pub ticket_secret: [u8; 32],
    pub sub_mlkem768_ek: [u8; MLKEM768_EK_LEN],
}

/// Magic prefix for in-tunnel `7 B` client ticket-request control frame (`FRAME_FLAG_KEEPALIVE`).
pub const PQ_TICKET_REQUEST_MAGIC: [u8; 7] = *b"MPQTREQ";

impl ClientResumptionGrant {
    /// Serialize into a fixed `1,284 B` opaque blob (`Zeroizing` recommended by caller).
    pub fn to_bytes(&self) -> [u8; PQ_TICKET_RAW_BLOB_LEN] {
        let mut raw = [0u8; PQ_TICKET_RAW_BLOB_LEN];
        raw[0] = self.subkey_slot;
        raw[1..8].copy_from_slice(&self.expires_at_unix.to_le_bytes()[..7]);
        raw[8..8 + STEK_TICKET_LEN].copy_from_slice(&self.stek_ticket);
        raw[8 + STEK_TICKET_LEN..8 + STEK_TICKET_LEN + 32].copy_from_slice(&self.ticket_secret);
        raw[8 + STEK_TICKET_LEN + 32..].copy_from_slice(&self.sub_mlkem768_ek);
        raw
    }

    /// Deserialize from a fixed `1,284 B` opaque blob produced by [`Self::to_bytes`].
    pub fn from_bytes(raw: &[u8]) -> Result<Self, MorphError> {
        if raw.len() != PQ_TICKET_RAW_BLOB_LEN {
            return Err(MorphError::InvalidKey);
        }
        let subkey_slot = raw[0];
        let mut exp_bytes = [0u8; 8];
        exp_bytes[..7].copy_from_slice(&raw[1..8]);
        let expires_at_unix = u64::from_le_bytes(exp_bytes);
        let mut stek_ticket = [0u8; STEK_TICKET_LEN];
        stek_ticket.copy_from_slice(&raw[8..8 + STEK_TICKET_LEN]);
        let mut ticket_secret = [0u8; 32];
        ticket_secret.copy_from_slice(&raw[8 + STEK_TICKET_LEN..8 + STEK_TICKET_LEN + 32]);
        let mut sub_mlkem768_ek = [0u8; MLKEM768_EK_LEN];
        sub_mlkem768_ek.copy_from_slice(&raw[8 + STEK_TICKET_LEN + 32..]);
        Ok(Self {
            subkey_slot,
            expires_at_unix,
            stek_ticket,
            ticket_secret,
            sub_mlkem768_ek,
        })
    }

    /// Split into `2 x 650 B` (`<< 1,180 B` IPv6 MTU ceiling) background provisioning frames.
    pub fn to_in_band_frames(&self, grant_id: u16) -> [[u8; PQ_TICKET_FRAME_LEN]; 2] {
        let raw = Zeroizing::new(self.to_bytes());

        let mut f0 = [0u8; PQ_TICKET_FRAME_LEN];
        f0[0..4].copy_from_slice(&PQ_TICKET_GRANT_MAGIC);
        f0[4] = 0;
        f0[5] = 2;
        f0[6..8].copy_from_slice(&grant_id.to_le_bytes());
        f0[8..].copy_from_slice(&raw[..PQ_TICKET_CHUNK_LEN]);

        let mut f1 = [0u8; PQ_TICKET_FRAME_LEN];
        f1[0..4].copy_from_slice(&PQ_TICKET_GRANT_MAGIC);
        f1[4] = 1;
        f1[5] = 2;
        f1[6..8].copy_from_slice(&grant_id.to_le_bytes());
        f1[8..].copy_from_slice(&raw[PQ_TICKET_CHUNK_LEN..]);
        [f0, f1]
    }
}
/// Bounded single-slot client reassembler for `2 x 650 B` in-band `MPQT` ticket frames.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ClientTicketGrantAssembler {
    staging_id: u16,
    mask: u8,
    buf: [u8; PQ_TICKET_RAW_BLOB_LEN],
}

impl Default for ClientTicketGrantAssembler {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientTicketGrantAssembler {
    pub const fn new() -> Self {
        Self {
            staging_id: 0,
            mask: 0,
            buf: [0u8; PQ_TICKET_RAW_BLOB_LEN],
        }
    }

    pub fn ingest_frame(&mut self, frame: &[u8]) -> Result<Option<ClientResumptionGrant>, MorphError> {
        if frame.len() != PQ_TICKET_FRAME_LEN || frame[0..4] != PQ_TICKET_GRANT_MAGIC || frame[5] != 2 {
            return Err(MorphError::SilentDrop);
        }
        let idx = frame[4];
        if idx >= 2 {
            return Err(MorphError::SilentDrop);
        }
        let gid = u16::from_le_bytes([frame[6], frame[7]]);
        if gid != self.staging_id {
            self.staging_id = gid;
            self.mask = 0;
        }
        let off = usize::from(idx) * PQ_TICKET_CHUNK_LEN;
        self.buf[off..off + PQ_TICKET_CHUNK_LEN].copy_from_slice(&frame[8..]);
        self.mask |= 1u8 << idx;
        if self.mask != 0x03 {
            return Ok(None);
        }
        let subkey_slot = self.buf[0];
        let mut exp_bytes = [0u8; 8];
        exp_bytes[..7].copy_from_slice(&self.buf[1..8]);
        let expires_at_unix = u64::from_le_bytes(exp_bytes);
        let mut stek_ticket = [0u8; STEK_TICKET_LEN];
        stek_ticket.copy_from_slice(&self.buf[8..8 + STEK_TICKET_LEN]);
        let mut ticket_secret = [0u8; 32];
        ticket_secret.copy_from_slice(&self.buf[8 + STEK_TICKET_LEN..8 + STEK_TICKET_LEN + 32]);
        let mut sub_mlkem768_ek = [0u8; MLKEM768_EK_LEN];
        sub_mlkem768_ek.copy_from_slice(&self.buf[8 + STEK_TICKET_LEN + 32..]);
        self.mask = 0;
        self.buf.zeroize();
        Ok(Some(ClientResumptionGrant {
            subkey_slot,
            expires_at_unix,
            stek_ticket,
            ticket_secret,
            sub_mlkem768_ek,
        }))
    }
}

/// Client-side ephemeral state for a `1+1` single-datagram `< 60 ms` PQ resumption flight (`Faz S`).
pub struct ClientPqResumption {
    bundle: ServerPublicBundle,
    resume_id: [u8; 6],
    ec_sk: X25519Secret,
    tr: Transcript,
}

impl ClientPqResumption {
    /// Consume a one-time [`ClientResumptionGrant`] and emit a single `1,212 B` `PqResumeInit` frame
    /// (`1,231 B <= 1,232 B` when wrapped in Shell 1 `QuicV1Mask`).
    pub fn initiate<R: RngCore + CryptoRng>(
        rng: &mut R,
        server_bundle: ServerPublicBundle,
        grant: ClientResumptionGrant,
        now_unix: u64,
    ) -> Result<(Self, [u8; PQ_RESUME_INIT_LEN]), MorphError> {
        if now_unix > grant.expires_at_unix {
            return Err(MorphError::AuthRejected);
        }
        let ek = ml_kem_768::EncapsKey::try_from_bytes(grant.sub_mlkem768_ek)
            .map_err(|_| MorphError::InvalidKey)?;
        let (ss_pq, ct_pq) = ek
            .try_encaps_with_rng(rng)
            .map_err(|_| MorphError::CryptoFailure)?;
        let ss_pq_bytes = Zeroizing::new(ss_pq.into_bytes());
        let ct_pq_bytes = ct_pq.into_bytes();

        let mut ec_seed = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *ec_seed);
        let ec_sk = X25519Secret::from(*ec_seed);
        let ec_pk = X25519Public::from(&ec_sk).to_bytes();

        let mut fnonce = [0u8; 8];
        rng.fill_bytes(&mut fnonce);
        let mut resume_id = [0u8; 6];
        rng.fill_bytes(&mut resume_id);
        let mut plain_hdr = [0u8; 8];
        plain_hdr[0] = WIRE_PQ_RESUME_INIT;
        plain_hdr[1] = grant.subkey_slot;
        plain_hdr[2..8].copy_from_slice(&resume_id);
        let fmask_key = Zeroizing::new(server_bundle.fmask_key());
        let masked_hdr = mask_resume_header(&fmask_key, &fnonce, &plain_hdr);

        let mut tr = Transcript::new();
        tr.mix_hash(b"morphpq.v1.pq_resumption");
        tr.mix_hash(&server_bundle.to_bytes());
        tr.mix_hash(&plain_hdr);
        tr.mix_hash(&ec_pk);
        tr.mix_hash(&ct_pq_bytes);
        tr.mix_hash(&grant.stek_ticket);
        let _k_tick = tr.mix_key(&grant.ticket_secret);
        let k_binder = tr.mix_key(&*ss_pq_bytes);

        let mut bh = ZeroizingHasher::new_keyed(&k_binder);
        bh.update(&server_bundle.mac1_key());
        bh.update(tr.hash());
        let mut binder = [0u8; 16];
        binder.copy_from_slice(&bh.finalize().as_bytes()[..16]);

        let mut pkt = [0u8; PQ_RESUME_INIT_LEN];
        pkt[0..8].copy_from_slice(&fnonce);
        pkt[8..16].copy_from_slice(&masked_hdr);
        pkt[16..48].copy_from_slice(&ec_pk);
        pkt[48..48 + MLKEM768_CT_LEN].copy_from_slice(&ct_pq_bytes);
        pkt[48 + MLKEM768_CT_LEN..48 + MLKEM768_CT_LEN + STEK_TICKET_LEN]
            .copy_from_slice(&grant.stek_ticket);
        pkt[PQ_RESUME_INIT_LEN - 16..].copy_from_slice(&binder);

        Ok((
            Self {
                bundle: server_bundle,
                resume_id,
                ec_sk,
                tr,
            },
            pkt,
        ))
    }
    /// Non-destructively verify the single `120 B` `PqResumeResp` datagram (`CRIT-02` parity:
    /// off-path forged UDP packets using public `mac1` can never destroy [`ClientPqResumption`]).
    pub fn try_finalize(&self, resp: &[u8]) -> Result<(ServerMeta, SessionKeys), MorphError> {
        if resp.len() != PQ_RESUME_RESP_LEN {
            return Err(MorphError::SilentDrop);
        }
        let expected_mac1 = self.bundle.compute_mac1(&resp[..PQ_RESUME_RESP_LEN - 16]);
        if expected_mac1.ct_eq(&resp[PQ_RESUME_RESP_LEN - 16..]).unwrap_u8() != 1 {
            return Err(MorphError::SilentDrop);
        }
        let mut fnonce = [0u8; 8];
        fnonce.copy_from_slice(&resp[0..8]);
        let mut masked_hdr = [0u8; 8];
        masked_hdr.copy_from_slice(&resp[8..16]);
        let fmask_key = Zeroizing::new(self.bundle.fmask_key());
        let plain_hdr = mask_resume_header(&fmask_key, &fnonce, &masked_hdr);
        if plain_hdr[0] != WIRE_PQ_RESUME_RESP
            || plain_hdr[2..8].ct_eq(&self.resume_id).unwrap_u8() != 1
        {
            return Err(MorphError::SilentDrop);
        }

        let mut es_pk = [0u8; 32];
        es_pk.copy_from_slice(&resp[16..48]);
        let enc_meta = &resp[48..48 + ENC_META_LEN];

        let mut tr = self.tr.clone();
        tr.mix_hash(&plain_hdr);
        tr.mix_hash(&es_pk);
        let ss_ee_shared = self.ec_sk.diffie_hellman(&X25519Public::from(es_pk));
        if !ss_ee_shared.was_contributory() {
            return Err(MorphError::SilentDrop);
        }
        let ss_ee = Zeroizing::new(ss_ee_shared.to_bytes());
        let k_meta = tr.mix_key(&*ss_ee);
        let meta_bytes = Zeroizing::new(tr.decrypt_and_hash(&k_meta, 0, enc_meta)?);
        if meta_bytes.len() != SERVER_META_LEN {
            return Err(MorphError::SilentDrop);
        }
        let meta = ServerMeta::from_bytes(&meta_bytes)?;
        let keys = tr.split_transport();
        Ok((meta, keys))
    }

    /// Verify the single `120 B` `PqResumeResp` datagram and derive fresh post-quantum [`SessionKeys`].
    pub fn finalize(self, resp: &[u8]) -> Result<(ServerMeta, SessionKeys), MorphError> {
        self.try_finalize(resp)
    }
}

/// Fast `O(1)` check whether an incoming wire frame begins with a masked `WIRE_PQ_RESUME_INIT` header.
pub fn is_pq_resume_init_frame(fmask_key: &[u8; 32], frame: &[u8]) -> bool {
    if frame.len() != PQ_RESUME_INIT_LEN {
        return false;
    }
    let mut fnonce = [0u8; 8];
    fnonce.copy_from_slice(&frame[0..8]);
    let mut masked_hdr = [0u8; 8];
    masked_hdr.copy_from_slice(&frame[8..16]);
    let plain_hdr = mask_resume_header(fmask_key, &fnonce, &masked_hdr);
    plain_hdr[0] == WIRE_PQ_RESUME_INIT
}

/// Volatile-RAM-only server authority managing `15-minute` rotating `STEK + ML-KEM-768` subkeys
/// and a bounded `4,096`-slot One-Time-Spend nullifier ring (`Faz S`, `ZeroizeOnDrop`).
pub struct ServerPqResumptionAuthority {
    bundle: ServerPublicBundle,
    current: EphemeralResumeEpoch,
    previous: Option<EphemeralResumeEpoch>,
    next_slot_id: u8,
    nullifier_ring: [[u8; 16]; NULLIFIER_RING_CAP],
    nullifier_used: [bool; NULLIFIER_RING_CAP],
    nullifier_cursor: usize,
}

impl Drop for ServerPqResumptionAuthority {
    fn drop(&mut self) {
        self.nullifier_ring.zeroize();
        self.nullifier_used.zeroize();
    }
}
impl ServerPqResumptionAuthority {
    pub fn new<R: RngCore + CryptoRng>(
        rng: &mut R,
        bundle: ServerPublicBundle,
        now_unix: u64,
    ) -> Result<Self, MorphError> {
        let b15 = ((now_unix / PQ_RESUMPTION_BUCKET_SECS) & 0xFFFF) as u16;
        let current = EphemeralResumeEpoch::generate(rng, 1, b15)?;
        Ok(Self {
            bundle,
            current,
            previous: None,
            next_slot_id: 2,
            nullifier_ring: [[0u8; 16]; NULLIFIER_RING_CAP],
            nullifier_used: [false; NULLIFIER_RING_CAP],
            nullifier_cursor: 0,
        })
    }

    pub fn rotate_if_due<R: RngCore + CryptoRng>(
        &mut self,
        rng: &mut R,
        now_unix: u64,
    ) -> Result<bool, MorphError> {
        let cur_b15 = ((now_unix / PQ_RESUMPTION_BUCKET_SECS) & 0xFFFF) as u16;
        if cur_b15 == self.current.bucket_15m {
            return Ok(false);
        }
        let slot = self.next_slot_id;
        self.next_slot_id = self.next_slot_id.wrapping_add(1).max(1);
        let fresh = EphemeralResumeEpoch::generate(rng, slot, cur_b15)?;
        let old = core::mem::replace(&mut self.current, fresh);
        self.previous = Some(old);
        Ok(true)
    }

    /// Mint an unlinkable one-time [`ClientResumptionGrant`] with zero user/session correlation.
    pub fn mint_grant<R: RngCore + CryptoRng>(
        &mut self,
        rng: &mut R,
        now_unix: u64,
    ) -> Result<ClientResumptionGrant, MorphError> {
        let _ = self.rotate_if_due(rng, now_unix)?;
        let mut nonce16 = [0u8; 16];
        rng.fill_bytes(&mut nonce16);
        let mut seed24 = Zeroizing::new([0u8; 24]);
        rng.fill_bytes(&mut *seed24);
        let (ticket_secret, _nul) = derive_seed_secret_and_nullifier(&seed24);

        let mut pt = Zeroizing::new([0u8; 27]);
        pt[0] = 1;
        pt[1..3].copy_from_slice(&self.current.bucket_15m.to_le_bytes());
        pt[3..27].copy_from_slice(&*seed24);

        let cipher = XChaCha20Poly1305::new((&self.current.stek_key).into());
        let xnonce = expand_ticket_nonce(&nonce16);
        let aad = [self.current.slot_id];
        let tag = cipher
            .encrypt_in_place_detached(&xnonce, &aad, &mut *pt)
            .map_err(|_| MorphError::CryptoFailure)?;

        let mut stek_ticket = [0u8; STEK_TICKET_LEN];
        stek_ticket[0] = self.current.slot_id;
        stek_ticket[1..17].copy_from_slice(&nonce16);
        stek_ticket[17..44].copy_from_slice(&*pt);
        stek_ticket[44..60].copy_from_slice(tag.as_slice());

        let bucket_end = ((now_unix / PQ_RESUMPTION_BUCKET_SECS) + 2) * PQ_RESUMPTION_BUCKET_SECS;
        Ok(ClientResumptionGrant {
            subkey_slot: self.current.slot_id,
            expires_at_unix: bucket_end,
            stek_ticket,
            ticket_secret: *ticket_secret,
            sub_mlkem768_ek: self.current.mlkem768_ek,
        })
    }
    fn check_and_record_nullifier(&mut self, nul: &[u8; 16]) -> Result<(), MorphError> {
        for i in 0..NULLIFIER_RING_CAP {
            if self.nullifier_used[i] && self.nullifier_ring[i].ct_eq(nul).unwrap_u8() == 1 {
                return Err(MorphError::ReplayDetected);
            }
        }
        let slot = self.nullifier_cursor;
        self.nullifier_ring[slot] = *nul;
        self.nullifier_used[slot] = true;
        self.nullifier_cursor = (slot + 1) % NULLIFIER_RING_CAP;
        Ok(())
    }

    /// Authenticate a single `1,212 B` `PqResumeInit` datagram, enforce One-Time-Spend nullifier
    /// anti-replay, allocate `ServerMeta` strictly AFTER both STEK + binder + `ML-KEM-768` succeed,
    /// and emit the single `120 B` `PqResumeResp` datagram + fresh post-quantum [`SessionKeys`].
    pub fn accept_resumption<R, F>(
        &mut self,
        rng: &mut R,
        pkt: &[u8],
        now_unix: u64,
        build_meta: F,
    ) -> Result<(ServerMeta, [u8; PQ_RESUME_RESP_LEN], SessionKeys), MorphError>
    where
        R: RngCore + CryptoRng,
        F: FnOnce() -> Result<ServerMeta, MorphError>,
    {
        if pkt.len() != PQ_RESUME_INIT_LEN {
            return Err(MorphError::SilentDrop);
        }
        let _ = self.rotate_if_due(rng, now_unix)?;

        let mut fnonce = [0u8; 8];
        fnonce.copy_from_slice(&pkt[0..8]);
        let mut masked_hdr = [0u8; 8];
        masked_hdr.copy_from_slice(&pkt[8..16]);
        let fmask_key = Zeroizing::new(self.bundle.fmask_key());
        let plain_hdr = mask_resume_header(&fmask_key, &fnonce, &masked_hdr);
        if plain_hdr[0] != WIRE_PQ_RESUME_INIT {
            return Err(MorphError::SilentDrop);
        }
        let subkey_slot = plain_hdr[1];
        let mut resume_id = [0u8; 6];
        resume_id.copy_from_slice(&plain_hdr[2..8]);

        let mut ec_pk = [0u8; 32];
        ec_pk.copy_from_slice(&pkt[16..48]);
        let mut ct_pq_bytes = [0u8; MLKEM768_CT_LEN];
        ct_pq_bytes.copy_from_slice(&pkt[48..48 + MLKEM768_CT_LEN]);
        let stek_ticket = &pkt[48 + MLKEM768_CT_LEN..48 + MLKEM768_CT_LEN + STEK_TICKET_LEN];
        let received_binder = &pkt[PQ_RESUME_INIT_LEN - 16..];

        let (ticket_secret, nullifier, ss_pq_bytes) = {
            let epoch = if self.current.slot_id == subkey_slot && stek_ticket[0] == subkey_slot {
                &self.current
            } else if let Some(ref prev) = self.previous {
                if prev.slot_id == subkey_slot && stek_ticket[0] == subkey_slot {
                    prev
                } else {
                    return Err(MorphError::SilentDrop);
                }
            } else {
                return Err(MorphError::SilentDrop);
            };

            let mut nonce16 = [0u8; 16];
            nonce16.copy_from_slice(&stek_ticket[1..17]);
            let mut pt = Zeroizing::new([0u8; 27]);
            pt.copy_from_slice(&stek_ticket[17..44]);
            let tag = Tag::from_slice(&stek_ticket[44..60]);
            let cipher = XChaCha20Poly1305::new((&epoch.stek_key).into());
            let xnonce = expand_ticket_nonce(&nonce16);
            if cipher
                .decrypt_in_place_detached(&xnonce, &[epoch.slot_id], &mut *pt, tag)
                .is_err()
                || pt[0] != 1
            {
                return Err(MorphError::SilentDrop);
            }
            let issued_b15 = u16::from_le_bytes([pt[1], pt[2]]);
            let cur_b15 = ((now_unix / PQ_RESUMPTION_BUCKET_SECS) & 0xFFFF) as u16;
            if cur_b15.wrapping_sub(issued_b15) > 2 {
                return Err(MorphError::SilentDrop);
            }
            let mut seed24 = Zeroizing::new([0u8; 24]);
            seed24.copy_from_slice(&pt[3..27]);
            let (tsec, nul) = derive_seed_secret_and_nullifier(&seed24);

            let ct_pq = ml_kem_768::CipherText::try_from_bytes(ct_pq_bytes)
                .map_err(|_| MorphError::SilentDrop)?;
            let ss_pq = epoch
                .mlkem768_dk
                .try_decaps(&ct_pq)
                .map_err(|_| MorphError::SilentDrop)?;
            (tsec, nul, Zeroizing::new(ss_pq.into_bytes()))
        };
        let mut tr = Transcript::new();
        tr.mix_hash(b"morphpq.v1.pq_resumption");
        tr.mix_hash(&self.bundle.to_bytes());
        tr.mix_hash(&plain_hdr);
        tr.mix_hash(&ec_pk);
        tr.mix_hash(&ct_pq_bytes);
        tr.mix_hash(stek_ticket);
        let _k_tick = tr.mix_key(&*ticket_secret);
        let k_binder = tr.mix_key(&*ss_pq_bytes);

        let mut bh = ZeroizingHasher::new_keyed(&k_binder);
        bh.update(&self.bundle.mac1_key());
        bh.update(tr.hash());
        let mut expected_binder = [0u8; 16];
        expected_binder.copy_from_slice(&bh.finalize().as_bytes()[..16]);
        if expected_binder.ct_eq(received_binder).unwrap_u8() != 1 {
            return Err(MorphError::SilentDrop);
        }

        // Enforce One-Time-Spend strictly AFTER binder MAC & ML-KEM-768 decapsulation pass!
        self.check_and_record_nullifier(&nullifier)?;
        let meta = build_meta()?;

        let mut es_seed = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *es_seed);
        let es_sk = X25519Secret::from(*es_seed);
        let es_pk = X25519Public::from(&es_sk).to_bytes();

        let mut resp_fnonce = [0u8; 8];
        rng.fill_bytes(&mut resp_fnonce);
        let mut resp_plain_hdr = [0u8; 8];
        resp_plain_hdr[0] = WIRE_PQ_RESUME_RESP;
        resp_plain_hdr[1] = 0;
        resp_plain_hdr[2..8].copy_from_slice(&resume_id);
        let resp_masked_hdr = mask_resume_header(&fmask_key, &resp_fnonce, &resp_plain_hdr);

        tr.mix_hash(&resp_plain_hdr);
        tr.mix_hash(&es_pk);
        let ss_ee_shared = es_sk.diffie_hellman(&X25519Public::from(ec_pk));
        if !ss_ee_shared.was_contributory() {
            return Err(MorphError::SilentDrop);
        }
        let ss_ee = Zeroizing::new(ss_ee_shared.to_bytes());
        let k_meta = tr.mix_key(&*ss_ee);
        let meta_raw = Zeroizing::new(meta.to_bytes());
        let enc_meta = tr.encrypt_and_hash(&k_meta, 0, &*meta_raw)?;

        let mut resp = [0u8; PQ_RESUME_RESP_LEN];
        resp[0..8].copy_from_slice(&resp_fnonce);
        resp[8..16].copy_from_slice(&resp_masked_hdr);
        resp[16..48].copy_from_slice(&es_pk);
        resp[48..48 + ENC_META_LEN].copy_from_slice(&enc_meta);
        let mac1 = self.bundle.compute_mac1(&resp[..PQ_RESUME_RESP_LEN - 16]);
        resp[PQ_RESUME_RESP_LEN - 16..].copy_from_slice(&mac1);

        let keys = tr.split_transport();
        Ok((meta, resp, keys))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PaddingProfile, StaticServerKeypair};
    use rand_core::OsRng;

    #[test]
    fn faz_s_unlinkable_single_datagram_1212b_pq_resumption_one_time_spend_and_rotation() {
        let mut rng = OsRng;
        let kp = StaticServerKeypair::generate(&mut rng).unwrap();
        let bundle = kp.public_bundle();
        let t0 = 1_800_000_000u64;

        let mut authority = ServerPqResumptionAuthority::new(&mut rng, bundle.clone(), t0).unwrap();
        let grant_raw = authority.mint_grant(&mut rng, t0 + 12).unwrap();

        // Background in-tunnel 2 x 650 B MPQT provisioning reassembles out of order `[1, 0]`.
        let in_band = grant_raw.to_in_band_frames(42);
        assert_eq!(in_band[0].len(), 650);
        let mut asm = ClientTicketGrantAssembler::new();
        assert!(asm.ingest_frame(&in_band[1]).unwrap().is_none());
        let grant = asm.ingest_frame(&in_band[0]).unwrap().unwrap();

        // Rotate authority into next 15-minute epoch: ticket minted in previous 15m window MUST still work!
        assert!(authority.rotate_if_due(&mut rng, t0 + 905).unwrap());

        let (c_res, init_pkt) =
            ClientPqResumption::initiate(&mut rng, bundle.clone(), grant, t0 + 910).unwrap();
        // 1,212 B inner + 19 B Shell 1 QuicV1Mask = 1,231 B <= 1,232 B IPv6 PMTU!
        assert_eq!(init_pkt.len(), 1_212);
        assert!(is_pq_resume_init_frame(&bundle.fmask_key(), &init_pkt));

        let expected_meta = ServerMeta {
            server_session_id: [0xAB; 8],
            assigned_tun_v4: [10, 66, 12, 4],
            assigned_tun_v6: [0xfd, 0x70, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4],
            keepalive_sec: 25,
            active_shell: 1,
            padding_profile: PaddingProfile::Balanced,
            rekey_mb: 512,
        };
        let (_s_meta, resp_pkt, s_keys) = authority
            .accept_resumption(&mut rng, &init_pkt, t0 + 910, || Ok(expected_meta.clone()))
            .unwrap();
        assert_eq!(resp_pkt.len(), 120);

        let (c_meta, c_keys) = c_res.finalize(&resp_pkt).unwrap();
        assert_eq!(c_meta, expected_meta);
        assert_eq!(c_keys.tx_c2s, s_keys.tx_c2s);
        assert_eq!(c_keys.tx_s2c, s_keys.tx_s2c);
        assert_eq!(c_keys.hp_key, s_keys.hp_key);

        // Replaying the exact same PqResumeInit MUST be rejected by One-Time-Spend nullifier ring!
        let replay_err = match authority.accept_resumption(&mut rng, &init_pkt, t0 + 911, || {
            Ok(expected_meta.clone())
        }) {
            Ok(_) => panic!("replayed PqResumeInit must fail One-Time-Spend check"),
            Err(e) => e,
        };
        assert_eq!(replay_err, MorphError::ReplayDetected);
    }
}
