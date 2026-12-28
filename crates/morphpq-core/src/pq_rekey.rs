// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: MIT OR Apache-2.0

//! In-Band Post-Quantum Post-Compromise Security (`PQ-PCS`, `Faz C.1`, `#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! Injects fresh ephemeral `X25519 + ML-KEM-1024` asymmetric entropy into a live [`crate::SessionKeys`]
//! tunnel via `2 x 808 B` (`<= 1,180 B` inner MTU ceiling, `[DISC-16]`) loss-tolerant, order-independent
//! `FRAME_FLAG_PQ_REKEY` (`0x80`) micro-fragments without dropping the tunnel or changing virtual IPs.

use crate::{
    MorphError, ZeroizingHasher, MLKEM1024_CT_LEN, MLKEM1024_PK_LEN, X25519_KEY_LEN,
};
use alloc::vec::Vec;
use fips203::ml_kem_1024;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use rand_core::{CryptoRng, RngCore};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const PQ_REKEY_KIND_INIT: u8 = 0xA1;
pub const PQ_REKEY_KIND_RESP: u8 = 0xA2;
pub const PQ_REKEY_FRAG_COUNT: usize = 2;
pub const PQ_REKEY_HDR_LEN: usize = 8;
pub const PQ_REKEY_BLOB_LEN: usize = X25519_KEY_LEN + MLKEM1024_PK_LEN; // 1,600 B (PK == CT == 1,568 B)
pub const PQ_REKEY_CHUNK_LEN: usize = PQ_REKEY_BLOB_LEN / PQ_REKEY_FRAG_COUNT; // 800 B
pub const PQ_REKEY_FRAME_LEN: usize = PQ_REKEY_HDR_LEN + PQ_REKEY_CHUNK_LEN; // 808 B <= 1,180 B

const _: () = assert!(MLKEM1024_PK_LEN == MLKEM1024_CT_LEN);
const _: () = assert!(PQ_REKEY_BLOB_LEN == PQ_REKEY_CHUNK_LEN * PQ_REKEY_FRAG_COUNT);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PqRekeyFragHeader {
    pub kind: u8,
    pub frag_idx: u8,
    pub rekey_id: u32,
}

pub fn split_pq_rekey_blob(kind: u8, rekey_id: u32, blob: &[u8; PQ_REKEY_BLOB_LEN]) -> [Vec<u8>; 2] {
    let build = |idx: u8, slice: &[u8]| {
        let mut out = Vec::with_capacity(PQ_REKEY_FRAME_LEN);
        out.push(kind);
        out.push(idx);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&rekey_id.to_le_bytes());
        out.extend_from_slice(slice);
        out
    };
    [
        build(0, &blob[..PQ_REKEY_CHUNK_LEN]),
        build(1, &blob[PQ_REKEY_CHUNK_LEN..]),
    ]
}

pub fn parse_pq_rekey_frag(frame: &[u8]) -> Result<(PqRekeyFragHeader, &[u8]), MorphError> {
    if frame.len() != PQ_REKEY_FRAME_LEN {
        return Err(MorphError::SilentDrop);
    }
    let kind = frame[0];
    let frag_idx = frame[1];
    let reserved = u16::from_le_bytes([frame[2], frame[3]]);
    let rekey_id = u32::from_le_bytes([frame[4], frame[5], frame[6], frame[7]]);
    if !matches!(kind, PQ_REKEY_KIND_INIT | PQ_REKEY_KIND_RESP)
        || frag_idx >= (PQ_REKEY_FRAG_COUNT as u8)
        || reserved != 0
        || rekey_id == 0
    {
        return Err(MorphError::SilentDrop);
    }
    Ok((
        PqRekeyFragHeader {
            kind,
            frag_idx,
            rekey_id,
        },
        &frame[PQ_REKEY_HDR_LEN..],
    ))
}

/// Client-side ephemeral `X25519 + ML-KEM-1024` state for an active in-band `PQ-PCS` exchange.
pub struct ClientPqRekey {
    rekey_id: u32,
    ec_sk: X25519Secret,
    pq_dk: ml_kem_1024::DecapsKey,
    init_blob: Zeroizing<[u8; PQ_REKEY_BLOB_LEN]>,
    rx_mask: u8,
    rx_blob: Zeroizing<[u8; PQ_REKEY_BLOB_LEN]>,
}

impl Drop for ClientPqRekey {
    fn drop(&mut self) {
        self.rx_mask.zeroize();
    }
}

impl ClientPqRekey {
    pub fn initiate<R: RngCore + CryptoRng>(
        rng: &mut R,
        rekey_id: u32,
    ) -> Result<(Self, [Vec<u8>; 2]), MorphError> {
        if rekey_id == 0 {
            return Err(MorphError::InvalidKey);
        }
        let mut ec_bytes = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *ec_bytes);
        let ec_sk = X25519Secret::from(*ec_bytes);
        let ec_pk = X25519Public::from(&ec_sk).to_bytes();

        let (pq_ek, pq_dk) =
            ml_kem_1024::KG::try_keygen_with_rng(rng).map_err(|_| MorphError::CryptoFailure)?;
        let pq_pk_bytes = Zeroizing::new(pq_ek.into_bytes());

        let mut init_blob = Zeroizing::new([0u8; PQ_REKEY_BLOB_LEN]);
        init_blob[..X25519_KEY_LEN].copy_from_slice(&ec_pk);
        init_blob[X25519_KEY_LEN..].copy_from_slice(&*pq_pk_bytes);
        let frags = split_pq_rekey_blob(PQ_REKEY_KIND_INIT, rekey_id, &init_blob);

        Ok((
            Self {
                rekey_id,
                ec_sk,
                pq_dk,
                init_blob,
                rx_mask: 0,
                rx_blob: Zeroizing::new([0u8; PQ_REKEY_BLOB_LEN]),
            },
            frags,
        ))
    }

    pub const fn rekey_id(&self) -> u32 {
        self.rekey_id
    }

    /// Feed an authenticated `PQ_REKEY_KIND_RESP` micro-fragment (`[0,1]` or `[1,0]`).
    /// Returns `Ok(Some((ss_hybrid, transcript_bind)))` once both fragments arrive and decapsulate.
    #[allow(clippy::type_complexity)]
    pub fn ingest_resp_frag(
        &mut self,
        frame: &[u8],
    ) -> Result<Option<(Zeroizing<[u8; 64]>, [u8; 32])>, MorphError> {
        let (hdr, chunk) = parse_pq_rekey_frag(frame)?;
        if hdr.kind != PQ_REKEY_KIND_RESP || hdr.rekey_id != self.rekey_id {
            return Err(MorphError::SilentDrop);
        }
        let offset = usize::from(hdr.frag_idx) * PQ_REKEY_CHUNK_LEN;
        self.rx_blob[offset..offset + PQ_REKEY_CHUNK_LEN].copy_from_slice(chunk);
        self.rx_mask |= 1u8 << hdr.frag_idx;
        if self.rx_mask != 0x03 {
            return Ok(None);
        }

        let mut s_ec_pk = [0u8; X25519_KEY_LEN];
        s_ec_pk.copy_from_slice(&self.rx_blob[..X25519_KEY_LEN]);
        let ss_ec_shared = self.ec_sk.diffie_hellman(&X25519Public::from(s_ec_pk));
        if !ss_ec_shared.was_contributory() {
            self.rx_mask = 0;
            return Err(MorphError::SilentDrop);
        }
        let mut ct_bytes = [0u8; MLKEM1024_CT_LEN];
        ct_bytes.copy_from_slice(&self.rx_blob[X25519_KEY_LEN..]);
        let ct = ml_kem_1024::CipherText::try_from_bytes(ct_bytes).map_err(|_| {
            self.rx_mask = 0;
            MorphError::SilentDrop
        })?;
        let ss_pq = self.pq_dk.try_decaps(&ct).map_err(|_| {
            self.rx_mask = 0;
            MorphError::SilentDrop
        })?;
        let ss_pq_bytes = Zeroizing::new(ss_pq.into_bytes());

        let mut ss_hybrid = Zeroizing::new([0u8; 64]);
        ss_hybrid[..32].copy_from_slice(ss_ec_shared.as_bytes());
        ss_hybrid[32..64].copy_from_slice(&*ss_pq_bytes);
        let bind = compute_pq_rekey_transcript_bind(self.rekey_id, &self.init_blob, &self.rx_blob);
        Ok(Some((ss_hybrid, bind)))
    }
}

/// Bounded single-slot server-side `PQ-PCS` responder (`[DISC-17]`):
/// Reassembles out-of-order `[0,1]` / `[1,0]` `PQ_REKEY_KIND_INIT` micro-fragments (`1,600 B`),
/// enforces strictly monotonic `rekey_id > last_completed_id`, encapsulates fresh `X25519 + ML-KEM-1024`,
/// and produces `[resp_frag_0, resp_frag_1]` (`2 x 808 B`) + `(rekey_id, ss_hybrid, transcript_bind)`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ServerPqRekeyResponder {
    last_completed_id: u32,
    staging_id: u32,
    staging_mask: u8,
    staging_blob: Zeroizing<[u8; PQ_REKEY_BLOB_LEN]>,
}

impl Default for ServerPqRekeyResponder {
    fn default() -> Self {
        Self::new()
    }
}

pub type PqRekeyServerOutcome = (u32, [Vec<u8>; 2], Zeroizing<[u8; 64]>, [u8; 32]);

impl ServerPqRekeyResponder {
    pub fn new() -> Self {
        Self {
            last_completed_id: 0,
            staging_id: 0,
            staging_mask: 0,
            staging_blob: Zeroizing::new([0u8; PQ_REKEY_BLOB_LEN]),
        }
    }

    pub const fn last_completed_id(&self) -> u32 {
        self.last_completed_id
    }

    pub fn ingest_init_frag<R: RngCore + CryptoRng>(
        &mut self,
        rng: &mut R,
        frame: &[u8],
    ) -> Result<Option<PqRekeyServerOutcome>, MorphError> {
        let (hdr, chunk) = parse_pq_rekey_frag(frame)?;
        if hdr.kind != PQ_REKEY_KIND_INIT || hdr.rekey_id <= self.last_completed_id {
            return Err(MorphError::SilentDrop);
        }
        if hdr.rekey_id != self.staging_id {
            if hdr.rekey_id < self.staging_id {
                return Err(MorphError::SilentDrop);
            }
            self.staging_id = hdr.rekey_id;
            self.staging_mask = 0;
            self.staging_blob.zeroize();
        }
        let offset = usize::from(hdr.frag_idx) * PQ_REKEY_CHUNK_LEN;
        self.staging_blob[offset..offset + PQ_REKEY_CHUNK_LEN].copy_from_slice(chunk);
        self.staging_mask |= 1u8 << hdr.frag_idx;
        if self.staging_mask != 0x03 {
            return Ok(None);
        }

        let mut c_ec_pk = [0u8; X25519_KEY_LEN];
        c_ec_pk.copy_from_slice(&self.staging_blob[..X25519_KEY_LEN]);
        let mut c_pq_pk_bytes = [0u8; MLKEM1024_PK_LEN];
        c_pq_pk_bytes.copy_from_slice(&self.staging_blob[X25519_KEY_LEN..]);
        let c_pq_ek = ml_kem_1024::EncapsKey::try_from_bytes(c_pq_pk_bytes).map_err(|_| {
            self.staging_mask = 0;
            MorphError::SilentDrop
        })?;

        let mut s_ec_bytes = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *s_ec_bytes);
        let s_ec_sk = X25519Secret::from(*s_ec_bytes);
        let s_ec_pk = X25519Public::from(&s_ec_sk).to_bytes();
        let ss_ec_shared = s_ec_sk.diffie_hellman(&X25519Public::from(c_ec_pk));
        if !ss_ec_shared.was_contributory() {
            self.staging_mask = 0;
            return Err(MorphError::SilentDrop);
        }

        let (ss_pq, ct_pq) = c_pq_ek
            .try_encaps_with_rng(rng)
            .map_err(|_| MorphError::CryptoFailure)?;
        let ss_pq_bytes = Zeroizing::new(ss_pq.into_bytes());
        let ct_pq_bytes = ct_pq.into_bytes();

        let mut resp_blob = Zeroizing::new([0u8; PQ_REKEY_BLOB_LEN]);
        resp_blob[..X25519_KEY_LEN].copy_from_slice(&s_ec_pk);
        resp_blob[X25519_KEY_LEN..].copy_from_slice(&ct_pq_bytes);

        let bind = compute_pq_rekey_transcript_bind(hdr.rekey_id, &self.staging_blob, &resp_blob);
        let resp_frags = split_pq_rekey_blob(PQ_REKEY_KIND_RESP, hdr.rekey_id, &resp_blob);

        let mut ss_hybrid = Zeroizing::new([0u8; 64]);
        ss_hybrid[..32].copy_from_slice(ss_ec_shared.as_bytes());
        ss_hybrid[32..64].copy_from_slice(&*ss_pq_bytes);

        self.last_completed_id = hdr.rekey_id;
        self.staging_id = 0;
        self.staging_mask = 0;
        self.staging_blob.zeroize();

        Ok(Some((hdr.rekey_id, resp_frags, ss_hybrid, bind)))
    }
}

#[cfg(test)]
#[allow(clippy::items_after_test_module)]
mod tests {
    use super::*;
    use crate::{Transcript, MTU_SAFE_PAD_CEILING};
    use rand_core::OsRng;

    #[test]
    fn pq_rekey_out_of_order_heals_compromised_session_keys_and_rejects_replay() {
        let mut rng = OsRng;
        let tr = Transcript::new();
        let mut c_keys = tr.split_transport();
        let mut s_keys = tr.split_transport();
        let mut leaked_attacker_copy = tr.split_transport();

        let (mut c_rekey, init_frags) = ClientPqRekey::initiate(&mut rng, 1).unwrap();
        assert_eq!(init_frags[0].len(), PQ_REKEY_FRAME_LEN);
        assert_eq!(init_frags[1].len(), PQ_REKEY_FRAME_LEN);
        const { assert!(PQ_REKEY_FRAME_LEN <= MTU_SAFE_PAD_CEILING) };

        // Deliver Init fragments out-of-order [1, 0] to server responder:
        let mut s_resp = ServerPqRekeyResponder::new();
        assert!(s_resp.ingest_init_frag(&mut rng, &init_frags[1]).unwrap().is_none());
        let (rid, resp_frags, s_ss, s_bind) = s_resp
            .ingest_init_frag(&mut rng, &init_frags[0])
            .unwrap()
            .expect("reassembled Init");
        assert_eq!(rid, 1);

        // Replaying rekey_id <= 1 MUST fail closed:
        assert!(s_resp.ingest_init_frag(&mut rng, &init_frags[0]).is_err());

        // Deliver Resp fragments out-of-order [1, 0] to client initiator:
        assert!(c_rekey.ingest_resp_frag(&resp_frags[1]).unwrap().is_none());
        let (c_ss, c_bind) = c_rekey
            .ingest_resp_frag(&resp_frags[0])
            .unwrap()
            .expect("reassembled Resp");
        assert_eq!(*c_ss, *s_ss);
        assert_eq!(c_bind, s_bind);

        c_keys.inject_pq_rekey(1, &c_ss, &c_bind);
        s_keys.inject_pq_rekey(1, &s_ss, &s_bind);
        leaked_attacker_copy.ratchet_forward();

        assert_eq!(c_keys.tx_c2s, s_keys.tx_c2s);
        assert_eq!(c_keys.tx_s2c, s_keys.tx_s2c);
        assert_eq!(c_keys.rotating_sid(42), s_keys.rotating_sid(42));
        // Post-Compromise Security proof: attacker with full leaked epoch-0 SessionKeys
        // cannot derive any of the healed epoch-1 keys or rotating_sid!
        assert_ne!(c_keys.tx_c2s, leaked_attacker_copy.tx_c2s);
        assert_ne!(c_keys.rotating_sid(42), leaked_attacker_copy.rotating_sid(42));
    }
}

pub fn compute_pq_rekey_transcript_bind(
    rekey_id: u32,
    init_blob: &[u8; PQ_REKEY_BLOB_LEN],
    resp_blob: &[u8; PQ_REKEY_BLOB_LEN],
) -> [u8; 32] {
    let mut h = ZeroizingHasher::new();
    h.update(b"morphpq.v1.pq_pcs.bind");
    h.update(&rekey_id.to_le_bytes());
    h.update(init_blob);
    h.update(resp_blob);
    *h.finalize().as_bytes()
}
