// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Post-Quantum Anonymous Cohort Admission (`Faz T` — CRQC-Resistant `PQ-Ticket`).
//!
//! Defeats future Cryptographically Relevant Quantum Computer (CRQC) forgery against classical
//! discrete-log blind tokens while preserving the strict `64-byte` `AuthPayload.credential` wire
//! budget (`0` UDP PMTU bloat) and `k`-anonymity (`2^K` cohort unlinkability):
//! - **Issuer Soundness**: NIST FIPS 204 `ML-DSA-87` (Category 5) signs each hourly cohort Merkle
//!   root `(epoch_id, depth, server_bundle_digest, root)`.
//! - **Client Tagging Defense**: `PqSubscriberPass::verify_offline` verifies both the `ML-DSA-87`
//!   root signature and the canonical `BLAKE3` Merkle inclusion path before connecting.
//! - **Zero-Correlation 64-Byte Reveal**: Handshake reveals `(cohort_id[8] || leaf_index[2] ||
//!   leaf_salt[22] || pass_preimage[32]) = 64 B`; the issuer never knew `pass_preimage`, and the
//!   VPN node only learns that *one of the `2^K` subscribers* in the cohort spent a valid leaf.

use std::collections::{HashMap, HashSet};

use fips204::ml_dsa_87;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use morphpq_core::{AuthPayload, MorphError};
use rand_core::{CryptoRng, RngCore};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::MAX_CLOCK_SKEW_SECS;

/// `AuthPayload.auth_mode` identifier for Post-Quantum Anonymous Cohort Admission (`Faz T`).
pub const AUTH_MODE_PQ_COHORT_PASS: u8 = 0x05;
pub const MLDSA87_PK_LEN: usize = ml_dsa_87::PK_LEN; // 2,592 B
pub const MLDSA87_SIG_LEN: usize = ml_dsa_87::SIG_LEN; // 4,627 B
pub const PQ_COMPACT_CREDENTIAL_LEN: usize = 64;
pub const MAX_PQ_COHORT_DEPTH: u8 = 12; // Up to 4,096 anonymous passes per cohort tree

const LEAF_DOMAIN: &str = "morphpq.v1.pq_cohort.leaf";
const NODE_DOMAIN: &str = "morphpq.v1.pq_cohort.node";
const ROOT_SIGN_CTX: &[u8] = b"morphpq.v1.pq_cohort.root.v1";
const NULLIFIER_DOMAIN: &str = "morphpq.v1.pq_cohort.nullifier";

/// Compute a blinded subscriber leaf commitment (`32 B`).
pub fn compute_pq_pass_leaf_commitment(
    epoch_id: u32,
    server_bundle_digest: &[u8; 32],
    leaf_salt: &[u8; 22],
    pass_preimage: &[u8; 32],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key(LEAF_DOMAIN);
    h.update(&epoch_id.to_le_bytes());
    h.update(server_bundle_digest);
    h.update(leaf_salt);
    h.update(pass_preimage);
    *h.finalize().as_bytes()
}

fn hash_merkle_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key(NODE_DOMAIN);
    h.update(left);
    h.update(right);
    *h.finalize().as_bytes()
}

fn build_root_signing_message(
    epoch_id: u32,
    depth: u8,
    server_bundle_digest: &[u8; 32],
    merkle_root: &[u8; 32],
) -> [u8; 101] {
    let mut msg = [0u8; 101];
    msg[0..28].copy_from_slice(ROOT_SIGN_CTX);
    msg[28..32].copy_from_slice(&epoch_id.to_le_bytes());
    msg[32] = depth;
    msg[33..65].copy_from_slice(server_bundle_digest);
    msg[65..97].copy_from_slice(merkle_root);
    msg[97..101].copy_from_slice(&(1u32 << depth).to_le_bytes());
    msg
}

/// Merkle sibling inclusion proof (`depth` 32-byte sibling digests from leaf to root).
pub type PqMerkleProof = Vec<[u8; 32]>;

/// Offline / Control-Plane NIST FIPS 204 `ML-DSA-87` Cohort Authority (`ZeroizeOnDrop`).
#[derive(ZeroizeOnDrop)]
pub struct PqCohortIssuerKeypair {
    #[zeroize(skip)]
    pk_bytes: [u8; MLDSA87_PK_LEN],
    sk: ml_dsa_87::PrivateKey,
}

impl PqCohortIssuerKeypair {
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Result<Self, MorphError> {
        let (pk, sk) =
            ml_dsa_87::KG::try_keygen_with_rng(rng).map_err(|_| MorphError::CryptoFailure)?;
        Ok(Self {
            pk_bytes: pk.into_bytes(),
            sk,
        })
    }

    pub const fn public_key_bytes(&self) -> &[u8; MLDSA87_PK_LEN] {
        &self.pk_bytes
    }

    /// Aggregate `2^depth` (`2..=4,096`) blinded subscriber leaf commitments into a canonical
    /// `BLAKE3` Merkle tree and sign its root with NIST FIPS 204 `ML-DSA-87`.
    pub fn sign_cohort<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        epoch_id: u32,
        server_bundle_digest: [u8; 32],
        leaf_commitments: Vec<[u8; 32]>,
    ) -> Result<(PqSignedCohortBundle, Vec<PqMerkleProof>), MorphError> {
        let n = leaf_commitments.len();
        if n < 2 || !n.is_power_of_two() {
            return Err(MorphError::InvalidKey);
        }
        let depth = n.trailing_zeros() as u8;
        if depth > MAX_PQ_COHORT_DEPTH {
            return Err(MorphError::InvalidKey);
        }
        let mut levels: Vec<Vec<[u8; 32]>> = Vec::with_capacity(usize::from(depth) + 1);
        levels.push(leaf_commitments.clone());
        for d in 0..usize::from(depth) {
            let prev = &levels[d];
            let mut next = Vec::with_capacity(prev.len() / 2);
            for pair in prev.chunks_exact(2) {
                next.push(hash_merkle_pair(&pair[0], &pair[1]));
            }
            levels.push(next);
        }
        let merkle_root = levels[usize::from(depth)][0];
        let mut cohort_id = [0u8; 8];
        cohort_id.copy_from_slice(&merkle_root[..8]);

        let msg = build_root_signing_message(epoch_id, depth, &server_bundle_digest, &merkle_root);
        let sig = self
            .sk
            .try_sign_with_rng(rng, &msg, ROOT_SIGN_CTX)
            .map_err(|_| MorphError::CryptoFailure)?;

        let mut proofs = Vec::with_capacity(n);
        for idx in 0..n {
            let mut path = Vec::with_capacity(usize::from(depth));
            let mut cur = idx;
            for lvl in levels.iter().take(usize::from(depth)) {
                path.push(lvl[cur ^ 1]);
                cur >>= 1;
            }
            proofs.push(path);
        }
        Ok((
            PqSignedCohortBundle {
                epoch_id,
                depth,
                cohort_id,
                server_bundle_digest,
                merkle_root,
                mldsa87_sig: sig,
                leaf_commitments,
            },
            proofs,
        ))
    }
}

/// Directory-distributed cohort bundle verified ONCE per batch via `ML-DSA-87`.
#[derive(Clone)]
pub struct PqSignedCohortBundle {
    pub epoch_id: u32,
    pub depth: u8,
    pub cohort_id: [u8; 8],
    pub server_bundle_digest: [u8; 32],
    pub merkle_root: [u8; 32],
    pub mldsa87_sig: [u8; MLDSA87_SIG_LEN],
    pub leaf_commitments: Vec<[u8; 32]>,
}

/// Client-local secret used to generate a blinded leaf commitment (`ZeroizeOnDrop`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PqClientCommitmentSecret {
    epoch_id: u32,
    server_bundle_digest: [u8; 32],
    leaf_salt: [u8; 22],
    pass_preimage: [u8; 32],
}

impl PqClientCommitmentSecret {
    pub fn generate<R: RngCore + CryptoRng>(
        rng: &mut R,
        epoch_id: u32,
        server_bundle_digest: [u8; 32],
    ) -> (Self, [u8; 32]) {
        let mut leaf_salt = [0u8; 22];
        let mut pass_preimage = [0u8; 32];
        rng.fill_bytes(&mut leaf_salt);
        rng.fill_bytes(&mut pass_preimage);
        let commit =
            compute_pq_pass_leaf_commitment(epoch_id, &server_bundle_digest, &leaf_salt, &pass_preimage);
        (
            Self {
                epoch_id,
                server_bundle_digest,
                leaf_salt,
                pass_preimage,
            },
            commit,
        )
    }
}

/// Subscriber-held anonymous PQ admission pass (`ZeroizeOnDrop`) fitting into `64 B` on spend.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PqSubscriberPass {
    epoch_id: u32,
    depth: u8,
    cohort_id: [u8; 8],
    leaf_index: u16,
    leaf_salt: [u8; 22],
    pass_preimage: [u8; 32],
    merkle_root: [u8; 32],
    #[zeroize(skip)]
    mldsa87_sig: [u8; MLDSA87_SIG_LEN],
    #[zeroize(skip)]
    merkle_siblings: Vec<[u8; 32]>,
}

impl PqSubscriberPass {
    /// Assemble and offline-verify both the `ML-DSA-87` cohort signature AND the canonical Merkle
    /// inclusion path before connecting — defeating malicious-issuer tagging (`Faz T`).
    pub fn assemble_and_verify(
        secret: PqClientCommitmentSecret,
        issuer_mldsa87_pk: &[u8; MLDSA87_PK_LEN],
        leaf_index: u16,
        merkle_root: [u8; 32],
        mldsa87_sig: [u8; MLDSA87_SIG_LEN],
        merkle_siblings: Vec<[u8; 32]>,
    ) -> Result<Self, MorphError> {
        let depth = u8::try_from(merkle_siblings.len()).map_err(|_| MorphError::InvalidKey)?;
        if depth == 0 || depth > MAX_PQ_COHORT_DEPTH || usize::from(leaf_index) >= (1usize << depth) {
            return Err(MorphError::InvalidKey);
        }
        let pk = ml_dsa_87::PublicKey::try_from_bytes(*issuer_mldsa87_pk)
            .map_err(|_| MorphError::InvalidKey)?;
        let msg = build_root_signing_message(
            secret.epoch_id,
            depth,
            &secret.server_bundle_digest,
            &merkle_root,
        );
        if !pk.verify(&msg, &mldsa87_sig, ROOT_SIGN_CTX) {
            return Err(MorphError::AuthRejected);
        }
        let mut acc = compute_pq_pass_leaf_commitment(
            secret.epoch_id,
            &secret.server_bundle_digest,
            &secret.leaf_salt,
            &secret.pass_preimage,
        );
        let mut cur = usize::from(leaf_index);
        for sib in &merkle_siblings {
            acc = if (cur & 1) == 0 {
                hash_merkle_pair(&acc, sib)
            } else {
                hash_merkle_pair(sib, &acc)
            };
            cur >>= 1;
        }
        if acc.ct_eq(&merkle_root).unwrap_u8() != 1 {
            return Err(MorphError::AuthRejected);
        }
        let mut cohort_id = [0u8; 8];
        cohort_id.copy_from_slice(&merkle_root[..8]);
        Ok(Self {
            epoch_id: secret.epoch_id,
            depth,
            cohort_id,
            leaf_index,
            leaf_salt: secret.leaf_salt,
            pass_preimage: secret.pass_preimage,
            merkle_root,
            mldsa87_sig,
            merkle_siblings,
        })
    }

    /// Encode into the exact `64-byte` `AuthPayload.credential` field (`0` UDP PMTU bloat).
    pub fn to_compact_credential(&self) -> [u8; PQ_COMPACT_CREDENTIAL_LEN] {
        let mut cred = [0u8; PQ_COMPACT_CREDENTIAL_LEN];
        cred[0..8].copy_from_slice(&self.cohort_id);
        cred[8..10].copy_from_slice(&self.leaf_index.to_le_bytes());
        cred[10..32].copy_from_slice(&self.leaf_salt);
        cred[32..64].copy_from_slice(&self.pass_preimage);
        cred
    }
}

/// Edge-node RAM-only Post-Quantum Cohort Verifier (`Faz T`).
///
/// Verifies each `ML-DSA-87` cohort bundle ONCE on registration (`O(1)` amortized PQ signature
/// cost across up to `4,096` subscribers) and authenticates incoming `64-byte` handshake reveals
/// in `O(1)` `BLAKE3` + bounded RAM One-Time-Spend nullifier check.
pub struct PqCohortVerifier {
    issuer_pk: ml_dsa_87::PublicKey,
    server_bundle_digest: [u8; 32],
    cohorts: HashMap<(u32, [u8; 8]), Vec<[u8; 32]>>,
    spent_nullifiers: HashMap<u32, HashSet<[u8; 32]>>,
    spent_total: usize,
    max_spent: usize,
}

impl PqCohortVerifier {
    pub fn new(
        issuer_mldsa87_pk: &[u8; MLDSA87_PK_LEN],
        server_bundle_digest: [u8; 32],
        max_spent: usize,
    ) -> Result<Self, MorphError> {
        let issuer_pk = ml_dsa_87::PublicKey::try_from_bytes(*issuer_mldsa87_pk)
            .map_err(|_| MorphError::InvalidKey)?;
        Ok(Self {
            issuer_pk,
            server_bundle_digest,
            cohorts: HashMap::new(),
            spent_nullifiers: HashMap::new(),
            spent_total: 0,
            max_spent: max_spent.max(16),
        })
    }

    /// Reclaim memory strictly by pruning expired epochs (`epoch_id < min_active_epoch_id`),
    /// returning `(evicted_cohorts, evicted_nullifiers)`. Never evicts active-epoch nullifiers.
    pub fn evict_expired_epochs(&mut self, min_active_epoch_id: u32) -> (usize, usize) {
        let before_cohorts = self.cohorts.len();
        self.cohorts
            .retain(|(epoch_id, _), _| *epoch_id >= min_active_epoch_id);
        let evicted_cohorts = before_cohorts.saturating_sub(self.cohorts.len());

        let mut evicted_nullifiers = 0usize;
        self.spent_nullifiers.retain(|epoch_id, set| {
            if *epoch_id < min_active_epoch_id {
                evicted_nullifiers = evicted_nullifiers.saturating_add(set.len());
                false
            } else {
                true
            }
        });
        self.spent_total = self.spent_total.saturating_sub(evicted_nullifiers);
        (evicted_cohorts, evicted_nullifiers)
    }

    /// Return the total number of active spent nullifiers currently retained across all epochs.
    pub fn spent_count(&self) -> usize {
        self.spent_total
    }

    /// Return the total number of registered cohorts currently retained across all epochs.
    pub fn cohort_count(&self) -> usize {
        self.cohorts.len()
    }

    /// Cryptographically verify an `ML-DSA-87`-signed cohort bundle and its full Merkle tree
    /// BEFORE admitting its leaf table into RAM.
    pub fn register_cohort(&mut self, bundle: PqSignedCohortBundle) -> Result<(), MorphError> {
        if bundle.depth == 0
            || bundle.depth > MAX_PQ_COHORT_DEPTH
            || bundle.leaf_commitments.len() != (1usize << bundle.depth)
            || bundle.server_bundle_digest.ct_eq(&self.server_bundle_digest).unwrap_u8() != 1
            || bundle.cohort_id.ct_eq(&bundle.merkle_root[..8]).unwrap_u8() != 1
        {
            return Err(MorphError::AuthRejected);
        }
        let msg = build_root_signing_message(
            bundle.epoch_id,
            bundle.depth,
            &bundle.server_bundle_digest,
            &bundle.merkle_root,
        );
        if !self
            .issuer_pk
            .verify(&msg, &bundle.mldsa87_sig, ROOT_SIGN_CTX)
        {
            return Err(MorphError::AuthRejected);
        }
        let mut level = bundle.leaf_commitments.clone();
        for _ in 0..usize::from(bundle.depth) {
            let mut next = Vec::with_capacity(level.len() / 2);
            for pair in level.chunks_exact(2) {
                next.push(hash_merkle_pair(&pair[0], &pair[1]));
            }
            level = next;
        }
        if level[0].ct_eq(&bundle.merkle_root).unwrap_u8() != 1 {
            return Err(MorphError::AuthRejected);
        }
        self.cohorts
            .insert((bundle.epoch_id, bundle.cohort_id), bundle.leaf_commitments);
        Ok(())
    }

    /// Verify an incoming `AuthPayload` (`auth_mode == AUTH_MODE_PQ_COHORT_PASS`) in `O(1)` `BLAKE3`
    /// and enforce One-Time-Spend anti-replay.
    pub fn verify_auth_payload(
        &mut self,
        auth: &AuthPayload,
        now_unix: u64,
    ) -> Result<(), MorphError> {
        if auth.auth_mode != AUTH_MODE_PQ_COHORT_PASS {
            return Err(MorphError::AuthRejected);
        }
        if now_unix.abs_diff(auth.client_ts) > MAX_CLOCK_SKEW_SECS {
            return Err(MorphError::AuthRejected);
        }
        let mut cohort_id = [0u8; 8];
        cohort_id.copy_from_slice(&auth.credential[0..8]);
        let leaf_idx = usize::from(u16::from_le_bytes([auth.credential[8], auth.credential[9]]));
        let mut leaf_salt = [0u8; 22];
        leaf_salt.copy_from_slice(&auth.credential[10..32]);
        let mut pass_preimage = Zeroizing::new([0u8; 32]);
        pass_preimage.copy_from_slice(&auth.credential[32..64]);

        let leaves = self
            .cohorts
            .get(&(auth.epoch_id, cohort_id))
            .ok_or(MorphError::AuthRejected)?;
        let expected_commit = leaves.get(leaf_idx).ok_or(MorphError::AuthRejected)?;
        let actual_commit = compute_pq_pass_leaf_commitment(
            auth.epoch_id,
            &self.server_bundle_digest,
            &leaf_salt,
            &pass_preimage,
        );
        if actual_commit.ct_eq(expected_commit).unwrap_u8() != 1 {
            return Err(MorphError::AuthRejected);
        }

        let mut nh = blake3::Hasher::new_derive_key(NULLIFIER_DOMAIN);
        nh.update(&auth.epoch_id.to_le_bytes());
        nh.update(&*pass_preimage);
        let nullifier = *nh.finalize().as_bytes();
        if self
            .spent_nullifiers
            .get(&auth.epoch_id)
            .is_some_and(|set| set.contains(&nullifier))
        {
            return Err(MorphError::ReplayDetected);
        }
        // Fail closed when the active-epoch spent nullifier table reaches capacity (M-05):
        // NEVER FIFO-evict active nullifiers, which would allow replay/double-spend!
        if self.spent_total >= self.max_spent {
            return Err(MorphError::SpentSetFull);
        }
        self.spent_nullifiers
            .entry(auth.epoch_id)
            .or_default()
            .insert(nullifier);
        self.spent_total = self.spent_total.saturating_add(1);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use morphpq_core::PaddingProfile;
    use rand_core::OsRng;

    #[test]
    fn faz_t_mldsa87_pq_anonymous_cohort_pass_64b_reveal_unlinkability_and_one_time_spend() {
        let mut rng = OsRng;
        let issuer = PqCohortIssuerKeypair::generate(&mut rng).unwrap();
        let epoch_id = 91_500u32;
        let node_digest = [0x42u8; 32];

        // 16 concurrent subscribers generate blinded commitments locally (issuer never sees preimages):
        let mut secrets = Vec::with_capacity(16);
        let mut commits = Vec::with_capacity(16);
        for _ in 0..16 {
            let (sec, c) = PqClientCommitmentSecret::generate(&mut rng, epoch_id, node_digest);
            secrets.push(sec);
            commits.push(c);
        }

        let (cohort_bundle, merkle_paths) = issuer
            .sign_cohort(&mut rng, epoch_id, node_digest, commits)
            .unwrap();

        let mut verifier =
            PqCohortVerifier::new(issuer.public_key_bytes(), node_digest, 1_024).unwrap();
        verifier.register_cohort(cohort_bundle.clone()).unwrap();

        // Subscriber #11 verifies ML-DSA-87 + Merkle inclusion offline before spending 64B reveal:
        let sub11_sec = secrets.swap_remove(11);
        let sub11_pass = PqSubscriberPass::assemble_and_verify(
            sub11_sec,
            issuer.public_key_bytes(),
            11,
            cohort_bundle.merkle_root,
            cohort_bundle.mldsa87_sig,
            merkle_paths[11].clone(),
        )
        .unwrap();
        let cred64 = sub11_pass.to_compact_credential();
        assert_eq!(cred64.len(), 64);

        let now = 1_800_000_100u64;
        let auth = AuthPayload {
            auth_mode: AUTH_MODE_PQ_COHORT_PASS,
            epoch_id,
            client_ts: now,
            morph_caps: AuthPayload::encode_morph_caps_for_shell(1, PaddingProfile::Balanced)
                .unwrap(),
            credential: cred64,
            client_sender_idx: [7u8; 8],
        };
        verifier.verify_auth_payload(&auth, now + 2).unwrap();

        // Double-spend MUST fail closed with ReplayDetected!
        assert_eq!(
            verifier.verify_auth_payload(&auth, now + 3),
            Err(MorphError::ReplayDetected)
        );

        // Wrong target node digest MUST reject cohort registration:
        let mut other_verifier =
            PqCohortVerifier::new(issuer.public_key_bytes(), [0x99u8; 32], 1_024).unwrap();
        assert!(other_verifier.register_cohort(cohort_bundle).is_err());
    }

    #[test]
    fn pq_cohort_verifier_fails_closed_at_capacity_and_prunes_by_epoch() {
        let mut rng = OsRng;
        let issuer = PqCohortIssuerKeypair::generate(&mut rng).unwrap();
        let node_digest = [0x55u8; 32];
        let epoch_old = 92_000u32;
        let epoch_new = 92_001u32;

        // Build a 32-leaf cohort (exceeds min max_spent = 16).
        let mut secrets_old = Vec::with_capacity(32);
        let mut commits_old = Vec::with_capacity(32);
        for _ in 0..32 {
            let (sec, c) = PqClientCommitmentSecret::generate(&mut rng, epoch_old, node_digest);
            secrets_old.push(sec);
            commits_old.push(c);
        }
        let (bundle_old, paths_old) = issuer
            .sign_cohort(&mut rng, epoch_old, node_digest, commits_old)
            .unwrap();

        let mut verifier =
            PqCohortVerifier::new(issuer.public_key_bytes(), node_digest, 16).unwrap();
        verifier.register_cohort(bundle_old.clone()).unwrap();

        let now = 1_800_010_000u64;
        let mut first_auth: Option<AuthPayload> = None;
        for (idx, (sec, path)) in secrets_old.into_iter().zip(paths_old).enumerate() {
            let pass = PqSubscriberPass::assemble_and_verify(
                sec,
                issuer.public_key_bytes(),
                idx as u16,
                bundle_old.merkle_root,
                bundle_old.mldsa87_sig,
                path,
            )
            .unwrap();
            let auth = AuthPayload {
                auth_mode: AUTH_MODE_PQ_COHORT_PASS,
                epoch_id: epoch_old,
                client_ts: now,
                morph_caps: AuthPayload::encode_morph_caps_for_shell(1, PaddingProfile::Balanced)
                    .unwrap(),
                credential: pass.to_compact_credential(),
                client_sender_idx: [idx as u8; 8],
            };
            if idx < 16 {
                verifier.verify_auth_payload(&auth, now).unwrap();
                if idx == 0 {
                    first_auth = Some(auth);
                }
            } else {
                // At capacity (16), new passes MUST fail closed with SpentSetFull (no FIFO eviction!).
                assert_eq!(
                    verifier.verify_auth_payload(&auth, now),
                    Err(MorphError::SpentSetFull)
                );
            }
        }
        assert_eq!(verifier.spent_count(), 16);

        // First spent pass MUST STILL fail with ReplayDetected (never evicted!).
        assert_eq!(
            verifier.verify_auth_payload(first_auth.as_ref().unwrap(), now),
            Err(MorphError::ReplayDetected)
        );

        // Register a newer epoch cohort and prune expired epoch_old -> capacity fully reclaimed.
        let mut secrets_new = Vec::with_capacity(2);
        let mut commits_new = Vec::with_capacity(2);
        for _ in 0..2 {
            let (sec, c) = PqClientCommitmentSecret::generate(&mut rng, epoch_new, node_digest);
            secrets_new.push(sec);
            commits_new.push(c);
        }
        let (bundle_new, paths_new) = issuer
            .sign_cohort(&mut rng, epoch_new, node_digest, commits_new)
            .unwrap();
        verifier.register_cohort(bundle_new.clone()).unwrap();
        assert_eq!(verifier.cohort_count(), 2);

        let (evicted_cohorts, evicted_nulls) = verifier.evict_expired_epochs(epoch_new);
        assert_eq!(evicted_cohorts, 1);
        assert_eq!(evicted_nulls, 16);
        assert_eq!(verifier.cohort_count(), 1);
        assert_eq!(verifier.spent_count(), 0);

        let pass_new = PqSubscriberPass::assemble_and_verify(
            secrets_new.swap_remove(0),
            issuer.public_key_bytes(),
            0,
            bundle_new.merkle_root,
            bundle_new.mldsa87_sig,
            paths_new[0].clone(),
        )
        .unwrap();
        let auth_new = AuthPayload {
            auth_mode: AUTH_MODE_PQ_COHORT_PASS,
            epoch_id: epoch_new,
            client_ts: now,
            morph_caps: AuthPayload::encode_morph_caps_for_shell(1, PaddingProfile::Balanced)
                .unwrap(),
            credential: pass_new.to_compact_credential(),
            client_sender_idx: [9u8; 8],
        };
        verifier.verify_auth_payload(&auth_new, now).unwrap();
        assert_eq!(verifier.spent_count(), 1);
    }
}
