// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: MIT OR Apache-2.0

//! MorphPQ v1.0 Zero-RSA Blind Token Authentication (`SPEC.md` §7).
//!
//! Implements **64-byte Blind-Schnorr signatures over Ristretto255**:
//! - **Zero RSA**, zero unsafe code (`#![forbid(unsafe_code)]`).
//! - **Information-theoretically hiding blinding** (`alpha, beta` uniform in `Z_l`):
//!   the Control Plane's view `(R, c)` and the VPN node's view `(R', s')` are
//!   statistically independent even against an unbounded quantum adversary.
//! - **Offline public-key verification**: edge VPN nodes hold ONLY public
//!   `issuer_pk_epoch` (`[u8; 32]`) and verify the exact 64-byte token
//!   `T = R' (32B) || s' (32B)` directly inside `AuthPayload.credential`.
//! - **Single-use nonce discipline & ROS shield**: `IssuerNonce` is consumed by value on
//!   signing and zeroized on drop, and `IssuerKeypair` enforces a global per-`issuer_sk_epoch`
//!   key concurrency ceiling of `<= 2` open nonces (`MAX_SAFE_CONCURRENT_NONCES = 2`) — NOT
//!   merely a per-account cap — making ROS (`>= 253` parallel sessions) and Wagner k-list
//!   attacks against the signing key physically impossible.
//!   *(Roadmap v2: Clause Blind-Schnorr / RFC 9578 concurrent-safe blind signatures.)*

#![forbid(unsafe_code)]

use core::fmt;
use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;
use morphpq_core::{
    AuthPayload, MorphError, ZeroizingHasher, AUTH_MODE_DIRECT_PSK, AUTH_MODE_DIRECT_PSK_MUTUAL,
    AUTH_MODE_VOPRF, AUTH_MODE_VOPRF_BOUND,
};
use rand_core::{CryptoRng, RngCore};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub mod pq_ticket;
pub use pq_ticket::{
    compute_pq_pass_leaf_commitment, PqClientCommitmentSecret, PqCohortIssuerKeypair,
    PqCohortVerifier, PqSignedCohortBundle, PqSubscriberPass, AUTH_MODE_PQ_COHORT_PASS,
    MAX_PQ_COHORT_DEPTH, MLDSA87_PK_LEN, MLDSA87_SIG_LEN, PQ_COMPACT_CREDENTIAL_LEN,
};

/// Domain separator for Blind-Schnorr challenge hashing (`BLAKE3` 64-byte XOF).
pub const CHALLENGE_DOMAIN: &str = "morphpq.v1.blindschnorr.c";

/// Domain separator for Zero-Trust target-server (`S_bundle`) bound Blind-Schnorr challenge hashing.
pub const BOUND_CHALLENGE_DOMAIN: &str = "morphpq.v1.blindschnorr.bound.c";

/// Maximum horizontal ROS-safe issuer shards per epoch (`64 * 2 = 128` concurrent blind sessions).
pub const MAX_ISSUER_SHARDS: usize = 64;

/// Bit shift packing `shard_id (0..64)` into the upper 6 bits of `AuthPayload.epoch_id`.
pub const EPOCH_SHARD_SHIFT: u32 = 26;

/// Mask extracting the 26-bit base `epoch_id` (`0..=67_108_863`, >7,600 years of hourly epochs).
pub const BASE_EPOCH_MASK: u32 = (1u32 << EPOCH_SHARD_SHIFT) - 1;

/// Compact serialized blind token length: `R' (32B) || s' (32B)`.
pub const BLIND_TOKEN_LEN: usize = 64;
/// Serialized `FPS20` Clause Blind-Schnorr dual commitment length: `R_0 (32B) || R_1 (32B)` (`Faz D.2`).
pub const CLAUSE_COMMITMENTS_LEN: usize = 64;
/// Serialized `FPS20` Clause Blind-Schnorr dual challenge length: `c_0 (32B) || c_1 (32B)` (`Faz D.2`).
pub const CLAUSE_CHALLENGES_LEN: usize = 64;
/// Serialized `FPS20` Clause Blind-Schnorr response length: `branch (1B) || s_b (32B)` (`Faz D.2`).
pub const CLAUSE_RESPONSE_LEN: usize = 33;

/// Maximum permitted `|now_unix - client_ts|` clock skew in seconds (`SPEC.md` §4.1).
pub const MAX_CLOCK_SKEW_SECS: u64 = 30;

/// Default upper bound on RAM-only spent token hashes per verifier instance.
pub const DEFAULT_MAX_SPENT: usize = 524_288;

/// Rotation bucket duration in seconds for the two-bucket RAM-only Direct-PSK handshake
/// replay cache (`65s > 2 * MAX_CLOCK_SKEW_SECS = 60s`), guaranteeing every accepted
/// `transcript_h3` remains in `cur` or `prev` across the entire valid `+-30s` clock-skew lifetime.
pub const PSK_REPLAY_BUCKET_SECS: u64 = 65;

/// Default upper bound on RAM-only Direct-PSK `transcript_h3` entries per active replay bucket.
pub const DEFAULT_MAX_PSK_REPLAY: usize = 65_536;

/// Default maximum concurrent open signing nonces per `issuer_sk_epoch` key (`<= 2` ROS shield).
pub const DEFAULT_MAX_CONCURRENT_NONCES: usize = 2;

/// Hard safety ceiling on concurrent open signing nonces per `issuer_sk_epoch` key.
/// Bounding open sessions per signing key to `<= 2` defeats ROS (`>= 253`) and Wagner k-list attacks.
pub const MAX_SAFE_CONCURRENT_NONCES: usize = 2;

/// Errors returned during blind token issuance or offline verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    /// Issuer public key is non-canonical or the Ristretto255 identity point.
    InvalidPublicKey,
    /// Commitment `R` or blinded commitment `R'` is non-canonical or identity.
    InvalidCommitment,
    /// Blinded challenge scalar `c` is non-canonical (`>= l`).
    InvalidChallenge,
    /// `IssuerNonce` does not match this `IssuerKeypair` or epoch.
    NonceMismatch,
    /// Global open nonces for this `issuer_sk_epoch` reached `max_concurrent_nonces` (ROS guard).
    TooManyConcurrentNonces,
    /// Serialized token (`R'` or `s'`) is non-canonical or `R'` is identity.
    InvalidToken,
    /// Blind-Schnorr equation `s' * G == R' + c' * PK` failed.
    InvalidSignature,
    /// Token `epoch_id` is neither the active nor the grace epoch.
    UnknownEpoch,
    /// Target `epoch_id` is already active or in grace (prevents spent-set wipe).
    EpochAlreadyActive,
    /// Attempted non-monotonic epoch rollback or conflicting key replacement for an active/grace epoch.
    EpochRollback,
    /// Token hash already exists in the RAM-only spent set (double-spend replay).
    TokenAlreadySpent,
    /// RAM-only spent set reached `max_spent` (fail-closed DoS guard).
    SpentSetFull,
    /// Verifier enforces Zero-Trust node-bound blind tokens (`AUTH_MODE_VOPRF_BOUND`), rejecting unbound tokens.
    NodeBindingRequired,
    /// Invalid issuer shard configuration (`0` or `> MAX_ISSUER_SHARDS`) or `base_epoch_id > BASE_EPOCH_MASK`.
    InvalidShardConfig,
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPublicKey => write!(f, "invalid Ristretto255 issuer public key"),
            Self::InvalidCommitment => write!(f, "invalid Ristretto255 commitment point"),
            Self::InvalidChallenge => write!(f, "non-canonical blinded challenge scalar"),
            Self::NonceMismatch => write!(f, "issuer nonce does not match keypair or epoch"),
            Self::TooManyConcurrentNonces => {
                write!(f, "too many concurrent open blind-signing nonces (ROS guard)")
            }
            Self::InvalidToken => write!(f, "malformed or non-canonical blind token"),
            Self::InvalidSignature => write!(f, "blind-Schnorr signature verification failed"),
            Self::UnknownEpoch => write!(f, "unknown token epoch_id"),
            Self::EpochAlreadyActive => write!(f, "epoch_id is already active or in grace"),
            Self::EpochRollback => {
                write!(f, "epoch rollback or conflicting key for active/grace epoch rejected")
            }
            Self::TokenAlreadySpent => write!(f, "blind token already spent"),
            Self::SpentSetFull => write!(f, "RAM-only spent-set capacity reached"),
            Self::NodeBindingRequired => {
                write!(f, "Zero-Trust verifier requires target-server bound blind tokens (0x04)")
            }
            Self::InvalidShardConfig => {
                write!(f, "invalid horizontal issuer shard id or empty/oversized shard keyset")
            }
        }
    }
}

impl std::error::Error for AuthError {}

impl From<AuthError> for MorphError {
    fn from(err: AuthError) -> Self {
        match err {
            AuthError::TokenAlreadySpent => MorphError::ReplayDetected,
            _ => MorphError::AuthRejected,
        }
    }
}

/// Pack `(base_epoch_id, shard_id)` into a 32-bit wire `epoch_id` (`shard_id == 0` is identity).
pub fn encode_epoch_shard(base_epoch_id: u32, shard_id: u8) -> Result<u32, AuthError> {
    if base_epoch_id > BASE_EPOCH_MASK || (shard_id as usize) >= MAX_ISSUER_SHARDS {
        return Err(AuthError::InvalidShardConfig);
    }
    Ok(((shard_id as u32) << EPOCH_SHARD_SHIFT) | base_epoch_id)
}

/// Unpack a 32-bit wire `epoch_id` into `(base_epoch_id, shard_id)`.
pub const fn decode_epoch_shard(encoded_epoch_id: u32) -> (u32, u8) {
    (
        encoded_epoch_id & BASE_EPOCH_MASK,
        (encoded_epoch_id >> EPOCH_SHARD_SHIFT) as u8,
    )
}

/// Domain-separated `BLAKE3` 64-byte XOF -> Ristretto255 scalar `c'`.
fn hash_to_scalar(epoch_id: u32, issuer_pk: &[u8; 32], r_prime: &[u8; 32]) -> Scalar {
    let mut hasher = ZeroizingHasher::new_derive_key(CHALLENGE_DOMAIN);
    hasher.update(&epoch_id.to_le_bytes());
    hasher.update(issuer_pk);
    hasher.update(r_prime);
    let mut wide = Zeroizing::new([0u8; 64]);
    hasher.fill_xof(&mut *wide);
    Scalar::from_bytes_mod_order_wide(&wide)
}

/// Domain-separated `BLAKE3` 64-byte XOF -> Ristretto255 scalar `c'` bound to `BLAKE3(S_bundle)`.
fn hash_to_scalar_node_bound(
    epoch_id: u32,
    issuer_pk: &[u8; 32],
    r_prime: &[u8; 32],
    server_bundle_digest: &[u8; 32],
) -> Scalar {
    let mut hasher = ZeroizingHasher::new_derive_key(BOUND_CHALLENGE_DOMAIN);
    hasher.update(&epoch_id.to_le_bytes());
    hasher.update(issuer_pk);
    hasher.update(r_prime);
    hasher.update(server_bundle_digest);
    let mut wide = Zeroizing::new([0u8; 64]);
    hasher.fill_xof(&mut *wide);
    Scalar::from_bytes_mod_order_wide(&wide)
}

/// Decompress a Ristretto255 point and reject non-canonical encodings or identity.
fn decompress_non_identity(bytes: &[u8; 32], err: AuthError) -> Result<RistrettoPoint, AuthError> {
    let pt = CompressedRistretto(*bytes).decompress().ok_or(err)?;
    if pt.is_identity() {
        return Err(err);
    }
    Ok(pt)
}

/// Sample a uniform non-zero Ristretto255 scalar.
fn random_nonzero_scalar<R: RngCore + CryptoRng>(rng: &mut R) -> Scalar {
    loop {
        let s = Scalar::random(rng);
        if s != Scalar::ZERO {
            return s;
        }
    }
}

/// Single-use issuer signing nonce `k` (never `Clone`/`Copy`, zeroized and slot-released on drop).
pub struct IssuerNonce {
    k: Scalar,
    epoch_id: u32,
    pk_bytes: [u8; 32],
    open_nonces: Arc<AtomicUsize>,
    released: bool,
}

impl IssuerNonce {
    fn release_slot(&mut self) {
        if !self.released {
            self.released = true;
            let mut cur = self.open_nonces.load(Ordering::Acquire);
            while let Some(next) = cur.checked_sub(1) {
                match self.open_nonces.compare_exchange_weak(
                    cur,
                    next,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(actual) => cur = actual,
                }
            }
        }
    }
}

impl Drop for IssuerNonce {
    fn drop(&mut self) {
        self.k.zeroize();
        self.release_slot();
    }
}

impl fmt::Debug for IssuerNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuerNonce")
            .field("epoch_id", &self.epoch_id)
            .field("k", &"[REDACTED]")
            .finish()
    }
}

/// Control Plane epoch signing keypair (`pk = sk * G`, zeroized on drop).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct IssuerKeypair {
    #[zeroize(skip)]
    epoch_id: u32,
    sk: Scalar,
    #[zeroize(skip)]
    pk: RistrettoPoint,
    #[zeroize(skip)]
    pk_bytes: [u8; 32],
    #[zeroize(skip)]
    open_nonces: Arc<AtomicUsize>,
    #[zeroize(skip)]
    max_concurrent_nonces: usize,
}

impl fmt::Debug for IssuerKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuerKeypair")
            .field("epoch_id", &self.epoch_id)
            .field("sk", &"[REDACTED]")
            .finish()
    }
}

impl IssuerKeypair {
    /// Generate a fresh random epoch keypair.
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R, epoch_id: u32) -> Self {
        let sk = random_nonzero_scalar(rng);
        let pk = RistrettoPoint::mul_base(&sk);
        let pk_bytes = pk.compress().to_bytes();
        Self {
            epoch_id,
            sk,
            pk,
            pk_bytes,
            open_nonces: Arc::new(AtomicUsize::new(0)),
            max_concurrent_nonces: DEFAULT_MAX_CONCURRENT_NONCES,
        }
    }

    /// Deterministically derive an epoch keypair from a 32-byte seed (for test vectors/CLI).
    pub fn from_seed(epoch_id: u32, mut seed: [u8; 32]) -> Result<Self, AuthError> {
        let mut hasher = ZeroizingHasher::new_derive_key("morphpq.v1.blindschnorr.issuer");
        hasher.update(&epoch_id.to_le_bytes());
        hasher.update(&seed);
        seed.zeroize();
        let mut wide = Zeroizing::new([0u8; 64]);
        hasher.fill_xof(&mut *wide);
        let sk = Scalar::from_bytes_mod_order_wide(&wide);
        if sk == Scalar::ZERO {
            return Err(AuthError::InvalidPublicKey);
        }
        let pk = RistrettoPoint::mul_base(&sk);
        let pk_bytes = pk.compress().to_bytes();
        Ok(Self {
            epoch_id,
            sk,
            pk,
            pk_bytes,
            open_nonces: Arc::new(AtomicUsize::new(0)),
            max_concurrent_nonces: DEFAULT_MAX_CONCURRENT_NONCES,
        })
    }

    /// Configure the maximum concurrent open nonces for this epoch key,
    /// strictly clamped to `1..=MAX_SAFE_CONCURRENT_NONCES` (`1..=2`).
    pub fn with_max_concurrent_nonces(mut self, max: usize) -> Self {
        self.max_concurrent_nonces = max.clamp(1, MAX_SAFE_CONCURRENT_NONCES);
        self
    }

    pub fn max_concurrent_nonces(&self) -> usize {
        self.max_concurrent_nonces
    }

    pub fn open_nonce_count(&self) -> usize {
        self.open_nonces.load(Ordering::Acquire)
    }

    pub fn epoch_id(&self) -> u32 {
        self.epoch_id
    }

    pub fn public_key_point(&self) -> RistrettoPoint {
        self.pk
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.pk_bytes
    }

    /// Step 1 (Issuer): sample fresh single-use nonce `k` and return `(nonce, R = k * G)`.
    /// Enforces the global per-key ROS concurrency bound (`<= max_concurrent_nonces <= 2`).
    pub fn start_signing<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
    ) -> Result<(IssuerNonce, [u8; 32]), AuthError> {
        let cap = self.max_concurrent_nonces.clamp(1, MAX_SAFE_CONCURRENT_NONCES);
        let mut cur = self.open_nonces.load(Ordering::Acquire);
        loop {
            if cur >= cap {
                return Err(AuthError::TooManyConcurrentNonces);
            }
            match self.open_nonces.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }

        let k = random_nonzero_scalar(rng);
        let r_bytes = RistrettoPoint::mul_base(&k).compress().to_bytes();
        let nonce = IssuerNonce {
            k,
            epoch_id: self.epoch_id,
            pk_bytes: self.pk_bytes,
            open_nonces: Arc::clone(&self.open_nonces),
            released: false,
        };
        Ok((nonce, r_bytes))
    }

    /// Step 3 (Issuer): compute `s = k + c * sk`, consuming, zeroizing, and releasing `nonce`.
    pub fn sign_blinded(
        &self,
        mut nonce: IssuerNonce,
        blinded_challenge: [u8; 32],
    ) -> Result<[u8; 32], AuthError> {
        let pk_match = nonce.pk_bytes.ct_eq(&self.pk_bytes).unwrap_u8() == 1;
        if nonce.epoch_id != self.epoch_id || !pk_match {
            nonce.k.zeroize();
            nonce.release_slot();
            return Err(AuthError::NonceMismatch);
        }
        let c: Scalar = match Option::from(Scalar::from_canonical_bytes(blinded_challenge)) {
            Some(c) => c,
            None => {
                nonce.k.zeroize();
                nonce.release_slot();
                return Err(AuthError::InvalidChallenge);
            }
        };
        let mut s = nonce.k + c * self.sk;
        nonce.k.zeroize();
        nonce.release_slot();
        let s_bytes = s.to_bytes();
        s.zeroize();
        Ok(s_bytes)
    }
}

/// 64-byte offline-verifiable blind token (`R' (32B) || s' (32B)`), zeroized on drop.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct BlindToken(pub [u8; BLIND_TOKEN_LEN]);

impl BlindToken {
    pub fn as_bytes(&self) -> &[u8; BLIND_TOKEN_LEN] {
        &self.0
    }

    pub fn to_bytes(&self) -> [u8; BLIND_TOKEN_LEN] {
        self.0
    }
}

impl fmt::Debug for BlindToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BlindToken([REDACTED; 64])")
    }
}

/// Client-side blinding session holding secret `alpha` and linkable token components
/// `(r_prime, r_prime_bytes, c_prime)` — all zeroized on drop (`HIGH-10`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ClientBlindSession {
    #[zeroize(skip)]
    epoch_id: u32,
    #[zeroize(skip)]
    issuer_pk: RistrettoPoint,
    alpha: Scalar,
    r_prime: RistrettoPoint,
    r_prime_bytes: [u8; 32],
    c_prime: Scalar,
}

impl fmt::Debug for ClientBlindSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientBlindSession")
            .field("epoch_id", &self.epoch_id)
            .field("alpha", &"[REDACTED]")
            .finish()
    }
}

impl ClientBlindSession {
    /// Step 2 (Client): blind commitment `R` with uniform `(alpha, beta)` and return
    /// `(session, c = c' + beta)`.
    pub fn blind<R: RngCore + CryptoRng>(
        rng: &mut R,
        epoch_id: u32,
        issuer_pk: &[u8; 32],
        r_bytes: &[u8; 32],
    ) -> Result<(Self, [u8; 32]), AuthError> {
        let pk = decompress_non_identity(issuer_pk, AuthError::InvalidPublicKey)?;
        let r_point = decompress_non_identity(r_bytes, AuthError::InvalidCommitment)?;

        let mut alpha = Scalar::random(rng);
        let mut beta = Scalar::random(rng);
        let r_prime = r_point + RistrettoPoint::mul_base(&alpha) + beta * pk;
        if r_prime.is_identity() {
            alpha.zeroize();
            beta.zeroize();
            return Err(AuthError::InvalidCommitment);
        }

        let r_prime_bytes = r_prime.compress().to_bytes();
        let c_prime = hash_to_scalar(epoch_id, issuer_pk, &r_prime_bytes);
        let mut c_blinded = c_prime + beta;
        beta.zeroize();
        let c_bytes = c_blinded.to_bytes();
        c_blinded.zeroize();

        Ok((
            Self {
                epoch_id,
                issuer_pk: pk,
                alpha,
                r_prime,
                r_prime_bytes,
                c_prime,
            },
            c_bytes,
        ))
    }

    /// Step 2b (Client, Zero-Trust Target-Bound): blind commitment `R` with uniform `(alpha, beta)`
    /// while binding the resulting 64-byte token to a specific Edge Node's `BLAKE3(S_bundle)` digest.
    ///
    /// Because `c = c' + beta (mod l)` with uniform `beta in Z_l`, `c` is a one-time pad in `Z_l`:
    /// the Control Plane / Issuer learns **0 bits** about `server_bundle_digest` (information-theoretic
    /// target blindness), while a seized/rogue Edge Node A CANNOT replay the user's token on Edge Node B!
    pub fn blind_for_server<R: RngCore + CryptoRng>(
        rng: &mut R,
        epoch_id: u32,
        issuer_pk: &[u8; 32],
        r_bytes: &[u8; 32],
        server_bundle_digest: &[u8; 32],
    ) -> Result<(Self, [u8; 32]), AuthError> {
        let pk = decompress_non_identity(issuer_pk, AuthError::InvalidPublicKey)?;
        let r_point = decompress_non_identity(r_bytes, AuthError::InvalidCommitment)?;

        let mut alpha = Scalar::random(rng);
        let mut beta = Scalar::random(rng);
        let r_prime = r_point + RistrettoPoint::mul_base(&alpha) + beta * pk;
        if r_prime.is_identity() {
            alpha.zeroize();
            beta.zeroize();
            return Err(AuthError::InvalidCommitment);
        }

        let r_prime_bytes = r_prime.compress().to_bytes();
        let c_prime =
            hash_to_scalar_node_bound(epoch_id, issuer_pk, &r_prime_bytes, server_bundle_digest);
        let mut c_blinded = c_prime + beta;
        beta.zeroize();
        let c_bytes = c_blinded.to_bytes();
        c_blinded.zeroize();

        Ok((
            Self {
                epoch_id,
                issuer_pk: pk,
                alpha,
                r_prime,
                r_prime_bytes,
                c_prime,
            },
            c_bytes,
        ))
    }

    /// Step 4 (Client): unblind `s' = s + alpha`, verify `s' * G == R' + c' * PK` in
    /// constant time, and emit the 64-byte `BlindToken`.
    pub fn unblind_and_verify(mut self, s_bytes: &[u8; 32]) -> Result<BlindToken, AuthError> {
        let mut s: Scalar = match Option::from(Scalar::from_canonical_bytes(*s_bytes)) {
            Some(s) => s,
            None => {
                self.alpha.zeroize();
                return Err(AuthError::InvalidSignature);
            }
        };
        let mut s_prime = s + self.alpha;
        s.zeroize();
        self.alpha.zeroize();

        let lhs = RistrettoPoint::mul_base(&s_prime).compress();
        let rhs = (self.r_prime + self.c_prime * self.issuer_pk).compress();
        if lhs.as_bytes().ct_eq(rhs.as_bytes()).unwrap_u8() != 1 {
            s_prime.zeroize();
            return Err(AuthError::InvalidSignature);
        }

        let mut token = [0u8; BLIND_TOKEN_LEN];
        token[..32].copy_from_slice(&self.r_prime_bytes);
        token[32..64].copy_from_slice(&s_prime.to_bytes());
        s_prime.zeroize();
        Ok(BlindToken(token))
    }
}

/// Offline public-key verification of a 64-byte Blind-Schnorr token using ONLY `issuer_pk`.
pub fn verify_blind_token(
    epoch_id: u32,
    issuer_pk: &[u8; 32],
    token: &[u8; BLIND_TOKEN_LEN],
) -> Result<(), AuthError> {
    let pk = decompress_non_identity(issuer_pk, AuthError::InvalidPublicKey)?;

    let mut r_prime_bytes = [0u8; 32];
    let mut s_prime_bytes = [0u8; 32];
    r_prime_bytes.copy_from_slice(&token[..32]);
    s_prime_bytes.copy_from_slice(&token[32..64]);

    let r_prime = decompress_non_identity(&r_prime_bytes, AuthError::InvalidToken)?;
    let s_prime: Scalar = Option::from(Scalar::from_canonical_bytes(s_prime_bytes))
        .ok_or(AuthError::InvalidToken)?;

    let c_prime = hash_to_scalar(epoch_id, issuer_pk, &r_prime_bytes);
    let lhs = RistrettoPoint::mul_base(&s_prime).compress();
    let rhs = (r_prime + c_prime * pk).compress();
    if lhs.as_bytes().ct_eq(rhs.as_bytes()).unwrap_u8() == 1 {
        Ok(())
    } else {
        Err(AuthError::InvalidSignature)
    }
}

/// Offline public-key verification of a Zero-Trust target-server (`S_bundle`) bound 64-byte
/// Blind-Schnorr token (`AUTH_MODE_VOPRF_BOUND`).
pub fn verify_node_bound_blind_token(
    epoch_id: u32,
    issuer_pk: &[u8; 32],
    server_bundle_digest: &[u8; 32],
    token: &[u8; BLIND_TOKEN_LEN],
) -> Result<(), AuthError> {
    let pk = decompress_non_identity(issuer_pk, AuthError::InvalidPublicKey)?;

    let mut r_prime_bytes = [0u8; 32];
    let mut s_prime_bytes = [0u8; 32];
    r_prime_bytes.copy_from_slice(&token[..32]);
    s_prime_bytes.copy_from_slice(&token[32..64]);

    let r_prime = decompress_non_identity(&r_prime_bytes, AuthError::InvalidToken)?;
    let s_prime: Scalar = Option::from(Scalar::from_canonical_bytes(s_prime_bytes))
        .ok_or(AuthError::InvalidToken)?;

    let c_prime =
        hash_to_scalar_node_bound(epoch_id, issuer_pk, &r_prime_bytes, server_bundle_digest);
    let lhs = RistrettoPoint::mul_base(&s_prime).compress();
    let rhs = (r_prime + c_prime * pk).compress();
    if lhs.as_bytes().ct_eq(rhs.as_bytes()).unwrap_u8() == 1 {
        Ok(())
    } else {
        Err(AuthError::InvalidSignature)
    }
}

struct EpochSlot {
    epoch_id: u32,
    shard_pks: Vec<[u8; 32]>,
    spent: HashSet<[u8; 32]>,
}

impl EpochSlot {
    fn matches_keyset(&self, other: &[[u8; 32]]) -> bool {
        if self.shard_pks.len() != other.len() {
            return false;
        }
        let mut acc = 1u8;
        for (a, b) in self.shard_pks.iter().zip(other.iter()) {
            acc &= a.ct_eq(b).unwrap_u8();
        }
        acc == 1
    }

    fn resolve_shard_pk(&self, encoded_epoch_id: u32) -> Option<&[u8; 32]> {
        if self.shard_pks.len() == 1 && self.epoch_id == encoded_epoch_id {
            return self.shard_pks.first();
        }
        let (base, shard) = decode_epoch_shard(encoded_epoch_id);
        if self.epoch_id <= BASE_EPOCH_MASK && base == self.epoch_id {
            self.shard_pks.get(shard as usize)
        } else {
            None
        }
    }
}

fn validate_shard_keyset(epoch_id: u32, shard_pks: &[[u8; 32]]) -> Result<(), AuthError> {
    if shard_pks.is_empty() || shard_pks.len() > MAX_ISSUER_SHARDS {
        return Err(AuthError::InvalidShardConfig);
    }
    if shard_pks.len() > 1 && epoch_id > BASE_EPOCH_MASK {
        return Err(AuthError::InvalidShardConfig);
    }
    for pk in shard_pks {
        let _ = decompress_non_identity(pk, AuthError::InvalidPublicKey)?;
    }
    Ok(())
}

/// RAM-only offline epoch verifier holding ONLY public `issuer_pk` shard keysets
/// (`current`, `grace`, and pre-staged `next`), a bounded `spent_set` of `BLAKE3(token)`
/// 32-byte hashes, and a two-bucket rotating RAM anti-replay cache for
/// `AUTH_MODE_DIRECT_PSK*` handshakes (`UNIF-04`, `AUDIT-FIX-7`, `NA-02`).
pub struct EpochVerifier {
    current: Option<EpochSlot>,
    grace: Option<EpochSlot>,
    next: Option<EpochSlot>,
    highest_grace_epoch: Option<u32>,
    max_spent: usize,
    require_node_bound: bool,
    psk_replay_bucket: Option<u64>,
    psk_replay_cur: HashSet<[u8; 32]>,
    psk_replay_prev: HashSet<[u8; 32]>,
    psk_regression_quarantine_until: Option<Instant>,
    max_psk_replay: usize,
}

impl EpochVerifier {
    /// Construct a verifier initialized with an active public epoch key and RAM spent cap.
    pub fn new(epoch_id: u32, issuer_pk: [u8; 32], max_spent: usize) -> Result<Self, AuthError> {
        Self::new_sharded(epoch_id, vec![issuer_pk], max_spent)
    }

    /// Construct a horizontally-scaled multi-shard verifier (`1..=64` independent ROS-safe
    /// `<= 2`-concurrency `issuer_pk` shards for `base_epoch_id`, indexed in `O(1)`).
    pub fn new_sharded(
        base_epoch_id: u32,
        shard_pks: Vec<[u8; 32]>,
        max_spent: usize,
    ) -> Result<Self, AuthError> {
        validate_shard_keyset(base_epoch_id, &shard_pks)?;
        Ok(Self {
            current: Some(EpochSlot {
                epoch_id: base_epoch_id,
                shard_pks,
                spent: HashSet::new(),
            }),
            grace: None,
            next: None,
            highest_grace_epoch: None,
            max_spent,
            require_node_bound: false,
            psk_replay_bucket: None,
            psk_replay_cur: HashSet::new(),
            psk_replay_prev: HashSet::new(),
            psk_regression_quarantine_until: None,
            max_psk_replay: DEFAULT_MAX_PSK_REPLAY,
        })
    }

    /// Construct a verifier with no blind-token epochs configured (Direct-PSK-only deployments).
    pub fn psk_only() -> Self {
        Self {
            current: None,
            grace: None,
            next: None,
            highest_grace_epoch: None,
            max_spent: DEFAULT_MAX_SPENT,
            require_node_bound: false,
            psk_replay_bucket: None,
            psk_replay_cur: HashSet::new(),
            psk_replay_prev: HashSet::new(),
            psk_regression_quarantine_until: None,
            max_psk_replay: DEFAULT_MAX_PSK_REPLAY,
        }
    }

    /// Zero-Trust hard wall: when enabled, rejects unbound `AUTH_MODE_VOPRF (0x01)` tokens and
    /// requires every blind token to be cryptographically bound to this Edge Node's `S_bundle` (`0x04`).
    pub fn with_require_node_bound(mut self, require: bool) -> Self {
        self.require_node_bound = require;
        self
    }

    pub fn set_require_node_bound(&mut self, require: bool) {
        self.require_node_bound = require;
    }

    pub fn requires_node_bound(&self) -> bool {
        self.require_node_bound
    }

    /// Override the RAM ceiling on per-bucket Direct-PSK `transcript_h3` replay entries.
    pub fn with_max_psk_replay(mut self, max_psk_replay: usize) -> Self {
        self.max_psk_replay = max_psk_replay.max(1);
        self
    }

    /// Rotate strictly forward to a newer active single-shard epoch.
    pub fn rotate_epoch(
        &mut self,
        new_epoch_id: u32,
        new_issuer_pk: [u8; 32],
    ) -> Result<(), AuthError> {
        self.rotate_epoch_shards(new_epoch_id, vec![new_issuer_pk])
    }

    /// Rotate strictly forward to a newer active multi-shard epoch (`1..=64` shards).
    pub fn rotate_epoch_shards(
        &mut self,
        new_epoch_id: u32,
        new_shard_pks: Vec<[u8; 32]>,
    ) -> Result<(), AuthError> {
        validate_shard_keyset(new_epoch_id, &new_shard_pks)?;
        if let Some(cur) = &self.current {
            if new_epoch_id == cur.epoch_id {
                if cur.matches_keyset(&new_shard_pks) {
                    return Ok(());
                }
                return Err(AuthError::EpochRollback);
            }
            if new_epoch_id < cur.epoch_id {
                return Err(AuthError::EpochRollback);
            }
        }
        if self.grace.as_ref().is_some_and(|s| s.epoch_id == new_epoch_id) {
            return Err(AuthError::EpochRollback);
        }
        // Preserve spent hashes if `new_epoch_id` was pre-staged in `self.next` before UTC midnight.
        let promoted_spent = if let Some(staged_next) = &self.next {
            if staged_next.epoch_id == new_epoch_id {
                if !staged_next.matches_keyset(&new_shard_pks) {
                    return Err(AuthError::EpochRollback);
                }
                Some(self.next.take().unwrap().spent)
            } else {
                if staged_next.epoch_id < new_epoch_id {
                    self.next = None;
                }
                None
            }
        } else {
            None
        };
        if let Some(demoted) = self.current.take() {
            self.highest_grace_epoch = Some(
                self.highest_grace_epoch
                    .map_or(demoted.epoch_id, |h| h.max(demoted.epoch_id)),
            );
            self.grace = Some(demoted);
        }
        self.current = Some(EpochSlot {
            epoch_id: new_epoch_id,
            shard_pks: new_shard_pks,
            spent: promoted_spent.unwrap_or_default(),
        });
        Ok(())
    }

    /// Explicitly configure a single-shard grace epoch public key.
    pub fn set_grace_epoch(
        &mut self,
        epoch_id: u32,
        issuer_pk: [u8; 32],
    ) -> Result<(), AuthError> {
        self.set_grace_epoch_shards(epoch_id, vec![issuer_pk])
    }

    /// Explicitly configure a multi-shard grace epoch public keyset (`1..=64` shards).
    pub fn set_grace_epoch_shards(
        &mut self,
        epoch_id: u32,
        shard_pks: Vec<[u8; 32]>,
    ) -> Result<(), AuthError> {
        validate_shard_keyset(epoch_id, &shard_pks)?;
        if self.current.as_ref().is_some_and(|s| epoch_id >= s.epoch_id) {
            return Err(AuthError::EpochRollback);
        }
        if let Some(existing) = &self.grace {
            if existing.epoch_id == epoch_id {
                if existing.matches_keyset(&shard_pks) {
                    return Ok(());
                }
                return Err(AuthError::EpochRollback);
            }
            if epoch_id < existing.epoch_id {
                return Err(AuthError::EpochRollback);
            }
        } else if self.highest_grace_epoch.is_some_and(|h| epoch_id <= h) {
            return Err(AuthError::EpochRollback);
        }
        self.highest_grace_epoch = Some(
            self.highest_grace_epoch
                .map_or(epoch_id, |h| h.max(epoch_id)),
        );
        self.grace = Some(EpochSlot {
            epoch_id,
            shard_pks,
            spent: HashSet::new(),
        });
        Ok(())
    }

    /// Pre-stage the upcoming UTC midnight epoch public key (`ActiveEpochID + 1`) so tokens
    /// minted across the `00:00 UTC` boundary verify with zero blackout before the next sync.
    pub fn set_next_epoch(
        &mut self,
        epoch_id: u32,
        issuer_pk: [u8; 32],
    ) -> Result<(), AuthError> {
        self.set_next_epoch_shards(epoch_id, vec![issuer_pk])
    }

    /// Pre-stage a multi-shard upcoming epoch public keyset (`1..=64` shards).
    pub fn set_next_epoch_shards(
        &mut self,
        epoch_id: u32,
        shard_pks: Vec<[u8; 32]>,
    ) -> Result<(), AuthError> {
        validate_shard_keyset(epoch_id, &shard_pks)?;
        if self.current.as_ref().is_some_and(|s| epoch_id <= s.epoch_id) {
            return Err(AuthError::EpochRollback);
        }
        if self.grace.as_ref().is_some_and(|s| epoch_id <= s.epoch_id) {
            return Err(AuthError::EpochRollback);
        }
        if let Some(existing) = &self.next {
            if existing.epoch_id == epoch_id {
                if existing.matches_keyset(&shard_pks) {
                    return Ok(());
                }
                return Err(AuthError::EpochRollback);
            }
            if epoch_id < existing.epoch_id {
                return Err(AuthError::EpochRollback);
            }
        }
        self.next = Some(EpochSlot {
            epoch_id,
            shard_pks,
            spent: HashSet::new(),
        });
        Ok(())
    }

    /// Drop the grace epoch key and reclaim its spent hashes from RAM.
    pub fn expire_grace_epoch(&mut self) {
        self.grace = None;
    }

    pub fn active_epoch(&self) -> Option<u32> {
        self.current.as_ref().map(|s| s.epoch_id)
    }

    pub fn grace_epoch(&self) -> Option<u32> {
        self.grace.as_ref().map(|s| s.epoch_id)
    }

    pub fn next_epoch(&self) -> Option<u32> {
        self.next.as_ref().map(|s| s.epoch_id)
    }

    pub fn spent_count(&self) -> usize {
        self.current.as_ref().map_or(0, |s| s.spent.len())
            + self.grace.as_ref().map_or(0, |s| s.spent.len())
            + self.next.as_ref().map_or(0, |s| s.spent.len())
    }

    /// Verify a 64-byte Blind-Schnorr token against active/grace/next epoch shard keys and record
    /// `BLAKE3(token)` in the bounded RAM-only `spent_set`.
    pub fn verify_and_spend(
        &mut self,
        epoch_id: u32,
        token: &[u8; BLIND_TOKEN_LEN],
    ) -> Result<(), AuthError> {
        if self.require_node_bound {
            return Err(AuthError::NodeBindingRequired);
        }
        self.verify_and_spend_inner(epoch_id, None, token)
    }

    /// Verify a Zero-Trust target-server (`S_bundle`) bound 64-byte Blind-Schnorr token
    /// against active/grace/next epoch shard keys and record `BLAKE3(token)` in `spent_set`.
    pub fn verify_and_spend_for_server(
        &mut self,
        epoch_id: u32,
        server_bundle_digest: &[u8; 32],
        token: &[u8; BLIND_TOKEN_LEN],
    ) -> Result<(), AuthError> {
        self.verify_and_spend_inner(epoch_id, Some(server_bundle_digest), token)
    }

    fn verify_and_spend_inner(
        &mut self,
        encoded_epoch_id: u32,
        server_bundle_digest: Option<&[u8; 32]>,
        token: &[u8; BLIND_TOKEN_LEN],
    ) -> Result<(), AuthError> {
        let total_spent = self.spent_count();
        let (slot, shard_pk) = if let Some(pk) = self
            .current
            .as_ref()
            .and_then(|s| s.resolve_shard_pk(encoded_epoch_id))
            .copied()
        {
            (self.current.as_mut().unwrap(), pk)
        } else if let Some(pk) = self
            .grace
            .as_ref()
            .and_then(|s| s.resolve_shard_pk(encoded_epoch_id))
            .copied()
        {
            (self.grace.as_mut().unwrap(), pk)
        } else if let Some(pk) = self
            .next
            .as_ref()
            .and_then(|s| s.resolve_shard_pk(encoded_epoch_id))
            .copied()
        {
            (self.next.as_mut().unwrap(), pk)
        } else {
            return Err(AuthError::UnknownEpoch);
        };

        // Check RAM-only spent set BEFORE running Ristretto255 EC verification (`HIGH-11`),
        // defeating pre-spent replay CPU amplification while still inserting strictly post-verify.
        let token_hash = *blake3::hash(token).as_bytes();
        if slot.spent.contains(&token_hash) {
            return Err(AuthError::TokenAlreadySpent);
        }

        match server_bundle_digest {
            Some(digest) => {
                verify_node_bound_blind_token(encoded_epoch_id, &shard_pk, digest, token)?
            }
            None => verify_blind_token(encoded_epoch_id, &shard_pk, token)?,
        }

        if total_spent >= self.max_spent {
            return Err(AuthError::SpentSetFull);
        }
        slot.spent.insert(token_hash);
        Ok(())
    }

    /// Roll back a previously recorded single-use token spend if post-auth server state
    /// allocation (IPAM lease or session table capacity) fails before sending `ServerHello`,
    /// or during bounded `10s` unconfirmed cross-shell handover (`AUDIT-FIX-5`).
    pub fn rollback_spend(&mut self, epoch_id: u32, token: &[u8; BLIND_TOKEN_LEN]) -> bool {
        let slot = if self
            .current
            .as_ref()
            .is_some_and(|s| s.resolve_shard_pk(epoch_id).is_some())
        {
            self.current.as_mut().unwrap()
        } else if self
            .grace
            .as_ref()
            .is_some_and(|s| s.resolve_shard_pk(epoch_id).is_some())
        {
            self.grace.as_mut().unwrap()
        } else if self
            .next
            .as_ref()
            .is_some_and(|s| s.resolve_shard_pk(epoch_id).is_some())
        {
            self.next.as_mut().unwrap()
        } else {
            return false;
        };
        let token_hash = *blake3::hash(token).as_bytes();
        slot.spent.remove(&token_hash)
    }

    /// Zero-Trust server adapter for `morphpq_core::server_respond_with_psk`: authenticates
    /// `AUTH_MODE_VOPRF_BOUND (0x04)` against `server_bundle_digest`, `AUTH_MODE_VOPRF (0x01)`
    /// (unless `require_node_bound` is enforced), and `AUTH_MODE_DIRECT_PSK*`.
    pub fn verify_auth_payload_for_server(
        &mut self,
        auth: &AuthPayload,
        transcript_h3: &[u8; 32],
        server_bundle_digest: &[u8; 32],
        optional_psk: Option<&[u8; 32]>,
        now_unix: u64,
    ) -> Result<(), MorphError> {
        self.verify_auth_payload_with_server_and_monotonic(
            auth,
            transcript_h3,
            Some(server_bundle_digest),
            optional_psk,
            now_unix,
            Instant::now(),
        )
    }

    /// Adapter for `morphpq_core::server_respond`: validates timestamp skew (`+-30s`) and
    /// authenticates either `AUTH_MODE_VOPRF` (Blind-Schnorr + spent-set) or
    /// `AUTH_MODE_DIRECT_PSK` / `AUTH_MODE_DIRECT_PSK_MUTUAL` (`morphpq_core::verify_direct_psk`).
    pub fn verify_auth_payload(
        &mut self,
        auth: &AuthPayload,
        transcript_h3: &[u8; 32],
        optional_psk: Option<&[u8; 32]>,
        now_unix: u64,
    ) -> Result<(), MorphError> {
        self.verify_auth_payload_with_monotonic(
            auth,
            transcript_h3,
            optional_psk,
            now_unix,
            Instant::now(),
        )
    }

    /// Deterministic monotonic-clock variant of [`Self::verify_auth_payload`].
    pub fn verify_auth_payload_with_monotonic(
        &mut self,
        auth: &AuthPayload,
        transcript_h3: &[u8; 32],
        optional_psk: Option<&[u8; 32]>,
        now_unix: u64,
        now_mono: Instant,
    ) -> Result<(), MorphError> {
        self.verify_auth_payload_with_server_and_monotonic(
            auth,
            transcript_h3,
            None,
            optional_psk,
            now_unix,
            now_mono,
        )
    }

    /// Full monotonic + optional target-server (`S_bundle`) digest authentication gate.
    pub fn verify_auth_payload_with_server_and_monotonic(
        &mut self,
        auth: &AuthPayload,
        transcript_h3: &[u8; 32],
        server_bundle_digest: Option<&[u8; 32]>,
        optional_psk: Option<&[u8; 32]>,
        now_unix: u64,
        now_mono: Instant,
    ) -> Result<(), MorphError> {
        if now_unix.abs_diff(auth.client_ts) > MAX_CLOCK_SKEW_SECS {
            return Err(MorphError::ReplayDetected);
        }
        match auth.auth_mode {
            AUTH_MODE_VOPRF => self
                .verify_and_spend(auth.epoch_id, &auth.credential)
                .map_err(MorphError::from),
            AUTH_MODE_VOPRF_BOUND => {
                let digest = server_bundle_digest.ok_or(MorphError::AuthRejected)?;
                self.verify_and_spend_for_server(auth.epoch_id, digest, &auth.credential)
                    .map_err(MorphError::from)
            }
            AUTH_MODE_DIRECT_PSK | AUTH_MODE_DIRECT_PSK_MUTUAL => {
                let psk = optional_psk.ok_or(MorphError::AuthRejected)?;
                morphpq_core::verify_direct_psk(psk, auth, transcript_h3)?;
                if auth.credential[32..64].ct_eq(&[0u8; 32]).unwrap_u8() != 1 {
                    return Err(MorphError::AuthRejected);
                }
                let bucket = now_unix / PSK_REPLAY_BUCKET_SECS;
                let mut insert_prev = false;
                match self.psk_replay_bucket {
                    None => {
                        self.psk_replay_bucket = Some(bucket);
                        self.psk_regression_quarantine_until = None;
                    }
                    Some(cur) if bucket == cur => {
                        self.psk_regression_quarantine_until = None;
                    }
                    Some(cur) if bucket == cur + 1 => {
                        self.psk_replay_prev = core::mem::take(&mut self.psk_replay_cur);
                        self.psk_replay_bucket = Some(bucket);
                        self.psk_regression_quarantine_until = None;
                    }
                    Some(cur) if bucket > cur + 1 => {
                        self.psk_replay_cur.clear();
                        self.psk_replay_prev.clear();
                        self.psk_replay_bucket = Some(bucket);
                        self.psk_regression_quarantine_until = None;
                    }
                    Some(cur) if cur - bucket == 1 => {
                        // Backward NTP step of 1 bucket: check both buckets and record into `prev`
                        // so a later forward step back to `cur` cannot lose the entry.
                        insert_prev = true;
                        self.psk_regression_quarantine_until = None;
                    }
                    Some(_) => {
                        // Clock stepped backwards > 1 bucket: hold a 65s monotonic quarantine
                        // (> 2 * MAX_CLOCK_SKEW_SECS) before cleanly re-anchoring `bucket` so
                        // NTP corrections never permanently brick Direct-PSK (`HIGH-11`).
                        match self.psk_regression_quarantine_until {
                            None => {
                                self.psk_regression_quarantine_until =
                                    Some(now_mono + Duration::from_secs(PSK_REPLAY_BUCKET_SECS));
                                return Err(MorphError::ReplayDetected);
                            }
                            Some(until) if now_mono < until => {
                                return Err(MorphError::ReplayDetected);
                            }
                            Some(_) => {
                                self.psk_replay_prev = core::mem::take(&mut self.psk_replay_cur);
                                self.psk_replay_bucket = Some(bucket);
                                self.psk_regression_quarantine_until = None;
                            }
                        }
                    }
                }
                if self.psk_replay_cur.contains(transcript_h3)
                    || self.psk_replay_prev.contains(transcript_h3)
                {
                    return Err(MorphError::ReplayDetected);
                }
                if insert_prev {
                    if self.psk_replay_prev.len() >= self.max_psk_replay {
                        return Err(MorphError::AuthRejected);
                    }
                    self.psk_replay_prev.insert(*transcript_h3);
                } else {
                    if self.psk_replay_cur.len() >= self.max_psk_replay {
                        return Err(MorphError::AuthRejected);
                    }
                    self.psk_replay_cur.insert(*transcript_h3);
                }
                Ok(())
            }
            _ => Err(MorphError::AuthRejected),
        }
    }
}

#[inline]
fn ct_select_32(a: &[u8; 32], b: &[u8; 32], choice_bit: u8) -> [u8; 32] {
    let mask = 0u8.wrapping_sub(choice_bit & 1);
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] ^ (mask & (a[i] ^ b[i]));
    }
    out
}

/// Concurrency-unlimited `ROS`-immune single-use Clause Blind-Schnorr nonce (`FPS20`, EUROCRYPT 2020, `Faz D.2`).
///
/// Pre-commits a secret coin `branch in {0, 1}` alongside two independent nonces `(k0, k1)` BEFORE
/// observing `(c_0, c_1)` and reveals ONLY `(branch, s_branch)`, reducing any `Q`-session Wagner/BLLOR
/// `ROS` solver's success probability to `2^{-Q}` without ANY `MAX_SAFE_CONCURRENT_NONCES = 2` bottleneck.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ClauseIssuerNonce {
    k0: Scalar,
    k1: Scalar,
    branch: u8,
    #[zeroize(skip)]
    epoch_id: u32,
    #[zeroize(skip)]
    pk_bytes: [u8; 32],
}

impl fmt::Debug for ClauseIssuerNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClauseIssuerNonce")
            .field("epoch_id", &self.epoch_id)
            .field("state", &"[REDACTED]")
            .finish()
    }
}

impl IssuerKeypair {
    /// `FPS20` Clause Blind-Schnorr Step 1 (Concurrency-Unlimited, `ROS`-Immune, `Faz D.2`):
    /// Sample independent `(k_0, k_1)` + secret pre-committed `branch in {0, 1}` and return
    /// `(ClauseIssuerNonce, R_0 || R_1)` with **zero** `open_nonces <= 2` cap.
    pub fn start_clause_signing<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
    ) -> (ClauseIssuerNonce, [u8; CLAUSE_COMMITMENTS_LEN]) {
        let k0 = random_nonzero_scalar(rng);
        let mut k1 = random_nonzero_scalar(rng);
        while k1 == k0 {
            k1 = random_nonzero_scalar(rng);
        }
        let branch = (rng.next_u32() & 1) as u8;
        let r0_bytes = RistrettoPoint::mul_base(&k0).compress().to_bytes();
        let r1_bytes = RistrettoPoint::mul_base(&k1).compress().to_bytes();
        let mut pair = [0u8; CLAUSE_COMMITMENTS_LEN];
        pair[..32].copy_from_slice(&r0_bytes);
        pair[32..64].copy_from_slice(&r1_bytes);
        (
            ClauseIssuerNonce {
                k0,
                k1,
                branch,
                epoch_id: self.epoch_id,
                pk_bytes: self.pk_bytes,
            },
            pair,
        )
    }

    /// `FPS20` Clause Blind-Schnorr Step 3 (`[DISC-35]`, `[DISC-36]`):
    /// Reject degenerate `c_0 == c_1`, select `(k_b, c_b)` in constant time, zeroize both nonces,
    /// and return `branch (1B) || s_b (32B)`.
    pub fn sign_clause_blinded(
        &self,
        nonce: ClauseIssuerNonce,
        challenges: &[u8; CLAUSE_CHALLENGES_LEN],
    ) -> Result<[u8; CLAUSE_RESPONSE_LEN], AuthError> {
        let pk_match = nonce.pk_bytes.ct_eq(&self.pk_bytes).unwrap_u8() == 1;
        if nonce.epoch_id != self.epoch_id || !pk_match {
            return Err(AuthError::NonceMismatch);
        }
        let mut c0_raw = [0u8; 32];
        let mut c1_raw = [0u8; 32];
        c0_raw.copy_from_slice(&challenges[..32]);
        c1_raw.copy_from_slice(&challenges[32..64]);
        if c0_raw.ct_eq(&c1_raw).unwrap_u8() == 1 {
            return Err(AuthError::InvalidChallenge);
        }
        let c0_opt: Option<Scalar> = Scalar::from_canonical_bytes(c0_raw).into();
        let c1_opt: Option<Scalar> = Scalar::from_canonical_bytes(c1_raw).into();
        let (Some(_c0), Some(_c1)) = (c0_opt, c1_opt) else {
            return Err(AuthError::InvalidChallenge);
        };

        let b = nonce.branch & 1;
        let k0_bytes = Zeroizing::new(nonce.k0.to_bytes());
        let k1_bytes = Zeroizing::new(nonce.k1.to_bytes());
        let kb_bytes = Zeroizing::new(ct_select_32(&k0_bytes, &k1_bytes, b));
        let cb_bytes = Zeroizing::new(ct_select_32(&c0_raw, &c1_raw, b));
        drop(nonce);

        let mut k_b: Scalar = Option::from(Scalar::from_canonical_bytes(*kb_bytes))
            .ok_or(AuthError::InvalidCommitment)?;
        let mut c_b: Scalar = Option::from(Scalar::from_canonical_bytes(*cb_bytes))
            .ok_or(AuthError::InvalidChallenge)?;
        let mut s_b = k_b + c_b * self.sk;
        k_b.zeroize();
        c_b.zeroize();

        let mut resp = [0u8; CLAUSE_RESPONSE_LEN];
        resp[0] = b;
        resp[1..33].copy_from_slice(&s_b.to_bytes());
        s_b.zeroize();
        Ok(resp)
    }
}

/// Client-side `FPS20` Clause Blind-Schnorr state producing standard 64-byte `BlindToken`s
/// verifiable offline by unmodified `EpochVerifier` (`0` secret keys on VPN nodes, `[DISC-34]`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ClientClauseBlindSession {
    #[zeroize(skip)]
    epoch_id: u32,
    #[zeroize(skip)]
    issuer_pk: RistrettoPoint,
    alpha0_bytes: [u8; 32],
    alpha1_bytes: [u8; 32],
    r0_prime_bytes: [u8; 32],
    r1_prime_bytes: [u8; 32],
    c0_prime_bytes: [u8; 32],
    c1_prime_bytes: [u8; 32],
}

impl fmt::Debug for ClientClauseBlindSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientClauseBlindSession")
            .field("epoch_id", &self.epoch_id)
            .field("state", &"[REDACTED]")
            .finish()
    }
}

impl ClientClauseBlindSession {
    /// `FPS20` Step 2a (Unbound `0x02`): blind `(R_0, R_1)` with 4 independent uniform scalars.
    pub fn blind<R: RngCore + CryptoRng>(
        rng: &mut R,
        epoch_id: u32,
        issuer_pk: &[u8; 32],
        commitments: &[u8; CLAUSE_COMMITMENTS_LEN],
    ) -> Result<(Self, [u8; CLAUSE_CHALLENGES_LEN]), AuthError> {
        Self::blind_inner(rng, epoch_id, issuer_pk, commitments, None)
    }

    /// `FPS20` Step 2b (Zero-Trust Node-Bound `0x04`): blind `(R_0, R_1)` bound to `BLAKE3(S_bundle)`
    /// while leaking **0 bits** of `server_bundle_digest` to the Control Plane.
    pub fn blind_for_server<R: RngCore + CryptoRng>(
        rng: &mut R,
        epoch_id: u32,
        issuer_pk: &[u8; 32],
        commitments: &[u8; CLAUSE_COMMITMENTS_LEN],
        server_bundle_digest: &[u8; 32],
    ) -> Result<(Self, [u8; CLAUSE_CHALLENGES_LEN]), AuthError> {
        Self::blind_inner(rng, epoch_id, issuer_pk, commitments, Some(server_bundle_digest))
    }

    fn blind_inner<R: RngCore + CryptoRng>(
        rng: &mut R,
        epoch_id: u32,
        issuer_pk: &[u8; 32],
        commitments: &[u8; CLAUSE_COMMITMENTS_LEN],
        server_digest: Option<&[u8; 32]>,
    ) -> Result<(Self, [u8; CLAUSE_CHALLENGES_LEN]), AuthError> {
        if commitments[..32].ct_eq(&commitments[32..64]).unwrap_u8() == 1 {
            return Err(AuthError::InvalidCommitment);
        }
        let pk = decompress_non_identity(issuer_pk, AuthError::InvalidPublicKey)?;
        let mut r0_raw = [0u8; 32];
        let mut r1_raw = [0u8; 32];
        r0_raw.copy_from_slice(&commitments[..32]);
        r1_raw.copy_from_slice(&commitments[32..64]);
        let r0 = decompress_non_identity(&r0_raw, AuthError::InvalidCommitment)?;
        let r1 = decompress_non_identity(&r1_raw, AuthError::InvalidCommitment)?;

        for _ in 0..8 {
            let mut a0 = Scalar::random(rng);
            let mut b0 = Scalar::random(rng);
            let mut a1 = Scalar::random(rng);
            let mut b1 = Scalar::random(rng);
            let r0_p = r0 + RistrettoPoint::mul_base(&a0) + b0 * pk;
            let r1_p = r1 + RistrettoPoint::mul_base(&a1) + b1 * pk;
            if r0_p.is_identity() || r1_p.is_identity() {
                a0.zeroize();
                b0.zeroize();
                a1.zeroize();
                b1.zeroize();
                continue;
            }
            let r0_pb = r0_p.compress().to_bytes();
            let r1_pb = r1_p.compress().to_bytes();
            let c0_p = match server_digest {
                Some(d) => hash_to_scalar_node_bound(epoch_id, issuer_pk, &r0_pb, d),
                None => hash_to_scalar(epoch_id, issuer_pk, &r0_pb),
            };
            let c1_p = match server_digest {
                Some(d) => hash_to_scalar_node_bound(epoch_id, issuer_pk, &r1_pb, d),
                None => hash_to_scalar(epoch_id, issuer_pk, &r1_pb),
            };
            let mut c0_blind = c0_p + b0;
            let mut c1_blind = c1_p + b1;
            b0.zeroize();
            b1.zeroize();
            let c0_b = c0_blind.to_bytes();
            let c1_b = c1_blind.to_bytes();
            c0_blind.zeroize();
            c1_blind.zeroize();
            if c0_b.ct_eq(&c1_b).unwrap_u8() == 1 {
                a0.zeroize();
                a1.zeroize();
                continue;
            }
            let a0_b = a0.to_bytes();
            let a1_b = a1.to_bytes();
            a0.zeroize();
            a1.zeroize();
            let mut pair = [0u8; CLAUSE_CHALLENGES_LEN];
            pair[..32].copy_from_slice(&c0_b);
            pair[32..64].copy_from_slice(&c1_b);
            return Ok((
                Self {
                    epoch_id,
                    issuer_pk: pk,
                    alpha0_bytes: a0_b,
                    alpha1_bytes: a1_b,
                    r0_prime_bytes: r0_pb,
                    r1_prime_bytes: r1_pb,
                    c0_prime_bytes: c0_p.to_bytes(),
                    c1_prime_bytes: c1_p.to_bytes(),
                },
                pair,
            ));
        }
        Err(AuthError::InvalidCommitment)
    }

    /// `FPS20` Step 4: verify `branch in {0, 1}`, unblind `s' = s_b + alpha_b`, verify
    /// `s' * G == R'_b + c'_b * PK`, and emit a wire-compatible 64-byte `BlindToken`.
    pub fn unblind_and_verify(
        self,
        resp: &[u8; CLAUSE_RESPONSE_LEN],
    ) -> Result<BlindToken, AuthError> {
        let b = resp[0];
        if b > 1 {
            return Err(AuthError::InvalidSignature);
        }
        let mut sb_raw = [0u8; 32];
        sb_raw.copy_from_slice(&resp[1..33]);
        let mut s_b: Scalar = Option::from(Scalar::from_canonical_bytes(sb_raw))
            .ok_or(AuthError::InvalidSignature)?;
        sb_raw.zeroize();

        let alpha_b_raw = Zeroizing::new(ct_select_32(&self.alpha0_bytes, &self.alpha1_bytes, b));
        let r_pb = ct_select_32(&self.r0_prime_bytes, &self.r1_prime_bytes, b);
        let cp_b_raw = Zeroizing::new(ct_select_32(&self.c0_prime_bytes, &self.c1_prime_bytes, b));

        let mut alpha_b: Scalar = Option::from(Scalar::from_canonical_bytes(*alpha_b_raw))
            .ok_or(AuthError::InvalidSignature)?;
        let c_prime: Scalar = Option::from(Scalar::from_canonical_bytes(*cp_b_raw))
            .ok_or(AuthError::InvalidSignature)?;
        let r_prime = decompress_non_identity(&r_pb, AuthError::InvalidSignature)?;

        let mut s_prime = s_b + alpha_b;
        s_b.zeroize();
        alpha_b.zeroize();

        let lhs = RistrettoPoint::mul_base(&s_prime).compress();
        let rhs = (r_prime + c_prime * self.issuer_pk).compress();
        if lhs.as_bytes().ct_eq(rhs.as_bytes()).unwrap_u8() != 1 {
            s_prime.zeroize();
            return Err(AuthError::InvalidSignature);
        }
        let mut token = [0u8; BLIND_TOKEN_LEN];
        token[..32].copy_from_slice(&r_pb);
        token[32..64].copy_from_slice(&s_prime.to_bytes());
        s_prime.zeroize();
        Ok(BlindToken(token))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use morphpq_core::{
        server_respond, ClientHandshake, PaddingProfile, ServerMeta, StaticServerKeypair,
    };
    use rand_core::OsRng;

    fn issue_blind_token(issuer: &IssuerKeypair) -> BlindToken {
        let mut rng = OsRng;
        let (nonce, r_bytes) = issuer.start_signing(&mut rng).unwrap();
        let pk_bytes = issuer.public_key_bytes();
        let (session, blinded_c) =
            ClientBlindSession::blind(&mut rng, issuer.epoch_id(), &pk_bytes, &r_bytes).unwrap();
        let s_bytes = issuer.sign_blinded(nonce, blinded_c).unwrap();
        session.unblind_and_verify(&s_bytes).unwrap()
    }

    #[test]
    fn ros_global_concurrent_nonce_cap_and_drop_release() {
        let mut rng = OsRng;
        // Faz D.2 (`FPS20` Clause Blind-Schnorr): 512 simultaneous open sessions on ONE key succeed
        // with zero `MAX_SAFE_CONCURRENT_NONCES = 2` bottleneck and verify offline in `EpochVerifier`!
        {
            let clause_issuer = IssuerKeypair::generate(&mut rng, 77_700);
            let pk = clause_issuer.public_key_bytes();
            let srv_digest = [0xD2u8; 32];
            let mut verifier = EpochVerifier::new(77_700, pk, DEFAULT_MAX_SPENT)
                .unwrap()
                .with_require_node_bound(true);
            let mut open_sessions = Vec::with_capacity(512);
            for _ in 0..512 {
                let (cnonce, r_pair) = clause_issuer.start_clause_signing(&mut rng);
                let (csess, c_pair) = ClientClauseBlindSession::blind_for_server(
                    &mut rng,
                    77_700,
                    &pk,
                    &r_pair,
                    &srv_digest,
                )
                .unwrap();
                open_sessions.push((cnonce, csess, c_pair));
            }
            // Degenerate c_0 == c_1 MUST be rejected (`[DISC-36]`):
            let (bad_nonce, _) = clause_issuer.start_clause_signing(&mut rng);
            let mut dup_c = [0u8; CLAUSE_CHALLENGES_LEN];
            dup_c[..32].copy_from_slice(&open_sessions[0].2[..32]);
            dup_c[32..64].copy_from_slice(&open_sessions[0].2[..32]);
            assert_eq!(
                clause_issuer.sign_clause_blinded(bad_nonce, &dup_c).unwrap_err(),
                AuthError::InvalidChallenge
            );
            for (idx, (cnonce, csess, c_pair)) in open_sessions.into_iter().enumerate() {
                let resp = clause_issuer.sign_clause_blinded(cnonce, &c_pair).unwrap();
                assert!(resp[0] <= 1);
                let tok = csess.unblind_and_verify(&resp).unwrap();
                verify_node_bound_blind_token(77_700, &pk, &srv_digest, tok.as_bytes()).unwrap();
                let ap = AuthPayload {
                    auth_mode: AUTH_MODE_VOPRF_BOUND,
                    epoch_id: 77_700,
                    client_ts: 1_800_000_000,
                    morph_caps: 0x11,
                    credential: tok.to_bytes(),
                    client_sender_idx: (idx as u64).to_le_bytes(),
                };
                verifier
                    .verify_auth_payload_for_server(&ap, &[0x55; 32], &srv_digest, None, 1_800_000_000)
                    .unwrap();
            }
        }

        // Default cap is 2, and attempting to raise above MAX_SAFE_CONCURRENT_NONCES clamps to 2.
        let issuer = IssuerKeypair::generate(&mut rng, 999).with_max_concurrent_nonces(64);
        assert_eq!(issuer.max_concurrent_nonces(), MAX_SAFE_CONCURRENT_NONCES);
        assert_eq!(issuer.open_nonce_count(), 0);

        let (n1, _r1) = issuer.start_signing(&mut rng).unwrap();
        assert_eq!(issuer.open_nonce_count(), 1);
        let (n2, r2) = issuer.start_signing(&mut rng).unwrap();
        assert_eq!(issuer.open_nonce_count(), 2);

        // 3rd concurrent open nonce against the same issuer key MUST be rejected (ROS shield).
        assert_eq!(
            issuer.start_signing(&mut rng).unwrap_err(),
            AuthError::TooManyConcurrentNonces
        );
        assert_eq!(issuer.open_nonce_count(), 2);

        // Dropping an abandoned nonce immediately releases its slot without deadlock.
        drop(n1);
        assert_eq!(issuer.open_nonce_count(), 1);

        let (n3, _r3) = issuer.start_signing(&mut rng).unwrap();
        assert_eq!(issuer.open_nonce_count(), 2);
        assert_eq!(
            issuer.start_signing(&mut rng).unwrap_err(),
            AuthError::TooManyConcurrentNonces
        );

        // Completing signing via sign_blinded also releases the slot atomically.
        let pk = issuer.public_key_bytes();
        let (cs, c_bytes) = ClientBlindSession::blind(&mut rng, 999, &pk, &r2).unwrap();
        let s_bytes = issuer.sign_blinded(n2, c_bytes).unwrap();
        assert!(cs.unblind_and_verify(&s_bytes).is_ok());
        assert_eq!(issuer.open_nonce_count(), 1);

        drop(n3);
        assert_eq!(issuer.open_nonce_count(), 0);

        // Clamping 0 -> 1 enforces strict serial signing.
        let serial = IssuerKeypair::generate(&mut rng, 1000).with_max_concurrent_nonces(0);
        assert_eq!(serial.max_concurrent_nonces(), 1);
        let (_s1, _) = serial.start_signing(&mut rng).unwrap();
        assert_eq!(
            serial.start_signing(&mut rng).unwrap_err(),
            AuthError::TooManyConcurrentNonces
        );
    }

    #[test]
    fn honest_blind_issue_and_offline_verify() {
        let mut rng = OsRng;
        let issuer = IssuerKeypair::generate(&mut rng, 20_100);
        let token = issue_blind_token(&issuer);
        assert!(verify_blind_token(issuer.epoch_id(), &issuer.public_key_bytes(), token.as_bytes()).is_ok());

        // Non-canonical and identity inputs rejected
        let identity = [0u8; 32];
        let (nonce, r_bytes) = issuer.start_signing(&mut rng).unwrap();
        assert_ne!(&token.as_bytes()[..32], &r_bytes);
        assert_eq!(
            ClientBlindSession::blind(&mut rng, 20_100, &identity, &r_bytes).unwrap_err(),
            AuthError::InvalidPublicKey
        );
        assert_eq!(
            ClientBlindSession::blind(&mut rng, 20_100, &issuer.public_key_bytes(), &identity).unwrap_err(),
            AuthError::InvalidCommitment
        );
        // Non-canonical challenge scalar rejected and nonce consumed
        assert_eq!(issuer.sign_blinded(nonce, [0xFFu8; 32]).unwrap_err(), AuthError::InvalidChallenge);
        assert_eq!(issuer.open_nonce_count(), 0);
        // Cross-keypair nonce rejected and slot released on original keypair
        let other = IssuerKeypair::generate(&mut rng, 20_100);
        let (other_nonce, _) = other.start_signing(&mut rng).unwrap();
        assert_eq!(other.open_nonce_count(), 1);
        assert_eq!(issuer.sign_blinded(other_nonce, [1u8; 32]).unwrap_err(), AuthError::NonceMismatch);
        assert_eq!(other.open_nonce_count(), 0);
    }

    #[test]
    fn tampered_s_or_r_prime_rejected() {
        let mut rng = OsRng;
        let issuer = IssuerKeypair::generate(&mut rng, 42);
        let pk = issuer.public_key_bytes();
        let token = issue_blind_token(&issuer);

        let mut bad_r = token.to_bytes();
        bad_r[0] ^= 0x01;
        assert!(verify_blind_token(42, &pk, &bad_r).is_err());

        let mut bad_s = token.to_bytes();
        bad_s[32] ^= 0x01;
        assert!(verify_blind_token(42, &pk, &bad_s).is_err());

        // Non-canonical s' scalar (>= l) rejected
        let mut non_canon_s = token.to_bytes();
        non_canon_s[32..64].copy_from_slice(&[0xFFu8; 32]);
        assert_eq!(verify_blind_token(42, &pk, &non_canon_s), Err(AuthError::InvalidToken));

        // Tampered issuer response rejected during client unblinding
        let (nonce, r_bytes) = issuer.start_signing(&mut rng).unwrap();
        let (session, blinded_c) = ClientBlindSession::blind(&mut rng, 42, &pk, &r_bytes).unwrap();
        let mut s_bytes = issuer.sign_blinded(nonce, blinded_c).unwrap();
        s_bytes[0] ^= 0x01;
        assert_eq!(session.unblind_and_verify(&s_bytes).unwrap_err(), AuthError::InvalidSignature);
    }

    #[test]
    fn wrong_epoch_and_grace_rotation() {
        let mut rng = OsRng;
        let epoch1 = IssuerKeypair::generate(&mut rng, 100);
        let epoch2 = IssuerKeypair::generate(&mut rng, 101);
        let tok1 = issue_blind_token(&epoch1);
        let tok2 = issue_blind_token(&epoch2);

        // Token bound to epoch 100 must not verify under epoch 101
        assert_eq!(
            verify_blind_token(101, &epoch1.public_key_bytes(), tok1.as_bytes()),
            Err(AuthError::InvalidSignature)
        );

        let mut verifier = EpochVerifier::new(100, epoch1.public_key_bytes(), 16).unwrap();
        assert_eq!(verifier.verify_and_spend(101, tok2.as_bytes()), Err(AuthError::UnknownEpoch));

        // Rotate to epoch 101: epoch 100 becomes grace and still works once
        verifier.rotate_epoch(101, epoch2.public_key_bytes()).unwrap();
        assert_eq!(verifier.active_epoch(), Some(101));
        assert_eq!(verifier.grace_epoch(), Some(100));
        assert!(verifier.verify_and_spend(100, tok1.as_bytes()).is_ok());
        assert!(verifier.verify_and_spend(101, tok2.as_bytes()).is_ok());
        assert_eq!(verifier.spent_count(), 2);

        // Expiring grace rejects epoch 100 and reclaims spent memory
        verifier.expire_grace_epoch();
        assert_eq!(verifier.spent_count(), 1);
        assert_eq!(verifier.verify_and_spend(100, tok1.as_bytes()), Err(AuthError::UnknownEpoch));
    }

    #[test]
    fn double_spend_and_spent_cap_rejected() {
        let mut rng = OsRng;
        let issuer = IssuerKeypair::generate(&mut rng, 7);
        let t1 = issue_blind_token(&issuer);
        let t2 = issue_blind_token(&issuer);
        let t3 = issue_blind_token(&issuer);

        let mut verifier = EpochVerifier::new(7, issuer.public_key_bytes(), 2).unwrap();
        assert!(verifier.verify_and_spend(7, t1.as_bytes()).is_ok());
        assert_eq!(verifier.verify_and_spend(7, t1.as_bytes()), Err(AuthError::TokenAlreadySpent));
        assert!(verifier.verify_and_spend(7, t2.as_bytes()).is_ok());
        assert_eq!(verifier.verify_and_spend(7, t3.as_bytes()), Err(AuthError::SpentSetFull));
    }

    #[test]
    fn direct_psk_accept_and_reject() {
        let psk = [0xABu8; 32];
        let wrong_psk = [0xCDu8; 32];
        let h3 = [0x55u8; 32];
        let now = 1_796_630_000u64;

        let mut cred = [0u8; 64];
        cred[..32].copy_from_slice(&morphpq_core::compute_direct_psk_tag(&psk, &h3));
        let auth = AuthPayload {
            auth_mode: AUTH_MODE_DIRECT_PSK,
            epoch_id: 0,
            client_ts: now + 15,
            morph_caps: 0x0F,
            credential: cred,
            client_sender_idx: [1; 8],
        };

        let mut verifier = EpochVerifier::psk_only();
        assert!(verifier.verify_auth_payload(&auth, &h3, Some(&psk), now).is_ok());
        assert_eq!(
            verifier.verify_auth_payload(&auth, &h3, Some(&wrong_psk), now),
            Err(MorphError::AuthRejected)
        );
        assert_eq!(
            verifier.verify_auth_payload(&auth, &h3, None, now),
            Err(MorphError::AuthRejected)
        );

        // Stale timestamp (> 30s skew) rejected
        assert_eq!(
            verifier.verify_auth_payload(&auth, &h3, Some(&psk), now + 100),
            Err(MorphError::ReplayDetected)
        );
    }

    #[test]
    fn full_morphpq_core_handshake_roundtrip_with_blind_token() {
        let mut rng = OsRng;
        let now = 1_796_630_000u64;
        let epoch_id = 20_794u32;

        let issuer = IssuerKeypair::generate(&mut rng, epoch_id);
        let token = issue_blind_token(&issuer);

        let server_kp = StaticServerKeypair::generate(&mut rng).unwrap();
        let bundle = server_kp.public_bundle();
        let mut verifier = EpochVerifier::new(epoch_id, issuer.public_key_bytes(), 1024).unwrap();

        let auth = AuthPayload {
            auth_mode: AUTH_MODE_VOPRF,
            epoch_id,
            client_ts: now,
            morph_caps: 0x0F,
            credential: token.to_bytes(),
            client_sender_idx: [0x11; 8],
        };

        let (client_hs, ch_bytes) =
            ClientHandshake::initiate(&mut rng, bundle.clone(), auth.clone(), None, None).unwrap();

        let server_meta = ServerMeta {
            server_session_id: [0x99; 8],
            assigned_tun_v4: [10, 66, 0, 2],
            assigned_tun_v6: [0xfd, 0x70, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            keepalive_sec: 25,
            active_shell: 0,
            padding_profile: PaddingProfile::Balanced,
            rekey_mb: 512,
        };

        let (rx_auth, sh_bytes, server_keys) = server_respond(
            &mut rng,
            &server_kp,
            &ch_bytes,
            server_meta.clone(),
            |a, h3| verifier.verify_auth_payload(a, h3, None, now),
        )
        .unwrap();
        assert_eq!(rx_auth.epoch_id, epoch_id);

        let (rx_meta, client_keys) = client_hs.finalize(&sh_bytes).unwrap();
        assert_eq!(rx_meta, server_meta);
        assert_eq!(client_keys.tx_c2s, server_keys.tx_c2s);
        assert_eq!(client_keys.tx_s2c, server_keys.tx_s2c);

        // Replaying the same spent blind token in a new handshake must fail with ReplayDetected
        let (_client_hs2, ch_replay) =
            ClientHandshake::initiate(&mut rng, bundle, auth, None, None).unwrap();
        let replay_res = server_respond(
            &mut rng,
            &server_kp,
            &ch_replay,
            server_meta,
            |a, h3| verifier.verify_auth_payload(a, h3, None, now),
        );
        assert_eq!(replay_res.err(), Some(MorphError::ReplayDetected));
    }

    #[test]
    fn direct_psk_replay_within_skew_window_rejected_and_buckets_rotate() {
        let mut rng = OsRng;
        let psk = [0x7Bu8; 32];
        let now = 1_796_630_000u64;

        let server_kp = StaticServerKeypair::generate(&mut rng).unwrap();
        let bundle = server_kp.public_bundle();
        let mut verifier = EpochVerifier::psk_only();

        let auth = AuthPayload {
            auth_mode: AUTH_MODE_DIRECT_PSK,
            epoch_id: 0,
            client_ts: now,
            morph_caps: 0x0F,
            credential: [0u8; 64],
            client_sender_idx: [0x22; 8],
        };
        let (client_hs, ch_bytes) =
            ClientHandshake::initiate(&mut rng, bundle.clone(), auth.clone(), Some(&psk), None)
                .unwrap();

        let meta = ServerMeta {
            server_session_id: [0x33; 8],
            assigned_tun_v4: [10, 66, 0, 5],
            assigned_tun_v6: [0xfd, 0x70, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5],
            keepalive_sec: 25,
            active_shell: 0,
            padding_profile: PaddingProfile::Balanced,
            rekey_mb: 512,
        };

        // First ClientHello succeeds.
        let (_rx_auth, sh_bytes, _skeys) = server_respond(
            &mut rng,
            &server_kp,
            &ch_bytes,
            meta.clone(),
            |a, h3| verifier.verify_auth_payload(a, h3, Some(&psk), now),
        )
        .unwrap();
        client_hs.finalize(&sh_bytes).unwrap();

        // Replaying the exact same ClientHello immediately or +25s later (even across a 35s
        // bucket boundary!) MUST be rejected with ReplayDetected.
        let replay_same_ts = server_respond(
            &mut rng,
            &server_kp,
            &ch_bytes,
            meta.clone(),
            |a, h3| verifier.verify_auth_payload(a, h3, Some(&psk), now),
        );
        assert_eq!(replay_same_ts.err(), Some(MorphError::ReplayDetected));

        let replay_cross_bucket = server_respond(
            &mut rng,
            &server_kp,
            &ch_bytes,
            meta.clone(),
            |a, h3| verifier.verify_auth_payload(a, h3, Some(&psk), now + 29),
        );
        assert_eq!(replay_cross_bucket.err(), Some(MorphError::ReplayDetected));

        // A genuinely fresh ClientHello with a new ephemeral keypair succeeds.
        let (client_hs2, ch_fresh) =
            ClientHandshake::initiate(&mut rng, bundle, auth, Some(&psk), None).unwrap();
        let (_rx_auth2, sh_bytes2, _skeys2) = server_respond(
            &mut rng,
            &server_kp,
            &ch_fresh,
            meta,
            |a, h3| verifier.verify_auth_payload(a, h3, Some(&psk), now + 29),
        )
        .unwrap();
        client_hs2.finalize(&sh_bytes2).unwrap();
    }

    #[test]
    fn monotonic_epoch_rotation_rejects_rollback_and_preserves_spent_sets_on_idempotent_reload() {
        let mut rng = OsRng;
        let ep100 = IssuerKeypair::generate(&mut rng, 100);
        let ep101 = IssuerKeypair::generate(&mut rng, 101);
        let ep101_alt = IssuerKeypair::generate(&mut rng, 101);
        let ep99 = IssuerKeypair::generate(&mut rng, 99);

        let tok100 = issue_blind_token(&ep100);
        let tok101 = issue_blind_token(&ep101);

        let mut verifier =
            EpochVerifier::new(100, ep100.public_key_bytes(), DEFAULT_MAX_SPENT).unwrap();
        verifier.verify_and_spend(100, tok100.as_bytes()).unwrap();

        // Advance forward 100 -> 101 (100 moves into grace with its spent set intact).
        verifier.rotate_epoch(101, ep101.public_key_bytes()).unwrap();
        verifier.verify_and_spend(101, tok101.as_bytes()).unwrap();
        assert_eq!(verifier.spent_count(), 2);

        // Idempotent reload of same active (101, pk101) AND same grace (100, pk100) MUST succeed
        // AND preserve BOTH spent sets (spent tokens remain blocked!).
        verifier.rotate_epoch(101, ep101.public_key_bytes()).unwrap();
        verifier
            .set_grace_epoch(100, ep100.public_key_bytes())
            .unwrap();
        assert_eq!(verifier.spent_count(), 2);
        assert_eq!(
            verifier.verify_and_spend(100, tok100.as_bytes()),
            Err(AuthError::TokenAlreadySpent)
        );
        assert_eq!(
            verifier.verify_and_spend(101, tok101.as_bytes()),
            Err(AuthError::TokenAlreadySpent)
        );

        // Rollback to lower epoch (99 or 100) or conflicting key for 101 MUST return EpochRollback.
        assert_eq!(
            verifier.rotate_epoch(99, ep99.public_key_bytes()),
            Err(AuthError::EpochRollback)
        );
        assert_eq!(
            verifier.rotate_epoch(100, ep100.public_key_bytes()),
            Err(AuthError::EpochRollback)
        );
        assert_eq!(
            verifier.rotate_epoch(101, ep101_alt.public_key_bytes()),
            Err(AuthError::EpochRollback)
        );
        assert_eq!(
            verifier.set_grace_epoch(101, ep101.public_key_bytes()),
            Err(AuthError::EpochRollback)
        );
    }

    #[test]
    fn direct_psk_replay_fencepost_and_clock_regression_closed() {
        let mut rng = OsRng;
        let issuer = IssuerKeypair::generate(&mut rng, 100);
        let server_kp = StaticServerKeypair::generate(&mut rng).unwrap();
        let bundle = server_kp.public_bundle();
        let psk = [0x42u8; 32];

        let mk_auth = |client_ts: u64| AuthPayload {
            auth_mode: AUTH_MODE_DIRECT_PSK,
            epoch_id: 0,
            client_ts,
            morph_caps: 0x0F,
            credential: [0u8; 64],
            client_sender_idx: [0x22; 8],
        };

        // Exact worst-case fencepost from AUDIT-FIX-5: client_ts = 99 (+30s ahead of server now = 69),
        // valid up through server now = 129 (60s total lifetime). With PSK_REPLAY_BUCKET_SECS = 65,
        // now=69 is bucket 1 and now=129 is STILL bucket 1 (and even crossing 130 moves to prev).
        let (client_hs, ch_bytes) =
            ClientHandshake::initiate(&mut rng, bundle.clone(), mk_auth(99), Some(&psk), None)
                .unwrap();

        let mut verifier =
            EpochVerifier::new(100, issuer.public_key_bytes(), DEFAULT_MAX_SPENT).unwrap();
        let meta = ServerMeta {
            server_session_id: [0x33; 8],
            assigned_tun_v4: [10, 66, 0, 2],
            assigned_tun_v6: [0xfd, 0x70, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            keepalive_sec: 25,
            active_shell: 0,
            padding_profile: PaddingProfile::Balanced,
            rekey_mb: 512,
        };

        let (_, sh_bytes, _) = server_respond(
            &mut rng,
            &server_kp,
            &ch_bytes,
            meta.clone(),
            |a, h3| verifier.verify_auth_payload(a, h3, Some(&psk), 69),
        )
        .unwrap();
        client_hs.finalize(&sh_bytes).unwrap();

        for replay_now in [105u64, 120, 129] {
            let res = server_respond(
                &mut rng,
                &server_kp,
                &ch_bytes,
                meta.clone(),
                |a, h3| verifier.verify_auth_payload(a, h3, Some(&psk), replay_now),
            );
            assert_eq!(
                res.err(),
                Some(MorphError::ReplayDetected),
                "fencepost replay at now={replay_now} MUST be blocked"
            );
        }

        // Cross a bucket boundary (client_ts=159, first seen at now=129 in bucket 1 -> replayed at
        // now=189 in bucket 2): still caught via `psk_replay_prev` because 189 - 129 = 60 < 65.
        let (_, ch2) =
            ClientHandshake::initiate(&mut rng, bundle.clone(), mk_auth(159), Some(&psk), None)
                .unwrap();
        server_respond(&mut rng, &server_kp, &ch2, meta.clone(), |a, h3| {
            verifier.verify_auth_payload(a, h3, Some(&psk), 129)
        })
        .unwrap();
        let replay2 = server_respond(&mut rng, &server_kp, &ch2, meta.clone(), |a, h3| {
            verifier.verify_auth_payload(a, h3, Some(&psk), 189)
        });
        assert_eq!(replay2.err(), Some(MorphError::ReplayDetected));

        // Backward NTP step of 1 bucket (now=128 in bucket 1 while cur=2) is recorded in `prev`
        // and still catches replays; stepping backwards >1 bucket fails closed.
        let (_, ch3) =
            ClientHandshake::initiate(&mut rng, bundle.clone(), mk_auth(128), Some(&psk), None)
                .unwrap();
        server_respond(&mut rng, &server_kp, &ch3, meta.clone(), |a, h3| {
            verifier.verify_auth_payload(a, h3, Some(&psk), 128)
        })
        .unwrap();
        let replay3 = server_respond(&mut rng, &server_kp, &ch3, meta.clone(), |a, h3| {
            verifier.verify_auth_payload(a, h3, Some(&psk), 128)
        });
        assert_eq!(replay3.err(), Some(MorphError::ReplayDetected));

        let (_, ch4) =
            ClientHandshake::initiate(&mut rng, bundle, mk_auth(50), Some(&psk), None).unwrap();
        let regressed = server_respond(&mut rng, &server_kp, &ch4, meta, |a, h3| {
            verifier.verify_auth_payload(a, h3, Some(&psk), 50)
        });
        assert_eq!(regressed.err(), Some(MorphError::ReplayDetected));
    }

    #[test]
    fn rollback_spend_restores_token_on_capacity_failure() {
        let mut rng = OsRng;
        let issuer = IssuerKeypair::generate(&mut rng, 100);
        let tok = issue_blind_token(&issuer);
        let mut verifier =
            EpochVerifier::new(100, issuer.public_key_bytes(), DEFAULT_MAX_SPENT).unwrap();

        assert!(!verifier.rollback_spend(100, tok.as_bytes()));
        assert!(!verifier.rollback_spend(999, tok.as_bytes()));

        verifier.verify_and_spend(100, tok.as_bytes()).unwrap();
        assert_eq!(verifier.spent_count(), 1);
        assert_eq!(
            verifier.verify_and_spend(100, tok.as_bytes()),
            Err(AuthError::TokenAlreadySpent)
        );

        assert!(verifier.rollback_spend(100, tok.as_bytes()));
        assert_eq!(verifier.spent_count(), 0);
        assert!(!verifier.rollback_spend(100, tok.as_bytes()));

        // Token can now be spent once after rollback, and not a second time.
        verifier.verify_and_spend(100, tok.as_bytes()).unwrap();
        assert_eq!(
            verifier.verify_and_spend(100, tok.as_bytes()),
            Err(AuthError::TokenAlreadySpent)
        );
    }

    #[test]
    fn high11_grace_rollback_and_expired_epoch_resurrection_rejected() {
        let mut rng = OsRng;
        let ep99 = IssuerKeypair::generate(&mut rng, 99);
        let ep100 = IssuerKeypair::generate(&mut rng, 100);
        let ep101 = IssuerKeypair::generate(&mut rng, 101);
        let tok100 = issue_blind_token(&ep100);

        let mut verifier = EpochVerifier::new(100, ep100.public_key_bytes(), 128).unwrap();
        verifier.verify_and_spend(100, tok100.as_bytes()).unwrap();
        verifier.rotate_epoch(101, ep101.public_key_bytes()).unwrap();

        // Attempting to downgrade grace from 100 -> 99 MUST fail with EpochRollback AND keep 100's spent set intact!
        assert_eq!(
            verifier.set_grace_epoch(99, ep99.public_key_bytes()),
            Err(AuthError::EpochRollback)
        );
        assert_eq!(verifier.grace_epoch(), Some(100));
        assert_eq!(
            verifier.verify_and_spend(100, tok100.as_bytes()),
            Err(AuthError::TokenAlreadySpent)
        );

        // After expiring grace 100, resurrecting 100 or 99 with an empty spent set MUST fail!
        verifier.expire_grace_epoch();
        assert_eq!(
            verifier.set_grace_epoch(100, ep100.public_key_bytes()),
            Err(AuthError::EpochRollback)
        );
        assert_eq!(
            verifier.set_grace_epoch(99, ep99.public_key_bytes()),
            Err(AuthError::EpochRollback)
        );
    }

    #[test]
    fn high11_direct_psk_recovers_after_monotonic_quarantine_following_ntp_step_back() {
        let mut rng = OsRng;
        let server_kp = StaticServerKeypair::generate(&mut rng).unwrap();
        let bundle = server_kp.public_bundle();
        let psk = [0x61u8; 32];
        let mut verifier = EpochVerifier::psk_only();
        let meta = ServerMeta {
            server_session_id: [0x44; 8],
            assigned_tun_v4: [10, 66, 0, 7],
            assigned_tun_v6: [0; 16],
            keepalive_sec: 25,
            active_shell: 0,
            padding_profile: PaddingProfile::Balanced,
            rekey_mb: 512,
        };
        let mk_auth = |ts: u64| AuthPayload {
            auth_mode: AUTH_MODE_DIRECT_PSK,
            epoch_id: 0,
            client_ts: ts,
            morph_caps: 0x0F,
            credential: [0u8; 64],
            client_sender_idx: [0x55; 8],
        };

        let m0 = Instant::now();
        // Server boots with RTC drifted +1 hour ahead (wall = 5000).
        let (_, ch_old) = ClientHandshake::initiate(&mut rng, bundle.clone(), mk_auth(5000), Some(&psk), None).unwrap();
        server_respond(&mut rng, &server_kp, &ch_old, meta.clone(), |a, h3| {
            verifier.verify_auth_payload_with_monotonic(a, h3, Some(&psk), 5000, m0)
        })
        .unwrap();

        // NTP steps wall clock backwards by 1 hour to 1400 (> 1 bucket).
        let (_, ch_new1) = ClientHandshake::initiate(&mut rng, bundle.clone(), mk_auth(1400), Some(&psk), None).unwrap();
        let r1 = server_respond(&mut rng, &server_kp, &ch_new1, meta.clone(), |a, h3| {
            verifier.verify_auth_payload_with_monotonic(a, h3, Some(&psk), 1400, m0 + Duration::from_secs(1))
        });
        assert_eq!(r1.err(), Some(MorphError::ReplayDetected));

        // Still inside 65s monotonic quarantine (+30s): fail closed.
        let (_, ch_new2) = ClientHandshake::initiate(&mut rng, bundle.clone(), mk_auth(1430), Some(&psk), None).unwrap();
        let r2 = server_respond(&mut rng, &server_kp, &ch_new2, meta.clone(), |a, h3| {
            verifier.verify_auth_payload_with_monotonic(a, h3, Some(&psk), 1430, m0 + Duration::from_secs(30))
        });
        assert_eq!(r2.err(), Some(MorphError::ReplayDetected));

        // After 65s monotonic quarantine elapses (+67s): fresh Direct-PSK handshake recovers cleanly!
        let (chs_ok, ch_ok) = ClientHandshake::initiate(&mut rng, bundle, mk_auth(1467), Some(&psk), None).unwrap();
        let (_, sh_ok, _) = server_respond(&mut rng, &server_kp, &ch_ok, meta.clone(), |a, h3| {
            verifier.verify_auth_payload_with_monotonic(a, h3, Some(&psk), 1467, m0 + Duration::from_secs(67))
        })
        .unwrap();
        chs_ok.finalize(&sh_ok).unwrap();

        // Replaying the recovered handshake is still rejected.
        let r_dup = server_respond(&mut rng, &server_kp, &ch_ok, meta, |a, h3| {
            verifier.verify_auth_payload_with_monotonic(a, h3, Some(&psk), 1467, m0 + Duration::from_secs(68))
        });
        assert_eq!(r_dup.err(), Some(MorphError::ReplayDetected));
    }

    #[test]
    fn zero_trust_node_bound_blind_tokens_and_64_shard_horizontal_scaling() {
        let mut rng = OsRng;
        let now = 1_805_000_000u64;
        let base_epoch = 42_000u32;

        // Spin up 8 independent ROS-safe (<=2 concurrent nonces each) horizontal issuer shards.
        let mut shards = Vec::with_capacity(8);
        let mut shard_pks = Vec::with_capacity(8);
        for shard_id in 0u8..8 {
            let encoded_ep = encode_epoch_shard(base_epoch, shard_id).unwrap();
            let kp = IssuerKeypair::generate(&mut rng, encoded_ep);
            shard_pks.push(kp.public_key_bytes());
            shards.push(kp);
        }

        // Two distinct Edge Nodes: Node A (legitimate target) and Node B (rogue/seized replay target).
        let node_a_kp = StaticServerKeypair::generate(&mut rng).unwrap();
        let node_a_bundle = node_a_kp.public_bundle();
        let node_a_digest = node_a_bundle.blake3_digest();

        let node_b_kp = StaticServerKeypair::generate(&mut rng).unwrap();
        let node_b_bundle = node_b_kp.public_bundle();
        let node_b_digest = node_b_bundle.blake3_digest();
        assert_ne!(node_a_digest, node_b_digest);

        let mut verifier_a = EpochVerifier::new_sharded(base_epoch, shard_pks.clone(), 1024)
            .unwrap()
            .with_require_node_bound(true);
        let mut verifier_b = EpochVerifier::new_sharded(base_epoch, shard_pks.clone(), 1024)
            .unwrap()
            .with_require_node_bound(true);

        // Client obtains a node-bound blind token from Shard #5 for Node A without revealing Node A to Issuer!
        let issuer5 = &shards[5];
        let encoded_ep5 = issuer5.epoch_id();
        let (nonce, r_bytes) = issuer5.start_signing(&mut rng).unwrap();
        let (session, blinded_c) = ClientBlindSession::blind_for_server(
            &mut rng,
            encoded_ep5,
            &issuer5.public_key_bytes(),
            &r_bytes,
            &node_a_digest,
        )
        .unwrap();
        let s_bytes = issuer5.sign_blinded(nonce, blinded_c).unwrap();
        let bound_tok = session.unblind_and_verify(&s_bytes).unwrap();

        // 1. Rogue/seized Node A trying to replay the intercepted token against Node B MUST FAIL!
        let stolen_auth = AuthPayload {
            auth_mode: AUTH_MODE_VOPRF_BOUND,
            epoch_id: encoded_ep5,
            client_ts: now,
            morph_caps: 0x0F,
            credential: bound_tok.to_bytes(),
            client_sender_idx: [0x91; 8],
        };
        let (_hs_b, ch_b) =
            ClientHandshake::initiate(&mut rng, node_b_bundle, stolen_auth.clone(), None, None)
                .unwrap();
        let meta = ServerMeta {
            server_session_id: [0x77; 8],
            assigned_tun_v4: [10, 66, 0, 9],
            assigned_tun_v6: [0; 16],
            keepalive_sec: 25,
            active_shell: 0,
            padding_profile: PaddingProfile::Balanced,
            rekey_mb: 512,
        };
        assert_eq!(
            server_respond(&mut rng, &node_b_kp, &ch_b, meta.clone(), |a, h3| {
                verifier_b.verify_auth_payload_for_server(a, h3, &node_b_digest, None, now)
            })
            .err(),
            Some(MorphError::AuthRejected)
        );
        assert_eq!(verifier_b.spent_count(), 0);

        // 2. Zero-Trust require_node_bound wall rejects legacy unbound AUTH_MODE_VOPRF (0x01) tokens!
        let unbound_tok = issue_blind_token(&shards[3]);
        let unbound_auth = AuthPayload {
            auth_mode: AUTH_MODE_VOPRF,
            epoch_id: shards[3].epoch_id(),
            client_ts: now,
            morph_caps: 0x0F,
            credential: unbound_tok.to_bytes(),
            client_sender_idx: [0x92; 8],
        };
        let (_hs_u, ch_u) =
            ClientHandshake::initiate(&mut rng, node_a_bundle.clone(), unbound_auth, None, None)
                .unwrap();
        assert_eq!(
            server_respond(&mut rng, &node_a_kp, &ch_u, meta.clone(), |a, h3| {
                verifier_a.verify_auth_payload_for_server(a, h3, &node_a_digest, None, now)
            })
            .err(),
            Some(MorphError::AuthRejected)
        );

        // 3. Legitimate client handshake on target Node A succeeds in 0 extra wire bytes (3,316 B)!
        let (hs_a, ch_a) =
            ClientHandshake::initiate(&mut rng, node_a_bundle, stolen_auth, None, None).unwrap();
        assert_eq!(ch_a.len(), morphpq_core::CLIENT_HELLO_LEN);
        let (_, sh_a, skeys) =
            server_respond(&mut rng, &node_a_kp, &ch_a, meta.clone(), |a, h3| {
                verifier_a.verify_auth_payload_for_server(a, h3, &node_a_digest, None, now)
            })
            .unwrap();
        let (rx_meta, ckeys) = hs_a.finalize(&sh_a).unwrap();
        assert_eq!(rx_meta, meta);
        assert_eq!(ckeys.tx_c2s, skeys.tx_c2s);
        assert_eq!(verifier_a.spent_count(), 1);
    }
}
