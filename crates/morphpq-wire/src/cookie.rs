// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-MorphPQ-Commercial

//! Stateless BLAKE3 2-minute rotating DoS cookies & 76-byte encrypted `CookieReply` (`SPEC.md` §4.1).
//!
//! Layout of `CookieReply` (`76 bytes` total):
//! - Offset 0..1: `msg_type = 0x03` (`MSG_COOKIE_REPLY`)
//! - Offset 1..4: `reserved = [0x00, 0x00, 0x00]`
//! - Offset 4..12: `handshake_id` (`8 B`, echoed from triggering `ClientHello`)
//! - Offset 12..36: `nonce` (`24 B`, random `XChaCha20-Poly1305` `XNonce`)
//! - Offset 36..76: `enc_cookie` (`40 B` = `XChaCha20-Poly1305` ciphertext of
//!   `cookie (16 B) || cookie_epoch (u64_le, 8 B)` + `16 B` Poly1305 tag,
//!   keyed by `BLAKE3_DERIVE("morphpq.v1.cookie", S_bundle)` with
//!   `AAD = header[0..12] || triggering_mac1[0..16]`).

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use morphpq_core::{ServerPublicBundle, ZeroizingHasher, CLIENT_HELLO_LEN};
use rand_core::{CryptoRng, RngCore};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{ObfsKey, WireError};

/// Message type byte for `CookieReply` (`SPEC.md` §4.1).
pub const MSG_COOKIE_REPLY: u8 = 0x03;
/// Cookie size in bytes (`16 B`).
pub const COOKIE_LEN: usize = 16;
/// Exact wire size of `CookieReply` (`76 B`, `SPEC.md` §4.1).
pub const COOKIE_REPLY_LEN: usize = 76;
/// Default rotating secret interval (`2 minutes`, `SPEC.md` §4.1).
pub const COOKIE_ROTATION_INTERVAL: Duration = Duration::from_secs(120);

const COOKIE_PLAINTEXT_LEN: usize = COOKIE_LEN + 8; // 16B cookie + 8B epoch
const COOKIE_CIPHERTEXT_LEN: usize = COOKIE_PLAINTEXT_LEN + 16; // 40B

/// Derive the 32-byte `XChaCha20-Poly1305` key used to encrypt `CookieReply` messages
/// from an explicit rotatable [`ObfsKey`].
pub fn derive_cookie_encryption_key_with_obfs(obfs_key: &ObfsKey) -> [u8; 32] {
    blake3::derive_key("morphpq.v1.cookie", obfs_key.as_bytes())
}

/// Derive the 32-byte `XChaCha20-Poly1305` key used to encrypt `CookieReply` messages
/// via [`ObfsKey::from_bundle_fallback`] (test/backward-compatibility helper).
pub fn derive_cookie_encryption_key(bundle: &ServerPublicBundle) -> [u8; 32] {
    derive_cookie_encryption_key_with_obfs(&ObfsKey::from_bundle_fallback(bundle))
}

/// Compute `mac2` over `ClientHello[0..CLIENT_HELLO_LEN - 16]` using the exact formula in `morphpq-core`.
pub fn compute_cookie_mac2(cookie: &[u8; COOKIE_LEN], data_up_to_mac1: &[u8]) -> [u8; 16] {
    let key = Zeroizing::new(blake3::derive_key("morphpq.v1.mac2", cookie));
    let mut h = ZeroizingHasher::new_keyed(&key);
    h.update(data_up_to_mac1);
    let digest = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest.as_bytes()[..16]);
    out
}

/// Client-side decryption and authentication of a 76-byte `CookieReply` using an explicit [`ObfsKey`].
pub fn decrypt_cookie_reply_with_obfs(
    obfs_key: &ObfsKey,
    expected_handshake_id: &[u8; 8],
    triggering_mac1: &[u8; 16],
    reply: &[u8],
) -> Result<[u8; COOKIE_LEN], WireError> {
    if reply.len() != COOKIE_REPLY_LEN || reply[0] != MSG_COOKIE_REPLY {
        return Err(WireError::SilentDrop);
    }
    if reply[4..12].ct_eq(expected_handshake_id).unwrap_u8() != 1 {
        return Err(WireError::SilentDrop);
    }

    let mut cookie_key = derive_cookie_encryption_key_with_obfs(obfs_key);
    let cipher = XChaCha20Poly1305::new((&cookie_key).into());
    cookie_key.zeroize();

    let nonce = XNonce::from_slice(&reply[12..36]);
    let mut aad = [0u8; 28];
    aad[..12].copy_from_slice(&reply[..12]);
    aad[12..28].copy_from_slice(triggering_mac1);

    let mut pt = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &reply[36..COOKIE_REPLY_LEN],
                aad: &aad,
            },
        )
        .map_err(|_| WireError::SilentDrop)?;

    if pt.len() != COOKIE_PLAINTEXT_LEN {
        pt.zeroize();
        return Err(WireError::SilentDrop);
    }

    let mut cookie = [0u8; COOKIE_LEN];
    cookie.copy_from_slice(&pt[..COOKIE_LEN]);
    pt.zeroize();
    Ok(cookie)
}

/// Client-side decryption and authentication of a 76-byte `CookieReply` using the bundle fallback key.
pub fn decrypt_cookie_reply(
    bundle: &ServerPublicBundle,
    expected_handshake_id: &[u8; 8],
    triggering_mac1: &[u8; 16],
    reply: &[u8],
) -> Result<[u8; COOKIE_LEN], WireError> {
    decrypt_cookie_reply_with_obfs(
        &ObfsKey::from_bundle_fallback(bundle),
        expected_handshake_id,
        triggering_mac1,
        reply,
    )
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct RotatingCookieSecrets {
    current: [u8; 32],
    previous: [u8; 32],
    cookie_enc_key: [u8; 32],
}

/// Stateless server-side BLAKE3 DoS cookie generator with 2-minute rotating secret and grace window.
pub struct CookieGenerator {
    secrets: RotatingCookieSecrets,
    rotation_interval: Duration,
    last_rotation: Instant,
    epoch: u64,
}

impl CookieGenerator {
    /// Construct a new `CookieGenerator` with an explicit rotatable [`ObfsKey`] and 2-minute interval.
    pub fn with_obfs_key<R: RngCore + CryptoRng>(rng: &mut R, obfs_key: &ObfsKey) -> Self {
        Self::with_interval_and_obfs_key(rng, obfs_key, COOKIE_ROTATION_INTERVAL, Instant::now())
    }

    /// Construct a `CookieGenerator` with explicit [`ObfsKey`], rotation interval, and timestamp.
    pub fn with_interval_and_obfs_key<R: RngCore + CryptoRng>(
        rng: &mut R,
        obfs_key: &ObfsKey,
        rotation_interval: Duration,
        now: Instant,
    ) -> Self {
        let mut current = [0u8; 32];
        let mut previous = [0u8; 32];
        rng.fill_bytes(&mut current);
        rng.fill_bytes(&mut previous);
        let cookie_enc_key = derive_cookie_encryption_key_with_obfs(obfs_key);
        Self {
            secrets: RotatingCookieSecrets {
                current,
                previous,
                cookie_enc_key,
            },
            rotation_interval,
            last_rotation: now,
            epoch: 1,
        }
    }

    /// Construct a new `CookieGenerator` using [`ObfsKey::from_bundle_fallback`] (2-minute interval).
    pub fn new<R: RngCore + CryptoRng>(rng: &mut R, bundle: &ServerPublicBundle) -> Self {
        Self::with_interval(rng, bundle, COOKIE_ROTATION_INTERVAL, Instant::now())
    }

    /// Construct a `CookieGenerator` with explicit rotation interval and start timestamp using
    /// [`ObfsKey::from_bundle_fallback`].
    pub fn with_interval<R: RngCore + CryptoRng>(
        rng: &mut R,
        bundle: &ServerPublicBundle,
        rotation_interval: Duration,
        now: Instant,
    ) -> Self {
        Self::with_interval_and_obfs_key(
            rng,
            &ObfsKey::from_bundle_fallback(bundle),
            rotation_interval,
            now,
        )
    }

    /// Rotate the server secret if `rotation_interval` has elapsed since `last_rotation`.
    ///
    /// If `>= 2 * rotation_interval` has elapsed (e.g. after an idle period), **both** `current`
    /// and `previous` secrets are refreshed with fresh randomness so stale cookies older than two
    /// intervals never survive an idle gap (`AUD-38`).
    pub fn rotate_if_needed<R: RngCore + CryptoRng>(&mut self, rng: &mut R, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last_rotation);
        if elapsed < self.rotation_interval {
            return false;
        }
        if !self.rotation_interval.is_zero() && elapsed >= self.rotation_interval.saturating_mul(2)
        {
            rng.fill_bytes(&mut self.secrets.previous);
            rng.fill_bytes(&mut self.secrets.current);
            self.last_rotation = now;
            self.epoch = self.epoch.wrapping_add(2);
            return true;
        }
        self.force_rotate(rng, now);
        true
    }

    /// Unconditionally rotate the secret, shifting `current` into `previous` for boundary grace.
    pub fn force_rotate<R: RngCore + CryptoRng>(&mut self, rng: &mut R, now: Instant) {
        self.secrets.previous = self.secrets.current;
        rng.fill_bytes(&mut self.secrets.current);
        self.last_rotation = now;
        self.epoch = self.epoch.wrapping_add(1);
    }

    /// Current rotation epoch counter.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Derive the current 16-byte stateless cookie bound to `client_ip || client_port`.
    pub fn current_cookie(&self, client_addr: SocketAddr) -> [u8; COOKIE_LEN] {
        derive_addr_cookie(&self.secrets.current, client_addr)
    }

    /// Build a 76-byte `XChaCha20-Poly1305` encrypted `CookieReply` (`SPEC.md` §4.1).
    pub fn build_cookie_reply<R: RngCore + CryptoRng>(
        &mut self,
        rng: &mut R,
        client_addr: SocketAddr,
        handshake_id: &[u8; 8],
        triggering_mac1: &[u8; 16],
        now: Instant,
    ) -> Result<[u8; COOKIE_REPLY_LEN], WireError> {
        self.rotate_if_needed(rng, now);
        let mut cookie = self.current_cookie(client_addr);

        let mut header = [0u8; 12];
        header[0] = MSG_COOKIE_REPLY;
        header[4..12].copy_from_slice(handshake_id);

        let mut nonce_bytes = [0u8; 24];
        rng.fill_bytes(&mut nonce_bytes);

        let mut aad = [0u8; 28];
        aad[..12].copy_from_slice(&header);
        aad[12..28].copy_from_slice(triggering_mac1);

        let mut pt = [0u8; COOKIE_PLAINTEXT_LEN];
        pt[..COOKIE_LEN].copy_from_slice(&cookie);
        pt[COOKIE_LEN..COOKIE_PLAINTEXT_LEN].copy_from_slice(&self.epoch.to_le_bytes());
        cookie.zeroize();

        let cipher = XChaCha20Poly1305::new((&self.secrets.cookie_enc_key).into());
        let ct = cipher
            .encrypt(
                XNonce::from_slice(&nonce_bytes),
                Payload { msg: &pt, aad: &aad },
            )
            .map_err(|_| WireError::CryptoFailure)?;
        pt.zeroize();

        if ct.len() != COOKIE_CIPHERTEXT_LEN {
            return Err(WireError::CryptoFailure);
        }

        let mut out = [0u8; COOKIE_REPLY_LEN];
        out[..12].copy_from_slice(&header);
        out[12..36].copy_from_slice(&nonce_bytes);
        out[36..COOKIE_REPLY_LEN].copy_from_slice(&ct);
        Ok(out)
    }

    /// Constant-time check that a raw 16-byte cookie matches `client_addr` under current or previous secret.
    pub fn verify_cookie(
        &self,
        client_addr: SocketAddr,
        candidate: &[u8; COOKIE_LEN],
    ) -> Result<(), WireError> {
        let mut cur = derive_addr_cookie(&self.secrets.current, client_addr);
        let mut prev = derive_addr_cookie(&self.secrets.previous, client_addr);
        let ok: Choice = cur.ct_eq(candidate) | prev.ct_eq(candidate);
        cur.zeroize();
        prev.zeroize();
        if bool::from(ok) {
            Ok(())
        } else {
            Err(WireError::SilentDrop)
        }
    }

    /// Constant-time verification of `ClientHello.mac2` against current and previous rotating cookies.
    pub fn verify_client_hello_mac2(
        &self,
        client_addr: SocketAddr,
        client_hello: &[u8],
    ) -> Result<(), WireError> {
        if client_hello.len() != CLIENT_HELLO_LEN {
            return Err(WireError::SilentDrop);
        }
        let body_with_mac1 = &client_hello[..CLIENT_HELLO_LEN - 16];
        let received_mac2 = &client_hello[CLIENT_HELLO_LEN - 16..];

        let mut cur_cookie = derive_addr_cookie(&self.secrets.current, client_addr);
        let mut prev_cookie = derive_addr_cookie(&self.secrets.previous, client_addr);
        let expected_cur = compute_cookie_mac2(&cur_cookie, body_with_mac1);
        let expected_prev = compute_cookie_mac2(&prev_cookie, body_with_mac1);
        cur_cookie.zeroize();
        prev_cookie.zeroize();

        let ok: Choice = expected_cur.ct_eq(received_mac2) | expected_prev.ct_eq(received_mac2);
        if bool::from(ok) {
            Ok(())
        } else {
            Err(WireError::SilentDrop)
        }
    }
}

fn derive_addr_cookie(secret: &[u8; 32], addr: SocketAddr) -> [u8; COOKIE_LEN] {
    let mut hasher = ZeroizingHasher::new_keyed(secret);
    match addr.ip() {
        IpAddr::V4(v4) => {
            hasher.update(&[4u8]);
            hasher.update(&v4.octets());
        }
        IpAddr::V6(v6) => {
            hasher.update(&[6u8]);
            hasher.update(&v6.octets());
        }
    }
    hasher.update(&addr.port().to_be_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; COOKIE_LEN];
    out.copy_from_slice(&digest.as_bytes()[..COOKIE_LEN]);
    out
}
