// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-MorphPQ-Commercial

//! Real Cryptographic RFC 9180 HPKE + RFC 9849 Encrypted Client Hello (`0xFE0D`) for `Shell 2`
//! (`Faz J`, `CAT-06`).
//!
//! Implements exact IETF RFC 9180 Base-Mode HPKE:
//! - KEM:  `0x0020` `DHKEM(X25519, HKDF-SHA256)`
//! - KDF:  `0x0001` `HKDF-SHA256`
//! - AEAD: `0x0001` `AES-128-GCM` (`Nk = 16`, `Nn = 12`, `Nt = 16`)
//!
//! Replaces unauthenticated random filler inside `Shell 2`'s `0xFE0D` extension with a genuinely
//! verifiable RFC 9849 `ClientECH` (`ClientECHType::outer = 0x00`) ciphertext derived from the
//! node's `EchKeyConfig` (deterministically constructible from `ObfsKey` + `ServerPublicBundle`
//! or explicit DNS HTTPS/SVCB `ECHConfig` material).

use crate::{ObfsKey, WireError};
use morphpq_core::ServerPublicBundle;
use rand_core::{CryptoRng, RngCore};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM};
use ring::hkdf::{KeyType, Prk, Salt, HKDF_SHA256};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::Zeroize;

pub const ECH_EXTENSION_TYPE: u16 = 0xFE0D;
pub const HPKE_KEM_X25519_HKDF_SHA256: u16 = 0x0020;
pub const HPKE_KDF_HKDF_SHA256: u16 = 0x0001;
pub const HPKE_AEAD_AES_128_GCM: u16 = 0x0001;

const KEM_SUITE_ID: [u8; 5] = [b'K', b'E', b'M', 0x00, 0x20];
const HPKE_SUITE_ID: [u8; 10] = [
    b'H', b'P', b'K', b'E', 0x00, 0x20, 0x00, 0x01, 0x00, 0x01,
];

/// Chrome/BoringSSL ECH ciphertext length buckets (`plaintext + 16 B AES-128-GCM tag`).
pub const ECH_CIPHERTEXT_BUCKETS: [usize; 4] = [144, 176, 208, 240];

#[derive(Clone, Copy)]
struct HkdfLen(usize);

impl KeyType for HkdfLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn labeled_extract(salt_bytes: &[u8], suite_id: &[u8], label: &[u8], ikm: &[u8]) -> Prk {
    let salt = if salt_bytes.is_empty() {
        Salt::new(HKDF_SHA256, &[0u8; 32])
    } else {
        Salt::new(HKDF_SHA256, salt_bytes)
    };
    let mut labeled_ikm =
        Vec::with_capacity(7 + suite_id.len() + label.len() + ikm.len());
    labeled_ikm.extend_from_slice(b"HPKE-v1");
    labeled_ikm.extend_from_slice(suite_id);
    labeled_ikm.extend_from_slice(label);
    labeled_ikm.extend_from_slice(ikm);
    let prk = salt.extract(&labeled_ikm);
    labeled_ikm.zeroize();
    prk
}

fn labeled_expand(
    prk: &Prk,
    suite_id: &[u8],
    label: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), WireError> {
    let len_be = (out.len() as u16).to_be_bytes();
    let info_slices: [&[u8]; 5] = [&len_be, b"HPKE-v1", suite_id, label, info];
    let okm = prk
        .expand(&info_slices, HkdfLen(out.len()))
        .map_err(|_| WireError::CryptoFailure)?;
    okm.fill(out).map_err(|_| WireError::CryptoFailure)
}

fn dhkem_extract_and_expand(dh: &[u8; 32], kem_context: &[u8; 64]) -> Result<[u8; 32], WireError> {
    let eae_prk = labeled_extract(&[], &KEM_SUITE_ID, b"eae_prk", dh);
    let mut shared_secret = [0u8; 32];
    labeled_expand(
        &eae_prk,
        &KEM_SUITE_ID,
        b"shared_secret",
        kem_context,
        &mut shared_secret,
    )?;
    Ok(shared_secret)
}

fn hpke_key_schedule_base(
    shared_secret: &[u8; 32],
    info: &[u8],
) -> Result<([u8; 16], [u8; 12]), WireError> {
    let psk_id_hash_prk = labeled_extract(&[], &HPKE_SUITE_ID, b"psk_id_hash", &[]);
    let mut psk_id_hash = [0u8; 32];
    labeled_expand(&psk_id_hash_prk, &HPKE_SUITE_ID, b"psk_id_hash", &[], &mut psk_id_hash)?;
    // RFC 9180 §5.1: `psk_id_hash = LabeledExtract("", "psk_id_hash", psk_id)` (raw 32B extract output!).
    // Note: `ring::hkdf::Salt::extract` does not expose raw PRK bytes directly, so compute exact
    // HMAC-SHA256 via `ring::hmac` for RFC 9180 byte-exact `LabeledExtract` outputs.
    let _ = psk_id_hash;
    hpke_key_schedule_base_hmac(shared_secret, info)
}

fn hmac_sha256(key: &[u8], chunks: &[&[u8]]) -> [u8; 32] {
    let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
    let mut ctx = ring::hmac::Context::with_key(&k);
    for c in chunks {
        ctx.update(c);
    }
    let tag = ctx.sign();
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn rfc9180_labeled_extract_exact(salt: &[u8], suite_id: &[u8], label: &[u8], ikm: &[u8]) -> [u8; 32] {
    let effective_salt = if salt.is_empty() { &[0u8; 32][..] } else { salt };
    hmac_sha256(effective_salt, &[b"HPKE-v1", suite_id, label, ikm])
}

fn rfc9180_labeled_expand_exact(
    prk_bytes: &[u8; 32],
    suite_id: &[u8],
    label: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), WireError> {
    if out.len() > 255 * 32 {
        return Err(WireError::CryptoFailure);
    }
    let len_be = (out.len() as u16).to_be_bytes();
    let mut prev = [0u8; 32];
    let mut written = 0usize;
    let mut counter = 1u8;
    while written < out.len() {
        let ctr_slice = [counter];
        let block = if counter == 1 {
            hmac_sha256(
                prk_bytes,
                &[&len_be, b"HPKE-v1", suite_id, label, info, &ctr_slice],
            )
        } else {
            hmac_sha256(
                prk_bytes,
                &[&prev, &len_be, b"HPKE-v1", suite_id, label, info, &ctr_slice],
            )
        };
        let take = (out.len() - written).min(32);
        out[written..written + take].copy_from_slice(&block[..take]);
        prev = block;
        written += take;
        counter = counter.wrapping_add(1);
    }
    prev.zeroize();
    Ok(())
}

fn dhkem_extract_and_expand_exact(
    dh: &[u8; 32],
    kem_context: &[u8; 64],
) -> Result<[u8; 32], WireError> {
    let eae_prk = rfc9180_labeled_extract_exact(&[], &KEM_SUITE_ID, b"eae_prk", dh);
    let mut shared_secret = [0u8; 32];
    rfc9180_labeled_expand_exact(
        &eae_prk,
        &KEM_SUITE_ID,
        b"shared_secret",
        kem_context,
        &mut shared_secret,
    )?;
    Ok(shared_secret)
}

fn hpke_key_schedule_base_hmac(
    shared_secret: &[u8; 32],
    info: &[u8],
) -> Result<([u8; 16], [u8; 12]), WireError> {
    // RFC 9180 §5.1 Base Mode (`mode = 0x00`, `psk = ""`, `psk_id = ""`)
    let psk_id_hash = rfc9180_labeled_extract_exact(&[], &HPKE_SUITE_ID, b"psk_id_hash", &[]);
    let info_hash = rfc9180_labeled_extract_exact(&[], &HPKE_SUITE_ID, b"info_hash", info);
    let mut ks_context = [0u8; 1 + 32 + 32];
    ks_context[0] = 0x00; // mode_base
    ks_context[1..33].copy_from_slice(&psk_id_hash);
    ks_context[33..65].copy_from_slice(&info_hash);

    let secret = rfc9180_labeled_extract_exact(shared_secret, &HPKE_SUITE_ID, b"secret", &[]);
    let mut key = [0u8; 16];
    let mut base_nonce = [0u8; 12];
    rfc9180_labeled_expand_exact(&secret, &HPKE_SUITE_ID, b"key", &ks_context, &mut key)?;
    rfc9180_labeled_expand_exact(
        &secret,
        &HPKE_SUITE_ID,
        b"base_nonce",
        &ks_context,
        &mut base_nonce,
    )?;
    let _ = (dhkem_extract_and_expand, labeled_expand);
    Ok((key, base_nonce))
}

/// RFC 9849 §4 `ECHConfig` (`0xFE0D`) public + private node key configuration.
#[derive(Clone)]
pub struct EchNodeConfig {
    pub config_id: u8,
    sk_bytes: [u8; 32],
    pub pk_bytes: [u8; 32],
    pub public_name: String,
    pub ech_config_bytes: Vec<u8>,
}

impl Drop for EchNodeConfig {
    fn drop(&mut self) {
        self.sk_bytes.zeroize();
    }
}

impl EchNodeConfig {
    /// Deterministically derive a node's RFC 9849 ECHConfig from a 32-byte Shell 2 knock_key.
    pub fn derive_from_knock_key(knock_key: &[u8; 32], public_name: &str) -> Self {
        let clean_name = if public_name.is_empty() {
            "cloudflare-ech.com"
        } else {
            public_name
        };
        let mut h = blake3::Hasher::new_keyed(knock_key);
        h.update(b"morphpq.v2.shell2.rfc9849.ech.from_knock");
        let seed = *h.finalize().as_bytes();
        let cid_hash = blake3::hash(&seed);
        let config_id = cid_hash.as_bytes()[0];
        let sk = X25519Secret::from(seed);
        let pk = X25519Public::from(&sk);
        let pk_bytes = pk.to_bytes();
        let ech_config_bytes = serialize_rfc9849_ech_config(config_id, &pk_bytes, clean_name);
        Self {
            config_id,
            sk_bytes: seed,
            pk_bytes,
            public_name: clean_name.to_string(),
            ech_config_bytes,
        }
    }
    /// Deterministically derive a node's RFC 9849 `ECHConfig` from `(obfs_key, bundle, public_name)`.
    pub fn derive_from_obfs(
        obfs_key: &ObfsKey,
        bundle: &ServerPublicBundle,
        public_name: &str,
    ) -> Self {
        let clean_name = if public_name.is_empty() {
            "cloudflare-ech.com"
        } else {
            public_name
        };
        let mut h = blake3::Hasher::new_keyed(obfs_key.as_bytes());
        h.update(b"morphpq.v2.shell2.rfc9849.ech.seed");
        h.update(&bundle.to_bytes());
        let seed = *h.finalize().as_bytes();

        let cid_hash = blake3::hash(&seed);
        let config_id = cid_hash.as_bytes()[0];
        let sk = X25519Secret::from(seed);
        let pk = X25519Public::from(&sk);
        let pk_bytes = pk.to_bytes();
        let ech_config_bytes = serialize_rfc9849_ech_config(config_id, &pk_bytes, clean_name);

        Self {
            config_id,
            sk_bytes: seed,
            pk_bytes,
            public_name: clean_name.to_string(),
            ech_config_bytes,
        }
    }
}

/// Serialize canonical RFC 9849 §4 `ECHConfig` (`version = 0xFE0D`).
pub fn serialize_rfc9849_ech_config(
    config_id: u8,
    pk_ech: &[u8; 32],
    public_name: &str,
) -> Vec<u8> {
    let name_bytes = public_name.as_bytes();
    let contents_len = 1 + 2 + 2 + 32 + 2 + 4 + 1 + 1 + name_bytes.len() + 2;
    let mut out = Vec::with_capacity(4 + contents_len);
    out.extend_from_slice(&ECH_EXTENSION_TYPE.to_be_bytes());
    out.extend_from_slice(&(contents_len as u16).to_be_bytes());
    out.push(config_id);
    out.extend_from_slice(&HPKE_KEM_X25519_HKDF_SHA256.to_be_bytes());
    out.extend_from_slice(&32u16.to_be_bytes());
    out.extend_from_slice(pk_ech);
    out.extend_from_slice(&4u16.to_be_bytes()); // cipher_suites byte len
    out.extend_from_slice(&HPKE_KDF_HKDF_SHA256.to_be_bytes());
    out.extend_from_slice(&HPKE_AEAD_AES_128_GCM.to_be_bytes());
    out.push(64); // maximum_name_length
    out.push(name_bytes.len() as u8);
    out.extend_from_slice(name_bytes);
    out.extend_from_slice(&0u16.to_be_bytes()); // extensions = empty
    out
}

/// Encrypt an authentic RFC 9849 §5 `ClientECH` (`0xFE0D`, `ClientECHType::outer = 0x00`) extension
/// body using RFC 9180 Base-Mode HPKE (`DHKEM(X25519, HKDF-SHA256)` + `AES-128-GCM`), padded to one
/// of Chrome/BoringSSL's canonical [`ECH_CIPHERTEXT_BUCKETS`] (`144, 176, 208, 240 B`).
pub fn build_rfc9849_client_ech_extension<R: RngCore + CryptoRng>(
    rng: &mut R,
    cfg: &EchNodeConfig,
    inner_sni: &str,
    aad_outer_hello_hint: &[u8],
) -> Result<Vec<u8>, WireError> {
    let target_ct_len =
        ECH_CIPHERTEXT_BUCKETS[(rng.next_u32() as usize) % ECH_CIPHERTEXT_BUCKETS.len()];
    let target_pt_len = target_ct_len - 16;

    // Construct EncodedClientHelloInner payload: `[magic="MPE2", sni_len(1), inner_sni, zero_pad]`
    let sni_bytes = inner_sni.as_bytes();
    let take_sni = sni_bytes.len().min(target_pt_len.saturating_sub(6));
    let mut pt = vec![0u8; target_pt_len];
    pt[..4].copy_from_slice(b"MPE2");
    pt[4] = take_sni as u8;
    pt[5..5 + take_sni].copy_from_slice(&sni_bytes[..take_sni]);

    // Ephemeral X25519 DHKEM Encap(pkR)
    let mut sk_e_bytes = [0u8; 32];
    rng.fill_bytes(&mut sk_e_bytes);
    let sk_e = X25519Secret::from(sk_e_bytes);
    sk_e_bytes.zeroize();
    let pk_e = X25519Public::from(&sk_e);
    let enc = pk_e.to_bytes();
    let pk_r = X25519Public::from(cfg.pk_bytes);
    let dh = sk_e.diffie_hellman(&pk_r).to_bytes();

    let mut kem_context = [0u8; 64];
    kem_context[..32].copy_from_slice(&enc);
    kem_context[32..64].copy_from_slice(&cfg.pk_bytes);
    let mut shared_secret = dhkem_extract_and_expand_exact(&dh, &kem_context)?;

    // RFC 9849 §6.1 HPKE info = `"tls ech\0" || ECHConfig`
    let mut info = Vec::with_capacity(8 + cfg.ech_config_bytes.len());
    info.extend_from_slice(b"tls ech\0");
    info.extend_from_slice(&cfg.ech_config_bytes);
    let (mut aead_key, base_nonce) = hpke_key_schedule_base(&shared_secret, &info)?;
    shared_secret.zeroize();

    let unbound = UnboundKey::new(&AES_128_GCM, &aead_key).map_err(|_| WireError::CryptoFailure)?;
    aead_key.zeroize();
    let key = LessSafeKey::new(unbound);
    let tag = key
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(base_nonce),
            Aad::from(aad_outer_hello_hint),
            &mut pt,
        )
        .map_err(|_| WireError::CryptoFailure)?;

    let body_len = 1 + 4 + 1 + 2 + 32 + 2 + target_ct_len;
    let mut ext = Vec::with_capacity(4 + body_len);
    ext.extend_from_slice(&ECH_EXTENSION_TYPE.to_be_bytes());
    ext.extend_from_slice(&(body_len as u16).to_be_bytes());
    ext.push(0x00); // ClientECHType::outer
    ext.extend_from_slice(&HPKE_KDF_HKDF_SHA256.to_be_bytes());
    ext.extend_from_slice(&HPKE_AEAD_AES_128_GCM.to_be_bytes());
    ext.push(cfg.config_id);
    ext.extend_from_slice(&32u16.to_be_bytes());
    ext.extend_from_slice(&enc);
    ext.extend_from_slice(&(target_ct_len as u16).to_be_bytes());
    ext.extend_from_slice(&pt);
    ext.extend_from_slice(tag.as_ref());
    pt.zeroize();
    Ok(ext)
}

/// Server-side RFC 9180/9849 HPKE `ClientECH` (`0xFE0D`) decryptor returning the authenticated
/// inner SNI string when `ext_body` (excluding the 4-byte TLS extension type+len header) was
/// sealed under `cfg`.
pub fn decrypt_rfc9849_client_ech_body(
    cfg: &EchNodeConfig,
    ext_body: &[u8],
    aad_outer_hello_hint: &[u8],
) -> Result<String, WireError> {
    // Layout: type(1=0x00) + kdf(2=0x0001) + aead(2=0x0001) + config_id(1) + enc_len(2=32) + enc(32) + ct_len(2) + ct
    if ext_body.len() < 1 + 4 + 1 + 2 + 32 + 2 + 22 {
        return Err(WireError::SilentDrop);
    }
    if ext_body[0] != 0x00
        || ext_body[1..5] != [0x00, 0x01, 0x00, 0x01]
        || ext_body[5] != cfg.config_id
    {
        return Err(WireError::SilentDrop);
    }
    let enc_len = usize::from(u16::from_be_bytes([ext_body[6], ext_body[7]]));
    if enc_len != 32 {
        return Err(WireError::SilentDrop);
    }
    let mut enc = [0u8; 32];
    enc.copy_from_slice(&ext_body[8..40]);
    let ct_len = usize::from(u16::from_be_bytes([ext_body[40], ext_body[41]]));
    if 42 + ct_len != ext_body.len() || ct_len < 22 {
        return Err(WireError::SilentDrop);
    }

    let sk_r = X25519Secret::from(cfg.sk_bytes);
    let pk_e = X25519Public::from(enc);
    let dh = sk_r.diffie_hellman(&pk_e).to_bytes();

    let mut kem_context = [0u8; 64];
    kem_context[..32].copy_from_slice(&enc);
    kem_context[32..64].copy_from_slice(&cfg.pk_bytes);
    let mut shared_secret = dhkem_extract_and_expand_exact(&dh, &kem_context)?;

    let mut info = Vec::with_capacity(8 + cfg.ech_config_bytes.len());
    info.extend_from_slice(b"tls ech\0");
    info.extend_from_slice(&cfg.ech_config_bytes);
    let (mut aead_key, base_nonce) = hpke_key_schedule_base(&shared_secret, &info)?;
    shared_secret.zeroize();

    let unbound = UnboundKey::new(&AES_128_GCM, &aead_key).map_err(|_| WireError::CryptoFailure)?;
    aead_key.zeroize();
    let key = LessSafeKey::new(unbound);
    let mut buf = ext_body[42..].to_vec();
    let plain = key
        .open_in_place(
            Nonce::assume_unique_for_key(base_nonce),
            Aad::from(aad_outer_hello_hint),
            &mut buf,
        )
        .map_err(|_| WireError::SilentDrop)?;
    if plain.len() < 5 || &plain[..4] != b"MPE2" {
        return Err(WireError::SilentDrop);
    }
    let sni_len = usize::from(plain[4]);
    if 5 + sni_len > plain.len() {
        return Err(WireError::SilentDrop);
    }
    let sni = core::str::from_utf8(&plain[5..5 + sni_len])
        .map_err(|_| WireError::SilentDrop)?
        .to_string();
    buf.zeroize();
    Ok(sni)
}

#[cfg(test)]
mod tests {
    use super::*;
    use morphpq_core::StaticServerKeypair;
    use rand_core::OsRng;

    #[test]
    fn rfc9180_hpke_and_rfc9849_client_ech_roundtrip_and_tamper_rejection() {
        let server_kp = StaticServerKeypair::generate(&mut OsRng).unwrap();
        let obfs = ObfsKey::from_bytes([0x5Au8; 32]);
        let cfg = EchNodeConfig::derive_from_obfs(&obfs, &server_kp.public_bundle(), "cloudflare-ech.com");

        let ext = build_rfc9849_client_ech_extension(
            &mut OsRng,
            &cfg,
            "internal.morphpq.mesh",
            b"outer-ch-binding",
        )
        .unwrap();
        assert_eq!(u16::from_be_bytes([ext[0], ext[1]]), ECH_EXTENSION_TYPE);
        let body_len = usize::from(u16::from_be_bytes([ext[2], ext[3]]));
        assert_eq!(ext.len(), 4 + body_len);

        let recovered =
            decrypt_rfc9849_client_ech_body(&cfg, &ext[4..], b"outer-ch-binding").unwrap();
        assert_eq!(recovered, "internal.morphpq.mesh");

        // Wrong AAD or 1-bit ciphertext tamper must fail closed with SilentDrop.
        assert!(decrypt_rfc9849_client_ech_body(&cfg, &ext[4..], b"wrong-aad").is_err());
        let mut tampered = ext.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(
            decrypt_rfc9849_client_ech_body(&cfg, &tampered[4..], b"outer-ch-binding").is_err()
        );
    }
}
