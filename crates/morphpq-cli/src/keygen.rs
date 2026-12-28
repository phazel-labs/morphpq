// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-MorphPQ-Commercial

//! Static hybrid server key generation (`X25519 + ML-KEM-1024`) with RAM zeroization.

use crate::encoding::{
    base64_decode_array, base64_encode, hex_decode_array, hex_encode, EncodingError,
};
use morphpq_auth::{BlindToken, BLIND_TOKEN_LEN};
use morphpq_core::{ServerPublicBundle, StaticServerKeypair, SERVER_BUNDLE_LEN};
use morphpq_wire::ObfsKey;
use rand_core::{CryptoRng, RngCore};
use std::io::Write;
use std::path::Path;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Verify that a secret/config key file does not grant group or world permissions on Unix
/// (`mode & 0o077 == 0`, e.g. `0600`, `AUD-21`).
pub fn verify_secret_file_permissions(path: &Path) -> Result<(), String> {
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("failed to stat secret file '{}': {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode();
        if (mode & 0o077) != 0 {
            return Err(format!(
                "refusing secret file '{}' with insecure permissions {:04o} (must be 0600 / no group or world access)",
                path.display(),
                mode & 0o777
            ));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
    }
    Ok(())
}

/// 96-byte deterministic seed (`seed_x || seed_d || seed_z`) reconstructing a
/// `StaticServerKeypair` (`X25519` + `ML-KEM-1024`). Zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ServerSecretSeed {
    bytes: [u8; 96],
}

impl ServerSecretSeed {
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut bytes = [0u8; 96];
        rng.fill_bytes(&mut bytes);
        Self { bytes }
    }

    pub fn from_bytes(bytes: [u8; 96]) -> Self {
        Self { bytes }
    }

    pub fn from_hex(s: &str) -> Result<Self, EncodingError> {
        Ok(Self {
            bytes: hex_decode_array::<96>(s)?,
        })
    }

    pub fn from_base64(s: &str) -> Result<Self, EncodingError> {
        Ok(Self {
            bytes: base64_decode_array::<96>(s)?,
        })
    }

    /// Load a 96-byte static server seed from a file (e.g. RAM tmpfs) encoded as hex or base64.
    /// The temporary file buffer is wrapped in `Zeroizing` and scrubbed from RAM before return.
    /// Never includes file contents in error messages.
    pub fn from_file(path: &Path) -> Result<Self, String> {
        verify_secret_file_permissions(path)?;
        let raw = Zeroizing::new(
            std::fs::read_to_string(path)
                .map_err(|e| format!("failed to read seed file '{}': {e}", path.display()))?,
        );
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("seed file is empty".to_string());
        }
        if let Ok(seed) = Self::from_hex(trimmed) {
            return Ok(seed);
        }
        if let Ok(seed) = Self::from_base64(trimmed) {
            return Ok(seed);
        }
        Err("seed file must contain a 96-byte hex (192 chars) or base64 encoded seed".to_string())
    }

    pub fn as_bytes(&self) -> &[u8; 96] {
        &self.bytes
    }

    pub fn to_hex(&self) -> String {
        hex_encode(&self.bytes)
    }

    pub fn to_base64(&self) -> String {
        base64_encode(&self.bytes)
    }

    /// Reconstruct the `X25519 + ML-KEM-1024` static server keypair in RAM.
    pub fn to_keypair(&self) -> StaticServerKeypair {
        let mut sx = [0u8; 32];
        let mut sd = [0u8; 32];
        let mut sz = [0u8; 32];
        sx.copy_from_slice(&self.bytes[0..32]);
        sd.copy_from_slice(&self.bytes[32..64]);
        sz.copy_from_slice(&self.bytes[64..96]);
        let kp = StaticServerKeypair::from_seed(sx, sd, sz);
        sx.zeroize();
        sd.zeroize();
        sz.zeroize();
        kp
    }
}

/// Zeroizing 32-byte Direct-PSK secret container.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PskSecret {
    bytes: [u8; 32],
}

impl PskSecret {
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut bytes = [0u8; 32];
        rng.fill_bytes(&mut bytes);
        Self { bytes }
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    pub fn from_hex(s: &str) -> Result<Self, EncodingError> {
        Ok(Self {
            bytes: hex_decode_array::<32>(s)?,
        })
    }

    pub fn from_base64(s: &str) -> Result<Self, EncodingError> {
        Ok(Self {
            bytes: base64_decode_array::<32>(s)?,
        })
    }

    /// Load a 32-byte Direct-PSK secret from a `0600` file (raw 32B, 64-char hex, or base64).
    /// Intermediate buffers are zeroized and file contents are never included in errors (`AUD-21`).
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let bytes = read_32_byte_secret_file(path, "PSK")?;
        Ok(Self { bytes: *bytes })
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    pub fn to_hex(&self) -> String {
        hex_encode(&self.bytes)
    }

    pub fn to_base64(&self) -> String {
        base64_encode(&self.bytes)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Hex,
    Base64,
    Both,
}

pub struct GeneratedBundle {
    pub seed: ServerSecretSeed,
    pub public_bundle: ServerPublicBundle,
    pub fingerprint: [u8; 32],
    pub optional_psk: Option<PskSecret>,
    pub optional_obfs_key: Option<ObfsKey>,
}

/// Generate a fresh 32-byte CSPRNG rotatable wire [`ObfsKey`].
pub fn generate_obfs_key<R: RngCore + CryptoRng>(rng: &mut R) -> ObfsKey {
    let mut raw = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut *raw);
    ObfsKey::from_bytes(*raw)
}

/// Persist a 32-byte wire [`ObfsKey`] to `path` as 64-char hex with strict `0600` permissions on Unix.
pub fn write_obfs_key_file(path: &Path, key: &ObfsKey) -> Result<(), String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("failed to create obfs-key file '{}': {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("failed to chmod 0600 obfs-key file '{}': {e}", path.display()))?;
    }
    let encoded = Zeroizing::new(format!("{}\n", hex_encode(key.as_bytes())));
    file.write_all(encoded.as_bytes())
        .map_err(|e| format!("failed to write obfs-key file '{}': {e}", path.display()))?;
    file.flush()
        .map_err(|e| format!("failed to flush obfs-key file '{}': {e}", path.display()))?;
    verify_secret_file_permissions(path)
}

impl GeneratedBundle {
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R, with_psk: bool) -> Self {
        Self::generate_with_obfs(rng, with_psk, false)
    }

    pub fn generate_with_obfs<R: RngCore + CryptoRng>(
        rng: &mut R,
        with_psk: bool,
        with_obfs_key: bool,
    ) -> Self {
        let seed = ServerSecretSeed::generate(rng);
        let kp = seed.to_keypair();
        let public_bundle = kp.public_bundle();
        let fingerprint = bundle_fingerprint(&public_bundle);
        let optional_psk = if with_psk {
            Some(PskSecret::generate(rng))
        } else {
            None
        };
        let optional_obfs_key = if with_obfs_key {
            Some(generate_obfs_key(rng))
        } else {
            None
        };
        Self {
            seed,
            public_bundle,
            fingerprint,
            optional_psk,
            optional_obfs_key,
        }
    }

    pub fn format_report(&self, fmt: ExportFormat) -> String {
        let bundle_bytes = self.public_bundle.to_bytes();
        let mut out = String::new();
        out.push_str("MorphPQ-Suite-1 Static Hybrid Server Keypair (X25519 + ML-KEM-1024)\n");
        out.push_str(&format!(
            "Bundle Size        : {} bytes (32B X25519 + 1568B ML-KEM-1024)\n",
            bundle_bytes.len()
        ));
        out.push_str(&format!(
            "Bundle Fingerprint : {}\n",
            hex_encode(&self.fingerprint)
        ));
        if matches!(fmt, ExportFormat::Hex | ExportFormat::Both) {
            out.push_str(&format!("SERVER_SEED_HEX={}\n", self.seed.to_hex()));
            out.push_str(&format!(
                "SERVER_BUNDLE_HEX={}\n",
                hex_encode(&bundle_bytes)
            ));
            out.push_str(&format!(
                "X25519_PK_HEX={}\n",
                hex_encode(&self.public_bundle.x25519_pk)
            ));
            if let Some(psk) = &self.optional_psk {
                out.push_str(&format!("DIRECT_PSK_HEX={}\n", psk.to_hex()));
            }
            if let Some(obfs) = &self.optional_obfs_key {
                out.push_str(&format!("OBFS_KEY_HEX={}\n", hex_encode(obfs.as_bytes())));
            }
        }
        if matches!(fmt, ExportFormat::Base64 | ExportFormat::Both) {
            out.push_str(&format!("SERVER_SEED_B64={}\n", self.seed.to_base64()));
            out.push_str(&format!(
                "SERVER_BUNDLE_B64={}\n",
                base64_encode(&bundle_bytes)
            ));
            out.push_str(&format!(
                "X25519_PK_B64={}\n",
                base64_encode(&self.public_bundle.x25519_pk)
            ));
            if let Some(psk) = &self.optional_psk {
                out.push_str(&format!("DIRECT_PSK_B64={}\n", psk.to_base64()));
            }
            if let Some(obfs) = &self.optional_obfs_key {
                out.push_str(&format!(
                    "OBFS_KEY_B64={}\n",
                    base64_encode(obfs.as_bytes())
                ));
            }
        }
        out
    }
}

pub fn bundle_fingerprint(bundle: &ServerPublicBundle) -> [u8; 32] {
    *blake3::hash(&bundle.to_bytes()).as_bytes()
}

pub fn parse_bundle_hex(s: &str) -> Result<ServerPublicBundle, String> {
    let bytes = crate::encoding::hex_decode(s).map_err(|e| e.to_string())?;
    if bytes.len() != SERVER_BUNDLE_LEN {
        return Err(format!(
            "invalid server bundle length: expected {SERVER_BUNDLE_LEN} bytes, got {}",
            bytes.len()
        ));
    }
    ServerPublicBundle::from_bytes(&bytes).map_err(|e| format!("{e:?}"))
}

pub fn parse_bundle_base64(s: &str) -> Result<ServerPublicBundle, String> {
    let bytes = crate::encoding::base64_decode(s).map_err(|e| e.to_string())?;
    if bytes.len() != SERVER_BUNDLE_LEN {
        return Err(format!(
            "invalid server bundle length: expected {SERVER_BUNDLE_LEN} bytes, got {}",
            bytes.len()
        ));
    }
    ServerPublicBundle::from_bytes(&bytes).map_err(|e| format!("{e:?}"))
}

/// Load a 32-byte rotatable wire [`ObfsKey`] from a `0600` file (raw 32B, 64-char hex, or base64).
pub fn load_obfs_key_file(path: &Path) -> Result<ObfsKey, String> {
    let bytes = read_32_byte_secret_file(path, "obfs-key")?;
    Ok(ObfsKey::from_bytes(*bytes))
}

/// Load a 64-byte unblinded Ristretto255 [`BlindToken`] from a `0600` file (raw 64B, 128-char hex,
/// or base64).
pub fn load_blind_token_file(path: &Path) -> Result<BlindToken, String> {
    verify_secret_file_permissions(path)?;
    let raw = Zeroizing::new(
        std::fs::read(path)
            .map_err(|e| format!("failed to read blind-token file '{}': {e}", path.display()))?,
    );
    if raw.len() == BLIND_TOKEN_LEN {
        let mut arr = [0u8; BLIND_TOKEN_LEN];
        arr.copy_from_slice(&raw);
        return Ok(BlindToken(arr));
    }
    if let Ok(text) = std::str::from_utf8(&raw) {
        let trimmed = text.trim();
        if let Ok(arr) = hex_decode_array::<BLIND_TOKEN_LEN>(trimmed) {
            return Ok(BlindToken(arr));
        }
        if let Ok(arr) = base64_decode_array::<BLIND_TOKEN_LEN>(trimmed) {
            return Ok(BlindToken(arr));
        }
    }
    Err("blind-token file must contain 64 raw bytes, 128 hex chars, or base64".to_string())
}

fn read_32_byte_secret_file(path: &Path, label: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    verify_secret_file_permissions(path)?;
    let raw = Zeroizing::new(
        std::fs::read(path)
            .map_err(|e| format!("failed to read {label} file '{}': {e}", path.display()))?,
    );
    if raw.len() == 32 {
        let mut arr = Zeroizing::new([0u8; 32]);
        arr.copy_from_slice(&raw);
        return Ok(arr);
    }
    if let Ok(text) = std::str::from_utf8(&raw) {
        let trimmed = text.trim();
        if let Ok(arr) = hex_decode_array::<32>(trimmed) {
            return Ok(Zeroizing::new(arr));
        }
        if let Ok(arr) = base64_decode_array::<32>(trimmed) {
            return Ok(Zeroizing::new(arr));
        }
    }
    Err(format!(
        "{label} file must contain 32 raw bytes, 64 hex chars, or base64"
    ))
}

/// Public epoch configuration loaded from `--epoch-file` for live zero-drop `SIGHUP` rotation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EpochReloadSpec {
    pub epoch_id: u32,
    pub issuer_pk: [u8; 32],
    pub shard_pks: Vec<[u8; 32]>,
    pub grace_epoch_id: Option<u32>,
    pub grace_issuer_pk: Option<[u8; 32]>,
    pub grace_shard_pks: Option<Vec<[u8; 32]>>,
    pub next_epoch_id: Option<u32>,
    pub next_issuer_pk: Option<[u8; 32]>,
    pub next_shard_pks: Option<Vec<[u8; 32]>>,
}

fn parse_shard_pks_hex_list(raw: &str, field: &str) -> Result<Vec<[u8; 32]>, String> {
    let mut list = Vec::new();
    for item in raw.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let pk = hex_decode_array::<32>(item)
            .map_err(|e| format!("invalid {field} entry: {e}"))?;
        list.push(pk);
    }
    if list.is_empty() || list.len() > morphpq_auth::MAX_ISSUER_SHARDS {
        return Err(format!(
            "{field} must contain 1..={} 32-byte hex keys",
            morphpq_auth::MAX_ISSUER_SHARDS
        ));
    }
    Ok(list)
}

impl EpochReloadSpec {
    /// Load active (plus optional grace and pre-staged next) public Blind-Schnorr epoch keys
    /// (including optional multi-shard keysets) from a file on tmpfs/disk.
    /// Supports both `key=value` lines and flat JSON object syntax without extra dependencies.
    pub fn from_file(path: &Path) -> Result<Self, String> {
        verify_secret_file_permissions(path)?;
        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read epoch file '{}': {e}", path.display()))?;
        Self::parse_content(&content)
    }

    pub fn active_shards(&self) -> Vec<[u8; 32]> {
        if self.shard_pks.is_empty() {
            vec![self.issuer_pk]
        } else {
            self.shard_pks.clone()
        }
    }

    pub fn grace_shards(&self) -> Option<(u32, Vec<[u8; 32]>)> {
        let gid = self.grace_epoch_id?;
        if let Some(ref shards) = self.grace_shard_pks {
            if !shards.is_empty() {
                return Some((gid, shards.clone()));
            }
        }
        self.grace_issuer_pk.map(|pk| (gid, vec![pk]))
    }

    pub fn next_shards(&self) -> Option<(u32, Vec<[u8; 32]>)> {
        let nid = self.next_epoch_id?;
        if let Some(ref shards) = self.next_shard_pks {
            if !shards.is_empty() {
                return Some((nid, shards.clone()));
            }
        }
        self.next_issuer_pk.map(|pk| (nid, vec![pk]))
    }

    pub fn parse_content(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("epoch file is empty".to_string());
        }
        let pairs = if trimmed.starts_with('{') {
            parse_flat_json_pairs(trimmed)?
        } else {
            parse_kv_pairs(trimmed)?
        };

        let mut epoch_id: Option<u32> = None;
        let mut issuer_pk: Option<[u8; 32]> = None;
        let mut shard_pks: Option<Vec<[u8; 32]>> = None;
        let mut grace_epoch_id: Option<u32> = None;
        let mut grace_issuer_pk: Option<[u8; 32]> = None;
        let mut grace_shard_pks: Option<Vec<[u8; 32]>> = None;
        let mut next_epoch_id: Option<u32> = None;
        let mut next_issuer_pk: Option<[u8; 32]> = None;
        let mut next_shard_pks: Option<Vec<[u8; 32]>> = None;

        for (key, val) in pairs {
            match key.as_str() {
                "epoch_id" | "epoch" | "active_epoch_id" => {
                    epoch_id = Some(
                        val.parse::<u32>()
                            .map_err(|e| format!("invalid epoch_id '{val}': {e}"))?,
                    );
                }
                "issuer_pk_hex" => {
                    issuer_pk = Some(
                        hex_decode_array::<32>(&val)
                            .map_err(|e| format!("invalid issuer_pk_hex: {e}"))?,
                    );
                }
                "issuer_pk_b64" | "issuer_pk_base64" => {
                    issuer_pk = Some(
                        base64_decode_array::<32>(&val)
                            .map_err(|e| format!("invalid issuer_pk_b64: {e}"))?,
                    );
                }
                "shard_pks_hex" if !val.is_empty() && val != "null" => {
                    shard_pks = Some(parse_shard_pks_hex_list(&val, "shard_pks_hex")?);
                }
                "grace_epoch_id" | "grace_epoch" if !val.is_empty() && val != "null" => {
                    grace_epoch_id = Some(
                        val.parse::<u32>()
                            .map_err(|e| format!("invalid grace_epoch_id '{val}': {e}"))?,
                    );
                }
                "grace_issuer_pk_hex" if !val.is_empty() && val != "null" => {
                    grace_issuer_pk = Some(
                        hex_decode_array::<32>(&val)
                            .map_err(|e| format!("invalid grace_issuer_pk_hex: {e}"))?,
                    );
                }
                "grace_issuer_pk_b64" | "grace_issuer_pk_base64"
                    if !val.is_empty() && val != "null" =>
                {
                    grace_issuer_pk = Some(
                        base64_decode_array::<32>(&val)
                            .map_err(|e| format!("invalid grace_issuer_pk_b64: {e}"))?,
                    );
                }
                "grace_shard_pks_hex" if !val.is_empty() && val != "null" => {
                    grace_shard_pks = Some(parse_shard_pks_hex_list(&val, "grace_shard_pks_hex")?);
                }
                "next_epoch_id" | "next_epoch" if !val.is_empty() && val != "null" => {
                    next_epoch_id = Some(
                        val.parse::<u32>()
                            .map_err(|e| format!("invalid next_epoch_id '{val}': {e}"))?,
                    );
                }
                "next_issuer_pk_hex" if !val.is_empty() && val != "null" => {
                    next_issuer_pk = Some(
                        hex_decode_array::<32>(&val)
                            .map_err(|e| format!("invalid next_issuer_pk_hex: {e}"))?,
                    );
                }
                "next_issuer_pk_b64" | "next_issuer_pk_base64"
                    if !val.is_empty() && val != "null" =>
                {
                    next_issuer_pk = Some(
                        base64_decode_array::<32>(&val)
                            .map_err(|e| format!("invalid next_issuer_pk_b64: {e}"))?,
                    );
                }
                "next_shard_pks_hex" if !val.is_empty() && val != "null" => {
                    next_shard_pks = Some(parse_shard_pks_hex_list(&val, "next_shard_pks_hex")?);
                }
                _ => {}
            }
        }

        let epoch_id = epoch_id.ok_or_else(|| "epoch file missing 'epoch_id'".to_string())?;
        if issuer_pk.is_none() {
            issuer_pk = shard_pks.as_ref().and_then(|s| s.first().copied());
        }
        let issuer_pk = issuer_pk
            .ok_or_else(|| "epoch file missing 'issuer_pk_hex' or 'issuer_pk_b64'".to_string())?;
        if let Some(ref list) = shard_pks {
            if list[0] != issuer_pk {
                return Err("shard_pks_hex[0] must match issuer_pk_hex".to_string());
            }
        }

        if grace_issuer_pk.is_none() {
            grace_issuer_pk = grace_shard_pks.as_ref().and_then(|s| s.first().copied());
        }
        if grace_epoch_id.is_some() != grace_issuer_pk.is_some() {
            return Err(
                "epoch file must specify both 'grace_epoch_id' and 'grace_issuer_pk_hex' together"
                    .to_string(),
            );
        }
        if let (Some(gpk), Some(ref list)) = (grace_issuer_pk, &grace_shard_pks) {
            if list[0] != gpk {
                return Err("grace_shard_pks_hex[0] must match grace_issuer_pk_hex".to_string());
            }
        }

        if next_issuer_pk.is_none() {
            next_issuer_pk = next_shard_pks.as_ref().and_then(|s| s.first().copied());
        }
        if next_epoch_id.is_some() != next_issuer_pk.is_some() {
            return Err(
                "epoch file must specify both 'next_epoch_id' and 'next_issuer_pk_hex' together"
                    .to_string(),
            );
        }
        if let (Some(npk), Some(ref list)) = (next_issuer_pk, &next_shard_pks) {
            if list[0] != npk {
                return Err("next_shard_pks_hex[0] must match next_issuer_pk_hex".to_string());
            }
        }

        let resolved_shards = shard_pks.unwrap_or_else(|| vec![issuer_pk]);
        Ok(Self {
            epoch_id,
            issuer_pk,
            shard_pks: resolved_shards,
            grace_epoch_id,
            grace_issuer_pk,
            grace_shard_pks,
            next_epoch_id,
            next_issuer_pk,
            next_shard_pks,
        })
    }
}

fn parse_kv_pairs(raw: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let stripped = line.trim();
        if stripped.is_empty() || stripped.starts_with('#') {
            continue;
        }
        let (k, v) = stripped
            .split_once('=')
            .ok_or_else(|| format!("malformed key=value line {} in epoch file", idx + 1))?;
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
        out.push((key, val));
    }
    Ok(out)
}

fn parse_flat_json_pairs(raw: &str) -> Result<Vec<(String, String)>, String> {
    let inner = raw
        .trim()
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .ok_or_else(|| "epoch JSON file must be a flat JSON object".to_string())?;
    let mut out = Vec::new();
    for entry in inner.split(',') {
        let part = entry.trim();
        if part.is_empty() {
            continue;
        }
        let (k, v) = part
            .split_once(':')
            .ok_or_else(|| format!("malformed JSON entry '{part}' in epoch file"))?;
        let key = k.trim().trim_matches('"').to_ascii_lowercase();
        let val = v.trim().trim_matches('"').to_string();
        out.push((key, val));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    #[test]
    fn keygen_seed_hex_and_base64_roundtrip() {
        let mut rng = OsRng;
        let generated = GeneratedBundle::generate(&mut rng, true);

        let seed_hex = generated.seed.to_hex();
        let seed_b64 = generated.seed.to_base64();
        let recovered_hex = ServerSecretSeed::from_hex(&seed_hex).unwrap();
        let recovered_b64 = ServerSecretSeed::from_base64(&seed_b64).unwrap();

        assert_eq!(
            recovered_hex.to_keypair().public_bundle().to_bytes(),
            generated.public_bundle.to_bytes()
        );
        assert_eq!(
            recovered_b64.to_keypair().public_bundle().to_bytes(),
            generated.public_bundle.to_bytes()
        );

        let bundle_hex = hex_encode(&generated.public_bundle.to_bytes());
        let bundle_b64 = base64_encode(&generated.public_bundle.to_bytes());
        assert_eq!(
            parse_bundle_hex(&bundle_hex).unwrap().to_bytes(),
            generated.public_bundle.to_bytes()
        );
        assert_eq!(
            parse_bundle_base64(&bundle_b64).unwrap().to_bytes(),
            generated.public_bundle.to_bytes()
        );
    }

    #[test]
    fn seed_from_file_supports_hex_and_base64_and_epoch_file_parses_kv_and_json() {
        let mut rng = OsRng;
        let generated = GeneratedBundle::generate(&mut rng, false);
        let tmp_dir = std::env::temp_dir();

        let hex_path = tmp_dir.join(format!("morphpq_seed_hex_{}.tmp", std::process::id()));
        let b64_path = tmp_dir.join(format!("morphpq_seed_b64_{}.tmp", std::process::id()));
        std::fs::write(&hex_path, format!("{}\n", generated.seed.to_hex())).unwrap();
        std::fs::write(&b64_path, format!("{}\n", generated.seed.to_base64())).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&hex_path, std::fs::Permissions::from_mode(0o600)).unwrap();
            std::fs::set_permissions(&b64_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let from_hex = ServerSecretSeed::from_file(&hex_path).unwrap();
        let from_b64 = ServerSecretSeed::from_file(&b64_path).unwrap();
        let _ = std::fs::remove_file(&hex_path);
        let _ = std::fs::remove_file(&b64_path);

        // Verify PSK, ObfsKey, and BlindToken file loaders (hex + raw).
        let psk = PskSecret::generate(&mut rng);
        let psk_path = tmp_dir.join(format!("morphpq_psk_{}.tmp", std::process::id()));
        std::fs::write(&psk_path, format!("{}\n", psk.to_hex())).unwrap();
        let obfs_path = tmp_dir.join(format!("morphpq_obfs_{}.tmp", std::process::id()));
        std::fs::write(&obfs_path, [0x77u8; 32]).unwrap();
        let tok_path = tmp_dir.join(format!("morphpq_tok_{}.tmp", std::process::id()));
        std::fs::write(&tok_path, format!("{}\n", hex_encode(&[0x33u8; 64]))).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for p in [&psk_path, &obfs_path, &tok_path] {
                std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
        }
        assert_eq!(PskSecret::from_file(&psk_path).unwrap().as_bytes(), psk.as_bytes());
        assert_eq!(load_obfs_key_file(&obfs_path).unwrap().as_bytes(), &[0x77u8; 32]);
        assert_eq!(load_blind_token_file(&tok_path).unwrap().as_bytes(), &[0x33u8; 64]);
        let _ = std::fs::remove_file(&psk_path);
        let _ = std::fs::remove_file(&obfs_path);
        let _ = std::fs::remove_file(&tok_path);

        assert_eq!(
            from_hex.to_keypair().public_bundle().to_bytes(),
            generated.public_bundle.to_bytes()
        );
        assert_eq!(
            from_b64.to_keypair().public_bundle().to_bytes(),
            generated.public_bundle.to_bytes()
        );

        let pk1 = [0xAAu8; 32];
        let pk2 = [0xBBu8; 32];
        let kv = format!(
            "# active + grace\nepoch_id={}\nissuer_pk_hex={}\ngrace_epoch_id={}\ngrace_issuer_pk_hex={}\n",
            20500,
            hex_encode(&pk1),
            20499,
            hex_encode(&pk2)
        );
        let parsed_kv = EpochReloadSpec::parse_content(&kv).unwrap();
        assert_eq!(parsed_kv.epoch_id, 20500);
        assert_eq!(parsed_kv.issuer_pk, pk1);
        assert_eq!(parsed_kv.grace_epoch_id, Some(20499));
        assert_eq!(parsed_kv.grace_issuer_pk, Some(pk2));

        let js = format!(
            "{{\"epoch_id\": 20501, \"issuer_pk_b64\": \"{}\", \"grace_epoch_id\": 20500, \"grace_issuer_pk_hex\": \"{}\"}}",
            base64_encode(&pk2),
            hex_encode(&pk1)
        );
        let parsed_js = EpochReloadSpec::parse_content(&js).unwrap();
        assert_eq!(parsed_js.epoch_id, 20501);
        assert_eq!(parsed_js.issuer_pk, pk2);
        assert_eq!(parsed_js.grace_epoch_id, Some(20500));
        assert_eq!(parsed_js.grace_issuer_pk, Some(pk1));
    }

    #[test]
    fn keygen_with_obfs_key_generates_and_writes_0600_file() {
        let mut rng = OsRng;
        let bundle = GeneratedBundle::generate_with_obfs(&mut rng, true, true);
        let obfs = bundle
            .optional_obfs_key
            .as_ref()
            .expect("optional_obfs_key must be populated when with_obfs_key=true");
        let report = bundle.format_report(ExportFormat::Both);
        assert!(report.contains(&format!("OBFS_KEY_HEX={}", hex_encode(obfs.as_bytes()))));
        assert!(report.contains(&format!("OBFS_KEY_B64={}", base64_encode(obfs.as_bytes()))));

        let out_path = std::env::temp_dir()
            .join(format!("morphpq_gen_obfs_{}.key", std::process::id()));
        write_obfs_key_file(&out_path, obfs).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&out_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "obfs.key must be written with 0600 permissions");
        }
        let reloaded = load_obfs_key_file(&out_path).unwrap();
        assert_eq!(reloaded.as_bytes(), obfs.as_bytes());
        let _ = std::fs::remove_file(&out_path);
    }
}
