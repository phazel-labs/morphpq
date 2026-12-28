//! Hybrid Post-Quantum Node Directory Signature Verifier (`Ed25519 + NIST FIPS 204 ML-DSA-87`).
//!
//! Byte-for-byte compatible with the Phazel VPN Go Control Plane (`backend/internal/crypto/directory_sign.go`):
//! - Domain separator: `"morphpq.v1.directory.signed"`
//! - Digest: `BLAKE3_DERIVE_KEY("morphpq.v1.directory.signed", canonical_payload)` expanded to 64 bytes
//! - Strict AND composition: BOTH Ed25519 (64 B) AND ML-DSA-87 (4,627 B, context = domain) MUST verify.
//! - Zero RSA, zero `unsafe` code.

#[forbid(unsafe_code)]
mod inner {
    use crate::config::FfiError;
    use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey as Ed25519PublicKey};
    use fips204::ml_dsa_87::{
        PublicKey as MlDsa87PublicKey, PK_LEN as MLDSA87_PK_LEN, SIG_LEN as MLDSA87_SIG_LEN,
    };
    use fips204::traits::{SerDes, Verifier};

    /// Domain separator matching Go `backend/internal/crypto.DirectorySignDomain`.
    pub const DIRECTORY_SIGN_DOMAIN: &str = "morphpq.v1.directory.signed";
    const EXPECTED_SUITE: &str = "MorphPQ-Suite-1";
    const MAX_DIRECTORY_JSON_BYTES: usize = 2 * 1024 * 1024;
    const MAX_JSON_DEPTH: usize = 32;
    const MAX_DIRECTORY_WINDOW_SECS: u64 = 86_400;
    const MAX_FUTURE_CLOCK_SKEW_SECS: u64 = 300;

    /// Verified Blind-Schnorr epoch public key extracted from a hybrid-signed directory.
    #[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
    pub struct VerifiedEpochKey {
        pub epoch_id: u32,
        /// Exact 32-byte compressed Ristretto255 epoch issuer public key.
        pub issuer_pk: Vec<u8>,
    }

    /// Verified metadata and pinned epoch keys extracted from `GET /v1/directory/signed`
    /// after hybrid `Ed25519 (strict) + ML-DSA-87`, anti-rollback `serial`, and `expires_at` checks.
    #[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
    pub struct VerifiedDirectoryInfo {
        pub serial: u64,
        pub generated_at_unix: u64,
        pub expires_at_unix: u64,
        pub epochs: Vec<VerifiedEpochKey>,
    }

    fn derive_directory_digest(canonical_payload: &[u8]) -> [u8; 64] {
        let mut hasher = morphpq_core::ZeroizingHasher::new_derive_key(DIRECTORY_SIGN_DOMAIN);
        hasher.update(canonical_payload);
        let mut out = [0u8; 64];
        hasher.fill_xof(&mut out);
        out
    }

    /// Verify a Control Plane hybrid `Ed25519 + ML-DSA-87` detached signature over the
    /// canonical JSON bytes of `GET /v1/directory/signed`.
    ///
    /// Returns `true` ONLY if both the classical Ed25519 signature (strictly canonical) AND
    /// the post-quantum NIST FIPS 204 ML-DSA-87 signature are valid for `canonical_payload`.
    #[uniffi::export]
    pub fn verify_signed_directory(
        ed25519_pk: Vec<u8>,
        mldsa87_pk: Vec<u8>,
        canonical_payload: Vec<u8>,
        ed25519_sig: Vec<u8>,
        mldsa87_sig: Vec<u8>,
    ) -> bool {
        let Ok(ed_pk_arr): Result<[u8; 32], _> = ed25519_pk.try_into() else {
            return false;
        };
        let Ok(ed_sig_arr): Result<[u8; 64], _> = ed25519_sig.try_into() else {
            return false;
        };
        let Ok(pq_pk_arr): Result<[u8; MLDSA87_PK_LEN], _> = mldsa87_pk.try_into() else {
            return false;
        };
        let Ok(pq_sig_arr): Result<[u8; MLDSA87_SIG_LEN], _> = mldsa87_sig.try_into() else {
            return false;
        };

        let digest = derive_directory_digest(&canonical_payload);

        // 1. Classical Ed25519 strict verification (rejects non-canonical S / low-order points).
        let Ok(ed_vk) = Ed25519PublicKey::from_bytes(&ed_pk_arr) else {
            return false;
        };
        let ed_sig = Ed25519Signature::from_bytes(&ed_sig_arr);
        if ed_vk.verify_strict(&digest, &ed_sig).is_err() {
            return false;
        }

        // 2. Post-Quantum NIST FIPS 204 ML-DSA-87 verification with explicit domain context.
        let Ok(pq_vk) = MlDsa87PublicKey::try_from_bytes(pq_pk_arr) else {
            return false;
        };
        pq_vk.verify(&digest, &pq_sig_arr, DIRECTORY_SIGN_DOMAIN.as_bytes())
    }

    /// Verify BOTH the hybrid `Ed25519 (strict) + ML-DSA-87` signature AND anti-rollback /
    /// freshness / suite / pinned epoch invariants inside Rust (`UNIF-08`).
    ///
    /// Fail-closed rules enforced on `canonical_payload`:
    /// 1. Strict AND `Ed25519 (verify_strict) + ML-DSA-87` over `canonical_payload`.
    /// 2. `suite == "MorphPQ-Suite-1"`.
    /// 3. `serial > 0 && serial >= min_serial` (anti-rollback).
    /// 4. `expires_at_unix > generated_at_unix` and `expires_at_unix - generated_at_unix <= 86_400`.
    /// 5. `now_unix <= expires_at_unix` (anti-stale) and `generated_at_unix <= now_unix + 300`.
    /// 6. Every entry in `epochs` carries a valid `epoch_id: u32` and 32-byte `issuer_pk_b64`.
    #[uniffi::export]
    pub fn verify_signed_directory_fresh(
        ed25519_pk: Vec<u8>,
        mldsa87_pk: Vec<u8>,
        canonical_payload: Vec<u8>,
        ed25519_sig: Vec<u8>,
        mldsa87_sig: Vec<u8>,
        min_serial: u64,
        now_unix: u64,
    ) -> Result<VerifiedDirectoryInfo, FfiError> {
        if canonical_payload.is_empty() || canonical_payload.len() > MAX_DIRECTORY_JSON_BYTES {
            return Err(FfiError::CryptoRejected {
                detail: "directory_payload_size_invalid".to_string(),
            });
        }
        if !verify_signed_directory(
            ed25519_pk,
            mldsa87_pk,
            canonical_payload.clone(),
            ed25519_sig,
            mldsa87_sig,
        ) {
            return Err(FfiError::CryptoRejected {
                detail: "directory_signature_invalid".to_string(),
            });
        }

        let text = core::str::from_utf8(&canonical_payload).map_err(|_| {
            FfiError::CryptoRejected {
                detail: "directory_payload_invalid_utf8".to_string(),
            }
        })?;
        let root = parse_json(text)?;
        let JsonValue::Object(fields) = root else {
            return Err(FfiError::CryptoRejected {
                detail: "directory_root_not_object".to_string(),
            });
        };

        let suite = find_str(&fields, "suite").ok_or_else(|| FfiError::CryptoRejected {
            detail: "directory_suite_missing".to_string(),
        })?;
        if suite != EXPECTED_SUITE {
            return Err(FfiError::CryptoRejected {
                detail: "directory_suite_invalid".to_string(),
            });
        }

        let serial = find_u64(&fields, "serial").ok_or_else(|| FfiError::CryptoRejected {
            detail: "directory_serial_missing".to_string(),
        })?;
        if serial == 0 || serial < min_serial {
            return Err(FfiError::CryptoRejected {
                detail: "directory_serial_rollback".to_string(),
            });
        }

        let generated_at_str =
            find_str(&fields, "generated_at").ok_or_else(|| FfiError::CryptoRejected {
                detail: "directory_generated_at_missing".to_string(),
            })?;
        let expires_at_str =
            find_str(&fields, "expires_at").ok_or_else(|| FfiError::CryptoRejected {
                detail: "directory_expires_at_missing".to_string(),
            })?;

        let generated_at_unix = parse_rfc3339_unix(generated_at_str).ok_or_else(|| {
            FfiError::CryptoRejected {
                detail: "directory_generated_at_invalid".to_string(),
            }
        })?;
        let expires_at_unix = parse_rfc3339_unix(expires_at_str).ok_or_else(|| {
            FfiError::CryptoRejected {
                detail: "directory_expires_at_invalid".to_string(),
            }
        })?;

        if expires_at_unix <= generated_at_unix {
            return Err(FfiError::CryptoRejected {
                detail: "directory_window_invalid".to_string(),
            });
        }
        if expires_at_unix - generated_at_unix > MAX_DIRECTORY_WINDOW_SECS {
            return Err(FfiError::CryptoRejected {
                detail: "directory_window_too_large".to_string(),
            });
        }
        if now_unix > expires_at_unix {
            return Err(FfiError::CryptoRejected {
                detail: "directory_expired".to_string(),
            });
        }
        if generated_at_unix > now_unix.saturating_add(MAX_FUTURE_CLOCK_SKEW_SECS) {
            return Err(FfiError::CryptoRejected {
                detail: "directory_future_timestamp".to_string(),
            });
        }

        let epochs_val = find_field(&fields, "epochs").ok_or_else(|| FfiError::CryptoRejected {
            detail: "directory_epochs_missing".to_string(),
        })?;
        let JsonValue::Array(epoch_items) = epochs_val else {
            return Err(FfiError::CryptoRejected {
                detail: "directory_epochs_invalid".to_string(),
            });
        };

        let mut epochs = Vec::with_capacity(epoch_items.len());
        for item in epoch_items {
            let JsonValue::Object(ef) = item else {
                return Err(FfiError::CryptoRejected {
                    detail: "directory_epoch_entry_invalid".to_string(),
                });
            };
            let epoch_u64 =
                find_u64(ef, "epoch_id").ok_or_else(|| FfiError::CryptoRejected {
                    detail: "directory_epoch_id_invalid".to_string(),
                })?;
            let epoch_id = u32::try_from(epoch_u64).map_err(|_| FfiError::CryptoRejected {
                detail: "directory_epoch_id_overflow".to_string(),
            })?;
            let pk_b64 =
                find_str(ef, "issuer_pk_b64").ok_or_else(|| FfiError::CryptoRejected {
                    detail: "directory_epoch_pk_missing".to_string(),
                })?;
            let pk_bytes = decode_base64_strict(pk_b64).ok_or_else(|| {
                FfiError::CryptoRejected {
                    detail: "directory_epoch_pk_invalid_b64".to_string(),
                }
            })?;
            if pk_bytes.len() != 32 {
                return Err(FfiError::CryptoRejected {
                    detail: "directory_epoch_pk_invalid_length".to_string(),
                });
            }
            epochs.push(VerifiedEpochKey {
                epoch_id,
                issuer_pk: pk_bytes.clone(),
            });
            // Optional multi-shard keyset (`shard_pks_b64`, 1..=64 shards): validate every shard PK
            // and expose shard >= 1 under its canonical wire-encoded `((shard_id << 26) | epoch_id)`.
            if let Some(shards_val) = find_field(ef, "shard_pks_b64") {
                let JsonValue::Array(shard_items) = shards_val else {
                    return Err(FfiError::CryptoRejected {
                        detail: "directory_epoch_shards_invalid".to_string(),
                    });
                };
                if shard_items.is_empty()
                    || shard_items.len() > morphpq_auth::MAX_ISSUER_SHARDS
                    || (shard_items.len() > 1 && epoch_id > morphpq_auth::BASE_EPOCH_MASK)
                {
                    return Err(FfiError::CryptoRejected {
                        detail: "directory_epoch_shards_count_invalid".to_string(),
                    });
                }
                for (shard_idx, s_item) in shard_items.iter().enumerate() {
                    let JsonValue::Str(s_b64) = s_item else {
                        return Err(FfiError::CryptoRejected {
                            detail: "directory_epoch_shard_pk_invalid".to_string(),
                        });
                    };
                    let s_bytes =
                        decode_base64_strict(s_b64).ok_or_else(|| FfiError::CryptoRejected {
                            detail: "directory_epoch_shard_pk_invalid_b64".to_string(),
                        })?;
                    if s_bytes.len() != 32 {
                        return Err(FfiError::CryptoRejected {
                            detail: "directory_epoch_shard_pk_invalid_length".to_string(),
                        });
                    }
                    if shard_idx == 0 {
                        if s_bytes != pk_bytes {
                            return Err(FfiError::CryptoRejected {
                                detail: "directory_epoch_shard0_mismatch".to_string(),
                            });
                        }
                    } else {
                        let encoded = morphpq_auth::encode_epoch_shard(epoch_id, shard_idx as u8)
                            .map_err(|_| FfiError::CryptoRejected {
                                detail: "directory_epoch_shard_encode_failed".to_string(),
                            })?;
                        epochs.push(VerifiedEpochKey {
                            epoch_id: encoded,
                            issuer_pk: s_bytes,
                        });
                    }
                }
            }
        }

        Ok(VerifiedDirectoryInfo {
            serial,
            generated_at_unix,
            expires_at_unix,
            epochs,
        })
    }

    // --- Panic-free, zero-dependency RFC 8259 JSON parser (bounded depth, rejects duplicate keys) ---

    enum JsonValue {
        Null,
        Bool,
        UInt(u64),
        OtherNumber,
        Str(String),
        Array(Vec<JsonValue>),
        Object(Vec<(String, JsonValue)>),
    }

    fn find_field<'a>(fields: &'a [(String, JsonValue)], key: &str) -> Option<&'a JsonValue> {
        fields.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    fn find_str<'a>(fields: &'a [(String, JsonValue)], key: &str) -> Option<&'a str> {
        match find_field(fields, key) {
            Some(JsonValue::Str(s)) => Some(s.as_str()),
            _ => None,
        }
    }

    fn find_u64(fields: &[(String, JsonValue)], key: &str) -> Option<u64> {
        match find_field(fields, key) {
            Some(JsonValue::UInt(v)) => Some(*v),
            _ => None,
        }
    }

    struct JsonParser<'a> {
        bytes: &'a [u8],
        pos: usize,
        depth: usize,
    }

    fn parse_json(input: &str) -> Result<JsonValue, FfiError> {
        let mut p = JsonParser {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        };
        let val = p.parse_value()?;
        p.skip_ws();
        if p.pos != p.bytes.len() {
            return Err(FfiError::CryptoRejected {
                detail: "directory_json_trailing_bytes".to_string(),
            });
        }
        Ok(val)
    }

    impl<'a> JsonParser<'a> {
        fn err(msg: &str) -> FfiError {
            FfiError::CryptoRejected {
                detail: msg.to_string(),
            }
        }

        fn skip_ws(&mut self) {
            while let Some(&b) = self.bytes.get(self.pos) {
                if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                    self.pos += 1;
                } else {
                    break;
                }
            }
        }

        fn peek(&self) -> Option<u8> {
            self.bytes.get(self.pos).copied()
        }

        fn parse_value(&mut self) -> Result<JsonValue, FfiError> {
            self.skip_ws();
            match self.peek() {
                Some(b'{') => self.parse_object(),
                Some(b'[') => self.parse_array(),
                Some(b'"') => Ok(JsonValue::Str(self.parse_string()?)),
                Some(b't') => self.parse_literal(b"true", JsonValue::Bool),
                Some(b'f') => self.parse_literal(b"false", JsonValue::Bool),
                Some(b'n') => self.parse_literal(b"null", JsonValue::Null),
                Some(b'-' | b'0'..=b'9') => self.parse_number(),
                _ => Err(Self::err("directory_json_unexpected_token")),
            }
        }

        fn parse_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, FfiError> {
            if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
                self.pos += lit.len();
                Ok(val)
            } else {
                Err(Self::err("directory_json_invalid_literal"))
            }
        }

        fn parse_object(&mut self) -> Result<JsonValue, FfiError> {
            self.depth += 1;
            if self.depth > MAX_JSON_DEPTH {
                return Err(Self::err("directory_json_max_depth"));
            }
            self.pos += 1; // '{'
            self.skip_ws();
            let mut entries: Vec<(String, JsonValue)> = Vec::new();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                self.depth -= 1;
                return Ok(JsonValue::Object(entries));
            }
            loop {
                self.skip_ws();
                if self.peek() != Some(b'"') {
                    return Err(Self::err("directory_json_expected_key"));
                }
                let key = self.parse_string()?;
                if entries.iter().any(|(k, _)| k == &key) {
                    return Err(Self::err("directory_json_duplicate_key"));
                }
                self.skip_ws();
                if self.peek() != Some(b':') {
                    return Err(Self::err("directory_json_expected_colon"));
                }
                self.pos += 1;
                let value = self.parse_value()?;
                entries.push((key, value));
                self.skip_ws();
                match self.peek() {
                    Some(b',') => {
                        self.pos += 1;
                    }
                    Some(b'}') => {
                        self.pos += 1;
                        self.depth -= 1;
                        return Ok(JsonValue::Object(entries));
                    }
                    _ => return Err(Self::err("directory_json_unterminated_object")),
                }
            }
        }

        fn parse_array(&mut self) -> Result<JsonValue, FfiError> {
            self.depth += 1;
            if self.depth > MAX_JSON_DEPTH {
                return Err(Self::err("directory_json_max_depth"));
            }
            self.pos += 1; // '['
            self.skip_ws();
            let mut items = Vec::new();
            if self.peek() == Some(b']') {
                self.pos += 1;
                self.depth -= 1;
                return Ok(JsonValue::Array(items));
            }
            loop {
                let v = self.parse_value()?;
                items.push(v);
                self.skip_ws();
                match self.peek() {
                    Some(b',') => {
                        self.pos += 1;
                    }
                    Some(b']') => {
                        self.pos += 1;
                        self.depth -= 1;
                        return Ok(JsonValue::Array(items));
                    }
                    _ => return Err(Self::err("directory_json_unterminated_array")),
                }
            }
        }

        fn parse_string(&mut self) -> Result<String, FfiError> {
            if self.peek() != Some(b'"') {
                return Err(Self::err("directory_json_expected_string"));
            }
            self.pos += 1;
            let mut out = String::new();
            while self.pos < self.bytes.len() {
                let b = self.bytes[self.pos];
                match b {
                    b'"' => {
                        self.pos += 1;
                        return Ok(out);
                    }
                    b'\\' => {
                        self.pos += 1;
                        let esc = *self
                            .bytes
                            .get(self.pos)
                            .ok_or_else(|| Self::err("directory_json_eof_escape"))?;
                        self.pos += 1;
                        match esc {
                            b'"' => out.push('"'),
                            b'\\' => out.push('\\'),
                            b'/' => out.push('/'),
                            b'b' => out.push('\u{0008}'),
                            b'f' => out.push('\u{000C}'),
                            b'n' => out.push('\n'),
                            b'r' => out.push('\r'),
                            b't' => out.push('\t'),
                            b'u' => {
                                let code1 = self.parse_hex4()?;
                                if (0xD800..=0xDBFF).contains(&code1) {
                                    if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                        return Err(Self::err("directory_json_invalid_surrogate"));
                                    }
                                    self.pos += 2;
                                    let code2 = self.parse_hex4()?;
                                    if !(0xDC00..=0xDFFF).contains(&code2) {
                                        return Err(Self::err("directory_json_invalid_surrogate"));
                                    }
                                    let combined = 0x10000
                                        + (((u32::from(code1) - 0xD800) << 10)
                                            | (u32::from(code2) - 0xDC00));
                                    let ch = char::from_u32(combined).ok_or_else(|| {
                                        Self::err("directory_json_invalid_unicode")
                                    })?;
                                    out.push(ch);
                                } else {
                                    let ch = char::from_u32(u32::from(code1)).ok_or_else(|| {
                                        Self::err("directory_json_invalid_unicode")
                                    })?;
                                    out.push(ch);
                                }
                            }
                            _ => return Err(Self::err("directory_json_invalid_escape")),
                        }
                    }
                    0x00..=0x1F => return Err(Self::err("directory_json_control_char")),
                    _ => {
                        // Valid UTF-8 slice already verified at entry; copy next char cleanly.
                        let rest = core::str::from_utf8(&self.bytes[self.pos..])
                            .map_err(|_| Self::err("directory_json_invalid_utf8"))?;
                        let ch = rest
                            .chars()
                            .next()
                            .ok_or_else(|| Self::err("directory_json_eof_string"))?;
                        out.push(ch);
                        self.pos += ch.len_utf8();
                    }
                }
            }
            Err(Self::err("directory_json_unterminated_string"))
        }

        fn parse_hex4(&mut self) -> Result<u16, FfiError> {
            let slice = self
                .bytes
                .get(self.pos..self.pos + 4)
                .ok_or_else(|| Self::err("directory_json_short_hex"))?;
            self.pos += 4;
            let mut acc = 0u16;
            for &b in slice {
                let d = match b {
                    b'0'..=b'9' => (b - b'0') as u16,
                    b'a'..=b'f' => (b - b'a' + 10) as u16,
                    b'A'..=b'F' => (b - b'A' + 10) as u16,
                    _ => return Err(Self::err("directory_json_bad_hex")),
                };
                acc = (acc << 4) | d;
            }
            Ok(acc)
        }

        fn parse_number(&mut self) -> Result<JsonValue, FfiError> {
            let start = self.pos;
            let mut is_neg = false;
            if self.peek() == Some(b'-') {
                is_neg = true;
                self.pos += 1;
            }
            match self.peek() {
                Some(b'0') => {
                    self.pos += 1;
                    if matches!(self.peek(), Some(b'0'..=b'9')) {
                        return Err(Self::err("directory_json_leading_zero"));
                    }
                }
                Some(b'1'..=b'9') => {
                    self.pos += 1;
                    while matches!(self.peek(), Some(b'0'..=b'9')) {
                        self.pos += 1;
                    }
                }
                _ => return Err(Self::err("directory_json_invalid_number")),
            }
            let mut is_float_or_exp = false;
            if self.peek() == Some(b'.') {
                is_float_or_exp = true;
                self.pos += 1;
                if !matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(Self::err("directory_json_invalid_fraction"));
                }
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            if matches!(self.peek(), Some(b'e' | b'E')) {
                is_float_or_exp = true;
                self.pos += 1;
                if matches!(self.peek(), Some(b'+' | b'-')) {
                    self.pos += 1;
                }
                if !matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(Self::err("directory_json_invalid_exponent"));
                }
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            if !is_neg && !is_float_or_exp {
                let s = core::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| Self::err("directory_json_invalid_number"))?;
                if let Ok(v) = s.parse::<u64>() {
                    return Ok(JsonValue::UInt(v));
                }
            }
            Ok(JsonValue::OtherNumber)
        }
    }

    // --- Strict RFC 3339 timestamp -> Unix seconds parser ---

    fn parse_digits_u32(bytes: &[u8]) -> Option<u32> {
        let mut acc = 0u32;
        for &b in bytes {
            if !b.is_ascii_digit() {
                return None;
            }
            acc = acc.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
        }
        Some(acc)
    }

    fn is_leap_year(year: u32) -> bool {
        (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
    }

    fn days_in_month(year: u32, month: u32) -> u32 {
        match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 => {
                if is_leap_year(year) {
                    29
                } else {
                    28
                }
            }
            _ => 0,
        }
    }

    /// Howard Hinnant's exact civil-date-to-Unix-days algorithm.
    fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
        let y = year - if month <= 2 { 1 } else { 0 };
        let era = if y >= 0 { y } else { y - 399 } / 400;
        let yoe = (y - era * 400) as u64;
        let m = u64::from(month);
        let d = u64::from(day);
        let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + (doe as i64) - 719_468
    }

    fn parse_rfc3339_unix(input: &str) -> Option<u64> {
        let b = input.as_bytes();
        if b.len() < 20 || b.len() > 64 {
            return None;
        }
        if b[4] != b'-'
            || b[7] != b'-'
            || !matches!(b[10], b'T' | b't')
            || b[13] != b':'
            || b[16] != b':'
        {
            return None;
        }
        let year = parse_digits_u32(&b[0..4])?;
        let month = parse_digits_u32(&b[5..7])?;
        let day = parse_digits_u32(&b[8..10])?;
        let hour = parse_digits_u32(&b[11..13])?;
        let minute = parse_digits_u32(&b[14..16])?;
        let second = parse_digits_u32(&b[17..19])?;

        if !(1970..=9999).contains(&year)
            || !(1..=12).contains(&month)
            || day == 0
            || day > days_in_month(year, month)
            || hour > 23
            || minute > 59
            || second > 59
        {
            return None;
        }

        let mut pos = 19;
        if b.get(pos) == Some(&b'.') {
            pos += 1;
            let frac_start = pos;
            while pos < b.len() && b[pos].is_ascii_digit() {
                pos += 1;
            }
            let frac_len = pos - frac_start;
            if frac_len == 0 || frac_len > 9 {
                return None;
            }
        }

        let tz_offset_secs: i128 = match b.get(pos).copied()? {
            b'Z' | b'z' => {
                if pos + 1 != b.len() {
                    return None;
                }
                0
            }
            sign @ (b'+' | b'-') => {
                if pos + 6 != b.len() || b[pos + 3] != b':' {
                    return None;
                }
                let tz_h = parse_digits_u32(&b[pos + 1..pos + 3])?;
                let tz_m = parse_digits_u32(&b[pos + 4..pos + 6])?;
                if tz_h > 23 || tz_m > 59 {
                    return None;
                }
                let total = i128::from(tz_h) * 3600 + i128::from(tz_m) * 60;
                if sign == b'+' {
                    total
                } else {
                    -total
                }
            }
            _ => return None,
        };

        let days = i128::from(days_from_civil(i64::from(year), month, day));
        let secs = days * 86_400
            + i128::from(hour) * 3600
            + i128::from(minute) * 60
            + i128::from(second)
            - tz_offset_secs;
        u64::try_from(secs).ok()
    }

    // --- Strict RFC 4648 standard Base64 decoder ---

    fn decode_base64_strict(input: &str) -> Option<Vec<u8>> {
        let bytes = input.as_bytes();
        if bytes.is_empty() || bytes.len() % 4 != 0 {
            return None;
        }
        let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
        let total_chunks = bytes.len() / 4;
        for (idx, chunk) in bytes.chunks_exact(4).enumerate() {
            let is_last = idx + 1 == total_chunks;
            let mut vals = [0u8; 4];
            let mut pad = 0usize;
            for (i, &ch) in chunk.iter().enumerate() {
                if ch == b'=' {
                    if !is_last || i < 2 {
                        return None;
                    }
                    pad += 1;
                    vals[i] = 0;
                } else {
                    if pad > 0 {
                        return None;
                    }
                    vals[i] = match ch {
                        b'A'..=b'Z' => ch - b'A',
                        b'a'..=b'z' => ch - b'a' + 26,
                        b'0'..=b'9' => ch - b'0' + 52,
                        b'+' => 62,
                        b'/' => 63,
                        _ => return None,
                    };
                }
            }
            // Reject non-canonical non-zero trailing pad bits.
            if (pad == 1 && (vals[2] & 0x03) != 0) || (pad == 2 && (vals[1] & 0x0F) != 0) {
                return None;
            }
            let n = (u32::from(vals[0]) << 18)
                | (u32::from(vals[1]) << 12)
                | (u32::from(vals[2]) << 6)
                | u32::from(vals[3]);
            out.push(((n >> 16) & 0xFF) as u8);
            if pad < 2 {
                out.push(((n >> 8) & 0xFF) as u8);
            }
            if pad == 0 {
                out.push((n & 0xFF) as u8);
            }
        }
        Some(out)
    }

    /// Domain separator for independent `M-of-N` post-quantum hybrid transparency witness cosignatures (`Faz D.3`).
    pub const WITNESS_COSIGN_DOMAIN: &str = "morphpq.v2.directory.witness.cosign";
    /// Maximum pinned independent transparency witnesses supported in a client roster (`1..=16`).
    pub const MAX_DIRECTORY_WITNESSES: usize = 16;
    const MAX_WITNESS_ID_LEN: usize = 128;

    /// Pinned public key entry for an independent directory transparency witness (`Ed25519 + ML-DSA-87`).
    #[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
    pub struct DirectoryWitnessKey {
        pub witness_id: String,
        pub ed25519_pk: Vec<u8>,
        pub mldsa87_pk: Vec<u8>,
    }

    /// Detached hybrid `Ed25519 + ML-DSA-87` cosignature emitted by an append-only transparency witness.
    #[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
    pub struct DirectoryWitnessCosignature {
        pub witness_id: String,
        pub ed25519_sig: Vec<u8>,
        pub mldsa87_sig: Vec<u8>,
    }

    fn compute_witness_cosign_digest_raw(
        witness_id: &str,
        serial: u64,
        directory_digest_64: &[u8; 64],
    ) -> [u8; 64] {
        let mut hasher = morphpq_core::ZeroizingHasher::new_derive_key(WITNESS_COSIGN_DOMAIN);
        let id_bytes = witness_id.as_bytes();
        hasher.update(&(id_bytes.len() as u16).to_be_bytes());
        hasher.update(id_bytes);
        hasher.update(&serial.to_be_bytes());
        hasher.update(directory_digest_64);
        let mut out = [0u8; 64];
        hasher.fill_xof(&mut out);
        out
    }

    /// Derive the canonical 64-byte digest signed by an independent transparency witness (`Ed25519 + ML-DSA-87`)
    /// binding `(witness_id, serial, BLAKE3_64(canonical_payload))` (`Faz D.3`).
    #[uniffi::export]
    pub fn derive_directory_witness_cosign_digest(
        witness_id: String,
        serial: u64,
        canonical_payload: Vec<u8>,
    ) -> Vec<u8> {
        let dir_digest = derive_directory_digest(&canonical_payload);
        compute_witness_cosign_digest_raw(&witness_id, serial, &dir_digest).to_vec()
    }

    fn verify_single_witness_cosig(
        witness: &DirectoryWitnessKey,
        cosig: &DirectoryWitnessCosignature,
        serial: u64,
        dir_digest: &[u8; 64],
    ) -> bool {
        let Ok(ed_pk_arr): Result<[u8; 32], _> = witness.ed25519_pk.as_slice().try_into() else {
            return false;
        };
        let Ok(ed_sig_arr): Result<[u8; 64], _> = cosig.ed25519_sig.as_slice().try_into() else {
            return false;
        };
        let Ok(pq_pk_arr): Result<[u8; MLDSA87_PK_LEN], _> =
            witness.mldsa87_pk.as_slice().try_into()
        else {
            return false;
        };
        let Ok(pq_sig_arr): Result<[u8; MLDSA87_SIG_LEN], _> =
            cosig.mldsa87_sig.as_slice().try_into()
        else {
            return false;
        };
        let cosign_digest =
            compute_witness_cosign_digest_raw(&witness.witness_id, serial, dir_digest);
        let Ok(ed_vk) = Ed25519PublicKey::from_bytes(&ed_pk_arr) else {
            return false;
        };
        let ed_sig = Ed25519Signature::from_bytes(&ed_sig_arr);
        if ed_vk.verify_strict(&cosign_digest, &ed_sig).is_err() {
            return false;
        }
        let Ok(pq_vk) = MlDsa87PublicKey::try_from_bytes(pq_pk_arr) else {
            return false;
        };
        pq_vk.verify(
            &cosign_digest,
            &pq_sig_arr,
            WITNESS_COSIGN_DOMAIN.as_bytes(),
        )
    }

    /// Defeat Control-Plane Split-View Equivocation (`CRIT-06`, `Faz D.3`):
    /// Verifies the primary Control Plane hybrid `Ed25519 + ML-DSA-87` signature, anti-rollback `serial`,
    /// and freshness window, AND enforces an `M-of-N` quorum of distinct independent hybrid post-quantum
    /// witness cosignatures (`[DISC-37]`, `[DISC-38]`, `[DISC-39]`).
    #[uniffi::export]
    #[allow(clippy::too_many_arguments)]
    pub fn verify_multi_witness_directory_fresh(
        ed25519_pk: Vec<u8>,
        mldsa87_pk: Vec<u8>,
        canonical_payload: Vec<u8>,
        ed25519_sig: Vec<u8>,
        mldsa87_sig: Vec<u8>,
        min_serial: u64,
        now_unix: u64,
        pinned_witnesses: Vec<DirectoryWitnessKey>,
        quorum_m: u8,
        cosignatures: Vec<DirectoryWitnessCosignature>,
    ) -> Result<VerifiedDirectoryInfo, FfiError> {
        let roster_len = pinned_witnesses.len();
        let required_m = usize::from(quorum_m);
        if roster_len == 0
            || roster_len > MAX_DIRECTORY_WITNESSES
            || required_m == 0
            || required_m > roster_len
        {
            return Err(FfiError::CryptoRejected {
                detail: "directory_witness_policy_invalid".to_string(),
            });
        }
        // [DISC-38] & [DISC-39]: Validate pinned roster uniqueness AND strict key separation from Control Plane.
        for (i, w) in pinned_witnesses.iter().enumerate() {
            if w.witness_id.is_empty()
                || w.witness_id.len() > MAX_WITNESS_ID_LEN
                || w.ed25519_pk.len() != 32
                || w.mldsa87_pk.len() != MLDSA87_PK_LEN
            {
                return Err(FfiError::CryptoRejected {
                    detail: "directory_witness_roster_entry_invalid".to_string(),
                });
            }
            if w.ed25519_pk == ed25519_pk || w.mldsa87_pk == mldsa87_pk {
                return Err(FfiError::CryptoRejected {
                    detail: "directory_witness_collides_with_control_plane_key".to_string(),
                });
            }
            for prev in &pinned_witnesses[..i] {
                if prev.witness_id == w.witness_id
                    || prev.ed25519_pk == w.ed25519_pk
                    || prev.mldsa87_pk == w.mldsa87_pk
                {
                    return Err(FfiError::CryptoRejected {
                        detail: "directory_witness_roster_duplicate".to_string(),
                    });
                }
            }
        }
        if cosignatures.len() > MAX_DIRECTORY_WITNESSES * 2 {
            return Err(FfiError::CryptoRejected {
                detail: "directory_witness_cosignatures_oversized".to_string(),
            });
        }

        let dir_digest = derive_directory_digest(&canonical_payload);
        let verified_info = verify_signed_directory_fresh(
            ed25519_pk,
            mldsa87_pk,
            canonical_payload,
            ed25519_sig,
            mldsa87_sig,
            min_serial,
            now_unix,
        )?;

        // [DISC-37]: Deduplicate verified roster slots via bitmask so repeating 1 compromised witness M times fails closed.
        let mut verified_witness_mask: u32 = 0;
        for cosig in &cosignatures {
            let Some(slot_idx) = pinned_witnesses
                .iter()
                .position(|w| w.witness_id == cosig.witness_id)
            else {
                continue;
            };
            let bit = 1u32 << slot_idx;
            if (verified_witness_mask & bit) != 0 {
                return Err(FfiError::CryptoRejected {
                    detail: "directory_witness_duplicate_cosignature".to_string(),
                });
            }
            if !verify_single_witness_cosig(
                &pinned_witnesses[slot_idx],
                cosig,
                verified_info.serial,
                &dir_digest,
            ) {
                return Err(FfiError::CryptoRejected {
                    detail: "directory_witness_signature_invalid".to_string(),
                });
            }
            verified_witness_mask |= bit;
        }

        if (verified_witness_mask.count_ones() as usize) < required_m {
            return Err(FfiError::CryptoRejected {
                detail: "directory_witness_quorum_unsatisfied".to_string(),
            });
        }
        Ok(verified_info)
    }

    /// Extracted fork-evident hash-chain and BLAKE3 Merkle commitment headers from a canonical
    /// `GET /v1/directory/signed` JSON payload (`CAT-05` / `Faz L`).
    #[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
    pub struct DirectoryChainMetadata {
        pub serial: u64,
        pub prev_directory_blake3_hex: String,
        pub node_merkle_root_hex: String,
        pub directory_blake3_hex: String,
    }

    fn encode_hex_lower(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
        out
    }

    fn is_valid_lower_hex64(s: &str) -> bool {
        s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }

    /// Parse `serial`, `prev_directory_blake3_hex`, `node_merkle_root_hex`, and compute
    /// `directory_blake3_hex = hex(BLAKE3_256(canonical_payload))` matching Go `DirectoryPayloadHash`.
    #[uniffi::export]
    pub fn extract_directory_chain_metadata(
        canonical_payload: Vec<u8>,
    ) -> Result<DirectoryChainMetadata, FfiError> {
        if canonical_payload.is_empty() || canonical_payload.len() > MAX_DIRECTORY_JSON_BYTES {
            return Err(FfiError::CryptoRejected {
                detail: "directory_payload_size_invalid".to_string(),
            });
        }
        let text = core::str::from_utf8(&canonical_payload).map_err(|_| {
            FfiError::CryptoRejected {
                detail: "directory_payload_invalid_utf8".to_string(),
            }
        })?;
        let JsonValue::Object(fields) = parse_json(text)? else {
            return Err(FfiError::CryptoRejected {
                detail: "directory_root_not_object".to_string(),
            });
        };
        let suite = find_str(&fields, "suite").ok_or_else(|| FfiError::CryptoRejected {
            detail: "directory_suite_missing".to_string(),
        })?;
        if suite != EXPECTED_SUITE {
            return Err(FfiError::CryptoRejected {
                detail: "directory_suite_invalid".to_string(),
            });
        }
        let serial = find_u64(&fields, "serial").ok_or_else(|| FfiError::CryptoRejected {
            detail: "directory_serial_missing".to_string(),
        })?;
        if serial == 0 {
            return Err(FfiError::CryptoRejected {
                detail: "directory_serial_zero".to_string(),
            });
        }
        let prev_hex = find_str(&fields, "prev_directory_blake3_hex")
            .unwrap_or("")
            .to_string();
        if !prev_hex.is_empty() && !is_valid_lower_hex64(&prev_hex) {
            return Err(FfiError::CryptoRejected {
                detail: "directory_prev_blake3_hex_invalid".to_string(),
            });
        }
        let merkle_hex = find_str(&fields, "node_merkle_root_hex")
            .unwrap_or("")
            .to_string();
        if !merkle_hex.is_empty() && !is_valid_lower_hex64(&merkle_hex) {
            return Err(FfiError::CryptoRejected {
                detail: "directory_node_merkle_root_hex_invalid".to_string(),
            });
        }
        let mut hasher = morphpq_core::ZeroizingHasher::new();
        hasher.update(&canonical_payload);
        let payload_hash = hasher.finalize();
        Ok(DirectoryChainMetadata {
            serial,
            prev_directory_blake3_hex: prev_hex,
            node_merkle_root_hex: merkle_hex,
            directory_blake3_hex: encode_hex_lower(payload_hash.as_bytes()),
        })
    }

    /// Verify a non-repudiable Control Plane `DirectoryEquivocationProof` (`CAT-05` / `Faz L`):
    /// Returns `true` iff BOTH payloads carry valid `Ed25519 (strict) + ML-DSA-87` signatures
    /// under `(primary_ed25519_pk, primary_mldsa87_pk)`, have distinct BLAKE3 payload hashes,
    /// and either collide at the same `serial` (split-view) OR fork from the same non-empty
    /// `prev_directory_blake3_hex` parent (skipped-serial fork).
    #[uniffi::export]
    #[allow(clippy::too_many_arguments)]
    pub fn verify_directory_equivocation_proof(
        primary_ed25519_pk: Vec<u8>,
        primary_mldsa87_pk: Vec<u8>,
        canonical_payload_a: Vec<u8>,
        ed25519_sig_a: Vec<u8>,
        mldsa87_sig_a: Vec<u8>,
        canonical_payload_b: Vec<u8>,
        ed25519_sig_b: Vec<u8>,
        mldsa87_sig_b: Vec<u8>,
    ) -> bool {
        if canonical_payload_a == canonical_payload_b {
            return false;
        }
        if !verify_signed_directory(
            primary_ed25519_pk.clone(),
            primary_mldsa87_pk.clone(),
            canonical_payload_a.clone(),
            ed25519_sig_a,
            mldsa87_sig_a,
        ) {
            return false;
        }
        if !verify_signed_directory(
            primary_ed25519_pk,
            primary_mldsa87_pk,
            canonical_payload_b.clone(),
            ed25519_sig_b,
            mldsa87_sig_b,
        ) {
            return false;
        }
        let Ok(meta_a) = extract_directory_chain_metadata(canonical_payload_a) else {
            return false;
        };
        let Ok(meta_b) = extract_directory_chain_metadata(canonical_payload_b) else {
            return false;
        };
        if meta_a.directory_blake3_hex == meta_b.directory_blake3_hex {
            return false;
        }
        let same_serial = meta_a.serial == meta_b.serial;
        let same_parent = !meta_a.prev_directory_blake3_hex.is_empty()
            && meta_a.prev_directory_blake3_hex == meta_b.prev_directory_blake3_hex;
        same_serial || same_parent
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use ed25519_dalek::{Signer as EdSigner, SigningKey as EdSigningKey};
        use fips204::ml_dsa_87::KG;
        use fips204::traits::{KeyGen, Signer as PqSigner};
        use rand_core::{OsRng, RngCore};

        fn gen_hybrid_kp() -> (EdSigningKey, fips204::ml_dsa_87::PrivateKey, Vec<u8>, Vec<u8>) {
            let mut ed_seed = [0u8; 32];
            OsRng.fill_bytes(&mut ed_seed);
            let ed_sk = EdSigningKey::from_bytes(&ed_seed);
            let ed_pk = ed_sk.verifying_key().to_bytes().to_vec();
            let (pq_pk, pq_sk) = KG::try_keygen_with_rng(&mut OsRng).unwrap();
            (ed_sk, pq_sk, ed_pk, pq_pk.into_bytes().to_vec())
        }

        #[test]
        fn faz_d3_multi_witness_2_of_3_defeats_split_view_duplicate_inflation_and_self_witness() {
            let (cp_ed_sk, cp_pq_sk, cp_ed_pk, cp_pq_pk) = gen_hybrid_kp();
            let (w1_ed_sk, w1_pq_sk, w1_ed_pk, w1_pq_pk) = gen_hybrid_kp();
            let (w2_ed_sk, w2_pq_sk, w2_ed_pk, w2_pq_pk) = gen_hybrid_kp();
            let (_w3_ed_sk, _w3_pq_sk, w3_ed_pk, w3_pq_pk) = gen_hybrid_kp();

            let payload = br#"{"suite":"MorphPQ-Suite-1","serial":42,"generated_at":"2026-12-20T18:00:00Z","expires_at":"2026-12-21T06:00:00Z","epochs":[{"epoch_id":500,"issuer_pk_b64":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}]}"#.to_vec();
            let split_view_payload = br#"{"suite":"MorphPQ-Suite-1","serial":42,"generated_at":"2026-12-20T18:00:00Z","expires_at":"2026-12-21T06:00:00Z","epochs":[{"epoch_id":500,"issuer_pk_b64":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="}]}"#.to_vec();

            let sign_cp = |pl: &[u8]| -> (Vec<u8>, Vec<u8>) {
                let d = derive_directory_digest(pl);
                let ed = cp_ed_sk.sign(&d).to_bytes().to_vec();
                let pq = cp_pq_sk
                    .try_sign_with_rng(&mut OsRng, &d, DIRECTORY_SIGN_DOMAIN.as_bytes())
                    .unwrap()
                    .to_vec();
                (ed, pq)
            };
            let sign_w = |wid: &str,
                          ed_sk: &EdSigningKey,
                          pq_sk: &fips204::ml_dsa_87::PrivateKey,
                          serial: u64,
                          pl: &[u8]|
             -> DirectoryWitnessCosignature {
                let wd = derive_directory_witness_cosign_digest(wid.to_string(), serial, pl.to_vec());
                DirectoryWitnessCosignature {
                    witness_id: wid.to_string(),
                    ed25519_sig: ed_sk.sign(&wd).to_bytes().to_vec(),
                    mldsa87_sig: pq_sk
                        .try_sign_with_rng(&mut OsRng, &wd, WITNESS_COSIGN_DOMAIN.as_bytes())
                        .unwrap()
                        .to_vec(),
                }
            };

            let (cp_ed_sig, cp_pq_sig) = sign_cp(&payload);
            let now_unix = parse_rfc3339_unix("2026-12-20T19:00:00Z").unwrap();
            let roster = vec![
                DirectoryWitnessKey {
                    witness_id: "witness-ch-zurich".to_string(),
                    ed25519_pk: w1_ed_pk.clone(),
                    mldsa87_pk: w1_pq_pk.clone(),
                },
                DirectoryWitnessKey {
                    witness_id: "witness-is-reykjavik".to_string(),
                    ed25519_pk: w2_ed_pk,
                    mldsa87_pk: w2_pq_pk,
                },
                DirectoryWitnessKey {
                    witness_id: "witness-se-stockholm".to_string(),
                    ed25519_pk: w3_ed_pk,
                    mldsa87_pk: w3_pq_pk,
                },
            ];

            let c1 = sign_w("witness-ch-zurich", &w1_ed_sk, &w1_pq_sk, 42, &payload);
            let c2 = sign_w("witness-is-reykjavik", &w2_ed_sk, &w2_pq_sk, 42, &payload);

            // 1. Honest 2-of-3 quorum succeeds:
            let ok_info = verify_multi_witness_directory_fresh(
                cp_ed_pk.clone(),
                cp_pq_pk.clone(),
                payload.clone(),
                cp_ed_sig.clone(),
                cp_pq_sig.clone(),
                40,
                now_unix,
                roster.clone(),
                2,
                vec![c1.clone(), c2.clone()],
            )
            .unwrap();
            assert_eq!(ok_info.serial, 42);

            // 2. [DISC-37] Duplicate single-witness quorum inflation (`[c1, c1]`) MUST fail closed:
            assert!(verify_multi_witness_directory_fresh(
                cp_ed_pk.clone(),
                cp_pq_pk.clone(),
                payload.clone(),
                cp_ed_sig.clone(),
                cp_pq_sig.clone(),
                40,
                now_unix,
                roster.clone(),
                2,
                vec![c1.clone(), c1.clone()],
            )
            .is_err());

            // 3. Compromised Control Plane split-view payload (even signed by CP + 1 colluding witness < 2) MUST fail closed:
            let (sv_ed_sig, sv_pq_sig) = sign_cp(&split_view_payload);
            let c1_colluding =
                sign_w("witness-ch-zurich", &w1_ed_sk, &w1_pq_sk, 42, &split_view_payload);
            assert!(verify_multi_witness_directory_fresh(
                cp_ed_pk.clone(),
                cp_pq_pk.clone(),
                split_view_payload,
                sv_ed_sig,
                sv_pq_sig,
                40,
                now_unix,
                roster,
                2,
                vec![c1_colluding],
            )
            .is_err());

            // 4. [DISC-39] Control-Plane key masquerading inside pinned witness roster MUST fail closed:
            let bad_roster = vec![DirectoryWitnessKey {
                witness_id: "cp-self-witness".to_string(),
                ed25519_pk: cp_ed_pk.clone(),
                mldsa87_pk: cp_pq_pk.clone(),
            }];
            assert!(verify_multi_witness_directory_fresh(
                cp_ed_pk,
                cp_pq_pk,
                payload,
                cp_ed_sig,
                cp_pq_sig,
                40,
                now_unix,
                bad_roster,
                1,
                vec![c1],
            )
            .is_err());
        }

        #[test]
        fn faz_l_verify_directory_equivocation_proof_catches_same_serial_and_forked_prev_hash() {
            let (cp_ed_sk, cp_pq_sk, cp_ed_pk, cp_pq_pk) = gen_hybrid_kp();
            let sign_cp = |pl: &[u8]| -> (Vec<u8>, Vec<u8>) {
                let d = derive_directory_digest(pl);
                let ed = cp_ed_sk.sign(&d).to_bytes().to_vec();
                let pq = cp_pq_sk
                    .try_sign_with_rng(&mut OsRng, &d, DIRECTORY_SIGN_DOMAIN.as_bytes())
                    .unwrap()
                    .to_vec();
                (ed, pq)
            };
            let parent = "1111111111111111111111111111111111111111111111111111111111111111";
            let branch_a = format!(
                r#"{{"suite":"MorphPQ-Suite-1","serial":101,"prev_directory_blake3_hex":"{parent}","nodes":[{{"id":"a"}}]}}"#
            )
            .into_bytes();
            let branch_b_skipped_serial = format!(
                r#"{{"suite":"MorphPQ-Suite-1","serial":105,"prev_directory_blake3_hex":"{parent}","nodes":[{{"id":"b"}}]}}"#
            )
            .into_bytes();
            let (ed_a, pq_a) = sign_cp(&branch_a);
            let (ed_b, pq_b) = sign_cp(&branch_b_skipped_serial);

            assert!(verify_directory_equivocation_proof(
                cp_ed_pk.clone(),
                cp_pq_pk.clone(),
                branch_a.clone(),
                ed_a.clone(),
                pq_a.clone(),
                branch_b_skipped_serial,
                ed_b,
                pq_b,
            ));

            // Honest linear chain (branch_c chains onto branch_a's hash) is NOT an equivocation!
            let meta_a = extract_directory_chain_metadata(branch_a.clone()).unwrap();
            let honest_next = format!(
                r#"{{"suite":"MorphPQ-Suite-1","serial":102,"prev_directory_blake3_hex":"{}","nodes":[{{"id":"c"}}]}}"#,
                meta_a.directory_blake3_hex
            )
            .into_bytes();
            let (ed_c, pq_c) = sign_cp(&honest_next);
            assert!(!verify_directory_equivocation_proof(
                cp_ed_pk,
                cp_pq_pk,
                branch_a,
                ed_a,
                pq_a,
                honest_next,
                ed_c,
                pq_c,
            ));
        }
    }
}

pub use inner::{
    derive_directory_witness_cosign_digest, extract_directory_chain_metadata,
    verify_directory_equivocation_proof, verify_multi_witness_directory_fresh,
    verify_signed_directory, verify_signed_directory_fresh, DirectoryChainMetadata,
    DirectoryWitnessCosignature, DirectoryWitnessKey, VerifiedDirectoryInfo, VerifiedEpochKey,
    DIRECTORY_SIGN_DOMAIN, MAX_DIRECTORY_WITNESSES, WITNESS_COSIGN_DOMAIN,
};
