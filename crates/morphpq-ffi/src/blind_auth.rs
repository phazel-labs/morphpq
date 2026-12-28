//! Mobile-side Zero-RSA Blind-Schnorr (Ristretto255) client blinding flow (`SPEC.md` §7).
//!
//! Allows Android (Kotlin) / iOS (Swift) apps to acquire mathematically unlinkable
//! 64-byte epoch tokens from the Phazel Control Plane without ever touching raw crypto
//! primitives in JVM/Swift memory (`alpha` is zeroized in Rust on finalize or drop).

#[forbid(unsafe_code)]
mod inner {
    use crate::config::FfiError;
    use morphpq_auth::{
        decode_epoch_shard, encode_epoch_shard, verify_blind_token, verify_node_bound_blind_token,
        ClientBlindSession, ClientClauseBlindSession, BLIND_TOKEN_LEN, CLAUSE_CHALLENGES_LEN,
        CLAUSE_COMMITMENTS_LEN, CLAUSE_RESPONSE_LEN,
    };
    use morphpq_core::{ServerPublicBundle, SERVER_BUNDLE_LEN};
    use rand_core::OsRng;
    use std::sync::Mutex;

    fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
        let mut diff = 0u8;
        for i in 0..32 {
            diff |= core::hint::black_box(a[i] ^ b[i]);
        }
        core::hint::black_box(diff) == 0
    }

    /// Prepared blind-signing challenge returned to the mobile app for HTTP POST to Control Plane.
    #[derive(Debug, Clone, uniffi::Record)]
    pub struct BlindChallengeOutput {
        pub epoch_id: u32,
        /// 32-byte blinded challenge scalar `c = c' + beta` to send to the Control Plane issuer.
        pub blinded_challenge: Vec<u8>,
    }

    /// Stateful single-use blinding handle holding secret `alpha` inside Rust zeroized memory.
    #[derive(uniffi::Object)]
    pub struct BlindTokenClient {
        epoch_id: u32,
        blinded_challenge: [u8; 32],
        session: Mutex<Option<ClientBlindSession>>,
    }

    #[uniffi::export]
    impl BlindTokenClient {
        /// Step 2 (Client): Blind the Control Plane's commitment `R` (32 B) under `issuer_pk` (32 B).
        #[uniffi::constructor]
        pub fn prepare(
            epoch_id: u32,
            issuer_pk: Vec<u8>,
            commitment_r: Vec<u8>,
        ) -> Result<Self, FfiError> {
            let pk: [u8; 32] = issuer_pk.try_into().map_err(|_| FfiError::InvalidCredential {
                detail: "issuer_pk must be exactly 32 bytes".to_string(),
            })?;
            let r_bytes: [u8; 32] =
                commitment_r
                    .try_into()
                    .map_err(|_| FfiError::InvalidCredential {
                        detail: "commitment_r must be exactly 32 bytes".to_string(),
                    })?;

            let (session, c_bytes) =
                ClientBlindSession::blind(&mut OsRng, epoch_id, &pk, &r_bytes).map_err(|e| {
                    FfiError::CryptoRejected {
                        detail: e.to_string(),
                    }
                })?;

            Ok(Self {
                epoch_id,
                blinded_challenge: c_bytes,
                session: Mutex::new(Some(session)),
            })
        }

        /// Step 2 (Pinned Client): Verify in constant time that `response_issuer_pk` matches the
        /// `pinned_directory_issuer_pk` extracted from a hybrid-verified directory before blinding
        /// (`AUD-08` / `CRB-07` key-tagging defense).
        #[uniffi::constructor]
        pub fn prepare_pinned(
            epoch_id: u32,
            pinned_directory_issuer_pk: Vec<u8>,
            response_issuer_pk: Vec<u8>,
            commitment_r: Vec<u8>,
        ) -> Result<Self, FfiError> {
            let pinned_pk: [u8; 32] =
                pinned_directory_issuer_pk
                    .try_into()
                    .map_err(|_| FfiError::InvalidCredential {
                        detail: "pinned_directory_issuer_pk must be exactly 32 bytes".to_string(),
                    })?;
            let resp_pk: [u8; 32] =
                response_issuer_pk
                    .try_into()
                    .map_err(|_| FfiError::InvalidCredential {
                        detail: "response_issuer_pk must be exactly 32 bytes".to_string(),
                    })?;
            if !ct_eq_32(&pinned_pk, &resp_pk) {
                return Err(FfiError::CryptoRejected {
                    detail: "issuer_pk_pin_mismatch".to_string(),
                });
            }
            Self::prepare(epoch_id, resp_pk.to_vec(), commitment_r)
        }

        /// Step 2b (Zero-Trust Node-Bound Client): Blind commitment `R` while binding the 64-byte
        /// token to `BLAKE3(server_public_bundle)` (`0x04`) with information-theoretic issuer blindness.
        #[uniffi::constructor]
        pub fn prepare_for_server(
            epoch_id: u32,
            pinned_directory_issuer_pk: Vec<u8>,
            response_issuer_pk: Vec<u8>,
            commitment_r: Vec<u8>,
            server_public_bundle: Vec<u8>,
        ) -> Result<Self, FfiError> {
            let pinned_pk: [u8; 32] =
                pinned_directory_issuer_pk
                    .try_into()
                    .map_err(|_| FfiError::InvalidCredential {
                        detail: "pinned_directory_issuer_pk must be exactly 32 bytes".to_string(),
                    })?;
            let resp_pk: [u8; 32] =
                response_issuer_pk
                    .try_into()
                    .map_err(|_| FfiError::InvalidCredential {
                        detail: "response_issuer_pk must be exactly 32 bytes".to_string(),
                    })?;
            if !ct_eq_32(&pinned_pk, &resp_pk) {
                return Err(FfiError::CryptoRejected {
                    detail: "issuer_pk_pin_mismatch".to_string(),
                });
            }
            let r_bytes: [u8; 32] =
                commitment_r
                    .try_into()
                    .map_err(|_| FfiError::InvalidCredential {
                        detail: "commitment_r must be exactly 32 bytes".to_string(),
                    })?;
            let bundle = ServerPublicBundle::from_bytes(&server_public_bundle).map_err(|_| {
                FfiError::InvalidBundle {
                    detail: format!("expected {SERVER_BUNDLE_LEN}-byte ServerPublicBundle"),
                }
            })?;
            let digest = bundle.blake3_digest();
            let (session, c_bytes) = ClientBlindSession::blind_for_server(
                &mut OsRng,
                epoch_id,
                &resp_pk,
                &r_bytes,
                &digest,
            )
            .map_err(|e| FfiError::CryptoRejected {
                detail: e.to_string(),
            })?;
            Ok(Self {
                epoch_id,
                blinded_challenge: c_bytes,
                session: Mutex::new(Some(session)),
            })
        }

        /// Return the 32-byte blinded challenge scalar `c` to transmit to the Control Plane issuer.
        pub fn challenge(&self) -> BlindChallengeOutput {
            BlindChallengeOutput {
                epoch_id: self.epoch_id,
                blinded_challenge: self.blinded_challenge.to_vec(),
            }
        }

        /// Step 4 (Client): Unblind the issuer's 32-byte signature `s`, verify the Schnorr
        /// equation in constant time, zeroize `alpha`, and return the 64-byte `BlindToken`.
        pub fn finalize(&self, issuer_sig_s: Vec<u8>) -> Result<Vec<u8>, FfiError> {
            let s_bytes: [u8; 32] =
                issuer_sig_s
                    .try_into()
                    .map_err(|_| FfiError::InvalidCredential {
                        detail: "issuer_sig_s must be exactly 32 bytes".to_string(),
                    })?;
            let session = {
                let mut guard = self.session.lock().map_err(|_| FfiError::RuntimeFailed {
                    detail: "blind session mutex poisoned".to_string(),
                })?;
                guard.take().ok_or_else(|| FfiError::InvalidCredential {
                    detail: "blind token session already consumed".to_string(),
                })?
            };
            let token = session
                .unblind_and_verify(&s_bytes)
                .map_err(|e| FfiError::CryptoRejected {
                    detail: e.to_string(),
                })?;
            Ok(token.to_bytes().to_vec())
        }
    }

    /// Offline sanity check that a cached 64-byte Blind-Schnorr token is valid for `epoch_id`.
    #[uniffi::export]
    pub fn verify_cached_blind_token(
        epoch_id: u32,
        issuer_pk: Vec<u8>,
        token_bytes: Vec<u8>,
    ) -> bool {
        let Ok(pk): Result<[u8; 32], _> = issuer_pk.try_into() else {
            return false;
        };
        let Ok(tok): Result<[u8; BLIND_TOKEN_LEN], _> = token_bytes.try_into() else {
            return false;
        };
        verify_blind_token(epoch_id, &pk, &tok).is_ok()
    }

    /// Offline sanity check that a cached Zero-Trust target-server (`S_bundle`) bound 64-byte
    /// Blind-Schnorr token (`0x04`) is valid for `(epoch_id, server_public_bundle)`.
    #[uniffi::export]
    pub fn verify_cached_node_bound_blind_token(
        epoch_id: u32,
        issuer_pk: Vec<u8>,
        server_public_bundle: Vec<u8>,
        token_bytes: Vec<u8>,
    ) -> bool {
        let Ok(pk): Result<[u8; 32], _> = issuer_pk.try_into() else {
            return false;
        };
        let Ok(bundle) = ServerPublicBundle::from_bytes(&server_public_bundle) else {
            return false;
        };
        let Ok(tok): Result<[u8; BLIND_TOKEN_LEN], _> = token_bytes.try_into() else {
            return false;
        };
        let digest = bundle.blake3_digest();
        verify_node_bound_blind_token(epoch_id, &pk, &digest, &tok).is_ok()
    }

    /// Unpacked 64-shard horizontal ROS-safe `epoch_id` components exposed across UniFFI (`SPEC.md` §4.1).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
    pub struct DecodedEpochShard {
        /// Lower 26-bit base UTC epoch identifier (`0..=67_108_863`).
        pub base_epoch_id: u32,
        /// Upper 6-bit horizontal issuer shard identifier (`0..=63`).
        pub shard_id: u8,
    }

    /// Pack `(base_epoch_id, shard_id)` (`shard_id in 0..=63`) into a wire `epoch_id` (`u32`).
    #[uniffi::export]
    pub fn encode_sharded_epoch_id(base_epoch_id: u32, shard_id: u8) -> Result<u32, FfiError> {
        encode_epoch_shard(base_epoch_id, shard_id).map_err(|e| FfiError::InvalidConfig {
            detail: e.to_string(),
        })
    }

    /// Unpack a wire `epoch_id` (`u32`) into `(base_epoch_id, shard_id)` (`0..=63`).
    #[uniffi::export]
    pub fn decode_sharded_epoch_id(encoded_epoch_id: u32) -> DecodedEpochShard {
        let (base_epoch_id, shard_id) = decode_epoch_shard(encoded_epoch_id);
        DecodedEpochShard {
            base_epoch_id,
            shard_id,
        }
    }

    /// Prepared 64-byte `FPS20` Clause Blind-Schnorr dual challenge (`c_0 || c_1`) for HTTP POST
    /// to `POST /v1/tokens/clause-sign` (`Faz D.2` / `Faz G`).
    #[derive(Debug, Clone, uniffi::Record)]
    pub struct ClauseChallengeOutput {
        pub epoch_id: u32,
        /// 64-byte blinded challenge pair `c_0 (32 B) || c_1 (32 B)`.
        pub clause_challenges: Vec<u8>,
    }

    /// Concurrency-unlimited `ROS`-immune `FPS20` Clause Blind-Schnorr client handle holding
    /// secret blinding scalars inside Rust zeroized memory (`Faz D.2` / `Faz G`).
    #[derive(uniffi::Object)]
    pub struct ClauseBlindTokenClient {
        epoch_id: u32,
        clause_challenges: [u8; CLAUSE_CHALLENGES_LEN],
        session: Mutex<Option<ClientClauseBlindSession>>,
    }

    #[uniffi::export]
    impl ClauseBlindTokenClient {
        /// Step 2a (Unbound `0x01`): Blind the Control Plane's 64-byte commitment pair `R_0 || R_1`.
        #[uniffi::constructor]
        pub fn prepare(
            epoch_id: u32,
            issuer_pk: Vec<u8>,
            clause_commitments: Vec<u8>,
        ) -> Result<Self, FfiError> {
            let pk: [u8; 32] = issuer_pk.try_into().map_err(|_| FfiError::InvalidCredential {
                detail: "issuer_pk must be exactly 32 bytes".to_string(),
            })?;
            let r_pair: [u8; CLAUSE_COMMITMENTS_LEN] =
                clause_commitments
                    .try_into()
                    .map_err(|_| FfiError::InvalidCredential {
                        detail: "clause_commitments must be exactly 64 bytes".to_string(),
                    })?;
            let (session, c_pair) =
                ClientClauseBlindSession::blind(&mut OsRng, epoch_id, &pk, &r_pair).map_err(|e| {
                    FfiError::CryptoRejected {
                        detail: e.to_string(),
                    }
                })?;
            Ok(Self {
                epoch_id,
                clause_challenges: c_pair,
                session: Mutex::new(Some(session)),
            })
        }

        /// Step 2a (Pinned `0x01`): Verify `response_issuer_pk == pinned_directory_issuer_pk` in
        /// constant time before `FPS20` blinding.
        #[uniffi::constructor]
        pub fn prepare_pinned(
            epoch_id: u32,
            pinned_directory_issuer_pk: Vec<u8>,
            response_issuer_pk: Vec<u8>,
            clause_commitments: Vec<u8>,
        ) -> Result<Self, FfiError> {
            let pinned_pk: [u8; 32] =
                pinned_directory_issuer_pk
                    .try_into()
                    .map_err(|_| FfiError::InvalidCredential {
                        detail: "pinned_directory_issuer_pk must be exactly 32 bytes".to_string(),
                    })?;
            let resp_pk: [u8; 32] =
                response_issuer_pk
                    .try_into()
                    .map_err(|_| FfiError::InvalidCredential {
                        detail: "response_issuer_pk must be exactly 32 bytes".to_string(),
                    })?;
            if !ct_eq_32(&pinned_pk, &resp_pk) {
                return Err(FfiError::CryptoRejected {
                    detail: "issuer_pk_pin_mismatch".to_string(),
                });
            }
            Self::prepare(epoch_id, resp_pk.to_vec(), clause_commitments)
        }

        /// Step 2b (Zero-Trust Node-Bound `0x04`): Blind `R_0 || R_1` bound to `BLAKE3(S_bundle)`
        /// while leaking 0 bits of the target server to the Control Plane.
        #[uniffi::constructor]
        pub fn prepare_for_server(
            epoch_id: u32,
            pinned_directory_issuer_pk: Vec<u8>,
            response_issuer_pk: Vec<u8>,
            clause_commitments: Vec<u8>,
            server_public_bundle: Vec<u8>,
        ) -> Result<Self, FfiError> {
            let pinned_pk: [u8; 32] =
                pinned_directory_issuer_pk
                    .try_into()
                    .map_err(|_| FfiError::InvalidCredential {
                        detail: "pinned_directory_issuer_pk must be exactly 32 bytes".to_string(),
                    })?;
            let resp_pk: [u8; 32] =
                response_issuer_pk
                    .try_into()
                    .map_err(|_| FfiError::InvalidCredential {
                        detail: "response_issuer_pk must be exactly 32 bytes".to_string(),
                    })?;
            if !ct_eq_32(&pinned_pk, &resp_pk) {
                return Err(FfiError::CryptoRejected {
                    detail: "issuer_pk_pin_mismatch".to_string(),
                });
            }
            let r_pair: [u8; CLAUSE_COMMITMENTS_LEN] =
                clause_commitments
                    .try_into()
                    .map_err(|_| FfiError::InvalidCredential {
                        detail: "clause_commitments must be exactly 64 bytes".to_string(),
                    })?;
            let bundle = ServerPublicBundle::from_bytes(&server_public_bundle).map_err(|_| {
                FfiError::InvalidBundle {
                    detail: format!("expected {SERVER_BUNDLE_LEN}-byte ServerPublicBundle"),
                }
            })?;
            let digest = bundle.blake3_digest();
            let (session, c_pair) = ClientClauseBlindSession::blind_for_server(
                &mut OsRng,
                epoch_id,
                &resp_pk,
                &r_pair,
                &digest,
            )
            .map_err(|e| FfiError::CryptoRejected {
                detail: e.to_string(),
            })?;
            Ok(Self {
                epoch_id,
                clause_challenges: c_pair,
                session: Mutex::new(Some(session)),
            })
        }

        /// Return the 64-byte `c_0 || c_1` challenge pair for `POST /v1/tokens/clause-sign`.
        pub fn challenges(&self) -> ClauseChallengeOutput {
            ClauseChallengeOutput {
                epoch_id: self.epoch_id,
                clause_challenges: self.clause_challenges.to_vec(),
            }
        }

        /// Step 4 (Client): Unblind the 33-byte `branch (1 B) || s_b (32 B)` response, verify
        /// `s' * G == R'_b + c'_b * PK`, zeroize secrets, and output a 64-byte `BlindToken`.
        pub fn finalize(&self, clause_response: Vec<u8>) -> Result<Vec<u8>, FfiError> {
            let resp: [u8; CLAUSE_RESPONSE_LEN] =
                clause_response
                    .try_into()
                    .map_err(|_| FfiError::InvalidCredential {
                        detail: "clause_response must be exactly 33 bytes".to_string(),
                    })?;
            let session = {
                let mut guard = self.session.lock().map_err(|_| FfiError::RuntimeFailed {
                    detail: "clause blind session mutex poisoned".to_string(),
                })?;
                guard.take().ok_or_else(|| FfiError::InvalidCredential {
                    detail: "clause blind token session already consumed".to_string(),
                })?
            };
            let token = session
                .unblind_and_verify(&resp)
                .map_err(|e| FfiError::CryptoRejected {
                    detail: e.to_string(),
                })?;
            Ok(token.to_bytes().to_vec())
        }
    }
}

pub use inner::{
    decode_sharded_epoch_id, encode_sharded_epoch_id, verify_cached_blind_token,
    verify_cached_node_bound_blind_token, BlindChallengeOutput, BlindTokenClient,
    ClauseBlindTokenClient, ClauseChallengeOutput, DecodedEpochShard,
};

#[cfg(test)]
mod tests {
    use super::*;
    use morphpq_auth::IssuerKeypair;
    use morphpq_core::StaticServerKeypair;
    use rand_core::OsRng;

    #[test]
    fn uniffi_clause_blind_token_client_node_bound_and_pin_guard() {
        let mut rng = OsRng;
        let issuer = IssuerKeypair::generate(&mut rng, 88_100);
        let pk = issuer.public_key_bytes().to_vec();
        let server_kp = StaticServerKeypair::generate(&mut rng).unwrap();
        let bundle_bytes = server_kp.public_bundle().to_bytes().to_vec();

        let (cnonce, r_pair) = issuer.start_clause_signing(&mut rng);

        let mut wrong_pin = pk.clone();
        wrong_pin[0] ^= 0xFF;
        assert!(ClauseBlindTokenClient::prepare_for_server(
            88_100,
            wrong_pin,
            pk.clone(),
            r_pair.to_vec(),
            bundle_bytes.clone(),
        )
        .is_err());

        let client = ClauseBlindTokenClient::prepare_for_server(
            88_100,
            pk.clone(),
            pk.clone(),
            r_pair.to_vec(),
            bundle_bytes.clone(),
        )
        .expect("ClauseBlindTokenClient::prepare_for_server");

        let out = client.challenges();
        assert_eq!(out.epoch_id, 88_100);
        assert_eq!(out.clause_challenges.len(), 64);
        let c_arr: [u8; 64] = out.clause_challenges.try_into().unwrap();
        let resp = issuer
            .sign_clause_blinded(cnonce, &c_arr)
            .expect("sign_clause_blinded");

        let tok = client.finalize(resp.to_vec()).expect("finalize");
        assert_eq!(tok.len(), 64);
        assert!(verify_cached_node_bound_blind_token(
            88_100,
            pk,
            bundle_bytes,
            tok
        ));
        assert!(client.finalize(resp.to_vec()).is_err());
    }
}
