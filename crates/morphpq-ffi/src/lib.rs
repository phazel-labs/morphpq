//! MorphPQ v1.0 UniFFI Mobile & Desktop Bridge (`morphpq-ffi`).
//!
//! Exposes the pure safe Rust `MorphPQ-Suite-1` tunnel engine and Zero-RSA Blind-Schnorr
//! client blinding flow to:
//! - Android Kotlin `VpnService` (`libmorphpq_ffi.so` -> `arm64-v8a` / `armeabi-v7a` / `x86_64`)
//! - iOS / macOS `NEPacketTunnelProvider` (Swift via `libmorphpq_ffi.a`)
//! - Desktop apps (Windows / Linux / macOS)
//!
//! Safety invariant:
//! - Zero hand-written `unsafe` code anywhere in `morphpq-ffi` (`#![deny(unsafe_code)]`;
//!   every internal logic module enforces `#[forbid(unsafe_code)]`, leaving only UniFFI's
//!   macro-generated C-ABI boundary shim).

#![deny(unsafe_code)]

pub mod blind_auth;
pub mod config;
pub mod directory;
pub mod engine;
pub mod sans_io_ffi;
pub mod telemetry;

pub use blind_auth::{
    decode_sharded_epoch_id, encode_sharded_epoch_id, verify_cached_blind_token,
    verify_cached_node_bound_blind_token, BlindChallengeOutput, BlindTokenClient,
    ClauseBlindTokenClient, ClauseChallengeOutput, DecodedEpochShard,
};
pub use config::{
    ActiveShell, FfiAuthConfig, FfiError, FfiMultiHopExitConfig, FfiShaperProfile,
    FfiTunnelConfig, ShellPreference, VpnMode,
};
pub use directory::{
    derive_directory_witness_cosign_digest, extract_directory_chain_metadata,
    verify_directory_equivocation_proof, verify_multi_witness_directory_fresh,
    verify_signed_directory, verify_signed_directory_fresh, DirectoryChainMetadata,
    DirectoryWitnessCosignature, DirectoryWitnessKey, VerifiedDirectoryInfo, VerifiedEpochKey,
    DIRECTORY_SIGN_DOMAIN, MAX_DIRECTORY_WITNESSES, WITNESS_COSIGN_DOMAIN,
};
pub use engine::{
    is_commercial_oem_required, morphpq_protocol_id, pack_sharded_fallback_blind_token,
    recommended_inner_mtu_for_shell, server_bundle_blake3_digest, server_bundle_blake3_hex,
    server_bundle_fingerprint, set_commercial_oem_required, verify_commercial_license_grant,
    MorphTunnel, VerifiedCommercialGrantInfo,
};
pub use sans_io_ffi::{FfiSansIoBatchDecapOutput, FfiSansIoHandshakeStep, MorphSansIoEngine};
pub use telemetry::{
    shell_effective_inner_mtu, TelemetrySnapshot, TunnelSocketProtector, TunnelState,
    TunnelStateListener,
};

uniffi::setup_scaffolding!();
