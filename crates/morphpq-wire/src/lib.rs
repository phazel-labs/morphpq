// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-MorphPQ-Commercial

//! MorphPQ Wire Layer (`SPEC.md` §4.1, §6):
//!
//! - Bounded RAM `ReassemblyRing` for `3+2` handshake micro-fragmentation with
//!   zero-allocation pre-MAC verification (`SilentDrop` on invalid fragments).
//! - Stateless 2-minute rotating BLAKE3 `CookieGenerator` and 76-byte
//!   `XChaCha20-Poly1305` encrypted `CookieReply` for DoS resistance.
//! - Four Polymorphic Anti-DPI Wire Shells wrapping `morphpq-core` binary frames
//!   without weakening NIST Category 5 cryptography:
//!   - Shell 0 (`RawUdp`): direct UDP framing.
//!   - Shell 1 (`QuicV1Mask`): valid RFC 9000 Short Header prefix + DCID + masked payload.
//!   - Shell 2 (`Tls13Decoy`): realistic TLS 1.3 `ClientHello` knock + AppData stream +
//!     server-side constant-time inspector with Transparent Decoy Fallback TCP splice.
//!   - Shell 3 (`WssCdn`): RFC 6455 binary WebSocket / HTTP-Upgrade framing for CDN fronting.

#![forbid(unsafe_code)]

pub mod cookie;
pub mod hpke_ech;
pub mod quic_probe_shield;
pub mod reassembly;
pub mod shell0;
pub mod shell1;
pub mod shell2;
pub mod shell3;
pub mod shell4_masque;
pub mod tls13_client;

use core::fmt;
use morphpq_core::{MorphError, ServerPublicBundle};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use cookie::{
    compute_cookie_mac2, decrypt_cookie_reply, decrypt_cookie_reply_with_obfs,
    derive_cookie_encryption_key, derive_cookie_encryption_key_with_obfs, CookieGenerator,
    COOKIE_LEN, COOKIE_REPLY_LEN, COOKIE_ROTATION_INTERVAL, MSG_COOKIE_REPLY,
};
pub use hpke_ech::{
    build_rfc9849_client_ech_extension, decrypt_rfc9849_client_ech_body,
    serialize_rfc9849_ech_config, EchNodeConfig, ECH_CIPHERTEXT_BUCKETS, ECH_EXTENSION_TYPE,
    HPKE_AEAD_AES_128_GCM, HPKE_KDF_HKDF_SHA256, HPKE_KEM_X25519_HKDF_SHA256,
};
pub use quic_probe_shield::{
    compute_quic_retry_integrity_tag, verify_quic_retry_integrity_tag, QuicActiveProbeResponder,
    MAX_RETRY_TOKEN_LEN, MIN_RETRY_TOKEN_LEN, QUIC_MIN_PROBE_DATAGRAM_LEN, QUIC_VERSION_1,
    QUIC_VERSION_2,
};
pub use reassembly::{
    ReassembledHandshake, ReassemblyRing, VerifiedFragment, DEFAULT_MAX_RAM_BYTES,
    DEFAULT_MAX_SLOTS, DEFAULT_MAX_SLOTS_PER_IP, DEFAULT_MAX_SLOTS_PER_SUBNET, DEFAULT_TTL,
};
pub use shell0::{RawUdpShell, MAX_UDP_DATAGRAM_LEN};
pub use shell1::{
    decrypt_rfc9001_0rtt_with_obfs, decrypt_rfc9001_handshake_with_obfs, decrypt_rfc9001_initial,
    derive_rfc9001_initial_secrets, InitialGateSketch, QuicV1Mask, MAX_QUIC_HANDSHAKE_PAD,
    MAX_QUIC_INITIAL_PAD, QUIC_0RTT_HEADER_LEN, QUIC_CLIENT_FLIGHT_DATAGRAMS,
    QUIC_CLIENT_INITIAL_MIN_DATAGRAM, QUIC_COALESCED_HANDSHAKE_LEN, QUIC_DCID_LEN,
    QUIC_HANDSHAKE_HEADER_LEN, QUIC_HANDSHAKE_MTU_CEILING, QUIC_INITIAL_HEADER_LEN,
    QUIC_INITIAL_OVERHEAD, QUIC_MASK_OVERHEAD, QUIC_RETRY_COOKIE_DATAGRAM_LEN,
    QUIC_V1_INITIAL_SALT, SHELL1_MAX_SNI_LEN, SHELL1_MIN_SNI_LEN,
};
pub use shell2::{
    build_tls13_client_hello, build_tls13_client_hello_with_obfs, build_tls13_server_hello_flight,
    compute_ja4_fingerprint, compute_ja4s_fingerprint, compute_shell2_outer_transcript_hash,
    connect_shell2, connect_shell2_with_obfs, decode_tls_app_data, encode_tls_app_data,
    extract_client_hello_hybrid_key_share, extract_server_hello_hybrid_key_share,
    inspect_shell2_initial_flight, inspect_shell2_initial_flight_with_profile,
    peek_or_splice_decoy, peek_or_splice_decoy_with_obfs_and_replay,
    peek_or_splice_decoy_with_profile, peek_or_splice_decoy_with_timeout, splice_to_decoy_bounded,
    verify_client_hello_split_ech, DecoyKeyShareMode, DecoyTlsProfile, InspectOutcome,
    KnockReplayCache, Shell2ClientHybridSecret, Shell2InitialFlight, Tls13FrameReader,
    Tls13FrameStream, Tls13FrameWriter, Tls13KnockVerifier, CLIENT_FINISHED_RECORD_LEN,
    CLIENT_FINISHED_SHA384_RECORD_LEN, DEFAULT_DECOY_CONNECT_TIMEOUT, DEFAULT_DECOY_IDLE_TIMEOUT,
    DEFAULT_DECOY_SPLICE_TIMEOUT, DEFAULT_INSPECT_TIMEOUT, DEFAULT_MAX_KNOCK_REPLAY,
    KNOCK_BUCKET_SECS, KNOCK_REPLAY_TTL, MAX_TLS_RECORD_PAYLOAD, SERVER_ENC_HANDSHAKE_MAX_LEN,
    SERVER_ENC_HANDSHAKE_MIN_LEN, SHELL2_ENCRYPTED_FATAL_ALERT_WIRE_LEN,
    SHELL2_HYBRID_CLIENT_SHARE_LEN, SHELL2_HYBRID_SERVER_SHARE_LEN, SHELL2_MAX_KNOCK_RECORD_LEN,
    SHELL2_MIN_KNOCK_RECORD_LEN, SHELL2_MLKEM768_CT_LEN, SHELL2_MLKEM768_EK_LEN, TLS13_HRR_RANDOM,
};
pub use shell3::{
    build_http_upgrade_request, build_http_upgrade_request_with_ua, build_http_upgrade_response,
    compute_ws_accept_key, decode_ws_binary_frame, encode_ws_binary_frame,
    parse_http_upgrade_request, platform_coherent_ws_user_agent, verify_http_upgrade_response,
    WssFrameReader, WssFrameStream, WssFrameWriter, WssReadEvent, WssUpgradeRequest,
    MAX_CONSECUTIVE_PINGS, MAX_WS_CONTINUATION_FRAMES, MAX_WS_CONTROL_PAYLOAD_LEN,
    MAX_WS_FRAME_LEN,
};
pub use shell4_masque::{
    build_h3_masque_control_preface, build_masque_connect_ip_request,
    build_masque_connect_ip_response, decode_quic_varint, encode_quic_varint,
    encode_quic_varint_into, h3_grease_id, parse_masque_connect_ip_request,
    strip_h3_masque_datagram_frame, verify_h3_masque_control_preface,
    verify_masque_connect_ip_response, H3MasqueDatagramCodec, MasqueAssignedAddress, MasqueCapsule,
    MasqueConnectIpRequest, MasqueRouteRange, H3_FRAME_DATA, H3_FRAME_HEADERS, H3_FRAME_SETTINGS,
    H3_MASQUE_DEFAULT_QSID, H3_MASQUE_OVERHEAD, H3_SETTING_ENABLE_CONNECT_PROTOCOL,
    H3_SETTING_H3_DATAGRAM, H3_SETTING_QPACK_MAX_TABLE_CAPACITY, H3_STREAM_TYPE_CONTROL,
    MASQUE_CAPSULE_ADDRESS_ASSIGN, MASQUE_CAPSULE_ADDRESS_REQUEST,
    MASQUE_CAPSULE_ROUTE_ADVERTISEMENT, MASQUE_CONNECT_IP_DEFAULT_PATH,
    QUIC_FRAME_DATAGRAM_WITH_LEN,
};
pub use tls13_client::{
    build_cdn_compat_tls13_client_config, build_zero_rsa_tls13_client_config,
    build_zero_rsa_tls13_provider, connect_wss_client, connect_wss_client_with_policy,
    connect_wss_client_with_timeout, upgrade_wss_client_over_stream_with_policy,
    verify_zero_rsa_leaf_spki, WssEndpointTarget, WssTransportStream, ZeroRsaLeafTls13Verifier,
    DEFAULT_WSS_CONNECT_TIMEOUT,
};

/// Dedicated rotatable 32-byte wire obfuscation secret (`UNIF-06`) separating anti-DPI
/// wire framing (`QuicV1Mask`, `Tls13KnockVerifier`, `CookieReply` AEAD) from the public
/// directory `ServerPublicBundle`.
///
/// Deployers requiring active-probing secrecy against adversaries who possess the public
/// server directory MUST distribute a dedicated secret `ObfsKey` (e.g. via `--obfs-key-file`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ObfsKey([u8; 32]);

impl ObfsKey {
    /// Wrap a 32-byte rotatable obfuscation secret.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Access the raw 32-byte obfuscation key material.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Derive a backward-compatible fallback `ObfsKey` deterministically from `ServerPublicBundle`.
    ///
    /// **Security warning**: Because `ServerPublicBundle` is published in the public server
    /// directory, `from_bundle_fallback` provides wire polymorphism ONLY and does **NOT** provide
    /// secret-key confidentiality against an active prober who already holds the server's public
    /// bundle. Production anti-censorship nodes SHOULD configure an out-of-band rotatable
    /// [`ObfsKey::from_bytes`] instead.
    pub fn from_bundle_fallback(bundle: &ServerPublicBundle) -> Self {
        Self(blake3::derive_key(
            "morphpq.v1.obfs.fallback",
            &bundle.to_bytes(),
        ))
    }
}

impl fmt::Debug for ObfsKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ObfsKey([REDACTED])")
    }
}

/// Wire-layer shell identifier (`SPEC.md` §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ShellId {
    /// Shell 0: Direct `morphpq-core` framing over UDP.
    RawUdp = 0x00,
    /// Shell 1: RFC 9000 Short Header QUIC-v1 wire mask over UDP.
    QuicV1Mask = 0x01,
    /// Shell 2: TLS 1.3 ClientHello knock + AppData stream + Transparent Decoy Fallback on TCP 443.
    Tls13Decoy = 0x02,
    /// Shell 3: RFC 6455 binary WebSocket over HTTPS/CDN (`wss://<host>/<path>`).
    WssCdn = 0x03,
    /// Shell 4: RFC 9297 + RFC 9484 HTTP/3 MASQUE `CONNECT-IP` datagrams over UDP/QUIC v1.
    H3Masque = 0x04,
}

impl ShellId {
    pub fn from_u8(v: u8) -> Result<Self, WireError> {
        match v {
            0x00 => Ok(Self::RawUdp),
            0x01 => Ok(Self::QuicV1Mask),
            0x02 => Ok(Self::Tls13Decoy),
            0x03 => Ok(Self::WssCdn),
            0x04 => Ok(Self::H3Masque),
            _ => Err(WireError::SilentDrop),
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// True for UDP/QUIC-v1 outer wire shells (`Shell 1` and `Shell 4`).
    pub const fn is_quic_family(self) -> bool {
        matches!(self, Self::QuicV1Mask | Self::H3Masque)
    }

    /// True for UDP-carried wire shells (`Shell 0`, `Shell 1`, and `Shell 4`).
    pub const fn is_udp_transport(self) -> bool {
        matches!(self, Self::RawUdp | Self::QuicV1Mask | Self::H3Masque)
    }
}

/// Unified wire-layer error type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    /// Silent-drop condition: invalid MAC, knock tag, header, length, or tamper.
    SilentDrop,
    /// Structurally invalid frame or protocol violation.
    InvalidFrame,
    /// Invalid caller configuration (e.g., invalid SNI, path, or frame size).
    InvalidConfig,
    /// Underlying cryptographic failure.
    CryptoFailure,
    /// Buffer does not yet contain a complete frame.
    Incomplete,
    /// Network or handshake inspection timeout.
    Timeout,
    /// Peer closed the underlying transport stream cleanly.
    Closed,
    /// Underlying I/O error kind.
    Io(std::io::ErrorKind),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SilentDrop => write!(f, "silent drop (invalid wire authentication or format)"),
            Self::InvalidFrame => write!(f, "invalid wire frame"),
            Self::InvalidConfig => write!(f, "invalid wire configuration"),
            Self::CryptoFailure => write!(f, "wire cryptographic failure"),
            Self::Incomplete => write!(f, "incomplete wire frame"),
            Self::Timeout => write!(f, "wire operation timed out"),
            Self::Closed => write!(f, "wire stream closed"),
            Self::Io(kind) => write!(f, "wire I/O error: {:?}", kind),
        }
    }
}

impl std::error::Error for WireError {}

impl From<std::io::Error> for WireError {
    fn from(err: std::io::Error) -> Self {
        match err.kind() {
            std::io::ErrorKind::UnexpectedEof => Self::Closed,
            std::io::ErrorKind::TimedOut => Self::Timeout,
            kind => Self::Io(kind),
        }
    }
}

impl From<MorphError> for WireError {
    fn from(err: MorphError) -> Self {
        match err {
            MorphError::SilentDrop | MorphError::FragmentMismatch | MorphError::ReplayDetected => {
                Self::SilentDrop
            }
            MorphError::InvalidLength | MorphError::InvalidKey => Self::InvalidFrame,
            MorphError::CryptoFailure | MorphError::AuthRejected | MorphError::SpentSetFull => {
                Self::CryptoFailure
            }
        }
    }
}
