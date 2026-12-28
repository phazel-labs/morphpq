//! Configuration, Phazel 4-Mode profiles, and FFI error taxonomy for `morphpq-ffi`.

#[forbid(unsafe_code)]
mod inner {
    use core::fmt;
    use morphpq_core::{PaddingProfile, ShaperMode};
    use morphpq_wire::ShellId;
    use zeroize::Zeroize;

    /// Application Morphology & DAITA Traffic-Analysis Profile exposed across UniFFI (`Faz J` + `Faz K`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
    pub enum FfiShaperProfile {
        Off,
        AdaptiveDaita,
        Paranoid,
        InteractiveRtc,
        Http3AdaptiveStream,
        IsochronousCells,
    }

    impl FfiShaperProfile {
        pub const fn to_core(self) -> ShaperMode {
            match self {
                Self::Off => ShaperMode::Off,
                Self::AdaptiveDaita => ShaperMode::AdaptiveDaita,
                Self::Paranoid => ShaperMode::Paranoid,
                Self::InteractiveRtc => ShaperMode::InteractiveRtc,
                Self::Http3AdaptiveStream => ShaperMode::Http3AdaptiveStream,
                Self::IsochronousCells => ShaperMode::IsochronousCells,
            }
        }

        pub const fn from_core(m: ShaperMode) -> Self {
            match m {
                ShaperMode::Off => Self::Off,
                ShaperMode::AdaptiveDaita => Self::AdaptiveDaita,
                ShaperMode::Paranoid => Self::Paranoid,
                ShaperMode::InteractiveRtc => Self::InteractiveRtc,
                ShaperMode::Http3AdaptiveStream => Self::Http3AdaptiveStream,
                ShaperMode::IsochronousCells => Self::IsochronousCells,
            }
        }
    }

    /// Phazel VPN 4 Smart Modes mapped directly onto `MorphPQ` Anti-AI padding & transport policy.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
    pub enum VpnMode {
        /// Zero padding (`Profile 0`), lowest latency and jitter for online gaming.
        Gaming,
        /// 64-byte aligned padding (`Profile 1`) for fast everyday browsing & ad/tracker shield.
        Surf,
        /// 64-byte aligned padding (`Profile 1`) with clean corporate/banking session stability.
        Workflow,
        /// Fixed 256/512/1024/1200 B buckets (`Profile 2`) against ML traffic analysis.
        MaxPrivacy,
    }

    impl VpnMode {
        pub const fn to_padding_profile(self) -> PaddingProfile {
            match self {
                Self::Gaming => PaddingProfile::Gaming,
                Self::Surf | Self::Workflow => PaddingProfile::Balanced,
                Self::MaxPrivacy => PaddingProfile::MaxPrivacy,
            }
        }

        pub const fn as_u8(self) -> u8 {
            match self {
                Self::Gaming => 0,
                Self::Surf => 1,
                Self::Workflow => 2,
                Self::MaxPrivacy => 3,
            }
        }

        pub const fn from_u8(v: u8) -> Self {
            match v {
                0 => Self::Gaming,
                1 => Self::Surf,
                2 => Self::Workflow,
                _ => Self::MaxPrivacy,
            }
        }
    }

    /// Polymorphic wire shell selection exposed to mobile/desktop clients.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
    pub enum ShellPreference {
        /// Adaptive escalation: Shell 0 (`RawUdp`) -> Shell 1 (`QuicV1Mask`) -> Shell 4 (`H3Masque`) -> Shell 2 (`Tls13Decoy`) -> Shell 3 (`WssCdn`).
        AdaptiveAuto,
        /// Shell 0: Direct UDP (`morphpq-core` framing).
        RawUdp,
        /// Shell 1: RFC 9000 Short Header QUIC-v1 wire mask over UDP.
        QuicV1Mask,
        /// Shell 2: TLS 1.3 ClientHello knock + AppData stream on TCP 443.
        Tls13Decoy,
        /// Shell 3: RFC 6455 binary WebSocket over HTTPS/CDN (`wss://<host>/<path>`).
        WssCdn,
        /// Shell 4: RFC 9297 + RFC 9484 HTTP/3 MASQUE `CONNECT-IP` datagrams over UDP/QUIC v1.
        H3Masque,
    }

    /// FFI-safe identifier of the currently active polymorphic wire shell.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
    pub enum ActiveShell {
        None,
        RawUdp,
        QuicV1Mask,
        Tls13Decoy,
        WssCdn,
        H3Masque,
    }

    impl From<ShellId> for ActiveShell {
        fn from(id: ShellId) -> Self {
            match id {
                ShellId::RawUdp => Self::RawUdp,
                ShellId::QuicV1Mask => Self::QuicV1Mask,
                ShellId::Tls13Decoy => Self::Tls13Decoy,
                ShellId::WssCdn => Self::WssCdn,
                ShellId::H3Masque => Self::H3Masque,
            }
        }
    }

    /// Authentication credential for establishing a `MorphPQ` tunnel.
    ///
    /// Implements a redacted `Debug` formatter so `psk_hex` and `token_bytes` never leak into logs.
    #[derive(Clone, uniffi::Enum)]
    pub enum FfiAuthConfig {
        /// Self-hosted Mutual Direct-PSK mode (`0x03` Noise `psk2`, 32-byte key as 64 hex chars).
        DirectPsk { psk_hex: String },
        /// Managed mathematical No-Logs mode: 64-byte Blind-Schnorr over Ristretto255 token.
        BlindToken { epoch_id: u32, token_bytes: Vec<u8> },
        /// Zero-Trust target-server (`S_bundle`) bound 64-byte Blind-Schnorr token (`0x04`).
        BoundBlindToken { epoch_id: u32, token_bytes: Vec<u8> },
    }

    impl fmt::Debug for FfiAuthConfig {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::DirectPsk { .. } => f
                    .debug_struct("DirectPsk")
                    .field("psk_hex", &"[REDACTED]")
                    .finish(),
                Self::BlindToken { epoch_id, .. } => f
                    .debug_struct("BlindToken")
                    .field("epoch_id", epoch_id)
                    .field("token_bytes", &"[REDACTED]")
                    .finish(),
                Self::BoundBlindToken { epoch_id, .. } => f
                    .debug_struct("BoundBlindToken")
                    .field("epoch_id", epoch_id)
                    .field("token_bytes", &"[REDACTED]")
                    .finish(),
            }
        }
    }

    impl FfiAuthConfig {
        /// Explicitly scrub all secret credential buffers (`psk_hex`, `token_bytes`) from RAM (`CE-11`).
        pub fn zeroize_secrets(&mut self) {
            match self {
                Self::DirectPsk { psk_hex } => psk_hex.zeroize(),
                Self::BlindToken { token_bytes, .. }
                | Self::BoundBlindToken { token_bytes, .. } => token_bytes.zeroize(),
            }
        }
    }

    /// Immutable connection parameters passed from Kotlin/Swift into `MorphTunnel::new`.
    #[derive(Clone, uniffi::Record)]
    pub struct FfiTunnelConfig {
        /// Optional UDP endpoint (`"host:port"` or `"ip:port"`) for Shell 0 / Shell 1.
        pub udp_endpoint: Option<String>,
        /// Optional TCP 443 endpoint (`"host:port"`) for Shell 2 (`Tls13Decoy`).
        pub tcp_endpoint: Option<String>,
        /// Optional WSS endpoint (`"host:port"`) for Shell 3 (`WssCdn`).
        pub wss_endpoint: Option<String>,
        /// Server static public bundle (`1,600 bytes`: `X25519 (32B) || ML-KEM-1024 (1,568B)`).
        pub server_public_bundle: Vec<u8>,
        /// Authentication mode (`BlindToken` or `DirectPsk`).
        pub auth: FfiAuthConfig,
        /// Desired polymorphic shell or `AdaptiveAuto`.
        pub shell_preference: ShellPreference,
        /// Active Phazel smart mode (`Gaming`, `Surf`, `Workflow`, `MaxPrivacy`).
        pub mode: VpnMode,
        /// Handshake & I/O timeout in milliseconds (clamped to `[500, 30_000]`).
        pub timeout_ms: u32,
        /// Realistic SNI host for Shell 2 TLS 1.3 knock & Shell 3 HTTP `Host` header.
        pub sni_host: String,
        /// HTTP Upgrade path for Shell 3 WSS/CDN (e.g. `"/ws"`).
        pub wss_path: String,
        /// Optional 32-byte rotatable Anti-DPI obfuscation key (`ObfsKey`); falls back to
        /// `ObfsKey::from_bundle_fallback` when `None`.
        pub obfs_key: Option<Vec<u8>>,
        /// Optional extra 64-byte Blind-Schnorr tokens consumed on shell fallback retries
        /// during `AdaptiveAuto` (`Shell 0 -> 1 -> 2 -> 3`).
        pub fallback_blind_tokens: Vec<Vec<u8>>,
    }

    impl fmt::Debug for FfiTunnelConfig {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("FfiTunnelConfig")
                .field("udp_endpoint", &self.udp_endpoint.as_ref().map(|_| "[SET]"))
                .field("tcp_endpoint", &self.tcp_endpoint.as_ref().map(|_| "[SET]"))
                .field("wss_endpoint", &self.wss_endpoint.as_ref().map(|_| "[SET]"))
                .field("server_public_bundle_len", &self.server_public_bundle.len())
                .field("auth", &self.auth)
                .field("shell_preference", &self.shell_preference)
                .field("mode", &self.mode)
                .field("timeout_ms", &self.timeout_ms)
                .field("sni_host", &self.sni_host)
                .field("wss_path", &self.wss_path)
                .field("obfs_key", &self.obfs_key.as_ref().map(|_| "[REDACTED]"))
                .field(
                    "fallback_blind_tokens_count",
                    &self.fallback_blind_tokens.len(),
                )
                .finish()
        }
    }

    impl FfiTunnelConfig {
        /// Explicitly scrub all secret credential and obfuscation key buffers from RAM (`CE-11`).
        pub fn zeroize_secrets(&mut self) {
            self.auth.zeroize_secrets();
            if let Some(ref mut key) = self.obfs_key {
                key.zeroize();
            }
            for tok in &mut self.fallback_blind_tokens {
                tok.zeroize();
            }
        }
    }

    /// Inner `Client -> Exit` hop parameters for protocol-native Zero-Trust Multi-Hop (`MPR2`, `Faz K`).
    #[derive(Clone, uniffi::Record)]
    pub struct FfiMultiHopExitConfig {
        /// Whitelisted `Exit` node UDP endpoint (`"ip:port"`).
        pub exit_udp_endpoint: String,
        /// `Exit` static public bundle (`1,600 B`: `X25519 || ML-KEM-1024`).
        pub exit_public_bundle: Vec<u8>,
        /// Dedicated `Exit`-bound credential (`BoundBlindToken` `0x04` or `DirectPsk`).
        pub exit_auth: FfiAuthConfig,
        /// Optional rotatable 32-byte `Exit` wire obfuscation secret (`ObfsKey`).
        pub exit_obfs_key: Option<Vec<u8>>,
        /// Wrap inner UDP packets in `Shell 1` (`QuicV1Mask`) when `true`, or `Shell 0` (`RawUdp`) when `false`.
        pub use_quic_inner_mask: bool,
        /// Quantize all `Client <-> Entry` `MPR2` cells to constant `1,177 B` (`1,180 B` outer ceiling).
        pub isochronous_cells: bool,
    }

    impl fmt::Debug for FfiMultiHopExitConfig {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("FfiMultiHopExitConfig")
                .field("exit_udp_endpoint", &"[SET]")
                .field("exit_public_bundle_len", &self.exit_public_bundle.len())
                .field("exit_auth", &self.exit_auth)
                .field("exit_obfs_key", &self.exit_obfs_key.as_ref().map(|_| "[REDACTED]"))
                .field("use_quic_inner_mask", &self.use_quic_inner_mask)
                .field("isochronous_cells", &self.isochronous_cells)
                .finish()
        }
    }

    impl FfiMultiHopExitConfig {
        pub fn zeroize_secrets(&mut self) {
            self.exit_auth.zeroize_secrets();
            if let Some(ref mut k) = self.exit_obfs_key {
                k.zeroize();
            }
        }
    }

    /// Structured FFI error returned across the Kotlin/Swift/C boundary.
    #[derive(Debug, Clone, PartialEq, Eq, uniffi::Error)]
    pub enum FfiError {
        InvalidConfig { detail: String },
        InvalidBundle { detail: String },
        InvalidCredential { detail: String },
        HandshakeFailed { detail: String },
        NotConnected,
        AlreadyConnected,
        TransportIo { detail: String },
        CryptoRejected { detail: String },
        RoamUnsupported { detail: String },
        RuntimeFailed { detail: String },
    }

    impl fmt::Display for FfiError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::InvalidConfig { detail } => write!(f, "invalid config: {detail}"),
                Self::InvalidBundle { detail } => write!(f, "invalid server bundle: {detail}"),
                Self::InvalidCredential { detail } => write!(f, "invalid credential: {detail}"),
                Self::HandshakeFailed { detail } => write!(f, "handshake failed: {detail}"),
                Self::NotConnected => write!(f, "tunnel is not connected"),
                Self::AlreadyConnected => write!(f, "tunnel is already connected"),
                Self::TransportIo { detail } => write!(f, "transport I/O error: {detail}"),
                Self::CryptoRejected { detail } => write!(f, "cryptographic verification rejected: {detail}"),
                Self::RoamUnsupported { detail } => write!(f, "roaming unsupported on active transport: {detail}"),
                Self::RuntimeFailed { detail } => write!(f, "async runtime error: {detail}"),
            }
        }
    }

    impl std::error::Error for FfiError {}
}

pub use inner::{
    FfiMultiHopExitConfig, FfiShaperProfile,
    ActiveShell, FfiAuthConfig, FfiError, FfiTunnelConfig, ShellPreference, VpnMode,
};
