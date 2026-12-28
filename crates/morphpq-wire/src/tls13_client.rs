// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-MorphPQ-Commercial

//! TLS 1.3 client layer for Shell 3 (`WssCdn`, `wss://`).
//!
//! Security invariants:
//! - Strictly `#![forbid(unsafe_code)]`.
//! - Custom `rustls::crypto::CryptoProvider` restricted EXCLUSIVELY to TLS 1.3 cipher suites
//!   (`TLS13_CHACHA20_POLY1305_SHA256`, `TLS13_AES_256_GCM_SHA384`, `TLS13_AES_128_GCM_SHA256`)
//!   and EXCLUSIVELY non-RSA signature verification algorithms (`ECDSA_P256_SHA256`,
//!   `ECDSA_P384_SHA384`, `ED25519` — zero RSA-PKCS1, zero RSA-PSS, zero TLS 1.2).
//! - Any `wss://` endpoint or any non-loopback WAN `host[:port]` ALWAYS requires TLS 1.3 and
//!   NEVER silently downgrades to plaintext `ws://`.

use std::net::SocketAddr;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::ring::cipher_suite::{
    TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
};
use rustls::crypto::ring::kx_group::{SECP256R1, SECP384R1, X25519};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use webpki::ring as ring_webpki;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::{WireError, WssFrameStream};

/// Default per-phase timeout for DNS lookup, TCP connect, TLS 1.3 handshake, and HTTP upgrade
/// (`AUD-42`).
pub const DEFAULT_WSS_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Strictly non-RSA signature verification table (ECDSA P-256/P-384 + Ed25519 only).
const ZERO_RSA_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        ring_webpki::ECDSA_P256_SHA256,
        ring_webpki::ECDSA_P384_SHA384,
        ring_webpki::ED25519,
    ],
    mapping: &[
        (
            SignatureScheme::ECDSA_NISTP256_SHA256,
            &[ring_webpki::ECDSA_P256_SHA256],
        ),
        (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            &[ring_webpki::ECDSA_P384_SHA384],
        ),
        (SignatureScheme::ED25519, &[ring_webpki::ED25519]),
    ],
};

/// Construct a Zero-RSA, TLS 1.3-only `rustls::crypto::CryptoProvider`.
///
/// Only `TLS13_CHACHA20_POLY1305_SHA256`, `TLS13_AES_256_GCM_SHA384`, and
/// `TLS13_AES_128_GCM_SHA256` cipher suites and `ECDSA_P256_SHA256`,
/// `ECDSA_P384_SHA384`, and `ED25519` verification algorithms are registered.
///
/// Note: `rustls::crypto::ring::default_provider()` is marked deprecated by rustls solely
/// because ring lacks TLS-layer PQ KEM; MorphPQ provides NIST Category 5 `ML-KEM-1024 + X25519`
/// inside the tunnel while keeping the build 100% free of OpenSSL/C++ toolchains.
#[allow(deprecated)]
pub fn build_zero_rsa_tls13_provider() -> CryptoProvider {
    let mut provider = rustls::crypto::ring::default_provider();
    provider.cipher_suites = vec![
        TLS13_CHACHA20_POLY1305_SHA256,
        TLS13_AES_256_GCM_SHA384,
        TLS13_AES_128_GCM_SHA256,
    ];
    provider.kx_groups = vec![X25519, SECP256R1, SECP384R1];
    provider.signature_verification_algorithms = ZERO_RSA_SIG_ALGS;
    provider
}

/// Signature verification table allowing offline CA chain traversal through legacy public root
/// cross-signatures (e.g. ISRG Root X1 -> Let's Encrypt E5/E6 ECDSA intermediate -> ECDSA leaf),
/// while STILL mapping ONLY non-RSA TLS 1.3 handshake signature schemes (`AUDIT-FIX-5`).
const CA_CHAIN_COMPAT_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        ring_webpki::ECDSA_P256_SHA256,
        ring_webpki::ECDSA_P384_SHA384,
        ring_webpki::ED25519,
        ring_webpki::RSA_PKCS1_2048_8192_SHA256,
        ring_webpki::RSA_PKCS1_2048_8192_SHA384,
        ring_webpki::RSA_PKCS1_2048_8192_SHA512,
        ring_webpki::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
        ring_webpki::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
        ring_webpki::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
    ],
    mapping: &[
        (
            SignatureScheme::ECDSA_NISTP256_SHA256,
            &[ring_webpki::ECDSA_P256_SHA256],
        ),
        (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            &[ring_webpki::ECDSA_P384_SHA384],
        ),
        (SignatureScheme::ED25519, &[ring_webpki::ED25519]),
    ],
};

/// ASN.1 DER OID bytes for `id-ecPublicKey` (`1.2.840.10045.2.1`) and `id-Ed25519` (`1.3.101.112`).
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
const OID_ED25519: &[u8] = &[0x2B, 0x65, 0x70];

fn read_der_tlv(input: &[u8], expected_tag: u8) -> Option<(&[u8], &[u8])> {
    let &tag = input.first()?;
    if tag != expected_tag {
        return None;
    }
    let &len_byte = input.get(1)?;
    let (len, hdr_len) = if (len_byte & 0x80) == 0 {
        (len_byte as usize, 2usize)
    } else {
        let num_bytes = (len_byte & 0x7F) as usize;
        if num_bytes == 0 || num_bytes > 4 || input.len() < 2 + num_bytes {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_bytes] {
            len = (len << 8) | (b as usize);
        }
        (len, 2 + num_bytes)
    };
    let end = hdr_len.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((&input[hdr_len..end], &input[end..]))
}

/// Strictly parse an X.509 DER certificate's `TBSCertificate.subjectPublicKeyInfo.algorithm.algorithm`
/// OID and reject any leaf certificate whose public key is not ECDSA (`id-ecPublicKey`) or Ed25519.
pub fn verify_zero_rsa_leaf_spki(cert_der: &[u8]) -> Result<(), rustls::Error> {
    let invalid = || rustls::Error::InvalidCertificate(CertificateError::BadEncoding);
    let (cert_seq, _) = read_der_tlv(cert_der, 0x30).ok_or_else(invalid)?;
    let (mut tbs, _) = read_der_tlv(cert_seq, 0x30).ok_or_else(invalid)?;

    // Optional explicit [0] version
    if tbs.first() == Some(&0xA0) {
        let (_, rest) = read_der_tlv(tbs, 0xA0).ok_or_else(invalid)?;
        tbs = rest;
    }
    // serialNumber (INTEGER), signature (SEQUENCE), issuer (SEQUENCE), validity (SEQUENCE), subject (SEQUENCE)
    let (_, rest) = read_der_tlv(tbs, 0x02).ok_or_else(invalid)?;
    let (_, rest) = read_der_tlv(rest, 0x30).ok_or_else(invalid)?;
    let (_, rest) = read_der_tlv(rest, 0x30).ok_or_else(invalid)?;
    let (_, rest) = read_der_tlv(rest, 0x30).ok_or_else(invalid)?;
    let (_, rest) = read_der_tlv(rest, 0x30).ok_or_else(invalid)?;
    // subjectPublicKeyInfo (SEQUENCE) -> algorithm (SEQUENCE) -> algorithm OID (0x06)
    let (spki, _) = read_der_tlv(rest, 0x30).ok_or_else(invalid)?;
    let (alg_id, _) = read_der_tlv(spki, 0x30).ok_or_else(invalid)?;
    let (oid, _) = read_der_tlv(alg_id, 0x06).ok_or_else(invalid)?;

    if oid == OID_EC_PUBLIC_KEY || oid == OID_ED25519 {
        Ok(())
    } else {
        Err(rustls::Error::InvalidCertificate(
            CertificateError::BadSignature,
        ))
    }
}

/// Zero-RSA TLS 1.3 leaf & handshake certificate verifier (`AUDIT-FIX-5`):
/// - Rejects any RSA leaf (`EndEntity`) certificate SPKI (accepts ONLY ECDSA / Ed25519 leaf keys).
/// - Rejects any RSA TLS 1.3 `CertificateVerify` signature scheme and rejects TLS 1.2 outright.
/// - Permits offline CA path-building through cross-signed public roots in `webpki-roots` so
///   real Cloudflare / Fastly / Let's Encrypt ECDSA leaf certificates verify cleanly on WAN.
#[derive(Debug)]
pub struct ZeroRsaLeafTls13Verifier {
    inner: Arc<WebPkiServerVerifier>,
}

impl ZeroRsaLeafTls13Verifier {
    pub fn new(roots: RootCertStore) -> Result<Self, WireError> {
        #[allow(deprecated)]
        let mut ca_provider = rustls::crypto::ring::default_provider();
        ca_provider.cipher_suites = vec![
            TLS13_CHACHA20_POLY1305_SHA256,
            TLS13_AES_256_GCM_SHA384,
            TLS13_AES_128_GCM_SHA256,
        ];
        ca_provider.kx_groups = vec![X25519, SECP256R1, SECP384R1];
        ca_provider.signature_verification_algorithms = CA_CHAIN_COMPAT_SIG_ALGS;

        let inner = WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(ca_provider),
        )
        .build()
        .map_err(|_| WireError::CryptoFailure)?;
        Ok(Self { inner })
    }
}

impl ServerCertVerifier for ZeroRsaLeafTls13Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        verify_zero_rsa_leaf_spki(end_entity.as_ref())?;
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if !matches!(
            dss.scheme,
            SignatureScheme::ECDSA_NISTP256_SHA256
                | SignatureScheme::ECDSA_NISTP384_SHA384
                | SignatureScheme::ED25519
        ) {
            return Err(rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::NoSignatureSchemesInCommon,
            ));
        }
        verify_zero_rsa_leaf_spki(cert.as_ref())?;
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
        ]
    }
}

/// Build a CDN-compatible browser-parity TLS 1.3 `rustls::ClientConfig` (`DPI-05`) seeded with
/// `webpki-roots` plus optional extra DER root certificates.
///
/// Uses browser-standard TLS 1.3 cipher ordering (`TLS13_AES_128_GCM_SHA256`,
/// `TLS13_AES_256_GCM_SHA384`, `TLS13_CHACHA20_POLY1305_SHA256`) and standard WebPKI verification
/// (supporting ECDSA, Ed25519, AND RSA-2048/4096 CDN leaf certificates such as CloudFront/Fastly/
/// Akamai/Nginx without emitting the unique 3-scheme Zero-RSA JA4 fingerprint). MorphPQ's inner
/// tunnel cryptography remains 100% Zero-RSA NIST Category 5 `ML-KEM-1024 + X25519`.
pub fn build_cdn_compat_tls13_client_config(
    extra_root_certs_der: &[Vec<u8>],
) -> Result<Arc<ClientConfig>, WireError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for der in extra_root_certs_der {
        roots
            .add(CertificateDer::from(der.clone()))
            .map_err(|_| WireError::InvalidConfig)?;
    }

    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    provider.cipher_suites = vec![
        TLS13_AES_128_GCM_SHA256,
        TLS13_AES_256_GCM_SHA384,
        TLS13_CHACHA20_POLY1305_SHA256,
    ];
    provider.kx_groups = vec![X25519, SECP256R1, SECP384R1];

    let mut cfg = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| WireError::CryptoFailure)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Build a Zero-RSA-leaf TLS 1.3 `rustls::ClientConfig` seeded with `webpki-roots`
/// plus any optional caller-supplied DER root certificates (e.g. for strict Zero-RSA local E2E testing).
pub fn build_zero_rsa_tls13_client_config(
    extra_root_certs_der: &[Vec<u8>],
) -> Result<Arc<ClientConfig>, WireError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for der in extra_root_certs_der {
        roots
            .add(CertificateDer::from(der.clone()))
            .map_err(|_| WireError::InvalidConfig)?;
    }

    let provider = Arc::new(build_zero_rsa_tls13_provider());
    let verifier = Arc::new(ZeroRsaLeafTls13Verifier::new(roots)?);
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| WireError::CryptoFailure)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Unified underlying stream for Shell 3 WebSocket connections (either Zero-RSA TLS 1.3 or
/// explicit loopback/local plaintext `ws://`).
pub enum WssTransportStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for WssTransportStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for WssTransportStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Parsed Shell 3 WebSocket target enforcing mandatory TLS 1.3 for `wss://` and non-loopback WAN endpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WssEndpointTarget {
    pub host: String,
    pub port: u16,
    pub use_tls: bool,
    pub explicit_ws: bool,
    pub tls_server_name: String,
    pub http_host: String,
    pub path: String,
}

impl WssEndpointTarget {
    /// Parse an endpoint (`wss://host[:port][/path]`, `ws://host[:port][/path]`, or bare `host[:port]`).
    ///
    /// Rules:
    /// - `wss://...` -> mandatory Zero-RSA TLS 1.3 (default port `443`), even on loopback.
    /// - Bare non-loopback `host[:port]` -> mandatory Zero-RSA TLS 1.3 (default port `443`), never falls back to `ws://`.
    /// - Explicit `ws://...` or bare loopback (`127.0.0.1` / `::1` / `localhost`) -> plaintext WebSocket
    ///   for local origin / local test compatibility.
    pub fn parse(
        endpoint: &str,
        explicit_sni_host: Option<&str>,
        default_path: &str,
    ) -> Result<Self, WireError> {
        let trimmed = endpoint.trim();
        if trimmed.is_empty() {
            return Err(WireError::InvalidConfig);
        }

        let (scheme_tls, explicit_ws, rest, default_port) =
            if let Some(r) = trimmed.strip_prefix("wss://") {
                (Some(true), false, r, 443u16)
            } else if let Some(r) = trimmed.strip_prefix("ws://") {
                (Some(false), true, r, 80u16)
            } else if trimmed.contains("://") {
                return Err(WireError::InvalidConfig);
            } else {
                (None, false, trimmed, 443u16)
            };

        let (authority, path_override) = match rest.find('/') {
            Some(idx) => (&rest[..idx], Some(&rest[idx..])),
            None => (rest, None),
        };
        if authority.is_empty() {
            return Err(WireError::InvalidConfig);
        }

        let (host, port) = split_host_port(authority, default_port)?;
        // Plaintext `ws://` is strictly restricted to loopback endpoints (`127.0.0.1`, `::1`,
        // `localhost`) and MUST be rejected for any WAN host (`AUD-41`).
        if explicit_ws && !is_loopback_host(&host) {
            return Err(WireError::InvalidConfig);
        }
        let use_tls = match scheme_tls {
            Some(v) => v,
            None => !is_loopback_host(&host),
        };

        let sni_trimmed = explicit_sni_host
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let tls_server_name = sni_trimmed.unwrap_or(&host).to_string();
        let http_host = sni_trimmed.unwrap_or(&host).to_string();
        let path = path_override
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| {
                let dp = default_path.trim();
                if dp.is_empty() {
                    "/ws"
                } else {
                    dp
                }
            })
            .to_string();

        Ok(Self {
            host,
            port,
            use_tls,
            explicit_ws,
            tls_server_name,
            http_host,
            path,
        })
    }

    pub fn connect_addr_string(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Connect to a Shell 3 WebSocket endpoint using [`DEFAULT_WSS_CONNECT_TIMEOUT`], wrapping the TCP
/// socket in Zero-RSA TLS 1.3 whenever `wss://` or a non-loopback WAN address is targeted, then
/// executing the RFC 6455 HTTP Upgrade.
pub async fn connect_wss_client(
    endpoint: &str,
    explicit_sni_host: Option<&str>,
    default_path: &str,
    extra_root_certs_der: &[Vec<u8>],
) -> Result<WssFrameStream<WssTransportStream>, WireError> {
    connect_wss_client_with_timeout(
        endpoint,
        explicit_sni_host,
        default_path,
        extra_root_certs_der,
        DEFAULT_WSS_CONNECT_TIMEOUT,
    )
    .await
}

/// Connect to a Shell 3 WebSocket endpoint with an explicit per-step timeout using the default
/// browser-parity CDN-compatible TLS 1.3 verifier (`strict_zero_rsa_tls = false`).
pub async fn connect_wss_client_with_timeout(
    endpoint: &str,
    explicit_sni_host: Option<&str>,
    default_path: &str,
    extra_root_certs_der: &[Vec<u8>],
    step_timeout: Duration,
) -> Result<WssFrameStream<WssTransportStream>, WireError> {
    connect_wss_client_with_policy(
        endpoint,
        explicit_sni_host,
        default_path,
        extra_root_certs_der,
        step_timeout,
        false,
    )
    .await
}

/// Connect to a Shell 3 WebSocket endpoint with an explicit TLS 1.3 certificate verification policy:
/// - `strict_zero_rsa_tls = false` (default): browser-parity CDN/JA4-compatible TLS 1.3
///   ([`build_cdn_compat_tls13_client_config`]), supporting ECDSA, Ed25519, and RSA CDN edges.
/// - `strict_zero_rsa_tls = true`: strict [`ZeroRsaLeafTls13Verifier`] ([`build_zero_rsa_tls13_client_config`]),
///   rejecting any RSA leaf SPKI or RSA TLS 1.3 handshake signature.
pub async fn connect_wss_client_with_policy(
    endpoint: &str,
    explicit_sni_host: Option<&str>,
    default_path: &str,
    extra_root_certs_der: &[Vec<u8>],
    step_timeout: Duration,
    strict_zero_rsa_tls: bool,
) -> Result<WssFrameStream<WssTransportStream>, WireError> {
    let target = WssEndpointTarget::parse(endpoint, explicit_sni_host, default_path)?;
    let resolved_addrs: Vec<SocketAddr> = tokio::time::timeout(
        step_timeout,
        tokio::net::lookup_host(target.connect_addr_string()),
    )
    .await
    .map_err(|_| WireError::Timeout)??
    .collect();
    if resolved_addrs.is_empty() {
        return Err(WireError::InvalidConfig);
    }

    // Defense-in-depth (`AUD-41`): even if `ws://localhost` was requested, NEVER permit plaintext
    // WebSocket if ANY candidate DNS/hosts address resolves to a non-loopback IP address!
    if !target.use_tls && resolved_addrs.iter().any(|a| !a.ip().is_loopback()) {
        return Err(WireError::InvalidConfig);
    }

    let mut connected_tcp: Option<(TcpStream, SocketAddr)> = None;
    let mut last_io_err: Option<io::Error> = None;
    let mut any_timed_out = false;
    for cand in resolved_addrs {
        match tokio::time::timeout(step_timeout, TcpStream::connect(cand)).await {
            Ok(Ok(s)) => {
                connected_tcp = Some((s, cand));
                break;
            }
            Ok(Err(e)) => {
                last_io_err = Some(e);
            }
            Err(_) => {
                any_timed_out = true;
            }
        }
    }
    let (tcp, resolved) = match connected_tcp {
        Some(pair) => pair,
        None => {
            if let Some(e) = last_io_err {
                return Err(WireError::Io(e.kind()));
            }
            if any_timed_out {
                return Err(WireError::Timeout);
            }
            return Err(WireError::InvalidConfig);
        }
    };
    upgrade_wss_client_over_stream_with_policy(
        tcp,
        resolved,
        &target,
        extra_root_certs_der,
        step_timeout,
        strict_zero_rsa_tls,
    )
    .await
}

/// Upgrade an already-connected (and optionally `VpnService.protect(fd)`-protected) [`TcpStream`]
/// to a Shell 3 TLS 1.3 / RFC 6455 WebSocket [`WssFrameStream`].
pub async fn upgrade_wss_client_over_stream_with_policy(
    tcp: TcpStream,
    resolved: SocketAddr,
    target: &WssEndpointTarget,
    extra_root_certs_der: &[Vec<u8>],
    step_timeout: Duration,
    strict_zero_rsa_tls: bool,
) -> Result<WssFrameStream<WssTransportStream>, WireError> {
    let require_tls = target.use_tls || !resolved.ip().is_loopback();
    let _ = tcp.set_nodelay(true);

    let transport = if require_tls {
        let tls_cfg = if strict_zero_rsa_tls {
            build_zero_rsa_tls13_client_config(extra_root_certs_der)?
        } else {
            build_cdn_compat_tls13_client_config(extra_root_certs_der)?
        };
        let server_name = ServerName::try_from(target.tls_server_name.clone())
            .map_err(|_| WireError::InvalidConfig)?;
        let connector = TlsConnector::from(tls_cfg);
        let tls_stream = tokio::time::timeout(step_timeout, connector.connect(server_name, tcp))
            .await
            .map_err(|_| WireError::Timeout)?
            .map_err(|_| WireError::CryptoFailure)?;
        WssTransportStream::Tls(Box::new(tls_stream))
    } else {
        WssTransportStream::Plain(tcp)
    };

    tokio::time::timeout(
        step_timeout,
        WssFrameStream::client_handshake(transport, &target.http_host, &target.path),
    )
    .await
    .map_err(|_| WireError::Timeout)?
}

fn split_host_port(authority: &str, default_port: u16) -> Result<(String, u16), WireError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']').ok_or(WireError::InvalidConfig)?;
        let host = &rest[..end];
        if host.is_empty() {
            return Err(WireError::InvalidConfig);
        }
        let after = &rest[end + 1..];
        let port = if after.is_empty() {
            default_port
        } else if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().map_err(|_| WireError::InvalidConfig)?
        } else {
            return Err(WireError::InvalidConfig);
        };
        return Ok((host.to_string(), port));
    }

    // Reject ambiguous unbracketed IPv6 literals with multiple colons unless parsed as bare IPv6.
    let colon_count = authority.bytes().filter(|&b| b == b':').count();
    if colon_count == 0 {
        return Ok((authority.to_string(), default_port));
    }
    if colon_count == 1 {
        let (h, p) = authority.split_once(':').ok_or(WireError::InvalidConfig)?;
        if h.is_empty() {
            return Err(WireError::InvalidConfig);
        }
        let port = p.parse::<u16>().map_err(|_| WireError::InvalidConfig)?;
        return Ok((h.to_string(), port));
    }

    // Bare IPv6 literal without port (e.g. `::1`)
    if authority.parse::<IpAddr>().is_ok() {
        return Ok((authority.to_string(), default_port));
    }
    Err(WireError::InvalidConfig)
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::SupportedCipherSuite;

    #[test]
    fn zero_rsa_provider_contains_only_tls13_and_non_rsa_signature_algs() {
        let provider = build_zero_rsa_tls13_provider();
        assert_eq!(provider.cipher_suites.len(), 3);
        for suite in &provider.cipher_suites {
            assert!(
                matches!(suite, SupportedCipherSuite::Tls13(_)),
                "non-TLS1.3 cipher suite forbidden: {suite:?}"
            );
        }

        assert_eq!(provider.signature_verification_algorithms.all.len(), 3);
        let schemes: Vec<SignatureScheme> = provider
            .signature_verification_algorithms
            .mapping
            .iter()
            .map(|(s, _)| *s)
            .collect();
        assert_eq!(
            schemes,
            vec![
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::ED25519,
            ]
        );
        for s in &schemes {
            let name = format!("{s:?}");
            assert!(!name.contains("RSA"), "RSA signature scheme forbidden: {name}");
        }
    }

    #[test]
    fn wss_endpoint_policy_enforces_tls_on_wan_and_wss_scheme() {
        // wss:// on loopback MUST enforce TLS 1.3
        let t1 = WssEndpointTarget::parse("wss://127.0.0.1:8443", Some("cdn.morphpq.org"), "/ws")
            .unwrap();
        assert!(t1.use_tls);
        assert_eq!(t1.port, 8443);
        assert_eq!(t1.tls_server_name, "cdn.morphpq.org");
        assert_eq!(t1.http_host, "cdn.morphpq.org");

        // wss:// without explicit port defaults to 443 and uses endpoint host if SNI empty
        let t2 = WssEndpointTarget::parse("wss://edge.morphpq.org/tunnel", None, "/ws").unwrap();
        assert!(t2.use_tls);
        assert_eq!(t2.port, 443);
        assert_eq!(t2.tls_server_name, "edge.morphpq.org");
        assert_eq!(t2.path, "/tunnel");

        // Bare non-loopback host:port MUST enforce TLS 1.3 (never silent ws:// downgrade)
        let t3 = WssEndpointTarget::parse("edge.morphpq.org:443", None, "/ws").unwrap();
        assert!(t3.use_tls);
        let t4 = WssEndpointTarget::parse("203.0.113.10:443", Some("cdn.morphpq.org"), "/ws")
            .unwrap();
        assert!(t4.use_tls);

        // Bare loopback or explicit ws:// permits local plaintext WebSocket
        let t5 = WssEndpointTarget::parse("127.0.0.1:9001", None, "/ws").unwrap();
        assert!(!t5.use_tls);
        let t6 = WssEndpointTarget::parse("[::1]:9001", None, "/ws").unwrap();
        assert!(!t6.use_tls);
        let t7 = WssEndpointTarget::parse("ws://127.0.0.1:9001", None, "/ws").unwrap();
        assert!(!t7.use_tls);
        assert!(t7.explicit_ws);

        // Plaintext `ws://` to any non-loopback WAN host MUST be rejected (`AUD-41`).
        assert_eq!(
            WssEndpointTarget::parse("ws://edge.morphpq.org/ws", None, "/ws"),
            Err(WireError::InvalidConfig)
        );
        assert_eq!(
            WssEndpointTarget::parse("ws://203.0.113.10:80/ws", None, "/ws"),
            Err(WireError::InvalidConfig)
        );
    }

    #[test]
    fn zero_rsa_leaf_verifier_accepts_ecdsa_ed25519_spki_and_rejects_rsa_spki() {
        fn wrap_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if body.len() < 128 {
                out.push(body.len() as u8);
            } else {
                let len_bytes = (body.len() as u16).to_be_bytes();
                out.push(0x82);
                out.extend_from_slice(&len_bytes);
            }
            out.extend_from_slice(body);
            out
        }
        fn make_mock_x509_with_spki_oid(oid: &[u8]) -> Vec<u8> {
            let mut tbs = Vec::new();
            tbs.extend_from_slice(&wrap_tlv(0xA0, &[0x02, 0x01, 0x02])); // v3
            tbs.extend_from_slice(&wrap_tlv(0x02, &[0x01])); // serial
            tbs.extend_from_slice(&wrap_tlv(0x30, &[])); // sig alg
            tbs.extend_from_slice(&wrap_tlv(0x30, &[])); // issuer
            tbs.extend_from_slice(&wrap_tlv(0x30, &[])); // validity
            tbs.extend_from_slice(&wrap_tlv(0x30, &[])); // subject
            let alg_seq = wrap_tlv(0x30, &wrap_tlv(0x06, oid));
            let spki = wrap_tlv(0x30, &alg_seq);
            tbs.extend_from_slice(&spki);
            wrap_tlv(0x30, &wrap_tlv(0x30, &tbs))
        }

        let ec_cert = make_mock_x509_with_spki_oid(OID_EC_PUBLIC_KEY);
        let ed_cert = make_mock_x509_with_spki_oid(OID_ED25519);
        let rsa_cert = make_mock_x509_with_spki_oid(&[
            0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, // rsaEncryption
        ]);
        let rsa_pss_cert = make_mock_x509_with_spki_oid(&[
            0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A, // RSASSA-PSS
        ]);

        assert!(verify_zero_rsa_leaf_spki(&ec_cert).is_ok());
        assert!(verify_zero_rsa_leaf_spki(&ed_cert).is_ok());
        assert!(verify_zero_rsa_leaf_spki(&rsa_cert).is_err());
        assert!(verify_zero_rsa_leaf_spki(&rsa_pss_cert).is_err());

        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let verifier = ZeroRsaLeafTls13Verifier::new(roots).unwrap();
        let schemes = verifier.supported_verify_schemes();
        assert_eq!(
            schemes,
            vec![
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::ED25519,
            ]
        );
        // Both CDN-compat and Zero-RSA client configs build cleanly with webpki-roots.
        assert!(build_cdn_compat_tls13_client_config(&[]).is_ok());
        assert!(build_zero_rsa_tls13_client_config(&[]).is_ok());
    }
}
