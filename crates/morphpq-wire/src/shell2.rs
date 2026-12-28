// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-MorphPQ-Commercial

//! Shell 2 (`Tls13Decoy`, ID `0x02`): Live-Calibrated TLS 1.3 Decoy Parity (`JA4S`, `HRR 0x001D`,
//! Multi-Record `0x17` Flight Mirroring, Post-`Finished` `NewSessionTicket`, Outer Record AEAD,
//! First-Error Encrypted Fatal `Alert(2, 20)` + `FIN`, and Transparent Decoy Fallback TCP Splice).

use std::collections::{HashSet, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use morphpq_core::{ServerPublicBundle, ZeroizingHasher};
use rand_core::{CryptoRng, OsRng, RngCore};
use ring::aead::{
    Aad as RingAad, LessSafeKey, Nonce as RingNonce, UnboundKey, AES_128_GCM, AES_256_GCM,
    CHACHA20_POLY1305,
};
use ring::digest::{digest as ring_digest, SHA256};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use subtle::{Choice, ConstantTimeEq};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{ObfsKey, WireError};

/// Time bucket width in seconds for Shell 2 knock replay window (`±1` bucket = ±30-60s).
pub const KNOCK_BUCKET_SECS: u64 = 30;
/// RAM-only knock replay cache TTL (`3 * 30s = 90s`, covering the full `[-1, 0, +1]` window).
pub const KNOCK_REPLAY_TTL: Duration = Duration::from_secs(KNOCK_BUCKET_SECS * 3);
/// Default FIFO cap for the RAM-only [`KnockReplayCache`] (`65,536` entries).
pub const DEFAULT_MAX_KNOCK_REPLAY: usize = 65_536;
/// Maximum payload per TLS 1.3 Application Data record (RFC 8446 §5.1 = `16,384 B`, + `256 B` AEAD/padding slack = `16,640 B`).
pub const MAX_TLS_RECORD_PAYLOAD: usize = 16_384;
const MAX_TLS_CIPHERTEXT_RECORD_PAYLOAD: usize = 16_640;
/// Default timeout for inspecting an incoming TCP connection's initial flight.
pub const DEFAULT_INSPECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default connect timeout when dialing the local decoy origin.
pub const DEFAULT_DECOY_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default idle timeout for decoy probes (`60s`, aligned with Nginx `keepalive_timeout`).
pub const DEFAULT_DECOY_SPLICE_TIMEOUT: Duration = Duration::from_secs(60);
/// Per-activity idle timeout inside decoy splice (`60s`, aligned with Nginx keepalive).
pub const DEFAULT_DECOY_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Minimum length of the synthetic single-record TLS 1.3 server handshake flight (`1,600 B`).
pub const SERVER_ENC_HANDSHAKE_MIN_LEN: usize = 1_600;
/// Maximum length of the synthetic single-record TLS 1.3 server handshake flight (`2,600 B`).
pub const SERVER_ENC_HANDSHAKE_MAX_LEN: usize = 2_600;
/// Exact RFC 8446 §4.4.4 / §5.2 Client `Finished` `TLSCiphertext` payload length under SHA-256 suites
/// (`0x1301` / `0x1303`): `4 B hdr + 32 B SHA-256 verify_data + 1 B inner type + 16 B AEAD tag = 53 B`.
pub const CLIENT_FINISHED_RECORD_LEN: usize = 53;
/// Exact RFC 8446 §4.4.4 / §5.2 Client `Finished` `TLSCiphertext` payload length under SHA-384 suite
/// (`0x1302` `TLS_AES_256_GCM_SHA384`): `4 B hdr + 48 B SHA-384 verify_data + 1 B inner type + 16 B tag = 69 B`.
pub const CLIENT_FINISHED_SHA384_RECORD_LEN: usize = 69;
/// Exact RFC 8446 §5.2 / §6.2 encrypted TLS 1.3 Fatal `Alert(2, 20)` total TCP wire record size:
/// `5 B TLS header ([0x17, 0x03, 0x03, 0x00, 0x13]) + 2 B Alert ([2, 20]) + 1 B inner 0x15 + 16 B AEAD tag = 24 B`
/// (`19 B` `TLSCiphertext` payload).
pub const SHELL2_ENCRYPTED_FATAL_ALERT_WIRE_LEN: usize = 24;
/// Minimum TLS 1.3 `ClientHello` record payload length eligible for Shell 2 PQ+ECH knock inspection (`512 B`).
pub const SHELL2_MIN_KNOCK_RECORD_LEN: usize = 512;
/// Maximum TLS 1.3 `ClientHello` record payload length eligible for Shell 2 PQ+ECH knock inspection (`2,560 B`).
pub const SHELL2_MAX_KNOCK_RECORD_LEN: usize = 2_560;

/// FIPS 203 `ML-KEM-768` encapsulation key byte length inside `0x11EC` (`X25519MLKEM768`).
pub const SHELL2_MLKEM768_EK_LEN: usize = 1_184;
/// FIPS 203 `ML-KEM-768` ciphertext byte length inside `0x11EC` (`X25519MLKEM768`).
pub const SHELL2_MLKEM768_CT_LEN: usize = 1_088;
/// Exact `0x11EC` (`X25519MLKEM768`) client `key_share` length (`1,184 B ML-KEM-768 ek || 32 B X25519`).
pub const SHELL2_HYBRID_CLIENT_SHARE_LEN: usize = SHELL2_MLKEM768_EK_LEN + 32;
/// Exact `0x11EC` (`X25519MLKEM768`) server `key_share` length (`1,088 B ML-KEM-768 ct || 32 B X25519`).
pub const SHELL2_HYBRID_SERVER_SHARE_LEN: usize = SHELL2_MLKEM768_CT_LEN + 32;

const SHELL2_HYBRID_FLIGHT_DOMAIN: &str = "morphpq.v1.shell2.tls13.x25519mlkem768.flight";
const SHELL2_OUTER_TRANSCRIPT_DOMAIN: &str = "morphpq.v1.shell2.tls13.outer.transcript";
const SHELL2_CLIENT_FIN_HDR_SHA256: [u8; 4] = [0x14, 0x00, 0x00, 0x20];
const SHELL2_CLIENT_FIN_HDR_SHA384: [u8; 4] = [0x14, 0x00, 0x00, 0x30];

/// RFC 8446 §4.1.3 magic `ServerHello.random` identifying a `HelloRetryRequest`.
pub const TLS13_HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

const TLS_CONTENT_CHANGE_CIPHER_SPEC: u8 = 0x14;
const TLS_CONTENT_ALERT: u8 = 0x15;
const TLS_CONTENT_HANDSHAKE: u8 = 0x16;
const TLS_CONTENT_APPLICATION_DATA: u8 = 0x17;
const TLS_HS_CLIENT_HELLO: u8 = 0x01;
const TLS_HS_SERVER_HELLO: u8 = 0x02;
const TLS_HS_NEW_SESSION_TICKET: u8 = 0x04;
const TLS_ALERT_LEVEL_FATAL: u8 = 0x02;
const TLS_ALERT_BAD_RECORD_MAC: u8 = 20;
const TLS_RECORD_HDR_LEN: usize = 5;
const MIN_CLIENT_HELLO_RECORD_BODY: usize = 4 + 2 + 32 + 1 + 32; // 71 B
const MAX_POST_HANDSHAKE_NST_RECORDS: u8 = 8;

/// RFC 8701 GREASE codepoint table for browser-like TLS 1.3 ClientHello diversity.
const GREASE_VALUES: [u16; 16] = [
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A, 0x8A8A, 0x9A9A, 0xAAAA, 0xBABA,
    0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
];

/// Key-share and `HelloRetryRequest` negotiation behavior calibrated from `decoy_addr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecoyKeyShareMode {
    /// Decoy natively accepts `0x11EC` (`X25519MLKEM768`) in 1-RTT `ServerHello` (OpenSSL 3.5+ / BoringSSL).
    HybridX25519MlKem768,
    /// Decoy supports classical `0x001D` (`X25519`) only; when `hrr_on_pq_only` is `true`, a Chrome 133+
    /// `ClientHello` offering `[GREASE, 0x11EC]` triggers `HelloRetryRequest (0x001D) -> ClientHello2 (0x001D)
    /// -> ServerHello (0x001D)` (stock Nginx + OpenSSL 3.0..3.4 / stock `rustls` ring provider).
    ClassicalX25519 { hrr_on_pq_only: bool },
}

/// Live-calibrated TLS 1.3 wire fingerprint profile of `decoy_addr` ensuring zero `JA4S`, `HRR`,
/// cipher-suite, record-boundary, or post-`Finished` `NewSessionTicket` discrepancy between
/// `MorphPQ Shell 2` and the decoy origin on the same IP:443.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecoyTlsProfile {
    /// `true` when calibrated against a live TLS 1.3 origin; `false` when `decoy_addr` is a non-TLS stub.
    pub calibrated_live_tls: bool,
    /// Negotiated TLS 1.3 cipher suite (`0x1301`, `0x1302`, or `0x1303`).
    pub cipher_suite: u16,
    /// `0x11EC` 1-RTT vs `0x001D` (`HelloRetryRequest`) key-share mode.
    pub key_share_mode: DecoyKeyShareMode,
    /// Exact wire extension order in `ServerHello` (e.g. `[0x002B, 0x0033]` vs `[0x0033, 0x002B]`).
    pub sh_ext_order: Vec<u16>,
    /// Exact wire extension order in `HelloRetryRequest` when `hrr_on_pq_only` is active.
    pub hrr_ext_order: Vec<u16>,
    /// Whether the decoy emits legacy middlebox `ChangeCipherSpec (0x14)` records.
    pub emits_middlebox_ccs: bool,
    /// Exact `0x17` `TLSCiphertext` payload lengths of the server handshake flight (`[L_1, ..., L_k]`).
    pub server_flight_records: Vec<u16>,
    /// Exact `0x17` `TLSCiphertext` payload lengths of post-`Finished` `NewSessionTicket` records.
    pub post_finished_nst_records: Vec<u16>,
}

impl Default for DecoyTlsProfile {
    fn default() -> Self {
        Self::synthetic_openssl35_default()
    }
}

#[derive(Debug)]
struct CalibrationSkipCertVerifier;

impl ServerCertVerifier for CalibrationSkipCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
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
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
        ]
    }
}

#[derive(Default)]
struct TapRecordCapture {
    s2c_raw: Vec<u8>,
    s2c_parsed_off: usize,
    c2s_raw: Vec<u8>,
    c2s_parsed_off: usize,
    client_finished_sent: bool,
    emits_middlebox_ccs: bool,
    sh_cipher: Option<u16>,
    sh_ext_order: Vec<u16>,
    server_flight_records: Vec<u16>,
    post_finished_nst_records: Vec<u16>,
}

impl TapRecordCapture {
    fn ingest_c2s(&mut self, bytes: &[u8]) {
        self.c2s_raw.extend_from_slice(bytes);
        while self.c2s_parsed_off + TLS_RECORD_HDR_LEN <= self.c2s_raw.len() {
            let rtype = self.c2s_raw[self.c2s_parsed_off];
            let rlen = u16::from_be_bytes([
                self.c2s_raw[self.c2s_parsed_off + 3],
                self.c2s_raw[self.c2s_parsed_off + 4],
            ]) as usize;
            if self.c2s_parsed_off + TLS_RECORD_HDR_LEN + rlen > self.c2s_raw.len() {
                break;
            }
            if rtype == TLS_CONTENT_APPLICATION_DATA {
                self.client_finished_sent = true;
            }
            self.c2s_parsed_off += TLS_RECORD_HDR_LEN + rlen;
        }
    }

    fn ingest_s2c(&mut self, bytes: &[u8]) {
        self.s2c_raw.extend_from_slice(bytes);
        while self.s2c_parsed_off + TLS_RECORD_HDR_LEN <= self.s2c_raw.len() {
            let rtype = self.s2c_raw[self.s2c_parsed_off];
            let rlen = u16::from_be_bytes([
                self.s2c_raw[self.s2c_parsed_off + 3],
                self.s2c_raw[self.s2c_parsed_off + 4],
            ]) as usize;
            if self.s2c_parsed_off + TLS_RECORD_HDR_LEN + rlen > self.s2c_raw.len() {
                break;
            }
            let rec_slice =
                &self.s2c_raw[self.s2c_parsed_off..self.s2c_parsed_off + TLS_RECORD_HDR_LEN + rlen];
            match rtype {
                TLS_CONTENT_HANDSHAKE => {
                    if let Some((is_hrr, cs, exts, _grp)) = parse_server_hello_metadata(rec_slice) {
                        if !is_hrr {
                            self.sh_cipher = Some(cs);
                            self.sh_ext_order = exts;
                        }
                    }
                }
                TLS_CONTENT_CHANGE_CIPHER_SPEC => {
                    self.emits_middlebox_ccs = true;
                }
                TLS_CONTENT_APPLICATION_DATA if (18..=MAX_TLS_RECORD_PAYLOAD).contains(&rlen) => {
                    if !self.client_finished_sent {
                        if self.server_flight_records.len() < 12 {
                            self.server_flight_records.push(rlen as u16);
                        }
                    } else if self.post_finished_nst_records.len() < 4 {
                        self.post_finished_nst_records.push(rlen as u16);
                    }
                }
                _ => {}
            }
            self.s2c_parsed_off += TLS_RECORD_HDR_LEN + rlen;
        }
    }
}

struct CalibrationTapStream {
    inner: TcpStream,
    capture: Arc<Mutex<TapRecordCapture>>,
}

impl AsyncRead for CalibrationTapStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            let filled = buf.filled();
            if filled.len() > before {
                if let Ok(mut cap) = self.capture.lock() {
                    cap.ingest_s2c(&filled[before..]);
                }
            }
        }
        poll
    }
}

impl AsyncWrite for CalibrationTapStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write(cx, data);
        if let Poll::Ready(Ok(n)) = &poll {
            if *n > 0 {
                if let Ok(mut cap) = self.capture.lock() {
                    cap.ingest_c2s(&data[..*n]);
                }
            }
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn parse_server_hello_metadata(record: &[u8]) -> Option<(bool, u16, Vec<u16>, Option<u16>)> {
    if record.len() < TLS_RECORD_HDR_LEN + 44
        || record[0] != TLS_CONTENT_HANDSHAKE
        || record[5] != TLS_HS_SERVER_HELLO
    {
        return None;
    }
    let rec_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    let rec_end = TLS_RECORD_HDR_LEN.checked_add(rec_len)?;
    if rec_end > record.len() {
        return None;
    }
    let is_hrr = record[11..43] == TLS13_HRR_RANDOM;
    let sid_len = record[43] as usize;
    let cs_off = 44usize.checked_add(sid_len)?;
    if cs_off + 3 > rec_end {
        return None;
    }
    let cipher_suite = u16::from_be_bytes([record[cs_off], record[cs_off + 1]]);
    let mut off = cs_off + 3;
    if off == rec_end {
        return Some((is_hrr, cipher_suite, Vec::new(), None));
    }
    if off + 2 > rec_end {
        return None;
    }
    let exts_len = u16::from_be_bytes([record[off], record[off + 1]]) as usize;
    off += 2;
    let exts_end = off.checked_add(exts_len)?;
    if exts_end != rec_end {
        return None;
    }
    let mut ext_order = Vec::new();
    let mut ks_group = None;
    while off + 4 <= exts_end {
        let etype = u16::from_be_bytes([record[off], record[off + 1]]);
        let elen = u16::from_be_bytes([record[off + 2], record[off + 3]]) as usize;
        off += 4;
        let e_end = off.checked_add(elen)?;
        if e_end > exts_end {
            return None;
        }
        ext_order.push(etype);
        if etype == 0x0033 && elen >= 2 {
            ks_group = Some(u16::from_be_bytes([record[off], record[off + 1]]));
        }
        off = e_end;
    }
    Some((is_hrr, cipher_suite, ext_order, ks_group))
}

impl DecoyTlsProfile {
    /// Realistic OpenSSL 3.5+ / multi-record TLS 1.3 profile used when `decoy_addr` is offline or a
    /// non-TLS HTTP test stub.
    pub fn synthetic_openssl35_default() -> Self {
        Self {
            calibrated_live_tls: false,
            cipher_suite: 0x1301,
            key_share_mode: DecoyKeyShareMode::HybridX25519MlKem768,
            sh_ext_order: vec![0x002B, 0x0033],
            hrr_ext_order: vec![0x002B, 0x0033],
            emits_middlebox_ccs: true,
            server_flight_records: vec![32, 1_360, 89, 53],
            post_finished_nst_records: vec![258, 258],
        }
    }

    /// Actively probe `decoy_addr` to clone its exact `JA4S` `ServerHello` extension order,
    /// `0x11EC` vs `HelloRetryRequest (0x001D)` key-share behavior, cipher-suite preference
    /// (`0x1301` / `0x1302` / `0x1303`), middlebox `ChangeCipherSpec` emission, `[L_1..L_k]`
    /// encrypted `0x17` handshake record boundaries, and post-`Finished` `NewSessionTicket` records.
    pub async fn calibrate_from_origin(
        decoy_addr: SocketAddr,
        sni: &str,
        timeout: Duration,
    ) -> Self {
        let probe_sni = if validate_sni(sni).is_ok() {
            sni
        } else {
            "example.com"
        };
        let fallback = Self::synthetic_openssl35_default();

        // Probe 1: Send Chrome 133+ PQ ClientHello ([GREASE, 0x11EC] key_share) to detect native
        // 0x11EC vs HelloRetryRequest (0x001D) and exact ServerHello / HRR JA4S extension ordering.
        let probe1_res = tokio::time::timeout(timeout, async {
            let mut tcp = TcpStream::connect(decoy_addr).await.ok()?;
            let _ = tcp.set_nodelay(true);
            let dummy_verifier = Tls13KnockVerifier::with_obfs_key(&ObfsKey::from_bytes([0x3Cu8; 32]));
            let mut ch = dummy_verifier
                .build_client_hello(&mut OsRng, probe_sni, current_unix_secs())
                .ok()?;
            // Randomize legacy_session_id so Probe 1 carries zero MorphPQ knock tag.
            OsRng.fill_bytes(&mut ch[44..76]);
            tcp.write_all(&ch).await.ok()?;
            tcp.flush().await.ok()?;

            let mut hdr = [0u8; TLS_RECORD_HDR_LEN];
            tcp.read_exact(&mut hdr).await.ok()?;
            if hdr[0] != TLS_CONTENT_HANDSHAKE || hdr[1] != 0x03 {
                return None;
            }
            let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            if !(38..=MAX_TLS_RECORD_PAYLOAD).contains(&rlen) {
                return None;
            }
            let mut body = vec![0u8; rlen];
            tcp.read_exact(&mut body).await.ok()?;
            let mut full_rec = Vec::with_capacity(TLS_RECORD_HDR_LEN + rlen);
            full_rec.extend_from_slice(&hdr);
            full_rec.extend_from_slice(&body);
            let meta = parse_server_hello_metadata(&full_rec)?;

            // Peek briefly to see if a ChangeCipherSpec (0x14) or flight immediately follows.
            let mut peek_b = [0u8; 1];
            let saw_ccs = matches!(
                tokio::time::timeout(Duration::from_millis(20), tcp.read(&mut peek_b)).await,
                Ok(Ok(1)) if peek_b[0] == TLS_CONTENT_CHANGE_CIPHER_SPEC
            );
            let _ = tcp.shutdown().await;
            Some((meta, saw_ccs))
        })
        .await;

        let Ok(Some(((is_hrr, p1_cs, p1_exts, p1_group), p1_ccs))) = probe1_res else {
            return fallback;
        };

        let mut profile = Self {
            calibrated_live_tls: true,
            cipher_suite: if matches!(p1_cs, 0x1301..=0x1303) {
                p1_cs
            } else {
                0x1301
            },
            key_share_mode: if is_hrr {
                DecoyKeyShareMode::ClassicalX25519 {
                    hrr_on_pq_only: true,
                }
            } else if p1_group == Some(0x11EC) {
                DecoyKeyShareMode::HybridX25519MlKem768
            } else {
                DecoyKeyShareMode::ClassicalX25519 {
                    hrr_on_pq_only: false,
                }
            },
            sh_ext_order: if !is_hrr && !p1_exts.is_empty() {
                sanitize_sh_ext_order(&p1_exts)
            } else {
                vec![0x002B, 0x0033]
            },
            hrr_ext_order: if is_hrr && !p1_exts.is_empty() {
                sanitize_sh_ext_order(&p1_exts)
            } else {
                vec![0x002B, 0x0033]
            },
            emits_middlebox_ccs: p1_ccs,
            server_flight_records: fallback.server_flight_records.clone(),
            post_finished_nst_records: Vec::new(),
        };

        // Probe 2: Full TLS 1.3 handshake via tokio_rustls over CalibrationTapStream to measure
        // exact ServerHello JA4S (post-HRR), [L_1..L_k] 0x17 flight boundaries, and post-Finished NSTs.
        let capture = Arc::new(Mutex::new(TapRecordCapture::default()));
        let cap_clone = Arc::clone(&capture);
        let _ = tokio::time::timeout(timeout, async move {
            let tcp = TcpStream::connect(decoy_addr).await.ok()?;
            let _ = tcp.set_nodelay(true);
            let tap = CalibrationTapStream {
                inner: tcp,
                capture: cap_clone,
            };

            #[allow(deprecated)]
            let mut provider = rustls::crypto::ring::default_provider();
            provider.cipher_suites = vec![
                rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
                rustls::crypto::ring::cipher_suite::TLS13_AES_256_GCM_SHA384,
                rustls::crypto::ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            ];
            let mut client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .ok()?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(CalibrationSkipCertVerifier))
                .with_no_client_auth();
            client_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

            let server_name = ServerName::try_from(probe_sni.to_string())
                .or_else(|_| ServerName::try_from("example.com".to_string()))
                .ok()?;
            let connector = TlsConnector::from(Arc::new(client_cfg));
            let mut tls_stream = connector.connect(server_name, tap).await.ok()?;

            // Poll briefly after Client Finished so rustls ingests any immediate post-handshake NSTs.
            let mut scratch = [0u8; 256];
            let _ = tokio::time::timeout(Duration::from_millis(35), tls_stream.read(&mut scratch))
                .await;
            let _ = tls_stream.shutdown().await;
            Some(())
        })
        .await;

        if let Ok(cap) = capture.lock() {
            if let Some(cs) = cap.sh_cipher {
                if matches!(cs, 0x1301..=0x1303) {
                    profile.cipher_suite = cs;
                }
            }
            if !cap.sh_ext_order.is_empty() {
                profile.sh_ext_order = sanitize_sh_ext_order(&cap.sh_ext_order);
            }
            if cap.emits_middlebox_ccs {
                profile.emits_middlebox_ccs = true;
            }
            if !cap.server_flight_records.is_empty() {
                profile.server_flight_records = cap.server_flight_records.clone();
            }
            profile.post_finished_nst_records = cap.post_finished_nst_records.clone();
        }

        profile
    }

    fn normalized_flight_plaintext_chunks<R: RngCore>(&self, rng: &mut R) -> (Vec<usize>, usize) {
        let fin_len = if self.cipher_suite == 0x1302 { 52 } else { 36 };
        let min_total_pt = 15 + 36 + 72 + fin_len; // >= 159..175 B
        let mut chunks: Vec<usize> = self
            .server_flight_records
            .iter()
            .copied()
            .filter(|&l| l >= 18)
            .map(|l| usize::from(l) - 17)
            .collect();
        if chunks.is_empty() {
            chunks = vec![32 - 17, 1_360 - 17, 89 - 17, (fin_len + 17) - 17];
        }
        // Apply realistic ±1 B ECDSA ASN.1 DER signature length jitter on CertificateVerify/flight
        // only when non-deterministic jitter is appropriate without collapsing small records.
        if chunks.len() >= 3 {
            let cv_idx = chunks.len() - 2;
            let jitter = (rng.next_u32() % 3) as isize - 1; // -1, 0, +1
            if jitter < 0 && chunks[cv_idx] > 8 {
                chunks[cv_idx] -= 1;
            } else if jitter > 0 && chunks[cv_idx] < MAX_TLS_RECORD_PAYLOAD - 20 {
                chunks[cv_idx] += 1;
            }
        }
        let mut sum: usize = chunks.iter().sum();
        if sum < min_total_pt {
            let deficit = min_total_pt - sum;
            // Expand largest (Certificate) record so total plaintext fits full TLS 1.3 AST.
            if let Some(max_slot) = chunks.iter_mut().max() {
                *max_slot += deficit;
            }
            sum = min_total_pt;
        }
        (chunks, sum)
    }
}

fn sanitize_sh_ext_order(exts: &[u16]) -> Vec<u16> {
    let mut out = Vec::with_capacity(2);
    for &e in exts {
        if (e == 0x002B || e == 0x0033) && !out.contains(&e) {
            out.push(e);
        }
    }
    if !out.contains(&0x002B) {
        out.push(0x002B);
    }
    if !out.contains(&0x0033) {
        out.push(0x0033);
    }
    out
}

/// Ephemeral client-side `0x11EC` (`X25519MLKEM768`) hybrid secret state (zeroized on drop).
pub struct Shell2ClientHybridSecret {
    mlkem768_dk: ml_kem_768::DecapsKey,
    x25519_sk: X25519Secret,
}

/// Compute the length-framed `BLAKE3` outer TLS 1.3 transcript digest binding the entire
/// `ClientHello` record and entire `ServerHello` record (`suite1_vectors.json` locked).
pub fn compute_shell2_outer_transcript_hash(
    client_hello_record: &[u8],
    server_hello_record: &[u8],
) -> [u8; 32] {
    let mut h = ZeroizingHasher::new_derive_key(SHELL2_OUTER_TRANSCRIPT_DOMAIN);
    h.update(&(client_hello_record.len() as u32).to_le_bytes());
    h.update(client_hello_record);
    h.update(&(server_hello_record.len() as u32).to_le_bytes());
    h.update(server_hello_record);
    *h.finalize().as_bytes()
}

fn compute_shell2_multi_transcript_hash(records: &[&[u8]]) -> [u8; 32] {
    let mut h = ZeroizingHasher::new_derive_key(SHELL2_OUTER_TRANSCRIPT_DOMAIN);
    for rec in records {
        h.update(&(rec.len() as u32).to_le_bytes());
        h.update(rec);
    }
    *h.finalize().as_bytes()
}

/// Outer RFC 8446 §5.2 `0x17` record AEAD state (`AES-128-GCM` / `AES-256-GCM` / `ChaCha20-Poly1305`).
struct Shell2RecordCipher {
    key: Box<LessSafeKey>,
    iv: [u8; 12],
    seq: u64,
}

impl Drop for Shell2RecordCipher {
    fn drop(&mut self) {
        self.iv.zeroize();
    }
}

impl Shell2RecordCipher {
    fn new(cipher_suite: u16, key_material_32: &[u8; 32], iv: [u8; 12]) -> Result<Self, WireError> {
        let unbound = match cipher_suite {
            0x1302 => UnboundKey::new(&AES_256_GCM, key_material_32),
            0x1303 => UnboundKey::new(&CHACHA20_POLY1305, key_material_32),
            _ => UnboundKey::new(&AES_128_GCM, &key_material_32[..16]),
        }
        .map_err(|_| WireError::CryptoFailure)?;
        Ok(Self {
            key: Box::new(LessSafeKey::new(unbound)),
            iv,
            seq: 0,
        })
    }

    fn next_nonce(&mut self) -> RingNonce {
        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1);
        let mut n = self.iv;
        let seq_be = seq.to_be_bytes();
        for i in 0..8 {
            n[4 + i] ^= seq_be[i];
        }
        RingNonce::assume_unique_for_key(n)
    }

    fn seal_record(
        &mut self,
        content: &[u8],
        inner_content_type: u8,
        zero_pad_len: usize,
    ) -> Result<Vec<u8>, WireError> {
        let ct_len = content
            .len()
            .checked_add(1 + zero_pad_len + 16)
            .ok_or(WireError::InvalidFrame)?;
        if ct_len > MAX_TLS_CIPHERTEXT_RECORD_PAYLOAD {
            return Err(WireError::InvalidFrame);
        }
        let hdr = [
            TLS_CONTENT_APPLICATION_DATA,
            0x03,
            0x03,
            ((ct_len >> 8) & 0xFF) as u8,
            (ct_len & 0xFF) as u8,
        ];
        let mut out = Vec::with_capacity(TLS_RECORD_HDR_LEN + ct_len);
        out.extend_from_slice(&hdr);
        out.extend_from_slice(content);
        out.push(inner_content_type);
        if zero_pad_len > 0 {
            out.resize(out.len() + zero_pad_len, 0x00);
        }
        let nonce = self.next_nonce();
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, RingAad::from(&hdr), &mut out[TLS_RECORD_HDR_LEN..])
            .map_err(|_| WireError::CryptoFailure)?;
        out.extend_from_slice(tag.as_ref());
        Ok(out)
    }

    fn seal_fatal_alert(&mut self, alert_desc: u8) -> Result<Vec<u8>, WireError> {
        self.seal_record(&[TLS_ALERT_LEVEL_FATAL, alert_desc], TLS_CONTENT_ALERT, 0)
    }

    fn open_record(&mut self, hdr: &[u8; 5], payload: &[u8]) -> Result<(u8, Vec<u8>), WireError> {
        if payload.len() < 17 {
            return Err(WireError::SilentDrop);
        }
        let mut buf = payload.to_vec();
        let nonce = self.next_nonce();
        let plain_len = self
            .key
            .open_in_place(nonce, RingAad::from(hdr), &mut buf)
            .map_err(|_| WireError::SilentDrop)?
            .len();
        buf.truncate(plain_len);
        // RFC 8446 §5.4: Strip trailing 0x00 padding bytes to recover true inner ContentType.
        while buf.last() == Some(&0x00) {
            buf.pop();
        }
        let Some(inner_type) = buf.pop() else {
            return Err(WireError::SilentDrop);
        };
        Ok((inner_type, buf))
    }
}

struct Shell2LiveKeySchedule {
    s2c_hs: Shell2RecordCipher,
    c2s_hs: Shell2RecordCipher,
    s2c_app: Shell2RecordCipher,
    c2s_app: Shell2RecordCipher,
    s2c_fin_vd: [u8; 48],
    c2s_fin_vd: [u8; 48],
    fin_vd_len: usize,
}

fn derive_live_shell2_schedule(
    knock_key: &[u8; 32],
    mlkem768_ss: &[u8; 32],
    x25519_ss: &[u8; 32],
    transcript_hash: &[u8; 32],
    cipher_suite: u16,
) -> Result<Shell2LiveKeySchedule, WireError> {
    let mut h = ZeroizingHasher::new_derive_key("morphpq.v5.shell2.live.tls13.schedule");
    h.update(knock_key);
    h.update(mlkem768_ss);
    h.update(x25519_ss);
    h.update(transcript_hash);
    h.update(&cipher_suite.to_be_bytes());
    let mut mat = Zeroizing::new([0u8; 4 * (32 + 12) + 96]); // 272 B
    h.fill_xof(mat.as_mut());

    let mut k0 = [0u8; 32];
    let mut iv0 = [0u8; 12];
    let mut k1 = [0u8; 32];
    let mut iv1 = [0u8; 12];
    let mut k2 = [0u8; 32];
    let mut iv2 = [0u8; 12];
    let mut k3 = [0u8; 32];
    let mut iv3 = [0u8; 12];
    k0.copy_from_slice(&mat[0..32]);
    iv0.copy_from_slice(&mat[32..44]);
    k1.copy_from_slice(&mat[44..76]);
    iv1.copy_from_slice(&mat[76..88]);
    k2.copy_from_slice(&mat[88..120]);
    iv2.copy_from_slice(&mat[120..132]);
    k3.copy_from_slice(&mat[132..164]);
    iv3.copy_from_slice(&mat[164..176]);
    let mut s2c_fin_vd = [0u8; 48];
    let mut c2s_fin_vd = [0u8; 48];
    s2c_fin_vd.copy_from_slice(&mat[176..224]);
    c2s_fin_vd.copy_from_slice(&mat[224..272]);

    let res = (|| -> Result<Shell2LiveKeySchedule, WireError> {
        Ok(Shell2LiveKeySchedule {
            s2c_hs: Shell2RecordCipher::new(cipher_suite, &k0, iv0)?,
            c2s_hs: Shell2RecordCipher::new(cipher_suite, &k1, iv1)?,
            s2c_app: Shell2RecordCipher::new(cipher_suite, &k2, iv2)?,
            c2s_app: Shell2RecordCipher::new(cipher_suite, &k3, iv3)?,
            s2c_fin_vd,
            c2s_fin_vd,
            fin_vd_len: if cipher_suite == 0x1302 { 48 } else { 32 },
        })
    })();
    k0.zeroize();
    iv0.zeroize();
    k1.zeroize();
    iv1.zeroize();
    k2.zeroize();
    iv2.zeroize();
    k3.zeroize();
    iv3.zeroize();
    res
}

fn build_encrypted_nst_records<R: RngCore>(
    rng: &mut R,
    s2c_app: &mut Shell2RecordCipher,
    nst_record_lens: &[u16],
) -> Result<Vec<u8>, WireError> {
    let mut out = Vec::new();
    for &target_ct_len_u16 in nst_record_lens.iter().take(4) {
        let target_ct_len = usize::from(target_ct_len_u16);
        // Minimum valid RFC 8446 §4.6.1 NewSessionTicket message:
        // 4 B hs hdr + 4 B lifetime + 4 B age_add + 1 B nonce_len(8) + 8 B nonce + 2 B ticket_len(>=16) + 16 B ticket + 2 B exts(0) = 41 B -> + 1 B type + 16 B tag = 58 B
        let clamped_ct = target_ct_len.clamp(58, 2_048);
        let msg_total = clamped_ct - 17; // excluding 1B inner_type + 16B tag
        let ticket_len = msg_total - 25;
        let hs_body_len = msg_total - 4;
        let mut nst = Vec::with_capacity(msg_total);
        nst.push(TLS_HS_NEW_SESSION_TICKET);
        nst.push(((hs_body_len >> 16) & 0xFF) as u8);
        nst.push(((hs_body_len >> 8) & 0xFF) as u8);
        nst.push((hs_body_len & 0xFF) as u8);
        nst.extend_from_slice(&7_200u32.to_be_bytes()); // ticket_lifetime = 2h
        nst.extend_from_slice(&rng.next_u32().to_be_bytes()); // ticket_age_add
        nst.push(8); // ticket_nonce len = 8
        nst.extend_from_slice(&rng.next_u64().to_be_bytes());
        push_u16_be(&mut nst, ticket_len as u16);
        let ticket_off = nst.len();
        nst.resize(ticket_off + ticket_len, 0u8);
        rng.fill_bytes(&mut nst[ticket_off..ticket_off + ticket_len]);
        push_u16_be(&mut nst, 0); // ticket extensions = empty
        debug_assert_eq!(nst.len(), msg_total);

        let rec = s2c_app.seal_record(&nst, TLS_CONTENT_HANDSHAKE, 0)?;
        debug_assert_eq!(rec.len(), TLS_RECORD_HDR_LEN + clamped_ct);
        out.extend_from_slice(&rec);
    }
    Ok(out)
}

/// Bounded RAM-only anti-replay cache for verified Shell 2 TLS 1.3 knocks.
pub struct KnockReplayCache {
    seen: HashSet<[u8; 32]>,
    fifo: VecDeque<([u8; 32], Instant)>,
    ttl: Duration,
    max_entries: usize,
}

impl Default for KnockReplayCache {
    fn default() -> Self {
        Self::new(KNOCK_REPLAY_TTL, DEFAULT_MAX_KNOCK_REPLAY)
    }
}

impl KnockReplayCache {
    pub fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            seen: HashSet::new(),
            fifo: VecDeque::new(),
            ttl,
            max_entries: max_entries.max(1),
        }
    }

    pub fn check_and_record(&mut self, client_hello_record: &[u8], now: Instant) -> bool {
        if client_hello_record.len() < 76 {
            return false;
        }
        self.purge_expired(now);
        let fp = *blake3::hash(&client_hello_record[11..76]).as_bytes();
        if self.seen.contains(&fp) {
            return false;
        }
        while self.seen.len() >= self.max_entries {
            let Some((old_fp, _)) = self.fifo.pop_front() else {
                break;
            };
            self.seen.remove(&old_fp);
        }
        self.seen.insert(fp);
        self.fifo.push_back((fp, now));
        true
    }

    pub fn purge_expired(&mut self, now: Instant) {
        while let Some(&(_, ts)) = self.fifo.front() {
            if now.saturating_duration_since(ts) >= self.ttl {
                if let Some((fp, _)) = self.fifo.pop_front() {
                    self.seen.remove(&fp);
                }
            } else {
                break;
            }
        }
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

/// Constant-time Shell 2 TLS 1.3 knock generator and verifier derived from a rotatable [`ObfsKey`].
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Tls13KnockVerifier {
    knock_key: [u8; 32],
}

impl Tls13KnockVerifier {
    pub fn with_obfs_key(obfs_key: &ObfsKey) -> Self {
        let knock_key = blake3::derive_key("morphpq.v1.shell2.knock", obfs_key.as_bytes());
        Self { knock_key }
    }

    pub fn new(bundle: &ServerPublicBundle) -> Self {
        Self::with_obfs_key(&ObfsKey::from_bundle_fallback(bundle))
    }

    pub fn build_client_hello<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        sni: &str,
        unix_secs: u64,
    ) -> Result<Vec<u8>, WireError> {
        let (record, _secret) = self.build_client_hello_with_hybrid_secret(rng, sni, unix_secs)?;
        Ok(record)
    }

    /// Build a browser-parity TLS 1.3 `ClientHello` record AND return the client's ephemeral
    /// `0x11EC` (`X25519MLKEM768`) hybrid secrets (`suite1_vectors.json` locked).
    pub fn build_client_hello_with_hybrid_secret<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        sni: &str,
        unix_secs: u64,
    ) -> Result<(Vec<u8>, Shell2ClientHybridSecret), WireError> {
        self.build_client_hello_inner(rng, sni, Some(None), unix_secs)
    }

    /// Build a live split-SNI RFC 9849 `ClientHello` (`outer_sni == public_name != inner_sni`).
    pub fn build_client_hello_split_ech_with_hybrid_secret<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        outer_sni: &str,
        custom_inner_sni: Option<&str>,
        unix_secs: u64,
    ) -> Result<(Vec<u8>, Shell2ClientHybridSecret), WireError> {
        if let Some(inner) = custom_inner_sni {
            validate_sni(inner)?;
            if inner == outer_sni {
                return Err(WireError::InvalidConfig);
            }
        }
        self.build_client_hello_inner(rng, outer_sni, Some(custom_inner_sni), unix_secs)
    }

    fn build_client_hello_inner<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        sni: &str,
        explicit_inner_sni: Option<Option<&str>>,
        unix_secs: u64,
    ) -> Result<(Vec<u8>, Shell2ClientHybridSecret), WireError> {
        validate_sni(sni)?;

        let mut client_random = [0u8; 32];
        rng.fill_bytes(&mut client_random);

        let mut knock_nonce = [0u8; 16];
        rng.fill_bytes(&mut knock_nonce);

        let mut session_id = [0u8; 32];
        session_id[..16].copy_from_slice(&knock_nonce);

        let grease_cipher = GREASE_VALUES[(rng.next_u32() as usize) % GREASE_VALUES.len()];
        let grease_group = GREASE_VALUES[(rng.next_u32() as usize) % GREASE_VALUES.len()];
        let grease_version = GREASE_VALUES[(rng.next_u32() as usize) % GREASE_VALUES.len()];
        let grease_ext_a = GREASE_VALUES[(rng.next_u32() as usize) % GREASE_VALUES.len()];
        let mut grease_ext_b = GREASE_VALUES[(rng.next_u32() as usize) % GREASE_VALUES.len()];
        if grease_ext_b == grease_ext_a {
            grease_ext_b = GREASE_VALUES[((rng.next_u32() as usize) + 1) % GREASE_VALUES.len()];
            if grease_ext_b == grease_ext_a {
                grease_ext_b = 0xFAFA;
            }
        }

        let (x25519_sk, x25519_pub) = generate_ephemeral_x25519_keypair(rng);

        let mut mid_exts: Vec<Vec<u8>> = Vec::with_capacity(16);

        // 1. server_name (0x0000)
        {
            let sni_bytes = sni.as_bytes();
            let sni_list_len = 1 + 2 + sni_bytes.len();
            let mut e = Vec::with_capacity(4 + 2 + sni_list_len);
            push_ext_header(&mut e, 0x0000, 2 + sni_list_len);
            push_u16_be(&mut e, sni_list_len as u16);
            e.push(0x00);
            push_u16_be(&mut e, sni_bytes.len() as u16);
            e.extend_from_slice(sni_bytes);
            mid_exts.push(e);
        }

        // 2. extended_master_secret (0x0017)
        {
            let mut e = Vec::with_capacity(4);
            push_ext_header(&mut e, 0x0017, 0);
            mid_exts.push(e);
        }

        // 3. renegotiation_info (0xFF01)
        {
            let mut e = Vec::with_capacity(5);
            push_ext_header(&mut e, 0xFF01, 1);
            e.push(0x00);
            mid_exts.push(e);
        }

        // 4. supported_groups (0x000A)
        {
            let mut e = Vec::with_capacity(16);
            push_ext_header(&mut e, 0x000A, 12);
            push_u16_be(&mut e, 10);
            push_u16_be(&mut e, grease_group);
            e.extend_from_slice(&[0x11, 0xEC, 0x00, 0x1D, 0x00, 0x17, 0x00, 0x18]);
            mid_exts.push(e);
        }

        // 5. ec_point_formats (0x000B)
        {
            let mut e = Vec::with_capacity(6);
            push_ext_header(&mut e, 0x000B, 2);
            e.extend_from_slice(&[0x01, 0x00]);
            mid_exts.push(e);
        }

        // 6. session_ticket (0x0023)
        {
            let mut e = Vec::with_capacity(4);
            push_ext_header(&mut e, 0x0023, 0);
            mid_exts.push(e);
        }

        // 7. ALPN (0x0010): "h2", "http/1.1"
        {
            let mut e = Vec::with_capacity(18);
            push_ext_header(&mut e, 0x0010, 14);
            e.extend_from_slice(&[0x00, 0x0C, 0x02, b'h', b'2', 0x08]);
            e.extend_from_slice(b"http/1.1");
            mid_exts.push(e);
        }

        // 8. status_request (0x0005)
        {
            let mut e = Vec::with_capacity(9);
            push_ext_header(&mut e, 0x0005, 5);
            e.extend_from_slice(&[0x01, 0x00, 0x00, 0x00, 0x00]);
            mid_exts.push(e);
        }

        // 9. signature_algorithms (0x000D)
        {
            let sig_algs: &[u8] = &[
                0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01, 0x08, 0x06,
                0x06, 0x01,
            ];
            let mut e = Vec::with_capacity(6 + sig_algs.len());
            push_ext_header(&mut e, 0x000D, 2 + sig_algs.len());
            push_u16_be(&mut e, sig_algs.len() as u16);
            e.extend_from_slice(sig_algs);
            mid_exts.push(e);
        }

        // 10. signed_certificate_timestamp (0x0012)
        {
            let mut e = Vec::with_capacity(4);
            push_ext_header(&mut e, 0x0012, 0);
            mid_exts.push(e);
        }

        // 11. compress_certificate (0x001B)
        {
            let mut e = Vec::with_capacity(7);
            push_ext_header(&mut e, 0x001B, 3);
            e.extend_from_slice(&[0x02, 0x00, 0x02]);
            mid_exts.push(e);
        }

        // 12. application_settings (0x44CD)
        {
            let mut e = Vec::with_capacity(9);
            push_ext_header(&mut e, 0x44CD, 5);
            e.extend_from_slice(&[0x00, 0x03, 0x02, b'h', b'2']);
            mid_exts.push(e);
        }

        // 13. psk_key_exchange_modes (0x002D)
        {
            let mut e = Vec::with_capacity(6);
            push_ext_header(&mut e, 0x002D, 2);
            e.extend_from_slice(&[0x01, 0x01]);
            mid_exts.push(e);
        }

        // 14. supported_versions (0x002B)
        {
            let mut e = Vec::with_capacity(11);
            push_ext_header(&mut e, 0x002B, 7);
            e.push(0x06);
            push_u16_be(&mut e, grease_version);
            e.extend_from_slice(&[0x03, 0x04, 0x03, 0x03]);
            mid_exts.push(e);
        }

        // 15. key_share (0x0033): GREASE (1 B) + X25519MLKEM768 (1,216 B)
        let (mlkem768_ek_obj, mlkem768_dk) =
            ml_kem_768::KG::try_keygen_with_rng(rng).map_err(|_| WireError::CryptoFailure)?;
        {
            let mlkem768_ek = mlkem768_ek_obj.into_bytes();
            let shares_len = 5 + (4 + SHELL2_HYBRID_CLIENT_SHARE_LEN);
            let mut e = Vec::with_capacity(4 + 2 + shares_len);
            push_ext_header(&mut e, 0x0033, 2 + shares_len);
            push_u16_be(&mut e, shares_len as u16);
            push_u16_be(&mut e, grease_group);
            push_u16_be(&mut e, 1);
            e.push(0x00);
            push_u16_be(&mut e, 0x11EC);
            push_u16_be(&mut e, SHELL2_HYBRID_CLIENT_SHARE_LEN as u16);
            e.extend_from_slice(&mlkem768_ek);
            e.extend_from_slice(&x25519_pub);
            mid_exts.push(e);
        }

        // 16. encrypted_client_hello (0xFE0D)
        {
            let ech_cfg = crate::hpke_ech::EchNodeConfig::derive_from_knock_key(&self.knock_key, sni);
            let derived_inner;
            let effective_inner = match explicit_inner_sni {
                Some(Some(custom_inner)) => custom_inner,
                Some(None) => {
                    derived_inner =
                        derive_distinct_inner_ech_sni(&self.knock_key, &client_random, sni);
                    &derived_inner
                }
                None => sni,
            };
            let e = crate::hpke_ech::build_rfc9849_client_ech_extension(
                rng,
                &ech_cfg,
                effective_inner,
                &client_random,
            )?;
            mid_exts.push(e);
        }

        for i in (1..mid_exts.len()).rev() {
            let j = (rng.next_u32() as usize) % (i + 1);
            mid_exts.swap(i, j);
        }

        let mut exts = Vec::with_capacity(512);
        push_ext_header(&mut exts, grease_ext_a, 0);
        for ext_bytes in mid_exts {
            exts.extend_from_slice(&ext_bytes);
        }
        push_ext_header(&mut exts, grease_ext_b, 1);
        exts.push(0x00);

        let mut cipher_suites = Vec::with_capacity(32);
        push_u16_be(&mut cipher_suites, grease_cipher);
        cipher_suites.extend_from_slice(&[
            0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xC0, 0x2B, 0xC0, 0x2F, 0xC0, 0x2C, 0xC0, 0x30,
            0xCC, 0xA9, 0xCC, 0xA8, 0xC0, 0x13, 0xC0, 0x14, 0x00, 0x9C, 0x00, 0x9D, 0x00, 0x2F,
            0x00, 0x35,
        ]);

        let unpadded_hs_len = 2 + 32 + 1 + 32 + 2 + cipher_suites.len() + 2 + 2 + exts.len();
        let unpadded_rec_len = 4 + unpadded_hs_len;
        if (256..512).contains(&unpadded_rec_len) {
            let pad_body_len = (512 - unpadded_rec_len).saturating_sub(4);
            push_ext_header(&mut exts, 0x0015, pad_body_len);
            exts.resize(exts.len() + pad_body_len, 0x00);
        }

        let mut ch_body = Vec::with_capacity(76 + cipher_suites.len() + exts.len());
        ch_body.extend_from_slice(&[0x03, 0x03]);
        ch_body.extend_from_slice(&client_random);
        ch_body.push(32);
        ch_body.extend_from_slice(&session_id);
        push_u16_be(&mut ch_body, cipher_suites.len() as u16);
        ch_body.extend_from_slice(&cipher_suites);
        ch_body.extend_from_slice(&[0x01, 0x00]);
        push_u16_be(&mut ch_body, exts.len() as u16);
        ch_body.extend_from_slice(&exts);

        let hs_len = ch_body.len();
        let rec_len = 4 + hs_len;
        if rec_len > MAX_TLS_RECORD_PAYLOAD {
            return Err(WireError::InvalidConfig);
        }

        let mut record = Vec::with_capacity(TLS_RECORD_HDR_LEN + rec_len);
        record.push(TLS_CONTENT_HANDSHAKE);
        record.extend_from_slice(&[0x03, 0x01]);
        push_u16_be(&mut record, rec_len as u16);
        record.push(TLS_HS_CLIENT_HELLO);
        record.push(((hs_len >> 16) & 0xFF) as u8);
        record.push(((hs_len >> 8) & 0xFF) as u8);
        record.push((hs_len & 0xFF) as u8);
        record.extend_from_slice(&ch_body);

        let bucket = unix_secs / KNOCK_BUCKET_SECS;
        let knock_tag = self.compute_knock_tag(bucket, &record);
        record[60..76].copy_from_slice(&knock_tag);

        Ok((
            record,
            Shell2ClientHybridSecret {
                mlkem768_dk,
                x25519_sk,
            },
        ))
    }

    /// Build RFC 8446 §4.1.2 `ClientHello2` in response to an origin-calibrated `HelloRetryRequest (0x001D)`,
    /// preserving `client_random`, `session_id[0..16]`, cipher suites, and extension order while replacing
    /// `0x0033` `key_share` with `[0x001D (32 B X25519)]` and re-authenticating `knock_tag`.
    fn build_client_hello2_after_hrr<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        ch1_record: &[u8],
        sni: &str,
        unix_secs: u64,
    ) -> Result<(Vec<u8>, X25519Secret), WireError> {
        let (x25519_sk2, x25519_pk2) = generate_ephemeral_x25519_keypair(rng);
        if ch1_record.len() < 80 {
            return Err(WireError::InvalidFrame);
        }
        let mut off = 76usize;
        let cs_len = u16::from_be_bytes([ch1_record[off], ch1_record[off + 1]]) as usize;
        off = off
            .checked_add(2 + cs_len)
            .ok_or(WireError::InvalidFrame)?;
        let comp_len = *ch1_record.get(off).ok_or(WireError::InvalidFrame)? as usize;
        off = off
            .checked_add(1 + comp_len)
            .ok_or(WireError::InvalidFrame)?;
        if off + 2 > ch1_record.len() {
            return Err(WireError::InvalidFrame);
        }
        let exts_len = u16::from_be_bytes([ch1_record[off], ch1_record[off + 1]]) as usize;
        let exts_start = off + 2;
        if exts_start + exts_len != ch1_record.len() {
            return Err(WireError::InvalidFrame);
        }

        let mut client_random = [0u8; 32];
        client_random.copy_from_slice(&ch1_record[11..43]);

        let mut new_exts = Vec::with_capacity(512);
        let mut p = exts_start;
        while p + 4 <= ch1_record.len() {
            let etype = u16::from_be_bytes([ch1_record[p], ch1_record[p + 1]]);
            let elen = u16::from_be_bytes([ch1_record[p + 2], ch1_record[p + 3]]) as usize;
            p += 4;
            let e_end = p.checked_add(elen).ok_or(WireError::InvalidFrame)?;
            if e_end > ch1_record.len() {
                return Err(WireError::InvalidFrame);
            }
            if etype == 0x0015 {
                // Recompute RFC 7685 512B padding after replacing key_share.
            } else if etype == 0x0033 {
                // Replace [GREASE, 0x11EC] with requested [0x001D (32 B)].
                push_ext_header(&mut new_exts, 0x0033, 2 + 4 + 32);
                push_u16_be(&mut new_exts, 36);
                push_u16_be(&mut new_exts, 0x001D);
                push_u16_be(&mut new_exts, 32);
                new_exts.extend_from_slice(&x25519_pk2);
            } else if etype == crate::hpke_ech::ECH_EXTENSION_TYPE {
                let ech_cfg =
                    crate::hpke_ech::EchNodeConfig::derive_from_knock_key(&self.knock_key, sni);
                let inner_sni =
                    derive_distinct_inner_ech_sni(&self.knock_key, &client_random, sni);
                let ech_ext = crate::hpke_ech::build_rfc9849_client_ech_extension(
                    rng,
                    &ech_cfg,
                    &inner_sni,
                    &client_random,
                )?;
                new_exts.extend_from_slice(&ech_ext);
            } else {
                push_ext_header(&mut new_exts, etype, elen);
                new_exts.extend_from_slice(&ch1_record[p..e_end]);
            }
            p = e_end;
        }

        let prefix_body = &ch1_record[9..off]; // legacy_ver..compression
        let unpadded_rec_len = 4 + prefix_body.len() + 2 + new_exts.len();
        if unpadded_rec_len < 512 {
            let pad_body_len = (512 - unpadded_rec_len).saturating_sub(4);
            push_ext_header(&mut new_exts, 0x0015, pad_body_len);
            new_exts.resize(new_exts.len() + pad_body_len, 0x00);
        }

        let hs_len = prefix_body.len() + 2 + new_exts.len();
        let rec_len = 4 + hs_len;
        let mut rec = Vec::with_capacity(TLS_RECORD_HDR_LEN + rec_len);
        rec.push(TLS_CONTENT_HANDSHAKE);
        rec.extend_from_slice(&[0x03, 0x03]); // ClientHello2 uses 0x0303 record version
        push_u16_be(&mut rec, rec_len as u16);
        rec.push(TLS_HS_CLIENT_HELLO);
        rec.push(((hs_len >> 16) & 0xFF) as u8);
        rec.push(((hs_len >> 8) & 0xFF) as u8);
        rec.push((hs_len & 0xFF) as u8);
        rec.extend_from_slice(prefix_body);
        push_u16_be(&mut rec, new_exts.len() as u16);
        rec.extend_from_slice(&new_exts);

        let bucket = unix_secs / KNOCK_BUCKET_SECS;
        let knock_tag = self.compute_knock_tag(bucket, &rec);
        rec[60..76].copy_from_slice(&knock_tag);
        Ok((rec, x25519_sk2))
    }

    pub fn verify_client_hello(&self, record: &[u8]) -> Option<[u8; 32]> {
        self.verify_client_hello_at(record, current_unix_secs())
    }

    pub fn verify_client_hello_at(&self, record: &[u8], unix_secs: u64) -> Option<[u8; 32]> {
        if record.len() < TLS_RECORD_HDR_LEN + MIN_CLIENT_HELLO_RECORD_BODY {
            return None;
        }
        if record[0] != TLS_CONTENT_HANDSHAKE
            || record[1] != 0x03
            || !(record[2] == 0x01 || record[2] == 0x03)
        {
            return None;
        }
        let rec_len = u16::from_be_bytes([record[3], record[4]]) as usize;
        if !(MIN_CLIENT_HELLO_RECORD_BODY..=MAX_TLS_RECORD_PAYLOAD).contains(&rec_len)
            || record.len() < TLS_RECORD_HDR_LEN + rec_len
        {
            return None;
        }
        if record[5] != TLS_HS_CLIENT_HELLO {
            return None;
        }
        let hs_len =
            ((record[6] as usize) << 16) | ((record[7] as usize) << 8) | (record[8] as usize);
        if hs_len + 4 != rec_len {
            return None;
        }
        if record[9] != 0x03 || record[10] != 0x03 || record[43] != 32 {
            return None;
        }

        let end = TLS_RECORD_HDR_LEN + rec_len;
        let full_record = &record[..end];
        let received_tag = &full_record[60..76];

        let bucket = unix_secs / KNOCK_BUCKET_SECS;
        let mut matched = Choice::from(0u8);
        for delta in [-1i64, 0i64, 1i64] {
            let candidate_bucket = bucket.saturating_add_signed(delta);
            let expected = self.compute_knock_tag(candidate_bucket, full_record);
            matched |= expected.ct_eq(received_tag);
        }

        if bool::from(matched) {
            let mut sid = [0u8; 32];
            sid.copy_from_slice(&full_record[44..76]);
            Some(sid)
        } else {
            None
        }
    }

    /// Derive outer Shell 2 TLS 1.3 flight AEAD keys (`suite1_vectors.json` locked).
    #[allow(clippy::type_complexity)]
    pub fn derive_x25519_mlkem768_flight_keys(
        &self,
        mlkem768_ss: &[u8; 32],
        x25519_ss: &[u8; 32],
        outer_transcript_hash: &[u8; 32],
    ) -> (Zeroizing<[u8; 32]>, [u8; 24], Zeroizing<[u8; 32]>, [u8; 24]) {
        let mut h = ZeroizingHasher::new_derive_key(SHELL2_HYBRID_FLIGHT_DOMAIN);
        h.update(&self.knock_key);
        h.update(mlkem768_ss);
        h.update(x25519_ss);
        h.update(outer_transcript_hash);
        let mut out = Zeroizing::new([0u8; 112]);
        h.fill_xof(out.as_mut());
        let mut s2c_key = Zeroizing::new([0u8; 32]);
        let mut s2c_nonce = [0u8; 24];
        let mut c2s_key = Zeroizing::new([0u8; 32]);
        let mut c2s_nonce = [0u8; 24];
        s2c_key.copy_from_slice(&out[0..32]);
        s2c_nonce.copy_from_slice(&out[32..56]);
        c2s_key.copy_from_slice(&out[56..88]);
        c2s_nonce.copy_from_slice(&out[88..112]);
        (s2c_key, s2c_nonce, c2s_key, c2s_nonce)
    }

    /// Compute RFC 9849 §7.1 8-byte `ech accept confirmation` over `(ClientHello, ServerHello_zeroed_24_32)`.
    pub fn compute_ech_accept_confirmation(
        &self,
        client_hello_record: &[u8],
        sh_record_zeroed_tail: &[u8],
    ) -> [u8; 8] {
        self.compute_ech_accept_confirmation_multi(&[client_hello_record], sh_record_zeroed_tail)
    }

    fn compute_ech_accept_confirmation_multi(
        &self,
        prior_records: &[&[u8]],
        sh_record_zeroed_tail: &[u8],
    ) -> [u8; 8] {
        let last_ch = prior_records.last().copied().unwrap_or(&[]);
        let client_random = if last_ch.len() >= 43 {
            &last_ch[11..43]
        } else {
            &[0u8; 32]
        };
        let mut tr_ctx = ring::digest::Context::new(&SHA256);
        for rec in prior_records {
            tr_ctx.update(rec);
        }
        tr_ctx.update(sh_record_zeroed_tail);
        let tr_digest = tr_ctx.finish();

        let prk_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, client_random);
        let prk = ring::hmac::sign(&prk_key, &self.knock_key);
        let expand_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, prk.as_ref());
        let label = b"tls13 ech accept confirmation";
        let mut hkdf_label = Vec::with_capacity(2 + 1 + label.len() + 1 + 32 + 1);
        hkdf_label.extend_from_slice(&8u16.to_be_bytes());
        hkdf_label.push(label.len() as u8);
        hkdf_label.extend_from_slice(label);
        hkdf_label.push(32u8);
        hkdf_label.extend_from_slice(tr_digest.as_ref());
        hkdf_label.push(0x01);
        let okm = ring::hmac::sign(&expand_key, &hkdf_label);
        let mut conf = [0u8; 8];
        conf.copy_from_slice(&okm.as_ref()[..8]);
        if &conf[..7] == b"DOWNGRD" {
            conf[0] ^= 0x01;
        }
        conf
    }

    fn compute_knock_tag(&self, time_bucket: u64, full_record: &[u8]) -> [u8; 16] {
        let mut hasher = ZeroizingHasher::new_keyed(&self.knock_key);
        hasher.update(b"morphpq.v1.shell2.knock.full");
        hasher.update(&time_bucket.to_le_bytes());
        hasher.update(&full_record[..60]);
        hasher.update(&[0u8; 16]);
        hasher.update(&full_record[76..]);
        let digest = hasher.finalize();
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&digest.as_bytes()[..16]);
        tag
    }
}

pub fn build_tls13_client_hello_with_obfs<R: RngCore + CryptoRng>(
    rng: &mut R,
    obfs_key: &ObfsKey,
    sni: &str,
) -> Result<Vec<u8>, WireError> {
    Tls13KnockVerifier::with_obfs_key(obfs_key).build_client_hello(rng, sni, current_unix_secs())
}

pub fn build_tls13_client_hello<R: RngCore + CryptoRng>(
    rng: &mut R,
    bundle: &ServerPublicBundle,
    sni: &str,
) -> Result<Vec<u8>, WireError> {
    Tls13KnockVerifier::new(bundle).build_client_hello(rng, sni, current_unix_secs())
}

/// Deterministic test-vector helper (`suite1_vectors.json` locked).
pub fn build_tls13_server_hello_flight<R: RngCore + CryptoRng>(
    rng: &mut R,
    echoed_session_id: &[u8; 32],
) -> Vec<u8> {
    let mut server_random = [0u8; 32];
    rng.fill_bytes(&mut server_random);
    if &server_random[24..31] == b"DOWNGRD" {
        server_random[24] ^= 0x55;
    }
    let (_server_x25519_sk, x25519_pub) = generate_ephemeral_x25519_keypair(rng);
    let mut synthetic_ct = [0u8; SHELL2_MLKEM768_CT_LEN];
    rng.fill_bytes(&mut synthetic_ct);

    let mut exts = Vec::with_capacity(1136);
    push_ext_header(&mut exts, 0x002B, 2);
    exts.extend_from_slice(&[0x03, 0x04]);
    push_ext_header(&mut exts, 0x0033, 4 + SHELL2_HYBRID_SERVER_SHARE_LEN);
    push_u16_be(&mut exts, 0x11EC);
    push_u16_be(&mut exts, SHELL2_HYBRID_SERVER_SHARE_LEN as u16);
    exts.extend_from_slice(&synthetic_ct);
    exts.extend_from_slice(&x25519_pub);

    let mut sh_body = Vec::with_capacity(76 + exts.len());
    sh_body.extend_from_slice(&[0x03, 0x03]);
    sh_body.extend_from_slice(&server_random);
    sh_body.push(32);
    sh_body.extend_from_slice(echoed_session_id);
    sh_body.extend_from_slice(&[0x13, 0x01]);
    sh_body.push(0x00);
    push_u16_be(&mut sh_body, exts.len() as u16);
    sh_body.extend_from_slice(&exts);

    let hs_len = sh_body.len();
    let rec_len = 4 + hs_len;
    let mut sh_record = Vec::with_capacity(TLS_RECORD_HDR_LEN + rec_len);
    sh_record.push(TLS_CONTENT_HANDSHAKE);
    sh_record.extend_from_slice(&[0x03, 0x03]);
    push_u16_be(&mut sh_record, rec_len as u16);
    sh_record.push(TLS_HS_SERVER_HELLO);
    sh_record.push(((hs_len >> 16) & 0xFF) as u8);
    sh_record.push(((hs_len >> 8) & 0xFF) as u8);
    sh_record.push((hs_len & 0xFF) as u8);
    sh_record.extend_from_slice(&sh_body);

    let enc_hs_span = SERVER_ENC_HANDSHAKE_MAX_LEN - SERVER_ENC_HANDSHAKE_MIN_LEN + 1;
    let enc_hs_len = SERVER_ENC_HANDSHAKE_MIN_LEN + ((rng.next_u32() as usize) % enc_hs_span);
    let mut ct = vec![0u8; enc_hs_len];
    rng.fill_bytes(&mut ct);

    let mut flight =
        Vec::with_capacity(sh_record.len() + 6 + TLS_RECORD_HDR_LEN + ct.len());
    flight.extend_from_slice(&sh_record);
    flight.extend_from_slice(&[TLS_CONTENT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01]);
    flight.push(TLS_CONTENT_APPLICATION_DATA);
    flight.extend_from_slice(&[0x03, 0x03]);
    push_u16_be(&mut flight, ct.len() as u16);
    flight.extend_from_slice(&ct);
    flight
}

fn build_hrr_record(echoed_session_id: &[u8; 32], profile: &DecoyTlsProfile) -> Vec<u8> {
    let mut exts = Vec::with_capacity(16);
    for &etype in &sanitize_sh_ext_order(&profile.hrr_ext_order) {
        if etype == 0x002B {
            push_ext_header(&mut exts, 0x002B, 2);
            exts.extend_from_slice(&[0x03, 0x04]);
        } else if etype == 0x0033 {
            push_ext_header(&mut exts, 0x0033, 2);
            push_u16_be(&mut exts, 0x001D);
        }
    }
    let cs = if matches!(profile.cipher_suite, 0x1301..=0x1303) {
        profile.cipher_suite
    } else {
        0x1301
    };
    let mut body = Vec::with_capacity(76 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&TLS13_HRR_RANDOM);
    body.push(32);
    body.extend_from_slice(echoed_session_id);
    push_u16_be(&mut body, cs);
    body.push(0x00);
    push_u16_be(&mut body, exts.len() as u16);
    body.extend_from_slice(&exts);

    let hs_len = body.len();
    let rec_len = 4 + hs_len;
    let mut rec = Vec::with_capacity(TLS_RECORD_HDR_LEN + rec_len);
    rec.push(TLS_CONTENT_HANDSHAKE);
    rec.extend_from_slice(&[0x03, 0x03]);
    push_u16_be(&mut rec, rec_len as u16);
    rec.push(TLS_HS_SERVER_HELLO);
    rec.push(((hs_len >> 16) & 0xFF) as u8);
    rec.push(((hs_len >> 8) & 0xFF) as u8);
    rec.push((hs_len & 0xFF) as u8);
    rec.extend_from_slice(&body);
    rec
}

struct PendingServerClientFin {
    c2s_hs: Shell2RecordCipher,
    expected_fin_vd: [u8; 48],
    fin_vd_len: usize,
    pending_nst_wire: Vec<u8>,
}

enum ServerKeyExchangeInput<'a> {
    Hybrid {
        client_mlkem_ek: &'a ml_kem_768::EncapsKey,
        client_x25519_pk: &'a [u8; 32],
    },
    ClassicalX25519 {
        client_x25519_pk: &'a [u8; 32],
    },
}

fn build_calibrated_server_hello_and_flight<R: RngCore + CryptoRng>(
    rng: &mut R,
    verifier: &Tls13KnockVerifier,
    prior_records: &[&[u8]],
    echoed_session_id: &[u8; 32],
    profile: &DecoyTlsProfile,
    kx: ServerKeyExchangeInput<'_>,
) -> Result<(Vec<u8>, PendingServerClientFin, Shell2RecordCipher, Shell2RecordCipher), WireError> {
    let cipher_suite = if matches!(profile.cipher_suite, 0x1301..=0x1303) {
        profile.cipher_suite
    } else {
        0x1301
    };
    let mut server_random = [0u8; 32];
    rng.fill_bytes(&mut server_random);
    let (server_x25519_sk, server_x25519_pub) = generate_ephemeral_x25519_keypair(rng);

    let (key_share_ext_body, mlkem_ss, dh_ss) = match kx {
        ServerKeyExchangeInput::Hybrid {
            client_mlkem_ek,
            client_x25519_pk,
        } => {
            let (ss, ct) = client_mlkem_ek
                .try_encaps_with_rng(rng)
                .map_err(|_| WireError::CryptoFailure)?;
            let raw_dh = server_x25519_sk.diffie_hellman(&X25519Public::from(*client_x25519_pk));
            if !raw_dh.was_contributory() {
                return Err(WireError::SilentDrop);
            }
            let ct_bytes = ct.into_bytes();
            let mut ks = Vec::with_capacity(4 + SHELL2_HYBRID_SERVER_SHARE_LEN);
            push_u16_be(&mut ks, 0x11EC);
            push_u16_be(&mut ks, SHELL2_HYBRID_SERVER_SHARE_LEN as u16);
            ks.extend_from_slice(&ct_bytes);
            ks.extend_from_slice(&server_x25519_pub);
            (
                ks,
                Zeroizing::new(ss.into_bytes()),
                Zeroizing::new(*raw_dh.as_bytes()),
            )
        }
        ServerKeyExchangeInput::ClassicalX25519 { client_x25519_pk } => {
            let raw_dh = server_x25519_sk.diffie_hellman(&X25519Public::from(*client_x25519_pk));
            if !raw_dh.was_contributory() {
                return Err(WireError::SilentDrop);
            }
            let mut ks = Vec::with_capacity(4 + 32);
            push_u16_be(&mut ks, 0x001D);
            push_u16_be(&mut ks, 32);
            ks.extend_from_slice(&server_x25519_pub);
            (
                ks,
                Zeroizing::new([0u8; 32]),
                Zeroizing::new(*raw_dh.as_bytes()),
            )
        }
    };

    let mut exts = Vec::with_capacity(10 + key_share_ext_body.len());
    for &etype in &sanitize_sh_ext_order(&profile.sh_ext_order) {
        if etype == 0x002B {
            push_ext_header(&mut exts, 0x002B, 2);
            exts.extend_from_slice(&[0x03, 0x04]);
        } else if etype == 0x0033 {
            push_ext_header(&mut exts, 0x0033, key_share_ext_body.len());
            exts.extend_from_slice(&key_share_ext_body);
        }
    }

    let mut sh_body = Vec::with_capacity(76 + exts.len());
    sh_body.extend_from_slice(&[0x03, 0x03]);
    sh_body.extend_from_slice(&server_random);
    sh_body.push(32);
    sh_body.extend_from_slice(echoed_session_id);
    push_u16_be(&mut sh_body, cipher_suite);
    sh_body.push(0x00);
    push_u16_be(&mut sh_body, exts.len() as u16);
    sh_body.extend_from_slice(&exts);

    let hs_len = sh_body.len();
    let rec_len = 4 + hs_len;
    let mut sh_record = Vec::with_capacity(TLS_RECORD_HDR_LEN + rec_len);
    sh_record.push(TLS_CONTENT_HANDSHAKE);
    sh_record.extend_from_slice(&[0x03, 0x03]);
    push_u16_be(&mut sh_record, rec_len as u16);
    sh_record.push(TLS_HS_SERVER_HELLO);
    sh_record.push(((hs_len >> 16) & 0xFF) as u8);
    sh_record.push(((hs_len >> 8) & 0xFF) as u8);
    sh_record.push((hs_len & 0xFF) as u8);
    sh_record.extend_from_slice(&sh_body);

    sh_record[35..43].fill(0);
    let accept_conf = verifier.compute_ech_accept_confirmation_multi(prior_records, &sh_record);
    sh_record[35..43].copy_from_slice(&accept_conf);

    let mut all_recs: Vec<&[u8]> = Vec::with_capacity(prior_records.len() + 1);
    all_recs.extend_from_slice(prior_records);
    all_recs.push(&sh_record);
    let transcript_hash = compute_shell2_multi_transcript_hash(&all_recs);

    let mut sched = derive_live_shell2_schedule(
        &verifier.knock_key,
        &mlkem_ss,
        &dh_ss,
        &transcript_hash,
        cipher_suite,
    )?;

    let (chunk_pt_lens, total_pt_len) = profile.normalized_flight_plaintext_chunks(rng);
    let fin_msg_len = 4 + sched.fin_vd_len;
    let ee_msg: [u8; 15] = [
        0x08, 0x00, 0x00, 0x0B, 0x00, 0x09, 0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2',
    ];
    let cert_body_len = total_pt_len - 15 - 4 - 72 - fin_msg_len;
    let mut inner_hs_stream = vec![0u8; total_pt_len];
    inner_hs_stream[..15].copy_from_slice(&ee_msg);
    let mut pos = 15usize;
    inner_hs_stream[pos] = 0x0B;
    inner_hs_stream[pos + 1] = ((cert_body_len >> 16) & 0xFF) as u8;
    inner_hs_stream[pos + 2] = ((cert_body_len >> 8) & 0xFF) as u8;
    inner_hs_stream[pos + 3] = (cert_body_len & 0xFF) as u8;
    pos += 4;
    rng.fill_bytes(&mut inner_hs_stream[pos..pos + cert_body_len]);
    pos += cert_body_len;
    inner_hs_stream[pos..pos + 8]
        .copy_from_slice(&[0x0F, 0x00, 0x00, 0x44, 0x04, 0x03, 0x00, 0x40]);
    rng.fill_bytes(&mut inner_hs_stream[pos + 8..pos + 72]);
    pos += 72;
    let fin_hdr = if sched.fin_vd_len == 48 {
        SHELL2_CLIENT_FIN_HDR_SHA384
    } else {
        SHELL2_CLIENT_FIN_HDR_SHA256
    };
    inner_hs_stream[pos..pos + 4].copy_from_slice(&fin_hdr);
    inner_hs_stream[pos + 4..pos + 4 + sched.fin_vd_len]
        .copy_from_slice(&sched.s2c_fin_vd[..sched.fin_vd_len]);
    pos += 4 + sched.fin_vd_len;
    debug_assert_eq!(pos, total_pt_len);

    let mut flight = Vec::with_capacity(sh_record.len() + 6 + total_pt_len + chunk_pt_lens.len() * 22);
    flight.extend_from_slice(&sh_record);
    if profile.emits_middlebox_ccs {
        flight.extend_from_slice(&[TLS_CONTENT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01]);
    }
    let mut cursor = 0usize;
    for clen in chunk_pt_lens {
        let rec = sched.s2c_hs.seal_record(
            &inner_hs_stream[cursor..cursor + clen],
            TLS_CONTENT_HANDSHAKE,
            0,
        )?;
        flight.extend_from_slice(&rec);
        cursor += clen;
    }
    debug_assert_eq!(cursor, total_pt_len);

    let pending_nst_wire =
        build_encrypted_nst_records(rng, &mut sched.s2c_app, &profile.post_finished_nst_records)?;

    let pending_fin = PendingServerClientFin {
        c2s_hs: sched.c2s_hs,
        expected_fin_vd: sched.c2s_fin_vd,
        fin_vd_len: sched.fin_vd_len,
        pending_nst_wire,
    };
    Ok((flight, pending_fin, sched.s2c_app, sched.c2s_app))
}

/// Wrap a raw MorphPQ binary frame inside a TLS 1.3 Application Data record (`0x17 0x03 0x03 <len>`).
pub fn encode_tls_app_data(frame: &[u8]) -> Result<Vec<u8>, WireError> {
    if frame.is_empty() || frame.len() > MAX_TLS_RECORD_PAYLOAD {
        return Err(WireError::InvalidFrame);
    }
    let mut rec = Vec::with_capacity(TLS_RECORD_HDR_LEN + frame.len());
    rec.push(TLS_CONTENT_APPLICATION_DATA);
    rec.extend_from_slice(&[0x03, 0x03]);
    push_u16_be(&mut rec, frame.len() as u16);
    rec.extend_from_slice(frame);
    Ok(rec)
}

/// Validate and unwrap a single TLS 1.3 Application Data record (`SilentDrop` on malformed header/length).
pub fn decode_tls_app_data(record: &[u8]) -> Result<&[u8], WireError> {
    if record.len() < TLS_RECORD_HDR_LEN + 1 {
        return Err(WireError::SilentDrop);
    }
    if record[0] != TLS_CONTENT_APPLICATION_DATA || record[1] != 0x03 || record[2] != 0x03 {
        return Err(WireError::SilentDrop);
    }
    let declared_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if declared_len == 0
        || declared_len > MAX_TLS_RECORD_PAYLOAD
        || declared_len != record.len() - TLS_RECORD_HDR_LEN
    {
        return Err(WireError::SilentDrop);
    }
    Ok(&record[TLS_RECORD_HDR_LEN..])
}

fn sample_pad_seed() -> Zeroizing<[u8; 32]> {
    let mut seed = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *seed);
    seed
}

/// Framed Shell 2 stream carrying MorphPQ frames inside outer-AEAD TLS 1.3 `0x17` Application Data records.
pub struct Tls13FrameStream<S> {
    stream: S,
    pending: Vec<u8>,
    pending_pos: usize,
    pending_client_fin: Option<Box<PendingServerClientFin>>,
    tx_cipher: Option<Box<Shell2RecordCipher>>,
    rx_cipher: Option<Box<Shell2RecordCipher>>,
    pad_records: bool,
    pad_seed: Zeroizing<[u8; 32]>,
    pad_seq: u64,
    nst_absorbed: u8,
    fatal_sent: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Tls13FrameStream<S> {
    /// Construct a raw `Tls13FrameStream` (unit-test framing helper without outer handshake keys).
    pub fn new(stream: S, pending: Vec<u8>) -> Self {
        Self {
            stream,
            pending,
            pending_pos: 0,
            pending_client_fin: None,
            tx_cipher: None,
            rx_cipher: None,
            pad_records: false,
            pad_seed: sample_pad_seed(),
            pad_seq: 0,
            nst_absorbed: 0,
            fatal_sent: false,
        }
    }

    fn new_server_established(
        stream: S,
        pending: Vec<u8>,
        pending_fin: PendingServerClientFin,
        s2c_app: Shell2RecordCipher,
        c2s_app: Shell2RecordCipher,
    ) -> Self {
        Self {
            stream,
            pending,
            pending_pos: 0,
            pending_client_fin: Some(Box::new(pending_fin)),
            tx_cipher: Some(Box::new(s2c_app)),
            rx_cipher: Some(Box::new(c2s_app)),
            pad_records: true,
            pad_seed: sample_pad_seed(),
            pad_seq: 0,
            nst_absorbed: 0,
            fatal_sent: false,
        }
    }

    /// Perform the client-side Shell 2 TLS 1.3 knock + calibrated `0x11EC` or `HRR (0x001D)` handshake,
    /// reassembling multi-record `[L_1..L_k]` server handshake flights, transmitting `53 B` / `69 B`
    /// authenticated `Client Finished`, and upgrading to outer `ring::aead` application records.
    pub async fn client_handshake_with_obfs(
        mut stream: S,
        obfs_key: &ObfsKey,
        sni: &str,
    ) -> Result<Self, WireError> {
        let verifier = Tls13KnockVerifier::with_obfs_key(obfs_key);
        let now_secs = current_unix_secs();
        let (ch1, hybrid_secret) = verifier.build_client_hello_split_ech_with_hybrid_secret(
            &mut OsRng,
            sni,
            None,
            now_secs,
        )?;
        let mut expected_sid = [0u8; 32];
        expected_sid.copy_from_slice(&ch1[44..76]);

        stream.write_all(&ch1).await?;
        stream.flush().await?;

        let first_sh_rec = read_handshake_record(&mut stream, false).await?;
        let first_sh_buf = &first_sh_rec[TLS_RECORD_HDR_LEN..];
        validate_server_hello_prefix(first_sh_buf, &expected_sid)?;

        let (transcript_hash, cipher_suite, mlkem_ss, dh_ss) =
            if first_sh_buf[6..38] == TLS13_HRR_RANDOM {
                // Calibrated decoy mode: Server sent RFC 8446 §4.1.4 HelloRetryRequest (0x001D)!
                let hrr_cs = u16::from_be_bytes([first_sh_buf[71], first_sh_buf[72]]);
                if !matches!(hrr_cs, 0x1301..=0x1303)
                    || extract_hrr_selected_group(first_sh_buf) != Some(0x001D)
                {
                    return Err(WireError::SilentDrop);
                }

                let (ch2, x25519_sk2) =
                    verifier.build_client_hello2_after_hrr(&mut OsRng, &ch1, sni, now_secs)?;
                expected_sid.copy_from_slice(&ch2[44..76]);
                let mut ch2_flight = Vec::with_capacity(6 + ch2.len());
                ch2_flight.extend_from_slice(&[
                    TLS_CONTENT_CHANGE_CIPHER_SPEC,
                    0x03,
                    0x03,
                    0x00,
                    0x01,
                    0x01,
                ]);
                ch2_flight.extend_from_slice(&ch2);
                stream.write_all(&ch2_flight).await?;
                stream.flush().await?;

                let sh_rec = read_handshake_record(&mut stream, true).await?;
                let sh_buf = &sh_rec[TLS_RECORD_HDR_LEN..];
                validate_server_hello_prefix(sh_buf, &expected_sid)?;
                if sh_buf[6..38] == TLS13_HRR_RANDOM || &sh_buf[30..37] == b"DOWNGRD" {
                    return Err(WireError::SilentDrop);
                }
                let cs = u16::from_be_bytes([sh_buf[71], sh_buf[72]]);
                if cs != hrr_cs {
                    return Err(WireError::SilentDrop);
                }
                let server_x25519_pk =
                    extract_server_hello_x25519_key_share(sh_buf).ok_or(WireError::SilentDrop)?;

                let mut sh_zeroed = sh_rec.clone();
                sh_zeroed[35..43].fill(0);
                let expected_accept = verifier.compute_ech_accept_confirmation_multi(
                    &[&ch1, &first_sh_rec, &ch2],
                    &sh_zeroed,
                );
                if sh_rec[35..43].ct_eq(&expected_accept).unwrap_u8() != 1 {
                    return Err(WireError::SilentDrop);
                }

                let raw_dh = x25519_sk2.diffie_hellman(&X25519Public::from(server_x25519_pk));
                if !raw_dh.was_contributory() {
                    return Err(WireError::SilentDrop);
                }
                let th = compute_shell2_multi_transcript_hash(&[&ch1, &first_sh_rec, &ch2, &sh_rec]);
                (
                    th,
                    cs,
                    Zeroizing::new([0u8; 32]),
                    Zeroizing::new(*raw_dh.as_bytes()),
                )
            } else {
                if &first_sh_buf[30..37] == b"DOWNGRD" {
                    return Err(WireError::SilentDrop);
                }
                let cs = u16::from_be_bytes([first_sh_buf[71], first_sh_buf[72]]);
                if !matches!(cs, 0x1301..=0x1303) {
                    return Err(WireError::SilentDrop);
                }

                let mut sh_zeroed = first_sh_rec.clone();
                sh_zeroed[35..43].fill(0);
                let expected_accept =
                    verifier.compute_ech_accept_confirmation(&ch1, &sh_zeroed);
                if first_sh_rec[35..43].ct_eq(&expected_accept).unwrap_u8() != 1 {
                    return Err(WireError::SilentDrop);
                }

                let (mlkem_ss, dh_ss) = if let Some((ct_bytes, srv_pk)) =
                    extract_server_hello_hybrid_key_share(first_sh_buf)
                {
                    let ct = ml_kem_768::CipherText::try_from_bytes(ct_bytes)
                        .map_err(|_| WireError::SilentDrop)?;
                    let mss = Zeroizing::new(
                        hybrid_secret
                            .mlkem768_dk
                            .try_decaps(&ct)
                            .map_err(|_| WireError::SilentDrop)?
                            .into_bytes(),
                    );
                    let raw_dh = hybrid_secret
                        .x25519_sk
                        .diffie_hellman(&X25519Public::from(srv_pk));
                    if !raw_dh.was_contributory() {
                        return Err(WireError::SilentDrop);
                    }
                    (mss, Zeroizing::new(*raw_dh.as_bytes()))
                } else if let Some(srv_pk) = extract_server_hello_x25519_key_share(first_sh_buf) {
                    let raw_dh = hybrid_secret
                        .x25519_sk
                        .diffie_hellman(&X25519Public::from(srv_pk));
                    if !raw_dh.was_contributory() {
                        return Err(WireError::SilentDrop);
                    }
                    (
                        Zeroizing::new([0u8; 32]),
                        Zeroizing::new(*raw_dh.as_bytes()),
                    )
                } else {
                    return Err(WireError::SilentDrop);
                };

                let th = compute_shell2_outer_transcript_hash(&ch1, &first_sh_rec);
                (th, cs, mlkem_ss, dh_ss)
            };

        let mut sched = derive_live_shell2_schedule(
            &verifier.knock_key,
            &mlkem_ss,
            &dh_ss,
            &transcript_hash,
            cipher_suite,
        )?;

        // Reassemble 1..=12 encrypted `0x17` server handshake records (`[L_1..L_k]`), skipping middlebox CCS.
        let mut hs_plain = Vec::with_capacity(2_048);
        let mut records_read = 0usize;
        loop {
            if records_read >= 12 || hs_plain.len() > 32_768 {
                return Err(WireError::SilentDrop);
            }
            let mut rec_hdr = [0u8; TLS_RECORD_HDR_LEN];
            stream.read_exact(&mut rec_hdr).await?;
            if rec_hdr[0] == TLS_CONTENT_CHANGE_CIPHER_SPEC
                && rec_hdr[1] == 0x03
                && rec_hdr[2] == 0x03
                && u16::from_be_bytes([rec_hdr[3], rec_hdr[4]]) == 1
            {
                let mut ccs_b = [0u8; 1];
                stream.read_exact(&mut ccs_b).await?;
                continue;
            }
            if rec_hdr[0] != TLS_CONTENT_APPLICATION_DATA
                || rec_hdr[1] != 0x03
                || rec_hdr[2] != 0x03
            {
                return Err(WireError::SilentDrop);
            }
            let rlen = u16::from_be_bytes([rec_hdr[3], rec_hdr[4]]) as usize;
            if !(18..=MAX_TLS_CIPHERTEXT_RECORD_PAYLOAD).contains(&rlen) {
                return Err(WireError::SilentDrop);
            }
            let mut rbody = vec![0u8; rlen];
            stream.read_exact(&mut rbody).await?;
            let (inner_type, chunk) = sched.s2c_hs.open_record(&rec_hdr, &rbody)?;
            if inner_type != TLS_CONTENT_HANDSHAKE {
                return Err(WireError::SilentDrop);
            }
            hs_plain.extend_from_slice(&chunk);
            records_read += 1;

            match check_server_hs_ast_progress(&hs_plain, &sched.s2c_fin_vd[..sched.fin_vd_len]) {
                HsAstProgress::Complete => break,
                HsAstProgress::NeedMore => continue,
                HsAstProgress::Invalid => return Err(WireError::SilentDrop),
            }
        }

        // Transmit Client ChangeCipherSpec + 53 B (SHA-256) or 69 B (SHA-384) Client Finished!
        let fin_hdr = if sched.fin_vd_len == 48 {
            SHELL2_CLIENT_FIN_HDR_SHA384
        } else {
            SHELL2_CLIENT_FIN_HDR_SHA256
        };
        let mut fin_msg = Zeroizing::new(Vec::with_capacity(4 + sched.fin_vd_len));
        fin_msg.extend_from_slice(&fin_hdr);
        fin_msg.extend_from_slice(&sched.c2s_fin_vd[..sched.fin_vd_len]);
        let fin_rec = sched
            .c2s_hs
            .seal_record(&fin_msg, TLS_CONTENT_HANDSHAKE, 0)?;
        let mut client_fin_flight = Vec::with_capacity(6 + fin_rec.len());
        client_fin_flight.extend_from_slice(&[
            TLS_CONTENT_CHANGE_CIPHER_SPEC,
            0x03,
            0x03,
            0x00,
            0x01,
            0x01,
        ]);
        client_fin_flight.extend_from_slice(&fin_rec);
        stream.write_all(&client_fin_flight).await?;
        stream.flush().await?;

        Ok(Self {
            stream,
            pending: Vec::new(),
            pending_pos: 0,
            pending_client_fin: None,
            tx_cipher: Some(Box::new(sched.c2s_app)),
            rx_cipher: Some(Box::new(sched.s2c_app)),
            pad_records: true,
            pad_seed: sample_pad_seed(),
            pad_seq: 0,
            nst_absorbed: 0,
            fatal_sent: false,
        })
    }

    pub async fn client_handshake(
        stream: S,
        bundle: &ServerPublicBundle,
        sni: &str,
    ) -> Result<Self, WireError> {
        Self::client_handshake_with_obfs(stream, &ObfsKey::from_bundle_fallback(bundle), sni).await
    }

    /// Emit an encrypted `24 B` RFC 8446 §6.2 TLS 1.3 Fatal `Alert(2, alert_desc)` (`bad_record_mac = 20`)
    /// followed immediately by TCP `FIN` (`shutdown()`).
    pub async fn send_fatal_alert_and_close(&mut self, alert_desc: u8) {
        if !self.fatal_sent {
            self.fatal_sent = true;
            if let Some(ref mut tx) = self.tx_cipher {
                if let Ok(alert_rec) = tx.seal_fatal_alert(alert_desc) {
                    let _ = self.stream.write_all(&alert_rec).await;
                    let _ = self.stream.flush().await;
                }
            }
        }
        let _ = self.stream.shutdown().await;
    }

    pub async fn write_frame(&mut self, frame: &[u8]) -> Result<(), WireError> {
        let _ = self.write_frame_counted(frame).await?;
        Ok(())
    }

    pub async fn write_frame_counted(&mut self, frame: &[u8]) -> Result<usize, WireError> {
        write_tls13_frame(
            &mut self.stream,
            frame,
            &mut self.tx_cipher,
            self.pad_records,
            &self.pad_seed,
            &mut self.pad_seq,
        )
        .await
    }

    /// Read the next MorphPQ binary frame from a TLS 1.3 Application Data record.
    ///
    /// On the **first** outer AEAD failure (`bad_record_mac`), malformed TLS record header, or
    /// tampered `Client Finished`, automatically emits the `24 B` encrypted fatal `Alert(2, 20)`
    /// and closes the TCP stream (`FIN`) before returning `Err(WireError::SilentDrop)`.
    pub async fn read_frame(&mut self) -> Result<Vec<u8>, WireError> {
        let mut alert_to_emit: Option<u8> = None;
        let mut nst_to_flush: Option<Vec<u8>> = None;

        let res = read_tls13_frame_core(
            &mut self.stream,
            &mut self.pending,
            &mut self.pending_pos,
            &mut self.pending_client_fin,
            &mut self.rx_cipher,
            self.pad_records,
            &mut self.nst_absorbed,
            &mut alert_to_emit,
            &mut nst_to_flush,
        )
        .await;

        if let Some(nst_bytes) = nst_to_flush {
            if !nst_bytes.is_empty() {
                self.stream.write_all(&nst_bytes).await?;
                self.stream.flush().await?;
            }
        }
        if let Some(desc) = alert_to_emit {
            self.send_fatal_alert_and_close(desc).await;
        }
        res
    }

    pub fn into_split(self) -> (Tls13FrameReader<ReadHalf<S>>, Tls13FrameWriter<WriteHalf<S>>) {
        let (reader, writer) = tokio::io::split(self.stream);
        (
            Tls13FrameReader {
                reader,
                pending: self.pending,
                pending_pos: self.pending_pos,
                pending_client_fin: self.pending_client_fin,
                rx_cipher: self.rx_cipher,
                pad_records: self.pad_records,
                nst_absorbed: self.nst_absorbed,
            },
            Tls13FrameWriter {
                writer,
                tx_cipher: self.tx_cipher,
                pad_records: self.pad_records,
                pad_seed: self.pad_seed,
                pad_seq: self.pad_seq,
                fatal_sent: self.fatal_sent,
            },
        )
    }

    pub fn into_inner(self) -> S {
        self.stream
    }
}

pub struct Tls13FrameReader<R> {
    reader: R,
    pending: Vec<u8>,
    pending_pos: usize,
    pending_client_fin: Option<Box<PendingServerClientFin>>,
    rx_cipher: Option<Box<Shell2RecordCipher>>,
    pad_records: bool,
    nst_absorbed: u8,
}

impl<R: AsyncRead + Unpin> Tls13FrameReader<R> {
    pub async fn read_frame(&mut self) -> Result<Vec<u8>, WireError> {
        let mut ignored_alert = None;
        let mut ignored_nst = None;
        read_tls13_frame_core(
            &mut self.reader,
            &mut self.pending,
            &mut self.pending_pos,
            &mut self.pending_client_fin,
            &mut self.rx_cipher,
            self.pad_records,
            &mut self.nst_absorbed,
            &mut ignored_alert,
            &mut ignored_nst,
        )
        .await
    }
}

pub struct Tls13FrameWriter<W> {
    writer: W,
    tx_cipher: Option<Box<Shell2RecordCipher>>,
    pad_records: bool,
    pad_seed: Zeroizing<[u8; 32]>,
    pad_seq: u64,
    fatal_sent: bool,
}

impl<W: AsyncWrite + Unpin> Tls13FrameWriter<W> {
    pub async fn write_frame(&mut self, frame: &[u8]) -> Result<(), WireError> {
        let _ = self.write_frame_counted(frame).await?;
        Ok(())
    }

    pub async fn write_frame_counted(&mut self, frame: &[u8]) -> Result<usize, WireError> {
        write_tls13_frame(
            &mut self.writer,
            frame,
            &mut self.tx_cipher,
            self.pad_records,
            &self.pad_seed,
            &mut self.pad_seq,
        )
        .await
    }

    /// Emit an encrypted `24 B` RFC 8446 §6.2 TLS 1.3 Fatal `Alert(2, alert_desc)` (`bad_record_mac = 20`)
    /// followed immediately by TCP `FIN` (`shutdown()`).
    pub async fn send_fatal_alert_and_close(&mut self, alert_desc: u8) {
        if !self.fatal_sent {
            self.fatal_sent = true;
            if let Some(ref mut tx) = self.tx_cipher {
                if let Ok(alert_rec) = tx.seal_fatal_alert(alert_desc) {
                    let _ = self.writer.write_all(&alert_rec).await;
                    let _ = self.writer.flush().await;
                }
            }
        }
        let _ = self.writer.shutdown().await;
    }
}

fn sample_record_zero_pad(
    frame_len: usize,
    pad_records: bool,
    pad_seed: &[u8; 32],
    pad_seq: &mut u64,
) -> usize {
    if !pad_records {
        return 0;
    }
    let seq = *pad_seq;
    *pad_seq = pad_seq.wrapping_add(1);
    let mut prng = ZeroizingHasher::new_keyed(pad_seed);
    prng.update(b"morphpq.v5.shell2.recpad");
    prng.update(&seq.to_le_bytes());
    let mut rnd_bytes = [0u8; 4];
    prng.fill_xof(&mut rnd_bytes);
    let rnd = u32::from_le_bytes(rnd_bytes) as usize;
    let max_pad = MAX_TLS_RECORD_PAYLOAD.saturating_sub(frame_len).min(144);
    if max_pad >= 16 {
        16 + (rnd % (max_pad - 16 + 1))
    } else {
        max_pad
    }
}

async fn write_tls13_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &[u8],
    tx_cipher: &mut Option<Box<Shell2RecordCipher>>,
    pad_records: bool,
    pad_seed: &[u8; 32],
    pad_seq: &mut u64,
) -> Result<usize, WireError> {
    if frame.is_empty() || frame.len() > MAX_TLS_RECORD_PAYLOAD {
        return Err(WireError::InvalidFrame);
    }
    let record = if let Some(ref mut cipher) = tx_cipher {
        let zero_pad = sample_record_zero_pad(frame.len(), pad_records, pad_seed, pad_seq);
        cipher.seal_record(frame, TLS_CONTENT_APPLICATION_DATA, zero_pad)?
    } else if pad_records {
        if frame.len() > MAX_TLS_RECORD_PAYLOAD - 2 {
            return Err(WireError::InvalidFrame);
        }
        let zero_pad = sample_record_zero_pad(frame.len() + 2, true, pad_seed, pad_seq);
        let mut inner = Vec::with_capacity(2 + frame.len() + zero_pad);
        push_u16_be(&mut inner, frame.len() as u16);
        inner.extend_from_slice(frame);
        inner.resize(inner.len() + zero_pad, 0x00);
        encode_tls_app_data(&inner)?
    } else {
        encode_tls_app_data(frame)?
    };
    let wire_len = record.len();
    writer.write_all(&record).await?;
    writer.flush().await?;
    Ok(wire_len)
}

#[allow(clippy::too_many_arguments)]
async fn read_tls13_frame_core<R: AsyncRead + Unpin>(
    reader: &mut R,
    pending: &mut Vec<u8>,
    pending_pos: &mut usize,
    pending_client_fin: &mut Option<Box<PendingServerClientFin>>,
    rx_cipher: &mut Option<Box<Shell2RecordCipher>>,
    pad_records: bool,
    nst_absorbed: &mut u8,
    alert_to_emit: &mut Option<u8>,
    nst_to_flush: &mut Option<Vec<u8>>,
) -> Result<Vec<u8>, WireError> {
    loop {
        if *pending_pos > 0 && *pending_pos >= pending.len() {
            pending.clear();
            *pending_pos = 0;
        }
        let avail = pending.len() - *pending_pos;
        if avail >= TLS_RECORD_HDR_LEN {
            let mut hdr_arr = [0u8; 5];
            hdr_arr.copy_from_slice(&pending[*pending_pos..*pending_pos + TLS_RECORD_HDR_LEN]);
            if hdr_arr[0] == TLS_CONTENT_CHANGE_CIPHER_SPEC
                && hdr_arr[1] == 0x03
                && hdr_arr[2] == 0x03
                && u16::from_be_bytes([hdr_arr[3], hdr_arr[4]]) == 1
            {
                if avail > TLS_RECORD_HDR_LEN {
                    *pending_pos += TLS_RECORD_HDR_LEN + 1;
                    continue;
                }
            } else {
                if hdr_arr[0] != TLS_CONTENT_APPLICATION_DATA
                    || hdr_arr[1] != 0x03
                    || hdr_arr[2] != 0x03
                {
                    if rx_cipher.is_some() {
                        *alert_to_emit = Some(TLS_ALERT_BAD_RECORD_MAC);
                    }
                    return Err(WireError::SilentDrop);
                }
                let payload_len = u16::from_be_bytes([hdr_arr[3], hdr_arr[4]]) as usize;
                let max_pl = if rx_cipher.is_some() {
                    MAX_TLS_CIPHERTEXT_RECORD_PAYLOAD
                } else {
                    MAX_TLS_RECORD_PAYLOAD
                };
                if payload_len == 0 || payload_len > max_pl {
                    if rx_cipher.is_some() {
                        *alert_to_emit = Some(TLS_ALERT_BAD_RECORD_MAC);
                    }
                    return Err(WireError::SilentDrop);
                }
                let total_needed = TLS_RECORD_HDR_LEN + payload_len;
                if avail >= total_needed {
                    let start = *pending_pos + TLS_RECORD_HDR_LEN;
                    let payload = pending[start..start + payload_len].to_vec();
                    *pending_pos += total_needed;
                    if *pending_pos == pending.len() {
                        pending.clear();
                        *pending_pos = 0;
                    } else if *pending_pos >= 4096 {
                        pending.drain(..*pending_pos);
                        *pending_pos = 0;
                    }

                    // 1. Mandatory Client Finished verification on server's first 0x17 record.
                    if let Some(mut fin_state) = pending_client_fin.take() {
                        let expected_rec_len = 4 + fin_state.fin_vd_len + 1 + 16;
                        if payload.len() != expected_rec_len {
                            *alert_to_emit = Some(TLS_ALERT_BAD_RECORD_MAC);
                            return Err(WireError::SilentDrop);
                        }
                        let Ok((inner_type, pt)) = fin_state.c2s_hs.open_record(&hdr_arr, &payload)
                        else {
                            *alert_to_emit = Some(TLS_ALERT_BAD_RECORD_MAC);
                            return Err(WireError::SilentDrop);
                        };
                        let expected_hdr = if fin_state.fin_vd_len == 48 {
                            SHELL2_CLIENT_FIN_HDR_SHA384
                        } else {
                            SHELL2_CLIENT_FIN_HDR_SHA256
                        };
                        if inner_type != TLS_CONTENT_HANDSHAKE
                            || pt.len() != 4 + fin_state.fin_vd_len
                            || pt[..4] != expected_hdr
                            || pt[4..]
                                .ct_eq(&fin_state.expected_fin_vd[..fin_state.fin_vd_len])
                                .unwrap_u8()
                                != 1
                        {
                            *alert_to_emit = Some(TLS_ALERT_BAD_RECORD_MAC);
                            return Err(WireError::SilentDrop);
                        }
                        if !fin_state.pending_nst_wire.is_empty() {
                            *nst_to_flush = Some(fin_state.pending_nst_wire);
                        }
                        continue;
                    }

                    // 2. Outer AEAD decryption + RFC 8446 §5.4 inner ContentType dispatch.
                    if let Some(ref mut cipher) = rx_cipher {
                        let Ok((inner_type, plain)) = cipher.open_record(&hdr_arr, &payload) else {
                            *alert_to_emit = Some(TLS_ALERT_BAD_RECORD_MAC);
                            return Err(WireError::SilentDrop);
                        };
                        match inner_type {
                            TLS_CONTENT_APPLICATION_DATA => {
                                if plain.is_empty() {
                                    *alert_to_emit = Some(TLS_ALERT_BAD_RECORD_MAC);
                                    return Err(WireError::SilentDrop);
                                }
                                return Ok(plain);
                            }
                            TLS_CONTENT_HANDSHAKE => {
                                // Transparently absorb post-handshake NewSessionTicket (0x04) records.
                                if plain.first().copied() == Some(TLS_HS_NEW_SESSION_TICKET)
                                    && *nst_absorbed < MAX_POST_HANDSHAKE_NST_RECORDS
                                {
                                    *nst_absorbed += 1;
                                    continue;
                                }
                                *alert_to_emit = Some(TLS_ALERT_BAD_RECORD_MAC);
                                return Err(WireError::SilentDrop);
                            }
                            TLS_CONTENT_ALERT => {
                                return Err(WireError::Closed);
                            }
                            _ => {
                                *alert_to_emit = Some(TLS_ALERT_BAD_RECORD_MAC);
                                return Err(WireError::SilentDrop);
                            }
                        }
                    }

                    if pad_records {
                        if payload.len() < 3 {
                            return Err(WireError::SilentDrop);
                        }
                        let real_len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
                        if real_len == 0 || 2 + real_len > payload.len() {
                            return Err(WireError::SilentDrop);
                        }
                        return Ok(payload[2..2 + real_len].to_vec());
                    }
                    return Ok(payload);
                }
            }
        }

        if *pending_pos > 0 {
            pending.drain(..*pending_pos);
            *pending_pos = 0;
        }
        if pending.len() > TLS_RECORD_HDR_LEN + MAX_TLS_CIPHERTEXT_RECORD_PAYLOAD {
            if rx_cipher.is_some() {
                *alert_to_emit = Some(TLS_ALERT_BAD_RECORD_MAC);
            }
            return Err(WireError::SilentDrop);
        }
        let mut chunk = [0u8; 2048];
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            return Err(WireError::Closed);
        }
        pending.extend_from_slice(&chunk[..n]);
    }
}

async fn read_handshake_record<S: AsyncRead + Unpin>(
    stream: &mut S,
    allow_leading_ccs: bool,
) -> Result<Vec<u8>, WireError> {
    let mut hdr = [0u8; TLS_RECORD_HDR_LEN];
    stream.read_exact(&mut hdr).await?;
    if allow_leading_ccs
        && hdr[0] == TLS_CONTENT_CHANGE_CIPHER_SPEC
        && hdr[1] == 0x03
        && hdr[2] == 0x03
        && u16::from_be_bytes([hdr[3], hdr[4]]) == 1
    {
        let mut ccs = [0u8; 1];
        stream.read_exact(&mut ccs).await?;
        stream.read_exact(&mut hdr).await?;
    }
    if hdr[0] != TLS_CONTENT_HANDSHAKE || hdr[1] != 0x03 || !(hdr[2] == 0x01 || hdr[2] == 0x03) {
        return Err(WireError::SilentDrop);
    }
    let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if !(MIN_CLIENT_HELLO_RECORD_BODY..=MAX_TLS_RECORD_PAYLOAD).contains(&rec_len) {
        return Err(WireError::SilentDrop);
    }
    let mut out = vec![0u8; TLS_RECORD_HDR_LEN + rec_len];
    out[..TLS_RECORD_HDR_LEN].copy_from_slice(&hdr);
    stream.read_exact(&mut out[TLS_RECORD_HDR_LEN..]).await?;
    Ok(out)
}

fn validate_server_hello_prefix(sh_buf: &[u8], expected_sid: &[u8; 32]) -> Result<(), WireError> {
    if sh_buf.len() < 76 {
        return Err(WireError::SilentDrop);
    }
    let hs_len =
        ((sh_buf[1] as usize) << 16) | ((sh_buf[2] as usize) << 8) | (sh_buf[3] as usize);
    if sh_buf[0] != TLS_HS_SERVER_HELLO
        || hs_len + 4 != sh_buf.len()
        || sh_buf[4..6] != [0x03, 0x03]
        || sh_buf[38] != 32
        || sh_buf[39..71].ct_eq(expected_sid).unwrap_u8() != 1
        || sh_buf[71] != 0x13
        || sh_buf[73] != 0x00
    {
        return Err(WireError::SilentDrop);
    }
    Ok(())
}

/// Connect to a MorphPQ Shell 2 TCP server using an explicit rotatable [`ObfsKey`].
pub async fn connect_shell2_with_obfs(
    server_addr: SocketAddr,
    obfs_key: &ObfsKey,
    sni: &str,
) -> Result<Tls13FrameStream<TcpStream>, WireError> {
    let stream = TcpStream::connect(server_addr).await?;
    let _ = stream.set_nodelay(true);
    Tls13FrameStream::client_handshake_with_obfs(stream, obfs_key, sni).await
}

pub async fn connect_shell2(
    server_addr: SocketAddr,
    bundle: &ServerPublicBundle,
    sni: &str,
) -> Result<Tls13FrameStream<TcpStream>, WireError> {
    connect_shell2_with_obfs(server_addr, &ObfsKey::from_bundle_fallback(bundle), sni).await
}

pub enum InspectOutcome {
    MorphPq(Tls13FrameStream<TcpStream>),
    SplicedToDecoy {
        bytes_to_decoy: u64,
        bytes_from_decoy: u64,
    },
}

pub enum Shell2InitialFlight {
    MorphPq(Tls13FrameStream<TcpStream>),
    DecoyFallback {
        client_stream: TcpStream,
        buffered: Vec<u8>,
        timed_out: bool,
        replayed_knock: bool,
    },
}

/// Inspect the initial TCP flight of a Shell 2 connection using the default synthetic profile.
pub async fn inspect_shell2_initial_flight(
    client_stream: TcpStream,
    verifier: &Tls13KnockVerifier,
    replay_cache: Option<&Mutex<KnockReplayCache>>,
    inspect_timeout: Duration,
) -> Result<Shell2InitialFlight, WireError> {
    inspect_shell2_initial_flight_with_profile(
        client_stream,
        verifier,
        replay_cache,
        &DecoyTlsProfile::synthetic_openssl35_default(),
        inspect_timeout,
    )
    .await
}

/// Inspect the initial TCP flight of a Shell 2 connection using a live-calibrated [`DecoyTlsProfile`],
/// emitting exact decoy-matching `HelloRetryRequest (0x001D)` (when required), `JA4S` `ServerHello`,
/// `[L_1..L_k]` `0x17` handshake records, and post-`Finished` `NewSessionTicket` records.
pub async fn inspect_shell2_initial_flight_with_profile(
    mut client_stream: TcpStream,
    verifier: &Tls13KnockVerifier,
    replay_cache: Option<&Mutex<KnockReplayCache>>,
    profile: &DecoyTlsProfile,
    inspect_timeout: Duration,
) -> Result<Shell2InitialFlight, WireError> {
    let _ = client_stream.set_nodelay(true);
    let mut buf = Vec::with_capacity(512);
    let mut target_record_end: Option<usize> = None;
    let mut maybe_tls_client_hello = true;
    let mut timed_out = false;

    let deadline = tokio::time::Instant::now() + inspect_timeout;

    while maybe_tls_client_hello {
        if let Some(end) = target_record_end {
            if buf.len() >= end {
                break;
            }
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            timed_out = true;
            maybe_tls_client_hello = false;
            break;
        }

        let mut chunk = [0u8; 1024];
        let read_res = tokio::time::timeout(remaining, client_stream.read(&mut chunk)).await;
        let n = match read_res {
            Ok(Ok(0)) => {
                if buf.is_empty() {
                    return Err(WireError::Closed);
                }
                maybe_tls_client_hello = false;
                break;
            }
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(WireError::from(e)),
            Err(_) => {
                timed_out = true;
                maybe_tls_client_hello = false;
                break;
            }
        };
        buf.extend_from_slice(&chunk[..n]);

        if buf[0] != TLS_CONTENT_HANDSHAKE {
            maybe_tls_client_hello = false;
            break;
        }
        if buf.len() >= 3 && (buf[1] != 0x03 || !(buf[2] == 0x01 || buf[2] == 0x03)) {
            maybe_tls_client_hello = false;
            break;
        }
        if buf.len() >= TLS_RECORD_HDR_LEN && target_record_end.is_none() {
            let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
            if !(SHELL2_MIN_KNOCK_RECORD_LEN..=SHELL2_MAX_KNOCK_RECORD_LEN).contains(&rec_len) {
                maybe_tls_client_hello = false;
                break;
            }
            target_record_end = Some(TLS_RECORD_HDR_LEN + rec_len);
        }
        if buf.len() >= 6 && buf[5] != TLS_HS_CLIENT_HELLO {
            maybe_tls_client_hello = false;
            break;
        }
        if buf.len() >= 9 {
            let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
            let hs_len =
                ((buf[6] as usize) << 16) | ((buf[7] as usize) << 8) | (buf[8] as usize);
            if hs_len + 4 != rec_len {
                maybe_tls_client_hello = false;
                break;
            }
        }
        if buf.len() >= 11 && (buf[9] != 0x03 || buf[10] != 0x03) {
            maybe_tls_client_hello = false;
            break;
        }
        if buf.len() >= 44 && buf[43] != 32 {
            maybe_tls_client_hello = false;
            break;
        }
        if buf.len() > TLS_RECORD_HDR_LEN + SHELL2_MAX_KNOCK_RECORD_LEN + 4096 {
            maybe_tls_client_hello = false;
            break;
        }
    }

    let mut replayed_knock = false;
    if maybe_tls_client_hello {
        if let Some(end) = target_record_end {
            if buf.len() >= end {
                let ch_rec = &buf[..end];
                let verified_sid = verifier.verify_client_hello(ch_rec);
                let extracted_ks = extract_client_hello_hybrid_key_share(ch_rec);
                let split_ech = verify_client_hello_split_ech(verifier, ch_rec);
                let now_inst = Instant::now();
                let knock_fp = if ch_rec.len() >= 76 {
                    Some(*blake3::hash(&ch_rec[11..76]).as_bytes())
                } else {
                    None
                };
                let knock_and_ks = verified_sid
                    .zip(extracted_ks)
                    .filter(|_| split_ech.is_some());
                let is_authentic = knock_and_ks.is_some();
                let is_fresh = match (replay_cache, knock_fp) {
                    (Some(cache), Some(fp)) => cache
                        .lock()
                        .map(|mut g| {
                            g.purge_expired(now_inst);
                            let already_seen = g.seen.contains(&fp);
                            if is_authentic && !already_seen {
                                while g.seen.len() >= g.max_entries {
                                    let Some((old_fp, _)) = g.fifo.pop_front() else {
                                        break;
                                    };
                                    g.seen.remove(&old_fp);
                                }
                                g.seen.insert(fp);
                                g.fifo.push_back((fp, now_inst));
                            }
                            !already_seen
                        })
                        .unwrap_or(false),
                    _ => true,
                };

                if let Some((echoed_sid, (client_mlkem_ek, client_x25519_pk1))) = knock_and_ks {
                    if is_fresh {
                        let ch1_copy = ch_rec.to_vec();
                        let mut pipelined = buf.split_off(end);

                        match profile.key_share_mode {
                            DecoyKeyShareMode::HybridX25519MlKem768 => {
                                let (server_flight, pending_fin, s2c_app, c2s_app) =
                                    build_calibrated_server_hello_and_flight(
                                        &mut OsRng,
                                        verifier,
                                        &[&ch1_copy],
                                        &echoed_sid,
                                        profile,
                                        ServerKeyExchangeInput::Hybrid {
                                            client_mlkem_ek: &client_mlkem_ek,
                                            client_x25519_pk: &client_x25519_pk1,
                                        },
                                    )?;
                                client_stream.write_all(&server_flight).await?;
                                client_stream.flush().await?;
                                return Ok(Shell2InitialFlight::MorphPq(
                                    Tls13FrameStream::new_server_established(
                                        client_stream,
                                        pipelined,
                                        pending_fin,
                                        s2c_app,
                                        c2s_app,
                                    ),
                                ));
                            }
                            DecoyKeyShareMode::ClassicalX25519 { hrr_on_pq_only: false } => {
                                let (server_flight, pending_fin, s2c_app, c2s_app) =
                                    build_calibrated_server_hello_and_flight(
                                        &mut OsRng,
                                        verifier,
                                        &[&ch1_copy],
                                        &echoed_sid,
                                        profile,
                                        ServerKeyExchangeInput::ClassicalX25519 {
                                            client_x25519_pk: &client_x25519_pk1,
                                        },
                                    )?;
                                client_stream.write_all(&server_flight).await?;
                                client_stream.flush().await?;
                                return Ok(Shell2InitialFlight::MorphPq(
                                    Tls13FrameStream::new_server_established(
                                        client_stream,
                                        pipelined,
                                        pending_fin,
                                        s2c_app,
                                        c2s_app,
                                    ),
                                ));
                            }
                            DecoyKeyShareMode::ClassicalX25519 { hrr_on_pq_only: true } => {
                                let hrr_rec = build_hrr_record(&echoed_sid, profile);
                                let mut hrr_wire = Vec::with_capacity(hrr_rec.len() + 6);
                                hrr_wire.extend_from_slice(&hrr_rec);
                                if profile.emits_middlebox_ccs {
                                    hrr_wire.extend_from_slice(&[
                                        TLS_CONTENT_CHANGE_CIPHER_SPEC,
                                        0x03,
                                        0x03,
                                        0x00,
                                        0x01,
                                        0x01,
                                    ]);
                                }
                                client_stream.write_all(&hrr_wire).await?;
                                client_stream.flush().await?;

                                let rem = deadline
                                    .saturating_duration_since(tokio::time::Instant::now())
                                    .max(Duration::from_millis(250));
                                let ch2_rec = tokio::time::timeout(
                                    rem,
                                    read_client_hello2_buffered(&mut client_stream, &mut pipelined),
                                )
                                .await
                                .map_err(|_| WireError::Timeout)??;

                                let Some(sid2) = verifier.verify_client_hello(&ch2_rec) else {
                                    return Err(WireError::SilentDrop);
                                };
                                if sid2[..16].ct_eq(&echoed_sid[..16]).unwrap_u8() != 1
                                    || verify_client_hello_split_ech(verifier, &ch2_rec).is_none()
                                {
                                    return Err(WireError::SilentDrop);
                                }
                                let Some(client_x25519_pk2) =
                                    extract_client_hello_x25519_key_share(&ch2_rec)
                                else {
                                    return Err(WireError::SilentDrop);
                                };

                                let (server_flight, pending_fin, s2c_app, c2s_app) =
                                    build_calibrated_server_hello_and_flight(
                                        &mut OsRng,
                                        verifier,
                                        &[&ch1_copy, &hrr_rec, &ch2_rec],
                                        &sid2,
                                        profile,
                                        ServerKeyExchangeInput::ClassicalX25519 {
                                            client_x25519_pk: &client_x25519_pk2,
                                        },
                                    )?;
                                client_stream.write_all(&server_flight).await?;
                                client_stream.flush().await?;
                                return Ok(Shell2InitialFlight::MorphPq(
                                    Tls13FrameStream::new_server_established(
                                        client_stream,
                                        pipelined,
                                        pending_fin,
                                        s2c_app,
                                        c2s_app,
                                    ),
                                ));
                            }
                        }
                    } else {
                        replayed_knock = true;
                    }
                }
            }
        }
    }

    Ok(Shell2InitialFlight::DecoyFallback {
        client_stream,
        buffered: buf,
        timed_out,
        replayed_knock,
    })
}

async fn read_client_hello2_buffered(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
) -> Result<Vec<u8>, WireError> {
    loop {
        if buf.len() >= 6
            && buf[0] == TLS_CONTENT_CHANGE_CIPHER_SPEC
            && buf[1] == 0x03
            && buf[2] == 0x03
            && u16::from_be_bytes([buf[3], buf[4]]) == 1
        {
            buf.drain(..6);
        }
        if buf.len() >= TLS_RECORD_HDR_LEN {
            if buf[0] != TLS_CONTENT_HANDSHAKE
                || buf[1] != 0x03
                || !(buf[2] == 0x01 || buf[2] == 0x03)
            {
                return Err(WireError::SilentDrop);
            }
            let rlen = u16::from_be_bytes([buf[3], buf[4]]) as usize;
            if !(256..=SHELL2_MAX_KNOCK_RECORD_LEN).contains(&rlen) {
                return Err(WireError::SilentDrop);
            }
            let end = TLS_RECORD_HDR_LEN + rlen;
            if buf.len() >= end {
                let rec = buf[..end].to_vec();
                buf.drain(..end);
                return Ok(rec);
            }
        }
        let mut chunk = [0u8; 1024];
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(WireError::Closed);
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// Forward buffered probe bytes to `decoy_addr` and bidirectionally splice with connect and
/// per-activity idle timeout (`idle_timeout`).
pub async fn splice_to_decoy_bounded(
    mut client_stream: TcpStream,
    buffered: Vec<u8>,
    decoy_addr: SocketAddr,
    connect_timeout: Duration,
    idle_timeout: Duration,
) -> Result<InspectOutcome, WireError> {
    let mut decoy = tokio::time::timeout(connect_timeout, TcpStream::connect(decoy_addr))
        .await
        .map_err(|_| WireError::Timeout)??;
    let _ = decoy.set_nodelay(true);
    let pre_sent = buffered.len() as u64;
    if !buffered.is_empty() {
        tokio::time::timeout(connect_timeout, async {
            decoy.write_all(&buffered).await?;
            decoy.flush().await
        })
        .await
        .map_err(|_| WireError::Timeout)??;
    }
    let mut c_buf = [0u8; 4096];
    let mut d_buf = [0u8; 4096];
    let mut c2d: u64 = 0;
    let mut d2c: u64 = 0;
    let mut client_eof = false;
    let mut decoy_eof = false;

    while !(client_eof && decoy_eof) {
        let step_res = tokio::time::timeout(idle_timeout, async {
            tokio::select! {
                res = client_stream.read(&mut c_buf), if !client_eof => {
                    match res {
                        Ok(0) => {
                            client_eof = true;
                            let _ = decoy.shutdown().await;
                            Ok(())
                        }
                        Ok(n) => {
                            decoy.write_all(&c_buf[..n]).await?;
                            c2d = c2d.saturating_add(n as u64);
                            Ok(())
                        }
                        Err(e) => Err(e),
                    }
                }
                res = decoy.read(&mut d_buf), if !decoy_eof => {
                    match res {
                        Ok(0) => {
                            decoy_eof = true;
                            let _ = client_stream.shutdown().await;
                            Ok(())
                        }
                        Ok(n) => {
                            client_stream.write_all(&d_buf[..n]).await?;
                            d2c = d2c.saturating_add(n as u64);
                            Ok(())
                        }
                        Err(e) => Err(e),
                    }
                }
            }
        })
        .await;

        match step_res {
            Ok(Ok(())) => {}
            Ok(Err(_)) | Err(_) => {
                let _ = decoy.shutdown().await;
                let _ = client_stream.shutdown().await;
                break;
            }
        }
    }

    Ok(InspectOutcome::SplicedToDecoy {
        bytes_to_decoy: pre_sent.saturating_add(c2d),
        bytes_from_decoy: d2c,
    })
}

pub async fn peek_or_splice_decoy(
    client_stream: TcpStream,
    bundle: &ServerPublicBundle,
    decoy_addr: SocketAddr,
) -> Result<InspectOutcome, WireError> {
    peek_or_splice_decoy_with_timeout(client_stream, bundle, decoy_addr, DEFAULT_INSPECT_TIMEOUT)
        .await
}

pub async fn peek_or_splice_decoy_with_timeout(
    client_stream: TcpStream,
    bundle: &ServerPublicBundle,
    decoy_addr: SocketAddr,
    inspect_timeout: Duration,
) -> Result<InspectOutcome, WireError> {
    let verifier = Tls13KnockVerifier::new(bundle);
    peek_or_splice_decoy_with_obfs_and_replay(
        client_stream,
        &verifier,
        None,
        decoy_addr,
        inspect_timeout,
    )
    .await
}

pub async fn peek_or_splice_decoy_with_obfs_and_replay(
    client_stream: TcpStream,
    verifier: &Tls13KnockVerifier,
    replay_cache: Option<&Mutex<KnockReplayCache>>,
    decoy_addr: SocketAddr,
    inspect_timeout: Duration,
) -> Result<InspectOutcome, WireError> {
    peek_or_splice_decoy_with_profile(
        client_stream,
        verifier,
        replay_cache,
        &DecoyTlsProfile::synthetic_openssl35_default(),
        decoy_addr,
        inspect_timeout,
    )
    .await
}

/// Inspect an incoming TCP connection using a live-calibrated [`DecoyTlsProfile`], upgrading
/// authentic MorphPQ knocks or transparently splicing foreign probes to `decoy_addr`.
pub async fn peek_or_splice_decoy_with_profile(
    client_stream: TcpStream,
    verifier: &Tls13KnockVerifier,
    replay_cache: Option<&Mutex<KnockReplayCache>>,
    profile: &DecoyTlsProfile,
    decoy_addr: SocketAddr,
    inspect_timeout: Duration,
) -> Result<InspectOutcome, WireError> {
    match inspect_shell2_initial_flight_with_profile(
        client_stream,
        verifier,
        replay_cache,
        profile,
        inspect_timeout,
    )
    .await?
    {
        Shell2InitialFlight::MorphPq(stream) => Ok(InspectOutcome::MorphPq(stream)),
        Shell2InitialFlight::DecoyFallback {
            client_stream,
            buffered,
            ..
        } => {
            splice_to_decoy_bounded(
                client_stream,
                buffered,
                decoy_addr,
                DEFAULT_DECOY_CONNECT_TIMEOUT,
                DEFAULT_DECOY_SPLICE_TIMEOUT,
            )
            .await
        }
    }
}

fn generate_ephemeral_x25519_keypair<R: RngCore + CryptoRng>(
    rng: &mut R,
) -> (X25519Secret, [u8; 32]) {
    let mut sk_bytes = [0u8; 32];
    rng.fill_bytes(&mut sk_bytes);
    let sk = X25519Secret::from(sk_bytes);
    sk_bytes.zeroize();
    let pk = X25519Public::from(&sk).to_bytes();
    (sk, pk)
}

/// Extract and FIPS 203 modulus-validate the `0x11EC` (`X25519MLKEM768`, `1,216 B`) hybrid
/// `key_share` from a TLS 1.3 `ClientHello` record (`suite1_vectors.json` locked).
pub fn extract_client_hello_hybrid_key_share(
    record: &[u8],
) -> Option<(ml_kem_768::EncapsKey, [u8; 32])> {
    let mut off = 76usize;
    if off + 2 > record.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([record[off], record[off + 1]]) as usize;
    off = off.checked_add(2)?.checked_add(cs_len)?;
    if off + 1 > record.len() {
        return None;
    }
    let comp_len = record[off] as usize;
    off = off.checked_add(1)?.checked_add(comp_len)?;
    if off + 2 > record.len() {
        return None;
    }
    let exts_len = u16::from_be_bytes([record[off], record[off + 1]]) as usize;
    off += 2;
    let exts_end = off.checked_add(exts_len)?;
    if exts_end != record.len() {
        return None;
    }
    while off + 4 <= exts_end {
        let ext_type = u16::from_be_bytes([record[off], record[off + 1]]);
        let ext_len = u16::from_be_bytes([record[off + 2], record[off + 3]]) as usize;
        off += 4;
        let ext_end = off.checked_add(ext_len)?;
        if ext_end > exts_end {
            return None;
        }
        if ext_type == 0x0033 && ext_len >= 2 {
            let shares_len = u16::from_be_bytes([record[off], record[off + 1]]) as usize;
            let mut s_off = off + 2;
            let s_end = s_off.checked_add(shares_len)?;
            if s_end == ext_end {
                while s_off + 4 <= s_end {
                    let group = u16::from_be_bytes([record[s_off], record[s_off + 1]]);
                    let klen = u16::from_be_bytes([record[s_off + 2], record[s_off + 3]]) as usize;
                    s_off += 4;
                    let k_end = s_off.checked_add(klen)?;
                    if k_end > s_end {
                        return None;
                    }
                    if group == 0x11EC && klen == SHELL2_HYBRID_CLIENT_SHARE_LEN {
                        let mut ek_bytes = [0u8; SHELL2_MLKEM768_EK_LEN];
                        ek_bytes.copy_from_slice(&record[s_off..s_off + SHELL2_MLKEM768_EK_LEN]);
                        let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_bytes).ok()?;
                        let mut pk = [0u8; 32];
                        pk.copy_from_slice(&record[s_off + SHELL2_MLKEM768_EK_LEN..k_end]);
                        return Some((ek, pk));
                    }
                    s_off = k_end;
                }
            }
        }
        off = ext_end;
    }
    None
}

fn extract_client_hello_x25519_key_share(record: &[u8]) -> Option<[u8; 32]> {
    let mut off = 76usize;
    if off + 2 > record.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([record[off], record[off + 1]]) as usize;
    off = off.checked_add(2)?.checked_add(cs_len)?;
    let comp_len = *record.get(off)? as usize;
    off = off.checked_add(1 + comp_len)?;
    if off + 2 > record.len() {
        return None;
    }
    let exts_len = u16::from_be_bytes([record[off], record[off + 1]]) as usize;
    off += 2;
    let exts_end = off.checked_add(exts_len)?;
    if exts_end != record.len() {
        return None;
    }
    while off + 4 <= exts_end {
        let ext_type = u16::from_be_bytes([record[off], record[off + 1]]);
        let ext_len = u16::from_be_bytes([record[off + 2], record[off + 3]]) as usize;
        off += 4;
        let ext_end = off.checked_add(ext_len)?;
        if ext_end > exts_end {
            return None;
        }
        if ext_type == 0x0033 && ext_len >= 2 {
            let shares_len = u16::from_be_bytes([record[off], record[off + 1]]) as usize;
            let mut s_off = off + 2;
            let s_end = s_off.checked_add(shares_len)?;
            if s_end == ext_end {
                while s_off + 4 <= s_end {
                    let group = u16::from_be_bytes([record[s_off], record[s_off + 1]]);
                    let klen = u16::from_be_bytes([record[s_off + 2], record[s_off + 3]]) as usize;
                    s_off += 4;
                    let k_end = s_off.checked_add(klen)?;
                    if k_end > s_end {
                        return None;
                    }
                    if group == 0x001D && klen == 32 {
                        let mut pk = [0u8; 32];
                        pk.copy_from_slice(&record[s_off..k_end]);
                        return Some(pk);
                    }
                    s_off = k_end;
                }
            }
        }
        off = ext_end;
    }
    None
}

/// Extract the `0x11EC` (`X25519MLKEM768`, `1,120 B`) server share AND verify `supported_versions == 0x0304`
/// from a TLS 1.3 `ServerHello` body (`suite1_vectors.json` locked: strictly rejects `0x001D`).
pub fn extract_server_hello_hybrid_key_share(
    sh_buf: &[u8],
) -> Option<([u8; SHELL2_MLKEM768_CT_LEN], [u8; 32])> {
    if sh_buf.len() < 76 {
        return None;
    }
    let exts_len = u16::from_be_bytes([sh_buf[74], sh_buf[75]]) as usize;
    let mut off = 76usize;
    let exts_end = off.checked_add(exts_len)?;
    if exts_end != sh_buf.len() {
        return None;
    }
    let mut saw_tls13 = false;
    let mut hybrid_share = None;
    while off + 4 <= exts_end {
        let ext_type = u16::from_be_bytes([sh_buf[off], sh_buf[off + 1]]);
        let ext_len = u16::from_be_bytes([sh_buf[off + 2], sh_buf[off + 3]]) as usize;
        off += 4;
        let ext_end = off.checked_add(ext_len)?;
        if ext_end > exts_end {
            return None;
        }
        if ext_type == 0x002B {
            if ext_len != 2 || sh_buf[off..off + 2] != [0x03, 0x04] {
                return None;
            }
            saw_tls13 = true;
        } else if ext_type == 0x0033 {
            if ext_len != 4 + SHELL2_HYBRID_SERVER_SHARE_LEN {
                return None;
            }
            let group = u16::from_be_bytes([sh_buf[off], sh_buf[off + 1]]);
            let klen = u16::from_be_bytes([sh_buf[off + 2], sh_buf[off + 3]]) as usize;
            if group != 0x11EC || klen != SHELL2_HYBRID_SERVER_SHARE_LEN {
                return None;
            }
            let mut ct = [0u8; SHELL2_MLKEM768_CT_LEN];
            ct.copy_from_slice(&sh_buf[off + 4..off + 4 + SHELL2_MLKEM768_CT_LEN]);
            let mut pk = [0u8; 32];
            pk.copy_from_slice(&sh_buf[off + 4 + SHELL2_MLKEM768_CT_LEN..ext_end]);
            hybrid_share = Some((ct, pk));
        }
        off = ext_end;
    }
    if saw_tls13 {
        hybrid_share
    } else {
        None
    }
}

fn extract_server_hello_x25519_key_share(sh_buf: &[u8]) -> Option<[u8; 32]> {
    if sh_buf.len() < 76 {
        return None;
    }
    let exts_len = u16::from_be_bytes([sh_buf[74], sh_buf[75]]) as usize;
    let mut off = 76usize;
    let exts_end = off.checked_add(exts_len)?;
    if exts_end != sh_buf.len() {
        return None;
    }
    let mut saw_tls13 = false;
    let mut x_share = None;
    while off + 4 <= exts_end {
        let ext_type = u16::from_be_bytes([sh_buf[off], sh_buf[off + 1]]);
        let ext_len = u16::from_be_bytes([sh_buf[off + 2], sh_buf[off + 3]]) as usize;
        off += 4;
        let ext_end = off.checked_add(ext_len)?;
        if ext_end > exts_end {
            return None;
        }
        if ext_type == 0x002B {
            if ext_len != 2 || sh_buf[off..off + 2] != [0x03, 0x04] {
                return None;
            }
            saw_tls13 = true;
        } else if ext_type == 0x0033 {
            if ext_len != 36 {
                return None;
            }
            let group = u16::from_be_bytes([sh_buf[off], sh_buf[off + 1]]);
            let klen = u16::from_be_bytes([sh_buf[off + 2], sh_buf[off + 3]]) as usize;
            if group != 0x001D || klen != 32 {
                return None;
            }
            let mut pk = [0u8; 32];
            pk.copy_from_slice(&sh_buf[off + 4..ext_end]);
            x_share = Some(pk);
        }
        off = ext_end;
    }
    if saw_tls13 {
        x_share
    } else {
        None
    }
}

fn extract_hrr_selected_group(sh_buf: &[u8]) -> Option<u16> {
    if sh_buf.len() < 76 {
        return None;
    }
    let exts_len = u16::from_be_bytes([sh_buf[74], sh_buf[75]]) as usize;
    let mut off = 76usize;
    let exts_end = off.checked_add(exts_len)?;
    if exts_end != sh_buf.len() {
        return None;
    }
    let mut saw_tls13 = false;
    let mut selected = None;
    while off + 4 <= exts_end {
        let ext_type = u16::from_be_bytes([sh_buf[off], sh_buf[off + 1]]);
        let ext_len = u16::from_be_bytes([sh_buf[off + 2], sh_buf[off + 3]]) as usize;
        off += 4;
        let ext_end = off.checked_add(ext_len)?;
        if ext_end > exts_end {
            return None;
        }
        if ext_type == 0x002B {
            if ext_len != 2 || sh_buf[off..off + 2] != [0x03, 0x04] {
                return None;
            }
            saw_tls13 = true;
        } else if ext_type == 0x0033 {
            if ext_len != 2 {
                return None;
            }
            selected = Some(u16::from_be_bytes([sh_buf[off], sh_buf[off + 1]]));
        }
        off = ext_end;
    }
    if saw_tls13 {
        selected
    } else {
        None
    }
}

fn is_rfc8701_grease(code: u16) -> bool {
    (code & 0x0F0F) == 0x0A0A && (code >> 8) == (code & 0xFF)
}

/// Compute the FoxIO `JA4S` TLS `ServerHello` fingerprint (`JA4S_a_JA4S_b_JA4S_c`) of a raw TLS
/// `ServerHello` (or `HelloRetryRequest`) record, hashing extensions in **exact wire order**.
pub fn compute_ja4s_fingerprint(record: &[u8]) -> Option<String> {
    if record.len() < TLS_RECORD_HDR_LEN + 44
        || record[0] != TLS_CONTENT_HANDSHAKE
        || record[5] != TLS_HS_SERVER_HELLO
    {
        return None;
    }
    let rec_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    let rec_end = TLS_RECORD_HDR_LEN.checked_add(rec_len)?;
    if rec_end > record.len() {
        return None;
    }
    let legacy_ver = u16::from_be_bytes([record[9], record[10]]);
    let sid_len = record[43] as usize;
    let cs_off = 44usize.checked_add(sid_len)?;
    if cs_off + 3 > rec_end {
        return None;
    }
    let cipher = u16::from_be_bytes([record[cs_off], record[cs_off + 1]]);
    let mut off = cs_off + 3;

    let mut highest_ver = legacy_ver;
    let mut alpn = String::from("00");
    let mut ext_count = 0usize;
    let mut exts_wire_order: Vec<u16> = Vec::new();

    if off < rec_end {
        if off + 2 > rec_end {
            return None;
        }
        let exts_len = u16::from_be_bytes([record[off], record[off + 1]]) as usize;
        off += 2;
        let exts_end = off.checked_add(exts_len)?;
        if exts_end != rec_end {
            return None;
        }
        while off + 4 <= exts_end {
            let ext_type = u16::from_be_bytes([record[off], record[off + 1]]);
            let ext_len = u16::from_be_bytes([record[off + 2], record[off + 3]]) as usize;
            off += 4;
            let ext_end = off.checked_add(ext_len)?;
            if ext_end > exts_end {
                return None;
            }
            if !is_rfc8701_grease(ext_type) {
                ext_count += 1;
                match ext_type {
                    0x0000 => {}
                    0x0010 => {
                        if ext_len >= 3 {
                            let proto_len = record[off + 2] as usize;
                            if 3 + proto_len <= ext_len && proto_len > 0 {
                                let proto = &record[off + 3..off + 3 + proto_len];
                                let fc = if (proto[0] as char).is_ascii_alphanumeric() {
                                    proto[0] as char
                                } else {
                                    '0'
                                };
                                let last_b = proto[proto.len() - 1];
                                let lc = if (last_b as char).is_ascii_alphanumeric() {
                                    last_b as char
                                } else {
                                    '0'
                                };
                                alpn = format!("{fc}{lc}");
                            }
                        }
                    }
                    0x002B => {
                        if ext_len == 2 {
                            highest_ver = u16::from_be_bytes([record[off], record[off + 1]]);
                        }
                        exts_wire_order.push(ext_type);
                    }
                    _ => exts_wire_order.push(ext_type),
                }
            }
            off = ext_end;
        }
    }

    let ver_str = match highest_ver {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        _ => "00",
    };
    let e_cnt = ext_count.min(99);
    let ja4s_a = format!("t{ver_str}{e_cnt:02}{alpn}");
    let ja4s_c = if exts_wire_order.is_empty() {
        String::from("000000000000")
    } else {
        let csv = exts_wire_order
            .iter()
            .map(|e| format!("{e:04x}"))
            .collect::<Vec<_>>()
            .join(",");
        let d = ring_digest(&SHA256, csv.as_bytes());
        d.as_ref()[..6].iter().map(|b| format!("{b:02x}")).collect()
    };
    Some(format!("{ja4s_a}_{cipher:04x}_{ja4s_c}"))
}

/// Compute the FoxIO JA4 TLS `ClientHello` fingerprint (`JA4_a_JA4_b_JA4_c`) of a raw TLS record.
pub fn compute_ja4_fingerprint(record: &[u8]) -> Option<String> {
    if record.len() < TLS_RECORD_HDR_LEN + MIN_CLIENT_HELLO_RECORD_BODY
        || record[0] != TLS_CONTENT_HANDSHAKE
        || record[5] != TLS_HS_CLIENT_HELLO
    {
        return None;
    }
    let rec_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    let rec_end = TLS_RECORD_HDR_LEN.checked_add(rec_len)?;
    if rec_end > record.len() {
        return None;
    }
    let legacy_ver = u16::from_be_bytes([record[9], record[10]]);
    let sid_len = record[43] as usize;
    let mut off = 44usize.checked_add(sid_len)?;
    if off + 2 > rec_end {
        return None;
    }
    let cs_len = u16::from_be_bytes([record[off], record[off + 1]]) as usize;
    if cs_len % 2 != 0 {
        return None;
    }
    off += 2;
    let cs_end = off.checked_add(cs_len)?;
    if cs_end > rec_end {
        return None;
    }
    let mut ciphers: Vec<u16> = Vec::new();
    let mut c_pos = off;
    while c_pos + 2 <= cs_end {
        let cs = u16::from_be_bytes([record[c_pos], record[c_pos + 1]]);
        if !is_rfc8701_grease(cs) {
            ciphers.push(cs);
        }
        c_pos += 2;
    }
    off = cs_end;
    if off >= rec_end {
        return None;
    }
    let comp_len = record[off] as usize;
    off = off.checked_add(1 + comp_len)?;
    if off + 2 > rec_end {
        return None;
    }
    let exts_len = u16::from_be_bytes([record[off], record[off + 1]]) as usize;
    off += 2;
    let exts_end = off.checked_add(exts_len)?;
    if exts_end > rec_end {
        return None;
    }

    let mut has_sni = false;
    let mut highest_ver = legacy_ver;
    let mut first_alpn = String::from("00");
    let mut ext_count_non_grease = 0usize;
    let mut exts_for_hash: Vec<u16> = Vec::new();
    let mut sig_algs: Vec<u16> = Vec::new();

    while off + 4 <= exts_end {
        let ext_type = u16::from_be_bytes([record[off], record[off + 1]]);
        let ext_len = u16::from_be_bytes([record[off + 2], record[off + 3]]) as usize;
        off += 4;
        let ext_end = off.checked_add(ext_len)?;
        if ext_end > exts_end {
            return None;
        }
        if !is_rfc8701_grease(ext_type) {
            ext_count_non_grease += 1;
            match ext_type {
                0x0000 => {
                    has_sni = true;
                }
                0x0010 => {
                    if ext_len >= 3 {
                        let proto_len = record[off + 2] as usize;
                        if 3 + proto_len <= ext_len && proto_len > 0 {
                            let proto = &record[off + 3..off + 3 + proto_len];
                            let first_b = proto[0];
                            let last_b = proto[proto.len() - 1];
                            let fc = if (first_b as char).is_ascii_alphanumeric() {
                                first_b as char
                            } else {
                                '0'
                            };
                            let lc = if (last_b as char).is_ascii_alphanumeric() {
                                last_b as char
                            } else {
                                '0'
                            };
                            first_alpn = format!("{fc}{lc}");
                        }
                    }
                }
                0x002B => {
                    if ext_len >= 1 {
                        let list_len = record[off] as usize;
                        let mut v_off = off + 1;
                        let v_end = v_off.checked_add(list_len)?.min(ext_end);
                        while v_off + 2 <= v_end {
                            let v = u16::from_be_bytes([record[v_off], record[v_off + 1]]);
                            if !is_rfc8701_grease(v) && v > highest_ver {
                                highest_ver = v;
                            }
                            v_off += 2;
                        }
                    }
                }
                0x000D => {
                    exts_for_hash.push(ext_type);
                    if ext_len >= 2 {
                        let list_len = u16::from_be_bytes([record[off], record[off + 1]]) as usize;
                        let mut s_off = off + 2;
                        let s_end = s_off.checked_add(list_len)?.min(ext_end);
                        while s_off + 2 <= s_end {
                            let sa = u16::from_be_bytes([record[s_off], record[s_off + 1]]);
                            if !is_rfc8701_grease(sa) {
                                sig_algs.push(sa);
                            }
                            s_off += 2;
                        }
                    }
                }
                _ => {
                    exts_for_hash.push(ext_type);
                }
            }
        }
        off = ext_end;
    }

    let ver_str = match highest_ver {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        _ => "00",
    };
    let sni_char = if has_sni { 'd' } else { 'i' };
    let c_cnt = ciphers.len().min(99);
    let e_cnt = ext_count_non_grease.min(99);
    let ja4_a = format!("t{ver_str}{sni_char}{c_cnt:02}{e_cnt:02}{first_alpn}");

    ciphers.sort_unstable();
    let cipher_csv = ciphers
        .iter()
        .map(|c| format!("{c:04x}"))
        .collect::<Vec<_>>()
        .join(",");
    let ja4_b_full = ring_digest(&SHA256, cipher_csv.as_bytes());
    let ja4_b: String = ja4_b_full.as_ref()[..6]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    exts_for_hash.sort_unstable();
    let ext_csv = exts_for_hash
        .iter()
        .map(|e| format!("{e:04x}"))
        .collect::<Vec<_>>()
        .join(",");
    let sig_csv = sig_algs
        .iter()
        .map(|s| format!("{s:04x}"))
        .collect::<Vec<_>>()
        .join(",");
    let ja4_c_input = if sig_csv.is_empty() {
        ext_csv
    } else {
        format!("{ext_csv}_{sig_csv}")
    };
    let ja4_c_full = ring_digest(&SHA256, ja4_c_input.as_bytes());
    let ja4_c: String = ja4_c_full.as_ref()[..6]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    Some(format!("{ja4_a}_{ja4_b}_{ja4_c}"))
}

fn validate_sni(sni: &str) -> Result<(), WireError> {
    if sni.is_empty() || sni.len() > 253 {
        return Err(WireError::InvalidConfig);
    }
    if !sni
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(WireError::InvalidConfig);
    }
    Ok(())
}

fn push_u16_be(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn push_ext_header(out: &mut Vec<u8>, ext_type: u16, ext_len: usize) {
    push_u16_be(out, ext_type);
    push_u16_be(out, ext_len as u16);
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn derive_distinct_inner_ech_sni(
    knock_key: &[u8; 32],
    client_random: &[u8; 32],
    outer_sni: &str,
) -> String {
    let mut h = ZeroizingHasher::new_keyed(knock_key);
    h.update(b"morphpq.v4.shell2.ech.inner_sni");
    h.update(client_random);
    h.update(outer_sni.as_bytes());
    let d = h.finalize();
    let b = d.as_bytes();
    let tag_hex = format!("{:02x}{:02x}{:02x}{:02x}", b[0], b[1], b[2], b[3]);
    let trimmed = outer_sni.trim_start_matches("www.");
    let candidate = format!("h2-{tag_hex}.internal.{trimmed}");
    if candidate.len() <= 100 {
        candidate
    } else {
        format!("h2-{tag_hex}.internal.example.net")
    }
}

/// Extract outer `server_name` (`0x0000`) and decrypt + authenticate RFC 9849 HPKE `ClientECH` (`0xFE0D`).
pub fn verify_client_hello_hpke_ech(
    verifier: &Tls13KnockVerifier,
    record: &[u8],
) -> Option<(String, String)> {
    if record.len() < 78 {
        return None;
    }
    let mut client_random = [0u8; 32];
    client_random.copy_from_slice(&record[11..43]);

    let mut off = 76usize;
    let cs_len = u16::from_be_bytes([record[off], record[off + 1]]) as usize;
    off = off.checked_add(2)?.checked_add(cs_len)?;
    if off + 1 > record.len() {
        return None;
    }
    let comp_len = record[off] as usize;
    off = off.checked_add(1)?.checked_add(comp_len)?;
    if off + 2 > record.len() {
        return None;
    }
    let exts_len = u16::from_be_bytes([record[off], record[off + 1]]) as usize;
    off += 2;
    let exts_end = off.checked_add(exts_len)?;
    if exts_end != record.len() {
        return None;
    }

    let mut outer_sni: Option<String> = None;
    let mut ech_body: Option<&[u8]> = None;
    while off + 4 <= exts_end {
        let ext_type = u16::from_be_bytes([record[off], record[off + 1]]);
        let ext_len = u16::from_be_bytes([record[off + 2], record[off + 3]]) as usize;
        off += 4;
        let ext_end = off.checked_add(ext_len)?;
        if ext_end > exts_end {
            return None;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            let name_len = u16::from_be_bytes([record[off + 3], record[off + 4]]) as usize;
            if 5 + name_len == ext_len && record[off + 2] == 0x00 {
                outer_sni = core::str::from_utf8(&record[off + 5..ext_end])
                    .ok()
                    .map(str::to_string);
            }
        } else if ext_type == crate::hpke_ech::ECH_EXTENSION_TYPE {
            ech_body = Some(&record[off..ext_end]);
        }
        off = ext_end;
    }

    let outer = outer_sni?;
    let body = ech_body?;
    let ech_cfg =
        crate::hpke_ech::EchNodeConfig::derive_from_knock_key(&verifier.knock_key, &outer);
    let inner =
        crate::hpke_ech::decrypt_rfc9849_client_ech_body(&ech_cfg, body, &client_random).ok()?;
    if inner.is_empty() {
        return None;
    }
    Some((outer, inner))
}

pub fn verify_client_hello_split_ech(
    verifier: &Tls13KnockVerifier,
    record: &[u8],
) -> Option<(String, String)> {
    let (outer, inner) = verify_client_hello_hpke_ech(verifier, record)?;
    if inner == outer {
        return None;
    }
    Some((outer, inner))
}

enum HsAstProgress {
    Complete,
    NeedMore,
    Invalid,
}

fn check_server_hs_ast_progress(buf: &[u8], expected_fin_vd: &[u8]) -> HsAstProgress {
    let expected_order = [0x08u8, 0x0B, 0x0F, 0x14];
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos < buf.len() {
        if count >= 4 {
            return HsAstProgress::Invalid;
        }
        if pos + 4 > buf.len() {
            return HsAstProgress::NeedMore;
        }
        let msg_type = buf[pos];
        if msg_type != expected_order[count] {
            return HsAstProgress::Invalid;
        }
        let msg_len =
            ((buf[pos + 1] as usize) << 16) | ((buf[pos + 2] as usize) << 8) | (buf[pos + 3] as usize);
        if msg_len > 32_768 {
            return HsAstProgress::Invalid;
        }
        let msg_end = pos + 4 + msg_len;
        if msg_end > buf.len() {
            return HsAstProgress::NeedMore;
        }
        if msg_type == 0x14
            && (msg_len != expected_fin_vd.len()
                || buf[pos + 4..msg_end].ct_eq(expected_fin_vd).unwrap_u8() != 1)
        {
            return HsAstProgress::Invalid;
        }
        count += 1;
        pos = msg_end;
    }
    if count == 4 {
        HsAstProgress::Complete
    } else {
        HsAstProgress::NeedMore
    }
}

#[cfg(test)]
mod c53_04_tests {
    use super::*;

    #[tokio::test]
    async fn c53_04_shell2_enforces_split_ech_sni_rfc9849_accept_confirmation_and_tls13_hs_ast() {
        let mut rng = OsRng;
        let obfs = ObfsKey::from_bytes([0x77u8; 32]);
        let verifier = Tls13KnockVerifier::with_obfs_key(&obfs);

        let (ch, _secret) = verifier
            .build_client_hello_split_ech_with_hybrid_secret(
                &mut rng,
                "cdn.example.net",
                None,
                1_796_635_000,
            )
            .unwrap();
        let (outer_sni, inner_sni) =
            verify_client_hello_split_ech(&verifier, &ch).expect("valid split ECH");
        assert_eq!(outer_sni, "cdn.example.net");
        assert_ne!(
            inner_sni, outer_sni,
            "inner ECH target SNI must never equal outer public_name"
        );
        assert!(inner_sni.contains(".internal."));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let v_srv = verifier.clone();
        let srv_task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let cache = Mutex::new(KnockReplayCache::default());
            match inspect_shell2_initial_flight(sock, &v_srv, Some(&cache), Duration::from_secs(5))
                .await
                .unwrap()
            {
                Shell2InitialFlight::MorphPq(mut s) => {
                    let msg = s.read_frame().await.unwrap();
                    s.write_frame(&msg).await.unwrap();
                }
                _ => panic!("expected authentic MorphPQ Shell 2 upgrade"),
            }
        });

        let mut cli = connect_shell2_with_obfs(addr, &obfs, "cdn.example.net")
            .await
            .unwrap();
        cli.write_frame(b"c53-04-ech-verified").await.unwrap();
        let echoed = cli.read_frame().await.unwrap();
        assert_eq!(echoed, b"c53-04-ech-verified");
        srv_task.await.unwrap();
    }

    #[tokio::test]
    async fn shell2_v33_ja4s_hrr_multi_record_nst_and_first_error_encrypted_fatal_alert() {
        let obfs = ObfsKey::from_bytes([0x92u8; 32]);
        let verifier = Tls13KnockVerifier::with_obfs_key(&obfs);

        // 1. JA4S distinguishes [0x002B, 0x0033] vs [0x0033, 0x002B] and 0x1302 vs 0x1301!
        let prof_a = DecoyTlsProfile {
            calibrated_live_tls: true,
            cipher_suite: 0x1302,
            key_share_mode: DecoyKeyShareMode::ClassicalX25519 {
                hrr_on_pq_only: true,
            },
            sh_ext_order: vec![0x0033, 0x002B],
            hrr_ext_order: vec![0x0033, 0x002B],
            emits_middlebox_ccs: true,
            server_flight_records: vec![42, 960, 108, 69],
            post_finished_nst_records: vec![240, 240],
        };
        let prof_b = DecoyTlsProfile::synthetic_openssl35_default();

        let hrr_a = build_hrr_record(&[0x11; 32], &prof_a);
        let hrr_b = build_hrr_record(&[0x11; 32], &prof_b);
        let ja4s_a = compute_ja4s_fingerprint(&hrr_a).unwrap();
        let ja4s_b = compute_ja4s_fingerprint(&hrr_b).unwrap();
        assert_ne!(ja4s_a, ja4s_b, "JA4S must reflect wire extension order and cipher suite");
        assert!(ja4s_a.starts_with("t130200_1302_"));
        assert!(ja4s_b.starts_with("t130200_1301_"));

        // 2. Full 2-RTT HRR (0x001D) + 0x1302 SHA-384 69B Client Finished + 4-record server flight
        //    + 2 post-Finished NewSessionTicket records + first-error 24B encrypted Alert(2, 20)!
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let v_srv = verifier.clone();
        let prof_srv = prof_a.clone();

        let srv_task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let cache = Mutex::new(KnockReplayCache::default());
            match inspect_shell2_initial_flight_with_profile(
                sock,
                &v_srv,
                Some(&cache),
                &prof_srv,
                Duration::from_secs(5),
            )
            .await
            .unwrap()
            {
                Shell2InitialFlight::MorphPq(mut s) => {
                    let msg = s.read_frame().await.unwrap();
                    assert_eq!(msg, b"hrr-0x1302-nst-ok");
                    s.write_frame(b"server-reply-after-nst").await.unwrap();
                    // Next frame from client will be bit-flipped -> read_frame MUST emit 24B Alert(2, 20) + FIN!
                    let err = s.read_frame().await;
                    assert_eq!(err, Err(WireError::SilentDrop));
                }
                _ => panic!("expected MorphPq upgrade"),
            }
        });

        let mut cli = connect_shell2_with_obfs(addr, &obfs, "nginx.example.org")
            .await
            .unwrap();
        cli.write_frame(b"hrr-0x1302-nst-ok").await.unwrap();
        // Client transparently absorbs the 2 post-Finished NewSessionTicket 0x17 records!
        let reply = cli.read_frame().await.unwrap();
        assert_eq!(reply, b"server-reply-after-nst");
        assert_eq!(cli.nst_absorbed, 2);

        // Bit-flip a post-handshake 0x17 record on raw TCP -> verify server sends exact 24 B
        // encrypted TLS 1.3 Alert ([0x17, 0x03, 0x03, 0x00, 0x13, <19B AEAD>]) + immediate TCP FIN!
        let mut raw_tcp = cli.into_inner();
        let mut corrupt_rec = vec![0x17, 0x03, 0x03, 0x00, 40];
        corrupt_rec.extend_from_slice(&[0xDE; 40]);
        raw_tcp.write_all(&corrupt_rec).await.unwrap();
        raw_tcp.flush().await.unwrap();

        let mut alert_wire = Vec::new();
        raw_tcp.read_to_end(&mut alert_wire).await.unwrap();
        assert_eq!(
            alert_wire.len(),
            SHELL2_ENCRYPTED_FATAL_ALERT_WIRE_LEN,
            "server must emit exact 24 B encrypted Alert(2, 20) followed immediately by TCP FIN"
        );
        assert_eq!(&alert_wire[..5], &[0x17, 0x03, 0x03, 0x00, 0x13]);
        srv_task.await.unwrap();
    }
}
