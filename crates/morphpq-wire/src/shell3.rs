// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-MorphPQ-Commercial

//! Shell 3 (`WssCdn`, ID `0x03`): RFC 6455 binary WebSocket / HTTP-Upgrade framing for
//! CDN fronting (`wss://<host>/<path>`, `SPEC.md` §6).
//!
//! Note: The internal minimal SHA-1 implementation is used EXCLUSIVELY for RFC 6455
//! HTTP `Sec-WebSocket-Accept` handshake compliance (interoperability with Nginx/Cloudflare CDNs)
//! and is NEVER used for MorphPQ cryptography.

use rand_core::{OsRng, RngCore};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex as AsyncMutex;

use crate::WireError;

/// Maximum binary WebSocket frame (or reassembled RFC 6455 §5.4 fragmented message) payload (`64 KiB`).
pub const MAX_WS_FRAME_LEN: usize = 65_536;
/// Maximum RFC 6455 §5.4 continuation fragments permitted for a single binary message (`DPI-05`).
pub const MAX_WS_CONTINUATION_FRAMES: usize = 64;
/// Maximum HTTP Upgrade header size accepted during Shell 3 handshake (`8 KiB`).
const MAX_HTTP_UPGRADE_LEN: usize = 8_192;

const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const WS_OPCODE_CONTINUATION: u8 = 0x00;
const WS_OPCODE_BINARY: u8 = 0x02;
const WS_OPCODE_CLOSE: u8 = 0x08;
const WS_OPCODE_PING: u8 = 0x09;
const WS_OPCODE_PONG: u8 = 0x0A;

/// Parsed HTTP/1.1 WebSocket Upgrade request from a CDN or client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WssUpgradeRequest {
    pub path: String,
    pub host: String,
    pub ws_key: String,
}

/// Compute the RFC 6455 `Sec-WebSocket-Accept` header value for a given `Sec-WebSocket-Key`.
pub fn compute_ws_accept_key(ws_key_b64: &str) -> String {
    let mut input = Vec::with_capacity(ws_key_b64.len() + WS_GUID.len());
    input.extend_from_slice(ws_key_b64.trim().as_bytes());
    input.extend_from_slice(WS_GUID);
    let digest = rfc6455_sha1(&input);
    base64_encode(&digest)
}

/// Return a target-OS-coherent Chromium 133 `User-Agent` matching the compiled platform and outer
/// JA4/ALPS `0x44CD` TLS 1.3 profile (`C53-04`), eliminating advertising `"Windows NT 10.0"` on
/// Android, iOS, Linux, or macOS.
pub const fn platform_coherent_ws_user_agent() -> &'static str {
    if cfg!(target_os = "android") {
        "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Mobile Safari/537.36"
    } else if cfg!(target_os = "ios") {
        "Mozilla/5.0 (iPhone; CPU iPhone OS 18_3 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/133.0.0.0 Mobile/15E148 Safari/604.1"
    } else if cfg!(target_os = "macos") {
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"
    } else if cfg!(target_os = "linux") {
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"
    } else {
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"
    }
}

fn is_safe_http_header_value(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 256
        && v.bytes()
            .all(|b| (0x20..=0x7E).contains(&b) && b != b'\r' && b != b'\n')
}

/// Build an RFC 6455 HTTP/1.1 WebSocket Upgrade request with a platform-coherent `User-Agent`
/// (or an explicit caller-provided `custom_user_agent`) and browser-accurate `Sec-Fetch-*` headers (`C53-04`).
pub fn build_http_upgrade_request_with_ua(
    host: &str,
    path: &str,
    ws_key_b64: &str,
    custom_user_agent: Option<&str>,
) -> Result<Vec<u8>, WireError> {
    if !is_safe_http_token(host)
        || !is_safe_http_path(path)
        || !is_safe_http_token(ws_key_b64)
        || host.is_empty()
        || !path.starts_with('/')
        || ws_key_b64.is_empty()
    {
        return Err(WireError::InvalidConfig);
    }
    let ua = match custom_user_agent {
        Some(custom) => {
            if !is_safe_http_header_value(custom) {
                return Err(WireError::InvalidConfig);
            }
            custom
        }
        None => platform_coherent_ws_user_agent(),
    };
    let origin_prefix = "https:";

    let req = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Connection: Upgrade\r\n\
         Pragma: no-cache\r\n\
         Cache-Control: no-cache\r\n\
         User-Agent: {ua}\r\n\
         Upgrade: websocket\r\n\
         Origin: {origin_prefix}//{host}\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Accept-Language: en-US,en;q=0.9\r\n\
         Sec-Fetch-Dest: websocket\r\n\
         Sec-Fetch-Mode: websocket\r\n\
         Sec-Fetch-Site: same-origin\r\n\
         Sec-WebSocket-Key: {ws_key_b64}\r\n\r\n"
    );
    Ok(req.into_bytes())
}

/// Build an RFC 6455 HTTP/1.1 WebSocket Upgrade request using [`platform_coherent_ws_user_agent`].
pub fn build_http_upgrade_request(
    host: &str,
    path: &str,
    ws_key_b64: &str,
) -> Result<Vec<u8>, WireError> {
    build_http_upgrade_request_with_ua(host, path, ws_key_b64, None)
}

/// Parse and validate an incoming HTTP/1.1 WebSocket Upgrade request.
pub fn parse_http_upgrade_request(raw: &[u8]) -> Result<WssUpgradeRequest, WireError> {
    if raw.len() > MAX_HTTP_UPGRADE_LEN {
        return Err(WireError::SilentDrop);
    }
    let text = core::str::from_utf8(raw).map_err(|_| WireError::SilentDrop)?;
    let header_block = text
        .split_once("\r\n\r\n")
        .map(|(head, _)| head)
        .ok_or(WireError::SilentDrop)?;
    let mut lines = header_block.split("\r\n");

    let request_line = lines.next().ok_or(WireError::SilentDrop)?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or(WireError::SilentDrop)?;
    let path = parts.next().ok_or(WireError::SilentDrop)?;
    let version = parts.next().ok_or(WireError::SilentDrop)?;
    if method != "GET"
        || !path.starts_with('/')
        || !is_safe_http_path(path)
        || version != "HTTP/1.1"
        || parts.next().is_some()
    {
        return Err(WireError::SilentDrop);
    }

    let mut host = None;
    let mut upgrade_ok = false;
    let mut connection_ok = false;
    let mut version_ok = false;
    let mut ws_key = None;

    for line in lines {
        if line.is_empty() {
            return Err(WireError::SilentDrop);
        }
        let (name, value) = line.split_once(':').ok_or(WireError::SilentDrop)?;
        let val = value.trim();
        if name.eq_ignore_ascii_case("host") {
            if host.is_some() || val.is_empty() || !is_safe_http_token(val) {
                return Err(WireError::SilentDrop);
            }
            host = Some(val.to_string());
        } else if name.eq_ignore_ascii_case("upgrade") {
            upgrade_ok = val.eq_ignore_ascii_case("websocket");
        } else if name.eq_ignore_ascii_case("connection") {
            connection_ok = val
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"));
        } else if name.eq_ignore_ascii_case("sec-websocket-version") {
            version_ok = val == "13";
        } else if name.eq_ignore_ascii_case("sec-websocket-key") {
            if ws_key.is_some() || val.is_empty() || !is_safe_http_token(val) {
                return Err(WireError::SilentDrop);
            }
            ws_key = Some(val.to_string());
        }
    }

    if !upgrade_ok || !connection_ok || !version_ok {
        return Err(WireError::SilentDrop);
    }

    Ok(WssUpgradeRequest {
        path: path.to_string(),
        host: host.ok_or(WireError::SilentDrop)?,
        ws_key: ws_key.ok_or(WireError::SilentDrop)?,
    })
}

/// Build an RFC 6455 `101 Switching Protocols` response matching `ws_key_b64`.
pub fn build_http_upgrade_response(ws_key_b64: &str) -> Vec<u8> {
    let accept = compute_ws_accept_key(ws_key_b64);
    format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    )
    .into_bytes()
}

/// Verify an HTTP/1.1 `101 Switching Protocols` WebSocket Upgrade response in constant time.
pub fn verify_http_upgrade_response(raw: &[u8], expected_ws_key: &str) -> Result<(), WireError> {
    if raw.len() > MAX_HTTP_UPGRADE_LEN {
        return Err(WireError::SilentDrop);
    }
    let text = core::str::from_utf8(raw).map_err(|_| WireError::SilentDrop)?;
    let header_block = text
        .split_once("\r\n\r\n")
        .map(|(head, _)| head)
        .ok_or(WireError::SilentDrop)?;
    let mut lines = header_block.split("\r\n");

    let status_line = lines.next().ok_or(WireError::SilentDrop)?;
    if !status_line.starts_with("HTTP/1.1 101") {
        return Err(WireError::SilentDrop);
    }

    let expected_accept = compute_ws_accept_key(expected_ws_key);
    let mut upgrade_ok = false;
    let mut connection_ok = false;
    let mut accept_seen = false;
    let mut accept_ok = false;

    for line in lines {
        if line.is_empty() {
            return Err(WireError::SilentDrop);
        }
        let (name, value) = line.split_once(':').ok_or(WireError::SilentDrop)?;
        let val = value.trim();
        if name.eq_ignore_ascii_case("upgrade") {
            upgrade_ok = val.eq_ignore_ascii_case("websocket");
        } else if name.eq_ignore_ascii_case("connection") {
            connection_ok = val
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"));
        } else if name.eq_ignore_ascii_case("sec-websocket-accept") {
            if accept_seen {
                return Err(WireError::SilentDrop);
            }
            accept_seen = true;
            let vb = val.as_bytes();
            let eb = expected_accept.as_bytes();
            if vb.len() == eb.len() && vb.ct_eq(eb).unwrap_u8() == 1 {
                accept_ok = true;
            }
        }
    }

    if upgrade_ok && connection_ok && accept_ok {
        Ok(())
    } else {
        Err(WireError::SilentDrop)
    }
}

/// Encode a single RFC 6455 binary WebSocket frame (`FIN=1, opcode=0x02`).
///
/// Pass `Some(mask_key)` for client-to-server frames (mandatory per RFC 6455 §5.1)
/// or `None` for server-to-client frames.
pub fn encode_ws_binary_frame(
    payload: &[u8],
    mask_key: Option<[u8; 4]>,
) -> Result<Vec<u8>, WireError> {
    encode_ws_frame(WS_OPCODE_BINARY, payload, mask_key)
}

fn encode_ws_frame_with_fin(
    fin: bool,
    opcode: u8,
    payload: &[u8],
    mask_key: Option<[u8; 4]>,
) -> Result<Vec<u8>, WireError> {
    if payload.len() > MAX_WS_FRAME_LEN {
        return Err(WireError::InvalidFrame);
    }

    let fin_bit = if fin { 0x80 } else { 0x00 };
    let mask_bit = if mask_key.is_some() { 0x80 } else { 0x00 };
    let mut out = Vec::with_capacity(14 + payload.len());
    out.push(fin_bit | (opcode & 0x0F));

    if payload.len() <= 125 {
        out.push(mask_bit | (payload.len() as u8));
    } else if payload.len() <= u16::MAX as usize {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }

    if let Some(mask) = mask_key {
        out.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ mask[i & 3]);
        }
    } else {
        out.extend_from_slice(payload);
    }

    Ok(out)
}

fn encode_ws_frame(
    opcode: u8,
    payload: &[u8],
    mask_key: Option<[u8; 4]>,
) -> Result<Vec<u8>, WireError> {
    encode_ws_frame_with_fin(true, opcode, payload, mask_key)
}

/// Decode one single-frame RFC 6455 binary WebSocket frame (`FIN=1, opcode=0x02`) from `buf`.
///
/// Returns `(payload, total_bytes_consumed)`. Returns `WireError::Incomplete` if `buf`
/// does not yet hold the complete frame, or `WireError::SilentDrop` on protocol violation.
pub fn decode_ws_binary_frame(
    buf: &[u8],
    require_masked: bool,
) -> Result<(Vec<u8>, usize), WireError> {
    let (fin, opcode, payload, consumed) = decode_ws_frame_raw(buf, require_masked)?;
    if !fin || opcode != WS_OPCODE_BINARY {
        return Err(WireError::SilentDrop);
    }
    Ok((payload, consumed))
}

fn decode_ws_frame_raw(
    buf: &[u8],
    require_masked: bool,
) -> Result<(bool, u8, Vec<u8>, usize), WireError> {
    if buf.len() < 2 {
        return Err(WireError::Incomplete);
    }
    let fin = (buf[0] & 0x80) != 0;
    let rsv = buf[0] & 0x70;
    let opcode = buf[0] & 0x0F;
    if rsv != 0 {
        return Err(WireError::SilentDrop);
    }
    // RFC 6455 §5.5: control frames (MSB bit 3 set: CLOSE/PING/PONG) MUST NOT be fragmented.
    if (opcode & 0x08) != 0 && !fin {
        return Err(WireError::SilentDrop);
    }

    let masked = (buf[1] & 0x80) != 0;
    if masked != require_masked {
        return Err(WireError::SilentDrop);
    }

    let len7 = buf[1] & 0x7F;
    let mut offset = 2usize;
    let payload_len: usize = match len7 {
        0..=125 => len7 as usize,
        126 => {
            if buf.len() < offset + 2 {
                return Err(WireError::Incomplete);
            }
            let l = u16::from_be_bytes([buf[offset], buf[offset + 1]]) as usize;
            // RFC 6455 §5.2: reject non-minimal 16-bit payload length encoding.
            if l < 126 {
                return Err(WireError::SilentDrop);
            }
            offset += 2;
            l
        }
        127 => {
            if buf.len() < offset + 8 {
                return Err(WireError::Incomplete);
            }
            let l_u64 = u64::from_be_bytes([
                buf[offset],
                buf[offset + 1],
                buf[offset + 2],
                buf[offset + 3],
                buf[offset + 4],
                buf[offset + 5],
                buf[offset + 6],
                buf[offset + 7],
            ]);
            // RFC 6455 §5.2: MSB must be 0 and length must require 64-bit encoding (> 65535).
            if (l_u64 & (1u64 << 63)) != 0 || l_u64 <= u16::MAX as u64 {
                return Err(WireError::SilentDrop);
            }
            offset += 8;
            usize::try_from(l_u64).map_err(|_| WireError::SilentDrop)?
        }
        _ => unreachable!(),
    };

    if payload_len > MAX_WS_FRAME_LEN {
        return Err(WireError::SilentDrop);
    }
    // RFC 6455 §5.5: all control frames (opcode MSB bit 3 = 1: CLOSE/PING/PONG) MUST have
    // payload length <= 125 bytes.
    if (opcode & 0x08) != 0 && payload_len > MAX_WS_CONTROL_PAYLOAD_LEN {
        return Err(WireError::SilentDrop);
    }

    let mask_key = if masked {
        if buf.len() < offset + 4 {
            return Err(WireError::Incomplete);
        }
        let m = [buf[offset], buf[offset + 1], buf[offset + 2], buf[offset + 3]];
        offset += 4;
        Some(m)
    } else {
        None
    };

    let total_len = offset
        .checked_add(payload_len)
        .ok_or(WireError::SilentDrop)?;
    if buf.len() < total_len {
        return Err(WireError::Incomplete);
    }

    let raw_payload = &buf[offset..total_len];
    let payload = if let Some(mask) = mask_key {
        let mut out = Vec::with_capacity(payload_len);
        for (i, &b) in raw_payload.iter().enumerate() {
            out.push(b ^ mask[i & 3]);
        }
        out
    } else {
        raw_payload.to_vec()
    };

    Ok((fin, opcode, payload, total_len))
}

/// RFC 6455 §5.5 maximum payload size for control frames (`CLOSE`, `PING`, `PONG`).
pub const MAX_WS_CONTROL_PAYLOAD_LEN: usize = 125;
/// Maximum consecutive `PING` control frames accepted without an intervening `BINARY` data frame
/// (`AUD-40` ping-flood protection).
pub const MAX_CONSECUTIVE_PINGS: usize = 16;

/// Async RFC 6455 binary WebSocket frame stream for Shell 3 CDN fronting.
///
/// Supports RFC 6455 §5.4 fragmented binary messages (`FIN=0` + `opcode=0x00` continuation frames,
/// bounded by [`MAX_WS_FRAME_LEN`] and [`MAX_WS_CONTINUATION_FRAMES`]) and persists
/// `consecutive_pings` on the stream struct so `tokio::select!` cancellations never reset the
/// ping-flood guard (`DPI-05`, `DOS-04`).
pub struct WssFrameStream<S> {
    stream: S,
    is_client: bool,
    read_buf: Vec<u8>,
    frag_buf: Option<Vec<u8>>,
    frag_count: usize,
    consecutive_pings: usize,
}

impl<S: AsyncRead + AsyncWrite + Unpin> WssFrameStream<S> {
    /// Perform client-side HTTP/1.1 WebSocket Upgrade over `stream` (typically already TLS-wrapped).
    pub async fn client_handshake(
        mut stream: S,
        host: &str,
        path: &str,
    ) -> Result<Self, WireError> {
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        let ws_key = base64_encode(&nonce);

        let req = build_http_upgrade_request(host, path, &ws_key)?;
        stream.write_all(&req).await?;
        stream.flush().await?;

        let (header_bytes, leftover) = read_http_headers(&mut stream).await?;
        verify_http_upgrade_response(&header_bytes, &ws_key)?;

        Ok(Self {
            stream,
            is_client: true,
            read_buf: leftover,
            frag_buf: None,
            frag_count: 0,
            consecutive_pings: 0,
        })
    }

    /// Perform server-side HTTP/1.1 WebSocket Upgrade over `stream`.
    pub async fn server_handshake(
        mut stream: S,
        expected_path: Option<&str>,
    ) -> Result<(Self, WssUpgradeRequest), WireError> {
        let (header_bytes, leftover) = read_http_headers(&mut stream).await?;
        let req = parse_http_upgrade_request(&header_bytes)?;
        if let Some(exp) = expected_path {
            if req.path != exp {
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 404 Not Found\r\nServer: nginx\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 14\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n404 Not Found\n",
                    )
                    .await;
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
                return Err(WireError::SilentDrop);
            }
        }

        let resp = build_http_upgrade_response(&req.ws_key);
        stream.write_all(&resp).await?;
        stream.flush().await?;

        Ok((
            Self {
                stream,
                is_client: false,
                read_buf: leftover,
                frag_buf: None,
                frag_count: 0,
                consecutive_pings: 0,
            },
            req,
        ))
    }

    /// Send one MorphPQ binary frame over the WebSocket stream.
    pub async fn write_frame(&mut self, payload: &[u8]) -> Result<(), WireError> {
        write_ws_opcode(&mut self.stream, WS_OPCODE_BINARY, payload, self.is_client).await
    }

    /// Receive the next MorphPQ binary frame (reassembling RFC 6455 §5.4 continuation frames,
    /// automatically answering bounded RFC 6455 Ping frames, and replying with CLOSE on CLOSE).
    pub async fn read_frame(&mut self) -> Result<Vec<u8>, WireError> {
        loop {
            match read_ws_event(
                &mut self.stream,
                &mut self.read_buf,
                &mut self.frag_buf,
                &mut self.frag_count,
                !self.is_client,
            )
            .await?
            {
                WssReadEvent::Binary(payload) => {
                    self.consecutive_pings = 0;
                    return Ok(payload);
                }
                WssReadEvent::Ping(payload) => {
                    self.consecutive_pings += 1;
                    if self.consecutive_pings > MAX_CONSECUTIVE_PINGS {
                        return Err(WireError::SilentDrop);
                    }
                    write_ws_opcode(&mut self.stream, WS_OPCODE_PONG, &payload, self.is_client)
                        .await?;
                }
                WssReadEvent::Close(payload) => {
                    let close_echo = if payload.len() >= 2 { &payload[..2] } else { &[] };
                    let _ = write_ws_opcode(
                        &mut self.stream,
                        WS_OPCODE_CLOSE,
                        close_echo,
                        self.is_client,
                    )
                    .await;
                    return Err(WireError::Closed);
                }
            }
        }
    }

    /// Split into independent full-duplex read and write halves so a blocked receiver never
    /// starves concurrent outbound WebSocket writes.
    pub fn into_split(self) -> (WssFrameReader<ReadHalf<S>>, WssFrameWriter<WriteHalf<S>>) {
        let (reader, writer) = tokio::io::split(self.stream);
        (
            WssFrameReader {
                reader,
                is_client: self.is_client,
                read_buf: self.read_buf,
                frag_buf: self.frag_buf,
                frag_count: self.frag_count,
                consecutive_pings: self.consecutive_pings,
            },
            WssFrameWriter {
                writer,
                is_client: self.is_client,
            },
        )
    }

    /// Extract the underlying transport stream.
    pub fn into_inner(self) -> S {
        self.stream
    }
}

/// Event yielded by a split Shell 3 WebSocket reader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WssReadEvent {
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Close(Vec<u8>),
}

/// Independent full-duplex read half of a Shell 3 [`WssFrameStream`].
pub struct WssFrameReader<R> {
    reader: R,
    is_client: bool,
    read_buf: Vec<u8>,
    frag_buf: Option<Vec<u8>>,
    frag_count: usize,
    consecutive_pings: usize,
}

impl<R: AsyncRead + Unpin> WssFrameReader<R> {
    /// Read the next WebSocket data, Ping, or Close event without acquiring any write lock.
    pub async fn read_event(&mut self) -> Result<WssReadEvent, WireError> {
        read_ws_event(
            &mut self.reader,
            &mut self.read_buf,
            &mut self.frag_buf,
            &mut self.frag_count,
            !self.is_client,
        )
        .await
    }

    /// Receive the next binary frame; if an RFC 6455 `PING` arrives, briefly acquires `writer`
    /// ONLY to emit the matching `PONG` frame (bounded by `MAX_CONSECUTIVE_PINGS`), and responds
    /// to incoming `CLOSE` frames with a best-effort `CLOSE` before returning `WireError::Closed`.
    pub async fn read_frame_with_pong<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &AsyncMutex<WssFrameWriter<W>>,
    ) -> Result<Vec<u8>, WireError> {
        loop {
            match self.read_event().await? {
                WssReadEvent::Binary(payload) => {
                    self.consecutive_pings = 0;
                    return Ok(payload);
                }
                WssReadEvent::Ping(payload) => {
                    self.consecutive_pings += 1;
                    if self.consecutive_pings > MAX_CONSECUTIVE_PINGS {
                        return Err(WireError::SilentDrop);
                    }
                    let mut tx = writer.lock().await;
                    tx.write_pong(&payload).await?;
                }
                WssReadEvent::Close(payload) => {
                    let close_echo = if payload.len() >= 2 { &payload[..2] } else { &[] };
                    let mut tx = writer.lock().await;
                    let _ = tx.write_close(close_echo).await;
                    return Err(WireError::Closed);
                }
            }
        }
    }
}

/// Independent full-duplex write half of a Shell 3 [`WssFrameStream`].
pub struct WssFrameWriter<W> {
    writer: W,
    is_client: bool,
}

impl<W: AsyncWrite + Unpin> WssFrameWriter<W> {
    /// Send one MorphPQ binary WebSocket frame.
    pub async fn write_frame(&mut self, payload: &[u8]) -> Result<(), WireError> {
        write_ws_opcode(&mut self.writer, WS_OPCODE_BINARY, payload, self.is_client).await
    }

    /// Send an RFC 6455 `PONG` control frame echoing `payload`.
    pub async fn write_pong(&mut self, payload: &[u8]) -> Result<(), WireError> {
        write_ws_opcode(&mut self.writer, WS_OPCODE_PONG, payload, self.is_client).await
    }

    /// Send an RFC 6455 `CLOSE` control frame echoing optional status code bytes.
    pub async fn write_close(&mut self, payload: &[u8]) -> Result<(), WireError> {
        let capped = &payload[..payload.len().min(MAX_WS_CONTROL_PAYLOAD_LEN)];
        write_ws_opcode(&mut self.writer, WS_OPCODE_CLOSE, capped, self.is_client).await
    }
}

async fn write_ws_opcode<W: AsyncWrite + Unpin>(
    writer: &mut W,
    opcode: u8,
    payload: &[u8],
    is_client: bool,
) -> Result<(), WireError> {
    // Anti-DPI WebSocket Continuation Chunking (`P0-07`): split handshake-scale binary payloads
    // (`> 1,600 B`, covering `3,316 B` ClientHello and `1,684 B` ServerHello) across `2..=4`
    // randomized RFC 6455 §5.4 continuation frames AND coalesce them into a single buffer before
    // `write_all` so normal L3 data packets never suffer 2..4x outer TLS record amplification.
    if opcode == WS_OPCODE_BINARY && payload.len() > 1_600 && payload.len() <= MAX_WS_FRAME_LEN {
        let parts = 2 + ((OsRng.next_u32() as usize) % 3); // 2, 3, or 4 fragments
        let mut coalesced = Vec::with_capacity(payload.len() + parts * 14);
        let mut offset = 0usize;
        for idx in 0..parts {
            let remaining = payload.len() - offset;
            let is_last = idx + 1 == parts;
            let chunk_len = if is_last {
                remaining
            } else {
                let parts_left = parts - idx;
                let avg = remaining / parts_left;
                let jitter_span = (avg / 2).max(1);
                let min_c = avg.saturating_sub(jitter_span / 2).max(64);
                let max_c = (min_c + jitter_span).min(remaining.saturating_sub(parts_left - 1));
                if max_c > min_c {
                    min_c + ((OsRng.next_u32() as usize) % (max_c - min_c + 1))
                } else {
                    min_c.min(remaining)
                }
            };
            let mask = if is_client {
                let mut m = [0u8; 4];
                OsRng.fill_bytes(&mut m);
                Some(m)
            } else {
                None
            };
            let frag_opcode = if idx == 0 {
                WS_OPCODE_BINARY
            } else {
                WS_OPCODE_CONTINUATION
            };
            let frame = encode_ws_frame_with_fin(
                is_last,
                frag_opcode,
                &payload[offset..offset + chunk_len],
                mask,
            )?;
            coalesced.extend_from_slice(&frame);
            offset += chunk_len;
        }
        writer.write_all(&coalesced).await?;
        writer.flush().await?;
        return Ok(());
    }

    let mask = if is_client {
        let mut m = [0u8; 4];
        OsRng.fill_bytes(&mut m);
        Some(m)
    } else {
        None
    };
    let frame = encode_ws_frame(opcode, payload, mask)?;
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_ws_event<R: AsyncRead + Unpin>(
    reader: &mut R,
    read_buf: &mut Vec<u8>,
    frag_buf: &mut Option<Vec<u8>>,
    frag_count: &mut usize,
    require_masked: bool,
) -> Result<WssReadEvent, WireError> {
    loop {
        match decode_ws_frame_raw(read_buf, require_masked) {
            Ok((fin, opcode, payload, consumed)) => {
                read_buf.drain(..consumed);
                match opcode {
                    // RFC 6455 §5.5: control frames may be injected mid-fragment without disturbing frag_buf.
                    WS_OPCODE_PING => return Ok(WssReadEvent::Ping(payload)),
                    WS_OPCODE_PONG => continue,
                    WS_OPCODE_CLOSE => return Ok(WssReadEvent::Close(payload)),
                    WS_OPCODE_BINARY => {
                        if frag_buf.is_some() {
                            // Interleaved BINARY before previous fragmented message completed -> violation.
                            return Err(WireError::SilentDrop);
                        }
                        if fin {
                            return Ok(WssReadEvent::Binary(payload));
                        }
                        *frag_buf = Some(payload);
                        *frag_count = 1;
                    }
                    WS_OPCODE_CONTINUATION => {
                        let Some(acc) = frag_buf.as_mut() else {
                            // Stray continuation frame with no active fragmented message -> violation.
                            return Err(WireError::SilentDrop);
                        };
                        *frag_count += 1;
                        if *frag_count > MAX_WS_CONTINUATION_FRAMES {
                            return Err(WireError::SilentDrop);
                        }
                        let new_len = acc
                            .len()
                            .checked_add(payload.len())
                            .ok_or(WireError::SilentDrop)?;
                        if new_len > MAX_WS_FRAME_LEN {
                            return Err(WireError::SilentDrop);
                        }
                        acc.extend_from_slice(&payload);
                        if fin {
                            let assembled = frag_buf.take().unwrap_or_default();
                            *frag_count = 0;
                            return Ok(WssReadEvent::Binary(assembled));
                        }
                    }
                    _ => return Err(WireError::SilentDrop),
                }
            }
            Err(WireError::Incomplete) => {
                let mut tmp = [0u8; 2048];
                let n = reader.read(&mut tmp).await?;
                if n == 0 {
                    return Err(WireError::Closed);
                }
                read_buf.extend_from_slice(&tmp[..n]);
                if read_buf.len() > MAX_WS_FRAME_LEN + 64 {
                    return Err(WireError::SilentDrop);
                }
            }
            Err(e) => return Err(e),
        }
    }
}

async fn read_http_headers<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(Vec<u8>, Vec<u8>), WireError> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    loop {
        if let Some(end_idx) = find_http_header_end(&buf) {
            let leftover = buf.split_off(end_idx);
            return Ok((buf, leftover));
        }
        if buf.len() >= MAX_HTTP_UPGRADE_LEN {
            return Err(WireError::SilentDrop);
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(WireError::Closed);
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn find_http_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn is_safe_http_token(s: &str) -> bool {
    s.bytes().all(|b| b > 0x20 && b < 0x7F)
}

fn is_safe_http_path(s: &str) -> bool {
    s.bytes().all(|b| b > 0x20 && b < 0x7F)
}

/// Pure-Rust RFC 4648 Base64 encoder (for RFC 6455 `Sec-WebSocket-Key` / `Sec-WebSocket-Accept`).
fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Minimal RFC 3174 SHA-1 used strictly for RFC 6455 HTTP `Sec-WebSocket-Accept` header derivation.
fn rfc6455_sha1(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xEFCDAB89;
    let mut h2: u32 = 0x98BADCFE;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xC3D2E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 80];
    for block in msg.chunks_exact(64) {
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    #[tokio::test]
    async fn split_wss_answers_rfc6455_ping_and_allows_concurrent_writes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let (ws, _req) = WssFrameStream::server_handshake(sock, Some("/ws"))
                .await
                .unwrap();

            // Send an RFC 6455 PING frame from server to client while client is reading.
            let ping_frame = encode_ws_frame(WS_OPCODE_PING, b"keep-alive-ping", None).unwrap();
            let mut inner = ws.into_inner();
            inner.write_all(&ping_frame).await.unwrap();
            inner.flush().await.unwrap();

            // Expect a masked PONG frame echoing "keep-alive-ping" plus client's binary frame.
            let mut buf = Vec::new();
            let mut tmp = [0u8; 512];
            let mut got_pong = false;
            let mut got_binary = false;
            while !(got_pong && got_binary) {
                let n = inner.read(&mut tmp).await.unwrap();
                assert!(n > 0);
                buf.extend_from_slice(&tmp[..n]);
                while let Ok((_fin, opcode, payload, consumed)) = decode_ws_frame_raw(&buf, true) {
                    buf.drain(..consumed);
                    match opcode {
                        WS_OPCODE_PONG => {
                            assert_eq!(payload, b"keep-alive-ping");
                            got_pong = true;
                        }
                        WS_OPCODE_BINARY => {
                            assert_eq!(payload, b"concurrent-tx-frame");
                            got_binary = true;
                        }
                        other => panic!("unexpected opcode {other}"),
                    }
                }
            }

            // Finally send a binary reply so client's read_frame_with_pong completes.
            let reply = encode_ws_binary_frame(b"server-binary-ok", None).unwrap();
            inner.write_all(&reply).await.unwrap();
            inner.flush().await.unwrap();
        });

        let client_tcp = TcpStream::connect(addr).await.unwrap();
        let client_ws = WssFrameStream::client_handshake(client_tcp, "cdn.morphpq.org", "/ws")
            .await
            .unwrap();
        let (mut rx, tx) = client_ws.into_split();
        let tx = Arc::new(AsyncMutex::new(tx));

        let tx_bg = Arc::clone(&tx);
        let reader_task = tokio::spawn(async move { rx.read_frame_with_pong(&tx_bg).await });

        // Concurrently transmit a binary frame while reader_task is waiting on socket read.
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        tx.lock()
            .await
            .write_frame(b"concurrent-tx-frame")
            .await
            .unwrap();

        let received = reader_task.await.unwrap().unwrap();
        assert_eq!(received, b"server-binary-ok");
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn rfc6455_continuation_frames_with_interleaved_ping_reassemble_and_enforce_bounds() {
        let (mut client_io, server_io) = tokio::io::duplex(16_384);
        let srv = tokio::spawn(async move {
            let (mut ws, _req) = WssFrameStream::server_handshake(server_io, Some("/ws"))
                .await
                .unwrap();
            ws.read_frame().await
        });

        let req = build_http_upgrade_request("cdn.morphpq.org", "/ws", "dGhlIHNhbXBsZSBub25jZQ==")
            .unwrap();
        let req_str = std::str::from_utf8(&req).unwrap();
        assert!(req_str.contains("User-Agent: Mozilla/5.0"));
        assert!(req_str.contains("Origin: https://cdn.morphpq.org"));
        assert!(req_str.contains("Cache-Control: no-cache"));
        assert!(req_str.contains("Pragma: no-cache"));

        client_io.write_all(&req).await.unwrap();
        let mut resp_buf = [0u8; 256];
        let _ = client_io.read(&mut resp_buf).await.unwrap();

        // Fragment 1: FIN=0, opcode=0x02 (BINARY), masked with [0,0,0,0], payload "hello-"
        let mut f1 = vec![0x02u8, 0x80 | 6, 0, 0, 0, 0];
        f1.extend_from_slice(b"hello-");
        // Interleaved control PING (RFC 6455 §5.4): FIN=1, opcode=0x09, payload "p"
        let ping = vec![0x89u8, 0x80 | 1, 0, 0, 0, 0, b'p'];
        // Fragment 2: FIN=0, opcode=0x00 (CONTINUATION), payload "cdn-"
        let mut f2 = vec![0x00u8, 0x80 | 4, 0, 0, 0, 0];
        f2.extend_from_slice(b"cdn-");
        // Fragment 3: FIN=1, opcode=0x00 (CONTINUATION), payload "world!"
        let mut f3 = vec![0x80u8, 0x80 | 6, 0, 0, 0, 0];
        f3.extend_from_slice(b"world!");

        client_io.write_all(&f1).await.unwrap();
        client_io.write_all(&ping).await.unwrap();
        client_io.write_all(&f2).await.unwrap();
        client_io.write_all(&f3).await.unwrap();
        client_io.flush().await.unwrap();

        let assembled = srv.await.unwrap().unwrap();
        assert_eq!(assembled, b"hello-cdn-world!");
        let mut pong = [0u8; 3];
        client_io.read_exact(&mut pong).await.unwrap();
        assert_eq!(pong, [0x8A, 0x01, b'p']);
    }

    #[test]
    fn c53_04_shell3_emits_platform_coherent_ua_sec_fetch_headers_and_accepts_custom_ua() {
        let ua = platform_coherent_ws_user_agent();
        assert!(ua.starts_with("Mozilla/5.0 ("));
        if cfg!(target_os = "android") {
            assert!(ua.contains("Android"));
        } else if cfg!(target_os = "ios") {
            assert!(ua.contains("iPhone"));
        } else if cfg!(target_os = "macos") {
            assert!(ua.contains("Macintosh"));
        } else if cfg!(target_os = "linux") {
            assert!(ua.contains("Linux x86_64"));
        } else if cfg!(target_os = "windows") {
            assert!(ua.contains("Windows NT 10.0"));
        }

        let req =
            build_http_upgrade_request("edge.example.org", "/ws", "dGhlIHNhbXBsZSBub25jZQ==")
                .unwrap();
        let req_str = std::str::from_utf8(&req).unwrap();
        assert!(req_str.contains(ua));
        assert!(req_str.contains("Sec-Fetch-Mode: websocket\r\n"));
        assert!(req_str.contains("Sec-Fetch-Dest: websocket\r\n"));
        assert_eq!(
            parse_http_upgrade_request(&req).unwrap().host,
            "edge.example.org"
        );

        let custom = build_http_upgrade_request_with_ua(
            "edge.example.org",
            "/v2/stream",
            "dGhlIHNhbXBsZSBub25jZQ==",
            Some("Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 Chrome/134.0.0.0 Safari/537.36"),
        )
        .unwrap();
        let custom_str = std::str::from_utf8(&custom).unwrap();
        assert!(custom_str.contains("CrOS x86_64"));
        // Control characters (CRLF injection) in custom User-Agent MUST be rejected:
        assert!(build_http_upgrade_request_with_ua(
            "edge.example.org",
            "/ws",
            "dGhlIHNhbXBsZSBub25jZQ==",
            Some("BadUA\r\nX-Injected: 1"),
        )
        .is_err());
    }
}
