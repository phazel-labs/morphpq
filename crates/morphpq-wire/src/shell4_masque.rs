// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-MorphPQ-Commercial

//! Shell 4 (`H3Masque`): Authentic IETF HTTP/3 MASQUE Wire Framing (`Faz T`).
//!
//! Implements RFC 9000 canonical variable-length integers, RFC 9114 HTTP/3 Control Stream
//! `SETTINGS (0x04)` (`SETTINGS_ENABLE_CONNECT_PROTOCOL = 0x08`, `SETTINGS_H3_DATAGRAM = 0x33`,
//! RFC 9114 GREASE), RFC 9204 QPACK Extended `CONNECT` (`:protocol = connect-ip`,
//! `/.well-known/masque/ip/*/*/`, `capsule-protocol = ?1`), RFC 9297 / RFC 9484 §4 Capsules
//! (`ADDRESS_ASSIGN = 0x01`, `ADDRESS_REQUEST = 0x02`, `ROUTE_ADVERTISEMENT = 0x03`), and
//! zero-allocation `H3MasqueDatagramCodec` over [`crate::QuicV1Mask`].

use crate::{QuicV1Mask, WireError};

pub const H3_STREAM_TYPE_CONTROL: u64 = 0x00;
pub const H3_FRAME_DATA: u64 = 0x00;
pub const H3_FRAME_HEADERS: u64 = 0x01;
pub const H3_FRAME_SETTINGS: u64 = 0x04;

pub const H3_SETTING_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
pub const H3_SETTING_ENABLE_CONNECT_PROTOCOL: u64 = 0x08;
pub const H3_SETTING_H3_DATAGRAM: u64 = 0x33;

pub const QUIC_FRAME_DATAGRAM_WITH_LEN: u8 = 0x31;
pub const H3_MASQUE_DEFAULT_QSID: u64 = 0x01;
/// Steady-state outer wire overhead for `Shell 4` (`QuicV1Mask` `54 B` + `5 B` RFC 9221/9297 header).
pub const H3_MASQUE_OVERHEAD: usize = crate::QUIC_MASK_OVERHEAD + 5;
pub const MASQUE_CONNECT_IP_DEFAULT_PATH: &str = "/.well-known/masque/ip/*/*/";
pub const MASQUE_CAPSULE_ADDRESS_ASSIGN: u64 = 0x01;
pub const MASQUE_CAPSULE_ADDRESS_REQUEST: u64 = 0x02;
pub const MASQUE_CAPSULE_ROUTE_ADVERTISEMENT: u64 = 0x03;

/// Encode `v` (`<= 2^62 - 1`) as a minimal canonical RFC 9000 §16 variable-length integer.
pub fn encode_quic_varint(v: u64, out: &mut Vec<u8>) -> Result<usize, WireError> {
    if v <= 63 {
        out.push(v as u8);
        Ok(1)
    } else if v <= 16_383 {
        let b = (v as u16) | 0x4000;
        out.extend_from_slice(&b.to_be_bytes());
        Ok(2)
    } else if v <= 1_073_741_823 {
        let b = (v as u32) | 0x8000_0000;
        out.extend_from_slice(&b.to_be_bytes());
        Ok(4)
    } else if v <= 4_611_686_018_427_387_903 {
        let b = v | 0xC000_0000_0000_0000;
        out.extend_from_slice(&b.to_be_bytes());
        Ok(8)
    } else {
        Err(WireError::InvalidConfig)
    }
}

/// Encode a canonical RFC 9000 §16 varint directly into `out_slice` with zero heap allocations.
pub fn encode_quic_varint_into(v: u64, out: &mut [u8]) -> Result<usize, WireError> {
    if v <= 63 {
        if out.is_empty() {
            return Err(WireError::InvalidConfig);
        }
        out[0] = v as u8;
        Ok(1)
    } else if v <= 16_383 {
        if out.len() < 2 {
            return Err(WireError::InvalidConfig);
        }
        out[..2].copy_from_slice(&((v as u16) | 0x4000).to_be_bytes());
        Ok(2)
    } else if v <= 1_073_741_823 {
        if out.len() < 4 {
            return Err(WireError::InvalidConfig);
        }
        out[..4].copy_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
        Ok(4)
    } else if v <= 4_611_686_018_427_387_903 {
        if out.len() < 8 {
            return Err(WireError::InvalidConfig);
        }
        out[..8].copy_from_slice(&(v | 0xC000_0000_0000_0000).to_be_bytes());
        Ok(8)
    } else {
        Err(WireError::InvalidConfig)
    }
}

/// Decode an RFC 9000 §16 varint, rejecting non-minimal encodings to prevent DPI parser differentials.
pub fn decode_quic_varint(buf: &[u8]) -> Result<(u64, usize), WireError> {
    let first = *buf.first().ok_or(WireError::Incomplete)?;
    let tag = first >> 6;
    let len = 1usize << tag;
    if buf.len() < len {
        return Err(WireError::Incomplete);
    }
    let val = match len {
        1 => u64::from(first & 0x3F),
        2 => {
            let v = u64::from(u16::from_be_bytes([first & 0x3F, buf[1]]));
            if v <= 63 {
                return Err(WireError::InvalidFrame);
            }
            v
        }
        4 => {
            let v = u64::from(u32::from_be_bytes([first & 0x3F, buf[1], buf[2], buf[3]]));
            if v <= 16_383 {
                return Err(WireError::InvalidFrame);
            }
            v
        }
        8 => {
            let v = u64::from_be_bytes([
                first & 0x3F,
                buf[1],
                buf[2],
                buf[3],
                buf[4],
                buf[5],
                buf[6],
                buf[7],
            ]);
            if v <= 1_073_741_823 {
                return Err(WireError::InvalidFrame);
            }
            v
        }
        _ => unreachable!(),
    };
    Ok((val, len))
}

/// Compute an authentic RFC 9114 §7.2.8 GREASE setting/frame identifier (`0x1f * n + 0x21`).
pub const fn h3_grease_id(n: u32) -> u64 {
    0x1fu64.saturating_mul(n as u64).saturating_add(0x21)
}

/// Build an authentic HTTP/3 Control Stream preface (`Stream Type 0x00 || SETTINGS (0x04)`)
/// advertising `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1` and `SETTINGS_H3_DATAGRAM = 1`.
pub fn build_h3_masque_control_preface(grease_slot: u16) -> Result<Vec<u8>, WireError> {
    let mut settings_payload = Vec::with_capacity(24);
    encode_quic_varint(H3_SETTING_QPACK_MAX_TABLE_CAPACITY, &mut settings_payload)?;
    encode_quic_varint(0, &mut settings_payload)?;
    encode_quic_varint(H3_SETTING_ENABLE_CONNECT_PROTOCOL, &mut settings_payload)?;
    encode_quic_varint(1, &mut settings_payload)?;
    encode_quic_varint(H3_SETTING_H3_DATAGRAM, &mut settings_payload)?;
    encode_quic_varint(1, &mut settings_payload)?;
    let grease_key = h3_grease_id(u32::from(grease_slot).max(1));
    encode_quic_varint(grease_key, &mut settings_payload)?;
    encode_quic_varint(u64::from(grease_slot) & 0xFF, &mut settings_payload)?;

    let mut out = Vec::with_capacity(4 + settings_payload.len());
    encode_quic_varint(H3_STREAM_TYPE_CONTROL, &mut out)?;
    encode_quic_varint(H3_FRAME_SETTINGS, &mut out)?;
    encode_quic_varint(settings_payload.len() as u64, &mut out)?;
    out.extend_from_slice(&settings_payload);
    Ok(out)
}

/// Validate an HTTP/3 Control Stream preface and confirm both `ENABLE_CONNECT_PROTOCOL` and `H3_DATAGRAM` are `1`.
pub fn verify_h3_masque_control_preface(buf: &[u8]) -> Result<usize, WireError> {
    let (stype, n0) = decode_quic_varint(buf)?;
    if stype != H3_STREAM_TYPE_CONTROL {
        return Err(WireError::InvalidFrame);
    }
    let (ftype, n1) = decode_quic_varint(&buf[n0..])?;
    if ftype != H3_FRAME_SETTINGS {
        return Err(WireError::InvalidFrame);
    }
    let (flen, n2) = decode_quic_varint(&buf[n0 + n1..])?;
    let hdr_len = n0 + n1 + n2;
    let flen_usize = usize::try_from(flen).map_err(|_| WireError::InvalidFrame)?;
    if buf.len() < hdr_len + flen_usize {
        return Err(WireError::Incomplete);
    }
    let mut pos = hdr_len;
    let end = hdr_len + flen_usize;
    let mut saw_connect_proto = false;
    let mut saw_h3_dgram = false;
    let mut seen_ids = Vec::with_capacity(8);
    while pos < end {
        let (sid, klen) = decode_quic_varint(&buf[pos..end])?;
        pos += klen;
        let (sval, vlen) = decode_quic_varint(&buf[pos..end])?;
        pos += vlen;
        if seen_ids.contains(&sid) {
            return Err(WireError::InvalidFrame);
        }
        seen_ids.push(sid);
        if sid == H3_SETTING_ENABLE_CONNECT_PROTOCOL && sval == 1 {
            saw_connect_proto = true;
        }
        if sid == H3_SETTING_H3_DATAGRAM && sval == 1 {
            saw_h3_dgram = true;
        }
    }
    if !saw_connect_proto || !saw_h3_dgram {
        return Err(WireError::InvalidFrame);
    }
    Ok(end)
}

fn encode_qpack_literal_with_name(out: &mut Vec<u8>, name: &[u8], val: &[u8]) -> Result<(), WireError> {
    if name.is_empty() || name.len() > 127 || val.len() > 255 {
        return Err(WireError::InvalidConfig);
    }
    if name.len() < 7 {
        out.push(0x20 | (name.len() as u8));
    } else {
        out.push(0x27);
        out.push((name.len() - 7) as u8);
    }
    out.extend_from_slice(name);
    if val.len() < 127 {
        out.push(val.len() as u8);
    } else {
        out.push(0x7F);
        out.push((val.len() - 127) as u8);
    }
    out.extend_from_slice(val);
    Ok(())
}

/// Parsed HTTP/3 Extended `CONNECT` (`:protocol = connect-ip`, RFC 9484 §3) request headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasqueConnectIpRequest {
    pub authority: String,
    pub path: String,
}

/// Build an HTTP/3 `HEADERS (0x01)` frame carrying an RFC 9484 Extended `CONNECT-IP` request:
/// `:method = CONNECT` (QPACK static `15`), `:scheme = https` (QPACK static `23`),
/// `:protocol = connect-ip`, `:authority`, `:path`, `capsule-protocol = ?1`.
pub fn build_masque_connect_ip_request(
    authority: &str,
    path_opt: Option<&str>,
) -> Result<Vec<u8>, WireError> {
    let authority = authority.trim();
    let path = path_opt.unwrap_or(MASQUE_CONNECT_IP_DEFAULT_PATH);
    if authority.is_empty()
        || authority.len() > 120
        || !path.starts_with('/')
        || path.len() > 180
    {
        return Err(WireError::InvalidConfig);
    }
    let mut qpack = Vec::with_capacity(96);
    // RFC 9204 §4.5.1: Required Insert Count = 0, Delta Base = 0 (`0x00, 0x00`).
    qpack.extend_from_slice(&[0x00, 0x00]);
    // Indexed Field Line (`11_xxxxxx`, T=1 static table): `15` (`:method = CONNECT`) -> `0xCF`;
    // `23` (`:scheme = https`) -> `0xD7`.
    qpack.push(0xC0 | 15);
    qpack.push(0xC0 | 23);
    encode_qpack_literal_with_name(&mut qpack, b":protocol", b"connect-ip")?;
    encode_qpack_literal_with_name(&mut qpack, b":authority", authority.as_bytes())?;
    encode_qpack_literal_with_name(&mut qpack, b":path", path.as_bytes())?;
    encode_qpack_literal_with_name(&mut qpack, b"capsule-protocol", b"?1")?;

    let mut frame = Vec::with_capacity(4 + qpack.len());
    encode_quic_varint(H3_FRAME_HEADERS, &mut frame)?;
    encode_quic_varint(qpack.len() as u64, &mut frame)?;
    frame.extend_from_slice(&qpack);
    Ok(frame)
}

fn decode_qpack_literal_with_name(buf: &[u8]) -> Result<(&[u8], &[u8], usize), WireError> {
    let b0 = *buf.first().ok_or(WireError::Incomplete)?;
    if (b0 & 0xE8) != 0x20 {
        return Err(WireError::InvalidFrame);
    }
    let (nlen, mut pos) = if (b0 & 0x07) < 7 {
        (usize::from(b0 & 0x07), 1usize)
    } else {
        let ext = *buf.get(1).ok_or(WireError::Incomplete)?;
        (7 + usize::from(ext), 2usize)
    };
    if buf.len() < pos + nlen + 1 {
        return Err(WireError::Incomplete);
    }
    let name = &buf[pos..pos + nlen];
    pos += nlen;
    let vb0 = buf[pos];
    if (vb0 & 0x80) != 0 {
        return Err(WireError::InvalidFrame);
    }
    let vlen = if (vb0 & 0x7F) < 127 {
        pos += 1;
        usize::from(vb0 & 0x7F)
    } else {
        let ext = *buf.get(pos + 1).ok_or(WireError::Incomplete)?;
        pos += 2;
        127 + usize::from(ext)
    };
    if buf.len() < pos + vlen {
        return Err(WireError::Incomplete);
    }
    let val = &buf[pos..pos + vlen];
    Ok((name, val, pos + vlen))
}

/// Parse and validate an HTTP/3 `HEADERS (0x01)` Extended `CONNECT-IP` request frame.
pub fn parse_masque_connect_ip_request(
    buf: &[u8],
) -> Result<(MasqueConnectIpRequest, usize), WireError> {
    let (ftype, n0) = decode_quic_varint(buf)?;
    if ftype != H3_FRAME_HEADERS {
        return Err(WireError::InvalidFrame);
    }
    let (flen, n1) = decode_quic_varint(&buf[n0..])?;
    let hdr_len = n0 + n1;
    let flen_usize = usize::try_from(flen).map_err(|_| WireError::InvalidFrame)?;
    if buf.len() < hdr_len + flen_usize || flen_usize < 4 {
        return Err(WireError::Incomplete);
    }
    let qpack = &buf[hdr_len..hdr_len + flen_usize];
    if qpack[0] != 0x00 || qpack[1] != 0x00 {
        return Err(WireError::InvalidFrame);
    }
    let mut pos = 2usize;
    let mut saw_connect = false;
    let mut saw_https = false;
    let mut saw_proto = false;
    let mut saw_capsule = false;
    let mut authority = None;
    let mut path = None;
    while pos < qpack.len() {
        let b = qpack[pos];
        if b == (0xC0 | 15) {
            saw_connect = true;
            pos += 1;
        } else if b == (0xC0 | 23) {
            saw_https = true;
            pos += 1;
        } else {
            let (name, val, used) = decode_qpack_literal_with_name(&qpack[pos..])?;
            pos += used;
            match name {
                b":protocol" if val == b"connect-ip" => saw_proto = true,
                b"capsule-protocol" if val == b"?1" => saw_capsule = true,
                b":authority" => {
                    let s = core::str::from_utf8(val).map_err(|_| WireError::InvalidFrame)?;
                    authority = Some(s.to_string());
                }
                b":path" => {
                    let s = core::str::from_utf8(val).map_err(|_| WireError::InvalidFrame)?;
                    path = Some(s.to_string());
                }
                _ => {}
            }
        }
    }
    let authority = authority.ok_or(WireError::InvalidFrame)?;
    let path = path.ok_or(WireError::InvalidFrame)?;
    if !saw_connect || !saw_https || !saw_proto || !saw_capsule || !path.starts_with('/') {
        return Err(WireError::InvalidFrame);
    }
    Ok((MasqueConnectIpRequest { authority, path }, hdr_len + flen_usize))
}

/// Build an HTTP/3 `HEADERS (0x01)` `200 OK` response (`QPACK static 25` + `capsule-protocol: ?1`).
pub fn build_masque_connect_ip_response() -> Result<Vec<u8>, WireError> {
    let mut qpack = Vec::with_capacity(32);
    qpack.extend_from_slice(&[0x00, 0x00, 0xC0 | 25]);
    encode_qpack_literal_with_name(&mut qpack, b"capsule-protocol", b"?1")?;

    let mut frame = Vec::with_capacity(4 + qpack.len());
    encode_quic_varint(H3_FRAME_HEADERS, &mut frame)?;
    encode_quic_varint(qpack.len() as u64, &mut frame)?;
    frame.extend_from_slice(&qpack);
    Ok(frame)
}

/// Validate an HTTP/3 `HEADERS (0x01)` `200 OK` Extended `CONNECT-IP` response.
pub fn verify_masque_connect_ip_response(buf: &[u8]) -> Result<usize, WireError> {
    let (ftype, n0) = decode_quic_varint(buf)?;
    if ftype != H3_FRAME_HEADERS {
        return Err(WireError::InvalidFrame);
    }
    let (flen, n1) = decode_quic_varint(&buf[n0..])?;
    let hdr_len = n0 + n1;
    let flen_usize = usize::try_from(flen).map_err(|_| WireError::InvalidFrame)?;
    if buf.len() < hdr_len + flen_usize || flen_usize < 3 {
        return Err(WireError::Incomplete);
    }
    let qpack = &buf[hdr_len..hdr_len + flen_usize];
    if qpack[0] != 0x00 || qpack[1] != 0x00 {
        return Err(WireError::InvalidFrame);
    }
    let mut pos = 2usize;
    let mut saw_200 = false;
    let mut saw_capsule = false;
    while pos < qpack.len() {
        if qpack[pos] == (0xC0 | 25) {
            saw_200 = true;
            pos += 1;
        } else {
            let (name, val, used) = decode_qpack_literal_with_name(&qpack[pos..])?;
            pos += used;
            if name == b"capsule-protocol" && val == b"?1" {
                saw_capsule = true;
            }
        }
    }
    if !saw_200 || !saw_capsule {
        return Err(WireError::InvalidFrame);
    }
    Ok(hdr_len + flen_usize)
}

/// RFC 9484 §4.1 / §4.2 Assigned or Requested IP Prefix (`IPv4` or `IPv6`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasqueAssignedAddress {
    pub request_id: u64,
    pub addr: std::net::IpAddr,
    pub prefix_len: u8,
}

/// RFC 9484 §4.3 Advertised IP Route Range (`Start-IP <= End-IP`, `ip_protocol = 0` for all protocols).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasqueRouteRange {
    pub start_ip: std::net::IpAddr,
    pub end_ip: std::net::IpAddr,
    pub ip_protocol: u8,
}

/// RFC 9297 / RFC 9484 §4 `CONNECT-IP` Capsule sent inside HTTP/3 `DATA (0x00)` stream frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MasqueCapsule {
    AddressAssign(Vec<MasqueAssignedAddress>),
    AddressRequest(Vec<MasqueAssignedAddress>),
    RouteAdvertisement(Vec<MasqueRouteRange>),
}

impl MasqueCapsule {
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let (ctype, body) = match self {
            Self::AddressAssign(list) => (MASQUE_CAPSULE_ADDRESS_ASSIGN, encode_addr_list(list)?),
            Self::AddressRequest(list) => (MASQUE_CAPSULE_ADDRESS_REQUEST, encode_addr_list(list)?),
            Self::RouteAdvertisement(routes) => {
                let mut b = Vec::with_capacity(routes.len() * 36);
                for r in routes {
                    match (r.start_ip, r.end_ip) {
                        (std::net::IpAddr::V4(s), std::net::IpAddr::V4(e)) => {
                            if u32::from(s) > u32::from(e) {
                                return Err(WireError::InvalidConfig);
                            }
                            b.push(4);
                            b.extend_from_slice(&s.octets());
                            b.extend_from_slice(&e.octets());
                            b.push(r.ip_protocol);
                        }
                        (std::net::IpAddr::V6(s), std::net::IpAddr::V6(e)) => {
                            if u128::from(s) > u128::from(e) {
                                return Err(WireError::InvalidConfig);
                            }
                            b.push(6);
                            b.extend_from_slice(&s.octets());
                            b.extend_from_slice(&e.octets());
                            b.push(r.ip_protocol);
                        }
                        _ => return Err(WireError::InvalidConfig),
                    }
                }
                (MASQUE_CAPSULE_ROUTE_ADVERTISEMENT, b)
            }
        };
        let mut out = Vec::with_capacity(8 + body.len());
        encode_quic_varint(ctype, &mut out)?;
        encode_quic_varint(body.len() as u64, &mut out)?;
        out.extend_from_slice(&body);
        Ok(out)
    }
}

fn encode_addr_list(list: &[MasqueAssignedAddress]) -> Result<Vec<u8>, WireError> {
    let mut b = Vec::with_capacity(list.len() * 22);
    for item in list {
        encode_quic_varint(item.request_id, &mut b)?;
        match item.addr {
            std::net::IpAddr::V4(v4) => {
                if item.prefix_len > 32 {
                    return Err(WireError::InvalidConfig);
                }
                b.push(4);
                b.extend_from_slice(&v4.octets());
                b.push(item.prefix_len);
            }
            std::net::IpAddr::V6(v6) => {
                if item.prefix_len > 128 {
                    return Err(WireError::InvalidConfig);
                }
                b.push(6);
                b.extend_from_slice(&v6.octets());
                b.push(item.prefix_len);
            }
        }
    }
    Ok(b)
}

fn decode_addr_list(body: &[u8]) -> Result<Vec<MasqueAssignedAddress>, WireError> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < body.len() {
        let (req_id, n) = decode_quic_varint(&body[pos..])?;
        pos += n;
        let ver = *body.get(pos).ok_or(WireError::Incomplete)?;
        pos += 1;
        match ver {
            4 => {
                if body.len() < pos + 5 {
                    return Err(WireError::Incomplete);
                }
                let mut o = [0u8; 4];
                o.copy_from_slice(&body[pos..pos + 4]);
                let plen = body[pos + 4];
                if plen > 32 {
                    return Err(WireError::InvalidFrame);
                }
                pos += 5;
                out.push(MasqueAssignedAddress {
                    request_id: req_id,
                    addr: std::net::IpAddr::V4(std::net::Ipv4Addr::from(o)),
                    prefix_len: plen,
                });
            }
            6 => {
                if body.len() < pos + 17 {
                    return Err(WireError::Incomplete);
                }
                let mut o = [0u8; 16];
                o.copy_from_slice(&body[pos..pos + 16]);
                let plen = body[pos + 16];
                if plen > 128 {
                    return Err(WireError::InvalidFrame);
                }
                pos += 17;
                out.push(MasqueAssignedAddress {
                    request_id: req_id,
                    addr: std::net::IpAddr::V6(std::net::Ipv6Addr::from(o)),
                    prefix_len: plen,
                });
            }
            _ => return Err(WireError::InvalidFrame),
        }
    }
    Ok(out)
}

impl MasqueCapsule {
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), WireError> {
        let (ctype, n0) = decode_quic_varint(buf)?;
        let (clen, n1) = decode_quic_varint(&buf[n0..])?;
        let hdr_len = n0 + n1;
        let clen_usize = usize::try_from(clen).map_err(|_| WireError::InvalidFrame)?;
        if buf.len() < hdr_len + clen_usize {
            return Err(WireError::Incomplete);
        }
        let body = &buf[hdr_len..hdr_len + clen_usize];
        let cap = match ctype {
            MASQUE_CAPSULE_ADDRESS_ASSIGN => Self::AddressAssign(decode_addr_list(body)?),
            MASQUE_CAPSULE_ADDRESS_REQUEST => Self::AddressRequest(decode_addr_list(body)?),
            MASQUE_CAPSULE_ROUTE_ADVERTISEMENT => {
                let mut pos = 0usize;
                let mut routes = Vec::new();
                while pos < body.len() {
                    let ver = body[pos];
                    pos += 1;
                    match ver {
                        4 => {
                            if body.len() < pos + 9 {
                                return Err(WireError::Incomplete);
                            }
                            let s = std::net::Ipv4Addr::new(
                                body[pos],
                                body[pos + 1],
                                body[pos + 2],
                                body[pos + 3],
                            );
                            let e = std::net::Ipv4Addr::new(
                                body[pos + 4],
                                body[pos + 5],
                                body[pos + 6],
                                body[pos + 7],
                            );
                            if u32::from(s) > u32::from(e) {
                                return Err(WireError::InvalidFrame);
                            }
                            let proto = body[pos + 8];
                            pos += 9;
                            routes.push(MasqueRouteRange {
                                start_ip: std::net::IpAddr::V4(s),
                                end_ip: std::net::IpAddr::V4(e),
                                ip_protocol: proto,
                            });
                        }
                        6 => {
                            if body.len() < pos + 33 {
                                return Err(WireError::Incomplete);
                            }
                            let mut sb = [0u8; 16];
                            let mut eb = [0u8; 16];
                            sb.copy_from_slice(&body[pos..pos + 16]);
                            eb.copy_from_slice(&body[pos + 16..pos + 32]);
                            let s = std::net::Ipv6Addr::from(sb);
                            let e = std::net::Ipv6Addr::from(eb);
                            if u128::from(s) > u128::from(e) {
                                return Err(WireError::InvalidFrame);
                            }
                            let proto = body[pos + 32];
                            pos += 33;
                            routes.push(MasqueRouteRange {
                                start_ip: std::net::IpAddr::V6(s),
                                end_ip: std::net::IpAddr::V6(e),
                                ip_protocol: proto,
                            });
                        }
                        _ => return Err(WireError::InvalidFrame),
                    }
                }
                Self::RouteAdvertisement(routes)
            }
            _ => return Err(WireError::InvalidFrame),
        };
        Ok((cap, hdr_len + clen_usize))
    }
}

/// Zero-allocation HTTP/3 MASQUE `CONNECT-IP` Datagram Codec (`RFC 9221` + `RFC 9297` + `RFC 9484` §5).
///
/// Encapsulates inner MorphPQ frames or L3 IP packets inside authentic QUIC `DATAGRAM` (`0x31`) +
/// `Quarter-Stream-ID` + `Context-ID = 0x00` headers carried inside [`QuicV1Mask`] Short-Header
/// UDP datagrams — blending indistinguishably with Apple iCloud Private Relay & Cloudflare WARP MASQUE.
#[derive(Clone)]
pub struct H3MasqueDatagramCodec {
    quic_mask: QuicV1Mask,
    quarter_stream_id: u64,
    context_id: u64,
}

impl H3MasqueDatagramCodec {
    pub fn new(quic_mask: QuicV1Mask, quarter_stream_id: u64) -> Result<Self, WireError> {
        if quarter_stream_id > 63 {
            return Err(WireError::InvalidConfig);
        }
        Ok(Self {
            quic_mask,
            quarter_stream_id,
            context_id: 0x00,
        })
    }

    /// Encode an RFC 9221 + RFC 9297 + RFC 9484 HTTP/3 MASQUE datagram body and wrap into `out_wire`
    /// with zero heap allocations (`[0x31] || [VarInt dgram_len] || [QSID] || [Ctx=0x00] || payload`).
    pub fn wrap_with_dcid_into(
        &self,
        dcid: &[u8; 8],
        inner_payload: &[u8],
        scratch_h3: &mut [u8],
        out_wire: &mut [u8],
    ) -> Result<usize, WireError> {
        if inner_payload.is_empty() || inner_payload.len() > 1_800 {
            return Err(WireError::InvalidConfig);
        }
        let h3_body_len = 2usize + inner_payload.len();
        if scratch_h3.len() < 1 + 2 + h3_body_len {
            return Err(WireError::InvalidConfig);
        }
        scratch_h3[0] = QUIC_FRAME_DATAGRAM_WITH_LEN;
        let vlen = encode_quic_varint_into(h3_body_len as u64, &mut scratch_h3[1..])?;
        let mut pos = 1 + vlen;
        scratch_h3[pos] = self.quarter_stream_id as u8;
        scratch_h3[pos + 1] = self.context_id as u8;
        pos += 2;
        scratch_h3[pos..pos + inner_payload.len()].copy_from_slice(inner_payload);
        pos += inner_payload.len();
        self.quic_mask
            .wrap_with_dcid_into(dcid, &scratch_h3[..pos], out_wire)
    }

    /// Allocation-convenience wrapper around [`Self::wrap_with_dcid_into`].
    pub fn wrap_with_dcid(&self, dcid: &[u8; 8], inner_payload: &[u8]) -> Result<Vec<u8>, WireError> {
        let mut scratch = vec![0u8; inner_payload.len() + 16];
        let mut out = vec![0u8; inner_payload.len() + 128];
        let n = self.wrap_with_dcid_into(dcid, inner_payload, &mut scratch, &mut out)?;
        out.truncate(n);
        Ok(out)
    }

    /// Unwrap an incoming [`QuicV1Mask`] Short-Header UDP datagram in place and strip the
    /// `QUIC DATAGRAM (0x31) || VarInt Len || Quarter-Stream-ID || Context-ID (0x00)` MASQUE header.
    pub fn unwrap_server_in_place<'a>(
        &self,
        wire_buf: &'a mut [u8],
    ) -> Result<([u8; 8], &'a [u8]), WireError> {
        let is_short = wire_buf.first().is_some_and(|b| (b & 0xE0) == 0x40);
        let (dcid, h3_frame) = self.quic_mask.unwrap_server_in_place(wire_buf)?;
        if !is_short {
            return Ok((dcid, h3_frame));
        }
        let inner =
            strip_h3_masque_datagram_frame(h3_frame, self.quarter_stream_id, self.context_id)?;
        Ok((dcid, inner))
    }

    /// Wrap an inner MorphPQ transport frame into an RFC 9221/9297/9484 HTTP/3 MASQUE datagram.
    pub fn wrap(&self, inner_payload: &[u8]) -> Result<Vec<u8>, WireError> {
        use rand_core::{OsRng, RngCore};
        let mut dcid = [0u8; 8];
        OsRng.fill_bytes(&mut dcid);
        self.wrap_with_dcid(&dcid, inner_payload)
    }

    /// Client-side unwrap of a `Shell 4` (`H3Masque`) UDP datagram (handles both QUIC Long-Header
    /// `ServerHello`/`Retry` flights and Short-Header `0x40` RFC 9297/9484 MASQUE datagrams).
    pub fn unwrap_client(&self, wire_buf: &[u8]) -> Result<([u8; 8], Vec<u8>), WireError> {
        let is_short = wire_buf.first().is_some_and(|b| (b & 0xE0) == 0x40);
        let (dcid, payload) = self.quic_mask.unwrap_client(wire_buf)?;
        if !is_short {
            return Ok((dcid, payload));
        }
        if let Ok(inner) =
            strip_h3_masque_datagram_frame(&payload, self.quarter_stream_id, self.context_id)
        {
            Ok((dcid, inner.to_vec()))
        } else if payload.len() == crate::COOKIE_REPLY_LEN && payload[0] == crate::MSG_COOKIE_REPLY {
            Ok((dcid, payload))
        } else {
            Err(WireError::SilentDrop)
        }
    }

    /// Server-side allocation wrapper matching `QuicV1Mask::unwrap_server`.
    pub fn unwrap_server(&self, wire_buf: &[u8]) -> Result<([u8; 8], Vec<u8>), WireError> {
        let mut copy = wire_buf.to_vec();
        let (dcid, inner) = self.unwrap_server_in_place(&mut copy)?;
        Ok((dcid, inner.to_vec()))
    }
}

/// Strip and validate an exact-length RFC 9221 + RFC 9297 + RFC 9484 HTTP/3 MASQUE datagram header
/// (`0x31 || VarInt(dlen) || QSID || Ctx=0x00 || inner_payload`) with zero heap allocations.
pub fn strip_h3_masque_datagram_frame(
    h3_frame: &[u8],
    expected_qsid: u64,
    expected_ctx: u64,
) -> Result<&[u8], WireError> {
    if h3_frame.first().copied() != Some(QUIC_FRAME_DATAGRAM_WITH_LEN) {
        return Err(WireError::SilentDrop);
    }
    let (dlen, vlen) = decode_quic_varint(&h3_frame[1..])?;
    let dlen_usize = usize::try_from(dlen).map_err(|_| WireError::SilentDrop)?;
    let body_start = 1 + vlen;
    if dlen_usize < 3 || h3_frame.len() != body_start + dlen_usize {
        return Err(WireError::SilentDrop);
    }
    let qsid = u64::from(h3_frame[body_start] & 0x3F);
    let ctx_id = u64::from(h3_frame[body_start + 1] & 0x3F);
    if qsid != expected_qsid || ctx_id != expected_ctx {
        return Err(WireError::SilentDrop);
    }
    Ok(&h3_frame[body_start + 2..body_start + dlen_usize])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ObfsKey;
    use morphpq_core::StaticServerKeypair;
    use rand_core::OsRng;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn faz_t_shell4_h3_masque_settings_qpack_connect_ip_capsules_and_zero_alloc_datagram() {
        // 1. Canonical RFC 9000 varint rejects non-minimal encodings:
        assert!(decode_quic_varint(&[0x40, 0x25]).is_err());
        let mut vb = Vec::new();
        encode_quic_varint(0x33, &mut vb).unwrap();
        assert_eq!(decode_quic_varint(&vb).unwrap(), (0x33, 1));

        // 2. HTTP/3 Control Stream SETTINGS preface with H3_DATAGRAM=1, CONNECT_PROTOCOL=1 & GREASE:
        let preface = build_h3_masque_control_preface(7).unwrap();
        assert_eq!(verify_h3_masque_control_preface(&preface).unwrap(), preface.len());

        // 3. RFC 9484 Extended CONNECT (`:protocol = connect-ip`) QPACK HEADERS request + 200 OK:
        let req_hdrs = build_masque_connect_ip_request("masque.example.net", None).unwrap();
        let (parsed_req, used_req) = parse_masque_connect_ip_request(&req_hdrs).unwrap();
        assert_eq!(used_req, req_hdrs.len());
        assert_eq!(parsed_req.authority, "masque.example.net");
        assert_eq!(parsed_req.path, MASQUE_CONNECT_IP_DEFAULT_PATH);

        let resp_hdrs = build_masque_connect_ip_response().unwrap();
        assert_eq!(verify_masque_connect_ip_response(&resp_hdrs).unwrap(), resp_hdrs.len());

        // 4. Dual-stack ADDRESS_ASSIGN + ROUTE_ADVERTISEMENT RFC 9484 §4 capsules:
        let assign = MasqueCapsule::AddressAssign(vec![
            MasqueAssignedAddress {
                request_id: 1,
                addr: IpAddr::V4(Ipv4Addr::new(10, 66, 4, 9)),
                prefix_len: 32,
            },
            MasqueAssignedAddress {
                request_id: 2,
                addr: IpAddr::V6(Ipv6Addr::new(0xfd70, 0, 0, 0, 0, 0, 0, 9)),
                prefix_len: 128,
            },
        ]);
        let enc_assign = assign.encode().unwrap();
        let (dec_assign, n_assign) = MasqueCapsule::decode(&enc_assign).unwrap();
        assert_eq!(n_assign, enc_assign.len());
        assert_eq!(dec_assign, assign);

        let routes = MasqueCapsule::RouteAdvertisement(vec![MasqueRouteRange {
            start_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            end_ip: IpAddr::V4(Ipv4Addr::BROADCAST),
            ip_protocol: 0,
        }]);
        let enc_routes = routes.encode().unwrap();
        assert_eq!(MasqueCapsule::decode(&enc_routes).unwrap().0, routes);

        // 5. Zero-allocation H3MasqueDatagramCodec over QuicV1Mask:
        let kp = StaticServerKeypair::generate(&mut OsRng).unwrap();
        let obfs = ObfsKey::from_bytes([0x74; 32]);
        let qmask = QuicV1Mask::with_obfs_key(&kp.public_bundle(), &obfs);
        let codec = H3MasqueDatagramCodec::new(qmask, 0).unwrap();
        let dcid = [0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18];
        for _ in 0..256 {
            let mut wire = codec.wrap_with_dcid(&dcid, b"masque-ip-datagram-payload").unwrap();
            let (rx_dcid, rx_pt) = codec.unwrap_server_in_place(&mut wire).unwrap();
            assert_eq!(rx_dcid, dcid);
            assert_eq!(rx_pt, b"masque-ip-datagram-payload");
        }
    }
}
