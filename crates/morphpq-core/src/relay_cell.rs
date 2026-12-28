// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `#![no_std]` Zero-Allocation `MPR2` Isochronous Multi-Hop Relay Cell Codec (`Faz I`, `CAT-04`, `CAT-10`).
//!
//! Eliminates:
//! 1. In-band `"MPR1"` (`0x4D` -> IPv4 `IHL=13` version-nibble collision) magic smuggling by pairing
//!    exclusively with the AEAD-authenticated [`crate::FRAME_FLAG_RELAY`] (`0x04`) transport flag
//!    and a disjoint `0xA2` (`0b1010_0010`) cell version byte.
//! 2. `Client <-> Entry` vs `Entry <-> Exit` `1:1` packet-size and packet-count correlation via:
//!    - Constant-envelope [`ISOCHRONOUS_RELAY_CELL_LEN`] (`1,177 B` -> exact `1,180 B`
//!      [`crate::MTU_SAFE_PAD_CEILING`] inner transport frame), and
//!    - [`RELAY_CELL_FLAG_COVER`] (`0x01`) hop-local cover cells absorbed at `Entry` without
//!      generating any `Entry -> Exit` egress packet.

use crate::{MorphError, MTU_SAFE_PAD_CEILING};

/// Disjoint v2 relay cell version tag (`0xA2`; top nibble `0xA` never collides with IPv4 `4` or IPv6 `6`).
pub const RELAY_CELL_V2_VERSION: u8 = 0xA2;

/// Legacy v1 4-byte relay capsule magic accepted ONLY inside [`crate::FRAME_FLAG_RELAY`]-flagged frames.
pub const LEGACY_MPR1_MAGIC: [u8; 4] = *b"MPR1";

/// Cell flag marking a hop-local `Client <-> Entry` cover cell absorbed at `Entry` (`0` egress to `Exit`).
pub const RELAY_CELL_FLAG_COVER: u8 = 0x01;

/// Cell flag indicating deterministic zero-fill quantization to [`ISOCHRONOUS_RELAY_CELL_LEN`].
pub const RELAY_CELL_FLAG_ISOCHRONOUS: u8 = 0x02;

pub const RELAY_ADDR_V4: u8 = 0x04;
pub const RELAY_ADDR_V6: u8 = 0x06;

/// `MPR2` IPv4 header size: `version(1) + flags(1) + addr_kind(1) + inner_len_le(2) + ipv4(4) + port_be(2) = 11 B`.
pub const RELAY_CELL_V4_HDR_LEN: usize = 11;

/// `MPR2` IPv6 header size: `version(1) + flags(1) + addr_kind(1) + inner_len_le(2) + ipv6(16) + port_be(2) = 23 B`.
pub const RELAY_CELL_V6_HDR_LEN: usize = 23;

/// Exact cell payload length (`1,177 B`) that, combined with the `3 B` MorphPQ inner frame header,
/// fills [`MTU_SAFE_PAD_CEILING`] (`1,180 B`) with `0 B` variable jitter leakage.
pub const ISOCHRONOUS_RELAY_CELL_LEN: usize = MTU_SAFE_PAD_CEILING - 3;

/// Maximum inner encrypted MorphPQ datagram accepted inside a relay cell (`2,048 B`).
pub const MAX_RELAY_INNER_DATAGRAM_LEN: usize = 2_048;

/// `#![no_std]` network endpoint representation for `Exit` node addressing inside `MPR2` cells.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RelayEndpoint {
    V4 { ip: [u8; 4], port: u16 },
    V6 { ip: [u8; 16], port: u16 },
}

impl RelayEndpoint {
    #[inline]
    pub const fn header_len(&self) -> usize {
        match self {
            Self::V4 { .. } => RELAY_CELL_V4_HDR_LEN,
            Self::V6 { .. } => RELAY_CELL_V6_HDR_LEN,
        }
    }

    #[inline]
    pub const fn is_ipv6(&self) -> bool {
        matches!(self, Self::V6 { .. })
    }
}

/// Borrowed zero-copy decoded view of an `MPR2` (or `FRAME_FLAG_RELAY`-gated `MPR1`) cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedRelayCell<'a> {
    pub endpoint: RelayEndpoint,
    pub is_cover: bool,
    pub is_isochronous: bool,
    pub inner_datagram: &'a [u8],
}

/// Encode an `MPR2` relay cell directly into `out_buf` (`0` heap allocations).
///
/// - When `is_cover` is `true`, `inner_datagram` may be empty (`Entry` absorbs the cell after
///   verifying outer AEAD and whitelisted `endpoint`).
/// - When `isochronous` is `true` and `hdr_len + inner_datagram.len() <= ISOCHRONOUS_RELAY_CELL_LEN`,
///   pads `out_buf` deterministically with zeros up to [`ISOCHRONOUS_RELAY_CELL_LEN`] (`1,177 B`).
pub fn encode_relay_cell_into(
    endpoint: RelayEndpoint,
    inner_datagram: &[u8],
    isochronous: bool,
    is_cover: bool,
    out_buf: &mut [u8],
) -> Result<usize, MorphError> {
    if (!is_cover && inner_datagram.is_empty())
        || inner_datagram.len() > MAX_RELAY_INNER_DATAGRAM_LEN
    {
        return Err(MorphError::InvalidLength);
    }
    let hdr_len = endpoint.header_len();
    let raw_total = hdr_len + inner_datagram.len();
    let use_iso = isochronous && raw_total <= ISOCHRONOUS_RELAY_CELL_LEN;
    let total_len = if use_iso {
        ISOCHRONOUS_RELAY_CELL_LEN
    } else {
        raw_total
    };
    if out_buf.len() < total_len {
        return Err(MorphError::InvalidLength);
    }

    let mut flags = 0u8;
    if is_cover {
        flags |= RELAY_CELL_FLAG_COVER;
    }
    if use_iso {
        flags |= RELAY_CELL_FLAG_ISOCHRONOUS;
    }

    out_buf[0] = RELAY_CELL_V2_VERSION;
    out_buf[1] = flags;
    let len_le = (inner_datagram.len() as u16).to_le_bytes();
    match endpoint {
        RelayEndpoint::V4 { ip, port } => {
            out_buf[2] = RELAY_ADDR_V4;
            out_buf[3..5].copy_from_slice(&len_le);
            out_buf[5..9].copy_from_slice(&ip);
            out_buf[9..11].copy_from_slice(&port.to_be_bytes());
        }
        RelayEndpoint::V6 { ip, port } => {
            out_buf[2] = RELAY_ADDR_V6;
            out_buf[3..5].copy_from_slice(&len_le);
            out_buf[5..21].copy_from_slice(&ip);
            out_buf[21..23].copy_from_slice(&port.to_be_bytes());
        }
    }
    out_buf[hdr_len..raw_total].copy_from_slice(inner_datagram);
    if total_len > raw_total {
        out_buf[raw_total..total_len].fill(0);
    }
    Ok(total_len)
}

/// Zero-copy decode of an authenticated [`crate::FRAME_FLAG_RELAY`] payload.
///
/// Accepts `MPR2` (`0xA2`) cells (including `RELAY_CELL_FLAG_COVER` and `RELAY_CELL_FLAG_ISOCHRONOUS`)
/// as well as legacy `"MPR1"` capsules when delivered inside a `FRAME_FLAG_RELAY` frame.
pub fn decode_relay_cell(cell: &[u8]) -> Result<DecodedRelayCell<'_>, MorphError> {
    if cell.len() < RELAY_CELL_V4_HDR_LEN {
        return Err(MorphError::InvalidLength);
    }
    if cell[0] == RELAY_CELL_V2_VERSION {
        let flags = cell[1];
        if (flags & !(RELAY_CELL_FLAG_COVER | RELAY_CELL_FLAG_ISOCHRONOUS)) != 0 {
            return Err(MorphError::SilentDrop);
        }
        let is_cover = (flags & RELAY_CELL_FLAG_COVER) != 0;
        let is_isochronous = (flags & RELAY_CELL_FLAG_ISOCHRONOUS) != 0;
        let addr_kind = cell[2];
        let inner_len = usize::from(u16::from_le_bytes([cell[3], cell[4]]));
        if (!is_cover && inner_len == 0) || inner_len > MAX_RELAY_INNER_DATAGRAM_LEN {
            return Err(MorphError::InvalidLength);
        }
        let (endpoint, hdr_len) = match addr_kind {
            RELAY_ADDR_V4 => {
                let ip = [cell[5], cell[6], cell[7], cell[8]];
                let port = u16::from_be_bytes([cell[9], cell[10]]);
                (RelayEndpoint::V4 { ip, port }, RELAY_CELL_V4_HDR_LEN)
            }
            RELAY_ADDR_V6 => {
                if cell.len() < RELAY_CELL_V6_HDR_LEN {
                    return Err(MorphError::InvalidLength);
                }
                let mut ip = [0u8; 16];
                ip.copy_from_slice(&cell[5..21]);
                let port = u16::from_be_bytes([cell[21], cell[22]]);
                (RelayEndpoint::V6 { ip, port }, RELAY_CELL_V6_HDR_LEN)
            }
            _ => return Err(MorphError::SilentDrop),
        };
        let end = hdr_len
            .checked_add(inner_len)
            .ok_or(MorphError::InvalidLength)?;
        if end > cell.len() {
            return Err(MorphError::InvalidLength);
        }
        if !is_isochronous && end != cell.len() {
            return Err(MorphError::InvalidLength);
        }
        return Ok(DecodedRelayCell {
            endpoint,
            is_cover,
            is_isochronous,
            inner_datagram: &cell[hdr_len..end],
        });
    }

    // Legacy v1 "MPR1" compatibility inside FRAME_FLAG_RELAY frames.
    if cell.len() > RELAY_CELL_V4_HDR_LEN && cell[..4] == LEGACY_MPR1_MAGIC {
        return match cell[4] {
            RELAY_ADDR_V4 => {
                let ip = [cell[5], cell[6], cell[7], cell[8]];
                let port = u16::from_be_bytes([cell[9], cell[10]]);
                let inner = &cell[RELAY_CELL_V4_HDR_LEN..];
                if inner.is_empty() || inner.len() > MAX_RELAY_INNER_DATAGRAM_LEN {
                    return Err(MorphError::InvalidLength);
                }
                Ok(DecodedRelayCell {
                    endpoint: RelayEndpoint::V4 { ip, port },
                    is_cover: false,
                    is_isochronous: false,
                    inner_datagram: inner,
                })
            }
            RELAY_ADDR_V6 => {
                if cell.len() <= RELAY_CELL_V6_HDR_LEN {
                    return Err(MorphError::InvalidLength);
                }
                let mut ip = [0u8; 16];
                ip.copy_from_slice(&cell[5..21]);
                let port = u16::from_be_bytes([cell[21], cell[22]]);
                let inner = &cell[RELAY_CELL_V6_HDR_LEN..];
                if inner.is_empty() || inner.len() > MAX_RELAY_INNER_DATAGRAM_LEN {
                    return Err(MorphError::InvalidLength);
                }
                Ok(DecodedRelayCell {
                    endpoint: RelayEndpoint::V6 { ip, port },
                    is_cover: false,
                    is_isochronous: false,
                    inner_datagram: inner,
                })
            }
            _ => Err(MorphError::SilentDrop),
        };
    }

    Err(MorphError::SilentDrop)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mpr2_isochronous_and_cover_cell_zero_alloc_roundtrip() {
        let ep4 = RelayEndpoint::V4 {
            ip: [198, 51, 100, 77],
            port: 41820,
        };
        let mut buf = [0u8; 2048];

        // Small 40B inner packet quantized to constant 1,177B isochronous cell.
        let n_small = encode_relay_cell_into(ep4, &[0xAB; 40], true, false, &mut buf).unwrap();
        assert_eq!(n_small, ISOCHRONOUS_RELAY_CELL_LEN);
        let dec_small = decode_relay_cell(&buf[..n_small]).unwrap();
        assert_eq!(dec_small.endpoint, ep4);
        assert!(!dec_small.is_cover);
        assert!(dec_small.is_isochronous);
        assert_eq!(dec_small.inner_datagram, &[0xAB; 40]);

        // Large 900B inner packet ALSO quantizes to exact 1,177B isochronous cell!
        let n_large = encode_relay_cell_into(ep4, &[0xCD; 900], true, false, &mut buf).unwrap();
        assert_eq!(n_large, ISOCHRONOUS_RELAY_CELL_LEN);
        assert_eq!(n_small, n_large);

        // Hop-local cover cell with 0-byte inner datagram -> absorbed at Entry.
        let ep6 = RelayEndpoint::V6 {
            ip: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9],
            port: 51820,
        };
        let n_cov = encode_relay_cell_into(ep6, &[], true, true, &mut buf).unwrap();
        assert_eq!(n_cov, ISOCHRONOUS_RELAY_CELL_LEN);
        let dec_cov = decode_relay_cell(&buf[..n_cov]).unwrap();
        assert_eq!(dec_cov.endpoint, ep6);
        assert!(dec_cov.is_cover);
        assert!(dec_cov.inner_datagram.is_empty());
    }
}
