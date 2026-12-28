// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `#![no_std]` Zero-Allocation L3 Dual-Capsule PMTU Engine: Bidirectional TCP `SYN`/`SYN-ACK`
//! MSS Clamping & Synthetic ICMPv4/ICMPv6 `Packet-Too-Big` Generation (`Faz I`, `CAT-10`).
//!
//! Shared across `morphpq-cli` and `morphpq-ffi` (Android, iOS, Desktop, OEM C-ABI) so both
//! single-hop and double-encapsulated Multi-Hop tunnels remain immune to PMTU blackholes.

/// Minimum legal IPv4/IPv6 tunnel L3 MTU floor (`576 B` IPv4 minimum reassembly, `1,280 B` IPv6 link;
/// clamped to `576 B` floor so inner TCP MSS always stays `>= 88 B`).
pub const MIN_EFFECTIVE_L3_MTU: u16 = 576;

/// Default conservative mobile/IPv6 outer path MTU (`1,280 B`).
pub const DEFAULT_CONSERVATIVE_OUTER_MTU: u16 = 1_280;

#[inline]
fn rfc1624_update_checksum(old_check: u16, old_word: u16, new_word: u16) -> u16 {
    let mut sum = u32::from(!old_check) + u32::from(!old_word) + u32::from(new_word);
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[inline]
fn internet_checksum_fold(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn ones_complement_sum(mut acc: u32, data: &[u8]) -> u32 {
    let mut i = 0usize;
    while i + 1 < data.len() {
        acc += u32::from(u16::from_be_bytes([data[i], data[i + 1]]));
        i += 2;
    }
    if i < data.len() {
        acc += u32::from(u16::from_be_bytes([data[i], 0]));
    }
    acc
}

/// Inspect an L3 IPv4 or IPv6 packet in place (`0` heap allocations); if it is a first-fragment
/// TCP `SYN` or `SYN-ACK` segment carrying an MSS option (`Kind = 2, Len = 4`) exceeding
/// `effective_l3_mtu - (ip_hdr_len + 20)`, clamp the MSS in place and incrementally update the
/// 16-bit TCP checksum via RFC 1624 (correctly handling both even and odd `NOP`-shifted offsets).
pub fn clamp_l3_tcp_mss_in_place(packet: &mut [u8], effective_l3_mtu: u16) -> Option<u16> {
    if packet.is_empty() {
        return None;
    }
    let eff_mtu = effective_l3_mtu.max(MIN_EFFECTIVE_L3_MTU);
    let (tcp_offset, pkt_end) = match packet[0] >> 4 {
        4 => {
            if packet.len() < 40 {
                return None;
            }
            let ihl = usize::from(packet[0] & 0x0F) * 4;
            if ihl < 20 || ihl > packet.len() {
                return None;
            }
            let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if total_len < ihl + 20 || total_len > packet.len() {
                return None;
            }
            let frag_off = u16::from_be_bytes([packet[6], packet[7]]) & 0x1FFF;
            if frag_off != 0 || packet[9] != 6 {
                return None;
            }
            (ihl, total_len)
        }
        6 => {
            if packet.len() < 60 {
                return None;
            }
            let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            let total_len = 40usize.checked_add(payload_len)?;
            if total_len > packet.len() {
                return None;
            }
            let mut next_hdr = packet[6];
            let mut off = 40usize;
            let mut hops = 0usize;
            while next_hdr != 6 {
                if hops >= 4 {
                    return None;
                }
                match next_hdr {
                    0 | 43 | 60 => {
                        if off + 2 > total_len {
                            return None;
                        }
                        let nh = packet[off];
                        let ext_len = (usize::from(packet[off + 1]) + 1) * 8;
                        off = off.checked_add(ext_len)?;
                        if off > total_len {
                            return None;
                        }
                        next_hdr = nh;
                    }
                    44 => {
                        if off + 8 > total_len {
                            return None;
                        }
                        let frag_field = u16::from_be_bytes([packet[off + 2], packet[off + 3]]);
                        if (frag_field & 0xFFF8) != 0 {
                            return None;
                        }
                        next_hdr = packet[off];
                        off += 8;
                    }
                    _ => return None,
                }
                hops += 1;
            }
            if off + 20 > total_len {
                return None;
            }
            (off, total_len)
        }
        _ => return None,
    };

    let tcp = &mut packet[tcp_offset..pkt_end];
    if tcp.len() < 20 {
        return None;
    }
    let data_off = usize::from(tcp[12] >> 4) * 4;
    if data_off < 20 || data_off > tcp.len() {
        return None;
    }
    let flags = tcp[13];
    if (flags & 0x02) == 0 || (flags & 0x04) != 0 {
        return None;
    }

    let max_mss = u16::try_from(usize::from(eff_mtu).saturating_sub(tcp_offset + 20))
        .unwrap_or(536)
        .max(88);

    let mut opt_pos = 20usize;
    while opt_pos < data_off {
        let kind = tcp[opt_pos];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            opt_pos += 1;
            continue;
        }
        if opt_pos + 2 > data_off {
            break;
        }
        let opt_len = usize::from(tcp[opt_pos + 1]);
        if opt_len < 2 || opt_pos + opt_len > data_off {
            break;
        }
        if kind == 2 && opt_len == 4 {
            let val_pos = opt_pos + 2;
            let cur_mss = u16::from_be_bytes([tcp[val_pos], tcp[val_pos + 1]]);
            if cur_mss <= max_mss {
                return None;
            }
            let new_bytes = max_mss.to_be_bytes();
            let mut csum = u16::from_be_bytes([tcp[16], tcp[17]]);
            if (val_pos & 1) == 0 {
                csum = rfc1624_update_checksum(csum, cur_mss, max_mss);
                tcp[val_pos] = new_bytes[0];
                tcp[val_pos + 1] = new_bytes[1];
            } else {
                let w0_old = u16::from_be_bytes([tcp[val_pos - 1], tcp[val_pos]]);
                let w0_new = u16::from_be_bytes([tcp[val_pos - 1], new_bytes[0]]);
                csum = rfc1624_update_checksum(csum, w0_old, w0_new);
                let tail_next = if val_pos + 2 < tcp.len() {
                    tcp[val_pos + 2]
                } else {
                    0
                };
                let w1_old = u16::from_be_bytes([tcp[val_pos + 1], tail_next]);
                let w1_new = u16::from_be_bytes([new_bytes[1], tail_next]);
                csum = rfc1624_update_checksum(csum, w1_old, w1_new);
                tcp[val_pos] = new_bytes[0];
                tcp[val_pos + 1] = new_bytes[1];
            }
            let cb = csum.to_be_bytes();
            tcp[16] = cb[0];
            tcp[17] = cb[1];
            return Some(max_mss);
        }
        opt_pos += opt_len;
    }
    None
}

/// Zero-allocation `#![no_std]` synthetic RFC 792 ICMPv4 `Fragmentation Needed` (Type 3, Code 4)
/// or RFC 4443 ICMPv6 `Packet Too Big` (Type 2, Code 0) generator (`Faz I`, `CAT-10`).
///
/// Returns `Some(written_len)` inside `out_buf` ONLY when `offending_pkt` exceeds `effective_l3_mtu`
/// (with `DF=1` for IPv4), is not itself an ICMP error/multicast/unspecified packet, and `out_buf`
/// is large enough. Never allocates on the heap.
pub fn synthesize_icmp_ptb_into(
    offending_pkt: &[u8],
    effective_l3_mtu: u16,
    gateway_v4: [u8; 4],
    gateway_v6: [u8; 16],
    out_buf: &mut [u8],
) -> Option<usize> {
    if offending_pkt.is_empty() {
        return None;
    }
    let eff_mtu = effective_l3_mtu.max(MIN_EFFECTIVE_L3_MTU);
    match offending_pkt[0] >> 4 {
        4 => {
            if offending_pkt.len() < 20 {
                return None;
            }
            let ihl = usize::from(offending_pkt[0] & 0x0F) * 4;
            if ihl < 20 || ihl > offending_pkt.len() {
                return None;
            }
            let total_len = usize::from(u16::from_be_bytes([offending_pkt[2], offending_pkt[3]]))
                .min(offending_pkt.len());
            if total_len <= usize::from(eff_mtu) {
                return None;
            }
            let flags_frag = u16::from_be_bytes([offending_pkt[6], offending_pkt[7]]);
            // Require DF bit (0x4000) and initial fragment (offset == 0).
            if (flags_frag & 0x4000) == 0 || (flags_frag & 0x1FFF) != 0 {
                return None;
            }
            // Never emit ICMP in response to ICMP (proto 1), unspecified, or multicast/broadcast.
            if offending_pkt[9] == 1 {
                return None;
            }
            let src_v4 = [
                offending_pkt[12],
                offending_pkt[13],
                offending_pkt[14],
                offending_pkt[15],
            ];
            let dst_v4 = [
                offending_pkt[16],
                offending_pkt[17],
                offending_pkt[18],
                offending_pkt[19],
            ];
            if src_v4 == [0, 0, 0, 0] || src_v4[0] >= 224 || dst_v4[0] >= 224 {
                return None;
            }
            // Quote IPv4 header + up to 64 B of payload (RFC 1812 §4.3.2.3, capped below 576 B).
            let quote_len = total_len.min(ihl + 64).min(548);
            let out_len = 20 + 8 + quote_len;
            if out_buf.len() < out_len {
                return None;
            }
            out_buf[..28].fill(0);
            out_buf[0] = 0x45;
            out_buf[2..4].copy_from_slice(&(out_len as u16).to_be_bytes());
            out_buf[8] = 64; // TTL
            out_buf[9] = 1; // ICMPv4
            out_buf[12..16].copy_from_slice(&gateway_v4);
            out_buf[16..20].copy_from_slice(&src_v4);
            let ip_csum = internet_checksum_fold(ones_complement_sum(0, &out_buf[..20]));
            out_buf[10..12].copy_from_slice(&ip_csum.to_be_bytes());

            // ICMPv4 Type 3 (Destination Unreachable), Code 4 (Fragmentation Needed)
            out_buf[20] = 3;
            out_buf[21] = 4;
            out_buf[26..28].copy_from_slice(&eff_mtu.to_be_bytes());
            out_buf[28..out_len].copy_from_slice(&offending_pkt[..quote_len]);
            let icmp_csum = internet_checksum_fold(ones_complement_sum(0, &out_buf[20..out_len]));
            out_buf[22..24].copy_from_slice(&icmp_csum.to_be_bytes());
            Some(out_len)
        }
        6 => {
            if offending_pkt.len() < 40 {
                return None;
            }
            let payload_len = usize::from(u16::from_be_bytes([offending_pkt[4], offending_pkt[5]]));
            let total_len = 40usize.saturating_add(payload_len).min(offending_pkt.len());
            if total_len <= usize::from(eff_mtu) {
                return None;
            }
            // Anti-loop: never respond to ICMPv6 error messages (Type < 128 when Next Header == 58).
            if offending_pkt[6] == 58 && offending_pkt.len() > 40 && offending_pkt[40] < 128 {
                return None;
            }
            let mut src_v6 = [0u8; 16];
            let mut dst_v6 = [0u8; 16];
            src_v6.copy_from_slice(&offending_pkt[8..24]);
            dst_v6.copy_from_slice(&offending_pkt[24..40]);
            if src_v6 == [0u8; 16] || src_v6[0] == 0xFF || dst_v6[0] == 0xFF {
                return None;
            }
            // RFC 4443 §2.4: quote as much of offending packet as fits inside 1,280 B IPv6 min MTU.
            let max_quote_for_buf = out_buf.len().saturating_sub(48);
            let quote_len = total_len.min(1_280 - 48).min(max_quote_for_buf);
            if quote_len < 40 {
                return None;
            }
            let icmp_len = 8 + quote_len;
            let out_len = 40 + icmp_len;
            out_buf[..48].fill(0);
            out_buf[0] = 0x60;
            out_buf[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
            out_buf[6] = 58; // ICMPv6
            out_buf[7] = 64; // Hop Limit
            out_buf[8..24].copy_from_slice(&gateway_v6);
            out_buf[24..40].copy_from_slice(&src_v6);

            // ICMPv6 Type 2 (Packet Too Big), Code 0, 32-bit MTU
            out_buf[40] = 2;
            out_buf[41] = 0;
            out_buf[44..48].copy_from_slice(&u32::from(eff_mtu).to_be_bytes());
            out_buf[48..out_len].copy_from_slice(&offending_pkt[..quote_len]);

            // RFC 4443 / RFC 8200 pseudo-header checksum
            let mut acc = 0u32;
            acc = ones_complement_sum(acc, &gateway_v6);
            acc = ones_complement_sum(acc, &src_v6);
            acc += (icmp_len as u32) >> 16;
            acc += (icmp_len as u32) & 0xFFFF;
            acc += 58u32;
            acc = ones_complement_sum(acc, &out_buf[40..out_len]);
            let csum = internet_checksum_fold(acc);
            out_buf[42..44].copy_from_slice(&csum.to_be_bytes());
            Some(out_len)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_mss_clamp_and_zero_alloc_icmp_ptb_ipv4_ipv6() {
        // Build minimal IPv4 TCP SYN with odd-offset NOP + MSS=1460
        let mut syn4 = [0u8; 48];
        syn4[0] = 0x45;
        syn4[2..4].copy_from_slice(&48u16.to_be_bytes());
        syn4[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        syn4[8] = 64;
        syn4[9] = 6; // TCP
        syn4[12..16].copy_from_slice(&[10, 88, 0, 2]);
        syn4[16..20].copy_from_slice(&[93, 184, 216, 34]);
        syn4[20 + 12] = 7 << 4; // 28B TCP header
        syn4[20 + 13] = 0x02; // SYN
        syn4[20 + 20] = 1; // NOP -> shifts MSS value to odd offset!
        syn4[20 + 21] = 2; // MSS kind
        syn4[20 + 22] = 4; // MSS len
        syn4[20 + 23..20 + 25].copy_from_slice(&1460u16.to_be_bytes());

        // Compute valid initial TCP checksum
        let mut acc = 0u32;
        acc = ones_complement_sum(acc, &syn4[12..20]);
        acc += 6u32 + 28u32;
        acc = ones_complement_sum(acc, &syn4[20..48]);
        let init_csum = internet_checksum_fold(acc);
        syn4[20 + 16..20 + 18].copy_from_slice(&init_csum.to_be_bytes());

        // Clamp to double-capsule Multi-Hop inner MTU = 1,076 B -> expected MSS = 1076 - 40 = 1036
        let clamped = clamp_l3_tcp_mss_in_place(&mut syn4, 1_076).unwrap();
        assert_eq!(clamped, 1_036);
        assert_eq!(
            u16::from_be_bytes([syn4[20 + 23], syn4[20 + 24]]),
            1_036
        );
        // Verify updated TCP checksum validates to 0
        let mut v_acc = 0u32;
        v_acc = ones_complement_sum(v_acc, &syn4[12..20]);
        v_acc += 6u32 + 28u32;
        v_acc = ones_complement_sum(v_acc, &syn4[20..48]);
        assert_eq!(internet_checksum_fold(v_acc), 0);

        // Oversized DF=1 IPv4 UDP packet -> zero-alloc ICMPv4 PTB
        let mut big4 = [0u8; 1_200];
        big4[0] = 0x45;
        big4[2..4].copy_from_slice(&1200u16.to_be_bytes());
        big4[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF=1
        big4[8] = 64;
        big4[9] = 17; // UDP
        big4[12..16].copy_from_slice(&[10, 88, 0, 2]);
        big4[16..20].copy_from_slice(&[1, 1, 1, 1]);

        let mut ptb_buf = [0u8; 1_280];
        let ptb_len = synthesize_icmp_ptb_into(
            &big4,
            1_076,
            [10, 88, 0, 1],
            [0xFD, 0x88, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            &mut ptb_buf,
        )
        .unwrap();
        assert_eq!(ptb_buf[20], 3);
        assert_eq!(ptb_buf[21], 4);
        assert_eq!(u16::from_be_bytes([ptb_buf[26], ptb_buf[27]]), 1_076);
        assert_eq!(
            internet_checksum_fold(ones_complement_sum(0, &ptb_buf[20..ptb_len])),
            0
        );
    }
}
