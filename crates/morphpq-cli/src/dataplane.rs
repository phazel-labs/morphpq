// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-MorphPQ-Commercial

//! Cross-platform L3 TUN data plane abstraction and IPv4/IPv6 anti-spoofing validator.
//!
//! - Zero hand-written `unsafe` code (`#![forbid(unsafe_code)]` enforced crate-wide).
//! - On Linux (`#[cfg(target_os = "linux")]`), opens a real `/dev/net/tun` (`IFF_TUN | IFF_NO_PI`)
//!   interface with configurable device name, MTU (`576..=1500`, default `1280`), and dual-stack
//!   IPv4 + IPv6 server gateway addresses.
//! - On all platforms (Windows/macOS/Linux), provides `InMemoryTun` for deterministic full-duplex
//!   end-to-end L3 routing tests without requiring root/CAP_NET_ADMIN privileges.

use crate::ipam::{Ipv4Cidr, Ipv6Cidr};
use core::fmt;
use morphpq_wire::ShellId;
use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Mutex as AsyncMutex, Notify};

pub const DEFAULT_TUN_NAME: &str = "morphpq0";
pub const DEFAULT_TUN_MTU: u16 = 1_280;
pub const MIN_TUN_MTU: u16 = 576;
pub const MAX_TUN_MTU: u16 = 1_500;
/// Worst-case outer WAN / mobile CGNAT / RFC 8200 IPv6 minimum path MTU (`1,280 B`).
pub const DEFAULT_OUTER_PATH_MTU: u16 = 1_280;

/// Per-session TCP downlink queue packet ceiling (`128` packets).
pub const DEFAULT_TCP_DOWNLINK_MAX_PACKETS: usize = 128;
/// Per-session TCP downlink queue byte ceiling (`128 KiB`).
pub const DEFAULT_TCP_DOWNLINK_MAX_BYTES: usize = 128 * 1024;
/// RFC 8289 CoDel standing-queue sojourn target (`20 ms`).
pub const CODEL_TARGET_SOJOURN: Duration = Duration::from_millis(20);
/// RFC 8289 CoDel observation interval (`100 ms`).
pub const CODEL_INTERVAL: Duration = Duration::from_millis(100);
/// Hard staleness ceiling (`250 ms`) above which queued older packets are evicted ahead of newer ones.
pub const CODEL_MAX_STALE_SOJOURN: Duration = Duration::from_millis(250);

/// Validate TUN MTU within the permitted range `576..=1500` (leaves nested Double-Hop headroom).
pub fn validate_tun_mtu(mtu: u16) -> Result<u16, String> {
    if (MIN_TUN_MTU..=MAX_TUN_MTU).contains(&mtu) {
        Ok(mtu)
    } else {
        Err(format!(
            "invalid --tun-mtu {mtu}: must be within {MIN_TUN_MTU}..={MAX_TUN_MTU}"
        ))
    }
}

/// Errors produced when inspecting L3 IP packets on the server data plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataPlaneError {
    EmptyPacket,
    UnsupportedIpVersion(u8),
    TruncatedHeader,
    InvalidLength,
    SpoofedSource,
    ForbiddenDestination,
}

impl fmt::Display for DataPlaneError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyPacket => write!(f, "empty L3 packet"),
            Self::UnsupportedIpVersion(v) => write!(f, "unsupported IP version {v}"),
            Self::TruncatedHeader => write!(f, "truncated IP header"),
            Self::InvalidLength => write!(f, "invalid IP header or total length"),
            Self::SpoofedSource => write!(f, "source IP does not match session IPAM lease"),
            Self::ForbiddenDestination => {
                write!(f, "forbidden tunnel egress destination (silent drop)")
            }
        }
    }
}

impl std::error::Error for DataPlaneError {}

/// Extracted L3 IPv4/IPv6 header routing metadata (never logged).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct L3PacketMeta {
    pub version: u8,
    pub src: IpAddr,
    pub dst: IpAddr,
}

/// Parse an L3 IPv4 or IPv6 packet header and extract `(version, src, dst)`.
pub fn parse_l3_packet(packet: &[u8]) -> Result<L3PacketMeta, DataPlaneError> {
    if packet.is_empty() {
        return Err(DataPlaneError::EmptyPacket);
    }
    let version = packet[0] >> 4;
    match version {
        4 => {
            if packet.len() < 20 {
                return Err(DataPlaneError::TruncatedHeader);
            }
            let ihl = usize::from(packet[0] & 0x0F) * 4;
            if ihl < 20 || ihl > packet.len() {
                return Err(DataPlaneError::InvalidLength);
            }
            let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if total_len < ihl || total_len > packet.len() {
                return Err(DataPlaneError::InvalidLength);
            }
            let src = IpAddr::V4(Ipv4Addr::new(
                packet[12], packet[13], packet[14], packet[15],
            ));
            let dst = IpAddr::V4(Ipv4Addr::new(
                packet[16], packet[17], packet[18], packet[19],
            ));
            Ok(L3PacketMeta { version, src, dst })
        }
        6 => {
            if packet.len() < 40 {
                return Err(DataPlaneError::TruncatedHeader);
            }
            let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            let Some(total_len) = 40usize.checked_add(payload_len) else {
                return Err(DataPlaneError::InvalidLength);
            };
            if total_len > packet.len() {
                return Err(DataPlaneError::InvalidLength);
            }
            let mut src_bytes = [0u8; 16];
            let mut dst_bytes = [0u8; 16];
            src_bytes.copy_from_slice(&packet[8..24]);
            dst_bytes.copy_from_slice(&packet[24..40]);
            Ok(L3PacketMeta {
                version,
                src: IpAddr::V6(Ipv6Addr::from(src_bytes)),
                dst: IpAddr::V6(Ipv6Addr::from(dst_bytes)),
            })
        }
        other => Err(DataPlaneError::UnsupportedIpVersion(other)),
    }
}

/// Validate that an incoming client L3 packet is well-formed AND its source IP strictly matches
/// the session's IPAM-assigned IPv4 or IPv6 lease (anti-spoofing guard -> Silent Drop on error).
pub fn verify_source_ip(
    packet: &[u8],
    expected_v4: Ipv4Addr,
    expected_v6: Ipv6Addr,
) -> Result<L3PacketMeta, DataPlaneError> {
    let meta = parse_l3_packet(packet)?;
    match meta.src {
        IpAddr::V4(src_v4) if src_v4 == expected_v4 => Ok(meta),
        IpAddr::V6(src_v6) if src_v6 == expected_v6 => Ok(meta),
        _ => Err(DataPlaneError::SpoofedSource),
    }
}

/// Check whether an IPv4 destination address is forbidden for client TUN egress (`UNIF-09` / `AUDIT-FIX-5`).
///
/// Always blocks the VPN IPAM pool CIDR (preventing client-to-client lateral movement and gateway
/// probing), loopback (`127.0.0.0/8`), link-local / cloud IMDS (`169.254.0.0/16`), Alibaba Cloud
/// IMDS (`100.100.100.200/32`), RFC 2544 benchmarking (`198.18.0.0/15`), Class E reserved
/// (`240.0.0.0/4`), multicast (`224.0.0.0/4`), broadcast (`255.255.255.255`), and unspecified
/// (`0.0.0.0/8`). When `allow_private_egress == false` (default), also blocks RFC 1918 private
/// ranges, RFC 6598 Carrier-Grade NAT (`100.64.0.0/10`), and IANA special-purpose (`192.0.0.0/24`).
pub fn is_forbidden_egress_ipv4(
    dst: Ipv4Addr,
    pool_v4_net: Ipv4Cidr,
    allow_private_egress: bool,
) -> bool {
    let oct = dst.octets();
    let is_alibaba_imds = oct == [100, 100, 100, 200];
    let is_cgnat = oct[0] == 100 && (oct[1] & 0xC0) == 64; // 100.64.0.0/10
    let is_iana_special = oct[0] == 192 && oct[1] == 0 && oct[2] == 0; // 192.0.0.0/24
    let is_benchmarking = oct[0] == 198 && (oct[1] & 0xFE) == 18; // 198.18.0.0/15
    let is_reserved_class_e = oct[0] >= 240; // 240.0.0.0/4
    if pool_v4_net.contains(dst)
        || oct[0] == 0
        || oct[0] == 127
        || (oct[0] == 169 && oct[1] == 254)
        || is_alibaba_imds
        || is_benchmarking
        || is_reserved_class_e
        || dst.is_multicast()
        || dst.is_broadcast()
        || dst.is_unspecified()
    {
        return true;
    }
    !allow_private_egress && (dst.is_private() || is_cgnat || is_iana_special)
}

/// Check whether an IPv6 destination address is forbidden for client TUN egress (`UNIF-09` / `AUDIT-FIX-5`).
///
/// Always blocks the VPN IPAM pool CIDR, loopback (`::1`), link-local (`fe80::/10`), multicast
/// (`ff00::/8`), unspecified (`::`), AWS/Cloud IPv6 IMDS (`fd00:ec2::254/128`), NAT64
/// (`64:ff9b::/96` & `64:ff9b:1::/48`), 6to4 (`2002::/16`), Teredo (`2001:0000::/32`), SIIT
/// IPv4-translated (`::ffff:0:0:0/96`), legacy IPv4-compatible (`::/96`), and IPv4-mapped IPv6
/// (`::ffff:0:0/96`) targeting forbidden IPv4 addresses. When `allow_private_egress == false`
/// (default), also blocks ULA (`fc00::/7`).
pub fn is_forbidden_egress_ipv6(
    dst: Ipv6Addr,
    pool_v4_net: Ipv4Cidr,
    pool_v6_net: Ipv6Cidr,
    allow_private_egress: bool,
) -> bool {
    let seg = dst.segments();
    let is_link_local = (seg[0] & 0xffc0) == 0xfe80;
    let is_ula = (seg[0] & 0xfe00) == 0xfc00;
    let is_aws_imds_v6 = seg == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];
    let is_nat64_well_known = seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2..6] == [0, 0, 0, 0];
    let is_nat64_local = seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001;
    let is_6to4 = seg[0] == 0x2002;
    let is_teredo = seg[0] == 0x2001 && seg[1] == 0x0000;
    let is_siit_translated = seg[0..4] == [0, 0, 0, 0] && seg[4] == 0xffff && seg[5] == 0;
    let is_v4_compat = seg[0..6] == [0, 0, 0, 0, 0, 0];
    if pool_v6_net.contains(dst)
        || dst.is_loopback()
        || is_link_local
        || dst.is_multicast()
        || dst.is_unspecified()
        || is_aws_imds_v6
        || is_nat64_well_known
        || is_nat64_local
        || is_6to4
        || is_teredo
        || is_siit_translated
        || is_v4_compat
    {
        return true;
    }
    if let Some(mapped_v4) = dst.to_ipv4_mapped() {
        return is_forbidden_egress_ipv4(mapped_v4, pool_v4_net, allow_private_egress);
    }
    !allow_private_egress && is_ula
}

/// Combined L3 uplink guard (`UNIF-09`): enforces BOTH source-IP anti-spoofing AND strict
/// destination isolation (`DataPlaneError::ForbiddenDestination` on blocked targets).
pub fn verify_egress_packet(
    packet: &[u8],
    expected_v4: Ipv4Addr,
    expected_v6: Ipv6Addr,
    pool_v4_net: Ipv4Cidr,
    pool_v6_net: Ipv6Cidr,
    allow_private_egress: bool,
) -> Result<L3PacketMeta, DataPlaneError> {
    verify_egress_packet_with_host_ips(
        packet,
        expected_v4,
        expected_v6,
        pool_v4_net,
        pool_v6_net,
        allow_private_egress,
        &[],
    )
}

/// Combined L3 uplink guard also blocking egress packets destined to any of the server's own
/// bound/local host IPs (defeating self-tunneling packet storms & local service probing, `AUDIT-FIX-5`).
pub fn verify_egress_packet_with_host_ips(
    packet: &[u8],
    expected_v4: Ipv4Addr,
    expected_v6: Ipv6Addr,
    pool_v4_net: Ipv4Cidr,
    pool_v6_net: Ipv6Cidr,
    allow_private_egress: bool,
    blocked_host_ips: &[IpAddr],
) -> Result<L3PacketMeta, DataPlaneError> {
    let meta = verify_source_ip(packet, expected_v4, expected_v6)?;
    let matches_host_ip = match meta.dst {
        IpAddr::V4(v4) => blocked_host_ips.contains(&IpAddr::V4(v4)),
        IpAddr::V6(v6) => {
            blocked_host_ips.contains(&IpAddr::V6(v6))
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| blocked_host_ips.contains(&IpAddr::V4(v4)))
        }
    };
    if matches_host_ip {
        return Err(DataPlaneError::ForbiddenDestination);
    }
    let forbidden = match meta.dst {
        IpAddr::V4(dst_v4) => is_forbidden_egress_ipv4(dst_v4, pool_v4_net, allow_private_egress),
        IpAddr::V6(dst_v6) => {
            is_forbidden_egress_ipv6(dst_v6, pool_v4_net, pool_v6_net, allow_private_egress)
        }
    };
    if forbidden {
        return Err(DataPlaneError::ForbiddenDestination);
    }
    Ok(meta)
}

/// Auto-detect local host outbound IPv4/IPv6 interface addresses using pure safe Rust (`DOS-06`).
///
/// Uses a non-transmitting UDP `connect()` route lookup against RFC 5737 / RFC 3849 documentation
/// addresses and reads `local_addr()` without sending any packets on the wire or using `unsafe`.
pub fn detect_local_host_ips() -> Vec<IpAddr> {
    const PROBE_TARGETS: &[(&str, &str)] = &[
        ("0.0.0.0:0", "198.51.100.1:80"),
        ("0.0.0.0:0", "203.0.113.1:80"),
        ("[::]:0", "[2001:db8::1]:80"),
    ];
    let mut detected = Vec::new();
    for &(bind_addr, target) in PROBE_TARGETS {
        if let Ok(sock) = std::net::UdpSocket::bind(bind_addr) {
            if sock.connect(target).is_ok() {
                if let Ok(local) = sock.local_addr() {
                    let ip = local.ip();
                    if !ip.is_unspecified() && !ip.is_loopback() && !detected.contains(&ip) {
                        detected.push(ip);
                    }
                }
            }
        }
    }
    detected
}

/// Validate an outer UDP/TCP transport peer `SocketAddr` for handshakes and session roaming (`AUDIT-FIX-5`).
///
/// Rejects port `0`, exact matches against any server listener socket (including wildcard
/// `0.0.0.0:P` / `[::]:P` listeners matched against loopback or local host IPs, `DOS-06`),
/// non-loopback server host IPs, virtual VPN TUN pool CIDRs (preventing $2^k$ self-tunneling
/// loops), unspecified, multicast, broadcast, link-local, cloud IMDS (`100.100.100.200`,
/// `fd00:ec2::254`), NAT64 (`64:ff9b::/96`), and Class E (`240.0.0.0/4`) addresses. Loopback
/// clients on distinct ephemeral ports remain allowed for local tests and benchmarks.
pub fn is_valid_outer_peer_addr(
    src_addr: SocketAddr,
    pool_v4_net: Option<Ipv4Cidr>,
    pool_v6_net: Option<Ipv6Cidr>,
    blocked_listen_addrs: &[SocketAddr],
    blocked_host_ips: &[IpAddr],
) -> bool {
    if src_addr.port() == 0 {
        return false;
    }
    let matches_blocked_listen = blocked_listen_addrs.iter().any(|listen| {
        *listen == src_addr
            || (listen.port() == src_addr.port()
                && listen.ip().is_unspecified()
                && (src_addr.ip().is_loopback()
                    || blocked_host_ips.contains(&src_addr.ip())
                    || matches!(
                        src_addr.ip(),
                        IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some_and(|v4| {
                            v4.is_loopback() || blocked_host_ips.contains(&IpAddr::V4(v4))
                        })
                    )))
    });
    if matches_blocked_listen {
        return false;
    }
    if !src_addr.ip().is_loopback() && blocked_host_ips.contains(&src_addr.ip()) {
        return false;
    }
    match src_addr.ip() {
        IpAddr::V4(v4) => is_valid_outer_peer_ipv4(v4, pool_v4_net),
        IpAddr::V6(v6) => {
            if pool_v6_net.is_some_and(|p| p.contains(v6)) {
                return false;
            }
            let seg = v6.segments();
            let is_link_local = (seg[0] & 0xffc0) == 0xfe80;
            let is_aws_imds_v6 = seg == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];
            let is_nat64_well_known =
                seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2..6] == [0, 0, 0, 0];
            let is_nat64_local = seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001;
            if v6.is_unspecified()
                || v6.is_multicast()
                || is_link_local
                || is_aws_imds_v6
                || is_nat64_well_known
                || is_nat64_local
            {
                return false;
            }
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                if !mapped_v4.is_loopback() && blocked_host_ips.contains(&IpAddr::V4(mapped_v4)) {
                    return false;
                }
                return is_valid_outer_peer_ipv4(mapped_v4, pool_v4_net);
            }
            true
        }
    }
}

fn is_valid_outer_peer_ipv4(v4: Ipv4Addr, pool_v4_net: Option<Ipv4Cidr>) -> bool {
    let oct = v4.octets();
    let is_alibaba_imds = oct == [100, 100, 100, 200];
    let is_reserved_class_e = oct[0] >= 240;
    !(pool_v4_net.is_some_and(|p| p.contains(v4))
        || oct[0] == 0
        || (oct[0] == 169 && oct[1] == 254)
        || is_alibaba_imds
        || is_reserved_class_e
        || v4.is_unspecified()
        || v4.is_multicast()
        || v4.is_broadcast())
}

/// Parameters required to open a real Linux `/dev/net/tun` interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunConfig {
    pub name: String,
    pub mtu: u16,
    pub ipv4: Ipv4Addr,
    pub ipv4_prefix: u8,
    pub ipv6: Ipv6Addr,
    pub ipv6_prefix: u8,
}

/// Channel-backed in-memory L3 TUN device for deterministic cross-platform E2E tests.
#[derive(Clone)]
pub struct InMemoryTun {
    name: Arc<str>,
    mtu: u16,
    to_peer_tx: mpsc::Sender<Vec<u8>>,
    from_peer_rx: Arc<AsyncMutex<mpsc::Receiver<Vec<u8>>>>,
}

/// Test/peer side of an `InMemoryTun`, representing the kernel network stack / internet side.
pub struct InMemoryTunPeer {
    from_tun_rx: mpsc::Receiver<Vec<u8>>,
    to_tun_tx: mpsc::Sender<Vec<u8>>,
}

impl InMemoryTun {
    /// Construct a paired `(server_tun, peer_handle)` in-memory L3 TUN interface.
    pub fn pair(name: impl Into<String>, mtu: u16) -> (TunDevice, InMemoryTunPeer) {
        let (to_peer_tx, from_tun_rx) = mpsc::channel(1_024);
        let (to_tun_tx, from_peer_rx) = mpsc::channel(1_024);
        let dev = TunDevice::InMemory(Self {
            name: Arc::from(name.into()),
            mtu,
            to_peer_tx,
            from_peer_rx: Arc::new(AsyncMutex::new(from_peer_rx)),
        });
        let peer = InMemoryTunPeer {
            from_tun_rx,
            to_tun_tx,
        };
        (dev, peer)
    }

    async fn send_packet(&self, packet: &[u8]) -> io::Result<usize> {
        self.to_peer_tx
            .send(packet.to_vec())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "in-memory TUN peer closed"))?;
        Ok(packet.len())
    }

    async fn recv_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut rx = self.from_peer_rx.lock().await;
        let Some(pkt) = rx.recv().await else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "in-memory TUN peer closed",
            ));
        };
        if pkt.len() > buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "in-memory TUN packet exceeds receive buffer",
            ));
        }
        buf[..pkt.len()].copy_from_slice(&pkt);
        Ok(pkt.len())
    }

    async fn recv_batch(&self, bufs: &mut [Vec<u8>], lens: &mut [usize]) -> io::Result<usize> {
        let cap = bufs.len().min(lens.len());
        if cap == 0 {
            return Ok(0);
        }
        let mut rx = self.from_peer_rx.lock().await;
        let Some(first) = rx.recv().await else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "in-memory TUN peer closed",
            ));
        };
        if first.len() > bufs[0].len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "in-memory TUN packet exceeds receive buffer",
            ));
        }
        bufs[0][..first.len()].copy_from_slice(&first);
        lens[0] = first.len();
        let mut count = 1usize;
        while count < cap {
            match rx.try_recv() {
                Ok(pkt) if pkt.len() <= bufs[count].len() => {
                    bufs[count][..pkt.len()].copy_from_slice(&pkt);
                    lens[count] = pkt.len();
                    count += 1;
                }
                _ => break,
            }
        }
        Ok(count)
    }
}

/// Default burst batch size for multi-core TUN and UDP data-plane loops (`Faz A`).
pub const DEFAULT_TUN_BATCH_SIZE: usize = 32;

impl InMemoryTunPeer {
    /// Read the next L3 packet forwarded out of a client tunnel into the server TUN interface.
    pub async fn recv_from_tun(&mut self) -> Option<Vec<u8>> {
        self.from_tun_rx.recv().await
    }

    /// Drain up to `MAX_BATCH_PACKETS` (`32`) queued L3 frames per async wake directly into
    /// pre-allocated `2,048 B` [`morphpq_core::PacketArena`] slots (`Faz I`, `CAT-09`).
    pub async fn recv_batch_from_tun<const SLOTS: usize>(
        &mut self,
        arena: &mut morphpq_core::PacketArena<SLOTS>,
        batch: &mut morphpq_core::PacketBatch,
    ) -> usize {
        batch.clear();
        if arena.available() == 0 {
            return 0;
        }
        let Some(first) = self.from_tun_rx.recv().await else {
            return 0;
        };
        let mut cur = Some(first);
        while let Some(pkt) = cur.take() {
            if pkt.len() <= morphpq_core::PACKET_ARENA_SLOT_LEN {
                if let Some(slot_idx) = arena.acquire() {
                    if let Some(buf) = arena.slot_mut(slot_idx) {
                        buf[..pkt.len()].copy_from_slice(&pkt);
                    }
                    arena.mark_written(slot_idx, pkt.len());
                    let _ = batch.push(morphpq_core::ArenaSpan {
                        slot_idx,
                        offset: 0,
                        len: pkt.len() as u16,
                    });
                } else {
                    break;
                }
            }
            if batch.is_full() || arena.available() == 0 {
                break;
            }
            cur = self.from_tun_rx.try_recv().ok();
        }
        batch.len()
    }

    /// Inject a return L3 packet (e.g. from the internet) into the server TUN interface for
    /// reverse routing back to the destination MorphPQ client session.
    pub async fn send_to_tun(&self, packet: Vec<u8>) -> io::Result<()> {
        self.to_tun_tx
            .send(packet)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "in-memory TUN closed"))
    }
}

#[cfg(target_os = "linux")]
#[derive(Clone)]
pub struct LinuxTun {
    name: Arc<str>,
    mtu: u16,
    device: Arc<tun_rs::AsyncDevice>,
}

#[cfg(target_os = "linux")]
impl LinuxTun {
    fn open(cfg: &TunConfig) -> io::Result<Self> {
        let dev = tun_rs::DeviceBuilder::new()
            .name(&cfg.name)
            .layer(tun_rs::Layer::L3)
            .mtu(cfg.mtu)
            .ipv4(cfg.ipv4, cfg.ipv4_prefix, None::<Ipv4Addr>)
            .ipv6(cfg.ipv6, cfg.ipv6_prefix)
            .build_async()?;
        Ok(Self {
            name: Arc::from(cfg.name.as_str()),
            mtu: cfg.mtu,
            device: Arc::new(dev),
        })
    }

    fn open_queues(cfg: &TunConfig, queues: usize) -> io::Result<Vec<Self>> {
        let qcount = queues.clamp(1, 64);
        if qcount > 1 {
            if let Ok(primary) = tun_rs::DeviceBuilder::new()
                .name(&cfg.name)
                .layer(tun_rs::Layer::L3)
                .mtu(cfg.mtu)
                .multi_queue(true)
                .ipv4(cfg.ipv4, cfg.ipv4_prefix, None::<Ipv4Addr>)
                .ipv6(cfg.ipv6, cfg.ipv6_prefix)
                .build_async()
            {
                let shared_name: Arc<str> = Arc::from(cfg.name.as_str());
                let mut out = Vec::with_capacity(qcount);
                for _ in 1..qcount {
                    if let Ok(cloned) = primary.try_clone() {
                        out.push(Self {
                            name: Arc::clone(&shared_name),
                            mtu: cfg.mtu,
                            device: Arc::new(cloned),
                        });
                    } else {
                        break;
                    }
                }
                out.insert(
                    0,
                    Self {
                        name: shared_name,
                        mtu: cfg.mtu,
                        device: Arc::new(primary),
                    },
                );
                return Ok(out);
            }
        }
        Ok(vec![Self::open(cfg)?])
    }

    async fn send_packet(&self, packet: &[u8]) -> io::Result<usize> {
        self.device.send(packet).await
    }

    async fn recv_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.device.recv(buf).await
    }

    async fn recv_batch(&self, bufs: &mut [Vec<u8>], lens: &mut [usize]) -> io::Result<usize> {
        let cap = bufs.len().min(lens.len());
        if cap == 0 {
            return Ok(0);
        }
        lens[0] = self.device.recv(&mut bufs[0]).await?;
        let mut count = 1usize;
        while count < cap {
            match self.device.try_recv(&mut bufs[count]) {
                Ok(n) => {
                    lens[count] = n;
                    count += 1;
                }
                Err(_) => break,
            }
        }
        Ok(count)
    }
}

/// Platform-independent asynchronous L3 TUN data plane handle.
#[derive(Clone)]
pub enum TunDevice {
    InMemory(InMemoryTun),
    #[cfg(target_os = "linux")]
    Linux(LinuxTun),
}

impl TunDevice {
    /// Open the OS-native `/dev/net/tun` interface (`IFF_TUN | IFF_NO_PI` on Linux).
    pub fn open_os(cfg: &TunConfig) -> io::Result<Self> {
        let mut qs = Self::open_os_queues(cfg, 1)?;
        Ok(qs.remove(0))
    }

    /// Open up to `queues` (`1..=64`) OS-native `/dev/net/tun` `IFF_MULTI_QUEUE` handles (`Faz A`),
    /// falling back gracefully to a single queue if the host kernel lacks multi-queue TUN support.
    pub fn open_os_queues(cfg: &TunConfig, queues: usize) -> io::Result<Vec<Self>> {
        validate_tun_mtu(cfg.mtu)
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
        #[cfg(target_os = "linux")]
        {
            Ok(LinuxTun::open_queues(cfg, queues)?
                .into_iter()
                .map(Self::Linux)
                .collect())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (cfg, queues);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "OS /dev/net/tun server mode is supported on Linux; use --mode echo-bench or InMemoryTun on non-Linux hosts",
            ))
        }
    }

    pub fn name(&self) -> &str {
        match self {
            Self::InMemory(t) => &t.name,
            #[cfg(target_os = "linux")]
            Self::Linux(t) => &t.name,
        }
    }

    pub fn mtu(&self) -> u16 {
        match self {
            Self::InMemory(t) => t.mtu,
            #[cfg(target_os = "linux")]
            Self::Linux(t) => t.mtu,
        }
    }

    pub async fn send_packet(&self, packet: &[u8]) -> io::Result<usize> {
        match self {
            Self::InMemory(t) => t.send_packet(packet).await,
            #[cfg(target_os = "linux")]
            Self::Linux(t) => t.send_packet(packet).await,
        }
    }

    pub async fn recv_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::InMemory(t) => t.recv_packet(buf).await,
            #[cfg(target_os = "linux")]
            Self::Linux(t) => t.recv_packet(buf).await,
        }
    }

    pub async fn recv_batch(&self, bufs: &mut [Vec<u8>], lens: &mut [usize]) -> io::Result<usize> {
        match self {
            Self::InMemory(t) => t.recv_batch(bufs, lens).await,
            #[cfg(target_os = "linux")]
            Self::Linux(t) => t.recv_batch(bufs, lens).await,
        }
    }
}

/// Construct a minimal valid IPv4 L3 packet (20-byte header + payload) for tests & diagnostics.
pub fn build_ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, payload: &[u8]) -> Vec<u8> {
    let total_len = (20 + payload.len()) as u16;
    let mut pkt = Vec::with_capacity(usize::from(total_len));
    pkt.push(0x45); // Version 4, IHL 5 (20 bytes)
    pkt.push(0x00); // DSCP/ECN
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x01, 0x40, 0x00]); // ID + Don't Fragment
    pkt.push(64); // TTL
    pkt.push(proto);
    pkt.extend_from_slice(&[0x00, 0x00]); // Checksum placeholder
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    // Compute RFC 1071 IPv4 header checksum.
    let mut sum = 0u32;
    for chunk in pkt[..20].chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let csum = !(sum as u16);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    pkt.extend_from_slice(payload);
    pkt
}

/// Construct a minimal valid IPv6 L3 packet (40-byte header + payload) for tests & diagnostics.
pub fn build_ipv6_packet(src: Ipv6Addr, dst: Ipv6Addr, next_hdr: u8, payload: &[u8]) -> Vec<u8> {
    let payload_len = payload.len() as u16;
    let mut pkt = Vec::with_capacity(40 + payload.len());
    pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]); // Version 6, Traffic Class, Flow Label
    pkt.extend_from_slice(&payload_len.to_be_bytes());
    pkt.push(next_hdr);
    pkt.push(64); // Hop Limit
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    pkt.extend_from_slice(payload);
    pkt
}

/// Compute the shell-aware effective inner L3 MTU that fits inside `outer_path_mtu` (default
/// `1,280 B` IPv6/CGNAT floor) without outer IP fragmentation or 2x outer TLS record splitting.
///
/// While the OS virtual TUN interface stays at `1,280 B` so Linux/Android/iOS kernels keep IPv6
/// enabled (RFC 8200 §5), clamping TCP `SYN`/`SYN-ACK` MSS to this effective budget ensures:
/// - `Shell 0 (RawUdp)`: `1,280 - 48 (outer IPv6/UDP) - 35 (core) = 1,197 B`
/// - `Shell 1 (QuicV1Mask)`: `1,280 - 48 (outer IPv6/UDP) - 54 (core + QUIC Short Hdr) = 1,178 B`
///   (`1,178 + 54 = 1,232 B <= 1,232 B` IPv6 UDP payload ceiling)
/// - `Shell 2 (Tls13Decoy)`: `1,280 - 72 (outer IPv6/TCP) - 58 (core + padded TLS record) = 1,150 B`
/// - `Shell 3 (WssCdn)`: `1,280 - 72 (outer IPv6/TCP) - 65 (TLS 1.3 + RFC 6455 + core) = 1,143 B`
pub fn effective_inner_mtu_for_shell(
    outer_path_mtu: u16,
    tun_mtu: u16,
    shell: ShellId,
) -> u16 {
    let overhead: u16 = match shell {
        ShellId::RawUdp => 48 + 35,
        ShellId::QuicV1Mask => 48 + 54,
        ShellId::Tls13Decoy => 72 + 58,
        ShellId::WssCdn => 72 + 65,
        ShellId::H3Masque => 48 + 59,
    };
    outer_path_mtu
        .saturating_sub(overhead)
        .min(tun_mtu)
        .max(MIN_TUN_MTU)
}

/// Convenience wrapper clamping an IPv4/IPv6 TCP `SYN` or `SYN-ACK` packet's MSS option in place
/// according to `shell` and `tun_mtu` over [`DEFAULT_OUTER_PATH_MTU`] (`1,280 B`).
pub fn clamp_tcp_mss_for_shell(packet: &mut [u8], tun_mtu: u16, shell: ShellId) -> Option<u16> {
    let eff_mtu = effective_inner_mtu_for_shell(DEFAULT_OUTER_PATH_MTU, tun_mtu, shell);
    clamp_tcp_mss_in_place(packet, eff_mtu)
}

fn rfc1624_update_checksum(old_check: u16, old_word: u16, new_word: u16) -> u16 {
    // RFC 1624 Eq. 3: `HC' = ~(~HC + ~m + m')` in 16-bit one's complement arithmetic.
    let mut sum = u32::from(!old_check)
        + u32::from(!old_word)
        + u32::from(new_word);
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Inspect an L3 IPv4 or IPv6 packet in place (`0` heap allocations); if it is a first-fragment
/// TCP `SYN` or `SYN-ACK` segment carrying an MSS option (`Kind = 2, Len = 4`) larger than
/// `effective_l3_mtu - (ip_hdr_len + 20)`, clamp the MSS in place and incrementally update the
/// 16-bit TCP checksum via RFC 1624 (correctly handling both even and odd `NOP`-shifted offsets).
///
/// Safely returns `None` without modifying `packet` on non-IP payloads, UDP/ICMP, non-SYN TCP,
/// malformed headers, or already-compliant MSS values.
pub fn clamp_tcp_mss_in_place(packet: &mut [u8], effective_l3_mtu: u16) -> Option<u16> {
    if packet.is_empty() {
        return None;
    }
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
                    // Hop-by-Hop (0), Routing (43), Destination Options (60)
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
                    // IPv6 Fragment Header (44): only clamp when Fragment Offset == 0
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
    // Only clamp SYN / SYN-ACK packets (`SYN = 0x02`, not `RST = 0x04`).
    if (flags & 0x02) == 0 || (flags & 0x04) != 0 {
        return None;
    }

    let max_mss = u16::try_from(usize::from(effective_l3_mtu).saturating_sub(tcp_offset + 20))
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
        let olen = usize::from(tcp[opt_pos + 1]);
        if olen < 2 || opt_pos + olen > data_off {
            break;
        }
        if kind == 2 && olen == 4 {
            let mss_off = opt_pos + 2;
            let cur_mss = u16::from_be_bytes([tcp[mss_off], tcp[mss_off + 1]]);
            if cur_mss <= max_mss {
                return None;
            }
            let new_bytes = max_mss.to_be_bytes();
            let mut csum = u16::from_be_bytes([tcp[16], tcp[17]]);
            if mss_off % 2 == 0 {
                let old_w = cur_mss;
                tcp[mss_off] = new_bytes[0];
                tcp[mss_off + 1] = new_bytes[1];
                csum = rfc1624_update_checksum(csum, old_w, max_mss);
            } else {
                // Odd `NOP`-shifted MSS offset spans two 16-bit aligned checksum words:
                // `[tcp[mss_off - 1], tcp[mss_off]]` and `[tcp[mss_off + 1], trailing_or_zero]`.
                let prev_b = tcp[mss_off - 1];
                let next_b = tcp.get(mss_off + 2).copied().unwrap_or(0);
                let old_w0 = u16::from_be_bytes([prev_b, tcp[mss_off]]);
                let old_w1 = u16::from_be_bytes([tcp[mss_off + 1], next_b]);
                tcp[mss_off] = new_bytes[0];
                tcp[mss_off + 1] = new_bytes[1];
                let new_w0 = u16::from_be_bytes([prev_b, new_bytes[0]]);
                let new_w1 = u16::from_be_bytes([new_bytes[1], next_b]);
                csum = rfc1624_update_checksum(csum, old_w0, new_w0);
                csum = rfc1624_update_checksum(csum, old_w1, new_w1);
            }
            tcp[16..18].copy_from_slice(&csum.to_be_bytes());
            return Some(max_mss);
        }
        opt_pos += olen;
    }
    None
}

fn internet_checksum(chunks: &[&[u8]]) -> u16 {
    let mut sum = 0u32;
    let mut carry_byte: Option<u8> = None;
    for slice in chunks {
        let mut it = slice.iter().copied();
        if let Some(prev) = carry_byte.take() {
            if let Some(next) = it.next() {
                sum += u32::from(u16::from_be_bytes([prev, next]));
            } else {
                carry_byte = Some(prev);
                continue;
            }
        }
        while let Some(b0) = it.next() {
            if let Some(b1) = it.next() {
                sum += u32::from(u16::from_be_bytes([b0, b1]));
            } else {
                carry_byte = Some(b0);
            }
        }
    }
    if let Some(last) = carry_byte {
        sum += u32::from(u16::from_be_bytes([last, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Synthesize an RFC 1191 ICMPv4 `Fragmentation Needed` (`Type 3, Code 4`) or RFC 4443 ICMPv6
/// `Packet Too Big` (`Type 2, Code 0`) PMTUD feedback packet when an unfragmentable (`DF=1` /
/// IPv6) inner packet exceeds `effective_mtu`.
pub fn build_icmp_packet_too_big(
    packet: &[u8],
    gateway_v4: Ipv4Addr,
    gateway_v6: Ipv6Addr,
    effective_mtu: u16,
) -> Option<Vec<u8>> {
    let meta = parse_l3_packet(packet).ok()?;
    if packet.len() <= usize::from(effective_mtu) {
        return None;
    }
    match meta.src {
        IpAddr::V4(src_v4) => {
            let ihl = usize::from(packet[0] & 0x0F) * 4;
            let flags_frag = u16::from_be_bytes([packet[6], packet[7]]);
            // Only emit ICMPv4 Fragmentation Needed when DF=1, frag_off == 0, and not ICMP error.
            if (flags_frag & 0x4000) == 0 || (flags_frag & 0x1FFF) != 0 || packet[9] == 1 {
                return None;
            }
            let quote_len = packet.len().min(ihl + 8).min(576 - 28);
            let mut icmp = Vec::with_capacity(8 + quote_len);
            icmp.push(3); // Destination Unreachable
            icmp.push(4); // Fragmentation Needed and DF Set
            icmp.extend_from_slice(&[0x00, 0x00]); // checksum slot
            icmp.extend_from_slice(&[0x00, 0x00]); // unused
            icmp.extend_from_slice(&effective_mtu.to_be_bytes());
            icmp.extend_from_slice(&packet[..quote_len]);
            let csum = internet_checksum(&[&icmp]);
            icmp[2..4].copy_from_slice(&csum.to_be_bytes());
            Some(build_ipv4_packet(gateway_v4, src_v4, 1, &icmp))
        }
        IpAddr::V6(src_v6) => {
            // Never generate ICMPv6 error in response to an ICMPv6 error (`Type < 128`, RFC 4443 §2.4).
            if packet[6] == 58 && packet.get(40).is_some_and(|&t| t < 128) {
                return None;
            }
            let quote_len = packet.len().min(1_280 - 48);
            let mut icmp6 = Vec::with_capacity(8 + quote_len);
            icmp6.push(2); // Packet Too Big
            icmp6.push(0); // Code 0
            icmp6.extend_from_slice(&[0x00, 0x00]); // checksum slot
            icmp6.extend_from_slice(&u32::from(effective_mtu).to_be_bytes());
            icmp6.extend_from_slice(&packet[..quote_len]);

            let mut pseudo = [0u8; 40];
            pseudo[0..16].copy_from_slice(&gateway_v6.octets());
            pseudo[16..32].copy_from_slice(&src_v6.octets());
            pseudo[32..36].copy_from_slice(&(icmp6.len() as u32).to_be_bytes());
            pseudo[39] = 58; // Next Header = ICMPv6
            let csum = internet_checksum(&[&pseudo, &icmp6]);
            icmp6[2..4].copy_from_slice(&csum.to_be_bytes());
            Some(build_ipv6_packet(gateway_v6, src_v6, 58, &icmp6))
        }
    }
}

struct QueuedPacket {
    bytes: Vec<u8>,
    enqueued_at: Instant,
}

struct CoDelQueueInner {
    queue: VecDeque<QueuedPacket>,
    queued_bytes: usize,
    max_packets: usize,
    max_bytes: usize,
    first_above_time: Option<Instant>,
    drop_next: Instant,
    count: u32,
    dropping: bool,
    closed: bool,
}

impl CoDelQueueInner {
    fn control_law(t: Instant, count: u32) -> Instant {
        let c = f64::from(count.max(1));
        let delta_ns = (CODEL_INTERVAL.as_nanos() as f64 / c.sqrt()) as u64;
        t + Duration::from_nanos(delta_ns.max(1_000_000))
    }

    fn pop_raw(&mut self) -> Option<QueuedPacket> {
        let item = self.queue.pop_front()?;
        self.queued_bytes = self.queued_bytes.saturating_sub(item.bytes.len());
        Some(item)
    }

    fn sojourn_ok(&mut self, sojourn: Duration, now: Instant) -> bool {
        if sojourn < CODEL_TARGET_SOJOURN || self.queued_bytes <= 1_500 {
            self.first_above_time = None;
            false
        } else {
            match self.first_above_time {
                None => {
                    self.first_above_time = Some(now + CODEL_INTERVAL);
                    false
                }
                Some(deadline) => now >= deadline,
            }
        }
    }
}

/// Sojourn-bounded **RFC 8289 CoDel + Head-Drop** downlink queue for TCP-based shells (`Shell 2` &
/// `Shell 3`) preventing TCP-over-TCP bufferbloat and inner-RTO retransmission meltdown.
///
/// - **Capacity Head-Drop**: When `max_packets` or `max_bytes` is reached during an outer TCP
///   loss stall, evicts the **oldest stale packet at the head** (`pop_front`) rather than
///   Tail-Dropping newly arriving ACKs/interactive packets — allowing inner TCP receivers to see
///   fresh sequence gaps immediately and trigger 1-RTT Fast Retransmit (`3x DupACK`).
/// - **Hard Stale Eviction & CoDel AQM**: On dequeue, drops head packets exceeding
///   [`CODEL_MAX_STALE_SOJOURN`] (`250 ms`) when newer traffic is queued behind them, and applies
///   RFC 8289 CoDel (`20 ms` target / `100 ms` interval, `100 ms / sqrt(count)` schedule) against
///   persistent standing queues while passing transient bursts untouched.
pub struct TcpDownlinkQueue {
    inner: Mutex<CoDelQueueInner>,
    notify: Notify,
}

impl TcpDownlinkQueue {
    pub fn new(max_packets: usize, max_bytes: usize) -> Self {
        Self {
            inner: Mutex::new(CoDelQueueInner {
                queue: VecDeque::with_capacity(max_packets.min(256)),
                queued_bytes: 0,
                max_packets: max_packets.max(2),
                max_bytes: max_bytes.max(4_096),
                first_above_time: None,
                drop_next: Instant::now(),
                count: 0,
                dropping: false,
                closed: false,
            }),
            notify: Notify::new(),
        }
    }

    pub fn with_defaults() -> Self {
        Self::new(DEFAULT_TCP_DOWNLINK_MAX_PACKETS, DEFAULT_TCP_DOWNLINK_MAX_BYTES)
    }

    /// Non-blocking enqueue from the global TUN reader; returns the number of stale head packets
    /// evicted on overflow (`0` in steady state).
    pub fn enqueue(&self, packet: Vec<u8>) -> usize {
        self.enqueue_at(packet, Instant::now())
    }

    pub fn enqueue_at(&self, packet: Vec<u8>, now: Instant) -> usize {
        if packet.is_empty() {
            return 0;
        }
        let mut head_drops = 0usize;
        {
            let Ok(mut g) = self.inner.lock() else {
                return 0;
            };
            if g.closed || packet.len() > g.max_bytes {
                return 0;
            }
            while g.queue.len() >= g.max_packets
                || g.queued_bytes.saturating_add(packet.len()) > g.max_bytes
            {
                if g.pop_raw().is_some() {
                    head_drops += 1;
                } else {
                    break;
                }
            }
            g.queued_bytes += packet.len();
            g.queue.push_back(QueuedPacket {
                bytes: packet,
                enqueued_at: now,
            });
        }
        self.notify.notify_one();
        head_drops
    }

    /// Dequeue the next fresh packet at `now`, returning `(Some(packet), aqm_drops)` or
    /// `(None, aqm_drops)` if currently empty.
    pub fn try_pop_at(&self, now: Instant) -> (Option<Vec<u8>>, usize) {
        let Ok(mut g) = self.inner.lock() else {
            return (None, 0);
        };
        let mut drops = 0usize;

        // 1. Hard staleness sweep: never waste congested outer TCP bandwidth on `> 250 ms` stale
        //    segments when fresher packets are already waiting behind them.
        while g.queue.len() > 1 {
            let is_stale = g
                .queue
                .front()
                .is_some_and(|f| now.saturating_duration_since(f.enqueued_at) > CODEL_MAX_STALE_SOJOURN);
            if is_stale {
                let _ = g.pop_raw();
                drops += 1;
            } else {
                break;
            }
        }

        let Some(mut item) = g.pop_raw() else {
            g.first_above_time = None;
            g.dropping = false;
            return (None, drops);
        };
        let mut ok_to_drop = g.sojourn_ok(now.saturating_duration_since(item.enqueued_at), now);

        if g.dropping {
            if !ok_to_drop {
                g.dropping = false;
            } else {
                while now >= g.drop_next && g.dropping {
                    let Some(next_item) = g.pop_raw() else {
                        g.dropping = false;
                        return (Some(item.bytes), drops);
                    };
                    drops += 1;
                    item = next_item;
                    g.count = g.count.saturating_add(1);
                    ok_to_drop =
                        g.sojourn_ok(now.saturating_duration_since(item.enqueued_at), now);
                    if !ok_to_drop {
                        g.dropping = false;
                    } else {
                        g.drop_next = CoDelQueueInner::control_law(g.drop_next, g.count);
                    }
                }
            }
        } else if ok_to_drop && !g.queue.is_empty() {
            // Enter CoDel dropping state: drop the stale head packet and deliver the fresher successor.
            if let Some(next_item) = g.pop_raw() {
                drops += 1;
                item = next_item;
                g.dropping = true;
                g.count = if g.count > 2 && now.saturating_duration_since(g.drop_next) < CODEL_INTERVAL * 8 {
                    g.count - 2
                } else {
                    1
                };
                g.drop_next = CoDelQueueInner::control_law(now, g.count);
            }
        }

        (Some(item.bytes), drops)
    }

    /// Cancellation-safe async dequeue returning `(Some(packet), aqm_drops)` or `(None, drops)`
    /// once the queue is closed and drained.
    pub async fn recv(&self) -> (Option<Vec<u8>>, usize) {
        let mut accumulated_drops = 0usize;
        loop {
            let notified = self.notify.notified();
            {
                let (maybe_pkt, d) = self.try_pop_at(Instant::now());
                accumulated_drops += d;
                if maybe_pkt.is_some() {
                    return (maybe_pkt, accumulated_drops);
                }
                if self.inner.lock().map(|g| g.closed).unwrap_or(true) {
                    return (None, accumulated_drops);
                }
            }
            notified.await;
        }
    }

    pub fn close(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.closed = true;
        }
        self.notify.notify_waiters();
    }

    pub fn len(&self) -> usize {
        self.inner.lock().map(|g| g.queue.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anti_spoofing_accepts_assigned_ips_and_drops_spoofed_or_malformed_packets() {
        let assigned_v4 = Ipv4Addr::new(10, 66, 0, 2);
        let other_v4 = Ipv4Addr::new(10, 66, 0, 99);
        let dst_v4 = Ipv4Addr::new(1, 1, 1, 1);

        let assigned_v6 = Ipv6Addr::new(0xfd70, 0, 0, 0, 0, 0, 0, 2);
        let other_v6 = Ipv6Addr::new(0xfd70, 0, 0, 0, 0, 0, 0, 99);
        let dst_v6 = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);

        // Valid IPv4 from assigned lease passes.
        let good_v4 = build_ipv4_packet(assigned_v4, dst_v4, 17, b"dns-query");
        let meta4 = verify_source_ip(&good_v4, assigned_v4, assigned_v6).unwrap();
        assert_eq!(meta4.version, 4);
        assert_eq!(meta4.src, IpAddr::V4(assigned_v4));
        assert_eq!(meta4.dst, IpAddr::V4(dst_v4));

        // Spoofed IPv4 source is dropped.
        let spoof_v4 = build_ipv4_packet(other_v4, dst_v4, 17, b"spoof");
        assert_eq!(
            verify_source_ip(&spoof_v4, assigned_v4, assigned_v6),
            Err(DataPlaneError::SpoofedSource)
        );

        // Valid IPv6 from assigned lease passes.
        let good_v6 = build_ipv6_packet(assigned_v6, dst_v6, 17, b"dns-v6");
        let meta6 = verify_source_ip(&good_v6, assigned_v4, assigned_v6).unwrap();
        assert_eq!(meta6.version, 6);
        assert_eq!(meta6.src, IpAddr::V6(assigned_v6));
        assert_eq!(meta6.dst, IpAddr::V6(dst_v6));

        // Spoofed IPv6 source is dropped.
        let spoof_v6 = build_ipv6_packet(other_v6, dst_v6, 17, b"spoof6");
        assert_eq!(
            verify_source_ip(&spoof_v6, assigned_v4, assigned_v6),
            Err(DataPlaneError::SpoofedSource)
        );

        // Malformed / truncated / unknown IP version packets are rejected.
        assert_eq!(
            verify_source_ip(&[], assigned_v4, assigned_v6),
            Err(DataPlaneError::EmptyPacket)
        );
        assert_eq!(
            verify_source_ip(&[0x35; 20], assigned_v4, assigned_v6),
            Err(DataPlaneError::UnsupportedIpVersion(3))
        );
        assert_eq!(
            verify_source_ip(&good_v4[..12], assigned_v4, assigned_v6),
            Err(DataPlaneError::TruncatedHeader)
        );
        assert_eq!(
            verify_source_ip(&good_v6[..30], assigned_v4, assigned_v6),
            Err(DataPlaneError::TruncatedHeader)
        );
    }

    #[test]
    fn tun_mtu_validation_enforces_bounds() {
        assert_eq!(validate_tun_mtu(576), Ok(576));
        assert_eq!(validate_tun_mtu(1280), Ok(1280));
        assert_eq!(validate_tun_mtu(1500), Ok(1500));
        assert!(validate_tun_mtu(575).is_err());
        assert!(validate_tun_mtu(1501).is_err());
    }

    #[tokio::test]
    async fn in_memory_tun_bidirectional_exchange() {
        let (tun, mut peer) = InMemoryTun::pair("morphpq-test0", DEFAULT_TUN_MTU);
        assert_eq!(tun.name(), "morphpq-test0");
        assert_eq!(tun.mtu(), 1280);

        let pkt_out = build_ipv4_packet(
            Ipv4Addr::new(10, 66, 0, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            17,
            b"outbound",
        );
        tun.send_packet(&pkt_out).await.unwrap();
        assert_eq!(peer.recv_from_tun().await.unwrap(), pkt_out);

        let pkt_in = build_ipv4_packet(
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(10, 66, 0, 2),
            17,
            b"inbound",
        );
        peer.send_to_tun(pkt_in.clone()).await.unwrap();
        let mut buf = [0u8; 2048];
        let n = tun.recv_packet(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], pkt_in.as_slice());
    }

    #[test]
    fn egress_destination_isolation_blocks_pool_imds_loopback_multicast_and_private() {
        let pool_v4 = Ipv4Cidr::parse("10.66.0.0/16").unwrap();
        let pool_v6 = Ipv6Cidr::parse("fd70::/64").unwrap();
        let src_v4 = Ipv4Addr::new(10, 66, 0, 2);
        let src_v6 = Ipv6Addr::new(0xfd70, 0, 0, 0, 0, 0, 0, 2);

        // Public internet destinations succeed.
        let pub_v4 = build_ipv4_packet(src_v4, Ipv4Addr::new(1, 1, 1, 1), 17, b"ok");
        assert!(verify_egress_packet(&pub_v4, src_v4, src_v6, pool_v4, pool_v6, false).is_ok());
        let pub_v6 = build_ipv6_packet(
            src_v6,
            Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
            17,
            b"ok6",
        );
        assert!(verify_egress_packet(&pub_v6, src_v4, src_v6, pool_v4, pool_v6, false).is_ok());

        // Forbidden IPv4 destinations (peer in pool, gateway, loopback, IMDS, multicast, bcast, 0/8, RFC 1918).
        for dst in [
            Ipv4Addr::new(10, 66, 0, 3),      // client-to-client
            Ipv4Addr::new(10, 66, 0, 1),      // TUN gateway
            Ipv4Addr::new(127, 0, 0, 1),      // loopback
            Ipv4Addr::new(169, 254, 169, 254),// cloud IMDS
            Ipv4Addr::new(224, 0, 0, 1),      // multicast
            Ipv4Addr::new(255, 255, 255, 255),// broadcast
            Ipv4Addr::new(0, 0, 0, 0),        // unspecified
            Ipv4Addr::new(10, 0, 0, 1),       // RFC 1918
            Ipv4Addr::new(172, 16, 1, 1),     // RFC 1918
            Ipv4Addr::new(192, 168, 1, 1),    // RFC 1918
        ] {
            let pkt = build_ipv4_packet(src_v4, dst, 17, b"drop");
            assert_eq!(
                verify_egress_packet(&pkt, src_v4, src_v6, pool_v4, pool_v6, false),
                Err(DataPlaneError::ForbiddenDestination),
                "IPv4 dst {dst} must be blocked"
            );
        }

        // Forbidden IPv6 destinations (peer in pool, loopback, link-local, multicast, unspecified, ULA, IPv4-mapped IMDS).
        for dst in [
            Ipv6Addr::new(0xfd70, 0, 0, 0, 0, 0, 0, 3),
            Ipv6Addr::LOCALHOST,
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::UNSPECIFIED,
            Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1),
            Ipv4Addr::new(169, 254, 169, 254).to_ipv6_mapped(),
        ] {
            let pkt = build_ipv6_packet(src_v6, dst, 17, b"drop6");
            assert_eq!(
                verify_egress_packet(&pkt, src_v4, src_v6, pool_v4, pool_v6, false),
                Err(DataPlaneError::ForbiddenDestination),
                "IPv6 dst {dst} must be blocked"
            );
        }

        // With allow_private_egress = true, external RFC 1918 is permitted, BUT VPN pool & IMDS remain blocked!
        let rfc1918 = build_ipv4_packet(src_v4, Ipv4Addr::new(192, 168, 10, 5), 17, b"corp");
        assert!(verify_egress_packet(&rfc1918, src_v4, src_v6, pool_v4, pool_v6, true).is_ok());
        let peer_in_pool = build_ipv4_packet(src_v4, Ipv4Addr::new(10, 66, 0, 3), 17, b"peer");
        assert_eq!(
            verify_egress_packet(&peer_in_pool, src_v4, src_v6, pool_v4, pool_v6, true),
            Err(DataPlaneError::ForbiddenDestination)
        );

        // AUDIT-FIX-5: Extended cloud IMDS, CGNAT, NAT64, 6to4, Teredo, SIIT, legacy ::/96, & host IPs.
        for dst in [
            Ipv4Addr::new(100, 64, 0, 1),     // RFC 6598 CGNAT
            Ipv4Addr::new(100, 100, 100, 200),// Alibaba Cloud IMDS
            Ipv4Addr::new(192, 0, 0, 1),      // IANA special
            Ipv4Addr::new(198, 18, 0, 1),     // RFC 2544 benchmarking
            Ipv4Addr::new(240, 0, 0, 1),      // Class E reserved
        ] {
            let pkt = build_ipv4_packet(src_v4, dst, 17, b"drop");
            assert_eq!(
                verify_egress_packet(&pkt, src_v4, src_v6, pool_v4, pool_v6, false),
                Err(DataPlaneError::ForbiddenDestination),
                "IPv4 dst {dst} must be blocked"
            );
        }
        // Alibaba IMDS & AWS IPv6 IMDS stay blocked EVEN when allow_private_egress == true!
        let ali_imds = build_ipv4_packet(src_v4, Ipv4Addr::new(100, 100, 100, 200), 17, b"imds");
        assert_eq!(
            verify_egress_packet(&ali_imds, src_v4, src_v6, pool_v4, pool_v6, true),
            Err(DataPlaneError::ForbiddenDestination)
        );
        for dst6 in [
            Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254), // AWS IPv6 IMDS
            Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0x0a42, 0x0002), // NAT64 64:ff9b::/96
            Ipv6Addr::new(0x0064, 0xff9b, 1, 0, 0, 0, 0x7f00, 0x0001), // NAT64 local 64:ff9b:1::/48
            Ipv6Addr::new(0x2002, 0x7f00, 0x0001, 0, 0, 0, 0, 1),      // 6to4
            Ipv6Addr::new(0x2001, 0x0000, 0x4136, 0xe378, 0, 0, 0, 1), // Teredo
            Ipv6Addr::new(0, 0, 0, 0, 0xffff, 0, 0x0a42, 0x0002),      // SIIT ::ffff:0:0:0/96
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0x0a42, 0x0002),           // legacy IPv4-compat ::/96
        ] {
            let pkt6 = build_ipv6_packet(src_v6, dst6, 17, b"drop6");
            assert_eq!(
                verify_egress_packet(&pkt6, src_v4, src_v6, pool_v4, pool_v6, true),
                Err(DataPlaneError::ForbiddenDestination),
                "IPv6 dst {dst6} must be blocked even with allow_private_egress=true"
            );
        }

        // Server own public listener IP must be blocked via blocked_host_ips!
        let srv_pub = Ipv4Addr::new(203, 0, 113, 10);
        let to_srv = build_ipv4_packet(src_v4, srv_pub, 17, b"self-loop");
        assert_eq!(
            verify_egress_packet_with_host_ips(
                &to_srv,
                src_v4,
                src_v6,
                pool_v4,
                pool_v6,
                false,
                &[IpAddr::V4(srv_pub)],
            ),
            Err(DataPlaneError::ForbiddenDestination)
        );

        // Outer peer address validation blocks TUN pool, port 0, listener addr, and host public IP.
        let listen_udp: SocketAddr = "127.0.0.1:51820".parse().unwrap();
        assert!(is_valid_outer_peer_addr(
            "127.0.0.1:45000".parse().unwrap(),
            Some(pool_v4),
            Some(pool_v6),
            &[listen_udp],
            &[IpAddr::V4(srv_pub)],
        ));
        assert!(!is_valid_outer_peer_addr(
            listen_udp,
            Some(pool_v4),
            Some(pool_v6),
            &[listen_udp],
            &[IpAddr::V4(srv_pub)],
        ));
        assert!(!is_valid_outer_peer_addr(
            "10.66.0.2:51820".parse().unwrap(),
            Some(pool_v4),
            Some(pool_v6),
            &[listen_udp],
            &[IpAddr::V4(srv_pub)],
        ));
        assert!(!is_valid_outer_peer_addr(
            "203.0.113.10:55555".parse().unwrap(),
            Some(pool_v4),
            Some(pool_v6),
            &[listen_udp],
            &[IpAddr::V4(srv_pub)],
        ));
        assert!(!is_valid_outer_peer_addr(
            "198.51.100.10:0".parse().unwrap(),
            Some(pool_v4),
            Some(pool_v6),
            &[listen_udp],
            &[IpAddr::V4(srv_pub)],
        ));

        // DOS-06: Wildcard listener (`0.0.0.0:51820` / `[::]:443`) blocks loopback on the exact
        // listener port AND blocks detected/configured host IPs on any port, while still allowing
        // loopback clients on distinct ephemeral ports.
        let wild_v4: SocketAddr = "0.0.0.0:51820".parse().unwrap();
        let wild_v6: SocketAddr = "[::]:443".parse().unwrap();
        assert!(!is_valid_outer_peer_addr(
            "127.0.0.1:51820".parse().unwrap(),
            Some(pool_v4),
            Some(pool_v6),
            &[wild_v4, wild_v6],
            &[IpAddr::V4(srv_pub)],
        ));
        assert!(!is_valid_outer_peer_addr(
            "[::1]:443".parse().unwrap(),
            Some(pool_v4),
            Some(pool_v6),
            &[wild_v4, wild_v6],
            &[IpAddr::V4(srv_pub)],
        ));
        assert!(!is_valid_outer_peer_addr(
            "203.0.113.10:51820".parse().unwrap(),
            Some(pool_v4),
            Some(pool_v6),
            &[wild_v4, wild_v6],
            &[IpAddr::V4(srv_pub)],
        ));
        assert!(is_valid_outer_peer_addr(
            "127.0.0.1:45123".parse().unwrap(),
            Some(pool_v4),
            Some(pool_v6),
            &[wild_v4, wild_v6],
            &[IpAddr::V4(srv_pub)],
        ));
        for detected in detect_local_host_ips() {
            assert!(!detected.is_unspecified());
            assert!(!detected.is_loopback());
        }
    }

    fn build_tcp_syn_segment(src_port: u16, dst_port: u16, mss: u16, odd_nop_shift: bool) -> Vec<u8> {
        let mut opts = Vec::new();
        if odd_nop_shift {
            opts.push(0x01); // 1-byte NOP shifts MSS value to odd offset 23!
            opts.extend_from_slice(&[0x02, 0x04]);
            opts.extend_from_slice(&mss.to_be_bytes());
            opts.extend_from_slice(&[0x01, 0x01, 0x00]); // pad to 8B multiple
        } else {
            opts.extend_from_slice(&[0x02, 0x04]); // aligned MSS at even offset 22
            opts.extend_from_slice(&mss.to_be_bytes());
        }
        let data_off_words = ((20 + opts.len()) / 4) as u8;
        let mut tcp = Vec::with_capacity(20 + opts.len());
        tcp.extend_from_slice(&src_port.to_be_bytes());
        tcp.extend_from_slice(&dst_port.to_be_bytes());
        tcp.extend_from_slice(&0x1122_3344u32.to_be_bytes()); // seq
        tcp.extend_from_slice(&0u32.to_be_bytes()); // ack
        tcp.push(data_off_words << 4);
        tcp.push(0x02); // SYN
        tcp.extend_from_slice(&64_240u16.to_be_bytes()); // window
        tcp.extend_from_slice(&[0x00, 0x00]); // checksum placeholder
        tcp.extend_from_slice(&[0x00, 0x00]); // urgent
        tcp.extend_from_slice(&opts);
        tcp
    }

    #[test]
    fn esik3_tcp_mss_clamping_even_and_odd_offsets_ipv4_ipv6_and_icmp_ptb() {
        let src4 = Ipv4Addr::new(10, 66, 0, 2);
        let dst4 = Ipv4Addr::new(1, 1, 1, 1);
        let src6 = Ipv6Addr::new(0xfd70, 0, 0, 0, 0, 0, 0, 2);
        let dst6 = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);

        // Verify shell-aware effective inner MTU budget fits 1,280 B IPv6/CGNAT link!
        assert_eq!(effective_inner_mtu_for_shell(1_280, 1_280, ShellId::RawUdp), 1_197);
        assert_eq!(effective_inner_mtu_for_shell(1_280, 1_280, ShellId::QuicV1Mask), 1_178);
        assert_eq!(effective_inner_mtu_for_shell(1_280, 1_280, ShellId::Tls13Decoy), 1_150);
        assert_eq!(effective_inner_mtu_for_shell(1_280, 1_280, ShellId::WssCdn), 1_143);

        for odd_shift in [false, true] {
            for shell in [
                ShellId::RawUdp,
                ShellId::QuicV1Mask,
                ShellId::Tls13Decoy,
                ShellId::WssCdn,
            ] {
                // 1. IPv4 TCP SYN with oversized MSS = 1460 -> clamped & RFC 1624 checksum bit-exact!
                let mut tcp4 = build_tcp_syn_segment(51234, 443, 1_460, odd_shift);
                let mut pseudo4 = [0u8; 12];
                pseudo4[0..4].copy_from_slice(&src4.octets());
                pseudo4[4..8].copy_from_slice(&dst4.octets());
                pseudo4[9] = 6;
                pseudo4[10..12].copy_from_slice(&(tcp4.len() as u16).to_be_bytes());
                let c4 = internet_checksum(&[&pseudo4, &tcp4]);
                tcp4[16..18].copy_from_slice(&c4.to_be_bytes());

                let mut ipv4_pkt = build_ipv4_packet(src4, dst4, 6, &tcp4);
                let eff = effective_inner_mtu_for_shell(1_280, 1_280, shell);
                let clamped4 = clamp_tcp_mss_for_shell(&mut ipv4_pkt, 1_280, shell)
                    .expect("oversized IPv4 SYN MSS must be clamped");
                assert_eq!(clamped4, eff - 40);
                // Recompute full TCP checksum from scratch over `[pseudo4, ipv4_pkt[20..]]`: MUST verify (0)!
                assert_eq!(
                    internet_checksum(&[&pseudo4, &ipv4_pkt[20..]]),
                    0,
                    "IPv4 TCP checksum corrupted after MSS clamp (odd={odd_shift}, shell={shell:?})"
                );

                // 2. IPv6 TCP SYN with Hop-by-Hop 8B extension header (next_hdr = 0 -> 6) & MSS = 1440!
                let mut tcp6 = build_tcp_syn_segment(51235, 443, 1_440, odd_shift);
                let mut pseudo6 = [0u8; 40];
                pseudo6[0..16].copy_from_slice(&src6.octets());
                pseudo6[16..32].copy_from_slice(&dst6.octets());
                pseudo6[32..36].copy_from_slice(&(tcp6.len() as u32).to_be_bytes());
                pseudo6[39] = 6;
                let c6 = internet_checksum(&[&pseudo6, &tcp6]);
                tcp6[16..18].copy_from_slice(&c6.to_be_bytes());

                let mut ext_plus_tcp = vec![6u8, 0, 0, 0, 0, 0, 0, 0]; // 8B Hop-by-Hop -> TCP(6)
                ext_plus_tcp.extend_from_slice(&tcp6);
                let mut ipv6_pkt = build_ipv6_packet(src6, dst6, 0, &ext_plus_tcp);
                let clamped6 = clamp_tcp_mss_for_shell(&mut ipv6_pkt, 1_280, shell)
                    .expect("oversized IPv6 SYN MSS with ext header must be clamped");
                assert_eq!(clamped6, eff - 40 - 8 - 20);
                assert_eq!(
                    internet_checksum(&[&pseudo6, &ipv6_pkt[48..]]),
                    0,
                    "IPv6 TCP checksum corrupted after MSS clamp (odd={odd_shift}, shell={shell:?})"
                );
            }
        }

        // 3. ICMPv4 Fragmentation Needed & ICMPv6 Packet Too Big generation + valid checksums.
        let big_v4 = build_ipv4_packet(src4, dst4, 17, &[0xAAu8; 1_220]);
        let icmp4_pkt = build_icmp_packet_too_big(
            &big_v4,
            Ipv4Addr::new(10, 66, 0, 1),
            Ipv6Addr::new(0xfd70, 0, 0, 0, 0, 0, 0, 1),
            1_178,
        )
        .expect("ICMPv4 PTB");
        assert_eq!(internet_checksum(&[&icmp4_pkt[..20]]), 0);
        assert_eq!(internet_checksum(&[&icmp4_pkt[20..]]), 0);
        assert_eq!(&icmp4_pkt[20..22], &[3, 4]);
        assert_eq!(u16::from_be_bytes([icmp4_pkt[26], icmp4_pkt[27]]), 1_178);

        let big_v6 = build_ipv6_packet(src6, dst6, 17, &[0xBBu8; 1_200]);
        let gw6 = Ipv6Addr::new(0xfd70, 0, 0, 0, 0, 0, 0, 1);
        let icmp6_pkt = build_icmp_packet_too_big(
            &big_v6,
            Ipv4Addr::new(10, 66, 0, 1),
            gw6,
            1_178,
        )
        .expect("ICMPv6 PTB");
        assert_eq!(icmp6_pkt.len(), 1_280);
        assert_eq!(&icmp6_pkt[40..42], &[2, 0]);
        assert_eq!(
            u32::from_be_bytes([
                icmp6_pkt[44],
                icmp6_pkt[45],
                icmp6_pkt[46],
                icmp6_pkt[47]
            ]),
            1_178
        );
    }

    #[test]
    fn esik3_codel_head_drop_queue_evicts_oldest_on_overflow_and_bounds_sojourn() {
        let q = TcpDownlinkQueue::new(4, 16_384);
        let t0 = Instant::now();

        // 1. Capacity overflow MUST Head-Drop oldest packets (1, 2) and keep freshest (3, 4, 5, 6)!
        for seq in 1u8..=6 {
            let drops = q.enqueue_at(vec![seq; 200], t0 + Duration::from_millis(u64::from(seq)));
            if seq <= 4 {
                assert_eq!(drops, 0);
            } else {
                assert_eq!(drops, 1);
            }
        }
        assert_eq!(q.len(), 4);
        let (first, d0) = q.try_pop_at(t0 + Duration::from_millis(10));
        assert_eq!(d0, 0);
        assert_eq!(first.unwrap()[0], 3, "oldest packets 1 & 2 must be head-dropped, delivering 3");

        // 2. Hard staleness (> 250 ms) sweep drops stale head packets when fresh packets wait behind:
        let q2 = TcpDownlinkQueue::new(16, 65_536);
        q2.enqueue_at(vec![0xAA; 600], t0);
        q2.enqueue_at(vec![0xBB; 600], t0 + Duration::from_millis(10));
        q2.enqueue_at(vec![0xCC; 600], t0 + Duration::from_millis(290));
        let (fresh, stale_drops) = q2.try_pop_at(t0 + Duration::from_millis(300));
        assert_eq!(stale_drops, 2, "both >250ms stale packets must be dropped at head");
        assert_eq!(fresh.unwrap()[0], 0xCC);

        // 3. RFC 8289 CoDel standing-queue drop activates after 100ms interval of >20ms sojourn:
        let q3 = TcpDownlinkQueue::new(32, 65_536);
        // First packet with 35ms sojourn starts the 100ms CoDel observation timer without dropping:
        q3.enqueue_at(vec![1; 900], t0);
        q3.enqueue_at(vec![2; 900], t0 + Duration::from_millis(5));
        q3.enqueue_at(vec![3; 900], t0 + Duration::from_millis(10));
        let (p1, cd1) = q3.try_pop_at(t0 + Duration::from_millis(35));
        assert_eq!(cd1, 0, "transient burst before 100ms CoDel interval must not drop");
        assert_eq!(p1.unwrap()[0], 1);

        // After 100ms of continuous >20ms standing queue (`t0 + 145ms`), CoDel drops head packet #2
        // and immediately delivers fresher packet #3!
        q3.enqueue_at(vec![4; 900], t0 + Duration::from_millis(120));
        let (p_after_codel, cd2) = q3.try_pop_at(t0 + Duration::from_millis(145));
        assert_eq!(cd2, 1, "persistent >20ms standing queue past 100ms must trigger CoDel head drop");
        assert_eq!(p_after_codel.unwrap()[0], 3);
    }
}
