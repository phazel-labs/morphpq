// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-MorphPQ-Commercial

//! Async MorphPQ v1.0 client supporting Shells 0/1/2/3, Adaptive Escalation (0 -> 1 -> 2),
//! Anti-AI Padding Profiles (`Gaming`/`Balanced`/`MaxPrivacy`), Blind-Token & Direct-PSK auth,
//! live UDP roaming, and ping/echo tunnel tests.

use crate::cli::ClientShellSelection;
use crate::keygen::PskSecret;
use crate::relay::{
    decode_relay_capsule, encode_relay_capsule_ex, recommended_multihop_inner_mtu,
};
use crate::session::{current_sid_clock, StreamRatchetState};
use morphpq_auth::BlindToken;
use morphpq_core::{
    clamp_l3_tcp_mss_in_place, fragment_handshake_with_rng, AuthPayload, BurstShaper,
    ClientHandshake, ClientPqRekey, ClientPqResumption, ClientResumptionGrant,
    ClientTicketGrantAssembler, PaddingProfile, ReplayWindow, ServerMeta, ServerPublicBundle,
    ShaperConfig, ShaperMode, AUTH_MODE_DIRECT_PSK_MUTUAL, AUTH_MODE_VOPRF, AUTH_MODE_VOPRF_BOUND,
    CLIENT_FRAG_COUNT, CLIENT_HELLO_LEN, FRAME_FLAG_CHAFF, FRAME_FLAG_KEEPALIVE,
    FRAME_FLAG_PATH_CHALLENGE, FRAME_FLAG_PATH_RESPONSE, FRAME_FLAG_PQ_REKEY, FRAME_FLAG_RELAY,
    PATH_TOKEN_LEN, PQ_RESUME_RESP_LEN, PQ_TICKET_FRAME_LEN, PQ_TICKET_GRANT_MAGIC,
    PQ_TICKET_REQUEST_MAGIC, WIRE_CLIENT_FRAG,
};
use morphpq_wire::{
    connect_shell2_with_obfs, connect_wss_client_with_policy, decrypt_cookie_reply_with_obfs,
    H3MasqueDatagramCodec, ObfsKey, QuicV1Mask, RawUdpShell, ReassemblyRing, ShellId,
    Tls13FrameStream, WssFrameStream, WssTransportStream, COOKIE_REPLY_LEN,
    H3_MASQUE_DEFAULT_QSID, MSG_COOKIE_REPLY,
};
use rand_core::{OsRng, RngCore};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::{TcpStream, UdpSocket};

/// Initial UDP handshake fragment retransmission timeout (`250 ms`) for lossy cellular/Wi-Fi links.
pub const UDP_HANDSHAKE_INITIAL_RTO: Duration = Duration::from_millis(250);
/// Maximum UDP handshake fragment retransmission interval (`750 ms`).
pub const UDP_HANDSHAKE_MAX_RTO: Duration = Duration::from_millis(750);

#[derive(Clone)]
pub enum ClientAuth {
    DirectPsk(PskSecret),
    BlindToken { epoch_id: u32, token: BlindToken },
    BoundBlindToken { epoch_id: u32, token: BlindToken },
}

#[derive(Clone)]
pub struct ClientConfig {
    pub server_udp: Option<SocketAddr>,
    pub server_tcp: Option<SocketAddr>,
    pub server_wss: Option<SocketAddr>,
    pub server_bundle: ServerPublicBundle,
    pub obfs_key: Option<ObfsKey>,
    pub auth: ClientAuth,
    pub shell: ClientShellSelection,
    pub profile: PaddingProfile,
    pub timeout: Duration,
    pub sni_host: String,
    pub wss_path: String,
}

enum TransportStream {
    Udp {
        socket: UdpSocket,
        server_addr: SocketAddr,
        shell: ShellId,
        quic_mask: QuicV1Mask,
    },
    TcpShell2(Tls13FrameStream<TcpStream>),
    TcpShell3(WssFrameStream<WssTransportStream>),
    MultiHopRelay {
        outer: Box<MorphClientSession>,
        exit_addr: SocketAddr,
        inner_shell: ShellId,
        inner_quic_mask: QuicV1Mask,
    },
}

/// Active authenticated MorphPQ client tunnel session.
pub struct MorphClientSession {
    transport: TransportStream,
    ratchet: StreamRatchetState,
    server_meta: ServerMeta,
    active_shell: ShellId,
    profile: PaddingProfile,
    tx_counter: u64,
    rx_replay: ReplayWindow,
    timeout: Duration,
    handshake_duration: Duration,
    shaper: BurstShaper,
    shaper_anchor: Instant,
    chaff_tx_count: u64,
    chaff_rx_count: u64,
    next_pq_rekey_id: u32,
    pending_rx_packets: VecDeque<Vec<u8>>,
    ticket_assembler: ClientTicketGrantAssembler,
    latest_resumption_grant: Option<ClientResumptionGrant>,
}

impl MorphClientSession {
    /// Connect using the requested shell or Adaptive Escalation (`Shell 0 -> 1 -> 2 -> 3`)
    /// with default browser-parity CDN-compatible Shell 3 TLS 1.3 verification.
    pub async fn connect(cfg: &ClientConfig) -> Result<Self, String> {
        Self::connect_with_strict_zero_rsa(cfg, false).await
    }

    /// Connect using an explicit Shell 3 TLS 1.3 verification policy (`strict_zero_rsa_tls`).
    pub async fn connect_with_strict_zero_rsa(
        cfg: &ClientConfig,
        strict_zero_rsa_tls: bool,
    ) -> Result<Self, String> {
        match cfg.shell {
            ClientShellSelection::Shell0RawUdp => {
                let addr = cfg
                    .server_udp
                    .ok_or_else(|| "Shell 0 requires --server-udp".to_string())?;
                connect_udp_shell(cfg, addr, ShellId::RawUdp).await
            }
            ClientShellSelection::Shell1QuicV1 => {
                let addr = cfg
                    .server_udp
                    .ok_or_else(|| "Shell 1 requires --server-udp".to_string())?;
                connect_udp_shell(cfg, addr, ShellId::QuicV1Mask).await
            }
            ClientShellSelection::Shell4H3Masque => {
                let addr = cfg
                    .server_udp
                    .ok_or_else(|| "Shell 4 requires --server-udp".to_string())?;
                connect_udp_shell(cfg, addr, ShellId::H3Masque).await
            }
            ClientShellSelection::Shell2Tls13Decoy => {
                let addr = cfg
                    .server_tcp
                    .ok_or_else(|| "Shell 2 requires --server-tcp".to_string())?;
                connect_tcp_shell2(cfg, addr).await
            }
            ClientShellSelection::Shell3WssCdn => {
                let addr = cfg
                    .server_wss
                    .or(cfg.server_tcp)
                    .ok_or_else(|| "Shell 3 requires --server-tcp".to_string())?;
                connect_tcp_shell3(cfg, addr, strict_zero_rsa_tls).await
            }
            ClientShellSelection::AdaptiveAuto => {
                let mut errors = Vec::new();
                if let Some(udp_addr) = cfg.server_udp {
                    if cfg.obfs_key.is_none() {
                        match connect_udp_shell(cfg, udp_addr, ShellId::RawUdp).await {
                            Ok(s) => return Ok(s),
                            Err(e) => errors.push(format!("Shell 0 (RawUdp): {e}")),
                        }
                    }
                    match connect_udp_shell(cfg, udp_addr, ShellId::QuicV1Mask).await {
                        Ok(s) => return Ok(s),
                        Err(e) => errors.push(format!("Shell 1 (QuicV1Mask): {e}")),
                    }
                    match connect_udp_shell(cfg, udp_addr, ShellId::H3Masque).await {
                        Ok(s) => return Ok(s),
                        Err(e) => errors.push(format!("Shell 4 (H3Masque): {e}")),
                    }
                }
                if let Some(tcp_addr) = cfg.server_tcp {
                    match connect_tcp_shell2(cfg, tcp_addr).await {
                        Ok(s) => return Ok(s),
                        Err(e) => errors.push(format!("Shell 2 (Tls13Decoy): {e}")),
                    }
                }
                if let Some(wss_addr) = cfg.server_wss {
                    match connect_tcp_shell3(cfg, wss_addr, strict_zero_rsa_tls).await {
                        Ok(s) => return Ok(s),
                        Err(e) => errors.push(format!("Shell 3 (WssCdn): {e}")),
                    }
                }
                Err(format!(
                    "Adaptive Escalation (Shell 0 -> 1 -> 4 -> 2 -> 3) failed: {}",
                    errors.join("; ")
                ))
            }
        }
    }

    /// Establish a zero-trust double-encapsulated `Client -> Entry -> Exit` post-quantum tunnel (`Faz C.2`).
    ///
    /// - `entry_cfg` authenticates the outer hop (`Shell 0/1/2/3` or `AdaptiveAuto`) using an
    ///   `Entry`-bound credential; `Entry` sees the client IP but never inner keys or L3 payloads.
    /// - `exit_cfg` authenticates the inner `X25519 + ML-KEM-1024` hop (`Shell 0/1`) over `MPR1`
    ///   capsules using a separate `Exit`-bound credential; `Exit` sees L3 egress but never the client IP.
    pub async fn connect_multihop(
        entry_cfg: &ClientConfig,
        exit_cfg: &ClientConfig,
    ) -> Result<Self, String> {
        let outer = Self::connect(entry_cfg).await?;
        connect_multihop_inner(outer, exit_cfg).await
    }

    /// Reconnect in `< 60 ms` (`1 + 1` single-datagram `1,212 B -> 120 B` post-quantum resumption, `Faz S`)
    /// using a previously provisioned one-time unlinkable [`ClientResumptionGrant`].
    pub async fn connect_with_resumption_grant(
        cfg: &ClientConfig,
        grant: ClientResumptionGrant,
    ) -> Result<Self, String> {
        let addr = cfg
            .server_udp
            .ok_or_else(|| "PQ-Resumption requires server_udp".to_string())?;
        let shell = match cfg.shell {
            ClientShellSelection::Shell0RawUdp => ShellId::RawUdp,
            ClientShellSelection::Shell1QuicV1 => ShellId::QuicV1Mask,
            ClientShellSelection::Shell4H3Masque => ShellId::H3Masque,
            ClientShellSelection::AdaptiveAuto => {
                if cfg.obfs_key.is_some() {
                    ShellId::QuicV1Mask
                } else {
                    ShellId::RawUdp
                }
            }
            _ => return Err("Single-datagram PQ-Resumption requires UDP Shell 0, 1, or 4".to_string()),
        };
        connect_udp_resumption_shell(cfg, addr, shell, grant).await
    }

    pub const fn is_multihop(&self) -> bool {
        matches!(self.transport, TransportStream::MultiHopRelay { .. })
    }

    pub fn outer_active_shell(&self) -> Option<ShellId> {
        match &self.transport {
            TransportStream::MultiHopRelay { outer, .. } => Some(outer.active_shell()),
            _ => None,
        }
    }

    pub fn set_outer_shaper_mode(&mut self, mode: ShaperMode) {
        if let TransportStream::MultiHopRelay { outer, .. } = &mut self.transport {
            outer.set_shaper_mode(mode);
        }
    }

    pub fn active_shell(&self) -> ShellId {
        self.active_shell
    }

    pub fn server_meta(&self) -> &ServerMeta {
        &self.server_meta
    }

    pub fn handshake_duration(&self) -> Duration {
        self.handshake_duration
    }

    pub fn ratchet_epoch(&self) -> u64 {
        self.ratchet.ratchet_epoch()
    }

    /// Trigger an immediate local symmetric PFS ratchet (`SPEC.md` §5.3) synced in-band on next TX.
    pub fn force_ratchet(&mut self) -> u64 {
        self.ratchet.force_ratchet(Instant::now())
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        match &self.transport {
            TransportStream::Udp { socket, .. } => socket.local_addr().ok(),
            TransportStream::MultiHopRelay { outer, .. } => outer.local_addr(),
            _ => None,
        }
    }

    /// Rebind the client's local UDP socket to a brand-new OS-assigned port mid-session to
    /// test/exercise zero-loss `Rotating Session ID` roaming (`SPEC.md` §5.4).
    pub async fn roam_udp(&mut self) -> Result<(SocketAddr, SocketAddr), String> {
        match &mut self.transport {
            TransportStream::Udp {
                socket,
                server_addr,
                quic_mask,
                ..
            } => {
                let old_addr = socket
                    .local_addr()
                    .map_err(|e| format!("local_addr failed: {e}"))?;
                let bind_ip = udp_bind_addr_for(*server_addr);
                let new_sock = UdpSocket::bind(bind_ip)
                    .await
                    .map_err(|e| format!("roam UDP bind failed: {e}"))?;
                let new_addr = new_sock
                    .local_addr()
                    .map_err(|e| format!("new local_addr failed: {e}"))?;
                // Rotate BOTH Shell 1 outer QUIC DCID AND inner symmetric ratchet (`sid_key` ->
                // `rotating_sid`) across network/IP roaming to prevent cross-IP DPI linkability (`P0-03`).
                quic_mask.rotate_connection_dcid();
                self.ratchet.force_ratchet(Instant::now());
                *socket = new_sock;
                // Immediately probe the new UDP path with an 8-byte PATH_CHALLENGE so the server
                // updates `peer_addr` and rotates `quic_s2c_dcid` without waiting for uplink data.
                let mut path_token = [0u8; PATH_TOKEN_LEN];
                OsRng.fill_bytes(&mut path_token);
                let _ = self
                    .send_packet_with_flags(FRAME_FLAG_PATH_CHALLENGE, &path_token)
                    .await;
                Ok((old_addr, new_addr))
            }
            TransportStream::MultiHopRelay { outer, .. } => Box::pin(outer.roam_udp()).await,
            _ => Err("roam_udp is only applicable to UDP sessions (Shell 0 / Shell 1)".to_string()),
        }
    }

    /// Dynamic Multi-Port Agility (`Faz S`): seamlessly migrate an active UDP tunnel's remote
    /// server endpoint (`server_addr -> new_server_addr`) + local 5-tuple + Shell 1 DCID + inner
    /// symmetric `rotating_sid` ratchet with zero tunnel teardown and zero handshake RTT.
    pub async fn hop_udp_endpoint(
        &mut self,
        new_server_addr: SocketAddr,
    ) -> Result<(SocketAddr, SocketAddr), String> {
        match &mut self.transport {
            TransportStream::Udp {
                socket,
                server_addr,
                quic_mask,
                ..            } => {
                let old_server = *server_addr;
                let bind_ip = udp_bind_addr_for(new_server_addr);
                let new_sock = UdpSocket::bind(bind_ip)
                    .await
                    .map_err(|e| format!("hop_udp_endpoint bind failed: {e}"))?;
                quic_mask.rotate_connection_dcid();
                self.ratchet.force_ratchet(Instant::now());
                *socket = new_sock;
                *server_addr = new_server_addr;
                let mut path_token = [0u8; PATH_TOKEN_LEN];
                OsRng.fill_bytes(&mut path_token);
                let _ = self
                    .send_packet_with_flags(FRAME_FLAG_PATH_CHALLENGE, &path_token)
                    .await;
                Ok((old_server, new_server_addr))
            }
            TransportStream::MultiHopRelay { outer, .. } => {
                Box::pin(outer.hop_udp_endpoint(new_server_addr)).await
            }
            _ => Err("hop_udp_endpoint requires a UDP session (Shell 0 / Shell 1)".to_string()),
        }
    }

    /// Encrypt and transmit `payload`, wait for the server's encrypted echo, authenticate,
    /// verify the 2048-bit `ReplayWindow`, and return `(echoed_bytes, rtt, tx_wire_len)`.
    pub async fn echo(&mut self, payload: &[u8]) -> Result<(Vec<u8>, Duration, usize), String> {
        let (sid_epoch, _) = current_sid_clock();
        let raw_pkt = self
            .ratchet
            .seal_outbound(
                &mut OsRng,
                &mut self.tx_counter,
                0,
                payload,
                self.profile,
                sid_epoch,
                Instant::now(),
            )
            .map_err(|e| format!("seal_transport_packet failed: {e:?}"))?;

        let started = Instant::now();
        let (tx_wire_len, decrypted) = match &mut self.transport {
            TransportStream::Udp {
                socket,
                server_addr,
                shell,
                quic_mask,
            } => {
                let wire = match shell {
                    ShellId::RawUdp => RawUdpShell::new()
                        .wrap(&raw_pkt)
                        .map_err(|e| format!("shell0 wrap failed: {e}"))?,
                    ShellId::QuicV1Mask => quic_mask
                        .wrap(&raw_pkt)
                        .map_err(|e| format!("shell1 wrap failed: {e}"))?,
                    ShellId::H3Masque => H3MasqueDatagramCodec::new(quic_mask.clone(), H3_MASQUE_DEFAULT_QSID)
                        .and_then(|c| c.wrap(&raw_pkt))
                        .map_err(|e| format!("shell4 masque wrap failed: {e}"))?,
                    _ => return Err("invalid UDP shell state".to_string()),
                };
                let wire_len = wire.len();
                socket
                    .send_to(&wire, *server_addr)
                    .await
                    .map_err(|e| format!("UDP send_to failed: {e}"))?;

                let deadline = tokio::time::Instant::now() + self.timeout;
                let mut buf = vec![0u8; 65_535];
                let decrypted = loop {
                    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if rem.is_zero() {
                        return Err("echo reply timed out".to_string());
                    }
                    let (rx_len, from) = tokio::time::timeout(rem, socket.recv_from(&mut buf))
                        .await
                        .map_err(|_| "echo reply timed out".to_string())?
                        .map_err(|e| format!("UDP recv_from failed: {e}"))?;
                    if from != *server_addr {
                        continue;
                    }
                    // DOS-07: Treat invalid/forged UDP datagrams as SilentDrop (`continue`),
                    // never aborting the receive loop on an off-path spoofed packet.
                    let rx_dgram = &buf[..rx_len];
                    let unwrapped = match shell {
                        ShellId::RawUdp => match RawUdpShell::new().unwrap(rx_dgram) {
                            Ok(s) => s.to_vec(),
                            Err(_) => continue,
                        },
                        ShellId::QuicV1Mask => match quic_mask.unwrap_client(rx_dgram) {
                            Ok((_dcid, frame)) => frame,
                            Err(_) => continue,
                        },
                        ShellId::H3Masque => {
                            let Ok(codec) = H3MasqueDatagramCodec::new(quic_mask.clone(), H3_MASQUE_DEFAULT_QSID) else { continue; };
                            match codec.unwrap_client(rx_dgram) {
                                Ok((_dcid, frame)) => frame,
                                Err(_) => continue,
                            }
                        }
                        _ => return Err("invalid UDP shell state".to_string()),
                    };
                    let (rx_epoch, secs_into_epoch) = current_sid_clock();
                    let Ok((_rx_ctr, flags, pt, _ratcheted)) = self.ratchet.open_inbound(
                        &mut self.rx_replay,
                        &unwrapped,
                        rx_epoch,
                        secs_into_epoch,
                        Instant::now(),
                    ) else {
                        continue;
                    };
                    if (flags & FRAME_FLAG_PATH_CHALLENGE) != 0 && pt.len() == PATH_TOKEN_LEN {
                        if let Ok(resp_raw) = self.ratchet.seal_outbound(
                            &mut OsRng,
                            &mut self.tx_counter,
                            FRAME_FLAG_PATH_RESPONSE,
                            &pt,
                            self.profile,
                            rx_epoch,
                            Instant::now(),
                        ) {
                            let resp_wire = match shell {
                                ShellId::RawUdp => RawUdpShell::new().wrap(&resp_raw).ok(),
                                ShellId::QuicV1Mask => quic_mask.wrap(&resp_raw).ok(),
                                ShellId::H3Masque => H3MasqueDatagramCodec::new(quic_mask.clone(), H3_MASQUE_DEFAULT_QSID)
                                    .and_then(|c| c.wrap(&resp_raw))
                                    .ok(),
                                _ => None,
                            };
                            if let Some(w) = resp_wire {
                                let _ = socket.send_to(&w, *server_addr).await;
                            }
                        }
                        continue;
                    }
                    if (flags & FRAME_FLAG_CHAFF) != 0 {
                        self.chaff_rx_count = self.chaff_rx_count.saturating_add(1);
                        continue;
                    }
                    if (flags & FRAME_FLAG_KEEPALIVE) != 0
                        && pt.len() == PQ_TICKET_FRAME_LEN
                        && pt.starts_with(&PQ_TICKET_GRANT_MAGIC)
                    {
                        if let Ok(Some(g)) = self.ticket_assembler.ingest_frame(&pt) {
                            self.latest_resumption_grant = Some(g);
                        }
                        continue;
                    }
                    if ((flags & FRAME_FLAG_KEEPALIVE) != 0 && pt.is_empty())
                        || ((flags & FRAME_FLAG_PATH_RESPONSE) != 0 && pt.len() == PATH_TOKEN_LEN)
                    {
                        continue;
                    }
                    break pt;
                };
                (wire_len, decrypted)
            }
            TransportStream::TcpShell2(stream) => {
                let wire_len = stream
                    .write_frame_counted(&raw_pkt)
                    .await
                    .map_err(|e| format!("shell2 write_frame failed: {e}"))?;
                let deadline = Instant::now() + self.timeout;
                let pt = loop {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return Err("shell2 echo timed out".to_string());
                    }
                    let rx = tokio::time::timeout(rem, stream.read_frame())
                        .await
                        .map_err(|_| "shell2 echo timed out".to_string())?
                        .map_err(|e| format!("shell2 read_frame failed: {e}"))?;
                    let (rx_epoch, secs_into_epoch) = current_sid_clock();
                    let (_rx_ctr, flags, pt, _ratcheted) = self
                        .ratchet
                        .open_inbound(
                            &mut self.rx_replay,
                            &rx,
                            rx_epoch,
                            secs_into_epoch,
                            Instant::now(),
                        )
                        .map_err(|e| format!("open_transport_packet failed: {e:?}"))?;
                    if (flags & FRAME_FLAG_PATH_CHALLENGE) != 0 && pt.len() == PATH_TOKEN_LEN {
                        if let Ok(resp_raw) = self.ratchet.seal_outbound(
                            &mut OsRng,
                            &mut self.tx_counter,
                            FRAME_FLAG_PATH_RESPONSE,
                            &pt,
                            self.profile,
                            rx_epoch,
                            Instant::now(),
                        ) {
                            let _ = stream.write_frame(&resp_raw).await;
                        }
                        continue;
                    }
                    if (flags & FRAME_FLAG_CHAFF) != 0 {
                        self.chaff_rx_count = self.chaff_rx_count.saturating_add(1);
                        continue;
                    }
                    if ((flags & FRAME_FLAG_KEEPALIVE) != 0 && pt.is_empty())
                        || ((flags & FRAME_FLAG_PATH_RESPONSE) != 0 && pt.len() == PATH_TOKEN_LEN)
                    {
                        continue;
                    }
                    break pt;
                };
                (wire_len, pt)
            }
            TransportStream::TcpShell3(stream) => {
                let wire_len = raw_pkt.len();
                stream
                    .write_frame(&raw_pkt)
                    .await
                    .map_err(|e| format!("shell3 write_frame failed: {e}"))?;
                let deadline = Instant::now() + self.timeout;
                let pt = loop {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return Err("shell3 echo timed out".to_string());
                    }
                    let rx = tokio::time::timeout(rem, stream.read_frame())
                        .await
                        .map_err(|_| "shell3 echo timed out".to_string())?
                        .map_err(|e| format!("shell3 read_frame failed: {e}"))?;
                    let (rx_epoch, secs_into_epoch) = current_sid_clock();
                    let (_rx_ctr, flags, pt, _ratcheted) = self
                        .ratchet
                        .open_inbound(
                            &mut self.rx_replay,
                            &rx,
                            rx_epoch,
                            secs_into_epoch,
                            Instant::now(),
                        )
                        .map_err(|e| format!("open_transport_packet failed: {e:?}"))?;
                    if (flags & FRAME_FLAG_PATH_CHALLENGE) != 0 && pt.len() == PATH_TOKEN_LEN {
                        if let Ok(resp_raw) = self.ratchet.seal_outbound(
                            &mut OsRng,
                            &mut self.tx_counter,
                            FRAME_FLAG_PATH_RESPONSE,
                            &pt,
                            self.profile,
                            rx_epoch,
                            Instant::now(),
                        ) {
                            let _ = stream.write_frame(&resp_raw).await;
                        }
                        continue;
                    }
                    if (flags & FRAME_FLAG_CHAFF) != 0 {
                        self.chaff_rx_count = self.chaff_rx_count.saturating_add(1);
                        continue;
                    }
                    if ((flags & FRAME_FLAG_KEEPALIVE) != 0 && pt.is_empty())
                        || ((flags & FRAME_FLAG_PATH_RESPONSE) != 0 && pt.len() == PATH_TOKEN_LEN)
                    {
                        continue;
                    }
                    break pt;
                };
                (wire_len, pt)
            }
            TransportStream::MultiHopRelay { .. } => {
                let wire_len = self.transmit_raw_frame(&raw_pkt).await?;
                let pt = self.recv_packet().await?;
                (wire_len, pt)
            }
        };

        let rtt = started.elapsed();

        if decrypted != payload {
            return Err(format!(
                "echo payload mismatch: sent {} bytes, received {} bytes",
                payload.len(),
                decrypted.len()
            ));
        }

        Ok((decrypted, rtt, tx_wire_len))
    }

    pub fn set_shaper_mode(&mut self, mode: ShaperMode) {
        let now_us = self.shaper_anchor.elapsed().as_micros() as u64;
        self.shaper.set_mode(mode, now_us);
    }

    pub const fn chaff_tx_count(&self) -> u64 {
        self.chaff_tx_count
    }

    pub const fn chaff_rx_count(&self) -> u64 {
        self.chaff_rx_count
    }

    /// Compute the effective inner L3 MTU when operating over a double-encapsulated Multi-Hop relay (`CAT-10`).
    pub fn effective_multihop_inner_mtu(&self) -> Option<u16> {
        match &self.transport {
            TransportStream::MultiHopRelay {
                outer,
                exit_addr,
                inner_shell,
                ..
            } => Some(recommended_multihop_inner_mtu(
                outer.active_shell(),
                *inner_shell,
                exit_addr.is_ipv6(),
            )),
            _ => None,
        }
    }

    /// Transmit an authenticated `FRAME_FLAG_RELAY` capsule over an outer `Client -> Entry` tunnel (`CAT-04`).
    pub async fn send_relay_capsule(&mut self, capsule: &[u8]) -> Result<usize, String> {
        let wire_len = self
            .send_packet_with_flags(FRAME_FLAG_RELAY, capsule)
            .await?;
        if self.shaper.mode() != ShaperMode::Off {
            let now_us = self.shaper_anchor.elapsed().as_micros() as u64;
            let imm = self.shaper.on_real_tx(capsule.len(), now_us, false);
            for &tlen in imm
                .target_inner_lens
                .iter()
                .take(usize::from(imm.count).min(2))
            {
                let _ = self.send_chaff(usize::from(tlen)).await;
            }
            let _ = self.flush_due_chaff().await;
        }
        Ok(wire_len)
    }

    /// Emit a hop-local `MPR2` `RELAY_CELL_FLAG_COVER` isochronous cell absorbed at `Entry` (`0` egress to `Exit`, `CAT-10`).
    pub async fn send_multihop_hop_cover(&mut self) -> Result<usize, String> {
        match &mut self.transport {
            TransportStream::MultiHopRelay {
                outer, exit_addr, ..
            } => {
                let cov = encode_relay_capsule_ex(*exit_addr, &[], true, true)
                    .map_err(|e| format!("encode hop-cover cell failed: {e}"))?;
                Box::pin(outer.send_relay_capsule(&cov)).await
            }
            _ => Err("send_multihop_hop_cover requires a MultiHopRelay session".to_string()),
        }
    }

    /// Encrypt and transmit one raw L3 packet (IPv4 or IPv6) plus any immediate/due DAITA cover frames.
    /// Automatically clamps inner TCP `SYN`/`SYN-ACK` MSS when operating inside a double-capsule Multi-Hop tunnel (`CAT-10`).
    pub async fn send_packet(&mut self, payload: &[u8]) -> Result<usize, String> {
        let mut clamped_buf: Option<Vec<u8>> = None;
        if let Some(mh_mtu) = self.effective_multihop_inner_mtu() {
            if payload.len() >= 40 {
                let mut copy = payload.to_vec();
                if clamp_l3_tcp_mss_in_place(&mut copy, mh_mtu).is_some() {
                    clamped_buf = Some(copy);
                }
            }
        }
        let eff_payload = clamped_buf.as_deref().unwrap_or(payload);
        let wire_len = self.send_packet_with_flags(0, eff_payload).await?;
        if self.shaper.mode() != ShaperMode::Off {
            let now_us = self.shaper_anchor.elapsed().as_micros() as u64;
            let imm = self.shaper.on_real_tx(payload.len(), now_us, false);
            for &tlen in imm
                .target_inner_lens
                .iter()
                .take(usize::from(imm.count).min(2))
            {
                let _ = self.send_chaff(usize::from(tlen)).await;
            }
            let _ = self.flush_due_chaff().await;
        }
        Ok(wire_len)
    }

    /// Transmit an authenticated variable-length DAITA cover frame (`FRAME_FLAG_CHAFF = 0x40`, `Faz B`).
    pub async fn send_chaff(&mut self, target_inner_len: usize) -> Result<usize, String> {
        let (sid_epoch, _) = current_sid_clock();
        let raw_pkt = self
            .ratchet
            .seal_outbound_chaff(
                &mut self.tx_counter,
                target_inner_len,
                sid_epoch,
                Instant::now(),
            )
            .map_err(|e| format!("seal_outbound_chaff failed: {e:?}"))?;
        let n = self.transmit_raw_frame(&raw_pkt).await?;
        self.chaff_tx_count = self.chaff_tx_count.saturating_add(1);
        Ok(n)
    }

    /// Emit any scheduled burst-tail or idle micro-burst DAITA cover frame whose timer has elapsed.
    pub async fn flush_due_chaff(&mut self) -> Result<usize, String> {
        if self.shaper.mode() == ShaperMode::Off {
            return Ok(0);
        }
        let now_us = self.shaper_anchor.elapsed().as_micros() as u64;
        if let Some(tlen) = self.shaper.poll_due(now_us, false) {
            self.send_chaff(usize::from(tlen)).await
        } else {
            Ok(0)
        }
    }

    /// Transmit an authenticated empty keepalive frame (`FRAME_FLAG_KEEPALIVE = 0x08`).
    pub async fn send_keepalive(&mut self) -> Result<usize, String> {
        self.send_packet_with_flags(FRAME_FLAG_KEEPALIVE, &[]).await
    }

    async fn send_packet_with_flags(&mut self, base_flags: u8, payload: &[u8]) -> Result<usize, String> {
        let (sid_epoch, _) = current_sid_clock();
        let raw_pkt = self
            .ratchet
            .seal_outbound(
                &mut OsRng,
                &mut self.tx_counter,
                base_flags,
                payload,
                self.profile,
                sid_epoch,
                Instant::now(),
            )
            .map_err(|e| format!("seal_transport_packet failed: {e:?}"))?;
        self.transmit_raw_frame(&raw_pkt).await
    }

    async fn transmit_raw_frame(&mut self, raw_pkt: &[u8]) -> Result<usize, String> {
        match &mut self.transport {
            TransportStream::Udp {
                socket,
                server_addr,
                shell,
                quic_mask,
            } => {
                let wire = match shell {
                    ShellId::RawUdp => RawUdpShell::new()
                        .wrap(raw_pkt)
                        .map_err(|e| format!("shell0 wrap failed: {e}"))?,
                    ShellId::QuicV1Mask => quic_mask
                        .wrap(raw_pkt)
                        .map_err(|e| format!("shell1 wrap failed: {e}"))?,
                    ShellId::H3Masque => H3MasqueDatagramCodec::new(quic_mask.clone(), H3_MASQUE_DEFAULT_QSID)
                        .and_then(|c| c.wrap(raw_pkt))
                        .map_err(|e| format!("shell4 masque wrap failed: {e}"))?,
                    _ => return Err("invalid UDP shell state".to_string()),
                };
                let wire_len = wire.len();
                socket
                    .send_to(&wire, *server_addr)
                    .await
                    .map_err(|e| format!("UDP send_to failed: {e}"))?;
                Ok(wire_len)
            }
            TransportStream::TcpShell2(stream) => stream
                .write_frame_counted(raw_pkt)
                .await
                .map_err(|e| format!("shell2 write_frame failed: {e}")),
            TransportStream::TcpShell3(stream) => {
                let wire_len = raw_pkt.len();
                stream
                    .write_frame(raw_pkt)
                    .await
                    .map_err(|e| format!("shell3 write_frame failed: {e}"))?;
                Ok(wire_len)
            }
            TransportStream::MultiHopRelay {
                outer,
                exit_addr,
                inner_shell,
                inner_quic_mask,
            } => {
                let inner_wire = match inner_shell {
                    ShellId::RawUdp => RawUdpShell::new()
                        .wrap(raw_pkt)
                        .map_err(|e| format!("multihop inner shell0 wrap failed: {e}"))?,
                    ShellId::QuicV1Mask => inner_quic_mask
                        .wrap(raw_pkt)
                        .map_err(|e| format!("multihop inner shell1 wrap failed: {e}"))?,
                    ShellId::H3Masque => H3MasqueDatagramCodec::new(inner_quic_mask.clone(), H3_MASQUE_DEFAULT_QSID)
                        .and_then(|c| c.wrap(raw_pkt))
                        .map_err(|e| format!("multihop inner shell4 wrap failed: {e}"))?,
                    _ => return Err("invalid multihop inner UDP shell".to_string()),
                };
                let iso = outer.profile == PaddingProfile::MaxPrivacy
                    || outer.shaper.mode() != ShaperMode::Off;
                let capsule = encode_relay_capsule_ex(*exit_addr, &inner_wire, iso, false)
                    .map_err(|e| format!("encode_relay_capsule_ex failed: {e}"))?;
                Box::pin(outer.send_relay_capsule(&capsule)).await
            }
        }
    }

    /// Perform a live in-band `X25519 + ML-KEM-1024` `PQ-PCS` asymmetric rekey (`Faz C.1`)
    /// without dropping the tunnel, changing virtual IPs, or losing in-flight downlink packets (`[DISC-20]`).
    pub async fn rekey_pq(&mut self) -> Result<u64, String> {
        let rekey_id = self.next_pq_rekey_id;
        self.next_pq_rekey_id = self
            .next_pq_rekey_id
            .checked_add(1)
            .ok_or_else(|| "pq rekey_id exhausted".to_string())?;
        let (mut c_rekey, init_frags) = ClientPqRekey::initiate(&mut OsRng, rekey_id)
            .map_err(|e| format!("ClientPqRekey::initiate failed: {e:?}"))?;
        self.send_packet_with_flags(FRAME_FLAG_PQ_REKEY, &init_frags[0])
            .await?;
        self.send_packet_with_flags(FRAME_FLAG_PQ_REKEY, &init_frags[1])
            .await?;
        match self.recv_next_tunnel_or_control(Some(&mut c_rekey), false).await? {
            Some(_) => Err("internal pq_rekey state mismatch".to_string()),
            None => Ok(self.ratchet.ratchet_epoch()),
        }
    }

    /// Request a fresh unlinkable one-time post-quantum resumption ticket (`2 x 650 B` `MPQT`) in-band (`Faz S`).
    pub async fn request_resumption_grant(&mut self) -> Result<ClientResumptionGrant, String> {
        self.latest_resumption_grant = None;
        self.send_packet_with_flags(FRAME_FLAG_KEEPALIVE, &PQ_TICKET_REQUEST_MAGIC)
            .await?;
        let _ = self.recv_next_tunnel_or_control(None, true).await?;
        self.latest_resumption_grant
            .take()
            .ok_or_else(|| "failed to assemble MPQT resumption ticket".to_string())
    }

    /// Take any background-provisioned one-time [`ClientResumptionGrant`] assembled so far.
    pub fn take_resumption_grant(&mut self) -> Option<ClientResumptionGrant> {
        self.latest_resumption_grant.take()
    }

    /// Receive, decrypt, and replay-check the next inbound L3 packet from the server TUN downlink,
    /// transparently skipping empty authenticated keepalive frames (`FRAME_FLAG_KEEPALIVE`) and
    /// silently dropping malformed or forged UDP datagrams (`DOS-07`).
    pub async fn recv_packet(&mut self) -> Result<Vec<u8>, String> {
        if let Some(buffered) = self.pending_rx_packets.pop_front() {
            return Ok(buffered);
        }
        self.recv_next_tunnel_or_control(None, false)
            .await?
            .ok_or_else(|| "unexpected empty tunnel packet".to_string())
    }

    async fn recv_next_tunnel_or_control(
        &mut self,
        mut active_pq: Option<&mut ClientPqRekey>,
        awaiting_ticket: bool,
    ) -> Result<Option<Vec<u8>>, String> {
        let deadline = tokio::time::Instant::now() + self.timeout;
        let mut udp_buf = vec![0u8; 65_535];
        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                return Err("tunnel packet receive timed out".to_string());
            }
            let (is_udp, rx_raw) = match &mut self.transport {
                TransportStream::Udp {
                    socket,
                    server_addr,
                    shell,
                    quic_mask,
                } => {
                    let (rx_len, from) = tokio::time::timeout(rem, socket.recv_from(&mut udp_buf))
                        .await
                        .map_err(|_| "tunnel packet receive timed out".to_string())?
                        .map_err(|e| format!("UDP recv_from failed: {e}"))?;
                    if from != *server_addr {
                        continue;
                    }
                    let rx_dgram = &udp_buf[..rx_len];
                    let unwrapped = match shell {
                        ShellId::RawUdp => match RawUdpShell::new().unwrap(rx_dgram) {
                            Ok(s) => s.to_vec(),
                            Err(_) => continue,
                        },
                        ShellId::QuicV1Mask => match quic_mask.unwrap_client(rx_dgram) {
                            Ok((_dcid, frame)) => frame,
                            Err(_) => continue,
                        },
                        ShellId::H3Masque => {
                            let Ok(codec) = H3MasqueDatagramCodec::new(quic_mask.clone(), H3_MASQUE_DEFAULT_QSID) else { continue; };
                            match codec.unwrap_client(rx_dgram) {
                                Ok((_dcid, frame)) => frame,
                                Err(_) => continue,
                            }
                        }
                        _ => return Err("invalid UDP shell state".to_string()),
                    };
                    (true, unwrapped)
                }
                TransportStream::TcpShell2(stream) => {
                    let frame = tokio::time::timeout(rem, stream.read_frame())
                        .await
                        .map_err(|_| "shell2 receive timed out".to_string())?
                        .map_err(|e| format!("shell2 read_frame failed: {e}"))?;
                    (false, frame)
                }
                TransportStream::TcpShell3(stream) => {
                    let frame = tokio::time::timeout(rem, stream.read_frame())
                        .await
                        .map_err(|_| "shell3 receive timed out".to_string())?
                        .map_err(|e| format!("shell3 read_frame failed: {e}"))?;
                    (false, frame)
                }
                TransportStream::MultiHopRelay {
                    outer,
                    exit_addr,
                    inner_shell,
                    inner_quic_mask,
                } => {
                    let cap = tokio::time::timeout(rem, Box::pin(outer.recv_packet()))
                        .await
                        .map_err(|_| "multihop tunnel receive timed out".to_string())??;
                    let Ok((from_exit, inner_dgram)) = decode_relay_capsule(&cap) else {
                        continue;
                    };
                    if from_exit != *exit_addr {
                        continue;
                    }
                    let unwrapped = match inner_shell {
                        ShellId::RawUdp => match RawUdpShell::new().unwrap(inner_dgram) {
                            Ok(s) => s.to_vec(),
                            Err(_) => continue,
                        },
                        ShellId::QuicV1Mask => match inner_quic_mask.unwrap_client(inner_dgram) {
                            Ok((_dcid, frame)) => frame,
                            Err(_) => continue,
                        },
                        ShellId::H3Masque => {
                            let Ok(codec) = H3MasqueDatagramCodec::new(inner_quic_mask.clone(), H3_MASQUE_DEFAULT_QSID) else { continue; };
                            match codec.unwrap_client(inner_dgram) {
                                Ok((_dcid, frame)) => frame,
                                Err(_) => continue,
                            }
                        }
                        _ => return Err("invalid multihop inner UDP shell".to_string()),
                    };
                    (true, unwrapped)
                }
            };

            let (rx_epoch, secs_into_epoch) = current_sid_clock();
            let opened = self.ratchet.open_inbound(
                &mut self.rx_replay,
                &rx_raw,
                rx_epoch,
                secs_into_epoch,
                Instant::now(),
            );
            let (_rx_ctr, flags, decrypted, _ratcheted) = match opened {
                Ok(ok) => ok,
                Err(_) if is_udp => continue,
                Err(e) => return Err(format!("open_transport_packet failed: {e:?}")),
            };
            if (flags & FRAME_FLAG_PQ_REKEY) != 0 {
                if let Some(ref mut c_rk) = active_pq {
                    if let Ok(Some((ss_hybrid, bind))) = c_rk.ingest_resp_frag(&decrypted) {
                        let rid = c_rk.rekey_id();
                        self.ratchet
                            .apply_pq_rekey(rid, &ss_hybrid, &bind, Instant::now());
                        return Ok(None);
                    }
                }
                continue;
            }
            if (flags & FRAME_FLAG_PATH_CHALLENGE) != 0 && decrypted.len() == PATH_TOKEN_LEN {
                let _ = self
                    .send_packet_with_flags(FRAME_FLAG_PATH_RESPONSE, &decrypted)
                    .await;
                continue;
            }
            if (flags & FRAME_FLAG_CHAFF) != 0 {
                self.chaff_rx_count = self.chaff_rx_count.saturating_add(1);
                continue;
            }
            if (flags & FRAME_FLAG_KEEPALIVE) != 0
                && decrypted.len() == PQ_TICKET_FRAME_LEN
                && decrypted.starts_with(&PQ_TICKET_GRANT_MAGIC)
            {
                if let Ok(Some(grant)) = self.ticket_assembler.ingest_frame(&decrypted) {
                    self.latest_resumption_grant = Some(grant);
                    if awaiting_ticket {
                        return Ok(None);
                    }
                }
                continue;
            }
            if ((flags & FRAME_FLAG_KEEPALIVE) != 0 && decrypted.is_empty())
                || ((flags & FRAME_FLAG_PATH_RESPONSE) != 0 && decrypted.len() == PATH_TOKEN_LEN)
            {
                continue;
            }
            if self.shaper.mode() != ShaperMode::Off {
                let now_us = self.shaper_anchor.elapsed().as_micros() as u64;
                self.shaper.on_real_rx(decrypted.len(), now_us);
            }
            if active_pq.is_some() || awaiting_ticket {
                if self.pending_rx_packets.len() < 256 {
                    self.pending_rx_packets.push_back(decrypted);
                }
                continue;
            }
            return Ok(Some(decrypted));
        }
    }
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl ClientAuth {
    fn psk_bytes(&self) -> Option<&[u8; 32]> {
        match self {
            Self::DirectPsk(psk) => Some(psk.as_bytes()),
            Self::BlindToken { .. } | Self::BoundBlindToken { .. } => None,
        }
    }
}

fn build_auth_payload(auth: &ClientAuth, shell: ShellId, profile: PaddingProfile) -> AuthPayload {
    let mut sender_idx = [0u8; 8];
    OsRng.fill_bytes(&mut sender_idx);
    let morph_caps = AuthPayload::encode_morph_caps_for_shell(shell.as_u8(), profile)
        .expect("valid ShellId 0..=3");
    let client_ts = current_unix_secs();

    match auth {
        ClientAuth::DirectPsk(_) => AuthPayload {
            auth_mode: AUTH_MODE_DIRECT_PSK_MUTUAL,
            epoch_id: 0,
            client_ts,
            morph_caps,
            credential: [0u8; 64],
            client_sender_idx: sender_idx,
        },
        ClientAuth::BlindToken { epoch_id, token } => AuthPayload {
            auth_mode: AUTH_MODE_VOPRF,
            epoch_id: *epoch_id,
            client_ts,
            morph_caps,
            credential: token.to_bytes(),
            client_sender_idx: sender_idx,
        },
        ClientAuth::BoundBlindToken { epoch_id, token } => AuthPayload {
            auth_mode: AUTH_MODE_VOPRF_BOUND,
            epoch_id: *epoch_id,
            client_ts,
            morph_caps,
            credential: token.to_bytes(),
            client_sender_idx: sender_idx,
        },
    }
}

fn udp_bind_addr_for(server_addr: SocketAddr) -> &'static str {
    match (server_addr.is_ipv6(), server_addr.ip().is_loopback()) {
        (true, true) => "[::1]:0",
        (true, false) => "[::]:0",
        (false, true) => "127.0.0.1:0",
        (false, false) => "0.0.0.0:0",
    }
}

async fn connect_udp_shell(
    cfg: &ClientConfig,
    server_addr: SocketAddr,
    shell: ShellId,
) -> Result<MorphClientSession, String> {
    let bind_ip = udp_bind_addr_for(server_addr);
    let socket = UdpSocket::bind(bind_ip)
        .await
        .map_err(|e| format!("UDP bind failed: {e}"))?;

    let raw_shell = RawUdpShell::new();
    let effective_obfs = cfg
        .obfs_key
        .clone()
        .unwrap_or_else(|| ObfsKey::from_bundle_fallback(&cfg.server_bundle));
    let quic_mask = QuicV1Mask::with_obfs_key(&cfg.server_bundle, &effective_obfs);
    let mut cookie: Option<zeroize::Zeroizing<[u8; 16]>> = None;

    let started = Instant::now();

    for attempt in 0..2 {
        let auth_payload = build_auth_payload(&cfg.auth, shell, cfg.profile);
        let (client_hs, ch_bytes) = ClientHandshake::initiate(
            &mut OsRng,
            cfg.server_bundle.clone(),
            auth_payload,
            cfg.auth.psk_bytes(),
            cookie.as_deref(),
        )
        .map_err(|e| format!("ClientHandshake::initiate failed: {e:?}"))?;

        let hid: [u8; 8] = ch_bytes[4..12].try_into().unwrap();
        let ch_mac1: [u8; 16] = ch_bytes[CLIENT_HELLO_LEN - 32..CLIENT_HELLO_LEN - 16]
            .try_into()
            .unwrap();

        #[allow(clippy::too_many_arguments)]
        async fn send_ch_flight(
            socket: &UdpSocket,
            server_addr: SocketAddr,
            shell: ShellId,
            bundle: &ServerPublicBundle,
            raw_shell: &RawUdpShell,
            quic_mask: &QuicV1Mask,
            hid: &[u8; 8],
            ch_bytes: &[u8],
        ) -> Result<(), String> {
            let frags = fragment_handshake_with_rng(
                &mut OsRng,
                bundle,
                WIRE_CLIENT_FRAG,
                hid,
                ch_bytes,
                CLIENT_FRAG_COUNT,
            )
            .map_err(|e| format!("fragment_handshake_with_rng failed: {e:?}"))?;
            let wire_flight = match shell {
                ShellId::RawUdp => frags
                    .iter()
                    .map(|f| raw_shell.wrap(f).map_err(|e| format!("shell0 wrap failed: {e}")))
                    .collect::<Result<Vec<_>, _>>()?,
                ShellId::QuicV1Mask | ShellId::H3Masque => quic_mask
                    .wrap_client_flight(&frags)
                    .map_err(|e| format!("quic/masque wrap_client_flight failed: {e}"))?,
                _ => return Err("unsupported UDP shell".to_string()),
            };
            for wire in &wire_flight {
                socket
                    .send_to(wire, server_addr)
                    .await
                    .map_err(|e| format!("UDP send_to failed: {e}"))?;
            }
            Ok(())
        }

        send_ch_flight(
            &socket,
            server_addr,
            shell,
            &cfg.server_bundle,
            &raw_shell,
            &quic_mask,
            &hid,
            &ch_bytes,
        )
        .await?;

        let mut ring = ReassemblyRing::for_client(&cfg.server_bundle);
        let deadline = tokio::time::Instant::now() + cfg.timeout;
        let mut cur_rto = UDP_HANDSHAKE_INITIAL_RTO;
        let mut buf = vec![0u8; 4096];

        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                return Err("handshake timed out waiting for ServerHello".to_string());
            }
            let step_wait = rem.min(cur_rto);
            let (n, from) = match tokio::time::timeout(step_wait, socket.recv_from(&mut buf)).await {
                Ok(Ok(pair)) => pair,
                Ok(Err(e)) => return Err(format!("UDP recv_from failed: {e}")),
                Err(_) => {
                    if tokio::time::Instant::now() >= deadline {
                        return Err("handshake timed out waiting for ServerHello".to_string());
                    }
                    // Intra-attempt retransmission with fresh per-fragment CSPRNG nonces:
                    // recovers lost ClientHello or ServerHello UDP fragments via ReassemblyRing
                    // idempotence & ServerHello HandshakeRetryCache without burning blind tokens.
                    send_ch_flight(
                        &socket,
                        server_addr,
                        shell,
                        &cfg.server_bundle,
                        &raw_shell,
                        &quic_mask,
                        &hid,
                        &ch_bytes,
                    )
                    .await?;
                    cur_rto = (cur_rto + Duration::from_millis(200)).min(UDP_HANDSHAKE_MAX_RTO);
                    continue;
                }
            };
            if from != server_addr {
                continue;
            }

            let raw_in = match shell {
                ShellId::RawUdp => match raw_shell.unwrap(&buf[..n]) {
                    Ok(s) => s.to_vec(),
                    Err(_) => continue,
                },
                ShellId::QuicV1Mask | ShellId::H3Masque => match quic_mask.unwrap_client(&buf[..n]) {
                    Ok((_dcid, frame)) => frame,
                    Err(_) => continue,
                },
                _ => continue,
            };

            // Handle stateless 76-byte CookieReply if server is under load.
            if raw_in.len() == COOKIE_REPLY_LEN && raw_in[0] == MSG_COOKIE_REPLY {
                if let Ok(c) =
                    decrypt_cookie_reply_with_obfs(&effective_obfs, &hid, &ch_mac1, &raw_in)
                {
                    cookie = Some(zeroize::Zeroizing::new(c));
                    break;
                }
                continue;
            }

            match ring.insert(&raw_in) {
                Ok(Some(reassembled)) if reassembled.handshake_id == hid => {
                    // CRIT-02: Non-destructive verification so forged ServerHello fragments
                    // using public S_bundle mac1/frag_mac cannot destroy ClientHandshake state.
                    let Ok((server_meta, keys)) =
                        client_hs.try_finalize_for_shell(&reassembled.payload, shell.as_u8())
                    else {
                        continue;
                    };
                    let handshake_duration = started.elapsed();
                    let shaper_seed = keys.derive_shaper_seed(true);
                    return Ok(MorphClientSession {
                        transport: TransportStream::Udp {
                            socket,
                            server_addr,
                            shell,
                            quic_mask,
                        },
                        ratchet: StreamRatchetState::new_client(keys),
                        server_meta,
                        active_shell: shell,
                        profile: cfg.profile,
                        tx_counter: 1,
                        rx_replay: ReplayWindow::new(),
                        timeout: cfg.timeout,
                        handshake_duration,
                        shaper: BurstShaper::new(shaper_seed, ShaperConfig::off(), 0),
                        shaper_anchor: Instant::now(),
                        chaff_tx_count: 0,
                        chaff_rx_count: 0,
                        next_pq_rekey_id: 1,
                        pending_rx_packets: VecDeque::new(),
                        ticket_assembler: ClientTicketGrantAssembler::new(),
                        latest_resumption_grant: None,
                    });
                }
                _ => continue,
            }
        }

        if attempt == 1 {
            break;
        }
    }

    Err("UDP handshake failed after cookie retry".to_string())
}

async fn connect_multihop_inner(
    mut outer: MorphClientSession,
    exit_cfg: &ClientConfig,
) -> Result<MorphClientSession, String> {
    let exit_addr = exit_cfg
        .server_udp
        .ok_or_else(|| "Multi-Hop exit_cfg requires server_udp endpoint".to_string())?;
    let inner_shell = match exit_cfg.shell {
        ClientShellSelection::Shell0RawUdp => ShellId::RawUdp,
        ClientShellSelection::Shell1QuicV1 | ClientShellSelection::AdaptiveAuto => {
            ShellId::QuicV1Mask
        }
        ClientShellSelection::Shell4H3Masque => ShellId::H3Masque,
        ClientShellSelection::Shell2Tls13Decoy | ClientShellSelection::Shell3WssCdn => {
            return Err(
                "Multi-Hop inner Exit leg uses UDP Shell 0/1/4 inside MPR1 capsules ([DISC-25]); use Shell 2/3 on entry_cfg"
                    .to_string(),
            );
        }
    };
    let raw_shell = RawUdpShell::new();
    let effective_obfs = exit_cfg
        .obfs_key
        .clone()
        .unwrap_or_else(|| ObfsKey::from_bundle_fallback(&exit_cfg.server_bundle));
    let inner_quic_mask = QuicV1Mask::with_obfs_key(&exit_cfg.server_bundle, &effective_obfs);
    let mut cookie: Option<zeroize::Zeroizing<[u8; 16]>> = None;
    let started = Instant::now();

    for attempt in 0..2 {
        let auth_payload = build_auth_payload(&exit_cfg.auth, inner_shell, exit_cfg.profile);
        let (client_hs, ch_bytes) = ClientHandshake::initiate(
            &mut OsRng,
            exit_cfg.server_bundle.clone(),
            auth_payload,
            exit_cfg.auth.psk_bytes(),
            cookie.as_deref(),
        )
        .map_err(|e| format!("multihop ClientHandshake::initiate failed: {e:?}"))?;

        let hid: [u8; 8] = ch_bytes[4..12].try_into().unwrap();
        let ch_mac1: [u8; 16] = ch_bytes[CLIENT_HELLO_LEN - 32..CLIENT_HELLO_LEN - 16]
            .try_into()
            .unwrap();

        #[allow(clippy::too_many_arguments)]
        async fn send_inner_flight(
            outer_sess: &mut MorphClientSession,
            exit_addr: SocketAddr,
            inner_shell: ShellId,
            bundle: &ServerPublicBundle,
            raw_shell: &RawUdpShell,
            inner_quic_mask: &QuicV1Mask,
            hid: &[u8; 8],
            ch_bytes: &[u8],
        ) -> Result<(), String> {
            let frags = fragment_handshake_with_rng(
                &mut OsRng,
                bundle,
                WIRE_CLIENT_FRAG,
                hid,
                ch_bytes,
                CLIENT_FRAG_COUNT,
            )
            .map_err(|e| format!("multihop fragment_handshake failed: {e:?}"))?;
            let wire_flight = match inner_shell {
                ShellId::RawUdp => frags
                    .iter()
                    .map(|f| {
                        raw_shell
                            .wrap(f)
                            .map_err(|e| format!("multihop inner shell0 wrap failed: {e}"))
                    })
                    .collect::<Result<Vec<_>, _>>()?,
                ShellId::QuicV1Mask | ShellId::H3Masque => inner_quic_mask
                    .wrap_client_flight(&frags)
                    .map_err(|e| format!("multihop inner quic/masque wrap_client_flight failed: {e}"))?,
                _ => return Err("unsupported inner shell".to_string()),
            };
            let iso = outer_sess.profile == PaddingProfile::MaxPrivacy
                || outer_sess.shaper.mode() != ShaperMode::Off;
            for inner_wire in &wire_flight {
                let cap = encode_relay_capsule_ex(exit_addr, inner_wire, iso, false)
                    .map_err(|e| format!("encode_relay_capsule_ex failed: {e}"))?;
                outer_sess.send_relay_capsule(&cap).await?;
            }
            Ok(())
        }

        send_inner_flight(
            &mut outer,
            exit_addr,
            inner_shell,
            &exit_cfg.server_bundle,
            &raw_shell,
            &inner_quic_mask,
            &hid,
            &ch_bytes,
        )
        .await?;
        let mut ring = ReassemblyRing::for_client(&exit_cfg.server_bundle);
        let deadline = tokio::time::Instant::now() + exit_cfg.timeout;
        let mut cur_rto = UDP_HANDSHAKE_INITIAL_RTO;

        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                return Err("multihop inner handshake timed out waiting for Exit ServerHello".to_string());
            }
            let step_wait = rem.min(cur_rto);
            let cap = match tokio::time::timeout(step_wait, outer.recv_packet()).await {
                Ok(Ok(c)) => c,
                Ok(Err(e)) => return Err(format!("multihop outer tunnel failed during inner handshake: {e}")),
                Err(_) => {
                    if tokio::time::Instant::now() >= deadline {
                        return Err("multihop inner handshake timed out waiting for Exit ServerHello".to_string());
                    }
                    send_inner_flight(
                        &mut outer,
                        exit_addr,
                        inner_shell,
                        &exit_cfg.server_bundle,
                        &raw_shell,
                        &inner_quic_mask,
                        &hid,
                        &ch_bytes,
                    )
                    .await?;
                    cur_rto = (cur_rto + Duration::from_millis(200)).min(UDP_HANDSHAKE_MAX_RTO);
                    continue;
                }
            };
            let Ok((from_exit, inner_dgram)) = decode_relay_capsule(&cap) else {
                continue;
            };
            if from_exit != exit_addr {
                continue;
            }
            let raw_in = match inner_shell {
                ShellId::RawUdp => match raw_shell.unwrap(inner_dgram) {
                    Ok(s) => s.to_vec(),
                    Err(_) => continue,
                },
                ShellId::QuicV1Mask | ShellId::H3Masque => match inner_quic_mask.unwrap_client(inner_dgram) {
                    Ok((_dcid, frame)) => frame,
                    Err(_) => continue,
                },
                _ => continue,
            };
            if raw_in.len() == COOKIE_REPLY_LEN && raw_in[0] == MSG_COOKIE_REPLY {
                if let Ok(c) =
                    decrypt_cookie_reply_with_obfs(&effective_obfs, &hid, &ch_mac1, &raw_in)
                {
                    cookie = Some(zeroize::Zeroizing::new(c));
                    break;
                }
                continue;
            }
            match ring.insert(&raw_in) {
                Ok(Some(reassembled)) if reassembled.handshake_id == hid => {
                    let Ok((server_meta, keys)) = client_hs
                        .try_finalize_for_shell(&reassembled.payload, inner_shell.as_u8())
                    else {
                        continue;
                    };
                    let total_hs = outer.handshake_duration() + started.elapsed();
                    let shaper_seed = keys.derive_shaper_seed(true);
                    return Ok(MorphClientSession {
                        transport: TransportStream::MultiHopRelay {
                            outer: Box::new(outer),
                            exit_addr,
                            inner_shell,
                            inner_quic_mask,
                        },
                        ratchet: StreamRatchetState::new_client(keys),
                        server_meta,
                        active_shell: inner_shell,
                        profile: exit_cfg.profile,
                        tx_counter: 1,
                        rx_replay: ReplayWindow::new(),
                        timeout: exit_cfg.timeout,
                        handshake_duration: total_hs,
                        shaper: BurstShaper::new(shaper_seed, ShaperConfig::off(), 0),
                        shaper_anchor: Instant::now(),
                        chaff_tx_count: 0,
                        chaff_rx_count: 0,
                        next_pq_rekey_id: 1,
                        pending_rx_packets: VecDeque::new(),
                        ticket_assembler: ClientTicketGrantAssembler::new(),
                        latest_resumption_grant: None,
                    });
                }
                _ => continue,
            }
        }
        if attempt == 1 {
            break;
        }
    }
    Err("multihop inner handshake failed after cookie retry".to_string())
}

async fn connect_tcp_shell2(
    cfg: &ClientConfig,
    server_addr: SocketAddr,
) -> Result<MorphClientSession, String> {
    let started = Instant::now();
    let effective_obfs = cfg
        .obfs_key
        .clone()
        .unwrap_or_else(|| ObfsKey::from_bundle_fallback(&cfg.server_bundle));
    let mut tls_stream = tokio::time::timeout(
        cfg.timeout,
        connect_shell2_with_obfs(server_addr, &effective_obfs, &cfg.sni_host),
    )
    .await
    .map_err(|_| "Shell 2 TCP connect/knock timed out".to_string())?
    .map_err(|e| format!("Shell 2 connect failed: {e}"))?;

    let auth_payload = build_auth_payload(&cfg.auth, ShellId::Tls13Decoy, cfg.profile);
    let (client_hs, ch_bytes) = ClientHandshake::initiate(
        &mut OsRng,
        cfg.server_bundle.clone(),
        auth_payload,
        cfg.auth.psk_bytes(),
        None,
    )
    .map_err(|e| format!("ClientHandshake::initiate failed: {e:?}"))?;

    // Micro-fragment ClientHello into 3 TLS ApplicationData records to eliminate the
    // deterministic 2,788-byte first-record DPI signature (`AUDIT-FIX-5`).
    let hid: [u8; 8] = ch_bytes[4..12].try_into().unwrap();
    let frags = fragment_handshake_with_rng(
        &mut OsRng,
        &cfg.server_bundle,
        WIRE_CLIENT_FRAG,
        &hid,
        &ch_bytes,
        CLIENT_FRAG_COUNT,
    )
    .map_err(|e| format!("Shell 2 fragment_handshake_with_rng failed: {e:?}"))?;
    for frag in &frags {
        tls_stream
            .write_frame(frag)
            .await
            .map_err(|e| format!("Shell 2 write ClientHello fragment failed: {e}"))?;
    }

    let sh_bytes = tokio::time::timeout(cfg.timeout, tls_stream.read_frame())
        .await
        .map_err(|_| "Shell 2 timed out waiting for ServerHello".to_string())?
        .map_err(|e| format!("Shell 2 read ServerHello failed: {e}"))?;

    let (server_meta, keys) = client_hs
        .finalize_for_shell(&sh_bytes, ShellId::Tls13Decoy.as_u8())
        .map_err(|e| format!("ClientHandshake::finalize_for_shell failed: {e:?}"))?;
    let handshake_duration = started.elapsed();
    let shaper_seed = keys.derive_shaper_seed(true);

    Ok(MorphClientSession {
        transport: TransportStream::TcpShell2(tls_stream),
        ratchet: StreamRatchetState::new_client(keys),
        server_meta,
        active_shell: ShellId::Tls13Decoy,
        profile: cfg.profile,
        tx_counter: 1,
        rx_replay: ReplayWindow::new(),
        timeout: cfg.timeout,
        handshake_duration,
        shaper: BurstShaper::new(shaper_seed, ShaperConfig::off(), 0),
        shaper_anchor: Instant::now(),
        chaff_tx_count: 0,
        chaff_rx_count: 0,
        next_pq_rekey_id: 1,
        pending_rx_packets: VecDeque::new(),
        ticket_assembler: ClientTicketGrantAssembler::new(),
        latest_resumption_grant: None,
    })
}

async fn connect_tcp_shell3(
    cfg: &ClientConfig,
    server_addr: SocketAddr,
    strict_zero_rsa_tls: bool,
) -> Result<MorphClientSession, String> {
    let started = Instant::now();
    let endpoint = server_addr.to_string();
    let explicit_sni = (!cfg.sni_host.trim().is_empty()).then_some(cfg.sni_host.as_str());
    let mut ws_stream = tokio::time::timeout(
        cfg.timeout,
        connect_wss_client_with_policy(
            &endpoint,
            explicit_sni,
            &cfg.wss_path,
            &[],
            cfg.timeout,
            strict_zero_rsa_tls,
        ),
    )
    .await
    .map_err(|_| "Shell 3 WSS connect/upgrade timed out".to_string())?
    .map_err(|e| format!("Shell 3 WSS connect/upgrade failed: {e}"))?;

    let auth_payload = build_auth_payload(&cfg.auth, ShellId::WssCdn, cfg.profile);
    let (client_hs, ch_bytes) = ClientHandshake::initiate(
        &mut OsRng,
        cfg.server_bundle.clone(),
        auth_payload,
        cfg.auth.psk_bytes(),
        None,
    )
    .map_err(|e| format!("ClientHandshake::initiate failed: {e:?}"))?;

    ws_stream
        .write_frame(&ch_bytes)
        .await
        .map_err(|e| format!("Shell 3 write ClientHello failed: {e}"))?;

    let sh_bytes = tokio::time::timeout(cfg.timeout, ws_stream.read_frame())
        .await
        .map_err(|_| "Shell 3 timed out waiting for ServerHello".to_string())?
        .map_err(|e| format!("Shell 3 read ServerHello failed: {e}"))?;

    let (server_meta, keys) = client_hs
        .finalize_for_shell(&sh_bytes, ShellId::WssCdn.as_u8())
        .map_err(|e| format!("ClientHandshake::finalize_for_shell failed: {e:?}"))?;
    let handshake_duration = started.elapsed();
    let shaper_seed = keys.derive_shaper_seed(true);

    Ok(MorphClientSession {
        transport: TransportStream::TcpShell3(ws_stream),
        ratchet: StreamRatchetState::new_client(keys),
        server_meta,
        active_shell: ShellId::WssCdn,
        profile: cfg.profile,
        tx_counter: 1,
        rx_replay: ReplayWindow::new(),
        timeout: cfg.timeout,
        handshake_duration,
        shaper: BurstShaper::new(shaper_seed, ShaperConfig::off(), 0),
        shaper_anchor: Instant::now(),
        chaff_tx_count: 0,
        chaff_rx_count: 0,
        next_pq_rekey_id: 1,
        pending_rx_packets: VecDeque::new(),
        ticket_assembler: ClientTicketGrantAssembler::new(),
        latest_resumption_grant: None,
    })
}

async fn connect_udp_resumption_shell(
    cfg: &ClientConfig,
    server_addr: SocketAddr,
    shell: ShellId,
    grant: ClientResumptionGrant,
) -> Result<MorphClientSession, String> {
    let bind_ip = udp_bind_addr_for(server_addr);
    let socket = UdpSocket::bind(bind_ip)
        .await
        .map_err(|e| format!("UDP bind failed: {e}"))?;

    let raw_shell = RawUdpShell::new();
    let effective_obfs = cfg
        .obfs_key
        .clone()
        .unwrap_or_else(|| ObfsKey::from_bundle_fallback(&cfg.server_bundle));
    let quic_mask = QuicV1Mask::with_obfs_key(&cfg.server_bundle, &effective_obfs);

    let started = Instant::now();
    let (c_res, init_pkt) = ClientPqResumption::initiate(
        &mut OsRng,
        cfg.server_bundle.clone(),
        grant,
        current_unix_secs(),
    )
    .map_err(|e| format!("ClientPqResumption::initiate failed: {e:?}"))?;

    let send_once = || async {
        let wire = match shell {
            ShellId::RawUdp => raw_shell
                .wrap(&init_pkt)
                .map_err(|e| format!("shell0 wrap failed: {e}"))?,
            ShellId::QuicV1Mask | ShellId::H3Masque => quic_mask
                .wrap(&init_pkt)
                .map_err(|e| format!("quic/masque wrap failed: {e}"))?,
            _ => return Err("unsupported UDP shell for PQ-Resumption".to_string()),
        };
        socket
            .send_to(&wire, server_addr)
            .await
            .map_err(|e| format!("UDP send_to failed: {e}"))?;
        Ok::<(), String>(())
    };

    send_once().await?;

    let deadline = tokio::time::Instant::now() + cfg.timeout;
    let mut cur_rto = UDP_HANDSHAKE_INITIAL_RTO;
    let mut buf = vec![0u8; 2048];
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err("PQ-Resumption timed out waiting for PqResumeResp".to_string());
        }
        let step_wait = rem.min(cur_rto);
        let (n, from) = match tokio::time::timeout(step_wait, socket.recv_from(&mut buf)).await {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => return Err(format!("UDP recv_from failed: {e}")),
            Err(_) => {
                if tokio::time::Instant::now() >= deadline {
                    return Err("PQ-Resumption timed out waiting for PqResumeResp".to_string());
                }
                send_once().await?;
                cur_rto = (cur_rto + Duration::from_millis(200)).min(UDP_HANDSHAKE_MAX_RTO);
                continue;
            }
        };
        if from != server_addr {
            continue;
        }
        let raw_in = match shell {
            ShellId::RawUdp => match raw_shell.unwrap(&buf[..n]) {
                Ok(s) => s.to_vec(),
                Err(_) => continue,
            },
            ShellId::QuicV1Mask | ShellId::H3Masque => match quic_mask.unwrap_client(&buf[..n]) {
                Ok((_dcid, frame)) => frame,
                Err(_) => continue,
            },
            _ => continue,
        };
        if raw_in.len() != PQ_RESUME_RESP_LEN {
            continue;
        }
        let Ok((server_meta, keys)) = c_res.try_finalize(&raw_in) else {
            continue;
        };
        if server_meta.active_shell != shell.as_u8() {
            continue;
        }
        let handshake_duration = started.elapsed();
        let shaper_seed = keys.derive_shaper_seed(true);
        return Ok(MorphClientSession {
            transport: TransportStream::Udp {
                socket,
                server_addr,
                shell,
                quic_mask,
            },
            ratchet: StreamRatchetState::new_client(keys),
            server_meta,
            active_shell: shell,
            profile: cfg.profile,
            tx_counter: 1,
            rx_replay: ReplayWindow::new(),
            timeout: cfg.timeout,
            handshake_duration,
            shaper: BurstShaper::new(shaper_seed, ShaperConfig::off(), 0),
            shaper_anchor: Instant::now(),
            chaff_tx_count: 0,
            chaff_rx_count: 0,
            next_pq_rekey_id: 1,
            pending_rx_packets: VecDeque::new(),
            ticket_assembler: ClientTicketGrantAssembler::new(),
            latest_resumption_grant: None,
        });
    }
}
