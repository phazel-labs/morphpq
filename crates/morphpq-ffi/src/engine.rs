//! Async Full-Duplex Mobile Tunnel Engine for `morphpq-ffi`
//! (Android Kotlin `VpnService` / iOS `NEPacketTunnelProvider` / Desktop).
//!
//! Concurrency & Security Properties:
//! - Full-duplex non-blocking UDP TX/RX (`RwLock<Arc<UdpSocket>>` + lock-free `tx_counter` & `mode`):
//!   an outbound TUN writer thread NEVER stalls behind a blocked `recv_ip_packet()` reader.
//! - True PQ-FS 1-RTT handshake (`X25519 + ML-KEM-1024`, `3+2` MTU `<= 1,122 B`).
//! - Polymorphic Anti-DPI Adaptive Escalation (`Shell 0 -> 1 -> 2 -> 3`).
//! - 4 Smart Modes (`Gaming`, `Surf`, `Workflow`, `MaxPrivacy`) switchable live mid-session.
//! - 60s `Rotating Session ID` with `+-5s` grace + live Wi-Fi <-> 5G `roam_network()`.
//! - One-way symmetric ratchet (`SessionKeys::ratchet_forward`) + `ZeroizeOnDrop`.
//! - Zero hand-written `unsafe` code (`#[forbid(unsafe_code)]`).

#[forbid(unsafe_code)]
mod inner {
    use crate::config::{
        ActiveShell, FfiAuthConfig, FfiError, FfiMultiHopExitConfig, FfiShaperProfile,
        FfiTunnelConfig, ShellPreference, VpnMode,
    };
    use crate::telemetry::{
        shell_effective_inner_mtu, AtomicTelemetry, TelemetrySnapshot, TunnelSocketProtector,
        TunnelState, TunnelStateListener,
    };
    use morphpq_auth::{BlindToken, BLIND_TOKEN_LEN};
    use morphpq_core::{
        decode_relay_cell, encode_relay_cell_into, fragment_handshake_with_rng,
        open_transport_packet, rotating_sid_from_key, seal_chaff_packet,
        seal_path_challenge_probe, seal_transport_packet, AuthPayload, BurstShaper,
        ClientHandshake, ClientPqRekey, ClientPqResumption, ClientResumptionGrant,
        ClientTicketGrantAssembler, PaddingProfile, RelayEndpoint, ReplayWindow, ServerMeta,
        ServerPublicBundle, SessionKeys, ShaperConfig, ShaperMode, AUTH_MODE_DIRECT_PSK_MUTUAL,
        AUTH_MODE_VOPRF, AUTH_MODE_VOPRF_BOUND, CLIENT_FRAG_COUNT, CLIENT_HELLO_LEN,
        FRAME_FLAG_CHAFF, FRAME_FLAG_KEEPALIVE, FRAME_FLAG_PATH_CHALLENGE,
        FRAME_FLAG_PATH_RESPONSE, FRAME_FLAG_PQ_REKEY, FRAME_FLAG_RATCHET_SYNC, FRAME_FLAG_RELAY,
        ISOCHRONOUS_RELAY_CELL_LEN, MAX_RELAY_INNER_DATAGRAM_LEN, MAX_TRANSPORT_COUNTER,
        PATH_TOKEN_LEN, PQ_RESUME_RESP_LEN, PQ_TICKET_FRAME_LEN, PQ_TICKET_GRANT_MAGIC,
        PQ_TICKET_REQUEST_MAGIC, RELAY_CELL_V4_HDR_LEN, RELAY_CELL_V6_HDR_LEN, SERVER_BUNDLE_LEN,
        WIRE_CLIENT_FRAG,
    };
    #[cfg(feature = "commercial-oem-gate")]
    use morphpq_gate::{
        enforce_runtime_license_gate, CommercialLicenseGrant, LicenseAuthorityPublicKey,
        RuntimeLicenseMode, VerifiedLicenseReceipt, CAP_LAYER2_FFI_SDK, CAP_LAYER2_WIRE_SHELLS,
    };
    use morphpq_wire::{
        decrypt_cookie_reply_with_obfs, upgrade_wss_client_over_stream_with_policy,
        H3MasqueDatagramCodec, ObfsKey, QuicV1Mask, RawUdpShell, ReassemblyRing, ShellId,
        Tls13FrameReader, Tls13FrameStream, Tls13FrameWriter, WireError, WssEndpointTarget,
        WssFrameReader, WssFrameWriter, WssReadEvent, WssTransportStream, COOKIE_REPLY_LEN,
        H3_MASQUE_DEFAULT_QSID, MAX_CONSECUTIVE_PINGS, MSG_COOKIE_REPLY,
    };
    use rand_core::{OsRng, RngCore};
    use std::collections::VecDeque;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
    use tokio::io::{ReadHalf, WriteHalf};
    use tokio::net::{TcpSocket, TcpStream, UdpSocket};
    use tokio::runtime::{Builder as RuntimeBuilder, Runtime};
    use tokio::sync::{Mutex as AsyncMutex, Notify, RwLock as AsyncRwLock};
    use zeroize::{Zeroize, Zeroizing};

    const SID_EPOCH_SECS: u64 = 60;
    const RATCHET_INTERVAL_SECS: u64 = 120;
    const RATCHET_BYTES_LIMIT: u64 = 512 * 1024 * 1024;
    const PREV_RX_KEY_TTL: Duration = Duration::from_secs(10);
    const DNS_RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
    const TCP_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
    const UDP_HANDSHAKE_INITIAL_RTO: Duration = Duration::from_millis(250);
    const UDP_HANDSHAKE_MAX_RTO: Duration = Duration::from_millis(750);
    const UDP_RX_BUF_CAP: usize = 4_096;
    const DEFAULT_DECOY_SNI_HOST: &str = "cdn.cloudflare.net";

    const PACKED_SHARDED_BLIND_TOKEN_LEN: usize = 4 + BLIND_TOKEN_LEN;
    const FFI_OEM_REQUIRED_CAPABILITIES_MASK: u32 = (1 << 0) | (1 << 1);

    enum ParsedAuth {
        DirectPsk(Zeroizing<[u8; 32]>),
        BlindToken {
            tokens: Vec<(u32, BlindToken)>,
            node_bound: bool,
        },
    }

    impl Drop for ParsedAuth {
        fn drop(&mut self) {
            if let Self::BlindToken { tokens, .. } = self {
                for (_, tok) in tokens.iter_mut() {
                    tok.0.zeroize();
                }
            }
        }
    }

    impl ParsedAuth {
        fn psk_bytes(&self) -> Option<&[u8; 32]> {
            match self {
                Self::DirectPsk(k) => Some(k),
                Self::BlindToken { .. } => None,
            }
        }
    }

    struct ValidatedConfig {
        udp_endpoint: Option<String>,
        tcp_endpoint: Option<String>,
        wss_endpoint: Option<String>,
        server_bundle: ServerPublicBundle,
        obfs_key: ObfsKey,
        has_explicit_obfs_key: bool,
        auth: ParsedAuth,
        shell_preference: ShellPreference,
        initial_mode: VpnMode,
        timeout: Duration,
        sni_host: String,
        sni_host_explicit: Option<String>,
        wss_path: String,
        extra_tls_roots_der: Vec<Vec<u8>>,
    }

    enum SplitTransport {
        /// Full-duplex concurrent UDP transport (Shell 0 / Shell 1).
        Udp {
            socket: AsyncRwLock<Arc<UdpSocket>>,
            server_addr: std::sync::RwLock<SocketAddr>,
            shell: ShellId,
            quic_mask: QuicV1Mask,
        },
        /// Full-duplex split TCP Shell 2 transport (`rx` and `tx` never block each other).
        TcpShell2 {
            rx: AsyncMutex<Tls13FrameReader<ReadHalf<TcpStream>>>,
            tx: AsyncMutex<Tls13FrameWriter<WriteHalf<TcpStream>>>,
        },
        /// Full-duplex split TCP/TLS 1.3 Shell 3 WSS transport (`rx` only acquires `tx` briefly on PING).
        TcpShell3 {
            rx: AsyncMutex<WssFrameReader<ReadHalf<WssTransportStream>>>,
            tx: AsyncMutex<WssFrameWriter<WriteHalf<WssTransportStream>>>,
        },
        /// Protocol-Native Zero-Trust Multi-Hop Relay (`FRAME_FLAG_RELAY = 0x04` + `MPR2` `0xA2`, `Faz K`).
        MultiHop {
            outer: Arc<LiveSession>,
            exit_addr: SocketAddr,
            exit_endpoint: RelayEndpoint,
            inner_shell: ShellId,
            inner_quic_mask: QuicV1Mask,
            isochronous: AtomicBool,
        },
    }

    struct ValidatedMultiHopExit {
        exit_addr: SocketAddr,
        exit_endpoint: RelayEndpoint,
        inner_cfg: ValidatedConfig,
        inner_shell: ShellId,
        isochronous_cells: bool,
    }

    struct PrevRatchetState {
        rx_key: Zeroizing<[u8; 32]>,
        hp_key: Zeroizing<[u8; 32]>,
        sid_key: Zeroizing<[u8; 32]>,
        saved_at: Instant,
    }

    impl PrevRatchetState {
        fn capture_client(keys: &SessionKeys, now: Instant) -> Self {
            let mut rx_key = Zeroizing::new([0u8; 32]);
            rx_key.copy_from_slice(&keys.tx_s2c);
            let mut hp_key = Zeroizing::new([0u8; 32]);
            hp_key.copy_from_slice(&keys.hp_key);
            let mut sid_key = Zeroizing::new([0u8; 32]);
            sid_key.copy_from_slice(keys.sid_key());
            Self {
                rx_key,
                hp_key,
                sid_key,
                saved_at: now,
            }
        }

        fn is_expired(&self, now: Instant) -> bool {
            now.duration_since(self.saved_at) > PREV_RX_KEY_TTL
        }
    }

    struct RatchetKeyState {
        keys: SessionKeys,
        prev_ratchet: Option<PrevRatchetState>,
        last_ratchet: Instant,
        ratchet_sync_pending: bool,
    }

    impl RatchetKeyState {
        fn new(keys: SessionKeys) -> Self {
            Self {
                keys,
                prev_ratchet: None,
                last_ratchet: Instant::now(),
                ratchet_sync_pending: false,
            }
        }

        fn advance_local(&mut self, now: Instant) -> u64 {
            // E+2 runaway lock (`AUDIT-FIX-5`): refuse advancing a second epoch until the peer
            // confirms epoch `E` (clearing `ratchet_sync_pending`), making `force_ratchet()` safe.
            if self.ratchet_sync_pending {
                return self.keys.ratchet_epoch;
            }
            self.prev_ratchet = Some(PrevRatchetState::capture_client(&self.keys, now));
            self.keys.ratchet_forward();
            self.last_ratchet = now;
            self.ratchet_sync_pending = true;
            self.keys.ratchet_epoch
        }

        fn advance_from_peer(&mut self, now: Instant) -> u64 {
            self.prev_ratchet = Some(PrevRatchetState::capture_client(&self.keys, now));
            self.keys.ratchet_forward();
            self.last_ratchet = now;
            self.ratchet_sync_pending = false;
            self.keys.ratchet_epoch
        }

        fn apply_pq_rekey(
            &mut self,
            rekey_id: u32,
            ss_hybrid: &[u8; 64],
            bind: &[u8; 32],
            now: Instant,
        ) -> u64 {
            self.prev_ratchet = Some(PrevRatchetState::capture_client(&self.keys, now));
            self.keys.inject_pq_rekey(rekey_id, ss_hybrid, bind);
            self.last_ratchet = now;
            self.ratchet_sync_pending = false;
            self.keys.ratchet_epoch
        }

        fn is_prev_expired(&self, now: Instant) -> bool {
            self.prev_ratchet
                .as_ref()
                .is_some_and(|prev| prev.is_expired(now))
        }

        fn scrub_expired_prev(&mut self, now: Instant) {
            if self.is_prev_expired(now) {
                self.prev_ratchet = None;
            }
        }

        fn is_periodic_ratchet_due(&self, bytes_since: u64, now: Instant) -> bool {
            !self.ratchet_sync_pending
                && (bytes_since >= RATCHET_BYTES_LIMIT
                    || now.duration_since(self.last_ratchet).as_secs() >= RATCHET_INTERVAL_SECS)
        }
    }

    struct LiveSession {
        transport: SplitTransport,
        remote_addr: SocketAddr,
        roam_notify: Arc<Notify>,
        pending_local_tun_rx: AsyncMutex<VecDeque<Vec<u8>>>,
        local_tun_rx_notify: Arc<Notify>,
        rx_udp_buf: AsyncMutex<Vec<u8>>,
        ratchet: AsyncRwLock<RatchetKeyState>,
        server_meta: ServerMeta,
        active_shell: ShellId,
        mode: AtomicU8,
        tx_counter: AtomicU64,
        bytes_since_ratchet: AtomicU64,
        rx_replay: AsyncMutex<ReplayWindow>,
        active_pq_rekey: AsyncMutex<Option<ClientPqRekey>>,
        next_pq_rekey_id: std::sync::atomic::AtomicU32,
        ticket_assembler: Mutex<ClientTicketGrantAssembler>,
        latest_resumption_ticket: Mutex<Option<Zeroizing<Vec<u8>>>>,
        ticket_notify: Arc<Notify>,
        shaper: Mutex<BurstShaper>,
        shaper_anchor: Instant,
        timeout: Duration,
    }

    impl LiveSession {
        fn new(
            transport: SplitTransport,
            remote_addr: SocketAddr,
            keys: SessionKeys,
            server_meta: ServerMeta,
            active_shell: ShellId,
            initial_mode: VpnMode,
            timeout: Duration,
        ) -> Self {
            let shaper_seed = keys.derive_shaper_seed(true);
            let init_shaper_mode = if initial_mode == VpnMode::MaxPrivacy {
                ShaperMode::AdaptiveDaita
            } else {
                ShaperMode::Off
            };
            Self {
                transport,
                remote_addr,
                roam_notify: Arc::new(Notify::new()),
                pending_local_tun_rx: AsyncMutex::new(VecDeque::with_capacity(8)),
                local_tun_rx_notify: Arc::new(Notify::new()),
                rx_udp_buf: AsyncMutex::new(vec![0u8; UDP_RX_BUF_CAP]),
                ratchet: AsyncRwLock::new(RatchetKeyState::new(keys)),
                server_meta,
                active_shell,
                mode: AtomicU8::new(initial_mode.as_u8()),
                tx_counter: AtomicU64::new(0),
                bytes_since_ratchet: AtomicU64::new(0),
                rx_replay: AsyncMutex::new(ReplayWindow::new()),
                active_pq_rekey: AsyncMutex::new(None),
                next_pq_rekey_id: std::sync::atomic::AtomicU32::new(1),
                ticket_assembler: Mutex::new(ClientTicketGrantAssembler::new()),
                latest_resumption_ticket: Mutex::new(None),
                ticket_notify: Arc::new(Notify::new()),
                shaper: Mutex::new(BurstShaper::new(
                    shaper_seed,
                    ShaperConfig::for_mode(init_shaper_mode),
                    0,
                )),
                shaper_anchor: Instant::now(),
                timeout,
            }
        }

        fn current_mode(&self) -> VpnMode {
            VpnMode::from_u8(self.mode.load(Ordering::Relaxed))
        }

        fn ingest_ticket_frame(&self, frame: &[u8]) {
            if let Ok(mut asm) = self.ticket_assembler.lock() {
                if let Ok(Some(grant)) = asm.ingest_frame(frame) {
                    let raw = Zeroizing::new(grant.to_bytes().to_vec());
                    if let Ok(mut slot) = self.latest_resumption_ticket.lock() {
                        *slot = Some(raw);
                    }
                    self.ticket_notify.notify_waiters();
                }
            }
        }
    }

    /// Thread-safe UniFFI tunnel controller held by Android `PhazelVpnService` or iOS `NEPacketTunnelProvider`.
    #[derive(uniffi::Object)]
    pub struct MorphTunnel {
        runtime: Runtime,
        cfg: ValidatedConfig,
        multihop_exit: Option<ValidatedMultiHopExit>,
        commercial_grant: Option<VerifiedCommercialGrantInfo>,
        telemetry: Arc<AtomicTelemetry>,
        listener: Mutex<Option<Arc<dyn TunnelStateListener>>>,
        socket_protector: Mutex<Option<Arc<dyn TunnelSocketProtector>>>,
        connecting: AtomicBool,
        connect_aborted: AtomicBool,
        strict_zero_rsa_tls: AtomicBool,
        cancel_notify: Arc<Notify>,
        session: AsyncRwLock<Option<Arc<LiveSession>>>,
    }

    #[uniffi::export]
    impl MorphTunnel {
        /// Validate configuration and construct a disconnected `MorphTunnel` instance.
        #[uniffi::constructor]
        pub fn new(config: FfiTunnelConfig) -> Result<Self, FfiError> {
            Self::new_with_extra_tls_roots(config, Vec::new())
        }

        /// Construct a Zero-Trust Multi-Hop (`Client -> Entry -> Exit`) `MorphTunnel` instance
        /// encapsulating inner `X25519 + ML-KEM-1024` traffic inside `FRAME_FLAG_RELAY (0x04)`
        /// `MPR2` cells (`Faz K`, `CAT-01`).
        #[uniffi::constructor]
        pub fn new_multihop(
            entry_config: FfiTunnelConfig,
            exit_config: FfiMultiHopExitConfig,
        ) -> Result<Self, FfiError> {
            let mut tun = Self::new_with_extra_tls_roots(entry_config, Vec::new())?;
            tun.multihop_exit = Some(validate_multihop_exit(exit_config, tun.cfg.timeout)?);
            Ok(tun)
        }

        /// Construct a commercial OEM `MorphTunnel` instance gated by an offline hybrid PQ
        /// (`Ed25519 + NIST FIPS 204 ML-DSA-87`) `MPQG` license grant (`morphpq-gate`, `Faz Q` `C53-06`).
        #[uniffi::constructor]
        pub fn new_commercial_oem(
            config: FfiTunnelConfig,
            commercial_grant_bytes: Vec<u8>,
            authority_ed25519_pk: Vec<u8>,
            authority_mldsa87_pk: Vec<u8>,
        ) -> Result<Self, FfiError> {
            let receipt = verify_commercial_license_grant(
                commercial_grant_bytes,
                authority_ed25519_pk,
                authority_mldsa87_pk,
                FFI_OEM_REQUIRED_CAPABILITIES_MASK,
                current_unix_secs(),
            )?;
            Self::build_validated_tunnel(config, Vec::new(), Some(receipt))
        }

        /// Construct a Zero-Trust Multi-Hop commercial OEM `MorphTunnel` instance gated by an
        /// offline hybrid PQ (`Ed25519 + ML-DSA-87`) `MPQG` license grant (`Faz Q` `C53-06`).
        #[uniffi::constructor]
        pub fn new_multihop_commercial_oem(
            entry_config: FfiTunnelConfig,
            exit_config: FfiMultiHopExitConfig,
            commercial_grant_bytes: Vec<u8>,
            authority_ed25519_pk: Vec<u8>,
            authority_mldsa87_pk: Vec<u8>,
        ) -> Result<Self, FfiError> {
            let receipt = verify_commercial_license_grant(
                commercial_grant_bytes,
                authority_ed25519_pk,
                authority_mldsa87_pk,
                FFI_OEM_REQUIRED_CAPABILITIES_MASK,
                current_unix_secs(),
            )?;
            let mut tun = Self::build_validated_tunnel(entry_config, Vec::new(), Some(receipt))?;
            tun.multihop_exit = Some(validate_multihop_exit(exit_config, tun.cfg.timeout)?);
            Ok(tun)
        }

        /// Return the verified `MPQG` commercial OEM grant metadata bound to this tunnel (`None` in AGPLv3 mode).
        pub fn verified_commercial_grant(&self) -> Option<VerifiedCommercialGrantInfo> {
            self.commercial_grant.clone()
        }

        /// Register or replace a Kotlin/Swift UI state listener.
        pub fn set_state_listener(&self, listener: Option<Box<dyn TunnelStateListener>>) {
            if let Ok(mut guard) = self.listener.lock() {
                *guard = listener.map(Arc::from);
            }
        }

        /// Register or replace an Android `VpnService.protect(fd)` callback (`[AUDIT-13]`),
        /// ensuring every outbound UDP (`Shell 0/1` + `roam_network()`) and TCP (`Shell 2/3`)
        /// OS socket file descriptor is protected before sending or connecting.
        pub fn set_socket_protector(&self, protector: Option<Box<dyn TunnelSocketProtector>>) {
            if let Ok(mut guard) = self.socket_protector.lock() {
                *guard = protector.map(Arc::from);
            }
        }

        /// Toggle optional strict Zero-RSA leaf & handshake verification (`ZeroRsaLeafTls13Verifier`)
        /// for Shell 3 (`WssCdn`) TLS 1.3 connections (`false` by default for browser-parity CDN compatibility).
        pub fn set_strict_zero_rsa_tls(&self, strict: bool) {
            self.strict_zero_rsa_tls.store(strict, Ordering::Relaxed);
        }

        /// Query whether strict Zero-RSA leaf & handshake verification is enabled for Shell 3 (`WssCdn`).
        pub fn strict_zero_rsa_tls(&self) -> bool {
            self.strict_zero_rsa_tls.load(Ordering::Relaxed)
        }

        /// Enforce offline `MPQG` commercial OEM grant expiration and strict-mode requirements
        /// across both handshake establishment and active tunnel data-plane I/O (`M-04`).
        fn check_commercial_grant_active(&self) -> Result<(), FfiError> {
            if let Some(ref grant) = self.commercial_grant {
                if current_unix_secs() > grant.expires_at_unix {
                    return Err(FfiError::CryptoRejected {
                        detail: "commercial_grant_expired".to_string(),
                    });
                }
            } else if is_commercial_oem_required() {
                return Err(FfiError::InvalidConfig {
                    detail: "license_gate_rejected:commercial_oem_grant_required".to_string(),
                });
            }
            Ok(())
        }

        /// Establish a 1-RTT `True PQ-FS` MorphPQ tunnel and return the initial `TelemetrySnapshot`.
        ///
        /// State callbacks are ALWAYS invoked outside `runtime.block_on(...)` and with zero
        /// internal locks held (`AUD-26` / `CRB-14`), preventing re-entrant deadlocks and nested
        /// `block_on` panics when a listener calls `disconnect()` or `telemetry()`.
        pub fn connect(&self) -> Result<TelemetrySnapshot, FfiError> {
            self.check_commercial_grant_active()?;
            let already_connected = self
                .runtime
                .block_on(async { self.session.read().await.is_some() });
            if already_connected {
                return Err(FfiError::AlreadyConnected);
            }
            if self
                .connecting
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return Err(FfiError::AlreadyConnected);
            }

            struct ConnectingGuard<'a>(&'a AtomicBool);
            impl Drop for ConnectingGuard<'_> {
                fn drop(&mut self) {
                    self.0.store(false, Ordering::Release);
                }
            }
            let connecting_guard = ConnectingGuard(&self.connecting);
            self.connect_aborted.store(false, Ordering::Release);

            self.telemetry.set_state(TunnelState::Connecting);
            self.emit_state();

            let cancel = Arc::clone(&self.cancel_notify);
            let strict_zero_rsa = self.strict_zero_rsa_tls.load(Ordering::Relaxed);
            let protector = self.current_socket_protector();
            let res = self.runtime.block_on(async {
                tokio::select! {
                    biased;
                    _ = cancel.notified() => Err(FfiError::NotConnected),
                    r = establish_session_or_multihop(&self.cfg, self.multihop_exit.as_ref(), strict_zero_rsa, protector.as_ref()) => r,
                }
            });
            if self.connect_aborted.load(Ordering::Acquire) {
                self.telemetry.clear_connection();
                drop(connecting_guard);
                self.emit_state();
                return Err(FfiError::NotConnected);
            }
            match res {
                Ok((sess, handshake_dur)) => {
                    let v4_addr = Ipv4Addr::from(sess.server_meta.assigned_tun_v4);
                    let v6_addr = Ipv6Addr::from(sess.server_meta.assigned_tun_v6);
                    let ipv4 = if v4_addr.is_unspecified() {
                        String::new()
                    } else {
                        v4_addr.to_string()
                    };
                    let ipv6 = if v6_addr.is_unspecified() {
                        String::new()
                    } else {
                        v6_addr.to_string()
                    };
                    let active_shell = ActiveShell::from(sess.active_shell);
                    let keepalive = sess.server_meta.keepalive_sec;
                    let (ratchet_epoch, installed) = self.runtime.block_on(async {
                        let re = sess.ratchet.read().await.keys.ratchet_epoch;
                        let mut guard = self.session.write().await;
                        if guard.is_some() || self.connect_aborted.load(Ordering::Acquire) {
                            (re, false)
                        } else {
                            *guard = Some(Arc::new(sess));
                            (re, true)
                        }
                    });
                    if !installed {
                        drop(connecting_guard);
                        if self.connect_aborted.load(Ordering::Acquire) {
                            self.telemetry.clear_connection();
                            self.emit_state();
                            return Err(FfiError::NotConnected);
                        }
                        return Err(FfiError::AlreadyConnected);
                    }
                    self.telemetry.set_connected_meta(
                        active_shell,
                        handshake_dur.as_micros() as u64,
                        ipv4,
                        ipv6,
                        keepalive,
                        ratchet_epoch,
                    );
                    let snap = self.telemetry.snapshot();
                    drop(connecting_guard);
                    self.emit_state();
                    Ok(snap)
                }
                Err(e) => {
                    if self.connect_aborted.load(Ordering::Acquire) {
                        self.telemetry.clear_connection();
                    } else {
                        self.telemetry.set_state(TunnelState::Error);
                    }
                    drop(connecting_guard);
                    self.emit_state();
                    Err(e)
                }
            }
        }

        /// Reconnect in `< 60 ms` (`1 + 1` single-datagram `1,212 B -> 120 B` post-quantum resumption, `Faz S`)
        /// using a `1,284 B` one-time unlinkable ticket blob returned by `request_resumption_ticket()`.
        pub fn connect_with_resumption_ticket(
            &self,
            mut ticket_bytes: Vec<u8>,
        ) -> Result<TelemetrySnapshot, FfiError> {
            let grant_res = ClientResumptionGrant::from_bytes(&ticket_bytes);
            ticket_bytes.zeroize();
            let grant = grant_res.map_err(|_| FfiError::CryptoRejected {
                detail: "invalid_resumption_ticket_bytes".to_string(),
            })?;
            self.check_commercial_grant_active()?;
            if self.multihop_exit.is_some() {
                return Err(FfiError::InvalidConfig {
                    detail: "resumption_ticket_single_hop_udp_only".to_string(),
                });
            }
            let already_connected = self
                .runtime
                .block_on(async { self.session.read().await.is_some() });
            if already_connected {
                return Err(FfiError::AlreadyConnected);
            }
            if self
                .connecting
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return Err(FfiError::AlreadyConnected);
            }
            struct ConnectingGuard<'a>(&'a AtomicBool);
            impl Drop for ConnectingGuard<'_> {
                fn drop(&mut self) {
                    self.0.store(false, Ordering::Release);
                }
            }
            let connecting_guard = ConnectingGuard(&self.connecting);
            self.connect_aborted.store(false, Ordering::Release);
            self.telemetry.set_state(TunnelState::Connecting);
            self.emit_state();

            let cancel = Arc::clone(&self.cancel_notify);
            let protector = self.current_socket_protector();
            let res = self.runtime.block_on(async {
                tokio::select! {
                    biased;
                    _ = cancel.notified() => Err(FfiError::NotConnected),
                    r = connect_udp_resumption_ffi(&self.cfg, grant, protector.as_ref()) => r,
                }
            });
            match res {
                Ok((sess, handshake_dur)) => {
                    let v4_addr = Ipv4Addr::from(sess.server_meta.assigned_tun_v4);
                    let v6_addr = Ipv6Addr::from(sess.server_meta.assigned_tun_v6);
                    let ipv4 = if v4_addr.is_unspecified() { String::new() } else { v4_addr.to_string() };
                    let ipv6 = if v6_addr.is_unspecified() { String::new() } else { v6_addr.to_string() };
                    let active_shell = ActiveShell::from(sess.active_shell);
                    let keepalive = sess.server_meta.keepalive_sec;
                    let (ratchet_epoch, installed) = self.runtime.block_on(async {
                        let re = sess.ratchet.read().await.keys.ratchet_epoch;
                        let mut guard = self.session.write().await;
                        if guard.is_some() || self.connect_aborted.load(Ordering::Acquire) {
                            (re, false)
                        } else {
                            *guard = Some(Arc::new(sess));
                            (re, true)
                        }
                    });
                    if !installed {
                        drop(connecting_guard);
                        return Err(FfiError::AlreadyConnected);
                    }
                    self.telemetry.set_connected_meta(
                        active_shell,
                        handshake_dur.as_micros() as u64,
                        ipv4,
                        ipv6,
                        keepalive,
                        ratchet_epoch,
                    );
                    let snap = self.telemetry.snapshot();
                    drop(connecting_guard);
                    self.emit_state();
                    Ok(snap)
                }
                Err(e) => {
                    self.telemetry.set_state(TunnelState::Error);
                    drop(connecting_guard);
                    self.emit_state();
                    Err(e)
                }
            }
        }

        /// Request a fresh one-time `1,284 B` unlinkable PQ-Resumption ticket (`MPQT`) in-band (`Faz S`).
        pub fn request_resumption_ticket(&self, timeout_ms: u32) -> Result<Vec<u8>, FfiError> {
            let wait_dur = Duration::from_millis(u64::from(timeout_ms.clamp(50, 15_000)));
            self.runtime.block_on(async {
                let sess = self.current_session().await.ok_or(FfiError::NotConnected)?;
                if let Ok(mut slot) = sess.latest_resumption_ticket.lock() {
                    *slot = None;
                }
                let tx_wire = send_encrypted_frame_with_flags(
                    &sess,
                    FRAME_FLAG_KEEPALIVE,
                    &PQ_TICKET_REQUEST_MAGIC,
                    &self.telemetry,
                )
                .await?;
                self.telemetry.record_tx(tx_wire);

                let deadline = Instant::now() + wait_dur;
                loop {
                    if let Ok(mut slot) = sess.latest_resumption_ticket.lock() {
                        if let Some(raw) = slot.take() {
                            return Ok(raw.to_vec());
                        }
                    }
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return Err(FfiError::TransportIo {
                            detail: "resumption_ticket_timeout".to_string(),
                        });
                    }
                    // If a concurrent `recv_ip_packet` reader is active, `ticket_notify` fires;
                    // otherwise pump one inbound frame directly (`50 ms` slice) and queue any L3 data.
                    let notified = sess.ticket_notify.notified();
                    tokio::select! {
                        biased;
                        _ = notified => continue,
                        r = recv_decrypted_frame(&sess, rem.min(Duration::from_millis(100)), &self.telemetry) => {
                            if let Ok((plain, flags, wire_len)) = r {
                                if (flags & FRAME_FLAG_KEEPALIVE) != 0
                                    && plain.len() == PQ_TICKET_FRAME_LEN
                                    && plain.starts_with(&PQ_TICKET_GRANT_MAGIC)
                                {
                                    sess.ingest_ticket_frame(&plain);
                                    continue;
                                }
                                if (flags & FRAME_FLAG_CHAFF) == 0 && !((flags & FRAME_FLAG_KEEPALIVE) != 0 && plain.is_empty()) {
                                    let mut q = sess.pending_local_tun_rx.lock().await;
                                    if q.len() < 64 {
                                        q.push_back(plain);
                                        sess.local_tun_rx_notify.notify_one();
                                    }
                                    self.telemetry.record_rx(wire_len);
                                }
                            }
                        }
                    }
                }
            })
        }

        /// Take any background-assembled `1,284 B` one-time unlinkable PQ-Resumption ticket (`None` if none ready).
        pub fn take_resumption_ticket(&self) -> Option<Vec<u8>> {
            self.runtime.block_on(async {
                let sess = self.current_session().await?;
                let mut slot = sess.latest_resumption_ticket.lock().ok()?;
                slot.take().map(|z| z.to_vec())
            })
        }

        /// Gracefully close the active tunnel and zeroize all ephemeral session keys in RAM.
        pub fn disconnect(&self) -> TelemetrySnapshot {
            self.connect_aborted.store(true, Ordering::Release);
            self.cancel_notify.notify_waiters();
            self.runtime.block_on(async {
                let mut guard = self.session.write().await;
                    if let Some(sess) = guard.take() {
                        // Wake any blocked UDP reader (including outer Multi-Hop transport) before dropping (`CE-05`/`CE-13`).
                        sess.roam_notify.notify_waiters();
                        if let SplitTransport::MultiHop { outer, .. } = &sess.transport {
                            outer.roam_notify.notify_waiters();
                        }
                    }
            });
            self.telemetry.clear_connection();
            self.emit_state();
            self.telemetry.snapshot()
        }

        /// Switch Phazel smart mode (`Gaming` / `Surf` / `Workflow` / `MaxPrivacy`) live without reconnecting.
        pub fn set_mode(&self, mode: VpnMode) -> TelemetrySnapshot {
            self.runtime.block_on(async {
                if let Some(sess) = self.current_session().await {
                    sess.mode.store(mode.as_u8(), Ordering::Relaxed);
                    let target_shaper = if mode == VpnMode::MaxPrivacy {
                        ShaperMode::AdaptiveDaita
                    } else {
                        ShaperMode::Off
                    };
                    let now_us = sess.shaper_anchor.elapsed().as_micros() as u64;
                    if let Ok(mut sh) = sess.shaper.lock() {
                        sh.set_mode(target_shaper, now_us);
                    }
                }
            });
            self.telemetry.set_mode(mode);
            self.emit_state();
            self.telemetry.snapshot()
        }

        /// Return the shell-aware effective inner L3 MTU (`1,197 / 1,178 / 1,150 / 1,143 B` for
        /// `Shell 0/1/2/3`) over a `1,280 B` IPv6/CGNAT outer link (`1,280` when disconnected).
        pub fn recommended_inner_mtu(&self) -> u16 {
            self.runtime.block_on(async {
                self.current_session()
                    .await
                    .map(|s| effective_session_inner_mtu(&s))
                    .unwrap_or(1_280)
            })
        }

        /// Query whether this `MorphTunnel` is configured for Zero-Trust Multi-Hop (`Entry != Exit`).
        pub fn is_multihop(&self) -> bool {
            self.multihop_exit.is_some()
        }

        /// Switch the live Application Morphology / DAITA profile (`Off`, `AdaptiveDaita`, `Paranoid`,
        /// `InteractiveRtc`, `Http3AdaptiveStream`, `IsochronousCells`) on both inner and outer hops (`Faz K`).
        pub fn set_shaper_profile(&self, profile: FfiShaperProfile) -> TelemetrySnapshot {
            let core_mode = profile.to_core();
            self.runtime.block_on(async {
                if let Some(sess) = self.current_session().await {
                    let now_us = sess.shaper_anchor.elapsed().as_micros() as u64;
                    if let Ok(mut sh) = sess.shaper.lock() {
                        sh.set_mode(core_mode, now_us);
                    }
                    if let SplitTransport::MultiHop {
                        outer, isochronous, ..
                    } = &sess.transport
                    {
                        let out_us = outer.shaper_anchor.elapsed().as_micros() as u64;
                        if let Ok(mut osh) = outer.shaper.lock() {
                            osh.set_mode(core_mode, out_us);
                        }
                        if core_mode != ShaperMode::Off {
                            isochronous.store(true, Ordering::Relaxed);
                        }
                    }
                }
            });
            self.emit_state();
            self.telemetry.snapshot()
        }

        /// Flush any due cadence/tail `FRAME_FLAG_CHAFF` frame scheduled by the active morphology profile.
        pub fn flush_due_chaff(&self) -> Result<u32, FfiError> {
            self.runtime.block_on(async {
                let sess = self.current_session().await.ok_or(FfiError::NotConnected)?;
                let due_opt = {
                    let now_us = sess.shaper_anchor.elapsed().as_micros() as u64;
                    sess.shaper
                        .lock()
                        .ok()
                        .and_then(|mut sh| sh.poll_due(now_us, false))
                };
                if let Some(tlen) = due_opt {
                    let n = send_encrypted_frame_with_flags(
                        &sess,
                        FRAME_FLAG_CHAFF,
                        &tlen.to_le_bytes(),
                        &self.telemetry,
                    )
                    .await?;
                    Ok(n as u32)
                } else {
                    Ok(0)
                }
            })
        }

        /// Emit a hop-local `MPR2` `RELAY_CELL_FLAG_COVER` isochronous `1,177 B` cell absorbed at `Entry`
        /// (`0` egress packets sent to `Exit`, defeating `Client<->Entry` vs `Entry<->Exit` packet-count correlation).
        pub fn send_hop_cover_cell(&self) -> Result<u32, FfiError> {
            self.runtime.block_on(async {
                let sess = self.current_session().await.ok_or(FfiError::NotConnected)?;
                match &sess.transport {
                    SplitTransport::MultiHop {
                        outer,
                        exit_endpoint,
                        ..
                    } => {
                        let mut cell_buf = vec![0u8; ISOCHRONOUS_RELAY_CELL_LEN];
                        let n = encode_relay_cell_into(
                            *exit_endpoint,
                            &[],
                            true,
                            true,
                            &mut cell_buf,
                        )
                        .map_err(|_| FfiError::CryptoRejected {
                            detail: "encode_hop_cover_failed".to_string(),
                        })?;
                        cell_buf.truncate(n);
                        let wire = send_encrypted_frame_with_flags(
                            outer,
                            FRAME_FLAG_RELAY,
                            &cell_buf,
                            &self.telemetry,
                        )
                        .await?;
                        Ok(wire as u32)
                    }
                    _ => Err(FfiError::InvalidConfig {
                        detail: "hop_cover_requires_multihop_session".to_string(),
                    }),
                }
            })
        }

        /// Execute a live zero-loss in-band `X25519 + ML-KEM-1024` `PQ-PCS` asymmetric rekey (`0x80`, `Faz K` `CAT-01`)
        /// without dropping the tunnel, changing virtual TUN IPs, or losing interleaved downlink L3 packets.
        pub fn trigger_pq_rekey(&self) -> Result<u64, FfiError> {
            let new_epoch = self.runtime.block_on(async {
                let sess = self.current_session().await.ok_or(FfiError::NotConnected)?;
                let rekey_id = sess.next_pq_rekey_id.fetch_add(1, Ordering::Relaxed);
                if rekey_id == 0 {
                    return Err(FfiError::CryptoRejected {
                        detail: "pq_rekey_id_exhausted".to_string(),
                    });
                }
                let (c_rekey, init_frags) = ClientPqRekey::initiate(&mut OsRng, rekey_id).map_err(|_| {
                    FfiError::CryptoRejected {
                        detail: "pq_rekey_initiate_failed".to_string(),
                    }
                })?;
                {
                    let mut guard = sess.active_pq_rekey.lock().await;
                    *guard = Some(c_rekey);
                }
                for frag in &init_frags {
                    send_encrypted_frame_with_flags(&sess, FRAME_FLAG_PQ_REKEY, frag, &self.telemetry)
                        .await?;
                }
                let deadline = Instant::now() + sess.timeout;
                loop {
                    if sess.active_pq_rekey.lock().await.is_none() {
                        let ep = sess.ratchet.read().await.keys.ratchet_epoch;
                        return Ok(ep);
                    }
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        *sess.active_pq_rekey.lock().await = None;
                        return Err(FfiError::TransportIo {
                            detail: "pq_rekey_timeout".to_string(),
                        });
                    }
                    let (plain, flags, wire_len) =
                        match recv_decrypted_frame(&sess, rem, &self.telemetry).await {
                            Ok(v) => v,
                            Err(err) => {
                                if sess.active_shell.is_udp_transport()
                                    && matches!(err, FfiError::CryptoRejected { .. })
                                {
                                    continue;
                                }
                                *sess.active_pq_rekey.lock().await = None;
                                return Err(err);
                            }
                        };
                    if (flags & FRAME_FLAG_PQ_REKEY) != 0 {
                        if let Some(ep) =
                            ingest_pq_rekey_resp_frame(&sess, &plain, &self.telemetry).await
                        {
                            return Ok(ep);
                        }
                        continue;
                    }
                    if (flags & FRAME_FLAG_PATH_CHALLENGE) != 0 && plain.len() == PATH_TOKEN_LEN {
                        let _ = send_encrypted_frame_with_flags(
                            &sess,
                            FRAME_FLAG_PATH_RESPONSE,
                            &plain,
                            &self.telemetry,
                        )
                        .await;
                        continue;
                    }
                    if (flags & FRAME_FLAG_CHAFF) != 0
                        || ((flags & FRAME_FLAG_KEEPALIVE) != 0 && plain.is_empty())
                        || ((flags & FRAME_FLAG_PATH_RESPONSE) != 0
                            && plain.len() == PATH_TOKEN_LEN)
                    {
                        continue;
                    }
                    // Buffer interleaved downlink L3 packet so 0 packets are dropped during PQ-PCS!
                    self.telemetry.record_rx(wire_len);
                    let mut q = sess.pending_local_tun_rx.lock().await;
                    if q.len() < 128 {
                        q.push_back(plain);
                    }
                    drop(q);
                    sess.local_tun_rx_notify.notify_one();
                }
            })?;
            self.emit_state();
            Ok(new_epoch)
        }

        /// Encrypt and transmit one raw L3 IPv4/IPv6 packet read from Android `VpnService` TUN
        /// (clamping outbound TCP `SYN` MSS in place to the active shell's effective outer-MTU budget).
        /// Full-duplex across UDP, TCP Shell 2, and TCP/TLS Shell 3: never blocks behind `recv_ip_packet()`.
        pub fn send_ip_packet(&self, mut ip_packet: Vec<u8>) -> Result<u32, FfiError> {
            self.check_commercial_grant_active()?;
            self.runtime.block_on(async {
                let sess = self.current_session().await.ok_or(FfiError::NotConnected)?;
                let eff_mtu = effective_session_inner_mtu(&sess);
                clamp_tcp_mss_in_place(&mut ip_packet, eff_mtu);
                if ip_packet.len() > usize::from(eff_mtu) {
                    if let Some(ptb) =
                        synthesize_local_icmp_ptb(&ip_packet, &sess.server_meta, eff_mtu)
                    {
                        let mut q = sess.pending_local_tun_rx.lock().await;
                        if q.len() >= 32 {
                            q.pop_front();
                        }
                        q.push_back(ptb);
                        drop(q);
                        sess.local_tun_rx_notify.notify_one();
                        return Ok(0);
                    }
                }
                match send_encrypted_frame(&sess, &ip_packet, &self.telemetry).await {
                    Ok(wire_len) => {
                        self.telemetry.record_tx(wire_len);
                        let mut chaff_lens = [0u16; 3];
                        let mut chaff_cnt = 0usize;
                        if let Ok(mut sh) = sess.shaper.lock() {
                            if sh.mode() != ShaperMode::Off {
                                let now_us = sess.shaper_anchor.elapsed().as_micros() as u64;
                                let imm = sh.on_real_tx(ip_packet.len(), now_us, false);
                                for &tlen in imm
                                    .target_inner_lens
                                    .iter()
                                    .take(usize::from(imm.count).min(2))
                                {
                                    chaff_lens[chaff_cnt] = tlen;
                                    chaff_cnt += 1;
                                }
                                if let Some(due) = sh.poll_due(now_us, false) {
                                    chaff_lens[chaff_cnt] = due;
                                    chaff_cnt += 1;
                                }
                            }
                        }
                        for &tlen in &chaff_lens[..chaff_cnt] {
                            let _ = send_encrypted_frame_with_flags(
                                &sess,
                                FRAME_FLAG_CHAFF,
                                &tlen.to_le_bytes(),
                                &self.telemetry,
                            )
                            .await;
                        }
                        Ok(wire_len as u32)
                    }
                    Err(err) => {
                        if is_tcp_stream_poisoning_error(&err) {
                            self.invalidate_session(&sess).await;
                        }
                        Err(err)
                    }
                }
            })
        }

        /// Transmit an authenticated empty keepalive frame (`FRAME_FLAG_KEEPALIVE = 0x08`) to refresh
        /// server session liveness and NAT bindings without injecting an L3 IP packet (`AUDIT-FIX-5`).
        pub fn send_keepalive(&self) -> Result<u32, FfiError> {
            self.check_commercial_grant_active()?;
            self.runtime.block_on(async {
                let sess = self.current_session().await.ok_or(FfiError::NotConnected)?;
                match send_encrypted_frame_with_flags(
                    &sess,
                    FRAME_FLAG_KEEPALIVE,
                    &[],
                    &self.telemetry,
                )
                .await
                {
                    Ok(wire_len) => {
                        self.telemetry.record_tx(wire_len);
                        Ok(wire_len as u32)
                    }
                    Err(err) => {
                        if is_tcp_stream_poisoning_error(&err) {
                            self.invalidate_session(&sess).await;
                        }
                        Err(err)
                    }
                }
            })
        }

        /// Receive, decrypt, replay-verify, and unpad the next inbound L3 IP packet for Android TUN,
        /// transparently skipping empty authenticated keepalive frames (`AUDIT-FIX-5`) and returning
        /// any locally synthesized RFC 1191 / RFC 4443 `Packet Too Big` PMTUD feedback immediately (`[AUDIT-12]`).
        pub fn recv_ip_packet(&self, timeout_ms: u32) -> Result<Vec<u8>, FfiError> {
            self.check_commercial_grant_active()?;
            let wait = Duration::from_millis(timeout_ms.clamp(50, 30_000) as u64);
            let deadline = Instant::now() + wait;
            self.runtime.block_on(async {
                let sess = self.current_session().await.ok_or(FfiError::NotConnected)?;
                loop {
                    if let Some(local_icmp) = sess.pending_local_tun_rx.lock().await.pop_front() {
                        return Ok(local_icmp);
                    }
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return Err(FfiError::TransportIo {
                            detail: "recv_timeout".to_string(),
                        });
                    }
                    let rx_res = tokio::select! {
                        biased;
                        _ = sess.local_tun_rx_notify.notified() => continue,
                        r = recv_decrypted_frame(&sess, rem, &self.telemetry) => r,
                    };
                    match rx_res {
                        Ok((mut plain, flags, wire_len)) => {
                            if (flags & FRAME_FLAG_PATH_CHALLENGE) != 0
                                && plain.len() == PATH_TOKEN_LEN
                            {
                                let _ = send_encrypted_frame_with_flags(
                                    &sess,
                                    FRAME_FLAG_PATH_RESPONSE,
                                    &plain,
                                    &self.telemetry,
                                )
                                .await;
                                continue;
                            }
                            if (flags & FRAME_FLAG_PQ_REKEY) != 0 {
                                let _ =
                                    ingest_pq_rekey_resp_frame(&sess, &plain, &self.telemetry)
                                        .await;
                                continue;
                            }
                            if (flags & FRAME_FLAG_CHAFF) != 0 {
                                continue;
                            }
                            if (flags & FRAME_FLAG_KEEPALIVE) != 0
                                && plain.len() == PQ_TICKET_FRAME_LEN
                                && plain.starts_with(&PQ_TICKET_GRANT_MAGIC)
                            {
                                sess.ingest_ticket_frame(&plain);
                                continue;
                            }
                            if ((flags & FRAME_FLAG_KEEPALIVE) != 0 && plain.is_empty())
                                || ((flags & FRAME_FLAG_PATH_RESPONSE) != 0
                                    && plain.len() == PATH_TOKEN_LEN)
                            {
                                continue;
                            }
                            if let Ok(mut sh) = sess.shaper.lock() {
                                if sh.mode() != ShaperMode::Off {
                                    let now_us = sess.shaper_anchor.elapsed().as_micros() as u64;
                                    sh.on_real_rx(plain.len(), now_us);
                                }
                            }
                            clamp_tcp_mss_in_place(
                                &mut plain,
                                effective_inner_mtu_for_shell(sess.active_shell),
                            );
                            self.telemetry.record_rx(wire_len);
                            return Ok(plain);
                        }
                        Err(err) => {
                            // DOS-07: Off-path spoofed/corrupted UDP datagrams or duplicate cellular
                            // UDP packets (`CryptoRejected`) MUST be silently dropped on UDP shells
                            // without aborting the active TUN receive loop.
                            if sess.active_shell.is_udp_transport()
                                && matches!(err, FfiError::CryptoRejected { .. })
                            {
                                continue;
                            }
                            if is_tcp_stream_poisoning_error(&err) {
                                self.invalidate_session(&sess).await;
                            }
                            return Err(err);
                        }
                    }
                }
            })
        }

        /// Vectorized `32`-packet L3 TUN uplink batch transmitter (`Faz R`):
        /// Crosses the JNI/Swift/C FFI & Tokio boundary ONCE for an entire burst of L3 packets,
        /// returning the total wire bytes transmitted.
        pub fn send_ip_packets_batch(&self, ip_packets: Vec<Vec<u8>>) -> Result<u32, FfiError> {
            let mut total_wire: u32 = 0;
            for pkt in ip_packets {
                if pkt.is_empty() {
                    continue;
                }
                let sent = self.send_ip_packet(pkt)?;
                total_wire = total_wire.saturating_add(sent);
            }
            Ok(total_wire)
        }

        /// Vectorized `32`-packet L3 TUN downlink batch receiver (`Faz R`):
        /// Waits up to `first_timeout_ms` for the head packet, then drains up to `max_packets - 1`
        /// additional ready packets using a minimal `1 ms` burst poll without stalling delivery.
        pub fn recv_ip_packets_batch(
            &self,
            max_packets: u32,
            first_timeout_ms: u32,
        ) -> Result<Vec<Vec<u8>>, FfiError> {
            let cap = (max_packets.clamp(1, 64)) as usize;
            let mut out = Vec::with_capacity(cap);
            let head = self.recv_ip_packet(first_timeout_ms)?;
            out.push(head);
            for _ in 1..cap {
                match self.recv_ip_packet(1) {
                    Ok(pkt) => out.push(pkt),
                    Err(FfiError::TransportIo { ref detail }) if detail == "recv_timeout" => break,
                    Err(_) => break,
                }
            }
            Ok(out)
        }

        /// Round-trip encrypted tunnel echo probe (verifies full TX -> Server -> RX + ReplayWindow)
        /// and updates `last_rtt_us` in telemetry.
        pub fn echo_probe(&self, payload: Vec<u8>) -> Result<Vec<u8>, FfiError> {
            self.runtime.block_on(async {
                let sess = self.current_session().await.ok_or(FfiError::NotConnected)?;
                let started = Instant::now();
                let tx_wire = match send_encrypted_frame(&sess, &payload, &self.telemetry).await {
                    Ok(n) => n,
                    Err(err) => {
                        if is_tcp_stream_poisoning_error(&err) {
                            self.invalidate_session(&sess).await;
                        }
                        return Err(err);
                    }
                };
                self.telemetry.record_tx(tx_wire);
                let deadline = Instant::now() + sess.timeout;
                loop {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return Err(FfiError::TransportIo {
                            detail: "recv_timeout".to_string(),
                        });
                    }
                    let (rx_plain, flags, rx_wire) =
                        match recv_decrypted_frame(&sess, rem, &self.telemetry).await {
                            Ok(v) => v,
                            Err(err) => {
                                if sess.active_shell.is_udp_transport()
                                    && matches!(err, FfiError::CryptoRejected { .. })
                                {
                                    continue;
                                }
                                if is_tcp_stream_poisoning_error(&err) {
                                    self.invalidate_session(&sess).await;
                                }
                                return Err(err);
                            }
                        };
                    if (flags & FRAME_FLAG_PATH_CHALLENGE) != 0
                        && rx_plain.len() == PATH_TOKEN_LEN
                    {
                        let _ = send_encrypted_frame_with_flags(
                            &sess,
                            FRAME_FLAG_PATH_RESPONSE,
                            &rx_plain,
                            &self.telemetry,
                        )
                        .await;
                        continue;
                    }
                    if (flags & FRAME_FLAG_PQ_REKEY) != 0 {
                        let _ =
                            ingest_pq_rekey_resp_frame(&sess, &rx_plain, &self.telemetry).await;
                        continue;
                    }
                    if (flags & FRAME_FLAG_CHAFF) != 0 {
                        continue;
                    }
                    if (flags & FRAME_FLAG_KEEPALIVE) != 0
                        && rx_plain.len() == PQ_TICKET_FRAME_LEN
                        && rx_plain.starts_with(&PQ_TICKET_GRANT_MAGIC)
                    {
                        sess.ingest_ticket_frame(&rx_plain);
                        continue;
                    }
                    if ((flags & FRAME_FLAG_KEEPALIVE) != 0 && rx_plain.is_empty())
                        || ((flags & FRAME_FLAG_PATH_RESPONSE) != 0
                            && rx_plain.len() == PATH_TOKEN_LEN)
                    {
                        continue;
                    }
                    let rtt_us = started.elapsed().as_micros() as u64;
                    self.telemetry.record_rx(rx_wire);
                    self.telemetry.record_rtt_us(rtt_us);
                    return Ok(rx_plain);
                }
            })
        }

        /// Trigger zero-drop mobile handover (`Wi-Fi <-> 5G`) by atomically rebinding the UDP socket
        /// while preserving the active `Rotating Session ID` cryptographic session.
        pub fn roam_network(&self) -> Result<TelemetrySnapshot, FfiError> {
            let protector = self.current_socket_protector();
            self.runtime.block_on(async {
                let sess = self.current_session().await.ok_or(FfiError::NotConnected)?;
                match &sess.transport {
                    SplitTransport::Udp {
                        socket,
                        server_addr,
                        quic_mask,
                        ..
                    } => {
                        let cur_dst = server_addr
                            .read()
                            .map(|g| *g)
                            .unwrap_or(sess.remote_addr);
                        let new_sock = bind_protected_udp_socket(
                            cur_dst,
                            protector.as_ref(),
                            "roam_udp_bind_failed",
                        )?;
                        // Rotate Shell 1 outer QUIC DCID AND advance inner symmetric ratchet (`sid_key`
                        // -> `rotating_sid`) across Wi-Fi <-> 5G roaming (`P0-03`).
                        quic_mask.rotate_connection_dcid();
                        {
                            let mut st = sess.ratchet.write().await;
                            let prev_epoch = st.keys.ratchet_epoch;
                            let epoch = st.advance_local(Instant::now());
                            if epoch != prev_epoch {
                                sess.bytes_since_ratchet.store(0, Ordering::Relaxed);
                                self.telemetry.set_ratchet_epoch(epoch);
                            }
                        }
                        {
                            let mut sock_guard = socket.write().await;
                            *sock_guard = Arc::new(new_sock);
                        }
                        // Wake any blocked UDP reader so it immediately switches to the new socket,
                        // then transmit an 8-byte authenticated PATH_CHALLENGE probe (`DOS-05` / `CE-13`)
                        // because empty keepalive frames are intentionally barred from updating `peer_addr`.
                        sess.roam_notify.notify_waiters();
                        let mut path_token = [0u8; PATH_TOKEN_LEN];
                        OsRng.fill_bytes(&mut path_token);
                        let _ = send_path_challenge_probe(&sess, &path_token, &self.telemetry).await;
                        self.telemetry.record_roam();
                    }
                    SplitTransport::MultiHop { outer, .. } => {
                        match &outer.transport {
                            SplitTransport::Udp {
                                socket,
                                server_addr,
                                quic_mask,
                                ..
                            } => {
                                let cur_dst = server_addr
                                    .read()
                                    .map(|g| *g)
                                    .unwrap_or(outer.remote_addr);
                                let new_sock = bind_protected_udp_socket(
                                    cur_dst,
                                    protector.as_ref(),
                                    "roam_udp_bind_failed",
                                )?;
                                quic_mask.rotate_connection_dcid();
                                {
                                    let mut st = outer.ratchet.write().await;
                                    let prev_epoch = st.keys.ratchet_epoch;
                                    let epoch = st.advance_local(Instant::now());
                                    if epoch != prev_epoch {
                                        outer.bytes_since_ratchet.store(0, Ordering::Relaxed);
                                    }
                                }
                                {
                                    let mut sock_guard = socket.write().await;
                                    *sock_guard = Arc::new(new_sock);
                                }
                                outer.roam_notify.notify_waiters();
                                let mut path_token = [0u8; PATH_TOKEN_LEN];
                                OsRng.fill_bytes(&mut path_token);
                                let _ = send_path_challenge_probe(outer, &path_token, &self.telemetry).await;
                                self.telemetry.record_roam();
                            }
                            _ => {
                                return Err(FfiError::RoamUnsupported {
                                    detail: "roam_unsupported_outer_transport".to_string(),
                                });
                            }
                        }
                    }
                    _ => {
                        return Err(FfiError::RoamUnsupported {
                            detail: "roam_unsupported_transport".to_string(),
                        });
                    }
                }
                Ok(())
            })?;
            self.emit_state();
            Ok(self.telemetry.snapshot())
        }

        /// Dynamic Multi-Port Agility (`Faz S`): seamlessly migrate the active UDP tunnel to a new
        /// server UDP endpoint (`host:port`) while rotating outer Shell 1 DCID + inner symmetric
        /// `rotating_sid` ratchet with zero packet drop and zero handshake RTT.
        pub fn hop_udp_endpoint(&self, new_udp_endpoint: String) -> Result<TelemetrySnapshot, FfiError> {
            let protector = self.current_socket_protector();
            self.runtime.block_on(async {
                let addrs = resolve_addrs(new_udp_endpoint.trim()).await?;
                let new_dst = *addrs.first().ok_or_else(|| FfiError::TransportIo {
                    detail: "dns_empty".to_string(),
                })?;
                let sess = self.current_session().await.ok_or(FfiError::NotConnected)?;
                let target_sess = match &sess.transport {
                    SplitTransport::MultiHop { outer, .. } => outer.as_ref(),
                    _ => sess.as_ref(),
                };
                match &target_sess.transport {
                    SplitTransport::Udp {
                        socket,
                        server_addr,
                        quic_mask,
                        ..
                    } => {
                        let new_sock = bind_protected_udp_socket(
                            new_dst,
                            protector.as_ref(),
                            "hop_udp_bind_failed",
                        )?;
                        quic_mask.rotate_connection_dcid();
                        {
                            let mut st = target_sess.ratchet.write().await;
                            let prev_epoch = st.keys.ratchet_epoch;
                            let epoch = st.advance_local(Instant::now());
                            if epoch != prev_epoch {
                                target_sess.bytes_since_ratchet.store(0, Ordering::Relaxed);
                                self.telemetry.set_ratchet_epoch(epoch);
                            }
                        }
                        if let Ok(mut dst_guard) = server_addr.write() {
                            *dst_guard = new_dst;
                        }
                        {
                            let mut sock_guard = socket.write().await;
                            *sock_guard = Arc::new(new_sock);
                        }
                        target_sess.roam_notify.notify_waiters();
                        let mut path_token = [0u8; PATH_TOKEN_LEN];
                        OsRng.fill_bytes(&mut path_token);
                        let _ = send_path_challenge_probe(target_sess, &path_token, &self.telemetry).await;
                        self.telemetry.record_roam();
                        Ok(())
                    }
                    _ => Err(FfiError::RoamUnsupported {
                        detail: "hop_udp_requires_udp_transport".to_string(),
                    }),
                }
            })?;
            self.emit_state();
            Ok(self.telemetry.snapshot())
        }

        /// Advance the one-way symmetric PFS ratchet immediately and return the new ratchet epoch.
        /// Enforces the `E+2` lock while awaiting peer confirmation (`AUDIT-FIX-5`).
        pub fn force_ratchet(&self) -> Result<u64, FfiError> {
            let epoch = self.runtime.block_on(async {
                let sess = self.current_session().await.ok_or(FfiError::NotConnected)?;
                let mut st = sess.ratchet.write().await;
                let prev_epoch = st.keys.ratchet_epoch;
                let epoch = st.advance_local(Instant::now());
                if epoch != prev_epoch {
                    sess.bytes_since_ratchet.store(0, Ordering::Relaxed);
                }
                Ok::<u64, FfiError>(epoch)
            })?;
            self.telemetry.set_ratchet_epoch(epoch);
            self.emit_state();
            Ok(epoch)
        }

        /// Lock-free read of live tunnel telemetry for the mobile UI HUD.
        pub fn telemetry(&self) -> TelemetrySnapshot {
            self.telemetry.snapshot()
        }

        /// Return the exact numeric remote IP literal (`IPv4` or `IPv6`) of the active socket
        /// so iOS/Android OS route exclusions never perform a racy second DNS lookup (`CE-08`).
        pub fn connected_remote_ip_string(&self) -> Option<String> {
            self.connected_remote_ip().map(|ip| ip.to_string())
        }
    }

    impl MorphTunnel {
        /// Rust-only constructor allowing caller-supplied DER root certificates (e.g. local TLS 1.3
        /// `wss://` E2E tests) without altering the UniFFI public surface.
        pub fn new_with_extra_tls_roots(
            config: FfiTunnelConfig,
            extra_tls_roots_der: Vec<Vec<u8>>,
        ) -> Result<Self, FfiError> {
            if is_commercial_oem_required() {
                return Err(FfiError::InvalidConfig {
                    detail: "license_gate_rejected:commercial_oem_grant_required".to_string(),
                });
            }
            #[cfg(feature = "commercial-oem-gate")]
            enforce_runtime_license_gate(
                &RuntimeLicenseMode::default(),
                CAP_LAYER2_WIRE_SHELLS | CAP_LAYER2_FFI_SDK,
                0,
                current_unix_secs(),
            )
            .map_err(|e| FfiError::InvalidConfig {
                detail: format!("license_gate_rejected:{e}"),
            })?;
            Self::build_validated_tunnel(config, extra_tls_roots_der, None)
        }

        fn build_validated_tunnel(
            config: FfiTunnelConfig,
            extra_tls_roots_der: Vec<Vec<u8>>,
            commercial_grant: Option<VerifiedCommercialGrantInfo>,
        ) -> Result<Self, FfiError> {
            let validated = validate_config(config, extra_tls_roots_der)?;
            let initial_mode = validated.initial_mode;
            let mut rt_builder = RuntimeBuilder::new_multi_thread();
            #[cfg(target_os = "ios")]
            {
                // Stay well under iOS NEPacketTunnelProvider's 50 MB Jetsam memory cap (`CE-14`).
                rt_builder.worker_threads(1).thread_stack_size(512 * 1024);
            }
            #[cfg(not(target_os = "ios"))]
            {
                rt_builder.worker_threads(2);
            }
            let runtime = rt_builder
                .enable_all()
                .thread_name("morphpq-ffi")
                .build()
                .map_err(|_| FfiError::RuntimeFailed {
                    detail: "runtime_init_failed".to_string(),
                })?;

            Ok(Self {
                runtime,
                cfg: validated,
                multihop_exit: None,
                commercial_grant,
                telemetry: Arc::new(AtomicTelemetry::new(initial_mode)),
                listener: Mutex::new(None),
                socket_protector: Mutex::new(None),
                connecting: AtomicBool::new(false),
                connect_aborted: AtomicBool::new(false),
                strict_zero_rsa_tls: AtomicBool::new(false),
                cancel_notify: Arc::new(Notify::new()),
                session: AsyncRwLock::new(None),
            })
        }

        /// Rust-only accessor returning the exact remote IP address of the currently established
        /// socket (`Shell 0/1/2/3`) so desktop OS routing never performs a racy second DNS lookup (`CE-08`).
        pub fn connected_remote_ip(&self) -> Option<IpAddr> {
            self.runtime.block_on(async {
                self.session
                    .read()
                    .await
                    .as_ref()
                    .map(|sess| sess.remote_addr.ip())
            })
        }

        /// Rust-only accessor returning the exact remote `SocketAddr` of the active session.
        pub fn connected_remote_addr(&self) -> Option<SocketAddr> {
            self.runtime.block_on(async {
                self.session
                    .read()
                    .await
                    .as_ref()
                    .map(|sess| sess.remote_addr)
            })
        }

        async fn current_session(&self) -> Option<Arc<LiveSession>> {
            self.session.read().await.as_ref().map(Arc::clone)
        }

        fn current_socket_protector(&self) -> Option<Arc<dyn TunnelSocketProtector>> {
            self.socket_protector
                .lock()
                .ok()
                .and_then(|guard| guard.as_ref().map(Arc::clone))
        }

        async fn invalidate_session(&self, poisoned: &Arc<LiveSession>) {
            let mut guard = self.session.write().await;
            if guard
                .as_ref()
                .is_some_and(|cur| Arc::ptr_eq(cur, poisoned))
            {
                if let Some(old) = guard.take() {
                    old.roam_notify.notify_waiters();
                    old.local_tun_rx_notify.notify_waiters();
                }
                self.telemetry.clear_connection();
            }
        }

        fn emit_state(&self) {
            let cb = self
                .listener
                .lock()
                .ok()
                .and_then(|guard| guard.as_ref().map(Arc::clone));
            if let Some(listener) = cb {
                let snap = self.telemetry.snapshot();
                listener.on_state_changed(snap);
            }
        }
    }

    fn is_tcp_stream_poisoning_error(err: &FfiError) -> bool {
        matches!(
            err,
            FfiError::TransportIo { detail }
                if matches!(
                    detail.as_str(),
                    "shell2_write_timeout"
                        | "shell2_write_failed"
                        | "shell2_read_failed"
                        | "shell3_write_timeout"
                        | "shell3_write_failed"
                        | "shell3_read_failed"
                )
        )
    }

    static COMMERCIAL_OEM_REQUIRED: AtomicBool =
        AtomicBool::new(cfg!(feature = "commercial-oem-strict"));

    /// Require every `MorphTunnel` instance in this process to carry a verified hybrid PQ
    /// (`Ed25519 + ML-DSA-87`) `MPQG` commercial OEM grant (`Faz Q` `C53-06`).
    /// When compiled with `--features commercial-oem-strict`, this gate is permanently locked `true`.
    #[uniffi::export]
    pub fn set_commercial_oem_required(required: bool) {
        let locked = cfg!(feature = "commercial-oem-strict") || required;
        COMMERCIAL_OEM_REQUIRED.store(locked, Ordering::SeqCst);
    }

    /// Query whether strict offline `MPQG` commercial OEM license enforcement is active.
    #[uniffi::export]
    pub fn is_commercial_oem_required() -> bool {
        cfg!(feature = "commercial-oem-strict")
            || COMMERCIAL_OEM_REQUIRED.load(Ordering::SeqCst)
    }

    /// Verified offline hybrid PQ commercial OEM license grant metadata returned to Kotlin/Swift.
    #[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
    pub struct VerifiedCommercialGrantInfo {
        pub grant_serial: u64,
        pub licensee_org: String,
        pub product_id: String,
        pub allowed_layers_mask: u32,
        pub max_nodes: u32,
        pub expires_at_unix: u64,
        pub authority_anchor_hex: String,
    }

    #[cfg(all(test, feature = "commercial-oem-gate-test"))]
    fn verify_commercial_license_grant_against_anchor_for_test(
        grant_bytes: Vec<u8>,
        authority_ed25519_pk: Vec<u8>,
        authority_mldsa87_pk: Vec<u8>,
        pinned_anchor: &[u8; 32],
        required_capabilities: u32,
        now_unix: u64,
    ) -> Result<VerifiedCommercialGrantInfo, FfiError> {
        let ed_pk: [u8; 32] = authority_ed25519_pk.try_into().map_err(|_| {
            FfiError::InvalidCredential {
                detail: "authority_ed25519_pk_invalid_length".to_string(),
            }
        })?;
        let pq_pk: [u8; 2592] = authority_mldsa87_pk.try_into().map_err(|_| {
            FfiError::InvalidCredential {
                detail: "authority_mldsa87_pk_invalid_length".to_string(),
            }
        })?;
        let authority_pk = LicenseAuthorityPublicKey {
            ed25519_pk: ed_pk,
            mldsa87_pk: pq_pk,
        };
        let receipt = morphpq_gate::enforce_runtime_license_gate_with_pinned_anchor(
            &RuntimeLicenseMode::CommercialOem {
                grant_bytes,
                authority_pk: Box::new(authority_pk),
            },
            pinned_anchor,
            required_capabilities,
            1,
            now_unix,
        )
        .map_err(|e| FfiError::CryptoRejected {
            detail: format!("commercial_grant_rejected:{e}"),
        })?;
        match receipt {
            VerifiedLicenseReceipt::CommercialOemVerified {
                grant_serial,
                licensee_org,
                product_id,
                allowed_layers_mask,
                max_nodes,
                expires_at_unix,
                authority_anchor,
            } => Ok(VerifiedCommercialGrantInfo {
                grant_serial,
                licensee_org,
                product_id,
                allowed_layers_mask,
                max_nodes,
                expires_at_unix,
                authority_anchor_hex: hex_encode(&authority_anchor),
            }),
            VerifiedLicenseReceipt::Agplv3Compliant { .. } => Err(FfiError::CryptoRejected {
                detail: "unexpected_agpl_receipt".to_string(),
            }),
        }
    }

    /// Offline Zero-Trust verification of a hybrid PQ (`Ed25519 + ML-DSA-87`) `MPQG` commercial
    /// OEM license grant against the compiled-in official MorphPQ root anchor (`morphpq-gate`, zero call-home).
    #[uniffi::export]
    pub fn verify_commercial_license_grant(
        grant_bytes: Vec<u8>,
        authority_ed25519_pk: Vec<u8>,
        authority_mldsa87_pk: Vec<u8>,
        required_capabilities: u32,
        now_unix: u64,
    ) -> Result<VerifiedCommercialGrantInfo, FfiError> {
        #[cfg(feature = "commercial-oem-gate")]
        {
            let ed_pk: [u8; 32] = authority_ed25519_pk.try_into().map_err(|_| {
                FfiError::InvalidCredential {
                    detail: "authority_ed25519_pk_invalid_length".to_string(),
                }
            })?;
            let pq_pk: [u8; 2592] = authority_mldsa87_pk.try_into().map_err(|_| {
                FfiError::InvalidCredential {
                    detail: "authority_mldsa87_pk_invalid_length".to_string(),
                }
            })?;
            let authority_pk = LicenseAuthorityPublicKey {
                ed25519_pk: ed_pk,
                mldsa87_pk: pq_pk,
            };
            let _ = CommercialLicenseGrant::from_bytes(&grant_bytes).map_err(|_| {
                FfiError::InvalidCredential {
                    detail: "malformed_commercial_grant".to_string(),
                }
            })?;
            let receipt = enforce_runtime_license_gate(
                &RuntimeLicenseMode::CommercialOem {
                    grant_bytes,
                    authority_pk: Box::new(authority_pk),
                },
                required_capabilities,
                1,
                now_unix,
            )
            .map_err(|e| FfiError::CryptoRejected {
                detail: format!("commercial_grant_rejected:{e}"),
            })?;
            match receipt {
                VerifiedLicenseReceipt::CommercialOemVerified {
                    grant_serial,
                    licensee_org,
                    product_id,
                    allowed_layers_mask,
                    max_nodes,
                    expires_at_unix,
                    authority_anchor,
                } => Ok(VerifiedCommercialGrantInfo {
                    grant_serial,
                    licensee_org,
                    product_id,
                    allowed_layers_mask,
                    max_nodes,
                    expires_at_unix,
                    authority_anchor_hex: hex_encode(&authority_anchor),
                }),
                VerifiedLicenseReceipt::Agplv3Compliant { .. } => Err(FfiError::CryptoRejected {
                    detail: "unexpected_agpl_receipt".to_string(),
                }),
            }
        }
        #[cfg(not(feature = "commercial-oem-gate"))]
        {
            let _ = (
                grant_bytes,
                authority_ed25519_pk,
                authority_mldsa87_pk,
                required_capabilities,
                now_unix,
            );
            Err(FfiError::InvalidConfig {
                detail: "commercial_oem_gate_not_enabled_in_foss_build".to_string(),
            })
        }
    }

    /// Return the fixed MorphPQ protocol identifier for diagnostics & About screens.
    #[uniffi::export]
    pub fn morphpq_protocol_id() -> String {
        String::from_utf8_lossy(morphpq_core::PROTOCOL_ID).into_owned()
    }

    /// Compute the canonical 16-hex-char BLAKE3 fingerprint of a 1,600-byte server public bundle.
    #[uniffi::export]
    pub fn server_bundle_fingerprint(server_public_bundle: Vec<u8>) -> Result<String, FfiError> {
        let bundle = ServerPublicBundle::from_bytes(&server_public_bundle).map_err(|_| {
            FfiError::InvalidBundle {
                detail: format!("expected {SERVER_BUNDLE_LEN}-byte ServerPublicBundle"),
            }
        })?;
        let digest = blake3::hash(&bundle.to_bytes());
        Ok(hex_encode(&digest.as_bytes()[..8]))
    }

    /// Compute the full canonical 32-byte `BLAKE3(S_bundle)` digest used for Zero-Trust target-node
    /// bound Blind-Schnorr tokens (`AUTH_MODE_VOPRF_BOUND = 0x04`).
    #[uniffi::export]
    pub fn server_bundle_blake3_digest(server_public_bundle: Vec<u8>) -> Result<Vec<u8>, FfiError> {
        let bundle = ServerPublicBundle::from_bytes(&server_public_bundle).map_err(|_| {
            FfiError::InvalidBundle {
                detail: format!("expected {SERVER_BUNDLE_LEN}-byte ServerPublicBundle"),
            }
        })?;
        Ok(bundle.blake3_digest().to_vec())
    }

    #[uniffi::export]
    pub fn server_bundle_blake3_hex(server_public_bundle: Vec<u8>) -> Result<String, FfiError> {
        let bundle = ServerPublicBundle::from_bytes(&server_public_bundle).map_err(|_| {
            FfiError::InvalidBundle {
                detail: format!("expected {SERVER_BUNDLE_LEN}-byte ServerPublicBundle"),
            }
        })?;
        Ok(hex_encode(&bundle.blake3_digest()))
    }

    #[uniffi::export]
    pub fn pack_sharded_fallback_blind_token(
        epoch_id: u32,
        mut token_bytes: Vec<u8>,
    ) -> Result<Vec<u8>, FfiError> {
        if token_bytes.len() != BLIND_TOKEN_LEN {
            token_bytes.zeroize();
            return Err(FfiError::InvalidCredential {
                detail: "fallback_blind_token_invalid_length".to_string(),
            });
        }
        let mut out = Vec::with_capacity(PACKED_SHARDED_BLIND_TOKEN_LEN);
        out.extend_from_slice(&epoch_id.to_le_bytes());
        out.extend_from_slice(&token_bytes);
        token_bytes.zeroize();
        Ok(out)
    }

    /// Stateless shell-aware effective inner L3 MTU query (`1,197 / 1,178 / 1,150 / 1,143 B`
    /// for `Shell 0/1/2/3` over a `1,280 B` IPv6/CGNAT outer path; `1,280` for `ActiveShell::None`).
    #[uniffi::export]
    pub fn recommended_inner_mtu_for_shell(shell: ActiveShell) -> u16 {
        shell_effective_inner_mtu(shell)
    }

    fn validate_config(
        cfg: FfiTunnelConfig,
        extra_tls_roots_der: Vec<Vec<u8>>,
    ) -> Result<ValidatedConfig, FfiError> {
        // Ensure all secret credential and obfuscation key buffers in `cfg` are scrubbed from RAM
        // on EVERY return path (both Ok and early Err) without breaking `uniffi::Record` lowering (`CE-11`).
        struct ConfigZeroizer(FfiTunnelConfig);
        impl Drop for ConfigZeroizer {
            fn drop(&mut self) {
                self.0.zeroize_secrets();
            }
        }
        let mut cfg_guard = ConfigZeroizer(cfg);
        let cfg = &mut cfg_guard.0;

        if cfg.udp_endpoint.is_none() && cfg.tcp_endpoint.is_none() && cfg.wss_endpoint.is_none() {
            return Err(FfiError::InvalidConfig {
                detail: "at least one endpoint (udp, tcp, or wss) must be provided".to_string(),
            });
        }
        let server_bundle =
            ServerPublicBundle::from_bytes(&cfg.server_public_bundle).map_err(|_| {
                FfiError::InvalidBundle {
                    detail: format!("expected {SERVER_BUNDLE_LEN}-byte ServerPublicBundle"),
                }
            })?;
        let (obfs_key, has_explicit_obfs_key) = match cfg.obfs_key.take() {
            Some(mut raw) => {
                if raw.len() != 32 {
                    raw.zeroize();
                    return Err(FfiError::InvalidConfig {
                        detail: "obfs_key_invalid_length".to_string(),
                    });
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&raw);
                raw.zeroize();
                let key = ObfsKey::from_bytes(arr);
                arr.zeroize();
                (key, true)
            }
            None => (ObfsKey::from_bundle_fallback(&server_bundle), false),
        };
        let raw_fallbacks = std::mem::take(&mut cfg.fallback_blind_tokens);
        let mut parsed_fallbacks: Vec<(Option<u32>, BlindToken)> =
            Vec::with_capacity(raw_fallbacks.len());
        for mut raw_tok in raw_fallbacks {
            if raw_tok.len() == BLIND_TOKEN_LEN {
                let mut arr = [0u8; BLIND_TOKEN_LEN];
                arr.copy_from_slice(&raw_tok);
                raw_tok.zeroize();
                parsed_fallbacks.push((None, BlindToken(arr)));
                arr.zeroize();
            } else if raw_tok.len() == PACKED_SHARDED_BLIND_TOKEN_LEN {
                let mut ep_bytes = [0u8; 4];
                ep_bytes.copy_from_slice(&raw_tok[..4]);
                let fb_epoch = u32::from_le_bytes(ep_bytes);
                let mut arr = [0u8; BLIND_TOKEN_LEN];
                arr.copy_from_slice(&raw_tok[4..]);
                raw_tok.zeroize();
                parsed_fallbacks.push((Some(fb_epoch), BlindToken(arr)));
                arr.zeroize();
            } else {
                raw_tok.zeroize();
                for (_, t) in &mut parsed_fallbacks {
                    t.0.zeroize();
                }
                return Err(FfiError::InvalidCredential {
                    detail: "fallback_blind_token_invalid_length".to_string(),
                });
            }
        }
        let auth = match &mut cfg.auth {
            FfiAuthConfig::DirectPsk { psk_hex } => {
                for (_, t) in &mut parsed_fallbacks {
                    t.0.zeroize();
                }
                let raw = hex_decode_32(psk_hex).inspect_err(|_| {
                    psk_hex.zeroize();
                })?;
                psk_hex.zeroize();
                ParsedAuth::DirectPsk(Zeroizing::new(raw))
            }
            FfiAuthConfig::BlindToken {
                epoch_id,
                token_bytes,
            } => {
                if token_bytes.len() != BLIND_TOKEN_LEN {
                    token_bytes.zeroize();
                    for (_, t) in &mut parsed_fallbacks {
                        t.0.zeroize();
                    }
                    return Err(FfiError::InvalidCredential {
                        detail: "blind_token_invalid_length".to_string(),
                    });
                }
                let mut arr = [0u8; BLIND_TOKEN_LEN];
                arr.copy_from_slice(token_bytes);
                token_bytes.zeroize();
                let mut tokens = Vec::with_capacity(1 + parsed_fallbacks.len());
                tokens.push((*epoch_id, BlindToken(arr)));
                arr.zeroize();
                for (opt_ep, tok) in parsed_fallbacks {
                    tokens.push((opt_ep.unwrap_or(*epoch_id), tok));
                }
                ParsedAuth::BlindToken {
                    tokens,
                    node_bound: false,
                }
            }
            FfiAuthConfig::BoundBlindToken {
                epoch_id,
                token_bytes,
            } => {
                if token_bytes.len() != BLIND_TOKEN_LEN {
                    token_bytes.zeroize();
                    for (_, t) in &mut parsed_fallbacks {
                        t.0.zeroize();
                    }
                    return Err(FfiError::InvalidCredential {
                        detail: "blind_token_invalid_length".to_string(),
                    });
                }
                let mut arr = [0u8; BLIND_TOKEN_LEN];
                arr.copy_from_slice(token_bytes);
                token_bytes.zeroize();
                let mut tokens = Vec::with_capacity(1 + parsed_fallbacks.len());
                tokens.push((*epoch_id, BlindToken(arr)));
                arr.zeroize();
                for (opt_ep, tok) in parsed_fallbacks {
                    tokens.push((opt_ep.unwrap_or(*epoch_id), tok));
                }
                ParsedAuth::BlindToken {
                    tokens,
                    node_bound: true,
                }
            }
        };
        let timeout_ms = cfg.timeout_ms.clamp(500, 30_000) as u64;
        let sni_trimmed = cfg.sni_host.trim().to_string();
        let (sni_host, sni_host_explicit) = if sni_trimmed.is_empty() {
            (DEFAULT_DECOY_SNI_HOST.to_string(), None)
        } else {
            (sni_trimmed.clone(), Some(sni_trimmed))
        };
        let wss_path = if cfg.wss_path.trim().is_empty() {
            "/ws".to_string()
        } else {
            std::mem::take(&mut cfg.wss_path)
        };

        Ok(ValidatedConfig {
            udp_endpoint: cfg.udp_endpoint.take(),
            tcp_endpoint: cfg.tcp_endpoint.take(),
            wss_endpoint: cfg.wss_endpoint.take(),
            server_bundle,
            obfs_key,
            has_explicit_obfs_key,
            auth,
            shell_preference: cfg.shell_preference,
            initial_mode: cfg.mode,
            timeout: Duration::from_millis(timeout_ms),
            sni_host,
            sni_host_explicit,
            wss_path,
            extra_tls_roots_der,
        })
    }

    struct ShellAttemptOutcome {
        error: FfiError,
        client_hello_sent: bool,
        peer_answered: bool,
    }

    async fn connect_udp_shell_any(
        cfg: &ValidatedConfig,
        addrs: &[SocketAddr],
        shell: ShellId,
        token_attempt: usize,
        strict_token_exhaustion: bool,
        protector: Option<&Arc<dyn TunnelSocketProtector>>,
    ) -> Result<(LiveSession, Duration), ShellAttemptOutcome> {
        let mut last_err: Option<ShellAttemptOutcome> = None;
        let mut cur_attempt = token_attempt;
        for &addr in addrs {
            match connect_udp_shell(cfg, addr, shell, cur_attempt, strict_token_exhaustion, protector).await {
                Ok(ok) => return Ok(ok),
                Err(mut out) => {
                    let sent_before = last_err.as_ref().is_some_and(|p| p.client_hello_sent);
                    if out.peer_answered {
                        out.client_hello_sent |= sent_before;
                        return Err(out);
                    }
                    if out.client_hello_sent {
                        cur_attempt += 1;
                    }
                    out.client_hello_sent |= sent_before;
                    last_err = Some(out);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| ShellAttemptOutcome {
            error: FfiError::HandshakeFailed {
                detail: "dns_no_addresses".to_string(),
            },
            client_hello_sent: false,
            peer_answered: false,
        }))
    }

    async fn connect_tcp_shell2_any(
        cfg: &ValidatedConfig,
        addrs: &[SocketAddr],
        token_attempt: usize,
        strict_token_exhaustion: bool,
        protector: Option<&Arc<dyn TunnelSocketProtector>>,
    ) -> Result<(LiveSession, Duration), ShellAttemptOutcome> {
        let mut last_err: Option<ShellAttemptOutcome> = None;
        for &addr in addrs {
            match connect_tcp_shell2(cfg, addr, token_attempt, strict_token_exhaustion, protector).await {
                Ok(ok) => return Ok(ok),
                Err(out) => {
                    // Only try next resolved IP if TCP/knock failed before sending ClientHello.
                    if out.client_hello_sent || out.peer_answered {
                        return Err(out);
                    }
                    last_err = Some(out);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| ShellAttemptOutcome {
            error: FfiError::HandshakeFailed {
                detail: "dns_no_addresses".to_string(),
            },
            client_hello_sent: false,
            peer_answered: false,
        }))
    }

    fn effective_session_inner_mtu(sess: &LiveSession) -> u16 {
        match &sess.transport {
            SplitTransport::MultiHop {
                outer,
                exit_addr,
                inner_shell,
                ..
            } => {
                let outer_overhead: u16 = match outer.active_shell {
                    ShellId::RawUdp => 48 + 35,
                    ShellId::QuicV1Mask => 48 + 54,
                    ShellId::Tls13Decoy => 68 + 62,
                    ShellId::WssCdn => 68 + 69,
                    ShellId::H3Masque => 48 + 59,
                };
                let cell_hdr: u16 = if exit_addr.is_ipv6() {
                    RELAY_CELL_V6_HDR_LEN as u16
                } else {
                    RELAY_CELL_V4_HDR_LEN as u16
                };
                let inner_overhead: u16 = match inner_shell {
                    ShellId::RawUdp => 35,
                    ShellId::QuicV1Mask => 54,
                    ShellId::Tls13Decoy => 62,
                    ShellId::WssCdn => 69,
                    ShellId::H3Masque => 59,
                };
                1_280u16
                    .saturating_sub(outer_overhead)
                    .saturating_sub(cell_hdr)
                    .saturating_sub(inner_overhead)
                    .max(576)
            }
            _ => effective_inner_mtu_for_shell(sess.active_shell),
        }
    }

    async fn ingest_pq_rekey_resp_frame(
        sess: &LiveSession,
        frame_bytes: &[u8],
        telemetry: &AtomicTelemetry,
    ) -> Option<u64> {
        let completed = {
            let mut guard = sess.active_pq_rekey.lock().await;
            let c_rk = guard.as_mut()?;
            match c_rk.ingest_resp_frag(frame_bytes) {
                Ok(Some((ss_hybrid, bind))) => {
                    let rid = c_rk.rekey_id();
                    *guard = None;
                    Some((rid, ss_hybrid, bind))
                }
                Ok(None) => None,
                Err(_) => None,
            }
        };
        if let Some((rekey_id, ss_hybrid, bind)) = completed {
            let epoch = sess
                .ratchet
                .write()
                .await
                .apply_pq_rekey(rekey_id, &ss_hybrid, &bind, Instant::now());
            sess.bytes_since_ratchet.store(0, Ordering::Relaxed);
            telemetry.set_ratchet_epoch(epoch);
            Some(epoch)
        } else {
            None
        }
    }

    fn validate_multihop_exit(
        mut exit_cfg: FfiMultiHopExitConfig,
        timeout: Duration,
    ) -> Result<ValidatedMultiHopExit, FfiError> {
        let exit_addr: SocketAddr = exit_cfg
            .exit_udp_endpoint
            .trim()
            .parse()
            .map_err(|_| {
                exit_cfg.zeroize_secrets();
                FfiError::InvalidConfig {
                    detail: "multihop_exit_must_be_numeric_socket_addr".to_string(),
                }
            })?;
        if exit_addr.ip().is_unspecified() || exit_addr.port() == 0 {
            exit_cfg.zeroize_secrets();
            return Err(FfiError::InvalidConfig {
                detail: "multihop_exit_unspecified_address".to_string(),
            });
        }
        let exit_endpoint = match exit_addr {
            SocketAddr::V4(v4) => RelayEndpoint::V4 {
                ip: v4.ip().octets(),
                port: v4.port(),
            },
            SocketAddr::V6(v6) => RelayEndpoint::V6 {
                ip: v6.ip().octets(),
                port: v6.port(),
            },
        };
        let inner_shell = if exit_cfg.use_quic_inner_mask {
            ShellId::QuicV1Mask
        } else {
            ShellId::RawUdp
        };
        let inner_shell_pref = if exit_cfg.use_quic_inner_mask {
            ShellPreference::QuicV1Mask
        } else {
            ShellPreference::RawUdp
        };
        let synth_cfg = FfiTunnelConfig {
            udp_endpoint: Some(exit_addr.to_string()),
            tcp_endpoint: None,
            wss_endpoint: None,
            server_public_bundle: std::mem::take(&mut exit_cfg.exit_public_bundle),
            auth: exit_cfg.exit_auth,
            shell_preference: inner_shell_pref,
            mode: VpnMode::MaxPrivacy,
            timeout_ms: (timeout.as_millis() as u32).clamp(500, 30_000),
            sni_host: String::new(),
            wss_path: "/ws".to_string(),
            obfs_key: exit_cfg.exit_obfs_key.take(),
            fallback_blind_tokens: Vec::new(),
        };
        let inner_validated = validate_config(synth_cfg, Vec::new())?;
        if inner_shell == ShellId::QuicV1Mask
            && !inner_validated.has_explicit_obfs_key
            && !exit_addr.ip().is_loopback()
        {
            return Err(FfiError::InvalidConfig {
                detail: "exit_obfs_key_required_for_non_loopback_inner_shell1".to_string(),
            });
        }
        let _ = MAX_RELAY_INNER_DATAGRAM_LEN;
        Ok(ValidatedMultiHopExit {
            exit_addr,
            exit_endpoint,
            inner_cfg: inner_validated,
            inner_shell,
            isochronous_cells: exit_cfg.isochronous_cells,
        })
    }

    async fn establish_session_or_multihop(
        entry_cfg: &ValidatedConfig,
        multihop_exit: Option<&ValidatedMultiHopExit>,
        strict_zero_rsa_tls: bool,
        protector: Option<&Arc<dyn TunnelSocketProtector>>,
    ) -> Result<(LiveSession, Duration), FfiError> {
        let started = Instant::now();
        let (outer_sess, outer_dur) =
            establish_session(entry_cfg, strict_zero_rsa_tls, protector).await?;
        let Some(exit) = multihop_exit else {
            return Ok((outer_sess, outer_dur));
        };
        let outer = Arc::new(outer_sess);
        let dummy_tel = AtomicTelemetry::new(entry_cfg.initial_mode);
        let raw_shell = RawUdpShell::new();
        let inner_quic_mask =
            QuicV1Mask::with_obfs_key(&exit.inner_cfg.server_bundle, &exit.inner_cfg.obfs_key);
        let mut cookie: Option<Zeroizing<[u8; 16]>> = None;

        for attempt in 0..2 {
            let auth_payload = build_auth_payload(
                &exit.inner_cfg.auth,
                exit.inner_shell,
                entry_cfg.initial_mode.to_padding_profile(),
                0,
                true,
            )?;
            let (client_hs, ch_bytes) = ClientHandshake::initiate(
                &mut OsRng,
                exit.inner_cfg.server_bundle.clone(),
                auth_payload,
                exit.inner_cfg.auth.psk_bytes(),
                cookie.as_deref(),
            )
            .map_err(|_| FfiError::HandshakeFailed {
                detail: "multihop_inner_handshake_initiate_failed".to_string(),
            })?;
            let hid: [u8; 8] = ch_bytes[4..12].try_into().unwrap();
            let ch_mac1: [u8; 16] = ch_bytes[CLIENT_HELLO_LEN - 32..CLIENT_HELLO_LEN - 16]
                .try_into()
                .unwrap();
            let frags = fragment_handshake_with_rng(
                &mut OsRng,
                &exit.inner_cfg.server_bundle,
                WIRE_CLIENT_FRAG,
                &hid,
                &ch_bytes,
                CLIENT_FRAG_COUNT,
            )
            .map_err(|_| FfiError::HandshakeFailed {
                detail: "multihop_inner_fragment_failed".to_string(),
            })?;

            let inner_flight = match exit.inner_shell {
                ShellId::RawUdp => frags
                    .iter()
                    .map(|f| wrap_udp(exit.inner_shell, &raw_shell, &inner_quic_mask, f))
                    .collect::<Result<Vec<_>, _>>()?,
                ShellId::QuicV1Mask => {
                    inner_quic_mask.wrap_client_flight(&frags).map_err(|_| {
                        FfiError::HandshakeFailed {
                            detail: "multihop_quic_wrap_client_flight_failed".to_string(),
                        }
                    })?
                }
                _ => {
                    return Err(FfiError::InvalidConfig {
                        detail: "unsupported_udp_shell".to_string(),
                    });
                }
            };

            for inner_wire in &inner_flight {
                let max_cell = (exit.exit_endpoint.header_len() + inner_wire.len())
                    .max(ISOCHRONOUS_RELAY_CELL_LEN);
                let mut cell_buf = vec![0u8; max_cell];
                let cell_len = encode_relay_cell_into(
                    exit.exit_endpoint,
                    inner_wire,
                    exit.isochronous_cells,
                    false,
                    &mut cell_buf,
                )
                .map_err(|_| FfiError::HandshakeFailed {
                    detail: "multihop_inner_cell_encode_failed".to_string(),
                })?;
                cell_buf.truncate(cell_len);
                send_encrypted_frame_with_flags(&outer, FRAME_FLAG_RELAY, &cell_buf, &dummy_tel)
                    .await?;
            }

            let mut ring = ReassemblyRing::for_client(&exit.inner_cfg.server_bundle);
            let deadline = tokio::time::Instant::now() + entry_cfg.timeout;
            loop {
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    return Err(FfiError::HandshakeFailed {
                        detail: "multihop_inner_handshake_timeout".to_string(),
                    });
                }
                let (outer_plain, outer_flags, _) =
                    recv_decrypted_frame(&outer, rem, &dummy_tel).await?;
                if (outer_flags & FRAME_FLAG_RELAY) == 0 {
                    continue;
                }
                let Ok(dec) = decode_relay_cell(&outer_plain) else {
                    continue;
                };
                if dec.endpoint != exit.exit_endpoint || dec.is_cover || dec.inner_datagram.is_empty()
                {
                    continue;
                }
                let Ok(raw) = unwrap_udp(
                    exit.inner_shell,
                    &raw_shell,
                    &inner_quic_mask,
                    dec.inner_datagram,
                ) else {
                    continue;
                };
                if raw.len() == COOKIE_REPLY_LEN && raw[0] == MSG_COOKIE_REPLY && attempt == 0 {
                    if let Ok(c) = decrypt_cookie_reply_with_obfs(
                        &exit.inner_cfg.obfs_key,
                        &hid,
                        &ch_mac1,
                        &raw,
                    ) {
                        cookie = Some(Zeroizing::new(c));
                        break;
                    }
                    continue;
                }
                if let Ok(Some(reassembled)) = ring.insert(&raw) {
                    if reassembled.handshake_id != hid {
                        continue;
                    }
                    let Ok((server_meta, keys)) = client_hs
                        .try_finalize_for_shell(&reassembled.payload, exit.inner_shell.as_u8())
                    else {
                        continue;
                    };
                    let outer_remote = outer.remote_addr;
                    let outer_shell = outer.active_shell;
                    let sess = LiveSession::new(
                        SplitTransport::MultiHop {
                            outer,
                            exit_addr: exit.exit_addr,
                            exit_endpoint: exit.exit_endpoint,
                            inner_shell: exit.inner_shell,
                            inner_quic_mask,
                            isochronous: AtomicBool::new(exit.isochronous_cells),
                        },
                        outer_remote,
                        keys,
                        server_meta,
                        outer_shell,
                        entry_cfg.initial_mode,
                        entry_cfg.timeout,
                    );
                    return Ok((sess, started.elapsed()));
                }
            }
            if cookie.is_none() {
                break;
            }
        }
        Err(FfiError::HandshakeFailed {
            detail: "multihop_inner_handshake_cookie_exhausted".to_string(),
        })
    }

    async fn establish_session(
        cfg: &ValidatedConfig,
        strict_zero_rsa_tls: bool,
        protector: Option<&Arc<dyn TunnelSocketProtector>>,
    ) -> Result<(LiveSession, Duration), FfiError> {
        match cfg.shell_preference {
            ShellPreference::RawUdp => {
                let ep = cfg
                    .udp_endpoint
                    .as_deref()
                    .ok_or_else(|| FfiError::InvalidConfig {
                        detail: "udp_endpoint_required".to_string(),
                    })?;
                let addrs = resolve_addrs(ep).await?;
                connect_udp_shell_any(cfg, &addrs, ShellId::RawUdp, 0, false, protector)
                    .await
                    .map_err(|o| o.error)
            }
            ShellPreference::QuicV1Mask => {
                let ep = cfg
                    .udp_endpoint
                    .as_deref()
                    .ok_or_else(|| FfiError::InvalidConfig {
                        detail: "udp_endpoint_required".to_string(),
                    })?;
                let addrs = resolve_addrs(ep).await?;
                connect_udp_shell_any(cfg, &addrs, ShellId::QuicV1Mask, 0, false, protector)
                    .await
                    .map_err(|o| o.error)
            }
            ShellPreference::H3Masque => {
                let ep = cfg
                    .udp_endpoint
                    .as_deref()
                    .ok_or_else(|| FfiError::InvalidConfig {
                        detail: "udp_endpoint_required".to_string(),
                    })?;
                let addrs = resolve_addrs(ep).await?;
                connect_udp_shell_any(cfg, &addrs, ShellId::H3Masque, 0, false, protector)
                    .await
                    .map_err(|o| o.error)
            }
            ShellPreference::Tls13Decoy => {
                let ep = cfg
                    .tcp_endpoint
                    .as_deref()
                    .ok_or_else(|| FfiError::InvalidConfig {
                        detail: "tcp_endpoint_required".to_string(),
                    })?;
                let addrs = resolve_addrs(ep).await?;
                connect_tcp_shell2_any(cfg, &addrs, 0, false, protector)
                    .await
                    .map_err(|o| o.error)
            }
            ShellPreference::WssCdn => {
                let ep = cfg
                    .wss_endpoint
                    .as_deref()
                    .or(cfg.tcp_endpoint.as_deref())
                    .ok_or_else(|| FfiError::InvalidConfig {
                        detail: "wss_endpoint_required".to_string(),
                    })?;
                connect_tcp_shell3(cfg, ep, 0, false, strict_zero_rsa_tls, protector)
                    .await
                    .map_err(|o| o.error)
            }
            ShellPreference::AdaptiveAuto => {
                let mut errors = Vec::new();
                let mut token_attempt = 0usize;
                let mut peer_seen_token = false;
                let has_token_pool = matches!(
                    &cfg.auth,
                    ParsedAuth::BlindToken { tokens, .. } if tokens.len() > 1
                );

                let advance_attempt =
                    |out: &ShellAttemptOutcome, attempt: &mut usize, seen: &mut bool| {
                        if out.peer_answered {
                            *seen = true;
                        }
                        // Only advance when a ClientHello actually hit the wire (`CE-03`).
                        if out.client_hello_sent {
                            *attempt += 1;
                        }
                    };

                if let Some(ep) = cfg.udp_endpoint.as_deref() {
                    match resolve_addrs(ep).await {
                        Ok(addrs) => {
                            let all_loopback = addrs.iter().all(|a| a.ip().is_loopback());
                            // Zero-Trust ObfsKey guard (`P1-03`/`P1-04`): skip unobfuscated Shell 0
                            // when an explicit anti-DPI `obfs_key` is provided.
                            if !cfg.has_explicit_obfs_key {
                                let strict0 = has_token_pool || peer_seen_token;
                                match connect_udp_shell_any(
                                    cfg,
                                    &addrs,
                                    ShellId::RawUdp,
                                    token_attempt,
                                    strict0,
                                    protector,
                                )
                                .await
                                {
                                    Ok(ok) => return Ok(ok),
                                    Err(out) => {
                                        advance_attempt(
                                            &out,
                                            &mut token_attempt,
                                            &mut peer_seen_token,
                                        );
                                        errors.push(format!("shell0:{}", error_code(&out.error)));
                                    }
                                }
                            }
                            if cfg.has_explicit_obfs_key || all_loopback {
                                let strict1 = has_token_pool || peer_seen_token;
                                match connect_udp_shell_any(
                                    cfg,
                                    &addrs,
                                    ShellId::QuicV1Mask,
                                    token_attempt,
                                    strict1,
                                    protector,
                                )
                                .await
                                {
                                    Ok(ok) => return Ok(ok),
                                    Err(out) => {
                                        advance_attempt(
                                            &out,
                                            &mut token_attempt,
                                            &mut peer_seen_token,
                                        );
                                        errors.push(format!("shell1:{}", error_code(&out.error)));
                                    }
                                }
                                let strict4 = has_token_pool || peer_seen_token;
                                match connect_udp_shell_any(
                                    cfg,
                                    &addrs,
                                    ShellId::H3Masque,
                                    token_attempt,
                                    strict4,
                                    protector,
                                )
                                .await
                                {
                                    Ok(ok) => return Ok(ok),
                                    Err(out) => {
                                        advance_attempt(
                                            &out,
                                            &mut token_attempt,
                                            &mut peer_seen_token,
                                        );
                                        errors.push(format!("shell4:{}", error_code(&out.error)));
                                    }
                                }
                            }
                        }
                        Err(e) => errors.push(format!("udp:{}", error_code(&e))),
                    }
                }
                if let Some(ep) = cfg.tcp_endpoint.as_deref() {
                    match resolve_addrs(ep).await {
                        Ok(addrs) => {
                            let all_loopback = addrs.iter().all(|a| a.ip().is_loopback());
                            if cfg.has_explicit_obfs_key || all_loopback {
                                let strict2 = has_token_pool || peer_seen_token;
                                match connect_tcp_shell2_any(
                                    cfg,
                                    &addrs,
                                    token_attempt,
                                    strict2,
                                    protector,
                                )
                                .await
                                {
                                    Ok(ok) => return Ok(ok),
                                    Err(out) => {
                                        advance_attempt(
                                            &out,
                                            &mut token_attempt,
                                            &mut peer_seen_token,
                                        );
                                        errors.push(format!("shell2:{}", error_code(&out.error)));
                                    }
                                }
                            }
                        }
                        Err(e) => errors.push(format!("tcp:{}", error_code(&e))),
                    }
                }
                if let Some(ep) = cfg.wss_endpoint.as_deref() {
                    let strict3 = has_token_pool || peer_seen_token;
                    match connect_tcp_shell3(
                        cfg,
                        ep,
                        token_attempt,
                        strict3,
                        strict_zero_rsa_tls,
                        protector,
                    )
                    .await
                    {
                        Ok(ok) => return Ok(ok),
                        Err(out) => {
                            advance_attempt(&out, &mut token_attempt, &mut peer_seen_token);
                            errors.push(format!("shell3:{}", error_code(&out.error)));
                        }
                    }
                }
                Err(FfiError::HandshakeFailed {
                    detail: format!("adaptive_escalation_failed({})", errors.join(",")),
                })
            }
        }
    }

    fn error_code(err: &FfiError) -> &str {
        match err {
            FfiError::InvalidConfig { detail }
            | FfiError::InvalidBundle { detail }
            | FfiError::InvalidCredential { detail }
            | FfiError::HandshakeFailed { detail }
            | FfiError::TransportIo { detail }
            | FfiError::CryptoRejected { detail }
            | FfiError::RoamUnsupported { detail }
            | FfiError::RuntimeFailed { detail } => detail.as_str(),
            FfiError::NotConnected => "not_connected",
            FfiError::AlreadyConnected => "already_connected",
        }
    }

    async fn connect_udp_shell(
        cfg: &ValidatedConfig,
        server_addr: SocketAddr,
        shell: ShellId,
        token_attempt: usize,
        strict_token_exhaustion: bool,
        protector: Option<&Arc<dyn TunnelSocketProtector>>,
    ) -> Result<(LiveSession, Duration), ShellAttemptOutcome> {
        let fail = |error: FfiError, client_hello_sent: bool, peer_answered: bool| {
            ShellAttemptOutcome {
                error,
                client_hello_sent,
                peer_answered,
            }
        };
        if shell.is_quic_family()
            && !cfg.has_explicit_obfs_key
            && !server_addr.ip().is_loopback()
        {
            return Err(fail(
                FfiError::InvalidConfig {
                    detail: "obfs_key_required_for_non_loopback_shell1".to_string(),
                },
                false,
                false,
            ));
        }
        let socket = bind_protected_udp_socket(server_addr, protector, "udp_bind_failed")
            .map_err(|e| fail(e, false, false))?;

        let raw_shell = RawUdpShell::new();
        let quic_mask = QuicV1Mask::with_obfs_key(&cfg.server_bundle, &cfg.obfs_key);
        let mut cookie: Option<Zeroizing<[u8; 16]>> = None;
        let started = Instant::now();
        let mut ch_sent = false;
        let mut peer_answered = false;
        let mut buf = vec![0u8; UDP_RX_BUF_CAP];

        for attempt in 0..2 {
            let auth_payload = build_auth_payload(
                &cfg.auth,
                shell,
                cfg.initial_mode.to_padding_profile(),
                token_attempt,
                strict_token_exhaustion,
            )
            .map_err(|e| fail(e, ch_sent, peer_answered))?;
            let (client_hs, ch_bytes) = ClientHandshake::initiate(
                &mut OsRng,
                cfg.server_bundle.clone(),
                auth_payload,
                cfg.auth.psk_bytes(),
                cookie.as_deref(),
            )
            .map_err(|_| {
                fail(
                    FfiError::HandshakeFailed {
                        detail: "handshake_initiate_failed".to_string(),
                    },
                    ch_sent,
                    peer_answered,
                )
            })?;

            let hid: [u8; 8] = ch_bytes[4..12].try_into().unwrap();
            let ch_mac1: [u8; 16] = ch_bytes[CLIENT_HELLO_LEN - 32..CLIENT_HELLO_LEN - 16]
                .try_into()
                .unwrap();

            #[allow(clippy::too_many_arguments)]
            async fn send_flight(
                socket: &UdpSocket,
                server_addr: SocketAddr,
                shell: ShellId,
                bundle: &ServerPublicBundle,
                raw_shell: &RawUdpShell,
                quic_mask: &QuicV1Mask,
                hid: &[u8; 8],
                ch_bytes: &[u8],
                sent_before: bool,
                peer_answered: bool,
            ) -> Result<bool, ShellAttemptOutcome> {
                let mut sent_any = sent_before;
                let frags = fragment_handshake_with_rng(
                    &mut OsRng,
                    bundle,
                    WIRE_CLIENT_FRAG,
                    hid,
                    ch_bytes,
                    CLIENT_FRAG_COUNT,
                )
                .map_err(|_| ShellAttemptOutcome {
                    error: FfiError::HandshakeFailed {
                        detail: "handshake_fragment_failed".to_string(),
                    },
                    client_hello_sent: sent_any,
                    peer_answered,
                })?;
                let wire_flight = match shell {
                    ShellId::RawUdp => frags
                        .iter()
                        .map(|f| wrap_udp(shell, raw_shell, quic_mask, f))
                        .collect::<Result<Vec<_>, _>>(),
                    ShellId::QuicV1Mask | ShellId::H3Masque => {
                        quic_mask.wrap_client_flight(&frags).map_err(|_| {
                            FfiError::HandshakeFailed {
                                detail: "quic_wrap_client_flight_failed".to_string(),
                            }
                        })
                    }
                    _ => Err(FfiError::InvalidConfig {
                        detail: "unsupported_udp_shell".to_string(),
                    }),
                }
                .map_err(|error| ShellAttemptOutcome {
                    error,
                    client_hello_sent: sent_any,
                    peer_answered,
                })?;
                for wire in &wire_flight {
                    socket.send_to(wire, server_addr).await.map_err(|_| {
                        ShellAttemptOutcome {
                            error: FfiError::TransportIo {
                                detail: "udp_send_failed".to_string(),
                            },
                            client_hello_sent: sent_any,
                            peer_answered,
                        }
                    })?;
                    sent_any = true;
                }
                Ok(sent_any)
            }

            ch_sent = send_flight(
                &socket,
                server_addr,
                shell,
                &cfg.server_bundle,
                &raw_shell,
                &quic_mask,
                &hid,
                &ch_bytes,
                ch_sent,
                peer_answered,
            )
            .await?;

            let mut ring = ReassemblyRing::for_client(&cfg.server_bundle);
            let deadline = tokio::time::Instant::now() + cfg.timeout;
            let mut cur_rto = UDP_HANDSHAKE_INITIAL_RTO;

            loop {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    return Err(fail(
                        FfiError::HandshakeFailed {
                            detail: "udp_handshake_timeout".to_string(),
                        },
                        ch_sent,
                        peer_answered,
                    ));
                }

                let step_wait = remaining.min(cur_rto);
                let (n, from) = match tokio::time::timeout(step_wait, socket.recv_from(&mut buf)).await {
                    Ok(Ok(pair)) => pair,
                    Ok(Err(_)) => {
                        return Err(fail(
                            FfiError::TransportIo {
                                detail: "udp_recv_failed".to_string(),
                            },
                            ch_sent,
                            peer_answered,
                        ));
                    }
                    Err(_) => {
                        if tokio::time::Instant::now() >= deadline {
                            return Err(fail(
                                FfiError::HandshakeFailed {
                                    detail: "udp_handshake_timeout".to_string(),
                                },
                                ch_sent,
                                peer_answered,
                            ));
                        }
                        ch_sent = send_flight(
                            &socket,
                            server_addr,
                            shell,
                            &cfg.server_bundle,
                            &raw_shell,
                            &quic_mask,
                            &hid,
                            &ch_bytes,
                            ch_sent,
                            peer_answered,
                        )
                        .await?;
                        cur_rto = (cur_rto + Duration::from_millis(200)).min(UDP_HANDSHAKE_MAX_RTO);
                        continue;
                    }
                };
                if from != server_addr {
                    continue;
                }

                let raw = match unwrap_udp(shell, &raw_shell, &quic_mask, &buf[..n]) {
                    Ok(v) => v,
                    Err(_) => continue,
                };

                if raw.len() == COOKIE_REPLY_LEN && raw[0] == MSG_COOKIE_REPLY && attempt == 0 {
                    if let Ok(c) =
                        decrypt_cookie_reply_with_obfs(&cfg.obfs_key, &hid, &ch_mac1, &raw)
                    {
                        peer_answered = true;
                        cookie = Some(Zeroizing::new(c));
                        break;
                    }
                    continue;
                }

                if let Ok(Some(reassembled)) = ring.insert(&raw) {
                    if reassembled.handshake_id != hid {
                        continue;
                    }
                    // CRIT-02: Non-destructive verification prevents 2-packet forged ServerHello
                    // fragments (using public S_bundle) from aborting the handshake or falsely
                    // setting `peer_answered = true`.
                    let Ok((server_meta, keys)) =
                        client_hs.try_finalize_for_shell(&reassembled.payload, shell.as_u8())
                    else {
                        continue;
                    };
                    let dur = started.elapsed();
                    return Ok((
                        LiveSession::new(
                            SplitTransport::Udp {
                                socket: AsyncRwLock::new(Arc::new(socket)),
                                server_addr: std::sync::RwLock::new(server_addr),
                                shell,
                                quic_mask,
                            },
                            server_addr,
                            keys,
                            server_meta,
                            shell,
                            cfg.initial_mode,
                            cfg.timeout,
                        ),
                        dur,
                    ));
                }
            }
        }

        Err(fail(
            FfiError::HandshakeFailed {
                detail: "udp_cookie_retry_failed".to_string(),
            },
            ch_sent,
            peer_answered,
        ))
    }

    async fn connect_udp_resumption_ffi(
        cfg: &ValidatedConfig,
        grant: ClientResumptionGrant,
        protector: Option<&Arc<dyn TunnelSocketProtector>>,
    ) -> Result<(LiveSession, Duration), FfiError> {
        let ep = cfg
            .udp_endpoint
            .as_deref()
            .ok_or_else(|| FfiError::InvalidConfig {
                detail: "resumption_requires_udp_endpoint".to_string(),
            })?;
        let addrs = resolve_addrs(ep).await?;
        let server_addr = *addrs.first().ok_or_else(|| FfiError::TransportIo {
            detail: "dns_empty".to_string(),
        })?;
        let shell = match cfg.shell_preference {
            ShellPreference::RawUdp => ShellId::RawUdp,
            ShellPreference::QuicV1Mask => ShellId::QuicV1Mask,
            ShellPreference::H3Masque => ShellId::H3Masque,
            ShellPreference::AdaptiveAuto => {
                if cfg.has_explicit_obfs_key {
                    ShellId::QuicV1Mask
                } else {
                    ShellId::RawUdp
                }
            }
            _ => {
                return Err(FfiError::InvalidConfig {
                    detail: "resumption_requires_udp_shell".to_string(),
                });
            }
        };
        let socket = bind_protected_udp_socket(server_addr, protector, "udp_bind_failed")?;
        let raw_shell = RawUdpShell::new();
        let quic_mask = QuicV1Mask::with_obfs_key(&cfg.server_bundle, &cfg.obfs_key);
        let started = Instant::now();
        let (c_res, init_pkt) = ClientPqResumption::initiate(
            &mut OsRng,
            cfg.server_bundle.clone(),
            grant,
            current_unix_secs(),
        )
        .map_err(|_| FfiError::CryptoRejected {
            detail: "resumption_ticket_expired_or_invalid".to_string(),
        })?;
        let wire = wrap_udp(shell, &raw_shell, &quic_mask, &init_pkt)?;
        socket
            .send_to(&wire, server_addr)
            .await
            .map_err(|_| FfiError::TransportIo {
                detail: "udp_send_failed".to_string(),
            })?;
        let deadline = tokio::time::Instant::now() + cfg.timeout;
        let mut cur_rto = Duration::from_millis(250);
        let mut buf = vec![0u8; 2048];
        loop {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                return Err(FfiError::HandshakeFailed {
                    detail: "pq_resumption_timeout".to_string(),
                });
            }
            let step_wait = rem.min(cur_rto);
            let (n, from) = match tokio::time::timeout(step_wait, socket.recv_from(&mut buf)).await {
                Ok(Ok(pair)) => pair,
                Ok(Err(_)) => {
                    return Err(FfiError::TransportIo {
                        detail: "udp_recv_failed".to_string(),
                    });
                }
                Err(_) => {
                    if tokio::time::Instant::now() >= deadline {
                        return Err(FfiError::HandshakeFailed {
                            detail: "pq_resumption_timeout".to_string(),
                        });
                    }
                    let retry_wire = wrap_udp(shell, &raw_shell, &quic_mask, &init_pkt)?;
                    let _ = socket.send_to(&retry_wire, server_addr).await;
                    cur_rto = (cur_rto + Duration::from_millis(200)).min(Duration::from_millis(750));
                    continue;
                }
            };
            if from != server_addr {
                continue;
            }
            let Ok(raw_in) = unwrap_udp(shell, &raw_shell, &quic_mask, &buf[..n]) else {
                continue;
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
            let dur = started.elapsed();
            return Ok((
                LiveSession::new(
                    SplitTransport::Udp {
                        socket: AsyncRwLock::new(Arc::new(socket)),
                        server_addr: std::sync::RwLock::new(server_addr),
                        shell,
                        quic_mask,
                    },
                    server_addr,
                    keys,
                    server_meta,
                    shell,
                    cfg.initial_mode,
                    cfg.timeout,
                ),
                dur,
            ));
        }
    }

    async fn connect_tcp_shell2(
        cfg: &ValidatedConfig,
        server_addr: SocketAddr,
        token_attempt: usize,
        strict_token_exhaustion: bool,
        protector: Option<&Arc<dyn TunnelSocketProtector>>,
    ) -> Result<(LiveSession, Duration), ShellAttemptOutcome> {
        let fail = |error: FfiError, client_hello_sent: bool, peer_answered: bool| {
            ShellAttemptOutcome {
                error,
                client_hello_sent,
                peer_answered,
            }
        };
        if !cfg.has_explicit_obfs_key && !server_addr.ip().is_loopback() {
            return Err(fail(
                FfiError::InvalidConfig {
                    detail: "obfs_key_required_for_non_loopback_shell2".to_string(),
                },
                false,
                false,
            ));
        }
        let auth_payload = build_auth_payload(
            &cfg.auth,
            ShellId::Tls13Decoy,
            cfg.initial_mode.to_padding_profile(),
            token_attempt,
            strict_token_exhaustion,
        )
        .map_err(|e| fail(e, false, false))?;

        let started = Instant::now();
        let mut stream = tokio::time::timeout(cfg.timeout, async {
            let tcp = connect_protected_tcp_stream(server_addr, protector, "shell2_connect_failed")
                .await?;
            Tls13FrameStream::client_handshake_with_obfs(tcp, &cfg.obfs_key, &cfg.sni_host)
                .await
                .map_err(|_| FfiError::HandshakeFailed {
                    detail: "shell2_connect_failed".to_string(),
                })
        })
        .await
        .map_err(|_| {
            fail(
                FfiError::HandshakeFailed {
                    detail: "shell2_knock_timeout".to_string(),
                },
                false,
                false,
            )
        })?
        .map_err(|e| fail(e, false, false))?;

        let (client_hs, ch_bytes) = ClientHandshake::initiate(
            &mut OsRng,
            cfg.server_bundle.clone(),
            auth_payload,
            cfg.auth.psk_bytes(),
            None,
        )
        .map_err(|_| {
            fail(
                FfiError::HandshakeFailed {
                    detail: "handshake_initiate_failed".to_string(),
                },
                false,
                false,
            )
        })?;

        // Micro-fragment Shell 2 ClientHello into 3 TLS ApplicationData records (`AUDIT-FIX-5`)
        // to eliminate the deterministic 2,788-byte first-record DPI signature.
        let hid: [u8; 8] = ch_bytes[4..12].try_into().unwrap();
        let frags = fragment_handshake_with_rng(
            &mut OsRng,
            &cfg.server_bundle,
            WIRE_CLIENT_FRAG,
            &hid,
            &ch_bytes,
            CLIENT_FRAG_COUNT,
        )
        .map_err(|_| {
            fail(
                FfiError::HandshakeFailed {
                    detail: "handshake_fragment_failed".to_string(),
                },
                false,
                false,
            )
        })?;
        let mut ch_sent = false;
        for frag in &frags {
            tokio::time::timeout(TCP_WRITE_TIMEOUT, stream.write_frame(frag))
                .await
                .map_err(|_| {
                    fail(
                        FfiError::TransportIo {
                            detail: "shell2_write_timeout".to_string(),
                        },
                        ch_sent,
                        false,
                    )
                })?
                .map_err(|_| {
                    fail(
                        FfiError::TransportIo {
                            detail: "shell2_write_failed".to_string(),
                        },
                        ch_sent,
                        false,
                    )
                })?;
            ch_sent = true;
        }
        let sh_bytes = tokio::time::timeout(cfg.timeout, stream.read_frame())
            .await
            .map_err(|_| {
                fail(
                    FfiError::HandshakeFailed {
                        detail: "shell2_handshake_timeout".to_string(),
                    },
                    ch_sent,
                    false,
                )
            })?
            .map_err(|_| {
                fail(
                    FfiError::HandshakeFailed {
                        detail: "shell2_read_failed".to_string(),
                    },
                    ch_sent,
                    false,
                )
            })?;

        let (server_meta, keys) = client_hs
            .finalize_for_shell(&sh_bytes, ShellId::Tls13Decoy.as_u8())
            .map_err(|_| {
                fail(
                    FfiError::CryptoRejected {
                        detail: "handshake_finalize_failed".to_string(),
                    },
                    ch_sent,
                    true,
                )
            })?;

        let (rx, tx) = stream.into_split();
        Ok((
            LiveSession::new(
                SplitTransport::TcpShell2 {
                    rx: AsyncMutex::new(rx),
                    tx: AsyncMutex::new(tx),
                },
                server_addr,
                keys,
                server_meta,
                ShellId::Tls13Decoy,
                cfg.initial_mode,
                cfg.timeout,
            ),
            started.elapsed(),
        ))
    }

    /// Select the Shell 3 TLS 1.3 `ServerName` / HTTP `Host` override without allowing Shell 2's
    /// decoy SNI (e.g. `"cdn.cloudflare.net"`) to pollute real DNS `wss_endpoint` hostnames (`CE-02`).
    fn select_wss_sni_override<'a>(
        endpoint: &str,
        wss_path: &str,
        sni_host_explicit: Option<&'a str>,
    ) -> Result<Option<&'a str>, FfiError> {
        let base = WssEndpointTarget::parse(endpoint, None, wss_path).map_err(|_| {
            FfiError::HandshakeFailed {
                detail: "shell3_invalid_endpoint".to_string(),
            }
        })?;
        // For DNS hostnames (e.g. `wss://fra01.morphpq.org:443/ws`), ALWAYS use the endpoint's
        // genuine hostname for TLS ServerName & HTTP Host (never Shell 2 decoy SNI).
        if base.host.parse::<IpAddr>().is_err() {
            return Ok(None);
        }
        // Only when connecting to a raw IP literal (e.g. loopback TLS test `wss://127.0.0.1:port`),
        // allow a non-default explicit SNI override so certificate SAN validation can succeed.
        Ok(sni_host_explicit.filter(|s| !s.eq_ignore_ascii_case(DEFAULT_DECOY_SNI_HOST)))
    }

    async fn connect_tcp_shell3(
        cfg: &ValidatedConfig,
        endpoint: &str,
        token_attempt: usize,
        strict_token_exhaustion: bool,
        strict_zero_rsa_tls: bool,
        protector: Option<&Arc<dyn TunnelSocketProtector>>,
    ) -> Result<(LiveSession, Duration), ShellAttemptOutcome> {
        let fail = |error: FfiError, client_hello_sent: bool, peer_answered: bool| {
            ShellAttemptOutcome {
                error,
                client_hello_sent,
                peer_answered,
            }
        };
        let auth_payload = build_auth_payload(
            &cfg.auth,
            ShellId::WssCdn,
            cfg.initial_mode.to_padding_profile(),
            token_attempt,
            strict_token_exhaustion,
        )
        .map_err(|e| fail(e, false, false))?;

        let started = Instant::now();
        let wss_sni_override =
            select_wss_sni_override(endpoint, &cfg.wss_path, cfg.sni_host_explicit.as_deref())
                .map_err(|e| fail(e, false, false))?;
        let target = WssEndpointTarget::parse(endpoint, wss_sni_override, &cfg.wss_path)
            .map_err(|_| {
                fail(
                    FfiError::HandshakeFailed {
                        detail: "shell3_invalid_endpoint".to_string(),
                    },
                    false,
                    false,
                )
            })?;
        let resolved_addrs = resolve_addrs(&target.connect_addr_string())
            .await
            .map_err(|e| fail(e, false, false))?;
        if !target.use_tls && resolved_addrs.iter().any(|a| !a.ip().is_loopback()) {
            return Err(fail(
                FfiError::HandshakeFailed {
                    detail: "shell3_plaintext_non_loopback_rejected".to_string(),
                },
                false,
                false,
            ));
        }

        let mut connected_wss = None;
        let mut any_timed_out = false;
        let mut protect_err: Option<FfiError> = None;
        for cand in resolved_addrs {
            match tokio::time::timeout(cfg.timeout, async {
                let tcp =
                    connect_protected_tcp_stream(cand, protector, "shell3_connect_failed").await?;
                upgrade_wss_client_over_stream_with_policy(
                    tcp,
                    cand,
                    &target,
                    &cfg.extra_tls_roots_der,
                    cfg.timeout,
                    strict_zero_rsa_tls,
                )
                .await
                .map_err(|_| FfiError::HandshakeFailed {
                    detail: "shell3_connect_failed".to_string(),
                })
            })
            .await
            {
                Ok(Ok(s)) => {
                    connected_wss = Some((s, cand));
                    break;
                }
                Ok(Err(FfiError::TransportIo { detail })) if detail == "socket_protect_failed" => {
                    protect_err = Some(FfiError::TransportIo { detail });
                    break;
                }
                Ok(Err(_)) => {}
                Err(_) => {
                    any_timed_out = true;
                }
            }
        }
        if let Some(pe) = protect_err {
            return Err(fail(pe, false, false));
        }
        let (mut stream, resolved_addr) = connected_wss.ok_or_else(|| {
            fail(
                FfiError::HandshakeFailed {
                    detail: if any_timed_out {
                        "shell3_connect_timeout".to_string()
                    } else {
                        "shell3_connect_failed".to_string()
                    },
                },
                false,
                false,
            )
        })?;

        let (client_hs, ch_bytes) = ClientHandshake::initiate(
            &mut OsRng,
            cfg.server_bundle.clone(),
            auth_payload,
            cfg.auth.psk_bytes(),
            None,
        )
        .map_err(|_| {
            fail(
                FfiError::HandshakeFailed {
                    detail: "handshake_initiate_failed".to_string(),
                },
                false,
                false,
            )
        })?;

        tokio::time::timeout(TCP_WRITE_TIMEOUT, stream.write_frame(&ch_bytes))
            .await
            .map_err(|_| {
                fail(
                    FfiError::TransportIo {
                        detail: "shell3_write_timeout".to_string(),
                    },
                    true,
                    false,
                )
            })?
            .map_err(|_| {
                fail(
                    FfiError::TransportIo {
                        detail: "shell3_write_failed".to_string(),
                    },
                    true,
                    false,
                )
            })?;
        let sh_bytes = tokio::time::timeout(cfg.timeout, stream.read_frame())
            .await
            .map_err(|_| {
                fail(
                    FfiError::HandshakeFailed {
                        detail: "shell3_handshake_timeout".to_string(),
                    },
                    true,
                    false,
                )
            })?
            .map_err(|_| {
                fail(
                    FfiError::HandshakeFailed {
                        detail: "shell3_read_failed".to_string(),
                    },
                    true,
                    false,
                )
            })?;

        let (server_meta, keys) = client_hs
            .finalize_for_shell(&sh_bytes, ShellId::WssCdn.as_u8())
            .map_err(|_| {
                fail(
                    FfiError::CryptoRejected {
                        detail: "handshake_finalize_failed".to_string(),
                    },
                    true,
                    true,
                )
            })?;

        let (rx, tx) = stream.into_split();
        Ok((
            LiveSession::new(
                SplitTransport::TcpShell3 {
                    rx: AsyncMutex::new(rx),
                    tx: AsyncMutex::new(tx),
                },
                resolved_addr,
                keys,
                server_meta,
                ShellId::WssCdn,
                cfg.initial_mode,
                cfg.timeout,
            ),
            started.elapsed(),
        ))
    }

    async fn send_encrypted_frame(
        sess: &LiveSession,
        payload: &[u8],
        telemetry: &AtomicTelemetry,
    ) -> Result<usize, FfiError> {
        send_encrypted_frame_with_flags(sess, 0, payload, telemetry).await
    }

    async fn send_encrypted_frame_with_flags(
        sess: &LiveSession,
        base_flags: u8,
        payload: &[u8],
        telemetry: &AtomicTelemetry,
    ) -> Result<usize, FfiError> {
        let (sid_epoch, _) = current_sid_clock();
        let counter = sess.tx_counter.fetch_add(1, Ordering::Relaxed);
        if counter > MAX_TRANSPORT_COUNTER {
            return Err(FfiError::CryptoRejected {
                detail: "tx counter exhausted".to_string(),
            });
        }

        // Check periodic symmetric PFS ratchet trigger (120s or 512 MiB) with E+2 lock
        // (`!st.ratchet_sync_pending`) and TX-path `prev_ratchet` TTL scrubbing.
        let now = Instant::now();
        let cur_bytes = sess.bytes_since_ratchet.load(Ordering::Relaxed);
        let (ratchet_due, prev_expired) = {
            let st = sess.ratchet.read().await;
            (
                st.is_periodic_ratchet_due(cur_bytes, now),
                st.is_prev_expired(now),
            )
        };
        if ratchet_due || prev_expired {
            let mut st = sess.ratchet.write().await;
            st.scrub_expired_prev(now);
            let latest_bytes = sess.bytes_since_ratchet.load(Ordering::Relaxed);
            if st.is_periodic_ratchet_due(latest_bytes, now) {
                let epoch = st.advance_local(now);
                sess.bytes_since_ratchet.store(0, Ordering::Relaxed);
                telemetry.set_ratchet_epoch(epoch);
            }
        }

        let raw_pkt = {
            let st = sess.ratchet.read().await;
            let sid = st.keys.rotating_sid(sid_epoch);
            let flags = if st.ratchet_sync_pending {
                base_flags | FRAME_FLAG_RATCHET_SYNC
            } else {
                base_flags
            };
            if (base_flags & FRAME_FLAG_PATH_CHALLENGE) != 0 && payload.len() == PATH_TOKEN_LEN {
                let token: &[u8; PATH_TOKEN_LEN] = payload.try_into().unwrap();
                seal_path_challenge_probe(
                    &st.keys.tx_c2s,
                    &st.keys.hp_key,
                    &sid,
                    counter,
                    flags,
                    token,
                )
            } else if (base_flags & FRAME_FLAG_CHAFF) != 0 && payload.len() == 2 {
                let tlen = usize::from(u16::from_le_bytes([payload[0], payload[1]]));
                seal_chaff_packet(
                    &st.keys.tx_c2s,
                    &st.keys.hp_key,
                    &sid,
                    counter,
                    flags & FRAME_FLAG_RATCHET_SYNC,
                    tlen,
                )
            } else {
                seal_transport_packet(
                    &mut OsRng,
                    &st.keys.tx_c2s,
                    &st.keys.hp_key,
                    &sid,
                    counter,
                    flags,
                    payload,
                    sess.current_mode().to_padding_profile(),
                )
            }
            .map_err(|_| FfiError::CryptoRejected {
                detail: "aead_seal_failed".to_string(),
            })?
        };

        let wire_len = match &sess.transport {
            SplitTransport::Udp {
                socket,
                server_addr,
                shell,
                quic_mask,
            } => {
                let wire = wrap_udp(*shell, &RawUdpShell::new(), quic_mask, &raw_pkt)?;
                let n = wire.len();
                let dst = server_addr
                    .read()
                    .map(|g| *g)
                    .unwrap_or(sess.remote_addr);
                let sock = Arc::clone(&*socket.read().await);
                sock.send_to(&wire, dst)
                    .await
                    .map_err(|_| FfiError::TransportIo {
                        detail: "udp_send_failed".to_string(),
                    })?;
                n
            }
            SplitTransport::TcpShell2 { tx, .. } => tokio::time::timeout(TCP_WRITE_TIMEOUT, async {
                tx.lock().await.write_frame_counted(&raw_pkt).await
            })
            .await
            .map_err(|_| FfiError::TransportIo {
                detail: "shell2_write_timeout".to_string(),
            })?
            .map_err(|_| FfiError::TransportIo {
                detail: "shell2_write_failed".to_string(),
            })?,
            SplitTransport::TcpShell3 { tx, .. } => {
                let n = raw_pkt.len();
                tokio::time::timeout(TCP_WRITE_TIMEOUT, async {
                    tx.lock().await.write_frame(&raw_pkt).await
                })
                .await
                .map_err(|_| FfiError::TransportIo {
                    detail: "shell3_write_timeout".to_string(),
                })?
                .map_err(|_| FfiError::TransportIo {
                    detail: "shell3_write_failed".to_string(),
                })?;
                n
            }
            SplitTransport::MultiHop {
                outer,
                exit_endpoint,
                inner_shell,
                inner_quic_mask,
                isochronous,
                ..
            } => {
                let inner_wire = wrap_udp(
                    *inner_shell,
                    &RawUdpShell::new(),
                    inner_quic_mask,
                    &raw_pkt,
                )?;
                let iso = isochronous.load(Ordering::Relaxed)
                    || sess.current_mode() == VpnMode::MaxPrivacy;
                let max_cell =
                    (exit_endpoint.header_len() + inner_wire.len()).max(ISOCHRONOUS_RELAY_CELL_LEN);
                let mut cell_buf = vec![0u8; max_cell];
                let cell_len = encode_relay_cell_into(
                    *exit_endpoint,
                    &inner_wire,
                    iso,
                    false,
                    &mut cell_buf,
                )
                .map_err(|_| FfiError::CryptoRejected {
                    detail: "multihop_cell_encode_failed".to_string(),
                })?;
                cell_buf.truncate(cell_len);
                Box::pin(send_encrypted_frame_with_flags(
                    outer,
                    FRAME_FLAG_RELAY,
                    &cell_buf,
                    telemetry,
                ))
                .await?
            }
        };

        sess.bytes_since_ratchet
            .fetch_add(wire_len as u64, Ordering::Relaxed);
        Ok(wire_len)
    }

    async fn send_path_challenge_probe(
        sess: &LiveSession,
        path_token: &[u8; PATH_TOKEN_LEN],
        telemetry: &AtomicTelemetry,
    ) -> Result<usize, FfiError> {
        send_encrypted_frame_with_flags(sess, FRAME_FLAG_PATH_CHALLENGE, path_token, telemetry)
            .await
    }

    fn ct_eq_8(a: &[u8; 8], b: &[u8; 8]) -> bool {
        let mut diff = 0u8;
        for i in 0..8 {
            diff |= a[i] ^ b[i];
        }
        diff == 0
    }

    fn match_sid_in_window(
        sid_key: &[u8; 32],
        rx_epoch: u64,
        incoming_sid: &[u8; 8],
    ) -> Option<[u8; 8]> {
        let candidates = if rx_epoch == 0 {
            [0, 1, 0]
        } else {
            [rx_epoch - 1, rx_epoch, rx_epoch.saturating_add(1)]
        };
        let len = if rx_epoch == 0 { 2 } else { 3 };
        for &ep in &candidates[..len] {
            let cand = rotating_sid_from_key(sid_key, ep);
            if ct_eq_8(&cand, incoming_sid) {
                return Some(cand);
            }
        }
        None
    }

    async fn recv_decrypted_frame(
        sess: &LiveSession,
        timeout: Duration,
        telemetry: &AtomicTelemetry,
    ) -> Result<(Vec<u8>, u8, usize), FfiError> {
        let (rx_raw, wire_len) = match &sess.transport {
            SplitTransport::Udp {
                socket,
                server_addr,
                shell,
                quic_mask,
            } => {
                // Reuse pre-allocated 4 KiB receive buffer (`CE-14`) and wake immediately on
                // `roam_network()` to switch to the rebound UDP socket without stall (`CE-13`).
                let mut buf = sess.rx_udp_buf.lock().await;
                let deadline = tokio::time::Instant::now() + timeout;
                let rx_len = loop {
                    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if rem.is_zero() {
                        return Err(FfiError::TransportIo {
                            detail: "udp_recv_timeout".to_string(),
                        });
                    }
                    let sock = Arc::clone(&*socket.read().await);
                    let notified = sess.roam_notify.notified();
                    tokio::select! {
                        biased;
                        _ = notified => {
                            // Re-read the rebound socket on next iteration.
                            continue;
                        }
                        res = tokio::time::timeout(rem, sock.recv_from(&mut buf[..])) => {
                            let (n, from) = res
                                .map_err(|_| FfiError::TransportIo {
                                    detail: "udp_recv_timeout".to_string(),
                                })?
                                .map_err(|_| FfiError::TransportIo {
                                    detail: "udp_recv_failed".to_string(),
                                })?;
                            let expected_src = server_addr
                                .read()
                                .map(|g| *g)
                                .unwrap_or(sess.remote_addr);
                            if from == expected_src {
                                break n;
                            }
                        }
                    }
                };

                let unwrapped = unwrap_udp(*shell, &RawUdpShell::new(), quic_mask, &buf[..rx_len])?;
                (unwrapped, rx_len)
            }
            SplitTransport::TcpShell2 { rx, .. } => {
                let frame = tokio::time::timeout(timeout, async {
                    rx.lock().await.read_frame().await
                })
                .await
                .map_err(|_| FfiError::TransportIo {
                    detail: "shell2_read_timeout".to_string(),
                })?
                .map_err(|_| FfiError::TransportIo {
                    detail: "shell2_read_failed".to_string(),
                })?;
                let n = frame.len() + 5;
                (frame, n)
            }
            SplitTransport::TcpShell3 { rx, tx } => {
                // Decouple RFC 6455 PONG writes from short `recv_ip_packet` timeouts (`CE-13`)
                // so a 100ms-500ms RX timeout can NEVER cancel a mid-flight WebSocket PONG `write_all`.
                let deadline = tokio::time::Instant::now() + timeout;
                let mut consecutive_pings = 0usize;
                let frame = loop {
                    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if rem.is_zero() {
                        return Err(FfiError::TransportIo {
                            detail: "shell3_read_timeout".to_string(),
                        });
                    }
                    let event = tokio::time::timeout(rem, async {
                        rx.lock().await.read_event().await
                    })
                    .await
                    .map_err(|_| FfiError::TransportIo {
                        detail: "shell3_read_timeout".to_string(),
                    })?
                    .map_err(|e| match e {
                        WireError::Closed | WireError::Io(_) | WireError::SilentDrop => {
                            FfiError::TransportIo {
                                detail: "shell3_read_failed".to_string(),
                            }
                        }
                        _ => FfiError::TransportIo {
                            detail: "shell3_read_failed".to_string(),
                        },
                    })?;
                    match event {
                        WssReadEvent::Binary(payload) => break payload,
                        WssReadEvent::Ping(payload) => {
                            consecutive_pings += 1;
                            if consecutive_pings > MAX_CONSECUTIVE_PINGS {
                                return Err(FfiError::TransportIo {
                                    detail: "shell3_read_failed".to_string(),
                                });
                            }
                            tokio::time::timeout(TCP_WRITE_TIMEOUT, async {
                                tx.lock().await.write_pong(&payload).await
                            })
                            .await
                            .map_err(|_| FfiError::TransportIo {
                                detail: "shell3_write_timeout".to_string(),
                            })?
                            .map_err(|_| FfiError::TransportIo {
                                detail: "shell3_write_failed".to_string(),
                            })?;
                        }
                        WssReadEvent::Close(payload) => {
                            let close_echo = if payload.len() >= 2 {
                                &payload[..2]
                            } else {
                                &[]
                            };
                            let _ = tokio::time::timeout(Duration::from_secs(2), async {
                                tx.lock().await.write_close(close_echo).await
                            })
                            .await;
                            return Err(FfiError::TransportIo {
                                detail: "shell3_read_failed".to_string(),
                            });
                        }
                    }
                };
                let n = frame.len();
                (frame, n)
            }
            SplitTransport::MultiHop {
                outer,
                exit_endpoint,
                inner_shell,
                inner_quic_mask,
                ..
            } => {
                let deadline = tokio::time::Instant::now() + timeout;
                loop {
                    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if rem.is_zero() {
                        return Err(FfiError::TransportIo {
                            detail: "multihop_recv_timeout".to_string(),
                        });
                    }
                    let (outer_plain, outer_flags, outer_wire) =
                        Box::pin(recv_decrypted_frame(outer, rem, telemetry)).await?;
                    if (outer_flags & FRAME_FLAG_PATH_CHALLENGE) != 0
                        && outer_plain.len() == PATH_TOKEN_LEN
                    {
                        let _ = Box::pin(send_encrypted_frame_with_flags(
                            outer,
                            FRAME_FLAG_PATH_RESPONSE,
                            &outer_plain,
                            telemetry,
                        ))
                        .await;
                        continue;
                    }
                    if (outer_flags & FRAME_FLAG_CHAFF) != 0
                        || ((outer_flags & FRAME_FLAG_KEEPALIVE) != 0 && outer_plain.is_empty())
                        || ((outer_flags & FRAME_FLAG_PATH_RESPONSE) != 0
                            && outer_plain.len() == PATH_TOKEN_LEN)
                    {
                        continue;
                    }
                    if (outer_flags & FRAME_FLAG_RELAY) == 0 {
                        continue;
                    }
                    let Ok(dec) = decode_relay_cell(&outer_plain) else {
                        continue;
                    };
                    if dec.endpoint != *exit_endpoint || dec.is_cover || dec.inner_datagram.is_empty()
                    {
                        continue;
                    }
                    let Ok(unwrapped) = unwrap_udp(
                        *inner_shell,
                        &RawUdpShell::new(),
                        inner_quic_mask,
                        dec.inner_datagram,
                    ) else {
                        continue;
                    };
                    break (unwrapped, outer_wire);
                }
            }
        };

        if rx_raw.len() < 8 {
            return Err(FfiError::CryptoRejected {
                detail: "inbound transport packet shorter than 8-byte rotating_sid".to_string(),
            });
        }
        let mut incoming_sid = [0u8; 8];
        incoming_sid.copy_from_slice(&rx_raw[..8]);

        let (rx_epoch, _) = current_sid_clock();
        let now = Instant::now();

        // Fast path: match incoming_sid against current epoch E ([-1, 0, +1] clock-skew window)
        // under read lock with strictly 1 AEAD attempt and fast-path prev_ratchet expiry scrubbing.
        enum FastPathResult {
            Decrypted {
                counter: u64,
                flags: u8,
                plain: Vec<u8>,
                sync_was_pending: bool,
                prev_was_expired: bool,
            },
            MatchedEpochFailed {
                observed_epoch: u64,
            },
            NotCurrentSid,
        }

        let fast_res = {
            let st = sess.ratchet.read().await;
            if let Some(matched_sid) = match_sid_in_window(st.keys.sid_key(), rx_epoch, &incoming_sid) {
                match open_transport_packet(&st.keys.tx_s2c, &st.keys.hp_key, &matched_sid, &rx_raw) {
                    Ok((counter, flags, plain)) => FastPathResult::Decrypted {
                        counter,
                        flags,
                        plain,
                        sync_was_pending: st.ratchet_sync_pending,
                        prev_was_expired: st.is_prev_expired(now),
                    },
                    Err(_) => FastPathResult::MatchedEpochFailed {
                        observed_epoch: st.keys.ratchet_epoch,
                    },
                }
            } else {
                FastPathResult::NotCurrentSid
            }
        };

        match fast_res {
            FastPathResult::Decrypted {
                counter,
                flags,
                plain,
                sync_was_pending,
                prev_was_expired,
            } => {
                if let Err(e) = sess.rx_replay.lock().await.check_and_record(counter) {
                    telemetry.record_replay_drop();
                    return Err(FfiError::CryptoRejected {
                        detail: format!("replay rejected: {e:?}"),
                    });
                }
                if sync_was_pending || prev_was_expired {
                    let mut st = sess.ratchet.write().await;
                    if sync_was_pending {
                        st.ratchet_sync_pending = false;
                    }
                    st.scrub_expired_prev(now);
                }
                sess.bytes_since_ratchet
                    .fetch_add(wire_len as u64, Ordering::Relaxed);
                return Ok((plain, flags, wire_len));
            }
            FastPathResult::MatchedEpochFailed { observed_epoch } => {
                // Only fall through if another task concurrently advanced ratchet_epoch;
                // otherwise reject immediately (strictly 1 AEAD attempt on forged packets).
                if sess.ratchet.read().await.keys.ratchet_epoch == observed_epoch {
                    return Err(FfiError::CryptoRejected {
                        detail: "open_transport_packet failed for matched current epoch SID"
                            .to_string(),
                    });
                }
            }
            FastPathResult::NotCurrentSid => {}
        }

        // Slow path: O(1) SID-guided dispatch across E, E-1 (10s grace), and E+1 lookahead.
        // Consistent lock ordering: rx_replay BEFORE ratchet.write() prevents any deadlock.
        let mut replay = sess.rx_replay.lock().await;
        let mut st = sess.ratchet.write().await;
        st.scrub_expired_prev(now);

        // 1) Re-check current epoch E in case another task concurrently ratcheted.
        if let Some(matched_sid) = match_sid_in_window(st.keys.sid_key(), rx_epoch, &incoming_sid) {
            let (rx_ctr, flags, plain) =
                open_transport_packet(&st.keys.tx_s2c, &st.keys.hp_key, &matched_sid, &rx_raw)
                    .map_err(|e| FfiError::CryptoRejected {
                        detail: format!(
                            "open_transport_packet failed for current epoch SID: {e:?}"
                        ),
                    })?;
            if let Err(e) = replay.check_and_record(rx_ctr) {
                telemetry.record_replay_drop();
                return Err(FfiError::CryptoRejected {
                    detail: format!("replay rejected for current epoch SID: {e:?}"),
                });
            }
            st.ratchet_sync_pending = false;
            sess.bytes_since_ratchet
                .fetch_add(wire_len as u64, Ordering::Relaxed);
            return Ok((plain, flags, wire_len));
        }

        // 2) Previous epoch E-1 grace window (10s TTL) for out-of-order UDP packets (never re-ratchets).
        if let Some(prev) = st.prev_ratchet.as_ref() {
            if let Some(matched_sid) = match_sid_in_window(&prev.sid_key, rx_epoch, &incoming_sid) {
                let (rx_ctr, flags, plain) =
                    open_transport_packet(&prev.rx_key, &prev.hp_key, &matched_sid, &rx_raw)
                        .map_err(|e| FfiError::CryptoRejected {
                            detail: format!(
                                "open_transport_packet failed for previous epoch SID: {e:?}"
                            ),
                        })?;
                if let Err(e) = replay.check_and_record(rx_ctr) {
                    telemetry.record_replay_drop();
                    return Err(FfiError::CryptoRejected {
                        detail: format!("replay rejected for previous epoch SID: {e:?}"),
                    });
                }
                return Ok((plain, flags, wire_len));
            }
        }

        // 3) 1-step forward peek (epoch E+1): commit ONLY after SID + AEAD + replay check succeed!
        let next = st.keys.peek_next_ratchet();
        if let Some(matched_sid) = match_sid_in_window(&next.sid_key, rx_epoch, &incoming_sid) {
            let (rx_ctr, flags, plain) =
                open_transport_packet(&next.tx_s2c, &next.hp_key, &matched_sid, &rx_raw).map_err(
                    |e| FfiError::CryptoRejected {
                        detail: format!("open_transport_packet failed for next epoch SID: {e:?}"),
                    },
                )?;
            if let Err(e) = replay.check_and_record(rx_ctr) {
                telemetry.record_replay_drop();
                return Err(FfiError::CryptoRejected {
                    detail: format!("replay rejected for next epoch SID: {e:?}"),
                });
            }
            let new_epoch = st.advance_from_peer(now);
            sess.bytes_since_ratchet.store(0, Ordering::Relaxed);
            telemetry.set_ratchet_epoch(new_epoch);
            return Ok((plain, flags, wire_len));
        }

        Err(FfiError::CryptoRejected {
            detail: "incoming rotating_sid did not match current, previous, or next ratchet epoch"
                .to_string(),
        })
    }

    fn wrap_udp(
        shell: ShellId,
        raw_shell: &RawUdpShell,
        quic_mask: &QuicV1Mask,
        frame: &[u8],
    ) -> Result<Vec<u8>, FfiError> {
        match shell {
            ShellId::RawUdp => raw_shell.wrap(frame).map_err(|_| FfiError::TransportIo {
                detail: "shell0_wrap_failed".to_string(),
            }),
            ShellId::QuicV1Mask => quic_mask.wrap(frame).map_err(|_| FfiError::TransportIo {
                detail: "shell1_wrap_failed".to_string(),
            }),
            ShellId::H3Masque => {
                if frame.len() == morphpq_core::PQ_RESUME_INIT_LEN {
                    return quic_mask.wrap(frame).map_err(|_| FfiError::TransportIo {
                        detail: "shell4_resumption_wrap_failed".to_string(),
                    });
                }
                H3MasqueDatagramCodec::new(quic_mask.clone(), H3_MASQUE_DEFAULT_QSID)
                    .and_then(|c| c.wrap(frame))
                    .map_err(|_| FfiError::TransportIo {
                        detail: "shell4_masque_wrap_failed".to_string(),
                    })
            }
            _ => Err(FfiError::InvalidConfig {
                detail: "non_udp_shell".to_string(),
            }),
        }
    }

    fn unwrap_udp(
        shell: ShellId,
        raw_shell: &RawUdpShell,
        quic_mask: &QuicV1Mask,
        datagram: &[u8],
    ) -> Result<Vec<u8>, FfiError> {
        match shell {
            ShellId::RawUdp => raw_shell
                .unwrap(datagram)
                .map(|s| s.to_vec())
                .map_err(|_| FfiError::CryptoRejected {
                    detail: "shell0_unwrap_failed".to_string(),
                }),
            ShellId::QuicV1Mask => quic_mask
                .unwrap_client(datagram)
                .map(|(_, payload)| payload)
                .map_err(|_| FfiError::CryptoRejected {
                    detail: "shell1_unwrap_failed".to_string(),
                }),
            ShellId::H3Masque => {
                let codec = H3MasqueDatagramCodec::new(quic_mask.clone(), H3_MASQUE_DEFAULT_QSID)
                    .map_err(|_| FfiError::InvalidConfig {
                        detail: "shell4_codec_init_failed".to_string(),
                    })?;
                if let Ok((_, payload)) = codec.unwrap_client(datagram) {
                    return Ok(payload);
                }
                if let Ok((_, payload)) = quic_mask.unwrap_client(datagram) {
                    if payload.len() == PQ_RESUME_RESP_LEN {
                        return Ok(payload);
                    }
                }
                Err(FfiError::CryptoRejected {
                    detail: "shell4_masque_unwrap_failed".to_string(),
                })
            }
            _ => Err(FfiError::InvalidConfig {
                detail: "non_udp_shell".to_string(),
            }),
        }
    }

    fn build_auth_payload(
        auth: &ParsedAuth,
        shell: ShellId,
        profile: PaddingProfile,
        token_attempt: usize,
        strict_token_exhaustion: bool,
    ) -> Result<AuthPayload, FfiError> {
        let mut sender_idx = [0u8; 8];
        OsRng.fill_bytes(&mut sender_idx);
        let morph_caps = AuthPayload::encode_morph_caps_for_shell(shell.as_u8(), profile)
            .map_err(|_| FfiError::InvalidConfig {
                detail: "invalid_shell_id".to_string(),
            })?;
        let client_ts = current_unix_secs();

        match auth {
            ParsedAuth::DirectPsk(_) => Ok(AuthPayload {
                auth_mode: AUTH_MODE_DIRECT_PSK_MUTUAL,
                epoch_id: 0,
                client_ts,
                morph_caps,
                credential: [0u8; 64],
                client_sender_idx: sender_idx,
            }),
            ParsedAuth::BlindToken { tokens, node_bound } => {
                let (selected_epoch, selected) =
                    if let Some((ep, tok)) = tokens.get(token_attempt) {
                        (*ep, tok.to_bytes())
                    } else if strict_token_exhaustion {
                        return Err(FfiError::InvalidCredential {
                            detail: "insufficient_fallback_tokens".to_string(),
                        });
                    } else {
                        tokens
                            .first()
                            .map(|(ep, t)| (*ep, t.to_bytes()))
                            .ok_or_else(|| FfiError::InvalidCredential {
                                detail: "insufficient_fallback_tokens".to_string(),
                            })?
                    };
                Ok(AuthPayload {
                    auth_mode: if *node_bound {
                        AUTH_MODE_VOPRF_BOUND
                    } else {
                        AUTH_MODE_VOPRF
                    },
                    epoch_id: selected_epoch,
                    client_ts,
                    morph_caps,
                    credential: selected,
                    client_sender_idx: sender_idx,
                })
            }
        }
    }

    fn current_unix_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    fn current_sid_clock() -> (u64, u64) {
        let secs = current_unix_secs();
        (secs / SID_EPOCH_SECS, secs % SID_EPOCH_SECS)
    }

    fn udp_bind_addr_for(server_addr: SocketAddr) -> &'static str {
        match (server_addr.is_ipv6(), server_addr.ip().is_loopback()) {
            (true, true) => "[::1]:0",
            (true, false) => "[::]:0",
            (false, true) => "127.0.0.1:0",
            (false, false) => "0.0.0.0:0",
        }
    }

    async fn resolve_addrs(endpoint: &str) -> Result<Vec<SocketAddr>, FfiError> {
        let lookup = tokio::time::timeout(DNS_RESOLVE_TIMEOUT, tokio::net::lookup_host(endpoint))
            .await
            .map_err(|_| FfiError::HandshakeFailed {
                detail: "dns_resolution_timeout".to_string(),
            })?;
        let addrs: Vec<SocketAddr> = lookup
            .map_err(|_| FfiError::HandshakeFailed {
                detail: "dns_resolution_failed".to_string(),
            })?
            .collect();
        if addrs.is_empty() {
            return Err(FfiError::HandshakeFailed {
                detail: "dns_no_addresses".to_string(),
            });
        }
        Ok(addrs)
    }

    fn hex_encode(bytes: &[u8]) -> String {
        const LUT: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(LUT[(b >> 4) as usize] as char);
            out.push(LUT[(b & 0x0F) as usize] as char);
        }
        out
    }

    fn hex_decode_32(hex: &str) -> Result<[u8; 32], FfiError> {
        let s = hex.trim();
        if s.len() != 64 {
            return Err(FfiError::InvalidCredential {
                detail: "psk_hex must be exactly 64 hex characters (32 bytes)".to_string(),
            });
        }
        let mut out = [0u8; 32];
        let bytes = s.as_bytes();
        for i in 0..32 {
            let hi = hex_nibble(bytes[2 * i]).ok_or_else(|| {
                out.zeroize();
                FfiError::InvalidCredential {
                    detail: "invalid hex digit in psk_hex".to_string(),
                }
            })?;
            let lo = hex_nibble(bytes[2 * i + 1]).ok_or_else(|| {
                out.zeroize();
                FfiError::InvalidCredential {
                    detail: "invalid hex digit in psk_hex".to_string(),
                }
            })?;
            out[i] = (hi << 4) | lo;
        }
        Ok(out)
    }

    fn hex_nibble(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    }

    #[cfg(unix)]
    fn raw_fd_of_std_udp(sock: &std::net::UdpSocket) -> i32 {
        use std::os::fd::AsRawFd;
        sock.as_raw_fd()
    }

    #[cfg(windows)]
    fn raw_fd_of_std_udp(sock: &std::net::UdpSocket) -> i32 {
        use std::os::windows::io::AsRawSocket;
        sock.as_raw_socket() as i32
    }

    #[cfg(not(any(unix, windows)))]
    fn raw_fd_of_std_udp(_sock: &std::net::UdpSocket) -> i32 {
        -1
    }

    #[cfg(unix)]
    fn raw_fd_of_tcp_socket(sock: &TcpSocket) -> i32 {
        use std::os::fd::AsRawFd;
        sock.as_raw_fd()
    }

    #[cfg(windows)]
    fn raw_fd_of_tcp_socket(sock: &TcpSocket) -> i32 {
        use std::os::windows::io::AsRawSocket;
        sock.as_raw_socket() as i32
    }

    #[cfg(not(any(unix, windows)))]
    fn raw_fd_of_tcp_socket(_sock: &TcpSocket) -> i32 {
        -1
    }

    fn bind_protected_udp_socket(
        server_addr: SocketAddr,
        protector: Option<&Arc<dyn TunnelSocketProtector>>,
        bind_err_detail: &'static str,
    ) -> Result<UdpSocket, FfiError> {
        let bind_ip = udp_bind_addr_for(server_addr);
        let std_sock = std::net::UdpSocket::bind(bind_ip).map_err(|_| FfiError::TransportIo {
            detail: bind_err_detail.to_string(),
        })?;
        std_sock
            .set_nonblocking(true)
            .map_err(|_| FfiError::TransportIo {
                detail: bind_err_detail.to_string(),
            })?;
        if let Some(p) = protector {
            if !p.protect_fd(raw_fd_of_std_udp(&std_sock)) {
                return Err(FfiError::TransportIo {
                    detail: "socket_protect_failed".to_string(),
                });
            }
        }
        UdpSocket::from_std(std_sock).map_err(|_| FfiError::TransportIo {
            detail: bind_err_detail.to_string(),
        })
    }

    async fn connect_protected_tcp_stream(
        server_addr: SocketAddr,
        protector: Option<&Arc<dyn TunnelSocketProtector>>,
        connect_err_detail: &'static str,
    ) -> Result<TcpStream, FfiError> {
        let tcp_sock = if server_addr.is_ipv6() {
            TcpSocket::new_v6()
        } else {
            TcpSocket::new_v4()
        }
        .map_err(|_| FfiError::HandshakeFailed {
            detail: connect_err_detail.to_string(),
        })?;
        if let Some(p) = protector {
            if !p.protect_fd(raw_fd_of_tcp_socket(&tcp_sock)) {
                return Err(FfiError::TransportIo {
                    detail: "socket_protect_failed".to_string(),
                });
            }
        }
        let stream = tcp_sock
            .connect(server_addr)
            .await
            .map_err(|_| FfiError::HandshakeFailed {
                detail: connect_err_detail.to_string(),
            })?;
        let _ = stream.set_nodelay(true);
        Ok(stream)
    }

    fn internet_checksum_16(slices: &[&[u8]]) -> u16 {
        let mut sum = 0u32;
        let mut carry_byte: Option<u8> = None;
        for slice in slices {
            let mut idx = 0usize;
            if let Some(prev) = carry_byte.take() {
                if let Some(&first) = slice.first() {
                    sum += u32::from(u16::from_be_bytes([prev, first]));
                    idx = 1;
                } else {
                    carry_byte = Some(prev);
                    continue;
                }
            }
            while idx + 1 < slice.len() {
                sum += u32::from(u16::from_be_bytes([slice[idx], slice[idx + 1]]));
                idx += 2;
            }
            if idx < slice.len() {
                carry_byte = Some(slice[idx]);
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

    fn synthesize_local_icmp_ptb(
        packet: &[u8],
        meta: &ServerMeta,
        effective_mtu: u16,
    ) -> Option<Vec<u8>> {
        if packet.len() <= usize::from(effective_mtu) {
            return None;
        }
        match packet[0] >> 4 {
            4 => {
                if packet.len() < 28 {
                    return None;
                }
                let ihl = usize::from(packet[0] & 0x0F) * 4;
                if ihl < 20 || ihl + 8 > packet.len() {
                    return None;
                }
                let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
                if total_len < ihl + 8
                    || total_len > packet.len()
                    || total_len <= usize::from(effective_mtu)
                {
                    return None;
                }
                let flags_frag = u16::from_be_bytes([packet[6], packet[7]]);
                if (flags_frag & 0x4000) == 0 || (flags_frag & 0x1FFF) != 0 || packet[9] == 1 {
                    return None;
                }
                let src_v4 = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
                let assigned_u32 = u32::from_be_bytes(meta.assigned_tun_v4);
                let mut gw_v4 = if assigned_u32 != 0 {
                    Ipv4Addr::from((assigned_u32 & 0xFFFF_FF00) | 1)
                } else {
                    Ipv4Addr::new(10, 66, 0, 1)
                };
                if gw_v4 == src_v4 {
                    gw_v4 = Ipv4Addr::new(10, 66, 0, 1);
                }
                let quote_len = total_len.min(ihl + 8).min(576 - 28);
                let mut icmp = Vec::with_capacity(8 + quote_len);
                icmp.extend_from_slice(&[3, 4, 0, 0, 0, 0]);
                icmp.extend_from_slice(&effective_mtu.to_be_bytes());
                icmp.extend_from_slice(&packet[..quote_len]);
                let icmp_csum = internet_checksum_16(&[&icmp]);
                icmp[2..4].copy_from_slice(&icmp_csum.to_be_bytes());

                let ip_total = (20 + icmp.len()) as u16;
                let mut out = Vec::with_capacity(usize::from(ip_total));
                out.extend_from_slice(&[0x45, 0x00]);
                out.extend_from_slice(&ip_total.to_be_bytes());
                out.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 64, 1, 0x00, 0x00]);
                out.extend_from_slice(&gw_v4.octets());
                out.extend_from_slice(&src_v4.octets());
                let ip_csum = internet_checksum_16(&[&out[..20]]);
                out[10..12].copy_from_slice(&ip_csum.to_be_bytes());
                out.extend_from_slice(&icmp);
                Some(out)
            }
            6 => {
                if packet.len() < 48 {
                    return None;
                }
                let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
                let total_len = 40usize.checked_add(payload_len)?;
                if total_len > packet.len() || total_len <= usize::from(effective_mtu) {
                    return None;
                }
                if packet[6] == 58 && packet.get(40).is_some_and(|&t| t < 128) {
                    return None;
                }
                let mut src_oct = [0u8; 16];
                src_oct.copy_from_slice(&packet[8..24]);
                let src_v6 = Ipv6Addr::from(src_oct);
                let assigned_u128 = u128::from_be_bytes(meta.assigned_tun_v6);
                let mut gw_v6 = if assigned_u128 != 0 {
                    Ipv6Addr::from((assigned_u128 & !0xFFFF_FFFF_FFFF_FFFFu128) | 1)
                } else {
                    Ipv6Addr::new(0xfd70, 0, 0, 0, 0, 0, 0, 1)
                };
                if gw_v6 == src_v6 {
                    gw_v6 = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
                }
                let quote_len = total_len.min(1_280 - 48);
                let mut icmp6 = Vec::with_capacity(8 + quote_len);
                icmp6.extend_from_slice(&[2, 0, 0, 0]);
                icmp6.extend_from_slice(&u32::from(effective_mtu).to_be_bytes());
                icmp6.extend_from_slice(&packet[..quote_len]);

                let mut pseudo = [0u8; 40];
                pseudo[0..16].copy_from_slice(&gw_v6.octets());
                pseudo[16..32].copy_from_slice(&src_v6.octets());
                pseudo[32..36].copy_from_slice(&(icmp6.len() as u32).to_be_bytes());
                pseudo[39] = 58;
                let csum = internet_checksum_16(&[&pseudo, &icmp6]);
                icmp6[2..4].copy_from_slice(&csum.to_be_bytes());

                let mut out = Vec::with_capacity(40 + icmp6.len());
                out.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
                out.extend_from_slice(&(icmp6.len() as u16).to_be_bytes());
                out.extend_from_slice(&[58, 64]);
                out.extend_from_slice(&gw_v6.octets());
                out.extend_from_slice(&src_v6.octets());
                out.extend_from_slice(&icmp6);
                Some(out)
            }
            _ => None,
        }
    }

    fn effective_inner_mtu_for_shell(shell: ShellId) -> u16 {
        let overhead: u16 = match shell {
            ShellId::RawUdp => 48 + 35,
            ShellId::QuicV1Mask => 48 + 54,
            ShellId::Tls13Decoy => 72 + 58,
            ShellId::WssCdn => 72 + 65,
            ShellId::H3Masque => 48 + 59,
        };
        1_280u16.saturating_sub(overhead).max(576)
    }

    fn rfc1624_update_checksum(old_check: u16, old_word: u16, new_word: u16) -> u16 {
        let mut sum = u32::from(!old_check) + u32::from(!old_word) + u32::from(new_word);
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn clamp_tcp_mss_in_place(packet: &mut [u8], effective_l3_mtu: u16) {
        if packet.is_empty() {
            return;
        }
        let (tcp_offset, pkt_end) = match packet[0] >> 4 {
            4 => {
                if packet.len() < 40 {
                    return;
                }
                let ihl = usize::from(packet[0] & 0x0F) * 4;
                if ihl < 20 || ihl > packet.len() {
                    return;
                }
                let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
                if total_len < ihl + 20 || total_len > packet.len() {
                    return;
                }
                let frag_off = u16::from_be_bytes([packet[6], packet[7]]) & 0x1FFF;
                if frag_off != 0 || packet[9] != 6 {
                    return;
                }
                (ihl, total_len)
            }
            6 => {
                if packet.len() < 60 {
                    return;
                }
                let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
                let Some(total_len) = 40usize.checked_add(payload_len) else {
                    return;
                };
                if total_len > packet.len() {
                    return;
                }
                let mut next_hdr = packet[6];
                let mut off = 40usize;
                let mut hops = 0usize;
                while next_hdr != 6 {
                    if hops >= 4 {
                        return;
                    }
                    match next_hdr {
                        0 | 43 | 60 => {
                            if off + 2 > total_len {
                                return;
                            }
                            let nh = packet[off];
                            let ext_len = (usize::from(packet[off + 1]) + 1) * 8;
                            let Some(next_off) = off.checked_add(ext_len) else {
                                return;
                            };
                            if next_off > total_len {
                                return;
                            }
                            off = next_off;
                            next_hdr = nh;
                        }
                        44 => {
                            if off + 8 > total_len {
                                return;
                            }
                            let frag_field =
                                u16::from_be_bytes([packet[off + 2], packet[off + 3]]);
                            if (frag_field & 0xFFF8) != 0 {
                                return;
                            }
                            next_hdr = packet[off];
                            off += 8;
                        }
                        _ => return,
                    }
                    hops += 1;
                }
                if off + 20 > total_len {
                    return;
                }
                (off, total_len)
            }
            _ => return,
        };

        let tcp = &mut packet[tcp_offset..pkt_end];
        if tcp.len() < 20 {
            return;
        }
        let data_off = usize::from(tcp[12] >> 4) * 4;
        if data_off < 20 || data_off > tcp.len() {
            return;
        }
        let flags = tcp[13];
        if (flags & 0x02) == 0 || (flags & 0x04) != 0 {
            return;
        }
        let max_mss =
            u16::try_from(usize::from(effective_l3_mtu).saturating_sub(tcp_offset + 20))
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
                    return;
                }
                let new_bytes = max_mss.to_be_bytes();
                let mut csum = u16::from_be_bytes([tcp[16], tcp[17]]);
                if mss_off % 2 == 0 {
                    tcp[mss_off] = new_bytes[0];
                    tcp[mss_off + 1] = new_bytes[1];
                    csum = rfc1624_update_checksum(csum, cur_mss, max_mss);
                } else {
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
                return;
            }
            opt_pos += olen;
        }
    }

    #[cfg(test)]
    pub(crate) static OEM_GATE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[cfg(test)]
    mod tests {
        use super::*;
        use morphpq_core::{server_respond_with_psk, verify_direct_psk, StaticServerKeypair};

        fn sample_session_keys() -> SessionKeys {
            let mut rng = OsRng;
            let kp = StaticServerKeypair::generate(&mut rng).unwrap();
            let psk = [0x61u8; 32];
            let auth = AuthPayload {
                auth_mode: AUTH_MODE_DIRECT_PSK_MUTUAL,
                epoch_id: 0,
                client_ts: 1_800_000_000,
                morph_caps: 0x0F,
                credential: [0u8; 64],
                client_sender_idx: [5; 8],
            };
            let (chs, ch) =
                ClientHandshake::initiate(&mut rng, kp.public_bundle(), auth, Some(&psk), None)
                    .unwrap();
            let meta = ServerMeta {
                server_session_id: [6; 8],
                assigned_tun_v4: [10, 66, 0, 2],
                assigned_tun_v6: [0; 16],
                keepalive_sec: 25,
                active_shell: 0,
                padding_profile: PaddingProfile::Gaming,
                rekey_mb: 512,
            };
            let (_a, _m, sh, _skeys) =
                server_respond_with_psk(&mut rng, &kp, &ch, Some(&psk), |a, h3| {
                    verify_direct_psk(&psk, a, h3)?;
                    Ok(meta)
                })
                .unwrap();
            chs.finalize(&sh).unwrap().1
        }

        #[test]
        fn engine_ratchet_state_e_plus_2_lock_prev_scrub_and_sid_skew_window() {
            let mut st = RatchetKeyState::new(sample_session_keys());
            let t0 = st.last_ratchet;

            // [-1, 0, +1] SID clock skew window matches -1, 0, +1 and rejects -2, +2
            let sid_99 = st.keys.rotating_sid(99);
            let sid_100 = st.keys.rotating_sid(100);
            let sid_101 = st.keys.rotating_sid(101);
            let sid_98 = st.keys.rotating_sid(98);
            let sid_102 = st.keys.rotating_sid(102);
            assert_eq!(match_sid_in_window(st.keys.sid_key(), 100, &sid_99), Some(sid_99));
            assert_eq!(match_sid_in_window(st.keys.sid_key(), 100, &sid_100), Some(sid_100));
            assert_eq!(match_sid_in_window(st.keys.sid_key(), 100, &sid_101), Some(sid_101));
            assert_eq!(match_sid_in_window(st.keys.sid_key(), 100, &sid_98), None);
            assert_eq!(match_sid_in_window(st.keys.sid_key(), 100, &sid_102), None);

            // Periodic ratchet triggers once at t0 + 125s, then E+2 lock blocks a second trigger
            // AND makes repeated `advance_local()` calls idempotent until peer confirmation!
            let t1 = t0 + Duration::from_secs(RATCHET_INTERVAL_SECS + 5);
            assert!(st.is_periodic_ratchet_due(0, t1));
            assert_eq!(st.advance_local(t1), 1);
            assert_eq!(st.advance_local(t1), 1, "E+2 lock must hold epoch at 1");
            assert!(st.ratchet_sync_pending);
            assert!(st.prev_ratchet.is_some());

            let t2 = t1 + Duration::from_secs(RATCHET_INTERVAL_SECS + 5);
            assert!(!st.is_periodic_ratchet_due(RATCHET_BYTES_LIMIT, t2));
            assert!(st.is_prev_expired(t2));
            st.scrub_expired_prev(t2);
            assert!(st.prev_ratchet.is_none());

            // Clearing sync pending unlocks the next ratchet cleanly
            st.ratchet_sync_pending = false;
            assert!(st.is_periodic_ratchet_due(0, t2));
        }

        #[test]
        fn shell3_sni_override_never_pollutes_dns_wss_endpoints_with_decoy_sni() {
            // Real DNS WSS endpoint MUST ignore Shell 2 decoy SNI (`cdn.cloudflare.net` or custom decoy).
            assert_eq!(
                select_wss_sni_override(
                    "wss://fra01.morphpq.org:443/ws",
                    "/ws",
                    Some("cdn.cloudflare.net")
                )
                .unwrap(),
                None
            );
            assert_eq!(
                select_wss_sni_override(
                    "wss://fra01.morphpq.org:443/ws",
                    "/ws",
                    Some("www.microsoft.com")
                )
                .unwrap(),
                None
            );
            // IP literal endpoint with explicit non-default SNI preserves override for TLS SAN matching.
            assert_eq!(
                select_wss_sni_override("wss://127.0.0.1:4443", "/ws", Some("cdn.morphpq.org"))
                    .unwrap(),
                Some("cdn.morphpq.org")
            );
            // IP literal endpoint with default Shell 2 decoy SNI ignores the decoy.
            assert_eq!(
                select_wss_sni_override("wss://127.0.0.1:4443", "/ws", Some("cdn.cloudflare.net"))
                    .unwrap(),
                None
            );
        }

        #[test]
        fn build_auth_payload_preserves_sharded_fallback_epoch_and_fails_fast_on_exhaustion() {
            let shard0_ep = 20_794u32;
            let shard5_ep = (5u32 << 26) | 20_794u32;
            let auth = ParsedAuth::BlindToken {
                tokens: vec![
                    (shard0_ep, BlindToken([0x11; 64])),
                    (shard5_ep, BlindToken([0x22; 64])),
                ],
                node_bound: true,
            };
            let p0 =
                build_auth_payload(&auth, ShellId::QuicV1Mask, PaddingProfile::Gaming, 0, true)
                    .unwrap();
            assert_eq!(p0.auth_mode, AUTH_MODE_VOPRF_BOUND);
            assert_eq!(p0.epoch_id, shard0_ep);
            assert_eq!(p0.morph_caps, 1u8 << ShellId::QuicV1Mask.as_u8());
            assert_eq!(p0.credential, [0x11; 64]);
            let p1 =
                build_auth_payload(&auth, ShellId::Tls13Decoy, PaddingProfile::Balanced, 1, true)
                    .unwrap();
            assert_eq!(p1.auth_mode, AUTH_MODE_VOPRF_BOUND);
            assert_eq!(p1.epoch_id, shard5_ep);
            assert_eq!(p1.morph_caps, (1u8 << ShellId::Tls13Decoy.as_u8()) | (1u8 << 4));
            assert_eq!(p1.credential, [0x22; 64]);
            let err =
                build_auth_payload(&auth, ShellId::WssCdn, PaddingProfile::Gaming, 2, true)
                    .expect_err("must fail fast rather than silently reusing token 0");
            assert_eq!(
                err,
                FfiError::InvalidCredential {
                    detail: "insufficient_fallback_tokens".to_string()
                }
            );

            let sample_bundle = vec![0x42u8; SERVER_BUNDLE_LEN];
            let short_fp = server_bundle_fingerprint(sample_bundle.clone()).unwrap();
            let full_hex = server_bundle_blake3_hex(sample_bundle).unwrap();
            assert_eq!(short_fp.len(), 16);
            assert_eq!(full_hex.len(), 64);
            assert!(full_hex.starts_with(&short_fp));

            let packed = pack_sharded_fallback_blind_token(shard5_ep, vec![0x55; 64]).unwrap();
            assert_eq!(packed.len(), PACKED_SHARDED_BLIND_TOKEN_LEN);
            assert_eq!(&packed[..4], &shard5_ep.to_le_bytes());
        }

        #[test]
        fn audit_12_13_local_icmp_ptb_synthesis_and_socket_protector_fail_closed() {
            let meta = ServerMeta {
                server_session_id: [1; 8],
                assigned_tun_v4: [10, 66, 4, 19],
                assigned_tun_v6: Ipv6Addr::new(0xfd70, 0, 0, 0, 0, 0, 0, 0x19).octets(),
                keepalive_sec: 25,
                active_shell: ShellId::QuicV1Mask.as_u8(),
                padding_profile: PaddingProfile::Balanced,
                rekey_mb: 512,
            };
            let eff_mtu = effective_inner_mtu_for_shell(ShellId::QuicV1Mask);
            assert_eq!(eff_mtu, 1_178);

            let mut v4_quic = vec![0xAAu8; 1_240];
            v4_quic[0] = 0x45;
            v4_quic[2..4].copy_from_slice(&1_240u16.to_be_bytes());
            v4_quic[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
            v4_quic[8] = 64;
            v4_quic[9] = 17;
            v4_quic[12..16].copy_from_slice(&[10, 66, 4, 19]);
            v4_quic[16..20].copy_from_slice(&[1, 1, 1, 1]);
            let ptb4 = synthesize_local_icmp_ptb(&v4_quic, &meta, eff_mtu).unwrap();
            assert_eq!(internet_checksum_16(&[&ptb4[..20]]), 0);
            assert_eq!(ptb4[20], 3);
            assert_eq!(ptb4[21], 4);
            assert_eq!(u16::from_be_bytes([ptb4[26], ptb4[27]]), 1_178);
            assert_eq!(internet_checksum_16(&[&ptb4[20..]]), 0);

            let mut v6_quic = vec![0xBBu8; 1_240];
            v6_quic[0..4].copy_from_slice(&[0x60, 0x00, 0x00, 0x00]);
            v6_quic[4..6].copy_from_slice(&1_200u16.to_be_bytes());
            v6_quic[6] = 17;
            v6_quic[7] = 64;
            v6_quic[8..24].copy_from_slice(&meta.assigned_tun_v6);
            v6_quic[24..40]
                .copy_from_slice(&Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111).octets());
            let ptb6 = synthesize_local_icmp_ptb(&v6_quic, &meta, eff_mtu).unwrap();
            assert_eq!(ptb6[6], 58);
            assert_eq!(ptb6[40], 2);
            assert_eq!(u32::from_be_bytes([ptb6[44], ptb6[45], ptb6[46], ptb6[47]]), 1_178);

            struct DenyProtector;
            impl TunnelSocketProtector for DenyProtector {
                fn protect_fd(&self, _fd: i32) -> bool {
                    false
                }
            }
            let deny: Arc<dyn TunnelSocketProtector> = Arc::new(DenyProtector);
            let err = bind_protected_udp_socket(
                "127.0.0.1:51820".parse().unwrap(),
                Some(&deny),
                "udp_bind_failed",
            )
            .unwrap_err();
            assert_eq!(
                err,
                FfiError::TransportIo {
                    detail: "socket_protect_failed".to_string()
                }
            );
        }

        #[cfg(not(feature = "commercial-oem-gate"))]
        #[test]
        fn foss_agplv3_build_runs_without_morphpq_gate_and_rejects_oem_grant_api() {
            let _gate_guard = OEM_GATE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            set_commercial_oem_required(false);
            let mut rng = OsRng;
            let srv_kp = StaticServerKeypair::generate(&mut rng).unwrap();
            let base_cfg = FfiTunnelConfig {
                udp_endpoint: Some("127.0.0.1:41820".to_string()),
                tcp_endpoint: None,
                wss_endpoint: None,
                server_public_bundle: srv_kp.public_bundle().to_bytes().to_vec(),
                auth: FfiAuthConfig::DirectPsk {
                    psk_hex: "11".repeat(32),
                },
                shell_preference: ShellPreference::RawUdp,
                mode: VpnMode::Gaming,
                timeout_ms: 1_500,
                sni_host: String::new(),
                wss_path: "/ws".to_string(),
                obfs_key: None,
                fallback_blind_tokens: Vec::new(),
            };
            let agpl_tun = MorphTunnel::new(base_cfg.clone()).unwrap();
            assert!(agpl_tun.verified_commercial_grant().is_none());
            assert!(matches!(
                MorphTunnel::new_commercial_oem(base_cfg, vec![0u8; 32], vec![0u8; 32], vec![0u8; 2592]),
                Err(FfiError::InvalidConfig { ref detail }) if detail.contains("commercial_oem_gate_not_enabled_in_foss_build")
            ));
        }

        #[cfg(feature = "commercial-oem-gate-test")]
        #[test]
        fn c53_06_commercial_oem_strict_gate_blocks_ungranted_new_and_enforces_mpqg_receipt() {
            use morphpq_gate::{CAP_ALL_ENTERPRISE_OEM, LicenseAuthoritySigner};
            let _gate_guard = OEM_GATE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

            let mut rng = OsRng;
            let srv_kp = StaticServerKeypair::generate(&mut rng).unwrap();
            let base_cfg = FfiTunnelConfig {
                udp_endpoint: Some("127.0.0.1:41820".to_string()),
                tcp_endpoint: None,
                wss_endpoint: None,
                server_public_bundle: srv_kp.public_bundle().to_bytes().to_vec(),
                auth: FfiAuthConfig::DirectPsk {
                    psk_hex: "11".repeat(32),
                },
                shell_preference: ShellPreference::RawUdp,
                mode: VpnMode::Gaming,
                timeout_ms: 1_500,
                sni_host: String::new(),
                wss_path: "/ws".to_string(),
                obfs_key: None,
                fallback_blind_tokens: Vec::new(),
            };

            set_commercial_oem_required(true);
            assert!(is_commercial_oem_required());
            let ungranted_err = match MorphTunnel::new(base_cfg.clone()) {
                Ok(_) => panic!("un-granted MorphTunnel::new must be rejected under strict OEM policy"),
                Err(e) => e,
            };
            assert!(matches!(
                ungranted_err,
                FfiError::InvalidConfig { ref detail } if detail.contains("commercial_oem_grant_required")
            ));

            // 1. Self-signed rogue authority MUST be rejected even with a valid signature (M-04).
            let rogue_authority = LicenseAuthoritySigner::from_seeds([0x41; 32], [0x42; 32]);
            let rogue_pk = rogue_authority.public_key();
            let now = current_unix_secs();
            let rogue_grant = rogue_authority
                .issue_grant(
                    &mut rng,
                    7,
                    CAP_ALL_ENTERPRISE_OEM,
                    250,
                    now.saturating_sub(60),
                    now + 86_400,
                    "Rogue Self-Signed Corp",
                    "rogue-sdk",
                )
                .unwrap();
            let rogue_err = match MorphTunnel::new_commercial_oem(
                base_cfg.clone(),
                rogue_grant.to_bytes().unwrap(),
                rogue_pk.ed25519_pk.to_vec(),
                rogue_pk.mldsa87_pk.to_vec(),
            ) {
                Ok(_) => panic!("self-signed non-official authority MUST be rejected (M-04)"),
                Err(e) => e,
            };
            assert!(matches!(
                rogue_err,
                FfiError::CryptoRejected { ref detail } if detail.contains("commercial_grant_rejected")
            ));

            // 2. Grant verified against its explicit pinned anchor instantiates MorphTunnel and enforces data-plane expiry (M-04).
            let authority = LicenseAuthoritySigner::from_seeds([0x51; 32], [0xA2; 32]);
            let auth_pk = authority.public_key();
            let pinned_anchor = auth_pk.anchor_bytes();
            let grant = authority
                .issue_grant(
                    &mut rng,
                    7,
                    CAP_ALL_ENTERPRISE_OEM,
                    250,
                    now.saturating_sub(60),
                    now + 86_400,
                    "ExpressTierOem Corp",
                    "oem-vpn-sdk",
                )
                .unwrap();
            let grant_bytes = grant.to_bytes().unwrap();

            // Even with valid signature, public new_commercial_oem MUST reject keys not matching OFFICIAL_PRE_GA_AUTHORITY_ANCHOR_BYTES.
            assert!(MorphTunnel::new_commercial_oem(
                base_cfg.clone(),
                grant_bytes.clone(),
                auth_pk.ed25519_pk.to_vec(),
                auth_pk.mldsa87_pk.to_vec(),
            )
            .is_err());

            let receipt = verify_commercial_license_grant_against_anchor_for_test(
                grant_bytes,
                auth_pk.ed25519_pk.to_vec(),
                auth_pk.mldsa87_pk.to_vec(),
                &pinned_anchor,
                CAP_LAYER2_WIRE_SHELLS | CAP_LAYER2_FFI_SDK,
                now,
            )
            .expect("valid MPQG hybrid PQ commercial grant must verify against pinned anchor");
            let oem_tun = MorphTunnel::build_validated_tunnel(base_cfg.clone(), Vec::new(), Some(receipt))
                .expect("verified receipt must instantiate MorphTunnel");
            let info = oem_tun
                .verified_commercial_grant()
                .expect("MorphTunnel must retain verified MPQG grant metadata");
            assert_eq!(info.grant_serial, 7);
            assert_eq!(info.licensee_org, "ExpressTierOem Corp");

            // 3. Expired commercial grant MUST be rejected immediately on send_ip_packet and recv_ip_packet!
            let expired_receipt = VerifiedCommercialGrantInfo {
                expires_at_unix: now.saturating_sub(10),
                ..info
            };
            let expired_tun =
                MorphTunnel::build_validated_tunnel(base_cfg.clone(), Vec::new(), Some(expired_receipt))
                    .unwrap();
            assert!(matches!(
                expired_tun.send_ip_packet(vec![0x45, 0x00, 0x00, 20]),
                Err(FfiError::CryptoRejected { ref detail }) if detail == "commercial_grant_expired"
            ));
            assert!(matches!(
                expired_tun.recv_ip_packet(50),
                Err(FfiError::CryptoRejected { ref detail }) if detail == "commercial_grant_expired"
            ));

            set_commercial_oem_required(false);
            if !cfg!(feature = "commercial-oem-strict") {
                assert!(!is_commercial_oem_required());
                let agpl_tun = MorphTunnel::new(base_cfg).unwrap();
                assert!(agpl_tun.verified_commercial_grant().is_none());
            }
        }
    }
}

#[cfg(test)]
pub(crate) use inner::OEM_GATE_TEST_LOCK;

pub use inner::{
    is_commercial_oem_required, morphpq_protocol_id, pack_sharded_fallback_blind_token,
    recommended_inner_mtu_for_shell, server_bundle_blake3_digest, server_bundle_blake3_hex,
    server_bundle_fingerprint, set_commercial_oem_required, verify_commercial_license_grant,
    MorphTunnel, VerifiedCommercialGrantInfo,
};
