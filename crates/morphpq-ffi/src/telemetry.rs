//! Lock-free live telemetry snapshot & state callback interface for mobile UIs.

#[forbid(unsafe_code)]
mod inner {
    use crate::config::{ActiveShell, VpnMode};
    use std::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering};
    use std::sync::Mutex;

    /// High-level lifecycle state of the `MorphPQ` tunnel shown in the mobile UI.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
    pub enum TunnelState {
        Disconnected,
        Connecting,
        Connected,
        Reconnecting,
        Error,
    }

    impl TunnelState {
        pub const fn as_u8(self) -> u8 {
            match self {
                Self::Disconnected => 0,
                Self::Connecting => 1,
                Self::Connected => 2,
                Self::Reconnecting => 3,
                Self::Error => 4,
            }
        }

        pub const fn from_u8(v: u8) -> Self {
            match v {
                0 => Self::Disconnected,
                1 => Self::Connecting,
                2 => Self::Connected,
                3 => Self::Reconnecting,
                _ => Self::Error,
            }
        }
    }

    /// Immutable live telemetry snapshot rendered by Phazel VPN's Obsidian Precision HUD pill.
    #[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
    pub struct TelemetrySnapshot {
        pub state: TunnelState,
        pub active_shell: ActiveShell,
        pub mode: VpnMode,
        /// Fixed suite descriptor (`"MorphPQ-Suite-1: ML-KEM-1024 + X25519 + XChaCha20-Poly1305"`).
        pub cipher_suite: String,
        /// Assigned IPv4 tunnel address (`"10.x.y.z"`), empty when disconnected.
        pub assigned_ipv4: String,
        /// Assigned IPv6 tunnel address, empty when disconnected.
        pub assigned_ipv6: String,
        /// 1-RTT `True PQ-FS` handshake latency in microseconds.
        pub handshake_us: u64,
        /// Most recent measured round-trip probe latency in microseconds.
        pub last_rtt_us: u64,
        pub tx_bytes: u64,
        pub rx_bytes: u64,
        pub tx_packets: u64,
        pub rx_packets: u64,
        pub replay_drops: u64,
        pub ratchet_epoch: u64,
        pub roam_count: u64,
        pub keepalive_sec: u16,
        /// Shell-aware effective inner L3 MTU over a `1,280 B` IPv6/CGNAT outer path
        /// (`1,197 / 1,178 / 1,150 / 1,143 B` for `Shell 0/1/2/3`; `1,280` when disconnected).
        pub effective_inner_mtu: u16,
    }

    /// Pure shell-aware effective inner L3 MTU lookup (`1,280 B` outer IPv6/CGNAT path budget).
    pub const fn shell_effective_inner_mtu(shell: ActiveShell) -> u16 {
        match shell {
            ActiveShell::None => 1_280,
            ActiveShell::RawUdp => 1_197,
            ActiveShell::QuicV1Mask => 1_178,
            ActiveShell::Tls13Decoy => 1_150,
            ActiveShell::WssCdn => 1_143,
            ActiveShell::H3Masque => 1_173,
        }
    }

    /// Callback interface implemented in Kotlin / Swift to receive push state updates.
    #[uniffi::export(callback_interface)]
    pub trait TunnelStateListener: Send + Sync {
        fn on_state_changed(&self, snapshot: TelemetrySnapshot);
    }

    /// Callback interface implemented by Android `PhazelVpnService` (`VpnService.protect(fd)`)
    /// so every outbound UDP (`Shell 0/1`, including `roam_network()`) and TCP (`Shell 2/3`) socket
    /// bypasses `tun0` individually without excluding the entire Phazel app package (`[AUDIT-13]`).
    #[uniffi::export(callback_interface)]
    pub trait TunnelSocketProtector: Send + Sync {
        fn protect_fd(&self, fd: i32) -> bool;
    }

    pub const CIPHER_SUITE_LABEL: &str =
        "MorphPQ-Suite-1 (ML-KEM-1024 + X25519 + XChaCha20-Poly1305 + BLAKE3)";

    pub struct AtomicTelemetry {
        state: AtomicU8,
        shell: AtomicU8,
        mode: AtomicU8,
        handshake_us: AtomicU64,
        last_rtt_us: AtomicU64,
        tx_bytes: AtomicU64,
        rx_bytes: AtomicU64,
        tx_packets: AtomicU64,
        rx_packets: AtomicU64,
        replay_drops: AtomicU64,
        ratchet_epoch: AtomicU64,
        roam_count: AtomicU64,
        keepalive_sec: AtomicU32,
        assigned_ipv4: Mutex<String>,
        assigned_ipv6: Mutex<String>,
    }

    impl AtomicTelemetry {
        pub fn new(mode: VpnMode) -> Self {
            Self {
                state: AtomicU8::new(TunnelState::Disconnected.as_u8()),
                shell: AtomicU8::new(0),
                mode: AtomicU8::new(mode.as_u8()),
                handshake_us: AtomicU64::new(0),
                last_rtt_us: AtomicU64::new(0),
                tx_bytes: AtomicU64::new(0),
                rx_bytes: AtomicU64::new(0),
                tx_packets: AtomicU64::new(0),
                rx_packets: AtomicU64::new(0),
                replay_drops: AtomicU64::new(0),
                ratchet_epoch: AtomicU64::new(0),
                roam_count: AtomicU64::new(0),
                keepalive_sec: AtomicU32::new(0),
                assigned_ipv4: Mutex::new(String::new()),
                assigned_ipv6: Mutex::new(String::new()),
            }
        }

        pub fn set_state(&self, st: TunnelState) {
            self.state.store(st.as_u8(), Ordering::Relaxed);
        }

        pub fn set_mode(&self, m: VpnMode) {
            self.mode.store(m.as_u8(), Ordering::Relaxed);
        }

        pub fn set_connected_meta(
            &self,
            shell: ActiveShell,
            handshake_us: u64,
            ipv4: String,
            ipv6: String,
            keepalive_sec: u16,
            ratchet_epoch: u64,
        ) {
            let s_code = match shell {
                ActiveShell::None => 0,
                ActiveShell::RawUdp => 1,
                ActiveShell::QuicV1Mask => 2,
                ActiveShell::Tls13Decoy => 3,
                ActiveShell::WssCdn => 4,
                ActiveShell::H3Masque => 5,
            };
            self.shell.store(s_code, Ordering::Relaxed);
            self.handshake_us.store(handshake_us, Ordering::Relaxed);
            self.keepalive_sec
                .store(keepalive_sec as u32, Ordering::Relaxed);
            self.ratchet_epoch.store(ratchet_epoch, Ordering::Relaxed);
            if let Ok(mut g) = self.assigned_ipv4.lock() {
                *g = ipv4;
            }
            if let Ok(mut g) = self.assigned_ipv6.lock() {
                *g = ipv6;
            }
            self.state
                .store(TunnelState::Connected.as_u8(), Ordering::Relaxed);
        }

        pub fn clear_connection(&self) {
            self.shell.store(0, Ordering::Relaxed);
            self.keepalive_sec.store(0, Ordering::Relaxed);
            if let Ok(mut g) = self.assigned_ipv4.lock() {
                g.clear();
            }
            if let Ok(mut g) = self.assigned_ipv6.lock() {
                g.clear();
            }
            self.state
                .store(TunnelState::Disconnected.as_u8(), Ordering::Relaxed);
        }

        pub fn record_tx(&self, wire_bytes: usize) {
            self.tx_bytes.fetch_add(wire_bytes as u64, Ordering::Relaxed);
            self.tx_packets.fetch_add(1, Ordering::Relaxed);
        }

        pub fn record_rx(&self, wire_bytes: usize) {
            self.rx_bytes.fetch_add(wire_bytes as u64, Ordering::Relaxed);
            self.rx_packets.fetch_add(1, Ordering::Relaxed);
        }

        pub fn record_rtt_us(&self, rtt_us: u64) {
            self.last_rtt_us.store(rtt_us, Ordering::Relaxed);
        }

        pub fn record_replay_drop(&self) {
            self.replay_drops.fetch_add(1, Ordering::Relaxed);
        }

        pub fn set_ratchet_epoch(&self, epoch: u64) {
            self.ratchet_epoch.store(epoch, Ordering::Relaxed);
        }

        pub fn record_roam(&self) {
            self.roam_count.fetch_add(1, Ordering::Relaxed);
        }

        pub fn snapshot(&self) -> TelemetrySnapshot {
            let active_shell = match self.shell.load(Ordering::Relaxed) {
                1 => ActiveShell::RawUdp,
                2 => ActiveShell::QuicV1Mask,
                3 => ActiveShell::Tls13Decoy,
                4 => ActiveShell::WssCdn,
                5 => ActiveShell::H3Masque,
                _ => ActiveShell::None,
            };
            let assigned_ipv4 = self
                .assigned_ipv4
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default();
            let assigned_ipv6 = self
                .assigned_ipv6
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default();
            TelemetrySnapshot {
                state: TunnelState::from_u8(self.state.load(Ordering::Relaxed)),
                active_shell,
                mode: VpnMode::from_u8(self.mode.load(Ordering::Relaxed)),
                cipher_suite: CIPHER_SUITE_LABEL.to_string(),
                assigned_ipv4,
                assigned_ipv6,
                handshake_us: self.handshake_us.load(Ordering::Relaxed),
                last_rtt_us: self.last_rtt_us.load(Ordering::Relaxed),
                tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
                rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
                tx_packets: self.tx_packets.load(Ordering::Relaxed),
                rx_packets: self.rx_packets.load(Ordering::Relaxed),
                replay_drops: self.replay_drops.load(Ordering::Relaxed),
                ratchet_epoch: self.ratchet_epoch.load(Ordering::Relaxed),
                roam_count: self.roam_count.load(Ordering::Relaxed),
                keepalive_sec: self.keepalive_sec.load(Ordering::Relaxed) as u16,
                effective_inner_mtu: shell_effective_inner_mtu(active_shell),
            }
        }
    }
}

pub use inner::{
    shell_effective_inner_mtu, AtomicTelemetry, TelemetrySnapshot, TunnelSocketProtector,
    TunnelState, TunnelStateListener, CIPHER_SUITE_LABEL,
};
