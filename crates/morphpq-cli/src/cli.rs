// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-MorphPQ-Commercial

//! Command-line argument parser for `morphpq-cli` (zero proc-macro overhead, zero unsafe).

use crate::dataplane::{validate_tun_mtu, DEFAULT_TUN_MTU, DEFAULT_TUN_NAME};
use crate::ipam::{Ipv4Cidr, Ipv6Cidr, DEFAULT_IPV4_CIDR, DEFAULT_IPV6_CIDR};
use crate::keygen::ExportFormat;
use core::fmt;
use morphpq_auth::DEFAULT_MAX_SPENT;
use morphpq_core::{PaddingProfile, ShaperMode};
use std::net::{IpAddr, SocketAddr};
use zeroize::Zeroizing;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Keygen(KeygenArgs),
    Server(ServerCliArgs),
    Client(ClientCliArgs),
    Bench(BenchArgs),
    Help,
    Version,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeygenArgs {
    pub format: ExportFormat,
    pub with_psk: bool,
    pub with_obfs_key: bool,
    pub obfs_key_out: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpShellMode {
    RawUdp,
    QuicV1Mask,
    H3Masque,
    Auto,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerMode {
    /// Real L3 TUN + RAM IPAM + anti-spoofing VPN data plane (CLI default).
    Tun,
    /// Authenticated payload echo mode strictly for localhost benchmarks & diagnostic probes.
    EchoBench,
    /// Zero-TUN userspace cryptographic multi-hop Entry relay (`MorphPQ-Relay`, `Faz C.2`).
    RelayEntry,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ServerCliArgs {
    pub mode: ServerMode,
    pub tun_name: String,
    pub tun_mtu: u16,
    pub tun_cidr_v4: String,
    pub tun_cidr_v6: String,
    pub udp_listen: Option<SocketAddr>,
    pub tcp_listen: Option<SocketAddr>,
    pub wss_listen: Option<SocketAddr>,
    pub decoy_addr: Option<SocketAddr>,
    pub udp_shell: UdpShellMode,
    pub seed_hex: Option<Zeroizing<String>>,
    pub seed_base64: Option<Zeroizing<String>>,
    pub seed_file: Option<String>,
    pub psk_hex: Option<Zeroizing<String>>,
    pub psk_file: Option<String>,
    pub obfs_key_file: Option<String>,
    pub issuer_pk_hex: Option<String>,
    pub epoch_id: u32,
    pub grace_epoch_id: Option<u32>,
    pub grace_issuer_pk_hex: Option<String>,
    pub epoch_file: Option<String>,
    pub max_spent: usize,
    pub require_cookie: bool,
    pub require_node_bound: bool,
    pub stats_file: Option<String>,
    pub allow_public_echo_bench: bool,
    pub allow_public_fallback_obfs: bool,
    pub allow_private_egress: bool,
    pub blocked_host_ips: Vec<IpAddr>,
    pub max_sessions: usize,
    pub handshake_timeout_ms: u64,
    pub workers: usize,
    pub daita: ShaperMode,
    pub allowed_relay_exits: Vec<SocketAddr>,
}

impl fmt::Debug for ServerCliArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerCliArgs")
            .field("mode", &self.mode)
            .field("tun_name", &self.tun_name)
            .field("tun_mtu", &self.tun_mtu)
            .field("tun_cidr_v4", &self.tun_cidr_v4)
            .field("tun_cidr_v6", &self.tun_cidr_v6)
            .field("udp_listen", &self.udp_listen)
            .field("tcp_listen", &self.tcp_listen)
            .field("wss_listen", &self.wss_listen)
            .field("decoy_addr", &self.decoy_addr)
            .field("udp_shell", &self.udp_shell)
            .field("seed_hex", &self.seed_hex.as_ref().map(|_| "[REDACTED]"))
            .field("seed_base64", &self.seed_base64.as_ref().map(|_| "[REDACTED]"))
            .field("seed_file", &self.seed_file)
            .field("psk_hex", &self.psk_hex.as_ref().map(|_| "[REDACTED]"))
            .field("psk_file", &self.psk_file)
            .field("obfs_key_file", &self.obfs_key_file)
            .field("issuer_pk_hex", &self.issuer_pk_hex)
            .field("epoch_id", &self.epoch_id)
            .field("grace_epoch_id", &self.grace_epoch_id)
            .field("grace_issuer_pk_hex", &self.grace_issuer_pk_hex)
            .field("epoch_file", &self.epoch_file)
            .field("max_spent", &self.max_spent)
            .field("require_cookie", &self.require_cookie)
            .field("require_node_bound", &self.require_node_bound)
            .field("stats_file", &self.stats_file)
            .field("allow_public_echo_bench", &self.allow_public_echo_bench)
            .field(
                "allow_public_fallback_obfs",
                &self.allow_public_fallback_obfs,
            )
            .field("allow_private_egress", &self.allow_private_egress)
            .field("blocked_host_ips", &self.blocked_host_ips)
            .field("max_sessions", &self.max_sessions)
            .field("handshake_timeout_ms", &self.handshake_timeout_ms)
            .field("workers", &self.workers)
            .field("daita", &self.daita)
            .field("allowed_relay_exits", &self.allowed_relay_exits)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientShellSelection {
    Shell0RawUdp,
    Shell1QuicV1,
    Shell2Tls13Decoy,
    Shell3WssCdn,
    Shell4H3Masque,
    AdaptiveAuto,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ClientCliArgs {
    pub server_udp: Option<SocketAddr>,
    pub server_tcp: Option<SocketAddr>,
    pub server_wss: Option<SocketAddr>,
    pub bundle_hex: Option<String>,
    pub bundle_base64: Option<String>,
    pub psk_hex: Option<Zeroizing<String>>,
    pub psk_file: Option<String>,
    pub blind_token_hex: Option<Zeroizing<String>>,
    pub blind_token_file: Option<String>,
    pub node_bound: bool,
    pub obfs_key_file: Option<String>,
    pub epoch_id: u32,
    pub shell: ClientShellSelection,
    pub profile: PaddingProfile,
    pub pings: usize,
    pub roam_after: Option<usize>,
    pub timeout_ms: u64,
    pub sni_host: String,
    pub wss_path: String,
    pub strict_zero_rsa_tls: bool,
}

impl fmt::Debug for ClientCliArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientCliArgs")
            .field("server_udp", &self.server_udp)
            .field("server_tcp", &self.server_tcp)
            .field("server_wss", &self.server_wss)
            .field("bundle_hex", &self.bundle_hex)
            .field("bundle_base64", &self.bundle_base64)
            .field("psk_hex", &self.psk_hex.as_ref().map(|_| "[REDACTED]"))
            .field("psk_file", &self.psk_file)
            .field(
                "blind_token_hex",
                &self.blind_token_hex.as_ref().map(|_| "[REDACTED]"),
            )
            .field("blind_token_file", &self.blind_token_file)
            .field("node_bound", &self.node_bound)
            .field("obfs_key_file", &self.obfs_key_file)
            .field("epoch_id", &self.epoch_id)
            .field("shell", &self.shell)
            .field("profile", &self.profile)
            .field("pings", &self.pings)
            .field("roam_after", &self.roam_after)
            .field("timeout_ms", &self.timeout_ms)
            .field("sni_host", &self.sni_host)
            .field("wss_path", &self.wss_path)
            .field("strict_zero_rsa_tls", &self.strict_zero_rsa_tls)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BenchArgs {
    pub handshake_runs: usize,
    pub throughput_packets: usize,
    pub decoy_runs: usize,
}

pub const HELP_TEXT: &str = "\
MorphPQ v1.0 Reference CLI (`morphpq-cli`) — Post-Quantum Polymorphic VPN Node

USAGE:
  morphpq-cli <SUBCOMMAND> [OPTIONS]

SUBCOMMANDS:
  keygen    Generate static hybrid server bundle (X25519 + ML-KEM-1024) in hex/base64
  server    Run async RAM-only MorphPQ reference node (UDP Shell 0/1 + TCP Shell 2 Decoy)
  client    Connect to a MorphPQ node (Shell 0/1/2/3 or Adaptive 0->1->2) & run echo test
  bench     Run reproducible localhost handshake, XChaCha20-Poly1305 & Decoy benchmarks

KEYGEN OPTIONS:
  --format <hex|base64|both>   Output encoding (default: both)
  --with-psk                   Also generate a random 32-byte Direct-PSK
  --with-obfs-key              Also generate a random 32-byte CSPRNG wire ObfsKey
  --obfs-key-out <PATH>        Write generated 32-byte ObfsKey to 0600 file (implies --with-obfs-key)

SERVER OPTIONS:
  --mode <tun|echo-bench|relay-entry>  Server data plane mode (default: tun)
  --tun-name <NAME>            Linux TUN interface name (default: morphpq0)
  --tun-mtu <576..1500>        TUN L3 MTU in bytes (default: 1280)
  --tun-cidr-v4 <CIDR>         RAM IPAM IPv4 pool CIDR (default: 10.66.0.0/16)
  --tun-cidr-v6 <CIDR>         RAM IPAM IPv6 pool CIDR (default: fd70::/64)
  --udp-listen <IP:PORT>       UDP bind address for Shell 0/1 (default: 127.0.0.1:51820)
  --tcp-listen <IP:PORT>       Optional TCP bind address for Shell 2 TLS 1.3 + Decoy
  --wss-listen <IP:PORT>       Optional TCP bind address for Shell 3 WSS / CDN
  --decoy-addr <IP:PORT>       Transparent Decoy Fallback upstream TCP server
  --shell <0|1|auto>           UDP wire shell mode (default: auto; alias: --udp-shell)
  --workers <1..64>            Multi-core SO_REUSEPORT UDP worker count (default: 1)
  --daita <MODE>               Cover traffic mode (off|adaptive|paranoid|interactive-rtc|http3-stream|isochronous)
  --allow-relay-exit <IP:PORT> Permitted exit node endpoint for --mode relay-entry (repeatable)
  --seed-file <PATH>           Path to 0600 tmpfs/file containing 96B seed (recommended)
  --seed-hex <HEX>             96-byte static server seed (hex)
  --seed-base64 <B64>          96-byte static server seed (base64)
  --psk-file <PATH>            Path to 0600 file containing 32-byte Direct-PSK (recommended)
  --psk-hex <HEX>              32-byte Direct-PSK secret (hex)
  --obfs-key-file <PATH>       Path to 0600 file containing rotatable 32-byte wire ObfsKey
  --issuer-pk-hex <HEX>        32-byte Blind Token epoch public key (hex)
  --epoch <U32>                Active 24h Blind Token epoch ID (default: 0; alias: --epoch-id)
  --grace-epoch <U32>          Optional previous grace epoch ID
  --grace-issuer-pk-hex <HEX>  Optional 32-byte grace epoch public key (hex)
  --epoch-file <PATH>          0600 epoch key file (key=value or JSON) reloaded live on SIGHUP
  --max-spent <N>              RAM spent-token cap per verifier (default: 524288)
  --require-cookie             Force stateless BLAKE3 CookieReply challenge (default on public UDP)
  --no-require-cookie          Opt-out of mandatory CookieReply on public UDP (local bench/test)
  --require-node-bound         Enforce node-bound 0x04 Blind-Schnorr tokens (default: enabled)
  --no-require-node-bound      Opt-out to allow legacy unbound 0x01 Blind-Schnorr tokens alongside 0x04
  --stats-file <PATH>          0600 tmpfs path for zero-IP aggregate JSON worker telemetry
  --allow-public-echo-bench    Explicit opt-in to run --mode echo-bench on non-loopback binds
  --allow-public-fallback-obfs Explicit opt-in for public Shell 1/2 binds without --obfs-key-file
  --allow-private-egress       Allow client TUN egress to external RFC1918/ULA ranges
  --blocked-host-ip <IP>       Additional host IP blocked from TUN egress / outer peer (repeatable)
  --max-sessions <N>           RAM session & TCP concurrency cap (default: 4096)
  --handshake-timeout-ms <MS>  TCP Shell 2/3 handshake timeout in ms (default: 5000)

CLIENT OPTIONS:
  --server-udp <IP:PORT>       Server UDP endpoint (Shell 0 / Shell 1)
  --server-tcp <IP:PORT>       Server TCP endpoint (Shell 2 / Shell 3 fallback)
  --server-wss <IP:PORT>       Server Shell 3 WSS endpoint
  --bundle-hex <HEX>           1600-byte static server public bundle (hex)
  --bundle-base64 <B64>        1600-byte static server public bundle (base64)
  --psk-file <PATH>            Path to 0600 file containing 32-byte Direct-PSK (recommended)
  --psk-hex <HEX>              32-byte Direct-PSK secret (hex)
  --blind-token-file <PATH>    Path to 0600 file containing 64-byte BlindToken (recommended)
  --blind-token-hex <HEX>      64-byte unblinded Ristretto255 token (hex)
  --obfs-key-file <PATH>       Path to 0600 file containing rotatable 32-byte wire ObfsKey
  --epoch <U32>                24h Blind Token epoch ID (default: 0)
  --shell <0|1|2|3|auto>       Wire shell or Adaptive Escalation 0->1->2 (default: auto)
  --profile <gaming|balanced|max-privacy>  Anti-AI padding profile (default: balanced)
  --pings <N>                  Number of encrypted echo packets (default: 5)
  --roam-after <N>             Switch local UDP port after N packets to test roaming
  --timeout-ms <MS>            Per-probe timeout in milliseconds (default: 1000)
  --sni <HOST>                 TLS 1.3 SNI hostname for Shell 2/3 (default: cdn.example.com)
  --wss-path <PATH>            WebSocket path for Shell 3 (default: /ws)
  --node-bound                 Use 0x04 target-server bound Blind-Schnorr tokens (default: enabled)
  --no-node-bound              Use legacy 0x01 fleet-wide Blind-Schnorr tokens
  --strict-zero-rsa-tls        Enforce ZeroRsaLeafTls13Verifier on Shell 3 (default: CDN-compat TLS 1.3)

BENCH OPTIONS:
  --handshake-runs <N>         1-RTT True PQ-FS handshake iterations (default: 20)
  --throughput-packets <N>     1200B packets for XChaCha20-Poly1305 throughput (default: 20000)
  --decoy-runs <N>             Shell 2 Transparent Decoy Fallback probes (default: 20)
";

pub fn parse_args<I, S>(iter: I) -> Result<Command, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let args: Vec<String> = iter.into_iter().map(|s| s.as_ref().to_string()).collect();
    if args.is_empty() {
        return Ok(Command::Help);
    }

    match args[0].as_str() {
        "-h" | "--help" | "help" => Ok(Command::Help),
        "-V" | "--version" | "version" => Ok(Command::Version),
        "keygen" => parse_keygen(&args[1..]),
        "server" => parse_server(&args[1..]),
        "client" => parse_client(&args[1..]),
        "bench" => parse_bench(&args[1..]),
        other => Err(format!(
            "unknown subcommand '{other}'. Run `morphpq-cli --help`."
        )),
    }
}

fn next_val(args: &[String], idx: &mut usize, flag: &str) -> Result<String, String> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn parse_keygen(args: &[String]) -> Result<Command, String> {
    let mut format = ExportFormat::Both;
    let mut with_psk = false;
    let mut with_obfs_key = false;
    let mut obfs_key_out: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--format" => {
                let v = next_val(args, &mut i, "--format")?;
                format = match v.to_ascii_lowercase().as_str() {
                    "hex" => ExportFormat::Hex,
                    "base64" | "b64" => ExportFormat::Base64,
                    "both" => ExportFormat::Both,
                    _ => return Err(format!("invalid --format '{v}' (use hex|base64|both)")),
                };
            }
            "--with-psk" => with_psk = true,
            "--with-obfs-key" => with_obfs_key = true,
            "--obfs-key-out" => {
                with_obfs_key = true;
                obfs_key_out = Some(next_val(args, &mut i, "--obfs-key-out")?);
            }
            other => return Err(format!("unknown keygen flag '{other}'")),
        }
        i += 1;
    }
    Ok(Command::Keygen(KeygenArgs {
        format,
        with_psk,
        with_obfs_key,
        obfs_key_out,
    }))
}

fn parse_server(args: &[String]) -> Result<Command, String> {
    let mut out = ServerCliArgs {
        mode: ServerMode::Tun,
        tun_name: DEFAULT_TUN_NAME.to_string(),
        tun_mtu: DEFAULT_TUN_MTU,
        tun_cidr_v4: DEFAULT_IPV4_CIDR.to_string(),
        tun_cidr_v6: DEFAULT_IPV6_CIDR.to_string(),
        udp_listen: Some("127.0.0.1:51820".parse().unwrap()),
        tcp_listen: None,
        wss_listen: None,
        decoy_addr: None,
        udp_shell: UdpShellMode::Auto,
        seed_hex: None,
        seed_base64: None,
        seed_file: None,
        psk_hex: None,
        psk_file: None,
        obfs_key_file: None,
        issuer_pk_hex: None,
        epoch_id: 0,
        grace_epoch_id: None,
        grace_issuer_pk_hex: None,
        epoch_file: None,
        max_spent: DEFAULT_MAX_SPENT,
        require_cookie: false,
        require_node_bound: true,
        stats_file: None,
        allow_public_echo_bench: false,
        allow_public_fallback_obfs: false,
        allow_private_egress: false,
        blocked_host_ips: Vec::new(),
        max_sessions: 4096,
        handshake_timeout_ms: 5_000,
        workers: 0,
        daita: ShaperMode::Off,
        allowed_relay_exits: Vec::new(),
    };

    let mut udp_explicit = false;
    let mut require_cookie_override: Option<bool> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--mode" => {
                let v = next_val(args, &mut i, "--mode")?;
                out.mode = match v.to_ascii_lowercase().as_str() {
                    "tun" => ServerMode::Tun,
                    "echo-bench" | "echo_bench" | "echo" => ServerMode::EchoBench,
                    "relay-entry" | "relay_entry" | "relay" => ServerMode::RelayEntry,
                    _ => {
                        return Err(format!(
                            "invalid --mode '{v}' (use tun|echo-bench|relay-entry)"
                        ))
                    }
                };
            }
            "--tun-name" => {
                let v = next_val(args, &mut i, "--tun-name")?;
                if v.is_empty()
                    || v.len() > 15
                    || !v
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                {
                    return Err(format!(
                        "invalid --tun-name '{v}': must be 1..=15 ASCII alphanumeric/-/_ chars"
                    ));
                }
                out.tun_name = v;
            }
            "--tun-mtu" => {
                let v = next_val(args, &mut i, "--tun-mtu")?;
                let parsed: u16 = v
                    .parse()
                    .map_err(|e| format!("invalid --tun-mtu '{v}': {e}"))?;
                out.tun_mtu = validate_tun_mtu(parsed)?;
            }
            "--tun-cidr-v4" => {
                let v = next_val(args, &mut i, "--tun-cidr-v4")?;
                Ipv4Cidr::parse(&v).map_err(|e| format!("invalid --tun-cidr-v4: {e}"))?;
                out.tun_cidr_v4 = v;
            }
            "--tun-cidr-v6" => {
                let v = next_val(args, &mut i, "--tun-cidr-v6")?;
                Ipv6Cidr::parse(&v).map_err(|e| format!("invalid --tun-cidr-v6: {e}"))?;
                out.tun_cidr_v6 = v;
            }
            "--udp-listen" => {
                let v = next_val(args, &mut i, "--udp-listen")?;
                out.udp_listen = if v.eq_ignore_ascii_case("none") {
                    None
                } else {
                    Some(
                        v.parse()
                            .map_err(|e| format!("invalid --udp-listen '{v}': {e}"))?,
                    )
                };
                udp_explicit = true;
            }
            "--tcp-listen" => {
                let v = next_val(args, &mut i, "--tcp-listen")?;
                out.tcp_listen = Some(
                    v.parse()
                        .map_err(|e| format!("invalid --tcp-listen '{v}': {e}"))?,
                );
            }
            "--wss-listen" => {
                let v = next_val(args, &mut i, "--wss-listen")?;
                out.wss_listen = Some(
                    v.parse()
                        .map_err(|e| format!("invalid --wss-listen '{v}': {e}"))?,
                );
            }
            "--decoy-addr" => {
                let v = next_val(args, &mut i, "--decoy-addr")?;
                out.decoy_addr = Some(
                    v.parse()
                        .map_err(|e| format!("invalid --decoy-addr '{v}': {e}"))?,
                );
            }
            "--shell" | "--udp-shell" => {
                let flag = args[i].as_str();
                let v = next_val(args, &mut i, flag)?;
                out.udp_shell = match v.to_ascii_lowercase().as_str() {
                    "0" | "raw" | "udp" => UdpShellMode::RawUdp,
                    "1" | "quic" => UdpShellMode::QuicV1Mask,
                    "4" | "masque" | "h3" | "h3-masque" => UdpShellMode::H3Masque,
                    "auto" => UdpShellMode::Auto,
                    _ => return Err(format!("invalid server {flag} '{v}' (use 0|1|4|auto)")),
                };
            }
            "--seed-hex" => {
                out.seed_hex = Some(Zeroizing::new(next_val(args, &mut i, "--seed-hex")?));
            }
            "--seed-base64" => {
                out.seed_base64 = Some(Zeroizing::new(next_val(args, &mut i, "--seed-base64")?));
            }
            "--seed-file" => out.seed_file = Some(next_val(args, &mut i, "--seed-file")?),
            "--psk-hex" => {
                out.psk_hex = Some(Zeroizing::new(next_val(args, &mut i, "--psk-hex")?));
            }
            "--psk-file" => out.psk_file = Some(next_val(args, &mut i, "--psk-file")?),
            "--obfs-key-file" => {
                out.obfs_key_file = Some(next_val(args, &mut i, "--obfs-key-file")?);
            }
            "--issuer-pk-hex" => {
                out.issuer_pk_hex = Some(next_val(args, &mut i, "--issuer-pk-hex")?);
            }
            "--epoch" | "--epoch-id" => {
                let flag = args[i].as_str();
                let v = next_val(args, &mut i, flag)?;
                out.epoch_id = v
                    .parse()
                    .map_err(|e| format!("invalid {flag} '{v}': {e}"))?;
            }
            "--grace-epoch" | "--grace-epoch-id" => {
                let flag = args[i].as_str();
                let v = next_val(args, &mut i, flag)?;
                out.grace_epoch_id = Some(
                    v.parse()
                        .map_err(|e| format!("invalid {flag} '{v}': {e}"))?,
                );
            }
            "--grace-issuer-pk-hex" => {
                out.grace_issuer_pk_hex = Some(next_val(args, &mut i, "--grace-issuer-pk-hex")?);
            }
            "--epoch-file" => out.epoch_file = Some(next_val(args, &mut i, "--epoch-file")?),
            "--max-spent" => {
                let v = next_val(args, &mut i, "--max-spent")?;
                out.max_spent = v
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --max-spent '{v}': {e}"))?
                    .max(1);
            }
            "--require-cookie" => require_cookie_override = Some(true),
            "--no-require-cookie" => require_cookie_override = Some(false),
            "--require-node-bound" => out.require_node_bound = true,
            "--no-require-node-bound" => out.require_node_bound = false,
            "--stats-file" => {
                let v = next_val(args, &mut i, "--stats-file")?;
                if v.trim().is_empty() {
                    return Err("--stats-file path must not be empty".to_string());
                }
                out.stats_file = Some(v);
            }
            "--allow-public-echo-bench" => out.allow_public_echo_bench = true,
            "--allow-public-fallback-obfs" => out.allow_public_fallback_obfs = true,
            "--allow-private-egress" => out.allow_private_egress = true,
            "--blocked-host-ip" => {
                let v = next_val(args, &mut i, "--blocked-host-ip")?;
                let ip: IpAddr = v
                    .parse()
                    .map_err(|e| format!("invalid --blocked-host-ip '{v}': {e}"))?;
                if !out.blocked_host_ips.contains(&ip) {
                    out.blocked_host_ips.push(ip);
                }
            }
            "--max-sessions" => {
                let v = next_val(args, &mut i, "--max-sessions")?;
                out.max_sessions = v
                    .parse()
                    .map_err(|e| format!("invalid --max-sessions '{v}': {e}"))?;
            }
            "--handshake-timeout-ms" => {
                let v = next_val(args, &mut i, "--handshake-timeout-ms")?;
                let ms: u64 = v
                    .parse()
                    .map_err(|e| format!("invalid --handshake-timeout-ms '{v}': {e}"))?;
                out.handshake_timeout_ms = ms.clamp(100, 60_000);
            }
            "--workers" => {
                let v = next_val(args, &mut i, "--workers")?;
                let n: usize = v
                    .parse()
                    .map_err(|e| format!("invalid --workers '{v}': {e}"))?;
                if !(1..=64).contains(&n) {
                    return Err(format!("invalid --workers '{n}': must be within 1..=64"));
                }
                out.workers = n;
            }
            "--daita" => {
                let v = next_val(args, &mut i, "--daita")?;
                out.daita = ShaperMode::parse_name(v.as_str()).ok_or_else(|| {
                    format!(
                        "invalid --daita '{v}': expected off, adaptive, paranoid, interactive-rtc (webrtc), http3-stream (http3), or isochronous"
                    )
                })?;
            }
            "--allow-relay-exit" => {
                let v = next_val(args, &mut i, "--allow-relay-exit")?;
                let addr: SocketAddr = v
                    .parse()
                    .map_err(|e| format!("invalid --allow-relay-exit '{v}': {e}"))?;
                if !out.allowed_relay_exits.contains(&addr) {
                    out.allowed_relay_exits.push(addr);
                }
            }
            other => return Err(format!("unknown server flag '{other}'")),
        }
        i += 1;
    }

    if out.mode == ServerMode::RelayEntry && out.allowed_relay_exits.is_empty() {
        return Err(
            "--mode relay-entry requires at least one --allow-relay-exit <IP:PORT>".to_string(),
        );
    }

    if out.grace_epoch_id.is_some() != out.grace_issuer_pk_hex.is_some() {
        return Err(
            "--grace-epoch and --grace-issuer-pk-hex must be provided together".to_string(),
        );
    }

    if !udp_explicit && out.tcp_listen.is_some() {
        // Keep UDP enabled by default unless user explicitly passed --udp-listen none.
    }

    if out.udp_listen.is_none() && out.tcp_listen.is_none() && out.wss_listen.is_none() {
        return Err(
            "at least one of --udp-listen, --tcp-listen, or --wss-listen must be enabled"
                .to_string(),
        );
    }

    // Default `require_cookie = true` on any non-loopback (public) UDP bind (`UNIF-05`).
    out.require_cookie = require_cookie_override
        .unwrap_or_else(|| out.udp_listen.is_some_and(|a| !a.ip().is_loopback()));

    // Refuse `--mode echo-bench` on non-loopback binds unless explicitly opted-in (`AUD-53`).
    if out.mode == ServerMode::EchoBench && !out.allow_public_echo_bench {
        let has_public_bind = [out.udp_listen, out.tcp_listen, out.wss_listen]
            .into_iter()
            .flatten()
            .any(|addr| !addr.ip().is_loopback());
        if has_public_bind {
            return Err(
                "refusing --mode echo-bench on non-loopback listen address without --allow-public-echo-bench"
                    .to_string(),
            );
        }
    }

    // Fail closed on public Shell 1 / Shell 2 binds without `--obfs-key-file` (`DPI-07` / `DOS-07`).
    let has_public_obfs_shell = out.udp_listen.is_some_and(|a| {
        !a.ip().is_loopback()
            && matches!(out.udp_shell, UdpShellMode::QuicV1Mask | UdpShellMode::Auto)
    }) || out.tcp_listen.is_some_and(|a| !a.ip().is_loopback());
    if has_public_obfs_shell && out.obfs_key_file.is_none() && !out.allow_public_fallback_obfs {
        return Err(
            "refusing public Shell 1/2 bind without --obfs-key-file (pass --obfs-key-file <PATH> or --allow-public-fallback-obfs for testing)"
                .to_string(),
        );
    }

    Ok(Command::Server(out))
}

fn parse_client(args: &[String]) -> Result<Command, String> {
    let mut out = ClientCliArgs {
        server_udp: None,
        server_tcp: None,
        server_wss: None,
        bundle_hex: None,
        bundle_base64: None,
        psk_hex: None,
        psk_file: None,
        blind_token_hex: None,
        blind_token_file: None,
        node_bound: true,
        obfs_key_file: None,
        epoch_id: 0,
        shell: ClientShellSelection::AdaptiveAuto,
        profile: PaddingProfile::Balanced,
        pings: 5,
        roam_after: None,
        timeout_ms: 1000,
        sni_host: "cdn.example.com".to_string(),
        wss_path: "/ws".to_string(),
        strict_zero_rsa_tls: false,
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--server-udp" => {
                let v = next_val(args, &mut i, "--server-udp")?;
                out.server_udp = Some(
                    v.parse()
                        .map_err(|e| format!("invalid --server-udp '{v}': {e}"))?,
                );
            }
            "--server-tcp" => {
                let v = next_val(args, &mut i, "--server-tcp")?;
                out.server_tcp = Some(
                    v.parse()
                        .map_err(|e| format!("invalid --server-tcp '{v}': {e}"))?,
                );
            }
            "--server-wss" => {
                let v = next_val(args, &mut i, "--server-wss")?;
                out.server_wss = Some(
                    v.parse()
                        .map_err(|e| format!("invalid --server-wss '{v}': {e}"))?,
                );
            }
            "--bundle-hex" => out.bundle_hex = Some(next_val(args, &mut i, "--bundle-hex")?),
            "--bundle-base64" => {
                out.bundle_base64 = Some(next_val(args, &mut i, "--bundle-base64")?);
            }
            "--psk-hex" => {
                out.psk_hex = Some(Zeroizing::new(next_val(args, &mut i, "--psk-hex")?));
            }
            "--psk-file" => out.psk_file = Some(next_val(args, &mut i, "--psk-file")?),
            "--blind-token-hex" => {
                out.blind_token_hex =
                    Some(Zeroizing::new(next_val(args, &mut i, "--blind-token-hex")?));
            }
            "--blind-token-file" => {
                out.blind_token_file = Some(next_val(args, &mut i, "--blind-token-file")?);
            }
            "--node-bound" => out.node_bound = true,
            "--no-node-bound" => out.node_bound = false,
            "--obfs-key-file" => {
                out.obfs_key_file = Some(next_val(args, &mut i, "--obfs-key-file")?);
            }
            "--epoch" | "--epoch-id" => {
                let flag = args[i].as_str();
                let v = next_val(args, &mut i, flag)?;
                out.epoch_id = v
                    .parse()
                    .map_err(|e| format!("invalid {flag} '{v}': {e}"))?;
            }
            "--shell" => {
                let v = next_val(args, &mut i, "--shell")?;
                out.shell = match v.to_ascii_lowercase().as_str() {
                    "0" | "raw" | "udp" => ClientShellSelection::Shell0RawUdp,
                    "1" | "quic" => ClientShellSelection::Shell1QuicV1,
                    "2" | "tls" | "tls13" => ClientShellSelection::Shell2Tls13Decoy,
                    "3" | "wss" | "cdn" => ClientShellSelection::Shell3WssCdn,
                    "4" | "masque" | "h3" | "h3-masque" => ClientShellSelection::Shell4H3Masque,
                    "auto" | "adaptive" => ClientShellSelection::AdaptiveAuto,
                    _ => return Err(format!("invalid client --shell '{v}' (use 0|1|2|3|4|auto)")),
                };
            }
            "--profile" => {
                let v = next_val(args, &mut i, "--profile")?;
                out.profile = match v.to_ascii_lowercase().as_str() {
                    "0" | "gaming" => PaddingProfile::Gaming,
                    "1" | "balanced" | "surf" => PaddingProfile::Balanced,
                    "2" | "max-privacy" | "max_privacy" | "max" => PaddingProfile::MaxPrivacy,
                    _ => {
                        return Err(format!(
                            "invalid --profile '{v}' (use gaming|balanced|max-privacy)"
                        ))
                    }
                };
            }
            "--pings" => {
                let v = next_val(args, &mut i, "--pings")?;
                out.pings = v
                    .parse()
                    .map_err(|e| format!("invalid --pings '{v}': {e}"))?;
            }
            "--roam-after" => {
                let v = next_val(args, &mut i, "--roam-after")?;
                out.roam_after = Some(
                    v.parse()
                        .map_err(|e| format!("invalid --roam-after '{v}': {e}"))?,
                );
            }
            "--timeout-ms" => {
                let v = next_val(args, &mut i, "--timeout-ms")?;
                out.timeout_ms = v
                    .parse()
                    .map_err(|e| format!("invalid --timeout-ms '{v}': {e}"))?;
            }
            "--sni" => out.sni_host = next_val(args, &mut i, "--sni")?,
            "--wss-path" => out.wss_path = next_val(args, &mut i, "--wss-path")?,
            "--strict-zero-rsa-tls" => out.strict_zero_rsa_tls = true,
            other => return Err(format!("unknown client flag '{other}'")),
        }
        i += 1;
    }

    if out.bundle_hex.is_none() && out.bundle_base64.is_none() {
        return Err("client requires --bundle-hex or --bundle-base64".to_string());
    }
    if out.server_udp.is_none() && out.server_tcp.is_none() && out.server_wss.is_none() {
        return Err("client requires --server-udp, --server-tcp, and/or --server-wss".to_string());
    }

    Ok(Command::Client(out))
}

fn parse_bench(args: &[String]) -> Result<Command, String> {
    let mut out = BenchArgs {
        handshake_runs: 20,
        throughput_packets: 20_000,
        decoy_runs: 20,
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--handshake-runs" => {
                let v = next_val(args, &mut i, "--handshake-runs")?;
                out.handshake_runs = v
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --handshake-runs '{v}': {e}"))?
                    .max(1);
            }
            "--throughput-packets" => {
                let v = next_val(args, &mut i, "--throughput-packets")?;
                out.throughput_packets = v
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --throughput-packets '{v}': {e}"))?
                    .max(1);
            }
            "--decoy-runs" => {
                let v = next_val(args, &mut i, "--decoy-runs")?;
                out.decoy_runs = v
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --decoy-runs '{v}': {e}"))?
                    .max(1);
            }
            other => return Err(format!("unknown bench flag '{other}'")),
        }
        i += 1;
    }
    Ok(Command::Bench(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_subcommands() {
        assert_eq!(
            parse_args([
                "keygen",
                "--format",
                "hex",
                "--with-psk",
                "--with-obfs-key",
                "--obfs-key-out",
                "/run/morphpq/obfs.key",
            ])
            .unwrap(),
            Command::Keygen(KeygenArgs {
                format: ExportFormat::Hex,
                with_psk: true,
                with_obfs_key: true,
                obfs_key_out: Some("/run/morphpq/obfs.key".to_string()),
            })
        );
        assert_eq!(
            parse_args([
                "bench",
                "--handshake-runs",
                "25",
                "--throughput-packets",
                "5000",
                "--decoy-runs",
                "10"
            ])
            .unwrap(),
            Command::Bench(BenchArgs {
                handshake_runs: 25,
                throughput_packets: 5000,
                decoy_runs: 10,
            })
        );
    }

    #[test]
    fn parses_server_tun_defaults_seed_file_grace_epoch_and_legacy_aliases() {
        let Command::Server(def) = parse_args(["server"]).unwrap() else {
            panic!("expected server command");
        };
        assert_eq!(def.mode, ServerMode::Tun);
        assert_eq!(def.tun_name, "morphpq0");
        assert_eq!(def.tun_mtu, 1280);
        assert_eq!(def.tun_cidr_v4, "10.66.0.0/16");
        assert_eq!(def.tun_cidr_v6, "fd70::/64");
        assert!(def.require_node_bound, "AUDIT-16: require_node_bound MUST default to true");

        let pk_hex = "11".repeat(32);
        let grace_pk_hex = "22".repeat(32);
        let Command::Server(srv) = parse_args([
            "server",
            "--mode",
            "echo-bench",
            "--tun-name",
            "mpq_hop0",
            "--tun-mtu",
            "1200",
            "--tun-cidr-v4",
            "10.77.0.0/24",
            "--tun-cidr-v6",
            "fd77::/64",
            "--udp-shell",
            "quic",
            "--seed-file",
            "/run/morphpq/server.seed",
            "--epoch-id",
            "20450",
            "--issuer-pk-hex",
            &pk_hex,
            "--grace-epoch",
            "20449",
            "--grace-issuer-pk-hex",
            &grace_pk_hex,
            "--epoch-file",
            "/run/morphpq/epochs.env",
            "--require-node-bound",
            "--stats-file",
            "/run/morphpq/stats.json",
            "--handshake-timeout-ms",
            "2500",
        ])
        .unwrap() else {
            panic!("expected server command");
        };
        assert_eq!(srv.mode, ServerMode::EchoBench);
        assert_eq!(srv.tun_name, "mpq_hop0");
        assert_eq!(srv.tun_mtu, 1200);
        assert_eq!(srv.tun_cidr_v4, "10.77.0.0/24");
        assert_eq!(srv.tun_cidr_v6, "fd77::/64");
        assert_eq!(srv.udp_shell, UdpShellMode::QuicV1Mask);
        assert_eq!(srv.seed_file.as_deref(), Some("/run/morphpq/server.seed"));
        assert_eq!(srv.epoch_id, 20450);
        assert_eq!(srv.grace_epoch_id, Some(20449));
        assert_eq!(srv.grace_issuer_pk_hex.as_deref(), Some(grace_pk_hex.as_str()));
        assert_eq!(srv.epoch_file.as_deref(), Some("/run/morphpq/epochs.env"));
        assert!(srv.require_node_bound);
        assert_eq!(srv.stats_file.as_deref(), Some("/run/morphpq/stats.json"));
        assert_eq!(srv.handshake_timeout_ms, 2500);

        assert!(parse_args(["server", "--tun-mtu", "500"]).is_err());
        assert!(parse_args(["server", "--tun-mtu", "1600"]).is_err());
        assert!(parse_args(["server", "--grace-epoch", "10"]).is_err());
        assert!(parse_args(["server", "--tun-cidr-v4", "not-a-cidr"]).is_err());
    }

    #[test]
    fn cli_enforces_public_cookie_default_echo_bench_guard_and_secret_debug_redaction() {
        // 1. Public UDP Shell 1/Auto bind without --obfs-key-file fails closed unless opted-in (`DPI-07`).
        assert!(parse_args(["server", "--udp-listen", "0.0.0.0:51820"]).is_err());
        assert!(parse_args([
            "server",
            "--udp-listen",
            "none",
            "--tcp-listen",
            "0.0.0.0:443",
            "--decoy-addr",
            "127.0.0.1:8443",
        ])
        .is_err());

        // Public UDP bind defaults require_cookie = true; --no-require-cookie opts out; --blocked-host-ip repeats.
        let Command::Server(pub_srv) = parse_args([
            "server",
            "--udp-listen",
            "0.0.0.0:51820",
            "--allow-public-fallback-obfs",
            "--blocked-host-ip",
            "203.0.113.10",
            "--blocked-host-ip",
            "2001:db8::10",
        ])
        .unwrap() else {
            panic!("expected server");
        };
        assert!(pub_srv.require_cookie);
        assert!(pub_srv.allow_public_fallback_obfs);
        assert_eq!(
            pub_srv.blocked_host_ips,
            vec![
                "203.0.113.10".parse::<IpAddr>().unwrap(),
                "2001:db8::10".parse::<IpAddr>().unwrap(),
            ]
        );
        assert_eq!(pub_srv.max_spent, DEFAULT_MAX_SPENT);

        let Command::Server(opt_out) = parse_args([
            "server",
            "--udp-listen",
            "0.0.0.0:51820",
            "--no-require-cookie",
            "--max-spent",
            "1000000",
            "--psk-file",
            "/run/morphpq/psk.key",
            "--obfs-key-file",
            "/run/morphpq/obfs.key",
        ])
        .unwrap() else {
            panic!("expected server");
        };
        assert!(!opt_out.require_cookie);
        assert_eq!(opt_out.max_spent, 1_000_000);
        assert_eq!(opt_out.psk_file.as_deref(), Some("/run/morphpq/psk.key"));
        assert_eq!(
            opt_out.obfs_key_file.as_deref(),
            Some("/run/morphpq/obfs.key")
        );

        // 2. Non-loopback --mode echo-bench rejected unless --allow-public-echo-bench is passed.
        assert!(parse_args([
            "server",
            "--mode",
            "echo-bench",
            "--udp-listen",
            "0.0.0.0:51820"
        ])
        .is_err());
        assert!(parse_args([
            "server",
            "--mode",
            "echo-bench",
            "--udp-listen",
            "0.0.0.0:51820",
            "--allow-public-echo-bench",
            "--allow-public-fallback-obfs",
        ])
        .is_ok());

        // 3. Manual Debug masks secrets as [REDACTED].
        let secret_psk = "deadbeef".repeat(8);
        let secret_seed = "cafebabe".repeat(24);
        let Command::Server(srv_sec) = parse_args([
            "server",
            "--psk-hex",
            &secret_psk,
            "--seed-hex",
            &secret_seed,
        ])
        .unwrap() else {
            panic!("expected server");
        };
        let srv_dbg = format!("{srv_sec:?}");
        assert!(srv_dbg.contains("[REDACTED]"));
        assert!(!srv_dbg.contains(&secret_psk));
        assert!(!srv_dbg.contains(&secret_seed));

        let secret_tok = "01234567".repeat(16);
        let Command::Client(cli_sec) = parse_args([
            "client",
            "--server-wss",
            "127.0.0.1:8444",
            "--bundle-hex",
            "aa",
            "--psk-hex",
            &secret_psk,
            "--blind-token-hex",
            &secret_tok,
            "--psk-file",
            "/run/morphpq/psk.key",
            "--blind-token-file",
            "/run/morphpq/token.key",
            "--obfs-key-file",
            "/run/morphpq/obfs.key",
        ])
        .unwrap() else {
            panic!("expected client");
        };
        assert_eq!(cli_sec.server_wss, Some("127.0.0.1:8444".parse().unwrap()));
        let cli_dbg = format!("{cli_sec:?}");
        assert!(cli_dbg.contains("[REDACTED]"));
        assert!(!cli_dbg.contains(&secret_psk));
        assert!(!cli_dbg.contains(&secret_tok));
    }
}
