// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-MorphPQ-Commercial

//! MorphPQ v1.0 CLI entrypoint (`keygen`, `server`, `client`, `bench`).

#![forbid(unsafe_code)]

use morphpq_auth::BlindToken;
use morphpq_cli::bench::run_benchmarks;
use morphpq_cli::cli::{
    parse_args, ClientCliArgs, Command, KeygenArgs, ServerCliArgs, HELP_TEXT,
};
use morphpq_cli::client::{ClientAuth, ClientConfig, MorphClientSession};
use morphpq_cli::encoding::{base64_encode, hex_decode_array, hex_encode};
use morphpq_cli::ipam::IpamConfig;
use morphpq_cli::keygen::{
    bundle_fingerprint, load_blind_token_file, load_obfs_key_file, parse_bundle_base64,
    parse_bundle_hex, write_obfs_key_file, EpochReloadSpec, GeneratedBundle, PskSecret,
    ServerSecretSeed,
};
use morphpq_cli::server::{MorphServerHandle, ServerConfig};
use morphpq_cli::stats::LatencySummary;
use morphpq_auth::EpochVerifier;
use rand_core::OsRng;
use std::path::Path;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[tokio::main]
async fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = match parse_args(raw_args) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };

    match run(cmd).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cmd: Command) -> Result<(), String> {
    match cmd {
        Command::Help => {
            print!("{HELP_TEXT}");
            Ok(())
        }
        Command::Version => {
            println!("morphpq-cli {} (MorphPQ-Suite-1)", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Command::Keygen(args) => run_keygen(args),
        Command::Server(args) => run_server(args).await,
        Command::Client(args) => run_client(args).await,
        Command::Bench(args) => {
            let report = run_benchmarks(&args).await?;
            println!("{}", report.format_table());
            Ok(())
        }
    }
}

fn run_keygen(args: KeygenArgs) -> Result<(), String> {
    let bundle = GeneratedBundle::generate_with_obfs(&mut OsRng, args.with_psk, args.with_obfs_key);
    if let (Some(out_path), Some(obfs_key)) = (&args.obfs_key_out, &bundle.optional_obfs_key) {
        write_obfs_key_file(Path::new(out_path), obfs_key)?;
    }
    print!("{}", bundle.format_report(args.format));
    Ok(())
}

async fn run_server(args: ServerCliArgs) -> Result<(), String> {
    let seed = if let Some(path) = &args.seed_file {
        ServerSecretSeed::from_file(Path::new(path))?
    } else if let Some(hex) = &args.seed_hex {
        ServerSecretSeed::from_hex(hex).map_err(|e| format!("invalid --seed-hex: {e}"))?
    } else if let Some(b64) = &args.seed_base64 {
        ServerSecretSeed::from_base64(b64).map_err(|e| format!("invalid --seed-base64: {e}"))?
    } else {
        ServerSecretSeed::generate(&mut OsRng)
    };
    let server_kp = Arc::new(seed.to_keypair());
    let public_bundle = server_kp.public_bundle();

    let psk = if let Some(path) = &args.psk_file {
        Some(PskSecret::from_file(Path::new(path))?)
    } else if let Some(hex) = &args.psk_hex {
        Some(PskSecret::from_hex(hex).map_err(|e| format!("invalid --psk-hex: {e}"))?)
    } else {
        None
    };

    let obfs_key = if let Some(path) = &args.obfs_key_file {
        Some(load_obfs_key_file(Path::new(path))?)
    } else {
        None
    };

    let mut has_epoch_auth = false;
    let mut verifier = if let Some(path) = &args.epoch_file {
        let spec = EpochReloadSpec::from_file(Path::new(path))?;
        let mut v = EpochVerifier::new_sharded(spec.epoch_id, spec.active_shards(), args.max_spent)
            .map_err(|e| format!("EpochVerifier init failed: {e}"))?;
        if let Some((gid, gshards)) = spec.grace_shards() {
            v.set_grace_epoch_shards(gid, gshards)
                .map_err(|e| format!("EpochVerifier grace init failed: {e}"))?;
        }
        if let Some((nid, nshards)) = spec.next_shards() {
            v.set_next_epoch_shards(nid, nshards)
                .map_err(|e| format!("EpochVerifier next init failed: {e}"))?;
        }
        has_epoch_auth = true;
        v
    } else if let Some(hex) = &args.issuer_pk_hex {
        let pk =
            hex_decode_array::<32>(hex).map_err(|e| format!("invalid --issuer-pk-hex: {e}"))?;
        has_epoch_auth = true;
        EpochVerifier::new(args.epoch_id, pk, args.max_spent)
            .map_err(|e| format!("EpochVerifier init failed: {e}"))?
    } else {
        EpochVerifier::psk_only()
    };

    if let (Some(grace_id), Some(grace_hex)) = (&args.grace_epoch_id, &args.grace_issuer_pk_hex) {
        let gpk = hex_decode_array::<32>(grace_hex)
            .map_err(|e| format!("invalid --grace-issuer-pk-hex: {e}"))?;
        if verifier.grace_epoch() != Some(*grace_id) {
            verifier
                .set_grace_epoch(*grace_id, gpk)
                .map_err(|e| format!("EpochVerifier grace init failed: {e}"))?;
        }
    }
    verifier.set_require_node_bound(args.require_node_bound);

    if psk.is_none() && !has_epoch_auth {
        return Err(
            "server requires at least one auth method: --psk-file, --psk-hex, --issuer-pk-hex, or --epoch-file"
                .to_string(),
        );
    }

    let ipam_config = IpamConfig::from_cidrs(&args.tun_cidr_v4, &args.tun_cidr_v6)
        .map_err(|e| format!("invalid TUN CIDR configuration: {e}"))?;

    let mut cfg = ServerConfig::new(server_kp, Arc::new(Mutex::new(verifier)));
    cfg.mode = args.mode;
    cfg.tun_name = args.tun_name.clone();
    cfg.tun_mtu = args.tun_mtu;
    cfg.ipam_config = ipam_config;
    cfg.udp_listen = args.udp_listen;
    cfg.tcp_listen = args.tcp_listen;
    cfg.wss_listen = args.wss_listen;
    cfg.decoy_addr = args.decoy_addr;
    cfg.udp_shell = args.udp_shell;
    cfg.psk = psk;
    cfg.obfs_key = obfs_key;
    cfg.allow_private_egress = args.allow_private_egress;
    cfg.allow_public_fallback_obfs = args.allow_public_fallback_obfs;
    cfg.blocked_host_ips = args.blocked_host_ips;
    cfg.require_cookie = args.require_cookie;
    cfg.max_sessions = args.max_sessions;
    cfg.handshake_timeout = Duration::from_millis(args.handshake_timeout_ms);
    if args.workers > 0 {
        cfg.data_plane_workers = args.workers;
    }
    cfg.daita_mode = args.daita;
    cfg.allowed_relay_exits = args.allowed_relay_exits;
    cfg.stats_file = args.stats_file.as_ref().map(std::path::PathBuf::from);

    let handle = MorphServerHandle::spawn(cfg)
        .await
        .map_err(|e| format!("failed to start server: {e}"))?;

    let fp = bundle_fingerprint(&public_bundle);
    println!("MorphPQ RAM-Only Node started (mode: {:?})", args.mode);
    if let Some(a) = handle.udp_addr {
        println!("  UDP (Shell 0/1): {a}");
    }
    if let Some(a) = handle.tcp_addr {
        println!("  TCP (Shell 2)  : {a}");
    }
    if let Some(a) = handle.wss_addr {
        println!("  WSS (Shell 3)  : {a}");
    }
    println!("  Fingerprint    : {}", hex_encode(&fp));
    println!(
        "  Bundle (B64)   : {}",
        base64_encode(&public_bundle.to_bytes())
    );
    println!("Press Ctrl+C to shut down cleanly.");

    wait_for_shutdown_or_reload(&handle, args.epoch_file.as_deref()).await;
    handle.stop().await;
    Ok(())
}

#[cfg(unix)]
async fn wait_for_shutdown_or_reload(handle: &MorphServerHandle, epoch_file: Option<&str>) {
    use tokio::signal::unix::{signal, SignalKind};

    let mut sigterm = signal(SignalKind::terminate()).ok();
    let shutdown_fut = async move {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                match &mut sigterm {
                    Some(term) => {
                        let _ = term.recv().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            } => {}
        }
    };

    let (reload_rx, hup_task) = if epoch_file.is_some() {
        let (tx, rx) = tokio::sync::mpsc::channel::<()>(8);
        let task = tokio::spawn(async move {
            if let Ok(mut sighup) = signal(SignalKind::hangup()) {
                while sighup.recv().await.is_some() {
                    if tx.send(()).await.is_err() {
                        break;
                    }
                }
            }
        });
        (Some(rx), Some(task))
    } else {
        (None, None)
    };

    wait_for_shutdown_or_reload_channels(handle, shutdown_fut, reload_rx, epoch_file).await;
    if let Some(task) = hup_task {
        task.abort();
    }
}

#[cfg(not(unix))]
async fn wait_for_shutdown_or_reload(handle: &MorphServerHandle, epoch_file: Option<&str>) {
    let shutdown_fut = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    wait_for_shutdown_or_reload_channels(handle, shutdown_fut, None, epoch_file).await;
}

async fn wait_for_shutdown_or_reload_channels<S>(
    handle: &MorphServerHandle,
    shutdown_fut: S,
    mut reload_rx: Option<tokio::sync::mpsc::Receiver<()>>,
    epoch_file: Option<&str>,
) where
    S: std::future::Future<Output = ()>,
{
    tokio::pin!(shutdown_fut);
    loop {
        tokio::select! {
            _ = &mut shutdown_fut => break,
            res = async {
                match (&mut reload_rx, epoch_file) {
                    (Some(rx), Some(_)) => rx.recv().await,
                    _ => std::future::pending::<Option<()>>().await,
                }
            } => {
                if res.is_none() {
                    reload_rx = None;
                    continue;
                }
                if let Some(path) = epoch_file {
                    match EpochReloadSpec::from_file(Path::new(path)) {
                        Ok(spec) => {
                            if let Err(e) = handle.reload_epochs(spec) {
                                eprintln!("warning: SIGHUP epoch reload rejected: {e}");
                            }
                        }
                        Err(e) => {
                            eprintln!("warning: SIGHUP epoch file load failed: {e}");
                        }
                    }
                }
            }
        }
    }
}

fn build_client_config(args: &ClientCliArgs) -> Result<ClientConfig, String> {
    let server_bundle = if let Some(hex) = &args.bundle_hex {
        parse_bundle_hex(hex)?
    } else if let Some(b64) = &args.bundle_base64 {
        parse_bundle_base64(b64)?
    } else {
        return Err("missing --bundle-hex or --bundle-base64".to_string());
    };

    let auth = if let Some(path) = &args.blind_token_file {
        let token = load_blind_token_file(Path::new(path))?;
        if args.node_bound {
            ClientAuth::BoundBlindToken {
                epoch_id: args.epoch_id,
                token,
            }
        } else {
            ClientAuth::BlindToken {
                epoch_id: args.epoch_id,
                token,
            }
        }
    } else if let Some(tok_hex) = &args.blind_token_hex {
        let bytes = hex_decode_array::<64>(tok_hex)
            .map_err(|e| format!("invalid --blind-token-hex: {e}"))?;
        let token = BlindToken(bytes);
        if args.node_bound {
            ClientAuth::BoundBlindToken {
                epoch_id: args.epoch_id,
                token,
            }
        } else {
            ClientAuth::BlindToken {
                epoch_id: args.epoch_id,
                token,
            }
        }
    } else if let Some(path) = &args.psk_file {
        let psk = PskSecret::from_file(Path::new(path))?;
        ClientAuth::DirectPsk(psk)
    } else if let Some(psk_hex) = &args.psk_hex {
        let psk = PskSecret::from_hex(psk_hex).map_err(|e| format!("invalid --psk-hex: {e}"))?;
        ClientAuth::DirectPsk(psk)
    } else {
        return Err(
            "client requires --psk-file, --psk-hex, --blind-token-file, or --blind-token-hex"
                .to_string(),
        );
    };

    let obfs_key = if let Some(path) = &args.obfs_key_file {
        Some(load_obfs_key_file(Path::new(path))?)
    } else {
        None
    };

    Ok(ClientConfig {
        server_udp: args.server_udp,
        server_tcp: args.server_tcp,
        server_wss: args.server_wss,
        server_bundle,
        obfs_key,
        auth,
        shell: args.shell,
        profile: args.profile,
        timeout: Duration::from_millis(args.timeout_ms),
        sni_host: args.sni_host.clone(),
        wss_path: args.wss_path.clone(),
    })
}

async fn run_client(args: ClientCliArgs) -> Result<(), String> {
    let cfg = build_client_config(&args)?;

    let mut session =
        MorphClientSession::connect_with_strict_zero_rsa(&cfg, args.strict_zero_rsa_tls).await?;
    println!(
        "Connected via {:?} in {:.3} ms (assigned TUN IPv4: {}.{}.{}.{}, profile: {:?})",
        session.active_shell(),
        session.handshake_duration().as_secs_f64() * 1000.0,
        session.server_meta().assigned_tun_v4[0],
        session.server_meta().assigned_tun_v4[1],
        session.server_meta().assigned_tun_v4[2],
        session.server_meta().assigned_tun_v4[3],
        args.profile
    );

    let mut rtts = Vec::with_capacity(args.pings);
    for seq in 1..=args.pings {
        if args.roam_after == Some(seq) {
            let (old_addr, new_addr) = session.roam_udp().await?;
            println!("  [roam] switched local UDP endpoint {old_addr} -> {new_addr}");
        }
        let msg = format!("morphpq-echo-seq-{seq:04}");
        let (_echoed, rtt, wire_len) = session.echo(msg.as_bytes()).await?;
        rtts.push(rtt);
        println!(
            "  ping #{seq}: {}B payload ({wire_len}B wire) echoed in {:.3} ms",
            msg.len(),
            rtt.as_secs_f64() * 1000.0
        );
    }

    if !rtts.is_empty() {
        let summary = LatencySummary::from_durations(&rtts);
        println!(
            "Summary: {}/{} echoed | min={:.3}ms p50={:.3}ms p95={:.3}ms max={:.3}ms",
            summary.samples, args.pings, summary.min_ms, summary.p50_ms, summary.p95_ms, summary.max_ms
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use morphpq_auth::{IssuerKeypair, DEFAULT_MAX_SPENT};
    use morphpq_core::StaticServerKeypair;

    #[test]
    fn client_config_does_not_fallback_server_wss_to_server_tcp() {
        let kp = StaticServerKeypair::generate(&mut OsRng).unwrap();
        let b64 = base64_encode(&kp.public_bundle().to_bytes());
        let psk_hex = PskSecret::generate(&mut OsRng).to_hex();
        let Command::Client(args) = parse_args([
            "client",
            "--server-tcp",
            "127.0.0.1:443",
            "--bundle-base64",
            &b64,
            "--psk-hex",
            &psk_hex,
            "--shell",
            "auto",
        ])
        .unwrap() else {
            panic!("expected client args");
        };
        let cfg = build_client_config(&args).unwrap();
        assert_eq!(cfg.server_tcp, Some("127.0.0.1:443".parse().unwrap()));
        assert_eq!(
            cfg.server_wss, None,
            "server_wss must NOT inherit server_tcp when omitted"
        );
    }

    #[tokio::test]
    async fn shutdown_signal_and_reload_loop_reloads_epochs_and_exits_cleanly() {
        let kp = Arc::new(StaticServerKeypair::generate(&mut OsRng).unwrap());
        let issuer1 = IssuerKeypair::generate(&mut OsRng, 21_000);
        let issuer2 = IssuerKeypair::generate(&mut OsRng, 21_001);
        let verifier = Arc::new(Mutex::new(
            EpochVerifier::new(21_000, issuer1.public_key_bytes(), DEFAULT_MAX_SPENT).unwrap(),
        ));
        let mut cfg = ServerConfig::new(kp, verifier);
        cfg.udp_listen = Some("127.0.0.1:0".parse().unwrap());
        let handle = MorphServerHandle::spawn(cfg).await.unwrap();

        let epoch_path = std::env::temp_dir()
            .join(format!("morphpq_sigterm_epoch_{}.env", std::process::id()));
        std::fs::write(
            &epoch_path,
            format!(
                "epoch_id=21001\nissuer_pk_hex={}\ngrace_epoch_id=21000\ngrace_issuer_pk_hex={}\n",
                hex_encode(&issuer2.public_key_bytes()),
                hex_encode(&issuer1.public_key_bytes()),
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&epoch_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let (reload_tx, reload_rx) = tokio::sync::mpsc::channel::<()>(4);
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();

        let epoch_path_str = epoch_path.to_string_lossy().into_owned();
        let waiter = tokio::spawn({
            let epoch_path_str = epoch_path_str.clone();
            async move {
                // Trigger one live reload first, then trigger simulated SIGTERM shutdown.
                reload_tx.send(()).await.unwrap();
                tokio::time::sleep(Duration::from_millis(40)).await;
                let _ = shutdown_tx.send(());
                let _ = epoch_path_str;
            }
        });

        wait_for_shutdown_or_reload_channels(
            &handle,
            async move {
                let _ = shutdown_rx.await;
            },
            Some(reload_rx),
            Some(&epoch_path_str),
        )
        .await;
        waiter.await.unwrap();

        assert_eq!(
            handle.auth_verifier.lock().unwrap().active_epoch(),
            Some(21_001)
        );
        assert_eq!(
            handle.auth_verifier.lock().unwrap().grace_epoch(),
            Some(21_000)
        );
        handle.stop().await;
        let _ = std::fs::remove_file(&epoch_path);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_sigterm_handler_registers_cleanly() {
        use tokio::signal::unix::{signal, SignalKind};
        let _sigterm = signal(SignalKind::terminate())
            .expect("SIGTERM handler registration must succeed on Unix");
    }
}
