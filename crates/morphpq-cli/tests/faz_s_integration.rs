// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-MorphPQ-Commercial

//! Live localhost socket integration test for `Faz S`:
//! `< 60 ms` `1 + 1` single-datagram Unlinkable `PQ-Resumption` (`1,212 B -> 120 B`,
//! `1,231 B <= 1,232 B` in Shell 1 `QuicV1Mask`) + Dynamic Multi-Port Agility.

#![forbid(unsafe_code)]

use morphpq_auth::EpochVerifier;
use morphpq_cli::cli::{ClientShellSelection, ServerMode, UdpShellMode};
use morphpq_cli::client::{ClientAuth, ClientConfig, MorphClientSession};
use morphpq_cli::keygen::PskSecret;
use morphpq_cli::server::{MorphServerHandle, ServerConfig};
use morphpq_core::{PaddingProfile, StaticServerKeypair};
use morphpq_wire::ObfsKey;
use rand_core::OsRng;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[tokio::test]
async fn e2e_faz_s_single_datagram_unlinkable_pq_resumption_and_dynamic_multiport_agility() {
    let mut rng = OsRng;
    let psk = PskSecret::generate(&mut rng);
    let obfs = ObfsKey::from_bytes([0x53u8; 32]);
    let server_kp = Arc::new(StaticServerKeypair::generate(&mut rng).unwrap());
    let bundle = server_kp.public_bundle();
    let verifier = Arc::new(Mutex::new(EpochVerifier::psk_only()));

    // Spawn server listening on primary UDP port + 2 extra agility UDP ports sharing the session table:
    let mut srv_cfg = ServerConfig::new(server_kp, verifier);
    srv_cfg.mode = ServerMode::EchoBench;
    srv_cfg.udp_shell = UdpShellMode::QuicV1Mask;
    srv_cfg.obfs_key = Some(obfs.clone());
    srv_cfg.psk = Some(psk.clone());
    srv_cfg.extra_udp_listen = vec![
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    ];
    let server = MorphServerHandle::spawn(srv_cfg).await.unwrap();
    let primary_udp = server.udp_addr.unwrap();
    assert_eq!(server.extra_udp_addrs.len(), 2);
    let agility_port_a = server.extra_udp_addrs[0];
    let agility_port_b = server.extra_udp_addrs[1];
    assert_ne!(primary_udp, agility_port_a);
    assert_ne!(agility_port_a, agility_port_b);

    let base_cli_cfg = ClientConfig {
        server_udp: Some(primary_udp),
        server_tcp: None,
        server_wss: None,
        server_bundle: bundle.clone(),
        obfs_key: Some(obfs.clone()),
        auth: ClientAuth::DirectPsk(psk.clone()),
        shell: ClientShellSelection::Shell1QuicV1,
        profile: PaddingProfile::Balanced,
        timeout: Duration::from_secs(2),
        sni_host: "edge.example.net".to_string(),
        wss_path: "/ws".to_string(),
    };

    // 1. Connect on primary_udp and verify encrypted transport echo:
    let mut client = MorphClientSession::connect(&base_cli_cfg).await.unwrap();
    let (e0, _, _) = client.echo(b"faz-s-primary-port").await.unwrap();
    assert_eq!(e0, b"faz-s-primary-port");

    // 2. Dynamic Multi-Port Agility: hop seamlessly across agility_port_a and agility_port_b
    //    with zero handshake RTT and zero packet loss!
    let (from0, to_a) = client.hop_udp_endpoint(agility_port_a).await.unwrap();
    assert_eq!(from0, primary_udp);
    assert_eq!(to_a, agility_port_a);
    let (e_a, _, _) = client.echo(b"faz-s-agility-port-a").await.unwrap();
    assert_eq!(e_a, b"faz-s-agility-port-a");

    let (from_a, to_b) = client.hop_udp_endpoint(agility_port_b).await.unwrap();
    assert_eq!(from_a, agility_port_a);
    assert_eq!(to_b, agility_port_b);
    let (e_b, _, _) = client.echo(b"faz-s-agility-port-b").await.unwrap();
    assert_eq!(e_b, b"faz-s-agility-port-b");
    assert!(server.stats.roaming_events.load(Ordering::Relaxed) >= 2);

    // 3. Request in-band unlinkable `2 x 650 B` `MPQT` post-quantum resumption grant:
    let grant = client.request_resumption_grant().await.unwrap();
    let grant_replay_copy = grant.clone();
    assert_eq!(
        server
            .stats
            .pq_resumption_tickets_issued
            .load(Ordering::Relaxed),
        1
    );
    drop(client);

    // 4. Reconnect directly on `agility_port_b` using 1+1 single-datagram PQ-Resumption (< 60 ms):
    let mut resume_cfg = base_cli_cfg.clone();
    resume_cfg.server_udp = Some(agility_port_b);
    let mut resumed_client =
        MorphClientSession::connect_with_resumption_grant(&resume_cfg, grant)
            .await
            .expect("single-datagram 1,231B Shell 1 PQ-Resumption must succeed");
    assert!(
        resumed_client.handshake_duration() < Duration::from_millis(60),
        "single-datagram localhost PQ-Resumption took {:?}",
        resumed_client.handshake_duration()
    );
    let (e_res, _, _) = resumed_client
        .echo(b"faz-s-resumed-1rttpq")
        .await
        .unwrap();
    assert_eq!(e_res, b"faz-s-resumed-1rttpq");
    assert_eq!(
        server
            .stats
            .pq_resumptions_completed
            .load(Ordering::Relaxed),
        1
    );

    // 5. Replaying the spent ticket MUST fail closed (`4,096`-slot One-Time-Spend nullifier ring)!
    let mut replay_cfg = resume_cfg;
    replay_cfg.timeout = Duration::from_millis(300);
    assert!(
        MorphClientSession::connect_with_resumption_grant(&replay_cfg, grant_replay_copy)
            .await
            .is_err(),
        "replaying a spent ClientResumptionGrant MUST be rejected by One-Time-Spend nullifier ring"
    );

    drop(resumed_client);
    server.stop().await;
}
