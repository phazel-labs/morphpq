// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-MorphPQ-Commercial

//! Zero-Tokio `Sans-I/O` Native FFI Engine (`MorphSansIoEngine`, `Faz R`).

#[forbid(unsafe_code)]
mod inner {
    use crate::config::{
        FfiAuthConfig, FfiError, FfiShaperProfile, FfiTunnelConfig, ShellPreference, VpnMode,
    };
    use crate::engine::{
        is_commercial_oem_required, verify_commercial_license_grant, VerifiedCommercialGrantInfo,
    };
    use crate::telemetry::shell_effective_inner_mtu;
    use morphpq_auth::BlindToken;
    use morphpq_core::{
        AuthPayload, SansIoClient, SansIoDecapEvent, SansIoHandshakeOutcome, ServerPublicBundle,
        ShaperMode, AUTH_MODE_DIRECT_PSK_MUTUAL, AUTH_MODE_VOPRF, AUTH_MODE_VOPRF_BOUND,
        PACKET_ARENA_SLOT_LEN, SERVER_BUNDLE_LEN,
    };
    #[cfg(feature = "commercial-oem-gate")]
    use morphpq_gate::{
        enforce_runtime_license_gate, RuntimeLicenseMode, CAP_LAYER2_FFI_SDK,
        CAP_LAYER2_WIRE_SHELLS,
    };
    use morphpq_wire::{
        decrypt_cookie_reply_with_obfs, H3MasqueDatagramCodec, ObfsKey, QuicV1Mask, RawUdpShell,
        ShellId, COOKIE_REPLY_LEN, H3_MASQUE_DEFAULT_QSID, MSG_COOKIE_REPLY,
    };
    use rand_core::{OsRng, RngCore};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::Mutex;
    use std::time::{SystemTime, UNIX_EPOCH};
    use zeroize::{Zeroize, Zeroizing};

    const SID_EPOCH_SECS: u64 = 60;

    #[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
    pub enum FfiSansIoHandshakeStep {
        NeedMoreFragments { received_mask: u8 },
        RetryWithCookie { datagrams: Vec<Vec<u8>> },
        Established {
            assigned_ipv4: String,
            assigned_ipv6: String,
            effective_inner_mtu: u16,
        },
    }

    #[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
    pub struct FfiSansIoBatchDecapOutput {
        pub l3_packets: Vec<Vec<u8>>,
        pub outbound_control_datagrams: Vec<Vec<u8>>,
        pub path_validated: bool,
        pub ratchet_epoch: u64,
    }

    enum ParsedSansAuth {
        DirectPsk(Zeroizing<[u8; 32]>),
        Blind {
            epoch_id: u32,
            token: BlindToken,
            node_bound: bool,
        },
    }

    struct EngineInner {
        client: SansIoClient,
        initial_datagrams: Vec<Vec<u8>>,
        quic_c2s_dcid: [u8; 8],
    }

    #[derive(uniffi::Object)]
    pub struct MorphSansIoEngine {
        shell: ShellId,
        raw_shell: RawUdpShell,
        quic_mask: QuicV1Mask,
        masque_codec: H3MasqueDatagramCodec,
        obfs_key: ObfsKey,
        auth: ParsedSansAuth,
        mode: Mutex<VpnMode>,
        commercial_grant: Option<VerifiedCommercialGrantInfo>,
        inner: Mutex<EngineInner>,
    }

    #[uniffi::export]
    impl MorphSansIoEngine {
        #[uniffi::constructor]
        pub fn new(config: FfiTunnelConfig) -> Result<Self, FfiError> {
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
                now_unix_secs(),
            )
            .map_err(|e| FfiError::InvalidConfig {
                detail: format!("license_gate_rejected:{e}"),
            })?;
            Self::build_engine(config, None)
        }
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
                (1 << 0) | (1 << 1),
                now_unix_secs(),
            )?;
            Self::build_engine(config, Some(receipt))
        }

        pub fn verified_commercial_grant(&self) -> Option<VerifiedCommercialGrantInfo> {
            self.commercial_grant.clone()
        }

        pub fn initial_handshake_datagrams(&self) -> Result<Vec<Vec<u8>>, FfiError> {
            self.check_grant_expiry()?;
            let g = self.inner.lock().map_err(|_| FfiError::RuntimeFailed {
                detail: "sans_io_mutex_poisoned".to_string(),
            })?;
            Ok(g.initial_datagrams.clone())
        }

        pub fn ingest_handshake_datagram(
            &self,
            datagram: Vec<u8>,
            now_ms: u64,
        ) -> Result<FfiSansIoHandshakeStep, FfiError> {
            self.check_grant_expiry()?;
            let raw_frame = self.unwrap_wire(&datagram)?;
            let mut g = self.inner.lock().map_err(|_| FfiError::RuntimeFailed {
                detail: "sans_io_mutex_poisoned".to_string(),
            })?;

            if raw_frame.len() == COOKIE_REPLY_LEN && raw_frame[0] == MSG_COOKIE_REPLY {
                if let Some((hid, mac1)) = g.client.pending_handshake_id_and_mac1() {
                    if let Ok(cookie) =
                        decrypt_cookie_reply_with_obfs(&self.obfs_key, &hid, &mac1, &raw_frame)
                    {
                        let cur_mode = *self.mode.lock().unwrap_or_else(|e| e.into_inner());
                        let auth_payload = self.make_auth_payload(cur_mode)?;
                        let frags = g
                            .client
                            .retry_with_cookie(&mut OsRng, auth_payload, &cookie)
                            .map_err(|_| FfiError::HandshakeFailed {
                                detail: "cookie_retry_failed".to_string(),
                            })?;
                        let wrapped = self.wrap_handshake_flight(&frags)?;
                        g.initial_datagrams.clone_from(&wrapped);
                        return Ok(FfiSansIoHandshakeStep::RetryWithCookie { datagrams: wrapped });
                    }
                }
                return Err(FfiError::CryptoRejected {
                    detail: "invalid_cookie_reply".to_string(),
                });
            }

            match g.client.ingest_handshake_frame(&raw_frame, now_ms) {
                Ok(SansIoHandshakeOutcome::NeedMoreFragments { received_mask }) => {
                    Ok(FfiSansIoHandshakeStep::NeedMoreFragments { received_mask })
                }
                Ok(SansIoHandshakeOutcome::Established(meta)) => {
                    let v4 = Ipv4Addr::from(meta.assigned_tun_v4).to_string();
                    let v6 = Ipv6Addr::from(meta.assigned_tun_v6).to_string();
                    let mtu = shell_effective_inner_mtu(self.shell.into());
                    Ok(FfiSansIoHandshakeStep::Established {
                        assigned_ipv4: v4,
                        assigned_ipv6: v6,
                        effective_inner_mtu: mtu,
                    })
                }
                Err(_) => Err(FfiError::CryptoRejected {
                    detail: "handshake_fragment_rejected".to_string(),
                }),
            }
        }
        pub fn is_established(&self) -> bool {
            self.inner
                .lock()
                .map(|g| g.client.is_established())
                .unwrap_or(false)
        }

        pub fn set_mode_and_shaper(&self, mode: VpnMode, shaper: FfiShaperProfile, now_ms: u64) {
            if let Ok(mut mg) = self.mode.lock() {
                *mg = mode;
            }
            if let Ok(mut g) = self.inner.lock() {
                g.client
                    .set_traffic_profile(mode.to_padding_profile(), shaper.to_core(), now_ms);
            }
        }

        pub fn encapsulate_packet(&self, inner_l3: Vec<u8>, now_ms: u64) -> Result<Vec<u8>, FfiError> {
            let mut out = self.encapsulate_batch(vec![inner_l3], now_ms)?;
            out.pop().ok_or(FfiError::NotConnected)
        }

        /// Vectorized `32`-packet L3 -> outer wire encapsulation (`0` Tokio threads, stack buffers).
        pub fn encapsulate_batch(
            &self,
            packets: Vec<Vec<u8>>,
            now_ms: u64,
        ) -> Result<Vec<Vec<u8>>, FfiError> {
            self.check_grant_expiry()?;
            let sid_epoch = now_unix_secs() / SID_EPOCH_SECS;
            let mut g = self.inner.lock().map_err(|_| FfiError::RuntimeFailed {
                detail: "sans_io_mutex_poisoned".to_string(),
            })?;
            if !g.client.is_established() {
                return Err(FfiError::NotConnected);
            }
            let dcid = g.quic_c2s_dcid;
            let mut out = Vec::with_capacity(packets.len());
            let mut raw_scratch = [0u8; PACKET_ARENA_SLOT_LEN];
            for pkt in &packets {
                if pkt.is_empty() {
                    continue;
                }
                let wire = self.seal_and_wrap_one(
                    &mut g.client,
                    &dcid,
                    pkt,
                    sid_epoch,
                    now_ms,
                    &mut raw_scratch,
                )?;
                out.push(wire);
            }
            raw_scratch.zeroize();
            Ok(out)
        }

        /// Vectorized `32`-datagram outer wire -> L3 decapsulation (`0` Tokio threads).
        pub fn decapsulate_batch(
            &self,
            datagrams: Vec<Vec<u8>>,
            now_ms: u64,
        ) -> Result<FfiSansIoBatchDecapOutput, FfiError> {
            self.check_grant_expiry()?;
            let sid_epoch = now_unix_secs() / SID_EPOCH_SECS;
            let mut g = self.inner.lock().map_err(|_| FfiError::RuntimeFailed {
                detail: "sans_io_mutex_poisoned".to_string(),
            })?;
            if !g.client.is_established() {
                return Err(FfiError::NotConnected);
            }
            let dcid = g.quic_c2s_dcid;
            let mut l3_packets = Vec::with_capacity(datagrams.len());
            let mut outbound_control_datagrams = Vec::new();
            let mut path_validated = false;
            let mut ctrl_buf = [0u8; PACKET_ARENA_SLOT_LEN];

            for dgram in &datagrams {
                let Ok(mut raw_pkt) = self.unwrap_wire(dgram) else {
                    continue;
                };
                match g.client.decapsulate_in_place(
                    &mut raw_pkt,
                    sid_epoch,
                    now_ms,
                    Some(&mut ctrl_buf),
                ) {
                    Ok(SansIoDecapEvent::L3Packet { payload, .. }) => {
                        if !payload.is_empty() {
                            l3_packets.push(payload.to_vec());
                        }
                    }
                    Ok(SansIoDecapEvent::ControlReply { wire_len }) => {
                        if let Ok(w) = self.wrap_transport_dcid(&dcid, &ctrl_buf[..wire_len]) {
                            outbound_control_datagrams.push(w);
                        }
                    }
                    Ok(SansIoDecapEvent::PathValidated) => {
                        path_validated = true;
                    }
                    _ => {}
                }
            }
            ctrl_buf.zeroize();
            let ratchet_epoch = g.client.ratchet_epoch().unwrap_or(0);
            Ok(FfiSansIoBatchDecapOutput {
                l3_packets,
                outbound_control_datagrams,
                path_validated,
                ratchet_epoch,
            })
        }
        pub fn poll_timeout_ms(&self, now_ms: u64) -> Option<u64> {
            self.inner
                .lock()
                .ok()
                .and_then(|g| g.client.poll_timeout_ms(now_ms))
        }

        pub fn handle_timeout(&self, now_ms: u64) -> Result<Option<Vec<u8>>, FfiError> {
            self.check_grant_expiry()?;
            let sid_epoch = now_unix_secs() / SID_EPOCH_SECS;
            let mut g = self.inner.lock().map_err(|_| FfiError::RuntimeFailed {
                detail: "sans_io_mutex_poisoned".to_string(),
            })?;
            if !g.client.is_established() {
                return Ok(None);
            }
            let dcid = g.quic_c2s_dcid;
            let mut scratch = [0u8; PACKET_ARENA_SLOT_LEN];
            let res = match g.client.handle_timeout_into(sid_epoch, now_ms, &mut scratch) {
                Ok(Some(n)) => Some(self.wrap_transport_dcid(&dcid, &scratch[..n])?),
                Ok(None) => None,
                Err(_) => {
                    return Err(FfiError::CryptoRejected {
                        detail: "timeout_seal_failed".to_string(),
                    })
                }
            };
            scratch.zeroize();
            Ok(res)
        }

        pub fn initiate_roam_probe(&self, now_ms: u64) -> Result<Vec<u8>, FfiError> {
            self.check_grant_expiry()?;
            let sid_epoch = now_unix_secs() / SID_EPOCH_SECS;
            let mut g = self.inner.lock().map_err(|_| FfiError::RuntimeFailed {
                detail: "sans_io_mutex_poisoned".to_string(),
            })?;
            if !g.client.is_established() {
                return Err(FfiError::NotConnected);
            }
            OsRng.fill_bytes(&mut g.quic_c2s_dcid);
            let dcid = g.quic_c2s_dcid;
            let mut scratch = [0u8; PACKET_ARENA_SLOT_LEN];
            let n = g
                .client
                .initiate_roam_probe_into(&mut OsRng, sid_epoch, now_ms, &mut scratch)
                .map_err(|_| FfiError::CryptoRejected {
                    detail: "roam_probe_seal_failed".to_string(),
                })?;
            let wire = self.wrap_transport_dcid(&dcid, &scratch[..n])?;
            scratch.zeroize();
            Ok(wire)
        }

        pub fn trigger_pq_rekey(&self, now_ms: u64) -> Result<Vec<Vec<u8>>, FfiError> {
            self.check_grant_expiry()?;
            let sid_epoch = now_unix_secs() / SID_EPOCH_SECS;
            let mut g = self.inner.lock().map_err(|_| FfiError::RuntimeFailed {
                detail: "sans_io_mutex_poisoned".to_string(),
            })?;
            if !g.client.is_established() {
                return Err(FfiError::NotConnected);
            }
            let dcid = g.quic_c2s_dcid;
            let (raw_pkts, _rid) = g
                .client
                .initiate_pq_rekey(&mut OsRng, sid_epoch, now_ms)
                .map_err(|_| FfiError::CryptoRejected {
                    detail: "pq_rekey_initiate_failed".to_string(),
                })?;
            let mut out = Vec::with_capacity(2);
            for pkt in &raw_pkts {
                out.push(self.wrap_transport_dcid(&dcid, pkt)?);
            }
            Ok(out)
        }
    }
    impl MorphSansIoEngine {
        fn build_engine(
            mut cfg: FfiTunnelConfig,
            commercial_grant: Option<VerifiedCommercialGrantInfo>,
        ) -> Result<Self, FfiError> {
            let bundle = ServerPublicBundle::from_bytes(&cfg.server_public_bundle).map_err(|_| {
                FfiError::InvalidBundle {
                    detail: format!("expected {SERVER_BUNDLE_LEN}-byte ServerPublicBundle"),
                }
            })?;
            let obfs_key = match cfg.obfs_key.take() {
                Some(mut raw) => {
                    let arr: [u8; 32] = raw.as_slice().try_into().map_err(|_| {
                        raw.zeroize();
                        FfiError::InvalidConfig {
                            detail: "obfs_key_must_be_32_bytes".to_string(),
                        }
                    })?;
                    raw.zeroize();
                    ObfsKey::from_bytes(arr)
                }
                None => ObfsKey::from_bundle_fallback(&bundle),
            };
            let shell = match cfg.shell_preference {
                ShellPreference::RawUdp => ShellId::RawUdp,
                ShellPreference::QuicV1Mask | ShellPreference::AdaptiveAuto => ShellId::QuicV1Mask,
                ShellPreference::H3Masque => ShellId::H3Masque,
                ShellPreference::Tls13Decoy | ShellPreference::WssCdn => {
                    return Err(FfiError::InvalidConfig {
                        detail: "sans_io_datagram_engine_requires_udp_or_quic_shell".to_string(),
                    })
                }
            };
            let auth = parse_sans_auth(&mut cfg.auth)?;
            let quic_mask = if cfg.sni_host.trim().is_empty() {
                QuicV1Mask::with_obfs_key(&bundle, &obfs_key)
            } else {
                QuicV1Mask::with_obfs_key_and_sni(&bundle, &obfs_key, cfg.sni_host.trim()).map_err(
                    |_| FfiError::InvalidConfig {
                        detail: "invalid_quic_sni_host".to_string(),
                    },
                )?
            };
            let masque_codec =
                H3MasqueDatagramCodec::new(quic_mask.clone(), H3_MASQUE_DEFAULT_QSID).map_err(
                    |_| FfiError::InvalidConfig {
                        detail: "invalid_masque_qsid".to_string(),
                    },
                )?;
            let raw_shell = RawUdpShell::new();
            let initial_mode = cfg.mode;
            let shaper_mode = if initial_mode == VpnMode::MaxPrivacy {
                ShaperMode::AdaptiveDaita
            } else {
                ShaperMode::Off
            };

            let mut sender_idx = [0u8; 8];
            OsRng.fill_bytes(&mut sender_idx);
            let morph_caps = AuthPayload::encode_morph_caps_for_shell(
                shell.as_u8(),
                initial_mode.to_padding_profile(),
            )
            .map_err(|_| FfiError::InvalidConfig {
                detail: "invalid_shell_id".to_string(),
            })?;
            let (auth_payload, psk_opt) = build_sans_auth_payload(&auth, morph_caps, sender_idx);
            let (client, raw_frags) = SansIoClient::initiate(
                &mut OsRng,
                bundle,
                auth_payload,
                psk_opt.as_deref(),
                Some(shell.as_u8()),
                initial_mode.to_padding_profile(),
                shaper_mode,
            )
            .map_err(|_| FfiError::HandshakeFailed {
                detail: "sans_io_initiate_failed".to_string(),
            })?;

            let mut quic_c2s_dcid = [0u8; 8];
            OsRng.fill_bytes(&mut quic_c2s_dcid);
            let initial_datagrams = match shell {
                ShellId::RawUdp => raw_frags
                    .iter()
                    .map(|f| raw_shell.wrap(f))
                    .collect::<Result<Vec<_>, _>>(),
                ShellId::QuicV1Mask | ShellId::H3Masque => quic_mask.wrap_client_flight(&raw_frags),
                _ => unreachable!(),
            }
            .map_err(|_| FfiError::HandshakeFailed {
                detail: "sans_io_wrap_failed".to_string(),
            })?;

            Ok(Self {
                shell,
                raw_shell,
                quic_mask,
                masque_codec,
                obfs_key,
                auth,
                mode: Mutex::new(initial_mode),
                commercial_grant,
                inner: Mutex::new(EngineInner {
                    client,
                    initial_datagrams,
                    quic_c2s_dcid,
                }),
            })
        }
        fn check_grant_expiry(&self) -> Result<(), FfiError> {
            if let Some(ref grant) = self.commercial_grant {
                if now_unix_secs() > grant.expires_at_unix {
                    return Err(FfiError::CryptoRejected {
                        detail: "commercial_grant_expired".to_string(),
                    });
                }
            }
            Ok(())
        }

        fn make_auth_payload(&self, mode: VpnMode) -> Result<AuthPayload, FfiError> {
            let mut sender_idx = [0u8; 8];
            OsRng.fill_bytes(&mut sender_idx);
            let morph_caps = AuthPayload::encode_morph_caps_for_shell(
                self.shell.as_u8(),
                mode.to_padding_profile(),
            )
            .map_err(|_| FfiError::InvalidConfig {
                detail: "invalid_shell_id".to_string(),
            })?;
            Ok(build_sans_auth_payload(&self.auth, morph_caps, sender_idx).0)
        }

        fn wrap_handshake_flight(&self, frags: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, FfiError> {
            match self.shell {
                ShellId::RawUdp => frags
                    .iter()
                    .map(|f| self.raw_shell.wrap(f))
                    .collect::<Result<Vec<_>, _>>(),
                ShellId::QuicV1Mask | ShellId::H3Masque => self.quic_mask.wrap_client_flight(frags),
                _ => unreachable!(),
            }
            .map_err(|_| FfiError::TransportIo {
                detail: "handshake_wrap_failed".to_string(),
            })
        }

        fn wrap_transport_dcid(&self, dcid: &[u8; 8], raw: &[u8]) -> Result<Vec<u8>, FfiError> {
            match self.shell {
                ShellId::RawUdp => self.raw_shell.wrap(raw),
                ShellId::QuicV1Mask => self.quic_mask.wrap_with_dcid(dcid, raw),
                ShellId::H3Masque => self.masque_codec.wrap_with_dcid(dcid, raw),
                _ => unreachable!(),
            }
            .map_err(|_| FfiError::TransportIo {
                detail: "transport_wrap_failed".to_string(),
            })
        }

        fn unwrap_wire(&self, datagram: &[u8]) -> Result<Vec<u8>, FfiError> {
            match self.shell {
                ShellId::RawUdp => self
                    .raw_shell
                    .unwrap(datagram)
                    .map(|s| s.to_vec())
                    .map_err(|_| FfiError::CryptoRejected {
                        detail: "raw_udp_unwrap_failed".to_string(),
                    }),
                ShellId::QuicV1Mask => self
                    .quic_mask
                    .unwrap_client(datagram)
                    .map(|(_, f)| f)
                    .map_err(|_| FfiError::CryptoRejected {
                        detail: "quic_unwrap_failed".to_string(),
                    }),
                ShellId::H3Masque => self
                    .masque_codec
                    .unwrap_client(datagram)
                    .map(|(_, f)| f)
                    .map_err(|_| FfiError::CryptoRejected {
                        detail: "masque_unwrap_failed".to_string(),
                    }),
                _ => unreachable!(),
            }
        }

        fn seal_and_wrap_one(
            &self,
            client: &mut SansIoClient,
            dcid: &[u8; 8],
            inner_l3: &[u8],
            sid_epoch: u64,
            now_ms: u64,
            raw_scratch: &mut [u8; PACKET_ARENA_SLOT_LEN],
        ) -> Result<Vec<u8>, FfiError> {
            if inner_l3.len() <= PACKET_ARENA_SLOT_LEN.saturating_sub(96) {
                let raw_len = client
                    .encapsulate_in_place(inner_l3, 0, sid_epoch, now_ms, raw_scratch)
                    .map_err(|_| FfiError::CryptoRejected {
                        detail: "encapsulate_failed".to_string(),
                    })?;
                if self.shell == ShellId::QuicV1Mask {
                    let mut wire_buf = vec![0u8; PACKET_ARENA_SLOT_LEN];
                    let wlen = self
                        .quic_mask
                        .wrap_with_dcid_into(dcid, &raw_scratch[..raw_len], &mut wire_buf)
                        .map_err(|_| FfiError::TransportIo {
                            detail: "quic_wrap_into_failed".to_string(),
                        })?;
                    wire_buf.truncate(wlen);
                    return Ok(wire_buf);
                }
                if self.shell == ShellId::H3Masque {
                    let mut h3_scratch = [0u8; PACKET_ARENA_SLOT_LEN];
                    let mut wire_buf = vec![0u8; PACKET_ARENA_SLOT_LEN];
                    let wlen = self
                        .masque_codec
                        .wrap_with_dcid_into(
                            dcid,
                            &raw_scratch[..raw_len],
                            &mut h3_scratch,
                            &mut wire_buf,
                        )
                        .map_err(|_| FfiError::TransportIo {
                            detail: "masque_wrap_into_failed".to_string(),
                        })?;
                    h3_scratch.zeroize();
                    wire_buf.truncate(wlen);
                    return Ok(wire_buf);
                }
                return Ok(raw_scratch[..raw_len].to_vec());
            }
            let mut heap_raw = vec![0u8; inner_l3.len() + 128];
            let raw_len = client
                .encapsulate_in_place(inner_l3, 0, sid_epoch, now_ms, &mut heap_raw)
                .map_err(|_| FfiError::CryptoRejected {
                    detail: "encapsulate_jumbo_failed".to_string(),
                })?;
            let wire = self.wrap_transport_dcid(dcid, &heap_raw[..raw_len]);
            heap_raw.zeroize();
            wire
        }
    }
    fn parse_sans_auth(auth: &mut FfiAuthConfig) -> Result<ParsedSansAuth, FfiError> {
        match auth {
            FfiAuthConfig::DirectPsk { psk_hex } => {
                let key = decode_hex_32(psk_hex)?;
                psk_hex.zeroize();
                Ok(ParsedSansAuth::DirectPsk(Zeroizing::new(key)))
            }
            FfiAuthConfig::BlindToken {
                epoch_id,
                token_bytes,
            } => {
                let arr: [u8; 64] = token_bytes.as_slice().try_into().map_err(|_| {
                    token_bytes.zeroize();
                    FfiError::InvalidCredential {
                        detail: "blind_token_must_be_64_bytes".to_string(),
                    }
                })?;
                token_bytes.zeroize();
                Ok(ParsedSansAuth::Blind {
                    epoch_id: *epoch_id,
                    token: BlindToken(arr),
                    node_bound: false,
                })
            }
            FfiAuthConfig::BoundBlindToken {
                epoch_id,
                token_bytes,
            } => {
                let arr: [u8; 64] = token_bytes.as_slice().try_into().map_err(|_| {
                    token_bytes.zeroize();
                    FfiError::InvalidCredential {
                        detail: "bound_blind_token_must_be_64_bytes".to_string(),
                    }
                })?;
                token_bytes.zeroize();
                Ok(ParsedSansAuth::Blind {
                    epoch_id: *epoch_id,
                    token: BlindToken(arr),
                    node_bound: true,
                })
            }
        }
    }

    fn build_sans_auth_payload(
        auth: &ParsedSansAuth,
        morph_caps: u8,
        sender_idx: [u8; 8],
    ) -> (AuthPayload, Option<Zeroizing<[u8; 32]>>) {
        let client_ts = now_unix_secs();
        match auth {
            ParsedSansAuth::DirectPsk(k) => (
                AuthPayload {
                    auth_mode: AUTH_MODE_DIRECT_PSK_MUTUAL,
                    epoch_id: 0,
                    client_ts,
                    morph_caps,
                    credential: [0u8; 64],
                    client_sender_idx: sender_idx,
                },
                Some(k.clone()),
            ),
            ParsedSansAuth::Blind {
                epoch_id,
                token,
                node_bound,
            } => (
                AuthPayload {
                    auth_mode: if *node_bound {
                        AUTH_MODE_VOPRF_BOUND
                    } else {
                        AUTH_MODE_VOPRF
                    },
                    epoch_id: *epoch_id,
                    client_ts,
                    morph_caps,
                    credential: token.to_bytes(),
                    client_sender_idx: sender_idx,
                },
                None,
            ),
        }
    }

    fn decode_hex_32(s: &str) -> Result<[u8; 32], FfiError> {
        let t = s.trim();
        if t.len() != 64 {
            return Err(FfiError::InvalidCredential {
                detail: "psk_hex_must_be_64_hex_chars".to_string(),
            });
        }
        let mut out = [0u8; 32];
        let b = t.as_bytes();
        for i in 0..32 {
            let nibble = |c: u8| match c {
                b'0'..=b'9' => Some(c - b'0'),
                b'a'..=b'f' => Some(c - b'a' + 10),
                b'A'..=b'F' => Some(c - b'A' + 10),
                _ => None,
            };
            let (Some(hi), Some(lo)) = (nibble(b[2 * i]), nibble(b[2 * i + 1])) else {
                out.zeroize();
                return Err(FfiError::InvalidCredential {
                    detail: "invalid_psk_hex".to_string(),
                });
            };
            out[i] = (hi << 4) | lo;
        }
        Ok(out)
    }

    fn now_unix_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use morphpq_core::{
            fragment_handshake_with_rng, parse_handshake_fragment, server_respond_with_psk,
            verify_direct_psk, PaddingProfile, SansIoServerSession, ServerMeta,
            StaticServerKeypair, CLIENT_FRAG_COUNT, CLIENT_HELLO_LEN, SERVER_FRAG_COUNT,
            WIRE_SERVER_FRAG,
        };

        #[test]
        fn faz_r_morph_sans_io_engine_shell1_quic_32_packet_batch_and_roam_zero_tokio() {
            let _gate_guard = crate::engine::OEM_GATE_TEST_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut rng = OsRng;
            let kp = StaticServerKeypair::generate(&mut rng).unwrap();
            let psk = [0x5Cu8; 32];
            let obfs_bytes = [0x9Au8; 32];
            let obfs = ObfsKey::from_bytes(obfs_bytes);
            let server_quic =
                QuicV1Mask::with_obfs_key_and_sni(&kp.public_bundle(), &obfs, "edge.example.net")
                    .unwrap();

            let cfg = FfiTunnelConfig {
                udp_endpoint: Some("127.0.0.1:41820".to_string()),
                tcp_endpoint: None,
                wss_endpoint: None,
                server_public_bundle: kp.public_bundle().to_bytes().to_vec(),
                auth: FfiAuthConfig::DirectPsk {
                    psk_hex: "5c".repeat(32),
                },
                shell_preference: ShellPreference::QuicV1Mask,
                mode: VpnMode::Surf,
                timeout_ms: 2_000,
                sni_host: "edge.example.net".to_string(),
                wss_path: "/ws".to_string(),
                obfs_key: Some(obfs_bytes.to_vec()),
                fallback_blind_tokens: Vec::new(),
            };

            let engine = MorphSansIoEngine::new(cfg).unwrap();
            let c_dgrams = engine.initial_handshake_datagrams().unwrap();
            assert_eq!(c_dgrams.len(), morphpq_wire::QUIC_CLIENT_FLIGHT_DATAGRAMS);

            let mut ch_parts: [Option<Vec<u8>>; CLIENT_FRAG_COUNT] = [None, None, None];
            let mut hid = [0u8; 8];
            for dgram in &c_dgrams {
                let (_dcid, raw_frag) = server_quic.unwrap_server(dgram).unwrap();
                if raw_frag.is_empty() {
                    continue;
                }
                let (_wt, idx, _tot, h, chunk) =
                    parse_handshake_fragment(&kp.public_bundle(), &raw_frag).unwrap();
                hid = h;
                ch_parts[usize::from(idx)] = Some(chunk);
            }
            assert!(server_quic.has_completed_initial_for_handshake(&hid));
            let mut ch = Vec::with_capacity(CLIENT_HELLO_LEN);
            for p in ch_parts.into_iter().flatten() {
                ch.extend_from_slice(&p);
            }

            let meta = ServerMeta {
                server_session_id: [7; 8],
                assigned_tun_v4: [10, 66, 3, 9],
                assigned_tun_v6: [0xfd, 0x70, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9],
                keepalive_sec: 25,
                active_shell: ShellId::QuicV1Mask.as_u8(),
                padding_profile: PaddingProfile::Balanced,
                rekey_mb: 512,
            };
            let (_a, _m, sh_bytes, server_keys) =
                server_respond_with_psk(&mut rng, &kp, &ch, Some(&psk), |a, h3| {
                    verify_direct_psk(&psk, a, h3)?;
                    Ok(meta.clone())
                })
                .unwrap();
            let mut server_sess = SansIoServerSession::from_established(
                server_keys,
                PaddingProfile::Balanced,
                ShaperMode::Off,
                500,
            );
            let s_frags = fragment_handshake_with_rng(
                &mut rng,
                &kp.public_bundle(),
                WIRE_SERVER_FRAG,
                &hid,
                &sh_bytes,
                SERVER_FRAG_COUNT,
            )
            .unwrap();
            let s_dgram0 = server_quic.wrap(&s_frags[0]).unwrap();
            let s_dgram1 = server_quic.wrap(&s_frags[1]).unwrap();

            assert!(matches!(
                engine.ingest_handshake_datagram(s_dgram1, 505).unwrap(),
                FfiSansIoHandshakeStep::NeedMoreFragments { received_mask: 2 }
            ));
            match engine.ingest_handshake_datagram(s_dgram0, 510).unwrap() {
                FfiSansIoHandshakeStep::Established {
                    assigned_ipv4,
                    effective_inner_mtu,
                    ..
                } => {
                    assert_eq!(assigned_ipv4, "10.66.3.9");
                    assert_eq!(effective_inner_mtu, 1_178);
                }
                other => panic!("expected Established, got {other:?}"),
            }

            // 32-packet vectorized batch encapsulation & decapsulation over Shell 1 QuicV1Mask!
            let sid_epoch = now_unix_secs() / SID_EPOCH_SECS;
            let batch_in: Vec<Vec<u8>> = (0..32u8)
                .map(|i| vec![0x45, 0x00, 0x00, 28, i, i ^ 0xAA, 0, 0])
                .collect();
            let wire_batch = engine.encapsulate_batch(batch_in.clone(), 600).unwrap();
            assert_eq!(wire_batch.len(), 32);

            let mut s2c_wire_batch = Vec::with_capacity(32);
            let mut down_scratch = [0u8; PACKET_ARENA_SLOT_LEN];
            for (idx, wd) in wire_batch.iter().enumerate() {
                let (_dcid, mut raw) = server_quic.unwrap_server(wd).unwrap();
                match server_sess
                    .decapsulate_uplink_in_place(&mut rng, &mut raw, sid_epoch, 605, None)
                    .unwrap()
                {
                    SansIoDecapEvent::L3Packet { payload, .. } => {
                        assert_eq!(payload, batch_in[idx].as_slice());
                        let dl = server_sess
                            .encapsulate_downlink_in_place(
                                payload,
                                0,
                                sid_epoch,
                                610,
                                &mut down_scratch,
                            )
                            .unwrap();
                        s2c_wire_batch.push(
                            server_quic
                                .wrap_with_dcid(&[0x33; 8], &down_scratch[..dl])
                                .unwrap(),
                        );
                    }
                    other => panic!("expected uplink L3Packet, got {other:?}"),
                }
            }

            let dec_out = engine.decapsulate_batch(s2c_wire_batch, 615).unwrap();
            assert_eq!(dec_out.l3_packets, batch_in);
        }
    }
}

pub use inner::{FfiSansIoBatchDecapOutput, FfiSansIoHandshakeStep, MorphSansIoEngine};
