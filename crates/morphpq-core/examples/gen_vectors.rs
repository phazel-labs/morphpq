// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Generates official deterministic JSON conformance test vectors for `MorphPQ-Suite-1`
//! (`SPEC.md` §8) using a deterministic BLAKE3 DRBG (TEST ONLY).

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use fips203::ml_kem_1024;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use morphpq_core::*;
use rand_core::{CryptoRng, Error as RngError, RngCore};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

#[derive(Clone)]
struct DeterministicRng {
    seed: [u8; 32],
    counter: u64,
}

impl DeterministicRng {
    fn new(label: &[u8]) -> Self {
        Self {
            seed: *blake3::hash(label).as_bytes(),
            counter: 0,
        }
    }
}

impl RngCore for DeterministicRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let mut h = blake3::Hasher::new_keyed(&self.seed);
        h.update(&self.counter.to_le_bytes());
        self.counter += 1;
        h.finalize_xof().fill(dest);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for DeterministicRng {}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Mirror the `SPEC.md` §2.1 transcript strictly to expose `ratch_key` (private in `SessionKeys`)
/// and cross-assert every public key (`tx_c2s`, `tx_s2c`, `sid_key`, `hp_key`) bit-for-bit.
fn derive_ratch_keys_verified(
    bundle: &ServerPublicBundle,
    ch_bytes: &[u8],
    sh_bytes: &[u8],
    c_rng_clone: &mut DeterministicRng,
    expected_epoch0: &SessionKeys,
) -> ([u8; 32], [u8; 32]) {
    // Replay client RNG calls in exact order of `ClientHandshake::initiate`
    let mut hid = [0u8; 8];
    c_rng_clone.fill_bytes(&mut hid);
    let mut ec_bytes = [0u8; 32];
    c_rng_clone.fill_bytes(&mut ec_bytes);
    let ec_sk = X25519Secret::from(ec_bytes);
    let ec_pk = X25519Public::from(&ec_sk).to_bytes();
    let (_ec_pq_ek, ec_pq_dk) = ml_kem_1024::KG::try_keygen_with_rng(c_rng_clone).unwrap();
    let s_pq_ek = ml_kem_1024::EncapsKey::try_from_bytes(bundle.mlkem_pk).unwrap();
    let (ss_pq_s, ct_pq_s) = s_pq_ek.try_encaps_with_rng(c_rng_clone).unwrap();
    let ss_es = ec_sk
        .diffie_hellman(&X25519Public::from(bundle.x25519_pk))
        .to_bytes();

    let mut ck = blake3::derive_key("morphpq.v1.ck", PROTOCOL_ID);
    let mut h = *blake3::hash(PROTOCOL_ID).as_bytes();
    let mix_hash = |h: &mut [u8; 32], data: &[u8]| {
        let mut hasher = blake3::Hasher::new();
        hasher.update(h);
        hasher.update(&(data.len() as u32).to_le_bytes());
        hasher.update(data);
        *h = *hasher.finalize().as_bytes();
    };
    let mix_key = |ck: &mut [u8; 32], ikm: &[u8]| {
        let mut hasher = blake3::Hasher::new_keyed(ck);
        hasher.update(b"morphpq.v1.mix");
        hasher.update(&(ikm.len() as u32).to_le_bytes());
        hasher.update(ikm);
        let mut out = [0u8; 64];
        hasher.finalize_xof().fill(&mut out);
        ck.copy_from_slice(&out[..32]);
    };

    mix_hash(&mut h, &bundle.to_bytes());
    mix_hash(&mut h, &ch_bytes[0..4]);
    let mut hid_epk = [0u8; 40];
    hid_epk[..8].copy_from_slice(&hid);
    hid_epk[8..40].copy_from_slice(&ec_pk);
    mix_hash(&mut h, &hid_epk);
    mix_key(&mut ck, &ss_es);
    mix_hash(&mut h, &ct_pq_s.into_bytes());
    mix_key(&mut ck, &ss_pq_s.into_bytes());
    let enc_auth_epq = &ch_bytes[44 + MLKEM1024_CT_LEN..CLIENT_HELLO_LEN - 32];
    mix_hash(&mut h, enc_auth_epq);

    // ServerHello side
    let mut es_pk = [0u8; 32];
    es_pk.copy_from_slice(&sh_bytes[12..44]);
    let mut ct_pq_e_bytes = [0u8; MLKEM1024_CT_LEN];
    ct_pq_e_bytes.copy_from_slice(&sh_bytes[44..44 + MLKEM1024_CT_LEN]);
    let enc_meta = &sh_bytes[44 + MLKEM1024_CT_LEN..SERVER_HELLO_LEN - 16];

    mix_hash(&mut h, &sh_bytes[0..4]);
    mix_hash(&mut h, &es_pk);
    let ss_ee = ec_sk.diffie_hellman(&X25519Public::from(es_pk)).to_bytes();
    mix_key(&mut ck, &ss_ee);
    mix_hash(&mut h, &ct_pq_e_bytes);
    let ct_pq_e = ml_kem_1024::CipherText::try_from_bytes(ct_pq_e_bytes).unwrap();
    let ss_pq_e = ec_pq_dk.try_decaps(&ct_pq_e).unwrap().into_bytes();
    mix_key(&mut ck, &ss_pq_e);
    mix_hash(&mut h, enc_meta);

    // SplitTransport (5 x 32 = 160 B)
    let mut th = blake3::Hasher::new_keyed(&ck);
    th.update(b"morphpq.v1.transport");
    th.update(&h);
    let mut out0 = [0u8; 160];
    th.finalize_xof().fill(&mut out0);
    assert_eq!(&out0[0..32], &expected_epoch0.tx_c2s);
    assert_eq!(&out0[32..64], &expected_epoch0.tx_s2c);
    assert_eq!(&out0[96..128], expected_epoch0.sid_key());
    assert_eq!(&out0[128..160], &expected_epoch0.hp_key);

    let mut ratch0 = [0u8; 32];
    ratch0.copy_from_slice(&out0[64..96]);

    // Ratchet epoch 0 -> 1
    let mut rh = blake3::Hasher::new_keyed(&ratch0);
    rh.update(b"morphpq.v1.ratchet");
    rh.update(&0u64.to_le_bytes());
    let mut out1 = [0u8; 160];
    rh.finalize_xof().fill(&mut out1);
    let mut ratch1 = [0u8; 32];
    ratch1.copy_from_slice(&out1[0..32]);

    (ratch0, ratch1)
}

fn main() {
    let seed_x = [0x11u8; 32];
    let seed_d = [0x22u8; 32];
    let seed_z = [0x33u8; 32];
    let server_kp = StaticServerKeypair::from_seed(seed_x, seed_d, seed_z);
    let bundle = server_kp.public_bundle();
    let bundle_bytes = bundle.to_bytes();
    let psk = [0xAAu8; 32];

    let client_rng_label = b"morphpq-v1-test-vector-client";
    let server_rng_label = b"morphpq-v1-test-vector-server";
    let mut c_rng = DeterministicRng::new(client_rng_label);
    let mut s_rng = DeterministicRng::new(server_rng_label);
    let mut c_rng_mirror = c_rng.clone();

    let client_ts = 1_796_630_000u64;
    let auth = AuthPayload {
        auth_mode: AUTH_MODE_DIRECT_PSK,
        epoch_id: 0,
        client_ts,
        morph_caps: 0x0F,
        credential: [0u8; 64],
        client_sender_idx: [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
    };

    let (client_hs, ch_bytes) =
        ClientHandshake::initiate(&mut c_rng, bundle.clone(), auth, Some(&psk), None).unwrap();

    let s_meta = ServerMeta {
        server_session_id: [0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x08],
        assigned_tun_v4: [10, 66, 0, 2],
        assigned_tun_v6: [0xfd, 0x70, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
        keepalive_sec: 25,
        active_shell: 0,
        padding_profile: PaddingProfile::Balanced,
        rekey_mb: 512,
    };

    let (_rx_auth, sh_bytes, mut s_keys) = server_respond(
        &mut s_rng,
        &server_kp,
        &ch_bytes,
        s_meta,
        |a, h3| verify_direct_psk(&psk, a, h3),
    )
    .unwrap();

    let (_rx_meta, mut c_keys) = client_hs.finalize(&sh_bytes).unwrap();
    assert_eq!(c_keys.tx_c2s, s_keys.tx_c2s);
    assert_eq!(c_keys.tx_s2c, s_keys.tx_s2c);
    assert_eq!(c_keys.sid_key(), s_keys.sid_key());
    assert_eq!(c_keys.hp_key, s_keys.hp_key);

    let (ratch_key_0, ratch_key_1) = derive_ratch_keys_verified(
        &bundle,
        &ch_bytes,
        &sh_bytes,
        &mut c_rng_mirror,
        &c_keys,
    );

    let hid: [u8; 8] = ch_bytes[4..12].try_into().unwrap();
    let sid_epoch0 = c_keys.rotating_sid(0);
    let sample_ip = b"MorphPQ-Suite-1-Reference-IP-Packet";
    let wire_pkt = seal_transport_packet(
        &mut c_rng,
        &c_keys.tx_c2s,
        &c_keys.hp_key,
        &sid_epoch0,
        1,
        0,
        sample_ip,
        PaddingProfile::Gaming,
    )
    .unwrap();
    let (opened_ctr, opened_flags, opened_ip) =
        open_transport_packet(&c_keys.tx_c2s, &c_keys.hp_key, &sid_epoch0, &wire_pkt).unwrap();
    assert_eq!(opened_ctr, 1);
    assert_eq!(opened_flags, 0);
    assert_eq!(opened_ip, sample_ip);

    let tx_c2s_0 = c_keys.tx_c2s;
    let tx_s2c_0 = c_keys.tx_s2c;
    let sid_key_0 = *c_keys.sid_key();
    let hp_key_0 = c_keys.hp_key;

    c_keys.ratchet_forward();
    s_keys.ratchet_forward();
    assert_eq!(c_keys.tx_c2s, s_keys.tx_c2s);
    assert_eq!(c_keys.tx_s2c, s_keys.tx_s2c);
    assert_eq!(c_keys.sid_key(), s_keys.sid_key());
    assert_eq!(c_keys.hp_key, s_keys.hp_key);
    assert_eq!(c_keys.rotating_sid(0), s_keys.rotating_sid(0));

    // 3+2 application-layer handshake micro-fragmentation conformance vector
    let ch_frags =
        fragment_handshake(&bundle, WIRE_CLIENT_FRAG, &hid, &ch_bytes, CLIENT_FRAG_COUNT).unwrap();
    let sh_frags =
        fragment_handshake(&bundle, WIRE_SERVER_FRAG, &hid, &sh_bytes, SERVER_FRAG_COUNT).unwrap();
    let ch_wire_total: usize = ch_frags.iter().map(Vec::len).sum();
    let sh_wire_total: usize = sh_frags.iter().map(Vec::len).sum();
    let amp_ratio = (sh_wire_total as f64) / (ch_wire_total as f64);

    // Deterministic CookieReply (76 B) + mac2 conformance vector (matches morphpq-wire::cookie bit-for-bit)
    let obfs_key = [0x55u8; 32];
    let cookie_secret = [0x66u8; 32];
    let cookie_epoch = 1u64;
    let cookie_nonce = [0x42u8; 24];
    let triggering_mac1: [u8; 16] = ch_bytes[CLIENT_HELLO_LEN - 32..CLIENT_HELLO_LEN - 16]
        .try_into()
        .unwrap();
    // peer_addr = 198.51.100.42:54321 (IPv4 family tag 4u8 + octets + port_be)
    let mut chash = blake3::Hasher::new_keyed(&cookie_secret);
    chash.update(&[4u8, 198, 51, 100, 42]);
    chash.update(&54321u16.to_be_bytes());
    let mut cookie = [0u8; 16];
    cookie.copy_from_slice(&chash.finalize().as_bytes()[..16]);

    let cookie_enc_key = blake3::derive_key("morphpq.v1.cookie", &obfs_key);
    let mut cookie_hdr = [0u8; 12];
    cookie_hdr[0] = 0x03; // MSG_COOKIE_REPLY
    cookie_hdr[4..12].copy_from_slice(&hid);
    let mut cookie_aad = [0u8; 28];
    cookie_aad[..12].copy_from_slice(&cookie_hdr);
    cookie_aad[12..28].copy_from_slice(&triggering_mac1);
    let mut cookie_pt = [0u8; 24];
    cookie_pt[..16].copy_from_slice(&cookie);
    cookie_pt[16..24].copy_from_slice(&cookie_epoch.to_le_bytes());
    let cookie_ct = XChaCha20Poly1305::new((&cookie_enc_key).into())
        .encrypt(
            XNonce::from_slice(&cookie_nonce),
            Payload {
                msg: &cookie_pt,
                aad: &cookie_aad,
            },
        )
        .unwrap();
    let mut cookie_reply = Vec::with_capacity(76);
    cookie_reply.extend_from_slice(&cookie_hdr);
    cookie_reply.extend_from_slice(&cookie_nonce);
    cookie_reply.extend_from_slice(&cookie_ct);
    assert_eq!(cookie_reply.len(), 76);

    let mac2_key = blake3::derive_key("morphpq.v1.mac2", &cookie);
    let mac2_digest = blake3::keyed_hash(&mac2_key, &ch_bytes[..CLIENT_HELLO_LEN - 16]);
    let mut mac2 = [0u8; 16];
    mac2.copy_from_slice(&mac2_digest.as_bytes()[..16]);

    // Deterministic Blind-Schnorr Ristretto255 conformance vector (cross-verified by morphpq-auth & morphpq-site)
    let blind_epoch_id = 20_794u32;
    let blind_issuer_seed_hex =
        "7777777777777777777777777777777777777777777777777777777777777777";
    let blind_issuer_pk_hex =
        "62fa8813a0f4499014f2d68a19179dfb88a0914b84bc44086b9abbd06ddd3d59";
    let blind_token_hex = "3c07f405cf500b1fd4d8c437444560af4fe95f2dbb353050ebbeb7de3abb4e6d857b4cacd00f05c96a829feab9fb3ba8865f01a9cae40172a88145d033501c08";

    // Deterministic Direct-PSK-Mutual (0x03) + strict single-shell (Shell 1 = 0x12) binding vector
    let mut c_rng_s1 = DeterministicRng::new(b"morphpq-v1-test-vector-psk-mutual-shell1-client");
    let mut s_rng_s1 = DeterministicRng::new(b"morphpq-v1-test-vector-psk-mutual-shell1-server");
    let shell1_caps =
        AuthPayload::encode_morph_caps_for_shell(1, PaddingProfile::Balanced).unwrap();
    assert_eq!(shell1_caps, 0x12);
    let auth_s1 = AuthPayload {
        auth_mode: AUTH_MODE_DIRECT_PSK_MUTUAL,
        epoch_id: 0,
        client_ts,
        morph_caps: shell1_caps,
        credential: [0u8; 64],
        client_sender_idx: [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80],
    };
    let (chs_s1, ch_s1) =
        ClientHandshake::initiate(&mut c_rng_s1, bundle.clone(), auth_s1, Some(&psk), None)
            .unwrap();
    let (_rx_a_s1, _rx_m_s1, sh_s1, s_keys_s1) =
        server_respond_with_psk(&mut s_rng_s1, &server_kp, &ch_s1, Some(&psk), |a, h3| {
            let prof = a.validate_for_shell(1)?;
            verify_direct_psk(&psk, a, h3)?;
            Ok(ServerMeta {
                server_session_id: [0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x08],
                assigned_tun_v4: [10, 66, 0, 2],
                assigned_tun_v6: [0xfd, 0x70, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
                keepalive_sec: 25,
                active_shell: 1,
                padding_profile: prof,
                rekey_mb: 512,
            })
        })
        .unwrap();
    let (_c_m_s1, c_keys_s1) = chs_s1.finalize_for_shell(&sh_s1, 1).unwrap();
    assert_eq!(c_keys_s1.tx_c2s, s_keys_s1.tx_c2s);
    assert_eq!(c_keys_s1.tx_s2c, s_keys_s1.tx_s2c);

    let probe_sid = c_keys_s1.rotating_sid(0);
    let probe_token = [0xCA, 0xFE, 0xBA, 0xBE, 0x01, 0x02, 0x03, 0x04];
    let probe_pkt = seal_path_challenge_probe(
        &c_keys_s1.tx_c2s,
        &c_keys_s1.hp_key,
        &probe_sid,
        1,
        0,
        &probe_token,
    )
    .unwrap();
    assert_eq!(probe_pkt.len(), MTU_SAFE_PAD_CEILING + TRANSPORT_OVERHEAD);

    let json = format!(
        r#"{{
  "protocol_id": "{}",
  "spec_version": "1.0",
  "suite": "MorphPQ-Suite-1 (X25519 + ML-KEM-1024 + XChaCha20-Poly1305 + BLAKE3)",
  "server_seed_x_hex": "{}",
  "server_seed_d_hex": "{}",
  "server_seed_z_hex": "{}",
  "psk_hex": "{}",
  "client_ts": {},
  "client_rng_label": "morphpq-v1-test-vector-client",
  "client_rng_seed_hex": "{}",
  "server_rng_label": "morphpq-v1-test-vector-server",
  "server_rng_seed_hex": "{}",
  "server_x25519_pk_hex": "{}",
  "server_mlkem1024_pk_blake3_hex": "{}",
  "server_bundle_len": {},
  "server_bundle_blake3_hex": "{}",
  "server_bundle_hex": "{}",
  "handshake_id_hex": "{}",
  "client_hello_len": {},
  "client_hello_blake3_hex": "{}",
  "client_hello_head_hex": "{}",
  "client_hello_tail_hex": "{}",
  "server_hello_len": {},
  "server_hello_blake3_hex": "{}",
  "server_hello_head_hex": "{}",
  "server_hello_tail_hex": "{}",
  "epoch0_tx_c2s_hex": "{}",
  "epoch0_tx_s2c_hex": "{}",
  "epoch0_ratch_key_hex": "{}",
  "epoch0_sid_key_hex": "{}",
  "epoch0_hp_key_hex": "{}",
  "epoch0_rotating_sid_hex": "{}",
  "epoch1_ratcheted_tx_c2s_hex": "{}",
  "epoch1_ratcheted_tx_s2c_hex": "{}",
  "epoch1_ratcheted_ratch_key_hex": "{}",
  "epoch1_ratcheted_sid_key_hex": "{}",
  "epoch1_ratcheted_hp_key_hex": "{}",
  "epoch1_ratcheted_rotating_sid_hex": "{}",
  "sample_gaming_counter": 1,
  "sample_gaming_plaintext_utf8": "MorphPQ-Suite-1-Reference-IP-Packet",
  "sample_gaming_masked_counter_hex": "{}",
  "sample_gaming_packet_hex": "{}",
  "fragmentation_3_plus_2": {{
    "fmask_hex": "{}",
    "client_frag_count": {},
    "client_frag_wire_lens": [{}, {}, {}],
    "client_frag_blake3_hex": [
      "{}",
      "{}",
      "{}"
    ],
    "server_frag_count": {},
    "server_frag_wire_lens": [{}, {}],
    "server_frag_blake3_hex": [
      "{}",
      "{}"
    ],
    "amplification_ratio": {:.4}
  }},
  "cookie_reply": {{
    "obfs_key_hex": "{}",
    "peer_addr": "198.51.100.42:54321",
    "cookie_secret_hex": "{}",
    "cookie_epoch": {},
    "cookie_nonce_hex": "{}",
    "triggering_mac1_hex": "{}",
    "cookie_hex": "{}",
    "cookie_reply_len": {},
    "cookie_reply_hex": "{}",
    "client_hello_mac2_hex": "{}"
  }},
  "blind_schnorr_vector": {{
    "epoch_id": {},
    "issuer_seed_hex": "{}",
    "issuer_rng_label": "morphpq-v1-test-vector-blind-issuer",
    "client_rng_label": "morphpq-v1-test-vector-blind-client",
    "issuer_pk_hex": "{}",
    "token_len": 64,
    "token_hex": "{}"
  }},
  "direct_psk_mutual_shell_bound_vector": {{
    "auth_mode": 3,
    "bound_shell_id": 1,
    "morph_caps_hex": "12",
    "client_rng_label": "morphpq-v1-test-vector-psk-mutual-shell1-client",
    "server_rng_label": "morphpq-v1-test-vector-psk-mutual-shell1-server",
    "client_hello_blake3_hex": "{}",
    "server_hello_blake3_hex": "{}",
    "epoch0_tx_c2s_hex": "{}",
    "epoch0_tx_s2c_hex": "{}"
  }},
  "node_bound_sharded_blind_schnorr_vector": {{
    "auth_mode": 4,
    "base_epoch_id": 20794,
    "shard_id": 7,
    "encoded_epoch_id": 469782842,
    "bound_shell_id": 2,
    "morph_caps_hex": "24",
    "issuer_seed_hex": "7777777777777777777777777777777777777777777777777777777777777777",
    "issuer_rng_label": "morphpq-v1-test-vector-bound-shard7-issuer",
    "client_rng_label": "morphpq-v1-test-vector-bound-shard7-client",
    "target_server_bundle_blake3_hex": "{}",
    "shard7_issuer_pk_hex": "70df595baee4e7b90d0bda3380a6202230068ae951282011d6b75bb9a5fc7a6b",
    "token_len": 64,
    "token_hex": "f09b192e7001b039701ffe95f39875cb5a2d9065d97d175eddf5135eac31427090c991632278fd2fda67ab9af18d2abc3139a414dbdfe02a3b24a525c998100a"
  }},
  "path_challenge_pmtu_probe_vector": {{
    "counter": 1,
    "path_token_hex": "cafebabe01020304",
    "inner_padded_len": 1180,
    "wire_frame_len": {},
    "wire_frame_blake3_hex": "{}"
  }},
  "shell1_rfc9001_initial_vector": {{
    "quic_v1_initial_salt_hex": "38762cf7f55934b34d179ae6a4c80cadccbb7f0a",
    "client_dcid_hex": "a1a2a3a4a5a6a7a8",
    "client_initial_key_hex": "1527336b3d8decd37061add08f6ff8e0",
    "client_initial_iv_hex": "5fae43759188910edc586121",
    "client_initial_hp_hex": "bbfbd879956867d5e644b1f25aea152f",
    "server_initial_key_hex": "ed96a37cca10be6124e4eb3ee277b623",
    "server_initial_iv_hex": "fbb923b5f040aa78502a363f",
    "server_initial_hp_hex": "f4652dfab50b1cacd46462c77325ab3d"
  }},
  "shell2_x25519mlkem768_transcript_vector": {{
    "key_share_group_hex": "11ec",
    "client_share_len": 1216,
    "server_share_len": 1120,
    "sni": "cdn.cloudflare.net",
    "client_rng_label": "morphpq-v1-test-vector-shell2-client",
    "server_rng_label": "morphpq-v1-test-vector-shell2-server",
    "ja4_fingerprint": "t13d1516h2_8daaf6152771_e61dd635b2ab",
    "client_hello_blake3_hex": "047419acb0b5fd6d6cf423d4c12db814870ebbb5382082374c7b4919cb4a1bbf",
    "outer_transcript_hash_hex": "b1d602d5b76c2580b97cd6e53383d560d8644abedafa99206b2262da9c12df36",
    "sample_mlkem768_ss_hex": "4141414141414141414141414141414141414141414141414141414141414141",
    "sample_x25519_ss_hex": "4242424242424242424242424242424242424242424242424242424242424242",
    "s2c_flight_key_hex": "0276c9c443634fbd134a5817c9ffe55b393ff3639d1606ac89cd49912a18a2f6",
    "s2c_flight_nonce_hex": "2274a5afcce7d1ae67c222a5d96329667cb69e964a15d536",
    "c2s_finished_key_hex": "73b5614ec7cb36992fcfa12b095b7fac3490fdb937f98977b96ba9ee24d127dd",
    "c2s_finished_nonce_hex": "805c8a0c50e6b6f8f87f776d83e1cfac45f77f4f41a3ea96"
  }},
  "negative_tamper_rules": [
    "Mutating any byte in ClientHello[0..4] or ServerHello[0..4] MUST fail transcript authentication (SilentDrop).",
    "Supplying an all-zero or small-order X25519 public key MUST be rejected by was_contributory() (SilentDrop).",
    "Mutating any bit in ClientHello mac1 or fragment frag_mac MUST trigger zero-alloc SilentDrop.",
    "Mutating any bit in transport rotating_sid [0..8], hp_key-masked counter [8..16], ciphertext, or poly1305_tag MUST return SilentDrop.",
    "Decrypting sample_gaming_packet_hex with any wrong hp_key MUST unmask the wrong counter and fail Poly1305 AEAD verification.",
    "Replaying a previously accepted transport counter within or behind the 2048-bit ReplayWindow MUST return ReplayDetected.",
    "Mutating any bit in cookie_reply_hex or decrypting under a mismatched obfs_key / triggering_mac1 MUST return SilentDrop.",
    "Mutating any bit in blind_schnorr_vector.token_hex, supplying non-canonical scalar s' >= l, or verifying under a different epoch_id MUST fail.",
    "Relaying a single-shell bound ClientHello (morph_caps = 1 << s) onto any other wire shell s' != s MUST return AuthRejected BEFORE spending any Blind-Schnorr token.",
    "Supplying a ServerHello whose encrypted ServerMeta.active_shell differs from the client's transport shell MUST return SilentDrop via try_finalize_for_shell.",
    "Downgrading Shell 2 ClientHello or ServerHello from hybrid 0x11EC (X25519MLKEM768) to classical 0x001D or mutating any outer ServerHello / Client Finished transcript byte MUST return SilentDrop."
  ]
}}
"#,
        std::str::from_utf8(PROTOCOL_ID).unwrap(),
        to_hex(&seed_x),
        to_hex(&seed_d),
        to_hex(&seed_z),
        to_hex(&psk),
        client_ts,
        to_hex(blake3::hash(client_rng_label).as_bytes()),
        to_hex(blake3::hash(server_rng_label).as_bytes()),
        to_hex(&bundle.x25519_pk),
        to_hex(blake3::hash(&bundle.mlkem_pk).as_bytes()),
        bundle_bytes.len(),
        to_hex(blake3::hash(&bundle_bytes).as_bytes()),
        to_hex(&bundle_bytes),
        to_hex(&hid),
        ch_bytes.len(),
        to_hex(blake3::hash(&ch_bytes).as_bytes()),
        to_hex(&ch_bytes[..64]),
        to_hex(&ch_bytes[ch_bytes.len() - 32..]),
        sh_bytes.len(),
        to_hex(blake3::hash(&sh_bytes).as_bytes()),
        to_hex(&sh_bytes[..64]),
        to_hex(&sh_bytes[sh_bytes.len() - 16..]),
        to_hex(&tx_c2s_0),
        to_hex(&tx_s2c_0),
        to_hex(&ratch_key_0),
        to_hex(&sid_key_0),
        to_hex(&hp_key_0),
        to_hex(&sid_epoch0),
        to_hex(&c_keys.tx_c2s),
        to_hex(&c_keys.tx_s2c),
        to_hex(&ratch_key_1),
        to_hex(c_keys.sid_key()),
        to_hex(&c_keys.hp_key),
        to_hex(&c_keys.rotating_sid(0)),
        to_hex(&wire_pkt[8..16]),
        to_hex(&wire_pkt),
        to_hex(&bundle.fmask()),
        ch_frags.len(),
        ch_frags[0].len(),
        ch_frags[1].len(),
        ch_frags[2].len(),
        to_hex(blake3::hash(&ch_frags[0]).as_bytes()),
        to_hex(blake3::hash(&ch_frags[1]).as_bytes()),
        to_hex(blake3::hash(&ch_frags[2]).as_bytes()),
        sh_frags.len(),
        sh_frags[0].len(),
        sh_frags[1].len(),
        to_hex(blake3::hash(&sh_frags[0]).as_bytes()),
        to_hex(blake3::hash(&sh_frags[1]).as_bytes()),
        amp_ratio,
        to_hex(&obfs_key),
        to_hex(&cookie_secret),
        cookie_epoch,
        to_hex(&cookie_nonce),
        to_hex(&triggering_mac1),
        to_hex(&cookie),
        cookie_reply.len(),
        to_hex(&cookie_reply),
        to_hex(&mac2),
        blind_epoch_id,
        blind_issuer_seed_hex,
        blind_issuer_pk_hex,
        blind_token_hex,
        to_hex(blake3::hash(&ch_s1).as_bytes()),
        to_hex(blake3::hash(&sh_s1).as_bytes()),
        to_hex(&c_keys_s1.tx_c2s),
        to_hex(&c_keys_s1.tx_s2c),
        to_hex(&bundle.blake3_digest()),
        probe_pkt.len(),
        to_hex(blake3::hash(&probe_pkt).as_bytes()),
    );
    print!("{}", json);
}
