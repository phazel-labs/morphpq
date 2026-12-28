#![no_main]

use libfuzzer_sys::fuzz_target;
use morphpq_core::{
    fragment_handshake, ServerPublicBundle, StaticServerKeypair, CLIENT_FRAG_COUNT,
    CLIENT_HELLO_LEN, WIRE_CLIENT_FRAG,
};
use morphpq_wire::{
    decrypt_rfc9001_0rtt_with_obfs, decrypt_rfc9001_initial, ObfsKey, QuicV1Mask, COOKIE_REPLY_LEN,
    MSG_COOKIE_REPLY, QUIC_CLIENT_FLIGHT_DATAGRAMS, QUIC_HANDSHAKE_MTU_CEILING,
    QUIC_RETRY_COOKIE_DATAGRAM_LEN,
};
use std::sync::OnceLock;

struct DeterministicRng(u64);

impl rand_core::RngCore for DeterministicRng {
    fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl rand_core::CryptoRng for DeterministicRng {}

fn test_bundle() -> &'static ServerPublicBundle {
    static BUNDLE: OnceLock<ServerPublicBundle> = OnceLock::new();
    BUNDLE.get_or_init(|| {
        let mut rng = DeterministicRng(0x1122_3344_5566_7788);
        StaticServerKeypair::generate(&mut rng)
            .expect("keygen")
            .public_bundle()
    })
}

fuzz_target!(|data: &[u8]| {
    let bundle = test_bundle();
    let obfs_key = if data.len() >= 32 {
        let mut k = [0u8; 32];
        k.copy_from_slice(&data[..32]);
        ObfsKey::from_bytes(k)
    } else {
        ObfsKey::from_bundle_fallback(bundle)
    };
    let client_mask = QuicV1Mask::with_obfs_key(bundle, &obfs_key);
    let server_mask = QuicV1Mask::with_obfs_key(bundle, &obfs_key);

    // 1. Untrusted raw unwrap (server & client), DCID/SCID peek, Initial & 0-RTT decrypters.
    let _ = QuicV1Mask::peek_dcid(data);
    let _ = QuicV1Mask::peek_scid(data);
    let _ = server_mask.unwrap(data);
    let _ = client_mask.unwrap_client(data);
    if data.len() >= 14 {
        let dcid_arr: [u8; 8] = data[6..14].try_into().unwrap();
        let _ = decrypt_rfc9001_initial(data, &dcid_arr, data[0] & 1 == 0);
        let _ = decrypt_rfc9001_0rtt_with_obfs(data, &obfs_key, &dcid_arr);
    }

    // 2. Structure-aware 1-RTT Short-Header (`0x40`) roundtrip + bit-flip rejection
    //    (skipping accidental handshake/cookie magic headers).
    if !data.is_empty()
        && data.len() <= 1_178
        && data[0] != WIRE_CLIENT_FRAG
        && !(data.len() == COOKIE_REPLY_LEN && data[0] == MSG_COOKIE_REPLY)
    {
        if let Ok(wrapped) = client_mask.wrap(data) {
            let (dcid, unwrapped) = server_mask
                .unwrap(&wrapped)
                .expect("valid Short-Header wrap must unwrap");
            assert_eq!(unwrapped.as_slice(), data);
            assert_eq!(QuicV1Mask::peek_dcid(&wrapped), Some(dcid));

            let mut tampered = wrapped;
            let idx = (data[0] as usize) % tampered.len();
            tampered[idx] ^= 0x01;
            assert!(server_mask.unwrap(&tampered).is_err());
        }
    }

    // 3. Structure-aware v3.3 5-datagram ClientHello flight (`2x Initial 0xC0 + 3x 0-RTT 0xD0`)
    //    + `InitialGateSketch` + `115 B` RFC 9000/9001 `QUIC Retry (0xF0)` CookieReply roundtrip.
    if data.len() >= 9 {
        let hid: [u8; 8] = data[..8].try_into().unwrap();
        let ch = vec![data[8]; CLIENT_HELLO_LEN];
        if let Ok(frags) =
            fragment_handshake(bundle, WIRE_CLIENT_FRAG, &hid, &ch, CLIENT_FRAG_COUNT)
        {
            let flight = client_mask
                .wrap_client_flight(&frags)
                .expect("5-datagram client flight");
            assert_eq!(flight.len(), QUIC_CLIENT_FLIGHT_DATAGRAMS);

            let expected_dcid = QuicV1Mask::peek_dcid(&flight[0]).expect("flight[0] DCID");
            for (idx, pkt) in flight.iter().enumerate() {
                assert!((1_200..=QUIC_HANDSHAKE_MTU_CEILING).contains(&pkt.len()));
                assert_eq!(QuicV1Mask::peek_dcid(pkt), Some(expected_dcid));
                if idx < 2 {
                    assert!(decrypt_rfc9001_initial(pkt, &expected_dcid, true).is_ok());
                    let (d, absorbed) = server_mask.unwrap(pkt).expect("absorb Initial cover");
                    assert_eq!(d, expected_dcid);
                    assert!(absorbed.is_empty());
                } else {
                    assert!(
                        decrypt_rfc9001_0rtt_with_obfs(pkt, &obfs_key, &expected_dcid).is_ok()
                    );
                    let (d, out) = server_mask.unwrap(pkt).expect("unwrap 0-RTT frag");
                    assert_eq!(d, expected_dcid);
                    assert_eq!(out.as_slice(), frags[idx - 2].as_slice());
                }
            }
            assert!(server_mask.initial_gate().is_complete(&expected_dcid));

            // 76 B CookieReply -> 115 B RFC 9000/9001 QUIC Retry (0xF0) roundtrip.
            let mut cookie_frame = [data[8]; COOKIE_REPLY_LEN];
            cookie_frame[0] = MSG_COOKIE_REPLY;
            cookie_frame[1..4].copy_from_slice(&[0, 0, 0]);
            cookie_frame[4..12].copy_from_slice(&hid);
            let retry_wire = server_mask.wrap(&cookie_frame).expect("wrap Retry cookie");
            assert_eq!(retry_wire.len(), QUIC_RETRY_COOKIE_DATAGRAM_LEN);
            assert_eq!(retry_wire[0] & 0xF0, 0xF0);
            let (_r_dcid, unwrapped_cookie) = client_mask
                .unwrap_client(&retry_wire)
                .expect("unwrap Retry cookie");
            assert_eq!(unwrapped_cookie.as_slice(), &cookie_frame);
        }
    }
});
