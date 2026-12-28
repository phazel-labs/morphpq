#![no_main]

use libfuzzer_sys::fuzz_target;
use morphpq_wire::{
    decode_ws_binary_frame, encode_ws_binary_frame, parse_http_upgrade_request,
    verify_http_upgrade_response, WssEndpointTarget, MAX_WS_CONTROL_PAYLOAD_LEN, MAX_WS_FRAME_LEN,
};

fuzz_target!(|data: &[u8]| {
    // 1. Untrusted HTTP Upgrade, WSS endpoint parser, and raw RFC 6455 frame decoders.
    let _ = parse_http_upgrade_request(data);
    let _ = verify_http_upgrade_response(data, "dGhlIHNhbXBsZSBub25jZQ==");
    let _ = decode_ws_binary_frame(data, true);
    let _ = decode_ws_binary_frame(data, false);
    if let Ok(endpoint) = core::str::from_utf8(data) {
        let _ = WssEndpointTarget::parse(endpoint, None, "/ws");
    }

    // 2. Structure-aware RFC 6455 adversarial frames: fragmented (FIN=0), PING (0x89),
    //    CLOSE (0x88), and >125 B control frame rejections.
    if !data.is_empty() {
        let payload_len = data.len().min(200);
        let body = &data[..payload_len];

        // Fragmented binary frame (FIN=0, opcode=0x02) MUST be rejected.
        let mut frag = vec![0x02u8, (payload_len.min(125)) as u8];
        frag.extend_from_slice(&body[..payload_len.min(125)]);
        assert!(decode_ws_binary_frame(&frag, false).is_err());

        // Control frames (PING 0x89, CLOSE 0x88) MUST NOT pass decode_ws_binary_frame,
        // and >125 B control frames MUST be rejected cleanly.
        for opcode in [0x88u8, 0x89u8, 0x8Au8] {
            let mut ctrl = vec![opcode, 126, 0x00, (MAX_WS_CONTROL_PAYLOAD_LEN + 1) as u8];
            ctrl.resize(4 + MAX_WS_CONTROL_PAYLOAD_LEN + 1, data[0]);
            assert!(decode_ws_binary_frame(&ctrl, false).is_err());
        }
    }

    // 3. Valid masked & unmasked binary frame roundtrip.
    if data.len() <= MAX_WS_FRAME_LEN {
        let mask = [0x37, 0xFA, 0x21, 0x3D];
        if let Ok(encoded) = encode_ws_binary_frame(data, Some(mask)) {
            let (decoded, consumed) =
                decode_ws_binary_frame(&encoded, true).expect("valid masked WS frame must decode");
            assert_eq!(decoded.as_slice(), data);
            assert_eq!(consumed, encoded.len());
        }
    }
});
