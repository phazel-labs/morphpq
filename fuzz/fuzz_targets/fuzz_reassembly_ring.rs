#![no_main]

use libfuzzer_sys::fuzz_target;
use morphpq_core::{
    fragment_handshake, ServerPublicBundle, StaticServerKeypair, CLIENT_FRAG_COUNT,
    CLIENT_HELLO_LEN, MLKEM1024_PK_LEN, SERVER_FRAG_COUNT, SERVER_HELLO_LEN, WIRE_CLIENT_FRAG,
    WIRE_SERVER_FRAG, X25519_KEY_LEN,
};
use morphpq_wire::{ReassemblyRing, DEFAULT_TTL};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

fn test_bundle() -> &'static ServerPublicBundle {
    static BUNDLE: OnceLock<ServerPublicBundle> = OnceLock::new();
    BUNDLE.get_or_init(|| {
        // Deterministic valid server public bundle for fuzzing.
        let mut seed_rng = DeterministicRng(0xA1B2_C3D4_E5F6_0718);
        let kp = StaticServerKeypair::generate(&mut seed_rng).expect("keygen");
        let bundle = kp.public_bundle();
        debug_assert_eq!(bundle.to_bytes().len(), X25519_KEY_LEN + MLKEM1024_PK_LEN);
        bundle
    })
}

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

fuzz_target!(|data: &[u8]| {
    let bundle = test_bundle();
    let max_slots = 16usize;
    let max_per_subnet = 4usize;
    let max_ram = 64 * 1024usize;
    let mut ring = ReassemblyRing::with_config(bundle, max_slots, max_ram, DEFAULT_TTL, None)
        .with_per_subnet_limit(max_per_subnet);
    let base = Instant::now();

    // 1. Direct zero-alloc verification on entire raw buffer.
    let _ = ring.verify_fragment_zero_alloc(data);
    let _ = ring.insert_at(data, base);

    // 2. Raw multi-frame length-prefixed stream.
    let mut cursor = data;
    let mut tick_ms = 0u64;
    while cursor.len() >= 3 {
        let step_ms = cursor[0] as u64 * 15;
        let len = u16::from_le_bytes([cursor[1], cursor[2]]) as usize;
        cursor = &cursor[3..];
        let take = len.min(cursor.len());
        let frame = &cursor[..take];
        cursor = &cursor[take..];

        tick_ms = tick_ms.saturating_add(step_ms);
        let now = base + Duration::from_millis(tick_ms);
        let _ = ring.insert_at(frame, now);
        assert!(ring.active_slots() <= max_slots);
        assert!(ring.buffered_payload_bytes() <= max_ram);
    }

    // 3. Structure-aware valid fmask + frag_mac stream across IPv4 /24 & IPv6 /48 subnets,
    //    conflicting frag_idx, fair per-subnet eviction, and TTL expiry.
    let mut sring = ReassemblyRing::with_config(bundle, max_slots, max_ram, DEFAULT_TTL, None)
        .with_per_subnet_limit(max_per_subnet);
    let mut scursor = data;
    let mut stick_ms = 0u64;
    let mut payload_ch = vec![0x41u8; CLIENT_HELLO_LEN];
    let mut payload_sh = vec![0x42u8; SERVER_HELLO_LEN];
    while scursor.len() >= 14 {
        let flags = scursor[0];
        let step_ms = (scursor[1] as u64) * 25;
        let subnet_a = scursor[2];
        let subnet_b = scursor[3];
        let host = scursor[4];
        let fill_byte = scursor[5];
        let mut hid = [0u8; 8];
        hid.copy_from_slice(&scursor[6..14]);
        scursor = &scursor[14..];

        let peer_ip = if (flags & 0x01) == 0 {
            IpAddr::V4(Ipv4Addr::new(198, 51, subnet_a % 8, host))
        } else {
            let seg = u16::from_be_bytes([subnet_a % 4, subnet_b % 4]);
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, seg, 0, 0, 0, 0, host as u16))
        };

        let (wire_type, frag_count, payload) = if (flags & 0x02) == 0 {
            payload_ch[0] = fill_byte;
            payload_ch[CLIENT_HELLO_LEN - 1] = fill_byte ^ 0xFF;
            (WIRE_CLIENT_FRAG, CLIENT_FRAG_COUNT, payload_ch.as_slice())
        } else {
            payload_sh[0] = fill_byte;
            payload_sh[SERVER_HELLO_LEN - 1] = fill_byte ^ 0xFF;
            (WIRE_SERVER_FRAG, SERVER_FRAG_COUNT, payload_sh.as_slice())
        };

        if let Ok(frags) = fragment_handshake(bundle, wire_type, &hid, payload, frag_count) {
            let pick = ((flags >> 2) as usize) % frags.len();
            let mut frame = frags[pick].clone();
            // Optionally corrupt a single byte on 1/8 of structured frames to hit reject paths too.
            if (flags & 0xE0) == 0xE0 && !frame.is_empty() {
                let idx = (host as usize) % frame.len();
                frame[idx] ^= 0x01;
            }
            stick_ms = stick_ms.saturating_add(step_ms);
            let now = base + Duration::from_millis(stick_ms);
            let _ = sring.insert_from_peer_at(peer_ip, &frame, now);
            assert!(sring.active_slots() <= max_slots);
            assert!(sring.subnet_active_slots(peer_ip) <= max_per_subnet);
            assert!(sring.buffered_payload_bytes() <= max_ram);
        }
    }
});
