# MorphPQ Continuous Parser Fuzzing (`cargo-fuzz` + Deterministic CI Suite)

MorphPQ ships **two complementary fuzzing layers** covering every untrusted network parser:

1. **Deterministic Cross-Platform Adversarial Suite (`cargo test -p morphpq-wire --test fuzz_adversarial`):**
   - Runs automatically on **Windows, Linux, and macOS** in GitHub Actions with **zero extra crates** (`#![forbid(unsafe_code)]`).
   - Executes **25,000+ deterministic mutated, truncated, bit-flipped, out-of-order, smuggling, and memory-flooding inputs** against `ReassemblyRing`, `QuicV1Mask` (Shell 1), `Tls13KnockVerifier` + `decode_tls_app_data` (Shell 2), HTTP Upgrade + RFC 6455 WebSocket (Shell 3), `CookieReply`, `AuthPayload`, `Blind-Schnorr`, `open_transport_packet`, and `ReplayWindow`.

2. **Coverage-Guided `cargo-fuzz` / libFuzzer Targets (`morphpq/fuzz/fuzz_targets/`):**
   - Ready for continuous nightly Linux / OSS-Fuzz execution:
     - `fuzz_reassembly_ring`: `ReassemblyRing::verify_fragment_zero_alloc` + bounded-RAM multi-frame `insert_at` + TTL invariants.
     - `fuzz_shell1_quic`: `QuicV1Mask::unwrap`, `peek_dcid`, and `wrap` round-trip.
     - `fuzz_shell2_tls13`: `Tls13KnockVerifier::verify_client_hello_at`, `decode_tls_app_data`, and SNI validation.
     - `fuzz_shell3_wss`: `parse_http_upgrade_request`, `verify_http_upgrade_response`, `decode_ws_binary_frame`, and `encode_ws_binary_frame`.
     - `fuzz_core_and_auth`: `AuthPayload`, `ServerMeta`, `ServerPublicBundle`, `parse_handshake_fragment`, `open_transport_packet`, `decrypt_cookie_reply`, `verify_blind_token`, `EpochVerifier`, `PaddingProfile`, and `ReplayWindow`.

## Running `cargo-fuzz` (Linux / macOS + Rust nightly)

```bash
cargo install cargo-fuzz
cd morphpq
cargo +nightly fuzz run fuzz_reassembly_ring -- -max_total_time=120
cargo +nightly fuzz run fuzz_shell1_quic -- -max_total_time=120
cargo +nightly fuzz run fuzz_shell2_tls13 -- -max_total_time=120
cargo +nightly fuzz run fuzz_shell3_wss -- -max_total_time=120
cargo +nightly fuzz run fuzz_core_and_auth -- -max_total_time=120
```
