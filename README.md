# MorphPQ Protocol

**Post-Quantum (`ML-KEM-1024 + X25519`), Polymorphic, Unlinkable VPN Protocol — Zero RSA in Core Crypto, Zero Cipher Negotiation.**

> **Status (`v1.0.0-rc.1` Release Candidate):** Completed multi-wave internal adversarial hardening (`Faz A..V`, `Faz P0`, `Faz P1 M-01..M-21`) and `38/38` machine-checked ProVerif 2.05 proofs. **An independent third-party cryptographic audit has NOT yet been performed** and is scheduled prior to `v1.0.0` General Availability and final wire-format freeze. See [SECURITY.md](SECURITY.md).  
> *Created and maintained by **Phazel Labs** · Official Website & Docs: **[morphpq.org](https://morphpq.org)** · **[Whitepaper](WHITEPAPER.md)**.*

## Why MorphPQ (v3.0 Sovereign Architecture)?
Existing VPN protocols leave critical gaps in the post-quantum, AI traffic-analysis, and stateful DPI era:
- **Zero RSA in Core Crypto, Zero-Alloc `PacketArena` & Fork-Evident `M-of-N` PQ Witnesses (`MorphPQ-Suite-1`):** Fixed NIST Category 5 hybrid cryptography (`X25519 + ML-KEM-1024`, `XChaCha20-Poly1305`, `BLAKE3`, `zeroize`) with **0% RSA** in core protocol cryptography and zero per-packet heap allocations (`#![no_std]` `PacketArena<SLOTS>` + in-place AEAD). Out-of-process `witness-node` microservices enforce **Fork-Evident `M-of-N` (`1..=16`) PQ Directory Transparency** (`prev_directory_blake3_hex`, `DirectoryEquivocationProof`, and `morphpq-chain` BLAKE3 `MerkleBatch` node root).
- **True Post-Quantum Forward Secrecy (`True PQ-FS`) + Zero-Loss `In-Band PQ-PCS` (`0x80`):** Static and fresh ephemeral `ML-KEM-1024` exchanges complete in **1-RTT** (`2-RTT` with stateless `--require-cookie` DoS challenge) via `28 B` Encrypt-then-MAC `3+2` micro-fragmentation (`<= 1,134 B`, zero IP fragmentation, `0.512x` wire anti-amplification). Live sessions periodically heal against transient RAM compromise via zero-loss in-band `X25519 + ML-KEM-1024` rekeying (`FRAME_FLAG_PQ_REKEY = 0x80`).
- **Bidirectional Application Morphology Synthesis (`0x40` `BurstShaper`):** `#![no_std]` zero-float BLAKE3-PRNG shaper synthesizes bidirectional uplink/downlink `InteractiveRtc`, `Http3AdaptiveStream`, and `IsochronousCells` morphologies across UDP, TCP Shell 2, and WSS Shell 3.
- **Protocol-Native Zero-Trust Multi-Hop (`MorphPQ-Relay` / `"MPR1"` & `"MPR2"` `0x04`):** Double-encapsulated `Client -> Entry -> Exit` hybrid PQ routing via explicit `FRAME_FLAG_RELAY (0x04)`, `64`-shard `RelaySessionManager`, inner TCP `SYN`/`SYN-ACK` MSS clamping + synthetic `ICMPv4/v6 Packet-Too-Big`, and `MPR2` `1,180 B` `4 ms` isochronous departure pacing + `RELAY_CELL_FLAG_COVER (0x01)` cover cells.
- **`FPS20` `ROS`-Immune Anonymous Authorization (`Ristretto255`):** EUROCRYPT 2020 Clause Blind-Schnorr (`1-of-2` cut-and-choose) eliminates Wagner/Benhamouda concurrent `ROS` forgeries across `512+` simultaneous open sessions while producing wire-identical `64 B` tokens verified offline by zero-secret-key edge nodes.
- **Active-Probe-Immune Wire Shells (`wire-morph`, `v1.0.0-rc.1`):** 5 live wire shells (`Shell 0` Raw UDP, `Shell 1` Stateful RFC 9000/9001/9221 QUIC v1 `2x Initial 0xC0 + 3x 0-RTT 0xD0 -> 115B Retry 0xF0 -> Legal ServerHello + 0xE0 Handshake -> 0x40 1-RTT` gated by `16 KiB` `InitialGateSketch`, `Shell 2` Live `JA4S`/`HRR`-calibrated Chrome 133+ `0x11EC` + Split-SNI RFC 9180/9849 HPKE `ClientECH` + outer AEAD + 1-strike `24 B` Fatal Alert / Decoy TCP 443, `Shell 3` RFC 6455 WSS/CDN with browser-parity TLS 1.3 default and optional `--strict-zero-rsa-tls`, and `Shell 4` RFC 9297/9484 HTTP/3 MASQUE `CONNECT-IP` wired end-to-end across `morphpq-wire`, `morphpq-cli`, and `morphpq-ffi` Kotlin/Swift/Desktop bridges).

## Formal Security Verification (`ProVerif 2.05` — `38/38` Queries Proved `true` Across `9` Models)
All nine symbolic models are machine-checked with **ProVerif 2.05** (**`38/38 is true.`** — zero tautology padding, zero `cannot be proved` results). See [formal-proofs/README.md](formal-proofs/README.md) and pre-submission specification draft [draft-morphpq-protocol-01.txt](draft-morphpq-protocol-01.txt):
- Full Hybrid `NKpq` (`morphpq_nkpq.pv`, `4/4`): Secrecy + Forward Secrecy + Mutual Injective Auth -> **`true`**
- Quantum Shor Oracle — Classical `X25519` & Ristretto255 Issuer Broken (`morphpq_nkpq_broken_dh.pv`, `3/3`): **True PQ-FS** & Server Auth -> **`true`**
- Lattice Break Oracle — `ML-KEM` Broken (`morphpq_nkpq_broken_pq.pv`, `4/4`): Classical FS Fallback + Mutual Injective Auth -> **`true`**
- Active Phase-0 Static Key Compromise (`morphpq_psk_mutual.pv`, `4/4`): `Direct-PSK-Mutual (0x03)` KCI/MITM Immunity -> **`true`**
- Colluding Control Plane + Edge Node (`morphpq_unlinkability.pv`, `1/1`): `0x04` Node-Bound Observational Equivalence -> **`true`**
- **v2.0 Live RAM Theft + `In-Band PQ-PCS` + Roaming + Cross-Shell Handover (`morphpq_v2_pqpcs_handover_roam.pv`, `6/6`):** Backward Ratchet PFS, Post-Compromise Self-Healing (`0x80`), Path-Validated Roaming (`0x10/0x20`) & Post-Confirmation Handover Hijacking Immunity -> **`true`**
- **v2.0 Zero-Trust Multi-Hop Malicious Entry (`morphpq_v2_multihop_zero_trust.pv`, `5/5`):** Inner Payload Secrecy, Injective Exit Auth & Cross-Node `0x04` Token-Harvesting Immunity under Actively Malicious Phase-0 Entry -> **`true`**
- **v3.0 Fork-Evident `2-of-2` PQ Witness Transparency Log & `MPR2` `1,180 B` Cover Relay (`morphpq_v3_fork_evident_witness_and_relay.pv`, `5/5`):** Same-Serial & Skipped-Serial Split-View Immunity (`prev_directory_blake3`), Honest-Witness Merkle Exit Anchoring & `MPR2` `0x04` `C2S`/`S2C` PQ-FS Confidentiality -> **`true`**
- **v3.2 Quantum Shor Oracle `ML-DSA-87` Cohort Admission (`0x05`) & `< 60 ms` `1+1` `PQ-Resumption` (`morphpq_pq_resumption_and_admission.pv`, `6/6`):** Post-Quantum Resumption Secrecy, STEK-Rotation Forward Secrecy, Single-Use Nullifier Anti-Replay & CRQC Cohort Admission Soundness -> **`true`**

## Empirical 2-VPS WAN Comparative Benchmarks (`eu-de-fra-01` ↔ `eu-nl-ams-01`)
Measured live on **2026-12-29** (`2026-12-29T03:57:01Z`, `v1.0.0-rc.1`, `MTU 1280`, `2× Ubuntu 24.04 LTS e2-standard-2`, Frankfurt `europe-west3-a` ↔ Amsterdam `europe-west4-a`). See [WHITEPAPER.md §9.4](WHITEPAPER.md#94-empirical-2-vps-live-wan-comparative-benchmarks-eu-de-fra-01---eu-nl-ams-01), IP-sanitized raw dataset [benchmarks/wan_benchmarks_fra_ams.json](benchmarks/wan_benchmarks_fra_ams.json), and [morphpq.org/benchmarks](https://morphpq.org/benchmarks):

| Protocol / Transport | Handshake `p50` (WAN) | Tunnel RTT `p50` (`Δms`) | Throughput | Active Probe (443) | Roam Drops |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Baseline Raw Network** | — | `8.670 ms` (`0.000 ms`) | `2,168.3 Mbps` (`iperf3`) | — | — |
| **WireGuard (Kernel + 256-bit PQ-PSK)** | `15.444 ms` | `9.290 ms` (`+0.620 ms`) | `603.4 Mbps` (`iperf3`) | N/A (UDP silent drop) | `0` |
| **OpenVPN 2.6 (UDP, TLS 1.3 + AES-GCM)** | `49.733 ms` | `9.855 ms` (`+1.185 ms`) | `151.3 Mbps` (`iperf3`) | Fingerprinted TLS | Re-handshake |
| **VLESS + Reality (`Xray`, X25519 TCP)** | `26.752 ms` | `9.257 ms` (`+0.587 ms`) | `1,639.8 Mbps` (`iperf3` L4) | Reality fallback | TCP reset |
| **MorphPQ Shell 0 (`RawUdp`, `ML-KEM-1024`)** | **`21.755 ms`** | **`9.180 ms` (`+0.510 ms`)** | **`168.9 Mbps`** (2-way echo) | N/A (UDP silent drop) | **`0`** |
| **MorphPQ Shell 1 (`QuicV1Mask` + `1+1` Resume)** | **`10.320 ms`** (`1+1`) / `23.363 ms` | **`9.370 ms` (`+0.700 ms`)** | **`117.2 Mbps`** (2-way echo) | **Encrypted Retry + `/24` Sketch** | **`0`** |
| **MorphPQ Shell 2 (`Tls13Decoy` Split-SNI ECH)** | **`39.637 ms`** | **`9.140 ms` (`+0.470 ms`)** | **`83.1 Mbps`** (2-way double-AEAD) | **Verified Decoy `HTTPS 200`** | TCP reconnect |
| **MorphPQ Shell 3 (`WssCdn` Zero-RSA TLS 1.3)** | **`41.694 ms`** | **`10.094 ms` (`+1.424 ms`)** | **`70.0 Mbps`** (Nginx TLS + WS) | **CDN HTTP/WS origin** | TCP reconnect |
| **MorphPQ Shell 4 (`H3Masque` `CONNECT-IP`)** | **`23.524 ms`** | **`9.550 ms` (`+0.880 ms`)** | **`118.9 Mbps`** (2-way echo) | **HTTP/3 MASQUE `CONNECT-IP`** | **`0`** |

*Methodology note: Baseline/WireGuard/OpenVPN/VLESS throughput measures unidirectional `iperf3` TCP streams (`VLESS+Reality` is a Layer-4 proxy without L3 IP encapsulation or PQ KEMs), whereas MorphPQ WAN throughput measures single-session bidirectional round-trip AEAD echo goodput (local single-core `PacketArena<64>` TX seal capacity is `2.98–3.77 Gbps`). Foreign TLS 1.3 active probes against live Frankfurt `Shell 2` returned `HTTPS 200` with `0` TLS alerts and `0` TCP resets.*

## Workspace Architecture & Hybrid Licensing

### Layer 1 — Protocol Standard & Minimal Core (`MIT OR Apache-2.0`)
*(Future Linux kernel module: `GPL-2.0-only`)*
- `crates/morphpq-core`: `#![forbid(unsafe_code)]`, `#![no_std]`-capable NIST-5 hybrid cryptographic core (`X25519 + ML-KEM-1024`, `XChaCha20-Poly1305`, `BLAKE3`, `3+2` micro-fragmentation, 2048-bit replay window, 5-key symmetric ratchet, `0x80` `In-Band PQ-PCS`, `0x12/0x13` `PQ-Resumption`, `0x40` `BurstShaper` DAITA engine, zero-Tokio `Sans-I/O` engine, `zeroize`).
- `crates/morphpq-auth`: `#![forbid(unsafe_code)]`, Zero-RSA offline-verifiable **64-byte Blind-Schnorr & `FPS20` `ROS`-Immune Clause Blind-Schnorr over Ristretto255** + 24h RAM-only `EpochVerifier` + `Direct-PSK-Mutual` + CRQC-resistant `ML-DSA-87` Merkle Cohort Admission (`pq_ticket.rs`, Mode `0x05` library verifier).
- `SPEC.md`, `draft-morphpq-protocol-01.txt`, `test-vectors/suite1_vectors.json`, and `formal-proofs/` (`38/38` across `9` models).

### Layer 2 — Anti-DPI Wire Shells, Multi-Core Daemon & Mobile/Desktop SDK (`AGPL-3.0-or-later OR Commercial`)
- `crates/morphpq-wire`: `#![forbid(unsafe_code)]`, bounded-RAM `ReassemblyRing`, stateless 2-minute BLAKE3 `CookieReply` (`115 B` RFC 9000/9001 `QUIC Retry 0xF0` on Shell 1), 5 polymorphic anti-DPI shells (`Shell 0` Raw UDP, `Shell 1` QUIC v1 + `InitialGateSketch`, `Shell 2` live `JA4S`/`HRR` `DecoyTlsProfile` + Split-SNI ECH, `Shell 3` `WssCdn`, and `Shell 4` HTTP/3 MASQUE `CONNECT-IP`), and deterministic adversarial parser tests.
- `crates/morphpq-cli`: `#![forbid(unsafe_code)]`, `64`-shard multi-core async `server` (`--workers 1..64`, `IFF_MULTI_QUEUE`, `--mode relay-entry`, `--daita`), `client` (single-hop & `connect_multihop`), `keygen`, and reproducible `bench` CLI.
- `crates/morphpq-ffi`: `#![deny(unsafe_code)]` (`0` hand-written `unsafe`; UniFFI C-ABI macro expansion only), full-duplex mobile & desktop tunnel bridge, zero-Tokio `< 1.5 MB` `MorphSansIoEngine`, C99/C++20 `include/morphpq.h`, and `M-of-N` Hybrid `Ed25519 + ML-DSA-87` directory verifier emitting Android Kotlin and iOS Swift bindings.
- `fuzz/`: 5 `cargo-fuzz` / libFuzzer parser targets (`ReassemblyRing`, Shells 1/2/3, Core & Auth).
- *(Commercial OEM builds only: optional `morphpq-gate` provides offline `Ed25519 + ML-DSA-87` `MPQG` v1 commercial OEM grant verification via `--features commercial-oem-gate` and is excluded from the standalone 5-crate FOSS distribution.)*

### Standalone Extension Workspace (`morphpq-extensions`)
Non-VPN ecosystem extensions (`morphpq-vault`, `morphpq-msg`, `morphpq-chain`) are physically isolated in the separate `morphpq-extensions` workspace (`AGPL-3.0-or-later OR Commercial`) so the core VPN protocol repository remains minimal and auditable.

## Documentation, Legal & Licensing
- **Hybrid Open-Core License Overview:** [LICENSE](LICENSE) · [LICENSE-MIT](LICENSE-MIT) · [LICENSE-APACHE](LICENSE-APACHE) · [LICENSE-AGPL-3.0](LICENSE-AGPL-3.0) · [Commercial OEM & Enterprise Policy](LICENSE-COMMERCIAL.md) · [CLA](CLA.md)
- **Trademarks & Third-Party Notices:** [TRADEMARKS.md](TRADEMARKS.md) · [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) · [NOTICE](NOTICE)
- **Core VPN Specification & Whitepaper:** [SPEC.md](SPEC.md) · [WHITEPAPER.md](WHITEPAPER.md) · [WHITEPAPER-v1.0.pdf](WHITEPAPER-v1.0.pdf)
- **Optional Extensions & Fuzzing:** [EXTENSIONS.md](EXTENSIONS.md) · [fuzz/README.md](fuzz/README.md)
- **Security Policy (Safe Harbor & 90-Day CVD) & Contributing (DCO + Harmony CLA):** [SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [CLA.md](CLA.md)

## Generative AI Transparency & Contributor Policy
During pre-`v1.0.0-rc.1` baseline engineering, AI coding assistants (Anthropic Claude / Google Gemini) were used under human architectural direction for Rust boilerplate, UniFFI glue, adversarial test harnesses, and documentation drafting, with every protocol state transition and cryptographic invariant verified deterministically via `cargo test --workspace`, `cargo clippy -D warnings`, `test-vectors/suite1_vectors.json`, `cargo-fuzz`, and `38/38` machine-checked `ProVerif 2.05` proofs. From `v1.0.0-rc.1` onward (including all grant-funded milestones and external pull requests), **generative AI must not be used to generate code, protocol design, or documentation artifacts**; AI tools may only be used in a disclosed, read-only review/audit capacity where human engineers author all code and fixes directly (see [CONTRIBUTING.md §5](CONTRIBUTING.md)).
