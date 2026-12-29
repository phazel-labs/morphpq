# MorphPQ: A Polymorphic, Post-Quantum, Unlinkable VPN Protocol

**Version:** 3.2 (Wire Version `0x0001` — Internal Adversarial Review Waves 1–8 Verified; `9` ProVerif 2.05 Models `38/38 is true.`; Pre-Submission Specification Draft [draft-morphpq-protocol-01.txt](draft-morphpq-protocol-01.txt))  
**Authors:** Phazel Labs Research (`security@morphpq.org`)  
**Official Website:** `https://morphpq.org` · **Whitepaper:** `https://morphpq.org/whitepaper`  
**Repository:** `https://github.com/phazel-labs/morphpq`  
**Specification & Proofs:** [SPEC.md](SPEC.md) · [formal-proofs/README.md](formal-proofs/README.md) · [test-vectors/suite1_vectors.json](test-vectors/suite1_vectors.json) · [EXTENSIONS.md](EXTENSIONS.md)  
**License (Hybrid Open-Core):** Layer 1 Core (`morphpq-core`, `morphpq-auth`, `SPEC.md`, `test-vectors/`, `formal-proofs/`): `MIT OR Apache-2.0`; Layer 2 Wire/Daemon/SDK/Gate (`morphpq-wire`, `morphpq-cli`, `morphpq-ffi`, `morphpq-gate`) & Extensions: `AGPL-3.0-or-later` **OR** [Commercial / White-Label License](LICENSE-COMMERCIAL.md)

---

## Abstract

We present **MorphPQ**, a minimal, memory-safe Rust (`no_std`-capable core) Layer 3/4 VPN protocol designed to resolve five structural security and deployability gaps in OpenVPN, IKEv2/IPsec, WireGuard, and modern censorship-circumvention proxies:

1. **Zero-RSA Core & Zero Cipher-Negotiation Surface (`MorphPQ-Suite-1`):** MorphPQ's handshake, Blind-Schnorr authentication, and tunnel data plane use **0% RSA** and **0% ASN.1/X.509** with zero algorithm negotiation by fixing NIST Category 5 hybrid cryptography (`X25519 + ML-KEM-1024`, `XChaCha20-Poly1305`, `BLAKE3`, `zeroize`). Shell 3 (`wss://`) uses `rustls`/`rustls-webpki`/`ring` for standard CDN TLS 1.3 transport: by default it applies browser-parity CDN-compatible TLS 1.3 (`build_cdn_compat_tls13_client_config`) so outer JA4 `signature_algorithms` blends with standard browsers across RSA/ECDSA CDN edges, while offering optional strict `ZeroRsaLeafTls13Verifier` (`--strict-zero-rsa-tls` / `set_strict_zero_rsa_tls(true)` / `build_zero_rsa_tls13_client_config`) to reject any RSA leaf SPKI or RSA TLS 1.3 handshake signature. Eight of the nine workspace crates enforce `#![forbid(unsafe_code)]` (including `morphpq-gate`, our `no_std` hybrid PQ provider attestation and offline `Ed25519 + ML-DSA-87` `MPQG` commercial OEM license gate), while `morphpq-ffi` enforces `#![deny(unsafe_code)]` for UniFFI C-ABI macros; transitive C/ASM/OS dependencies (`ring`, `blake3`, `tun-rs`) exist in `Cargo.lock`.
2. **True Post-Quantum Forward Secrecy (`True PQ-FS`) in 1-RTT Steady-State (`2-RTT` w/ `--require-cookie`) within 1280-Byte Internet MTU:** Both static server authentication and fresh ephemeral `ML-KEM-1024` encapsulation complete in a single round trip via application-layer per-fragment nonce-masked Encrypt-then-MAC `3+2` micro-fragmentation (`28 B` header, fresh CSPRNG `frag_nonce` on wire, all frames `<= 1,134 B`, zero IP fragmentation, `0.5118x` wire anti-amplification ratio), paired with zero-overhead (`+0 B`; `35 B` total Shell 0 overhead = `32 B` outer + `3 B` inner) domain-separated `hp_key` transport counter masking and a 5-key symmetric ratchet.
3. **Polymorphic Wire Shells (`morphpq-wire`), DAITA `BurstShaper` (`0x40`), Zero-Loss `In-Band PQ-PCS` (`0x80`), `< 60 ms` `PQ-Resumption` & `MorphPQ-Relay` (`MPR1`/`MPR2`):** Five interchangeable wire transports—Raw PQ-UDP (Shell 0), **Stateful RFC 9000/9001 QUIC v1 coalescing `Initial (0xC0) -> Handshake (0xE0, 92 B) -> 1-RTT (0x40)` + encrypted Retry/VN active-probe shield** (`54 B` steady-state overhead, Shell 1), Chrome 133+ `0x11EC` `X25519MLKEM768` + genuine RFC 9180/9849 HPKE Split-SNI `ClientECH` TLS 1.3 Decoy TCP/443 (Shell 2), RFC 6455 WSS/CDN (Shell 3), and **HTTP/3 MASQUE `CONNECT-IP` (`RFC 9297` + `RFC 9484`, Shell 4)**—wrap a `#![no_std]` BLAKE3-PRNG DAITA cover-traffic shaper (`FRAME_FLAG_CHAFF = 0x40`), zero-loss in-band `X25519 + ML-KEM-1024` post-compromise healing (`0x80`), `< 60 ms` `1+1` single-datagram `PQ-Resumption` (`0x12/0x13`), and protocol-native Zero-Trust Multi-Hop `MPR2` `1,180 B` isochronous cover relaying.
4. **Zero-Trust `FPS20` `ROS`-Immune Auth, CRQC `ML-DSA-87` Cohort Admission (`0x05`) & Fork-Evident `M-of-N` Witness Transparency:** Replaces Blind-RSA and symmetric VOPRF with **Fuchsbauer-Plouviez-Seurin (`FPS20`) Clause Blind-Schnorr** (`512+` concurrent sessions, `64 B` wire tokens) plus **CRQC-resistant `ML-DSA-87`-signed `BLAKE3` Merkle Cohort Admission (`AUTH_MODE_PQ_COHORT_PASS = 0x05`, `64 B` preimage reveal)** closing the classical Shor admission boundary. Node directories enforce **`M-of-N` (`1..=16`) independent hybrid `Ed25519 + NIST FIPS 204 ML-DSA-87` disk-WAL witness cosignatures** (`DirectoryEquivocationProof`) against Control-Plane split-view forks.
5. **Machine-Checked Security (`38/38` ProVerif 2.05 Across `9` Models), Zero-Tokio `#![no_std]` `Sans-I/O` & `PacketArena` `64`-Shard Data Plane:** Nine `ProVerif 2.05` formal models verify **`38/38 is true.`** across Core (`16/16`), v2.0 Live Epoch-1 RAM Theft + `0x80` `In-Band PQ-PCS` + Roaming + Handover (`6/6`), v2.0 Malicious-Entry Multi-Hop (`5/5`), v3.0 Fork-Evident `2-of-2` PQ Witness Log + `MPR2` Cover Relay (`5/5`), and **v3.2 Quantum Shor Oracle `ML-DSA-87` Cohort Admission (`0x05`) + `< 60 ms` `1+1` `PQ-Resumption` (`6/6`)**. The `#![no_std]` `PacketArena<SLOTS>` seals and opens packets in place (`0` heap allocs/pkt) across `1..=64` cores alongside a `< 1.5 MB` zero-Tokio `Sans-I/O` + C11 ABI OEM SDK (`68K+` LOC safe Rust across 9 crates).

---

## 1. Introduction & Comparative Landscape

Modern VPN deployment faces two converging threats: *Harvest Now, Decrypt Later* (HNDL) interception by adversaries preparing for cryptographically relevant quantum computers (CRQCs), and state-grade Deep Packet Inspection (DPI) systems that combine high-entropy UDP drops, static header fingerprinting, active TCP 443 probing, and packet-length traffic classifiers.

Existing protocols address only isolated slices of this threat surface:

| Property | OpenVPN (TLS) | WireGuard | VLESS + Reality | **MorphPQ v3.2** |
| :--- | :---: | :---: | :---: | :---: |
| **Zero RSA in Core Crypto** | No | Yes | Partial (X25519 + TLS certs) | **Yes (0% RSA in core/auth; `M-of-N` `Ed25519 + ML-DSA-87` directory)** |
| **Zero Cipher Negotiation** | No | Yes | Partial (TLS stack) | **Yes (`MorphPQ-Suite-1`)** |
| **True 1-RTT PQ-FS + `In-Band PQ-PCS` (`0x80`) + `< 60 ms` Resume** | No (or multi-RTT TLS) | No (PSK-only PQ) | No (classical X25519) | **Yes (`3+2` `<= 1,134 B` + live `0x80` healing + `1+1` `PQ-Resumption`)** |
| **Transport Header Protection (`hp_key`)** | No | No (plaintext ctr) | N/A (TLS record) | **Yes (`+0 B` `hp_key` mask; `35 B` Shell 0 / `54 B` Shell 1)** |
| **Polymorphic Wire Shells & Stateful QUIC / MASQUE** | No (easily fingerprinted) | No (static 4-byte header) | TCP 443 Reality only | **Yes (5 Shells: UDP / QUIC `0xC0->0xE0->0x40` / HPKE ECH TLS / WSS / H3 MASQUE)** |
| **Protocol-Native Zero-Trust Multi-Hop** | No (OS chaining) | No (manual tunnel-in-tunnel) | Proxy chain | **Yes (`MPR2` `1,180 B` cover relay + dual `0x04` tokens + `TCP -> UDP`)** |
| **Mathematical No-Logs (`ROS` + CRQC Auth)** | No (cert/user DB) | No (static peer key) | No (UUID allowlist) | **Yes (`FPS20` Clause Blind-Schnorr + `ML-DSA-87` PQ Cohort `0x05`)** |
| **DAITA AI Website Fingerprinting Shield** | No | No | No | **Yes (`0x40` `#![no_std]` BLAKE3-PRNG `BurstShaper` + bucket jitter)** |
| **Zero-Drop Mobile Roaming (Wi-Fi <-> 5G)** | No (re-handshake) | Yes (static `sender_index`) | No (TCP reset) | **Yes (Ratchet Rotate + `PATH_CHALLENGE/RESPONSE` + dynamic port agility)** |
| **Formal Verification (`ProVerif 2.05`)** | External TLS proofs | Classical Noise_IK | None | **`38/38 is true.` (9 Models: Core `16/16` + v2 `11/11` + v3 `5/5` + v3.2 `6/6`)** |

---

## 2. Threat Model & Security Goals

We analyze MorphPQ against four concurrent adversary classes:

1. **Dolev-Yao Network Attacker & Active State DPI:** Controls all links; drops high-entropy UDP; fingerprints fixed byte offsets and packet sizes; replays or floods malformed handshake fragments; replays captured TLS 1.3 knocks; sends active HTTP/TLS probes to TCP 443 to detect covert VPN listeners.
2. **Future Quantum Adversary (HNDL + Shor's Algorithm):** Records encrypted handshakes and transport traffic today and subsequently compromises all classical `X25519` static and ephemeral keys **as well as** the classical Ristretto255 blind-token `issuer_sk` (modeled explicitly in `morphpq_nkpq_broken_dh.pv`).
3. **Future Lattice-Break Adversary:** Breaks `ML-KEM-1024` (FIPS 203), validating that hybrid composition retains full classical forward secrecy (modeled in `morphpq_nkpq_broken_pq.pv`).
4. **Colluding Control Plane & Edge VPN Node:** Even if the billing/token-issuing Control Plane (knowing `issuer_sk`) and the RAM-only Edge VPN Node collude and share their complete transcripts, they must remain unable to link a redeemed blind token back to Alice vs. Bob provided clients pin the globally verified directory `pinned_issuer_pk` (modeled via real-response observational equivalence in `morphpq_unlinkability.pv`).

**Explicit Non-Goals & Scope Boundaries:**
- `MorphPQ-Relay` (`"MPR1"`) provides cryptographic 2-hop (`Client -> Entry -> Exit`) ingress/egress decoupling against a malicious or seized Entry or Exit operator (proved `5/5` in `morphpq_v2_multihop_zero_trust.pv`), though it is a low-latency VPN relay rather than a high-latency mixnet against global all-link ISP timing correlation.
- `MaxPrivacy` combines jittered MTU-safe padding buckets with the v2.0 `#![no_std]` BLAKE3-PRNG DAITA `BurstShaper` (`FRAME_FLAG_CHAFF = 0x40`, `Adaptive` burst-tail extension and `Paranoid` continuous cover noise) to degrade AI Website Fingerprinting classifiers.
- v2.0 upgrades blind issuance to `FPS20` Clause Blind-Schnorr (eliminating concurrent `ROS` forgery attacks across `512+` open sessions); token unforgeability against a future CRQC still rests on classical Ristretto255 discrete logarithm (`morphpq_nkpq_broken_dh.pv` proves a quantum adversary forging tokens still cannot decrypt or hijack honest tunnels).

---

## 3. Cryptographic Core (`MorphPQ-Suite-1`)

MorphPQ enforces **zero runtime algorithm negotiation**, eliminating downgrade attacks by construction. Every endpoint implements one fixed NIST Category 5 hybrid suite:

- **Classical KEM:** `X25519` (RFC 7748, 32-byte keys, mandatory `was_contributory()` check rejecting small-order/all-zero shared secrets with `SilentDrop`).
- **Post-Quantum KEM:** `ML-KEM-1024` (NIST FIPS 203, 1,568-byte encapsulation key, 1,568-byte ciphertext, 32-byte shared secret).
- **Transport & Handshake AEAD:** `XChaCha20-Poly1305` (256-bit key, 192-bit nonce, Grover-safe `>= 128-bit` post-quantum security).
- **Hash / KDF / Transcript / MAC / HP:** `BLAKE3` with explicit ASCII domain separation (`PROTOCOL_ID = "MorphPQ-v1-NKpq-X25519-MLKEM1024-XChaCha20Poly1305-BLAKE3"`), explicit `ClientHello[0..4]` and `ServerHello[0..4]` transcript binding, and `5 × 32 = 160 B` `SplitTransport` XOF derivation `(tx_c2s, tx_s2c, ratch_key, sid_key, hp_key)`.
- **`M-of-N` Multi-Witness Hybrid PQ Directory Transparency (`Active v2.0`):** Node directories carry a monotonic `serial` (`u64`) and UTC `expires_at` deadline signed with **hybrid `Ed25519 (verify_strict) + NIST FIPS 204 ML-DSA-87`** (`"morphpq.v1.directory.signed"`) AND cosigned by **`M-of-N` (`1..=16`) independent transparency witnesses** (`"morphpq.v2.directory.witness.cosign"`, `verify_multi_witness_directory_fresh`), defeating single-Control-Plane split-view key substitution (`CRIT-06`).
- **Memory Hygiene:** All secret keys, shared secrets, chaining keys, plaintext AEAD staging buffers, and blind-signing nonces implement `zeroize` / `ZeroizeOnDrop`; all MAC, knock, and signature checks execute in constant time (`subtle::ConstantTimeEq`).

---

## 4. 1-RTT `MorphPQ-NKpq` Handshake & 1280-Byte MTU Physics

A central obstacle to deploying `ML-KEM-1024` in UDP VPNs is MTU fragmentation: a single `ML-KEM-1024` encapsulation key or ciphertext (`1,568 B`) exceeds the conservative `1,280 B` IPv6/5G/mobile path MTU (`1,232 B` UDP payload ceiling). Relying on IP-layer fragmentation causes silent drops on cellular carrier NATs and enterprise firewalls.

### 4.1 Exact Wire Byte Budgets & Transcript Binding

MorphPQ solves this at the application layer with exact, deterministic `3+2` micro-fragmentation, binding `ClientHello[0..4]` (`[0x01, 0x01, 0x00, 0x00]`) and `ServerHello[0..4]` (`[0x02, 0x00, 0x00, 0x00]`) directly into the `BLAKE3` transcript hash `h`:

- **`ClientHello` (`3,316 B` total):**
  `msg_type (1B) || version+reserved (3B) || handshake_id (8B) || e_c_pk (32B X25519) || ct_pq_s (1,568B ML-KEM-1024 to server static key) || enc_auth_epq (1,672B = AEAD(AuthPayload 88B || e_c_pq_pk 1,568B)) || mac1 (16B) || mac2 (16B)`
  Split into **3 nonce-masked Encrypt-then-MAC fragments** (`28 B` header = `frag_nonce 8B || masked_meta 12B || frag_mac 8B` + `1,106 / 1,105 / 1,105 B` XOF-masked chunks) => **`1,134 / 1,133 / 1,133 B` per UDP frame** (`<= 1,232 B` even under Shell 1 `QuicV1Mask` `+19 B = 1,153 B` with variable handshake padding).
- **`ServerHello` (`1,684 B` total):**
  `msg_type (1B) || reserved (3B) || handshake_id (8B) || e_s_pk (32B X25519) || ct_pq_e (1,568B ML-KEM-1024 to client ephemeral e_c_pq_pk) || enc_meta (56B = AEAD(ServerMeta 40B)) || mac1 (16B)`
  Split into **2 nonce-masked Encrypt-then-MAC fragments** (`28 B` header + `842 B` XOF-masked chunks) => **`870 B` per UDP frame**.
- **Anti-Amplification Physics:** `ServerHello / ClientHello = 1,740 / 3,400 = 0.5118x < 1.0`, making MorphPQ structurally unusable for UDP reflection/amplification DDoS attacks.

### 4.2 Bounded-RAM `ReassemblyRing`, `CookieReply` & Retry Resilience

Every fragment carries a 28-byte Encrypt-then-MAC header (`frag_nonce 8B || masked_meta 12B || frag_mac 8B`) where both metadata and chunk are stream-masked via `BLAKE3_KEYED_XOF(fmask_key, "morphpq.v1.fmask.v2" || frag_nonce)` and authenticated by an 8-byte `BLAKE3_KEYED(mac1_key, "morphpq.v1.frag.mac2" || frag_nonce || masked_meta || masked_chunk)` MAC (`CRIT-01`):

1. **Zero-Alloc Pre-MAC Gate & Poisoned-Slot Teardown:** `ReassemblyRing::verify_fragment_zero_alloc` verifies the 64-bit Encrypt-then-MAC tag in constant time BEFORE unmasking the 12-byte metadata on the stack or allocating any heap slot, validates exact per-`frag_idx` chunk lengths, and tears down poisoned slots on conflicting duplicates (`SilentDrop`). Clients use non-destructive `ClientHandshake::try_finalize` (`CRIT-02`) so spoofed 2-packet `ServerHello` frames cannot abort an in-flight handshake.
2. **Strict Memory, Per-IP & Per-Subnet DoS Ceiling:** Valid partial handshakes are keyed by full `SocketAddr` (`(Option<SocketAddr>, handshake_id, total_frags)`), bounded by `max_slots` (`4,096`), `max_ram_bytes` (`16 MiB`), per-single-IP (`16` slots/IP) and per-subnet (`/24` IPv4, `/48` IPv6, `64` slots/subnet) quotas with fair heaviest-subnet eviction + `DOS-01` honest-client isolation under distributed `/24` floods, and a `2.0 s` TTL. Heavy ML-KEM-1024 handshake decapsulation runs on a dedicated blocking pool behind a bounded semaphore (`32` concurrent workers) across UDP, Shell 2, and Shell 3 (`DOS-02`).
3. **Stateless DoS Cookie Triggers & Exact `mac2`:** Stateless `CookieReply` challenges (`76 B`) activate whenever **`HandshakeRateGuard` exceeds `100 hs/s`** (sliding window) **OR `ReassemblyRing` occupancy exceeds `50%`**, and public non-loopback binds default to **`require_cookie = true`**. Cookies are computed as `BLAKE3_KEYED(secret_2m, ip_family_byte || client_ip || client_port_be)[..16]` (2-minute rotating secret with current+previous grace), encrypted via `XChaCha20-Poly1305` under `BLAKE3_DERIVE("morphpq.v1.cookie", obfs_key)` (rotatable `ObfsKey`, bound to `AAD = header[0..12] || triggering_mac1`), and authenticated on retry via `mac2 = BLAKE3_KEYED(BLAKE3_DERIVE("morphpq.v1.mac2", cookie), ClientHello[0..3300])[..16]`.
4. **UDP `ServerHello` 30s Retry Cache & Atomic Cross-Shell Token Handover:** A bounded RAM cache (`1,024` entries, `30s` TTL) keyed by `(src_addr, handshake_id, BLAKE3(ClientHello))` replays lost `ServerHello` fragments to the same peer without burning the client's single-use Blind-Schnorr token. Additionally, if `AdaptiveAuto` escalates strictly forward (`Shell 0 -> 1 -> 2 -> 3`) within `10s` while the prior shell session remains unconfirmed (`rx_packets == 0`), `PendingTokenHandoverCache` uses an atomic `AtomicU8` state transition to tear down the unconfirmed session, recycle its lease immediately (`release_unconfirmed`), and re-spend the token under lock; post-auth IPAM/session allocation failures also execute `EpochVerifier::rollback_spend` so server capacity pressure never burns client tokens.

---

## 5. Transport Layer, `hp_key` Header Protection, 5-Key Ratchet & L3 Isolation

Once the 1-RTT `MorphPQ-NKpq` transcript completes, both peers derive five independent 32-byte secrets (`160 B` XOF `SessionKeys`): `tx_c2s`, `tx_s2c`, `ratch_key`, `sid_key`, and `hp_key`.

- **Transparent Wire Overhead (`35 B` Shell 0 / `54 B` Shell 1) with `+0 B` Domain-Separated `hp_key` Header Protection:**
  - `hp_mask = BLAKE3_KEYED(hp_key, "morphpq.v1.hp" || rotating_sid || poly1305_tag)[0..8]` (`HIGH-09`)
  - `masked_counter = counter_le ^ hp_mask` (with `MAX_TRANSPORT_COUNTER = 2^64 - 8,193` hard ceiling, `HIGH-08`)
  - Wire layout: `rotating_sid (8B) || masked_counter (8B) || XChaCha20-Poly1305(flags 1B || inner_len 2B || inner_ip || random_pad) || Poly1305 tag (16B)` (`32 B` outer + `3 B` inner framing = `35 B` Shell 0 total; `+19 B = 54 B` on Shell 1).
  - Unmasked `counter_le` remains authenticated inside `AAD = rotating_sid || counter_le` and XChaCha20 `nonce = 0^16 || counter_le`, hiding monotonic counters and session uptime from passive observers at zero extra byte cost.
- **2048-Bit Sliding Replay Window:** RFC 6479 bitmap tracking out-of-order packets across high-jitter cellular/Wi-Fi paths while rejecting duplicates and stale counters.
- **Five-Key One-Way Symmetric Ratchet (`120 s` / `512 MiB`):** `SessionKeys::ratchet_forward()` expands `BLAKE3_KEYED_XOF_160(ratch_key, "morphpq.v1.ratchet" || epoch_le)` to advance **all five keys** (`ratch_key`, `tx_c2s`, `tx_s2c`, `sid_key`, `hp_key`) and zeroizes prior keys. Session dispatch uses **O(1) SID-guided epoch lookup** across the **`[-1, 0, +1]` 60s SID clock window** for both epoch `E` and lookahead `E+1`, guarded uniformly by an **`E+2` ratchet lock** (across both automatic timers AND explicit CLI/FFI `force_ratchet()` calls) that prevents premature epoch advancement before peer confirmation.
- **60-Second `Rotating Session ID` Roaming & Outer Peer Validation:** `rotating_sid = BLAKE3_KEYED(sid_key, "morphpq.v1.sid" || epoch_60s)[..8]` rotates every 60s and on every ratchet step. When a mobile device switches Wi-Fi <-> 5G, the edge node validates the outer peer address (`is_valid_outer_peer_addr`, blocking virtual TUN CIDRs, server own listener sockets/host IPs, IMDS, and NAT64 against $2^k$ self-tunneling loops), authenticates the packet via `hp_key` unmasking + AEAD tag + replay window, and atomically updates the peer endpoint with zero dropped packets.
- **L3 TUN Anti-Spoofing, Extended Destination Isolation & IPAM Hygiene (`Active v1.0`):** Every decrypted client IPv4/IPv6 packet MUST match its session IPAM lease (source anti-spoofing) and pass egress destination isolation blocking client-to-client VPN CIDR traffic, server own listener/host IPs, cloud IMDS (`169.254.0.0/16`, Alibaba `100.100.100.200`, AWS IPv6 `fd00:ec2::254`, IPv4-mapped `::ffff:169.254.169.254`), loopback, link-local, multicast, NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), Teredo (`2001:0::/32`), SIIT/IPv4-compat, `198.18.0.0/15`, Class E (`240.0.0.0/4`), and (by default) RFC 1918 / CGNAT (`100.64.0.0/10`) / `192.0.0.0/24` / IPv6 ULA ranges, mirrored in host `nftables` (`input`/`forward`/`output`). Downlink-only traffic NEVER refreshes idle timers; TCP Shell 2/3 enforce authenticated uplink `idle_timeout` deadlines and terminate after `8` consecutive invalid AEAD frames. Released leases enter a **`120s` IPAM quarantine** (unconfirmed 0-packet leases recycle immediately via `release_unconfirmed`); idle sessions are swept every **`10s`**.
- **DAITA `BurstShaper` (`0x40`), Zero-Loss `In-Band PQ-PCS` (`0x80`) & `MorphPQ-Relay` (`"MPR1"`) (`Active v2.0`):**
  - `Profile 0 (Gaming)` (`0 B` pad), `Profile 1 (Balanced)` (`64 B` aligned + `0..=63 B` keyed jitter), and `Profile 2 (MaxPrivacy)` paired with `#![no_std]` BLAKE3-PRNG `BurstShaper` (`FRAME_FLAG_CHAFF = 0x40`, `128..=1,180 B` variable cover frames in `Adaptive` / `Paranoid` modes, auto-paused during `3x` roaming windows).
  - **Zero-Loss `In-Band PQ-PCS` (`FRAME_FLAG_PQ_REKEY = 0x80`):** Periodic `30 min / 4 GiB` (or operator-triggered) live `X25519 + ML-KEM-1024` asymmetric rekeying via `2 x 808 B` post-AEAD micro-fragments (`0xA1` / `0xA2`) + `3,200 B` full transcript binding (`SessionKeys::inject_pq_rekey`), healing live tunnels after session-RAM compromise with `0` packet drops.
  - **Zero-Trust Multi-Hop (`MorphPQ-Relay` / `"MPR1"`):** Userspace `--mode relay-entry` forwarding double-encapsulated `Client -> Entry -> Exit` tunnels over per-session ephemeral UDP sockets (`--allow-relay-exit` SSRF allowlist + reverse-path `from == pinned_exit_addr` check) with Cross-Transport `TCP Shell 2/3 -> UDP Shell 0/1` de-encapsulation.

---

## 6. Mathematical No-Logs: Zero-RSA Blind-Schnorr over Ristretto255

Standard anonymous-credential schemes create architectural conflicts with MorphPQ's security invariants:
- **RFC 9576 Blind-RSA** reintroduces RSA arithmetic, large keys, and side-channel surface.
- **Plain RFC 9497 VOPRF** requires verifying edge nodes to hold symmetric/private `sk_S`, meaning a compromised edge VPN node could mint unlimited forged tokens.

MorphPQ v1.0 resolves both constraints via **64-byte Blind-Schnorr signatures over Ristretto255** (`crates/morphpq-auth` + `backend/internal/crypto/blindschnorr.go`):

1. **Epoch Issuance, Quota-At-Start & Global/Distributed ROS Shield (Control Plane):** For each 24-hour `epoch_id`, the Control Plane publishes only the 32-byte compressed public point `PK = sk * G` inside the signed directory (`serial` + `expires_at` anti-rollback), while rotatable per-node `ObfsKey` values are distributed strictly to authenticated, subscription-entitled clients (`/v1/directory/obfs-keys` and `/v1/tokens/blind-sign`, never in public `/v1/directory/signed`). To defeat ROS/Wagner $k$-sum attacks AND abandoned-nonce global pool DoS, issuance atomically reserves daily quota at `/v1/tokens/blind-start` (refunding ONLY on transient `429` global ROS busy or server error) and enforces a **hard local + distributed multi-pod global limit of `<= 2` concurrent open signing nonces per `issuer_sk_epoch`** (`<= 1` per account, `2s` TTL) alongside an `instant` trial per-IP rate/quota Sybil shield. Each `IssuerNonce` `k` is non-`Clone`, consumed by value, and zeroized on drop.
2. **Pinned Information-Theoretic Blinding (`BlindTokenClient::prepare_pinned`):** The client pins the directory-verified `PK` (preventing split-key / key-tagging attacks), samples uniform `alpha, beta in Z_l`, computes `R' = R + alpha * G + beta * PK`, derives `c' = H_BLAKE3("morphpq.v1.blindschnorr.c", epoch_id || PK || R')`, and sends `c = c' + beta`. Because `(alpha, beta)` are uniform, the issuer's view `(R, c)` and the node's view `(R', s')` are **statistically independent (information-theoretically unlinkable)** even against an unbounded quantum adversary.
3. **Offline Public-Key Edge Verification, Atomic Rollback & Monotonic Epoch Guard:** Edge VPN nodes hold **zero issuer secrets**, verify `s' * G == R' + c' * PK` offline against `PK`, enforce monotonic epoch rotation (`EpochRollback` rejects lower epochs or conflicting keys while idempotent reloads preserve spent sets), roll back spends via `EpochVerifier::rollback_spend` on post-auth capacity failure or bounded `10s` unconfirmed cross-shell handover, and store only `BLAKE3(T)` in a bounded RAM-only `spent_set` (configurable capacity, fail-closed `SpentSetFull`).
4. **`FPS20` `ROS`-Immune Clause Blind-Schnorr (`Active v2.0`) & Honest Quantum Boundary:** MorphPQ v2.0 implements Fuchsbauer-Plouviez-Seurin (`FPS20`, EUROCRYPT 2020) `1-of-2` cut-and-choose Clause Blind-Schnorr across Rust (`morphpq-auth`, UniFFI `ClauseBlindTokenClient`), Go (`backend/internal/crypto/blindschnorr.go`, `/v1/tokens/clause-*`), and TypeScript (`web/src/lib/blind-schnorr.ts`), eliminating concurrent `ROS` forgeries across `512+` simultaneous open sessions while outputting wire-identical `64 B` `BlindToken`s. Token unforgeability against a future CRQC rests on classical Ristretto255 discrete logarithm (`morphpq_nkpq_broken_dh.pv` proves a quantum adversary forging tokens still cannot read or hijack honest tunnels).

---

## 7. Polymorphic Wire Shells (`morphpq-wire`)

All four wire shells encapsulate raw `morphpq-core` binary frames without altering the inner NIST-5 cryptography. Production anti-censorship deployments configure an explicit rotatable 32-byte `ObfsKey` (`--obfs-key-file`, `0600`) separating wire obfuscation secrets from the public `ServerPublicBundle`:

- **Shell 0 (`RawUdp`, ID `0x00`):** Raw low-latency PQ-UDP datagrams for maximum throughput and minimal gaming jitter. Explicitly **not** a stealth or anti-DPI mode.
- **Shell 1 (`QuicV1Mask`, ID `0x01`, `54 B` steady-state transport overhead — Stateful `2x Initial + 3x 0-RTT -> Retry -> Legal ServerHello + 0xE0 -> 0x40` Lifecycle Parity, `Active v3.3`):** Client handshake emits `5` UDP datagrams (`1,200..=1,232 B`): **`2 x QUIC Initial (0xC0, PN=0/1)`** carrying a genuine Chrome 133+ HTTP/3 TLS 1.3 `ClientHello` (`~1,700..1,800 B` split at polymorphic `c0_split` in `920..=992 B`, canonical FIPS 203 `ML-KEM-768` `< 3329` + `X25519` `0x11EC` `1,216 B`, authentic RFC 9180 Base-Mode HPKE `ClientECH 0xFE0D` `144..=240 B` ciphertext / `186..=282 B` body, `0x002A early_data`, `0x0039 quic_transport_parameters`, and `ObfsKey`-bound `0x0029 pre_shared_key` binder) plus **`3 x QUIC 0-RTT (0xD0)`** carrying `WIRE_CLIENT_FRAG[0..3]` inside RFC 9221 `DATAGRAM_WITH_LEN (0x31)` under `Rfc9001PacketKeys::derive_0rtt` (~20 ns pre-HKDF `c_scid` stack MAC), guarded server-side by a **`16 KiB` lock-free 4-way atomic `InitialGateSketch`** (`15s` TTL). Stateless `CookieReply` (`76 B`) wraps as a **`115 B` RFC 9000 §17.2.5 `QUIC Retry (0xF0)`** with official `RFC9001_RETRY_KEY_V1` `AES-128-GCM` Integrity Tag; server emits an RFC 8446-legal `1,184 B` `ServerHello` (`0x002B`, `0x0029`, `0x0033 = 0x11EC`, zero plaintext `0x0039`) across `Server Initial PN=0` (`ServerFrag(0)`) and coalesced `[91 B Server Initial PN=1 || Server Handshake 0xE0]` (`TLS 1.3 Finished + ServerFrag(1)`, `<= 1,121 B`), followed by zero-extra-RTT client `[Client Handshake 0xE0 (92 B) || 1-RTT 0x40]` and `0x40` `1-RTT` Short-Header frames.
- **Shell 2 (`Tls13Decoy`, ID `0x02`, TCP 443 — Live `JA4S` / `HRR` Origin Calibration + Outer Record AEAD, `Active v3.3`):** On startup (and 300s refresh), `DecoyTlsProfile::calibrate_from_origin` dual-probes `decoy_addr` to mirror its exact `cipher_suite` (`0x1301`/`0x1302`/`0x1303`), wire-order `ServerHello` extensions (**`1:1 JA4S` parity**), `0x11EC` hybrid vs `HelloRetryRequest (0x001D)` classical `X25519` negotiation (`ClientHello1 -> HRR -> ClientHello2 -> ServerHello`), middlebox `CCS`, `[L_1..L_k]` multi-record `0x17` encrypted server handshake flight boundaries, cipher-matched `53 B` (SHA-256) / `69 B` (SHA-384) `Client Finished`, and post-`Finished` `0x04 NewSessionTicket` emission over Split-SNI RFC 9180/9849 HPKE `ClientECH` (`65,536`-slot `KnockReplayCache`, `2,048`-slot pre-auth semaphore). Active tunnel frames use outer `ring::aead` encryption with RFC 8446 §5.4 zero-padding (`16..=144 B`); pre-knock foreign/replayed probes splice transparently to `decoy_addr` (`1,024` slots, `0` alerts / `0` RST), while the first post-handshake outer AEAD or inner framing violation emits an exact **`24 B` (`[0x17, 0x03, 0x03, 0x00, 0x13] + 19 B AEAD([2, 20, 0x15])`) encrypted fatal `Alert(2, 20)` + `TCP FIN`**.
- **Shell 3 (`WssCdn`, ID `0x03`):** Standard CDN TLS 1.3 (`rustls`/`rustls-webpki`/`ring` enforcing `build_zero_rsa_tls13_client_config` / `ZeroRsaLeafTls13Verifier` at runtime: leaf SPKI & TLS 1.3 handshake signatures strictly `ECDSA P-256/P-384` / `Ed25519`; public WebPKI CA roots permitted for CDN compatibility; non-loopback `ws://` rejected) wrapping full-duplex (`into_split()`) RFC 6455 binary WebSocket that chunks `>= 1,500 B` payloads across `2..=4` randomized continuation frames (`opcode=0x00` + interleaved `PING`/`PONG`) over clean HTTP/1.1 Upgrade (`wss://<host>/<path>`), protected by an isolated `2,048`-slot pre-auth semaphore.
- **Shell 4 (`H3Masque`, ID `0x04` — `RFC 9297` + `RFC 9484` HTTP/3 MASQUE `CONNECT-IP`):** Canonical HTTP/3 `SETTINGS` (`H3_DATAGRAM = 0x33`), QPACK Extended `CONNECT-IP` (`/.well-known/masque/ip/*/*/`), RFC 9484 `ADDRESS_ASSIGN`/`ROUTE_ADVERTISEMENT` capsules, and zero-allocation `H3MasqueDatagramCodec` enabling seamless camouflage inside standard HTTP/3 MASQUE enterprise proxy traffic.

---

## 8. Formal Security Verification (`ProVerif 2.05`)

**Nine** symbolic security models in [morphpq/formal-proofs/](formal-proofs/README.md) are mechanically verified using **`ProVerif 2.05`** (**`38/38 is true.`** — all non-vacuous with zero `cannot be proved` outputs):

| Model File | Adversary Scenario | Verified Security Properties | Result |
| :--- | :--- | :--- | :---: |
| `morphpq_nkpq.pv` | Full Hybrid Dolev-Yao + Phase 1 Static `s_x_sk` & `s_pq_sk` Compromise + `TokenRedeemed` Restriction | `payload_c2s` secrecy, `payload_s2c` secrecy, `inj-event(ClientCompletes) ==> inj-event(ServerAccepts)`, `inj-event(ServerAccepts) ==> inj-event(ClientBegins)` | **4/4 `true`** |
| `morphpq_nkpq_broken_dh.pv` | **Quantum Shor Oracle** (all `X25519` keys broken **AND classical Ristretto255 `issuer_sk` leaked**) + Phase 1 `s_pq_sk` leak | **True PQ-FS & Quantum Token Boundary:** `payload_c2s` & `payload_s2c` secrecy and injective server auth preserved solely by `ML-KEM-1024` | **3/3 `true`** |
| `morphpq_nkpq_broken_pq.pv` | **Lattice-Break Oracle** (`ML-KEM-1024` broken) + Phase 1 `s_x_sk` leak + `TokenRedeemed` Restriction | Classical Hybrid Fallback Secrecy (`payload_c2s`/`payload_s2c`), Injective Server Auth, Injective Client Auth (`X25519` alone) | **4/4 `true`** |
| `morphpq_unlinkability.pv` | **Colluding Control Plane (`issuer_sk` known) + VPN Node**; randomized Zero-Trust `TARGET_NODE_BUNDLE`-bound blinding (`0` out-of-band secrets at Edge) | `RESULT Observational equivalence is true.` (defeats split-key / response-corruption & cross-node replay without client secret leakage) | **1/1 `true`** |
| `morphpq_psk_mutual.pv` | **`Direct-PSK-Mutual (0x03)` Under Active Phase-0 Static Server Key Compromise** (`s_x_sk` & `s_pq_sk` leaked upfront before handshake) | `payload_c2s` & `payload_s2c` secrecy and mutual `inj-event` client/server authentication preserved via `Noise psk2` `ck` mix + `h3_auth_binding` | **4/4 `true`** |
| `morphpq_v2_pqpcs_handover_roam.pv` | **v2.0 Active Phase-0 Live Epoch-1 Session RAM Theft (`ratch_key_1`, `tx_c2s_1`, `tx_s2c_1`)** + `0x80` `In-Band PQ-PCS` + Phase-1 Static Key Leak + Rogue Cross-Shell Handover | Backward Ratchet Epoch-0 PFS, Post-Compromise Epoch-2 Self-Healing (`C2S`/`S2C`), Injective `PQ-PCS` Agreement, Authenticated Roaming (`0x10/0x20`), Post-Confirmation Handover Immunity | **6/6 `true`** |
| `morphpq_v2_multihop_zero_trust.pv` | **v2.0 Actively Malicious Phase-0 Entry Relay** (`entry_x_sk` & `entry_pq_sk` leaked in Phase 0; Entry harvests `tok_entry` & attempts Exit MITM) + Phase-1 Exit Static Key Leak | End-to-End Inner Exit `C2S`/`S2C` Secrecy, Injective Client/Exit Mutual Correspondence, Cross-Node `0x04` Token-Harvesting Immunity | **5/5 `true`** |
| `morphpq_v3_fork_evident_witness_and_relay.pv` | **v3.0 Compromised Control Plane + 1 Colluding Witness + Malicious Phase-0 Entry + Phase-1 Exit Leak** (`prev_directory_blake3` + `MerkleBatch` + `MPR2` `1,180 B` Cover Relay) | Same-Serial Split-View Immunity, Skipped-Serial Fork Immunity, Honest-Witness Merkle Exit Anchoring, `MPR2` `0x04` `C2S`/`S2C` PQ-FS Secrecy | **5/5 `true`** |
| `morphpq_pq_resumption_and_admission.pv` | **v3.2 Full Quantum Shor Adversary (`shor_break_x25519` breaking all classical `X25519` keys in Phase 0) + Phase-1 Static `s_pq_sk` Leak:** `ML-DSA-87` Merkle Cohort Admission (`0x05`) + `1+1` `PQ-Resumption` (`STEK + ML-KEM-768 + X25519` + One-Time-Spend nullifier) | Closes Quantum Admission Boundary & Proves Single-Datagram `PQ-Resumption`: `initial_payload_c2s`, `resumed_payload_c2s`/`s2c` PQ-FS secrecy, injective `PQ-Cohort` client auth, mutual injective `PQ-Resumption` | **6/6 `true`** |

**Explicit Symbolic Model Boundaries (Out of Scope of `.pv`):** `ProVerif` models idealized symbolic Dolev-Yao primitives. The following implementation layers sit outside the symbolic `.pv` files and are verified via Rust/Go test suites and structure-aware fuzzing: `65s` wall-clock PSK bucket rotation, `3+2` micro-fragmentation/`ReassemblyRing`, stateless `CookieReply`/`mac2`, post-handshake 5-key symmetric ratchet & `hp_key` counter masking, polymorphic wire shells 0–4, L3 TUN/IPAM routing, timing/cache side-channels, and computational ROS bounds.

---

## 9. Implementation, Internal Adversarial Reviews (Waves 1–8), Fuzzing & Empirical Benchmarks

### 9.1 Safe 9-Crate Rust Workspace, Platform Bridges & Go Control Plane

| Crate | LOC (Rust) | License | Role & Safety Invariants |
| :--- | :---: | :---: | :--- |
| `morphpq-core` | `7,171` | `MIT OR Apache-2.0` | NIST-5 crypto core, `#![no_std]` zero-Tokio `Sans-I/O` engine (`sans_io.rs`), `< 60 ms` `1+1` `PQ-Resumption` (`pq_resumption.rs`), zero-alloc `PacketArena`, `0x80` `In-Band PQ-PCS`, `0x04` `MPR2` `1,180 B` relay & cover cells, inner TCP MSS clamping / ICMP PTB, bidirectional DAITA `BurstShaper` — `#![forbid(unsafe_code)]`, `no_std` + `wasm32` |
| `morphpq-auth` | `2,982` | `MIT OR Apache-2.0` | `FPS20` `ROS`-immune Clause Blind-Schnorr (`512+` open sessions), CRQC-resistant `ML-DSA-87` Merkle Cohort Admission (`AUTH_MODE_PQ_COHORT_PASS = 0x05`, `pq_ticket.rs`), `0x01`/`0x04` `S_bundle`-bound tokens, monotonic `EpochVerifier` + `rollback_spend`, `65s` PSK replay cache — `#![forbid(unsafe_code)]` |
| `morphpq-gate` | `905` | `AGPL-3.0 OR Commercial` | Hybrid PQ provider attestation (`fips203`/`204`/`205`) & offline `MPQG` v1 commercial OEM license gate verified against compiled-in `Ed25519 + ML-DSA-87` trust root (`0` call-home) — `#![forbid(unsafe_code)]`, `no_std` + `wasm32` |
| `morphpq-wire` | `17,101` | `AGPL-3.0 OR Commercial` | `SocketAddr` `ReassemblyRing`, rotatable `ObfsKey`, Shell 1 `2x Initial + 3x 0-RTT` + `16 KiB` `InitialGateSketch` + `115 B` `QUIC Retry 0xF0` + legal `ServerHello + 0xE0` + Retry/VN Sketch shield, Shell 2 live `JA4S`/`HRR` `DecoyTlsProfile` calibration + Split-SNI RFC 9180/9849 HPKE `ClientECH` + `NST` + outer AEAD + 1-strike `24 B` Alert, Shell 3 WSS, **Shell 4 HTTP/3 MASQUE (`RFC 9297` + `RFC 9484` end-to-end transport)** — `#![forbid(unsafe_code)]` |
| `morphpq-cli` | `22,267` | `AGPL-3.0 OR Commercial` | `64`-shard multi-core daemon (`--workers 1..64`, `IFF_MULTI_QUEUE`, `SO_REUSEPORT` `4 MiB`), zero-alloc `PacketArena<16>` hot path, `512`-cell isochronous `MPR2` relay wheel + `DirectUdpRelaySink`, `< 60 ms` `PQ-Resumption` + multi-port agility, `0x80` `In-Band PQ-PCS`, live `Shell 4` H3 MASQUE — `#![forbid(unsafe_code)]` |
| `morphpq-ffi` | `10,230` | `AGPL-3.0 OR Commercial` | Full-duplex UniFFI mobile/desktop bridge + `< 1.5 MB` iOS Jetsam `MorphSansIoEngine` (`sans_io_ffi.rs`), 32-packet vectorized batch FFI, MSVC C11-verified `include/morphpq.h`, runtime `MPQG` OEM gate, `MorphTunnel::new_multihop`, `ClauseBlindTokenClient`, `PQ-Cohort (0x05)`, live `Shell 4` H3 MASQUE, Fork-Evident `M-of-N` Witness & `EquivocationProof` (`#![deny(unsafe_code)]`) |
| `morphpq-vault` | `1,494` | `AGPL-3.0 OR Commercial` | Sovereign profile & Web3 canonical `PQ-HD`, OWASP `64 MiB` Argon2id `MPQV` keystore, strict-Ed25519 hedged signer, allowlisted single-use TLS bearer RPC shield — `#![forbid(unsafe_code)]` |
| `morphpq-msg` | `4,716` | `AGPL-3.0 OR Commercial` | Chained `slot_rk`/`slot_hk` PQ Double Ratchet + Sovereign `PQ-Rendezvous` service channel, 64-epoch replay bitmap, OPK-safe 2-phase X3DH, ratcheted directional & bootstrap Sealed Relay — `#![forbid(unsafe_code)]` |
| `morphpq-chain` | `1,217` | `AGPL-3.0 OR Commercial` | `no_std` + `wasm32` RFC 8032 `verify_strict` + FIPS 204/205, external-anchor migration, CVE-2012-2459-safe BLAKE3 `MerkleBatch` directory node inclusion proofs, 10-field PQ ERC-4337 v0.7 — `#![forbid(unsafe_code)]` |

**Total Workspace:** `68,083` lines of Rust (`198` Rust tests across 9 crates, `clippy --workspace --all-targets -- -D warnings` `0/0`, `38/38` ProVerif 2.05 theorems across `9` models).

**Reference Ecosystem Bridges:**
- **Android (`com.phazel.vpn`):** Native Kotlin `VpnService` (`MTU 1280`, IPv6 `"::"` & DNS leak shields, end-to-end `ObfsKey`, `NetworkCallback` Wi-Fi↔5G roaming, zero app-usage tracking permissions / `AccessibilityService`) linked to 16 KB ELF-aligned `libmorphpq_ffi.so`; Flutter suite `11/11` tests + `flutter analyze` `0/0`.
- **Apple iOS 16+ & macOS 13+:** Swift `NEPacketTunnelProvider` (`MTU 1280`, IPv6/DNS shield, `NWPathMonitor` roaming, `< 1.5 MB` `MorphSansIoEngine` Jetsam profile, universal `XCFramework` build pipeline).
- **Cross-Platform Desktop (`phazel-desktop`):** `#![forbid(unsafe_code)]` Rust controller (`11/11` tests, `clippy -D warnings` `0/0`) bridging Windows `Wintun`, macOS `utun`, and Linux `/dev/net/tun` with Sovereign `sovereign.rs` (`vault` + `chain` + `msg`), hardened IPC (no `/tmp` symlink LPE), and kill-switch/DNS protection.
- **Control Plane, Witness Node, Node Agent & Web Properties:** `CGO_ENABLED=0` Go Control Plane + disk-WAL `witness-node` (`46` test suites) + Node Agent (`9` test suites) + Next.js Web Portal (`7/7` tests) + `morphpq.org` Protocol Site (`8/8` Vitest tests).

**Lockfile Hygiene:** `0` occurrences of `rsa`, `pkcs1`, `pkcs8`, `openssl`, `openssl-sys`, or `rustls-rsa` across `Cargo.lock` (transitive `ring`/`blake3`/`tun-rs` C/ASM/OS bindings are documented transparently).

### 9.2 Internal Adversarial Review Waves (Waves 1–8) & Structure-Aware Fuzzing

Across eight internal adversarial review waves (an independent third-party cryptographic audit is scheduled prior to general availability), all identified P0/P1 findings were remediated and locked with regression tests:
- **Waves 1–5 (`AUDIT-FIX-1..5`):** Sealed `UNIF-01..16` and Wave 5 red-team findings across ROS global `<= 2` leases, `CH/SH[0..4]` transcript binding, `was_contributory()`, `hp_key` counter masking, 5-key ratchet + `E+2` lock, rotatable `ObfsKey`, Shell 2 real ECDH-AEAD + isolated pre-auth semaphore, L3 TUN anti-self-tunneling + egress isolation, `120s` IPAM quarantine, `rollback_spend`, directory `serial`+`expires_at` anti-rollback, and 5 structure-aware libFuzzer targets.
- **Wave 6 (`AUDIT-FIX-6` — Catastrophic Full-Stack Sealing):** Upgraded `3+2` framing from static XOR to `28 B` per-fragment nonce-masked Encrypt-then-MAC (`CRIT-01`), added non-destructive `ClientHandshake::try_finalize` (`CRIT-02`), `AUTH_MODE_DIRECT_PSK_MUTUAL = 0x03` (`CRIT-03`), `ZeroizingHasher` + `"morphpq.v1.hp"` domain separation + `1,180 B` MTU padding jitter (`HIGH-08..14`), Chrome/BoringSSL `X25519MLKEM768` + `0x44CD` + `53 B` Client Finished + sliding-idle decoy (`DPI-01..06`), `DOS-01..07` blocking-pool handshakes + post-auth `global_session_sem` + `into_split()` full-duplex TCP + roaming anti-amplification, `CE-01..15` client `ObfsKey`/token-pool/IPv6/IPC fixes, `BE-01..08` + `NA-01..02` + `INF-01..02` backend/ops hardening, `EXT-MSG-01..08` / `EXT-VLT-01..06` / `EXT-CHN-01..06` extension seals, `WEB-C1..C6` / `WEB-H1..H9` web BFF/CSP/live-crypto hardening, `12/12` non-vacuous ProVerif proofs, and Hybrid Open-Core licensing.
- **Wave 7 (`AUDIT-FIX-7` — Zero-Trust Hard Architectural Walls, Anti-DPI Realism & Hybrid Controlled Gate):** Wired `AUTH_MODE_DIRECT_PSK_MUTUAL (0x03)` live across CLI/FFI (`P0-01`) + added `morphpq_psk_mutual.pv` (`4/4` under Phase-0 static compromise) and randomized Zero-Trust node-bound `morphpq_unlinkability.pv` (`16/16` ProVerif total, `P0-04`); added `AUTH_MODE_VOPRF_BOUND (0x04)` target-server `S_bundle` token binding (`0` extra wire bytes, `P1-01`) + `64`-shard horizontal ROS-safe epoch scaling (`P0-11`); upgraded Shell 1 to RFC 9000 QUIC v1 `1,200..=1,232 B` `Initial` -> `1-RTT` (`P0-07`), Shell 2 to `1,216 B` canonical FIPS 203 `0x11EC` + `0xFE0D` GREASE ECH + padded `AppData` + `60s` decoy idle (`P0-05`/`P0-07`), Shell 3 to live `ZeroRsaLeafTls13Verifier` + `2..=4` continuation chunks (`P0-06`/`P0-07`), `MaxPrivacy` keyed `0..=63 B` jitter (`P0-03`), `1/3`-first multi-subnet flood eviction (`P0-08`), `PATH_CHALLENGE/RESPONSE` roaming validation + immediate `rotating_sid` rotation (`P0-02`), Feistel IPAM (`P1-06`), fail-closed `ObfsKey` boundaries (`P1-03`/`P1-04`), regenerated UniFFI bindings + CI `diff -u` parity gate (`P0-10`/`P1-14`), RAM-only ACME tmpfs logs (`P1-13`), and introduced `morphpq-gate` (`MPQG` v1 offline `Ed25519 + ML-DSA-87` commercial OEM license gate).
- **Wave 8 & v3.0–v3.2 Architecture:** Added `#![no_std]` zero-alloc `PacketArena<SLOTS>` + `SO_REUSEPORT` `4 MiB` data plane, `FPS20` ROS-immune Clause Blind-Schnorr (`512+` sessions), `0x80` live `In-Band PQ-PCS`, `MPR2` `1,180 B` isochronous cover relay + inner TCP MSS clamping / synthetic ICMPv4/v6 PTB, bidirectional DAITA `BurstShaper` (`0x40`), `Shell 1` encrypted Retry/VN Sketch active-probe shield, `Shell 2` Split-SNI RFC 9180/9849 HPKE `ClientECH` + `HKDF-SHA256` accept confirm, disk-WAL `witness-node` (`DirectoryEquivocationProof`), zero-Tokio `#![no_std]` `Sans-I/O` + C11 `include/morphpq.h`, `< 60 ms` `1+1` single-datagram `PQ-Resumption` (`0x12/0x13`) + multi-port agility, `Shell 4` HTTP/3 MASQUE (`RFC 9297` + `RFC 9484` library codec), CRQC-resistant `ML-DSA-87` Merkle Cohort Admission (`0x05` library verifier), and `9` ProVerif 2.05 models (`38/38 is true.`).

### 9.3 Empirical Localhost Benchmarks (`--release`, Single-Threaded)

Measured via reproducible `morphpq-cli bench` (`--release`, Windows x64, independently verified across multiple runs):

| Benchmark Metric (`cargo run --release -p morphpq-cli -- bench`) | Min | Median (`p50`) | `p95` | Throughput / Notes |
| :--- | :---: | :---: | :---: | :--- |
| **`1+1` Single-Datagram `PQ-Resumption` (`1,212 B -> 120 B`, 20 runs)** | `0.506 ms` | **`0.856 ms`** | `0.980 ms` | `STEK + ML-KEM-768 + X25519` (`2.15×` faster than `3+2` `1-RTT`) |
| **1-RTT `True PQ-FS` Handshake (UDP `3+2` frags, 20 runs)** | `0.706 ms` | **`0.766–1.845 ms`** | `1.240–2.216 ms` | Full `X25519 + ML-KEM-1024` (static + ephemeral) |
| **`PacketArena<64>` Zero-Alloc TX Seal (`20,000 × 1,200 B`, 1 core)** | — | — | — | **`2,977–3,766 Mbps` (`2.98–3.77 Gbps`, `310–392 kpps`, `0` allocs/pkt)** |
| **`PacketArena<64>` Zero-Alloc Seal + Open + `2048b` Replay (1 core)** | — | — | — | **`1,766–1,949 Mbps` (`+19.0%` vs. heap `Vec<u8>`; `20+ Gbps` on `8+` cores)** |
| **Zero-Tokio `#![no_std]` `Sans-I/O` Full State-Machine Round-Trip** | — | — | — | **`1,330 Mbps` (`1.33 Gbps`, `138.6 kpps`, `< 1.5 MB` iOS Jetsam RAM)** |
| **`Shell 4` HTTP/3 MASQUE (`H3MasqueDatagramCodec` over `QuicV1Mask`)** | — | — | — | **`1,418 Mbps` (`1.42 Gbps`, `147.7 kpps`, `RFC 9297 / RFC 9484 CONNECT-IP`)** |
| **CRQC-Resistant `ML-DSA-87` Cohort `64 B` Reveal Verify (`Mode 0x05`)** | — | — | — | **`1,411,440 auths/sec` (`2^10 = 1,024` anonymous cohort, 1 core)** |
| **Shell 2 Valid TLS 1.3 Knock + `True PQ-FS` Handshake** | `0.935 ms` | **`1.179–3.397 ms`** | — | Split-SNI ECH + RFC 9849 `ServerHello.random[24..32]` confirmation |
| **Shell 2 Transparent Decoy Fallback (Foreign HTTP Probe)** | `0.399 ms` | **`1.149–1.435 ms`** | — | Same port; HTTP 200 origin; 0 TLS alerts / 0 RST |

### 9.4 Empirical 2-VPS Live WAN Comparative Benchmarks (`eu-de-fra-01` <-> `eu-nl-ams-01`)

Measured live on **2026-12-29 (`2026-12-29T03:57:01Z`)** across two isolated Ubuntu 24.04 LTS (`x86_64`, `2 vCPU / 8 GB RAM`, `e2-standard-2`, `MTU 1280`) nodes in **Frankfurt (`europe-west3-a`, `eu-de-fra-01`)** and **Netherlands / Amsterdam region (`europe-west4-a`, `eu-nl-ams-01`)** against `morphpq` **`v1.0.0-rc.1` (`57c1a73`, `--release --locked`)** ([sanitized raw dataset](benchmarks/wan_benchmarks_fra_ams.json) · [live interactive report](https://morphpq.org/benchmarks)):

| Protocol / Transport | Handshake `p50` (WAN) | Tunnel RTT `p50` (`Δms` Overhead) | Single-Stream Throughput | Active Probe Response (TCP/UDP 443) | Mobile Roam Drops |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Baseline Raw Network** | — | `8.670 ms` (`0.000 ms` ref) | `2,168.3 Mbps` (`iperf3`) | — | — |
| **WireGuard (Kernel UDP + 256-bit PQ-PSK)** | `15.444 ms` | `9.290 ms` (`+0.620 ms`) | `603.4 Mbps` (`iperf3`) | N/A (UDP silent drop) | `0` |
| **OpenVPN 2.6 (UDP 1194, TLS 1.3 ECDSA + AES-256-GCM)** | `49.733 ms` | `9.855 ms` (`+1.185 ms`) | `151.3 Mbps` (`iperf3`) | Fingerprinted TLS | Re-handshake |
| **VLESS + Reality (`Xray 26.12.22`, X25519 TCP)** | `26.752 ms` | `9.257 ms` (`+0.587 ms`) | `1,639.8 Mbps` (`iperf3` L4 proxy) | Reality fallback | TCP reset |
| **MorphPQ Shell 0 (`RawUdp`, Full `ML-KEM-1024`)** | **`21.755 ms`** | **`9.180 ms` (`+0.510 ms`)** | **`168.9 Mbps`** (2-way AEAD echo) | N/A (UDP silent drop) | **`0`** |
| **MorphPQ Shell 1 (`QuicV1Mask` + `1+1` `PQ-Resumption`)** | **`10.320 ms` (`1+1` res) / `23.363 ms` (cold)** | **`9.370 ms` (`+0.700 ms`)** | **`117.2 Mbps`** (2-way AEAD echo) | **RFC 9000/9001 Encrypted Retry + `/24` Sketch** | **`0` (+ Multi-Port Hop)** |
| **MorphPQ Shell 2 (`Tls13Decoy` Split-SNI ECH)** | **`39.637 ms`** | **`9.140 ms` (`+0.470 ms`)** | **`83.1 Mbps`** (2-way double-AEAD) | **Verified Transparent Decoy `HTTPS 200`** | TCP reconnect |
| **MorphPQ Shell 3 (`WssCdn` Zero-RSA ECDSA TLS 1.3)** | **`41.694 ms`** | **`10.094 ms` (`+1.424 ms`)** | **`70.0 Mbps`** (Nginx TLS 1.3 + WS) | **CDN HTTP/WS origin** | TCP reconnect |
| **MorphPQ Shell 4 (`H3Masque` `RFC 9484 CONNECT-IP`)** | **`23.524 ms`** | **`9.550 ms` (`+0.880 ms`)** | **`118.9 Mbps`** (2-way AEAD echo) | **HTTP/3 MASQUE `CONNECT-IP`** | **`0` (+ Multi-Port Hop)** |

*Methodology Note: Raw baseline RTT `min = 8.490 ms`, `p50 = 8.670 ms`, `p95 = 9.489 ms` (`40` samples). Baseline/WireGuard/OpenVPN/VLESS throughput measures unidirectional `iperf3` TCP streams (`VLESS+Reality` operates as a Layer-4 TCP stream proxy without L3 IP encapsulation or post-quantum KEMs), whereas MorphPQ `Shell 0..4` WAN throughput measures single-session bidirectional (`EchoBench` round-trip seal + WAN transit + server decrypt/re-seal + WAN return + client open) inner payload goodput on a single client task (local single-core `PacketArena<64>` TX capacity is `2.98–3.77 Gbps`, §9.3). Unauthenticated foreign TLS 1.3 active probes against the live Frankfurt `Shell 2` TCP `443` listener returned `HTTPS 200` from the cover origin with `0` TLS alerts and `0` TCP resets.*

---

## 10. Modular Extension Ecosystem & Licensing

To preserve the minimal audited footprint of the VPN core (`morphpq-core`), optional higher-layer capabilities are strictly decoupled via BLAKE3 domain separation (`"morphpq.ext.<name>.*"`, see [EXTENSIONS.md](EXTENSIONS.md)):
- **`MorphPQ-Vault` (`morphpq-vault`):** Length-prefixed canonical `PQ-HD` (`keygen_from_seed` for `Ed25519` / `ML-DSA-87` / `SLH-DSA-SHAKE-256f`), OWASP `64 MiB / 3-iter` Argon2id local keystore, hedged hybrid signing, and strict `content-type`/`accept` allowlisted single-use TLS bearer blind-token JSON-RPC shield.
- **`MorphPQ-Msg` (`morphpq-msg`):** Full hybrid `Ed25519 + ML-DSA-87` X3DH (self-certified IK + signed OPK + initiator hybrid signature), causal immutable `slot_rk`/`peer_slot_rk` `ML-KEM-1024` Double Ratchet with immediate `prev_local_keys` PQ FS purging, directional `SealedRelayEnvelope`, and fixed-bucket `20 KiB / 32 KiB` `SealedBootstrapEnvelope` backed by a stateful `EpochVerifier`.
- **`MorphPQ-Chain` (`morphpq-chain`):** Deterministic `no_std` / `wasm32` RFC 8032 strict canonical Ed25519 (`verify_strict`, not ZIP-215) + FIPS 204/205 verifiers, external-anchor (`onchain_committed_anchor` + `expected_nonce`) quantum migration, **Hash-Based BLAKE3 `MerkleBatch` Commitment** (CVE-2012-2459 `EMPTY_NODE_HASH` + `leaf_count`-bound root + `leaf_index` for external ZK-STARK/Rollup verifiers — **not** an in-crate ZK-STARK prover/verifier), and 10-field PQ-native `BLAKE3` ERC-4337 v0.7 digest.

**Governance (Hybrid 4-Layer Open-Core):** Layer 1 Core (`morphpq-core`, `morphpq-auth`, `SPEC.md`, `test-vectors/`, `formal-proofs/`) is permissively dual-licensed under `MIT OR Apache-2.0` for universal ecosystem/IETF/kernel adoption (future Linux kernel module `GPL-2.0-only`). Layer 2 Wire/Daemon/SDK/Gate (`morphpq-wire`, `morphpq-cli`, `morphpq-ffi`, `morphpq-gate`) and Layer 4 Extensions (`morphpq-msg`, `morphpq-vault`, `morphpq-chain`) are dual-licensed under `AGPL-3.0-or-later` **OR** a [Commercial / White-Label OEM License](LICENSE-COMMERCIAL.md) managed by Phazel Labs.

---

## 11. Conformance Test Vectors & Citation

Independent implementations of `MorphPQ-Suite-1` MUST reproduce every byte and negative tamper rule in [test-vectors/suite1_vectors.json](test-vectors/suite1_vectors.json) (covering deterministic client/server seeds, full `1,600 B` `server_bundle`, `28 B` nonce-masked EtM `3+2` micro-fragmentation, `76 B` `CookieReply`, `64 B` `Blind-Schnorr`, and domain-separated `hp_key`-masked transport):
- **Protocol ID:** `MorphPQ-v1-NKpq-X25519-MLKEM1024-XChaCha20Poly1305-BLAKE3`
- **`ClientHello` (`3,316 B`) BLAKE3:** `a98dfbaed80c9d87c6850e4c0cb38619d6a3627c881015b75068b302d81f39e4`
- **`ServerHello` (`1,684 B`) BLAKE3:** `b293ac5098658c2c35bbbf39c55655db73f4e942a2983d3b5fe877c646f19410`
- **Epoch 0 `tx_c2s`:** `b22e68c9096b0625aca10ae55e06ed00de983d2d51e392cc58849072b1ced2f2`
- **Epoch 0 `hp_key`:** `7a5747cd79eb05fae3cfff10bacf2734a42664afbc3f6b9cd09573cf122f37a9`
- **Epoch 0 `rotating_sid`:** `528c9512751f0884` · **Masked Counter (`ctr=1`):** `73b9f4aa37f41c69`
- **Epoch 1 Ratcheted `tx_c2s`:** `e2cbb118d2144aaf94985be8932283703d4853fb2ec477bdc95892cd7a46dcf6`
- **Epoch 1 Ratcheted `hp_key`:** `3c51f62e54db12726bf70497b1268c07819e8b4f4d4c2476443f0d996bc89db7`
- **Blind-Schnorr (`epoch=20794`) `issuer_pk`:** `62fa8813a0f4499014f2d68a19179dfb88a0914b84bc44086b9abbd06ddd3d59`

### BibTeX Citation

```bibtex
@techreport{phazellabs2026morphpq,
  title       = {MorphPQ: A Polymorphic, Post-Quantum, Unlinkable VPN Protocol},
  author      = {{Phazel Labs Research}},
  institution = {Phazel Labs},
  version     = {1.0},
  year        = {2026},
  url         = {https://morphpq.org/whitepaper}
}
```

---

## 12. MorphPQ v3.2 Architecture: Tier-1 OEM SDK, Single-Datagram PQ-Resumption, HTTP/3 MASQUE & CRQC Admission

To eliminate the structural trade-offs that force commercial VPN operators to choose between throughput (WireGuard), censorship resilience (VLESS/Reality, MASQUE), post-quantum forward secrecy, and strict `< 15 MB` iOS NetworkExtension memory budgets, MorphPQ v3.2 introduces six machine-verified upgrades:

1. **Adversarial DPI & Active-Probe Indistinguishability:** `QuicActiveProbeResponder` replaces plaintext epoch counters with variable-length (`28..=43 B`) `BLAKE3`-XOF encrypted Retry tokens and a lock-free 256-bucket `/24` (IPv4) & `/48` (IPv6) Sketch (`32/s` per subnet). `Shell 1` synthesizes per-handshake polymorphic TLS 1.3 ASTs (SNI, cipher suites, RFC 8701 GREASE, `3!` extension permutations); `Shell 2` enforces Split-SNI ECH (`outer_sni != inner_sni`), genuine RFC 9849 §7.1 `ServerHello.random[24..32]` `HKDF-SHA256` accept confirmation, and a `65,536`-entry `KnockReplayCache`.
2. **Zero-Allocation 20+ Gbps `PacketArena` Data Plane & Isochronous Relay Wheel:** Steady-state `1-RTT` UDP workers (`SO_REUSEPORT`, `4 MiB` kernel socket buffers) unwrap, AEAD-verify, and seal packets strictly in place inside `PacketArena<16>` (`0` heap allocations, `0` `OsRng` syscalls per data packet), paired with a non-blocking `512`-cell isochronous `MPR2` relay wheel and active downlink `1,177 B` `RELAY_CELL_FLAG_COVER` return cover emission.
3. **Disk-Persistent Fork-Evident Witness WAL & Pinned Runtime `MPQG` OEM Gate:** `witness-node` commits an exclusively locked `O_RDWR` + `fsync` `BLAKE3` hash-chained JSONL WAL with bounded RAM ring reconstruction (`ReadAt`), defeating restart-induced Witness Amnesia; `MorphTunnel` enforces offline hybrid `Ed25519 + ML-DSA-87` `MPQG` OEM capability receipts verified against a compiled-in trust root anchor across both startup and active data-plane I/O.
4. **Zero-Tokio `#![no_std]` `Sans-I/O` Engine & C11 OEM ABI:** `morphpq-core::sans_io` (`SansIoClient`, `SansIoServerSession`) runs the complete `1-RTT` hybrid PQ state machine, `E/E-1/E+1` ratchet, `3x` anti-amplification roaming, DAITA `BurstShaper`, and live `PQ-PCS` rekey with zero threads and `< 1.5 MB` RAM footprint (`MorphSansIoEngine`), accompanied by 32-packet vectorized FFI batch pumps and MSVC C11-verified `include/morphpq.h`.
5. **`< 60 ms` `1 + 1` Single-Datagram Unlinkable `PQ-Resumption` & Dynamic Port Agility:** Clients receive `2 x 650 B` in-band `MPQT` tickets backed by `15-minute` rotating volatile-RAM `STEK + ML-KEM-768` subkeys (zero user/session ID). Reconnection fits inside a single `1,212 B` inner frame (`1,231 B <= 1,232 B` IPv6/5G PMTU in Shell 1), mixing `ticket_secret + ML-KEM-768 + X25519` and enforcing a `4,096`-slot One-Time-Spend nullifier ring, while `hop_udp_endpoint` migrates live tunnels across multi-port server pools at `0` RTT.
6. **`Shell 4` HTTP/3 MASQUE (`RFC 9297` + `RFC 9484`) & CRQC-Resistant `ML-DSA-87` Cohort Admission:** `shell4_masque` implements canonical HTTP/3 `SETTINGS` (`H3_DATAGRAM = 0x33`), QPACK Extended `CONNECT-IP` (`/.well-known/masque/ip/*/*/`), RFC 9484 `ADDRESS_ASSIGN`/`ROUTE_ADVERTISEMENT` capsules, and zero-allocation `H3MasqueDatagramCodec`, wired end-to-end across `morphpq-wire`, `morphpq-cli`, and `morphpq-ffi` Kotlin/Swift/Desktop bridges and empirically measured live in §9.4 (`23.524 ms` handshake, `+0.880 ms` ΔRTT, `118.9 Mbps` bidirectional echo, `0` roam drops). `morphpq-auth::pq_ticket` (`AUTH_MODE_PQ_COHORT_PASS = 0x05`) signs `2^K` `BLAKE3` Merkle cohort roots with NIST FIPS 204 `ML-DSA-87` while fitting subscriber preimage reveals into `64 B` (`0` PMTU bloat) with fail-closed epoch-pruned nullifier enforcement — machine-checked by ProVerif 2.05 (**`38/38 is true.`** across **9 models**, including `morphpq_pq_resumption_and_admission.pv` under a full Quantum Shor oracle).

## References

1. NIST FIPS 203 (2024). *Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)*.
2. NIST FIPS 204 (2024). *Module-Lattice-Based Digital Signature Standard (ML-DSA)*.
3. NIST FIPS 205 (2024). *Stateless Hash-Based Digital Signature Standard (SLH-DSA)*.
4. J. A. Donenfeld (2017). *WireGuard: Next Generation Kernel Network Tunnel*. NDSS 2017.
5. T. Perrin (2018). *The Noise Protocol Framework (Revision 34)*.
6. E. Kret, R. Schmidt (2023). *The PQXDH Key Agreement Protocol*. Signal Messenger.
7. B. Blanchet, V. Cheval, V. Cortier (2022). *ProVerif with Lemmas, Induction, Fast Subsumption, and Much More*. IEEE S&P.
8. H. de Valence et al. (2023). *The Ristretto255 and Decaf448 Groups* (RFC 9496).
9. F. Benhamouda et al. (2021). *On the (In)security of ROS*. EUROCRYPT 2021.
10. IETF RFC 7748 (`X25519`), RFC 8032 (`Ed25519`), RFC 8439 (`ChaCha20-Poly1305`), RFC 8446 (`TLS 1.3`), RFC 8701 (`GREASE`), RFC 9000/9001 (`QUIC v1`), RFC 9114 (`HTTP/3`), RFC 9180 (`HPKE`), RFC 9204 (`QPACK`), RFC 9221 (`QUIC Datagrams`), RFC 9297 (`HTTP Datagrams & Capsule Protocol`), RFC 9484 (`Proxying IP in HTTP / MASQUE CONNECT-IP`), RFC 9849 (`TLS Encrypted Client Hello`), RFC 6455 (`WebSocket`), RFC 6479 (`IPsec Anti-Replay Algorithm`).
