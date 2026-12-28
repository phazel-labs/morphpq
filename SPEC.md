# MorphPQ Protocol Specification (v3.2)

> **Status:** MorphPQ v3.2 Reference Protocol Specification (Wire Version `0x0001`; `AUDIT-FIX-1..8` + `Faz A..U` `[CAT-01..12, C53-01..06]` Verified; see standalone IETF Internet-Draft `draft-morphpq-protocol-00.txt`)  
> **Primary Scope:** Post-Quantum, CRQC-Admission-Sound, Active-Probe-Immune, HTTP/3 MASQUE & Morphology-Synthesizing, `< 60 ms` Single-Datagram PQ-Resumable, Zero-Tokio `#![no_std]` `Sans-I/O` & Zero-Allocation `PacketArena` L3/L4 VPN Protocol (`morphpq-core` + `MorphPQ-Tunnel` + `MorphPQ-Relay`)  
> **Optional Extensions:** Web3 Vault, E2E Messaging, and Chain modules are strictly isolated in [EXTENSIONS.md](EXTENSIONS.md) so the VPN core remains minimal and auditable.  
> **Maintainer & Hybrid Open-Core Licensing:** Phazel Labs — Layer 1 Core (`morphpq-core`, `morphpq-auth`, `SPEC.md`, `test-vectors/`, `formal-proofs/`): `MIT OR Apache-2.0`; Layer 2 Wire/Daemon/SDK/Gate (`morphpq-wire`, `morphpq-cli`, `morphpq-ffi`, `morphpq-gate`) & Extensions (`morphpq-msg`, `morphpq-vault`, `morphpq-chain`): `AGPL-3.0-or-later OR LicenseRef-MorphPQ-Commercial`.

---

## 1. Design Goals & Security Model

1. **Zero RSA in Core Crypto, Zero Cipher Negotiation (`MorphPQ-Suite-1`):** MorphPQ's handshake, Blind-Schnorr authentication, and tunnel data plane use **0% RSA** and **0% ASN.1/X.509** with zero algorithm negotiation or downgrade surface. Shell 3 (`wss://`) uses `rustls`/`rustls-webpki`/`ring` for standard CDN TLS 1.3 outer transport: by default it applies browser-parity CDN-compatible TLS 1.3 (`build_cdn_compat_tls13_client_config`) so outer JA4 `signature_algorithms` blends with real browsers and supports RSA/ECDSA CDN edges, while offering optional strict `ZeroRsaLeafTls13Verifier` (`--strict-zero-rsa-tls` / `set_strict_zero_rsa_tls(true)` / `build_zero_rsa_tls13_client_config`) to reject any RSA leaf SPKI or RSA TLS 1.3 handshake signature. Eight of the nine workspace crates enforce `#![forbid(unsafe_code)]` (including `morphpq-gate`, our `no_std` hybrid PQ provider attestation and offline `Ed25519 + ML-DSA-87` `MPQG` commercial OEM license gate), while `morphpq-ffi` enforces `#![deny(unsafe_code)]` for UniFFI C-ABI macro expansion; transitive C/ASM/OS dependencies (`ring`, `blake3`, `tun-rs`) exist in `Cargo.lock`.
2. **NIST Category 5 Hybrid Post-Quantum Security:** Every tunnel session combines classical `X25519` (with strict `was_contributory()` small-order rejection) with `ML-KEM-1024` (FIPS 203). Breaking either primitive alone yields zero advantage for tunnel confidentiality, implicit server authentication, or True PQ-FS.
3. **1280-Byte Internet MTU Safety & True PQ-FS:** `MorphPQ-Tunnel` delivers **True Post-Quantum Forward Secrecy** via both static (`S_pq_pk`) and fresh ephemeral (`e_c_pq_pk`) `ML-KEM-1024` exchanges in **1-RTT steady-state** (`2-RTT` when `--require-cookie` stateless DoS challenge is active), while **never relying on IP fragmentation** (application-layer per-fragment nonce-masked Encrypt-then-MAC `3+2` micro-fragmentation, all frames `<= 1,134 B`, wire amplification factor `0.5118x < 1.0`).
4. **Zero-Trust Unlinkability, Target-Node Token Binding & Honest Quantum Boundary:** Clients authenticate via `%0-RSA` `Blind-Schnorr over Ristretto255` 24h-epoch blind tokens (`64 B`), supporting both fleet-wide (`0x01`) and Zero-Trust target-server (`S_bundle`) bound tokens (`AUTH_MODE_VOPRF_BOUND = 0x04`, binding `BLAKE3(S_bundle)` into `c'` in `0` extra wire bytes so a seized/rogue edge node cannot replay intercepted tokens onto another node, while `c = c' + beta` keeps the target node information-theoretically hidden from the issuer). Horizontal ROS-safe scaling packs `shard_id (0..64)` into the upper 6 bits of `epoch_id` (`64 * 2 = 128` concurrent blind-signing sessions per cluster while keeping `<= 2` concurrent open nonces per signing key). Token **unlinkability** is information-theoretic, whereas v1.0 token **unforgeability** relies on classical Ristretto255 discrete logarithm (`morphpq_nkpq_broken_dh.pv` proves that even a quantum adversary forging blind tokens cannot decrypt or hijack honest tunnels). Self-host deployments default to `Direct-PSK-Mutual` (`0x03`, mixing `PSK` directly into `ck` for explicit PQ-PSK mutual authentication even under Phase-0 static server compromise, proved `4/4` in `morphpq_psk_mutual.pv`; legacy `0x02` retained for backward compatibility) with a 2-bucket `65s` rotating `transcript_h3` anti-replay cache.
5. **Polymorphic Wire Shells, Bidirectional Cross-Shell Transcript Binding & Active-Probing Defense:** Four wire shells wrap the exact same NIST-5 cryptographic core (`Shell 0` raw low-latency UDP, `Shell 1` genuine RFC 9001 QUIC v1 `AES-128-GCM` + `AES-128-ECB` HP Long-Header `Initial` with RFC 9000 §7.2 CID pairing -> `0x40` `1-RTT` Short-Header lifecycle with `spin_bit = 0`, `Shell 2` Chrome 133+ GREASE TLS 1.3 single `1,216 B` genuine FIPS 203 `0x11EC` `X25519MLKEM768` hybrid key exchange + full outer transcript binding + `0xFE0D` GREASE ECH knock + `<= 44 B` immediate Slowloris decoy splice + padded `AppData`, `Shell 3` RFC 6455 WSS/CDN with Chromium 133 Upgrade headers, default CDN-compatible TLS 1.3 + optional strict `ZeroRsaLeafTls13Verifier`, and single-write coalesced `2..=4` continuation-frame chunking). Live clients bind the exact active wire shell (`morph_caps = (1 << shell_id) | (profile << 4)`) inside `enc_auth_epq` (`h3`) and verify `ServerMeta.active_shell == shell_id`, while servers verify `(auth.morph_caps & (1 << listener_shell)) != 0` before spending any Blind-Schnorr token, isolate `Shell 0`/`Shell 1` UDP reassembly rings, and pin post-handshake UDP data packets to `active_shell`.
6. **Path-Validated Roaming, Header Protection & Constant-Time Zeroization:** Sessions bind to an AEAD-authenticated 8-byte `Rotating Session ID` with domain-separated `hp_key` counter masking (`+0 B` extra bytes; `35 B` total Shell 0 overhead = `32 B` outer header/tag + `3 B` inner plaintext header; `54 B` on Shell 1), rotating the 5-key symmetric ratchet (`rotating_sid`) immediately on network transition and validating the new UDP path via encrypted `FRAME_FLAG_PATH_CHALLENGE (0x10)` / `FRAME_FLAG_PATH_RESPONSE (0x20)` tokens before lifting the `3x` roaming anti-amplification cap. Ephemeral secrets and `blake3::Hasher` internal states are physically erased via `zeroize` (`ZeroizingHasher`).

---

## 2. Cryptographic Suite (`MorphPQ-Suite-1`)

All implementations MUST use this exact fixed suite:

| Role | Primitive | Standard / Size / v1.0 Status |
| :--- | :--- | :--- |
| **Classical KEM** | `X25519` | RFC 7748 (`pk=32B, sk=32B, ss=32B`, `was_contributory()` mandatory) — **Active v1.0** |
| **Post-Quantum KEM** | `ML-KEM-1024` | NIST FIPS 203 (`pk=1568B, ct=1568B, ss=32B`) — **Active v1.0** |
| **Directory Primary + `M-of-N` Witness Transparency** | `Ed25519` (`RFC 8032` strict) + `ML-DSA-87` (`FIPS 204`) | Hybrid PQ primary signature + `M-of-N` (`1..=16`) independent witness cosignatures (`verify_multi_witness_directory_fresh`) — **Active v2.0** |
| **AEAD Cipher** | `XChaCha20-Poly1305` | draft-irtf-cfrg-xchacha (`key=32B, nonce=24B, tag=16B`) — **Active v1.0 / v2.0** |
| **Hash / KDF / MAC / HP / PRNG** | `BLAKE3` | Keyed mode, `derive_key` (`32B`), `160B` XOF split/ratchet & `#![no_std]` `BurstShaper` PRNG — **Active v1.0 / v2.0** |
| **Blind Token (`ROS`-Immune)** | `FPS20 Clause Blind-Schnorr (Ristretto255)` | EUROCRYPT 2020 `1-of-2` cut-and-choose issuance (`64B` wire-identical `(R', s')`, unlimited concurrency, zero `<= 2` ROS cap) — **Active v2.0** |

### 2.1 Domain-Separated Transcript (`BLAKE3`)
A `Transcript` maintains a 32-byte chaining key `ck` and a 32-byte transcript hash `h`:

```text
PROTOCOL_ID = "MorphPQ-v1-NKpq-X25519-MLKEM1024-XChaCha20Poly1305-BLAKE3"
ck_0        = BLAKE3_DERIVE("morphpq.v1.ck", PROTOCOL_ID)
h_0         = BLAKE3_HASH(PROTOCOL_ID)

MixHash(data):    h       = BLAKE3_HASH(h || u32_le(len(data)) || data)
MixKey(ikm):      (ck, k) = BLAKE3_KDF_2x32(ck, "morphpq.v1.mix", u32_le(len(ikm)) || ikm)
AEAD_Enc(k,n,pt): XChaCha20Poly1305_Encrypt(key=k, nonce=n, ad=h, plaintext=pt); MixHash(ct)
SplitTransport(): (tx_c2s, tx_s2c, ratch_key, sid_key, hp_key) = BLAKE3_KEYED_XOF_160(ck, "morphpq.v1.transport" || h)
```

All optional extensions (`Vault`, `Msg`, `Chain`) MUST use distinct prefixes (`"morphpq.ext.vault.*"`, `"morphpq.ext.msg.*"`, `"morphpq.ext.chain.*"`) so cross-protocol key collision is impossible.

---

## 3. Offline Node Directory, Anti-Rollback & Keys

Each VPN server `S` holds a static hybrid keypair `(S_x_sk, S_x_pk)` (`X25519`) and `(S_pq_sk, S_pq_pk)` (`ML-KEM-1024`), rotated every 7–30 days in RAM-only tmpfs (`0600` secret file permissions enforced on Unix).
- The server's static public bundle `S_bundle = S_x_pk (32B) || S_pq_pk (1568B)` and the active `issuer_pk_epoch` are distributed to clients in a signed Node Directory payload containing a strictly monotonic `serial` (`u64`) and UTC `expires_at` freshness deadline, verified using **hybrid `Ed25519 (verify_strict) + NIST FIPS 204 ML-DSA-87`** (`"morphpq.v1.directory.signed"`).
- **Fork-Evident `M-of-N` Multi-Witness PQ Transparency Log (`Active v2.0 / v3.0` — `CRIT-06` + `CAT-05` Defense):** `verify_multi_witness_directory_fresh` and standalone out-of-process `witness-node` microservices enforce `M-of-N` (`1 <= M <= N <= 16`) independent hybrid `Ed25519 + ML-DSA-87` witness cosignatures (`"morphpq.v2.directory.witness.cosign"`), hash-chaining every directory epoch via `prev_directory_blake3_hex`, committing node bundles under a deterministic `morphpq-chain` BLAKE3 `MerkleBatch` root (`node_merkle_root_hex`), and emitting publicly verifiable `DirectoryEquivocationProof`s (`verify_directory_equivocation_proof`) on any same-serial split-view or skipped-serial branch fork.
- Clients execute blind issuance via `ClientClauseBlindSession::blind` / `blind_for_server` (or legacy `BlindTokenClient::prepare_pinned`), pinning the multi-witness-verified directory `issuer_pk` before blinding.
- Because the client already verifies `S_bundle` offline, **zero signatures traverse the handshake**, preserving 1-RTT speed and hiding server identity from passive observers.

---

## 4. Handshake Protocol (`MorphPQ-NKpq`)

### 4.1 Logical Handshake Messages

#### Message 1: `ClientHello` (Logical Size: `3,316 bytes`)
Client `C` generates fresh ephemeral `X25519` `(e_c_sk, e_c_pk)`, fresh ephemeral `ML-KEM-1024` `(e_c_pq_sk, e_c_pq_pk)`, and executes `ML-KEM-1024.Encaps(S_pq_pk) -> (ct_pq_s, ss_pq_s)`.

1. `MixHash(S_bundle)`
2. `MixHash(ClientHello[0..4])` (`[0x01, 0x01, 0x00, 0x00]` — cryptographically binds message type, protocol version, and reserved header flags)
3. `MixHash(handshake_id || e_c_pk)`
4. `ss_es = X25519(e_c_sk, S_x_pk)` -> verify `ss_es.was_contributory()` (Silent Drop on small-order/all-zero point) -> `MixKey(ss_es)` -> key `k1` (zeroized immediately)
5. `MixHash(ct_pq_s)` -> `MixKey(ss_pq_s)` -> key `k2`
6. Build `auth_bundle` (`1,656 bytes` = `88B auth_payload || 1,568B e_c_pq_pk`):
   - `auth_mode (1B)`: `0x01 = BLIND_TOKEN` (`AUTH_MODE_VOPRF`), `0x02 = DIRECT_PSK`, `0x03 = DIRECT_PSK_MUTUAL` (default CLI/FFI PSK mode: mixes `PSK` into `ck` via `MixKey(psk)` after authentication for mutual PQ-PSK defense-in-depth, `CRIT-03` / `P0-01`), `0x04 = VOPRF_BOUND` (`AUTH_MODE_VOPRF_BOUND`: Zero-Trust target-server bound Blind-Schnorr token verifying `c' = BLAKE3("morphpq.v1.blindschnorr.bound.c", epoch_id || PK || R' || BLAKE3(S_bundle))`, `P1-01`)
   - `epoch_id (4B, u32_le)`: Packed `(shard_id << 26) | (utc_day & 0x03FF_FFFF)` supporting up to `64` horizontal ROS-safe issuer shards (`0` for PSK, `P0-11`)
   - `client_ts (8B, u64_le)`: Unix seconds (replay skew window `+-30s`)
   - `morph_caps (1B)`: Bits `0..=3` = bound wire-shell capability bitmask (`1 << shell_id` on live v1.0 clients; server rejects `(morph_caps & (1 << listener_shell)) == 0` with `AuthRejected` BEFORE spending any single-use Blind-Schnorr token), bits `4..=5` = `PaddingProfile` (`0..=2`), bits `6..=7` = `00` reserved (`!= 0` rejected)
   - `reserved (2B)`: `0x0000` (non-zero triggers Silent Drop)
   - `credential (64B)`: Unblinded 64-byte Blind-Schnorr-Ristretto255 token `T = R' || s'` (or `BLAKE3_KEYED(psk, h3 || "psk")` in `[0..32]` + 32B zeros in `[32..64]`; server verifies `credential[32..64] == 0^32` in constant time and records `h3` in a 2-bucket `65s` rotating Direct-PSK replay cache covering the full `60s` `+-30s` skew lifetime, failing closed on backward clock regressions `> 1` bucket)
   - `client_sender_idx (8B)`: Random initial `SessionID_C`
   - `e_c_pq_pk (1,568B)`: Client ephemeral `ML-KEM-1024` public key (encrypted under `k2` for True PQ-FS + passive stealth)
7. `enc_auth_epq = AEAD_Enc(k2, nonce=0, auth_bundle)` (`1,656 + 16 = 1,672 bytes`)
8. `mac1 = BLAKE3_KEYED(BLAKE3_DERIVE("morphpq.v1.mac1", S_bundle), ClientHello[0..3284])[0..16]` (`16 bytes`)
9. `mac2 = BLAKE3_KEYED(BLAKE3_DERIVE("morphpq.v1.mac2", cookie), ClientHello[0..3300])[0..16]` (`16 bytes`, all zeros if no cookie is attached)

**Logical `ClientHello` Byte Layout (`3,316 B`):**
```text
Offset   Size    Field
0        1       msg_type = 0x01 (ClientHello)
1        3       version_flags = 0x01, 0x00, 0x00 (bound in transcript via MixHash(ClientHello[0..4]))
4        8       handshake_id (random per attempt)
12       32      e_c_pk (ephemeral X25519 public key)
44       1568    ct_pq_s (ML-KEM-1024 ciphertext to server static S_pq_pk)
1612     1672    enc_auth_epq (AEAD encrypted [88B auth_payload || 1568B e_c_pq_pk] + 16B tag)
3284     16      mac1 (proves knowledge of S_bundle; silent drop if invalid)
3300     16      mac2 (stateless DoS cookie MAC via BLAKE3_DERIVE("morphpq.v1.mac2", cookie))
Total = 3,316 bytes
```

#### Application-Layer Micro-Fragmentation (`3+2` Frames, MTU <= 1280 Safe — `CRIT-01`)
`ClientHello` (`3,316 B`) and `ServerHello` (`1,684 B`) are NEVER fragmented by IP. They split into per-fragment nonce-masked Encrypt-then-MAC UDP frames (`<= 1,134 B` each, safely below the `1,232 B` IPv6/5G UDP payload ceiling even under Shell 1 `+19 B = 1,153 B`). Neither static `fmask` cancellation nor plaintext `CLIENT_HELLO_PREFIX`/`handshake_id` leakage can occur on the wire:

```text
Keystream: ks = BLAKE3_KEYED_XOF(fmask_key, "morphpq.v1.fmask.v2" || frag_nonce)
Frame Header (28 bytes):
Offset   Size    Field
0        8       frag_nonce   (fresh CSPRNG per fragment; deterministic BLAKE3_KEYED in gen_vectors)
8        12      masked_meta  = [wire_type(1) || (frag_total<<4)|frag_idx(1) || payload_len(2) || handshake_id(8)] ^ ks[0..12]
20       8       frag_mac     = BLAKE3_KEYED(mac1_key, "morphpq.v1.frag.mac2" || frag_nonce || masked_meta || masked_chunk)[0..8]
28       N       masked_chunk = chunk ^ ks[12..12+N]

ClientHello (3 frames, total wire = 3,400 B):
  Frame 0: 28B header + 1,106B = 1,134 bytes  (Shell 1: 1,153 B < 1,232 B)
  Frame 1: 28B header + 1,105B = 1,133 bytes
  Frame 2: 28B header + 1,105B = 1,133 bytes

ServerHello (2 frames, total wire = 1,740 B — Amplification Factor = 0.5118x wire / 0.5078x logical < 1.0):
  Frame 0: 28B header + 842B   = 870 bytes
  Frame 1: 28B header + 842B   = 870 bytes
```
- **Server Reassembly Guard & Anti-DoS Triggers:** Fixed-capacity ring buffer (default `16 MiB`, max `4,096` global concurrent handshakes, max `64` concurrent slots per `/24` IPv4 or `/48` IPv6 subnet with fair heaviest-subnet eviction + `1/3`-fragment priority eviction under distributed multi-subnet 1-packet botnet floods so `2/3`-complete honest handshakes are never evicted, `2.0s` TTL). `ReassemblyRing` verifies the 64-bit Encrypt-then-MAC `frag_mac` in constant time on the stack BEFORE unmasking or heap allocation (`SilentDrop` on invalid MAC), and all runtime handshakes emit fresh CSPRNG `frag_nonce` values (`fragment_handshake_with_rng`). Stateless `CookieReply` challenges activate whenever **`HandshakeRateGuard` exceeds `100 hs/s`** (sliding window) **OR `ReassemblyRing` occupancy exceeds `50%`**, and public non-loopback UDP binds default to **`require_cookie = true`**. Heavy `ML-KEM-1024` handshake decapsulation runs on a dedicated blocking pool behind a bounded worker semaphore (`32` concurrent workers) across UDP, Shell 2, and Shell 3 (`DOS-02`), while dual-stack IPAM leases allocate via an `O(1)` CSPRNG-keyed 4-round Feistel bijection (`IpamPool::new_randomized`). Clients finalize `ServerHello` non-destructively via `ClientHandshake::try_finalize` (`CRIT-02`) so spoofed 2-packet `ServerHello` frames never abort an in-flight handshake. A RAM-only `30s` `ServerHello` UDP retry cache (`1,024` entries keyed by `(src_addr, handshake_id, BLAKE3(ClientHello))`) replays lost `ServerHello` fragments without burning the client's single-use Blind-Schnorr token.

#### Message 2: `CookieReply` (Stateless DoS Challenge — `76 bytes`)
Sent when cookies are active AND `mac1` is valid AND `mac2` is missing/stale:
- `cookie = BLAKE3_KEYED(server_rotating_secret_2m, ip_family_byte || client_ip_bytes || client_port_be)[0..16]` (`16 B`, with explicit IP family discriminator `0x04` for IPv4 / `0x06` for IPv6 and `u16_be(port)`; current and previous 2-minute rotating secrets accepted, freshness timestamp checked prior to `mac2`).
- Encrypted with `XChaCha20-Poly1305` (`24 B` random `XNonce`, plaintext `cookie (16 B) || cookie_epoch (8 B)`, `AAD = header[0..12] || triggering_mac1[0..16]`) under `BLAKE3_DERIVE("morphpq.v1.cookie", obfs_key)` using the server's rotatable `ObfsKey` (falling back to `ObfsKey::from_bundle_fallback(S_bundle)` only when no explicit `--obfs-key-file` is configured).

#### Message 3: `ServerHello` (Logical Size: `1,684 bytes`, 2 UDP Frames)
Upon validating all 3 fragments, `mac1`, (`mac2` if cookies active), timestamp window (`+-30s`), and Blind-Schnorr token (or Direct-PSK tag + replay cache) BEFORE allocating any session/IPAM lease (`server_respond_with_meta`):
1. Server generates ephemeral `X25519` `(e_s_sk, e_s_pk)`, executes `ML-KEM-1024.Encaps(e_c_pq_pk) -> (ct_pq_e, ss_pq_e)` (**True PQ-FS!**), and allocates `server_session_id (8B)` + dual-stack IPAM lease.
2. `MixHash(ServerHello[0..4])` (`[0x02, 0x00, 0x00, 0x00]`)
3. `MixHash(e_s_pk)`
4. `ss_ee = X25519(e_s_sk, e_c_pk)` -> verify `ss_ee.was_contributory()` (Silent Drop on small-order/all-zero point) -> `MixKey(ss_ee)` -> key `k3` (zeroized immediately)
5. `MixHash(ct_pq_e)` -> `MixKey(ss_pq_e)` -> key `k4`
   *(Four independent secrets are now mixed into `ck`: `ss_es`, `ss_pq_s`, `ss_ee`, `ss_pq_e` — delivering both Implicit Hybrid PQ Server Auth AND True Post-Quantum Forward Secrecy!)*
6. `server_meta (40B)`: `server_session_id (8B) || assigned_tun_v4 (4B) || assigned_tun_v6 (16B) || keepalive_sec (2B) || active_shell (1B) || padding_profile (1B) || rekey_mb (4B) || reserved (4B = 0x00000000)` (clients MUST enforce `server_meta.active_shell == expected_shell` via `try_finalize_for_shell` / `finalize_for_shell`, returning `SilentDrop` on any S2C cross-shell mismatch)
7. `enc_meta = AEAD_Enc(k4, nonce=0, server_meta)` (`56 B`)
8. Derive 5 transport keys (`160 B` XOF): `(tx_c2s, tx_s2c, ratch_key, sid_key, hp_key) = BLAKE3_KEYED_XOF_160(ck, "morphpq.v1.transport" || h)`
9. Zeroize `e_s_sk`, `ss_es`, `ss_pq_s`, `ss_ee`, `ss_pq_e`, `ck`.

```text
Offset   Size    Field
0        1       msg_type = 0x02 (ServerHello)
1        3       reserved = 0x000000 (bound in transcript via MixHash(ServerHello[0..4]))
4        8       handshake_id (echoed)
12       32      e_s_pk (server ephemeral X25519 PK)
44       1568    ct_pq_e (ML-KEM-1024 ciphertext to client ephemeral e_c_pq_pk)
1612     56      enc_meta (AEAD encrypted server_meta + 16B tag)
1668     16      mac1
Total = 1,684 bytes (2 UDP frames of 870B each; zero amplification: 1,740B << 3,400B)
```

---

## 5. Transport Data, `hp_key` Header Protection, Ratchet PFS & L3 Isolation

### 5.1 Transport Packet Layout (Shell 0 — Raw PQ-UDP)
To prevent passive observers from tracking plaintext packet counters or session uptime at `+0 B` extra header-protection cost (`35 B` total Shell 0 wire overhead = `32 B` outer header/tag + `3 B` inner framing header; `54 B` on Shell 1), MorphPQ applies domain-separated QUIC-style header protection to bytes `[8..16]` keyed by `hp_key` (`HIGH-09`), paired with a hard `MAX_TRANSPORT_COUNTER = 2^64 - 8,193` nonce-exhaustion guard (`HIGH-08`):

```text
hp_mask        = BLAKE3_KEYED(hp_key, "morphpq.v1.hp" || rotating_sid || poly1305_tag)[0..8]
masked_counter = counter_le ^ hp_mask

Offset   Size    Field
0        8       rotating_sid (ephemeral opaque Session ID, rotated every 60s via sid_key)
8        8       masked_counter (u64_le counter XOR hp_mask; unmasked before AAD/nonce/2048-bit ReplayWindow)
16       N       ciphertext = XChaCha20Poly1305(key, nonce=0^16 || counter_le, ad=rotating_sid || counter_le, pt)
16+N     16      poly1305_tag
Overhead = 35 bytes total on Shell 0 (32 B outer [8+8+16] + 3 B inner [flags+len]; 54 B on Shell 1)
```

Inner plaintext `pt`:
```text
Offset   Size    Field
0        1       frame_flags:
                   bit 0 (0x01): has_padding    [Active v1.0 / v3.0 — FRAME_FLAG_PADDED]
                   bit 1 (0x02): ratchet_sync   [Active v1.0 / v3.0 — FRAME_FLAG_RATCHET_ACK]
                   bit 2 (0x04): relay          [Active v3.0 — FRAME_FLAG_RELAY: MPR1 / MPR2 1,180 B capsule]
                   bit 3 (0x08): keepalive      [Active v1.0 / v3.0]
                   bit 4 (0x10): path_challenge [Active v1.0 / v3.0 — 8 B roaming token]
                   bit 5 (0x20): path_response  [Active v1.0 / v3.0 — 8 B echoed token]
                   bit 6 (0x40): chaff          [Active v2.0 / v3.0 — 128..=1,180 B DAITA / morphology cover frame]
                   bit 7 (0x80): pq_rekey       [Active v2.0 / v3.0 — 808 B In-Band PQ-PCS micro-fragment]
1        2       inner_len (u16_le, actual payload length; 3 + inner_len <= pt.len())
3        L       raw IPv4/IPv6 packet, MPR1/MPR2 relay capsule (0x04), 8 B path token, or 808 B PQ-PCS chunk
3+L      P       deterministic keyed padding bytes (governed by Anti-AI Profile / Morphology Synthesis)
```
Control & relay flags (`0x04`, `0x08`, `0x10`, `0x20`, `0x40`, `0x80`) are mutually exclusive and MAY combine only with `0x01` (`FRAME_FLAG_PADDED`) and/or `0x02` (`FRAME_FLAG_RATCHET_ACK`). Zero-allocation `#![no_std]` `PacketArena<SLOTS>` (`seal_transport_packet_into` / `open_transport_packet_in_place`) seals and opens all frames with `0` per-packet heap allocations.

### 5.2 Anti-AI Traffic Shaping Profiles & DAITA `BurstShaper` (`Active v2.0`)
- **Profile 0 (`Gaming`):** `P = 0` (zero padding, minimal latency/jitter).
- **Profile 1 (`Balanced / Workflow`):** Pad `3 + L` up to next `64-byte` multiple (clamped to `MTU_SAFE_PAD_CEILING = 1,180 B`) + deterministic keyed `0..=63 B` jitter (`BLAKE3_KEYED(hp_key, "morphpq.v1.pad" || sid || ctr)`).
- **Profile 2 (`Max Privacy`) + `BurstShaper` (`Off / Adaptive / Paranoid`):** Pads live frames into jittered MTU-safe bands AND emits variable-length (`128..=1,180 B`) AEAD-authenticated `FRAME_FLAG_CHAFF (0x40)` cover frames scheduled by a `#![no_std]` zero-float BLAKE3-PRNG `BurstShaper` (`--daita <off|adaptive|paranoid>` in `morphpq-cli`; automatically activated under `VpnMode::MaxPrivacy` in `morphpq-ffi`). `Adaptive` extends burst tails (`50..250 ms`) + low-rate idle cover pulses; `Paranoid` maintains continuous bidirectional cover noise (`15..65 ms`). Chaff frames validate full AEAD + 2048-bit replay windows before discard, never confirm `UNCONFIRMED` tokens, and automatically pause during `3x` unvalidated roaming windows (`[DISC-09..15]`).

### 5.3 Five-Key Symmetric Ratchet, `In-Band PQ-PCS` (`0x80`) & `MorphPQ-Relay` (`"MPR1"`)
- **Fast 5-Key Symmetric Ratchet (`Active v1.0 / v2.0`):** Every **120 seconds** or **512 MiB** transferred, peers advance ALL five transport keys atomically via `BLAKE3_KEYED_XOF_160(ratch_key, "morphpq.v1.ratchet" || u64_le(ratchet_epoch))` -> `(next_ratch_key, next_tx_c2s, next_tx_s2c, next_sid_key, next_hp_key)` across a `64`-shard lock-striped `ShardedSessionTable` (`[DISC-01..08]`, `[DISC-27]`).
- **Epoch Synchronization & Anti-Desync Guard (`Active v1.0 / v2.0`):** O(1) SID dispatch across `[-1, 0, +1]` × `{E-1, E, E+1}` (`10s` `E-1` grace window + `E+2` runaway lock).
- **Zero-Loss `In-Band PQ-PCS` (`FRAME_FLAG_PQ_REKEY = 0x80`, `Active v2.0`):** Every **30 minutes** or **4 GiB** (or on explicit trigger), peers exchange fresh ephemeral `X25519 + ML-KEM-1024` material (`1,608 B` split into `2 x 808 B` order-independent micro-fragments: `0xA1` Init / `0xA2` Resp), reassembled strictly post-AEAD in a monotonic `rekey_id` slot. Both `ss_x`, `ss_pq`, and the full `3,200 B` bidirectional transcript mix into `SessionKeys::inject_pq_rekey`, healing live UDP & TCP tunnels against post-compromise RAM theft with `0` packet loss (`pending_rx_packets` FIFO queue; proved `6/6` in `morphpq_v2_pqpcs_handover_roam.pv`, `[DISC-16..20]`).
- **Zero-Trust Protocol-Native Multi-Hop (`MorphPQ-Relay` / `"MPR1"` & `"MPR2"` `0xA2`, `Active v2.0 / v3.0`):** Supports `Client -> Entry -> Exit` double-encapsulated hybrid PQ tunnels via explicit `FRAME_FLAG_RELAY (0x04)`, `64`-shard `RelaySessionManager`, dual `0x04` node-bound blind tokens, inner TCP `SYN`/`SYN-ACK` RFC 1624 MSS clamping (`1,065 B`) + synthetic `ICMPv4/v6 Packet-Too-Big`, and **`MPR2` (`0xA2`) `1,180 B` constant-envelope `4 ms` isochronous departure pacing + `RELAY_CELL_FLAG_COVER (0x01)` hop-terminated cover cells** defeating Entry-Exit packet-size & inter-arrival correlation (proved `5/5` in `morphpq_v2_multihop_zero_trust.pv` and `5/5` in `morphpq_v3_fork_evident_witness_and_relay.pv`).

### 5.4 Seamless Roaming (`Rotating Session ID`) & L3 TUN Data-Plane Isolation
- The server keys its session table by `rotating_sid = BLAKE3_KEYED(sid_key, "morphpq.v1.sid" || u64_le(sid_epoch))[0..8]` (NOT client IP:port), indexing the `[-1, 0, +1]` clock window (`60s` epochs) and updating on every ratchet step (`sid_key` advances with `E -> E+1`).
- When a non-empty packet or `FRAME_FLAG_PATH_CHALLENGE` arrives from a new source IP/port (Wi-Fi <-> 5G), passes `is_valid_outer_peer_addr` (blocking virtual TUN CIDRs, server own listener sockets/host IPs, cloud IMDS, NAT64, and reserved ranges against $2^k$ self-tunneling loops), and **passes `hp_key` unmasking, AEAD tag verification, and 2048-bit `ReplayWindow` commit**, the server atomically updates `peer_addr`, rotates the session's `Shell 1` server-to-client QUIC `DCID` (`quic_s2c_dcid`), echoes `FRAME_FLAG_PATH_RESPONSE` if a client `PATH_CHALLENGE` was sent, and issues a fresh 8-byte server `FRAME_FLAG_PATH_CHALLENGE` under a `3x` RFC 9000 §8.1 anti-amplification downlink budget until the client confirms via `FRAME_FLAG_PATH_RESPONSE`.
- Empty keepalives (`FRAME_FLAG_KEEPALIVE` with `inner_len == 0`) refresh `last_activity` on an already-active endpoint and MUST NEVER mutate `peer_addr`; clients initiating a network transition (`roam_udp` / `roam_network`) MUST transmit an 8-byte `FRAME_FLAG_PATH_CHALLENGE` expanded to `MTU_SAFE_PAD_CEILING` (`1,180 B` inner -> `1,212 B` Shell 0 / `1,231 B` Shell 1 `>= 1,200 B` per RFC 9000 §8.2) immediately after socket rebind, `conn_dcid` rotation, and local ratchet advance.
- **Server L3 TUN Isolation, Host-IP Shield & IPAM Hygiene (`Active v1.0`):** Every decrypted client IPv4/IPv6 packet MUST pass strict source-IP anti-spoofing (matching the session's assigned IPAM lease) AND egress destination isolation blocking client-to-client VPN pool CIDR traffic, server own listener/host IPs, cloud IMDS (`169.254.0.0/16`, Alibaba `100.100.100.200`, AWS IPv6 `fd00:ec2::254`), loopback, link-local, multicast, NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), Teredo (`2001:0::/32`), SIIT/IPv4-compat, `198.18.0.0/15`, Class E (`240.0.0.0/4`), IPv4-mapped IPv6 equivalents, and (by default) RFC 1918 / CGNAT (`100.64.0.0/10`) / `192.0.0.0/24` / IPv6 ULA ranges, mirrored in Linux `nftables` (`input`/`forward`/`output` TUN isolation). Downlink-only traffic NEVER refreshes session idle timers; TCP Shell 2/3 enforce authenticated uplink `idle_timeout` deadlines and drop after `8` consecutive invalid AEAD frames. Released IPAM leases enter a **`120s` quarantine** before reuse (while unconfirmed 0-packet leases recycle immediately via `release_unconfirmed`), and an **`IDLE_SWEEP_INTERVAL = 10s`** reaper reclaims idle sessions.
- **Shell-Aware Outer-MTU Budget, Bidirectional TCP MSS Clamping & TCP-over-TCP CoDel AQM (`Active v1.0`):** While OS virtual TUN interfaces keep `1,280 B` MTU so IPv6 stays enabled (RFC 8200 §5), both client (`morphpq-ffi`) and server (`morphpq-cli`) clamp IPv4 and IPv6 TCP `SYN` / `SYN-ACK` Maximum Segment Size options in place (with incremental RFC 1624 checksum updates across both even and odd `NOP`-shifted offsets) to the shell-aware inner budget over `1,280 B` outer IPv6/CGNAT links: **`1,197 B` (`Shell 0`)**, **`1,178 B` (`Shell 1` -> `1,178 + 54 = 1,232 B` IPv6 UDP ceiling)**, **`1,150 B` (`Shell 2`)**, and **`1,143 B` (`Shell 3`)**, backed by RFC 1191 / RFC 4443 ICMP Packet-Too-Big synthesis. On TCP-based shells (`Shell 2` and `Shell 3`), per-session downlink queues enforce **RFC 8289 CoDel + Head-Drop AQM** (`128` packets / `128 KiB` cap, `20 ms` target / `100 ms` interval, `250 ms` hard stale head eviction) and single-write coalesced WebSocket continuation framing (`> 1,600 B` only) to eliminate standing-queue bufferbloat and TCP-over-TCP retransmission meltdown.

### 5.5 Formal State Machine, Normative Timers & Edge-Case Transitions

#### 5.5.1 Client & Server Protocol States
```text
Client States:
  C0_DISCONNECTED
    --[initiate ClientHello (3 frags, RTO 250..750ms)]--> C1_HANDSHAKING
  C1_HANDSHAKING
    --[rx valid CookieReply (76 B, attempt == 0)]-------> C2_COOKIE_RETRY (rebuild ClientHello + mac2)
    --[RTO expiry < timeout: re-fragment same ch_bytes]-> C1_HANDSHAKING (fresh CSPRNG frag_nonce)
    --[rx forged/corrupt ServerHello: try_finalize Err]-> C1_HANDSHAKING (non-destructive SilentDrop)
    --[rx authentic ServerHello (2 frags)]--------------> C3_ESTABLISHED (E=0, tx_ctr=1)
    --[timeout expired in AdaptiveAuto]-----------------> escalate Shell 0 -> 1 -> 2 -> 3
  C3_ESTABLISHED
    --[120s or 512 MiB or roam: !ratchet_sync_pending]--> C4_RATCHET_SYNC_PENDING (E -> E+1, save E-1 10s)
    --[rx peer E+1 packet: AEAD + replay OK]------------> C3_ESTABLISHED (commit E+1, save E-1 10s)
    --[roam_network / roam_udp]-------------------------> rebind UDP, rotate C2S DCID + ratchet, tx PATH_CHALLENGE
    --[rx PATH_CHALLENGE (8 B)]-------------------------> tx PATH_RESPONSE (8 B)
  C4_RATCHET_SYNC_PENDING
    --[force_ratchet / timer while pending]-------------> C4_RATCHET_SYNC_PENDING (E+2 runaway lock holds E)
    --[rx peer packet under Current E]------------------> C3_ESTABLISHED (ratchet_sync_pending = false)
    --[disconnect / fatal TCP error / ctr > MAX_CTR]----> C0_DISCONNECTED (zeroize all keys)

Server Session States:
  S0_PRE_AUTH (ReassemblyRing / Shell2 Pre-Auth Sem / Shell3 Pre-Auth Sem — zero IPAM/session slot)
    --[mac1 OK, cookie active & mac2 missing/stale]-----> tx stateless CookieReply (76 B), stay S0_PRE_AUTH
    --[duplicate ClientHello in 30s HandshakeRetryCache]-> replay cached ServerHello frags, stay S1/S2
    --[3-frag ClientHello + Auth + IPAM OK]-------------> S1_UNCONFIRMED (confirmed_rx = 0, validated_peer_addr = src)
  S1_UNCONFIRMED
    --[same token escalates to higher shell within 30s]-> atomic CAS UNCONFIRMED -> HANDING_OVER, tear down old slot
    --[first valid L3 TUN uplink packet]----------------> S2_ESTABLISHED_VALIDATED (confirmed_rx >= 1; token permanently spent)
  S2_ESTABLISHED_VALIDATED
    --[non-keepalive packet from new valid outer IP]----> S3_ROAMING_UNVALIDATED (token-bucket >= 1, rotate S2C DCID,
                                                          tx PATH_CHALLENGE, enforce 3x downlink byte cap)
  S3_ROAMING_UNVALIDATED
    --[rx matching PATH_RESPONSE (8 B) or return to
       prior validated_peer_addr]-----------------------> S2_ESTABLISHED_VALIDATED (lift 3x cap)
    --[uplink idle >= 180s or 8 invalid TCP AEAD frames]-> S4_EVICTED (zeroize keys; 120s IPAM quarantine if confirmed_rx > 0)
```

#### 5.5.2 Normative Timers, Windows & Bounds
| Parameter | v1.0 Value | Enforcement & Edge-Case Rule |
| :--- | :--- | :--- |
| **Handshake Clock Skew (`MAX_CLOCK_SKEW_SECS`)** | `±30 s` | `\|now_unix - client_ts\| <= 30`; Direct-PSK uses 2 × `65 s` rotating `h3` buckets + `65 s` monotonic quarantine on `> 1` bucket backward NTP step |
| **Stateless Cookie Rotation** | `120 s` (2 buckets) | Current + previous secret accepted; `>= 240 s` idle gap refreshes both secrets simultaneously |
| **UDP Handshake Fragment RTO** | `250 ms .. 750 ms` | Re-fragments identical `ClientHello` with fresh CSPRNG `frag_nonce`s; hits server `ReassemblyRing` idempotently or `30 s` `HandshakeRetryCache` without burning Blind-Schnorr tokens |
| **`ReassemblyRing` TTL & Quotas** | `2.0 s` (`4,096` global / `64` subnet / `16` IP) | Stack pre-MAC before unmasking; heaviest-subnet + `1/3`-fragment eviction priority protects `2/3`-complete handshakes |
| **Cross-Shell Handover & Retry Cache TTL** | `30 s` (`1,024` entries) | Strictly monotonic forward shell escalation (`0 -> 1 -> 2 -> 3`) permitted ONLY while `rx_packets == 0` (`UNCONFIRMED`) |
| **`Rotating Session ID` Epoch & Window** | `60 s`, `[-1, 0, +1]` | O(1) lookup across `3` clock epochs × `{E-1, E, E+1}` (`<= 9` indexed SIDs/session), strictly `1` AEAD attempt per packet |
| **5-Key Symmetric Ratchet & `E-1` Grace** | `120 s` or `512 MiB`; `10 s` grace | Advances `(ratch_key, tx_c2s, tx_s2c, sid_key, hp_key)`; `E+2` lock holds until peer confirms `E`; simultaneous C2S/S2C ratchets converge at `Current (E)` while delayed `E-1` frames open via `prev_ratchet` |
| **Roaming Bucket & Anti-Amplification** | `1 / 2 s` (burst `3`), `3x` cap | Empty keepalives cannot roam; client `PATH_CHALLENGE` expands to `1,180 B` inner (`>= 1,200 B` UDP per RFC 9000 §8.2) while server unvalidated control replies seal unpadded (`43 B`) |
| **Shell-Aware Inner MTU & TCP MSS** | `1,197 / 1,178 / 1,150 / 1,143 B` | Effective inner L3 budgets over `1,280 B` outer IPv6/CGNAT links (`Shell 0/1/2/3`); bidirectional RFC 1624 IPv4/IPv6 TCP `SYN`/`SYN-ACK` MSS clamping |
| **TCP-over-TCP Downlink AQM (CoDel)** | `128 pkts / 128 KiB`, `20 ms` / `100 ms` | Head-Drop on overflow + `250 ms` hard stale head sweep + RFC 8289 CoDel standing-queue drop on `Shell 2` & `Shell 3` |
| **Transport Counter Ceiling** | `2^64 - 8,193` | Hard AEAD fail-closed guard + `2,048`-bit sliding `ReplayWindow` verified strictly post-AEAD (`SilentDrop` on any forged ciphertext/tag) |
| **Session Idle & IPAM Quarantine** | `180 s` idle / `120 s` quarantine | Uplink-only refresh (downlink floods never extend lifetime); unconfirmed `0`-packet leases recycle immediately |

---

## 6. Polymorphic Wire Shells (`morphpq-wire`)

All shells wrap the exact binary frames defined in Sections 4 and 5 without reducing cryptographic strength:

| Shell | ID | Honest Wire Behavior (v1.0) | Active Probing Defense |
| :--- | :--- | :--- | :--- |
| **Shell 0 (`RawUdp`)** | `0x00` | Raw Section 4/5 frames over UDP. Designed for lowest latency/overhead (e.g., gaming) — **not a stealth/anti-DPI mode**. | Silent Drop on invalid `frag_mac` / `mac1` / AEAD; `SocketAddr`-keyed `ReassemblyRing` (`16` slots/IP, `64`/subnet) |
| **Shell 1 (`QuicV1Mask`)** | `0x01` | **Stateful RFC 9000 / RFC 9001 / RFC 9221 `2x Initial + 3x 0-RTT -> Retry -> Legal ServerHello + 0xE0 Handshake -> 1-RTT` Parity (`Active v3.3`):** Client handshake emits `5` UDP datagrams (`1,200..=1,232 B`): `2 x QUIC Initial (0xC0, PN=0/1)` carrying a genuine Chrome 133+ HTTP/3 `ClientHello` (`~1,700..1,800 B` split at polymorphic `c0_split` in `920..=992 B`, canonical FIPS 203 `ML-KEM-768` + `X25519` `0x11EC` `1,216 B`, authentic RFC 9180 HPKE `ClientECH 0xFE0D` `144..=240 B` ciphertext / `186..=282 B` body, `0x002A early_data`, `0x0039 quic_transport_parameters`, and `ObfsKey`-bound `0x0029 pre_shared_key` binder) plus `3 x QUIC 0-RTT (0xD0)` carrying `WIRE_CLIENT_FRAG[0..3]` inside RFC 9221 `DATAGRAM_WITH_LEN (0x31)` under `Rfc9001PacketKeys::derive_0rtt` (~20 ns stack `c_scid` MAC). `CookieReply` (`76 B`) travels as a `115 B` RFC 9000 §17.2.5 `QUIC Retry (0xF0)` with official `RFC9001_RETRY_KEY_V1` `AES-128-GCM` Integrity Tag; server emits an RFC 8446-legal `1,184 B` `ServerHello` (`0x002B`, `0x0029`, `0x0033 = 0x11EC`, zero plaintext `0x0039`) across `Server Initial PN=0` (`ServerFrag(0)`) and coalesced `[91 B Server Initial PN=1 \|\| Server Handshake 0xE0]` (`TLS 1.3 Finished + ServerFrag(1)`, `<= 1,121 B`), followed by client `[Client Handshake 0xE0 (92 B) \|\| 1-RTT 0x40]` (`0` extra RTT) and `0x40` `1-RTT` (`54 B` overhead). | **Lock-Free `InitialGateSketch` (`16 KiB`) + Active-Probe Shield (`CAT-06`):** `512` sets x `4` `AtomicU64` ways require verified `Initial PN=0 & PN=1` (`15s` TTL) before answering `0-RTT` fragments; `>= 1,200 B` foreign QUIC probes receive RFC 9000 `Version Negotiation` or encrypted `Retry` behind `/24` & `/48` subnet sketches (`32/s`) |
| **Shell 2 (`Tls13Decoy`)** | `0x02` | **Live `JA4S` / `HRR` Origin-Calibrated TLS 1.3 + Outer Record AEAD (`Active v3.3`):** On startup (and 300s refresh), `DecoyTlsProfile::calibrate_from_origin` dual-probes `decoy_addr` to mirror its exact `cipher_suite` (`0x1301`/`0x1302`/`0x1303`), wire-order `ServerHello` extensions (`1:1 JA4S` parity), `0x11EC` hybrid vs `HelloRetryRequest (0x001D)` classical `X25519` negotiation (`ClientHello1 -> HRR -> ClientHello2 -> ServerHello`), middlebox `CCS`, `[L_1..L_k]` multi-record `0x17` encrypted server handshake flight boundaries, cipher-matched `53 B` (SHA-256) / `69 B` (SHA-384) `Client Finished`, and post-`Finished` `0x04 NewSessionTicket` records. Active tunnel frames use outer `ring::aead` encryption with RFC 8446 §5.4 zero-padding (`16..=144 B`). | **1-Strike `24 B` Encrypted Fatal `Alert(2, 20)` + Constant-Work Decoy Splice:** First outer AEAD / record / inner-frame tamper emits an exact RFC 8446 `24 B` (`[0x17, 0x03, 0x03, 0x00, 0x13] + 19 B AEAD([2, 20, 0x15])`) fatal `bad_record_mac` alert + immediate `TCP FIN` (1:1 `rustls`/OpenSSL parity); unauthenticated pre-knock probes splice transparently to `decoy_addr` (`0` alerts, `0` RST) |
| **Shell 3 (`WssCdn`)** | `0x03` | Full-duplex (`into_split()`) RFC 6455 binary WebSocket frames over CDN TLS 1.3 (`wss://<host>/<path>`), dynamically splitting `>= 1,500 B` payloads into `2..=4` randomized continuation frames (`opcode=0x00` with interleaved `PING`/`PONG`). Defaults to browser-parity CDN-compatible TLS 1.3 (`build_cdn_compat_tls13_client_config`, avoiding a 3-scheme JA4 anomaly and supporting RSA/ECDSA CDN edges) with Chromium 133 WebSocket Upgrade headers, plus optional strict `ZeroRsaLeafTls13Verifier` (`--strict-zero-rsa-tls` / `set_strict_zero_rsa_tls(true)`). | Handled natively by standard CDN/Nginx fronting; isolated `2,048`-slot pre-auth semaphore |

---

## 7. Blind Token Issuance (`Blind-Schnorr over Ristretto255` — Zero RSA, Offline-Verifiable)

To allow RAM-only VPN nodes to verify authorization tokens **offline using ONLY `issuer_pk_epoch`** (without ever distributing `issuer_sk_epoch` to edge nodes) while preserving **0% RSA** and **information-theoretic unlinkability**, MorphPQ v1.0 uses **64-byte Blind-Schnorr signatures over Ristretto255**:

1. Client authenticates to Control Plane (Google Play / Privacy ID / Web3 SIWE-Solana) and pins the directory-verified `issuer_pk_epoch` (`BlindTokenClient::prepare_pinned`). Rotatable per-node `ObfsKey` values are distributed strictly to authenticated, subscription-entitled clients (`/v1/directory/obfs-keys` and `/v1/tokens/blind-sign`) — never in the public `/v1/directory/signed` payload.
2. **`FPS20` `ROS`-Immune Clause Blind-Schnorr Issuance (`Active v2.0`, Unlimited Concurrency):** To eliminate Wagner's / Benhamouda et al.'s polynomial-time `ROS` forgery attack without imposing the legacy v1.0 `<= 2` open-nonce cap, `IssuerKeypair::start_clause_signing` samples two independent nonces `(k_0, k_1)` (`ClauseIssuerNonce`) and returns `CLAUSE_COMMITMENTS (64 B) = R_0 || R_1`. (Legacy 2-move endpoints remain backward-compatible under their `<= 2` per-shard ROS guard.)
3. `ClientClauseBlindSession::blind` / `blind_for_server` samples two independent blinding pairs `(alpha_b, beta_b)` for `b in {0, 1}`, computes `R'_b = R_b + alpha_b * G + beta_b * PK` (rejecting identity), derives challenges `c'_b` (`"morphpq.v1.blindschnorr.c"` for `0x01` or `"morphpq.v1.blindschnorr.bound.c"` with `BLAKE3(S_bundle)` for `0x04`), and sends `CLAUSE_CHALLENGES (64 B) = (c'_0 + beta_0) || (c'_1 + beta_1)`.
4. `IssuerKeypair::sign_clause_blinded` rejects degenerate challenges (`c_0 == c_1` or `R_0 == R_1`), draws a uniform CSPRNG branch bit `b <- {0, 1}`, selects `(k_b, c_b)` via branchless constant-time `ct_select_32`, computes `s_b = k_b + c_b * issuer_sk_epoch`, zeroizes `(k_0, k_1)`, and returns `CLAUSE_RESPONSE (33 B) = b (1 B) || s_b (32 B)` (`[DISC-34..36]`).
5. Client unblinds branch `b` (`s' = s_b + alpha_b`), verifies `s' * G == R'_b + c'_b * PK` in constant time, and outputs the wire-identical **64-byte token** `T = R'_b (32B) || s' (32B)` directly into `AuthPayload.credential`.
6. **Offline Node Verification, Atomic Rollback, Cross-Shell Handover & Quantum Boundary:** The VPN node's zero-secret-key `EpochVerifier` verifies `s' * G == R' + c' * PK` offline using **ONLY public `issuer_pk_epoch`**, enforces monotonic epoch rotation, rolls back unallocated token spends, and restricts `30s` cross-shell handover (`Shell 0 -> 1 -> 2 -> 3`) strictly to `UNCONFIRMED` (`rx_packets == 0`) sessions.
   - **Unlinkability (Information-Theoretic) & `ROS` Immunity (AGM + ROM):** `(alpha_b, beta_b)` provide information-theoretic issuer-to-edge unlinkability, while `FPS20` `1-of-2` cut-and-choose eliminates concurrent `ROS` linearization (`512+` concurrent open sessions verified in `morphpq-auth`).
   - **Quantum Unforgeability Closure (`AUTH_MODE_PQ_COHORT_PASS = 0x05`, `Faz T`):** Classical `0x02 / 0x04` Ristretto255 blind tokens are complemented in v3.2 by CRQC-resistant NIST FIPS 204 `ML-DSA-87`-signed `BLAKE3` Merkle cohort passes (`morphpq-auth::pq_ticket`). Subscribers reveal `(cohort_id[8] || leaf_index[2] || leaf_salt[22] || pass_preimage[32]) = 64 B` directly inside `AuthPayload.credential` (`0` PMTU overhead), preserving `2^K` (`<= 4,096`) cohort unlinkability and post-quantum admission soundness under a full Quantum Shor oracle (`morphpq_pq_resumption_and_admission.pv`).

### 7.2 `< 60 ms` `1 + 1` Single-Datagram Unlinkable `PQ-Resumption` & Multi-Port Agility (`Faz S`)
- **In-Band Ticket Provisioning (`MPQT`):** Authenticated tunnels request (`FRAME_FLAG_KEEPALIVE` + `"MPQTREQ"` `7 B`) and receive `2 x 650 B` (`<< 1,180 B` IPv6 MTU) `"MPQT"` micro-frames reassembling a `1,284 B` `ClientResumptionGrant` containing a `60 B` `XChaCha20-Poly1305` STEK ticket (quantized to `15-minute` coarse buckets with zero user/session ID) and the server's rotating volatile-RAM `ML-KEM-768` subkey (`1,184 B`).
- **Single-Datagram Flight (`0x12 -> 0x13`):** Client emits `WIRE_PQ_RESUME_INIT (0x12)` (`1,212 B` inner; `1,231 B <= 1,232 B` IPv6/5G PMTU in Shell 1 `QuicV1Mask`), mixing `ticket_secret (32 B)` + ephemeral `ML-KEM-768 (32 B)` + ephemeral `X25519 (32 B)` and verifying a `4,096`-slot RAM One-Time-Spend nullifier ring before replying with `WIRE_PQ_RESUME_RESP (0x13)` (`120 B`).
- **Dynamic Multi-Port Agility:** Nodes bind `extra_udp_listen` agility ports sharing the 64-sharded `ShardedSessionTable`; clients call `hop_udp_endpoint` to migrate 5-tuples while rotating outer Shell 1 DCID + inner `rotating_sid` with zero RTT.

### 7.3 `Shell 4` HTTP/3 MASQUE Wire Framing (`RFC 9297` + `RFC 9484` `CONNECT-IP`, `Faz T`)
- `morphpq-wire::shell4_masque` implements canonical RFC 9000 varints (rejecting non-minimal encodings), HTTP/3 Control Stream `SETTINGS (0x04)` (`SETTINGS_ENABLE_CONNECT_PROTOCOL = 0x08`, `SETTINGS_H3_DATAGRAM = 0x33`, RFC 9114 GREASE), QPACK Extended `CONNECT-IP` (`:protocol = connect-ip`, `/.well-known/masque/ip/*/*/`, `capsule-protocol = ?1`), RFC 9484 §4 `ADDRESS_ASSIGN (0x01)` / `ADDRESS_REQUEST (0x02)` / `ROUTE_ADVERTISEMENT (0x03)` capsules, and zero-allocation `H3MasqueDatagramCodec` (`QUIC DATAGRAM 0x31 || VarInt Len || Quarter-Stream-ID || Context-ID 0x00`) over `QuicV1Mask`.

### 7.4 Cure53-Hardened Wire Shells, `JA4S`/ECH Closure & Zero-Tokio `#![no_std]` `Sans-I/O` OEM SDK (`Faz O – Faz V`)
- **Anti-DPI, `0xFE0D` ECH Anomaly Elimination & Live `JA4S` Calibration (`C53-01`, `C53-04`, `Faz V`):** `Shell 1` eliminates oversized `Initial` ECH payloads via a `5`-datagram `2 x Initial (0xC0) + 3 x 0-RTT (0xD0)` flight (`<= 1,232 B`, `144..=240 B` HPKE `ClientECH` ciphertext, canonical FIPS 203 `ML-KEM-768` `< 3329`, `16 KiB` lock-free `InitialGateSketch`, `115 B` RFC 9000/9001 `QUIC Retry 0xF0` cookie, and RFC 8446-legal `ServerHello` without `0x0039` + coalesced `0xE0 Handshake`); `Shell 2` adds live dual-probe `DecoyTlsProfile::calibrate_from_origin` (`1:1 JA4S` wire-order extension parity, `0x11EC` vs `HRR 0x001D` fallback, `[L_1..L_k]` `0x17` flight mirroring, `53 B`/`69 B` `Client Finished`, post-`Finished` `NewSessionTicket`, outer `ring::aead` record encryption, and 1-strike `24 B` encrypted fatal `Alert(2, 20)` + `TCP FIN`); `Shell 3` enforces platform-coherent Chromium 133 headers.
- **Zero-Tokio `Sans-I/O` & C11 ABI (`Faz R`):** `morphpq-core::sans_io` (`SansIoClient`, `SansIoServerSession`, `#![no_std]`, `#![forbid(unsafe_code)]`), `< 1.5 MB` iOS Jetsam `MorphSansIoEngine`, 32-packet vectorized FFI batch pumps (`send_ip_packets_batch` / `recv_ip_packets_batch`), MSVC C11-verified `include/morphpq.h`, disk-persistent `fsync` `BLAKE3`-chained `witness-node` WAL (`C53-02`), and `MorphTunnel` `MPQG` runtime OEM license enforcement (`C53-06`).

---

## 8. Conformance & Verification Checklist
- [x] Formal symbolic verification in ProVerif 2.05 (`formal-proofs/`: **`38/38 is true.`** across **9 models** — v1.0 Core Suite `16/16` + v2.0 `In-Band PQ-PCS`/Roaming/Handover `6/6` + v2.0 Zero-Trust Multi-Hop `"MPR1"` `5/5` + v3.0 Fork-Evident `2-of-2` PQ Witness Transparency Log & `"MPR2"` Cover Relay `5/5` + **v3.2 Quantum-Shor `ML-DSA-87` Cohort Admission (`0x05`) & Single-Datagram `PQ-Resumption` `6/6` [`morphpq_pq_resumption_and_admission.pv`]**)
- [x] Standalone IETF Internet-Draft specification (`draft-morphpq-protocol-00.txt`) synchronized with `SPEC.md` and `test-vectors/suite1_vectors.json`
- [x] Deterministic JSON conformance vectors (`test-vectors/suite1_vectors.json`) + `Faz A..U` (`C53-01..06`, `#![no_std]` `Sans-I/O`, MSVC `cl.exe /std:c11 /W4` `include/morphpq.h`, `< 60 ms` Single-Datagram `PQ-Resumption`, Multi-Port Agility, `Shell 4` HTTP/3 MASQUE, `ML-DSA-87` Cohort Pass, and `cargo clippy --workspace --all-targets -- -D warnings`)
- [x] Structure-aware fuzz targets (`fuzz/fuzz_targets/*.rs` across all 5 targets) + `36,000+` deterministic in-workspace adversarial/property mutations (`morphpq-wire` + `morphpq-cli`)
- [ ] Reproducible 2-VPS live WAN benchmarks vs. WireGuard / OpenVPN / VLESS+Reality (`infra/benchmarks/`, pending live 2-VPS execution)
