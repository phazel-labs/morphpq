# MorphPQ Optional Extension Profiles (Audit-Hardened Modules — `AUDIT-FIX-6`)

> **Architectural Rule:** The core VPN protocol (`morphpq-core` + `MorphPQ-Tunnel` in [SPEC.md](SPEC.md)) has **zero dependency** on any extension below. Each extension is an opt-in standalone crate (`AGPL-3.0-or-later OR LicenseRef-MorphPQ-Commercial`) consuming `morphpq-core` / `morphpq-auth` via strict BLAKE3 domain separation (`"morphpq.ext.<name>.*"`), enforcing `#![forbid(unsafe_code)]` and **0% RSA**.

---

## 1. `MorphPQ-Vault` (Web3 Wallet Shield — Implemented in `crates/morphpq-vault`)
**Domain Prefix:** `"morphpq.ext.vault.v1"` · **Status:** Implemented & Hardened (`AUDIT-FIX-6`, `#![forbid(unsafe_code)]`, 0 RSA)  
**Target:** EVM / Solana wallet apps, browser extensions, hardware-key backups.

- **Length-Prefixed Canonical `PQ-HD` Derivation (`pqhd.rs`):** Derives deterministic `Ed25519`, `ML-DSA-87` (FIPS 204), and cold-recovery `SLH-DSA-SHAKE-256f` (FIPS 205) keypairs via explicit length-prefixed canonical inputs (`u32_le(len(seed)) || seed || u32_le(len(path)) || path`) feeding `BLAKE3_DERIVE("morphpq.ext.vault.v1.pqhd", ...)` and FIPS `keygen_from_seed`, with zeroized secret wrappers and strict path validation.
- **OWASP Argon2id Vault & Hedged Hybrid Signer (`keystore.rs`, `hybrid_sign.rs`):** Local `XChaCha20-Poly1305` keystore protected by **OWASP-compliant `64 MiB / 3 iterations / 1 lane` Argon2id** KDF with bounded anti-DoS Argon2 parameter validation on deserialization, paired with **hedged hybrid signing** (`Ed25519 || ML-DSA-87 || optional SLH-DSA-SHAKE-256f` mixing fresh OS randomness + domain-separated canonical transcripts, strict canonical `verify_strict` Ed25519, and zeroized secret-key handling) for dApp auth and multisig approvals.
- **Strict Allowlisted RPC / IP Privacy Shield (`rpc_shield.rs`):** Strips tracking headers using a strict `content-type` / `accept` allowlist, validates CRLF/header-injection and body bounds, and authenticates wallet JSON-RPC / WalletConnect calls using single-use TLS bearer blind tokens (`Blind-Schnorr over Ristretto255`, constant-time verification, zero gas, breaking IP <-> wallet correlation).

---

## 2. `MorphPQ-Msg` (Asynchronous E2E Messaging — Implemented in `crates/morphpq-msg`)
**Domain Prefix:** `"morphpq.ext.msg.v1"` · **Status:** Implemented & Hardened (`AUDIT-FIX-6`, `#![forbid(unsafe_code)]`, 0 RSA)  
**Target:** Asynchronous end-to-end encrypted chat and metadata-resistant messaging.

- **Full Hybrid `Ed25519 + ML-DSA-87` X3DH (`x3dh.rs` — `MorphPQ-X3DH`):** Self-certified hybrid identity keys (`IK`), dual-signed `X25519 + ML-KEM-1024` pre-keys (`SPK`), signed one-time pre-keys (`OPK`), and an initiator hybrid signature binding `epoch_id`, ephemeral keys, and identity transcript. Two-phase OPK-safe verification (`verify_x3dh_init` -> `complete_x3dh` / atomic `respond_x3dh(&mut Option<OneTimePreKeySecret>)`) guarantees forged packets NEVER destroy a victim's `OPK` (`EXT-MSG-04`), paired with a fail-closed per-SPK `X3dhReplayCache` blocking same-epoch and expired OPK-less replays (`EXT-MSG-05`).
- **True Chained PQ Double Ratchet (`ratchet.rs`):** Per-message `XChaCha20-Poly1305` + `BLAKE3` symmetric chain with chained `slot_rk` + `slot_hk` ratcheting on every unidirectional and bidirectional epoch (`EXT-MSG-01`), strict monotonic 64-epoch anti-replay watermark & bitmap (`EXT-MSG-02`), lightweight symmetric frames omitting 3,136 B ML-KEM material on continuation messages (`EXT-MSG-03`), per-direction monotonic epochs with reorder-safe immediate PQ Forward Secrecy purging (`EXT-MSG-07`), and checked integer arithmetic (`EXT-MSG-08`).
- **Sender-Anonymous Bootstrap & Ratcheted Directional Sealed Relay (`sealed.rs`):** `SealedRelayEnvelope` derives per-direction, per-epoch ratcheted mailbox IDs and outer header keys from the PQ-ratcheted `slot_hk` (forward secrecy for outer metadata, `EXT-MSG-06`), enforces atomic pre-validation before spending `morphpq-auth` Blind-Schnorr relay tickets in a stateful `EpochVerifier`, and pads symmetric/ratchet/bootstrap messages into 5 reachable fixed buckets (`256 B / 1 KiB / 4 KiB / 8 KiB / 20 KiB / 32 KiB`, `EXT-MSG-03`). `SealedBootstrapEnvelope` conceals the initiator's identity inside `X3dhInitMessage` + `first_ratchet_msg` with cross-layer sender identity binding (`EXT-MSG-05`). **Honest Threat-Model Note:** Sealed envelopes hide sender/recipient routing metadata from the relay, while network-layer source IP anonymity requires routing over MorphPQ VPN or a mix/onion transport.

---

## 3. `MorphPQ-Chain` (Coin / Token / L2 Crypto Pack — Implemented in `crates/morphpq-chain`)
**Domain Prefix:** `"morphpq.ext.chain.v1"` · **Status:** Implemented & Hardened (`AUDIT-FIX-6`, `#![no_std]`, `wasm32-unknown-unknown`, `#![forbid(unsafe_code)]`, 0 RSA)  
**Target:** Post-quantum L1/L2 rollups, token issuers, and PQ-native smart accounts.

- **Deterministic `no_std` / WASM Verifiers (`verifier.rs`):** Consensus-safe deterministic **RFC 8032 strict canonical Ed25519** (`ed25519_dalek::VerifyingKey::verify_strict` — explicitly **not** ZIP-215 batch-malleable semantics), `ML-DSA-87`, `SLH-DSA-SHAKE-256f`, and hybrid `Ed25519 + ML-DSA-87` verification with domain-separated transcripts and strict key-length/canonical checks for Cosmos/Substrate/Solana/Rollup VMs.
- **External-Anchor Quantum Migration (`migration.rs`):** Dual-signature migration envelope requiring an externally supplied `onchain_committed_anchor` (`[u8; 32]`), domain/chain-ID binding, deadline/expiry enforcement, and monotonic `expected_nonce` check during verification, preventing self-signed anchor forgery and cross-chain/cross-block replay.
- **Hash-Based BLAKE3 `MerkleBatch` Commitment (for External ZK-STARK / Rollup Verifiers) & PQ-Native ERC-4337 v0.7 Digest (`stark_aa.rs`):**
  - **Honest Scope:** `morphpq-chain` computes domain-separated hash-based BLAKE3 Merkle batch commitments and inclusion proofs consumable by **external** ZK-STARK or rollup verifiers; it is **NOT** an in-crate ZK-STARK prover or verifier.
  - **CVE-2012-2459 Protection:** Uses a dedicated `EMPTY_NODE_HASH` for odd-node padding, binds `leaf_count` directly into the finalized batch root, enforces explicit `leaf_index` left/right path validation and bounded proof depth to prevent duplicate-leaf second-preimage malleability and malformed-tree DoS.
  - **ERC-4337 v0.7 PQ-Native Digest:** Computes a canonical length-prefixed 10-field `BLAKE3` digest over all ERC-4337 v0.7 `UserOperation` fields (PQ-native `BLAKE3` domain, distinct from EVM `keccak256`).
