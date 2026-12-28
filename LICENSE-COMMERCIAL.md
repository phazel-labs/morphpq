# MorphPQ Hybrid Open-Core OEM & Enterprise Commercial License Policy

**Licensor:** Phazel Labs (`[Legal Entity — Pre-GA Registration]`)  
**Registered Address & Jurisdiction:** `[Legal Entity — Pre-GA Registration]`  
**Governing Law & Venue:** `[Legal Entity — Pre-GA Registration]` (finalized in the executed Commercial Master License Agreement prior to General Availability)  
**Commercial & OEM Licensing Contact:** `licensing@morphpq.org`  
**Security Advisories:** `security@morphpq.org`

> **Policy Notice:** This document summarizes Phazel Labs' Hybrid Open-Core licensing boundaries and commercial offerings. It is **not** a self-executing commercial grant. Production commercial rights, pricing, service-level commitments, and IP indemnification take effect strictly upon execution of a bilateral Commercial OEM or Enterprise Master License Agreement (MSA / EULA) with `[Legal Entity — Pre-GA Registration]`.

---

## 1. Hybrid Open-Core Licensing Architecture (4-Layer Boundary)

MorphPQ deliberately separates the **open cryptographic protocol standard** from **commercial anti-DPI SDKs, high-throughput enterprise servers, and proprietary control-plane products**:

| Layer | Components / Scope | License | Commercial License Required? |
| :--- | :--- | :--- | :--- |
| **Layer 1 — Protocol Standard & Minimal Core** | `morphpq-core`, `morphpq-auth`, `SPEC.md`, `test-vectors/`, `formal-proofs/` | **`MIT OR Apache-2.0`** *(future Linux kernel module: `GPL-2.0-only`)* | **No.** Permanently permissive for open-source, commercial, OS kernel, router, and third-party standard adoption. |
| **Layer 2 — Anti-DPI Wire Shells, Reference CLI & Mobile/Desktop SDK** | `morphpq-wire`, `morphpq-cli`, `morphpq-ffi` *(pure 5-crate FOSS release builds without `morphpq-gate`; commercial OEM SDK builds enable `--features commercial-oem-gate`)* | **`AGPL-3.0-or-later OR LicenseRef-MorphPQ-Commercial`** | **Only if** used outside GNU AGPLv3 terms (e.g., proprietary/closed-source linking, App Store/Play Store distribution without AGPLv3 compliance, OEM white-labeling, or enterprise support/indemnification). |
| **Layer 3 — Proprietary Commercial Product** *(private repo)* | `desktop/phazel-desktop`, `backend/`, `node-agent/`, `mobile/`, `web/`, `infra/`, `morphpq-gate` *(OEM commercial gate)* | **`LicenseRef-Proprietary`** | **Yes.** Proprietary Phazel Labs software; not open-sourced. |
| **Layer 4 — Optional Protocol Extensions** *(standalone `morphpq-extensions`)* | `morphpq-msg`, `morphpq-vault`, `morphpq-chain` | **`AGPL-3.0-or-later OR LicenseRef-MorphPQ-Commercial`** | **Only if** integrated into closed-source products outside AGPLv3 terms. |

See [LICENSE](LICENSE) for full repository-level mapping and [TRADEMARKS.md](TRADEMARKS.md) for AGPLv3 §7(e) / Apache-2.0 §6 trademark restrictions.

---

## 2. When You Need a Commercial License (and When You Do Not)

### Free Open-Source Use (No Commercial License Required)
- Implementing or embedding **Layer 1** (`morphpq-core`, `morphpq-auth`, `SPEC.md`, `test-vectors/`) in any open-source or commercial product under **`MIT OR Apache-2.0`**.
- Auditing, modifying, self-hosting, or redistributing **Layer 2** (`morphpq-wire`, `morphpq-cli`, `morphpq-ffi`) strictly in compliance with **GNU AGPLv3** ([LICENSE-AGPL-3.0](LICENSE-AGPL-3.0)), including prominent network-interaction source disclosure for modified deployments (AGPLv3 §13) and full respect for Phazel Labs trademarks ([TRADEMARKS.md](TRADEMARKS.md)).

### Commercial License Required (`LicenseRef-MorphPQ-Commercial`)
You must obtain a written Commercial License from Phazel Labs if you wish to:
1. Statically or dynamically embed Layer 2 crates (`morphpq-wire`, `morphpq-ffi`) or Layer 4 extensions into **closed-source / proprietary** VPN applications, fintech/Web3 wallets, telecom products, or embedded appliances without releasing your combined application under GNU AGPLv3;
2. Distribute proprietary mobile apps on **Apple App Store** (`NEPacketTunnelProvider` static linkage / App Store DRM restrictions) or **Google Play** (`VpnService` JNI `.so` linkage) free of AGPLv3 copyleft obligations;
3. Deploy Phazel Labs' proprietary enterprise modules (Zero-MPL C-ABI OEM SDK, eBPF/XDP Enterprise Server, Enterprise Control Plane, or Live Anti-DPI Profile Feeds); or
4. Display the **`MorphPQ Certified`** mark or receive contractual SLA, embargoed security advisories, and IP indemnification.

---

## 3. Commercial OEM & Enterprise Offerings

Commercial licensing is structured around hard-to-replicate production infrastructure, compliance guarantees, and ongoing censorship intelligence:

1. **Commercial OEM Mobile/Desktop/C SDK (`morphpq-ffi` & Planned Zero-MPL `morphpq-cabi`) + Offline Hybrid PQ License Gate (`morphpq-gate`):**
   - Native mobile, desktop, and C99/C++20 SDK (`include/morphpq.h` over `morphpq-ffi`) targeting Apple `NEPacketTunnelProvider` (XCFramework), Android `VpnService` (NDK `.so` / AAR), Windows Wintun, macOS `utun`, and Linux TUN, gated at startup and across active sessions by offline `MPQG` v1 binary commercial grants verified against a compiled-in `Ed25519 + NIST FIPS 204 ML-DSA-87` authority anchor in `morphpq-gate` (zero telemetry / zero network call-home; `OpenSourceAgplv3` mode remains frictionless by default).
   - **MPL-2.0 Pass-Through & Zero-MPL Roadmap:** Current `morphpq-ffi` and `include/morphpq.h` wrap UniFFI (`uniffi_core`, `MPL-2.0`) and remain subject to the `MPL-2.0 §3.2` source notice in §4. A standalone Zero-MPL `cbindgen` C-ABI target (`morphpq-cabi` with zero `uniffi` linkage) is planned as an enterprise commercial build for OEMs with strict procurement bans on weak-copyleft dependencies.
2. **eBPF / XDP Enterprise Server Data Plane:**
   - High-throughput kernel-accelerated (`eBPF/XDP` & `io_uring`) MorphPQ server data plane engineered for multi-10Gbps carrier, ISP, and commercial VPN fleets beyond the userspace `morphpq-cli` reference server.
3. **Enterprise Control Plane & Distributed Blind-Token Issuer:**
   - Multi-region HSM/KMS-backed ROS-safe Blind-Schnorr token issuance cluster, zero-downtime `ObfsKey` and epoch orchestration, RBAC, SSO/SCIM, automated node draining/telemetry, and verifiable RAM-only compliance automation.
4. **Live Adaptive Anti-DPI & Censorship Profile Feeds:**
   - Continuously maintained, field-validated TLS 1.3/QUIC/MASQUE/CDN camouflage profiles, JA4 fingerprint tracks, and censorship-escalation rule feeds (distinct from static open-source Shell 0–4 templates).
5. **`"MorphPQ Certified"` Conformance & Trademark License:**
   - Written trademark authorization under [TRADEMARKS.md](TRADEMARKS.md) upon passing official `MorphPQ-Suite-1` conformance testing.
6. **Enterprise SLA, Embargoed Security Advisories & IP Indemnification:**
   - Priority patch access prior to public disclosure, contracted engineering SLAs, custom protocol/shell integration support, and commercial IP indemnification (available under executed Enterprise MSA following independent third-party cryptographic audit and v1.0 GA).

---

## 4. Mandatory Third-Party Open-Source Attribution Schedule

> **Important Legal Carve-Out:** A Commercial License from Phazel Labs replaces **only** Phazel Labs' `AGPL-3.0-or-later` license on Phazel Labs-authored code. Phazel Labs **does not own and cannot waive** third-party upstream open-source licenses.

All commercial OEM and enterprise licensees distributing compiled MorphPQ binaries or SDKs MUST retain [NOTICE](NOTICE) and [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) and comply with the following pass-through obligations where the corresponding crate is linked:

| Dependency | Version (`Cargo.lock`) | Upstream License | Mandatory Commercial Pass-Through Obligation |
| :--- | :---: | :--- | :--- |
| `uniffi` / `uniffi_core` (8 crates, `morphpq-ffi` only) | `0.28.3` | **`MPL-2.0`** | **MPL-2.0 §3.2:** Include notice and link to unmodified `uniffi` v0.28.3 source (`https://github.com/mozilla/uniffi-rs/tree/v0.28.3`). *Eliminated when licensing the Zero-MPL C-ABI OEM SDK.* |
| `webpki-roots` (`morphpq-wire` Shell 3 WSS only) | `1.0.12` | **`CDLA-Permissive-2.0`** | **CDLA-Permissive-2.0 §2.1:** Include the verbatim agreement text (reproduced in `THIRD_PARTY_LICENSES.md`). |
| `ring` (`morphpq-wire` Shell 3 WSS only) | `0.17.14` | **`Apache-2.0 AND ISC`** | Retain Brian Smith ISC notice and Apache-2.0 attribution (`NOTICE` / `LICENSE-APACHE`). |
| `tun-rs`, `route_manager` | `2.8.20`, `0.2.18` | **`Apache-2.0`** | Retain Apache-2.0 license text and attribution (`NOTICE` / `LICENSE-APACHE`). |
| `fips203`, `fips204`, `fips205` (`ML-KEM`, `ML-DSA`, `SLH-DSA` pure-Rust NIST PQ crates) | `0.4.3`, `0.4.6`, `0.4.1` | **`MIT OR Apache-2.0`** | Retain upstream IntegrityChain MIT/Apache-2.0 attribution (`NOTICE` / `THIRD_PARTY_LICENSES.md`). |
| `blake3` | `1.8.9` | **`CC0-1.0 OR Apache-2.0`** | Public domain (`CC0-1.0`) or Apache-2.0 attribution. |
| `curve25519-dalek`, `ed25519-dalek`, `x25519-dalek`, `subtle` | `4.1.3`, `2.2.0`, `2.0.1`, `2.6.1` | **`BSD-3-Clause`** | Retain copyright notices and BSD-3-Clause disclaimer (`THIRD_PARTY_LICENSES.md`). |
| `rustls-webpki`, `untrusted`, `libloading` | `0.103.17`, `0.9.0`, `0.9.1` | **`ISC`** | Retain copyright notices and ISC disclaimer (`THIRD_PARTY_LICENSES.md`). |
| `unicode-ident` | `1.0.27` | **`(MIT OR Apache-2.0) AND Unicode-3.0`** | Retain Unicode, Inc. copyright and Unicode License v3 text (`THIRD_PARTY_LICENSES.md`). |
| `encoding_rs` | `0.8.44` | **`(Apache-2.0 OR MIT) AND BSD-3-Clause`** | Retain Mozilla Foundation / WHATWG attribution (`THIRD_PARTY_LICENSES.md`). |

---

## 5. Pre-GA Status, Warranties & Inquiries

- **Release Candidate Notice:** MorphPQ is currently at `v1.0.0-rc.1`. Independent third-party cryptographic audit and corporate entity registration (`[Legal Entity — Pre-GA Registration]`) are scheduled prior to `v1.0.0` General Availability.
- **No Implied Warranty:** Unless expressly superseded by an executed written Commercial Agreement, all software and documentation are provided **"AS IS"** without warranty of any kind, express or implied.
- **Contact:** To discuss OEM white-labeling, Zero-MPL C-ABI SDK licensing, eBPF/XDP enterprise deployment, or `"MorphPQ Certified"` conformance, contact **`licensing@morphpq.org`**.
