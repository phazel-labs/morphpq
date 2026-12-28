# Contributing to MorphPQ

Thank you for helping audit, fuzz, benchmark, and strengthen **MorphPQ**!

## 1. Engineering Standards (Zero Bloat, Zero Compromise)
- **Zero RSA in Core & Memory Safety:** Zero RSA crates or primitives in `morphpq-core`, `morphpq-auth`, and Shells 0–2 (Shell 3 WSS enforces ECDSA/Ed25519 leaf keys and TLS 1.3 handshake signatures). Maintain `#![forbid(unsafe_code)]` across core protocol crates (`#![deny(unsafe_code)]` in `morphpq-ffi` for UniFFI macro expansion).
- **No Cipher Negotiation:** Do not add runtime cipher-suite negotiation or downgradeable fallbacks to `MorphPQ-Suite-1`.
- **Formal & Vector Parity:** Any wire-format or transcript change MUST simultaneously update [SPEC.md](SPEC.md), [formal-proofs/](formal-proofs/README.md) (`ProVerif` 100% `true`), and [test-vectors/suite1_vectors.json](test-vectors/suite1_vectors.json).
- **SPDX License Headers:** All new source files MUST include a copyright notice and the appropriate `SPDX-License-Identifier` matching the crate's layer in [LICENSE](LICENSE):
  - Layer 1 (`morphpq-core`, `morphpq-auth`): `SPDX-License-Identifier: MIT OR Apache-2.0`
  - Layer 2 (`morphpq-wire`, `morphpq-cli`, `morphpq-ffi`) and Layer 4 extensions: `SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-MorphPQ-Commercial`
- **Zero Warnings:** All pull requests must pass `RUSTFLAGS="-D warnings" cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo check -p morphpq-core --no-default-features`.

## 2. Developer Certificate of Origin (DCO — Provenance Certification Only)
All commits MUST include a `Signed-off-by:` trailer (`git commit -s`) certifying the Linux Foundation **Developer Certificate of Origin (DCO) v1.1** (`https://developercertificate.org/`):

```text
Signed-off-by: Your Name <your.email@example.com>
```

> **Important Legal Distinction:** The DCO certifies **only** authorship and provenance (that you wrote the patch or have the right to submit it under the repository's inbound open-source license). **A `Signed-off-by:` DCO trailer does NOT grant commercial relicensing rights and is NOT a substitute for a Contributor License Agreement (CLA).**

## 3. Binding Individual & Corporate Contributor License Agreement ([CLA.md](CLA.md))
Because MorphPQ Layer 2 (`morphpq-wire`, `morphpq-cli`, `morphpq-ffi`) and Layer 4 extensions are dual-licensed under `AGPL-3.0-or-later` **OR** Phazel Labs Commercial Licenses ([LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md)) — and Layer 1 (`morphpq-core`, `morphpq-auth`) is dual-licensed under `MIT OR Apache-2.0` — **every external pull request requires a signed, binding Harmony-style Contributor License Agreement ([CLA.md](CLA.md)) on record BEFORE merge**:

- **Individual CLA (ICLA — [CLA.md Part I](CLA.md)):** Required for independent individual contributors submitting code authored solely on their own behalf (not owned by an employer). Grants Phazel Labs (`[Legal Entity — Pre-GA Registration]`) a perpetual, worldwide, non-exclusive, royalty-free copyright and patent license (Apache-2.0-style outbound relicensing grant) to distribute the contribution under both the applicable open-source licenses (`MIT`, `Apache-2.0`, `AGPL-3.0-or-later`, and future Linux kernel `GPL-2.0-only`) and Phazel Labs Commercial Licenses, while the contributor retains 100% ownership of their copyright.
- **Corporate / Entity CLA (CCLA — [CLA.md Part II](CLA.md)):** Required whenever a contributor is submitting work on behalf of an employer, corporation, or organization, or where an employment/IP-assignment agreement gives an employer rights over the contribution. Must be executed by an authorized corporate officer and list authorized contributor accounts.
- **Merge Enforcement Gate:** External PRs without a verified signed ICLA or CCLA on file (enforced via automated GitHub CLA check prior to merge) **will NOT be merged**.

Read the full agreement text in [CLA.md](CLA.md). For corporate CCLA execution requests, contact `licensing@morphpq.org`.

## 4. Security & Trademarks
- Do **not** submit unpatched security vulnerabilities via public pull requests or issues; follow [SECURITY.md](SECURITY.md).
- Respect Phazel Labs' trademark boundaries as defined in [TRADEMARKS.md](TRADEMARKS.md).

## 5. Generative AI & Provenance Policy
- **Baseline Provenance (`<= v1.0.0-rc.1`):** Portions of the pre-`v1.0.0-rc.1` baseline (boilerplate, FFI bindings, test harnesses, and documentation) were developed with AI coding assistant support under human architectural design and verified against deterministic test vectors (`test-vectors/suite1_vectors.json`), `cargo-fuzz` targets, and `38/38` machine-checked `ProVerif 2.05` theorems.
- **Post-`v1.0.0-rc.1` & Grant-Funded Contributions:** Contributors MUST author all new code, cryptographic/protocol changes, fixes, and documentation directly as original human work. Do **not** submit LLM-generated code, design, or documentation artifacts. Using static analyzers, formal provers (`ProVerif`), fuzzers (`cargo-fuzz`), or read-only AI code review to spot potential defects is permitted only when any resulting fix is written and understood 100% by the human contributor and transparently noted in the pull request description.
