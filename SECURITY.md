# Security Policy — MorphPQ Protocol

**Current Maturity Status (`1.0.0-rc.1` — Release Candidate / Frozen Audit Scope):**  
`MorphPQ` (`1.0.0-rc.1`) has completed internal multi-phase adversarial hardening (`Faz A..V`, `Faz P0`, and `Faz P1 M-01..M-21`) across its frozen 5-crate FOSS core VPN workspace (`morphpq-core`, `morphpq-auth`, `morphpq-wire`, `morphpq-cli`, `morphpq-ffi`; optional commercial OEM gate `morphpq-gate` resides in proprietary OEM builds only), while non-VPN extensions reside separately in `morphpq-extensions/`. **An independent third-party cryptographic audit is scheduled prior to `1.0.0` General Availability.** Until external audit sign-off is published, Phazel VPN ships a Dual-Engine client architecture pairing `MorphPQ 1.0.0-rc.1` alongside `WireGuard + Hybrid ML-KEM-1024 PQ-PSK`.

## Supported Versions

| Version | Status | Security & Wire-Stability Guarantee |
| :--- | :--- | :--- |
| `1.0.0-rc.1` (Release Candidate) | Frozen external audit scope & active security maintenance | Wire-compatible Suite-1 (`ClientHello 3,316 B` / `ServerHello 1,684 B`); audit remediations land prior to `1.0.0` GA |
| `< 1.0.0-rc.1` (`0.1.x`) | Superseded | Upgrade to `1.0.0-rc.1` |

## Scope of Critical Security Issues
- Breaks in `MorphPQ-Suite-1` transcript binding, downgrade prevention, AEAD nonce/counter bounds, `< 60 ms` `PQ-Resumption` (`0x12/0x13`), or hybrid `X25519 + ML-KEM-1024` composition
- Timing/cache side-channels or missing `zeroize` on secret key material
- Memory exhaustion, reassembly deadlock, relay SSRF/egress bypass (`M-12`), or CPU/amplification DoS bypasses in `ReassemblyRing`, `CookieGenerator`, or `morphpq-cli` (`M-11`)
- Active-probing or traffic-analysis distinguishers in `morphpq-wire` Shells 0–4 (`RawUdp`, `QuicV1Mask`, `Tls13Decoy`, `WssCdn`, `H3Masque`) or Transparent Decoy Fallback
- Linkability, ROS concurrency, or double-spend bypasses in `morphpq-auth` `FPS20` Clause Blind-Schnorr tokens, `ML-DSA-87` Cohort Admission (`0x05`), or `Direct-PSK` replay guards
- Policy bypasses in `morphpq-gate` `MPQG` offline authority verification, Shell 3 `ZeroRsaLeafTls13Verifier`, or accidental introduction of RSA primitives / `unsafe` Rust code in core crates
- Supply-chain or host-path leakage defects in build and release artifacts

## Reporting a Vulnerability

Please **do not** open public GitHub issues, pull requests, or public forum discussions for unpatched security vulnerabilities.

### 1. Preferred Channel — GitHub Private Vulnerability Reporting (GHSA)
Submit reports privately via **GitHub Private Vulnerability Reporting** (`https://github.com/phazel-labs/morphpq/security/advisories/new`). This channel provides end-to-end TLS transport confidentiality, private maintainer collaboration, and CVE assignment workflow without requiring manual PGP setup.

### 2. Direct Security Email (`security@morphpq.org`)
You may also email technical vulnerability reports directly to **`security@morphpq.org`**.
- **Pre-Launch PGP Key & `security.txt` Commitment:** During pre-launch staging, a public PGP encryption key is **not yet published**; do **not** attempt to guess or locate an unverified PGP key. Prior to public repository launch and v1.0 GA, Phazel Labs will publish an authoritative `security@morphpq.org` PGP public key (`SECURITY.asc` + verified fingerprint in this file) AND deploy **`https://morphpq.org/.well-known/security.txt`** (RFC 9116). Until `SECURITY.asc` is published, use GitHub Private Vulnerability Reporting for sensitive PoC payloads.
- Please include minimal reproduction steps, affected crate/commit hash, and security impact analysis.

## Response SLA & 90-Day Coordinated Vulnerability Disclosure (CVD)

- **Acknowledgement:** Within **24 hours** of receipt.
- **Initial Triage & Severity Assessment:** Within **72 hours** of receipt.
- **Coordinated Disclosure Window:** Phazel Labs follows a standard **90-day coordinated vulnerability disclosure (CVD) window** from the date of initial private report.
  - If a patch is released earlier, we coordinate public disclosure with the reporter upon patch availability.
  - If a complex protocol fix is actively in progress near day 90, we may request a mutually agreed **14-day grace extension**; we will never demand indefinite embargoes.
  - Reporters receive explicit public credit in release notes and GHSA advisories (or strict anonymity if preferred).

## Safe Harbor for Good-Faith Security Research

Phazel Labs strongly supports independent cryptographic review and responsible vulnerability research. If you conduct security research in good faith and in accordance with this policy:

1. We will **not** initiate legal action, pursue civil claims, or refer you to law enforcement for good-faith testing performed against **local builds, public source code, test vectors, or explicitly authorized staging/test environments**;
2. We consider good-faith research conducted under this policy to be authorized under applicable computer-fraud and anti-circumvention principles (including DMCA / CFAA equivalents), provided you:
   - Do **not** access, modify, or exfiltrate third-party user data or private accounts;
   - Do **not** disrupt or degrade availability of live production servers or third-party networks (no unauthorized live DoS/DDoS testing);
   - Do **not** engage in extortion or demand payment as a condition of withholding public disclosure; and
   - Report findings privately through the channels above and give us a reasonable opportunity to remediate within the 90-day CVD window.
