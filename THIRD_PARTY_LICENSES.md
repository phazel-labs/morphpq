# Third-Party Open-Source Software & Data Licenses

**Scope:** Verified against `morphpq/Cargo.lock` via `cargo metadata --manifest-path morphpq/Cargo.toml --format-version 1 --locked` (**199** external locked crates; **0** GPL-only or AGPL-incompatible dependencies).  
**Companion Notice File:** [NOTICE](NOTICE)

> **Mandatory Compliance Notice for Both Open-Source and Commercial OEM Distributors:**  
> Phazel Labs does **not** own the copyright to third-party open-source dependencies listed below and **cannot waive** their attribution, notice, or source-availability terms under a Commercial License ([LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md)). Every distributor shipping MorphPQ binaries, `.so` / `.a` / `.xcframework` libraries, or mobile/desktop applications MUST bundle [NOTICE](NOTICE) and this file (`THIRD_PARTY_LICENSES.md`) in their distribution documentation / About screen.

---

## 1. License Distribution Summary (`morphpq/Cargo.lock` — 199 External Crates)

| SPDX License Expression | Crate Count | Notable Crates | Pass-Through Obligation |
| :--- | :---: | :--- | :--- |
| `MPL-2.0` | 8 | `uniffi`, `uniffi_core`, `uniffi_bindgen`, `uniffi_macros`, `uniffi_meta`, `uniffi_checksum_derive`, `uniffi_testing`, `uniffi_udl` (`0.28.3`) | **Weak Copyleft (MPL-2.0 §3.2):** Notice + source availability for `uniffi` crate files (eliminated in Zero-MPL C-ABI OEM SDK) |
| `CDLA-Permissive-2.0` | 1 | `webpki-roots@1.0.12` | **Mandatory Full-Text Inclusion (§2.1):** Full text reproduced verbatim in §3 below |
| `Apache-2.0 AND ISC` | 1 | `ring@0.17.14` | Apache-2.0 + ISC copyright/license notices (`LICENSE-APACHE` + §6 below) |
| `Apache-2.0` | 2 | `tun-rs@2.8.20`, `route_manager@0.2.18` | Apache-2.0 license text (`LICENSE-APACHE`) + attribution |
| `CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception` | 1 | `blake3@1.8.9` | Public domain (`CC0-1.0`) or Apache-2.0 attribution |
| `BSD-3-Clause` | 4 | `curve25519-dalek@4.1.3`, `ed25519-dalek@2.2.0`, `x25519-dalek@2.0.1`, `subtle@2.6.1` | Copyright notices + BSD-3-Clause text (§5 below) |
| `(Apache-2.0 OR MIT) AND BSD-3-Clause` | 1 | `encoding_rs@0.8.44` | Mozilla/WHATWG copyright + BSD-3-Clause + MIT/Apache-2.0 notices |
| `ISC` | 3 | `rustls-webpki@0.103.17`, `untrusted@0.9.0`, `libloading@0.9.1` | Copyright notices + ISC text (§6 below) |
| `Apache-2.0 OR ISC OR MIT` | 1 | `rustls@0.23.48` | Permissive attribution (`LICENSE-MIT` / `LICENSE-APACHE` / §6) |
| `(MIT OR Apache-2.0) AND Unicode-3.0` | 1 | `unicode-ident@1.0.27` | Copyright © Unicode, Inc. + verbatim Unicode License v3 (§7 below) |
| `MIT OR Apache-2.0` / `Apache-2.0 OR MIT` / `MIT/Apache-2.0` / `Apache-2.0/MIT` | 142 | `fips203@0.4.3`, `fips204@0.4.6`, `fips205@0.4.1`, `chacha20poly1305@0.10.1`, `argon2@0.5.3`, `zeroize@1.9.2`, `tokio-rustls@0.26.6`, `rand_core@0.6.x` | Standard MIT or Apache-2.0 notice (`LICENSE-MIT` / `LICENSE-APACHE`) |
| `MIT` | 27 | `tokio@1.54.1`, `bytes@1.12.2`, `bincode@1.3.3`, `goblin@0.8.2` | Standard MIT notice |
| Other Permissive Multi-Choice (`BSD-2-Clause OR Apache-2.0 OR MIT`, `Apache-2.0 WITH LLVM-exception OR ...`, `CC0-1.0 OR MIT-0 OR Apache-2.0`, `MIT OR Apache-2.0 OR BSD-1-Clause`, `MIT OR Apache-2.0 OR LGPL-2.1-or-later`, `Unlicense OR MIT`) | 7 | `zerocopy@0.8.66`, `wasi@0.11.1`, `constant_time_eq@0.6.2`, `fiat-crypto@0.2.9`, `r-efi@7.2.0` *(elected under `MIT OR Apache-2.0`)*, `memchr@2.8.4` | Standard permissive attribution |

**Open-Source License Compatibility Statement:** All 199 external crates are legally combinable with Layer 1 (`MIT OR Apache-2.0` — note Layer 1 crates `morphpq-core` and `morphpq-auth` depend **zero** `MPL-2.0`, `CDLA-Permissive-2.0`, or `ring` crates!) and Layer 2 (`AGPL-3.0-or-later`, including `MPL-2.0` under MPL-2.0 §3.3 Larger Work and `ring@0.17.14` under Apache-2.0 + ISC).

---

## 2. Mozilla Public License 2.0 (`MPL-2.0`) — UniFFI (`morphpq-ffi` Only)

**Affected Packages (8 crates, version `0.28.3`):**
- `uniffi@0.28.3`
- `uniffi_bindgen@0.28.3`
- `uniffi_checksum_derive@0.28.3`
- `uniffi_core@0.28.3` *(statically linked into `libmorphpq_ffi.so`, `libmorphpq_ffi.a`, and `.xcframework`)*
- `uniffi_macros@0.28.3`
- `uniffi_meta@0.28.3`
- `uniffi_testing@0.28.3`
- `uniffi_udl@0.28.3`

**Copyright:** Mozilla Corporation and UniFFI Contributors.  
**Upstream Source Code (MPL-2.0 §3.2(a)–(b)):**  
Unmodified source code for `uniffi` v0.28.3 is available at:  
`https://github.com/mozilla/uniffi-rs/tree/v0.28.3`  
Full MPL-2.0 License Text: `https://www.mozilla.org/en-US/MPL/2.0/`

**Pass-Through Compliance Requirements:**
1. Under **MPL-2.0 §3.2**, any binary distribution linking `uniffi_core` (including commercial OEM applications licensing `morphpq-ffi` under `LICENSE-COMMERCIAL.md`) MUST inform recipients that MPL-2.0 Covered Software is included and provide instructions on how to obtain the source code for those MPL-2.0 files (as provided above).
2. Under **MPL-2.0 §3.3**, combining unmodified `uniffi_core` with MorphPQ or a proprietary OEM application creates a "Larger Work"; MPL-2.0 copyleft applies strictly at the file level to the `uniffi` source files and does **not** require releasing proprietary application code or `morphpq-ffi` commercial code.
3. **Zero-MPL Alternative for OEMs:** Commercial OEMs whose procurement policies prohibit any weak-copyleft component (`MPL-2.0`) in shipping mobile/desktop binaries may license Phazel Labs' **Zero-MPL C-ABI OEM SDK** (`cbindgen` pure C-ABI without `uniffi`), described in [LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md).

---

## 3. Community Data License Agreement – Permissive – Version 2.0 (`CDLA-Permissive-2.0`) — `webpki-roots`

**Affected Package:** `webpki-roots@1.0.12` (`https://github.com/rustls/webpki-roots`) — used exclusively by `morphpq-wire` Shell 3 (`WssCdn`) for Mozilla NSS WebPKI root certificates.  
Pursuant to **Section 2.1** of CDLA-Permissive-2.0, the complete verbatim agreement text is reproduced below:

```text
# Community Data License Agreement - Permissive - Version 2.0

This is the Community Data License Agreement - Permissive, Version
2.0 (the "agreement"). Data Provider(s) and Data Recipient(s) agree
as follows:

## 1. Provision of the Data

1.1. A Data Recipient may use, modify, and share the Data made
available by Data Provider(s) under this agreement if that Data
Recipient follows the terms of this agreement.

1.2. This agreement does not impose any restriction on a Data
Recipient's use, modification, or sharing of any portions of the
Data that are in the public domain or that may be used, modified,
or shared under any other legal exception or limitation.

## 2. Conditions for Sharing Data

2.1. A Data Recipient may share Data, with or without modifications, so
long as the Data Recipient makes available the text of this agreement
with the shared Data.

## 3. No Restrictions on Results

3.1. This agreement does not impose any restriction or obligations
with respect to the use, modification, or sharing of Results.

## 4. No Warranty; Limitation of Liability

4.1. All Data Recipients receive the Data subject to the following
terms:

THE DATA IS PROVIDED ON AN "AS IS" BASIS, WITHOUT REPRESENTATIONS,
WARRANTIES OR CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED
INCLUDING, WITHOUT LIMITATION, ANY WARRANTIES OR CONDITIONS OF TITLE,
NON-INFRINGEMENT, MERCHANTABILITY OR FITNESS FOR A PARTICULAR PURPOSE.

NO DATA PROVIDER SHALL HAVE ANY LIABILITY FOR ANY DIRECT, INDIRECT,
INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING
WITHOUT LIMITATION LOST PROFITS), HOWEVER CAUSED AND ON ANY THEORY OF
LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THE DATA
OR RESULTS, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGES.

## 5. Definitions

5.1. "Data" means the material received by a Data Recipient under
this agreement.

5.2. "Data Provider" means any person who is the source of Data
provided under this agreement and in reliance on a Data Recipient's
agreement to its terms.

5.3. "Data Recipient" means any person who receives Data directly
or indirectly from a Data Provider and agrees to the terms of this
agreement.

5.4. "Results" means any outcome obtained by computational analysis
of Data, including for example machine learning models and models'
insights.
```

---

## 4. Apache License 2.0 Components (`ring`, `tun-rs`, `route_manager`, `blake3`, `encoding_rs`)

The full verbatim text of the Apache License, Version 2.0 is provided in [LICENSE-APACHE](LICENSE-APACHE). Key components governed wholly or partially by Apache-2.0 include:

- **`ring@0.17.14`** (`Apache-2.0 AND ISC`) — `https://github.com/briansmith/ring`
  - New code: Copyright 2015–2025 Brian Smith (ISC — see §6).
  - BoringSSL-derived cryptographic code: Licensed under Apache License, Version 2.0 (`LICENSE-BoringSSL`; relicensed by Google/OpenSSL contributors without legacy OpenSSL advertising clauses).
- **`tun-rs@2.8.20`** (`Apache-2.0`) — `https://github.com/tun-rs/tun-rs`
- **`route_manager@0.2.18`** (`Apache-2.0`) — `https://github.com/tun-rs/route_manager`
- **`blake3@1.8.9`** (`CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception`) — `https://github.com/BLAKE3-team/BLAKE3`
- **`encoding_rs@0.8.44`** (`(Apache-2.0 OR MIT) AND BSD-3-Clause`) — Copyright Mozilla Foundation; includes data derived from the WHATWG Encoding Standard (`https://github.com/hsivonen/encoding_rs`).

---

## 5. BSD-3-Clause Components (`curve25519-dalek`, `ed25519-dalek`, `x25519-dalek`, `subtle`)

**Affected Packages & Copyright Notices:**
- **`curve25519-dalek@4.1.3`** (`https://github.com/dalek-cryptography/curve25519-dalek`)
  - `Copyright (c) 2016-2021 isis agora lovecruft. All rights reserved.`
  - `Copyright (c) 2016-2021 Henry de Valence. All rights reserved.`
  - Portions originally derived from Adam Langley's Go ed25519 implementation: `Copyright (c) 2012 The Go Authors. All rights reserved.`
- **`ed25519-dalek@2.2.0`**
  - `Copyright (c) 2017-2019 isis agora lovecruft. All rights reserved.`
- **`x25519-dalek@2.0.1`**
  - `Copyright (c) 2017-2021 isis agora lovecruft. All rights reserved.`
  - `Copyright (c) 2019-2021 DebugSteven. All rights reserved.`
- **`subtle@2.6.1`** (`https://github.com/dalek-cryptography/subtle`)
  - `Copyright (c) 2016-2017 Isis Agora Lovecruft, Henry de Valence. All rights reserved.`
  - `Copyright (c) 2016-2024 Isis Agora Lovecruft. All rights reserved.`

```text
Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

1. Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright
notice, this list of conditions and the following disclaimer in the
documentation and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

---

## 6. ISC Components (`rustls-webpki`, `untrusted`, `ring` New Code, `libloading`, `rustls`)

**Affected Packages & Copyright Notices:**
- **`ring@0.17.14`** (new code): `Copyright 2015-2025 Brian Smith.`
- **`rustls-webpki@0.103.17`**: `Copyright 2015 Brian Smith.` (`https://github.com/rustls/webpki`)
- **`untrusted@0.9.0`**: `Copyright 2015-2016 Brian Smith.` (`https://github.com/briansmith/untrusted`)
- **`libloading@0.9.1`**: `Copyright (c) 2015, Simonas Kazlauskas` (`https://github.com/nagisa/rust_libloading`)
- **`rustls@0.23.48`** (`Apache-2.0 OR ISC OR MIT`): Rustls Contributors (`https://github.com/rustls/rustls`)

```text
Permission to use, copy, modify, and/or distribute this software for any
purpose with or without fee is hereby granted, provided that the above
copyright notice and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY
SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION
OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN
CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
```

---

## 7. Unicode License v3 (`Unicode-3.0`) — `unicode-ident`

**Affected Package:** `unicode-ident@1.0.27` (`(MIT OR Apache-2.0) AND Unicode-3.0`, `https://github.com/dtolnay/unicode-ident`)

```text
UNICODE LICENSE V3

COPYRIGHT AND PERMISSION NOTICE

Copyright © 1991-2023 Unicode, Inc.

NOTICE TO USER: Carefully read the following legal agreement. BY
DOWNLOADING, INSTALLING, COPYING OR OTHERWISE USING DATA FILES, AND/OR
SOFTWARE, YOU UNEQUIVOCALLY ACCEPT, AND AGREE TO BE BOUND BY, ALL OF THE
TERMS AND CONDITIONS OF THIS AGREEMENT. IF YOU DO NOT AGREE, DO NOT
DOWNLOAD, INSTALL, COPY, DISTRIBUTE OR USE THE DATA FILES OR SOFTWARE.

Permission is hereby granted, free of charge, to any person obtaining a
copy of data files and any associated documentation (the "Data Files") or
software and any associated documentation (the "Software") to deal in the
Data Files or Software without restriction, including without limitation
the rights to use, copy, modify, merge, publish, distribute, and/or sell
copies of the Data Files or Software, and to permit persons to whom the
Data Files or Software are furnished to do so, provided that either (a)
this copyright and permission notice appear with all copies of the Data
Files or Software, or (b) this copyright and permission notice appear in
associated Documentation.

THE DATA FILES AND SOFTWARE ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY
KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF
THIRD PARTY RIGHTS.

IN NO EVENT SHALL THE COPYRIGHT HOLDER OR HOLDERS INCLUDED IN THIS NOTICE
BE LIABLE FOR ANY CLAIM, OR ANY SPECIAL INDIRECT OR CONSEQUENTIAL DAMAGES,
OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS,
WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION,
ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS
SOFTWARE.

Except as contained in this notice, the name of a copyright holder shall
not be used in advertising or otherwise to promote the sale, use or other
dealings in these Data Files or Software without prior written
authorization of the copyright holder.
```

---

## 8. Reproducible Dependency License Verification

To regenerate and verify the exact third-party license graph from the locked workspace at any commit:

```bash
cargo metadata --manifest-path morphpq/Cargo.toml --format-version 1 --locked
```

Before public release and in CI, `cargo-deny` / `cargo-about` checks should be run against this inventory whenever `Cargo.lock` changes.
