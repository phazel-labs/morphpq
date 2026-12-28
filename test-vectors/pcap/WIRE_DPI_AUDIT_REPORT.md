# MorphPQ v3.3 (`Faz V`) Live Wire-Dissector & PCAP Evidence Report

Generated automatically by `cargo run -p morphpq-wire --example wire_pcap_dpi_audit`.

## 1. Captured PCAP Artifacts (Wireshark / `tshark` / `Zeek` / FoxIO `ja4+` Ready)

| Artifact | Bytes | Packets / Flows | BLAKE3 Digest |
| :--- | :---: | :---: | :--- |
| `shell1_quic_v33.pcap` | `16004` | `15 UDP datagrams` (`Retry 0xF0` + `2x Initial + 3x 0-RTT` + `Legal SH + 0xE0` + `[0xE0 \|\| 0x40]`) | `a99a6fbc9e04eb537d498e6ba410ce369b1e9c9cfdeb2ed61d3091ccb5481917` |
| `shell2_tls13_ja4s_parity_v33.pcap` | `6500` | `2 full TCP/TLS 1.3 streams` (Flow 1: Live `rustls` Decoy Splice vs. Flow 2: MorphPQ `Shell 2`) | `fa73bc9bba79c74316af0af5438817533dbb11da20b0a544392f2fb8544bee6e` |

## 2. Shell 1 (`QuicV1Mask`) Zero-Secret RFC 9000 / 9001 / 8446 / 9849 Dissector Results

- **Client Flight Geometry (`Attempt 0` & `Attempt 1`):** `5` UDP datagrams (`2 x QUIC Initial 0xC0` + `3 x QUIC 0-RTT 0xD0`), all within `1,200..=1,232 B` (`0` MTU violations, `0` RFC 9000 §14.1 undersized Initials).
- **Stateless `QUIC Retry (0xF0)` Challenge:** `115 B`, RFC 9001 §5.8 `AES-128-GCM` Integrity Tag verified = **`PASS`**.
- **Reassembled `ClientHello` (`CRYPTO` across `PN=0` & `PN=1`):** `1766` B total, `JA4 = t13d0313h3_55b375c5d22e_7cd590a53623`, `0xFE0D ClientECH` body = **`250 B`** (`186..=282 B` valid HPKE range — legacy `2,186 B` anomaly eliminated), FIPS 203 `ML-KEM-768` canonical `< 3,329` = **`PASS`**, final extension `0x0029 PSK` = **`PASS`**.
- **Reassembled `ServerHello` (`CRYPTO` across `PN=0` & leading `91 B` of coalesced `PN=1`):** `1184` B total, `JA4S = t130300_1301_578629e5224e`, extensions = `[43, 41, 51]`, forbidden plaintext `0x0039` present = **`false` (`PASS`)**, trailing coalesced `0xE0 Handshake` = **`PASS`**.

## 3. Shell 2 (`Tls13Decoy`) Live `tokio_rustls` Origin Side-by-Side `JA4S` & Record Audit

| Metric | Flow 1: Foreign Browser -> Spliced Live `rustls` Decoy | Flow 2: Authenticated MorphPQ `Shell 2` Client | Verdict |
| :--- | :--- | :--- | :---: |
| Negotiated Cipher Suite | `0x1302` (`TLS_AES_256_GCM_SHA384`) | `0x1302` (`TLS_AES_256_GCM_SHA384`) | **1:1 Match** |
| `ServerHello` `JA4S` Fingerprint | `t130200_1302_234ea6891581` | `t130200_1302_234ea6891581` | **1:1 Bit-Exact** |
| `HelloRetryRequest (0x001D)` `JA4S` | `n/a (classical ClientHello)` | `t130200_1302_234ea6891581` | **Calibrated HRR** |
| Middlebox `ChangeCipherSpec (0x14)` | `true` | `true` | **1:1 Match** |
| Encrypted Handshake `0x17` Record(s) | `[439]` | `[439]` | **Calibrated Flight** |
| Post-`Finished` `NewSessionTicket` + `0x17` Records | `3` record(s) | `3` record(s) (incl. NST + echo + `24 B` Alert) | **Active** |
| 1-Strike Tamper Teardown | Standard `rustls` `24 B` Fatal Alert + `FIN` | Exact `24 B` (`[0x17, 0x03, 0x03, 0x00, 0x13] + 19 B AEAD([2, 20, 0x15])`) + `FIN` | **1:1 RFC 8446 Parity** |
