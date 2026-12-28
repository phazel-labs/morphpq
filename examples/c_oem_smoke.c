/*
 * Copyright (c) 2026 Phazel Labs.
 * SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-MorphPQ-Commercial
 *
 * Pure C11 OEM SDK Smoke & ABI Linkage Verification (`libmorphpq-oem`, v3.2).
 *
 * Compiles with zero Rust toolchain dependencies using standard C11 compilers:
 *   MSVC : cl.exe /nologo /W4 /WX /TC /std:c11 /I include examples\c_oem_smoke.c target\debug\morphpq_ffi.dll.lib
 *   Clang: clang -std=c11 -Wall -Wextra -Werror -I include examples/c_oem_smoke.c -L target/release -lmorphpq_ffi
 */

#include <stdio.h>
#include <string.h>

#include "morphpq.h"

#define EXPECTED_PROTO_ID "MorphPQ-v1-NKpq-X25519-MLKEM1024-XChaCha20Poly1305-BLAKE3"

int main(void) {
    /* 1. Verify UniFFI C11 ABI contract version */
    uint32_t contract = ffi_morphpq_ffi_uniffi_contract_version();
    if (contract == 0U) {
        fprintf(stderr, "FAIL: unexpected zero contract version\n");
        return 1;
    }

    /* 2. Call morphpq_protocol_id() across C11 <-> Rust FFI and validate UTF-8 buffer */
    RustCallStatus st = morphpq_call_status_init();
    RustBuffer proto_buf = uniffi_morphpq_ffi_fn_func_morphpq_protocol_id(&st);
    if (st.code != MORPHPQ_CALL_OK || proto_buf.data == NULL || proto_buf.len <= 0) {
        fprintf(stderr, "FAIL: morphpq_protocol_id call failed (code=%d)\n", (int)st.code);
        return 2;
    }
    size_t expected_len = strlen(EXPECTED_PROTO_ID);
    if ((size_t)proto_buf.len != expected_len ||
        memcmp(proto_buf.data, EXPECTED_PROTO_ID, expected_len) != 0) {
        fprintf(stderr, "FAIL: protocol ID mismatch (len=%lld)\n", (long long)proto_buf.len);
        morphpq_buffer_free(proto_buf);
        return 3;
    }
    morphpq_buffer_free(proto_buf);

    /* 3. Verify RustBuffer allocation + zero-leak free across DLL boundary */
    const uint8_t sample_payload[16] = {
        0x4D, 0x50, 0x51, 0x33, 0xAA, 0xBB, 0xCC, 0xDD,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88
    };
    RustCallStatus buf_st = morphpq_call_status_init();
    RustBuffer echo_buf = morphpq_buffer_from_bytes(sample_payload, 16, &buf_st);
    if (buf_st.code != MORPHPQ_CALL_OK || echo_buf.len != 16 ||
        memcmp(echo_buf.data, sample_payload, 16) != 0) {
        fprintf(stderr, "FAIL: morphpq_buffer_from_bytes round-trip failed\n");
        return 4;
    }
    morphpq_buffer_free(echo_buf);

    /* 4. Exercise runtime Commercial OEM Gate toggle (C53-06) from pure C11 */
    morphpq_set_commercial_oem_required(true);
    if (!morphpq_is_commercial_oem_required()) {
        fprintf(stderr, "FAIL: commercial OEM strict toggle did not engage\n");
        return 5;
    }
    morphpq_set_commercial_oem_required(false);

    /* 5. Verify v3.2 Tier-1 OEM ABI symbol checksums (Sans-I/O, Batch Pump, PQ-Resumption, Port Agility) */
    uint16_t cs_enc_batch = uniffi_morphpq_ffi_checksum_method_morphsansioengine_encapsulate_batch();
    uint16_t cs_dec_batch = uniffi_morphpq_ffi_checksum_method_morphsansioengine_decapsulate_batch();
    uint16_t cs_pq_resume = uniffi_morphpq_ffi_checksum_method_morphtunnel_connect_with_resumption_ticket();
    uint16_t cs_hop_port  = uniffi_morphpq_ffi_checksum_method_morphtunnel_hop_udp_endpoint();
    if (cs_enc_batch == 0U || cs_dec_batch == 0U || cs_pq_resume == 0U || cs_hop_port == 0U) {
        fprintf(stderr, "FAIL: zero v3.2 OEM symbol checksum\n");
        return 6;
    }

    printf(
        "PASS [libmorphpq-oem C11]: contract=%u proto=%s checksums=(sans_enc=0x%04x,sans_dec=0x%04x,pq_resume=0x%04x,hop_udp=0x%04x)\n",
        (unsigned)contract,
        EXPECTED_PROTO_ID,
        (unsigned)cs_enc_batch,
        (unsigned)cs_dec_batch,
        (unsigned)cs_pq_resume,
        (unsigned)cs_hop_port
    );
    return 0;
}
