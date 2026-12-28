/*
 * Copyright (c) 2026 Phazel Labs.
 * SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-MorphPQ-Commercial
 *
 * MorphPQ v1.0 Official C99 / C++20 OEM SDK Header (Faz R).
 *
 * Exposes both:
 *   1. Zero-Tokio Event-Driven `MorphSansIoEngine` (`0` threads, `0` sockets, `< 1.5 MB` RAM)
 *      for C/C++ daemons (`lightway-core`-class integrations), iOS `NEPacketTunnelProvider`
 *      Jetsam-constrained extensions, router firmwares, and kernel-bypass data planes.
 *   2. Full Async Multi-Shell `MorphTunnel` (`Shell 0/1/2/3`, Multi-Hop `MPR2`, DAITA, `PQ-PCS`)
 *      with 32-packet vectorized `send_ip_packets_batch` / `recv_ip_packets_batch`.
 *
 * Built with 0 lines of hand-written `unsafe` Rust (`#![forbid(unsafe_code)]` across all logic).
 */

#ifndef MORPHPQ_OEM_SDK_H
#define MORPHPQ_OEM_SDK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Portable Clang nullability shim for GCC and MSVC C99 / C++20 compilers. */
#if !defined(__clang__)
#ifndef _Nullable
#define _Nullable
#endif
#ifndef _Nonnull
#define _Nonnull
#endif
#define MORPHPQ_DEFINED_NULLABILITY_SHIMS 1
#endif

#ifdef __cplusplus
extern "C" {
#endif

#include "morphpq_ffiFFI.h"

/* Canonical MorphPQ-Suite-1 Wire & Key Constants (NIST FIPS 203 ML-KEM-1024 + FIPS 204 ML-DSA-87) */
#define MORPHPQ_SERVER_BUNDLE_BYTES      1600U
#define MORPHPQ_X25519_KEY_BYTES         32U
#define MORPHPQ_MLKEM1024_PK_BYTES       1568U
#define MORPHPQ_MLDSA87_PK_BYTES         2592U
#define MORPHPQ_MLDSA87_SIG_BYTES        4627U
#define MORPHPQ_BLIND_TOKEN_BYTES        64U
#define MORPHPQ_OBFS_KEY_BYTES           32U
#define MORPHPQ_PACKET_ARENA_SLOT_BYTES  2048U
#define MORPHPQ_MAX_BATCH_PACKETS        32U

/* RustCallStatus codes */
#define MORPHPQ_CALL_OK                  0
#define MORPHPQ_CALL_ERROR               1
#define MORPHPQ_CALL_UNEXPECTED_ERROR    2

typedef void *morphpq_tunnel_handle_t;
typedef void *morphpq_sans_io_handle_t;

static inline RustCallStatus morphpq_call_status_init(void) {
    RustCallStatus st;
    st.code = MORPHPQ_CALL_OK;
    st.errorBuf.capacity = 0;
    st.errorBuf.len = 0;
    st.errorBuf.data = NULL;
    return st;
}

static inline RustBuffer morphpq_buffer_from_bytes(
    const uint8_t *bytes,
    int32_t len,
    RustCallStatus *out_status
) {
    ForeignBytes fb;
    fb.len = len;
    fb.data = bytes;
    return ffi_morphpq_ffi_rustbuffer_from_bytes(fb, out_status);
}

static inline void morphpq_buffer_free(RustBuffer buf) {
    if (buf.data != NULL || buf.capacity != 0) {
        RustCallStatus st = morphpq_call_status_init();
        ffi_morphpq_ffi_rustbuffer_free(buf, &st);
    }
}

static inline void morphpq_set_commercial_oem_required(bool required) {
    RustCallStatus st = morphpq_call_status_init();
    uniffi_morphpq_ffi_fn_func_set_commercial_oem_required(required ? 1 : 0, &st);
}

static inline bool morphpq_is_commercial_oem_required(void) {
    RustCallStatus st = morphpq_call_status_init();
    return uniffi_morphpq_ffi_fn_func_is_commercial_oem_required(&st) != 0;
}

static inline void morphpq_sans_io_free(morphpq_sans_io_handle_t handle) {
    if (handle != NULL) {
        RustCallStatus st = morphpq_call_status_init();
        uniffi_morphpq_ffi_fn_free_morphsansioengine(handle, &st);
    }
}

static inline void morphpq_tunnel_free(morphpq_tunnel_handle_t handle) {
    if (handle != NULL) {
        RustCallStatus st = morphpq_call_status_init();
        uniffi_morphpq_ffi_fn_free_morphtunnel(handle, &st);
    }
}

#ifdef __cplusplus
}
#endif

#if defined(MORPHPQ_DEFINED_NULLABILITY_SHIMS)
#undef _Nullable
#undef _Nonnull
#undef MORPHPQ_DEFINED_NULLABILITY_SHIMS
#endif

#endif /* MORPHPQ_OEM_SDK_H */
