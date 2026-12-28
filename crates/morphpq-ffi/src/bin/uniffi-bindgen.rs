//! UniFFI CLI wrapper to generate Kotlin (Android) and Swift (iOS/macOS) bindings from `morphpq-ffi`.

#![forbid(unsafe_code)]

fn main() {
    uniffi::uniffi_bindgen_main()
}
