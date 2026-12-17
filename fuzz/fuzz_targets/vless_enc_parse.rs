//! Target `vless_enc_parse`: the public parse entry points of
//! `protocol::vless_enc` (`ClientInstance::parse`, `ServerInstance::parse`)
//! and the public `derive_key`.
//!
//! ```text
//! cargo +nightly fuzz run vless_enc_parse -- -max_total_time=20
//! ```
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = x_rust_fuzz_harness::vless_enc_parse::run(data);
});
