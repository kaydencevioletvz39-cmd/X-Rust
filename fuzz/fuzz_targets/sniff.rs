//! Target `sniff`: `sniff::sniff` and `sniff::sniff_attrs` over arbitrary
//! first-packet bytes (HTTP request prefixes and TLS ClientHello records).
//!
//! ```text
//! cargo +nightly fuzz run sniff -- -max_total_time=20
//! ```
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = x_rust_fuzz_harness::sniff::run(data);
});
