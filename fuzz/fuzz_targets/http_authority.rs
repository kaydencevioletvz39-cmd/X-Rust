//! Target `http_authority`: `protocol::http::parse_authority`.
//!
//! ```text
//! cargo +nightly fuzz run http_authority -- -max_total_time=20
//! ```
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = x_rust_fuzz_harness::http_authority::run(data);
});
