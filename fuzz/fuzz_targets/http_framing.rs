//! Target `http_framing`: `protocol::http::{request_framing,
//! response_framing, request_wants_keep_alive, response_allows_keep_alive}`.
//!
//! ```text
//! cargo +nightly fuzz run http_framing -- -max_total_time=20
//! ```
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = x_rust_fuzz_harness::http_framing::run(data);
});
