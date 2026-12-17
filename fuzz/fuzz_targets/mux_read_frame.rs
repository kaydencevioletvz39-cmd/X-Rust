//! Target `mux_read_frame`: `protocol::mux::read_frame` driven by an in-memory
//! `AsyncRead` over the fuzz bytes (no sockets, no timers).
//!
//! ```text
//! cargo +nightly fuzz run mux_read_frame -- -max_total_time=20
//! ```
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = x_rust_fuzz_harness::mux_read_frame::run(data);
});
