//! Target `address_targets`: `address::{parse_target_socks,
//! parse_target_vmess, Address::parse}` plus the matching encoders for
//! round-trip invariants.
//!
//! ```text
//! cargo +nightly fuzz run address_targets -- -max_total_time=20
//! ```
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = x_rust_fuzz_harness::address_targets::run(data);
});
