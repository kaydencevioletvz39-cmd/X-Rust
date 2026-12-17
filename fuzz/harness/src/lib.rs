//! Target bodies for the X-Rust parser fuzzers.
//!
//! Every target is a plain `pub fn run(data: &[u8]) -> bool` over the public
//! API of the `x_rust` library; the harness reaches into no private item of
//! `src/` and is self-contained under `fuzz/`. The same functions are called by
//!
//! * the coverage-guided libFuzzer binaries in `fuzz/fuzz_targets/` (Linux CI,
//!   macOS, or any host with a nightly toolchain and sanitizer support), and
//! * the deterministic `fuzz_smoke` binary (stable, every OS, no C++ or
//!   sanitizer runtime needed) — see `src/bin/fuzz_smoke.rs`.
//!
//! `run` returns `true` when the primary parser accepted the input. Assertions
//! inside `run` encode documented post-conditions that must hold for *all*
//! inputs; a violated assertion is a parser bug (a finding), not noise.

#![forbid(unsafe_code)]

pub mod address_targets;
pub mod http_authority;
pub mod http_framing;
pub mod mux_read_frame;
pub mod rng;
pub mod seeds;
pub mod sniff;
pub mod vless_enc_parse;

/// Stable identifier of every target, in the order the smoke driver runs them.
pub const TARGETS: [&str; 6] = [
    "sniff",
    "http_framing",
    "http_authority",
    "address_targets",
    "mux_read_frame",
    "vless_enc_parse",
];

/// Current harness revision mixed into the default smoke seed. Bump it when
/// seeds or mutation operators change so a rerun explores new paths.
pub const HARNESS_REV: u64 = 1;

/// Dispatches to a target's [`run`] function by name (`None` for a typo).
pub fn run_named(name: &str, data: &[u8]) -> Option<bool> {
    Some(match name {
        "sniff" => sniff::run(data),
        "http_framing" => http_framing::run(data),
        "http_authority" => http_authority::run(data),
        "address_targets" => address_targets::run(data),
        "mux_read_frame" => mux_read_frame::run(data),
        "vless_enc_parse" => vless_enc_parse::run(data),
        _ => return None,
    })
}

/// Deterministic seed corpus used by both harnesses:
/// `seeds::for_target(name)` returns the hand-written structured inputs.
pub fn seed_corpus(name: &str) -> Vec<Vec<u8>> {
    seeds::for_target(name)
}
