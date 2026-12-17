//! Deterministic, sanitizer-free smoke harness for the X-Rust parser fuzz
//! targets.
//!
//! It drives exactly the same `x_rust_fuzz_harness::<target>::run` bodies as
//! the libFuzzer binaries in `fuzz/fuzz_targets/`, but with a reproducible
//! byte source instead of coverage-guided mutation: a fixed-seed SplitMix64
//! PRNG, a seed corpus and a small set of structure-aware havoc operators.
//! This is not a replacement for coverage-guided fuzzing (it cannot claim
//! new coverage or minimise crashes); it is a portable regression harness
//! that runs on stable toolchains on every OS, including Windows where the
//! libFuzzer sanitizer runtimes are unavailable.
//!
//! Usage:
//!
//! ```text
//! fuzz_smoke [--target <name>]... [--runs N] [--seed S] [--json <path>]
//!            [--verbose]
//! ```
//!
//! * `--runs N` is the number of inputs per target (default 50 000; the
//!   first `min(N, corpus size)` inputs are the unmodified seeds, each seed
//!   is additionally run through a deterministic set of single-byte
//!   mutations, and the rest are havoc-mutated seeds / structured inputs);
//! * `--seed S` seeds the PRNG (default `0x58_52_55_53_54_00_00_01`,
//!   "XRUST" + harness revision 1);
//! * a panic in any target is caught with `catch_unwind`, reported with the
//!   target name, iteration and a hex dump of the offending input, and makes
//!   the process exit non-zero (101) after the remaining targets finish.
//!
//! Exit codes: 0 all targets clean; 101 at least one target panicked (or the
//! JSON report could not be written); 2 invalid command line.

use std::panic::{self, AssertUnwindSafe};
use std::time::Instant;

use x_rust_fuzz_harness::rng::Rng;
use x_rust_fuzz_harness::{run_named, seed_corpus, HARNESS_REV, TARGETS};

const DEFAULT_RUNS: u64 = 50_000;
const DEFAULT_SEED: u64 = 0x5852_5553_5400_0000 | (HARNESS_REV & 0xffff);
const MAX_INPUT_LEN: usize = 8192;

#[derive(Default)]
struct Args {
    targets: Vec<String>,
    runs: Option<u64>,
    seed: Option<u64>,
    json: Option<String>,
    verbose: bool,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args::default();
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--target" => args
                .targets
                .push(it.next().ok_or("--target needs a value")?),
            "--runs" => {
                let v = it.next().ok_or("--runs needs a value")?;
                args.runs = Some(
                    v.parse::<u64>()
                        .map_err(|e| format!("bad --runs {v:?}: {e}"))?,
                );
            }
            "--seed" => {
                let v = it.next().ok_or("--seed needs a value")?;
                let parsed =
                    if let Some(hex) = v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
                        u64::from_str_radix(hex, 16)
                    } else {
                        v.parse::<u64>()
                    };
                args.seed = Some(parsed.map_err(|e| format!("bad --seed {v:?}: {e}"))?);
            }
            "--json" => args.json = Some(it.next().ok_or("--json needs a path")?),
            "--verbose" | "-v" => args.verbose = true,
            "--help" | "-h" => {
                println!("usage: fuzz_smoke [--target <name>]... [--runs N] [--seed S] [--json <path>] [--verbose]");
                println!("targets: {}", TARGETS.join(", "));
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument {other:?} (try --help)")),
        }
    }
    Ok(args)
}

fn hex(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Havoc operators applied `n` times to `buf` (clamped to `MAX_INPUT_LEN`).
fn havoc(rng: &mut Rng, buf: &mut Vec<u8>, n: usize) {
    const INTERESTING: [u8; 24] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x09, 0x0a, 0x0d, 0x1f, 0x20, 0x21, 0x2d, 0x2e, 0x30,
        0x3a, 0x5b, 0x5d, 0x7f, 0x80, 0xc0, 0xfe, 0xff, 0x16,
    ];
    for _ in 0..n {
        let op = rng.below(14);
        if buf.len() > MAX_INPUT_LEN {
            buf.truncate(MAX_INPUT_LEN);
        }
        match op {
            0 => {
                // Bit flip.
                if !buf.is_empty() {
                    let i = rng.below(buf.len());
                    buf[i] ^= 1 << rng.below(8);
                }
            }
            1 => {
                // Random byte.
                if !buf.is_empty() {
                    let i = rng.below(buf.len());
                    buf[i] = rng.byte();
                }
            }
            2 => {
                // Interesting byte.
                if !buf.is_empty() {
                    let i = rng.below(buf.len());
                    buf[i] = INTERESTING[rng.below(INTERESTING.len())];
                }
            }
            3 => {
                // Insert a random byte.
                if buf.len() < MAX_INPUT_LEN {
                    let i = rng.below(buf.len() + 1);
                    buf.insert(i, rng.byte());
                }
            }
            4 => {
                // Insert an interesting byte.
                if buf.len() < MAX_INPUT_LEN {
                    let i = rng.below(buf.len() + 1);
                    buf.insert(i, INTERESTING[rng.below(INTERESTING.len())]);
                }
            }
            5 => {
                // Delete a byte.
                if buf.len() > 1 {
                    let i = rng.below(buf.len());
                    buf.remove(i);
                }
            }
            6 => {
                // Overwrite a small span with one byte.
                if !buf.is_empty() {
                    let i = rng.below(buf.len());
                    let len = 1 + rng.below(8.min(buf.len() - i));
                    let b = rng.byte();
                    for slot in &mut buf[i..i + len] {
                        *slot = b;
                    }
                }
            }
            7 => {
                // Duplicate a span.
                if !buf.is_empty() && buf.len() < MAX_INPUT_LEN {
                    let i = rng.below(buf.len());
                    let len = 1 + rng.below((buf.len() - i).min(32));
                    let span: Vec<u8> = buf[i..i + len].to_vec();
                    let at = rng.below(buf.len() + 1);
                    buf.splice(at..at, span);
                }
            }
            8 => {
                // Copy a span from elsewhere in the buffer.
                if buf.len() > 1 {
                    let i = rng.below(buf.len());
                    let j = rng.below(buf.len());
                    let len = 1 + rng.below((buf.len() - i).min(buf.len() - j).min(32));
                    let span: Vec<u8> = buf[i..i + len].to_vec();
                    buf[j..j + len].copy_from_slice(&span);
                }
            }
            9 => {
                // Truncate to a random shorter length.
                if !buf.is_empty() {
                    let n = rng.below(buf.len());
                    buf.truncate(n);
                }
            }
            10 => {
                // Append a random byte.
                if buf.len() < MAX_INPUT_LEN {
                    buf.push(rng.byte());
                }
            }
            11 => {
                // Byte swap.
                if buf.len() > 1 {
                    let i = rng.below(buf.len());
                    let j = rng.below(buf.len());
                    buf.swap(i, j);
                }
            }
            12 => {
                // Insert a repeated 1..=4-byte pattern.
                if buf.len() < MAX_INPUT_LEN {
                    let b = INTERESTING[rng.below(INTERESTING.len())];
                    let reps = 1 + rng.below(16);
                    let at = rng.below(buf.len() + 1);
                    let ins = vec![b; reps];
                    buf.splice(at..at, ins);
                }
            }
            _ => {
                // Insert a copy of a short span (duplicate a token).
                if !buf.is_empty() && buf.len() < MAX_INPUT_LEN {
                    let i = rng.below(buf.len());
                    let len = 1 + rng.below((buf.len() - i).min(16));
                    let span: Vec<u8> = buf[i..i + len].to_vec();
                    buf.splice(i..i, span);
                }
            }
        }
    }
}

/// Fully random input: length biased towards short inputs, mostly printable
/// ASCII for the text parsers, sometimes raw binary.
fn random_input(rng: &mut Rng) -> Vec<u8> {
    let len = match rng.below(8) {
        0 => rng.below(4),
        1 => rng.below(16),
        2 => rng.below(64),
        3 => rng.below(256),
        4 => rng.below(1024),
        5 => rng.below(4096),
        6 => rng.below(MAX_INPUT_LEN + 1),
        _ => rng.below(MAX_INPUT_LEN + 1),
    };
    let mut v = Vec::with_capacity(len);
    let mode = rng.below(4);
    const HTTPISH: &[u8] = b"GET POST HTTP/1.1\r\nHost: example.com:443 \t\0\xff:[]";
    const SPECISH: &[u8] = b"mlkem768x25519plus.native.1rtt.0rtt.600-1200s.-.ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-";
    const GENERIC: &[u8] = b"0123456789.:-[]abcdefABCDEF \r\n\t/\0";
    for _ in 0..len {
        v.push(match mode {
            0 => rng.byte(),
            1 => HTTPISH[rng.below(HTTPISH.len())],
            2 => SPECISH[rng.below(SPECISH.len())],
            _ => GENERIC[rng.below(GENERIC.len())],
        });
    }
    v
}

struct TargetResult {
    target: &'static str,
    runs: u64,
    accepted: u64,
    seeds: usize,
    panics: Vec<PanicRecord>,
    millis: u128,
    final_rng_state: u64,
}

struct PanicRecord {
    iteration: u64,
    message: String,
    input_hex: String,
}

fn run_target(name: &'static str, runs: u64, seed: u64, verbose: bool) -> TargetResult {
    let seeds = seed_corpus(name);
    assert!(!seeds.is_empty(), "no seed corpus for target {name}");
    // Domain-separate the stream per target so adding a target never changes
    // the inputs another target sees.
    let mut domain = 0xcbf2_9ce4_8422_2325u64;
    for b in name.bytes() {
        domain ^= b as u64;
        domain = domain.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let mut rng = Rng::new(seed ^ domain.rotate_left(17));
    let started = Instant::now();
    let mut accepted = 0u64;
    let mut panics = Vec::new();

    // Run one input under catch_unwind; returns Ok(accepted).
    let mut exec = |iteration: u64, input: &[u8]| -> bool {
        let res = panic::catch_unwind(AssertUnwindSafe(|| run_named(name, input).unwrap_or(false)));
        match res {
            Ok(ok) => {
                if ok {
                    accepted += 1;
                }
                true
            }
            Err(payload) => {
                let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                    (*s).to_owned()
                } else if let Some(s) = payload.downcast_ref::<String>() {
                    s.clone()
                } else {
                    "<non-string panic payload>".to_owned()
                };
                // Keep the report bounded if a target panics on many inputs.
                if panics.len() < 16 {
                    panics.push(PanicRecord {
                        iteration,
                        message: msg,
                        input_hex: hex(input),
                    });
                }
                false
            }
        }
    };

    let mut iteration = 0u64;
    // Phase 1: the unmodified seed corpus.
    for seed_input in &seeds {
        if iteration >= runs {
            break;
        }
        exec(iteration, seed_input);
        iteration += 1;
    }
    // Phase 2: deterministic single-byte mutations of every seed (one run per
    // seed byte, cycling over the seeds until each has been visited once per
    // byte position, or the budget is exhausted).
    let mut max_seed_len = seeds.iter().map(Vec::len).max().unwrap_or(0);
    'phase2: for pos in 0..max_seed_len {
        for seed_input in &seeds {
            if pos < seed_input.len() {
                if iteration >= runs {
                    break 'phase2;
                }
                for xor in [0x01u8, 0x80u8, 0xffu8] {
                    if iteration >= runs {
                        break 'phase2;
                    }
                    let mut m = seed_input.clone();
                    m[pos] ^= xor;
                    exec(iteration, &m);
                    iteration += 1;
                }
            }
        }
        if max_seed_len > MAX_INPUT_LEN {
            max_seed_len = MAX_INPUT_LEN;
        }
    }
    // Phase 3: havoc-mutated seeds.
    let havoc_budget = runs.saturating_sub(iteration) * 3 / 4;
    let havoc_end = iteration.saturating_add(havoc_budget).min(runs);
    while iteration < havoc_end {
        let base = &seeds[rng.below(seeds.len())];
        let mut m = base.clone();
        let n = 1 + rng.below(12);
        havoc(&mut rng, &mut m, n);
        exec(iteration, &m);
        iteration += 1;
    }
    // Phase 4: fully random inputs fill the remainder of the budget.
    while iteration < runs {
        let m = random_input(&mut rng);
        exec(iteration, &m);
        iteration += 1;
    }

    let millis = started.elapsed().as_millis();
    let r = TargetResult {
        target: name,
        runs: iteration,
        accepted,
        seeds: seeds.len(),
        panics,
        millis,
        final_rng_state: rng.state(),
    };
    if verbose {
        println!(
            "  {:<16} runs={:<8} accepted={:<8} panics={} seeds={} elapsed={}ms",
            r.target,
            r.runs,
            r.accepted,
            r.panics.len(),
            r.seeds,
            r.millis
        );
    }
    r
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("fuzz_smoke: {e}");
            std::process::exit(2);
        }
    };
    let runs = args.runs.unwrap_or(DEFAULT_RUNS);
    let seed = args.seed.unwrap_or(DEFAULT_SEED);
    let selected: Vec<&'static str> = if args.targets.is_empty() {
        TARGETS.to_vec()
    } else {
        let mut v = Vec::new();
        for t in &args.targets {
            match TARGETS.iter().find(|x| **x == t.as_str()) {
                Some(name) => v.push(*name),
                None => {
                    eprintln!(
                        "fuzz_smoke: unknown target {t:?}; known: {}",
                        TARGETS.join(", ")
                    );
                    std::process::exit(2);
                }
            }
        }
        v
    };

    // Keep panic output clean: findings are reported by this harness itself.
    let previous_hook = panic::take_hook();
    panic::set_hook(Box::new(|_| {}));

    println!(
        "fuzz_smoke: {} target(s), {} input(s) per target, seed=0x{:016x}, harness-rev={}",
        selected.len(),
        runs,
        seed,
        HARNESS_REV
    );
    let started = Instant::now();
    let mut results = Vec::new();
    for name in &selected {
        results.push(run_target(name, runs, seed, true));
    }
    let total_ms = started.elapsed().as_millis();
    let total_runs: u64 = results.iter().map(|r| r.runs).sum();
    let total_panics: usize = results.iter().map(|r| r.panics.len()).sum();

    for r in &results {
        for p in &r.panics {
            eprintln!(
                "PANIC target={} iteration={} message={:?} input_hex={}",
                r.target, p.iteration, p.message, p.input_hex
            );
        }
    }
    println!(
        "fuzz_smoke: total_runs={} total_accepted={} total_panics={} elapsed_ms={}",
        total_runs,
        results.iter().map(|r| r.accepted).sum::<u64>(),
        total_panics,
        total_ms
    );

    let mut ok = total_panics == 0;
    if let Some(path) = &args.json {
        let mut json = String::new();
        json.push_str("{\n");
        json.push_str(&format!("  \"tool\": \"fuzz_smoke\",\n"));
        json.push_str(&format!("  \"harness_rev\": {HARNESS_REV},\n"));
        json.push_str(&format!("  \"seed\": {seed},\n"));
        json.push_str(&format!("  \"seed_hex\": \"0x{seed:016x}\",\n"));
        json.push_str(&format!("  \"runs_per_target\": {runs},\n"));
        json.push_str(&format!("  \"total_runs\": {total_runs},\n"));
        json.push_str(&format!("  \"total_panics\": {total_panics},\n"));
        json.push_str(&format!("  \"elapsed_ms\": {total_ms},\n"));
        json.push_str(&format!(
            "  \"profile\": \"{}\",\n",
            if cfg!(debug_assertions) {
                "debug-assertions-on"
            } else {
                "release-debug-assertions-off"
            }
        ));
        json.push_str("  \"targets\": [\n");
        for (i, r) in results.iter().enumerate() {
            json.push_str("    {\n");
            json.push_str(&format!("      \"name\": \"{}\",\n", r.target));
            json.push_str(&format!("      \"runs\": {},\n", r.runs));
            json.push_str(&format!("      \"accepted\": {},\n", r.accepted));
            json.push_str(&format!("      \"seeds\": {},\n", r.seeds));
            json.push_str(&format!("      \"panics\": {},\n", r.panics.len()));
            json.push_str(&format!("      \"elapsed_ms\": {},\n", r.millis));
            json.push_str(&format!(
                "      \"final_rng_state\": \"0x{:016x}\",\n",
                r.final_rng_state
            ));
            json.push_str("      \"findings\": [");
            for (j, p) in r.panics.iter().enumerate() {
                if j > 0 {
                    json.push(',');
                }
                json.push_str(&format!(
                    "{{\"iteration\": {}, \"message\": \"{}\", \"input_hex\": \"{}\"}}",
                    p.iteration,
                    json_escape(&p.message),
                    p.input_hex
                ));
            }
            json.push_str("]\n");
            json.push_str(&format!(
                "    }}{}\n",
                if i + 1 < results.len() { "," } else { "" }
            ));
        }
        json.push_str("  ]\n}\n");
        if let Err(e) = std::fs::write(path, json) {
            eprintln!("fuzz_smoke: cannot write JSON report {path}: {e}");
            ok = false;
        }
    }
    let _ = previous_hook;
    if !ok {
        std::process::exit(101);
    }
}
