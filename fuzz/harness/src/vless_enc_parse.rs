//! Target `vless_enc_parse`: the public configuration parsers of VLESS
//! Encryption (`x_rust::protocol::vless_enc`, module is `pub` in
//! `src/protocol/mod.rs`).
//!
//! Public entry points covered:
//! * `ClientInstance::parse(&str)` — client `encryption` value
//!   (`mlkem768x25519plus.native.1rtt|0rtt.<keys…>[.<padding…>]`),
//! * `ServerInstance::parse(&str)` — server `decryption` value
//!   (`mlkem768x25519plus.native.<seconds>[.<keys…>][.<padding…>]`),
//! * `derive_key(context, material)` — key derivation from arbitrary bytes.
//!
//! The two `parse` functions only validate the spec and build the key
//! schedule (no I/O, no randomness, no network), so they are ideal parser
//! targets. Note that the first padding rule's minimum length (35) and the
//! total-padding bound are only enforced after at least one parsed token
//! reaches that code path; the seeds exercise valid keys followed by padding
//! specs so mutations land inside that logic as well.
//!
//! Invariants asserted for every input:
//! * `parse` is deterministic and never panics on arbitrary / non-UTF-8 /
//!   deeply dotted / numeric-extreme text (errors are fine);
//! * both functions agree on the mode prefix: a non-`native` mode is rejected
//!   by both; a spec without at least four dot-separated fields is rejected;
//! * the client RTT mode is exactly `1rtt` or `0rtt`, the server seconds
//!   field is digits with an optional `s` suffix and optional `-to` range;
//! * `derive_key` returns a pure function of its two inputs.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use x_rust::protocol::vless_enc::{derive_key, ClientInstance, ServerInstance};

fn check_spec_shape(spec: &str) {
    let parts: Vec<&str> = spec.split('.').collect();
    let client = ClientInstance::parse(spec);
    let server = ServerInstance::parse(spec);
    assert_eq!(
        client.is_ok(),
        ClientInstance::parse(spec).is_ok(),
        "ClientInstance::parse not deterministic"
    );
    assert_eq!(
        server.is_ok(),
        ServerInstance::parse(spec).is_ok(),
        "ServerInstance::parse not deterministic"
    );
    if parts[0] != "mlkem768x25519plus" || parts.len() < 4 {
        assert!(
            client.is_err(),
            "client accepted a non-prefixed spec: {spec:?}"
        );
        assert!(
            server.is_err(),
            "server accepted a non-prefixed spec: {spec:?}"
        );
        return;
    }
    if parts[1] != "native" {
        assert!(
            client.is_err(),
            "client accepted a non-native mode: {spec:?}"
        );
        assert!(
            server.is_err(),
            "server accepted a non-native mode: {spec:?}"
        );
    }
    if client.is_ok() {
        assert!(
            parts[2] == "1rtt" || parts[2] == "0rtt",
            "client accepted RTT field {:?}",
            parts[2]
        );
        // At least one token past the mode/RTT fields must be a decodable
        // key: either a 20+-char base64url token or a short padding token.
        assert!(parts.len() > 3);
    }
    if server.is_ok() {
        let secs = parts[2].trim_end_matches('s');
        let (from, to) = match secs.split_once('-') {
            Some((a, b)) => (a, Some(b)),
            None => (secs, None),
        };
        assert!(
            from.parse::<i64>().is_ok(),
            "server accepted non-numeric seconds {:?}",
            parts[2]
        );
        if let Some(t) = to {
            assert!(
                t.parse::<i64>().is_ok(),
                "server accepted non-numeric range end {:?}",
                parts[2]
            );
        }
    }
}

/// Runs the VLESS encryption parsers over `data` interpreted as lossy UTF-8
/// text. Returns `true` when either parser accepted the string.
pub fn run(data: &[u8]) -> bool {
    let derived = derive_key(data, &[0xA5, 0x5A]);
    assert_eq!(
        derived,
        derive_key(data, &[0xA5, 0x5A]),
        "derive_key not deterministic"
    );
    assert_eq!(derived.len(), 32);

    let text = String::from_utf8_lossy(data);
    let client = ClientInstance::parse(&text).is_ok();
    let server = ServerInstance::parse(&text).is_ok();
    check_spec_shape(&text);
    client || server
}

/// Encodes an X25519 key token used by the seed corpus.
pub fn key_token(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}
