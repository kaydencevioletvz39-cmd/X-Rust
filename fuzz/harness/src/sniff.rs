//! Target `sniff`: HTTP/TLS first-packet sniffing and HTTP routing attributes.
//!
//! Covered public entry points (all `pub` in `x_rust::sniff`, see
//! `src/sniff.rs`):
//! * `sniff::sniff` (HTTP, then TLS),
//! * `sniff::sniff_attrs` for both `SniffProtocol` variants.
//!
//! Post-conditions asserted for every input (documented contracts of the
//! public API):
//! * `sniff_attrs(Tls, _)` is always empty (TLS carries no attributes);
//! * `sniff_attrs(Http, _)` is empty unless the bytes start with one of the
//!   seven sniffed HTTP method prefixes;
//! * `sniff` and `sniff_attrs` are deterministic pure functions of the bytes;
//! * a successful `sniff` never reports an empty domain, and the domain is
//!   lowercase (Xray lowercases SNI / `Host`);
//! * a TLS result has no port and no attributes, and its SNI has no byte
//!   `<= ' '` and no trailing dot (RFC 6066 / Xray `ReadClientHello`);
//! * an HTTP result carries exactly the attribute map
//!   `sniff_attrs(Http, _)` exposes for the same bytes, and that map always
//!   contains the `host` attribute the result was derived from.

use x_rust::sniff::{sniff, sniff_attrs, SniffProtocol};

/// First three bytes are one of the HTTP/1 methods Xray sniffs
/// (case-insensitive): `GET`, `POST`, `HEAD`, `PUT`, `DELETE`, `OPTIONS`,
/// `CONNECT`.
pub fn http_candidate(data: &[u8]) -> bool {
    const PREFIXES: [&[u8]; 7] = [b"get", b"pos", b"hea", b"put", b"del", b"opt", b"con"];
    data.len() >= 3 && PREFIXES.iter().any(|p| data[..3].eq_ignore_ascii_case(p))
}

/// Runs both sniff entry points over `data`. Returns `true` when `sniff`
/// recognised an HTTP or TLS first packet.
pub fn run(data: &[u8]) -> bool {
    let tls_attrs = sniff_attrs(SniffProtocol::Tls, data);
    assert!(tls_attrs.is_empty(), "tls sniff_attrs must be empty");

    let http_attrs = sniff_attrs(SniffProtocol::Http, data);
    if !http_candidate(data) {
        assert!(
            http_attrs.is_empty(),
            "non-HTTP prefix produced attributes: {http_attrs:?}"
        );
    }
    // Pure function: a second pass over the same bytes agrees.
    assert_eq!(http_attrs, sniff_attrs(SniffProtocol::Http, data));

    let result = sniff(data);
    assert_eq!(result, sniff(data), "sniff is not deterministic");

    let Some(r) = result else {
        return false;
    };
    assert!(!r.domain.is_empty(), "sniff reported an empty domain");
    assert_eq!(
        r.domain,
        r.domain.to_ascii_lowercase(),
        "sniffed domain is not lowercased: {:?}",
        r.domain
    );
    match r.protocol {
        SniffProtocol::Tls => {
            assert!(r.port.is_none(), "TLS sniff result carried a port");
            assert!(r.attrs.is_empty(), "TLS sniff result carried attributes");
            assert!(
                r.domain.bytes().all(|b| b > b' '),
                "TLS SNI has whitespace/control bytes: {:?}",
                r.domain
            );
            assert!(
                !r.domain.ends_with('.'),
                "TLS SNI keeps a trailing dot: {:?}",
                r.domain
            );
        }
        SniffProtocol::Http => {
            assert_eq!(r.attrs, http_attrs, "sniff attrs disagree with sniff_attrs");
            assert!(
                r.attrs.contains_key("host"),
                "HTTP sniff result without a host attribute: {:?}",
                r.attrs
            );
            // The result is only produced from a valid `host:` attribute line
            // other than the one carrying the empty/invalid value.
            assert!(
                !r.attrs.get("host").map(String::is_empty).unwrap_or(true),
                "HTTP sniff result from an empty host attribute"
            );
        }
    }
    true
}
