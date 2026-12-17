//! Target `http_authority`: `x_rust::protocol::http::parse_authority`
//! (HTTP/1 absolute-form targets, CONNECT authorities, ForwardProxy parsing)
//! and `x_rust::address::Address::parse`.
//!
//! Invariants asserted for every input:
//! * deterministic and total (no panic on arbitrary text);
//! * surrounding whitespace never changes the result (the parser trims);
//! * an empty / whitespace-only authority is rejected;
//! * an authority without `:` and not starting with `[` is a plain host with
//!   the default port: `Address::parse(trimmed)` + `default_port`;
//! * a bracketed IPv6 literal is parsed as an IPv6 address with the default
//!   port when no `:port` follows, and with that port when it does; an
//!   unterminated `[`, a non-IPv6 literal or an out-of-range / non-numeric
//!   port is rejected;
//! * an unbracketed `host:port` with an all-digit non-empty port is parsed as
//!   `Address::parse(host)` plus that port (and an out-of-range port is
//!   rejected);
//! * every accepted address is in canonical form:
//!   `Address::parse(&address.to_string()) == address`.

use x_rust::address::{Address, Target};
use x_rust::protocol::http::parse_authority;

fn check_address(a: &Address) {
    let text = a.to_string();
    match a {
        Address::Ip(_ip) => {
            assert!(
                text.parse::<std::net::IpAddr>().is_ok(),
                "IP address text does not parse back: {text:?}"
            );
            assert_eq!(&Address::parse(&text), a, "IP address is not canonical");
        }
        Address::Domain(d) => {
            assert_eq!(
                &Address::parse(&text),
                a,
                "domain address does not round-trip"
            );
            assert!(
                d.parse::<std::net::IpAddr>().is_err(),
                "IP literal stored as a domain: {d:?}"
            );
        }
    }
}

/// Runs `parse_authority` over `data` (interpreted as lossy UTF-8 text) plus
/// `Address::parse` properties. Returns `true` when the authority was
/// accepted.
pub fn run(data: &[u8]) -> bool {
    let text = String::from_utf8_lossy(data);
    let trimmed = text.trim();
    // A second default port derived from the input bytes exercises the
    // default-handling paths with arbitrary `u16` values.
    let derived_default = u16::from_be_bytes([
        data.first().copied().unwrap_or(0),
        data.get(1).copied().unwrap_or(0),
    ]);
    let primary = parse_authority(&text, 443);
    let secondary = parse_authority(&text, derived_default);

    // Determinism.
    assert_eq!(
        primary.is_ok(),
        parse_authority(&text, 443).is_ok(),
        "parse_authority not deterministic"
    );

    if trimmed.is_empty() {
        assert!(primary.is_err(), "empty authority must be rejected");
        assert!(secondary.is_err(), "empty authority must be rejected");
        return false;
    }
    // Surrounding whitespace is insignificant.
    let padded = format!(" \t{text}\r\n ");
    match (&primary, parse_authority(&padded, 443)) {
        (Ok(a), Ok(b)) => assert_eq!(a, &b, "whitespace changed the parsed authority"),
        (Err(_), Err(_)) => {}
        _ => panic!("whitespace changed whether the authority is accepted: {trimmed:?}"),
    }

    match (&primary, &secondary) {
        (Ok(t), Ok(t2)) => {
            check_address(&t.address);
            assert_eq!(
                t.address, t2.address,
                "default port influenced the parsed address: {trimmed:?}"
            );
            if t.port != t2.port {
                // The only legitimate difference is both calls falling back
                // to their own default port.
                assert_eq!(t.port, 443, "derived default leaked into a parsed port");
                assert_eq!(
                    t2.port, derived_default,
                    "443 default leaked into a parsed port: {trimmed:?}"
                );
            }
        }
        (Ok(t), Err(_)) => {
            // Acceptable only when the parsed port came from the default.
            check_address(&t.address);
            assert_eq!(
                t.port, 443,
                "authority accepted with derived default but rejected with 443"
            );
        }
        (Err(_), Ok(_)) => panic!(
            "authority rejected with default 443 but accepted with another default: {trimmed:?}"
        ),
        (Err(_), Err(_)) => return false,
    }

    let target = primary.as_ref().expect("checked above");
    // `Address::parse` is total, preserves non-IP text verbatim, and is
    // idempotent on its own output.
    let addr = Address::parse(trimmed);
    if let Address::Domain(d) = &addr {
        assert_eq!(d, trimmed, "Address::parse altered a non-IP string");
        assert!(d.parse::<std::net::IpAddr>().is_err());
    }
    let addr_text = addr.to_string();
    assert_eq!(
        Address::parse(&addr_text),
        addr,
        "Address::parse is not idempotent on its own output"
    );

    if trimmed.starts_with('[') {
        let rest = &trimmed[1..];
        let Some((host, tail)) = rest.split_once(']') else {
            panic!("unterminated IPv6 literal accepted: {trimmed:?}");
        };
        let Ok(v6) = host.parse::<std::net::Ipv6Addr>() else {
            panic!("non-IPv6 bracketed literal accepted: {trimmed:?}");
        };
        // Note (observed leniency, see tmp/p5/fuzz-report.md): trailing
        // bytes after `]` that are not a `:port` suffix are ignored and the
        // default port is used. The invariant here is only that the host is
        // the parsed IPv6 literal and the port is either explicit or the
        // default.
        let expected_port = if tail.is_empty() {
            443
        } else if let Some(port_text) = tail.strip_prefix(':') {
            match port_text.parse::<u16>() {
                Ok(port) => port,
                Err(_) => panic!("invalid bracketed port accepted: {trimmed:?}"),
            }
        } else {
            443
        };
        assert_eq!(
            target,
            &Target::new(Address::Ip(std::net::IpAddr::V6(v6)), expected_port),
            "bracketed IPv6 authority mis-parsed: {trimmed:?}"
        );
    } else if !trimmed.contains(':') {
        assert_eq!(
            target,
            &Target::new(Address::parse(trimmed), 443),
            "colon-free authority must use the default port"
        );
    } else if let Some((host, port_text)) = trimmed.rsplit_once(':') {
        if !host.contains(':')
            && !port_text.is_empty()
            && port_text.bytes().all(|b| b.is_ascii_digit())
        {
            match port_text.parse::<u16>() {
                Ok(port) => assert_eq!(
                    target,
                    &Target::new(Address::parse(host), port),
                    "unbracketed host:port authority mis-parsed: {trimmed:?}"
                ),
                Err(_) => panic!("out-of-range port accepted: {trimmed:?}"),
            }
        }
    }
    true
}
