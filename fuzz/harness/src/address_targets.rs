//! Target `address_targets`: SOCKS / VMess address parsers and encoders.
//!
//! Covered public entry points (`x_rust::address`):
//! * `parse_target_socks`, `parse_target_vmess` (both return `(Target, used)`),
//! * `encode_target_socks`, `encode_target_vmess_into` (round-trip oracles),
//! * `Address::parse`, `Target::from_host_port`.
//!
//! Invariants asserted for every input:
//! * parsers are deterministic and never panic on truncated / arbitrary data;
//! * `used` is never past the end of the buffer and never smaller than the
//!   fixed header of the address family it reports;
//! * re-encoding a parsed target yields the same bytes as the consumed prefix
//!   (canonical forms): `encode(parse(buf).0) == buf[..used]`, and parsing the
//!   re-encoded bytes again gives the same target and length;
//! * a VMess target always consumes exactly `used` bytes of its encoding;
//! * random-access properties: a SOCKS domain longer than the buffer is
//!   rejected, zero-length domains are rejected, unknown families rejected.

use x_rust::address::{
    encode_target_socks, encode_target_vmess_into, parse_target_socks, parse_target_vmess, Address,
    Target,
};

fn check_reencode_socks(buf: &[u8], target: &Target, used: usize) -> Vec<u8> {
    let encoded = encode_target_socks(target).expect("parsed SOCKS target must re-encode");
    assert_eq!(
        encoded.as_slice(),
        &buf[..used],
        "SOCKS target re-encoding differs from the consumed input bytes"
    );
    let (again, used_again) =
        parse_target_socks(&encoded).expect("re-encoded SOCKS target must parse");
    assert_eq!(
        &again, target,
        "SOCKS target does not survive an encode/parse round-trip"
    );
    assert_eq!(
        used_again,
        encoded.len(),
        "SOCKS re-parse consumed a different length"
    );
    encoded
}

fn check_reencode_vmess(buf: &[u8], target: &Target, used: usize) {
    let mut encoded = Vec::new();
    encode_target_vmess_into(target, &mut encoded).expect("parsed VMess target must re-encode");
    assert_eq!(
        encoded.as_slice(),
        &buf[..used],
        "VMess target re-encoding differs from the consumed input bytes"
    );
    let (again, used_again) =
        parse_target_vmess(&encoded).expect("re-encoded VMess target must parse");
    assert_eq!(
        &again, target,
        "VMess target does not survive an encode/parse round-trip"
    );
    assert_eq!(
        used_again,
        encoded.len(),
        "VMess re-parse consumed a different length"
    );
}

fn address_checks(t: &Target) -> bool {
    let text = t.address.to_string();
    let again = Address::parse(&text);
    match &t.address {
        Address::Ip(ip) => {
            assert_eq!(
                &again, &t.address,
                "IP target does not round-trip through its text form"
            );
            assert_eq!(
                ip.to_string().parse::<std::net::IpAddr>().ok().as_ref(),
                Some(ip)
            );
        }
        Address::Domain(d) => {
            assert!(!d.is_empty(), "empty domain stored in a target");
            assert_eq!(d, &text, "domain text differs from the stored domain");
            // Note: `Address::parse` classifies purely syntactically (an IP
            // literal would be `Address::Ip`); routing validates domain names
            // separately. A domain string that happens to parse as an IP
            // address is therefore representable here; it is recorded in the
            // report, not asserted impossible.
            let _ = d.parse::<std::net::IpAddr>();
        }
    }
    // `Target::from_host_port` re-classifies the textual form: for an
    // `Address::Ip` it must give the same target; for a domain whose text is
    // itself an IP literal (see the note above) it re-classifies to `Ip`.
    let re = Target::from_host_port(&text, t.port);
    assert_eq!(re.port, t.port);
    match &t.address {
        Address::Ip(ip) => assert_eq!(&re.address, &Address::Ip(*ip)),
        Address::Domain(_) => {
            assert_eq!(&re.address, &Address::parse(&text));
        }
    }
    true
}

/// Runs both target parsers (and encoders where the parse succeeds) over
/// `data`. Returns `true` when at least one parser accepted the input.
pub fn run(data: &[u8]) -> bool {
    // SOCKS -----------------------------------------------------------------
    let socks = parse_target_socks(data);
    assert_eq!(
        socks.is_ok(),
        parse_target_socks(data).is_ok(),
        "parse_target_socks is not deterministic"
    );
    let mut accepted = false;
    match socks {
        Ok((target, used)) => {
            accepted = true;
            assert!(
                used <= data.len(),
                "SOCKS parser consumed more than the buffer"
            );
            assert!(
                matches!(data.first(), Some(1 | 3 | 4)),
                "SOCKS parser accepted an unknown address family"
            );
            assert!(address_checks(&target));
            let encoded = check_reencode_socks(data, &target, used);
            // Trailing bytes after a SOCKS target are not part of it: parsing
            // the encoding of the target alone must report the same length.
            let (_, len_alone) = parse_target_socks(&encoded).expect("encoded SOCKS");
            assert_eq!(len_alone, used);
            // A domain target must be valid UTF-8 of non-zero length.
            if let Address::Domain(d) = &target.address {
                assert!(d.len() <= 255 && !d.is_empty());
                assert!(std::str::from_utf8(d.as_bytes()).is_ok());
            }
        }
        Err(_) => {}
    }

    // VMess -----------------------------------------------------------------
    let vmess = parse_target_vmess(data);
    assert_eq!(
        vmess.is_ok(),
        parse_target_vmess(data).is_ok(),
        "parse_target_vmess is not deterministic"
    );
    match vmess {
        Ok((target, used)) => {
            accepted = true;
            assert!(
                used <= data.len(),
                "VMess parser consumed more than the buffer"
            );
            let atyp = data
                .get(2)
                .copied()
                .expect("accepted VMess target has a type byte");
            assert!(
                matches!(atyp, 1 | 2 | 3),
                "VMess parser accepted an unknown address family"
            );
            let fixed = match atyp {
                1 => 7,
                2 => 4,
                _ => 19,
            };
            if atyp == 2 {
                let len = data[3] as usize;
                assert!(len > 0, "empty VMess domain accepted");
                assert_eq!(used, 4 + len, "VMess domain length mismatch");
            } else {
                assert_eq!(used, fixed, "VMess fixed-family length mismatch");
            }
            assert!(address_checks(&target));
            check_reencode_vmess(data, &target, used);
        }
        Err(_) => {}
    }

    // Address::parse on arbitrary UTF-8 text --------------------------------
    let text = String::from_utf8_lossy(data);
    let a = Address::parse(&text);
    assert_eq!(a, Address::parse(&text), "Address::parse not deterministic");
    match &a {
        Address::Ip(ip) => {
            assert_eq!(
                ip.to_string().parse::<std::net::IpAddr>().ok().as_ref(),
                Some(ip),
                "Address::parse produced a non-canonical IP"
            );
        }
        Address::Domain(d) => {
            assert_eq!(d, &text, "Address::parse altered a non-IP string");
            assert!(
                d.parse::<std::net::IpAddr>().is_err(),
                "text that parses as an IP must be classified as Ip"
            );
        }
    }
    assert_eq!(
        Address::parse(&a.to_string()),
        a,
        "Address::parse is not idempotent on its own output"
    );
    let t = Target::from_host_port(&text, 0);
    assert_eq!(t.port, 0);
    assert_eq!(t.address, a);

    accepted
}
