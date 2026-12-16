//! Minimal, allocation-bounded sniffing of the first application bytes on a
//! TCP stream: HTTP/1 request heads (`Host` and routing attributes) and TLS
//! ClientHello SNI.
//!
//! The pure parsers here are independent of the socket layer so they can be
//! unit-tested with static byte sequences, and the HTTP/1 parser follows
//! Xray-core's `common/protocol/http` sniffer (`SniffHTTP`, `ParseHost`,
//! `net.SplitHostPort` and `net.ParseAddress`) rather than a stricter RFC
//! parser — see the comments on [`parse_http_head`], [`parse_host`] and
//! [`sniffed_address`]. `sniff_stream` wraps an [`AsyncRead`] with a replay
//! buffer: bytes consumed while sniffing are re-served before the underlying
//! stream, so no application data is lost.

use crate::address::{Address, Target};
use crate::config::SniffingConfig;
use crate::geodata::GeoData;
use crate::router::{DomainMatcher, IpMatcher, RuleCompiler};
use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

/// Time spent waiting for enough first-packet bytes before giving up.
pub const SNIFF_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(200);
/// Upper bound on the bytes sniffing may buffer.
pub const SNIFF_MAX_BYTES: usize = 32 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SniffProtocol {
    Http,
    Tls,
}

impl SniffProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            // Xray's HTTP/1.x sniffer reports `http1`; routing uses prefix
            // matching, so `protocol: http` still matches this value.
            Self::Http => "http1",
            Self::Tls => "tls",
        }
    }
}

/// Compiled `sniffing.domainsExcluded` / `sniffing.ipsExcluded` rules.
///
/// Compile once at configuration load and reuse for every connection; rule
/// entries (including geosite/geoip data) are never re-parsed while routing.
#[derive(Clone, Debug, Default)]
pub struct SniffExclusions {
    domains: Vec<DomainMatcher>,
    ips: Vec<IpMatcher>,
}

fn compile_domain_entries(
    entries: &[String],
    compiler: &mut RuleCompiler<'_>,
) -> Result<Vec<DomainMatcher>> {
    let mut matchers = Vec::new();
    for (index, raw) in entries.iter().enumerate() {
        matchers.extend(
            compiler
                .domain_matchers(raw)
                .with_context(|| format!("invalid sniffing.domainsExcluded[{index}]"))?,
        );
    }
    Ok(matchers)
}

fn compile_ip_entries(
    entries: &[String],
    compiler: &mut RuleCompiler<'_>,
) -> Result<Vec<IpMatcher>> {
    let mut matchers = Vec::new();
    for (index, raw) in entries.iter().enumerate() {
        matchers.extend(
            compiler
                .ip_matchers(raw)
                .with_context(|| format!("invalid sniffing.ipsExcluded[{index}]"))?,
        );
    }
    Ok(matchers)
}

impl SniffExclusions {
    /// Compiles Xray-style exclusion rules using the same parser as routing
    /// rules (bare/domain/full/keyword/regexp/dotless/geosite and CIDR/IP/!
    /// /geoip). Malformed entries and missing asset files are hard errors.
    ///
    /// Defaults match `geodata.ParseDomainRules(c.DomainsExcluded,
    /// geodata.Domain_Substr)` (`infra/conf/xray.go`): an entry without a
    /// prefix is a **substring** rule (`Domain_Substr`), `domain:` is a label
    /// suffix, `full:` exact, `keyword:` substring, `regexp:` regex, `dotless:`
    /// a dot-free regex and `geosite:` expands its entries with their own
    /// types. Entries are used verbatim (no trimming), so `""` is Xray's
    /// `Substr("")`, which matches **every** domain (everything is excluded
    /// from override), while a whitespace-only entry matches nothing.
    pub fn compile(domains: &[String], ips: &[String]) -> Result<Self> {
        Self::compile_with_asset_dir(domains, ips, None)
    }

    /// Like [`Self::compile`], but looks for geosite.dat/geoip.dat only in
    /// `asset_dir`. Kept available for embedders/tests that need determinism.
    pub fn compile_with_asset_dir(
        domains: &[String],
        ips: &[String],
        asset_dir: Option<&std::path::Path>,
    ) -> Result<Self> {
        let mut geo = GeoData::new(asset_dir);
        let mut compiler = RuleCompiler::new(&mut geo);
        Ok(Self {
            domains: compile_domain_entries(domains, &mut compiler)?,
            ips: compile_ip_entries(ips, &mut compiler)?,
        })
    }

    /// Whether a sniff result / original target is excluded from override.
    pub fn is_excluded(&self, result: &SniffResult, original: &Target) -> bool {
        // Xray's `shouldOverride` ignores a result without a domain before it
        // consults the exclusion lists.
        if result.domain.is_empty() {
            return false;
        }
        self.domains.iter().any(|m| m.matches(&result.domain))
            || original
                .address
                .ip()
                .is_some_and(|ip| self.ips.iter().any(|m| m.matches(ip)))
    }
}

/// Convenience wrapper compiling from an inbound's sniffing configuration.
pub fn compile_exclusions(cfg: &SniffingConfig) -> Result<SniffExclusions> {
    SniffExclusions::compile(&cfg.domains_excluded, &cfg.ips_excluded)
}

/// Minimal state of a TLS handshake record header, when those five bytes are
/// already buffered. The record length lets `sniff_stream` read exactly the
/// rest of the record instead of waiting for the general sniff timeout.
fn tls_record_header(data: &[u8]) -> Option<usize> {
    if data.len() < 5 || data[0] != 0x16 || data[1] != 0x03 {
        return None;
    }
    let len = u16::from_be_bytes([data[3], data[4]]) as usize;
    if len < 4 {
        return None;
    }
    Some(5 + len)
}

/// Xray's `beginWithHTTPMethod` verdict for a buffered prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MethodPrefix {
    /// The prefix starts with one of Xray's methods: the bytes are treated as
    /// HTTP (the rest of the request line is not validated, exactly like Xray,
    /// so `GETX / HTTP/1.1` is "HTTP" for the sniffer).
    Match,
    /// No verdict yet: the buffer is shorter than a method that has not been
    /// ruled out (Xray returns `common.ErrNoClue` and waits for more data).
    NeedMore,
    /// The prefix cannot start an HTTP request (Xray: `errNotHTTPMethod`).
    NoMatch,
}

/// Ports `http.beginWithHTTPMethod` (`common/protocol/http/sniff.go`): the
/// methods are tried in Xray's order and the buffer only has to *start* with
/// one of them.
fn http_method_prefix(data: &[u8]) -> MethodPrefix {
    const METHODS: [&[u8]; 7] = [
        b"get", b"post", b"head", b"put", b"delete", b"options", b"connect",
    ];
    for method in METHODS {
        if data.len() >= method.len() && data[..method.len()].eq_ignore_ascii_case(method) {
            return MethodPrefix::Match;
        }
        if data.len() < method.len() {
            return MethodPrefix::NeedMore;
        }
    }
    MethodPrefix::NoMatch
}

/// Whether `data` still could become an HTTP request: it starts with, or is a
/// prefix of, one of Xray's methods. Stricter than [`http_method_prefix`] for
/// short buffers (Xray reports "need more data" for any 5-byte prefix that
/// does not match `GET`/`POST`/`HEAD`/`PUT`; this returns `false` when the
/// bytes cannot be a prefix of any method), so clearly non-HTTP traffic is not
/// read any further.
fn could_be_http_method(data: &[u8]) -> bool {
    const METHODS: [&[u8]; 7] = [
        b"get", b"post", b"head", b"put", b"delete", b"options", b"connect",
    ];
    METHODS.iter().any(|method| {
        if data.len() >= method.len() {
            data[..method.len()].eq_ignore_ascii_case(method)
        } else {
            method[..data.len()].eq_ignore_ascii_case(data)
        }
    })
}

/// Prefix can no longer become HTTP or TLS; stop reading early so ordinary
/// non-sniffable traffic is not delayed.
fn can_still_sniff(data: &[u8]) -> bool {
    could_be_http_method(data) || tls_record_header(data).is_some()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SniffResult {
    pub protocol: SniffProtocol,
    /// Xray's `SniffHeader.Domain()`: for HTTP the value produced by
    /// `net.ParseAddress(Host).String()` — a canonical IP string when the
    /// `Host` was an IP literal (`10.0.0.1`, `::1`, brackets stripped), a
    /// lowercased domain name otherwise (trailing dots are kept, as in Xray);
    /// for TLS the lowercased SNI; a trailing dot is rejected, not trimmed
    /// (Xray's `ReadClientHello` returns `errNotClientHello` for it).
    pub domain: String,
    /// Explicit port from an HTTP `Host` header, when it carried one. This is
    /// informational only: Xray's dispatcher replaces just the address and
    /// keeps the original destination port ([`route_target`] does the same).
    pub port: Option<u16>,
    /// Xray-style routing attributes from the sniffed request. HTTP exposes
    /// `:method` and `:path` exactly as sent (the request-line token, no case
    /// normalisation; `:path` includes any query) plus every header line under
    /// its lowercased name (`host` included, with the port — Xray has no
    /// `:host` attribute). TLS exposes none. Attributes are only carried on a
    /// successful sniff result; [`sniff_http_attrs`] returns them for prefixes
    /// where Xray records attributes but finds no valid `Host`.
    pub attrs: BTreeMap<String, String>,
}

/// Result of Xray's `http.ParseHost` for the last `host:` header line.
#[derive(Debug)]
enum HostOutcome {
    /// No `host:` line was parsed (Xray: `ErrNoClue`, attributes stay set).
    Missing,
    /// `ParseHost` returned an error (`Host: example.com:abc`): Xray's
    /// `SniffHTTP` returns that error, so the protocol is not set and no
    /// override happens, but attributes recorded up to that line stay.
    Invalid,
    /// A syntactically valid host: `net.ParseAddress(host).String()` plus the
    /// explicit port from the header, if any.
    Valid { domain: String, port: Option<u16> },
}

#[derive(Debug)]
struct HttpHead {
    attrs: BTreeMap<String, String>,
    host: HostOutcome,
}

/// Extracts the sniffing attributes and the `Host` header from a buffered
/// HTTP/1 request prefix, mirroring `http.SniffHTTP`
/// (`common/protocol/http/sniff.go`):
///
/// * The buffer must start with one of Xray's methods (`GET`, `POST`, `HEAD`,
///   `PUT`, `DELETE`, `OPTIONS`, `CONNECT`; case-insensitive prefix, tried in
///   that order like `beginWithHTTPMethod`).
/// * The lines after the request line are the `\n`-separated pieces, scanned
///   until an empty piece (Xray's `if len(header) == 0 { break }`). Every
///   `key: value` piece becomes an attribute: the key is the raw text before
///   the first `:` lowercased (no trimming, so `Host : x` is the key `"host "`),
///   the value is whitespace-trimmed. Neither a complete head nor the `\r\n` /
///   `\r\n\r\n` terminator is required, and a partial last line is scanned the
///   way Xray scans it. With CRLF line endings the blank line between head and
///   body is the non-empty piece `"\r"`, so — exactly like Xray — scanning
///   continues into whatever body bytes were buffered together with the head
///   until a truly empty line (an LF-only `\n\n`) or the end of the prefix.
/// * `:method` and `:path` are recorded verbatim from the request line when it
///   splits into exactly three space-separated parts, after the header
///   attributes, so they win over header lines of the same name.
/// * The last `host:` line is parsed with [`parse_host`]. A malformed port
///   makes the head invalid (Xray returns that error immediately): scanning
///   stops at that line and `:method`/`:path` are not recorded.
///
/// Returns `None` when the prefix cannot be an HTTP request.
fn parse_http_head(data: &[u8]) -> Option<HttpHead> {
    if http_method_prefix(data) != MethodPrefix::Match {
        return None;
    }
    let mut attrs = BTreeMap::new();
    let mut host = HostOutcome::Missing;
    let mut lines = data.split(|&b| b == b'\n');
    let request_line = lines.next().unwrap_or(&[]);
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        // `strings.ToLower(string(parts[0]))`: raw key, no trimming.
        let key = String::from_utf8_lossy(&line[..colon]).to_ascii_lowercase();
        // `string(bytes.TrimSpace(parts[1]))`.
        let value = String::from_utf8_lossy(&line[colon + 1..])
            .trim()
            .to_owned();
        attrs.insert(key.clone(), value.clone());
        if key == "host" {
            match parse_host(&value) {
                Some((domain, port)) => host = HostOutcome::Valid { domain, port },
                None => {
                    // Xray returns the `ParseHost` error on this line: later
                    // lines are not scanned and the request line is not parsed.
                    return Some(HttpHead {
                        attrs,
                        host: HostOutcome::Invalid,
                    });
                }
            }
        }
    }
    let parts: Vec<&[u8]> = request_line.split(|&b| b == b' ').collect();
    if parts.len() == 3 {
        attrs.insert(
            ":method".to_owned(),
            String::from_utf8_lossy(parts[0]).into_owned(),
        );
        attrs.insert(
            ":path".to_owned(),
            String::from_utf8_lossy(parts[1]).into_owned(),
        );
    }
    Some(HttpHead { attrs, host })
}

/// Sniffs an HTTP/1.x request prefix that carries a valid `Host` header.
///
/// Mirrors `http.SniffHTTP`: the head does not need to be terminated and the
/// `Host` value is parsed with Go `net.SplitHostPort` + `net.ParseAddress`
/// semantics (see [`parse_host`]), so `10.0.0.1` and `[::1]:8080` yield the
/// canonical IP strings and the result carries the Xray attributes. Returns
/// `None` when the bytes are not HTTP, no `host:` line was parsed, or the host
/// is malformed (`Host: example.com:abc`) — Xray returns an error in all three
/// cases and performs no override.
pub fn sniff_http(data: &[u8]) -> Option<SniffResult> {
    let head = parse_http_head(data)?;
    let HostOutcome::Valid { domain, port } = head.host else {
        return None;
    };
    if domain.is_empty() {
        return None;
    }
    Some(SniffResult {
        protocol: SniffProtocol::Http,
        domain,
        port,
        attrs: head.attrs,
    })
}

/// Extracts Xray-style routing attributes from a sniffed first packet.
///
/// For HTTP the map contains `:method` and `:path` exactly as sent plus every
/// request header line under its lowercased name, whether or not a complete
/// head, a terminator or a `Host` header is buffered (Xray records attributes
/// before it decides the protocol). TLS carries no attributes and yields an
/// empty map.
pub fn sniff_attrs(protocol: SniffProtocol, data: &[u8]) -> BTreeMap<String, String> {
    match protocol {
        SniffProtocol::Http => sniff_http_attrs(data),
        SniffProtocol::Tls => BTreeMap::new(),
    }
}

/// Xray's HTTP sniffer attributes for a buffered prefix without requiring a
/// `Host` header. Xray's `SniffHTTP` stores `:method`, `:path` and every
/// `key: value` line in the routing attributes even when it then returns
/// `ErrNoClue` (no `Host` yet, partial head, or a body buffered with the
/// head), so routing `attrs` rules can match those requests. Returns an empty
/// map when `data` does not start with an HTTP method.
pub fn sniff_http_attrs(data: &[u8]) -> BTreeMap<String, String> {
    parse_http_head(data)
        .map(|head| head.attrs)
        .unwrap_or_default()
}

/// `net.SplitHostPort` failures.
enum SplitError {
    /// "missing port in address": `http.ParseHost` then treats the whole value
    /// as the host (`example.com`, `[::1]`).
    MissingPort,
    /// Any other error ("too many colons", "unexpected '['", ...), for which
    /// `ParseHost` returns an error.
    Invalid,
}

/// Ports Go's `net.SplitHostPort` for `"host:port"`, `"host"`, `"[v6]:port"`
/// and `"[v6]"`, keeping Go's acceptance rules (the caller only looks at
/// whether the error is a missing port).
fn split_host_port(hostport: &str) -> std::result::Result<(&str, &str), SplitError> {
    let bytes = hostport.as_bytes();
    // The port starts after the last colon.
    let Some(i) = bytes.iter().rposition(|&b| b == b':') else {
        return Err(SplitError::MissingPort);
    };
    let (host, j, k);
    if bytes[0] == b'[' {
        // Expect the first ']' just before the last ':'.
        let Some(end) = bytes.iter().position(|&b| b == b']') else {
            return Err(SplitError::Invalid);
        };
        if end + 1 == bytes.len() {
            // There can't be a ':' behind the ']'.
            return Err(SplitError::MissingPort);
        }
        if end + 1 != i {
            // Either ']' isn't followed by a colon, or it is followed by a
            // colon that is not the last one.
            return Err(if bytes[end + 1] == b':' {
                SplitError::Invalid
            } else {
                SplitError::MissingPort
            });
        }
        host = &hostport[1..end];
        j = 1; // there can't be a '[' before this position
        k = end + 1; // there can't be a ']' before this position
    } else {
        host = &hostport[..i];
        if host.contains(':') {
            return Err(SplitError::Invalid);
        }
        j = 0;
        k = 0;
    }
    if hostport[j..].contains('[') || hostport[k..].contains(']') {
        return Err(SplitError::Invalid);
    }
    Ok((host, &hostport[i + 1..]))
}

/// Ports Xray's `http.ParseHost` (`common/protocol/http/headers.go`):
///
/// * `net.SplitHostPort` splits an optional port; when it reports a missing
///   port the whole value is the host (`example.com`, `[::1]`, `10.0.0.1`).
///   `example.com:` is accepted and uses the default port.
/// * A non-empty port is parsed with `strconv.Atoi` semantics (optional sign
///   plus decimal digits fitting an `int`). `example.com:abc` is an error →
///   no override; like Go's `net.Port`, an out-of-range value such as
///   `example.com:99999` is accepted and truncated to 16 bits.
/// * The host is classified with [`sniffed_address`], so `10.0.0.1`,
///   `[::1]` and `[::1]:8080` produce the canonical IP strings. The returned
///   port is informational only; Xray's dispatcher keeps the original
///   destination port.
///
/// `None` corresponds to Xray's `ParseHost` error.
fn parse_host(value: &str) -> Option<(String, Option<u16>)> {
    let raw = value.to_ascii_lowercase();
    let (host, port) = match split_host_port(&raw) {
        Ok((host, port)) => {
            if port.is_empty() {
                (host.to_owned(), None)
            } else {
                // strconv.Atoi, then net.Port(intPort): 16-bit truncation.
                let value: i64 = port.parse().ok()?;
                (host.to_owned(), Some(value as u16))
            }
        }
        Err(SplitError::MissingPort) => (raw.clone(), None),
        Err(SplitError::Invalid) => return None,
    };
    Some((sniffed_address(&host).to_string(), port))
}

/// Ports `net.ParseAddress` (`common/net/address.go`): strips one layer of
/// `[...]`, trims surrounding whitespace when the value does not start and end
/// with an ASCII alphanumeric, then yields `Address::Ip` for IPv4 / IPv6
/// literals (IPv4-mapped IPv6 is normalised to IPv4, as Xray's `IPAddress`
/// does) and `Address::Domain` for everything else.
fn sniffed_address(value: &str) -> Address {
    let mut addr = value;
    if addr.len() >= 2 && addr.starts_with('[') && addr.ends_with(']') {
        addr = &addr[1..addr.len() - 1];
    }
    let bytes = addr.as_bytes();
    if let (Some(&first), Some(&last)) = (bytes.first(), bytes.last()) {
        if !first.is_ascii_alphanumeric() || !last.is_ascii_alphanumeric() {
            addr = addr.trim();
        }
    }
    match addr.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
            Some(v4) => Address::Ip(IpAddr::V4(v4)),
            None => Address::Ip(IpAddr::V6(v6)),
        },
        Ok(ip) => Address::Ip(ip),
        Err(_) => Address::Domain(addr.to_owned()),
    }
}

/// Parses a TLS ClientHello record (type 0x16, legacy version 0x03xx) from
/// `data` and extracts SNI (extension 0x0000, `host_name` type 0).
///
/// The SNI validation follows Xray's `ReadClientHello`
/// (`common/protocol/tls/sniff.go`):
///
/// * the server-name list length must equal the bytes remaining in the
///   extension, and every name entry is walked in turn until a `host_name`
///   (`type == 0`) entry is found;
/// * a `host_name` of length 0 is rejected (`errNotClientHello`);
/// * any byte `<= ' '` (0x20) rejects the name: Xray returns
///   `ErrProtoNeedMoreData` there (a QUIC-separated ClientHello can carry a
///   truncated name), which keeps the sniffer pending but never produces a
///   result, so no SNI is reported;
/// * a trailing dot is rejected (`errNotClientHello`, RFC 6066) instead of
///   being trimmed;
/// * a name entry of another type is skipped, not treated as the SNI.
///
/// Returns `None` on incomplete/truncated/malformed data and when no
/// `host_name` entry is present.
pub fn sniff_tls(data: &[u8]) -> Option<SniffResult> {
    if data.len() < 5 || data[0] != 0x16 || data[1] != 0x03 {
        return None;
    }
    let record_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    if record_len < 4 || data.len() < 5 + record_len {
        return None;
    }
    let hs = &data[5..5 + record_len];
    if hs[0] != 0x01 {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | hs[3] as usize;
    if hs_len + 4 > hs.len() {
        return None;
    }
    let body = &hs[4..4 + hs_len];
    let mut p = 0usize;
    // legacy_version(2) + random(32)
    if body.len() < p + 34 {
        return None;
    }
    p += 34;
    let sid_len = *body.get(p)? as usize;
    p = p.checked_add(1 + sid_len)?;
    let cipher_len = u16::from_be_bytes([*body.get(p)?, *body.get(p + 1)?]) as usize;
    if cipher_len % 2 != 0 {
        return None;
    }
    p = p.checked_add(2 + cipher_len)?;
    let comp_len = *body.get(p)? as usize;
    p = p.checked_add(1 + comp_len)?;
    let ext_total = u16::from_be_bytes([*body.get(p)?, *body.get(p + 1)?]) as usize;
    p = p.checked_add(2)?;
    let ext_end = p.checked_add(ext_total)?;
    // Xray: `if extensionsLength != len(data) { return errNotClientHello }`.
    if ext_end != body.len() {
        return None;
    }
    while p < ext_end {
        if ext_end - p < 4 {
            return None;
        }
        let typ = u16::from_be_bytes([body[p], body[p + 1]]);
        let len = u16::from_be_bytes([body[p + 2], body[p + 3]]) as usize;
        p += 4;
        let end = p.checked_add(len)?;
        if end > ext_end {
            return None;
        }
        if typ == 0x0000 {
            // server-name list: 2-byte list length, then entries of
            // type(1) + 2-byte name length + name.
            let list = &body[p..end];
            if list.len() < 2 {
                return None;
            }
            let names_len = u16::from_be_bytes([list[0], list[1]]) as usize;
            let mut names = &list[2..];
            // Xray: `if len(d) != namesLen { return errNotClientHello }`.
            if names.len() != names_len {
                return None;
            }
            while !names.is_empty() {
                if names.len() < 3 {
                    return None;
                }
                let name_type = names[0];
                let name_len = u16::from_be_bytes([names[1], names[2]]) as usize;
                names = &names[3..];
                if names.len() < name_len {
                    return None;
                }
                if name_type == 0 {
                    // RFC 6066 requires a non-empty `host_name`.
                    if name_len == 0 {
                        return None;
                    }
                    let raw = &names[..name_len];
                    // Xray: a byte <= ' ' yields `ErrProtoNeedMoreData`
                    // (a possibly truncated name); no sniff result either way.
                    if raw.iter().any(|&b| b <= b' ') {
                        return None;
                    }
                    // An SNI value may not include a trailing dot
                    // (Xray: `if b == '.' { return errNotClientHello }`).
                    if raw[name_len - 1] == b'.' {
                        return None;
                    }
                    let domain = std::str::from_utf8(raw).ok()?.to_ascii_lowercase();
                    return Some(SniffResult {
                        protocol: SniffProtocol::Tls,
                        domain,
                        port: None,
                        attrs: BTreeMap::new(),
                    });
                }
                names = &names[name_len..];
            }
        }
        p = end;
    }
    None
}

/// Sniffs either HTTP or TLS from a buffered first packet.
pub fn sniff(data: &[u8]) -> Option<SniffResult> {
    sniff_http(data).or_else(|| sniff_tls(data))
}

/// Reads up to `max` bytes from `r` (with a `timeout`) and returns the bytes
/// plus a reader that replays them. On timeout/error, everything already read
/// is still replayed so the caller sees the original stream unchanged.
///
/// Reading stops as soon as the buffered prefix yields a sniff result, contains
/// the `\r\n\r\n` head terminator while the prefix is (or can still be) an
/// HTTP request (attributes are complete even without a `Host`), completes a
/// TLS record, or can no longer become HTTP or TLS. The `\r\n\r\n` check is
/// deliberately gated on the prefix being an HTTP candidate: the same four
/// bytes can occur inside a split TLS ClientHello (random, session id, key
/// share), and a TLS record must be read to its declared boundary so the SNI
/// can still be extracted.
pub async fn sniff_stream<R: AsyncRead + Unpin>(
    mut r: R,
    timeout: std::time::Duration,
    max: usize,
) -> (Vec<u8>, Replay<R>) {
    let mut buf = vec![0u8; max.min(SNIFF_MAX_BYTES)];
    let mut filled = 0usize;
    let deadline = tokio::time::Instant::now() + timeout;
    // Incremental bookkeeping so a 1-byte trickle does not re-parse (and
    // re-scan) the whole buffer on every read:
    // * `scanned`: bytes already searched for the `\r\n\r\n` terminator.
    // * `checked`: bytes covered by the last early-exit `sniff` call.
    // The caller parses the returned prefix once more, so skipping intermediate
    // parses only defers an early exit, never the final result.
    let mut scanned = 0usize;
    let mut checked = 0usize;
    let mut head_end = false;
    loop {
        let data = &buf[..filled];
        if filled > scanned {
            // Overlap the previous 3 bytes so a terminator split across reads
            // is still found.
            let from = scanned.saturating_sub(3);
            head_end |= data[from..].windows(4).any(|w| w == b"\r\n\r\n");
            scanned = filled;
        }
        // `\r\n\r\n` completes an HTTP head, but those bytes can also appear
        // in a TLS ClientHello (or any binary protocol) that is still being
        // buffered. Only an HTTP candidate stops on the terminator; a TLS
        // record keeps reading to its declared length below. Xray's sniffer
        // similarly waits for the complete record before giving up on SNI.
        if head_end && could_be_http_method(data) {
            break;
        }
        // Once a TLS record header is complete we know exactly how many bytes
        // the handshake record needs. Keep reading up to that boundary (or the
        // overall buffer cap); no need to wait another full timeout afterwards.
        let tls_need = tls_record_header(data).map(|expected| expected.saturating_sub(filled));
        if tls_need == Some(0) {
            break;
        }
        if filled >= 5 && !can_still_sniff(data) {
            break;
        }
        // Xray resolves an HTTP `Host` (or a TLS SNI) as soon as the line is in
        // the buffer, so re-parse when new data arrived and either a line
        // boundary is present or a sizeable chunk accumulated. Small reads on
        // a long line therefore cost O(1) amortised instead of O(n).
        if filled > checked {
            let newest = &data[checked..];
            if newest.len() >= 256 || (newest.len() >= 8 && newest.contains(&b'\n')) {
                checked = filled;
                if sniff(data).is_some() {
                    break;
                }
            }
        }
        let remaining = &mut buf[filled..];
        if remaining.is_empty() {
            break;
        }
        match tokio::time::timeout_at(deadline, r.read(remaining)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => {
                filled += n;
            }
        }
    }
    buf.truncate(filled);
    (
        buf.clone(),
        Replay {
            prefix: buf,
            pos: 0,
            inner: r,
        },
    )
}

/// An `AsyncRead` that serves a buffered prefix before the inner stream.
pub struct Replay<R> {
    prefix: Vec<u8>,
    pos: usize,
    inner: R,
}

impl<R> Replay<R> {
    /// Replays `prefix` before reading from `inner`.
    pub fn new(prefix: Vec<u8>, inner: R) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for Replay<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let n = buf.remaining().min(self.prefix.len() - self.pos);
            buf.put_slice(&self.prefix[self.pos..self.pos + n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<R: AsyncWrite + Unpin> AsyncWrite for Replay<R> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Returns true when `domainsExcluded` / `ipsExcluded` forbid overriding the
/// destination with this sniff result. Domain entries follow Xray's
/// `geodata.ParseDomainRules(..., Domain_Substr)` rules (bare entries are
/// case-insensitive substring matches — see [`SniffExclusions::compile`]); IP
/// entries are matched against the *original* target address.
#[deprecated(
    note = "compiles the exclusions (including geosite/geoip files) on every call and swallows errors; use compile_exclusions once and SniffExclusions::is_excluded"
)]
pub fn is_excluded(result: &SniffResult, original: &Target, cfg: &SniffingConfig) -> bool {
    // Kept only as a deprecated compatibility wrapper. Invalid entries are
    // swallowed here (the pre-compiled path reports them as configuration
    // errors); the instance itself uses `SniffExclusions` compiled at load.
    match compile_exclusions(cfg) {
        Ok(exclusions) => exclusions.is_excluded(result, original),
        Err(_) => false,
    }
}

/// Applies a sniff result to a route/dial target. When `override_target` is
/// true the address is replaced with `net.ParseAddress(result.domain)`
/// semantics (Xray's dispatcher: `destination.Address = net.ParseAddress(...)`),
/// so a sniffed IP-literal `Host` (`10.0.0.1`, `[::1]`) becomes `Address::Ip`
/// and `ip:` routing rules see it instead of treating the literal as a domain;
/// otherwise the original target is kept. Xray only replaces the address, so
/// the original destination port is always preserved.
pub fn route_target(target: &Target, result: &SniffResult, override_target: bool) -> Target {
    if !override_target {
        return target.clone();
    }
    Target::new(sniffed_address(&result.domain), target.port)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::geodata::test_support::*;
    use crate::geodata::{GEOIP_FILE, GEOSITE_FILE};
    use tokio::io::AsyncWriteExt;

    #[test]
    fn parses_http_host_with_and_without_port() {
        let head = b"GET /path HTTP/1.1\r\nHost: Example.COM:8080\r\n\r\n";
        let r = sniff_http(head).unwrap();
        assert_eq!(r.protocol, SniffProtocol::Http);
        assert_eq!(r.protocol.as_str(), "http1");
        assert_eq!(r.domain, "example.com");
        assert_eq!(r.port, Some(8080));
        assert_eq!(r.attrs.get(":method").map(String::as_str), Some("GET"));
        assert_eq!(r.attrs.get(":path").map(String::as_str), Some("/path"));
        // Xray exposes the header under its lowercased name (`host`, value
        // with the port) and has no `:host` attribute.
        assert_eq!(
            r.attrs.get("host").map(String::as_str),
            Some("Example.COM:8080")
        );
        assert!(!r.attrs.contains_key(":host"));

        let head = b"POST / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let r = sniff_http(head).unwrap();
        assert_eq!(r.domain, "example.com");
        assert_eq!(r.port, None);

        // Xray's ParseHost/ParseAddress keep a trailing dot: the domain stays
        // `example.com.` (routing matchers trim trailing dots separately).
        let head = b"POST / HTTP/1.1\r\nHost: example.com.\r\n\r\n";
        let r = sniff_http(head).unwrap();
        assert_eq!(r.domain, "example.com.");
        assert_eq!(r.port, None);

        assert!(sniff_http(b"NOTAHTTP / HTTP/1.1\r\nHost: x\r\n\r\n").is_none());
        assert!(sniff_http(b"GET / HTTP/1.1\r\n\r\n").is_none());
        // Xray only requires the buffer to *start* with a method name; the rest
        // of the request line is not validated.
        assert_eq!(
            sniff_http(b"GETX / HTTP/1.1\r\nHost: x\r\n\r\n")
                .unwrap()
                .domain,
            "x"
        );
        // Methods Xray does not know (`PATCH`) are not HTTP for the sniffer.
        assert!(sniff_http(b"PATCH / HTTP/1.1\r\nHost: x\r\n\r\n").is_none());
    }

    #[test]
    fn sniff_attrs_exposes_xray_http_attributes() {
        // `:method` is the raw request-line token (Xray's sniffer does not
        // uppercase it); `:path` keeps the query; headers appear under their
        // lowercased names; there is no `:host` attribute.
        let head = b"post /search?q=x%20y HTTP/1.1\r\nHost: example.com\r\nX-Custom: Value\r\n\r\n";
        let attrs = sniff_attrs(SniffProtocol::Http, head);
        assert_eq!(attrs.get(":method").map(String::as_str), Some("post"));
        assert_eq!(
            attrs.get(":path").map(String::as_str),
            Some("/search?q=x%20y")
        );
        assert_eq!(attrs.get("host").map(String::as_str), Some("example.com"));
        assert_eq!(attrs.get("x-custom").map(String::as_str), Some("Value"));
        assert!(!attrs.contains_key(":host"));

        // Xray records attributes even when no `Host` header exists, the head
        // is unterminated, or the head is incomplete (it then returns
        // ErrNoClue); `sniff_http` itself keeps requiring a valid Host.
        let no_host = b"GET /only-path HTTP/1.1\r\n\r\n";
        let attrs = sniff_attrs(SniffProtocol::Http, no_host);
        assert_eq!(attrs.get(":path").map(String::as_str), Some("/only-path"));
        assert!(!attrs.contains_key(":host"));
        assert_eq!(attrs.get(":method").map(String::as_str), Some("GET"));

        let partial = b"POST /form HTTP/1.1\r\nHost: partial.exam";
        let attrs = sniff_http_attrs(partial);
        assert_eq!(attrs.get(":method").map(String::as_str), Some("POST"));
        assert_eq!(attrs.get(":path").map(String::as_str), Some("/form"));
        assert_eq!(attrs.get("host").map(String::as_str), Some("partial.exam"));
        assert_eq!(sniff_attrs(SniffProtocol::Http, partial), attrs);

        // `:method`/`:path` require exactly three space-separated request-line
        // parts, like Xray's `len(RequestLineParts) == 3`.
        let attrs = sniff_attrs(SniffProtocol::Http, b"GET /a HTTP/1.1 extra\r\n\r\n");
        assert!(!attrs.contains_key(":method"));
        assert!(!attrs.contains_key(":path"));

        // Header names are not trimmed before `:`: `Host : x` produces the key
        // `"host "`, which is not the host, so the request is not sniffed.
        let spaced = b"GET / HTTP/1.1\r\nHost : example.com\r\n\r\n";
        let attrs = sniff_attrs(SniffProtocol::Http, spaced);
        assert_eq!(attrs.get("host ").map(String::as_str), Some("example.com"));
        assert!(!attrs.contains_key("host"));
        assert!(sniff_http(spaced).is_none());

        // Xray splits on `\n` and stops at an empty piece: with LF-only line
        // endings the blank line ends the scan.
        let lf = b"GET / HTTP/1.1\nHost: example.com\n\nHost: later.example\n";
        assert_eq!(
            sniff_attrs(SniffProtocol::Http, lf)
                .get("host")
                .map(String::as_str),
            Some("example.com")
        );
        assert_eq!(sniff_http(lf).unwrap().domain, "example.com");

        // With CRLF the blank line is the non-empty piece "\r", so (exactly as
        // in Xray) scanning continues into bytes buffered after the head, and
        // a later `host:` line wins.
        let with_body = b"GET / HTTP/1.1\r\nHost: first.example\r\n\r\nHost: body.example\r\n";
        assert_eq!(
            sniff_attrs(SniffProtocol::Http, with_body)
                .get("host")
                .map(String::as_str),
            Some("body.example")
        );
        assert_eq!(sniff_http(with_body).unwrap().domain, "body.example");

        assert!(sniff_attrs(SniffProtocol::Http, b"garbage").is_empty());
        assert!(sniff_attrs(SniffProtocol::Http, b"GE").is_empty());
        assert!(sniff_attrs(SniffProtocol::Tls, head).is_empty());
    }

    #[test]
    fn sniff_http_host_parsing_follows_xray_parse_host() {
        let with_host = |host: &str| {
            let mut head = b"GET / HTTP/1.1\r\nHost: ".to_vec();
            head.extend_from_slice(host.as_bytes());
            head.extend_from_slice(b"\r\n\r\n");
            sniff_http(&head)
        };

        // `example.com:` is accepted by Go's SplitHostPort with an empty port:
        // host `example.com`, default port, no explicit port recorded.
        let r = with_host("example.com:").unwrap();
        assert_eq!(r.domain, "example.com");
        assert_eq!(r.port, None);

        // A non-numeric port is a ParseHost error: SniffHTTP returns it and no
        // override happens (the attributes were already stored).
        assert!(with_host("example.com:abc").is_none());
        assert!(with_host("example.com:8o").is_none());
        assert!(with_host("example.com: 80").is_none());

        // strconv.Atoi accepts a sign and net.Port truncates to 16 bits:
        // `example.com:+80` and `example.com:99999` are valid overrides.
        let r = with_host("example.com:+80").unwrap();
        assert_eq!(r.domain, "example.com");
        assert_eq!(r.port, Some(80));
        let r = with_host("example.com:99999").unwrap();
        assert_eq!(r.domain, "example.com");
        assert_eq!(r.port, Some(34_463));
        let r = with_host("example.com:-1").unwrap();
        assert_eq!(r.domain, "example.com");
        assert_eq!(r.port, Some(u16::MAX));

        // Bracketed IPv6: brackets stripped, the port split off, canonical IP.
        let r = with_host("[::1]:8080").unwrap();
        assert_eq!(r.domain, "::1");
        assert_eq!(r.port, Some(8080));
        let r = with_host("[::1]").unwrap();
        assert_eq!(r.domain, "::1");
        assert_eq!(r.port, None);
        let r = with_host("[2001:DB8::1]:443").unwrap();
        assert_eq!(r.domain, "2001:db8::1");
        assert_eq!(r.port, Some(443));

        // IP literals without brackets or port stay IPs.
        assert_eq!(with_host("10.0.0.1").unwrap().domain, "10.0.0.1");
        let r = with_host("10.0.0.1:80").unwrap();
        assert_eq!(r.domain, "10.0.0.1");
        assert_eq!(r.port, Some(80));
        // IPv4-mapped IPv6 is normalised to IPv4 like Xray's IPAddress.
        assert_eq!(with_host("[::ffff:10.0.0.1]").unwrap().domain, "10.0.0.1");

        // Unbracketed IPv6, too many colons and malformed brackets are
        // SplitHostPort errors other than "missing port": no override.
        assert!(with_host("::1").is_none());
        assert!(with_host("::1:80").is_none());
        assert!(with_host("example.com:80:90").is_none());
        assert!(with_host("[::1").is_none());
        assert!(with_host("[::1]:80:90").is_none());
        assert!(with_host("example.com:80]").is_none());

        // Empty host (`Host: `, `Host: :80`, `Host: []:80`) yields no result.
        assert!(with_host("").is_none());
        assert!(with_host(":80").is_none());
        assert!(with_host("[]:80").is_none());
    }

    fn tls_hello_with_sni(sni: &[u8]) -> Vec<u8> {
        // ClientHello body: version(2) random(32) sid_len(1)=0
        // cipher_suites len(2)=2 + one suite; compression len(1)=1 + method
        // extensions len(2) = 4 + 5 + sni.len()
        let mut list = Vec::new();
        // names_len covers the name entries: type(1) + len(2) + name.
        list.extend_from_slice(&((3 + sni.len()) as u16).to_be_bytes());
        list.push(0x00);
        list.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        list.extend_from_slice(sni);
        tls_hello_with_server_name_list(&list)
    }

    /// Builds a ClientHello record carrying a server-name extension whose
    /// payload is `list` verbatim, so tests can add malformed list lengths or
    /// extra name entries.
    fn tls_hello_with_server_name_list(list: &[u8]) -> Vec<u8> {
        let mut ext = Vec::new();
        ext.extend_from_slice(&0x0000u16.to_be_bytes());
        ext.extend_from_slice(&(list.len() as u16).to_be_bytes());
        ext.extend_from_slice(list);

        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0u8; 32]);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&0x1301u16.to_be_bytes());
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let mut hs = vec![0x01, 0, 0, 0];
        hs[1..4].copy_from_slice(&(body.len() as u32).to_be_bytes()[1..4]);
        hs.extend_from_slice(&body);
        let mut record = vec![0x16, 0x03, 0x01, 0, 0];
        record[3..5].copy_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);
        record
    }

    #[test]
    fn parses_tls_client_hello_sni() {
        let record = tls_hello_with_sni(b"www.Example.com");
        let r = sniff_tls(&record).unwrap();
        assert_eq!(r.protocol, SniffProtocol::Tls);
        assert_eq!(r.domain, "www.example.com");
        assert_eq!(r.port, None);
        assert!(sniff_tls(&record[..record.len() - 2]).is_none());
    }

    #[test]
    fn tls_sni_validation_matches_xray_client_hello_parser() {
        // Valid: a plain host name is lowercased.
        assert_eq!(
            sniff_tls(&tls_hello_with_sni(b"Example.COM"))
                .unwrap()
                .domain,
            "example.com"
        );
        // Xray rejects a trailing dot (`errNotClientHello`) instead of trimming
        // it, so no override happens for `example.com.`.
        assert!(sniff_tls(&tls_hello_with_sni(b"example.com.")).is_none());
        assert!(sniff_tls(&tls_hello_with_sni(b".")).is_none());
        // Any byte <= 0x20 rejects the name (Xray returns ErrProtoNeedMoreData
        // for control characters / spaces, which never yields a sniff result).
        assert!(sniff_tls(&tls_hello_with_sni(b"example.com ")).is_none());
        assert!(sniff_tls(&tls_hello_with_sni(b"bad host")).is_none());
        assert!(sniff_tls(&tls_hello_with_sni(b"\x01example.com")).is_none());
        assert!(sniff_tls(&tls_hello_with_sni(b"example.com\n")).is_none());
        // 0x21 ('!') is the first accepted byte.
        assert_eq!(
            sniff_tls(&tls_hello_with_sni(b"!ok")).unwrap().domain,
            "!ok"
        );

        // The server-name list length must equal the remaining extension
        // bytes: a list length that is one byte too long (or too short) is a
        // ClientHello error, not a partial parse.
        let mut list = Vec::new();
        list.extend_from_slice(&(11u16 + 1).to_be_bytes()); // claims 12 bytes
        list.push(0x00);
        list.extend_from_slice(&11u16.to_be_bytes());
        list.extend_from_slice(b"example.com");
        assert!(sniff_tls(&tls_hello_with_server_name_list(&list)).is_none());
        let mut list = Vec::new();
        list.extend_from_slice(&(11u16 - 1).to_be_bytes()); // claims 10 bytes
        list.push(0x00);
        list.extend_from_slice(&11u16.to_be_bytes());
        list.extend_from_slice(b"example.com");
        assert!(sniff_tls(&tls_hello_with_server_name_list(&list)).is_none());

        // Every name entry is walked: a leading non-host_name entry is skipped
        // and the later host_name entry wins.
        let mut list = Vec::new();
        list.extend_from_slice(&(3u16 + 3 + 11 + 3).to_be_bytes());
        list.push(0x01); // name_type != 0: not a host_name
        list.extend_from_slice(&3u16.to_be_bytes());
        list.extend_from_slice(b"abc");
        list.push(0x00);
        list.extend_from_slice(&11u16.to_be_bytes());
        list.extend_from_slice(b"example.com");
        assert_eq!(
            sniff_tls(&tls_hello_with_server_name_list(&list))
                .unwrap()
                .domain,
            "example.com"
        );

        // A list with only an unknown-type entry and no host_name yields no
        // SNI at all (Xray walks the whole list and ends with errNotTLS).
        let mut list = Vec::new();
        list.extend_from_slice(&(3u16 + 1).to_be_bytes());
        list.push(0x01);
        list.extend_from_slice(&1u16.to_be_bytes());
        list.push(b'x');
        assert!(sniff_tls(&tls_hello_with_server_name_list(&list)).is_none());

        // An empty host_name is rejected (RFC 6066 requires a non-empty name).
        let mut list = Vec::new();
        list.extend_from_slice(&3u16.to_be_bytes());
        list.push(0x00);
        list.extend_from_slice(&0u16.to_be_bytes());
        assert!(sniff_tls(&tls_hello_with_server_name_list(&list)).is_none());
    }

    #[test]
    fn route_target_preserves_original_port() {
        let head = b"GET / HTTP/1.1\r\nHost: example.com:8080\r\n\r\n";
        let result = sniff_http(head).unwrap();
        assert_eq!(result.port, Some(8080));
        let original = Target::from_host_port("1.2.3.4", 443);
        let routed = route_target(&original, &result, true);
        assert_eq!(routed.address.domain(), Some("example.com"));
        assert_eq!(routed.port, 443);
        assert_eq!(route_target(&original, &result, false), original);
    }

    #[test]
    fn sniffed_ip_literal_host_routes_as_an_ip_address() {
        // Xray's dispatcher replaces the address with `net.ParseAddress(domain)`,
        // so an IP-literal Host is an IP target and `ip:` routing rules see it
        // (F-02: it must not become `Address::Domain("10.0.0.1")`).
        let original = Target::from_host_port("127.0.0.1", 80);
        let routed = |head: &[u8]| {
            let result = sniff_http(head).unwrap();
            route_target(&original, &result, true)
        };

        let t = routed(b"GET / HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\n");
        assert_eq!(t.address, Address::Ip("10.0.0.1".parse().unwrap()));
        assert_eq!(t.port, 80);

        let t = routed(b"GET / HTTP/1.1\r\nHost: 10.0.0.1:8080\r\n\r\n");
        assert_eq!(t.address, Address::Ip("10.0.0.1".parse().unwrap()));
        // Xray replaces only the address; the original destination port stays.
        assert_eq!(t.port, 80);

        let t = routed(b"GET / HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n");
        assert_eq!(t.address, Address::Ip("::1".parse().unwrap()));
        assert_eq!(t.port, 80);

        let t = routed(b"GET / HTTP/1.1\r\nHost: [::ffff:10.0.0.1]\r\n\r\n");
        assert_eq!(t.address, Address::Ip("10.0.0.1".parse().unwrap()));

        // A real name stays a Domain, and so does a dotted-quad with a trailing
        // dot (Xray's ParseAddress does not treat that as an IP literal).
        let t = routed(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
        assert_eq!(t.address.domain(), Some("example.com"));
        let t = routed(b"GET / HTTP/1.1\r\nHost: 10.0.0.1.\r\n\r\n");
        assert_eq!(t.address.domain(), Some("10.0.0.1."));
        assert_eq!(t.address.ip(), None);

        // routeOnly keeps the original dial target.
        let result = sniff_http(b"GET / HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\n").unwrap();
        assert_eq!(route_target(&original, &result, false), original);
    }

    #[test]
    fn sniffed_ip_literal_host_satisfies_ip_routing_rules() {
        use crate::config::{RoutingConfig, RoutingRule};
        use crate::router::Router;

        // The F-02 scenario: with domainStrategy AsIs an `ip:` rule must see a
        // sniffed `Host: 10.0.0.1` as an IP target, so it fires instead of
        // being bypassed by a numeric "domain".
        let routing = RoutingConfig {
            domain_strategy: "AsIs".into(),
            rules: vec![RoutingRule {
                ip: vec!["10.0.0.0/8".into()],
                outbound_tag: Some("block".into()),
                ..Default::default()
            }],
            balancers: Vec::new(),
        };
        let router = Router::new(&routing, "proxy".into()).unwrap();
        let original = Target::from_host_port("127.0.0.1", 80);

        let result = sniff_http(b"GET / HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\n").unwrap();
        let routed = route_target(&original, &result, true);
        assert_eq!(router.select(&routed, "in"), "block");
        // The unsniffed target (the real echo IP) does not match the rule.
        assert_eq!(router.select(&original, "in"), "proxy");

        // An IPv6 literal behaves the same; a domain Host is not an IP target.
        let result = sniff_http(b"GET / HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n").unwrap();
        let routed = route_target(&original, &result, true);
        assert_eq!(routed.address.ip(), Some("::1".parse().unwrap()));
        assert_eq!(router.select(&routed, "in"), "proxy");
        let result = sniff_http(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").unwrap();
        let routed = route_target(&original, &result, true);
        assert_eq!(routed.address.domain(), Some("example.com"));
        assert_eq!(router.select(&routed, "in"), "proxy");
    }

    #[test]
    fn compiled_exclusions_implement_xray_matchers() {
        let domains = vec![
            "full:onlyexact.test".to_owned(), // exact
            "keyword:keyword-ads".to_owned(), // substring
            "example.com".to_owned(),         // bare: Xray's Domain_Substr
            "domain:suffix.test".to_owned(),  // label suffix
            "regexp:^ads[0-9]+\\.".to_owned(),
            "dotless:local".to_owned(),
        ];
        let ips = vec!["10.0.0.0/8".to_owned(), "!192.168.0.0/16".to_owned()];
        let excludes = SniffExclusions::compile(&domains, &ips).unwrap();

        let result = |domain: &str| SniffResult {
            protocol: SniffProtocol::Http,
            domain: domain.to_owned(),
            port: None,
            attrs: BTreeMap::new(),
        };
        let target = |ip: &str| Target::from_host_port(ip, 443);
        // `!192.168.0.0/16` excludes everything outside that range, so use an
        // address inside it while testing domain-only conditions.
        let neutral = target("192.168.1.2");

        assert!(excludes.is_excluded(&result("ONLYEXACT.test"), &neutral));
        assert!(!excludes.is_excluded(&result("sub.onlyexact.test"), &neutral));
        assert!(excludes.is_excluded(&result("keyword-ads.tracker.net"), &neutral));
        assert!(!excludes.is_excluded(&result("keyword-ad.tracker.net"), &neutral));
        assert!(excludes.is_excluded(&result("ads12.tracker.net"), &neutral));
        assert!(excludes.is_excluded(&result("localhost"), &neutral));
        assert!(!excludes.is_excluded(&result("a.local"), &neutral));

        // A bare entry is a substring rule (`geodata.Domain_Substr`), not a
        // suffix: `notexample.com` and `example.com.evil.net` are excluded.
        assert!(excludes.is_excluded(&result("example.com"), &neutral));
        assert!(excludes.is_excluded(&result("notexample.com"), &neutral));
        assert!(excludes.is_excluded(&result("example.com.evil.net"), &neutral));
        assert!(!excludes.is_excluded(&result("sub.example.org"), &neutral));
        // `domain:` stays the label-suffix rule.
        assert!(excludes.is_excluded(&result("suffix.test"), &neutral));
        assert!(excludes.is_excluded(&result("a.suffix.test"), &neutral));
        assert!(!excludes.is_excluded(&result("notsuffix.test"), &neutral));

        assert!(excludes.is_excluded(&result("other.test"), &target("10.1.2.3")));
        assert!(excludes.is_excluded(&result("other.test"), &target("172.16.0.1")));
        assert!(!excludes.is_excluded(&result("other.test"), &target("192.168.1.2")));
    }

    #[test]
    fn empty_exclusion_entry_matches_every_domain_like_xray() {
        let result = |domain: &str| SniffResult {
            protocol: SniffProtocol::Http,
            domain: domain.to_owned(),
            port: None,
            attrs: BTreeMap::new(),
        };
        let target = Target::from_host_port("192.168.1.2", 443);

        // Xray's ParseDomainRules("") is Domain_Substr("") and Substr("")
        // matches every string, so `domainsExcluded: [""]` excludes every
        // override instead of being skipped.
        let excludes = SniffExclusions::compile(&[String::new()], &[]).unwrap();
        assert!(excludes.is_excluded(&result("anything.example"), &target));
        assert!(excludes.is_excluded(&result("10.0.0.1"), &target));

        // Entries are used verbatim: a whitespace-only entry is Substr("   ")
        // and matches nothing.
        let excludes = SniffExclusions::compile(&["   ".to_owned()], &[]).unwrap();
        assert!(!excludes.is_excluded(&result("anything.example"), &target));

        // An empty IP entry is a configuration error, like Xray's ParseIPRules
        // (the empty string is not an address family).
        assert!(SniffExclusions::compile(&[], &[String::new()]).is_err());

        // A result without a domain never consults the exclusions (Xray's
        // shouldOverride returns false for an empty domain first).
        let excludes = SniffExclusions::compile(&[String::new()], &[]).unwrap();
        assert!(!excludes.is_excluded(&result(""), &target));
    }

    #[test]
    fn compiled_exclusions_load_geodata_and_reject_invalid_entries() {
        let dir = temp_asset_dir("sniff-exclusions");
        let site = geosite(
            "TEST",
            &[
                domain(2, "geo.example", &[attribute("ads", Some(true))]),
                domain(2, "plain.example", &[]),
            ],
        );
        std::fs::write(dir.join(GEOSITE_FILE), list(&[geosite("OTHER", &[]), site])).unwrap();
        std::fs::write(
            dir.join(GEOIP_FILE),
            list(&[geoip("BLOCK", &[cidr(&[203, 0, 113, 0], 24)], false)]),
        )
        .unwrap();

        let excludes = SniffExclusions::compile_with_asset_dir(
            &["geosite:TEST@ads".to_owned()],
            &["geoip:BLOCK".to_owned()],
            Some(&dir),
        )
        .unwrap();
        let mut result = SniffResult {
            protocol: SniffProtocol::Http,
            domain: "geo.example".to_owned(),
            port: None,
            attrs: BTreeMap::new(),
        };
        assert!(excludes.is_excluded(&result, &Target::from_host_port("1.1.1.1", 443)));
        result.domain = "plain.example".to_owned();
        assert!(!excludes.is_excluded(&result, &Target::from_host_port("1.1.1.1", 443)));
        assert!(excludes.is_excluded(&result, &Target::from_host_port("203.0.113.5", 443)));

        assert!(SniffExclusions::compile(&["regexp:(".to_owned()], &[]).is_err());
        assert!(SniffExclusions::compile(&["regexp:".to_owned()], &[]).is_ok());
        assert!(SniffExclusions::compile(&["ext:custom.dat:cn".to_owned()], &[]).is_err());
        assert!(SniffExclusions::compile(&[], &["not-an-ip".to_owned()]).is_err());
        assert!(SniffExclusions::compile(&[], &["ext:custom.dat:cn".to_owned()]).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn sniff_stream_reads_split_tls_record_within_deadline() {
        let record = tls_hello_with_sni(b"split.example.com");
        let split = 7;
        let (mut tx, rx) = tokio::io::duplex(128);
        let writer_record = record.clone();
        let writer = tokio::spawn(async move {
            tx.write_all(&writer_record[..split]).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            tx.write_all(&writer_record[split..]).await.unwrap();
        });

        let start = std::time::Instant::now();
        let (prefix, mut replay) =
            sniff_stream(rx, std::time::Duration::from_millis(400), 1024).await;
        let elapsed = start.elapsed();
        writer.await.unwrap();

        assert_eq!(prefix, record);
        assert_eq!(sniff_tls(&prefix).unwrap().domain, "split.example.com");
        assert!(
            elapsed < std::time::Duration::from_millis(300),
            "TLS sniff waited {elapsed:?}; should stop after the complete record"
        );
        let mut out = Vec::new();
        replay.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, record);
    }

    /// A ClientHello whose buffered body (random, session id, key share) can
    /// contain the four bytes `\r\n\r\n`, split across TCP segments at the
    /// position after the terminator so the prefix the sniffer sees first
    /// contains it.
    fn tls_hello_with_crlfcrlf_in_random(sni: &[u8]) -> (Vec<u8>, usize) {
        let mut list = Vec::new();
        list.extend_from_slice(&((3 + sni.len()) as u16).to_be_bytes());
        list.push(0x00);
        list.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        list.extend_from_slice(sni);
        let mut ext = Vec::new();
        ext.extend_from_slice(&0x0000u16.to_be_bytes());
        ext.extend_from_slice(&(list.len() as u16).to_be_bytes());
        ext.extend_from_slice(&list);

        let mut random = [0xAAu8; 32];
        random[10..14].copy_from_slice(b"\r\n\r\n");

        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&random);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&0x1301u16.to_be_bytes());
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let mut hs = vec![0x01, 0, 0, 0];
        hs[1..4].copy_from_slice(&(body.len() as u32).to_be_bytes()[1..4]);
        hs.extend_from_slice(&body);
        let mut record = vec![0x16, 0x03, 0x01, 0, 0];
        record[3..5].copy_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);
        // The test splits the record just after the `\r\n\r\n` in random
        // (record header 5 + handshake header 4 + version 2 + offset 10..14).
        let split = 5 + 4 + 2 + 14;
        (record, split)
    }

    #[tokio::test]
    async fn sniff_stream_does_not_break_tls_client_hello_containing_crlfcrlf() {
        let (record, split) = tls_hello_with_crlfcrlf_in_random(b"crlf.example.com");
        assert!(record[..split].windows(4).any(|w| w == b"\r\n\r\n"));
        assert_eq!(
            record[split..]
                .windows(4)
                .filter(|w| *w == b"\r\n\r\n")
                .count(),
            0
        );

        let (mut tx, rx) = tokio::io::duplex(128);
        let writer_record = record.clone();
        let writer = tokio::spawn(async move {
            tx.write_all(&writer_record[..split]).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            tx.write_all(&writer_record[split..]).await.unwrap();
        });

        let start = std::time::Instant::now();
        let (prefix, mut replay) =
            sniff_stream(rx, std::time::Duration::from_millis(400), 1024).await;
        let elapsed = start.elapsed();
        writer.await.unwrap();

        // The `\r\n\r\n` inside the split ClientHello must not end the sniff
        // early: the complete record is buffered and its SNI extracted.
        assert_eq!(prefix, record);
        assert_eq!(sniff_tls(&prefix).unwrap().domain, "crlf.example.com");
        assert!(
            elapsed < std::time::Duration::from_millis(300),
            "TLS sniff waited {elapsed:?}; should stop at the record boundary"
        );
        let mut out = Vec::new();
        replay.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, record);
    }

    #[tokio::test]
    async fn sniff_stream_still_stops_at_http_head_end_without_host() {
        // The `\r\n\r\n` early break must keep working for HTTP candidates: an
        // HTTP head with no Host is relayed without waiting for more bytes.
        let request = b"GET /only HTTP/1.1\r\nX-Other: 1\r\n\r\n".to_vec();
        let (mut tx, rx) = tokio::io::duplex(64);
        let writer_request = request.clone();
        let writer = tokio::spawn(async move {
            tx.write_all(&writer_request).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        });
        let start = std::time::Instant::now();
        let (prefix, mut replay) = sniff_stream(rx, std::time::Duration::from_secs(2), 1024).await;
        let elapsed = start.elapsed();
        writer.await.unwrap();
        assert_eq!(prefix, request);
        assert!(
            elapsed < std::time::Duration::from_millis(200),
            "HTTP head-end sniff waited {elapsed:?}"
        );
        let mut out = Vec::new();
        replay.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, request);
    }

    #[tokio::test]
    async fn sniff_stream_stops_early_on_unknown_prefix() {
        // A scripted reader that delivers an unrecognisable 5-byte prefix
        // first. The early-stop path must break before the 2s timeout instead
        // of waiting for more bytes.
        struct TwoReads {
            first: Vec<u8>,
            second: Vec<u8>,
            first_done: bool,
        }

        impl AsyncRead for TwoReads {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                let chunk = if !self.first_done {
                    self.first_done = true;
                    &mut self.first
                } else {
                    &mut self.second
                };
                if chunk.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                let n = buf.remaining().min(chunk.len());
                buf.put_slice(&chunk[..n]);
                chunk.drain(..n);
                Poll::Ready(Ok(()))
            }
        }

        let data = b"\x00\xff\x13\x37unknown-protocol-payload".to_vec();
        let reader = TwoReads {
            first: data[..5].to_vec(),
            second: data[5..].to_vec(),
            first_done: false,
        };
        let start = std::time::Instant::now();
        let (prefix, mut replay) =
            sniff_stream(reader, std::time::Duration::from_secs(2), 1024).await;
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_millis(300),
            "{elapsed:?}"
        );
        assert_eq!(prefix, data[..5]);
        let mut out = Vec::new();
        replay.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, data);
    }

    #[tokio::test]
    async fn sniff_stream_sniffs_a_byte_by_byte_trickled_request() {
        // A 1-byte trickle used to re-parse the whole buffer on every read
        // (O(n^2)); the incremental checks must still produce the Host as soon
        // as the line is complete and replay every byte.
        let request =
            b"GET /trickle HTTP/1.1\r\nHost: trickle.example\r\nUser-Agent: x\r\n\r\n".to_vec();
        let (mut tx, rx) = tokio::io::duplex(64);
        let writer_request = request.clone();
        let writer = tokio::spawn(async move {
            for byte in &writer_request {
                tx.write_all(&[*byte]).await.unwrap();
            }
            // Keep the stream open briefly so the sniffer's early exit (not
            // EOF) is what ends the read loop.
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        });

        let start = std::time::Instant::now();
        let (prefix, mut replay) = sniff_stream(rx, std::time::Duration::from_secs(2), 1024).await;
        let elapsed = start.elapsed();
        writer.await.unwrap();

        assert_eq!(sniff(&prefix).unwrap().domain, "trickle.example");
        assert!(
            elapsed < std::time::Duration::from_millis(1500),
            "trickled request sniff waited {elapsed:?}"
        );
        let mut out = Vec::new();
        replay.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, request);
    }

    #[tokio::test]
    async fn replay_returns_consumed_bytes() {
        let data = b"hello world".to_vec();
        let (sniffed, mut replay) =
            sniff_stream(&data[..], std::time::Duration::from_millis(50), 5).await;
        assert_eq!(sniffed, b"hello");
        let mut out = Vec::new();
        replay.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, data);
    }
}
