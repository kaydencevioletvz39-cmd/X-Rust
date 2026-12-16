//! Minimal, allocation-bounded sniffing of the first application bytes on a
//! TCP stream: HTTP/1 `Host` and TLS ClientHello SNI.
//!
//! The pure parsers here are independent of the socket layer so they can be
//! unit-tested with static byte sequences. `sniff_stream` wraps an
//! [`AsyncRead`] with a replay buffer: bytes consumed while sniffing are
//! re-served before the underlying stream, so no application data is lost.

use crate::address::{Address, Target};
use crate::config::SniffingConfig;
use crate::router::Cidr;
use std::collections::BTreeMap;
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
            Self::Http => "http",
            Self::Tls => "tls",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SniffResult {
    pub protocol: SniffProtocol,
    /// Lowercased, trailing-dot-trimmed host name (or IP string).
    pub domain: String,
    pub port: Option<u16>,
    /// Xray-style routing attributes from the sniffed request. HTTP exposes
    /// `:method`, `:path` (request target, including any query), `:host`, and
    /// every request header under its lowercased name. TLS exposes none.
    pub attrs: BTreeMap<String, String>,
}

#[derive(Debug)]
struct HttpHead {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
}

impl HttpHead {
    fn attrs(&self) -> BTreeMap<String, String> {
        let mut attrs = self.headers.clone();
        attrs.insert(":method".to_owned(), self.method.to_ascii_uppercase());
        attrs.insert(":path".to_owned(), self.target.clone());
        if let Some(host) = self.headers.get("host") {
            attrs.insert(":host".to_owned(), host.clone());
        }
        attrs
    }
}

/// Parses an HTTP/1.x request head when it is complete in `data`.
///
/// Recognises the common methods. Returns `None` when the data is not (yet)
/// recognisably HTTP or is incomplete. A `Host` header is not required here
/// so [`sniff_attrs`] can still expose method/path for partial heads.
fn parse_http_head(data: &[u8]) -> Option<HttpHead> {
    let end = data.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let head = &data[..end];
    let first_line = head.split(|&b| b == b'\n').next()?;
    let mut parts = first_line.split(|&b| b == b' ').filter(|p| !p.is_empty());
    let method = String::from_utf8_lossy(parts.next()?).into_owned();
    if !["GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "CONNECT"]
        .iter()
        .any(|m| method.eq_ignore_ascii_case(m))
    {
        return None;
    }
    let target = String::from_utf8_lossy(parts.next()?).into_owned();
    let text = String::from_utf8_lossy(head);
    let mut headers = BTreeMap::new();
    for line in text.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            if !key.is_empty() {
                headers.insert(key, v.trim().to_owned());
            }
        }
    }
    Some(HttpHead {
        method,
        target,
        headers,
    })
}

/// Parses an HTTP/1.x request head when it is complete in `data`.
///
/// Recognises the common methods and requires a `Host` header. Returns `None`
/// when the data is not (yet) recognisably HTTP or is incomplete.
pub fn sniff_http(data: &[u8]) -> Option<SniffResult> {
    let head = parse_http_head(data)?;
    let host = head.headers.get("host")?.clone();
    if host.is_empty() {
        return None;
    }
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let (domain, port) = match host.rsplit_once(':') {
        Some((h, p))
            if !h.contains(':') && p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() =>
        {
            (h.to_owned(), p.parse::<u16>().ok())
        }
        _ => (host, None),
    };
    if domain.is_empty() {
        return None;
    }
    Some(SniffResult {
        protocol: SniffProtocol::Http,
        domain,
        port,
        attrs: head.attrs(),
    })
}

/// Extracts Xray-style routing attributes from a sniffed first packet.
///
/// For HTTP the map contains `:method` (uppercased), `:path` (request target,
/// including any query), `:host`, and every request header with a lowercased
/// key. TLS carries no attributes and yields an empty map.
pub fn sniff_attrs(protocol: SniffProtocol, data: &[u8]) -> BTreeMap<String, String> {
    match protocol {
        SniffProtocol::Http => parse_http_head(data)
            .map(|head| head.attrs())
            .unwrap_or_default(),
        SniffProtocol::Tls => BTreeMap::new(),
    }
}

/// Parses a TLS ClientHello record (type 0x16, legacy version 0x03xx) from
/// `data` and extracts SNI (extension 0x0000, host_name type 0).
///
/// Returns `None` on incomplete/truncated/malformed data.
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
    if ext_end > body.len() {
        return None;
    }
    while p + 4 <= ext_end {
        let typ = u16::from_be_bytes([body[p], body[p + 1]]);
        let len = u16::from_be_bytes([body[p + 2], body[p + 3]]) as usize;
        p += 4;
        let end = p.checked_add(len)?;
        if end > ext_end {
            return None;
        }
        if typ == 0x0000 {
            // server_name_list: 2-byte list length, then type(1) + 2-byte len.
            let list = &body[p..end];
            if list.len() < 5 || list[2] != 0x00 {
                return None;
            }
            let name_len = u16::from_be_bytes([list[3], list[4]]) as usize;
            if name_len == 0 || 5 + name_len > list.len() {
                return None;
            }
            let name = std::str::from_utf8(&list[5..5 + name_len]).ok()?;
            let domain = name.trim_end_matches('.').to_ascii_lowercase();
            if domain.is_empty() {
                return None;
            }
            return Some(SniffResult {
                protocol: SniffProtocol::Tls,
                domain,
                port: None,
                attrs: BTreeMap::new(),
            });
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
pub async fn sniff_stream<R: AsyncRead + Unpin>(
    mut r: R,
    timeout: std::time::Duration,
    max: usize,
) -> (Vec<u8>, Replay<R>) {
    let mut buf = vec![0u8; max.min(SNIFF_MAX_BYTES)];
    let mut filled = 0usize;
    loop {
        let remaining = &mut buf[filled..];
        if remaining.is_empty() {
            break;
        }
        match tokio::time::timeout(timeout, r.read(remaining)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => {
                filled += n;
                let data = &buf[..filled];
                if sniff(data).is_some() || data.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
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
/// destination with this sniff result. Domain entries are case-insensitive
/// substring matches (Xray's default substring rule); IP entries are CIDRs
/// matched against the *original* target address.
pub fn is_excluded(result: &SniffResult, original: &Target, cfg: &SniffingConfig) -> bool {
    let domain = result.domain.to_ascii_lowercase();
    if cfg.domains_excluded.iter().any(|d| {
        let d = d.trim().trim_start_matches("domain:").to_ascii_lowercase();
        !d.is_empty() && domain.contains(&d)
    }) {
        return true;
    }
    if let Some(ip) = original.address.ip() {
        if cfg
            .ips_excluded
            .iter()
            .filter_map(|s| Cidr::parse(s))
            .any(|c| c.contains(ip))
        {
            return true;
        }
    }
    false
}

/// Applies a sniff result to a route target: returns the domain target when
/// `override_target` is true, otherwise keeps the original target.
pub fn route_target(target: &Target, result: &SniffResult, override_target: bool) -> Target {
    if !override_target {
        return target.clone();
    }
    let port = result.port.unwrap_or(target.port);
    Target::new(Address::Domain(result.domain.clone()), port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_http_host_with_and_without_port() {
        let head = b"GET /path HTTP/1.1\r\nHost: Example.COM:8080\r\n\r\n";
        let r = sniff_http(head).unwrap();
        assert_eq!(r.protocol, SniffProtocol::Http);
        assert_eq!(r.domain, "example.com");
        assert_eq!(r.port, Some(8080));
        assert_eq!(r.attrs.get(":method").map(String::as_str), Some("GET"));
        assert_eq!(r.attrs.get(":path").map(String::as_str), Some("/path"));
        assert_eq!(
            r.attrs.get(":host").map(String::as_str),
            Some("Example.COM:8080")
        );
        assert_eq!(
            r.attrs.get("host").map(String::as_str),
            Some("Example.COM:8080")
        );

        let head = b"POST / HTTP/1.1\r\nHost: example.com.\r\n\r\n";
        let r = sniff_http(head).unwrap();
        assert_eq!(r.domain, "example.com");
        assert_eq!(r.port, None);
        assert!(sniff_http(b"NOTAHTTP / HTTP/1.1\r\nHost: x\r\n\r\n").is_none());
        assert!(sniff_http(b"GET / HTTP/1.1\r\n\r\n").is_none());
    }

    #[test]
    fn sniff_attrs_exposes_xray_http_attributes() {
        let head = b"post /search?q=x%20y HTTP/1.1\r\nHost: example.com\r\nX-Custom: Value\r\n\r\n";
        let attrs = sniff_attrs(SniffProtocol::Http, head);
        assert_eq!(attrs.get(":method").map(String::as_str), Some("POST"));
        assert_eq!(
            attrs.get(":path").map(String::as_str),
            Some("/search?q=x%20y")
        );
        assert_eq!(attrs.get(":host").map(String::as_str), Some("example.com"));
        assert_eq!(attrs.get("x-custom").map(String::as_str), Some("Value"));

        // Xray's sniffer still supplies attributes when no Host header exists
        // (plain-HTTP inbound routing); `sniff_http` itself keeps requiring one.
        let no_host = b"GET /only-path HTTP/1.1\r\n\r\n";
        let attrs = sniff_attrs(SniffProtocol::Http, no_host);
        assert_eq!(attrs.get(":path").map(String::as_str), Some("/only-path"));
        assert!(!attrs.contains_key(":host"));
        assert!(sniff_attrs(SniffProtocol::Http, b"garbage").is_empty());
        assert!(sniff_attrs(SniffProtocol::Tls, head).is_empty());
    }

    fn tls_hello_with_sni(sni: &[u8]) -> Vec<u8> {
        // ClientHello body: version(2) random(32) sid_len(1)=0
        // cipher_suites len(2)=2 + one suite; compression len(1)=1 + method
        // extensions len(2) = 4 + 5 + sni.len()
        let mut ext = Vec::new();
        ext.extend_from_slice(&0x0000u16.to_be_bytes());
        ext.extend_from_slice(&((5 + sni.len()) as u16).to_be_bytes());
        ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        ext.push(0x00);
        ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        ext.extend_from_slice(sni);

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
