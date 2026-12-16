use crate::address::{Address, Target};
use crate::protocol::{Accepted, InboundSession};
use crate::stream::BoxStream;
use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use std::collections::HashMap;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub async fn read_head<R: AsyncRead + Unpin>(r: &mut R, max: usize) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(1024);
    loop {
        let b = r.read_u8().await.context("unexpected EOF in HTTP header")?;
        buf.push(b);
        if buf.len() > max {
            bail!("HTTP header exceeds {max} bytes");
        }
        if buf.ends_with(b"\r\n\r\n") {
            return Ok(buf);
        }
    }
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn raw_header(head: &[u8], name: &str) -> Option<String> {
    let text = String::from_utf8_lossy(head);
    for line in text.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                return Some(v.trim().to_owned());
            }
        }
    }
    None
}

/// How the body of an HTTP/1.1 message is delimited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyFraming {
    None,
    Length(usize),
    Chunked,
    UntilClose,
}

/// Body framing of a proxied request head.
pub fn request_framing(head: &[u8]) -> BodyFraming {
    if let Some(te) = raw_header(head, "transfer-encoding") {
        if te.to_ascii_lowercase().contains("chunked") {
            return BodyFraming::Chunked;
        }
    }
    if let Some(cl) = raw_header(head, "content-length") {
        if let Ok(n) = cl.trim().parse::<usize>() {
            return BodyFraming::Length(n);
        }
    }
    BodyFraming::None
}

/// Body framing of an upstream response head.
pub fn response_framing(head: &[u8]) -> BodyFraming {
    let text = String::from_utf8_lossy(head);
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(200);
    if (100..200).contains(&status) || status == 204 || status == 304 {
        return BodyFraming::None;
    }
    if let Some(te) = raw_header(head, "transfer-encoding") {
        if te.to_ascii_lowercase().contains("chunked") {
            return BodyFraming::Chunked;
        }
    }
    if let Some(cl) = raw_header(head, "content-length") {
        if let Ok(n) = cl.trim().parse::<usize>() {
            return BodyFraming::Length(n);
        }
    }
    BodyFraming::UntilClose
}

/// True when a (rewritten) request head asks for a persistent connection.
pub fn request_wants_keep_alive(head: &[u8]) -> bool {
    let text = String::from_utf8_lossy(head);
    let version = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(2))
        .unwrap_or("HTTP/1.1")
        .to_owned();
    match raw_header(head, "connection").map(|v| v.to_ascii_lowercase()) {
        Some(v) if v.contains("close") => false,
        Some(v) if v.contains("keep-alive") => true,
        _ => version.eq_ignore_ascii_case("HTTP/1.1"),
    }
}

/// True when an upstream response allows the connection to be reused.
pub fn response_allows_keep_alive(head: &[u8]) -> bool {
    let text = String::from_utf8_lossy(head);
    let first = text.lines().next().unwrap_or("");
    let version = first.split_whitespace().next().unwrap_or("HTTP/1.1");
    match raw_header(head, "connection").map(|v| v.to_ascii_lowercase()) {
        Some(v) if v.contains("close") => false,
        Some(v) if v.contains("keep-alive") => true,
        _ => version.eq_ignore_ascii_case("HTTP/1.1"),
    }
}

/// Copies one HTTP body according to `framing`. Returns `Ok(true)` when the
/// body was complete, `Ok(false)` when the peer closed early or the body is
/// close-delimited (the connection cannot be reused).
async fn read_line<R: AsyncRead + Unpin>(r: &mut R, max: usize) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(64);
    loop {
        let b = r.read_u8().await.context("unexpected EOF in HTTP line")?;
        buf.push(b);
        if buf.len() > max {
            bail!("HTTP line exceeds {max} bytes");
        }
        if buf.ends_with(b"\r\n") {
            return Ok(buf);
        }
    }
}

pub async fn copy_body<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    writer: &mut W,
    framing: BodyFraming,
) -> Result<bool> {
    let mut buf = vec![0u8; 16384];
    match framing {
        BodyFraming::None => Ok(true),
        BodyFraming::Length(mut left) => {
            while left > 0 {
                let want = std::cmp::min(left, buf.len());
                let n = reader.read(&mut buf[..want]).await?;
                if n == 0 {
                    return Ok(false);
                }
                writer.write_all(&buf[..n]).await?;
                left -= n;
            }
            Ok(true)
        }
        BodyFraming::Chunked => {
            loop {
                let line = read_line(reader, 4096).await?;
                writer.write_all(&line).await?;
                let size_text = String::from_utf8_lossy(&line);
                let size_text = size_text.trim_end_matches("\r\n");
                let size_hex = size_text.split(';').next().unwrap_or("").trim();
                let size = usize::from_str_radix(size_hex, 16)
                    .with_context(|| format!("invalid chunk size {size_text:?}"))?;
                if size == 0 {
                    // Trailer section ends with an empty line.
                    loop {
                        let trailer = read_line(reader, 4096).await?;
                        writer.write_all(&trailer).await?;
                        if trailer == b"\r\n" {
                            return Ok(true);
                        }
                    }
                }
                let mut left = size;
                while left > 0 {
                    let want = std::cmp::min(left, buf.len());
                    let n = reader.read(&mut buf[..want]).await?;
                    if n == 0 {
                        return Ok(false);
                    }
                    writer.write_all(&buf[..n]).await?;
                    left -= n;
                }
                let mut crlf = [0u8; 2];
                reader.read_exact(&mut crlf).await?;
                writer.write_all(&crlf).await?;
            }
        }
        BodyFraming::UntilClose => loop {
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                return Ok(false);
            }
            writer.write_all(&buf[..n]).await?;
        },
    }
}

fn basic_credentials(headers: &[(String, String)]) -> Option<(String, String)> {
    let value = header_value(headers, "proxy-authorization")
        .or_else(|| header_value(headers, "authorization"))?;
    let token = value
        .strip_prefix("Basic ")
        .or_else(|| value.strip_prefix("basic "))?;
    let raw = B64.decode(token.trim()).ok()?;
    let text = String::from_utf8(raw).ok()?;
    let (u, p) = text.split_once(':')?;
    Some((u.to_owned(), p.to_owned()))
}

fn authorized(users: &HashMap<String, String>, headers: &[(String, String)]) -> bool {
    if users.is_empty() {
        return true;
    }
    match basic_credentials(headers) {
        Some((u, p)) => users
            .get(&u)
            .map(|expected| expected == &p)
            .unwrap_or(false),
        None => false,
    }
}

pub fn parse_authority(authority: &str, default_port: u16) -> Result<Target> {
    let authority = authority.trim();
    if authority.is_empty() {
        bail!("empty authority");
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once(']').context("unterminated IPv6 literal")?;
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>().context("invalid port")?
        } else {
            default_port
        };
        return Ok(Target::new(
            Address::Ip(host.parse().context("invalid IPv6 literal")?),
            port,
        ));
    }
    if let Some((host, port)) = authority.rsplit_once(':') {
        if !host.contains(':') && port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty() {
            return Ok(Target::new(Address::parse(host), port.parse::<u16>()?));
        }
    }
    Ok(Target::new(Address::parse(authority), default_port))
}

fn authority_of(t: &Target) -> String {
    match &t.address {
        Address::Ip(std::net::IpAddr::V6(ip)) => format!("[{ip}]:{}", t.port),
        _ => format!("{}:{}", t.address, t.port),
    }
}

fn parse_absolute_http_uri(uri: &str) -> Result<(Target, String)> {
    let (scheme, rest) = uri.split_once("://").context("not an absolute-form URI")?;
    if !scheme.eq_ignore_ascii_case("http") {
        bail!("unsupported proxy URI scheme {scheme}");
    }
    let split = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let mut authority = &rest[..split];
    if let Some((_, hostpart)) = authority.rsplit_once('@') {
        authority = hostpart;
    }
    let target = parse_authority(authority, 80)?;
    let mut path = rest[split..].to_string();
    if path.is_empty() {
        path.push('/');
    }
    if let Some(i) = path.find('#') {
        path.truncate(i);
    }
    Ok((target, path))
}

pub struct HttpInbound {
    users: HashMap<String, String>,
}

impl HttpInbound {
    pub fn new(users: HashMap<String, String>) -> Self {
        Self { users }
    }

    pub async fn accept(&self, mut stream: BoxStream) -> Result<Accepted> {
        let head = read_head(&mut stream, 64 * 1024).await?;
        let parsed = match self.parse_head(&head) {
            Ok(parsed) => parsed,
            Err(e) => {
                if e.to_string().contains("authentication failed") {
                    let _ = stream
                        .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"x-rust\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                }
                return Err(e);
            }
        };
        match parsed {
            ParsedHead::Connect(target) => Ok(Accepted {
                target,
                stream,
                session: InboundSession::Http { reply: true },
                early_data: Vec::new(),
                email: None,
            }),
            ParsedHead::Plain(target, rewritten) => Ok(Accepted {
                target,
                stream,
                session: InboundSession::Http { reply: false },
                early_data: rewritten,
                email: None,
            }),
        }
    }

    /// Reads and rewrites the next request on a persistent client connection.
    /// Returns `Ok(None)` when the client closed the connection or sent an
    /// empty line.
    pub async fn next_request(&self, stream: &mut BoxStream) -> Result<Option<(Target, Vec<u8>)>> {
        let head = match read_head(stream, 64 * 1024).await {
            Ok(head) => head,
            Err(_) => return Ok(None),
        };
        match self.parse_head(&head) {
            Ok(ParsedHead::Plain(target, rewritten)) => Ok(Some((target, rewritten))),
            Ok(ParsedHead::Connect(_)) => {
                bail!("CONNECT on a persistent HTTP connection is not supported")
            }
            Err(_) => Ok(None),
        }
    }

    fn parse_head(&self, head: &[u8]) -> Result<ParsedHead> {
        let text = String::from_utf8_lossy(head);
        let mut lines = text.split("\r\n");
        let first = lines.next().context("empty HTTP request")?;
        let mut parts = first.split_whitespace();
        let method = parts.next().context("missing HTTP method")?.to_owned();
        let request_target = parts
            .next()
            .context("missing HTTP request target")?
            .to_owned();
        let version = parts.next().unwrap_or("HTTP/1.1").to_owned();
        let headers: Vec<(String, String)> = lines
            .filter(|l| !l.is_empty())
            .filter_map(|l| {
                l.split_once(':')
                    .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
            })
            .collect();

        if !authorized(&self.users, &headers) {
            bail!("HTTP proxy authentication failed");
        }

        if method.eq_ignore_ascii_case("CONNECT") {
            let target = parse_authority(&request_target, 443)?;
            return Ok(ParsedHead::Connect(target));
        }

        let (target, path, absolute) = if request_target.starts_with("http://")
            || request_target.starts_with("https://")
        {
            let (t, p) = parse_absolute_http_uri(&request_target)?;
            (t, p, true)
        } else {
            let host = header_value(&headers, "host").context("HTTP request has no Host header")?;
            let t = parse_authority(host, 80)?;
            (t, request_target.clone(), false)
        };
        if !absolute && !path.starts_with('/') && path != "*" {
            bail!("unsupported HTTP request target {path}");
        }

        let keep_alive = match header_value(&headers, "connection")
            .or_else(|| header_value(&headers, "proxy-connection"))
            .map(|v| v.to_ascii_lowercase())
        {
            Some(v) if v.contains("close") => false,
            Some(v) if v.contains("keep-alive") => true,
            _ => version.eq_ignore_ascii_case("HTTP/1.1"),
        };

        let mut out = Vec::with_capacity(head.len() + 64);
        out.extend_from_slice(format!("{method} {path} {version}\r\n").as_bytes());
        let mut saw_host = false;
        for (k, v) in &headers {
            if k.eq_ignore_ascii_case("proxy-authorization")
                || k.eq_ignore_ascii_case("proxy-connection")
                || k.eq_ignore_ascii_case("connection")
            {
                continue;
            }
            if k.eq_ignore_ascii_case("host") {
                saw_host = true;
            }
            out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
        }
        if !saw_host {
            out.extend_from_slice(format!("Host: {}\r\n", authority_of(&target)).as_bytes());
        }
        if keep_alive {
            out.extend_from_slice(b"Connection: keep-alive\r\n\r\n");
        } else {
            out.extend_from_slice(b"Connection: close\r\n\r\n");
        }
        Ok(ParsedHead::Plain(target, out))
    }
}

enum ParsedHead {
    Connect(Target),
    Plain(Target, Vec<u8>),
}

pub async fn connect(
    stream: BoxStream,
    target: &Target,
    credentials: Option<(String, String)>,
) -> Result<BoxStream> {
    let mut stream = stream;
    let authority = authority_of(target);
    let mut req = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n"
    );
    if let Some((u, p)) = credentials {
        req.push_str(&format!(
            "Proxy-Authorization: Basic {}\r\n",
            B64.encode(format!("{u}:{p}"))
        ));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;
    let head = read_head(&mut stream, 64 * 1024).await?;
    let text = String::from_utf8_lossy(&head);
    let status = text.lines().next().unwrap_or("");
    let mut parts = status.split_whitespace();
    let _version = parts.next();
    let code = parts.next().unwrap_or("");
    if code != "200" {
        bail!("HTTP proxy CONNECT rejected with: {status}");
    }
    Ok(stream)
}
