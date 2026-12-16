use crate::address::{Address, Target};
use crate::protocol::{Accepted, InboundSession};
use crate::stream::BoxStream;
use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use std::collections::HashMap;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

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
        let text = String::from_utf8_lossy(&head);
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
            let _ = stream
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"x-rust\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            bail!("HTTP proxy authentication failed");
        }

        if method.eq_ignore_ascii_case("CONNECT") {
            let target = parse_authority(&request_target, 443)?;
            return Ok(Accepted {
                target,
                stream,
                session: InboundSession::Http { reply: true },
                early_data: Vec::new(),
            });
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
        if !absolute && path.starts_with('/') == false && path != "*" {
            bail!("unsupported HTTP request target {path}");
        }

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
        out.extend_from_slice(b"Connection: close\r\n\r\n");
        Ok(Accepted {
            target,
            stream,
            session: InboundSession::Http { reply: false },
            early_data: out,
        })
    }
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
