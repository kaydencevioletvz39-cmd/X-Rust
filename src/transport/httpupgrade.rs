use crate::config::HttpUpgradeSettings;
use crate::protocol::http::read_head;
use crate::stream::BoxStream;
use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use rand::RngCore;
use sha1::{Digest, Sha1};
use tokio::io::AsyncWriteExt;

fn normalized_path(path: &str) -> String {
    if path.is_empty() {
        "/".to_owned()
    } else if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    }
}

fn ws_accept(key: &str) -> String {
    let mut h = Sha1::new();
    h.update(key.as_bytes());
    h.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    B64.encode(h.finalize())
}

fn parse_headers(text: &str) -> (String, Vec<(String, String)>) {
    let mut lines = text.split("\r\n");
    let first = lines.next().unwrap_or("").to_owned();
    let headers = lines
        .filter(|l| !l.is_empty())
        .filter_map(|l| {
            l.split_once(':')
                .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        })
        .collect();
    (first, headers)
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

pub async fn connect(
    mut stream: BoxStream,
    settings: Option<&HttpUpgradeSettings>,
    sni: &str,
    server_host: &str,
) -> Result<BoxStream> {
    let s = settings.cloned().unwrap_or_default();
    let path = normalized_path(&s.path);
    let host = if !s.host.is_empty() {
        s.host.clone()
    } else if !sni.is_empty() {
        sni.to_owned()
    } else {
        server_host.to_owned()
    };
    let mut key = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut key);
    let key = B64.encode(key);
    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
    );
    for (k, v) in &s.headers {
        if k.eq_ignore_ascii_case("host")
            || k.eq_ignore_ascii_case("connection")
            || k.eq_ignore_ascii_case("upgrade")
            || k.eq_ignore_ascii_case("sec-websocket-key")
            || k.eq_ignore_ascii_case("sec-websocket-version")
        {
            continue;
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;
    let head = read_head(&mut stream, 64 * 1024).await?;
    let text = String::from_utf8_lossy(&head);
    let (status, headers) = parse_headers(&text);
    let mut parts = status.split_whitespace();
    let _http = parts.next();
    let code = parts.next().unwrap_or("");
    if code != "101" {
        bail!("HTTPUpgrade server rejected upgrade: {status}");
    }
    if !header(&headers, "upgrade")
        .map(|v| v.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false)
    {
        bail!("HTTPUpgrade response lacks Upgrade: websocket");
    }
    if !header(&headers, "connection")
        .map(|v| {
            v.to_ascii_lowercase()
                .split(',')
                .any(|p| p.trim() == "upgrade")
        })
        .unwrap_or(false)
    {
        bail!("HTTPUpgrade response lacks Connection: upgrade");
    }
    Ok(stream)
}

pub async fn accept(
    stream: BoxStream,
    settings: Option<&HttpUpgradeSettings>,
) -> Result<BoxStream> {
    let mut stream = stream;
    let expected_path = normalized_path(settings.map(|s| s.path.as_str()).unwrap_or(""));
    let head = read_head(&mut stream, 64 * 1024).await?;
    let text = String::from_utf8_lossy(&head);
    let (request_line, headers) = parse_headers(&text);
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let path = target.split('?').next().unwrap_or("");
    let bad = if method != "GET" || path != expected_path {
        Some("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    } else if !header(&headers, "upgrade")
        .map(|v| v.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false)
        || !header(&headers, "connection")
            .map(|v| {
                v.to_ascii_lowercase()
                    .split(',')
                    .any(|p| p.trim() == "upgrade")
            })
            .unwrap_or(false)
    {
        Some("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    } else {
        None
    };
    if let Some(resp) = bad {
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.flush().await;
        bail!("invalid HTTPUpgrade request");
    }
    let mut resp = String::from(
        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n",
    );
    if let Some(key) = header(&headers, "sec-websocket-key") {
        resp.push_str(&format!("Sec-WebSocket-Accept: {}\r\n", ws_accept(key)));
    }
    resp.push_str("\r\n");
    stream
        .write_all(resp.as_bytes())
        .await
        .context("write HTTPUpgrade 101")?;
    stream.flush().await?;
    Ok(stream)
}
