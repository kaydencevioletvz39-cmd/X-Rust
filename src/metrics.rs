//! Xray-compatible expvar metrics exporter (`metrics` config section).
//!
//! Xray-core's `app/metrics` exposes an HTTP server that answers
//! `GET /debug/vars` with a JSON object whose `stats` member groups every
//! counter by kind (`inbound` / `outbound` / `user`) and tag:
//!
//! ```json
//! {"stats":{"inbound":{"socks-in":{"uplink":143,"downlink":142}},
//!           "outbound":{"direct":{"uplink":130,"downlink":130}},
//!           "user":{}}}
//! ```
//!
//! X-Rust implements the same `stats` shape, plus `cmdline` and
//! `observatory` (`null`, no observatory component). Go runtime members
//! (`memstats`) and `/debug/pprof/*` are not applicable to this Rust build
//! and are omitted / answered with 404.
//!
//! The section has two uses, mirroring `infra/conf/metrics.go`:
//!
//! * `listen` — a standalone HTTP listener on `host:port`.
//! * `tag` — a pseudo-outbound that serves the same HTTP endpoint on any
//!   stream routed to it (an 任意门/API-style inbound routed to the metrics
//!   tag). When the tag is empty and `listen` is set it defaults to
//!   `"Metrics"`.

use crate::stats::Stats;
use crate::stream::{boxed, BoxStream};
use serde_json::{Map, Value};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

/// Largest request head accepted by the metrics HTTP handler.
const MAX_REQUEST_HEAD: usize = 16 * 1024;

/// Builds the `/debug/vars` JSON document from the current counter values.
///
/// Counter names follow `kind>>>tag>>>traffic>>>direction`; anything that
/// does not have that shape (or is not one of Xray's three counter kinds) is
/// ignored, like Xray's own `handleDebugVars` skips names with fewer than
/// four `>>>`-separated parts.
pub fn expvar_json(stats: &Stats) -> Value {
    let mut inbound = Map::new();
    let mut outbound = Map::new();
    let mut user = Map::new();
    for (name, value) in stats.snapshot() {
        let parts: Vec<&str> = name.split(">>>").collect();
        if parts.len() < 4 {
            continue;
        }
        let (kind, tag, direction) = (parts[0], parts[1], parts[3]);
        let group = match kind {
            "inbound" => &mut inbound,
            "outbound" => &mut outbound,
            "user" => &mut user,
            _ => continue,
        };
        let entry = group
            .entry(tag.to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Value::Object(map) = entry {
            map.insert(direction.to_owned(), Value::from(value));
        }
    }
    let stats = serde_json::json!({
        "inbound": Value::Object(inbound),
        "outbound": Value::Object(outbound),
        "user": Value::Object(user),
    });
    serde_json::json!({
        "cmdline": std::env::args().collect::<Vec<_>>(),
        "observatory": Value::Null,
        "stats": stats,
    })
}

/// Builds one complete HTTP/1.1 response for a request head.
fn http_response(head: &[u8], stats: &Stats) -> Vec<u8> {
    let text = String::from_utf8_lossy(head);
    let request_line = text.lines().next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let path = target.split('?').next().unwrap_or(target);
    if method == "GET" && path == "/debug/vars" {
        let body = expvar_json(stats).to_string();
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let mut out = head.into_bytes();
        out.extend_from_slice(body.as_bytes());
        return out;
    }
    let body = if method == "GET" || method == "HEAD" {
        "404 page not found\n"
    } else {
        "405 method not allowed\n"
    };
    let status = if method == "GET" || method == "HEAD" {
        "404 Not Found"
    } else {
        "405 Method Not Allowed"
    };
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut out = head.into_bytes();
    if method != "HEAD" {
        out.extend_from_slice(body.as_bytes());
    }
    out
}

/// Reads a request head from `reader` (up to the blank line) and writes the
/// response to `writer`. Shared by the TCP listener and the tag outbound.
async fn serve_http<R, W>(reader: &mut R, writer: &mut W, stats: &Stats)
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    loop {
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= MAX_REQUEST_HEAD {
            break;
        }
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    if buf.is_empty() {
        return;
    }
    let response = http_response(&buf, stats);
    let _ = writer.write_all(&response).await;
    let _ = writer.flush().await;
    let _ = writer.shutdown().await;
}

async fn handle_tcp(mut stream: TcpStream, stats: Arc<Stats>) {
    let _ = stream.set_nodelay(true);
    let (mut reader, mut writer) = stream.split();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        serve_http(&mut reader, &mut writer, &stats),
    )
    .await;
}

/// Serves the expvar HTTP endpoint on `listener` until `shutdown` fires.
pub async fn serve(listener: TcpListener, stats: Arc<Stats>, mut shutdown: watch::Receiver<bool>) {
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        let stats = stats.clone();
                        tokio::spawn(async move { handle_tcp(stream, stats).await });
                    }
                    Err(e) => {
                        tracing::warn!("metrics listener accept failed: {e}");
                    }
                }
            }
        }
    }
}

/// A connected stream for the `metrics` pseudo-outbound tag: the caller
/// writes an HTTP request head, the task answers it with the expvar JSON and
/// closes the stream.
pub fn outbound_stream(stats: Arc<Stats>) -> BoxStream {
    let (client, mut server) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let (mut reader, mut writer) = tokio::io::split(&mut server);
        let _ = serve_http(&mut reader, &mut writer, &stats).await;
    });
    boxed(client)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stats::{inbound_uplink, outbound_downlink, user_uplink, Stats};
    use tokio::io::AsyncReadExt;

    #[test]
    fn expvar_groups_counters_like_xray() {
        let stats = Stats::new(true);
        stats.add(&inbound_uplink("socks-in"), 143);
        stats.add(&crate::stats::inbound_downlink("socks-in"), 142);
        stats.add(&outbound_downlink("direct"), 130);
        stats.add(&crate::stats::outbound_uplink("direct"), 130);
        stats.add(&user_uplink("alice@example.com"), 10);
        let doc = expvar_json(&stats);
        assert_eq!(doc["stats"]["inbound"]["socks-in"]["uplink"], 143);
        assert_eq!(doc["stats"]["inbound"]["socks-in"]["downlink"], 142);
        assert_eq!(doc["stats"]["outbound"]["direct"]["uplink"], 130);
        assert_eq!(doc["stats"]["user"]["alice@example.com"]["uplink"], 10);
        assert!(doc["observatory"].is_null());
        assert!(doc["cmdline"].is_array());
        // Empty stats still have the three groups.
        let empty = expvar_json(&Stats::new(true));
        assert_eq!(
            empty["stats"],
            serde_json::json!({"inbound": {}, "outbound": {}, "user": {}})
        );
    }

    #[test]
    fn http_response_routes_debug_vars() {
        let stats = Stats::new(true);
        stats.add(&inbound_uplink("in"), 7);
        let resp = String::from_utf8(http_response(
            b"GET /debug/vars HTTP/1.1\r\nHost: x\r\n\r\n",
            &stats,
        ))
        .unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(resp.contains("application/json"));
        let body = resp.split("\r\n\r\n").nth(1).unwrap();
        let json: Value = serde_json::from_str(body).unwrap();
        assert_eq!(json["stats"]["inbound"]["in"]["uplink"], 7);

        let query = String::from_utf8(http_response(
            b"GET /debug/vars?x=1 HTTP/1.1\r\n\r\n",
            &stats,
        ))
        .unwrap();
        assert!(query.starts_with("HTTP/1.1 200 OK\r\n"));

        let missing =
            String::from_utf8(http_response(b"GET /nope HTTP/1.1\r\n\r\n", &stats)).unwrap();
        assert!(missing.starts_with("HTTP/1.1 404 Not Found\r\n"));
        let post =
            String::from_utf8(http_response(b"POST /debug/vars HTTP/1.1\r\n\r\n", &stats)).unwrap();
        assert!(post.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));
    }

    #[tokio::test]
    async fn outbound_stream_answers_one_request() {
        let stats = Arc::new(Stats::new(true));
        stats.add(&inbound_uplink("in"), 9);
        let mut stream = outbound_stream(stats);
        stream
            .write_all(b"GET /debug/vars HTTP/1.1\r\nHost: metrics\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read_to_end(&mut response),
        )
        .await
        .unwrap()
        .unwrap();
        let text = String::from_utf8_lossy(&response);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        let body = text.split("\r\n\r\n").nth(1).unwrap();
        let json: Value = serde_json::from_str(body).unwrap();
        assert_eq!(json["stats"]["inbound"]["in"]["uplink"], 9);
    }
}
