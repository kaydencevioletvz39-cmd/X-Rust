//! HTTP/2 transport (`network: "h2"` / `"http"`), matching Xray's legacy
//! `httpSettings` transport: a single HTTP/2 request/response pair carries the
//! byte stream. Xray v26 removed this transport in favour of XHTTP, so this is
//! only interoperable with Xray v1.8.x and older.

use crate::config::HttpSettings;
use crate::stream::BoxStream;
use anyhow::{anyhow, bail, Context, Result};
use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn normalized_path(path: &str) -> String {
    if path.is_empty() {
        "/".to_owned()
    } else if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    }
}

fn valid_host(request: &str, config: &str) -> bool {
    let r = request.to_ascii_lowercase();
    let c = config.to_ascii_lowercase();
    let host = if let Some(rest) = r.strip_prefix('[') {
        match rest.split_once(']') {
            Some((h, _)) => format!("[{h}]"),
            None => r.clone(),
        }
    } else if let Some((h, _)) = r.rsplit_once(':') {
        h.to_owned()
    } else {
        r.clone()
    };
    host == c
}

/// Waits until the peer has granted at least one byte of send window (plus
/// the 16-byte slack the pump keeps for framing).
async fn ensure_capacity(send: &mut h2::SendStream<Bytes>) -> Result<()> {
    if send.capacity() >= 17 {
        return Ok(());
    }
    send.reserve_capacity(16 * 1024 + 32);
    loop {
        match std::future::poll_fn(|cx| send.poll_capacity(cx)).await {
            Some(Ok(_)) => {
                if send.capacity() >= 17 {
                    return Ok(());
                }
                // A tiny grant can be below one readable byte; yield so the
                // connection task can deliver the next window update.
                tokio::task::yield_now().await;
            }
            Some(Err(e)) => return Err(e.into()),
            None => bail!("h2 stream closed by peer"),
        }
    }
}

async fn upload_pump<R: tokio::io::AsyncRead + Unpin>(
    mut input: R,
    mut send: h2::SendStream<Bytes>,
) -> Result<()> {
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        if send.capacity() < 17 {
            ensure_capacity(&mut send).await?;
        }
        let max_read = std::cmp::min(buf.len(), send.capacity().saturating_sub(16));
        if max_read == 0 {
            ensure_capacity(&mut send).await?;
            continue;
        }
        let n = input.read(&mut buf[..max_read]).await?;
        tracing::trace!(
            "h2 upload pump read {n} bytes (capacity {})",
            send.capacity()
        );
        if n == 0 {
            let _ = send.send_data(Bytes::new(), true);
            return Ok(());
        }
        send.send_data(Bytes::copy_from_slice(&buf[..n]), false)?;
    }
}

async fn download_pump<W: tokio::io::AsyncWrite + Unpin>(
    mut recv: h2::RecvStream,
    mut output: W,
) -> Result<()> {
    while let Some(chunk) = recv.data().await {
        let chunk = chunk?;
        let received = chunk.len();
        output.write_all(&chunk).await?;
        recv.flow_control()
            .release_capacity(received)
            .context("release h2 receive capacity")?;
    }
    let _ = recv.trailers().await;
    let _ = output.shutdown().await;
    Ok(())
}

pub async fn connect(
    stream: BoxStream,
    settings: Option<&HttpSettings>,
    sni: &str,
    server_host: &str,
    tls: bool,
) -> Result<BoxStream> {
    let s = settings.cloned().unwrap_or_default();
    let authority = if !s.host.is_empty() {
        s.host[0].clone()
    } else if !sni.is_empty() {
        sni.to_owned()
    } else {
        server_host.to_owned()
    };
    let scheme = if tls { "https" } else { "http" };
    let path = normalized_path(&s.path);
    let uri = format!("{scheme}://{authority}{path}");
    let method = if s.method.is_empty() {
        "PUT".to_owned()
    } else {
        s.method.clone()
    };

    let (mut client, conn) = h2::client::handshake(stream)
        .await
        .context("HTTP/2 handshake failed")?;
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            tracing::debug!("h2 client connection ended: {e}");
        }
    });
    let mut builder = http::Request::builder()
        .method(method.as_str())
        .uri(uri)
        .header("accept-encoding", "identity");
    for (k, v) in &s.headers {
        builder = builder.header(k.as_str(), v.as_str());
    }
    let request = builder.body(()).context("build h2 request")?;
    let (response_fut, send) = client
        .send_request(request, false)
        .context("send h2 request")?;
    let (client_io, pump_io) = tokio::io::duplex(256 * 1024);
    let (pump_read, pump_write) = tokio::io::split(pump_io);
    tokio::spawn(async move {
        if let Err(e) = upload_pump(pump_read, send).await {
            tracing::debug!("h2 upload pump ended: {e}");
        }
    });
    tokio::spawn(async move {
        // The server may hold response headers until it has body data, so the
        // upload starts before this await resolves.
        match response_fut.await {
            Ok(response) if response.status() == http::StatusCode::OK => {
                if let Err(e) = download_pump(response.into_body(), pump_write).await {
                    tracing::debug!("h2 download pump ended: {e}");
                }
            }
            Ok(response) => {
                tracing::debug!("h2 server returned HTTP {}", response.status());
            }
            Err(e) => {
                tracing::debug!("h2 response headers failed: {e}");
            }
        }
    });
    Ok(Box::new(client_io))
}

pub async fn accept(stream: BoxStream, settings: Option<&HttpSettings>) -> Result<BoxStream> {
    let s = settings.cloned().unwrap_or_default();
    let expected_path = normalized_path(&s.path);
    let mut conn = h2::server::handshake(stream)
        .await
        .context("HTTP/2 server handshake failed")?;
    let (tx, rx) = tokio::sync::oneshot::channel::<Result<BoxStream>>();
    tokio::spawn(async move {
        let mut tx = Some(tx);
        loop {
            let accepted = match conn.accept().await {
                Some(Ok(v)) => v,
                Some(Err(e)) => {
                    tracing::debug!("h2 server error: {e}");
                    break;
                }
                None => break,
            };
            let (request, mut respond) = accepted;
            let host_ok = s.host.is_empty()
                || s.host.iter().any(|h| {
                    valid_host(
                        request.uri().authority().map(|a| a.as_str()).unwrap_or(""),
                        h,
                    )
                });
            let path_ok = request.uri().path().starts_with(&expected_path);
            let valid = host_ok && path_ok && tx.is_some();
            if !valid {
                let status = if tx.is_some() {
                    http::StatusCode::NOT_FOUND
                } else {
                    http::StatusCode::SERVICE_UNAVAILABLE
                };
                let response = http::Response::builder().status(status).body(()).unwrap();
                if let Ok(mut send) = respond.send_response(response, true) {
                    let _ = send.send_data(Bytes::new(), true);
                }
                continue;
            }
            let mut builder = http::Response::builder()
                .status(http::StatusCode::OK)
                .header("cache-control", "no-store");
            for (k, v) in &s.headers {
                builder = builder.header(k.as_str(), v.as_str());
            }
            let response = builder.body(()).unwrap();
            let send = match respond.send_response(response, false) {
                Ok(v) => v,
                Err(e) => {
                    if let Some(tx) = tx.take() {
                        let _ = tx.send(Err(anyhow!("h2 response failed: {e}")));
                    }
                    continue;
                }
            };
            let recv = request.into_body();
            let (client_io, pump_io) = tokio::io::duplex(256 * 1024);
            let (pump_read, pump_write) = tokio::io::split(pump_io);
            tokio::spawn(async move {
                if let Err(e) = upload_pump(pump_read, send).await {
                    tracing::debug!("h2 server upload pump ended: {e}");
                }
            });
            tokio::spawn(async move {
                if let Err(e) = download_pump(recv, pump_write).await {
                    tracing::debug!("h2 server download pump ended: {e}");
                }
            });
            if let Some(tx) = tx.take() {
                let _ = tx.send(Ok(Box::new(client_io)));
            }
        }
        if let Some(tx) = tx.take() {
            let _ = tx.send(Err(anyhow!("HTTP/2 connection closed without a request")));
        }
    });
    rx.await.context("h2 server task dropped")?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_validation_matches_xray() {
        assert!(valid_host("www.example.com", "www.example.com"));
        assert!(valid_host("WWW.Example.com:443", "www.example.com"));
        assert!(!valid_host("other.example.com", "www.example.com"));
        assert!(valid_host("[::1]:443", "[::1]"));
    }

    #[test]
    fn paths_are_normalized() {
        assert_eq!(normalized_path(""), "/");
        assert_eq!(normalized_path("x"), "/x");
        assert_eq!(normalized_path("/x"), "/x");
    }
}
