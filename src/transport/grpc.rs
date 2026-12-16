//! Xray gRPC transport: HTTP/2 POST to `/{serviceName}/Tun` with 5-byte
//! length-prefixed messages (the standard gRPC data framing).

use crate::config::GrpcSettings;
use crate::stream::BoxStream;
use anyhow::{anyhow, bail, Context, Result};
use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MAX_FRAME: usize = 4 * 1024 * 1024;

fn normalized(settings: Option<&GrpcSettings>) -> GrpcSettings {
    let mut s = settings.cloned().unwrap_or_default();
    if s.service_name.is_empty() {
        s.service_name = "Tun".to_owned();
    }
    s
}

fn write_varint(mut v: usize, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn read_varint(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = *data.get(*pos).context("truncated protobuf varint")?;
        *pos += 1;
        value |= ((byte & 0x7f) as u64) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    bail!("protobuf varint is too long")
}

/// Each gRPC message carries `Hunk { bytes data = 1; }`, as Xray's gRPC
/// transport encodes a byte stream into protobuf hunks before gRPC framing.
fn frame(payload: &[u8]) -> Bytes {
    let mut message = Vec::with_capacity(payload.len() + 4);
    message.push(0x0a);
    write_varint(payload.len(), &mut message);
    message.extend_from_slice(payload);
    let mut out = Vec::with_capacity(5 + message.len());
    out.push(0);
    out.extend_from_slice(&(message.len() as u32).to_be_bytes());
    out.extend_from_slice(&message);
    Bytes::from(out)
}

fn decode_hunk(message: &[u8]) -> Result<Vec<u8>> {
    let mut pos = 0;
    let mut data = Vec::new();
    while pos < message.len() {
        let key = read_varint(message, &mut pos)?;
        let field = key >> 3;
        let wire = key & 7;
        match wire {
            0 => {
                read_varint(message, &mut pos)?;
            }
            1 => pos = pos.checked_add(8).context("protobuf fixed64 overflow")?,
            2 => {
                let len = read_varint(message, &mut pos)? as usize;
                let end = pos.checked_add(len).context("protobuf length overflow")?;
                let bytes = message.get(pos..end).context("truncated protobuf field")?;
                if field == 1 {
                    data.extend_from_slice(bytes);
                }
                pos = end;
            }
            5 => pos = pos.checked_add(4).context("protobuf fixed32 overflow")?,
            _ => bail!("unsupported protobuf wire type {wire}"),
        }
    }
    Ok(data)
}

async fn ensure_some_capacity(send: &mut h2::SendStream<Bytes>) -> Result<()> {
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
                // A tiny grant can be below one framed byte; yield so the
                // connection task can deliver the next window update.
                tokio::task::yield_now().await;
            }
            Some(Err(e)) => return Err(e.into()),
            None => bail!("gRPC stream closed by peer"),
        }
    }
}

async fn upload_pump<R: tokio::io::AsyncRead + Unpin>(
    mut input: R,
    mut send: h2::SendStream<Bytes>,
    send_status_trailers: bool,
) -> Result<()> {
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        // Never enqueue more than h2 has granted us, so a slow receiver
        // backpressures the duplex instead of growing h2's send buffer.
        if send.capacity() < 17 {
            ensure_some_capacity(&mut send).await?;
        }
        let max_read = std::cmp::min(buf.len(), send.capacity().saturating_sub(16));
        if max_read == 0 {
            ensure_some_capacity(&mut send).await?;
            continue;
        }
        let n = input.read(&mut buf[..max_read]).await?;
        tracing::trace!("gRPC upload pump read {n} bytes");
        if n == 0 {
            if send_status_trailers {
                let mut trailers = http::HeaderMap::new();
                trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
                let _ = send.send_trailers(trailers);
            } else {
                let _ = send.send_data(Bytes::new(), true);
            }
            return Ok(());
        }
        let data = frame(&buf[..n]);
        send.send_data(data, false)?;
        tracing::trace!("gRPC sent message: wire_len={}", 5 + n);
    }
}

async fn download_pump<W: tokio::io::AsyncWrite + Unpin>(
    mut recv: h2::RecvStream,
    mut output: W,
) -> Result<()> {
    let mut buf = BytesMut::new();
    while let Some(chunk) = recv.data().await {
        let chunk = chunk?;
        tracing::trace!("gRPC download pump received {} bytes", chunk.len());
        let received = chunk.len();
        buf.extend_from_slice(&chunk);
        // h2 does not release stream/connection window capacity when a Data
        // value is dropped; the application must return it explicitly.
        recv.flow_control()
            .release_capacity(received)
            .context("release gRPC receive capacity")?;
        loop {
            if buf.len() < 5 {
                break;
            }
            let flags = buf[0];
            let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
            if flags != 0 {
                bail!("compressed gRPC messages are not supported");
            }
            if len > MAX_FRAME {
                bail!("gRPC message too large: {len}");
            }
            if buf.len() < 5 + len {
                break;
            }
            buf.advance(5);
            let message = buf.split_to(len);
            let payload = decode_hunk(&message)?;
            tracing::trace!(
                "gRPC download pump delivers hunk data {} bytes",
                payload.len()
            );
            if !payload.is_empty() {
                output.write_all(&payload).await?;
            }
        }
    }
    let _ = recv.trailers().await;
    let _ = output.shutdown().await;
    Ok(())
}

pub async fn connect(
    stream: BoxStream,
    settings: Option<&GrpcSettings>,
    sni: &str,
    server_host: &str,
    tls: bool,
) -> Result<BoxStream> {
    let s = normalized(settings);
    let authority = if !s.authority.is_empty() {
        s.authority.clone()
    } else if !sni.is_empty() {
        sni.to_owned()
    } else {
        server_host.to_owned()
    };
    let scheme = if tls { "https" } else { "http" };
    // multiMode selects the `TunMulti` method: the payload is carried as a
    // `MultiHunk` (repeated `data` field 1), which is wire-compatible with
    // concatenated `Hunk` messages, so only the method name changes.
    let method = if s.multi_mode { "TunMulti" } else { "Tun" };
    let uri = format!("{scheme}://{authority}/{}/{}", s.service_name, method);

    let (mut client, conn) = h2::client::handshake(stream)
        .await
        .context("HTTP/2 handshake failed")?;
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            tracing::debug!("gRPC client HTTP/2 connection ended: {e}");
        }
    });
    let request = http::Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("grpc-encoding", "identity")
        .header("grpc-accept-encoding", "identity")
        .body(())
        .context("build gRPC request")?;
    let (response_fut, send) = client
        .send_request(request, false)
        .context("send gRPC request")?;
    let (client_io, pump_io) = tokio::io::duplex(256 * 1024);
    let (pump_read, pump_write) = tokio::io::split(pump_io);
    tokio::spawn(async move {
        if let Err(e) = upload_pump(pump_read, send, false).await {
            tracing::debug!("gRPC upload pump ended: {e}");
        }
    });
    tokio::spawn(async move {
        // Xray may flush response headers only together with the first
        // response body write, so upload starts before this await completes.
        match response_fut.await {
            Ok(response) if response.status() == http::StatusCode::OK => {
                if let Err(e) = download_pump(response.into_body(), pump_write).await {
                    tracing::debug!("gRPC download pump ended: {e}");
                }
            }
            Ok(response) => {
                tracing::debug!("gRPC server returned HTTP {}", response.status());
            }
            Err(e) => {
                tracing::debug!("gRPC response headers failed: {e}");
            }
        }
    });
    Ok(Box::new(client_io))
}

pub async fn accept(stream: BoxStream, settings: Option<&GrpcSettings>) -> Result<BoxStream> {
    let s = normalized(settings);
    let expected_path = format!("/{}/Tun", s.service_name);
    let multi_path = format!("/{}/TunMulti", s.service_name);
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
                    tracing::debug!("gRPC server HTTP/2 error: {e}");
                    break;
                }
                None => break,
            };
            let (request, mut respond) = accepted;
            let valid = request.method() == http::Method::POST
                && (request.uri().path() == expected_path || request.uri().path() == multi_path)
                && tx.is_some();
            if !valid {
                let status = if tx.is_some() {
                    http::StatusCode::NOT_FOUND
                } else {
                    http::StatusCode::SERVICE_UNAVAILABLE
                };
                let response = http::Response::builder()
                    .status(status)
                    .header("content-type", "application/grpc")
                    .body(())
                    .unwrap();
                if let Ok(mut send) = respond.send_response(response, true) {
                    let _ = send.send_data(Bytes::new(), true);
                }
                continue;
            }
            let response = http::Response::builder()
                .status(http::StatusCode::OK)
                .header("content-type", "application/grpc")
                .header("grpc-encoding", "identity")
                .body(())
                .unwrap();
            let send = match respond.send_response(response, false) {
                Ok(v) => v,
                Err(e) => {
                    if let Some(tx) = tx.take() {
                        let _ = tx.send(Err(anyhow!("gRPC response failed: {e}")));
                    }
                    continue;
                }
            };
            let recv = request.into_body();
            let (client_io, pump_io) = tokio::io::duplex(256 * 1024);
            let (pump_read, pump_write) = tokio::io::split(pump_io);
            tokio::spawn(async move {
                if let Err(e) = upload_pump(pump_read, send, true).await {
                    tracing::debug!("gRPC server upload pump ended: {e}");
                }
            });
            tokio::spawn(async move {
                if let Err(e) = download_pump(recv, pump_write).await {
                    tracing::debug!("gRPC server download pump ended: {e}");
                }
            });
            if let Some(tx) = tx.take() {
                let _ = tx.send(Ok(Box::new(client_io)));
            }
        }
        if let Some(tx) = tx.take() {
            let _ = tx.send(Err(anyhow!("gRPC connection closed without a request")));
        }
    });
    rx.await.context("gRPC server task dropped")?
}
