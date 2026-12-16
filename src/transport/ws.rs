use crate::config::WsSettings;
use crate::stream::BoxStream;
use anyhow::{Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use futures_util::{Sink, Stream};
use rand::RngCore;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

fn normalized_path(path: &str) -> String {
    if path.is_empty() {
        "/".to_owned()
    } else if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    }
}

fn ws_config() -> WebSocketConfig {
    WebSocketConfig {
        max_message_size: Some(64 << 20),
        max_frame_size: Some(16 << 20),
        ..Default::default()
    }
}

struct WsByteStream {
    inner: WebSocketStream<BoxStream>,
    read_buf: Vec<u8>,
    read_pos: usize,
    closed: bool,
}

impl WsByteStream {
    fn new(inner: WebSocketStream<BoxStream>) -> Self {
        Self {
            inner,
            read_buf: Vec::new(),
            read_pos: 0,
            closed: false,
        }
    }
}

impl AsyncRead for WsByteStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if self.read_pos < self.read_buf.len() {
                let n = std::cmp::min(buf.remaining(), self.read_buf.len() - self.read_pos);
                buf.put_slice(&self.read_buf[self.read_pos..self.read_pos + n]);
                self.read_pos += n;
                if self.read_pos == self.read_buf.len() {
                    self.read_buf.clear();
                    self.read_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if self.closed {
                return Poll::Ready(Ok(()));
            }
            match Pin::new(&mut self.inner).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.closed = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionAborted,
                        e.to_string(),
                    )))
                }
                Poll::Ready(Some(Ok(msg))) => match msg {
                    Message::Binary(data) => {
                        tracing::trace!("ws read binary frame: {} bytes", data.len());
                        self.read_buf.extend_from_slice(&data);
                    }
                    Message::Text(text) => {
                        tracing::trace!("ws read text frame: {} bytes", text.len());
                        self.read_buf.extend_from_slice(text.as_bytes());
                    }
                    Message::Close(_) => {
                        self.closed = true;
                        return Poll::Ready(Ok(()));
                    }
                    _ => {}
                },
            }
        }
    }
}

impl AsyncWrite for WsByteStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.closed {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "WebSocket closed",
            )));
        }
        match Pin::new(&mut self.inner).poll_ready(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                e.to_string(),
            ))),
            Poll::Ready(Ok(())) => {
                if let Err(e) =
                    Pin::new(&mut self.inner).start_send(Message::Binary(buf.to_vec().into()))
                {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionAborted,
                        e.to_string(),
                    )));
                }
                // Flush opportunistically so small writes are not parked in
                // tungstenite's queue until the relay happens to call flush.
                match Pin::new(&mut self.inner).poll_flush(cx) {
                    Poll::Pending => {}
                    Poll::Ready(Err(e)) => {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::ConnectionAborted,
                            e.to_string(),
                        )))
                    }
                    Poll::Ready(Ok(())) => {}
                }
                tracing::trace!("ws queued binary frame: {} bytes", buf.len());
                Poll::Ready(Ok(buf.len()))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        tracing::trace!("ws poll_flush");
        Pin::new(&mut self.inner)
            .poll_flush(cx)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::ConnectionAborted, e.to_string()))
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        tracing::trace!("ws poll_shutdown");
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionAborted,
                    e.to_string(),
                )))
            }
            Poll::Ready(Ok(())) => {}
        }
        // A WebSocket Close frame tears down both directions. Relays call
        // shutdown when only one direction hit EOF, so send no Close frame
        // here: flush and let the owner drop the socket after the reverse
        // direction has also finished.
        Poll::Ready(Ok(()))
    }
}

pub async fn connect(
    stream: BoxStream,
    ws: Option<&WsSettings>,
    sni: &str,
    server_host: &str,
) -> Result<BoxStream> {
    let ws = ws.cloned().unwrap_or_default();
    let path = normalized_path(&ws.path);
    let host = if !ws.host.is_empty() {
        ws.host
    } else if !sni.is_empty() {
        sni.to_owned()
    } else {
        server_host.to_owned()
    };
    // tungstenite validates an absolute URI and derives the scheme from it.
    // TLS presence is signalled by a non-empty SNI in this call path.
    let scheme = if sni.is_empty() { "ws" } else { "wss" };
    let uri = format!("{scheme}://{host}{path}");
    let mut key = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut key);
    let mut builder = http::Request::builder()
        .method("GET")
        .uri(uri.as_str())
        .header("Host", host)
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Key", B64.encode(key))
        .header("Sec-WebSocket-Version", "13");
    for (k, v) in &ws.headers {
        builder = builder.header(k.as_str(), v.as_str());
    }
    let request = builder.body(()).context("build WebSocket request")?;
    let (socket, _response) =
        tokio_tungstenite::client_async_with_config(request, stream, Some(ws_config()))
            .await
            .context("WebSocket handshake failed")?;
    Ok(Box::new(WsByteStream::new(socket)))
}

pub async fn accept(stream: BoxStream, ws: Option<&WsSettings>) -> Result<BoxStream> {
    let expected_path = normalized_path(ws.map(|w| w.path.as_str()).unwrap_or(""));
    let callback =
        move |req: &Request, resp: Response| -> std::result::Result<Response, ErrorResponse> {
            if req.uri().path() != expected_path {
                return Err(ErrorResponse::new(Some(format!(
                    "unexpected WebSocket path {}",
                    req.uri().path()
                ))));
            }
            Ok(resp)
        };
    let socket =
        tokio_tungstenite::accept_hdr_async_with_config(stream, callback, Some(ws_config()))
            .await
            .context("WebSocket accept failed")?;
    Ok(Box::new(WsByteStream::new(socket)))
}
