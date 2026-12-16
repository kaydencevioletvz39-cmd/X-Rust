//! XHTTP / SplitHTTP transport (`network: "xhttp"` or `"splithttp"`).
//!
//! Wire protocol (shared by Xray v1.8.20 `splithttp` and Xray v26 `xhttp`):
//!   * `packet-up`: `GET {path}{session}` is the download stream; every upload is
//!     a separate `POST {path}{session}/{seq}` whose body is the raw payload.
//!   * `stream-up`: `GET {path}{session}` is the download stream; one long-lived
//!     `POST {path}{session}` (chunked request body) is the upload stream.
//!   * `stream-one`: a single `POST {path}` whose request body is the upload
//!     stream and whose response body is the download stream.
//!
//! Version differences handled here:
//!   * Xray v1.8.20 prefixes the download body with `ok`; Xray v26 does not.
//!     The client strips a leading `ok` when present; the server sends it only
//!     for requests that do not carry Xray v26 padding (`x_padding`).
//!   * Xray v26 validates `x_padding` (carried in the `Referer` query by
//!     default). The client always sends it; the server accepts it when present
//!     and validates its length.
//!
//! Only HTTP/1.1 is implemented. With TLS the ALPN must be `http/1.1`.

use crate::address::Target;
use crate::config::{RangeConfig, StreamSettings, XhttpSettings};
use crate::stream::{boxed, BoxStream};
use crate::transport::{finalmask, reality, tls, ConnHandler};
use anyhow::{bail, Context, Result};
use rand::Rng;
use std::collections::{BTreeMap, HashMap};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};

const DEFAULT_X_PADDING: RangeConfig = RangeConfig {
    from: 100,
    to: 1000,
};
const DEFAULT_MAX_EACH_POST: i64 = 1_000_000;
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BUFFERED_POSTS: usize = 128;

fn effective(settings: &StreamSettings) -> XhttpSettings {
    let x = settings
        .xhttp_settings
        .clone()
        .or_else(|| settings.splithttp_settings.clone())
        .unwrap_or_default();
    x.effective()
}

fn split_path_query(path: &str) -> (String, String) {
    let (p, q) = match path.split_once('?') {
        Some((p, q)) => (p, q.to_owned()),
        None => (path, String::new()),
    };
    let p = if p.is_empty() {
        "/".to_owned()
    } else if p.starts_with('/') {
        p.to_owned()
    } else {
        format!("/{p}")
    };
    let p = if p.ends_with('/') { p } else { format!("{p}/") };
    (p, q)
}

fn rand_between(range: Option<RangeConfig>, default: RangeConfig) -> i64 {
    let r = match range {
        Some(r) if r.to > 0 => r,
        _ => default,
    };
    if r.to <= r.from {
        return r.from.max(1);
    }
    rand::thread_rng().gen_range(r.from..=r.to)
}

fn max_each_post(e: &XhttpSettings) -> i64 {
    match e.sc_max_each_post_bytes {
        Some(r) if r.to > 0 => r.to,
        _ => DEFAULT_MAX_EACH_POST,
    }
}

// ---------------------------------------------------------------------------
// HTTP/1.1 helpers
// ---------------------------------------------------------------------------

struct ResponseHead {
    status: u16,
    headers: Vec<(String, String)>,
}

fn parse_response_head(raw: &[u8]) -> Result<ResponseHead> {
    let text = String::from_utf8_lossy(raw);
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let mut parts = status_line.split_whitespace();
    let _version = parts.next();
    let status: u16 = parts
        .next()
        .unwrap_or("")
        .parse()
        .with_context(|| format!("invalid HTTP status line: {status_line:?}"))?;
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
        }
    }
    Ok(ResponseHead { status, headers })
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framing {
    Chunked,
    Length(u64),
    None,
}

fn framing_of(headers: &[(String, String)]) -> Framing {
    if header(headers, "transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false)
    {
        return Framing::Chunked;
    }
    if let Some(len) = header(headers, "content-length").and_then(|v| v.trim().parse::<u64>().ok())
    {
        return Framing::Length(len);
    }
    Framing::None
}

async fn read_line<R: AsyncRead + Unpin>(r: &mut R, max: usize) -> Result<String> {
    let mut buf = Vec::with_capacity(16);
    loop {
        let b = r
            .read_u8()
            .await
            .context("unexpected EOF in chunked stream")?;
        buf.push(b);
        if buf.ends_with(b"\r\n") {
            buf.truncate(buf.len() - 2);
            return Ok(String::from_utf8_lossy(&buf).into_owned());
        }
        if buf.len() > max {
            bail!("chunked framing line is too long");
        }
    }
}

/// Reads one chunked body chunk. Returns `None` after the terminating chunk
/// (trailers are consumed).
async fn next_chunk<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<Vec<u8>>> {
    let line = read_line(r, 256).await?;
    let size_str = line.split(';').next().unwrap_or("").trim();
    let size = usize::from_str_radix(size_str, 16)
        .with_context(|| format!("invalid chunk size {size_str:?}"))?;
    if size == 0 {
        loop {
            let trailer = read_line(r, 4096).await?;
            if trailer.is_empty() {
                break;
            }
        }
        return Ok(None);
    }
    if size > 64 * 1024 * 1024 {
        bail!("chunk size {size} is too large");
    }
    // Never preallocate from the attacker-controlled chunk-size line: read in
    // small pieces so a huge size followed by EOF only allocates what actually
    // arrives.
    const PIECE: usize = 16 * 1024;
    let mut data = Vec::with_capacity(size.min(PIECE));
    let mut remaining = size;
    while remaining > 0 {
        let want = remaining.min(PIECE);
        let start = data.len();
        data.resize(start + want, 0);
        r.read_exact(&mut data[start..])
            .await
            .context("truncated chunk")?;
        remaining -= want;
    }
    let mut crlf = [0u8; 2];
    r.read_exact(&mut crlf)
        .await
        .context("truncated chunk trailer")?;
    Ok(Some(data))
}

/// Sends body data from `rx` as HTTP/1.1 chunked encoding.
///
/// With `coalesce`, small consecutive writes are merged into one chunk (a
/// short pause lets the producer queue the rest of the header). Xray's own
/// client does the same: its request body reader batches writes into large
/// chunks, and the Xray server expects the protocol header to arrive with the
/// first body read.
async fn write_chunked<W: AsyncWrite + Unpin>(
    w: &mut W,
    mut rx: mpsc::UnboundedReceiver<Vec<u8>>,
    coalesce: bool,
    mut prefix: Option<String>,
) -> Result<()> {
    while let Some(mut data) = rx.recv().await {
        if coalesce {
            while data.len() < 16 * 1024 {
                match rx.try_recv() {
                    Ok(more) => data.extend_from_slice(&more),
                    Err(_) => break,
                }
            }
        }
        if data.is_empty() {
            continue;
        }
        // Keep chunks at most 8 KiB, matching the sizes Xray's own client
        // produces. The request head is written together with the first body
        // chunk: Xray's server expects the body to arrive with the head (its
        // own client writes both in one go).
        let mut out = Vec::with_capacity(data.len() + data.len() / 8 + 64);
        if let Some(head) = prefix.take() {
            out.extend_from_slice(head.as_bytes());
        }
        for piece in data.chunks(8 * 1024) {
            out.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
            out.extend_from_slice(piece);
            out.extend_from_slice(b"\r\n");
        }
        w.write_all(&out).await?;
        w.flush().await?;
    }
    if let Some(head) = prefix.take() {
        w.write_all(head.as_bytes()).await?;
    }
    w.write_all(b"0\r\n\r\n").await?;
    w.flush().await?;
    Ok(())
}

/// Extra request-head options.
#[derive(Default)]
struct HeadOptions {
    referer: Option<String>,
    content_length: Option<usize>,
    chunked: bool,
    grpc_content_type: bool,
}

fn build_request_head(
    method: &str,
    target: &str,
    host: &str,
    headers: &HashMap<String, String>,
    options: &HeadOptions,
) -> String {
    // Every XHTTP request uses its own TCP connection, so ask the server to
    // close it after the response. This is also what Xray's client does
    // (`http.Transport{DisableKeepAlives: true}`) and it matters for
    // stream-up/stream-one: Go's net/http server drains an unread request body
    // before writing the response head unless the client sent
    // `Connection: close`. In stream-one the server writes the 200 head before
    // it starts reading the upload body, so a keep-alive request deadlocks; in
    // stream-up the drain would race with the handler reading the upload.
    let mut head = format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("host") || k.eq_ignore_ascii_case("connection") {
            continue;
        }
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(referer) = &options.referer {
        head.push_str(&format!("Referer: {referer}\r\n"));
    }
    if options.grpc_content_type {
        head.push_str("Content-Type: application/grpc\r\n");
    }
    if let Some(n) = options.content_length {
        head.push_str(&format!("Content-Length: {n}\r\n"));
    }
    if options.chunked {
        head.push_str("Transfer-Encoding: chunked\r\n");
    }
    head.push_str("\r\n");
    head
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

/// Feeds response body bytes to a channel, optionally stripping a leading `ok`.
struct OkFilter {
    decided: bool,
    pending: Vec<u8>,
}

impl OkFilter {
    fn new(strip: bool) -> Self {
        Self {
            decided: !strip,
            pending: Vec::new(),
        }
    }

    async fn push(&mut self, data: &[u8], tx: &mpsc::Sender<Vec<u8>>, eof: bool) {
        if self.decided {
            if !data.is_empty() {
                let _ = tx.send(data.to_vec()).await;
            }
            return;
        }
        self.pending.extend_from_slice(data);
        if self.pending.len() < 2 && !eof {
            return;
        }
        self.decided = true;
        let mut out = std::mem::take(&mut self.pending);
        if out.len() >= 2 && &out[..2] == b"ok" {
            out.drain(..2);
        }
        if !out.is_empty() {
            let _ = tx.send(out).await;
        }
    }
}

/// Reads an HTTP/1.1 response body and forwards it to `tx`.
async fn pump_response_body<R: AsyncRead + Unpin>(
    mut r: R,
    framing: Framing,
    tx: mpsc::Sender<Vec<u8>>,
    strip_ok: bool,
) {
    let mut filter = OkFilter::new(strip_ok);
    match framing {
        Framing::Chunked => {
            loop {
                match next_chunk(&mut r).await {
                    Ok(Some(data)) => filter.push(&data, &tx, false).await,
                    Ok(None) => break,
                    Err(e) => {
                        tracing::debug!("xhttp: chunked download ended with error: {e}");
                        break;
                    }
                }
            }
            filter.push(&[], &tx, true).await;
        }
        Framing::Length(mut left) => {
            let mut buf = vec![0u8; 16 * 1024];
            while left > 0 {
                let want = std::cmp::min(left as usize, buf.len());
                match r.read(&mut buf[..want]).await {
                    Ok(0) => break,
                    Ok(n) => {
                        left -= n as u64;
                        filter.push(&buf[..n], &tx, false).await;
                    }
                    Err(_) => break,
                }
            }
            filter.push(&[], &tx, true).await;
        }
        Framing::None => {
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                match r.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => filter.push(&buf[..n], &tx, false).await,
                }
            }
            filter.push(&[], &tx, true).await;
        }
    }
}

struct ClientConfig {
    settings: StreamSettings,
    server: Target,
    sni: String,
    host: String,
    path: String,
    query: String,
    headers: HashMap<String, String>,
    referer_base: String,
    padding: RangeConfig,
    grpc_content_type: bool,
    xhttp: XhttpSettings,
}

impl ClientConfig {
    async fn dial(&self) -> Result<BoxStream> {
        let security = self.settings.security();
        if security == "reality" {
            let rs = self.settings.reality_settings.clone().unwrap_or_default();
            return reality::connect(&self.server, &rs).await;
        }
        let addr = self.server.resolve().await?;
        let tcp = TcpStream::connect(addr)
            .await
            .with_context(|| format!("TCP connect to {} ({addr}) failed", self.server))?;
        let _ = tcp.set_nodelay(true);
        let mut stream: BoxStream =
            finalmask::wrap_client(boxed(tcp), self.settings.finalmask.as_ref()).await?;
        if security == "tls" {
            let tls_cfg = self.settings.tls_settings.clone().unwrap_or_default();
            stream = tls::connect(stream, &self.sni, &tls_cfg, &["http/1.1"]).await?;
        }
        Ok(stream)
    }

    fn request_head(
        &self,
        method: &str,
        target: &str,
        content_length: Option<usize>,
        chunked: bool,
        grpc_content_type: bool,
    ) -> String {
        let pad = {
            let len = rand_between(Some(self.padding), DEFAULT_X_PADDING).clamp(1, 8192) as usize;
            "X".repeat(len)
        };
        let referer = format!("{}?x_padding={pad}", self.referer_base);
        build_request_head(
            method,
            target,
            &self.host,
            &self.headers,
            &HeadOptions {
                referer: Some(referer),
                content_length,
                chunked,
                grpc_content_type,
            },
        )
    }

    /// Opens the download stream (`GET {path}{session}`).
    async fn open_download(&self, session: &str) -> Result<mpsc::Receiver<Vec<u8>>> {
        let mut stream = self.dial().await?;
        let target = format!("{}{session}{}", self.path, self.query_suffix());
        let head = self.request_head("GET", &target, None, false, false);
        stream
            .write_all(head.as_bytes())
            .await
            .context("xhttp: write GET")?;
        stream.flush().await?;
        let raw = crate::protocol::http::read_head(&mut stream, MAX_HEADER_BYTES).await?;
        let resp = parse_response_head(&raw)?;
        if resp.status != 200 {
            bail!("xhttp server rejected download with HTTP {}", resp.status);
        }
        let framing = framing_of(&resp.headers);
        let (tx, rx) = mpsc::channel::<Vec<u8>>(32);
        tokio::spawn(async move {
            pump_response_body(stream, framing, tx, true).await;
        });
        Ok(rx)
    }

    fn query_suffix(&self) -> String {
        if self.query.is_empty() {
            String::new()
        } else {
            format!("?{}", self.query)
        }
    }

    async fn open_stream_one(&self) -> Result<BoxStream> {
        let stream = self.dial().await?;
        let target = format!("{}{}", self.path, self.query_suffix());
        let head = self.request_head("POST", &target, None, true, self.grpc_content_type);
        let (mut read_half, mut write_half) = tokio::io::split(stream);
        let (down_tx, down_rx) = mpsc::channel::<Vec<u8>>(32);
        tokio::spawn(async move {
            let raw = match crate::protocol::http::read_head(&mut read_half, MAX_HEADER_BYTES).await
            {
                Ok(v) => v,
                Err(e) => {
                    tracing::debug!("xhttp: stream-one response head failed: {e}");
                    return;
                }
            };
            let resp = match parse_response_head(&raw) {
                Ok(v) => v,
                Err(e) => {
                    tracing::debug!("xhttp: stream-one bad response head: {e}");
                    return;
                }
            };
            if resp.status != 200 {
                tracing::debug!("xhttp: stream-one rejected with HTTP {}", resp.status);
                return;
            }
            let framing = framing_of(&resp.headers);
            pump_response_body(read_half, framing, down_tx, false).await;
        });
        let (up_tx, up_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        tokio::spawn(async move {
            if let Err(e) = write_chunked(&mut write_half, up_rx, true, Some(head)).await {
                tracing::debug!("xhttp: stream-one upload ended: {e}");
            }
        });
        Ok(Box::new(XhttpStream::new(down_rx, Some(up_tx))))
    }

    async fn open_stream_up(
        &self,
        session: &str,
    ) -> Result<(mpsc::Receiver<Vec<u8>>, mpsc::UnboundedSender<Vec<u8>>)> {
        let down = self.open_download(session).await?;
        let stream = self.dial().await?;
        let target = format!("{}{session}{}", self.path, self.query_suffix());
        let head = self.request_head("POST", &target, None, true, self.grpc_content_type);
        let (mut read_half, mut write_half) = tokio::io::split(stream);
        let (up_tx, up_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        tokio::spawn(async move {
            let _ = write_chunked(&mut write_half, up_rx, true, Some(head)).await;
            // Drain the upload response so the server sees a clean shutdown.
            let _ = crate::protocol::http::read_head(&mut read_half, MAX_HEADER_BYTES).await;
        });
        Ok((down, up_tx))
    }

    async fn open_packet_up(
        &self,
        session: &str,
    ) -> Result<(mpsc::Receiver<Vec<u8>>, mpsc::UnboundedSender<Vec<u8>>)> {
        let down = self.open_download(session).await?;
        let (up_tx, up_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let max_chunk = max_each_post(&self.xhttp).max(1) as usize;
        let dialer = self.clone_for_task();
        let session = session.to_owned();
        tokio::spawn(async move {
            let mut rx = up_rx;
            let mut seq: u64 = 0;
            while let Some(mut chunk) = rx.recv().await {
                loop {
                    let piece: Vec<u8> = if chunk.len() > max_chunk {
                        chunk.split_off(max_chunk)
                    } else {
                        std::mem::take(&mut chunk)
                    };
                    if let Err(e) = dialer.post_packet(&session, seq, piece).await {
                        tracing::debug!("xhttp: upload failed: {e}");
                        return;
                    }
                    seq += 1;
                    if chunk.is_empty() {
                        break;
                    }
                }
            }
        });
        Ok((down, up_tx))
    }

    fn clone_for_task(&self) -> Arc<ClientConfig> {
        Arc::new(ClientConfig {
            settings: self.settings.clone(),
            server: self.server.clone(),
            sni: self.sni.clone(),
            host: self.host.clone(),
            path: self.path.clone(),
            query: self.query.clone(),
            headers: self.headers.clone(),
            referer_base: self.referer_base.clone(),
            padding: self.padding,
            grpc_content_type: self.grpc_content_type,
            xhttp: self.xhttp.clone(),
        })
    }

    async fn post_packet(&self, session: &str, seq: u64, payload: Vec<u8>) -> Result<()> {
        let mut stream = self.dial().await?;
        let target = format!("{}{session}/{seq}{}", self.path, self.query_suffix());
        let head = self.request_head("POST", &target, Some(payload.len()), false, false);
        stream
            .write_all(head.as_bytes())
            .await
            .context("xhttp: write POST head")?;
        stream
            .write_all(&payload)
            .await
            .context("xhttp: write POST body")?;
        stream.flush().await?;
        let raw = crate::protocol::http::read_head(&mut stream, MAX_HEADER_BYTES).await?;
        let resp = parse_response_head(&raw)?;
        if resp.status != 200 {
            bail!("xhttp upload rejected with HTTP {}", resp.status);
        }
        Ok(())
    }
}

// The ClientConfig above is shared with the upload task; `xhttp` holds the
// effective settings needed by `post_packet`.

pub async fn connect(server: &Target, settings: &StreamSettings) -> Result<BoxStream> {
    let e = effective(settings);
    let security = settings.security();
    let tls_cfg = settings.tls_settings.clone().unwrap_or_default();
    let sni = if !tls_cfg.server_name.is_empty() {
        tls_cfg.server_name.clone()
    } else {
        server.address.to_string()
    };
    let scheme = if security == "tls" || security == "reality" {
        "https"
    } else {
        "http"
    };
    let host = if !e.host.is_empty() {
        e.host.clone()
    } else {
        sni.clone()
    };
    let (path, query) = split_path_query(&e.path);
    let mode = match e.mode.as_str() {
        "" | "auto" => {
            if security == "reality" {
                "stream-one"
            } else {
                "packet-up"
            }
        }
        other => other,
    };
    let referer_base = format!("{scheme}://{host}{path}");
    let cfg = Arc::new(ClientConfig {
        settings: settings.clone(),
        server: server.clone(),
        sni,
        host,
        path,
        query,
        headers: e.headers.clone(),
        referer_base,
        padding: e.x_padding_bytes.unwrap_or(DEFAULT_X_PADDING),
        grpc_content_type: !e.no_grpc_header,
        xhttp: e.clone(),
    });
    match mode {
        "stream-one" => cfg.open_stream_one().await,
        "stream-up" => {
            let session = uuid::Uuid::new_v4().to_string();
            let (down, up) = cfg.open_stream_up(&session).await?;
            Ok(Box::new(XhttpStream::new(down, Some(up))))
        }
        "packet-up" => {
            let session = uuid::Uuid::new_v4().to_string();
            let (down, up) = cfg.open_packet_up(&session).await?;
            Ok(Box::new(XhttpStream::new(down, Some(up))))
        }
        other => bail!("xhttp mode \"{other}\" is not supported"),
    }
}

/// Client-side logical byte stream: reads decoded download data and writes
/// upload data to the upload task.
struct XhttpStream {
    down: mpsc::Receiver<Vec<u8>>,
    buf: Vec<u8>,
    pos: usize,
    up: Option<mpsc::UnboundedSender<Vec<u8>>>,
}

impl XhttpStream {
    fn new(down: mpsc::Receiver<Vec<u8>>, up: Option<mpsc::UnboundedSender<Vec<u8>>>) -> Self {
        Self {
            down,
            buf: Vec::new(),
            pos: 0,
            up,
        }
    }
}

impl AsyncRead for XhttpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if self.pos < self.buf.len() {
                let n = std::cmp::min(buf.remaining(), self.buf.len() - self.pos);
                buf.put_slice(&self.buf[self.pos..self.pos + n]);
                self.pos += n;
                if self.pos == self.buf.len() {
                    self.buf.clear();
                    self.pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            match self.down.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(data)) => {
                    self.buf = data;
                    self.pos = 0;
                }
            }
        }
    }
}

impl AsyncWrite for XhttpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let Some(up) = self.up.as_mut() else {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "xhttp stream closed",
            )));
        };
        match up.send(buf.to_vec()) {
            Ok(()) => Poll::Ready(Ok(buf.len())),
            Err(_) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "xhttp upload task ended",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.up.take();
        Poll::Ready(Ok(()))
    }
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

struct Session {
    data_tx: mpsc::UnboundedSender<Vec<u8>>,
    data_rx: Option<mpsc::UnboundedReceiver<Vec<u8>>>,
    next_seq: u64,
    pending: BTreeMap<u64, Vec<u8>>,
    last_active: Instant,
    connected: bool,
}

impl Session {
    fn new() -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        Self {
            data_tx: tx,
            data_rx: Some(rx),
            next_seq: 0,
            pending: BTreeMap::new(),
            last_active: Instant::now(),
            connected: false,
        }
    }

    fn push_packet(&mut self, seq: u64, payload: Vec<u8>) {
        self.last_active = Instant::now();
        if seq == self.next_seq {
            let _ = self.data_tx.send(payload);
            self.next_seq += 1;
            while let Some(p) = self.pending.remove(&self.next_seq) {
                let _ = self.data_tx.send(p);
                self.next_seq += 1;
            }
        } else if seq > self.next_seq && self.pending.len() < MAX_BUFFERED_POSTS {
            self.pending.insert(seq, payload);
        } else if seq < self.next_seq {
            // Duplicate/old packet: drop.
        }
    }
}

type Sessions = Arc<Mutex<HashMap<String, Session>>>;

struct ServerConfig {
    settings: StreamSettings,
    path: String,
    host: String,
    padding: RangeConfig,
    max_each_post: i64,
    no_sse_header: bool,
    sessions: Sessions,
    on_conn: Arc<ConnHandler>,
}

/// Server-side logical stream: reads upload data from the session queue and
/// writes download data to the GET/stream-one response writer.
struct ServerStream {
    down: mpsc::UnboundedReceiver<Vec<u8>>,
    buf: Vec<u8>,
    pos: usize,
    up: Option<mpsc::UnboundedSender<Vec<u8>>>,
}

impl AsyncRead for ServerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if self.pos < self.buf.len() {
                let n = std::cmp::min(buf.remaining(), self.buf.len() - self.pos);
                buf.put_slice(&self.buf[self.pos..self.pos + n]);
                self.pos += n;
                if self.pos == self.buf.len() {
                    self.buf.clear();
                    self.pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            match self.down.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(data)) => {
                    self.buf = data;
                    self.pos = 0;
                }
            }
        }
    }
}

impl AsyncWrite for ServerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let Some(up) = self.up.as_mut() else {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "xhttp response closed",
            )));
        };
        match up.send(buf.to_vec()) {
            Ok(()) => Poll::Ready(Ok(buf.len())),
            Err(_) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "xhttp response task ended",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.up.take();
        Poll::Ready(Ok(()))
    }
}

async fn write_response_chunked<W: AsyncWrite + Unpin>(
    w: &mut W,
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
) -> Result<()> {
    write_chunked(w, rx, false, None).await
}

/// Parses `Referer`/query for `x_padding`; returns `(value, present)`.
fn extract_padding(path_and_query: &str, headers: &[(String, String)]) -> Option<String> {
    if let Some(referer) = header(headers, "referer") {
        if let Some((_, q)) = referer.split_once('?') {
            for pair in q.split('&') {
                if let Some(v) = pair.strip_prefix("x_padding=") {
                    return Some(v.to_owned());
                }
            }
        }
    }
    if let Some((_, q)) = path_and_query.split_once('?') {
        for pair in q.split('&') {
            if let Some(v) = pair.strip_prefix("x_padding=") {
                return Some(v.to_owned());
            }
        }
    }
    None
}

fn host_matches(request_host: &str, config_host: &str) -> bool {
    let r = request_host.to_ascii_lowercase();
    let c = config_host.to_ascii_lowercase();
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

async fn respond<W: AsyncWrite + Unpin>(w: &mut W, status: u16, body: &str) -> Result<()> {
    let resp = format!(
        "HTTP/1.1 {status} {}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
        match status {
            200 => "OK",
            400 => "Bad Request",
            404 => "Not Found",
            405 => "Method Not Allowed",
            413 => "Payload Too Large",
            _ => "Error",
        },
        body.len()
    );
    w.write_all(resp.as_bytes()).await?;
    w.flush().await?;
    Ok(())
}

/// Reads a whole request body (bounded by `limit`) according to its framing.
async fn read_body<R: AsyncRead + Unpin>(
    r: &mut R,
    headers: &[(String, String)],
    limit: usize,
) -> Result<Vec<u8>> {
    match framing_of(headers) {
        Framing::Chunked => {
            let mut out = Vec::new();
            while let Some(data) = next_chunk(r).await? {
                if out.len() + data.len() > limit {
                    bail!("xhttp upload exceeds the configured limit");
                }
                out.extend_from_slice(&data);
            }
            Ok(out)
        }
        Framing::Length(n) => {
            if n as usize > limit {
                bail!("xhttp upload exceeds the configured limit");
            }
            let mut out = vec![0u8; n as usize];
            r.read_exact(&mut out)
                .await
                .context("truncated request body")?;
            Ok(out)
        }
        Framing::None => Ok(Vec::new()),
    }
}

struct RequestHead {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
}

fn parse_request_head(raw: &[u8]) -> Result<RequestHead> {
    let text = String::from_utf8_lossy(raw);
    let mut lines = text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_ascii_uppercase();
    let target = parts.next().unwrap_or("").to_owned();
    if method.is_empty() || target.is_empty() {
        bail!("malformed HTTP request line");
    }
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
        }
    }
    Ok(RequestHead {
        method,
        target,
        headers,
    })
}

impl ServerConfig {
    fn upsert_session(
        &self,
        session_id: &str,
    ) -> std::sync::MutexGuard<'_, HashMap<String, Session>> {
        let mut map = self.sessions.lock().unwrap();
        if !map.contains_key(session_id) {
            map.insert(session_id.to_owned(), Session::new());
        }
        map
    }

    fn session_send(&self, session_id: &str, data: Vec<u8>) {
        let mut map = self.sessions.lock().unwrap();
        if let Some(session) = map.get_mut(session_id) {
            session.last_active = Instant::now();
            let _ = session.data_tx.send(data);
        }
    }

    fn session_packet(&self, session_id: &str, seq: u64, payload: Vec<u8>) {
        let mut map = self.sessions.lock().unwrap();
        if let Some(session) = map.get_mut(session_id) {
            session.push_packet(seq, payload);
        }
    }
}

async fn handle_http_connection(stream: BoxStream, cfg: Arc<ServerConfig>) -> Result<()> {
    let mut stream = stream;
    loop {
        let raw = match crate::protocol::http::read_head(&mut stream, MAX_HEADER_BYTES).await {
            Ok(v) => v,
            Err(_) => return Ok(()),
        };
        let req = match parse_request_head(&raw) {
            Ok(v) => v,
            Err(e) => {
                let _ = respond(&mut stream, 400, "").await;
                return Err(e);
            }
        };
        if !cfg.host.is_empty() {
            let request_host = header(&req.headers, "host").unwrap_or("");
            if !host_matches(request_host, &cfg.host) {
                let _ = respond(&mut stream, 404, "").await;
                return Ok(());
            }
        }
        let (req_path, _req_query) = match req.target.split_once('?') {
            Some((p, q)) => (p, q),
            None => (req.target.as_str(), ""),
        };
        if !req_path.starts_with(&cfg.path) {
            let _ = respond(&mut stream, 404, "").await;
            return Ok(());
        }
        let padding = extract_padding(&req.target, &req.headers);
        if let Some(pad) = &padding {
            let len = pad.len() as i64;
            if len < cfg.padding.from || len > cfg.padding.to {
                let _ = respond(&mut stream, 400, "").await;
                return Ok(());
            }
        }
        let is_v26 = padding.is_some();
        let remainder = &req_path[cfg.path.len()..];
        let mut parts = remainder.split('/');
        let session_id = parts.next().unwrap_or("");
        let seq_str = parts.next().unwrap_or("");

        match req.method.as_str() {
            "GET" => {
                if session_id.is_empty() {
                    let _ = respond(&mut stream, 400, "").await;
                    return Ok(());
                }
                // Download stream.
                let rx_opt = {
                    let mut map = cfg.upsert_session(session_id);
                    let session = map.get_mut(session_id).unwrap();
                    session.connected = true;
                    session.last_active = Instant::now();
                    session.data_rx.take()
                };
                let Some(down_rx) = rx_opt else {
                    let _ = respond(&mut stream, 400, "").await;
                    return Ok(());
                };
                let (read_half, mut write_half) = tokio::io::split(stream);
                let mut head = String::from(
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nCache-Control: no-store\r\nX-Accel-Buffering: no\r\n",
                );
                if !cfg.no_sse_header {
                    head.push_str("Content-Type: text/event-stream\r\n");
                }
                head.push_str("\r\n");
                write_half.write_all(head.as_bytes()).await?;
                if !is_v26 {
                    // Xray v1.8.20 and older expect the `ok` prefix.
                    write_half.write_all(b"2\r\nok\r\n").await?;
                }
                write_half.flush().await?;
                let (up_tx, up_rx) = mpsc::unbounded_channel::<Vec<u8>>();
                let writer_task = tokio::spawn(async move {
                    let _ = write_response_chunked(&mut write_half, up_rx).await;
                    drop(read_half);
                });
                let conn = ServerStream {
                    down: down_rx,
                    buf: Vec::new(),
                    pos: 0,
                    up: Some(up_tx),
                };
                (cfg.on_conn)(Box::new(conn));
                let _ = writer_task.await;
                let mut map = cfg.sessions.lock().unwrap();
                map.remove(session_id);
                return Ok(());
            }
            "POST" => {
                if session_id.is_empty() {
                    // stream-one: request body is upload, response body is download.
                    let framing = framing_of(&req.headers);
                    let (read_half, mut write_half) = tokio::io::split(stream);
                    let mut head = String::from(
                        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nCache-Control: no-store\r\nX-Accel-Buffering: no\r\n",
                    );
                    if !cfg.no_sse_header {
                        head.push_str("Content-Type: text/event-stream\r\n");
                    }
                    head.push_str("\r\n");
                    write_half.write_all(head.as_bytes()).await?;
                    write_half.flush().await?;
                    let (down_tx, down_rx) = mpsc::unbounded_channel::<Vec<u8>>();
                    tokio::spawn(async move {
                        pump_request_body(read_half, framing, down_tx).await;
                    });
                    let (up_tx, up_rx) = mpsc::unbounded_channel::<Vec<u8>>();
                    let writer_task = tokio::spawn(async move {
                        let _ = write_response_chunked(&mut write_half, up_rx).await;
                    });
                    let conn = ServerStream {
                        down: down_rx,
                        buf: Vec::new(),
                        pos: 0,
                        up: Some(up_tx),
                    };
                    (cfg.on_conn)(Box::new(conn));
                    let _ = writer_task.await;
                    return Ok(());
                }
                if !seq_str.is_empty() {
                    // packet-up upload
                    let seq: u64 = match seq_str.parse() {
                        Ok(v) => v,
                        Err(_) => {
                            let _ = respond(&mut stream, 400, "").await;
                            return Ok(());
                        }
                    };
                    let limit = cfg.max_each_post.max(1) as usize;
                    let payload = match read_body(&mut stream, &req.headers, limit).await {
                        Ok(v) => v,
                        Err(e) => {
                            tracing::debug!("xhttp: bad upload: {e}");
                            let _ = respond(&mut stream, 413, "").await;
                            return Ok(());
                        }
                    };
                    drop(cfg.upsert_session(session_id));
                    cfg.session_packet(session_id, seq, payload);
                    respond(&mut stream, 200, "").await?;
                    continue;
                }
                // stream-up upload: request body is the upload stream.
                drop(cfg.upsert_session(session_id));
                let framing = framing_of(&req.headers);
                match framing {
                    Framing::Chunked => {
                        let tx = {
                            let map = cfg.sessions.lock().unwrap();
                            map.get(session_id).map(|s| s.data_tx.clone())
                        };
                        let Some(tx) = tx else {
                            let _ = respond(&mut stream, 400, "").await;
                            return Ok(());
                        };
                        loop {
                            match next_chunk(&mut stream).await {
                                Ok(Some(data)) => {
                                    let _ = tx.send(data);
                                }
                                Ok(None) => break,
                                Err(_) => break,
                            }
                        }
                        respond(&mut stream, 200, "").await?;
                        continue;
                    }
                    Framing::Length(n) => {
                        let mut left = n;
                        let mut buf = vec![0u8; 16 * 1024];
                        while left > 0 {
                            let want = std::cmp::min(left as usize, buf.len());
                            let got = stream.read(&mut buf[..want]).await?;
                            if got == 0 {
                                break;
                            }
                            left -= got as u64;
                            cfg.session_send(session_id, buf[..got].to_vec());
                        }
                        respond(&mut stream, 200, "").await?;
                        continue;
                    }
                    Framing::None => {
                        respond(&mut stream, 200, "").await?;
                        continue;
                    }
                }
            }
            _ => {
                let _ = respond(&mut stream, 405, "").await;
                return Ok(());
            }
        }
    }
}

/// Reads a request body (streaming) and forwards it to `tx`.
async fn pump_request_body<R: AsyncRead + Unpin>(
    mut r: R,
    framing: Framing,
    tx: mpsc::UnboundedSender<Vec<u8>>,
) {
    match framing {
        Framing::Chunked => loop {
            match next_chunk(&mut r).await {
                Ok(Some(data)) => {
                    let _ = tx.send(data);
                }
                Ok(None) => break,
                Err(_) => break,
            }
        },
        Framing::Length(mut left) => {
            let mut buf = vec![0u8; 16 * 1024];
            while left > 0 {
                let want = std::cmp::min(left as usize, buf.len());
                match r.read(&mut buf[..want]).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        left -= n as u64;
                        let _ = tx.send(buf[..n].to_vec());
                    }
                }
            }
        }
        Framing::None => {}
    }
}

/// Binds the XHTTP listener and starts serving. Returns the bound address.
pub async fn listen(
    listen: &str,
    port: u16,
    settings: Option<&StreamSettings>,
    mut shutdown: watch::Receiver<bool>,
    on_conn: ConnHandler,
) -> Result<std::net::SocketAddr> {
    let defaults = StreamSettings::default();
    let s = settings.unwrap_or(&defaults);
    let e = effective(s);
    let (path, _query) = split_path_query(&e.path);
    let padding = e.x_padding_bytes.unwrap_or(DEFAULT_X_PADDING);
    let cfg = Arc::new(ServerConfig {
        settings: s.clone(),
        path,
        host: e.host.clone(),
        padding,
        max_each_post: max_each_post(&e),
        no_sse_header: e.no_sse_header,
        sessions: Arc::new(Mutex::new(HashMap::new())),
        on_conn: Arc::new(on_conn),
    });

    let listener = TcpListener::bind((listen, port))
        .await
        .with_context(|| format!("bind XHTTP inbound on {listen}:{port}"))?;
    let local = listener.local_addr()?;

    // Reap sessions that never got a GET request.
    {
        let sessions = cfg.sessions.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(15)).await;
                let mut map = sessions.lock().unwrap();
                map.retain(|_, s| s.connected || s.last_active.elapsed() < Duration::from_secs(30));
            }
        });
    }

    tokio::spawn(async move {
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() { break; }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((tcp, _peer)) => {
                            let _ = tcp.set_nodelay(true);
                            let cfg = cfg.clone();
                            tokio::spawn(async move {
                                match prepare_connection(boxed(tcp), &cfg.settings).await {
                                    Ok(stream) => {
                                        if let Err(e) = handle_http_connection(stream, cfg.clone()).await {
                                            tracing::debug!("xhttp connection ended: {e}");
                                        }
                                    }
                                    Err(e) => tracing::debug!("xhttp handshake failed: {e}"),
                                }
                            });
                        }
                        Err(e) => {
                            tracing::warn!("accept on XHTTP inbound failed: {e}");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
    });
    Ok(local)
}

async fn prepare_connection(mut stream: BoxStream, settings: &StreamSettings) -> Result<BoxStream> {
    stream = finalmask::wrap_server(stream, settings.finalmask.as_ref()).await?;
    match settings.security() {
        "tls" => {
            let tls_cfg = settings.tls_settings.clone().unwrap_or_default();
            let config = tls::build_server_config_cached(&tls_cfg, &["http/1.1"])?;
            tls::accept(stream, config).await
        }
        "reality" => {
            let rs = settings.reality_settings.clone().unwrap_or_default();
            reality::accept(stream, &rs).await
        }
        _ => Ok(stream),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_and_query_split() {
        assert_eq!(split_path_query(""), ("/".to_owned(), String::new()));
        assert_eq!(split_path_query("/x"), ("/x/".to_owned(), String::new()));
        assert_eq!(
            split_path_query("x?y=1"),
            ("/x/".to_owned(), "y=1".to_owned())
        );
    }

    #[test]
    fn padding_extraction() {
        let headers = vec![(
            "referer".to_owned(),
            "https://example.com/x/?x_padding=XXXX".to_owned(),
        )];
        assert_eq!(
            extract_padding("/x/sess", &headers).as_deref(),
            Some("XXXX")
        );
        assert_eq!(
            extract_padding("/x/sess?x_padding=XX", &[]).as_deref(),
            Some("XX")
        );
        assert_eq!(extract_padding("/x/sess", &[]), None);
    }

    #[test]
    fn response_head_parsing() {
        let head =
            parse_response_head(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap();
        assert_eq!(head.status, 200);
        assert_eq!(framing_of(&head.headers), Framing::Chunked);
        let head = parse_response_head(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n").unwrap();
        assert_eq!(framing_of(&head.headers), Framing::Length(5));
    }

    #[test]
    fn ok_filter_strips_prefix() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (tx, mut rx) = mpsc::channel(4);
            let mut filter = OkFilter::new(true);
            filter.push(b"o", &tx, false).await;
            assert!(rx.try_recv().is_err());
            filter.push(b"khello", &tx, false).await;
            assert_eq!(rx.recv().await.unwrap(), b"hello");
            let (tx, mut rx) = mpsc::channel(4);
            let mut filter = OkFilter::new(true);
            filter.push(b"\x00\x01", &tx, false).await;
            assert_eq!(rx.recv().await.unwrap(), b"\x00\x01");
        });
    }

    #[test]
    fn request_head_asks_the_server_to_close() {
        // Xray's XHTTP server (Go net/http) drains an unread request body before
        // writing the response head unless the request says `Connection: close`;
        // stream-up/stream-one keep the upload body open, so without this header
        // stream-one deadlocks and stream-up races the upload reader.
        let mut headers = HashMap::new();
        headers.insert("X-Test".to_owned(), "1".to_owned());
        headers.insert("Connection".to_owned(), "keep-alive".to_owned());
        let head = build_request_head(
            "POST",
            "/x/",
            "example.com",
            &headers,
            &HeadOptions {
                chunked: true,
                grpc_content_type: true,
                ..Default::default()
            },
        );
        assert!(
            head.starts_with("POST /x/ HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n"),
            "{head}"
        );
        assert!(!head.to_ascii_lowercase().contains("keep-alive"), "{head}");
        assert!(head.contains("X-Test: 1\r\n"), "{head}");
        assert!(head.contains("Transfer-Encoding: chunked\r\n"), "{head}");
        assert!(
            head.contains("Content-Type: application/grpc\r\n"),
            "{head}"
        );
        assert!(head.ends_with("\r\n\r\n"), "{head}");
        // GET download requests (no body) carry the header too.
        let get = build_request_head(
            "GET",
            "/x/session",
            "example.com",
            &HashMap::new(),
            &HeadOptions::default(),
        );
        assert!(get.contains("Connection: close\r\n"), "{get}");
    }

    #[test]
    fn chunked_reader_streams_without_preallocating_from_size() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // A 64 MiB chunk-size line followed by EOF: error, no big allocation.
            let mut r: &[u8] = b"4000000\r\n";
            let err = next_chunk(&mut r).await.unwrap_err();
            assert!(
                format!("{err:#}").contains("truncated chunk"),
                "unexpected error: {err:#}"
            );
            // Oversized chunk-size lines are still rejected before any read.
            let mut r: &[u8] = b"8000000\r\n";
            let err = next_chunk(&mut r).await.unwrap_err();
            assert!(format!("{err:#}").contains("too large"), "{err:#}");
            // Normal chunks read correctly (including one larger than the read piece).
            let body: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
            let mut wire = format!("{:x}\r\n", body.len()).into_bytes();
            wire.extend_from_slice(&body);
            wire.extend_from_slice(b"\r\n5\r\nhello\r\n0\r\n\r\n");
            let mut r: &[u8] = &wire;
            assert_eq!(next_chunk(&mut r).await.unwrap().unwrap(), body);
            assert_eq!(next_chunk(&mut r).await.unwrap().unwrap(), b"hello");
            assert!(next_chunk(&mut r).await.unwrap().is_none());
        });
    }
}
