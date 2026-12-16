//! Mux.Cool (`v1.mux.cool`) session multiplexing and the XUDP packet framing.
//!
//! The wire format mirrors Xray-core's `common/mux`:
//!
//! ```text
//! 2 bytes  metadata length (bytes that follow, excluding this field)
//! 2 bytes  session id
//! 1 byte   session status (1 = new, 2 = keep, 3 = end, 4 = keep-alive)
//! 1 byte   option bits (0x01 = data follows, 0x02 = error)
//! [status == new, or status == keep with a UDP target]:
//!   1 byte   network (1 = TCP, 2 = UDP)
//!   2 bytes  port
//!   1 byte   address type (1 = IPv4, 2 = domain, 3 = IPv6)
//!   n bytes  address
//! [status == new and the peer is a proxy client with a data option and a UDP target]:
//!   8 bytes  XUDP global id (zero when the client has no cone association)
//! [option & 0x01 != 0]:
//!   2 bytes  data length
//!   n bytes  data
//! ```
//!
//! The server side (`serve`) is protocol-agnostic: `core` hands it the byte
//! stream right after the VLESS/VMess/Trojan handshake when the requested
//! target is `v1.mux.cool`. The client side (`MuxClient`) multiplexes
//! sub-streams over one such connection.

use crate::address::{encode_target_vmess_into, parse_target_vmess, read_target_vmess, Target};
use crate::core::Instance;
use crate::protocol::vless::VlessInbound;
use crate::protocol::{Accepted, InboundSession};
use crate::stream::BoxStream;
use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Waker;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, Notify};

/// Address that marks a mux session request.
pub const MUX_ADDRESS: &str = "v1.mux.cool";
/// Port Xray uses when it dials a mux session.
pub const MUX_PORT: u16 = 9527;
/// Port Xray uses for the VLESS "cone" XUDP mode (mux command without a client mux pool).
pub const XUDP_PORT: u16 = 666;

pub const STATUS_NEW: u8 = 0x01;
pub const STATUS_KEEP: u8 = 0x02;
pub const STATUS_END: u8 = 0x03;
pub const STATUS_KEEP_ALIVE: u8 = 0x04;

pub const OPTION_DATA: u8 = 0x01;
pub const OPTION_ERROR: u8 = 0x02;

pub const NETWORK_TCP: u8 = 0x01;
pub const NETWORK_UDP: u8 = 0x02;

const MAX_META_LEN: usize = 512;
const MAX_CHUNK: usize = 8192;

/// True when `target` addresses the mux session endpoint (`v1.mux.cool`,
/// any port). Xray only compares the address, so both 9527 and the XUDP
/// port 666 match.
pub fn is_mux_target(target: &Target) -> bool {
    matches!(&target.address, crate::address::Address::Domain(d) if d.eq_ignore_ascii_case(MUX_ADDRESS))
}

/// Metadata of one mux frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameMeta {
    pub session_id: u16,
    pub status: u8,
    pub option: u8,
    /// Present for `new` frames and for `keep` frames that carry a UDP target.
    pub target: Option<Target>,
    /// Network of the target: `NETWORK_TCP` or `NETWORK_UDP`.
    pub network: Option<u8>,
    /// XUDP global id carried by `new` UDP frames with data.
    pub global_id: Option<[u8; 8]>,
}

fn encode_meta(session_id: u16, status: u8, option: u8, extra: &[u8]) -> Vec<u8> {
    let meta_len = 4 + extra.len();
    let mut out = Vec::with_capacity(2 + meta_len + 2 + 16);
    out.extend_from_slice(&(meta_len as u16).to_be_bytes());
    out.extend_from_slice(&session_id.to_be_bytes());
    out.push(status);
    out.push(option);
    out.extend_from_slice(extra);
    out
}

fn append_data(frame: &mut Vec<u8>, data: &[u8]) {
    frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
    frame.extend_from_slice(data);
}

fn target_extra(network: u8, target: &Target) -> Result<Vec<u8>> {
    let mut extra = vec![network];
    encode_target_vmess_into(target, &mut extra)?;
    Ok(extra)
}

/// Builds a `new` frame for a TCP sub-stream.
pub fn new_tcp_frame(session_id: u16, target: &Target, data: &[u8]) -> Result<Vec<u8>> {
    let option = if data.is_empty() { 0 } else { OPTION_DATA };
    let mut frame = encode_meta(
        session_id,
        STATUS_NEW,
        option,
        &target_extra(NETWORK_TCP, target)?,
    );
    if !data.is_empty() {
        append_data(&mut frame, data);
    }
    Ok(frame)
}

/// Builds a `new` frame for a UDP sub-stream. Xray writes the 8-byte global
/// id field on every user-request UDP `new` frame; an all-zero id means "no
/// cone association", which is what clients without cone mode (and this
/// implementation) send.
pub fn new_udp_frame(session_id: u16, target: &Target, data: &[u8]) -> Result<Vec<u8>> {
    let option = if data.is_empty() { 0 } else { OPTION_DATA };
    let mut extra = target_extra(NETWORK_UDP, target)?;
    extra.extend_from_slice(&[0u8; 8]);
    let mut frame = encode_meta(session_id, STATUS_NEW, option, &extra);
    if !data.is_empty() {
        append_data(&mut frame, data);
    }
    Ok(frame)
}

/// Builds a `keep` frame carrying TCP stream bytes.
pub fn keep_tcp_frame(session_id: u16, data: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        return encode_meta(session_id, STATUS_KEEP, 0, &[]);
    }
    let mut frame = encode_meta(session_id, STATUS_KEEP, OPTION_DATA, &[]);
    append_data(&mut frame, data);
    frame
}

/// Builds a `keep` frame carrying one UDP datagram. Xray repeats the UDP
/// target in the metadata of every datagram frame whose buffer carries a
/// destination, so receivers can route datagrams per frame.
pub fn keep_udp_frame(session_id: u16, target: &Target, data: &[u8]) -> Result<Vec<u8>> {
    if data.is_empty() {
        bail!("mux UDP datagrams must not be empty");
    }
    let mut frame = encode_meta(
        session_id,
        STATUS_KEEP,
        OPTION_DATA,
        &target_extra(NETWORK_UDP, target)?,
    );
    append_data(&mut frame, data);
    Ok(frame)
}

/// Builds an `end` frame.
pub fn end_frame(session_id: u16, option: u8) -> Vec<u8> {
    encode_meta(session_id, STATUS_END, option, &[])
}

/// A keep-alive frame without data.
pub fn keep_alive_frame(session_id: u16) -> Vec<u8> {
    encode_meta(session_id, STATUS_KEEP_ALIVE, 0, &[])
}

fn parse_meta(buf: &[u8]) -> Result<FrameMeta> {
    if buf.len() < 4 {
        bail!("mux frame metadata is shorter than 4 bytes");
    }
    let session_id = u16::from_be_bytes([buf[0], buf[1]]);
    let status = buf[2];
    let option = buf[3];
    let mut target = None;
    let mut network = None;
    let mut global_id = None;
    let has_target =
        status == STATUS_NEW || (status == STATUS_KEEP && buf.len() > 4 && buf[4] == NETWORK_UDP);
    if has_target {
        if buf.len() < 8 {
            bail!("mux {status} frame metadata is too short for a target");
        }
        let net = buf[4];
        if net != NETWORK_TCP && net != NETWORK_UDP {
            bail!("unknown mux target network {net}");
        }
        let (parsed, used) = parse_target_vmess(&buf[5..]).context("parse mux target")?;
        let end = 5 + used;
        if status == STATUS_NEW
            && option & OPTION_DATA != 0
            && net == NETWORK_UDP
            && buf.len() >= end + 8
        {
            let mut id = [0u8; 8];
            id.copy_from_slice(&buf[end..end + 8]);
            global_id = Some(id);
        }
        target = Some(parsed);
        network = Some(net);
    }
    Ok(FrameMeta {
        session_id,
        status,
        option,
        target,
        network,
        global_id,
    })
}

/// Reads one frame (metadata plus the data section when present).
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<(FrameMeta, Vec<u8>)> {
    let meta_len = reader
        .read_u16()
        .await
        .context("read mux metadata length")? as usize;
    if meta_len > MAX_META_LEN {
        bail!("mux metadata length {meta_len} exceeds {MAX_META_LEN}");
    }
    let mut buf = vec![0u8; meta_len];
    reader
        .read_exact(&mut buf)
        .await
        .context("read mux metadata")?;
    let meta = parse_meta(&buf)?;
    let mut data = Vec::new();
    if meta.option & OPTION_DATA != 0 {
        let len = reader
            .read_u16()
            .await
            .context("read mux frame data length")? as usize;
        if len > 0 {
            data.resize(len, 0);
            reader
                .read_exact(&mut data)
                .await
                .context("read mux frame data")?;
        }
    }
    Ok((meta, data))
}

// ---------------------------------------------------------------------------
// Client side

struct MuxShared {
    sessions: Mutex<HashMap<u16, mpsc::Sender<Vec<u8>>>>,
    waiters: Mutex<Vec<Waker>>,
    next_id: AtomicU16,
    active: AtomicUsize,
    closed: AtomicBool,
    stop: Notify,
}

impl MuxShared {
    fn register_waker(&self, waker: &Waker) {
        let mut waiters = self.waiters.lock().unwrap();
        if !waiters.iter().any(|w| w.will_wake(waker)) {
            waiters.push(waker.clone());
        }
    }

    fn wake_waiters(&self) {
        let waiters = std::mem::take(&mut *self.waiters.lock().unwrap());
        for waker in waiters {
            waker.wake();
        }
    }
}

/// One multiplexed connection to `v1.mux.cool` on a remote proxy server.
pub struct MuxClient {
    shared: Arc<MuxShared>,
    tx: mpsc::Sender<Vec<u8>>,
}

impl MuxClient {
    /// Takes a connected, already handshaken proxy stream whose target was
    /// `v1.mux.cool` and starts the framing pumps.
    pub fn new(stream: BoxStream) -> Arc<Self> {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(128);
        let shared = Arc::new(MuxShared {
            sessions: Mutex::new(HashMap::new()),
            waiters: Mutex::new(Vec::new()),
            next_id: AtomicU16::new(1),
            active: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
            stop: Notify::new(),
        });

        let writer_shared = shared.clone();
        tokio::spawn(async move {
            loop {
                let frame = tokio::select! {
                    biased;
                    _ = writer_shared.stop.notified() => break,
                    frame = rx.recv() => match frame {
                        Some(frame) => frame,
                        None => break,
                    },
                };
                writer_shared.wake_waiters();
                if writer.write_all(&frame).await.is_err() {
                    break;
                }
                while let Ok(next) = rx.try_recv() {
                    if writer.write_all(&next).await.is_err() {
                        return;
                    }
                }
                writer_shared.wake_waiters();
                if writer.flush().await.is_err() {
                    break;
                }
            }
            let _ = writer.shutdown().await;
            writer_shared.closed.store(true, Ordering::SeqCst);
            writer_shared.sessions.lock().unwrap().clear();
            writer_shared.wake_waiters();
            writer_shared.stop.notify_waiters();
        });

        let reader_shared = shared.clone();
        let end_tx = tx.clone();
        tokio::spawn(async move {
            loop {
                let (meta, data) = match read_frame(&mut reader).await {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::debug!("mux client session ended: {e:#}");
                        break;
                    }
                };
                tracing::trace!(
                    mux_session = meta.session_id,
                    status = meta.status,
                    option = meta.option,
                    len = data.len(),
                    "mux client received frame"
                );
                match meta.status {
                    STATUS_KEEP | STATUS_KEEP_ALIVE | STATUS_NEW => {
                        if meta.option & OPTION_DATA == 0 {
                            continue;
                        }
                        let sender = reader_shared
                            .sessions
                            .lock()
                            .unwrap()
                            .get(&meta.session_id)
                            .cloned();
                        match sender {
                            Some(sender) => match sender.try_send(data) {
                                Ok(()) => {}
                                Err(TrySendError::Full(_)) => {
                                    // The application stopped reading this
                                    // sub-stream; drop it instead of stalling
                                    // every other session on the mux connection.
                                    tracing::debug!(
                                        "mux session {} is not being read; closing it",
                                        meta.session_id
                                    );
                                    reader_shared
                                        .sessions
                                        .lock()
                                        .unwrap()
                                        .remove(&meta.session_id);
                                    let _ = end_tx.try_send(end_frame(meta.session_id, 0));
                                }
                                Err(TrySendError::Closed(_)) => {
                                    tracing::debug!(
                                        "mux session {} receiver gone",
                                        meta.session_id
                                    );
                                    reader_shared
                                        .sessions
                                        .lock()
                                        .unwrap()
                                        .remove(&meta.session_id);
                                }
                            },
                            None => {
                                // Xray clients answer data for an unknown session with an End frame.
                                if meta.status == STATUS_KEEP {
                                    let _ = end_tx.try_send(end_frame(meta.session_id, 0));
                                }
                            }
                        }
                    }
                    STATUS_END => {
                        reader_shared
                            .sessions
                            .lock()
                            .unwrap()
                            .remove(&meta.session_id);
                    }
                    other => {
                        tracing::debug!("mux client received unknown frame status {other}");
                        break;
                    }
                }
            }
            reader_shared.closed.store(true, Ordering::SeqCst);
            reader_shared.sessions.lock().unwrap().clear();
            reader_shared.wake_waiters();
            reader_shared.stop.notify_waiters();
        });

        Arc::new(Self { shared, tx })
    }

    pub fn is_usable(&self) -> bool {
        !self.shared.closed.load(Ordering::SeqCst)
    }

    pub fn active_sessions(&self) -> usize {
        self.shared.active.load(Ordering::SeqCst)
    }

    /// True when a new sub-stream may be opened on this connection.
    pub fn has_capacity(&self, max_concurrency: usize) -> bool {
        self.is_usable() && (max_concurrency == 0 || self.active_sessions() < max_concurrency)
    }

    /// Opens a TCP sub-stream to `target`.
    pub async fn open_stream(&self, target: &Target) -> Result<BoxStream> {
        self.open(target, false).await
    }

    /// Opens a UDP sub-stream bound to `target`. Writes carry whole datagrams.
    pub async fn open_udp(&self, target: &Target) -> Result<BoxStream> {
        self.open(target, true).await
    }

    async fn open(&self, target: &Target, udp: bool) -> Result<BoxStream> {
        if !self.is_usable() {
            bail!("mux session is closed");
        }
        let id = self.shared.next_id.fetch_add(1, Ordering::SeqCst);
        if id == 0 {
            bail!("mux session id space exhausted");
        }
        let (data_tx, data_rx) = mpsc::channel::<Vec<u8>>(64);
        self.shared.sessions.lock().unwrap().insert(id, data_tx);
        let frame = if udp {
            new_udp_frame(id, target, &[])?
        } else {
            new_tcp_frame(id, target, &[])?
        };
        if self.tx.send(frame).await.is_err() {
            self.shared.sessions.lock().unwrap().remove(&id);
            bail!("mux session is closed");
        }
        self.shared.active.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(MuxStream {
            id,
            shared: self.shared.clone(),
            tx: self.tx.clone(),
            rx: data_rx,
            read_buf: Vec::new(),
            read_pos: 0,
            pending: None,
            pending_consumed: 0,
            target: target.clone(),
            udp,
            eof: false,
            shutdown_sent: false,
        }))
    }
}

/// A multiplexed sub-stream. Reads return chunks of the framed payload;
/// writes are chunked to 8 KiB and framed as `keep` frames.
struct MuxStream {
    id: u16,
    shared: Arc<MuxShared>,
    tx: mpsc::Sender<Vec<u8>>,
    rx: mpsc::Receiver<Vec<u8>>,
    read_buf: Vec<u8>,
    read_pos: usize,
    /// An encoded frame waiting for room in the shared writer queue.
    pending: Option<Vec<u8>>,
    /// Caller bytes accounted for by `pending` (0 for control frames).
    pending_consumed: usize,
    target: Target,
    udp: bool,
    eof: bool,
    shutdown_sent: bool,
}

impl MuxStream {
    fn poll_flush_pending(&mut self, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<usize>> {
        let Some(frame) = self.pending.take() else {
            return Poll::Ready(Ok(0));
        };
        match self.tx.try_send(frame) {
            Ok(()) => Poll::Ready(Ok(std::mem::take(&mut self.pending_consumed))),
            Err(TrySendError::Full(frame)) => {
                self.pending = Some(frame);
                self.shared.register_waker(cx.waker());
                // Retry once after registering so a drain that raced with the
                // first attempt is never missed.
                let Some(frame) = self.pending.take() else {
                    return Poll::Ready(Ok(0));
                };
                match self.tx.try_send(frame) {
                    Ok(()) => Poll::Ready(Ok(std::mem::take(&mut self.pending_consumed))),
                    Err(TrySendError::Full(frame)) => {
                        self.pending = Some(frame);
                        Poll::Pending
                    }
                    Err(TrySendError::Closed(_)) => Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "mux session closed",
                    ))),
                }
            }
            Err(TrySendError::Closed(_)) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "mux session closed",
            ))),
        }
    }
}

impl Drop for MuxStream {
    fn drop(&mut self) {
        self.shared.sessions.lock().unwrap().remove(&self.id);
        self.shared.active.fetch_sub(1, Ordering::SeqCst);
        if !self.shutdown_sent && !self.shared.closed.load(Ordering::SeqCst) {
            let _ = self.tx.try_send(end_frame(self.id, 0));
        }
    }
}

impl AsyncRead for MuxStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.read_pos < this.read_buf.len() {
                let n = std::cmp::min(buf.remaining(), this.read_buf.len() - this.read_pos);
                buf.put_slice(&this.read_buf[this.read_pos..this.read_pos + n]);
                this.read_pos += n;
                if this.read_pos == this.read_buf.len() {
                    this.read_buf.clear();
                    this.read_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            match this.rx.poll_recv(cx) {
                Poll::Ready(Some(chunk)) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    this.read_buf = chunk;
                    this.read_pos = 0;
                }
                Poll::Ready(None) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if this.shutdown_sent {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "mux stream is closed",
            )));
        }
        if this.pending.is_some() {
            return this.poll_flush_pending(cx);
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = std::cmp::min(buf.len(), MAX_CHUNK);
        let frame = if this.udp {
            match keep_udp_frame(this.id, &this.target, &buf[..take]) {
                Ok(frame) => frame,
                Err(e) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        e.to_string(),
                    )))
                }
            }
        } else {
            keep_tcp_frame(this.id, &buf[..take])
        };
        match this.tx.try_send(frame) {
            Ok(()) => Poll::Ready(Ok(take)),
            Err(TrySendError::Full(frame)) => {
                this.pending = Some(frame);
                this.pending_consumed = take;
                this.shared.register_waker(cx.waker());
                match this.poll_flush_pending(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                    Poll::Ready(Ok(consumed)) => Poll::Ready(Ok(consumed)),
                }
            }
            Err(TrySendError::Closed(_)) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "mux session closed",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.pending.is_none() {
            return Poll::Ready(Ok(()));
        }
        match this.poll_flush_pending(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(_)) => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.pending.is_some() {
                match this.poll_flush_pending(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(_)) => return Poll::Ready(Ok(())),
                    Poll::Ready(Ok(_)) => {}
                }
            }
            if !this.shutdown_sent {
                this.shutdown_sent = true;
                // Keep the session registered: the peer may still send
                // response data until it answers with its own End frame.
                this.pending = Some(end_frame(this.id, 0));
                this.pending_consumed = 0;
                continue;
            }
            return Poll::Ready(Ok(()));
        }
    }
}

// ---------------------------------------------------------------------------
// Server side

struct SessionEntry {
    data_tx: Option<mpsc::Sender<Vec<u8>>>,
    tasks: Vec<tokio::task::AbortHandle>,
}

impl SessionEntry {
    fn abort(&mut self) {
        self.data_tx = None;
        for task in self.tasks.drain(..) {
            task.abort();
        }
    }
}

/// Runs a Mux.Cool server on `stream`. `stream` must already be at the mux
/// framing layer (protocol handshake and response header done).
pub async fn serve(
    stream: BoxStream,
    engine: Arc<Instance>,
    inbound_tag: String,
    email: Option<String>,
    peer: Option<SocketAddr>,
) -> Result<()> {
    let (mut reader, writer) = tokio::io::split(stream);
    let (frame_tx, mut frame_rx) = mpsc::channel::<Vec<u8>>(512);
    let writer_task = tokio::spawn(async move {
        let mut writer = writer;
        while let Some(frame) = frame_rx.recv().await {
            writer.write_all(&frame).await.context("write mux frame")?;
            while let Ok(next) = frame_rx.try_recv() {
                writer.write_all(&next).await.context("write mux frame")?;
            }
            writer.flush().await.context("flush mux frames")?;
        }
        let _ = writer.shutdown().await;
        Ok::<(), anyhow::Error>(())
    });

    let sessions: Arc<Mutex<HashMap<u16, SessionEntry>>> = Arc::new(Mutex::new(HashMap::new()));
    let result: Result<()> = async {
        loop {
            let (meta, data) = read_frame(&mut reader).await?;
            match meta.status {
                STATUS_NEW => {
                    let Some(target) = meta.target.clone() else {
                        bail!("mux new frame without a target");
                    };
                    let network = meta.network.unwrap_or(NETWORK_TCP);
                    let id = meta.session_id;
                    // A duplicate id replaces the old session, like Xray's session map.
                    if let Some(mut old) = sessions.lock().unwrap().remove(&id) {
                        old.abort();
                    }
                    let (data_tx, data_rx) = mpsc::channel::<Vec<u8>>(64);
                    if network == NETWORK_UDP {
                        let out_tag = engine
                            .select_outbound_async(
                                &target,
                                &inbound_tag,
                                &crate::router::RouteContext {
                                source: peer,
                                protocol: None,
                                user: email.clone(),
                                local: None,
                                attrs: None,
                            },
                            )
                            .await;
                        engine.log_accept(
                            peer,
                            "udp",
                            &target,
                            &inbound_tag,
                            &out_tag,
                            email.as_deref(),
                        );
                        let reporter =
                            engine.traffic_reporter(&inbound_tag, &out_tag, email.clone());
                        let engine2 = engine.clone();
                        let frames = frame_tx.clone();
                        let sessions2 = sessions.clone();
                        let target2 = target.clone();
                        let handle = tokio::spawn(async move {
                            match engine2.dial_udp(&out_tag, &target2).await {
                                Ok(tunnel) => {
                                    let sink = crate::core::UdpResponseSink::Mux {
                                        tx: frames.clone(),
                                        session_id: id,
                                    };
                                    if let Err(e) = crate::core::run_udp_flow(
                                        tunnel,
                                        target2.clone(),
                                        data_rx,
                                        sink,
                                        reporter,
                                    )
                                    .await
                                    {
                                        tracing::debug!(mux_session = id, target = %target2, error = %format!("{e:#}"), "mux UDP flow ended");
                                    }
                                }
                                Err(e) => {
                                    tracing::debug!(mux_session = id, target = %target2, error = %format!("{e:#}"), "mux UDP flow dial failed");
                                    let _ = frames.send(end_frame(id, OPTION_ERROR)).await;
                                }
                            }
                            let _ = frames.send(end_frame(id, 0)).await;
                            sessions2.lock().unwrap().remove(&id);
                        });
                        sessions.lock().unwrap().insert(
                            id,
                            SessionEntry {
                                data_tx: Some(data_tx.clone()),
                                tasks: vec![handle.abort_handle()],
                            },
                        );
                    } else {
                        let out_tag = engine
                            .select_outbound_async(
                                &target,
                                &inbound_tag,
                                &crate::router::RouteContext {
                                source: peer,
                                protocol: None,
                                user: email.clone(),
                                local: None,
                                attrs: None,
                            },
                            )
                            .await;
                        engine.log_accept(
                            peer,
                            "tcp",
                            &target,
                            &inbound_tag,
                            &out_tag,
                            email.as_deref(),
                        );
                        let reporter =
                            engine.traffic_reporter(&inbound_tag, &out_tag, email.clone());
                        let engine2 = engine.clone();
                        let frames = frame_tx.clone();
                        let sessions2 = sessions.clone();
                        let target2 = target.clone();
                        let handle = tokio::spawn(async move {
                            let mut data_rx = data_rx;
                            tracing::debug!(mux_session = id, target = %target2, "mux TCP sub-stream task started");
                            let outbound = match engine2.dial(&out_tag, &target2).await {
                                Ok(s) => s,
                                Err(e) => {
                                    tracing::debug!(mux_session = id, target = %target2, error = %format!("{e:#}"), "mux TCP sub-stream dial failed");
                                    let _ = frames.send(end_frame(id, OPTION_ERROR)).await;
                                    sessions2.lock().unwrap().remove(&id);
                                    return;
                                }
                            };
                            let (mut out_read, mut out_write) = tokio::io::split(outbound);
                            let mut send = Box::pin(async {
                                while let Some(chunk) = data_rx.recv().await {
                                    if out_write.write_all(&chunk).await.is_err() {
                                        return true;
                                    }
                                    if let Some(r) = &reporter {
                                        r.uplink(chunk.len() as u64);
                                    }
                                }
                                let _ = out_write.shutdown().await;
                                false
                            });
                            let mut receive = Box::pin(async {
                                let mut buf = vec![0u8; MAX_CHUNK];
                                loop {
                                    match out_read.read(&mut buf).await {
                                        Ok(0) => {
                                            tracing::debug!(mux_session = id, "mux TCP sub-stream target EOF");
                                            let _ = frames.send(end_frame(id, 0)).await;
                                            return false;
                                        }
                                        Ok(n) => {
                                            if frames.send(keep_tcp_frame(id, &buf[..n])).await.is_err() {
                                                return false;
                                            }
                                            if let Some(r) = &reporter {
                                                r.downlink(n as u64);
                                            }
                                        }
                                        Err(_) => {
                                            tracing::debug!(mux_session = id, "mux TCP sub-stream target read error");
                                            let _ = frames.send(end_frame(id, OPTION_ERROR)).await;
                                            return false;
                                        }
                                    }
                                }
                            });
                            // Half-close aware: when the peer stops sending,
                            // shut down the target write side but keep
                            // relaying the response until the target closes.
                            let mut send_done = false;
                            let mut recv_done = false;
                            while !recv_done {
                                tokio::select! {
                                    failed = &mut send, if !send_done => {
                                        send_done = true;
                                        if failed {
                                            let _ = frames.send(end_frame(id, OPTION_ERROR)).await;
                                            break;
                                        }
                                    }
                                    _ = &mut receive, if !recv_done => {
                                        recv_done = true;
                                    }
                                }
                            }
                            sessions2.lock().unwrap().remove(&id);
                            tracing::debug!(mux_session = id, "mux TCP sub-stream task finished");
                        });
                        sessions.lock().unwrap().insert(
                            id,
                            SessionEntry {
                                data_tx: Some(data_tx.clone()),
                                tasks: vec![handle.abort_handle()],
                            },
                        );
                    }
                    if !data.is_empty() {
                        let _ = data_tx.send(data).await;
                    }
                }
                STATUS_KEEP => {
                    if meta.option & OPTION_DATA == 0 {
                        continue;
                    }
                    let sender = sessions
                        .lock()
                        .unwrap()
                        .get(&meta.session_id)
                        .and_then(|entry| entry.data_tx.clone());
                    match sender {
                        Some(sender) => match sender.try_send(data) {
                            Ok(()) => {}
                            Err(TrySendError::Full(_)) => {
                                // Never apply backpressure for one slow
                                // sub-stream to the whole mux connection.
                                tracing::debug!(
                                    "mux session {} is not draining; closing it",
                                    meta.session_id
                                );
                                if let Some(mut entry) =
                                    sessions.lock().unwrap().remove(&meta.session_id)
                                {
                                    entry.abort();
                                }
                                let _ = frame_tx.try_send(end_frame(meta.session_id, 0));
                            }
                            Err(TrySendError::Closed(_)) => {
                                tracing::debug!("mux session {} is closed", meta.session_id);
                                sessions.lock().unwrap().remove(&meta.session_id);
                            }
                        },
                        None => {
                            // Unknown session: tell the peer to stop, like Xray does.
                            let _ = frame_tx
                                .send(end_frame(meta.session_id, 0))
                                .await;
                        }
                    }
                }
                STATUS_END => {
                    // The peer will not send more data on this session. Drop
                    // its queue so the sub-stream shuts down the target write
                    // side, while the response direction keeps running until
                    // the target closes.
                    let _ = sessions.lock().unwrap().remove(&meta.session_id);
                }
                STATUS_KEEP_ALIVE => {}
                other => {
                    tracing::debug!("mux server received unknown frame status {other}");
                    break;
                }
            }
        }
        Ok(())
    }
    .await;

    for (_, mut entry) in sessions.lock().unwrap().drain() {
        entry.abort();
    }
    drop(frame_tx);
    let _ = writer_task.await;
    result
}

// ---------------------------------------------------------------------------
// VLESS request handling for mux

/// Reads the VLESS request header on behalf of `core` and authenticates the
/// user against the inbound's live user table (config users plus users added
/// through `UserStore`). Commands 1 and 2 get the same flow checks as
/// `VlessInbound::accept`; command `3` (mux) is served here because `vless.rs`
/// only produces stream sessions.
pub async fn accept_vless(mut stream: BoxStream, inbound: &VlessInbound) -> Result<Accepted> {
    let version = stream.read_u8().await?;
    if version != crate::protocol::vless::VLESS_VERSION {
        bail!("unsupported VLESS version {version}");
    }
    let mut id = [0u8; 16];
    stream.read_exact(&mut id).await?;

    let addons_len = stream.read_u8().await? as usize;
    let mut flow = String::new();
    if addons_len > 0 {
        let mut addons = vec![0u8; addons_len];
        stream.read_exact(&mut addons).await?;
        flow = crate::protocol::vless::parse_addons_flow(&addons)?;
    }

    let (configured, email) = inbound.account_for(&id)?;
    if flow != configured {
        if flow.is_empty() {
            bail!("VLESS account requires flow \"{configured}\" but the client sent no flow");
        }
        bail!("VLESS flow \"{flow}\" does not match the configured flow \"{configured}\"");
    }
    let flow = crate::transport::vision::normalize_flow(&flow)?;

    let command = stream.read_u8().await?;
    let (target, session) = match command {
        1 => {
            let target = read_target_vmess(&mut stream).await?;
            let session = if flow.is_empty() {
                InboundSession::Vless
            } else {
                InboundSession::VlessVision { user_id: id }
            };
            (target, session)
        }
        2 => {
            if !flow.is_empty() {
                bail!("VLESS flow \"{flow}\" does not support UDP");
            }
            let target = read_target_vmess(&mut stream).await?;
            (target, InboundSession::VlessUdp)
        }
        3 => {
            if !flow.is_empty() {
                bail!("VLESS flow \"{flow}\" cannot be combined with mux");
            }
            // Xray's VLESS `mux` command (3) carries no address at all: both
            // ends know the target is v1.mux.cool (see `proxy/vless/encoding`).
            let target = Target::new(crate::address::Address::Domain(MUX_ADDRESS.to_owned()), 0);
            (target, InboundSession::Vless)
        }
        other => {
            bail!("unsupported VLESS command {other} (only TCP, UDP and Mux are implemented)")
        }
    };
    Ok(Accepted {
        target,
        stream,
        session,
        early_data: Vec::new(),
        email: if email.is_empty() { None } else { Some(email) },
    })
}

/// Writes a VLESS `mux` request (command 3, no target address) and returns a
/// stream that strips the VLESS response header on first read.
pub async fn connect_vless_mux(mut stream: BoxStream, id: [u8; 16]) -> Result<BoxStream> {
    let mut head = Vec::with_capacity(18);
    head.push(crate::protocol::vless::VLESS_VERSION);
    head.extend_from_slice(&id);
    head.push(0); // addons length
    head.push(3); // mux command
    stream.write_all(&head).await?;
    stream.flush().await?;
    Ok(Box::new(VlessMuxResponseStream {
        inner: stream,
        stage: VlessResponseStage::Version,
        addons_left: 0,
    }))
}

enum VlessResponseStage {
    Version,
    AddonsLen,
    Addons,
    Done,
}

/// Strips `[version][addons_len][addons...]` from the head of a VLESS
/// response stream. Mirrors `vless.rs`'s lazy response handling, which is
/// private to that module.
struct VlessMuxResponseStream {
    inner: BoxStream,
    stage: VlessResponseStage,
    addons_left: usize,
}

impl AsyncRead for VlessMuxResponseStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            match this.stage {
                VlessResponseStage::Done => {
                    return Pin::new(&mut this.inner).poll_read(cx, buf);
                }
                VlessResponseStage::Version => {
                    let mut b = [0u8; 1];
                    let mut rb = ReadBuf::new(&mut b);
                    std::task::ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                    if rb.filled().is_empty() {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "missing VLESS response version",
                        )));
                    }
                    if b[0] != crate::protocol::vless::VLESS_VERSION {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("unsupported VLESS response version {}", b[0]),
                        )));
                    }
                    this.stage = VlessResponseStage::AddonsLen;
                }
                VlessResponseStage::AddonsLen => {
                    let mut b = [0u8; 1];
                    let mut rb = ReadBuf::new(&mut b);
                    std::task::ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                    if rb.filled().is_empty() {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "missing VLESS response addons length",
                        )));
                    }
                    this.addons_left = b[0] as usize;
                    this.stage = if this.addons_left == 0 {
                        VlessResponseStage::Done
                    } else {
                        VlessResponseStage::Addons
                    };
                }
                VlessResponseStage::Addons => {
                    let want = std::cmp::min(this.addons_left, 64);
                    let mut b = [0u8; 64];
                    let mut rb = ReadBuf::new(&mut b[..want]);
                    std::task::ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                    let n = rb.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "truncated VLESS response addons",
                        )));
                    }
                    this.addons_left -= n;
                    if this.addons_left == 0 {
                        this.stage = VlessResponseStage::Done;
                    }
                }
            }
        }
    }
}

impl AsyncWrite for VlessMuxResponseStream {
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

// ---------------------------------------------------------------------------
// UDP helpers over a mux sub-stream

/// Writes one datagram to a datagram-oriented sub-stream (a mux UDP
/// sub-stream or a VMess UDP command stream). Each write is one datagram.
pub async fn write_udp_packet<W: AsyncWrite + Unpin>(
    writer: &mut W,
    _target: &Target,
    payload: &[u8],
) -> Result<()> {
    if payload.is_empty() {
        return Ok(());
    }
    writer.write_all(payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads one datagram from a datagram-oriented sub-stream.
pub async fn read_udp_packet<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; 65535];
    let n = reader.read(&mut buf).await.context("read UDP datagram")?;
    if n == 0 {
        bail!("UDP datagram stream closed");
    }
    buf.truncate(n);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::Address;

    fn tcp_target() -> Target {
        Target::new(
            Address::Ip(std::net::IpAddr::V4("1.2.3.4".parse().unwrap())),
            80,
        )
    }

    fn domain_target() -> Target {
        Target::from_host_port("example.com", 443)
    }

    #[test]
    fn new_tcp_frame_matches_xray_layout() {
        let frame = new_tcp_frame(1, &tcp_target(), b"").unwrap();
        assert_eq!(
            frame,
            vec![
                0,
                12, // metadata length: 4 header bytes + network + port + type + 4-byte IPv4
                0, 1, // session id
                1, 0, // new, no data
                1, // network TCP
                0, 80, // port
                1, 1, 2, 3, 4, // IPv4 target
            ]
        );
    }

    #[test]
    fn new_udp_frame_carries_zero_global_id() {
        let frame = new_udp_frame(7, &domain_target(), b"").unwrap();
        // metadata = 4 + (1 network + 2 port + 1 type + 1 domain length + 11
        // domain + 8 global id) = 28 bytes.
        let mut expected = vec![0, 28, 0, 7, 1, 0, 2, 1, 187, 2, 11];
        expected.extend_from_slice(b"example.com");
        expected.extend_from_slice(&[0u8; 8]);
        assert_eq!(frame, expected);
    }

    #[test]
    fn keep_tcp_frame_layout() {
        let frame = keep_tcp_frame(3, b"hello");
        assert_eq!(
            frame,
            vec![0, 4, 0, 3, 2, 1, 0, 5, b'h', b'e', b'l', b'l', b'o']
        );
        let empty = keep_tcp_frame(3, b"");
        assert_eq!(empty, vec![0, 4, 0, 3, 2, 0]);
        assert_eq!(end_frame(3, 0), vec![0, 4, 0, 3, 3, 0]);
        assert_eq!(end_frame(3, OPTION_ERROR), vec![0, 4, 0, 3, 3, 2]);
    }

    #[test]
    fn keep_udp_frame_repeats_target() {
        let frame = keep_udp_frame(2, &tcp_target(), b"x").unwrap();
        assert_eq!(
            frame,
            vec![
                0, 12, // metadata length
                0, 2, 2, 1, // session, keep, data option
                2, 0, 80, 1, 1, 2, 3, 4, // UDP network + port + IPv4
                0, 1, b'x',
            ]
        );
    }

    #[tokio::test]
    async fn frames_roundtrip_through_read_frame() {
        let mut wire = Vec::new();
        wire.extend_from_slice(&new_tcp_frame(1, &tcp_target(), b"first").unwrap());
        wire.extend_from_slice(&keep_tcp_frame(1, b"more"));
        wire.extend_from_slice(&keep_udp_frame(2, &domain_target(), b"dgram").unwrap());
        wire.extend_from_slice(&end_frame(1, 0));
        let mut cursor: &[u8] = &wire;

        let (meta, data) = read_frame(&mut cursor).await.unwrap();
        assert_eq!(meta.session_id, 1);
        assert_eq!(meta.status, STATUS_NEW);
        assert_eq!(meta.network, Some(NETWORK_TCP));
        assert_eq!(meta.target, Some(tcp_target()));
        assert_eq!(data, b"first");

        let (meta, data) = read_frame(&mut cursor).await.unwrap();
        assert_eq!(meta.session_id, 1);
        assert_eq!(meta.status, STATUS_KEEP);
        assert_eq!(meta.target, None);
        assert_eq!(data, b"more");

        let (meta, data) = read_frame(&mut cursor).await.unwrap();
        assert_eq!(meta.session_id, 2);
        assert_eq!(meta.status, STATUS_KEEP);
        assert_eq!(meta.network, Some(NETWORK_UDP));
        assert_eq!(meta.target, Some(domain_target()));
        assert_eq!(data, b"dgram");

        let (meta, data) = read_frame(&mut cursor).await.unwrap();
        assert_eq!(meta.session_id, 1);
        assert_eq!(meta.status, STATUS_END);
        assert!(data.is_empty());
    }

    #[tokio::test]
    async fn new_udp_with_data_exposes_global_id() {
        let mut extra = target_extra(NETWORK_UDP, &tcp_target()).unwrap();
        extra.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let mut wire = encode_meta(9, STATUS_NEW, OPTION_DATA, &extra);
        append_data(&mut wire, b"pkt");
        let mut cursor: &[u8] = &wire;
        let (meta, data) = read_frame(&mut cursor).await.unwrap();
        assert_eq!(meta.network, Some(NETWORK_UDP));
        assert_eq!(meta.global_id, Some([1, 2, 3, 4, 5, 6, 7, 8]));
        assert_eq!(data, b"pkt");
    }

    #[tokio::test]
    async fn read_frame_rejects_oversize_metadata() {
        let wire = [0x02, 0x01, 0, 0];
        let mut cursor: &[u8] = &wire;
        let err = read_frame(&mut cursor).await.unwrap_err();
        assert!(err.to_string().contains("exceeds"));
    }
}
