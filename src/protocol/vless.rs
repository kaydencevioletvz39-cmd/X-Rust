use crate::address::{read_target_vmess, write_target_vmess};
use crate::protocol::{Accepted, InboundSession};
use crate::stream::BoxStream;
use anyhow::{bail, Context, Result};
use std::collections::HashSet;
use std::pin::Pin;
use std::task::{ready, Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use uuid::Uuid;

pub const VLESS_VERSION: u8 = 0;

pub fn parse_uuid(s: &str) -> Result<[u8; 16]> {
    Uuid::parse_str(s)
        .with_context(|| format!("invalid UUID: {s}"))
        .map(|u| *u.as_bytes())
}

pub struct VlessInbound {
    users: HashSet<[u8; 16]>,
}

impl VlessInbound {
    pub fn new(users: impl IntoIterator<Item = [u8; 16]>) -> Self {
        Self {
            users: users.into_iter().collect(),
        }
    }

    pub async fn accept(&self, mut stream: BoxStream) -> Result<Accepted> {
        let version = stream.read_u8().await?;
        if version != VLESS_VERSION {
            bail!("unsupported VLESS version {version}");
        }
        let mut id = [0u8; 16];
        stream.read_exact(&mut id).await?;
        if !self.users.is_empty() && !self.users.contains(&id) {
            bail!("unknown VLESS user");
        }

        let addons_len = stream.read_u8().await? as usize;
        if addons_len > 0 {
            let mut addons = vec![0u8; addons_len];
            stream.read_exact(&mut addons).await?;
            // Addons is protobuf: field 1 (flow) is a length-delimited string.
            if addons.first() == Some(&0x0a) && addons.len() >= 2 {
                let n = addons[1] as usize;
                if addons.len() >= 2 + n && n > 0 {
                    let flow = String::from_utf8_lossy(&addons[2..2 + n]);
                    bail!("VLESS flow \"{flow}\" is not supported by this build");
                }
            }
        }

        let command = stream.read_u8().await?;
        if command != 1 && command != 2 {
            bail!("unsupported VLESS command {command} (only TCP and UDP are implemented)");
        }
        let target = read_target_vmess(&mut stream).await?;
        let session = if command == 2 {
            InboundSession::VlessUdp
        } else {
            InboundSession::Vless
        };
        Ok(Accepted {
            target,
            stream,
            session,
            early_data: Vec::new(),
        })
    }
}

pub async fn send_response<W: tokio::io::AsyncWrite + Unpin>(w: &mut W) -> Result<()> {
    w.write_all(&[VLESS_VERSION, 0]).await?;
    w.flush().await?;
    Ok(())
}

pub async fn connect(
    stream: BoxStream,
    id: [u8; 16],
    target: &crate::address::Target,
) -> Result<BoxStream> {
    connect_command(stream, id, 1, target).await
}

/// Opens a VLESS UDP-over-stream tunnel to the fixed destination `target`.
/// The returned stream carries 2-byte big-endian length-prefixed datagrams.
pub async fn connect_udp(
    stream: BoxStream,
    id: [u8; 16],
    target: &crate::address::Target,
) -> Result<BoxStream> {
    connect_command(stream, id, 2, target).await
}

async fn connect_command(
    mut stream: BoxStream,
    id: [u8; 16],
    command: u8,
    target: &crate::address::Target,
) -> Result<BoxStream> {
    let mut head = Vec::with_capacity(48);
    head.push(VLESS_VERSION);
    head.extend_from_slice(&id);
    head.push(0); // addons length
    head.push(command);
    stream.write_all(&head).await?;
    write_target_vmess(&mut stream, target).await?;
    stream.flush().await?;
    // Xray sends the VLESS response header lazily, together with the first
    // target payload. Do not block here or the client's own request payload is
    // never sent and both sides deadlock. Strip the header on first read.
    Ok(Box::new(VlessResponseStream {
        inner: stream,
        stage: VlessHeaderStage::Version,
    }))
}

pub async fn read_udp_packet<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>> {
    loop {
        let n = reader.read_u16().await.context("read VLESS UDP length")? as usize;
        let mut packet = vec![0u8; n];
        reader
            .read_exact(&mut packet)
            .await
            .context("read VLESS UDP payload")?;
        if !packet.is_empty() {
            return Ok(packet);
        }
    }
}

pub async fn write_udp_packet<W: AsyncWrite + Unpin>(writer: &mut W, packet: &[u8]) -> Result<()> {
    if packet.is_empty() {
        return Ok(());
    }
    let len = u16::try_from(packet.len()).context("VLESS UDP datagram exceeds 65535 bytes")?;
    let mut frame = Vec::with_capacity(2 + packet.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(packet);
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

#[derive(Clone, Copy)]
enum VlessHeaderStage {
    Version,
    AddonsLen,
    Addons { total: u8, read: u8 },
    Done,
}

struct VlessResponseStream {
    inner: BoxStream,
    stage: VlessHeaderStage,
}

impl AsyncRead for VlessResponseStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            match self.stage {
                VlessHeaderStage::Done => {
                    return Pin::new(&mut self.inner).poll_read(cx, buf);
                }
                VlessHeaderStage::Version => {
                    let mut b = [0u8; 1];
                    let mut rb = ReadBuf::new(&mut b);
                    ready!(Pin::new(&mut self.inner).poll_read(cx, &mut rb))?;
                    if rb.filled().is_empty() {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "missing VLESS response version",
                        )));
                    }
                    if b[0] != VLESS_VERSION {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("unsupported VLESS response version {}", b[0]),
                        )));
                    }
                    self.stage = VlessHeaderStage::AddonsLen;
                }
                VlessHeaderStage::AddonsLen => {
                    let mut b = [0u8; 1];
                    let mut rb = ReadBuf::new(&mut b);
                    ready!(Pin::new(&mut self.inner).poll_read(cx, &mut rb))?;
                    if rb.filled().is_empty() {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "missing VLESS response addons length",
                        )));
                    }
                    self.stage = if b[0] == 0 {
                        VlessHeaderStage::Done
                    } else {
                        VlessHeaderStage::Addons {
                            total: b[0],
                            read: 0,
                        }
                    };
                }
                VlessHeaderStage::Addons { total, read } => {
                    let mut b = [0u8; 1];
                    let mut rb = ReadBuf::new(&mut b);
                    ready!(Pin::new(&mut self.inner).poll_read(cx, &mut rb))?;
                    if rb.filled().is_empty() {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "truncated VLESS response addons",
                        )));
                    }
                    let next = read + 1;
                    self.stage = if next >= total {
                        VlessHeaderStage::Done
                    } else {
                        VlessHeaderStage::Addons { total, read: next }
                    };
                }
            }
        }
    }
}

impl AsyncWrite for VlessResponseStream {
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
