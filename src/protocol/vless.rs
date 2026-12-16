use crate::address::{read_target_vmess, write_target_vmess};
use crate::protocol::users::{DynamicUser, UserStore};
use crate::protocol::{Accepted, InboundSession};
use crate::stream::BoxStream;
use crate::transport::vision::{normalize_flow, VisionStream, FLOW_VISION};
use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::task::{ready, Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use uuid::Uuid;

pub const VLESS_VERSION: u8 = 0;

pub fn parse_uuid(s: &str) -> Result<[u8; 16]> {
    Uuid::parse_str(s)
        .with_context(|| format!("invalid UUID: {s}"))
        .map(|u| *u.as_bytes())
}

#[derive(Debug, Clone)]
struct VlessUser {
    email: String,
    flow: String,
}

impl UserStore for VlessInbound {
    fn add_user(&self, tag: &str, user: &DynamicUser) -> Result<()> {
        VlessInbound::add_user(self, tag, user)
    }

    fn remove_user(&self, tag: &str, email: &str) -> Result<()> {
        VlessInbound::remove_user(self, tag, email)
    }

    fn user_emails(&self, tag: &str) -> Vec<String> {
        VlessInbound::user_emails(self, tag)
    }
}

pub struct VlessInbound {
    users: Arc<RwLock<HashMap<[u8; 16], VlessUser>>>,
}

impl VlessInbound {
    pub fn new(users: impl IntoIterator<Item = [u8; 16]>) -> Self {
        let map = users
            .into_iter()
            .map(|id| {
                (
                    id,
                    VlessUser {
                        email: String::new(),
                        flow: String::new(),
                    },
                )
            })
            .collect();
        Self {
            users: Arc::new(RwLock::new(map)),
        }
    }

    /// Creates an inbound with per-user flow/email metadata from config.
    pub fn new_with_users(users: impl IntoIterator<Item = ([u8; 16], String, String)>) -> Self {
        let map = users
            .into_iter()
            .map(|(id, email, flow)| (id, VlessUser { email, flow }))
            .collect();
        Self {
            users: Arc::new(RwLock::new(map)),
        }
    }

    /// Adds or replaces a user. `tag` is accepted for the shared P4 user API;
    /// this inbound instance already belongs to a single inbound tag.
    pub fn add_user(&self, _tag: &str, user: &DynamicUser) -> Result<()> {
        let id = parse_uuid(&user.secret)?;
        let flow = normalize_flow(user.flow.as_deref().unwrap_or(""))?.to_owned();
        let mut guard = self
            .users
            .write()
            .map_err(|_| anyhow::anyhow!("VLESS user table lock poisoned"))?;
        guard.insert(
            id,
            VlessUser {
                email: user.email.clone(),
                flow,
            },
        );
        Ok(())
    }

    pub fn remove_user(&self, _tag: &str, email: &str) -> Result<()> {
        let mut guard = self
            .users
            .write()
            .map_err(|_| anyhow::anyhow!("VLESS user table lock poisoned"))?;
        guard.retain(|_, user| user.email != email);
        Ok(())
    }

    pub fn user_emails(&self, _tag: &str) -> Vec<String> {
        match self.users.read() {
            Ok(guard) => guard
                .values()
                .map(|u| u.email.clone())
                .filter(|e| !e.is_empty())
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Authenticates `id` against the live user table (config users plus users
    /// added through `UserStore`) and returns the `(flow, email)` configured
    /// for it.
    ///
    /// An empty table never authenticates anything: it means every user was
    /// removed, not that authentication is disabled.
    pub fn account_for(&self, id: &[u8; 16]) -> Result<(String, String)> {
        let guard = self
            .users
            .read()
            .map_err(|_| anyhow::anyhow!("VLESS user table lock poisoned"))?;
        if guard.is_empty() {
            bail!("no VLESS users configured");
        }
        let Some(user) = guard.get(id) else {
            bail!("unknown VLESS user");
        };
        Ok((user.flow.clone(), user.email.clone()))
    }

    /// Authenticates `id` and returns the flow configured for it.
    pub fn flow_for(&self, id: &[u8; 16]) -> Result<String> {
        self.account_for(id).map(|(flow, _)| flow)
    }

    pub async fn accept(&self, mut stream: BoxStream) -> Result<Accepted> {
        let version = stream.read_u8().await?;
        if version != VLESS_VERSION {
            bail!("unsupported VLESS version {version}");
        }
        let mut id = [0u8; 16];
        stream.read_exact(&mut id).await?;

        let addons_len = stream.read_u8().await? as usize;
        let mut flow = String::new();
        if addons_len > 0 {
            let mut addons = vec![0u8; addons_len];
            stream.read_exact(&mut addons).await?;
            flow = parse_addons_flow(&addons)?;
        }

        let command = stream.read_u8().await?;
        if command != 1 && command != 2 {
            bail!("unsupported VLESS command {command} (only TCP and UDP are implemented)");
        }
        let target = read_target_vmess(&mut stream).await?;

        let (user_flow, email) = self.account_for(&id)?;
        if flow != user_flow {
            if flow.is_empty() {
                bail!("VLESS account requires flow \"{user_flow}\" but the client sent no flow");
            }
            bail!("VLESS flow \"{flow}\" does not match the configured flow \"{user_flow}\"");
        }
        let flow = normalize_flow(&flow)?;
        if !flow.is_empty() && command == 2 {
            bail!("VLESS flow \"{flow}\" does not support UDP");
        }
        let session = if !flow.is_empty() {
            InboundSession::VlessVision { user_id: id }
        } else if command == 2 {
            InboundSession::VlessUdp
        } else {
            InboundSession::Vless
        };
        Ok(Accepted {
            target,
            stream,
            session,
            early_data: Vec::new(),
            email: (!email.is_empty()).then_some(email),
        })
    }
}

pub(crate) fn parse_addons_flow(addons: &[u8]) -> Result<String> {
    let mut pos = 0usize;
    let mut flow = String::new();
    while pos < addons.len() {
        let key = addons[pos];
        pos += 1;
        let field = key >> 3;
        let wire = key & 0x07;
        match wire {
            0 => {
                while pos < addons.len() && addons[pos] & 0x80 != 0 {
                    pos += 1;
                }
                pos += 1;
            }
            2 => {
                if pos >= addons.len() {
                    bail!("truncated VLESS addons");
                }
                let mut len = 0usize;
                let mut shift = 0;
                loop {
                    if pos >= addons.len() || shift > 28 {
                        bail!("truncated VLESS addons length");
                    }
                    let b = addons[pos];
                    pos += 1;
                    len |= ((b & 0x7f) as usize) << shift;
                    if b & 0x80 == 0 {
                        break;
                    }
                    shift += 7;
                }
                if pos + len > addons.len() {
                    bail!("truncated VLESS addons value");
                }
                if field == 1 {
                    flow = String::from_utf8_lossy(&addons[pos..pos + len]).into_owned();
                }
                pos += len;
            }
            5 => pos += 4,
            1 => pos += 8,
            other => bail!("unsupported VLESS addons wire type {other}"),
        }
    }
    Ok(flow)
}

pub async fn send_response<W: tokio::io::AsyncWrite + Unpin>(w: &mut W) -> Result<()> {
    w.write_all(&[VLESS_VERSION, 0]).await?;
    w.flush().await?;
    Ok(())
}

/// Wraps the server side of a Vision flow after the VLESS response header has
/// been written on the wire. The returned stream carries Vision frames.
pub fn wrap_vision_server(stream: BoxStream, user_id: [u8; 16]) -> BoxStream {
    Box::new(VisionStream::new(stream, user_id))
}

pub async fn connect(
    stream: BoxStream,
    id: [u8; 16],
    target: &crate::address::Target,
) -> Result<BoxStream> {
    connect_with_flow(stream, id, "", target).await
}

/// Opens a VLESS stream using the configured flow (currently only
/// `xtls-rprx-vision`).
pub async fn connect_with_flow(
    stream: BoxStream,
    id: [u8; 16],
    flow: &str,
    target: &crate::address::Target,
) -> Result<BoxStream> {
    let flow = normalize_flow(flow)?;
    connect_command(stream, id, 1, flow, target).await
}

/// Opens a VLESS UDP-over-stream tunnel to the fixed destination `target`.
/// The returned stream carries 2-byte big-endian length-prefixed datagrams.
pub async fn connect_udp(
    stream: BoxStream,
    id: [u8; 16],
    target: &crate::address::Target,
) -> Result<BoxStream> {
    connect_command(stream, id, 2, "", target).await
}

fn encode_addons(flow: &str) -> Vec<u8> {
    if flow.is_empty() {
        return vec![0];
    }
    let mut body = Vec::new();
    body.push(0x0a);
    body.push(flow.len() as u8);
    body.extend_from_slice(flow.as_bytes());
    let mut out = Vec::with_capacity(body.len() + 1);
    out.push(body.len() as u8);
    out.extend_from_slice(&body);
    out
}

async fn connect_command(
    mut stream: BoxStream,
    id: [u8; 16],
    command: u8,
    flow: &str,
    target: &crate::address::Target,
) -> Result<BoxStream> {
    let mut head = Vec::with_capacity(48);
    head.push(VLESS_VERSION);
    head.extend_from_slice(&id);
    head.extend_from_slice(&encode_addons(flow));
    head.push(command);
    stream.write_all(&head).await?;
    write_target_vmess(&mut stream, target).await?;
    stream.flush().await?;
    // Xray sends the VLESS response header lazily, together with the first
    // target payload. Do not block here or the client's own request payload is
    // never sent and both sides deadlock. Strip the header on first read.
    let response: BoxStream = Box::new(VlessResponseStream {
        inner: stream,
        stage: VlessHeaderStage::Version,
    });
    if flow == FLOW_VISION {
        Ok(Box::new(VisionStream::new(response, id)))
    } else {
        Ok(response)
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addons_flow_roundtrip() {
        let encoded = encode_addons(FLOW_VISION);
        assert_eq!(parse_addons_flow(&encoded[1..]).unwrap(), FLOW_VISION);
        assert_eq!(parse_addons_flow(&[0]).unwrap(), "");
        assert!(parse_addons_flow(&[0x0a, 0x10, b'x']).is_err());
    }

    #[test]
    fn dynamic_user_interface_updates_table() {
        let inbound = VlessInbound::new(Vec::new());
        let user = DynamicUser {
            email: "alice@example.com".into(),
            secret: "00112233-4455-6677-8899-aabbccddeeff".into(),
            flow: Some(FLOW_VISION.into()),
            method: None,
        };
        inbound.add_user("in", &user).unwrap();
        assert_eq!(
            inbound.user_emails("in"),
            vec!["alice@example.com".to_owned()]
        );
        let bad = DynamicUser {
            email: "bob@example.com".into(),
            secret: "not-a-uuid".into(),
            flow: None,
            method: None,
        };
        assert!(inbound.add_user("in", &bad).is_err());
        inbound.remove_user("in", "alice@example.com").unwrap();
        assert!(inbound.user_emails("in").is_empty());
    }

    #[test]
    fn flow_for_rejects_empty_table_and_unknown_ids() {
        let id = parse_uuid("00112233-4455-6677-8899-aabbccddeeff").unwrap();
        let empty = VlessInbound::new(Vec::new());
        let err = empty.flow_for(&id).unwrap_err().to_string();
        assert!(err.contains("no VLESS users configured"), "{err}");

        let inbound = VlessInbound::new_with_users(vec![(id, "a@b".into(), String::new())]);
        assert_eq!(inbound.flow_for(&id).unwrap(), "");
        let other = parse_uuid("11112222-3333-4444-5555-666677778888").unwrap();
        let err = inbound.flow_for(&other).unwrap_err().to_string();
        assert!(err.contains("unknown VLESS user"), "{err}");
    }

    #[test]
    fn flow_for_reflects_dynamic_users() {
        let id = parse_uuid("00112233-4455-6677-8899-aabbccddeeff").unwrap();
        let inbound = VlessInbound::new(Vec::new());
        let user = DynamicUser {
            email: "alice@example.com".into(),
            secret: "00112233-4455-6677-8899-aabbccddeeff".into(),
            flow: Some(FLOW_VISION.into()),
            method: None,
        };
        inbound.add_user("in", &user).unwrap();
        assert_eq!(inbound.flow_for(&id).unwrap(), FLOW_VISION);
        inbound.remove_user("in", "alice@example.com").unwrap();
        assert!(inbound.flow_for(&id).is_err());
    }

    #[test]
    fn account_for_returns_config_and_dynamic_email() {
        let id = parse_uuid("00112233-4455-6677-8899-aabbccddeeff").unwrap();
        let inbound = VlessInbound::new_with_users(vec![(
            id,
            "alice@example.com".into(),
            FLOW_VISION.into(),
        )]);
        let (flow, email) = inbound.account_for(&id).unwrap();
        assert_eq!(flow, FLOW_VISION);
        assert_eq!(email, "alice@example.com");
        // `flow_for` stays compatible and returns only the flow.
        assert_eq!(inbound.flow_for(&id).unwrap(), FLOW_VISION);

        let dynamic_id = parse_uuid("11112222-3333-4444-5555-666677778888").unwrap();
        let user = DynamicUser {
            email: "bob@example.com".into(),
            secret: "11112222-3333-4444-5555-666677778888".into(),
            flow: Some(FLOW_VISION.into()),
            method: None,
        };
        inbound.add_user("in", &user).unwrap();
        let (flow, email) = inbound.account_for(&dynamic_id).unwrap();
        assert_eq!(flow, FLOW_VISION);
        assert_eq!(email, "bob@example.com");

        inbound.remove_user("in", "bob@example.com").unwrap();
        let err = inbound.account_for(&dynamic_id).unwrap_err().to_string();
        assert!(err.contains("unknown VLESS user"), "{err}");
    }

    #[tokio::test]
    async fn accept_reports_authenticated_email() {
        let id = parse_uuid("00112233-4455-6677-8899-aabbccddeeff").unwrap();
        let inbound =
            VlessInbound::new_with_users(vec![(id, "alice@example.com".into(), String::new())]);
        let (mut client, server) = tokio::io::duplex(4096);
        let server_stream: BoxStream = Box::new(server);
        let mut head = Vec::new();
        head.push(VLESS_VERSION);
        head.extend_from_slice(&id);
        head.push(0); // no addons
        head.push(1); // TCP
        crate::address::encode_target_vmess_into(
            &crate::address::Target::from_host_port("example.com", 443),
            &mut head,
        )
        .unwrap();
        client.write_all(&head).await.unwrap();
        let accepted = inbound.accept(server_stream).await.unwrap();
        assert_eq!(accepted.email.as_deref(), Some("alice@example.com"));
    }
}
