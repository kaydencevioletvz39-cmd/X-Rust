//! QUIC transport (`network: "quic"`) built on `quinn`.
//!
//! This matches Xray-core v1.8.x's legacy QUIC transport: one QUIC connection
//! per dial, one bidirectional stream per connection, optional obfuscation
//! header (`quicSettings.header`) and optional AES-GCM / ChaCha20-Poly1305
//! packet encryption (`quicSettings.security` + `key`). Xray v26 removed this
//! transport, so it is only interoperable with Xray v1.8.x and older.
//!
//! The server reuses `tlsSettings.certificates` for the QUIC handshake. The
//! client verifies with `tlsSettings` (`serverName`, `allowInsecure`).

#![allow(deprecated)] // rustls marks the infallible `builder()` helpers as deprecated.

use crate::address::Target;
use crate::config::{QuicSettings, StreamSettings, TlsSettings};
use crate::stream::BoxStream;
use crate::transport::{tls, ConnHandler};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::Aes128Gcm;
use anyhow::{anyhow, bail, Context, Result};
use chacha20poly1305::ChaCha20Poly1305;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{AsyncUdpSocket, Endpoint, EndpointConfig, Runtime, TokioRuntime, UdpPoller};
use rand::RngCore;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig as RustlsClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use sha2::{Digest, Sha256};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::JoinHandle;

const DEFAULT_ALPN: [&str; 2] = ["h2", "http/1.1"];
const DEFAULT_SERVER_NAME: &str = "quic.internal.example.com";

// ---------------------------------------------------------------------------
// Packet obfuscation (header + AEAD), mirroring Xray's `quic.sysConn`.
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct HeaderState {
    kind: HeaderKind,
    sn: u32,
    epoch: u16,
    sequence: u32,
    length: u16,
    connection_id: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeaderKind {
    None,
    Srtp,
    Utp,
    WechatVideo,
    Dtls,
    Wireguard,
}

impl HeaderState {
    fn new(kind: HeaderKind) -> Self {
        let mut rng = rand::thread_rng();
        Self {
            kind,
            sn: rng.next_u32() & 0xffff,
            epoch: (rng.next_u32() & 0xffff) as u16,
            sequence: 0,
            length: 17,
            connection_id: (rng.next_u32() & 0xffff) as u16,
        }
    }

    fn size(&self) -> usize {
        match self.kind {
            HeaderKind::None => 0,
            HeaderKind::Srtp | HeaderKind::Utp | HeaderKind::Wireguard => 4,
            HeaderKind::WechatVideo | HeaderKind::Dtls => 13,
        }
    }

    fn serialize(&mut self, b: &mut [u8]) {
        match self.kind {
            HeaderKind::None => {}
            HeaderKind::Srtp => {
                self.sn = self.sn.wrapping_add(1);
                b[0] = 0xB5;
                b[1] = 0xE8;
                b[2..4].copy_from_slice(&(self.sn as u16).to_be_bytes());
            }
            HeaderKind::Utp => {
                b[0..2].copy_from_slice(&self.connection_id.to_be_bytes());
                b[2] = 1;
                b[3] = 0;
            }
            HeaderKind::WechatVideo => {
                self.sn = self.sn.wrapping_add(1);
                b[0] = 0xa1;
                b[1] = 0x08;
                b[2..6].copy_from_slice(&self.sn.to_be_bytes());
                b[6] = 0x00;
                b[7] = 0x10;
                b[8] = 0x11;
                b[9] = 0x18;
                b[10] = 0x30;
                b[11] = 0x22;
                b[12] = 0x30;
            }
            HeaderKind::Dtls => {
                b[0] = 23;
                b[1] = 254;
                b[2] = 253;
                b[3] = (self.epoch >> 8) as u8;
                b[4] = self.epoch as u8;
                b[5] = 0;
                b[6] = 0;
                b[7..11].copy_from_slice(&self.sequence.to_be_bytes());
                self.sequence = self.sequence.wrapping_add(1);
                b[11] = (self.length >> 8) as u8;
                b[12] = self.length as u8;
                self.length = self.length.wrapping_add(17);
                if self.length > 100 {
                    self.length -= 50;
                }
            }
            HeaderKind::Wireguard => {
                b[0] = 0x04;
                b[1] = 0x00;
                b[2] = 0x00;
                b[3] = 0x00;
            }
        }
    }
}

enum Auth {
    Aes128Gcm(Box<Aes128Gcm>),
    ChaCha20Poly1305(Box<ChaCha20Poly1305>),
}

impl std::fmt::Debug for Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Auth::Aes128Gcm(_) => f.write_str("Auth::Aes128Gcm"),
            Auth::ChaCha20Poly1305(_) => f.write_str("Auth::ChaCha20Poly1305"),
        }
    }
}

impl Auth {
    fn nonce_size(&self) -> usize {
        12
    }

    fn seal(&self, nonce: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
        let nonce = aes_gcm::Nonce::from_slice(nonce);
        let out = match self {
            Auth::Aes128Gcm(c) => c.encrypt(nonce, plain),
            Auth::ChaCha20Poly1305(c) => c.encrypt(nonce, plain),
        };
        out.map_err(|_| anyhow!("quic packet encryption failed"))
    }

    fn open(&self, nonce: &[u8], cipher: &[u8]) -> Option<Vec<u8>> {
        let nonce = aes_gcm::Nonce::from_slice(nonce);
        match self {
            Auth::Aes128Gcm(c) => c.decrypt(nonce, cipher).ok(),
            Auth::ChaCha20Poly1305(c) => c.decrypt(nonce, cipher).ok(),
        }
    }
}

#[derive(Debug)]
struct Obfs {
    header: Option<std::sync::Mutex<HeaderState>>,
    auth: Option<Auth>,
}

impl Obfs {
    fn from_settings(q: &QuicSettings) -> Result<Self> {
        let kind = match q
            .header
            .as_ref()
            .map(|h| h.kind.to_ascii_lowercase())
            .unwrap_or_default()
            .as_str()
        {
            "" | "none" => HeaderKind::None,
            "srtp" => HeaderKind::Srtp,
            "utp" => HeaderKind::Utp,
            "wechat-video" => HeaderKind::WechatVideo,
            "dtls" => HeaderKind::Dtls,
            "wireguard" => HeaderKind::Wireguard,
            other => bail!("quicSettings.header.type \"{other}\" is not supported by this build"),
        };
        let header = if kind == HeaderKind::None {
            None
        } else {
            Some(std::sync::Mutex::new(HeaderState::new(kind)))
        };
        let auth = match q.security.to_ascii_lowercase().as_str() {
            "" | "none" => None,
            "aes-128-gcm" | "chacha20-poly1305" => {
                if q.key.is_empty() {
                    bail!(
                        "quicSettings.security \"{}\" requires quicSettings.key",
                        q.security
                    );
                }
                let mut salted = q.key.clone().into_bytes();
                salted.extend_from_slice(b"xray-quic-salt");
                let key = Sha256::digest(&salted);
                if q.security.eq_ignore_ascii_case("aes-128-gcm") {
                    let cipher = Aes128Gcm::new_from_slice(&key[..16])
                        .map_err(|e| anyhow!("invalid AES key: {e}"))?;
                    Some(Auth::Aes128Gcm(Box::new(cipher)))
                } else {
                    let cipher = ChaCha20Poly1305::new_from_slice(&key)
                        .map_err(|e| anyhow!("invalid ChaCha20 key: {e}"))?;
                    Some(Auth::ChaCha20Poly1305(Box::new(cipher)))
                }
            }
            other => bail!("quicSettings.security \"{other}\" is not supported by this build"),
        };
        Ok(Self { header, auth })
    }

    fn encode(&self, payload: &[u8]) -> Vec<u8> {
        let header_len = self
            .header
            .as_ref()
            .map(|h| h.lock().unwrap().size())
            .unwrap_or(0);
        let mut out = vec![0u8; header_len];
        if let Some(h) = &self.header {
            h.lock().unwrap().serialize(&mut out);
        }
        match &self.auth {
            Some(auth) => {
                let mut nonce = vec![0u8; auth.nonce_size()];
                rand::thread_rng().fill_bytes(&mut nonce);
                if let Ok(sealed) = auth.seal(&nonce, payload) {
                    out.extend_from_slice(&nonce);
                    out.extend_from_slice(&sealed);
                }
            }
            None => out.extend_from_slice(payload),
        }
        out
    }

    fn decode(&self, packet: &[u8]) -> Option<Vec<u8>> {
        let header_len = self
            .header
            .as_ref()
            .map(|h| h.lock().unwrap().size())
            .unwrap_or(0);
        if packet.len() <= header_len {
            return None;
        }
        let body = &packet[header_len..];
        match &self.auth {
            Some(auth) => {
                if body.len() <= auth.nonce_size() {
                    return None;
                }
                let (nonce, cipher) = body.split_at(auth.nonce_size());
                auth.open(nonce, cipher)
            }
            None => Some(body.to_vec()),
        }
    }
}

/// Wraps quinn's UDP socket so every datagram is obfuscated on the way out and
/// de-obfuscated on the way in.
#[derive(Debug)]
struct ObfsSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    obfs: Arc<Obfs>,
}

impl AsyncUdpSocket for ObfsSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> io::Result<()> {
        let encoded = self.obfs.encode(transmit.contents);
        let wrapped = quinn::udp::Transmit {
            destination: transmit.destination,
            ecn: transmit.ecn,
            contents: &encoded,
            segment_size: None,
            src_ip: transmit.src_ip,
        };
        self.inner.try_send(&wrapped)
    }

    fn poll_recv(
        &self,
        cx: &mut TaskContext,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let count = match self.inner.poll_recv(cx, bufs, meta) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(n)) => n,
        };
        for (meta, buf) in meta.iter_mut().zip(bufs.iter_mut()).take(count) {
            if meta.len == 0 {
                continue;
            }
            let packet = &buf[..meta.len];
            match self.obfs.decode(packet) {
                Some(decoded) if decoded.len() <= buf.len() => {
                    buf[..decoded.len()].copy_from_slice(&decoded);
                    meta.len = decoded.len();
                    meta.stride = decoded.len();
                }
                _ => {
                    meta.len = 0;
                    meta.stride = 0;
                }
            }
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

fn wrap_socket(
    socket: std::net::UdpSocket,
    obfs: Option<Arc<Obfs>>,
) -> Result<Arc<dyn AsyncUdpSocket>> {
    let runtime = TokioRuntime;
    let inner = runtime
        .wrap_udp_socket(socket)
        .map_err(|e| anyhow!("wrap UDP socket: {e}"))?;
    match obfs {
        Some(obfs) => Ok(Arc::new(ObfsSocket { inner, obfs })),
        None => Ok(inner),
    }
}

// ---------------------------------------------------------------------------
// TLS configuration
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct AcceptAnyCert;

impl ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let provider = rustls::crypto::ring::default_provider();
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let provider = rustls::crypto::ring::default_provider();
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn rustls_client_config(tls_cfg: &TlsSettings, alpn: &[String]) -> Result<RustlsClientConfig> {
    let mut provider = rustls::crypto::ring::default_provider();
    tls::filter_cipher_suites(tls_cfg, &mut provider, "outbound")?;
    let versions = tls::version_range(tls_cfg)?;
    let builder = RustlsClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&versions)
        .map_err(|e| anyhow!("QUIC client TLS protocol versions: {e}"))?;
    let mut roots = RootCertStore::empty();
    if !tls_cfg.disable_system_root {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    let mut config = if tls_cfg.allow_insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
            .with_no_client_auth()
    } else {
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    config.alpn_protocols = alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    Ok(config)
}

fn alpn_list(q: &QuicSettings) -> Vec<String> {
    if q.alpn.is_empty() {
        DEFAULT_ALPN.iter().map(|s| (*s).to_owned()).collect()
    } else {
        q.alpn.clone()
    }
}

fn transport_config() -> Result<Arc<quinn::TransportConfig>> {
    let mut tc = quinn::TransportConfig::default();
    tc.keep_alive_interval(Some(Duration::from_secs(5)));
    tc.max_idle_timeout(Some(
        Duration::from_secs(300)
            .try_into()
            .map_err(|e| anyhow!("invalid QUIC idle timeout: {e}"))?,
    ));
    Ok(Arc::new(tc))
}

// ---------------------------------------------------------------------------
// Stream adapter
// ---------------------------------------------------------------------------

struct QuicStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl tokio::io::AsyncRead for QuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for QuicStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        tokio::io::AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        tokio::io::AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        tokio::io::AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

pub async fn connect(server: &Target, settings: &StreamSettings) -> Result<BoxStream> {
    let q = settings.quic_settings.clone().unwrap_or_default();
    // Xray's QUIC client without tlsSettings accepts any certificate (it uses
    // the internal self-signed domain with AllowInsecure).
    let mut tls_cfg = settings.tls_settings.clone().unwrap_or_default();
    if settings.tls_settings.is_none() {
        tls_cfg.allow_insecure = true;
    }
    let alpn = alpn_list(&q);
    let rustls_cfg = rustls_client_config(&tls_cfg, &alpn)?;
    let quic_crypto = QuicClientConfig::try_from(rustls_cfg)
        .map_err(|e| anyhow!("QUIC client TLS config rejected: {e}"))?;
    let mut client_config = quinn::ClientConfig::new(Arc::new(quic_crypto));
    client_config.transport_config(transport_config()?);

    let addr = server.resolve().await?;
    let bind: SocketAddr = if addr.is_ipv4() {
        SocketAddr::new(IpAddr::from([0, 0, 0, 0]), 0)
    } else {
        SocketAddr::new(IpAddr::from([0u16; 8]), 0)
    };
    let socket = UdpSocket::bind(bind)
        .await
        .with_context(|| format!("bind UDP for QUIC to {server}"))?;
    let std_socket = socket.into_std().context("convert QUIC UDP socket")?;
    let obfs = Arc::new(Obfs::from_settings(&q)?);
    let has_obfs = obfs.header.is_some() || obfs.auth.is_some();
    let wrapped = wrap_socket(std_socket, if has_obfs { Some(obfs) } else { None })?;
    let endpoint = Endpoint::new_with_abstract_socket(
        EndpointConfig::default(),
        None,
        wrapped,
        Arc::new(TokioRuntime),
    )
    .context("create QUIC client endpoint")?;
    let server_name = if tls_cfg.server_name.is_empty() {
        DEFAULT_SERVER_NAME.to_owned()
    } else {
        tls_cfg.server_name.clone()
    };
    let connecting = endpoint
        .connect_with(client_config, addr, &server_name)
        .with_context(|| format!("QUIC connect to {server}"))?;
    let conn = connecting
        .await
        .with_context(|| format!("QUIC handshake with {server} failed"))?;
    let (send, recv) = conn
        .open_bi()
        .await
        .context("open QUIC bidirectional stream")?;
    Ok(Box::new(QuicStream { send, recv }))
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

pub async fn listen(
    listen: &str,
    port: u16,
    settings: &StreamSettings,
    mut shutdown: watch::Receiver<bool>,
    on_conn: ConnHandler,
) -> Result<(SocketAddr, JoinHandle<()>)> {
    let q = settings.quic_settings.clone().unwrap_or_default();
    let tls_cfg = settings.tls_settings.clone().unwrap_or_default();
    if tls_cfg.certificates.is_empty() {
        bail!(
            "transport \"quic\" server requires tlsSettings.certificates (certificateFile/keyFile) in this build"
        );
    }
    let alpn = alpn_list(&q);
    let alpn_refs: Vec<&str> = alpn.iter().map(|s| s.as_str()).collect();
    let rustls_cfg = tls::build_server_config(&tls_cfg, &alpn_refs)?;
    let quic_crypto = QuicServerConfig::try_from(rustls_cfg)
        .map_err(|e| anyhow!("QUIC server TLS config rejected: {e}"))?;
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    server_config.transport_config(transport_config()?);

    let bind_addr: SocketAddr = format!("{listen}:{port}")
        .parse()
        .with_context(|| format!("invalid QUIC listen address {listen}:{port}"))?;
    let socket = UdpSocket::bind(bind_addr)
        .await
        .with_context(|| format!("bind UDP for QUIC on {listen}:{port}"))?;
    let local = socket.local_addr()?;
    let std_socket = socket.into_std().context("convert QUIC UDP socket")?;
    let obfs = Arc::new(Obfs::from_settings(&q)?);
    let has_obfs = obfs.header.is_some() || obfs.auth.is_some();
    let wrapped = wrap_socket(std_socket, if has_obfs { Some(obfs) } else { None })?;
    let endpoint = Endpoint::new_with_abstract_socket(
        EndpointConfig::default(),
        Some(server_config),
        wrapped,
        Arc::new(TokioRuntime),
    )
    .context("create QUIC server endpoint")?;
    let endpoint_clone = endpoint.clone();
    let on_conn: Arc<ConnHandler> = Arc::new(on_conn);
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() { break; }
                }
                incoming = endpoint.accept() => {
                    let Some(incoming) = incoming else { break };
                    let on_conn = on_conn.clone();
                    tokio::spawn(async move {
                        let conn = match incoming.await {
                            Ok(c) => c,
                            Err(e) => {
                                tracing::debug!("QUIC handshake failed: {e}");
                                return;
                            }
                        };
                        loop {
                            match conn.accept_bi().await {
                                Ok((send, recv)) => {
                                    on_conn(Box::new(QuicStream { send, recv }));
                                }
                                Err(e) => {
                                    tracing::debug!("QUIC connection ended: {e}");
                                    return;
                                }
                            }
                        }
                    });
                }
            }
        }
        endpoint_clone.close(0u32.into(), b"shutdown");
    });
    Ok((local, task))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_sizes_match_xray() {
        assert_eq!(HeaderState::new(HeaderKind::Srtp).size(), 4);
        assert_eq!(HeaderState::new(HeaderKind::Utp).size(), 4);
        assert_eq!(HeaderState::new(HeaderKind::Wireguard).size(), 4);
        assert_eq!(HeaderState::new(HeaderKind::WechatVideo).size(), 13);
        assert_eq!(HeaderState::new(HeaderKind::Dtls).size(), 13);
        let mut state = HeaderState::new(HeaderKind::WechatVideo);
        let mut buf = vec![0u8; 13];
        state.serialize(&mut buf);
        assert_eq!(buf[0], 0xa1);
        assert_eq!(buf[1], 0x08);
        assert_eq!(&buf[6..], &[0x00, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30]);
        let mut state = HeaderState::new(HeaderKind::Wireguard);
        let mut buf = vec![0u8; 4];
        state.serialize(&mut buf);
        assert_eq!(buf, vec![0x04, 0, 0, 0]);
    }

    #[test]
    fn obfs_roundtrip() {
        let q = QuicSettings {
            security: "aes-128-gcm".into(),
            key: "secret".into(),
            header: Some(crate::config::HeaderConfig {
                kind: "srtp".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let obfs = Obfs::from_settings(&q).unwrap();
        let encoded = obfs.encode(b"hello world");
        assert_eq!(encoded.len(), 4 + 12 + 11 + 16);
        assert_eq!(obfs.decode(&encoded).unwrap(), b"hello world");
        assert!(obfs.decode(b"short").is_none());
    }
}
