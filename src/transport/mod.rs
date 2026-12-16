pub mod ds;
pub mod ech;
pub mod finalmask;
pub mod fingerprint;
pub mod grpc;
pub mod h2;
pub mod httpupgrade;
pub mod kcp;
pub mod quic;
pub mod reality;
pub mod tls;
pub mod vision;
pub mod ws;
pub mod xhttp;

use crate::address::Target;
use crate::config::{
    HeaderConfig, HttpSettings, KcpSettings, QuicSettings, StreamSettings, XhttpSettings,
};
use crate::stream::{boxed, BoxStream};
use anyhow::{bail, Context, Result};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinHandle;

const SUPPORTED_NETWORKS: &str =
    "tcp/raw, ws, httpupgrade, grpc, h2/http, xhttp/splithttp, kcp/mkcp, quic, ds/domainsocket";

/// Callback invoked for every accepted protocol-level connection. `core`
/// spawns its connection handler from here.
pub type ConnHandler = Box<dyn Fn(BoxStream) + Send + Sync + 'static>;

fn canonical_network(network: &str) -> &str {
    match network {
        "http" => "h2",
        "splithttp" => "xhttp",
        "mkcp" => "kcp",
        "domainsocket" => "ds",
        other => other,
    }
}

fn alpn_for(network: &str) -> &'static [&'static str] {
    match network {
        "grpc" | "h2" | "http" => &["h2"],
        "ws" | "httpupgrade" | "xhttp" | "splithttp" => &["http/1.1"],
        _ => &[],
    }
}

/// True for transports that listen on UDP (mKCP, QUIC).
pub fn is_datagram_transport(settings: Option<&StreamSettings>) -> bool {
    match settings.map(|s| s.network()) {
        Some(network) => matches!(canonical_network(network), "kcp" | "quic"),
        None => false,
    }
}

/// True for transports that listen on a Unix domain socket.
pub fn is_domainsocket_transport(settings: Option<&StreamSettings>) -> bool {
    match settings.map(|s| s.network()) {
        Some(network) => canonical_network(network) == "ds",
        None => false,
    }
}

fn unsupported_fields(scope: &str, keys: impl Iterator<Item = impl AsRef<str>>) -> Result<()> {
    let names: Vec<String> = keys.map(|k| k.as_ref().to_owned()).collect();
    if names.is_empty() {
        return Ok(());
    }
    bail!(
        "{scope}: unsupported field(s) in this build: {}",
        names.join(", ")
    )
}

fn validate_header_config(header: &HeaderConfig, scope: &str) -> Result<()> {
    unsupported_fields(scope, header.unknown.keys())?;
    let kind = header.kind.to_ascii_lowercase();
    match kind.as_str() {
        "" | "none" | "srtp" | "utp" | "wechat-video" | "dtls" | "wireguard" => {}
        other => bail!(
            "{scope}.type \"{other}\" is not supported by this build (supported: none, srtp, utp, wechat-video, dtls, wireguard)"
        ),
    }
    if !header.domain.is_empty() {
        bail!("{scope}.domain is only meaningful for header type \"dns\", which is not supported");
    }
    Ok(())
}

fn validate_xhttp(s: &StreamSettings, x: &XhttpSettings) -> Result<()> {
    unsupported_fields("xhttpSettings", x.unknown_fields().iter())?;
    let e = x.effective();
    let mode = if e.mode.is_empty() {
        "auto"
    } else {
        e.mode.as_str()
    };
    match mode {
        "auto" | "packet-up" | "stream-up" | "stream-one" => {}
        other => bail!(
            "xhttpSettings.mode \"{other}\" is not supported (supported: auto, packet-up, stream-up, stream-one)"
        ),
    }
    if e.headers.keys().any(|k| k.eq_ignore_ascii_case("host")) {
        bail!("xhttpSettings.headers must not contain \"host\" (use xhttpSettings.host)");
    }
    if e.host.contains(['\r', '\n'])
        || e.path.contains(['\r', '\n'])
        || e.headers
            .iter()
            .any(|(k, v)| k.contains(['\r', '\n', ':']) || v.contains(['\r', '\n']))
    {
        bail!("xhttpSettings host/path/headers must not contain CR, LF, or ':' in header names");
    }
    if let Some(tls) = &s.tls_settings {
        if tls.alpn.iter().any(|a| a == "h3") {
            bail!("XHTTP over HTTP/3 (tlsSettings.alpn = [\"h3\"]) is not supported by this build");
        }
    }
    for (name, range) in [
        ("xPaddingBytes", e.x_padding_bytes),
        ("scMaxEachPostBytes", e.sc_max_each_post_bytes),
        ("scMinPostsIntervalMs", e.sc_min_posts_interval_ms),
    ] {
        if let Some(r) = range {
            if r.from <= 0 || r.to <= 0 || r.from > r.to {
                bail!("xhttpSettings.{name} must satisfy 0 < from <= to");
            }
        }
    }
    if let Some(v) = e.max_concurrent_uploads {
        if v <= 0 {
            bail!("xhttpSettings.maxConcurrentUploads must be positive");
        }
    }
    if let Some(v) = e.max_upload_size {
        if v <= 0 {
            bail!("xhttpSettings.maxUploadSize must be positive");
        }
    }
    Ok(())
}

fn validate_kcp(k: &KcpSettings) -> Result<()> {
    unsupported_fields("kcpSettings", k.unknown.keys())?;
    let mtu = k
        .mtu
        .context("transport \"kcp\" requires kcpSettings.mtu")?;
    if !(576..=1460).contains(&mtu) {
        bail!("transport \"kcp\" kcpSettings.mtu {mtu} is out of range (576..=1460)");
    }
    let tti = k
        .tti
        .context("transport \"kcp\" requires kcpSettings.tti")?;
    if !(10..=100).contains(&tti) {
        bail!("transport \"kcp\" kcpSettings.tti {tti} is out of range (10..=100)");
    }
    if let Some(header) = &k.header {
        validate_header_config(header, "kcpSettings.header")?;
    }
    if let Some(seed) = &k.seed {
        if seed.is_empty() {
            bail!("kcpSettings.seed must not be empty");
        }
    }
    Ok(())
}

fn validate_quic(q: &QuicSettings) -> Result<()> {
    unsupported_fields("quicSettings", q.unknown.keys())?;
    match q.security.to_ascii_lowercase().as_str() {
        "" | "none" => {}
        "aes-128-gcm" | "chacha20-poly1305" => {
            if q.key.is_empty() {
                bail!(
                    "quicSettings.security \"{}\" requires quicSettings.key",
                    q.security
                );
            }
        }
        other => bail!(
            "quicSettings.security \"{other}\" is not supported (supported: none, aes-128-gcm, chacha20-poly1305)"
        ),
    }
    if let Some(header) = &q.header {
        validate_header_config(header, "quicSettings.header")?;
    }
    Ok(())
}

fn validate_ds(d: &crate::config::DsSettings) -> Result<()> {
    unsupported_fields("dsSettings", d.unknown.keys())?;
    if d.path.trim().is_empty() {
        bail!("transport \"ds\" requires dsSettings.path");
    }
    if d.padding {
        bail!("dsSettings.padding is not supported by this build");
    }
    if d.abstract_ns && !cfg!(target_os = "linux") {
        bail!("dsSettings.abstract is only supported on Linux");
    }
    Ok(())
}

fn validate_h2(s: &StreamSettings, h: &HttpSettings) -> Result<()> {
    unsupported_fields("httpSettings", h.unknown.keys())?;
    if s.security() != "tls" && s.security() != "reality" {
        bail!("transport \"h2\" requires security \"tls\" or \"reality\"");
    }
    if h.path.trim().is_empty() {
        bail!("transport \"h2\" requires httpSettings.path");
    }
    if !h.path.starts_with('/') {
        bail!("httpSettings.path must start with '/'");
    }
    if let Some(method) = h.method.as_bytes().first() {
        if !method.is_ascii_alphabetic() {
            bail!("httpSettings.method is not a valid HTTP method");
        }
    }
    Ok(())
}

/// Validates `streamSettings` offline (used by `x-rust check` and before any
/// socket is opened). Unsupported networks, missing required settings and
/// unsupported combinations are reported here instead of being ignored.
pub fn validate_stream(stream: &Option<StreamSettings>) -> Result<()> {
    let Some(s) = stream else {
        return Ok(());
    };
    let network = s.network();
    if !matches!(
        network,
        "tcp"
            | "ws"
            | "httpupgrade"
            | "grpc"
            | "h2"
            | "http"
            | "xhttp"
            | "splithttp"
            | "kcp"
            | "mkcp"
            | "quic"
            | "ds"
            | "domainsocket"
    ) {
        bail!(
            "transport network \"{network}\" is not supported by this build (supported: {SUPPORTED_NETWORKS})"
        );
    }
    let security = s.security();
    match security {
        "none" | "tls" | "reality" => {}
        other => bail!(
            "stream security \"{other}\" is not supported by this build (supported: none, tls, reality)"
        ),
    }
    if security == "reality" {
        if s.reality_settings.is_none() {
            bail!("stream security \"reality\" requires realitySettings");
        }
        if s.tls_settings.is_some() {
            bail!("stream security \"reality\" cannot be combined with tlsSettings");
        }
        let net = canonical_network(network);
        if matches!(net, "kcp" | "quic" | "ds") {
            bail!(
                "stream security \"reality\" is not supported with transport network \"{network}\""
            );
        }
    }
    if security == "tls" && s.reality_settings.is_some() {
        bail!("stream security \"tls\" cannot be combined with realitySettings");
    }
    let net = canonical_network(network);
    match net {
        "tcp" => {}
        "ws" => {}
        "httpupgrade" => {}
        "grpc" => {
            if let Some(g) = &s.grpc_settings {
                if g.service_name.starts_with('/') || g.service_name.contains('|') {
                    bail!("grpcSettings.serviceName custom paths (starting with '/' or containing '|') are not supported by this build");
                }
            }
        }
        "h2" => {
            let h = s
                .http_settings
                .as_ref()
                .context("transport \"h2\" requires httpSettings")?;
            validate_h2(s, h)?;
        }
        "xhttp" => {
            let x = s
                .xhttp_settings
                .as_ref()
                .or(s.splithttp_settings.as_ref())
                .context("transport \"xhttp\" requires xhttpSettings (or splithttpSettings)")?;
            validate_xhttp(s, x)?;
        }
        "kcp" => {
            let k = s
                .kcp_settings
                .as_ref()
                .context("transport \"kcp\" requires kcpSettings")?;
            validate_kcp(k)?;
        }
        "quic" => {
            let q = s
                .quic_settings
                .as_ref()
                .context("transport \"quic\" requires quicSettings")?;
            validate_quic(q)?;
            if security == "tls" && s.tls_settings.is_none() {
                bail!("transport \"quic\" with security \"tls\" requires tlsSettings");
            }
        }
        "ds" => {
            let d = s
                .ds_settings
                .as_ref()
                .context("transport \"ds\" requires dsSettings")?;
            validate_ds(d)?;
        }
        _ => unreachable!("network was checked against the whitelist above"),
    }
    if let Some(fm) = &s.finalmask {
        finalmask::validate(fm).context("streamSettings.finalmask")?;
    }
    Ok(())
}

pub async fn connect(server: &Target, settings: Option<&StreamSettings>) -> Result<BoxStream> {
    validate_stream(&settings.cloned())?;
    let defaults = StreamSettings::default();
    let s = settings.unwrap_or(&defaults);
    let network = s.network();
    let net = canonical_network(network);
    let security = s.security();

    // QUIC owns its own UDP socket and TLS handshake.
    if net == "quic" {
        return quic::connect(server, s).await;
    }
    // XHTTP dials one connection per HTTP request, so it manages its own
    // sockets instead of wrapping the single stream dialed below.
    if net == "xhttp" {
        return xhttp::connect(server, s).await;
    }

    let mut tls_sni = String::new();
    let stream: BoxStream = if security == "reality" {
        let rs = s.reality_settings.clone().unwrap_or_default();
        let raw = reality::connect(server, &rs).await?;
        tls_sni = if rs.server_name.is_empty() {
            server.address.to_string()
        } else {
            rs.server_name.clone()
        };
        raw
    } else {
        let raw: BoxStream = match net {
            "kcp" => kcp::connect(server, s).await?,
            "ds" => ds::connect(s).await?,
            _ => {
                let addr = server.resolve().await?;
                let tcp = TcpStream::connect(addr)
                    .await
                    .with_context(|| format!("TCP connect to {server} ({addr}) failed"))?;
                let _ = tcp.set_nodelay(true);
                finalmask::wrap_client(boxed(tcp), s.finalmask.as_ref()).await?
            }
        };
        if security == "tls" {
            let tls = s.tls_settings.clone().unwrap_or_default();
            tls_sni = if !tls.server_name.is_empty() {
                tls.server_name.clone()
            } else {
                server.address.to_string()
            };
            tls::connect(raw, &tls_sni, &tls, alpn_for(net)).await?
        } else {
            raw
        }
    };
    if security == "tls" && tls_sni.is_empty() {
        tls_sni = server.address.to_string();
    }

    let server_host = server.address.to_string();
    let tls_like = security == "tls" || security == "reality";
    match net {
        "tcp" | "kcp" | "ds" => Ok(stream),
        "ws" => ws::connect(stream, s.ws_settings.as_ref(), &tls_sni, &server_host).await,
        "httpupgrade" => {
            httpupgrade::connect(
                stream,
                s.httpupgrade_settings.as_ref(),
                &tls_sni,
                &server_host,
            )
            .await
        }
        "grpc" => {
            grpc::connect(
                stream,
                s.grpc_settings.as_ref(),
                &tls_sni,
                &server_host,
                tls_like,
            )
            .await
        }
        "h2" => {
            h2::connect(
                stream,
                s.http_settings.as_ref(),
                &tls_sni,
                &server_host,
                tls_like,
            )
            .await
        }
        other => bail!("transport network \"{other}\" is not supported by this build"),
    }
}

pub async fn accept(stream: BoxStream, settings: Option<&StreamSettings>) -> Result<BoxStream> {
    Ok(accept_with_meta(stream, settings).await?.0)
}

/// Like [`accept`], also returning TLS client metadata (SNI / negotiated
/// ALPN) when the transport terminated a TLS connection.
pub async fn accept_with_meta(
    stream: BoxStream,
    settings: Option<&StreamSettings>,
) -> Result<(BoxStream, Option<tls::TlsClientMeta>)> {
    let defaults = StreamSettings::default();
    let s = settings.unwrap_or(&defaults);
    let network = s.network();
    let net = canonical_network(network);
    let security = s.security();

    // QUIC applies its own TLS handshake inside the QUIC connection.
    if net == "quic" {
        return Ok((stream, None));
    }

    let mut stream = stream;
    let mut meta: Option<tls::TlsClientMeta> = None;
    // mKCP and domain sockets are not TCP byte streams at the mask layer.
    if !matches!(net, "kcp" | "ds") {
        stream = finalmask::wrap_server(stream, s.finalmask.as_ref()).await?;
    }
    if security == "tls" {
        let tls = s.tls_settings.clone().unwrap_or_default();
        let config = tls::build_server_config_cached(&tls, alpn_for(net))?;
        let (next, client_meta) = tls::accept_with_meta(stream, config).await?;
        stream = next;
        meta = Some(client_meta);
    } else if security == "reality" {
        let rs = s.reality_settings.clone().unwrap_or_default();
        stream = reality::accept(stream, &rs).await?;
    } else if security != "none" {
        bail!("server security \"{security}\" is not supported by this build");
    }

    let stream = match net {
        "tcp" | "kcp" | "ds" => Ok(stream),
        "ws" => ws::accept(stream, s.ws_settings.as_ref()).await,
        "httpupgrade" => httpupgrade::accept(stream, s.httpupgrade_settings.as_ref()).await,
        "grpc" => grpc::accept(stream, s.grpc_settings.as_ref()).await,
        "h2" => h2::accept(stream, s.http_settings.as_ref()).await,
        other => bail!("transport network \"{other}\" is not supported by this build"),
    }?;
    Ok((stream, meta))
}

/// True for the XHTTP transport, which runs its own HTTP listener and emits
/// logical connections through the callback instead of `accept` per socket.
pub fn is_xhttp_transport(settings: Option<&StreamSettings>) -> bool {
    match settings.map(|s| s.network()) {
        Some(network) => canonical_network(network) == "xhttp",
        None => false,
    }
}

/// Binds the UDP transport listener (mKCP or QUIC) and starts accepting
/// connections. Returns the bound socket address and the accept task.
pub async fn listen_udp(
    listen: &str,
    port: u16,
    settings: Option<&StreamSettings>,
    shutdown: watch::Receiver<bool>,
    on_conn: ConnHandler,
) -> Result<(SocketAddr, JoinHandle<()>)> {
    let defaults = StreamSettings::default();
    let s = settings.unwrap_or(&defaults);
    match canonical_network(s.network()) {
        "quic" => quic::listen(listen, port, s, shutdown, on_conn).await,
        "kcp" => {
            let socket = Arc::new(
                UdpSocket::bind((listen, port))
                    .await
                    .with_context(|| format!("bind UDP for mKCP on {listen}:{port}"))?,
            );
            let local = socket.local_addr()?;
            let task = kcp::listen(socket, s, shutdown, on_conn)?;
            Ok((local, task))
        }
        other => bail!("transport \"{other}\" does not use a UDP listener"),
    }
}

/// Binds the DomainSocket listener and starts accepting connections.
pub async fn listen_ds(
    settings: &StreamSettings,
    shutdown: watch::Receiver<bool>,
    on_conn: ConnHandler,
) -> Result<JoinHandle<()>> {
    ds::listen(settings, shutdown, on_conn).await
}

/// Binds the XHTTP listener and starts serving. Returns the bound address.
pub async fn listen_xhttp(
    listen: &str,
    port: u16,
    settings: Option<&StreamSettings>,
    shutdown: watch::Receiver<bool>,
    on_conn: ConnHandler,
) -> Result<SocketAddr> {
    xhttp::listen(listen, port, settings, shutdown, on_conn).await
}

/// Binds the listener for a transport that does not use the plain TCP accept
/// loop (mKCP, QUIC, DomainSocket, XHTTP). Returns the address to report (for
/// domain sockets, an unspecified placeholder).
pub async fn listen_special(
    listen: &str,
    port: u16,
    settings: Option<&StreamSettings>,
    shutdown: watch::Receiver<bool>,
    on_conn: ConnHandler,
) -> Result<SocketAddr> {
    let defaults = StreamSettings::default();
    let s = settings.unwrap_or(&defaults);
    if is_xhttp_transport(settings) {
        return xhttp::listen(listen, port, settings, shutdown, on_conn).await;
    }
    if is_datagram_transport(settings) {
        let (addr, _task) = listen_udp(listen, port, settings, shutdown, on_conn).await?;
        return Ok(addr);
    }
    if is_domainsocket_transport(settings) {
        let _task = ds::listen(s, shutdown, on_conn).await?;
        return Ok(ds::placeholder_addr());
    }
    bail!(
        "transport \"{}\" does not use the special listener",
        s.network()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(json: &str) -> StreamSettings {
        serde_json::from_str(json).expect("valid streamSettings JSON")
    }

    fn check(json: &str) -> Result<()> {
        validate_stream(&Some(parse(json)))
    }

    fn err(json: &str) -> String {
        format!("{:#}", check(json).expect_err("expected validation error"))
    }

    #[test]
    fn accepts_valid_networks() {
        let ok = [
            r#"{"network":"tcp"}"#,
            r#"{"network":"raw"}"#,
            r#"{"network":"ws","wsSettings":{"path":"/x"}}"#,
            r#"{"network":"httpupgrade","httpupgradeSettings":{"path":"/x"}}"#,
            r#"{"network":"grpc","grpcSettings":{"serviceName":"svc","multiMode":true}}"#,
            r#"{"network":"h2","security":"tls","httpSettings":{"path":"/h","host":["www.example.com"]}}"#,
            r#"{"network":"http","security":"tls","tlsSettings":{"serverName":"localhost","allowInsecure":true},"httpSettings":{"path":"/h"}}"#,
            r#"{"network":"xhttp","xhttpSettings":{"path":"/x","mode":"auto"}}"#,
            r#"{"network":"splithttp","splithttpSettings":{"path":"/x","mode":"packet-up"}}"#,
            r#"{"network":"xhttp","xhttpSettings":{"path":"/x","mode":"stream-up","extra":{"xPaddingBytes":{"from":100,"to":200}}}}"#,
            r#"{"network":"kcp","kcpSettings":{"mtu":1350,"tti":50}}"#,
            r#"{"network":"mkcp","kcpSettings":{"mtu":1350,"tti":50,"header":{"type":"srtp"},"seed":"hello"}}"#,
            r#"{"network":"quic","quicSettings":{"security":"aes-128-gcm","key":"k","header":{"type":"utp"}}}"#,
            r#"{"network":"quic","quicSettings":{"security":"none"}}"#,
            r#"{"network":"ds","dsSettings":{"path":"/tmp/x.sock"}}"#,
            r#"{"network":"domainsocket","dsSettings":{"path":"\\\\.\\pipe\\x"}}"#,
            r#"{"network":"tcp","finalmask":{"tcp":[{"type":"fragment","settings":{"length":{"from":1,"to":2},"delay":{"from":0,"to":0}}}]}}"#,
            r#"{"network":"tcp","finalmask":{"tcp":[{"type":"header-custom","settings":{"clients":[[{"type":"str","packet":"hello"}]],"servers":[]}}]}}"#,
            r#"{"network":"tcp","security":"tls","tlsSettings":{"serverName":"localhost"}}"#,
        ];
        for json in ok {
            if let Err(e) = check(json) {
                panic!("expected valid: {json}: {e}");
            }
        }
    }

    #[test]
    fn rejects_unknown_network_and_security() {
        assert!(err(r#"{"network":"hysteria2"}"#).contains("transport network \"hysteria2\""));
        assert!(err(r#"{"network":"tcp","security":"xtls"}"#).contains("stream security \"xtls\""));
        assert!(
            err(r#"{"network":"tcp","security":"reality"}"#).contains("requires realitySettings")
        );
        assert!(
            err(r#"{"network":"kcp","security":"reality","realitySettings":{},"kcpSettings":{"mtu":1350,"tti":50}}"#)
                .contains("not supported with transport network \"kcp\"")
        );
        assert!(err(
            r#"{"network":"tcp","security":"reality","realitySettings":{},"tlsSettings":{}}"#
        )
        .contains("cannot be combined with tlsSettings"));
    }

    #[test]
    fn rejects_h2_errors() {
        assert!(err(r#"{"network":"h2"}"#).contains("requires httpSettings"));
        assert!(err(r#"{"network":"h2","httpSettings":{"path":"/h"}}"#)
            .contains("requires security \"tls\" or \"reality\""));
        assert!(
            err(r#"{"network":"http","security":"tls","httpSettings":{}}"#)
                .contains("requires httpSettings.path")
        );
        assert!(
            err(r#"{"network":"h2","security":"tls","httpSettings":{"path":"/h","bogus":1}}"#)
                .contains("unsupported field(s)")
        );
        assert!(check(
            r#"{"network":"h2","security":"tls","httpSettings":{"path":"/h","method":"POST"}}"#
        )
        .is_ok());
    }

    #[test]
    fn rejects_xhttp_errors() {
        assert!(err(r#"{"network":"xhttp"}"#).contains("requires xhttpSettings"));
        assert!(
            err(r#"{"network":"xhttp","xhttpSettings":{"path":"/x","mode":"bogus"}}"#)
                .contains("xhttpSettings.mode \"bogus\"")
        );
        assert!(
            err(r#"{"network":"xhttp","xhttpSettings":{"path":"/x","extra":{"bogus":1}}}"#)
                .contains("unsupported field(s)")
        );
        assert!(
            err(r#"{"network":"xhttp","xhttpSettings":{"path":"/x","headers":{"Host":"a"}}}"#)
                .contains("must not contain \"host\"")
        );
        assert!(err(
            r#"{"network":"xhttp","xhttpSettings":{"path":"/x","xPaddingBytes":{"from":0,"to":0}}}"#
        )
        .contains("xPaddingBytes"));
        assert!(
            err(r#"{"network":"xhttp","xhttpSettings":{"path":"/x","downloadSettings":{}}}"#)
                .contains("unsupported field(s)")
        );
        assert!(err(
            r#"{"network":"xhttp","xhttpSettings":{"path":"/x"},"tlsSettings":{"alpn":["h3"]}}"#
        )
        .contains("HTTP/3"));
    }

    #[test]
    fn rejects_kcp_errors() {
        assert!(err(r#"{"network":"kcp"}"#).contains("requires kcpSettings"));
        assert!(err(r#"{"network":"kcp","kcpSettings":{"tti":50}}"#)
            .contains("requires kcpSettings.mtu"));
        assert!(err(r#"{"network":"kcp","kcpSettings":{"mtu":1350}}"#)
            .contains("requires kcpSettings.tti"));
        assert!(
            err(r#"{"network":"kcp","kcpSettings":{"mtu":100,"tti":50}}"#).contains("out of range")
        );
        assert!(
            err(r#"{"network":"kcp","kcpSettings":{"mtu":1350,"tti":5}}"#).contains("out of range")
        );
        assert!(err(
            r#"{"network":"kcp","kcpSettings":{"mtu":1350,"tti":50,"header":{"type":"dns"}}}"#
        )
        .contains("header.type \"dns\""));
        assert!(err(r#"{"network":"kcp","kcpSettings":{"mtu":1350,"tti":50,"header":{"type":"srtp","x":1}}}"#)
            .contains("unsupported field(s)"));
        assert!(
            err(r#"{"network":"kcp","kcpSettings":{"mtu":1350,"tti":50,"seed":""}}"#)
                .contains("seed")
        );
        assert!(
            err(r#"{"network":"kcp","kcpSettings":{"mtu":1350,"tti":50,"mtu2":1}}"#)
                .contains("unsupported field(s)")
        );
    }

    #[test]
    fn rejects_quic_errors() {
        assert!(err(r#"{"network":"quic"}"#).contains("requires quicSettings"));
        assert!(check(r#"{"network":"quic","quicSettings":{}}"#).is_ok());
        assert!(
            err(r#"{"network":"quic","quicSettings":{"security":"aes-128-gcm"}}"#)
                .contains("requires quicSettings.key")
        );
        assert!(
            err(r#"{"network":"quic","quicSettings":{"security":"bogus"}}"#)
                .contains("quicSettings.security \"bogus\"")
        );
        assert!(
            err(r#"{"network":"quic","quicSettings":{"header":{"type":"http"}}}"#)
                .contains("header.type \"http\"")
        );
        assert!(
            err(r#"{"network":"quic","quicSettings":{"alpn":"h3","tuning":1}}"#)
                .contains("unsupported field(s)")
        );
        assert!(
            err(r#"{"network":"quic","quicSettings":{},"security":"tls"}"#)
                .contains("requires tlsSettings")
        );
    }

    #[test]
    fn rejects_ds_and_grpc_errors() {
        assert!(err(r#"{"network":"ds"}"#).contains("requires dsSettings"));
        assert!(err(r#"{"network":"ds","dsSettings":{}}"#).contains("requires dsSettings.path"));
        assert!(
            err(r#"{"network":"ds","dsSettings":{"path":"/tmp/x","padding":true}}"#)
                .contains("padding")
        );
        assert!(
            err(r#"{"network":"ds","dsSettings":{"path":"/tmp/x","mode":"x"}}"#)
                .contains("unsupported field(s)")
        );
        assert!(
            err(r#"{"network":"grpc","grpcSettings":{"serviceName":"/custom/Tun"}}"#)
                .contains("custom paths")
        );
    }

    #[test]
    fn rejects_finalmask_errors() {
        assert!(
            err(r#"{"network":"tcp","finalmask":{"tcp":[{"type":"sudoku","settings":{}}]}}"#)
                .contains("not supported")
        );
        assert!(
            err(r#"{"network":"tcp","finalmask":{"udp":[{"type":"noise","settings":{}}]}}"#)
                .contains("finalmask.udp")
        );
        assert!(err(r#"{"network":"tcp","finalmask":{"bogus":[]}}"#).contains("unsupported field"));
        assert!(err(r#"{"network":"tcp","finalmask":{"tcp":[{"type":"fragment","settings":{"length":{"from":0,"to":0}}}]}}"#)
            .contains("length"));
        assert!(err(r#"{"network":"tcp","finalmask":{"tcp":[{"type":"fragment","settings":{"length":{"from":1,"to":2},"x":1}}]}}"#)
            .contains("unsupported field"));
        assert!(err(r#"{"network":"tcp","finalmask":{"tcp":[{"type":"header-custom","settings":{"clients":[[{"type":"str","packet":"a","rand":4}]]}}]}}"#)
            .contains("rand"));
        assert!(err(r#"{"network":"tcp","finalmask":{"tcp":[{"type":"header-custom","settings":{"clients":[[{"type":"str","packet":"a","transform":{"op":"x"}}]]}}]}}"#)
            .contains("transform"));
        assert!(err(r#"{"network":"tcp","finalmask":{"tcp":[{"type":"header-custom","settings":{"clients":[[{"type":"hex","packet":"zz"}]]}}]}}"#)
            .contains("hex"));
    }
}
