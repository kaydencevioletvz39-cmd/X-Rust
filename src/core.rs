use crate::accesslog::{AccessRecord, Logs};
use crate::address::{encode_target_socks, parse_target_socks, Address, Target};
use crate::config::{
    json_array, json_str, json_u16, Config, InboundConfig, OutboundConfig, StreamSettings,
};
use crate::protocol::http::{self, HttpInbound};
use crate::protocol::mux;
use crate::protocol::shadowsocks::{self, SsInbound, SsMethod, SsUdpClient, SsUdpReply};
use crate::protocol::socks::{self, Socks5Inbound};
use crate::protocol::ss_plugin;
use crate::protocol::trojan::{self, TrojanInbound};
use crate::protocol::users::{DynamicUser, UserStore};
use crate::protocol::vless::{self, VlessInbound};
use crate::protocol::vless_enc;
use crate::protocol::vmess::{self, VmessInbound};
use crate::protocol::{Accepted, InboundSession};
use crate::router::Router;
use crate::stats::{PolicySettings, Stats, TrafficReporter};
use crate::stream::{boxed, BoxStream};
use crate::transport;
use anyhow::anyhow;
use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::sync::RwLock;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch, Semaphore};
use tokio::task::JoinHandle;

fn users_from_accounts(settings: &Value) -> Result<HashMap<String, String>> {
    let mut users = HashMap::new();
    for item in json_array(settings, "accounts")
        .iter()
        .chain(json_array(settings, "users"))
    {
        let user = json_str(item, "user").or_else(|| json_str(item, "username"));
        let pass = json_str(item, "pass").or_else(|| json_str(item, "password"));
        if let (Some(u), Some(p)) = (user, pass) {
            users.insert(u.to_owned(), p.to_owned());
        }
    }
    Ok(users)
}

fn first_server(settings: &Value) -> Option<&Value> {
    json_array(settings, "vnext")
        .first()
        .or_else(|| json_array(settings, "servers").first())
        .or_else(|| settings.get("address").map(|_| settings))
}

fn server_target(server: &Value) -> Result<Target> {
    let address = json_str(server, "address").context("outbound server is missing \"address\"")?;
    let port = json_u16(server, "port").context("outbound server is missing a valid \"port\"")?;
    if port == 0 {
        bail!("outbound server port must not be zero");
    }
    Ok(Target::from_host_port(address, port))
}

fn first_credential(items: &[Value]) -> Option<(String, String)> {
    let first = items.first()?;
    let user = json_str(first, "user").or_else(|| json_str(first, "username"))?;
    let pass = json_str(first, "pass").or_else(|| json_str(first, "password"))?;
    Some((user.to_owned(), pass.to_owned()))
}

fn validate_stream(stream: &Option<StreamSettings>) -> Result<()> {
    // The transport whitelist, per-transport settings checks and the
    // security/transport cross-combination checks live in
    // `transport::validate_stream`.
    crate::transport::validate_stream(stream)
}

enum InboundKind {
    Socks(Arc<Socks5Inbound>),
    Http(Arc<HttpInbound>),
    Vless(Arc<VlessInbound>),
    Vmess(Arc<VmessInbound>),
    Trojan(Arc<TrojanInbound>),
    Shadowsocks(Arc<SsInbound>),
    /// Control-plane gRPC API inbound (`dokodemo-door` whose tag matches
    /// `api.tag`). Served by `crate::api`, never by the proxy dispatcher.
    Api,
}

struct Inbound {
    tag: String,
    listen: String,
    port: u16,
    kind: InboundKind,
    stream: Option<StreamSettings>,
    tcp_enabled: bool,
    udp_enabled: bool,
    /// VLESS Encryption (`decryption` setting) for VLESS inbounds.
    vless_enc: Option<Arc<vless_enc::ServerInstance>>,
    /// VLESS `settings.fallbacks` entries, matched in `handle_protocol_stream`
    /// when the first bytes are not a valid VLESS request. The Xray bucket
    /// inheritance is applied once when the table is built.
    fallbacks: FallbackTable,
    /// SIP003 plugin (`plugin` / `plugin_opts`) for Shadowsocks inbounds.
    ss_plugin: Option<(String, String)>,
    /// Dynamic credential table when the protocol handler implements
    /// `UserStore` (P1/P3 fill this in `build_inbound`; `None` means the
    /// gRPC `AlterInbound` path answers UNIMPLEMENTED for this inbound).
    users: Option<Arc<dyn UserStore>>,
    /// Effective sniffing settings for this inbound (Xray `sniffing`).
    sniffing: Option<crate::config::SniffingConfig>,
    /// Compiled `domainsExcluded` / `ipsExcluded` matchers for sniffing.
    sniff_exclusions: Option<crate::sniff::SniffExclusions>,
    /// Email of the only configured client, when an inbound has exactly one.
    /// Used as the traffic-counter/access-log identity for protocols whose
    /// `InboundSession` does not report the authenticated user yet (see
    /// `InboundSession::email`); with a single client there is no ambiguity.
    single_user_email: Option<String>,
}

enum OutboundKind {
    Freedom {
        domain_strategy: FreedomResolve,
    },
    Blackhole,
    Vless {
        server: Target,
        id: [u8; 16],
        flow: String,
        encryption: Option<Arc<vless_enc::ClientInstance>>,
    },
    Vmess {
        server: Target,
        id: [u8; 16],
        security: String,
    },
    Trojan {
        server: Target,
        password: String,
    },
    Shadowsocks {
        server: Target,
        method: SsMethod,
        password: String,
        plugin: Option<ss_plugin::SsPluginClient>,
    },
    Socks5 {
        server: Target,
        credentials: Option<(String, String)>,
    },
    Http {
        server: Target,
        credentials: Option<(String, String)>,
    },
    /// Xray-style selector: one outbound tag is active at a time.
    Selector {
        outbounds: Vec<String>,
        default: Option<String>,
    },
    /// Ordered TCP failover across sibling outbound tags.
    Fallback {
        outbounds: Vec<String>,
    },
    /// Round-robin delegation across sibling outbound tags.
    LoadBalance {
        outbounds: Vec<String>,
        counter: AtomicUsize,
    },
    /// Xray metrics pseudo-outbound: serves the expvar JSON endpoint on
    /// the routed stream instead of dialing anything.
    Metrics,
}

impl OutboundKind {
    /// Tags this outbound delegates to, plus the selector's configured
    /// default tag (which is required to be one of the listed tags).
    fn delegate_candidates(&self) -> Option<(&[String], Option<&str>)> {
        match self {
            Self::Selector { outbounds, default } => Some((outbounds, default.as_deref())),
            Self::Fallback { outbounds } | Self::LoadBalance { outbounds, .. } => {
                Some((outbounds, None))
            }
            _ => None,
        }
    }

    fn select_delegate(&self) -> Option<&str> {
        match self {
            Self::Selector { outbounds, default } => {
                Some(default.as_deref().unwrap_or_else(|| outbounds[0].as_str()))
            }
            Self::Fallback { outbounds } => Some(outbounds[0].as_str()),
            Self::LoadBalance { outbounds, counter } => {
                let index = counter.fetch_add(1, Ordering::Relaxed) % outbounds.len();
                Some(outbounds[index].as_str())
            }
            _ => None,
        }
    }
}

/// Fallback outbound candidates, used for ordered TCP failover.
fn fallback_candidates(kind: &OutboundKind) -> Option<&[String]> {
    match kind {
        OutboundKind::Fallback { outbounds } => Some(outbounds),
        _ => None,
    }
}

/// Xray freedom outbound `domainStrategy` (system resolver only: Force*
/// behaves like Use* because there is no built-in DNS component).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FreedomResolve {
    Default,
    V4Only,
    V6Only,
    PreferV4,
    PreferV6,
}

impl FreedomResolve {
    fn parse(raw: &str) -> Result<Self> {
        let s = raw.trim().to_ascii_lowercase();
        Ok(match s.as_str() {
            "" | "asis" | "useip" | "forceip" => Self::Default,
            "useipv4" | "forceipv4" => Self::V4Only,
            "useipv6" | "forceipv6" => Self::V6Only,
            "useipv4v6" | "forceipv4v6" => Self::PreferV4,
            "useipv6v4" | "forceipv6v4" => Self::PreferV6,
            _ => bail!(
                "unsupported freedom domainStrategy \"{raw}\" (supported: AsIs, UseIP, UseIPv4, UseIPv6, UseIPv4v6, UseIPv6v4, ForceIP, ForceIPv4, ForceIPv6, ForceIPv4v6, ForceIPv6v4)"
            ),
        })
    }
}

/// Resolves a target to candidate addresses ordered by the freedom
/// `domainStrategy`. IP targets are returned as-is.
async fn resolve_freedom(target: &Target, strategy: FreedomResolve) -> Result<Vec<SocketAddr>> {
    if let Some(ip) = target.address.ip() {
        return Ok(vec![SocketAddr::new(ip, target.port)]);
    }
    let domain = target.address.domain().unwrap_or_default();
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((domain, target.port))
        .await
        .with_context(|| format!("DNS lookup failed for {domain}"))?
        .collect();
    if addrs.is_empty() {
        bail!("DNS lookup returned no address for {domain}");
    }
    let v4: Vec<SocketAddr> = addrs.iter().copied().filter(|a| a.is_ipv4()).collect();
    let v6: Vec<SocketAddr> = addrs.iter().copied().filter(|a| a.is_ipv6()).collect();
    let ordered = match strategy {
        FreedomResolve::Default => addrs,
        FreedomResolve::V4Only => v4,
        FreedomResolve::V6Only => v6,
        FreedomResolve::PreferV4 => {
            let mut list = v4;
            list.extend(v6);
            list
        }
        FreedomResolve::PreferV6 => {
            let mut list = v6;
            list.extend(v4);
            list
        }
    };
    if ordered.is_empty() {
        bail!("no address for {domain} matches the configured domainStrategy");
    }
    Ok(ordered)
}

/// Parses Xray `sendThrough`: empty / unspecified addresses mean "no bind".
fn parse_send_through(raw: Option<&str>) -> Result<Option<IpAddr>> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let s = s.trim();
    if s.is_empty() {
        return Ok(None);
    }
    let ip: IpAddr = s
        .parse()
        .with_context(|| format!("sendThrough \"{s}\" is not an IP address"))?;
    if ip.is_unspecified() {
        return Ok(None);
    }
    Ok(Some(ip))
}

/// Connects to `remote` from a socket bound to `local` (`sendThrough`).
async fn connect_from(local: IpAddr, remote: SocketAddr) -> std::io::Result<TcpStream> {
    let socket = if remote.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    socket.bind(SocketAddr::new(local, 0))?;
    socket.connect(remote).await
}

struct Outbound {
    tag: String,
    kind: OutboundKind,
    stream: Option<StreamSettings>,
    mux: Option<MuxOutbound>,
    /// Xray `sendThrough`: source IP for outgoing sockets (freedom outbounds).
    send_through: Option<IpAddr>,
}

/// Mux client settings and the pool of live mux connections for one outbound.
struct MuxOutbound {
    concurrency: usize,
    xudp_concurrency: i32,
    udp443: Udp443Mode,
    tcp: tokio::sync::Mutex<Vec<Arc<mux::MuxClient>>>,
    udp: tokio::sync::Mutex<Vec<Arc<mux::MuxClient>>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Udp443Mode {
    Reject,
    Allow,
    Skip,
}

pub(crate) enum UdpTunnel {
    Direct(UdpSocket),
    Vless {
        reader: ReadHalf<BoxStream>,
        writer: WriteHalf<BoxStream>,
    },
    Shadowsocks {
        socket: UdpSocket,
        codec: Box<SsUdpClient>,
    },
    Trojan {
        reader: ReadHalf<BoxStream>,
        writer: WriteHalf<BoxStream>,
    },
    /// A datagram-oriented byte stream: one `read`/`write` is one datagram.
    /// Used for Mux.Cool UDP sub-streams and VMess UDP (command 2).
    Datagram {
        reader: ReadHalf<BoxStream>,
        writer: WriteHalf<BoxStream>,
    },
    /// SOCKS5 UDP ASSOCIATE outbound: datagrams carry the destination header
    /// and go over a relay UDP socket while the TCP control link stays open.
    Socks5Udp {
        socket: UdpSocket,
        _control: BoxStream,
        target: Target,
    },
}

pub(crate) enum UdpResponseSink {
    Channel(mpsc::Sender<(Target, Vec<u8>)>),
    Shadowsocks {
        reply: SsUdpReply,
        peer: SocketAddr,
        socket: Arc<UdpSocket>,
    },
    /// Replies framed as Mux.Cool `keep` frames for the mux server.
    Mux {
        tx: mpsc::Sender<Vec<u8>>,
        session_id: u16,
    },
}

impl UdpResponseSink {
    async fn send(&self, target: &Target, payload: &[u8]) -> Result<bool> {
        match self {
            Self::Channel(tx) => Ok(tx.send((target.clone(), payload.to_vec())).await.is_ok()),
            Self::Shadowsocks {
                reply,
                peer,
                socket,
            } => {
                let packet = reply.encode(target, payload)?;
                socket.send_to(&packet, *peer).await?;
                Ok(true)
            }
            Self::Mux { tx, session_id } => {
                let frame = mux::keep_udp_frame(*session_id, target, payload)?;
                Ok(tx.send(frame).await.is_ok())
            }
        }
    }
}

/// Pumps one connected UDP flow: queued application datagrams go to the
/// tunnel, datagrams coming back are tagged with the flow's destination.
pub(crate) async fn run_udp_flow(
    mut tunnel: UdpTunnel,
    target: Target,
    mut requests: mpsc::Receiver<Vec<u8>>,
    responses: UdpResponseSink,
    reporter: Option<TrafficReporter>,
) -> Result<()> {
    match &mut tunnel {
        UdpTunnel::Direct(socket) => {
            let socket: &UdpSocket = socket;
            let mut buf = vec![0u8; 65535];
            loop {
                tokio::select! {
                    request = requests.recv() => match request {
                        Some(data) => {
                            socket.send(&data).await?;
                            if let Some(r) = &reporter {
                                r.uplink(data.len() as u64);
                            }
                        }
                        None => break,
                    },
                    result = socket.recv(&mut buf) => {
                        let n = result?;
                        if !responses.send(&target, &buf[..n]).await? {
                            break;
                        }
                        if let Some(r) = &reporter {
                            r.downlink(n as u64);
                        }
                    }
                }
            }
        }
        UdpTunnel::Vless { reader, writer } => loop {
            tokio::select! {
                request = requests.recv() => match request {
                    Some(data) => {
                        vless::write_udp_packet(writer, &data).await?;
                        if let Some(r) = &reporter {
                            r.uplink(data.len() as u64);
                        }
                    }
                    None => break,
                },
                result = vless::read_udp_packet(reader) => {
                    let data = result?;
                    if !responses.send(&target, &data).await? {
                        break;
                    }
                    if let Some(r) = &reporter {
                        r.downlink(data.len() as u64);
                    }
                }
            }
        },
        UdpTunnel::Shadowsocks { socket, codec } => {
            let socket: &UdpSocket = socket;
            let mut buf = vec![0u8; 65535];
            loop {
                tokio::select! {
                    request = requests.recv() => match request {
                        Some(data) => {
                            let packet = codec.encode(&target, &data)?;
                            socket.send(&packet).await?;
                            if let Some(r) = &reporter {
                                r.uplink(data.len() as u64);
                            }
                        }
                        None => break,
                    },
                    result = socket.recv(&mut buf) => {
                        let n = result?;
                        let (source, payload) = codec.decode(&buf[..n])?;
                        if !responses.send(&source, &payload).await? {
                            break;
                        }
                        if let Some(r) = &reporter {
                            r.downlink(payload.len() as u64);
                        }
                    }
                }
            }
        }
        UdpTunnel::Trojan { reader, writer } => {
            // Keep the frame reader and writer in separate futures so a
            // select! wakeup on one side never cancels a half-read frame on
            // the other.
            let send = async {
                while let Some(data) = requests.recv().await {
                    trojan::write_udp_packet(writer, &target, &data).await?;
                    if let Some(r) = &reporter {
                        r.uplink(data.len() as u64);
                    }
                }
                Ok::<(), anyhow::Error>(())
            };
            let receive = async {
                loop {
                    let (source, data) = trojan::read_udp_packet(reader).await?;
                    if !responses.send(&source, &data).await? {
                        break;
                    }
                    if let Some(r) = &reporter {
                        r.downlink(data.len() as u64);
                    }
                }
                Ok::<(), anyhow::Error>(())
            };
            tokio::select! {
                result = send => result?,
                result = receive => result?,
            }
        }
        UdpTunnel::Datagram { reader, writer } => {
            let send = async {
                while let Some(data) = requests.recv().await {
                    mux::write_udp_packet(writer, &target, &data).await?;
                    if let Some(r) = &reporter {
                        r.uplink(data.len() as u64);
                    }
                }
                Ok::<(), anyhow::Error>(())
            };
            let receive = async {
                loop {
                    let data = mux::read_udp_packet(reader).await?;
                    if !responses.send(&target, &data).await? {
                        break;
                    }
                    if let Some(r) = &reporter {
                        r.downlink(data.len() as u64);
                    }
                }
                Ok::<(), anyhow::Error>(())
            };
            tokio::select! {
                result = send => result?,
                result = receive => result?,
            }
        }
        UdpTunnel::Socks5Udp {
            socket,
            _control,
            target: udp_target,
        } => {
            let mut buf = vec![0u8; 65535];
            loop {
                tokio::select! {
                    request = requests.recv() => match request {
                        Some(data) => {
                            let mut packet = vec![0, 0, 0];
                            packet.extend_from_slice(&encode_target_socks(udp_target)?);
                            packet.extend_from_slice(&data);
                            socket.send(&packet).await?;
                            if let Some(r) = &reporter {
                                r.uplink(data.len() as u64);
                            }
                        }
                        None => break,
                    },
                    result = socket.recv(&mut buf) => {
                        let n = result?;
                        if n < 4 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
                            continue;
                        }
                        let Ok((source, used)) = parse_target_socks(&buf[3..n]) else {
                            continue;
                        };
                        let payload = buf[3 + used..n].to_vec();
                        if !responses.send(&source, &payload).await? {
                            break;
                        }
                        if let Some(r) = &reporter {
                            r.downlink(payload.len() as u64);
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

pub struct Instance {
    inbounds: Vec<Arc<Inbound>>,
    outbounds: Vec<Outbound>,
    router: Router,
    stats: Arc<Stats>,
    policy: PolicySettings,
    /// Caps how many connections may be in the transport/protocol handshake
    /// phase at the same time; established connections do not hold a permit.
    handshake_sem: Arc<Semaphore>,
    logs: Logs,
    api_services: Vec<String>,
    user_stores: RwLock<HashMap<String, Arc<dyn UserStore>>>,
    /// Normalized metrics.tag when the metrics section is configured.
    metrics_tag: Option<String>,
    /// Socket address the metrics HTTP listener should bind, if listen is set.
    metrics_listen: Option<String>,
    started: Instant,
}

/// Maximum number of concurrent inbound handshakes (transport + protocol).
const MAX_CONCURRENT_HANDSHAKES: usize = 512;

/// Relay limits and buffer sizing derived from `policy.levels."0"`.
#[derive(Clone, Copy)]
struct RelayLimits {
    idle: Option<Duration>,
    uplink_only: Option<Duration>,
    downlink_only: Option<Duration>,
    buffer_size: usize,
}

/// Default relay buffer size used when `policy.levels."0".bufferSize` is 0.
const DEFAULT_RELAY_BUFFER: usize = 32 * 1024;

fn network_flags(settings: &Value) -> Result<(bool, bool)> {
    let Some(network) = settings.get("network") else {
        return Ok((true, true));
    };
    let mut names = Vec::new();
    match network {
        Value::String(s) => {
            names.extend(s.split(',').map(|v| v.trim().to_ascii_lowercase()));
        }
        Value::Array(items) => {
            for item in items {
                let name = item
                    .as_str()
                    .context("Shadowsocks network entries must be strings")?;
                names.push(name.trim().to_ascii_lowercase());
            }
        }
        Value::Null => return Ok((true, true)),
        _ => bail!("Shadowsocks network must be a string or array of strings"),
    }
    let mut tcp = false;
    let mut udp = false;
    for name in names {
        match name.as_str() {
            "" => {}
            "tcp" | "raw" => tcp = true,
            "udp" => udp = true,
            other => bail!("unsupported Shadowsocks network \"{other}\""),
        }
    }
    if !tcp && !udp {
        return Ok((true, true));
    }
    Ok((tcp, udp))
}

fn build_shadowsocks_inbound(settings: &Value) -> Result<SsInbound> {
    let users = if settings.get("clients").is_some() {
        json_array(settings, "clients")
    } else {
        json_array(settings, "users")
    };
    let top_method = json_str(settings, "method");
    let top_password = json_str(settings, "password");

    if let Some(method_name) = top_method {
        if let Ok(method) = SsMethod::parse(method_name) {
            if method.is_2022() {
                if !users.is_empty() {
                    if users.iter().any(|u| u.get("address").is_some()) {
                        let master = top_password
                            .context("Shadowsocks 2022 relay requires server \"password\"")?;
                        let mut destinations = Vec::with_capacity(users.len());
                        for user in users {
                            if json_str(user, "method").is_some() {
                                bail!("Shadowsocks 2022 relay clients must have an empty method");
                            }
                            let address = json_str(user, "address")
                                .context("Shadowsocks 2022 relay client is missing \"address\"")?;
                            let port = json_u16(user, "port").context(
                                "Shadowsocks 2022 relay client is missing a valid \"port\"",
                            )?;
                            if port == 0 {
                                bail!("Shadowsocks 2022 relay client port must not be zero");
                            }
                            let password = json_str(user, "password")
                                .context("Shadowsocks 2022 relay client is missing \"password\"")?;
                            let email = json_str(user, "email").unwrap_or("").to_owned();
                            destinations.push((
                                password.to_owned(),
                                Target::from_host_port(address, port),
                                email,
                            ));
                        }
                        return SsInbound::new_2022_relay(method, master, &destinations);
                    }
                    let master = top_password
                        .context("Shadowsocks 2022 multi-user requires server \"password\"")?;
                    let mut user_entries = Vec::with_capacity(users.len());
                    for user in users {
                        if json_str(user, "method").is_some() {
                            bail!("Shadowsocks 2022 multi-user clients must have an empty method");
                        }
                        let password = json_str(user, "password")
                            .context("Shadowsocks 2022 client is missing \"password\"")?;
                        let email = json_str(user, "email").unwrap_or("").to_owned();
                        user_entries.push((password.to_owned(), email));
                    }
                    return SsInbound::new_2022_multi_with_emails(method, master, &user_entries);
                }
                let password =
                    top_password.context("Shadowsocks 2022 inbound is missing \"password\"")?;
                return SsInbound::new(method, password);
            }
        }
    }

    if !users.is_empty() {
        let mut list = Vec::with_capacity(users.len());
        for user in users {
            let method =
                json_str(user, "method").context("Shadowsocks client is missing \"method\"")?;
            let password =
                json_str(user, "password").context("Shadowsocks client is missing \"password\"")?;
            let email = json_str(user, "email").unwrap_or("").to_owned();
            list.push((SsMethod::parse(method)?, password.to_owned(), email));
        }
        return SsInbound::new_multi_with_emails(&list);
    }

    let method_name = top_method.context("Shadowsocks inbound requires \"method\"")?;
    let password = top_password.context("Shadowsocks inbound requires \"password\"")?;
    SsInbound::new(SsMethod::parse(method_name)?, password)
}

/// Parses a SIP003 plugin declaration (`plugin` and `plugin_opts` /
/// `pluginOpts`). A `name;options` plugin string (SIP002 style) is accepted.
fn parse_plugin(obj: &Value) -> Option<(String, String)> {
    let raw = json_str(obj, "plugin")?;
    let (name, inline_opts) = match raw.split_once(';') {
        Some((n, o)) => (n.to_owned(), o.to_owned()),
        None => (raw.to_owned(), String::new()),
    };
    let opts = json_str(obj, "plugin_opts")
        .or_else(|| json_str(obj, "pluginOpts"))
        .unwrap_or("")
        .to_owned();
    let opts = if inline_opts.is_empty() {
        opts
    } else if opts.is_empty() {
        inline_opts
    } else {
        format!("{inline_opts};{opts}")
    };
    Some((name, opts))
}

/// One parsed entry of VLESS/Trojan `settings.fallbacks`.
#[derive(Clone, Debug)]
struct FallbackEntry {
    /// SNI (server name) to match; empty matches any.
    name: String,
    /// Negotiated ALPN to match; empty matches any.
    alpn: String,
    /// Exact HTTP path to match; empty means the default entry.
    path: String,
    dest: Target,
    /// PROXY protocol version sent to the fallback destination (0 = none).
    xver: u64,
}

/// Xray's `name -> alpn -> path` fallback table (`proxy/vless/inbound` and
/// `proxy/trojan/server` share the same structure). A later entry for the same
/// bucket wins, and the three inheritance passes are applied once here, when
/// the inbound is built, so a connection only does a few map lookups.
#[derive(Clone, Debug, Default)]
struct FallbackTable {
    entries: Vec<FallbackEntry>,
    /// `name -> alpn -> path -> index into entries`.
    map: BTreeMap<String, BTreeMap<String, BTreeMap<String, usize>>>,
}

impl FallbackTable {
    fn new(entries: Vec<FallbackEntry>) -> Self {
        let mut map: BTreeMap<String, BTreeMap<String, BTreeMap<String, usize>>> = BTreeMap::new();
        for (index, entry) in entries.iter().enumerate() {
            map.entry(entry.name.clone())
                .or_default()
                .entry(entry.alpn.clone())
                .or_default()
                .insert(entry.path.clone(), index);
        }
        // Pass 1: every named bucket gets every ALPN bucket of the default
        // name bucket (possibly an empty path map).
        if let Some(default_name) = map.get("") {
            let alpns: Vec<String> = default_name.keys().cloned().collect();
            for (name, apfb) in map.iter_mut() {
                if name.is_empty() {
                    continue;
                }
                for alpn in &alpns {
                    apfb.entry(alpn.clone()).or_default();
                }
            }
        }
        // Pass 2: within every name bucket, the default-ALPN paths are copied
        // into every named ALPN bucket (existing paths win).
        for apfb in map.values_mut() {
            let paths: Vec<(String, usize)> = match apfb.get("") {
                Some(default_alpn) => default_alpn
                    .iter()
                    .map(|(path, index)| (path.clone(), *index))
                    .collect(),
                None => continue,
            };
            for (alpn, pfb) in apfb.iter_mut() {
                if alpn.is_empty() {
                    continue;
                }
                for (path, index) in &paths {
                    pfb.entry(path.clone()).or_insert(*index);
                }
            }
        }
        // Pass 3: the default-name bucket's paths are copied into every named
        // bucket (existing paths win). Cloning the small default bucket first
        // keeps the mutable walk over `map` simple.
        if let Some(default_name) = map.get("").cloned() {
            for (name, apfb) in map.iter_mut() {
                if name.is_empty() {
                    continue;
                }
                for (alpn, pfb) in &default_name {
                    let target = apfb.entry(alpn.clone()).or_default();
                    for (path, index) in pfb {
                        target.entry(path.clone()).or_insert(*index);
                    }
                }
            }
        }
        Self { entries, map }
    }

    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Selects the fallback the way Xray's `Process` does:
    ///
    /// 1. name: exact (lowercased) bucket, else the longest configured name
    ///    that is a substring of the SNI, only when the table has more than
    ///    one name bucket (the default `""` bucket counts) or no default
    ///    bucket at all (`len(napfb) > 1 || napfb[""] == nil`), else `""`;
    /// 2. alpn: exact bucket, else `""`;
    /// 3. path: the request path when that ALPN bucket has more than one path
    ///    entry or no default (existing paths win), else `""`.
    ///
    /// A missing bucket at any level means "close the connection", the same
    /// as Xray's `failed to find the default "name"/"alpn"/"path" config`.
    fn pick(&self, prefix: &[u8], sni: Option<&str>, alpn: Option<&str>) -> Option<&FallbackEntry> {
        if self.map.is_empty() {
            return None;
        }
        let mut name = sni.map(str::to_ascii_lowercase).unwrap_or_default();
        let mut alpn = alpn.map(str::to_ascii_lowercase).unwrap_or_default();
        let substring = self.map.len() > 1 || !self.map.contains_key("");
        if substring && !name.is_empty() && !self.map.contains_key(&name) {
            let mut best: &str = "";
            for candidate in self.map.keys() {
                if !candidate.is_empty()
                    && name.contains(candidate.as_str())
                    && candidate.len() > best.len()
                {
                    best = candidate;
                }
            }
            name = best.to_owned();
        }
        if !self.map.contains_key(&name) {
            name.clear();
        }
        let apfb = self.map.get(&name)?;
        if !apfb.contains_key(&alpn) {
            alpn.clear();
        }
        let pfb = apfb.get(&alpn)?;
        let path = if pfb.len() > 1 || !pfb.contains_key("") {
            let path = http_request_path(prefix);
            if pfb.contains_key(&path) {
                path
            } else {
                String::new()
            }
        } else {
            String::new()
        };
        let index = *pfb.get(&path)?;
        self.entries.get(index)
    }
}

fn decryption_is_none(settings: &Value) -> bool {
    json_str(settings, "decryption")
        .map(|d| d.eq_ignore_ascii_case("none"))
        .unwrap_or(true)
}

/// Validates the inbound `sniffing` section: unknown fields and unknown
/// `destOverride` protocol names are configuration errors (like Xray), while
/// `quic` / `fakedns` are accepted as no-ops because this build only sniffs
/// TCP HTTP/TLS.
fn validate_sniffing(
    cfg: Option<&crate::config::SniffingConfig>,
) -> Result<Option<crate::sniff::SniffExclusions>> {
    let Some(s) = cfg else {
        return Ok(None);
    };
    if !s.extra.is_empty() {
        let keys: Vec<&str> = s.extra.keys().map(String::as_str).collect();
        bail!(
            "sniffing uses unsupported field(s): {} (supported: enabled, destOverride, domainsExcluded, ipsExcluded, metadataOnly, routeOnly)",
            keys.join(", ")
        );
    }
    for raw in &s.dest_override {
        match raw.to_ascii_lowercase().as_str() {
            "http" | "tls" | "https" | "ssl" | "quic" | "fakedns" | "fakedns+others" => {}
            _ => bail!("sniffing.destOverride has unknown protocol \"{raw}\""),
        }
    }
    Ok(Some(crate::sniff::compile_exclusions(s)?))
}

/// True for datagram sessions: VLESS `command = 2` (UDP), Trojan UDP
/// associate, SOCKS5 UDP associate and VMess UDP requests. Xray's HTTP/TLS
/// sniffers only run on TCP connections (`common/sniff/sniffer.go` carries
/// `net.Network_TCP`); UDP sessions get no sniffing here, so a datagram payload
/// can never override the route target. (The Trojan and SOCKS5 UDP sessions
/// are dispatched before the sniff point anyway; the predicate states the rule
/// for every datagram session.)
fn session_is_udp(session: &InboundSession) -> bool {
    matches!(
        session,
        InboundSession::VlessUdp | InboundSession::TrojanUdp | InboundSession::Socks5Udp { .. }
    ) || matches!(session, InboundSession::Vmess(s) if s.is_udp())
}

/// Source address of a peer in the textual form Xray's online map uses: a
/// bare IPv4 address (`203.0.113.5`) or a bracketed IPv6 address (`[2001:db8::1]`),
/// without the port (`sessionInbound.Source.Address.String()`).
fn client_ip(peer: Option<SocketAddr>) -> Option<String> {
    peer.map(|addr| match addr.ip() {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => format!("[{ip}]"),
    })
}

/// Xray's plain-HTTP inbound records its routing attributes from the parsed
/// request (`proxy/http/server.go`): `:method` is uppercased and `:path` is
/// `request.URL.Path` without the query string. The head sniffed from
/// `early_data` is the rewritten request Xray's sniffer sees too, so only
/// those two request-line fields need the inbound's normalisation.
///
/// Applied to both the attributes of a successful sniff result and to the
/// extra attributes [`crate::sniff::sniff_http_attrs`] returns when the
/// rewritten head has no usable `Host` (a client `Host:` line with an empty
/// value survives the rewrite, so the sniffer gets no domain).
fn normalise_plain_http_attrs(attrs: &mut BTreeMap<String, String>) {
    if let Some(method) = attrs.get_mut(":method") {
        *method = method.to_ascii_uppercase();
    }
    if let Some(path) = attrs.get_mut(":path") {
        if let Some(query) = path.find('?') {
            path.truncate(query);
        }
    }
}

fn plain_http_attrs(mut result: crate::sniff::SniffResult) -> crate::sniff::SniffResult {
    normalise_plain_http_attrs(&mut result.attrs);
    result
}

/// Routing attributes of the rewritten request head of the plain-HTTP
/// inbound. Xray's inbound records them from the parsed request
/// (`proxy/http/server.go:233-242`) unconditionally - whether or not sniffing
/// is enabled and whether or not the sniffer resolves a `Host`: `:method`
/// uppercased, `:path` as `request.URL.Path` (no query string) and every
/// header under its lowercased name. The sniffer does not overwrite them for a
/// plain-HTTP inbound (`common/protocol/http/sniff.go` skips attribute
/// recording when the content already carries attributes).
fn plain_http_inbound_attrs(head: &[u8]) -> BTreeMap<String, String> {
    let mut attrs = BTreeMap::new();
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split("\r\n");
    if let Some(request_line) = lines.next() {
        let mut parts = request_line.split(' ');
        let method = parts.next().unwrap_or("");
        let target = parts.next().unwrap_or("");
        if !method.is_empty() && !target.is_empty() {
            attrs.insert(":method".to_owned(), method.to_ascii_uppercase());
            attrs.insert(
                ":path".to_owned(),
                target.split('?').next().unwrap_or("").to_owned(),
            );
        }
    }
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((key, value)) = line.split_once(':') {
            attrs.insert(key.trim().to_ascii_lowercase(), value.trim().to_owned());
        }
    }
    attrs
}

/// The outcome of sniffing the first application bytes of one connection.
struct SniffedConnection {
    /// `sniff()`'s verdict. `None` means Xray's sniffer resolves no protocol:
    /// `RouteContext.protocol` stays unset and no destination override happens.
    result: Option<crate::sniff::SniffResult>,
    /// Xray-style routing attributes for the sniffed prefix when `result` is
    /// `None`: Xray's `SniffHTTP` fills `:method`, `:path` and the header
    /// lines before it reports `ErrNoClue`, so a Host-less or partial HTTP
    /// head and a malformed `Host` port still reach routing `attrs` rules.
    /// Empty when `result` is `Some` (its `attrs` carry them) or when the
    /// prefix is not HTTP.
    extra_attrs: BTreeMap<String, String>,
    /// Replays every byte inspected, exactly once.
    stream: BoxStream,
}

/// Sniffs the first application bytes of one connection and returns the sniff
/// result, the extra HTTP attributes recorded when no protocol was resolved,
/// and a stream that replays every byte inspected.
///
/// `early_data` is payload the inbound protocol handler already consumed and
/// that Xray's sniffer would see as part of the first application data:
///
/// * plain HTTP: the rewritten request head. It is complete on its own, so it
///   is sniffed directly and `early_data` is left intact for
///   `serve_http_plain` (which writes it upstream). The stream behind it is
///   only the body and is deliberately *not* sniffed.
/// * Shadowsocks 2022 and any other session: the first payload chunk. The
///   stream is wrapped in a [`crate::sniff::Replay`] that serves those bytes
///   first, and `early_data` is cleared so they are relayed exactly once
///   through the returned stream instead of being written twice.
///
/// The returned stream replays the complete sniffed prefix before the
/// remainder of the connection, so no byte is lost.
async fn sniff_connection(
    early_data: &mut Vec<u8>,
    stream: BoxStream,
    plain_http: bool,
) -> SniffedConnection {
    if plain_http {
        let result = crate::sniff::sniff(early_data).map(plain_http_attrs);
        let mut extra_attrs = if result.is_some() {
            BTreeMap::new()
        } else {
            crate::sniff::sniff_http_attrs(early_data)
        };
        normalise_plain_http_attrs(&mut extra_attrs);
        return SniffedConnection {
            result,
            extra_attrs,
            stream,
        };
    }
    let (prefix, stream): (Vec<u8>, BoxStream) = if early_data.is_empty() {
        let (prefix, replay) = crate::sniff::sniff_stream(
            stream,
            crate::sniff::SNIFF_TIMEOUT,
            crate::sniff::SNIFF_MAX_BYTES,
        )
        .await;
        let replay: BoxStream = Box::new(replay);
        (prefix, replay)
    } else {
        let prefix = std::mem::take(early_data);
        let (prefix, replay) = crate::sniff::sniff_stream(
            crate::sniff::Replay::new(prefix, stream),
            crate::sniff::SNIFF_TIMEOUT,
            crate::sniff::SNIFF_MAX_BYTES,
        )
        .await;
        let replay: BoxStream = Box::new(replay);
        (prefix, replay)
    };
    let result = crate::sniff::sniff(&prefix);
    // Xray records the HTTP attributes even when no valid `Host` makes the
    // sniff succeed: a Host-less or partial head, or a malformed `Host` port,
    // leaves `sniff()` with `None` while `:method`/`:path` and the header
    // lines stay available to routing `attrs` rules.
    let extra_attrs = if result.is_some() {
        BTreeMap::new()
    } else {
        crate::sniff::sniff_http_attrs(&prefix)
    };
    SniffedConnection {
        result,
        extra_attrs,
        stream,
    }
}

fn parse_fallback_dest(dest: &Value) -> Result<Target> {
    let target: Target = (|| -> Result<Target> {
        match dest {
            Value::Number(n) => {
                let p = n.as_u64().context("fallback dest port")?;
                let p = u16::try_from(p).context("fallback dest port out of range")?;
                Ok(Target::new(
                    Address::Ip(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
                    p,
                ))
            }
            Value::String(s) => {
                let s = s.trim();
                if let Some(rest) = s.strip_prefix('[') {
                    let (host, tail) = rest
                        .split_once(']')
                        .context("unterminated IPv6 fallback dest")?;
                    let port: u16 = tail
                        .strip_prefix(':')
                        .context("fallback dest needs a port")?
                        .parse()
                        .context("fallback dest port")?;
                    Ok(Target::new(
                        Address::Ip(host.parse().context("invalid IPv6 fallback dest")?),
                        port,
                    ))
                } else if let Some((host, port)) = s.rsplit_once(':') {
                    if host.is_empty() {
                        bail!("fallback dest host is empty");
                    }
                    let port: u16 = port.parse().context("fallback dest port")?;
                    Ok(Target::new(Address::parse(host), port))
                } else {
                    bail!("fallback dest must be \"host:port\" or a port number");
                }
            }
            _ => bail!("fallback dest must be a string or a port number"),
        }
    })()?;
    if target.port == 0 {
        bail!("fallback dest port must not be zero");
    }
    Ok(target)
}

/// Reads an optional string field of a `fallbacks` entry. Absent or `null` is
/// the empty string (Go's JSON decoder zero value); any other type is a
/// configuration error instead of silently widening the entry into a catch-all
/// (a numeric `name` must not become the default bucket, a numeric `path` must
/// not match every path).
fn fallback_string_field(entry: &Value, idx: usize, key: &str) -> Result<String> {
    match entry.get(key) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(s)) => Ok(s.clone()),
        Some(other) => bail!("fallbacks[{idx}].{key} must be a string, got {other}"),
    }
}

fn parse_fallbacks(settings: &Value) -> Result<Vec<FallbackEntry>> {
    let mut out = Vec::new();
    for (idx, entry) in json_array(settings, "fallbacks").iter().enumerate() {
        if !entry.is_object() {
            bail!("fallbacks[{idx}] must be an object");
        }
        for key in entry.as_object().map(|o| o.keys()).into_iter().flatten() {
            if !matches!(
                key.as_str(),
                "name" | "alpn" | "path" | "dest" | "xver" | "type"
            ) {
                bail!("fallbacks[{idx}] has unsupported field \"{key}\"");
            }
        }
        // Xray's Fallback proto carries a `type` (dialer network), normally
        // "tcp". Accept an absent/null/empty value as the default; reject
        // other networks explicitly instead of silently ignoring them. A unix
        // socket is a legitimate Xray fallback destination
        // (`infra/conf/vless.go:187-205` derives `type = "unix"` for an
        // absolute path or an `@abstract` name) but this build only relays
        // over TCP, so say that instead of "not supported (only tcp)".
        // `None`/empty `type` means Xray derives the network from `dest`: an
        // explicit `tcp` skips that derivation, so a `@name` or absolute-path
        // dest is only classified as unix when no type was configured.
        let type_is_tcp = match entry.get("type") {
            None | Some(Value::Null) => false,
            Some(Value::String(s)) if s.is_empty() => false,
            Some(Value::String(s)) if s.eq_ignore_ascii_case("tcp") => true,
            Some(Value::String(s)) if s.eq_ignore_ascii_case("unix") => {
                bail!("fallbacks[{idx}].type \"{s}\": unix sockets are not supported by this build")
            }
            Some(Value::String(s)) => {
                bail!("fallbacks[{idx}].type \"{s}\" is not supported (only \"tcp\")")
            }
            Some(_) => bail!("fallbacks[{idx}].type must be a string"),
        };
        // Xray stores the configured `name`/`alpn` verbatim and lowercases only
        // the runtime SNI/ALPN (`proxy/vless/inbound/inbound.go:333-334`), so a
        // mixed-case configured entry never matches a server name; do not fold
        // the configured strings here.
        let name = fallback_string_field(entry, idx, "name")?;
        let alpn = fallback_string_field(entry, idx, "alpn")?;
        let path = fallback_string_field(entry, idx, "path")?;
        // Xray: `if fb.Path != "" && fb.Path[0] != '/' { return error }`. A
        // path without the leading slash can never match a request target, so
        // accept it as a configuration error like Xray instead of leaving a
        // dead entry that silently routes to the default destination.
        if !path.is_empty() && !path.starts_with('/') {
            bail!("fallbacks[{idx}].path \"{path}\" must start with \"/\"");
        }
        // Xray unmarshals `xver` as a uint32: a string, float, negative number
        // or out-of-range value is a config error, never a silent 0 (which
        // would drop the PROXY header to the fallback destination).
        let xver = match entry.get("xver") {
            None | Some(Value::Null) => 0,
            Some(Value::Number(n)) => n
                .as_u64()
                .with_context(|| format!("fallbacks[{idx}].xver must be a non-negative integer"))?,
            Some(other) => bail!("fallbacks[{idx}].xver must be a number, got {other}"),
        };
        if xver > 2 {
            bail!("fallbacks[{idx}].xver {xver} is not supported (valid: 0, 1, 2)");
        }
        let dest_raw = entry
            .get("dest")
            .context(format!("fallbacks[{idx}] is missing \"dest\""))?;
        // Xray derives `type = "unix"` for a dest that is an absolute path or
        // starts with '@' (`infra/conf/vless.go:187-196`). Reject those with a
        // clear message before the address parser turns them into a domain.
        if !type_is_tcp {
            if let Some(s) = dest_raw.as_str() {
                let s = s.trim();
                if s.starts_with('@') || is_unix_socket_path(s) {
                    bail!(
                        "fallbacks[{idx}].dest \"{s}\" is a unix socket path: unix sockets are not supported by this build"
                    );
                }
            }
        }
        let dest =
            parse_fallback_dest(dest_raw).with_context(|| format!("fallbacks[{idx}].dest"))?;
        out.push(FallbackEntry {
            name,
            alpn,
            path,
            dest,
            xver,
        });
    }
    Ok(out)
}

fn fallback_dest_is_loopback(dest: &Target) -> bool {
    match dest.address {
        Address::Ip(ip) => ip.is_loopback(),
        Address::Domain(ref domain) => domain.eq_ignore_ascii_case("localhost"),
    }
}

/// True for a fallback dest that Xray classifies as a unix socket path: an
/// absolute path (`filepath.IsAbs`) or an `@abstract` name (handled by the
/// caller). Windows drive paths count as absolute on Windows only, the same
/// as Go's `filepath.IsAbs`.
fn is_unix_socket_path(s: &str) -> bool {
    s.starts_with('/') || std::path::Path::new(s).is_absolute()
}

/// Extracts the fallback bucket path from the first bytes of a connection the
/// way Xray's VLESS/Trojan fallback lookup does
/// (`proxy/vless/inbound/inbound.go:381-406`):
///
/// * only when at least 18 bytes were read and `byte[4] != '*'` (the h2c
///   guard);
/// * a `'/'` preceded by a `' '` at byte offsets 4..=8 (5..=9 one-based) -
///   the start of the request target for any method up to 7 bytes;
/// * the path is scanned from there until `'?'` or `' '` (both excluded), a
///   `'\r'`/`'\n'`, or byte 64 (the scan bound, "up to about 60" path bytes);
/// * otherwise the path is empty (the caller then selects the default bucket).
///
/// Xray checks the extracted string against the bucket map and falls back to
/// the default path when it is absent; [`FallbackTable::pick`] does the same
/// with the returned string. A non-UTF-8 path can never match a configured
/// (UTF-8) path bucket, so it maps to the empty string here.
fn http_request_path(prefix: &[u8]) -> String {
    if prefix.len() < 18 || prefix.get(4) == Some(&b'*') {
        return String::new();
    }
    let search = prefix.len().min(64);
    for i in 4..=8 {
        if prefix[i] == b'/' && prefix[i - 1] == b' ' {
            for j in (i + 1)..search {
                match prefix[j] {
                    b'\r' | b'\n' => return String::new(),
                    b'?' | b' ' => {
                        return std::str::from_utf8(&prefix[i..j])
                            .map(str::to_owned)
                            .unwrap_or_default();
                    }
                    _ => {}
                }
            }
            return String::new();
        }
    }
    String::new()
}

/// Peeks the VLESS request prefix (version + 16-byte user id) of a VLESS
/// inbound connection. Anything that is not a VLESS request for a known user
/// (wrong version byte, unknown UUID) is relayed to the matching fallback
/// destination instead. Returns `None` when the connection was consumed by
/// the fallback path (or closed), otherwise a stream replaying the peeked
/// bytes for the normal VLESS handshake.
async fn precheck_fallback(
    inbound: &Inbound,
    mut stream: BoxStream,
    peer: Option<SocketAddr>,
    local: Option<SocketAddr>,
    tls_meta: Option<crate::transport::tls::TlsClientMeta>,
) -> Result<Option<BoxStream>> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut prefix = Vec::with_capacity(17);
    let mut chunk = [0u8; 17];
    let mut definitive_wrong_version = false;
    loop {
        match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                let start = prefix.len();
                prefix.extend_from_slice(&chunk[..n]);
                if start == 0 {
                    definitive_wrong_version = prefix[0] != crate::protocol::vless::VLESS_VERSION;
                }
            }
            Ok(Err(e)) => return Err(e).context("fallback precheck read"),
            Err(_) => {
                tracing::debug!(inbound = %inbound.tag, "fallback precheck timed out");
                break;
            }
        }
        if prefix.len() >= 17 || definitive_wrong_version {
            break;
        }
    }
    if prefix.is_empty() {
        return Ok(None);
    }
    if prefix
        .first()
        .copied()
        .is_some_and(|b| b == crate::protocol::vless::VLESS_VERSION)
    {
        if prefix.len() < 17 {
            // A partial VLESS header is still a plausible proxy request:
            // replay every byte to the protocol handler instead of dropping
            // it or handing it to the fallback destination.
            let replay = crate::sniff::Replay::new(prefix, stream);
            return Ok(Some(Box::new(replay)));
        }
        let id: [u8; 16] = prefix[1..17].try_into().expect("17-byte prefix");
        if matches!(&inbound.kind, InboundKind::Vless(h) if h.account_for(&id).is_ok()) {
            let replay = crate::sniff::Replay::new(prefix, stream);
            return Ok(Some(Box::new(replay)));
        }
    }
    // Wrong version or a complete header for an unknown UUID is an
    // unambiguous non-VLESS request. Gather enough bytes for an HTTP request
    // path (if any) and relay to the matching fallback destination.
    prefix.truncate(17);
    extend_prefix_until_crlf_at(&mut prefix, &mut stream, deadline).await;
    relay_fallback(inbound, prefix, stream, peer, local, tls_meta.as_ref()).await?;
    Ok(None)
}

/// True while `prefix` could still be the start of a Trojan password frame:
/// 56 ASCII-hex characters followed by CRLF.
fn trojan_prefix_plausible(prefix: &[u8]) -> bool {
    let hex_len = prefix.len().min(56);
    if prefix[..hex_len].iter().any(|b| !b.is_ascii_hexdigit()) {
        return false;
    }
    if prefix.len() > 56 && prefix[56] != b'\r' {
        return false;
    }
    if prefix.len() > 57 && prefix[57] != b'\n' {
        return false;
    }
    true
}

/// Peeks the Trojan password frame (56 hex characters + CRLF). A connection
/// that is not a Trojan request for a known password is relayed to the
/// matching fallback destination.
async fn precheck_trojan_fallback(
    inbound: &Inbound,
    mut stream: BoxStream,
    peer: Option<SocketAddr>,
    local: Option<SocketAddr>,
    tls_meta: Option<crate::transport::tls::TlsClientMeta>,
) -> Result<Option<BoxStream>> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut prefix: Vec<u8> = Vec::with_capacity(58);
    let mut buf = [0u8; 58];
    loop {
        match tokio::time::timeout_at(deadline, stream.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => prefix.extend_from_slice(&buf[..n]),
            Ok(Err(e)) => return Err(e).context("fallback precheck read"),
            Err(_) => {
                tracing::debug!(inbound = %inbound.tag, "fallback precheck timed out");
                break;
            }
        }
        if prefix.len() >= 58 || !trojan_prefix_plausible(&prefix) {
            break;
        }
    }
    if prefix.is_empty() {
        return Ok(None);
    }
    if trojan_prefix_plausible(&prefix) && prefix.len() < 58 {
        // Incomplete but still plausible Trojan password frame: hand every
        // byte back to the Trojan protocol handler; never send a valid but
        // fragmented client prefix to the fallback destination.
        let replay = crate::sniff::Replay::new(prefix, stream);
        return Ok(Some(Box::new(replay)));
    }
    let known_password = if prefix.len() >= 58 && prefix[56] == b'\r' && prefix[57] == b'\n' {
        let mut hash = [0u8; 56];
        hash.copy_from_slice(&prefix[..56]);
        matches!(&inbound.kind, InboundKind::Trojan(h) if h.matches_password_hash(&hash))
    } else {
        false
    };
    if known_password {
        let replay = crate::sniff::Replay::new(prefix, stream);
        return Ok(Some(Box::new(replay)));
    }
    prefix.truncate(58);
    extend_prefix_until_crlf_at(&mut prefix, &mut stream, deadline).await;
    relay_fallback(inbound, prefix, stream, peer, local, tls_meta.as_ref()).await?;
    Ok(None)
}

/// Reads up to 512 more bytes (100 ms, bounded by `deadline`) until a CRLF is
/// seen, for HTTP path matching in fallback selection.
async fn extend_prefix_until_crlf_at(
    prefix: &mut Vec<u8>,
    stream: &mut BoxStream,
    deadline: tokio::time::Instant,
) {
    if prefix.windows(2).any(|w| w == b"\r\n") {
        return;
    }
    let mut extra = [0u8; 512];
    let mut total = 0usize;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let wait = remaining.min(Duration::from_millis(100));
        if wait.is_zero() {
            break;
        }
        match tokio::time::timeout(wait, stream.read(&mut extra[total..])).await {
            Ok(Ok(n)) if n > 0 => {
                total += n;
                if extra[..total].windows(2).any(|w| w == b"\r\n") || total >= extra.len() {
                    break;
                }
            }
            _ => break,
        }
    }
    prefix.extend_from_slice(&extra[..total]);
}

async fn relay_fallback(
    inbound: &Inbound,
    prefix: Vec<u8>,
    stream: BoxStream,
    peer: Option<SocketAddr>,
    local: Option<SocketAddr>,
    tls_meta: Option<&crate::transport::tls::TlsClientMeta>,
) -> Result<()> {
    let sni = tls_meta.and_then(|m| m.sni.as_deref());
    let alpn = tls_meta.and_then(|m| m.alpn.as_deref());
    let Some(entry) = inbound.fallbacks.pick(&prefix, sni, alpn) else {
        tracing::debug!(
            inbound = %inbound.tag,
            "non-proxy bytes with no matching fallback entry; closing"
        );
        return Ok(());
    };
    let addr = entry
        .dest
        .resolve()
        .await
        .with_context(|| format!("resolve fallback dest {}", entry.dest))?;
    let dest = TcpStream::connect(addr)
        .await
        .with_context(|| format!("connect fallback dest {}", entry.dest))?;
    let _ = dest.set_nodelay(true);
    if entry.xver != 0 {
        let mut dest = dest;
        dest.write_all(&fallback_proxy_header(entry.xver, peer, local))
            .await
            .with_context(|| format!("write PROXY header to fallback dest {}", entry.dest))?;
        let client: BoxStream = Box::new(crate::sniff::Replay::new(prefix, stream));
        let result = relay(client, boxed(dest)).await;
        tracing::debug!(
            inbound = %inbound.tag,
            dest = %entry.dest,
            "fallback relay ended"
        );
        result?;
        return Ok(());
    }
    let client: BoxStream = Box::new(crate::sniff::Replay::new(prefix, stream));
    let result = relay(client, boxed(dest)).await;
    tracing::debug!(
        inbound = %inbound.tag,
        dest = %entry.dest,
        "fallback relay ended"
    );
    result?;
    Ok(())
}

fn fallback_proxy_header(
    xver: u64,
    peer: Option<SocketAddr>,
    local: Option<SocketAddr>,
) -> Vec<u8> {
    match xver {
        1 => match (peer, local) {
            (Some(p), Some(l)) if p.is_ipv4() && l.is_ipv4() => format!(
                "PROXY TCP4 {} {} {} {}\r\n",
                p.ip(),
                l.ip(),
                p.port(),
                l.port()
            )
            .into_bytes(),
            (Some(p), Some(l)) if p.is_ipv6() && l.is_ipv6() => format!(
                "PROXY TCP6 {} {} {} {}\r\n",
                p.ip(),
                l.ip(),
                p.port(),
                l.port()
            )
            .into_bytes(),
            _ => b"PROXY UNKNOWN\r\n".to_vec(),
        },
        2 => {
            let mut out = b"\r\n\r\n\x00\r\nQUIT\n".to_vec();
            match (peer, local) {
                (Some(p), Some(l)) if p.is_ipv4() && l.is_ipv4() => {
                    out.extend_from_slice(&[0x21, 0x11, 0x00, 0x0c]);
                    if let (IpAddr::V4(pip), IpAddr::V4(lip)) = (p.ip(), l.ip()) {
                        out.extend_from_slice(&pip.octets());
                        out.extend_from_slice(&lip.octets());
                    }
                    out.extend_from_slice(&p.port().to_be_bytes());
                    out.extend_from_slice(&l.port().to_be_bytes());
                }
                (Some(p), Some(l)) if p.is_ipv6() && l.is_ipv6() => {
                    out.extend_from_slice(&[0x21, 0x21, 0x00, 0x24]);
                    if let (IpAddr::V6(pip), IpAddr::V6(lip)) = (p.ip(), l.ip()) {
                        out.extend_from_slice(&pip.octets());
                        out.extend_from_slice(&lip.octets());
                    }
                    out.extend_from_slice(&p.port().to_be_bytes());
                    out.extend_from_slice(&l.port().to_be_bytes());
                }
                _ => out.extend_from_slice(&[0x20, 0x00, 0x00, 0x00]),
            }
            out
        }
        _ => Vec::new(),
    }
}

/// Shared settings parser for the selector, fallback and load-balance
/// outbounds. Every candidate must be a non-empty string; duplicate tags are
/// rejected so that selection stays deterministic. Runtime tag existence is
/// checked after all outbounds have been built.
fn delegate_outbound_tags(
    settings: &Value,
    protocol: &str,
    tag: &str,
    allow_default: bool,
) -> Result<(Vec<String>, Option<String>)> {
    let raw = json_array(settings, "outbounds");
    if raw.is_empty() {
        bail!("{protocol} outbound \"{tag}\" requires a non-empty \"outbounds\" array");
    }
    let mut outbounds = Vec::with_capacity(raw.len());
    let mut seen = HashSet::new();
    for (idx, item) in raw.iter().enumerate() {
        let name = item.as_str().map(str::trim).unwrap_or("");
        if name.is_empty() {
            bail!("{protocol} outbound \"{tag}\" has an empty outbounds[{idx}] tag");
        }
        if !seen.insert(name) {
            bail!("{protocol} outbound \"{tag}\" lists duplicate outbound tag \"{name}\"");
        }
        outbounds.push(name.to_owned());
    }
    let default = match settings.get("default") {
        Some(Value::String(s)) if allow_default => {
            let s = s.trim();
            if s.is_empty() {
                None
            } else if !seen.contains(s) {
                bail!("selector outbound \"{tag}\" default \"{s}\" is not listed in outbounds");
            } else {
                Some(s.to_owned())
            }
        }
        Some(Value::Null) | None => None,
        Some(Value::String(s)) => {
            bail!("outbound \"{tag}\" default \"{s}\" is only valid on selector outbounds")
        }
        Some(_) => bail!("outbound \"{tag}\" default must be a string"),
    };
    Ok((outbounds, default))
}

/// Follows selector / fallback / load-balance delegation until a concrete
/// outbound is reached. A `fallback` outbound is followed to its first
/// candidate (`select_delegate`); this is the UDP path, where a datagram tunnel
/// has no ordered failover (see `dial_udp`). TCP dials use
/// [`resolve_tcp_delegation`] so the ordered failover can run.
///
/// Delegation is bounded by the number of configured outbounds (cycles are
/// rejected at configuration load); the selected sibling outbound owns its own
/// mux pool and its own fallback chain.
fn resolve_outbound_delegation<'a>(
    outbounds: &'a [Outbound],
    tag: &'a str,
) -> Result<(&'a Outbound, &'a str)> {
    let mut outbound = outbounds
        .iter()
        .find(|o| o.tag == tag)
        .with_context(|| format!("outbound \"{tag}\" not found"))?;
    let mut current_tag = tag;
    for _ in 0..outbounds.len() {
        let Some(next_tag) = outbound.kind.select_delegate() else {
            return Ok((outbound, current_tag));
        };
        current_tag = next_tag;
        outbound = outbounds
            .iter()
            .find(|o| o.tag == current_tag)
            .with_context(|| format!("outbound \"{current_tag}\" not found"))?;
    }
    bail!("outbound delegation cycle detected at \"{current_tag}\"")
}

/// Follows selector / load-balance delegation until a concrete outbound or a
/// `fallback` outbound is reached. Stopping *at* the `fallback` outbound is
/// what lets `dial_inner_step` try its candidates in order: resolving through
/// it here would return its first candidate and the failover loop would never
/// see a `Fallback` kind.
///
/// Cycles are rejected when the configuration is loaded
/// ([`validate_delegation_cycles`]); the loop bound keeps a malformed runtime
/// graph from spinning.
fn resolve_tcp_delegation<'a>(
    outbounds: &'a [Outbound],
    tag: &'a str,
) -> Result<(&'a Outbound, &'a str)> {
    let mut outbound = outbounds
        .iter()
        .find(|o| o.tag == tag)
        .with_context(|| format!("outbound \"{tag}\" not found"))?;
    let mut current_tag = tag;
    for _ in 0..outbounds.len() {
        if matches!(outbound.kind, OutboundKind::Fallback { .. }) {
            return Ok((outbound, current_tag));
        }
        let Some(next_tag) = outbound.kind.select_delegate() else {
            return Ok((outbound, current_tag));
        };
        current_tag = next_tag;
        outbound = outbounds
            .iter()
            .find(|o| o.tag == current_tag)
            .with_context(|| format!("outbound \"{current_tag}\" not found"))?;
    }
    bail!("outbound delegation cycle detected at \"{current_tag}\"")
}

/// Rejects delegation cycles (selector / fallback / load-balance chains) at
/// configuration load, so `x-rust check` fails instead of the first dial
/// reporting "outbound delegation cycle detected".
fn validate_delegation_cycles(outbounds: &[Outbound]) -> Result<()> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Mark {
        Active,
        Done,
    }
    fn visit<'a>(
        outbounds: &'a [Outbound],
        tag: &'a str,
        marks: &mut HashMap<&'a str, Mark>,
        stack: &mut Vec<&'a str>,
    ) -> Result<()> {
        match marks.get(tag).copied() {
            Some(Mark::Done) => return Ok(()),
            Some(Mark::Active) => {
                let start = stack.iter().position(|seen| *seen == tag).unwrap_or(0);
                let mut chain: Vec<&str> = stack[start..].to_vec();
                chain.push(tag);
                bail!("outbound delegation cycle detected: {}", chain.join(" -> "));
            }
            None => {}
        }
        marks.insert(tag, Mark::Active);
        stack.push(tag);
        let outbound = outbounds
            .iter()
            .find(|o| o.tag == tag)
            .with_context(|| format!("outbound \"{tag}\" not found"))?;
        if let Some((candidates, _)) = outbound.kind.delegate_candidates() {
            for candidate in candidates {
                visit(outbounds, candidate, marks, stack)?;
            }
        }
        stack.pop();
        marks.insert(tag, Mark::Done);
        Ok(())
    }
    let mut marks: HashMap<&str, Mark> = HashMap::new();
    for outbound in outbounds {
        let mut stack = Vec::new();
        visit(outbounds, &outbound.tag, &mut marks, &mut stack)?;
    }
    Ok(())
}

fn build_inbound(cfg: &InboundConfig, index: usize) -> Result<Inbound> {
    validate_stream(&cfg.stream_settings)?;
    let sniff_exclusions = validate_sniffing(cfg.sniffing.as_ref())?;
    if let Some(s) = &cfg.stream_settings {
        match s.security() {
            "tls" => {
                let tls = s.tls_settings.clone().unwrap_or_default();
                crate::transport::tls::validate_server(&tls)?;
            }
            "reality" => {
                let rs = s
                    .reality_settings
                    .as_ref()
                    .context("stream security \"reality\" requires realitySettings")?;
                crate::transport::reality::validate_server(rs)?;
            }
            _ => {}
        }
    }
    let tag = cfg
        .tag
        .clone()
        .unwrap_or_else(|| format!("inbound-{index}"));
    let settings = &cfg.settings;
    let mut tcp_enabled = true;
    let mut udp_enabled = false;
    let mut vless_enc = None;
    let mut fallbacks: Vec<FallbackEntry> = Vec::new();
    let mut ss_plugin = None;
    let mut log_untrusted_fallback = false;
    let kind = match cfg.protocol.to_ascii_lowercase().as_str() {
        "socks" | "socks5" => {
            let users = users_from_accounts(settings)?;
            InboundKind::Socks(Arc::new(Socks5Inbound::new(users)))
        }
        "http" => {
            let users = users_from_accounts(settings)?;
            InboundKind::Http(Arc::new(HttpInbound::new(users)))
        }
        "vless" => {
            fallbacks = parse_fallbacks(settings)?;
            if !fallbacks.is_empty() && !decryption_is_none(settings) {
                bail!("VLESS fallbacks cannot be combined with VLESS Encryption in this build");
            }
            log_untrusted_fallback = !fallbacks.is_empty();
            let decryption = json_str(settings, "decryption").unwrap_or("none");
            if !decryption.eq_ignore_ascii_case("none") {
                vless_enc = Some(Arc::new(
                    vless_enc::ServerInstance::parse(decryption)
                        .context("VLESS inbound \"decryption\"")?,
                ));
            }
            let security = cfg
                .stream_settings
                .as_ref()
                .map(|s| s.security().to_owned())
                .unwrap_or_else(|| "none".to_owned());
            let network = cfg
                .stream_settings
                .as_ref()
                .map(|s| s.network().to_owned())
                .unwrap_or_else(|| "tcp".to_owned());
            let mut users = Vec::new();
            for client in json_array(settings, "clients") {
                let id = json_str(client, "id").context("VLESS client is missing \"id\"")?;
                let flow = json_str(client, "flow").unwrap_or("");
                crate::transport::vision::validate_flow_combination(
                    flow, &security, &network,
                )?;
                let email = json_str(client, "email").unwrap_or("").to_owned();
                let parsed = vless::parse_uuid(id)?;
                users.push((
                    parsed,
                    email,
                    crate::transport::vision::normalize_flow(flow)?.to_owned(),
                ));
            }
            // An empty client list is allowed (like Xray): users can be added
            // at runtime through `HandlerService.AlterInbound` / AddUser. An
            // empty user table rejects every connection until then.
            InboundKind::Vless(Arc::new(VlessInbound::new_with_users(users)))
        }
        "vmess" => {
            let mut users = Vec::new();
            for client in json_array(settings, "clients") {
                let id = json_str(client, "id").context("VMess client is missing \"id\"")?;
                let email = json_str(client, "email").unwrap_or("").to_owned();
                users.push((vless::parse_uuid(id)?, email));
            }
            // Empty client list is allowed; users can be added via AddUser.
            InboundKind::Vmess(Arc::new(VmessInbound::new_with_users(users)))
        }
        "trojan" => {
            fallbacks = parse_fallbacks(settings)?;
            log_untrusted_fallback = !fallbacks.is_empty();
            let mut users = Vec::new();
            for client in json_array(settings, "clients") {
                let pw = json_str(client, "password").context("Trojan client is missing \"password\"")?;
                if let Some(flow) = json_str(client, "flow") {
                    bail!(
                        "Trojan client flow \"{flow}\" is not supported by this build (Xray v26.11.9 removed Trojan flow; use VLESS with flow instead)"
                    );
                }
                let email = json_str(client, "email").unwrap_or("").to_owned();
                users.push((pw.to_owned(), email));
            }
            // Empty client list is allowed; users can be added via AddUser.
            InboundKind::Trojan(Arc::new(TrojanInbound::new_with_users(users)))
        }
        "shadowsocks" | "ss" => {
            let handler = build_shadowsocks_inbound(settings)?;
            let (tcp, udp) = network_flags(settings)?;
            tcp_enabled = tcp;
            udp_enabled = udp;
            if let Some((plugin, opts)) = parse_plugin(settings) {
                if udp_enabled {
                    bail!(
                        "Shadowsocks SIP003 plugin \"{plugin}\" only forwards TCP; set settings.network to \"tcp\""
                    );
                }
                ss_plugin = Some((plugin, opts));
            }
            InboundKind::Shadowsocks(Arc::new(handler))
        }
        "dokodemo-door" => {
            // The only dokodemo-door use supported by this build is Xray's
            // control-plane API inbound; `Instance::from_config` verifies that
            // its tag matches `api.tag` and rejects every other dokodemo-door.
            if settings
                .get("followRedirect")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                bail!("dokodemo-door followRedirect is not supported by this build");
            }
            if let Some(network) = json_str(settings, "network") {
                if !network.eq_ignore_ascii_case("tcp") {
                    bail!(
                        "dokodemo-door network \"{network}\" is not supported by this build (only the API inbound over TCP is implemented)"
                    );
                }
            }
            InboundKind::Api
        }
        other => bail!(
            "inbound protocol \"{other}\" is not supported by this build (supported: socks, http, vless, vmess, trojan, shadowsocks)"
        ),
    };
    if log_untrusted_fallback
        && fallbacks
            .iter()
            .any(|entry| !fallback_dest_is_loopback(&entry.dest))
    {
        tracing::warn!(
            inbound = %tag,
            "inbound fallbacks include a non-loopback destination: this port exposes an unauthenticated TCP relay to that destination for clients that fail protocol authentication"
        );
    }
    // Build Xray's `name -> alpn -> path` lookup table (with the bucket
    // inheritance applied) once per inbound instead of per connection.
    let fallbacks = FallbackTable::new(fallbacks);
    let users = user_store_for(&kind);
    Ok(Inbound {
        tag,
        listen: cfg.listen.clone(),
        port: cfg.port,
        single_user_email: single_client_email(settings, &kind),
        sniffing: cfg.sniffing.clone(),
        sniff_exclusions,
        kind,
        stream: cfg.stream_settings.clone(),
        tcp_enabled,
        udp_enabled,
        vless_enc,
        fallbacks,
        ss_plugin,
        users,
    })
}

/// Dynamic credential table of a protocol inbound, when its handler
/// implements `UserStore`. Socks/HTTP/API inbounds have none, so `AlterInbound`
/// answers `UNIMPLEMENTED` for them.
fn user_store_for(kind: &InboundKind) -> Option<Arc<dyn UserStore>> {
    match kind {
        InboundKind::Vless(h) => Some(h.clone()),
        InboundKind::Vmess(h) => Some(h.clone()),
        InboundKind::Trojan(h) => Some(h.clone()),
        InboundKind::Shadowsocks(h) => Some(h.clone()),
        InboundKind::Socks(_) | InboundKind::Http(_) | InboundKind::Api => None,
    }
}

fn build_mux(cfg: &OutboundConfig) -> Result<Option<MuxOutbound>> {
    let Some(m) = &cfg.mux else {
        return Ok(None);
    };
    let udp443 = match m.xudp_proxy_udp443.as_str() {
        "" | "reject" => Udp443Mode::Reject,
        "allow" => Udp443Mode::Allow,
        "skip" => Udp443Mode::Skip,
        other => bail!("unknown \"xudpProxyUDP443\": {other} (supported: reject, allow, skip)"),
    };
    if !m.enabled || m.concurrency < 0 {
        return Ok(None);
    }
    let protocol = cfg.protocol.to_ascii_lowercase();
    if !matches!(protocol.as_str(), "vless" | "vmess" | "trojan") {
        bail!(
            "mux is not supported by this build for outbound protocol \"{}\" (supported: vless, vmess, trojan)",
            cfg.protocol
        );
    }
    let concurrency = if m.concurrency == 0 {
        8
    } else {
        m.concurrency as usize
    };
    Ok(Some(MuxOutbound {
        concurrency,
        xudp_concurrency: m.xudp_concurrency,
        udp443,
        tcp: tokio::sync::Mutex::new(Vec::new()),
        udp: tokio::sync::Mutex::new(Vec::new()),
    }))
}

/// Email of the only configured client of an inbound, if there is exactly
/// one. Multi-user inbounds return `None`: their identity comes from the
/// protocol handler (`InboundSession::email`).
fn single_client_email(settings: &Value, kind: &InboundKind) -> Option<String> {
    match kind {
        InboundKind::Vless(_) | InboundKind::Vmess(_) | InboundKind::Trojan(_) => {
            let clients = json_array(settings, "clients");
            if clients.len() == 1 {
                json_str(&clients[0], "email").map(str::to_owned)
            } else {
                None
            }
        }
        InboundKind::Shadowsocks(_) => {
            let clients = json_array(settings, "clients");
            if clients.len() == 1 {
                json_str(&clients[0], "email").map(str::to_owned)
            } else if clients.is_empty() {
                json_str(settings, "email").map(str::to_owned)
            } else {
                None
            }
        }
        InboundKind::Socks(_) | InboundKind::Http(_) | InboundKind::Api => None,
    }
}

fn build_outbound(cfg: &OutboundConfig, index: usize) -> Result<Outbound> {
    validate_stream(&cfg.stream_settings)?;
    if let Some(s) = &cfg.stream_settings {
        match s.security() {
            "tls" => {
                let tls = s.tls_settings.clone().unwrap_or_default();
                crate::transport::tls::validate_client(&tls)?;
            }
            "reality" => {
                let rs = s
                    .reality_settings
                    .as_ref()
                    .context("stream security \"reality\" requires realitySettings")?;
                crate::transport::reality::validate_client(rs)?;
            }
            _ => {}
        }
    }
    let tag = cfg
        .tag
        .clone()
        .unwrap_or_else(|| format!("outbound-{index}"));
    let settings = &cfg.settings;
    let kind = match cfg.protocol.to_ascii_lowercase().as_str() {
        "freedom" => {
            if json_str(settings, "redirect").is_some() {
                bail!("freedom redirect is not supported by this build");
            }
            let domain_strategy =
                FreedomResolve::parse(json_str(settings, "domainStrategy").unwrap_or(""))?;
            OutboundKind::Freedom { domain_strategy }
        }
        "blackhole" => OutboundKind::Blackhole,
        "vless" => {
            let server = first_server(settings).context("VLESS outbound requires servers/vnext")?;
            let target = server_target(server)?;
            let user = json_array(server, "users")
                .first()
                .context("VLESS outbound server requires users")?;
            let id = vless::parse_uuid(json_str(user, "id").context("VLESS user is missing \"id\"")?)?;
            let flow = json_str(user, "flow").unwrap_or("");
            let security = cfg
                .stream_settings
                .as_ref()
                .map(|s| s.security().to_owned())
                .unwrap_or_else(|| "none".to_owned());
            let network = cfg
                .stream_settings
                .as_ref()
                .map(|s| s.network().to_owned())
                .unwrap_or_else(|| "tcp".to_owned());
            crate::transport::vision::validate_flow_combination(flow, &security, &network)?;
            let flow = crate::transport::vision::normalize_flow(flow)?.to_owned();
            let enc = json_str(user, "encryption").unwrap_or("none");
            let encryption = if enc.eq_ignore_ascii_case("none") {
                None
            } else {
                Some(Arc::new(
                    vless_enc::ClientInstance::parse(enc)
                        .context("VLESS outbound user \"encryption\"")?,
                ))
            };
            OutboundKind::Vless {
                server: target,
                id,
                flow,
                encryption,
            }
        }
        "vmess" => {
            let server = first_server(settings).context("VMess outbound requires servers/vnext")?;
            let target = server_target(server)?;
            let user = json_array(server, "users")
                .first()
                .context("VMess outbound server requires users")?;
            let id = vless::parse_uuid(json_str(user, "id").context("VMess user is missing \"id\"")?)?;
            let security = json_str(user, "security").unwrap_or("auto").to_owned();
            OutboundKind::Vmess { server: target, id, security }
        }
        "trojan" => {
            let server = first_server(settings).context("Trojan outbound requires servers")?;
            let target = server_target(server)?;
            let password = json_str(server, "password")
                .context("Trojan outbound server is missing \"password\"")?
                .to_owned();
            if let Some(flow) = json_str(server, "flow").or_else(|| json_str(settings, "flow")) {
                bail!(
                    "Trojan flow \"{flow}\" is not supported by this build (Xray v26.11.9 removed Trojan flow; use VLESS with flow instead)"
                );
            }
            OutboundKind::Trojan { server: target, password }
        }
        "shadowsocks" | "ss" => {
            let server = first_server(settings).context("Shadowsocks outbound requires servers")?;
            let target = server_target(server)?;
            let method_name = json_str(server, "method").context("Shadowsocks server is missing \"method\"")?;
            let method = SsMethod::parse(method_name)?;
            let password = json_str(server, "password")
                .context("Shadowsocks server is missing \"password\"")?
                .to_owned();
            let plugin = parse_plugin(server)
                .or_else(|| parse_plugin(settings))
                .map(|(name, opts)| ss_plugin::SsPluginClient::new(&name, &opts));
            OutboundKind::Shadowsocks {
                server: target,
                method,
                password,
                plugin,
            }
        }
        "socks" | "socks5" => {
            let server = first_server(settings).context("SOCKS outbound requires servers")?;
            let target = server_target(server)?;
            let credentials = first_credential(json_array(server, "users"));
            OutboundKind::Socks5 { server: target, credentials }
        }
        "http" => {
            let server = first_server(settings).context("HTTP outbound requires servers")?;
            let target = server_target(server)?;
            let credentials = first_credential(json_array(server, "users"));
            OutboundKind::Http { server: target, credentials }
        }
        "selector" => {
            let (outbounds, default) = delegate_outbound_tags(settings, "selector", &tag, true)?;
            OutboundKind::Selector { outbounds, default }
        }
        "fallback" => {
            let (outbounds, _) = delegate_outbound_tags(settings, "fallback", &tag, false)?;
            OutboundKind::Fallback { outbounds }
        }
        "load-balance" | "loadbalance" => {
            let (outbounds, _) =
                delegate_outbound_tags(settings, "load-balance", &tag, false)?;
            OutboundKind::LoadBalance {
                outbounds,
                counter: AtomicUsize::new(0),
            }
        }
        other => bail!(
            "outbound protocol \"{other}\" is not supported by this build (supported: freedom, blackhole, vless, vmess, trojan, shadowsocks, socks, http, selector, fallback, load-balance)"
        ),
    };
    let send_through = parse_send_through(cfg.send_through.as_deref())?;
    if send_through.is_some() && !matches!(&kind, OutboundKind::Freedom { .. }) {
        bail!(
            "sendThrough is only supported for freedom outbounds by this build (protocol \"{}\")",
            cfg.protocol
        );
    }
    Ok(Outbound {
        tag,
        kind,
        stream: cfg.stream_settings.clone(),
        mux: build_mux(cfg)?,
        send_through,
    })
}

impl Instance {
    pub fn from_config(config: Config) -> Result<Self> {
        let mut outbounds = Vec::new();
        let mut tags = HashSet::new();
        for (i, cfg) in config.outbounds.iter().enumerate() {
            let outbound = build_outbound(cfg, i)?;
            if !tags.insert(outbound.tag.clone()) {
                bail!("duplicate outbound tag {}", outbound.tag);
            }
            outbounds.push(outbound);
        }
        if outbounds.is_empty() {
            bail!("configuration needs at least one outbound");
        }
        for outbound in &outbounds {
            if let Some((candidates, default)) = outbound.kind.delegate_candidates() {
                for candidate in candidates {
                    if candidate == &outbound.tag {
                        bail!("outbound \"{}\" cannot delegate to itself", outbound.tag);
                    }
                    if !tags.contains(candidate) {
                        bail!(
                            "outbound \"{}\" references unknown outbound tag \"{candidate}\"",
                            outbound.tag
                        );
                    }
                }
                if let Some(default) = default {
                    if !candidates.iter().any(|tag| tag == default) {
                        bail!(
                            "outbound \"{}\" default \"{default}\" is not in outbounds",
                            outbound.tag
                        );
                    }
                }
            }
        }
        // `metrics` (Xray's `MetricsConfig`): a standalone HTTP `listen`
        // endpoint and/or a pseudo-outbound registered under `tag` that serves
        // the expvar JSON endpoint on any stream routed to it. An empty tag
        // defaults to "Metrics" when `listen` is set; both empty is an error,
        // like Xray's `infra/conf/metrics.go`.
        let (metrics_tag, metrics_listen) = match &config.metrics {
            Some(metrics) => {
                let tag = metrics
                    .effective_tag()
                    .context("invalid metrics configuration")?;
                if tags.contains(&tag)
                    || config
                        .inbounds
                        .iter()
                        .any(|i| i.tag.as_deref() == Some(tag.as_str()))
                {
                    bail!(
                        "metrics tag \"{tag}\" collides with an existing inbound or outbound tag"
                    );
                }
                let listen = metrics.listen.trim();
                let listen = (!listen.is_empty()).then(|| listen.to_owned());
                if let Some(addr) = &listen {
                    // Syntactic host:port check so `check` rejects nonsense
                    // instead of deferring the bind error to `run`.
                    let ok = addr.parse::<SocketAddr>().is_ok()
                        || addr
                            .rsplit_once(':')
                            .map(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok())
                            .unwrap_or(false);
                    if !ok {
                        bail!("metrics.listen \"{addr}\" is not a host:port address");
                    }
                }
                tags.insert(tag.clone());
                outbounds.push(Outbound {
                    tag: tag.clone(),
                    kind: OutboundKind::Metrics,
                    stream: None,
                    mux: None,
                    send_through: None,
                });
                (Some(tag), listen)
            }
            None => (None, None),
        };
        // Reject cycles across selector / fallback / load-balance chains at
        // load time rather than at the first dial.
        validate_delegation_cycles(&outbounds)?;
        let default_outbound = outbounds[0].tag.clone();
        // Xray serves the API through an outbound named after `api.tag` and a
        // routing rule `inboundTag: ["api"] -> outboundTag: "api"`. This build
        // serves the API directly on the api-tagged inbound, but the rule is
        // accepted so an unmodified Xray/XrayR config passes validation.
        let api_route_tag = config.api.as_ref().map(|api| api.tag().to_owned());
        for rule in &config.routing.rules {
            if let Some(tag) = &rule.outbound_tag {
                // Xray treats an empty `outboundTag` as absent (it then needs
                // a `balancerTag`, which the router validates).
                if !tag.is_empty()
                    && !tags.contains(tag)
                    && api_route_tag.as_deref() != Some(tag.as_str())
                {
                    bail!("routing rule references unknown outbound tag \"{tag}\"");
                }
            }
        }
        // Xray's ReloadRules rejects a rule whose `balancerTag` names no
        // balancer ("balancer <tag> not found"). Every non-empty `balancerTag`
        // must resolve here; the router repeats the check when it compiles the
        // rules, and also validates the balancers themselves (empty tag, empty
        // selector list, unknown strategy, duplicate tag, unknown fallbackTag).
        let balancer_tags: HashSet<&str> = config
            .routing
            .balancers
            .iter()
            .map(|balancer| balancer.tag.as_str())
            .collect();
        for rule in &config.routing.rules {
            let Some(value) = rule.extra.get("balancerTag") else {
                continue;
            };
            // `null` unmarshals into an empty string in Xray, i.e. "absent".
            if value.is_null() {
                continue;
            }
            let Some(tag) = value.as_str() else {
                bail!("routing rule \"balancerTag\" must be a string");
            };
            if !tag.is_empty() && !balancer_tags.contains(tag) {
                bail!("routing rule references unknown balancer tag \"{tag}\"");
            }
        }
        // Balancer selectors are matched against the configured outbound tags
        // (Xray's outbound manager `Select`). Xray keeps tagless outbounds in
        // `untaggedHandlers` and `Select` iterates only `taggedHandler`
        // (`app/proxyman/outbound/outbound.go:113-121,164-188`), so the
        // auto-generated `outbound-{index}` tags of tagless outbounds are NOT
        // selector candidates: only outbounds with an explicit configured tag
        // are. (The API pseudo-tag is not an outbound in this build: the API
        // is served on its inbound rather than through a registered outbound
        // handler, so it is not offered as a balancer candidate or as a
        // `fallbackTag`.)
        let outbound_tags: Vec<String> = config
            .outbounds
            .iter()
            .zip(outbounds.iter())
            .filter_map(|(cfg, outbound)| {
                // An explicit empty tag is "no tag" in Xray as well.
                cfg.tag
                    .as_deref()
                    .filter(|tag| !tag.is_empty())
                    .map(|_| outbound.tag.clone())
            })
            .collect();
        let router =
            Router::new_with_outbound_tags(&config.routing, default_outbound, &outbound_tags)?;
        let mut inbounds = Vec::new();
        let mut in_tags = HashSet::new();
        for (i, cfg) in config.inbounds.iter().enumerate() {
            let inbound = build_inbound(cfg, i)?;
            if !in_tags.insert(inbound.tag.clone()) {
                bail!("duplicate inbound tag {}", inbound.tag);
            }
            inbounds.push(Arc::new(inbound));
        }
        // Control-plane wiring: `api.services` are matched case-insensitively
        // against Xray's service list and unknown names are ignored, exactly
        // like `infra/conf/api.go:28-43` (which switches on
        // `strings.ToLower(s)` and has no default arm). Services this build
        // does not implement (ReflectionService, ObservatoryService,
        // RoutingService) are kept in the enabled set so the gRPC layer
        // answers UNIMPLEMENTED instead of "not enabled". The API is served on
        // the inbound tagged `api.tag` (normally a dokodemo-door inbound), or
        // on `api.listen:api.port` when `api.port` is set and no such inbound
        // exists.
        let mut api_services = Vec::new();
        if let Some(api) = &config.api {
            for service in &api.services {
                if let Some(known) = crate::config::canonical_api_service(service) {
                    api_services.push(known.to_owned());
                } else {
                    tracing::debug!(
                        service = %service,
                        "api.services entry is not an Xray API service; ignored"
                    );
                }
            }
            let api_tag = api.tag().to_owned();
            match inbounds.iter().find(|inbound| inbound.tag == api_tag) {
                Some(inbound) => {
                    if !matches!(inbound.kind, InboundKind::Api) {
                        bail!(
                            "api.tag \"{api_tag}\" matches inbound \"{api_tag}\" whose protocol is not dokodemo-door; the API is only served on a dokodemo-door inbound"
                        );
                    }
                    if let Some(stream) = &inbound.stream {
                        if stream.network() != "tcp" || stream.security() != "none" {
                            bail!(
                                "api inbound \"{api_tag}\" must not use streamSettings (the API is plaintext HTTP/2 only)"
                            );
                        }
                    }
                    if api.port != 0 && api.port != inbound.port {
                        tracing::warn!(
                            "api.port {} is ignored: the API listens on inbound \"{}\" ({}:{})",
                            api.port,
                            inbound.tag,
                            inbound.listen,
                            inbound.port
                        );
                    }
                }
                None if api.port != 0 => {
                    let inbound = Inbound {
                        tag: api_tag.clone(),
                        listen: api.listen().to_owned(),
                        port: api.port,
                        kind: InboundKind::Api,
                        stream: None,
                        tcp_enabled: true,
                        udp_enabled: false,
                        vless_enc: None,
                        fallbacks: FallbackTable::default(),
                        ss_plugin: None,
                        users: None,
                        single_user_email: None,
                        sniffing: None,
                        sniff_exclusions: None,
                    };
                    if !in_tags.insert(inbound.tag.clone()) {
                        bail!("duplicate inbound tag {}", inbound.tag);
                    }
                    inbounds.push(Arc::new(inbound));
                }
                None => bail!(
                    "api is configured but no inbound has tag \"{api_tag}\": add a dokodemo-door inbound with that tag or set api.port"
                ),
            }
        }
        for inbound in &inbounds {
            if matches!(inbound.kind, InboundKind::Api) {
                let hosted = config
                    .api
                    .as_ref()
                    .map(|api| api.tag() == inbound.tag)
                    .unwrap_or(false);
                if !hosted {
                    bail!(
                        "dokodemo-door inbound \"{}\" is only supported as the API inbound: set api.tag to \"{}\" (or remove the inbound)",
                        inbound.tag,
                        inbound.tag
                    );
                }
            }
        }
        let logs = Logs::from_config(&config.log)?;
        Ok(Self {
            inbounds,
            outbounds,
            router,
            stats: Arc::new(Stats::new(config.stats.is_some())),
            policy: PolicySettings::from_config(config.policy.as_ref()),
            handshake_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES)),
            logs,
            api_services,
            user_stores: RwLock::new(HashMap::new()),
            metrics_tag,
            metrics_listen,
            started: Instant::now(),
        })
    }

    pub fn summary(&self) -> String {
        let ins: Vec<_> = self
            .inbounds
            .iter()
            .map(|i| format!("{} ({})", i.tag, i.port))
            .collect();
        let outs: Vec<_> = self.outbounds.iter().map(|o| o.tag.as_str()).collect();
        format!(
            "{} inbound(s): [{}]; {} outbound(s): [{}]",
            self.inbounds.len(),
            ins.join(", "),
            self.outbounds.len(),
            outs.join(", ")
        )
    }

    pub fn outbound_tags(&self) -> Vec<&str> {
        self.outbounds.iter().map(|o| o.tag.as_str()).collect()
    }

    /// True when `metrics` is configured with a `listen` address.
    pub fn metrics_listen_enabled(&self) -> bool {
        self.metrics_listen.is_some()
    }

    /// Normalized `metrics.tag`, when the `metrics` section is configured.
    pub fn metrics_tag(&self) -> Option<&str> {
        self.metrics_tag.as_deref()
    }

    /// Canonical names of the `api.services` entries enabled by the config.
    #[cfg(test)]
    pub(crate) fn api_services(&self) -> &[String] {
        &self.api_services
    }

    pub(crate) async fn select_outbound_async(
        &self,
        target: &Target,
        inbound_tag: &str,
        ctx: &crate::router::RouteContext,
    ) -> String {
        self.router
            .select_async_with(target, inbound_tag, ctx)
            .await
            .to_owned()
    }

    async fn vless_transport(
        &self,
        server: &Target,
        stream_cfg: Option<&StreamSettings>,
        encryption: &Option<Arc<vless_enc::ClientInstance>>,
    ) -> Result<BoxStream> {
        let stream = transport::connect(server, stream_cfg).await?;
        match encryption {
            Some(enc) => vless_enc::client_handshake(stream, enc).await,
            None => Ok(stream),
        }
    }

    async fn dial_mux_session(&self, outbound: &Outbound) -> Result<BoxStream> {
        let stream_cfg = outbound.stream.as_ref();
        let target = Target::new(Address::Domain(mux::MUX_ADDRESS.to_owned()), mux::MUX_PORT);
        match &outbound.kind {
            OutboundKind::Vless {
                server,
                id,
                flow,
                encryption,
            } => {
                if !flow.is_empty() {
                    bail!("VLESS flow \"{flow}\" cannot be combined with mux");
                }
                let stream = self.vless_transport(server, stream_cfg, encryption).await?;
                mux::connect_vless_mux(stream, *id).await
            }
            OutboundKind::Vmess {
                server,
                id,
                security,
            } => {
                let stream = transport::connect(server, stream_cfg).await?;
                vmess::connect_mux(stream, id, security).await
            }
            OutboundKind::Trojan { server, password } => {
                let stream = transport::connect(server, stream_cfg).await?;
                trojan::connect(stream, password, &target).await
            }
            _ => bail!("mux is only supported for vless, vmess and trojan outbounds"),
        }
    }

    async fn mux_client(&self, outbound: &Outbound, udp: bool) -> Result<Arc<mux::MuxClient>> {
        let settings = outbound.mux.as_ref().context("mux is not configured")?;
        let (pool, concurrency) = if udp && settings.xudp_concurrency > 0 {
            (&settings.udp, settings.xudp_concurrency as usize)
        } else {
            (&settings.tcp, settings.concurrency)
        };
        let mut clients = pool.lock().await;
        clients.retain(|client| client.is_usable());
        if let Some(client) = clients
            .iter()
            .find(|client| client.has_capacity(concurrency))
        {
            return Ok(client.clone());
        }
        let stream = self
            .dial_mux_session(outbound)
            .await
            .with_context(|| format!("dial mux session for outbound \"{}\"", outbound.tag))?;
        let client = mux::MuxClient::new(stream);
        clients.push(client.clone());
        Ok(client)
    }

    /// Process log sinks (access + error files) used by the kernel.
    pub fn logs(&self) -> &Logs {
        &self.logs
    }

    /// Traffic counters; empty until `stats` is enabled by the configuration.
    pub fn stats(&self) -> Arc<Stats> {
        self.stats.clone()
    }

    /// Seconds since the instance was constructed (reported by GetSysStats).
    pub fn uptime_seconds(&self) -> u32 {
        u32::try_from(self.started.elapsed().as_secs()).unwrap_or(u32::MAX)
    }

    /// True when an inbound with this tag exists (including the API inbound).
    pub fn has_inbound(&self, tag: &str) -> bool {
        self.inbounds.iter().any(|inbound| inbound.tag == tag)
    }

    /// Dynamic credential table of an inbound, when its protocol handler
    /// implements `UserStore` (or a store was registered manually).
    pub fn user_store(&self, tag: &str) -> Option<Arc<dyn UserStore>> {
        if let Ok(stores) = self.user_stores.read() {
            if let Some(store) = stores.get(tag) {
                return Some(store.clone());
            }
        }
        self.inbounds
            .iter()
            .find(|inbound| inbound.tag == tag)
            .and_then(|inbound| inbound.users.clone())
    }

    /// Validates a flow value against the inbound's configured security and
    /// network, mirroring the static-config validation so AddUser cannot
    /// enable Vision on e.g. a plain-TCP or WebSocket inbound.
    pub fn validate_user_flow(&self, tag: &str, flow: Option<&str>) -> Result<()> {
        let Some(flow) = flow.filter(|f| !f.is_empty()) else {
            return Ok(());
        };
        let Some(inbound) = self.inbounds.iter().find(|i| i.tag == tag) else {
            bail!("unknown inbound \"{tag}\"");
        };
        let security = inbound
            .stream
            .as_ref()
            .map(|s| s.security())
            .unwrap_or("none")
            .to_owned();
        let network = inbound
            .stream
            .as_ref()
            .map(|s| s.network().to_owned())
            .unwrap_or_else(|| "tcp".to_owned());
        crate::transport::vision::validate_flow_combination(flow, &security, &network)
            .with_context(|| format!("invalid flow for inbound \"{tag}\""))
    }

    /// Registers a `UserStore` for an existing inbound. Protocol inbounds do
    /// this from `build_inbound`; tests and embedders can attach one to an
    /// inbound whose protocol does not implement `UserStore` yet.
    pub fn register_user_store(&self, tag: &str, store: Arc<dyn UserStore>) -> Result<()> {
        if !self.has_inbound(tag) {
            bail!("cannot register a user store for unknown inbound \"{tag}\"");
        }
        self.user_stores
            .write()
            .map_err(|_| anyhow!("user store registry is poisoned"))?
            .insert(tag.to_owned(), store);
        Ok(())
    }

    /// Adds a user to the inbound's `UserStore` (`AlterInbound` backing call).
    pub fn add_user(&self, tag: &str, user: &DynamicUser) -> Result<()> {
        let store = self.user_store(tag).with_context(|| {
            format!("inbound \"{tag}\" does not support dynamic users (no UserStore is registered)")
        })?;
        store.add_user(tag, user)
    }

    /// Removes a user from the inbound's `UserStore`.
    pub fn remove_user(&self, tag: &str, email: &str) -> Result<()> {
        let store = self.user_store(tag).with_context(|| {
            format!("inbound \"{tag}\" does not support dynamic users (no UserStore is registered)")
        })?;
        store.remove_user(tag, email)
    }

    /// Emails currently accepted by the inbound's `UserStore`.
    pub fn user_emails(&self, tag: &str) -> Vec<String> {
        self.user_store(tag)
            .map(|store| store.user_emails(tag))
            .unwrap_or_default()
    }

    /// Acquires a handshake concurrency permit, waiting at most the handshake
    /// timeout (4 s when the timeout is disabled). `None` means the limit is
    /// saturated and the connection should be rejected.
    async fn acquire_handshake_permit(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        let wait = self
            .policy
            .handshake
            .filter(|d| !d.is_zero())
            .unwrap_or(Duration::from_secs(4));
        match tokio::time::timeout(wait, self.handshake_sem.clone().acquire_owned()).await {
            Ok(Ok(permit)) => Some(permit),
            _ => None,
        }
    }

    fn relay_limits(&self) -> RelayLimits {
        RelayLimits {
            idle: self.policy.conn_idle.filter(|d| !d.is_zero()),
            uplink_only: self.policy.uplink_only.filter(|d| !d.is_zero()),
            downlink_only: self.policy.downlink_only.filter(|d| !d.is_zero()),
            buffer_size: if self.policy.buffer_size == 0 {
                DEFAULT_RELAY_BUFFER
            } else {
                self.policy.buffer_size
            },
        }
    }

    pub(crate) fn traffic_reporter(
        &self,
        inbound: &str,
        outbound: &str,
        email: Option<String>,
    ) -> Option<TrafficReporter> {
        if !self.stats.enabled() {
            return None;
        }
        Some(TrafficReporter::new(
            self.stats.clone(),
            email,
            inbound,
            outbound,
            self.policy.clone(),
        ))
    }

    /// Starts tracking the authenticated user's source IP in the
    /// `user>>>{email}>>>online` map when `policy.levels."0".statsUserOnline`
    /// is enabled. The returned guard removes the IP again when dropped, so
    /// the map only ever holds IPs of currently active sessions. Loopback
    /// sources are ignored by `Stats::online_add_ip`, matching Xray.
    pub(crate) fn track_user_online(
        &self,
        email: Option<&str>,
        peer: Option<SocketAddr>,
    ) -> Option<crate::stats::OnlineGuard> {
        if !self.policy.stats_user_online || !self.stats.enabled() {
            return None;
        }
        let email = email.filter(|e| !e.is_empty())?;
        let ip = client_ip(peer)?;
        let name = crate::stats::user_online(email);
        self.stats.online_add_ip(&name, &ip);
        Some(crate::stats::OnlineGuard::new(self.stats.clone(), name, ip))
    }

    pub(crate) fn log_accept(
        &self,
        peer: Option<SocketAddr>,
        network: &str,
        target: &Target,
        inbound: &str,
        outbound: &str,
        email: Option<&str>,
    ) {
        if !self.logs.access_logging_enabled() {
            return;
        }
        let dest = target.to_string();
        let line = crate::accesslog::format_access(&AccessRecord {
            src: peer,
            accepted: true,
            network,
            dest: Some(&dest),
            inbound,
            outbound: Some(outbound),
            email,
        });
        self.logs.log_access(&line);
    }

    fn log_reject(
        &self,
        peer: Option<SocketAddr>,
        network: &str,
        target: Option<&str>,
        inbound: &str,
        outbound: Option<&str>,
        email: Option<&str>,
    ) {
        if !self.logs.access_logging_enabled() {
            return;
        }
        let line = crate::accesslog::format_access(&AccessRecord {
            src: peer,
            accepted: false,
            network,
            dest: target,
            inbound,
            outbound,
            email,
        });
        self.logs.log_access(&line);
    }

    pub(crate) fn dial<'a>(
        &'a self,
        tag: &'a str,
        target: &'a Target,
    ) -> impl std::future::Future<Output = Result<BoxStream>> + 'a {
        Box::pin(async move { self.dial_inner(tag, target).await })
    }

    fn dial_inner<'a>(
        &'a self,
        tag: &'a str,
        target: &'a Target,
    ) -> impl std::future::Future<Output = Result<BoxStream>> + 'a {
        Box::pin(async move { self.dial_inner_step(tag, target).await })
    }

    async fn dial_inner_step(&self, tag: &str, target: &Target) -> Result<BoxStream> {
        // Stops at a `fallback` outbound (selectors and load-balancers are
        // still followed to their selected tag) so the ordered failover below
        // is actually reached and can try its candidates in configuration
        // order. Each candidate is dialed through `dial_inner`, so nested
        // delegation (selector -> fallback, fallback -> selector) resolves
        // recursively; cycles are impossible because `from_config` rejects
        // them.
        let (outbound, tag) = resolve_tcp_delegation(&self.outbounds, tag)?;
        if let Some(candidates) = fallback_candidates(&outbound.kind) {
            let mut last_error: Option<anyhow::Error> = None;
            for candidate in candidates {
                match self.dial_inner(candidate, target).await {
                    Ok(stream) => return Ok(stream),
                    Err(error) => {
                        tracing::debug!(
                            outbound = %tag,
                            candidate = %candidate,
                            error = %format!("{error:#}"),
                            "fallback candidate dial failed"
                        );
                        last_error = Some(error);
                    }
                }
            }
            return Err(last_error
                .unwrap_or_else(|| anyhow!("fallback outbound \"{tag}\" has no candidates")));
        }
        if outbound.mux.is_some() && !mux::is_mux_target(target) {
            let client = self.mux_client(outbound, false).await?;
            return client.open_stream(target).await;
        }
        let stream_cfg = outbound.stream.as_ref();
        match &outbound.kind {
            OutboundKind::Freedom { domain_strategy } => {
                let addrs = resolve_freedom(target, *domain_strategy).await?;
                let mut last_err: Option<std::io::Error> = None;
                let mut tried = false;
                for addr in addrs.into_iter().filter(|a| match outbound.send_through {
                    Some(ip) => ip.is_ipv4() == a.is_ipv4(),
                    None => true,
                }) {
                    tried = true;
                    let result = match outbound.send_through {
                        Some(local) => connect_from(local, addr).await,
                        None => TcpStream::connect(addr).await,
                    };
                    match result {
                        Ok(tcp) => {
                            let _ = tcp.set_nodelay(true);
                            return Ok(boxed(tcp));
                        }
                        Err(e) => last_err = Some(e),
                    }
                }
                if !tried {
                    bail!(
                        "direct connect to {target} failed: no address matches the sendThrough address family"
                    );
                }
                let detail = last_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "no address".to_owned());
                Err(anyhow!("direct connect to {target} failed: {detail}"))
            }
            OutboundKind::Blackhole => bail!("connection blocked by blackhole outbound \"{tag}\""),
            OutboundKind::Metrics => Ok(crate::metrics::outbound_stream(self.stats.clone())),
            OutboundKind::Vless {
                server,
                id,
                flow,
                encryption,
            } => {
                let stream = self.vless_transport(server, stream_cfg, encryption).await?;
                vless::connect_with_flow(stream, *id, flow, target).await
            }
            OutboundKind::Vmess {
                server,
                id,
                security,
            } => {
                let stream = transport::connect(server, stream_cfg).await?;
                vmess::connect(stream, id, security, target).await
            }
            OutboundKind::Trojan { server, password } => {
                let stream = transport::connect(server, stream_cfg).await?;
                trojan::connect(stream, password, target).await
            }
            OutboundKind::Shadowsocks {
                server,
                method,
                password,
                plugin,
            } => {
                let stream = match plugin {
                    Some(plugin) => {
                        let local = plugin.endpoint(&server.address.to_string(), server.port)?;
                        let local_target = Target::new(Address::Ip(local.ip()), local.port());
                        transport::connect(&local_target, None).await?
                    }
                    None => transport::connect(server, stream_cfg).await?,
                };
                shadowsocks::connect(stream, *method, password, target).await
            }
            OutboundKind::Socks5 {
                server,
                credentials,
            } => {
                let stream = transport::connect(server, stream_cfg).await?;
                socks::connect(stream, target, credentials.clone()).await
            }
            OutboundKind::Http {
                server,
                credentials,
            } => {
                let stream = transport::connect(server, stream_cfg).await?;
                crate::protocol::http::connect(stream, target, credentials.clone()).await
            }
            OutboundKind::Selector { .. }
            | OutboundKind::Fallback { .. }
            | OutboundKind::LoadBalance { .. } => {
                unreachable!("delegating outbounds are resolved before dispatch")
            }
        }
    }

    /// Opens a datagram tunnel to `target` through outbound `tag`.
    ///
    /// Delegation follows selector / load-balance / fallback outbounds to the
    /// tag they currently select. A `fallback` outbound only fails over on TCP
    /// dials (`dial_inner_step` tries its candidates in order); a UDP tunnel is
    /// opened through the *first* candidate only, and any dial failure is
    /// returned. Ordered UDP failover is not implemented because a tunnel is
    /// established once and carries datagrams both ways — a later candidate
    /// cannot rescue a flow that has already started.
    pub(crate) async fn dial_udp(&self, tag: &str, target: &Target) -> Result<UdpTunnel> {
        let (outbound, tag) = resolve_outbound_delegation(&self.outbounds, tag)?;
        if let Some(settings) = &outbound.mux {
            let mode = if target.port == 443 {
                settings.udp443
            } else {
                Udp443Mode::Allow
            };
            match mode {
                Udp443Mode::Reject => bail!(
                    "mux rejected UDP/443 traffic (set mux.xudpProxyUDP443 to \"allow\" or \"skip\")"
                ),
                Udp443Mode::Skip => {}
                Udp443Mode::Allow => {
                    if settings.xudp_concurrency >= 0 {
                        let client = self.mux_client(outbound, true).await?;
                        let stream = client.open_udp(target).await?;
                        let (reader, writer) = tokio::io::split(stream);
                        return Ok(UdpTunnel::Datagram { reader, writer });
                    }
                }
            }
        }
        let stream_cfg = outbound.stream.as_ref();
        match &outbound.kind {
            OutboundKind::Freedom { domain_strategy } => {
                let addrs = resolve_freedom(target, *domain_strategy).await?;
                let addr = match outbound.send_through {
                    Some(ip) => addrs
                        .iter()
                        .copied()
                        .find(|a| a.is_ipv4() == ip.is_ipv4())
                        .context(
                            "UDP connect failed: no address matches the sendThrough address family",
                        )?,
                    None => addrs[0],
                };
                let bind = match outbound.send_through {
                    Some(ip) => SocketAddr::new(ip, 0),
                    None if addr.is_ipv4() => {
                        SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)
                    }
                    None => SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0),
                };
                let socket = UdpSocket::bind(bind).await?;
                socket
                    .connect(addr)
                    .await
                    .with_context(|| format!("UDP connect to {target} failed"))?;
                Ok(UdpTunnel::Direct(socket))
            }
            OutboundKind::Blackhole => {
                bail!("datagram blocked by blackhole outbound \"{tag}\"")
            }
            OutboundKind::Metrics => {
                bail!("metrics outbound \"{tag}\" only serves HTTP over TCP, not UDP")
            }
            OutboundKind::Vless {
                server,
                id,
                flow,
                encryption,
            } => {
                if !flow.is_empty() {
                    bail!("VLESS flow \"{flow}\" does not support UDP");
                }
                let stream = self
                    .vless_transport(server, stream_cfg, encryption)
                    .await?;
                let stream = vless::connect_udp(stream, *id, target).await?;
                let (reader, writer) = tokio::io::split(stream);
                Ok(UdpTunnel::Vless { reader, writer })
            }
            OutboundKind::Shadowsocks {
                server,
                method,
                password,
                plugin,
            } => {
                if let Some(plugin) = plugin {
                    let _ = plugin;
                    bail!(
                        "Shadowsocks outbound \"{tag}\" uses a SIP003 plugin, which only forwards TCP; UDP is not available"
                    );
                }
                let addr = server.resolve().await?;
                let bind = if addr.is_ipv4() {
                    "0.0.0.0:0"
                } else {
                    "[::]:0"
                };
                let socket = UdpSocket::bind(bind).await?;
                socket
                    .connect(addr)
                    .await
                    .with_context(|| format!("UDP connect to Shadowsocks server {server} failed"))?;
                let codec = SsUdpClient::new(*method, password)?;
            Ok(UdpTunnel::Shadowsocks {
                socket,
                codec: Box::new(codec),
            })
            }
            OutboundKind::Trojan { server, password } => {
                let stream = transport::connect(server, stream_cfg).await?;
                let stream = trojan::connect_udp(stream, password, target).await?;
                let (reader, writer) = tokio::io::split(stream);
                Ok(UdpTunnel::Trojan { reader, writer })
            }
            OutboundKind::Vmess {
                server,
                id,
                security,
            } => {
                let stream = transport::connect(server, stream_cfg).await?;
                let stream = vmess::connect_udp(stream, id, security, target).await?;
                let (reader, writer) = tokio::io::split(stream);
                Ok(UdpTunnel::Datagram { reader, writer })
            }
            OutboundKind::Socks5 {
                server,
                credentials,
            } => {
                let stream = transport::connect(server, stream_cfg).await?;
                let (control, relay) =
                    socks::connect_udp(stream, target, credentials.clone()).await?;
                let addr = relay
                    .resolve()
                    .await
                    .context("resolve SOCKS5 UDP relay address")?;
                let bind = if addr.is_ipv4() {
                    "0.0.0.0:0"
                } else {
                    "[::]:0"
                };
                let socket = UdpSocket::bind(bind).await?;
                socket
                    .connect(addr)
                    .await
                    .with_context(|| format!("connect SOCKS5 UDP relay {addr}"))?;
                Ok(UdpTunnel::Socks5Udp {
                    socket,
                    _control: control,
                    target: target.clone(),
                })
            }
            OutboundKind::Http { .. } => bail!(
                "outbound \"{tag}\" does not support UDP yet (supported: freedom, vless, vmess, shadowsocks, trojan, socks5)"
            ),
            OutboundKind::Selector { .. }
            | OutboundKind::Fallback { .. }
            | OutboundKind::LoadBalance { .. } => {
                unreachable!("delegating outbounds are resolved before dispatch")
            }
        }
    }

    async fn handle_socks_udp(
        self: Arc<Self>,
        inbound: Arc<Inbound>,
        mut control: BoxStream,
        hint: Target,
        peer: Option<SocketAddr>,
    ) -> Result<()> {
        let socket = UdpSocket::bind((inbound.listen.as_str(), 0))
            .await
            .with_context(|| format!("bind UDP relay for inbound \"{}\"", inbound.tag))?;
        let bound = socket.local_addr()?;
        let reply_ip = if bound.ip().is_unspecified() {
            match bound {
                SocketAddr::V4(_) => IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                SocketAddr::V6(_) => IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            }
        } else {
            bound.ip()
        };
        let bound_target = Target::new(Address::Ip(reply_ip), bound.port());
        let mut reply = vec![5, 0, 0];
        reply.extend_from_slice(&encode_target_socks(&bound_target)?);
        control.write_all(&reply).await?;
        control.flush().await?;

        let socket = Arc::new(socket);
        let hint_ip = match hint.address {
            Address::Ip(ip) if !ip.is_unspecified() => Some(ip),
            _ => None,
        };
        // RFC 1928: the UDP association belongs to the TCP control connection.
        // Only the host that opened it may use the relay port; the
        // client-supplied hint is consulted only when the TCP peer is unknown.
        let expected_ip = peer.map(|p| p.ip()).or(hint_ip);
        let (responses, mut outgoing) = mpsc::channel::<(Target, Vec<u8>)>(256);
        let mut flows: HashMap<Target, mpsc::Sender<Vec<u8>>> = HashMap::new();
        let mut client_addr: Option<SocketAddr> = None;
        let mut buf = vec![0u8; 65535];
        // RFC 1928: the UDP association lives until its TCP control connection closes.
        let control_closed = async {
            let mut sink = [0u8; 64];
            loop {
                match control.read(&mut sink).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        };
        tokio::pin!(control_closed);
        loop {
            tokio::select! {
                _ = &mut control_closed => break,
                response = outgoing.recv() => {
                    let Some((source, payload)) = response else { break };
                    let Some(peer) = client_addr else { continue };
                    let mut packet = vec![0, 0, 0];
                    packet.extend_from_slice(&encode_target_socks(&source)?);
                    packet.extend_from_slice(&payload);
                    if let Err(e) = socket.send_to(&packet, peer).await {
                        tracing::debug!("SOCKS5 UDP reply send failed: {e}");
                    }
                }
                received = socket.recv_from(&mut buf) => {
                    let (n, peer) = match received {
                        Ok(v) => v,
                        Err(e) => {
                            tracing::debug!("SOCKS5 UDP receive failed: {e}");
                            continue;
                        }
                    };
                    if n < 4 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
                        continue; // malformed or fragmented datagram
                    }
                    let Some(ip) = expected_ip else {
                        continue;
                    };
                    if peer.ip() != ip {
                        continue;
                    }
                    let Ok((target, used)) = parse_target_socks(&buf[3..n]) else {
                        continue;
                    };
                    let payload = buf[3 + used..n].to_vec();
                    client_addr = Some(peer);
                    let stale = match flows.get(&target) {
                        Some(tx) => tx.is_closed(),
                        None => true,
                    };
                    if stale {
                        let (request_tx, request_rx) = mpsc::channel::<Vec<u8>>(256);
                        let out_tag = self
                            .router
                            .select_async_with(
                                &target,
                                &inbound.tag,
                                &crate::router::RouteContext {
                                    source: Some(peer),
                                    protocol: None,
                                    user: None,
                                    local: None,
                                    attrs: None,
                                },
                            )
                            .await
                            .to_owned();
                        let reporter = self.traffic_reporter(&inbound.tag, &out_tag, None);
                        let engine = self.clone();
                        let flow_target = target.clone();
                        let flow_responses = UdpResponseSink::Channel(responses.clone());
                        tokio::spawn(async move {
                            match engine.dial_udp(&out_tag, &flow_target).await {
                                Ok(tunnel) => {
                                    if let Err(e) = run_udp_flow(tunnel, flow_target.clone(), request_rx, flow_responses, reporter).await {
                                        tracing::debug!(target = %flow_target, outbound = %out_tag, error = %format!("{e:#}"), "UDP flow ended");
                                    }
                                }
                                Err(e) => tracing::debug!(target = %flow_target, outbound = %out_tag, error = %format!("{e:#}"), "UDP flow dial failed"),
                            }
                        });
                        flows.insert(target.clone(), request_tx);
                    }
                    if let Some(tx) = flows.get(&target) {
                        let _ = tx.try_send(payload);
                    }
                }
            }
        }
        Ok(())
    }

    async fn handle_inbound_vless_udp(
        &self,
        accepted: Accepted,
        out_tag: String,
        inbound_tag: &str,
    ) -> Result<()> {
        let Accepted {
            target,
            mut stream,
            email,
            ..
        } = accepted;
        let reporter = self.traffic_reporter(inbound_tag, &out_tag, email);
        let mut tunnel = self.dial_udp(&out_tag, &target).await?;
        vless::send_response(&mut stream).await?;
        let (mut inbound_read, mut inbound_write) = tokio::io::split(stream);
        match &mut tunnel {
            UdpTunnel::Direct(socket) => {
                let socket: &UdpSocket = socket;
                let mut buf = vec![0u8; 65535];
                loop {
                    tokio::select! {
                        request = vless::read_udp_packet(&mut inbound_read) => {
                            let Ok(packet) = request else { break };
                            socket.send(&packet).await?;
                            if let Some(r) = &reporter {
                                r.uplink(packet.len() as u64);
                            }
                        }
                        response = socket.recv(&mut buf) => {
                            let n = response?;
                            vless::write_udp_packet(&mut inbound_write, &buf[..n]).await?;
                            if let Some(r) = &reporter {
                                r.downlink(n as u64);
                            }
                        }
                    }
                }
            }
            UdpTunnel::Vless { reader, writer } => loop {
                tokio::select! {
                    request = vless::read_udp_packet(&mut inbound_read) => {
                        let Ok(packet) = request else { break };
                        vless::write_udp_packet(writer, &packet).await?;
                        if let Some(r) = &reporter {
                            r.uplink(packet.len() as u64);
                        }
                    }
                    response = vless::read_udp_packet(reader) => {
                        let packet = response?;
                        vless::write_udp_packet(&mut inbound_write, &packet).await?;
                        if let Some(r) = &reporter {
                            r.downlink(packet.len() as u64);
                        }
                    }
                }
            },
            UdpTunnel::Shadowsocks { socket, codec } => {
                let socket: &UdpSocket = socket;
                let mut buf = vec![0u8; 65535];
                loop {
                    tokio::select! {
                        request = vless::read_udp_packet(&mut inbound_read) => {
                            let Ok(packet) = request else { break };
                            let encoded = codec.encode(&target, &packet)?;
                            socket.send(&encoded).await?;
                            if let Some(r) = &reporter {
                                r.uplink(packet.len() as u64);
                            }
                        }
                        response = socket.recv(&mut buf) => {
                            let n = response?;
                            let (_, payload) = codec.decode(&buf[..n])?;
                            vless::write_udp_packet(&mut inbound_write, &payload).await?;
                            if let Some(r) = &reporter {
                                r.downlink(payload.len() as u64);
                            }
                        }
                    }
                }
            }
            UdpTunnel::Trojan { .. } => {
                unreachable!("VLESS UDP sessions never use a Trojan tunnel")
            }
            UdpTunnel::Datagram { .. } => {
                unreachable!("VLESS UDP sessions never use a datagram tunnel")
            }
            UdpTunnel::Socks5Udp {
                socket,
                _control,
                target: udp_target,
            } => {
                let mut buf = vec![0u8; 65535];
                loop {
                    tokio::select! {
                        request = vless::read_udp_packet(&mut inbound_read) => {
                            let Ok(packet) = request else { break };
                            let mut pkt = vec![0, 0, 0];
                            pkt.extend_from_slice(&encode_target_socks(udp_target)?);
                            pkt.extend_from_slice(&packet);
                            socket.send(&pkt).await?;
                            if let Some(r) = &reporter {
                                r.uplink(packet.len() as u64);
                            }
                        }
                        response = socket.recv(&mut buf) => {
                            let n = response?;
                            if n < 4 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
                                continue;
                            }
                            let Ok((_source, used)) = parse_target_socks(&buf[3..n]) else {
                                continue;
                            };
                            vless::write_udp_packet(&mut inbound_write, &buf[3 + used..n]).await?;
                            if let Some(r) = &reporter {
                                r.downlink((n - 3 - used) as u64);
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Serves a VMess UDP request (command 2). The VMess stream is
    /// datagram-oriented: each AEAD record is one datagram.
    async fn handle_inbound_vmess_udp(
        self: Arc<Self>,
        accepted: Accepted,
        out_tag: String,
        inbound_tag: &str,
    ) -> Result<()> {
        let Accepted {
            target,
            stream,
            session,
            email,
            ..
        } = accepted;
        let InboundSession::Vmess(session) = session else {
            bail!("VMess UDP handler called with a non-VMess session");
        };
        let mut inbound = session
            .complete(stream)
            .await
            .context("VMess response header")?;
        let tunnel = self.dial_udp(&out_tag, &target).await?;
        let reporter = self.traffic_reporter(inbound_tag, &out_tag, email);
        let (request_tx, request_rx) = mpsc::channel::<Vec<u8>>(256);
        let (response_tx, mut response_rx) = mpsc::channel::<(Target, Vec<u8>)>(256);
        let flow_target = target.clone();
        let flow = tokio::spawn(async move {
            run_udp_flow(
                tunnel,
                flow_target,
                request_rx,
                UdpResponseSink::Channel(response_tx),
                reporter,
            )
            .await
        });
        let (mut inbound_read, mut inbound_write) = tokio::io::split(&mut inbound);
        let mut buf = vec![0u8; 65535];
        loop {
            tokio::select! {
                read = inbound_read.read(&mut buf) => {
                    match read {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if request_tx.send(buf[..n].to_vec()).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                response = response_rx.recv() => {
                    let Some((_source, payload)) = response else { break };
                    inbound_write.write_all(&payload).await?;
                    inbound_write.flush().await?;
                }
            }
        }
        drop(request_tx);
        flow.abort();
        Ok(())
    }

    /// Serves plain (non-CONNECT) HTTP proxy requests on a persistent client
    /// connection. Request and response bodies are delimited by their HTTP
    /// framing, so the upstream connection can be reused for subsequent
    /// requests to the same target.
    async fn serve_http_plain(
        self: Arc<Self>,
        handler: Arc<HttpInbound>,
        mut client: BoxStream,
        first_target: Target,
        out_tag: String,
        first_head: Vec<u8>,
    ) -> Result<()> {
        let mut upstream: Option<BoxStream> = None;
        let mut upstream_target: Option<Target> = None;
        let mut pending = Some((first_target, first_head));
        while let Some((target, head)) = pending.take() {
            if upstream_target.as_ref() != Some(&target) {
                upstream = None;
                upstream_target = Some(target.clone());
            }
            if upstream.is_none() {
                match self.dial(&out_tag, &target).await {
                    Ok(stream) => upstream = Some(stream),
                    Err(e) => {
                        tracing::debug!(target = %target, outbound = %out_tag, error = %format!("{e:#}"), "HTTP upstream dial failed");
                        let _ = client
                            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        break;
                    }
                }
            }
            let up = upstream.as_mut().unwrap();
            if up.write_all(&head).await.is_err() {
                break;
            }
            let request_framing = http::request_framing(&head);
            if !http::copy_body(&mut client, up, request_framing)
                .await
                .unwrap_or(false)
            {
                break;
            }
            if up.flush().await.is_err() {
                break;
            }
            let resp_head = match http::read_head(up, 64 * 1024).await {
                Ok(h) => h,
                Err(_) => break,
            };
            if client.write_all(&resp_head).await.is_err() {
                break;
            }
            let response_framing = http::response_framing(&resp_head);
            let complete = http::copy_body(up, &mut client, response_framing)
                .await
                .unwrap_or(false);
            let _ = client.flush().await;
            if !complete
                || !http::response_allows_keep_alive(&resp_head)
                || !http::request_wants_keep_alive(&head)
            {
                break;
            }
            match handler.next_request(&mut client).await {
                Ok(Some(next)) => pending = Some(next),
                _ => break,
            }
        }
        Ok(())
    }

    /// Serves a Trojan UDP association (`command = 3`). Each datagram carries
    /// its own destination and is routed independently; replies carry the
    /// source address of the datagram they answer.
    async fn handle_inbound_trojan_udp(
        self: Arc<Self>,
        inbound: Arc<Inbound>,
        stream: BoxStream,
        email: Option<String>,
    ) -> Result<()> {
        let (mut inbound_read, mut inbound_write) = tokio::io::split(stream);
        let (responses, mut response_rx) = mpsc::channel::<(Target, Vec<u8>)>(256);
        let writer_task = tokio::spawn(async move {
            while let Some((source, payload)) = response_rx.recv().await {
                if let Err(e) =
                    trojan::write_udp_packet(&mut inbound_write, &source, &payload).await
                {
                    tracing::debug!(
                        error = %format!("{e:#}"),
                        "Trojan UDP response write failed"
                    );
                    break;
                }
            }
            let _ = inbound_write.shutdown().await;
        });

        let mut flows: HashMap<Target, mpsc::Sender<Vec<u8>>> = HashMap::new();
        loop {
            let (target, payload) = match trojan::read_udp_packet(&mut inbound_read).await {
                Ok(packet) => packet,
                Err(e) => {
                    tracing::debug!(
                        inbound = %inbound.tag,
                        error = %format!("{e:#}"),
                        "Trojan UDP association ended"
                    );
                    break;
                }
            };
            let stale = match flows.get(&target) {
                Some(tx) => tx.is_closed(),
                None => true,
            };
            if stale {
                let (request_tx, request_rx) = mpsc::channel::<Vec<u8>>(256);
                let out_tag = self
                    .router
                    .select_async_with(
                        &target,
                        &inbound.tag,
                        &crate::router::RouteContext {
                            source: None,
                            protocol: None,
                            user: email.clone(),
                            local: None,
                            attrs: None,
                        },
                    )
                    .await
                    .to_owned();
                let reporter = self.traffic_reporter(&inbound.tag, &out_tag, email.clone());
                let engine = self.clone();
                let flow_target = target.clone();
                let flow_responses = UdpResponseSink::Channel(responses.clone());
                tokio::spawn(async move {
                    match engine.dial_udp(&out_tag, &flow_target).await {
                        Ok(tunnel) => {
                            if let Err(e) = run_udp_flow(
                                tunnel,
                                flow_target.clone(),
                                request_rx,
                                flow_responses,
                                reporter,
                            )
                            .await
                            {
                                tracing::debug!(
                                    target = %flow_target,
                                    outbound = %out_tag,
                                    error = %format!("{e:#}"),
                                    "Trojan UDP flow ended"
                                );
                            }
                        }
                        Err(e) => tracing::debug!(
                            target = %flow_target,
                            outbound = %out_tag,
                            error = %format!("{e:#}"),
                            "Trojan UDP flow dial failed"
                        ),
                    }
                });
                flows.insert(target.clone(), request_tx);
            }
            if let Some(tx) = flows.get(&target) {
                match tx.try_send(payload) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        flows.remove(&target);
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        tracing::debug!(
                            inbound = %inbound.tag,
                            target = %target,
                            "Trojan UDP flow queue full; dropping datagram"
                        );
                    }
                }
            }
        }
        drop(flows);
        drop(responses);
        writer_task.abort();
        let _ = writer_task.await;
        Ok(())
    }

    async fn reject(mut stream: BoxStream, session: &InboundSession, why: &str) {
        match session {
            InboundSession::Socks5 {
                reply: true,
                version: 5,
            } => {
                let _ = stream.write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            }
            InboundSession::Socks5 {
                reply: true,
                version: 4,
            } => {
                let _ = stream.write_all(&[0, 0x5b, 0, 0, 0, 0, 0, 0]).await;
            }
            InboundSession::Http { .. } => {
                let _ = stream
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            }
            _ => {}
        }
        tracing::debug!("inbound request rejected: {why}");
    }

    /// Serves an inbound connection whose requested target is `v1.mux.cool`:
    /// finishes the protocol response header and then runs the Mux.Cool
    /// session loop over the same stream.
    async fn handle_mux_session(
        self: Arc<Self>,
        inbound: Arc<Inbound>,
        mut stream: BoxStream,
        session: InboundSession,
        email: Option<String>,
        peer: Option<SocketAddr>,
    ) -> Result<()> {
        let stream: BoxStream = match session {
            InboundSession::Vless => {
                vless::send_response(&mut stream).await?;
                stream
            }
            InboundSession::Vmess(session) => session
                .complete(stream)
                .await
                .context("VMess response header")?,
            InboundSession::Plain => stream,
            _ => bail!("mux sessions are only supported over VLESS, VMess and Trojan"),
        };
        tracing::debug!(inbound = %inbound.tag, "mux session opened");
        mux::serve(stream, self, inbound.tag.clone(), email, peer).await
    }

    async fn handle_connection(
        self: Arc<Self>,
        inbound: Arc<Inbound>,
        tcp: TcpStream,
    ) -> Result<()> {
        let _ = tcp.set_nodelay(true);
        let peer = tcp.peer_addr().ok();
        let local = tcp.local_addr().ok();
        let raw: BoxStream = boxed(tcp);
        self.handle_transport_stream(inbound, raw, peer, local)
            .await
    }

    /// Runs the transport handshake (TLS, WS, gRPC, ...) on a byte stream that
    /// came from a TCP listener, mKCP, QUIC, or a domain socket.
    async fn handle_transport_stream(
        self: Arc<Self>,
        inbound: Arc<Inbound>,
        raw: BoxStream,
        peer: Option<SocketAddr>,
        local: Option<SocketAddr>,
    ) -> Result<()> {
        let Some(permit) = self.acquire_handshake_permit().await else {
            self.log_reject(peer, "tcp", None, &inbound.tag, None, None);
            return Err(anyhow!(
                "inbound \"{}\" transport handshake concurrency limit reached",
                inbound.tag
            ));
        };
        let accepted = match self.policy.handshake.filter(|d| !d.is_zero()) {
            Some(limit) => {
                match tokio::time::timeout(
                    limit,
                    transport::accept_with_meta(raw, inbound.stream.as_ref()),
                )
                .await
                {
                    Ok(result) => result,
                    Err(_) => Err(anyhow!(
                        "inbound \"{}\" transport handshake timed out after {}s",
                        inbound.tag,
                        limit.as_secs()
                    )),
                }
            }
            None => transport::accept_with_meta(raw, inbound.stream.as_ref()).await,
        };
        drop(permit);
        let (stream, tls_meta) = match accepted {
            Ok((stream, meta)) => (stream, meta),
            Err(e) => {
                self.log_reject(peer, "tcp", None, &inbound.tag, None, None);
                return Err(e).context("inbound transport handshake");
            }
        };
        self.handle_protocol_stream(inbound, stream, peer, local, tls_meta)
            .await
    }

    /// Runs the inbound protocol handshake on a stream whose transport layer
    /// is already established (for XHTTP the transport listener produces the
    /// finished stream directly).
    async fn handle_protocol_stream(
        self: Arc<Self>,
        inbound: Arc<Inbound>,
        stream: BoxStream,
        peer: Option<SocketAddr>,
        local: Option<SocketAddr>,
        tls_meta: Option<crate::transport::tls::TlsClientMeta>,
    ) -> Result<()> {
        let Some(permit) = self.acquire_handshake_permit().await else {
            self.log_reject(peer, "tcp", None, &inbound.tag, None, None);
            return Err(anyhow!(
                "inbound \"{}\" protocol handshake concurrency limit reached",
                inbound.tag
            ));
        };
        let handshake = async {
            // VLESS/Trojan fallbacks: connections that do not authenticate as
            // a known proxy request are relayed to the matching fallback
            // destination instead of failing the handshake.
            let stream = if !inbound.fallbacks.is_empty() {
                let prechecked = match &inbound.kind {
                    InboundKind::Vless(_) => {
                        precheck_fallback(&inbound, stream, peer, local, tls_meta).await?
                    }
                    InboundKind::Trojan(_) => {
                        precheck_trojan_fallback(&inbound, stream, peer, local, tls_meta).await?
                    }
                    _ => Some(stream),
                };
                match prechecked {
                    Some(stream) => stream,
                    None => return Ok::<_, anyhow::Error>(None),
                }
            } else {
                stream
            };
            let stream = if let Some(enc) = &inbound.vless_enc {
                vless_enc::server_handshake(stream, enc)
                    .await
                    .context("inbound VLESS encryption handshake")?
            } else {
                stream
            };
            let accepted = match &inbound.kind {
                InboundKind::Socks(h) => h.accept(stream).await,
                InboundKind::Http(h) => h.accept(stream).await,
                InboundKind::Vless(h) => mux::accept_vless(stream, h).await,
                InboundKind::Vmess(h) => h.accept(stream).await,
                InboundKind::Trojan(h) => h.accept(stream).await,
                InboundKind::Shadowsocks(h) => h.accept(stream).await,
                InboundKind::Api => unreachable!("API inbounds never reach the proxy dispatcher"),
            }?;
            Ok(Some(accepted))
        };
        let accepted = match self.policy.handshake.filter(|d| !d.is_zero()) {
            Some(limit) => match tokio::time::timeout(limit, handshake).await {
                Ok(result) => result,
                Err(_) => Err(anyhow!(
                    "inbound \"{}\" handshake timed out after {}s",
                    inbound.tag,
                    limit.as_secs()
                )),
            },
            None => handshake.await,
        };
        drop(permit);
        let accepted = match accepted {
            Ok(Some(accepted)) => accepted,
            Ok(None) => return Ok(()),
            Err(e) => {
                self.log_reject(peer, "tcp", None, &inbound.tag, None, None);
                return Err(e).with_context(|| format!("inbound \"{}\" handshake", inbound.tag));
            }
        };

        let Accepted {
            target,
            stream,
            session,
            early_data,
            email,
        } = accepted;
        // The protocol handlers report the authenticated account's email on
        // `Accepted`. The config-level fallback is only meaningful for
        // single-user Shadowsocks inbounds that have no per-user table
        // (`settings.email`); for the other protocols an authenticated user
        // with an empty email must not be attributed to someone else.
        let email = match (&inbound.kind, email) {
            (_, Some(email)) => Some(email),
            (InboundKind::Shadowsocks(_), None) => inbound.single_user_email.clone(),
            _ => None,
        };
        // `policy.levels."0".statsUserOnline`: count this session's source IP
        // as online for the authenticated user until the connection ends.
        let _online_guard = self.track_user_online(email.as_deref(), peer);
        if mux::is_mux_target(&target) {
            return self
                .handle_mux_session(inbound, stream, session, email, peer)
                .await;
        }
        if matches!(&session, InboundSession::Socks5Udp { .. }) {
            let InboundSession::Socks5Udp { hint } = session else {
                unreachable!()
            };
            self.log_accept(peer, "udp", &hint, &inbound.tag, "", email.as_deref());
            return self.handle_socks_udp(inbound, stream, hint, peer).await;
        }
        if matches!(&session, InboundSession::TrojanUdp) {
            self.log_accept(peer, "udp", &target, &inbound.tag, "", email.as_deref());
            return self.handle_inbound_trojan_udp(inbound, stream, email).await;
        }
        // Sniff the first application bytes (HTTP Host / TLS SNI) for
        // destination override / route-only semantics. Runs after the
        // transport + inbound protocol handshakes (plaintext) and before
        // dial/UDP special cases. The replay wrapper preserves all bytes.
        //
        // Xray's HTTP/TLS sniffers are TCP-only (`common/sniff/sniffer.go`),
        // so datagram sessions are never sniffed: an arbitrary UDP payload
        // must not override the route/dial target of a UDP flow.
        let is_udp_session = session_is_udp(&session);
        // Plain HTTP inbounds consume the request head into `early_data`; it is
        // the first application data (and the only request bytes the client has
        // sent so far), so it is what gets sniffed - never the body behind it.
        let plain_http = matches!(&session, InboundSession::Http { reply: false });
        let mut early_data = early_data;
        let (route_target, target, stream, sniff_result, sniff_extra_attrs) =
            match inbound.sniffing.as_ref() {
                Some(cfg) if cfg.enabled && !cfg.metadata_only && !is_udp_session => {
                    let protocols: std::collections::HashSet<_> = cfg
                        .dest_override
                        .iter()
                        .filter_map(|s| match s.to_ascii_lowercase().as_str() {
                            "http" => Some(crate::sniff::SniffProtocol::Http),
                            "tls" | "https" | "ssl" => Some(crate::sniff::SniffProtocol::Tls),
                            _ => None,
                        })
                        .collect();
                    let SniffedConnection {
                        result,
                        extra_attrs,
                        stream,
                    } = sniff_connection(&mut early_data, stream, plain_http).await;
                    let excluded = |r: &crate::sniff::SniffResult| -> bool {
                        match inbound.sniff_exclusions.as_ref() {
                            Some(ex) => ex.is_excluded(r, &target),
                            None => false,
                        }
                    };
                    let overrides = |r: &crate::sniff::SniffResult| -> bool {
                        protocols.contains(&r.protocol) && !excluded(r)
                    };
                    let route_target = match &result {
                        Some(r) if overrides(r) => crate::sniff::route_target(&target, r, true),
                        _ => target.clone(),
                    };
                    let dial_target = match &result {
                        Some(r) if overrides(r) => {
                            crate::sniff::route_target(&target, r, !cfg.route_only)
                        }
                        _ => target.clone(),
                    };
                    (route_target, dial_target, stream, result, extra_attrs)
                }
                _ => (target.clone(), target, stream, None, BTreeMap::new()),
            };
        // Xray's plain-HTTP inbound sets `content.Protocol = "http/1.1"` and
        // the request attributes unconditionally when it parses the request
        // (`proxy/http/server.go:233-242`); the dispatcher's sniffer only
        // overrides `protocol` when it resolves one (`default.go:296-298`).
        // A Host-less head (or sniffing disabled) therefore still reports
        // `http/1.1` and its attributes while the destination is only
        // overridden by a successful sniff.
        let (sniff_protocol, sniff_attrs) = if plain_http {
            let protocol = match &sniff_result {
                Some(result) => Some(result.protocol.as_str()),
                None => Some("http/1.1"),
            };
            // The attributes are the inbound's own, whether or not the sniffer
            // resolved a Host: Xray's `SniffHTTP` leaves the attributes of a
            // plain-HTTP inbound untouched (`ShouldSniffAttr` is false when
            // the content already has attributes).
            (protocol, Some(plain_http_inbound_attrs(&early_data)))
        } else {
            // Xray records the HTTP routing attributes even when the sniffer
            // resolves no protocol (Host-less or partial head, malformed
            // `Host` port): they reach routing `attrs` rules while `protocol`
            // stays unset and the destination is not overridden. A resolved
            // sniff carries its attributes on the result itself.
            let protocol = sniff_result.as_ref().map(|r| r.protocol.as_str());
            let attrs = match sniff_result {
                Some(result) => Some(result.attrs),
                None if sniff_extra_attrs.is_empty() => None,
                None => Some(sniff_extra_attrs),
            };
            (protocol, attrs)
        };
        let out_tag = self
            .router
            .select_async_with(
                &route_target,
                &inbound.tag,
                &crate::router::RouteContext {
                    source: peer,
                    protocol: sniff_protocol,
                    user: email.clone(),
                    local,
                    attrs: sniff_attrs,
                },
            )
            .await
            .to_owned();
        tracing::debug!(
            inbound = %inbound.tag,
            outbound = %out_tag,
            target = %target,
            "dispatching connection"
        );
        if matches!(&session, InboundSession::VlessUdp) {
            self.log_accept(
                peer,
                "udp",
                &target,
                &inbound.tag,
                &out_tag,
                email.as_deref(),
            );
            return self
                .handle_inbound_vless_udp(
                    Accepted {
                        target,
                        stream,
                        session,
                        early_data,
                        email,
                    },
                    out_tag,
                    &inbound.tag,
                )
                .await;
        }
        if matches!(&session, InboundSession::Vmess(s) if s.is_udp()) {
            self.log_accept(
                peer,
                "udp",
                &target,
                &inbound.tag,
                &out_tag,
                email.as_deref(),
            );
            return self
                .handle_inbound_vmess_udp(
                    Accepted {
                        target,
                        stream,
                        session,
                        early_data,
                        email,
                    },
                    out_tag,
                    &inbound.tag,
                )
                .await;
        }
        if matches!(&session, InboundSession::Http { reply: false }) {
            let InboundKind::Http(handler) = &inbound.kind else {
                bail!("plain HTTP session on a non-HTTP inbound");
            };
            return self
                .serve_http_plain(handler.clone(), stream, target, out_tag, early_data)
                .await;
        }
        let outbound = match self.dial(&out_tag, &target).await {
            Ok(s) => s,
            Err(e) => {
                Self::reject(stream, &session, &e.to_string()).await;
                let dest = target.to_string();
                self.log_reject(
                    peer,
                    "tcp",
                    Some(&dest),
                    &inbound.tag,
                    Some(&out_tag),
                    email.as_deref(),
                );
                return Err(e).context(format!("outbound \"{out_tag}\" failed"));
            }
        };
        self.log_accept(
            peer,
            "tcp",
            &target,
            &inbound.tag,
            &out_tag,
            email.as_deref(),
        );
        let reporter = self.traffic_reporter(&inbound.tag, &out_tag, email.clone());
        let limits = self.relay_limits();

        let mut stream = stream;
        let mut outbound = outbound;
        if !early_data.is_empty() {
            outbound.write_all(&early_data).await?;
            outbound.flush().await?;
            if let Some(reporter) = &reporter {
                reporter.uplink(early_data.len() as u64);
            }
        }
        let bytes = match session {
            InboundSession::Plain => relay_tracked(stream, outbound, reporter, limits).await?,
            InboundSession::Vless => {
                vless::send_response(&mut stream).await?;
                relay_tracked(stream, outbound, reporter, limits).await?
            }
            InboundSession::VlessVision { user_id } => {
                vless::send_response(&mut stream).await?;
                let vision = vless::wrap_vision_server(stream, user_id);
                relay_tracked(vision, outbound, reporter, limits).await?
            }
            InboundSession::VlessUdp
            | InboundSession::Socks5Udp { .. }
            | InboundSession::TrojanUdp => {
                unreachable!("datagram sessions are handled before generic dispatch")
            }
            InboundSession::Vmess(session) => {
                let vmess = session
                    .complete(stream)
                    .await
                    .context("VMess response header")?;
                relay_tracked(vmess, outbound, reporter, limits).await?
            }
            InboundSession::Socks5 { reply, version } => {
                if reply {
                    if version == 5 {
                        stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                    } else {
                        stream.write_all(&[0, 0x5a, 0, 0, 0, 0, 0, 0]).await?;
                    }
                }
                relay_tracked(stream, outbound, reporter, limits).await?
            }
            InboundSession::Http { reply } => {
                if reply {
                    stream
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await?;
                }
                relay_tracked(stream, outbound, reporter, limits).await?
            }
        };
        tracing::debug!(
            inbound = %inbound.tag,
            outbound = %out_tag,
            target = %target,
            bytes = bytes,
            "connection finished"
        );
        Ok(())
    }

    /// Receives Shadowsocks UDP packets on one inbound and dispatches them
    /// through the same router/outbound pool as TCP. Replies are encrypted
    /// with the user/session context extracted from each request.
    async fn serve_shadowsocks_udp(
        self: Arc<Self>,
        inbound: Arc<Inbound>,
        socket: Arc<UdpSocket>,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<()> {
        let mut buf = vec![0u8; 65535];
        let mut flows: HashMap<(SocketAddr, Target, Vec<u8>), mpsc::Sender<Vec<u8>>> =
            HashMap::new();
        let mut packets: u64 = 0;
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                received = socket.recv_from(&mut buf) => {
                    let (n, peer) = match received {
                        Ok(v) => v,
                        Err(e) => {
                            tracing::warn!("Shadowsocks UDP receive on \"{}\" failed: {e}", inbound.tag);
                            continue;
                        }
                    };
                    let InboundKind::Shadowsocks(handler) = &inbound.kind else {
                        continue;
                    };
                    let decoded = match handler.decode_udp_packet(peer, &buf[..n]) {
                        Ok(v) => v,
                        Err(e) => {
                            tracing::trace!(inbound = %inbound.tag, peer = %peer, error = %e, "dropping invalid Shadowsocks UDP packet");
                            continue;
                        }
                    };
                    packets = packets.wrapping_add(1);
                    if packets % 256 == 0 {
                        flows.retain(|_, tx| !tx.is_closed());
                    }
                    let key = (peer, decoded.target.clone(), decoded.reply.flow_tag());
                    let stale = match flows.get(&key) {
                        Some(tx) => tx.is_closed(),
                        None => true,
                    };
                    if stale {
                        let (request_tx, request_rx) = mpsc::channel::<Vec<u8>>(256);
                        let out_tag = self
                            .router
                            .select_async_with(
                                &decoded.target,
                                &inbound.tag,
                                &crate::router::RouteContext {
                                    source: Some(peer),
                                    protocol: None,
                                    user: decoded.email.clone(),
                                    local: None,
                                    attrs: None,
                                },
                            )
                            .await
                            .to_owned();
                        self.log_accept(
                            Some(peer),
                            "udp",
                            &decoded.target,
                            &inbound.tag,
                            &out_tag,
                            decoded.email.as_deref(),
                        );
                        let reporter =
                            self.traffic_reporter(&inbound.tag, &out_tag, decoded.email.clone());
                        let engine = self.clone();
                        let target = decoded.target.clone();
                        let sink = UdpResponseSink::Shadowsocks {
                            reply: decoded.reply.clone(),
                            peer,
                            socket: socket.clone(),
                        };
                        tokio::spawn(async move {
                            match engine.dial_udp(&out_tag, &target).await {
                                Ok(tunnel) => {
                                    if let Err(e) = run_udp_flow(tunnel, target.clone(), request_rx, sink, reporter).await {
                                        tracing::debug!(target = %target, outbound = %out_tag, error = %format!("{e:#}"), "Shadowsocks UDP flow ended");
                                    }
                                }
                                Err(e) => {
                                    tracing::debug!(target = %target, outbound = %out_tag, error = %format!("{e:#}"), "Shadowsocks UDP flow dial failed");
                                }
                            }
                        });
                        flows.insert(key.clone(), request_tx);
                    }
                    if let Some(tx) = flows.get(&key) {
                        let _ = tx.try_send(decoded.payload);
                    }
                }
            }
        }
        Ok(())
    }

    pub async fn start(self: Arc<Self>) -> Result<Running> {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tasks = Vec::new();
        let mut addrs = Vec::new();
        let mut plugins = Vec::new();
        let mut metrics_addr = None;
        if let Some(listen) = &self.metrics_listen {
            let listener = TcpListener::bind(listen.as_str())
                .await
                .with_context(|| format!("bind metrics listener on {listen}"))?;
            let local = listener.local_addr()?;
            metrics_addr = Some(local);
            let stats = self.stats.clone();
            let rx = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                crate::metrics::serve(listener, stats, rx).await;
            }));
            tracing::info!("metrics server listening on {local}");
        }
        for inbound in &self.inbounds {
            let stream_cfg = inbound.stream.as_ref();
            if transport::is_datagram_transport(stream_cfg)
                || transport::is_domainsocket_transport(stream_cfg)
                || transport::is_xhttp_transport(stream_cfg)
            {
                let xhttp = transport::is_xhttp_transport(stream_cfg);
                let instance = self.clone();
                let inb = inbound.clone();
                let on_conn: transport::ConnHandler = Box::new(move |stream| {
                    let engine = instance.clone();
                    let inbound = inb.clone();
                    tokio::spawn(async move {
                        let result = if xhttp {
                            engine
                                .handle_protocol_stream(inbound.clone(), stream, None, None, None)
                                .await
                        } else {
                            engine
                                .handle_transport_stream(inbound.clone(), stream, None, None)
                                .await
                        };
                        if let Err(e) = result {
                            tracing::debug!(inbound = %inbound.tag, error = %format!("{e:#}"), "connection closed with error");
                        }
                    });
                });
                let local = transport::listen_special(
                    inbound.listen.as_str(),
                    inbound.port,
                    stream_cfg,
                    shutdown_rx.clone(),
                    on_conn,
                )
                .await
                .with_context(|| format!("bind inbound \"{}\"", inbound.tag))?;
                addrs.push(local);
                tracing::info!(
                    "inbound \"{}\" listening on {} ({:?})",
                    inbound.tag,
                    local,
                    inbound.kind_name()
                );
                continue;
            }
            let local: SocketAddr;
            let mut tcp_listener: Option<TcpListener> = None;
            let mut udp_socket: Option<Arc<UdpSocket>> = None;
            // SIP003: the plugin owns the public endpoint and forwards to a
            // loopback port that this process listens on.
            let mut bind_listen = inbound.listen.clone();
            let mut bind_port = inbound.port;
            let mut public_local: Option<SocketAddr> = None;
            if let Some((plugin, opts)) = &inbound.ss_plugin {
                let public_port = if inbound.port == 0 {
                    let probe = std::net::TcpListener::bind((inbound.listen.as_str(), 0))
                        .with_context(|| {
                            format!(
                                "reserve a port for SIP003 plugin inbound \"{}\" on {}",
                                inbound.tag, inbound.listen
                            )
                        })?;
                    probe.local_addr()?.port()
                } else {
                    inbound.port
                };
                let (process, internal_port) =
                    ss_plugin::start_server(plugin, opts, &inbound.listen, public_port)
                        .with_context(|| {
                            format!("start SIP003 plugin for inbound \"{}\"", inbound.tag)
                        })?;
                plugins.push(process);
                bind_listen = "127.0.0.1".to_owned();
                bind_port = internal_port;
                let ip: IpAddr = inbound
                    .listen
                    .parse()
                    .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
                public_local = Some(SocketAddr::new(ip, public_port));
            }

            if inbound.tcp_enabled {
                // With `port: 0` the OS picks the TCP port and the UDP socket
                // must bind the same port number, which another listener (in
                // tests, a parallel test's UDP socket) may already hold on the
                // UDP side. Retry with a fresh TCP port instead of failing the
                // whole inbound.
                let mut udp_retries = 0u32;
                let (listener, addr, udp_bound) = loop {
                    let listener = TcpListener::bind((bind_listen.as_str(), bind_port))
                        .await
                        .with_context(|| {
                            format!(
                                "bind TCP inbound \"{}\" on {}:{}",
                                inbound.tag, bind_listen, bind_port
                            )
                        })?;
                    let addr = listener.local_addr()?;
                    if !inbound.udp_enabled {
                        break (listener, addr, None);
                    }
                    match UdpSocket::bind((inbound.listen.as_str(), addr.port())).await {
                        Ok(udp) => break (listener, addr, Some(udp)),
                        Err(_) if bind_port == 0 && udp_retries < 32 => {
                            udp_retries += 1;
                            continue;
                        }
                        Err(e) => {
                            return Err(e).with_context(|| {
                                format!(
                                    "bind UDP inbound \"{}\" on {}:{}",
                                    inbound.tag,
                                    inbound.listen,
                                    addr.port()
                                )
                            });
                        }
                    }
                };
                local = public_local.unwrap_or(addr);
                if let Some(udp) = udp_bound {
                    udp_socket = Some(Arc::new(udp));
                }
                tcp_listener = Some(listener);
            } else if inbound.udp_enabled {
                let udp = UdpSocket::bind((bind_listen.as_str(), bind_port))
                    .await
                    .with_context(|| {
                        format!(
                            "bind UDP inbound \"{}\" on {}:{}",
                            inbound.tag, bind_listen, bind_port
                        )
                    })?;
                local = udp.local_addr()?;
                udp_socket = Some(Arc::new(udp));
            } else {
                bail!(
                    "inbound \"{}\" has neither TCP nor UDP enabled",
                    inbound.tag
                );
            }

            addrs.push(local);
            tracing::info!(
                "inbound \"{}\" listening on {} ({:?}; tcp={}, udp={})",
                inbound.tag,
                local,
                inbound.kind_name(),
                inbound.tcp_enabled,
                inbound.udp_enabled
            );

            if matches!(inbound.kind, InboundKind::Api) {
                let Some(listener) = tcp_listener else {
                    bail!("api inbound \"{}\" must listen on TCP", inbound.tag);
                };
                let instance = self.clone();
                let services = self.api_services.clone();
                let rx = shutdown_rx.clone();
                tasks.push(tokio::spawn(async move {
                    if let Err(e) = crate::api::serve(listener, instance, services, rx).await {
                        tracing::warn!(error = %format!("{e:#}"), "API service ended");
                    }
                }));
                continue;
            }

            if let Some(listener) = tcp_listener {
                let instance = self.clone();
                let inbound = inbound.clone();
                let mut rx = shutdown_rx.clone();
                tasks.push(tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            changed = rx.changed() => {
                                if changed.is_err() || *rx.borrow() { break; }
                            }
                            accepted = listener.accept() => {
                                match accepted {
                                    Ok((tcp, peer)) => {
                                        let engine = instance.clone();
                                        let inbound = inbound.clone();
                                        tokio::spawn(async move {
                                            if let Err(e) = engine.handle_connection(inbound.clone(), tcp).await {
                                                tracing::debug!(inbound = %inbound.tag, peer = %peer, error = %format!("{e:#}"), "connection closed with error");
                                            }
                                        });
                                    }
                                    Err(e) => tracing::warn!("accept on inbound \"{}\" failed: {e}", inbound.tag),
                                }
                            }
                        }
                    }
                }));
            }
            if let Some(udp) = udp_socket {
                if !matches!(inbound.kind, InboundKind::Shadowsocks(_)) {
                    bail!("UDP listener is only implemented for Shadowsocks inbounds");
                }
                let instance = self.clone();
                let inbound = inbound.clone();
                let rx = shutdown_rx.clone();
                tasks.push(tokio::spawn(async move {
                    if let Err(e) = instance.clone().serve_shadowsocks_udp(inbound.clone(), udp, rx).await {
                        tracing::warn!(inbound = %inbound.tag, error = %format!("{e:#}"), "Shadowsocks UDP listener ended");
                    }
                }));
            }
        }
        Ok(Running {
            addrs,
            shutdown_tx,
            tasks,
            _plugins: plugins,
            metrics_addr,
            _private: (),
        })
    }
}

impl Inbound {
    fn kind_name(&self) -> &'static str {
        match &self.kind {
            InboundKind::Socks(_) => "socks",
            InboundKind::Http(_) => "http",
            InboundKind::Vless(_) => "vless",
            InboundKind::Vmess(_) => "vmess",
            InboundKind::Trojan(_) => "trojan",
            InboundKind::Shadowsocks(_) => "shadowsocks",
            InboundKind::Api => "api",
        }
    }
}

async fn relay(mut a: BoxStream, mut b: BoxStream) -> Result<u64> {
    match tokio::io::copy_bidirectional(&mut a, &mut b).await {
        Ok((up, down)) => Ok(up + down),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionAborted
            ) =>
        {
            tracing::debug!(kind = ?e.kind(), error = %e, "relay ended with transport error");
            Ok(0)
        }
        Err(e) => Err(e).context("relay failed"),
    }
}

/// Same as [`relay`], but reports per-direction byte counts to the traffic
/// counters as they happen and enforces the `policy.levels."0"` limits:
/// `connIdle` (idle timeout), `uplinkOnly` / `downlinkOnly` (how long the
/// remaining direction may stay open after the other one closed) and
/// `bufferSize` (relay buffer).
async fn relay_tracked(
    a: BoxStream,
    b: BoxStream,
    reporter: Option<TrafficReporter>,
    limits: RelayLimits,
) -> Result<u64> {
    let RelayLimits {
        idle,
        uplink_only,
        downlink_only,
        buffer_size,
    } = limits;
    if reporter.is_none()
        && idle.is_none()
        && uplink_only.is_none()
        && downlink_only.is_none()
        && buffer_size == DEFAULT_RELAY_BUFFER
    {
        return relay(a, b).await;
    }
    let (mut a_read, mut a_write) = tokio::io::split(a);
    let (mut b_read, mut b_write) = tokio::io::split(b);
    let start = Instant::now();
    // Milliseconds since `start` of the last byte moved in either direction.
    let last_activity = Arc::new(AtomicU64::new(0));
    let mut uplink = {
        let reporter = reporter.clone();
        let activity = last_activity.clone();
        tokio::spawn(async move {
            copy_counted(
                &mut a_read,
                &mut b_write,
                reporter.as_ref(),
                &activity,
                idle,
                start,
                true,
                buffer_size,
            )
            .await
        })
    };
    let mut downlink = {
        let activity = last_activity.clone();
        tokio::spawn(async move {
            copy_counted(
                &mut b_read,
                &mut a_write,
                reporter.as_ref(),
                &activity,
                idle,
                start,
                false,
                buffer_size,
            )
            .await
        })
    };

    type Direction = Result<Result<u64>, tokio::task::JoinError>;
    let mut up_done: Option<Direction> = None;
    let mut down_done: Option<Direction> = None;
    // Wait for the first direction to finish.
    tokio::select! {
        result = &mut uplink => up_done = Some(result),
        result = &mut downlink => down_done = Some(result),
    }
    if up_done.is_some() {
        // The client stopped sending (uplink ended): keep the remaining
        // downlink open for at most `downlinkOnly` seconds, then close it.
        match downlink_only {
            Some(limit) => match tokio::time::timeout(limit, &mut downlink).await {
                Ok(result) => down_done = Some(result),
                Err(_) => {
                    downlink.abort();
                    let _ = downlink.await;
                    down_done = Some(Ok(Ok(0)));
                }
            },
            None => down_done = Some(downlink.await),
        }
    } else {
        // The target stopped sending (downlink ended): keep the remaining
        // uplink open for at most `uplinkOnly` seconds, then close it.
        match uplink_only {
            Some(limit) => match tokio::time::timeout(limit, &mut uplink).await {
                Ok(result) => up_done = Some(result),
                Err(_) => {
                    uplink.abort();
                    let _ = uplink.await;
                    up_done = Some(Ok(Ok(0)));
                }
            },
            None => up_done = Some(uplink.await),
        }
    }

    let up = match up_done.unwrap_or(Ok(Ok(0))) {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(e)) => return Err(e),
        Err(e) => return Err(anyhow!("uplink relay task failed: {e}")),
    };
    let down = match down_done.unwrap_or(Ok(Ok(0))) {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(e)) => return Err(e),
        Err(e) => return Err(anyhow!("downlink relay task failed: {e}")),
    };
    Ok(up + down)
}

/// Copies one direction of a relay, reporting every chunk to `reporter`
/// (`uplink` selects which counter set) and stopping when the connection has
/// been idle for `idle` in both directions. Transport-level resets end the
/// direction quietly, matching [`relay`].
#[allow(clippy::too_many_arguments)]
async fn copy_counted<R, W>(
    reader: &mut R,
    writer: &mut W,
    reporter: Option<&TrafficReporter>,
    activity: &Arc<AtomicU64>,
    idle: Option<Duration>,
    start: Instant,
    uplink: bool,
    buffer_size: usize,
) -> Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; buffer_size.max(1024)];
    let mut total = 0u64;
    loop {
        let read = match idle {
            Some(idle) => loop {
                let last = Duration::from_millis(activity.load(Ordering::Relaxed));
                let deadline = last + idle;
                let elapsed = start.elapsed();
                if elapsed >= deadline {
                    tracing::debug!(idle_seconds = idle.as_secs(), "relay idle timeout");
                    let _ = writer.shutdown().await;
                    return Ok(total);
                }
                let remaining = deadline - elapsed;
                match tokio::time::timeout(remaining, reader.read(&mut buf)).await {
                    Ok(result) => break result,
                    Err(_) => continue,
                }
            },
            None => reader.read(&mut buf).await,
        };
        let n = match read {
            Ok(0) => break,
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::ConnectionAborted
                ) =>
            {
                break;
            }
            Err(e) => return Err(e).context("relay read failed"),
        };
        match writer.write_all(&buf[..n]).await {
            Ok(()) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::ConnectionAborted
                ) =>
            {
                break;
            }
            Err(e) => return Err(e).context("relay write failed"),
        }
        total += n as u64;
        activity.store(
            u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        if let Some(reporter) = reporter {
            if uplink {
                reporter.uplink(n as u64);
            } else {
                reporter.downlink(n as u64);
            }
        }
    }
    let _ = writer.shutdown().await;
    Ok(total)
}

pub struct Running {
    pub addrs: Vec<SocketAddr>,
    /// Local address of the `metrics.listen` HTTP endpoint, when configured.
    pub metrics_addr: Option<SocketAddr>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
    _plugins: Vec<ss_plugin::PluginProcess>,
    _private: (),
}

impl Running {
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks.drain(..) {
            let _ = task.await;
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        for task in &self.tasks {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn instance_with_inbound(inbound: Value) -> Result<Arc<Instance>> {
        let config: Config = serde_json::from_value(json!({
            "inbounds": [inbound],
            "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
        }))?;
        Ok(Arc::new(Instance::from_config(config)?))
    }

    #[test]
    fn dynamic_user_flow_is_validated_against_the_inbound() {
        let plain = instance_with_inbound(json!({
            "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "vless",
            "settings": {"clients": []}, "streamSettings": {"network": "tcp", "security": "none"}
        }))
        .unwrap();
        assert!(plain.validate_user_flow("in", None).is_ok());
        assert!(plain.validate_user_flow("in", Some("")).is_ok());
        let err = plain
            .validate_user_flow("in", Some("xtls-rprx-vision"))
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("requires security"),
            "unexpected error: {err:#}"
        );

        let tls = instance_with_inbound(json!({
            "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "vless",
            "settings": {"clients": []},
            "streamSettings": {
                "network": "tcp", "security": "tls",
                "tlsSettings": {"certificates": [{"certificateFile": "tests/fixtures/localhost.crt", "keyFile": "tests/fixtures/localhost.key"}]}
            }
        }))
        .unwrap();
        assert!(tls
            .validate_user_flow("in", Some("xtls-rprx-vision"))
            .is_ok());
        assert!(tls.validate_user_flow("missing", None).is_ok());
        assert!(tls
            .validate_user_flow("missing", Some("xtls-rprx-vision"))
            .is_err());
    }

    #[test]
    fn fallback_selection_prefers_sni_alpn_and_path_specificity() {
        let fb = |name: &str, alpn: &str, path: &str, port: u16| FallbackEntry {
            name: name.into(),
            alpn: alpn.into(),
            path: path.into(),
            dest: Target::new(
                crate::address::Address::Ip("127.0.0.1".parse().unwrap()),
                port,
            ),
            xver: 0,
        };
        let entries = vec![
            fb("", "", "", 1),
            fb("example.com", "", "", 2),
            fb("example.com", "h2", "", 3),
            fb("example.com", "h2", "/api", 4),
        ];
        let table = FallbackTable::new(entries);
        let prefix = b"GET /api HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let pick = |sni: Option<&str>, alpn: Option<&str>| {
            table.pick(prefix, sni, alpn).unwrap().dest.port
        };
        assert_eq!(pick(Some("example.com"), Some("h2")), 4);
        assert_eq!(pick(Some("EXAMPLE.com"), Some("h2")), 4);
        assert_eq!(pick(Some("example.com"), Some("http/1.1")), 2);
        assert_eq!(pick(Some("other.com"), Some("h2")), 1);
        assert_eq!(pick(None, None), 1);
        let only_named = FallbackTable::new(vec![fb("example.com", "", "", 2)]);
        assert!(only_named.pick(prefix, Some("other.com"), None).is_none());
        // Configured names/ALPNs are stored verbatim: Xray lowercases only the
        // runtime SNI/ALPN (`inbound.go:333-334`), so a mixed-case configured
        // entry never matches a server name and falls to the default bucket.
        let mixed = FallbackTable::new(vec![fb("", "", "", 9), fb("Example.COM", "", "", 2)]);
        // The runtime SNI is lowercased, so the mixed-case bucket is never
        // reachable: every casing of the name lands in the default bucket.
        for sni in ["example.com", "EXAMPLE.COM", "Example.COM", "x.Example.COM"] {
            assert_eq!(
                mixed.pick(prefix, Some(sni), None).unwrap().dest.port,
                9,
                "SNI {sni}"
            );
        }
        // Same for a mixed-case ALPN bucket: the runtime ALPN is lowercased.
        let h2_only = FallbackTable::new(vec![fb("", "", "", 9), fb("example.com", "H2", "", 3)]);
        for alpn in ["h2", "H2", "h2 "] {
            assert_eq!(
                h2_only
                    .pick(prefix, Some("example.com"), Some(alpn))
                    .unwrap()
                    .dest
                    .port,
                9,
                "ALPN {alpn}"
            );
        }
        // An all-lowercase configured ALPN bucket still matches.
        let lower = FallbackTable::new(vec![fb("", "", "", 9), fb("example.com", "h2", "", 3)]);
        assert_eq!(
            lower
                .pick(prefix, Some("example.com"), Some("H2"))
                .unwrap()
                .dest
                .port,
            3
        );
    }

    #[test]
    fn http_request_path_mirrors_xray_byte_offsets() {
        // A `/` at offset 4 (3-letter method) preceded by a space.
        assert_eq!(
            http_request_path(b"GET /api HTTP/1.1\r\nHost: x\r\n\r\n"),
            "/api"
        );
        // Methods up to 7 bytes place `/` at offsets 4..=8.
        assert_eq!(http_request_path(b"POST /a HTTP/1.1\r\nxxxxx"), "/a");
        assert_eq!(http_request_path(b"OPTIONS /b HTTP/1.1\r\nxxxxx"), "/b");
        // An 8-byte method puts `/` at offset 9: outside Xray's window.
        assert_eq!(http_request_path(b"PROPFIND /d HTTP/1.1\r\nxxxxx"), "");
        // Not preceded by a space, or not a `/`: no path.
        assert_eq!(http_request_path(b"GETX/abc HTTP/1.1\r\nxxxxx"), "");
        // The path stops at `?`, ` `, `\r`/`\n` (separator excluded).
        assert_eq!(http_request_path(b"GET /api?x=1 HTTP/1.1\r\nxxxxx"), "/api");
        assert_eq!(http_request_path(b"GET /api xyz HTTP/1.1\r\nxxxxx"), "/api");
        // A CR/LF before `?` or ` ` breaks the scan without selecting a path
        // (Xray only assigns `path` on `?`/` `).
        assert_eq!(http_request_path(b"GET /api\r\nHost: x\r\n\r\nxxxx"), "");
        assert_eq!(http_request_path(b"GET /api\nHost: x\r\n\r\nxxxxx"), "");
        // The scan bound is byte 64 (j < 64): with "/" at byte 4, a space at
        // byte 63 terminates the path ("/" + 58 'a's, bytes 4..=62), a space
        // at byte 64 is outside the scan (path stays empty).
        let mut fits = b"GET /".to_vec();
        fits.extend_from_slice(&[b'a'; 58]);
        fits.extend_from_slice(b" HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!(fits[63], b' ');
        assert_eq!(http_request_path(&fits), format!("/{}", "a".repeat(58)));
        let mut too_long = b"GET /".to_vec();
        too_long.extend_from_slice(&[b'a'; 59]);
        too_long.extend_from_slice(b" HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!(too_long[64], b' ');
        assert_eq!(http_request_path(&too_long), "");
        // Fewer than 18 bytes read: no path extraction (Xray `firstLen < 18`).
        assert_eq!(http_request_path(b"GET /api HTTP/1.1"), "");
        // h2c guard: byte[4] == '*' skips path extraction.
        assert_eq!(http_request_path(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), "");
    }

    #[test]
    fn fallback_unix_destinations_are_rejected_as_unsupported() {
        // Xray derives `type = "unix"` for an absolute path or `@abstract`
        // name; this build rejects them with a message that says so.
        for dest in [
            json!("/var/run/fallback.sock"),
            json!("@abstract-fallback"),
            json!("/tmp/x.sock"),
        ] {
            let err = parse_fallbacks(&json!({"fallbacks": [{"dest": dest}]}))
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("unix socket") && err.contains("not supported"),
                "dest {dest}: {err}"
            );
            // An explicit `type: "tcp"` means Xray never derives unix, so the
            // dest goes through the normal host:port parsing instead.
            let err = parse_fallbacks(&json!({"fallbacks": [{"dest": dest, "type": "tcp"}]}))
                .unwrap_err()
                .to_string();
            assert!(
                !err.contains("unix socket"),
                "dest {dest} with type tcp: {err}"
            );
        }
        for ty in [json!("unix"), json!("UNIX")] {
            let err = parse_fallbacks(&json!({"fallbacks": [{"dest": "/tmp/x.sock", "type": ty}]}))
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("unix socket") && err.contains("not supported"),
                "type {ty}: {err}"
            );
        }
        // A normal TCP dest is unaffected.
        assert!(parse_fallbacks(&json!({"fallbacks": [{"dest": "127.0.0.1:8080"}]})).is_ok());
    }

    #[test]
    fn api_services_matching_mirrors_xray() {
        for name in [
            "HandlerService",
            "handlerservice",
            "HANDLERSERVICE",
            "LoggerService",
            "StatsService",
            "statsService",
            "ReflectionService",
            "reflectionservice",
            "ObservatoryService",
            "RoutingService",
            "routingservice",
        ] {
            assert!(
                crate::config::canonical_api_service(name).is_some(),
                "{name} should be a known API service"
            );
        }
        assert_eq!(
            crate::config::canonical_api_service("routingservice"),
            Some("RoutingService")
        );
        // Unknown names are ignored by Xray, not errors.
        for name in ["", "FooService", "ApiService", "HandlerService "] {
            assert_eq!(crate::config::canonical_api_service(name), None, "{name}");
        }
    }

    #[test]
    fn api_configuration_accepts_xray_services_and_ignores_unknown_names() {
        let config = |services: Value| -> Result<Arc<Instance>> {
            instance_from_json(json!({
                "api": {"tag": "api", "listen": "127.0.0.1", "port": 1, "services": services},
                "inbounds": [],
                "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]
            }))
        };
        // Standard Xray config: additional services and lowercase names load and
        // are canonicalised; unknown names are ignored like Xray.
        let instance = config(json!([
            "routingservice",
            "ReflectionService",
            "HandlerService",
            "StatsService",
            "ObservatoryService",
            "NotAService"
        ]))
        .unwrap();
        let enabled = instance.api_services().join(",");
        assert_eq!(
            enabled,
            "RoutingService,ReflectionService,HandlerService,StatsService,ObservatoryService"
        );
        // No services configured: nothing is enabled.
        let instance = config(json!([])).unwrap();
        assert!(instance.api_services().is_empty());
    }

    #[test]
    fn tagless_outbounds_are_not_balancer_candidates() {
        // Xray keeps tagless outbounds in `untaggedHandlers`; `Select` only
        // iterates tagged handlers (`app/proxyman/outbound/outbound.go`), so
        // the auto-generated `outbound-{index}` tags must not match a selector
        // or satisfy a `fallbackTag`.
        let config = |outbounds: Value, routing: Value| -> Result<Arc<Instance>> {
            instance_from_json(json!({
                "inbounds": [],
                "outbounds": outbounds,
                "routing": routing
            }))
        };
        // "outbound-" selector only sees the initial implicit tag naming of
        // untagged outbounds: no candidates -> default outbound is used.
        let instance = config(
            json!([
                {"tag": "direct", "protocol": "freedom", "settings": {}},
                {"protocol": "blackhole", "settings": {}},
            ]),
            json!({
                "balancers": [{"tag": "lb", "selector": ["outbound-"], "strategy": {"type": "roundRobin"}}],
                "rules": [{"domain": ["domain:example.com"], "balancerTag": "lb"}]
            }),
        )
        .unwrap();
        let target = Target::from_host_port("example.com", 443);
        let none = crate::router::RouteContext::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let picked = runtime.block_on(instance.select_outbound_async(&target, "in", &none));
        assert_eq!(picked, "direct");

        // A `fallbackTag` naming an auto-generated tag is rejected, exactly
        // like any other unknown fallbackTag (the tag is not a configured
        // outbound).
        let err = config(
            json!([
                {"tag": "direct", "protocol": "freedom", "settings": {}},
                {"protocol": "blackhole", "settings": {}},
            ]),
            json!({
                "balancers": [{"tag": "lb", "selector": ["proxy-"], "fallbackTag": "outbound-1"}],
                "rules": [{"domain": ["domain:example.com"], "balancerTag": "lb"}]
            }),
        )
        .err()
        .expect("fallbackTag naming a tagless outbound must be rejected");
        let text = format!("{err:#}");
        assert!(
            text.contains("fallbackTag") && text.contains("outbound-1"),
            "{text}"
        );

        // Explicitly tagged outbounds remain candidates.
        let instance = config(
            json!([
                {"tag": "direct", "protocol": "freedom", "settings": {}},
                {"tag": "proxy-a", "protocol": "blackhole", "settings": {}},
                {"tag": "proxy-b", "protocol": "blackhole", "settings": {}},
            ]),
            json!({
                "balancers": [{"tag": "lb", "selector": ["proxy-"], "strategy": {"type": "roundRobin"}}],
                "rules": [{"domain": ["domain:example.com"], "balancerTag": "lb"}]
            }),
        )
        .unwrap();
        let picked = runtime.block_on(instance.select_outbound_async(&target, "in", &none));
        assert_eq!(picked, "proxy-a");
    }

    #[test]
    fn fallback_dest_rejects_port_zero_in_all_forms() {
        for raw in [json!(0), json!("127.0.0.1:0"), json!("[::1]:0")] {
            assert!(
                parse_fallback_dest(&raw).is_err(),
                "unexpectedly accepted fallback dest {raw}"
            );
        }
        assert!(parse_fallback_dest(&json!("127.0.0.1:80")).is_ok());
    }

    #[test]
    fn fallback_type_accepts_tcp_and_rejects_other_networks() {
        let base = json!({
            "name": "",
            "alpn": "",
            "path": "",
            "dest": 8080,
            "xver": 0
        });
        for ty in [json!("tcp"), json!("TCP"), json!(""), json!(null)] {
            let mut entry = base.clone();
            entry
                .as_object_mut()
                .unwrap()
                .insert("type".into(), ty.clone());
            let settings = json!({"fallbacks": [entry]});
            assert!(
                parse_fallbacks(&settings).is_ok(),
                "unexpectedly rejected fallback type {ty}"
            );
        }
        let mut entry = base;
        entry
            .as_object_mut()
            .unwrap()
            .insert("type".into(), json!("udp"));
        let settings = json!({"fallbacks": [entry]});
        assert!(parse_fallbacks(&settings)
            .unwrap_err()
            .to_string()
            .contains("not supported"));
    }

    #[test]
    fn fallback_sni_substring_is_xray_scoped() {
        let fb = |name: &str, port: u16| FallbackEntry {
            name: name.into(),
            alpn: String::new(),
            path: String::new(),
            dest: Target::new(
                crate::address::Address::Ip("127.0.0.1".parse().unwrap()),
                port,
            ),
            xver: 0,
        };
        let pick = |entries: Vec<FallbackEntry>, sni: Option<&str>| {
            FallbackTable::new(entries)
                .pick(b"GET / HTTP/1.1\r\n", sni, None)
                .map(|entry| entry.dest.port)
        };
        // Xray: `len(napfb) > 1 || napfb[""] == nil`. A lone named entry has no
        // default bucket, so longest-substring matching is enabled.
        assert_eq!(pick(vec![fb("evil.com", 1)], Some("not-evil.com")), Some(1));
        assert_eq!(pick(vec![fb("evil.com", 1)], Some("evil.com")), Some(1));
        assert_eq!(pick(vec![fb("evil.com", 1)], Some("other.com")), None);
        // A default entry plus one named entry is two name buckets, so
        // substring matching is enabled: "not-evil.com" contains "evil.com"
        // and Xray picks the named bucket, not the default.
        let with_default = vec![fb("", 9), fb("evil.com", 1)];
        assert_eq!(pick(with_default.clone(), Some("not-evil.com")), Some(1));
        assert_eq!(pick(with_default.clone(), Some("evil.com")), Some(1));
        assert_eq!(pick(with_default, Some("other.com")), Some(9));
        assert_eq!(pick(vec![fb("", 9), fb("evil.com", 1)], None), Some(9));
        // Longest substring wins, independent of configuration order.
        let multiple = vec![fb("evil.com", 1), fb("com", 2)];
        assert_eq!(pick(multiple, Some("not-evil.com")), Some(1));
        let reversed = vec![fb("com", 2), fb("evil.com", 1)];
        assert_eq!(pick(reversed, Some("not-evil.com")), Some(1));
        // An exact SNI entry always wins over a substring or default entry.
        let exact = vec![fb("example.com", 3), fb("com", 2), fb("", 9)];
        assert_eq!(pick(exact, Some("example.com")), Some(3));
        // A single default-only bucket serves every SNI.
        assert_eq!(pick(vec![fb("", 9)], Some("anything.example")), Some(9));
    }

    #[test]
    fn fallback_bucket_inheritance_matches_xray() {
        let fb = |name: &str, alpn: &str, path: &str, port: u16| FallbackEntry {
            name: name.into(),
            alpn: alpn.into(),
            path: path.into(),
            dest: Target::new(
                crate::address::Address::Ip("127.0.0.1".parse().unwrap()),
                port,
            ),
            xver: 0,
        };
        // Xray copies the default-name bucket's path/alpn entries into every
        // named bucket and the default-alpn paths into every named alpn, so
        // `{name:"", path:"/special", dest:A}` + `{name:"x.com", dest:B}`
        // resolves SNI `x.com` + path `/special` to A.
        let inherited = FallbackTable::new(vec![fb("", "", "/special", 1), fb("x.com", "", "", 2)]);
        assert_eq!(
            inherited
                .pick(b"GET /special HTTP/1.1\r\n", Some("x.com"), None)
                .unwrap()
                .dest
                .port,
            1
        );
        assert_eq!(
            inherited
                .pick(b"GET /other HTTP/1.1\r\n", Some("x.com"), None)
                .unwrap()
                .dest
                .port,
            2
        );
        assert_eq!(
            inherited
                .pick(b"GET /special HTTP/1.1\r\n", Some("y.com"), None)
                .unwrap()
                .dest
                .port,
            1
        );
        // Xray's pass 2 copies the default-name bucket's ALPN entries into the
        // named buckets (Xray: `len(napfb) > 1 || napfb[""] == nil`); a named
        // bucket's own default-alpn fallback is copied into its named ALPNs
        // first, so it wins over the default-name bucket's ALPN entry.
        let alpn_keeps_own = FallbackTable::new(vec![
            fb("", "h2", "", 1),
            fb("", "", "", 2),
            fb("x.com", "", "", 3),
        ]);
        assert_eq!(
            alpn_keeps_own
                .pick(b"GET / HTTP/1.1\r\n", Some("x.com"), Some("h2"))
                .unwrap()
                .dest
                .port,
            3
        );
        assert_eq!(
            alpn_keeps_own
                .pick(b"GET / HTTP/1.1\r\n", Some("x.com"), Some("http/1.1"))
                .unwrap()
                .dest
                .port,
            3
        );
        // A named bucket that has no default-alpn entry of its own inherits the
        // default-name bucket's ALPN bucket (pass 3).
        let alpn_inherited = FallbackTable::new(vec![
            fb("", "h2", "", 1),
            fb("", "", "", 2),
            fb("x.com", "h3", "", 3),
        ]);
        assert_eq!(
            alpn_inherited
                .pick(b"GET / HTTP/1.1\r\n", Some("x.com"), Some("h2"))
                .unwrap()
                .dest
                .port,
            1
        );
        assert_eq!(
            alpn_inherited
                .pick(b"GET / HTTP/1.1\r\n", Some("x.com"), Some("h3"))
                .unwrap()
                .dest
                .port,
            3
        );
        assert_eq!(
            alpn_inherited
                .pick(b"GET / HTTP/1.1\r\n", Some("x.com"), Some("http/1.1"))
                .unwrap()
                .dest
                .port,
            2
        );
        // Within a bucket, an explicit ALPN/path entry beats the inherited
        // default, and the default-alpn paths are copied into named ALPNs.
        let overrides = FallbackTable::new(vec![
            fb("", "", "/api", 1),
            fb("x.com", "", "", 2),
            fb("x.com", "h2", "", 3),
            fb("x.com", "h2", "/api", 4),
        ]);
        assert_eq!(
            overrides
                .pick(b"GET /api HTTP/1.1\r\n", Some("x.com"), Some("h2"))
                .unwrap()
                .dest
                .port,
            4
        );
        assert_eq!(
            overrides
                .pick(b"GET / HTTP/1.1\r\n", Some("x.com"), Some("h2"))
                .unwrap()
                .dest
                .port,
            3
        );
        // With a different ALPN the default-name bucket's `/api` entry is
        // inherited into `x.com`'s default-alpn bucket; other paths fall back
        // to that bucket's default entry.
        assert_eq!(
            overrides
                .pick(b"GET /api HTTP/1.1\r\n", Some("x.com"), Some("http/1.1"))
                .unwrap()
                .dest
                .port,
            1
        );
        assert_eq!(
            overrides
                .pick(b"GET /other HTTP/1.1\r\n", Some("x.com"), Some("http/1.1"))
                .unwrap()
                .dest
                .port,
            2
        );
        // Path is ignored when the ALPN bucket is a single default entry, and
        // a path-only bucket with no default closes the connection for an
        // unknown path (Xray: `failed to find the default "path" config`).
        let path_only = FallbackTable::new(vec![fb("", "", "/api", 1)]);
        assert_eq!(
            path_only
                .pick(b"GET /api HTTP/1.1\r\n", None, None)
                .unwrap()
                .dest
                .port,
            1
        );
        assert!(path_only
            .pick(b"GET /other HTTP/1.1\r\n", None, None)
            .is_none());
        assert!(path_only
            .pick(b"GET /api?x=1 HTTP/1.1\r\n", None, None)
            .is_some());
    }

    #[test]
    fn fallback_path_and_field_types_are_validated() {
        // `path` must be empty or start with "/" (Xray: `fb.Path[0] != '/'`).
        let err = parse_fallbacks(&json!({"fallbacks": [{"dest": 8080, "path": "api"}]}))
            .unwrap_err()
            .to_string();
        assert!(err.contains("must start with"), "{err}");
        assert!(parse_fallbacks(&json!({"fallbacks": [{"dest": 8080, "path": "/api"}]})).is_ok());
        assert!(parse_fallbacks(&json!({"fallbacks": [{"dest": 8080, "path": ""}]})).is_ok());

        // `xver` must be an unsigned JSON integer in 0..=2; a string, float,
        // negative number or boolean is a configuration error, not a silent 0.
        for bad in [json!("1"), json!("2"), json!(1.5), json!(-1), json!(true)] {
            let err = parse_fallbacks(&json!({"fallbacks": [{"dest": 8080, "xver": bad}]}))
                .unwrap_err()
                .to_string();
            assert!(err.contains("xver"), "xver {bad} error: {err}");
        }
        for good in [json!(0), json!(1), json!(2)] {
            assert!(parse_fallbacks(&json!({"fallbacks": [{"dest": 8080, "xver": good}]})).is_ok());
        }
        let err = parse_fallbacks(&json!({"fallbacks": [{"dest": 8080, "xver": 3}]}))
            .unwrap_err()
            .to_string();
        assert!(err.contains("xver"), "{err}");

        // Non-string name/alpn/path are errors: a numeric `name` must not be
        // widened into the default (catch-all) bucket.
        for (key, value) in [("name", json!(123)), ("alpn", json!(2)), ("path", json!(1))] {
            let mut entry = serde_json::Map::new();
            entry.insert("dest".into(), json!(8080));
            entry.insert(key.into(), value);
            let err = parse_fallbacks(&json!({"fallbacks": [entry]}))
                .unwrap_err()
                .to_string();
            assert!(err.contains(key), "{key} error: {err}");
        }
        // Absent or null fields are the empty string, as in Go's decoder.
        assert!(parse_fallbacks(&json!({"fallbacks": [
            {"dest": 8080, "name": null, "alpn": null, "path": null, "xver": null}
        ]}))
        .is_ok());
    }

    #[test]
    fn freedom_domain_strategy_names_parse() {
        assert_eq!(FreedomResolve::parse("").unwrap(), FreedomResolve::Default);
        assert_eq!(
            FreedomResolve::parse("AsIs").unwrap(),
            FreedomResolve::Default
        );
        assert_eq!(
            FreedomResolve::parse("UseIP").unwrap(),
            FreedomResolve::Default
        );
        assert_eq!(
            FreedomResolve::parse("UseIPv4").unwrap(),
            FreedomResolve::V4Only
        );
        assert_eq!(
            FreedomResolve::parse("ForceIPv6").unwrap(),
            FreedomResolve::V6Only
        );
        assert_eq!(
            FreedomResolve::parse("useipv4v6").unwrap(),
            FreedomResolve::PreferV4
        );
        assert_eq!(
            FreedomResolve::parse("ForceIPv6v4").unwrap(),
            FreedomResolve::PreferV6
        );
        assert!(FreedomResolve::parse("Bogus").is_err());
    }

    fn instance_with_outbounds(outbounds: Value) -> Arc<Instance> {
        let config: Config = serde_json::from_value(json!({
            "inbounds": [],
            "outbounds": outbounds,
        }))
        .unwrap();
        Arc::new(Instance::from_config(config).unwrap())
    }

    #[test]
    fn delegate_outbounds_are_validated_after_build() {
        let ok = instance_with_outbounds(json!([
            {
                "tag": "selector", "protocol": "selector",
                "settings": {"outbounds": ["b", "a"], "default": "a"}
            },
            {"tag": "a", "protocol": "blackhole", "settings": {}},
            {"tag": "b", "protocol": "blackhole", "settings": {}},
            {
                "tag": "fallback", "protocol": "fallback",
                "settings": {"outbounds": ["a", "b"]}
            },
            {
                "tag": "lb", "protocol": "load-balance",
                "settings": {"outbounds": ["a", "b"]}
            },
            {
                "tag": "lb-alias", "protocol": "loadbalance",
                "settings": {"outbounds": ["a", "b"]}
            },
        ]));
        assert_eq!(
            ok.outbound_tags(),
            vec!["selector", "a", "b", "fallback", "lb", "lb-alias"]
        );

        let config = |outbounds: Value| -> serde_json::Result<Config> {
            serde_json::from_value(json!({
                "inbounds": [],
                "outbounds": [
                    {"tag": "a", "protocol": "blackhole", "settings": {}},
                    outbounds,
                ],
            }))
        };
        let from = |outbounds: Value| {
            Instance::from_config(config(outbounds).unwrap())
                .err()
                .map(|e| format!("{e:#}"))
        };
        assert!(from(json!({
            "tag": "sel", "protocol": "selector",
            "settings": {"outbounds": ["a"], "default": "missing"}
        }))
        .unwrap()
        .contains("default"));
        assert!(from(json!({
            "tag": "sel", "protocol": "selector",
            "settings": {"outbounds": ["missing"]}
        }))
        .unwrap()
        .contains("unknown outbound tag"));
        assert!(from(json!({
            "tag": "sel", "protocol": "selector",
            "settings": {"outbounds": ["sel"]}
        }))
        .unwrap()
        .contains("itself"));
        assert!(from(json!({
            "tag": "sel", "protocol": "selector",
            "settings": {"outbounds": []}
        }))
        .unwrap()
        .contains("non-empty"));
        assert!(from(json!({
            "tag": "sel", "protocol": "selector",
            "settings": {"outbounds": ["a", "a"]}
        }))
        .unwrap()
        .contains("duplicate"));
        assert!(from(json!({
            "tag": "lb", "protocol": "load-balance",
            "settings": {"outbounds": ["a"], "default": "a"}
        }))
        .unwrap()
        .contains("only valid on selector"));
    }

    #[test]
    fn load_balance_selects_candidates_in_round_robin_order() {
        let instance = instance_with_outbounds(json!([
            {
                "tag": "lb", "protocol": "loadbalance",
                "settings": {"outbounds": ["a", "b", "c"]}
            },
            {"tag": "a", "protocol": "blackhole", "settings": {}},
            {"tag": "b", "protocol": "blackhole", "settings": {}},
            {"tag": "c", "protocol": "blackhole", "settings": {}},
        ]));
        let lb = instance.outbounds.iter().find(|o| o.tag == "lb").unwrap();
        let selected: Vec<&str> = (0..5).map(|_| lb.kind.select_delegate().unwrap()).collect();
        assert_eq!(selected, ["a", "b", "c", "a", "b"]);
        let selector = instance_with_outbounds(json!([
            {
                "tag": "sel", "protocol": "selector",
                "settings": {"outbounds": ["a", "b"], "default": "b"}
            },
            {"tag": "a", "protocol": "blackhole", "settings": {}},
            {"tag": "b", "protocol": "blackhole", "settings": {}},
        ]));
        let sel = selector.outbounds.iter().find(|o| o.tag == "sel").unwrap();
        assert_eq!(sel.kind.select_delegate(), Some("b"));
        let fallback = instance_with_outbounds(json!([
            {
                "tag": "fb", "protocol": "fallback",
                "settings": {"outbounds": ["a", "b"]}
            },
            {"tag": "a", "protocol": "blackhole", "settings": {}},
            {"tag": "b", "protocol": "blackhole", "settings": {}},
        ]));
        let fb = fallback.outbounds.iter().find(|o| o.tag == "fb").unwrap();
        assert_eq!(fb.kind.select_delegate(), Some("a"));
    }

    #[tokio::test]
    async fn delegating_outbounds_dial_the_selected_outbound() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = Target::from_host_port("127.0.0.1", listener.local_addr().unwrap().port());
        let accept = tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let instance = instance_with_outbounds(json!([
            {
                "tag": "sel", "protocol": "selector",
                "settings": {"outbounds": ["direct", "blocked"], "default": "direct"}
            },
            {
                "tag": "lb", "protocol": "load-balance",
                "settings": {"outbounds": ["blocked", "direct"]}
            },
            {
                "tag": "fb", "protocol": "fallback",
                "settings": {"outbounds": ["blocked", "direct"]}
            },
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "blocked", "protocol": "blackhole", "settings": {}},
        ]));
        let stream = instance.dial("sel", &target).await.unwrap();
        drop(stream);
        let _ = accept.await;

        assert!(instance.dial("lb", &target).await.is_err());
        assert!(instance.dial_udp("lb", &target).await.is_ok());
        assert!(instance.dial_udp("fb", &target).await.is_err());
    }

    fn instance_from_json(config: Value) -> Result<Arc<Instance>> {
        let config: Config = serde_json::from_value(config)?;
        Ok(Arc::new(Instance::from_config(config)?))
    }

    fn balancer_outbounds() -> Value {
        json!([
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "proxy-a", "protocol": "blackhole", "settings": {}},
            {"tag": "proxy-b", "protocol": "blackhole", "settings": {}},
            {"tag": "proxy-c", "protocol": "blackhole", "settings": {}},
        ])
    }

    async fn routed(instance: &Instance, host: &str, ctx: &crate::router::RouteContext) -> String {
        let target = Target::from_host_port(host, 443);
        instance.select_outbound_async(&target, "in", ctx).await
    }

    #[tokio::test]
    async fn routing_balancers_are_wired_into_the_router() {
        let instance = instance_from_json(json!({
            "inbounds": [],
            "outbounds": balancer_outbounds(),
            "routing": {
                // Xray's StringList form: `selector` may be a single string.
                // A missing strategy means `random` (Xray's default).
                "balancers": [
                    {"tag": "lb", "selector": "proxy-", "strategy": {"type": "roundRobin"}},
                    {"tag": "rand", "selector": ["proxy-a", "proxy-c"], "strategy": {"type": "random"}},
                    // Xray's Go JSON decoder treats null as the zero value:
                    // a missing/null strategy and a null `type` are `random`.
                    {"tag": "single", "selector": ["proxy-b"]},
                    {"tag": "null-strategy", "selector": ["proxy-b"], "strategy": null},
                    {"tag": "null-type", "selector": ["proxy-c"], "strategy": {"type": null}}
                ],
                "rules": [
                    {"type": "field", "domain": ["domain:example.com"], "balancerTag": "lb"},
                    {"domain": ["domain:rand.example"], "balancerTag": "rand"},
                    {"domain": ["domain:single.example"], "balancerTag": "single"},
                    {"domain": ["domain:null-strategy.example"], "balancerTag": "null-strategy"},
                    {"domain": ["domain:null-type.example"], "balancerTag": "null-type"}
                ]
            }
        }))
        .unwrap();
        assert_eq!(
            instance.outbound_tags(),
            ["direct", "proxy-a", "proxy-b", "proxy-c"]
        );
        let none = crate::router::RouteContext::default();

        // Round-robin walks the selector's candidates in sorted tag order,
        // independent of the outbound order in the configuration.
        let mut picked = Vec::new();
        for _ in 0..5 {
            picked.push(routed(&instance, "a.example.com", &none).await);
        }
        assert_eq!(
            picked,
            ["proxy-a", "proxy-b", "proxy-c", "proxy-a", "proxy-b"]
        );
        // Traffic matching no rule uses the first outbound as the default.
        assert_eq!(routed(&instance, "other.org", &none).await, "direct");

        // The random balancer only ever selects from its own candidates and
        // does not disturb the round-robin cursor of `lb`.
        for _ in 0..100 {
            let tag = routed(&instance, "x.rand.example", &none).await;
            assert!(tag == "proxy-a" || tag == "proxy-c", "{tag}");
        }
        assert_eq!(routed(&instance, "b.example.com", &none).await, "proxy-c");

        // Missing strategy: single candidate is selected every time.
        for _ in 0..2 {
            assert_eq!(
                routed(&instance, "s.single.example", &none).await,
                "proxy-b"
            );
        }
        for _ in 0..2 {
            assert_eq!(
                routed(&instance, "s.null-strategy.example", &none).await,
                "proxy-b"
            );
            assert_eq!(
                routed(&instance, "s.null-type.example", &none).await,
                "proxy-c"
            );
        }
    }

    #[tokio::test]
    async fn routing_balancer_fallback_tag_and_outbound_precedence() {
        let none = crate::router::RouteContext::default();

        // Selector matches nothing and there is no fallbackTag: Xray's
        // balancer error makes the route lookup fail, so the default outbound
        // is used.
        let instance = instance_from_json(json!({
            "inbounds": [],
            "outbounds": balancer_outbounds(),
            "routing": {
                "balancers": [{"tag": "lb", "selector": ["nowhere-"], "strategy": {"type": "roundRobin"}}],
                "rules": [{"domain": ["domain:example.com"], "balancerTag": "lb"}]
            }
        }))
        .unwrap();
        assert_eq!(routed(&instance, "example.com", &none).await, "direct");

        // fallbackTag is used whenever no outbound matches the selector.
        let instance = instance_from_json(json!({
            "inbounds": [],
            "outbounds": balancer_outbounds(),
            "routing": {
                "balancers": [{"tag": "lb", "selector": ["nowhere-"], "fallbackTag": "proxy-c"}],
                "rules": [{"domain": ["domain:example.com"], "balancerTag": "lb"}]
            }
        }))
        .unwrap();
        for _ in 0..3 {
            assert_eq!(routed(&instance, "example.com", &none).await, "proxy-c");
        }

        // outboundTag wins over balancerTag when both are present (Xray's
        // parseFieldRule) and the balancer cursor is untouched.
        let instance = instance_from_json(json!({
            "inbounds": [],
            "outbounds": balancer_outbounds(),
            "routing": {
                "balancers": [{"tag": "lb", "selector": ["proxy-"], "strategy": {"type": "roundRobin"}}],
                "rules": [
                    {
                        "domain": ["domain:pinned.example"],
                        "outboundTag": "direct",
                        "balancerTag": "lb"
                    },
                    {"domain": ["domain:balanced.example"], "balancerTag": "lb"}
                ]
            }
        }))
        .unwrap();
        for _ in 0..2 {
            assert_eq!(routed(&instance, "pinned.example", &none).await, "direct");
        }
        assert_eq!(
            routed(&instance, "balanced.example", &none).await,
            "proxy-a"
        );

        // The API pseudo-tag is not an outbound in this build, so it is not a
        // balancer candidate: selector "api" only matches the real outbound
        // "api-backend" (Xray registers an API handler in its outbound
        // manager; this build serves the API on its inbound instead).
        let instance = instance_from_json(json!({
            "inbounds": [],
            "api": {"tag": "api", "listen": "127.0.0.1", "port": 1, "services": []},
            "outbounds": [
                {"tag": "direct", "protocol": "freedom", "settings": {}},
                {"tag": "api-backend", "protocol": "blackhole", "settings": {}}
            ],
            "routing": {
                "balancers": [{"tag": "lb", "selector": ["api"], "strategy": {"type": "roundRobin"}}],
                "rules": [{"domain": ["domain:example.com"], "balancerTag": "lb"}]
            }
        }))
        .unwrap();
        for _ in 0..3 {
            assert_eq!(routed(&instance, "example.com", &none).await, "api-backend");
        }
    }

    #[tokio::test]
    async fn routing_balancer_rules_honour_matchers_and_context() {
        let instance = instance_from_json(json!({
            "inbounds": [],
            "outbounds": balancer_outbounds(),
            "routing": {
                "balancers": [{"tag": "lb", "selector": ["proxy-"], "strategy": {"type": "roundRobin"}}],
                "rules": [
                    {
                        "domain": ["domain:example.com"],
                        "attrs": {":method": "POST"},
                        "balancerTag": "lb"
                    },
                    {"ip": ["10.0.0.0/8"], "balancerTag": "lb"}
                ]
            }
        }))
        .unwrap();
        let method = |verb: &str| crate::router::RouteContext {
            attrs: Some(std::collections::BTreeMap::from([(
                ":method".to_owned(),
                verb.to_owned(),
            )])),
            ..Default::default()
        };
        let none = crate::router::RouteContext::default();
        // Every matcher must hold: the method must be POST, and the domain
        // must match "example.com".
        assert_eq!(
            routed(&instance, "example.com", &method("GET")).await,
            "direct"
        );
        assert_eq!(
            routed(&instance, "example.com", &method("POST")).await,
            "proxy-a"
        );
        assert_eq!(
            routed(&instance, "example.org", &method("POST")).await,
            "direct"
        );
        // The IP rule with a balancerTag shares the same round-robin cursor.
        assert_eq!(routed(&instance, "10.1.2.3", &none).await, "proxy-b");
        assert_eq!(
            routed(&instance, "example.com", &method("POST")).await,
            "proxy-c"
        );
    }

    #[test]
    fn routing_balancer_configuration_errors_are_rejected() {
        let build = |routing: Value| -> String {
            let err = instance_from_json(json!({
                "inbounds": [],
                "outbounds": balancer_outbounds(),
                "routing": routing,
            }))
            .err()
            .expect("expected a configuration error");
            format!("{err:#}")
        };

        // A rule whose balancerTag names no balancer.
        let err = build(json!({
            "balancers": [{"tag": "lb", "selector": ["proxy-"], "strategy": {"type": "roundRobin"}}],
            "rules": [{"domain": ["domain:example.com"], "balancerTag": "missing"}]
        }));
        assert!(
            err.contains("unknown balancer tag") && err.contains("missing"),
            "{err}"
        );

        // Empty/missing balancer tag and duplicate balancer tags.
        let err = build(json!({
            "balancers": [{"selector": ["proxy-"], "strategy": {"type": "random"}}],
            "rules": []
        }));
        assert!(err.contains("empty balancer tag"), "{err}");
        // A null tag is the zero value, i.e. an empty tag.
        let err = build(json!({
            "balancers": [{"tag": null, "selector": ["proxy-"], "strategy": {"type": "random"}}],
            "rules": []
        }));
        assert!(err.contains("empty balancer tag"), "{err}");
        let err = build(json!({
            "balancers": [
                {"tag": "lb", "selector": ["proxy-"]},
                {"tag": "lb", "selector": ["proxy-a"]}
            ],
            "rules": []
        }));
        assert!(err.contains("duplicate balancer tag"), "{err}");

        // Empty selector list (explicit and missing).
        let err = build(json!({
            "balancers": [{"tag": "lb", "selector": [], "strategy": {"type": "random"}}]
        }));
        assert!(err.contains("empty selector list"), "{err}");
        let err = build(json!({
            "balancers": [{"tag": "lb", "strategy": {"type": "random"}}]
        }));
        assert!(err.contains("empty selector list"), "{err}");

        // Unknown strategy; a non-string strategy type fails at parse time.
        let err = build(json!({
            "balancers": [{"tag": "lb", "selector": ["proxy-"], "strategy": {"type": "expected"}}]
        }));
        assert!(err.contains("unknown balancing strategy"), "{err}");
        let parse_err = serde_json::from_value::<Config>(json!({
            "inbounds": [],
            "outbounds": balancer_outbounds(),
            "routing": {
                "balancers": [{"tag": "lb", "selector": ["proxy-"], "strategy": {"type": 7}}]
            }
        }));
        assert!(parse_err.is_err());

        // Unknown fallbackTag.
        let err = build(json!({
            "balancers": [{"tag": "lb", "selector": ["proxy-"], "fallbackTag": "nowhere"}]
        }));
        assert!(
            err.contains("fallbackTag") && err.contains("nowhere"),
            "{err}"
        );

        // Unknown balancer fields (e.g. a mis-cased fallbackTag) are rejected.
        let err = build(json!({
            "balancers": [{"tag": "lb", "selector": ["proxy-"], "fallbacktag": "direct"}]
        }));
        assert!(
            err.contains("unsupported field") && err.contains("fallbacktag"),
            "{err}"
        );

        // A rule needs an outboundTag or a balancerTag, and balancerTag must
        // be a string.
        let err = build(json!({
            "rules": [{"domain": ["domain:example.com"]}]
        }));
        assert!(err.contains("neither outboundTag nor balancerTag"), "{err}");
        let err = build(json!({
            "balancers": [{"tag": "lb", "selector": ["proxy-"]}],
            "rules": [{"domain": ["domain:example.com"], "balancerTag": 42}]
        }));
        assert!(
            err.contains("balancerTag") && err.contains("must be a string"),
            "{err}"
        );

        // `null` behaves like an absent balancerTag (Xray unmarshals JSON
        // null into an empty string), so the rule has neither target tag.
        let err = build(json!({
            "rules": [{"domain": ["domain:example.com"], "balancerTag": null}]
        }));
        assert!(err.contains("neither outboundTag nor balancerTag"), "{err}");

        // Existing outboundTag validation is unchanged.
        let err = build(json!({
            "rules": [{"domain": ["domain:example.com"], "outboundTag": "nope"}]
        }));
        assert!(err.contains("unknown outbound tag"), "{err}");
    }

    fn config_error(outbounds: Value) -> String {
        let config: Config =
            serde_json::from_value(json!({"inbounds": [], "outbounds": outbounds})).unwrap();
        match Instance::from_config(config) {
            Ok(_) => panic!("configuration unexpectedly accepted"),
            Err(error) => format!("{error:#}"),
        }
    }

    #[test]
    fn delegation_cycles_are_rejected_at_config_load() {
        // selector -> selector cycle (previously only reported at the first dial).
        let err = config_error(json!([
            {"tag": "a", "protocol": "selector", "settings": {"outbounds": ["b"]}},
            {"tag": "b", "protocol": "selector", "settings": {"outbounds": ["a"]}}
        ]));
        assert!(err.contains("delegation cycle"), "{err}");
        assert!(err.contains("a -> b -> a"), "{err}");

        // fallback -> selector -> fallback.
        let err = config_error(json!([
            {"tag": "fb", "protocol": "fallback", "settings": {"outbounds": ["sel"]}},
            {"tag": "sel", "protocol": "selector", "settings": {"outbounds": ["fb"]}}
        ]));
        assert!(err.contains("delegation cycle"), "{err}");

        // load-balance -> fallback -> load-balance.
        let err = config_error(json!([
            {"tag": "lb", "protocol": "loadbalance", "settings": {"outbounds": ["fb"]}},
            {"tag": "fb", "protocol": "fallback", "settings": {"outbounds": ["lb"]}}
        ]));
        assert!(err.contains("delegation cycle"), "{err}");

        // A self-reference still reports the dedicated "itself" error.
        let err = config_error(json!([
            {"tag": "sel", "protocol": "selector", "settings": {"outbounds": ["sel"]}}
        ]));
        assert!(err.contains("itself"), "{err}");

        // A shared delegate is a diamond, not a cycle.
        let config: Config = serde_json::from_value(json!({
            "inbounds": [],
            "outbounds": [
                {"tag": "a", "protocol": "selector", "settings": {"outbounds": ["fb"]}},
                {"tag": "b", "protocol": "selector", "settings": {"outbounds": ["fb"]}},
                {"tag": "fb", "protocol": "fallback", "settings": {"outbounds": ["direct", "blocked"]}},
                {"tag": "direct", "protocol": "freedom", "settings": {}},
                {"tag": "blocked", "protocol": "blackhole", "settings": {}}
            ],
        }))
        .unwrap();
        assert!(Instance::from_config(config).is_ok());
    }

    #[tokio::test]
    async fn fallback_outbound_fails_over_to_the_next_candidate() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = Target::from_host_port("127.0.0.1", listener.local_addr().unwrap().port());
        let accept = tokio::spawn(async move {
            for _ in 0..3 {
                let _ = listener.accept().await;
            }
        });
        let instance = instance_with_outbounds(json!([
            {"tag": "fb", "protocol": "fallback", "settings": {"outbounds": ["blocked", "direct"]}},
            {"tag": "sel", "protocol": "selector", "settings": {"outbounds": ["fb"]}},
            {
                "tag": "nested", "protocol": "fallback",
                "settings": {"outbounds": ["all-blocked", "direct"]}
            },
            {
                "tag": "all-blocked", "protocol": "fallback",
                "settings": {"outbounds": ["blocked", "blocked-b"]}
            },
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "blocked", "protocol": "blackhole", "settings": {}},
            {"tag": "blocked-b", "protocol": "blackhole", "settings": {}}
        ]));
        // The first candidate is a blackhole; the second one dials. Before the
        // fix `resolve_outbound_delegation` resolved the fallback to its first
        // candidate before `dial_inner_step` could see the candidate list, so
        // this failed with "connection blocked by blackhole outbound".
        let stream = instance.dial("fb", &target).await.unwrap();
        drop(stream);
        // selector -> fallback -> next candidate fails over the same way.
        let stream = instance.dial("sel", &target).await.unwrap();
        drop(stream);
        // A nested chain (fallback candidate that is itself a fallback whose
        // own candidates all fail) resolves recursively and then falls over.
        let stream = instance.dial("nested", &target).await.unwrap();
        drop(stream);
        let _ = accept.await;
        // When every candidate fails, the last candidate's error is returned.
        let err = match instance.dial("all-blocked", &target).await {
            Ok(_) => panic!("all-blocked fallback unexpectedly dialed"),
            Err(error) => format!("{error:#}"),
        };
        assert!(err.contains("blocked-b"), "{err}");
    }

    #[test]
    fn udp_sessions_are_not_sniffed() {
        assert!(session_is_udp(&InboundSession::VlessUdp));
        assert!(session_is_udp(&InboundSession::TrojanUdp));
        assert!(session_is_udp(&InboundSession::Socks5Udp {
            hint: Target::from_host_port("127.0.0.1", 1)
        }));
        assert!(!session_is_udp(&InboundSession::Plain));
        assert!(!session_is_udp(&InboundSession::Vless));
        assert!(!session_is_udp(&InboundSession::VlessVision {
            user_id: [0u8; 16]
        }));
        assert!(!session_is_udp(&InboundSession::Http { reply: false }));
        assert!(!session_is_udp(&InboundSession::Http { reply: true }));
        assert!(!session_is_udp(&InboundSession::Socks5 {
            reply: true,
            version: 5
        }));
    }

    #[tokio::test]
    async fn sniff_connection_includes_early_data_exactly_once() {
        // Shadowsocks-2022 style: the complete request head is in `early_data`
        // (the first payload chunk) and the body follows on the stream. The
        // head must be sniffed and replayed exactly once before the body.
        let head = b"GET / HTTP/1.1\r\nHost: first.example\r\n\r\n";
        let (client, mut server) = tokio::io::duplex(4096);
        server.write_all(b"BODY").await.unwrap();
        let mut early_data = head.to_vec();
        let stream: BoxStream = Box::new(client);
        let SniffedConnection {
            result, mut stream, ..
        } = sniff_connection(&mut early_data, stream, false).await;
        let result = result.expect("HTTP head in early_data must be sniffed");
        assert_eq!(result.domain, "first.example");
        assert!(
            early_data.is_empty(),
            "early_data must be cleared once replayed through the stream"
        );
        let mut got = vec![0u8; head.len() + 4];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got[..head.len()], &head[..]);
        assert_eq!(&got[head.len()..], b"BODY");

        // Head split between early_data and the stream, with the terminator
        // and body behind it: every byte is still sniffed/replayed exactly once
        // (sniffing may stop as soon as the buffered prefix is recognisable,
        // which is what Xray's sniffer does with a partial head).
        let (client, mut server) = tokio::io::duplex(4096);
        let first = b"GET / HTTP/1.1\r\nHost: split.example\r\n";
        let tail = b"\r\nBODY";
        server.write_all(tail).await.unwrap();
        let mut early_data = first.to_vec();
        let stream: BoxStream = Box::new(client);
        let SniffedConnection {
            result, mut stream, ..
        } = sniff_connection(&mut early_data, stream, false).await;
        let result = result.expect("split head must be sniffed");
        assert_eq!(result.domain, "split.example");
        assert!(early_data.is_empty());
        let mut got = vec![0u8; first.len() + tail.len()];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got[..first.len()], &first[..]);
        assert_eq!(&got[first.len()..], &tail[..]);

        // Plain HTTP: the head stays in `early_data` (it is written upstream by
        // `serve_http_plain`) and the stream behind it - the body - is not
        // consumed or sniffed. The attributes follow the plain-HTTP inbound:
        // uppercased `:method` and `:path` without the query string.
        let (client, mut server) = tokio::io::duplex(4096);
        let head = b"get /special?x=1 HTTP/1.1\r\nHost: plain.example\r\n\r\n".to_vec();
        server.write_all(b"BODY").await.unwrap();
        let mut early_data = head.clone();
        let stream: BoxStream = Box::new(client);
        let SniffedConnection {
            result, mut stream, ..
        } = sniff_connection(&mut early_data, stream, true).await;
        let result = result.expect("plain HTTP head must be sniffed");
        assert_eq!(result.domain, "plain.example");
        assert_eq!(result.attrs.get(":method").map(String::as_str), Some("GET"));
        assert_eq!(
            result.attrs.get(":path").map(String::as_str),
            Some("/special")
        );
        assert_eq!(early_data, head);
        let mut got = vec![0u8; 4];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"BODY");
    }

    async fn read_response_head(stream: &mut TcpStream) -> Vec<u8> {
        let mut got = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
                .await
                .expect("response timed out")
                .expect("response read failed");
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
            if got.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        got
    }

    #[tokio::test]
    async fn plain_http_inbound_sniffs_the_request_head_from_early_data() {
        // Upstream: reads one rewritten request head, answers 200 and records
        // every byte it received so a duplicated early_data copy would show up.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = listener.local_addr().unwrap();
        let (head_tx, head_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
        let upstream = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut received = Vec::new();
            let mut buf = [0u8; 1024];
            while !received.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = sock.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&buf[..n]);
            }
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            sock.flush().await.unwrap();
            // The proxy drops the upstream after the response; anything else
            // read here would be a duplicated copy of the early data.
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => received.extend_from_slice(&buf[..n]),
                }
            }
            let _ = head_tx.send(received);
        });
        let instance = instance_from_json(json!({
            "log": {"loglevel": "error"},
            "inbounds": [{
                "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "http",
                "settings": {},
                "sniffing": {"enabled": true, "destOverride": ["http"], "routeOnly": true}
            }],
            "outbounds": [
                {"tag": "direct", "protocol": "freedom", "settings": {}},
                {"tag": "blocked", "protocol": "blackhole", "settings": {}}
            ],
            "routing": {"rules": [
                {"type": "field", "domain": ["full:blocked.example"], "outboundTag": "blocked"}
            ]}
        }))
        .unwrap();
        let running = instance.start().await.unwrap();
        let proxy = running.addrs[0];

        // The request head (held in early_data) names the blocked host while
        // the absolute-form target is the live upstream; with routeOnly the
        // dial target stays the IP, so only the sniffed Host can reach the
        // domain rule. Before the fix the sniffer read the body behind the head
        // (nothing) and this went to the default "direct" outbound.
        let mut client = TcpStream::connect(proxy).await.unwrap();
        let blocked = format!(
            "GET http://127.0.0.1:{}/ HTTP/1.1\r\nHost: blocked.example\r\nConnection: close\r\n\r\n",
            upstream_addr.port()
        );
        client.write_all(blocked.as_bytes()).await.unwrap();
        let head = read_response_head(&mut client).await;
        let text = String::from_utf8_lossy(&head);
        assert!(
            text.starts_with("HTTP/1.1 502"),
            "unexpected blocked response: {text:?}"
        );
        drop(client);

        // A non-matching Host reaches the upstream, which receives the
        // rewritten request head exactly once (early_data is not written twice)
        // and the client gets the upstream response.
        let mut client = TcpStream::connect(proxy).await.unwrap();
        let allowed = format!(
            "GET http://127.0.0.1:{}/second HTTP/1.1\r\nHost: direct.example\r\nConnection: close\r\n\r\n",
            upstream_addr.port()
        );
        client.write_all(allowed.as_bytes()).await.unwrap();
        let head = read_response_head(&mut client).await;
        let text = String::from_utf8_lossy(&head);
        assert!(
            text.starts_with("HTTP/1.1 200"),
            "unexpected allowed response: {text:?}"
        );
        drop(client);
        let received = tokio::time::timeout(Duration::from_secs(5), head_rx)
            .await
            .expect("upstream did not finish")
            .unwrap();
        let expected = b"GET /second HTTP/1.1\r\nHost: direct.example\r\nConnection: close\r\n\r\n";
        assert_eq!(
            received,
            expected.to_vec(),
            "upstream received {:?}",
            String::from_utf8_lossy(&received)
        );
        running.shutdown().await;
        upstream.abort();
    }

    #[tokio::test]
    async fn sniff_connection_reports_http_attrs_without_a_host() {
        // A Host-less HTTP head: Xray's `SniffHTTP` records `:method`/`:path`
        // before it reports ErrNoClue, so `sniff()` returns None (no protocol,
        // no override) while the attributes stay available to routing.
        let head = b"GET /x HTTP/1.1\r\n\r\n";
        let (client, mut server) = tokio::io::duplex(4096);
        server.write_all(b"BODY").await.unwrap();
        let mut early_data = head.to_vec();
        let SniffedConnection {
            result,
            extra_attrs,
            mut stream,
        } = sniff_connection(&mut early_data, Box::new(client), false).await;
        assert!(
            result.is_none(),
            "a Host-less head must not produce a sniff result"
        );
        assert_eq!(
            extra_attrs,
            BTreeMap::from([
                (":method".to_owned(), "GET".to_owned()),
                (":path".to_owned(), "/x".to_owned()),
            ])
        );
        assert!(
            early_data.is_empty(),
            "the head is replayed through the stream, not kept beside it"
        );
        let mut got = vec![0u8; head.len() + 4];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got[..head.len()], &head[..]);
        assert_eq!(&got[head.len()..], b"BODY");

        // The same head arriving on the stream (empty early_data): the sniffer
        // stops at the head terminator and the replay serves every byte once.
        let (client, mut server) = tokio::io::duplex(4096);
        server
            .write_all(b"GET /x HTTP/1.1\r\n\r\nBODY")
            .await
            .unwrap();
        let mut early_data = Vec::new();
        let SniffedConnection {
            result,
            extra_attrs,
            mut stream,
        } = sniff_connection(&mut early_data, Box::new(client), false).await;
        assert!(result.is_none());
        assert_eq!(extra_attrs.get(":method").map(String::as_str), Some("GET"));
        assert_eq!(extra_attrs.get(":path").map(String::as_str), Some("/x"));
        let mut got = vec![0u8; head.len() + 4];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got[..head.len()], &head[..]);
        assert_eq!(&got[head.len()..], b"BODY");

        // Plain HTTP inbound head: the head stays in `early_data` for the
        // upstream (the body behind it is never sniffed), and the extra
        // attributes receive the inbound's normalisation: uppercased `:method`
        // and `:path` without the query string.
        let head = b"get /x?q=1 HTTP/1.1\r\n\r\n".to_vec();
        let (client, mut server) = tokio::io::duplex(4096);
        server.write_all(b"BODY").await.unwrap();
        let mut early_data = head.clone();
        let SniffedConnection {
            result,
            extra_attrs,
            mut stream,
        } = sniff_connection(&mut early_data, Box::new(client), true).await;
        assert!(
            result.is_none(),
            "a Host-less plain HTTP head must not produce a sniff result"
        );
        assert_eq!(
            extra_attrs,
            BTreeMap::from([
                (":method".to_owned(), "GET".to_owned()),
                (":path".to_owned(), "/x".to_owned()),
            ])
        );
        assert_eq!(early_data, head, "the head stays in early_data");
        let mut got = vec![0u8; 4];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"BODY");

        // Once `sniff()` succeeds the attributes travel on the result and the
        // extra map is empty: it is only the fallback for a `None` result.
        let head = b"get /x?q=1 HTTP/1.1\r\nHost: plain.example\r\n\r\n".to_vec();
        let (client, _server) = tokio::io::duplex(4096);
        let mut early_data = head.clone();
        let SniffedConnection {
            result,
            extra_attrs,
            ..
        } = sniff_connection(&mut early_data, Box::new(client), true).await;
        let result = result.expect("a valid Host must sniff");
        assert_eq!(result.domain, "plain.example");
        assert_eq!(result.attrs.get(":method").map(String::as_str), Some("GET"));
        assert_eq!(result.attrs.get(":path").map(String::as_str), Some("/x"));
        assert!(extra_attrs.is_empty(), "extra_attrs: {extra_attrs:?}");
        assert_eq!(early_data, head);
    }

    #[tokio::test]
    async fn sniff_connection_malformed_host_port_yields_attrs_without_a_result() {
        // `Host: example.com:abc`: Xray's ParseHost fails, so SniffHTTP returns
        // the error — no protocol and no override — while the attributes
        // recorded up to that line (`host`) stay visible to routing rules.
        let head = b"GET /x HTTP/1.1\r\nHost: example.com:abc\r\n\r\n";
        let (client, mut server) = tokio::io::duplex(4096);
        server.write_all(b"BODY").await.unwrap();
        let mut early_data = head.to_vec();
        let SniffedConnection {
            result,
            extra_attrs,
            mut stream,
        } = sniff_connection(&mut early_data, Box::new(client), false).await;
        assert!(
            result.is_none(),
            "a malformed Host port must not produce a sniff result"
        );
        assert_eq!(
            extra_attrs,
            BTreeMap::from([("host".to_owned(), "example.com:abc".to_owned())]),
            "the host line survives in the attributes"
        );
        assert!(early_data.is_empty());
        let mut got = vec![0u8; head.len() + 4];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got[..head.len()], &head[..]);
        assert_eq!(&got[head.len()..], b"BODY");

        // The same head arriving on the stream is replayed exactly once too.
        let (client, mut server) = tokio::io::duplex(4096);
        server
            .write_all(b"GET /x HTTP/1.1\r\nHost: example.com:abc\r\n\r\nBODY")
            .await
            .unwrap();
        let mut early_data = Vec::new();
        let SniffedConnection {
            result,
            extra_attrs,
            mut stream,
        } = sniff_connection(&mut early_data, Box::new(client), false).await;
        assert!(result.is_none());
        assert_eq!(
            extra_attrs.get("host").map(String::as_str),
            Some("example.com:abc")
        );
        let mut got = vec![0u8; head.len() + 4];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got[..head.len()], &head[..]);
        assert_eq!(&got[head.len()..], b"BODY");
    }

    #[test]
    fn plain_http_inbound_attrs_follow_the_parsed_request() {
        // A rewritten head with a valid Host: uppercased `:method`, `:path`
        // without query, every header lowercased.
        let attrs = plain_http_inbound_attrs(
            b"GET /a/b HTTP/1.1\r\nHost: example.com\r\nX-Custom:  Value \r\n\r\n",
        );
        assert_eq!(attrs.get(":method").map(String::as_str), Some("GET"));
        assert_eq!(attrs.get(":path").map(String::as_str), Some("/a/b"));
        assert_eq!(attrs.get("host").map(String::as_str), Some("example.com"));
        assert_eq!(attrs.get("x-custom").map(String::as_str), Some("Value"));

        // The method is uppercased and the query string is dropped, like the
        // inbound's `strings.ToUpper(request.Method)` + `request.URL.Path`.
        let attrs = plain_http_inbound_attrs(b"post /submit?x=1 HTTP/1.1\r\nHost: \r\n\r\n");
        assert_eq!(attrs.get(":method").map(String::as_str), Some("POST"));
        assert_eq!(attrs.get(":path").map(String::as_str), Some("/submit"));
        assert_eq!(attrs.get("host").map(String::as_str), Some(""));

        // Any method the inbound parsed, not only the ones the sniffer knows.
        let attrs = plain_http_inbound_attrs(b"PROPFIND /dav HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!(attrs.get(":method").map(String::as_str), Some("PROPFIND"));
        assert_eq!(attrs.get(":path").map(String::as_str), Some("/dav"));

        // A `*` request target (`OPTIONS * HTTP/1.1`).
        let attrs = plain_http_inbound_attrs(b"OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!(attrs.get(":method").map(String::as_str), Some("OPTIONS"));
        assert_eq!(attrs.get(":path").map(String::as_str), Some("*"));

        // An empty head yields no attributes.
        assert!(plain_http_inbound_attrs(b"").is_empty());
    }

    #[tokio::test]
    async fn plain_http_inbound_reports_protocol_and_attrs_without_sniffing() {
        // Xray's HTTP inbound sets `content.Protocol = "http/1.1"` and the
        // request attributes unconditionally; the sniffer only overrides
        // `protocol`. With sniffing disabled the protocol and attrs still
        // reach routing rules.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = listener.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut received = Vec::new();
            let mut buf = [0u8; 1024];
            while !received.windows(4).any(|w| w == b"\r\n\r\n") {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => received.extend_from_slice(&buf[..n]),
                }
            }
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            let _ = sock.flush().await;
            // Drain until the "Connection: close" request makes the proxy drop
            // the upstream.
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        });
        let instance = instance_from_json(json!({
            "log": {"loglevel": "error"},
            "inbounds": [{
                "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "http",
                "settings": {}
            }],
            "outbounds": [
                {"tag": "direct", "protocol": "freedom", "settings": {}},
                {"tag": "blocked", "protocol": "blackhole", "settings": {}}
            ],
            "routing": {"rules": [
                {"type": "field", "protocol": ["http"], "attrs": {":path": "^/internal"}, "outboundTag": "blocked"}
            ]}
        }))
        .unwrap();
        let running = instance.start().await.unwrap();
        let proxy = running.addrs[0];

        let mut client = TcpStream::connect(proxy).await.unwrap();
        let request = format!(
            "GET http://127.0.0.1:{}/internal HTTP/1.1\r\nHost: blocked.example\r\nConnection: close\r\n\r\n",
            upstream_addr.port()
        );
        client.write_all(request.as_bytes()).await.unwrap();
        let head = read_response_head(&mut client).await;
        let text = String::from_utf8_lossy(&head);
        assert!(
            text.starts_with("HTTP/1.1 502"),
            "protocol+attrs rule must match the plain-HTTP request without sniffing: {text:?}"
        );
        drop(client);

        // A path outside `/internal` does not match the attrs rule and is
        // forwarded to the upstream.
        let mut client = TcpStream::connect(proxy).await.unwrap();
        let request = format!(
            "GET http://127.0.0.1:{}/public HTTP/1.1\r\nHost: direct.example\r\nConnection: close\r\n\r\n",
            upstream_addr.port()
        );
        client.write_all(request.as_bytes()).await.unwrap();
        let head = read_response_head(&mut client).await;
        let text = String::from_utf8_lossy(&head);
        assert!(
            !text.starts_with("HTTP/1.1 502"),
            "the public path must reach the upstream: {text:?}"
        );
        drop(client);
        running.shutdown().await;
        upstream.abort();
    }

    #[tokio::test]
    async fn plain_http_inbound_routes_hostless_attrs() {
        // Upstream for the one request that is allowed through. It answers 200
        // and records every byte it received so a duplicated `early_data` copy
        // would show up.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = listener.local_addr().unwrap();
        let (head_tx, head_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
        let upstream = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut received = Vec::new();
            let mut buf = [0u8; 1024];
            while !received.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = sock.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&buf[..n]);
            }
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            sock.flush().await.unwrap();
            // The proxy drops the upstream after the response; anything else
            // read here would be a duplicated copy of the early data.
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => received.extend_from_slice(&buf[..n]),
                }
            }
            let _ = head_tx.send(received);
        });
        let instance = instance_from_json(json!({
            "log": {"loglevel": "error"},
            "inbounds": [{
                "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "http",
                "settings": {},
                "sniffing": {"enabled": true, "destOverride": ["http"], "routeOnly": true}
            }],
            "outbounds": [
                {"tag": "direct", "protocol": "freedom", "settings": {}},
                {"tag": "blocked", "protocol": "blackhole", "settings": {}}
            ],
            "routing": {"rules": [
                {"type": "field", "attrs": {":method": "POST"}, "outboundTag": "blocked"},
                {"type": "field", "attrs": {"host": "^example\\.com:abc$"}, "outboundTag": "blocked"}
            ]}
        }))
        .unwrap();
        let running = instance.start().await.unwrap();
        let proxy = running.addrs[0];

        // A lowercase method with a query string, in absolute form with an
        // empty `Host:` line: the rewrite keeps the empty Host, so the sniffed
        // head has no domain and `sniff()` returns None (no protocol, no
        // override). The extra attributes still reach routing, and the
        // plain-HTTP normalisation turns `post` into `POST` and drops the
        // query, so `attrs: {":method": "POST"}` blocks the request.
        let mut client = TcpStream::connect(proxy).await.unwrap();
        let blocked = format!(
            "post http://127.0.0.1:{}/submit?x=1 HTTP/1.1\r\nHost: \r\nConnection: close\r\n\r\n",
            upstream_addr.port()
        );
        client.write_all(blocked.as_bytes()).await.unwrap();
        let head = read_response_head(&mut client).await;
        let text = String::from_utf8_lossy(&head);
        assert!(
            text.starts_with("HTTP/1.1 502"),
            "a Host-less POST must be blocked by its attrs: {text:?}"
        );
        drop(client);

        // A malformed Host port is not a sniff result either, but the `host`
        // attribute recorded before ParseHost failed still selects an attrs
        // rule (no domain rule is involved).
        let mut client = TcpStream::connect(proxy).await.unwrap();
        let malformed = format!(
            "GET http://127.0.0.1:{}/third HTTP/1.1\r\nHost: example.com:abc\r\nConnection: close\r\n\r\n",
            upstream_addr.port()
        );
        client.write_all(malformed.as_bytes()).await.unwrap();
        let head = read_response_head(&mut client).await;
        let text = String::from_utf8_lossy(&head);
        assert!(
            text.starts_with("HTTP/1.1 502"),
            "the malformed-Host attributes must match the host rule: {text:?}"
        );
        drop(client);

        // A request with no Host header at all (absolute form is the only
        // Host-less request the HTTP inbound accepts) is rewritten with a Host
        // taken from the request target: the sniff succeeds, `:method` is GET
        // so the attrs rule does not match, and the upstream receives the
        // rewritten head exactly once.
        let mut client = TcpStream::connect(proxy).await.unwrap();
        let allowed = format!(
            "GET http://127.0.0.1:{}/second HTTP/1.1\r\nConnection: close\r\n\r\n",
            upstream_addr.port()
        );
        client.write_all(allowed.as_bytes()).await.unwrap();
        let head = read_response_head(&mut client).await;
        let text = String::from_utf8_lossy(&head);
        assert!(
            text.starts_with("HTTP/1.1 200"),
            "unexpected allowed response: {text:?}"
        );
        drop(client);
        let received = tokio::time::timeout(Duration::from_secs(5), head_rx)
            .await
            .expect("upstream did not finish")
            .unwrap();
        let expected = format!(
            "GET /second HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            upstream_addr.port()
        );
        assert_eq!(
            received,
            expected.into_bytes(),
            "upstream received {:?}",
            String::from_utf8_lossy(&received)
        );
        running.shutdown().await;
        upstream.abort();
    }

    /// SOCKS5 CONNECT to `target` through `proxy`, pipelining `payload` right
    /// after the request so the proxy's sniffer sees it without waiting for the
    /// SOCKS reply. Returns the client stream and the reply code.
    async fn socks5_connect_with_payload(
        proxy: SocketAddr,
        target: SocketAddr,
        payload: &[u8],
    ) -> (TcpStream, u8) {
        let mut client = TcpStream::connect(proxy).await.unwrap();
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut greeting = [0u8; 2];
        client.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 0], "SOCKS5 negotiation failed");
        let IpAddr::V4(ip) = target.ip() else {
            panic!("this test uses an IPv4 target");
        };
        let mut request = vec![5, 1, 0, 1];
        request.extend_from_slice(&ip.octets());
        request.extend_from_slice(&target.port().to_be_bytes());
        request.extend_from_slice(payload);
        client.write_all(&request).await.unwrap();
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[0], 5, "malformed SOCKS5 reply");
        (client, reply[1])
    }

    #[tokio::test]
    async fn stream_inbound_routes_hostless_http_head_by_attrs() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = listener.local_addr().unwrap();
        let instance = instance_from_json(json!({
            "log": {"loglevel": "error"},
            "inbounds": [{
                "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "socks",
                "settings": {},
                "sniffing": {"enabled": true, "destOverride": ["http"], "routeOnly": true}
            }],
            "outbounds": [
                {"tag": "direct", "protocol": "freedom", "settings": {}},
                {"tag": "blocked", "protocol": "blackhole", "settings": {}}
            ],
            "routing": {"rules": [
                {"type": "field", "attrs": {":method": "POST"}, "outboundTag": "blocked"}
            ]}
        }))
        .unwrap();
        let running = instance.start().await.unwrap();
        let proxy = running.addrs[0];

        // A Host-less GET head on a normal (non-HTTP) stream: `sniff()` returns
        // None, so the CONNECT target is dialled unchanged and the head is
        // replayed once to the upstream.
        let get = b"GET /x HTTP/1.1\r\n\r\n";
        let (_client, code) = socks5_connect_with_payload(proxy, upstream_addr, get).await;
        assert_eq!(code, 0, "the GET must reach the dial target");
        let (mut delivered, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .expect("the GET was not forwarded")
            .unwrap();
        let mut got = vec![0u8; get.len()];
        delivered.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, get);

        // The same Host-less head with POST matches `attrs: {":method": "POST"}`
        // in the routing rules, so the blackhole outbound is selected and the
        // CONNECT target is never dialled (the SOCKS reply reports the reject).
        let (_client, code) =
            socks5_connect_with_payload(proxy, upstream_addr, b"POST /y HTTP/1.1\r\n\r\n").await;
        assert_eq!(code, 1, "the POST must be rejected by the attrs rule");
        assert!(
            tokio::time::timeout(Duration::from_millis(200), listener.accept())
                .await
                .is_err(),
            "the POST must not reach the dial target"
        );
        running.shutdown().await;
    }
}
