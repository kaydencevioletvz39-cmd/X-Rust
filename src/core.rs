use crate::accesslog::{AccessRecord, Logs};
use crate::address::{encode_target_socks, parse_target_socks, Address, Target};
use crate::config::{
    json_array, json_str, json_u16, Config, InboundConfig, OutboundConfig, StreamSettings,
};
use crate::protocol::http::HttpInbound;
use crate::protocol::shadowsocks::{self, SsInbound, SsMethod, SsUdpClient, SsUdpReply};
use crate::protocol::socks::{self, Socks5Inbound};
use crate::protocol::trojan::{self, TrojanInbound};
use crate::protocol::users::{DynamicUser, UserStore};
use crate::protocol::vless::{self, VlessInbound};
use crate::protocol::vmess::{self, VmessInbound};
use crate::protocol::{Accepted, InboundSession};
use crate::router::Router;
use crate::stats::{PolicySettings, Stats, TrafficReporter};
use crate::stream::{boxed, BoxStream};
use crate::transport;
use anyhow::anyhow;
use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::sync::RwLock;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};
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
    let Some(s) = stream else {
        return Ok(());
    };
    match s.network() {
        "tcp" | "raw" | "ws" | "httpupgrade" | "grpc" => {}
        other => bail!(
            "transport network \"{other}\" is not supported by this build (supported: tcp/raw, ws, httpupgrade, grpc)"
        ),
    }
    match s.security() {
        "none" | "tls" => {}
        other => bail!(
            "stream security \"{other}\" is not supported by this build (supported: none, tls)"
        ),
    }
    if s.network() == "grpc"
        && s.grpc_settings
            .as_ref()
            .map(|g| g.multi_mode)
            .unwrap_or(false)
    {
        bail!("gRPC multiMode is not supported by this build");
    }
    Ok(())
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
    /// Dynamic credential table when the protocol handler implements
    /// `UserStore` (P1/P3 fill this in `build_inbound`; `None` means the
    /// gRPC `AlterInbound` path answers UNIMPLEMENTED for this inbound).
    users: Option<Arc<dyn UserStore>>,
    /// Email of the only configured client, when an inbound has exactly one.
    /// Used as the traffic-counter/access-log identity for protocols whose
    /// `InboundSession` does not report the authenticated user yet (see
    /// `InboundSession::email`); with a single client there is no ambiguity.
    single_user_email: Option<String>,
}

enum OutboundKind {
    Freedom,
    Blackhole,
    Vless {
        server: Target,
        id: [u8; 16],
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
    },
    Socks5 {
        server: Target,
        credentials: Option<(String, String)>,
    },
    Http {
        server: Target,
        credentials: Option<(String, String)>,
    },
}

struct Outbound {
    tag: String,
    kind: OutboundKind,
    stream: Option<StreamSettings>,
}

enum UdpTunnel {
    Direct(UdpSocket),
    Vless {
        reader: ReadHalf<BoxStream>,
        writer: WriteHalf<BoxStream>,
    },
    Shadowsocks {
        socket: UdpSocket,
        codec: SsUdpClient,
    },
    Trojan {
        reader: ReadHalf<BoxStream>,
        writer: WriteHalf<BoxStream>,
    },
}

enum UdpResponseSink {
    Channel(mpsc::Sender<(Target, Vec<u8>)>),
    Shadowsocks {
        reply: SsUdpReply,
        peer: SocketAddr,
        socket: Arc<UdpSocket>,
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
        }
    }
}

/// Pumps one connected UDP flow: queued application datagrams go to the
/// tunnel, datagrams coming back are tagged with the flow's destination.
async fn run_udp_flow(
    mut tunnel: UdpTunnel,
    target: Target,
    mut requests: mpsc::Receiver<Vec<u8>>,
    responses: UdpResponseSink,
) -> Result<()> {
    match &mut tunnel {
        UdpTunnel::Direct(socket) => {
            let socket: &UdpSocket = socket;
            let mut buf = vec![0u8; 65535];
            loop {
                tokio::select! {
                    request = requests.recv() => match request {
                        Some(data) => { socket.send(&data).await?; }
                        None => break,
                    },
                    result = socket.recv(&mut buf) => {
                        let n = result?;
                        if !responses.send(&target, &buf[..n]).await? {
                            break;
                        }
                    }
                }
            }
        }
        UdpTunnel::Vless { reader, writer } => loop {
            tokio::select! {
                request = requests.recv() => match request {
                    Some(data) => { vless::write_udp_packet(writer, &data).await?; }
                    None => break,
                },
                result = vless::read_udp_packet(reader) => {
                    let data = result?;
                    if !responses.send(&target, &data).await? {
                        break;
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
                        }
                        None => break,
                    },
                    result = socket.recv(&mut buf) => {
                        let n = result?;
                        let (source, payload) = codec.decode(&buf[..n])?;
                        if !responses.send(&source, &payload).await? {
                            break;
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
                }
                Ok::<(), anyhow::Error>(())
            };
            let receive = async {
                loop {
                    let (source, data) = trojan::read_udp_packet(reader).await?;
                    if !responses.send(&source, &data).await? {
                        break;
                    }
                }
                Ok::<(), anyhow::Error>(())
            };
            tokio::select! {
                result = send => result?,
                result = receive => result?,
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
    logs: Logs,
    api_services: Vec<String>,
    user_stores: RwLock<HashMap<String, Arc<dyn UserStore>>>,
    started: Instant,
}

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
                        bail!("Shadowsocks 2022 relay mode (clients[].address) is not supported");
                    }
                    let master = top_password
                        .context("Shadowsocks 2022 multi-user requires server \"password\"")?;
                    let mut user_passwords = Vec::with_capacity(users.len());
                    for user in users {
                        if json_str(user, "method").is_some() {
                            bail!("Shadowsocks 2022 multi-user clients must have an empty method");
                        }
                        let password = json_str(user, "password")
                            .context("Shadowsocks 2022 client is missing \"password\"")?;
                        user_passwords.push(password.to_owned());
                    }
                    return SsInbound::new_2022_multi(method, master, &user_passwords);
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
            list.push((SsMethod::parse(method)?, password.to_owned()));
        }
        return SsInbound::new_multi(&list);
    }

    let method_name = top_method.context("Shadowsocks inbound requires \"method\"")?;
    let password = top_password.context("Shadowsocks inbound requires \"password\"")?;
    SsInbound::new(SsMethod::parse(method_name)?, password)
}

fn build_inbound(cfg: &InboundConfig, index: usize) -> Result<Inbound> {
    validate_stream(&cfg.stream_settings)?;
    let tag = cfg
        .tag
        .clone()
        .unwrap_or_else(|| format!("inbound-{index}"));
    let settings = &cfg.settings;
    let mut tcp_enabled = true;
    let mut udp_enabled = false;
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
            let decryption = json_str(settings, "decryption").unwrap_or("none");
            if !decryption.eq_ignore_ascii_case("none") {
                bail!("VLESS encryption/decryption is not supported by this build");
            }
            let mut ids = Vec::new();
            for client in json_array(settings, "clients") {
                let id = json_str(client, "id").context("VLESS client is missing \"id\"")?;
                if let Some(flow) = json_str(client, "flow") {
                    bail!("VLESS client flow \"{flow}\" is not supported by this build (no XTLS Vision)");
                }
                ids.push(vless::parse_uuid(id)?);
            }
            if ids.is_empty() {
                bail!("VLESS inbound requires at least one client");
            }
            InboundKind::Vless(Arc::new(VlessInbound::new(ids)))
        }
        "vmess" => {
            let mut ids = Vec::new();
            for client in json_array(settings, "clients") {
                let id = json_str(client, "id").context("VMess client is missing \"id\"")?;
                ids.push(vless::parse_uuid(id)?);
            }
            if ids.is_empty() {
                bail!("VMess inbound requires at least one client");
            }
            InboundKind::Vmess(Arc::new(VmessInbound::new(ids)))
        }
        "trojan" => {
            let mut passwords = Vec::new();
            for client in json_array(settings, "clients") {
                let pw = json_str(client, "password").context("Trojan client is missing \"password\"")?;
                if let Some(flow) = json_str(client, "flow") {
                    bail!(
                        "Trojan client flow \"{flow}\" is not supported by this build (Xray v26.11.9 removed Trojan flow; use VLESS with flow instead)"
                    );
                }
                passwords.push(pw.to_owned());
            }
            if passwords.is_empty() {
                bail!("Trojan inbound requires at least one client");
            }
            InboundKind::Trojan(Arc::new(TrojanInbound::new(passwords)))
        }
        "shadowsocks" | "ss" => {
            let handler = build_shadowsocks_inbound(settings)?;
            let (tcp, udp) = network_flags(settings)?;
            tcp_enabled = tcp;
            udp_enabled = udp;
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
    Ok(Inbound {
        tag,
        listen: cfg.listen.clone(),
        port: cfg.port,
        single_user_email: single_client_email(settings, &kind),
        kind,
        stream: cfg.stream_settings.clone(),
        tcp_enabled,
        udp_enabled,
        users: None,
    })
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
            OutboundKind::Freedom
        }
        "blackhole" => OutboundKind::Blackhole,
        "vless" => {
            let server = first_server(settings).context("VLESS outbound requires servers/vnext")?;
            let target = server_target(server)?;
            let user = json_array(server, "users")
                .first()
                .context("VLESS outbound server requires users")?;
            let id = vless::parse_uuid(json_str(user, "id").context("VLESS user is missing \"id\"")?)?;
            if let Some(flow) = json_str(user, "flow") {
                bail!("VLESS flow \"{flow}\" is not supported by this build (no XTLS Vision)");
            }
            let enc = json_str(user, "encryption").unwrap_or("none");
            if !enc.eq_ignore_ascii_case("none") {
                bail!("VLESS encryption \"{enc}\" is not supported by this build");
            }
            OutboundKind::Vless { server: target, id }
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
            OutboundKind::Shadowsocks { server: target, method, password }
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
        other => bail!(
            "outbound protocol \"{other}\" is not supported by this build (supported: freedom, blackhole, vless, vmess, trojan, shadowsocks, socks, http)"
        ),
    };
    Ok(Outbound {
        tag,
        kind,
        stream: cfg.stream_settings.clone(),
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
        let default_outbound = outbounds[0].tag.clone();
        // Xray serves the API through an outbound named after `api.tag` and a
        // routing rule `inboundTag: ["api"] -> outboundTag: "api"`. This build
        // serves the API directly on the api-tagged inbound, but the rule is
        // accepted so an unmodified Xray/XrayR config passes validation.
        let api_route_tag = config.api.as_ref().map(|api| api.tag().to_owned());
        for rule in &config.routing.rules {
            if let Some(tag) = &rule.outbound_tag {
                if !tags.contains(tag) && api_route_tag.as_deref() != Some(tag.as_str()) {
                    bail!("routing rule references unknown outbound tag \"{tag}\"");
                }
            }
        }
        let router = Router::new(&config.routing, default_outbound)?;
        let mut inbounds = Vec::new();
        let mut in_tags = HashSet::new();
        for (i, cfg) in config.inbounds.iter().enumerate() {
            let inbound = build_inbound(cfg, i)?;
            if !in_tags.insert(inbound.tag.clone()) {
                bail!("duplicate inbound tag {}", inbound.tag);
            }
            inbounds.push(Arc::new(inbound));
        }
        // Control-plane wiring: `api.services` are validated against Xray's
        // whitelist; the API is served on the inbound tagged `api.tag`
        // (normally a dokodemo-door inbound), or on `api.listen:api.port`
        // when `api.port` is set and no such inbound exists.
        let mut api_services = Vec::new();
        if let Some(api) = &config.api {
            for service in &api.services {
                if !crate::config::API_SERVICES.contains(&service.as_str()) {
                    bail!(
                        "api.services contains unknown service \"{service}\" (supported: HandlerService, LoggerService, StatsService)"
                    );
                }
                api_services.push(service.clone());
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
                        users: None,
                        single_user_email: None,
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
            logs,
            api_services,
            user_stores: RwLock::new(HashMap::new()),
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

    fn traffic_reporter(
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

    fn log_accept(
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

    async fn dial(&self, tag: &str, target: &Target) -> Result<BoxStream> {
        let outbound = self
            .outbounds
            .iter()
            .find(|o| o.tag == tag)
            .with_context(|| format!("outbound \"{tag}\" not found"))?;
        let stream_cfg = outbound.stream.as_ref();
        match &outbound.kind {
            OutboundKind::Freedom => {
                let addr = target.resolve().await?;
                let tcp = TcpStream::connect(addr)
                    .await
                    .with_context(|| format!("direct connect to {target} failed"))?;
                let _ = tcp.set_nodelay(true);
                Ok(boxed(tcp))
            }
            OutboundKind::Blackhole => bail!("connection blocked by blackhole outbound \"{tag}\""),
            OutboundKind::Vless { server, id } => {
                let stream = transport::connect(server, stream_cfg).await?;
                vless::connect(stream, *id, target).await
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
            } => {
                let stream = transport::connect(server, stream_cfg).await?;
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
        }
    }

    async fn dial_udp(&self, tag: &str, target: &Target) -> Result<UdpTunnel> {
        let outbound = self
            .outbounds
            .iter()
            .find(|o| o.tag == tag)
            .with_context(|| format!("outbound \"{tag}\" not found"))?;
        let stream_cfg = outbound.stream.as_ref();
        match &outbound.kind {
            OutboundKind::Freedom => {
                let addr = target.resolve().await?;
                let bind = if addr.is_ipv4() {
                    "0.0.0.0:0"
                } else {
                    "[::]:0"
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
            OutboundKind::Vless { server, id } => {
                let stream = transport::connect(server, stream_cfg).await?;
                let stream = vless::connect_udp(stream, *id, target).await?;
                let (reader, writer) = tokio::io::split(stream);
                Ok(UdpTunnel::Vless { reader, writer })
            }
            OutboundKind::Shadowsocks {
                server,
                method,
                password,
            } => {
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
                Ok(UdpTunnel::Shadowsocks { socket, codec })
            }
            OutboundKind::Trojan { server, password } => {
                let stream = transport::connect(server, stream_cfg).await?;
                let stream = trojan::connect_udp(stream, password, target).await?;
                let (reader, writer) = tokio::io::split(stream);
                Ok(UdpTunnel::Trojan { reader, writer })
            }
            _ => bail!(
                "outbound \"{tag}\" does not support UDP yet (supported: freedom, vless, shadowsocks, trojan)"
            ),
        }
    }

    async fn handle_socks_udp(
        self: Arc<Self>,
        inbound: Arc<Inbound>,
        mut control: BoxStream,
        hint: Target,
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
                    if let Some(ip) = hint_ip {
                        if peer.ip() != ip {
                            continue;
                        }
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
                        let out_tag = self.router.select(&target, &inbound.tag).to_owned();
                        let engine = self.clone();
                        let flow_target = target.clone();
                        let flow_responses = UdpResponseSink::Channel(responses.clone());
                        tokio::spawn(async move {
                            match engine.dial_udp(&out_tag, &flow_target).await {
                                Ok(tunnel) => {
                                    if let Err(e) = run_udp_flow(tunnel, flow_target.clone(), request_rx, flow_responses).await {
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

    async fn handle_inbound_vless_udp(&self, accepted: Accepted, out_tag: String) -> Result<()> {
        let Accepted {
            target, mut stream, ..
        } = accepted;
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
                        }
                        response = socket.recv(&mut buf) => {
                            let n = response?;
                            vless::write_udp_packet(&mut inbound_write, &buf[..n]).await?;
                        }
                    }
                }
            }
            UdpTunnel::Vless { reader, writer } => loop {
                tokio::select! {
                    request = vless::read_udp_packet(&mut inbound_read) => {
                        let Ok(packet) = request else { break };
                        vless::write_udp_packet(writer, &packet).await?;
                    }
                    response = vless::read_udp_packet(reader) => {
                        let packet = response?;
                        vless::write_udp_packet(&mut inbound_write, &packet).await?;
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
                        }
                        response = socket.recv(&mut buf) => {
                            let n = response?;
                            let (_, payload) = codec.decode(&buf[..n])?;
                            vless::write_udp_packet(&mut inbound_write, &payload).await?;
                        }
                    }
                }
            }
            UdpTunnel::Trojan { .. } => {
                unreachable!("VLESS UDP sessions never use a Trojan tunnel")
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
                let out_tag = self.router.select(&target, &inbound.tag).to_owned();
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

    async fn handle_connection(
        self: Arc<Self>,
        inbound: Arc<Inbound>,
        tcp: TcpStream,
    ) -> Result<()> {
        let _ = tcp.set_nodelay(true);
        let peer = tcp.peer_addr().ok();
        let raw: BoxStream = boxed(tcp);
        let stream = match transport::accept(raw, inbound.stream.as_ref()).await {
            Ok(stream) => stream,
            Err(e) => {
                self.log_reject(peer, "tcp", None, &inbound.tag, None, None);
                return Err(e).context("inbound transport handshake");
            }
        };
        let accepted = match match &inbound.kind {
            InboundKind::Socks(h) => h.accept(stream).await,
            InboundKind::Http(h) => h.accept(stream).await,
            InboundKind::Vless(h) => h.accept(stream).await,
            InboundKind::Vmess(h) => h.accept(stream).await,
            InboundKind::Trojan(h) => h.accept(stream).await,
            InboundKind::Shadowsocks(h) => h.accept(stream).await,
            InboundKind::Api => unreachable!("API inbounds never reach the proxy dispatcher"),
        } {
            Ok(accepted) => accepted,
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
        } = accepted;
        let email = session
            .email()
            .map(str::to_owned)
            .or_else(|| inbound.single_user_email.clone());
        if matches!(&session, InboundSession::Socks5Udp { .. }) {
            let InboundSession::Socks5Udp { hint } = session else {
                unreachable!()
            };
            self.log_accept(peer, "udp", &hint, &inbound.tag, "", email.as_deref());
            return self.handle_socks_udp(inbound, stream, hint).await;
        }
        if matches!(&session, InboundSession::TrojanUdp) {
            self.log_accept(peer, "udp", &target, &inbound.tag, "", email.as_deref());
            return self.handle_inbound_trojan_udp(inbound, stream).await;
        }
        let out_tag = self.router.select(&target, &inbound.tag).to_owned();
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
                    },
                    out_tag,
                )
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
        let idle = self.policy.conn_idle.filter(|d| !d.is_zero());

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
            InboundSession::Plain => relay_tracked(stream, outbound, reporter, idle).await?,
            InboundSession::Vless => {
                vless::send_response(&mut stream).await?;
                relay_tracked(stream, outbound, reporter, idle).await?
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
                relay_tracked(vmess, outbound, reporter, idle).await?
            }
            InboundSession::Socks5 { reply, version } => {
                if reply {
                    if version == 5 {
                        stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                    } else {
                        stream.write_all(&[0, 0x5a, 0, 0, 0, 0, 0, 0]).await?;
                    }
                }
                relay_tracked(stream, outbound, reporter, idle).await?
            }
            InboundSession::Http { reply } => {
                if reply {
                    stream
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await?;
                }
                relay_tracked(stream, outbound, reporter, idle).await?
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
                        let out_tag = self.router.select(&decoded.target, &inbound.tag).to_owned();
                        self.log_accept(
                            Some(peer),
                            "udp",
                            &decoded.target,
                            &inbound.tag,
                            &out_tag,
                            None,
                        );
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
                                    if let Err(e) = run_udp_flow(tunnel, target.clone(), request_rx, sink).await {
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
        for inbound in &self.inbounds {
            let local: SocketAddr;
            let mut tcp_listener: Option<TcpListener> = None;
            let mut udp_socket: Option<Arc<UdpSocket>> = None;

            if inbound.tcp_enabled {
                let listener = TcpListener::bind((inbound.listen.as_str(), inbound.port))
                    .await
                    .with_context(|| {
                        format!(
                            "bind TCP inbound \"{}\" on {}:{}",
                            inbound.tag, inbound.listen, inbound.port
                        )
                    })?;
                let addr = listener.local_addr()?;
                local = addr;
                if inbound.udp_enabled {
                    let udp = UdpSocket::bind((inbound.listen.as_str(), addr.port()))
                        .await
                        .with_context(|| {
                            format!(
                                "bind UDP inbound \"{}\" on {}:{}",
                                inbound.tag,
                                inbound.listen,
                                addr.port()
                            )
                        })?;
                    udp_socket = Some(Arc::new(udp));
                }
                tcp_listener = Some(listener);
            } else if inbound.udp_enabled {
                let udp = UdpSocket::bind((inbound.listen.as_str(), inbound.port))
                    .await
                    .with_context(|| {
                        format!(
                            "bind UDP inbound \"{}\" on {}:{}",
                            inbound.tag, inbound.listen, inbound.port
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
/// counters as they happen and enforces `policy.levels."0".connIdle` when an
/// idle timeout is configured.
async fn relay_tracked(
    a: BoxStream,
    b: BoxStream,
    reporter: Option<TrafficReporter>,
    idle: Option<Duration>,
) -> Result<u64> {
    if reporter.is_none() && idle.is_none() {
        return relay(a, b).await;
    }
    let (mut a_read, mut a_write) = tokio::io::split(a);
    let (mut b_read, mut b_write) = tokio::io::split(b);
    let start = Instant::now();
    // Milliseconds since `start` of the last byte moved in either direction.
    let last_activity = Arc::new(AtomicU64::new(0));
    let uplink = {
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
            )
            .await
        })
    };
    let downlink = {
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
            )
            .await
        })
    };
    let up = match uplink.await {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(e)) => return Err(e),
        Err(e) => return Err(anyhow!("uplink relay task failed: {e}")),
    };
    let down = match downlink.await {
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
) -> Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 32 * 1024];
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
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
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
