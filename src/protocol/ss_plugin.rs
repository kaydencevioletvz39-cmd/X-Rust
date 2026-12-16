//! SIP003 Shadowsocks plugins.
//!
//! A SIP003 plugin is a local tunnel process. The parent passes the four
//! `SS_REMOTE_HOST` / `SS_REMOTE_PORT` / `SS_LOCAL_HOST` / `SS_LOCAL_PORT`
//! environment variables plus the optional `SS_PLUGIN_OPTIONS`, and the
//! plugin relays TCP between the local and remote endpoints. Only TCP is
//! forwarded (SIP003 restriction), so UDP is rejected for plugin outbounds
//! and inbounds.
//!
//! Client side: the plugin listens on a loopback port and forwards to the
//! Shadowsocks server; this process connects to that loopback port.
//!
//! Server side: the plugin listens on the configured public endpoint and
//! forwards to a loopback port where the Shadowsocks inbound listens.

use anyhow::{bail, Context, Result};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener as StdTcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// A running plugin process. Killed when dropped.
pub struct PluginProcess {
    child: Child,
    local: SocketAddr,
}

impl Drop for PluginProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl PluginProcess {
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }
}

fn free_port(host: &str) -> Result<u16> {
    let listener = StdTcpListener::bind((host, 0))
        .with_context(|| format!("reserve a loopback port on {host} for a SIP003 plugin"))?;
    Ok(listener.local_addr()?.port())
}

fn spawn_plugin(
    plugin: &str,
    opts: &str,
    remote_host: &str,
    remote_port: u16,
    local_host: &str,
    local_port: u16,
) -> Result<Child> {
    let mut command = Command::new(plugin);
    if !opts.is_empty() {
        // shadowsocks-libev passes the option string as one argument; the
        // environment variable below is the SIP003-standard channel.
        command.arg(opts);
    }
    command
        .env("SS_REMOTE_HOST", remote_host)
        .env("SS_REMOTE_PORT", remote_port.to_string())
        .env("SS_LOCAL_HOST", local_host)
        .env("SS_LOCAL_PORT", local_port.to_string())
        .env("SS_PLUGIN_OPTIONS", opts)
        .stdin(Stdio::null());
    command
        .spawn()
        .with_context(|| format!("spawn SIP003 plugin \"{plugin}\""))
}

fn wait_for_port(host: &str, port: u16, plugin: &str) -> Result<()> {
    let ip: IpAddr = host.parse().unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let addr = SocketAddr::new(ip, port);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!("SIP003 plugin \"{plugin}\" did not open {addr} within 5 seconds");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Lazily started client-side plugin for one Shadowsocks outbound.
pub struct SsPluginClient {
    plugin: String,
    opts: String,
    state: Mutex<Option<Arc<PluginProcess>>>,
}

impl SsPluginClient {
    pub fn new(plugin: &str, opts: &str) -> Self {
        Self {
            plugin: plugin.to_owned(),
            opts: opts.to_owned(),
            state: Mutex::new(None),
        }
    }

    /// Returns the loopback endpoint the Shadowsocks client should connect to,
    /// starting the plugin on first use.
    pub fn endpoint(&self, remote_host: &str, remote_port: u16) -> Result<SocketAddr> {
        let mut state = self.state.lock().unwrap();
        if let Some(process) = state.as_ref() {
            return Ok(process.local_addr());
        }
        let local_port = free_port("127.0.0.1")?;
        let child = spawn_plugin(
            &self.plugin,
            &self.opts,
            remote_host,
            remote_port,
            "127.0.0.1",
            local_port,
        )?;
        let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), local_port);
        let process = Arc::new(PluginProcess { child, local });
        // Keep the process alive while probing; drop it if it never opens.
        if let Err(e) = wait_for_port("127.0.0.1", local_port, &self.plugin) {
            drop(process);
            return Err(e);
        }
        *state = Some(process);
        Ok(local)
    }
}

/// Starts a server-side plugin: the plugin listens on `listen_host:public_port`
/// and forwards to a loopback port returned by this function. The Shadowsocks
/// inbound must listen on that loopback port.
pub fn start_server(
    plugin: &str,
    opts: &str,
    listen_host: &str,
    public_port: u16,
) -> Result<(PluginProcess, u16)> {
    let internal_port = free_port("127.0.0.1")?;
    let child = spawn_plugin(
        plugin,
        opts,
        "127.0.0.1",
        internal_port,
        listen_host,
        public_port,
    )?;
    let probe_host = match listen_host {
        "" | "0.0.0.0" => "127.0.0.1".to_owned(),
        "::" => "::1".to_owned(),
        other => other.to_owned(),
    };
    let local = SocketAddr::new(
        probe_host
            .parse()
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        public_port,
    );
    let process = PluginProcess { child, local };
    if let Err(e) = wait_for_port(&probe_host, public_port, plugin) {
        drop(process);
        return Err(e);
    }
    Ok((process, internal_port))
}
