use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use x_rust::accesslog::{self, Logs};
use x_rust::core::Instance;
use x_rust::Config;

#[derive(Parser, Debug)]
#[command(
    name = "x-rust",
    version,
    about = "X-Rust — a Rust proxy kernel speaking Xray wire protocols"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Start all configured inbounds
    Run {
        #[arg(short, long, value_name = "FILE")]
        config: PathBuf,
    },
    /// Parse and validate a configuration without opening sockets
    Check {
        #[arg(short, long, value_name = "FILE")]
        config: PathBuf,
    },
    /// Talk to a running instance's gRPC API (`api` section)
    Api {
        #[command(subcommand)]
        command: ApiCommands,
    },
}

#[derive(Subcommand, Debug)]
enum ApiCommands {
    /// Print counters whose name contains the pattern (empty matches all)
    Statsquery {
        /// API address (the `api` inbound's listen:port)
        #[arg(short, long, default_value = "127.0.0.1:10085")]
        server: String,
        #[arg(short, long, default_value = "")]
        pattern: String,
        /// Reset the matched counters after reading them
        #[arg(short, long)]
        reset: bool,
    },
    /// Print one counter by exact name
    Statsget {
        #[arg(short, long, default_value = "127.0.0.1:10085")]
        server: String,
        name: String,
        /// Reset the counter after reading it
        #[arg(short, long)]
        reset: bool,
    },
    /// Print system statistics (uptime in seconds)
    Statssys {
        #[arg(short, long, default_value = "127.0.0.1:10085")]
        server: String,
    },
    /// Print the number of unique online IPs for a user
    Statsonline {
        #[arg(short, long, default_value = "127.0.0.1:10085")]
        server: String,
        email: String,
    },
    /// Print a user's online IP addresses with last-seen Unix timestamps
    Onlineiplist {
        #[arg(short, long, default_value = "127.0.0.1:10085")]
        server: String,
        email: String,
    },
    /// Print all users with at least one online IP
    Onlineusers {
        #[arg(short, long, default_value = "127.0.0.1:10085")]
        server: String,
    },
    /// Print online users with their IPs and (optionally) traffic counters
    Usersstats {
        #[arg(short, long, default_value = "127.0.0.1:10085")]
        server: String,
        /// Include uplink/downlink traffic counters
        #[arg(long)]
        include_traffic: bool,
        /// Reset the traffic counters after reading them (with --include-traffic)
        #[arg(long)]
        reset: bool,
    },
    /// Add a user to an inbound (HandlerService.AlterInbound AddUserOperation)
    Adduser {
        #[arg(short, long, default_value = "127.0.0.1:10085")]
        server: String,
        /// Inbound tag that hosts the user
        #[arg(long)]
        tag: String,
        email: String,
        /// UUID for VLESS/VMess, password for Trojan/Shadowsocks
        credential: String,
        /// Account protocol: vless, vmess, trojan or shadowsocks
        #[arg(long, default_value = "vless")]
        protocol: String,
        /// VLESS flow (e.g. xtls-rprx-vision) or VMess/Shadowsocks setting
        #[arg(long)]
        flow: Option<String>,
        /// VMess security or Shadowsocks cipher (same wire field as --flow)
        #[arg(long)]
        method: Option<String>,
    },
    /// Remove a user from an inbound (RemoveUserOperation)
    Removeuser {
        #[arg(short, long, default_value = "127.0.0.1:10085")]
        server: String,
        #[arg(long)]
        tag: String,
        email: String,
    },
    /// Reopen log.access / log.error on the running instance
    Restartlogger {
        #[arg(short, long, default_value = "127.0.0.1:10085")]
        server: String,
    },
}

async fn run_api(command: ApiCommands) -> Result<()> {
    use x_rust::api::client;
    match command {
        ApiCommands::Statsquery {
            server,
            pattern,
            reset,
        } => {
            for (name, value) in client::stats_query(&server, &pattern, reset).await? {
                println!("{name}: {value}");
            }
            Ok(())
        }
        ApiCommands::Statsget {
            server,
            name,
            reset,
        } => {
            println!("{}", client::stats_get(&server, &name, reset).await?);
            Ok(())
        }
        ApiCommands::Statssys { server } => {
            println!("Uptime: {}", client::stats_sys(&server).await?);
            Ok(())
        }
        ApiCommands::Statsonline { server, email } => {
            println!("{}", client::stats_online(&server, &email).await?);
            Ok(())
        }
        ApiCommands::Onlineiplist { server, email } => {
            let rows = serde_json::Value::Object(
                client::stats_online_ip_list(&server, &email)
                    .await?
                    .into_iter()
                    .map(|(ip, last_seen)| (ip, serde_json::Value::from(last_seen)))
                    .collect(),
            );
            println!("{}", serde_json::json!({"email": email, "ips": rows}));
            Ok(())
        }
        ApiCommands::Onlineusers { server } => {
            let users: Vec<serde_json::Value> = client::all_online_users(&server)
                .await?
                .into_iter()
                .map(serde_json::Value::from)
                .collect();
            println!("{}", serde_json::Value::Array(users));
            Ok(())
        }
        ApiCommands::Usersstats {
            server,
            include_traffic,
            reset,
        } => {
            if reset && !include_traffic {
                anyhow::bail!("--reset requires --include-traffic");
            }
            let users: Vec<serde_json::Value> =
                client::users_stats(&server, include_traffic, reset)
                    .await?
                    .into_iter()
                    .map(|u| {
                        let ips: Vec<serde_json::Value> = u
                        .ips
                        .into_iter()
                        .map(|(ip, last_seen)| {
                            serde_json::json!({"ip": ip, "last_seen": last_seen})
                        })
                        .collect();
                        let mut obj = serde_json::json!({"email": u.email, "ips": ips});
                        if include_traffic {
                            obj["traffic"] =
                                serde_json::json!({"uplink": u.uplink, "downlink": u.downlink});
                        }
                        obj
                    })
                    .collect();
            println!("{}", serde_json::json!({"users": users}));
            Ok(())
        }
        ApiCommands::Adduser {
            server,
            tag,
            email,
            credential,
            protocol,
            flow,
            method,
        } => {
            let protocol = protocol.to_ascii_lowercase();
            if !matches!(
                protocol.as_str(),
                "vless" | "vmess" | "trojan" | "shadowsocks"
            ) {
                anyhow::bail!(
                    "--protocol \"{protocol}\" is not supported (use vless, vmess, trojan or shadowsocks)"
                );
            }
            let second = flow.as_deref().or(method.as_deref());
            client::add_user(&server, &tag, &email, &protocol, &credential, second).await?;
            println!("user {email} added to inbound {tag}");
            Ok(())
        }
        ApiCommands::Removeuser { server, tag, email } => {
            client::remove_user(&server, &tag, &email).await?;
            println!("user {email} removed from inbound {tag}");
            Ok(())
        }
        ApiCommands::Restartlogger { server } => {
            client::restart_logger(&server).await?;
            println!("log files reopened");
            Ok(())
        }
    }
}

fn load(path: &PathBuf) -> Result<Config> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("read configuration {}", path.display()))?;
    serde_json::from_str(&text)
        .with_context(|| format!("parse JSON configuration {}", path.display()))
}

/// Waits for Ctrl+C, reopening the log files when SIGHUP arrives (Unix
/// convention used by logrotate `postrotate` scripts).
async fn wait_for_shutdown(logs: Logs) -> Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut hangup = signal(SignalKind::hangup()).context("install SIGHUP handler")?;
        loop {
            tokio::select! {
                result = tokio::signal::ctrl_c() => {
                    result.context("wait for Ctrl+C")?;
                    return Ok(());
                }
                received = hangup.recv() => {
                    if received.is_none() {
                        return Ok(());
                    }
                    tracing::info!("SIGHUP received; reopening log files");
                    logs.reopen();
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = &logs;
        tokio::signal::ctrl_c().await.context("wait for Ctrl+C")?;
        Ok(())
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Run { config } => {
            let cfg = load(&config)?;
            let log_cfg = cfg.log.clone();
            accesslog::init_tracing(&log_cfg).context("initialize logging")?;
            let instance = Instance::from_config(cfg).context("build kernel instance")?;
            let running = std::sync::Arc::new(instance).start().await?;
            println!(
                "x-rust {} is running; press Ctrl+C to stop",
                env!("CARGO_PKG_VERSION")
            );
            for (idx, addr) in running.addrs.iter().enumerate() {
                println!("  inbound[{idx}] listening on {addr}");
            }
            if let Some(path) = accesslog::global().access().path() {
                println!("  access log: {}", path.display());
            }
            if let Some(path) = accesslog::global().error().path() {
                println!("  error log: {}", path.display());
            }
            wait_for_shutdown(accesslog::global().clone()).await?;
            println!("shutting down");
            running.shutdown().await;
            Ok(())
        }
        Commands::Check { config } => {
            let cfg = load(&config)?;
            let instance = Instance::from_config(cfg).context("validate configuration")?;
            println!("OK: {}", instance.summary());
            println!("outbound tags: {}", instance.outbound_tags().join(", "));
            Ok(())
        }
        Commands::Api { command } => run_api(command).await,
    }
}
