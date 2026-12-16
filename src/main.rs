use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;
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
}

fn load(path: &PathBuf) -> Result<Config> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("read configuration {}", path.display()))?;
    serde_json::from_str(&text)
        .with_context(|| format!("parse JSON configuration {}", path.display()))
}

fn init_logging(level: &str) {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(if level.is_empty() { "info" } else { level }));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Run { config } => {
            let cfg = load(&config)?;
            init_logging(&cfg.log.loglevel);
            let instance = Instance::from_config(cfg).context("build kernel instance")?;
            let running = std::sync::Arc::new(instance).start().await?;
            println!(
                "x-rust {} is running; press Ctrl+C to stop",
                env!("CARGO_PKG_VERSION")
            );
            for (idx, addr) in running.addrs.iter().enumerate() {
                println!("  inbound[{idx}] listening on {addr}");
            }
            tokio::signal::ctrl_c().await.context("wait for Ctrl+C")?;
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
    }
}
