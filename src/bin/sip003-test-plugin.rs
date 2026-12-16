//! A minimal SIP003 Shadowsocks plugin used by the integration tests.
//!
//! It reads the standard `SS_LOCAL_HOST` / `SS_LOCAL_PORT` /
//! `SS_REMOTE_HOST` / `SS_REMOTE_PORT` / `SS_PLUGIN_OPTIONS` environment
//! variables, listens on the local endpoint and forwards TCP connections to
//! the remote endpoint. An optional `xor=<hex byte>` option XORs every byte in
//! both directions, which lets a test prove that traffic really passes through
//! the plugin (client and server plugins must use the same value).

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn env_var(name: &str) -> String {
    std::env::var(name).unwrap_or_default()
}

fn xor_key() -> Option<u8> {
    let opts = env_var("SS_PLUGIN_OPTIONS");
    for part in opts.split(';') {
        if let Some(value) = part.strip_prefix("xor=") {
            if let Ok(byte) = u8::from_str_radix(value.trim(), 16) {
                return Some(byte);
            }
        }
    }
    None
}

#[tokio::main]
async fn main() {
    let local_host = {
        let h = env_var("SS_LOCAL_HOST");
        if h.is_empty() {
            "127.0.0.1".to_owned()
        } else {
            h
        }
    };
    let local_port: u16 = env_var("SS_LOCAL_PORT").parse().unwrap_or(0);
    let remote_host = {
        let h = env_var("SS_REMOTE_HOST");
        if h.is_empty() {
            "127.0.0.1".to_owned()
        } else {
            h
        }
    };
    let remote_port = env_var("SS_REMOTE_PORT");
    let key = xor_key();
    let listener = match TcpListener::bind((local_host.as_str(), local_port)).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("sip003-test-plugin: bind {local_host}:{local_port} failed: {e}");
            std::process::exit(1);
        }
    };
    loop {
        let Ok((inbound, _)) = listener.accept().await else {
            break;
        };
        let remote = format!("{remote_host}:{remote_port}");
        tokio::spawn(async move {
            let Ok(outbound) = TcpStream::connect(&remote).await else {
                return;
            };
            let _ = outbound.set_nodelay(true);
            let (ir, iw) = inbound.into_split();
            let (or, ow) = outbound.into_split();
            let a = pipe_parts(ir, ow, key);
            let b = pipe_parts(or, iw, key);
            tokio::join!(a, b);
        });
    }
}

async fn pipe_parts(
    mut reader: tokio::net::tcp::OwnedReadHalf,
    mut writer: tokio::net::tcp::OwnedWriteHalf,
    key: Option<u8>,
) {
    let mut buf = vec![0u8; 16384];
    loop {
        let n = match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        if let Some(k) = key {
            for b in &mut buf[..n] {
                *b ^= k;
            }
        }
        if writer.write_all(&buf[..n]).await.is_err() {
            break;
        }
    }
    let _ = writer.shutdown().await;
}
