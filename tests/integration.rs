use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use x_rust::{Config, Instance};

const UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";

fn init_logging() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
}

fn fixture(name: &str) -> String {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
        .to_string_lossy()
        .into_owned()
}

fn tls_server(cert: &str, key: &str) -> Value {
    json!({"security": "tls", "tlsSettings": {"certificates": [{"certificateFile": cert, "keyFile": key}]}})
}

fn tls_client() -> Value {
    json!({"security": "tls", "tlsSettings": {"serverName": "localhost", "allowInsecure": true}})
}

fn with_network(mut base: Value, network: &str, extra: Value) -> Value {
    let obj = base.as_object_mut().unwrap();
    obj.insert("network".into(), json!(network));
    if let Some(extra) = extra.as_object() {
        for (k, v) in extra {
            obj.insert(k.clone(), v.clone());
        }
    }
    base
}

async fn echo_server() -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let (mut reader, mut writer) = socket.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
                let _ = writer.shutdown().await;
            });
        }
    });
    Ok((addr, task))
}

async fn socks_connect(proxy: SocketAddr, target: SocketAddr) -> Result<TcpStream> {
    let mut stream = TcpStream::connect(proxy)
        .await
        .context("connect local SOCKS")?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut greet = [0u8; 2];
    stream.read_exact(&mut greet).await?;
    anyhow::ensure!(greet == [5, 0], "SOCKS greeting rejected: {greet:?}");
    let ip = match target.ip() {
        std::net::IpAddr::V4(ip) => ip.octets().to_vec(),
        std::net::IpAddr::V6(_) => anyhow::bail!("test target must be IPv4"),
    };
    let mut req = vec![5, 1, 0, 1];
    req.extend_from_slice(&ip);
    req.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&req).await?;
    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).await?;
    anyhow::ensure!(
        reply[0] == 5 && reply[1] == 0,
        "SOCKS CONNECT failed: {reply:?}"
    );
    Ok(stream)
}

async fn run_case(
    name: &str,
    server_inbound: Value,
    client_outbound: impl FnOnce(u16) -> Value,
) -> Result<()> {
    init_logging();
    let echo_addr = echo_server().await?.0;
    let server_cfg: Config = serde_json::from_value(json!({
        "log": {"loglevel": "error"},
        "inbounds": [server_inbound],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
    }))?;
    let server = Arc::new(Instance::from_config(server_cfg)?);
    let server_running = server
        .start()
        .await
        .with_context(|| format!("start server for {name}"))?;
    let server_port = server_running.addrs[0].port();

    let client_cfg: Config = serde_json::from_value(json!({
        "log": {"loglevel": "error"},
        "inbounds": [{"tag": "local", "listen": "127.0.0.1", "port": 0, "protocol": "socks", "settings": {}}],
        "outbounds": [client_outbound(server_port)],
    }))?;
    let client = Arc::new(Instance::from_config(client_cfg)?);
    let client_running = client
        .start()
        .await
        .with_context(|| format!("start client for {name}"))?;
    let proxy_addr = client_running.addrs[0];

    let payload: Vec<u8> = (0..120_000u32)
        .map(|i| ((i * 31 + 7) % 251) as u8)
        .collect();
    let result = tokio::time::timeout(Duration::from_secs(20), async {
        let stream = socks_connect(proxy_addr, echo_addr).await?;
        let (mut reader, mut writer) = stream.into_split();
        let sent = payload.clone();
        let writer_task = tokio::spawn(async move {
            writer.write_all(&sent).await?;
            writer.shutdown().await?;
            Ok::<_, std::io::Error>(())
        });
        let mut received = vec![0u8; payload.len()];
        reader
            .read_exact(&mut received)
            .await
            .context("read echoed payload")?;
        writer_task.await??;
        anyhow::ensure!(received == payload, "echoed payload differs");
        Ok::<_, anyhow::Error>(())
    })
    .await
    .map_err(|_| anyhow::anyhow!("{name} timed out"))?
    .with_context(|| format!("case {name}"))?;
    let _ = result;

    client_running.shutdown().await;
    server_running.shutdown().await;
    Ok(())
}

fn vless_server(stream: Value) -> Value {
    json!({
        "tag": "in",
        "listen": "127.0.0.1",
        "port": 0,
        "protocol": "vless",
        "settings": {"clients": [{"id": UUID}], "decryption": "none"},
        "streamSettings": stream
    })
}

fn vless_client(port: u16, stream: Value) -> Value {
    json!({
        "tag": "proxy",
        "protocol": "vless",
        "settings": {"vnext": [{"address": "127.0.0.1", "port": port, "users": [{"id": UUID, "encryption": "none"}]}]},
        "streamSettings": stream
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vless_tcp_tls_ws_httpupgrade_and_grpc() -> Result<()> {
    let cert = fixture("localhost.crt");
    let key = fixture("localhost.key");
    run_case("vless-tcp", vless_server(json!({"network": "tcp"})), |p| {
        vless_client(p, json!({"network": "tcp"}))
    })
    .await?;
    run_case(
        "vless-tcp-tls",
        vless_server(with_network(tls_server(&cert, &key), "tcp", json!({}))),
        |p| vless_client(p, with_network(tls_client(), "tcp", json!({}))),
    )
    .await?;
    run_case(
        "vless-ws",
        vless_server(json!({"network": "ws", "wsSettings": {"path": "/x-rust-ws"}})),
        |p| vless_client(p, json!({"network": "ws", "wsSettings": {"path": "/x-rust-ws", "headers": {"X-Test": "x-rust"}}})),
    )
    .await?;
    run_case(
        "vless-ws-tls",
        vless_server(with_network(
            tls_server(&cert, &key),
            "ws",
            json!({"wsSettings": {"path": "/ws-tls"}}),
        )),
        |p| {
            vless_client(
                p,
                with_network(
                    tls_client(),
                    "ws",
                    json!({"wsSettings": {"path": "/ws-tls"}}),
                ),
            )
        },
    )
    .await?;
    run_case(
        "vless-httpupgrade",
        vless_server(json!({"network": "httpupgrade", "httpupgradeSettings": {"path": "/up"}})),
        |p| {
            vless_client(
                p,
                json!({"network": "httpupgrade", "httpupgradeSettings": {"path": "/up"}}),
            )
        },
    )
    .await?;
    run_case(
        "vless-grpc",
        vless_server(json!({"network": "grpc", "grpcSettings": {"serviceName": "xrust.Grpc"}})),
        |p| {
            vless_client(
                p,
                json!({"network": "grpc", "grpcSettings": {"serviceName": "xrust.Grpc"}}),
            )
        },
    )
    .await?;
    run_case(
        "vless-grpc-tls",
        vless_server(with_network(
            tls_server(&cert, &key),
            "grpc",
            json!({"grpcSettings": {"serviceName": "xrust.Grpc"}}),
        )),
        |p| {
            vless_client(
                p,
                with_network(
                    tls_client(),
                    "grpc",
                    json!({"grpcSettings": {"serviceName": "xrust.Grpc"}}),
                ),
            )
        },
    )
    .await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vmess_aes_chacha_over_tcp_ws_tls_and_grpc() -> Result<()> {
    let cert = fixture("localhost.crt");
    let key = fixture("localhost.key");
    let server = |stream: Value| {
        json!({
            "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "vmess",
            "settings": {"clients": [{"id": UUID}]},
            "streamSettings": stream
        })
    };
    let client = |port: u16, security: &str, stream: Value| {
        json!({
            "tag": "proxy", "protocol": "vmess",
            "settings": {"vnext": [{"address": "127.0.0.1", "port": port, "users": [{"id": UUID, "security": security}]}]},
            "streamSettings": stream
        })
    };
    let aes = "aes-128-gcm";
    let chacha = "chacha20-poly1305";
    run_case("vmess-aes-tcp", server(json!({"network": "tcp"})), |p| {
        client(p, aes, json!({"network": "tcp"}))
    })
    .await?;
    run_case("vmess-chacha-tcp", server(json!({"network": "tcp"})), |p| {
        client(p, chacha, json!({"network": "tcp"}))
    })
    .await?;
    run_case(
        "vmess-chacha-ws-tls",
        server(with_network(
            tls_server(&cert, &key),
            "ws",
            json!({"wsSettings": {"path": "/vm"}}),
        )),
        |p| {
            client(
                p,
                chacha,
                with_network(tls_client(), "ws", json!({"wsSettings": {"path": "/vm"}})),
            )
        },
    )
    .await?;
    run_case(
        "vmess-aes-grpc",
        server(json!({"network": "grpc", "grpcSettings": {"serviceName": "vm.Grpc"}})),
        |p| {
            client(
                p,
                aes,
                json!({"network": "grpc", "grpcSettings": {"serviceName": "vm.Grpc"}}),
            )
        },
    )
    .await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trojan_and_shadowsocks() -> Result<()> {
    let cert = fixture("localhost.crt");
    let key = fixture("localhost.key");
    let trojan_server = |stream: Value| {
        json!({
            "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "trojan",
            "settings": {"clients": [{"password": "correct horse battery staple"}]},
            "streamSettings": stream
        })
    };
    let trojan_client = |port: u16, stream: Value| {
        json!({
            "tag": "proxy", "protocol": "trojan",
            "settings": {"servers": [{"address": "127.0.0.1", "port": port, "password": "correct horse battery staple"}]},
            "streamSettings": stream
        })
    };
    run_case(
        "trojan-tls",
        trojan_server(with_network(tls_server(&cert, &key), "tcp", json!({}))),
        |p| trojan_client(p, with_network(tls_client(), "tcp", json!({}))),
    )
    .await?;
    run_case(
        "trojan-ws-tls",
        trojan_server(with_network(
            tls_server(&cert, &key),
            "ws",
            json!({"wsSettings": {"path": "/tj"}}),
        )),
        |p| {
            trojan_client(
                p,
                with_network(tls_client(), "ws", json!({"wsSettings": {"path": "/tj"}})),
            )
        },
    )
    .await?;
    for (method, password, transport) in [
        ("aes-128-gcm", "ss-password-42", json!({"network": "tcp"})),
        (
            "aes-256-gcm",
            "ss-password-42",
            json!({"network": "ws", "wsSettings": {"path": "/ss"}}),
        ),
        (
            "chacha20-ietf-poly1305",
            "ss-password-42",
            json!({"network": "tcp"}),
        ),
        (
            "xchacha20-ietf-poly1305",
            "ss-password-42",
            json!({"network": "tcp"}),
        ),
        (
            "2022-blake3-aes-128-gcm",
            "AAECAwQFBgcICQoLDA0ODw==",
            json!({"network": "tcp"}),
        ),
        (
            "2022-blake3-aes-256-gcm",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            json!({"network": "ws", "wsSettings": {"path": "/ss2022"}}),
        ),
        (
            "2022-blake3-chacha20-poly1305",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            json!({"network": "tcp"}),
        ),
    ] {
        let server = json!({
            "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "shadowsocks",
            "settings": {"method": method, "password": password},
            "streamSettings": transport.clone()
        });
        let password = password.to_owned();
        let client = |p: u16| {
            json!({
                "tag": "proxy", "protocol": "shadowsocks",
                "settings": {"servers": [{"address": "127.0.0.1", "port": p, "method": method, "password": password}]},
                "streamSettings": transport.clone()
            })
        };
        run_case(&format!("shadowsocks-{method}"), server, client).await?;
    }
    Ok(())
}
