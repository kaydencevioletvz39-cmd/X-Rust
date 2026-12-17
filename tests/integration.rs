use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::oneshot;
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

async fn udp_echo_server() -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let addr = socket.local_addr()?;
    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
                break;
            };
            let _ = socket.send_to(&buf[..n], peer).await;
        }
    });
    Ok((addr, task))
}

fn socks_addr(addr: SocketAddr) -> Vec<u8> {
    match addr.ip() {
        std::net::IpAddr::V4(ip) => {
            let mut out = vec![1];
            out.extend_from_slice(&ip.octets());
            out.extend_from_slice(&addr.port().to_be_bytes());
            out
        }
        std::net::IpAddr::V6(_) => panic!("test target must be IPv4"),
    }
}

async fn socks_udp_echo(proxy: SocketAddr, target: SocketAddr, payload: &[u8]) -> Result<()> {
    let mut control = TcpStream::connect(proxy)
        .await
        .context("connect local SOCKS for UDP")?;
    control.write_all(&[5, 1, 0]).await?;
    let mut greet = [0u8; 2];
    control.read_exact(&mut greet).await?;
    anyhow::ensure!(greet == [5, 0], "SOCKS greeting rejected: {greet:?}");
    control.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    let mut head = [0u8; 4];
    control.read_exact(&mut head).await?;
    anyhow::ensure!(
        head[0] == 5 && head[1] == 0,
        "UDP ASSOCIATE failed: {head:?}"
    );
    let relay_ip = match head[3] {
        1 => {
            let mut ip = [0u8; 4];
            control.read_exact(&mut ip).await?;
            std::net::Ipv4Addr::from(ip)
        }
        other => anyhow::bail!("unexpected SOCKS BND address type {other}"),
    };
    let mut port = [0u8; 2];
    control.read_exact(&mut port).await?;
    let relay = SocketAddr::new(
        if relay_ip.is_unspecified() {
            std::net::Ipv4Addr::LOCALHOST.into()
        } else {
            relay_ip.into()
        },
        u16::from_be_bytes(port),
    );
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let target_ip = match target.ip() {
        std::net::IpAddr::V4(ip) => ip.octets(),
        std::net::IpAddr::V6(_) => anyhow::bail!("test target must be IPv4"),
    };
    let mut packet = vec![0, 0, 0, 1];
    packet.extend_from_slice(&target_ip);
    packet.extend_from_slice(&target.port().to_be_bytes());
    let header_len = packet.len();
    packet.extend_from_slice(payload);
    socket.send_to(&packet, relay).await?;
    let mut buf = [0u8; 65535];
    let n = socket.recv(&mut buf).await?;
    anyhow::ensure!(
        n >= header_len && buf[..header_len] == packet[..header_len],
        "SOCKS5 UDP reply header mismatch"
    );
    anyhow::ensure!(
        &buf[header_len..n] == payload,
        "SOCKS5 UDP payload mismatch"
    );
    drop(control);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shadowsocks_legacy_stream_ciphers_tcp_and_udp() -> Result<()> {
    let methods = [
        ("aes-128-cfb", "legacy-password"),
        ("aes-192-cfb", "legacy-password"),
        ("aes-256-cfb", "legacy-password"),
        ("aes-128-ctr", "legacy-password"),
        ("aes-192-ctr", "legacy-password"),
        ("aes-256-ctr", "legacy-password"),
        ("chacha20-ietf", "legacy-password"),
        ("xchacha20", "legacy-password"),
        ("none", "ignored-password"),
    ];
    for (method, password) in methods {
        let server = json!({
            "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "shadowsocks",
            "settings": {"method": method, "password": password},
            "streamSettings": {"network": "tcp"}
        });
        let password = password.to_owned();
        let client = |p: u16| {
            json!({
                "tag": "proxy", "protocol": "shadowsocks",
                "settings": {"servers": [{"address": "127.0.0.1", "port": p, "method": method, "password": password}]},
                "streamSettings": {"network": "tcp"}
            })
        };
        run_case(&format!("legacy-tcp-{method}"), server.clone(), client).await?;
        let udp_client = |p: u16| {
            json!({
                "tag": "proxy", "protocol": "shadowsocks",
                "settings": {"servers": [{"address": "127.0.0.1", "port": p, "method": method, "password": password}]}
            })
        };
        run_udp_case(&format!("legacy-udp-{method}"), server, udp_client).await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shadowsocks_aead_and_2022_udp() -> Result<()> {
    let methods = [
        ("aes-128-gcm", "ss-password-42"),
        ("aes-256-gcm", "ss-password-42"),
        ("chacha20-ietf-poly1305", "ss-password-42"),
        ("xchacha20-ietf-poly1305", "ss-password-42"),
        ("2022-blake3-aes-128-gcm", "AAECAwQFBgcICQoLDA0ODw=="),
        (
            "2022-blake3-aes-256-gcm",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
        ),
        (
            "2022-blake3-chacha20-poly1305",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
        ),
    ];
    for (method, password) in methods {
        let server = json!({
            "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "shadowsocks",
            "settings": {"method": method, "password": password}
        });
        let password = password.to_owned();
        let client = |p: u16| {
            json!({
                "tag": "proxy", "protocol": "shadowsocks",
                "settings": {"servers": [{"address": "127.0.0.1", "port": p, "method": method, "password": password}]}
            })
        };
        run_udp_case(&format!("ss-udp-{method}"), server, client).await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shadowsocks_multi_user_tcp_and_udp() -> Result<()> {
    let server_2022 = json!({
        "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "shadowsocks",
        "settings": {
            "method": "2022-blake3-aes-128-gcm",
            "password": "AAECAwQFBgcICQoLDA0ODw==",
            "clients": [
                {"password": "EBESExQVFhcYGRobHB0eHw==", "email": "u1"},
                {"password": "ICEiIyQlJicoKSorLC0uLw==", "email": "u2"}
            ]
        }
    });
    run_case("ss2022-multi-tcp", server_2022.clone(), |p| {
        json!({
            "tag": "proxy", "protocol": "shadowsocks",
            "settings": {"servers": [{"address": "127.0.0.1", "port": p,
                "method": "2022-blake3-aes-128-gcm",
                "password": "AAECAwQFBgcICQoLDA0ODw==:ICEiIyQlJicoKSorLC0uLw=="}]}
        })
    })
    .await?;
    run_udp_case("ss2022-multi-udp", server_2022, |p| {
        json!({
            "tag": "proxy", "protocol": "shadowsocks",
            "settings": {"servers": [{"address": "127.0.0.1", "port": p,
                "method": "2022-blake3-aes-128-gcm",
                "password": "AAECAwQFBgcICQoLDA0ODw==:ICEiIyQlJicoKSorLC0uLw=="}]}
        })
    })
    .await?;

    let classic_users = [
        ("aes-128-gcm", "classic-user-1"),
        ("aes-256-gcm", "classic-user-2"),
        ("chacha20-ietf-poly1305", "classic-user-3"),
        ("xchacha20-ietf-poly1305", "classic-user-4"),
    ];
    let clients: Vec<Value> = classic_users
        .iter()
        .map(|(m, p)| json!({"method": m, "password": p}))
        .collect();
    let server_classic = json!({
        "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "shadowsocks",
        "settings": {"clients": clients}
    });
    run_case("ss-classic-multi-tcp", server_classic.clone(), |p| {
        json!({
            "tag": "proxy", "protocol": "shadowsocks",
            "settings": {"servers": [{"address": "127.0.0.1", "port": p,
                "method": "xchacha20-ietf-poly1305", "password": "classic-user-4"}]}
        })
    })
    .await?;
    run_udp_case("ss-classic-multi-udp", server_classic, |p| {
        json!({
            "tag": "proxy", "protocol": "shadowsocks",
            "settings": {"servers": [{"address": "127.0.0.1", "port": p,
                "method": "chacha20-ietf-poly1305", "password": "classic-user-3"}]}
        })
    })
    .await?;
    Ok(())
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

/// Like [`socks_connect`], but the first application payload is written in the
/// very same write as the SOCKS5 CONNECT request (and before the SOCKS reply is
/// read). This is strictly stronger than `socks_connect` followed by a separate
/// `write_all`: the proxy's HTTP/TLS sniffer only looks at the first bytes of
/// the stream for a short window (200 ms) after the handshake, and the payload
/// is already buffered in the proxy by the time the reply reaches the test. A
/// test task that first has to read the reply and then schedule a second write
/// can, on a loaded runner, deliver the request after that window; a pipelined
/// request cannot.
async fn socks_connect_with_payload(
    proxy: SocketAddr,
    target: SocketAddr,
    payload: &[u8],
) -> Result<TcpStream> {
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
    req.extend_from_slice(payload);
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
    tokio::time::timeout(Duration::from_secs(20), async {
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

    client_running.shutdown().await;
    server_running.shutdown().await;
    Ok(())
}

async fn run_udp_case(
    name: &str,
    server_inbound: Value,
    client_outbound: impl FnOnce(u16) -> Value,
) -> Result<()> {
    init_logging();
    let echo_addr = udp_echo_server().await?.0;
    let server_cfg: Config = serde_json::from_value(json!({
        "log": {"loglevel": "error"},
        "inbounds": [server_inbound],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
    }))?;
    let server = Arc::new(Instance::from_config(server_cfg)?);
    let server_running = server
        .start()
        .await
        .with_context(|| format!("start UDP server for {name}"))?;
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
        .with_context(|| format!("start UDP client for {name}"))?;
    let proxy_addr = client_running.addrs[0];
    let payload: Vec<u8> = (0..137u32).map(|i| ((i * 53 + 11) % 251) as u8).collect();
    tokio::time::timeout(
        Duration::from_secs(10),
        socks_udp_echo(proxy_addr, echo_addr, &payload),
    )
    .await
    .map_err(|_| anyhow::anyhow!("{name} timed out"))?
    .with_context(|| format!("UDP case {name}"))?;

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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trojan_udp_over_tls_ws_httpupgrade_and_grpc() -> Result<()> {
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
    run_udp_case(
        "trojan-udp-tls",
        trojan_server(with_network(tls_server(&cert, &key), "tcp", json!({}))),
        |p| trojan_client(p, with_network(tls_client(), "tcp", json!({}))),
    )
    .await?;
    run_udp_case(
        "trojan-udp-ws-tls",
        trojan_server(with_network(
            tls_server(&cert, &key),
            "ws",
            json!({"wsSettings": {"path": "/tj-udp"}}),
        )),
        |p| {
            trojan_client(
                p,
                with_network(
                    tls_client(),
                    "ws",
                    json!({"wsSettings": {"path": "/tj-udp"}}),
                ),
            )
        },
    )
    .await?;
    run_udp_case(
        "trojan-udp-httpupgrade",
        trojan_server(json!({
            "network": "httpupgrade",
            "httpupgradeSettings": {"path": "/tj-up"}
        })),
        |p| {
            trojan_client(
                p,
                json!({"network": "httpupgrade", "httpupgradeSettings": {"path": "/tj-up"}}),
            )
        },
    )
    .await?;
    run_udp_case(
        "trojan-udp-grpc",
        trojan_server(json!({
            "network": "grpc",
            "grpcSettings": {"serviceName": "tj.Grpc"}
        })),
        |p| {
            trojan_client(
                p,
                json!({"network": "grpc", "grpcSettings": {"serviceName": "tj.Grpc"}}),
            )
        },
    )
    .await?;
    Ok(())
}

#[test]
fn trojan_flow_is_rejected_explicitly() -> Result<()> {
    let inbound: Config = serde_json::from_value(json!({
        "inbounds": [{
            "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "trojan",
            "settings": {"clients": [{"password": "p", "flow": "xtls-rprx-vision"}]}
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}]
    }))?;
    let err = match Instance::from_config(inbound) {
        Ok(_) => panic!("Trojan inbound flow must be rejected"),
        Err(e) => e,
    };
    assert!(
        format!("{err:#}").contains("Trojan client flow"),
        "unexpected error: {err:#}"
    );

    let outbound: Config = serde_json::from_value(json!({
        "outbounds": [{
            "tag": "proxy", "protocol": "trojan",
            "settings": {"servers": [{
                "address": "127.0.0.1", "port": 443, "password": "p",
                "flow": "xtls-rprx-vision"
            }]}
        }]
    }))?;
    let err = match Instance::from_config(outbound) {
        Ok(_) => panic!("Trojan outbound flow must be rejected"),
        Err(e) => e,
    };
    assert!(
        format!("{err:#}").contains("Trojan flow"),
        "unexpected error: {err:#}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trojan_udp_association_routes_each_packet_target() -> Result<()> {
    init_logging();
    let echo_a = udp_echo_server().await?.0;
    let echo_b = udp_echo_server().await?.0;
    let server_cfg: Config = serde_json::from_value(json!({
        "log": {"loglevel": "error"},
        "inbounds": [{
            "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "trojan",
            "settings": {"clients": [{"password": "association-password"}]}
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]
    }))?;
    let server = Arc::new(Instance::from_config(server_cfg)?);
    let running = server.start().await?;
    let mut stream = TcpStream::connect(running.addrs[0]).await?;

    let mut head = x_rust::protocol::trojan::password_hash("association-password").to_vec();
    head.extend_from_slice(b"\r\n");
    head.push(3);
    head.extend_from_slice(&socks_addr(echo_a));
    head.extend_from_slice(b"\r\n");
    stream.write_all(&head).await?;

    let payload_a = b"to-echo-a".to_vec();
    let payload_b: Vec<u8> = (0..257u32).map(|i| ((i * 29 + 5) % 251) as u8).collect();
    for (addr, payload) in [(&echo_a, &payload_a), (&echo_b, &payload_b)] {
        let mut frame = socks_addr(*addr);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(b"\r\n");
        frame.extend_from_slice(payload);
        stream.write_all(&frame).await?;
    }
    stream.flush().await?;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut seen_a = false;
    let mut seen_b = false;
    while !(seen_a && seen_b) {
        let mut atyp = [0u8; 1];
        tokio::time::timeout_at(deadline, stream.read_exact(&mut atyp))
            .await
            .context("timed out reading Trojan UDP reply address")??;
        let addr = match atyp[0] {
            1 => {
                let mut ip = [0u8; 4];
                let mut port = [0u8; 2];
                stream.read_exact(&mut ip).await?;
                stream.read_exact(&mut port).await?;
                SocketAddr::new(std::net::IpAddr::V4(ip.into()), u16::from_be_bytes(port))
            }
            other => anyhow::bail!("unexpected Trojan UDP reply address type {other}"),
        };
        let len = stream.read_u16().await? as usize;
        let mut crlf = [0u8; 2];
        stream.read_exact(&mut crlf).await?;
        anyhow::ensure!(&crlf == b"\r\n", "Trojan UDP reply is missing CRLF");
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).await?;
        if addr == echo_a && payload == payload_a {
            seen_a = true;
        } else if addr == echo_b && payload == payload_b {
            seen_b = true;
        } else {
            anyhow::bail!("unexpected Trojan UDP reply from {addr}: {payload:?}");
        }
    }
    drop(stream);
    running.shutdown().await;
    Ok(())
}

// --- P3: mux/XUDP, VMess UDP, Shadowsocks 2022 relay, SIP003 plugin ---

fn with_mux(mut outbound: Value) -> Value {
    outbound
        .as_object_mut()
        .unwrap()
        .insert("mux".into(), json!({"enabled": true, "concurrency": 8}));
    outbound
}

fn vmess_server_inbound(stream: Value) -> Value {
    json!({
        "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "vmess",
        "settings": {"clients": [{"id": UUID}]},
        "streamSettings": stream
    })
}

fn vmess_client_outbound(port: u16, security: &str, stream: Value) -> Value {
    json!({
        "tag": "proxy", "protocol": "vmess",
        "settings": {"vnext": [{"address": "127.0.0.1", "port": port,
            "users": [{"id": UUID, "security": security}]}]},
        "streamSettings": stream
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mux_cool_tcp_and_udp_over_vless_vmess_trojan() -> Result<()> {
    let cert = fixture("localhost.crt");
    let key = fixture("localhost.key");
    let tcp = json!({"network": "tcp"});

    // VLESS over mux: TCP and XUDP.
    run_case("mux-vless-tcp", vless_server(tcp.clone()), |p| {
        with_mux(vless_client(p, tcp.clone()))
    })
    .await?;
    run_udp_case("mux-vless-udp", vless_server(tcp.clone()), |p| {
        with_mux(vless_client(p, tcp.clone()))
    })
    .await?;

    // VMess over mux: TCP and XUDP.
    run_case("mux-vmess-tcp", vmess_server_inbound(tcp.clone()), |p| {
        with_mux(vmess_client_outbound(p, "aes-128-gcm", tcp.clone()))
    })
    .await?;
    run_udp_case("mux-vmess-udp", vmess_server_inbound(tcp.clone()), |p| {
        with_mux(vmess_client_outbound(p, "aes-128-gcm", tcp.clone()))
    })
    .await?;

    // Trojan over mux (TLS): TCP and XUDP.
    let trojan_server = json!({
        "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "trojan",
        "settings": {"clients": [{"password": "mux-password"}]},
        "streamSettings": with_network(tls_server(&cert, &key), "tcp", json!({}))
    });
    let trojan_client = |p: u16| {
        with_mux(json!({
            "tag": "proxy", "protocol": "trojan",
            "settings": {"servers": [{"address": "127.0.0.1", "port": p, "password": "mux-password"}]},
            "streamSettings": with_network(tls_client(), "tcp", json!({}))
        }))
    };
    run_case("mux-trojan-tcp", trojan_server.clone(), trojan_client).await?;
    run_udp_case("mux-trojan-udp", trojan_server, trojan_client).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vmess_direct_udp_and_mux_config_validation() -> Result<()> {
    let cert = fixture("localhost.crt");
    let key = fixture("localhost.key");
    run_udp_case(
        "vmess-udp-tcp",
        vmess_server_inbound(json!({"network": "tcp"})),
        |p| vmess_client_outbound(p, "aes-128-gcm", json!({"network": "tcp"})),
    )
    .await?;
    run_udp_case(
        "vmess-udp-ws-tls",
        vmess_server_inbound(with_network(
            tls_server(&cert, &key),
            "ws",
            json!({"wsSettings": {"path": "/vm"}}),
        )),
        |p| {
            vmess_client_outbound(
                p,
                "chacha20-poly1305",
                with_network(tls_client(), "ws", json!({"wsSettings": {"path": "/vm"}})),
            )
        },
    )
    .await?;

    // mux with an unsupported protocol is rejected at configuration time.
    let bad: Config = serde_json::from_value(json!({
        "outbounds": [{
            "tag": "proxy", "protocol": "shadowsocks",
            "settings": {"servers": [{"address": "127.0.0.1", "port": 8388,
                "method": "aes-128-gcm", "password": "p"}]},
            "mux": {"enabled": true}
        }]
    }))?;
    let err = match Instance::from_config(bad) {
        Ok(_) => panic!("mux must be rejected for Shadowsocks outbounds"),
        Err(e) => e,
    };
    assert!(
        format!("{err:#}").contains("mux"),
        "unexpected error: {err:#}"
    );

    let bad_udp443: Config = serde_json::from_value(json!({
        "outbounds": [{
            "tag": "proxy", "protocol": "vless",
            "settings": {"vnext": [{"address": "127.0.0.1", "port": 443,
                "users": [{"id": UUID, "encryption": "none"}]}]},
            "mux": {"enabled": true, "xudpProxyUDP443": "bogus"}
        }]
    }))?;
    assert!(Instance::from_config(bad_udp443).is_err());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shadowsocks_2022_relay_tcp_and_udp() -> Result<()> {
    init_logging();
    // Final hop: a single-user Shadowsocks 2022 server.
    let final_cfg: Config = serde_json::from_value(json!({
        "log": {"loglevel": "error"},
        "inbounds": [{
            "tag": "final", "listen": "127.0.0.1", "port": 0, "protocol": "shadowsocks",
            "settings": {"method": "2022-blake3-aes-128-gcm",
                "password": "EBESExQVFhcYGRobHB0eHw==", "network": "tcp,udp"}
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]
    }))?;
    let final_server = Arc::new(Instance::from_config(final_cfg)?);
    let final_running = final_server.start().await?;
    let final_port = final_running.addrs[0].port();

    // Relay server: client entries name the next hop.
    let relay_cfg: Config = serde_json::from_value(json!({
        "log": {"loglevel": "error"},
        "inbounds": [{
            "tag": "relay", "listen": "127.0.0.1", "port": 0, "protocol": "shadowsocks",
            "settings": {
                "method": "2022-blake3-aes-128-gcm",
                "password": "AAECAwQFBgcICQoLDA0ODw==",
                "clients": [{
                    "password": "EBESExQVFhcYGRobHB0eHw==",
                    "address": "127.0.0.1", "port": final_port, "email": "relay@example.com"
                }],
                "network": "tcp,udp"
            }
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]
    }))?;
    let relay_server = Arc::new(Instance::from_config(relay_cfg)?);
    let relay_running = relay_server.start().await?;
    let relay_port = relay_running.addrs[0].port();

    let client_outbound = |p: u16| {
        json!({
            "tag": "proxy", "protocol": "shadowsocks",
            "settings": {"servers": [{"address": "127.0.0.1", "port": p,
                "method": "2022-blake3-aes-128-gcm",
                "password": "AAECAwQFBgcICQoLDA0ODw==:EBESExQVFhcYGRobHB0eHw=="}]}
        })
    };
    let client_cfg: Config = serde_json::from_value(json!({
        "log": {"loglevel": "error"},
        "inbounds": [{"tag": "local", "listen": "127.0.0.1", "port": 0, "protocol": "socks", "settings": {}}],
        "outbounds": [client_outbound(relay_port)],
    }))?;
    let client = Arc::new(Instance::from_config(client_cfg)?);
    let client_running = client.start().await?;
    let proxy_addr = client_running.addrs[0];

    // TCP echo through relay -> final.
    let tcp_echo = echo_server().await?.0;
    let payload: Vec<u8> = (0..50_000u32).map(|i| ((i * 31 + 7) % 251) as u8).collect();
    tokio::time::timeout(Duration::from_secs(20), async {
        let stream = socks_connect(proxy_addr, tcp_echo).await?;
        let (mut reader, mut writer) = stream.into_split();
        let sent = payload.clone();
        let writer_task = tokio::spawn(async move {
            writer.write_all(&sent).await?;
            writer.shutdown().await?;
            Ok::<_, std::io::Error>(())
        });
        let mut received = vec![0u8; payload.len()];
        reader.read_exact(&mut received).await?;
        writer_task.await??;
        anyhow::ensure!(received == payload, "relay TCP payload differs");
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("relay TCP timed out")??;

    // UDP echo through relay -> final.
    let udp_echo = udp_echo_server().await?.0;
    let udp_payload: Vec<u8> = (0..137u32).map(|i| ((i * 53 + 11) % 251) as u8).collect();
    tokio::time::timeout(
        Duration::from_secs(10),
        socks_udp_echo(proxy_addr, udp_echo, &udp_payload),
    )
    .await
    .context("relay UDP timed out")??;

    client_running.shutdown().await;
    relay_running.shutdown().await;
    final_running.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sip003_plugin_forwards_shadowsocks() -> Result<()> {
    let plugin = env!("CARGO_BIN_EXE_sip003-test-plugin");
    // Both ends XOR with the same key, so the Shadowsocks payload is restored
    // and the test only passes if both plugins are in the path.
    let server = json!({
        "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "shadowsocks",
        "settings": {"method": "aes-128-gcm", "password": "plugin-password",
            "network": "tcp", "plugin": plugin, "plugin_opts": "xor=5a"}
    });
    let client = |p: u16| {
        json!({
            "tag": "proxy", "protocol": "shadowsocks",
            "settings": {"servers": [{"address": "127.0.0.1", "port": p,
                "method": "aes-128-gcm", "password": "plugin-password",
                "plugin": plugin, "pluginOpts": "xor=5a"}]}
        })
    };
    run_case("sip003-plugin-tcp", server, client).await?;

    // SIP003 only forwards TCP: a plugin inbound with UDP enabled is rejected.
    let bad: Config = serde_json::from_value(json!({
        "inbounds": [{
            "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "shadowsocks",
            "settings": {"method": "aes-128-gcm", "password": "p",
                "network": "tcp,udp", "plugin": plugin}
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}]
    }))?;
    let err = match Instance::from_config(bad) {
        Ok(_) => panic!("SIP003 inbound with UDP must be rejected"),
        Err(e) => e,
    };
    assert!(
        format!("{err:#}").contains("SIP003"),
        "unexpected error: {err:#}"
    );
    Ok(())
}

#[test]
fn vless_encryption_config_is_validated() -> Result<()> {
    let bad: Config = serde_json::from_value(json!({
        "inbounds": [{
            "tag": "in", "listen": "127.0.0.1", "port": 443, "protocol": "vless",
            "settings": {"clients": [{"id": UUID}], "decryption": "mlkem768x25519plus.random.600s.AAAA"}
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}]
    }))?;
    let err = match Instance::from_config(bad) {
        Ok(_) => panic!("unsupported VLESS encryption mode must be rejected"),
        Err(e) => e,
    };
    assert!(
        format!("{err:#}").contains("VLESS"),
        "unexpected error: {err:#}"
    );
    Ok(())
}

async fn read_http_head(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut head = Vec::new();
    loop {
        let b = stream.read_u8().await?;
        head.push(b);
        if head.ends_with(b"\r\n\r\n") {
            return Ok(head);
        }
        anyhow::ensure!(head.len() < 64 * 1024, "HTTP head too large");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http_inbound_reuses_upstream_connection() -> Result<()> {
    init_logging();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_addr = listener.local_addr()?;
    let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let accepted = connections.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            accepted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::spawn(async move {
                let body = b"keep-alive-body";
                loop {
                    let mut head = Vec::new();
                    loop {
                        let Ok(b) = socket.read_u8().await else {
                            return;
                        };
                        head.push(b);
                        if head.ends_with(b"\r\n\r\n") {
                            break;
                        }
                    }
                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                    if socket.write_all(resp.as_bytes()).await.is_err()
                        || socket.write_all(body).await.is_err()
                    {
                        return;
                    }
                }
            });
        }
    });

    let server_cfg: Config = serde_json::from_value(json!({
        "log": {"loglevel": "error"},
        "inbounds": [{"tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "http", "settings": {}}],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]
    }))?;
    let server = Arc::new(Instance::from_config(server_cfg)?);
    let running = server.start().await?;
    let proxy = running.addrs[0];

    let mut client = TcpStream::connect(proxy).await?;
    for i in 0..2 {
        let req = format!(
            "GET http://127.0.0.1:{}/path-{i} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            upstream_addr.port(),
            upstream_addr.port()
        );
        client.write_all(req.as_bytes()).await?;
        let head = read_http_head(&mut client).await?;
        let text = String::from_utf8_lossy(&head);
        anyhow::ensure!(
            text.starts_with("HTTP/1.1 200"),
            "unexpected upstream response: {text}"
        );
        let mut body = [0u8; 15];
        client.read_exact(&mut body).await?;
        anyhow::ensure!(&body == b"keep-alive-body", "unexpected body");
    }
    anyhow::ensure!(
        connections.load(std::sync::atomic::Ordering::SeqCst) == 1,
        "upstream connection was not reused ({} connections)",
        connections.load(std::sync::atomic::Ordering::SeqCst)
    );
    drop(client);
    running.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn socks5_outbound_udp_associate() -> Result<()> {
    let server = json!({
        "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "socks", "settings": {}
    });
    run_udp_case("socks5-outbound-udp", server, |p| {
        json!({
            "tag": "proxy", "protocol": "socks",
            "settings": {"servers": [{"address": "127.0.0.1", "port": p, "users": []}]}
        })
    })
    .await
}

#[test]
fn dynamic_users_vmess_trojan_and_shadowsocks() -> Result<()> {
    use x_rust::protocol::shadowsocks::{SsInbound, SsMethod};
    use x_rust::protocol::trojan::TrojanInbound;
    use x_rust::protocol::users::DynamicUser;
    use x_rust::protocol::vmess::VmessInbound;

    let vmess = VmessInbound::new([[1u8; 16]]);
    vmess.add_user(
        "in",
        &DynamicUser {
            email: "v@example.com".into(),
            secret: UUID.into(),
            flow: None,
            method: None,
        },
    )?;
    assert_eq!(vmess.user_emails("in"), vec!["v@example.com".to_string()]);
    vmess.remove_user("in", "v@example.com")?;
    assert!(vmess.user_emails("in").is_empty());

    let trojan = TrojanInbound::new(vec!["initial-password".to_string()]);
    trojan.add_user(
        "in",
        &DynamicUser {
            email: "t@example.com".into(),
            secret: "dynamic-password".into(),
            flow: None,
            method: None,
        },
    )?;
    assert_eq!(trojan.user_emails("in"), vec!["t@example.com".to_string()]);
    trojan.remove_user("in", "t@example.com")?;
    assert!(trojan.user_emails("in").is_empty());

    let classic = SsInbound::new_multi(&[(SsMethod::Aes128Gcm, "initial".to_string())])?;
    classic.add_user(
        "in",
        &DynamicUser {
            email: "s@example.com".into(),
            secret: "dynamic-aead-password".into(),
            flow: None,
            method: Some("aes-256-gcm".into()),
        },
    )?;
    assert_eq!(classic.user_emails("in"), vec!["s@example.com".to_string()]);
    classic.remove_user("in", "s@example.com")?;
    assert!(classic.user_emails("in").is_empty());
    assert!(classic
        .add_user(
            "in",
            &DynamicUser {
                email: "bad@example.com".into(),
                secret: "x".into(),
                flow: None,
                method: Some("aes-128-cfb".into()),
            },
        )
        .is_err());

    let multi_2022 = SsInbound::new_2022_multi(
        SsMethod::Ss2022Aes128Gcm,
        "AAECAwQFBgcICQoLDA0ODw==",
        &["EBESExQVFhcYGRobHB0eHw==".to_string()],
    )?;
    multi_2022.add_user(
        "in",
        &DynamicUser {
            email: "p@example.com".into(),
            secret: "ICEiIyQlJicoKSorLC0uLw==".into(),
            flow: None,
            method: Some("2022-blake3-aes-128-gcm".into()),
        },
    )?;
    assert_eq!(
        multi_2022.user_emails("in"),
        vec!["p@example.com".to_string()]
    );
    multi_2022.remove_user("in", "p@example.com")?;
    assert!(multi_2022.user_emails("in").is_empty());
    Ok(())
}

// --- H1/H2/H3/H9: address types, VLESS dynamic users, Vision accounting ---

const BOB_UUID: &str = "bbbbbbbb-cccc-dddd-eeee-ffffffffffff";

/// SOCKS5 CONNECT target exactly as the test client encodes it on the wire.
enum SocksTarget {
    /// ATYP=3: `host` is sent verbatim as a domain name.
    Domain(String, u16),
    /// ATYP=4: an IPv6 literal.
    IpV6(SocketAddr),
}

/// Opens a SOCKS5 CONNECT through `proxy` to a domain (ATYP=3) or IPv6
/// (ATYP=4) target and consumes the variable-length reply.
async fn socks5_connect_to(proxy: SocketAddr, target: &SocksTarget) -> Result<TcpStream> {
    let mut stream = TcpStream::connect(proxy)
        .await
        .context("connect local SOCKS")?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut greet = [0u8; 2];
    stream.read_exact(&mut greet).await?;
    anyhow::ensure!(greet == [5, 0], "SOCKS greeting rejected: {greet:?}");
    let mut req = vec![5, 1, 0];
    match target {
        SocksTarget::Domain(host, port) => {
            let bytes = host.as_bytes();
            anyhow::ensure!(!bytes.is_empty() && bytes.len() <= 255, "bad test domain");
            req.push(3);
            req.push(bytes.len() as u8);
            req.extend_from_slice(bytes);
            req.extend_from_slice(&port.to_be_bytes());
        }
        SocksTarget::IpV6(addr) => {
            let std::net::IpAddr::V6(ip) = addr.ip() else {
                anyhow::bail!("SocksTarget::IpV6 requires an IPv6 address");
            };
            req.push(4);
            req.extend_from_slice(&ip.octets());
            req.extend_from_slice(&addr.port().to_be_bytes());
        }
    }
    stream.write_all(&req).await?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    anyhow::ensure!(
        head[0] == 5 && head[1] == 0,
        "SOCKS CONNECT failed: {head:?}"
    );
    match head[3] {
        1 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).await?;
        }
        4 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).await?;
        }
        3 => {
            let len = stream.read_u8().await? as usize;
            let mut rest = vec![0u8; len + 2];
            stream.read_exact(&mut rest).await?;
        }
        other => anyhow::bail!("unexpected SOCKS reply address type {other}"),
    }
    Ok(stream)
}

/// Writes `payload`, half-closes, and asserts that the exact bytes come back.
async fn echo_once(mut stream: TcpStream, payload: &[u8]) -> Result<()> {
    stream.write_all(payload).await.context("write payload")?;
    stream
        .shutdown()
        .await
        .context("half-close after payload")?;
    let mut received = vec![0u8; payload.len()];
    stream
        .read_exact(&mut received)
        .await
        .context("read echoed payload")?;
    anyhow::ensure!(received == payload, "echoed payload differs");
    Ok(())
}

/// TCP echo server bound to the IPv6 loopback `[::1]:0`.
async fn ipv6_echo_server() -> Result<SocketAddr> {
    let listener = TcpListener::bind("[::1]:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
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
    Ok(addr)
}

/// Like `run_case`, but the SOCKS client asks for an explicit address type
/// (domain or IPv6) instead of an IPv4 literal.
async fn run_target_case(
    name: &str,
    server_inbound: Value,
    client_outbound: impl FnOnce(u16) -> Value,
    target: SocksTarget,
) -> Result<()> {
    init_logging();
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

    let payload: Vec<u8> = (0..8_192u32).map(|i| ((i * 17 + 3) % 251) as u8).collect();
    tokio::time::timeout(Duration::from_secs(20), async {
        let stream = socks5_connect_to(proxy_addr, &target).await?;
        echo_once(stream, &payload).await
    })
    .await
    .map_err(|_| anyhow::anyhow!("{name} timed out"))?
    .with_context(|| format!("case {name}"))?;

    client_running.shutdown().await;
    server_running.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inbound_domain_and_ipv6_targets_round_trip() -> Result<()> {
    let tcp = json!({"network": "tcp"});

    // SOCKS ATYP=3: the client sends the host as a domain name. "127.0.0.1"
    // is a valid domain string that the server's direct outbound resolves to
    // the IPv4 echo server, so the case is independent of DNS / "localhost"
    // ordering between ::1 and 127.0.0.1.
    let echo = echo_server().await?.0;
    run_target_case(
        "vless-domain-target",
        vless_server(tcp.clone()),
        |p| vless_client(p, tcp.clone()),
        SocksTarget::Domain("127.0.0.1".into(), echo.port()),
    )
    .await?;

    let echo = echo_server().await?.0;
    run_target_case(
        "vmess-domain-target",
        vmess_server_inbound(tcp.clone()),
        |p| vmess_client_outbound(p, "aes-128-gcm", tcp.clone()),
        SocksTarget::Domain("127.0.0.1".into(), echo.port()),
    )
    .await?;

    // SOCKS ATYP=4: IPv6 literal. VLESS/VMess carry IPv6 as address type 3
    // with the 16 address bytes directly following it (no length byte).
    match ipv6_echo_server().await {
        Ok(echo6) => {
            run_target_case(
                "vless-ipv6-target",
                vless_server(tcp.clone()),
                |p| vless_client(p, tcp.clone()),
                SocksTarget::IpV6(echo6),
            )
            .await?;
            run_target_case(
                "vmess-ipv6-target",
                vmess_server_inbound(tcp.clone()),
                |p| vmess_client_outbound(p, "aes-128-gcm", tcp.clone()),
                SocksTarget::IpV6(echo6),
            )
            .await?;
        }
        Err(e) => eprintln!("skipping IPv6 target cases: IPv6 loopback unavailable: {e:#}"),
    }
    Ok(())
}

/// Runs one SOCKS -> VLESS -> echo round trip through a freshly started
/// client instance (a new TCP connection to the server) and reports whether
/// the echo came back. `Ok(false)` means the attempt failed, which is the
/// expected outcome for a rejected or removed user.
async fn vless_roundtrip_succeeds(
    server_port: u16,
    uuid: &str,
    mux: bool,
    echo: SocketAddr,
    payload: &[u8],
) -> Result<bool> {
    let mut outbound = json!({
        "tag": "proxy", "protocol": "vless",
        "settings": {"vnext": [{"address": "127.0.0.1", "port": server_port,
            "users": [{"id": uuid, "encryption": "none"}]}]},
        "streamSettings": {"network": "tcp"}
    });
    if mux {
        outbound = with_mux(outbound);
    }
    let client_cfg: Config = serde_json::from_value(json!({
        "log": {"loglevel": "error"},
        "inbounds": [{"tag": "local", "listen": "127.0.0.1", "port": 0, "protocol": "socks", "settings": {}}],
        "outbounds": [outbound],
    }))?;
    let client = Arc::new(Instance::from_config(client_cfg)?);
    let client_running = client.clone().start().await?;
    let proxy = client_running.addrs[0];
    let attempt = async {
        let stream = socks_connect(proxy, echo).await?;
        echo_once(stream, payload).await
    };
    let succeeded = match tokio::time::timeout(Duration::from_secs(10), attempt).await {
        Ok(Ok(())) => true,
        Ok(Err(_)) | Err(_) => false,
    };
    client_running.shutdown().await;
    Ok(succeeded)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vless_dynamic_users_apply_to_tcp_and_mux_paths() -> Result<()> {
    use x_rust::protocol::users::DynamicUser;

    init_logging();
    let echo = echo_server().await?.0;
    let server_cfg: Config = serde_json::from_value(json!({
        "log": {"loglevel": "error"},
        "inbounds": [{
            "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "vless",
            "settings": {"clients": [{"id": UUID, "email": "alice@example.com"}], "decryption": "none"},
            "streamSettings": {"network": "tcp"}
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]
    }))?;
    let server = Arc::new(Instance::from_config(server_cfg)?);
    let running = server.clone().start().await?;
    let port = running.addrs[0].port();
    let payload: Vec<u8> = (0..4_096u32).map(|i| ((i * 7 + 1) % 251) as u8).collect();

    // Static config user, on the plain VLESS path and on the mux path.
    assert_eq!(
        server.user_emails("in"),
        vec!["alice@example.com".to_string()]
    );
    assert!(
        vless_roundtrip_succeeds(port, UUID, false, echo, &payload).await?,
        "static user must pass over TCP"
    );
    assert!(
        vless_roundtrip_succeeds(port, UUID, true, echo, &payload).await?,
        "static user must pass over mux"
    );

    // A user added at runtime is accepted by both the VLESS accept path and
    // the mux request parser (which authenticates against the same table).
    server.add_user(
        "in",
        &DynamicUser {
            email: "bob@example.com".into(),
            secret: BOB_UUID.into(),
            flow: None,
            method: None,
        },
    )?;
    assert!(server
        .user_emails("in")
        .iter()
        .any(|e| e == "bob@example.com"));
    assert!(
        vless_roundtrip_succeeds(port, BOB_UUID, false, echo, &payload).await?,
        "dynamic user must pass over TCP"
    );
    assert!(
        vless_roundtrip_succeeds(port, BOB_UUID, true, echo, &payload).await?,
        "dynamic user must pass over mux"
    );

    // Removing the user takes effect on the next connection, on both paths;
    // the remaining static user is unaffected.
    server.remove_user("in", "bob@example.com")?;
    assert!(
        !vless_roundtrip_succeeds(port, BOB_UUID, false, echo, &payload).await?,
        "removed user must be rejected over TCP"
    );
    assert!(
        !vless_roundtrip_succeeds(port, BOB_UUID, true, echo, &payload).await?,
        "removed user must be rejected over mux"
    );
    assert!(
        vless_roundtrip_succeeds(port, UUID, false, echo, &payload).await?,
        "static user must survive removal of another user"
    );

    // An empty table rejects every id, including the one from the config file.
    server.remove_user("in", "alice@example.com")?;
    assert!(server.user_emails("in").is_empty());
    assert!(
        !vless_roundtrip_succeeds(port, UUID, false, echo, &payload).await?,
        "empty user table must reject TCP"
    );
    assert!(
        !vless_roundtrip_succeeds(port, UUID, true, echo, &payload).await?,
        "empty user table must reject mux"
    );

    running.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vless_vision_connection_is_counted_in_stats() -> Result<()> {
    init_logging();
    let cert = fixture("localhost.crt");
    let key = fixture("localhost.key");
    let echo = echo_server().await?.0;
    let server_cfg: Config = serde_json::from_value(json!({
        "log": {"loglevel": "error"},
        "stats": {},
        "policy": {"levels": {"0": {"statsUserUplink": true, "statsUserDownlink": true}},
                   "system": {"statsInboundUplink": true, "statsInboundDownlink": true, "statsOutboundUplink": true, "statsOutboundDownlink": true}},
        "inbounds": [{
            "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "vless",
            "settings": {"clients": [{"id": UUID, "email": "vision@example.com",
                "flow": "xtls-rprx-vision"}], "decryption": "none"},
            "streamSettings": with_network(tls_server(&cert, &key), "tcp", json!({}))
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]
    }))?;
    let server = Arc::new(Instance::from_config(server_cfg)?);
    let running = server.clone().start().await?;
    let port = running.addrs[0].port();

    let client_cfg: Config = serde_json::from_value(json!({
        "log": {"loglevel": "error"},
        "inbounds": [{"tag": "local", "listen": "127.0.0.1", "port": 0, "protocol": "socks", "settings": {}}],
        "outbounds": [{
            "tag": "proxy", "protocol": "vless",
            "settings": {"vnext": [{"address": "127.0.0.1", "port": port,
                "users": [{"id": UUID, "encryption": "none", "flow": "xtls-rprx-vision"}]}]},
            "streamSettings": with_network(tls_client(), "tcp", json!({}))
        }]
    }))?;
    let client = Arc::new(Instance::from_config(client_cfg)?);
    let client_running = client.clone().start().await?;
    let proxy = client_running.addrs[0];

    let payload: Vec<u8> = (0..16_384u32).map(|i| ((i * 13 + 5) % 251) as u8).collect();
    tokio::time::timeout(Duration::from_secs(20), async {
        let stream = socks_connect(proxy, echo).await?;
        echo_once(stream, &payload).await
    })
    .await
    .context("vision echo timed out")??;
    // Let the relay tasks finish and report their byte counters. The echo
    // round trip is complete, but the server-side relay may still be
    // accounting the last copied bytes on a loaded runner: poll the counters
    // for a bounded time instead of sleeping a fixed amount.
    let expected = payload.len() as u64;
    let stats_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let stats = loop {
        let stats = server.stats();
        let ready = stats
            .get(&x_rust::stats::user_uplink("vision@example.com"))
            .unwrap_or(0)
            >= expected
            && stats
                .get(&x_rust::stats::user_downlink("vision@example.com"))
                .unwrap_or(0)
                >= expected
            && stats.get(&x_rust::stats::inbound_uplink("in")).unwrap_or(0) >= expected
            && stats
                .get(&x_rust::stats::outbound_downlink("direct"))
                .unwrap_or(0)
                >= expected;
        if ready || tokio::time::Instant::now() >= stats_deadline {
            break stats;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    let up = stats
        .get(&x_rust::stats::user_uplink("vision@example.com"))
        .unwrap_or(0);
    let down = stats
        .get(&x_rust::stats::user_downlink("vision@example.com"))
        .unwrap_or(0);
    assert!(up >= expected, "vision user uplink {up} < {expected}");
    assert!(down >= expected, "vision user downlink {down} < {expected}");
    assert!(
        stats.get(&x_rust::stats::inbound_uplink("in")).unwrap_or(0) >= expected,
        "vision inbound uplink counter"
    );
    assert!(
        stats
            .get(&x_rust::stats::outbound_downlink("direct"))
            .unwrap_or(0)
            >= expected,
        "vision outbound downlink counter"
    );

    client_running.shutdown().await;
    running.shutdown().await;
    Ok(())
}

// --- Fingerprint (uTLS-style) client against an RSA-certificate TLS server ---

/// SHA-256 (hex) of the DER leaf certificate behind a PEM fixture.
fn pem_cert_sha256_hex(path: &str) -> String {
    let pem = std::fs::read_to_string(path).expect("read certificate fixture");
    use rustls::pki_types::pem::PemObject;
    let der = rustls::pki_types::CertificateDer::pem_slice_iter(pem.as_bytes())
        .next()
        .expect("fixture contains a certificate")
        .expect("fixture certificate parses");
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(der.as_ref()))
}

fn fingerprint_tls_client(fingerprint: &str, allow_insecure: bool, pin: Option<&str>) -> Value {
    let mut tls = json!({"serverName": "localhost", "fingerprint": fingerprint});
    if allow_insecure {
        tls["allowInsecure"] = json!(true);
    }
    if let Some(pin) = pin {
        tls["pinnedPeerCertSha256"] = json!(pin);
    }
    json!({"security": "tls", "tlsSettings": tls})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fingerprint_client_verifies_rsa_tls_server() -> Result<()> {
    // tests/fixtures/rsa.crt is a self-signed RSA-2048 certificate (SAN
    // localhost + 127.0.0.1, see tests/fixtures/gen_rsa_cert.go). Its TLS 1.3
    // CertificateVerify uses rsa_pss_rsae_sha256 (0x0804), which the
    // fingerprint client must verify.
    let cert = fixture("rsa.crt");
    let key = fixture("rsa.key");
    let server = || vless_server(with_network(tls_server(&cert, &key), "tcp", json!({})));
    let pin = pem_cert_sha256_hex(&cert);

    // allowInsecure skips chain verification only; the handshake signature is
    // still checked.
    run_case("rsa-tls-fp-chrome-insecure", server(), |p| {
        vless_client(
            p,
            with_network(
                fingerprint_tls_client("chrome", true, None),
                "tcp",
                json!({}),
            ),
        )
    })
    .await?;
    run_case("rsa-tls-fp-firefox-insecure", server(), |p| {
        vless_client(
            p,
            with_network(
                fingerprint_tls_client("firefox", true, None),
                "tcp",
                json!({}),
            ),
        )
    })
    .await?;
    // Pinned leaf hash instead of allowInsecure: the pin and the RSA handshake
    // signature must both verify.
    run_case("rsa-tls-fp-chrome-pinned", server(), |p| {
        vless_client(
            p,
            with_network(
                fingerprint_tls_client("chrome", false, Some(&pin)),
                "tcp",
                json!({}),
            ),
        )
    })
    .await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fingerprint_client_against_xrust_tls_server() -> Result<()> {
    // The ECDSA fixture (tests/fixtures/localhost.crt) is enough to exercise the
    // fingerprint client against x-rust's own rustls TLS server, independently
    // of the RSA CertificateVerify path.
    let cert = fixture("localhost.crt");
    let key = fixture("localhost.key");
    run_case(
        "ecdsa-tls-fp-chrome-insecure",
        vless_server(with_network(tls_server(&cert, &key), "tcp", json!({}))),
        |p| {
            vless_client(
                p,
                with_network(
                    fingerprint_tls_client("chrome", true, None),
                    "tcp",
                    json!({}),
                ),
            )
        },
    )
    .await?;
    Ok(())
}

// --- H10: a slow mux sub-stream must not stall the whole mux connection ------

/// TCP target that sends data as fast as it can and never stops.
async fn firehose_server() -> Result<std::net::SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let chunk = vec![0x5au8; 32 * 1024];
                while socket.write_all(&chunk).await.is_ok() {}
            });
        }
    });
    Ok(addr)
}

/// TCP target that accepts connections and never reads from them.
async fn sink_server() -> Result<std::net::SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            held.push(socket);
        }
    });
    Ok(addr)
}

/// VLESS/TCP server + SOCKS client whose VLESS outbound runs over mux.
async fn start_mux_pair() -> Result<(x_rust::Running, x_rust::Running, SocketAddr)> {
    let tcp = json!({"network": "tcp"});
    let server_cfg: Config = serde_json::from_value(json!({
        "log": {"loglevel": "error"},
        "inbounds": [vless_server(tcp.clone())],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
    }))?;
    let server = Arc::new(Instance::from_config(server_cfg)?);
    let server_running = server.start().await?;
    let server_port = server_running.addrs[0].port();
    let client_cfg: Config = serde_json::from_value(json!({
        "log": {"loglevel": "error"},
        "inbounds": [{"tag": "local", "listen": "127.0.0.1", "port": 0, "protocol": "socks", "settings": {}}],
        "outbounds": [with_mux(vless_client(server_port, tcp.clone()))],
    }))?;
    let client = Arc::new(Instance::from_config(client_cfg)?);
    let client_running = client.start().await?;
    let proxy = client_running.addrs[0];
    Ok((server_running, client_running, proxy))
}

async fn mux_second_session_echo(proxy: SocketAddr, echo: SocketAddr) -> Result<()> {
    let payload: Vec<u8> = (0..4_096u32).map(|i| ((i * 17 + 3) % 251) as u8).collect();
    tokio::time::timeout(Duration::from_secs(6), async {
        let mut stream = socks_connect(proxy, echo).await?;
        stream.write_all(&payload).await?;
        let mut got = vec![0u8; payload.len()];
        stream.read_exact(&mut got).await?;
        anyhow::ensure!(got == payload, "echoed payload differs");
        Ok::<_, anyhow::Error>(())
    })
    .await
    .map_err(|_| anyhow::anyhow!("second mux sub-stream stalled behind a slow session"))?
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mux_slow_downlink_session_does_not_block_other_sessions() -> Result<()> {
    init_logging();
    let echo = echo_server().await?.0;
    let firehose = firehose_server().await?;
    let (server, client, proxy) = start_mux_pair().await?;

    // Session 1: the target keeps sending while this client never reads, so
    // the local socket buffer, the relay buffer and the session channel fill.
    let slow = socks_connect(proxy, firehose).await?;
    tokio::time::sleep(Duration::from_millis(1_500)).await;

    // Session 2 on the same mux connection must still echo.
    let result = mux_second_session_echo(proxy, echo).await;
    drop(slow);
    client.shutdown().await;
    server.shutdown().await;
    result
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mux_slow_uplink_session_does_not_block_other_sessions() -> Result<()> {
    init_logging();
    let echo = echo_server().await?.0;
    let sink = sink_server().await?;
    let (server, client, proxy) = start_mux_pair().await?;

    // Session 1: write as fast as possible to a target that never reads. The
    // server's per-session channel (64 frames) fills and, in the old code, the
    // server's mux demux loop blocked on it.
    let mut slow = socks_connect(proxy, sink).await?;
    let writer = tokio::spawn(async move {
        let chunk = vec![0x33u8; 64 * 1024];
        while slow.write_all(&chunk).await.is_ok() {}
    });
    tokio::time::sleep(Duration::from_millis(1_500)).await;

    // Session 2 on the same mux connection must still echo.
    let result = mux_second_session_echo(proxy, echo).await;
    writer.abort();
    client.shutdown().await;
    server.shutdown().await;
    result
}

// --- XrayR-rs style tlsSettings compatibility --------------------------------

/// Like `run_case`, but asserts that the SOCKS -> echo round trip does NOT
/// succeed (the TLS handshake is rejected by one of the two ends).
async fn run_case_expect_failure(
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
    let attempt = async {
        let mut stream = socks_connect(proxy_addr, echo_addr).await?;
        stream.write_all(b"blocked!").await?;
        let mut got = [0u8; 8];
        stream.read_exact(&mut got).await?;
        Ok::<_, anyhow::Error>(())
    };
    let succeeded = match tokio::time::timeout(Duration::from_secs(8), attempt).await {
        Ok(Ok(())) => true,
        Ok(Err(_)) | Err(_) => false,
    };
    client_running.shutdown().await;
    server_running.shutdown().await;
    anyhow::ensure!(!succeeded, "{name}: the connection unexpectedly succeeded");
    Ok(())
}

fn tls_client_with(mut extra: Value) -> Value {
    let mut tls = json!({"serverName": "localhost", "allowInsecure": true});
    if let Some(obj) = extra.as_object_mut() {
        for (k, v) in obj.iter() {
            tls[k] = v.clone();
        }
    }
    json!({"security": "tls", "tlsSettings": tls})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn xrayr_style_tls_settings_are_accepted() -> Result<()> {
    // XrayR-rs emits `rejectUnknownSni: false` and `certificates[].ocspStapling`
    // in the TLS inbound settings; the config must be accepted and echo must
    // still work (previously these were rejected as unknown fields).
    let cert = fixture("localhost.crt");
    let key = fixture("localhost.key");
    let server_tls = json!({
        "security": "tls",
        "tlsSettings": {
            "rejectUnknownSni": false,
            "certificates": [{"certificateFile": cert, "keyFile": key, "ocspStapling": 3600}]
        }
    });
    run_case(
        "xrayr-style-tls",
        vless_server(with_network(server_tls, "tcp", json!({}))),
        |p| vless_client(p, with_network(tls_client(), "tcp", json!({}))),
    )
    .await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reject_unknown_sni_enforced() -> Result<()> {
    let cert = fixture("localhost.crt");
    let key = fixture("localhost.key");
    let server = || {
        vless_server(with_network(
            json!({
                "security": "tls",
                "tlsSettings": {
                    "rejectUnknownSni": true,
                    "certificates": [{"certificateFile": cert, "keyFile": key}]
                }
            }),
            "tcp",
            json!({}),
        ))
    };
    // SNI not in the certificate's DNS SANs -> handshake rejected.
    run_case_expect_failure("reject-unknown-sni-wrong", server(), |p| {
        vless_client(
            p,
            with_network(
                tls_client_with(json!({"serverName": "wrong.example"})),
                "tcp",
                json!({}),
            ),
        )
    })
    .await?;
    // Matching SNI -> normal echo.
    run_case("reject-unknown-sni-ok", server(), |p| {
        vless_client(p, with_network(tls_client(), "tcp", json!({})))
    })
    .await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_version_bounds_are_enforced() -> Result<()> {
    let cert = fixture("localhost.crt");
    let key = fixture("localhost.key");
    let server = |extra: Value| {
        let mut tls = json!({"certificates": [{"certificateFile": cert, "keyFile": key}]});
        if let Some(obj) = extra.as_object() {
            for (k, v) in obj.iter() {
                tls[k] = v.clone();
            }
        }
        vless_server(with_network(
            json!({"security": "tls", "tlsSettings": tls}),
            "tcp",
            json!({}),
        ))
    };
    // Server requires TLS 1.3, client caps at 1.2 -> no common version.
    run_case_expect_failure(
        "tls-version-server13-client12",
        server(json!({"minVersion": "1.3"})),
        |p| {
            vless_client(
                p,
                with_network(
                    tls_client_with(json!({"maxVersion": "1.2"})),
                    "tcp",
                    json!({}),
                ),
            )
        },
    )
    .await?;
    // Server caps at 1.2, client requires 1.3 -> no common version.
    run_case_expect_failure(
        "tls-version-server12-client13",
        server(json!({"maxVersion": "1.2"})),
        |p| {
            vless_client(
                p,
                with_network(
                    tls_client_with(json!({"minVersion": "1.3"})),
                    "tcp",
                    json!({}),
                ),
            )
        },
    )
    .await?;
    // Both ends allow 1.2-1.3 -> echo works.
    run_case(
        "tls-version-ok",
        server(json!({"minVersion": "1.2", "maxVersion": "1.3"})),
        |p| {
            vless_client(
                p,
                with_network(
                    tls_client_with(json!({"minVersion": "1.2", "maxVersion": "1.3"})),
                    "tcp",
                    json!({}),
                ),
            )
        },
    )
    .await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inline_certificate_and_key_pem_are_accepted() -> Result<()> {
    let cert_pem = std::fs::read_to_string(fixture("localhost.crt"))?;
    let key_pem = std::fs::read_to_string(fixture("localhost.key"))?;
    let server_tls = json!({
        "security": "tls",
        "tlsSettings": {
            "certificates": [{"certificate": [cert_pem], "key": [key_pem]}]
        }
    });
    run_case(
        "inline-cert-pem",
        vless_server(with_network(server_tls, "tcp", json!({}))),
        |p| vless_client(p, with_network(tls_client(), "tcp", json!({}))),
    )
    .await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cipher_suites_known_names_work_and_unknown_is_rejected() -> Result<()> {
    let cert = fixture("localhost.crt");
    let key = fixture("localhost.key");
    let server = |cipher: &str| {
        vless_server(with_network(
            json!({
                "security": "tls",
                "tlsSettings": {
                    "cipherSuites": cipher,
                    "certificates": [{"certificateFile": cert, "keyFile": key}]
                }
            }),
            "tcp",
            json!({}),
        ))
    };
    // Known TLS 1.3 names: echo works.
    run_case(
        "cipher-suites-tls13",
        server("TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256"),
        |p| vless_client(p, with_network(tls_client(), "tcp", json!({}))),
    )
    .await?;
    // Unknown name: rejected when the configuration is loaded.
    let bad: Config = serde_json::from_value(json!({
        "log": {"loglevel": "error"},
        "inbounds": [server("TLS_BOGUS")],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
    }))?;
    let err = match Instance::from_config(bad) {
        Ok(_) => panic!("unknown cipherSuites name must be rejected"),
        Err(e) => e,
    };
    let text = format!("{err:#}").to_lowercase();
    assert!(
        text.contains("cipher") || text.contains("tls_bogus"),
        "unexpected error: {err:#}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sniffing_routes_http_host_instead_of_ip_target() -> Result<()> {
    init_logging();
    // Echo server listens on 127.0.0.1; the client asks SOCKS for the IP, but
    // sends an HTTP request whose Host is "localhost". With sniffing +
    // destOverride the kernel resolves the sniffed domain; force UseIPv4 so
    // hosts resolving localhost to ::1 first still reach this echo server.
    let (echo_addr, echo_task) = echo_server().await?;

    let server_cfg: Config = serde_json::from_value(json!({
        "log": {"loglevel": "error"},
        "inbounds": [{
            "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "socks",
            "settings": {},
            "sniffing": {"enabled": true, "destOverride": ["http"]}
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"}}],
    }))?;
    let server = Arc::new(Instance::from_config(server_cfg)?);
    let running = server.start().await?;
    let proxy = running.addrs[0];

    // HTTP request with Host: localhost:<echo port>; the sniffed domain must
    // replace the numeric target for dialing. The request is pipelined with
    // the SOCKS5 CONNECT request (asking for the loopback IP as target) so it
    // is already buffered when the proxy's sniffer starts reading; a separate
    // write after the reply could, on a loaded runner, arrive after the
    // 200 ms sniff window and be relayed to the IP target instead.
    let host = format!("localhost:{}", echo_addr.port());
    let http = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    let mut stream = socks_connect_with_payload(proxy, echo_addr, http.as_bytes()).await?;
    let mut buf = vec![0u8; 1024];
    let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .context("sniffed HTTP request timed out")??;
    anyhow::ensure!(n > 0, "echo returned EOF");
    // The echo server repeats the HTTP request verbatim.
    let text = String::from_utf8_lossy(&buf[..n]);
    anyhow::ensure!(text.contains("Host: localhost"), "unexpected echo: {text}");

    running.shutdown().await;
    echo_task.abort();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vless_fallback_relays_non_vless_bytes_and_keeps_proxy_working() -> Result<()> {
    init_logging();
    let (fallback_addr, fallback_task) = echo_server().await?;
    let fallback_port = fallback_addr.port();

    let server_cfg: Config = serde_json::from_value(json!({
        "log": {"loglevel": "error"},
        "inbounds": [{
            "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "vless",
            "settings": {
                "clients": [{"id": UUID}], "decryption": "none",
                "fallbacks": [{"dest": fallback_port, "name": "", "alpn": "", "path": ""}]
            },
            "streamSettings": {"network": "tcp", "security": "none"}
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
    }))?;
    let server = Arc::new(Instance::from_config(server_cfg)?);
    let running = server.start().await?;
    let port = running.addrs[0].port();

    // Non-VLESS bytes (an HTTP request) must be relayed to the fallback dest.
    let mut raw = TcpStream::connect(("127.0.0.1", port)).await?;
    let request = b"GET /hello HTTP/1.1\r\nHost: example.com\r\n\r\n";
    raw.write_all(request).await?;
    let mut buf = vec![0u8; request.len()];
    tokio::time::timeout(Duration::from_secs(5), raw.read_exact(&mut buf))
        .await
        .context("fallback echo timed out")??;
    anyhow::ensure!(&buf[..] == request, "fallback echo mismatch");
    drop(raw);

    // A valid VLESS client still works on the same inbound.
    let client_cfg: Config = serde_json::from_value(json!({
        "log": {"loglevel": "error"},
        "inbounds": [{"tag": "local", "listen": "127.0.0.1", "port": 0, "protocol": "socks", "settings": {}}],
        "outbounds": [{"tag": "proxy", "protocol": "vless",
            "settings": {"vnext": [{"address": "127.0.0.1", "port": port,
                "users": [{"id": UUID, "encryption": "none"}]}]}}],
    }))?;
    let client = Arc::new(Instance::from_config(client_cfg)?);
    let client_running = client.start().await?;
    let (echo_addr, echo_task) = echo_server().await?;
    let stream = socks_connect(client_running.addrs[0], echo_addr).await?;
    let (mut reader, mut writer) = stream.into_split();
    let payload = b"hello-vless-through-fallback-inbound";
    writer.write_all(payload).await?;
    let mut got = vec![0u8; payload.len()];
    reader.read_exact(&mut got).await?;
    anyhow::ensure!(got == payload, "VLESS echo mismatch");

    client_running.shutdown().await;
    running.shutdown().await;
    fallback_task.abort();
    echo_task.abort();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vless_fallback_xver1_sends_proxy_header() -> Result<()> {
    init_logging();
    // Fallback destination: read the full PROXY v1 header and the original
    // request bytes, then echo both back with explicit lengths.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let fallback_port = listener.local_addr()?.port();
    let (accepted_tx, accepted_rx) = oneshot::channel::<()>();
    let fallback_task = tokio::spawn(async move {
        let Ok((mut s, _peer)) = listener.accept().await else {
            let _ = accepted_tx.send(());
            return;
        };
        let _ = accepted_tx.send(());
        let mut line = Vec::new();
        let mut b = [0u8; 1];
        loop {
            match s.read(&mut b).await {
                Ok(1) => {
                    line.push(b[0]);
                    if line.ends_with(b"\r\n") {
                        break;
                    }
                }
                _ => return,
            }
        }
        let original = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n";
        let mut payload = vec![0u8; original.len()];
        if s.read_exact(&mut payload).await.is_err() {
            return;
        }
        let mut response = Vec::with_capacity(2 + line.len() + 2 + payload.len());
        response.extend_from_slice(&(line.len() as u16).to_be_bytes());
        response.extend_from_slice(&line);
        response.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        response.extend_from_slice(&payload);
        let _ = s.write_all(&response).await;
    });

    let cfg: Config = serde_json::from_value(json!({
        "log": {"loglevel": "error"},
        "inbounds": [{
            "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "vless",
            "settings": {
                "clients": [{"id": UUID}], "decryption": "none",
                "fallbacks": [{"dest": fallback_port, "name": "", "alpn": "", "path": "", "xver": 1}]
            },
            "streamSettings": {"network": "tcp", "security": "none"}
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
    }))?;
    let instance = Arc::new(Instance::from_config(cfg)?);
    let running = instance.start().await?;
    let port = running.addrs[0].port();

    let mut client = TcpStream::connect(("127.0.0.1", port)).await?;
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .await?;
    tokio::time::timeout(Duration::from_secs(5), accepted_rx)
        .await
        .context("fallback listener did not accept connection")??;
    let mut response = Vec::new();
    while response.len() < 2 {
        let n = tokio::time::timeout(Duration::from_secs(5), client.read_buf(&mut response))
            .await
            .context("PROXY echo timed out")??;
        anyhow::ensure!(n > 0, "PROXY echo closed early");
    }
    let header_len = u16::from_be_bytes([response[0], response[1]]) as usize;
    while response.len() < 2 + header_len + 2 {
        let n = tokio::time::timeout(Duration::from_secs(5), client.read_buf(&mut response))
            .await
            .context("payload length timed out")??;
        anyhow::ensure!(n > 0, "payload length closed early");
    }
    let payload_len =
        u16::from_be_bytes([response[2 + header_len], response[3 + header_len]]) as usize;
    let total = 2 + header_len + 2 + payload_len;
    while response.len() < total {
        let n = tokio::time::timeout(Duration::from_secs(5), client.read_buf(&mut response))
            .await
            .context("payload echo timed out")??;
        anyhow::ensure!(n > 0, "payload echo closed early");
    }
    let header = &response[2..2 + header_len];
    let echoed_payload = &response[4 + header_len..total];
    let text = String::from_utf8_lossy(header);
    let parts: Vec<&str> = text.trim_end().split(' ').collect();
    anyhow::ensure!(
        parts.len() == 6 && parts[0] == "PROXY" && parts[1] == "TCP4",
        "unexpected PROXY header: {text:?}"
    );
    anyhow::ensure!(parts[2] == "127.0.0.1" && parts[3] == "127.0.0.1");
    anyhow::ensure!(parts[4].parse::<u16>().is_ok());
    anyhow::ensure!(
        parts[5] == port.to_string(),
        "unexpected local port: {text:?}"
    );
    anyhow::ensure!(
        echoed_payload == b"GET / HTTP/1.1\r\nHost: x\r\n\r\n",
        "original request was not replayed intact: {:?}",
        String::from_utf8_lossy(echoed_payload)
    );

    running.shutdown().await;
    fallback_task.abort();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vless_fallback_matches_tls_sni() -> Result<()> {
    init_logging();
    let (fallback_addr, fallback_task) = echo_server().await?;
    let fallback_port = fallback_addr.port();
    let cfg: Config = serde_json::from_value(json!({
        "log": {"loglevel": "error"},
        "inbounds": [{
            "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "vless",
            "settings": {
                "clients": [{"id": UUID}], "decryption": "none",
                "fallbacks": [{"dest": fallback_port, "name": "fallback.test", "alpn": "", "path": ""}]
            },
            "streamSettings": {
                "network": "tcp", "security": "tls",
                "tlsSettings": {"certificates": [
                    {"certificateFile": fixture("localhost.crt"), "keyFile": fixture("localhost.key")}
                ]}
            }
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
    }))?;
    let instance = Arc::new(Instance::from_config(cfg)?);
    let running = instance.start().await?;
    let port = running.addrs[0].port();

    let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
    let tls_settings = x_rust::config::TlsSettings {
        allow_insecure: true,
        ..Default::default()
    };
    let mut stream = x_rust::transport::tls::connect(
        x_rust::stream::boxed(tcp),
        "fallback.test",
        &tls_settings,
        &[],
    )
    .await?;
    let request = b"GET /sni HTTP/1.1\r\nHost: fallback.test\r\n\r\n";
    stream.write_all(request).await?;
    let mut buf = vec![0u8; request.len()];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut buf))
        .await
        .context("SNI fallback echo timed out")??;
    anyhow::ensure!(&buf[..] == request, "SNI fallback echo mismatch");

    running.shutdown().await;
    fallback_task.abort();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn freedom_domain_strategy_use_ipv4_connects_to_v4_echo() -> Result<()> {
    init_logging();
    let echo_addr = echo_server().await?.0;
    let cfg: Config = serde_json::from_value(json!({
        "log": {"loglevel": "error"},
        "inbounds": [{"tag": "local", "listen": "127.0.0.1", "port": 0, "protocol": "socks", "settings": {}}],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"}}],
    }))?;
    let instance = Arc::new(Instance::from_config(cfg)?);
    let running = instance.start().await?;
    let proxy = running.addrs[0];

    // The SOCKS target is the domain "localhost"; with UseIPv4 the freedom
    // outbound only dials IPv4 addresses, reaching the 127.0.0.1 echo server.
    let stream = socks5_connect_to(
        proxy,
        &SocksTarget::Domain("localhost".into(), echo_addr.port()),
    )
    .await?;
    let (mut reader, mut writer) = stream.into_split();
    let payload = b"freedom-use-ipv4-domain-strategy";
    writer.write_all(payload).await?;
    let mut got = vec![0u8; payload.len()];
    reader.read_exact(&mut got).await?;
    anyhow::ensure!(got == payload, "freedom echo mismatch");

    // Unknown strategy values fail at configuration time.
    let bad: Result<Config, _> = serde_json::from_value(json!({
        "inbounds": [{"tag": "local", "listen": "127.0.0.1", "port": 0, "protocol": "socks", "settings": {}}],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "Bogus"}}],
    }));
    let err = match bad {
        Ok(c) => match Instance::from_config(c) {
            Ok(_) => anyhow::bail!("Bogus domainStrategy must be rejected"),
            Err(e) => e,
        },
        Err(e) => anyhow::anyhow!(e),
    };
    let text = format!("{err:#}");
    anyhow::ensure!(
        text.contains("domainStrategy") || text.contains("Bogus"),
        "{text}"
    );

    running.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trojan_fallback_relays_non_trojan_bytes_and_keeps_proxy_working() -> Result<()> {
    init_logging();
    let (valid_echo_addr, valid_echo_task) = echo_server().await?;
    let (fallback_addr, fallback_task) = echo_server().await?;
    let fallback_port = fallback_addr.port();
    let cert = fixture("localhost.crt");
    let key = fixture("localhost.key");
    let server_stream = || with_network(tls_server(&cert, &key), "tcp", json!({}));
    let inbound = || {
        json!({
            "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "trojan",
            "settings": {
                "clients": [{"password": "pw"}],
                "fallbacks": [{"dest": fallback_port, "name": "", "alpn": "", "path": ""}]
            },
            "streamSettings": server_stream()
        })
    };

    // A valid Trojan client still works on the fallback-configured inbound.
    let valid_inbound = json!({
        "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "trojan",
        "settings": {
            "clients": [{"password": "pw"}],
            "fallbacks": [{"dest": valid_echo_addr.port(), "name": "", "alpn": "", "path": ""}]
        },
        "streamSettings": server_stream()
    });
    run_case("trojan-fallback-valid", valid_inbound, |p| {
        json!({
            "tag": "proxy", "protocol": "trojan",
            "settings": {"servers": [{"address": "127.0.0.1", "port": p, "password": "pw"}]},
            "streamSettings": with_network(tls_client(), "tcp", json!({}))
        })
    })
    .await?;
    valid_echo_task.abort();

    // Non-Trojan bytes over TLS are relayed to the fallback destination.
    let cfg: Config = serde_json::from_value(json!({
        "log": {"loglevel": "error"},
        "inbounds": [inbound()],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
    }))?;
    let instance = Arc::new(Instance::from_config(cfg)?);
    let running = instance.start().await?;
    let port = running.addrs[0].port();

    let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
    let tls_settings = x_rust::config::TlsSettings {
        allow_insecure: true,
        ..Default::default()
    };
    let mut stream = x_rust::transport::tls::connect(
        x_rust::stream::boxed(tcp),
        "localhost",
        &tls_settings,
        &[],
    )
    .await?;
    let request = b"GET /fallback HTTP/1.1\r\nHost: localhost\r\n\r\n";
    stream.write_all(request).await?;
    let mut buf = vec![0u8; request.len()];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut buf))
        .await
        .context("Trojan fallback echo timed out")??;
    anyhow::ensure!(&buf[..] == request, "Trojan fallback echo mismatch");

    running.shutdown().await;
    fallback_task.abort();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn freedom_send_through_binds_source_ip_and_validates() -> Result<()> {
    init_logging();
    let echo_addr = echo_server().await?.0;
    let cfg: Config = serde_json::from_value(json!({
        "log": {"loglevel": "error"},
        "inbounds": [{"tag": "local", "listen": "127.0.0.1", "port": 0, "protocol": "socks", "settings": {}}],
        "outbounds": [{"tag": "direct", "protocol": "freedom",
            "sendThrough": "127.0.0.1", "settings": {}}],
    }))?;
    let instance = Arc::new(Instance::from_config(cfg)?);
    let running = instance.start().await?;
    let stream = socks_connect(running.addrs[0], echo_addr).await?;
    let (mut reader, mut writer) = stream.into_split();
    let payload = b"freedom-send-through";
    writer.write_all(payload).await?;
    let mut got = vec![0u8; payload.len()];
    reader.read_exact(&mut got).await?;
    anyhow::ensure!(got == payload, "sendThrough echo mismatch");
    running.shutdown().await;

    let make = |outbound: Value| -> Config {
        serde_json::from_value(json!({
            "inbounds": [{"tag": "local", "listen": "127.0.0.1", "port": 0, "protocol": "socks", "settings": {}}],
            "outbounds": [outbound],
        }))
        .unwrap()
    };
    // Unspecified addresses mean "do not bind".
    Instance::from_config(make(json!({
        "protocol": "freedom", "sendThrough": "0.0.0.0", "settings": {}
    })))
    .context("sendThrough 0.0.0.0 must load")
    .unwrap();
    let err = match Instance::from_config(make(json!({
        "protocol": "freedom", "sendThrough": "not-an-ip", "settings": {}
    }))) {
        Ok(_) => panic!("invalid sendThrough must be rejected"),
        Err(e) => e,
    };
    anyhow::ensure!(format!("{err:#}").contains("sendThrough"), "{err:#}");
    let err = match Instance::from_config(make(json!({
        "protocol": "blackhole", "sendThrough": "127.0.0.1", "settings": {}
    }))) {
        Ok(_) => panic!("sendThrough on non-freedom must be rejected"),
        Err(e) => e,
    };
    anyhow::ensure!(format!("{err:#}").contains("sendThrough"), "{err:#}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn routing_rule_user_matches_authenticated_email() -> Result<()> {
    init_logging();
    let (echo, echo_task) = echo_server().await?;
    const UA: &str = "aaaaaaaa-1111-2222-3333-444444444444";
    const UB: &str = "bbbbbbbb-1111-2222-3333-444444444444";

    let server_cfg: Config = serde_json::from_value(json!({
        "log": {"loglevel": "error"},
        "inbounds": [{
            "tag": "srv", "listen": "127.0.0.1", "port": 0, "protocol": "vless",
            "settings": {
                "clients": [
                    {"id": UA, "email": "a@example.com"},
                    {"id": UB, "email": "b@example.com"}
                ],
                "decryption": "none"
            },
            "streamSettings": {"network": "tcp", "security": "none"}
        }],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "block", "protocol": "blackhole"}
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [{"user": ["a@example.com"], "outboundTag": "block"}]
        }
    }))?;
    let server = Arc::new(Instance::from_config(server_cfg)?);
    let server_running = server.start().await?;
    let port = server_running.addrs[0].port();

    async fn start_client(id: &str, port: u16) -> Result<(Arc<Instance>, x_rust::core::Running)> {
        let cfg: Config = serde_json::from_value(json!({
            "log": {"loglevel": "error"},
            "inbounds": [{"tag": "local", "listen": "127.0.0.1", "port": 0, "protocol": "socks", "settings": {}}],
            "outbounds": [{"tag": "proxy", "protocol": "vless",
                "settings": {"vnext": [{"address": "127.0.0.1", "port": port,
                    "users": [{"id": id, "encryption": "none"}]}]}}]
        }))?;
        let inst = Arc::new(Instance::from_config(cfg)?);
        let running = inst.clone().start().await?;
        Ok((inst, running))
    }

    // Baseline first: user B is not matched by the user rule and reaches echo.
    let (_b, running_b) = start_client(UB, port).await?;
    let stream = socks_connect(running_b.addrs[0], echo).await?;
    let (mut reader, mut writer) = stream.into_split();
    let payload = b"user-b-echo";
    writer.write_all(payload).await?;
    let mut got = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(5), reader.read_exact(&mut got))
        .await
        .context("user B echo timed out")??;
    anyhow::ensure!(got == payload, "user B echo mismatch");
    running_b.shutdown().await;

    // User A is routed to blackhole by the `user` rule. The local SOCKS
    // connection can be accepted before the upstream is dialled, so a
    // successful SOCKS handshake is not a false positive; the tunnel must
    // close without echoing any bytes back.
    let (_a, running_a) = start_client(UA, port).await?;
    let attempt = async {
        let stream = socks_connect(running_a.addrs[0], echo).await?;
        let (mut reader, mut writer) = stream.into_split();
        writer.write_all(b"blocked").await?;
        let mut buf = [0u8; 7];
        reader.read_exact(&mut buf).await?;
        Ok::<_, anyhow::Error>(buf)
    };
    let blocked = match tokio::time::timeout(Duration::from_secs(5), attempt).await {
        Ok(Ok(buf)) => {
            anyhow::ensure!(buf != *b"blocked", "blackhole echoed user A payload");
            false
        }
        Ok(Err(_)) | Err(_) => true,
    };
    anyhow::ensure!(blocked, "user A must be routed to blackhole");
    running_a.shutdown().await;

    server_running.shutdown().await;
    echo_task.abort();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn routing_rule_attrs_matches_sniffed_http_method() -> Result<()> {
    init_logging();
    let echo = echo_server().await?.0;
    let server_cfg: Config = serde_json::from_value(json!({
        "log": {"loglevel": "error"},
        "inbounds": [{
            "tag": "srv", "listen": "127.0.0.1", "port": 0, "protocol": "vless",
            "settings": {"clients": [{"id": UUID}], "decryption": "none"},
            "streamSettings": {"network": "tcp", "security": "none"},
            "sniffing": {"enabled": true, "destOverride": []}
        }],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "block", "protocol": "blackhole"}
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [{"attrs": {":method": "POST"}, "outboundTag": "block"}]
        }
    }))?;
    let server = Arc::new(Instance::from_config(server_cfg)?);
    let server_running = server.start().await?;
    let port = server_running.addrs[0].port();

    let client_cfg: Config = serde_json::from_value(json!({
        "log": {"loglevel": "error"},
        "inbounds": [{"tag": "local", "listen": "127.0.0.1", "port": 0, "protocol": "socks", "settings": {}}],
        "outbounds": [{"tag": "proxy", "protocol": "vless",
            "settings": {"vnext": [{"address": "127.0.0.1", "port": port,
                "users": [{"id": UUID, "encryption": "none"}]}]}}]
    }))?;
    let client = Arc::new(Instance::from_config(client_cfg)?);
    let client_running = client.start().await?;
    let proxy = client_running.addrs[0];

    // A POST request is routed to blackhole by the sniffed `:method` attribute.
    // The request is pipelined with the SOCKS5 CONNECT request: the payload is
    // already buffered in the client's local SOCKS socket before the SOCKS
    // reply is read, so the proxy's sniffer sees it within its 200 ms window
    // regardless of how the test task is scheduled afterwards. A connection
    // that echoed the POST instead of closing means the sniff window was
    // missed; the probe is retried a couple of times before failing.
    let post = b"POST /submit HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n";
    let mut blocked = false;
    for attempt in 1..=3 {
        let stream = socks_connect_with_payload(proxy, echo, post).await?;
        let (mut reader, _writer) = stream.into_split();
        let mut buf = [0u8; 128];
        match tokio::time::timeout(Duration::from_secs(3), reader.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) => {
                blocked = true;
                break;
            }
            Ok(Ok(n)) => {
                // The POST was echoed back instead of being routed to the
                // blackhole outbound: the sniffer did not see `:method` in
                // time. Retry on a fresh connection.
                anyhow::ensure!(
                    attempt < 3,
                    "POST request must be blocked by the attrs rule, but it was echoed \
                     (last seen: {:?})",
                    String::from_utf8_lossy(&buf[..n])
                );
            }
            Err(_) => {
                anyhow::bail!(
                    "POST request neither reached the echo server nor was closed by the proxy \
                     within 3 s (attempt {attempt})"
                );
            }
        }
    }
    anyhow::ensure!(blocked, "POST request must be blocked by the attrs rule");

    // A GET request is not matched and reaches the echo server.
    let get = b"GET /read HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let stream = socks_connect_with_payload(proxy, echo, get).await?;
    let (mut reader, _writer) = stream.into_split();
    let mut got = vec![0u8; get.len()];
    tokio::time::timeout(Duration::from_secs(5), reader.read_exact(&mut got))
        .await
        .context("GET echo timed out")??;
    anyhow::ensure!(got == get, "GET echo mismatch");

    client_running.shutdown().await;
    server_running.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sniffing_domains_excluded_keeps_original_route_target() -> Result<()> {
    init_logging();
    let echo = echo_server().await?.0;
    let server_cfg: Config = serde_json::from_value(json!({
        "log": {"loglevel": "error"},
        "inbounds": [{
            "tag": "srv", "listen": "127.0.0.1", "port": 0, "protocol": "vless",
            "settings": {"clients": [{"id": UUID}], "decryption": "none"},
            "streamSettings": {"network": "tcp", "security": "none"},
            "sniffing": {
                "enabled": true,
                "destOverride": ["http"],
                "routeOnly": true,
                "domainsExcluded": ["domain:localhost"]
            }
        }],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "block", "protocol": "blackhole"}
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [{
                "domain": ["full:localhost", "full:blocked.invalid"],
                "outboundTag": "block"
            }]
        }
    }))?;
    let server = Arc::new(Instance::from_config(server_cfg)?);
    let server_running = server.start().await?;
    let port = server_running.addrs[0].port();

    let client_cfg: Config = serde_json::from_value(json!({
        "log": {"loglevel": "error"},
        "inbounds": [{"tag": "local", "listen": "127.0.0.1", "port": 0, "protocol": "socks", "settings": {}}],
        "outbounds": [{"tag": "proxy", "protocol": "vless",
            "settings": {"vnext": [{"address": "127.0.0.1", "port": port,
                "users": [{"id": UUID, "encryption": "none"}]}]}}]
    }))?;
    let client = Arc::new(Instance::from_config(client_cfg)?);
    let client_running = client.start().await?;

    // The sniffed Host is `localhost`, which is in domainsExcluded, so the
    // route target stays the original IP and the `full:localhost` blackhole
    // rule must not fire. The HTTP request is pipelined with the SOCKS5
    // CONNECT request so it is buffered before the proxy starts sniffing; a
    // plain echoed response only proves that the route target stayed the IP,
    // which is also what happens when the sniff window is missed, so the
    // positive control below (a non-excluded Host that IS routed by its
    // sniffed domain) is what makes the exclusion assertion meaningful.
    let request = format!(
        "GET /excluded HTTP/1.1\r\nHost: localhost:{}\r\n\r\n",
        echo.port()
    );
    let stream =
        socks_connect_with_payload(client_running.addrs[0], echo, request.as_bytes()).await?;
    let (mut reader, _writer) = stream.into_split();
    let mut got = vec![0u8; request.len()];
    tokio::time::timeout(Duration::from_secs(5), reader.read_exact(&mut got))
        .await
        .context("excluded-sniff echo timed out")??;
    anyhow::ensure!(
        got == request.as_bytes(),
        "excluded-sniff echo mismatch: {:?}",
        String::from_utf8_lossy(&got)
    );

    // Positive control: a Host that is NOT excluded is sniffed and routed by
    // its sniffed domain, so the `blocked.invalid` blackhole rule fires and
    // the request never reaches the echo server. This fails if the sniffer
    // misses the request, which is what would make the excluded case pass
    // vacuously. Like the POST probe above, it is pipelined and retried a
    // couple of times on a fresh connection if the proxy echoed it.
    let blocked_request = format!(
        "GET /blocked HTTP/1.1\r\nHost: blocked.invalid:{}\r\n\r\n",
        echo.port()
    );
    let mut routed_to_blackhole = false;
    for attempt in 1..=3 {
        let stream =
            socks_connect_with_payload(client_running.addrs[0], echo, blocked_request.as_bytes())
                .await?;
        let (mut reader, _writer) = stream.into_split();
        let mut buf = [0u8; 128];
        match tokio::time::timeout(Duration::from_secs(3), reader.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) => {
                routed_to_blackhole = true;
                break;
            }
            Ok(Ok(n)) => {
                // Echoed instead of blocked: the sniffer missed the request on
                // this connection. Retry on a fresh one.
                anyhow::ensure!(
                    attempt < 3,
                    "a non-excluded sniffed Host must be routed to the blackhole outbound, but \
                     it was echoed (last seen: {:?})",
                    String::from_utf8_lossy(&buf[..n])
                );
            }
            Err(_) => anyhow::bail!(
                "the non-excluded Host neither reached the echo server nor was closed by the \
                 proxy within 3 s (attempt {attempt})"
            ),
        }
    }
    anyhow::ensure!(
        routed_to_blackhole,
        "a non-excluded sniffed Host must be routed to the blackhole outbound"
    );

    client_running.shutdown().await;
    server_running.shutdown().await;
    Ok(())
}
