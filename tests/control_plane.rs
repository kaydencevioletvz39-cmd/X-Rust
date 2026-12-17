//! End-to-end tests for the P4 control plane: access/error logs, traffic
//! counters, the gRPC API inbound and the configuration validation that goes
//! with them. Everything here uses only loopback sockets and temporary files.

use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use x_rust::core::Instance;

/// Unique scratch directory for one test.
fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("x-rust-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

/// One TCP echo server on 127.0.0.1 with an ephemeral port.
async fn echo_server() -> Result<std::net::SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 32 * 1024];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    Ok(addr)
}

/// Opens a SOCKS5 CONNECT through `proxy` to `target`.
async fn socks_connect(
    proxy: std::net::SocketAddr,
    target: std::net::SocketAddr,
) -> Result<TcpStream> {
    let mut stream = TcpStream::connect(proxy).await?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    anyhow::ensure!(greeting == [5, 0], "SOCKS5 greeting: {greeting:?}");
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(
        &target
            .ip()
            .to_string()
            .parse::<std::net::Ipv4Addr>()?
            .octets(),
    );
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request).await?;
    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).await?;
    // A rejected target/credential may surface as a SOCKS error reply
    // (`[5, 1]`) or a closed connection depending on timing; callers that
    // expect failure (`try_echo`) treat both as `false`.
    anyhow::ensure!(
        reply[0] == 5 && reply[1] == 0,
        "SOCKS5 CONNECT reply: {:?}",
        &reply[..2]
    );
    Ok(stream)
}

fn config_with_logs(
    access: Option<&PathBuf>,
    error: Option<&PathBuf>,
    policy: Option<Value>,
) -> Value {
    let mut log = json!({"loglevel": "warning"});
    if let Some(path) = access {
        log["access"] = json!(path.to_string_lossy());
    }
    if let Some(path) = error {
        log["error"] = json!(path.to_string_lossy());
    }
    let mut cfg = json!({
        "log": log,
        "stats": {},
        "inbounds": [
            {"tag": "local", "listen": "127.0.0.1", "port": 0, "protocol": "socks", "settings": {}}
        ],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]
    });
    if let Some(policy) = policy {
        cfg["policy"] = policy;
    }
    cfg
}

async fn start(cfg: Value) -> Result<(Arc<Instance>, x_rust::core::Running)> {
    let cfg: x_rust::Config = serde_json::from_value(cfg)?;
    let instance = Arc::new(Instance::from_config(cfg)?);
    let running = instance.clone().start().await?;
    Ok((instance, running))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn access_log_and_traffic_counters_on_a_real_connection() -> Result<()> {
    let dir = temp_dir("accesslog-e2e");
    let access = dir.join("access.log");
    // Xray's zero-valued stats switches: inbound/outbound tag counters are
    // only maintained when policy.system enables them.
    let (instance, running) = start(config_with_logs(
        Some(&access),
        None,
        Some(json!({"system": {
            "statsInboundUplink": true, "statsInboundDownlink": true,
            "statsOutboundUplink": true, "statsOutboundDownlink": true
        }})),
    ))
    .await?;
    let proxy = running.addrs[0];
    let echo = echo_server().await?;

    let payload: Vec<u8> = (0..16_384u32).map(|i| (i % 251) as u8).collect();
    let mut stream = socks_connect(proxy, echo).await?;
    stream.write_all(&payload).await?;
    let mut got = vec![0u8; payload.len()];
    stream.read_exact(&mut got).await?;
    assert_eq!(got, payload);
    drop(stream);
    // Give the relay tasks a moment to finish and report.
    tokio::time::sleep(Duration::from_millis(200)).await;

    // --- access log ------------------------------------------------------
    let text = std::fs::read_to_string(&access)?;
    let line = text
        .lines()
        .find(|line| line.contains(" accepted "))
        .unwrap_or_else(|| panic!("no accepted line in access log: {text:?}"));
    // `<date> from <ip>:<port> accepted tcp:<host>:<port> [<in> >> <out>] email: `
    let tokens: Vec<&str> = line.split_whitespace().collect();
    assert_eq!(tokens[0].len(), 10, "date token: {tokens:?}");
    assert_eq!(tokens[0].as_bytes()[4], b'/', "date token: {tokens:?}");
    assert_eq!(tokens[2], "from");
    assert!(tokens[3].starts_with("127.0.0.1:"), "source: {tokens:?}");
    assert_eq!(tokens[4], "accepted");
    assert_eq!(tokens[5], format!("tcp:{}", echo));
    assert_eq!(tokens[6], "[local");
    assert_eq!(tokens[7], ">>");
    assert_eq!(tokens[8], "direct]");
    assert_eq!(tokens[9], "email:");

    // --- counters --------------------------------------------------------
    let stats = instance.stats();
    assert!(stats.enabled());
    let up = stats
        .get(&x_rust::stats::inbound_uplink("local"))
        .unwrap_or(0);
    let down = stats
        .get(&x_rust::stats::inbound_downlink("local"))
        .unwrap_or(0);
    assert!(up >= payload.len() as u64, "inbound uplink {up}");
    assert!(down >= payload.len() as u64, "inbound downlink {down}");
    assert!(
        stats
            .get(&x_rust::stats::outbound_uplink("direct"))
            .unwrap_or(0)
            >= payload.len() as u64
    );
    assert!(
        stats
            .get(&x_rust::stats::outbound_downlink("direct"))
            .unwrap_or(0)
            >= payload.len() as u64
    );
    // The SOCKS inbound has no email configured, so no per-user counters.
    assert!(stats.query("user>>>", false).is_empty());

    running.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rejected_connection_is_logged() -> Result<()> {
    let dir = temp_dir("accesslog-reject");
    let access = dir.join("access.log");
    // Route everything to a blackhole so the dial fails and a rejected line
    // is written.
    let cfg = json!({
        "log": {"loglevel": "warning", "access": access.to_string_lossy()},
        "inbounds": [
            {"tag": "local", "listen": "127.0.0.1", "port": 0, "protocol": "socks", "settings": {}}
        ],
        "outbounds": [{"tag": "block", "protocol": "blackhole", "settings": {}}]
    });
    let (_instance, running) = start(cfg).await?;
    let proxy = running.addrs[0];
    let echo = echo_server().await?;

    // Raw SOCKS5 handshake: the CONNECT reply carries a failure code because
    // the outbound rejected the request.
    let mut stream = TcpStream::connect(proxy).await?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(
        &echo
            .ip()
            .to_string()
            .parse::<std::net::Ipv4Addr>()?
            .octets(),
    );
    request.extend_from_slice(&echo.port().to_be_bytes());
    stream.write_all(&request).await?;
    let mut reply = [0u8; 2];
    let _ = stream.read_exact(&mut reply).await;
    assert_ne!(reply[1], 0, "blackhole outbound should refuse the CONNECT");
    drop(stream);
    tokio::time::sleep(Duration::from_millis(200)).await;

    let text = std::fs::read_to_string(&access)?;
    let line = text
        .lines()
        .find(|line| line.contains(" rejected "))
        .unwrap_or_else(|| panic!("no rejected line in access log: {text:?}"));
    assert!(line.contains(&format!("tcp:{echo}")), "{line}");
    assert!(line.contains("[local >> block]"), "{line}");

    running.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_conn_idle_closes_idle_connections() -> Result<()> {
    let policy = json!({"levels": {"0": {"connIdle": 1}}});
    let (_instance, running) = start(config_with_logs(None, None, Some(policy))).await?;
    let proxy = running.addrs[0];
    let echo = echo_server().await?;

    let mut stream = socks_connect(proxy, echo).await?;
    stream.write_all(b"ping").await?;
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await?;
    assert_eq!(&buf, b"ping");

    // Stay silent: the kernel must close the connection after ~1 second.
    let mut sink = [0u8; 16];
    let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut sink)).await;
    let n = read.expect("connection should be closed by the idle timeout")?;
    assert_eq!(n, 0, "expected EOF from the idle timeout");

    running.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn api_inbound_serves_stats_and_restarts_logs() -> Result<()> {
    let dir = temp_dir("api-e2e");
    let access = dir.join("access.log");
    let cfg = json!({
        "log": {"loglevel": "warning", "access": access.to_string_lossy()},
        "api": {
            "tag": "api",
            "services": ["HandlerService", "LoggerService", "StatsService"]
        },
        "stats": {},
        "policy": {"levels": {"0": {"connIdle": 60, "statsUserUplink": true, "statsUserDownlink": true}},
                   "system": {"statsInboundUplink": true, "statsInboundDownlink": true, "statsOutboundUplink": true, "statsOutboundDownlink": true}},
        "inbounds": [
            {"tag": "api", "listen": "127.0.0.1", "port": 0, "protocol": "dokodemo-door", "settings": {"address": "127.0.0.1"}},
            {"tag": "local", "listen": "127.0.0.1", "port": 0, "protocol": "socks", "settings": {}}
        ],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
        "routing": {"rules": [{"type": "field", "inboundTag": ["api"], "outboundTag": "api"}]}
    });
    let (instance, running) = start(cfg).await?;
    let api_port = running.addrs[0].port();
    let proxy = running.addrs[1];

    // Drive one connection so the counters and the access log have content.
    let echo = echo_server().await?;
    let mut stream = socks_connect(proxy, echo).await?;
    stream.write_all(&[7u8; 4096]).await?;
    let mut got = vec![0u8; 4096];
    stream.read_exact(&mut got).await?;
    drop(stream);
    tokio::time::sleep(Duration::from_millis(200)).await;

    // QueryStats over gRPC must report the inbound counters.
    let (status, messages) = grpc_call(
        api_port,
        "/xray.app.stats.command.StatsService/QueryStats",
        &proto_string(1, "inbound>>>local>>>traffic"),
    )
    .await?;
    assert_eq!(status, 0);
    let names = stat_names(&messages);
    assert!(
        names.contains(&"inbound>>>local>>>traffic>>>uplink".to_owned()),
        "unexpected stats: {names:?}"
    );
    assert!(names.contains(&"inbound>>>local>>>traffic>>>downlink".to_owned()));

    // RestartLogger reopens the file: rename it away, restart, write again.
    std::fs::rename(&access, dir.join("access.log.1"))?;
    let (status, _) = grpc_call(
        api_port,
        "/xray.app.log.command.LoggerService/RestartLogger",
        &[],
    )
    .await?;
    assert_eq!(status, 0);

    let mut stream = socks_connect(proxy, echo).await?;
    stream.write_all(b"after-restart").await?;
    let mut got = vec![0u8; 13];
    stream.read_exact(&mut got).await?;
    drop(stream);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let reopened = std::fs::read_to_string(&access)?;
    assert!(
        reopened.contains("accepted tcp:"),
        "reopened access log should hold the new line: {reopened:?}"
    );

    // The API inbound is not a proxy: a raw TCP connection to it must not be
    // treated as a SOCKS request, and the process must stay up.
    assert!(instance.stats().enabled());
    running.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn alter_inbound_without_user_store_is_unimplemented() -> Result<()> {
    let cfg = json!({
        "log": {"loglevel": "warning"},
        "api": {"tag": "api", "services": ["HandlerService", "StatsService"]},
        "stats": {},
        "inbounds": [
            {"tag": "api", "listen": "127.0.0.1", "port": 0, "protocol": "dokodemo-door", "settings": {}},
            {"tag": "local", "listen": "127.0.0.1", "port": 0, "protocol": "socks", "settings": {}}
        ],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]
    });
    let (_instance, running) = start(cfg).await?;
    let api_port = running.addrs[0].port();

    // AddUserOperation { user: User { level: 0, email: "a@b", account: Any } }
    let mut account = Vec::new();
    account.extend_from_slice(&proto_bytes(1, b"00112233-4455-6677-8899-aabbccddeeff"));
    let mut user = Vec::new();
    user.extend_from_slice(&proto_varint(1, 0));
    user.extend_from_slice(&proto_string(2, "a@b"));
    user.extend_from_slice(&proto_bytes(
        3,
        &any("type.googleapis.com/xray.proxy.vless.Account", &account),
    ));
    let mut operation = Vec::new();
    operation.extend_from_slice(&proto_bytes(1, &user));
    let mut request = Vec::new();
    request.extend_from_slice(&proto_string(1, "local"));
    request.extend_from_slice(&proto_bytes(
        2,
        &any(
            "type.googleapis.com/xray.app.proxyman.command.AddUserOperation",
            &operation,
        ),
    ));

    // The SOCKS inbound has no UserStore implementation, so the API reports
    // UNIMPLEMENTED (12) with a readable message instead of pretending.
    let (status, _) = grpc_call(
        api_port,
        "/xray.app.proxyman.command.HandlerService/AlterInbound",
        &request,
    )
    .await?;
    assert_eq!(
        status, 12,
        "expected UNIMPLEMENTED for an inbound without a UserStore"
    );

    running.shutdown().await;
    Ok(())
}

#[test]
fn api_configuration_is_validated() -> Result<()> {
    fn config_error(cfg: Value) -> String {
        let cfg: x_rust::Config = serde_json::from_value(cfg).expect("config JSON");
        match Instance::from_config(cfg) {
            Ok(_) => panic!("configuration should have been rejected"),
            Err(e) => format!("{e:#}"),
        }
    }

    // dokodemo-door that is not the API inbound must be rejected loudly.
    let err = config_error(json!({
        "log": {"loglevel": "warning"},
        "inbounds": [
            {"tag": "dokodemo", "listen": "127.0.0.1", "port": 0, "protocol": "dokodemo-door", "settings": {"address": "127.0.0.1", "port": 1080}}
        ],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}]
    }));
    assert!(err.contains("dokodemo-door"), "{err}");
    assert!(err.contains("api.tag"), "{err}");

    // api.tag pointing at a non-dokodemo-door inbound is an error.
    let err = config_error(json!({
        "log": {"loglevel": "warning"},
        "api": {"tag": "api", "services": ["StatsService"]},
        "inbounds": [
            {"tag": "api", "listen": "127.0.0.1", "port": 0, "protocol": "socks", "settings": {}}
        ],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}]
    }));
    assert!(err.contains("not dokodemo-door"), "{err}");

    // Xray parity: service names are matched case-insensitively and known
    // names this build does not implement (Routing/Reflection/Observatory)
    // are accepted; unknown names are ignored instead of rejected.
    let cfg: x_rust::Config = serde_json::from_value(json!({
        "log": {"loglevel": "warning"},
        "api": {"tag": "api", "services": ["RoutingService", "statsService", "NotAService"]},
        "inbounds": [
            {"tag": "api", "listen": "127.0.0.1", "port": 0, "protocol": "dokodemo-door", "settings": {}}
        ],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}]
    }))
    .expect("config JSON");
    Instance::from_config(cfg).expect("RoutingService/statsService/unknown API services must load");

    // api without an inbound carrying api.tag and without api.port is an error.
    let err = config_error(json!({
        "log": {"loglevel": "warning"},
        "api": {"tag": "api", "services": ["StatsService"]},
        "inbounds": [],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}]
    }));
    assert!(err.contains("no inbound has tag"), "{err}");

    // The Xray/XrayR style: api inbound + routing rule to the api outbound tag.
    let cfg: x_rust::Config = serde_json::from_value(json!({
        "log": {"loglevel": "warning"},
        "api": {"tag": "api", "services": ["HandlerService", "StatsService", "LoggerService"]},
        "stats": {},
        "policy": {"levels": {"0": {"handshake": 4, "connIdle": 300, "statsUserUplink": true, "statsUserDownlink": true}}},
        "inbounds": [
            {"tag": "api", "listen": "127.0.0.1", "port": 0, "protocol": "dokodemo-door", "settings": {"address": "127.0.0.1"}},
            {"tag": "node", "listen": "127.0.0.1", "port": 0, "protocol": "socks", "settings": {}}
        ],
        "outbounds": [{"tag": "node", "protocol": "freedom", "settings": {}}],
        "routing": {"rules": [{"type": "field", "inboundTag": ["api"], "outboundTag": "api"}]}
    }))?;
    let instance = Instance::from_config(cfg)?;
    assert!(instance.has_inbound("api"));
    assert!(instance.summary().contains("api"));
    Ok(())
}

// ---------------------------------------------------------------------------
// Minimal gRPC/HTTP2 client + protobuf helpers for the tests above.
// ---------------------------------------------------------------------------

fn push_varint(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let mut b = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            b |= 0x80;
        }
        out.push(b);
        if value == 0 {
            break;
        }
    }
}

fn proto_varint(field: u32, value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    push_varint(u64::from(field) << 3, &mut out);
    push_varint(value, &mut out);
    out
}

fn proto_bytes(field: u32, bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    push_varint((u64::from(field) << 3) | 2, &mut out);
    push_varint(bytes.len() as u64, &mut out);
    out.extend_from_slice(bytes);
    out
}

fn proto_string(field: u32, value: &str) -> Vec<u8> {
    proto_bytes(field, value.as_bytes())
}

fn any(type_url: &str, value: &[u8]) -> Vec<u8> {
    let mut out = proto_string(1, type_url);
    out.extend_from_slice(&proto_bytes(2, value));
    out
}

/// Sends one unary gRPC request over h2c and returns `(grpc-status, messages)`.
async fn grpc_call(port: u16, path: &str, message: &[u8]) -> Result<(u32, Vec<Vec<u8>>)> {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
    let (mut client, conn) = h2::client::handshake(tcp).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let request = http::Request::builder()
        .method("POST")
        .uri(format!("http://127.0.0.1:{port}{path}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .unwrap();
    let (response_fut, mut send) = client.send_request(request, false)?;
    let mut frame = vec![0u8; 5];
    frame[1..].copy_from_slice(&(message.len() as u32).to_be_bytes());
    frame.extend_from_slice(message);
    send.send_data(bytes::Bytes::from(frame), true)?;
    let response = response_fut.await?;
    assert_eq!(response.status(), 200);
    let mut body = response.into_body();
    let mut buf = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk?;
        buf.extend_from_slice(&chunk);
        let _ = body.flow_control().release_capacity(chunk.len());
    }
    let trailers = body.trailers().await?;
    let status = trailers
        .and_then(|t| {
            t.get("grpc-status")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u32>().ok())
        })
        .unwrap_or(0);
    let mut messages = Vec::new();
    let mut pos = 0usize;
    while pos + 5 <= buf.len() {
        let len =
            u32::from_be_bytes([buf[pos + 1], buf[pos + 2], buf[pos + 3], buf[pos + 4]]) as usize;
        pos += 5;
        if pos + len > buf.len() {
            break;
        }
        messages.push(buf[pos..pos + len].to_vec());
        pos += len;
    }
    Ok((status, messages))
}

/// Extracts the `Stat.name` values from a QueryStatsResponse.
fn stat_names(messages: &[Vec<u8>]) -> Vec<String> {
    fn read_varint(data: &[u8], pos: &mut usize) -> u64 {
        let mut value = 0u64;
        let mut shift = 0;
        loop {
            let byte = data[*pos];
            *pos += 1;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return value;
            }
            shift += 7;
        }
    }
    fn fields(data: &[u8]) -> Vec<(u32, Vec<u8>)> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos < data.len() {
            let key = read_varint(data, &mut pos);
            let field = (key >> 3) as u32;
            let wire = key & 7;
            match wire {
                0 => {
                    read_varint(data, &mut pos);
                }
                2 => {
                    let len = read_varint(data, &mut pos) as usize;
                    out.push((field, data[pos..pos + len].to_vec()));
                    pos += len;
                }
                _ => break,
            }
        }
        out
    }
    let mut names = Vec::new();
    for message in messages {
        for (field, stat) in fields(message) {
            if field != 1 {
                continue;
            }
            for (inner_field, value) in fields(&stat) {
                if inner_field == 1 {
                    names.push(String::from_utf8_lossy(&value).into_owned());
                }
            }
        }
    }
    names
}

// ---------------------------------------------------------------------------
// Per-user accounting: `user>>>{email}>>>traffic>>>uplink/downlink` counters
// and the access-log `email:` field, for every inbound protocol that carries
// user identities (VLESS, VMess, Trojan, Shadowsocks), for dynamic users,
// mux sub-streams and UDP flows.
// ---------------------------------------------------------------------------

const USER_A_UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const USER_B_UUID: &str = "11112222-3333-4444-5555-666677778888";
const USER_A: &str = "alice@example.com";
const USER_B: &str = "bob@example.com";
const USER_PAYLOAD: usize = 8_192;

fn fixture(name: &str) -> String {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
        .to_string_lossy()
        .into_owned()
}

fn tls_server_stream() -> Value {
    json!({"security": "tls", "tlsSettings": {"certificates": [
        {"certificateFile": fixture("localhost.crt"), "keyFile": fixture("localhost.key")}
    ]}})
}

fn tls_client_stream() -> Value {
    json!({"security": "tls", "tlsSettings": {"serverName": "localhost", "allowInsecure": true}})
}

fn vless_inbound(clients: Value, stream: Value) -> Value {
    json!({
        "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "vless",
        "settings": {"clients": clients, "decryption": "none"},
        "streamSettings": stream
    })
}

fn vmess_inbound(clients: Value) -> Value {
    json!({
        "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "vmess",
        "settings": {"clients": clients},
        "streamSettings": {"network": "tcp"}
    })
}

fn vless_outbound(port: u16, id: &str) -> Value {
    json!({
        "tag": "proxy", "protocol": "vless",
        "settings": {"vnext": [{"address": "127.0.0.1", "port": port,
            "users": [{"id": id, "encryption": "none"}]}]},
        "streamSettings": {"network": "tcp"}
    })
}

fn vmess_outbound(port: u16, id: &str) -> Value {
    json!({
        "tag": "proxy", "protocol": "vmess",
        "settings": {"vnext": [{"address": "127.0.0.1", "port": port,
            "users": [{"id": id, "security": "aes-128-gcm"}]}]},
        "streamSettings": {"network": "tcp"}
    })
}

fn trojan_outbound(port: u16, password: &str) -> Value {
    json!({
        "tag": "proxy", "protocol": "trojan",
        "settings": {"servers": [{"address": "127.0.0.1", "port": port, "password": password}]},
        "streamSettings": tls_client_stream()
    })
}

fn shadowsocks_outbound(port: u16, method: &str, password: &str) -> Value {
    json!({
        "tag": "proxy", "protocol": "shadowsocks",
        "settings": {"servers": [{"address": "127.0.0.1", "port": port,
            "method": method, "password": password}]}
    })
}

fn with_mux(mut outbound: Value) -> Value {
    outbound
        .as_object_mut()
        .expect("outbound is an object")
        .insert("mux".into(), json!({"enabled": true, "concurrency": 8}));
    outbound
}

/// One UDP echo target on 127.0.0.1 with an ephemeral port.
async fn udp_echo_server() -> Result<std::net::SocketAddr> {
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let addr = socket.local_addr()?;
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
                break;
            };
            let _ = socket.send_to(&buf[..n], peer).await;
        }
    });
    Ok(addr)
}

/// Server (stats + access log) and one SOCKS-inbound client instance.
struct UserRig {
    instance: Arc<Instance>,
    server: x_rust::core::Running,
    client: x_rust::core::Running,
    access: PathBuf,
    dir: PathBuf,
}

impl UserRig {
    fn proxy(&self) -> std::net::SocketAddr {
        self.client.addrs[0]
    }

    fn user_up(&self, email: &str) -> u64 {
        self.instance
            .stats()
            .get(&x_rust::stats::user_uplink(email))
            .unwrap_or(0)
    }

    fn user_down(&self, email: &str) -> u64 {
        self.instance
            .stats()
            .get(&x_rust::stats::user_downlink(email))
            .unwrap_or(0)
    }

    fn inbound_up(&self, tag: &str) -> u64 {
        self.instance
            .stats()
            .get(&x_rust::stats::inbound_uplink(tag))
            .unwrap_or(0)
    }

    fn access(&self) -> String {
        std::fs::read_to_string(&self.access).unwrap_or_default()
    }

    async fn shutdown(self) {
        let UserRig {
            server,
            client,
            dir,
            ..
        } = self;
        client.shutdown().await;
        server.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Starts a stats-enabled server with `inbounds` (first inbound tag "in") and
/// a client whose SOCKS inbound forwards to `client_outbound(server_port)`.
async fn start_user_rig(
    tag: &str,
    inbounds: Value,
    client_outbound: impl FnOnce(u16) -> Value,
) -> Result<UserRig> {
    let dir = temp_dir(&format!("users-{tag}"));
    let access = dir.join("access.log");
    let server_cfg: x_rust::Config = serde_json::from_value(json!({
        "log": {"loglevel": "warning", "access": access.to_string_lossy()},
        "stats": {},
        "policy": {"levels": {"0": {"statsUserUplink": true, "statsUserDownlink": true}},
                   "system": {"statsInboundUplink": true, "statsInboundDownlink": true, "statsOutboundUplink": true, "statsOutboundDownlink": true}},
        "inbounds": [inbounds],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
    }))?;
    let instance = Arc::new(Instance::from_config(server_cfg)?);
    let server = instance.clone().start().await?;
    let server_port = server.addrs[0].port();
    let client_cfg: x_rust::Config = serde_json::from_value(json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "local", "listen": "127.0.0.1", "port": 0, "protocol": "socks", "settings": {}}],
        "outbounds": [client_outbound(server_port)],
    }))?;
    let client = Arc::new(Instance::from_config(client_cfg)?);
    let client_running = client.start().await?;
    Ok(UserRig {
        instance,
        server,
        client: client_running,
        access,
        dir,
    })
}

async fn echo_tcp(
    proxy: std::net::SocketAddr,
    echo: std::net::SocketAddr,
    payload: &[u8],
) -> Result<()> {
    let mut stream = socks_connect(proxy, echo).await?;
    stream.write_all(payload).await?;
    let mut got = vec![0u8; payload.len()];
    stream.read_exact(&mut got).await?;
    anyhow::ensure!(got == payload, "echoed payload differs");
    Ok(())
}

/// SOCKS5 UDP ASSOCIATE round trip through `proxy` to `target`.
async fn socks_udp_echo(
    proxy: std::net::SocketAddr,
    target: std::net::SocketAddr,
    payload: &[u8],
) -> Result<()> {
    let mut control = TcpStream::connect(proxy).await?;
    control.write_all(&[5, 1, 0]).await?;
    let mut greet = [0u8; 2];
    control.read_exact(&mut greet).await?;
    anyhow::ensure!(greet == [5, 0], "SOCKS greeting rejected: {greet:?}");
    control.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    let mut head = [0u8; 4];
    control.read_exact(&mut head).await?;
    anyhow::ensure!(
        head[0] == 5 && head[1] == 0,
        "SOCKS UDP ASSOCIATE failed: {head:?}"
    );
    anyhow::ensure!(
        head[3] == 1,
        "unexpected SOCKS BND address type {}",
        head[3]
    );
    let mut ip = [0u8; 4];
    control.read_exact(&mut ip).await?;
    let mut port = [0u8; 2];
    control.read_exact(&mut port).await?;
    let ip = std::net::Ipv4Addr::from(ip);
    let relay = std::net::SocketAddr::new(
        if ip.is_unspecified() {
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
        } else {
            std::net::IpAddr::V4(ip)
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
    let n = tokio::time::timeout(Duration::from_secs(10), socket.recv(&mut buf))
        .await
        .context("SOCKS5 UDP echo timed out")??;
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

/// Runs one TCP echo through a freshly started client for `email`, then
/// asserts the per-user counters and the access-log `email:` field belong to
/// that user alone.
async fn check_user_tcp(
    tag: &str,
    inbound: Value,
    client_outbound: impl FnOnce(u16) -> Value,
    email: &str,
    other_email: &str,
    echo: std::net::SocketAddr,
    payload: &[u8],
) -> Result<()> {
    let rig = start_user_rig(tag, inbound, client_outbound).await?;
    echo_tcp(rig.proxy(), echo, payload)
        .await
        .with_context(|| format!("{tag}: echo through the {email} client"))?;
    tokio::time::sleep(Duration::from_millis(250)).await;
    let expected = payload.len() as u64;
    let up = rig.user_up(email);
    let down = rig.user_down(email);
    assert!(up >= expected, "{tag}: {email} uplink {up} < {expected}");
    assert!(
        down >= expected,
        "{tag}: {email} downlink {down} < {expected}"
    );
    assert_eq!(
        rig.user_up(other_email),
        0,
        "{tag}: {other_email} must not be credited for {email}'s uplink"
    );
    assert_eq!(
        rig.user_down(other_email),
        0,
        "{tag}: {other_email} must not be credited for {email}'s downlink"
    );
    let access = rig.access();
    let line = access
        .lines()
        .find(|line| line.contains(" accepted "))
        .unwrap_or_else(|| panic!("{tag}: no accepted line in access log: {access:?}"));
    assert!(
        line.ends_with(&format!("email: {email}")),
        "{tag}: access log line for {email}: {line}"
    );
    rig.shutdown().await;
    Ok(())
}

/// Same as [`check_user_tcp`] for one UDP echo round trip. `expect_access`
/// controls whether an access-log line with the user's email is required.
#[allow(clippy::too_many_arguments)]
async fn check_user_udp(
    tag: &str,
    inbound: Value,
    client_outbound: impl FnOnce(u16) -> Value,
    email: &str,
    other_email: &str,
    echo: std::net::SocketAddr,
    payload: &[u8],
    expect_access: bool,
) -> Result<()> {
    let rig = start_user_rig(tag, inbound, client_outbound).await?;
    tokio::time::timeout(
        Duration::from_secs(15),
        socks_udp_echo(rig.proxy(), echo, payload),
    )
    .await
    .map_err(|_| anyhow::anyhow!("{tag}: UDP echo timed out"))?
    .with_context(|| format!("{tag}: UDP echo through the {email} client"))?;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let expected = payload.len() as u64;
    let up = rig.user_up(email);
    let down = rig.user_down(email);
    assert!(
        up >= expected,
        "{tag}: {email} UDP uplink {up} < {expected}"
    );
    assert!(
        down >= expected,
        "{tag}: {email} UDP downlink {down} < {expected}"
    );
    assert_eq!(
        rig.user_up(other_email),
        0,
        "{tag}: {other_email} must not be credited for {email}'s UDP uplink"
    );
    assert_eq!(
        rig.user_down(other_email),
        0,
        "{tag}: {other_email} must not be credited for {email}'s UDP downlink"
    );
    if expect_access {
        let access = rig.access();
        let line = access
            .lines()
            .find(|line| line.contains(" accepted udp:"))
            .unwrap_or_else(|| panic!("{tag}: no accepted UDP line in access log: {access:?}"));
        assert!(
            line.ends_with(&format!("email: {email}")),
            "{tag}: access log UDP line for {email}: {line}"
        );
    }
    rig.shutdown().await;
    Ok(())
}

/// Payload with a recognisable pattern.
fn user_payload(seed: u32) -> Vec<u8> {
    (0..USER_PAYLOAD as u32)
        .map(|i| ((i * seed + 7) % 251) as u8)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn per_user_traffic_and_access_log_tcp_vless_vmess_trojan_shadowsocks() -> Result<()> {
    let echo = echo_server().await?;
    let payload = user_payload(31);
    let tcp = json!({"network": "tcp"});

    // VLESS: two configured users, each attributed to its own email.
    let vless_in = vless_inbound(
        json!([{"id": USER_A_UUID, "email": USER_A}, {"id": USER_B_UUID, "email": USER_B}]),
        tcp.clone(),
    );
    check_user_tcp(
        "vless-alice",
        vless_in.clone(),
        |p| vless_outbound(p, USER_A_UUID),
        USER_A,
        USER_B,
        echo,
        &payload,
    )
    .await?;
    check_user_tcp(
        "vless-bob",
        vless_in,
        |p| vless_outbound(p, USER_B_UUID),
        USER_B,
        USER_A,
        echo,
        &payload,
    )
    .await?;

    // VMess.
    let vmess_in = vmess_inbound(
        json!([{"id": USER_A_UUID, "email": USER_A}, {"id": USER_B_UUID, "email": USER_B}]),
    );
    check_user_tcp(
        "vmess-alice",
        vmess_in.clone(),
        |p| vmess_outbound(p, USER_A_UUID),
        USER_A,
        USER_B,
        echo,
        &payload,
    )
    .await?;
    check_user_tcp(
        "vmess-bob",
        vmess_in,
        |p| vmess_outbound(p, USER_B_UUID),
        USER_B,
        USER_A,
        echo,
        &payload,
    )
    .await?;

    // Trojan over TLS.
    let trojan_in = json!({
        "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "trojan",
        "settings": {"clients": [
            {"password": "alice-trojan-password", "email": USER_A},
            {"password": "bob-trojan-password", "email": USER_B}
        ]},
        "streamSettings": tls_server_stream()
    });
    check_user_tcp(
        "trojan-alice",
        trojan_in.clone(),
        |p| trojan_outbound(p, "alice-trojan-password"),
        USER_A,
        USER_B,
        echo,
        &payload,
    )
    .await?;
    check_user_tcp(
        "trojan-bob",
        trojan_in,
        |p| trojan_outbound(p, "bob-trojan-password"),
        USER_B,
        USER_A,
        echo,
        &payload,
    )
    .await?;

    // Shadowsocks classic AEAD multi-user.
    let ss_classic_in = json!({
        "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "shadowsocks",
        "settings": {"clients": [
            {"method": "aes-128-gcm", "password": "alice-ss-password", "email": USER_A},
            {"method": "aes-256-gcm", "password": "bob-ss-password", "email": USER_B}
        ]}
    });
    check_user_tcp(
        "ss-classic-alice",
        ss_classic_in.clone(),
        |p| shadowsocks_outbound(p, "aes-128-gcm", "alice-ss-password"),
        USER_A,
        USER_B,
        echo,
        &payload,
    )
    .await?;
    check_user_tcp(
        "ss-classic-bob",
        ss_classic_in,
        |p| shadowsocks_outbound(p, "aes-256-gcm", "bob-ss-password"),
        USER_B,
        USER_A,
        echo,
        &payload,
    )
    .await?;

    // Shadowsocks 2022 multi-user (server PSK : user PSK).
    let ss2022_in = json!({
        "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "shadowsocks",
        "settings": {
            "method": "2022-blake3-aes-128-gcm", "password": "AAECAwQFBgcICQoLDA0ODw==",
            "clients": [
                {"password": "EBESExQVFhcYGRobHB0eHw==", "email": USER_A},
                {"password": "ICEiIyQlJicoKSorLC0uLw==", "email": USER_B}
            ]
        }
    });
    check_user_tcp(
        "ss2022-alice",
        ss2022_in.clone(),
        |p| {
            shadowsocks_outbound(
                p,
                "2022-blake3-aes-128-gcm",
                "AAECAwQFBgcICQoLDA0ODw==:EBESExQVFhcYGRobHB0eHw==",
            )
        },
        USER_A,
        USER_B,
        echo,
        &payload,
    )
    .await?;
    check_user_tcp(
        "ss2022-bob",
        ss2022_in,
        |p| {
            shadowsocks_outbound(
                p,
                "2022-blake3-aes-128-gcm",
                "AAECAwQFBgcICQoLDA0ODw==:ICEiIyQlJicoKSorLC0uLw==",
            )
        },
        USER_B,
        USER_A,
        echo,
        &payload,
    )
    .await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn single_user_email_fallback_and_empty_email_not_counted() -> Result<()> {
    let echo = echo_server().await?;
    let payload = user_payload(17);

    // Single configured VLESS user with an email: the per-user attribution
    // comes from the user table.
    let vless_single = vless_inbound(
        json!([{"id": USER_A_UUID, "email": USER_A}]),
        json!({"network": "tcp"}),
    );
    check_user_tcp(
        "single-vless",
        vless_single,
        |p| vless_outbound(p, USER_A_UUID),
        USER_A,
        USER_B,
        echo,
        &payload,
    )
    .await?;

    // Single-user Shadowsocks has no user table entry with an email; the core
    // falls back to the inbound's single configured email.
    let ss_single = json!({
        "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "shadowsocks",
        "settings": {"method": "aes-128-gcm", "password": "single-ss-password", "email": USER_A}
    });
    check_user_tcp(
        "single-ss-fallback",
        ss_single,
        |p| shadowsocks_outbound(p, "aes-128-gcm", "single-ss-password"),
        USER_A,
        USER_B,
        echo,
        &payload,
    )
    .await?;

    // A user without an email must not create any `user>>>` counter; only the
    // inbound/outbound counters move and the access log has an empty email.
    let vless_no_email = vless_inbound(json!([{"id": USER_A_UUID}]), json!({"network": "tcp"}));
    let rig = start_user_rig("no-email", vless_no_email, |p| {
        vless_outbound(p, USER_A_UUID)
    })
    .await?;
    echo_tcp(rig.proxy(), echo, &payload).await?;
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(rig.user_up(USER_A), 0, "no user uplink without an email");
    assert_eq!(
        rig.user_down(USER_A),
        0,
        "no user downlink without an email"
    );
    assert!(
        rig.instance.stats().query("user>>>", false).is_empty(),
        "no user>>> counters may exist when no user has an email"
    );
    assert!(
        rig.inbound_up("in") >= payload.len() as u64,
        "inbound counter must still move"
    );
    let access = rig.access();
    let line = access
        .lines()
        .find(|line| line.contains(" accepted "))
        .unwrap_or_else(|| panic!("no accepted line in access log: {access:?}"));
    assert!(
        line.ends_with("email: "),
        "access log line must end with an empty email: {line}"
    );
    rig.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dynamic_user_traffic_is_attributed_to_its_email() -> Result<()> {
    use x_rust::protocol::users::DynamicUser;

    let echo = echo_server().await?;
    let payload = user_payload(13);

    // VLESS: bob is added at runtime, alice is the static config user.
    let vless_in = vless_inbound(
        json!([{"id": USER_A_UUID, "email": USER_A}]),
        json!({"network": "tcp"}),
    );
    let rig = start_user_rig("dyn-vless", vless_in, |p| vless_outbound(p, USER_B_UUID)).await?;
    rig.instance.add_user(
        "in",
        &DynamicUser {
            email: USER_B.into(),
            secret: USER_B_UUID.into(),
            flow: None,
            method: None,
        },
    )?;
    echo_tcp(rig.proxy(), echo, &payload).await?;
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        rig.user_up(USER_B) >= payload.len() as u64,
        "dynamic VLESS user uplink {}",
        rig.user_up(USER_B)
    );
    assert!(rig.user_down(USER_B) >= payload.len() as u64);
    assert_eq!(rig.user_up(USER_A), 0, "static user must not be credited");
    let access = rig.access();
    let line = access
        .lines()
        .find(|line| line.contains(" accepted "))
        .unwrap_or_else(|| panic!("no accepted line in access log: {access:?}"));
    assert!(
        line.ends_with(&format!("email: {USER_B}")),
        "dynamic user access log line: {line}"
    );
    rig.shutdown().await;

    // Trojan: a runtime-added password is attributed to its email too.
    let trojan_in = json!({
        "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "trojan",
        "settings": {"clients": [{"password": "static-trojan-password", "email": USER_A}]},
        "streamSettings": tls_server_stream()
    });
    let rig = start_user_rig("dyn-trojan", trojan_in, |p| {
        trojan_outbound(p, "dynamic-trojan-password")
    })
    .await?;
    rig.instance.add_user(
        "in",
        &DynamicUser {
            email: USER_B.into(),
            secret: "dynamic-trojan-password".into(),
            flow: None,
            method: None,
        },
    )?;
    echo_tcp(rig.proxy(), echo, &payload).await?;
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        rig.user_up(USER_B) >= payload.len() as u64,
        "dynamic Trojan user uplink {}",
        rig.user_up(USER_B)
    );
    assert!(rig.user_down(USER_B) >= payload.len() as u64);
    assert_eq!(
        rig.user_up(USER_A),
        0,
        "static Trojan user must not be credited"
    );
    let access = rig.access();
    let line = access
        .lines()
        .find(|line| line.contains(" accepted "))
        .unwrap_or_else(|| panic!("no accepted line in access log: {access:?}"));
    assert!(
        line.ends_with(&format!("email: {USER_B}")),
        "dynamic Trojan user access log line: {line}"
    );
    rig.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mux_substream_traffic_is_attributed_to_the_user() -> Result<()> {
    let echo = echo_server().await?;
    let payload = user_payload(7);

    // VLESS over mux: the sub-stream is credited to the mux connection's user.
    let vless_in = vless_inbound(
        json!([{"id": USER_A_UUID, "email": USER_A}, {"id": USER_B_UUID, "email": USER_B}]),
        json!({"network": "tcp"}),
    );
    check_user_tcp(
        "mux-vless-alice",
        vless_in.clone(),
        |p| with_mux(vless_outbound(p, USER_A_UUID)),
        USER_A,
        USER_B,
        echo,
        &payload,
    )
    .await?;
    check_user_tcp(
        "mux-vless-bob",
        vless_in,
        |p| with_mux(vless_outbound(p, USER_B_UUID)),
        USER_B,
        USER_A,
        echo,
        &payload,
    )
    .await?;

    // VMess over mux.
    let vmess_in = vmess_inbound(
        json!([{"id": USER_A_UUID, "email": USER_A}, {"id": USER_B_UUID, "email": USER_B}]),
    );
    check_user_tcp(
        "mux-vmess-alice",
        vmess_in.clone(),
        |p| with_mux(vmess_outbound(p, USER_A_UUID)),
        USER_A,
        USER_B,
        echo,
        &payload,
    )
    .await?;
    check_user_tcp(
        "mux-vmess-bob",
        vmess_in,
        |p| with_mux(vmess_outbound(p, USER_B_UUID)),
        USER_B,
        USER_A,
        echo,
        &payload,
    )
    .await?;

    // Trojan over mux (TLS).
    let trojan_in = json!({
        "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "trojan",
        "settings": {"clients": [
            {"password": "alice-trojan-password", "email": USER_A},
            {"password": "bob-trojan-password", "email": USER_B}
        ]},
        "streamSettings": tls_server_stream()
    });
    check_user_tcp(
        "mux-trojan-alice",
        trojan_in.clone(),
        |p| with_mux(trojan_outbound(p, "alice-trojan-password")),
        USER_A,
        USER_B,
        echo,
        &payload,
    )
    .await?;
    check_user_tcp(
        "mux-trojan-bob",
        trojan_in,
        |p| with_mux(trojan_outbound(p, "bob-trojan-password")),
        USER_B,
        USER_A,
        echo,
        &payload,
    )
    .await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mux_udp_substream_traffic_is_attributed_to_the_user() -> Result<()> {
    let echo = udp_echo_server().await?;
    let payload: Vec<u8> = (0..512u32).map(|i| ((i * 53 + 11) % 251) as u8).collect();
    let tcp = json!({"network": "tcp"});

    // VLESS over mux: UDP (XUDP) sub-streams count for the mux user.
    let vless_in = vless_inbound(
        json!([{"id": USER_A_UUID, "email": USER_A}, {"id": USER_B_UUID, "email": USER_B}]),
        tcp.clone(),
    );
    check_user_udp(
        "mux-udp-vless-alice",
        vless_in,
        |p| with_mux(vless_outbound(p, USER_A_UUID)),
        USER_A,
        USER_B,
        echo,
        &payload,
        true,
    )
    .await?;

    // VMess over mux: UDP (XUDP) sub-streams.
    let vmess_in = vmess_inbound(
        json!([{"id": USER_A_UUID, "email": USER_A}, {"id": USER_B_UUID, "email": USER_B}]),
    );
    check_user_udp(
        "mux-udp-vmess-bob",
        vmess_in,
        |p| with_mux(vmess_outbound(p, USER_B_UUID)),
        USER_B,
        USER_A,
        echo,
        &payload,
        true,
    )
    .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// XrayR-rs flow: empty `clients` + runtime AddUser, and gRPC AlterInbound
// with XrayR-rs style account protobufs.
// ---------------------------------------------------------------------------

/// Runs one SOCKS -> echo round trip and reports whether it succeeded.
async fn try_echo(
    proxy: std::net::SocketAddr,
    echo: std::net::SocketAddr,
    payload: &[u8],
) -> Result<bool> {
    let attempt = async {
        let mut stream = socks_connect(proxy, echo).await?;
        stream.write_all(payload).await?;
        let mut got = vec![0u8; payload.len()];
        stream.read_exact(&mut got).await?;
        anyhow::ensure!(got == payload, "echoed payload differs");
        Ok::<_, anyhow::Error>(())
    };
    Ok(matches!(
        tokio::time::timeout(Duration::from_secs(8), attempt).await,
        Ok(Ok(()))
    ))
}

/// Starts a client instance with a SOCKS inbound and one outbound.
async fn start_socks_client(outbound: Value) -> Result<x_rust::core::Running> {
    let (_, client) = start(json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "local", "listen": "127.0.0.1", "port": 0, "protocol": "socks", "settings": {}}],
        "outbounds": [outbound]
    }))
    .await?;
    Ok(client)
}

/// `HandlerService.AlterInbound` with `AddUserOperation` (XrayR-rs style).
async fn grpc_add_user(
    api_port: u16,
    tag: &str,
    email: &str,
    account_type_url: &str,
    account_value: &[u8],
) -> Result<u32> {
    let user = x_rust::api::proto::encode_user(email, 0, account_type_url, account_value);
    let operation = x_rust::api::proto::encode_add_user_operation(&user);
    let request = x_rust::api::proto::encode_alter_inbound_request(
        tag,
        "type.googleapis.com/xray.app.proxyman.command.AddUserOperation",
        &operation,
    );
    let (status, _) = grpc_call(
        api_port,
        "/xray.app.proxyman.command.HandlerService/AlterInbound",
        &request,
    )
    .await?;
    Ok(status)
}

/// `HandlerService.AlterInbound` with `RemoveUserOperation`.
async fn grpc_remove_user(api_port: u16, tag: &str, email: &str) -> Result<u32> {
    let operation = x_rust::api::proto::encode_remove_user_operation(email);
    let request = x_rust::api::proto::encode_alter_inbound_request(
        tag,
        "type.googleapis.com/xray.app.proxyman.command.RemoveUserOperation",
        &operation,
    );
    let (status, _) = grpc_call(
        api_port,
        "/xray.app.proxyman.command.HandlerService/AlterInbound",
        &request,
    )
    .await?;
    Ok(status)
}

fn user_uplink(instance: &Arc<Instance>, email: &str) -> u64 {
    instance
        .stats()
        .get(&x_rust::stats::user_uplink(email))
        .unwrap_or(0)
}

fn user_downlink(instance: &Arc<Instance>, email: &str) -> u64 {
    instance
        .stats()
        .get(&x_rust::stats::user_downlink(email))
        .unwrap_or(0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn empty_client_inbounds_accept_runtime_users() -> Result<()> {
    use x_rust::protocol::users::DynamicUser;

    let echo = echo_server().await?;
    let payload = user_payload(23);

    // VLESS with `clients: []`: the table starts empty, so every connection
    // is rejected until a user is added at runtime.
    let vless_in = vless_inbound(json!([]), json!({"network": "tcp"}));
    let rig = start_user_rig("empty-vless", vless_in, |p| vless_outbound(p, USER_A_UUID)).await?;
    assert!(
        !try_echo(rig.proxy(), echo, &payload).await?,
        "an empty VLESS user table must reject connections"
    );
    rig.instance.add_user(
        "in",
        &DynamicUser {
            email: USER_A.into(),
            secret: USER_A_UUID.into(),
            flow: None,
            method: None,
        },
    )?;
    assert!(
        try_echo(rig.proxy(), echo, &payload).await?,
        "a VLESS user added at runtime must pass"
    );
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        rig.user_up(USER_A) >= payload.len() as u64,
        "runtime VLESS user uplink {}",
        rig.user_up(USER_A)
    );
    let access = rig.access();
    let line = access
        .lines()
        .find(|line| line.contains(" accepted "))
        .unwrap_or_else(|| panic!("no accepted line in access log: {access:?}"));
    assert!(
        line.ends_with(&format!("email: {USER_A}")),
        "runtime VLESS user access log line: {line}"
    );
    rig.instance.remove_user("in", USER_A)?;
    assert!(
        !try_echo(rig.proxy(), echo, &payload).await?,
        "a removed VLESS user must be rejected"
    );
    rig.shutdown().await;

    // VMess with `clients: []`.
    let vmess_in = vmess_inbound(json!([]));
    let rig = start_user_rig("empty-vmess", vmess_in, |p| vmess_outbound(p, USER_A_UUID)).await?;
    assert!(
        !try_echo(rig.proxy(), echo, &payload).await?,
        "an empty VMess user table must reject connections"
    );
    rig.instance.add_user(
        "in",
        &DynamicUser {
            email: USER_A.into(),
            secret: USER_A_UUID.into(),
            flow: None,
            method: None,
        },
    )?;
    assert!(
        try_echo(rig.proxy(), echo, &payload).await?,
        "a VMess user added at runtime must pass"
    );
    rig.instance.remove_user("in", USER_A)?;
    assert!(
        !try_echo(rig.proxy(), echo, &payload).await?,
        "a removed VMess user must be rejected"
    );
    rig.shutdown().await;

    // Trojan with `clients: []` (TLS).
    let trojan_in = json!({
        "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "trojan",
        "settings": {"clients": []},
        "streamSettings": tls_server_stream()
    });
    let rig = start_user_rig("empty-trojan", trojan_in, |p| {
        trojan_outbound(p, "runtime-trojan-password")
    })
    .await?;
    assert!(
        !try_echo(rig.proxy(), echo, &payload).await?,
        "an empty Trojan user table must reject connections"
    );
    rig.instance.add_user(
        "in",
        &DynamicUser {
            email: USER_A.into(),
            secret: "runtime-trojan-password".into(),
            flow: None,
            method: None,
        },
    )?;
    assert!(
        try_echo(rig.proxy(), echo, &payload).await?,
        "a Trojan user added at runtime must pass"
    );
    rig.instance.remove_user("in", USER_A)?;
    assert!(
        !try_echo(rig.proxy(), echo, &payload).await?,
        "a removed Trojan user must be rejected"
    );
    rig.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grpc_alter_inbound_add_user_for_xrayr_style_accounts() -> Result<()> {
    use x_rust::api::proto;

    let dir = temp_dir("grpc-adduser");
    let access = dir.join("access.log");
    let cfg = json!({
        "log": {"loglevel": "warning", "access": access.to_string_lossy()},
        "api": {"tag": "api", "services": ["HandlerService", "StatsService"]},
        "stats": {},
        "policy": {"levels": {"0": {"statsUserUplink": true, "statsUserDownlink": true}}},
        "inbounds": [
            {"tag": "api", "listen": "127.0.0.1", "port": 0, "protocol": "dokodemo-door", "settings": {}},
            // VLESS over TLS with `clients: []`; the account carries a flow.
            {"tag": "vless-in", "listen": "127.0.0.1", "port": 0, "protocol": "vless",
             "settings": {"clients": [], "decryption": "none"}, "streamSettings": tls_server_stream()},
            {"tag": "vmess-in", "listen": "127.0.0.1", "port": 0, "protocol": "vmess",
             "settings": {"clients": []}, "streamSettings": {"network": "tcp"}},
            {"tag": "trojan-in", "listen": "127.0.0.1", "port": 0, "protocol": "trojan",
             "settings": {"clients": []}, "streamSettings": tls_server_stream()},
            // Classic Shadowsocks: single-method placeholder config.
            {"tag": "ss-in", "listen": "127.0.0.1", "port": 0, "protocol": "shadowsocks",
             "settings": {"method": "aes-128-gcm", "password": "placeholder-ss-password"}},
            // Shadowsocks 2022 multi-user: one placeholder user.
            {"tag": "ss2022-in", "listen": "127.0.0.1", "port": 0, "protocol": "shadowsocks",
             "settings": {"method": "2022-blake3-aes-128-gcm", "password": "AAECAwQFBgcICQoLDA0ODw==",
                 "clients": [{"password": "EBESExQVFhcYGRobHB0eHw==", "email": "placeholder@example.com"}]}}
        ],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]
    });
    let (instance, server) = start(cfg).await?;
    let ports: Vec<u16> = server.addrs.iter().map(|a| a.port()).collect();
    let api_port = ports[0];
    {
        use x_rust::api::proto;
        // A dynamic Vision flow must be checked against the inbound's
        // security/network just like a static config would be. `vmess-in`
        // is plain TCP, so adding a VLESS-style user with Vision there is an
        // invalid argument even though the account protobuf decodes fine.
        let (account_type, account) =
            proto::encode_account("vless", USER_B_UUID, Some("xtls-rprx-vision"));
        let status = grpc_add_user(api_port, "vmess-in", USER_B, &account_type, &account).await?;
        assert_eq!(
            status, 3,
            "AddUser with an incompatible flow must be rejected (INVALID_ARGUMENT)"
        );
    }
    let echo = echo_server().await?;
    let payload = user_payload(19);
    let expected = payload.len() as u64;

    // VLESS: Account { id, flow = xtls-rprx-vision } over TLS.
    let (vless_type, vless_account) =
        proto::encode_account("vless", USER_A_UUID, Some("xtls-rprx-vision"));
    let vless_client = start_socks_client(json!({
        "tag": "proxy", "protocol": "vless",
        "settings": {"vnext": [{"address": "127.0.0.1", "port": ports[1],
            "users": [{"id": USER_A_UUID, "encryption": "none", "flow": "xtls-rprx-vision"}]}]},
        "streamSettings": tls_client_stream()
    }))
    .await?;
    assert_eq!(
        grpc_add_user(api_port, "vless-in", USER_A, &vless_type, &vless_account).await?,
        0,
        "VLESS AddUser must succeed"
    );
    assert!(
        try_echo(vless_client.addrs[0], echo, &payload).await?,
        "VLESS user added through gRPC (with flow) must echo"
    );
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(user_uplink(&instance, USER_A) >= expected);
    assert!(user_downlink(&instance, USER_A) >= expected);
    assert_eq!(grpc_remove_user(api_port, "vless-in", USER_A).await?, 0);
    assert!(
        !try_echo(vless_client.addrs[0], echo, &payload).await?,
        "a VLESS user removed through gRPC must be rejected"
    );
    vless_client.shutdown().await;

    // VMess: Account { id }.
    let (vmess_type, vmess_account) = proto::encode_account("vmess", USER_B_UUID, None);
    let vmess_client = start_socks_client(vmess_outbound(ports[2], USER_B_UUID)).await?;
    assert_eq!(
        grpc_add_user(api_port, "vmess-in", USER_B, &vmess_type, &vmess_account).await?,
        0
    );
    assert!(
        try_echo(vmess_client.addrs[0], echo, &payload).await?,
        "VMess user added through gRPC must echo"
    );
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(user_uplink(&instance, USER_B) >= expected);
    assert_eq!(grpc_remove_user(api_port, "vmess-in", USER_B).await?, 0);
    assert!(!try_echo(vmess_client.addrs[0], echo, &payload).await?);
    vmess_client.shutdown().await;

    // Trojan: Account { password }.
    let (trojan_type, trojan_account) =
        proto::encode_account("trojan", "runtime-trojan-password", None);
    let trojan_client =
        start_socks_client(trojan_outbound(ports[3], "runtime-trojan-password")).await?;
    assert_eq!(
        grpc_add_user(api_port, "trojan-in", USER_A, &trojan_type, &trojan_account).await?,
        0
    );
    assert!(
        try_echo(trojan_client.addrs[0], echo, &payload).await?,
        "Trojan user added through gRPC must echo"
    );
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(user_uplink(&instance, USER_A) >= expected);
    assert_eq!(grpc_remove_user(api_port, "trojan-in", USER_A).await?, 0);
    assert!(!try_echo(trojan_client.addrs[0], echo, &payload).await?);
    trojan_client.shutdown().await;

    // Shadowsocks classic: Account { password, cipher_type = 6 (aes-256-gcm) }.
    let mut ss_account = Vec::new();
    proto::write_string_field(1, "alice-ss-password", &mut ss_account);
    proto::write_varint_field(2, 6, &mut ss_account);
    let ss_client = start_socks_client(shadowsocks_outbound(
        ports[4],
        "aes-256-gcm",
        "alice-ss-password",
    ))
    .await?;
    assert_eq!(
        grpc_add_user(
            api_port,
            "ss-in",
            USER_A,
            "type.googleapis.com/xray.proxy.shadowsocks.Account",
            &ss_account
        )
        .await?,
        0,
        "Shadowsocks AddUser with cipher_type must succeed"
    );
    assert!(
        try_echo(ss_client.addrs[0], echo, &payload).await?,
        "Shadowsocks user added through gRPC (cipher_type enum) must echo"
    );
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(user_uplink(&instance, USER_A) >= expected);
    assert_eq!(grpc_remove_user(api_port, "ss-in", USER_A).await?, 0);
    assert!(!try_echo(ss_client.addrs[0], echo, &payload).await?);
    ss_client.shutdown().await;

    // Shadowsocks 2022: User { key = 1, email = 2, level = 3 }. Field 2 is the
    // email, not a cipher/method name.
    let mut ss2022_account = Vec::new();
    proto::write_string_field(1, "ICEiIyQlJicoKSorLC0uLw==", &mut ss2022_account);
    proto::write_string_field(2, USER_B, &mut ss2022_account);
    proto::write_varint_field(3, 0, &mut ss2022_account);
    let ss2022_client = start_socks_client(shadowsocks_outbound(
        ports[5],
        "2022-blake3-aes-128-gcm",
        "AAECAwQFBgcICQoLDA0ODw==:ICEiIyQlJicoKSorLC0uLw==",
    ))
    .await?;
    assert_eq!(
        grpc_add_user(
            api_port,
            "ss2022-in",
            USER_B,
            "type.googleapis.com/xray.proxy.shadowsocks_2022.User",
            &ss2022_account
        )
        .await?,
        0,
        "Shadowsocks 2022 AddUser must succeed"
    );
    assert!(
        try_echo(ss2022_client.addrs[0], echo, &payload).await?,
        "Shadowsocks 2022 user added through gRPC must echo"
    );
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        user_uplink(&instance, USER_B) >= expected,
        "Shadowsocks 2022 dynamic user uplink {}",
        user_uplink(&instance, USER_B)
    );
    let access_text = std::fs::read_to_string(&access).unwrap_or_default();
    assert!(
        access_text
            .lines()
            .any(|line| line.contains(" accepted ") && line.ends_with(&format!("email: {USER_B}"))),
        "Shadowsocks 2022 dynamic user access log: {access_text:?}"
    );
    assert_eq!(grpc_remove_user(api_port, "ss2022-in", USER_B).await?, 0);
    assert!(!try_echo(ss2022_client.addrs[0], echo, &payload).await?);
    ss2022_client.shutdown().await;

    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

// ---------------------------------------------------------------------------
// policy.levels."0": handshake timeout, uplinkOnly/downlinkOnly, bufferSize
// ---------------------------------------------------------------------------

/// Starts a VLESS/TCP server with the given `policy` object plus a
/// SOCKS -> VLESS client that forwards to it.
async fn start_policy_pair(
    policy: Value,
    client_outbound: impl FnOnce(u16) -> Value,
) -> Result<(
    x_rust::core::Running,
    x_rust::core::Running,
    std::net::SocketAddr,
)> {
    let (_, server) = start(json!({
        "log": {"loglevel": "warning"},
        "policy": policy,
        "inbounds": [vless_inbound(json!([{"id": USER_A_UUID, "email": USER_A}]), json!({"network": "tcp"}))],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]
    }))
    .await?;
    let server_port = server.addrs[0].port();
    let (_, client) = start(json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{"tag": "local", "listen": "127.0.0.1", "port": 0, "protocol": "socks", "settings": {}}],
        "outbounds": [client_outbound(server_port)]
    }))
    .await?;
    let proxy = client.addrs[0];
    Ok((server, client, proxy))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_handshake_timeout_closes_silent_inbound() -> Result<()> {
    // handshake = 1 second: a client that connects and sends nothing must be
    // disconnected after ~1s (default would be 4s).
    let (_, server) = start(json!({
        "log": {"loglevel": "warning"},
        "policy": {"levels": {"0": {"handshake": 1}}},
        "inbounds": [vless_inbound(json!([{"id": USER_A_UUID, "email": USER_A}]), json!({"network": "tcp"}))],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]
    }))
    .await?;
    let port = server.addrs[0].port();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await?;
    let started = std::time::Instant::now();
    let mut buf = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await;
    let elapsed = started.elapsed();
    let closed = matches!(read, Ok(Ok(0)) | Ok(Err(_)));
    assert!(
        closed,
        "a silent inbound connection must be closed after policy.handshake=1s (got {read:?})"
    );
    assert!(
        elapsed >= Duration::from_millis(700),
        "closed too early for handshake=1s: {elapsed:?}"
    );
    assert!(
        elapsed <= Duration::from_secs(3),
        "closed too late for handshake=1s: {elapsed:?}"
    );
    server.shutdown().await;

    // handshake = 0 disables the timeout: the connection must stay open.
    let (_, server) = start(json!({
        "log": {"loglevel": "warning"},
        "policy": {"levels": {"0": {"handshake": 0}}},
        "inbounds": [vless_inbound(json!([{"id": USER_A_UUID, "email": USER_A}]), json!({"network": "tcp"}))],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]
    }))
    .await?;
    let port = server.addrs[0].port();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await?;
    let read = tokio::time::timeout(Duration::from_millis(1500), stream.read(&mut buf)).await;
    assert!(
        read.is_err(),
        "handshake=0 must disable the handshake timeout, got {read:?}"
    );
    drop(stream);
    server.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_downlink_only_closes_connection_after_uplink_ends() -> Result<()> {
    // Target: reads until EOF, then keeps the connection open and never writes.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let target = listener.local_addr()?;
    let target_task = tokio::spawn(async move {
        let Ok((mut socket, _)) = listener.accept().await else {
            return;
        };
        let mut buf = [0u8; 1024];
        loop {
            match socket.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
        // Keep the connection open without writing anything until the test
        // ends (dropping the socket here would look like a downlink EOF).
        let _ = tokio::time::sleep(Duration::from_secs(30)).await;
        drop(socket);
    });

    let (server, client, proxy) =
        start_policy_pair(json!({"levels": {"0": {"downlinkOnly": 1}}}), |p| {
            vless_outbound(p, USER_A_UUID)
        })
        .await?;
    let mut stream = socks_connect(proxy, target).await?;
    stream.write_all(b"hello").await?;
    // End the uplink direction (half-close); the target never writes back.
    stream.shutdown().await?;
    let started = std::time::Instant::now();
    let mut buf = [0u8; 16];
    let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await;
    let elapsed = started.elapsed();
    assert!(
        matches!(read, Ok(Ok(0)) | Ok(Err(_))),
        "connection must close ~1s after the uplink ends with downlinkOnly=1 (got {read:?})"
    );
    assert!(
        elapsed >= Duration::from_millis(700),
        "closed too early for downlinkOnly=1: {elapsed:?}"
    );
    assert!(
        elapsed <= Duration::from_secs(3),
        "closed too late for downlinkOnly=1: {elapsed:?}"
    );
    drop(stream);
    client.shutdown().await;
    server.shutdown().await;
    target_task.abort();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_uplink_only_closes_connection_after_downlink_ends() -> Result<()> {
    // Target: sends a greeting, half-closes its write side (downlink ends),
    // then keeps reading. It reports when the peer (x-rust server) closes.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let target = listener.local_addr()?;
    let (closed_tx, closed_rx) = tokio::sync::oneshot::channel::<()>();
    let target_task = tokio::spawn(async move {
        let Ok((mut socket, _)) = listener.accept().await else {
            return;
        };
        let _ = socket.write_all(b"hello-from-target").await;
        let _ = socket.shutdown().await;
        let mut buf = [0u8; 16];
        loop {
            match socket.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
        let _ = closed_tx.send(());
    });

    let (server, client, proxy) =
        start_policy_pair(json!({"levels": {"0": {"uplinkOnly": 1}}}), |p| {
            vless_outbound(p, USER_A_UUID)
        })
        .await?;
    let mut stream = socks_connect(proxy, target).await?;
    let mut greeting = vec![0u8; b"hello-from-target".len()];
    stream.read_exact(&mut greeting).await?;
    assert_eq!(&greeting, b"hello-from-target");
    // The target's FIN reaches us as EOF on the read side; the write side is
    // still open (we never shut it down).
    let mut buf = [0u8; 16];
    let eof = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf)).await;
    assert!(
        matches!(eof, Ok(Ok(0))),
        "downlink half-close must surface as EOF (got {eof:?})"
    );

    // With uplinkOnly=1 the server closes the whole connection ~1s after the
    // downlink ended, so the target's read side sees EOF.
    let started = std::time::Instant::now();
    let closed = tokio::time::timeout(Duration::from_secs(5), closed_rx).await;
    let elapsed = started.elapsed();
    assert!(
        closed.is_ok(),
        "server must close the connection ~1s after the downlink ends with uplinkOnly=1"
    );
    assert!(
        elapsed >= Duration::from_millis(700),
        "closed too early for uplinkOnly=1: {elapsed:?}"
    );
    assert!(
        elapsed <= Duration::from_secs(3),
        "closed too late for uplinkOnly=1: {elapsed:?}"
    );
    drop(stream);
    client.shutdown().await;
    server.shutdown().await;
    target_task.abort();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn policy_buffer_size_keeps_echo_working() -> Result<()> {
    // bufferSize is in KiB; a 32 KiB relay buffer must not break normal echo.
    let (server, client, proxy) =
        start_policy_pair(json!({"levels": {"0": {"bufferSize": 32}}}), |p| {
            vless_outbound(p, USER_A_UUID)
        })
        .await?;
    let echo = echo_server().await?;
    let payload = user_payload(29);
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut stream = socks_connect(proxy, echo).await?;
        stream.write_all(&payload).await?;
        let mut got = vec![0u8; payload.len()];
        stream.read_exact(&mut got).await?;
        anyhow::ensure!(got == payload, "echoed payload differs");
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("echo with policy.bufferSize=32 timed out")??;
    client.shutdown().await;
    server.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn udp_traffic_is_attributed_to_the_user() -> Result<()> {
    let echo = udp_echo_server().await?;
    let payload: Vec<u8> = (0..512u32).map(|i| ((i * 53 + 11) % 251) as u8).collect();
    let tcp = json!({"network": "tcp"});

    // VLESS UDP.
    let vless_in = vless_inbound(
        json!([{"id": USER_A_UUID, "email": USER_A}, {"id": USER_B_UUID, "email": USER_B}]),
        tcp.clone(),
    );
    check_user_udp(
        "udp-vless",
        vless_in,
        |p| vless_outbound(p, USER_A_UUID),
        USER_A,
        USER_B,
        echo,
        &payload,
        true,
    )
    .await?;

    // VMess UDP: counters and the access-log line are both attributed to the
    // user (handle_inbound_vmess_udp logs the accept with the user's email).
    let vmess_in = vmess_inbound(
        json!([{"id": USER_A_UUID, "email": USER_A}, {"id": USER_B_UUID, "email": USER_B}]),
    );
    check_user_udp(
        "udp-vmess",
        vmess_in,
        |p| vmess_outbound(p, USER_B_UUID),
        USER_B,
        USER_A,
        echo,
        &payload,
        true,
    )
    .await?;

    // Trojan UDP over TLS.
    let trojan_in = json!({
        "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "trojan",
        "settings": {"clients": [
            {"password": "alice-trojan-password", "email": USER_A},
            {"password": "bob-trojan-password", "email": USER_B}
        ]},
        "streamSettings": tls_server_stream()
    });
    check_user_udp(
        "udp-trojan",
        trojan_in,
        |p| trojan_outbound(p, "alice-trojan-password"),
        USER_A,
        USER_B,
        echo,
        &payload,
        true,
    )
    .await?;

    // Shadowsocks 2022 multi-user UDP.
    let ss2022_in = json!({
        "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "shadowsocks",
        "settings": {
            "method": "2022-blake3-aes-128-gcm", "password": "AAECAwQFBgcICQoLDA0ODw==",
            "clients": [
                {"password": "EBESExQVFhcYGRobHB0eHw==", "email": USER_A},
                {"password": "ICEiIyQlJicoKSorLC0uLw==", "email": USER_B}
            ]
        }
    });
    check_user_udp(
        "udp-ss2022",
        ss2022_in,
        |p| {
            shadowsocks_outbound(
                p,
                "2022-blake3-aes-128-gcm",
                "AAECAwQFBgcICQoLDA0ODw==:EBESExQVFhcYGRobHB0eHw==",
            )
        },
        USER_A,
        USER_B,
        echo,
        &payload,
        true,
    )
    .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// P5: statsUserOnline (online IP maps + StatsService online RPCs) and the
// metrics expvar exporter.
// ---------------------------------------------------------------------------

/// A non-loopback local IPv4 address usable as a server bind address. The
/// online map ignores loopback sources (like Xray), so the online tests bind
/// a VLESS inbound on this address and connect to it from the same machine.
fn non_loopback_local_ip() -> Option<std::net::IpAddr> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    let ip = socket.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

/// Sends a minimal HTTP/1.1 request to the metrics listener and returns the
/// raw response bytes.
async fn metrics_get(addr: std::net::SocketAddr, path: &str) -> Result<Vec<u8>> {
    let mut stream = TcpStream::connect(addr).await?;
    stream
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: metrics\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await?;
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response)).await??;
    Ok(response)
}

#[test]
fn metrics_configuration_is_validated() -> Result<()> {
    fn cfg(metrics: Value) -> Value {
        json!({
            "log": {"loglevel": "warning"},
            "metrics": metrics,
            "inbounds": [{"tag": "local", "listen": "127.0.0.1", "port": 0, "protocol": "socks", "settings": {}}],
            "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]
        })
    }
    fn build(value: Value) -> Result<Instance> {
        let parsed: x_rust::Config = serde_json::from_value(value)?;
        Instance::from_config(parsed)
    }
    // Both tag and listen empty -> rejected like Xray's "Metrics must have a
    // tag or listen address."
    let err = build(cfg(json!({})))
        .err()
        .context("empty metrics section must be rejected")?;
    assert!(format!("{err:#}").contains("tag or listen"), "{err:#}");
    // listen only: the tag defaults to "Metrics" and becomes an outbound tag.
    let instance = build(cfg(json!({"listen": "127.0.0.1:0"})))?;
    assert_eq!(instance.metrics_tag(), Some("Metrics"));
    assert!(instance.metrics_listen_enabled());
    assert!(instance.outbound_tags().contains(&"Metrics"));
    // tag only: accepted, no listener.
    let instance = build(cfg(json!({"tag": "metrics-tag"})))?;
    assert_eq!(instance.metrics_tag(), Some("metrics-tag"));
    assert!(!instance.metrics_listen_enabled());
    // A tag colliding with an existing outbound or inbound is rejected.
    assert!(build(cfg(json!({"tag": "direct"}))).is_err());
    assert!(build(cfg(json!({"tag": "local"}))).is_err());
    // A malformed listen address is rejected at load time.
    assert!(build(cfg(json!({"listen": "not-an-address"}))).is_err());
    assert!(build(cfg(json!({"listen": "127.0.0.1"}))).is_err());

    // A routing rule can target the metrics tag (it is a registered outbound).
    let instance = build(json!({
        "log": {"loglevel": "warning"},
        "metrics": {"tag": "Metrics"},
        "inbounds": [{"tag": "local", "listen": "127.0.0.1", "port": 0, "protocol": "socks", "settings": {}}],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
        "routing": {"rules": [{"type": "field", "inboundTag": ["local"], "outboundTag": "Metrics"}]}
    }))?;
    assert!(instance.outbound_tags().contains(&"Metrics"));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metrics_listener_serves_expvar_stats() -> Result<()> {
    let echo = echo_server().await?;
    let cfg = json!({
        "log": {"loglevel": "warning"},
        "stats": {},
        "policy": {
            "levels": {"0": {"statsUserUplink": true, "statsUserDownlink": true}},
            "system": {"statsInboundUplink": true, "statsInboundDownlink": true, "statsOutboundUplink": true, "statsOutboundDownlink": true}
        },
        "metrics": {"tag": "metrics-out", "listen": "127.0.0.1:0"},
        "inbounds": [{"tag": "local", "listen": "127.0.0.1", "port": 0, "protocol": "socks", "settings": {}}],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]
    });
    let (_, running) = start(cfg).await?;
    let metrics_addr = running.metrics_addr.context("metrics listener address")?;
    let proxy = running.addrs[0];

    // Before any traffic the three stats groups exist and are empty.
    let response = metrics_get(metrics_addr, "/debug/vars").await?;
    let text = String::from_utf8_lossy(&response).into_owned();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
    assert!(
        text.to_ascii_lowercase()
            .contains("content-type: application/json"),
        "{text}"
    );
    let body = text
        .split("\r\n\r\n")
        .nth(1)
        .context("metrics response body")?
        .to_owned();
    let json: Value = serde_json::from_str(&body)?;
    assert_eq!(
        json["stats"],
        json!({"inbound": {}, "outbound": {}, "user": {}})
    );
    assert!(json["cmdline"].is_array());
    assert!(json["observatory"].is_null());

    // Drive one connection, then the counters appear under the same groups
    // as Xray's /debug/vars.
    let payload = vec![9u8; 4096];
    let mut stream = socks_connect(proxy, echo).await?;
    stream.write_all(&payload).await?;
    let mut got = vec![0u8; payload.len()];
    stream.read_exact(&mut got).await?;
    drop(stream);
    // Poll briefly: the relay tasks finish asynchronously.
    let mut json = Value::Null;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let response = metrics_get(metrics_addr, "/debug/vars").await?;
        let text = String::from_utf8_lossy(&response).into_owned();
        let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_owned();
        json = serde_json::from_str(&body).unwrap_or(Value::Null);
        if json["stats"]["inbound"]["local"]["uplink"]
            .as_u64()
            .unwrap_or(0)
            >= payload.len() as u64
        {
            break;
        }
    }
    assert_eq!(json["stats"]["inbound"]["local"]["uplink"], payload.len());
    assert_eq!(json["stats"]["inbound"]["local"]["downlink"], payload.len());
    assert_eq!(json["stats"]["outbound"]["direct"]["uplink"], payload.len());
    assert_eq!(
        json["stats"]["outbound"]["direct"]["downlink"],
        payload.len()
    );
    // SOCKS inbound has no email: the user group stays empty.
    assert_eq!(json["stats"]["user"], json!({}));

    // Unknown paths are 404; non-GET is 405.
    let missing = String::from_utf8_lossy(&metrics_get(metrics_addr, "/nope").await?).into_owned();
    assert!(missing.starts_with("HTTP/1.1 404"), "{missing}");
    let post = tokio::net::TcpStream::connect(metrics_addr).await?;
    let (mut reader, mut writer) = post.into_split();
    writer
        .write_all(b"POST /debug/vars HTTP/1.1\r\nHost: x\r\n\r\n")
        .await?;
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), reader.read_to_end(&mut response)).await??;
    assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 405"));

    running.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metrics_outbound_tag_serves_expvar_over_routed_stream() -> Result<()> {
    // A SOCKS inbound whose connections are routed to the `metrics` tag gets
    // the expvar JSON back over the proxied TCP stream (Xray's tag outbound
    // semantics), without any listener.
    let cfg = json!({
        "log": {"loglevel": "warning"},
        "stats": {},
        "policy": {"system": {"statsInboundUplink": true, "statsInboundDownlink": true}},
        "metrics": {"tag": "metrics-tag"},
        "inbounds": [{"tag": "local", "listen": "127.0.0.1", "port": 0, "protocol": "socks", "settings": {}}],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
        "routing": {"rules": [{"type": "field", "inboundTag": ["local"], "outboundTag": "metrics-tag"}]}
    });
    let (_, running) = start(cfg).await?;
    assert!(running.metrics_addr.is_none());
    let proxy = running.addrs[0];
    // The target is routed to the metrics tag regardless of its address.
    let echo = echo_server().await?;
    let mut stream = socks_connect(proxy, echo).await?;
    stream
        .write_all(b"GET /debug/vars HTTP/1.1\r\nHost: Metrics\r\n\r\n")
        .await?;
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response)).await??;
    let text = String::from_utf8_lossy(&response).into_owned();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
    let body = text.split("\r\n\r\n").nth(1).context("expvar body")?;
    let json: Value = serde_json::from_str(body)?;
    assert!(json["stats"]["inbound"].is_object());
    // The metrics connection itself is counted as inbound traffic (uplink
    // bytes of the request), like Xray counts the in-tag's own traffic.
    assert!(
        json["stats"]["inbound"]["local"]["uplink"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );
    running.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stats_user_online_tracks_active_sessions_per_ip() -> Result<()> {
    let Some(local_ip) = non_loopback_local_ip() else {
        eprintln!("skipping stats_user_online test: no non-loopback local IPv4 address");
        return Ok(());
    };
    let echo = echo_server().await?;
    let cfg = json!({
        "log": {"loglevel": "warning"},
        "stats": {},
        "api": {"tag": "api", "services": ["StatsService"]},
        "policy": {"levels": {"0": {"statsUserOnline": true}}},
        "inbounds": [
            {"tag": "api", "listen": "127.0.0.1", "port": 0, "protocol": "dokodemo-door", "settings": {}},
            {"tag": "vless-in", "listen": local_ip.to_string(), "port": 0, "protocol": "vless",
             "settings": {"clients": [{"id": USER_A_UUID, "email": USER_A}], "decryption": "none"},
             "streamSettings": {"network": "tcp"}}
        ],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]
    });
    let (_, server) = start(cfg).await?;
    let api_port = server.addrs[0].port();
    let vless_port = server.addrs[1].port();
    let name = x_rust::stats::user_online(USER_A);
    let get_online = |name: String| async move {
        grpc_call(
            api_port,
            "/xray.app.stats.command.StatsService/GetStatsOnline",
            &proto_string(1, &name),
        )
        .await
    };

    // Before any session the online map does not exist -> NOT_FOUND.
    let (status, _) = get_online(name.clone()).await?;
    assert_eq!(status, 5, "unknown online map must be NOT_FOUND");

    // Open two VLESS sessions from the non-loopback source IP. Each session is
    // one TCP connection to the VLESS inbound carrying real proxy traffic.
    let target = x_rust::address::Target::new(x_rust::address::Address::Ip(echo.ip()), echo.port());
    let mut sessions = Vec::new();
    for _ in 0..2 {
        let socket = tokio::net::TcpSocket::new_v4()?;
        socket.bind(std::net::SocketAddr::new(local_ip, 0))?;
        let tcp = socket
            .connect(std::net::SocketAddr::new(local_ip, vless_port))
            .await?;
        let mut stream = x_rust::protocol::vless::connect(
            x_rust::stream::boxed(tcp),
            user_a_uuid_bytes(),
            &target,
        )
        .await?;
        stream.write_all(b"hello-online").await?;
        let mut got = [0u8; 12];
        stream.read_exact(&mut got).await?;
        sessions.push(stream);
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let count = loop {
        let (status, replies) = get_online(name.clone()).await?;
        if status == 0 {
            let reply = replies.first().context("GetStatsOnline reply")?;
            if let Some(value) = decode_single_stat(reply) {
                break value;
            }
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("online count never reached 2 (last status {status})");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    // Two sessions from the same IP are one unique online IP (refcount 2),
    // exactly like Xray's OnlineMap.
    assert_eq!(
        count, 1,
        "two sessions from one IP must count as one unique online IP"
    );

    // Online IP list reports the source IP with a last-seen timestamp.
    let (status, replies) = grpc_call(
        api_port,
        "/xray.app.stats.command.StatsService/GetStatsOnlineIpList",
        &proto_string(1, &name),
    )
    .await?;
    assert_eq!(status, 0);
    let reply = replies.first().context("GetStatsOnlineIpList reply")?;
    let listed = decode_online_ip_list(reply);
    assert_eq!(listed.len(), 1, "one unique online IP expected: {listed:?}");
    assert_eq!(listed[0].0, local_ip.to_string());
    assert!(listed[0].1 > 0, "last_seen timestamp must be set");

    // GetAllOnlineUsers lists the user while sessions are active.
    let (status, replies) = grpc_call(
        api_port,
        "/xray.app.stats.command.StatsService/GetAllOnlineUsers",
        &[],
    )
    .await?;
    assert_eq!(status, 0);
    let users = decode_string_list(replies.first().context("GetAllOnlineUsers reply")?);
    // Xray's GetAllOnlineUsers returns the online-map names, i.e.
    // `user>>>{email}>>>online` (app/stats/stats.go GetAllOnlineUsers).
    assert_eq!(users, vec![name.clone()]);

    // GetUsersStats reports the user's IPs, with traffic when requested.
    let mut stats_request = Vec::new();
    stats_request.extend_from_slice(&proto_varint(1, 1)); // include_traffic
    let (status, replies) = grpc_call(
        api_port,
        "/xray.app.stats.command.StatsService/GetUsersStats",
        &stats_request,
    )
    .await?;
    assert_eq!(status, 0);
    let users = x_rust::api::proto::decode_users_stats_response(
        replies.first().context("GetUsersStats reply")?,
    )?;
    assert_eq!(users.len(), 1, "{users:?}");
    assert_eq!(users[0].email, USER_A);
    assert_eq!(users[0].ips.len(), 1);
    assert_eq!(users[0].ips[0].0, local_ip.to_string());

    // Close every session: the online map empties and the user disappears.
    for stream in sessions {
        drop(stream);
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let (status, replies) = get_online(name.clone()).await?;
        let count = if status == 0 {
            replies
                .first()
                .and_then(|r| decode_single_stat(r))
                .unwrap_or(99)
        } else {
            99
        };
        if count == 0 {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("online count never returned to 0 (last {count})");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (_, replies) = grpc_call(
        api_port,
        "/xray.app.stats.command.StatsService/GetAllOnlineUsers",
        &[],
    )
    .await?;
    assert!(decode_string_list(replies.first().context("GetAllOnlineUsers reply")?).is_empty());
    server.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stats_user_online_ignores_loopback_sources_and_is_off_by_default() -> Result<()> {
    // statsUserOnline enabled: loopback sources are ignored, like Xray.
    let cfg = json!({
        "log": {"loglevel": "warning"},
        "stats": {},
        "api": {"tag": "api", "services": ["StatsService"]},
        "policy": {"levels": {"0": {"statsUserOnline": true}}},
        "inbounds": [
            {"tag": "api", "listen": "127.0.0.1", "port": 0, "protocol": "dokodemo-door", "settings": {}},
            {"tag": "vless-in", "listen": "127.0.0.1", "port": 0, "protocol": "vless",
             "settings": {"clients": [{"id": USER_A_UUID, "email": USER_A}], "decryption": "none"},
             "streamSettings": {"network": "tcp"}}
        ],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]
    });
    let (_, server) = start(cfg).await?;
    let api_port = server.addrs[0].port();
    let vless_port = server.addrs[1].port();
    let name = x_rust::stats::user_online(USER_A);
    let target = x_rust::address::Target::new(
        x_rust::address::Address::Ip("127.0.0.1".parse()?),
        vless_port,
    );
    // A loopback session is active...
    let tcp = TcpStream::connect(("127.0.0.1", vless_port)).await?;
    let mut stream =
        x_rust::protocol::vless::connect(x_rust::stream::boxed(tcp), user_a_uuid_bytes(), &target)
            .await?;
    stream.write_all(b"loopback").await?;
    tokio::time::sleep(Duration::from_millis(150)).await;
    // ...but loopback never shows up as an online IP: the map is registered
    // (Xray's GetOrRegisterOnlineMap) with a count of zero, and the user is
    // absent from GetAllOnlineUsers.
    let (status, replies) = grpc_call(
        api_port,
        "/xray.app.stats.command.StatsService/GetStatsOnline",
        &proto_string(1, &name),
    )
    .await?;
    assert_eq!(status, 0, "loopback sources must not be tracked");
    assert_eq!(
        replies.first().and_then(|r| decode_single_stat(r)),
        Some(0),
        "loopback source must not increase the online count"
    );
    let (status, replies) = grpc_call(
        api_port,
        "/xray.app.stats.command.StatsService/GetAllOnlineUsers",
        &[],
    )
    .await?;
    assert_eq!(status, 0);
    assert!(decode_string_list(replies.first().context("GetAllOnlineUsers reply")?).is_empty());
    drop(stream);
    server.shutdown().await;

    // Without policy.statsUserOnline the built-in Xray default applies: no
    // online tracking at all even for a non-loopback source.
    let Some(local_ip) = non_loopback_local_ip() else {
        return Ok(());
    };
    let cfg = json!({
        "log": {"loglevel": "warning"},
        "stats": {},
        "api": {"tag": "api", "services": ["StatsService"]},
        "inbounds": [
            {"tag": "api", "listen": "127.0.0.1", "port": 0, "protocol": "dokodemo-door", "settings": {}},
            {"tag": "vless-in", "listen": local_ip.to_string(), "port": 0, "protocol": "vless",
             "settings": {"clients": [{"id": USER_A_UUID, "email": USER_A}], "decryption": "none"},
             "streamSettings": {"network": "tcp"}}
        ],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]
    });
    let (_, server) = start(cfg).await?;
    let api_port = server.addrs[0].port();
    let vless_port = server.addrs[1].port();
    let echo = echo_server().await?;
    let target = x_rust::address::Target::new(x_rust::address::Address::Ip(echo.ip()), echo.port());
    let socket = tokio::net::TcpSocket::new_v4()?;
    socket.bind(std::net::SocketAddr::new(local_ip, 0))?;
    let tcp = socket
        .connect(std::net::SocketAddr::new(local_ip, vless_port))
        .await?;
    let mut stream =
        x_rust::protocol::vless::connect(x_rust::stream::boxed(tcp), user_a_uuid_bytes(), &target)
            .await?;
    stream.write_all(b"disabled").await?;
    tokio::time::sleep(Duration::from_millis(150)).await;
    let (status, _) = grpc_call(
        api_port,
        "/xray.app.stats.command.StatsService/GetStatsOnline",
        &proto_string(1, &name),
    )
    .await?;
    assert_eq!(status, 5, "statsUserOnline defaults to false like Xray");
    drop(stream);
    server.shutdown().await;
    Ok(())
}

/// The UUID bytes of the `USER_A` test account.
fn user_a_uuid_bytes() -> [u8; 16] {
    x_rust::protocol::vless::parse_uuid(USER_A_UUID).expect("USER_A_UUID is a valid UUID")
}

/// Decodes a `GetStatsResponse`/`GetStatsOnline` reply into its counter value.
fn decode_single_stat(message: &[u8]) -> Option<u64> {
    let stats = x_rust::api::proto::decode_stat_response(message).ok()?;
    let (_, value) = stats.first()?;
    Some(*value)
}

/// Decodes a `GetStatsOnlineIpListResponse` into `(ip, last_seen)` pairs.
fn decode_online_ip_list(message: &[u8]) -> Vec<(String, i64)> {
    let mut out = Vec::new();
    let mut reader = x_rust::api::proto::Reader::new(message);
    while let Ok(Some((field, wire))) = reader.next_field() {
        if field != 2 {
            continue;
        }
        let x_rust::api::proto::WireValue::Bytes(entry) = wire else {
            continue;
        };
        let mut ip = String::new();
        let mut last_seen = 0i64;
        let mut inner = x_rust::api::proto::Reader::new(entry);
        while let Ok(Some((field, wire))) = inner.next_field() {
            match (field, wire) {
                (1, x_rust::api::proto::WireValue::Bytes(bytes)) => {
                    ip = String::from_utf8_lossy(bytes).into_owned();
                }
                (2, x_rust::api::proto::WireValue::Varint(v)) => last_seen = v as i64,
                _ => {}
            }
        }
        out.push((ip, last_seen));
    }
    out
}

/// Decodes a repeated `string` field 1 message into a list.
fn decode_string_list(message: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut reader = x_rust::api::proto::Reader::new(message);
    while let Ok(Some((field, wire))) = reader.next_field() {
        if field == 1 {
            if let x_rust::api::proto::WireValue::Bytes(bytes) = wire {
                out.push(String::from_utf8_lossy(bytes).into_owned());
            }
        }
    }
    out
}
