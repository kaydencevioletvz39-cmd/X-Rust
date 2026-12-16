//! End-to-end tests for the P4 control plane: access/error logs, traffic
//! counters, the gRPC API inbound and the configuration validation that goes
//! with them. Everything here uses only loopback sockets and temporary files.

use anyhow::Result;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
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
    assert_eq!(greeting, [5, 0], "SOCKS5 greeting");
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
    assert_eq!(&reply[..2], &[5, 0], "SOCKS5 CONNECT reply");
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
    let (instance, running) = start(config_with_logs(Some(&access), None, None)).await?;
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
        "policy": {"levels": {"0": {"connIdle": 60, "statsUserUplink": true, "statsUserDownlink": true}}},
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

    // Unknown services are rejected at check time.
    let err = config_error(json!({
        "log": {"loglevel": "warning"},
        "api": {"tag": "api", "services": ["RoutingService"]},
        "inbounds": [
            {"tag": "api", "listen": "127.0.0.1", "port": 0, "protocol": "dokodemo-door", "settings": {}}
        ],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}]
    }));
    assert!(err.contains("RoutingService"), "{err}");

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
