//! Robustness / adversarial tests.
//!
//! Hostile configuration and malformed wire input must be rejected or closed
//! cleanly: never panic, never hang, and never wedge the server for the next
//! connection. Every network step is bounded by [`IO_TIMEOUT`], and the
//! handshake policy is set to one second so "silent client" cases fail fast
//! instead of waiting for a default timeout.

use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use x_rust::address::Target;
use x_rust::config::TlsSettings;
use x_rust::protocol::trojan;
use x_rust::stream::BoxStream;
use x_rust::{Config, Instance, Running};

const UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const TROJAN_PASSWORD: &str = "pw";
/// Upper bound for every network step; a hang fails the test instead of
/// blocking the suite. It has to exceed the ~2 s Windows takes to report
/// "connection refused" on a closed loopback port.
const IO_TIMEOUT: Duration = Duration::from_secs(6);
/// Delay between fragments of a deliberately split VLESS request. Seven
/// fragments stay far below the one-second handshake policy.
const FRAGMENT_DELAY: Duration = Duration::from_millis(25);

// ---------------------------------------------------------------------------
// Configuration helpers
// ---------------------------------------------------------------------------

fn fixture(name: &str) -> String {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
        .to_string_lossy()
        .into_owned()
}

fn parse_config(value: Value) -> Result<Config> {
    serde_json::from_value(value).context("test configuration must deserialize")
}

async fn start(value: Value) -> Result<(Arc<Instance>, Running)> {
    let instance = Arc::new(Instance::from_config(parse_config(value)?)?);
    let running = instance.clone().start().await.context("start instance")?;
    Ok((instance, running))
}

/// One-second handshake policy: a client that sends a plausible proxy prefix
/// and then goes silent must be disconnected after about a second, well before
/// the 10-second fallback precheck deadline.
fn policy_1s() -> Value {
    json!({"levels": {"0": {"handshake": 1, "uplinkOnly": 10, "downlinkOnly": 10}}})
}

fn vless_inbound(settings: Value, sniffing: Option<Value>) -> Value {
    let mut inbound = json!({
        "tag": "in",
        "listen": "127.0.0.1",
        "port": 0,
        "protocol": "vless",
        "settings": settings,
        "streamSettings": {"network": "tcp", "security": "none"},
    });
    if let Some(sniffing) = sniffing {
        inbound["sniffing"] = sniffing;
    }
    inbound
}

/// VLESS inbound with first-packet sniffing enabled. `routeOnly` keeps the
/// dial target at the literal requested address, so hostile payloads are
/// always relayed to the local test sink without DNS lookups.
fn sniffing_vless_config(route_only: bool) -> Value {
    json!({
        "log": {"loglevel": "error"},
        "inbounds": [vless_inbound(
            json!({"clients": [{"id": UUID}], "decryption": "none"}),
            Some(json!({
                "enabled": true,
                "destOverride": ["http", "tls"],
                "routeOnly": route_only,
            })),
        )],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"}}],
        "policy": policy_1s(),
    })
}

fn vless_fallback_config(fallback_port: u16) -> Value {
    json!({
        "log": {"loglevel": "error"},
        "inbounds": [vless_inbound(
            json!({
                "clients": [{"id": UUID}],
                "decryption": "none",
                "fallbacks": [{"dest": fallback_port, "name": "", "alpn": "", "path": ""}],
            }),
            None,
        )],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
        "policy": policy_1s(),
    })
}

fn trojan_fallback_config(fallback_port: u16) -> Value {
    let cert = fixture("localhost.crt");
    let key = fixture("localhost.key");
    json!({
        "log": {"loglevel": "error"},
        "inbounds": [{
            "tag": "in",
            "listen": "127.0.0.1",
            "port": 0,
            "protocol": "trojan",
            "settings": {
                "clients": [{"password": TROJAN_PASSWORD}],
                "fallbacks": [{"dest": fallback_port, "name": "", "alpn": "", "path": ""}],
            },
            "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {"certificates": [{"certificateFile": cert, "keyFile": key}]},
            },
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
        "policy": policy_1s(),
    })
}

// ---------------------------------------------------------------------------
// Wire helpers
// ---------------------------------------------------------------------------

fn uuid_bytes() -> [u8; 16] {
    let hex: String = UUID.chars().filter(|c| *c != '-').collect();
    let mut out = [0u8; 16];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).expect("test UUID is hex");
    }
    out
}

/// Builds a raw VLESS request (version 0, addons length 0, TCP command,
/// IPv4/IPv6 target) followed by `payload`.
fn vless_request(target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(26 + payload.len());
    out.push(0); // version
    out.extend_from_slice(&uuid_bytes());
    out.push(0); // addons length
    out.push(1); // command: TCP
    out.extend_from_slice(&target.port().to_be_bytes());
    match target.ip() {
        IpAddr::V4(ip) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(3);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(payload);
    out
}

/// FNV-1a over the bytes a sink received, so the test can check integrity (not
/// just the length) of what the server relayed.
fn checksum(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn expected_sink_reply(bytes: &[u8]) -> String {
    format!("OK:{}:{:x}", bytes.len(), checksum(bytes))
}

/// Loopback echo server: echoes every byte until the peer half-closes, then
/// shuts its write side down.
async fn echo_server() -> Result<(SocketAddr, JoinHandle<()>)> {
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

/// Accepts one connection, reads exactly `expected` bytes and then requires a
/// clean EOF (so duplicated replay bytes are detected). It replies
/// `OK:<bytes>:<checksum>`, or `ERR:<reason>`, and closes.
async fn counting_sink(expected: usize) -> Result<(SocketAddr, JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let task = tokio::spawn(async move {
        let Ok((mut socket, _)) = listener.accept().await else {
            return;
        };
        let mut buf = vec![0u8; expected];
        let reply = match tokio::time::timeout(Duration::from_secs(3), socket.read_exact(&mut buf))
            .await
        {
            Ok(Ok(_)) => {
                let mut extra = [0u8; 1];
                match tokio::time::timeout(Duration::from_secs(3), socket.read(&mut extra)).await {
                    Ok(Ok(0)) => expected_sink_reply(&buf),
                    Ok(Ok(n)) => format!("ERR:{n} unexpected extra byte(s)"),
                    Ok(Err(e)) => format!("ERR:read after payload failed: {}", e.kind()),
                    Err(_) => "ERR:timeout waiting for EOF".to_owned(),
                }
            }
            Ok(Err(e)) => format!("ERR:short payload: {}", e.kind()),
            Err(_) => "ERR:timeout waiting for the payload".to_owned(),
        };
        let _ = socket.write_all(reply.as_bytes()).await;
        let _ = socket.shutdown().await;
    });
    Ok((addr, task))
}

/// A loopback port that nothing is listening on any more: a fallback pointed
/// at it fails to connect.
async fn closed_loopback_port() -> Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    drop(listener);
    Ok(port)
}

async fn write_all_bounded(stream: &mut TcpStream, bytes: &[u8], label: &str) -> Result<()> {
    tokio::time::timeout(IO_TIMEOUT, stream.write_all(bytes))
        .await
        .with_context(|| format!("{label}: write timed out"))?
        .with_context(|| format!("{label}: write failed"))
}

async fn write_all_bounded_stream<S>(stream: &mut S, bytes: &[u8], label: &str) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    tokio::time::timeout(IO_TIMEOUT, stream.write_all(bytes))
        .await
        .with_context(|| format!("{label}: write timed out"))?
        .with_context(|| format!("{label}: write failed"))?;
    tokio::time::timeout(IO_TIMEOUT, stream.flush())
        .await
        .with_context(|| format!("{label}: flush timed out"))?
        .with_context(|| format!("{label}: flush failed"))
}

/// Reads until the peer closes the connection (clean EOF or reset), bounded by
/// [`IO_TIMEOUT`]. A timeout means the server hung.
async fn read_until_closed<S>(stream: &mut S) -> Result<Vec<u8>>
where
    S: AsyncRead + Unpin,
{
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + IO_TIMEOUT;
    loop {
        match tokio::time::timeout_at(deadline, stream.read(&mut buf)).await {
            Ok(Ok(0)) => return Ok(out),
            Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
            Ok(Err(_)) => return Ok(out),
            Err(_) => anyhow::bail!("connection stayed open for more than {IO_TIMEOUT:?}"),
        }
    }
}

/// Writes `data` in fragments cut at `cuts` (byte offsets), pausing
/// [`FRAGMENT_DELAY`] between fragments so the peer sees partial reads.
async fn write_fragmented(stream: &mut TcpStream, data: &[u8], cuts: &[usize]) -> Result<()> {
    let mut ends: Vec<usize> = cuts.iter().copied().filter(|&c| c < data.len()).collect();
    ends.push(data.len());
    let count = ends.len();
    let mut start = 0;
    for (index, end) in ends.into_iter().enumerate() {
        if end > start {
            write_all_bounded(stream, &data[start..end], "fragmented VLESS request").await?;
            stream.flush().await.context("flush fragmented request")?;
            start = end;
        }
        if index + 1 < count {
            tokio::time::sleep(FRAGMENT_DELAY).await;
        }
    }
    Ok(())
}

/// Raw TCP probe: writes `payload`, half-closes, and returns everything the
/// server sent back until it closed the connection.
async fn raw_probe(server: SocketAddr, payload: &[u8], label: &str) -> Result<Vec<u8>> {
    let mut stream = TcpStream::connect(server)
        .await
        .with_context(|| format!("{label}: connect"))?;
    write_all_bounded(&mut stream, payload, label).await?;
    stream
        .shutdown()
        .await
        .with_context(|| format!("{label}: half-close"))?;
    read_until_closed(&mut stream).await
}

/// Starts a VLESS connection to the TLS-protected Trojan inbound.
async fn trojan_tls_connect(server: SocketAddr) -> Result<BoxStream> {
    let tcp = TcpStream::connect(server)
        .await
        .context("connect to the Trojan TLS inbound")?;
    let settings = TlsSettings {
        server_name: "localhost".into(),
        allow_insecure: true,
        ..Default::default()
    };
    tokio::time::timeout(
        IO_TIMEOUT,
        x_rust::transport::tls::connect(x_rust::stream::boxed(tcp), "localhost", &settings, &[]),
    )
    .await
    .context("TLS handshake timed out")?
    .context("TLS handshake failed")
}

/// Opens a real TLS session, writes `payload` (which is not a Trojan request),
/// half-closes and returns everything the server sent back until it closed.
async fn tls_probe(server: SocketAddr, payload: &[u8], label: &str) -> Result<Vec<u8>> {
    let mut stream = trojan_tls_connect(server)
        .await
        .with_context(|| format!("{label}: TLS handshake"))?;
    write_all_bounded_stream(&mut stream, payload, label).await?;
    tokio::time::timeout(IO_TIMEOUT, stream.shutdown())
        .await
        .with_context(|| format!("{label}: half-close timed out"))?
        .with_context(|| format!("{label}: half-close failed"))?;
    read_until_closed(&mut stream).await
}

/// Asserts that the server relayed exactly `payload` to the counting sink
/// (the sink's `OK:<len>:<checksum>` reply is at the front of `got`).
fn assert_sink_reply(label: &str, got: &[u8], payload: &[u8]) -> Result<()> {
    let expected = expected_sink_reply(payload);
    let reply = String::from_utf8_lossy(got);
    anyhow::ensure!(
        reply == expected,
        "{label}: relayed payload mismatch: {reply:?} (expected {expected:?})"
    );
    Ok(())
}

/// Asserts that a TLS-layer rejection contains no application data: either the
/// connection was closed silently or the server sent a single fatal TLS alert
/// record (content type 0x15, level 2), as rustls does for a malformed
/// ClientHello.
fn assert_tls_rejection(label: &str, got: &[u8]) -> Result<()> {
    let alert_only = got.len() >= 7
        && got.len() <= 64
        && got[0] == 0x15
        && got[1] == 0x03
        && u16::from_be_bytes([got[3], got[4]]) as usize + 5 == got.len()
        && got[5] == 0x02;
    anyhow::ensure!(
        got.is_empty() || alert_only,
        "{label}: expected a clean close (or a single fatal TLS alert record), got {:?}",
        String::from_utf8_lossy(got)
    );
    Ok(())
}

/// Asserts a VLESS session response: the 2-byte VLESS header followed by the
/// sink's `OK:<len>:<checksum>` reply.
fn assert_vless_sink_reply(label: &str, got: &[u8], payload: &[u8]) -> Result<()> {
    anyhow::ensure!(
        got.len() >= 2 && got[..2] == [0, 0],
        "{label}: expected the 2-byte VLESS response header, got {:?}",
        String::from_utf8_lossy(got)
    );
    assert_sink_reply(label, &got[2..], payload)
}

/// Sends a complete VLESS request (optionally fragmented at `cuts`) targeting
/// `target`, half-closes, and asserts the payload reached a counting sink.
async fn vless_to_sink(
    server: SocketAddr,
    payload: &[u8],
    cuts: &[usize],
    label: &str,
) -> Result<()> {
    let (sink_addr, sink_task) = counting_sink(payload.len()).await?;
    let request = vless_request(sink_addr, payload);
    let mut stream = TcpStream::connect(server)
        .await
        .with_context(|| format!("{label}: connect"))?;
    if cuts.is_empty() {
        write_all_bounded(&mut stream, &request, label).await?;
    } else {
        write_fragmented(&mut stream, &request, cuts)
            .await
            .with_context(|| format!("{label}: fragmented write"))?;
    }
    stream
        .shutdown()
        .await
        .with_context(|| format!("{label}: half-close"))?;
    let got = read_until_closed(&mut stream)
        .await
        .with_context(|| format!("{label}: read"))?;
    assert_vless_sink_reply(label, &got, payload)?;
    let _ = tokio::time::timeout(Duration::from_secs(2), sink_task).await;
    Ok(())
}

fn finish_silent_close(label: &str, got: Vec<u8>, elapsed: Duration) -> Result<()> {
    anyhow::ensure!(
        got.is_empty(),
        "{label}: the server sent {:?} before closing",
        String::from_utf8_lossy(&got)
    );
    anyhow::ensure!(
        elapsed < Duration::from_secs(3),
        "{label}: connection stayed open for {elapsed:?}; the 1 s handshake policy should close it \
         long before the 10 s fallback precheck deadline"
    );
    Ok(())
}

/// Sends a partial proxy prefix and then stays silent (no FIN, no more bytes).
/// The connection must be closed by the 1-second handshake policy.
async fn expect_partial_prefix_closed(
    server: SocketAddr,
    prefix: &[u8],
    label: &str,
) -> Result<()> {
    let started = tokio::time::Instant::now();
    let mut stream = TcpStream::connect(server)
        .await
        .with_context(|| format!("{label}: connect"))?;
    write_all_bounded(&mut stream, prefix, label).await?;
    // Keep the write side open on purpose.
    let got = read_until_closed(&mut stream)
        .await
        .with_context(|| format!("{label}: read"))?;
    finish_silent_close(label, got, started.elapsed())
}

/// Same as [`expect_partial_prefix_closed`], after a real TLS handshake.
async fn expect_partial_prefix_closed_tls(
    server: SocketAddr,
    prefix: &[u8],
    label: &str,
) -> Result<()> {
    let mut stream = trojan_tls_connect(server)
        .await
        .with_context(|| format!("{label}: TLS handshake"))?;
    let started = tokio::time::Instant::now();
    write_all_bounded_stream(&mut stream, prefix, label).await?;
    // Keep the write side open on purpose.
    let got = read_until_closed(&mut stream)
        .await
        .with_context(|| format!("{label}: read"))?;
    finish_silent_close(label, got, started.elapsed())
}

// ---------------------------------------------------------------------------
// Payload corpus
// ---------------------------------------------------------------------------

/// Application payloads that try to break the HTTP/TLS first-packet sniffer.
fn hostile_payloads() -> Vec<(&'static str, Vec<u8>)> {
    let mut cases: Vec<(&'static str, Vec<u8>)> = Vec::new();

    // A TLS record header that promises 65535 bytes while only a handful of
    // handshake bytes follow.
    let mut absurd_record = vec![0x16u8, 0x03, 0x01, 0xff, 0xff];
    absurd_record.extend_from_slice(&[0x01, 0x00, 0x00, 0x00, 0x03, 0x03, 0xaa, 0xbb]);
    cases.push((
        "truncated TLS ClientHello with 16-bit length 0xffff",
        absurd_record,
    ));

    // A correctly sized record whose ClientHello handshake length claims
    // 0xffffff bytes.
    let mut absurd_handshake = vec![0x16u8, 0x03, 0x01, 0x00, 0x10, 0x01, 0xff, 0xff, 0xff];
    absurd_handshake.resize(5 + 16, 0);
    cases.push((
        "TLS ClientHello with handshake length 0xffffff",
        absurd_handshake,
    ));

    // A 64 KiB HTTP request line with no CRLF: the sniffer must stop at its
    // 32 KiB cap and replay every byte.
    let mut long_header_line = b"GET /".to_vec();
    long_header_line.resize(long_header_line.len() + 64 * 1024, b'A');
    cases.push(("64 KiB HTTP header line without CRLF", long_header_line));

    // Complete HTTP heads with malformed Host values.
    cases.push((
        "HTTP request with an empty Host header",
        b"GET /x HTTP/1.1\r\nHost: \r\n\r\n".to_vec(),
    ));
    cases.push((
        "HTTP request with control characters in Host",
        b"GET /x HTTP/1.1\r\nHost: bad\x00host\x01\x1f.example\r\n\r\n".to_vec(),
    ));
    let mut huge_host = b"GET /x HTTP/1.1\r\nHost: ".to_vec();
    huge_host.resize(huge_host.len() + 8 * 1024, b'a');
    huge_host.extend_from_slice(b".example\r\n\r\n");
    cases.push(("HTTP request with an 8 KiB Host header", huge_host));

    // Truncated HTTP head without the blank-line terminator.
    cases.push((
        "truncated HTTP request head",
        b"GET /x HTTP/1.1\r\nHost: localhost".to_vec(),
    ));

    // Bytes that start like neither HTTP nor TLS.
    let mut neither = vec![0x00u8, 0xff, 0x13, 0x37];
    neither.resize(68, 0x41);
    cases.push(("bytes that are neither HTTP nor TLS", neither));

    cases
}

/// Inputs that never authenticate as VLESS and must be closed without any
/// response.
fn unauthenticated_inputs() -> Vec<(&'static str, Vec<u8>)> {
    let mut unknown_user = vec![0u8];
    unknown_user.extend_from_slice(&[0xAB; 16]);
    unknown_user.extend_from_slice(&[0, 1, 0, 80, 1, 127, 0, 0, 1]);
    vec![
        (
            "plain HTTP request on the VLESS port",
            b"GET / HTTP/1.1\r\nHost: hostile.example\r\n\r\n".to_vec(),
        ),
        (
            "random binary garbage",
            (0..64u8)
                .map(|byte| byte.wrapping_mul(37).wrapping_add(11))
                .collect(),
        ),
        ("VLESS-framed request with an unknown UUID", unknown_user),
    ]
}

/// Non-proxy inputs that a fallback-configured inbound must handle without
/// panicking: they are relayed to the fallback destination (or dropped when it
/// is unreachable).
fn hostile_fallback_inputs() -> Vec<(&'static str, Vec<u8>)> {
    let mut absurd_record = vec![0x16u8, 0x03, 0x01, 0xff, 0xff];
    absurd_record.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]);
    let mut long_line = b"GET /".to_vec();
    long_line.resize(long_line.len() + 4096, b'A');
    vec![
        (
            "HTTP request",
            b"GET / HTTP/1.1\r\nHost: hostile.example\r\n\r\n".to_vec(),
        ),
        (
            "truncated TLS ClientHello with 16-bit length 0xffff",
            absurd_record,
        ),
        ("HTTP header line without CRLF", long_line),
        (
            "random binary garbage",
            vec![0xff, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07],
        ),
    ]
}

// ===========================================================================
// 1. Configuration validation matrix
// ===========================================================================

/// Runs one config through `Instance::from_config`, turning a panic into a
/// labelled failure, and returns the rendered error chain.
fn rejected(label: &str, value: Value) -> Result<String> {
    let config =
        parse_config(value).with_context(|| format!("{label}: config must deserialize"))?;
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        Instance::from_config(config)
    }));
    match outcome {
        Ok(Ok(_)) => anyhow::bail!("{label}: configuration was accepted but must be rejected"),
        Ok(Err(err)) => Ok(format!("{err:#}")),
        Err(_) => anyhow::bail!("{label}: Instance::from_config panicked"),
    }
}

fn expect_rejected(label: &str, value: Value, needles: &[&str]) -> Result<()> {
    let text = rejected(label, value)?;
    for needle in needles {
        anyhow::ensure!(
            text.contains(needle),
            "{label}: error message {text:?} does not mention {needle:?}"
        );
    }
    Ok(())
}

#[test]
fn config_rejects_hostile_sniffing_and_fallback_settings() -> Result<()> {
    let vless_settings = || json!({"clients": [{"id": UUID}], "decryption": "none"});
    let direct = || json!([{"tag": "direct", "protocol": "freedom", "settings": {}}]);

    // --- sniffing ---
    let sniffing_cases = [
        (
            "invalid domainsExcluded regexp",
            json!({"enabled": true, "domainsExcluded": ["regexp:("]}),
            &["domainsExcluded", "regexp"][..],
        ),
        (
            "invalid ipsExcluded IP",
            json!({"enabled": true, "ipsExcluded": ["not-an-ip"]}),
            &["ipsExcluded", "ip"][..],
        ),
        (
            "unknown destOverride protocol",
            json!({"enabled": true, "destOverride": ["http", "bogus"]}),
            &["destOverride", "bogus"][..],
        ),
        (
            "unknown sniffing field",
            json!({"enabled": true, "someFutureKnob": true}),
            &["someFutureKnob"][..],
        ),
        (
            "invalid domainsExcluded geosite-style entry",
            json!({"enabled": true, "domainsExcluded": ["full:ok", "regexp:["]}),
            &["domainsExcluded"][..],
        ),
    ];
    for (label, sniffing, needles) in sniffing_cases {
        let value = json!({
            "log": {"loglevel": "error"},
            "inbounds": [vless_inbound(vless_settings(), Some(sniffing))],
            "outbounds": direct(),
        });
        expect_rejected(label, value, needles)?;
    }

    // --- fallbacks ---
    let fallback_cases: [(&str, Value, &[&str]); 7] = [
        (
            "fallback dest port 0",
            json!([{"dest": 0, "name": "", "alpn": "", "path": ""}]),
            &["fallback", "port", "zero"],
        ),
        (
            "fallback dest \"127.0.0.1:0\"",
            json!([{"dest": "127.0.0.1:0"}]),
            &["fallback", "port", "zero"],
        ),
        (
            "fallback dest with an invalid host",
            json!([{"dest": "not-a-host"}]),
            &["fallback dest"],
        ),
        (
            "fallback dest port out of range",
            json!([{"dest": "127.0.0.1:70000"}]),
            &["fallback dest", "port"],
        ),
        (
            "fallback xver 3",
            json!([{"dest": 8080, "xver": 3}]),
            &["xver"],
        ),
        (
            "fallback type udp",
            json!([{"dest": 8080, "type": "udp"}]),
            &["type", "udp", "tcp"],
        ),
        (
            "fallback with an unsupported field",
            json!([{"dest": 8080, "someFutureKnob": 1}]),
            &["unsupported field", "someFutureKnob"],
        ),
    ];
    for (label, fallbacks, needles) in fallback_cases {
        let settings = json!({
            "clients": [{"id": UUID}],
            "decryption": "none",
            "fallbacks": fallbacks,
        });
        let value = json!({
            "log": {"loglevel": "error"},
            "inbounds": [vless_inbound(settings, None)],
            "outbounds": direct(),
        });
        expect_rejected(label, value, needles)?;
    }

    // The same fallback validation applies to Trojan inbounds.
    let value = json!({
        "log": {"loglevel": "error"},
        "inbounds": [{
            "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "trojan",
            "settings": {
                "clients": [{"password": TROJAN_PASSWORD}],
                "fallbacks": [{"dest": 8080, "xver": 3}],
            },
        }],
        "outbounds": direct(),
    });
    expect_rejected("Trojan fallback xver 3", value, &["xver"])?;
    Ok(())
}

#[test]
fn config_rejects_hostile_selector_fallback_and_load_balance_outbounds() -> Result<()> {
    let inbound = || {
        json!([{
            "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "socks", "settings": {},
        }])
    };
    let direct = || json!({"tag": "direct", "protocol": "freedom", "settings": {}});

    // (protocol, settings, needles)
    let cases: Vec<(&str, &str, Value, &[&str])> = vec![
        (
            "selector empty outbounds",
            "selector",
            json!({"outbounds": []}),
            &["non-empty", "outbounds"],
        ),
        (
            "selector empty entry",
            "selector",
            json!({"outbounds": [""]}),
            &["empty", "outbounds[0]"],
        ),
        (
            "selector duplicate tag",
            "selector",
            json!({"outbounds": ["direct", "direct"]}),
            &["duplicate", "direct"],
        ),
        (
            "selector self-reference",
            "selector",
            json!({"outbounds": ["sel"]}),
            &["cannot delegate to itself", "sel"],
        ),
        (
            "selector unknown tag",
            "selector",
            json!({"outbounds": ["ghost"]}),
            &["unknown outbound tag", "ghost"],
        ),
        (
            "selector default not listed",
            "selector",
            json!({"outbounds": ["direct"], "default": "ghost"}),
            &["default", "ghost", "not listed"],
        ),
        (
            "selector default is not a string",
            "selector",
            json!({"outbounds": ["direct"], "default": 7}),
            &["default", "string"],
        ),
        (
            "fallback empty outbounds",
            "fallback",
            json!({"outbounds": []}),
            &["non-empty", "outbounds"],
        ),
        (
            "fallback duplicate tag",
            "fallback",
            json!({"outbounds": ["direct", "direct"]}),
            &["duplicate"],
        ),
        (
            "fallback self-reference",
            "fallback",
            json!({"outbounds": ["fb"]}),
            &["cannot delegate to itself"],
        ),
        (
            "fallback unknown tag",
            "fallback",
            json!({"outbounds": ["ghost"]}),
            &["unknown outbound tag"],
        ),
        (
            "fallback default on a non-selector",
            "fallback",
            json!({"outbounds": ["direct"], "default": "direct"}),
            &["default", "only valid on selector"],
        ),
        (
            "load-balance empty outbounds",
            "load-balance",
            json!({"outbounds": []}),
            &["non-empty", "outbounds"],
        ),
        (
            "load-balance duplicate tag",
            "load-balance",
            json!({"outbounds": ["direct", "direct"]}),
            &["duplicate"],
        ),
        (
            "load-balance self-reference",
            "load-balance",
            json!({"outbounds": ["lb"]}),
            &["cannot delegate to itself"],
        ),
        (
            "load-balance unknown tag",
            "load-balance",
            json!({"outbounds": ["ghost"]}),
            &["unknown outbound tag"],
        ),
        (
            "load-balance default on a non-selector",
            "load-balance",
            json!({"outbounds": ["direct"], "default": "direct"}),
            &["default", "only valid on selector"],
        ),
    ];
    for (label, protocol, settings, needles) in cases {
        // The delegating outbound's own tag is what the self-reference cases use.
        let tag = match protocol {
            "selector" => "sel",
            "fallback" => "fb",
            _ => "lb",
        };
        let value = json!({
            "log": {"loglevel": "error"},
            "inbounds": inbound(),
            "outbounds": [
                direct(),
                {"tag": tag, "protocol": protocol, "settings": settings},
            ],
        });
        expect_rejected(label, value, needles)?;
    }
    Ok(())
}

#[test]
fn config_rejects_hostile_routing_rules() -> Result<()> {
    let outbounds = || {
        json!([
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "block", "protocol": "blackhole", "settings": {}},
        ])
    };
    let inbound = || {
        json!([{
            "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "socks", "settings": {},
        }])
    };
    let routing = |rules: Value| {
        json!({
            "log": {"loglevel": "error"},
            "inbounds": inbound(),
            "outbounds": outbounds(),
            "routing": {"rules": rules},
        })
    };

    let cases: Vec<(&str, Value, &[&str])> = vec![
        (
            "rule with an unsupported field (vlessRoute)",
            json!([{"domain": ["example.com"], "vlessRoute": "1", "outboundTag": "direct"}]),
            &["unsupported field", "vlessRoute"],
        ),
        (
            "rule with no conditions",
            json!([{"outboundTag": "direct"}]),
            &["no supported condition"],
        ),
        (
            "rule with an invalid user regexp",
            json!([{"user": ["regexp:("], "outboundTag": "direct"}]),
            &["invalid user regexp"],
        ),
        (
            "rule with an invalid attrs regexp",
            json!([{"attrs": {"x-custom": "regexp:("}, "outboundTag": "direct"}]),
            &["invalid regexp", "attrs", "x-custom"],
        ),
        (
            "rule with an invalid bare attrs regexp",
            json!([{"attrs": {":method": "["}, "outboundTag": "direct"}]),
            &["invalid regexp", "attrs"],
        ),
        (
            "rule with non-object attrs",
            json!([{"attrs": ["x-custom"], "outboundTag": "direct"}]),
            &["attrs must be an object"],
        ),
        (
            "rule with a non-string attrs value",
            json!([{"attrs": {"x-custom": 5}, "outboundTag": "direct"}]),
            &["must be a string", "x-custom"],
        ),
        (
            "rule with an empty attrs key",
            json!([{"attrs": {" ": "x"}, "outboundTag": "direct"}]),
            &["empty key"],
        ),
        (
            "rule with an unknown outbound tag",
            json!([{"domain": ["example.com"], "outboundTag": "ghost"}]),
            &["unknown outbound tag", "ghost"],
        ),
        (
            "rule with an invalid domain regexp",
            json!([{"domain": ["regexp:("], "outboundTag": "direct"}]),
            &["invalid regexp", "domain"],
        ),
        (
            "rule with an invalid ip entry",
            json!([{"ip": ["not-an-ip"], "outboundTag": "direct"}]),
            &["invalid ip rule", "not-an-ip"],
        ),
        (
            "rule with an invalid port range",
            json!([{"port": "90-80", "outboundTag": "direct"}]),
            &["port", "reversed"],
        ),
    ];
    for (label, rules, needles) in cases {
        expect_rejected(label, routing(rules), needles)?;
    }

    // Unknown domainStrategy is also a configuration error, not a silent fallback.
    let value = json!({
        "log": {"loglevel": "error"},
        "inbounds": inbound(),
        "outbounds": outbounds(),
        "routing": {"domainStrategy": "Bogus", "rules": []},
    });
    expect_rejected(
        "unknown domainStrategy",
        value,
        &["domainStrategy", "bogus"],
    )?;
    Ok(())
}

// ===========================================================================
// 2. Hostile wire inputs
// ===========================================================================

/// Sniffing-enabled VLESS inbound: hostile application payloads (sent after a
/// successful VLESS authentication) must be sniffed without panicking, relayed
/// intact, and the connection must end cleanly. Traffic that never
/// authenticates gets no response.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hostile_payloads_after_vless_auth_are_relayed_or_closed_without_panic() -> Result<()> {
    let (_instance, running) = start(sniffing_vless_config(true)).await?;
    let server = running.addrs[0];

    for (label, payload) in hostile_payloads() {
        vless_to_sink(server, &payload, &[], label)
            .await
            .with_context(|| format!("hostile payload case: {label}"))?;
    }

    for (label, bytes) in unauthenticated_inputs() {
        let got = raw_probe(server, &bytes, label)
            .await
            .with_context(|| format!("unauthenticated case: {label}"))?;
        anyhow::ensure!(
            got.is_empty(),
            "{label}: unauthenticated input received a response: {:?}",
            String::from_utf8_lossy(&got)
        );
    }

    // The sniffing inbound is still healthy after all the hostile traffic.
    vless_to_sink(
        server,
        b"sniffing-inbound-still-healthy",
        &[],
        "health probe after hostile payloads",
    )
    .await?;
    running.shutdown().await;
    Ok(())
}

/// Control case for the sniffing inbound: destOverride still works for a valid
/// request, while a malformed (empty) Host is simply not sniffed and the
/// literal target is dialed instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sniffed_host_override_applies_to_valid_requests_but_not_to_malformed_ones() -> Result<()> {
    let (echo_addr, echo_task) = echo_server().await?;
    let value = json!({
        "log": {"loglevel": "error"},
        "inbounds": [vless_inbound(
            json!({"clients": [{"id": UUID}], "decryption": "none"}),
            Some(json!({"enabled": true, "destOverride": ["http", "tls"]})),
        )],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"}},
            {"tag": "block", "protocol": "blackhole", "settings": {}},
        ],
        // The sniffed Host `localhost` matches this rule; the original IP
        // target (the echo server) never does.
        "routing": {"rules": [{"domain": ["full:localhost"], "outboundTag": "block"}]},
        "policy": policy_1s(),
    });
    let (_instance, running) = start(value).await?;
    let server = running.addrs[0];

    // A valid HTTP Host is sniffed, overrides the route target, and is routed
    // to the blackhole outbound: closed without a response.
    let blocked = format!(
        "GET /blocked HTTP/1.1\r\nHost: localhost:{}\r\n\r\n",
        echo_addr.port()
    );
    let got = raw_probe(
        server,
        &vless_request(echo_addr, blocked.as_bytes()),
        "Host: localhost",
    )
    .await
    .context("sniffed Host: localhost")?;
    anyhow::ensure!(
        got.is_empty(),
        "a sniffed Host: localhost must be routed to the blackhole outbound, got {:?}",
        String::from_utf8_lossy(&got)
    );

    // An empty Host cannot be sniffed: no override, so the literal echo IP is
    // dialed and the request is relayed unchanged.
    let no_host = "GET /no-host HTTP/1.1\r\nHost: \r\n\r\n";
    let got = raw_probe(
        server,
        &vless_request(echo_addr, no_host.as_bytes()),
        "empty Host",
    )
    .await
    .context("empty Host")?;
    anyhow::ensure!(
        got.len() >= 2 && got[..2] == [0, 0],
        "missing VLESS response header for the empty-Host request: {:?}",
        String::from_utf8_lossy(&got)
    );
    anyhow::ensure!(
        &got[2..] == no_host.as_bytes(),
        "the empty-Host request must reach the echo server unchanged, got {:?}",
        String::from_utf8_lossy(&got[2..])
    );

    running.shutdown().await;
    echo_task.abort();
    Ok(())
}

/// Fallback-configured VLESS inbound: non-proxy bytes and partial prefixes are
/// relayed to the fallback destination intact (the default entry matches every
/// request), and the server keeps serving valid clients.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vless_fallback_inbound_relays_hostile_non_proxy_bytes_without_panic() -> Result<()> {
    let cases: Vec<(&str, Vec<u8>)> = {
        let mut cases = hostile_fallback_inputs();
        // A partial HTTP prefix followed by EOF.
        cases.push(("partial HTTP prefix then EOF", b"GET ".to_vec()));
        // A complete 17-byte VLESS-looking prefix for an unknown user: the
        // precheck must treat it as non-VLESS and relay it to the fallback.
        let mut unknown_user = vec![0u8];
        unknown_user.extend_from_slice(&[0xAB; 16]);
        unknown_user.extend_from_slice(b"unknown-user-tail");
        cases.push(("VLESS-looking prefix with an unknown UUID", unknown_user));
        cases
    };

    for (label, payload) in &cases {
        let (sink_addr, sink_task) = counting_sink(payload.len()).await?;
        let (_instance, running) = start(vless_fallback_config(sink_addr.port())).await?;
        let got = raw_probe(running.addrs[0], payload, label)
            .await
            .with_context(|| format!("VLESS fallback case: {label}"))?;
        assert_sink_reply(label, &got, payload)?;
        let _ = tokio::time::timeout(Duration::from_secs(2), sink_task).await;
        running.shutdown().await;
    }

    // A partial prefix that still looks like a VLESS request is not sent to the
    // fallback destination; the 1 s handshake policy closes it.
    let fallback_port = closed_loopback_port().await?;
    let (echo_addr, echo_task) = echo_server().await?;
    let (_instance, running) = start(vless_fallback_config(fallback_port)).await?;
    let server = running.addrs[0];

    expect_partial_prefix_closed(
        server,
        &[0u8, 0x11, 0x22, 0x33, 0x44],
        "partial VLESS prefix then silence (fallback inbound)",
    )
    .await?;

    let got = raw_probe(
        server,
        &[0u8, 0x01, 0x02, 0x03],
        "partial VLESS prefix then EOF",
    )
    .await
    .context("partial VLESS prefix then EOF")?;
    anyhow::ensure!(
        got.is_empty(),
        "a partial VLESS prefix then EOF must not be answered, got {:?}",
        String::from_utf8_lossy(&got)
    );

    // The same inbound still authenticates a valid VLESS request.
    let payload = b"vless-after-hostile-fallback-probes";
    let mut stream = TcpStream::connect(server).await?;
    write_all_bounded(
        &mut stream,
        &vless_request(echo_addr, payload),
        "valid VLESS probe",
    )
    .await?;
    stream.shutdown().await?;
    let got = read_until_closed(&mut stream)
        .await
        .context("valid VLESS after hostile probes")?;
    let mut expected = vec![0u8, 0u8];
    expected.extend_from_slice(payload);
    anyhow::ensure!(
        got == expected,
        "valid VLESS after hostile probes mismatch: {:?}",
        String::from_utf8_lossy(&got)
    );

    echo_task.abort();
    running.shutdown().await;
    Ok(())
}

/// Fallback-configured Trojan inbound (TLS): hostile bytes at the TLS layer are
/// closed, non-Trojan bytes over a real TLS session are relayed to the
/// fallback destination, a silent partial password prefix is closed by the
/// handshake policy, and a valid Trojan client still works afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trojan_fallback_inbound_survives_hostile_wire_inputs() -> Result<()> {
    // (1) Over a real TLS session, every hostile payload is relayed intact to
    // the fallback sink and the connection ends cleanly.
    for (label, payload) in hostile_payloads() {
        let (sink_addr, sink_task) = counting_sink(payload.len()).await?;
        let (_instance, running) = start(trojan_fallback_config(sink_addr.port())).await?;
        let got = tls_probe(running.addrs[0], &payload, label)
            .await
            .with_context(|| format!("Trojan over-TLS hostile payload: {label}"))?;
        assert_sink_reply(label, &got, &payload)?;
        let _ = tokio::time::timeout(Duration::from_secs(2), sink_task).await;
        running.shutdown().await;
    }

    let (echo_addr, echo_task) = echo_server().await?;
    let fallback_port = closed_loopback_port().await?;
    let (_instance, running) = start(trojan_fallback_config(fallback_port)).await?;
    let server = running.addrs[0];

    // (2) Raw hostile bytes at the TLS layer never reach the fallback path.
    // rustls answers a malformed ClientHello with a fatal TLS alert and closes;
    // no application payload or proxy response may come back.
    let mut plain = TcpStream::connect(server).await?;
    let http = b"GET / HTTP/1.1\r\nHost: hostile.example\r\n\r\n";
    write_all_bounded(&mut plain, http, "plain HTTP on the Trojan TLS port").await?;
    let got = read_until_closed(&mut plain)
        .await
        .context("plain HTTP on the Trojan TLS port")?;
    assert_tls_rejection("plain HTTP on the Trojan TLS port", &got)?;

    let started = tokio::time::Instant::now();
    let mut absurd = TcpStream::connect(server).await?;
    write_all_bounded(
        &mut absurd,
        &[
            0x16, 0x03, 0x01, 0xff, 0xff, 0x01, 0x00, 0x00, 0x04, 0x03, 0x03, 0x00, 0x00,
        ],
        "absurd TLS record on the Trojan port",
    )
    .await?;
    // No half-close: the record claims 65535 bytes, so the TLS handshake must
    // be cut off by the 1 s transport handshake policy.
    let got = read_until_closed(&mut absurd)
        .await
        .context("absurd TLS record on the Trojan port")?;
    assert_tls_rejection("absurd TLS record on the Trojan port", &got)?;
    anyhow::ensure!(
        started.elapsed() < Duration::from_secs(3),
        "an absurd TLS record kept the connection open for {:?}",
        started.elapsed()
    );

    // (3) After a real TLS handshake, a partial but plausible Trojan password
    // prefix followed by silence is closed by the 1 s handshake policy.
    expect_partial_prefix_closed_tls(
        server,
        b"0123456789",
        "partial Trojan password prefix then silence",
    )
    .await?;

    // (4) A valid Trojan client still reaches the echo server.
    let stream = trojan_tls_connect(server).await?;
    let target = Target::from_host_port("127.0.0.1", echo_addr.port());
    let mut stream = trojan::connect(stream, TROJAN_PASSWORD, &target)
        .await
        .context("build a Trojan request")?;
    let payload = b"trojan-inbound-still-healthy";
    write_all_bounded_stream(&mut stream, payload, "valid Trojan request").await?;
    let mut got = vec![0u8; payload.len()];
    tokio::time::timeout(IO_TIMEOUT, stream.read_exact(&mut got))
        .await
        .context("valid Trojan echo timed out")?
        .context("valid Trojan echo failed")?;
    anyhow::ensure!(
        got == payload,
        "valid Trojan echo mismatch: {:?}",
        String::from_utf8_lossy(&got)
    );
    drop(stream);

    echo_task.abort();
    running.shutdown().await;
    Ok(())
}

/// Both fallback flavours with a fallback destination that is a closed loopback
/// port: attacker bytes must end in a clean close without a response, and a
/// valid client must still work on the same instance afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unreachable_fallback_destination_closes_cleanly_and_keeps_server_alive() -> Result<()> {
    let (echo_addr, echo_task) = echo_server().await?;

    let dead_vless = closed_loopback_port().await?;
    let (_vless_instance, vless_running) = start(vless_fallback_config(dead_vless)).await?;
    let vless_server = vless_running.addrs[0];

    let dead_trojan = closed_loopback_port().await?;
    let (_trojan_instance, trojan_running) = start(trojan_fallback_config(dead_trojan)).await?;
    let trojan_server = trojan_running.addrs[0];

    // Windows reports "connection refused" on a closed loopback port only after
    // about two seconds, so every hostile probe runs concurrently: the wall time
    // stays at roughly one refused connect while all inputs are still exercised.
    let mut probes = Vec::new();
    for (label, garbage) in hostile_fallback_inputs() {
        let vless_garbage = garbage.clone();
        probes.push(tokio::spawn(async move {
            let got = raw_probe(vless_server, &vless_garbage, label)
                .await
                .with_context(|| format!("VLESS unreachable-fallback case: {label}"))?;
            anyhow::ensure!(
                got.is_empty(),
                "{label}: an unreachable VLESS fallback must end in a clean close, got {:?}",
                String::from_utf8_lossy(&got)
            );
            Ok::<(), anyhow::Error>(())
        }));
        probes.push(tokio::spawn(async move {
            let got = tls_probe(trojan_server, &garbage, label)
                .await
                .with_context(|| format!("Trojan unreachable-fallback case: {label}"))?;
            anyhow::ensure!(
                got.is_empty(),
                "{label}: an unreachable Trojan fallback must end in a clean close, got {:?}",
                String::from_utf8_lossy(&got)
            );
            Ok::<(), anyhow::Error>(())
        }));
    }
    for probe in probes {
        probe
            .await
            .context("unreachable-fallback probe panicked")??;
    }

    // Both instances are still healthy: valid clients keep working.
    let payload = b"vless-after-dead-fallback";
    let mut stream = TcpStream::connect(vless_server).await?;
    write_all_bounded(
        &mut stream,
        &vless_request(echo_addr, payload),
        "valid VLESS after dead fallback",
    )
    .await?;
    stream.shutdown().await?;
    let got = read_until_closed(&mut stream)
        .await
        .context("valid VLESS after dead fallback")?;
    let mut expected = vec![0u8, 0u8];
    expected.extend_from_slice(payload);
    anyhow::ensure!(
        got == expected,
        "valid VLESS after a dead fallback mismatch: {:?}",
        String::from_utf8_lossy(&got)
    );

    let stream = trojan_tls_connect(trojan_server).await?;
    let target = Target::from_host_port("127.0.0.1", echo_addr.port());
    let mut stream = trojan::connect(stream, TROJAN_PASSWORD, &target)
        .await
        .context("build a Trojan request after a dead fallback")?;
    let payload = b"trojan-after-dead-fallback";
    write_all_bounded_stream(&mut stream, payload, "valid Trojan after dead fallback").await?;
    let mut got = vec![0u8; payload.len()];
    tokio::time::timeout(IO_TIMEOUT, stream.read_exact(&mut got))
        .await
        .context("valid Trojan echo after dead fallback timed out")?
        .context("valid Trojan echo after dead fallback failed")?;
    anyhow::ensure!(
        got == payload,
        "valid Trojan after a dead fallback mismatch: {:?}",
        String::from_utf8_lossy(&got)
    );
    drop(stream);

    vless_running.shutdown().await;
    trojan_running.shutdown().await;
    echo_task.abort();
    Ok(())
}

/// A partial VLESS prefix on the sniffing inbound is closed by the 1 s
/// handshake policy (silence) or by the protocol parser (EOF), never held open,
/// and the inbound keeps serving afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn partial_vless_prefix_is_closed_by_the_handshake_policy() -> Result<()> {
    let (_instance, running) = start(sniffing_vless_config(true)).await?;
    let server = running.addrs[0];

    let got = raw_probe(server, &[0u8, 0x01, 0x02], "partial VLESS prefix then EOF")
        .await
        .context("partial VLESS prefix then EOF")?;
    anyhow::ensure!(
        got.is_empty(),
        "a partial VLESS prefix then EOF must not be answered, got {:?}",
        String::from_utf8_lossy(&got)
    );

    expect_partial_prefix_closed(
        server,
        &[0u8, 0x11, 0x22, 0x33, 0x44],
        "partial VLESS prefix then silence",
    )
    .await?;

    vless_to_sink(
        server,
        b"healthy-after-partial-prefixes",
        &[],
        "health probe after partial prefixes",
    )
    .await?;
    running.shutdown().await;
    Ok(())
}

/// A VLESS request delivered in small fragments with delays still authenticates
/// — on a plain sniffing inbound and on a fallback-configured inbound, where
/// the fallback precheck must replay the partial prefix it peeked instead of
/// handing it to the fallback destination.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fragmented_vless_requests_still_authenticate() -> Result<()> {
    // Split points inside a 26-byte VLESS header + payload: version | UUID
    // half | UUID half | addons length | command | port | address type + IP.
    let cuts = [1usize, 9, 17, 18, 19, 21, 23];
    let payload = b"fragmented-vless-request-payload";

    let (_instance, running) = start(sniffing_vless_config(true)).await?;
    vless_to_sink(
        running.addrs[0],
        payload,
        &cuts,
        "fragmented request on the sniffing inbound",
    )
    .await?;
    running.shutdown().await;

    let dead = closed_loopback_port().await?;
    let (_instance, running) = start(vless_fallback_config(dead)).await?;
    vless_to_sink(
        running.addrs[0],
        payload,
        &cuts,
        "fragmented request on the fallback inbound",
    )
    .await?;
    running.shutdown().await;
    Ok(())
}
