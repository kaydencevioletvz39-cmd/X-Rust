use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use x_rust::config::{Certificate, RealitySettings, TlsSettings};
use x_rust::transport::{reality, tls};
use x_rust::{Config, Instance};

fn fixture(name: &str) -> String {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
        .to_string_lossy()
        .into_owned()
}

fn tls_server_settings() -> TlsSettings {
    TlsSettings {
        certificates: vec![Certificate {
            certificate_file: fixture("localhost.crt"),
            key_file: fixture("localhost.key"),
            extra: Default::default(),
        }],
        ..Default::default()
    }
}

async fn tls_echo_server() -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let config = Arc::new(tls::build_server_config(&tls_server_settings(), &[])?);
    let task = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let config = config.clone();
            tokio::spawn(async move {
                let Ok(stream) = tls::accept(x_rust::stream::boxed(socket), config).await else {
                    return;
                };
                let (mut reader, mut writer) = tokio::io::split(stream);
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });
    Ok((addr, task))
}

fn reality_server_config(dest_port: u16) -> Config {
    serde_json::from_value(json!({
        "inbounds": [{
            "tag": "in",
            "listen": "127.0.0.1",
            "port": 0,
            "protocol": "vless",
            "settings": {"clients": [{"id": "00112233-4455-6677-8899-aabbccddeeff"}], "decryption": "none"},
            "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": {
                    "show": false,
                    "dest": format!("127.0.0.1:{dest_port}"),
                    "xver": 0,
                    "serverNames": ["localhost"],
                    "privateKey": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
                    "shortIds": ["0123456789abcdef"],
                    "maxTimeDiff": 0
                }
            }
        }],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]
    }))
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reality_fallback_mirrors_plain_tls_to_dest() -> Result<()> {
    let (dest_addr, _dest_task) = tls_echo_server().await?;
    let server = Arc::new(Instance::from_config(reality_server_config(
        dest_addr.port(),
    ))?);
    let running = server.start().await?;
    let addr = running.addrs[0];
    let mut client_tls = TlsSettings {
        server_name: "localhost".into(),
        allow_insecure: true,
        ..Default::default()
    };
    client_tls.extra.clear();
    let stream = tokio::time::timeout(
        Duration::from_secs(10),
        tls::connect(
            Box::new(TcpStream::connect(addr).await?),
            "localhost",
            &client_tls,
            &[],
        ),
    )
    .await
    .context("fallback TLS handshake timed out")??;
    let mut stream = stream;
    stream.write_all(b"fallback-ping").await?;
    stream.flush().await?;
    let mut got = [0u8; 13];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut got))
        .await
        .context("fallback echo timed out")??;
    assert_eq!(&got, b"fallback-ping");
    drop(stream);
    running.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reality_wrong_short_id_is_not_accepted() -> Result<()> {
    let (dest_addr, _dest_task) = tls_echo_server().await?;
    let server = Arc::new(Instance::from_config(reality_server_config(
        dest_addr.port(),
    ))?);
    let running = server.start().await?;
    let addr = running.addrs[0];
    let settings = RealitySettings {
        public_key: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8".into(),
        short_id: "ffffffffffffffff".into(),
        server_name: "localhost".into(),
        fingerprint: "chrome".into(),
        spider_x: "/".into(),
        ..Default::default()
    };
    let target = x_rust::address::Target::from_host_port("127.0.0.1", addr.port());
    let result = tokio::time::timeout(
        Duration::from_secs(10),
        reality::connect(&target, &settings),
    )
    .await;
    match result {
        Ok(Ok(_)) => anyhow::bail!("wrong shortId unexpectedly authenticated"),
        Ok(Err(_)) | Err(_) => {}
    }
    running.shutdown().await;
    Ok(())
}

#[test]
fn security_config_validation_rejects_unsupported_combinations() -> Result<()> {
    fn expect_err(config: Config) -> anyhow::Error {
        match Instance::from_config(config) {
            Ok(_) => panic!("configuration unexpectedly accepted"),
            Err(e) => e,
        }
    }
    let base = |stream: Value| -> Config {
        serde_json::from_value(json!({
            "inbounds": [{
                "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "vless",
                "settings": {"clients": [{"id": "00112233-4455-6677-8899-aabbccddeeff", "flow": "xtls-rprx-vision"}]},
                "streamSettings": stream
            }],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        }))
        .unwrap()
    };
    // Vision requires TLS or REALITY on raw TCP.
    let err = expect_err(base(json!({"network": "tcp", "security": "none"})));
    assert!(format!("{err:#}").contains("requires security"), "{err:#}");
    // ECH is rejected at check time.
    let err = expect_err(base(json!({
        "network": "tcp", "security": "tls",
        "tlsSettings": {
            "certificates": [{"certificateFile": fixture("localhost.crt"), "keyFile": fixture("localhost.key")}],
            "ech": {"configList": ["abc"]}
        }
    })));
    assert!(format!("{err:#}").contains("ECH"), "{err:#}");
    // Unknown TLS fields are not silently ignored.
    let err = expect_err(base(json!({
        "network": "tcp", "security": "tls",
        "tlsSettings": {
            "certificates": [{"certificateFile": fixture("localhost.crt"), "keyFile": fixture("localhost.key")}],
            "unknownFutureKnob": true
        }
    })));
    assert!(format!("{err:#}").contains("unknownFutureKnob"), "{err:#}");
    // reality without realitySettings fails explicitly.
    let err = expect_err(base(json!({"network": "tcp", "security": "reality"})));
    assert!(format!("{err:#}").contains("realitySettings"), "{err:#}");
    Ok(())
}
