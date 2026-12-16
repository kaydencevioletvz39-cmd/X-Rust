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
            ..Default::default()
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
    if let Ok(Ok(_)) = result {
        anyhow::bail!("wrong shortId unexpectedly authenticated");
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

/// XrayR-rs style TLS settings are accepted; unsupported knobs are rejected
/// with a clear error instead of being silently ignored.
#[test]
fn tls_compat_settings_are_accepted_and_unsupported_ones_rejected() -> Result<()> {
    let cert = fixture("localhost.crt");
    let key = fixture("localhost.key");
    let base = |tls: Value| -> Config {
        serde_json::from_value(json!({
            "inbounds": [{
                "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "vless",
                "settings": {"clients": [{"id": "00112233-4455-6677-8899-aabbccddeeff"}], "decryption": "none"},
                "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": tls}
            }],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        }))
        .unwrap()
    };
    let client = |tls: Value| -> Config {
        serde_json::from_value(json!({
            "inbounds": [{"tag": "local", "listen": "127.0.0.1", "port": 0, "protocol": "socks", "settings": {}}],
            "outbounds": [{
                "tag": "proxy", "protocol": "vless",
                "settings": {"vnext": [{"address": "127.0.0.1", "port": 443,
                    "users": [{"id": "00112233-4455-6677-8899-aabbccddeeff", "encryption": "none"}]}]},
                "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": tls}
            }]
        }))
        .unwrap()
    };

    // XrayR-rs generates `rejectUnknownSni: false` and `ocspStapling` on the
    // certificate; both must be accepted (previously unknown fields).
    let xrayr_style = json!({
        "rejectUnknownSni": false,
        "certificates": [{"certificateFile": cert, "keyFile": key, "ocspStapling": 3600}]
    });
    Instance::from_config(base(xrayr_style))
        .context("XrayR-rs style tlsSettings must be accepted")?;

    // Accepted compatibility knobs (some are no-ops in this build).
    let compat = json!({
        "minVersion": "1.2",
        "maxVersion": "1.3",
        "cipherSuites": "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256",
        "enableSessionResumption": false,
        "curvePreferences": ["X25519"],
        "masterKeyLog": "",
        "certificates": [{"certificateFile": cert, "keyFile": key,
            "usage": "encipherment", "oneTimeLoading": false, "buildChain": false}]
    });
    Instance::from_config(base(compat)).context("supported tlsSettings knobs must be accepted")?;

    // Inline certificate/key PEM are accepted on the server side.
    let cert_pem = std::fs::read_to_string(&cert)?;
    let key_pem = std::fs::read_to_string(&key)?;
    let inline = json!({"certificates": [{"certificate": [cert_pem], "key": [key_pem]}]});
    Instance::from_config(base(inline)).context("inline certificate/key PEM must be accepted")?;

    // Client side: disableSystemRoot and version/cipher bounds are accepted.
    let client_cfg = client(json!({
        "serverName": "localhost", "disableSystemRoot": true, "minVersion": "1.3"
    }));
    Instance::from_config(client_cfg).context("disableSystemRoot must be accepted")?;

    // Unsupported knobs fail explicitly.
    let err = match Instance::from_config(base(json!({
        "verifyPeerCertByName": "example.com",
        "certificates": [{"certificateFile": cert, "keyFile": key}]
    }))) {
        Ok(_) => panic!("verifyPeerCertByName must be rejected"),
        Err(e) => e,
    };
    let text = format!("{err:#}").to_lowercase();
    assert!(
        text.contains("verifypeercertbyname"),
        "unexpected error: {err:#}"
    );
    let err = match Instance::from_config(base(json!({
        "useSystemCA": true,
        "certificates": [{"certificateFile": cert, "keyFile": key}]
    }))) {
        Ok(_) => panic!("useSystemCA must be rejected"),
        Err(e) => e,
    };
    let text = format!("{err:#}").to_lowercase();
    assert!(
        text.contains("usesystemca") && text.contains("not supported"),
        "unexpected error: {err:#}"
    );
    // The legacy camelCase spelling (`useSystemCa`) is accepted as an alias and
    // reaches the same explicit rejection.
    let err = match Instance::from_config(base(json!({
        "useSystemCa": true,
        "certificates": [{"certificateFile": cert, "keyFile": key}]
    }))) {
        Ok(_) => panic!("useSystemCa must be rejected"),
        Err(e) => e,
    };
    let text = format!("{err:#}").to_lowercase();
    assert!(
        text.contains("usesystemca") && text.contains("not supported"),
        "unexpected error: {err:#}"
    );

    // Unknown cipher suite names are rejected.
    let err = match Instance::from_config(base(json!({
        "cipherSuites": "TLS_BOGUS",
        "certificates": [{"certificateFile": cert, "keyFile": key}]
    }))) {
        Ok(_) => panic!("unknown cipherSuites name must be rejected"),
        Err(e) => e,
    };
    let text = format!("{err:#}").to_lowercase();
    assert!(
        text.contains("cipher") || text.contains("tls_bogus"),
        "unexpected error: {err:#}"
    );

    // Version bounds rustls cannot satisfy are rejected (TLS 1.0/1.1 max).
    let err = match Instance::from_config(base(json!({
        "maxVersion": "1.1",
        "certificates": [{"certificateFile": cert, "keyFile": key}]
    }))) {
        Ok(_) => panic!("maxVersion 1.1 must be rejected"),
        Err(e) => e,
    };
    let text = format!("{err:#}");
    assert!(
        text.contains("1.2") || text.to_lowercase().contains("version"),
        "unexpected error: {err:#}"
    );
    Ok(())
}

/// VLESS/Trojan fallbacks: supported entries load; unsupported features are
/// rejected explicitly.
#[test]
fn fallback_entries_are_validated() {
    let base = |protocol: &str, fallbacks: Value| -> Config {
        serde_json::from_value(json!({
            "inbounds": [{
                "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": protocol,
                "settings": {
                    "clients": [{"id": "00112233-4455-6677-8899-aabbccddeeff", "password": "pw"}],
                    "decryption": "none",
                    "fallbacks": fallbacks
                }
            }],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        }))
        .unwrap()
    };

    // Supported default fallback and path fallback entries load.
    Instance::from_config(base(
        "vless",
        json!([
            {"dest": 8080, "name": "", "alpn": "", "path": "/api"},
            {"dest": "127.0.0.1:8081", "name": "", "alpn": "", "path": ""}
        ]),
    ))
    .context("supported VLESS fallbacks must load")
    .unwrap();

    // An empty fallback list is harmless and accepted.
    Instance::from_config(base("vless", json!([])))
        .context("VLESS with empty fallbacks should load")
        .unwrap();

    // PROXY protocol versions 1 and 2 are accepted for fallbacks.
    for xver in [1, 2] {
        Instance::from_config(base(
            "vless",
            json!([{"dest": 8080, "name": "", "alpn": "", "path": "", "xver": xver}]),
        ))
        .with_context(|| format!("fallback xver {xver} must be accepted"))
        .unwrap();
    }

    // SNI (`name`) and ALPN matching entries are accepted.
    Instance::from_config(base(
        "vless",
        json!([
            {"dest": 8080, "name": "fallback.example", "alpn": "", "path": ""},
            {"dest": 8081, "name": "", "alpn": "h2", "path": "", "xver": 1}
        ]),
    ))
    .context("named/alpn fallbacks must be accepted")
    .unwrap();

    // Unsupported fallback features fail explicitly.
    for (fallback, needle) in [
        (
            json!({"dest": 8080, "name": "", "alpn": "", "path": "", "xver": 3}),
            "xver",
        ),
        (
            json!({"dest": "not-a-host", "name": "", "alpn": "", "path": ""}),
            "dest",
        ),
    ] {
        let err = match Instance::from_config(base("vless", json!([fallback]))) {
            Ok(_) => panic!("unsupported fallback must be rejected"),
            Err(e) => e,
        };
        let text = format!("{err:#}");
        assert!(
            text.contains("fallbacks") || text.contains(needle),
            "{text}"
        );
    }

    // Trojan fallbacks use the same validation as VLESS.
    Instance::from_config(base(
        "trojan",
        json!([{"dest": 8080, "name": "", "alpn": "", "path": ""}]),
    ))
    .context("Trojan fallback must load")
    .unwrap();
    let err = match Instance::from_config(base(
        "trojan",
        json!([{"dest": 8080, "name": "", "alpn": "", "path": "", "xver": 3}]),
    )) {
        Ok(_) => panic!("unsupported Trojan fallback xver must be rejected"),
        Err(e) => e,
    };
    assert!(format!("{err:#}").contains("xver"), "{err:#}");
}

/// Inbound `sniffing` configuration is validated: XrayR-rs/Xray default
/// destOverride lists (including quic/fakedns no-ops) load; unknown fields
/// and unknown protocol names are rejected explicitly.
#[test]
fn sniffing_config_is_validated() {
    let base = |sniffing: Value| -> Config {
        serde_json::from_value(json!({
            "inbounds": [{
                "tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "vless",
                "settings": {"clients": [{"id": "00112233-4455-6677-8899-aabbccddeeff"}], "decryption": "none"},
                "sniffing": sniffing
            }],
            "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]
        }))
        .unwrap()
    };

    Instance::from_config(base(json!({
        "enabled": true,
        "destOverride": ["http", "tls", "quic", "fakedns"],
        "domainsExcluded": ["domain:example.com"],
        "ipsExcluded": ["10.0.0.0/8"],
        "routeOnly": false,
        "metadataOnly": false
    })))
    .context("XrayR-rs style sniffing config must load")
    .unwrap();

    let err = match Instance::from_config(base(json!({
        "enabled": true, "destOverride": ["bogus"]
    }))) {
        Ok(_) => panic!("unknown destOverride must be rejected"),
        Err(e) => e,
    };
    let text = format!("{err:#}");
    assert!(text.contains("bogus"), "{text}");

    // Invalid exclusion rules are configuration errors.
    let err = match Instance::from_config(base(json!({
        "enabled": true, "domainsExcluded": ["regexp:("]
    }))) {
        Ok(_) => panic!("invalid domainsExcluded regexp must be rejected"),
        Err(e) => e,
    };
    assert!(
        format!("{err:#}").contains("regexp") || format!("{err:#}").contains("example"),
        "{err:#}"
    );
    let err = match Instance::from_config(base(json!({
        "enabled": true, "ipsExcluded": ["not-an-ip"]
    }))) {
        Ok(_) => panic!("invalid ipsExcluded entry must be rejected"),
        Err(e) => e,
    };
    assert!(format!("{err:#}").contains("ip"), "{err:#}");

    let err = match Instance::from_config(base(json!({
        "enabled": true, "someFutureKnob": true
    }))) {
        Ok(_) => panic!("unknown sniffing field must be rejected"),
        Err(e) => e,
    };
    let text = format!("{err:#}");
    assert!(text.contains("someFutureKnob"), "{text}");
}
