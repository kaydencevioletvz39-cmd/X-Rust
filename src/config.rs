use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct LogConfig {
    #[serde(default = "default_log_level")]
    pub loglevel: String,
}

fn default_log_level() -> String {
    "info".into()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Config {
    #[serde(default)]
    pub log: LogConfig,
    #[serde(default)]
    pub inbounds: Vec<InboundConfig>,
    #[serde(default)]
    pub outbounds: Vec<OutboundConfig>,
    #[serde(default)]
    pub routing: RoutingConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InboundConfig {
    pub tag: Option<String>,
    #[serde(default = "default_listen")]
    pub listen: String,
    pub port: u16,
    pub protocol: String,
    #[serde(default)]
    pub settings: Value,
    #[serde(default)]
    pub stream_settings: Option<StreamSettings>,
}

fn default_listen() -> String {
    "127.0.0.1".into()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OutboundConfig {
    pub tag: Option<String>,
    pub protocol: String,
    #[serde(default)]
    pub settings: Value,
    #[serde(default)]
    pub stream_settings: Option<StreamSettings>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RoutingConfig {
    #[serde(default)]
    pub domain_strategy: String,
    #[serde(default)]
    pub rules: Vec<RoutingRule>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RoutingRule {
    #[serde(default)]
    pub domain: Vec<String>,
    #[serde(default)]
    pub ip: Vec<String>,
    #[serde(default)]
    pub port: Option<Value>,
    #[serde(default)]
    pub network: String,
    #[serde(default)]
    pub inbound_tag: Vec<String>,
    #[serde(default)]
    pub outbound_tag: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct StreamSettings {
    #[serde(default)]
    pub network: String,
    #[serde(default)]
    pub security: String,
    #[serde(default)]
    pub tls_settings: Option<TlsSettings>,
    #[serde(default)]
    pub reality_settings: Option<RealitySettings>,
    #[serde(default)]
    pub ws_settings: Option<WsSettings>,
    #[serde(default)]
    pub httpupgrade_settings: Option<HttpUpgradeSettings>,
    #[serde(default)]
    pub grpc_settings: Option<GrpcSettings>,
}

impl StreamSettings {
    pub fn network(&self) -> &str {
        match self.network.as_str() {
            "" | "tcp" | "raw" => "tcp",
            other => other,
        }
    }

    pub fn security(&self) -> &str {
        if self.security.is_empty() {
            "none"
        } else {
            &self.security
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct TlsSettings {
    #[serde(default)]
    pub server_name: String,
    #[serde(default)]
    pub allow_insecure: bool,
    #[serde(default)]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub certificates: Vec<Certificate>,
    /// uTLS ClientHello profile: chrome / firefox / ios / android / safari /
    /// randomized. Empty keeps the rustls ClientHello.
    #[serde(default)]
    pub fingerprint: String,
    /// `pinnedPeerCertSha256` (hex, comma-separated leaf SHA-256 hashes).
    #[serde(default)]
    pub pinned_peer_cert_sha256: String,
    /// Xray's ECH object. This build does not implement ECH and rejects a
    /// non-empty value at configuration validation time.
    #[serde(default)]
    pub ech: Option<Value>,
    /// Unknown TLS fields are recorded so validation can reject them instead
    /// of silently ignoring security-relevant options.
    #[serde(flatten)]
    pub extra: HashMap<String, Value>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RealitySettings {
    // Client side fields.
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub short_id: String,
    #[serde(default)]
    pub server_name: String,
    #[serde(default)]
    pub fingerprint: String,
    #[serde(default)]
    pub spider_x: String,
    // Server side fields.
    #[serde(default)]
    pub dest: Option<Value>,
    #[serde(default)]
    pub target: Option<Value>,
    #[serde(default)]
    pub server_names: Vec<String>,
    #[serde(default)]
    pub private_key: String,
    #[serde(default)]
    pub short_ids: Vec<String>,
    #[serde(default)]
    pub max_time_diff: u64,
    #[serde(default)]
    pub min_client_ver: String,
    #[serde(default)]
    pub max_client_ver: String,
    #[serde(default)]
    pub xver: u64,
    #[serde(default)]
    pub show: bool,
    #[serde(flatten)]
    pub extra: HashMap<String, Value>,
}

pub type RealityClientSettings = RealitySettings;
pub type RealityServerSettings = RealitySettings;

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Certificate {
    #[serde(default)]
    pub certificate_file: String,
    #[serde(default)]
    pub key_file: String,
    #[serde(flatten)]
    pub extra: HashMap<String, Value>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct WsSettings {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct HttpUpgradeSettings {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GrpcSettings {
    #[serde(default)]
    pub service_name: String,
    #[serde(default)]
    pub authority: String,
    #[serde(default)]
    pub multi_mode: bool,
}

pub fn json_str<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str).filter(|s| !s.is_empty())
}

pub fn json_u16(v: &Value, key: &str) -> Option<u16> {
    v.get(key)
        .and_then(Value::as_u64)
        .and_then(|n| u16::try_from(n).ok())
}

pub fn json_array<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v.get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}
