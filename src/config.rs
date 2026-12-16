use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct LogConfig {
    #[serde(default = "default_log_level")]
    pub loglevel: String,
    #[serde(default)]
    pub access: String,
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub dns_log: bool,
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
    #[serde(default)]
    pub api: Option<ApiConfig>,
    #[serde(default)]
    pub stats: Option<StatsConfig>,
    #[serde(default)]
    pub policy: Option<PolicyConfig>,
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
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Certificate {
    #[serde(default)]
    pub certificate_file: String,
    #[serde(default)]
    pub key_file: String,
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

/// Names accepted in `api.services`, matching Xray-core's
/// `infra/conf/api.go` whitelist.
pub const API_SERVICES: [&str; 3] = ["HandlerService", "LoggerService", "StatsService"];

/// Top-level `api` section. Xray exposes the control-plane gRPC service on
/// the inbound whose tag matches `api.tag` (normally a `dokodemo-door`
/// inbound). `listen`/`port` are accepted as an extension: when `port` is
/// non-zero and no inbound carries `api.tag`, an implicit API listener is
/// created on `listen:port`.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ApiConfig {
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub listen: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub services: Vec<String>,
}

impl ApiConfig {
    /// Inbound tag that hosts the API, defaulting to `"api"` like Xray.
    pub fn tag(&self) -> &str {
        if self.tag.is_empty() {
            "api"
        } else {
            &self.tag
        }
    }

    /// Listen address used when `api.port` is set, defaulting to loopback.
    pub fn listen(&self) -> &str {
        if self.listen.is_empty() {
            "127.0.0.1"
        } else {
            &self.listen
        }
    }
}

/// Top-level `stats` section. Its presence enables traffic counters; Xray's
/// section has no fields of its own.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct StatsConfig {}

/// Top-level `policy` section (timeouts and stats switches).
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct PolicyConfig {
    #[serde(default)]
    pub levels: HashMap<String, PolicyLevel>,
    #[serde(default)]
    pub system: PolicySystem,
}

/// One `policy.levels."<n>"` entry. All fields are optional; missing ones
/// fall back to Xray's defaults (see `stats::PolicySettings`). Only level 0
/// is modelled because this build does not assign users to levels.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct PolicyLevel {
    #[serde(default)]
    pub handshake: Option<u32>,
    #[serde(default)]
    pub conn_idle: Option<u32>,
    #[serde(default)]
    pub uplink_only: Option<u32>,
    #[serde(default)]
    pub downlink_only: Option<u32>,
    #[serde(default)]
    pub stats_user_uplink: Option<bool>,
    #[serde(default)]
    pub stats_user_downlink: Option<bool>,
    #[serde(default)]
    pub stats_user_online: Option<bool>,
    #[serde(default)]
    pub buffer_size: Option<u32>,
}

impl PolicyLevel {
    pub fn stats_user_uplink_enabled(&self) -> bool {
        self.stats_user_uplink.unwrap_or(true)
    }

    pub fn stats_user_downlink_enabled(&self) -> bool {
        self.stats_user_downlink.unwrap_or(true)
    }
}

/// `policy.system` traffic switches; Xray defaults all four to true.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct PolicySystem {
    #[serde(default)]
    pub stats_inbound_uplink: Option<bool>,
    #[serde(default)]
    pub stats_inbound_downlink: Option<bool>,
    #[serde(default)]
    pub stats_outbound_uplink: Option<bool>,
    #[serde(default)]
    pub stats_outbound_downlink: Option<bool>,
}

impl PolicySystem {
    pub fn stats_inbound_uplink_enabled(&self) -> bool {
        self.stats_inbound_uplink.unwrap_or(true)
    }

    pub fn stats_inbound_downlink_enabled(&self) -> bool {
        self.stats_inbound_downlink.unwrap_or(true)
    }

    pub fn stats_outbound_uplink_enabled(&self) -> bool {
        self.stats_outbound_uplink.unwrap_or(true)
    }

    pub fn stats_outbound_downlink_enabled(&self) -> bool {
        self.stats_outbound_downlink.unwrap_or(true)
    }
}
