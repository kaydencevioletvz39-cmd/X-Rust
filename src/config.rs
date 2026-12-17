use anyhow::{bail, Result};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct LogConfig {
    #[serde(default = "default_log_level")]
    pub loglevel: String,
    /// Access log output path (consumed by the control plane).
    #[serde(default)]
    pub access: String,
    /// Error log output path (consumed by the control plane).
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
    /// Xray `metrics` section: expvar-compatible JSON exporter.
    #[serde(default)]
    pub metrics: Option<MetricsConfig>,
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
    /// Xray-compatible inbound sniffing (`sniffing` section).
    #[serde(default)]
    pub sniffing: Option<SniffingConfig>,
}

/// Xray-compatible sniffing configuration (first-packet HTTP/TLS detection).
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SniffingConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Protocols allowed to override the route destination: `http`, `tls`
    /// (`https` / `ssl` are accepted as aliases).
    #[serde(default)]
    pub dest_override: Vec<String>,
    #[serde(default)]
    pub domains_excluded: Vec<String>,
    #[serde(default)]
    pub ips_excluded: Vec<String>,
    /// Accepted for Xray compatibility; metadata sniffing (FakeDNS) is not
    /// implemented, so enabling this alone has no effect.
    #[serde(default)]
    pub metadata_only: bool,
    /// When true the sniffed domain affects routing only, not the dial target.
    #[serde(default)]
    pub route_only: bool,
    /// Unknown sniffing fields are captured so validation can reject them
    /// explicitly instead of silently ignoring configuration.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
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
    /// Xray `sendThrough`: source IP to bind outgoing sockets to.
    #[serde(default)]
    pub send_through: Option<String>,
    #[serde(default)]
    pub stream_settings: Option<StreamSettings>,
    #[serde(default)]
    pub mux: Option<MuxConfig>,
}

/// Xray `MuxConfig` (`outbounds[].mux`). `concurrency < 0` disables mux,
/// `xudpConcurrency < 0` sends UDP outside mux, and `xudpProxyUDP443`
/// controls what happens to UDP/443 (`reject` by default).
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct MuxConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub concurrency: i32,
    #[serde(default)]
    pub xudp_concurrency: i32,
    #[serde(default, rename = "xudpProxyUDP443")]
    pub xudp_proxy_udp443: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RoutingConfig {
    #[serde(default)]
    pub domain_strategy: String,
    #[serde(default)]
    pub rules: Vec<RoutingRule>,
    /// Xray `routing.balancers`: named outbound groups selected by a routing
    /// rule's `balancerTag`.
    #[serde(default)]
    pub balancers: Vec<BalancerConfig>,
}

/// One entry of `routing.balancers` (Xray's `conf.BalancingRule`).
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct BalancerConfig {
    /// Balancer tag referenced by routing rules (`balancerTag`).
    #[serde(default, deserialize_with = "deserialize_string_or_null")]
    pub tag: String,
    /// Outbound tag prefixes; every outbound whose tag starts with one of
    /// them is a candidate (Xray's `StringList` form: a string or an array).
    #[serde(default, deserialize_with = "deserialize_string_list")]
    pub selector: Vec<String>,
    /// Balancing strategy (`random`, `roundRobin`, `leastLoad`, `leastPing`);
    /// an empty or missing `type` means `random` in Xray.
    #[serde(default, deserialize_with = "deserialize_balancer_strategy")]
    pub strategy: StrategyConfig,
    /// Outbound used when no selector matches any outbound.
    #[serde(default)]
    pub fallback_tag: Option<String>,
    /// Unknown balancer fields are captured so validation can reject them
    /// explicitly instead of silently ignoring a typo such as `fallbacktag`.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// `routing.balancers[].strategy`.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct StrategyConfig {
    #[serde(
        rename = "type",
        default,
        deserialize_with = "deserialize_string_or_null"
    )]
    pub kind: String,
    /// Strategy settings (Xray's `strategy.settings`). Only `leastLoad` uses
    /// them upstream; this build validates the shape and ignores the contents.
    #[serde(default)]
    pub settings: Option<Value>,
}

/// Xray's Go JSON decoder leaves a string field at its zero value when the
/// JSON value is `null`; accept `null` as `""` for the same reason.
pub fn deserialize_string_or_null<'de, D>(d: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(d)?.unwrap_or_default())
}

/// `strategy` may be omitted or `null` (both mean the default strategy); a
/// present value must be an object with `type` / `settings`.
fn deserialize_balancer_strategy<'de, D>(d: D) -> Result<StrategyConfig, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<StrategyConfig>::deserialize(d)?.unwrap_or_default())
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
    /// Any other fields from the rule object (`source`, `protocol`, `user`,
    /// `attrs`, ...), plus `balancerTag` which names a balancer from
    /// `routing.balancers` for rules without `outboundTag`. `type` is
    /// accepted and ignored; the rest are rejected by the router at build
    /// time instead of being silently dropped (a rule with only unsupported
    /// conditions would otherwise match all traffic).
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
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
    #[serde(default)]
    pub http_settings: Option<HttpSettings>,
    #[serde(default)]
    pub xhttp_settings: Option<XhttpSettings>,
    #[serde(default)]
    pub splithttp_settings: Option<XhttpSettings>,
    #[serde(default)]
    pub kcp_settings: Option<KcpSettings>,
    #[serde(default)]
    pub quic_settings: Option<QuicSettings>,
    #[serde(default)]
    pub ds_settings: Option<DsSettings>,
    #[serde(default)]
    pub finalmask: Option<FinalmaskSettings>,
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
    /// Xray `rejectUnknownSni`: reject handshakes whose SNI is not a DNS name
    /// of the configured certificate.
    #[serde(default)]
    pub reject_unknown_sni: bool,
    /// Xray `minVersion` / `maxVersion` ("1.2" / "1.3"; rustls supports TLS
    /// 1.2 and 1.3 only).
    #[serde(default)]
    pub min_version: String,
    #[serde(default)]
    pub max_version: String,
    /// Xray `cipherSuites`: colon-separated cipher suite names.
    #[serde(default)]
    pub cipher_suites: String,
    /// Client side: do not load the built-in root store.
    #[serde(default)]
    pub disable_system_root: bool,
    /// Accepted for Xray config compatibility (rustls manages resumption).
    #[serde(default)]
    pub enable_session_resumption: bool,
    /// Accepted for Xray config compatibility (rustls selects its own curves).
    #[serde(default)]
    pub curve_preferences: Vec<String>,
    /// Accepted for Xray config compatibility (key logging is not implemented).
    #[serde(default)]
    pub master_key_log: String,
    /// Xray `verifyPeerCertByName`: not supported by this build.
    #[serde(default)]
    pub verify_peer_cert_by_name: String,
    /// Xray `useSystemCA`: not supported by this build.
    #[serde(default, rename = "useSystemCA", alias = "useSystemCa")]
    pub use_system_ca: bool,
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
    /// Inline PEM certificate chain (`certificate` in Xray's config).
    #[serde(default)]
    pub certificate: Vec<String>,
    /// Inline PEM private key (`key` in Xray's config).
    #[serde(default)]
    pub key: Vec<String>,
    /// Xray certificate `usage` ("encipherment" by default).
    #[serde(default)]
    pub usage: String,
    /// Xray `ocspStapling` interval; accepted for compatibility, stapling is
    /// not performed.
    #[serde(default)]
    pub ocsp_stapling: u64,
    /// Xray `oneTimeLoading`; accepted for compatibility.
    #[serde(default)]
    pub one_time_loading: bool,
    /// Xray `buildChain`; accepted for compatibility.
    #[serde(default)]
    pub build_chain: bool,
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

/// Accepts either `"value"` or `["value", ...]` (Xray's StringList form).
pub fn deserialize_string_list<'de, D>(d: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize;
    let value = Value::deserialize(d)?;
    match value {
        Value::Null => Ok(Vec::new()),
        Value::String(s) => Ok(vec![s]),
        Value::Array(items) => items
            .into_iter()
            .map(|item| match item {
                Value::String(s) => Ok(s),
                other => Err(serde::de::Error::custom(format!(
                    "expected string, found {other}"
                ))),
            })
            .collect(),
        other => Err(serde::de::Error::custom(format!(
            "expected string or string list, found {other}"
        ))),
    }
}

/// Header maps accept `{"k": "v"}` and `{"k": ["v1", "v2"]}` (joined by ", ").
pub fn deserialize_header_map<'de, D>(d: D) -> Result<HashMap<String, String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize;
    let raw = HashMap::<String, Value>::deserialize(d)?;
    let mut out = HashMap::new();
    for (k, v) in raw {
        let joined = match v {
            Value::Null => continue,
            Value::String(s) => s,
            Value::Array(items) => {
                let mut parts = Vec::new();
                for item in items {
                    match item {
                        Value::String(s) => parts.push(s),
                        other => {
                            return Err(serde::de::Error::custom(format!(
                                "header \"{k}\": expected string, found {other}"
                            )))
                        }
                    }
                }
                parts.join(", ")
            }
            other => {
                return Err(serde::de::Error::custom(format!(
                    "header \"{k}\": expected string or string list, found {other}"
                )))
            }
        };
        out.insert(k, joined);
    }
    Ok(out)
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct HttpSettings {
    #[serde(default)]
    pub path: String,
    #[serde(default, deserialize_with = "deserialize_string_list")]
    pub host: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_header_map")]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub method: String,
    #[serde(flatten)]
    pub unknown: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RangeConfig {
    pub from: i64,
    pub to: i64,
}

impl<'de> serde::Deserialize<'de> for RangeConfig {
    /// Accepts Xray's `Int32Range` JSON forms: `"from-to"`, a plain integer,
    /// and (as an extension) an object `{"from": N, "to": M}`.
    fn deserialize<D>(d: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error as _;
        let value = Value::deserialize(d)?;
        match value {
            Value::Number(n) => {
                let v = n
                    .as_i64()
                    .ok_or_else(|| D::Error::custom("range must be an integer"))?;
                Ok(RangeConfig { from: v, to: v })
            }
            Value::String(s) => {
                let s = s.trim();
                if let Some((a, b)) = s.split_once('-') {
                    let from: i64 = a
                        .trim()
                        .parse()
                        .map_err(|_| D::Error::custom(format!("invalid range {s:?}")))?;
                    let to: i64 = b
                        .trim()
                        .parse()
                        .map_err(|_| D::Error::custom(format!("invalid range {s:?}")))?;
                    Ok(RangeConfig { from, to })
                } else {
                    let v: i64 = s
                        .parse()
                        .map_err(|_| D::Error::custom(format!("invalid range {s:?}")))?;
                    Ok(RangeConfig { from: v, to: v })
                }
            }
            Value::Object(map) => {
                let from = map.get("from").and_then(Value::as_i64).unwrap_or(0);
                let to = map.get("to").and_then(Value::as_i64).unwrap_or(0);
                Ok(RangeConfig { from, to })
            }
            other => Err(D::Error::custom(format!(
                "range must be \"from-to\", an integer, or {{\"from\":N,\"to\":M}}, found {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct XhttpSettings {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub mode: String,
    #[serde(default, deserialize_with = "deserialize_header_map")]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub x_padding_bytes: Option<RangeConfig>,
    #[serde(default)]
    pub sc_max_each_post_bytes: Option<RangeConfig>,
    #[serde(default)]
    pub sc_min_posts_interval_ms: Option<RangeConfig>,
    #[serde(default)]
    pub max_concurrent_uploads: Option<i64>,
    #[serde(default)]
    pub max_upload_size: Option<i64>,
    #[serde(default)]
    pub no_grpc_header: bool,
    #[serde(default)]
    pub no_sse_header: bool,
    #[serde(default)]
    pub extra: Option<Box<XhttpSettings>>,
    #[serde(flatten)]
    pub unknown: BTreeMap<String, Value>,
}

impl XhttpSettings {
    /// Xray's `extra` object replaces the outer object wholesale, then
    /// `host`, `path` and `mode` are copied back from the outer object.
    pub fn effective(&self) -> XhttpSettings {
        match &self.extra {
            Some(extra) => {
                let mut e = (**extra).clone();
                e.host = self.host.clone();
                e.path = self.path.clone();
                e.mode = self.mode.clone();
                e.extra = None;
                e
            }
            None => {
                let mut c = self.clone();
                c.extra = None;
                c
            }
        }
    }

    pub fn unknown_fields(&self) -> Vec<String> {
        let mut names: Vec<String> = self.unknown.keys().cloned().collect();
        if let Some(extra) = &self.extra {
            names.extend(extra.unknown_fields());
        }
        names
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct HeaderConfig {
    #[serde(rename = "type", default)]
    pub kind: String,
    #[serde(default)]
    pub domain: String,
    #[serde(flatten)]
    pub unknown: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct KcpSettings {
    #[serde(default)]
    pub mtu: Option<u32>,
    #[serde(default)]
    pub tti: Option<u32>,
    #[serde(default)]
    pub uplink_capacity: Option<u32>,
    #[serde(default)]
    pub downlink_capacity: Option<u32>,
    #[serde(default)]
    pub congestion: Option<bool>,
    #[serde(default)]
    pub read_buffer_size: Option<u32>,
    #[serde(default)]
    pub write_buffer_size: Option<u32>,
    #[serde(default)]
    pub cwnd_multiplier: Option<u32>,
    #[serde(default)]
    pub max_sending_window: Option<u32>,
    #[serde(default)]
    pub header: Option<HeaderConfig>,
    #[serde(default)]
    pub seed: Option<String>,
    #[serde(flatten)]
    pub unknown: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct QuicSettings {
    #[serde(default)]
    pub security: String,
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub header: Option<HeaderConfig>,
    #[serde(default, deserialize_with = "deserialize_string_list")]
    pub alpn: Vec<String>,
    #[serde(flatten)]
    pub unknown: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DsSettings {
    #[serde(default)]
    pub path: String,
    #[serde(rename = "abstract", default)]
    pub abstract_ns: bool,
    #[serde(default)]
    pub padding: bool,
    #[serde(flatten)]
    pub unknown: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct FinalmaskSettings {
    #[serde(default)]
    pub tcp: Vec<FinalmaskItem>,
    #[serde(default)]
    pub udp: Vec<FinalmaskItem>,
    #[serde(flatten)]
    pub unknown: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct FinalmaskItem {
    #[serde(rename = "type", default)]
    pub kind: String,
    #[serde(default)]
    pub settings: Value,
    #[serde(flatten)]
    pub unknown: BTreeMap<String, Value>,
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
/// `infra/conf/api.go:28-43` service list. Xray compares the configured names
/// case-insensitively and silently ignores names outside this list; use
/// [`canonical_api_service`] for that lookup.
pub const API_SERVICES: [&str; 6] = [
    "ReflectionService",
    "HandlerService",
    "LoggerService",
    "StatsService",
    "ObservatoryService",
    "RoutingService",
];

/// Canonical name of an `api.services` entry, or `None` when the entry is not
/// one of Xray's known API services.
///
/// Xray's `APIConfig.Build` (`infra/conf/api.go:28-43`) switches on
/// `strings.ToLower(s)` over the six service names (Reflection, Handler,
/// Logger, Stats, Observatory, Routing) and has no default arm: unknown names
/// are ignored, not rejected, so a standard Xray config loads unmodified.
/// Comparing `ReflectionService` case-insensitively against that list gives
/// this build the same matching behaviour; services it does not implement are
/// still returned so the control plane can answer UNIMPLEMENTED for them.
pub fn canonical_api_service(name: &str) -> Option<&'static str> {
    let lowered = name.to_ascii_lowercase();
    API_SERVICES
        .iter()
        .copied()
        .find(|service| service.eq_ignore_ascii_case(&lowered))
}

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
    pub system: Option<PolicySystem>,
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
    /// Xray's `Policy` struct uses plain Go booleans: a configured level that
    /// omits a switch leaves it false.
    pub fn stats_user_uplink_enabled(&self) -> bool {
        self.stats_user_uplink.unwrap_or(false)
    }

    pub fn stats_user_downlink_enabled(&self) -> bool {
        self.stats_user_downlink.unwrap_or(false)
    }

    pub fn stats_user_online_enabled(&self) -> bool {
        self.stats_user_online.unwrap_or(false)
    }
}

/// `policy.system` traffic switches. Like Xray's `SystemPolicy`, every switch
/// defaults to false when the object or the field is omitted.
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
        self.stats_inbound_uplink.unwrap_or(false)
    }

    pub fn stats_inbound_downlink_enabled(&self) -> bool {
        self.stats_inbound_downlink.unwrap_or(false)
    }

    pub fn stats_outbound_uplink_enabled(&self) -> bool {
        self.stats_outbound_uplink.unwrap_or(false)
    }

    pub fn stats_outbound_downlink_enabled(&self) -> bool {
        self.stats_outbound_downlink.unwrap_or(false)
    }
}

/// Top-level `metrics` section (Xray-core `MetricsConfig`).
///
/// `listen` starts an HTTP server exposing `/debug/vars`; `tag` registers a
/// pseudo-outbound with that tag so a routing rule can send an inbound's
/// traffic to the exporter. At least one of the two must be set, and an empty
/// `tag` defaults to `"Metrics"` when `listen` is present (same rules as
/// Xray's `infra/conf/metrics.go`).
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct MetricsConfig {
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub listen: String,
}

impl MetricsConfig {
    /// Validates and normalizes the section: `None` when both fields are
    /// empty, the effective tag otherwise.
    pub fn effective_tag(&self) -> Result<String> {
        if self.listen.trim().is_empty() && self.tag.trim().is_empty() {
            bail!("Metrics must have a tag or listen address.");
        }
        if self.tag.trim().is_empty() {
            Ok("Metrics".to_owned())
        } else {
            Ok(self.tag.trim().to_owned())
        }
    }
}
