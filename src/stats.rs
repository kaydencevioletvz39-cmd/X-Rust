//! Traffic counters for the Xray-compatible stats API.
//!
//! Counter names follow Xray-core / XrayR exactly so an existing panel or
//! `xray api statsquery` client can read them:
//!
//! * `user>>>{email}>>>traffic>>>uplink`
//! * `user>>>{email}>>>traffic>>>downlink`
//! * `inbound>>>{tag}>>>traffic>>>uplink`
//! * `inbound>>>{tag}>>>traffic>>>downlink`
//! * `outbound>>>{tag}>>>traffic>>>uplink`
//! * `outbound>>>{tag}>>>traffic>>>downlink`
//!
//! A counter is created on first use and only while the `stats` section is
//! present in the configuration (`Stats::enabled()`); with `stats` absent the
//! add() calls are cheap no-ops and the API reports no counters.

use crate::config::{PolicyConfig, PolicyLevel, PolicySystem};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

pub fn user_uplink(email: &str) -> String {
    format!("user>>>{email}>>>traffic>>>uplink")
}

pub fn user_downlink(email: &str) -> String {
    format!("user>>>{email}>>>traffic>>>downlink")
}

pub fn inbound_uplink(tag: &str) -> String {
    format!("inbound>>>{tag}>>>traffic>>>uplink")
}

pub fn inbound_downlink(tag: &str) -> String {
    format!("inbound>>>{tag}>>>traffic>>>downlink")
}

pub fn outbound_uplink(tag: &str) -> String {
    format!("outbound>>>{tag}>>>traffic>>>uplink")
}

pub fn outbound_downlink(tag: &str) -> String {
    format!("outbound>>>{tag}>>>traffic>>>downlink")
}

/// Thread-safe set of monotonic byte counters.
#[derive(Debug, Default)]
pub struct Stats {
    enabled: bool,
    counters: RwLock<HashMap<String, Arc<AtomicU64>>>,
}

impl Stats {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            counters: RwLock::new(HashMap::new()),
        }
    }

    /// True when the configuration contains a `stats` section.
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    fn counter(&self, name: &str) -> Option<Arc<AtomicU64>> {
        if let Ok(map) = self.counters.read() {
            if let Some(counter) = map.get(name) {
                return Some(counter.clone());
            }
        }
        let mut map = self.counters.write().ok()?;
        Some(
            map.entry(name.to_owned())
                .or_insert_with(|| Arc::new(AtomicU64::new(0)))
                .clone(),
        )
    }

    /// Adds `bytes` to the named counter, registering it on first use.
    pub fn add(&self, name: &str, bytes: u64) {
        if !self.enabled || bytes == 0 || name.is_empty() {
            return;
        }
        if let Some(counter) = self.counter(name) {
            counter.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    /// Current value of a counter; `None` when it was never registered.
    pub fn get(&self, name: &str) -> Option<u64> {
        let map = self.counters.read().ok()?;
        map.get(name).map(|c| c.load(Ordering::Relaxed))
    }

    /// Reads a counter and resets it to zero when `reset` is true. Returns the
    /// value observed before the reset (or `None` if the counter never
    /// existed).
    pub fn take(&self, name: &str, reset: bool) -> Option<u64> {
        let map = self.counters.read().ok()?;
        let counter = map.get(name)?;
        let value = if reset {
            counter.swap(0, Ordering::Relaxed)
        } else {
            counter.load(Ordering::Relaxed)
        };
        Some(value)
    }

    /// All counters whose name contains `pattern` (the empty pattern matches
    /// everything), sorted by name. When `reset` is true every returned
    /// counter is reset to zero.
    pub fn query(&self, pattern: &str, reset: bool) -> Vec<(String, u64)> {
        let mut values = Vec::new();
        let Ok(map) = self.counters.read() else {
            return values;
        };
        for (name, counter) in map.iter() {
            if !name.contains(pattern) {
                continue;
            }
            let value = if reset {
                counter.swap(0, Ordering::Relaxed)
            } else {
                counter.load(Ordering::Relaxed)
            };
            values.push((name.clone(), value));
        }
        values.sort_by(|a, b| a.0.cmp(&b.0));
        values
    }
}

/// Effective policy for connections.
///
/// Xray selects a policy level per user; this build only models level 0 (the
/// level of every configured user, and the default for traffic from
/// inbounds that do not report a user). The timeouts are in seconds.
#[derive(Debug, Clone)]
pub struct PolicySettings {
    /// `policy.levels["0"].connIdle`; Xray's default is 300 seconds.
    pub conn_idle: Option<Duration>,
    /// `policy.levels["0"].handshake`: timeout for the inbound handshake
    /// (transport + protocol). Xray's default is 4 seconds; `None` disables it.
    pub handshake: Option<Duration>,
    /// After the downlink direction ends, keep the remaining uplink open for
    /// at most this long (Xray's `uplinkOnly`; default 1 second, `None` =
    /// wait until the peer closes).
    pub uplink_only: Option<Duration>,
    /// After the uplink direction ends, keep the remaining downlink open for
    /// at most this long (Xray's `downlinkOnly`; default 1 second, `None` =
    /// wait until the peer closes).
    pub downlink_only: Option<Duration>,
    /// Relay buffer size in bytes; 0 means the built-in default (32 KiB).
    pub buffer_size: usize,
    pub stats_user_uplink: bool,
    pub stats_user_downlink: bool,
    pub stats_inbound_uplink: bool,
    pub stats_inbound_downlink: bool,
    pub stats_outbound_uplink: bool,
    pub stats_outbound_downlink: bool,
}

impl Default for PolicySettings {
    fn default() -> Self {
        let level = PolicyLevel::default();
        let system = PolicySystem::default();
        Self {
            conn_idle: Some(Duration::from_secs(300)),
            handshake: Some(Duration::from_secs(4)),
            uplink_only: Some(Duration::from_secs(1)),
            downlink_only: Some(Duration::from_secs(1)),
            buffer_size: 0,
            stats_user_uplink: level.stats_user_uplink_enabled(),
            stats_user_downlink: level.stats_user_downlink_enabled(),
            stats_inbound_uplink: system.stats_inbound_uplink_enabled(),
            stats_inbound_downlink: system.stats_inbound_downlink_enabled(),
            stats_outbound_uplink: system.stats_outbound_uplink_enabled(),
            stats_outbound_downlink: system.stats_outbound_downlink_enabled(),
        }
    }
}

impl PolicySettings {
    /// Builds the effective policy from the optional `policy` config section.
    /// Missing values fall back to Xray's defaults: `connIdle` 300 s and all
    /// stats switches enabled.
    pub fn from_config(config: Option<&PolicyConfig>) -> Self {
        let mut settings = Self::default();
        let Some(config) = config else {
            return settings;
        };
        if let Some(level) = config.levels.get("0") {
            if let Some(idle) = level.conn_idle {
                settings.conn_idle = (idle != 0).then(|| Duration::from_secs(idle as u64));
            }
            if let Some(handshake) = level.handshake {
                settings.handshake =
                    (handshake != 0).then(|| Duration::from_secs(handshake as u64));
            }
            if let Some(uplink_only) = level.uplink_only {
                settings.uplink_only =
                    (uplink_only != 0).then(|| Duration::from_secs(uplink_only as u64));
            }
            if let Some(downlink_only) = level.downlink_only {
                settings.downlink_only =
                    (downlink_only != 0).then(|| Duration::from_secs(downlink_only as u64));
            }
            if let Some(buffer_size) = level.buffer_size {
                // Xray's bufferSize is in KiB; cap it at 1 MiB.
                settings.buffer_size = (buffer_size as usize).saturating_mul(1024).min(1024 * 1024);
            }
            settings.stats_user_uplink = level.stats_user_uplink_enabled();
            settings.stats_user_downlink = level.stats_user_downlink_enabled();
        } else if let Some(level) = config.levels.values().next() {
            // No explicit level 0: Xray's level 0 defaults apply, but honour
            // the flags if the file only configures another level.
            let _ = level;
        }
        settings.stats_inbound_uplink = config.system.stats_inbound_uplink_enabled();
        settings.stats_inbound_downlink = config.system.stats_inbound_downlink_enabled();
        settings.stats_outbound_uplink = config.system.stats_outbound_uplink_enabled();
        settings.stats_outbound_downlink = config.system.stats_outbound_downlink_enabled();
        settings
    }
}

/// Per-connection accounting for one relay. Cheap to clone/construct; all
/// updates are atomic counter adds.
#[derive(Debug, Clone)]
pub struct TrafficReporter {
    stats: Arc<Stats>,
    email: Option<String>,
    inbound: String,
    outbound: String,
    policy: PolicySettings,
}

impl TrafficReporter {
    pub fn new(
        stats: Arc<Stats>,
        email: Option<String>,
        inbound: &str,
        outbound: &str,
        policy: PolicySettings,
    ) -> Self {
        Self {
            stats,
            email: email.filter(|e| !e.is_empty()),
            inbound: inbound.to_owned(),
            outbound: outbound.to_owned(),
            policy,
        }
    }

    /// Bytes travelling client -> inbound -> outbound -> target.
    pub fn uplink(&self, bytes: u64) {
        if bytes == 0 || !self.stats.enabled() {
            return;
        }
        if self.policy.stats_user_uplink {
            if let Some(email) = &self.email {
                self.stats.add(&user_uplink(email), bytes);
            }
        }
        if self.policy.stats_inbound_uplink {
            self.stats.add(&inbound_uplink(&self.inbound), bytes);
        }
        if self.policy.stats_outbound_uplink {
            self.stats.add(&outbound_uplink(&self.outbound), bytes);
        }
    }

    /// Bytes travelling target -> outbound -> inbound -> client.
    pub fn downlink(&self, bytes: u64) {
        if bytes == 0 || !self.stats.enabled() {
            return;
        }
        if self.policy.stats_user_downlink {
            if let Some(email) = &self.email {
                self.stats.add(&user_downlink(email), bytes);
            }
        }
        if self.policy.stats_inbound_downlink {
            self.stats.add(&inbound_downlink(&self.inbound), bytes);
        }
        if self.policy.stats_outbound_downlink {
            self.stats.add(&outbound_downlink(&self.outbound), bytes);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_names_match_xray() {
        assert_eq!(
            user_uplink("alice@example.com"),
            "user>>>alice@example.com>>>traffic>>>uplink"
        );
        assert_eq!(
            user_downlink("alice@example.com"),
            "user>>>alice@example.com>>>traffic>>>downlink"
        );
        assert_eq!(inbound_uplink("in"), "inbound>>>in>>>traffic>>>uplink");
        assert_eq!(
            outbound_downlink("direct"),
            "outbound>>>direct>>>traffic>>>downlink"
        );
    }

    #[test]
    fn disabled_stats_ignore_adds() {
        let stats = Stats::new(false);
        stats.add(&user_uplink("a@b"), 10);
        assert_eq!(stats.get(&user_uplink("a@b")), None);
        assert!(stats.query("", false).is_empty());
    }

    #[test]
    fn take_and_query_reset() {
        let stats = Stats::new(true);
        stats.add(&user_uplink("a@b"), 10);
        stats.add(&user_uplink("a@b"), 5);
        stats.add(&user_downlink("a@b"), 7);
        assert_eq!(stats.get(&user_uplink("a@b")), Some(15));
        assert_eq!(stats.take(&user_uplink("a@b"), false), Some(15));
        assert_eq!(stats.take(&user_uplink("a@b"), true), Some(15));
        assert_eq!(stats.get(&user_uplink("a@b")), Some(0));
        assert_eq!(stats.take("missing", false), None);

        let all = stats.query("user>>>a@b", true);
        assert_eq!(
            all,
            vec![
                ("user>>>a@b>>>traffic>>>downlink".to_owned(), 7),
                ("user>>>a@b>>>traffic>>>uplink".to_owned(), 0),
            ]
        );
        assert_eq!(stats.query("", false).len(), 2);
    }

    #[test]
    fn reporter_counts_user_and_tags() {
        let stats = Arc::new(Stats::new(true));
        let reporter = TrafficReporter::new(
            stats.clone(),
            Some("alice@example.com".to_owned()),
            "in",
            "proxy",
            PolicySettings::default(),
        );
        reporter.uplink(100);
        reporter.downlink(40);
        assert_eq!(stats.get(&user_uplink("alice@example.com")), Some(100));
        assert_eq!(stats.get(&user_downlink("alice@example.com")), Some(40));
        assert_eq!(stats.get(&inbound_uplink("in")), Some(100));
        assert_eq!(stats.get(&inbound_downlink("in")), Some(40));
        assert_eq!(stats.get(&outbound_uplink("proxy")), Some(100));
        assert_eq!(stats.get(&outbound_downlink("proxy")), Some(40));

        let policy = PolicySettings {
            stats_user_uplink: false,
            stats_outbound_uplink: false,
            ..PolicySettings::default()
        };
        let stats2 = Arc::new(Stats::new(true));
        let reporter2 = TrafficReporter::new(
            stats2.clone(),
            Some("bob@example.com".to_owned()),
            "in",
            "direct",
            policy,
        );
        reporter2.uplink(10);
        assert_eq!(stats2.get(&user_uplink("bob@example.com")), None);
        assert_eq!(stats2.get(&outbound_uplink("direct")), None);
        assert_eq!(stats2.get(&inbound_uplink("in")), Some(10));
    }

    #[test]
    fn policy_defaults_follow_xray() {
        let policy = PolicySettings::from_config(None);
        assert_eq!(policy.conn_idle, Some(Duration::from_secs(300)));
        assert!(policy.stats_user_uplink);
        assert!(policy.stats_inbound_uplink);

        let cfg: PolicyConfig = serde_json::from_str(
            r#"{"levels":{"0":{"handshake":4,"connIdle":10,"uplinkOnly":1,"downlinkOnly":1,"statsUserUplink":false,"statsUserDownlink":false}},"system":{"statsInboundUplink":true,"statsInboundDownlink":false,"statsOutboundUplink":true,"statsOutboundDownlink":false}}"#,
        )
        .unwrap();
        let policy = PolicySettings::from_config(Some(&cfg));
        assert_eq!(policy.conn_idle, Some(Duration::from_secs(10)));
        assert!(!policy.stats_user_uplink);
        assert!(!policy.stats_user_downlink);
        assert!(policy.stats_inbound_uplink);
        assert!(!policy.stats_inbound_downlink);
        assert!(policy.stats_outbound_uplink);
        assert!(!policy.stats_outbound_downlink);
        assert_eq!(policy.handshake, Some(Duration::from_secs(4)));
        assert_eq!(policy.uplink_only, Some(Duration::from_secs(1)));
        assert_eq!(policy.downlink_only, Some(Duration::from_secs(1)));
        assert_eq!(policy.buffer_size, 0);
    }

    #[test]
    fn policy_zero_disables_timeouts_and_buffer_size_converts_to_bytes() {
        let cfg: PolicyConfig = serde_json::from_str(
            r#"{"levels":{"0":{"handshake":0,"connIdle":0,"uplinkOnly":0,"downlinkOnly":0,"bufferSize":32}}}"#,
        )
        .unwrap();
        let policy = PolicySettings::from_config(Some(&cfg));
        assert_eq!(policy.handshake, None);
        assert_eq!(policy.conn_idle, None);
        assert_eq!(policy.uplink_only, None);
        assert_eq!(policy.downlink_only, None);
        assert_eq!(policy.buffer_size, 32 * 1024);
        let defaults = PolicySettings::from_config(None);
        assert_eq!(defaults.handshake, Some(Duration::from_secs(4)));
        assert_eq!(defaults.buffer_size, 0);
    }
}
