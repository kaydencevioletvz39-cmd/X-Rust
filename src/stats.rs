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

use crate::config::PolicyConfig;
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

/// Name of the per-user online-IP map (`user>>>{email}>>>online`), matching
/// Xray-core's `trackOnlineIP` counter name.
pub fn user_online(email: &str) -> String {
    format!("user>>>{email}>>>online")
}

/// One entry of a user's online IP list: the IP string and the Unix
/// timestamp (seconds) of the last time a session from it was seen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnlineIpEntry {
    pub ip: String,
    pub last_seen: i64,
}

/// `GetUsersStatsResponse.users[]` entry: a user with at least one online
/// IP and, optionally, the current traffic counter values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserOnlineStat {
    pub email: String,
    pub ips: Vec<OnlineIpEntry>,
    pub uplink: u64,
    pub downlink: u64,
}

/// Reference-counted online IP map for one user, mirroring Xray-core's
/// `app/stats.OnlineMap`: every active session adds its source IP once and
/// removes it when the session ends; the IP is kept while any session from
/// it is alive. Loopback addresses (`127.0.0.1`, `[::1]`) are ignored, as in
/// Xray, so local management/API connections are not reported as online
/// devices.
#[derive(Debug, Default)]
pub struct OnlineMap {
    entries: RwLock<HashMap<String, OnlineEntry>>,
    count: AtomicU64,
}

#[derive(Debug, Clone, Copy)]
struct OnlineEntry {
    refs: u32,
    last_seen: i64,
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

impl OnlineMap {
    /// Increments the reference count for `ip` (ignoring the loopback
    /// addresses Xray ignores) and refreshes its `last_seen` timestamp.
    pub fn add_ip(&self, ip: &str) {
        if ip == "127.0.0.1" || ip == "[::1]" || ip == "::1" {
            return;
        }
        let Ok(mut map) = self.entries.write() else {
            return;
        };
        let entry = map.entry(ip.to_owned()).or_insert_with(|| {
            self.count.fetch_add(1, Ordering::Relaxed);
            OnlineEntry {
                refs: 0,
                last_seen: 0,
            }
        });
        entry.refs = entry.refs.saturating_add(1);
        entry.last_seen = now_unix();
    }

    /// Decrements the reference count for `ip`; removes the entry when the
    /// last session from it ends. Unknown IPs are ignored.
    pub fn remove_ip(&self, ip: &str) {
        let Ok(mut map) = self.entries.write() else {
            return;
        };
        let remove = match map.get_mut(ip) {
            Some(entry) => {
                entry.refs = entry.refs.saturating_sub(1);
                entry.refs == 0
            }
            None => false,
        };
        if remove {
            map.remove(ip);
            self.count.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Number of unique online IPs.
    pub fn count(&self) -> usize {
        self.count.load(Ordering::Relaxed) as usize
    }

    /// All online IPs with their last-seen timestamps, sorted by IP.
    pub fn entries(&self) -> Vec<OnlineIpEntry> {
        let mut out = Vec::new();
        if let Ok(map) = self.entries.read() {
            out.reserve(map.len());
            for (ip, entry) in map.iter() {
                out.push(OnlineIpEntry {
                    ip: ip.clone(),
                    last_seen: entry.last_seen,
                });
            }
        }
        out.sort_by(|a, b| a.ip.cmp(&b.ip));
        out
    }
}

/// RAII guard for one tracked session: removes the source IP from the user's
/// online map when the session ends.
#[derive(Debug)]
pub struct OnlineGuard {
    stats: Arc<Stats>,
    name: String,
    ip: String,
}

impl OnlineGuard {
    pub fn new(stats: Arc<Stats>, name: String, ip: String) -> Self {
        Self { stats, name, ip }
    }
}

impl Drop for OnlineGuard {
    fn drop(&mut self) {
        self.stats.online_remove_ip(&self.name, &self.ip);
    }
}

/// Thread-safe set of monotonic byte counters.
#[derive(Debug, Default)]
pub struct Stats {
    enabled: bool,
    counters: RwLock<HashMap<String, Arc<AtomicU64>>>,
    online_maps: RwLock<HashMap<String, Arc<OnlineMap>>>,
}

impl Stats {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            counters: RwLock::new(HashMap::new()),
            online_maps: RwLock::new(HashMap::new()),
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

    /// All registered counters without resetting them, sorted by name.
    pub fn snapshot(&self) -> Vec<(String, u64)> {
        self.query("", false)
    }

    fn online_map(&self, name: &str) -> Option<Arc<OnlineMap>> {
        if !self.enabled {
            return None;
        }
        if let Ok(map) = self.online_maps.read() {
            if let Some(existing) = map.get(name) {
                return Some(existing.clone());
            }
        }
        let mut map = self.online_maps.write().ok()?;
        Some(
            map.entry(name.to_owned())
                .or_insert_with(|| Arc::new(OnlineMap::default()))
                .clone(),
        )
    }

    /// Registers one active session from `ip` for the online map `name`.
    pub fn online_add_ip(&self, name: &str, ip: &str) {
        if let Some(map) = self.online_map(name) {
            map.add_ip(ip);
        }
    }

    /// Removes one session from `ip` from the online map `name`.
    pub fn online_remove_ip(&self, name: &str, ip: &str) {
        if let Ok(map) = self.online_maps.read() {
            if let Some(existing) = map.get(name) {
                existing.remove_ip(ip);
            }
        }
    }

    /// Number of unique online IPs for `name`, or `None` when the map does
    /// not exist (Xray's `GetStatsOnline` answers NOT_FOUND then).
    pub fn online_count(&self, name: &str) -> Option<usize> {
        let map = self.online_maps.read().ok()?;
        map.get(name).map(|m| m.count())
    }

    /// Online IP list for `name`, or `None` when the map does not exist.
    pub fn online_ip_list(&self, name: &str) -> Option<Vec<OnlineIpEntry>> {
        let map = self.online_maps.read().ok()?;
        map.get(name).map(|m| m.entries())
    }

    /// Names of all online maps with at least one online IP, sorted.
    pub fn online_users(&self) -> Vec<String> {
        let mut names = Vec::new();
        if let Ok(map) = self.online_maps.read() {
            for (name, entries) in map.iter() {
                if entries.count() > 0 {
                    names.push(name.clone());
                }
            }
        }
        names.sort();
        names
    }

    /// `GetUsersStats`: every online map with at least one online IP, with
    /// optional traffic counter values (reset when requested).
    pub fn users_stats(&self, include_traffic: bool, reset: bool) -> Vec<UserOnlineStat> {
        let mut users = Vec::new();
        if let Ok(map) = self.online_maps.read() {
            for (name, entries) in map.iter() {
                if entries.count() == 0 {
                    continue;
                }
                let email = name
                    .strip_prefix("user>>>")
                    .and_then(|rest| rest.strip_suffix(">>>online"))
                    .unwrap_or(name.as_str())
                    .to_owned();
                let ips = entries.entries();
                let (mut uplink, mut downlink) = (0u64, 0u64);
                if include_traffic {
                    uplink = self.take(&user_uplink(&email), reset).unwrap_or(0);
                    downlink = self.take(&user_downlink(&email), reset).unwrap_or(0);
                }
                users.push(UserOnlineStat {
                    email,
                    ips,
                    uplink,
                    downlink,
                });
            }
        }
        users.sort_by(|a, b| a.email.cmp(&b.email));
        users
    }
}

/// Effective policy for connections.
///
/// Xray selects a policy level per user; this build only models level 0 (the
/// level of every configured user, and the default for traffic from
/// inbounds that do not report a user). The timeouts are in seconds.
///
/// Defaults mirror Xray-core's `features/policy.SessionDefault` (handshake
/// 60 s, connIdle 300 s, uplinkOnly/downlinkOnly 1 s) and its zero-valued
/// stats switches: a traffic counter is only maintained when the
/// configuration explicitly enables the matching `policy.levels."0"` /
/// `policy.system` switch.
#[derive(Debug, Clone)]
pub struct PolicySettings {
    /// `policy.levels["0"].connIdle`; Xray's default is 300 seconds.
    pub conn_idle: Option<Duration>,
    /// `policy.levels["0"].handshake`: timeout for the inbound handshake
    /// (transport + protocol). Xray's default is 60 seconds (`SessionDefault`);
    /// `None` disables it.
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
    pub stats_user_online: bool,
    pub stats_inbound_uplink: bool,
    pub stats_inbound_downlink: bool,
    pub stats_outbound_uplink: bool,
    pub stats_outbound_downlink: bool,
}

impl Default for PolicySettings {
    fn default() -> Self {
        Self {
            conn_idle: Some(Duration::from_secs(300)),
            handshake: Some(Duration::from_secs(60)),
            uplink_only: Some(Duration::from_secs(1)),
            downlink_only: Some(Duration::from_secs(1)),
            buffer_size: 0,
            stats_user_uplink: false,
            stats_user_downlink: false,
            stats_user_online: false,
            stats_inbound_uplink: false,
            stats_inbound_downlink: false,
            stats_outbound_uplink: false,
            stats_outbound_downlink: false,
        }
    }
}

impl PolicySettings {
    /// Builds the effective policy from the optional `policy` config section.
    /// Missing values fall back to Xray's defaults: `handshake` 60 s,
    /// `connIdle` 300 s, `uplinkOnly`/`downlinkOnly` 1 s, and every stats
    /// switch disabled. A configured level 0 replaces the whole stats block
    /// (unset booleans are false), exactly like Xray's `overrideWith`.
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
            settings.stats_user_online = level.stats_user_online_enabled();
        }
        if let Some(system) = &config.system {
            settings.stats_inbound_uplink = system.stats_inbound_uplink_enabled();
            settings.stats_inbound_downlink = system.stats_inbound_downlink_enabled();
            settings.stats_outbound_uplink = system.stats_outbound_uplink_enabled();
            settings.stats_outbound_downlink = system.stats_outbound_downlink_enabled();
        }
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
        let all_on = PolicySettings {
            stats_user_uplink: true,
            stats_user_downlink: true,
            stats_inbound_uplink: true,
            stats_inbound_downlink: true,
            stats_outbound_uplink: true,
            stats_outbound_downlink: true,
            ..PolicySettings::default()
        };
        let reporter = TrafficReporter::new(
            stats.clone(),
            Some("alice@example.com".to_owned()),
            "in",
            "proxy",
            all_on.clone(),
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
            ..all_on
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
        assert_eq!(policy.handshake, Some(Duration::from_secs(60)));
        assert_eq!(policy.conn_idle, Some(Duration::from_secs(300)));
        assert_eq!(policy.uplink_only, Some(Duration::from_secs(1)));
        assert_eq!(policy.downlink_only, Some(Duration::from_secs(1)));
        // Xray's zero-valued stats switches: nothing is counted unless the
        // configuration enables it.
        assert!(!policy.stats_user_uplink);
        assert!(!policy.stats_user_downlink);
        assert!(!policy.stats_user_online);
        assert!(!policy.stats_inbound_uplink);
        assert!(!policy.stats_inbound_downlink);
        assert!(!policy.stats_outbound_uplink);
        assert!(!policy.stats_outbound_downlink);

        let cfg: PolicyConfig = serde_json::from_str(
            r#"{"levels":{"0":{"handshake":4,"connIdle":10,"uplinkOnly":1,"downlinkOnly":1,"statsUserUplink":true,"statsUserDownlink":false,"statsUserOnline":true}},"system":{"statsInboundUplink":true,"statsInboundDownlink":false,"statsOutboundUplink":true,"statsOutboundDownlink":false}}"#,
        )
        .unwrap();
        let policy = PolicySettings::from_config(Some(&cfg));
        assert_eq!(policy.conn_idle, Some(Duration::from_secs(10)));
        assert!(policy.stats_user_uplink);
        assert!(!policy.stats_user_downlink);
        assert!(policy.stats_user_online);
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
        assert_eq!(defaults.handshake, Some(Duration::from_secs(60)));
        assert_eq!(defaults.buffer_size, 0);
    }

    #[test]
    fn policy_level_omitted_switches_are_false_like_xray() {
        // A configured level 0 replaces the whole stats block; omitted
        // booleans are false (Go zero values), not "inherit enabled".
        let cfg: PolicyConfig =
            serde_json::from_str(r#"{"levels":{"0":{"connIdle":10}}}"#).unwrap();
        let policy = PolicySettings::from_config(Some(&cfg));
        assert!(!policy.stats_user_uplink);
        assert!(!policy.stats_user_downlink);
        assert!(!policy.stats_user_online);
        assert!(!policy.stats_inbound_uplink);
        assert!(!policy.stats_outbound_uplink);
        // Timeouts still inherit Xray's SessionDefault values.
        assert_eq!(policy.handshake, Some(Duration::from_secs(60)));
        assert_eq!(policy.uplink_only, Some(Duration::from_secs(1)));
        // `system` omitted -> all four false.
        let cfg: PolicyConfig =
            serde_json::from_str(r#"{"levels":{"0":{"statsUserUplink":true}}}"#).unwrap();
        let policy = PolicySettings::from_config(Some(&cfg));
        assert!(policy.stats_user_uplink);
        assert!(!policy.stats_inbound_uplink);
        assert!(!policy.stats_outbound_downlink);
    }

    #[test]
    fn online_map_counts_unique_ips_and_ignores_loopback() {
        let stats = Stats::new(true);
        let name = user_online("alice@example.com");
        stats.online_add_ip(&name, "127.0.0.1");
        stats.online_add_ip(&name, "[::1]");
        stats.online_add_ip(&name, "::1");
        assert_eq!(stats.online_count(&name), Some(0));
        assert!(stats.online_users().is_empty());

        stats.online_add_ip(&name, "203.0.113.5");
        stats.online_add_ip(&name, "203.0.113.5");
        stats.online_add_ip(&name, "203.0.113.6");
        assert_eq!(stats.online_count(&name), Some(2));
        assert_eq!(stats.online_users(), vec![name.clone()]);
        let ips = stats.online_ip_list(&name).unwrap();
        assert_eq!(
            ips.iter().map(|e| e.ip.as_str()).collect::<Vec<_>>(),
            vec!["203.0.113.5", "203.0.113.6"]
        );
        assert!(ips.iter().all(|e| e.last_seen > 0));

        stats.online_remove_ip(&name, "203.0.113.5");
        assert_eq!(stats.online_count(&name), Some(2), "one session still open");
        stats.online_remove_ip(&name, "203.0.113.5");
        assert_eq!(stats.online_count(&name), Some(1));
        stats.online_remove_ip(&name, "203.0.113.6");
        assert_eq!(stats.online_count(&name), Some(0));
        assert!(stats.online_users().is_empty());
        // Unknown maps and unknown IPs are harmless no-ops.
        assert_eq!(stats.online_count("missing"), None);
        stats.online_remove_ip("missing", "203.0.113.9");
    }

    #[test]
    fn disabled_stats_do_not_track_online_maps() {
        let stats = Stats::new(false);
        let name = user_online("a@b");
        stats.online_add_ip(&name, "203.0.113.1");
        assert_eq!(stats.online_count(&name), None);
        assert!(stats.online_users().is_empty());
    }

    #[test]
    fn users_stats_reports_online_users_with_optional_traffic() {
        let stats = Stats::new(true);
        let name = user_online("bob@example.com");
        stats.online_add_ip(&name, "198.51.100.7");
        stats.add(&user_uplink("bob@example.com"), 100);
        stats.add(&user_downlink("bob@example.com"), 250);
        // A user with no online IPs is not reported even when counters exist.
        stats.add(&user_uplink("carol@example.com"), 9);

        let no_traffic = stats.users_stats(false, false);
        assert_eq!(no_traffic.len(), 1);
        assert_eq!(no_traffic[0].email, "bob@example.com");
        assert_eq!(no_traffic[0].uplink, 0);
        assert_eq!(no_traffic[0].ips.len(), 1);

        let with_traffic = stats.users_stats(true, false);
        assert_eq!(with_traffic[0].uplink, 100);
        assert_eq!(with_traffic[0].downlink, 250);
        assert_eq!(stats.get(&user_uplink("bob@example.com")), Some(100));

        let reset = stats.users_stats(true, true);
        assert_eq!(reset[0].uplink, 100);
        assert_eq!(reset[0].downlink, 250);
        assert_eq!(stats.get(&user_uplink("bob@example.com")), Some(0));
        assert_eq!(stats.get(&user_downlink("bob@example.com")), Some(0));
    }
}
