use crate::address::Target;
use crate::config::{RoutingConfig, RoutingRule};
use crate::geodata::{GeoData, GeoIpEntry, GeoSite, SiteDomain, SiteType};
use anyhow::{bail, Context, Result};
use regex::{Regex, RegexBuilder};
use serde_json::Value;
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

#[derive(Clone, Debug)]
pub struct Cidr {
    network: IpAddr,
    prefix: u8,
}

impl Cidr {
    pub fn parse(s: &str) -> Option<Self> {
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a.parse::<IpAddr>().ok()?, Some(p.parse::<u8>().ok()?)),
            None => (s.parse::<IpAddr>().ok()?, None),
        };
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.unwrap_or(max);
        if prefix > max {
            return None;
        }
        Some(Self {
            network: addr,
            prefix,
        })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - self.prefix as u32)
                };
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - self.prefix as u32)
                };
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) enum DomainMatcher {
    Suffix(String), // matches example.com and *.example.com
    Full(String),
    Keyword(String),
    Regex(Regex),
}

impl DomainMatcher {
    /// Parses one inline domain rule (`domain:`, `full:`, `keyword:`,
    /// `regexp:`, `dotless:` or a bare domain). `geosite:` entries are expanded
    /// against `geosite.dat` by [`RuleCompiler`] before this is called.
    pub(crate) fn parse(raw: &str) -> Result<Self> {
        let s = raw.trim();
        let lower = s.to_ascii_lowercase();
        if lower.starts_with("geosite:") {
            bail!("geosite rule \"{s}\" must be expanded against geosite.dat");
        }
        for prefix in ["ext:", "ext-domain:", "ext-site:"] {
            if lower.starts_with(prefix) {
                bail!(
                    "domain rule \"{s}\" uses the unsupported \"{prefix}\" prefix; \
                     only geosite: and inline matchers (domain:, full:, keyword:, regexp:, dotless:) are supported"
                );
            }
        }
        if let Some(v) = lower.strip_prefix("full:") {
            return Ok(Self::Full(v.trim_end_matches('.').to_owned()));
        }
        if let Some(v) = lower.strip_prefix("domain:") {
            return Ok(Self::Suffix(v.trim_end_matches('.').to_owned()));
        }
        if let Some(v) = lower.strip_prefix("keyword:") {
            return Ok(Self::Keyword(v.to_owned()));
        }
        if lower.starts_with("regexp:") {
            // Xray matches regular expressions against the lowercased domain
            // and keeps the pattern's own case.
            let pattern = &s["regexp:".len()..];
            return Ok(Self::Regex(compile_regex(pattern, s)?));
        }
        if let Some(substr) = lower.strip_prefix("dotless:") {
            if substr.contains('.') {
                bail!("dotless rule \"{s}\" must not contain a dot");
            }
            let pattern = if substr.is_empty() {
                "^[^.]*$".to_owned()
            } else {
                format!("^[^.]*{}[^.]*$", regex::escape(substr))
            };
            // Keep Unicode mode for the generated pattern: with `unicode(false)`
            // a negated class like `[^.]` may match invalid UTF-8 and the
            // regex crate rejects it for `&str` input.
            return Ok(Self::Regex(Regex::new(&pattern).with_context(|| {
                format!("invalid dotless rule \"{s}\": {pattern}")
            })?));
        }
        Ok(Self::Suffix(lower.trim_end_matches('.').to_owned()))
    }

    pub(crate) fn matches(&self, domain: &str) -> bool {
        let d = domain.to_ascii_lowercase();
        let d = d.trim_end_matches('.');
        match self {
            Self::Full(v) => d == v,
            Self::Suffix(v) => {
                d == v
                    || (d.len() > v.len()
                        && d.ends_with(v.as_str())
                        && d.as_bytes()[d.len() - v.len() - 1] == b'.')
            }
            Self::Keyword(v) => d.contains(v.as_str()),
            Self::Regex(re) => re.is_match(d),
        }
    }
}

fn compile_regex(pattern: &str, rule: &str) -> Result<Regex> {
    // Xray compiles these with Go's RE2, where `\d`/`\w`/`\s` are ASCII-only
    // and Unicode character classes are not enabled by default.
    regex::RegexBuilder::new(pattern)
        .unicode(false)
        .build()
        .with_context(|| format!("invalid regexp in domain rule \"{rule}\": {pattern}"))
}

/// Xray compiles every `attrs` value as a regular expression (anchoring is up
/// to the user), keys are lowercased when matched against the context.
fn compile_attr_regex(pattern: &str, key: &str) -> Result<Regex> {
    RegexBuilder::new(pattern)
        .unicode(false)
        .build()
        .with_context(|| format!("invalid regexp in attrs rule for \"{key}\": {pattern}"))
}

/// Compiles an `attrs` expression: a bare value or `regexp:PATTERN`, matching
/// Xray's common inline matcher syntax used elsewhere in this router.
fn compile_attr_matcher(raw: &str, key: &str) -> Result<Regex> {
    let pattern = match raw.strip_prefix("regexp:") {
        Some(pattern) => pattern,
        None => raw,
    };
    compile_attr_regex(pattern, key)
}

/// Compiles one `geosite.dat` domain entry. Invalid regexes (and entries with
/// an unknown type) are ignored, matching Xray's `loadSiteMatchers` which logs
/// and skips them instead of failing the whole rule set.
fn site_matcher(entry: &SiteDomain) -> Option<DomainMatcher> {
    if entry.value.is_empty() {
        return None;
    }
    match entry.kind {
        SiteType::Substr => Some(DomainMatcher::Keyword(entry.value.to_ascii_lowercase())),
        SiteType::Domain => Some(DomainMatcher::Suffix(
            entry.value.trim_end_matches('.').to_ascii_lowercase(),
        )),
        SiteType::Full => Some(DomainMatcher::Full(
            entry.value.trim_end_matches('.').to_ascii_lowercase(),
        )),
        SiteType::Regex => match Regex::new(&entry.value) {
            Ok(re) => Some(DomainMatcher::Regex(re)),
            Err(e) => {
                tracing::warn!(
                    domain = %entry.value,
                    error = %e,
                    "ignoring invalid regex entry in geosite data"
                );
                None
            }
        },
        SiteType::Unknown => None,
    }
}

#[derive(Clone, Debug)]
pub(crate) enum IpMatcher {
    Cidr {
        cidr: Cidr,
        reverse: bool,
    },
    GeoIp {
        entry: Arc<GeoIpEntry>,
        reverse: bool,
    },
}

impl IpMatcher {
    /// Matches `ip` against the CIDR set XOR the rule's reverse flag. A
    /// `geoip:` entry carries its own `reverse_match` flag from the data file,
    /// which is applied first.
    pub(crate) fn matches(&self, ip: IpAddr) -> bool {
        match self {
            Self::Cidr { cidr, reverse } => cidr.contains(ip) != *reverse,
            Self::GeoIp { entry, reverse } => entry.matches(ip) != *reverse,
        }
    }
}

/// Expands the `domain`/`ip` entries of one routing rule, loading geosite/geoip
/// data on demand. Unrecognized entries are errors rather than "never match".
pub(crate) struct RuleCompiler<'a> {
    geo: &'a mut GeoData,
}

impl RuleCompiler<'_> {
    pub(crate) fn new(geo: &mut GeoData) -> RuleCompiler<'_> {
        RuleCompiler { geo }
    }

    pub(crate) fn domain_matchers(&mut self, raw: &str) -> Result<Vec<DomainMatcher>> {
        let s = raw.trim();
        if s.is_empty() {
            return Ok(Vec::new());
        }
        if let Some(prefix) = s.get(.."geosite:".len()) {
            if prefix.eq_ignore_ascii_case("geosite:") {
                return self.geosite_matchers(&s["geosite:".len()..], s);
            }
        }
        Ok(vec![DomainMatcher::parse(s)?])
    }

    fn geosite_matchers(&mut self, rest: &str, raw: &str) -> Result<Vec<DomainMatcher>> {
        let (code, attrs) = match rest.split_once('@') {
            Some((code, attrs)) => (code, Some(attrs)),
            None => (rest, None),
        };
        if code.trim().is_empty() {
            bail!("geosite rule \"{raw}\" has an empty code");
        }
        let wanted: Vec<String> = match attrs {
            None => Vec::new(),
            Some(attrs) => {
                if attrs.is_empty() || attrs.ends_with('@') || attrs.contains("@@") {
                    bail!("geosite rule \"{raw}\" has an empty attribute");
                }
                attrs
                    .split('@')
                    .map(|a| a.trim().to_ascii_lowercase())
                    .collect()
            }
        };
        let site: Arc<GeoSite> = self
            .geo
            .geosite(code)
            .with_context(|| format!("geosite rule \"{raw}\""))?;
        let mut out = Vec::new();
        for entry in &site.domains {
            if !entry.has_attributes(&wanted) {
                continue;
            }
            if let Some(m) = site_matcher(entry) {
                out.push(m);
            }
        }
        Ok(out)
    }

    pub(crate) fn ip_matchers(&mut self, raw: &str) -> Result<Vec<IpMatcher>> {
        let mut s = raw.trim();
        if s.is_empty() {
            return Ok(Vec::new());
        }
        // Xray's cutReversePrefix: every leading '!' toggles reverse matching.
        let mut reverse = false;
        while let Some(rest) = s.strip_prefix('!') {
            s = rest;
            reverse = !reverse;
        }
        let lower = s.to_ascii_lowercase();
        if lower.starts_with("geoip:") {
            let mut code = &s["geoip:".len()..];
            let mut code_reverse = false;
            while let Some(rest) = code.strip_prefix('!') {
                code = rest;
                code_reverse = !code_reverse;
            }
            reverse ^= code_reverse;
            if code.trim().is_empty() {
                bail!("geoip rule \"{raw}\" has an empty code");
            }
            let entry = self
                .geo
                .geoip(code)
                .with_context(|| format!("geoip rule \"{raw}\""))?;
            return Ok(vec![IpMatcher::GeoIp { entry, reverse }]);
        }
        if lower.starts_with("ext:") || lower.starts_with("ext-ip:") {
            bail!(
                "ip rule \"{raw}\" uses the unsupported \"ext:\" prefix; \
                 only geoip:CODE and CIDR/IP entries are supported"
            );
        }
        let cidr = Cidr::parse(s).with_context(|| {
            format!("invalid ip rule \"{raw}\": expected a CIDR, a single IP, or geoip:CODE")
        })?;
        Ok(vec![IpMatcher::Cidr { cidr, reverse }])
    }
}

#[derive(Clone, Debug)]
struct CompiledRule {
    domains: Vec<DomainMatcher>,
    domain_field: bool,
    ips: Vec<IpMatcher>,
    ip_field: bool,
    sources: Vec<IpMatcher>,
    source_field: bool,
    /// Sniffed protocol prefixes (Xray semantics: `protocol.startswith(p)`).
    protocols: Vec<String>,
    protocol_field: bool,
    /// Authenticated user emails (exact) and `regexp:` patterns.
    users: Vec<String>,
    user_regexps: Vec<Regex>,
    user_field: bool,
    /// Xray `attrs`: every configured key must be present and its value must
    /// match the configured regular expression.
    attrs: BTreeMap<String, Regex>,
    attrs_field: bool,
    source_ports: Vec<(u16, u16)>,
    source_port_field: bool,
    local_ips: Vec<IpMatcher>,
    local_ip_field: bool,
    local_ports: Vec<(u16, u16)>,
    local_port_field: bool,
    ports: Vec<(u16, u16)>,
    port_field: bool,
    network: String,
    inbound_tags: Vec<String>,
    outbound: Option<String>,
}

/// Contextual information used by routing rules that are not properties of
/// the target (source address, sniffed content protocol, authenticated user).
#[derive(Clone, Debug, Default)]
pub struct RouteContext {
    /// Source/peer address of the inbound connection, when known.
    pub source: Option<SocketAddr>,
    /// Local address of the accepted inbound socket, when known.
    pub local: Option<SocketAddr>,
    /// Sniffed content protocol (`http` / `tls`), when sniffing is enabled.
    pub protocol: Option<&'static str>,
    /// Authenticated user's email, when the inbound reported one.
    pub user: Option<String>,
    /// Extra routing attributes (HTTP method/path/headers when sniffing).
    pub attrs: Option<BTreeMap<String, String>>,
}

fn parse_port_ranges(v: &Value) -> Result<Vec<(u16, u16)>> {
    fn one(s: &str, out: &mut Vec<(u16, u16)>) -> Result<()> {
        let s = s.trim();
        if s.is_empty() {
            return Ok(());
        }
        let (a, b) = match s.split_once('-') {
            Some((a, b)) => (a.trim().parse::<u16>()?, b.trim().parse::<u16>()?),
            None => {
                let p = s.parse::<u16>()?;
                (p, p)
            }
        };
        if a > b {
            bail!("port range {a}-{b} is reversed");
        }
        out.push((a, b));
        Ok(())
    }
    let mut out = Vec::new();
    match v {
        Value::Number(n) => {
            let p = n.as_u64().context("invalid port number")?;
            out.push((
                u16::try_from(p).context("port out of range")?,
                u16::try_from(p).unwrap(),
            ));
        }
        Value::String(s) => {
            for part in s.split(',') {
                one(part, &mut out)?;
            }
        }
        Value::Array(items) => {
            for item in items {
                if let Some(s) = item.as_str() {
                    one(s, &mut out)?;
                } else if let Some(n) = item.as_u64() {
                    let p = u16::try_from(n).context("port out of range")?;
                    out.push((p, p));
                }
            }
        }
        _ => bail!("port must be a number, string, or array"),
    }
    Ok(out)
}

impl CompiledRule {
    fn compile(rule: RoutingRule, compiler: &mut RuleCompiler<'_>) -> Result<Self> {
        // `source` / `sourceIP` are Xray's source-IP matchers (peer address);
        // `protocol` matches the sniffed content protocol.
        let mut extra = rule.extra;
        let source_raw = extra.remove("source").or_else(|| extra.remove("sourceIP"));
        let protocol_raw = extra.remove("protocol");
        let user_raw = extra.remove("user");
        let attrs_raw = extra.remove("attrs");
        let source_port_raw = extra.remove("sourcePort");
        let local_ip_raw = extra.remove("localIP");
        let local_port_raw = extra.remove("localPort");
        let unsupported: Vec<&str> = extra
            .keys()
            .filter(|k| k.as_str() != "type")
            .map(String::as_str)
            .collect();
        if !unsupported.is_empty() {
            bail!(
                "routing rule uses unsupported field(s): {} (supported: domain, ip, source, sourcePort, localIP, localPort, protocol, user, attrs, port, network, inboundTag, outboundTag)",
                unsupported.join(", ")
            );
        }
        let source_field = source_raw.is_some();
        let mut sources = Vec::new();
        if let Some(raw) = source_raw {
            match &raw {
                Value::Array(items) => {
                    for item in items {
                        if let Some(s) = item.as_str() {
                            sources.extend(compiler.ip_matchers(s)?);
                        }
                    }
                }
                Value::String(s) => sources.extend(compiler.ip_matchers(s)?),
                _ => bail!("source must be a string or array of IP/CIDR/geoip rules"),
            }
        }
        let mut protocols = Vec::new();
        if let Some(raw) = protocol_raw {
            match &raw {
                Value::Array(items) => {
                    for item in items {
                        if let Some(s) = item.as_str() {
                            protocols.push(s.to_ascii_lowercase());
                        }
                    }
                }
                Value::String(s) => protocols.push(s.to_ascii_lowercase()),
                _ => bail!("protocol must be a string or array of protocol names"),
            }
        }
        let protocol_field = !protocols.is_empty();
        let mut users = Vec::new();
        let mut user_regexps = Vec::new();
        if let Some(raw) = user_raw {
            let mut push = |s: &str| -> Result<()> {
                if s.is_empty() {
                    return Ok(());
                }
                if let Some(pattern) = s.strip_prefix("regexp:") {
                    user_regexps.push(
                        Regex::new(pattern)
                            .with_context(|| format!("invalid user regexp \"{pattern}\""))?,
                    );
                } else {
                    users.push(s.to_owned());
                }
                Ok(())
            };
            match &raw {
                Value::Array(items) => {
                    for item in items {
                        if let Some(s) = item.as_str() {
                            push(s)?;
                        }
                    }
                }
                Value::String(s) => push(s)?,
                _ => bail!("user must be a string or array of user emails"),
            }
        }
        let user_field = !users.is_empty() || !user_regexps.is_empty();
        let mut attrs = BTreeMap::new();
        if let Some(raw) = attrs_raw {
            let Value::Object(map) = raw else {
                bail!("attrs must be an object mapping keys to regex values");
            };
            for (key, value) in map {
                let expression = value
                    .as_str()
                    .with_context(|| format!("attrs value for \"{key}\" must be a string"))?;
                let normalized = key.trim().to_ascii_lowercase();
                if normalized.is_empty() {
                    bail!("attrs rule must not contain an empty key");
                }
                attrs.insert(
                    normalized.clone(),
                    compile_attr_matcher(expression, &normalized)?,
                );
            }
        }
        let attrs_field = !attrs.is_empty();
        let source_port_field = source_port_raw.is_some();
        let source_ports = match &source_port_raw {
            Some(v) => parse_port_ranges(v)?,
            None => Vec::new(),
        };
        let local_ip_field = local_ip_raw.is_some();
        let mut local_ips = Vec::new();
        if let Some(raw) = local_ip_raw {
            match &raw {
                Value::Array(items) => {
                    for item in items {
                        if let Some(s) = item.as_str() {
                            local_ips.extend(compiler.ip_matchers(s)?);
                        }
                    }
                }
                Value::String(s) => local_ips.extend(compiler.ip_matchers(s)?),
                _ => bail!("localIP must be a string or array of IP/CIDR/geoip rules"),
            }
        }
        let local_port_field = local_port_raw.is_some();
        let local_ports = match &local_port_raw {
            Some(v) => parse_port_ranges(v)?,
            None => Vec::new(),
        };
        if rule.domain.is_empty()
            && rule.ip.is_empty()
            && rule.port.is_none()
            && rule.network.is_empty()
            && rule.inbound_tag.is_empty()
            && !source_field
            && !protocol_field
            && !user_field
            && !attrs_field
            && !source_port_field
            && !local_ip_field
            && !local_port_field
        {
            bail!(
                "routing rule has no supported condition (domain, ip, source, sourcePort, localIP, localPort, protocol, user, attrs, port, network or inboundTag); \
                 a rule without conditions would match all traffic"
            );
        }
        let domain_field = !rule.domain.is_empty();
        let mut domains = Vec::new();
        for raw in &rule.domain {
            domains.extend(compiler.domain_matchers(raw)?);
        }
        let ip_field = !rule.ip.is_empty();
        let mut ips = Vec::new();
        for raw in &rule.ip {
            ips.extend(compiler.ip_matchers(raw)?);
        }
        let port_field = rule.port.is_some();
        let ports = match &rule.port {
            Some(v) => parse_port_ranges(v)?,
            None => Vec::new(),
        };
        Ok(Self {
            domains,
            domain_field,
            ips,
            ip_field,
            sources,
            source_field,
            protocols,
            protocol_field,
            users,
            user_regexps,
            user_field,
            attrs,
            attrs_field,
            source_ports,
            source_port_field,
            local_ips,
            local_ip_field,
            local_ports,
            local_port_field,
            ports,
            port_field,
            network: rule.network.to_ascii_lowercase(),
            inbound_tags: rule.inbound_tag,
            outbound: rule.outbound_tag,
        })
    }

    /// Evaluates the rule against `target`.
    ///
    /// `resolved` holds the IPs a domain target resolved to (from
    /// `IPIfNonMatch` / `IPOnDemand`); it is empty in AsIs mode, so IP
    /// conditions never match a domain target there (Xray's IP matcher also
    /// returns false when it has no IPs to test).
    fn matches(
        &self,
        target: &Target,
        inbound_tag: &str,
        resolved: &[IpAddr],
        ctx: &RouteContext,
    ) -> bool {
        if !self.inbound_tags.is_empty() && !self.inbound_tags.iter().any(|t| t == inbound_tag) {
            return false;
        }
        if self.source_field {
            // Xray's source matcher uses the connection's source IP; without
            // that context the condition never matches (never a catch-all).
            let Some(ip) = ctx.source.map(|s| s.ip()) else {
                return false;
            };
            if !self.sources.iter().any(|m| m.matches(ip)) {
                return false;
            }
        }
        if self.source_port_field {
            let Some(port) = ctx.source.map(|s| s.port()) else {
                return false;
            };
            if !self
                .source_ports
                .iter()
                .any(|(a, b)| port >= *a && port <= *b)
            {
                return false;
            }
        }
        if self.local_ip_field {
            let Some(ip) = ctx.local.map(|s| s.ip()) else {
                return false;
            };
            if !self.local_ips.iter().any(|m| m.matches(ip)) {
                return false;
            }
        }
        if self.local_port_field {
            let Some(port) = ctx.local.map(|s| s.port()) else {
                return false;
            };
            if !self
                .local_ports
                .iter()
                .any(|(a, b)| port >= *a && port <= *b)
            {
                return false;
            }
        }
        if self.protocol_field {
            // Xray: `strings.HasPrefix(sniffedProtocol, configuredValue)`.
            // Without sniffing context the condition never matches.
            let Some(protocol) = ctx.protocol else {
                return false;
            };
            if !self.protocols.iter().any(|p| protocol.starts_with(p)) {
                return false;
            }
        }
        if self.user_field {
            // Xray UserMatcher: exact email or `regexp:` pattern. Without an
            // authenticated user the condition never matches.
            let Some(user) = ctx.user.as_deref() else {
                return false;
            };
            if !self.users.iter().any(|u| u == user)
                && !self.user_regexps.iter().any(|re| re.is_match(user))
            {
                return false;
            }
        }
        if self.attrs_field {
            // Xray lowercases context keys before matching, so header names
            // are case-insensitive here. Without attributes no match.
            let Some(attributes) = ctx.attrs.as_ref() else {
                return false;
            };
            let lowered: BTreeMap<String, &str> = attributes
                .iter()
                .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.as_str()))
                .collect();
            for (key, regex) in &self.attrs {
                match lowered.get(key) {
                    Some(value) if regex.is_match(value) => {}
                    _ => return false,
                }
            }
        }
        if !self.network.is_empty()
            && self.network != "tcp"
            && self.network != "raw"
            && self.network != "udp"
        {
            return false;
        }
        if self.domain_field {
            let Some(domain) = target.address.domain() else {
                return false;
            };
            if !self.domains.iter().any(|m| m.matches(domain)) {
                return false;
            }
        }
        if self.ip_field {
            let hit = match target.address.ip() {
                Some(ip) => self.ips.iter().any(|m| m.matches(ip)),
                None => resolved
                    .iter()
                    .any(|ip| self.ips.iter().any(|m| m.matches(*ip))),
            };
            if !hit {
                return false;
            }
        }
        !(self.port_field
            && !self
                .ports
                .iter()
                .any(|(a, b)| target.port >= *a && target.port <= *b))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Strategy {
    AsIs,
    IpIfNonMatch,
    IpOnDemand,
}

impl Strategy {
    fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "asis" => Ok(Self::AsIs),
            "ipifnonmatch" => Ok(Self::IpIfNonMatch),
            "ipondemand" => Ok(Self::IpOnDemand),
            other => bail!(
                "unknown domainStrategy \"{other}\" (supported: AsIs, IPIfNonMatch, IPOnDemand)"
            ),
        }
    }
}

#[derive(Debug)]
pub struct Router {
    rules: Vec<CompiledRule>,
    default_outbound: String,
    pub domain_strategy: String,
    strategy: Strategy,
}

impl Router {
    /// Builds a router that looks `geosite.dat` / `geoip.dat` up in
    /// `XRAY_LOCATION_ASSET`, next to the executable, and in the working
    /// directory (in that order).
    pub fn new(routing: &RoutingConfig, default_outbound: String) -> Result<Self> {
        Self::build(routing, default_outbound, None)
    }

    /// Builds a router whose asset files are loaded from `asset_dir` only.
    /// This keeps tests and embedders independent of `XRAY_LOCATION_ASSET` and
    /// of the process working directory.
    pub fn new_with_asset_dir(
        routing: &RoutingConfig,
        default_outbound: String,
        asset_dir: Option<&Path>,
    ) -> Result<Self> {
        Self::build(routing, default_outbound, asset_dir)
    }

    fn build(
        routing: &RoutingConfig,
        default_outbound: String,
        asset_dir: Option<&Path>,
    ) -> Result<Self> {
        let strategy = Strategy::parse(&routing.domain_strategy)?;
        let mut geo = GeoData::new(asset_dir);
        let mut compiler = RuleCompiler { geo: &mut geo };
        let rules = routing
            .rules
            .iter()
            .cloned()
            .map(|rule| CompiledRule::compile(rule, &mut compiler))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            rules,
            default_outbound,
            domain_strategy: if routing.domain_strategy.trim().is_empty() {
                "AsIs".to_owned()
            } else {
                routing.domain_strategy.trim().to_owned()
            },
            strategy,
        })
    }

    /// Synchronous selection with AsIs semantics: the target is evaluated as
    /// given (a domain target never satisfies an IP condition).
    pub fn select<'a>(&'a self, target: &Target, inbound_tag: &str) -> &'a str {
        self.pick(target, inbound_tag, &[], &RouteContext::default())
            .unwrap_or(&self.default_outbound)
    }

    fn pick<'a>(
        &'a self,
        target: &Target,
        inbound_tag: &str,
        resolved: &[IpAddr],
        ctx: &RouteContext,
    ) -> Option<&'a str> {
        for rule in &self.rules {
            if rule.matches(target, inbound_tag, resolved, ctx) {
                if let Some(tag) = &rule.outbound {
                    return Some(tag);
                }
            }
        }
        None
    }

    /// Selects an outbound, honouring the configured `domainStrategy`.
    ///
    /// * `AsIs` — same as [`Router::select`].
    /// * `IPIfNonMatch` — rules are tried first with the target as given; if
    ///   nothing matched and the target is a domain, it is resolved and the
    ///   rules are tried again with the resolved IPs.
    /// * `IPOnDemand` — a domain target is resolved the first time a rule with
    ///   an IP condition is evaluated.
    ///
    /// Resolution failures are treated as "no IPs" and never fail the lookup.
    pub async fn select_async<'a>(&'a self, target: &Target, inbound_tag: &str) -> &'a str {
        self.select_async_with(target, inbound_tag, &RouteContext::default())
            .await
    }

    /// Like [`Router::select_async`], but with connection-level context for
    /// source-IP routing rules.
    pub async fn select_async_with<'a>(
        &'a self,
        target: &Target,
        inbound_tag: &str,
        ctx: &RouteContext,
    ) -> &'a str {
        match self.strategy {
            Strategy::AsIs => self
                .pick(target, inbound_tag, &[], ctx)
                .unwrap_or(&self.default_outbound),
            Strategy::IpIfNonMatch => {
                if let Some(tag) = self.pick(target, inbound_tag, &[], ctx) {
                    return tag;
                }
                if target.address.domain().is_some() {
                    let ips = resolve_ips(target).await;
                    if !ips.is_empty() {
                        if let Some(tag) = self.pick(target, inbound_tag, &ips, ctx) {
                            return tag;
                        }
                    }
                }
                &self.default_outbound
            }
            Strategy::IpOnDemand => {
                let is_domain = target.address.domain().is_some();
                let mut resolved: Option<Vec<IpAddr>> = None;
                for rule in &self.rules {
                    let ips: &[IpAddr] = if is_domain && rule.ip_field {
                        if resolved.is_none() {
                            resolved = Some(resolve_ips(target).await);
                        }
                        resolved.as_deref().unwrap_or(&[])
                    } else {
                        &[]
                    };
                    if rule.matches(target, inbound_tag, ips, ctx) {
                        if let Some(tag) = &rule.outbound {
                            return tag;
                        }
                    }
                }
                &self.default_outbound
            }
        }
    }
}

/// Resolves a domain target to its IP addresses. Any failure yields an empty
/// list so the caller falls back to "no IP match".
async fn resolve_ips(target: &Target) -> Vec<IpAddr> {
    let Some(domain) = target.address.domain() else {
        return Vec::new();
    };
    match tokio::net::lookup_host((domain, target.port)).await {
        Ok(addrs) => addrs.map(|addr| addr.ip()).collect(),
        Err(_) => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RoutingRule;
    use crate::geodata::test_support::*;
    use crate::geodata::{GEOIP_FILE, GEOSITE_FILE};
    use serde_json::json;

    fn target(host: &str, port: u16) -> Target {
        Target::from_host_port(host, port)
    }

    fn routing(strategy: &str, rules: Vec<RoutingRule>) -> RoutingConfig {
        RoutingConfig {
            domain_strategy: strategy.into(),
            rules,
        }
    }

    fn domain_rule(entries: &[&str], out: &str) -> RoutingRule {
        RoutingRule {
            domain: entries.iter().map(|s| s.to_string()).collect(),
            outbound_tag: Some(out.into()),
            ..Default::default()
        }
    }

    fn ip_rule(entries: &[&str], out: &str) -> RoutingRule {
        RoutingRule {
            ip: entries.iter().map(|s| s.to_string()).collect(),
            outbound_tag: Some(out.into()),
            ..Default::default()
        }
    }

    fn empty_router(rules: Vec<RoutingRule>) -> Router {
        Router::new(&routing("AsIs", rules), "proxy".into()).unwrap()
    }

    #[test]
    fn cidr_and_domains() {
        let c = Cidr::parse("10.0.0.0/8").unwrap();
        assert!(c.contains("10.1.2.3".parse().unwrap()));
        assert!(!c.contains("11.0.0.1".parse().unwrap()));
        let v6 = Cidr::parse("2001:db8::/32").unwrap();
        assert!(v6.contains("2001:db8:1::1".parse().unwrap()));
        let m = DomainMatcher::parse("domain:Example.com").unwrap();
        assert!(m.matches("example.com"));
        assert!(m.matches("a.b.example.com"));
        assert!(!m.matches("badexample.com"));
        assert!(DomainMatcher::parse("full:example.com")
            .unwrap()
            .matches("example.com"));
        assert!(!DomainMatcher::parse("full:example.com")
            .unwrap()
            .matches("a.example.com"));
    }

    #[test]
    fn first_matching_rule_wins_and_ports_work() {
        let routing = RoutingConfig {
            domain_strategy: "AsIs".into(),
            rules: vec![
                RoutingRule {
                    domain: vec!["domain:example.com".into()],
                    port: Some(json!("80,443-445")),
                    outbound_tag: Some("direct".into()),
                    ..Default::default()
                },
                RoutingRule {
                    ip: vec!["10.0.0.0/8".into()],
                    outbound_tag: Some("block".into()),
                    ..Default::default()
                },
            ],
        };
        let r = Router::new(&routing, "proxy".into()).unwrap();
        assert_eq!(r.select(&target("a.example.com", 443), "in"), "direct");
        assert_eq!(r.select(&target("a.example.com", 8080), "in"), "proxy");
        assert_eq!(r.select(&target("10.1.1.1", 1), "in"), "block");
        assert_eq!(r.select(&target("8.8.8.8", 53), "in"), "proxy");
    }

    #[test]
    fn regexp_and_dotless_domain_rules() {
        let r = empty_router(vec![
            domain_rule(&["regexp:^ad[0-9]+\\.example\\.com$"], "ads"),
            domain_rule(&["dotless:local"], "lan"),
        ]);
        assert_eq!(r.select(&target("ad12.example.com", 80), "in"), "ads");
        assert_eq!(r.select(&target("ad.example.com", 80), "in"), "proxy");
        assert_eq!(r.select(&target("localhost", 80), "in"), "lan");
        assert_eq!(r.select(&target("mylocalhostx", 80), "in"), "lan");
        assert_eq!(r.select(&target("a.local", 80), "in"), "proxy");

        // `dotless:` without a substring matches any single-label name.
        let r = empty_router(vec![domain_rule(&["dotless:"], "single")]);
        assert_eq!(r.select(&target("localhost", 80), "in"), "single");
        assert_eq!(r.select(&target("a.localhost", 80), "in"), "proxy");

        // `keyword:` is a substring match (geosite's Substr type).
        let r = empty_router(vec![domain_rule(&["keyword:tracker"], "track")]);
        assert_eq!(
            r.select(&target("my-tracker.example.com", 80), "in"),
            "track"
        );
        assert_eq!(r.select(&target("example.com", 80), "in"), "proxy");
    }

    #[test]
    fn unsupported_rule_fields_and_conditionless_rules_are_rejected() {
        // A rule with only an outbound tag would match everything.
        let empty = RoutingRule {
            outbound_tag: Some("direct".into()),
            ..Default::default()
        };
        let err = Router::new(&routing("AsIs", vec![empty]), "proxy".into())
            .unwrap_err()
            .to_string();
        assert!(err.contains("no supported condition"), "{err}");

        // Xray's `"type": "field"` marker is accepted.
        let mut typed = domain_rule(&["domain:example.com"], "direct");
        typed.extra.insert("type".into(), json!("field"));
        assert!(Router::new(&routing("AsIs", vec![typed]), "proxy".into()).is_ok());

        // `dotless:` is case-insensitive and escapes regex metacharacters.
        assert!(DomainMatcher::parse("dotless:Local")
            .unwrap()
            .matches("localhost"));
        let plus = DomainMatcher::parse("dotless:a+b").unwrap();
        assert!(plus.matches("xa+by"));
        assert!(!plus.matches("aab"));
    }

    #[tokio::test]
    async fn source_ip_rules_match_the_peer_address() {
        let mut rule = domain_rule(&[], "lan");
        rule.extra
            .insert("source".into(), json!(["192.168.0.0/16"]));
        let r = Router::new(&routing("AsIs", vec![rule]), "proxy".into()).unwrap();
        let ctx = RouteContext {
            source: Some("192.168.1.5:1234".parse().unwrap()),
            protocol: None,
            user: None,
            local: None,
            attrs: None,
        };
        assert_eq!(
            r.select_async_with(&target("example.com", 80), "in", &ctx)
                .await,
            "lan"
        );
        let other = RouteContext {
            source: Some("10.0.0.1:1234".parse().unwrap()),
            protocol: None,
            user: None,
            local: None,
            attrs: None,
        };
        assert_eq!(
            r.select_async_with(&target("example.com", 80), "in", &other)
                .await,
            "proxy"
        );
        // No source context never matches a source-only rule (no catch-all).
        assert_eq!(
            r.select_async_with(&target("example.com", 80), "in", &RouteContext::default())
                .await,
            "proxy"
        );
    }

    #[tokio::test]
    async fn protocol_rules_match_the_sniffed_protocol() {
        let mut rule = RoutingRule {
            outbound_tag: Some("block".into()),
            ..Default::default()
        };
        rule.extra.insert("protocol".into(), json!(["http"]));
        let r = Router::new(&routing("AsIs", vec![rule]), "proxy".into()).unwrap();
        let ctx = RouteContext {
            source: None,
            protocol: Some("http1"),
            user: None,
            local: None,
            attrs: None,
        };
        assert_eq!(
            r.select_async_with(&target("example.com", 80), "in", &ctx)
                .await,
            "block"
        );
        let no_sniff = RouteContext::default();
        assert_eq!(
            r.select_async_with(&target("example.com", 80), "in", &no_sniff)
                .await,
            "proxy"
        );
        let tls = RouteContext {
            source: None,
            protocol: Some("tls"),
            user: None,
            local: None,
            attrs: None,
        };
        assert_eq!(
            r.select_async_with(&target("example.com", 80), "in", &tls)
                .await,
            "proxy"
        );
    }

    #[test]
    fn invalid_entries_are_errors_not_silent_misses() {
        let bad = |rules: Vec<RoutingRule>| {
            Router::new(&routing("AsIs", rules), "proxy".into())
                .unwrap_err()
                .to_string()
        };

        let err = bad(vec![domain_rule(&["regexp:("], "x")]);
        assert!(err.contains("invalid regexp"), "{err}");

        let err = bad(vec![domain_rule(&["dotless:a.b"], "x")]);
        assert!(err.contains("dotless"), "{err}");

        let err = bad(vec![domain_rule(&["ext:custom.dat:cn"], "x")]);
        assert!(err.contains("ext:"), "{err}");

        let err = bad(vec![domain_rule(&["ext-domain:custom.dat:cn"], "x")]);
        assert!(err.contains("ext-domain:"), "{err}");

        let err = bad(vec![ip_rule(&["10.0.0.0/33"], "x")]);
        assert!(err.contains("invalid ip rule"), "{err}");

        let err = bad(vec![ip_rule(&["not-an-ip"], "x")]);
        assert!(err.contains("invalid ip rule"), "{err}");

        let err = bad(vec![ip_rule(&["ext:geoip.dat:cn"], "x")]);
        assert!(err.contains("ext:"), "{err}");

        let err = Router::new(&routing("Bogus", vec![]), "proxy".into())
            .unwrap_err()
            .to_string();
        assert!(err.contains("domainStrategy"), "{err}");

        // Empty entries are skipped rather than rejected; a rule left with no
        // usable matcher never matches.
        let r = empty_router(vec![RoutingRule {
            domain: vec!["".into(), "   ".into()],
            ip: vec!["".into()],
            outbound_tag: Some("x".into()),
            ..Default::default()
        }]);
        assert_eq!(r.select(&target("example.com", 80), "in"), "proxy");
    }

    fn write_geosite(dir: &Path) {
        let data = list(&[
            geosite("GOOGLE", &[domain(2, "google.com", &[])]),
            geosite(
                "TEST",
                &[
                    domain(0, "ads", &[]),
                    domain(1, "^tracker[0-9]+\\.", &[]),
                    domain(2, "example.com", &[]),
                    domain(3, "full.test", &[]),
                    domain(2, "attred.com", &[attribute("ads", Some(true))]),
                    domain(2, "attrfalse.com", &[attribute("ads", Some(false))]),
                    domain(2, "attrimplicit.com", &[attribute("ads", None)]),
                ],
            ),
        ]);
        std::fs::write(dir.join(GEOSITE_FILE), data).unwrap();
    }

    #[test]
    fn geosite_dat_matches_all_types_and_attribute_filters() {
        let dir = temp_asset_dir("geosite");
        write_geosite(&dir);
        let build = |rules: Vec<RoutingRule>| {
            Router::new_with_asset_dir(&routing("AsIs", rules), "proxy".into(), Some(&dir)).unwrap()
        };

        let r = build(vec![domain_rule(&["geosite:test"], "direct")]);
        for host in [
            "ads.example.net",       // Substr
            "tracker42.example.com", // Regex
            "example.com",           // Domain (self)
            "a.example.com",         // Domain (subdomain)
            "full.test",             // Full
            "attred.com",
            "attrfalse.com", // attributes only matter when filtered
            "attrimplicit.com",
        ] {
            assert_eq!(r.select(&target(host, 443), "in"), "direct", "{host}");
        }
        for host in [
            "full.test.example",    // Full is exact only
            "example.com.evil.net", // Domain is a label suffix
            "notexample.com",
            "tracker.example.org", // Regex needs digits
        ] {
            assert_eq!(r.select(&target(host, 443), "in"), "proxy", "{host}");
        }

        // `geosite:CODE@attr` keeps only entries carrying every attribute;
        // a bool attribute set to false does not count, one without a bool does.
        let r = build(vec![domain_rule(&["geosite:test@ads"], "blocked")]);
        assert_eq!(r.select(&target("attred.com", 443), "in"), "blocked");
        assert_eq!(r.select(&target("attrimplicit.com", 443), "in"), "blocked");
        assert_eq!(r.select(&target("attrfalse.com", 443), "in"), "proxy");
        assert_eq!(r.select(&target("example.com", 443), "in"), "proxy");

        // Code and attribute keys are matched case-insensitively.
        let r = build(vec![domain_rule(&["geosite:TeSt@ADS"], "blocked")]);
        assert_eq!(r.select(&target("attred.com", 443), "in"), "blocked");

        // A different code in the same file works too.
        let r = build(vec![domain_rule(&["geosite:google"], "google")]);
        assert_eq!(r.select(&target("www.google.com", 443), "in"), "google");
        assert_eq!(r.select(&target("example.com", 443), "in"), "proxy");

        // Unknown code: explicit error naming the file.
        let err = Router::new_with_asset_dir(
            &routing("AsIs", vec![domain_rule(&["geosite:nope"], "x")]),
            "proxy".into(),
            Some(&dir),
        )
        .unwrap_err();
        let text = format!("{err:#}");
        assert!(text.contains("NOPE"), "{text}");
        assert!(text.contains("not found"), "{text}");
        assert!(text.contains(GEOSITE_FILE), "{text}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_asset_files_report_the_asset_hint() {
        let dir = temp_asset_dir("empty");
        let err = Router::new_with_asset_dir(
            &routing("AsIs", vec![domain_rule(&["geosite:cn"], "x")]),
            "proxy".into(),
            Some(&dir),
        )
        .unwrap_err();
        let text = format!("{err:#}");
        assert!(text.contains(GEOSITE_FILE), "{text}");
        assert!(text.contains("XRAY_LOCATION_ASSET"), "{text}");

        let err = Router::new_with_asset_dir(
            &routing("AsIs", vec![ip_rule(&["geoip:cn"], "x")]),
            "proxy".into(),
            Some(&dir),
        )
        .unwrap_err();
        let text = format!("{err:#}");
        assert!(text.contains(GEOIP_FILE), "{text}");
        assert!(text.contains("XRAY_LOCATION_ASSET"), "{text}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn geoip_dat_matching_reverse_and_custom_cidrs() {
        let dir = temp_asset_dir("geoip");
        let v6_net = [0x20u8, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let data = list(&[
            geoip("TEST", &[cidr(&[10, 0, 0, 0], 8), cidr(&v6_net, 32)], false),
            geoip("REV", &[cidr(&[192, 168, 0, 0], 16)], true),
        ]);
        std::fs::write(dir.join(GEOIP_FILE), data).unwrap();
        let build = |rules: Vec<RoutingRule>| {
            Router::new_with_asset_dir(&routing("AsIs", rules), "proxy".into(), Some(&dir)).unwrap()
        };

        let r = build(vec![ip_rule(&["geoip:test"], "direct")]);
        assert_eq!(r.select(&target("10.1.2.3", 443), "in"), "direct");
        assert_eq!(r.select(&target("2001:db8::1", 443), "in"), "direct");
        assert_eq!(r.select(&target("11.0.0.1", 443), "in"), "proxy");
        assert_eq!(r.select(&target("8.8.8.8", 443), "in"), "proxy");

        // `!geoip:CODE` inverts the whole set.
        let r = build(vec![ip_rule(&["!geoip:test"], "notdirect")]);
        assert_eq!(r.select(&target("11.0.0.1", 443), "in"), "notdirect");
        assert_eq!(r.select(&target("10.1.2.3", 443), "in"), "proxy");

        // The file's own reverse_match flag is honoured.
        let r = build(vec![ip_rule(&["geoip:rev"], "rev")]);
        assert_eq!(r.select(&target("8.8.8.8", 443), "in"), "rev");
        assert_eq!(r.select(&target("192.168.1.1", 443), "in"), "proxy");

        // ... and `!` on top of it cancels it out.
        let r = build(vec![ip_rule(&["!geoip:rev"], "notrev")]);
        assert_eq!(r.select(&target("192.168.1.1", 443), "in"), "notrev");
        assert_eq!(r.select(&target("8.8.8.8", 443), "in"), "proxy");

        // `!CIDR` reverses a custom CIDR.
        let r = build(vec![ip_rule(&["!10.0.0.0/8"], "not10")]);
        assert_eq!(r.select(&target("11.0.0.1", 443), "in"), "not10");
        assert_eq!(r.select(&target("10.1.2.3", 443), "in"), "proxy");

        // A domain target never satisfies an IP-only rule in AsIs mode.
        let r = build(vec![ip_rule(&["geoip:test"], "direct")]);
        assert_eq!(r.select(&target("example.com", 443), "in"), "proxy");

        // Unknown code: explicit error naming the file and code.
        let err = Router::new_with_asset_dir(
            &routing("AsIs", vec![ip_rule(&["geoip:nope"], "x")]),
            "proxy".into(),
            Some(&dir),
        )
        .unwrap_err();
        let text = format!("{err:#}");
        assert!(text.contains("NOPE"), "{text}");
        assert!(text.contains("not found"), "{text}");
        assert!(text.contains(GEOIP_FILE), "{text}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn select_async_honours_ip_if_non_match_and_ip_on_demand() {
        let rules = || vec![ip_rule(&["127.0.0.0/8"], "direct")];

        // AsIs: the domain target stays unresolved and never matches IP rules.
        let r = Router::new(&routing("AsIs", rules()), "proxy".into()).unwrap();
        assert_eq!(
            r.select_async(&target("localhost", 80), "in").await,
            "proxy"
        );

        // IPIfNonMatch: first pass misses, then "localhost" is resolved and the
        // second pass matches 127.0.0.0/8. The synchronous `select` is AsIs.
        let r = Router::new(&routing("IPIfNonMatch", rules()), "proxy".into()).unwrap();
        assert_eq!(r.select(&target("localhost", 80), "in"), "proxy");
        assert_eq!(
            r.select_async(&target("localhost", 80), "in").await,
            "direct"
        );

        // IPOnDemand: resolution happens while evaluating the IP condition.
        let r = Router::new(&routing("IPOnDemand", rules()), "proxy".into()).unwrap();
        assert_eq!(
            r.select_async(&target("localhost", 80), "in").await,
            "direct"
        );

        // A rule with both a domain and an IP condition only matches a domain
        // target once its IPs are available (IPIfNonMatch second pass).
        let combo = RoutingRule {
            domain: vec!["domain:localhost".into()],
            ip: vec!["127.0.0.0/8".into()],
            outbound_tag: Some("combo".into()),
            ..Default::default()
        };
        let r = Router::new(&routing("IPIfNonMatch", vec![combo]), "proxy".into()).unwrap();
        assert_eq!(
            r.select_async(&target("localhost", 80), "in").await,
            "combo"
        );

        // Domain rules still win before any resolution.
        let r = Router::new(
            &routing(
                "IPIfNonMatch",
                vec![
                    domain_rule(&["domain:localhost"], "bydomain"),
                    ip_rule(&["127.0.0.0/8"], "direct"),
                ],
            ),
            "proxy".into(),
        )
        .unwrap();
        assert_eq!(
            r.select_async(&target("localhost", 80), "in").await,
            "bydomain"
        );

        // An IP target is matched directly in every strategy.
        for strategy in ["AsIs", "IPIfNonMatch", "IPOnDemand"] {
            let r = Router::new(&routing(strategy, rules()), "proxy".into()).unwrap();
            assert_eq!(
                r.select_async(&target("127.0.0.1", 80), "in").await,
                "direct",
                "{strategy}"
            );
        }
    }

    #[tokio::test]
    async fn user_rules_match_the_authenticated_email() {
        let mut rule = RoutingRule {
            outbound_tag: Some("block".into()),
            ..Default::default()
        };
        rule.extra
            .insert("user".into(), json!(["alice@example.com", "regexp:^bob@"]));
        let r = Router::new(&routing("AsIs", vec![rule]), "proxy".into()).unwrap();
        let ctx = |email: Option<&str>| RouteContext {
            source: None,
            protocol: None,
            user: email.map(str::to_owned),
            local: None,
            attrs: None,
        };
        for email in ["alice@example.com", "bob@example.org"] {
            assert_eq!(
                r.select_async_with(&target("example.com", 80), "in", &ctx(Some(email)))
                    .await,
                "block",
                "{email}"
            );
        }
        assert_eq!(
            r.select_async_with(
                &target("example.com", 80),
                "in",
                &ctx(Some("carol@example.com"))
            )
            .await,
            "proxy"
        );
        // No authenticated email never matches a user rule.
        assert_eq!(
            r.select_async_with(&target("example.com", 80), "in", &ctx(None))
                .await,
            "proxy"
        );
        // Invalid user regexp is a configuration error.
        let mut bad = RoutingRule {
            outbound_tag: Some("block".into()),
            ..Default::default()
        };
        bad.extra.insert("user".into(), json!(["regexp:("]));
        assert!(Router::new(&routing("AsIs", vec![bad]), "proxy".into()).is_err());
    }

    #[tokio::test]
    async fn attrs_rules_match_xray_style_regular_expressions() {
        let mut rule = RoutingRule {
            outbound_tag: Some("block".into()),
            ..Default::default()
        };
        rule.extra.insert(
            "attrs".into(),
            json!({":method": "POST", ":path": "^/api/v[0-9]+/", "X-Custom": "peach"}),
        );
        let r = Router::new(&routing("AsIs", vec![rule]), "proxy".into()).unwrap();
        let ctx = |method: &str, path: &str, header: &str| RouteContext {
            source: None,
            local: None,
            protocol: None,
            user: None,
            attrs: Some(BTreeMap::from([
                (":method".to_owned(), method.to_owned()),
                (":path".to_owned(), path.to_owned()),
                ("x-custom".to_owned(), header.to_owned()),
            ])),
        };
        assert_eq!(
            r.select_async_with(
                &target("example.com", 80),
                "in",
                &ctx("POST", "/api/v2/users", "peach")
            )
            .await,
            "block"
        );
        // Every configured key must be present and match; Xray regexps are
        // unanchored by default, so "POSTED" also matches "POST".
        for bad in [
            ctx("GET", "/api/v2/users", "peach"),
            ctx("POST", "/other", "peach"),
            ctx("POST", "/api/v2/users", "pear"),
        ] {
            assert_eq!(
                r.select_async_with(&target("example.com", 80), "in", &bad)
                    .await,
                "proxy"
            );
        }
        // No attributes in context never matches an attrs-only rule.
        assert_eq!(
            r.select_async_with(&target("example.com", 80), "in", &RouteContext::default())
                .await,
            "proxy"
        );

        // `regexp:` is accepted as an explicit inline prefix.
        let mut explicit = RoutingRule {
            outbound_tag: Some("explicit".into()),
            ..Default::default()
        };
        explicit
            .extra
            .insert("attrs".into(), json!({":path": "regexp:/download$"}));
        let r = Router::new(&routing("AsIs", vec![explicit]), "proxy".into()).unwrap();
        assert_eq!(
            r.select_async_with(
                &target("example.com", 80),
                "in",
                &ctx("GET", "/download", "none")
            )
            .await,
            "explicit"
        );
    }

    #[test]
    fn invalid_attrs_rules_are_errors() {
        let bad = |value: serde_json::Value| {
            let mut rule = RoutingRule {
                outbound_tag: Some("x".into()),
                ..Default::default()
            };
            rule.extra.insert("attrs".into(), value);
            Router::new(&routing("AsIs", vec![rule]), "proxy".into())
                .unwrap_err()
                .to_string()
        };
        assert!(bad(json!("value")).contains("attrs must be an object"));
        assert!(bad(json!({":path": 123})).contains("must be a string"));
        assert!(bad(json!({":path": "("})).contains("invalid regexp in attrs"));
    }

    #[tokio::test]
    async fn source_port_and_local_address_rules_match() {
        let make = |key: &str, value: serde_json::Value| -> Router {
            let mut rule = RoutingRule {
                outbound_tag: Some("block".into()),
                ..Default::default()
            };
            rule.extra.insert(key.into(), value);
            Router::new(&routing("AsIs", vec![rule]), "proxy".into()).unwrap()
        };
        let ctx = |source: Option<&str>, local: Option<&str>| RouteContext {
            source: source.map(|s| s.parse().unwrap()),
            local: local.map(|s| s.parse().unwrap()),
            protocol: None,
            user: None,
            attrs: None,
        };
        let src = Some("1.2.3.4:1500");
        let loc = Some("192.168.1.20:8443");

        let r = make("sourcePort", json!("1234-1600"));
        assert_eq!(
            r.select_async_with(&target("example.com", 80), "in", &ctx(src, loc))
                .await,
            "block"
        );
        assert_eq!(
            r.select_async_with(
                &target("example.com", 80),
                "in",
                &ctx(Some("1.2.3.4:1000"), loc)
            )
            .await,
            "proxy"
        );

        let r = make("localIP", json!(["192.168.0.0/16"]));
        assert_eq!(
            r.select_async_with(&target("example.com", 80), "in", &ctx(src, loc))
                .await,
            "block"
        );
        assert_eq!(
            r.select_async_with(
                &target("example.com", 80),
                "in",
                &ctx(src, Some("10.0.0.1:8443"))
            )
            .await,
            "proxy"
        );

        let r = make("localPort", json!(8443));
        assert_eq!(
            r.select_async_with(&target("example.com", 80), "in", &ctx(src, loc))
                .await,
            "block"
        );
        assert_eq!(
            r.select_async_with(
                &target("example.com", 80),
                "in",
                &ctx(src, Some("192.168.1.20:443"))
            )
            .await,
            "proxy"
        );

        // Without the corresponding connection context the rule never matches.
        for key in ["sourcePort", "localIP", "localPort"] {
            let value = match key {
                "sourcePort" => json!("1234-1600"),
                "localIP" => json!(["192.168.0.0/16"]),
                _ => json!(8443),
            };
            let r = make(key, value);
            assert_eq!(
                r.select_async_with(&target("example.com", 80), "in", &ctx(None, None))
                    .await,
                "proxy",
                "{key}"
            );
        }
    }
}
