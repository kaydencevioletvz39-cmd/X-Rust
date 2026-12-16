use crate::address::Target;
use crate::config::{BalancerConfig, RoutingConfig, RoutingRule};
use crate::geodata::{GeoData, GeoIpEntry, GeoSite, SiteDomain, SiteType};
use anyhow::{bail, Context, Result};
use rand::Rng;
use regex::{Regex, RegexBuilder};
use serde_json::Value;
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

#[derive(Clone, Debug)]
pub struct Cidr {
    network: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// Parses one CIDR/IP entry the way Xray's `parseCIDR`
    /// (`common/geodata/rule_parser.go`) does: the address part is parsed with
    /// `net.ParseAddress` semantics (one pair of surrounding brackets is
    /// stripped, then whitespace is trimmed when the first or last byte is not
    /// alphanumeric) and an empty prefix after the `/` means the maximum
    /// prefix length, so `"10.0.0.0/"` is `10.0.0.0/32`.
    pub fn parse(s: &str) -> Option<Self> {
        let (addr_str, prefix_str) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr = parse_ip_like_xray(addr_str)?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix_str {
            // Xray: `if prefixStr != "" { ... }`, i.e. an empty prefix is the
            // maximum prefix length.
            None | Some("") => max,
            Some(p) => {
                // `strconv.ParseUint(p, 10, 32)`: digits only (no sign, no
                // whitespace), then it must fit the address family.
                if !p.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                let n = p.parse::<u32>().ok()?;
                if n > u32::from(max) {
                    return None;
                }
                n as u8
            }
        };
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

/// `common/net.ParseAddress` on the address part of a CIDR entry: strip one
/// pair of surrounding brackets, trim whitespace when the first or last byte
/// is not alphanumeric, then parse as an IP literal. Anything else is not an
/// IP (Xray falls back to a domain address, which `parseCIDR` rejects).
fn parse_ip_like_xray(s: &str) -> Option<IpAddr> {
    let mut addr = s;
    if addr.len() > 1 && addr.starts_with('[') && addr.ends_with(']') {
        addr = &addr[1..addr.len() - 1];
    }
    if let (Some(&first), Some(&last)) = (addr.as_bytes().first(), addr.as_bytes().last()) {
        if !first.is_ascii_alphanumeric() || !last.is_ascii_alphanumeric() {
            addr = addr.trim();
        }
    }
    addr.parse::<IpAddr>().ok()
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
    ///
    /// Every prefix is matched case-sensitively, as Xray's
    /// `parseCustomDomainRule` does: `"Domain:example.com"` is a bare
    /// `Domain_Substr("domain:example.com")` rule, not a label suffix.
    ///
    /// The default (bare) type is Xray's `Domain_Substr`: a substring match on
    /// the lowercased value. Both `geodata.ParseDomainRules(..., Domain_Substr)`
    /// callers — sniffing `domainsExcluded` (`infra/conf/xray.go`) and routing
    /// `domain` rules (`infra/conf/router.go`) — use that default, so a bare
    /// `example.com` matches `notexample.com` and `example.com.evil.net`, while
    /// `domain:example.com` is the label-suffix rule. The value is used
    /// verbatim (no trimming), so an empty entry is `Substr("")` and matches
    /// every domain, as in Xray. A trailing dot is part of the value: Xray
    /// only lowercases the pattern and the input, so `domain:example.com`
    /// does not match `example.com.`.
    ///
    /// `dotless:` embeds its substring **verbatim** in the generated regex
    /// (`^[^.]*` + substring + `[^.]*$`), with no case folding and no
    /// escaping: `dotless:a+b` is the regex quantifier `a+`, and
    /// `dotless:Local` never matches because the input domain is lowercased.
    pub(crate) fn parse(raw: &str) -> Result<Self> {
        let s = raw;
        if s.starts_with("geosite:") {
            bail!("geosite rule \"{s}\" must be expanded against geosite.dat");
        }
        for prefix in ["ext:", "ext-domain:", "ext-site:"] {
            if s.starts_with(prefix) {
                bail!(
                    "domain rule \"{s}\" uses the unsupported \"{prefix}\" prefix; \
                     only geosite: and inline matchers (domain:, full:, keyword:, regexp:, dotless:) are supported"
                );
            }
        }
        if let Some(v) = s.strip_prefix("full:") {
            // Xray's `parseDomain` lowercases the pattern and keeps a trailing
            // dot verbatim (`strings.ToLower` only).
            return Ok(Self::Full(v.to_ascii_lowercase()));
        }
        if let Some(v) = s.strip_prefix("domain:") {
            return Ok(Self::Suffix(v.to_ascii_lowercase()));
        }
        if let Some(v) = s.strip_prefix("keyword:") {
            return Ok(Self::Keyword(v.to_ascii_lowercase()));
        }
        if let Some(pattern) = s.strip_prefix("regexp:") {
            // Xray matches regular expressions against the lowercased domain
            // and keeps the pattern's own case.
            return Ok(Self::Regex(compile_regex(pattern, s)?));
        }
        if let Some(substr) = s.strip_prefix("dotless:") {
            if substr.contains('.') {
                bail!("dotless rule \"{s}\" must not contain a dot");
            }
            // Xray embeds the substring verbatim (no escaping, no case fold):
            // `dotless:a+b` compiles to `^[^.]*a+b[^.]*$`.
            let pattern = if substr.is_empty() {
                "^[^.]*$".to_owned()
            } else {
                format!("^[^.]*{substr}[^.]*$")
            };
            // Keep Unicode mode for the generated pattern: with `unicode(false)`
            // a negated class like `[^.]` may match invalid UTF-8 and the
            // regex crate rejects it for `&str` input.
            return Ok(Self::Regex(Regex::new(&pattern).with_context(|| {
                format!("invalid dotless rule \"{s}\": {pattern}")
            })?));
        }
        // Xray's default domain type is `Domain_Substr`, built with the
        // lowercased value.
        Ok(Self::Keyword(s.to_ascii_lowercase()))
    }

    pub(crate) fn matches(&self, domain: &str) -> bool {
        // Xray lowercases the input domain only (`condition.go`,
        // `dispatcher/default.go`) and then matches it verbatim: a trailing
        // dot is part of the domain, so `domain:example.com` does not match
        // `example.com.` (and `domain:example.com.` only matches that name).
        // An empty domain never matches (Xray's `DomainMatcher.Apply` returns
        // false for it before consulting the matcher).
        if domain.is_empty() {
            return false;
        }
        let d = domain.to_ascii_lowercase();
        let d = d.as_str();
        match self {
            Self::Full(v) => d == v.as_str(),
            Self::Suffix(v) => {
                d == *v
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

/// Xray compiles every `attrs` value verbatim as a regular expression
/// (`regexp.MustCompile(value)` in `app/router/config.go`; anchoring is up to
/// the user). Unlike `domain` rules there is no `regexp:` prefix syntax: a
/// value such as `regexp:/download$` is a regex that requires the literal
/// `regexp:`. Rule keys are lowercased when matched against the context.
fn compile_attr_regex(pattern: &str, key: &str) -> Result<Regex> {
    RegexBuilder::new(pattern)
        .unicode(false)
        .build()
        .with_context(|| format!("invalid regexp in attrs rule for \"{key}\": {pattern}"))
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
        // `geodata.parseDomain` lowercases Domain/Full values and keeps them
        // verbatim; a trailing dot is not stripped.
        SiteType::Domain => Some(DomainMatcher::Suffix(entry.value.to_ascii_lowercase())),
        SiteType::Full => Some(DomainMatcher::Full(entry.value.to_ascii_lowercase())),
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
        // Entries are used verbatim, like Xray's `ParseDomainRules` (which does
        // not trim): `"   "` is a substring of three spaces and `""` is
        // `Substr("")`, matching every domain.
        let s = raw;
        // Xray's `ParseDomainRules` matches the prefix case-sensitively:
        // `"Geosite:test"` is a bare `Domain_Substr` rule, not a geosite rule.
        if let Some(rest) = s.strip_prefix("geosite:") {
            return self.geosite_matchers(rest, s);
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
        // Xray's `ParseIPRules` uses the entry verbatim (no trimming).
        let mut s = raw;
        // Xray's cutReversePrefix: every leading '!' toggles reverse matching.
        let mut reverse = false;
        while let Some(rest) = s.strip_prefix('!') {
            s = rest;
            reverse = !reverse;
        }
        // `geoip:` and the `ext:` / `ext-ip:` markers are matched
        // case-sensitively, as in Xray's `ParseIPRules`: `"GeoIP:CN"` is not a
        // geoip rule and fails the CIDR parse instead.
        if let Some(code) = s.strip_prefix("geoip:") {
            let mut code = code;
            let mut code_reverse = false;
            while let Some(rest) = code.strip_prefix('!') {
                code = rest;
                code_reverse = !code_reverse;
            }
            reverse ^= code_reverse;
            if code.is_empty() {
                bail!("geoip rule \"{raw}\" has an empty code");
            }
            let entry = self
                .geo
                .geoip(code)
                .with_context(|| format!("geoip rule \"{raw}\""))?;
            return Ok(vec![IpMatcher::GeoIp { entry, reverse }]);
        }
        if s.starts_with("ext:") || s.starts_with("ext-ip:") {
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
    /// `balancerTag`: consulted only when `outbound` is `None`.
    balancer: Option<String>,
}

/// Contextual information used by routing rules that are not properties of
/// the target (source address, sniffed content protocol, authenticated user).
#[derive(Clone, Debug, Default)]
pub struct RouteContext {
    /// Source/peer address of the inbound connection, when known.
    pub source: Option<SocketAddr>,
    /// Local address of the accepted inbound socket, when known.
    pub local: Option<SocketAddr>,
    /// Sniffed content protocol as Xray reports it: `http1` for an HTTP/1
    /// request, `tls` for a TLS ClientHello. `protocol` rules match it with a
    /// prefix test (`protocol: ["http"]` matches `http1`, `protocol: ["tls"]`
    /// matches `tls`), so `protocol: ["https"]` / `["ssl"]` match nothing in
    /// Xray or here.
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
        let balancer_raw = extra.remove("balancerTag");
        // Xray's `RouterRule` accepts `ruleTag` on every rule (it names the rule
        // in `ListRule`/`RemoveRule`, duplicate detection and access logs). It
        // has no effect on routing, so only the type is validated.
        if let Some(value) = extra.remove("ruleTag") {
            match value {
                Value::String(_) | Value::Null => {}
                other => bail!("routing rule \"ruleTag\" must be a string, found {other}"),
            }
        }
        let unsupported: Vec<&str> = extra
            .keys()
            .filter(|k| k.as_str() != "type")
            .map(String::as_str)
            .collect();
        if !unsupported.is_empty() {
            bail!(
                "routing rule uses unsupported field(s): {} (supported: domain, ip, source, sourcePort, localIP, localPort, protocol, user, attrs, port, network, inboundTag, outboundTag, balancerTag, ruleTag)",
                unsupported.join(", ")
            );
        }
        // Xray's `parseFieldRule`: a non-empty `outboundTag` wins, otherwise
        // `balancerTag` is used, otherwise the rule is rejected. An empty
        // string is the same as an absent field on both sides.
        let outbound = rule.outbound_tag.filter(|tag| !tag.is_empty());
        let balancer = match balancer_raw {
            None | Some(Value::Null) => None,
            Some(Value::String(tag)) if tag.is_empty() => None,
            Some(Value::String(tag)) => Some(tag),
            Some(other) => bail!("routing rule \"balancerTag\" must be a string, found {other}"),
        };
        if outbound.is_none() && balancer.is_none() {
            bail!("neither outboundTag nor balancerTag is specified in routing rule");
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
                    compile_attr_regex(expression, &normalized)?,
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
            outbound,
            balancer,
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
            // Xray lowercases context keys before matching (`strings.ToLower`,
            // no trimming), so header names are case-insensitive here but a
            // key the sniffer recorded with whitespace in it (`"host "` from
            // `Host : x`) stays distinct from `"host"`. Without attributes no
            // match.
            let Some(attributes) = ctx.attrs.as_ref() else {
                return false;
            };
            let lowered: BTreeMap<String, &str> = attributes
                .iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), v.as_str()))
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BalancingStrategy {
    Random,
    RoundRobin,
    /// Accepted for Xray compatibility. Both health-based strategies need an
    /// observatory; this build has none, so there is never any health data and
    /// the strategy selects nothing (Xray: `observer is nil` → `""` →
    /// `fallbackTag`, else the default outbound). See [`Balancer::select`].
    LeastLoad,
    LeastPing,
}

impl BalancingStrategy {
    /// Xray lowercases the strategy name, treats an empty name as `random`,
    /// and rejects anything else (`infra/conf/router.go: BalancingRule.Build`).
    fn parse(raw: &str) -> Result<Self> {
        match raw.to_ascii_lowercase().as_str() {
            "" | "random" => Ok(Self::Random),
            "roundrobin" => Ok(Self::RoundRobin),
            "leastload" => Ok(Self::LeastLoad),
            "leastping" => Ok(Self::LeastPing),
            other => bail!(
                "unknown balancing strategy: {other} (supported: random, roundRobin, leastLoad, leastPing)"
            ),
        }
    }
}

/// A compiled `routing.balancers[]` entry.
#[derive(Debug)]
struct Balancer {
    strategy: BalancingStrategy,
    fallback_tag: Option<String>,
    /// Outbound tags that matched the selectors, sorted. Xray's outbound
    /// manager (`app/proxyman/outbound/outbound.go: Manager.Select`) matches
    /// each selector as a tag prefix and sorts the matching tags
    /// lexicographically, so candidate order does not depend on the order of
    /// `outbounds` in the configuration.
    candidates: Vec<String>,
    /// Round-robin cursor. `Router` selection methods take `&self`, so the
    /// per-balancer state lives behind an atomic.
    cursor: AtomicUsize,
}

impl Balancer {
    fn compile(cfg: &BalancerConfig, outbound_tags: Option<&[String]>) -> Result<Self> {
        // Xray's BalancingRule.Build: empty tag, empty selector list and
        // unknown strategies are configuration errors.
        if cfg.tag.is_empty() {
            bail!("empty balancer tag");
        }
        if !cfg.extra.is_empty() {
            let fields: Vec<&str> = cfg.extra.keys().map(String::as_str).collect();
            bail!(
                "balancer \"{}\" uses unsupported field(s): {} (supported: tag, selector, strategy, fallbackTag)",
                cfg.tag,
                fields.join(", ")
            );
        }
        if cfg.selector.is_empty() {
            bail!("empty selector list for balancer \"{}\"", cfg.tag);
        }
        if cfg.selector.iter().any(|selector| selector.is_empty()) {
            bail!(
                "balancer \"{}\" has an empty selector entry; an empty prefix would match every outbound",
                cfg.tag
            );
        }
        let strategy = BalancingStrategy::parse(&cfg.strategy.kind)?;
        if let Some(settings) = &cfg.strategy.settings {
            if !(settings.is_null() || settings.is_object()) {
                bail!(
                    "balancer \"{}\" strategy settings must be a JSON object, found {settings}",
                    cfg.tag
                );
            }
        }
        // Xray compares `fallbackTag != ""`, so an empty string means "none".
        let fallback_tag = cfg.fallback_tag.clone().filter(|tag| !tag.is_empty());
        let candidates = match outbound_tags {
            Some(tags) => {
                if let Some(fallback) = &fallback_tag {
                    if !tags.iter().any(|tag| tag == fallback) {
                        bail!(
                            "balancer \"{}\" fallbackTag references unknown outbound tag \"{fallback}\"",
                            cfg.tag
                        );
                    }
                }
                let mut matched: Vec<String> = tags
                    .iter()
                    .filter(|tag| cfg.selector.iter().any(|sel| tag.starts_with(sel.as_str())))
                    .cloned()
                    .collect();
                matched.sort();
                matched.dedup();
                matched
            }
            // The caller did not provide the outbound list (the legacy
            // `Router::new` / `new_with_asset_dir` constructors): selectors
            // cannot be resolved, so no outbound is a candidate and
            // `fallbackTag` is not validated.
            None => Vec::new(),
        };
        Ok(Self {
            strategy,
            fallback_tag,
            candidates,
            cursor: AtomicUsize::new(0),
        })
    }

    /// Selects an outbound tag for a matched rule.
    ///
    /// Mirrors Xray's `Balancer.PickOutbound` + strategies: a strategy with
    /// no candidates (or one that produces the empty tag) falls back to
    /// `fallbackTag`; without a `fallbackTag` the route lookup fails and the
    /// dispatcher uses the default outbound.
    ///
    /// `leastLoad` and `leastPing` always produce the empty tag here: both
    /// Xray strategies read health data from an observatory, and this build has
    /// no observatory, so `getNodes` / `PickOutbound` return no node in Xray
    /// (`strategy_leastload.go:143-145`, `strategy_leastping.go:31-34`). The
    /// candidates are therefore never selected and the configured `fallbackTag`
    /// (or the default outbound) is used, exactly as in Xray without an
    /// `observatory` app. `random` and `roundRobin` work on the candidate list
    /// directly (Xray only filters dead outbounds out of them when an
    /// observatory exists, which is never the case here).
    fn select(&self) -> Option<&str> {
        if self.candidates.is_empty() {
            return self.fallback_tag.as_deref();
        }
        match self.strategy {
            BalancingStrategy::RoundRobin => Some(self.next_round_robin()),
            BalancingStrategy::Random => Some(self.pick_random()),
            // No observatory → no health data → empty tag → `fallbackTag`,
            // else `None` (the caller uses the default outbound).
            BalancingStrategy::LeastLoad | BalancingStrategy::LeastPing => {
                self.fallback_tag.as_deref()
            }
        }
    }

    fn next_round_robin(&self) -> &str {
        let n = self.candidates.len();
        let index = self.cursor.fetch_add(1, Ordering::Relaxed) % n;
        &self.candidates[index]
    }

    fn pick_random(&self) -> &str {
        let index = rand::thread_rng().gen_range(0..self.candidates.len());
        &self.candidates[index]
    }
}

#[derive(Debug)]
pub struct Router {
    rules: Vec<CompiledRule>,
    balancers: BTreeMap<String, Balancer>,
    default_outbound: String,
    pub domain_strategy: String,
    strategy: Strategy,
}

impl Router {
    /// Builds a router that looks `geosite.dat` / `geoip.dat` up in
    /// `XRAY_LOCATION_ASSET`, next to the executable, and in the working
    /// directory (in that order).
    ///
    /// No outbound tag list is supplied, so balancer selectors match nothing
    /// and a rule that uses a balancer falls back to the balancer's
    /// `fallbackTag` (or to `default_outbound`). Use
    /// [`Router::new_with_outbound_tags`] to resolve selectors against the
    /// configured outbounds.
    pub fn new(routing: &RoutingConfig, default_outbound: String) -> Result<Self> {
        Self::build(routing, default_outbound, None, None)
    }

    /// Like [`Router::new`], with the ordered list of configured outbound
    /// tags. Balancer `selector` entries are matched as tag prefixes against
    /// this list (the candidates are then sorted, as Xray does) and a
    /// balancer's `fallbackTag` must name one of the tags.
    pub fn new_with_outbound_tags(
        routing: &RoutingConfig,
        default_outbound: String,
        outbound_tags: &[String],
    ) -> Result<Self> {
        Self::build(routing, default_outbound, Some(outbound_tags), None)
    }

    /// Builds a router whose asset files are loaded from `asset_dir` only.
    /// This keeps tests and embedders independent of `XRAY_LOCATION_ASSET` and
    /// of the process working directory.
    pub fn new_with_asset_dir(
        routing: &RoutingConfig,
        default_outbound: String,
        asset_dir: Option<&Path>,
    ) -> Result<Self> {
        Self::build(routing, default_outbound, None, asset_dir)
    }

    fn build(
        routing: &RoutingConfig,
        default_outbound: String,
        outbound_tags: Option<&[String]>,
        asset_dir: Option<&Path>,
    ) -> Result<Self> {
        let strategy = Strategy::parse(&routing.domain_strategy)?;
        let mut balancers: BTreeMap<String, Balancer> = BTreeMap::new();
        for cfg in &routing.balancers {
            if balancers.contains_key(&cfg.tag) {
                bail!("duplicate balancer tag \"{}\"", cfg.tag);
            }
            balancers.insert(cfg.tag.clone(), Balancer::compile(cfg, outbound_tags)?);
        }
        let mut geo = GeoData::new(asset_dir);
        let mut compiler = RuleCompiler { geo: &mut geo };
        let rules = routing
            .rules
            .iter()
            .cloned()
            .map(|rule| CompiledRule::compile(rule, &mut compiler))
            .collect::<Result<Vec<_>>>()?;
        // Xray's ReloadRules: "balancer <tag> not found".
        for rule in &rules {
            if let Some(tag) = &rule.balancer {
                if !balancers.contains_key(tag) {
                    bail!("routing rule references unknown balancer tag \"{tag}\"");
                }
            }
        }
        Ok(Self {
            rules,
            balancers,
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

    /// Outbound tag of a matched rule. `outboundTag` wins over `balancerTag`
    /// (Xray's `parseFieldRule`); otherwise the rule's balancer selects a
    /// candidate. `None` means the balancer produced no tag and there is no
    /// `fallbackTag`, which is Xray's "balancing strategy returns empty tag"
    /// error: the caller falls back to `default_outbound` and later rules are
    /// not tried.
    fn rule_tag<'a>(&'a self, rule: &'a CompiledRule) -> Option<&'a str> {
        if let Some(tag) = &rule.outbound {
            return Some(tag);
        }
        let balancer_tag = rule.balancer.as_deref()?;
        self.balancers.get(balancer_tag).and_then(Balancer::select)
    }

    fn pick<'a>(
        &'a self,
        target: &Target,
        inbound_tag: &str,
        resolved: &[IpAddr],
        ctx: &RouteContext,
    ) -> Option<&'a str> {
        let rule = self.first_match(target, inbound_tag, resolved, ctx)?;
        self.rule_tag(rule)
    }

    /// First rule matching the target. A matched rule always decides the
    /// route: later rules are only consulted when nothing matched.
    fn first_match<'a>(
        &'a self,
        target: &Target,
        inbound_tag: &str,
        resolved: &[IpAddr],
        ctx: &RouteContext,
    ) -> Option<&'a CompiledRule> {
        self.rules
            .iter()
            .find(|rule| rule.matches(target, inbound_tag, resolved, ctx))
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
                if let Some(rule) = self.first_match(target, inbound_tag, &[], ctx) {
                    return self.rule_tag(rule).unwrap_or(&self.default_outbound);
                }
                if target.address.domain().is_some() {
                    let ips = resolve_ips(target).await;
                    if !ips.is_empty() {
                        if let Some(rule) = self.first_match(target, inbound_tag, &ips, ctx) {
                            return self.rule_tag(rule).unwrap_or(&self.default_outbound);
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
                        return self.rule_tag(rule).unwrap_or(&self.default_outbound);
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
            balancers: Vec::new(),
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

        // Xray's default (bare) domain type is Domain_Substr: a substring
        // match, so `example.com` matches `notexample.com` and
        // `example.com.evil.net` too. `domain:` stays the label suffix.
        let bare = DomainMatcher::parse("Example.com").unwrap();
        assert!(bare.matches("example.com"));
        assert!(bare.matches("sub.example.com"));
        assert!(bare.matches("notexample.com"));
        assert!(bare.matches("example.com.evil.net"));
        assert!(!bare.matches("example.org"));
        assert!(!DomainMatcher::parse("domain:example.com")
            .unwrap()
            .matches("notexample.com"));
        // An empty entry is Xray's Substr("") and matches every domain.
        assert!(DomainMatcher::parse("").unwrap().matches("anything.test"));
    }

    #[test]
    fn bare_domain_rule_uses_xray_domain_substr_semantics() {
        let r = empty_router(vec![
            domain_rule(&["example.com"], "bare"),
            domain_rule(&["domain:suffix.test"], "suffix"),
            domain_rule(&["full:exact.test"], "full"),
            domain_rule(&["keyword:tracker"], "keyword"),
        ]);
        // Bare entry: substring match (geodata.Domain_Substr).
        for host in [
            "example.com",
            "sub.example.com",
            "notexample.com",
            "example.com.evil.net",
            "my-example.com.org",
        ] {
            assert_eq!(r.select(&target(host, 80), "in"), "bare", "{host}");
        }
        assert_eq!(r.select(&target("example.org", 80), "in"), "proxy");
        // `domain:` is a label suffix: the match must start after a dot.
        assert_eq!(r.select(&target("suffix.test", 80), "in"), "suffix");
        assert_eq!(r.select(&target("a.suffix.test", 80), "in"), "suffix");
        assert_eq!(r.select(&target("notsuffix.test", 80), "in"), "proxy");
        // `full:` is exact, `keyword:` is a substring.
        assert_eq!(r.select(&target("exact.test", 80), "in"), "full");
        assert_eq!(r.select(&target("a.exact.test", 80), "in"), "proxy");
        assert_eq!(r.select(&target("x-tracker-y.test", 80), "in"), "keyword");
        // IP targets never satisfy a domain-only rule.
        assert_eq!(r.select(&target("10.0.0.1", 80), "in"), "proxy");

        // An empty entry is Xray's Substr("") and matches every domain target;
        // a whitespace-only entry is used verbatim and matches nothing.
        let r = empty_router(vec![domain_rule(&[""], "all")]);
        assert_eq!(r.select(&target("anything.test", 80), "in"), "all");
        assert_eq!(r.select(&target("10.0.0.1", 80), "in"), "proxy");
        let r = empty_router(vec![domain_rule(&["   "], "none")]);
        assert_eq!(r.select(&target("anything.test", 80), "in"), "proxy");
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
            balancers: Vec::new(),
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

        // `dotless:` embeds the substring verbatim (no case folding, no regex
        // escaping), like Xray's `parseCustomDomainRule`. The input domain is
        // lowercased before matching, so `dotless:Local` never matches, and
        // `dotless:a+b` is the regex quantifier `a+` followed by `b`.
        assert!(!DomainMatcher::parse("dotless:Local")
            .unwrap()
            .matches("localhost"));
        let plus = DomainMatcher::parse("dotless:a+b").unwrap();
        assert!(plus.matches("aab"));
        assert!(plus.matches("xaaab"));
        assert!(!plus.matches("xa+by"));
        assert!(!plus.matches("xb"));
        // `dotless:a.b` is still rejected: the substring must not contain a dot.
        assert!(DomainMatcher::parse("dotless:a.b").is_err());
    }

    #[test]
    fn inline_rule_prefixes_are_case_sensitive_like_xray() {
        // Xray's `parseCustomDomainRule` matches the prefixes case-sensitively:
        // `Domain:example.com` is a bare `Domain_Substr("domain:example.com")`
        // rule (matching the *string* `domain:example.com` inside a domain),
        // not a label-suffix rule.
        let r = empty_router(vec![domain_rule(
            &[
                "Domain:example.com",
                "Full:exact.test",
                "Keyword:needle",
                "Geosite:test",
                "Ext:custom.dat:cn",
            ],
            "bare",
        )]);
        assert_eq!(r.select(&target("a.example.com", 80), "in"), "proxy");
        assert_eq!(r.select(&target("example.com", 80), "in"), "proxy");
        assert_eq!(
            r.select(&target("sub.domain:example.com", 80), "in"),
            "bare"
        );
        assert_eq!(r.select(&target("exact.test", 80), "in"), "proxy");
        // The whole entry is lowercased as a Substr pattern.
        assert_eq!(
            r.select(&target("x-keyword:needle-y.test", 80), "in"),
            "bare"
        );
        assert_eq!(r.select(&target("x-geosite:test-y.test", 80), "in"), "bare");
        assert_eq!(
            r.select(&target("x-ext:custom.dat:cn-y.test", 80), "in"),
            "bare"
        );

        // `Regexp:` / `Dotless:` are not prefixes either: they are substrings
        // of a lowercased entry.
        let r = empty_router(vec![domain_rule(&["Regexp:^ads\\.test$"], "bare")]);
        assert_eq!(r.select(&target("ads.test", 80), "in"), "proxy");
        let r = empty_router(vec![domain_rule(&["Dotless:local"], "bare")]);
        assert_eq!(r.select(&target("localhost", 80), "in"), "proxy");
        // Uppercase `geosite:` is a substring rule, not a data-file lookup.
        let r = empty_router(vec![domain_rule(&["Geosite:test"], "bare")]);
        assert_eq!(
            r.select(&target("x.geosite:test.example", 80), "in"),
            "bare"
        );
    }

    #[test]
    fn domain_matching_is_trailing_dot_faithful_like_xray() {
        // Xray only lowercases the pattern and the input; a trailing dot is
        // part of the domain. `domain:example.com` therefore does not match
        // `example.com.`, and a config entry written with a trailing dot only
        // matches that exact trailing-dot name.
        let m = DomainMatcher::parse("domain:example.com").unwrap();
        assert!(m.matches("example.com"));
        assert!(!m.matches("example.com."));
        assert!(m.matches("a.example.com"));
        let m = DomainMatcher::parse("domain:example.com.").unwrap();
        assert!(m.matches("example.com."));
        assert!(!m.matches("example.com"));
        let m = DomainMatcher::parse("full:example.com").unwrap();
        assert!(!m.matches("example.com."));
        assert!(DomainMatcher::parse("full:example.com.")
            .unwrap()
            .matches("example.com."));
        assert!(DomainMatcher::parse("example.com")
            .unwrap()
            .matches("example.com."));
        assert!(!DomainMatcher::parse("regexp:^example\\.com$")
            .unwrap()
            .matches("example.com."));

        let r = empty_router(vec![
            domain_rule(&["domain:trail.test"], "suffix"),
            domain_rule(&["full:full.test"], "full"),
        ]);
        assert_eq!(r.select(&target("a.trail.test", 80), "in"), "suffix");
        assert_eq!(r.select(&target("a.trail.test.", 80), "in"), "proxy");
        assert_eq!(r.select(&target("full.test", 80), "in"), "full");
        assert_eq!(r.select(&target("full.test.", 80), "in"), "proxy");

        // An empty `domain:` / `full:` pattern does not match a normal domain
        // (Xray only looks up the pattern's labels in the trie / hash table);
        // unlike an empty bare entry, which is `Substr("")` and matches all.
        let r = empty_router(vec![domain_rule(&["domain:"], "empty-suffix")]);
        assert_eq!(r.select(&target("example.com", 80), "in"), "proxy");
        let r = empty_router(vec![domain_rule(&["full:"], "empty-full")]);
        assert_eq!(r.select(&target("example.com", 80), "in"), "proxy");
    }

    #[test]
    fn ip_entries_are_verbatim_and_case_sensitive_like_xray() {
        // An empty CIDR prefix means the maximum prefix length in Xray's
        // `parseCIDR`: `"10.0.0.0/"` is `10.0.0.0/32`.
        let c = Cidr::parse("10.0.0.0/").unwrap();
        assert!(c.contains("10.0.0.0".parse().unwrap()));
        assert!(!c.contains("10.0.0.1".parse().unwrap()));
        let c = Cidr::parse("::1/").unwrap();
        assert!(c.contains("::1".parse().unwrap()));
        assert!(!c.contains("::2".parse().unwrap()));
        // A non-numeric or overflowing prefix is still rejected.
        assert!(Cidr::parse("10.0.0.0/x").is_none());
        assert!(Cidr::parse("10.0.0.0/33").is_none());
        // Xray's ParseAddress strips one pair of brackets and trims when the
        // first/last byte is not alphanumeric.
        assert!(Cidr::parse("[10.0.0.1]")
            .unwrap()
            .contains("10.0.0.1".parse().unwrap()));
        assert!(Cidr::parse(" 10.0.0.1 ")
            .unwrap()
            .contains("10.0.0.1".parse().unwrap()));
        assert!(Cidr::parse("[2001:db8::1]/128").is_some());

        let r = empty_router(vec![ip_rule(&["10.0.0.0/"], "exact")]);
        assert_eq!(r.select(&target("10.0.0.0", 80), "in"), "exact");
        assert_eq!(r.select(&target("10.0.0.1", 80), "in"), "proxy");

        // Xray's ParseIPRules does not trim the entry, but `parseCIDR` runs the
        // address part through `ParseAddress`, which trims whitespace around a
        // non-alphanumeric edge: `" 10.0.0.0/8"` is therefore accepted, while
        // the prefix part is parsed with `ParseUint` and `"10.0.0.0/8 "` is
        // rejected. `GeoIP:` is not a `geoip:` prefix (case-sensitive), so it
        // falls through to the CIDR parser and fails.
        let bad = |rules: Vec<RoutingRule>| {
            Router::new(&routing("AsIs", rules), "proxy".into())
                .unwrap_err()
                .to_string()
        };
        assert!(bad(vec![ip_rule(&["10.0.0.0/8 "], "x")]).contains("invalid ip rule"));
        assert!(bad(vec![ip_rule(&["GeoIP:CN"], "x")]).contains("invalid ip rule"));
        assert!(bad(vec![ip_rule(&["EXT:geoip.dat:cn"], "x")]).contains("invalid ip rule"));
        let r = empty_router(vec![ip_rule(&[" 10.0.0.0/8"], "padded")]);
        assert_eq!(r.select(&target("10.1.2.3", 80), "in"), "padded");
        // `ext:` / `ext-ip:` are still recognised (case-sensitively) as
        // unsupported rather than as an invalid IP literal.
        let err = bad(vec![ip_rule(&["ext-ip:custom.dat:cn"], "x")]);
        assert!(err.contains("ext:"), "{err}");
        // `!` still toggles reverse matching on a custom CIDR.
        let r = empty_router(vec![ip_rule(&["!10.0.0.0/8"], "not10")]);
        assert_eq!(r.select(&target("10.0.0.1", 80), "in"), "proxy");
        assert_eq!(r.select(&target("11.0.0.1", 80), "in"), "not10");
    }

    #[test]
    fn rule_tag_is_accepted_as_a_string_and_rejected_otherwise() {
        // Xray's `RouterRule` has `ruleTag` on every rule; routing ignores it,
        // so it must load and not influence selection.
        let mut tagged = domain_rule(&["domain:example.com"], "direct");
        tagged.extra.insert("ruleTag".into(), json!("r-1"));
        let r = Router::new(&routing("AsIs", vec![tagged]), "proxy".into()).unwrap();
        assert_eq!(r.select(&target("example.com", 80), "in"), "direct");
        // An empty ruleTag is accepted too.
        let mut empty = domain_rule(&["domain:example.com"], "direct");
        empty.extra.insert("ruleTag".into(), json!(""));
        assert!(Router::new(&routing("AsIs", vec![empty]), "proxy".into()).is_ok());
        // A null ruleTag is the zero value in Xray: accepted as absent.
        let mut null = domain_rule(&["domain:example.com"], "direct");
        null.extra.insert("ruleTag".into(), Value::Null);
        assert!(Router::new(&routing("AsIs", vec![null]), "proxy".into()).is_ok());
        // A non-string ruleTag is rejected with a message naming it.
        let mut bad = domain_rule(&["domain:example.com"], "direct");
        bad.extra.insert("ruleTag".into(), json!(5));
        let err = Router::new(&routing("AsIs", vec![bad]), "proxy".into())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("ruleTag") && err.contains("must be a string"),
            "{err}"
        );
        // A rule with only a ruleTag is still a conditionless rule.
        let only_tag = RoutingRule {
            outbound_tag: Some("direct".into()),
            ..Default::default()
        };
        let mut only_tag = only_tag;
        only_tag.extra.insert("ruleTag".into(), json!("r"));
        let err = Router::new(&routing("AsIs", vec![only_tag]), "proxy".into())
            .unwrap_err()
            .to_string();
        assert!(err.contains("no supported condition"), "{err}");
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

        // An empty domain entry is Xray's Domain_Substr("") and matches every
        // domain target (it is not skipped). An empty IP entry is a
        // configuration error, as in Xray's ParseIPRules.
        let r = empty_router(vec![RoutingRule {
            domain: vec!["".into()],
            outbound_tag: Some("x".into()),
            ..Default::default()
        }]);
        assert_eq!(r.select(&target("example.com", 80), "in"), "x");
        let err = bad(vec![ip_rule(&[""], "x")]);
        assert!(err.contains("invalid ip rule"), "{err}");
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

        // `attrs` values are compiled verbatim as regexes (Xray's
        // `regexp.MustCompile(value)`); unlike `domain` entries there is no
        // `regexp:` prefix syntax, so `regexp:/download$` requires the literal
        // `regexp:` in the attribute value and does not match `/download`.
        let mut verbatim = RoutingRule {
            outbound_tag: Some("verbatim".into()),
            ..Default::default()
        };
        verbatim
            .extra
            .insert("attrs".into(), json!({":path": "regexp:/download$"}));
        let r = Router::new(&routing("AsIs", vec![verbatim]), "proxy".into()).unwrap();
        assert_eq!(
            r.select_async_with(
                &target("example.com", 80),
                "in",
                &ctx("GET", "/download", "none")
            )
            .await,
            "proxy",
            "`regexp:` must be treated as part of the regex, like Xray"
        );
        assert_eq!(
            r.select_async_with(
                &target("example.com", 80),
                "in",
                &ctx("GET", "/xregexp:/download", "none")
            )
            .await,
            "verbatim"
        );
    }

    #[tokio::test]
    async fn attrs_context_keys_are_lowercased_without_trimming() {
        // Xray's AttributeMatcher does `strings.ToLower(key)` on the context
        // keys without trimming them.
        let mut rule = RoutingRule {
            outbound_tag: Some("block".into()),
            ..Default::default()
        };
        rule.extra
            .insert("attrs".into(), json!({"host": "^example\\.com$"}));
        let r = Router::new(&routing("AsIs", vec![rule]), "proxy".into()).unwrap();
        let with_key = |key: &str| RouteContext {
            attrs: Some(BTreeMap::from([(key.to_owned(), "example.com".to_owned())])),
            ..Default::default()
        };
        for key in ["host", "HOST", "Host"] {
            assert_eq!(
                r.select_async_with(&target("example.com", 80), "in", &with_key(key))
                    .await,
                "block",
                "{key}"
            );
        }
        // The sniffer records `Host : x` as the key `"host "` (no trimming, as
        // in Xray), which must not satisfy a `host` rule.
        assert_eq!(
            r.select_async_with(&target("example.com", 80), "in", &with_key("host "))
                .await,
            "proxy"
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

    fn balancer_cfg(tag: &str, selectors: &[&str], strategy: &str) -> BalancerConfig {
        BalancerConfig {
            tag: tag.into(),
            selector: selectors.iter().map(|s| s.to_string()).collect(),
            strategy: crate::config::StrategyConfig {
                kind: strategy.into(),
                settings: None,
            },
            fallback_tag: None,
            extra: BTreeMap::new(),
        }
    }

    /// A domain rule that routes through a balancer instead of an outbound.
    fn balancer_rule(matcher: &str, balancer_tag: &str) -> RoutingRule {
        let mut rule = RoutingRule {
            domain: vec![matcher.to_string()],
            ..Default::default()
        };
        rule.extra.insert("balancerTag".into(), json!(balancer_tag));
        rule
    }

    fn balanced_router(
        rules: Vec<RoutingRule>,
        balancers: Vec<BalancerConfig>,
        outbounds: &[&str],
    ) -> Result<Router> {
        let tags: Vec<String> = outbounds.iter().map(|s| s.to_string()).collect();
        Router::new_with_outbound_tags(
            &RoutingConfig {
                domain_strategy: "AsIs".into(),
                rules,
                balancers,
            },
            "default".into(),
            &tags,
        )
    }

    #[test]
    fn round_robin_balancer_cycles_candidates_in_sorted_order() {
        // Config order differs from lexical order; Xray's outbound manager
        // (`Manager.Select`) sorts the candidate tags.
        let r = balanced_router(
            vec![balancer_rule("domain:example.com", "lb")],
            vec![balancer_cfg("lb", &["proxy-"], "roundRobin")],
            &["proxy-c", "direct", "proxy-b", "proxy-a"],
        )
        .unwrap();
        let picks: Vec<&str> = (0..5)
            .map(|_| r.select(&target("example.com", 443), "in"))
            .collect();
        assert_eq!(
            picks,
            ["proxy-a", "proxy-b", "proxy-c", "proxy-a", "proxy-b"]
        );

        // Traffic that matches no rule (or a rule with an outboundTag) does
        // not advance the balancer's cursor.
        assert_eq!(r.select(&target("other.org", 443), "in"), "default");
        assert_eq!(r.select(&target("example.com", 443), "in"), "proxy-c");
        assert_eq!(r.select(&target("example.com", 443), "in"), "proxy-a");

        // Two rules referencing the same balancer share one cursor.
        let r = balanced_router(
            vec![
                balancer_rule("domain:one.example", "lb"),
                balancer_rule("domain:two.example", "lb"),
            ],
            vec![balancer_cfg("lb", &["proxy-"], "RoundRobin")],
            &["proxy-a", "proxy-b"],
        )
        .unwrap();
        assert_eq!(r.select(&target("one.example", 80), "in"), "proxy-a");
        assert_eq!(r.select(&target("two.example", 80), "in"), "proxy-b");
    }

    #[tokio::test]
    async fn random_balancer_picks_among_matching_candidates() {
        // `random`, `Random` and an empty type (Xray's default) all mean the
        // random strategy.
        for strategy in ["random", "Random", ""] {
            let r = balanced_router(
                vec![balancer_rule("domain:example.com", "lb")],
                vec![balancer_cfg("lb", &["proxy-"], strategy)],
                &["proxy-a", "proxy-b", "direct"],
            )
            .unwrap();
            let mut seen = std::collections::BTreeSet::new();
            for _ in 0..200 {
                let picked = r.select_async(&target("example.com", 443), "in").await;
                assert!(matches!(picked, "proxy-a" | "proxy-b"), "{picked}");
                seen.insert(picked.to_owned());
            }
            // With 200 draws over two candidates both must appear.
            assert_eq!(seen.len(), 2, "strategy {strategy:?} never varied");
            // Non-matching traffic still uses the default outbound.
            assert_eq!(r.select(&target("other.org", 443), "in"), "default");
        }
    }

    #[test]
    fn balancer_selector_prefixes_filter_and_sort_candidates() {
        let outbounds = ["direct", "proxy-a", "proxyman", "proxy-nested", "proxy-b"];
        let rules = || vec![balancer_rule("domain:example.com", "lb")];
        let picks = |r: &Router, n: usize| -> Vec<String> {
            (0..n)
                .map(|_| r.select(&target("example.com", 443), "in").to_owned())
                .collect()
        };

        // Overlapping selectors yield each matching outbound exactly once, in
        // lexicographic order.
        let r = balanced_router(
            rules(),
            vec![balancer_cfg("lb", &["proxy", "proxy-a"], "roundRobin")],
            &outbounds,
        )
        .unwrap();
        assert_eq!(
            picks(&r, 4),
            ["proxy-a", "proxy-b", "proxy-nested", "proxyman"]
        );

        // Narrow selectors: only outbounds with a matching prefix are
        // candidates ("proxyman" and "proxy-b" do not start with proxy-a or
        // proxy-n; "direct" never matches).
        let r = balanced_router(
            rules(),
            vec![balancer_cfg("lb", &["proxy-a", "proxy-n"], "roundRobin")],
            &outbounds,
        )
        .unwrap();
        assert_eq!(
            picks(&r, 4),
            ["proxy-a", "proxy-nested", "proxy-a", "proxy-nested"]
        );

        // A selector matching no outbound leaves no candidates, so the
        // default outbound is used instead of "direct".
        let r = balanced_router(
            rules(),
            vec![balancer_cfg("lb", &["nowhere-"], "roundRobin")],
            &outbounds,
        )
        .unwrap();
        assert_eq!(r.select(&target("example.com", 443), "in"), "default");
    }

    #[test]
    fn balancer_fallback_tag_and_default_route() {
        // No candidate matches -> fallbackTag, for every strategy and on every
        // call.
        for strategy in ["random", "roundRobin", "leastLoad", "leastPing"] {
            let mut cfg = balancer_cfg("lb", &["nowhere-"], strategy);
            cfg.fallback_tag = Some("direct".into());
            let r = balanced_router(
                vec![balancer_rule("domain:example.com", "lb")],
                vec![cfg],
                &["direct", "proxy-a"],
            )
            .unwrap();
            for _ in 0..3 {
                assert_eq!(
                    r.select(&target("example.com", 443), "in"),
                    "direct",
                    "{strategy}"
                );
            }
        }

        // Without a fallbackTag a matched balancer rule with no candidates
        // yields the default outbound: Xray's "balancing strategy returns
        // empty tag" error makes PickRoute fail, so later rules are not tried.
        let r = balanced_router(
            vec![
                balancer_rule("domain:example.com", "lb"),
                domain_rule(&["domain:example.com"], "later"),
            ],
            vec![balancer_cfg("lb", &["nowhere-"], "roundRobin")],
            &["direct", "proxy-a"],
        )
        .unwrap();
        assert_eq!(r.select(&target("example.com", 443), "in"), "default");

        // When candidates exist the fallbackTag is not consulted.
        let mut cfg = balancer_cfg("lb", &["proxy-"], "roundRobin");
        cfg.fallback_tag = Some("direct".into());
        let r = balanced_router(
            vec![balancer_rule("domain:example.com", "lb")],
            vec![cfg],
            &["direct", "proxy-a"],
        )
        .unwrap();
        assert_eq!(r.select(&target("example.com", 443), "in"), "proxy-a");

        // Legacy `Router::new` has no outbound list: selectors resolve to
        // nothing, so the balancer falls back to `fallbackTag`.
        let mut cfg = balancer_cfg("lb", &["proxy-"], "roundRobin");
        cfg.fallback_tag = Some("elsewhere".into());
        let r = Router::new(
            &RoutingConfig {
                domain_strategy: "AsIs".into(),
                rules: vec![balancer_rule("domain:example.com", "lb")],
                balancers: vec![cfg],
            },
            "default".into(),
        )
        .unwrap();
        assert_eq!(r.select(&target("example.com", 443), "in"), "elsewhere");
    }

    #[tokio::test]
    async fn least_load_and_least_ping_strategies_are_accepted() {
        // `leastLoad`: accepted with Xray's settings object. Without an
        // observatory there is no health data, so the strategy returns the
        // empty tag (`observer is nil` in Xray): `fallbackTag` is used when
        // set, otherwise the default outbound. The candidates are never
        // picked.
        let mut cfg = balancer_cfg("lb", &["proxy-"], "leastLoad");
        cfg.strategy.settings = Some(json!({
            "costs": [{"match": "proxy-a", "value": 2.0}],
            "baselines": ["100ms"],
            "expected": 1,
            "maxRTT": "500ms",
            "tolerance": 0.2
        }));
        let r = balanced_router(
            vec![balancer_rule("domain:example.com", "lb")],
            vec![cfg],
            &["proxy-a", "proxy-b"],
        )
        .unwrap();
        let picks: Vec<&str> = (0..3)
            .map(|_| r.select(&target("example.com", 443), "in"))
            .collect();
        assert_eq!(picks, ["default", "default", "default"]);

        // `leastPing`: same, no observatory → empty tag → fallbackTag or the
        // default outbound, never one of the candidates.
        let r = balanced_router(
            vec![balancer_rule("domain:example.com", "lb")],
            vec![balancer_cfg("lb", &["proxy-"], "leastPing")],
            &["proxy-a", "proxy-b", "direct"],
        )
        .unwrap();
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..200 {
            let picked = r.select_async(&target("example.com", 443), "in").await;
            assert_eq!(picked, "default");
            seen.insert(picked.to_owned());
        }
        assert_eq!(seen.len(), 1);

        // With a `fallbackTag` the health-based strategies always use it, even
        // when the selector matches candidates: `fallbackTag: "block"` is an
        // "only healthy nodes, otherwise block" gate and must not fail open.
        for strategy in ["leastLoad", "leastPing", "LeastLoad", "LEASTPING"] {
            let mut cfg = balancer_cfg("lb", &["proxy-"], strategy);
            cfg.fallback_tag = Some("block".into());
            let r = balanced_router(
                vec![
                    balancer_rule("domain:example.com", "lb"),
                    domain_rule(&["domain:example.com"], "later"),
                ],
                vec![cfg],
                &["block", "proxy-a", "proxy-b"],
            )
            .unwrap();
            for _ in 0..5 {
                assert_eq!(r.select(&target("example.com", 443), "in"), "block");
                assert_eq!(
                    r.select_async(&target("example.com", 443), "in").await,
                    "block"
                );
            }
        }

        // Without a `fallbackTag` the matched rule yields the default outbound
        // (Xray's "balancing strategy returns empty tag" error makes PickRoute
        // fail, so later rules are not tried) for every domainStrategy.
        for strategy_name in ["AsIs", "IPIfNonMatch", "IPOnDemand"] {
            let r = Router::new_with_outbound_tags(
                &RoutingConfig {
                    domain_strategy: strategy_name.into(),
                    rules: vec![
                        balancer_rule("domain:example.com", "lb"),
                        domain_rule(&["domain:example.com"], "later"),
                    ],
                    balancers: vec![balancer_cfg("lb", &["proxy-"], "leastLoad")],
                },
                "default".into(),
                &["default".to_owned(), "proxy-a".to_owned()],
            )
            .unwrap();
            assert_eq!(
                r.select(&target("example.com", 443), "in"),
                "default",
                "{strategy_name}"
            );
            assert_eq!(
                r.select_async(&target("example.com", 443), "in").await,
                "default",
                "{strategy_name}"
            );
        }

        // The observatory-less health strategies do not consume a round-robin
        // cursor that another strategy shares: `random`/`roundRobin` keep their
        // own behavior.
        let mut rr = balancer_cfg("rr", &["proxy-"], "roundRobin");
        rr.fallback_tag = Some("block".into());
        let r = balanced_router(
            vec![
                balancer_rule("domain:round.example", "rr"),
                balancer_rule("domain:load.example", "lb"),
            ],
            vec![rr, balancer_cfg("lb", &["proxy-"], "leastLoad")],
            &["block", "proxy-a", "proxy-b"],
        )
        .unwrap();
        assert_eq!(r.select(&target("round.example", 443), "in"), "proxy-a");
        assert_eq!(r.select(&target("load.example", 443), "in"), "default");
        assert_eq!(r.select(&target("load.example", 443), "in"), "default");
        assert_eq!(r.select(&target("round.example", 443), "in"), "proxy-b");

        // Strategy names are case-insensitive (Xray lowercases them).
        for strategy in [
            "RoundRobin",
            "ROUNDROBIN",
            "RANDOM",
            "LeastLoad",
            "LeastPing",
        ] {
            assert!(
                balanced_router(
                    vec![balancer_rule("domain:example.com", "lb")],
                    vec![balancer_cfg("lb", &["proxy-"], strategy)],
                    &["direct", "proxy-a"],
                )
                .is_ok(),
                "{strategy}"
            );
        }
    }

    #[tokio::test]
    async fn balancer_rules_require_their_matchers_to_match() {
        // A rule with a domain matcher, an attrs condition and a balancerTag
        // only routes requests that satisfy every condition; the cursor only
        // advances on hits.
        let mut rule = balancer_rule("domain:example.com", "lb");
        rule.extra
            .insert("attrs".into(), json!({":method": "POST"}));
        let r = balanced_router(
            vec![rule],
            vec![balancer_cfg("lb", &["proxy-"], "roundRobin")],
            &["proxy-a", "proxy-b"],
        )
        .unwrap();
        let ctx = |method: &str| RouteContext {
            attrs: Some(BTreeMap::from([(":method".to_owned(), method.to_owned())])),
            ..Default::default()
        };
        assert_eq!(
            r.select_async_with(&target("example.com", 443), "in", &ctx("GET"))
                .await,
            "default"
        );
        assert_eq!(
            r.select_async_with(&target("example.com", 443), "in", &ctx("POST"))
                .await,
            "proxy-a"
        );
        assert_eq!(
            r.select_async_with(&target("example.org", 443), "in", &ctx("POST"))
                .await,
            "default"
        );
        assert_eq!(
            r.select_async_with(&target("example.com", 443), "in", &ctx("POST"))
                .await,
            "proxy-b"
        );

        // A port condition combines with the balancer the same way.
        let mut rule = balancer_rule("domain:example.com", "lb");
        rule.port = Some(json!("8443,9443"));
        let r = balanced_router(
            vec![rule],
            vec![balancer_cfg("lb", &["proxy-"], "roundRobin")],
            &["proxy-a", "proxy-b"],
        )
        .unwrap();
        assert_eq!(r.select(&target("example.com", 443), "in"), "default");
        assert_eq!(r.select(&target("example.com", 8443), "in"), "proxy-a");
        assert_eq!(r.select(&target("example.com", 9443), "in"), "proxy-b");
    }

    #[test]
    fn outbound_tag_takes_precedence_over_balancer_tag() {
        // Xray's parseFieldRule: a non-empty outboundTag wins and the balancer
        // is never consulted.
        let mut rule = domain_rule(&["domain:example.com"], "direct");
        rule.extra.insert("balancerTag".into(), json!("lb"));
        let r = balanced_router(
            vec![rule],
            vec![balancer_cfg("lb", &["proxy-"], "roundRobin")],
            &["direct", "proxy-a", "proxy-b"],
        )
        .unwrap();
        for _ in 0..3 {
            assert_eq!(r.select(&target("example.com", 443), "in"), "direct");
        }

        // An empty outboundTag counts as absent and defers to the balancer.
        let mut rule = domain_rule(&["domain:example.com"], "");
        rule.extra.insert("balancerTag".into(), json!("lb"));
        let r = balanced_router(
            vec![rule],
            vec![balancer_cfg("lb", &["proxy-"], "roundRobin")],
            &["direct", "proxy-a", "proxy-b"],
        )
        .unwrap();
        assert_eq!(r.select(&target("example.com", 443), "in"), "proxy-a");
        assert_eq!(r.select(&target("example.com", 443), "in"), "proxy-b");
    }

    #[test]
    fn balancer_configuration_errors_are_rejected() {
        let build = |rules: Vec<RoutingRule>, balancers: Vec<BalancerConfig>| {
            let err = balanced_router(rules, balancers, &["direct", "proxy-a"]).unwrap_err();
            format!("{err:#}")
        };
        let rule = || vec![balancer_rule("domain:example.com", "lb")];
        let simple = || vec![balancer_cfg("lb", &["proxy-"], "random")];

        // A rule referencing an unknown balancer.
        let err = build(rule(), vec![]);
        assert!(
            err.contains("unknown balancer tag") && err.contains("\"lb\""),
            "{err}"
        );

        // Duplicate balancer tags.
        let err = build(
            rule(),
            vec![
                balancer_cfg("lb", &["proxy-"], "random"),
                balancer_cfg("lb", &["proxy-a"], "roundRobin"),
            ],
        );
        assert!(err.contains("duplicate balancer tag"), "{err}");

        // Empty (or missing) balancer tag.
        let err = build(rule(), vec![balancer_cfg("", &["proxy-"], "random")]);
        assert!(err.contains("empty balancer tag"), "{err}");
        let mut no_tag = balancer_cfg("lb", &["proxy-"], "random");
        no_tag.tag.clear();
        let err = build(rule(), vec![no_tag]);
        assert!(err.contains("empty balancer tag"), "{err}");

        // Empty selector list, and an empty selector entry (which would be a
        // prefix matching every outbound).
        let err = build(rule(), vec![balancer_cfg("lb", &[], "random")]);
        assert!(err.contains("empty selector list"), "{err}");
        let err = build(rule(), vec![balancer_cfg("lb", &["proxy-", ""], "random")]);
        assert!(err.contains("empty selector entry"), "{err}");

        // Unknown strategy.
        let err = build(rule(), vec![balancer_cfg("lb", &["proxy-"], "fastest")]);
        assert!(
            err.contains("unknown balancing strategy") && err.contains("fastest"),
            "{err}"
        );

        // Unknown fallbackTag.
        let mut cfg = balancer_cfg("lb", &["proxy-"], "random");
        cfg.fallback_tag = Some("missing".into());
        let err = build(rule(), vec![cfg]);
        assert!(
            err.contains("fallbackTag") && err.contains("missing"),
            "{err}"
        );
        // An empty fallbackTag means "no fallback" in Xray and is accepted.
        let mut cfg = balancer_cfg("lb", &["proxy-"], "random");
        cfg.fallback_tag = Some(String::new());
        assert!(balanced_router(rule(), vec![cfg], &["direct", "proxy-a"]).is_ok());

        // Strategy settings must be an object (or null).
        let mut cfg = balancer_cfg("lb", &["proxy-"], "leastLoad");
        cfg.strategy.settings = Some(json!("not-an-object"));
        let err = build(rule(), vec![cfg]);
        assert!(err.contains("settings must be a JSON object"), "{err}");
        let mut cfg = balancer_cfg("lb", &["proxy-"], "leastLoad");
        cfg.strategy.settings = Some(Value::Null);
        assert!(balanced_router(rule(), vec![cfg], &["direct", "proxy-a"]).is_ok());

        // Unknown balancer fields are rejected instead of ignored.
        let mut cfg = balancer_cfg("lb", &["proxy-"], "random");
        cfg.extra.insert("fallbacktag".into(), json!("direct"));
        let err = build(rule(), vec![cfg]);
        assert!(
            err.contains("unsupported field") && err.contains("fallbacktag"),
            "{err}"
        );

        // A rule needs an outboundTag or a balancerTag, and balancerTag must
        // be a string.
        let bare = RoutingRule {
            domain: vec!["domain:example.com".into()],
            ..Default::default()
        };
        let err = build(vec![bare], simple());
        assert!(err.contains("neither outboundTag nor balancerTag"), "{err}");
        let mut bad = RoutingRule {
            domain: vec!["domain:example.com".into()],
            ..Default::default()
        };
        bad.extra.insert("balancerTag".into(), json!(5));
        let err = build(vec![bad], simple());
        assert!(
            err.contains("balancerTag") && err.contains("must be a string"),
            "{err}"
        );
        // A null balancerTag counts as absent, like an empty string.
        let mut null = RoutingRule {
            domain: vec!["domain:example.com".into()],
            ..Default::default()
        };
        null.extra.insert("balancerTag".into(), Value::Null);
        let err = build(vec![null], simple());
        assert!(err.contains("neither outboundTag nor balancerTag"), "{err}");

        // `"type": "field"` is still accepted alongside balancerTag.
        let mut typed = balancer_rule("domain:example.com", "lb");
        typed.extra.insert("type".into(), json!("field"));
        assert!(balanced_router(vec![typed], simple(), &["direct", "proxy-a"]).is_ok());

        // A dangling balancerTag next to a valid outboundTag is still an
        // error even though outboundTag takes precedence.
        let mut both = domain_rule(&["domain:example.com"], "direct");
        both.extra.insert("balancerTag".into(), json!("missing"));
        let err = build(vec![both], simple());
        assert!(err.contains("unknown balancer tag"), "{err}");
    }
}
