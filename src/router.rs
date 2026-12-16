use crate::address::Target;
use crate::config::{RoutingConfig, RoutingRule};
use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::net::IpAddr;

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
enum DomainMatcher {
    Suffix(String), // matches example.com and *.example.com
    Full(String),
    Keyword(String),
}

impl DomainMatcher {
    fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim().to_ascii_lowercase();
        if s.is_empty() || s.starts_with("geosite:") || s.starts_with("ext:") {
            return None;
        }
        if let Some(v) = s.strip_prefix("full:") {
            return Some(Self::Full(v.trim_end_matches('.').to_owned()));
        }
        if let Some(v) = s.strip_prefix("domain:") {
            return Some(Self::Suffix(v.trim_end_matches('.').to_owned()));
        }
        if let Some(v) = s.strip_prefix("keyword:") {
            return Some(Self::Keyword(v.to_owned()));
        }
        if s.starts_with("regexp:") || s.starts_with("dotless:") {
            return None;
        }
        Some(Self::Suffix(s.trim_end_matches('.').to_owned()))
    }

    fn matches(&self, domain: &str) -> bool {
        let d = domain.to_ascii_lowercase();
        let d = d.trim_end_matches('.');
        match self {
            Self::Full(v) => d == v,
            Self::Suffix(v) => {
                d == v
                    || (d.len() > v.len()
                        && d.ends_with(v)
                        && d.as_bytes()[d.len() - v.len() - 1] == b'.')
            }
            Self::Keyword(v) => d.contains(v),
        }
    }
}

#[derive(Clone, Debug)]
struct CompiledRule {
    domains: Vec<DomainMatcher>,
    domain_field: bool,
    ips: Vec<Cidr>,
    ip_field: bool,
    ports: Vec<(u16, u16)>,
    port_field: bool,
    network: String,
    inbound_tags: Vec<String>,
    outbound: Option<String>,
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
    fn compile(rule: RoutingRule) -> Result<Self> {
        let domain_field = !rule.domain.is_empty();
        let domains = rule
            .domain
            .iter()
            .filter_map(|d| DomainMatcher::parse(d))
            .collect();
        let ip_field = !rule.ip.is_empty();
        let ips = rule.ip.iter().filter_map(|i| Cidr::parse(i)).collect();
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
            ports,
            port_field,
            network: rule.network.to_ascii_lowercase(),
            inbound_tags: rule.inbound_tag,
            outbound: rule.outbound_tag,
        })
    }

    fn matches(&self, target: &Target, inbound_tag: &str) -> bool {
        if !self.inbound_tags.is_empty() && !self.inbound_tags.iter().any(|t| t == inbound_tag) {
            return false;
        }
        if !self.network.is_empty() && self.network != "tcp" && self.network != "raw" {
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
            let Some(ip) = target.address.ip() else {
                return false;
            };
            if !self.ips.iter().any(|c| c.contains(ip)) {
                return false;
            }
        }
        if self.port_field
            && !self
                .ports
                .iter()
                .any(|(a, b)| target.port >= *a && target.port <= *b)
        {
            return false;
        }
        true
    }
}

pub struct Router {
    rules: Vec<CompiledRule>,
    default_outbound: String,
    pub domain_strategy: String,
}

impl Router {
    pub fn new(routing: &RoutingConfig, default_outbound: String) -> Result<Self> {
        let rules = routing
            .rules
            .iter()
            .cloned()
            .map(CompiledRule::compile)
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            rules,
            default_outbound,
            domain_strategy: if routing.domain_strategy.is_empty() {
                "AsIs".to_owned()
            } else {
                routing.domain_strategy.clone()
            },
        })
    }

    pub fn select<'a>(&'a self, target: &Target, inbound_tag: &str) -> &'a str {
        for rule in &self.rules {
            if rule.matches(target, inbound_tag) {
                if let Some(tag) = &rule.outbound {
                    return tag;
                }
            }
        }
        &self.default_outbound
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RoutingRule;
    use serde_json::json;

    fn target(host: &str, port: u16) -> Target {
        Target::from_host_port(host, port)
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
}
