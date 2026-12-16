//! Xray `geosite.dat` / `geoip.dat` loading for routing rules.
//!
//! The protobuf schema follows Xray-core's `common/geodata/geodat.proto`; the
//! wire format is decoded by hand (no code generation) and every read is
//! bounds-checked, so a truncated or corrupt data file produces an error rather
//! than a panic.
//!
//! Only the messages used by routing are decoded:
//!
//! ```text
//! GeoSiteList { repeated GeoSite entry = 1 }
//! GeoSite     { string code = 1; repeated Domain domain = 2 }
//! Domain      { Type type = 1; string value = 2; repeated Attribute attribute = 3 }
//! Attribute   { string key = 1; oneof { bool bool_value = 2; int64 int_value = 3 } }
//! GeoIPList   { repeated GeoIP entry = 1 }
//! GeoIP       { string code = 1; repeated CIDR cidr = 2; bool reverse_match = 3 }
//! CIDR        { bytes ip = 1; uint32 prefix = 2 }
//! ```
//!
//! File lookup order (see [`AssetSearch`]): an explicit asset directory (tests
//! and embedders) → `XRAY_LOCATION_ASSET` → the executable's directory → the
//! current working directory.

use anyhow::{anyhow, bail, Context, Result};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Default geosite file name (Xray's `DefaultGeoSiteDat`).
pub const GEOSITE_FILE: &str = "geosite.dat";
/// Default geoip file name (Xray's `DefaultGeoIPDat`).
pub const GEOIP_FILE: &str = "geoip.dat";
/// Environment variable Xray (and XrayR-rs) use to point at the asset directory.
pub const ASSET_ENV: &str = "XRAY_LOCATION_ASSET";

/// `Domain.Type` from `geodat.proto`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiteType {
    /// Substring match (`keyword:`).
    Substr,
    /// Regular expression.
    Regex,
    /// Domain suffix (the domain itself and every subdomain).
    Domain,
    /// Exact domain.
    Full,
    /// An enum value this build does not know about; such entries are ignored.
    Unknown,
}

/// One `Domain.Attribute` (used by `geosite:CODE@attr` filtering).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteAttribute {
    pub key: String,
    pub bool_value: Option<bool>,
    pub int_value: Option<i64>,
}

/// One `Domain` entry of a geosite code.
#[derive(Debug, Clone)]
pub struct SiteDomain {
    pub kind: SiteType,
    pub value: String,
    pub attributes: Vec<SiteAttribute>,
}

impl SiteDomain {
    /// True when every wanted attribute key is present on this domain.
    ///
    /// Keys are compared case-insensitively. An attribute that carries a
    /// boolean only counts as present when that boolean is `true` (Xray's
    /// `geosite:CODE@attr` filtering is a plain "has attribute" test, and an
    /// attribute explicitly set to `false` must not satisfy it).
    pub fn has_attributes(&self, wanted: &[String]) -> bool {
        wanted.iter().all(|want| {
            self.attributes
                .iter()
                .any(|a| a.key.eq_ignore_ascii_case(want) && a.bool_value != Some(false))
        })
    }
}

/// One `GeoSite` entry: a code plus its domains.
#[derive(Debug, Clone)]
pub struct GeoSite {
    pub code: String,
    pub domains: Vec<SiteDomain>,
}

/// One `CIDR` entry of a geoip code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GeoIpCidr {
    pub ip: IpAddr,
    pub prefix: u8,
}

impl GeoIpCidr {
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.ip, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - u32::from(self.prefix))
                };
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - u32::from(self.prefix))
                };
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

/// One `GeoIP` entry: a code plus its CIDRs and the entry-level reverse flag.
#[derive(Debug, Clone)]
pub struct GeoIpEntry {
    pub code: String,
    pub cidrs: Vec<GeoIpCidr>,
    pub reverse_match: bool,
}

impl GeoIpEntry {
    /// Matches when `ip` is inside one of the CIDRs, XOR the entry's
    /// `reverse_match` flag (`reverse_match` in `geoip.dat`).
    pub fn matches(&self, ip: IpAddr) -> bool {
        self.cidrs.iter().any(|c| c.contains(ip)) != self.reverse_match
    }
}

/// Where `geosite.dat` / `geoip.dat` are looked up.
#[derive(Debug, Clone)]
pub struct AssetSearch {
    explicit: Option<PathBuf>,
}

impl AssetSearch {
    /// `explicit` is the directory given to
    /// [`Router::new_with_asset_dir`](crate::router::Router::new_with_asset_dir);
    /// when present it is the only directory searched, so tests and embedders
    /// get deterministic results.
    pub fn new(explicit: Option<&Path>) -> Self {
        Self {
            explicit: explicit.map(Path::to_path_buf),
        }
    }

    /// Candidate directories in priority order.
    pub fn candidate_dirs(&self) -> Vec<PathBuf> {
        if let Some(dir) = &self.explicit {
            return vec![dir.clone()];
        }
        let mut dirs = Vec::new();
        if let Ok(env) = std::env::var(ASSET_ENV) {
            let env = env.trim();
            if !env.is_empty() {
                dirs.push(PathBuf::from(env));
            }
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                dirs.push(dir.to_path_buf());
            }
        }
        if let Ok(cwd) = std::env::current_dir() {
            dirs.push(cwd);
        }
        dirs
    }

    /// Locates `file` (for example [`GEOSITE_FILE`]) and reports every
    /// directory that was searched when it is missing.
    pub fn locate(&self, file: &str) -> Result<PathBuf> {
        let dirs = self.candidate_dirs();
        for dir in &dirs {
            let candidate = dir.join(file);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
        let searched = if dirs.is_empty() {
            "(no searchable directories)".to_owned()
        } else {
            dirs.iter()
                .map(|d| d.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        };
        bail!(
            "{file} not found (searched: {searched}); set {ASSET_ENV} to the directory that contains {file}"
        );
    }
}

/// Caches parsed `geosite.dat` / `geoip.dat` entries for one router build.
pub struct GeoData {
    search: AssetSearch,
    sites: HashMap<String, Arc<GeoSite>>,
    ips: HashMap<String, Arc<GeoIpEntry>>,
}

impl GeoData {
    pub fn new(asset_dir: Option<&Path>) -> Self {
        Self {
            search: AssetSearch::new(asset_dir),
            sites: HashMap::new(),
            ips: HashMap::new(),
        }
    }

    /// Loads `geosite.dat` (once per router build) and returns the entry for
    /// `code` (matched case-insensitively).
    pub fn geosite(&mut self, code: &str) -> Result<Arc<GeoSite>> {
        let key = code.trim().to_ascii_uppercase();
        if key.is_empty() {
            bail!("empty geosite code");
        }
        if let Some(site) = self.sites.get(&key) {
            return Ok(site.clone());
        }
        let path = self
            .search
            .locate(GEOSITE_FILE)
            .with_context(|| format!("geosite code \"{key}\" requires {GEOSITE_FILE}"))?;
        let data =
            std::fs::read(&path).with_context(|| format!("failed to read {}", path.display()))?;
        let site = parse_geosite_file(&data, &key)
            .with_context(|| {
                format!(
                    "failed to load geosite code \"{key}\" from {}",
                    path.display()
                )
            })?
            .with_context(|| format!("geosite code \"{key}\" not found in {}", path.display()))?;
        let site = Arc::new(site);
        self.sites.insert(key, site.clone());
        Ok(site)
    }

    /// Loads `geoip.dat` (once per router build) and returns the entry for
    /// `code` (matched case-insensitively).
    pub fn geoip(&mut self, code: &str) -> Result<Arc<GeoIpEntry>> {
        let key = code.trim().to_ascii_uppercase();
        if key.is_empty() {
            bail!("empty geoip code");
        }
        if let Some(entry) = self.ips.get(&key) {
            return Ok(entry.clone());
        }
        let path = self
            .search
            .locate(GEOIP_FILE)
            .with_context(|| format!("geoip code \"{key}\" requires {GEOIP_FILE}"))?;
        let data =
            std::fs::read(&path).with_context(|| format!("failed to read {}", path.display()))?;
        let entry = parse_geoip_file(&data, &key)
            .with_context(|| {
                format!(
                    "failed to load geoip code \"{key}\" from {}",
                    path.display()
                )
            })?
            .with_context(|| format!("geoip code \"{key}\" not found in {}", path.display()))?;
        let entry = Arc::new(entry);
        self.ips.insert(key, entry.clone());
        Ok(entry)
    }
}

// ---------------------------------------------------------------------------
// Protobuf wire decoding

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn read_varint(&mut self) -> Result<u64> {
        let mut value = 0u64;
        let mut shift = 0u32;
        loop {
            let Some(&b) = self.buf.get(self.pos) else {
                bail!("truncated varint");
            };
            self.pos += 1;
            if shift == 63 && b > 1 {
                bail!("varint overflow");
            }
            value |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return Ok(value);
            }
            shift += 7;
            if shift >= 64 {
                bail!("varint overflow");
            }
        }
    }

    fn read_tag(&mut self) -> Result<(u32, u8)> {
        let tag = self.read_varint()?;
        let field = u32::try_from(tag >> 3).map_err(|_| anyhow!("invalid field number"))?;
        if field == 0 {
            bail!("invalid field number 0");
        }
        Ok((field, (tag & 7) as u8))
    }

    fn read_bytes(&mut self) -> Result<&'a [u8]> {
        let len = self.read_varint()?;
        let len = usize::try_from(len).map_err(|_| anyhow!("length overflow"))?;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| anyhow!("length overflow"))?;
        if end > self.buf.len() {
            bail!("truncated length-delimited field");
        }
        let out = &self.buf[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn advance(&mut self, n: usize) -> Result<()> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| anyhow!("length overflow"))?;
        if end > self.buf.len() {
            bail!("truncated fixed-width field");
        }
        self.pos = end;
        Ok(())
    }

    fn skip(&mut self, wire: u8) -> Result<()> {
        match wire {
            0 => {
                self.read_varint()?;
                Ok(())
            }
            1 => self.advance(8),
            2 => {
                self.read_bytes()?;
                Ok(())
            }
            5 => self.advance(4),
            other => bail!("unsupported protobuf wire type {other}"),
        }
    }
}

fn decode_string(bytes: &[u8], what: &str) -> Result<String> {
    String::from_utf8(bytes.to_vec()).map_err(|_| anyhow!("{what} is not valid UTF-8"))
}

fn decode_attribute(bytes: &[u8]) -> Result<SiteAttribute> {
    let mut r = Reader::new(bytes);
    let mut key = String::new();
    let mut bool_value = None;
    let mut int_value = None;
    while !r.is_empty() {
        let (field, wire) = r.read_tag()?;
        match (field, wire) {
            (1, 2) => key = decode_string(r.read_bytes()?, "geosite attribute key")?,
            (2, 0) => bool_value = Some(r.read_varint()? != 0),
            (3, 0) => int_value = Some(r.read_varint()? as i64),
            _ => r.skip(wire)?,
        }
    }
    Ok(SiteAttribute {
        key,
        bool_value,
        int_value,
    })
}

fn decode_site_domain(bytes: &[u8]) -> Result<SiteDomain> {
    let mut r = Reader::new(bytes);
    let mut kind = SiteType::Substr;
    let mut value = String::new();
    let mut attributes = Vec::new();
    while !r.is_empty() {
        let (field, wire) = r.read_tag()?;
        match (field, wire) {
            (1, 0) => {
                kind = match r.read_varint()? {
                    0 => SiteType::Substr,
                    1 => SiteType::Regex,
                    2 => SiteType::Domain,
                    3 => SiteType::Full,
                    _ => SiteType::Unknown,
                };
            }
            (2, 2) => value = decode_string(r.read_bytes()?, "geosite domain value")?,
            (3, 2) => attributes.push(decode_attribute(r.read_bytes()?)?),
            _ => r.skip(wire)?,
        }
    }
    Ok(SiteDomain {
        kind,
        value,
        attributes,
    })
}

fn decode_geosite(entry: &[u8]) -> Result<GeoSite> {
    let mut r = Reader::new(entry);
    let mut code = String::new();
    let mut domains = Vec::new();
    while !r.is_empty() {
        let (field, wire) = r.read_tag()?;
        match (field, wire) {
            (1, 2) => code = decode_string(r.read_bytes()?, "geosite code")?,
            (2, 2) => domains.push(decode_site_domain(r.read_bytes()?)?),
            _ => r.skip(wire)?,
        }
    }
    Ok(GeoSite { code, domains })
}

/// Scans a `GeoSite` message for its `code` field without decoding the domains.
fn geosite_code_is(entry: &[u8], code: &str) -> Result<bool> {
    let mut r = Reader::new(entry);
    let mut found = None;
    while !r.is_empty() {
        let (field, wire) = r.read_tag()?;
        if field == 1 && wire == 2 {
            let raw = r.read_bytes()?;
            found = std::str::from_utf8(raw)
                .ok()
                .map(|c| c.eq_ignore_ascii_case(code));
        } else {
            r.skip(wire)?;
        }
    }
    Ok(found.unwrap_or(false))
}

/// Finds the `GeoSite` entry for `code` in the bytes of a `geosite.dat`
/// (`GeoSiteList`). Returns `Ok(None)` when no entry has that code.
pub fn parse_geosite_file(data: &[u8], code: &str) -> Result<Option<GeoSite>> {
    let mut r = Reader::new(data);
    while !r.is_empty() {
        let (field, wire) = r.read_tag()?;
        if field == 1 && wire == 2 {
            let entry = r.read_bytes()?;
            if geosite_code_is(entry, code)? {
                return Ok(Some(decode_geosite(entry)?));
            }
        } else {
            r.skip(wire)?;
        }
    }
    Ok(None)
}

fn decode_geoip_cidr(bytes: &[u8]) -> Result<GeoIpCidr> {
    let mut r = Reader::new(bytes);
    let mut ip: &[u8] = &[];
    let mut prefix: u32 = 0;
    while !r.is_empty() {
        let (field, wire) = r.read_tag()?;
        match (field, wire) {
            (1, 2) => ip = r.read_bytes()?,
            (2, 0) => {
                prefix = u32::try_from(r.read_varint()?)
                    .map_err(|_| anyhow!("CIDR prefix out of range"))?;
            }
            _ => r.skip(wire)?,
        }
    }
    match ip.len() {
        4 => {
            if prefix > 32 {
                bail!("IPv4 CIDR prefix {prefix} exceeds 32");
            }
            let addr = Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]);
            Ok(GeoIpCidr {
                ip: IpAddr::V4(addr),
                prefix: prefix as u8,
            })
        }
        16 => {
            if prefix > 128 {
                bail!("IPv6 CIDR prefix {prefix} exceeds 128");
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(ip);
            Ok(GeoIpCidr {
                ip: IpAddr::V6(Ipv6Addr::from(octets)),
                prefix: prefix as u8,
            })
        }
        n => bail!("CIDR address must be 4 or 16 bytes, got {n}"),
    }
}

fn decode_geoip(entry: &[u8]) -> Result<GeoIpEntry> {
    let mut r = Reader::new(entry);
    let mut code = String::new();
    let mut cidrs = Vec::new();
    let mut reverse_match = false;
    while !r.is_empty() {
        let (field, wire) = r.read_tag()?;
        match (field, wire) {
            (1, 2) => code = decode_string(r.read_bytes()?, "geoip code")?,
            (2, 2) => cidrs.push(decode_geoip_cidr(r.read_bytes()?)?),
            (3, 0) => reverse_match = r.read_varint()? != 0,
            _ => r.skip(wire)?,
        }
    }
    Ok(GeoIpEntry {
        code,
        cidrs,
        reverse_match,
    })
}

fn geoip_code_is(entry: &[u8], code: &str) -> Result<bool> {
    let mut r = Reader::new(entry);
    let mut found = None;
    while !r.is_empty() {
        let (field, wire) = r.read_tag()?;
        if field == 1 && wire == 2 {
            let raw = r.read_bytes()?;
            found = std::str::from_utf8(raw)
                .ok()
                .map(|c| c.eq_ignore_ascii_case(code));
        } else {
            r.skip(wire)?;
        }
    }
    Ok(found.unwrap_or(false))
}

/// Finds the `GeoIP` entry for `code` in the bytes of a `geoip.dat`
/// (`GeoIPList`). Returns `Ok(None)` when no entry has that code.
pub fn parse_geoip_file(data: &[u8], code: &str) -> Result<Option<GeoIpEntry>> {
    let mut r = Reader::new(data);
    while !r.is_empty() {
        let (field, wire) = r.read_tag()?;
        if field == 1 && wire == 2 {
            let entry = r.read_bytes()?;
            if geoip_code_is(entry, code)? {
                return Ok(Some(decode_geoip(entry)?));
            }
        } else {
            r.skip(wire)?;
        }
    }
    Ok(None)
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    pub(crate) fn varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let byte = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(byte);
                return;
            }
            out.push(byte | 0x80);
        }
    }

    pub(crate) fn tag(field: u32, wire: u8, out: &mut Vec<u8>) {
        varint(u64::from(field) << 3 | u64::from(wire), out);
    }

    pub(crate) fn field_varint(field: u32, value: u64, out: &mut Vec<u8>) {
        tag(field, 0, out);
        varint(value, out);
    }

    pub(crate) fn field_bytes(field: u32, bytes: &[u8], out: &mut Vec<u8>) {
        tag(field, 2, out);
        varint(bytes.len() as u64, out);
        out.extend_from_slice(bytes);
    }

    pub(crate) fn attribute(key: &str, bool_value: Option<bool>) -> Vec<u8> {
        let mut out = Vec::new();
        field_bytes(1, key.as_bytes(), &mut out);
        if let Some(v) = bool_value {
            field_varint(2, u64::from(v), &mut out);
        }
        out
    }

    pub(crate) fn domain(kind: u64, value: &str, attrs: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        field_varint(1, kind, &mut out);
        field_bytes(2, value.as_bytes(), &mut out);
        for attr in attrs {
            field_bytes(3, attr, &mut out);
        }
        out
    }

    pub(crate) fn geosite(code: &str, domains: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        field_bytes(1, code.as_bytes(), &mut out);
        for d in domains {
            field_bytes(2, d, &mut out);
        }
        out
    }

    pub(crate) fn cidr(ip: &[u8], prefix: u64) -> Vec<u8> {
        let mut out = Vec::new();
        field_bytes(1, ip, &mut out);
        field_varint(2, prefix, &mut out);
        out
    }

    pub(crate) fn geoip(code: &str, cidrs: &[Vec<u8>], reverse: bool) -> Vec<u8> {
        let mut out = Vec::new();
        field_bytes(1, code.as_bytes(), &mut out);
        for c in cidrs {
            field_bytes(2, c, &mut out);
        }
        if reverse {
            field_varint(3, 1, &mut out);
        }
        out
    }

    pub(crate) fn list(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for e in entries {
            field_bytes(1, e, &mut out);
        }
        out
    }

    /// Creates a unique temporary directory for asset files.
    pub(crate) fn temp_asset_dir(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "x-rust-geodata-{}-{}-{}",
            std::process::id(),
            tag,
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;

    #[test]
    fn parses_geosite_entries_types_and_attributes() {
        let attr = attribute("Ads", Some(true));
        let false_attr = attribute("ads", Some(false));
        let site = geosite(
            "CN",
            &[
                domain(0, "ads", &[]),
                domain(1, "^tracker[0-9]+\\.", &[]),
                domain(2, "example.com", &[attr]),
                domain(3, "full.test", &[false_attr]),
            ],
        );
        let data = list(&[geosite("GOOGLE", &[]), site]);

        let parsed = parse_geosite_file(&data, "cn").unwrap().unwrap();
        assert_eq!(parsed.code, "CN");
        assert_eq!(parsed.domains.len(), 4);
        assert_eq!(parsed.domains[0].kind, SiteType::Substr);
        assert_eq!(parsed.domains[0].value, "ads");
        assert_eq!(parsed.domains[1].kind, SiteType::Regex);
        assert_eq!(parsed.domains[2].kind, SiteType::Domain);
        assert!(parsed.domains[2].has_attributes(&["ads".to_string()]));
        assert!(parsed.domains[2].has_attributes(&["ADS".to_string()]));
        assert!(!parsed.domains[2].has_attributes(&["other".to_string()]));
        // bool_value = false does not satisfy the attribute filter.
        assert!(!parsed.domains[3].has_attributes(&["ads".to_string()]));
        assert_eq!(parsed.domains[3].kind, SiteType::Full);

        assert!(parse_geosite_file(&data, "MISSING").unwrap().is_none());
        // A truncated file is an error, not a panic.
        assert!(parse_geosite_file(&data[..data.len() - 3], "CN").is_err());
    }

    #[test]
    fn parses_geoip_entries_cidrs_and_reverse_flag() {
        let site = geoip(
            "TEST",
            &[
                cidr(&[10, 0, 0, 0], 8),
                cidr(
                    &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    32,
                ),
            ],
            false,
        );
        let rev = geoip("REV", &[cidr(&[192, 168, 0, 0], 16)], true);
        let data = list(&[site, rev]);

        let parsed = parse_geoip_file(&data, "test").unwrap().unwrap();
        assert_eq!(parsed.code, "TEST");
        assert_eq!(parsed.cidrs.len(), 2);
        assert!(!parsed.reverse_match);
        assert!(parsed.matches("10.1.2.3".parse().unwrap()));
        assert!(parsed.matches("2001:db8::1".parse().unwrap()));
        assert!(!parsed.matches("11.0.0.1".parse().unwrap()));

        let parsed = parse_geoip_file(&data, "rev").unwrap().unwrap();
        assert!(parsed.reverse_match);
        assert!(!parsed.matches("192.168.1.1".parse().unwrap()));
        assert!(parsed.matches("8.8.8.8".parse().unwrap()));

        assert!(parse_geoip_file(&data, "MISSING").unwrap().is_none());
        assert!(parse_geoip_file(&data[..data.len() - 2], "REV").is_err());
    }

    #[test]
    fn bad_cidr_lengths_and_prefixes_are_rejected() {
        let bad_len = list(&[geoip("X", &[cidr(&[1, 2, 3], 24)], false)]);
        let err = parse_geoip_file(&bad_len, "X").unwrap_err().to_string();
        assert!(err.contains("4 or 16 bytes"), "{err}");

        let bad_prefix = list(&[geoip("Y", &[cidr(&[10, 0, 0, 0], 33)], false)]);
        let err = parse_geoip_file(&bad_prefix, "Y").unwrap_err().to_string();
        assert!(err.contains("exceeds 32"), "{err}");
    }

    #[test]
    fn asset_search_uses_explicit_dir_and_reports_hint() {
        let dir = temp_asset_dir("assetsearch");
        std::fs::write(dir.join(GEOSITE_FILE), b"dummy").unwrap();

        let found = AssetSearch::new(Some(&dir)).locate(GEOSITE_FILE).unwrap();
        assert_eq!(found, dir.join(GEOSITE_FILE));

        let err = AssetSearch::new(Some(&dir))
            .locate(GEOIP_FILE)
            .unwrap_err()
            .to_string();
        assert!(err.contains(GEOIP_FILE), "{err}");
        assert!(err.contains(ASSET_ENV), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
