use anyhow::{bail, Context, Result};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Address {
    Ip(IpAddr),
    Domain(String),
}

impl Address {
    pub fn parse(s: &str) -> Self {
        match s.parse::<IpAddr>() {
            Ok(ip) => Self::Ip(ip),
            Err(_) => Self::Domain(s.to_owned()),
        }
    }

    pub fn domain(&self) -> Option<&str> {
        match self {
            Self::Domain(d) => Some(d),
            Self::Ip(_) => None,
        }
    }

    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            Self::Ip(ip) => Some(*ip),
            Self::Domain(_) => None,
        }
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => write!(f, "{ip}"),
            Self::Domain(d) => f.write_str(d),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Target {
    pub address: Address,
    pub port: u16,
}

impl Target {
    pub fn new(address: Address, port: u16) -> Self {
        Self { address, port }
    }

    pub fn from_host_port(host: &str, port: u16) -> Self {
        Self::new(Address::parse(host), port)
    }

    pub async fn resolve(&self) -> Result<SocketAddr> {
        match &self.address {
            Address::Ip(ip) => Ok(SocketAddr::new(*ip, self.port)),
            Address::Domain(d) => {
                let mut found = tokio::net::lookup_host((d.as_str(), self.port))
                    .await
                    .with_context(|| format!("DNS lookup failed for {d}"))?;
                found
                    .next()
                    .with_context(|| format!("DNS lookup returned no address for {d}"))
            }
        }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.address, self.port)
    }
}

fn encode_vmess_address(a: &Address) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(20);
    match a {
        Address::Ip(IpAddr::V4(ip)) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        Address::Ip(IpAddr::V6(ip)) => {
            out.push(3);
            out.extend_from_slice(&ip.octets());
        }
        Address::Domain(d) => {
            let b = d.as_bytes();
            if b.is_empty() || b.len() > 255 {
                bail!("domain length must be 1..255");
            }
            out.push(2);
            out.push(b.len() as u8);
            out.extend_from_slice(b);
        }
    }
    Ok(out)
}

fn encode_socks_address(a: &Address) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(20);
    match a {
        Address::Ip(IpAddr::V4(ip)) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        Address::Ip(IpAddr::V6(ip)) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
        }
        Address::Domain(d) => {
            let b = d.as_bytes();
            if b.is_empty() || b.len() > 255 {
                bail!("domain length must be 1..255");
            }
            out.push(3);
            out.push(b.len() as u8);
            out.extend_from_slice(b);
        }
    }
    Ok(out)
}

/// Encodes a target in SOCKS address+port form.
pub fn encode_target_socks(t: &Target) -> Result<Vec<u8>> {
    let mut out = encode_socks_address(&t.address)?;
    out.extend_from_slice(&t.port.to_be_bytes());
    Ok(out)
}

/// Parses a target in SOCKS address+port form from the beginning of `buf`.
/// Returns the target and the number of bytes consumed.
pub fn parse_target_socks(buf: &[u8]) -> Result<(Target, usize)> {
    let atyp = *buf.first().context("empty SOCKS address")?;
    let (address, mut pos) = match atyp {
        1 => {
            let b = buf.get(1..5).context("truncated SOCKS IPv4 address")?;
            let octets: [u8; 4] = b.try_into().unwrap();
            (Address::Ip(IpAddr::V4(octets.into())), 5)
        }
        4 => {
            let b = buf.get(1..17).context("truncated SOCKS IPv6 address")?;
            let octets: [u8; 16] = b.try_into().unwrap();
            (Address::Ip(IpAddr::V6(octets.into())), 17)
        }
        3 => {
            let len = *buf.get(1).context("truncated SOCKS domain length")? as usize;
            let raw = buf.get(2..2 + len).context("truncated SOCKS domain")?;
            let domain = std::str::from_utf8(raw).context("SOCKS domain is not UTF-8")?;
            if domain.is_empty() {
                bail!("SOCKS domain is empty");
            }
            (Address::Domain(domain.to_owned()), 2 + len)
        }
        other => bail!("unsupported SOCKS address type {other}"),
    };
    let p = buf.get(pos..pos + 2).context("truncated SOCKS port")?;
    pos += 2;
    Ok((Target::new(address, u16::from_be_bytes([p[0], p[1]])), pos))
}

async fn read_address<R: AsyncRead + Unpin>(r: &mut R, atyp: u8) -> Result<Address> {
    match atyp {
        1 => {
            let mut b = [0u8; 4];
            r.read_exact(&mut b).await?;
            Ok(Address::Ip(IpAddr::V4(b.into())))
        }
        4 => {
            let mut b = [0u8; 16];
            r.read_exact(&mut b).await?;
            Ok(Address::Ip(IpAddr::V6(b.into())))
        }
        3 => {
            let len = r.read_u8().await? as usize;
            if len == 0 {
                bail!("empty domain");
            }
            let mut b = vec![0u8; len];
            r.read_exact(&mut b).await?;
            let d = String::from_utf8(b).context("domain is not valid UTF-8")?;
            Ok(Address::Domain(d))
        }
        other => bail!("unsupported address type {other}"),
    }
}

/// VLESS and VMess put the port before the address and use types 1/2/3.
pub async fn write_target_vmess<W: AsyncWrite + Unpin>(w: &mut W, t: &Target) -> Result<()> {
    let mut out = Vec::with_capacity(20);
    encode_target_vmess_into(t, &mut out)?;
    w.write_all(&out).await?;
    Ok(())
}

/// Encodes a target in the VMess/VLESS layout (port, then address type 1/2/3)
/// into `out`. Mux.Cool metadata uses the same encoding after its network byte.
pub fn encode_target_vmess_into(t: &Target, out: &mut Vec<u8>) -> Result<()> {
    out.extend_from_slice(&t.port.to_be_bytes());
    out.extend_from_slice(&encode_vmess_address(&t.address)?);
    Ok(())
}

/// Parses a target in the VMess/VLESS layout from the start of `buf`.
/// Returns the target and the number of bytes consumed.
pub fn parse_target_vmess(buf: &[u8]) -> Result<(Target, usize)> {
    let port_bytes = buf.get(..2).context("truncated VMess target port")?;
    let port = u16::from_be_bytes([port_bytes[0], port_bytes[1]]);
    let atyp = *buf.get(2).context("truncated VMess target address type")?;
    let (address, used) = match atyp {
        1 => {
            let b = buf.get(3..7).context("truncated VMess IPv4 target")?;
            let octets: [u8; 4] = b.try_into().unwrap();
            (Address::Ip(IpAddr::V4(octets.into())), 7)
        }
        3 => {
            // VMess/VLESS IPv6: the type byte is followed by the 16 address
            // bytes directly (no length byte).
            let b = buf.get(3..19).context("truncated VMess IPv6 target")?;
            let octets: [u8; 16] = b.try_into().unwrap();
            (Address::Ip(IpAddr::V6(octets.into())), 19)
        }
        2 => {
            let len = *buf.get(3).context("truncated VMess domain length")? as usize;
            if len == 0 {
                bail!("empty VMess domain");
            }
            let raw = buf.get(4..4 + len).context("truncated VMess domain")?;
            let domain = std::str::from_utf8(raw).context("VMess domain is not UTF-8")?;
            (Address::Domain(domain.to_owned()), 4 + len)
        }
        other => bail!("unsupported VMess address type {other}"),
    };
    Ok((Target::new(address, port), used))
}

pub async fn read_target_vmess<R: AsyncRead + Unpin>(r: &mut R) -> Result<Target> {
    let port = r.read_u16().await?;
    let atyp = r.read_u8().await?;
    let address = read_vmess_address(r, atyp).await?;
    Ok(Target::new(address, port))
}

/// Reads a VMess/VLESS address (1 = IPv4, 2 = domain, 3 = IPv6) after the
/// address-type byte has been consumed. This is deliberately separate from
/// [`read_address`], which uses SOCKS address types (1 = IPv4, 3 = domain,
/// 4 = IPv6) for SOCKS/Trojan/Shadowsocks.
async fn read_vmess_address<R: AsyncRead + Unpin>(r: &mut R, atyp: u8) -> Result<Address> {
    match atyp {
        1 => {
            let mut b = [0u8; 4];
            r.read_exact(&mut b).await?;
            Ok(Address::Ip(IpAddr::V4(b.into())))
        }
        2 => {
            let len = r.read_u8().await? as usize;
            if len == 0 {
                bail!("empty VMess domain");
            }
            let mut b = vec![0u8; len];
            r.read_exact(&mut b).await?;
            let d = String::from_utf8(b).context("VMess domain is not valid UTF-8")?;
            Ok(Address::Domain(d))
        }
        3 => {
            let mut b = [0u8; 16];
            r.read_exact(&mut b).await?;
            Ok(Address::Ip(IpAddr::V6(b.into())))
        }
        other => bail!("unsupported VMess address type {other}"),
    }
}

/// Trojan, Shadowsocks and SOCKS use the SOCKS address layout (types 1/3/4) followed by the port.
pub async fn write_target_socks<W: AsyncWrite + Unpin>(w: &mut W, t: &Target) -> Result<()> {
    let out = encode_target_socks(t)?;
    w.write_all(&out).await?;
    Ok(())
}

pub async fn read_target_socks<R: AsyncRead + Unpin>(r: &mut R) -> Result<Target> {
    let atyp = r.read_u8().await?;
    let address = read_address(r, atyp).await?;
    let port = r.read_u16().await?;
    Ok(Target::new(address, port))
}

pub async fn send_target_socks<W: AsyncWrite + Unpin>(w: &mut W, t: &Target) -> Result<()> {
    write_target_socks(w, t).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(target: Target) {
        let mut wire = Vec::new();
        encode_target_vmess_into(&target, &mut wire).unwrap();
        let (parsed, used) = parse_target_vmess(&wire).unwrap();
        assert_eq!(parsed, target);
        assert_eq!(used, wire.len());
    }

    #[test]
    fn vmess_target_roundtrip_ipv4_domain_ipv6() {
        roundtrip(Target::new(Address::Ip("1.2.3.4".parse().unwrap()), 443));
        roundtrip(Target::from_host_port("example.com", 80));
        roundtrip(Target::new(
            Address::Ip("2001:db8::1".parse().unwrap()),
            8443,
        ));
    }

    #[test]
    fn vmess_target_wire_bytes_use_types_1_2_3() {
        let mut domain = Vec::new();
        encode_target_vmess_into(&Target::from_host_port("a.io", 443), &mut domain).unwrap();
        assert_eq!(domain, vec![0x01, 0xbb, 2, 4, b'a', b'.', b'i', b'o']);

        let mut ipv6 = Vec::new();
        encode_target_vmess_into(
            &Target::new(Address::Ip("::1".parse().unwrap()), 443),
            &mut ipv6,
        )
        .unwrap();
        assert_eq!(ipv6.len(), 2 + 1 + 16);
        assert_eq!(ipv6[2], 3);
        assert_eq!(
            &ipv6[3..],
            &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        );
    }

    #[tokio::test]
    async fn read_target_vmess_reads_domain_and_ipv6() {
        for target in [
            Target::from_host_port("example.com", 443),
            Target::new(Address::Ip("2001:db8::1".parse().unwrap()), 53),
            Target::new(Address::Ip("127.0.0.1".parse().unwrap()), 80),
        ] {
            let mut wire = Vec::new();
            encode_target_vmess_into(&target, &mut wire).unwrap();
            let mut reader: &[u8] = &wire;
            assert_eq!(read_target_vmess(&mut reader).await.unwrap(), target);
            assert!(reader.is_empty());
        }
    }

    #[test]
    fn socks_target_keeps_socks_types() {
        let mut wire = Vec::new();
        let target = Target::from_host_port("example.com", 443);
        wire.extend_from_slice(&encode_target_socks(&target).unwrap());
        assert_eq!(wire[0], 3);
        let (parsed, used) = parse_target_socks(&wire).unwrap();
        assert_eq!(parsed, target);
        assert_eq!(used, wire.len());
    }
}
