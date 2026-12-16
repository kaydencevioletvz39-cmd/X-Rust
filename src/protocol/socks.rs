use crate::address::{encode_target_socks, read_target_socks, write_target_socks, Address, Target};
use crate::protocol::{Accepted, InboundSession};
use crate::stream::BoxStream;
use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub struct Socks5Inbound {
    users: HashMap<String, String>,
}

impl Socks5Inbound {
    pub fn new(users: HashMap<String, String>) -> Self {
        Self { users }
    }

    pub async fn accept(&self, mut stream: BoxStream) -> Result<Accepted> {
        let version = stream.read_u8().await?;
        match version {
            5 => self.accept_v5(stream).await,
            4 => self.accept_v4(stream).await,
            other => bail!("unsupported SOCKS version {other}"),
        }
    }

    async fn accept_v5(&self, mut stream: BoxStream) -> Result<Accepted> {
        let n = stream.read_u8().await? as usize;
        let mut methods = vec![0u8; n];
        stream.read_exact(&mut methods).await?;
        let require_auth = !self.users.is_empty();
        let selected = if require_auth {
            if !methods.contains(&2) {
                stream.write_all(&[5, 0xff]).await?;
                bail!("SOCKS5 client does not offer username/password authentication");
            }
            2
        } else if methods.contains(&0) {
            0
        } else {
            stream.write_all(&[5, 0xff]).await?;
            bail!("SOCKS5 client offers no acceptable authentication method");
        };
        stream.write_all(&[5, selected]).await?;
        if selected == 2 {
            let ver = stream.read_u8().await?;
            if ver != 1 {
                bail!("unsupported SOCKS5 auth version {ver}");
            }
            let ulen = stream.read_u8().await? as usize;
            let mut ubuf = vec![0u8; ulen];
            stream.read_exact(&mut ubuf).await?;
            let plen = stream.read_u8().await? as usize;
            let mut pbuf = vec![0u8; plen];
            stream.read_exact(&mut pbuf).await?;
            let user = String::from_utf8_lossy(&ubuf).into_owned();
            let pass = String::from_utf8_lossy(&pbuf).into_owned();
            if self.users.get(&user).map(|v| v == &pass).unwrap_or(false) {
                stream.write_all(&[1, 0]).await?;
            } else {
                let _ = stream.write_all(&[1, 1]).await;
                bail!("SOCKS5 authentication failed");
            }
        }
        let ver = stream.read_u8().await?;
        let command = stream.read_u8().await?;
        let reserved = stream.read_u8().await?;
        if ver != 5 || reserved != 0 {
            bail!("malformed SOCKS5 request");
        }
        let target = read_target_socks(&mut stream)
            .await
            .context("SOCKS5 target")?;
        if command == 3 {
            return Ok(Accepted {
                target: target.clone(),
                stream,
                session: InboundSession::Socks5Udp { hint: target },
                early_data: Vec::new(),
                email: None,
            });
        }
        if command != 1 {
            let _ = stream.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            bail!(
                "unsupported SOCKS5 command {command} (only CONNECT and UDP ASSOCIATE are implemented)"
            );
        }
        Ok(Accepted {
            target,
            stream,
            session: InboundSession::Socks5 {
                reply: true,
                version: 5,
            },
            early_data: Vec::new(),
            email: None,
        })
    }

    async fn accept_v4(&self, mut stream: BoxStream) -> Result<Accepted> {
        let command = stream.read_u8().await?;
        let port = stream.read_u16().await?;
        let mut ip = [0u8; 4];
        stream.read_exact(&mut ip).await?;
        let mut user = Vec::new();
        loop {
            let b = stream.read_u8().await?;
            if b == 0 {
                break;
            }
            if user.len() > 255 {
                bail!("SOCKS4 user id too long");
            }
            user.push(b);
        }
        if !self.users.is_empty() {
            let u = String::from_utf8_lossy(&user).into_owned();
            if !self.users.contains_key(&u) {
                let _ = stream.write_all(&[0, 0x5b, 0, 0, 0, 0, 0, 0]).await;
                bail!("SOCKS4 user rejected");
            }
        }
        let address = if ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] != 0 {
            let mut domain = Vec::new();
            loop {
                let b = stream.read_u8().await?;
                if b == 0 {
                    break;
                }
                if domain.len() > 255 {
                    bail!("SOCKS4a domain too long");
                }
                domain.push(b);
            }
            Address::Domain(String::from_utf8_lossy(&domain).into_owned())
        } else {
            Address::Ip(std::net::Ipv4Addr::from(ip).into())
        };
        if command != 1 {
            let _ = stream.write_all(&[0, 0x5b, 0, 0, 0, 0, 0, 0]).await;
            bail!("unsupported SOCKS4 command {command}");
        }
        Ok(Accepted {
            target: Target::new(address, port),
            stream,
            session: InboundSession::Socks5 {
                reply: true,
                version: 4,
            },
            early_data: Vec::new(),
            email: None,
        })
    }
}

/// SOCKS5 method negotiation and optional username/password authentication.
async fn negotiate(stream: &mut BoxStream, credentials: Option<(String, String)>) -> Result<()> {
    match &credentials {
        Some(_) => stream.write_all(&[5, 1, 2]).await?,
        None => stream.write_all(&[5, 1, 0]).await?,
    }
    let ver = stream.read_u8().await?;
    let method = stream.read_u8().await?;
    if ver != 5 || method == 0xff {
        bail!("SOCKS5 server rejected authentication methods");
    }
    if method == 2 {
        let (user, pass) = credentials
            .as_ref()
            .context("SOCKS5 server demands credentials, none configured")?;
        if user.len() > 255 || pass.len() > 255 {
            bail!("SOCKS5 credentials too long");
        }
        let mut auth = vec![1, user.len() as u8];
        auth.extend_from_slice(user.as_bytes());
        auth.push(pass.len() as u8);
        auth.extend_from_slice(pass.as_bytes());
        stream.write_all(&auth).await?;
        let mut resp = [0u8; 2];
        stream.read_exact(&mut resp).await?;
        if resp[0] != 1 || resp[1] != 0 {
            bail!("SOCKS5 username/password authentication failed");
        }
    } else if method != 0 {
        bail!("SOCKS5 server selected unsupported method {method}");
    }
    Ok(())
}

pub async fn connect(
    mut stream: BoxStream,
    target: &Target,
    credentials: Option<(String, String)>,
) -> Result<BoxStream> {
    negotiate(&mut stream, credentials).await?;
    let mut req = vec![5, 1, 0];
    // Reuse the encoder through a small in-memory buffer.
    let mut addr = Vec::new();
    write_target_socks(&mut addr, target).await?;
    req.extend_from_slice(&addr);
    stream.write_all(&req).await?;
    stream.flush().await?;
    let mut head = [0u8; 3];
    stream.read_exact(&mut head).await?;
    if head[0] != 5 {
        bail!("bad SOCKS5 reply version");
    }
    if head[1] != 0 {
        bail!("SOCKS5 CONNECT failed with reply code {}", head[1]);
    }
    let _bound = read_target_socks(&mut stream).await?;
    Ok(stream)
}

/// Opens a SOCKS5 UDP association (`UDP ASSOCIATE`). Returns the TCP control
/// connection (which must stay open for the association to live) and the
/// relay endpoint the server reported.
pub async fn connect_udp(
    mut stream: BoxStream,
    hint: &Target,
    credentials: Option<(String, String)>,
) -> Result<(BoxStream, Target)> {
    negotiate(&mut stream, credentials).await?;
    let mut req = vec![5, 3, 0];
    req.extend_from_slice(&encode_target_socks(hint)?);
    stream.write_all(&req).await?;
    stream.flush().await?;
    let mut head = [0u8; 3];
    stream.read_exact(&mut head).await?;
    if head[0] != 5 {
        bail!("bad SOCKS5 reply version");
    }
    if head[1] != 0 {
        bail!("SOCKS5 UDP ASSOCIATE failed with reply code {}", head[1]);
    }
    let relay = read_target_socks(&mut stream).await?;
    Ok((stream, relay))
}
