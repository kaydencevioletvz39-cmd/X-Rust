use crate::address::{read_target_socks, write_target_socks};
use crate::protocol::{Accepted, InboundSession};
use crate::stream::BoxStream;
use anyhow::{bail, Result};
use sha2::{Digest, Sha224};
use std::collections::HashSet;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub fn password_hash(password: &str) -> [u8; 56] {
    let digest = Sha224::digest(password.as_bytes());
    let mut out = [0u8; 56];
    hex::encode_to_slice(digest, &mut out).expect("fixed-size hex output");
    out
}

pub struct TrojanInbound {
    keys: HashSet<[u8; 56]>,
}

impl TrojanInbound {
    pub fn new(passwords: impl IntoIterator<Item = String>) -> Self {
        let passwords: Vec<String> = passwords.into_iter().collect();
        Self {
            keys: passwords.iter().map(|p| password_hash(p)).collect(),
        }
    }

    pub async fn accept(&self, mut stream: BoxStream) -> Result<Accepted> {
        let mut key = [0u8; 56];
        stream.read_exact(&mut key).await?;
        if !self.keys.is_empty() && !self.keys.contains(&key) {
            bail!("invalid Trojan password");
        }
        let mut crlf = [0u8; 2];
        stream.read_exact(&mut crlf).await?;
        if &crlf != b"\r\n" {
            bail!("malformed Trojan header (missing CRLF)");
        }
        let command = stream.read_u8().await?;
        if command != 1 {
            bail!("unsupported Trojan command {command} (only TCP is implemented)");
        }
        let target = read_target_socks(&mut stream).await?;
        let mut tail = [0u8; 2];
        stream.read_exact(&mut tail).await?;
        if &tail != b"\r\n" {
            bail!("malformed Trojan header (missing trailing CRLF)");
        }
        Ok(Accepted {
            target,
            stream,
            session: InboundSession::Plain,
            early_data: Vec::new(),
        })
    }
}

pub async fn connect(
    mut stream: BoxStream,
    password: &str,
    target: &crate::address::Target,
) -> Result<BoxStream> {
    let key = password_hash(password);
    let mut head = Vec::with_capacity(70);
    head.extend_from_slice(&key);
    head.extend_from_slice(b"\r\n");
    head.push(1);
    stream.write_all(&head).await?;
    write_target_socks(&mut stream, target).await?;
    stream.write_all(b"\r\n").await?;
    stream.flush().await?;
    Ok(stream)
}
