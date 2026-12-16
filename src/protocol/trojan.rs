use crate::address::{encode_target_socks, read_target_socks, Target};
use crate::protocol::{Accepted, InboundSession};
use crate::stream::BoxStream;
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha224};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Trojan command for a TCP stream.
pub const COMMAND_TCP: u8 = 1;
/// Trojan command for a UDP association carried inside the stream.
pub const COMMAND_UDP: u8 = 3;

/// Largest UDP payload Xray-core accepts in one Trojan packet (`maxLength` in
/// `proxy/trojan/protocol.go`). Enforced in both directions.
pub const MAX_UDP_PAYLOAD: usize = 8192;

pub fn password_hash(password: &str) -> [u8; 56] {
    let digest = Sha224::digest(password.as_bytes());
    let mut out = [0u8; 56];
    hex::encode_to_slice(digest, &mut out).expect("fixed-size hex output");
    out
}

pub struct TrojanInbound {
    users: std::sync::RwLock<Vec<TrojanUser>>,
}

struct TrojanUser {
    hash: [u8; 56],
    email: String,
}

impl TrojanInbound {
    /// True when `hash` matches a configured user's SHA-224 password hash.
    /// Used by the inbound fallback precheck to decide whether the first
    /// bytes are a Trojan password frame.
    pub fn matches_password_hash(&self, hash: &[u8; 56]) -> bool {
        match self.users.read() {
            Ok(users) => users.iter().any(|u| &u.hash == hash),
            Err(_) => false,
        }
    }

    pub fn new(passwords: impl IntoIterator<Item = String>) -> Self {
        Self::new_with_users(
            passwords
                .into_iter()
                .map(|password| (password, String::new())),
        )
    }

    /// Creates a Trojan inbound with per-user emails from config, so that
    /// `user_emails`/`remove_user` (AlterInbound) and per-user attribution can
    /// address configured clients the same way VLESS does.
    pub fn new_with_users(users: impl IntoIterator<Item = (String, String)>) -> Self {
        Self {
            users: std::sync::RwLock::new(
                users
                    .into_iter()
                    .map(|(password, email)| TrojanUser {
                        hash: password_hash(&password),
                        email,
                    })
                    .collect(),
            ),
        }
    }

    /// Adds a dynamic user (P4 `HandlerService.AddUser`). `user.secret` is the
    /// Trojan password.
    pub fn add_user(&self, _tag: &str, user: &crate::protocol::users::DynamicUser) -> Result<()> {
        if user.flow.as_deref().is_some_and(|f| !f.is_empty()) {
            bail!("Trojan does not support flow");
        }
        let hash = password_hash(&user.secret);
        let mut users = self.users.write().unwrap();
        if users.iter().any(|u| u.hash == hash) {
            bail!("Trojan user already exists");
        }
        users.push(TrojanUser {
            hash,
            email: user.email.clone(),
        });
        Ok(())
    }

    pub fn remove_user(&self, _tag: &str, email: &str) -> Result<()> {
        let mut users = self.users.write().unwrap();
        let before = users.len();
        users.retain(|u| u.email != email);
        if users.len() == before {
            bail!("Trojan user \"{email}\" not found");
        }
        Ok(())
    }

    pub fn user_emails(&self, _tag: &str) -> Vec<String> {
        self.users
            .read()
            .unwrap()
            .iter()
            .filter(|u| !u.email.is_empty())
            .map(|u| u.email.clone())
            .collect()
    }

    pub async fn accept(&self, mut stream: BoxStream) -> Result<Accepted> {
        let mut key = [0u8; 56];
        stream.read_exact(&mut key).await?;
        let email = {
            let users = self.users.read().unwrap();
            // An empty table means every user was removed; it never disables
            // authentication.
            let Some(user) = users.iter().find(|u| u.hash == key) else {
                bail!("invalid Trojan password");
            };
            user.email.clone()
        };
        let mut crlf = [0u8; 2];
        stream.read_exact(&mut crlf).await?;
        if &crlf != b"\r\n" {
            bail!("malformed Trojan header (missing CRLF)");
        }
        let command = stream.read_u8().await?;
        let session = match command {
            COMMAND_TCP => InboundSession::Plain,
            COMMAND_UDP => InboundSession::TrojanUdp,
            other => bail!("unsupported Trojan command {other} (only TCP and UDP are implemented)"),
        };
        let target = read_target_socks(&mut stream).await?;
        let mut tail = [0u8; 2];
        stream.read_exact(&mut tail).await?;
        if &tail != b"\r\n" {
            bail!("malformed Trojan header (missing trailing CRLF)");
        }
        Ok(Accepted {
            target,
            stream,
            session,
            early_data: Vec::new(),
            email: (!email.is_empty()).then_some(email),
        })
    }
}

pub async fn connect(stream: BoxStream, password: &str, target: &Target) -> Result<BoxStream> {
    connect_command(stream, password, COMMAND_TCP, target).await
}

/// Opens a Trojan UDP association (`command = 3`) carrying length-framed
/// datagrams; each frame also repeats its destination address.
pub async fn connect_udp(stream: BoxStream, password: &str, target: &Target) -> Result<BoxStream> {
    connect_command(stream, password, COMMAND_UDP, target).await
}

async fn connect_command(
    mut stream: BoxStream,
    password: &str,
    command: u8,
    target: &Target,
) -> Result<BoxStream> {
    let key = password_hash(password);
    let mut head = Vec::with_capacity(70);
    head.extend_from_slice(&key);
    head.extend_from_slice(b"\r\n");
    head.push(command);
    head.extend_from_slice(&encode_target_socks(target)?);
    head.extend_from_slice(b"\r\n");
    stream.write_all(&head).await?;
    stream.flush().await?;
    Ok(stream)
}

/// Writes one Trojan UDP packet:
/// `ATYP | address | port | length (u16 BE) | CRLF | payload`.
pub async fn write_udp_packet<W: AsyncWrite + Unpin>(
    writer: &mut W,
    target: &Target,
    payload: &[u8],
) -> Result<()> {
    if payload.is_empty() {
        return Ok(());
    }
    if payload.len() > MAX_UDP_PAYLOAD {
        bail!(
            "Trojan UDP payload is {} bytes, exceeding the {MAX_UDP_PAYLOAD}-byte limit",
            payload.len()
        );
    }
    let address = encode_target_socks(target)?;
    let mut frame = Vec::with_capacity(address.len() + 4 + payload.len());
    frame.extend_from_slice(&address);
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(b"\r\n");
    frame.extend_from_slice(payload);
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads one Trojan UDP packet, returning its destination/source and payload.
/// Empty frames are skipped, matching Xray-core's reader loop.
pub async fn read_udp_packet<R: AsyncRead + Unpin>(reader: &mut R) -> Result<(Target, Vec<u8>)> {
    loop {
        let target = read_target_socks(reader)
            .await
            .context("read Trojan UDP address")?;
        let len = reader.read_u16().await.context("read Trojan UDP length")? as usize;
        if len > MAX_UDP_PAYLOAD {
            bail!("Trojan UDP payload length {len} exceeds the {MAX_UDP_PAYLOAD}-byte limit");
        }
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .await
            .context("read Trojan UDP CRLF")?;
        if &crlf != b"\r\n" {
            bail!("malformed Trojan UDP packet (missing CRLF)");
        }
        let mut payload = vec![0u8; len];
        reader
            .read_exact(&mut payload)
            .await
            .context("read Trojan UDP payload")?;
        if !payload.is_empty() {
            return Ok((target, payload));
        }
    }
}

impl crate::protocol::users::UserStore for TrojanInbound {
    fn add_user(
        &self,
        tag: &str,
        user: &crate::protocol::users::DynamicUser,
    ) -> anyhow::Result<()> {
        TrojanInbound::add_user(self, tag, user)
    }

    fn remove_user(&self, tag: &str, email: &str) -> anyhow::Result<()> {
        TrojanInbound::remove_user(self, tag, email)
    }

    fn user_emails(&self, tag: &str) -> Vec<String> {
        TrojanInbound::user_emails(self, tag)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::Address;
    use std::net::IpAddr;

    #[test]
    fn password_hash_is_lowercase_sha224_hex() {
        let hash = password_hash("password");
        assert_eq!(
            std::str::from_utf8(&hash).unwrap(),
            "d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01"
        );
    }

    #[tokio::test]
    async fn udp_packet_layout_matches_xray_wire_format() {
        let target = Target::new(Address::Ip(IpAddr::V4("1.2.3.4".parse().unwrap())), 53);
        let mut wire = Vec::new();
        write_udp_packet(&mut wire, &target, b"hello")
            .await
            .unwrap();
        assert_eq!(
            wire,
            vec![
                1, 1, 2, 3, 4, // ATYP IPv4 + address
                0, 53, // port
                0, 5, // length
                b'\r', b'\n', // CRLF
                b'h', b'e', b'l', b'l', b'o',
            ]
        );
        let (decoded, payload) = read_udp_packet(&mut &wire[..]).await.unwrap();
        assert_eq!(decoded, target);
        assert_eq!(payload, b"hello");
    }

    #[tokio::test]
    async fn udp_packet_domain_target_roundtrip() {
        let target = Target::from_host_port("example.com", 443);
        let mut wire = Vec::new();
        write_udp_packet(&mut wire, &target, b"datagram")
            .await
            .unwrap();
        assert_eq!(wire[0], 3);
        assert_eq!(wire[1], 11);
        let (decoded, payload) = read_udp_packet(&mut &wire[..]).await.unwrap();
        assert_eq!(decoded, target);
        assert_eq!(payload, b"datagram");
    }

    #[tokio::test]
    async fn udp_reader_rejects_oversize_and_bad_crlf() {
        let mut oversize = vec![1, 1, 2, 3, 4, 0, 53];
        oversize.extend_from_slice(&(MAX_UDP_PAYLOAD as u16 + 1).to_be_bytes());
        oversize.extend_from_slice(b"\r\n");
        let err = read_udp_packet(&mut &oversize[..]).await.unwrap_err();
        assert!(err.to_string().contains("exceeds"));

        let bad_crlf = [1, 1, 2, 3, 4, 0, 53, 0, 1, b'\n', b'\n', b'x'];
        let err = read_udp_packet(&mut &bad_crlf[..]).await.unwrap_err();
        assert!(err.to_string().contains("CRLF"));
    }

    #[tokio::test]
    async fn empty_user_table_rejects_every_password() {
        let inbound = TrojanInbound::new(Vec::<String>::new());
        let (mut client, server) = tokio::io::duplex(128);
        let server_stream: BoxStream = Box::new(server);
        // Any 56-byte key, including the hash of a previously configured
        // password, must be rejected once the table is empty.
        client
            .write_all(&password_hash("was-configured"))
            .await
            .unwrap();
        let err = match inbound.accept(server_stream).await {
            Ok(_) => panic!("empty Trojan user table must reject every password"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("invalid Trojan password"), "{err}");
    }

    #[test]
    fn new_with_users_keeps_emails_for_dynamic_management() {
        let inbound = TrojanInbound::new_with_users(vec![(
            "config-password".to_string(),
            "trojan@example.com".to_string(),
        )]);
        assert_eq!(
            inbound.user_emails("in"),
            vec!["trojan@example.com".to_string()]
        );
        inbound.remove_user("in", "trojan@example.com").unwrap();
        assert!(inbound.user_emails("in").is_empty());
    }

    #[tokio::test]
    async fn accept_reports_authenticated_email() {
        let target = Target::from_host_port("example.com", 443);
        let mut head = Vec::new();
        head.extend_from_slice(&password_hash("correct horse"));
        head.extend_from_slice(b"\r\n");
        head.push(COMMAND_TCP);
        head.extend_from_slice(&encode_target_socks(&target).unwrap());
        head.extend_from_slice(b"\r\n");

        let inbound = TrojanInbound::new_with_users(vec![(
            "correct horse".to_string(),
            "trojan@example.com".to_string(),
        )]);
        let (mut client, server) = tokio::io::duplex(4096);
        let server_stream: BoxStream = Box::new(server);
        client.write_all(&head).await.unwrap();
        let accepted = inbound.accept(server_stream).await.unwrap();
        assert_eq!(accepted.email.as_deref(), Some("trojan@example.com"));
        assert_eq!(accepted.target, target);

        // A user configured without an email reports None, not Some("").
        let anonymous = TrojanInbound::new(vec!["anon".to_string()]);
        let mut head = Vec::new();
        head.extend_from_slice(&password_hash("anon"));
        head.extend_from_slice(b"\r\n");
        head.push(COMMAND_TCP);
        head.extend_from_slice(&encode_target_socks(&target).unwrap());
        head.extend_from_slice(b"\r\n");
        let (mut client, server) = tokio::io::duplex(4096);
        let server_stream: BoxStream = Box::new(server);
        client.write_all(&head).await.unwrap();
        let accepted = anonymous.accept(server_stream).await.unwrap();
        assert_eq!(accepted.email, None);
    }
}
