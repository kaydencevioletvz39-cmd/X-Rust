//! Legacy VMess (alterId / MD5 authentication) server-side receive path.
//!
//! Xray-core 1.8.20 and 26.11.9 both removed legacy VMess (their inbound only
//! accepts VMessAEAD requests and their configs no longer have `alterId`), so
//! this path exists only for old clients and cannot be interop-tested against
//! those binaries. The wire format follows Xray-core 1.4.5
//! (`proxy/vmess/encoding`, `proxy/vmess/validator.go`):
//!
//! ```text
//! 16 bytes  auth id = HMAC-MD5(uuid, timestamp_be64)
//! ...       request header, AES-128-CFB(key = MD5(uuid || UUID salt),
//!           iv = MD5(t || t || t || t)): version, body iv, body key,
//!           response marker, options, padding|security, reserved, command,
//!           [target], padding, FNV1a checksum
//! ...       request body, AES-128-CFB(body key, body iv): chunk stream with
//!           optional SHAKE128 size masking, FNV1a per chunk, optional padding
//! ```
//!
//! The response uses AES-128-CFB with MD5(body key) / MD5(body iv) over a
//! 4-byte response header followed by the same FNV1a chunk stream.

use crate::address::{Address, Target};
use crate::protocol::vmess::command_key;
use crate::protocol::{Accepted, InboundSession};
use crate::stream::BoxStream;
use aes::cipher::{BlockEncrypt, KeyInit as BlockKeyInit};
use aes::Aes128;
use anyhow::{bail, Context, Result};
use md5::{Digest as Md5Digest, Md5};
use rand::RngCore;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Shake128, Shake128Reader};
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

const LEGACY_WINDOW_SECS: i64 = 120;
const SEC_LEGACY: u8 = 1;
const CMD_TCP: u8 = 1;
const CMD_UDP: u8 = 2;
const CMD_MUX: u8 = 3;
const OPT_CHUNK_STREAM: u8 = 0x01;
const OPT_CHUNK_MASKING: u8 = 0x04;
const OPT_GLOBAL_PADDING: u8 = 0x08;

pub struct LegacyUser {
    pub id: [u8; 16],
    pub cmd_key: [u8; 16],
    /// Email of the account, carried into `Accepted.email` on success.
    pub email: String,
}

impl LegacyUser {
    pub fn new(id: [u8; 16], email: impl Into<String>) -> Self {
        Self {
            id,
            cmd_key: command_key(&id),
            email: email.into(),
        }
    }
}

fn md5(data: &[u8]) -> [u8; 16] {
    Md5::digest(data).into()
}

fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let h = md5(key);
        k[..16].copy_from_slice(&h);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend(k.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(data);
    let inner_hash = md5(&inner);
    let mut outer = Vec::with_capacity(64 + 16);
    outer.extend(k.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&inner_hash);
    md5(&outer)
}

fn fnv1a(data: &[u8]) -> u32 {
    data.iter().fold(0x811c_9dc5u32, |h, b| {
        (h ^ u32::from(*b)).wrapping_mul(0x0100_0193)
    })
}

fn timestamp_iv(timestamp: u64) -> [u8; 16] {
    let mut material = Vec::with_capacity(32);
    for _ in 0..4 {
        material.extend_from_slice(&timestamp.to_be_bytes());
    }
    md5(&material)
}

/// AES-128-CFB (CFB-128) stream used by legacy VMess headers and bodies.
struct Cfb128 {
    cipher: Aes128,
    shift: [u8; 16],
    keystream: [u8; 16],
    pos: usize,
    decrypt: bool,
}

impl Cfb128 {
    fn new(key: &[u8; 16], iv: &[u8; 16], decrypt: bool) -> Self {
        Self {
            cipher: <Aes128 as BlockKeyInit>::new_from_slice(key).expect("16-byte AES key"),
            shift: *iv,
            keystream: [0u8; 16],
            pos: 0,
            decrypt,
        }
    }

    fn apply(&mut self, data: &mut [u8]) {
        for byte in data.iter_mut() {
            if self.pos == 0 {
                let mut block = self.shift;
                self.cipher.encrypt_block((&mut block).into());
                self.keystream = block;
            }
            let input = *byte;
            *byte = input ^ self.keystream[self.pos];
            if self.decrypt {
                self.shift[self.pos] = input;
            } else {
                self.shift[self.pos] = *byte;
            }
            self.pos = (self.pos + 1) & 15;
        }
    }
}

struct CfbReader<'a> {
    stream: &'a mut BoxStream,
    cfb: Cfb128,
}

impl CfbReader<'_> {
    async fn read_into(&mut self, buf: &mut [u8]) -> Result<()> {
        self.stream
            .read_exact(buf)
            .await
            .context("read legacy VMess header")?;
        self.cfb.apply(buf);
        Ok(())
    }

    async fn read_u8(&mut self) -> Result<u8> {
        let mut b = [0u8; 1];
        self.read_into(&mut b).await?;
        Ok(b[0])
    }

    async fn read_u16(&mut self) -> Result<u16> {
        let mut b = [0u8; 2];
        self.read_into(&mut b).await?;
        Ok(u16::from_be_bytes(b))
    }
}

fn mask_reader(iv: &[u8; 16]) -> Shake128Reader {
    let mut shake = Shake128::default();
    shake.update(iv);
    shake.finalize_xof()
}

fn next_mask(mask: &mut Shake128Reader) -> u16 {
    let mut b = [0u8; 2];
    mask.read(&mut b);
    u16::from_be_bytes(b)
}

fn next_padding(mask: &mut Shake128Reader) -> usize {
    (next_mask(mask) % 64) as usize
}

/// Tries to authenticate `auth` as a legacy request and, on success, parses
/// the request header and returns the accepted session with a stream that
/// decodes the legacy body.
pub async fn accept_legacy(
    stream: &mut BoxStream,
    users: &[LegacyUser],
    auth: &[u8; 16],
    now: u64,
) -> Result<Option<Accepted>> {
    let mut found: Option<(&LegacyUser, u64)> = None;
    'outer: for user in users {
        for delta in -LEGACY_WINDOW_SECS..=LEGACY_WINDOW_SECS {
            let candidate = now as i64 + delta;
            if candidate < 0 {
                continue;
            }
            let t = candidate as u64;
            if hmac_md5(&user.id, &t.to_be_bytes()) == *auth {
                found = Some((user, t));
                break 'outer;
            }
        }
    }
    let Some((user, timestamp)) = found else {
        return Ok(None);
    };

    let iv = timestamp_iv(timestamp);
    let mut reader = CfbReader {
        stream,
        cfb: Cfb128::new(&user.cmd_key, &iv, true),
    };

    let mut plain = Vec::with_capacity(64);
    let version = reader.read_u8().await?;
    plain.push(version);
    if version != 1 {
        bail!("unsupported legacy VMess version {version}");
    }
    let mut body_iv = [0u8; 16];
    reader.read_into(&mut body_iv).await?;
    plain.extend_from_slice(&body_iv);
    let mut body_key = [0u8; 16];
    reader.read_into(&mut body_key).await?;
    plain.extend_from_slice(&body_key);
    let response_marker = reader.read_u8().await?;
    let options = reader.read_u8().await?;
    let security_byte = reader.read_u8().await?;
    let padding_len = (security_byte >> 4) as usize;
    let security = security_byte & 0x0f;
    let reserved = reader.read_u8().await?;
    let command = reader.read_u8().await?;
    plain.extend_from_slice(&[response_marker, options, security_byte, reserved, command]);
    if reserved != 0 {
        bail!("legacy VMess reserved byte is non-zero");
    }
    if security != SEC_LEGACY {
        bail!("legacy VMess request must use security type LEGACY, got {security}");
    }

    let target = match command {
        CMD_TCP | CMD_UDP => {
            let port = reader.read_u16().await?;
            plain.extend_from_slice(&port.to_be_bytes());
            let atyp = reader.read_u8().await?;
            plain.push(atyp);
            let address = match atyp {
                1 => {
                    let mut b = [0u8; 4];
                    reader.read_into(&mut b).await?;
                    plain.extend_from_slice(&b);
                    Address::Ip(std::net::Ipv4Addr::from(b).into())
                }
                2 => {
                    let len = reader.read_u8().await? as usize;
                    plain.push(len as u8);
                    let mut b = vec![0u8; len];
                    reader.read_into(&mut b).await?;
                    plain.extend_from_slice(&b);
                    Address::Domain(
                        String::from_utf8(b).context("legacy VMess domain is not UTF-8")?,
                    )
                }
                3 => {
                    let mut b = [0u8; 16];
                    reader.read_into(&mut b).await?;
                    plain.extend_from_slice(&b);
                    Address::Ip(std::net::Ipv6Addr::from(b).into())
                }
                other => bail!("unsupported legacy VMess address type {other}"),
            };
            Target::new(address, port)
        }
        CMD_MUX => Target::new(Address::Domain("v1.mux.cool".to_owned()), 0),
        other => bail!("unsupported legacy VMess command {other}"),
    };
    if command == CMD_UDP {
        bail!("legacy VMess UDP (command 2) is not supported by this build");
    }
    if padding_len > 0 {
        let mut pad = vec![0u8; padding_len];
        reader.read_into(&mut pad).await?;
        plain.extend_from_slice(&pad);
    }
    let mut checksum = [0u8; 4];
    reader.read_into(&mut checksum).await?;
    if fnv1a(&plain).to_be_bytes() != checksum {
        bail!("legacy VMess request header FNV1a checksum mismatch");
    }

    let response_key = md5(&body_key);
    let response_iv = md5(&body_iv);
    let masking = options & OPT_CHUNK_MASKING != 0;
    let padding = options & OPT_GLOBAL_PADDING != 0;
    if padding && !masking {
        bail!("legacy VMess global padding requires chunk masking");
    }
    let chunk_stream = options & OPT_CHUNK_STREAM != 0;

    let legacy = LegacyStream {
        inner: std::mem::replace(stream, Box::new(tokio::io::empty())),
        read_cfb: Cfb128::new(&body_key, &body_iv, true),
        write_cfb: Cfb128::new(&response_key, &response_iv, false),
        read_mask: mask_reader(&body_iv),
        write_mask: mask_reader(&response_iv),
        read_masking: masking && chunk_stream,
        write_masking: masking && chunk_stream,
        read_padding: padding && chunk_stream,
        write_padding: padding && chunk_stream,
        chunk_stream,
        response_header: [response_marker, 0, 0, 0],
        header_written: false,
        raw: Vec::new(),
        raw_pos: 0,
        plain: Vec::new(),
        plain_pos: 0,
        eof: false,
        pending: Vec::new(),
        pending_pos: 0,
        pending_chunk: None,
    };
    Ok(Some(Accepted {
        target,
        stream: Box::new(legacy),
        session: InboundSession::Plain,
        early_data: Vec::new(),
        email: (!user.email.is_empty()).then_some(user.email.clone()),
    }))
}

/// Legacy VMess body stream (AES-128-CFB + FNV1a chunk stream).
struct LegacyStream {
    inner: BoxStream,
    read_cfb: Cfb128,
    write_cfb: Cfb128,
    read_mask: Shake128Reader,
    write_mask: Shake128Reader,
    read_masking: bool,
    write_masking: bool,
    read_padding: bool,
    write_padding: bool,
    chunk_stream: bool,
    response_header: [u8; 4],
    header_written: bool,
    raw: Vec<u8>,
    raw_pos: usize,
    plain: Vec<u8>,
    plain_pos: usize,
    eof: bool,
    pending: Vec<u8>,
    pending_pos: usize,
    /// A chunk size/padding pair whose size field was already consumed from
    /// the SHAKE128 mask stream but whose body has not fully arrived yet.
    pending_chunk: Option<(usize, usize)>,
}

impl LegacyStream {
    fn compact(&mut self) {
        if self.raw_pos > 0 {
            if self.raw_pos == self.raw.len() {
                self.raw.clear();
                self.raw_pos = 0;
            } else if self.raw_pos > 65536 {
                self.raw.drain(..self.raw_pos);
                self.raw_pos = 0;
            }
        }
        if self.plain_pos > 0 {
            if self.plain_pos == self.plain.len() {
                self.plain.clear();
                self.plain_pos = 0;
            } else if self.plain_pos > 8192 {
                self.plain.drain(..self.plain_pos);
                self.plain_pos = 0;
            }
        }
    }

    /// Parses as many complete chunks as possible from `raw`.
    fn decode(&mut self) -> Result<bool> {
        let mut progressed = false;
        loop {
            if !self.chunk_stream {
                let available = self.raw.len() - self.raw_pos;
                if available > 0 {
                    self.plain.extend_from_slice(&self.raw[self.raw_pos..]);
                    self.raw_pos = self.raw.len();
                    progressed = true;
                }
                self.compact();
                return Ok(progressed);
            }
            if self.raw.len() - self.raw_pos < 2 {
                return Ok(progressed);
            }
            let (total, padding) = match self.pending_chunk.take() {
                Some(pending) => pending,
                None => {
                    // Xray consumes the padding length from the SHAKE128 mask
                    // stream before decoding the masked size field.
                    let padding = if self.read_padding {
                        next_padding(&mut self.read_mask)
                    } else {
                        0
                    };
                    let mut field =
                        u16::from_be_bytes([self.raw[self.raw_pos], self.raw[self.raw_pos + 1]]);
                    if self.read_masking {
                        field ^= next_mask(&mut self.read_mask);
                    }
                    let total = field as usize;
                    if total == 0 {
                        self.eof = true;
                        return Ok(progressed);
                    }
                    (total, padding)
                }
            };
            if self.raw.len() - self.raw_pos - 2 < total {
                // The size (and padding) were already consumed from the mask
                // stream, so remember them until the body arrives.
                self.pending_chunk = Some((total, padding));
                return Ok(progressed);
            }
            let body_start = self.raw_pos + 2;
            let body_end = body_start + total;
            if total < 4 + padding {
                bail!("legacy VMess chunk shorter than its FNV1a tag");
            }
            let tag = u32::from_be_bytes(self.raw[body_start..body_start + 4].try_into().unwrap());
            let payload_end = body_end - padding;
            if tag != fnv1a(&self.raw[body_start + 4..payload_end]) {
                bail!("legacy VMess chunk FNV1a mismatch");
            }
            self.plain
                .extend_from_slice(&self.raw[body_start + 4..payload_end]);
            self.raw_pos = body_end;
            progressed = true;
            self.compact();
        }
    }

    fn poll_flush_pending(&mut self, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        while self.pending_pos < self.pending.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.pending_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "legacy VMess write returned zero",
                    )))
                }
                Poll::Ready(Ok(n)) => self.pending_pos += n,
            }
        }
        self.pending.clear();
        self.pending_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for LegacyStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.plain_pos < this.plain.len() {
                let n = std::cmp::min(buf.remaining(), this.plain.len() - this.plain_pos);
                buf.put_slice(&this.plain[this.plain_pos..this.plain_pos + n]);
                this.plain_pos += n;
                this.compact();
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            match this.decode() {
                Ok(true) => continue,
                Ok(false) => {}
                Err(e) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        e.to_string(),
                    )))
                }
            }
            // Read more ciphertext from the inner stream.
            let mut temp = [0u8; 16384];
            let mut rb = ReadBuf::new(&mut temp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    let mut chunk = temp[..n].to_vec();
                    this.read_cfb.apply(&mut chunk);
                    this.raw.extend_from_slice(&chunk);
                }
            }
        }
    }
}

impl AsyncWrite for LegacyStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if this.pending_pos < this.pending.len() {
            match this.poll_flush_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = std::cmp::min(buf.len(), 8192 - 4 - 2 - 64);
        let mut out = Vec::with_capacity(4 + take + 64);
        if !this.header_written {
            this.header_written = true;
            out.extend_from_slice(&this.response_header);
        }
        if this.chunk_stream {
            let padding = if this.write_padding {
                next_padding(&mut this.write_mask)
            } else {
                0
            };
            let total = 4 + take + padding;
            let mut field = total as u16;
            if this.write_masking {
                field ^= next_mask(&mut this.write_mask);
            }
            out.extend_from_slice(&field.to_be_bytes());
            out.extend_from_slice(&fnv1a(&buf[..take]).to_be_bytes());
            out.extend_from_slice(&buf[..take]);
            if padding > 0 {
                let start = out.len();
                out.resize(start + padding, 0);
                rand::rngs::OsRng.fill_bytes(&mut out[start..]);
            }
        } else {
            out.extend_from_slice(&buf[..take]);
        }
        this.write_cfb.apply(&mut out);
        this.pending = out;
        this.pending_pos = 0;
        let _ = this.poll_flush_pending(cx);
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_pending(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const ID: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];

    fn build_chunk_stream(
        payload: &[u8],
        iv: &[u8; 16],
        masking: bool,
        padding_enabled: bool,
    ) -> Vec<u8> {
        let mut mask = mask_reader(iv);
        let mut out = Vec::new();
        let padding = if padding_enabled {
            next_padding(&mut mask)
        } else {
            0
        };
        let total = 4 + payload.len() + padding;
        let mut field = total as u16;
        if masking {
            field ^= next_mask(&mut mask);
        }
        out.extend_from_slice(&field.to_be_bytes());
        out.extend_from_slice(&fnv1a(payload).to_be_bytes());
        out.extend_from_slice(payload);
        out.resize(out.len() + padding, 0x5a);
        out
    }

    #[tokio::test]
    async fn accepts_legacy_request_and_decodes_body() {
        let timestamp = 1_700_000_000u64;
        let id = ID;
        let user = LegacyUser::new(id, "legacy@example.com");
        let auth = hmac_md5(&id, &timestamp.to_be_bytes());
        let header_iv = timestamp_iv(timestamp);
        let body_iv = [0x11u8; 16];
        let body_key = [0x22u8; 16];
        let options = OPT_CHUNK_STREAM | OPT_CHUNK_MASKING | OPT_GLOBAL_PADDING;
        let padding_len = 3usize;
        let mut header = Vec::new();
        header.push(1u8); // version
        header.extend_from_slice(&body_iv);
        header.extend_from_slice(&body_key);
        header.push(0x42); // response marker
        header.push(options);
        header.push(((padding_len as u8) << 4) | SEC_LEGACY);
        header.push(0); // reserved
        header.push(CMD_TCP);
        header.extend_from_slice(&80u16.to_be_bytes());
        header.push(1); // IPv4
        header.extend_from_slice(&[1, 2, 3, 4]);
        header.extend_from_slice(&[0xaa, 0xbb, 0xcc]);
        let checksum = fnv1a(&header).to_be_bytes();
        header.extend_from_slice(&checksum);

        let mut encrypted_header = header.clone();
        Cfb128::new(&user.cmd_key, &header_iv, false).apply(&mut encrypted_header);

        let payload = b"legacy-hello";
        let mut chunk_stream = build_chunk_stream(payload, &body_iv, true, true);
        Cfb128::new(&body_key, &body_iv, false).apply(&mut chunk_stream);

        let (mut client, server) = tokio::io::duplex(4096);
        let mut server_stream: BoxStream = Box::new(server);
        client.write_all(&encrypted_header).await.unwrap();
        client.write_all(&chunk_stream).await.unwrap();

        let accepted = accept_legacy(
            &mut server_stream,
            &[LegacyUser::new(id, "legacy@example.com")],
            &auth,
            timestamp + 5,
        )
        .await
        .unwrap()
        .expect("legacy user must match");
        assert_eq!(
            accepted.target,
            Target::new(Address::Ip("1.2.3.4".parse().unwrap()), 80)
        );
        assert_eq!(accepted.email.as_deref(), Some("legacy@example.com"));
        let mut accepted_stream = accepted.stream;
        let mut received = vec![0u8; payload.len()];
        accepted_stream.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, payload);

        // Server response: CFB with MD5(body key/iv), 4-byte header then FNV chunk.
        let response_payload = b"legacy-world";
        accepted_stream.write_all(response_payload).await.unwrap();
        accepted_stream.flush().await.unwrap();

        let response_key = md5(&body_key);
        let response_iv = md5(&body_iv);
        let mut raw = vec![0u8; 4 + 2 + 4 + response_payload.len() + 64];
        let n = client.read(&mut raw).await.unwrap();
        raw.truncate(n);
        let mut plain = raw.clone();
        Cfb128::new(&response_key, &response_iv, true).apply(&mut plain);
        assert_eq!(&plain[..4], &[0x42, 0, 0, 0]);
        let mut mask = mask_reader(&response_iv);
        let padding = next_padding(&mut mask);
        let mut field = u16::from_be_bytes([plain[4], plain[5]]);
        field ^= next_mask(&mut mask);
        let total = field as usize;
        assert_eq!(total, 4 + response_payload.len() + padding);
        let tag = u32::from_be_bytes(plain[6..10].try_into().unwrap());
        assert_eq!(tag, fnv1a(response_payload));
        assert_eq!(&plain[10..10 + response_payload.len()], response_payload);
    }

    #[tokio::test]
    async fn rejects_unknown_legacy_user() {
        let timestamp = 1_700_000_000u64;
        let auth = hmac_md5(&[0x55u8; 16], &timestamp.to_be_bytes());
        let (mut client, server) = tokio::io::duplex(64);
        let mut server_stream: BoxStream = Box::new(server);
        client.write_all(&auth).await.unwrap();
        let result = accept_legacy(
            &mut server_stream,
            &[LegacyUser::new(ID, "")],
            &auth,
            timestamp,
        )
        .await
        .unwrap();
        assert!(result.is_none());
    }
}
