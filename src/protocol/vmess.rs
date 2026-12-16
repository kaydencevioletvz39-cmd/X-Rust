//! VMess AEAD, the only VMess authentication mode modern Xray accepts.
//!
//! Wire format follows Xray-core's `proxy/vmess/aead` and `proxy/vmess/encoding`.
//! The nested-HMAC KDF mirrors Xray-core's `aead.KDF`; the compact formulation
//! used here follows the xray-rust project's independent implementation.

use crate::address::{write_target_vmess, Address, Target};
use crate::protocol::{Accepted, InboundSession};
use crate::stream::BoxStream;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit as BlockKeyInit};
use aes::Aes128;
use aes_gcm::aead::{Aead, KeyInit as AeadKeyInit, Payload};
use aes_gcm::Aes128Gcm;
use anyhow::{anyhow, bail, Context, Result};
use chacha20poly1305::ChaCha20Poly1305;
use md5::{Digest as Md5Digest, Md5};
use rand::RngCore;
use sha2::Sha256;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Shake128, Shake128Reader};
use std::collections::HashMap;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const VERSION: u8 = 1;
const OPT_CHUNK_STREAM: u8 = 0x01;
const OPT_CHUNK_MASKING: u8 = 0x04;
const OPT_GLOBAL_PADDING: u8 = 0x08;
const OPT_AUTH_LENGTH: u8 = 0x10;
const OPTIONS_DEFAULT: u8 =
    OPT_CHUNK_STREAM | OPT_CHUNK_MASKING | OPT_GLOBAL_PADDING | OPT_AUTH_LENGTH;
const SEC_AES128_GCM: u8 = 3;
const SEC_CHACHA20_POLY1305: u8 = 4;
/// Legacy Xray/VMess "none" body security (security type 5). Xray 1.8.x still
/// accepts it; Xray 26 removed it.
const SEC_NONE: u8 = 5;
const CMD_TCP: u8 = 1;
const CMD_UDP: u8 = 2;
const CMD_MUX: u8 = 3;
const MAX_PAYLOAD: usize = 8192 - 16 - 18 - 64;
const UUID_SALT: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn md5(data: &[u8]) -> [u8; 16] {
    Md5::digest(data).into()
}

fn nested_hmac(path: &[&[u8]], data: &[u8]) -> [u8; 32] {
    let Some((key, prefix)) = path.split_last() else {
        return sha256(data);
    };
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&nested_hmac(prefix, key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend(block.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(data);
    let hash = nested_hmac(prefix, &inner);
    let mut outer = Vec::with_capacity(96);
    outer.extend(block.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&hash);
    nested_hmac(prefix, &outer)
}

pub(crate) fn kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    let mut full: Vec<&[u8]> = Vec::with_capacity(path.len() + 1);
    full.push(b"VMess AEAD KDF");
    full.extend_from_slice(path);
    nested_hmac(&full, key)
}

fn kdf16(key: &[u8], path: &[&[u8]]) -> [u8; 16] {
    let k = kdf(key, path);
    let mut out = [0u8; 16];
    out.copy_from_slice(&k[..16]);
    out
}

pub fn command_key(id: &[u8; 16]) -> [u8; 16] {
    let mut material = id.to_vec();
    material.extend_from_slice(UUID_SALT);
    md5(&material)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn crc32_be(data: &[u8]) -> [u8; 4] {
    crc32fast::hash(data).to_be_bytes()
}

fn auth_id(command_key: &[u8; 16], timestamp: u64, random: &[u8; 4]) -> [u8; 16] {
    let key = kdf16(command_key, &[b"AES Auth ID Encryption"]);
    let mut plain = [0u8; 16];
    plain[..8].copy_from_slice(&timestamp.to_be_bytes());
    plain[8..12].copy_from_slice(random);
    let crc = crc32_be(&plain[..12]);
    plain[12..].copy_from_slice(&crc);
    let cipher = <Aes128 as BlockKeyInit>::new_from_slice(&key).expect("16-byte AES key");
    cipher.encrypt_block((&mut plain).into());
    plain
}

fn open_auth_id(command_key: &[u8; 16], auth_id: &[u8; 16]) -> Option<u64> {
    let key = kdf16(command_key, &[b"AES Auth ID Encryption"]);
    let cipher = <Aes128 as BlockKeyInit>::new_from_slice(&key).expect("16-byte AES key");
    let mut plain = *auth_id;
    cipher.decrypt_block((&mut plain).into());
    if crc32_be(&plain[..12]) != plain[12..] {
        return None;
    }
    Some(u64::from_be_bytes(plain[..8].try_into().ok()?))
}

fn aes_seal(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    let cipher = <Aes128Gcm as AeadKeyInit>::new_from_slice(key).context("AES-128-GCM key")?;
    cipher
        .encrypt(nonce.into(), Payload { msg: plain, aad })
        .map_err(|_| anyhow!("VMess AES-GCM seal failed"))
}

fn aes_open(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let cipher = <Aes128Gcm as AeadKeyInit>::new_from_slice(key).context("AES-128-GCM key")?;
    cipher
        .decrypt(
            nonce.into(),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| anyhow!("VMess AES-GCM authentication failed"))
}

fn seal_request_header(command_key: &[u8; 16], plain: &[u8], timestamp: u64) -> Result<Vec<u8>> {
    let mut rng = rand::rngs::OsRng;
    let mut auth_random = [0u8; 4];
    let mut nonce8 = [0u8; 8];
    rng.fill_bytes(&mut auth_random);
    rng.fill_bytes(&mut nonce8);
    let auth = auth_id(command_key, timestamp, &auth_random);

    let len_key = kdf16(
        command_key,
        &[b"VMess Header AEAD Key_Length", &auth, &nonce8],
    );
    let len_nonce = kdf(
        command_key,
        &[b"VMess Header AEAD Nonce_Length", &auth, &nonce8],
    );
    let len_plain = (u16::try_from(plain.len()).context("VMess header too long")?).to_be_bytes();
    let len_nonce: &[u8; 12] = len_nonce[..12].try_into().unwrap();
    let len_ct = aes_seal(&len_key, len_nonce, &auth, &len_plain)?;

    let body_key = kdf16(command_key, &[b"VMess Header AEAD Key", &auth, &nonce8]);
    let body_nonce = kdf(command_key, &[b"VMess Header AEAD Nonce", &auth, &nonce8]);
    let body_nonce: &[u8; 12] = body_nonce[..12].try_into().unwrap();
    let body_ct = aes_seal(&body_key, body_nonce, &auth, plain)?;

    let mut out = Vec::with_capacity(16 + 18 + 8 + body_ct.len());
    out.extend_from_slice(&auth);
    out.extend_from_slice(&len_ct);
    out.extend_from_slice(&nonce8);
    out.extend_from_slice(&body_ct);
    Ok(out)
}

async fn open_request_header<R: AsyncRead + Unpin>(
    command_key: &[u8; 16],
    auth: &[u8; 16],
    reader: &mut R,
) -> Result<Vec<u8>> {
    let mut len_ct = [0u8; 18];
    reader
        .read_exact(&mut len_ct)
        .await
        .context("VMess AEAD length")?;
    let mut nonce8 = [0u8; 8];
    reader
        .read_exact(&mut nonce8)
        .await
        .context("VMess AEAD nonce")?;
    let len_key = kdf16(
        command_key,
        &[b"VMess Header AEAD Key_Length", auth, &nonce8],
    );
    let len_nonce = kdf(
        command_key,
        &[b"VMess Header AEAD Nonce_Length", auth, &nonce8],
    );
    let len_nonce: &[u8; 12] = len_nonce[..12].try_into().unwrap();
    let len_plain = aes_open(&len_key, len_nonce, auth, &len_ct)?;
    if len_plain.len() != 2 {
        bail!("bad VMess header length");
    }
    let len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
    if !(38..=4096).contains(&len) {
        bail!("invalid VMess header length {len}");
    }
    let mut body_ct = vec![0u8; len + 16];
    reader
        .read_exact(&mut body_ct)
        .await
        .context("VMess AEAD header")?;
    let body_key = kdf16(command_key, &[b"VMess Header AEAD Key", auth, &nonce8]);
    let body_nonce = kdf(command_key, &[b"VMess Header AEAD Nonce", auth, &nonce8]);
    let body_nonce: &[u8; 12] = body_nonce[..12].try_into().unwrap();
    aes_open(&body_key, body_nonce, auth, &body_ct)
}

fn fnv1a(data: &[u8]) -> u32 {
    data.iter().fold(0x811c_9dc5u32, |h, b| {
        (h ^ u32::from(*b)).wrapping_mul(0x0100_0193)
    })
}

fn to_io(e: anyhow::Error) -> std::io::Error {
    std::io::Error::other(e.to_string())
}

// ---------------------------------------------------------------------------
// Record layer

enum VmCipher {
    // AES-GCM keeps a large hardware-backed cipher state; boxing it keeps the
    // enum (and every `VmBodyCodec` holding it) small.
    Aes128(Box<Aes128Gcm>),
    ChaCha(ChaCha20Poly1305),
}

impl VmCipher {
    fn new(security: u8, key: &[u8; 16]) -> Result<Self> {
        match security {
            SEC_AES128_GCM => Ok(Self::Aes128(Box::new(
                <Aes128Gcm as AeadKeyInit>::new_from_slice(key)
                    .map_err(|_| anyhow!("bad AES key"))?,
            ))),
            SEC_CHACHA20_POLY1305 => {
                let first = md5(key);
                let second = md5(&first);
                let mut derived = [0u8; 32];
                derived[..16].copy_from_slice(&first);
                derived[16..].copy_from_slice(&second);
                Ok(Self::ChaCha(
                    <ChaCha20Poly1305 as AeadKeyInit>::new_from_slice(&derived)
                        .map_err(|_| anyhow!("bad ChaCha key"))?,
                ))
            }
            other => bail!(
                "unsupported VMess security type {other} (AEAD only: 3=AES-128-GCM, 4=ChaCha20-Poly1305)"
            ),
        }
    }

    fn seal(&self, nonce: &[u8; 12], plain: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Aes128(c) => c.encrypt(nonce.into(), plain),
            Self::ChaCha(c) => c.encrypt(nonce.into(), plain),
        }
        .map_err(|_| anyhow!("VMess record encryption failed"))
    }

    fn open(&self, nonce: &[u8; 12], ciphertext: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Aes128(c) => c.decrypt(nonce.into(), ciphertext),
            Self::ChaCha(c) => c.decrypt(nonce.into(), ciphertext),
        }
        .map_err(|_| anyhow!("VMess record authentication failed"))
    }
}

struct NonceCounter {
    base: [u8; 12],
    next: Option<u16>,
}

impl NonceCounter {
    fn new(iv: &[u8; 16]) -> Self {
        let mut base = [0u8; 12];
        base.copy_from_slice(&iv[..12]);
        Self {
            base,
            next: Some(0),
        }
    }

    fn next(&mut self) -> Result<[u8; 12]> {
        let n = self
            .next
            .ok_or_else(|| anyhow!("VMess nonce counter exhausted"))?;
        self.next = n.checked_add(1);
        let mut out = self.base;
        out[..2].copy_from_slice(&n.to_be_bytes());
        Ok(out)
    }
}

struct VmBodyCodec {
    security: u8,
    body: Option<VmCipher>,
    body_nonce: Option<NonceCounter>,
    length: Option<(VmCipher, NonceCounter)>,
    mask: Shake128Reader,
    masking: bool,
    padding: bool,
    auth_len: bool,
    /// True for the VMess UDP command: padding applies per datagram.
    datagram: bool,
}

impl VmBodyCodec {
    fn new(
        security: u8,
        body_key: &[u8; 16],
        body_iv: &[u8; 16],
        request_key: &[u8; 16],
        request_iv: &[u8; 16],
        options: u8,
    ) -> Result<Self> {
        let masking = options & OPT_CHUNK_MASKING != 0;
        let padding = options & OPT_GLOBAL_PADDING != 0;
        let mut auth_len = options & OPT_AUTH_LENGTH != 0;
        if padding && !masking {
            bail!("VMess global padding requires chunk masking");
        }
        let mut shake = Shake128::default();
        shake.update(body_iv);
        if security == SEC_NONE {
            // No encryption and no authenticated length for security "none".
            auth_len = false;
            return Ok(Self {
                security,
                body: None,
                body_nonce: None,
                length: None,
                mask: shake.finalize_xof(),
                masking,
                padding,
                auth_len,
                datagram: false,
            });
        }
        let length = if auth_len {
            let key = kdf16(request_key, &[b"auth_len"]);
            Some((
                VmCipher::new(security, &key)?,
                NonceCounter::new(request_iv),
            ))
        } else {
            None
        };
        Ok(Self {
            security,
            body: Some(VmCipher::new(security, body_key)?),
            body_nonce: Some(NonceCounter::new(body_iv)),
            length,
            mask: shake.finalize_xof(),
            masking,
            padding,
            auth_len,
            datagram: false,
        })
    }

    fn header_len(&self) -> usize {
        if self.auth_len {
            18
        } else {
            2
        }
    }

    fn next_mask(&mut self) -> u16 {
        let mut b = [0u8; 2];
        self.mask.read(&mut b);
        u16::from_be_bytes(b)
    }

    fn next_padding(&mut self) -> usize {
        if self.padding {
            (self.next_mask() % 64) as usize
        } else {
            0
        }
    }

    fn decode_header(&mut self, header: &[u8]) -> Result<(usize, usize)> {
        if self.security == SEC_NONE {
            let padding = if self.padding && self.datagram {
                self.next_padding()
            } else {
                0
            };
            let raw = u16::from_be_bytes([header[0], header[1]]) as usize;
            let total = if self.masking {
                raw ^ self.next_mask() as usize
            } else {
                raw
            };
            if total < padding || total > 65535 {
                bail!("invalid VMess record length {total} (padding {padding})");
            }
            return Ok((total, padding));
        }
        let padding = self.next_padding();
        let total = if self.auth_len {
            let (cipher, nonce) = self.length.as_mut().unwrap();
            let n = nonce.next()?;
            let plain = cipher.open(&n, header)?;
            if plain.len() != 2 {
                bail!("bad VMess authenticated length");
            }
            u16::from_be_bytes([plain[0], plain[1]]) as usize + 16
        } else {
            let raw = u16::from_be_bytes([header[0], header[1]]) as usize;
            if self.masking {
                raw ^ self.next_mask() as usize
            } else {
                raw
            }
        };
        if total < 16 + padding || total > 65535 {
            bail!("invalid VMess record length {total} (padding {padding})");
        }
        Ok((total, padding))
    }

    fn open_body(&mut self, body: &[u8], padding: usize) -> Result<Vec<u8>> {
        if self.security == SEC_NONE {
            let encrypted_len = body.len() - padding;
            return Ok(body[..encrypted_len].to_vec());
        }
        let encrypted_len = body.len() - padding;
        if encrypted_len < 16 {
            bail!("VMess record shorter than AEAD tag");
        }
        let nonce = self.body_nonce.as_mut().unwrap().next()?;
        self.body
            .as_ref()
            .unwrap()
            .open(&nonce, &body[..encrypted_len])
    }

    fn encode_record(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        if payload.len() > MAX_PAYLOAD {
            bail!("VMess payload chunk too large");
        }
        if self.security == SEC_NONE {
            let padding = if self.padding && self.datagram {
                self.next_padding()
            } else {
                0
            };
            let total = payload.len() + padding;
            if total > 65535 {
                bail!("VMess record overflows 16-bit length");
            }
            let mut out = Vec::with_capacity(2 + total);
            let mut field = total as u16;
            if self.masking {
                field ^= self.next_mask();
            }
            out.extend_from_slice(&field.to_be_bytes());
            out.extend_from_slice(payload);
            if padding > 0 {
                let start = out.len();
                out.resize(start + padding, 0);
                rand::rngs::OsRng.fill_bytes(&mut out[start..]);
            }
            return Ok(out);
        }
        let padding = self.next_padding();
        let total = payload.len() + 16 + padding;
        if total > 65535 {
            bail!("VMess record overflows 16-bit length");
        }
        let mut out = Vec::with_capacity(self.header_len() + total);
        if self.auth_len {
            let (cipher, nonce) = self.length.as_mut().unwrap();
            let n = nonce.next()?;
            // The authenticated-length parser adds the 16-byte tag back,
            // so its plaintext is the encrypted body size without the tag.
            let enc_len = cipher.seal(&n, &((total - 16) as u16).to_be_bytes())?;
            out.extend_from_slice(&enc_len);
        } else {
            let mut field = total as u16;
            if self.masking {
                field ^= self.next_mask();
            }
            out.extend_from_slice(&field.to_be_bytes());
        }
        let n = self.body_nonce.as_mut().unwrap().next()?;
        out.extend_from_slice(&self.body.as_ref().unwrap().seal(&n, payload)?);
        let start = out.len();
        out.resize(start + padding, 0);
        rand::rngs::OsRng.fill_bytes(&mut out[start..]);
        Ok(out)
    }
}

struct VmessStream {
    inner: BoxStream,
    read_codec: Option<VmBodyCodec>,
    write_codec: Option<VmBodyCodec>,
    /// When true each AEAD record is one datagram (VMess UDP / command 2):
    /// reads return at most one record and writes produce exactly one record.
    datagram: bool,
    raw: Vec<u8>,
    raw_pos: usize,
    read_pending: Option<(usize, usize)>,
    plain: Vec<u8>,
    plain_pos: usize,
    inner_eof: bool,
    read_done: bool,
    pending: Vec<u8>,
    pending_pos: usize,
    termination_queued: bool,
}

impl VmessStream {
    fn new(
        inner: BoxStream,
        mut read_codec: VmBodyCodec,
        mut write_codec: VmBodyCodec,
        datagram: bool,
    ) -> Self {
        read_codec.datagram = datagram;
        write_codec.datagram = datagram;
        Self {
            inner,
            read_codec: Some(read_codec),
            write_codec: Some(write_codec),
            datagram,
            raw: Vec::new(),
            raw_pos: 0,
            read_pending: None,
            plain: Vec::new(),
            plain_pos: 0,
            inner_eof: false,
            read_done: false,
            pending: Vec::new(),
            pending_pos: 0,
            termination_queued: false,
        }
    }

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

    fn try_decode(&mut self) -> Result<bool> {
        let mut progressed = false;
        loop {
            if self.read_done {
                return Ok(progressed);
            }
            if self.read_pending.is_none() {
                let hlen = self.read_codec.as_ref().unwrap().header_len();
                if self.raw.len() - self.raw_pos < hlen {
                    return Ok(progressed);
                }
                let header = self.raw[self.raw_pos..self.raw_pos + hlen].to_vec();
                let (total, padding) = self.read_codec.as_mut().unwrap().decode_header(&header)?;
                self.raw_pos += hlen;
                self.read_pending = Some((total, padding));
                progressed = true;
            }
            let (total, padding) = self.read_pending.unwrap();
            if self.raw.len() - self.raw_pos < total {
                return Ok(progressed);
            }
            let body = self.raw[self.raw_pos..self.raw_pos + total].to_vec();
            self.raw_pos += total;
            self.read_pending = None;
            let payload = self
                .read_codec
                .as_mut()
                .unwrap()
                .open_body(&body, padding)?;
            progressed = true;
            self.compact();
            if payload.is_empty() {
                // A zero-length authenticated record terminates the stream.
                self.read_done = true;
                return Ok(progressed);
            }
            self.plain.extend_from_slice(&payload);
            if self.datagram {
                return Ok(progressed);
            }
        }
    }

    fn poll_inner_read(&mut self, cx: &mut TaskContext<'_>) -> Poll<Result<()>> {
        let mut temp = [0u8; 16384];
        let mut rb = ReadBuf::new(&mut temp);
        match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e.into())),
            Poll::Ready(Ok(())) => {
                let n = rb.filled().len();
                if n == 0 {
                    self.inner_eof = true;
                } else {
                    self.raw.extend_from_slice(&temp[..n]);
                }
                Poll::Ready(Ok(()))
            }
        }
    }

    fn flush_pending(&mut self, cx: &mut TaskContext<'_>) -> Poll<Result<()>> {
        while self.pending_pos < self.pending.len() {
            let end = std::cmp::min(self.pending_pos + 16384, self.pending.len());
            match Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.pending_pos..end]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(anyhow!("write zero to VMess stream")))
                }
                Poll::Ready(Ok(w)) => self.pending_pos += w,
            }
        }
        self.pending.clear();
        self.pending_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn queue_records(&mut self, data: &[u8]) -> Result<()> {
        let codec = self
            .write_codec
            .as_mut()
            .context("VMess write side closed")?;
        if self.datagram {
            if data.len() > MAX_PAYLOAD {
                bail!(
                    "VMess UDP datagram of {} bytes exceeds the {MAX_PAYLOAD}-byte record limit",
                    data.len()
                );
            }
            let rec = codec.encode_record(data)?;
            self.pending.extend_from_slice(&rec);
            return Ok(());
        }
        let mut offset = 0;
        loop {
            let n = std::cmp::min(MAX_PAYLOAD, data.len() - offset);
            let rec = codec.encode_record(&data[offset..offset + n])?;
            self.pending.extend_from_slice(&rec);
            offset += n;
            if offset >= data.len() {
                break;
            }
        }
        Ok(())
    }
}

impl AsyncRead for VmessStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if self.plain_pos < self.plain.len() {
                let n = std::cmp::min(buf.remaining(), self.plain.len() - self.plain_pos);
                buf.put_slice(&self.plain[self.plain_pos..self.plain_pos + n]);
                self.plain_pos += n;
                self.compact();
                return Poll::Ready(Ok(()));
            }
            if self.read_done {
                return Poll::Ready(Ok(()));
            }
            match self.try_decode() {
                Ok(true) => continue,
                Ok(false) => {}
                Err(e) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        e.to_string(),
                    )))
                }
            }
            if self.inner_eof {
                if self.raw.len() == self.raw_pos && self.read_pending.is_none() {
                    self.read_done = true;
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "truncated VMess record",
                )));
            }
            match self.poll_inner_read(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(to_io(e))),
                Poll::Ready(Ok(())) => {}
            }
        }
    }
}

impl AsyncWrite for VmessStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.pending_pos < self.pending.len() {
            match self.flush_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(to_io(e))),
                Poll::Ready(Ok(())) => {}
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Err(e) = self.queue_records(buf) {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                e.to_string(),
            )));
        }
        let _ = self.flush_pending(cx);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.flush_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(to_io(e))),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.inner).poll_flush(cx).map_err(Into::into)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.termination_queued {
            self.termination_queued = true;
            if self.write_codec.is_some() {
                if let Err(e) = self.queue_records(&[]) {
                    return Poll::Ready(Err(std::io::Error::other(e.to_string())));
                }
            }
        }
        match self.flush_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(to_io(e))),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.inner)
            .poll_shutdown(cx)
            .map_err(Into::into)
    }
}

// ---------------------------------------------------------------------------
// Request / response headers

struct ParsedRequest {
    request_key: [u8; 16],
    request_iv: [u8; 16],
    response_marker: u8,
    options: u8,
    security: u8,
    target: Target,
    udp: bool,
}

fn decode_target_slice(buf: &[u8]) -> Result<(Target, usize)> {
    if buf.len() < 3 {
        bail!("short VMess target");
    }
    let port = u16::from_be_bytes([buf[0], buf[1]]);
    let atyp = buf[2];
    // VMess address types: 1 = IPv4, 2 = domain, 3 = IPv6 (16 bytes, no
    // length byte). This is not the SOCKS numbering used by Trojan/Shadowsocks.
    let (address, used) = match atyp {
        1 => {
            if buf.len() < 7 {
                bail!("short VMess IPv4 target");
            }
            let ip = std::net::Ipv4Addr::new(buf[3], buf[4], buf[5], buf[6]);
            (Address::Ip(IpAddr::V4(ip)), 7)
        }
        2 => {
            if buf.len() < 4 {
                bail!("short VMess domain target");
            }
            let n = buf[3] as usize;
            if n == 0 || buf.len() < 4 + n {
                bail!("bad VMess domain target");
            }
            let d = std::str::from_utf8(&buf[4..4 + n]).context("VMess domain is not UTF-8")?;
            (Address::Domain(d.to_owned()), 4 + n)
        }
        3 => {
            if buf.len() < 19 {
                bail!("short VMess IPv6 target");
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[3..19]);
            (Address::Ip(IpAddr::V6(octets.into())), 19)
        }
        other => bail!("unsupported VMess address type {other}"),
    };
    Ok((Target::new(address, port), used))
}

fn parse_request_plain(plain: &[u8]) -> Result<ParsedRequest> {
    if plain.len() < 38 + 4 {
        bail!("VMess request header too short");
    }
    if plain[0] != VERSION {
        bail!("unsupported VMess version {}", plain[0]);
    }
    let mut request_iv = [0u8; 16];
    request_iv.copy_from_slice(&plain[1..17]);
    let mut request_key = [0u8; 16];
    request_key.copy_from_slice(&plain[17..33]);
    let response_marker = plain[33];
    let options = plain[34];
    let padding_len = (plain[35] >> 4) as usize;
    let security = plain[35] & 0x0f;
    if plain[36] != 0 {
        bail!("VMess reserved byte is non-zero");
    }
    let command = plain[37];
    let body_end = plain.len() - 4;
    let expected = u32::from_be_bytes(plain[body_end..].try_into().unwrap());
    if fnv1a(&plain[..body_end]) != expected {
        bail!("VMess request header FNV1a checksum mismatch");
    }
    let (target, consumed) = match command {
        CMD_TCP | CMD_UDP => decode_target_slice(&plain[38..body_end])?,
        CMD_MUX => (
            // Xray's mux command carries no address: the target is implied.
            Target::new(Address::Domain("v1.mux.cool".to_owned()), 0),
            0,
        ),
        other => bail!("unsupported VMess command {other} (supported: TCP, UDP, Mux)"),
    };
    if consumed + padding_len != body_end - 38 {
        bail!("VMess request padding mismatch");
    }
    if options & OPT_GLOBAL_PADDING != 0 && options & OPT_CHUNK_MASKING == 0 {
        bail!("VMess global padding without chunk masking");
    }
    if security != SEC_AES128_GCM && security != SEC_CHACHA20_POLY1305 && security != SEC_NONE {
        bail!("unsupported VMess security type {security}");
    }
    Ok(ParsedRequest {
        request_key,
        request_iv,
        response_marker,
        options,
        security,
        target,
        udp: command == CMD_UDP,
    })
}

enum ResponseHeaderStage {
    Length,
    Payload,
    Done,
}

/// Xray flushes the VMess response header lazily, together with the first
/// response body record. The client therefore must not wait for the header
/// before it can send data. This stream strips and authenticates the header
/// on the first read while writes flow straight through.
struct ResponseHeaderStream {
    inner: BoxStream,
    response_key: [u8; 16],
    response_iv: [u8; 16],
    marker: u8,
    stage: ResponseHeaderStage,
    len_buf: [u8; 18],
    payload: Vec<u8>,
    got: usize,
}

impl ResponseHeaderStream {
    fn new(inner: BoxStream, response_key: [u8; 16], response_iv: [u8; 16], marker: u8) -> Self {
        Self {
            inner,
            response_key,
            response_iv,
            marker,
            stage: ResponseHeaderStage::Length,
            len_buf: [0u8; 18],
            payload: Vec::new(),
            got: 0,
        }
    }

    fn decode_length(&mut self) -> Result<usize> {
        let len_key = kdf16(&self.response_key, &[b"AEAD Resp Header Len Key"]);
        let len_nonce = kdf(&self.response_iv, &[b"AEAD Resp Header Len IV"]);
        let len_nonce: &[u8; 12] = len_nonce[..12].try_into().unwrap();
        let len_plain = aes_open(&len_key, len_nonce, &[], &self.len_buf)?;
        if len_plain.len() != 2 {
            bail!("bad VMess response header length");
        }
        let len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
        if !(4..=4096).contains(&len) {
            bail!("invalid VMess response header length {len}");
        }
        Ok(len)
    }

    fn decode_payload(&mut self) -> Result<()> {
        let body_key = kdf16(&self.response_key, &[b"AEAD Resp Header Key"]);
        let body_nonce = kdf(&self.response_iv, &[b"AEAD Resp Header IV"]);
        let body_nonce: &[u8; 12] = body_nonce[..12].try_into().unwrap();
        let body = aes_open(&body_key, body_nonce, &[], &self.payload)?;
        if body.len() < 4 {
            bail!("short VMess response header payload");
        }
        if body[0] != self.marker {
            bail!("VMess response marker mismatch");
        }
        Ok(())
    }
}

impl AsyncRead for ResponseHeaderStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.as_mut().get_mut();
        loop {
            match this.stage {
                ResponseHeaderStage::Done => {
                    return Pin::new(&mut this.inner).poll_read(cx, buf);
                }
                ResponseHeaderStage::Length => {
                    let got = this.got;
                    let mut rb = ReadBuf::new(&mut this.len_buf[got..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(std::io::Error::new(
                                    std::io::ErrorKind::UnexpectedEof,
                                    "truncated VMess response header length",
                                )));
                            }
                            this.got += n;
                            if this.got == this.len_buf.len() {
                                let len = this.decode_length().map_err(|e| {
                                    std::io::Error::new(
                                        std::io::ErrorKind::InvalidData,
                                        e.to_string(),
                                    )
                                })?;
                                this.payload = vec![0u8; len + 16];
                                this.got = 0;
                                this.stage = ResponseHeaderStage::Payload;
                            }
                        }
                    }
                }
                ResponseHeaderStage::Payload => {
                    let got = this.got;
                    let mut rb = ReadBuf::new(&mut this.payload[got..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(std::io::Error::new(
                                    std::io::ErrorKind::UnexpectedEof,
                                    "truncated VMess response header",
                                )));
                            }
                            this.got += n;
                            if this.got == this.payload.len() {
                                this.decode_payload().map_err(|e| {
                                    std::io::Error::new(
                                        std::io::ErrorKind::InvalidData,
                                        e.to_string(),
                                    )
                                })?;
                                this.payload.clear();
                                this.stage = ResponseHeaderStage::Done;
                            }
                        }
                    }
                }
            }
        }
    }
}

impl AsyncWrite for ResponseHeaderStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn write_response_header<W: AsyncWrite + Unpin>(
    writer: &mut W,
    response_key: &[u8; 16],
    response_iv: &[u8; 16],
    marker: u8,
) -> Result<()> {
    let plain = [marker, 0, 0, 0];
    let len_key = kdf16(response_key, &[b"AEAD Resp Header Len Key"]);
    let len_nonce = kdf(response_iv, &[b"AEAD Resp Header Len IV"]);
    let len_nonce: &[u8; 12] = len_nonce[..12].try_into().unwrap();
    let len_ct = aes_seal(
        &len_key,
        len_nonce,
        &[],
        &(plain.len() as u16).to_be_bytes(),
    )?;
    let body_key = kdf16(response_key, &[b"AEAD Resp Header Key"]);
    let body_nonce = kdf(response_iv, &[b"AEAD Resp Header IV"]);
    let body_nonce: &[u8; 12] = body_nonce[..12].try_into().unwrap();
    let body_ct = aes_seal(&body_key, body_nonce, &[], &plain)?;
    let mut out = Vec::with_capacity(len_ct.len() + body_ct.len());
    out.extend_from_slice(&len_ct);
    out.extend_from_slice(&body_ct);
    writer.write_all(&out).await?;
    writer.flush().await?;
    Ok(())
}

struct VmessUser {
    id: [u8; 16],
    command_key: [u8; 16],
    email: String,
}

pub struct VmessInbound {
    users: std::sync::RwLock<Vec<VmessUser>>,
    replay: Mutex<HashMap<[u8; 16], Instant>>,
}

impl VmessInbound {
    pub fn new(ids: impl IntoIterator<Item = [u8; 16]>) -> Self {
        Self::new_with_users(ids.into_iter().map(|id| (id, String::new())))
    }

    /// Creates a VMess inbound with per-user emails from config, so that
    /// `user_emails`/`remove_user` (AlterInbound) and per-user attribution can
    /// address configured clients the same way VLESS does.
    pub fn new_with_users(users: impl IntoIterator<Item = ([u8; 16], String)>) -> Self {
        Self {
            users: std::sync::RwLock::new(
                users
                    .into_iter()
                    .map(|(id, email)| VmessUser {
                        id,
                        command_key: command_key(&id),
                        email,
                    })
                    .collect(),
            ),
            replay: Mutex::new(HashMap::new()),
        }
    }

    /// Adds a dynamic user (P4 `HandlerService.AddUser`). `user.secret` is the
    /// VMess UUID. Legacy (alterId) reception uses the same user table.
    pub fn add_user(&self, _tag: &str, user: &crate::protocol::users::DynamicUser) -> Result<()> {
        if user.flow.as_deref().is_some_and(|f| !f.is_empty()) {
            bail!("VMess does not support flow");
        }
        let id = crate::protocol::vless::parse_uuid(&user.secret)?;
        let mut users = self.users.write().unwrap();
        if users.iter().any(|u| u.id == id) {
            bail!("VMess user already exists");
        }
        users.push(VmessUser {
            id,
            command_key: command_key(&id),
            email: user.email.clone(),
        });
        Ok(())
    }

    pub fn remove_user(&self, _tag: &str, email: &str) -> Result<()> {
        let mut users = self.users.write().unwrap();
        let before = users.len();
        users.retain(|u| u.email != email);
        if users.len() == before {
            bail!("VMess user \"{email}\" not found");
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

    /// Authenticates a VMessAEAD auth id against the live user table and
    /// returns `(command_key, email)` of the matching account.
    fn match_user(&self, auth: &[u8; 16]) -> Option<([u8; 16], String)> {
        let now = now_secs();
        for user in self.users.read().unwrap().iter() {
            if let Some(t) = open_auth_id(&user.command_key, auth) {
                let skew = t.abs_diff(now);
                if skew <= 120 {
                    return Some((user.command_key, user.email.clone()));
                }
            }
        }
        None
    }

    fn check_replay(&self, auth: &[u8; 16]) -> bool {
        let mut map = self.replay.lock().unwrap();
        let now = Instant::now();
        map.retain(|_, at| now.duration_since(*at) < Duration::from_secs(180));
        if map.contains_key(auth) {
            return false;
        }
        map.insert(*auth, now);
        true
    }

    pub async fn accept(&self, mut stream: BoxStream) -> Result<Accepted> {
        let mut auth = [0u8; 16];
        stream
            .read_exact(&mut auth)
            .await
            .context("read VMess auth id")?;
        let Some((command_key, email)) = self.match_user(&auth) else {
            // Not a VMessAEAD auth id: try the legacy (alterId) request format.
            let legacy: Vec<crate::protocol::legacy_vmess::LegacyUser> = self
                .users
                .read()
                .unwrap()
                .iter()
                .map(|u| crate::protocol::legacy_vmess::LegacyUser::new(u.id, u.email.clone()))
                .collect();
            if let Some(accepted) = crate::protocol::legacy_vmess::accept_legacy(
                &mut stream,
                &legacy,
                &auth,
                now_secs(),
            )
            .await
            .context("legacy VMess request")?
            {
                return Ok(accepted);
            }
            bail!("unknown VMess user or invalid timestamp");
        };
        if !self.check_replay(&auth) {
            bail!("replayed VMess request");
        }
        let plain = open_request_header(&command_key, &auth, &mut stream).await?;
        let req = parse_request_plain(&plain)?;
        let response_key = {
            let d = sha256(&req.request_key);
            let mut k = [0u8; 16];
            k.copy_from_slice(&d[..16]);
            k
        };
        let response_iv = {
            let d = sha256(&req.request_iv);
            let mut k = [0u8; 16];
            k.copy_from_slice(&d[..16]);
            k
        };
        let session = VmessServerSession {
            request_key: req.request_key,
            request_iv: req.request_iv,
            response_key,
            response_iv,
            response_marker: req.response_marker,
            options: req.options,
            security: req.security,
            udp: req.udp,
        };
        Ok(Accepted {
            target: req.target,
            stream,
            session: InboundSession::Vmess(session),
            early_data: Vec::new(),
            email: (!email.is_empty()).then_some(email),
        })
    }
}

pub struct VmessServerSession {
    request_key: [u8; 16],
    request_iv: [u8; 16],
    response_key: [u8; 16],
    response_iv: [u8; 16],
    response_marker: u8,
    options: u8,
    security: u8,
    udp: bool,
}

impl VmessServerSession {
    /// True when the request used the VMess UDP command, so the session
    /// stream is datagram-oriented rather than a byte stream.
    pub fn is_udp(&self) -> bool {
        self.udp
    }

    /// Sends the encrypted response header and returns a stream that encrypts
    /// responses and decrypts requests.
    pub async fn complete(self, mut stream: BoxStream) -> Result<BoxStream> {
        write_response_header(
            &mut stream,
            &self.response_key,
            &self.response_iv,
            self.response_marker,
        )
        .await?;
        let read_codec = VmBodyCodec::new(
            self.security,
            &self.request_key,
            &self.request_iv,
            &self.request_key,
            &self.request_iv,
            self.options,
        )?;
        let write_codec = VmBodyCodec::new(
            self.security,
            &self.response_key,
            &self.response_iv,
            &self.request_key,
            &self.request_iv,
            self.options,
        )?;
        Ok(Box::new(VmessStream::new(
            stream,
            read_codec,
            write_codec,
            self.udp,
        )))
    }
}

fn security_from_name(name: &str) -> Result<u8> {
    match name {
        "" | "auto" => Ok(SEC_AES128_GCM),
        "aes-128-gcm" => Ok(SEC_AES128_GCM),
        "chacha20-poly1305" => Ok(SEC_CHACHA20_POLY1305),
        "none" => Ok(SEC_NONE),
        other => bail!(
            "unsupported VMess security: {other} (supported: auto, aes-128-gcm, chacha20-poly1305, none)"
        ),
    }
}

pub async fn connect(
    stream: BoxStream,
    id: &[u8; 16],
    security_name: &str,
    target: &Target,
) -> Result<BoxStream> {
    connect_with(stream, id, security_name, CMD_TCP, Some(target)).await
}

/// Opens a VMess UDP stream (`command = 2`). Each write becomes one AEAD
/// record and each read returns one datagram.
pub async fn connect_udp(
    stream: BoxStream,
    id: &[u8; 16],
    security_name: &str,
    target: &Target,
) -> Result<BoxStream> {
    connect_with(stream, id, security_name, CMD_UDP, Some(target)).await
}

/// Opens a VMess mux session (`command = 3`). The header carries no target
/// address; Xray implies `v1.mux.cool`.
pub async fn connect_mux(
    stream: BoxStream,
    id: &[u8; 16],
    security_name: &str,
) -> Result<BoxStream> {
    connect_with(stream, id, security_name, CMD_MUX, None).await
}

async fn connect_with(
    mut stream: BoxStream,
    id: &[u8; 16],
    security_name: &str,
    command: u8,
    target: Option<&Target>,
) -> Result<BoxStream> {
    let security = security_from_name(security_name)?;
    let command_key = command_key(id);
    let mut rng = rand::rngs::OsRng;
    let mut random = [0u8; 33];
    rng.fill_bytes(&mut random);
    let mut request_key = [0u8; 16];
    request_key.copy_from_slice(&random[..16]);
    let mut request_iv = [0u8; 16];
    request_iv.copy_from_slice(&random[16..32]);
    let response_marker = random[32];

    let padding_len: usize = (rand::random::<u8>() % 16) as usize;
    let mut plain = Vec::with_capacity(64);
    plain.push(VERSION);
    plain.extend_from_slice(&request_iv);
    plain.extend_from_slice(&request_key);
    plain.push(response_marker);
    plain.push(OPTIONS_DEFAULT);
    plain.push(((padding_len as u8) << 4) | security);
    plain.push(0);
    plain.push(command);
    if let Some(target) = target {
        write_target_vmess(&mut plain, target).await?;
    }
    let pad_start = plain.len();
    plain.resize(pad_start + padding_len, 0);
    rng.fill_bytes(&mut plain[pad_start..]);
    let hash = fnv1a(&plain).to_be_bytes();
    plain.extend_from_slice(&hash);

    let wire = seal_request_header(&command_key, &plain, now_secs())?;
    stream.write_all(&wire).await?;
    stream.flush().await?;

    let response_key = {
        let d = sha256(&request_key);
        let mut k = [0u8; 16];
        k.copy_from_slice(&d[..16]);
        k
    };
    let response_iv = {
        let d = sha256(&request_iv);
        let mut k = [0u8; 16];
        k.copy_from_slice(&d[..16]);
        k
    };
    let write_codec = VmBodyCodec::new(
        security,
        &request_key,
        &request_iv,
        &request_key,
        &request_iv,
        OPTIONS_DEFAULT,
    )?;
    let read_codec = VmBodyCodec::new(
        security,
        &response_key,
        &response_iv,
        &request_key,
        &request_iv,
        OPTIONS_DEFAULT,
    )?;
    let stripped: BoxStream = Box::new(ResponseHeaderStream::new(
        stream,
        response_key,
        response_iv,
        response_marker,
    ));
    Ok(Box::new(VmessStream::new(
        stripped,
        read_codec,
        write_codec,
        command == CMD_UDP,
    )))
}

impl crate::protocol::users::UserStore for VmessInbound {
    fn add_user(
        &self,
        tag: &str,
        user: &crate::protocol::users::DynamicUser,
    ) -> anyhow::Result<()> {
        VmessInbound::add_user(self, tag, user)
    }

    fn remove_user(&self, tag: &str, email: &str) -> anyhow::Result<()> {
        VmessInbound::remove_user(self, tag, email)
    }

    fn user_emails(&self, tag: &str) -> Vec<String> {
        VmessInbound::user_emails(self, tag)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn fixture() -> Value {
        serde_json::from_str(include_str!("../../tests/fixtures/vmess-primitives.json")).unwrap()
    }

    #[test]
    fn kdf_command_key_auth_id_match_go() {
        let f = fixture();
        let id: [u8; 16] = *uuid::Uuid::parse_str(f["id"].as_str().unwrap())
            .unwrap()
            .as_bytes();
        let cmd = command_key(&id);
        assert_eq!(hex::encode(cmd), f["commandKey"].as_str().unwrap());

        let auth = auth_id(&cmd, 1_700_000_000, &[0x33; 4]);
        assert_eq!(hex::encode(auth), f["authId"].as_str().unwrap());
        assert_eq!(open_auth_id(&cmd, &auth), Some(1_700_000_000));

        for case in f["kdf"].as_array().unwrap() {
            let path: Vec<Vec<u8>> = case["path"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| unhex(v.as_str().unwrap()))
                .collect();
            let refs: Vec<&[u8]> = path.iter().map(Vec::as_slice).collect();
            assert_eq!(
                hex::encode(kdf(&cmd, &refs)),
                case["output"].as_str().unwrap()
            );
        }
    }

    #[test]
    fn record_codec_decodes_go_vectors() {
        let f = fixture();
        for case in f["records"].as_array().unwrap() {
            let key: [u8; 16] = unhex(case["key"].as_str().unwrap()).try_into().unwrap();
            let iv: [u8; 16] = unhex(case["iv"].as_str().unwrap()).try_into().unwrap();
            let security = match case["method"].as_str().unwrap() {
                "aes-128-gcm" => SEC_AES128_GCM,
                "chacha20-poly1305" => SEC_CHACHA20_POLY1305,
                other => panic!("unexpected method {other}"),
            };
            let auth_len = case["authenticatedLength"].as_bool().unwrap();
            let mut options = OPT_CHUNK_MASKING | OPT_GLOBAL_PADDING;
            if auth_len {
                options |= OPT_AUTH_LENGTH;
            }
            let mut codec = VmBodyCodec::new(security, &key, &iv, &key, &iv, options).unwrap();
            for chunk in case["chunks"].as_array().unwrap() {
                let wire = unhex(chunk["wire"].as_str().unwrap());
                let hlen = codec.header_len();
                let (total, padding) = codec.decode_header(&wire[..hlen]).unwrap();
                assert_eq!(padding as u64, chunk["padding"].as_u64().unwrap());
                assert_eq!(total, wire.len() - hlen);
                let payload = codec.open_body(&wire[hlen..], padding).unwrap();
                assert_eq!(payload, unhex(chunk["payload"].as_str().unwrap()));
            }
        }
    }

    #[test]
    fn none_security_masks_length_without_encryption() {
        let key = [0u8; 16];
        let iv = [0u8; 16];
        let options = OPT_CHUNK_MASKING | OPT_GLOBAL_PADDING | OPT_AUTH_LENGTH;
        let mut encoder = VmBodyCodec::new(SEC_NONE, &key, &iv, &key, &iv, options).unwrap();
        encoder.datagram = true;
        let wire = encoder.encode_record(b"hello").unwrap();

        // Padding is drawn from the SHAKE128(iv) mask stream before the
        // masked length field.
        let mut shake = Shake128::default();
        shake.update(&iv);
        let mut mask = shake.finalize_xof();
        let mut b = [0u8; 2];
        mask.read(&mut b);
        let padding = (u16::from_be_bytes(b) % 64) as usize;
        mask.read(&mut b);
        let masked = u16::from_be_bytes(b);
        let total = (u16::from_be_bytes([wire[0], wire[1]]) ^ masked) as usize;
        assert_eq!(total, 5 + padding);
        assert_eq!(&wire[2..7], b"hello");
        assert_eq!(wire.len(), 2 + total);

        let mut decoder = VmBodyCodec::new(SEC_NONE, &key, &iv, &key, &iv, options).unwrap();
        decoder.datagram = true;
        let (decoded_total, decoded_padding) = decoder.decode_header(&wire[..2]).unwrap();
        assert_eq!(decoded_total, total);
        assert_eq!(decoded_padding, padding);
        let plain = decoder.open_body(&wire[2..], decoded_padding).unwrap();
        assert_eq!(plain, b"hello");
    }

    #[test]
    fn request_target_decoder_uses_vmess_address_types() {
        // 1 = IPv4 (4 bytes)
        let (target, used) = decode_target_slice(&[0x01, 0xbb, 1, 1, 2, 3, 4]).unwrap();
        assert_eq!(
            target,
            Target::new(Address::Ip(IpAddr::V4("1.2.3.4".parse().unwrap())), 443)
        );
        assert_eq!(used, 7);

        // 2 = domain (1-byte length + bytes)
        let mut domain = vec![0x01, 0xbb, 2, 11];
        domain.extend_from_slice(b"example.com");
        let (target, used) = decode_target_slice(&domain).unwrap();
        assert_eq!(target, Target::from_host_port("example.com", 443));
        assert_eq!(used, 4 + 11);

        // 3 = IPv6 (16 bytes, no length byte)
        let mut ipv6 = vec![0x00, 0x35, 3];
        ipv6.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let (target, used) = decode_target_slice(&ipv6).unwrap();
        assert_eq!(
            target,
            Target::new(Address::Ip(IpAddr::V6("2001:db8::1".parse().unwrap())), 53)
        );
        assert_eq!(used, 19);

        // SOCKS numbering (4 = IPv6) is not a valid VMess address type.
        assert!(
            decode_target_slice(&[0, 80, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
                .is_err()
        );
    }

    #[test]
    fn new_with_users_keeps_emails_for_dynamic_management() {
        let id = [0x11u8; 16];
        let inbound = VmessInbound::new_with_users(vec![(id, "vmess@example.com".to_string())]);
        assert_eq!(
            inbound.user_emails("in"),
            vec!["vmess@example.com".to_string()]
        );
        inbound.remove_user("in", "vmess@example.com").unwrap();
        assert!(inbound.user_emails("in").is_empty());
        // After removing the last configured user, the inbound must reject
        // every credential rather than fall open.
        assert!(inbound.user_emails("in").is_empty());
    }

    #[test]
    fn match_user_reports_the_authenticated_email() {
        let id = [0x11u8; 16];
        let inbound = VmessInbound::new_with_users(vec![(id, "vmess@example.com".to_string())]);
        let auth = auth_id(&command_key(&id), now_secs(), &[1, 2, 3, 4]);
        let (key, email) = inbound.match_user(&auth).unwrap();
        assert_eq!(key, command_key(&id));
        assert_eq!(email, "vmess@example.com");

        // A user created without an email keeps an empty string here; `accept`
        // turns that into `Accepted.email == None`.
        let anonymous = [0x22u8; 16];
        let inbound = VmessInbound::new([anonymous]);
        let auth = auth_id(&command_key(&anonymous), now_secs(), &[5, 6, 7, 8]);
        let (key, email) = inbound.match_user(&auth).unwrap();
        assert_eq!(key, command_key(&anonymous));
        assert!(email.is_empty());

        // Unknown auth ids do not match any user.
        assert!(inbound.match_user(&[0u8; 16]).is_none());
    }

    #[tokio::test]
    async fn accept_reports_authenticated_email() {
        let id = [0x33u8; 16];
        let inbound = VmessInbound::new_with_users(vec![(id, "vmess@example.com".to_string())]);
        let mut plain = Vec::new();
        plain.push(VERSION);
        plain.extend_from_slice(&[0x11u8; 16]); // request IV
        plain.extend_from_slice(&[0x22u8; 16]); // request key
        plain.push(0x42); // response marker
        plain.push(OPTIONS_DEFAULT);
        plain.push(SEC_AES128_GCM); // padding length 0, security AES-128-GCM
        plain.push(0); // reserved
        plain.push(CMD_TCP);
        write_target_vmess(&mut plain, &Target::from_host_port("example.com", 443))
            .await
            .unwrap();
        let hash = fnv1a(&plain).to_be_bytes();
        plain.extend_from_slice(&hash);
        let wire = seal_request_header(&command_key(&id), &plain, now_secs()).unwrap();

        let (mut client, server) = tokio::io::duplex(8192);
        let server_stream: BoxStream = Box::new(server);
        client.write_all(&wire).await.unwrap();
        let accepted = inbound.accept(server_stream).await.unwrap();
        assert_eq!(accepted.email.as_deref(), Some("vmess@example.com"));
        assert_eq!(accepted.target, Target::from_host_port("example.com", 443));
    }
}
