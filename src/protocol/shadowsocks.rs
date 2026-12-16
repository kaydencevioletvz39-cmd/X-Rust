use crate::address::{read_target_socks, write_target_socks};
use crate::protocol::{Accepted, InboundSession};
use crate::stream::BoxStream;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
use hkdf::Hkdf;
use md5::{Digest, Md5};
use rand::RngCore;
use sha1::Sha1;
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const CLASSIC_MAX_PAYLOAD: usize = 8192;
const MAX_SS2022_PAYLOAD: usize = 65535;
const TAG_LEN: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SsMethod {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20IetfPoly1305,
    XChaCha20IetfPoly1305,
    Ss2022Aes128Gcm,
    Ss2022Aes256Gcm,
    Ss2022ChaCha20Poly1305,
}

impl SsMethod {
    pub fn parse(name: &str) -> Result<Self> {
        Ok(match name {
            "aes-128-gcm" => Self::Aes128Gcm,
            "aes-256-gcm" => Self::Aes256Gcm,
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => Self::ChaCha20IetfPoly1305,
            "xchacha20-ietf-poly1305" | "xchacha20-poly1305" => Self::XChaCha20IetfPoly1305,
            "2022-blake3-aes-128-gcm" => Self::Ss2022Aes128Gcm,
            "2022-blake3-aes-256-gcm" => Self::Ss2022Aes256Gcm,
            "2022-blake3-chacha20-poly1305" => Self::Ss2022ChaCha20Poly1305,
            other => bail!("unsupported Shadowsocks AEAD method: {other}"),
        })
    }

    pub fn is_2022(self) -> bool {
        matches!(
            self,
            Self::Ss2022Aes128Gcm | Self::Ss2022Aes256Gcm | Self::Ss2022ChaCha20Poly1305
        )
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Ss2022Aes128Gcm => 16,
            _ => 32,
        }
    }

    pub fn salt_len(self) -> usize {
        self.key_len()
    }

    pub fn nonce_len(self) -> usize {
        match self {
            Self::XChaCha20IetfPoly1305 => 24,
            _ => 12,
        }
    }

    fn encode_limit(self) -> usize {
        if self.is_2022() {
            MAX_SS2022_PAYLOAD
        } else {
            CLASSIC_MAX_PAYLOAD
        }
    }

    fn decode_limit(self) -> usize {
        if self.is_2022() {
            MAX_SS2022_PAYLOAD
        } else {
            0x3fff
        }
    }
}

enum AeadCipher {
    Aes128(Aes128Gcm),
    Aes256(Aes256Gcm),
    ChaCha(ChaCha20Poly1305),
    XChaCha(XChaCha20Poly1305),
}

impl AeadCipher {
    fn new(method: SsMethod, subkey: &[u8]) -> Result<Self> {
        Ok(match method {
            SsMethod::Aes128Gcm | SsMethod::Ss2022Aes128Gcm => {
                Self::Aes128(Aes128Gcm::new_from_slice(subkey).context("bad AES-128-GCM key")?)
            }
            SsMethod::Aes256Gcm | SsMethod::Ss2022Aes256Gcm => {
                Self::Aes256(Aes256Gcm::new_from_slice(subkey).context("bad AES-256-GCM key")?)
            }
            SsMethod::ChaCha20IetfPoly1305 | SsMethod::Ss2022ChaCha20Poly1305 => {
                Self::ChaCha(ChaCha20Poly1305::new_from_slice(subkey).context("bad ChaCha20 key")?)
            }
            SsMethod::XChaCha20IetfPoly1305 => Self::XChaCha(
                XChaCha20Poly1305::new_from_slice(subkey).context("bad XChaCha20 key")?,
            ),
        })
    }

    fn seal(&self, nonce: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
        let out = match self {
            Self::Aes128(c) => c.encrypt(nonce.into(), plain),
            Self::Aes256(c) => c.encrypt(nonce.into(), plain),
            Self::ChaCha(c) => c.encrypt(nonce.into(), plain),
            Self::XChaCha(c) => c.encrypt(nonce.into(), plain),
        };
        out.map_err(|_| anyhow!("Shadowsocks encryption failed"))
    }

    fn open(&self, nonce: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        let out = match self {
            Self::Aes128(c) => c.decrypt(nonce.into(), ciphertext),
            Self::Aes256(c) => c.decrypt(nonce.into(), ciphertext),
            Self::ChaCha(c) => c.decrypt(nonce.into(), ciphertext),
            Self::XChaCha(c) => c.decrypt(nonce.into(), ciphertext),
        };
        out.map_err(|_| anyhow!("Shadowsocks authentication failed"))
    }
}

fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(key_len + 16);
    let mut prev = Md5::digest(password).to_vec();
    key.extend_from_slice(&prev);
    while key.len() < key_len {
        let mut h = Md5::new();
        h.update(&prev);
        h.update(password);
        prev = h.finalize().to_vec();
        key.extend_from_slice(&prev);
    }
    key.truncate(key_len);
    key
}

fn master_key(method: SsMethod, password: &str) -> Result<Vec<u8>> {
    if !method.is_2022() {
        return Ok(evp_bytes_to_key(password.as_bytes(), method.key_len()));
    }
    let raw = match B64.decode(password) {
        Ok(v) => v,
        Err(_) => password.as_bytes().to_vec(),
    };
    if raw.len() != method.key_len() {
        bail!(
            "Shadowsocks 2022 key must be {} bytes (base64 or raw), got {}",
            method.key_len(),
            raw.len()
        );
    }
    Ok(raw)
}

fn derive_subkey(method: SsMethod, master: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    if method.is_2022() {
        // SIP022: key material is PSK || salt, context is fixed, BLAKE3
        // derive_key output is truncated to the method key length.
        let mut material = Vec::with_capacity(master.len() + salt.len());
        material.extend_from_slice(master);
        material.extend_from_slice(salt);
        out = blake3::derive_key("shadowsocks 2022 session subkey", &material);
    } else {
        let hk = Hkdf::<Sha1>::new(Some(salt), master);
        hk.expand(b"ss-subkey", &mut out)
            .expect("32 bytes is a valid HKDF-SHA1 output");
    }
    out
}

fn nonce_increment(nonce: &mut [u8]) {
    for b in nonce.iter_mut() {
        *b = b.wrapping_add(1);
        if *b != 0 {
            break;
        }
    }
}

struct SsStream {
    inner: BoxStream,
    method: SsMethod,
    key: Vec<u8>,
    // decryption
    dec_aead: Option<AeadCipher>,
    dec_nonce: Vec<u8>,
    dec_salt: Vec<u8>,
    raw: Vec<u8>,
    raw_pos: usize,
    pending_len: Option<usize>,
    plain: Vec<u8>,
    plain_pos: usize,
    read_eof: bool,
    // encryption
    enc_aead: Option<AeadCipher>,
    enc_nonce: Vec<u8>,
    pending: Vec<u8>,
    pending_pos: usize,
}

impl SsStream {
    fn new(inner: BoxStream, method: SsMethod, key: Vec<u8>, dec_salt: Option<&[u8]>) -> Self {
        let mut s = Self {
            inner,
            method,
            key,
            dec_aead: None,
            dec_nonce: vec![0u8; method.nonce_len()],
            dec_salt: Vec::new(),
            raw: Vec::new(),
            raw_pos: 0,
            pending_len: None,
            plain: Vec::new(),
            plain_pos: 0,
            read_eof: false,
            enc_aead: None,
            enc_nonce: vec![0u8; method.nonce_len()],
            pending: Vec::new(),
            pending_pos: 0,
        };
        if let Some(salt) = dec_salt {
            s.install_dec(salt);
        }
        s
    }

    fn install_dec(&mut self, salt: &[u8]) {
        let sk = derive_subkey(self.method, &self.key, salt);
        self.dec_aead =
            Some(AeadCipher::new(self.method, &sk[..self.method.key_len()]).expect("valid key"));
    }

    fn compact(&mut self) {
        if self.raw_pos > 0 {
            if self.raw_pos == self.raw.len() {
                self.raw.clear();
            } else if self.raw_pos > 8192 {
                self.raw.drain(..self.raw_pos);
            } else {
                return;
            }
            self.raw_pos = 0;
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

    /// Try to decode complete records from `raw`. Returns true if progress was made.
    fn decode_records(&mut self) -> Result<bool> {
        let mut progress = false;
        loop {
            if self.dec_aead.is_none() {
                return Ok(progress);
            }
            if self.pending_len.is_none() {
                if self.raw.len() - self.raw_pos < 2 + TAG_LEN {
                    return Ok(progress);
                }
                let hdr = self.raw[self.raw_pos..self.raw_pos + 2 + TAG_LEN].to_vec();
                let aead = self.dec_aead.as_ref().unwrap();
                let len_plain = aead.open(&self.dec_nonce, &hdr)?;
                if len_plain.len() != 2 {
                    bail!("bad Shadowsocks length block");
                }
                let n = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
                if n == 0 || n > self.method.decode_limit() {
                    bail!("invalid Shadowsocks chunk length {n}");
                }
                nonce_increment(&mut self.dec_nonce);
                self.pending_len = Some(n + TAG_LEN);
                self.raw_pos += 2 + TAG_LEN;
                progress = true;
            }
            let total = self.pending_len.unwrap();
            if self.raw.len() - self.raw_pos < total {
                return Ok(progress);
            }
            let body = self.raw[self.raw_pos..self.raw_pos + total].to_vec();
            let aead = self.dec_aead.as_ref().unwrap();
            let plain = aead.open(&self.dec_nonce, &body)?;
            nonce_increment(&mut self.dec_nonce);
            self.pending_len = None;
            self.raw_pos += total;
            self.plain.extend_from_slice(&plain);
            progress = true;
            self.compact();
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
                    self.read_eof = true;
                } else if self.dec_aead.is_some() {
                    self.raw.extend_from_slice(&temp[..n]);
                } else {
                    self.dec_salt.extend_from_slice(&temp[..n]);
                }
                Poll::Ready(Ok(()))
            }
        }
    }

    fn flush_pending(&mut self, cx: &mut TaskContext<'_>) -> Poll<Result<()>> {
        while self.pending_pos < self.pending.len() {
            let n = std::cmp::min(self.pending.len() - self.pending_pos, 16384);
            match Pin::new(&mut self.inner)
                .poll_write(cx, &self.pending[self.pending_pos..self.pending_pos + n])
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(anyhow!("write zero to Shadowsocks stream")))
                }
                Poll::Ready(Ok(w)) => self.pending_pos += w,
            }
        }
        self.pending.clear();
        self.pending_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for SsStream {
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
            if self.dec_salt.len() < self.method.salt_len()
                && self.dec_aead.is_none()
                && !self.read_eof
            {
                match self.poll_inner_read(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(to_io(e))),
                    Poll::Ready(Ok(())) => {
                        if self.read_eof && self.dec_salt.len() < self.method.salt_len() {
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                "truncated Shadowsocks salt",
                            )));
                        }
                        if self.dec_salt.len() >= self.method.salt_len() {
                            let salt = self.dec_salt[..self.method.salt_len()].to_vec();
                            let extra = self.dec_salt[self.method.salt_len()..].to_vec();
                            self.dec_salt.clear();
                            self.install_dec(&salt);
                            self.raw.extend_from_slice(&extra);
                        }
                        continue;
                    }
                }
            }
            match self.decode_records() {
                Ok(true) => continue,
                Ok(false) => {}
                Err(e) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        e.to_string(),
                    )))
                }
            }
            if self.read_eof {
                if self.raw.len() == self.raw_pos
                    && self.pending_len.is_none()
                    && self.plain_pos == self.plain.len()
                {
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "truncated Shadowsocks record",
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

impl AsyncWrite for SsStream {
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
        if self.enc_aead.is_none() {
            let mut salt = vec![0u8; self.method.salt_len()];
            rand::rngs::OsRng.fill_bytes(&mut salt);
            let sk = derive_subkey(self.method, &self.key, &salt);
            self.enc_aead = Some(
                AeadCipher::new(self.method, &sk[..self.method.key_len()]).expect("valid key"),
            );
            self.pending.extend_from_slice(&salt);
        }
        let mut offset = 0;
        while offset < buf.len() {
            let n = std::cmp::min(self.method.encode_limit(), buf.len() - offset);
            let chunk = &buf[offset..offset + n];
            let len_bytes = (n as u16).to_be_bytes();
            let n1 = self.enc_nonce.clone();
            let mut n2 = n1.clone();
            nonce_increment(&mut n2);
            let mut n3 = n2.clone();
            nonce_increment(&mut n3);
            let aead = self.enc_aead.as_ref().unwrap();
            let enc_len = aead.seal(&n1, &len_bytes).map_err(to_io)?;
            let enc_body = aead.seal(&n2, chunk).map_err(to_io)?;
            self.enc_nonce = n3;
            self.pending.extend_from_slice(&enc_len);
            self.pending.extend_from_slice(&enc_body);
            offset += n;
        }
        // Flush as much as possible now; the caller's bytes are already accepted.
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

fn to_io(e: anyhow::Error) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::Other, e.to_string())
}

// ---------------------------------------------------------------------------
// Shadowsocks 2022 (SIP022 as implemented by the pinned Xray-core v26.11.9)

const SS2022_HEADER_TYPE_CLIENT: u8 = 0;
const SS2022_HEADER_TYPE_SERVER: u8 = 1;
const SS2022_MAX_PADDING: usize = 900;
const SS2022_TIMESTAMP_SKEW: u64 = 30;
const SS2022_FIXED_REQUEST_LEN: usize = 1 + 8 + 2;

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn timestamp_ok(timestamp: u64, now: u64) -> bool {
    timestamp.abs_diff(now) <= SS2022_TIMESTAMP_SKEW
}

fn ss2022_aead(method: SsMethod, psk: &[u8], salt: &[u8]) -> Result<AeadCipher> {
    let subkey = derive_subkey(method, psk, salt);
    AeadCipher::new(method, &subkey[..method.key_len()])
}

enum Ss2022ReadStage {
    Body,
    RespSalt,
    RespFixed,
    RespPayload,
}

struct Ss2022Stream {
    inner: BoxStream,
    method: SsMethod,
    key: Vec<u8>,
    is_server: bool,
    client_salt: Vec<u8>,
    // read
    dec_aead: Option<AeadCipher>,
    dec_nonce: Vec<u8>,
    stage: Ss2022ReadStage,
    stage_buf: Vec<u8>,
    stage_got: usize,
    raw: Vec<u8>,
    raw_pos: usize,
    pending_len: Option<usize>,
    plain: Vec<u8>,
    plain_pos: usize,
    inner_eof: bool,
    // write
    enc_started: bool,
    enc_aead: Option<AeadCipher>,
    enc_nonce: Vec<u8>,
    pending: Vec<u8>,
    pending_pos: usize,
}

impl Ss2022Stream {
    fn queue_chunk(&mut self, chunk: &[u8]) -> Result<()> {
        let n1 = self.enc_nonce.clone();
        let mut n2 = n1.clone();
        nonce_increment(&mut n2);
        let mut n3 = n2.clone();
        nonce_increment(&mut n3);
        let aead = self
            .enc_aead
            .as_ref()
            .context("SS2022 writer missing AEAD")?;
        let enc_len = aead.seal(&n1, &(chunk.len() as u16).to_be_bytes())?;
        let enc_body = aead.seal(&n2, chunk)?;
        self.enc_nonce = n3;
        self.pending.extend_from_slice(&enc_len);
        self.pending.extend_from_slice(&enc_body);
        Ok(())
    }

    /// Lazily emits the server response header with `payload` as its initial
    /// payload chunk. Returns how many input bytes were consumed.
    fn start_server_enc(&mut self, payload: &[u8]) -> Result<usize> {
        let mut salt = vec![0u8; self.method.key_len()];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        let aead = ss2022_aead(self.method, &self.key, &salt)?;
        let n = std::cmp::min(payload.len(), MAX_SS2022_PAYLOAD);
        let mut fixed = Vec::with_capacity(11 + self.method.key_len());
        fixed.push(SS2022_HEADER_TYPE_SERVER);
        fixed.extend_from_slice(&now_secs().to_be_bytes());
        fixed.extend_from_slice(&self.client_salt);
        fixed.extend_from_slice(&(n as u16).to_be_bytes());
        let mut nonce = vec![0u8; 12];
        let fixed_ct = aead.seal(&nonce, &fixed)?;
        nonce_increment(&mut nonce);
        let mut first = salt;
        first.extend_from_slice(&fixed_ct);
        if n > 0 {
            let payload_ct = aead.seal(&nonce, &payload[..n])?;
            nonce_increment(&mut nonce);
            first.extend_from_slice(&payload_ct);
        }
        self.pending.extend_from_slice(&first);
        self.enc_aead = Some(aead);
        self.enc_nonce = nonce;
        self.enc_started = true;
        Ok(n)
    }

    fn flush_pending(&mut self, cx: &mut TaskContext<'_>) -> Poll<Result<()>> {
        while self.pending_pos < self.pending.len() {
            let end = std::cmp::min(self.pending_pos + 16384, self.pending.len());
            match Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.pending_pos..end]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(anyhow!("write zero to SS2022 stream")))
                }
                Poll::Ready(Ok(n)) => self.pending_pos += n,
            }
        }
        self.pending.clear();
        self.pending_pos = 0;
        Poll::Ready(Ok(()))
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

    /// Decode regular post-handshake records. Returns true if progress was made.
    fn decode_records(&mut self) -> Result<bool> {
        let mut progress = false;
        loop {
            let Some(aead) = self.dec_aead.as_ref() else {
                return Ok(progress);
            };
            if self.pending_len.is_none() {
                if self.raw.len() - self.raw_pos < 2 + TAG_LEN {
                    return Ok(progress);
                }
                let hdr = self.raw[self.raw_pos..self.raw_pos + 2 + TAG_LEN].to_vec();
                let len_plain = aead.open(&self.dec_nonce, &hdr)?;
                if len_plain.len() != 2 {
                    bail!("bad Shadowsocks 2022 length block");
                }
                let n = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
                if n == 0 {
                    bail!("invalid Shadowsocks 2022 chunk length 0");
                }
                nonce_increment(&mut self.dec_nonce);
                self.pending_len = Some(n + TAG_LEN);
                self.raw_pos += 2 + TAG_LEN;
                progress = true;
            }
            let total = self.pending_len.unwrap();
            if self.raw.len() - self.raw_pos < total {
                return Ok(progress);
            }
            let body = self.raw[self.raw_pos..self.raw_pos + total].to_vec();
            let aead = self.dec_aead.as_ref().unwrap();
            let plain = aead.open(&self.dec_nonce, &body)?;
            nonce_increment(&mut self.dec_nonce);
            self.pending_len = None;
            self.raw_pos += total;
            self.plain.extend_from_slice(&plain);
            progress = true;
            self.compact();
        }
    }

    /// Process a fully collected response-handshake buffer.
    fn finish_read_stage(&mut self) -> Result<()> {
        let stage = std::mem::replace(&mut self.stage, Ss2022ReadStage::Body);
        match stage {
            Ss2022ReadStage::RespSalt => {
                let salt = std::mem::take(&mut self.stage_buf);
                self.dec_aead = Some(ss2022_aead(self.method, &self.key, &salt)?);
                self.dec_nonce = vec![0u8; 12];
                self.stage_buf = vec![0u8; 11 + self.method.key_len() + TAG_LEN];
                self.stage_got = 0;
                self.stage = Ss2022ReadStage::RespFixed;
            }
            Ss2022ReadStage::RespFixed => {
                let fixed = std::mem::take(&mut self.stage_buf);
                let aead = self.dec_aead.as_ref().ctx("SS2022 reader missing AEAD")?;
                let plain = aead.open(&self.dec_nonce, &fixed)?;
                nonce_increment(&mut self.dec_nonce);
                if plain.len() != 11 + self.method.key_len() {
                    bail!("bad Shadowsocks 2022 response header length");
                }
                if plain[0] != SS2022_HEADER_TYPE_SERVER {
                    bail!("bad Shadowsocks 2022 response header type {}", plain[0]);
                }
                let timestamp = u64::from_be_bytes(plain[1..9].try_into().unwrap());
                if !timestamp_ok(timestamp, now_secs()) {
                    bail!("Shadowsocks 2022 server timestamp out of range");
                }
                if plain[9..9 + self.method.key_len()] != self.client_salt[..] {
                    bail!("Shadowsocks 2022 server did not echo the request salt");
                }
                let p = 9 + self.method.key_len();
                let payload_len = u16::from_be_bytes([plain[p], plain[p + 1]]) as usize;
                if payload_len > 0 {
                    self.stage_buf = vec![0u8; payload_len + TAG_LEN];
                    self.stage_got = 0;
                    self.stage = Ss2022ReadStage::RespPayload;
                } else {
                    self.stage = Ss2022ReadStage::Body;
                }
            }
            Ss2022ReadStage::RespPayload => {
                let ciphertext = std::mem::take(&mut self.stage_buf);
                let aead = self.dec_aead.as_ref().ctx("SS2022 reader missing AEAD")?;
                let plain = aead.open(&self.dec_nonce, &ciphertext)?;
                nonce_increment(&mut self.dec_nonce);
                self.plain.extend_from_slice(&plain);
                self.stage = Ss2022ReadStage::Body;
            }
            Ss2022ReadStage::Body => {}
        }
        Ok(())
    }
}

fn ctx<T>(this: Option<T>, msg: &'static str) -> Result<T> {
    this.ok_or_else(|| anyhow!(msg))
}

trait OptionCtx<T> {
    fn ctx(self, msg: &'static str) -> Result<T>;
}

impl<T> OptionCtx<T> for Option<T> {
    fn ctx(self, msg: &'static str) -> Result<T> {
        ctx(self, msg)
    }
}

impl AsyncRead for Ss2022Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.as_mut().get_mut();
        loop {
            if this.plain_pos < this.plain.len() {
                let n = std::cmp::min(buf.remaining(), this.plain.len() - this.plain_pos);
                buf.put_slice(&this.plain[this.plain_pos..this.plain_pos + n]);
                this.plain_pos += n;
                this.compact();
                return Poll::Ready(Ok(()));
            }
            if !matches!(this.stage, Ss2022ReadStage::Body) {
                let got = this.stage_got;
                let mut rb = ReadBuf::new(&mut this.stage_buf[got..]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = rb.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                "truncated Shadowsocks 2022 response header",
                            )));
                        }
                        this.stage_got += n;
                        if this.stage_got == this.stage_buf.len() {
                            if let Err(e) = this.finish_read_stage() {
                                return Poll::Ready(Err(to_io(e)));
                            }
                        }
                        continue;
                    }
                }
            }
            match this.decode_records() {
                Ok(true) => continue,
                Ok(false) => {}
                Err(e) => return Poll::Ready(Err(to_io(e))),
            }
            if this.inner_eof {
                if this.raw.len() == this.raw_pos
                    && this.pending_len.is_none()
                    && this.plain_pos == this.plain.len()
                {
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "truncated Shadowsocks 2022 record",
                )));
            }
            match this.poll_inner_read(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(to_io(e))),
                Poll::Ready(Ok(())) => {}
            }
        }
    }
}

impl AsyncWrite for Ss2022Stream {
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
        let mut offset = 0;
        if !self.enc_started {
            if !self.is_server {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    "SS2022 client writer not initialized",
                )));
            }
            match self.start_server_enc(buf) {
                Ok(n) => offset = n,
                Err(e) => return Poll::Ready(Err(to_io(e))),
            }
        }
        while offset < buf.len() {
            let n = std::cmp::min(MAX_SS2022_PAYLOAD, buf.len() - offset);
            if let Err(e) = self.queue_chunk(&buf[offset..offset + n]) {
                return Poll::Ready(Err(to_io(e)));
            }
            offset += n;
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
        if self.is_server && !self.enc_started {
            if let Err(e) = self.start_server_enc(&[]) {
                return Poll::Ready(Err(to_io(e)));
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

pub struct SsInbound {
    method: SsMethod,
    key: Vec<u8>,
    replay: Mutex<HashMap<Vec<u8>, Instant>>,
}

impl SsInbound {
    pub fn new(method: SsMethod, password: &str) -> Result<Self> {
        Ok(Self {
            method,
            key: master_key(method, password)?,
            replay: Mutex::new(HashMap::new()),
        })
    }

    fn check_salt(&self, salt: &[u8]) -> bool {
        let mut map = self.replay.lock().unwrap();
        let now = Instant::now();
        map.retain(|_, seen| now.duration_since(*seen) < Duration::from_secs(60));
        if map.contains_key(salt) {
            return false;
        }
        map.insert(salt.to_vec(), now);
        true
    }

    async fn accept_2022(&self, mut stream: BoxStream) -> Result<Accepted> {
        let mut client_salt = vec![0u8; self.method.key_len()];
        stream
            .read_exact(&mut client_salt)
            .await
            .context("read Shadowsocks 2022 salt")?;
        if !self.check_salt(&client_salt) {
            bail!("replayed Shadowsocks 2022 salt");
        }
        let aead = ss2022_aead(self.method, &self.key, &client_salt)?;
        let mut nonce = vec![0u8; 12];

        let mut fixed = vec![0u8; SS2022_FIXED_REQUEST_LEN + TAG_LEN];
        stream
            .read_exact(&mut fixed)
            .await
            .context("read Shadowsocks 2022 fixed request header")?;
        let fixed_plain = aead.open(&nonce, &fixed)?;
        nonce_increment(&mut nonce);
        if fixed_plain.len() != SS2022_FIXED_REQUEST_LEN
            || fixed_plain[0] != SS2022_HEADER_TYPE_CLIENT
        {
            bail!("bad Shadowsocks 2022 request header type");
        }
        let timestamp = u64::from_be_bytes(fixed_plain[1..9].try_into().unwrap());
        if !timestamp_ok(timestamp, now_secs()) {
            bail!("Shadowsocks 2022 client timestamp out of range");
        }
        let var_len = u16::from_be_bytes([fixed_plain[9], fixed_plain[10]]) as usize;
        if var_len == 0 {
            bail!("invalid Shadowsocks 2022 variable header length 0");
        }
        let mut var_cipher = vec![0u8; var_len + TAG_LEN];
        stream
            .read_exact(&mut var_cipher)
            .await
            .context("read Shadowsocks 2022 variable request header")?;
        let var_plain = aead.open(&nonce, &var_cipher)?;
        nonce_increment(&mut nonce);

        let mut rest: &[u8] = &var_plain;
        let target = read_target_socks(&mut rest)
            .await
            .context("decode Shadowsocks 2022 target")?;
        if rest.len() < 2 {
            bail!("Shadowsocks 2022 variable header missing padding length");
        }
        let padding_len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
        rest = &rest[2..];
        if rest.len() < padding_len {
            bail!("Shadowsocks 2022 variable header truncated padding");
        }
        rest = &rest[padding_len..];
        let early_data = rest.to_vec();
        if padding_len == 0 && early_data.is_empty() {
            bail!("Shadowsocks 2022 request has neither payload nor padding");
        }

        let reader = Ss2022Stream {
            inner: stream,
            method: self.method,
            key: self.key.clone(),
            is_server: true,
            client_salt,
            dec_aead: Some(aead),
            dec_nonce: nonce,
            stage: Ss2022ReadStage::Body,
            stage_buf: Vec::new(),
            stage_got: 0,
            raw: Vec::new(),
            raw_pos: 0,
            pending_len: None,
            plain: Vec::new(),
            plain_pos: 0,
            inner_eof: false,
            enc_started: false,
            enc_aead: None,
            enc_nonce: vec![0u8; 12],
            pending: Vec::new(),
            pending_pos: 0,
        };
        Ok(Accepted {
            target,
            stream: Box::new(reader),
            session: InboundSession::Plain,
            early_data,
        })
    }

    pub async fn accept(&self, mut stream: BoxStream) -> Result<Accepted> {
        if self.method.is_2022() {
            return self.accept_2022(stream).await;
        }
        let mut salt = vec![0u8; self.method.salt_len()];
        stream
            .read_exact(&mut salt)
            .await
            .context("read Shadowsocks salt")?;
        let mut ss = SsStream::new(stream, self.method, self.key.clone(), Some(&salt));
        let target = read_target_socks(&mut ss)
            .await
            .context("decode Shadowsocks target")?;
        Ok(Accepted {
            target,
            stream: Box::new(ss),
            session: InboundSession::Plain,
            early_data: Vec::new(),
        })
    }
}

pub async fn connect(
    stream: BoxStream,
    method: SsMethod,
    password: &str,
    target: &crate::address::Target,
) -> Result<BoxStream> {
    if method.is_2022() {
        return connect_2022(stream, method, password, target).await;
    }
    let key = master_key(method, password)?;
    let mut ss = SsStream::new(stream, method, key, None);
    write_target_socks(&mut ss, target).await?;
    ss.flush().await?;
    Ok(Box::new(ss))
}

async fn connect_2022(
    mut stream: BoxStream,
    method: SsMethod,
    password: &str,
    target: &crate::address::Target,
) -> Result<BoxStream> {
    let key = master_key(method, password)?;
    let mut client_salt = vec![0u8; method.key_len()];
    rand::rngs::OsRng.fill_bytes(&mut client_salt);
    let aead = ss2022_aead(method, &key, &client_salt)?;
    let mut nonce = vec![0u8; 12];

    let mut var = Vec::new();
    write_target_socks(&mut var, target).await?;
    let padding_len = (rand::random::<u16>() % SS2022_MAX_PADDING as u16 + 1) as usize;
    var.extend_from_slice(&(padding_len as u16).to_be_bytes());
    var.resize(var.len() + padding_len, 0);

    let mut fixed = Vec::with_capacity(SS2022_FIXED_REQUEST_LEN);
    fixed.push(SS2022_HEADER_TYPE_CLIENT);
    fixed.extend_from_slice(&now_secs().to_be_bytes());
    fixed.extend_from_slice(&(var.len() as u16).to_be_bytes());

    let fixed_ct = aead.seal(&nonce, &fixed)?;
    nonce_increment(&mut nonce);
    let var_ct = aead.seal(&nonce, &var)?;
    nonce_increment(&mut nonce);

    let mut handshake = Vec::with_capacity(client_salt.len() + fixed_ct.len() + var_ct.len());
    handshake.extend_from_slice(&client_salt);
    handshake.extend_from_slice(&fixed_ct);
    handshake.extend_from_slice(&var_ct);
    stream.write_all(&handshake).await?;
    stream.flush().await?;

    Ok(Box::new(Ss2022Stream {
        inner: stream,
        method,
        key,
        is_server: false,
        client_salt,
        dec_aead: None,
        dec_nonce: Vec::new(),
        stage: Ss2022ReadStage::RespSalt,
        stage_buf: vec![0u8; method.key_len()],
        stage_got: 0,
        raw: Vec::new(),
        raw_pos: 0,
        pending_len: None,
        plain: Vec::new(),
        plain_pos: 0,
        inner_eof: false,
        enc_started: true,
        enc_aead: Some(aead),
        enc_nonce: nonce,
        pending: Vec::new(),
        pending_pos: 0,
    }))
}
