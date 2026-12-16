use crate::address::{
    encode_target_socks, parse_target_socks, read_target_socks, write_target_socks, Target,
};
use crate::protocol::{Accepted, InboundSession};
use crate::stream::BoxStream;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit as BlockKeyInit};
use aes::{Aes128, Aes192, Aes256};
use aes_gcm::aead::Aead;
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use chacha20::cipher::{KeyIvInit as StreamKeyIvInit, StreamCipher as _};
use chacha20::{ChaCha20 as ChaCha20Stream, XChaCha20 as XChaCha20Stream};
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
use ctr::Ctr128BE;
use hkdf::Hkdf;
use md5::{Digest, Md5};
use rand::RngCore;
use sha1::Sha1;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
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
    Aes128Cfb,
    Aes192Cfb,
    Aes256Cfb,
    Aes128Ctr,
    Aes192Ctr,
    Aes256Ctr,
    ChaCha20Ietf,
    XChaCha20,
    None,
}

impl SsMethod {
    pub fn parse(name: &str) -> Result<Self> {
        let name = name.to_ascii_lowercase();
        Ok(match name.as_str() {
            "aes-128-gcm" | "aead_aes_128_gcm" => Self::Aes128Gcm,
            "aes-256-gcm" | "aead_aes_256_gcm" => Self::Aes256Gcm,
            "chacha20-ietf-poly1305" | "chacha20-poly1305" | "aead_chacha20_poly1305" => {
                Self::ChaCha20IetfPoly1305
            }
            "xchacha20-ietf-poly1305" | "xchacha20-poly1305" | "aead_xchacha20_poly1305" => {
                Self::XChaCha20IetfPoly1305
            }
            "2022-blake3-aes-128-gcm" => Self::Ss2022Aes128Gcm,
            "2022-blake3-aes-256-gcm" => Self::Ss2022Aes256Gcm,
            "2022-blake3-chacha20-poly1305" => Self::Ss2022ChaCha20Poly1305,
            "aes-128-cfb" => Self::Aes128Cfb,
            "aes-192-cfb" => Self::Aes192Cfb,
            "aes-256-cfb" => Self::Aes256Cfb,
            "aes-128-ctr" => Self::Aes128Ctr,
            "aes-192-ctr" => Self::Aes192Ctr,
            "aes-256-ctr" => Self::Aes256Ctr,
            "chacha20-ietf" | "chacha20" => Self::ChaCha20Ietf,
            "xchacha20" => Self::XChaCha20,
            "none" | "plain" => Self::None,
            other => bail!("unsupported Shadowsocks method: {other}"),
        })
    }

    pub fn is_aead_2017(self) -> bool {
        matches!(
            self,
            Self::Aes128Gcm
                | Self::Aes256Gcm
                | Self::ChaCha20IetfPoly1305
                | Self::XChaCha20IetfPoly1305
        )
    }

    pub fn is_aead(self) -> bool {
        self.is_aead_2017() || self.is_2022()
    }

    pub fn is_2022(self) -> bool {
        matches!(
            self,
            Self::Ss2022Aes128Gcm | Self::Ss2022Aes256Gcm | Self::Ss2022ChaCha20Poly1305
        )
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Ss2022Aes128Gcm | Self::Aes128Cfb | Self::Aes128Ctr => 16,
            Self::Aes192Cfb | Self::Aes192Ctr => 24,
            Self::None => 0,
            _ => 32,
        }
    }

    pub fn salt_len(self) -> usize {
        self.key_len()
    }

    /// Per-direction IV length for classic stream ciphers and AEAD-2017;
    /// SS2022 uses this as the key/salt length in handshakes.
    pub fn iv_len(self) -> usize {
        match self {
            Self::Aes128Cfb
            | Self::Aes192Cfb
            | Self::Aes256Cfb
            | Self::Aes128Ctr
            | Self::Aes192Ctr
            | Self::Aes256Ctr => 16,
            Self::ChaCha20Ietf => 12,
            Self::XChaCha20 => 24,
            Self::None => 0,
            _ => self.key_len(),
        }
    }

    pub fn nonce_len(self) -> usize {
        match self {
            Self::XChaCha20IetfPoly1305 => 24,
            Self::None => 0,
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

/// AEAD cipher used by every Shadowsocks stream and UDP codec. The key
/// schedules are large (an AES-256-GCM instance is ~1 KiB), and one of these
/// is stored per direction of every stream and per UDP association, so the
/// schedules are boxed to keep the enum (and its containers) small.
enum AeadCipher {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
    ChaCha(Box<ChaCha20Poly1305>),
    XChaCha(Box<XChaCha20Poly1305>),
}

impl AeadCipher {
    fn new(method: SsMethod, subkey: &[u8]) -> Result<Self> {
        Ok(match method {
            SsMethod::Aes128Gcm | SsMethod::Ss2022Aes128Gcm => Self::Aes128(Box::new(
                Aes128Gcm::new_from_slice(subkey).context("bad AES-128-GCM key")?,
            )),
            SsMethod::Aes256Gcm | SsMethod::Ss2022Aes256Gcm => Self::Aes256(Box::new(
                Aes256Gcm::new_from_slice(subkey).context("bad AES-256-GCM key")?,
            )),
            SsMethod::ChaCha20IetfPoly1305 | SsMethod::Ss2022ChaCha20Poly1305 => Self::ChaCha(
                Box::new(ChaCha20Poly1305::new_from_slice(subkey).context("bad ChaCha20 key")?),
            ),
            SsMethod::XChaCha20IetfPoly1305 => Self::XChaCha(Box::new(
                XChaCha20Poly1305::new_from_slice(subkey).context("bad XChaCha20 key")?,
            )),
            other => bail!("{other:?} is not an AEAD method"),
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

#[derive(Clone)]
enum AesBlock {
    Aes128(Aes128),
    Aes192(Aes192),
    Aes256(Aes256),
}

impl AesBlock {
    fn new(key: &[u8]) -> Result<Self> {
        Ok(match key.len() {
            16 => Self::Aes128(
                <Aes128 as BlockKeyInit>::new_from_slice(key).context("bad AES-128 key")?,
            ),
            24 => Self::Aes192(
                <Aes192 as BlockKeyInit>::new_from_slice(key).context("bad AES-192 key")?,
            ),
            32 => Self::Aes256(
                <Aes256 as BlockKeyInit>::new_from_slice(key).context("bad AES-256 key")?,
            ),
            other => bail!("bad AES key length {other}"),
        })
    }

    fn encrypt_block(&self, block: &mut [u8; 16]) {
        match self {
            Self::Aes128(c) => c.encrypt_block(block.into()),
            Self::Aes192(c) => c.encrypt_block(block.into()),
            Self::Aes256(c) => c.encrypt_block(block.into()),
        }
    }

    fn decrypt_block(&self, block: &mut [u8; 16]) {
        match self {
            Self::Aes128(c) => c.decrypt_block(block.into()),
            Self::Aes192(c) => c.decrypt_block(block.into()),
            Self::Aes256(c) => c.decrypt_block(block.into()),
        }
    }
}

enum CtrStream {
    Aes128(Ctr128BE<Aes128>),
    Aes192(Ctr128BE<Aes192>),
    Aes256(Ctr128BE<Aes256>),
}

impl CtrStream {
    fn new(key: &[u8], iv: &[u8]) -> Result<Self> {
        Ok(match key.len() {
            16 => Self::Aes128(
                Ctr128BE::<Aes128>::new_from_slices(key, iv).context("bad AES-128-CTR key/IV")?,
            ),
            24 => Self::Aes192(
                Ctr128BE::<Aes192>::new_from_slices(key, iv).context("bad AES-192-CTR key/IV")?,
            ),
            32 => Self::Aes256(
                Ctr128BE::<Aes256>::new_from_slices(key, iv).context("bad AES-256-CTR key/IV")?,
            ),
            other => bail!("bad AES-CTR key length {other}"),
        })
    }

    fn apply(&mut self, data: &mut [u8]) {
        match self {
            Self::Aes128(c) => c.apply_keystream(data),
            Self::Aes192(c) => c.apply_keystream(data),
            Self::Aes256(c) => c.apply_keystream(data),
        }
    }
}

struct CfbStream {
    cipher: AesBlock,
    feedback: [u8; 16],
    keystream: [u8; 16],
    used: usize,
    decrypt: bool,
}

impl CfbStream {
    fn new(key: &[u8], iv: &[u8], decrypt: bool) -> Result<Self> {
        if iv.len() != 16 {
            bail!("bad AES-CFB IV length {}", iv.len());
        }
        let mut feedback = [0u8; 16];
        feedback.copy_from_slice(iv);
        Ok(Self {
            cipher: AesBlock::new(key)?,
            feedback,
            keystream: [0u8; 16],
            used: 16,
            decrypt,
        })
    }

    /// CFB-128 as used by Go's `cipher.NewCFBEncrypter` / `NewCFBDecrypter`.
    fn apply(&mut self, data: &mut [u8]) {
        let mut i = 0;
        while i < data.len() {
            if self.used == 16 {
                let mut ks = self.feedback;
                self.cipher.encrypt_block(&mut ks);
                self.keystream = ks;
                self.used = 0;
            }
            let n = std::cmp::min(16 - self.used, data.len() - i);
            for j in 0..n {
                let pos = self.used + j;
                if self.decrypt {
                    let c = data[i + j];
                    data[i + j] = c ^ self.keystream[pos];
                    self.feedback[pos] = c;
                } else {
                    let c = data[i + j] ^ self.keystream[pos];
                    data[i + j] = c;
                    self.feedback[pos] = c;
                }
            }
            self.used += n;
            i += n;
        }
    }
}

/// Stateful byte-stream cipher for Shadowsocks' legacy stream methods.
enum LegacyStreamCipher {
    Cfb(CfbStream),
    Ctr(CtrStream),
    ChaCha20(ChaCha20Stream),
    XChaCha20(XChaCha20Stream),
    None,
}

impl LegacyStreamCipher {
    fn new(method: SsMethod, key: &[u8], iv: &[u8], decrypt: bool) -> Result<Self> {
        match method {
            SsMethod::Aes128Cfb | SsMethod::Aes192Cfb | SsMethod::Aes256Cfb => {
                Ok(Self::Cfb(CfbStream::new(key, iv, decrypt)?))
            }
            SsMethod::Aes128Ctr | SsMethod::Aes192Ctr | SsMethod::Aes256Ctr => {
                Ok(Self::Ctr(CtrStream::new(key, iv)?))
            }
            SsMethod::ChaCha20Ietf => Ok(Self::ChaCha20(
                ChaCha20Stream::new_from_slices(key, iv).context("bad ChaCha20 key/IV")?,
            )),
            SsMethod::XChaCha20 => Ok(Self::XChaCha20(
                XChaCha20Stream::new_from_slices(key, iv).context("bad XChaCha20 key/IV")?,
            )),
            SsMethod::None => Ok(Self::None),
            other => bail!("{other:?} is not a legacy stream cipher"),
        }
    }

    fn apply(&mut self, data: &mut [u8]) {
        match self {
            Self::Cfb(c) => c.apply(data),
            Self::Ctr(c) => c.apply(data),
            Self::ChaCha20(c) => c.apply_keystream(data),
            Self::XChaCha20(c) => c.apply_keystream(data),
            Self::None => {}
        }
    }
}

/// Full-duplex Shadowsocks TCP framing for legacy stream ciphers. Each
/// direction starts with its sender's random IV, then plain XOR keystream.
struct LegacyStreamConn {
    inner: BoxStream,
    method: SsMethod,
    key: Vec<u8>,
    dec: Option<LegacyStreamCipher>,
    dec_iv: Vec<u8>,
    enc: Option<LegacyStreamCipher>,
    pending: Vec<u8>,
    pending_pos: usize,
}

impl LegacyStreamConn {
    fn new(inner: BoxStream, method: SsMethod, key: Vec<u8>) -> Self {
        let mut s = Self {
            inner,
            method,
            key,
            dec: None,
            dec_iv: Vec::with_capacity(method.iv_len()),
            enc: None,
            pending: Vec::new(),
            pending_pos: 0,
        };
        if method.iv_len() == 0 {
            s.dec = Some(LegacyStreamCipher::new(method, &s.key, &[], true).expect("none cipher"));
        }
        s
    }

    fn flush_pending(&mut self, cx: &mut TaskContext<'_>) -> Poll<Result<()>> {
        while self.pending_pos < self.pending.len() {
            let end = std::cmp::min(self.pending_pos + 16384, self.pending.len());
            match Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.pending_pos..end]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(anyhow!("write zero to Shadowsocks stream")))
                }
                Poll::Ready(Ok(n)) => self.pending_pos += n,
            }
        }
        self.pending.clear();
        self.pending_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn start_enc(&mut self) -> Result<()> {
        if self.enc.is_some() {
            return Ok(());
        }
        let iv_len = self.method.iv_len();
        let mut iv = vec![0u8; iv_len];
        rand::rngs::OsRng.fill_bytes(&mut iv);
        self.enc = Some(LegacyStreamCipher::new(self.method, &self.key, &iv, false)?);
        self.pending.extend_from_slice(&iv);
        Ok(())
    }
}

impl AsyncRead for LegacyStreamConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.as_mut().get_mut();
        loop {
            if this.dec.is_none() {
                let want = this.method.iv_len();
                let mut temp = vec![0u8; want - this.dec_iv.len()];
                let mut rb = ReadBuf::new(&mut temp);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = rb.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                "truncated Shadowsocks IV",
                            )));
                        }
                        this.dec_iv.extend_from_slice(&temp[..n]);
                        if this.dec_iv.len() == want {
                            match LegacyStreamCipher::new(
                                this.method,
                                &this.key,
                                &this.dec_iv,
                                true,
                            ) {
                                Ok(c) => this.dec = Some(c),
                                Err(e) => return Poll::Ready(Err(to_io(e))),
                            }
                        }
                        continue;
                    }
                }
            }
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            let before = buf.filled().len();
            match Pin::new(&mut this.inner).poll_read(cx, buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = buf.filled().len() - before;
                    if n > 0 {
                        let filled = buf.filled_mut();
                        let start = filled.len() - n;
                        if let Some(dec) = this.dec.as_mut() {
                            dec.apply(&mut filled[start..]);
                        }
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl AsyncWrite for LegacyStreamConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if this.pending_pos < this.pending.len() {
            match this.flush_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(to_io(e))),
                Poll::Ready(Ok(())) => {}
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Err(e) = this.start_enc() {
            return Poll::Ready(Err(to_io(e)));
        }
        let start = this.pending.len();
        this.pending.extend_from_slice(buf);
        if let Some(enc) = this.enc.as_mut() {
            enc.apply(&mut this.pending[start..]);
        }
        let _ = this.flush_pending(cx);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        let this = self.as_mut().get_mut();
        match this.flush_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(to_io(e))),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.as_mut().get_mut();
        match this.flush_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(to_io(e))),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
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

fn parse_2022_key(key: &str, key_len: usize) -> Result<Vec<u8>> {
    let raw = match B64.decode(key) {
        Ok(v) => v,
        Err(_) => key.as_bytes().to_vec(),
    };
    if raw.len() != key_len {
        bail!(
            "Shadowsocks 2022 key must be {} bytes (base64 or raw), got {}",
            key_len,
            raw.len()
        );
    }
    Ok(raw)
}

fn parse_2022_psks(method: SsMethod, password: &str) -> Result<Vec<Vec<u8>>> {
    if !method.is_2022() {
        bail!("not a Shadowsocks 2022 method");
    }
    let parts: Vec<&str> = password.split(':').collect();
    if parts.is_empty() || parts.iter().any(|p| p.is_empty()) {
        bail!("empty Shadowsocks 2022 PSK");
    }
    let list = parts
        .into_iter()
        .map(|p| parse_2022_key(p, method.key_len()))
        .collect::<Result<Vec<_>>>()?;
    if method == SsMethod::Ss2022ChaCha20Poly1305 && list.len() > 1 {
        bail!("Shadowsocks 2022 chacha20-poly1305 does not support multi-key PSK lists");
    }
    Ok(list)
}

fn master_key(method: SsMethod, password: &str) -> Result<Vec<u8>> {
    if method.is_2022() {
        return Ok(parse_2022_psks(method, password)?
            .pop()
            .expect("non-empty PSK list"));
    }
    if method == SsMethod::None {
        return Ok(Vec::new());
    }
    Ok(evp_bytes_to_key(password.as_bytes(), method.key_len()))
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

fn derive_identity_subkey(psk: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut material = Vec::with_capacity(psk.len() + salt.len());
    material.extend_from_slice(psk);
    material.extend_from_slice(salt);
    blake3::derive_key("shadowsocks 2022 identity subkey", &material)
}

fn user_psk_hash(psk: &[u8]) -> [u8; 16] {
    let hash = blake3::hash(psk);
    let mut out = [0u8; 16];
    out.copy_from_slice(&hash.as_bytes()[..16]);
    out
}

// ---------------------------------------------------------------------------
// UDP codecs (classic stream/AEAD and SIP022)

fn random_iv(len: usize) -> Vec<u8> {
    let mut iv = vec![0u8; len];
    rand::rngs::OsRng.fill_bytes(&mut iv);
    iv
}

fn random_u64_nonzero() -> u64 {
    loop {
        let mut b = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut b);
        let v = u64::from_be_bytes(b);
        if v != 0 {
            return v;
        }
    }
}

fn xchacha_udp(key: &[u8]) -> Result<XChaCha20Poly1305> {
    <XChaCha20Poly1305 as chacha20poly1305::KeyInit>::new_from_slice(key)
        .context("bad XChaCha20 UDP key")
}

fn classic_udp_seal(
    method: SsMethod,
    key: &[u8],
    target: &Target,
    payload: &[u8],
) -> Result<Vec<u8>> {
    let mut plain = encode_target_socks(target)?;
    plain.extend_from_slice(payload);
    if method == SsMethod::None {
        return Ok(plain);
    }
    let iv_len = method.iv_len();
    let iv = random_iv(iv_len);
    if method.is_aead_2017() {
        let subkey = derive_subkey(method, key, &iv);
        let aead = AeadCipher::new(method, &subkey[..method.key_len()])?;
        let nonce = vec![0u8; method.nonce_len()];
        let ciphertext = aead.seal(&nonce, &plain)?;
        let mut out = iv;
        out.extend_from_slice(&ciphertext);
        Ok(out)
    } else {
        let mut ciphertext = plain;
        let mut cipher = LegacyStreamCipher::new(method, key, &iv, false)?;
        cipher.apply(&mut ciphertext);
        let mut out = iv;
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }
}

fn classic_udp_open(method: SsMethod, key: &[u8], packet: &[u8]) -> Result<(Target, Vec<u8>)> {
    let plain = if method == SsMethod::None {
        packet.to_vec()
    } else {
        let iv_len = method.iv_len();
        if packet.len() <= iv_len {
            bail!("Shadowsocks UDP packet is too short");
        }
        let iv = &packet[..iv_len];
        if method.is_aead_2017() {
            let subkey = derive_subkey(method, key, iv);
            let aead = AeadCipher::new(method, &subkey[..method.key_len()])?;
            let nonce = vec![0u8; method.nonce_len()];
            aead.open(&nonce, &packet[iv_len..])?
        } else {
            let mut data = packet[iv_len..].to_vec();
            let mut cipher = LegacyStreamCipher::new(method, key, iv, true)?;
            cipher.apply(&mut data);
            data
        }
    };
    let (target, used) = parse_target_socks(&plain)?;
    Ok((target, plain[used..].to_vec()))
}

fn parse_ss2022_client_udp_body(plain: &[u8]) -> Result<(Target, Vec<u8>)> {
    if plain.len() < 11 || plain[0] != SS2022_HEADER_TYPE_CLIENT {
        bail!("bad Shadowsocks 2022 UDP client header");
    }
    let timestamp = u64::from_be_bytes(plain[1..9].try_into().unwrap());
    if !timestamp_ok(timestamp, now_secs()) {
        bail!("Shadowsocks 2022 UDP timestamp out of range");
    }
    let padding_len = u16::from_be_bytes([plain[9], plain[10]]) as usize;
    let mut offset = 11;
    if plain.len() < offset + padding_len {
        bail!("truncated Shadowsocks 2022 UDP padding");
    }
    offset += padding_len;
    let (target, used) = parse_target_socks(&plain[offset..])?;
    offset += used;
    Ok((target, plain[offset..].to_vec()))
}

fn parse_ss2022_server_udp_body(plain: &[u8], client_session_id: u64) -> Result<(Target, Vec<u8>)> {
    if plain.len() < 19 || plain[0] != SS2022_HEADER_TYPE_SERVER {
        bail!("bad Shadowsocks 2022 UDP server header");
    }
    let timestamp = u64::from_be_bytes(plain[1..9].try_into().unwrap());
    if !timestamp_ok(timestamp, now_secs()) {
        bail!("Shadowsocks 2022 UDP response timestamp out of range");
    }
    let echoed = u64::from_be_bytes(plain[9..17].try_into().unwrap());
    if echoed != client_session_id {
        bail!("Shadowsocks 2022 UDP client session mismatch");
    }
    let padding_len = u16::from_be_bytes([plain[17], plain[18]]) as usize;
    let mut offset = 19;
    if plain.len() < offset + padding_len {
        bail!("truncated Shadowsocks 2022 UDP response padding");
    }
    offset += padding_len;
    let (target, used) = parse_target_socks(&plain[offset..])?;
    offset += used;
    Ok((target, plain[offset..].to_vec()))
}

struct S2022ClientUdpState {
    method: SsMethod,
    psk_list: Vec<Vec<u8>>,
    final_psk: Vec<u8>,
    client_session_id: u64,
    next_packet_id: AtomicU64,
    client_body: Option<AeadCipher>,
    client_chacha: Option<XChaCha20Poly1305>,
}

impl S2022ClientUdpState {
    fn new(method: SsMethod, password: &str) -> Result<Self> {
        let psk_list = parse_2022_psks(method, password)?;
        let final_psk = psk_list.last().expect("non-empty PSK list").clone();
        let client_session_id = random_u64_nonzero();
        let (client_body, client_chacha) = if method == SsMethod::Ss2022ChaCha20Poly1305 {
            (None, Some(xchacha_udp(&final_psk)?))
        } else {
            let key = derive_subkey(method, &final_psk, &client_session_id.to_be_bytes());
            (
                Some(AeadCipher::new(method, &key[..method.key_len()])?),
                None,
            )
        };
        Ok(Self {
            method,
            psk_list,
            final_psk,
            client_session_id,
            next_packet_id: AtomicU64::new(0),
            client_body,
            client_chacha,
        })
    }

    fn encode(&self, target: &Target, payload: &[u8]) -> Result<Vec<u8>> {
        let packet_id = self.next_packet_id.fetch_add(1, Ordering::Relaxed);
        let mut addr = encode_target_socks(target)?;
        if self.method == SsMethod::Ss2022ChaCha20Poly1305 {
            let mut plain = Vec::with_capacity(16 + 11 + addr.len() + payload.len());
            plain.extend_from_slice(&self.client_session_id.to_be_bytes());
            plain.extend_from_slice(&packet_id.to_be_bytes());
            plain.push(SS2022_HEADER_TYPE_CLIENT);
            plain.extend_from_slice(&now_secs().to_be_bytes());
            plain.extend_from_slice(&0u16.to_be_bytes());
            plain.append(&mut addr);
            plain.extend_from_slice(payload);
            let nonce = random_iv(24);
            let cipher = self.client_chacha.as_ref().context("missing UDP cipher")?;
            let ciphertext = cipher
                .encrypt(nonce.as_slice().into(), plain.as_slice())
                .map_err(|_| anyhow!("Shadowsocks 2022 UDP encryption failed"))?;
            let mut out = nonce;
            out.extend_from_slice(&ciphertext);
            return Ok(out);
        }

        let mut raw_header = [0u8; 16];
        raw_header[..8].copy_from_slice(&self.client_session_id.to_be_bytes());
        raw_header[8..].copy_from_slice(&packet_id.to_be_bytes());
        let mut out = Vec::new();
        if self.psk_list.len() == 1 {
            let block = AesBlock::new(&self.final_psk)?;
            let mut encrypted = raw_header;
            block.encrypt_block(&mut encrypted);
            out.extend_from_slice(&encrypted);
        } else {
            let first = AesBlock::new(&self.psk_list[0])?;
            let mut encrypted = raw_header;
            first.encrypt_block(&mut encrypted);
            out.extend_from_slice(&encrypted);
            for i in 0..self.psk_list.len() - 1 {
                let mut eih = user_psk_hash(&self.psk_list[i + 1]);
                for k in 0..16 {
                    eih[k] ^= raw_header[k];
                }
                let block = AesBlock::new(&self.psk_list[i])?;
                block.encrypt_block(&mut eih);
                out.extend_from_slice(&eih);
            }
        }
        let mut plain = Vec::with_capacity(11 + addr.len() + payload.len());
        plain.push(SS2022_HEADER_TYPE_CLIENT);
        plain.extend_from_slice(&now_secs().to_be_bytes());
        plain.extend_from_slice(&0u16.to_be_bytes());
        plain.append(&mut addr);
        plain.extend_from_slice(payload);
        let cipher = self
            .client_body
            .as_ref()
            .context("missing UDP body cipher")?;
        let ciphertext = cipher.seal(raw_header[4..16].try_into().unwrap(), &plain)?;
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    fn decode(&self, packet: &[u8]) -> Result<(Target, Vec<u8>)> {
        if self.method == SsMethod::Ss2022ChaCha20Poly1305 {
            if packet.len() < 24 + 16 + 19 {
                bail!("Shadowsocks 2022 UDP packet is too short");
            }
            let nonce = &packet[..24];
            let cipher = self.client_chacha.as_ref().context("missing UDP cipher")?;
            let plain = cipher
                .decrypt(nonce.into(), &packet[24..])
                .map_err(|_| anyhow!("Shadowsocks 2022 UDP response authentication failed"))?;
            if plain.len() < 16 + 19 {
                bail!("Shadowsocks 2022 UDP response is too short");
            }
            return parse_ss2022_server_udp_body(&plain[16..], self.client_session_id);
        }

        if packet.len() < 16 + 16 + 19 {
            bail!("Shadowsocks 2022 UDP packet is too short");
        }
        let block = AesBlock::new(&self.final_psk)?;
        let mut raw_header = [0u8; 16];
        raw_header.copy_from_slice(&packet[..16]);
        block.decrypt_block(&mut raw_header);
        let server_session_id: [u8; 8] = raw_header[..8].try_into().unwrap();
        let key = derive_subkey(self.method, &self.final_psk, &server_session_id);
        let aead = AeadCipher::new(self.method, &key[..self.method.key_len()])?;
        let plain = aead.open(raw_header[4..16].try_into().unwrap(), &packet[16..])?;
        parse_ss2022_server_udp_body(&plain, self.client_session_id)
    }
}

struct S2022ServerUdpSession {
    method: SsMethod,
    server_session_id: u64,
    next_packet_id: u64,
    highest_client_packet: u64,
    seen_client_packets: HashSet<u64>,
    block: Option<AesBlock>,
    body: Option<AeadCipher>,
    chacha: Option<XChaCha20Poly1305>,
}

impl S2022ServerUdpSession {
    fn new(method: SsMethod, user_key: &[u8]) -> Result<Self> {
        let server_session_id = random_u64_nonzero();
        let (block, body, chacha) = if method == SsMethod::Ss2022ChaCha20Poly1305 {
            (None, None, Some(xchacha_udp(user_key)?))
        } else {
            let block = AesBlock::new(user_key)?;
            let key = derive_subkey(method, user_key, &server_session_id.to_be_bytes());
            let body = AeadCipher::new(method, &key[..method.key_len()])?;
            (Some(block), Some(body), None)
        };
        Ok(Self {
            method,
            server_session_id,
            next_packet_id: 0,
            highest_client_packet: 0,
            seen_client_packets: HashSet::new(),
            block,
            body,
            chacha,
        })
    }

    fn accept_client_packet_id(&mut self, packet_id: u64) -> bool {
        if packet_id > self.highest_client_packet {
            self.highest_client_packet = packet_id;
        }
        if self.highest_client_packet.saturating_sub(packet_id) >= 2048 {
            return false;
        }
        if !self.seen_client_packets.insert(packet_id) {
            return false;
        }
        if self.seen_client_packets.len() > 4096 {
            let cutoff = self.highest_client_packet.saturating_sub(2048);
            self.seen_client_packets.retain(|id| *id >= cutoff);
        }
        true
    }

    fn encode_reply(
        &mut self,
        client_session_id: u64,
        target: &Target,
        payload: &[u8],
    ) -> Result<Vec<u8>> {
        let packet_id = self.next_packet_id;
        self.next_packet_id = self.next_packet_id.wrapping_add(1);
        let addr = encode_target_socks(target)?;
        if self.method == SsMethod::Ss2022ChaCha20Poly1305 {
            let mut plain = Vec::with_capacity(16 + 19 + addr.len() + payload.len());
            plain.extend_from_slice(&self.server_session_id.to_be_bytes());
            plain.extend_from_slice(&packet_id.to_be_bytes());
            plain.push(SS2022_HEADER_TYPE_SERVER);
            plain.extend_from_slice(&now_secs().to_be_bytes());
            plain.extend_from_slice(&client_session_id.to_be_bytes());
            plain.extend_from_slice(&0u16.to_be_bytes());
            plain.extend_from_slice(&addr);
            plain.extend_from_slice(payload);
            let nonce = random_iv(24);
            let cipher = self.chacha.as_ref().context("missing UDP cipher")?;
            let ciphertext = cipher
                .encrypt(nonce.as_slice().into(), plain.as_slice())
                .map_err(|_| anyhow!("Shadowsocks 2022 UDP encryption failed"))?;
            let mut out = nonce;
            out.extend_from_slice(&ciphertext);
            return Ok(out);
        }

        let mut raw_header = [0u8; 16];
        raw_header[..8].copy_from_slice(&self.server_session_id.to_be_bytes());
        raw_header[8..].copy_from_slice(&packet_id.to_be_bytes());
        let mut encrypted = raw_header;
        self.block
            .as_ref()
            .context("missing UDP header cipher")?
            .encrypt_block(&mut encrypted);
        let mut body = Vec::with_capacity(19 + addr.len() + payload.len());
        body.push(SS2022_HEADER_TYPE_SERVER);
        body.extend_from_slice(&now_secs().to_be_bytes());
        body.extend_from_slice(&client_session_id.to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes());
        body.extend_from_slice(&addr);
        body.extend_from_slice(payload);
        let ciphertext = self
            .body
            .as_ref()
            .context("missing UDP body cipher")?
            .seal(raw_header[4..16].try_into().unwrap(), &body)?;
        let mut out = encrypted.to_vec();
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }
}

#[derive(Clone)]
enum SsUdpReplyInner {
    Classic {
        method: SsMethod,
        key: Vec<u8>,
    },
    S2022 {
        client_session_id: u64,
        session: Arc<Mutex<S2022ServerUdpSession>>,
    },
    /// The reply is already in wire format for the client (Shadowsocks 2022
    /// relay: the next hop encrypted it with the user PSK).
    Passthrough,
}

/// Context needed to encrypt a reply datagram for the user that sent a request.
#[derive(Clone)]
pub struct SsUdpReply {
    inner: SsUdpReplyInner,
}

impl SsUdpReply {
    pub fn session_tag(&self) -> u64 {
        match &self.inner {
            SsUdpReplyInner::Classic { .. } | SsUdpReplyInner::Passthrough => 0,
            SsUdpReplyInner::S2022 {
                client_session_id, ..
            } => *client_session_id,
        }
    }

    pub fn encode(&self, target: &Target, payload: &[u8]) -> Result<Vec<u8>> {
        match &self.inner {
            SsUdpReplyInner::Classic { method, key } => {
                classic_udp_seal(*method, key, target, payload)
            }
            SsUdpReplyInner::S2022 {
                client_session_id,
                session,
            } => session
                .lock()
                .unwrap()
                .encode_reply(*client_session_id, target, payload),
            SsUdpReplyInner::Passthrough => Ok(payload.to_vec()),
        }
    }

    /// Stable key fragment for grouping replies that must use the same encoder.
    pub fn flow_tag(&self) -> Vec<u8> {
        match &self.inner {
            SsUdpReplyInner::Classic { method, key } => {
                let mut tag = vec![*method as u8];
                tag.extend_from_slice(key);
                tag
            }
            SsUdpReplyInner::S2022 {
                client_session_id,
                session,
            } => {
                let mut tag = (Arc::as_ptr(session) as usize).to_be_bytes().to_vec();
                tag.extend_from_slice(&client_session_id.to_be_bytes());
                tag
            }
            SsUdpReplyInner::Passthrough => Vec::new(),
        }
    }
}

pub struct SsUdpServerPacket {
    pub target: Target,
    pub payload: Vec<u8>,
    pub reply: SsUdpReply,
    /// Email of the user that authenticated the datagram, when the inbound
    /// has a user table and the matched user has a non-empty email. `None` for
    /// single-user modes (`ClassicStream`, `Ss2022Single`) and for users
    /// configured without an email.
    pub email: Option<String>,
}

/// Parameters for [`SsInbound::decode_2022_udp`], grouped to keep the
/// function signature within clippy's argument limit.
struct DecodeUdpParams<'a> {
    peer: SocketAddr,
    method: SsMethod,
    user_key: &'a [u8],
    packet: &'a [u8],
    decrypted_header: Option<[u8; 16]>,
    multi_user: bool,
    email: Option<String>,
}

enum SsUdpClientInner {
    Classic {
        method: SsMethod,
        key: Vec<u8>,
    },
    /// `S2022ClientUdpState` embeds an AEAD key schedule and the PSK list;
    /// boxing it keeps `SsUdpClient` (one per UDP association) small.
    S2022(Box<S2022ClientUdpState>),
}

/// Per-association Shadowsocks UDP client state.
pub struct SsUdpClient {
    inner: SsUdpClientInner,
}

impl SsUdpClient {
    pub fn new(method: SsMethod, password: &str) -> Result<Self> {
        let inner = if method.is_2022() {
            SsUdpClientInner::S2022(Box::new(S2022ClientUdpState::new(method, password)?))
        } else {
            SsUdpClientInner::Classic {
                method,
                key: master_key(method, password)?,
            }
        };
        Ok(Self { inner })
    }

    pub fn encode(&self, target: &Target, payload: &[u8]) -> Result<Vec<u8>> {
        match &self.inner {
            SsUdpClientInner::Classic { method, key } => {
                classic_udp_seal(*method, key, target, payload)
            }
            SsUdpClientInner::S2022(state) => state.encode(target, payload),
        }
    }

    pub fn decode(&self, packet: &[u8]) -> Result<(Target, Vec<u8>)> {
        match &self.inner {
            SsUdpClientInner::Classic { method, key } => classic_udp_open(*method, key, packet),
            SsUdpClientInner::S2022(state) => state.decode(packet),
        }
    }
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
    std::io::Error::other(e.to_string())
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
                return Poll::Ready(Err(std::io::Error::other(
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

#[derive(Clone)]
struct ClassicUser {
    method: SsMethod,
    key: Vec<u8>,
    email: String,
}

/// One user of a Shadowsocks 2022 multi-user inbound: the BLAKE3 hash of the
/// user's PSK (what the EIH decrypts to), the PSK itself, and the email used
/// for per-user attribution and `UserStore`.
#[derive(Clone)]
struct Ss2022User {
    hash: [u8; 16],
    key: Vec<u8>,
    email: String,
}

enum SsInboundMode {
    /// Classic AEAD-2017 (including a single AEAD user). The user table lives
    /// in `SsDynamicUsers::classic_aead` so that users from the configuration
    /// and users added through `UserStore` share one live table.
    ClassicAead,
    ClassicStream {
        method: SsMethod,
        key: Vec<u8>,
    },
    Ss2022Single {
        method: SsMethod,
        key: Vec<u8>,
    },
    /// Shadowsocks 2022 multi-user (AES methods). The user table lives in
    /// `SsDynamicUsers::s2022_multi`, one table for configured and dynamic
    /// users.
    Ss2022Multi {
        method: SsMethod,
        master_key: Vec<u8>,
    },
    /// Shadowsocks 2022 relay server: `clients[].address`/`port` name the
    /// next hop; the EIH of each request identifies the user PSK and the
    /// relay forwards the request (minus its own EIH) to that destination.
    Ss2022Relay {
        method: SsMethod,
        relay_key: Vec<u8>,
        destinations: Vec<RelayDestination>,
    },
}

#[derive(Clone)]
struct RelayDestination {
    hash: [u8; 16],
    key: Vec<u8>,
    target: Target,
    email: String,
}

/// Key of the Shadowsocks 2022 UDP session table: the client's socket address,
/// the user PSK in use, and the client session id from the packet header.
type SsUdpSessionKey = (SocketAddr, Vec<u8>, u64);

/// Live Shadowsocks 2022 UDP sessions, one entry per `(peer, user PSK, client
/// session id)`.
type SsUdpSessions = HashMap<SsUdpSessionKey, Arc<Mutex<S2022ServerUdpSession>>>;

pub struct SsInbound {
    mode: SsInboundMode,
    replay: Mutex<HashMap<Vec<u8>, Instant>>,
    udp_sessions: Mutex<SsUdpSessions>,
    /// Live user tables: users from the configuration plus users added at
    /// runtime through the P4 `HandlerService.AddUser` path.
    dynamic: SsDynamicUsers,
    /// Method used for users added without an explicit method: the inbound's
    /// single configured method (single-user inbounds, Shadowsocks 2022
    /// multi-user, relay, and classic AEAD lists whose users all share one
    /// method). `None` for classic AEAD lists that mix methods.
    default_method: Option<SsMethod>,
}

#[derive(Default)]
struct SsDynamicUsers {
    classic_aead: RwLock<Vec<ClassicUser>>,
    s2022_multi: RwLock<Vec<Ss2022User>>,
}

/// `Some(email)` for a non-empty email, `None` for the empty placeholder used
/// by single-user inbounds and users configured without an email.
fn email_opt(email: &str) -> Option<String> {
    if email.is_empty() {
        None
    } else {
        Some(email.to_owned())
    }
}

impl SsInbound {
    /// Builds an inbound around the given live user tables.
    fn with_users(mode: SsInboundMode, classic: Vec<ClassicUser>, s2022: Vec<Ss2022User>) -> Self {
        let default_method = match &mode {
            // A classic AEAD list has a default only when every user uses the
            // same method; a mixed list needs the method on every AddUser.
            SsInboundMode::ClassicAead => classic
                .first()
                .map(|user| user.method)
                .filter(|first| classic.iter().all(|user| user.method == *first)),
            SsInboundMode::ClassicStream { method, .. }
            | SsInboundMode::Ss2022Single { method, .. }
            | SsInboundMode::Ss2022Multi { method, .. }
            | SsInboundMode::Ss2022Relay { method, .. } => Some(*method),
        };
        Self {
            mode,
            replay: Mutex::new(HashMap::new()),
            udp_sessions: Mutex::new(HashMap::new()),
            dynamic: SsDynamicUsers {
                classic_aead: RwLock::new(classic),
                s2022_multi: RwLock::new(s2022),
            },
            default_method,
        }
    }

    /// Single-user inbound (classic AEAD, legacy stream cipher, or SS2022).
    pub fn new(method: SsMethod, password: &str) -> Result<Self> {
        let key = if method.is_2022() {
            parse_2022_key(password, method.key_len())?
        } else {
            master_key(method, password)?
        };
        if method.is_2022() {
            Ok(Self::with_users(
                SsInboundMode::Ss2022Single { method, key },
                Vec::new(),
                Vec::new(),
            ))
        } else if method.is_aead_2017() {
            Ok(Self::with_users(
                SsInboundMode::ClassicAead,
                vec![ClassicUser {
                    method,
                    key,
                    email: String::new(),
                }],
                Vec::new(),
            ))
        } else {
            Ok(Self::with_users(
                SsInboundMode::ClassicStream { method, key },
                Vec::new(),
                Vec::new(),
            ))
        }
    }

    /// Classic Shadowsocks `clients` list. AEAD-2017 entries may each have a
    /// different method and password; non-AEAD stream ciphers are single-user.
    /// Configured users have no email; use [`Self::new_multi_with_emails`] to
    /// attach one to each user.
    pub fn new_multi(users: &[(SsMethod, String)]) -> Result<Self> {
        let users: Vec<(SsMethod, String, String)> = users
            .iter()
            .map(|(method, password)| (*method, password.clone(), String::new()))
            .collect();
        Self::new_multi_with_emails(&users)
    }

    /// Classic Shadowsocks `clients` list with per-user emails: `users` holds
    /// `(method, password, email)` entries. The emails are returned on
    /// [`Accepted::email`] and listed by `UserStore::user_emails`, so per-user
    /// traffic counters and access-log `email:` fields work for configured
    /// users as well.
    pub fn new_multi_with_emails(users: &[(SsMethod, String, String)]) -> Result<Self> {
        if users.is_empty() {
            bail!("Shadowsocks inbound requires at least one user");
        }
        if users.len() == 1 && !users[0].0.is_aead_2017() {
            // A single legacy stream cipher (or "none") keeps the fixed-key
            // single-user path and has no user table, hence no email.
            return Self::new(users[0].0, &users[0].1);
        }
        if users.iter().any(|(m, _, _)| m.is_2022()) {
            bail!("Shadowsocks 2022 multi-user must use the 2022 multi-user constructor");
        }
        if users.iter().any(|(m, _, _)| !m.is_aead_2017()) {
            bail!(
                "Shadowsocks legacy stream ciphers and \"none\" only support one user per inbound"
            );
        }
        let mut parsed = Vec::with_capacity(users.len());
        for (method, password, email) in users {
            parsed.push(ClassicUser {
                method: *method,
                key: master_key(*method, password)?,
                email: email.clone(),
            });
        }
        Ok(Self::with_users(
            SsInboundMode::ClassicAead,
            parsed,
            Vec::new(),
        ))
    }

    /// Shadowsocks 2022 multi-user inbound: `master_password` is the server
    /// PSK shared with the client and every user has its own PSK.
    /// Configured users have no email; use
    /// [`Self::new_2022_multi_with_emails`] to attach one to each user.
    pub fn new_2022_multi(
        method: SsMethod,
        master_password: &str,
        user_passwords: &[String],
    ) -> Result<Self> {
        let users: Vec<(String, String)> = user_passwords
            .iter()
            .map(|password| (password.clone(), String::new()))
            .collect();
        Self::new_2022_multi_with_emails(method, master_password, &users)
    }

    /// Shadowsocks 2022 multi-user inbound with per-user emails: `users` holds
    /// `(user PSK, email)` entries. `master_password` is the server PSK shared
    /// with the clients; each user PSK is the key the client's EIH resolves to.
    pub fn new_2022_multi_with_emails(
        method: SsMethod,
        master_password: &str,
        users: &[(String, String)],
    ) -> Result<Self> {
        if !method.is_2022() || method == SsMethod::Ss2022ChaCha20Poly1305 {
            bail!("Shadowsocks 2022 multi-user supports only the AES BLAKE3 methods");
        }
        let master_key = parse_2022_key(master_password, method.key_len())?;
        let mut parsed = Vec::with_capacity(users.len());
        for (password, email) in users {
            let key = parse_2022_key(password, method.key_len())?;
            parsed.push(Ss2022User {
                hash: user_psk_hash(&key),
                key,
                email: email.clone(),
            });
        }
        if parsed.is_empty() {
            bail!("Shadowsocks 2022 multi-user requires at least one user");
        }
        Ok(Self::with_users(
            SsInboundMode::Ss2022Multi { method, master_key },
            Vec::new(),
            parsed,
        ))
    }

    /// Shadowsocks 2022 relay server (`clients[].address`): each client entry
    /// carries the next hop's address/port and the user PSK that the next hop
    /// expects. Only AES BLAKE3 methods are supported (as in Xray).
    pub fn new_2022_relay(
        method: SsMethod,
        relay_password: &str,
        users: &[(String, Target, String)],
    ) -> Result<Self> {
        if !method.is_2022() || method == SsMethod::Ss2022ChaCha20Poly1305 {
            bail!("Shadowsocks 2022 relay supports only the AES BLAKE3 methods");
        }
        let relay_key = parse_2022_key(relay_password, method.key_len())?;
        if users.is_empty() {
            bail!("Shadowsocks 2022 relay requires at least one client destination");
        }
        let mut destinations = Vec::with_capacity(users.len());
        for (password, target, email) in users {
            let key = parse_2022_key(password, method.key_len())?;
            destinations.push(RelayDestination {
                hash: user_psk_hash(&key),
                key,
                target: target.clone(),
                email: email.clone(),
            });
        }
        Ok(Self::with_users(
            SsInboundMode::Ss2022Relay {
                method,
                relay_key,
                destinations,
            },
            Vec::new(),
            Vec::new(),
        ))
    }

    /// Adds a dynamic user (P4 `HandlerService.AddUser`). Supported on
    /// classic AEAD multi-user inbounds (AEAD-2017 methods) and Shadowsocks
    /// 2022 multi-user inbounds (AES methods, `user.method` must match or be
    /// omitted). `user.secret` is the password / user PSK. On a classic AEAD
    /// inbound a request without `user.method` (XrayR-rs sends only `password`
    /// plus an optional `cipher_type` for `shadowsocks.Account`) uses the
    /// inbound's single configured method.
    pub fn add_user(&self, _tag: &str, user: &crate::protocol::users::DynamicUser) -> Result<()> {
        match &self.mode {
            SsInboundMode::ClassicAead => {
                let method = match user.method.as_deref() {
                    Some(name) => SsMethod::parse(name)?,
                    None => self
                        .default_method
                        .context("Shadowsocks classic multi-user requires a method")?,
                };
                if !method.is_aead_2017() {
                    let requested = user
                        .method
                        .clone()
                        .unwrap_or_else(|| format!("{method:?}"));
                    bail!(
                        "Shadowsocks classic multi-user only supports AEAD-2017 methods (got \"{requested}\")"
                    );
                }
                let key = master_key(method, &user.secret)?;
                let mut users = self.dynamic.classic_aead.write().unwrap();
                if users.iter().any(|u| u.email == user.email) {
                    bail!("Shadowsocks user \"{}\" already exists", user.email);
                }
                users.push(ClassicUser {
                    method,
                    key,
                    email: user.email.clone(),
                });
                Ok(())
            }
            SsInboundMode::Ss2022Multi { method, .. } => {
                if let Some(name) = user.method.as_deref() {
                    let parsed = SsMethod::parse(name)?;
                    if parsed != *method {
                        bail!(
                            "Shadowsocks 2022 multi-user method must match the inbound method"
                        );
                    }
                }
                let key = parse_2022_key(&user.secret, method.key_len())?;
                let mut users = self.dynamic.s2022_multi.write().unwrap();
                if users.iter().any(|u| u.email == user.email) {
                    bail!("Shadowsocks user \"{}\" already exists", user.email);
                }
                users.push(Ss2022User {
                    hash: user_psk_hash(&key),
                    key,
                    email: user.email.clone(),
                });
                Ok(())
            }
            _ => bail!(
                "this Shadowsocks inbound does not support dynamic users (only classic AEAD multi-user and 2022 multi-user inbounds do)"
            ),
        }
    }

    pub fn remove_user(&self, _tag: &str, email: &str) -> Result<()> {
        let before = {
            let mut users = self.dynamic.classic_aead.write().unwrap();
            let before = users.len();
            users.retain(|u| u.email != email);
            before - users.len()
        };
        let removed_2022 = {
            let mut users = self.dynamic.s2022_multi.write().unwrap();
            let before = users.len();
            users.retain(|u| u.email != email);
            before - users.len()
        };
        if before == 0 && removed_2022 == 0 {
            bail!("Shadowsocks user \"{email}\" not found");
        }
        Ok(())
    }

    pub fn user_emails(&self, _tag: &str) -> Vec<String> {
        let mut emails: Vec<String> = self
            .dynamic
            .classic_aead
            .read()
            .unwrap()
            .iter()
            .filter(|u| !u.email.is_empty())
            .map(|u| u.email.clone())
            .collect();
        emails.extend(
            self.dynamic
                .s2022_multi
                .read()
                .unwrap()
                .iter()
                .filter(|u| !u.email.is_empty())
                .map(|u| u.email.clone()),
        );
        emails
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
        let (method, master_key, multi_user) = match &self.mode {
            SsInboundMode::Ss2022Single { method, key } => (*method, key.clone(), false),
            SsInboundMode::Ss2022Multi { method, master_key } => {
                (*method, master_key.clone(), true)
            }
            _ => bail!("inbound is not Shadowsocks 2022"),
        };
        let mut client_salt = vec![0u8; method.key_len()];
        stream
            .read_exact(&mut client_salt)
            .await
            .context("read Shadowsocks 2022 salt")?;
        if !self.check_salt(&client_salt) {
            bail!("replayed Shadowsocks 2022 salt");
        }
        let mut email: Option<String> = None;
        let user_key = if multi_user {
            let users: Vec<Ss2022User> = self.dynamic.s2022_multi.read().unwrap().clone();
            let mut eih = [0u8; 16];
            stream
                .read_exact(&mut eih)
                .await
                .context("read Shadowsocks 2022 EIH")?;
            let identity = derive_identity_subkey(&master_key, &client_salt);
            let block = AesBlock::new(&identity[..method.key_len()])?;
            block.decrypt_block(&mut eih);
            let hash: [u8; 16] = eih;
            let user = users
                .iter()
                .find(|u| u.hash == hash)
                .context("unknown Shadowsocks 2022 user")?;
            email = email_opt(&user.email);
            user.key.clone()
        } else {
            master_key
        };
        let aead = ss2022_aead(method, &user_key, &client_salt)?;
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
            method,
            key: user_key,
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
            email,
        })
    }

    pub async fn accept(&self, stream: BoxStream) -> Result<Accepted> {
        let (method, key) = match &self.mode {
            SsInboundMode::ClassicAead => {
                let mut prefix = vec![0u8; 50];
                let mut stream = stream;
                stream
                    .read_exact(&mut prefix)
                    .await
                    .context("read Shadowsocks AEAD handshake")?;
                // One live table: configured users followed by dynamic ones.
                let users: Vec<ClassicUser> = self.dynamic.classic_aead.read().unwrap().clone();
                let mut matched = None;
                for user in users.iter() {
                    let iv_len = user.method.iv_len();
                    if prefix.len() < iv_len + 18 {
                        continue;
                    }
                    let subkey = derive_subkey(user.method, &user.key, &prefix[..iv_len]);
                    let Ok(aead) = AeadCipher::new(user.method, &subkey[..user.method.key_len()])
                    else {
                        continue;
                    };
                    let nonce = vec![0u8; user.method.nonce_len()];
                    if let Ok(len_plain) = aead.open(&nonce, &prefix[iv_len..iv_len + 18]) {
                        if len_plain.len() == 2 {
                            matched = Some(user.clone());
                            break;
                        }
                    }
                }
                let user = matched.context("no matching Shadowsocks AEAD user")?;
                let email = email_opt(&user.email);
                let prefixed: BoxStream = Box::new(PrefixedStream::new(prefix, stream));
                let mut ss = SsStream::new(prefixed, user.method, user.key, None);
                let target = read_target_socks(&mut ss)
                    .await
                    .context("decode Shadowsocks AEAD target")?;
                return Ok(Accepted {
                    target,
                    stream: Box::new(ss),
                    session: InboundSession::Plain,
                    early_data: Vec::new(),
                    email,
                });
            }
            SsInboundMode::ClassicStream { method, key } => (*method, key.clone()),
            SsInboundMode::Ss2022Relay { .. } => return self.accept_2022_relay(stream).await,
            _ => return self.accept_2022(stream).await,
        };
        let mut conn = LegacyStreamConn::new(stream, method, key);
        let target = read_target_socks(&mut conn)
            .await
            .context("decode Shadowsocks target")?;
        Ok(Accepted {
            target,
            stream: Box::new(conn),
            session: InboundSession::Plain,
            early_data: Vec::new(),
            // Legacy stream ciphers are single-user: attribution falls back to
            // the inbound's `single_user_email` in core.
            email: None,
        })
    }

    /// Reads the outer EIH of a Shadowsocks 2022 relay request, maps it to the
    /// configured next hop and returns the salt as early data: the next hop
    /// expects `salt || fixed || var` and the bytes after the EIH are exactly
    /// `fixed || var` (still encrypted with the user PSK).
    async fn accept_2022_relay(&self, mut stream: BoxStream) -> Result<Accepted> {
        let SsInboundMode::Ss2022Relay {
            method,
            relay_key,
            destinations,
        } = &self.mode
        else {
            bail!("inbound is not a Shadowsocks 2022 relay");
        };
        let mut prefix = vec![0u8; method.key_len() + 16];
        stream
            .read_exact(&mut prefix)
            .await
            .context("read Shadowsocks 2022 relay EIH")?;
        let salt = prefix[..method.key_len()].to_vec();
        let identity = derive_identity_subkey(relay_key, &salt);
        let block = AesBlock::new(&identity[..method.key_len()])?;
        let mut hash = [0u8; 16];
        hash.copy_from_slice(&prefix[method.key_len()..]);
        block.decrypt_block(&mut hash);
        let dest = destinations
            .iter()
            .find(|d| d.hash == hash)
            .context("unknown Shadowsocks 2022 relay user")?;
        tracing::debug!(target = %dest.target, email = %dest.email, "Shadowsocks 2022 relay");
        // SIP022 §3.1.3: the next hop expects salt and the fixed-length
        // request header in one read, so forward both in one write (early
        // data). The rest of the client stream (variable header and payload)
        // is relayed unchanged.
        const FIXED_HEADER_LEN: usize = 11 + TAG_LEN;
        let mut fixed = vec![0u8; FIXED_HEADER_LEN];
        stream
            .read_exact(&mut fixed)
            .await
            .context("read Shadowsocks 2022 relay fixed header")?;
        let mut early_data = salt;
        early_data.extend_from_slice(&fixed);
        Ok(Accepted {
            target: dest.target.clone(),
            stream,
            session: InboundSession::Plain,
            early_data,
            email: email_opt(&dest.email),
        })
    }

    /// Decodes one client UDP datagram using the inbound's live user table.
    /// The packet carries the email of the matched user (when it has one) so
    /// that the core can attribute the datagram and its replies.
    pub fn decode_udp_packet(&self, peer: SocketAddr, packet: &[u8]) -> Result<SsUdpServerPacket> {
        match &self.mode {
            SsInboundMode::ClassicAead => {
                let users: Vec<ClassicUser> = self.dynamic.classic_aead.read().unwrap().clone();
                let mut last_error = None;
                for user in users.iter() {
                    match classic_udp_open(user.method, &user.key, packet) {
                        Ok((target, payload)) => {
                            return Ok(SsUdpServerPacket {
                                target,
                                payload,
                                email: email_opt(&user.email),
                                reply: SsUdpReply {
                                    inner: SsUdpReplyInner::Classic {
                                        method: user.method,
                                        key: user.key.clone(),
                                    },
                                },
                            });
                        }
                        Err(e) => last_error = Some(e),
                    }
                }
                Err(last_error.unwrap_or_else(|| anyhow!("no matching Shadowsocks AEAD user")))
            }
            SsInboundMode::ClassicStream { method, key } => {
                let (target, payload) = classic_udp_open(*method, key, packet)?;
                Ok(SsUdpServerPacket {
                    target,
                    payload,
                    email: None,
                    reply: SsUdpReply {
                        inner: SsUdpReplyInner::Classic {
                            method: *method,
                            key: key.clone(),
                        },
                    },
                })
            }
            SsInboundMode::Ss2022Single { method, key } => self.decode_2022_udp(DecodeUdpParams {
                peer,
                method: *method,
                user_key: key,
                packet,
                decrypted_header: None,
                multi_user: false,
                email: None,
            }),
            SsInboundMode::Ss2022Multi { method, master_key } => {
                if packet.len() < 32 {
                    bail!("Shadowsocks 2022 multi-user UDP packet is too short");
                }
                let master = AesBlock::new(&master_key[..method.key_len()])?;
                let mut raw = [0u8; 16];
                raw.copy_from_slice(&packet[..16]);
                master.decrypt_block(&mut raw);
                let mut eih = [0u8; 16];
                eih.copy_from_slice(&packet[16..32]);
                master.decrypt_block(&mut eih);
                for k in 0..16 {
                    eih[k] ^= raw[k];
                }
                let users: Vec<Ss2022User> = self.dynamic.s2022_multi.read().unwrap().clone();
                let user = users
                    .iter()
                    .find(|u| u.hash == eih)
                    .context("unknown Shadowsocks 2022 UDP user")?;
                let key = user.key.clone();
                let email = email_opt(&user.email);
                self.decode_2022_udp(DecodeUdpParams {
                    peer,
                    method: *method,
                    user_key: &key,
                    packet,
                    decrypted_header: Some(raw),
                    multi_user: true,
                    email,
                })
            }
            SsInboundMode::Ss2022Relay {
                method,
                relay_key,
                destinations,
            } => {
                if packet.len() < 32 {
                    bail!("Shadowsocks 2022 relay UDP packet is too short");
                }
                let relay_block = AesBlock::new(&relay_key[..method.key_len()])?;
                let mut raw_header = [0u8; 16];
                raw_header.copy_from_slice(&packet[..16]);
                relay_block.decrypt_block(&mut raw_header);
                let mut eih = [0u8; 16];
                eih.copy_from_slice(&packet[16..32]);
                relay_block.decrypt_block(&mut eih);
                for k in 0..16 {
                    eih[k] ^= raw_header[k];
                }
                let dest = destinations
                    .iter()
                    .find(|d| d.hash == eih)
                    .context("unknown Shadowsocks 2022 relay UDP user")?;
                // Strip the outer EIH and re-encrypt the packet header with
                // the next hop's PSK, producing a plain single-user packet.
                let dest_block = AesBlock::new(&dest.key[..method.key_len()])?;
                let mut new_header = raw_header;
                dest_block.encrypt_block(&mut new_header);
                let mut forwarded = Vec::with_capacity(packet.len() - 16);
                forwarded.extend_from_slice(&new_header);
                forwarded.extend_from_slice(&packet[32..]);
                Ok(SsUdpServerPacket {
                    target: dest.target.clone(),
                    payload: forwarded,
                    email: email_opt(&dest.email),
                    reply: SsUdpReply {
                        inner: SsUdpReplyInner::Passthrough,
                    },
                })
            }
        }
    }

    fn decode_2022_udp(&self, params: DecodeUdpParams<'_>) -> Result<SsUdpServerPacket> {
        let DecodeUdpParams {
            peer,
            method,
            user_key,
            packet,
            decrypted_header,
            multi_user,
            email,
        } = params;
        let (client_session_id, packet_id, body_plain) =
            if method == SsMethod::Ss2022ChaCha20Poly1305 {
                if packet.len() < 24 + 16 + 11 {
                    bail!("Shadowsocks 2022 UDP packet is too short");
                }
                let cipher = xchacha_udp(user_key)?;
                let plain = cipher
                    .decrypt((&packet[..24]).into(), &packet[24..])
                    .map_err(|_| anyhow!("Shadowsocks 2022 UDP authentication failed"))?;
                if plain.len() < 16 + 11 {
                    bail!("Shadowsocks 2022 UDP plaintext is too short");
                }
                let sid = u64::from_be_bytes(plain[..8].try_into().unwrap());
                let pid = u64::from_be_bytes(plain[8..16].try_into().unwrap());
                (sid, pid, plain[16..].to_vec())
            } else {
                let (raw, body_start) = if let Some(raw) = decrypted_header {
                    (raw, 32)
                } else {
                    if packet.len() < 16 {
                        bail!("Shadowsocks 2022 UDP packet is too short");
                    }
                    let block = AesBlock::new(user_key)?;
                    let mut raw = [0u8; 16];
                    raw.copy_from_slice(&packet[..16]);
                    block.decrypt_block(&mut raw);
                    (raw, 16)
                };
                if packet.len() <= body_start {
                    bail!("Shadowsocks 2022 UDP packet has no body");
                }
                if multi_user && body_start != 32 {
                    bail!("invalid Shadowsocks 2022 multi-user UDP packet");
                }
                let sid_bytes: [u8; 8] = raw[..8].try_into().unwrap();
                let client_session_id = u64::from_be_bytes(sid_bytes);
                let key = derive_subkey(method, user_key, &sid_bytes);
                let aead = AeadCipher::new(method, &key[..method.key_len()])?;
                let plain = aead.open(raw[4..16].try_into().unwrap(), &packet[body_start..])?;
                let packet_id = u64::from_be_bytes(raw[8..16].try_into().unwrap());
                (client_session_id, packet_id, plain)
            };
        let (target, payload) = parse_ss2022_client_udp_body(&body_plain)?;
        let key = (peer, user_key.to_vec(), client_session_id);
        let session = {
            let mut sessions = self.udp_sessions.lock().unwrap();
            if let Some(session) = sessions.get(&key) {
                session.clone()
            } else {
                let session = Arc::new(Mutex::new(S2022ServerUdpSession::new(method, user_key)?));
                sessions.insert(key, session.clone());
                session
            }
        };
        if !session.lock().unwrap().accept_client_packet_id(packet_id) {
            bail!("replayed Shadowsocks 2022 UDP packet");
        }
        Ok(SsUdpServerPacket {
            target,
            payload,
            email,
            reply: SsUdpReply {
                inner: SsUdpReplyInner::S2022 {
                    client_session_id,
                    session,
                },
            },
        })
    }
}

/// Replays bytes already consumed while probing a multi-user AEAD handshake,
/// then reads from the underlying stream.
struct PrefixedStream {
    prefix: Vec<u8>,
    pos: usize,
    inner: BoxStream,
}

impl PrefixedStream {
    fn new(prefix: Vec<u8>, inner: BoxStream) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let n = std::cmp::min(buf.remaining(), self.prefix.len() - self.pos);
            buf.put_slice(&self.prefix[self.pos..self.pos + n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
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
    if !method.is_aead_2017() {
        let mut conn = LegacyStreamConn::new(stream, method, key);
        write_target_socks(&mut conn, target).await?;
        conn.flush().await?;
        return Ok(Box::new(conn));
    }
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
    let psk_list = parse_2022_psks(method, password)?;
    let key = psk_list.last().expect("non-empty PSK list").clone();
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

    let mut handshake = Vec::with_capacity(
        client_salt.len() + (psk_list.len() - 1) * 16 + fixed_ct.len() + var_ct.len(),
    );
    handshake.extend_from_slice(&client_salt);
    for i in 0..psk_list.len().saturating_sub(1) {
        let identity = derive_identity_subkey(&psk_list[i], &client_salt);
        let block = AesBlock::new(&identity[..method.key_len()])?;
        let mut eih = user_psk_hash(&psk_list[i + 1]);
        block.encrypt_block(&mut eih);
        handshake.extend_from_slice(&eih);
    }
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

impl crate::protocol::users::UserStore for SsInbound {
    fn add_user(
        &self,
        tag: &str,
        user: &crate::protocol::users::DynamicUser,
    ) -> anyhow::Result<()> {
        SsInbound::add_user(self, tag, user)
    }

    fn remove_user(&self, tag: &str, email: &str) -> anyhow::Result<()> {
        SsInbound::remove_user(self, tag, email)
    }

    fn user_emails(&self, tag: &str) -> Vec<String> {
        SsInbound::user_emails(self, tag)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::Address;
    use crate::protocol::users::DynamicUser;
    use crate::stream::boxed;

    fn test_target() -> Target {
        Target::new(
            Address::Ip(std::net::IpAddr::V4("1.2.3.4".parse().unwrap())),
            80,
        )
    }

    fn b64(key: &[u8]) -> String {
        B64.encode(key)
    }

    fn duplex_pair() -> (BoxStream, BoxStream) {
        let (client, server) = tokio::io::duplex(64 * 1024);
        (boxed(client), boxed(server))
    }

    fn dynamic(email: &str, secret: &str, method: &str) -> DynamicUser {
        DynamicUser {
            email: email.to_owned(),
            secret: secret.to_owned(),
            flow: None,
            method: Some(method.to_owned()),
        }
    }

    /// A user as XrayR-rs sends it for `shadowsocks.Account` without a
    /// `cipher_type`: only `email` and `password`.
    fn dynamic_without_method(email: &str, secret: &str) -> DynamicUser {
        DynamicUser {
            email: email.to_owned(),
            secret: secret.to_owned(),
            flow: None,
            method: None,
        }
    }

    #[tokio::test]
    async fn classic_aead_accept_reports_the_matched_users_email() {
        let inbound = SsInbound::new_multi_with_emails(&[
            (
                SsMethod::Aes128Gcm,
                "first-password".to_string(),
                "first@example.com".to_string(),
            ),
            (
                SsMethod::Aes256Gcm,
                "second-password".to_string(),
                "second@example.com".to_string(),
            ),
        ])
        .unwrap();
        // Configured users are part of the live table.
        assert_eq!(
            inbound.user_emails("in"),
            vec![
                "first@example.com".to_string(),
                "second@example.com".to_string()
            ]
        );
        // Adding a user whose email is already configured is rejected.
        assert!(inbound
            .add_user(
                "in",
                &dynamic("first@example.com", "other-password", "aes-128-gcm")
            )
            .is_err());

        for (method, password, email) in [
            (SsMethod::Aes128Gcm, "first-password", "first@example.com"),
            (SsMethod::Aes256Gcm, "second-password", "second@example.com"),
        ] {
            let (client, server) = duplex_pair();
            let mut ss = connect(client, method, password, &test_target())
                .await
                .unwrap();
            ss.flush().await.unwrap();
            let accepted = inbound.accept(server).await.unwrap();
            assert_eq!(accepted.target, test_target());
            assert_eq!(accepted.email.as_deref(), Some(email));
        }
    }

    #[tokio::test]
    async fn classic_aead_dynamic_user_email_is_reported_for_tcp_and_udp() {
        let inbound =
            SsInbound::new_multi(&[(SsMethod::Aes128Gcm, "initial-password".to_string())]).unwrap();
        // The configured user has no email and is not listed.
        assert!(inbound.user_emails("in").is_empty());
        inbound
            .add_user(
                "in",
                &dynamic("dynamic@example.com", "dynamic-password", "aes-256-gcm"),
            )
            .unwrap();
        assert_eq!(
            inbound.user_emails("in"),
            vec!["dynamic@example.com".to_string()]
        );

        // TCP: the dynamic user uses a different method than the configured one.
        let (client, server) = duplex_pair();
        let mut ss = connect(
            client,
            SsMethod::Aes256Gcm,
            "dynamic-password",
            &test_target(),
        )
        .await
        .unwrap();
        ss.flush().await.unwrap();
        let accepted = inbound.accept(server).await.unwrap();
        assert_eq!(accepted.target, test_target());
        assert_eq!(accepted.email.as_deref(), Some("dynamic@example.com"));

        // UDP: dynamic classic AEAD users must be able to authenticate datagrams.
        let key = master_key(SsMethod::Aes256Gcm, "dynamic-password").unwrap();
        let packet = classic_udp_seal(SsMethod::Aes256Gcm, &key, &test_target(), b"hello").unwrap();
        let decoded = inbound
            .decode_udp_packet("127.0.0.1:1234".parse().unwrap(), &packet)
            .unwrap();
        assert_eq!(decoded.target, test_target());
        assert_eq!(decoded.payload, b"hello");
        assert_eq!(decoded.email.as_deref(), Some("dynamic@example.com"));
    }

    #[tokio::test]
    async fn ss2022_multi_accept_reports_the_matched_users_email() {
        let master = [0x11u8; 32];
        let alice = [0x22u8; 32];
        let bob = [0x33u8; 32];
        let inbound = SsInbound::new_2022_multi_with_emails(
            SsMethod::Ss2022Aes256Gcm,
            &b64(&master),
            &[
                (b64(&alice), "alice@example.com".to_string()),
                (b64(&bob), "bob@example.com".to_string()),
            ],
        )
        .unwrap();
        assert_eq!(
            inbound.user_emails("in"),
            vec![
                "alice@example.com".to_string(),
                "bob@example.com".to_string()
            ]
        );
        // The email-less constructor still yields a table without emails.
        let anonymous =
            SsInbound::new_2022_multi(SsMethod::Ss2022Aes256Gcm, &b64(&master), &[b64(&alice)])
                .unwrap();
        assert!(anonymous.user_emails("in").is_empty());

        for (user_key, email) in [(alice, "alice@example.com"), (bob, "bob@example.com")] {
            let (client, server) = duplex_pair();
            let password = format!("{}:{}", b64(&master), b64(&user_key));
            let _ss = connect_2022(client, SsMethod::Ss2022Aes256Gcm, &password, &test_target())
                .await
                .unwrap();
            let accepted = inbound.accept(server).await.unwrap();
            assert_eq!(accepted.target, test_target());
            assert_eq!(accepted.email.as_deref(), Some(email));
        }

        // A dynamic user added through UserStore resolves to its own email.
        let carol = [0x44u8; 32];
        inbound
            .add_user(
                "in",
                &dynamic("carol@example.com", &b64(&carol), "2022-blake3-aes-256-gcm"),
            )
            .unwrap();
        let (client, server) = duplex_pair();
        let password = format!("{}:{}", b64(&master), b64(&carol));
        let _ss = connect_2022(client, SsMethod::Ss2022Aes256Gcm, &password, &test_target())
            .await
            .unwrap();
        let accepted = inbound.accept(server).await.unwrap();
        assert_eq!(accepted.email.as_deref(), Some("carol@example.com"));
    }

    #[test]
    fn ss2022_multi_udp_reports_the_users_email() {
        let master = [0x51u8; 16];
        let alice = [0x52u8; 16];
        let bob = [0x53u8; 16];
        let inbound = SsInbound::new_2022_multi_with_emails(
            SsMethod::Ss2022Aes128Gcm,
            &b64(&master),
            &[
                (b64(&alice), "alice@example.com".to_string()),
                (b64(&bob), "bob@example.com".to_string()),
            ],
        )
        .unwrap();
        let peer: SocketAddr = "127.0.0.1:5555".parse().unwrap();

        let codec = SsUdpClient::new(
            SsMethod::Ss2022Aes128Gcm,
            &format!("{}:{}", b64(&master), b64(&bob)),
        )
        .unwrap();
        let packet = codec.encode(&test_target(), b"ping").unwrap();
        let decoded = inbound.decode_udp_packet(peer, &packet).unwrap();
        assert_eq!(decoded.target, test_target());
        assert_eq!(decoded.payload, b"ping");
        assert_eq!(decoded.email.as_deref(), Some("bob@example.com"));

        // Dynamic 2022 users are attributed as well.
        let carol = [0x54u8; 16];
        inbound
            .add_user(
                "in",
                &dynamic("carol@example.com", &b64(&carol), "2022-blake3-aes-128-gcm"),
            )
            .unwrap();
        let codec = SsUdpClient::new(
            SsMethod::Ss2022Aes128Gcm,
            &format!("{}:{}", b64(&master), b64(&carol)),
        )
        .unwrap();
        let packet = codec.encode(&test_target(), b"pong").unwrap();
        let decoded = inbound.decode_udp_packet(peer, &packet).unwrap();
        assert_eq!(decoded.payload, b"pong");
        assert_eq!(decoded.email.as_deref(), Some("carol@example.com"));
    }

    #[tokio::test]
    async fn single_user_inbounds_report_no_email() {
        // Classic AEAD single user (`new`): empty email in the table.
        let single = SsInbound::new(SsMethod::Aes128Gcm, "single-password").unwrap();
        assert!(single.user_emails("in").is_empty());
        let (client, server) = duplex_pair();
        let mut ss = connect(
            client,
            SsMethod::Aes128Gcm,
            "single-password",
            &test_target(),
        )
        .await
        .unwrap();
        ss.flush().await.unwrap();
        let accepted = single.accept(server).await.unwrap();
        assert_eq!(accepted.target, test_target());
        assert_eq!(accepted.email, None);

        // Legacy stream cipher: fixed-key single user, no email.
        let stream = SsInbound::new(SsMethod::Aes128Cfb, "stream-password").unwrap();
        let (client, server) = duplex_pair();
        let mut ss = connect(
            client,
            SsMethod::Aes128Cfb,
            "stream-password",
            &test_target(),
        )
        .await
        .unwrap();
        ss.flush().await.unwrap();
        let accepted = stream.accept(server).await.unwrap();
        assert_eq!(accepted.target, test_target());
        assert_eq!(accepted.email, None);
    }

    #[tokio::test]
    async fn classic_add_user_without_method_uses_the_inbound_method() {
        // Single-user classic AEAD inbound: `new` records the default method.
        let inbound = SsInbound::new(SsMethod::Aes128Gcm, "initial-password").unwrap();
        inbound
            .add_user(
                "in",
                &dynamic_without_method("noname@example.com", "dynamic-password"),
            )
            .unwrap();
        assert!(inbound
            .user_emails("in")
            .contains(&"noname@example.com".to_string()));

        // The user authenticates with the inbound's method (aes-128-gcm) and
        // is attributed to its email over TCP...
        let (client, server) = duplex_pair();
        let mut ss = connect(
            client,
            SsMethod::Aes128Gcm,
            "dynamic-password",
            &test_target(),
        )
        .await
        .unwrap();
        ss.flush().await.unwrap();
        let accepted = inbound.accept(server).await.unwrap();
        assert_eq!(accepted.target, test_target());
        assert_eq!(accepted.email.as_deref(), Some("noname@example.com"));

        // ...and over UDP.
        let key = master_key(SsMethod::Aes128Gcm, "dynamic-password").unwrap();
        let packet = classic_udp_seal(SsMethod::Aes128Gcm, &key, &test_target(), b"hi").unwrap();
        let decoded = inbound
            .decode_udp_packet("127.0.0.1:1234".parse().unwrap(), &packet)
            .unwrap();
        assert_eq!(decoded.payload, b"hi");
        assert_eq!(decoded.email.as_deref(), Some("noname@example.com"));

        // A classic list whose users all share one method also has a default.
        let uniform = SsInbound::new_multi(&[
            (SsMethod::Aes256Gcm, "first-password".to_string()),
            (SsMethod::Aes256Gcm, "second-password".to_string()),
        ])
        .unwrap();
        uniform
            .add_user(
                "in",
                &dynamic_without_method("uniform@example.com", "uniform-password"),
            )
            .unwrap();
        assert!(uniform
            .user_emails("in")
            .contains(&"uniform@example.com".to_string()));
        let (client, server) = duplex_pair();
        let mut ss = connect(
            client,
            SsMethod::Aes256Gcm,
            "uniform-password",
            &test_target(),
        )
        .await
        .unwrap();
        ss.flush().await.unwrap();
        let accepted = uniform.accept(server).await.unwrap();
        assert_eq!(accepted.email.as_deref(), Some("uniform@example.com"));
    }

    #[tokio::test]
    async fn classic_add_user_without_method_needs_one_inbound_method() {
        // A classic list that mixes methods has no default to fall back to.
        let mixed = SsInbound::new_multi_with_emails(&[
            (
                SsMethod::Aes128Gcm,
                "first-password".to_string(),
                "first@example.com".to_string(),
            ),
            (
                SsMethod::Aes256Gcm,
                "second-password".to_string(),
                "second@example.com".to_string(),
            ),
        ])
        .unwrap();
        let err = mixed
            .add_user("in", &dynamic_without_method("x@example.com", "x-password"))
            .unwrap_err();
        assert!(
            err.to_string().contains("requires a method"),
            "unexpected error: {err:#}"
        );
        assert!(!mixed
            .user_emails("in")
            .contains(&"x@example.com".to_string()));

        // An explicit method still works on the mixed-method inbound.
        mixed
            .add_user("in", &dynamic("y@example.com", "y-password", "aes-256-gcm"))
            .unwrap();
        assert!(mixed
            .user_emails("in")
            .contains(&"y@example.com".to_string()));

        // A non-AEAD-2017 explicit method is still rejected.
        let err = mixed
            .add_user("in", &dynamic("z@example.com", "z-password", "aes-128-cfb"))
            .unwrap_err();
        assert!(
            err.to_string().contains("AEAD-2017"),
            "unexpected error: {err:#}"
        );
    }
}
