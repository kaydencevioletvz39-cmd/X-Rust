//! ClientHello fingerprint profiles and a minimal TLS 1.3 client handshake.
//!
//! rustls 0.23 deliberately hides ClientHello random/session_id/extension
//! order, which both REALITY authentication and uTLS-style fingerprints need.
//! Rather than vendoring a TLS stack this module implements the narrow TLS
//! 1.3 client subset used by X-Rust (X25519 key exchange, the three standard
//! TLS 1.3 AEAD suites, no PSK/resumption/early-data) and exposes configurable
//! ClientHello profiles. A REALITY client can inject its encrypted session ID
//! into the otherwise ordinary ClientHello.

#![allow(deprecated)] // rustls 0.23 marks the ring default provider deprecated (PQ support).

use crate::stream::BoxStream;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use chacha20poly1305::ChaCha20Poly1305;
use kem::Decapsulate;
use ml_kem::{EncodedSizeUser, KemCore, MlKem768};
use rand::rngs::OsRng;
use rand::RngCore;
use ring::hmac;
use ring::signature::{
    RsaPublicKeyComponents, UnparsedPublicKey, ECDSA_P256_SHA256_ASN1, ECDSA_P384_SHA384_ASN1,
    ED25519, RSA_PSS_2048_8192_SHA256, RSA_PSS_2048_8192_SHA384, RSA_PSS_2048_8192_SHA512,
};
use sha2::{Digest, Sha256, Sha384};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

const TLS13_SUITE_AES_128: u16 = 0x1301;
const TLS13_SUITE_AES_256: u16 = 0x1302;
const TLS13_SUITE_CHACHA20: u16 = 0x1303;
const GROUP_X25519: u16 = 0x001d;
const GROUP_X25519_MLKEM768: u16 = 0x11ec;
const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_STATUS_REQUEST: u16 = 0x0005;
const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const EXT_EC_POINT_FORMATS: u16 = 0x000b;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXT_ALPN: u16 = 0x0010;
const EXT_SIGNED_CERT_TIMESTAMP: u16 = 0x0012;
const EXT_PADDING: u16 = 0x0015;
const EXT_EXTENDED_MASTER_SECRET: u16 = 0x0017;
const EXT_SESSION_TICKET: u16 = 0x0023;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_PSK_MODES: u16 = 0x002d;
const EXT_KEY_SHARE: u16 = 0x0033;
const EXT_RENEGOTIATION_INFO: u16 = 0xff01;

/// The browser profiles this build can approximate. The extension/cipher
/// ordering follows the corresponding uTLS style; unsupported profile names
/// are rejected instead of silently falling back to rustls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FingerprintProfile {
    Chrome,
    Firefox,
    Ios,
    Safari,
    Android,
    Randomized,
}

impl FingerprintProfile {
    pub fn parse(raw: &str) -> Result<Self> {
        let value = raw.trim().to_ascii_lowercase();
        match value.as_str() {
            "" => bail!("tls fingerprint is empty"),
            "chrome" | "edge" | "360" | "qq" => Ok(Self::Chrome),
            "firefox" => Ok(Self::Firefox),
            "ios" => Ok(Self::Ios),
            "safari" | "apple" => Ok(Self::Safari),
            "android" => Ok(Self::Android),
            "random" | "randomized" => Ok(Self::Randomized),
            other => bail!(
                "unknown TLS fingerprint \"{other}\" (supported: chrome, firefox, ios, safari/apple, android, randomized)"
            ),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Firefox => "firefox",
            Self::Ios => "ios",
            Self::Safari => "safari",
            Self::Android => "android",
            Self::Randomized => "randomized",
        }
    }

    fn uses_grease(self) -> bool {
        matches!(self, Self::Chrome | Self::Android | Self::Randomized)
    }

    fn cipher_suites(self, grease: Option<u16>) -> Vec<u16> {
        let mut suites = match self {
            Self::Firefox => vec![
                TLS13_SUITE_AES_128,
                TLS13_SUITE_CHACHA20,
                TLS13_SUITE_AES_256,
                0xc02b,
                0xc02f,
                0xcca9,
                0xcca8,
                0xc02c,
                0xc030,
                0xc013,
                0xc014,
            ],
            Self::Ios | Self::Safari => vec![
                TLS13_SUITE_AES_128,
                TLS13_SUITE_AES_256,
                TLS13_SUITE_CHACHA20,
                0xc02c,
                0xc02b,
                0xc030,
                0xc02f,
                0xcca9,
                0xcca8,
                0xc024,
                0xc023,
                0x009e,
                0x009c,
                0x003d,
                0x003c,
            ],
            _ => vec![
                TLS13_SUITE_AES_128,
                TLS13_SUITE_AES_256,
                TLS13_SUITE_CHACHA20,
                0xc02b,
                0xc02f,
                0xc02c,
                0xc030,
                0xcca9,
                0xcca8,
                0xc013,
                0xc014,
                0x009c,
                0x009d,
                0x002f,
                0x0035,
            ],
        };
        if let Some(grease) = grease {
            suites.insert(0, grease);
        }
        suites
    }

    fn signature_algorithms(self) -> Vec<u16> {
        match self {
            Self::Chrome | Self::Android => vec![
                0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0809, 0x080a,
                0x080b, 0x0807, 0x0808,
            ],
            Self::Firefox => vec![
                0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0809, 0x080a,
                0x080b, 0x0807, 0x0808, 0x0201, 0x0203,
            ],
            Self::Ios | Self::Safari => vec![
                0x0807, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0809,
                0x080a, 0x080b, 0x0808,
            ],
            Self::Randomized => {
                let mut v = vec![
                    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0809, 0x080a,
                    0x080b, 0x0807, 0x0808, 0x0201, 0x0203,
                ];
                shuffle(&mut v);
                v
            }
        }
    }

    fn supported_groups(self, grease: Option<u16>) -> Vec<u16> {
        let mut groups = vec![GROUP_X25519, 0x0017, 0x0018, 0x0019];
        match self {
            Self::Firefox => groups = vec![GROUP_X25519, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101],
            Self::Ios | Self::Safari => groups = vec![GROUP_X25519, 0x0017, 0x0018, 0x0019, 0x0100],
            Self::Android => groups = vec![GROUP_X25519, 0x0017, 0x0018, 0x0019],
            _ => {}
        }
        if let Some(grease) = grease {
            groups.insert(0, grease);
        }
        groups
    }

    /// Whether this profile offers the X25519MLKEM768 hybrid key exchange
    /// (current Chrome/Android/Firefox do; older Safari/iOS do not).
    fn supports_mlkem(self) -> bool {
        matches!(
            self,
            Self::Chrome | Self::Android | Self::Firefox | Self::Randomized
        )
    }
}

fn shuffle<T>(values: &mut [T]) {
    let mut rng = OsRng;
    for i in (1..values.len()).rev() {
        let mut b = [0u8; 8];
        rng.fill_bytes(&mut b);
        let j = (u64::from_le_bytes(b) % (i as u64 + 1)) as usize;
        values.swap(i, j);
    }
}

fn grease_u16() -> u16 {
    const GREASE: [u16; 16] = [
        0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa,
        0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa,
    ];
    let mut b = [0u8; 8];
    OsRng.fill_bytes(&mut b);
    GREASE[(u64::from_le_bytes(b) % GREASE.len() as u64) as usize]
}

/// Parameters needed to fill the REALITY encrypted `legacy_session_id`.
#[derive(Debug, Clone)]
pub struct RealityAuthParams {
    pub public_key: [u8; 32],
    pub short_id: [u8; 8],
    pub version: [u8; 3],
}

/// Options for the custom TLS 1.3 client.
#[derive(Debug, Clone)]
pub struct Tls13Options {
    pub server_name: String,
    pub alpn: Vec<String>,
    pub profile: FingerprintProfile,
    pub allow_insecure: bool,
    pub pins: Vec<[u8; 32]>,
    pub reality: Option<RealityAuthParams>,
    /// Set when the TLS layer is only used for REALITY authentication and
    /// should not attempt CA-based verification (REALITY verifies HMAC).
    pub spider_x: String,
    /// Xray `disableSystemRoot`: do not load the built-in webpki roots, so
    /// only `pins` or `allow_insecure` can accept a certificate.
    pub disable_system_root: bool,
    /// Allowed TLS 1.3 cipher suite ids (0x1301/0x1302/0x1303) from Xray
    /// `cipherSuites`; empty keeps the profile's default list.
    pub cipher_suites: Vec<u16>,
}

impl Tls13Options {
    pub fn new(server_name: impl Into<String>, profile: FingerprintProfile) -> Self {
        Self {
            server_name: server_name.into(),
            alpn: Vec::new(),
            profile,
            allow_insecure: false,
            pins: Vec::new(),
            reality: None,
            spider_x: "/".to_owned(),
            disable_system_root: false,
            cipher_suites: Vec::new(),
        }
    }
}

/// Decode a 32-byte REALITY key (base64url without padding, or hex).
pub fn decode_key32(raw: &str) -> Result<[u8; 32]> {
    let text = raw.trim();
    let bytes = if text.len() == 64 && text.chars().all(|c| c.is_ascii_hexdigit()) {
        hex::decode(text).context("invalid hex REALITY key")?
    } else {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(text.trim_end_matches('='))
            .or_else(|_| base64::engine::general_purpose::STANDARD.decode(text))
            .context("invalid base64 REALITY key")?
    };
    let len = bytes.len();
    bytes
        .try_into()
        .map_err(|_| anyhow!("REALITY key must be 32 bytes, got {len}"))
}

pub fn parse_short_id(raw: &str) -> Result<[u8; 8]> {
    let text = raw.trim();
    if text.len() > 16 || text.len() % 2 != 0 {
        bail!(
            "shortId must be at most 16 hex characters (got {} chars)",
            text.len()
        );
    }
    let mut out = [0u8; 8];
    hex::decode_to_slice(text, &mut out[..text.len() / 2]).context("shortId must be hex")?;
    Ok(out)
}

pub fn pin_hashes(raw: &str) -> Result<Vec<[u8; 32]>> {
    let mut pins = Vec::new();
    for item in raw.split(',') {
        let text = item.trim();
        if text.is_empty() {
            continue;
        }
        let bytes = hex::decode(text).context("pinnedPeerCertSha256 must be hex")?;
        if bytes.len() != 32 {
            bail!("pinnedPeerCertSha256 entries must be 32 bytes (64 hex chars)");
        }
        let mut pin = [0u8; 32];
        pin.copy_from_slice(&bytes);
        pins.push(pin);
    }
    Ok(pins)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HashKind {
    Sha256,
    Sha384,
}

impl HashKind {
    pub(crate) fn len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }

    fn hmac_key(self, key: &[u8]) -> hmac::Key {
        match self {
            Self::Sha256 => hmac::Key::new(hmac::HMAC_SHA256, key),
            Self::Sha384 => hmac::Key::new(hmac::HMAC_SHA384, key),
        }
    }

    pub(crate) fn hmac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        hmac::sign(&self.hmac_key(key), data).as_ref().to_vec()
    }
}

#[derive(Clone)]
pub(crate) enum Transcript {
    Sha256(Sha256),
    Sha384(Sha384),
}

impl Transcript {
    pub(crate) fn new(hash: HashKind) -> Self {
        match hash {
            HashKind::Sha256 => Self::Sha256(Sha256::new()),
            HashKind::Sha384 => Self::Sha384(Sha384::new()),
        }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha256(h) => h.update(data),
            Self::Sha384(h) => h.update(data),
        }
    }

    pub(crate) fn digest(&self) -> Vec<u8> {
        match self {
            Self::Sha256(h) => h.clone().finalize().to_vec(),
            Self::Sha384(h) => h.clone().finalize().to_vec(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TlsCipher {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Sha256,
}

impl TlsCipher {
    pub(crate) fn from_id(id: u16) -> Result<Self> {
        match id {
            TLS13_SUITE_AES_128 => Ok(Self::Aes128GcmSha256),
            TLS13_SUITE_AES_256 => Ok(Self::Aes256GcmSha384),
            TLS13_SUITE_CHACHA20 => Ok(Self::ChaCha20Sha256),
            other => bail!("TLS server selected unsupported cipher suite 0x{other:04x}"),
        }
    }

    pub(crate) fn hash(self) -> HashKind {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Sha256 => HashKind::Sha256,
            Self::Aes256GcmSha384 => HashKind::Sha384,
        }
    }

    pub(crate) fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Sha256 => 32,
        }
    }

    pub(crate) fn encrypt(
        self,
        key: &[u8],
        nonce: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        match self {
            Self::Aes128GcmSha256 => {
                let cipher =
                    Aes128Gcm::new_from_slice(key).map_err(|_| anyhow!("bad AES-128 key"))?;
                cipher
                    .encrypt(
                        nonce.into(),
                        Payload {
                            msg: plaintext,
                            aad,
                        },
                    )
                    .map_err(|_| anyhow!("TLS AES-128-GCM encrypt failed"))
            }
            Self::Aes256GcmSha384 => {
                let cipher =
                    Aes256Gcm::new_from_slice(key).map_err(|_| anyhow!("bad AES-256 key"))?;
                cipher
                    .encrypt(
                        nonce.into(),
                        Payload {
                            msg: plaintext,
                            aad,
                        },
                    )
                    .map_err(|_| anyhow!("TLS AES-256-GCM encrypt failed"))
            }
            Self::ChaCha20Sha256 => {
                let cipher =
                    ChaCha20Poly1305::new_from_slice(key).map_err(|_| anyhow!("bad ChaCha key"))?;
                cipher
                    .encrypt(
                        nonce.into(),
                        Payload {
                            msg: plaintext,
                            aad,
                        },
                    )
                    .map_err(|_| anyhow!("TLS ChaCha20-Poly1305 encrypt failed"))
            }
        }
    }

    pub(crate) fn decrypt(
        self,
        key: &[u8],
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        match self {
            Self::Aes128GcmSha256 => {
                let cipher =
                    Aes128Gcm::new_from_slice(key).map_err(|_| anyhow!("bad AES-128 key"))?;
                cipher
                    .decrypt(
                        nonce.into(),
                        Payload {
                            msg: ciphertext,
                            aad,
                        },
                    )
                    .map_err(|_| anyhow!("TLS AES-128-GCM decrypt failed"))
            }
            Self::Aes256GcmSha384 => {
                let cipher =
                    Aes256Gcm::new_from_slice(key).map_err(|_| anyhow!("bad AES-256 key"))?;
                cipher
                    .decrypt(
                        nonce.into(),
                        Payload {
                            msg: ciphertext,
                            aad,
                        },
                    )
                    .map_err(|_| anyhow!("TLS AES-256-GCM decrypt failed"))
            }
            Self::ChaCha20Sha256 => {
                let cipher =
                    ChaCha20Poly1305::new_from_slice(key).map_err(|_| anyhow!("bad ChaCha key"))?;
                cipher
                    .decrypt(
                        nonce.into(),
                        Payload {
                            msg: ciphertext,
                            aad,
                        },
                    )
                    .map_err(|_| anyhow!("TLS ChaCha20-Poly1305 decrypt failed"))
            }
        }
    }
}

pub(crate) fn expand_label(
    hash: HashKind,
    secret: &[u8],
    label: &str,
    context: &[u8],
    length: usize,
) -> Result<Vec<u8>> {
    let mut info = Vec::with_capacity(2 + 1 + 6 + label.len() + 1 + context.len());
    info.extend_from_slice(&(length as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label.as_bytes());
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hkdf_expand(hash, secret, &info, length)
}

fn hkdf_expand(hash: HashKind, prk: &[u8], info: &[u8], length: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(length);
    let mut previous: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while out.len() < length {
        let mut input = Vec::with_capacity(previous.len() + info.len() + 1);
        input.extend_from_slice(&previous);
        input.extend_from_slice(info);
        input.push(counter);
        previous = hash.hmac(prk, &input);
        out.extend_from_slice(&previous);
        counter = counter.checked_add(1).context("HKDF output too long")?;
    }
    out.truncate(length);
    if !previous.is_empty() {
        previous.zeroize();
    }
    Ok(out)
}

pub(crate) fn hkdf_extract(hash: HashKind, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    let zeros = vec![0u8; hash.len()];
    let salt = if salt.is_empty() {
        zeros.as_slice()
    } else {
        salt
    };
    hash.hmac(salt, ikm)
}

pub(crate) fn derive_secret(
    hash: HashKind,
    secret: &[u8],
    label: &str,
    transcript_hash: &[u8],
) -> Result<Vec<u8>> {
    expand_label(hash, secret, label, transcript_hash, hash.len())
}

pub(crate) fn derive_key_iv(cipher: TlsCipher, secret: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let key = expand_label(cipher.hash(), secret, "key", &[], cipher.key_len())?;
    let iv = expand_label(cipher.hash(), secret, "iv", &[], 12)?;
    Ok((key, iv))
}

fn make_nonce(iv: &[u8], seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(iv);
    let seq_bytes = seq.to_be_bytes();
    for (i, b) in seq_bytes.iter().enumerate() {
        nonce[4 + i] ^= *b;
    }
    nonce
}

fn record_header(len: usize) -> [u8; 5] {
    [
        0x17,
        0x03,
        0x03,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
    ]
}

pub(crate) fn encrypt_tls_record(
    cipher: TlsCipher,
    key: &[u8],
    iv: &[u8],
    seq: &mut u64,
    content_type: u8,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let mut inner = Vec::with_capacity(plaintext.len() + 1);
    inner.extend_from_slice(plaintext);
    inner.push(content_type);
    let cipher_len = inner.len() + 16;
    if cipher_len > 16384 + 256 {
        bail!("TLS record too large");
    }
    let header = record_header(cipher_len);
    let nonce = make_nonce(iv, *seq);
    *seq += 1;
    let ciphertext = cipher.encrypt(key, &nonce, &header, &inner)?;
    let mut record = Vec::with_capacity(5 + ciphertext.len());
    record.extend_from_slice(&header);
    record.extend_from_slice(&ciphertext);
    Ok(record)
}

pub(crate) fn decrypt_tls_record(
    cipher: TlsCipher,
    key: &[u8],
    iv: &[u8],
    seq: &mut u64,
    outer_type: u8,
    payload: &[u8],
) -> Result<(u8, Vec<u8>)> {
    if payload.len() < 17 {
        bail!("TLS record too short");
    }
    let header = [
        outer_type,
        0x03,
        0x03,
        ((payload.len() >> 8) & 0xff) as u8,
        (payload.len() & 0xff) as u8,
    ];
    let nonce = make_nonce(iv, *seq);
    *seq += 1;
    let plain = cipher
        .decrypt(key, &nonce, &header, payload)
        .context("TLS record authentication failed")?;
    let Some(last) = plain.iter().rposition(|b| *b != 0) else {
        bail!("TLS record has no content type");
    };
    let content_type = plain[last];
    Ok((content_type, plain[..last].to_vec()))
}

pub(crate) fn put_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_be_bytes());
}

pub(crate) fn extension(ext_type: u16, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    put_u16(&mut out, ext_type);
    put_u16(&mut out, body.len() as u16);
    out.extend_from_slice(body);
    out
}

fn sni_extension(server_name: &str) -> Vec<u8> {
    let name = server_name.as_bytes();
    let mut body = Vec::new();
    put_u16(&mut body, (name.len() + 3) as u16);
    body.push(0);
    put_u16(&mut body, name.len() as u16);
    body.extend_from_slice(name);
    extension(EXT_SERVER_NAME, &body)
}

fn alpn_extension(alpn: &[String]) -> Vec<u8> {
    let mut list = Vec::new();
    for proto in alpn {
        list.push(proto.len() as u8);
        list.extend_from_slice(proto.as_bytes());
    }
    let mut body = Vec::new();
    put_u16(&mut body, list.len() as u16);
    body.extend_from_slice(&list);
    extension(EXT_ALPN, &body)
}

fn u16_list_extension(ext_type: u16, values: &[u16]) -> Vec<u8> {
    let mut body = Vec::new();
    put_u16(&mut body, (values.len() * 2) as u16);
    for value in values {
        put_u16(&mut body, *value);
    }
    extension(ext_type, &body)
}

/// Builds the ClientHello handshake message (including its 4-byte header).
/// The session id is written verbatim at offset [`CLIENT_HELLO_SESSION_ID_OFFSET`]
/// so a REALITY caller can seal and patch it after building.
#[allow(clippy::too_many_arguments)]
pub fn build_client_hello(
    profile: FingerprintProfile,
    server_name: &str,
    alpn: &[String],
    random: &[u8; 32],
    session_id: &[u8; 32],
    x25519_public: &[u8; 32],
    mlkem_public: Option<&[u8; 1184]>,
    reality: bool,
) -> Result<(Vec<u8>, usize)> {
    let mut body = Vec::with_capacity(512);
    put_u16(&mut body, 0x0303); // legacy_version
    body.extend_from_slice(random);
    body.push(32);
    body.extend_from_slice(session_id);
    let grease = if profile.uses_grease() {
        Some(grease_u16())
    } else {
        None
    };
    let suites = profile.cipher_suites(grease);
    put_u16(&mut body, (suites.len() * 2) as u16);
    for suite in &suites {
        put_u16(&mut body, *suite);
    }
    body.extend_from_slice(&[1, 0]); // compression methods: null only

    let mut exts: Vec<Vec<u8>> = Vec::new();
    let mut key_share = Vec::new();
    let mut shares: Vec<(u16, Vec<u8>)> = Vec::new();
    if let Some(grease) = grease {
        shares.push((grease, vec![0u8]));
    }
    if let Some(mlkem) = mlkem_public {
        // X25519MLKEM768 client share: ML-KEM-768 encapsulation key followed
        // by the X25519 public key. Xray v26 REALITY requires this hybrid
        // share before the optional X25519 share and authenticates using the
        // trailing X25519 public key.
        let mut hybrid = Vec::with_capacity(1184 + 32);
        hybrid.extend_from_slice(mlkem);
        hybrid.extend_from_slice(x25519_public);
        shares.push((GROUP_X25519_MLKEM768, hybrid));
    } else if reality {
        bail!("REALITY requires an X25519MLKEM768 key share");
    }
    shares.push((GROUP_X25519, x25519_public.to_vec()));
    put_u16(&mut key_share, 0);
    let mut share_entries = Vec::new();
    for (group, key) in &shares {
        put_u16(&mut share_entries, *group);
        put_u16(&mut share_entries, key.len() as u16);
        share_entries.extend_from_slice(key);
    }
    key_share[..2].copy_from_slice(&(share_entries.len() as u16).to_be_bytes());
    key_share.extend_from_slice(&share_entries);

    let mut order: Vec<u16> = match profile {
        FingerprintProfile::Firefox => vec![
            EXT_SERVER_NAME,
            EXT_EXTENDED_MASTER_SECRET,
            EXT_RENEGOTIATION_INFO,
            EXT_SUPPORTED_GROUPS,
            EXT_EC_POINT_FORMATS,
            EXT_SESSION_TICKET,
            EXT_KEY_SHARE,
            EXT_SUPPORTED_VERSIONS,
            EXT_SIGNATURE_ALGORITHMS,
            EXT_PSK_MODES,
            EXT_ALPN,
            EXT_STATUS_REQUEST,
            EXT_SIGNED_CERT_TIMESTAMP,
        ],
        _ => vec![
            EXT_SERVER_NAME,
            EXT_EXTENDED_MASTER_SECRET,
            EXT_RENEGOTIATION_INFO,
            EXT_SUPPORTED_GROUPS,
            EXT_EC_POINT_FORMATS,
            EXT_SESSION_TICKET,
            EXT_ALPN,
            EXT_STATUS_REQUEST,
            EXT_SIGNATURE_ALGORITHMS,
            EXT_SIGNED_CERT_TIMESTAMP,
            EXT_KEY_SHARE,
            EXT_PSK_MODES,
            EXT_SUPPORTED_VERSIONS,
            EXT_PADDING,
        ],
    };
    if profile == FingerprintProfile::Randomized {
        shuffle(&mut order);
    }
    if let Some(g) = grease {
        exts.push(extension(g, &[]));
    }
    for ext_type in order {
        match ext_type {
            EXT_SERVER_NAME => {
                if !server_name.is_empty() && server_name.parse::<std::net::IpAddr>().is_err() {
                    exts.push(sni_extension(server_name));
                }
            }
            EXT_EXTENDED_MASTER_SECRET => exts.push(extension(EXT_EXTENDED_MASTER_SECRET, &[])),
            EXT_RENEGOTIATION_INFO => exts.push(extension(EXT_RENEGOTIATION_INFO, &[0])),
            EXT_SUPPORTED_GROUPS => {
                let mut groups = profile.supported_groups(grease);
                if mlkem_public.is_some() {
                    let pos = if grease.is_some() { 1 } else { 0 };
                    groups.insert(pos, GROUP_X25519_MLKEM768);
                }
                exts.push(u16_list_extension(EXT_SUPPORTED_GROUPS, &groups));
            }
            EXT_EC_POINT_FORMATS => exts.push(extension(EXT_EC_POINT_FORMATS, &[1, 0])),
            EXT_SESSION_TICKET => exts.push(extension(EXT_SESSION_TICKET, &[])),
            EXT_ALPN => {
                if !alpn.is_empty() {
                    exts.push(alpn_extension(alpn));
                }
            }
            EXT_STATUS_REQUEST => exts.push(extension(EXT_STATUS_REQUEST, &[1, 0, 0, 0, 0])),
            EXT_SIGNATURE_ALGORITHMS => exts.push(u16_list_extension(
                EXT_SIGNATURE_ALGORITHMS,
                &profile.signature_algorithms(),
            )),
            EXT_SIGNED_CERT_TIMESTAMP => exts.push(extension(EXT_SIGNED_CERT_TIMESTAMP, &[])),
            EXT_KEY_SHARE => exts.push(extension(EXT_KEY_SHARE, &key_share)),
            EXT_PSK_MODES => exts.push(extension(EXT_PSK_MODES, &[1, 1])),
            EXT_SUPPORTED_VERSIONS => exts.push(extension(
                EXT_SUPPORTED_VERSIONS,
                &[4, 0x03, 0x04, 0x03, 0x03],
            )),
            EXT_PADDING => exts.push(extension(EXT_PADDING, &[])),
            _ => {}
        }
    }
    let mut ext_bytes = Vec::new();
    for ext in exts {
        ext_bytes.extend_from_slice(&ext);
    }
    put_u16(&mut body, ext_bytes.len() as u16);
    body.extend_from_slice(&ext_bytes);

    let mut handshake = Vec::with_capacity(4 + body.len());
    handshake.push(0x01);
    handshake.push(((body.len() >> 16) & 0xff) as u8);
    handshake.push(((body.len() >> 8) & 0xff) as u8);
    handshake.push((body.len() & 0xff) as u8);
    handshake.extend_from_slice(&body);
    Ok((handshake, 39))
}

const CLIENT_HELLO_SESSION_ID_OFFSET: usize = 39;

fn seal_reality_session_id(
    auth_key: &[u8; 32],
    client_random: &[u8; 32],
    version: &[u8; 3],
    short_id: &[u8; 8],
    client_hello_zeroed_session: &[u8],
) -> Result<[u8; 32]> {
    use aes_gcm::aead::KeyInit;
    let cipher =
        Aes256Gcm::new_from_slice(auth_key).map_err(|_| anyhow!("bad REALITY auth key"))?;
    let mut plain = [0u8; 16];
    plain[..3].copy_from_slice(version);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;
    plain[4..8].copy_from_slice(&now.to_be_bytes());
    plain[8..16].copy_from_slice(short_id);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&client_random[20..32]);
    let nonce = aes_gcm::Nonce::from_slice(&nonce);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: &plain,
                aad: client_hello_zeroed_session,
            },
        )
        .map_err(|_| anyhow!("REALITY session id seal failed"))?;
    ciphertext
        .try_into()
        .map_err(|_| anyhow!("REALITY sealed session id must be 32 bytes"))
}

fn server_name_from_str(raw: &str) -> Result<rustls::pki_types::ServerName<'static>> {
    if let Ok(ip) = raw.parse::<std::net::IpAddr>() {
        return Ok(rustls::pki_types::ServerName::IpAddress(ip.into()));
    }
    rustls::pki_types::ServerName::try_from(raw.to_owned())
        .map_err(|_| anyhow!("invalid TLS server name: {raw:?}"))
}

fn parse_server_hello(body: &[u8], expected_session_id: &[u8; 32]) -> Result<(u16, u16, Vec<u8>)> {
    if body.len() < 38 {
        bail!("ServerHello too short");
    }
    let mut pos = 0usize;
    if body[pos..pos + 2] != [0x03, 0x03] {
        bail!("ServerHello legacy_version is not TLS 1.2");
    }
    pos += 2 + 32;
    if pos >= body.len() {
        bail!("truncated ServerHello session id length");
    }
    let sid_len = body[pos] as usize;
    pos += 1;
    if sid_len != 32 || pos + sid_len > body.len() {
        bail!("unexpected ServerHello session id length {sid_len}");
    }
    if &body[pos..pos + sid_len] != expected_session_id {
        bail!("ServerHello did not echo the client legacy session id");
    }
    pos += sid_len;
    if pos + 3 > body.len() {
        bail!("truncated ServerHello cipher suite");
    }
    let cipher_id = u16::from_be_bytes([body[pos], body[pos + 1]]);
    pos += 2;
    if body[pos] != 0 {
        bail!("ServerHello compression method is not null");
    }
    pos += 1;
    if pos + 2 > body.len() {
        bail!("missing ServerHello extensions");
    }
    let ext_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_len).min(body.len());
    let mut key_share = None;
    let mut supported_version = None;
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + len > ext_end {
            break;
        }
        let ext = &body[pos..pos + len];
        pos += len;
        if ext_type == EXT_SUPPORTED_VERSIONS && ext.len() == 2 {
            supported_version = Some(u16::from_be_bytes([ext[0], ext[1]]));
        } else if ext_type == EXT_KEY_SHARE && ext.len() >= 4 {
            let group = u16::from_be_bytes([ext[0], ext[1]]);
            let klen = u16::from_be_bytes([ext[2], ext[3]]) as usize;
            if ext.len() >= 4 + klen {
                key_share = Some((group, ext[4..4 + klen].to_vec()));
            }
        }
    }
    if supported_version != Some(0x0304) {
        bail!("TLS server did not negotiate TLS 1.3");
    }
    let (group, key) = key_share.context("ServerHello has no key_share extension")?;
    Ok((cipher_id, group, key))
}

async fn read_plain_record(stream: &mut BoxStream) -> Result<(u8, Vec<u8>)> {
    let mut header = [0u8; 5];
    stream
        .read_exact(&mut header)
        .await
        .context("read TLS record header")?;
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if len > 16384 + 2048 {
        bail!("TLS record too large ({len} bytes)");
    }
    let mut payload = vec![0u8; len];
    stream
        .read_exact(&mut payload)
        .await
        .context("read TLS record payload")?;
    Ok((header[0], payload))
}

fn extract_ed25519_public_key(cert_der: &[u8]) -> Option<[u8; 32]> {
    const MARKER: [u8; 8] = [0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
    let pos = cert_der.windows(MARKER.len()).position(|w| w == MARKER)?;
    let start = pos + MARKER.len();
    cert_der.get(start..start + 32)?.try_into().ok()
}

fn extract_ecdsa_public_key(cert_der: &[u8], marker: &[u8], point_len: usize) -> Option<Vec<u8>> {
    let pos = cert_der.windows(marker.len()).position(|w| w == marker)?;
    let start = pos + marker.len() - 1; // include the 0x04 point prefix
    cert_der.get(start..start + point_len).map(|v| v.to_vec())
}

// ---------------------------------------------------------------------------
// RSA CertificateVerify (TLS 1.3)
// ---------------------------------------------------------------------------

/// DER OID contents (without tag/length) used by RSA SubjectPublicKeyInfos.
const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_RSASSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
const OID_MGF1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
/// id-ce-subjectAltName (2.5.29.17).
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];

/// Minimal DER reader: just enough to walk a certificate to its
/// SubjectPublicKeyInfo. Rejects indefinite lengths and every truncation.
struct DerReader<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    fn peek_tag(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    /// Reads one TLV and returns `(tag, content)`.
    fn read(&mut self) -> Option<(u8, &'a [u8])> {
        let tag = *self.input.get(self.pos)?;
        let first = *self.input.get(self.pos + 1)?;
        let (len, header) = if first < 0x80 {
            (first as usize, 2)
        } else {
            let count = (first & 0x7f) as usize;
            if count == 0 || count > 4 || self.input.len() < self.pos + 2 + count {
                return None;
            }
            let mut len = 0usize;
            for byte in &self.input[self.pos + 2..self.pos + 2 + count] {
                len = (len << 8) | *byte as usize;
            }
            (len, 2 + count)
        };
        let start = self.pos.checked_add(header)?;
        let end = start.checked_add(len)?;
        let content = self.input.get(start..end)?;
        self.pos = end;
        Some((tag, content))
    }
}

/// RSA public key extracted from a certificate's SubjectPublicKeyInfo.
struct RsaSpki {
    n: Vec<u8>,
    e: Vec<u8>,
    /// `true` when the SPKI algorithm is id-RSASSA-PSS (`rsa_pss_pss_*`).
    pss_key: bool,
    /// RSASSA-PSS-params content (inside its SEQUENCE), when present.
    pss_params: Option<Vec<u8>>,
}

fn strip_positive_integer(raw: &[u8]) -> Result<&[u8]> {
    if raw.first().is_some_and(|byte| *byte & 0x80 != 0) {
        bail!("RSA integer is negative");
    }
    let value = match raw.first() {
        Some(0x00) => &raw[1..],
        _ => raw,
    };
    if value.is_empty() {
        bail!("RSA integer is empty");
    }
    Ok(value)
}

/// Walks Certificate -> TBSCertificate -> SubjectPublicKeyInfo and returns the
/// RSA modulus/exponent. Only `rsaEncryption` and `id-RSASSA-PSS` SPKIs are
/// accepted; every length is bounds-checked.
fn extract_rsa_spki(cert_der: &[u8]) -> Result<RsaSpki> {
    let mut top = DerReader::new(cert_der);
    let (tag, cert) = top.read().context("certificate is not valid DER")?;
    if tag != 0x30 {
        bail!("certificate is not a SEQUENCE");
    }
    let mut cert = DerReader::new(cert);
    let (tag, tbs) = cert.read().context("certificate has no tbsCertificate")?;
    if tag != 0x30 {
        bail!("tbsCertificate is not a SEQUENCE");
    }
    let mut tbs = DerReader::new(tbs);
    // Optional [0] EXPLICIT version.
    if tbs.peek_tag() == Some(0xa0) {
        let _ = tbs.read();
    }
    // serialNumber, signature, issuer, validity, subject.
    for _ in 0..5 {
        tbs.read().context("truncated tbsCertificate")?;
    }
    let (tag, spki) = tbs
        .read()
        .context("tbsCertificate has no subjectPublicKeyInfo")?;
    if tag != 0x30 {
        bail!("subjectPublicKeyInfo is not a SEQUENCE");
    }
    let mut spki = DerReader::new(spki);
    let (tag, algorithm) = spki.read().context("SPKI has no algorithm")?;
    if tag != 0x30 {
        bail!("SPKI algorithm is not a SEQUENCE");
    }
    let mut algorithm = DerReader::new(algorithm);
    let (tag, oid) = algorithm.read().context("SPKI algorithm has no OID")?;
    if tag != 0x06 {
        bail!("SPKI algorithm OID is not an OID");
    }
    let (pss_key, pss_params) = if oid == OID_RSA_ENCRYPTION {
        (false, None)
    } else if oid == OID_RSASSA_PSS {
        let params = match algorithm.read() {
            Some((0x30, body)) => Some(body.to_vec()),
            Some(_) => bail!("RSASSA-PSS parameters are not a SEQUENCE"),
            None => None,
        };
        (true, params)
    } else {
        bail!("certificate public key is not RSA");
    };
    let (tag, bits) = spki.read().context("SPKI has no subjectPublicKey")?;
    if tag != 0x03 {
        bail!("SPKI subjectPublicKey is not a BIT STRING");
    }
    let key = match bits.split_first() {
        Some((&0, rest)) => rest,
        Some((unused, _)) => bail!("SPKI subjectPublicKey has {unused} unused bits"),
        None => bail!("SPKI subjectPublicKey is empty"),
    };
    let mut key = DerReader::new(key);
    let (tag, key) = key.read().context("RSAPublicKey is not valid DER")?;
    if tag != 0x30 {
        bail!("RSAPublicKey is not a SEQUENCE");
    }
    let mut key = DerReader::new(key);
    let (tag, n) = key.read().context("RSAPublicKey has no modulus")?;
    if tag != 0x02 {
        bail!("RSA modulus is not an INTEGER");
    }
    let (tag, e) = key.read().context("RSAPublicKey has no exponent")?;
    if tag != 0x02 {
        bail!("RSA exponent is not an INTEGER");
    }
    Ok(RsaSpki {
        n: strip_positive_integer(n)?.to_vec(),
        e: strip_positive_integer(e)?.to_vec(),
        pss_key,
        pss_params,
    })
}

fn small_der_integer(raw: &[u8]) -> Option<u32> {
    let value = match raw.first() {
        Some(0x00) => &raw[1..],
        _ => raw,
    };
    if value.is_empty() || value.len() > 4 {
        return None;
    }
    let mut out = 0u32;
    for byte in value {
        out = (out << 8) | *byte as u32;
    }
    Some(out)
}

/// Checks that an id-RSASSA-PSS SPKI's parameters match the TLS 1.3 signature
/// scheme: same hash for the signature and MGF1, salt length == digest length,
/// trailer field 1. Absent fields fall back to the RFC 8017 defaults (SHA-1),
/// which never match a TLS 1.3 PSS scheme.
fn check_rsassa_pss_params(
    params: Option<&[u8]>,
    hash_oid: &[u8],
    hash_len: usize,
    label: &str,
) -> Result<()> {
    let Some(params) = params else {
        bail!("{label}: the RSASSA-PSS key has no PSS parameters (defaults are SHA-1)");
    };
    let mut reader = DerReader::new(params);
    let mut hash_ok = false;
    let mut mgf_ok = false;
    let mut salt_ok = false;
    let mut trailer_ok = true;
    while let Some(_tag) = reader.peek_tag() {
        let (tag, body) = reader.read().context("invalid RSASSA-PSS parameters")?;
        let mut inner = DerReader::new(body);
        match tag {
            0xa0 => {
                // [0] hashAlgorithm AlgorithmIdentifier
                let (t, alg) = inner.read().context("invalid PSS hashAlgorithm")?;
                if t != 0x30 {
                    bail!("PSS hashAlgorithm is not a SEQUENCE");
                }
                let mut alg = DerReader::new(alg);
                let (t, oid) = alg.read().context("PSS hashAlgorithm has no OID")?;
                if t != 0x06 {
                    bail!("PSS hashAlgorithm OID is not an OID");
                }
                hash_ok = oid == hash_oid;
            }
            0xa1 => {
                // [1] maskGenAlgorithm AlgorithmIdentifier { mgf1, hash AlgorithmIdentifier }
                let (t, alg) = inner.read().context("invalid PSS maskGenAlgorithm")?;
                if t != 0x30 {
                    bail!("PSS maskGenAlgorithm is not a SEQUENCE");
                }
                let mut alg = DerReader::new(alg);
                let (t, oid) = alg.read().context("PSS maskGenAlgorithm has no OID")?;
                if t != 0x06 {
                    bail!("PSS maskGenAlgorithm OID is not an OID");
                }
                if oid != OID_MGF1 {
                    continue;
                }
                let (t, hash_alg) = alg.read().context("MGF1 has no parameters")?;
                if t != 0x30 {
                    bail!("MGF1 parameters are not a SEQUENCE");
                }
                let mut hash_alg = DerReader::new(hash_alg);
                let (t, oid) = hash_alg.read().context("MGF1 hash has no OID")?;
                if t != 0x06 {
                    bail!("MGF1 hash OID is not an OID");
                }
                mgf_ok = oid == hash_oid;
            }
            0xa2 => {
                // [2] saltLength INTEGER
                let (t, value) = inner.read().context("invalid PSS saltLength")?;
                if t != 0x02 {
                    bail!("PSS saltLength is not an INTEGER");
                }
                salt_ok = small_der_integer(value) == Some(hash_len as u32);
            }
            0xa3 => {
                // [3] trailerField INTEGER (only 1 is defined)
                let (t, value) = inner.read().context("invalid PSS trailerField")?;
                if t != 0x02 {
                    bail!("PSS trailerField is not an INTEGER");
                }
                trailer_ok = small_der_integer(value) == Some(1);
            }
            _ => {}
        }
    }
    if !hash_ok || !mgf_ok || !salt_ok || !trailer_ok {
        bail!(
            "{label}: RSASSA-PSS key parameters are not consistent with the signature scheme \
             (hash, MGF1 hash and salt length must match)"
        );
    }
    Ok(())
}

/// Returns the DNS names (dNSName entries, lower-cased) from a certificate's
/// SubjectAltName extension. Used for Xray's `rejectUnknownSni`. Every length
/// is bounds-checked; a malformed certificate yields an empty list.
pub(crate) fn certificate_dns_names(cert_der: &[u8]) -> Vec<String> {
    let mut names = Vec::new();
    let Some((0x30, cert)) = DerReader::new(cert_der).read() else {
        return names;
    };
    let Some((0x30, tbs)) = DerReader::new(cert).read() else {
        return names;
    };
    let mut tbs = DerReader::new(tbs);
    if tbs.peek_tag() == Some(0xa0) {
        let _ = tbs.read();
    }
    // serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo.
    for _ in 0..6 {
        if tbs.read().is_none() {
            return names;
        }
    }
    // Optional issuerUniqueID [1] / subjectUniqueID [2], then extensions [3].
    while tbs.peek_tag().is_some() {
        let Some((tag, body)) = tbs.read() else {
            break;
        };
        if tag != 0xa3 {
            continue;
        }
        let Some((0x30, extensions)) = DerReader::new(body).read() else {
            break;
        };
        let mut extensions = DerReader::new(extensions);
        while let Some((0x30, extension)) = extensions.read() {
            let mut extension = DerReader::new(extension);
            let Some((0x06, oid)) = extension.read() else {
                continue;
            };
            if oid != OID_SUBJECT_ALT_NAME {
                continue;
            }
            let mut value = None;
            while let Some((tag, body)) = extension.read() {
                if tag == 0x04 {
                    value = Some(body);
                    break;
                }
            }
            let Some(value) = value else { continue };
            let Some((0x30, general_names)) = DerReader::new(value).read() else {
                continue;
            };
            let mut general_names = DerReader::new(general_names);
            while let Some((tag, body)) = general_names.read() {
                if tag == 0x82 {
                    if let Ok(text) = std::str::from_utf8(body) {
                        names.push(text.to_ascii_lowercase());
                    }
                }
            }
        }
        break;
    }
    names
}

/// True when `sni` is one of the certificate DNS `names` (case-insensitive).
/// A `*.example.com` name matches exactly one left-most label.
pub(crate) fn sni_matches(names: &[String], sni: &str) -> bool {
    let sni = sni.trim_end_matches('.').to_ascii_lowercase();
    if sni.is_empty() {
        return false;
    }
    names.iter().any(|name| {
        let name = name.trim_end_matches('.');
        match name.strip_prefix("*.") {
            Some(suffix) => match sni.split_once('.') {
                Some((label, rest)) => !label.is_empty() && rest == suffix,
                None => false,
            },
            None => name == sni,
        }
    })
}

fn verify_certificate_verify(
    cert_der: &[u8],
    scheme: u16,
    signature: &[u8],
    transcript_hash: &[u8],
) -> Result<()> {
    let mut content = vec![0x20u8; 64];
    content.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
    content.extend_from_slice(transcript_hash);
    match scheme {
        0x0807 => {
            let pubkey = extract_ed25519_public_key(cert_der)
                .context("server certificate has no Ed25519 public key")?;
            UnparsedPublicKey::new(&ED25519, &pubkey)
                .verify(&content, signature)
                .map_err(|_| anyhow!("TLS CertificateVerify Ed25519 signature is invalid"))
        }
        0x0403 => {
            let pubkey = extract_ecdsa_public_key(cert_der, &[0x03, 0x42, 0x00, 0x04], 65)
                .context("server certificate has no P-256 public key")?;
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &pubkey)
                .verify(&content, signature)
                .map_err(|_| anyhow!("TLS CertificateVerify P-256 signature is invalid"))
        }
        0x0503 => {
            let pubkey = extract_ecdsa_public_key(cert_der, &[0x03, 0x62, 0x00, 0x04], 97)
                .context("server certificate has no P-384 public key")?;
            UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, &pubkey)
                .verify(&content, signature)
                .map_err(|_| anyhow!("TLS CertificateVerify P-384 signature is invalid"))
        }
        0x0804 | 0x0805 | 0x0806 | 0x0809 | 0x080a | 0x080b => {
            // TLS 1.3 RSA-PSS: 0x0804..=0x0806 are rsa_pss_rsae_* (the key is
            // rsaEncryption), 0x0809..=0x080b are rsa_pss_pss_* (the key is
            // id-RSASSA-PSS with matching PSS parameters).
            let (pss_key, params, hash_oid, hash_len, label) = match scheme {
                0x0804 => (
                    false,
                    &RSA_PSS_2048_8192_SHA256,
                    OID_SHA256,
                    32,
                    "rsa_pss_rsae_sha256",
                ),
                0x0805 => (
                    false,
                    &RSA_PSS_2048_8192_SHA384,
                    OID_SHA384,
                    48,
                    "rsa_pss_rsae_sha384",
                ),
                0x0806 => (
                    false,
                    &RSA_PSS_2048_8192_SHA512,
                    OID_SHA512,
                    64,
                    "rsa_pss_rsae_sha512",
                ),
                0x0809 => (
                    true,
                    &RSA_PSS_2048_8192_SHA256,
                    OID_SHA256,
                    32,
                    "rsa_pss_pss_sha256",
                ),
                0x080a => (
                    true,
                    &RSA_PSS_2048_8192_SHA384,
                    OID_SHA384,
                    48,
                    "rsa_pss_pss_sha384",
                ),
                _ => (
                    true,
                    &RSA_PSS_2048_8192_SHA512,
                    OID_SHA512,
                    64,
                    "rsa_pss_pss_sha512",
                ),
            };
            let spki = extract_rsa_spki(cert_der)
                .with_context(|| format!("TLS CertificateVerify {label}: certificate RSA key"))?;
            if pss_key != spki.pss_key {
                bail!(
                    "TLS CertificateVerify {label} does not match the certificate key type ({})",
                    if spki.pss_key {
                        "id-RSASSA-PSS"
                    } else {
                        "rsaEncryption"
                    }
                );
            }
            if pss_key {
                check_rsassa_pss_params(spki.pss_params.as_deref(), hash_oid, hash_len, label)?;
            }
            let key = RsaPublicKeyComponents {
                n: spki.n.as_slice(),
                e: spki.e.as_slice(),
            };
            key.verify(params, &content, signature)
                .map_err(|_| anyhow!("TLS CertificateVerify {label} signature is invalid"))
        }
        other => bail!("TLS CertificateVerify uses unsupported signature scheme 0x{other:04x}"),
    }
}

fn verify_certificate(
    opts: &Tls13Options,
    certs: &[Vec<u8>],
    auth_key: Option<&[u8; 32]>,
) -> Result<()> {
    let leaf = certs.first().context("TLS Certificate message is empty")?;
    if let Some(auth_key) = auth_key {
        let pubkey = extract_ed25519_public_key(leaf)
            .context("REALITY certificate does not contain an Ed25519 public key")?;
        let key = hmac::Key::new(hmac::HMAC_SHA512, auth_key);
        let expected = hmac::sign(&key, &pubkey);
        let signature = leaf
            .get(leaf.len().saturating_sub(64)..)
            .context("REALITY certificate is too short")?;
        if expected.as_ref().ct_eq(signature).unwrap_u8() != 1 {
            bail!("REALITY certificate HMAC authentication failed");
        }
        return Ok(());
    }
    if opts.allow_insecure {
        return Ok(());
    }
    if !opts.pins.is_empty() {
        let digest = Sha256::digest(leaf);
        if opts.pins.iter().any(|pin| pin[..] == digest[..]) {
            return Ok(());
        }
        bail!("server certificate does not match pinnedPeerCertSha256");
    }
    let mut roots = rustls::RootCertStore::empty();
    if !opts.disable_system_root {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .build()
    .map_err(|e| anyhow!("build TLS certificate verifier: {e}"))?;
    let end_entity = rustls::pki_types::CertificateDer::from(leaf.clone());
    let intermediates: Vec<rustls::pki_types::CertificateDer<'static>> = certs
        .iter()
        .skip(1)
        .map(|c| rustls::pki_types::CertificateDer::from(c.clone()))
        .collect();
    let server_name = server_name_from_str(&opts.server_name)?;
    use rustls::client::danger::ServerCertVerifier;
    verifier
        .verify_server_cert(
            &end_entity,
            &intermediates,
            &server_name,
            &[],
            rustls::pki_types::UnixTime::now(),
        )
        .map(|_| ())
        .map_err(|e| anyhow!("TLS certificate verification failed: {e}"))
}

fn parse_certificate_message(body: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut pos = 0usize;
    if body.is_empty() {
        bail!("empty Certificate message");
    }
    let ctx_len = body[pos] as usize;
    pos += 1;
    if pos + ctx_len + 3 > body.len() {
        bail!("truncated Certificate message");
    }
    pos += ctx_len;
    let list_len =
        ((body[pos] as usize) << 16) | ((body[pos + 1] as usize) << 8) | body[pos + 2] as usize;
    pos += 3;
    let end = (pos + list_len).min(body.len());
    let mut certs = Vec::new();
    while pos + 3 <= end {
        let len =
            ((body[pos] as usize) << 16) | ((body[pos + 1] as usize) << 8) | body[pos + 2] as usize;
        pos += 3;
        if pos + len > end {
            bail!("truncated certificate entry");
        }
        certs.push(body[pos..pos + len].to_vec());
        pos += len;
        if pos + 2 > end {
            break;
        }
        let ext_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2 + ext_len;
    }
    if certs.is_empty() {
        bail!("Certificate message contains no certificates");
    }
    Ok(certs)
}

pub(crate) struct HandshakeMessage {
    pub(crate) msg_type: u8,
    pub(crate) body: Vec<u8>,
    pub(crate) raw: Vec<u8>,
}

pub(crate) fn take_handshake_messages(buf: &mut Vec<u8>) -> Result<Vec<HandshakeMessage>> {
    let mut out = Vec::new();
    loop {
        if buf.len() < 4 {
            break;
        }
        let len = ((buf[1] as usize) << 16) | ((buf[2] as usize) << 8) | buf[3] as usize;
        if buf.len() < 4 + len {
            break;
        }
        let raw = buf[..4 + len].to_vec();
        let msg_type = raw[0];
        let body = raw[4..].to_vec();
        buf.drain(..4 + len);
        out.push(HandshakeMessage {
            msg_type,
            body,
            raw,
        });
    }
    Ok(out)
}

/// The post-handshake TLS 1.3 stream over an existing byte stream.
pub struct Tls13Stream {
    inner: BoxStream,
    cipher: TlsCipher,
    read_key: Vec<u8>,
    read_iv: Vec<u8>,
    read_seq: u64,
    read_secret: Vec<u8>,
    write_key: Vec<u8>,
    write_iv: Vec<u8>,
    write_seq: u64,
    write_secret: Vec<u8>,
    raw_in: Vec<u8>,
    plain_out: Vec<u8>,
    handshake_in: Vec<u8>,
    out_buf: Vec<u8>,
    out_pos: usize,
    pending_write_len: Option<usize>,
    eof: bool,
}

impl Tls13Stream {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_established(
        inner: BoxStream,
        cipher: TlsCipher,
        read_key: Vec<u8>,
        read_iv: Vec<u8>,
        read_secret: Vec<u8>,
        write_key: Vec<u8>,
        write_iv: Vec<u8>,
        write_secret: Vec<u8>,
        raw_in: Vec<u8>,
    ) -> Self {
        Self {
            inner,
            cipher,
            read_key,
            read_iv,
            read_seq: 0,
            read_secret,
            write_key,
            write_iv,
            write_seq: 0,
            write_secret,
            raw_in,
            plain_out: Vec::new(),
            handshake_in: Vec::new(),
            out_buf: Vec::new(),
            out_pos: 0,
            pending_write_len: None,
            eof: false,
        }
    }

    fn update_read_secret(&mut self) -> Result<()> {
        let secret = expand_label(
            self.cipher.hash(),
            &self.read_secret,
            "traffic upd",
            &[],
            self.cipher.hash().len(),
        )?;
        self.read_secret.zeroize();
        self.read_secret = secret.clone();
        let (key, iv) = derive_key_iv(self.cipher, &secret)?;
        self.read_key.zeroize();
        self.read_key = key;
        self.read_iv = iv;
        self.read_seq = 0;
        Ok(())
    }

    fn update_write_secret(&mut self) -> Result<()> {
        let secret = expand_label(
            self.cipher.hash(),
            &self.write_secret,
            "traffic upd",
            &[],
            self.cipher.hash().len(),
        )?;
        self.write_secret.zeroize();
        self.write_secret = secret.clone();
        let (key, iv) = derive_key_iv(self.cipher, &secret)?;
        self.write_key.zeroize();
        self.write_key = key;
        self.write_iv = iv;
        self.write_seq = 0;
        Ok(())
    }

    fn flush_out(&mut self, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        while self.out_pos < self.out_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.out_buf[self.out_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "TLS inner write returned zero",
                    )))
                }
                Poll::Ready(Ok(n)) => self.out_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.out_buf.clear();
        self.out_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl Drop for Tls13Stream {
    fn drop(&mut self) {
        self.read_key.zeroize();
        self.read_iv.zeroize();
        self.read_secret.zeroize();
        self.write_key.zeroize();
        self.write_iv.zeroize();
        self.write_secret.zeroize();
    }
}

impl AsyncRead for Tls13Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.plain_out.is_empty() {
                let n = buf.remaining().min(this.plain_out.len());
                buf.put_slice(&this.plain_out[..n]);
                this.plain_out.drain(..n);
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            // Process any complete TLS record already buffered.
            if this.raw_in.len() >= 5 {
                let len = u16::from_be_bytes([this.raw_in[3], this.raw_in[4]]) as usize;
                if len > 16384 + 2048 {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "TLS record too large",
                    )));
                }
                if this.raw_in.len() >= 5 + len {
                    let payload = this.raw_in[5..5 + len].to_vec();
                    let outer_type = this.raw_in[0];
                    this.raw_in.drain(..5 + len);
                    match decrypt_tls_record(
                        this.cipher,
                        &this.read_key,
                        &this.read_iv,
                        &mut this.read_seq,
                        outer_type,
                        &payload,
                    ) {
                        Ok((0x17, data)) => {
                            this.plain_out.extend_from_slice(&data);
                            continue;
                        }
                        Ok((0x15, data)) => {
                            if data.len() >= 2 && data[1] == 0 {
                                this.eof = true;
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::ConnectionAborted,
                                format!("TLS alert: {data:?}"),
                            )));
                        }
                        Ok((0x16, data)) => {
                            this.handshake_in.extend_from_slice(&data);
                            match take_handshake_messages(&mut this.handshake_in) {
                                Ok(messages) => {
                                    for msg in messages {
                                        match msg.msg_type {
                                            0x04 => {} // NewSessionTicket
                                            0x18 => {
                                                // KeyUpdate: the request byte is the first body byte.
                                                let requested =
                                                    msg.body.first().copied().unwrap_or(0);
                                                if let Err(e) = this.update_read_secret() {
                                                    return Poll::Ready(Err(
                                                        std::io::Error::other(e.to_string()),
                                                    ));
                                                }
                                                if requested == 1 {
                                                    match encrypt_tls_record(
                                                        this.cipher,
                                                        &this.write_key,
                                                        &this.write_iv,
                                                        &mut this.write_seq,
                                                        0x16,
                                                        &[0x18, 0x00, 0x00, 0x01, 0x00],
                                                    ) {
                                                        Ok(record) => {
                                                            this.out_buf = record;
                                                            this.out_pos = 0;
                                                            if let Err(e) =
                                                                this.update_write_secret()
                                                            {
                                                                return Poll::Ready(Err(
                                                                    std::io::Error::other(
                                                                        e.to_string(),
                                                                    ),
                                                                ));
                                                            }
                                                        }
                                                        Err(e) => {
                                                            return Poll::Ready(Err(
                                                                std::io::Error::other(
                                                                    e.to_string(),
                                                                ),
                                                            ));
                                                        }
                                                    }
                                                }
                                            }
                                            other => {
                                                return Poll::Ready(Err(std::io::Error::new(
                                                    std::io::ErrorKind::InvalidData,
                                                    format!("unexpected post-handshake TLS message {other}"),
                                                )));
                                            }
                                        }
                                    }
                                }
                                Err(e) => {
                                    return Poll::Ready(Err(std::io::Error::other(e.to_string())))
                                }
                            }
                            continue;
                        }
                        Ok((other, _)) => {
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                format!("unexpected TLS content type {other}"),
                            )));
                        }
                        Err(e) => return Poll::Ready(Err(std::io::Error::other(format!("{e:#}")))),
                    }
                }
            }
            let mut tmp = [0u8; 16384];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    if rb.filled().is_empty() {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.raw_in.extend_from_slice(rb.filled());
                }
            }
        }
    }
}

impl AsyncWrite for Tls13Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if this.out_pos < this.out_buf.len() || this.pending_write_len.is_some() {
            match this.flush_out(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = this.pending_write_len.take().unwrap_or(0);
                    return Poll::Ready(Ok(n));
                }
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk_len = buf.len().min(16384 - 1);
        match encrypt_tls_record(
            this.cipher,
            &this.write_key,
            &this.write_iv,
            &mut this.write_seq,
            0x17,
            &buf[..chunk_len],
        ) {
            Ok(record) => {
                this.out_buf = record;
                this.out_pos = 0;
                this.pending_write_len = Some(chunk_len);
            }
            Err(e) => return Poll::Ready(Err(std::io::Error::other(format!("{e:#}")))),
        }
        match this.flush_out(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                let n = this.pending_write_len.take().unwrap_or(chunk_len);
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        match this.flush_out(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        match this.flush_out(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// Performs a TLS 1.3 handshake with a browser-like ClientHello.
/// Rewrites the cipher suite list of a built ClientHello so that only the
/// `allowed` TLS 1.3 suites (plus any GREASE entry, which keeps the profile's
/// fingerprint shape) remain. Used for Xray `cipherSuites`.
fn restrict_client_hello_suites(hello: &mut Vec<u8>, allowed: &[u16]) -> Result<()> {
    // handshake header (4) + legacy_version (2) + random (32) + session id.
    let sid_len_off = 4 + 2 + 32;
    let sid_len = *hello
        .get(sid_len_off)
        .context("ClientHello is too short for a session id")? as usize;
    let suites_len_off = sid_len_off + 1 + sid_len;
    if hello.len() < suites_len_off + 2 {
        bail!("ClientHello is too short for a cipher suite list");
    }
    let suites_len =
        u16::from_be_bytes([hello[suites_len_off], hello[suites_len_off + 1]]) as usize;
    let start = suites_len_off + 2;
    let end = start + suites_len;
    if hello.len() < end || suites_len % 2 != 0 {
        bail!("ClientHello cipher suite list is malformed");
    }
    let mut kept = Vec::with_capacity(suites_len);
    for i in (start..end).step_by(2) {
        let id = u16::from_be_bytes([hello[i], hello[i + 1]]);
        let grease = id & 0x0f0f == 0x0a0a;
        if grease || allowed.contains(&id) {
            kept.push(hello[i]);
            kept.push(hello[i + 1]);
        }
    }
    if kept.len() == suites_len {
        return Ok(());
    }
    let mut out = Vec::with_capacity(hello.len() - (suites_len - kept.len()));
    out.extend_from_slice(&hello[..suites_len_off]);
    out.extend_from_slice(&(kept.len() as u16).to_be_bytes());
    out.extend_from_slice(&kept);
    out.extend_from_slice(&hello[end..]);
    let new_len = out.len() - 4;
    out[1] = ((new_len >> 16) & 0xff) as u8;
    out[2] = ((new_len >> 8) & 0xff) as u8;
    out[3] = (new_len & 0xff) as u8;
    *hello = out;
    Ok(())
}

pub async fn connect_tls13(mut stream: BoxStream, opts: &Tls13Options) -> Result<BoxStream> {
    let mut random = [0u8; 32];
    OsRng.fill_bytes(&mut random);
    let mut session_id = [0u8; 32];
    if opts.reality.is_none() {
        OsRng.fill_bytes(&mut session_id);
    }
    let mut client_secret_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut client_secret_bytes);
    let client_secret = StaticSecret::from(client_secret_bytes);
    let client_public = PublicKey::from(&client_secret);
    let (mlkem_dk, mlkem_public) = if opts.reality.is_some() || opts.profile.supports_mlkem() {
        let mut rng = OsRng;
        let (dk, ek) = MlKem768::generate(&mut rng);
        let encoded = ek.as_bytes();
        let mut public = [0u8; 1184];
        public.copy_from_slice(encoded.as_ref());
        (Some(dk), Some(public))
    } else {
        (None, None)
    };
    let (mut hello, sid_offset) = build_client_hello(
        opts.profile,
        &opts.server_name,
        &opts.alpn,
        &random,
        &session_id,
        client_public.as_bytes(),
        mlkem_public.as_ref(),
        opts.reality.is_some(),
    )?;
    debug_assert_eq!(sid_offset, CLIENT_HELLO_SESSION_ID_OFFSET);
    if !opts.cipher_suites.is_empty() {
        restrict_client_hello_suites(&mut hello, &opts.cipher_suites)?;
    }

    let mut auth_key: Option<[u8; 32]> = None;
    if let Some(reality) = &opts.reality {
        let server_public = PublicKey::from(reality.public_key);
        let shared = client_secret.diffie_hellman(&server_public);
        let mut prk = hkdf_extract_bytes(HashKind::Sha256, &random[..20], shared.as_bytes());
        let mut auth = hkdf_expand(HashKind::Sha256, &prk, &reality_auth_info(), 32)?;
        prk.zeroize();
        let auth_arr: [u8; 32] = auth
            .as_slice()
            .try_into()
            .context("REALITY auth key length")?;
        auth.zeroize();
        let sealed = seal_reality_session_id(
            &auth_arr,
            &random,
            &reality.version,
            &reality.short_id,
            &hello,
        )?;
        hello[sid_offset..sid_offset + 32].copy_from_slice(&sealed);
        session_id = sealed;
        auth_key = Some(auth_arr);
    }

    let mut record = Vec::with_capacity(5 + hello.len());
    tracing::debug!(
        hello_len = hello.len(),
        reality = opts.reality.is_some(),
        profile = opts.profile.as_str(),
        "TLS ClientHello built"
    );
    record.extend_from_slice(&[
        0x16,
        0x03,
        0x01,
        ((hello.len() >> 8) & 0xff) as u8,
        (hello.len() & 0xff) as u8,
    ]);
    record.extend_from_slice(&hello);
    stream
        .write_all(&record)
        .await
        .context("write TLS ClientHello")?;
    stream.flush().await?;

    // ServerHello is plaintext. Ignore optional ChangeCipherSpec records.
    let (outer_type, payload) = loop {
        let (ty, payload) = read_plain_record(&mut stream).await?;
        if ty == 0x14 {
            continue;
        }
        break (ty, payload);
    };
    if outer_type != 0x16 {
        if outer_type == 0x15 {
            bail!("TLS server sent alert: {payload:?}");
        }
        bail!("expected TLS ServerHello record, got type 0x{outer_type:02x}");
    }
    let mut server_hello_buf = payload;
    let messages = take_handshake_messages(&mut server_hello_buf)?;
    let server_hello = messages
        .iter()
        .find(|m| m.msg_type == 0x02)
        .context("TLS server did not send a ServerHello")?;
    if server_hello.raw.len() < 4 {
        bail!("truncated ServerHello");
    }
    if server_hello.random_is_hrr() {
        bail!("TLS HelloRetryRequest is not supported by the fingerprint client");
    }
    let (cipher_id, server_group, server_key) =
        parse_server_hello(&server_hello.body, &session_id)?;
    let cipher = TlsCipher::from_id(cipher_id)?;
    if !opts.cipher_suites.is_empty() && !opts.cipher_suites.contains(&cipher_id) {
        bail!(
            "TLS server selected cipher suite 0x{cipher_id:04x}, which is not in tlsSettings.cipherSuites"
        );
    }
    let hash = cipher.hash();
    let shared: Vec<u8> = match server_group {
        GROUP_X25519 => {
            let key: [u8; 32] = server_key
                .as_slice()
                .try_into()
                .map_err(|_| anyhow!("bad X25519 server key share"))?;
            client_secret
                .diffie_hellman(&PublicKey::from(key))
                .as_bytes()
                .to_vec()
        }
        GROUP_X25519_MLKEM768 => {
            if server_key.len() != 1088 + 32 {
                bail!(
                    "bad X25519MLKEM768 server key share length {}",
                    server_key.len()
                );
            }
            let dk = mlkem_dk
                .as_ref()
                .context("server selected X25519MLKEM768 but no ML-KEM key exists")?;
            let ct = ml_kem::Ciphertext::<MlKem768>::try_from(&server_key[..1088])
                .map_err(|_| anyhow!("invalid ML-KEM ciphertext length"))?;
            let mlkem_secret = dk
                .decapsulate(&ct)
                .map_err(|_| anyhow!("ML-KEM decapsulation failed"))?;
            let x25519_key: [u8; 32] = server_key[1088..1120]
                .try_into()
                .map_err(|_| anyhow!("bad hybrid X25519 key share"))?;
            let x25519_secret = client_secret.diffie_hellman(&PublicKey::from(x25519_key));
            let mut out = Vec::with_capacity(64);
            out.extend_from_slice(mlkem_secret.as_ref());
            out.extend_from_slice(x25519_secret.as_bytes());
            out
        }
        other => bail!("TLS server selected unsupported key exchange group 0x{other:04x}"),
    };
    let mut transcript = Transcript::new(hash);
    transcript.update(&hello);
    transcript.update(&server_hello.raw);

    let zeros = vec![0u8; hash.len()];
    let empty_hash = Transcript::new(hash).digest();
    let early = hkdf_extract(hash, &zeros, &zeros);
    let derived_early = derive_secret(hash, &early, "derived", &empty_hash)?;
    let handshake_secret = hkdf_extract(hash, &derived_early, &shared);
    let hello_hash = transcript.digest();
    let client_hs_secret = derive_secret(hash, &handshake_secret, "c hs traffic", &hello_hash)?;
    let server_hs_secret = derive_secret(hash, &handshake_secret, "s hs traffic", &hello_hash)?;
    let (client_hs_key, client_hs_iv) = derive_key_iv(cipher, &client_hs_secret)?;
    let (server_hs_key, server_hs_iv) = derive_key_iv(cipher, &server_hs_secret)?;
    let derived_hs = derive_secret(hash, &handshake_secret, "derived", &empty_hash)?;
    let master_secret = hkdf_extract(hash, &derived_hs, &zeros);
    let mut server_seq = 0u64;
    let mut hs_buf = server_hello_buf;
    let mut cert_der: Option<Vec<u8>> = None;
    let mut server_finished = false;
    while !server_finished {
        let (ty, payload) = read_plain_record(&mut stream).await?;
        if ty == 0x14 {
            continue;
        }
        if ty != 0x17 {
            bail!("unexpected plaintext TLS record type 0x{ty:02x} after ServerHello");
        }
        let (content_type, data) = decrypt_tls_record(
            cipher,
            &server_hs_key,
            &server_hs_iv,
            &mut server_seq,
            ty,
            &payload,
        )?;
        match content_type {
            0x16 => hs_buf.extend_from_slice(&data),
            0x15 => bail!("TLS server sent encrypted alert: {data:?}"),
            other => bail!("unexpected encrypted TLS content type 0x{other:02x} during handshake"),
        }
        let messages = take_handshake_messages(&mut hs_buf)?;
        for msg in messages {
            match msg.msg_type {
                0x08 => transcript.update(&msg.raw),
                0x0b => {
                    let certs = parse_certificate_message(&msg.body)?;
                    verify_certificate(opts, &certs, auth_key.as_ref())?;
                    cert_der = certs.first().cloned();
                    transcript.update(&msg.raw);
                }
                0x0f => {
                    if msg.body.len() < 4 {
                        bail!("truncated CertificateVerify message");
                    }
                    let scheme = u16::from_be_bytes([msg.body[0], msg.body[1]]);
                    let sig_len = u16::from_be_bytes([msg.body[2], msg.body[3]]) as usize;
                    if msg.body.len() < 4 + sig_len {
                        bail!("truncated CertificateVerify signature");
                    }
                    let cert = cert_der
                        .as_deref()
                        .context("CertificateVerify before Certificate")?;
                    verify_certificate_verify(
                        cert,
                        scheme,
                        &msg.body[4..4 + sig_len],
                        &transcript.digest(),
                    )?;
                    transcript.update(&msg.raw);
                }
                0x14 => {
                    let finished_key =
                        expand_label(hash, &server_hs_secret, "finished", &[], hash.len())?;
                    let expected = hash.hmac(&finished_key, &transcript.digest());
                    if expected.ct_eq(&msg.body).unwrap_u8() != 1 {
                        bail!("TLS server Finished verification failed");
                    }
                    transcript.update(&msg.raw);
                    server_finished = true;
                }
                _ => transcript.update(&msg.raw),
            }
        }
    }

    let transcript_after_server_finished = transcript.digest();
    let client_app_secret = derive_secret(
        hash,
        &master_secret,
        "c ap traffic",
        &transcript_after_server_finished,
    )?;
    let server_app_secret = derive_secret(
        hash,
        &master_secret,
        "s ap traffic",
        &transcript_after_server_finished,
    )?;
    let (client_app_key, client_app_iv) = derive_key_iv(cipher, &client_app_secret)?;
    let (server_app_key, server_app_iv) = derive_key_iv(cipher, &server_app_secret)?;

    // Client Finished, encrypted with the client handshake traffic key.
    let client_finished_key = expand_label(hash, &client_hs_secret, "finished", &[], hash.len())?;
    let verify_data = hash.hmac(&client_finished_key, &transcript.digest());
    let mut finished = Vec::with_capacity(4 + verify_data.len());
    finished.push(0x14);
    finished.push(((verify_data.len() >> 16) & 0xff) as u8);
    finished.push(((verify_data.len() >> 8) & 0xff) as u8);
    finished.push((verify_data.len() & 0xff) as u8);
    finished.extend_from_slice(&verify_data);
    let mut client_seq = 0u64;
    let finished_record = encrypt_tls_record(
        cipher,
        &client_hs_key,
        &client_hs_iv,
        &mut client_seq,
        0x16,
        &finished,
    )?;
    stream
        .write_all(&finished_record)
        .await
        .context("write TLS client Finished")?;
    stream.flush().await?;

    if let Some(mut key) = auth_key {
        key.zeroize();
    }
    Ok(Box::new(Tls13Stream {
        inner: stream,
        cipher,
        read_key: server_app_key,
        read_iv: server_app_iv,
        read_seq: 0,
        read_secret: server_app_secret,
        write_key: client_app_key,
        write_iv: client_app_iv,
        write_seq: 0,
        write_secret: client_app_secret,
        raw_in: Vec::new(),
        plain_out: Vec::new(),
        handshake_in: Vec::new(),
        out_buf: Vec::new(),
        out_pos: 0,
        pending_write_len: None,
        eof: false,
    }))
}

fn hkdf_extract_bytes(hash: HashKind, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    hkdf_extract(hash, salt, ikm)
}

fn reality_auth_info() -> Vec<u8> {
    b"REALITY".to_vec()
}

impl HandshakeMessage {
    fn random_is_hrr(&self) -> bool {
        self.msg_type == 0x02
            && self.body.len() >= 34
            && self.body[2..34]
                == [
                    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e,
                    0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e,
                    0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
                ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_id_parsing_pads_to_eight_bytes() {
        assert_eq!(parse_short_id("").unwrap(), [0u8; 8]);
        assert_eq!(
            parse_short_id("01ab").unwrap(),
            [0x01, 0xab, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            parse_short_id("0011223344556677").unwrap(),
            [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]
        );
        assert!(parse_short_id("xyz").is_err());
        assert!(parse_short_id("001122334455667788").is_err());
    }

    #[test]
    fn key_parsing_accepts_base64url_and_hex() {
        let key = decode_key32("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8").unwrap();
        assert_eq!(key[0], 0);
        assert_eq!(key[31], 31);
        let hex_key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
        assert_eq!(decode_key32(hex_key).unwrap(), key);
        assert!(decode_key32("short").is_err());
    }

    #[test]
    fn client_hello_profile_shape_is_stable() {
        let random = [0x11u8; 32];
        let session = [0x22u8; 32];
        let pubkey = [0x33u8; 32];
        let (chrome, offset) = build_client_hello(
            FingerprintProfile::Chrome,
            "example.com",
            &[],
            &random,
            &session,
            &pubkey,
            None,
            false,
        )
        .unwrap();
        assert_eq!(offset, CLIENT_HELLO_SESSION_ID_OFFSET);
        assert_eq!(chrome[0], 0x01);
        assert_eq!(&chrome[offset..offset + 32], &session);
        let (firefox, _) = build_client_hello(
            FingerprintProfile::Firefox,
            "example.com",
            &[],
            &random,
            &session,
            &pubkey,
            None,
            false,
        )
        .unwrap();
        assert_ne!(chrome, firefox);
        // GREASE cipher present in Chrome, absent in Firefox.
        assert!(chrome
            .windows(2)
            .any(|w| u16::from_be_bytes([w[0], w[1]]) & 0x0f0f == 0x0a0a));
        assert!(!firefox
            .windows(2)
            .any(|w| u16::from_be_bytes([w[0], w[1]]) & 0x0f0f == 0x0a0a));
        // REALITY adds the hybrid key share before X25519.
        let mlkem = [0x44u8; 1184];
        let (reality, _) = build_client_hello(
            FingerprintProfile::Chrome,
            "example.com",
            &[],
            &random,
            &session,
            &pubkey,
            Some(&mlkem),
            true,
        )
        .unwrap();
        let marker = [0x11, 0xec];
        assert!(reality.windows(2).any(|w| w == marker));
        assert!(chrome.windows(2).all(|w| w != marker));
    }

    #[test]
    fn firefox_client_hello_fixed_vector() {
        let (hello, _) = build_client_hello(
            FingerprintProfile::Firefox,
            "example.com",
            &["h2".to_owned(), "http/1.1".to_owned()],
            &[0x11; 32],
            &[0x22; 32],
            &[0x33; 32],
            None,
            false,
        )
        .unwrap();
        let digest = hex::encode(Sha256::digest(&hello));
        assert_eq!(
            digest, "c01658c3200d2722f87b861392c2d2ba23638485c6252f0656bcc2ea10776e7b",
            "Firefox ClientHello layout changed"
        );
    }

    #[test]
    fn client_hello_cipher_suites_can_be_restricted() {
        let (mut hello, _) = build_client_hello(
            FingerprintProfile::Firefox,
            "example.com",
            &[],
            &[0x11; 32],
            &[0x22; 32],
            &[0x33; 32],
            None,
            false,
        )
        .unwrap();
        let original_len = hello.len();
        restrict_client_hello_suites(&mut hello, &[0x1301]).unwrap();
        assert!(hello.len() < original_len);
        let sid_len = hello[4 + 2 + 32] as usize;
        let suites_off = 4 + 2 + 32 + 1 + sid_len;
        let suites_len = u16::from_be_bytes([hello[suites_off], hello[suites_off + 1]]) as usize;
        let suites: Vec<u16> = (suites_off + 2..suites_off + 2 + suites_len)
            .step_by(2)
            .map(|i| u16::from_be_bytes([hello[i], hello[i + 1]]))
            .collect();
        assert_eq!(suites, vec![0x1301]);
        let hs_len = ((hello[1] as usize) << 16) | ((hello[2] as usize) << 8) | hello[3] as usize;
        assert_eq!(hs_len, hello.len() - 4);
        // The X25519 key share bytes survive the rewrite.
        let x25519 = [0x33u8; 32];
        assert!(hello.windows(32).any(|w| w == x25519));
        // A GREASE suite in Chrome's hello is kept.
        let (mut chrome, _) = build_client_hello(
            FingerprintProfile::Chrome,
            "example.com",
            &[],
            &[0x11; 32],
            &[0x22; 32],
            &[0x33; 32],
            None,
            false,
        )
        .unwrap();
        restrict_client_hello_suites(&mut chrome, &[0x1302]).unwrap();
        let sid_len = chrome[4 + 2 + 32] as usize;
        let suites_off = 4 + 2 + 32 + 1 + sid_len;
        let suites_len = u16::from_be_bytes([chrome[suites_off], chrome[suites_off + 1]]) as usize;
        let suites: Vec<u16> = (suites_off + 2..suites_off + 2 + suites_len)
            .step_by(2)
            .map(|i| u16::from_be_bytes([chrome[i], chrome[i + 1]]))
            .collect();
        assert!(suites.contains(&0x1302));
        assert!(suites.iter().any(|s| s & 0x0f0f == 0x0a0a), "GREASE kept");
        assert!(!suites.contains(&0x1301));
    }

    // ---- RSA CertificateVerify -------------------------------------------

    // Fixed RSA-2048 vector generated with OpenSSL 3.5 (tmp/netsec/gen_rsa_vectors.py):
    // modulus n, exponent e, and RSASSA-PSS signatures with salt length = digest
    // length over b' ' * 64 + b"TLS 1.3, server CertificateVerify\0" + [0xAB; 32].
    const RSA_N: &str = "\
bb7b7ae31507487760cf9573e868b4579f98fe414b7c99abb070ce2c762eefe9df76c4785757787fea6ba72490b22bbc07649d103ecb47\
d9e9efc8892ce9685e3097f08bf664f3c204bc938a6bcb297c9f864d6de6df45367ca898139011e75a952146742a868edfc01d22424a7e\
9957e8c4189fc16c82bf7bfd80343f295c84589e8eb9ff2b0ebe200d841f5747afbf82ae1b15ae057d343fd157f4c99f552b3c864a460a\
3ce743b63d1ccfb5638560a92ba6106aa582b964b6f4b3a1ff4c80b2e346204e9c2f6a9e07afa7fc10dab2ffe9ebae5f417ec0a75f840e\
cc41835bd6f0d6b7771cf768121527f7a62a8f57b69bf10fe19eb290341a72cc32e9f389";
    const RSA_E: &str = "010001";
    const RSA_SIG256: &str = "\
0983ce40148158c3225952bc0a3841e0e7a89a83717f70b464a5f0c19d0ee5ba7667c8c2aa60be8ade6f5519932e70a67540f3cb203e25\
1ac937ba22d2a22c510bc14914b421a558b929f45062d22456a977f6d022a4edbdef81014a4b2305fc38702e735e152ed49f15aa68170e\
2e35b301eea9465ceaefd9fffcb5db6c61060fc67d5d0249b39527e20f3f3432e2c153be1ca83c4ec7534a7e06a5f186b553a0ae25709f\
feed6d6fcf5c3accf80d3fb3ff00683d4bb7f14dd8cf4aab4493b9e333c60a56d18ec4b5417fcb72ca9de6d8c3ee2dfa6912cc916756aa\
45e810af08de4f68abcd1be9c8722ace6c80ba29f05fb0f9d2fa47949c80b52299fb6783";
    const RSA_SIG384: &str = "\
53e78d2ed059c8329cb9e105414ed96ad5f864ae9fbb8116484c895e32987b6aa4d8942168bbb2f3573d7a08ab4b79898e1956f6658fb6\
e1e274b7b7d494cb0212743e8c6e33a1d8874d5973d1f19e7bc562d14efd2f05a69d629c717e1f0e17ee3298e85270d47b93823f7961ea\
27441261597c010793cb47bb68d547b8700df8e4caaabbbc5ea88bffbf347ccb7590f956eb82ee8d3e7739d8bb57a409a9b638fa055eee\
09c7231e2f3fbfe003bd40ba07579c4295b47a8c8f3a6860dc3c017546a4734af6e1fc74508c409968aa8013f601a5fc6c202278616dd6\
0a4d1a590a2d0a716ddf4f996e3b7f56c0f68dd8a40c4eee12af94b5d6104afcc18594e2";
    const RSA_SIG512: &str = "\
50027c6d2764d3a0c9fdf914c5e692583326ed37baa36e442ef80ec0823c2184e5e7e7dd810d0a00785fae22a106abad1eaa3b287a21e3\
9ea9a5608341ba49df3c33bb05bf1b58101a1d1a1012d6a52166055ae9df0267b77074ed4d7df5d0735b2774f686de84d4b860d50d1019\
a69fcfeacdc34264c12a9d59879b9b226285271c6ff76b126da2994e6c47c9aeabbbf157ba1bd6ce210f84d05ae38f6b9d069886999985\
c5aa95c536749120d2440803c2da399eb6322d65bdc973f01e5561df70b9f95cb85c28da974bf041cc58cea57b4714f9698bfbbe1bfe7d\
43151262a950b20f35ed184d661378b4d8c23e1a24e85c734468550592b2d2c330509301";
    const RSA_TRANSCRIPT: [u8; 32] = [0xAB; 32];

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if content.len() < 0x80 {
            out.push(content.len() as u8);
        } else if content.len() <= 0xff {
            out.push(0x81);
            out.push(content.len() as u8);
        } else {
            out.push(0x82);
            out.push((content.len() >> 8) as u8);
            out.push(content.len() as u8);
        }
        out.extend_from_slice(content);
        out
    }

    fn oid(oid: &[u8]) -> Vec<u8> {
        tlv(0x06, oid)
    }

    fn positive_int(hex_str: &str) -> Vec<u8> {
        let mut bytes = hex::decode(hex_str).unwrap();
        if bytes[0] & 0x80 != 0 {
            bytes.insert(0, 0);
        }
        tlv(0x02, &bytes)
    }

    /// Builds an RSA SubjectPublicKeyInfo; `pss_hash` selects an id-RSASSA-PSS
    /// key with consistent PSS parameters, `None` an rsaEncryption key.
    fn rsa_spki(pss_hash: Option<(&[u8], u8)>) -> Vec<u8> {
        let mut key = positive_int(RSA_N);
        key.extend_from_slice(&positive_int(RSA_E));
        let key = tlv(0x30, &key);
        let mut bits = vec![0u8];
        bits.extend_from_slice(&key);
        let bits = tlv(0x03, &bits);
        let alg = match pss_hash {
            None => {
                let mut inner = oid(OID_RSA_ENCRYPTION);
                inner.extend_from_slice(&tlv(0x05, &[]));
                tlv(0x30, &inner)
            }
            Some((hash_oid, hash_len)) => {
                let mut hash_alg = oid(hash_oid);
                hash_alg.extend_from_slice(&tlv(0x05, &[]));
                let hash_alg = tlv(0x30, &hash_alg);
                let mut mgf = oid(OID_MGF1);
                mgf.extend_from_slice(&hash_alg);
                let mut params = tlv(0xa0, &hash_alg);
                params.extend_from_slice(&tlv(0xa1, &tlv(0x30, &mgf)));
                params.extend_from_slice(&tlv(0xa2, &tlv(0x02, &[hash_len])));
                params.extend_from_slice(&tlv(0xa3, &tlv(0x02, &[0x01])));
                let mut inner = oid(OID_RSASSA_PSS);
                inner.extend_from_slice(&tlv(0x30, &params));
                tlv(0x30, &inner)
            }
        };
        let mut spki = alg;
        spki.extend_from_slice(&bits);
        tlv(0x30, &spki)
    }

    /// Minimal DER certificate: SEQUENCE { tbsCertificate, signatureAlgorithm,
    /// signatureValue }. Only the SubjectPublicKeyInfo is meaningful.
    fn synthetic_cert(spki: &[u8]) -> Vec<u8> {
        let mut sig_alg_inner = oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]);
        sig_alg_inner.extend_from_slice(&tlv(0x05, &[]));
        let sig_alg = tlv(0x30, &sig_alg_inner);
        let name = tlv(0x30, &tlv(0x31, &tlv(0x30, &[])));
        let mut validity = tlv(0x17, b"250101000000Z");
        validity.extend_from_slice(&tlv(0x17, b"350101000000Z"));
        let validity = tlv(0x30, &validity);
        let mut tbs = positive_int("01");
        tbs.extend_from_slice(&sig_alg);
        tbs.extend_from_slice(&name);
        tbs.extend_from_slice(&validity);
        tbs.extend_from_slice(&name);
        tbs.extend_from_slice(spki);
        let tbs = tlv(0x30, &tbs);
        let mut cert = tbs;
        cert.extend_from_slice(&sig_alg);
        cert.extend_from_slice(&tlv(0x03, &[0x00, 0x01]));
        tlv(0x30, &cert)
    }

    fn rsa_pss_sig(hex_sig: &str) -> Vec<u8> {
        hex::decode(hex_sig).unwrap()
    }

    #[test]
    fn rsa_spki_extraction_parses_modulus_and_exponent() {
        let cert = synthetic_cert(&rsa_spki(None));
        let spki = extract_rsa_spki(&cert).unwrap();
        assert_eq!(hex::encode(&spki.n), RSA_N);
        assert_eq!(hex::encode(&spki.e), RSA_E);
        assert!(!spki.pss_key);
        assert!(spki.pss_params.is_none());
        // A truncated certificate is rejected instead of panicking.
        assert!(extract_rsa_spki(&cert[..cert.len() / 2]).is_err());
        // An SPKI without an algorithm OID is not an RSA key.
        assert!(extract_rsa_spki(&synthetic_cert(&tlv(0x30, &[]))).is_err());
    }

    #[test]
    fn rsa_pss_rsae_certificate_verify() {
        let cert = synthetic_cert(&rsa_spki(None));
        for (scheme, sig) in [
            (0x0804u16, RSA_SIG256),
            (0x0805, RSA_SIG384),
            (0x0806, RSA_SIG512),
        ] {
            verify_certificate_verify(&cert, scheme, &rsa_pss_sig(sig), &RSA_TRANSCRIPT)
                .unwrap_or_else(|e| panic!("scheme 0x{scheme:04x}: {e:#}"));
        }
        // A tampered signature fails.
        let mut bad = rsa_pss_sig(RSA_SIG256);
        bad[10] ^= 0x01;
        assert!(verify_certificate_verify(&cert, 0x0804, &bad, &RSA_TRANSCRIPT).is_err());
        // A different transcript hash fails.
        assert!(
            verify_certificate_verify(&cert, 0x0804, &rsa_pss_sig(RSA_SIG256), &[0xAC; 32])
                .is_err()
        );
        // rsa_pss_pss_* requires an id-RSASSA-PSS key.
        assert!(verify_certificate_verify(
            &cert,
            0x0809,
            &rsa_pss_sig(RSA_SIG256),
            &RSA_TRANSCRIPT
        )
        .is_err());
    }

    #[test]
    fn rsa_pss_pss_certificate_verify_checks_key_parameters() {
        let cert256 = synthetic_cert(&rsa_spki(Some((OID_SHA256, 32))));
        let spki = extract_rsa_spki(&cert256).unwrap();
        assert!(spki.pss_key);
        assert!(spki.pss_params.is_some());
        verify_certificate_verify(&cert256, 0x0809, &rsa_pss_sig(RSA_SIG256), &RSA_TRANSCRIPT)
            .unwrap();
        let cert384 = synthetic_cert(&rsa_spki(Some((OID_SHA384, 48))));
        verify_certificate_verify(&cert384, 0x080a, &rsa_pss_sig(RSA_SIG384), &RSA_TRANSCRIPT)
            .unwrap();
        let cert512 = synthetic_cert(&rsa_spki(Some((OID_SHA512, 64))));
        verify_certificate_verify(&cert512, 0x080b, &rsa_pss_sig(RSA_SIG512), &RSA_TRANSCRIPT)
            .unwrap();
        // The scheme must match the key's declared hash / salt length.
        assert!(verify_certificate_verify(
            &cert256,
            0x080a,
            &rsa_pss_sig(RSA_SIG384),
            &RSA_TRANSCRIPT
        )
        .is_err());
        // rsa_pss_rsae_* requires an rsaEncryption key.
        assert!(verify_certificate_verify(
            &cert256,
            0x0804,
            &rsa_pss_sig(RSA_SIG256),
            &RSA_TRANSCRIPT
        )
        .is_err());
    }
}
