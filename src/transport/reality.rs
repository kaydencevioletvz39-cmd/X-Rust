//! REALITY server/client authentication and transport.
//!
//! The REALITY handshake is a normal TLS 1.3 handshake with two extra rules:
//! * the client puts a 16-byte record (version, timestamp, shortId) encrypted
//!   with AES-256-GCM into `ClientHello.legacy_session_id`; the key is
//!   HKDF-SHA256 of X25519(client key_share, server public key), salted with
//!   the first 20 bytes of ClientHello.random;
//! * the server answers with an Ed25519 certificate whose X.509 signature
//!   field is replaced by HMAC-SHA512(authKey, ed25519 public key).
//!
//! Authentication failures are transparently mirrored to `dest` byte for
//! byte, so a probe sees the real target's TLS server. Successful connections
//! are handed to rustls as a TLS 1.3 server using a replayed ClientHello.
//! The fallback path opens `dest` (bounded by a connect timeout), writes the
//! bytes already read from the probe, then relays both directions with
//! `copy_bidirectional`: TCP half-closes are propagated, so a probe that shuts
//! down its write side still receives the complete dest response.
//!
//! Fallback relays need no credentials, so they are bounded:
//! * at most `REALITY_MIRROR_MAX_CONCURRENT` (512) relays run at once. A
//!   probe that arrives while the cap is reached is closed immediately (its
//!   socket is dropped, so the probe sees EOF, not REALITY error bytes) and
//!   no `dest` connection is opened for it;
//! * an established relay is closed after `REALITY_RELAY_IDLE_TIMEOUT`
//!   (300 s, the Xray session-policy `connIdle` default) without traffic in
//!   either direction. The deadline is recomputed from the last byte moved in
//!   either direction, so any activity resets it and an active transfer is
//!   never cut off; it is not a fixed total-duration timeout.

#![allow(deprecated)] // rustls 0.23 marks the infallible builder helpers deprecated.

use crate::address::Target;
use crate::config::RealitySettings;
use crate::stream::{boxed, BoxStream};
use crate::transport::fingerprint::{
    connect_tls13, decode_key32, decrypt_tls_record, derive_key_iv, derive_secret,
    encrypt_tls_record, expand_label, extension, hkdf_extract, parse_short_id, put_u16,
    take_handshake_messages, FingerprintProfile, RealityAuthParams, Tls13Options, Tls13Stream,
    TlsCipher, Transcript,
};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::Aes256Gcm;
use anyhow::{anyhow, bail, Context, Result};
use hkdf::Hkdf;
use kem::Encapsulate;
use ml_kem::{EncodedSizeUser, KemCore, MlKem768};
use rand::rngs::OsRng;
use rand::RngCore;
use ring::hmac;
use ring::signature::Ed25519KeyPair;
use sha2::Sha256;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

const REALITY_CERT_SIGNATURE_LEN: usize = 64;
const GROUP_X25519: u16 = 0x001d;
const GROUP_X25519_MLKEM768: u16 = 0x11ec;

const REALITY_INITIAL_READ_TIMEOUT: Duration = Duration::from_secs(5);
const REALITY_DEST_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Bound for the first flight write (the bytes already consumed from the
/// probe); connection setup only, independent of the relay's idle limit.
const REALITY_INITIAL_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum number of concurrent unauthenticated fallback (mirror) relays. A
/// probe beyond the cap is closed without opening a `dest` connection, so
/// unauthenticated clients cannot accumulate unbounded relay sessions.
const REALITY_MIRROR_MAX_CONCURRENT: usize = 512;
/// Inactivity limit for an established fallback relay, matching Xray's default
/// session policy `connIdle` (300 s). The timer resets whenever bytes move in
/// either direction, so active transfers are never cut off; a relay that is
/// silent in both directions for this long has both sockets closed.
const REALITY_RELAY_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

fn dest_string(settings: &RealitySettings) -> Result<Option<String>> {
    let value = settings.dest.as_ref().or(settings.target.as_ref());
    let Some(value) = value else {
        return Ok(None);
    };
    let text = if let Some(s) = value.as_str() {
        s.trim().to_owned()
    } else if let Some(n) = value.as_u64() {
        if n == 0 || n > u16::MAX as u64 {
            bail!("realitySettings.dest port must be 1..65535 (got {n})");
        }
        format!("localhost:{n}")
    } else {
        bail!("realitySettings.dest/target must be a string or port number");
    };
    if text.is_empty() {
        return Ok(None);
    }
    if text.starts_with('/') || text.starts_with('@') {
        bail!("realitySettings.dest unix sockets are not supported by this build");
    }
    if let Ok(port) = text.parse::<u16>() {
        if port == 0 {
            bail!("realitySettings.dest port must be 1..65535 (got 0)");
        }
        return Ok(Some(format!("localhost:{port}")));
    }
    // `host:port` or `[IPv6]:port`; Xray validates dest with `net.SplitHostPort`,
    // which rejects unbracketed IPv6 literals, non-numeric ports and port 0.
    let (host, port_text) = if let Some(rest) = text.strip_prefix('[') {
        let Some((addr, tail)) = rest.split_once(']') else {
            bail!("realitySettings.dest has an unterminated IPv6 bracket (got {text:?})");
        };
        let Some(port_text) = tail.strip_prefix(':') else {
            bail!("realitySettings.dest must be \"[IPv6]:port\" (got {text:?})");
        };
        if addr.parse::<std::net::Ipv6Addr>().is_err() {
            bail!("realitySettings.dest has an invalid bracketed IPv6 address (got {text:?})");
        }
        (format!("[{addr}]"), port_text)
    } else {
        let Some((host, port_text)) = text.rsplit_once(':') else {
            bail!("realitySettings.dest must be host:port or a port number (got {text:?})");
        };
        if host.contains(':') {
            bail!(
                "realitySettings.dest IPv6 literal must be bracketed as \"[addr]:port\" (got {text:?})"
            );
        }
        if host.is_empty() {
            bail!("realitySettings.dest is missing a host (got {text:?})");
        }
        if host.contains('[') || host.contains(']') {
            bail!("realitySettings.dest has a malformed host (got {text:?})");
        }
        (host.to_owned(), port_text)
    };
    let port: u16 = port_text.parse().map_err(|_| {
        anyhow!("realitySettings.dest port must be numeric 1..65535 (got {port_text:?})")
    })?;
    if port == 0 {
        bail!("realitySettings.dest port must be 1..65535 (got 0)");
    }
    Ok(Some(format!("{host}:{port}")))
}

fn parse_version(raw: &str) -> Result<Option<[u8; 3]>> {
    if raw.trim().is_empty() {
        return Ok(None);
    }
    let mut out = [0u8; 3];
    let parts: Vec<&str> = raw.trim().split('.').collect();
    if parts.len() > 3 {
        bail!("invalid REALITY client version {raw:?}");
    }
    for (i, part) in parts.iter().enumerate() {
        let value: u16 = part
            .parse()
            .with_context(|| format!("invalid REALITY client version {raw:?}"))?;
        if value > 255 {
            bail!("REALITY client version component {value} is out of range");
        }
        out[i] = value as u8;
    }
    Ok(Some(out))
}

fn decode_short_ids(short_ids: &[String]) -> Result<Vec<[u8; 8]>> {
    let mut out = Vec::new();
    for raw in short_ids {
        out.push(parse_short_id(raw)?);
    }
    Ok(out)
}

/// Validates server-side REALITY settings during `x-rust check`.
pub fn validate_server(settings: &RealitySettings) -> Result<()> {
    if !settings.extra.is_empty() {
        let mut keys: Vec<&String> = settings.extra.keys().collect();
        keys.sort();
        bail!(
            "unsupported realitySettings field(s) for server: {}",
            keys.iter()
                .map(|k| k.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if dest_string(settings)?.is_none() {
        bail!("realitySettings server requires \"dest\"");
    }
    if settings.server_names.is_empty() {
        bail!("realitySettings server requires non-empty \"serverNames\"");
    }
    if settings.xver > 2 {
        bail!("realitySettings.xver only accepts 0, 1, 2");
    }
    if settings.xver != 0 {
        bail!("realitySettings.xver PROXY protocol header (1/2) is not supported by this build");
    }
    if settings.private_key.is_empty() {
        bail!("realitySettings server requires \"privateKey\"");
    }
    decode_key32(&settings.private_key).context("realitySettings.privateKey")?;
    if settings.short_ids.is_empty() {
        bail!("realitySettings server requires non-empty \"shortIds\"");
    }
    decode_short_ids(&settings.short_ids)?;
    parse_version(&settings.min_client_ver)?;
    parse_version(&settings.max_client_ver)?;
    Ok(())
}

/// Validates client-side REALITY settings during `x-rust check`.
pub fn validate_client(settings: &RealitySettings) -> Result<()> {
    if !settings.extra.is_empty() {
        let mut keys: Vec<&String> = settings.extra.keys().collect();
        keys.sort();
        bail!(
            "unsupported realitySettings field(s) for client: {}",
            keys.iter()
                .map(|k| k.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if !settings.server_names.is_empty() {
        bail!("realitySettings client must use \"serverName\", not \"serverNames\"");
    }
    if !settings.short_ids.is_empty() {
        bail!("realitySettings client must use \"shortId\", not \"shortIds\"");
    }
    let public_key = if settings.public_key.is_empty() {
        &settings.password
    } else {
        &settings.public_key
    };
    if public_key.is_empty() {
        bail!("realitySettings client requires \"publicKey\"");
    }
    decode_key32(public_key).context("realitySettings.publicKey")?;
    parse_short_id(&settings.short_id)?;
    let fingerprint = if settings.fingerprint.is_empty() {
        "chrome"
    } else {
        &settings.fingerprint
    };
    FingerprintProfile::parse(fingerprint)?;
    if settings.spider_x.is_empty() {
        // Xray defaults this to "/".
    } else if !settings.spider_x.starts_with('/') {
        bail!("realitySettings.spiderX must start with '/'");
    }
    Ok(())
}

fn client_settings_from(settings: &RealitySettings) -> Result<Tls13Options> {
    let public_key_raw = if settings.public_key.is_empty() {
        &settings.password
    } else {
        &settings.public_key
    };
    let public_key = decode_key32(public_key_raw)?;
    let short_id = parse_short_id(&settings.short_id)?;
    let fingerprint = if settings.fingerprint.is_empty() {
        "chrome"
    } else {
        &settings.fingerprint
    };
    let profile = FingerprintProfile::parse(fingerprint)?;
    let mut opts = Tls13Options::new(settings.server_name.clone(), profile);
    opts.reality = Some(RealityAuthParams {
        public_key,
        short_id,
        version: [26, 11, 9],
    });
    opts.spider_x = if settings.spider_x.is_empty() {
        "/".to_owned()
    } else {
        settings.spider_x.clone()
    };
    Ok(opts)
}

/// Connects to a REALITY server and returns a TLS 1.3 stream.
pub async fn connect(server: &Target, settings: &RealitySettings) -> Result<BoxStream> {
    validate_client(settings)?;
    let mut opts = client_settings_from(settings)?;
    if opts.server_name.is_empty() {
        opts.server_name = server.address.to_string();
    }
    let addr = server.resolve().await?;
    let tcp = TcpStream::connect(addr)
        .await
        .with_context(|| format!("TCP connect to REALITY server {server} failed"))?;
    let _ = tcp.set_nodelay(true);
    let stream: BoxStream = boxed(tcp);
    let permit = timeout(
        Duration::from_secs(5),
        handshake_semaphore().acquire_owned(),
    )
    .await
    .context("REALITY client handshake concurrency limit timed out")?
    .map_err(|_| anyhow!("REALITY handshake semaphore closed"))?;
    let result = timeout(Duration::from_secs(15), connect_tls13(stream, &opts))
        .await
        .context("REALITY client handshake timed out")?;
    drop(permit);
    result.context("REALITY client handshake")
}

type RealityCertTemplate = (Vec<u8>, Vec<u8>, [u8; 32]);

fn reality_cert_template() -> Result<&'static RealityCertTemplate> {
    static TEMPLATE: OnceLock<Result<RealityCertTemplate, String>> = OnceLock::new();
    let result = TEMPLATE.get_or_init(|| {
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)
            .map_err(|e| format!("generate REALITY Ed25519 key: {e}"))?;
        let params = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .map_err(|e| format!("REALITY certificate params: {e}"))?;
        let cert = params
            .self_signed(&key_pair)
            .map_err(|e| format!("generate REALITY certificate: {e}"))?;
        let pubkey: [u8; 32] = key_pair
            .public_key_raw()
            .try_into()
            .map_err(|_| "REALITY Ed25519 public key length".to_owned())?;
        Ok((cert.der().to_vec(), key_pair.serialize_der(), pubkey))
    });
    match result {
        Ok(v) => Ok(v),
        Err(e) => bail!("{e}"),
    }
}

struct ParsedClientHello {
    client_random: [u8; 32],
    session_id: [u8; 32],
    key_share: [u8; 32],
    sni: String,
    sig_algs: Vec<u16>,
    cipher_suites: Vec<u16>,
    key_shares: Vec<(u16, Vec<u8>)>,
    alpn: Vec<String>,
    raw_handshake: Vec<u8>,
    zeroed_handshake: Vec<u8>,
}

fn parse_client_hello(handshake: &[u8]) -> Option<ParsedClientHello> {
    if handshake.len() < 4 + 67 || handshake[0] != 0x01 {
        return None;
    }
    let hs_len =
        ((handshake[1] as usize) << 16) | ((handshake[2] as usize) << 8) | handshake[3] as usize;
    if handshake.len() < 4 + hs_len {
        return None;
    }
    let body = &handshake[4..4 + hs_len];
    if body.len() < 67 || body[34] != 32 {
        return None;
    }
    let client_random: [u8; 32] = body[2..34].try_into().ok()?;
    let session_id: [u8; 32] = body[35..67].try_into().ok()?;
    let mut zeroed = handshake[..4 + hs_len].to_vec();
    zeroed[39..71].fill(0);

    let mut pos = 67usize;
    if pos + 2 > body.len() {
        return None;
    }
    let suites_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if pos + suites_len > body.len() || suites_len % 2 != 0 {
        return None;
    }
    let mut cipher_suites = Vec::with_capacity(suites_len / 2);
    for i in (pos..pos + suites_len).step_by(2) {
        cipher_suites.push(u16::from_be_bytes([body[i], body[i + 1]]));
    }
    pos += suites_len;
    if pos + 1 > body.len() {
        return None;
    }
    pos += 1 + body[pos] as usize;
    if pos + 2 > body.len() {
        return None;
    }
    let ext_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_len).min(body.len());
    let mut sni = String::new();
    let mut x25519: Option<[u8; 32]> = None;
    let mut hybrid: Option<[u8; 32]> = None;
    let mut key_shares: Vec<(u16, Vec<u8>)> = Vec::new();
    let mut alpn: Vec<String> = Vec::new();
    let mut sig_algs = Vec::new();
    let mut supports_tls13 = false;
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + len > ext_end {
            break;
        }
        let ext = &body[pos..pos + len];
        pos += len;
        match ext_type {
            0x0000 => {
                if ext.len() >= 5 {
                    let nlen = u16::from_be_bytes([ext[3], ext[4]]) as usize;
                    if ext.len() >= 5 + nlen {
                        sni = String::from_utf8_lossy(&ext[5..5 + nlen]).into_owned();
                    }
                }
            }
            0x002b if !ext.is_empty() => {
                let list_len = ext[0] as usize;
                let mut p = 1;
                while p + 2 <= ext.len().min(1 + list_len) {
                    if u16::from_be_bytes([ext[p], ext[p + 1]]) == 0x0304 {
                        supports_tls13 = true;
                    }
                    p += 2;
                }
            }
            0x0033 if ext.len() >= 2 => {
                let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
                let mut p = 2;
                let end = (2 + list_len).min(ext.len());
                while p + 4 <= end {
                    let group = u16::from_be_bytes([ext[p], ext[p + 1]]);
                    let klen = u16::from_be_bytes([ext[p + 2], ext[p + 3]]) as usize;
                    p += 4;
                    if p + klen > end {
                        break;
                    }
                    let key = &ext[p..p + klen];
                    key_shares.push((group, key.to_vec()));
                    if group == 0x001d && klen == 32 {
                        x25519 = key.try_into().ok();
                    } else if group == 0x11ec && klen >= 32 {
                        hybrid = key[klen - 32..].try_into().ok();
                    }
                    p += klen;
                }
            }
            0x000d if ext.len() >= 2 => {
                let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
                let mut p = 2;
                let end = (2 + list_len).min(ext.len());
                while p + 2 <= end {
                    sig_algs.push(u16::from_be_bytes([ext[p], ext[p + 1]]));
                    p += 2;
                }
            }
            0x0010 if ext.len() >= 2 => {
                let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
                let mut p = 2;
                let end = (2 + list_len).min(ext.len());
                while p < end {
                    let n = ext[p] as usize;
                    p += 1;
                    if p + n > end {
                        break;
                    }
                    alpn.push(String::from_utf8_lossy(&ext[p..p + n]).into_owned());
                    p += n;
                }
            }
            _ => {}
        }
    }
    if !supports_tls13 {
        return None;
    }
    Some(ParsedClientHello {
        client_random,
        session_id,
        key_share: x25519.or(hybrid)?,
        sni,
        sig_algs,
        cipher_suites,
        key_shares,
        alpn,
        raw_handshake: handshake[..4 + hs_len].to_vec(),
        zeroed_handshake: zeroed,
    })
}

struct RealityAuth {
    auth_key: [u8; 32],
}

impl Drop for RealityAuth {
    fn drop(&mut self) {
        self.auth_key.zeroize();
    }
}

fn handshake_semaphore() -> Arc<Semaphore> {
    static SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| Arc::new(Semaphore::new(1024))).clone()
}

/// Global permit pool for unauthenticated fallback (mirror) relays. Bounds
/// how many probes can hold an inbound socket, a `dest` connection and a relay
/// task at once; see [`REALITY_MIRROR_MAX_CONCURRENT`].
fn mirror_semaphore() -> Arc<Semaphore> {
    static SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| Arc::new(Semaphore::new(REALITY_MIRROR_MAX_CONCURRENT)))
        .clone()
}

fn authenticate(settings: &RealitySettings, parsed: &ParsedClientHello) -> Result<RealityAuth> {
    let server_names = &settings.server_names;
    if !server_names.iter().any(|n| n == &parsed.sni) {
        bail!("REALITY SNI not in serverNames");
    }
    let private_key = decode_key32(&settings.private_key)?;
    let secret = StaticSecret::from(private_key);
    let shared = secret.diffie_hellman(&PublicKey::from(parsed.key_share));
    let mut auth_key = [0u8; 32];
    let hk = Hkdf::<Sha256>::new(Some(&parsed.client_random[..20]), shared.as_bytes());
    hk.expand(b"REALITY", &mut auth_key)
        .map_err(|_| anyhow!("REALITY HKDF expand failed"))?;
    let cipher = Aes256Gcm::new_from_slice(&auth_key).map_err(|_| anyhow!("REALITY auth key"))?;
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&parsed.client_random[20..32]);
    let nonce = aes_gcm::Nonce::from_slice(&nonce);
    let plain = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &parsed.session_id,
                aad: &parsed.zeroed_handshake,
            },
        )
        .map_err(|_| anyhow!("REALITY session id authentication failed"))?;
    if plain.len() != 16 {
        bail!("REALITY session id plaintext length");
    }
    let client_ver = [plain[0], plain[1], plain[2]];
    if let Some(min) = parse_version(&settings.min_client_ver)? {
        if client_ver < min {
            bail!("REALITY client version is below minClientVer");
        }
    }
    if let Some(max) = parse_version(&settings.max_client_ver)? {
        if client_ver > max {
            bail!("REALITY client version is above maxClientVer");
        }
    }
    if settings.max_time_diff > 0 {
        let client_time = u32::from_be_bytes([plain[4], plain[5], plain[6], plain[7]]) as i64;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let diff_ms = (now - client_time).abs().saturating_mul(1000);
        if diff_ms > settings.max_time_diff as i64 {
            bail!("REALITY client timestamp is outside maxTimeDiff");
        }
    }
    let short_id: [u8; 8] = plain[8..16]
        .try_into()
        .map_err(|_| anyhow!("REALITY short id length"))?;
    let valid_short_ids = decode_short_ids(&settings.short_ids)?;
    if !valid_short_ids.iter().any(|id| id == &short_id) {
        bail!("REALITY shortId is not configured");
    }
    Ok(RealityAuth { auth_key })
}

fn empty_stream() -> BoxStream {
    boxed(tokio::io::empty())
}

/// Reads at most `len` bytes, returning the bytes already read together with
/// an optional error (EOF is reported as a short, error-free read). This keeps
/// partial ClientHello bytes available for the transparent dest fallback.
async fn read_exact_or_partial<S: AsyncRead + Unpin>(
    stream: &mut S,
    len: usize,
) -> (Vec<u8>, Option<anyhow::Error>) {
    let mut buf = vec![0u8; len];
    let mut filled = 0usize;
    let deadline = std::time::Instant::now() + REALITY_INITIAL_READ_TIMEOUT;
    while filled < len {
        let remaining = deadline
            .checked_duration_since(std::time::Instant::now())
            .unwrap_or_default();
        if remaining.as_nanos() == 0 {
            buf.truncate(filled);
            return (buf, Some(anyhow!("REALITY initial read timed out")));
        }
        match timeout(remaining, stream.read(&mut buf[filled..])).await {
            Ok(Ok(0)) => {
                buf.truncate(filled);
                return (buf, None);
            }
            Ok(Ok(n)) => filled += n,
            Ok(Err(e)) => {
                buf.truncate(filled);
                return (buf, Some(e.into()));
            }
            Err(_) => {
                buf.truncate(filled);
                return (buf, Some(anyhow!("REALITY initial read timed out")));
            }
        }
    }
    (buf, None)
}

/// How a bounded fallback relay ended.
#[derive(Debug)]
enum RelayEnd {
    /// Both directions finished (EOF propagated as half-closes); carries the
    /// byte counts copied client->dest and dest->client.
    Closed {
        client_to_target: u64,
        target_to_client: u64,
    },
    /// No byte moved in either direction for the idle limit.
    Idle,
}

/// Last-traffic timestamp shared by both relay directions. `touch` is called
/// whenever a read or write moves at least one byte, so the idle deadline
/// resets on traffic in either direction.
struct RelayActivity {
    base: Instant,
    last_nanos: AtomicU64,
}

impl RelayActivity {
    fn new() -> Self {
        Self {
            base: Instant::now(),
            last_nanos: AtomicU64::new(0),
        }
    }

    fn touch(&self) {
        let now = self.base.elapsed().as_nanos() as u64;
        self.last_nanos.store(now, Ordering::Release);
    }

    fn elapsed(&self) -> Duration {
        let last = self.last_nanos.load(Ordering::Acquire);
        let now = self.base.elapsed().as_nanos() as u64;
        Duration::from_nanos(now.saturating_sub(last))
    }
}

/// Wraps a relay stream and records activity whenever bytes are read or
/// written through it. Half-close and flushing are passed through untouched.
struct ActivityStream<S> {
    inner: S,
    activity: Arc<RelayActivity>,
}

impl<S> ActivityStream<S> {
    fn new(inner: S, activity: Arc<RelayActivity>) -> Self {
        Self { inner, activity }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ActivityStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &result {
            if buf.filled().len() > before {
                this.activity.touch();
            }
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ActivityStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &result {
            if *n > 0 {
                this.activity.touch();
            }
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Relays both directions with `copy_bidirectional` (each side's EOF becomes
/// a write-side shutdown of the peer, so half-closes are preserved) and ends
/// the session when no byte has moved in either direction for `idle`. The
/// idle timer is per-activity, not a total-duration limit: any traffic in
/// either direction extends it. On timeout the streams are dropped by the
/// caller, closing both sockets.
async fn relay_with_idle_timeout(
    client: BoxStream,
    target: BoxStream,
    idle: Duration,
) -> io::Result<RelayEnd> {
    let activity = Arc::new(RelayActivity::new());
    let mut client = ActivityStream::new(client, Arc::clone(&activity));
    let mut target = ActivityStream::new(target, Arc::clone(&activity));
    let copy = tokio::io::copy_bidirectional(&mut client, &mut target);
    tokio::pin!(copy);
    loop {
        let remaining = idle.saturating_sub(activity.elapsed());
        if remaining.is_zero() {
            return Ok(RelayEnd::Idle);
        }
        tokio::select! {
            biased;
            result = &mut copy => {
                let (client_to_target, target_to_client) = result?;
                return Ok(RelayEnd::Closed { client_to_target, target_to_client });
            }
            // Wakes at the current idle deadline; the next iteration checks
            // whether traffic arrived meanwhile and either extends the
            // deadline or ends the session.
            _ = tokio::time::sleep(remaining) => {}
        }
    }
}

/// Opens the REALITY `dest` for an unauthenticated connection and relays both
/// directions. The first bytes already consumed from the probe are written
/// before relaying; `copy_bidirectional` then propagates each direction's EOF
/// by shutting down the peer's write side and keeps the other direction alive,
/// so a client that half-closes receives the complete dest response. Only the
/// connect and the first write are bounded by fixed timeouts; the established
/// relay is bounded by an inactivity timeout and a global concurrency cap
/// (see the module docs for the exact limits).
async fn mirror_to_dest(initial: Vec<u8>, client: BoxStream, dest: &str) -> Result<()> {
    mirror_to_dest_limited(
        initial,
        client,
        dest,
        &mirror_semaphore(),
        REALITY_RELAY_IDLE_TIMEOUT,
    )
    .await
}

/// Body of [`mirror_to_dest`] with the permit pool and idle limit injected so
/// tests can exercise the cap and timeout without touching the process-wide
/// semaphore or waiting 300 s.
async fn mirror_to_dest_limited(
    initial: Vec<u8>,
    client: BoxStream,
    dest: &str,
    semaphore: &Arc<Semaphore>,
    idle: Duration,
) -> Result<()> {
    // Never wait for a permit: when the cap is reached the probe is closed
    // immediately (its socket is dropped when this function returns) without
    // dialing `dest`, keeping unauthenticated clients from queuing relay
    // sessions.
    let Ok(_permit) = semaphore.clone().try_acquire_owned() else {
        tracing::debug!(
            limit = REALITY_MIRROR_MAX_CONCURRENT,
            "REALITY fallback relay concurrency limit reached; closing connection"
        );
        return Ok(());
    };
    let tcp = timeout(REALITY_DEST_CONNECT_TIMEOUT, TcpStream::connect(dest))
        .await
        .with_context(|| format!("REALITY fallback connect to {dest} timed out"))?
        .with_context(|| format!("REALITY fallback connect to {dest} failed"))?;
    let _ = tcp.set_nodelay(true);
    let mut target: BoxStream = boxed(tcp);
    if !initial.is_empty() {
        timeout(REALITY_INITIAL_WRITE_TIMEOUT, target.write_all(&initial))
            .await
            .context("REALITY fallback write to dest timed out")?
            .context("REALITY fallback write to dest")?;
    }
    match relay_with_idle_timeout(client, target, idle)
        .await
        .context("REALITY fallback relay")?
    {
        RelayEnd::Closed {
            client_to_target,
            target_to_client,
        } => {
            tracing::debug!(
                client_to_target,
                target_to_client,
                "REALITY fallback relay finished"
            );
        }
        RelayEnd::Idle => {
            tracing::debug!(
                idle_secs = idle.as_secs(),
                "REALITY fallback relay closed after inactivity"
            );
        }
    }
    Ok(())
}

async fn build_server_tls(
    parsed: &ParsedClientHello,
    auth: &RealityAuth,
    mut stream: BoxStream,
) -> Result<BoxStream> {
    let (template_cert, key_der, pubkey) = reality_cert_template()?;
    if template_cert.len() < REALITY_CERT_SIGNATURE_LEN {
        bail!("REALITY certificate template too short");
    }
    let mut cert = template_cert.clone();
    let key = hmac::Key::new(hmac::HMAC_SHA512, &auth.auth_key);
    let signature = hmac::sign(&key, pubkey);
    let sig_bytes = signature.as_ref();
    if sig_bytes.len() != REALITY_CERT_SIGNATURE_LEN {
        bail!("unexpected REALITY HMAC size");
    }
    let start = cert.len() - REALITY_CERT_SIGNATURE_LEN;
    cert[start..].copy_from_slice(sig_bytes);

    let cipher_id = [0x1301u16, 0x1302, 0x1303]
        .into_iter()
        .find(|id| parsed.cipher_suites.contains(id))
        .context("REALITY: no common TLS 1.3 cipher suite")?;
    let cipher = TlsCipher::from_id(cipher_id)?;
    let hash = cipher.hash();

    let mut rng = OsRng;
    let mut x25519_secret_bytes = [0u8; 32];
    rng.fill_bytes(&mut x25519_secret_bytes);
    let x25519_secret = StaticSecret::from(x25519_secret_bytes);
    let x25519_public = PublicKey::from(&x25519_secret);
    let x_share = parsed
        .key_shares
        .iter()
        .find(|(g, d)| *g == GROUP_X25519 && d.len() == 32)
        .map(|(_, d)| d.clone());
    let hybrid_share = parsed
        .key_shares
        .iter()
        .find(|(g, d)| *g == GROUP_X25519_MLKEM768 && d.len() == 1184 + 32)
        .map(|(_, d)| d.clone());
    let (group, server_share, shared) = if let Some(x_share) = x_share {
        let key: [u8; 32] = x_share
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("bad client X25519 key share"))?;
        let secret = x25519_secret.diffie_hellman(&PublicKey::from(key));
        (
            GROUP_X25519,
            x25519_public.as_bytes().to_vec(),
            secret.as_bytes().to_vec(),
        )
    } else if let Some(hybrid) = hybrid_share {
        let ek_bytes =
            ml_kem::Encoded::<<MlKem768 as KemCore>::EncapsulationKey>::try_from(&hybrid[..1184])
                .map_err(|_| anyhow!("bad client ML-KEM encapsulation key"))?;
        let ek =
            <<MlKem768 as KemCore>::EncapsulationKey as EncodedSizeUser>::from_bytes(&ek_bytes);
        let (ciphertext, mlkem_secret) = ek
            .encapsulate(&mut rng)
            .map_err(|e| anyhow!("ML-KEM encapsulation failed: {e:?}"))?;
        let key: [u8; 32] = hybrid[1184..1216]
            .try_into()
            .map_err(|_| anyhow!("bad hybrid X25519 key share"))?;
        let x_secret = x25519_secret.diffie_hellman(&PublicKey::from(key));
        let mut shared = Vec::with_capacity(64);
        shared.extend_from_slice(mlkem_secret.as_ref());
        shared.extend_from_slice(x_secret.as_bytes());
        let mut server_share = Vec::with_capacity(1088 + 32);
        server_share.extend_from_slice(ciphertext.as_ref());
        server_share.extend_from_slice(x25519_public.as_bytes());
        (GROUP_X25519_MLKEM768, server_share, shared)
    } else {
        bail!("REALITY: client offered no supported key share");
    };

    let mut random = [0u8; 32];
    rng.fill_bytes(&mut random);
    let mut hello_body = Vec::new();
    put_u16(&mut hello_body, 0x0303);
    hello_body.extend_from_slice(&random);
    hello_body.push(32);
    hello_body.extend_from_slice(&parsed.session_id);
    put_u16(&mut hello_body, cipher_id);
    hello_body.push(0);
    let mut hello_exts = Vec::new();
    hello_exts.extend_from_slice(&extension(0x002b, &[0x03, 0x04]));
    let mut key_share_ext = Vec::new();
    put_u16(&mut key_share_ext, group);
    put_u16(&mut key_share_ext, server_share.len() as u16);
    key_share_ext.extend_from_slice(&server_share);
    hello_exts.extend_from_slice(&extension(0x0033, &key_share_ext));
    put_u16(&mut hello_body, hello_exts.len() as u16);
    hello_body.extend_from_slice(&hello_exts);
    let server_hello = handshake_message(0x02, &hello_body);

    let mut transcript = Transcript::new(hash);
    transcript.update(&parsed.raw_handshake);
    transcript.update(&server_hello);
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

    let mut flight_plain = Vec::new();
    let ee = handshake_message(0x08, &[0, 0]);
    transcript.update(&ee);
    flight_plain.extend_from_slice(&ee);

    let mut cert_body = Vec::new();
    cert_body.push(0);
    let mut cert_entry = Vec::new();
    cert_entry.push(((cert.len() >> 16) & 0xff) as u8);
    cert_entry.push(((cert.len() >> 8) & 0xff) as u8);
    cert_entry.push((cert.len() & 0xff) as u8);
    cert_entry.extend_from_slice(&cert);
    cert_entry.extend_from_slice(&[0, 0]);
    cert_body.push(((cert_entry.len() >> 16) & 0xff) as u8);
    cert_body.push(((cert_entry.len() >> 8) & 0xff) as u8);
    cert_body.push((cert_entry.len() & 0xff) as u8);
    cert_body.extend_from_slice(&cert_entry);
    let cert_msg = handshake_message(0x0b, &cert_body);
    transcript.update(&cert_msg);
    flight_plain.extend_from_slice(&cert_msg);

    let mut signed = vec![0x20u8; 64];
    signed.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
    signed.extend_from_slice(&transcript.digest());
    let signing_key = Ed25519KeyPair::from_pkcs8(key_der)
        .map_err(|e| anyhow!("load REALITY Ed25519 key: {e}"))?;
    let signature = signing_key.sign(&signed);
    let mut cv_body = Vec::new();
    put_u16(&mut cv_body, 0x0807);
    put_u16(&mut cv_body, signature.as_ref().len() as u16);
    cv_body.extend_from_slice(signature.as_ref());
    let cv_msg = handshake_message(0x0f, &cv_body);
    transcript.update(&cv_msg);
    flight_plain.extend_from_slice(&cv_msg);

    let finished_key = expand_label(hash, &server_hs_secret, "finished", &[], hash.len())?;
    let verify_data = hash.hmac(&finished_key, &transcript.digest());
    let fin_msg = handshake_message(0x14, &verify_data);
    transcript.update(&fin_msg);
    flight_plain.extend_from_slice(&fin_msg);

    let transcript_after_server_finished = transcript.digest();
    let server_app_secret = derive_secret(
        hash,
        &master_secret,
        "s ap traffic",
        &transcript_after_server_finished,
    )?;
    let client_app_secret = derive_secret(
        hash,
        &master_secret,
        "c ap traffic",
        &transcript_after_server_finished,
    )?;
    let (server_app_key, server_app_iv) = derive_key_iv(cipher, &server_app_secret)?;
    let (client_app_key, client_app_iv) = derive_key_iv(cipher, &client_app_secret)?;

    let mut out = Vec::new();
    let hello_len = server_hello.len();
    out.extend_from_slice(&[
        0x16,
        0x03,
        0x03,
        ((hello_len >> 8) & 0xff) as u8,
        (hello_len & 0xff) as u8,
    ]);
    out.extend_from_slice(&server_hello);
    out.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    let mut server_seq = 0u64;
    let flight_record = encrypt_tls_record(
        cipher,
        &server_hs_key,
        &server_hs_iv,
        &mut server_seq,
        0x16,
        &flight_plain,
    )?;
    out.extend_from_slice(&flight_record);
    stream.write_all(&out).await?;
    stream.flush().await?;

    let mut client_seq = 0u64;
    let mut hs_buf = Vec::new();
    let mut client_finished = false;
    while !client_finished {
        let mut header = [0u8; 5];
        stream
            .read_exact(&mut header)
            .await
            .context("REALITY: read client TLS record header")?;
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if len > 16384 + 2048 {
            bail!("REALITY: client TLS record too large");
        }
        let mut payload = vec![0u8; len];
        stream
            .read_exact(&mut payload)
            .await
            .context("REALITY: read client TLS record payload")?;
        match header[0] {
            0x14 => continue, // ChangeCipherSpec
            0x15 => bail!("REALITY: client sent TLS alert"),
            0x17 => {}
            other => bail!("REALITY: unexpected client TLS record type 0x{other:02x}"),
        }
        let (content_type, data) = decrypt_tls_record(
            cipher,
            &client_hs_key,
            &client_hs_iv,
            &mut client_seq,
            header[0],
            &payload,
        )?;
        match content_type {
            0x16 => hs_buf.extend_from_slice(&data),
            0x15 => bail!("REALITY: client sent encrypted TLS alert"),
            other => bail!("REALITY: unexpected encrypted client content type 0x{other:02x}"),
        }
        for msg in take_handshake_messages(&mut hs_buf)? {
            if msg.msg_type != 0x14 {
                bail!(
                    "REALITY: unexpected client handshake message {}",
                    msg.msg_type
                );
            }
            let finished_key = expand_label(hash, &client_hs_secret, "finished", &[], hash.len())?;
            let expected = hash.hmac(&finished_key, &transcript.digest());
            if expected.ct_eq(&msg.body).unwrap_u8() != 1 {
                bail!("REALITY: client Finished verification failed");
            }
            transcript.update(&msg.raw);
            client_finished = true;
        }
    }

    Ok(Box::new(Tls13Stream::new_established(
        stream,
        cipher,
        client_app_key,
        client_app_iv,
        client_app_secret,
        server_app_key,
        server_app_iv,
        server_app_secret,
        Vec::new(),
    )))
}

fn handshake_message(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(msg_type);
    out.push(((body.len() >> 16) & 0xff) as u8);
    out.push(((body.len() >> 8) & 0xff) as u8);
    out.push((body.len() & 0xff) as u8);
    out.extend_from_slice(body);
    out
}

/// Accepts a REALITY connection. On any authentication or ClientHello
/// validation failure the connection is transparently mirrored to `dest` and
/// the returned stream is at EOF; no REALITY-specific error bytes are sent.
pub async fn accept(raw: BoxStream, settings: &RealitySettings) -> Result<BoxStream> {
    validate_server(settings)?;
    let dest = dest_string(settings)?.context("REALITY server missing dest")?;
    let mut stream = raw;
    let (header, read_error) = read_exact_or_partial(&mut stream, 5).await;
    if let Some(e) = read_error {
        tracing::debug!("REALITY initial record header read failed: {e:#}");
        if !header.is_empty() {
            mirror_to_dest(header, stream, &dest).await?;
        }
        return Ok(empty_stream());
    }
    if header.len() < 5 {
        if header.is_empty() {
            // The client connected and closed without sending a byte: there is
            // nothing to hand to dest, so do not open a fallback connection.
            return Ok(empty_stream());
        }
        mirror_to_dest(header, stream, &dest).await?;
        return Ok(empty_stream());
    }
    let record_len = u16::from_be_bytes([header[3], header[4]]) as usize;
    let looks_tls = header[0] == 0x16 && header[1] == 0x03 && record_len > 0 && record_len <= 16384;
    if !looks_tls {
        mirror_to_dest(header, stream, &dest).await?;
        return Ok(empty_stream());
    }
    let (mut payload, read_error) = read_exact_or_partial(&mut stream, record_len).await;
    let mut record = header;
    record.append(&mut payload);
    if let Some(e) = read_error {
        tracing::debug!("REALITY ClientHello read failed: {e:#}");
        mirror_to_dest(record, stream, &dest).await?;
        return Ok(empty_stream());
    }
    if record.len() < 5 + record_len {
        mirror_to_dest(record, stream, &dest).await?;
        return Ok(empty_stream());
    }
    let handshake = &record[5..];
    let Some(parsed) = parse_client_hello(handshake) else {
        mirror_to_dest(record, stream, &dest).await?;
        return Ok(empty_stream());
    };
    tracing::debug!(
        sni = %parsed.sni,
        sig_algs = ?parsed.sig_algs,
        alpn = ?parsed.alpn,
        "REALITY ClientHello parsed"
    );
    let auth = match authenticate(settings, &parsed) {
        Ok(auth) => auth,
        Err(e) => {
            tracing::debug!("REALITY authentication failed, mirroring to dest: {e:#}");
            mirror_to_dest(record, stream, &dest).await?;
            return Ok(empty_stream());
        }
    };
    let permit = match timeout(
        Duration::from_secs(5),
        handshake_semaphore().acquire_owned(),
    )
    .await
    {
        Ok(Ok(permit)) => permit,
        _ => {
            mirror_to_dest(record, stream, &dest).await?;
            return Ok(empty_stream());
        }
    };
    let result = timeout(
        Duration::from_secs(15),
        build_server_tls(&parsed, &auth, stream),
    )
    .await
    .context("REALITY server handshake timed out")?;
    drop(permit);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dest_forms_and_versions() {
        let mut s = RealitySettings {
            dest: Some(serde_json::json!(443)),
            ..Default::default()
        };
        assert_eq!(dest_string(&s).unwrap().as_deref(), Some("localhost:443"));
        s.dest = Some(serde_json::json!("www.example.com:443"));
        assert_eq!(
            dest_string(&s).unwrap().as_deref(),
            Some("www.example.com:443")
        );
        s.dest = Some(serde_json::json!("443"));
        assert_eq!(dest_string(&s).unwrap().as_deref(), Some("localhost:443"));
        s.dest = Some(serde_json::json!("[2001:db8::1]:443"));
        assert_eq!(
            dest_string(&s).unwrap().as_deref(),
            Some("[2001:db8::1]:443")
        );
        assert!(parse_version("26.11.9").unwrap().is_some());
        assert!(parse_version("26.11.9.1").is_err());
    }

    #[test]
    fn dest_rejects_port_zero_unbracketed_ipv6_and_bad_ports() {
        let mut s = RealitySettings::default();
        // Port 0, whether numeric or inside a host:port string.
        for dest in [
            serde_json::json!(0),
            serde_json::json!("0"),
            serde_json::json!("host:0"),
            serde_json::json!("[::1]:0"),
        ] {
            s.dest = Some(dest.clone());
            let err = dest_string(&s).unwrap_err().to_string();
            assert!(err.contains("1..65535"), "dest {dest}: {err}");
        }
        // Unbracketed IPv6 literals are rejected at config load, like Xray's
        // `net.SplitHostPort`, instead of failing on every probe at connect time.
        for dest in [
            serde_json::json!("2001:db8::1:443"),
            serde_json::json!("::1"),
            serde_json::json!("[::1]"),
            serde_json::json!("[not-an-ip]:443"),
            serde_json::json!("[::1]:notaport"),
            serde_json::json!("host:notaport"),
            serde_json::json!("host:99999"),
            serde_json::json!(":443"),
            serde_json::json!("no-port"),
        ] {
            s.dest = Some(dest.clone());
            assert!(
                dest_string(&s).is_err(),
                "dest {dest} must be rejected as a config error"
            );
        }
        // Valid forms still parse.
        for (dest, expected) in [
            ("host:443", "host:443"),
            ("host:65535", "host:65535"),
            ("[::1]:8443", "[::1]:8443"),
            ("443", "localhost:443"),
        ] {
            s.dest = Some(serde_json::json!(dest));
            assert_eq!(dest_string(&s).unwrap().as_deref(), Some(expected));
        }
        // Size limits on hostnames / bracket handling stay clear errors.
        s.dest = Some(serde_json::json!("host:443:extra"));
        assert!(dest_string(&s)
            .unwrap_err()
            .to_string()
            .contains("bracketed"));
    }

    #[test]
    fn server_validation_checks_required_fields() {
        let mut s = RealitySettings::default();
        assert!(validate_server(&s).is_err());
        s.dest = Some(serde_json::json!("www.example.com:443"));
        s.server_names = vec!["www.example.com".to_owned()];
        s.private_key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8".to_owned();
        s.short_ids = vec!["0123456789abcdef".to_owned()];
        assert!(validate_server(&s).is_ok());
        s.xver = 1;
        let err = validate_server(&s).unwrap_err();
        assert!(err.to_string().contains("xver"));
        s.xver = 0;
        s.short_ids = vec!["not-hex".to_owned()];
        assert!(validate_server(&s).is_err());
        s.short_ids = vec!["0123456789abcdef".to_owned()];
        s.dest = Some(serde_json::json!("host:0"));
        let err = validate_server(&s).unwrap_err();
        assert!(err.to_string().contains("1..65535"));
        s.dest = Some(serde_json::json!("2001:db8::1:443"));
        let err = validate_server(&s).unwrap_err();
        assert!(err.to_string().contains("bracketed"));
    }

    #[test]
    fn parses_standard_client_hello_fields() {
        let client_secret = StaticSecret::from([0x55u8; 32]);
        let client_public = PublicKey::from(&client_secret);
        let (hello, offset) = crate::transport::fingerprint::build_client_hello(
            FingerprintProfile::Firefox,
            "example.com",
            &["h2".to_owned()],
            &[0x11; 32],
            &[0x22; 32],
            client_public.as_bytes(),
            None,
            false,
        )
        .unwrap();
        assert_eq!(offset, 39);
        let parsed = parse_client_hello(&hello).unwrap();
        assert_eq!(parsed.sni, "example.com");
        assert_eq!(parsed.session_id, [0x22; 32]);
        assert!(parsed.cipher_suites.contains(&0x1301));
        assert!(parsed
            .key_shares
            .iter()
            .any(|(g, d)| *g == GROUP_X25519 && d.len() == 32));
        assert_eq!(parsed.alpn, vec!["h2".to_owned()]);
        assert_eq!(parsed.raw_handshake, hello);
    }

    #[tokio::test]
    async fn initial_read_keeps_partial_bytes_on_eof() {
        let (mut writer, mut reader) = tokio::io::duplex(64);
        writer.write_all(b"ab").await.unwrap();
        drop(writer);
        let (data, error) = read_exact_or_partial(&mut reader, 5).await;
        assert_eq!(data, b"ab");
        assert!(error.is_none());
    }

    #[tokio::test]
    async fn probe_fallback_streams_dest_server_flight() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest_addr = listener.local_addr().unwrap();
        let dest_task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut initial = [0u8; 5];
            socket.read_exact(&mut initial).await.unwrap();
            socket.write_all(b"REAL-SERVER-FLIGHT").await.unwrap();
            socket.shutdown().await.unwrap();
            // Wait for the relay to propagate the client's close before dropping
            // the socket, like a real dest that finishes its flight and closes.
            let mut rest = Vec::new();
            let _ = socket.read_to_end(&mut rest).await;
            initial
        });
        let settings = RealitySettings {
            dest: Some(serde_json::json!(dest_addr.to_string())),
            server_names: vec!["localhost".to_owned()],
            private_key: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8".to_owned(),
            short_ids: vec!["0123456789abcdef".to_owned()],
            ..Default::default()
        };
        let (mut client_peer, client_half) = tokio::io::duplex(4096);
        client_peer.write_all(b"PROBE").await.unwrap();
        let relay = tokio::spawn(async move {
            let returned = accept(boxed(client_half), &settings).await.unwrap();
            drop(returned);
        });

        let mut flight = [0u8; b"REAL-SERVER-FLIGHT".len()];
        client_peer.read_exact(&mut flight).await.unwrap();
        assert_eq!(&flight, b"REAL-SERVER-FLIGHT");
        // Half-close the client: the relay keeps the dest->client direction
        // alive until the dest closes, then finishes and shuts the client down.
        client_peer.shutdown().await.unwrap();
        relay.await.unwrap();
        let mut tail = Vec::new();
        client_peer.read_to_end(&mut tail).await.unwrap();
        assert!(tail.is_empty());
        let initial = dest_task.await.unwrap();
        assert_eq!(&initial, b"PROBE");
    }

    #[tokio::test]
    async fn fallback_relay_propagates_half_close_and_delivers_full_dest_response() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest_addr = listener.local_addr().unwrap();
        let response: &[u8] = b"HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        let dest_task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            // A dest that only answers after the request is complete (EOF from
            // the client), which is exactly the half-close case that used to
            // truncate the response.
            let mut request = Vec::new();
            socket.read_to_end(&mut request).await.unwrap();
            socket.write_all(response).await.unwrap();
            socket.shutdown().await.unwrap();
            request
        });
        let settings = RealitySettings {
            dest: Some(serde_json::json!(dest_addr.to_string())),
            server_names: vec!["localhost".to_owned()],
            private_key: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8".to_owned(),
            short_ids: vec!["0123456789abcdef".to_owned()],
            ..Default::default()
        };
        let request: &[u8] = b"GET / HTTP/1.0\r\n\r\n";
        let (mut client_peer, client_half) = tokio::io::duplex(4096);
        client_peer.write_all(request).await.unwrap();
        // Half-close the write side right after the request, before reading the
        // response (the `printf ... | nc` / TLS close_notify pattern).
        client_peer.shutdown().await.unwrap();
        let relay = tokio::spawn(async move {
            let returned = accept(boxed(client_half), &settings).await.unwrap();
            drop(returned);
        });
        let mut got = Vec::new();
        client_peer.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, response);
        relay.await.unwrap();
        let forwarded = dest_task.await.unwrap();
        assert_eq!(forwarded, request);
    }

    #[tokio::test]
    async fn empty_probe_does_not_open_dest_connection() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest_addr = listener.local_addr().unwrap();
        let settings = RealitySettings {
            dest: Some(serde_json::json!(dest_addr.to_string())),
            server_names: vec!["localhost".to_owned()],
            private_key: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8".to_owned(),
            short_ids: vec!["0123456789abcdef".to_owned()],
            ..Default::default()
        };
        let (client_peer, client_half) = tokio::io::duplex(4096);
        drop(client_peer); // immediate EOF with zero bytes
        let returned = accept(boxed(client_half), &settings).await.unwrap();
        drop(returned);
        // No connection may have been attempted against dest.
        assert!(
            tokio::time::timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err(),
            "an empty probe must not open a fallback connection to dest"
        );
    }

    #[tokio::test]
    async fn relay_with_idle_timeout_preserves_half_close_and_counts_bytes() {
        let (mut client_peer, client_half) = tokio::io::duplex(4096);
        let (target_half, mut target_peer) = tokio::io::duplex(4096);
        let relay = tokio::spawn(async move {
            relay_with_idle_timeout(
                boxed(client_half),
                boxed(target_half),
                Duration::from_secs(5),
            )
            .await
        });
        client_peer.write_all(b"request").await.unwrap();
        client_peer.shutdown().await.unwrap();
        let mut forwarded = Vec::new();
        target_peer.read_to_end(&mut forwarded).await.unwrap();
        assert_eq!(forwarded, b"request");
        target_peer.write_all(b"response").await.unwrap();
        target_peer.shutdown().await.unwrap();
        let mut got = Vec::new();
        client_peer.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"response");
        match relay.await.unwrap().unwrap() {
            RelayEnd::Closed {
                client_to_target,
                target_to_client,
            } => {
                assert_eq!(client_to_target, 7);
                assert_eq!(target_to_client, 8);
            }
            RelayEnd::Idle => panic!("a half-closed relay that finished must not report Idle"),
        }
    }

    #[tokio::test]
    async fn fallback_relay_closes_after_inactivity_and_releases_permit() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest_addr = listener.local_addr().unwrap();
        let dest_task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            socket.read_to_end(&mut request).await.unwrap();
            request
        });
        let semaphore = Arc::new(Semaphore::new(1));
        let (mut client_peer, client_half) = tokio::io::duplex(4096);
        let idle = Duration::from_millis(100);
        let relay = tokio::spawn({
            let semaphore = Arc::clone(&semaphore);
            let dest = dest_addr.to_string();
            async move {
                mirror_to_dest_limited(
                    b"PROBE".to_vec(),
                    boxed(client_half),
                    &dest,
                    &semaphore,
                    idle,
                )
                .await
            }
        });
        let started = std::time::Instant::now();
        // Neither side sends anything after the probe: the relay must close
        // the client side after the idle limit instead of holding it forever.
        let mut tail = Vec::new();
        timeout(Duration::from_secs(5), client_peer.read_to_end(&mut tail))
            .await
            .expect("idle relay must close the client within the idle limit")
            .unwrap();
        assert!(tail.is_empty(), "idle close must not send error bytes");
        let elapsed = started.elapsed();
        assert!(
            elapsed >= idle / 2,
            "relay closed before the idle limit elapsed: {elapsed:?}"
        );
        relay.await.unwrap().unwrap();
        // The dest side is closed too, so a dest that waits for EOF finishes.
        assert_eq!(dest_task.await.unwrap(), b"PROBE");
        assert_eq!(semaphore.available_permits(), 1);
    }

    #[tokio::test]
    async fn fallback_relay_idle_timer_resets_on_traffic_in_either_direction() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest_addr = listener.local_addr().unwrap();
        let dest_task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buf = [0u8; 1];
            loop {
                match socket.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(_) => {
                        request.push(buf[0]);
                        if socket.write_all(&buf).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            request
        });
        let semaphore = Arc::new(Semaphore::new(1));
        let (mut client_peer, client_half) = tokio::io::duplex(4096);
        let idle = Duration::from_millis(120);
        let relay = tokio::spawn({
            let semaphore = Arc::clone(&semaphore);
            let dest = dest_addr.to_string();
            async move {
                mirror_to_dest_limited(Vec::new(), boxed(client_half), &dest, &semaphore, idle)
                    .await
            }
        });
        // One byte every 40 ms for ~320 ms: the relay is silent for less than
        // `idle` at any point, though it lives well past the idle limit in
        // total. A fixed total-duration timeout would cut this off.
        for i in 0..8u8 {
            let byte = b'a' + i;
            client_peer.write_all(&[byte]).await.unwrap();
            let mut echo = [0u8; 1];
            timeout(Duration::from_secs(5), client_peer.read_exact(&mut echo))
                .await
                .expect("active relay must stay open")
                .unwrap();
            assert_eq!(echo[0], byte);
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        // Now the traffic stops and the relay must eventually close by itself.
        let mut tail = Vec::new();
        timeout(Duration::from_secs(5), client_peer.read_to_end(&mut tail))
            .await
            .expect("relay must close after the traffic stops")
            .unwrap();
        assert!(tail.is_empty());
        relay.await.unwrap().unwrap();
        assert_eq!(dest_task.await.unwrap(), b"abcdefgh");
        assert_eq!(semaphore.available_permits(), 1);
    }

    #[tokio::test]
    async fn fallback_relay_closes_cleanly_when_concurrency_cap_is_reached() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest_addr = listener.local_addr().unwrap();
        let semaphore = Arc::new(Semaphore::new(1));
        let _held = Arc::clone(&semaphore).try_acquire_owned().unwrap();
        let (mut client_peer, client_half) = tokio::io::duplex(4096);
        mirror_to_dest_limited(
            b"PROBE".to_vec(),
            boxed(client_half),
            &dest_addr.to_string(),
            &semaphore,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        // No dest connection may be attempted while the cap is full.
        assert!(
            timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err(),
            "a probe beyond the mirror relay cap must not open a dest connection"
        );
        // The client sees a clean EOF and no error bytes.
        let mut tail = Vec::new();
        timeout(Duration::from_secs(5), client_peer.read_to_end(&mut tail))
            .await
            .expect("a capped probe must be closed promptly")
            .unwrap();
        assert!(tail.is_empty());
    }
}
