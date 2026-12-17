//! VLESS Encryption (Xray-core v26 `mlkem768x25519plus`).
//!
//! The handshake runs on the raw transport stream *before* the VLESS request
//! header. It mirrors `proxy/vless/encryption` from Xray-core:
//!
//! * non-forward-secret key exchange with a long-term key (X25519 public key or
//!   ML-KEM-768 encapsulation key), possibly chained through several keys;
//! * a 1-RTT forward-secret exchange (ML-KEM-768 + X25519) or a 0-RTT ticket
//!   resume, authenticated with the non-forward-secret key;
//! * an AEAD record layer disguised as TLS 1.3 application data records
//!   (`17 03 03 <len>`), with an incrementing 96-bit nonce and rekeying when
//!   the nonce wraps.
//!
//! Only the `native` XOR mode is implemented; `xorpub` and `random` are
//! rejected at configuration time.

use crate::stream::BoxStream;
use aes::cipher::{KeyIvInit, StreamCipher};
use aes_gcm::aead::{Aead, KeyInit as AeadKeyInit, Payload};
use aes_gcm::Aes256Gcm;
use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chacha20poly1305::ChaCha20Poly1305;
use ml_kem::array::Array;
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{EncodedSizeUser, KemCore, MlKem768, B32};
use rand::RngCore;
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret};

type Aes256Ctr = ctr::Ctr128BE<aes::Aes256>;
type MlKemEk = <MlKem768 as KemCore>::EncapsulationKey;
type MlKemDk = <MlKem768 as KemCore>::DecapsulationKey;

const MLKEM_EK_LEN: usize = 1184;
const MLKEM_CT_LEN: usize = 1088;
const X25519_LEN: usize = 32;
const MAX_RECORD: usize = 8192;
const PFS_KEY_EXCHANGE_LEN: usize = 18 + MLKEM_EK_LEN + X25519_LEN + 16; // 1250
const SERVER_PFS_LEN: usize = MLKEM_CT_LEN + X25519_LEN + 16; // 1136
const TICKET_LEN: usize = 32; // 16-byte ticket + 16-byte tag
const MAX_NONCE: [u8; 12] = [0xff; 12];

// ---------------------------------------------------------------------------
// BLAKE3 derive_key with an arbitrary byte context.
//
// Xray passes binary contexts (a random IV, a public key) to
// `blake3.DeriveKey`. The `blake3` crate's derive_key API only accepts `&str`
// contexts, so the derive-key context hash is computed here from the BLAKE3
// compression function and handed to `hazmat::HasherExt`.

const B3_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];
const B3_MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const B3_CHUNK_START: u32 = 1;
const B3_CHUNK_END: u32 = 2;
const B3_PARENT: u32 = 4;
const B3_ROOT: u32 = 8;
const B3_DERIVE_KEY_CONTEXT: u32 = 32;
const B3_CHUNK_LEN: usize = 1024;

fn b3_g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

fn b3_round(state: &mut [u32; 16], m: &[u32; 16]) {
    b3_g(state, 0, 4, 8, 12, m[0], m[1]);
    b3_g(state, 1, 5, 9, 13, m[2], m[3]);
    b3_g(state, 2, 6, 10, 14, m[4], m[5]);
    b3_g(state, 3, 7, 11, 15, m[6], m[7]);
    b3_g(state, 0, 5, 10, 15, m[8], m[9]);
    b3_g(state, 1, 6, 11, 12, m[10], m[11]);
    b3_g(state, 2, 7, 8, 13, m[12], m[13]);
    b3_g(state, 3, 4, 9, 14, m[14], m[15]);
}

fn b3_compress(
    cv: &[u32; 8],
    block: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        B3_IV[0],
        B3_IV[1],
        B3_IV[2],
        B3_IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut m = *block;
    for round in 0..7 {
        b3_round(&mut state, &m);
        if round < 6 {
            let mut permuted = [0u32; 16];
            for (i, slot) in permuted.iter_mut().enumerate() {
                *slot = m[B3_MSG_PERMUTATION[i]];
            }
            m = permuted;
        }
    }
    let mut out = [0u32; 16];
    for i in 0..8 {
        out[i] = state[i] ^ state[i + 8];
        out[i + 8] = state[i + 8] ^ cv[i];
    }
    out
}

struct B3Node {
    cv: [u32; 8],
    block: [u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
}

fn b3_words(bytes: &[u8]) -> [u32; 16] {
    let mut padded = [0u8; 64];
    let n = std::cmp::min(bytes.len(), 64);
    padded[..n].copy_from_slice(&bytes[..n]);
    let mut words = [0u32; 16];
    for (i, w) in words.iter_mut().enumerate() {
        *w = u32::from_le_bytes(padded[i * 4..i * 4 + 4].try_into().unwrap());
    }
    words
}

/// Returns the output state of the final block of one chunk.
fn b3_chunk_node(counter: u64, chunk: &[u8], flags: u32) -> B3Node {
    let mut cv = B3_IV;
    let blocks = if chunk.is_empty() {
        1
    } else {
        chunk.len().div_ceil(64)
    };
    for b in 0..blocks {
        let start = b * 64;
        let end = std::cmp::min(start + 64, chunk.len());
        let mut f = flags;
        if b == 0 {
            f |= B3_CHUNK_START;
        }
        if b + 1 == blocks {
            return B3Node {
                cv,
                block: b3_words(&chunk[start..end]),
                counter,
                block_len: (end - start) as u32,
                flags: f | B3_CHUNK_END,
            };
        }
        let out = b3_compress(&cv, &b3_words(&chunk[start..end]), counter, 64, f);
        cv.copy_from_slice(&out[..8]);
    }
    unreachable!("a chunk always has at least one block")
}

fn b3_cv_of(out: &[u32; 16]) -> [u32; 8] {
    let mut cv = [0u32; 8];
    cv.copy_from_slice(&out[..8]);
    cv
}

fn b3_subtree_cv(input: &[u8], counter: u64, flags: u32) -> [u32; 8] {
    if input.len() <= B3_CHUNK_LEN {
        let node = b3_chunk_node(counter, input, flags);
        return b3_cv_of(&b3_compress(
            &node.cv,
            &node.block,
            node.counter,
            node.block_len,
            node.flags,
        ));
    }
    let chunks = input.len().div_ceil(B3_CHUNK_LEN);
    let mut left_chunks = 1usize;
    while left_chunks * 2 < chunks {
        left_chunks *= 2;
    }
    let left_len = left_chunks * B3_CHUNK_LEN;
    let left = b3_subtree_cv(&input[..left_len], counter, flags);
    let right = b3_subtree_cv(&input[left_len..], counter + left_chunks as u64, flags);
    let mut block = [0u32; 16];
    block[..8].copy_from_slice(&left);
    block[8..].copy_from_slice(&right);
    b3_cv_of(&b3_compress(&B3_IV, &block, 0, 64, flags | B3_PARENT))
}

fn b3_root_bytes(node: B3Node) -> [u8; 32] {
    let out = b3_compress(
        &node.cv,
        &node.block,
        node.counter,
        node.block_len,
        node.flags | B3_ROOT,
    );
    let mut bytes = [0u8; 32];
    for i in 0..8 {
        bytes[i * 4..i * 4 + 4].copy_from_slice(&out[i].to_le_bytes());
    }
    bytes
}

/// `blake3::hazmat::hash_derive_key_context` for an arbitrary byte context.
fn derive_key_context_raw(context: &[u8]) -> [u8; 32] {
    if context.len() <= B3_CHUNK_LEN {
        return b3_root_bytes(b3_chunk_node(0, context, B3_DERIVE_KEY_CONTEXT));
    }
    let chunks = context.len().div_ceil(B3_CHUNK_LEN);
    let mut left_chunks = 1usize;
    while left_chunks * 2 < chunks {
        left_chunks *= 2;
    }
    let left_len = left_chunks * B3_CHUNK_LEN;
    let left = b3_subtree_cv(&context[..left_len], 0, B3_DERIVE_KEY_CONTEXT);
    let right = b3_subtree_cv(
        &context[left_len..],
        left_chunks as u64,
        B3_DERIVE_KEY_CONTEXT,
    );
    let mut block = [0u32; 16];
    block[..8].copy_from_slice(&left);
    block[8..].copy_from_slice(&right);
    b3_root_bytes(B3Node {
        cv: B3_IV,
        block,
        counter: 0,
        block_len: 64,
        flags: B3_DERIVE_KEY_CONTEXT | B3_PARENT,
    })
}

/// BLAKE3 `derive_key` where the context may be arbitrary bytes.
pub fn derive_key(context: &[u8], key_material: &[u8]) -> [u8; 32] {
    use blake3::hazmat::HasherExt;
    let context_key = derive_key_context_raw(context);
    let mut hasher = blake3::Hasher::new_from_context_key(&context_key);
    hasher.update(key_material);
    *hasher.finalize().as_bytes()
}

// ---------------------------------------------------------------------------
// AEAD state

enum AeadCipher {
    Aes(Box<Aes256Gcm>),
    ChaCha(Box<ChaCha20Poly1305>),
}

struct AeadState {
    cipher: AeadCipher,
    nonce: [u8; 12],
}

fn increase_nonce(nonce: &mut [u8; 12]) {
    for i in (0..12).rev() {
        nonce[i] = nonce[i].wrapping_add(1);
        if nonce[i] != 0 {
            break;
        }
    }
}

impl AeadState {
    fn new(context: &[u8], key: &[u8], use_aes: bool) -> Self {
        let derived = derive_key(context, key);
        let cipher = if use_aes {
            AeadCipher::Aes(Box::new(
                <Aes256Gcm as AeadKeyInit>::new_from_slice(&derived).expect("32-byte AES key"),
            ))
        } else {
            AeadCipher::ChaCha(Box::new(
                <ChaCha20Poly1305 as AeadKeyInit>::new_from_slice(&derived)
                    .expect("32-byte ChaCha key"),
            ))
        };
        Self {
            cipher,
            nonce: [0u8; 12],
        }
    }

    fn is_max(&self) -> bool {
        self.nonce == MAX_NONCE
    }

    fn seal(&mut self, aad: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
        increase_nonce(&mut self.nonce);
        self.seal_at(self.nonce, aad, plain)
    }

    fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        increase_nonce(&mut self.nonce);
        self.open_at(self.nonce, aad, ciphertext)
    }

    fn seal_at(&self, nonce: [u8; 12], aad: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
        let payload = Payload { msg: plain, aad };
        match &self.cipher {
            AeadCipher::Aes(c) => c
                .encrypt((&nonce).into(), payload)
                .map_err(|_| anyhow!("VLESS encryption seal failed")),
            AeadCipher::ChaCha(c) => c
                .encrypt((&nonce).into(), payload)
                .map_err(|_| anyhow!("VLESS encryption seal failed")),
        }
    }

    fn open_at(&self, nonce: [u8; 12], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        let payload = Payload {
            msg: ciphertext,
            aad,
        };
        match &self.cipher {
            AeadCipher::Aes(c) => c
                .decrypt((&nonce).into(), payload)
                .map_err(|_| anyhow!("VLESS encryption authentication failed")),
            AeadCipher::ChaCha(c) => c
                .decrypt((&nonce).into(), payload)
                .map_err(|_| anyhow!("VLESS encryption authentication failed")),
        }
    }
}

fn client_use_aes() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        is_x86_feature_detected!("aes")
            && is_x86_feature_detected!("pclmulqdq")
            && is_x86_feature_detected!("sse4.1")
            && is_x86_feature_detected!("ssse3")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull")
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

// ---------------------------------------------------------------------------
// Config strings

#[derive(Clone, Copy, Debug)]
struct PaddingRule {
    chance: i64,
    from: i64,
    to: i64,
}

#[derive(Clone, Debug, Default)]
struct PaddingSpec {
    lens: Vec<PaddingRule>,
    gaps: Vec<PaddingRule>,
}

/// Upper bound accepted for a single padding length/gap value and for the
/// ticket lifetime seconds. Generous compared with anything a real config
/// uses, but it keeps every intermediate value far inside `i64` so no
/// arithmetic below can overflow in debug or release builds.
const MAX_PADDING_VALUE: i64 = 1 << 30;
const MAX_TICKET_SECONDS: i64 = u16::MAX as i64;

/// Xray's `crypto.RandBetween`: uniform in `[from, to)`.
fn rand_between(from: i64, to: i64) -> i64 {
    let (from, to) = if from > to { (to, from) } else { (from, to) };
    // Callers only pass bounded values (padding rules are validated in
    // `PaddingSpec::parse`, seconds in `ServerInstance::parse`); this guard
    // keeps the span arithmetic overflow-free even for an out-of-range call.
    let to = to.max(from);
    let span = match to.checked_sub(from) {
        Some(span) => span,
        None => return from,
    };
    if span <= 1 {
        return from;
    }
    let mut buf = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    from.saturating_add((u64::from_le_bytes(buf) % span as u64) as i64)
}

impl PaddingSpec {
    fn parse(padding: &str) -> Result<Self> {
        let mut spec = Self::default();
        if padding.is_empty() {
            return Ok(spec);
        }
        // Accumulate in i128 so a hostile padding string with thousands of
        // large rules can never overflow (debug builds panic on overflow,
        // release builds would wrap and bypass the 65553 limit).
        let mut max_len: i128 = 0;
        for (i, part) in padding.split('.').enumerate() {
            let fields: Vec<&str> = part.split('-').collect();
            if fields.len() < 3 || fields.iter().any(|f| f.is_empty()) {
                bail!("invalid VLESS encryption padding parameter: {part}");
            }
            let parse = |s: &str| -> Result<i64> {
                s.parse::<i64>()
                    .with_context(|| format!("invalid VLESS encryption padding number: {s}"))
            };
            let rule = PaddingRule {
                chance: parse(fields[0])?,
                from: parse(fields[1])?,
                to: parse(fields[2])?,
            };
            // Negative lengths/gaps and absurd values have no valid meaning
            // in Xray either; rejecting them here keeps `rand_between` and
            // the padding allocations bounded. `chance > 100` and
            // `from > to` stay accepted like Xray's parser.
            if rule.from < 0 || rule.to < 0 {
                bail!("VLESS encryption padding length/gap must not be negative: {part}");
            }
            if rule.from > MAX_PADDING_VALUE || rule.to > MAX_PADDING_VALUE {
                bail!(
                    "VLESS encryption padding number is too large (max {MAX_PADDING_VALUE}): {part}"
                );
            }
            if i == 0 && (rule.chance < 100 || rule.from < 35 || rule.to < 35) {
                bail!("VLESS encryption first padding length must not be smaller than 35");
            }
            if i % 2 == 0 {
                max_len += i128::from(std::cmp::max(rule.from, rule.to));
                spec.lens.push(rule);
            } else {
                spec.gaps.push(rule);
            }
        }
        if max_len > i128::from(18 + 65535) {
            bail!("VLESS encryption total padding length must not be larger than 65553");
        }
        Ok(spec)
    }

    fn defaults() -> Self {
        Self {
            lens: vec![
                PaddingRule {
                    chance: 100,
                    from: 111,
                    to: 1111,
                },
                PaddingRule {
                    chance: 50,
                    from: 0,
                    to: 3333,
                },
            ],
            gaps: vec![PaddingRule {
                chance: 75,
                from: 0,
                to: 111,
            }],
        }
    }

    /// Returns the total padding length, the write boundaries and the gaps
    /// between the writes.
    fn create(&self) -> (usize, Vec<usize>, Vec<Duration>) {
        let defaults;
        let (lens, gaps) = if self.lens.is_empty() {
            defaults = Self::defaults();
            (&defaults.lens, &defaults.gaps)
        } else {
            (&self.lens, &self.gaps)
        };
        let mut total = 0usize;
        let mut boundaries = Vec::with_capacity(lens.len());
        for rule in lens {
            let l = if rule.chance >= rand_between(0, 100) {
                rand_between(rule.from, rule.to).max(0) as usize
            } else {
                0
            };
            boundaries.push(l);
            total += l;
        }
        let mut delays = Vec::with_capacity(gaps.len());
        for rule in gaps {
            let g = if rule.chance >= rand_between(0, 100) {
                rand_between(rule.from, rule.to).max(0)
            } else {
                0
            };
            delays.push(Duration::from_millis(g as u64));
        }
        (total, boundaries, delays)
    }
}

enum ClientKey {
    X25519(X25519Public),
    MlKem768(Box<MlKemEk>),
}

impl ClientKey {
    fn relay_len(&self) -> usize {
        match self {
            Self::X25519(_) => X25519_LEN,
            Self::MlKem768(_) => MLKEM_CT_LEN,
        }
    }

    fn hash32(&self) -> [u8; 32] {
        match self {
            Self::X25519(pk) => *blake3::hash(pk.as_bytes()).as_bytes(),
            Self::MlKem768(ek) => *blake3::hash(ek.as_bytes().as_slice()).as_bytes(),
        }
    }
}

enum ServerKey {
    X25519(StaticSecret, X25519Public),
    MlKem768(Box<MlKemDk>, Vec<u8>),
}

impl ServerKey {
    fn relay_len(&self) -> usize {
        match self {
            Self::X25519(_, _) => X25519_LEN,
            Self::MlKem768(_, _) => MLKEM_CT_LEN,
        }
    }

    fn hash32(&self) -> [u8; 32] {
        match self {
            Self::X25519(_, pk) => *blake3::hash(pk.as_bytes()).as_bytes(),
            Self::MlKem768(_, ek) => *blake3::hash(ek).as_bytes(),
        }
    }
}

#[derive(Clone)]
struct CachedTicket {
    pfs_key: Vec<u8>,
    ticket: [u8; 16],
    expire: Instant,
}

/// Parsed client-side `encryption` value.
pub struct ClientInstance {
    keys: Vec<ClientKey>,
    /// 1 when the config says `0rtt` (allow ticket resumption).
    seconds: u32,
    padding: PaddingSpec,
    ticket: Mutex<Option<CachedTicket>>,
}

impl ClientInstance {
    pub fn parse(spec: &str) -> Result<Self> {
        let parts: Vec<&str> = spec.split('.').collect();
        if parts.len() < 4 || parts[0] != "mlkem768x25519plus" {
            bail!("unsupported VLESS encryption \"{spec}\"");
        }
        match parts[1] {
            "native" => {}
            "xorpub" | "random" => bail!(
                "VLESS encryption mode \"{}\" is not supported by this build (supported: native)",
                parts[1]
            ),
            other => bail!("unsupported VLESS encryption mode \"{other}\""),
        }
        let seconds = match parts[2] {
            "1rtt" => 0,
            "0rtt" => 1,
            other => {
                bail!("unsupported VLESS encryption RTT mode \"{other}\" (supported: 1rtt, 0rtt)")
            }
        };
        let mut padding_tokens = Vec::new();
        let mut keys = Vec::new();
        for token in &parts[3..] {
            if token.len() < 20 {
                padding_tokens.push(*token);
                continue;
            }
            let raw = URL_SAFE_NO_PAD
                .decode(token)
                .with_context(|| "VLESS encryption key is not base64url")?;
            if raw.len() == X25519_LEN {
                let bytes: [u8; 32] = raw.try_into().unwrap();
                keys.push(ClientKey::X25519(X25519Public::from(bytes)));
            } else if raw.len() == MLKEM_EK_LEN {
                let encoded = Array::try_from(raw.as_slice())
                    .map_err(|_| anyhow!("invalid ML-KEM-768 public key length"))?;
                let ek = MlKemEk::from_bytes(&encoded);
                keys.push(ClientKey::MlKem768(Box::new(ek)));
            } else {
                bail!(
                    "VLESS encryption key must decode to 32 (X25519) or 1184 (ML-KEM-768) bytes, got {}",
                    raw.len()
                );
            }
        }
        if keys.is_empty() {
            bail!("VLESS encryption requires at least one public key");
        }
        let padding = PaddingSpec::parse(&padding_tokens.join("."))?;
        Ok(Self {
            keys,
            seconds,
            padding,
            ticket: Mutex::new(None),
        })
    }

    fn relays_length(&self) -> usize {
        self.keys
            .iter()
            .map(|k| k.relay_len() + X25519_LEN)
            .sum::<usize>()
            - X25519_LEN
    }

    fn expire_ticket(&self) {
        let mut cached = self.ticket.lock().unwrap();
        *cached = None;
    }
}

struct ServerTicket {
    pfs_key: Vec<u8>,
    expire: Instant,
    used_nfs_keys: Vec<Vec<u8>>,
}

/// Parsed server-side `decryption` value.
pub struct ServerInstance {
    keys: Vec<ServerKey>,
    seconds_from: i64,
    seconds_to: i64,
    padding: PaddingSpec,
    sessions: Mutex<HashMap<[u8; 16], ServerTicket>>,
}

impl ServerInstance {
    pub fn parse(spec: &str) -> Result<Self> {
        let parts: Vec<&str> = spec.split('.').collect();
        if parts.len() < 4 || parts[0] != "mlkem768x25519plus" {
            bail!("unsupported VLESS decryption \"{spec}\"");
        }
        match parts[1] {
            "native" => {}
            "xorpub" | "random" => bail!(
                "VLESS decryption mode \"{}\" is not supported by this build (supported: native)",
                parts[1]
            ),
            other => bail!("unsupported VLESS decryption mode \"{other}\""),
        }
        let seconds_field = parts[2].trim_end_matches('s');
        let (from_text, to_text) = match seconds_field.split_once('-') {
            Some((a, b)) => (a, Some(b)),
            None => (seconds_field, None),
        };
        let seconds_from: i64 = from_text
            .parse()
            .with_context(|| format!("invalid VLESS decryption seconds \"{}\"", parts[2]))?;
        let seconds_to: i64 = match to_text {
            Some(t) => t
                .parse()
                .with_context(|| format!("invalid VLESS decryption seconds \"{}\"", parts[2]))?,
            None => 0,
        };
        // Bounded so the ticket-lifetime arithmetic in the handshake
        // (`seconds_from * rand_between(50, 100) / 100`, `Duration::from_secs`,
        // `u16` ticket encoding) can never overflow or panic.
        if seconds_from < 0
            || seconds_to < 0
            || seconds_from > MAX_TICKET_SECONDS
            || seconds_to > MAX_TICKET_SECONDS
        {
            bail!(
                "VLESS decryption seconds \"{}\" must be between 0 and {MAX_TICKET_SECONDS}",
                parts[2]
            );
        }
        let mut padding_tokens = Vec::new();
        let mut keys = Vec::new();
        for token in &parts[3..] {
            if token.len() < 20 {
                padding_tokens.push(*token);
                continue;
            }
            let raw = URL_SAFE_NO_PAD
                .decode(token)
                .with_context(|| "VLESS decryption key is not base64url")?;
            if raw.len() == X25519_LEN {
                let bytes: [u8; 32] = raw.clone().try_into().unwrap();
                let secret = StaticSecret::from(bytes);
                let public = X25519Public::from(&secret);
                keys.push(ServerKey::X25519(secret, public));
            } else if raw.len() == 64 {
                let d: B32 =
                    Array::try_from(&raw[..32]).map_err(|_| anyhow!("invalid ML-KEM-768 seed"))?;
                let z: B32 =
                    Array::try_from(&raw[32..]).map_err(|_| anyhow!("invalid ML-KEM-768 seed"))?;
                let (dk, ek) = MlKem768::generate_deterministic(&d, &z);
                keys.push(ServerKey::MlKem768(
                    Box::new(dk),
                    ek.as_bytes().as_slice().to_vec(),
                ));
            } else {
                bail!(
                    "VLESS decryption key must decode to 32 (X25519) or 64 (ML-KEM-768 seed) bytes, got {}",
                    raw.len()
                );
            }
        }
        if keys.is_empty() {
            bail!("VLESS decryption requires at least one private key");
        }
        let padding = PaddingSpec::parse(&padding_tokens.join("."))?;
        Ok(Self {
            keys,
            seconds_from,
            seconds_to,
            padding,
            sessions: Mutex::new(HashMap::new()),
        })
    }

    fn relays_length(&self) -> usize {
        self.keys
            .iter()
            .map(|k| k.relay_len() + X25519_LEN)
            .sum::<usize>()
            - X25519_LEN
    }
}

// ---------------------------------------------------------------------------
// Record layer

enum ReadStage {
    ServerRandom { got: usize },
    Padding { got: usize },
    Header { got: usize },
    Body { got: usize },
}

struct EncStream {
    inner: BoxStream,
    // write direction
    aead: AeadState,
    pre_write: Option<Vec<u8>>,
    pending: Vec<u8>,
    pending_pos: usize,
    // read direction
    peer_aead: Option<AeadState>,
    peer_padding: Option<Vec<u8>>,
    united_key: Vec<u8>,
    use_aes: bool,
    stage: ReadStage,
    header: [u8; 5],
    body: Vec<u8>,
    plain: Vec<u8>,
    plain_pos: usize,
    read_done: bool,
    /// Set on the client when the connection used a 0-RTT ticket; an invalid
    /// record header then expires the cached ticket, like Xray does.
    ticket_owner: Option<Arc<ClientInstance>>,
}

fn io_err(msg: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg.into())
}

impl EncStream {
    fn poll_write_pending(&mut self, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        while self.pending_pos < self.pending.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.pending_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "VLESS encryption write returned zero",
                    )))
                }
                Poll::Ready(Ok(n)) => self.pending_pos += n,
            }
        }
        self.pending.clear();
        self.pending_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn poll_read_into(
        inner: &mut BoxStream,
        cx: &mut TaskContext<'_>,
        dst: &mut [u8],
        got: &mut usize,
    ) -> Poll<std::io::Result<()>> {
        let mut rb = ReadBuf::new(&mut dst[*got..]);
        match Pin::new(inner).poll_read(cx, &mut rb) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                let n = rb.filled().len();
                if n == 0 {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "VLESS encryption stream closed",
                    )));
                }
                *got += n;
                Poll::Ready(Ok(()))
            }
        }
    }

    fn advance_stage(&mut self) {
        self.stage = match self.peer_padding.take() {
            Some(padding) => {
                self.peer_padding = Some(padding);
                ReadStage::Padding { got: 0 }
            }
            None => ReadStage::Header { got: 0 },
        };
    }
}

impl AsyncRead for EncStream {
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
                if this.plain_pos == this.plain.len() {
                    this.plain.clear();
                    this.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.read_done {
                return Poll::Ready(Ok(()));
            }
            match &mut this.stage {
                ReadStage::ServerRandom { got } => {
                    let mut random = [0u8; 16];
                    match Self::poll_read_into(&mut this.inner, cx, &mut random, got) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {}
                    }
                    if *got == random.len() {
                        this.peer_aead =
                            Some(AeadState::new(&random, &this.united_key, this.use_aes));
                        this.advance_stage();
                    }
                }
                ReadStage::Padding { got } => {
                    let mut padding = this.peer_padding.take().unwrap_or_default();
                    match Self::poll_read_into(&mut this.inner, cx, &mut padding, got) {
                        Poll::Pending => {
                            this.peer_padding = Some(padding);
                            return Poll::Pending;
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {}
                    }
                    if *got == padding.len() {
                        this.peer_aead
                            .as_mut()
                            .unwrap()
                            .open(&[], &padding)
                            .map_err(|e| io_err(e.to_string()))?;
                        this.stage = ReadStage::Header { got: 0 };
                    } else {
                        this.peer_padding = Some(padding);
                    }
                }
                ReadStage::Header { got } => {
                    let mut header = this.header;
                    match Self::poll_read_into(&mut this.inner, cx, &mut header, got) {
                        Poll::Pending => {
                            this.header = header;
                            return Poll::Pending;
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {}
                    }
                    this.header = header;
                    if *got == header.len() {
                        let len = (usize::from(header[3]) << 8) | usize::from(header[4]);
                        if header[0] != 23
                            || header[1] != 3
                            || header[2] != 3
                            || !(17..=16640).contains(&len)
                        {
                            if let Some(owner) = &this.ticket_owner {
                                owner.expire_ticket();
                            }
                            return Poll::Ready(Err(io_err(
                                "invalid VLESS encryption record header",
                            )));
                        }
                        this.body = vec![0u8; len];
                        this.stage = ReadStage::Body { got: 0 };
                    }
                }
                ReadStage::Body { got } => {
                    let mut body = std::mem::take(&mut this.body);
                    match Self::poll_read_into(&mut this.inner, cx, &mut body, got) {
                        Poll::Pending => {
                            this.body = body;
                            return Poll::Pending;
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {}
                    }
                    this.body = body;
                    if *got == this.body.len() {
                        let aead = this.peer_aead.as_mut().unwrap();
                        let rekey = aead.is_max();
                        let mut ctx = Vec::with_capacity(5 + this.body.len());
                        ctx.extend_from_slice(&this.header);
                        ctx.extend_from_slice(&this.body);
                        let opened = aead
                            .open(&this.header, &this.body)
                            .map_err(|e| io_err(e.to_string()))?;
                        if rekey {
                            this.peer_aead =
                                Some(AeadState::new(&ctx, &this.united_key, this.use_aes));
                        }
                        this.plain = opened;
                        this.plain_pos = 0;
                        this.body = Vec::new();
                        this.stage = ReadStage::Header { got: 0 };
                    }
                }
            }
        }
    }
}

impl AsyncWrite for EncStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if this.pending_pos < this.pending.len() {
            match this.poll_write_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = std::cmp::min(buf.len(), MAX_RECORD);
        let total = take + 16;
        let header = [23u8, 3, 3, (total >> 8) as u8, (total & 0xff) as u8];
        let max = this.aead.is_max();
        let ciphertext = this
            .aead
            .seal(&header, &buf[..take])
            .map_err(|e| io_err(e.to_string()))?;
        let mut record = Vec::with_capacity(5 + ciphertext.len());
        record.extend_from_slice(&header);
        record.extend_from_slice(&ciphertext);
        if max {
            this.aead = AeadState::new(&record, &this.united_key, this.use_aes);
        }
        if let Some(pre) = this.pre_write.take() {
            let mut combined = Vec::with_capacity(pre.len() + record.len());
            combined.extend_from_slice(&pre);
            combined.extend_from_slice(&record);
            record = combined;
        }
        this.pending = record;
        this.pending_pos = 0;
        let _ = this.poll_write_pending(cx);
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        match this.poll_write_pending(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        match this.poll_write_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// Handshakes

fn new_ctr(key: &[u8], iv: &[u8; 16]) -> Aes256Ctr {
    let derived = derive_key(b"VLESS", key);
    Aes256Ctr::new(derived.as_slice().into(), iv.into())
}

fn x25519_public(secret: &StaticSecret) -> [u8; 32] {
    X25519Public::from(secret).to_bytes()
}

fn dh(secret: &StaticSecret, peer: &X25519Public) -> Result<[u8; 32]> {
    let shared = secret.diffie_hellman(peer);
    let bytes = shared.to_bytes();
    if bytes.iter().all(|&b| b == 0) {
        bail!("X25519 shared secret is all zero (low-order point)");
    }
    Ok(bytes)
}

fn relay_total(keys: &[usize]) -> usize {
    keys.iter().map(|l| l + X25519_LEN).sum::<usize>() - X25519_LEN
}

/// Builds the client's `relays` block and the non-forward-secret key.
fn client_relays(keys: &[ClientKey], iv: &[u8; 16]) -> Result<(Vec<u8>, Vec<u8>)> {
    let lengths: Vec<usize> = keys.iter().map(ClientKey::relay_len).collect();
    let mut relays = vec![0u8; relay_total(&lengths)];
    let mut nfs_key: Vec<u8> = Vec::new();
    let mut last_ctr: Option<Aes256Ctr> = None;
    let mut cursor = 0usize;
    for (j, key) in keys.iter().enumerate() {
        let index = key.relay_len();
        match key {
            ClientKey::X25519(peer) => {
                let secret = StaticSecret::random();
                relays[cursor..cursor + X25519_LEN].copy_from_slice(&x25519_public(&secret));
                nfs_key = dh(&secret, peer)?.to_vec();
            }
            ClientKey::MlKem768(ek) => {
                let (ct, ss) = ek
                    .encapsulate(&mut rand::rngs::OsRng)
                    .map_err(|_| anyhow!("ML-KEM-768 encapsulation failed"))?;
                relays[cursor..cursor + MLKEM_CT_LEN].copy_from_slice(ct.as_slice());
                nfs_key = ss.as_slice().to_vec();
            }
        }
        if let Some(ctr) = last_ctr.as_mut() {
            ctr.apply_keystream(&mut relays[cursor..cursor + X25519_LEN]);
        }
        if j + 1 == keys.len() {
            break;
        }
        let mut ctr = new_ctr(&nfs_key, iv);
        let mut hash = keys[j + 1].hash32();
        ctr.apply_keystream(&mut hash);
        let pos = cursor + index;
        relays[pos..pos + 32].copy_from_slice(&hash);
        last_ctr = Some(ctr);
        cursor += index + X25519_LEN;
    }
    Ok((relays, nfs_key))
}

/// Recovers the non-forward-secret key from a received `relays` block.
fn server_relays(keys: &[ServerKey], iv: &[u8; 16], relays: &mut [u8]) -> Result<Vec<u8>> {
    let lengths: Vec<usize> = keys.iter().map(ServerKey::relay_len).collect();
    let total = relay_total(&lengths);
    if relays.len() != total {
        bail!("VLESS encryption relays block has an unexpected length");
    }
    let mut nfs_key: Vec<u8> = Vec::new();
    let mut last_ctr: Option<Aes256Ctr> = None;
    let mut cursor = 0usize;
    for (j, key) in keys.iter().enumerate() {
        if let Some(ctr) = last_ctr.as_mut() {
            ctr.apply_keystream(&mut relays[cursor..cursor + X25519_LEN]);
        }
        let index = key.relay_len();
        let segment = &relays[cursor..cursor + index];
        match key {
            ServerKey::X25519(secret, _) => {
                if segment[X25519_LEN - 1] > 127 {
                    bail!(
                        "the highest bit of the last byte of the peer-sent X25519 public key is not 0"
                    );
                }
                let peer_bytes: [u8; 32] = segment.try_into().unwrap();
                let peer = X25519Public::from(peer_bytes);
                nfs_key = dh(secret, &peer)?.to_vec();
            }
            ServerKey::MlKem768(dk, _) => {
                let ct: ml_kem::Ciphertext<MlKem768> = Array::try_from(segment)
                    .map_err(|_| anyhow!("invalid ML-KEM-768 ciphertext length"))?;
                let ss = dk
                    .decapsulate(&ct)
                    .map_err(|_| anyhow!("ML-KEM-768 decapsulation failed"))?;
                nfs_key = ss.as_slice().to_vec();
            }
        }
        if j + 1 == keys.len() {
            break;
        }
        let next_start = cursor + index;
        let mut ctr = new_ctr(&nfs_key, iv);
        ctr.apply_keystream(&mut relays[next_start..next_start + 32]);
        if relays[next_start..next_start + 32] != keys[j + 1].hash32() {
            bail!("unexpected VLESS encryption relay hash for key {}", j + 1);
        }
        last_ctr = Some(ctr);
        cursor = next_start + 32;
    }
    Ok(nfs_key)
}

fn seal_length(aead: &mut AeadState, len: usize) -> Result<Vec<u8>> {
    aead.seal(&[], &((len as u16).to_be_bytes()))
}

async fn send_fragmented(
    stream: &mut BoxStream,
    hello: &[u8],
    boundaries: &[usize],
    gaps: &[Duration],
) -> Result<()> {
    let mut remaining = hello;
    for (i, &l) in boundaries.iter().enumerate() {
        if l > 0 && !remaining.is_empty() {
            let take = std::cmp::min(l, remaining.len());
            stream.write_all(&remaining[..take]).await?;
            remaining = &remaining[take..];
        }
        if let Some(gap) = gaps.get(i) {
            if !gap.is_zero() {
                tokio::time::sleep(*gap).await;
            }
        }
    }
    if !remaining.is_empty() {
        stream.write_all(remaining).await?;
    }
    stream.flush().await?;
    Ok(())
}

/// Client handshake. `ClientInstance::seconds == 1` enables 0-RTT resumption
/// once a ticket has been cached.
pub async fn client_handshake(
    mut stream: BoxStream,
    instance: &Arc<ClientInstance>,
) -> Result<BoxStream> {
    let use_aes = client_use_aes();
    let relays_len = instance.relays_length();
    let iv_and_relays_len = 16 + relays_len;

    if instance.seconds > 0 {
        let cached = instance.ticket.lock().unwrap().clone();
        if let Some(cached) = cached {
            if Instant::now() < cached.expire {
                let mut iv = [0u8; 16];
                rand::rngs::OsRng.fill_bytes(&mut iv);
                let (relays, nfs_key) = client_relays(&instance.keys, &iv)?;
                let mut united_key = cached.pfs_key.clone();
                united_key.extend_from_slice(&nfs_key);
                let mut hello = Vec::with_capacity(iv_and_relays_len + 18 + TICKET_LEN);
                hello.extend_from_slice(&iv);
                hello.extend_from_slice(&relays);
                let mut nfs_aead = AeadState::new(&iv, &nfs_key, use_aes);
                hello.extend_from_slice(&seal_length(&mut nfs_aead, TICKET_LEN)?);
                let ticket_ct = nfs_aead.seal(&[], &cached.ticket)?;
                let ticket_start = hello.len();
                hello.extend_from_slice(&ticket_ct);
                let aead = AeadState::new(&hello[ticket_start..], &united_key, use_aes);
                stream.write_all(&hello).await?;
                stream.flush().await?;
                return Ok(Box::new(EncStream {
                    inner: stream,
                    aead,
                    pre_write: None,
                    pending: Vec::new(),
                    pending_pos: 0,
                    peer_aead: None,
                    peer_padding: None,
                    united_key,
                    use_aes,
                    stage: ReadStage::ServerRandom { got: 0 },
                    header: [0u8; 5],
                    body: Vec::new(),
                    plain: Vec::new(),
                    plain_pos: 0,
                    read_done: false,
                    ticket_owner: Some(Arc::clone(instance)),
                }));
            }
        }
    }

    let mut iv = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut iv);
    let (relays, nfs_key) = client_relays(&instance.keys, &iv)?;
    let (padding_len, mut padding_lens, padding_gaps) = instance.padding.create();
    let mut hello = vec![0u8; iv_and_relays_len + PFS_KEY_EXCHANGE_LEN + padding_len];
    hello[..16].copy_from_slice(&iv);
    hello[16..iv_and_relays_len].copy_from_slice(&relays);

    let mut nfs_aead = AeadState::new(&iv, &nfs_key, use_aes);
    let pfs_area = iv_and_relays_len;
    let len_ct = seal_length(&mut nfs_aead, PFS_KEY_EXCHANGE_LEN - 18)?;
    hello[pfs_area..pfs_area + 18].copy_from_slice(&len_ct);

    let (mlkem_dk, mlkem_ek) = MlKem768::generate(&mut rand::rngs::OsRng);
    let x_secret = StaticSecret::random();
    let mut pfs_public = Vec::with_capacity(MLKEM_EK_LEN + X25519_LEN);
    pfs_public.extend_from_slice(mlkem_ek.as_bytes().as_slice());
    pfs_public.extend_from_slice(&x25519_public(&x_secret));
    let pfs_ct = nfs_aead.seal(&[], &pfs_public)?;
    hello[pfs_area + 18..pfs_area + PFS_KEY_EXCHANGE_LEN].copy_from_slice(&pfs_ct);

    let padding_start = pfs_area + PFS_KEY_EXCHANGE_LEN;
    if padding_len >= 18 {
        let len_ct = seal_length(&mut nfs_aead, padding_len - 18)?;
        hello[padding_start..padding_start + 18].copy_from_slice(&len_ct);
        if padding_len > 34 {
            let mut pad_plain = vec![0u8; padding_len - 34];
            rand::rngs::OsRng.fill_bytes(&mut pad_plain);
            let pad_ct = nfs_aead.seal(&[], &pad_plain)?;
            hello[padding_start + 18..padding_start + padding_len].copy_from_slice(&pad_ct);
        }
    }

    if padding_lens.is_empty() {
        padding_lens.push(padding_len);
    }
    padding_lens[0] += iv_and_relays_len + PFS_KEY_EXCHANGE_LEN;
    send_fragmented(&mut stream, &hello, &padding_lens, &padding_gaps).await?;

    let mut server_pfs = vec![0u8; SERVER_PFS_LEN];
    stream
        .read_exact(&mut server_pfs)
        .await
        .context("read VLESS encryption server key exchange")?;
    let nfs_open = AeadState::new(&iv, &nfs_key, use_aes);
    let server_pfs_plain = nfs_open
        .open_at(MAX_NONCE, &[], &server_pfs)
        .context("decrypt VLESS encryption server key exchange")?;
    if server_pfs_plain.len() != MLKEM_CT_LEN + X25519_LEN {
        bail!("bad VLESS encryption server key exchange length");
    }
    let mlkem_ct: ml_kem::Ciphertext<MlKem768> = Array::try_from(&server_pfs_plain[..MLKEM_CT_LEN])
        .map_err(|_| anyhow!("bad ML-KEM-768 ciphertext"))?;
    let mlkem_key = mlkem_dk
        .decapsulate(&mlkem_ct)
        .map_err(|_| anyhow!("ML-KEM-768 decapsulation failed"))?;
    let peer_x = X25519Public::from(
        <[u8; 32]>::try_from(&server_pfs_plain[MLKEM_CT_LEN..MLKEM_CT_LEN + X25519_LEN]).unwrap(),
    );
    let x_key = dh(&x_secret, &peer_x)?;
    let mut pfs_key = Vec::with_capacity(64);
    pfs_key.extend_from_slice(mlkem_key.as_slice());
    pfs_key.extend_from_slice(&x_key);
    let mut united_key = pfs_key.clone();
    united_key.extend_from_slice(&nfs_key);

    let aead = AeadState::new(&pfs_public, &united_key, use_aes);
    let mut peer_aead = AeadState::new(
        &server_pfs_plain[..MLKEM_CT_LEN + X25519_LEN],
        &united_key,
        use_aes,
    );

    let mut encrypted_ticket = vec![0u8; TICKET_LEN];
    stream
        .read_exact(&mut encrypted_ticket)
        .await
        .context("read VLESS encryption ticket")?;
    let ticket = peer_aead.open(&[], &encrypted_ticket)?;
    if ticket.len() < 2 {
        bail!("short VLESS encryption ticket");
    }
    let seconds = usize::from(ticket[0]) << 8 | usize::from(ticket[1]);
    if instance.seconds > 0 && seconds > 0 {
        let mut cached = instance.ticket.lock().unwrap();
        *cached = Some(CachedTicket {
            pfs_key: pfs_key.clone(),
            ticket: ticket[..16].try_into().unwrap(),
            expire: Instant::now() + Duration::from_secs(seconds as u64),
        });
    }

    let mut encrypted_length = vec![0u8; 18];
    stream
        .read_exact(&mut encrypted_length)
        .await
        .context("read VLESS encryption padding length")?;
    let length_plain = peer_aead.open(&[], &encrypted_length)?;
    if length_plain.len() < 2 {
        bail!("short VLESS encryption padding length");
    }
    let padding_length = usize::from(length_plain[0]) << 8 | usize::from(length_plain[1]);
    let peer_padding = if padding_length > 0 {
        Some(vec![0u8; padding_length])
    } else {
        None
    };
    let stage = if peer_padding.is_some() {
        ReadStage::Padding { got: 0 }
    } else {
        ReadStage::Header { got: 0 }
    };
    Ok(Box::new(EncStream {
        inner: stream,
        aead,
        pre_write: None,
        pending: Vec::new(),
        pending_pos: 0,
        peer_aead: Some(peer_aead),
        peer_padding,
        united_key,
        use_aes,
        stage,
        header: [0u8; 5],
        body: Vec::new(),
        plain: Vec::new(),
        plain_pos: 0,
        read_done: false,
        ticket_owner: None,
    }))
}

/// Server handshake.
pub async fn server_handshake(
    mut stream: BoxStream,
    instance: &ServerInstance,
) -> Result<BoxStream> {
    let relays_len = instance.relays_length();
    let iv_and_relays_len = 16 + relays_len;
    let mut iv_and_relays = vec![0u8; iv_and_relays_len];
    stream
        .read_exact(&mut iv_and_relays)
        .await
        .context("read VLESS encryption client hello")?;
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&iv_and_relays[..16]);
    let nfs_key = server_relays(&instance.keys, &iv, &mut iv_and_relays[16..])?;

    // Xray's server always starts with AES-256-GCM and falls back to
    // ChaCha20-Poly1305 when the client used it.
    let mut nfs_aead = AeadState::new(&iv, &nfs_key, true);
    let mut encrypted_length = [0u8; 18];
    stream
        .read_exact(&mut encrypted_length)
        .await
        .context("read VLESS encryption client hello length")?;
    let decrypted_length = match nfs_aead.open(&[], &encrypted_length) {
        Ok(v) => v,
        Err(_) => {
            nfs_aead = AeadState::new(&iv, &nfs_key, false);
            nfs_aead.open(&[], &encrypted_length)?
        }
    };
    let use_aes = matches!(nfs_aead.cipher, AeadCipher::Aes(_));
    if decrypted_length.len() < 2 {
        bail!("short VLESS encryption client hello length");
    }
    let length = usize::from(decrypted_length[0]) << 8 | usize::from(decrypted_length[1]);

    if length == TICKET_LEN {
        // 0-RTT resumption.
        if instance.seconds_from == 0 && instance.seconds_to == 0 {
            bail!("VLESS encryption 0-RTT is not allowed by this server configuration");
        }
        let mut encrypted_ticket = vec![0u8; TICKET_LEN];
        stream
            .read_exact(&mut encrypted_ticket)
            .await
            .context("read VLESS encryption 0-RTT ticket")?;
        let ticket = nfs_aead.open(&[], &encrypted_ticket)?;
        if ticket.len() != 16 {
            bail!("bad VLESS encryption ticket length");
        }
        let ticket_key: [u8; 16] = ticket.as_slice().try_into().unwrap();
        let mut sessions = instance.sessions.lock().unwrap();
        let now = Instant::now();
        sessions.retain(|_, s| s.expire > now);
        let Some(session) = sessions.get_mut(&ticket_key) else {
            bail!("VLESS encryption ticket expired or unknown");
        };
        if session.used_nfs_keys.iter().any(|k| k == &nfs_key) {
            bail!("VLESS encryption 0-RTT replay detected");
        }
        session.used_nfs_keys.push(nfs_key.clone());
        let mut united_key = session.pfs_key.clone();
        united_key.extend_from_slice(&nfs_key);
        let mut pre_write = vec![0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut pre_write);
        let aead = AeadState::new(&pre_write, &united_key, use_aes);
        let peer_aead = AeadState::new(&encrypted_ticket, &united_key, use_aes);
        return Ok(Box::new(EncStream {
            inner: stream,
            aead,
            pre_write: Some(pre_write),
            pending: Vec::new(),
            pending_pos: 0,
            peer_aead: Some(peer_aead),
            peer_padding: None,
            united_key,
            use_aes,
            stage: ReadStage::Header { got: 0 },
            header: [0u8; 5],
            body: Vec::new(),
            plain: Vec::new(),
            plain_pos: 0,
            read_done: false,
            ticket_owner: None,
        }));
    }

    if length < MLKEM_EK_LEN + X25519_LEN + 16 {
        bail!("VLESS encryption client hello is too short ({length} bytes)");
    }
    let mut encrypted_pfs_public = vec![0u8; length];
    stream
        .read_exact(&mut encrypted_pfs_public)
        .await
        .context("read VLESS encryption client key exchange")?;
    let client_pfs_public = nfs_aead.open(&[], &encrypted_pfs_public)?;
    if client_pfs_public.len() < MLKEM_EK_LEN + X25519_LEN {
        bail!("short VLESS encryption client PFS public key");
    }
    let client_ek_bytes: ml_kem::Encoded<MlKemEk> =
        Array::try_from(&client_pfs_public[..MLKEM_EK_LEN])
            .map_err(|_| anyhow!("invalid ML-KEM-768 public key"))?;
    let client_ek = MlKemEk::from_bytes(&client_ek_bytes);
    let (mlkem_ct, mlkem_key) = client_ek
        .encapsulate(&mut rand::rngs::OsRng)
        .map_err(|_| anyhow!("ML-KEM-768 encapsulation failed"))?;
    let client_x_bytes: [u8; 32] = client_pfs_public[MLKEM_EK_LEN..MLKEM_EK_LEN + X25519_LEN]
        .try_into()
        .unwrap();
    let client_x = X25519Public::from(client_x_bytes);
    let x_secret = StaticSecret::random();
    let x_key = dh(&x_secret, &client_x)?;
    let mut pfs_key = Vec::with_capacity(64);
    pfs_key.extend_from_slice(mlkem_key.as_slice());
    pfs_key.extend_from_slice(&x_key);
    let mut pfs_public = Vec::with_capacity(MLKEM_CT_LEN + X25519_LEN);
    pfs_public.extend_from_slice(mlkem_ct.as_slice());
    pfs_public.extend_from_slice(&x25519_public(&x_secret));

    let mut united_key = pfs_key.clone();
    united_key.extend_from_slice(&nfs_key);
    let mut aead = AeadState::new(&pfs_public, &united_key, use_aes);
    let peer_aead = AeadState::new(
        &client_pfs_public[..MLKEM_EK_LEN + X25519_LEN],
        &united_key,
        use_aes,
    );

    let mut ticket = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut ticket);
    let seconds: i64 = if instance.seconds_to == 0 {
        instance.seconds_from * rand_between(50, 100) / 100
    } else {
        rand_between(instance.seconds_from, instance.seconds_to)
    };
    if seconds > 0 {
        let secs = seconds as u16;
        ticket[0] = (secs >> 8) as u8;
        ticket[1] = (secs & 0xff) as u8;
        let mut sessions = instance.sessions.lock().unwrap();
        let now = Instant::now();
        sessions.retain(|_, s| s.expire > now);
        sessions.insert(
            ticket,
            ServerTicket {
                pfs_key: pfs_key.clone(),
                expire: now + Duration::from_secs(seconds as u64),
                used_nfs_keys: Vec::new(),
            },
        );
    } else {
        ticket = [0u8; 16];
    }

    let (padding_len, mut padding_lens, padding_gaps) = instance.padding.create();
    let mut server_hello = vec![0u8; SERVER_PFS_LEN + TICKET_LEN + padding_len];
    let nfs_seal = AeadState::new(&iv, &nfs_key, use_aes);
    let pfs_ct = nfs_seal.seal_at(MAX_NONCE, &[], &pfs_public)?;
    server_hello[..SERVER_PFS_LEN].copy_from_slice(&pfs_ct);
    let ticket_ct = aead.seal(&[], &ticket)?;
    server_hello[SERVER_PFS_LEN..SERVER_PFS_LEN + TICKET_LEN].copy_from_slice(&ticket_ct);
    let padding_start = SERVER_PFS_LEN + TICKET_LEN;
    if padding_len >= 18 {
        let len_ct = seal_length(&mut aead, padding_len - 18)?;
        server_hello[padding_start..padding_start + 18].copy_from_slice(&len_ct);
        if padding_len > 34 {
            let mut pad_plain = vec![0u8; padding_len - 34];
            rand::rngs::OsRng.fill_bytes(&mut pad_plain);
            let pad_ct = aead.seal(&[], &pad_plain)?;
            server_hello[padding_start + 18..padding_start + padding_len].copy_from_slice(&pad_ct);
        }
    }
    if padding_lens.is_empty() {
        padding_lens.push(padding_len);
    }
    padding_lens[0] += SERVER_PFS_LEN + TICKET_LEN;
    send_fragmented(&mut stream, &server_hello, &padding_lens, &padding_gaps).await?;

    // Client padding.
    let mut client_length = [0u8; 18];
    stream
        .read_exact(&mut client_length)
        .await
        .context("read VLESS encryption client padding length")?;
    let length_plain = nfs_aead.open(&[], &client_length)?;
    if length_plain.len() < 2 {
        bail!("short VLESS encryption client padding length");
    }
    let padding_length = usize::from(length_plain[0]) << 8 | usize::from(length_plain[1]);
    if padding_length > 0 {
        let mut padding = vec![0u8; padding_length];
        stream
            .read_exact(&mut padding)
            .await
            .context("read VLESS encryption client padding")?;
        nfs_aead.open(&[], &padding)?;
    }

    Ok(Box::new(EncStream {
        inner: stream,
        aead,
        pre_write: None,
        pending: Vec::new(),
        pending_pos: 0,
        peer_aead: Some(peer_aead),
        peer_padding: None,
        united_key,
        use_aes,
        stage: ReadStage::Header { got: 0 },
        header: [0u8; 5],
        body: Vec::new(),
        plain: Vec::new(),
        plain_pos: 0,
        read_done: false,
        ticket_owner: None,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_key_matches_blake3_for_ascii_contexts() {
        let key_material = b"key material";
        for len in [
            0usize, 1, 31, 32, 63, 64, 65, 1023, 1024, 1025, 1120, 1216, 2048, 3000,
        ] {
            let context: String = (0..len).map(|i| (b'a' + (i % 26) as u8) as char).collect();
            let expected = blake3::derive_key(&context, key_material);
            assert_eq!(
                derive_key(context.as_bytes(), key_material),
                expected,
                "context length {len}"
            );
        }
    }

    #[test]
    fn parse_x25519_and_mlkem_configs() {
        let x_key = URL_SAFE_NO_PAD.encode([7u8; 32]);
        let client =
            ClientInstance::parse(&format!("mlkem768x25519plus.native.1rtt.{x_key}")).unwrap();
        assert_eq!(client.relays_length(), 32);
        let server =
            ServerInstance::parse(&format!("mlkem768x25519plus.native.600s.{x_key}")).unwrap();
        assert_eq!(server.relays_length(), 32);
        assert_eq!(server.seconds_from, 600);

        let seed = URL_SAFE_NO_PAD.encode([9u8; 64]);
        let server =
            ServerInstance::parse(&format!("mlkem768x25519plus.native.600-1200s.{seed}")).unwrap();
        assert_eq!(server.relays_length(), 1088);
        assert_eq!(server.seconds_to, 1200);

        let ek = URL_SAFE_NO_PAD.encode([3u8; 1184]);
        let client =
            ClientInstance::parse(&format!("mlkem768x25519plus.native.0rtt.{ek}")).unwrap();
        assert_eq!(client.relays_length(), 1088);
        assert_eq!(client.seconds, 1);

        assert!(
            ClientInstance::parse("mlkem768x25519plus.random.1rtt.aaaaaaaaaaaaaaaaaaaaaaaaaa")
                .is_err()
        );
        assert!(ServerInstance::parse("none").is_err());
    }

    #[test]
    fn padding_spec_rejects_short_first_rule() {
        assert!(PaddingSpec::parse("100-10-100").is_err());
        let spec = PaddingSpec::parse("100-111-1111.50-0-3333.75-0-111").unwrap();
        assert_eq!(spec.lens.len(), 2);
        assert_eq!(spec.gaps.len(), 1);
    }

    #[test]
    fn padding_spec_rejects_overflowing_and_invalid_numbers() {
        // Thousands of large rules must be rejected by the 65553 total limit,
        // never overflow `max_len` (debug panic / release wrap-around).
        let big = "100-35-35.".to_owned() + &vec!["50-0-0.1-0-999999"; 10_000].join(".");
        let err = PaddingSpec::parse(&big).unwrap_err().to_string();
        assert!(err.contains("65553"), "unexpected error: {err}");
        // A single rule at the limit is still fine; one past it is not.
        let edge = "100-35-35.50-0-0.1-0-65518";
        assert!(PaddingSpec::parse(edge).is_ok());
        let over = "100-35-35.50-0-0.1-0-65519";
        assert!(PaddingSpec::parse(over).is_err());
        // Negative and absurd values are rejected up front.
        assert!(PaddingSpec::parse("100-35-35.50-0-0.1--5-10").is_err());
        assert!(PaddingSpec::parse("100-35-35.50-0-0.1-0-999999999999999").is_err());
        assert!(PaddingSpec::parse("100-35-35.50-0-0.1-0-2000000000").is_err());
        // Out-of-range chance / reversed ranges stay accepted like Xray.
        assert!(PaddingSpec::parse("200-35-35").is_ok());
        assert!(PaddingSpec::parse("100-100-35").is_ok());
    }

    #[test]
    fn server_spec_rejects_out_of_range_seconds_and_padding_overflow() {
        let key = URL_SAFE_NO_PAD.encode([7u8; 32]);
        let base = format!("mlkem768x25519plus.native.600s.{key}");
        assert!(ServerInstance::parse(&base).is_ok());
        // Bounded ticket lifetime: negative, absurdly large and reversed
        // range ends are rejected instead of overflowing later.
        for secs in ["-1s", "999999999999999999s", "0-999999999999999s"] {
            let spec = format!("mlkem768x25519plus.native.{secs}.{key}");
            assert!(
                ServerInstance::parse(&spec).is_err(),
                "seconds {secs} should be rejected"
            );
        }
        // A padding string with thousands of large rules: rejected cleanly.
        let big = format!(
            "{base}.100-35-35.{}",
            vec!["50-0-0.1-0-999999"; 10_000].join(".")
        );
        let err = match ServerInstance::parse(&big) {
            Ok(_) => panic!("overflowing padding must be rejected"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("65553"), "unexpected error: {err}");
        // Client side with the same overflow shape is rejected too.
        let client = format!(
            "mlkem768x25519plus.native.1rtt.{key}.100-35-35.{}",
            vec!["50-0-0.1-0-999999"; 10_000].join(".")
        );
        assert!(ClientInstance::parse(&client).is_err());
    }
}
