//! mKCP transport (`network: "kcp"` / `"mkcp"`).
//!
//! A Rust port of Xray's KCP connection (the `xtls/xray-core` fork of the
//! classic KCP ARQ with its own segment layout, close/ping commands and
//! windowing). Wire compatibility notes:
//!
//!   * Xray v1.8.20 always wraps packets in `SimpleAuthenticator` (FNV-1a +
//!     XOR obfuscation) unless `kcpSettings.seed` is set, in which case packets
//!     are AES-128-GCM encrypted with `sha256(seed)[..16]`. `kcpSettings.header`
//!     prepends an obfuscation header (srtp / utp / wechat-video / dtls /
//!     wireguard).
//!   * Xray v26 removed the header and seed from the mKCP transport; its
//!     packets are plain KCP segments.
//!   * With neither `seed` nor `header` configured, the client starts in the
//!     v1.8.20 framing and falls back to plain framing after 1.2 seconds
//!     without a valid reply; the server auto-detects per packet. Configuring
//!     `seed` or `header` pins the v1.8.20 framing.

use crate::config::{HeaderConfig, KcpSettings, StreamSettings};
use crate::stream::BoxStream;
use crate::transport::{ConnHandler, Target};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::Aes128Gcm;
use anyhow::{anyhow, Context, Result};
use rand::Rng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{watch, Notify};
use tokio::task::JoinHandle;

const CMD_ACK: u8 = 0;
const CMD_DATA: u8 = 1;
const CMD_TERMINATE: u8 = 2;
const CMD_PING: u8 = 3;
const OPT_CLOSE: u8 = 1;
const DATA_OVERHEAD: u32 = 18;

const STATE_ACTIVE: u8 = 0;
const STATE_READY_TO_CLOSE: u8 = 1;
const STATE_PEER_CLOSED: u8 = 2;
const STATE_TERMINATING: u8 = 3;
const STATE_PEER_TERMINATING: u8 = 4;
const STATE_TERMINATED: u8 = 5;

// ---------------------------------------------------------------------------
// Segments
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Segment {
    Data {
        conv: u16,
        opt: u8,
        ts: u32,
        sn: u32,
        una: u32,
        payload: Vec<u8>,
    },
    Ack {
        conv: u16,
        opt: u8,
        wnd: u32,
        una: u32,
        ts: u32,
        numbers: Vec<u32>,
    },
    Cmd {
        conv: u16,
        cmd: u8,
        opt: u8,
        sending_next: u32,
        receiving_next: u32,
        peer_rto: u32,
    },
}

impl Segment {
    fn conv(&self) -> u16 {
        match self {
            Segment::Data { conv, .. } | Segment::Ack { conv, .. } | Segment::Cmd { conv, .. } => {
                *conv
            }
        }
    }

    fn cmd(&self) -> u8 {
        match self {
            Segment::Data { .. } => CMD_DATA,
            Segment::Ack { .. } => CMD_ACK,
            Segment::Cmd { cmd, .. } => *cmd,
        }
    }

    fn encode(&self) -> Vec<u8> {
        match self {
            Segment::Data {
                conv,
                opt,
                ts,
                sn,
                una,
                payload,
            } => {
                let mut out = Vec::with_capacity(18 + payload.len());
                out.extend_from_slice(&conv.to_be_bytes());
                out.push(CMD_DATA);
                out.push(*opt);
                out.extend_from_slice(&ts.to_be_bytes());
                out.extend_from_slice(&sn.to_be_bytes());
                out.extend_from_slice(&una.to_be_bytes());
                out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                out.extend_from_slice(payload);
                out
            }
            Segment::Ack {
                conv,
                opt,
                wnd,
                una,
                ts,
                numbers,
            } => {
                let mut out = Vec::with_capacity(17 + numbers.len() * 4);
                out.extend_from_slice(&conv.to_be_bytes());
                out.push(CMD_ACK);
                out.push(*opt);
                out.extend_from_slice(&wnd.to_be_bytes());
                out.extend_from_slice(&una.to_be_bytes());
                out.extend_from_slice(&ts.to_be_bytes());
                out.push(numbers.len() as u8);
                for n in numbers {
                    out.extend_from_slice(&n.to_be_bytes());
                }
                out
            }
            Segment::Cmd {
                conv,
                cmd,
                opt,
                sending_next,
                receiving_next,
                peer_rto,
            } => {
                let mut out = Vec::with_capacity(16);
                out.extend_from_slice(&conv.to_be_bytes());
                out.push(*cmd);
                out.push(*opt);
                out.extend_from_slice(&sending_next.to_be_bytes());
                out.extend_from_slice(&receiving_next.to_be_bytes());
                out.extend_from_slice(&peer_rto.to_be_bytes());
                out
            }
        }
    }
}

fn read_u32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

fn build_ack(conv: u16, opt: u8, wnd: u32, una: u32, ts: u32, numbers: Vec<u32>) -> Vec<u8> {
    Segment::Ack {
        conv,
        opt,
        wnd,
        una,
        ts,
        numbers,
    }
    .encode()
}

/// Parses as many segments as possible from `buf`. Returns the segments and
/// the number of bytes consumed (0 if the buffer is malformed).
fn parse_segments(buf: &[u8]) -> (Vec<Segment>, usize) {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while buf.len() - pos >= 4 {
        let conv = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let cmd = buf[pos + 2];
        let opt = buf[pos + 3];
        let rest = &buf[pos + 4..];
        match cmd {
            CMD_DATA => {
                if rest.len() < 14 {
                    return (out, pos);
                }
                let ts = read_u32(&rest[0..4]);
                let sn = read_u32(&rest[4..8]);
                let una = read_u32(&rest[8..12]);
                let len = u16::from_be_bytes([rest[12], rest[13]]) as usize;
                if rest.len() < 14 + len {
                    return (out, pos);
                }
                out.push(Segment::Data {
                    conv,
                    opt,
                    ts,
                    sn,
                    una,
                    payload: rest[14..14 + len].to_vec(),
                });
                pos += 4 + 14 + len;
            }
            CMD_ACK => {
                if rest.len() < 13 {
                    return (out, pos);
                }
                let wnd = read_u32(&rest[0..4]);
                let una = read_u32(&rest[4..8]);
                let ts = read_u32(&rest[8..12]);
                let count = rest[12] as usize;
                if rest.len() < 13 + count * 4 {
                    return (out, pos);
                }
                let mut numbers = Vec::with_capacity(count);
                for i in 0..count {
                    numbers.push(read_u32(&rest[13 + i * 4..17 + i * 4]));
                }
                out.push(Segment::Ack {
                    conv,
                    opt,
                    wnd,
                    una,
                    ts,
                    numbers,
                });
                pos += 4 + 13 + count * 4;
            }
            other => {
                if other > CMD_PING || rest.len() < 12 {
                    return (out, pos);
                }
                out.push(Segment::Cmd {
                    conv,
                    cmd: other,
                    opt,
                    sending_next: read_u32(&rest[0..4]),
                    receiving_next: read_u32(&rest[4..8]),
                    peer_rto: read_u32(&rest[8..12]),
                });
                pos += 4 + 12;
            }
        }
    }
    (out, pos)
}

// ---------------------------------------------------------------------------
// Obfuscation (Xray v1.8.20 framing) + auto-detection for v26 plain framing
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObfsMode {
    Plain,
    LegacySimple,
    LegacyAesGcm,
}

#[derive(Debug)]
struct HeaderState {
    kind: String,
    sn: u32,
    epoch: u16,
    sequence: u32,
    length: u16,
    connection_id: u16,
}

impl HeaderState {
    fn new(header: &HeaderConfig) -> Option<Self> {
        let kind = header.kind.to_ascii_lowercase();
        match kind.as_str() {
            "" | "none" => None,
            "srtp" | "utp" | "wechat-video" | "dtls" | "wireguard" => {
                let mut rng = rand::thread_rng();
                Some(Self {
                    kind,
                    sn: rng.gen::<u32>() & 0xffff,
                    epoch: rng.gen::<u16>(),
                    sequence: 0,
                    length: 17,
                    connection_id: rng.gen::<u16>(),
                })
            }
            _ => None,
        }
    }

    fn size(&self) -> usize {
        match self.kind.as_str() {
            "srtp" | "utp" | "wireguard" => 4,
            "wechat-video" | "dtls" => 13,
            _ => 0,
        }
    }

    fn serialize(&mut self, b: &mut [u8]) {
        match self.kind.as_str() {
            "srtp" => {
                self.sn = self.sn.wrapping_add(1);
                b[0] = 0xB5;
                b[1] = 0xE8;
                b[2..4].copy_from_slice(&(self.sn as u16).to_be_bytes());
            }
            "utp" => {
                b[0..2].copy_from_slice(&self.connection_id.to_be_bytes());
                b[2] = 1;
                b[3] = 0;
            }
            "wechat-video" => {
                self.sn = self.sn.wrapping_add(1);
                b[0] = 0xa1;
                b[1] = 0x08;
                b[2..6].copy_from_slice(&self.sn.to_be_bytes());
                b[6] = 0x00;
                b[7] = 0x10;
                b[8] = 0x11;
                b[9] = 0x18;
                b[10] = 0x30;
                b[11] = 0x22;
                b[12] = 0x30;
            }
            "dtls" => {
                b[0] = 23;
                b[1] = 254;
                b[2] = 253;
                b[3] = (self.epoch >> 8) as u8;
                b[4] = self.epoch as u8;
                b[5] = 0;
                b[6] = 0;
                b[7..11].copy_from_slice(&self.sequence.to_be_bytes());
                self.sequence = self.sequence.wrapping_add(1);
                b[11] = (self.length >> 8) as u8;
                b[12] = self.length as u8;
                self.length = self.length.wrapping_add(17);
                if self.length > 100 {
                    self.length -= 50;
                }
            }
            "wireguard" => {
                b[0] = 0x04;
                b[1] = 0x00;
                b[2] = 0x00;
                b[3] = 0x00;
            }
            _ => {}
        }
    }
}

fn fnv1a32(data: &[u8]) -> u32 {
    let mut hash: u32 = 2166136261;
    for b in data {
        hash ^= *b as u32;
        hash = hash.wrapping_mul(16777619);
    }
    hash
}

/// Xray's legacy `SimpleAuthenticator` (FNV-1a checksum + XOR obfuscation).
fn simple_seal(plain: &[u8]) -> Vec<u8> {
    let mut dst = vec![0u8; 6];
    dst[4..6].copy_from_slice(&(plain.len() as u16).to_be_bytes());
    dst.extend_from_slice(plain);
    let hash = fnv1a32(&dst[4..]);
    dst[0..4].copy_from_slice(&hash.to_be_bytes());
    let dst_len = dst.len();
    let xtra = 4 - dst_len % 4;
    if xtra != 4 {
        dst.extend(std::iter::repeat(0u8).take(xtra));
    }
    for i in 4..dst.len() {
        dst[i] ^= dst[i - 4];
    }
    dst.truncate(dst_len);
    dst
}

fn simple_open(cipher: &[u8]) -> Option<Vec<u8>> {
    if cipher.len() < 6 {
        return None;
    }
    let mut dst = cipher.to_vec();
    let dst_len = dst.len();
    let xtra = 4 - dst_len % 4;
    if xtra != 4 {
        dst.extend(std::iter::repeat(0u8).take(xtra));
    }
    for i in (4..dst.len()).rev() {
        dst[i] ^= dst[i - 4];
    }
    dst.truncate(dst_len);
    let hash = fnv1a32(&dst[4..]);
    if read_u32(&dst[0..4]) != hash {
        return None;
    }
    let length = u16::from_be_bytes([dst[4], dst[5]]) as usize;
    if dst.len() - 6 != length {
        return None;
    }
    Some(dst[6..].to_vec())
}

/// How long a listener remembers that a peer uses Xray v26 plain framing.
const PEER_PLAIN_TTL: Duration = Duration::from_secs(120);
/// Upper bound of remembered plain-framing peers per listener.
const PEER_PLAIN_MAX: usize = 4096;

struct KcpObfs {
    header: Option<Mutex<HeaderState>>,
    mode: Mutex<ObfsMode>,
    auto: bool,
    aes: Option<Aes128Gcm>,
    /// Listener-side: peers observed sending Xray v26 plain framing, with the
    /// last time they did (bounded map + TTL). Never changes the shared `mode`.
    peer_plain: Mutex<HashMap<SocketAddr, Instant>>,
}

impl KcpObfs {
    fn from_settings(k: &KcpSettings) -> Result<Self> {
        let header = k.header.as_ref().and_then(HeaderState::new).map(Mutex::new);
        let aes = match &k.seed {
            Some(seed) if !seed.is_empty() => {
                let hashed = Sha256::digest(seed.as_bytes());
                let cipher = Aes128Gcm::new_from_slice(&hashed[..16])
                    .map_err(|e| anyhow!("invalid mKCP seed: {e}"))?;
                Some(cipher)
            }
            _ => None,
        };
        let (mode, auto) = if aes.is_some() {
            (ObfsMode::LegacyAesGcm, false)
        } else if header.is_some() {
            (ObfsMode::LegacySimple, false)
        } else {
            // No seed and no header: start with the v1.8.20 framing and fall
            // back to plain segments (Xray v26) when the peer never answers.
            (ObfsMode::LegacySimple, true)
        };
        Ok(Self {
            header,
            mode: Mutex::new(mode),
            auto,
            aes,
            peer_plain: Mutex::new(HashMap::new()),
        })
    }

    fn header_size(&self) -> usize {
        self.header
            .as_ref()
            .map(|h| h.lock().unwrap().size())
            .unwrap_or(0)
    }

    fn encode(&self, payload: &[u8]) -> Vec<u8> {
        let mode = *self.mode.lock().unwrap();
        let header_len = self.header_size();
        let mut out = vec![0u8; header_len];
        if let Some(h) = &self.header {
            h.lock().unwrap().serialize(&mut out);
        }
        match mode {
            ObfsMode::Plain => {
                out.clear();
                out.extend_from_slice(payload);
            }
            ObfsMode::LegacySimple => out.extend_from_slice(&simple_seal(payload)),
            ObfsMode::LegacyAesGcm => {
                if let Some(aes) = &self.aes {
                    let mut nonce = [0u8; 12];
                    rand::thread_rng().fill_bytes(&mut nonce);
                    let nonce_obj = aes_gcm::Nonce::from_slice(&nonce);
                    if let Ok(sealed) = aes.encrypt(nonce_obj, payload) {
                        out.extend_from_slice(&nonce);
                        out.extend_from_slice(&sealed);
                    }
                }
            }
        }
        out
    }

    fn decode(&self, packet: &[u8]) -> Option<Vec<u8>> {
        let mode = *self.mode.lock().unwrap();
        let header_len = if mode == ObfsMode::Plain {
            0
        } else {
            self.header_size()
        };
        if packet.len() <= header_len {
            return None;
        }
        let body = &packet[header_len..];
        match mode {
            ObfsMode::Plain => Some(body.to_vec()),
            ObfsMode::LegacyAesGcm => {
                if body.len() <= 12 {
                    return None;
                }
                let aes = self.aes.as_ref()?;
                let (nonce, cipher) = body.split_at(12);
                let nonce = aes_gcm::Nonce::from_slice(nonce);
                aes.decrypt(nonce, cipher).ok()
            }
            ObfsMode::LegacySimple => {
                if let Some(plain) = simple_open(body) {
                    return Some(plain);
                }
                if self.auto && header_len == 0 {
                    // Try Xray v26 plain framing.
                    let (segs, consumed) = parse_segments(packet);
                    if !segs.is_empty() && consumed == packet.len() {
                        *self.mode.lock().unwrap() = ObfsMode::Plain;
                        return Some(packet.to_vec());
                    }
                }
                None
            }
        }
    }

    /// Listener-side decode of a datagram received from `peer`. In auto mode a
    /// peer that sends valid Xray v26 plain segments is remembered as a plain
    /// peer (bounded map + TTL); the shared `mode` is never modified, so an
    /// unauthenticated datagram can only change how *its own* peer's datagrams
    /// are framed and can never flip the whole listener.
    fn decode_from(&self, peer: SocketAddr, packet: &[u8]) -> Option<Vec<u8>> {
        if !self.auto {
            return self.decode(packet);
        }
        let now = Instant::now();
        let header_len = self.header_size();
        // Check remembered plain peers before trying SimpleAuthenticator: a
        // plain KCP segment can rarely look like a legacy AuthID (~1/65536),
        // which would evict the peer and drop a valid packet.
        {
            let mut map = self.peer_plain.lock().unwrap();
            if let Some(seen) = map.get(&peer) {
                if now.duration_since(*seen) < PEER_PLAIN_TTL {
                    let (segs, consumed) = parse_segments(packet);
                    if !segs.is_empty() && consumed == packet.len() {
                        map.insert(peer, now);
                        return Some(packet.to_vec());
                    }
                    map.remove(&peer);
                    return None;
                }
                map.remove(&peer);
            }
        }
        if packet.len() > header_len {
            if let Some(plain) = simple_open(&packet[header_len..]) {
                // v1.8.20 SimpleAuthenticator framing from this peer.
                self.peer_plain.lock().unwrap().remove(&peer);
                return Some(plain);
            }
        }
        let mut map = self.peer_plain.lock().unwrap();
        let (segs, consumed) = parse_segments(packet);
        let is_plain = !segs.is_empty() && consumed == packet.len();
        if !is_plain {
            return None;
        }
        // First plain datagram from this peer: remember it (bounded + TTL).
        if map.len() >= PEER_PLAIN_MAX {
            map.retain(|_, seen| now.duration_since(*seen) < PEER_PLAIN_TTL);
            if map.len() >= PEER_PLAIN_MAX {
                if let Some(oldest) = map.iter().min_by_key(|(_, seen)| **seen).map(|(p, _)| *p) {
                    map.remove(&oldest);
                }
            }
        }
        map.insert(peer, now);
        Some(packet.to_vec())
    }

    /// Whether `peer` is currently remembered as a plain-framing peer.
    fn peer_is_plain(&self, peer: &SocketAddr) -> bool {
        let mut map = self.peer_plain.lock().unwrap();
        match map.get(peer) {
            Some(seen) if seen.elapsed() < PEER_PLAIN_TTL => true,
            Some(_) => {
                map.remove(peer);
                false
            }
            None => false,
        }
    }

    /// Per-session obfs handle for a listener peer. In auto mode the session
    /// gets a fixed framing (Plain for peers detected as v26, LegacySimple
    /// otherwise) so replies use the framing the peer expects, without any
    /// shared mutable mode.
    fn for_listener_peer(&self, peer: &SocketAddr) -> Arc<KcpObfs> {
        let mode = if self.peer_is_plain(peer) {
            ObfsMode::Plain
        } else {
            ObfsMode::LegacySimple
        };
        Arc::new(KcpObfs {
            header: None,
            mode: Mutex::new(mode),
            auto: false,
            aes: None,
            peer_plain: Mutex::new(HashMap::new()),
        })
    }
}

// ---------------------------------------------------------------------------
// KCP connection state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct Params {
    mtu: u32,
    tti: u32,
    congestion: bool,
    sending_in_flight: u32,
    sending_buffer: u32,
    receiving_in_flight: u32,
}

impl Params {
    fn from_settings(k: &KcpSettings) -> Self {
        let mtu = k.mtu.unwrap_or(1350).max(21);
        let tti = k.tti.unwrap_or(50).max(1);
        let uplink_capacity = k.uplink_capacity.unwrap_or(5);
        let downlink_capacity = k.downlink_capacity.unwrap_or(20);
        let sending_in_flight =
            (uplink_capacity.saturating_mul(1024 * 1024) / mtu / (1000 / tti)).max(8);
        let receiving_in_flight =
            (downlink_capacity.saturating_mul(1024 * 1024) / mtu / (1000 / tti)).max(8);
        // v1.8.20 `writeBufferSize` (MB, 0 => 512 KiB) and v26
        // `maxSendingWindow` (bytes) both default to 2 MiB.
        let write_buffer = match k.write_buffer_size {
            Some(mb) if mb > 0 => mb.saturating_mul(1024 * 1024),
            Some(_) => 512 * 1024,
            None => k.max_sending_window.unwrap_or(2 * 1024 * 1024),
        };
        let sending_buffer = write_buffer / mtu;
        Self {
            mtu,
            tti,
            congestion: k.congestion.unwrap_or(false),
            sending_in_flight,
            sending_buffer,
            receiving_in_flight,
        }
    }

    fn mss(&self) -> usize {
        (self.mtu.saturating_sub(DATA_OVERHEAD)).max(1) as usize
    }
}

#[derive(Debug, Clone)]
struct SendEntry {
    sn: u32,
    payload: Vec<u8>,
    timeout: u32,
    transmit: u32,
}

#[derive(Debug, Clone)]
struct AckEntry {
    number: u32,
    ts: u32,
    next_flush: u32,
}

#[derive(Debug)]
struct Inner {
    params: Params,
    conv: u16,
    start: Instant,
    state: u8,
    state_begin: u32,
    last_incoming: u32,
    last_ping: u32,
    // sending
    send_queue: std::collections::VecDeque<SendEntry>,
    next_number: u32,
    first_unacked: u32,
    remote_next_number: u32,
    control_window: u32,
    total_in_flight: u32,
    first_unacked_updated: bool,
    // receiving
    recv_window: BTreeMap<u32, Vec<u8>>,
    next_recv: u32,
    acklist: Vec<AckEntry>,
    ack_dirty: bool,
    // round trip
    srtt: u32,
    variation: u32,
    rto: u32,
    min_rtt: u32,
    updated_ts: u32,
}

impl Inner {
    fn new(params: Params, conv: u16) -> Self {
        Self {
            params,
            conv,
            start: Instant::now(),
            state: STATE_ACTIVE,
            state_begin: 0,
            last_incoming: 0,
            last_ping: 0,
            send_queue: std::collections::VecDeque::new(),
            next_number: 0,
            first_unacked: 0,
            remote_next_number: 32,
            control_window: params.sending_in_flight,
            total_in_flight: 0,
            first_unacked_updated: false,
            recv_window: BTreeMap::new(),
            next_recv: 0,
            acklist: Vec::new(),
            ack_dirty: false,
            srtt: 0,
            variation: 0,
            rto: 100,
            min_rtt: params.tti,
            updated_ts: 0,
        }
    }

    fn elapsed(&self) -> u32 {
        self.start.elapsed().as_millis() as u32
    }

    fn set_state(&mut self, state: u8) {
        self.state = state;
        self.state_begin = self.elapsed();
        match state {
            STATE_PEER_CLOSED | STATE_PEER_TERMINATING => self.close_write(),
            STATE_TERMINATING => {
                self.close_write();
                self.last_ping = self.elapsed().wrapping_sub(3000);
            }
            STATE_TERMINATED => {
                self.close_write();
            }
            _ => {}
        }
    }

    fn close_write(&mut self) {
        // SendingWorker.CloseWrite: Clear(0xFFFFFFFF)
        self.send_queue.clear();
        self.total_in_flight = 0;
        self.first_unacked = self.next_number;
    }

    fn read_closed(&self) -> bool {
        matches!(
            self.state,
            STATE_READY_TO_CLOSE | STATE_TERMINATING | STATE_TERMINATED
        )
    }

    fn terminated(&self) -> bool {
        self.state == STATE_TERMINATED
    }

    fn take_readable(&mut self) -> Option<Vec<u8>> {
        if self.read_closed() {
            return None;
        }
        if let Some(payload) = self.recv_window.remove(&self.next_recv) {
            self.next_recv = self.next_recv.wrapping_add(1);
            return Some(payload);
        }
        None
    }

    fn try_push(&mut self, payload: Vec<u8>) -> u8 {
        // 0 = pushed, 1 = full, 2 = closed
        if self.state != STATE_ACTIVE {
            return 2;
        }
        if self.send_queue.len() as u32 > self.params.sending_buffer {
            return 1;
        }
        self.send_queue.push_back(SendEntry {
            sn: self.next_number,
            payload,
            timeout: 0,
            transmit: 0,
        });
        self.next_number = self.next_number.wrapping_add(1);
        0
    }

    fn close(&mut self) {
        match self.state {
            STATE_READY_TO_CLOSE | STATE_TERMINATING | STATE_TERMINATED => {}
            STATE_ACTIVE => self.set_state(STATE_READY_TO_CLOSE),
            STATE_PEER_CLOSED => self.set_state(STATE_TERMINATING),
            STATE_PEER_TERMINATING => self.set_state(STATE_TERMINATED),
            _ => {}
        }
    }

    fn find_first_unacked(&mut self) {
        let first = self.first_unacked;
        self.first_unacked = match self.send_queue.front() {
            Some(entry) => entry.sn,
            None => self.next_number,
        };
        if first != self.first_unacked {
            self.first_unacked_updated = true;
        }
    }

    fn clear_below(&mut self, una: u32) {
        while let Some(entry) = self.send_queue.front() {
            if entry.sn >= una {
                break;
            }
            if self.total_in_flight > 0 {
                self.total_in_flight -= 1;
            }
            self.send_queue.pop_front();
        }
        self.find_first_unacked();
    }

    fn handle_option(&mut self, opt: u8) {
        if opt & OPT_CLOSE == OPT_CLOSE {
            match self.state {
                STATE_READY_TO_CLOSE => self.set_state(STATE_TERMINATING),
                STATE_ACTIVE => self.set_state(STATE_PEER_CLOSED),
                _ => {}
            }
        }
    }

    fn process_data(&mut self, sn: u32, ts: u32, una: u32, payload: Vec<u8>) {
        let idx = sn.wrapping_sub(self.next_recv);
        if idx >= self.params.receiving_in_flight {
            return;
        }
        // AckList.Clear(una)
        self.acklist.retain(|entry| entry.number >= una);
        // AckList.Add
        if !self.acklist.iter().any(|entry| entry.number == sn) {
            self.acklist.push(AckEntry {
                number: sn,
                ts,
                next_flush: 0,
            });
            self.ack_dirty = true;
        }
        self.recv_window.entry(sn).or_insert(payload);
    }

    fn update_rtt(&mut self, rtt: u32, current: u32) {
        if rtt > 0x7fff_ffff {
            return;
        }
        if self.srtt == 0 {
            self.srtt = rtt;
            self.variation = rtt / 2;
        } else {
            let delta = self.srtt.abs_diff(rtt);
            self.variation = (3 * self.variation + delta) / 4;
            self.srtt = (7 * self.srtt + rtt) / 8;
            if self.srtt < self.min_rtt {
                self.srtt = self.min_rtt;
            }
        }
        let mut rto = if self.min_rtt < 4 * self.variation {
            self.srtt + 4 * self.variation
        } else {
            self.srtt + self.variation
        };
        if rto > 10000 {
            rto = 10000;
        }
        self.rto = rto * 5 / 4;
        self.updated_ts = current;
    }

    fn update_peer_rto(&mut self, rto: u32, current: u32) {
        if current.wrapping_sub(self.updated_ts) < 3000 {
            return;
        }
        self.updated_ts = current;
        self.rto = rto;
    }

    fn process_ack_segment(&mut self, current: u32, wnd: u32, una: u32, ts: u32, numbers: &[u32]) {
        if self.remote_next_number < wnd {
            self.remote_next_number = wnd;
        }
        self.clear_below(una);
        let mut max_ack: u32 = 0;
        let mut max_ack_removed = false;
        for &number in numbers {
            // number < first_unacked || number >= next_number
            if number.wrapping_sub(self.first_unacked) > 0x7fff_ffff
                || number.wrapping_sub(self.next_number) < 0x7fff_ffff
            {
                continue;
            }
            let mut removed = false;
            if let Some(pos) = self.send_queue.iter().position(|e| e.sn == number) {
                if self.total_in_flight > 0 {
                    self.total_in_flight -= 1;
                }
                self.send_queue.remove(pos);
                removed = true;
                self.find_first_unacked();
            }
            if max_ack < number {
                max_ack = number;
                max_ack_removed = removed;
            }
        }
        if max_ack_removed {
            let rto = self.rto;
            for entry in self.send_queue.iter_mut() {
                if max_ack == entry.sn || max_ack.wrapping_sub(entry.sn) > 0x7fff_ffff {
                    break;
                }
                if entry.transmit > 0 && entry.timeout > rto / 3 {
                    entry.timeout -= rto / 3;
                }
            }
            if current.wrapping_sub(ts) < 10000 {
                self.update_rtt(current.wrapping_sub(ts), current);
            }
        }
    }

    fn process_cmd_segment(
        &mut self,
        cmd: u8,
        opt: u8,
        receiving_next: u32,
        sending_next: u32,
        peer_rto: u32,
        current: u32,
    ) {
        self.handle_option(opt);
        if cmd == CMD_TERMINATE {
            match self.state {
                STATE_ACTIVE | STATE_PEER_CLOSED => self.set_state(STATE_PEER_TERMINATING),
                STATE_READY_TO_CLOSE => self.set_state(STATE_TERMINATING),
                STATE_TERMINATING => self.set_state(STATE_TERMINATED),
                _ => {}
            }
        }
        // sendingWorker.ProcessReceivingNext
        self.clear_below(receiving_next);
        // receivingWorker.ProcessSendingNext
        self.acklist.retain(|entry| entry.number >= sending_next);
        self.update_peer_rto(peer_rto, current);
    }

    fn input(&mut self, segments: &[Segment]) {
        let current = self.elapsed();
        self.last_incoming = current;
        for seg in segments {
            if seg.conv() != self.conv {
                break;
            }
            match seg {
                Segment::Data {
                    opt,
                    ts,
                    sn,
                    una,
                    payload,
                    ..
                } => {
                    self.handle_option(*opt);
                    self.process_data(*sn, *ts, *una, payload.clone());
                }
                Segment::Ack {
                    opt,
                    wnd,
                    una,
                    ts,
                    numbers,
                    ..
                } => {
                    self.handle_option(*opt);
                    self.process_ack_segment(current, *wnd, *una, *ts, numbers);
                }
                Segment::Cmd {
                    cmd,
                    opt,
                    sending_next,
                    receiving_next,
                    peer_rto,
                    ..
                } => {
                    self.process_cmd_segment(
                        *cmd,
                        *opt,
                        *receiving_next,
                        *sending_next,
                        *peer_rto,
                        current,
                    );
                }
            }
        }
    }

    fn flush_acks(&mut self, current: u32, rto: u32, out: &mut Vec<Vec<u8>>) {
        if self.acklist.is_empty() {
            return;
        }
        let opt = if self.state == STATE_READY_TO_CLOSE {
            OPT_CLOSE
        } else {
            0
        };
        let conv = self.conv;
        let wnd = self.next_recv.wrapping_add(self.params.receiving_in_flight);
        let una = self.next_recv;
        let mut seg_numbers: Vec<u32> = Vec::new();
        let mut seg_ts: u32 = 0;
        let mut candidates: Vec<u32> = Vec::new();
        let mut dirty = self.ack_dirty;
        for entry in self.acklist.iter_mut() {
            if entry.next_flush > current {
                if candidates.len() < 128 {
                    candidates.push(entry.number);
                }
                continue;
            }
            if entry.ts.wrapping_sub(seg_ts) < 0x7fff_ffff {
                seg_ts = entry.ts;
            }
            seg_numbers.push(entry.number);
            let timeout = (rto / 2).max(20);
            entry.next_flush = current.wrapping_add(timeout);
            if seg_numbers.len() == 128 {
                let numbers = std::mem::take(&mut seg_numbers);
                out.push(build_ack(conv, opt, wnd, una, seg_ts, numbers));
                dirty = false;
            }
        }
        if dirty || !seg_numbers.is_empty() {
            for number in candidates {
                if seg_numbers.len() >= 128 {
                    break;
                }
                seg_numbers.push(number);
            }
            out.push(build_ack(conv, opt, wnd, una, seg_ts, seg_numbers));
        }
        self.ack_dirty = false;
    }

    fn flush_sending(&mut self, current: u32, out: &mut Vec<Vec<u8>>) {
        if self.send_queue.is_empty() {
            return;
        }
        let mut cwnd = self.params.sending_in_flight;
        let remote = self.remote_next_number.wrapping_sub(self.first_unacked);
        if cwnd > remote {
            cwnd = remote;
        }
        if self.params.congestion && cwnd > self.control_window {
            cwnd = self.control_window;
        }
        let cwnd = cwnd.saturating_mul(20);
        let rto = self.rto;
        let mut lost = 0u32;
        let mut in_flight = 0u32;
        for entry in self.send_queue.iter_mut() {
            if current.wrapping_sub(entry.timeout) >= 0x7fff_ffff {
                continue;
            }
            if entry.transmit == 0 {
                self.total_in_flight += 1;
            } else {
                lost += 1;
            }
            entry.timeout = current.wrapping_add(rto);
            entry.transmit += 1;
            let opt = if self.state == STATE_READY_TO_CLOSE {
                OPT_CLOSE
            } else {
                0
            };
            out.push(
                Segment::Data {
                    conv: self.conv,
                    opt,
                    ts: current,
                    sn: entry.sn,
                    una: self.first_unacked,
                    payload: entry.payload.clone(),
                }
                .encode(),
            );
            in_flight += 1;
            if in_flight >= cwnd {
                break;
            }
        }
        if self.params.congestion && rto != 0 && in_flight > 0 && self.total_in_flight != 0 {
            let rate = lost * 100 / self.total_in_flight;
            if rate >= 15 {
                self.control_window = 3 * self.control_window / 4;
            } else if rate <= 5 {
                self.control_window += self.control_window / 4;
            }
            if self.control_window < 16 {
                self.control_window = 16;
            }
            let max = 2 * self.params.sending_in_flight;
            if self.control_window > max {
                self.control_window = max;
            }
        }
        if self.first_unacked_updated {
            self.first_unacked_updated = false;
            out.push(self.ping_segment(CMD_PING));
            self.last_ping = current;
        }
    }

    fn ping_segment(&self, cmd: u8) -> Vec<u8> {
        let opt = if self.state == STATE_READY_TO_CLOSE {
            OPT_CLOSE
        } else {
            0
        };
        Segment::Cmd {
            conv: self.conv,
            cmd,
            opt,
            sending_next: self.first_unacked,
            receiving_next: self.next_recv,
            peer_rto: self.rto,
        }
        .encode()
    }

    fn flush(&mut self, out: &mut Vec<Vec<u8>>) {
        let current = self.elapsed();
        if self.state == STATE_TERMINATED {
            return;
        }
        if self.state == STATE_ACTIVE && current.wrapping_sub(self.last_incoming) >= 30000 {
            self.close();
        }
        if self.state == STATE_READY_TO_CLOSE && self.send_queue.is_empty() {
            self.set_state(STATE_TERMINATING);
        }
        if self.state == STATE_TERMINATING {
            out.push(self.ping_segment(CMD_TERMINATE));
            if current.wrapping_sub(self.state_begin) > 8000 {
                self.set_state(STATE_TERMINATED);
            }
            return;
        }
        if self.state == STATE_PEER_TERMINATING && current.wrapping_sub(self.state_begin) > 4000 {
            self.set_state(STATE_TERMINATING);
        }
        if self.state == STATE_READY_TO_CLOSE && current.wrapping_sub(self.state_begin) > 15000 {
            self.set_state(STATE_TERMINATING);
        }
        let rto = self.rto;
        self.flush_acks(current, rto, out);
        self.flush_sending(current, out);
        if current.wrapping_sub(self.last_ping) >= 3000 {
            out.push(self.ping_segment(CMD_PING));
            self.last_ping = current;
        }
    }
}

// ---------------------------------------------------------------------------
// Connection wrapper
// ---------------------------------------------------------------------------

type OutputFn = Box<dyn Fn(&[u8]) + Send + Sync>;
type TerminateFn = Box<dyn FnOnce() + Send>;

struct KcpShared {
    inner: Mutex<Inner>,
    obfs: Arc<KcpObfs>,
    output: OutputFn,
    notify_in: Notify,
    notify_out: Notify,
    closed: Notify,
    received_any: AtomicBool,
    on_terminate: Mutex<Option<TerminateFn>>,
}

impl KcpShared {
    fn write_packets(&self, packets: &[Vec<u8>]) {
        for packet in packets {
            let encoded = self.obfs.encode(packet);
            tracing::trace!("mKCP send packet: {} bytes", encoded.len());
            (self.output)(&encoded);
        }
    }

    fn flush(&self) {
        let mut out = Vec::new();
        {
            let mut inner = self.inner.lock().unwrap();
            inner.flush(&mut out);
        }
        if !out.is_empty() {
            self.write_packets(&out);
        }
        let terminated = self.inner.lock().unwrap().terminated();
        if terminated {
            self.closed.notify_waiters();
            let cb = self.on_terminate.lock().unwrap().take();
            if let Some(cb) = cb {
                cb();
            }
        }
    }

    fn input(&self, segments: &[Segment]) {
        {
            let mut inner = self.inner.lock().unwrap();
            inner.input(segments);
        }
        self.notify_in.notify_one();
        self.notify_out.notify_one();
        self.flush();
    }

    fn feed(&self, packet: &[u8]) -> bool {
        let Some(plain) = self.obfs.decode(packet) else {
            return false;
        };
        let (segments, _) = parse_segments(&plain);
        if segments.is_empty() {
            return false;
        }
        tracing::trace!("mKCP recv packet: {} segments", segments.len());
        self.received_any.store(true, Ordering::Relaxed);
        self.input(&segments);
        true
    }

    fn try_push(&self, payload: Vec<u8>) -> u8 {
        let mut inner = self.inner.lock().unwrap();
        inner.try_push(payload)
    }

    fn close(&self) {
        {
            let mut inner = self.inner.lock().unwrap();
            inner.close();
        }
        self.notify_out.notify_one();
        self.flush();
    }
}

async fn run_rx_task(
    shared: Arc<KcpShared>,
    mut write_half: tokio::io::WriteHalf<tokio::io::DuplexStream>,
) -> Result<()> {
    loop {
        let data = {
            let mut inner = shared.inner.lock().unwrap();
            inner.take_readable()
        };
        match data {
            Some(payload) => {
                write_half.write_all(&payload).await?;
                write_half.flush().await?;
            }
            None => {
                let closed = shared.inner.lock().unwrap().read_closed();
                if closed {
                    break;
                }
                tokio::select! {
                    _ = shared.notify_in.notified() => {}
                    _ = shared.closed.notified() => {}
                }
            }
        }
    }
    Ok(())
}

async fn run_tx_task(
    shared: Arc<KcpShared>,
    mut read_half: tokio::io::ReadHalf<tokio::io::DuplexStream>,
) {
    let mss = shared.inner.lock().unwrap().params.mss();
    let mut buf = vec![0u8; mss];
    loop {
        let n = match read_half.read(&mut buf).await {
            Ok(0) => {
                shared.close();
                return;
            }
            Ok(n) => n,
            Err(_) => {
                shared.close();
                return;
            }
        };
        let mut offset = 0usize;
        while offset < n {
            let end = std::cmp::min(offset + mss, n);
            let chunk = buf[offset..end].to_vec();
            loop {
                let state = shared.try_push(chunk.clone());
                match state {
                    0 => break,
                    1 => {
                        // Window full: wait for an ACK to free space.
                        shared.notify_out.notified().await;
                        if shared.inner.lock().unwrap().state != STATE_ACTIVE {
                            return;
                        }
                    }
                    _ => return,
                }
            }
            offset = end;
            shared.flush();
        }
    }
}

async fn run_ticker_task(shared: Arc<KcpShared>) {
    let tti = shared.inner.lock().unwrap().params.tti.max(10) as u64;
    let mut ticker = tokio::time::interval(Duration::from_millis(tti));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut auto_checked = false;
    loop {
        ticker.tick().await;
        shared.flush();
        if shared.obfs.auto && !auto_checked {
            auto_checked = true;
            if !shared.received_any.load(Ordering::Relaxed) {
                // Give the legacy framing a moment to produce a reply, then
                // switch to the plain framing used by Xray v26.
                tokio::time::sleep(Duration::from_millis(1200)).await;
                if !shared.received_any.load(Ordering::Relaxed) {
                    let mut mode = shared.obfs.mode.lock().unwrap();
                    if *mode == ObfsMode::LegacySimple {
                        *mode = ObfsMode::Plain;
                    }
                }
                shared.flush();
            }
        }
        if shared.inner.lock().unwrap().terminated() {
            return;
        }
    }
}

/// Creates the KCP connection state, its background tasks, and returns the
/// byte-stream handle together with the shared state.
fn start_connection(
    params: Params,
    conv: u16,
    obfs: Arc<KcpObfs>,
    output: OutputFn,
    on_terminate: Option<TerminateFn>,
) -> (BoxStream, Arc<KcpShared>) {
    let shared = Arc::new(KcpShared {
        inner: Mutex::new(Inner::new(params, conv)),
        obfs,
        output,
        notify_in: Notify::new(),
        notify_out: Notify::new(),
        closed: Notify::new(),
        received_any: AtomicBool::new(false),
        on_terminate: Mutex::new(on_terminate),
    });
    let (client_io, pump_io) = tokio::io::duplex(256 * 1024);
    let (read_half, write_half) = tokio::io::split(pump_io);
    {
        let shared = shared.clone();
        tokio::spawn(async move {
            let _ = run_rx_task(shared, write_half).await;
        });
    }
    {
        let shared = shared.clone();
        tokio::spawn(async move {
            run_tx_task(shared, read_half).await;
        });
    }
    {
        let shared = shared.clone();
        tokio::spawn(async move {
            run_ticker_task(shared).await;
        });
    }
    (Box::new(client_io), shared)
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

pub async fn connect(server: &Target, settings: &StreamSettings) -> Result<BoxStream> {
    let k = settings.kcp_settings.clone().unwrap_or_default();
    let params = Params::from_settings(&k);
    let obfs = Arc::new(KcpObfs::from_settings(&k)?);
    let addr = server.resolve().await?;
    let bind: SocketAddr = if addr.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let socket = Arc::new(
        UdpSocket::bind(bind)
            .await
            .with_context(|| format!("bind UDP for mKCP to {server}"))?,
    );
    socket
        .connect(addr)
        .await
        .with_context(|| format!("UDP connect to {server} failed"))?;
    let conv: u16 = rand::thread_rng().gen();
    let output_socket = socket.clone();
    // `write_packets` already applies the obfuscation layer.
    let output: OutputFn = Box::new(move |bytes: &[u8]| {
        let _ = output_socket.try_send(bytes);
    });
    let (stream, shared) = start_connection(params, conv, obfs.clone(), output, None);
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            tokio::select! {
                _ = shared.closed.notified() => break,
                received = socket.recv(&mut buf) => {
                    match received {
                        Ok(n) => { shared.feed(&buf[..n]); }
                        Err(e) => {
                            tracing::debug!("mKCP client receive failed: {e}");
                            break;
                        }
                    }
                }
            }
        }
    });
    Ok(stream)
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

type SessionMap = Arc<Mutex<HashMap<(SocketAddr, u16), Arc<KcpShared>>>>;

/// Listens on `socket` and serves mKCP connections.
pub fn listen(
    socket: Arc<UdpSocket>,
    settings: &StreamSettings,
    mut shutdown: watch::Receiver<bool>,
    on_conn: ConnHandler,
) -> Result<JoinHandle<()>> {
    let k = settings.kcp_settings.clone().unwrap_or_default();
    let params = Params::from_settings(&k);
    let obfs = Arc::new(KcpObfs::from_settings(&k)?);
    let sessions: SessionMap = Arc::new(Mutex::new(HashMap::new()));
    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() { break; }
                }
                received = socket.recv_from(&mut buf) => {
                    let (n, peer) = match received {
                        Ok(v) => v,
                        Err(e) => {
                            tracing::warn!("mKCP listener receive failed: {e}");
                            continue;
                        }
                    };
                    let Some(plain) = obfs.decode_from(peer, &buf[..n]) else {
                        continue;
                    };
                    let (segments, _) = parse_segments(&plain);
                    if segments.is_empty() {
                        continue;
                    }
                    let conv = segments[0].conv();
                    let cmd = segments[0].cmd();
                    let key = (peer, conv);
                    let existing = sessions.lock().unwrap().get(&key).cloned();
                    let shared = match existing {
                        Some(shared) => shared,
                        None => {
                            if cmd == CMD_TERMINATE {
                                continue;
                            }
                            let out_socket = socket.clone();
                            // `write_packets` already applies the obfuscation layer.
                            let output: OutputFn = Box::new(move |bytes: &[u8]| {
                                let _ = out_socket.try_send_to(bytes, peer);
                            });
                            let sessions_cb = sessions.clone();
                            let on_terminate: TerminateFn = Box::new(move || {
                                sessions_cb.lock().unwrap().remove(&key);
                            });
                            // Per-peer framing: in auto mode this session gets a
                            // fixed Plain/LegacySimple mode chosen from this
                            // peer's own state, never from a shared flag.
                            let session_obfs = if obfs.auto {
                                obfs.for_listener_peer(&peer)
                            } else {
                                obfs.clone()
                            };
                            let (stream, shared) =
                                start_connection(params, conv, session_obfs, output, Some(on_terminate));
                            sessions.lock().unwrap().insert(key, shared.clone());
                            on_conn(stream);
                            shared
                        }
                    };
                    shared.received_any.store(true, Ordering::Relaxed);
                    shared.input(&segments);
                }
            }
        }
    });
    Ok(task)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simple_authenticator_roundtrip() {
        let sealed = simple_seal(b"hello kcp");
        assert_eq!(simple_open(&sealed).unwrap(), b"hello kcp");
        let mut tampered = sealed.clone();
        tampered[2] ^= 0xff;
        assert!(simple_open(&tampered).is_none());
        // Sealed length is the payload length + 6, padded to a multiple of 4
        // only when needed (the padding is removed again).
        assert_eq!(sealed.len(), 6 + 9);
    }

    #[test]
    fn simple_authenticator_matches_go_vectors() {
        // Vectors produced by Xray's SimpleAuthenticator.Seal (Go).
        assert_eq!(hex::encode(simple_seal(b"hello")), "8b221bce8b2773abe74b1c");
        assert_eq!(
            hex::encode(simple_seal(b"hello kcp")),
            "9ea38bfc9eaae399f2c68cb999a5fc"
        );
        assert_eq!(
            hex::encode(simple_seal(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11])),
            "2223bb642228ba66212cbf602624b66a2d"
        );
    }

    #[test]
    fn segment_roundtrip() {
        let data = Segment::Data {
            conv: 7,
            opt: 1,
            ts: 1234,
            sn: 99,
            una: 5,
            payload: b"payload".to_vec(),
        };
        let (segs, consumed) = parse_segments(&data.encode());
        assert_eq!(consumed, 18 + 7);
        assert_eq!(segs.len(), 1);
        match &segs[0] {
            Segment::Data {
                conv,
                opt,
                ts,
                sn,
                una,
                payload,
            } => {
                assert_eq!(*conv, 7);
                assert_eq!(*opt, 1);
                assert_eq!(*ts, 1234);
                assert_eq!(*sn, 99);
                assert_eq!(*una, 5);
                assert_eq!(payload, b"payload");
            }
            _ => panic!("wrong segment type"),
        }
        let ack = Segment::Ack {
            conv: 7,
            opt: 0,
            wnd: 100,
            una: 3,
            ts: 55,
            numbers: vec![1, 2, 3],
        };
        let (segs, consumed) = parse_segments(&ack.encode());
        assert_eq!(consumed, 17 + 12);
        assert_eq!(segs.len(), 1);
        let cmd = Segment::Cmd {
            conv: 7,
            cmd: CMD_PING,
            opt: 0,
            sending_next: 1,
            receiving_next: 2,
            peer_rto: 100,
        };
        let (segs, consumed) = parse_segments(&cmd.encode());
        assert_eq!(consumed, 16);
        match &segs[0] {
            Segment::Cmd { cmd, .. } => assert_eq!(*cmd, CMD_PING),
            _ => panic!("wrong segment type"),
        }
    }

    #[test]
    fn segments_concatenated_in_one_packet() {
        let mut buf = Segment::Cmd {
            conv: 1,
            cmd: CMD_PING,
            opt: 0,
            sending_next: 0,
            receiving_next: 0,
            peer_rto: 100,
        }
        .encode();
        buf.extend_from_slice(
            &Segment::Ack {
                conv: 1,
                opt: 0,
                wnd: 10,
                una: 0,
                ts: 0,
                numbers: vec![0],
            }
            .encode(),
        );
        let (segs, consumed) = parse_segments(&buf);
        assert_eq!(segs.len(), 2);
        assert_eq!(consumed, buf.len());
    }

    #[test]
    fn obfs_modes_roundtrip() {
        let k = KcpSettings {
            header: Some(HeaderConfig {
                kind: "wechat-video".into(),
                ..Default::default()
            }),
            seed: None,
            ..Default::default()
        };
        let obfs = KcpObfs::from_settings(&k).unwrap();
        let encoded = obfs.encode(b"segments");
        assert_eq!(encoded.len(), 13 + 6 + 8);
        assert_eq!(obfs.decode(&encoded).unwrap(), b"segments");
        assert!(obfs.decode(b"garbage").is_none());

        let k = KcpSettings {
            seed: Some("seed-value".into()),
            ..Default::default()
        };
        let obfs = KcpObfs::from_settings(&k).unwrap();
        let encoded = obfs.encode(b"secret data");
        assert_eq!(encoded.len(), 12 + 11 + 16);
        assert_eq!(obfs.decode(&encoded).unwrap(), b"secret data");
    }

    #[test]
    fn plain_fallback_detects_v26_framing() {
        let k = KcpSettings::default();
        let obfs = KcpObfs::from_settings(&k).unwrap();
        let plain = Segment::Cmd {
            conv: 1,
            cmd: CMD_PING,
            opt: 0,
            sending_next: 0,
            receiving_next: 0,
            peer_rto: 100,
        }
        .encode();
        let decoded = obfs.decode(&plain).expect("plain framing detected");
        assert_eq!(decoded, plain);
        assert_eq!(*obfs.mode.lock().unwrap(), ObfsMode::Plain);
        let encoded = obfs.encode(b"x");
        assert_eq!(encoded, b"x");
    }

    #[test]
    fn window_operations() {
        let params = Params::from_settings(&KcpSettings::default());
        let mut inner = Inner::new(params, 1);
        assert_eq!(inner.try_push(b"one".to_vec()), 0);
        assert_eq!(inner.try_push(b"two".to_vec()), 0);
        assert_eq!(inner.next_number, 2);
        inner.clear_below(1);
        assert_eq!(inner.first_unacked, 1);
        assert_eq!(inner.send_queue.len(), 1);
        inner.process_ack_segment(1000, 64, 0, 900, &[1]);
        assert!(inner.send_queue.is_empty());
        assert_eq!(inner.first_unacked, 2);
        assert_eq!(inner.remote_next_number, 64);
    }

    #[test]
    fn listener_obfs_mode_is_per_peer() {
        // Default settings: no seed, no header -> auto mode on the listener.
        let obfs = KcpObfs::from_settings(&KcpSettings::default()).unwrap();
        assert!(obfs.auto);
        let peer_a: SocketAddr = "127.0.0.1:1111".parse().unwrap();
        let peer_b: SocketAddr = "127.0.0.1:2222".parse().unwrap();

        // Peer A sends a plain (Xray v26) CMD_PING segment.
        let ping = Segment::Cmd {
            conv: 7,
            cmd: CMD_PING,
            opt: 0,
            sending_next: 0,
            receiving_next: 0,
            peer_rto: 100,
        }
        .encode();
        let decoded_a = obfs
            .decode_from(peer_a, &ping)
            .expect("peer A plain datagram");
        assert_eq!(decoded_a, ping);
        assert!(obfs.peer_is_plain(&peer_a));

        // Peer B still speaks the v1.8.20 SimpleAuthenticator framing and is
        // unaffected by A's plain datagram.
        let legacy_ping = simple_seal(&ping);
        let decoded_b = obfs
            .decode_from(peer_b, &legacy_ping)
            .expect("peer B legacy datagram");
        assert_eq!(decoded_b, ping);
        assert!(!obfs.peer_is_plain(&peer_b));

        // A's later plain datagrams keep decoding; the shared mode never flipped.
        let data = Segment::Data {
            conv: 7,
            opt: 0,
            ts: 1,
            sn: 0,
            una: 0,
            payload: b"hello".to_vec(),
        }
        .encode();
        assert_eq!(obfs.decode_from(peer_a, &data).unwrap(), data);
        assert_eq!(*obfs.mode.lock().unwrap(), ObfsMode::LegacySimple);

        // Garbage from an unknown peer is dropped and not remembered.
        assert!(obfs.decode_from(peer_b, b"garbage").is_none());
        assert!(!obfs.peer_is_plain(&peer_b));

        // Per-session handles use the framing of their own peer, so replies to
        // the plain peer are plain and replies to the legacy peer are sealed.
        let plain_session = obfs.for_listener_peer(&peer_a);
        assert_eq!(*plain_session.mode.lock().unwrap(), ObfsMode::Plain);
        assert_eq!(plain_session.encode(&data), data);
        let legacy_session = obfs.for_listener_peer(&peer_b);
        assert_eq!(*legacy_session.mode.lock().unwrap(), ObfsMode::LegacySimple);
        assert_eq!(legacy_session.encode(&data), simple_seal(&data));
    }
}
