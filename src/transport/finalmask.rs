//! `streamSettings.finalmask` — transport-level connection masks.
//!
//! Supported subset (TCP direction only):
//!
//!   * `fragment` — split the first writes (optionally inside the TLS ClientHello)
//!     with configurable lengths/delays.
//!   * `header-custom` — write (client) / read and verify (server) a sequence of
//!     fixed, random, captured or replayed byte items before the payload.
//!
//! Any other mask type, any UDP mask, and unsupported item features are
//! rejected at `x-rust check` time by [`validate`].

use crate::config::{FinalmaskItem, FinalmaskSettings, RangeConfig};
use crate::stream::BoxStream;
use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use rand::Rng;
use serde_json::Value;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const HEADER_CUSTOM_TCP: &str = "header-custom";
const FRAGMENT: &str = "fragment";

fn item_settings(item: &FinalmaskItem) -> Result<&Value> {
    if item.settings.is_null() {
        bail!("finalmask \"{}\" requires \"settings\"", item.kind);
    }
    Ok(&item.settings)
}

fn range_from(v: &Value, key: &str, scope: &str) -> Result<RangeConfig> {
    let Some(obj) = v.get(key) else {
        return Ok(RangeConfig::default());
    };
    if obj.is_null() {
        return Ok(RangeConfig::default());
    }
    serde_json::from_value(obj.clone())
        .with_context(|| format!("{scope}.{key} must be {{\"from\": N, \"to\": M}}"))
}

fn range_list(v: &Value, key: &str, scope: &str) -> Result<Vec<RangeConfig>> {
    let Some(arr) = v.get(key) else {
        return Ok(Vec::new());
    };
    if arr.is_null() {
        return Ok(Vec::new());
    }
    let arr = arr
        .as_array()
        .with_context(|| format!("{scope}.{key} must be an array of ranges"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(
            serde_json::from_value::<RangeConfig>(item.clone()).with_context(|| {
                format!("{scope}.{key} entries must be {{\"from\": N, \"to\": M}}")
            })?,
        );
    }
    Ok(out)
}

fn reject_unknown_keys(v: &Value, allowed: &[&str], scope: &str) -> Result<()> {
    let Some(map) = v.as_object() else {
        bail!("{scope} must be a JSON object");
    };
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            bail!("{scope}: unsupported field \"{key}\"");
        }
    }
    Ok(())
}

fn parse_byte_slice(packet: &Value, kind: &str, scope: &str) -> Result<Vec<u8>> {
    match kind.to_ascii_lowercase().as_str() {
        "" | "array" => {
            if packet.is_null() {
                return Ok(Vec::new());
            }
            let arr = packet
                .as_array()
                .with_context(|| format!("{scope}.packet: type \"array\" requires a byte array"))?;
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let n = item
                    .as_u64()
                    .with_context(|| format!("{scope}.packet: array entries must be 0..255"))?;
                if n > 255 {
                    bail!("{scope}.packet: array entries must be 0..255");
                }
                out.push(n as u8);
            }
            Ok(out)
        }
        "str" => {
            let s = packet
                .as_str()
                .with_context(|| format!("{scope}.packet: type \"str\" requires a string"))?;
            Ok(s.as_bytes().to_vec())
        }
        "hex" => {
            let s = packet
                .as_str()
                .with_context(|| format!("{scope}.packet: type \"hex\" requires a hex string"))?;
            hex::decode(s).with_context(|| format!("{scope}.packet: invalid hex"))
        }
        "base64" => {
            let s = packet.as_str().with_context(|| {
                format!("{scope}.packet: type \"base64\" requires a base64 string")
            })?;
            B64.decode(s)
                .with_context(|| format!("{scope}.packet: invalid base64"))
        }
        other => bail!("{scope}.packet: unsupported encoding type \"{other}\""),
    }
}

/// One evaluated item of a header-custom sequence.
#[derive(Debug, Clone)]
enum SeqItem {
    Fixed(Vec<u8>),
    Random { count: usize, from: u8, to: u8 },
    Capture { bytes: Vec<u8>, name: String },
    Reuse { name: String },
}

#[derive(Debug, Clone)]
struct SeqEntry {
    delay: (u64, u64),
    item: SeqItem,
}

fn parse_seq(items: &[Value], scope: &str) -> Result<Vec<SeqEntry>> {
    let mut out = Vec::with_capacity(items.len());
    for (idx, raw) in items.iter().enumerate() {
        let scope = format!("{scope}[{idx}]");
        reject_unknown_keys(
            raw,
            &[
                "type",
                "packet",
                "delay",
                "rand",
                "randRange",
                "capture",
                "reuse",
            ],
            &scope,
        )?;
        if raw.get("transform").is_some() {
            bail!("{scope}.transform is not supported by this build");
        }
        let delay = range_from(raw, "delay", &scope)?;
        if delay.from < 0 || delay.to < delay.from {
            bail!("{scope}.delay must satisfy 0 <= from <= to");
        }
        let kind = raw.get("type").and_then(Value::as_str).unwrap_or("");
        let packet = raw.get("packet").cloned().unwrap_or(Value::Null);
        let rand = raw.get("rand").and_then(Value::as_i64).unwrap_or(0);
        let rand_range = range_from(raw, "randRange", &scope)?;
        let capture = raw
            .get("capture")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let reuse = raw
            .get("reuse")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if rand > 0 {
            if !packet.is_null() {
                bail!("{scope}: \"rand\" and \"packet\" cannot be combined");
            }
            let (from, to) = if raw.get("randRange").is_some() {
                if rand_range.from < 0 || rand_range.to > 255 || rand_range.to < rand_range.from {
                    bail!("{scope}.randRange must satisfy 0 <= from <= to <= 255");
                }
                (rand_range.from as u8, rand_range.to as u8)
            } else {
                (0u8, 255u8)
            };
            out.push(SeqEntry {
                delay: (delay.from as u64, delay.to as u64),
                item: SeqItem::Random {
                    count: rand as usize,
                    from,
                    to,
                },
            });
            continue;
        }
        if !reuse.is_empty() {
            out.push(SeqEntry {
                delay: (delay.from as u64, delay.to as u64),
                item: SeqItem::Reuse { name: reuse },
            });
            continue;
        }
        let bytes = parse_byte_slice(&packet, kind, &scope)?;
        if !capture.is_empty() {
            out.push(SeqEntry {
                delay: (delay.from as u64, delay.to as u64),
                item: SeqItem::Capture {
                    bytes,
                    name: capture,
                },
            });
        } else {
            out.push(SeqEntry {
                delay: (delay.from as u64, delay.to as u64),
                item: SeqItem::Fixed(bytes),
            });
        }
    }
    Ok(out)
}

struct HeaderCustom {
    clients: Vec<Vec<SeqEntry>>,
    servers: Vec<Vec<SeqEntry>>,
    errors: Vec<Vec<SeqEntry>>,
}

fn parse_header_custom(item: &FinalmaskItem) -> Result<HeaderCustom> {
    let settings = item_settings(item)?;
    reject_unknown_keys(
        settings,
        &["clients", "servers", "errors"],
        "finalmask header-custom",
    )?;
    let seqs = |key: &str| -> Result<Vec<Vec<SeqEntry>>> {
        let Some(arr) = settings.get(key) else {
            return Ok(Vec::new());
        };
        if arr.is_null() {
            return Ok(Vec::new());
        }
        let arr = arr
            .as_array()
            .with_context(|| format!("finalmask header-custom.{key} must be an array"))?;
        let mut out = Vec::with_capacity(arr.len());
        for (i, seq) in arr.iter().enumerate() {
            let seq = seq
                .as_array()
                .with_context(|| format!("finalmask header-custom.{key}[{i}] must be an array"))?;
            out.push(parse_seq(
                seq,
                &format!("finalmask header-custom.{key}[{i}]"),
            )?);
        }
        Ok(out)
    };
    Ok(HeaderCustom {
        clients: seqs("clients")?,
        servers: seqs("servers")?,
        errors: seqs("errors")?,
    })
}

fn parse_fragment(item: &FinalmaskItem) -> Result<FragmentPlan> {
    let settings = item_settings(item)?;
    reject_unknown_keys(
        settings,
        &[
            "packets", "length", "delay", "lengths", "delays", "maxSplit",
        ],
        "finalmask fragment",
    )?;
    let packets = settings
        .get("packets")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let (packets_from, packets_to) =
        match packets.as_str() {
            "tlshello" => (0u64, 1u64),
            "" => (0u64, 0u64),
            other => {
                let (from, to) = other.split_once([':', '-']).with_context(|| {
                    format!("finalmask fragment.packets \"{other}\" must be \"a-b\"")
                })?;
                let from: u64 = from.trim().parse().with_context(|| {
                    format!("finalmask fragment.packets \"{other}\" is invalid")
                })?;
                let to: u64 = to.trim().parse().with_context(|| {
                    format!("finalmask fragment.packets \"{other}\" is invalid")
                })?;
                if from == 0 || to < from {
                    bail!("finalmask fragment.packets must satisfy 1 <= from <= to");
                }
                (from, to)
            }
        };
    let mut lengths = range_list(settings, "lengths", "finalmask fragment")?;
    if lengths.is_empty() {
        lengths.push(range_from(settings, "length", "finalmask fragment")?);
    }
    for r in &lengths {
        if r.from <= 0 || r.to < r.from {
            bail!("finalmask fragment lengths must satisfy 0 < from <= to");
        }
    }
    if lengths.last().map(|r| r.from).unwrap_or(0) == 0 {
        bail!("finalmask fragment: last lengths entry min can't be 0");
    }
    let mut delays = range_list(settings, "delays", "finalmask fragment")?;
    if delays.is_empty() {
        delays.push(range_from(settings, "delay", "finalmask fragment")?);
    }
    for r in &delays {
        if r.from < 0 || r.to < r.from {
            bail!("finalmask fragment delays must satisfy 0 <= from <= to");
        }
    }
    let max_split = range_from(settings, "maxSplit", "finalmask fragment")?;
    if max_split.from < 0 || max_split.to < max_split.from {
        bail!("finalmask fragment.maxSplit must satisfy 0 <= from <= to");
    }
    Ok(FragmentPlan {
        packets_from,
        packets_to,
        lengths: lengths
            .iter()
            .map(|r| (r.from as u64, r.to as u64))
            .collect(),
        delays: delays
            .iter()
            .map(|r| (r.from as u64, r.to as u64))
            .collect(),
        max_split: (max_split.from as u64, max_split.to as u64),
    })
}

/// Validates `streamSettings.finalmask` without opening sockets.
pub fn validate(fm: &FinalmaskSettings) -> Result<()> {
    if let Some(key) = fm.unknown.keys().next() {
        bail!("unsupported field \"{key}\" in finalmask");
    }
    if !fm.udp.is_empty() {
        bail!("finalmask.udp is not supported by this build");
    }
    for (idx, item) in fm.tcp.iter().enumerate() {
        if let Some(key) = item.unknown.keys().next() {
            bail!("finalmask.tcp[{idx}]: unsupported field \"{key}\"");
        }
        match item.kind.to_ascii_lowercase().as_str() {
            FRAGMENT => {
                parse_fragment(item).with_context(|| format!("finalmask.tcp[{idx}]"))?;
            }
            HEADER_CUSTOM_TCP => {
                parse_header_custom(item).with_context(|| format!("finalmask.tcp[{idx}]"))?;
            }
            "" => bail!("finalmask.tcp[{idx}]: missing \"type\""),
            other => bail!(
                "finalmask.tcp[{idx}]: mask type \"{other}\" is not supported by this build (supported: fragment, header-custom)"
            ),
        }
    }
    Ok(())
}

fn rand_between(from: u64, to: u64) -> u64 {
    if to <= from {
        return from;
    }
    rand::thread_rng().gen_range(from..=to)
}

async fn write_seq<W: AsyncWrite + Unpin>(
    w: &mut W,
    seq: &[SeqEntry],
    vars: &mut HashMap<String, Vec<u8>>,
) -> Result<()> {
    for entry in seq {
        if entry.delay.1 > 0 {
            let ms = rand_between(entry.delay.0, entry.delay.1);
            if ms > 0 {
                tokio::time::sleep(Duration::from_millis(ms)).await;
            }
        }
        let bytes: Vec<u8> = match &entry.item {
            SeqItem::Fixed(b) => b.clone(),
            SeqItem::Capture { bytes, name } => {
                vars.insert(name.clone(), bytes.clone());
                bytes.clone()
            }
            SeqItem::Reuse { name } => vars
                .get(name)
                .with_context(|| format!("finalmask header-custom: unknown variable \"{name}\""))?
                .clone(),
            SeqItem::Random { count, from, to } => {
                let mut rng = rand::thread_rng();
                (0..*count)
                    .map(|_| {
                        if from == to {
                            *from
                        } else {
                            rng.gen_range(*from..=*to)
                        }
                    })
                    .collect()
            }
        };
        if !bytes.is_empty() {
            w.write_all(&bytes)
                .await
                .context("finalmask header write")?;
        }
    }
    w.flush().await.context("finalmask header flush")?;
    Ok(())
}

async fn read_seq<R: AsyncRead + Unpin>(
    r: &mut R,
    seq: &[SeqEntry],
    vars: &mut HashMap<String, Vec<u8>>,
) -> Result<()> {
    for entry in seq {
        let len = match &entry.item {
            SeqItem::Fixed(b) => b.len(),
            SeqItem::Capture { bytes, .. } => bytes.len(),
            SeqItem::Reuse { name } => vars
                .get(name)
                .with_context(|| format!("finalmask header-custom: unknown variable \"{name}\""))?
                .len(),
            SeqItem::Random { count, .. } => *count,
        };
        if len == 0 {
            continue;
        }
        let mut got = vec![0u8; len];
        r.read_exact(&mut got)
            .await
            .context("finalmask header read")?;
        match &entry.item {
            SeqItem::Fixed(expected) => {
                if &got != expected {
                    bail!("finalmask header-custom: header mismatch");
                }
            }
            SeqItem::Capture { bytes, name } => {
                if &got != bytes {
                    bail!("finalmask header-custom: header mismatch");
                }
                vars.insert(name.clone(), got);
            }
            SeqItem::Reuse { name } => {
                let expected = vars.get(name).with_context(|| {
                    format!("finalmask header-custom: unknown variable \"{name}\"")
                })?;
                if &got != expected {
                    bail!("finalmask header-custom: header mismatch");
                }
            }
            SeqItem::Random { .. } => {}
        }
    }
    Ok(())
}

async fn wrap_header_client(stream: BoxStream, header: &HeaderCustom) -> Result<BoxStream> {
    let mut stream = stream;
    let mut vars: HashMap<String, Vec<u8>> = HashMap::new();
    let mut server_idx = 0usize;
    for (i, seq) in header.clients.iter().enumerate() {
        write_seq(&mut stream, seq, &mut vars).await?;
        if server_idx < header.servers.len() {
            read_seq(&mut stream, &header.servers[server_idx], &mut vars).await?;
            server_idx += 1;
        }
        let _ = i;
    }
    while server_idx < header.servers.len() {
        read_seq(&mut stream, &header.servers[server_idx], &mut vars).await?;
        server_idx += 1;
    }
    Ok(stream)
}

async fn wrap_header_server(stream: BoxStream, header: &HeaderCustom) -> Result<BoxStream> {
    let mut stream = stream;
    let mut vars: HashMap<String, Vec<u8>> = HashMap::new();
    let mut server_idx = 0usize;
    for (i, seq) in header.clients.iter().enumerate() {
        if let Err(e) = read_seq(&mut stream, seq, &mut vars).await {
            if let Some(err_seq) = header.errors.get(i) {
                let mut ignore = HashMap::new();
                let _ = write_seq(&mut stream, err_seq, &mut ignore).await;
            }
            return Err(e);
        }
        if server_idx < header.servers.len() {
            write_seq(&mut stream, &header.servers[server_idx], &mut vars).await?;
            server_idx += 1;
        }
    }
    while server_idx < header.servers.len() {
        write_seq(&mut stream, &header.servers[server_idx], &mut vars).await?;
        server_idx += 1;
    }
    Ok(stream)
}

#[derive(Debug, Clone)]
struct FragmentPlan {
    packets_from: u64,
    packets_to: u64,
    lengths: Vec<(u64, u64)>,
    delays: Vec<(u64, u64)>,
    max_split: (u64, u64),
}

impl FragmentPlan {
    fn length_for(&self, idx: usize) -> (u64, u64) {
        let idx = idx.min(self.lengths.len() - 1);
        self.lengths[idx]
    }

    fn delay_for(&self, idx: usize) -> (u64, u64) {
        let idx = idx.min(self.delays.len() - 1);
        self.delays[idx]
    }

    fn merge_tls_hello(&self) -> bool {
        self.delays.len() == 1 && self.delays[0].1 == 0
    }
}

/// Plans one write: returns the pieces to write and the delay (ms) after each.
fn plan_write(plan: &FragmentPlan, count: u64, p: &[u8]) -> Vec<(Vec<u8>, u64)> {
    let mut out = Vec::new();
    if plan.packets_from == 0 && plan.packets_to == 1 {
        // TLS ClientHello fragmentation; anything else passes through untouched.
        if count != 1 || p.len() <= 5 || p[0] != 22 {
            return vec![(p.to_vec(), 0)];
        }
        let record_len = 5 + (((p[3] as usize) << 8) | p[4] as usize);
        if p.len() < record_len {
            return vec![(p.to_vec(), 0)];
        }
        let data = &p[5..record_len];
        let merge = plan.merge_tls_hello();
        let max_split = rand_between(plan.max_split.0, plan.max_split.1);
        let mut split = 0usize;
        let mut from = 0usize;
        while from < data.len() {
            let (lmin, lmax) = plan.length_for(split);
            let mut to = from + rand_between(lmin, lmax) as usize;
            if to > data.len() || (max_split > 0 && (split as u64) + 1 >= max_split) {
                to = data.len();
            }
            let l = to - from;
            let mut piece = Vec::with_capacity(5 + l);
            piece.extend_from_slice(&p[..3]);
            piece.push((l >> 8) as u8);
            piece.push(l as u8);
            piece.extend_from_slice(&data[from..to]);
            from = to;
            let delay = if merge { 0 } else { plan.delay_for(split).1 };
            out.push((piece, delay));
            split += 1;
        }
        if !merge {
            if let Some(last) = out.last_mut() {
                last.1 = 0;
            }
        }
        if p.len() > record_len {
            out.push((p[record_len..].to_vec(), 0));
        }
        return out;
    }
    if plan.packets_from != 0 && (count < plan.packets_from || count > plan.packets_to) {
        return vec![(p.to_vec(), 0)];
    }
    let max_split = rand_between(plan.max_split.0, plan.max_split.1);
    let mut split = 0usize;
    let mut from = 0usize;
    while from < p.len() {
        let (lmin, lmax) = plan.length_for(split);
        let mut to = from + rand_between(lmin, lmax) as usize;
        if to > p.len() || (max_split > 0 && (split as u64) + 1 >= max_split) {
            to = p.len();
        }
        let delay = if to >= p.len() {
            0
        } else {
            plan.delay_for(split).1
        };
        out.push((p[from..to].to_vec(), delay));
        from = to;
        split += 1;
    }
    if out.is_empty() {
        out.push((Vec::new(), 0));
    }
    out
}

struct FragStream {
    inner: BoxStream,
    plan: FragmentPlan,
    count: u64,
    pending: Vec<(Vec<u8>, u64)>,
    pending_pos: usize,
    consumed: usize,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl FragStream {
    fn new(inner: BoxStream, plan: FragmentPlan) -> Self {
        Self {
            inner,
            plan,
            count: 0,
            pending: Vec::new(),
            pending_pos: 0,
            consumed: 0,
            sleep: None,
        }
    }
}

impl AsyncRead for FragStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for FragStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.pending.is_empty() && self.pending_pos == 0 {
            self.count += 1;
            let count = self.count;
            self.pending = plan_write(&self.plan, count, buf);
            self.pending_pos = 0;
            self.consumed = buf.len();
        }
        loop {
            if let Some(sleep) = self.sleep.as_mut() {
                match sleep.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(()) => {
                        self.sleep = None;
                    }
                }
            }
            if self.pending_pos >= self.pending.len() {
                // Report only the bytes taken from the caller's buffer; the
                // extra TLS record headers added by fragmentation are wire
                // bytes and must not be counted as consumed input.
                let total = self.consumed;
                self.pending.clear();
                self.pending_pos = 0;
                self.consumed = 0;
                return Poll::Ready(Ok(total));
            }
            let (data, delay) = {
                let piece = &self.pending[self.pending_pos];
                (piece.0.clone(), piece.1)
            };
            if data.is_empty() {
                self.pending_pos += 1;
                continue;
            }
            match Pin::new(&mut self.inner).poll_write(cx, &data) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "fragment mask: inner write returned 0",
                    )))
                }
                Poll::Ready(Ok(n)) => {
                    if n < data.len() {
                        // Partial write: keep the remainder for the next poll.
                        let rest = data[n..].to_vec();
                        let pos = self.pending_pos;
                        self.pending[pos] = (rest, delay);
                        continue;
                    }
                    self.pending_pos += 1;
                    if delay > 0 && self.pending_pos < self.pending.len() {
                        self.sleep =
                            Some(Box::pin(tokio::time::sleep(Duration::from_millis(delay))));
                    }
                }
            }
        }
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

/// Applies the TCP masks on the client side (first configured mask outermost).
pub async fn wrap_client(stream: BoxStream, fm: Option<&FinalmaskSettings>) -> Result<BoxStream> {
    let Some(fm) = fm else {
        return Ok(stream);
    };
    let mut stream = stream;
    for item in fm.tcp.iter().rev() {
        match item.kind.to_ascii_lowercase().as_str() {
            FRAGMENT => {
                let plan = parse_fragment(item)?;
                stream = Box::new(FragStream::new(stream, plan));
            }
            HEADER_CUSTOM_TCP => {
                let header = parse_header_custom(item)?;
                stream = wrap_header_client(stream, &header).await?;
            }
            other => bail!("finalmask mask type \"{other}\" is not supported by this build"),
        }
    }
    Ok(stream)
}

/// Applies the TCP masks on the server side.
pub async fn wrap_server(stream: BoxStream, fm: Option<&FinalmaskSettings>) -> Result<BoxStream> {
    let Some(fm) = fm else {
        return Ok(stream);
    };
    let mut stream = stream;
    for item in fm.tcp.iter().rev() {
        match item.kind.to_ascii_lowercase().as_str() {
            FRAGMENT => {
                // Fragmentation only changes write timing; the byte stream is
                // unchanged, so the server side needs no wrapper.
                parse_fragment(item)?;
            }
            HEADER_CUSTOM_TCP => {
                let header = parse_header_custom(item)?;
                stream = wrap_header_server(stream, &header).await?;
            }
            other => bail!("finalmask mask type \"{other}\" is not supported by this build"),
        }
    }
    Ok(stream)
}
