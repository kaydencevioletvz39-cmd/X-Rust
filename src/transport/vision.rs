//! XTLS Vision (`flow: xtls-rprx-vision`) padding layer.
//!
//! Vision sits between the VLESS response header and the payload carried
//! inside the outer TLS/REALITY connection. Each frame is:
//!
//! `[user UUID (16 bytes, first frame only)] command (1) | content_len (2) |
//!  padding_len (2) | content | zero padding`
//!
//! `command = 0` keeps padding enabled for the next frame, `1` ends padding
//! and passes subsequent bytes through as-is. The Xray direct/splice mode is
//! recognized but not entered by this implementation because that requires
//! unwrapping the outer TLS socket, which the current transport abstraction
//! does not expose.

use anyhow::Result;
use rand::Rng;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub const FLOW_VISION: &str = "xtls-rprx-vision";
pub const FLOW_VISION_UDP443: &str = "xtls-rprx-vision-udp443";

pub const COMMAND_CONTINUE: u8 = 0x00;
pub const COMMAND_END: u8 = 0x01;
pub const COMMAND_DIRECT: u8 = 0x02;

const BUF_SIZE: usize = 8192;
const HEADER_OVERHEAD: usize = 21; // UUID(16) + command(1) + lengths(4)
const MAX_CONTENT: usize = BUF_SIZE - HEADER_OVERHEAD;

const TLS13_SUPPORTED_VERSIONS: [u8; 6] = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];

/// Normalize a configured VLESS flow. Returns the wire flow name.
pub fn normalize_flow(flow: &str) -> Result<&'static str> {
    match flow {
        "" => Ok(""),
        FLOW_VISION => Ok(FLOW_VISION),
        FLOW_VISION_UDP443 => Ok(FLOW_VISION),
        other => anyhow::bail!("VLESS flow \"{other}\" is not supported (known: xtls-rprx-vision)"),
    }
}

/// Checks that a `flow` value is legal for the configured outer security and
/// transport. Vision requires direct TLS/REALITY on a RAW connection because
/// it needs access to the TLS buffers for splice; this build only supports
/// the padding subset, but still rejects the same combinations as Xray.
pub fn validate_flow_combination(flow: &str, security: &str, network: &str) -> Result<()> {
    let flow = normalize_flow(flow)?;
    if flow.is_empty() {
        return Ok(());
    }
    if security != "tls" && security != "reality" {
        anyhow::bail!("{flow} requires security \"tls\" or \"reality\" (found \"{security}\")");
    }
    if network != "tcp" && network != "raw" {
        anyhow::bail!("{flow} requires network \"tcp\"/\"raw\" (found \"{network}\")");
    }
    Ok(())
}

/// Returns true when `data` consists only of complete TLS application-data
/// records (`0x17 0x03 0x03`).
pub fn is_complete_record(data: &[u8]) -> bool {
    let mut i = 0;
    while i < data.len() {
        if i + 5 > data.len() || data[i] != 0x17 || data[i + 1] != 0x03 || data[i + 2] != 0x03 {
            return false;
        }
        let len = u16::from_be_bytes([data[i + 3], data[i + 4]]) as usize;
        if len == 0 || data.len() - (i + 5) < len {
            return false;
        }
        i += 5 + len;
    }
    true
}

#[derive(Debug, Clone)]
struct VisionReadState {
    remaining_command: i32,
    remaining_content: i32,
    remaining_padding: i32,
    current_command: i32,
    within_padding: bool,
}

impl Default for VisionReadState {
    fn default() -> Self {
        Self {
            remaining_command: -1,
            remaining_content: -1,
            remaining_padding: -1,
            current_command: 0,
            within_padding: true,
        }
    }
}

impl VisionReadState {
    /// Consume as many complete frames as possible. Returns `true` if input
    /// was consumed or state advanced and the caller should call again.
    fn parse(&mut self, input: &mut Vec<u8>, pending: &mut Vec<u8>, uuid: &[u8; 16]) -> bool {
        if !self.within_padding {
            if !input.is_empty() {
                pending.append(input);
                return true;
            }
            return false;
        }
        let mut progress = false;
        if self.remaining_command == -1
            && self.remaining_content == -1
            && self.remaining_padding == -1
        {
            if input.len() < 21 {
                return false;
            }
            if input[..16] != uuid[..] {
                // Not a Vision frame: pass through unchanged. This mirrors
                // Xray's "return b" fallback on an unrecognized first block.
                self.within_padding = false;
                pending.append(input);
                return true;
            }
            input.drain(..16);
            self.remaining_command = 5;
            progress = true;
        }
        loop {
            if self.remaining_command > 0 {
                if input.is_empty() {
                    return progress;
                }
                let b = input.remove(0);
                match self.remaining_command {
                    5 => self.current_command = b as i32,
                    4 => self.remaining_content = (b as i32) << 8,
                    3 => self.remaining_content |= b as i32,
                    2 => self.remaining_padding = (b as i32) << 8,
                    1 => self.remaining_padding |= b as i32,
                    _ => {}
                }
                self.remaining_command -= 1;
                progress = true;
            } else if self.remaining_content > 0 {
                if input.is_empty() {
                    return progress;
                }
                let n = (self.remaining_content as usize).min(input.len());
                pending.extend(input.drain(..n));
                self.remaining_content -= n as i32;
                progress = true;
            } else if self.remaining_padding > 0 {
                if input.is_empty() {
                    return progress;
                }
                let n = (self.remaining_padding as usize).min(input.len());
                input.drain(..n);
                self.remaining_padding -= n as i32;
                progress = true;
            }
            if self.remaining_command <= 0
                && self.remaining_content <= 0
                && self.remaining_padding <= 0
            {
                if self.current_command == COMMAND_CONTINUE as i32 {
                    self.remaining_command = 5;
                } else {
                    self.remaining_command = -1;
                    self.remaining_content = -1;
                    self.remaining_padding = -1;
                    self.within_padding = false;
                    if !input.is_empty() {
                        pending.append(input);
                    }
                    return true;
                }
            }
            if input.is_empty() {
                return progress;
            }
        }
    }
}

#[derive(Debug, Clone)]
struct VisionWriteState {
    uuid_sent: bool,
    padding_active: bool,
    number_of_packet_to_filter: i32,
    is_tls: bool,
    is_tls12_or_above: bool,
    cipher: u16,
    remaining_server_hello: i32,
}

impl Default for VisionWriteState {
    fn default() -> Self {
        Self {
            uuid_sent: false,
            padding_active: true,
            number_of_packet_to_filter: 8,
            is_tls: false,
            is_tls12_or_above: false,
            cipher: 0,
            remaining_server_hello: -1,
        }
    }
}

impl VisionWriteState {
    fn filter_tls(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.number_of_packet_to_filter -= 1;
        if data.len() >= 6 {
            if data[..3] == [0x16, 0x03, 0x03] && data[5] == 0x02 {
                self.remaining_server_hello = u16::from_be_bytes([data[3], data[4]]) as i32 + 5;
                self.is_tls12_or_above = true;
                self.is_tls = true;
                if data.len() >= 79 && self.remaining_server_hello >= 79 {
                    let sid_len = data[43] as usize;
                    let off = 44 + sid_len;
                    if data.len() >= off + 2 {
                        self.cipher = u16::from_be_bytes([data[off], data[off + 1]]);
                    }
                }
            } else if data[..2] == [0x16, 0x03] && data[5] == 0x01 {
                self.is_tls = true;
            }
        }
        if self.remaining_server_hello > 0 {
            let end = (self.remaining_server_hello as usize).min(data.len());
            if data[..end]
                .windows(TLS13_SUPPORTED_VERSIONS.len())
                .any(|w| w == TLS13_SUPPORTED_VERSIONS)
                || self.remaining_server_hello <= 0
            {
                self.number_of_packet_to_filter = 0;
            }
            self.remaining_server_hello -= data.len() as i32;
        }
    }

    /// Decide the frame command for one chunk, following Xray's schedule.
    /// We intentionally downgrade `direct` to `end` because this build does
    /// not splice the outer TLS socket.
    fn plan_command(&mut self, chunk: &[u8]) -> u8 {
        let complete_app_data = chunk.len() >= 6
            && chunk[0] == 0x17
            && chunk[1] == 0x03
            && chunk[2] == 0x03
            && is_complete_record(chunk);
        self.filter_tls(chunk);
        if (self.is_tls && complete_app_data)
            || (!self.is_tls12_or_above && self.number_of_packet_to_filter <= 1)
        {
            COMMAND_END
        } else {
            COMMAND_CONTINUE
        }
    }

    fn padding_len(&self, content_len: usize) -> usize {
        let content = content_len as i32;
        let long_padding = self.is_tls;
        let max = (BUF_SIZE - HEADER_OVERHEAD).saturating_sub(content_len);
        let mut rng = rand::thread_rng();
        let pad = if long_padding && content < 900 {
            rng.gen_range(0..500) + 900 - content
        } else {
            rng.gen_range(0..256)
        };
        pad.clamp(0, max as i32) as usize
    }
}

/// Wraps a VLESS stream with XTLS Vision padding/unpadding.
pub struct VisionStream<S> {
    inner: S,
    user_uuid: [u8; 16],
    read: VisionReadState,
    write: VisionWriteState,
    input: Vec<u8>,
    pending: Vec<u8>,
    out_buf: Vec<u8>,
    out_pos: usize,
    pending_write_len: Option<usize>,
}

impl<S> VisionStream<S> {
    pub fn new(inner: S, user_uuid: [u8; 16]) -> Self {
        Self {
            inner,
            user_uuid,
            read: VisionReadState::default(),
            write: VisionWriteState::default(),
            input: Vec::new(),
            pending: Vec::new(),
            out_buf: Vec::new(),
            out_pos: 0,
            pending_write_len: None,
        }
    }
}

impl<S: AsyncWrite + Unpin> VisionStream<S> {
    fn flush_pending_out(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        while self.out_pos < self.out_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.out_buf[self.out_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "vision inner write returned zero",
                    )));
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

impl<S: AsyncRead + Unpin> AsyncRead for VisionStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.pending.is_empty() {
                let n = buf.remaining().min(this.pending.len());
                buf.put_slice(&this.pending[..n]);
                this.pending.drain(..n);
                return Poll::Ready(Ok(()));
            }
            if !this.read.within_padding {
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }
            while this
                .read
                .parse(&mut this.input, &mut this.pending, &this.user_uuid)
            {
                if !this.pending.is_empty() {
                    break;
                }
            }
            if !this.pending.is_empty() {
                continue;
            }
            let mut tmp = [0u8; 16384];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    this.input.extend_from_slice(rb.filled());
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VisionStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if this.out_pos < this.out_buf.len() || this.pending_write_len.is_some() {
            match this.flush_pending_out(cx) {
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
        if !this.write.padding_active {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        let chunk_len = buf.len().min(MAX_CONTENT);
        let chunk = &buf[..chunk_len];
        let command = this.write.plan_command(chunk);
        let padding_len = this.write.padding_len(chunk_len);
        let mut frame = Vec::with_capacity(HEADER_OVERHEAD + chunk_len + padding_len);
        if !this.write.uuid_sent {
            frame.extend_from_slice(&this.user_uuid);
            this.write.uuid_sent = true;
        }
        frame.push(command);
        frame.extend_from_slice(&(chunk_len as u16).to_be_bytes());
        frame.extend_from_slice(&(padding_len as u16).to_be_bytes());
        frame.extend_from_slice(chunk);
        frame.resize(frame.len() + padding_len, 0);
        if command != COMMAND_CONTINUE {
            this.write.padding_active = false;
        }
        this.out_buf = frame;
        this.out_pos = 0;
        this.pending_write_len = Some(chunk_len);
        match this.flush_pending_out(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                let n = this.pending_write_len.take().unwrap_or(chunk_len);
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        match this.flush_pending_out(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        match this.flush_pending_out(cx) {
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

    #[test]
    fn flow_normalization_and_validation() {
        assert_eq!(normalize_flow("").unwrap(), "");
        assert_eq!(normalize_flow(FLOW_VISION).unwrap(), FLOW_VISION);
        assert!(normalize_flow("xtls-rprx-direct").is_err());
        assert!(validate_flow_combination(FLOW_VISION, "tls", "tcp").is_ok());
        assert!(validate_flow_combination(FLOW_VISION, "reality", "raw").is_ok());
        assert!(validate_flow_combination(FLOW_VISION, "none", "tcp").is_err());
        assert!(validate_flow_combination(FLOW_VISION, "tls", "ws").is_err());
    }

    #[test]
    fn complete_record_detection() {
        assert!(is_complete_record(&[0x17, 0x03, 0x03, 0, 3, 1, 2, 3]));
        assert!(!is_complete_record(&[0x17, 0x03, 0x03, 0, 3, 1, 2]));
        assert!(!is_complete_record(&[0x16, 0x03, 0x03, 0, 1, 1]));
        assert!(is_complete_record(&[
            0x17, 0x03, 0x03, 0, 1, 9, 0x17, 0x03, 0x03, 0, 1, 8
        ]));
    }

    #[test]
    fn padding_command_schedule_ends_after_filter_window() {
        let mut state = VisionWriteState::default();
        let plain = b"not a tls record";
        // Xray starts with 8 packets to filter and ends padding once the
        // remaining filter count drops to 1 (after 7 non-TLS packets).
        for i in 0..6 {
            let cmd = state.plan_command(plain);
            assert_eq!(cmd, COMMAND_CONTINUE, "packet {i} should continue padding");
        }
        let cmd = state.plan_command(plain);
        assert_eq!(cmd, COMMAND_END, "7th packet must end padding");
    }

    #[test]
    fn padding_length_stays_within_frame_budget() {
        let state = VisionWriteState::default();
        for len in [0usize, 1, 100, 900, 4096, MAX_CONTENT] {
            let pad = state.padding_len(len);
            assert!(len + pad <= MAX_CONTENT, "len={len} pad={pad}");
        }
    }

    #[test]
    fn reader_unpads_continue_then_end() {
        let uuid = [7u8; 16];
        let mut r = VisionReadState::default();
        let mut input = Vec::new();
        input.extend_from_slice(&uuid);
        input.extend_from_slice(&[COMMAND_CONTINUE, 0, 5, 0, 3]);
        input.extend_from_slice(b"hello");
        input.extend_from_slice(&[0, 0, 0]);
        input.extend_from_slice(&[COMMAND_END, 0, 3, 0, 0]);
        input.extend_from_slice(b"bye");
        input.extend_from_slice(b"raw");
        let mut out = Vec::new();
        r.parse(&mut input, &mut out, &uuid);
        assert_eq!(out, b"hellobyeraw");
        assert!(!r.within_padding);
    }
}
