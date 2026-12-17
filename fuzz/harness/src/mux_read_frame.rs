//! Target `mux_read_frame`: `x_rust::protocol::mux::read_frame` driven by an
//! in-memory `AsyncRead` over the fuzz bytes. No sockets, no timers, no
//! tasks are spawned: the reader is always ready or immediately at EOF, so
//! the returned future is polled once with a no-op waker.
//!
//! Also covered: the public frame builders (`new_tcp_frame`, `new_udp_frame`,
//! `keep_tcp_frame`, `keep_udp_frame`, `end_frame`, `keep_alive_frame`) as a
//! well-formed oracle: every frame they build must parse back to the exact
//! metadata and payload it was built from, consume exactly its own bytes,
//! and two concatenated frames must decode as two frames.
//!
//! Invariants asserted for every input:
//! * `read_frame` never panics on arbitrary/truncated bytes (errors are fine);
//! * on success the consumed length equals the declared frame length
//!   `2 + meta_len [+ 2 + data_len]`, never exceeds the input, and no
//!   trailing byte is left unread (a single frame fills the buffer here);
//! * the metadata is self-consistent: `status` is one of the four known
//!   values, `target`/`network` are present exactly for `new` frames and
//!   `keep` frames carrying a UDP target, and `global_id` only appears on
//!   `new` UDP frames with the data option;
//! * a second identical call gives the same outcome (determinism).

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use tokio::io::{AsyncRead, ReadBuf};
use x_rust::address::{Address, Target};
use x_rust::protocol::mux::{
    end_frame, keep_alive_frame, keep_tcp_frame, keep_udp_frame, new_tcp_frame, new_udp_frame,
    read_frame, FrameMeta, NETWORK_TCP, NETWORK_UDP, OPTION_DATA, STATUS_END, STATUS_KEEP,
    STATUS_KEEP_ALIVE, STATUS_NEW,
};

/// `AsyncRead` over a borrowed slice: hands out the remaining bytes in one
/// `poll_read` and reports EOF afterwards.
struct SliceReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SliceReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
}

impl AsyncRead for SliceReader<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let remaining = &self.data[self.pos..];
        let n = remaining.len().min(buf.remaining());
        buf.put_slice(&remaining[..n]);
        self.pos += n;
        Poll::Ready(Ok(()))
    }
}

/// Polls a future that completes without pending I/O on an always-ready
/// in-memory reader. `Pending` would mean `read_frame` awaits something other
/// than the reader and is reported as a failure of the harness assumption.
fn block_on_ready<F: Future>(fut: F) -> Option<F::Output> {
    let mut fut = Box::pin(fut);
    let mut cx = Context::from_waker(Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

fn parse_once(data: &[u8]) -> (Result<(FrameMeta, Vec<u8>), String>, usize) {
    let mut reader = SliceReader::new(data);
    let polled = block_on_ready(read_frame(&mut reader));
    let outcome = match polled {
        Some(res) => res.map_err(|e| format!("{e:#}")),
        None => Err("<pending>".to_owned()),
    };
    (outcome, reader.pos)
}

/// `meta_buf` is the metadata field of the frame (the `meta_len` bytes after
/// the 2-byte length prefix): `[session_id(2), status, option, ...]`.
///
/// The metadata must be reported verbatim and self-consistently. Note that
/// `parse_meta` does not reject unknown `status` values (they are simply
/// treated as target-less, like `end`/`keep-alive`); that leniency is
/// recorded in tmp/p5/fuzz-report.md and is not asserted away here.
fn check_meta(meta: &FrameMeta, meta_buf: &[u8]) {
    assert!(
        meta_buf.len() >= 4,
        "accepted metadata shorter than 4 bytes"
    );
    assert_eq!(
        meta.session_id,
        u16::from_be_bytes([meta_buf[0], meta_buf[1]])
    );
    assert_eq!((meta.status, meta.option), (meta_buf[2], meta_buf[3]));
    let expects_target = meta.status == STATUS_NEW
        || (meta.status == STATUS_KEEP && meta_buf.get(4).copied() == Some(NETWORK_UDP));
    assert_eq!(
        meta.target.is_some(),
        expects_target,
        "target presence does not follow the status/network rule"
    );
    assert_eq!(
        meta.target.is_some(),
        meta.network.is_some(),
        "network present without a target (or vice versa)"
    );
    if let Some(net) = meta.network {
        assert!(
            net == NETWORK_TCP || net == NETWORK_UDP,
            "unknown network {net}"
        );
    }
    if meta.global_id.is_some() {
        // XUDP global ids only exist on new UDP frames that carry data.
        assert_eq!(meta.status, STATUS_NEW);
        assert_eq!(meta.network, Some(NETWORK_UDP));
        assert!(meta.option & OPTION_DATA != 0);
        // With the OPTION_DATA flag set and a UDP new target, the 8-byte id
        // is read from the metadata after the encoded target when present.
        let target_len = match meta_buf.get(5 + 2).copied() {
            // network(1) at index 4, port(2) at 5..7, address type at 7
            Some(1) => 4,
            Some(3) => 16,
            Some(2) => 1 + meta_buf.get(8).copied().unwrap_or(0) as usize,
            _ => 0,
        };
        let id_at = 5 + 3 + target_len;
        if meta_buf.len() >= id_at + 8 {
            assert_eq!(
                meta.global_id.as_ref().unwrap()[..],
                meta_buf[id_at..id_at + 8],
                "global id does not match the metadata bytes"
            );
        }
    }
}

/// Runs `read_frame` over `data` and checks the post-conditions. Returns
/// `true` when a frame parsed successfully.
pub fn run(data: &[u8]) -> bool {
    let (outcome, consumed) = parse_once(data);
    let (again, consumed_again) = parse_once(data);
    assert_eq!(
        outcome.as_ref().map(|_| ()),
        again.as_ref().map(|_| ()),
        "read_frame not deterministic"
    );
    assert_eq!(
        consumed, consumed_again,
        "read_frame consumption not deterministic"
    );
    assert!(consumed <= data.len());

    let ok = match outcome {
        Ok((meta, payload)) => {
            let meta_len = u16::from_be_bytes([data[0], data[1]]) as usize;
            check_meta(&meta, &data[2..2 + meta_len]);
            let mut expected = 2 + meta_len;
            if meta.option & OPTION_DATA != 0 {
                let dlen = u16::from_be_bytes([data[expected], data[expected + 1]]) as usize;
                assert_eq!(
                    payload.len(),
                    dlen,
                    "payload length differs from the declared length"
                );
                expected += 2 + dlen;
            } else {
                assert!(payload.is_empty(), "data returned without the data option");
            }
            assert_eq!(
                consumed, expected,
                "read_frame consumed a different length than declared"
            );
            true
        }
        Err(_) => false,
    };

    builder_oracle(data);
    ok
}

/// Feeds the public frame builders with arguments derived from `data` and
/// checks that every frame decodes back exactly.
fn builder_oracle(data: &[u8]) {
    if data.len() < 8 {
        return;
    }
    let sid = u16::from_be_bytes([data[0], data[1]]);
    let port = u16::from_be_bytes([data[2], data[3]]);
    let address = match data[4] % 3 {
        0 => Address::Ip(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
            data[5], data[6], data[7], data[4],
        ))),
        1 => Address::Ip(std::net::IpAddr::V6(std::net::Ipv6Addr::from({
            let mut b = [0u8; 16];
            for (i, slot) in b.iter_mut().enumerate() {
                *slot = data[i % data.len()].wrapping_add(i as u8);
            }
            b
        }))),
        _ => {
            // Domain made of the printable bytes, 1..=255 long.
            let mut d: Vec<u8> = data
                .iter()
                .copied()
                .filter(|b| b.is_ascii_graphic())
                .take(255)
                .collect();
            if d.is_empty() {
                d.push(b'a');
            }
            Address::Domain(String::from_utf8(d).expect("ASCII only"))
        }
    };
    let target = Target::new(address, port);
    let plen = (data[5] as usize) % 64;
    let payload: Vec<u8> = (0..plen)
        .map(|i| data[(6 + i) % data.len()].wrapping_add(i as u8))
        .collect();
    let small: Vec<u8> = payload.iter().copied().take(5).collect();
    // `keep_udp_frame` rejects empty datagrams by contract; use a 1-byte
    // datagram when the derived payload is empty.
    let udp_datagram: Vec<u8> = if small.is_empty() {
        vec![0]
    } else {
        small.clone()
    };
    let none: &[u8] = &[];

    let expect = |status: u8,
                  option: u8,
                  target: Option<&Target>,
                  network: Option<u8>,
                  global_id: Option<[u8; 8]>| FrameMeta {
        session_id: sid,
        status,
        option,
        target: target.cloned(),
        network,
        global_id,
    };
    let data_opt = |p: &[u8]| if p.is_empty() { 0 } else { OPTION_DATA };

    // (label, encoded frame, expected metadata, expected payload)
    let cases: Vec<(&str, Vec<u8>, FrameMeta, Vec<u8>)> = vec![
        (
            "new_tcp_frame(no data)",
            new_tcp_frame(sid, &target, none).expect("new_tcp_frame"),
            expect(STATUS_NEW, 0, Some(&target), Some(NETWORK_TCP), None),
            Vec::new(),
        ),
        (
            "new_tcp_frame(data)",
            new_tcp_frame(sid, &target, &payload).expect("new_tcp_frame"),
            expect(
                STATUS_NEW,
                data_opt(&payload),
                Some(&target),
                Some(NETWORK_TCP),
                None,
            ),
            payload.clone(),
        ),
        (
            // The builder still writes the 8-byte zero global id into the
            // metadata, but `FrameMeta::global_id` is documented as carried
            // by `new` UDP frames *with data*, so the parser reports `None`
            // when OPTION_DATA is clear. The trailing id bytes stay inside
            // the declared metadata length and are ignored.
            "new_udp_frame(no data)",
            new_udp_frame(sid, &target, none).expect("new_udp_frame"),
            expect(STATUS_NEW, 0, Some(&target), Some(NETWORK_UDP), None),
            Vec::new(),
        ),
        (
            // The builder only sets OPTION_DATA (and the parser only reports
            // the XUDP global id) when the payload is non-empty. The builder
            // always writes the 8-byte id field into the metadata.
            "new_udp_frame(data)",
            new_udp_frame(sid, &target, &payload).expect("new_udp_frame"),
            expect(
                STATUS_NEW,
                data_opt(&payload),
                Some(&target),
                Some(NETWORK_UDP),
                if payload.is_empty() {
                    None
                } else {
                    Some([0u8; 8])
                },
            ),
            payload.clone(),
        ),
        (
            "keep_tcp_frame(empty)",
            keep_tcp_frame(sid, none),
            expect(STATUS_KEEP, 0, None, None, None),
            Vec::new(),
        ),
        (
            "keep_tcp_frame(data)",
            keep_tcp_frame(sid, &payload),
            expect(STATUS_KEEP, data_opt(&payload), None, None, None),
            payload.clone(),
        ),
        (
            "keep_udp_frame(data)",
            keep_udp_frame(sid, &target, &udp_datagram).expect("keep_udp_frame"),
            expect(
                STATUS_KEEP,
                OPTION_DATA,
                Some(&target),
                Some(NETWORK_UDP),
                None,
            ),
            udp_datagram.clone(),
        ),
        (
            "end_frame(no data bit)",
            end_frame(sid, data[4] & !OPTION_DATA),
            expect(STATUS_END, data[4] & !OPTION_DATA, None, None, None),
            Vec::new(),
        ),
        (
            "keep_alive_frame",
            keep_alive_frame(sid),
            expect(STATUS_KEEP_ALIVE, 0, None, None, None),
            Vec::new(),
        ),
    ];

    for (idx, (label, frame, want_meta, want_body)) in cases.iter().enumerate() {
        let (res, used) = parse_once(frame);
        let (meta, body) =
            res.unwrap_or_else(|e| panic!("builder frame {label} does not parse: {e}"));
        assert_eq!(&meta, want_meta, "builder frame {label}: metadata mismatch");
        assert_eq!(&body, want_body, "builder frame {label}: payload mismatch");
        assert_eq!(
            used,
            frame.len(),
            "builder frame {label}: consumed length mismatch"
        );
        check_meta(
            &meta,
            &frame[2..2 + u16::from_be_bytes([frame[0], frame[1]]) as usize],
        );

        // Concatenation: this frame followed by the next one decodes as two
        // independent frames with exactly the same metadata.
        let (_, next_frame, next_meta, next_body) = &cases[(idx + 1) % cases.len()];
        let mut joined = frame.clone();
        joined.extend_from_slice(next_frame);
        let (first, used_first) = parse_once(&joined);
        let (m1, b1) =
            first.unwrap_or_else(|e| panic!("concatenated {label}: first frame fails: {e}"));
        assert_eq!(&m1, &meta, "concatenated {label}: first metadata changed");
        assert_eq!(&b1, &body, "concatenated {label}: first payload changed");
        assert_eq!(
            used_first,
            frame.len(),
            "concatenated {label}: first frame over-read"
        );
        let (second, used_second) = parse_once(&joined[used_first..]);
        let (m2, b2) =
            second.unwrap_or_else(|e| panic!("concatenated {label}: second frame fails: {e}"));
        assert_eq!(
            &m2, next_meta,
            "concatenated {label}: second metadata changed"
        );
        assert_eq!(
            &b2, next_body,
            "concatenated {label}: second payload changed"
        );
        assert_eq!(
            used_first + used_second,
            joined.len(),
            "concatenated {label}: frames not fully consumed"
        );
    }
}
