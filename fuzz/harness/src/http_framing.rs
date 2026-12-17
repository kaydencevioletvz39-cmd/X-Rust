//! Target `http_framing`: the four pure HTTP/1 head classifiers used by the
//! HTTP proxy inbound and outbound, checked against a reference model written
//! from their doc comments.
//!
//! Covered public entry points (all `pub` in `x_rust::protocol::http`):
//! * `request_framing`, `response_framing` → `BodyFraming`,
//! * `request_wants_keep_alive`, `response_allows_keep_alive` → `bool`.
//!
//! The reference model below is deliberately independent of the
//! implementation. A disagreement is a finding: either a real semantic
//! divergence (request smuggling / connection reuse risk) or a doc mismatch.

use x_rust::protocol::http::{
    request_framing, request_wants_keep_alive, response_allows_keep_alive, response_framing,
    BodyFraming,
};

/// First header line with the given name (ASCII case-insensitive), scanning
/// the CRLF-separated lines after the start line until the blank line.
fn header<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    for line in text.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                return Some(v.trim());
            }
        }
    }
    None
}

/// Reference model: status line then Transfer-Encoding: chunked, then a
/// numeric Content-Length, otherwise close-delimited. 1xx/204/304 have no
/// body. A missing or non-numeric status is treated as 200.
fn model_response(text: &str) -> BodyFraming {
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(200);
    if (100..200).contains(&status) || status == 204 || status == 304 {
        return BodyFraming::None;
    }
    if let Some(te) = header(text, "transfer-encoding") {
        if te.to_ascii_lowercase().contains("chunked") {
            return BodyFraming::Chunked;
        }
    }
    if let Some(cl) = header(text, "content-length") {
        if let Ok(n) = cl.parse::<usize>() {
            return BodyFraming::Length(n);
        }
    }
    BodyFraming::UntilClose
}

/// Reference model: chunked transfer coding wins, then numeric
/// Content-Length, otherwise no request body.
fn model_request(text: &str) -> BodyFraming {
    if let Some(te) = header(text, "transfer-encoding") {
        if te.to_ascii_lowercase().contains("chunked") {
            return BodyFraming::Chunked;
        }
    }
    if let Some(cl) = header(text, "content-length") {
        if let Ok(n) = cl.parse::<usize>() {
            return BodyFraming::Length(n);
        }
    }
    BodyFraming::None
}

/// Shared keep-alive rule: an explicit `close` token wins, then an explicit
/// `keep-alive` token, otherwise the protocol version decides (HTTP/1.1 and
/// later keep the connection alive).
fn model_keep_alive(text: &str, version: &str) -> bool {
    match header(text, "connection").map(|v| v.to_ascii_lowercase()) {
        Some(v) if v.contains("close") => false,
        Some(v) if v.contains("keep-alive") => true,
        _ => version.eq_ignore_ascii_case("HTTP/1.1"),
    }
}

/// Runs the four classifiers over a head and checks the reference model.
/// Returns `true` when the head actually selected a body framing
/// (`request_framing != None` or `response_framing != UntilClose`).
pub fn run(data: &[u8]) -> bool {
    let req = request_framing(data);
    let resp = response_framing(data);
    let req_ka = request_wants_keep_alive(data);
    let resp_ka = response_allows_keep_alive(data);

    // Deterministic pure functions.
    assert_eq!(
        req,
        request_framing(data),
        "request_framing not deterministic"
    );
    assert_eq!(
        resp,
        response_framing(data),
        "response_framing not deterministic"
    );
    assert_eq!(
        req_ka,
        request_wants_keep_alive(data),
        "request_wants_keep_alive not deterministic"
    );
    assert_eq!(
        resp_ka,
        response_allows_keep_alive(data),
        "response_allows_keep_alive not deterministic"
    );

    let text = String::from_utf8_lossy(data);
    assert_eq!(
        req,
        model_request(&text),
        "request_framing diverges from the reference model"
    );
    assert_eq!(
        resp,
        model_response(&text),
        "response_framing diverges from the reference model"
    );
    let req_version = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(2))
        .unwrap_or("HTTP/1.1");
    let resp_version = text
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .next()
        .unwrap_or("HTTP/1.1");
    assert_eq!(
        req_ka,
        model_keep_alive(&text, req_version),
        "request_wants_keep_alive diverges from the reference model"
    );
    assert_eq!(
        resp_ka,
        model_keep_alive(&text, resp_version),
        "response_allows_keep_alive diverges from the reference model"
    );
    // A request head is never close-delimited.
    assert_ne!(req, BodyFraming::UntilClose);

    req != BodyFraming::None || resp != BodyFraming::UntilClose
}
