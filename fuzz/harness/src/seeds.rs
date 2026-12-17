//! Deterministic seed corpus for the parser fuzz targets.
//!
//! Seeds are built at runtime from fixed bytes through the public encoders and
//! builders of the library wherever one exists (so they stay valid if a wire
//! format is refactored), plus hand-written request/response/config samples.
//! Nothing here uses randomness, the clock or the environment, so the corpus
//! is identical on every host.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use x_rust::address::{encode_target_socks, encode_target_vmess_into, Address, Target};
use x_rust::protocol::mux::{
    end_frame, keep_alive_frame, keep_tcp_frame, keep_udp_frame, new_tcp_frame, new_udp_frame,
};

const K32: [u8; 32] = [
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];

fn ipv4(a: u8, b: u8, c: u8, d: u8, port: u16) -> Target {
    Target::new(
        Address::Ip(std::net::IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, d))),
        port,
    )
}

fn domain(name: &str, port: u16) -> Target {
    Target::new(Address::Domain(name.to_owned()), port)
}

fn ipv6(port: u16) -> Target {
    Target::new(
        Address::Ip(std::net::IpAddr::V6(std::net::Ipv6Addr::new(
            0x2001, 0xdb8, 0, 0, 0, 0, 0, 1,
        ))),
        port,
    )
}

/// TLS record carrying a ClientHello handshake message: a compact,
/// hand-computed ClientHello with one SNI extension for `example.com`.
pub fn tls_client_hello(sni: &str, extra_random_crlf: bool) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    let mut random = [0x5a; 32];
    if extra_random_crlf {
        // Transport-like bytes that must not confuse the sniffer.
        random[0..4].copy_from_slice(b"\r\n\r\n");
    }
    body.extend_from_slice(&random);
    body.push(0); // session id length
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
    body.extend_from_slice(&[0x01, 0x00]); // compression methods
                                           // extensions: server_name(0x0000)
    let name = sni.as_bytes();
    let mut sni_ext = Vec::new();
    sni_ext.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes()); // list length
    sni_ext.push(0); // name type host_name
    sni_ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(name);
    let mut exts = Vec::new();
    exts.extend_from_slice(&0u16.to_be_bytes());
    exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    exts.extend_from_slice(&sni_ext);
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]); // supported_versions
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = vec![0x01];
    let l = body.len() as u32;
    hs.extend_from_slice(&l.to_be_bytes()[1..]);
    hs.extend_from_slice(&body);
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

/// Real browser-shaped ClientHello from the public fingerprint builder
/// (Firefox profile has no GREASE/randomized ordering, hence deterministic).
pub fn browser_client_hello(with_mlkem: bool) -> Vec<u8> {
    use x_rust::transport::fingerprint::{build_client_hello, FingerprintProfile};
    let random = [0x11u8; 32];
    let session = [0x22u8; 32];
    let pubkey = [0x33u8; 32];
    let mlkem = [0x44u8; 1184];
    let alpn: Vec<String> = vec!["h2".into(), "http/1.1".into()];
    let (hs, _offset) = build_client_hello(
        FingerprintProfile::Firefox,
        "www.example.com",
        &alpn,
        &random,
        &session,
        &pubkey,
        if with_mlkem { Some(&mlkem) } else { None },
        false,
    )
    .expect("deterministic ClientHello");
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

fn sniff_seeds() -> Vec<Vec<u8>> {
    let mut s: Vec<Vec<u8>> = Vec::new();
    let requests: &[&[u8]] = &[
        b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"GET /index.html?q=1 HTTP/1.1\r\nHost: example.com:8080\r\nUser-Agent: curl/8.0\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n",
        b"POST /api/v1/items HTTP/1.0\r\nHost: 10.0.0.1\r\nContent-Length: 3\r\n\r\nabc",
        b"CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\nProxy-Connection: keep-alive\r\n\r\n",
        b"HEAD / HTTP/1.1\r\nhost: [::1]:8080\r\n\r\n",
        b"PUT /upload HTTP/2\r\nHost: [2001:db8::1]\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        b"OPTIONS * HTTP/1.1\nHost: example.com\nX-A: 1\n\n",
        b"DELETE /a HTTP/1.1\r\nHost: EXAMPLE.COM.\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: example.com:abc\r\n\r\n",
        b"getx / HTTP/1.1\r\nHost: a\r\n",
        b"GETX / HTTP/1.1\r\nHost: sub.example.com\r\n",
        b"GET / HTTP/1.1\r\nHost: example.com:99999\r\n:method: @override\r\n:path: /x\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: user@example.com\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: example.com:\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: \xff\xfe.example\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: example.com\r\nHost: bad:port\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: example.com\r\nHost: ok.example:81\r\n\r\n",
        b"POST",
        b"GE",
        b"CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n\r\n",
    ];
    for r in requests {
        s.push(r.to_vec());
    }
    s.push(tls_client_hello("example.com", false));
    s.push(tls_client_hello("www.Example.com", true));
    s.push(tls_client_hello("!ok", false));
    s.push(tls_client_hello("a", false));
    s.push(browser_client_hello(false));
    s.push(browser_client_hello(true));
    s
}

fn http_framing_seeds() -> Vec<Vec<u8>> {
    let samples: &[&[u8]] = &[
        b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello",
        b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        b"POST / HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\nContent-Length: 10\r\n\r\n",
        b"POST / HTTP/1.0\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
        b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n",
        b"GET / HTTP/1.0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n",
        b"HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n",
        b"HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"HTTP/1.1 100 Continue\r\n\r\n",
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        b"HTTP/1.1 199 Weird\r\nContent-Length: 4\r\n\r\n",
        b"HTTP/1.0 200 OK\r\nConnection: keep-alive\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: CHUNKED\r\nContent-Length: 3\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabc",
        b"HTTP/1.1 200 OK\r\nContent-Length: +3\r\n\r\nabc",
        b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551616\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nX-Transfer-Encoding: chunked\r\n\r\n",
        b"\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nConnection: Keep-Alive, close\r\n\r\n",
    ];
    samples.iter().map(|x| x.to_vec()).collect()
}

fn http_authority_seeds() -> Vec<Vec<u8>> {
    let samples: &[&str] = &[
        "example.com",
        "example.com:8080",
        "example.com:",
        "example.com:0",
        "example.com:65535",
        "example.com:65536",
        "example.com:abc",
        "example.com:+80",
        "10.0.0.1:80",
        "10.0.0.1",
        "[::1]",
        "[::1]:443",
        "[2001:db8::1]:8080",
        "[2001:db8::1]",
        "[::1",
        "[]",
        "[not-v6]:443",
        "[fe80::1%25eth0]:443",
        "[::1]junk",
        "[::1]:",
        "[::1]:abc",
        "[::1]:99999",
        "  example.com  ",
        "EXAMPLE.COM:443",
        "user:pass@example.com",
        "::1",
        "2001:db8::1",
        ":443",
        "example.com:443:extra",
        "example.com:80/path?q=1",
        "\u{4f8b}\u{5b50}.\u{6d4b}\u{8bd5}:8443",
        "a.b.c.d.e.f.example",
        ".",
        "..",
        "example.com:000080",
    ];
    samples.iter().map(|x| x.as_bytes().to_vec()).collect()
}

fn address_targets_seeds() -> Vec<Vec<u8>> {
    let mut s: Vec<Vec<u8>> = Vec::new();
    let targets = [
        ipv4(1, 2, 3, 4, 80),
        ipv4(127, 0, 0, 1, 65535),
        domain("example.com", 443),
        domain("a", 0),
        ipv6(8443),
    ];
    for t in &targets {
        s.push(encode_target_socks(t).unwrap());
        let mut v = Vec::new();
        encode_target_vmess_into(t, &mut v).unwrap();
        s.push(v);
    }
    // Longest legal domain (255 bytes) in both layouts.
    let long = "a".repeat(255);
    for t in [
        domain(&long, 1),
        Target::new(Address::Domain("\u{4f8b}\u{5b50}.example".to_owned()), 53),
    ] {
        s.push(encode_target_socks(&t).unwrap());
        let mut v = Vec::new();
        encode_target_vmess_into(&t, &mut v).unwrap();
        s.push(v);
    }
    // Truncated prefixes and bad family bytes.
    for bad in [
        vec![],
        vec![1],
        vec![1, 2, 3, 4],
        vec![1, 2, 3, 4, 5, 6],
        vec![3],
        vec![3, 0],
        vec![3, 5, b'a', b'b'],
        vec![3, 255],
        [vec![4], vec![0; 9]].concat(),
        [vec![4], vec![0; 18]].concat(),
        vec![5; 7],
        vec![2, 0, 80, 1, 1, 2, 3],
        vec![0, 80, 2, 0],
        vec![0, 80, 2, 3, b'a'],
        vec![0, 80, 2, 255, b'x'],
        vec![0, 80, 4, 1, 2, 3, 4],
        vec![0, 80, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        vec![0, 80, 2, 3, 0xff, 0xfe, 0x61],
    ] {
        s.push(bad);
    }
    s
}

fn mux_read_frame_seeds() -> Vec<Vec<u8>> {
    let mut s = Vec::new();
    let t = domain("example.com", 443);
    let u = ipv4(8, 8, 8, 8, 53);
    s.push(new_tcp_frame(1, &t, b"GET / HTTP/1.1\r\n\r\n").unwrap());
    s.push(new_tcp_frame(0xffff, &ipv6(8443), b"").unwrap());
    s.push(new_udp_frame(2, &u, b"dns-query").unwrap());
    s.push(new_udp_frame(3, &t, b"").unwrap());
    s.push(keep_tcp_frame(1, b"some streamed bytes"));
    s.push(keep_tcp_frame(1, b""));
    s.push(keep_udp_frame(2, &u, b"datagram").unwrap());
    s.push(end_frame(1, 0));
    s.push(end_frame(1, 0x02));
    s.push(keep_alive_frame(0));
    // Raw/truncated/odd frames.
    for raw in [
        vec![],
        vec![0],
        vec![0, 0],
        vec![0, 0, 0, 0],
        vec![0, 4, 0, 1, 1, 1],
        vec![0, 5, 0, 1, 1, 0, 0],
        vec![0x02, 0x01, 0, 1, 1, 1, 1],
        vec![0, 4, 0, 1, 2, 0xff],
        vec![0, 8, 0, 1, 1, 0, 2, 0, 80, 2],
        vec![0, 9, 0, 1, 2, 1, 2, 0, 80, 2, 0],
        vec![0, 12, 0, 1, 1, 1, 1, 0, 53, 1, 1, 2, 3, 4],
        vec![0, 4, 0, 1, 3, 0],
        vec![0, 12, 0, 1, 2, 1, 2, 0, 80, 2, 3, b'a', b'b', b'c'],
    ] {
        s.push(raw);
    }
    // End frame with the data bit set but no data section present.
    s.push(vec![0x00, 0x04, 0x00, 0x07, 0x03, 0x01, 0x00, 0x05]);
    s
}

fn vless_enc_parse_seeds() -> Vec<Vec<u8>> {
    let x_key = URL_SAFE_NO_PAD.encode(K32);
    let x_key2 = URL_SAFE_NO_PAD.encode([0x42u8; 32]);
    let seed64 = URL_SAFE_NO_PAD.encode([0x24u8; 64]);
    let ek = URL_SAFE_NO_PAD.encode([0x33u8; 1184]);
    let mut s: Vec<String> = vec![
        format!("mlkem768x25519plus.native.1rtt.{x_key}"),
        format!("mlkem768x25519plus.native.0rtt.{x_key}"),
        format!("mlkem768x25519plus.native.1rtt.{x_key}.{x_key2}"),
        format!("mlkem768x25519plus.native.1rtt.{ek}"),
        format!("mlkem768x25519plus.native.1rtt.{x_key}.{ek}.{x_key2}"),
        format!("mlkem768x25519plus.native.600s.{x_key}"),
        format!("mlkem768x25519plus.native.0s.{x_key}"),
        format!("mlkem768x25519plus.native.600-1200s.{seed64}"),
        format!("mlkem768x25519plus.native.1200-600s.{seed64}.{x_key}"),
        format!("mlkem768x25519plus.native.600s.{x_key}.100-111-1111.50-0-3333.75-0-111"),
        format!("mlkem768x25519plus.native.1rtt.{x_key}.100-111-1111.50-0-3333.75-0-111"),
        format!("mlkem768x25519plus.native.600s.{x_key}.100-35-35.50-0-0.75-0-0"),
        format!("mlkem768x25519plus.native.600s.{x_key}.100-65553-0"),
        format!("mlkem768x25519plus.native.600s.{x_key}.100-65554-0"),
        format!("mlkem768x25519plus.native.600s.{x_key}.100-65553-1"),
        format!("mlkem768x25519plus.native.600s.{x_key}.99-35-35"),
        format!("mlkem768x25519plus.native.600s.{x_key}.100-34-35"),
        format!("mlkem768x25519plus.native.600s.{x_key}.100-35-100.1-1-1.1-1-1.1-1-1"),
        format!("mlkem768x25519plus.native.600s.{x_key}.100-35-100.1-1-1.1-1-1.1-1-1.1-1-1"),
        format!("mlkem768x25519plus.native.600s.{x_key}.100-9223372036854775807-0"),
        format!("mlkem768x25519plus.native.600s.{x_key}.100-9223372036854775808-0"),
        format!("mlkem768x25519plus.native.600s.{x_key}.100--5-40"),
        format!("mlkem768x25519plus.native.600s.{x_key}.100-35-35-extra"),
        format!("mlkem768x25519plus.native.600s.{x_key}.100-35-35.."),
        format!("mlkem768x25519plus.native.600s.{x_key}.100-35"),
        format!("mlkem768x25519plus.native.600s.{x_key}.abcdefghijklmnopqrst"),
        format!(
            "mlkem768x25519plus.native.600s.{}",
            URL_SAFE_NO_PAD.encode([0u8; 31])
        ),
        format!(
            "mlkem768x25519plus.native.600s.{}",
            URL_SAFE_NO_PAD.encode([0u8; 33])
        ),
        format!(
            "mlkem768x25519plus.native.600s.{}",
            URL_SAFE_NO_PAD.encode([0u8; 1183])
        ),
        format!(
            "mlkem768x25519plus.native.600s.{}",
            URL_SAFE_NO_PAD.encode([0u8; 65])
        ),
        "mlkem768x25519plus.random.1rtt.aaaaaaaaaaaaaaaaaaaaaa".to_owned(),
        "mlkem768x25519plus.xorpub.600s.aaaaaaaaaaaaaaaaaaaaaa".to_owned(),
        "mlkem768x25519plus.native.600s".to_owned(),
        "mlkem768x25519plus.native.600s.aaaaaaaaaaaaaaaaaaaaaa".to_owned(),
        "mlkem768x25519plus.native.-600s.aaaaaaaaaaaaaaaaaaaaaa".to_owned(),
        "mlkem768x25519plus.native.600-1200-7s.aaaaaaaaaaaaaaaaaaaaaa".to_owned(),
        "mlkem768x25519plus.native.99999999999999999999s.aaaaaaaaaaaaaaaaaaaaaa".to_owned(),
        "mlkem768x25519plus.native.1rtt.aaaaaaaaaaaaaaaaaaaaaa".to_owned(),
        "mlkem768x25519plus.native.1rtt.".to_owned(),
        "none".to_owned(),
        String::new(),
        format!("mlkem768x25519plus.native.600s.{x_key}.{seed64}"),
    ];
    s.push(format!("mlkem768x25519plus.native.600s.{x_key}").repeat(8));
    s.push(format!(
        "mlkem768x25519plus.native.600s.{x_key}.\u{4e2d}\u{6587}padding"
    ));
    let mut out: Vec<Vec<u8>> = s.into_iter().map(String::into_bytes).collect();
    // Raw non-UTF-8 bytes exercising the lossy conversion path.
    out.push(vec![0xff, 0xfe, 0x00, b'.', b'n']);
    out
}

/// Seeds for a named target (empty when the name is unknown).
pub fn for_target(name: &str) -> Vec<Vec<u8>> {
    match name {
        "sniff" => sniff_seeds(),
        "http_framing" => http_framing_seeds(),
        "http_authority" => http_authority_seeds(),
        "address_targets" => address_targets_seeds(),
        "mux_read_frame" => mux_read_frame_seeds(),
        "vless_enc_parse" => vless_enc_parse_seeds(),
        _ => Vec::new(),
    }
}
