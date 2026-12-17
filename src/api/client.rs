//! Minimal gRPC-over-h2c client used by the `x-rust api` subcommands.
//!
//! It speaks the same unary calls as `xray api` against the API inbound
//! configured by the `api` section (`HandlerService`, `StatsService`,
//! `LoggerService`). Only the plaintext HTTP/2 (prior knowledge) transport is
//! supported, which is what Xray's API inbound uses.

use super::proto;
use anyhow::{bail, Context, Result};
use bytes::{Buf, Bytes, BytesMut};
use tokio::net::TcpStream;

pub const PATH_STATS_GET: &str = "/xray.app.stats.command.StatsService/GetStats";
pub const PATH_STATS_QUERY: &str = "/xray.app.stats.command.StatsService/QueryStats";
pub const PATH_STATS_SYS: &str = "/xray.app.stats.command.StatsService/GetSysStats";
pub const PATH_STATS_ONLINE: &str = "/xray.app.stats.command.StatsService/GetStatsOnline";
pub const PATH_STATS_ONLINE_IP_LIST: &str =
    "/xray.app.stats.command.StatsService/GetStatsOnlineIpList";
pub const PATH_ALL_ONLINE_USERS: &str = "/xray.app.stats.command.StatsService/GetAllOnlineUsers";
pub const PATH_USERS_STATS: &str = "/xray.app.stats.command.StatsService/GetUsersStats";
pub const PATH_ALTER_INBOUND: &str = "/xray.app.proxyman.command.HandlerService/AlterInbound";
pub const PATH_RESTART_LOGGER: &str = "/xray.app.log.command.LoggerService/RestartLogger";

const OPERATION_ADD_USER: &str = "type.googleapis.com/xray.app.proxyman.command.AddUserOperation";
const OPERATION_REMOVE_USER: &str =
    "type.googleapis.com/xray.app.proxyman.command.RemoveUserOperation";

/// One unary gRPC call result.
#[derive(Debug, Clone)]
pub struct GrpcReply {
    /// `grpc-status` from the trailers (0 = OK).
    pub status: u32,
    /// Decoded `grpc-message` when the call failed.
    pub message: String,
    /// Reply protobuf messages (normally one for a unary call).
    pub messages: Vec<Vec<u8>>,
}

impl GrpcReply {
    fn ensure_ok(&self) -> Result<()> {
        if self.status == 0 {
            return Ok(());
        }
        let reason = if self.message.is_empty() {
            String::new()
        } else {
            format!(": {}", self.message)
        };
        bail!("gRPC call failed with status {}{}", self.status, reason);
    }
}

/// Sends one unary request to the API at `server` (`host:port`) and returns
/// the reply. Connection and HTTP/2 errors are returned as `anyhow` errors;
/// gRPC-level failures are in [`GrpcReply::status`].
pub async fn call(server: &str, path: &str, message: &[u8]) -> Result<GrpcReply> {
    let tcp = TcpStream::connect(server)
        .await
        .with_context(|| format!("connect to the API at {server}"))?;
    let _ = tcp.set_nodelay(true);
    let (mut client, conn) = h2::client::handshake(tcp)
        .await
        .context("HTTP/2 handshake with the API failed")?;
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });
    let request = http::Request::builder()
        .method("POST")
        .uri(format!("http://{server}{path}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .context("build the gRPC request")?;
    let (response_fut, mut send) = client
        .send_request(request, false)
        .context("send the gRPC request")?;
    let mut frame = Vec::with_capacity(5 + message.len());
    frame.push(0);
    frame.extend_from_slice(&(message.len() as u32).to_be_bytes());
    frame.extend_from_slice(message);
    send.send_data(Bytes::from(frame), true)
        .context("send the gRPC request body")?;
    let response = response_fut.await.context("gRPC response headers")?;
    if response.status() != http::StatusCode::OK {
        conn_task.abort();
        bail!(
            "the API answered HTTP {} for {path} (is the port an x-rust API inbound?)",
            response.status()
        );
    }
    let mut body = response.into_body();
    let mut buf = BytesMut::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.context("read the gRPC response body")?;
        let received = chunk.len();
        buf.extend_from_slice(&chunk);
        let _ = body.flow_control().release_capacity(received);
    }
    let mut status = 0u32;
    let mut message = String::new();
    if let Some(trailers) = body.trailers().await.context("gRPC trailers")? {
        if let Some(value) = trailers.get("grpc-status").and_then(|v| v.to_str().ok()) {
            status = value.trim().parse::<u32>().unwrap_or(super::GRPC_INTERNAL);
        }
        if let Some(value) = trailers.get("grpc-message").and_then(|v| v.to_str().ok()) {
            message = percent_decode(value);
        }
    }
    let mut messages = Vec::new();
    while buf.len() >= 5 {
        let compressed = buf[0];
        let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
        if compressed != 0 {
            bail!("compressed gRPC responses are not supported");
        }
        if buf.len() < 5 + len {
            break;
        }
        buf.advance(5);
        messages.push(buf.split_to(len).to_vec());
    }
    conn_task.abort();
    Ok(GrpcReply {
        status,
        message,
        messages,
    })
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
            if let Ok(byte) = u8::from_str_radix(hex, 16) {
                out.push(byte);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `x-rust api statsquery`
pub async fn stats_query(server: &str, pattern: &str, reset: bool) -> Result<Vec<(String, u64)>> {
    let request = proto::encode_query_stats_request(pattern, reset);
    let reply = call(server, PATH_STATS_QUERY, &request).await?;
    reply.ensure_ok()?;
    let mut stats = Vec::new();
    for message in &reply.messages {
        stats.extend(proto::decode_stat_response(message).context("decode QueryStatsResponse")?);
    }
    Ok(stats)
}

/// `x-rust api statsget`
pub async fn stats_get(server: &str, name: &str, reset: bool) -> Result<u64> {
    let request = proto::encode_get_stats_request(name, reset);
    let reply = call(server, PATH_STATS_GET, &request).await?;
    reply.ensure_ok()?;
    let Some(message) = reply.messages.first() else {
        bail!("GetStats returned no message");
    };
    let stats = proto::decode_stat_response(message).context("decode GetStatsResponse")?;
    Ok(stats.first().map(|(_, value)| *value).unwrap_or(0))
}

/// `x-rust api statssys`
pub async fn stats_sys(server: &str) -> Result<u32> {
    let reply = call(server, PATH_STATS_SYS, &[]).await?;
    reply.ensure_ok()?;
    let Some(message) = reply.messages.first() else {
        bail!("GetSysStats returned no message");
    };
    proto::decode_sys_stats_uptime(message).context("decode SysStatsResponse")
}

/// `x-rust api statsonline <email>`: number of unique online IPs for a user.
pub async fn stats_online(server: &str, email: &str) -> Result<u64> {
    let name = crate::stats::user_online(email);
    let request = proto::encode_get_stats_request(&name, false);
    let reply = call(server, PATH_STATS_ONLINE, &request).await?;
    reply.ensure_ok()?;
    let Some(message) = reply.messages.first() else {
        bail!("GetStatsOnline returned no message");
    };
    let stats = proto::decode_stat_response(message).context("decode GetStatsOnline response")?;
    Ok(stats.first().map(|(_, value)| *value).unwrap_or(0))
}

/// `x-rust api statsonlineiplist <email>`: online IPs with last-seen times.
pub async fn stats_online_ip_list(server: &str, email: &str) -> Result<Vec<(String, i64)>> {
    let name = crate::stats::user_online(email);
    let request = proto::encode_get_stats_request(&name, false);
    let reply = call(server, PATH_STATS_ONLINE_IP_LIST, &request).await?;
    reply.ensure_ok()?;
    let Some(message) = reply.messages.first() else {
        bail!("GetStatsOnlineIpList returned no message");
    };
    let mut reader = proto::Reader::new(message);
    let mut ips = Vec::new();
    while let Some((field, wire)) = reader.next_field().context("decode online IP list")? {
        if field != 2 {
            continue;
        }
        let proto::WireValue::Bytes(entry) = wire else {
            continue;
        };
        let mut ip = String::new();
        let mut last_seen = 0i64;
        let mut inner = proto::Reader::new(entry);
        while let Some((field, wire)) = inner.next_field().context("decode online IP entry")? {
            match (field, wire) {
                (1, proto::WireValue::Bytes(bytes)) => {
                    ip = String::from_utf8_lossy(bytes).into_owned();
                }
                (2, proto::WireValue::Varint(v)) => last_seen = v as i64,
                _ => {}
            }
        }
        ips.push((ip, last_seen));
    }
    ips.sort();
    Ok(ips)
}

/// `x-rust api onlineusers`: users with at least one online IP.
pub async fn all_online_users(server: &str) -> Result<Vec<String>> {
    let reply = call(server, PATH_ALL_ONLINE_USERS, &[]).await?;
    reply.ensure_ok()?;
    let Some(message) = reply.messages.first() else {
        bail!("GetAllOnlineUsers returned no message");
    };
    let mut users = Vec::new();
    let mut reader = proto::Reader::new(message);
    while let Some((field, wire)) = reader.next_field().context("decode online users")? {
        if field == 1 {
            if let proto::WireValue::Bytes(bytes) = wire {
                users.push(String::from_utf8_lossy(bytes).into_owned());
            }
        }
    }
    users.sort();
    Ok(users)
}

/// `x-rust api usersstats [--include-traffic] [--reset]`: online users with
/// their IPs and (optionally) traffic counters.
pub async fn users_stats(
    server: &str,
    include_traffic: bool,
    reset: bool,
) -> Result<Vec<proto::UserStatEntry>> {
    let mut request = Vec::new();
    if include_traffic {
        proto::write_varint_field(1, 1, &mut request);
    }
    if reset {
        proto::write_varint_field(2, 1, &mut request);
    }
    let reply = call(server, PATH_USERS_STATS, &request).await?;
    reply.ensure_ok()?;
    let Some(message) = reply.messages.first() else {
        bail!("GetUsersStats returned no message");
    };
    let mut users = proto::decode_users_stats_response(message).context("decode GetUsersStats")?;
    users.sort_by(|a, b| a.email.cmp(&b.email));
    Ok(users)
}

/// `x-rust api restartlogger`
pub async fn restart_logger(server: &str) -> Result<()> {
    let reply = call(server, PATH_RESTART_LOGGER, &[]).await?;
    reply.ensure_ok()
}

/// `x-rust api adduser`: `protocol` is `vless`, `vmess`, `trojan` or
/// `shadowsocks`; `second` is the VLESS flow or the VMess/Shadowsocks setting.
pub async fn add_user(
    server: &str,
    tag: &str,
    email: &str,
    protocol: &str,
    credential: &str,
    second: Option<&str>,
) -> Result<()> {
    let (account_type, account) = proto::encode_account(protocol, credential, second);
    let user = proto::encode_user(email, 0, &account_type, &account);
    let operation = proto::encode_add_user_operation(&user);
    let request = proto::encode_alter_inbound_request(tag, OPERATION_ADD_USER, &operation);
    let reply = call(server, PATH_ALTER_INBOUND, &request).await?;
    reply.ensure_ok()
}

/// `x-rust api removeuser`
pub async fn remove_user(server: &str, tag: &str, email: &str) -> Result<()> {
    let operation = proto::encode_remove_user_operation(email);
    let request = proto::encode_alter_inbound_request(tag, OPERATION_REMOVE_USER, &operation);
    let reply = call(server, PATH_ALTER_INBOUND, &request).await?;
    reply.ensure_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_decoding_round_trips() {
        assert_eq!(percent_decode("not%20found"), "not found");
        assert_eq!(percent_decode("100%25"), "100%");
        assert_eq!(percent_decode("plain"), "plain");
        assert_eq!(percent_decode("bad%zz"), "bad%zz");
    }

    #[test]
    fn account_encoding_matches_decoder() {
        let (type_url, account) =
            proto::encode_account("vless", "uuid-here", Some("xtls-rprx-vision"));
        assert!(type_url.ends_with("xray.proxy.vless.Account"));
        let user = proto::encode_user("a@b", 0, &type_url, &account);
        let mut operation = Vec::new();
        proto::write_bytes_field(1, &user, &mut operation);
        let mut request = Vec::new();
        proto::write_string_field(1, "in", &mut request);
        proto::write_bytes_field(
            2,
            &proto::encode_any(
                "type.googleapis.com/xray.app.proxyman.command.AddUserOperation",
                &operation,
            ),
            &mut request,
        );
        let decoded = proto::decode_alter_inbound_request(&request).unwrap();
        assert_eq!(decoded.tag, "in");
        let proto::Operation::AddUser(add) = decoded.operation else {
            panic!("expected AddUser");
        };
        assert_eq!(add.email, "a@b");
        assert_eq!(add.secret, "uuid-here");
        assert_eq!(add.flow.as_deref(), Some("xtls-rprx-vision"));

        let operation = proto::encode_remove_user_operation("a@b");
        let request = proto::encode_alter_inbound_request(
            "in",
            "type.googleapis.com/xray.app.proxyman.command.RemoveUserOperation",
            &operation,
        );
        let decoded = proto::decode_alter_inbound_request(&request).unwrap();
        assert_eq!(
            decoded.operation,
            proto::Operation::RemoveUser(proto::RemoveUserRequest {
                email: "a@b".into()
            })
        );
    }

    #[test]
    fn stat_response_decoding_handles_zero_values() {
        let encoded = proto::encode_query_stats_response(&[
            ("user>>>a@b>>>traffic>>>uplink".into(), 0),
            ("user>>>a@b>>>traffic>>>downlink".into(), 77),
        ]);
        let stats = proto::decode_stat_response(&encoded).unwrap();
        assert_eq!(
            stats,
            vec![
                ("user>>>a@b>>>traffic>>>uplink".to_owned(), 0),
                ("user>>>a@b>>>traffic>>>downlink".to_owned(), 77),
            ]
        );
        assert!(proto::decode_stat_response(&[]).unwrap().is_empty());
        assert!(proto::decode_stat_response(&[0x0a, 0x05]).is_err());
    }
}
