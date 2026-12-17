//! Xray-compatible control-plane gRPC API (`api` config section).
//!
//! The API is served over plaintext HTTP/2 (h2c, prior knowledge) on the
//! inbound whose tag matches `api.tag` 鈥?in Xray that is a `dokodemo-door`
//! inbound. Implemented services, with the same paths, protobuf messages and
//! semantics as Xray-core:
//!
//! | Service | Method | Behaviour |
//! | --- | --- | --- |
//! | `xray.app.stats.command.StatsService` | `GetStats` | read one counter by name, optional reset |
//! | `xray.app.stats.command.StatsService` | `QueryStats` | counters whose name contains a pattern, optional reset |
//! | `xray.app.stats.command.StatsService` | `GetSysStats` | uptime only; Go runtime counters are zero |
//! | `xray.app.proxyman.command.HandlerService` | `AlterInbound` | `AddUserOperation` / `RemoveUserOperation` |
//! | `xray.app.log.command.LoggerService` | `RestartLogger` | reopen `log.access` / `log.error` |
//!
//! Anything else answers `UNIMPLEMENTED` with a readable `grpc-message`.
//! gRPC framing is the standard 5-byte prefix (compression flag + big-endian
//! length); requests are collected to one unary message per call, responses
//! are a single message followed by trailers.

pub mod client;
pub mod proto;

use crate::core::Instance;
use crate::protocol::users::{DynamicUser, UNSUPPORTED_INBOUND_PREFIX};
use anyhow::{bail, Context, Result};
use bytes::{Buf, Bytes, BytesMut};
use http::{HeaderValue, StatusCode};
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

pub const GRPC_OK: u32 = 0;
pub const GRPC_INVALID_ARGUMENT: u32 = 3;
pub const GRPC_NOT_FOUND: u32 = 5;
pub const GRPC_ALREADY_EXISTS: u32 = 6;
pub const GRPC_UNIMPLEMENTED: u32 = 12;
pub const GRPC_INTERNAL: u32 = 13;

/// Largest accepted unary request/response message.
const MAX_MESSAGE: usize = 4 * 1024 * 1024;

/// A gRPC status returned from the dispatcher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcError {
    pub code: u32,
    pub message: String,
}

impl GrpcError {
    pub fn new(code: u32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn unimplemented(message: impl Into<String>) -> Self {
        Self::new(GRPC_UNIMPLEMENTED, message)
    }

    fn invalid_argument(message: impl Into<String>) -> Self {
        Self::new(GRPC_INVALID_ARGUMENT, message)
    }
}

/// Runs the API accept loop until `shutdown` fires.
pub async fn serve(
    listener: TcpListener,
    instance: Arc<Instance>,
    services: Vec<String>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((tcp, peer)) => {
                        let _ = tcp.set_nodelay(true);
                        let instance = instance.clone();
                        let services = services.clone();
                        tokio::spawn(async move {
                            if let Err(e) = serve_connection(tcp, instance, services).await {
                                tracing::debug!(peer = %peer, error = %format!("{e:#}"), "API gRPC connection ended");
                            }
                        });
                    }
                    Err(e) => tracing::warn!("API listener accept failed: {e}"),
                }
            }
        }
    }
    Ok(())
}

async fn serve_connection(
    tcp: TcpStream,
    instance: Arc<Instance>,
    services: Vec<String>,
) -> Result<()> {
    let mut conn = h2::server::handshake(tcp)
        .await
        .context("API HTTP/2 handshake")?;
    while let Some(accepted) = conn.accept().await {
        let (request, respond) = accepted.context("API HTTP/2 request")?;
        let instance = instance.clone();
        let services = services.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_stream(request, respond, instance, services).await {
                tracing::debug!(error = %format!("{e:#}"), "API request ended");
            }
        });
    }
    Ok(())
}

async fn handle_stream(
    request: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    instance: Arc<Instance>,
    services: Vec<String>,
) -> Result<()> {
    let path = request.uri().path().to_owned();
    let mut body = request.into_body();
    let mut buf = BytesMut::new();
    let mut messages: Vec<Vec<u8>> = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.context("read gRPC request body")?;
        let received = chunk.len();
        buf.extend_from_slice(&chunk);
        let _ = body.flow_control().release_capacity(received);
        loop {
            if buf.len() < 5 {
                break;
            }
            let compressed = buf[0];
            let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
            if compressed != 0 {
                bail!("compressed gRPC requests are not supported");
            }
            if len > MAX_MESSAGE {
                bail!("gRPC request message too large: {len} bytes");
            }
            if buf.len() < 5 + len {
                break;
            }
            buf.advance(5);
            messages.push(buf.split_to(len).to_vec());
        }
    }
    let _ = body.trailers().await;
    if messages.is_empty() {
        // Unary methods with an empty request may legitimately be sent
        // without a data frame.
        messages.push(Vec::new());
    }

    let response = http::Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/grpc")
        .header("grpc-encoding", "identity")
        .body(())
        .expect("static gRPC response headers");
    let mut send = respond
        .send_response(response, false)
        .context("send gRPC response headers")?;

    let mut replies: Vec<Vec<u8>> = Vec::new();
    let mut failure: Option<GrpcError> = None;
    for message in &messages {
        match dispatch(&instance, &services, &path, message) {
            Ok(mut output) => replies.append(&mut output),
            Err(e) => {
                failure = Some(e);
                break;
            }
        }
    }
    match failure {
        None => {
            for reply in replies {
                let frame = grpc_frame(&reply);
                send_bytes(&mut send, &frame).await?;
            }
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", HeaderValue::from_static("0"));
            send.send_trailers(trailers)?;
        }
        Some(err) => {
            let mut trailers = http::HeaderMap::new();
            trailers.insert(
                "grpc-status",
                HeaderValue::from_str(&err.code.to_string())
                    .unwrap_or_else(|_| HeaderValue::from_static("13")),
            );
            if let Ok(value) = HeaderValue::from_str(&percent_encode(&err.message)) {
                trailers.insert("grpc-message", value);
            }
            send.send_trailers(trailers)?;
        }
    }
    Ok(())
}

/// Wraps one protobuf message in the 5-byte gRPC frame header.
fn grpc_frame(message: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(5 + message.len());
    frame.push(0);
    frame.extend_from_slice(&(message.len() as u32).to_be_bytes());
    frame.extend_from_slice(message);
    frame
}

/// Sends bytes while respecting HTTP/2 flow control.
async fn send_bytes(send: &mut h2::SendStream<Bytes>, data: &[u8]) -> Result<()> {
    if data.is_empty() {
        send.send_data(Bytes::new(), false)?;
        return Ok(());
    }
    let mut offset = 0usize;
    while offset < data.len() {
        if send.capacity() == 0 {
            send.reserve_capacity(16 * 1024);
            loop {
                match std::future::poll_fn(|cx| send.poll_capacity(cx)).await {
                    Some(Ok(_)) => {
                        if send.capacity() > 0 {
                            break;
                        }
                    }
                    Some(Err(e)) => return Err(e.into()),
                    None => bail!("gRPC stream closed before the response was written"),
                }
            }
        }
        let take = std::cmp::min(data.len() - offset, send.capacity());
        send.send_data(Bytes::copy_from_slice(&data[offset..offset + take]), false)?;
        offset += take;
    }
    Ok(())
}

/// gRPC `grpc-message` percent-encoding: everything outside printable ASCII
/// and `%` itself is escaped.
fn percent_encode(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    for byte in message.bytes() {
        match byte {
            b' '..=b'~' if byte != b'%' => out.push(byte as char),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// Dispatches one unary gRPC call. Returns the protobuf reply messages.
pub fn dispatch(
    instance: &Instance,
    services: &[String],
    path: &str,
    message: &[u8],
) -> Result<Vec<Vec<u8>>, GrpcError> {
    let trimmed = path.trim_start_matches('/');
    let Some((service, method)) = trimmed.split_once('/') else {
        return Err(GrpcError::unimplemented(format!(
            "unknown gRPC method path \"{path}\""
        )));
    };
    let service_name = service.rsplit('.').next().unwrap_or(service);
    if !services.iter().any(|s| s == service_name) {
        return Err(GrpcError::unimplemented(format!(
            "API service \"{service_name}\" is not enabled (check api.services; supported: HandlerService, LoggerService, StatsService)"
        )));
    }
    match (service_name, method) {
        ("StatsService", "GetStats") => stats_get(instance, message),
        ("StatsService", "QueryStats") => stats_query(instance, message),
        ("StatsService", "GetSysStats") => Ok(vec![proto::encode_sys_stats_response(
            instance.uptime_seconds(),
        )]),
        ("StatsService", "GetStatsOnline") => stats_online(instance, message),
        ("StatsService", "GetStatsOnlineIpList") => stats_online_ip_list(instance, message),
        ("StatsService", "GetAllOnlineUsers") => Ok(vec![proto::encode_all_online_users_response(
            &instance.stats().online_users(),
        )]),
        ("StatsService", "GetUsersStats") => stats_users_stats(instance, message),
        ("HandlerService", "AlterInbound") => handler_alter(instance, message),
        ("LoggerService", "RestartLogger") => {
            instance.logs().reopen();
            crate::accesslog::global().reopen();
            tracing::info!("log files reopened by LoggerService.RestartLogger");
            Ok(vec![Vec::new()])
        }
        (service, method) => Err(GrpcError::unimplemented(format!(
            "{service}/{method} is not implemented by this build"
        ))),
    }
}

fn stats_get(instance: &Instance, message: &[u8]) -> Result<Vec<Vec<u8>>, GrpcError> {
    let request = proto::decode_get_stats_request(message)
        .map_err(|e| GrpcError::invalid_argument(format!("{e:#}")))?;
    if request.name.is_empty() {
        return Err(GrpcError::invalid_argument(
            "GetStats requires a counter name",
        ));
    }
    match instance.stats().take(&request.name, request.reset) {
        Some(value) => Ok(vec![proto::encode_get_stats_response(&request.name, value)]),
        None => Err(GrpcError::new(
            GRPC_NOT_FOUND,
            format!("stat counter \"{}\" not found", request.name),
        )),
    }
}

fn stats_query(instance: &Instance, message: &[u8]) -> Result<Vec<Vec<u8>>, GrpcError> {
    let request = proto::decode_query_stats_request(message)
        .map_err(|e| GrpcError::invalid_argument(format!("{e:#}")))?;
    let values = instance.stats().query(&request.pattern, request.reset);
    Ok(vec![proto::encode_query_stats_response(&values)])
}

/// `StatsService.GetStatsOnline`: number of unique online IPs for one user
/// (`user>>>{email}>>>online`), like Xray's `GetOnlineMap(name).Count()`.
fn stats_online(instance: &Instance, message: &[u8]) -> Result<Vec<Vec<u8>>, GrpcError> {
    let request = proto::decode_get_stats_request(message)
        .map_err(|e| GrpcError::invalid_argument(format!("{e:#}")))?;
    if request.name.is_empty() {
        return Err(GrpcError::invalid_argument(
            "GetStatsOnline requires an online map name",
        ));
    }
    match instance.stats().online_count(&request.name) {
        Some(count) => Ok(vec![proto::encode_get_stats_response(
            &request.name,
            count as u64,
        )]),
        None => Err(GrpcError::new(
            GRPC_NOT_FOUND,
            format!("online map \"{}\" not found", request.name),
        )),
    }
}

/// `StatsService.GetStatsOnlineIpList`: IP list with last-seen timestamps.
fn stats_online_ip_list(instance: &Instance, message: &[u8]) -> Result<Vec<Vec<u8>>, GrpcError> {
    let request = proto::decode_get_stats_request(message)
        .map_err(|e| GrpcError::invalid_argument(format!("{e:#}")))?;
    if request.name.is_empty() {
        return Err(GrpcError::invalid_argument(
            "GetStatsOnlineIpList requires an online map name",
        ));
    }
    match instance.stats().online_ip_list(&request.name) {
        Some(entries) => {
            let ips: Vec<(String, i64)> =
                entries.into_iter().map(|e| (e.ip, e.last_seen)).collect();
            Ok(vec![proto::encode_online_ip_list_response(
                &request.name,
                &ips,
            )])
        }
        None => Err(GrpcError::new(
            GRPC_NOT_FOUND,
            format!("online map \"{}\" not found", request.name),
        )),
    }
}

/// `StatsService.GetUsersStats`: online users with their IPs and, when
/// requested, current traffic counters (reset clears them).
fn stats_users_stats(instance: &Instance, message: &[u8]) -> Result<Vec<Vec<u8>>, GrpcError> {
    let (include_traffic, reset) = proto::decode_get_users_stats_request(message)
        .map_err(|e| GrpcError::invalid_argument(format!("{e:#}")))?;
    let users = instance.stats().users_stats(include_traffic, reset);
    Ok(vec![proto::encode_users_stats_response(
        &users,
        include_traffic,
    )])
}

fn handler_alter(instance: &Instance, message: &[u8]) -> Result<Vec<Vec<u8>>, GrpcError> {
    let request = proto::decode_alter_inbound_request(message)
        .map_err(|e| GrpcError::invalid_argument(format!("{e:#}")))?;
    if request.tag.is_empty() {
        return Err(GrpcError::invalid_argument(
            "AlterInbound requires an inbound tag",
        ));
    }
    if !instance.has_inbound(&request.tag) {
        return Err(GrpcError::new(
            GRPC_NOT_FOUND,
            format!("inbound \"{}\" not found", request.tag),
        ));
    }
    match request.operation {
        proto::Operation::AddUser(add) => {
            let Some(store) = instance.user_store(&request.tag) else {
                return Err(no_user_store(&request.tag));
            };
            instance
                .validate_user_flow(&request.tag, add.flow.as_deref())
                .map_err(|e| GrpcError::invalid_argument(format!("{e:#}")))?;
            if store
                .user_emails(&request.tag)
                .iter()
                .any(|email| email == &add.email)
            {
                return Err(GrpcError::new(
                    GRPC_ALREADY_EXISTS,
                    format!(
                        "user \"{}\" already exists in inbound \"{}\"",
                        add.email, request.tag
                    ),
                ));
            }
            let user = DynamicUser {
                email: add.email,
                secret: add.secret,
                flow: add.flow,
                method: add.method,
            };
            store
                .add_user(&request.tag, &user)
                .map_err(|e| GrpcError::new(GRPC_INTERNAL, format!("{e:#}")))?;
            tracing::info!(
                inbound = %request.tag,
                email = %user.email,
                "user added through HandlerService.AlterInbound"
            );
            Ok(vec![Vec::new()])
        }
        proto::Operation::RemoveUser(remove) => {
            let Some(store) = instance.user_store(&request.tag) else {
                return Err(no_user_store(&request.tag));
            };
            if !store
                .user_emails(&request.tag)
                .iter()
                .any(|email| email == &remove.email)
            {
                return Err(GrpcError::new(
                    GRPC_NOT_FOUND,
                    format!(
                        "user \"{}\" not found in inbound \"{}\"",
                        remove.email, request.tag
                    ),
                ));
            }
            store
                .remove_user(&request.tag, &remove.email)
                .map_err(|e| GrpcError::new(GRPC_INTERNAL, format!("{e:#}")))?;
            tracing::info!(
                inbound = %request.tag,
                email = %remove.email,
                "user removed through HandlerService.AlterInbound"
            );
            Ok(vec![Vec::new()])
        }
        proto::Operation::Unknown(name) => Err(GrpcError::unimplemented(format!(
            "AlterInbound operation \"{name}\" is not supported by this build (supported: AddUserOperation, RemoveUserOperation)"
        ))),
    }
}

fn no_user_store(tag: &str) -> GrpcError {
    GrpcError::new(
        GRPC_UNIMPLEMENTED,
        format!(
            "inbound \"{tag}\" {UNSUPPORTED_INBOUND_PREFIX}: no UserStore implementation is registered for this protocol"
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::users::UserStore;
    use crate::stats::{user_downlink, user_uplink};
    use anyhow::anyhow;
    use std::sync::Mutex;

    /// Mock inbound credential table used to exercise `AlterInbound` without
    /// depending on any protocol inbound (P1/P3 implement `UserStore` on the
    /// real handlers; the API path is identical).
    #[derive(Default)]
    struct MockStore {
        users: Mutex<Vec<DynamicUser>>,
    }

    impl UserStore for MockStore {
        fn add_user(&self, _tag: &str, user: &DynamicUser) -> Result<()> {
            self.users
                .lock()
                .map_err(|_| anyhow!("mock store poisoned"))?
                .push(user.clone());
            Ok(())
        }

        fn remove_user(&self, _tag: &str, email: &str) -> Result<()> {
            let mut users = self
                .users
                .lock()
                .map_err(|_| anyhow!("mock store poisoned"))?;
            users.retain(|u| u.email != email);
            Ok(())
        }

        fn user_emails(&self, _tag: &str) -> Vec<String> {
            self.users
                .lock()
                .map(|users| users.iter().map(|u| u.email.clone()).collect())
                .unwrap_or_default()
        }
    }

    fn any(type_url: &str, value: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        proto::write_string_field(1, type_url, &mut buf);
        proto::write_bytes_field(2, value, &mut buf);
        buf
    }

    fn alter_add(tag: &str, email: &str, account_type: &str, account: &[u8]) -> Vec<u8> {
        let mut user = Vec::new();
        proto::write_varint_field(1, 0, &mut user);
        proto::write_string_field(2, email, &mut user);
        proto::write_bytes_field(3, &any(account_type, account), &mut user);
        let mut operation = Vec::new();
        proto::write_bytes_field(1, &user, &mut operation);
        let mut request = Vec::new();
        proto::write_string_field(1, tag, &mut request);
        proto::write_bytes_field(
            2,
            &any(
                "type.googleapis.com/xray.app.proxyman.command.AddUserOperation",
                &operation,
            ),
            &mut request,
        );
        request
    }

    fn alter_remove(tag: &str, email: &str) -> Vec<u8> {
        let mut operation = Vec::new();
        proto::write_string_field(1, email, &mut operation);
        let mut request = Vec::new();
        proto::write_string_field(1, tag, &mut request);
        proto::write_bytes_field(
            2,
            &any(
                "type.googleapis.com/xray.app.proxyman.command.RemoveUserOperation",
                &operation,
            ),
            &mut request,
        );
        request
    }

    fn get_stats(name: &str, reset: bool) -> Vec<u8> {
        let mut buf = Vec::new();
        proto::write_string_field(1, name, &mut buf);
        if reset {
            proto::write_varint_field(2, 1, &mut buf);
        }
        buf
    }

    fn query_stats(pattern: &str, reset: bool) -> Vec<u8> {
        let mut buf = Vec::new();
        proto::write_string_field(1, pattern, &mut buf);
        if reset {
            proto::write_varint_field(2, 1, &mut buf);
        }
        buf
    }

    /// Minimal h2 gRPC client used by the API tests (and reusable as a
    /// reference for manual verification with any HTTP/2 client).
    async fn grpc_call(port: u16, path: &str, message: &[u8]) -> Result<(u32, Vec<Vec<u8>>)> {
        let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
        let (mut client, conn) = h2::client::handshake(tcp).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let request = http::Request::builder()
            .method("POST")
            .uri(format!("http://127.0.0.1:{port}{path}"))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(())
            .unwrap();
        let (response_fut, mut send) = client.send_request(request, false)?;
        send.send_data(Bytes::from(grpc_frame(message)), true)?;
        let response = response_fut.await?;
        assert_eq!(response.status(), StatusCode::OK);
        let mut body = response.into_body();
        let mut buf = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk?;
            buf.extend_from_slice(&chunk);
            let _ = body.flow_control().release_capacity(chunk.len());
        }
        let trailers = body.trailers().await?;
        let status = trailers
            .and_then(|t| {
                t.get("grpc-status")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse::<u32>().ok())
            })
            .unwrap_or(0);
        let mut messages = Vec::new();
        let mut pos = 0usize;
        while pos + 5 <= buf.len() {
            let len = u32::from_be_bytes([buf[pos + 1], buf[pos + 2], buf[pos + 3], buf[pos + 4]])
                as usize;
            pos += 5;
            if pos + len > buf.len() {
                break;
            }
            messages.push(buf[pos..pos + len].to_vec());
            pos += len;
        }
        Ok((status, messages))
    }

    fn decode_stat(message: &[u8]) -> (String, u64) {
        let stats = decode_stats(message);
        stats
            .into_iter()
            .next()
            .expect("response carries at least one Stat")
    }

    /// Decodes the repeated `Stat stat = 1` entries of a GetStatsResponse or
    /// QueryStatsResponse.
    fn decode_stats(message: &[u8]) -> Vec<(String, u64)> {
        let mut stats = Vec::new();
        let mut reader = proto::Reader::new(message);
        while let Some((field, wire)) = reader.next_field().unwrap() {
            assert_eq!(field, 1);
            let proto::WireValue::Bytes(stat) = wire else {
                panic!("expected stat message");
            };
            stats.push(decode_single_stat(stat));
        }
        stats
    }

    fn decode_single_stat(stat: &[u8]) -> (String, u64) {
        let mut inner = proto::Reader::new(stat);
        let (_, name) = inner.next_field().unwrap().unwrap();
        let proto::WireValue::Bytes(name) = name else {
            panic!("expected name");
        };
        let name = String::from_utf8_lossy(name).into_owned();
        let value = match inner.next_field().unwrap() {
            Some((_, proto::WireValue::Varint(v))) => v,
            _ => 0,
        };
        (name, value)
    }

    async fn start_api_instance(
        access_log: Option<&str>,
    ) -> Result<(Arc<Instance>, crate::core::Running, u16)> {
        let mut log = serde_json::json!({"loglevel": "warning"});
        if let Some(path) = access_log {
            log["access"] = serde_json::json!(path);
        }
        let cfg: crate::config::Config = serde_json::from_value(serde_json::json!({
            "log": log,
            "api": {
                "tag": "api",
                "services": ["HandlerService", "LoggerService", "StatsService"]
            },
            "stats": {},
            "inbounds": [
                {"tag": "api", "listen": "127.0.0.1", "port": 0, "protocol": "dokodemo-door", "settings": {"address": "127.0.0.1"}},
                {"tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "socks", "settings": {}}
            ],
            "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]
        }))?;
        let instance = Arc::new(Instance::from_config(cfg)?);
        let running = instance.clone().start().await?;
        let api_port = running.addrs[0].port();
        Ok((instance, running, api_port))
    }

    const STATS_GET: &str = "/xray.app.stats.command.StatsService/GetStats";
    const STATS_QUERY: &str = "/xray.app.stats.command.StatsService/QueryStats";
    const STATS_SYS: &str = "/xray.app.stats.command.StatsService/GetSysStats";
    const ALTER: &str = "/xray.app.proxyman.command.HandlerService/AlterInbound";
    const RESTART: &str = "/xray.app.log.command.LoggerService/RestartLogger";

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stats_service_reads_user_counters_and_resets() -> Result<()> {
        let (instance, running, port) = start_api_instance(None).await?;
        let uplink = user_uplink("alice@example.com");
        let downlink = user_downlink("alice@example.com");
        instance.stats().add(&uplink, 1234);
        instance.stats().add(&downlink, 4321);

        let (status, replies) = grpc_call(port, STATS_GET, &get_stats(&uplink, false)).await?;
        assert_eq!(status, GRPC_OK);
        assert_eq!(decode_stat(&replies[0]), (uplink.clone(), 1234));

        let (status, replies) = grpc_call(port, STATS_GET, &get_stats(&uplink, true)).await?;
        assert_eq!(status, GRPC_OK);
        assert_eq!(decode_stat(&replies[0]), (uplink.clone(), 1234));
        // Reset took effect: the counter is now zero.
        let (status, replies) = grpc_call(port, STATS_GET, &get_stats(&uplink, false)).await?;
        assert_eq!(status, GRPC_OK);
        assert_eq!(decode_stat(&replies[0]).1, 0);

        let (status, replies) = grpc_call(
            port,
            STATS_QUERY,
            &query_stats("user>>>alice@example.com", false),
        )
        .await?;
        assert_eq!(status, GRPC_OK);
        let stats: Vec<(String, u64)> = replies.iter().flat_map(|m| decode_stats(m)).collect();
        assert_eq!(stats, vec![(downlink.clone(), 4321), (uplink.clone(), 0),]);

        let (status, replies) = grpc_call(
            port,
            STATS_GET,
            &get_stats("user>>>nobody>>>traffic>>>uplink", false),
        )
        .await?;
        assert_eq!(status, GRPC_NOT_FOUND);
        assert!(replies.is_empty());

        let (status, _) = grpc_call(port, STATS_SYS, &[]).await?;
        assert_eq!(status, GRPC_OK);
        running.shutdown().await;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn alter_inbound_adds_and_removes_users_live() -> Result<()> {
        let (instance, running, port) = start_api_instance(None).await?;
        let store = Arc::new(MockStore::default());
        instance.register_user_store("in", store.clone())?;

        // Before any UserStore exists on the real protocol inbounds the API
        // answers UNIMPLEMENTED for them.
        let mut account = Vec::new();
        proto::write_string_field(1, "00112233-4455-6677-8899-aabbccddeeff", &mut account);
        let (status, _) = grpc_call(
            port,
            ALTER,
            &alter_add(
                "api",
                "x@example.com",
                "type.googleapis.com/xray.proxy.vless.Account",
                &account,
            ),
        )
        .await?;
        assert_eq!(status, GRPC_UNIMPLEMENTED);

        let (status, _) = grpc_call(
            port,
            ALTER,
            &alter_add(
                "in",
                "alice@example.com",
                "type.googleapis.com/xray.proxy.vless.Account",
                &account,
            ),
        )
        .await?;
        assert_eq!(status, GRPC_OK);
        assert_eq!(
            store.user_emails("in"),
            vec!["alice@example.com".to_owned()]
        );
        assert_eq!(
            store.users.lock().unwrap()[0],
            DynamicUser {
                email: "alice@example.com".into(),
                secret: "00112233-4455-6677-8899-aabbccddeeff".into(),
                flow: None,
                method: None,
            }
        );

        // Adding the same email again is rejected.
        let (status, _) = grpc_call(
            port,
            ALTER,
            &alter_add(
                "in",
                "alice@example.com",
                "type.googleapis.com/xray.proxy.vless.Account",
                &account,
            ),
        )
        .await?;
        assert_eq!(status, GRPC_ALREADY_EXISTS);

        let (status, _) = grpc_call(port, ALTER, &alter_remove("in", "alice@example.com")).await?;
        assert_eq!(status, GRPC_OK);
        assert!(store.user_emails("in").is_empty());

        // Removing a user that does not exist reports NOT_FOUND; an unknown
        // inbound tag does too.
        let (status, _) = grpc_call(port, ALTER, &alter_remove("in", "alice@example.com")).await?;
        assert_eq!(status, GRPC_NOT_FOUND);
        let (status, _) = grpc_call(port, ALTER, &alter_remove("missing", "a@b")).await?;
        assert_eq!(status, GRPC_NOT_FOUND);

        running.shutdown().await;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn restart_logger_reopens_the_access_file() -> Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "x-rust-api-logger-{}-{}",
            std::process::id(),
            crate::accesslog::timestamp_now().replace(['/', ' ', ':'], "-")
        ));
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("access.log");
        let (instance, running, port) = start_api_instance(Some(&path.to_string_lossy())).await?;

        instance.logs().log_access("first line");
        assert_eq!(std::fs::read_to_string(&path)?, "first line\n");

        // Simulate logrotate moving the file away, then ask the API to
        // restart the logger.
        std::fs::rename(&path, dir.join("access.log.1"))?;
        let (status, _) = grpc_call(port, RESTART, &[]).await?;
        assert_eq!(status, GRPC_OK);
        instance.logs().log_access("second line");
        assert_eq!(std::fs::read_to_string(&path)?, "second line\n");
        assert_eq!(
            std::fs::read_to_string(dir.join("access.log.1"))?,
            "first line\n"
        );

        // An unknown service/method is UNIMPLEMENTED rather than a hang.
        let (status, _) = grpc_call(
            port,
            "/xray.app.proxyman.command.HandlerService/ListInbounds",
            &[],
        )
        .await?;
        assert_eq!(status, GRPC_UNIMPLEMENTED);
        let (status, _) = grpc_call(port, "/unknown.Service/Nope", &[]).await?;
        assert_eq!(status, GRPC_UNIMPLEMENTED);

        running.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn disabled_services_answer_unimplemented() -> Result<()> {
        let cfg: crate::config::Config = serde_json::from_value(serde_json::json!({
            "log": {"loglevel": "warning"},
            "api": {"tag": "api", "services": ["StatsService"]},
            "stats": {},
            "inbounds": [
                {"tag": "api", "listen": "127.0.0.1", "port": 0, "protocol": "dokodemo-door", "settings": {}},
                {"tag": "in", "listen": "127.0.0.1", "port": 0, "protocol": "socks", "settings": {}}
            ],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        }))?;
        let instance = Arc::new(Instance::from_config(cfg)?);
        let running = instance.clone().start().await?;
        let port = running.addrs[0].port();

        let (status, _) = grpc_call(port, RESTART, &[]).await?;
        assert_eq!(status, GRPC_UNIMPLEMENTED);
        let (status, _) = grpc_call(port, STATS_QUERY, &query_stats("", false)).await?;
        assert_eq!(status, GRPC_OK);

        running.shutdown().await;
        Ok(())
    }

    #[test]
    fn grpc_message_percent_encoding() {
        // Printable ASCII other than '%' is passed through, as the gRPC spec
        // prescribes; '%' and non-ASCII bytes are percent-encoded.
        assert_eq!(percent_encode("not found"), "not found");
        assert_eq!(percent_encode("100%"), "100%25");
        assert_eq!(percent_encode("ok"), "ok");
        assert_eq!(percent_encode("a\nb"), "a%0Ab");
    }
}
