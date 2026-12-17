//! Hand-rolled protobuf codec for the Xray control-plane gRPC messages.
//!
//! Only the messages used by `HandlerService.AlterInbound`,
//! `StatsService.GetStats/QueryStats/GetSysStats` and
//! `LoggerService.RestartLogger` are modelled. Field numbers and wire types
//! follow the upstream `xray.app.proxyman.command`, `xray.app.stats.command`,
//! `xray.app.log.command` and `xray.common.protocol` protos so real Xray
//! clients (`xray api`, XrayR-rs, grpcurl with the published descriptors)
//! interoperate without a generated-code dependency.

use anyhow::{bail, Context, Result};

// ---------------------------------------------------------------------------
// Wire primitives
// ---------------------------------------------------------------------------

pub fn write_varint(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn write_tag(field: u32, wire: u8, out: &mut Vec<u8>) {
    write_varint(((field as u64) << 3) | u64::from(wire), out);
}

pub fn write_bytes_field(field: u32, bytes: &[u8], out: &mut Vec<u8>) {
    write_tag(field, 2, out);
    write_varint(bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

pub fn write_string_field(field: u32, value: &str, out: &mut Vec<u8>) {
    write_bytes_field(field, value.as_bytes(), out);
}

pub fn write_varint_field(field: u32, value: u64, out: &mut Vec<u8>) {
    write_tag(field, 0, out);
    write_varint(value, out);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireValue<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    Fixed32(u32),
    Fixed64(u64),
}

/// Minimal protobuf wire reader: yields `(field_number, value)` pairs and
/// rejects truncated or malformed input.
pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn read_varint(&mut self) -> Result<u64> {
        let mut value = 0u64;
        for shift in (0..64).step_by(7) {
            let byte = *self
                .data
                .get(self.pos)
                .context("truncated protobuf varint")?;
            self.pos += 1;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        bail!("protobuf varint is too long")
    }

    pub fn next_field(&mut self) -> Result<Option<(u32, WireValue<'a>)>> {
        if self.pos >= self.data.len() {
            return Ok(None);
        }
        let key = self.read_varint()?;
        let field = (key >> 3) as u32;
        let wire = (key & 7) as u8;
        let value = match wire {
            0 => WireValue::Varint(self.read_varint()?),
            1 => {
                let end = self.pos + 8;
                let bytes = self
                    .data
                    .get(self.pos..end)
                    .context("truncated protobuf fixed64")?;
                self.pos = end;
                WireValue::Fixed64(u64::from_le_bytes(bytes.try_into().unwrap()))
            }
            2 => {
                let len = self.read_varint()? as usize;
                let end = self
                    .pos
                    .checked_add(len)
                    .context("protobuf length overflow")?;
                let bytes = self
                    .data
                    .get(self.pos..end)
                    .context("truncated protobuf field")?;
                self.pos = end;
                WireValue::Bytes(bytes)
            }
            5 => {
                let end = self.pos + 4;
                let bytes = self
                    .data
                    .get(self.pos..end)
                    .context("truncated protobuf fixed32")?;
                self.pos = end;
                WireValue::Fixed32(u32::from_le_bytes(bytes.try_into().unwrap()))
            }
            other => bail!("unsupported protobuf wire type {other}"),
        };
        Ok(Some((field, value)))
    }
}

fn string_value(value: WireValue<'_>) -> Option<String> {
    match value {
        WireValue::Bytes(bytes) => Some(String::from_utf8_lossy(bytes).into_owned()),
        _ => None,
    }
}

fn varint_value(value: WireValue<'_>) -> Option<u64> {
    match value {
        WireValue::Varint(v) => Some(v),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// StatsService
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct GetStatsRequest {
    pub name: String,
    pub reset: bool,
}

pub fn decode_get_stats_request(data: &[u8]) -> Result<GetStatsRequest> {
    let mut request = GetStatsRequest::default();
    let mut reader = Reader::new(data);
    while let Some((field, value)) = reader.next_field()? {
        match field {
            1 => {
                if let Some(name) = string_value(value) {
                    request.name = name;
                }
            }
            2 => {
                if let Some(reset) = varint_value(value) {
                    request.reset = reset != 0;
                }
            }
            _ => {}
        }
    }
    Ok(request)
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct QueryStatsRequest {
    /// Xray matches counter names by substring; empty matches everything.
    pub pattern: String,
    pub reset: bool,
}

pub fn decode_query_stats_request(data: &[u8]) -> Result<QueryStatsRequest> {
    let mut request = QueryStatsRequest::default();
    let mut reader = Reader::new(data);
    while let Some((field, value)) = reader.next_field()? {
        match field {
            1 => {
                if let Some(pattern) = string_value(value) {
                    request.pattern = pattern;
                }
            }
            2 => {
                if let Some(reset) = varint_value(value) {
                    request.reset = reset != 0;
                }
            }
            _ => {}
        }
    }
    Ok(request)
}

/// `Stat { string name = 1; int64 value = 2; }`
fn encode_stat(name: &str, value: u64, out: &mut Vec<u8>) {
    write_string_field(1, name, out);
    if value != 0 {
        write_varint_field(2, value, out);
    }
}

/// `GetStatsResponse { Stat stat = 1; }`
pub fn encode_get_stats_response(name: &str, value: u64) -> Vec<u8> {
    let mut stat = Vec::new();
    encode_stat(name, value, &mut stat);
    let mut out = Vec::new();
    write_bytes_field(1, &stat, &mut out);
    out
}

/// `QueryStatsResponse { repeated Stat stat = 1; }`
pub fn encode_query_stats_response(stats: &[(String, u64)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, value) in stats {
        let mut stat = Vec::new();
        encode_stat(name, *value, &mut stat);
        write_bytes_field(1, &stat, &mut out);
    }
    out
}

/// `SysStatsResponse`: only `Uptime` (field 10) is meaningful in this build;
/// Go runtime counters are left at their zero defaults.
pub fn encode_sys_stats_response(uptime_seconds: u32) -> Vec<u8> {
    let mut out = Vec::new();
    // Numeric field 10 has the lower camel case name `Uptime` in Xray's proto.
    write_varint_field(10, u64::from(uptime_seconds), &mut out);
    out
}

// ---------------------------------------------------------------------------
// Online-user StatsService extensions (Xray-core v26 command.proto)
// ---------------------------------------------------------------------------

/// `GetStatsOnlineIpListResponse { string name = 1; map<string, int64> ips = 2; }`
///
/// The `ips` map is encoded as repeated map entries `{ key = 1, value = 2 }`
/// (protobuf map wire format). Entries are emitted sorted by IP for a
/// deterministic reply.
pub fn encode_online_ip_list_response(name: &str, ips: &[(String, i64)]) -> Vec<u8> {
    let mut out = Vec::new();
    write_string_field(1, name, &mut out);
    let mut sorted: Vec<&(String, i64)> = ips.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    for (ip, last_seen) in sorted {
        let mut entry = Vec::new();
        write_string_field(1, ip, &mut entry);
        if *last_seen != 0 {
            write_varint_field(2, *last_seen as u64, &mut entry);
        }
        write_bytes_field(2, &entry, &mut out);
    }
    out
}

/// `GetAllOnlineUsersResponse { repeated string users = 1; }`
pub fn encode_all_online_users_response(users: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    for user in users {
        write_string_field(1, user, &mut out);
    }
    out
}

/// `GetUsersStatsRequest { bool include_traffic = 1; bool reset = 2; }`
pub fn decode_get_users_stats_request(data: &[u8]) -> Result<(bool, bool)> {
    let mut include_traffic = false;
    let mut reset = false;
    let mut reader = Reader::new(data);
    while let Some((field, value)) = reader.next_field()? {
        match (field, value) {
            (1, WireValue::Varint(v)) => include_traffic = v != 0,
            (2, WireValue::Varint(v)) => reset = v != 0,
            _ => {}
        }
    }
    Ok((include_traffic, reset))
}

/// One `UserStat { string email = 1; repeated OnlineIPEntry ips = 2;
/// TrafficUserStat traffic = 3; }` decoded from a reply.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserStatEntry {
    pub email: String,
    pub ips: Vec<(String, i64)>,
    pub uplink: u64,
    pub downlink: u64,
}

/// `GetUsersStatsResponse { repeated UserStat users = 1; }`
pub fn decode_users_stats_response(data: &[u8]) -> Result<Vec<UserStatEntry>> {
    let mut users = Vec::new();
    let mut reader = Reader::new(data);
    while let Some((field, wire)) = reader.next_field()? {
        if field != 1 {
            continue;
        }
        let WireValue::Bytes(user) = wire else {
            continue;
        };
        let mut entry = UserStatEntry::default();
        let mut inner = Reader::new(user);
        while let Some((field, wire)) = inner.next_field()? {
            match (field, wire) {
                (1, WireValue::Bytes(bytes)) => {
                    entry.email = String::from_utf8_lossy(bytes).into_owned();
                }
                (2, WireValue::Bytes(ip_bytes)) => {
                    let mut ip = String::new();
                    let mut last_seen = 0i64;
                    let mut ip_reader = Reader::new(ip_bytes);
                    while let Some((field, wire)) = ip_reader.next_field()? {
                        match (field, wire) {
                            (1, WireValue::Bytes(bytes)) => {
                                ip = String::from_utf8_lossy(bytes).into_owned();
                            }
                            (2, WireValue::Varint(v)) => last_seen = v as i64,
                            _ => {}
                        }
                    }
                    entry.ips.push((ip, last_seen));
                }
                (3, WireValue::Bytes(traffic)) => {
                    let mut traffic_reader = Reader::new(traffic);
                    while let Some((field, wire)) = traffic_reader.next_field()? {
                        match (field, wire) {
                            (1, WireValue::Varint(v)) => entry.uplink = v,
                            (2, WireValue::Varint(v)) => entry.downlink = v,
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        users.push(entry);
    }
    Ok(users)
}

/// Encodes `GetUsersStatsResponse`. `Traffic` is only present when
/// `include_traffic` is true (Xray's `GetUsersStatsRequest.include_traffic`).
pub fn encode_users_stats_response(
    users: &[crate::stats::UserOnlineStat],
    include_traffic: bool,
) -> Vec<u8> {
    let mut out = Vec::new();
    for user in users {
        let mut body = Vec::new();
        write_string_field(1, &user.email, &mut body);
        for ip in &user.ips {
            let mut entry = Vec::new();
            write_string_field(1, &ip.ip, &mut entry);
            if ip.last_seen != 0 {
                write_varint_field(2, ip.last_seen as u64, &mut entry);
            }
            write_bytes_field(2, &entry, &mut body);
        }
        if include_traffic {
            let mut traffic = Vec::new();
            if user.uplink != 0 {
                write_varint_field(1, user.uplink, &mut traffic);
            }
            if user.downlink != 0 {
                write_varint_field(2, user.downlink, &mut traffic);
            }
            // Xray always sets Traffic when include_traffic is true, even
            // when both counters are zero (an empty TrafficUserStat).
            write_bytes_field(3, &traffic, &mut body);
        }
        write_bytes_field(1, &body, &mut out);
    }
    out
}

// ---------------------------------------------------------------------------
// Request encoders and response decoders used by the `x-rust api` CLI
// ---------------------------------------------------------------------------

pub fn encode_get_stats_request(name: &str, reset: bool) -> Vec<u8> {
    let mut out = Vec::new();
    write_string_field(1, name, &mut out);
    if reset {
        write_varint_field(2, 1, &mut out);
    }
    out
}

pub fn encode_query_stats_request(pattern: &str, reset: bool) -> Vec<u8> {
    let mut out = Vec::new();
    write_string_field(1, pattern, &mut out);
    if reset {
        write_varint_field(2, 1, &mut out);
    }
    out
}

/// `google.protobuf.Any { type_url = 1; value = 2; }`
pub fn encode_any(type_url: &str, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    write_string_field(1, type_url, &mut out);
    write_bytes_field(2, value, &mut out);
    out
}

/// `AlterInboundRequest { string tag = 1; google.protobuf.Any operation = 2; }`
pub fn encode_alter_inbound_request(
    tag: &str,
    operation_type_url: &str,
    operation_value: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    write_string_field(1, tag, &mut out);
    write_bytes_field(
        2,
        &encode_any(operation_type_url, operation_value),
        &mut out,
    );
    out
}

/// `xray.common.protocol.User { uint32 level = 1; string email = 2; Any account = 3; }`
pub fn encode_user(
    email: &str,
    level: u32,
    account_type_url: &str,
    account_value: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    if level != 0 {
        write_varint_field(1, u64::from(level), &mut out);
    }
    write_string_field(2, email, &mut out);
    write_bytes_field(3, &encode_any(account_type_url, account_value), &mut out);
    out
}

/// `AddUserOperation { xray.common.protocol.User user = 1; }`
pub fn encode_add_user_operation(user: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    write_bytes_field(1, user, &mut out);
    out
}

/// `RemoveUserOperation { string email = 1; }`
pub fn encode_remove_user_operation(email: &str) -> Vec<u8> {
    let mut out = Vec::new();
    write_string_field(1, email, &mut out);
    out
}

/// Encodes an account protobuf of the given protocol. Field 1 is always the
/// credential (`id` for VLESS/VMess, `password` for Trojan/Shadowsocks);
/// field 2 is `flow` for VLESS and the cipher/security setting otherwise.
pub fn encode_account(protocol: &str, credential: &str, second: Option<&str>) -> (String, Vec<u8>) {
    let type_url = match protocol {
        "vless" => "type.googleapis.com/xray.proxy.vless.Account",
        "vmess" => "type.googleapis.com/xray.proxy.vmess.Account",
        "trojan" => "type.googleapis.com/xray.proxy.trojan.Account",
        "shadowsocks" => "type.googleapis.com/xray.proxy.shadowsocks.Account",
        _ => "type.googleapis.com/xray.proxy.vless.Account",
    };
    let mut account = Vec::new();
    write_string_field(1, credential, &mut account);
    if let Some(second) = second {
        if !second.is_empty() {
            write_string_field(2, second, &mut account);
        }
    }
    (type_url.to_owned(), account)
}

/// Decodes `GetStatsResponse` / `QueryStatsResponse` (`repeated Stat stat = 1`).
pub fn decode_stat_response(data: &[u8]) -> Result<Vec<(String, u64)>> {
    let mut stats = Vec::new();
    let mut reader = Reader::new(data);
    while let Some((field, wire)) = reader.next_field()? {
        if field != 1 {
            continue;
        }
        let WireValue::Bytes(stat) = wire else {
            continue;
        };
        let mut name = String::new();
        let mut value = 0u64;
        let mut inner = Reader::new(stat);
        while let Some((field, wire)) = inner.next_field()? {
            match (field, wire) {
                (1, WireValue::Bytes(bytes)) => name = String::from_utf8_lossy(bytes).into_owned(),
                (2, WireValue::Varint(v)) => value = v,
                _ => {}
            }
        }
        if !name.is_empty() {
            stats.push((name, value));
        }
    }
    Ok(stats)
}

/// Decodes `SysStatsResponse.Uptime` (field 10).
pub fn decode_sys_stats_uptime(data: &[u8]) -> Result<u32> {
    let mut uptime = 0u32;
    let mut reader = Reader::new(data);
    while let Some((field, wire)) = reader.next_field()? {
        if field == 10 {
            if let WireValue::Varint(v) = wire {
                uptime = u32::try_from(v).unwrap_or(u32::MAX);
            }
        }
    }
    Ok(uptime)
}

// ---------------------------------------------------------------------------
// HandlerService
// ---------------------------------------------------------------------------

/// One dynamically added user decoded from `AddUserOperation`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddUserRequest {
    pub email: String,
    pub level: u32,
    /// Fully qualified account type from the `Any` URL, e.g.
    /// `xray.proxy.vless.Account`.
    pub account_type: String,
    pub secret: String,
    pub flow: Option<String>,
    pub method: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoveUserRequest {
    pub email: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Operation {
    AddUser(AddUserRequest),
    RemoveUser(RemoveUserRequest),
    /// Unknown protobuf `Any` type: the caller gets `UNIMPLEMENTED`.
    Unknown(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlterInboundRequest {
    pub tag: String,
    pub operation: Operation,
}

fn any_type_name(type_url: &str) -> &str {
    type_url.rsplit(['/', '.']).next().unwrap_or(type_url)
}

/// Decodes `google.protobuf.Any { type_url = 1; value = 2; }`.
fn decode_any(data: &[u8]) -> Result<(String, Vec<u8>)> {
    let mut type_url = String::new();
    let mut value = Vec::new();
    let mut reader = Reader::new(data);
    while let Some((field, wire)) = reader.next_field()? {
        match (field, wire) {
            (1, WireValue::Bytes(bytes)) => type_url = String::from_utf8_lossy(bytes).into_owned(),
            (2, WireValue::Bytes(bytes)) => value = bytes.to_vec(),
            _ => {}
        }
    }
    Ok((type_url, value))
}

/// `xray.common.protocol.User { uint32 level = 1; string email = 2; Any account = 3; }`
fn decode_user(data: &[u8]) -> Result<(String, u32, String, Vec<u8>)> {
    let mut email = String::new();
    let mut level = 0u32;
    let mut account_type = String::new();
    let mut account_value = Vec::new();
    let mut reader = Reader::new(data);
    while let Some((field, wire)) = reader.next_field()? {
        match (field, wire) {
            (1, WireValue::Varint(v)) => level = u32::try_from(v).unwrap_or(u32::MAX),
            (2, WireValue::Bytes(bytes)) => email = String::from_utf8_lossy(bytes).into_owned(),
            (3, WireValue::Bytes(bytes)) => {
                let (type_url, value) = decode_any(bytes)?;
                account_type = type_url;
                account_value = value;
            }
            _ => {}
        }
    }
    Ok((email, level, account_type, account_value))
}

/// Decodes a protocol account protobuf. Every Xray account starts with
/// `string <credential> = 1` (VLESS/VMess `id`, Trojan/Shadowsocks
/// `password`). Field 2 is `flow` for VLESS, `security` for VMess and has no
/// meaning for the others; it is surfaced as `flow` for VLESS accounts and as
/// `method` otherwise.
fn decode_account(
    type_url: &str,
    value: &[u8],
) -> Result<(String, Option<String>, Option<String>)> {
    let mut secret = String::new();
    let mut second: Option<String> = None;
    let mut cipher_type: Option<u64> = None;
    let mut reader = Reader::new(value);
    while let Some((field, wire)) = reader.next_field()? {
        match (field, wire) {
            (1, WireValue::Bytes(bytes)) => secret = String::from_utf8_lossy(bytes).into_owned(),
            (2, WireValue::Bytes(bytes)) => {
                second = Some(String::from_utf8_lossy(bytes).into_owned())
            }
            (2, WireValue::Varint(value)) => cipher_type = Some(value),
            _ => {}
        }
    }
    if secret.is_empty() {
        bail!("account protobuf \"{type_url}\" has no credential in field 1");
    }
    let is_vless = type_url.contains("vless");
    let is_shadowsocks_2022 = type_url.contains("shadowsocks_2022");
    let is_shadowsocks = type_url.contains("shadowsocks");
    let (flow, method) = if is_vless {
        (second, None)
    } else if is_shadowsocks_2022 {
        // `xray.proxy.shadowsocks_2022.User { string key = 1; string email = 2;
        // int32 level = 3; }`: field 2 is the email, not a cipher name.
        (None, None)
    } else if is_shadowsocks {
        // `xray.proxy.shadowsocks.Account { string password = 1;
        // CipherType cipher_type = 2; bool iv_check = 3; }`: map the enum to a
        // method name. A cipher_type that is explicitly present but not an
        // AEAD-2017 method is rejected instead of silently using another
        // cipher (which would authenticate a user for a different method).
        match cipher_type {
            Some(value) => (
                None,
                Some(shadowsocks_method_from_cipher_type(value).with_context(|| {
                    format!(
                        "shadowsocks account cipher_type {value} is not supported (expected 5-8: AEAD-2017)"
                    )
                })?),
            ),
            None => (None, None),
        }
    } else {
        (None, second)
    };
    Ok((secret, flow, method))
}

/// Maps Xray's `CipherType` enum (shadowsocks config.proto) to a method name.
fn shadowsocks_method_from_cipher_type(cipher_type: u64) -> Option<String> {
    let name = match cipher_type {
        5 => "aes-128-gcm",
        6 => "aes-256-gcm",
        7 => "chacha20-ietf-poly1305",
        8 => "xchacha20-ietf-poly1305",
        _ => return None,
    };
    Some(name.to_owned())
}

/// Decodes `AlterInboundRequest { string tag = 1; google.protobuf.Any
/// operation = 2; }`.
pub fn decode_alter_inbound_request(data: &[u8]) -> Result<AlterInboundRequest> {
    let mut tag = String::new();
    let mut operation_type = String::new();
    let mut operation_value = Vec::new();
    let mut reader = Reader::new(data);
    while let Some((field, wire)) = reader.next_field()? {
        match (field, wire) {
            (1, WireValue::Bytes(bytes)) => tag = String::from_utf8_lossy(bytes).into_owned(),
            (2, WireValue::Bytes(bytes)) => {
                let (type_url, value) = decode_any(bytes)?;
                operation_type = type_url;
                operation_value = value;
            }
            _ => {}
        }
    }
    let operation = match any_type_name(&operation_type) {
        "AddUserOperation" => {
            // AddUserOperation { xray.common.protocol.User user = 1; }
            let mut user_bytes: Option<&[u8]> = None;
            let mut op_reader = Reader::new(&operation_value);
            while let Some((field, wire)) = op_reader.next_field()? {
                if field == 1 {
                    if let WireValue::Bytes(bytes) = wire {
                        user_bytes = Some(bytes);
                    }
                }
            }
            let user_bytes = user_bytes.context("AddUserOperation has no user field")?;
            let (email, level, account_type, account_value) = decode_user(user_bytes)?;
            if email.is_empty() {
                bail!("AddUserOperation user has no email");
            }
            let (secret, flow, method) = decode_account(&account_type, &account_value)?;
            Operation::AddUser(AddUserRequest {
                email,
                level,
                account_type,
                secret,
                flow,
                method,
            })
        }
        "RemoveUserOperation" => {
            // RemoveUserOperation { string email = 1; }
            let mut email = String::new();
            let mut op_reader = Reader::new(&operation_value);
            while let Some((field, wire)) = op_reader.next_field()? {
                if field == 1 {
                    if let Some(text) = string_value(wire) {
                        email = text;
                    }
                }
            }
            if email.is_empty() {
                bail!("RemoveUserOperation has no email");
            }
            Operation::RemoveUser(RemoveUserRequest { email })
        }
        "" => bail!("AlterInbound request has no operation"),
        other => Operation::Unknown(other.to_owned()),
    };
    Ok(AlterInboundRequest { tag, operation })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip() {
        for value in [0u64, 1, 127, 128, 300, 16384, u32::MAX as u64, u64::MAX] {
            let mut buf = Vec::new();
            write_varint_field(7, value, &mut buf);
            let mut reader = Reader::new(&buf);
            let (field, wire) = reader.next_field().unwrap().unwrap();
            assert_eq!(field, 7);
            assert_eq!(wire, WireValue::Varint(value));
        }
    }

    #[test]
    fn get_stats_request_roundtrip() {
        let request = GetStatsRequest {
            name: "user>>>a@b>>>traffic>>>uplink".into(),
            reset: true,
        };
        let mut buf = Vec::new();
        write_string_field(1, &request.name, &mut buf);
        write_varint_field(2, 1, &mut buf);
        assert_eq!(decode_get_stats_request(&buf).unwrap(), request);
        assert_eq!(
            decode_get_stats_request(&[]).unwrap(),
            GetStatsRequest::default()
        );
    }

    #[test]
    fn get_stats_response_layout() {
        let encoded = encode_get_stats_response("user>>>a@b>>>traffic>>>uplink", 1234);
        // field 1 (stat) => tag 0x0a, then Stat: field 1 name, field 2 value.
        let mut reader = Reader::new(&encoded);
        let (field, wire) = reader.next_field().unwrap().unwrap();
        assert_eq!(field, 1);
        let WireValue::Bytes(stat) = wire else {
            panic!("stat must be a length-delimited message");
        };
        let mut inner = Reader::new(stat);
        let (_, WireValue::Bytes(name)) = inner.next_field().unwrap().unwrap() else {
            panic!("name must be bytes");
        };
        assert_eq!(name, b"user>>>a@b>>>traffic>>>uplink");
        let (field, WireValue::Varint(value)) = inner.next_field().unwrap().unwrap() else {
            panic!("value must be a varint");
        };
        assert_eq!(field, 2);
        assert_eq!(value, 1234);
        assert!(reader.next_field().unwrap().is_none());
    }

    #[test]
    fn query_stats_response_has_repeated_stats() {
        let encoded = encode_query_stats_response(&[
            ("inbound>>>in>>>traffic>>>uplink".into(), 10),
            ("inbound>>>in>>>traffic>>>downlink".into(), 20),
        ]);
        let mut reader = Reader::new(&encoded);
        let mut names = Vec::new();
        while let Some((field, wire)) = reader.next_field().unwrap() {
            assert_eq!(field, 1);
            let WireValue::Bytes(stat) = wire else {
                panic!("stat must be a message");
            };
            let mut inner = Reader::new(stat);
            let (_, WireValue::Bytes(name)) = inner.next_field().unwrap().unwrap() else {
                panic!("name must be bytes");
            };
            names.push(String::from_utf8_lossy(name).into_owned());
        }
        assert_eq!(
            names,
            vec![
                "inbound>>>in>>>traffic>>>uplink",
                "inbound>>>in>>>traffic>>>downlink"
            ]
        );
    }

    fn any(type_url: &str, value: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        write_string_field(1, type_url, &mut buf);
        write_bytes_field(2, value, &mut buf);
        buf
    }

    fn alter_request(tag: &str, operation_type: &str, operation_value: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        write_string_field(1, tag, &mut buf);
        write_bytes_field(2, &any(operation_type, operation_value), &mut buf);
        buf
    }

    fn add_user_operation(email: &str, account_type: &str, account: &[u8]) -> Vec<u8> {
        let mut user = Vec::new();
        write_varint_field(1, 0, &mut user);
        write_string_field(2, email, &mut user);
        write_bytes_field(3, &any(account_type, account), &mut user);
        let mut op = Vec::new();
        write_bytes_field(1, &user, &mut op);
        op
    }

    #[test]
    fn decodes_vless_add_user() {
        let mut account = Vec::new();
        write_string_field(1, "00112233-4455-6677-8899-aabbccddeeff", &mut account);
        let op = add_user_operation(
            "alice@example.com",
            "type.googleapis.com/xray.proxy.vless.Account",
            &account,
        );
        let request = decode_alter_inbound_request(&alter_request(
            "in",
            "type.googleapis.com/xray.app.proxyman.command.AddUserOperation",
            &op,
        ))
        .unwrap();
        assert_eq!(request.tag, "in");
        let Operation::AddUser(add) = request.operation else {
            panic!("expected AddUser");
        };
        assert_eq!(add.email, "alice@example.com");
        assert_eq!(add.secret, "00112233-4455-6677-8899-aabbccddeeff");
        assert_eq!(
            add.account_type,
            "type.googleapis.com/xray.proxy.vless.Account"
        );
        assert_eq!(add.flow, None);
    }

    #[test]
    fn decodes_trojan_add_user_and_flow_field() {
        let mut account = Vec::new();
        write_string_field(1, "trojan-password", &mut account);
        let op = add_user_operation(
            "bob@example.com",
            "type.googleapis.com/xray.proxy.trojan.Account",
            &account,
        );
        let request = decode_alter_inbound_request(&alter_request(
            "trojan-in",
            "type.googleapis.com/xray.app.proxyman.command.AddUserOperation",
            &op,
        ))
        .unwrap();
        let Operation::AddUser(add) = request.operation else {
            panic!("expected AddUser");
        };
        assert_eq!(add.secret, "trojan-password");
        assert_eq!(add.flow, None);

        let mut account = Vec::new();
        write_string_field(1, "uuid", &mut account);
        write_string_field(2, "xtls-rprx-vision", &mut account);
        let op = add_user_operation(
            "v@example.com",
            "type.googleapis.com/xray.proxy.vless.Account",
            &account,
        );
        let request = decode_alter_inbound_request(&alter_request(
            "vless-in",
            "type.googleapis.com/xray.app.proxyman.command.AddUserOperation",
            &op,
        ))
        .unwrap();
        let Operation::AddUser(add) = request.operation else {
            panic!("expected AddUser");
        };
        assert_eq!(add.flow.as_deref(), Some("xtls-rprx-vision"));

        let mut account = Vec::new();
        write_string_field(1, "uuid", &mut account);
        write_string_field(2, "aes-128-gcm", &mut account);
        let op = add_user_operation(
            "m@example.com",
            "type.googleapis.com/xray.proxy.vmess.Account",
            &account,
        );
        let request = decode_alter_inbound_request(&alter_request(
            "vmess-in",
            "type.googleapis.com/xray.app.proxyman.command.AddUserOperation",
            &op,
        ))
        .unwrap();
        let Operation::AddUser(add) = request.operation else {
            panic!("expected AddUser");
        };
        assert_eq!(add.method.as_deref(), Some("aes-128-gcm"));
    }

    #[test]
    fn decodes_remove_user_and_unknown_operation() {
        let mut op = Vec::new();
        write_string_field(1, "alice@example.com", &mut op);
        let request = decode_alter_inbound_request(&alter_request(
            "in",
            "type.googleapis.com/xray.app.proxyman.command.RemoveUserOperation",
            &op,
        ))
        .unwrap();
        assert_eq!(
            request.operation,
            Operation::RemoveUser(RemoveUserRequest {
                email: "alice@example.com".into()
            })
        );

        let request = decode_alter_inbound_request(&alter_request(
            "in",
            "type.googleapis.com/xray.app.proxyman.command.AddInboundOperation",
            &[],
        ))
        .unwrap();
        assert_eq!(
            request.operation,
            Operation::Unknown("AddInboundOperation".into())
        );
    }

    #[test]
    fn rejects_truncated_input() {
        assert!(decode_alter_inbound_request(&[0x0a, 0x05, b'a']).is_err());
        assert!(decode_get_stats_request(&[0x08]).is_err());
    }
}
