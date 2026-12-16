use crate::address::Target;
use crate::stream::BoxStream;

pub mod http;
pub mod legacy_vmess;
pub mod mux;
pub mod shadowsocks;
pub mod socks;
pub mod ss_plugin;
pub mod trojan;
pub mod users;
pub mod vless;
pub mod vless_enc;
pub mod vmess;

/// What the inbound protocol needs to do once an outbound has accepted the target.
pub enum InboundSession {
    Plain,
    Vless,
    VlessUdp,
    VlessVision { user_id: [u8; 16] },
    TrojanUdp,
    Vmess(vmess::VmessServerSession),
    Socks5 { reply: bool, version: u8 },
    Socks5Udp { hint: Target },
    Http { reply: bool },
}

pub struct Accepted {
    pub target: Target,
    pub stream: BoxStream,
    pub session: InboundSession,
    /// Bytes that belong to a plain-HTTP request already consumed from the client.
    pub early_data: Vec<u8>,
}

impl Accepted {
    pub fn plain(target: Target, stream: BoxStream) -> Self {
        Self {
            target,
            stream,
            session: InboundSession::Plain,
            early_data: Vec::new(),
        }
    }
}

impl InboundSession {
    /// Email of the authenticated user, used for per-user traffic counters
    /// (`user>>>{email}>>>traffic>>>uplink|downlink`) and the `email:` field
    /// of access-log lines.
    ///
    /// P1/P3 wiring point: carry the authenticated account's email in your
    /// inbound/session type (for example add `email: Option<String>` to
    /// `VmessServerSession`, or replace the unit `Vless`/`Trojan` variants
    /// with `Vless { email: Option<String> }` / `Trojan { email: ... }`) and
    /// return it here. Returning `None` is fully supported: the connection is
    /// still proxied and the inbound/outbound tag counters are still updated,
    /// only the `user>>>...` counters and the access-log `email:` field are
    /// empty for it.
    pub fn email(&self) -> Option<&str> {
        None
    }
}
