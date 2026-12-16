use crate::address::Target;
use crate::stream::BoxStream;

pub mod http;
pub mod shadowsocks;
pub mod socks;
pub mod trojan;
pub mod vless;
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
