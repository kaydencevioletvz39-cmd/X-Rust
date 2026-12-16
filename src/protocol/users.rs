//! Dynamic user management (Xray `HandlerService.AlterInbound`).
//!
//! The control plane (P4) owns the gRPC API; the individual inbound protocols
//! (P1/P3) own the credential tables. This module is the contract between the
//! two: protocol inbounds implement [`UserStore`] on their inbound handler and
//! register it on the core `Inbound` (see `build_inbound` in `src/core.rs`),
//! then `x-rust` can add/remove users at runtime without a restart.
//!
//! A store is expected to be cheap to read from the accept path and to apply
//! changes atomically: after `add_user` / `remove_user` returns, the next
//! connection (or the next packet, for UDP) must observe the change.

use anyhow::Result;

/// One dynamically added user, decoded from Xray's `AlterInbound` gRPC
/// request (`AddUserOperation`).
///
/// `secret` is the account's primary credential in the textual form used by
/// the protocol configuration: a UUID string for VLESS/VMess, a password for
/// Trojan/Shadowsocks.
///
/// `flow` and `method` carry the optional second field of the account
/// protobuf (VLESS `flow`, VMess `security`, Shadowsocks cipher, ...). Which
/// one is populated depends on the account type in the request; a store only
/// needs to read the field its protocol actually uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicUser {
    pub email: String,
    pub secret: String,
    pub flow: Option<String>,
    pub method: Option<String>,
}

/// Runtime credential table of a single inbound.
///
/// Implementations are per-inbound; the `tag` argument is the inbound tag
/// from the gRPC request and lets one handler instance serve multiple tags if
/// ever needed (the built-in inbounds ignore it because they are already
/// bound to one tag).
pub trait UserStore: Send + Sync {
    fn add_user(&self, tag: &str, user: &DynamicUser) -> Result<()>;
    fn remove_user(&self, tag: &str, email: &str) -> Result<()>;
    fn user_emails(&self, tag: &str) -> Vec<String>;
}

/// Error message returned by the core when an inbound has no [`UserStore`].
/// The API layer matches on it to answer with gRPC `UNIMPLEMENTED`.
pub const UNSUPPORTED_INBOUND_PREFIX: &str = "does not support dynamic users";

/// Helper used by protocol inbounds to report that they have no `UserStore`
/// implementation yet. Kept here so every protocol produces the same text.
pub fn unsupported(tag: &str, protocol: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "inbound \"{tag}\" ({protocol}) {UNSUPPORTED_INBOUND_PREFIX}: no UserStore implementation is registered for this protocol in this build"
    )
}
