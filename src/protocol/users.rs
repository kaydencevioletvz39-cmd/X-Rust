//! Dynamic user interface shared by the protocol inbounds.
//!
//! P4 owns this module (the gRPC `HandlerService` AddUser/RemoveUser calls);
//! the struct below is the shared contract that the inbounds'
//! `add_user` / `remove_user` / `user_emails` methods accept.

#[derive(Debug, Clone, Default)]
pub struct DynamicUser {
    pub email: String,
    /// The credential: VMess/VLESS UUID, Trojan password, or Shadowsocks PSK.
    pub secret: String,
    pub flow: Option<String>,
    pub method: Option<String>,
}
