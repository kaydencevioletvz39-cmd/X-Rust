//! Placeholder for the REALITY security layer (owned by the security work
//! stream). The transport layer calls these two entry points; when the real
//! implementation lands it replaces this file and keeps the signatures.

use crate::address::Target;
use crate::config::RealitySettings;
use crate::stream::BoxStream;
use anyhow::{bail, Result};

pub type RealityClientSettings = RealitySettings;
pub type RealityServerSettings = RealitySettings;

pub async fn accept(_raw: BoxStream, _settings: &RealityServerSettings) -> Result<BoxStream> {
    bail!("reality: not built")
}

pub async fn connect(_server: &Target, _settings: &RealityClientSettings) -> Result<BoxStream> {
    bail!("reality: not built")
}
