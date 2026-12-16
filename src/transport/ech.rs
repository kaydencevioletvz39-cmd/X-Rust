//! Encrypted ClientHello (ECH) support surface.
//!
//! Xray-core's `tlsSettings.ech` embeds a draft ECH config and relies on the
//! Go TLS stack to build the outer ClientHello. rustls 0.23 does not expose
//! the ClientHello fields needed to inject ECH, and X-Rust's own TLS 1.3
//! client is intentionally minimal, so ECH is not implemented. Configuration
//! validation calls [`validate`] and fails loudly instead of silently
//! dropping the field.

use anyhow::{bail, Result};
use serde_json::Value;

/// Reject any non-empty ECH setting with an actionable error.
pub fn validate(ech: Option<&Value>) -> Result<()> {
    let Some(value) = ech else {
        return Ok(());
    };
    let empty = value.is_null()
        || value.as_str().map(|s| s.trim().is_empty()).unwrap_or(false)
        || value.as_array().map(|a| a.is_empty()).unwrap_or(false)
        || value.as_object().map(|o| o.is_empty()).unwrap_or(false);
    if empty {
        return Ok(());
    }
    bail!(
        "tlsSettings.ech is configured, but ECH (Encrypted ClientHello) is not supported by this build"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ech_is_rejected_only_when_configured() {
        assert!(validate(None).is_ok());
        assert!(validate(Some(&serde_json::json!(null))).is_ok());
        assert!(validate(Some(&serde_json::json!({}))).is_ok());
        let err = validate(Some(&serde_json::json!({"configList": ["abc"]}))).unwrap_err();
        assert!(err.to_string().contains("ECH"));
    }
}
