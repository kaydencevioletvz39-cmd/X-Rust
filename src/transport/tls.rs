#![allow(deprecated)] // rustls marks the infallible `builder()` helpers as deprecated.

use crate::config::TlsSettings;
use crate::stream::BoxStream;
use crate::transport::{ech, fingerprint};
use anyhow::{anyhow, bail, Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::BufReader;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug)]
struct NoCertificateVerification;

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let provider = rustls::crypto::ring::default_provider();
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let provider = rustls::crypto::ring::default_provider();
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Verifies the leaf certificate against Xray's `pinnedPeerCertSha256`
/// list. Only the end-entity certificate hash is checked, matching Xray's
/// pinning behavior for leaf pins.
#[derive(Debug)]
struct PinnedCertificateVerification {
    pins: Vec<[u8; 32]>,
}

impl ServerCertVerifier for PinnedCertificateVerification {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let digest = Sha256::digest(end_entity.as_ref());
        if self.pins.iter().any(|pin| pin[..] == digest[..]) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "server certificate does not match pinnedPeerCertSha256".to_owned(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let provider = rustls::crypto::ring::default_provider();
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let provider = rustls::crypto::ring::default_provider();
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn reject_unknown_fields(tls: &TlsSettings, side: &str) -> Result<()> {
    if tls.extra.is_empty() {
        return Ok(());
    }
    let mut keys: Vec<&String> = tls.extra.keys().collect();
    keys.sort();
    bail!(
        "unsupported tlsSettings field(s) on {side}: {}",
        keys.iter()
            .map(|k| k.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// Validates TLS settings for an inbound (server) listener.
pub fn validate_server(tls: &TlsSettings) -> Result<()> {
    reject_unknown_fields(tls, "inbound")?;
    ech::validate(tls.ech.as_ref())?;
    if !tls.fingerprint.is_empty() {
        bail!("tlsSettings.fingerprint is a client-only option");
    }
    if !tls.pinned_peer_cert_sha256.is_empty() {
        bail!("tlsSettings.pinnedPeerCertSha256 is a client-only option");
    }
    if !tls.allow_insecure {
        // nothing to do
    } else {
        bail!("tlsSettings.allowInsecure is a client-only option");
    }
    if tls.certificates.is_empty() {
        bail!("tlsSettings.certificates must contain certificateFile and keyFile");
    }
    for cert in &tls.certificates {
        if !cert.extra.is_empty() {
            let mut keys: Vec<&String> = cert.extra.keys().collect();
            keys.sort();
            bail!(
                "unsupported tlsSettings.certificates field(s): {}",
                keys.iter()
                    .map(|k| k.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
    }
    Ok(())
}

/// Validates TLS settings for an outbound (client) connection.
pub fn validate_client(tls: &TlsSettings) -> Result<()> {
    reject_unknown_fields(tls, "outbound")?;
    ech::validate(tls.ech.as_ref())?;
    if !tls.fingerprint.is_empty() {
        fingerprint::FingerprintProfile::parse(&tls.fingerprint)?;
    }
    if !tls.pinned_peer_cert_sha256.is_empty() {
        fingerprint::pin_hashes(&tls.pinned_peer_cert_sha256)?;
        if tls.allow_insecure {
            bail!("tlsSettings.allowInsecure cannot be combined with pinnedPeerCertSha256");
        }
    }
    if !tls.certificates.is_empty() {
        bail!("tlsSettings.certificates is a server-only option");
    }
    Ok(())
}

fn server_name(sni: &str) -> Result<ServerName<'static>> {
    if let Ok(ip) = sni.parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(sni.to_owned()).map_err(|_| anyhow!("invalid TLS server name: {sni:?}"))
}

fn build_client_config(tls: &TlsSettings, default_alpn: &[&str]) -> Result<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let pins = fingerprint::pin_hashes(&tls.pinned_peer_cert_sha256)?;
    let mut config = if tls.allow_insecure {
        ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
            .with_no_client_auth()
    } else if !pins.is_empty() {
        ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedCertificateVerification { pins }))
            .with_no_client_auth()
    } else {
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    config.alpn_protocols = if !tls.alpn.is_empty() {
        tls.alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
    } else {
        default_alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
    };
    Ok(config)
}

pub async fn connect(
    stream: BoxStream,
    sni: &str,
    tls: &TlsSettings,
    default_alpn: &[&str],
) -> Result<BoxStream> {
    validate_client(tls)?;
    if !tls.fingerprint.is_empty() {
        let profile = fingerprint::FingerprintProfile::parse(&tls.fingerprint)?;
        let mut opts = fingerprint::Tls13Options::new(sni, profile);
        opts.alpn = if !tls.alpn.is_empty() {
            tls.alpn.clone()
        } else {
            default_alpn.iter().map(|s| s.to_string()).collect()
        };
        opts.allow_insecure = tls.allow_insecure;
        opts.pins = fingerprint::pin_hashes(&tls.pinned_peer_cert_sha256)?;
        return tokio::time::timeout(
            Duration::from_secs(15),
            fingerprint::connect_tls13(stream, &opts),
        )
        .await
        .context("TLS handshake (fingerprint client) timed out")?
        .context("TLS handshake (fingerprint client)");
    }
    let config = build_client_config(tls, default_alpn)?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = server_name(sni)?;
    let tls_stream = tokio::time::timeout(Duration::from_secs(15), connector.connect(name, stream))
        .await
        .with_context(|| format!("TLS handshake with {sni} timed out"))?
        .with_context(|| format!("TLS handshake with {sni} failed"))?;
    Ok(Box::new(tls_stream))
}

pub fn build_server_config(tls: &TlsSettings, default_alpn: &[&str]) -> Result<ServerConfig> {
    validate_server(tls)?;
    let cert = tls
        .certificates
        .iter()
        .find(|c| !c.certificate_file.is_empty() && !c.key_file.is_empty())
        .context("tlsSettings.certificates must contain certificateFile and keyFile")?;
    let cert_file = File::open(&cert.certificate_file)
        .with_context(|| format!("open certificate {}", cert.certificate_file))?;
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut BufReader::new(cert_file))
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("parse certificate PEM")?;
    if certs.is_empty() {
        bail!("no certificates found in {}", cert.certificate_file);
    }
    let key_file = File::open(&cert.key_file)
        .with_context(|| format!("open private key {}", cert.key_file))?;
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut BufReader::new(key_file))
        .context("parse private key PEM")?
        .context("no private key found in keyFile")?;
    // rustls 0.23.49 ranks P-384/P-521 above X25519 when choosing the key
    // exchange group, so with the default provider a server picks P-384
    // whenever the client lists it in supported_groups -- even if the client
    // only sent an X25519 (or hybrid) key share, which forces a
    // HelloRetryRequest (the fingerprint client does not implement HRR).
    // Go/Xray servers pick the client's first key share instead; mirror that
    // by preferring X25519 and not offering P-384 here.
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![
        rustls::crypto::ring::kx_group::X25519,
        rustls::crypto::ring::kx_group::SECP256R1,
    ];
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .context("TLS server protocol versions")?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("TLS certificate/key mismatch")?;
    config.alpn_protocols = if !tls.alpn.is_empty() {
        tls.alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
    } else {
        default_alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
    };
    Ok(config)
}

pub async fn accept(stream: BoxStream, config: Arc<ServerConfig>) -> Result<BoxStream> {
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    let tls_stream = acceptor.accept(stream).await.context("TLS accept failed")?;
    Ok(Box::new(tls_stream))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn client_tls() -> TlsSettings {
        TlsSettings::default()
    }

    #[test]
    fn client_validation_rejects_unsupported_fields() {
        let mut tls = client_tls();
        tls.extra
            .insert("someFutureOption".to_owned(), serde_json::json!(true));
        let err = validate_client(&tls).unwrap_err();
        assert!(err.to_string().contains("someFutureOption"));
    }

    #[test]
    fn client_validation_rejects_ech_and_bad_fingerprint() {
        let mut tls = client_tls();
        tls.ech = Some(serde_json::json!({"configList": ["x"]}));
        assert!(validate_client(&tls).is_err());
        let mut tls = client_tls();
        tls.fingerprint = "definitely-not-a-browser".to_owned();
        assert!(validate_client(&tls).is_err());
    }

    #[test]
    fn allow_insecure_and_pin_are_mutually_exclusive() {
        let mut tls = client_tls();
        tls.allow_insecure = true;
        tls.pinned_peer_cert_sha256 = "00".repeat(32);
        let err = validate_client(&tls).unwrap_err();
        assert!(err.to_string().contains("allowInsecure"));
    }

    #[test]
    fn server_validation_requires_certificates_and_rejects_client_options() {
        let tls = TlsSettings::default();
        assert!(validate_server(&tls).is_err());
        let mut tls = TlsSettings {
            certificates: vec![crate::config::Certificate {
                certificate_file: "cert.pem".into(),
                key_file: "key.pem".into(),
                extra: HashMap::new(),
            }],
            ..Default::default()
        };
        tls.allow_insecure = true;
        assert!(validate_server(&tls).is_err());
        tls.allow_insecure = false;
        assert!(validate_server(&tls).is_ok());
    }
}
