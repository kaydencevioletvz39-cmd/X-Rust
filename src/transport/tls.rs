#![allow(deprecated)] // rustls marks the infallible `builder()` helpers as deprecated.

use crate::config::TlsSettings;
use crate::stream::BoxStream;
use anyhow::{anyhow, bail, Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use std::fs::File;
use std::io::BufReader;
use std::net::IpAddr;
use std::sync::Arc;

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
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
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
    let mut config = if tls.allow_insecure {
        ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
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
    let config = build_client_config(tls, default_alpn)?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = server_name(sni)?;
    let tls_stream = connector
        .connect(name, stream)
        .await
        .with_context(|| format!("TLS handshake with {sni} failed"))?;
    Ok(Box::new(tls_stream))
}

pub fn build_server_config(tls: &TlsSettings, default_alpn: &[&str]) -> Result<ServerConfig> {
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
    let mut config = ServerConfig::builder()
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
