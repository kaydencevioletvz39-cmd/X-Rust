#![allow(deprecated)] // rustls marks the infallible `builder()` helpers as deprecated.

use crate::config::{Certificate, TlsSettings};
use crate::stream::BoxStream;
use crate::transport::{ech, fingerprint};
use anyhow::{anyhow, bail, Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{
    ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme,
    SupportedProtocolVersion,
};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::io::BufReader;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime};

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
    reject_unsupported_common(tls)?;
    if !tls.fingerprint.is_empty() {
        bail!("tlsSettings.fingerprint is a client-only option");
    }
    if !tls.pinned_peer_cert_sha256.is_empty() {
        bail!("tlsSettings.pinnedPeerCertSha256 is a client-only option");
    }
    if tls.allow_insecure {
        bail!("tlsSettings.allowInsecure is a client-only option");
    }
    // Reject bad version / cipher suite names at validation time.
    version_range(tls)?;
    parse_cipher_suites(tls, "inbound")?;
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
    if !tls.certificates.iter().any(|c| cert_material(c).is_ok()) {
        bail!(
            "tlsSettings.certificates must contain certificateFile and keyFile \
             (or inline certificate and key PEM)"
        );
    }
    Ok(())
}

/// Validates TLS settings for an outbound (client) connection.
pub fn validate_client(tls: &TlsSettings) -> Result<()> {
    reject_unknown_fields(tls, "outbound")?;
    ech::validate(tls.ech.as_ref())?;
    reject_unsupported_common(tls)?;
    version_range(tls)?;
    parse_cipher_suites(tls, "outbound")?;
    if !tls.fingerprint.is_empty() {
        fingerprint::FingerprintProfile::parse(&tls.fingerprint)?;
        // The self-written fingerprint client only speaks TLS 1.3.
        fingerprint_version_check(tls)?;
        fingerprint_cipher_suites(tls)?;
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

/// Xray TLSConfig options this build explicitly does not implement.
fn reject_unsupported_common(tls: &TlsSettings) -> Result<()> {
    if !tls.verify_peer_cert_by_name.trim().is_empty() {
        bail!("tlsSettings.verifyPeerCertByName is not supported by this build");
    }
    if tls.use_system_ca {
        bail!("tlsSettings.useSystemCA is not supported by this build");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Xray TLSConfig compatibility: versions, cipher suites, SNI filter, inline PEM
// ---------------------------------------------------------------------------

/// Parses `minVersion`: empty = default, "1.0"/"1.1"/"1.2" = at least 1.2,
/// "1.3" = 1.3.
fn parse_min_version(raw: &str) -> Result<Option<u8>> {
    let value = raw.trim();
    if value.is_empty() {
        return Ok(None);
    }
    match value {
        // rustls implements TLS 1.2/1.3 only; a 1.0/1.1 minimum is satisfied by 1.2.
        "1.0" | "1.1" | "1.2" => Ok(Some(12)),
        "1.3" => Ok(Some(13)),
        other => bail!(
            "unsupported tlsSettings.minVersion \"{other}\": rustls only supports TLS 1.2/1.3"
        ),
    }
}

/// Parses `maxVersion`: empty = default, "1.2" or "1.3"; 1.0/1.1 cannot be
/// served by rustls.
fn parse_max_version(raw: &str) -> Result<Option<u8>> {
    let value = raw.trim();
    if value.is_empty() {
        return Ok(None);
    }
    match value {
        "1.2" => Ok(Some(12)),
        "1.3" => Ok(Some(13)),
        "1.0" | "1.1" => bail!(
            "tlsSettings.maxVersion \"{value}\" is not supported: rustls only supports TLS 1.2/1.3"
        ),
        other => bail!(
            "unsupported tlsSettings.maxVersion \"{other}\": rustls only supports TLS 1.2/1.3"
        ),
    }
}

/// TLS versions allowed by `minVersion`/`maxVersion` (default: TLS 1.2 + 1.3).
pub(crate) fn version_range(tls: &TlsSettings) -> Result<Vec<&'static SupportedProtocolVersion>> {
    let min = parse_min_version(&tls.min_version)?.unwrap_or(12);
    let max = parse_max_version(&tls.max_version)?.unwrap_or(13);
    if min > max {
        bail!(
            "tlsSettings.minVersion \"{}\" is higher than maxVersion \"{}\"",
            tls.min_version.trim(),
            tls.max_version.trim()
        );
    }
    let mut versions = Vec::new();
    if min <= 12 && 12 <= max {
        versions.push(&rustls::version::TLS12);
    }
    if min <= 13 && 13 <= max {
        versions.push(&rustls::version::TLS13);
    }
    Ok(versions)
}

/// The fingerprint client only implements TLS 1.3: a 1.2 minimum is fine (we
/// still use 1.3), a 1.2 maximum is not.
fn fingerprint_version_check(tls: &TlsSettings) -> Result<()> {
    let _ = parse_min_version(&tls.min_version)?;
    match parse_max_version(&tls.max_version)? {
        None | Some(13) => Ok(()),
        Some(_) => bail!(
            "tlsSettings.fingerprint requires TLS 1.3, but maxVersion is \"{}\"",
            tls.max_version.trim()
        ),
    }
}

/// Maps an Xray/IANA cipher suite name to rustls' `CipherSuite`.
fn suite_from_name(name: &str) -> Option<rustls::CipherSuite> {
    use rustls::CipherSuite::{
        TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
        TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    };
    Some(match name.trim() {
        "TLS_AES_128_GCM_SHA256" => TLS13_AES_128_GCM_SHA256,
        "TLS_AES_256_GCM_SHA384" => TLS13_AES_256_GCM_SHA384,
        "TLS_CHACHA20_POLY1305_SHA256" => TLS13_CHACHA20_POLY1305_SHA256,
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" => TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" => TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" => TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" => TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256" => {
            TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        }
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256" => {
            TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        }
        _ => return None,
    })
}

/// Parses the colon-separated `cipherSuites` list. Unknown names are errors.
fn parse_cipher_suites(tls: &TlsSettings, side: &str) -> Result<Vec<rustls::CipherSuite>> {
    let raw = tls.cipher_suites.trim();
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let mut suites = Vec::new();
    for name in raw.split(':').map(str::trim).filter(|s| !s.is_empty()) {
        let suite = suite_from_name(name).ok_or_else(|| {
            anyhow!("unsupported tlsSettings.cipherSuites entry \"{name}\" on {side}")
        })?;
        suites.push(suite);
    }
    if suites.is_empty() {
        bail!("tlsSettings.cipherSuites on {side} is empty");
    }
    Ok(suites)
}

/// Restricts the provider's cipher suites to the configured `cipherSuites`.
pub(crate) fn filter_cipher_suites(
    tls: &TlsSettings,
    provider: &mut rustls::crypto::CryptoProvider,
    side: &str,
) -> Result<()> {
    let wanted = parse_cipher_suites(tls, side)?;
    if wanted.is_empty() {
        return Ok(());
    }
    let filtered: Vec<_> = provider
        .cipher_suites
        .iter()
        .copied()
        .filter(|suite| wanted.contains(&suite.suite()))
        .collect();
    if filtered.is_empty() {
        bail!("tlsSettings.cipherSuites on {side} contains no cipher suite supported by rustls");
    }
    provider.cipher_suites = filtered;
    Ok(())
}

/// TLS 1.3 cipher suite ids allowed for the self-written fingerprint client.
/// Unknown names and lists without any TLS 1.3 suite are rejected.
fn fingerprint_cipher_suites(tls: &TlsSettings) -> Result<Vec<u16>> {
    let suites = parse_cipher_suites(tls, "outbound")?;
    if suites.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<u16> = suites
        .iter()
        .filter_map(|suite| match suite {
            rustls::CipherSuite::TLS13_AES_128_GCM_SHA256 => Some(0x1301),
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384 => Some(0x1302),
            rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => Some(0x1303),
            _ => None,
        })
        .collect();
    if ids.is_empty() {
        bail!(
            "tlsSettings.fingerprint requires a TLS 1.3 cipher suite in cipherSuites \
             (TLS_AES_128_GCM_SHA256 / TLS_AES_256_GCM_SHA384 / TLS_CHACHA20_POLY1305_SHA256)"
        );
    }
    Ok(ids)
}

/// Where a server certificate entry comes from.
enum CertMaterial<'a> {
    Files {
        cert: &'a str,
        key: &'a str,
    },
    Inline {
        cert: &'a [String],
        key: &'a [String],
    },
}

fn cert_material(cert: &Certificate) -> Result<CertMaterial<'_>> {
    if !cert.certificate_file.is_empty() && !cert.key_file.is_empty() {
        return Ok(CertMaterial::Files {
            cert: &cert.certificate_file,
            key: &cert.key_file,
        });
    }
    if !cert.certificate.is_empty() && !cert.key.is_empty() {
        return Ok(CertMaterial::Inline {
            cert: &cert.certificate,
            key: &cert.key,
        });
    }
    bail!("tlsSettings.certificates entries need certificateFile+keyFile or inline certificate+key PEM")
}

/// Loads the certificate chain and private key from files or inline PEM.
fn load_cert_material(
    cert: &Certificate,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    match cert_material(cert)? {
        CertMaterial::Files {
            cert: cert_path,
            key: key_path,
        } => {
            let cert_file =
                File::open(cert_path).with_context(|| format!("open certificate {cert_path}"))?;
            let certs: Vec<CertificateDer<'static>> =
                rustls_pemfile::certs(&mut BufReader::new(cert_file))
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .context("parse certificate PEM")?;
            if certs.is_empty() {
                bail!("no certificates found in {cert_path}");
            }
            let key_file =
                File::open(key_path).with_context(|| format!("open private key {key_path}"))?;
            let key: PrivateKeyDer<'static> =
                rustls_pemfile::private_key(&mut BufReader::new(key_file))
                    .context("parse private key PEM")?
                    .context("no private key found in keyFile")?;
            Ok((certs, key))
        }
        CertMaterial::Inline {
            cert: cert_pem,
            key: key_pem,
        } => {
            let cert_text = cert_pem.join("\n");
            let certs: Vec<CertificateDer<'static>> =
                rustls_pemfile::certs(&mut BufReader::new(cert_text.as_bytes()))
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .context("parse inline certificate PEM")?;
            if certs.is_empty() {
                bail!("no certificates found in tlsSettings.certificates[].certificate");
            }
            let key_text = key_pem.join("\n");
            let key: PrivateKeyDer<'static> =
                rustls_pemfile::private_key(&mut BufReader::new(key_text.as_bytes()))
                    .context("parse inline private key PEM")?
                    .context("no private key found in tlsSettings.certificates[].key")?;
            Ok((certs, key))
        }
    }
}

/// Resolver that always returns one certificate (the wrapped single-cert case).
#[derive(Debug)]
struct SingleCertResolver {
    key: Arc<CertifiedKey>,
}

impl ResolvesServerCert for SingleCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.key.clone())
    }
}

/// Wraps the single-certificate resolver and rejects handshakes whose SNI is
/// missing or not a DNS name of the leaf certificate (Xray `rejectUnknownSni`).
#[derive(Debug)]
struct SniCheckingCertResolver {
    inner: Arc<dyn ResolvesServerCert>,
    names: Vec<String>,
}

impl ResolvesServerCert for SniCheckingCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = client_hello.server_name()?;
        if !fingerprint::sni_matches(&self.names, sni) {
            return None;
        }
        self.inner.resolve(client_hello)
    }
}

fn server_name(sni: &str) -> Result<ServerName<'static>> {
    if let Ok(ip) = sni.parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(sni.to_owned()).map_err(|_| anyhow!("invalid TLS server name: {sni:?}"))
}

fn build_client_config(tls: &TlsSettings, default_alpn: &[&str]) -> Result<ClientConfig> {
    let mut provider = rustls::crypto::ring::default_provider();
    filter_cipher_suites(tls, &mut provider, "outbound")?;
    let versions = version_range(tls)?;
    let builder = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&versions)
        .context("TLS client protocol versions")?;
    let mut roots = RootCertStore::empty();
    if !tls.disable_system_root {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    let pins = fingerprint::pin_hashes(&tls.pinned_peer_cert_sha256)?;
    let mut config = if tls.allow_insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
            .with_no_client_auth()
    } else if !pins.is_empty() {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedCertificateVerification { pins }))
            .with_no_client_auth()
    } else {
        builder.with_root_certificates(roots).with_no_client_auth()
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
        opts.disable_system_root = tls.disable_system_root;
        opts.cipher_suites = fingerprint_cipher_suites(tls)?;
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
        .find(|c| cert_material(c).is_ok())
        .context(
            "tlsSettings.certificates must contain certificateFile and keyFile \
             (or inline certificate and key PEM)",
        )?;
    let (certs, key) = load_cert_material(cert)?;
    let leaf = certs.first().cloned().context("no leaf certificate")?;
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
    filter_cipher_suites(tls, &mut provider, "inbound")?;
    let provider = Arc::new(provider);
    let versions = version_range(tls)?;
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&versions)
        .context("TLS server protocol versions")?;
    let mut config = if tls.reject_unknown_sni {
        // Xray rejectUnknownSni: only serve the certificate when the client's
        // SNI is a DNS name of the leaf certificate (wildcards supported).
        let names = fingerprint::certificate_dns_names(leaf.as_ref());
        let certified = CertifiedKey::from_der(certs, key, &provider)
            .context("TLS certificate/key mismatch")?;
        let inner: Arc<dyn ResolvesServerCert> = Arc::new(SingleCertResolver {
            key: Arc::new(certified),
        });
        builder
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SniCheckingCertResolver { inner, names }))
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .context("TLS certificate/key mismatch")?
    };
    config.alpn_protocols = if !tls.alpn.is_empty() {
        tls.alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
    } else {
        default_alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
    };
    Ok(config)
}

/// Cache key for [`build_server_config_cached`]: certificate/key source (paths
/// plus file mtime/size, or a hash of the inline PEM), the effective ALPN list
/// and the TLS-shaping settings that affect the built config.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ServerConfigKey {
    cert_source: String,
    key_source: String,
    cert_stamp: Option<(Option<SystemTime>, u64)>,
    key_stamp: Option<(Option<SystemTime>, u64)>,
    cert_hash: Option<[u8; 32]>,
    key_hash: Option<[u8; 32]>,
    alpn: Vec<String>,
    reject_unknown_sni: bool,
    min_version: String,
    max_version: String,
    cipher_suites: String,
}

/// Upper bound of cached server configs (each entry is one rustls config).
const SERVER_CONFIG_CACHE_MAX: usize = 64;

fn server_config_cache() -> &'static Mutex<HashMap<ServerConfigKey, Arc<ServerConfig>>> {
    static CACHE: OnceLock<Mutex<HashMap<ServerConfigKey, Arc<ServerConfig>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn file_stamp(path: &str) -> Result<(Option<SystemTime>, u64)> {
    let meta = std::fs::metadata(path).with_context(|| format!("stat TLS file {path}"))?;
    Ok((meta.modified().ok(), meta.len()))
}

/// Like [`build_server_config`], but caches the built `ServerConfig` so inbound
/// connections do not re-read and re-parse the PEM files on every accept. The
/// cache key includes the certificate/key file mtime and size (or a hash of the
/// inline PEM), so rotating the files on disk rebuilds the config; the cache is
/// bounded.
pub fn build_server_config_cached(
    tls: &TlsSettings,
    default_alpn: &[&str],
) -> Result<Arc<ServerConfig>> {
    validate_server(tls)?;
    let cert = tls
        .certificates
        .iter()
        .find(|c| cert_material(c).is_ok())
        .context(
            "tlsSettings.certificates must contain certificateFile and keyFile \
             (or inline certificate and key PEM)",
        )?;
    let (cert_source, key_source, cert_stamp, key_stamp, cert_hash, key_hash) =
        match cert_material(cert)? {
            CertMaterial::Files {
                cert: cert_path,
                key: key_path,
            } => {
                let (cert_mtime, cert_len) = file_stamp(cert_path)?;
                let (key_mtime, key_len) = file_stamp(key_path)?;
                (
                    cert_path.to_owned(),
                    key_path.to_owned(),
                    Some((cert_mtime, cert_len)),
                    Some((key_mtime, key_len)),
                    None,
                    None,
                )
            }
            CertMaterial::Inline {
                cert: cert_pem,
                key: key_pem,
            } => (
                "inline".to_owned(),
                "inline".to_owned(),
                None,
                None,
                Some(Sha256::digest(cert_pem.join("\n").as_bytes()).into()),
                Some(Sha256::digest(key_pem.join("\n").as_bytes()).into()),
            ),
        };
    let alpn: Vec<String> = if !tls.alpn.is_empty() {
        tls.alpn.clone()
    } else {
        default_alpn.iter().map(|s| (*s).to_owned()).collect()
    };
    let key = ServerConfigKey {
        cert_source,
        key_source,
        cert_stamp,
        key_stamp,
        cert_hash,
        key_hash,
        alpn,
        reject_unknown_sni: tls.reject_unknown_sni,
        min_version: tls.min_version.trim().to_owned(),
        max_version: tls.max_version.trim().to_owned(),
        cipher_suites: tls.cipher_suites.trim().to_owned(),
    };
    {
        let cache = server_config_cache().lock().unwrap();
        if let Some(config) = cache.get(&key) {
            return Ok(config.clone());
        }
    }
    let config = Arc::new(build_server_config(tls, default_alpn)?);
    let mut cache = server_config_cache().lock().unwrap();
    if cache.len() >= SERVER_CONFIG_CACHE_MAX && !cache.contains_key(&key) {
        cache.clear();
    }
    cache.insert(key, config.clone());
    Ok(config)
}

/// Client metadata obtained from the TLS handshake (used by VLESS fallback
/// matching by SNI / ALPN, mirroring Xray's `ConnectionState`).
#[derive(Clone, Debug, Default)]
pub struct TlsClientMeta {
    pub sni: Option<String>,
    pub alpn: Option<String>,
}

pub async fn accept(stream: BoxStream, config: Arc<ServerConfig>) -> Result<BoxStream> {
    Ok(accept_with_meta(stream, config).await?.0)
}

pub async fn accept_with_meta(
    stream: BoxStream,
    config: Arc<ServerConfig>,
) -> Result<(BoxStream, TlsClientMeta)> {
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    let tls_stream = acceptor.accept(stream).await.context("TLS accept failed")?;
    let (_, conn) = tls_stream.get_ref();
    let meta = TlsClientMeta {
        sni: conn.server_name().map(str::to_owned),
        alpn: conn
            .alpn_protocol()
            .map(|p| String::from_utf8_lossy(p).into_owned()),
    };
    Ok((Box::new(tls_stream), meta))
}

#[cfg(test)]
mod tests {
    use super::*;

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
                ..Default::default()
            }],
            ..Default::default()
        };
        tls.allow_insecure = true;
        assert!(validate_server(&tls).is_err());
        tls.allow_insecure = false;
        assert!(validate_server(&tls).is_ok());
    }

    #[test]
    fn cached_server_config_is_reused_and_rebuilt_after_file_change() {
        let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let src_cert = manifest.join("tests/fixtures/localhost.crt");
        let src_key = manifest.join("tests/fixtures/localhost.key");
        let dir = std::env::temp_dir().join(format!(
            "xrust-tls-cache-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::copy(&src_cert, &cert_path).unwrap();
        std::fs::copy(&src_key, &key_path).unwrap();
        let tls = TlsSettings {
            certificates: vec![crate::config::Certificate {
                certificate_file: cert_path.to_string_lossy().into_owned(),
                key_file: key_path.to_string_lossy().into_owned(),
                ..Default::default()
            }],
            ..Default::default()
        };

        let first = build_server_config_cached(&tls, &["http/1.1"]).unwrap();
        let second = build_server_config_cached(&tls, &["http/1.1"]).unwrap();
        assert!(
            Arc::ptr_eq(&first, &second),
            "same config must hit the cache"
        );

        // A different ALPN list is a different entry.
        let other = build_server_config_cached(&tls, &["h2"]).unwrap();
        assert!(!Arc::ptr_eq(&first, &other));

        // Touch the certificate file (new mtime, same content): rebuild.
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&cert_path)
            .unwrap();
        file.set_modified(SystemTime::now() + Duration::from_secs(2))
            .unwrap();
        drop(file);
        let third = build_server_config_cached(&tls, &["http/1.1"]).unwrap();
        assert!(
            !Arc::ptr_eq(&first, &third),
            "mtime change must rebuild the config"
        );
        // And the new entry is cached again.
        let fourth = build_server_config_cached(&tls, &["http/1.1"]).unwrap();
        assert!(Arc::ptr_eq(&third, &fourth));

        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- Xray TLSConfig compatibility -------------------------------------

    fn fixture_dir() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
    }

    fn fixture_certificate() -> Certificate {
        let dir = fixture_dir();
        Certificate {
            certificate_file: dir.join("localhost.crt").to_string_lossy().into_owned(),
            key_file: dir.join("localhost.key").to_string_lossy().into_owned(),
            ..Default::default()
        }
    }

    fn server_tls() -> TlsSettings {
        TlsSettings {
            certificates: vec![fixture_certificate()],
            ..Default::default()
        }
    }

    /// Runs a full TLS handshake over an in-memory duplex stream and reports
    /// whether both sides completed it.
    async fn duplex_handshake(server: Arc<ServerConfig>, client: ClientConfig, sni: &str) -> bool {
        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let acceptor = tokio_rustls::TlsAcceptor::from(server);
        let server_task = tokio::spawn(async move { acceptor.accept(server_io).await });
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        let name = ServerName::try_from(sni.to_owned()).expect("valid server name");
        let client_res = connector.connect(name, client_io).await;
        let server_res = server_task.await;
        let client_ok = client_res.is_ok();
        let server_ok = matches!(&server_res, Ok(Ok(_)));
        if !(client_ok && server_ok) {
            eprintln!(
                "duplex_handshake sni={sni}: client={:?} server={:?}",
                client_res.err().map(|e| e.to_string()),
                server_res.map(|r| r.err().map(|e| e.to_string()))
            );
        }
        client_ok && server_ok
    }

    #[test]
    fn xrayr_style_tls_settings_pass_validation() {
        // XrayR-rs emits rejectUnknownSni + certificates[].ocspStapling etc.
        let mut tls = server_tls();
        tls.reject_unknown_sni = false;
        tls.certificates[0].ocsp_stapling = 3600;
        tls.certificates[0].usage = "encipherment".to_owned();
        tls.certificates[0].one_time_loading = true;
        tls.certificates[0].build_chain = true;
        tls.enable_session_resumption = true;
        tls.curve_preferences = vec!["X25519".to_owned()];
        tls.master_key_log = String::new();
        validate_server(&tls).unwrap();
        assert!(build_server_config(&tls, &[]).is_ok());

        // The same compatibility fields are accepted on the client side.
        let mut client = TlsSettings {
            server_name: "localhost".to_owned(),
            allow_insecure: true,
            enable_session_resumption: true,
            curve_preferences: vec!["X25519".to_owned()],
            master_key_log: String::new(),
            disable_system_root: true,
            min_version: "1.2".to_owned(),
            ..Default::default()
        };
        validate_client(&client).unwrap();
        client.min_version = "1.3".to_owned();
        validate_client(&client).unwrap();
    }

    #[test]
    fn unsupported_tls_options_are_rejected() {
        let mut tls = server_tls();
        tls.verify_peer_cert_by_name = "example.com".to_owned();
        let err = validate_server(&tls).unwrap_err().to_string();
        assert!(
            err.to_ascii_lowercase().contains("verifypeercertbyname"),
            "{err}"
        );
        tls.verify_peer_cert_by_name.clear();
        tls.use_system_ca = true;
        let err = validate_server(&tls).unwrap_err().to_string();
        assert!(err.to_ascii_lowercase().contains("usesystemca"), "{err}");
        tls.use_system_ca = false;

        // Client side rejects them too.
        let mut client = TlsSettings {
            verify_peer_cert_by_name: "example.com".to_owned(),
            ..Default::default()
        };
        assert!(validate_client(&client).is_err());
        client.verify_peer_cert_by_name.clear();
        client.use_system_ca = true;
        assert!(validate_client(&client).is_err());

        // maxVersion 1.0/1.1 cannot be served by rustls.
        for bad in ["1.0", "1.1", "9.9"] {
            let mut t = server_tls();
            t.max_version = bad.to_owned();
            let err = validate_server(&t).unwrap_err().to_string();
            assert!(
                err.contains("1.2") || err.to_ascii_lowercase().contains("version"),
                "{err}"
            );
        }
        // minVersion above maxVersion.
        let mut t = server_tls();
        t.min_version = "1.3".to_owned();
        t.max_version = "1.2".to_owned();
        assert!(validate_server(&t).is_err());
    }

    #[test]
    fn version_range_filters_tls_versions() {
        let mut tls = TlsSettings::default();
        let all = version_range(&tls).unwrap();
        assert_eq!(all.len(), 2);
        tls.min_version = "1.3".to_owned();
        let v13 = version_range(&tls).unwrap();
        assert_eq!(v13.len(), 1);
        assert_eq!(v13[0].version, rustls::ProtocolVersion::TLSv1_3);
        tls.min_version = "1.0".to_owned();
        tls.max_version = "1.2".to_owned();
        let v12 = version_range(&tls).unwrap();
        assert_eq!(v12.len(), 1);
        assert_eq!(v12[0].version, rustls::ProtocolVersion::TLSv1_2);
        tls.min_version = "1.1".to_owned();
        assert_eq!(version_range(&tls).unwrap().len(), 1);
        tls.min_version = String::new();
        assert_eq!(version_range(&tls).unwrap().len(), 1);

        // The fingerprint client is TLS 1.3 only.
        let mut fp = TlsSettings {
            fingerprint: "chrome".to_owned(),
            ..Default::default()
        };
        fp.min_version = "1.2".to_owned();
        validate_client(&fp).unwrap();
        fp.min_version = "1.3".to_owned();
        validate_client(&fp).unwrap();
        fp.min_version.clear();
        fp.max_version = "1.2".to_owned();
        let err = validate_client(&fp).unwrap_err().to_string();
        assert!(err.contains("1.3"), "{err}");
    }

    #[test]
    fn cipher_suite_names_map_and_unknown_is_rejected() {
        let mut tls = server_tls();
        tls.cipher_suites =
            "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256".to_owned();
        let suites = parse_cipher_suites(&tls, "inbound").unwrap();
        assert_eq!(suites.len(), 3);
        let mut provider = rustls::crypto::ring::default_provider();
        filter_cipher_suites(&tls, &mut provider, "inbound").unwrap();
        assert_eq!(provider.cipher_suites.len(), 3);
        assert!(build_server_config(&tls, &[]).is_ok());

        // TLS 1.2 names are understood too.
        tls.cipher_suites = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:\
            TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:\
            TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:\
            TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:\
            TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:\
            TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
            .to_owned();
        assert_eq!(parse_cipher_suites(&tls, "inbound").unwrap().len(), 6);

        // Unknown names are rejected with the offending name in the message.
        tls.cipher_suites = "TLS_BOGUS".to_owned();
        let err = validate_server(&tls).unwrap_err().to_string();
        assert!(
            err.to_ascii_lowercase().contains("cipher") && err.contains("TLS_BOGUS"),
            "{err}"
        );
        tls.cipher_suites = "TLS_AES_128_GCM_SHA256:TLS_BOGUS".to_owned();
        assert!(parse_cipher_suites(&tls, "inbound").is_err());

        // Fingerprint client: TLS 1.3 names only; a TLS 1.2-only list is an error.
        let mut fp = TlsSettings {
            fingerprint: "chrome".to_owned(),
            cipher_suites: "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256".to_owned(),
            ..Default::default()
        };
        validate_client(&fp).unwrap();
        assert_eq!(
            fingerprint_cipher_suites(&fp).unwrap(),
            vec![0x1301, 0x1303]
        );
        fp.cipher_suites = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".to_owned();
        let err = validate_client(&fp).unwrap_err().to_string();
        assert!(err.contains("TLS 1.3"), "{err}");
        fp.cipher_suites = "TLS_BOGUS".to_owned();
        assert!(validate_client(&fp).is_err());
    }

    #[test]
    fn inline_pem_certificate_builds_and_caches() {
        let dir = fixture_dir();
        let cert_pem = std::fs::read_to_string(dir.join("localhost.crt")).unwrap();
        let key_pem = std::fs::read_to_string(dir.join("localhost.key")).unwrap();
        let tls = TlsSettings {
            certificates: vec![Certificate {
                certificate: vec![cert_pem],
                key: vec![key_pem],
                ..Default::default()
            }],
            ..Default::default()
        };
        validate_server(&tls).unwrap();
        let first = build_server_config_cached(&tls, &["http/1.1"]).unwrap();
        let second = build_server_config_cached(&tls, &["http/1.1"]).unwrap();
        assert!(Arc::ptr_eq(&first, &second), "inline config must be cached");

        // An entry with neither files nor inline PEM is rejected.
        let empty = TlsSettings {
            certificates: vec![Certificate::default()],
            ..Default::default()
        };
        let err = validate_server(&empty).unwrap_err().to_string();
        assert!(err.contains("certificate"), "{err}");
    }

    #[test]
    fn reject_unknown_sni_matches_certificate_dns_names() {
        let dir = fixture_dir();
        let pem = std::fs::read(dir.join("localhost.crt")).unwrap();
        let certs: Vec<CertificateDer<'static>> =
            rustls_pemfile::certs(&mut BufReader::new(&pem[..]))
                .collect::<std::result::Result<Vec<_>, _>>()
                .unwrap();
        let names = fingerprint::certificate_dns_names(certs[0].as_ref());
        assert!(names.iter().any(|n| n == "localhost"), "{names:?}");
        assert!(fingerprint::sni_matches(&names, "localhost"));
        assert!(fingerprint::sni_matches(&names, "LOCALHOST"));
        assert!(!fingerprint::sni_matches(&names, "wrong.example"));
        assert!(!fingerprint::sni_matches(&names, ""));

        // Wildcards match exactly one left-most label.
        let wildcard = vec!["*.example.com".to_owned()];
        assert!(fingerprint::sni_matches(&wildcard, "a.example.com"));
        assert!(fingerprint::sni_matches(&wildcard, "A.Example.COM"));
        assert!(!fingerprint::sni_matches(&wildcard, "example.com"));
        assert!(!fingerprint::sni_matches(&wildcard, "a.b.example.com"));
        assert!(!fingerprint::sni_matches(&wildcard, "evil-example.com"));
        assert!(!fingerprint::sni_matches(&[], "example.com"));
        // A certificate without DNS SANs rejects everything.
        assert!(fingerprint::certificate_dns_names(&[0x30, 0x00]).is_empty());
    }

    #[tokio::test]
    async fn reject_unknown_sni_handshake() {
        let mut tls = server_tls();
        tls.reject_unknown_sni = true;
        let server = Arc::new(build_server_config(&tls, &[]).unwrap());
        let client = build_client_config(
            &TlsSettings {
                allow_insecure: true,
                ..Default::default()
            },
            &[],
        )
        .unwrap();
        assert!(
            duplex_handshake(server.clone(), client.clone(), "localhost").await,
            "SNI in the certificate must be accepted"
        );
        assert!(
            !duplex_handshake(server.clone(), client.clone(), "wrong.example").await,
            "unknown SNI must be rejected"
        );
        // An IP server name sends no SNI at all, which must also be rejected.
        assert!(!duplex_handshake(server, client, "127.0.0.1").await);

        // rejectUnknownSni=false keeps accepting any SNI.
        let server = Arc::new(build_server_config(&server_tls(), &[]).unwrap());
        let client = build_client_config(
            &TlsSettings {
                allow_insecure: true,
                ..Default::default()
            },
            &[],
        )
        .unwrap();
        assert!(duplex_handshake(server, client, "wrong.example").await);
    }

    #[tokio::test]
    async fn disable_system_root_needs_pin_or_allow_insecure() {
        let server = Arc::new(build_server_config(&server_tls(), &[]).unwrap());
        // No system roots and no pin: the self-signed fixture must be rejected.
        let no_pin = build_client_config(
            &TlsSettings {
                disable_system_root: true,
                ..Default::default()
            },
            &[],
        )
        .unwrap();
        assert!(!duplex_handshake(server.clone(), no_pin, "localhost").await);
        // With a matching pin the handshake succeeds.
        let dir = fixture_dir();
        let pem = std::fs::read(dir.join("localhost.crt")).unwrap();
        let certs: Vec<CertificateDer<'static>> =
            rustls_pemfile::certs(&mut BufReader::new(&pem[..]))
                .collect::<std::result::Result<Vec<_>, _>>()
                .unwrap();
        let pin = hex::encode(Sha256::digest(certs[0].as_ref()));
        let pinned = build_client_config(
            &TlsSettings {
                disable_system_root: true,
                pinned_peer_cert_sha256: pin,
                ..Default::default()
            },
            &[],
        )
        .unwrap();
        assert!(duplex_handshake(server.clone(), pinned, "localhost").await);
        // allowInsecure still works with disableSystemRoot.
        let insecure = build_client_config(
            &TlsSettings {
                disable_system_root: true,
                allow_insecure: true,
                ..Default::default()
            },
            &[],
        )
        .unwrap();
        assert!(duplex_handshake(server, insecure, "localhost").await);
    }
}
