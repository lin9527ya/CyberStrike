//! Outer TLS configuration for Rust carriers.
//!
//! Like the Go Workhorse, outer TLS is a disposable carrier: client
//! certificate verification is intentionally skipped because inner L2
//! Noise_IK is the authentication boundary. The subset of
//! `provision.TLSFingerprintConfig` that rustls can control is applied here
//! (ALPN, TLS version bounds, TLS 1.2/1.3 cipher suite preference, key
//! exchange groups, SNI override, session resumption). Cipher/curve names
//! unknown to rustls are rejected explicitly so a profile never silently
//! degrades.

use std::fmt;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, ProtocolVersion, SignatureScheme};
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsFingerprintConfig {
    #[serde(default)]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub min_version: String,
    #[serde(default)]
    pub max_version: String,
    #[serde(default)]
    pub cipher_suites: Vec<String>,
    #[serde(default)]
    pub curves: Vec<String>,
    #[serde(default)]
    pub server_name: String,
    #[serde(default)]
    pub disable_session_tickets: bool,
    #[serde(default)]
    pub disable_http2: bool,
}

impl TlsFingerprintConfig {
    pub fn parse_option(value: &Option<Value>) -> Result<Option<Self>, String> {
        let Some(v) = value else { return Ok(None) };
        if v.is_null() {
            return Ok(None);
        }
        let mut cfg: TlsFingerprintConfig = serde_json::from_value(v.clone())
            .map_err(|e| format!("config: parse tls_fingerprint: {e}"))?;
        cfg.validate()?;
        Ok(Some(cfg))
    }

    pub fn validate(&mut self) -> Result<(), String> {
        let mut seen_alpn = std::collections::BTreeSet::new();
        for (i, raw) in self.alpn.iter().enumerate() {
            let p = raw.trim();
            if p.is_empty() || p.len() > 32 || !p.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
                return Err(format!("tls_fingerprint.alpn[{i}] must be 1..32 printable bytes"));
            }
            if !seen_alpn.insert(p.to_string()) {
                return Err(format!("tls_fingerprint.alpn duplicates {p:?}"));
            }
        }
        for a in self.alpn.iter_mut() {
            *a = a.trim().to_string();
        }
        let min = parse_version(&self.min_version)?;
        let max = parse_version(&self.max_version)?;
        if let (Some(min), Some(max)) = (min, max) {
            if version_rank(min) > version_rank(max) {
                return Err("tls_fingerprint.min_version must not exceed max_version".into());
            }
        }
        let supported = rustls_cipher_names();
        let mut seen_cipher = std::collections::BTreeSet::new();
        for (i, name) in self.cipher_suites.iter().enumerate() {
            let upper = name.trim().to_uppercase();
            if upper.is_empty() || !supported.iter().any(|s| *s == upper) {
                return Err(format!(
                    "tls_fingerprint.cipher_suites[{i}]: unsupported or unknown rustls cipher suite {name:?}"
                ));
            }
            if !seen_cipher.insert(upper.clone()) {
                return Err(format!("tls_fingerprint.cipher_suites duplicates {name:?}"));
            }
        }
        for (i, name) in self.cipher_suites.iter_mut().enumerate() {
            let _ = i;
            *name = name.trim().to_uppercase();
        }
        let mut seen_curve = std::collections::BTreeSet::new();
        for (_i, name) in self.curves.iter().enumerate() {
            let mapped = map_curve(name)?;
            if !seen_curve.insert(mapped) {
                return Err(format!("tls_fingerprint.curves duplicates {name:?}"));
            }
        }
        self.server_name = self.server_name.trim().to_string();
        if self.server_name.len() > 253
            || !self.server_name.bytes().all(|b| b > 0x20 && b <= 0x7e)
        {
            return Err("tls_fingerprint.server_name contains invalid characters".into());
        }
        Ok(())
    }

    pub fn effective_server_name<'a>(&'a self, fallback: &'a str) -> &'a str {
        if self.server_name.is_empty() { fallback } else { &self.server_name }
    }
}

fn parse_version(raw: &str) -> Result<Option<ProtocolVersion>, String> {
    match raw.trim().to_lowercase().as_str() {
        "" | "auto" | "default" => Ok(None),
        "1.2" | "tls1.2" | "tls12" | "tlsv1.2" => Ok(Some(ProtocolVersion::TLSv1_2)),
        "1.3" | "tls1.3" | "tls13" | "tlsv1.3" => Ok(Some(ProtocolVersion::TLSv1_3)),
        other => Err(format!("unsupported TLS version {other:?} (want 1.2 or 1.3)")),
    }
}

fn version_rank(v: ProtocolVersion) -> u8 {
    match v {
        ProtocolVersion::TLSv1_2 => 12,
        _ => 13,
    }
}

fn rustls_cipher_names() -> Vec<String> {
    let provider = rustls::crypto::ring::default_provider();
    provider
        .cipher_suites
        .iter()
        .map(|cs| format!("{:?}", cs.suite()).to_uppercase())
        .collect()
}

fn map_curve(name: &str) -> Result<String, String> {
    let norm = name.trim().to_uppercase().replace('_', "").replace('-', "");
    let mapped = match norm.as_str() {
        "X25519" => "X25519",
        "P256" => "SECP256R1",
        "P384" => "SECP384R1",
        "P521" => {
            return Err("tls_fingerprint.curves: P-521 is not supported by rustls".into());
        }
        _ => return Err(format!("unsupported TLS curve {name:?} (want X25519, P-256 or P-384)")),
    };
    Ok(mapped.to_string())
}

fn filtered_provider(fp: Option<&TlsFingerprintConfig>) -> Result<CryptoProvider, String> {
    let mut provider = rustls::crypto::ring::default_provider();
    let Some(fp) = fp else { return Ok(provider) };
    if !fp.cipher_suites.is_empty() {
        let want = &fp.cipher_suites;
        provider.cipher_suites.retain(|cs| {
            let name = format!("{:?}", cs.suite()).to_uppercase();
            want.iter().any(|w| *w == name)
        });
        if provider.cipher_suites.is_empty() {
            return Err("tls_fingerprint.cipher_suites matched no rustls cipher suites".into());
        }
    }
    if !fp.curves.is_empty() {
        let mapped: Vec<String> = fp
            .curves
            .iter()
            .filter_map(|c| map_curve(c).ok())
            .collect();
        provider.kx_groups.retain(|g| {
            let name = format!("{g:?}").to_uppercase();
            mapped.iter().any(|w| *w == name)
        });
        if provider.kx_groups.is_empty() {
            return Err("tls_fingerprint.curves matched no rustls key exchange groups".into());
        }
    }
    Ok(provider)
}

#[derive(Debug)]
struct NoVerify {
    schemes: Vec<SignatureScheme>,
}

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

impl fmt::Display for TlsFingerprintConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "alpn={:?} versions={}..{} ciphers={} curves={} sni={}",
            self.alpn,
            self.min_version,
            self.max_version,
            self.cipher_suites.len(),
            self.curves.len(),
            self.server_name
        )
    }
}

/// Builds a rustls client config with the subset of fingerprint knobs that
/// rustls supports. `alpn_override` is used only when the fingerprint leaves
/// ALPN empty.
pub fn build_client_config(
    fp: Option<&TlsFingerprintConfig>,
    alpn_override: &[Vec<u8>],
) -> Result<Arc<ClientConfig>, String> {
    let provider = filtered_provider(fp)?;
    let schemes = provider.signature_verification_algorithms.supported_schemes();
    let min = match fp {
        Some(f) => parse_version(&f.min_version)?,
        None => None,
    };
    let max = match fp {
        Some(f) => parse_version(&f.max_version)?,
        None => None,
    };
    // Explicit version list: default includes TLS 1.3 and TLS 1.2.
    let min13 = min == Some(ProtocolVersion::TLSv1_3);
    let max12 = max == Some(ProtocolVersion::TLSv1_2);
    let versions: Vec<&'static rustls::SupportedProtocolVersion> = if min13 {
        vec![&rustls::version::TLS13]
    } else if max12 {
        vec![&rustls::version::TLS12]
    } else {
        vec![&rustls::version::TLS13, &rustls::version::TLS12]
    };
    let builder = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&versions)
        .map_err(|e| format!("tls_fingerprint: protocol versions: {e}"))?;
    let mut cfg = builder
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify { schemes }))
        .with_no_client_auth();
    if let Some(fp) = fp {
        if !fp.alpn.is_empty() {
            cfg.alpn_protocols = fp.alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
        } else if !alpn_override.is_empty() {
            cfg.alpn_protocols = alpn_override.to_vec();
        }
        if fp.disable_session_tickets {
            cfg.resumption = rustls::client::Resumption::disabled();
        }
    } else if !alpn_override.is_empty() {
        cfg.alpn_protocols = alpn_override.to_vec();
    }
    Ok(Arc::new(cfg))
}

/// Applies the same fingerprint subset to a reqwest HTTP client builder.
pub fn apply_to_reqwest(
    mut builder: reqwest::ClientBuilder,
    fp: Option<&TlsFingerprintConfig>,
) -> Result<reqwest::ClientBuilder, String> {
    builder = builder.danger_accept_invalid_certs(true);
    if let Some(fp) = fp {
        let alpn = if fp.disable_http2 { vec![] } else { vec![] };
        let cfg = build_client_config(Some(fp), &alpn)?;
        builder = builder.use_preconfigured_tls((*cfg).clone());
    }
    Ok(builder)
}

pub fn server_name_for(host: &str, fp: Option<&TlsFingerprintConfig>) -> Result<rustls::pki_types::ServerName<'static>, String> {
    let name = match fp {
        Some(f) => f.effective_server_name(host),
        None => host,
    };
    rustls::pki_types::ServerName::try_from(name.to_string())
        .map_err(|e| format!("invalid TLS server name {name:?}: {e}"))
}
