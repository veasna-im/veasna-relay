//! TLS certificate loading and validation (used by `check-config` and standalone QUIC).

use std::{net::IpAddr, path::Path, sync::Arc};

use anyhow::{Context, Result, anyhow, bail};
use rustls::SignatureScheme;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use x509_parser::{
    extensions::GeneralName,
    prelude::{FromDer, X509Certificate},
};

/// Signature schemes permitted for TLS 1.3 server authentication (RFC 8446 §4.2.3).
const TLS13_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ECDSA_NISTP521_SHA512,
    SignatureScheme::ED25519,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA512,
];

/// Reads all PEM certificates from `path`.
pub fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let certs = CertificateDer::pem_file_iter(path)
        .with_context(|| format!("cannot open certificate {}", path.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("cannot read certificates from {}", path.display()))?;
    if certs.is_empty() {
        bail!("no certificates in {}", path.display());
    }
    Ok(certs)
}

/// Reads a PEM private key from `path`.
pub fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_file(path).with_context(|| format!("cannot read private key {}", path.display()))
}

/// Validates certificates referenced by `cfg` (used by `check-config`).
pub fn check_config_certs(cfg: &crate::config::Config) -> Result<()> {
    let quic_on = cfg.quic_enabled();
    match &cfg.tls {
        Some(tls) => match tls.cert_mode {
            crate::config::CertMode::Acme => Ok(()),
            crate::config::CertMode::Manual | crate::config::CertMode::Reloading => {
                let hostnames = cfg
                    .quic
                    .as_ref()
                    .filter(|q| !q.hostnames.is_empty())
                    .map(|q| q.hostnames.as_slice())
                    .unwrap_or(&tls.hostnames);
                validate_cert_files(&tls.cert_path(), &tls.key_path(), hostnames, quic_on)
            }
        },
        None if quic_on => {
            let quic = cfg
                .quic
                .as_ref()
                .ok_or_else(|| anyhow!("QUIC is enabled but [quic] is missing"))?;
            let cert_path = quic
                .cert_path
                .as_deref()
                .ok_or_else(|| anyhow!("QUIC is enabled without [tls] but quic.cert_path is not set"))?;
            let key_path = quic
                .key_path
                .as_deref()
                .ok_or_else(|| anyhow!("QUIC is enabled without [tls] but quic.key_path is not set"))?;
            validate_cert_files(cert_path, key_path, &quic.hostnames, true)
        }
        None => Ok(()),
    }
}

/// Validates a PEM certificate chain and private key for TLS 1.3 / QUIC use and optional hostnames.
pub fn validate_cert_files(
    cert_path: &Path,
    key_path: &Path,
    hostnames: &[String],
    require_tls13: bool,
) -> Result<()> {
    let certs = load_certs(cert_path)?;
    let key = load_key(key_path)?;
    validate_cert_der(&certs, key, hostnames, require_tls13)
}

/// Validates parsed DER certificates and a private key.
pub fn validate_cert_der(
    certs: &[CertificateDer<'static>],
    key: PrivateKeyDer<'static>,
    hostnames: &[String],
    require_tls13: bool,
) -> Result<()> {
    let leaf_der = certs
        .first()
        .ok_or_else(|| anyhow!("certificate chain is empty"))?;
    let (_, cert) = X509Certificate::from_der(leaf_der.as_ref())
        .map_err(|e| anyhow!("cannot parse leaf X.509 certificate: {e}"))?;

    if !cert.validity().is_valid() {
        bail!("certificate is expired or not yet valid");
    }

    if let Ok(Some(eku)) = cert.extended_key_usage()
        && !eku.value.server_auth
        && !eku.value.any
    {
        bail!("certificate extended key usage does not allow TLS server authentication");
    }

    let provider = Arc::new(crate::cert::tls_provider());

    if require_tls13 {
        let certified = rustls::sign::CertifiedKey::from_der(certs.to_vec(), key.clone_key(), &provider)
            .context("certificate and private key do not match or are unsupported")?;
        if certified.key.choose_scheme(TLS13_SCHEMES).is_none() {
            bail!("certificate private key does not support any TLS 1.3 signature scheme");
        }
        rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .context("TLS 1.3 not supported")?
            .with_no_client_auth()
            .with_single_cert(certs.to_vec(), key)
            .context("certificate is not usable with TLS 1.3")?;
    } else {
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .context("TLS protocol versions")?
            .with_no_client_auth()
            .with_single_cert(certs.to_vec(), key)
            .context("certificate and private key are not usable for TLS")?;
    }

    if !hostnames.is_empty() {
        let san = cert
            .subject_alternative_name()
            .map_err(|e| anyhow!("cannot parse certificate SAN extension: {e}"))?
            .ok_or_else(|| {
                anyhow!("certificate has no Subject Alternative Names (cannot cover configured hostnames)")
            })?;
        for host in hostnames {
            if !san_covers_host(&san.value.general_names, host) {
                bail!("certificate does not cover hostname {host:?}");
            }
        }
    }

    Ok(())
}

fn san_covers_host(names: &[GeneralName<'_>], host: &str) -> bool {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return names.iter().any(|n| match n {
            GeneralName::IPAddress(bytes) => match (ip, bytes.len()) {
                (IpAddr::V4(v4), 4) => bytes == &v4.octets(),
                (IpAddr::V6(v6), 16) => bytes == &v6.octets(),
                _ => false,
            },
            _ => false,
        });
    }
    let host = host.trim_end_matches('.');
    names.iter().any(|n| match n {
        GeneralName::DNSName(pattern) => dns_matches(pattern.trim_end_matches('.'), host),
        _ => false,
    })
}

fn dns_matches(pattern: &str, host: &str) -> bool {
    if pattern.eq_ignore_ascii_case(host) {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        // RFC 6125: wildcard matches exactly one left-most label.
        if let Some(rest) = host.strip_suffix(suffix)
            && let Some(label) = rest.strip_suffix('.')
        {
            return !label.is_empty() && !label.contains('.');
        }
        // Case-insensitive suffix comparison.
        let suffix_len = suffix.len();
        if host.len() > suffix_len + 1 {
            let split = host.len() - suffix_len;
            if host.is_char_boundary(split)
                && host[split..].eq_ignore_ascii_case(suffix)
                && host.as_bytes()[split - 1] == b'.'
            {
                let label = &host[..split - 1];
                return !label.is_empty() && !label.contains('.');
            }
        }
    }
    false
}

/// The rustls crypto provider for the relay's own TLS (ACME, the HTTPS front, the relay server).
///
/// rustls 0.23.48 marks *ring*'s provider deprecated because it has no post-quantum key
/// exchange. The relay keeps using it for now (same behaviour as before); moving to a
/// post-quantum provider is a separate change.
#[allow(deprecated)]
pub fn tls_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_cert(sans: Vec<String>) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        let cert = rcgen::generate_simple_self_signed(sans).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());
        (vec![cert_der], key_der)
    }

    #[test]
    fn valid_cert_passes_hostname_and_tls13_check() {
        let (certs, key) = generate_cert(vec!["relay.example.com".into(), "127.0.0.1".into()]);
        validate_cert_der(
            &certs,
            key,
            &["relay.example.com".into(), "127.0.0.1".into()],
            true,
        )
        .unwrap();
    }

    #[test]
    fn wildcard_san_matches_single_label_only() {
        assert!(dns_matches("*.example.com", "relay.example.com"));
        assert!(dns_matches("*.EXAMPLE.COM", "Relay.Example.Com"));
        assert!(!dns_matches("*.example.com", "example.com"));
        assert!(!dns_matches("*.example.com", "a.b.example.com"));
    }

    #[test]
    fn mismatched_hostname_fails() {
        let (certs, key) = generate_cert(vec!["other.example.com".into()]);
        let err = validate_cert_der(&certs, key, &["relay.example.com".into()], true)
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not cover hostname"), "{err}");
    }

    #[test]
    fn mismatched_key_fails() {
        let (certs, _) = generate_cert(vec!["relay.example.com".into()]);
        let (_, wrong_key) = generate_cert(vec!["relay.example.com".into()]);
        assert!(validate_cert_der(&certs, wrong_key, &["relay.example.com".into()], true).is_err());
    }

    #[test]
    fn non_server_eku_fails() {
        let mut params = rcgen::CertificateParams::new(vec!["relay.example.com".into()]).unwrap();
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let kp = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&kp).unwrap();
        let certs = vec![cert.der().clone()];
        let key = PrivateKeyDer::Pkcs8(kp.serialize_der().into());
        let err = validate_cert_der(&certs, key, &["relay.example.com".into()], true)
            .unwrap_err()
            .to_string();
        assert!(err.contains("extended key usage"), "{err}");
    }
}
