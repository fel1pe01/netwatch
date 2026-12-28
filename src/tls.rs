//! TLS for the API server (rustls): certificate loading, minimum version, ALPN and
//! optional client certificate authentication (mTLS). The server loop is in
//! `server.rs`.

use anyhow::{Context, Result};
use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use serde::{Deserialize, Serialize};
use std::fs;
use std::sync::Arc;

/// The cryptography of the API server and of the HTTPS and TLS checks: the default one of rustls,
/// which wants to be told
pub(crate) fn crypto() -> Arc<CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}

/// TLS configuration for the HTTP server
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsConfig {
    /// Enable TLS (default: false)
    pub enabled: bool,
    /// Path to certificate file (PEM format): leaf first, then intermediates
    pub cert_file: Option<String>,
    /// Path to private key file (PEM format: PKCS#8, PKCS#1 RSA or SEC1 EC)
    pub key_file: Option<String>,
    /// Minimum TLS version: "1.2" (default) or "1.3"
    #[serde(default = "default_min_version")]
    pub min_version: String,
    /// Whether to require client certificate authentication (mTLS)
    #[serde(default)]
    pub require_client_auth: bool,
    /// CA bundle (PEM) that client certificates must chain to (mTLS)
    pub ca_file: Option<String>,
}

fn default_min_version() -> String {
    "1.2".to_string()
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            cert_file: None,
            key_file: None,
            min_version: default_min_version(),
            require_client_auth: false,
            ca_file: None,
        }
    }
}

/// ALPN offered by the server: the server loop speaks HTTP/2 and HTTP/1.1.
const ALPN: [&[u8]; 2] = [b"h2", b"http/1.1"];

impl TlsConfig {
    /// Load and validate TLS configuration, returning a ServerConfig if enabled.
    /// Any problem (missing or unreadable files, a key that does not match the
    /// certificate, an unknown `min_version`) is an error: the server never falls back
    /// to plain HTTP when TLS was asked for.
    pub fn load_server_config(&self) -> Result<Option<Arc<ServerConfig>>> {
        if !self.enabled {
            return Ok(None);
        }
        self.validate()?;

        let cert_file = self
            .cert_file
            .as_ref()
            .context("TLS enabled but cert_file not configured")?;
        let key_file = self
            .key_file
            .as_ref()
            .context("TLS enabled but key_file not configured")?;

        let cert_chain = load_certs(cert_file)
            .with_context(|| format!("Failed to load certificates from {}", cert_file))?;
        let private_key = load_private_key(key_file)
            .with_context(|| format!("Failed to load private key from {}", key_file))?;

        let versions: &[&'static rustls::SupportedProtocolVersion] = match self.min_version.as_str()
        {
            "1.3" => &[&rustls::version::TLS13],
            _ => &[&rustls::version::TLS13, &rustls::version::TLS12],
        };
        let builder = ServerConfig::builder_with_provider(crypto())
            .with_protocol_versions(versions)
            .context("Failed to set the TLS versions")?;

        let mut config = if self.require_client_auth {
            let ca_file = self
                .ca_file
                .as_ref()
                .context("mTLS enabled but ca_file not configured")?;
            let ca_certs = load_certs(ca_file)
                .with_context(|| format!("Failed to load CA certificates from {}", ca_file))?;
            let mut root_store = rustls::RootCertStore::empty();
            for cert in ca_certs {
                root_store
                    .add(cert)
                    .context("Failed to add CA certificate to root store")?;
            }
            let client_auth = rustls::server::WebPkiClientVerifier::builder_with_provider(
                root_store.into(),
                crypto(),
            )
            .build()
            .context("Failed to build client verifier")?;
            builder
                .with_client_cert_verifier(client_auth)
                .with_single_cert(cert_chain, private_key)
                .context("Failed to create TLS server config with client auth")?
        } else {
            builder
                .with_no_client_auth()
                .with_single_cert(cert_chain, private_key)
                .context("Failed to create TLS server config with certificate")?
        };

        config.max_early_data_size = 0;
        config.alpn_protocols = ALPN.iter().map(|p| p.to_vec()).collect();
        Ok(Some(Arc::new(config)))
    }

    /// Validate configuration without loading certificates
    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if self.cert_file.is_none() {
            anyhow::bail!("TLS enabled but cert_file not configured");
        }
        if self.key_file.is_none() {
            anyhow::bail!("TLS enabled but key_file not configured");
        }
        if self.require_client_auth && self.ca_file.is_none() {
            anyhow::bail!("mTLS enabled but ca_file not configured");
        }
        if !matches!(self.min_version.as_str(), "1.2" | "1.3") {
            anyhow::bail!(
                "tls.min_version must be \"1.2\" or \"1.3\", got {:?}",
                self.min_version
            );
        }
        Ok(())
    }
}

/// Load certificates from a PEM file
pub(crate) fn load_certs(path: &str) -> Result<Vec<CertificateDer<'static>>> {
    let content =
        fs::read(path).with_context(|| format!("Failed to read certificate file: {}", path))?;

    // The error of the parser may quote the file, and whoever got the option wrong put the key here:
    // it is not told, neither here nor in that of the key
    let certs = CertificateDer::pem_slice_iter(&content)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| anyhow::anyhow!("Failed to parse certificates from {}", path))?;

    if certs.is_empty() {
        anyhow::bail!("No certificates found in {}", path);
    }

    Ok(certs)
}

/// Load private key from a PEM file (supports PKCS#8, PKCS#1 and SEC1)
fn load_private_key(path: &str) -> Result<PrivateKeyDer<'static>> {
    let content =
        fs::read(path).with_context(|| format!("Failed to read private key file: {}", path))?;

    // Any of PKCS#8, PKCS#1 (RSA) and SEC1 (EC), whichever comes first in the file
    PrivateKeyDer::from_pem_slice(&content).map_err(|_| {
        anyhow::anyhow!(
            "Failed to parse private key from {} (tried PKCS#8, PKCS#1 RSA, SEC1 EC)",
            path
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> String {
        format!("{}/tests/fixtures/tls/{}", env!("CARGO_MANIFEST_DIR"), name)
    }

    fn enabled() -> TlsConfig {
        TlsConfig {
            enabled: true,
            cert_file: Some(fixture("server.pem")),
            key_file: Some(fixture("server.key")),
            ..TlsConfig::default()
        }
    }

    #[test]
    fn test_tls_config_default() {
        let config = TlsConfig::default();
        assert!(!config.enabled);
        assert!(config.cert_file.is_none());
        assert!(config.key_file.is_none());
        assert!(!config.require_client_auth);
        assert!(config.load_server_config().unwrap().is_none());
    }

    #[test]
    fn test_tls_config_validation_disabled() {
        let config = TlsConfig::default();
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_tls_config_validation_missing_cert() {
        let config = TlsConfig {
            cert_file: None,
            ..enabled()
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn test_tls_config_validation_missing_key() {
        let config = TlsConfig {
            key_file: None,
            ..enabled()
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn unreadable_files_fail_instead_of_falling_back_to_plain_http() {
        let config = TlsConfig {
            cert_file: Some("/nonexistent/cert.pem".to_string()),
            key_file: Some("/nonexistent/key.pem".to_string()),
            ..enabled()
        };
        assert!(config.load_server_config().is_err());
        // A key that does not belong to the certificate is refused too
        let mismatched = TlsConfig {
            key_file: Some(fixture("client.key")),
            ..enabled()
        };
        assert!(mismatched.load_server_config().is_err());
    }

    #[test]
    fn a_private_key_is_read_in_each_of_its_formats() {
        let key = |name: &str| load_private_key(&fixture(name)).unwrap();
        assert!(matches!(key("server.key"), PrivateKeyDer::Pkcs8(_)));
        assert!(matches!(key("rsa-pkcs1.key"), PrivateKeyDer::Pkcs1(_)));
        // As `openssl ecparam -genkey` writes it, with the name of the curve before the key
        assert!(matches!(key("server-sec1.key"), PrivateKeyDer::Sec1(_)));
        let sec1 = TlsConfig {
            key_file: Some(fixture("server-sec1.key")),
            ..enabled()
        };
        assert!(sec1.load_server_config().unwrap().is_some());
    }

    #[test]
    fn a_key_that_cannot_be_read_does_not_get_to_the_error() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("broken.key");
        let path = file.to_str().unwrap();
        // The parser quotes what it does not understand as a list of bytes
        let secret = "c2VjcmV0";
        let bytes = format!("{:?}", secret.as_bytes());
        let bytes = bytes.trim_matches(['[', ']']);
        for content in [
            "-----BEGIN PRIVATE KEY-----\nc2VjcmV0!\n-----END PRIVATE KEY-----\n",
            "-----BEGIN PRIVATE KEY c2VjcmV0!\n",
            // Without its line breaks, as when it comes from a variable
            "-----BEGIN PRIVATE KEY-----c2VjcmV0-----END PRIVATE KEY-----\n",
            "c2VjcmV0!\n",
        ] {
            fs::write(path, content).unwrap();
            // Also with the key where the certificate goes
            for error in [
                load_private_key(path).unwrap_err(),
                load_certs(path).unwrap_err(),
            ] {
                let told = format!("{error:?}");
                assert!(told.contains(path), "{told}");
                assert!(!told.contains(secret) && !told.contains(bytes), "{told}");
            }
        }
    }

    #[test]
    fn loads_the_fixture_certificate_with_alpn() {
        let config = enabled().load_server_config().unwrap().unwrap();
        assert_eq!(
            config.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
    }

    #[test]
    fn mtls_keeps_alpn_and_needs_a_ca_file() {
        let without_ca = TlsConfig {
            require_client_auth: true,
            ..enabled()
        };
        assert!(without_ca.validate().is_err());
        let with_ca = TlsConfig {
            require_client_auth: true,
            ca_file: Some(fixture("ca.pem")),
            ..enabled()
        };
        let config = with_ca.load_server_config().unwrap().unwrap();
        assert_eq!(config.alpn_protocols.len(), 2);
    }

    #[test]
    fn min_version_is_validated() {
        for ok in ["1.2", "1.3"] {
            let config = TlsConfig {
                min_version: ok.to_string(),
                ..enabled()
            };
            assert!(config.load_server_config().unwrap().is_some(), "{ok}");
        }
        let bad = TlsConfig {
            min_version: "1.1".to_string(),
            ..enabled()
        };
        assert!(bad.validate().is_err());
        assert!(bad.load_server_config().is_err());
    }
}
