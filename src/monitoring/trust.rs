//! Trust anchors for outbound TLS (HTTPS and TLS checks): the system trust store, read
//! once per process, plus an optional CA file of the check (an internal CA).
//!
//! Reading the system store parses every certificate under `/etc/ssl/certs` and takes
//! milliseconds; it used to happen inside the timed part of every TLS check. A change
//! to the system store is picked up on the next restart.

use anyhow::Result;
use rustls::pki_types::CertificateDer;
use rustls::RootCertStore;
use std::sync::{Arc, OnceLock};

static SYSTEM_ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();

/// The system trust store. A file of the store that cannot be read, or a certificate
/// that does not parse, is skipped (logged at debug level); the store may be empty.
pub fn system_roots() -> Arc<RootCertStore> {
    SYSTEM_ROOTS
        .get_or_init(|| {
            let loaded = rustls_native_certs::load_native_certs();
            for e in &loaded.errors {
                tracing::debug!(error = %e, "skipped part of the system trust store");
            }
            Arc::new(store_from(loaded.certs))
        })
        .clone()
}

/// Does now what the first TLS connection of the process would wait for: it reads the system store, and
/// asks for a random number, because before the first one the cryptographic library measures the
/// processor for some 50 ms. The first HTTPS or TLS check told that as latency of its target.
pub fn prepare() {
    system_roots();
    // Without random numbers every handshake fails, and says why
    let _ = crate::tls::crypto().secure_random.fill(&mut [0; 32]);
}

fn store_from(certs: Vec<CertificateDer<'static>>) -> RootCertStore {
    let mut store = RootCertStore::empty();
    let (_, ignored) = store.add_parsable_certificates(certs);
    if ignored > 0 {
        tracing::debug!(
            ignored,
            "skipped unparsable certificates of the system trust store"
        );
    }
    store
}

/// The roots a check trusts: the system store plus the certificates of `ca_file`
/// (PEM). An unreadable `ca_file`, one without certificates, or an empty result is an
/// error.
pub fn root_store(ca_file: Option<&str>) -> Result<Arc<RootCertStore>> {
    let system = system_roots();
    let Some(path) = ca_file else {
        if system.is_empty() {
            anyhow::bail!("no usable CA certificate in the system trust store");
        }
        return Ok(system);
    };
    let mut store = (*system).clone();
    let (added, _) = store.add_parsable_certificates(crate::tls::load_certs(path)?);
    if added == 0 {
        anyhow::bail!("no usable CA certificate in {}", path);
    }
    Ok(Arc::new(store))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unparsable_certificates_are_skipped() {
        let garbage = CertificateDer::from(vec![0x30, 0x03, 0x02, 0x01, 0x00]);
        let mut certs = vec![garbage.clone()];
        certs.extend(
            webpki_root_certs::TLS_SERVER_ROOT_CERTS
                .iter()
                .take(2)
                .cloned(),
        );
        assert_eq!(store_from(certs).len(), 2);
        assert!(store_from(vec![garbage]).is_empty());
    }

    #[test]
    fn a_ca_file_adds_its_certificates_and_must_be_usable() {
        let ca = format!("{}/tests/fixtures/tls/ca.pem", env!("CARGO_MANIFEST_DIR"));
        let store = root_store(Some(&ca)).unwrap();
        assert_eq!(store.len(), system_roots().len() + 1);

        let key = format!(
            "{}/tests/fixtures/tls/server.key",
            env!("CARGO_MANIFEST_DIR")
        );
        assert!(root_store(Some(&key)).is_err(), "no certificate in a key");
        assert!(root_store(Some("/nonexistent/ca.pem")).is_err());
    }
}
