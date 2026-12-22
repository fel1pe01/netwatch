use crate::monitoring::validation::ValidatedTarget;
use crate::monitoring::HealthCheckResult;
use crate::ssrf::SsrfPolicy;
use anyhow::Result;
use chrono::{DateTime, Utc};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::RootCertStore;
use std::sync::Arc;
use std::time::{Duration as StdDuration, Instant};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

/// TLS certificate health check
pub async fn check_tls(
    hostname: &str,
    port: u16,
    timeout_ms: u64,
    check_expiry_days: Option<u64>,
    verify_hostname: bool,
) -> Result<HealthCheckResult> {
    let timeout_duration = StdDuration::from_millis(timeout_ms);
    let start = Instant::now();
    let now = Utc::now();

    let addr = format!("{}:{}", hostname, port);
    let server_name = ServerName::try_from(hostname)?.to_owned();

    let root_store = system_root_store()?;

    let config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();

    let connector = TlsConnector::from(Arc::new(config));

    let tcp_stream = timeout(timeout_duration, TcpStream::connect(&addr)).await??;
    let tls_stream =
        timeout(timeout_duration, connector.connect(server_name, tcp_stream)).await??;

    let (_, connection) = tls_stream.get_ref();
    let peer_certs_opt = connection.peer_certificates();

    let latency_ms = start.elapsed().as_millis();

    let (success, error, _cert_info) = if let Some(peer_certs) = peer_certs_opt {
        if let Some(cert) = peer_certs.first() {
            let x509 = x509_parser::parse_x509_certificate(cert.as_ref())?.1;

            let not_after = DateTime::from_timestamp(x509.validity().not_after.timestamp(), 0)
                .unwrap_or(Utc::now());
            let days_until_expiry = (not_after - Utc::now()).num_days();

            let expiry_ok = check_expiry_days.is_none_or(|days| days_until_expiry >= days as i64);

            let hostname_ok = if verify_hostname {
                match x509.subject_alternative_name() {
                    Ok(Some(san)) => san.value.general_names.iter().any(|name| {
                        matches!(name, x509_parser::extensions::GeneralName::DNSName(dns) if **dns == *hostname)
                    }),
                    Ok(None) => false,
                    Err(_) => false,
                }
            } else {
                true
            };

            let overall_success = expiry_ok && hostname_ok;

            let error_msg = if !expiry_ok {
                Some(format!("certificate expires in {} days", days_until_expiry))
            } else if !hostname_ok {
                Some("hostname verification failed".to_string())
            } else {
                None
            };

            let cert_info = Some(serde_json::json!({
                "subject": x509.subject().to_string(),
                "issuer": x509.issuer().to_string(),
                "not_before": x509.validity().not_before.to_string(),
                "not_after": x509.validity().not_after.to_string(),
                "days_until_expiry": days_until_expiry,
                "serial_number": x509.serial.to_string(),
                "signature_algorithm": x509.signature_algorithm.oid().to_string(),
            }));

            (overall_success, error_msg, cert_info)
        } else {
            (
                false,
                Some("no peer certificate in chain".to_string()),
                None,
            )
        }
    } else {
        (false, Some("no peer certificate".to_string()), None)
    };

    let latency = if success { Some(latency_ms) } else { None };

    Ok(HealthCheckResult {
        target: format!("{}:{}", hostname, port),
        protocol: "tls".to_string(),
        timestamp: now,
        success,
        latency_ms: latency,
        error,
        observed_at: now,
        timeout_ms,
        evidence: "tls_probe".to_string(),
    })
}

/// TLS check with certificate chain validation
pub async fn check_tls_full(
    hostname: &str,
    port: u16,
    timeout_ms: u64,
) -> Result<HealthCheckResult> {
    check_tls(hostname, port, timeout_ms, Some(30), true).await
}

/// TLS certificate health check with SSRF validation
pub async fn check_tls_with_ssrf(
    policy: &SsrfPolicy,
    hostname: &str,
    port: u16,
    timeout_ms: u64,
    check_expiry_days: Option<u64>,
    verify_hostname: bool,
) -> Result<HealthCheckResult> {
    // Validate target against SSRF policy
    let validated = ValidatedTarget::new(policy, hostname, port).await?;

    // Use the first resolved IP for the actual connection
    let addr = validated
        .primary_addr()
        .ok_or_else(|| anyhow::anyhow!("No valid resolved addresses"))?;

    let timeout_duration = StdDuration::from_millis(timeout_ms);
    let start = Instant::now();
    let now = Utc::now();

    let server_name = ServerName::try_from(hostname)?.to_owned();

    let root_store = system_root_store()?;

    let config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();

    let connector = TlsConnector::from(Arc::new(config));

    let tcp_stream = timeout(timeout_duration, TcpStream::connect(addr)).await??;
    let tls_stream =
        timeout(timeout_duration, connector.connect(server_name, tcp_stream)).await??;

    let (_, connection) = tls_stream.get_ref();
    let peer_certs_opt = connection.peer_certificates();

    let latency_ms = start.elapsed().as_millis();

    let (success, error, _cert_info) = if let Some(peer_certs) = peer_certs_opt {
        if let Some(cert) = peer_certs.first() {
            let x509 = x509_parser::parse_x509_certificate(cert.as_ref())?.1;

            let not_after = DateTime::from_timestamp(x509.validity().not_after.timestamp(), 0)
                .unwrap_or(Utc::now());
            let days_until_expiry = (not_after - Utc::now()).num_days();

            let expiry_ok = check_expiry_days.is_none_or(|days| days_until_expiry >= days as i64);

            let hostname_ok = if verify_hostname {
                match x509.subject_alternative_name() {
                    Ok(Some(san)) => san.value.general_names.iter().any(|name| {
                        matches!(name, x509_parser::extensions::GeneralName::DNSName(dns) if **dns == *hostname)
                    }),
                    Ok(None) => false,
                    Err(_) => false,
                }
            } else {
                true
            };

            let overall_success = expiry_ok && hostname_ok;

            let error_msg = if !expiry_ok {
                Some(format!("certificate expires in {} days", days_until_expiry))
            } else if !hostname_ok {
                Some("hostname verification failed".to_string())
            } else {
                None
            };

            let cert_info = Some(serde_json::json!({
                "subject": x509.subject().to_string(),
                "issuer": x509.issuer().to_string(),
                "not_before": x509.validity().not_before.to_string(),
                "not_after": x509.validity().not_after.to_string(),
                "days_until_expiry": days_until_expiry,
                "serial_number": x509.serial.to_string(),
                "signature_algorithm": x509.signature_algorithm.oid().to_string(),
            }));

            (overall_success, error_msg, cert_info)
        } else {
            (
                false,
                Some("no peer certificate in chain".to_string()),
                None,
            )
        }
    } else {
        (false, Some("no peer certificate".to_string()), None)
    };

    let latency = if success { Some(latency_ms) } else { None };

    Ok(HealthCheckResult {
        target: format!("{}:{}", hostname, port),
        protocol: "tls".to_string(),
        timestamp: now,
        success,
        latency_ms: latency,
        error,
        observed_at: now,
        timeout_ms,
        evidence: "tls_probe".to_string(),
    })
}

/// Root store built from the system trust store. A file of the store that cannot be
/// read, or a certificate that does not parse, is skipped (logged at debug level):
/// `CertificateResult::expect` used to panic on the first, and `RootCertStore::add`
/// failed the whole check on the second. Only an empty store is an error.
fn system_root_store() -> Result<RootCertStore> {
    let loaded = rustls_native_certs::load_native_certs();
    for e in &loaded.errors {
        tracing::debug!(error = %e, "skipped part of the system trust store");
    }
    root_store_from(loaded.certs)
}

fn root_store_from(certs: Vec<CertificateDer<'static>>) -> Result<RootCertStore> {
    let mut store = RootCertStore::empty();
    let (added, ignored) = store.add_parsable_certificates(certs);
    if ignored > 0 {
        tracing::debug!(
            ignored,
            "skipped unparsable certificates of the system trust store"
        );
    }
    if added == 0 {
        anyhow::bail!("no usable CA certificate in the system trust store");
    }
    Ok(store)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unparsable_certificates_are_skipped_and_an_empty_store_is_an_error() {
        let garbage = CertificateDer::from(vec![0x30, 0x03, 0x02, 0x01, 0x00]);
        let mut certs = vec![garbage.clone()];
        certs.extend(
            webpki_root_certs::TLS_SERVER_ROOT_CERTS
                .iter()
                .take(2)
                .cloned(),
        );
        let store = root_store_from(certs).expect("two usable roots");
        assert_eq!(store.len(), 2);

        let err = root_store_from(vec![garbage]).expect_err("no usable root");
        assert!(
            err.to_string().contains("no usable CA certificate"),
            "{err}"
        );
        assert!(root_store_from(Vec::new()).is_err());
    }
}
