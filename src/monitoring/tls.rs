//! TLS synthetic checks: handshake with certificate verification and days left before
//! the certificate expires.
//!
//! rustls verifies the chain and the name (wildcards and IP addresses included) during
//! the handshake. Until 2026-12-23 the check also compared the name with the DNS SANs
//! by exact string match, so a wildcard certificate (`*.example.com`) or an IP target
//! failed with `hostname verification failed` although the handshake had verified it,
//! and `verify_hostname: false` changed nothing because rustls still checked the name.
//! Now `verify_hostname: false` keeps the chain and expiry verification and accepts a
//! certificate issued for another name.

use crate::monitoring::connect::{self, Failure};
use crate::monitoring::{trust, CheckPhases, HealthCheckResult};
use crate::ssrf::SsrfPolicy;
use chrono::{DateTime, Utc};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, SignatureScheme};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// One TLS check.
#[derive(Debug, Clone, Default)]
pub struct TlsCheck {
    pub host: String,
    pub port: u16,
    pub timeout_ms: u64,
    /// Fail when the certificate expires in fewer days than this.
    pub check_expiry_days: Option<u64>,
    /// Verify that the certificate names `host` (default true).
    pub verify_hostname: bool,
    /// CA certificates (PEM) trusted on top of the system store.
    pub ca_file: Option<String>,
}

/// Chain and validity are verified as usual; a certificate for another name is accepted.
#[derive(Debug)]
struct AnyName(Arc<WebPkiServerVerifier>);

impl ServerCertVerifier for AnyName {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // webpki checks the chain first and the name last: a name error means the
        // chain was valid.
        match self
            .0
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
        {
            Err(rustls::Error::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
            )) => Ok(ServerCertVerified::assertion()),
            other => other,
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

fn verifier(
    ca_file: Option<&str>,
    verify_hostname: bool,
) -> anyhow::Result<Arc<dyn ServerCertVerifier>> {
    let webpki = WebPkiServerVerifier::builder(trust::root_store(ca_file)?).build()?;
    Ok(if verify_hostname {
        webpki
    } else {
        Arc::new(AnyName(webpki))
    })
}

fn client_config(check: &TlsCheck) -> anyhow::Result<Arc<rustls::ClientConfig>> {
    let config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier(
            check.ca_file.as_deref(),
            check.verify_hostname,
        )?)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Runs one check. Never fails: problems end up in the result; SSRF refusals carry the
/// evidence `ssrf_validation`, every other failure `tls_probe`.
pub async fn run_tls_check(
    policy: &SsrfPolicy,
    check: &TlsCheck,
) -> (HealthCheckResult, CheckPhases) {
    let now = Utc::now();
    let mut phases = CheckPhases::default();
    let outcome = match client_config(check) {
        Err(e) => Err(Failure::Phase("tls", format!("{e:#}"))),
        Ok(config) => {
            let started = Instant::now();
            let deadline =
                tokio::time::Instant::now() + Duration::from_millis(check.timeout_ms.max(1));
            probe(policy, check, config, deadline, &mut phases)
                .await
                .map(|days| (days, started.elapsed().as_millis()))
        }
    };
    let (success, latency_ms, error, evidence) = match outcome {
        Ok((days, elapsed)) => {
            let expiry_ok = check
                .check_expiry_days
                .is_none_or(|limit| days >= limit as i64);
            let error = (!expiry_ok).then(|| format!("certificate expires in {days} days"));
            (expiry_ok, expiry_ok.then_some(elapsed), error, "tls_probe")
        }
        Err(failure) => {
            let (error, evidence) = failure.describe(check.timeout_ms, "tls_probe");
            (false, None, Some(error), evidence)
        }
    };
    let result = HealthCheckResult {
        target: format!("{}:{}", check.host, check.port),
        protocol: "tls".to_string(),
        timestamp: now,
        success,
        latency_ms,
        error,
        observed_at: now,
        timeout_ms: check.timeout_ms,
        evidence: evidence.to_string(),
    };
    (result, phases)
}

/// Connects, completes the handshake and returns the days left on the certificate.
async fn probe(
    policy: &SsrfPolicy,
    check: &TlsCheck,
    config: Arc<rustls::ClientConfig>,
    deadline: tokio::time::Instant,
    phases: &mut CheckPhases,
) -> Result<i64, Failure> {
    let host = connect::parse_host(&check.host);
    let stream = connect::open(policy, &host, check.port, deadline, phases).await?;
    let tls = connect::handshake(stream, config, &host, deadline, phases).await?;
    let (_, connection) = tls.get_ref();
    let cert = connection
        .peer_certificates()
        .and_then(|chain| chain.first())
        .ok_or_else(|| Failure::Phase("tls", "no peer certificate".to_string()))?;
    let (_, x509) = x509_parser::parse_x509_certificate(cert.as_ref())
        .map_err(|e| Failure::Phase("tls", format!("unparsable certificate: {e}")))?;
    let not_after = DateTime::from_timestamp(x509.validity().not_after.timestamp(), 0)
        .ok_or_else(|| Failure::Phase("tls", "certificate expiry out of range".to_string()))?;
    Ok((not_after - Utc::now()).num_days())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> String {
        format!("{}/tests/fixtures/tls/{}", env!("CARGO_MANIFEST_DIR"), name)
    }

    fn wildcard() -> CertificateDer<'static> {
        crate::tls::load_certs(&fixture("wildcard.pem"))
            .unwrap()
            .remove(0)
    }

    fn verify(verify_hostname: bool, name: &str) -> Result<ServerCertVerified, rustls::Error> {
        let verifier = verifier(Some(&fixture("ca.pem")), verify_hostname).unwrap();
        verifier.verify_server_cert(
            &wildcard(),
            &[],
            &ServerName::try_from(name.to_string()).unwrap(),
            &[],
            UnixTime::now(),
        )
    }

    /// A wildcard certificate is valid for a name it covers; the exact SAN comparison
    /// used before rejected it.
    #[test]
    fn wildcard_certificates_are_verified_by_name() {
        assert!(verify(true, "www.netwatch.test").is_ok());
        assert!(matches!(
            verify(true, "netwatch.test"),
            Err(rustls::Error::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. }
            ))
        ));
        assert!(verify(true, "www.example.org").is_err());
    }

    #[test]
    fn verify_hostname_false_accepts_another_name_but_not_another_issuer() {
        assert!(verify(false, "www.example.org").is_ok());
        // Without the test CA the chain is not trusted, whatever the name
        let system_only = super::verifier(None, false).unwrap();
        assert!(system_only
            .verify_server_cert(
                &wildcard(),
                &[],
                &ServerName::try_from("www.netwatch.test").unwrap(),
                &[],
                UnixTime::now(),
            )
            .is_err());
    }
}
