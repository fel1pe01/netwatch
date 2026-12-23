pub(crate) mod connect;
pub mod dns;
pub mod http;
pub mod icmp;
pub mod metrics;
pub mod starttls;
pub mod tcp;
pub mod tls;
pub mod trust;

#[derive(Debug, serde::Serialize, serde::Deserialize, Clone)]
pub struct HealthCheckResult {
    pub target: String,
    pub protocol: String,
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub success: bool,
    pub latency_ms: Option<u128>,
    pub error: Option<String>,
    pub observed_at: chrono::DateTime<chrono::Utc>,
    pub timeout_ms: u64,
    pub evidence: String,
}

impl HealthCheckResult {
    /// The result of a check that has just ended: how long it took, or why it failed. SSRF
    /// refusals carry the evidence `ssrf_validation` instead of the one of the check.
    pub(crate) fn new(
        target: String,
        protocol: &str,
        timeout_ms: u64,
        evidence: &'static str,
        outcome: Result<u128, connect::Failure>,
    ) -> Self {
        let now = chrono::Utc::now();
        let (latency_ms, error, evidence) = match outcome {
            Ok(latency) => (Some(latency), None, evidence),
            Err(failure) => {
                let (error, evidence) = failure.describe(timeout_ms, evidence);
                (None, Some(error), evidence)
            }
        };
        HealthCheckResult {
            target,
            protocol: protocol.to_string(),
            timestamp: now,
            success: error.is_none(),
            latency_ms,
            error,
            observed_at: now,
            timeout_ms,
            evidence: evidence.to_string(),
        }
    }

    /// Counts the check in the `netwatch_health_check_*` metrics.
    pub fn count(&self) {
        let protocol = &[self.protocol.as_str()];
        HEALTH_CHECK_TOTAL.with_label_values(protocol).inc();
        if !self.success {
            HEALTH_CHECK_FAILURES_TOTAL
                .with_label_values(protocol)
                .inc();
        }
        if let Some(latency) = self.latency_ms {
            HEALTH_CHECK_LATENCY_SECONDS
                .with_label_values(protocol)
                .observe(latency as f64 / 1000.0);
        }
    }
}

/// Measured phases of a check, in milliseconds. `None`: the phase did not happen (no
/// DNS lookup for an IP literal, no TLS for plain HTTP) or the check did not get there.
#[derive(Debug, Clone, Copy, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct CheckPhases {
    pub dns_ms: Option<f64>,
    pub connect_ms: Option<f64>,
    pub tls_ms: Option<f64>,
    pub ttfb_ms: Option<f64>,
}

impl CheckPhases {
    /// The phases with their metric label (`phase` of
    /// `netwatch_synthetic_check_phase_duration_seconds`).
    pub fn labelled(&self) -> [(&'static str, Option<f64>); 4] {
        [
            ("dns", self.dns_ms),
            ("connect", self.connect_ms),
            ("tls", self.tls_ms),
            ("ttfb", self.ttfb_ms),
        ]
    }

    pub fn is_empty(&self) -> bool {
        self.labelled().iter().all(|(_, v)| v.is_none())
    }
}

pub use dns::{run_dns_check, DnsCheck};
pub use http::{run_http_check, HttpCheck, HttpPhaseTimings};
pub use icmp::{run_icmp_check, PingQuality};
pub use metrics::{
    HEALTH_CHECK_FAILURES_TOTAL, HEALTH_CHECK_LATENCY_SECONDS, HEALTH_CHECK_TOTAL,
    NETWATCH_SCHEDULER_ERRORS_TOTAL, NETWATCH_SCHEDULER_JOBS_TOTAL,
    SYNTHETIC_CHECK_PHASE_DURATION_SECONDS, SYNTHETIC_CHECK_TOTAL,
    SYNTHETIC_CHECK_TOTAL_DURATION_SECONDS,
};
pub use starttls::StartTls;
pub use tcp::{run_tcp_check, TcpCheck};
pub use tls::{run_tls_check, TlsCheck};
