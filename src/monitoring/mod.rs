pub(crate) mod connect;
pub mod dns;
pub mod http;
pub mod icmp;
pub mod metrics;
pub mod tcp;
pub mod tls;
pub mod trust;
pub mod validation;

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

pub use dns::check_dns;
pub use http::{run_http_check, HttpCheck, HttpPhaseTimings};
pub use icmp::ping;
pub use metrics::{
    HEALTH_CHECK_FAILURES_TOTAL, HEALTH_CHECK_LATENCY_SECONDS, HEALTH_CHECK_TOTAL,
    NETWATCH_SCHEDULER_ERRORS_TOTAL, NETWATCH_SCHEDULER_JOBS_TOTAL,
    SYNTHETIC_CHECK_PHASE_DURATION_SECONDS, SYNTHETIC_CHECK_TOTAL,
    SYNTHETIC_CHECK_TOTAL_DURATION_SECONDS,
};
pub use tcp::check_tcp;
pub use tls::{run_tls_check, TlsCheck};
