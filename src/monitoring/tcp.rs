//! TCP checks: the port accepts the connection and, if asked, the server greets as expected.

use crate::monitoring::connect::{self, Failure};
use crate::monitoring::{CheckPhases, HealthCheckResult};
use crate::ssrf::SsrfPolicy;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::timeout_at;

/// How much of what the server says is read while looking for the expected text.
const MAX_BANNER: usize = 4096;

/// One TCP check.
#[derive(Debug, Clone, Default)]
pub struct TcpCheck {
    pub host: String,
    pub port: u16,
    pub timeout_ms: u64,
    /// Text that must be in what the server sends on its own (SSH, SMTP, FTP...).
    pub expected_banner: Option<String>,
}

/// Runs one check. Never fails: problems end up in the result. Without a policy, for the
/// commands that the operator types, any address is allowed.
pub async fn run_tcp_check(
    policy: Option<&SsrfPolicy>,
    check: &TcpCheck,
) -> (HealthCheckResult, CheckPhases) {
    let mut phases = CheckPhases::default();
    let started = Instant::now();
    let deadline = tokio::time::Instant::now() + Duration::from_millis(check.timeout_ms.max(1));
    let outcome = probe(policy, check, deadline, &mut phases)
        .await
        .map(|()| started.elapsed().as_millis());
    let result = HealthCheckResult::new(
        format!("{}:{}", check.host, check.port),
        "tcp",
        check.timeout_ms,
        "tcp_probe",
        outcome,
    );
    (result, phases)
}

async fn probe(
    policy: Option<&SsrfPolicy>,
    check: &TcpCheck,
    deadline: tokio::time::Instant,
    phases: &mut CheckPhases,
) -> Result<(), Failure> {
    let host = connect::parse_host(&check.host);
    let mut stream = connect::open(policy, &host, check.port, deadline, phases).await?;
    match &check.expected_banner {
        Some(expected) => banner(&mut stream, expected, deadline, phases).await,
        None => Ok(()),
    }
}

/// Reads until the expected text arrives, the server closes or the time is over.
async fn banner(
    stream: &mut (impl AsyncRead + Unpin),
    expected: &str,
    deadline: tokio::time::Instant,
    phases: &mut CheckPhases,
) -> Result<(), Failure> {
    let started = Instant::now();
    let mut received = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let read = match timeout_at(deadline, stream.read(&mut chunk)).await {
            Ok(Ok(read)) => read,
            Ok(Err(e)) => return Err(Failure::Phase("banner", e.to_string())),
            Err(_) if received.is_empty() => return Err(Failure::Timeout("banner")),
            Err(_) => 0,
        };
        if read > 0 && received.is_empty() {
            connect::add(&mut phases.ttfb_ms, started.elapsed());
        }
        received.extend_from_slice(&chunk[..read]);
        let text = String::from_utf8_lossy(&received);
        if text.contains(expected) {
            return Ok(());
        }
        if read == 0 || received.len() >= MAX_BANNER {
            let why = match text.trim() {
                "" => "the server closed without sending anything".to_string(),
                text => format!("{} does not contain {expected:?}", connect::quoted(text)),
            };
            return Err(Failure::Phase("banner", why));
        }
    }
}
