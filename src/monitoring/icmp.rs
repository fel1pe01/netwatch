//! ICMP checks through the `ping` of the system (package `iputils-ping`, or BusyBox).

use crate::monitoring::connect::{self, Failure};
use crate::monitoring::{CheckPhases, HealthCheckResult};
use crate::ssrf::SsrfPolicy;
use regex::Regex;
use std::net::SocketAddr;
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

/// Loss and jitter from a burst of echo requests.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct PingQuality {
    pub sent: u32,
    pub received: u32,
    pub packet_loss_percent: f64,
    pub rtt_min_ms: Option<f64>,
    pub rtt_avg_ms: Option<f64>,
    pub rtt_max_ms: Option<f64>,
    /// Standard deviation of the round-trip time (`mdev` in iputils ping); a jitter estimate.
    /// `None` with BusyBox ping, which does not print it.
    pub jitter_ms: Option<f64>,
}

/// Parses the summary of Linux `ping` (iputils or BusyBox). `None` if there is no summary.
pub fn parse_ping_summary(output: &str) -> Option<PingQuality> {
    let counts = Regex::new(r"(\d+) packets transmitted, (\d+) (?:packets )?received").ok()?;
    let c = counts.captures(output)?;
    let sent: u32 = c.get(1)?.as_str().parse().ok()?;
    let received: u32 = c.get(2)?.as_str().parse().ok()?;
    if sent == 0 {
        return None;
    }
    let rtt = Regex::new(
        r"(?:rtt|round-trip) min/avg/max(?:/mdev)? = ([\d.]+)/([\d.]+)/([\d.]+)(?:/([\d.]+))?",
    )
    .ok()?;
    let r = rtt.captures(output);
    let num = |i: usize| {
        r.as_ref()
            .and_then(|c| c.get(i))
            .and_then(|m| m.as_str().parse::<f64>().ok())
    };
    Some(PingQuality {
        sent,
        received,
        packet_loss_percent: f64::from(sent.saturating_sub(received)) / f64::from(sent) * 100.0,
        rtt_min_ms: num(1),
        rtt_avg_ms: num(2),
        rtt_max_ms: num(3),
        jitter_ms: num(4),
    })
}

/// Sends `count` (1-20) echo requests, 0.2 s apart, to an address the policy allows. The target
/// is up while at least one reply arrives, and the latency is the average round trip; loss and
/// jitter come with it. Without a policy, for the commands that the operator types, any address
/// is allowed.
pub async fn run_icmp_check(
    policy: Option<&SsrfPolicy>,
    target: &str,
    count: u32,
    timeout_ms: u64,
) -> (HealthCheckResult, Option<PingQuality>) {
    let count = count.clamp(1, 20);
    let measured = burst(policy, target, count, timeout_ms).await;
    let quality = measured.as_ref().ok().cloned();
    let outcome = measured.and_then(|q| match q.received {
        0 => Err(Failure::Unexpected(format!(
            "no reply to {} echo request{} (100% packet loss)",
            q.sent,
            if q.sent == 1 { "" } else { "s" }
        ))),
        _ => Ok(q.rtt_avg_ms.unwrap_or(0.0).round() as u128),
    });
    let result = HealthCheckResult::new(target.to_string(), "icmp", timeout_ms, "icmp", outcome);
    (result, quality)
}

async fn burst(
    policy: Option<&SsrfPolicy>,
    target: &str,
    count: u32,
    timeout_ms: u64,
) -> Result<PingQuality, Failure> {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms.max(1));
    let host = connect::parse_host(target);
    let mut phases = CheckPhases::default();
    // `ping` gets a checked address, never the name: it would resolve it again
    let allowed = connect::addresses(policy, &host, None, deadline, &mut phases).await?;
    let address = match allowed.first() {
        // fe80::1%2: a link-local address means nothing without its interface
        Some(SocketAddr::V6(v6)) if v6.scope_id() != 0 => format!("{}%{}", v6.ip(), v6.scope_id()),
        Some(address) => address.ip().to_string(),
        None => return Err(Failure::Phase("dns", format!("{target} has no address"))),
    };
    // The burst itself plus the wait for the last reply
    let wait = timeout_ms.div_ceil(1000).max(1);
    let output = Command::new("ping")
        .args(["-c", &count.to_string(), "-i", "0.2"])
        .args(["-W", &wait.to_string()])
        .args(["-w", &(u64::from(count) + wait).to_string()])
        .arg(&address)
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|e| Failure::Phase("ping", e.to_string()))?;
    parse_ping_summary(&String::from_utf8_lossy(&output.stdout)).ok_or_else(|| {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let why = stderr.trim().trim_start_matches("ping: ");
        Failure::Phase(
            "ping",
            match why {
                "" => format!("no summary ({})", output.status),
                why => why.to_string(),
            },
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_iputils_summary() {
        let out =
            "PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.\n\n--- 1.1.1.1 ping statistics ---\n\
                   10 packets transmitted, 9 received, 10% packet loss, time 1810ms\n\
                   rtt min/avg/max/mdev = 24.912/25.314/26.001/0.412 ms\n";
        let q = parse_ping_summary(out).unwrap();
        assert_eq!((q.sent, q.received), (10, 9));
        assert!((q.packet_loss_percent - 10.0).abs() < 1e-9);
        assert_eq!(q.rtt_min_ms, Some(24.912));
        assert_eq!(q.rtt_avg_ms, Some(25.314));
        assert_eq!(q.jitter_ms, Some(0.412));
    }

    #[test]
    fn parses_total_loss_and_busybox() {
        let lost = "--- 10.0.0.9 ping statistics ---\n4 packets transmitted, 0 received, 100% packet loss, time 3070ms\n";
        let q = parse_ping_summary(lost).unwrap();
        assert_eq!(q.packet_loss_percent, 100.0);
        assert_eq!((q.rtt_avg_ms, q.jitter_ms), (None, None));

        let busybox = "5 packets transmitted, 5 packets received, 0% packet loss\nround-trip min/avg/max = 1.2/1.5/2.0 ms\n";
        let q = parse_ping_summary(busybox).unwrap();
        assert_eq!(q.packet_loss_percent, 0.0);
        assert_eq!((q.rtt_avg_ms, q.jitter_ms), (Some(1.5), None));
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_ping_summary("ping: unknown host").is_none());
        assert!(parse_ping_summary("0 packets transmitted, 0 received").is_none());
    }
}
