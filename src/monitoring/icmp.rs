use crate::monitoring::validation::ValidatedTarget;
use crate::monitoring::HealthCheckResult;
use crate::ssrf::SsrfPolicy;
use anyhow::Result;
use chrono::Utc;
use regex::Regex;
use std::process::Stdio;
use tokio::process::Command;

/// Round-trip time of a single reply line (`time=25.1 ms`), in whole milliseconds.
/// (Regression: this used to multiply by 1000, reporting microseconds as milliseconds.)
pub fn parse_time_ms(output: &str) -> Option<u128> {
    let re = Regex::new(r"time[=<]([\d.]+)").ok()?;
    let t: f64 = re.captures(output)?.get(1)?.as_str().parse().ok()?;
    Some(t.round() as u128)
}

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

/// Sends `count` (1-20) echo requests 0.2 s apart and reports loss and jitter. The target is
/// validated against the SSRF policy when one is given.
pub async fn ping_quality(
    policy: Option<&SsrfPolicy>,
    target: &str,
    count: u32,
    timeout_ms: u64,
) -> Result<PingQuality> {
    let count = count.clamp(1, 20);
    let host = match policy {
        Some(p) => {
            let validated = ValidatedTarget::new(p, target, 0).await?;
            validated
                .primary_addr()
                .map(|a| a.ip().to_string())
                .unwrap_or_else(|| target.to_string())
        }
        None => target.to_string(),
    };
    // Overall deadline: the burst itself plus the per-reply timeout
    let deadline = u64::from(count) + timeout_ms.div_ceil(1000);
    let output = Command::new("ping")
        .args([
            "-c",
            &count.to_string(),
            "-i",
            "0.2",
            "-W",
            &timeout_ms.div_ceil(1000).max(1).to_string(),
            "-w",
            &deadline.to_string(),
            &host,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_ping_summary(&stdout).ok_or_else(|| {
        anyhow::anyhow!(
            "ping produced no summary: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )
    })
}

/// Perform a single ICMP echo request (ping) to the specified host.
/// Returns a structured `HealthCheckResult`.
pub async fn ping(target: &str, timeout_ms: u64) -> Result<HealthCheckResult> {
    let timeout_seconds = timeout_ms.div_ceil(1000); // ceil to seconds
    let output = Command::new("ping")
        .args(["-c", "1", "-w", &timeout_seconds.to_string(), target])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await;

    let now = Utc::now();
    let (success, error, latency_ms) = match output {
        Ok(out) => {
            if out.status.success() {
                let stdout = String::from_utf8_lossy(&out.stdout);
                let latency_ms_opt = parse_time_ms(&stdout);
                (true, None, latency_ms_opt)
            } else {
                // Prefer stderr, fall back to stdout for a useful error message
                let error_msg = if !out.stderr.is_empty() {
                    String::from_utf8_lossy(&out.stderr).to_string()
                } else {
                    String::from_utf8_lossy(&out.stdout).to_string()
                };
                (false, Some(error_msg.trim().to_string()), None)
            }
        }
        Err(e) => (false, Some(e.to_string()), None),
    };

    Ok(HealthCheckResult {
        target: target.to_string(),
        protocol: "icmp".to_string(),
        timestamp: now,
        success,
        latency_ms,
        error,
        observed_at: now,
        timeout_ms,
        evidence: "icmp".to_string(),
    })
}

/// ICMP echo request (ping) with SSRF validation
pub async fn ping_with_ssrf(
    policy: &SsrfPolicy,
    target: &str,
    timeout_ms: u64,
) -> Result<HealthCheckResult> {
    // Validate target against SSRF policy (ICMP uses port 0 conceptually)
    let validated = ValidatedTarget::new(policy, target, 0).await?;

    // Use the first resolved IP for the actual ping
    let target_ip = validated
        .primary_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|| target.to_string());

    let timeout_seconds = timeout_ms.div_ceil(1000); // ceil to seconds
    let output = Command::new("ping")
        .args(["-c", "1", "-w", &timeout_seconds.to_string(), &target_ip])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await;

    let now = Utc::now();
    let (success, error, latency_ms) = match output {
        Ok(out) => {
            if out.status.success() {
                let stdout = String::from_utf8_lossy(&out.stdout);
                let latency_ms_opt = parse_time_ms(&stdout);
                (true, None, latency_ms_opt)
            } else {
                // Prefer stderr, fall back to stdout for a useful error message
                let error_msg = if !out.stderr.is_empty() {
                    String::from_utf8_lossy(&out.stderr).to_string()
                } else {
                    String::from_utf8_lossy(&out.stdout).to_string()
                };
                (false, Some(error_msg.trim().to_string()), None)
            }
        }
        Err(e) => (false, Some(e.to_string()), None),
    };

    Ok(HealthCheckResult {
        target: target.to_string(), // Keep original target for reporting
        protocol: "icmp".to_string(),
        timestamp: now,
        success,
        latency_ms,
        error,
        observed_at: now,
        timeout_ms,
        evidence: "icmp".to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latency_is_in_milliseconds() {
        let reply = "64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=25.1 ms";
        assert_eq!(parse_time_ms(reply), Some(25));
        assert_eq!(parse_time_ms("... time=0.021 ms"), Some(0));
        assert_eq!(parse_time_ms("no reply"), None);
    }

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
