//! ICMP checks through the `ping` of the system. That of Linux (package `iputils-ping`, or
//! BusyBox) sends the whole burst and writes a summary of it. Those of macOS and Windows send one
//! echo each time, and the summary is worked out here ([`one_by_one`]).

use crate::command::command;
use crate::monitoring::connect::{self, Failure};
use crate::monitoring::{CheckPhases, HealthCheckResult};
use crate::ssrf::SsrfPolicy;
use std::net::SocketAddr;
use std::time::Duration;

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
#[cfg(any(target_os = "linux", test))]
pub fn parse_ping_summary(output: &str) -> Option<PingQuality> {
    use regex::Regex;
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
    measured(&address, count, Duration::from_millis(timeout_ms)).await
}

/// Between the echoes of a burst.
const GAP: Duration = Duration::from_millis(200);

#[cfg(not(target_os = "linux"))]
use one_by_one::burst as measured;

#[cfg(target_os = "linux")]
async fn measured(address: &str, count: u32, wait: Duration) -> Result<PingQuality, Failure> {
    let wait = wait.as_millis().div_ceil(1000).max(1) as u64;
    // Without -w, which would go on sending until `count` replies arrive: those on their way
    // would count as lost
    let output = command("ping")
        .args(["-c", &count.to_string()])
        .args(["-i", &GAP.as_secs_f64().to_string()])
        .args(["-W", &wait.to_string()])
        .arg(address)
        .output();
    // It ends on its own: after the last echo it waits `wait`, or two round trips
    let limit = Duration::from_secs(u64::from(count) + 2 * wait + 5);
    let output = tokio::time::timeout(limit, output)
        .await
        .map_err(|_| Failure::Phase("ping", format!("did not end in {} s", limit.as_secs())))?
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

/// The `ping` of macOS and of Windows: the first one only sends quickly for root, and the second
/// one waits a second between echoes and writes its summary in the language of the system,
/// without decimals. Each echo has its own.
#[cfg(any(not(target_os = "linux"), test))]
mod one_by_one {
    use super::*;
    use tokio::process::Command;

    pub async fn burst(address: &str, count: u32, wait: Duration) -> Result<PingQuality, Failure> {
        let echoes = (0..count).map(|n| async move {
            tokio::time::sleep(GAP * n).await;
            echo(address, wait).await
        });
        let mut times = Vec::new();
        let mut complaint = None;
        for answer in futures::future::join_all(echoes).await {
            match answer {
                Ok(time) => times.extend(time),
                Err(why) => complaint = Some(why),
            }
        }
        match complaint {
            Some(why) if times.is_empty() => Err(Failure::Phase("ping", why)),
            _ => Ok(quality(count, &times)),
        }
    }

    /// The round trip in milliseconds, or nothing when it does not come back in time.
    async fn echo(address: &str, wait: Duration) -> Result<Option<f64>, String> {
        // What `ping` needs to start and to end is not part of the wait
        let limit = wait + Duration::from_secs(1);
        let output = match tokio::time::timeout(limit, ping(address, wait).output()).await {
            Ok(output) => output.map_err(|e| e.to_string())?,
            Err(_) => return Ok(None),
        };
        let said = String::from_utf8_lossy(&output.stdout);
        let reply = if cfg!(windows) {
            reply_of_windows(&said)
        } else {
            reply_of_unix(&said)
        };
        let error = String::from_utf8_lossy(&output.stderr);
        match reply {
            Some(time) => Ok(Some(time).filter(|time| *time <= wait.as_secs_f64() * 1000.0)),
            None if cfg!(windows) && !sent_by_windows(&said) => {
                Err("Windows could not send the echo request".to_string())
            }
            None => match error.trim() {
                "" => Ok(None),
                why => {
                    let said = why.strip_prefix("ping: ").or(why.strip_prefix("ping6: "));
                    Err(said.unwrap_or(why).to_string())
                }
            },
        }
    }

    #[cfg(windows)]
    fn ping(address: &str, wait: Duration) -> Command {
        let mut ping = command("ping");
        ping.args(["-n", "1", "-w", &wait.as_millis().to_string(), address]);
        ping
    }

    // It is stopped when the wait is over: what limits it has another unit in each system
    #[cfg(unix)]
    fn ping(address: &str, _: Duration) -> Command {
        let mut ping = command(match (cfg!(target_os = "macos"), address.contains(':')) {
            (true, true) => "/sbin/ping6",
            (true, false) => "/sbin/ping",
            (false, _) => "ping",
        });
        ping.args(["-n", "-c", "1", address]);
        ping
    }

    /// `64 bytes from 192.0.2.1: icmp_seq=0 ttl=64 time=1.234 ms`
    fn reply_of_unix(output: &str) -> Option<f64> {
        let (_, time) = output.split_once("time=").or(output.split_once("time<"))?;
        time.split_whitespace().next()?.parse().ok()
    }

    /// `Reply from 192.0.2.1: bytes=32 time=3ms TTL=64`, and in IPv6 `Reply from fe80::1%5:
    /// time<1ms`, whatever the language is. A router that says that it is not reached is a reply
    /// too, without numbers, and the counts at the end are three.
    fn reply_of_windows(output: &str) -> Option<f64> {
        output
            .lines()
            .find_map(|line| match numbers(line).as_slice() {
                [_, time, _] if line.contains("TTL=") => Some(*time),
                [time] => Some(*time),
                _ => None,
            })
    }

    /// Whether the echo request went out. When it did not, Windows says why where the reply would
    /// be, in its language, or does not even get to the counts.
    fn sent_by_windows(output: &str) -> bool {
        let counts = |line: &str| !line.contains("TTL=") && numbers(line).len() == 3;
        output.lines().any(counts) && !output.lines().any(|line| line.starts_with("PING:"))
    }

    /// What a line gives after each `=` or `<`.
    fn numbers(line: &str) -> Vec<f64> {
        let mut numbers = Vec::new();
        for (at, sign) in line.match_indices(['=', '<']) {
            let rest = line[at + 1..].trim_start();
            let end = rest.find(|c: char| !c.is_ascii_digit());
            if let Ok(number) = rest[..end.unwrap_or(rest.len())].parse::<f64>() {
                // Less than a millisecond is all it says
                numbers.push(if sign == "<" { number / 2.0 } else { number });
            }
        }
        numbers
    }

    fn quality(sent: u32, times: &[f64]) -> PingQuality {
        let received = times.len() as f64;
        let mean = |of: &dyn Fn(f64) -> f64| {
            let total: f64 = times.iter().map(|time| of(*time)).sum();
            (!times.is_empty()).then(|| total / received)
        };
        let average = mean(&|time| time);
        let variance = average.and_then(|average| mean(&|time| (time - average).powi(2)));
        PingQuality {
            sent,
            received: times.len() as u32,
            packet_loss_percent: (f64::from(sent) - received) / f64::from(sent) * 100.0,
            rtt_min_ms: times.iter().copied().reduce(f64::min),
            rtt_avg_ms: average,
            rtt_max_ms: times.iter().copied().reduce(f64::max),
            jitter_ms: variance.map(f64::sqrt),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn the_reply_of_windows_is_read_in_any_language() {
            for (time, output) in [
                (3.0, "Reply from 192.0.2.1: bytes=32 time=3ms TTL=64"),
                (0.5, "Respuesta desde 127.0.0.1: bytes=32 tiempo<1m TTL=128"),
                (
                    12.0,
                    "R\u{FFFD}ponse de 192.0.2.1\u{FFFD}: octets=32 temps=12 ms TTL=55",
                ),
                (
                    0.5,
                    "192.0.2.1 \u{FFFD}: \u{FFFD} =32 \u{FFFD} <1ms TTL=128",
                ),
                (0.5, "Respuesta desde ::1: tiempo<1m "),
                (2.0, "Reply from fe80::1%5: time=2ms "),
            ] {
                let output = format!(
                    "\r\nHaciendo ping a 192.0.2.1 con 32 bytes de datos:\r\n{output}\r\n\r\n\
                     Estad\u{FFFD}sticas de ping para 192.0.2.1:\r\n    \
                     Paquetes: enviados = 1, recibidos = 1, perdidos = 0\r\n    (0% perdidos),\r\n\
                     Tiempos aproximados de ida y vuelta en milisegundos:\r\n    \
                     M\u{FFFD}nimo = 9ms, M\u{FFFD}ximo = 9ms, Media = 9ms\r\n"
                );
                assert_eq!(reply_of_windows(&output), Some(time), "{output}");
                assert!(sent_by_windows(&output), "{output}");
            }
            for output in [
                "",
                "Tiempo de espera agotado para esta solicitud.",
                "Respuesta desde 192.0.2.5: Host de destino inaccesible.",
                "    Paquetes: enviados = 1, recibidos = 0, perdidos = 1\r\n    (100% perdidos),",
                "PING: error en la transmisi\u{FFFD}n. Error general.",
            ] {
                assert_eq!(reply_of_windows(output), None, "{output}");
            }
        }

        #[test]
        fn windows_says_whether_it_sent_the_echo() {
            let counts = "\r\n    Paquetes: enviados = 1, recibidos = 0, perdidos = 1\r\n";
            for (sent, output) in [
                (true, format!("Tiempo de espera agotado.\r\n{counts}")),
                (true, format!("Host de destino inaccesible.\r\n{counts}")),
                // 0.0.0.0, and what it takes for a name that does not exist: 255.255.255.255
                (false, format!("PING: error. Error general.\r\n{counts}")),
                (
                    false,
                    "La solicitud de ping no pudo encontrar el host.".into(),
                ),
            ] {
                assert_eq!(sent_by_windows(&output), sent, "{output}");
            }
        }

        #[test]
        fn the_reply_of_a_mac_is_read() {
            let v4 = "PING 192.0.2.1 (192.0.2.1): 56 data bytes\n\
                      64 bytes from 192.0.2.1: icmp_seq=0 ttl=64 time=1.234 ms\n\n\
                      --- 192.0.2.1 ping statistics ---\n\
                      1 packets transmitted, 1 packets received, 0.0% packet loss\n\
                      round-trip min/avg/max/stddev = 1.234/1.234/1.234/0.000 ms\n";
            assert_eq!(reply_of_unix(v4), Some(1.234));
            let v6 = "PING6(56=40+8+8 bytes) ::1 --> ::1\n\
                      16 bytes from ::1, icmp_seq=0 hlim=64 time=0.077 ms\n";
            assert_eq!(reply_of_unix(v6), Some(0.077));
            assert_eq!(reply_of_unix("Request timeout for icmp_seq 0\n"), None);
        }

        #[test]
        fn the_summary_is_that_of_linux() {
            let measured = quality(4, &[1.0, 3.0, 2.0]);
            assert_eq!((measured.sent, measured.received), (4, 3));
            assert_eq!(measured.packet_loss_percent, 25.0);
            let times = (
                measured.rtt_min_ms,
                measured.rtt_avg_ms,
                measured.rtt_max_ms,
            );
            assert_eq!(times, (Some(1.0), Some(2.0), Some(3.0)));
            // `mdev`: the square root of the mean of the squares, less the square of the mean
            let jitter = measured.jitter_ms.unwrap();
            assert!(
                (jitter - (14.0f64 / 3.0 - 4.0).sqrt()).abs() < 1e-9,
                "{jitter}"
            );
            let lost = quality(2, &[]);
            assert_eq!(lost.packet_loss_percent, 100.0);
            assert_eq!((lost.rtt_avg_ms, lost.jitter_ms), (None, None));
        }

        #[tokio::test]
        async fn a_burst_goes_one_by_one() {
            let wait = Duration::from_secs(2);
            let measured = burst("127.0.0.1", 3, wait).await.unwrap();
            assert_eq!((measured.sent, measured.received), (3, 3), "{measured:?}");
            assert!(measured.rtt_avg_ms.unwrap() < 1000.0, "{measured:?}");
        }

        /// What it is told of a broadcast: that it does not send it, and why.
        #[cfg(target_os = "linux")]
        #[tokio::test]
        async fn what_ping_complains_of_is_told() {
            let refused = burst("255.255.255.255", 2, Duration::from_secs(2)).await;
            let Err(Failure::Phase("ping", why)) = &refused else {
                panic!("{refused:?}");
            };
            assert!(why.contains("broadcast"), "{why}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An address of the ones that are only for the documentation: nobody answers.
    #[tokio::test]
    async fn a_burst_is_as_long_as_asked_while_nobody_answers() {
        let (result, quality) = run_icmp_check(None, "192.0.2.1", 3, 1000).await;
        match quality {
            Some(quality) => assert_eq!((quality.sent, quality.received), (3, 0), "{quality:?}"),
            // A computer without a way out sends nothing
            None => assert!(!result.success, "{result:?}"),
        }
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
