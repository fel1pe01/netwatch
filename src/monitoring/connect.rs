//! Opening a checked connection, shared by the checks: SSRF policy on the host name and
//! port, resolution with its own timeout, policy on every resolved address, TCP connect to
//! a checked address (never a second resolution) and the TLS handshake, each phase timed
//! into [`CheckPhases`].
//!
//! The policy is optional: the commands of the CLI have none, because the operator types
//! the target.

use crate::monitoring::CheckPhases;
use crate::ssrf::SsrfPolicy;
use rustls::pki_types::ServerName;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::time::timeout_at;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use url::Host;

/// Why a check stopped.
#[derive(Debug)]
pub(crate) enum Failure {
    /// Refused by the SSRF policy before anything was sent.
    Ssrf(String),
    /// A phase failed: phase name and cause.
    Phase(&'static str, String),
    /// The check timeout expired during this phase.
    Timeout(&'static str),
    /// The target answered, but not what the check wants.
    Unexpected(String),
}

impl Failure {
    /// Error text and evidence of a failed check.
    pub(crate) fn describe(
        &self,
        timeout_ms: u64,
        evidence: &'static str,
    ) -> (String, &'static str) {
        match self {
            Failure::Ssrf(e) => (format!("SSRF validation failed: {e}"), "ssrf_validation"),
            Failure::Phase(phase, e) => (format!("{phase}: {e}"), evidence),
            Failure::Timeout(phase) => {
                (format!("timeout after {timeout_ms} ms ({phase})"), evidence)
            }
            Failure::Unexpected(e) => (e.clone(), evidence),
        }
    }
}

pub(crate) fn add(slot: &mut Option<f64>, elapsed: Duration) {
    *slot = Some(slot.unwrap_or(0.0) + elapsed.as_secs_f64() * 1000.0);
}

/// What a server sent, for an error message: one line, at most 80 characters.
pub(crate) fn quoted(text: &str) -> String {
    let mut line: String = text.trim().chars().take(80).collect();
    if line.len() < text.trim().len() {
        line.push('…');
    }
    format!("{line:?}")
}

/// The host of a check target: an IPv4 or IPv6 address (with or without brackets), a DNS name
/// or a link-local address with its interface (`fe80::1%eth0`), whose name is case-sensitive.
pub(crate) fn parse_host(target: &str) -> Host<String> {
    let bare = target
        .strip_prefix('[')
        .and_then(|t| t.strip_suffix(']'))
        .unwrap_or(target);
    match bare.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => Host::Ipv4(ip),
        Ok(IpAddr::V6(ip)) => Host::Ipv6(ip),
        Err(_) if bare.contains('%') => Host::Domain(bare.to_string()),
        Err(_) => Host::Domain(bare.to_ascii_lowercase()),
    }
}

fn host_name(host: &Host<String>) -> String {
    match host {
        Host::Domain(name) => name.clone(),
        Host::Ipv4(ip) => ip.to_string(),
        Host::Ipv6(ip) => ip.to_string(),
    }
}

/// The addresses of a host that the policy allows, in the order of the resolver. Without a
/// port (ICMP) the ports of the policy do not apply.
pub(crate) async fn addresses(
    policy: Option<&SsrfPolicy>,
    host: &Host<String>,
    port: Option<u16>,
    deadline: tokio::time::Instant,
    phases: &mut CheckPhases,
) -> Result<Vec<SocketAddr>, Failure> {
    let name = host_name(host);
    if let Some(policy) = policy {
        if !policy.is_hostname_allowed(&name) {
            return Err(Failure::Ssrf(format!(
                "hostname '{name}' not allowed by SSRF policy"
            )));
        }
        if let Some(port) = port.filter(|port| !policy.is_port_allowed(*port)) {
            return Err(Failure::Ssrf(format!(
                "port {port} not allowed by SSRF policy"
            )));
        }
    }
    let port = port.unwrap_or_default();
    let resolved: Vec<SocketAddr> = match host {
        Host::Ipv4(ip) => vec![SocketAddr::new(IpAddr::V4(*ip), port)],
        Host::Ipv6(ip) => vec![SocketAddr::new(IpAddr::V6(*ip), port)],
        Host::Domain(name) => resolve(policy, name, port, deadline, phases).await?,
    };
    let allowed: Vec<SocketAddr> = resolved
        .iter()
        .copied()
        .filter(|a| policy.is_none_or(|p| p.is_ip_allowed(a.ip())))
        .collect();
    if allowed.is_empty() {
        let list = resolved
            .iter()
            .map(|a| a.ip().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(Failure::Ssrf(format!(
            "no address of '{name}' is allowed by SSRF policy (resolved: {list})"
        )));
    }
    Ok(allowed)
}

/// Policy, resolution and TCP connect.
pub(crate) async fn open(
    policy: Option<&SsrfPolicy>,
    host: &Host<String>,
    port: u16,
    deadline: tokio::time::Instant,
    phases: &mut CheckPhases,
) -> Result<TcpStream, Failure> {
    let allowed = addresses(policy, host, Some(port), deadline, phases).await?;
    let started = Instant::now();
    let mut last_error = String::new();
    for addr in &allowed {
        match timeout_at(deadline, TcpStream::connect(addr)).await {
            Err(_) => {
                add(&mut phases.connect_ms, started.elapsed());
                return Err(Failure::Timeout("connect"));
            }
            Ok(Ok(stream)) => {
                add(&mut phases.connect_ms, started.elapsed());
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(e)) => last_error = format!("{addr}: {e}"),
        }
    }
    add(&mut phases.connect_ms, started.elapsed());
    Err(Failure::Phase("connect", last_error))
}

async fn resolve(
    policy: Option<&SsrfPolicy>,
    name: &str,
    port: u16,
    deadline: tokio::time::Instant,
    phases: &mut CheckPhases,
) -> Result<Vec<SocketAddr>, Failure> {
    let dns_timeout = policy.map_or(Duration::MAX, |p| {
        Duration::from_millis(p.config().dns_timeout_ms.max(1))
    });
    let dns_deadline = tokio::time::Instant::now()
        .checked_add(dns_timeout)
        .map_or(deadline, |d| d.min(deadline));
    let started = Instant::now();
    let answer = timeout_at(dns_deadline, tokio::net::lookup_host((name, port))).await;
    add(&mut phases.dns_ms, started.elapsed());
    match answer {
        Err(_) if dns_deadline < deadline => Err(Failure::Phase(
            "dns",
            format!(
                "no answer for {name} within {} ms (ssrf.dns_timeout_ms)",
                dns_timeout.as_millis()
            ),
        )),
        Err(_) => Err(Failure::Timeout("dns")),
        Ok(Err(e)) => Err(Failure::Phase("dns", format!("{name}: {e}"))),
        Ok(Ok(addrs)) => Ok(addrs.collect()),
    }
}

/// TLS handshake; the certificate is verified for `host` by `config`.
pub(crate) async fn handshake(
    stream: TcpStream,
    config: Arc<rustls::ClientConfig>,
    host: &Host<String>,
    deadline: tokio::time::Instant,
    phases: &mut CheckPhases,
) -> Result<TlsStream<TcpStream>, Failure> {
    let server_name = match host {
        Host::Domain(name) => ServerName::try_from(name.clone())
            .map_err(|e| Failure::Phase("tls", format!("invalid server name {name}: {e}")))?,
        Host::Ipv4(ip) => ServerName::IpAddress(IpAddr::V4(*ip).into()),
        Host::Ipv6(ip) => ServerName::IpAddress(IpAddr::V6(*ip).into()),
    };
    let started = Instant::now();
    let result = timeout_at(
        deadline,
        TlsConnector::from(config).connect(server_name, stream),
    )
    .await;
    add(&mut phases.tls_ms, started.elapsed());
    match result {
        Err(_) => Err(Failure::Timeout("tls handshake")),
        Ok(Err(e)) => Err(Failure::Phase("tls", e.to_string())),
        Ok(Ok(stream)) => Ok(stream),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_are_parsed_as_addresses_or_names() {
        assert!(matches!(parse_host("192.0.2.1"), Host::Ipv4(_)));
        assert!(matches!(parse_host("::1"), Host::Ipv6(_)));
        assert!(matches!(parse_host("[2001:db8::1]"), Host::Ipv6(_)));
        assert_eq!(
            parse_host("Example.COM"),
            Host::Domain("example.com".to_string())
        );
        // The name of an interface is case-sensitive
        assert_eq!(
            parse_host("fe80::1%enX0"),
            Host::Domain("fe80::1%enX0".to_string())
        );
    }

    #[test]
    fn what_a_server_says_fits_in_one_line() {
        assert_eq!(quoted("220 ready\r\n"), "\"220 ready\"");
        assert_eq!(quoted("a\nb\u{1b}[2J"), "\"a\\nb\\u{1b}[2J\"");
        assert_eq!(quoted(&"é".repeat(81)), format!("\"{}…\"", "é".repeat(80)));
    }
}
