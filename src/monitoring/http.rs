//! HTTP/HTTPS synthetic checks with measured phases.
//!
//! The probe drives the connection itself (tokio, rustls and the HTTP/1.1 client of
//! hyper), so every phase is a measurement:
//!
//! - `dns_ms`: name resolution (`tokio::net::lookup_host`); `None` for an IP literal;
//! - `connect_ms`: TCP connect, including attempts to addresses that refused;
//! - `tls_ms`: TLS handshake; `None` for `http://`;
//! - `ttfb_ms`: from sending the request to receiving the response headers.
//!
//! With redirects each phase is the sum over the hops. The total also covers reading
//! the body, of which at most [`MAX_BODY_BYTES`] are read.
//!
//! SSRF: the host name and port of every hop (the URL and each redirect target) must
//! pass the policy, every resolved address is checked, and the probe connects to one
//! of the checked addresses: the name is never resolved a second time, so a DNS answer
//! cannot change between the check and the connection. Until 2026-12-23 HTTP checks
//! left resolution to reqwest and never checked the addresses (`http://127.0.0.1/`
//! passed a policy that blocks loopback).

use crate::monitoring::{trust, CheckPhases, HealthCheckResult};
use crate::ssrf::SsrfPolicy;
use chrono::Utc;
use http_body_util::{BodyExt, Empty};
use hyper::body::{Bytes, Incoming};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout_at;
use tokio_rustls::TlsConnector;
use url::{Host, Url};

/// Most of the body that is read; `expected_body` is searched in this prefix.
pub const MAX_BODY_BYTES: usize = 1024 * 1024;

/// Most custom headers of a check.
pub const MAX_HEADERS: usize = 32;

const USER_AGENT: &str = concat!("netwatch/", env!("CARGO_PKG_VERSION"));

/// Headers a check cannot set: they describe the connection, which the probe manages.
const RESERVED_HEADERS: [&str; 7] = [
    "connection",
    "content-length",
    "transfer-encoding",
    "te",
    "upgrade",
    "keep-alive",
    "proxy-connection",
];

/// Removed when a redirect leaves the origin (scheme, host and port) of the request.
const CREDENTIAL_HEADERS: [&str; 3] = ["authorization", "cookie", "proxy-authorization"];

/// One HTTP/HTTPS check.
#[derive(Debug, Clone, Default)]
pub struct HttpCheck {
    pub url: String,
    pub timeout_ms: u64,
    /// Required status of the final response. `None`: any HTTP response counts as up
    /// (the check then measures reachability, not correctness).
    pub expected_status: Option<u16>,
    /// Substring the body (its first [`MAX_BODY_BYTES`]) must contain.
    pub expected_body: Option<String>,
    pub headers: Vec<(String, String)>,
    /// CA certificates (PEM) trusted on top of the system store, for an internal CA.
    pub ca_file: Option<String>,
}

/// What an HTTP check measured. The phases are filled up to where the check got, so a
/// failed check still tells how far it came.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct HttpPhaseTimings {
    pub phases: CheckPhases,
    pub total_ms: u128,
    pub redirects: u32,
    /// Status of the last response received.
    pub status: Option<u16>,
}

fn add(slot: &mut Option<f64>, elapsed: Duration) {
    *slot = Some(slot.unwrap_or(0.0) + elapsed.as_secs_f64() * 1000.0);
}

#[derive(Debug)]
enum Failure {
    /// Refused by the SSRF policy before anything was sent.
    Ssrf(String),
    /// A phase failed: phase name and cause.
    Phase(&'static str, String),
    /// The check timeout expired during this phase.
    Timeout(&'static str),
}

/// Validates the custom headers of a check: valid names and values, at most
/// [`MAX_HEADERS`], none of [`RESERVED_HEADERS`].
pub fn validate_headers(headers: &[(String, String)]) -> Result<HeaderMap, String> {
    if headers.len() > MAX_HEADERS {
        return Err(format!("at most {MAX_HEADERS} headers"));
    }
    let mut map = HeaderMap::new();
    for (name, value) in headers {
        let name = HeaderName::from_bytes(name.trim().as_bytes())
            .map_err(|_| format!("invalid header name {name:?}"))?;
        if RESERVED_HEADERS.contains(&name.as_str()) {
            return Err(format!("header {name} is set by the probe"));
        }
        let value =
            HeaderValue::from_str(value).map_err(|_| format!("invalid value for header {name}"))?;
        map.append(name, value);
    }
    Ok(map)
}

fn client_config(ca_file: Option<&str>) -> anyhow::Result<Arc<rustls::ClientConfig>> {
    let roots = trust::root_store(ca_file)?;
    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Runs one check. Never fails: every problem ends up in the result (`success: false`
/// and `error`); SSRF refusals carry the evidence `ssrf_validation`.
pub async fn run_http_check(
    policy: &SsrfPolicy,
    check: &HttpCheck,
) -> (HealthCheckResult, HttpPhaseTimings) {
    let now = Utc::now();
    let protocol = if check.url.starts_with("https:") {
        "https"
    } else {
        "http"
    };
    let mut timings = HttpPhaseTimings::default();
    // The trust store is prepared before the clock starts
    let mut tls = if protocol == "https" {
        match client_config(check.ca_file.as_deref()) {
            Ok(config) => Some(config),
            Err(e) => {
                let result = result_of(check, protocol, now, &timings, Err(tls_setup(e)));
                return (result, timings);
            }
        }
    } else {
        None
    };
    let started = Instant::now();
    let deadline = tokio::time::Instant::now() + Duration::from_millis(check.timeout_ms.max(1));
    let outcome = probe(policy, check, &mut tls, deadline, &mut timings).await;
    timings.total_ms = started.elapsed().as_millis();
    let result = result_of(check, protocol, now, &timings, outcome);
    (result, timings)
}

fn tls_setup(e: anyhow::Error) -> Failure {
    Failure::Phase("tls", format!("{e:#}"))
}

fn result_of(
    check: &HttpCheck,
    protocol: &str,
    now: chrono::DateTime<Utc>,
    timings: &HttpPhaseTimings,
    outcome: Result<(u16, Vec<u8>), Failure>,
) -> HealthCheckResult {
    let (success, error, evidence) = match outcome {
        Ok((status, body)) => {
            let status_ok = check.expected_status.is_none_or(|e| status == e);
            let body_ok = check
                .expected_body
                .as_ref()
                .is_none_or(|e| String::from_utf8_lossy(&body).contains(e.as_str()));
            let error = if !status_ok {
                Some(format!(
                    "unexpected status: got {}, expected {}",
                    status,
                    check.expected_status.unwrap_or_default()
                ))
            } else if !body_ok {
                Some("expected body content not found".to_string())
            } else {
                None
            };
            (status_ok && body_ok, error, "http_probe")
        }
        Err(Failure::Ssrf(e)) => (
            false,
            Some(format!("SSRF validation failed: {e}")),
            "ssrf_validation",
        ),
        Err(Failure::Phase(phase, e)) => (false, Some(format!("{phase}: {e}")), "http_probe"),
        Err(Failure::Timeout(phase)) => (
            false,
            Some(format!("timeout after {} ms ({phase})", check.timeout_ms)),
            "http_probe",
        ),
    };
    HealthCheckResult {
        target: check.url.clone(),
        protocol: protocol.to_string(),
        timestamp: now,
        success,
        latency_ms: success.then_some(timings.total_ms),
        error,
        observed_at: now,
        timeout_ms: check.timeout_ms,
        evidence: evidence.to_string(),
    }
}

fn origin(url: &Url) -> (String, Option<String>, Option<u16>) {
    (
        url.scheme().to_string(),
        url.host_str().map(str::to_ascii_lowercase),
        url.port_or_known_default(),
    )
}

/// Follows the redirects and returns the status and body of the final response.
async fn probe(
    policy: &SsrfPolicy,
    check: &HttpCheck,
    tls: &mut Option<Arc<rustls::ClientConfig>>,
    deadline: tokio::time::Instant,
    timings: &mut HttpPhaseTimings,
) -> Result<(u16, Vec<u8>), Failure> {
    let mut url = Url::parse(&check.url).map_err(|e| Failure::Phase("url", e.to_string()))?;
    let mut headers = validate_headers(&check.headers).map_err(|e| Failure::Phase("headers", e))?;
    let max_redirects = policy.config().max_redirects;
    loop {
        let response = send(policy, &url, &headers, check, tls, deadline, timings).await?;
        let status = response.status();
        timings.status = Some(status.as_u16());
        let location = response
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        match location {
            Some(location) if status.is_redirection() && status.as_u16() != 304 => {
                if timings.redirects >= max_redirects {
                    return Err(Failure::Phase(
                        "redirect",
                        format!("more than {max_redirects} redirects (ssrf.max_redirects)"),
                    ));
                }
                let next = url.join(&location).map_err(|e| {
                    Failure::Phase("redirect", format!("invalid Location {location:?}: {e}"))
                })?;
                if origin(&next) != origin(&url) {
                    for name in CREDENTIAL_HEADERS {
                        headers.remove(name);
                    }
                }
                timings.redirects += 1;
                url = next;
            }
            _ => {
                let body = read_body(response, deadline).await?;
                return Ok((status.as_u16(), body));
            }
        }
    }
}

async fn read_body(
    response: Response<Incoming>,
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>, Failure> {
    let mut body = response.into_body();
    let mut buf = Vec::new();
    loop {
        let frame = match timeout_at(deadline, body.frame()).await {
            Err(_) => return Err(Failure::Timeout("reading the body")),
            Ok(None) => return Ok(buf),
            Ok(Some(Err(e))) => return Err(Failure::Phase("body", e.to_string())),
            Ok(Some(Ok(frame))) => frame,
        };
        if let Ok(data) = frame.into_data() {
            let room = MAX_BODY_BYTES - buf.len();
            buf.extend_from_slice(&data[..data.len().min(room)]);
            if buf.len() >= MAX_BODY_BYTES {
                return Ok(buf);
            }
        }
    }
}

/// One request: policy, resolution, connection, TLS, request and response headers.
async fn send(
    policy: &SsrfPolicy,
    url: &Url,
    headers: &HeaderMap,
    check: &HttpCheck,
    tls: &mut Option<Arc<rustls::ClientConfig>>,
    deadline: tokio::time::Instant,
    timings: &mut HttpPhaseTimings,
) -> Result<Response<Incoming>, Failure> {
    let https = match url.scheme() {
        "http" => false,
        "https" => true,
        other => return Err(Failure::Ssrf(format!("scheme {other} is not allowed"))),
    };
    let host = url
        .host()
        .ok_or_else(|| Failure::Ssrf("no host in the URL".to_string()))?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| Failure::Ssrf("no port for the URL".to_string()))?;
    let host_name = match &host {
        Host::Domain(name) => name.to_string(),
        Host::Ipv4(ip) => ip.to_string(),
        Host::Ipv6(ip) => ip.to_string(),
    };
    if !policy.is_hostname_allowed(&host_name) {
        return Err(Failure::Ssrf(format!(
            "hostname '{host_name}' not allowed by SSRF policy"
        )));
    }
    if !policy.is_port_allowed(port) {
        return Err(Failure::Ssrf(format!(
            "port {port} not allowed by SSRF policy"
        )));
    }

    let resolved: Vec<SocketAddr> = match &host {
        Host::Ipv4(ip) => vec![SocketAddr::new(IpAddr::V4(*ip), port)],
        Host::Ipv6(ip) => vec![SocketAddr::new(IpAddr::V6(*ip), port)],
        Host::Domain(name) => resolve(policy, name, port, deadline, timings).await?,
    };
    let allowed: Vec<SocketAddr> = resolved
        .iter()
        .copied()
        .filter(|a| policy.is_ip_allowed(a.ip()) && policy.is_port_allowed(a.port()))
        .collect();
    if allowed.is_empty() {
        let list = resolved
            .iter()
            .map(|a| a.ip().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(Failure::Ssrf(format!(
            "no address of '{host_name}' is allowed by SSRF policy (resolved: {list})"
        )));
    }

    let started = Instant::now();
    let mut stream = None;
    let mut last_error = String::new();
    for addr in &allowed {
        match timeout_at(deadline, TcpStream::connect(addr)).await {
            Err(_) => {
                add(&mut timings.phases.connect_ms, started.elapsed());
                return Err(Failure::Timeout("connect"));
            }
            Ok(Ok(s)) => {
                stream = Some(s);
                break;
            }
            Ok(Err(e)) => last_error = format!("{addr}: {e}"),
        }
    }
    add(&mut timings.phases.connect_ms, started.elapsed());
    let stream = stream.ok_or(Failure::Phase("connect", last_error))?;
    let _ = stream.set_nodelay(true);

    if !https {
        return exchange(stream, url, headers, deadline, timings).await;
    }
    let config = match tls {
        Some(config) => config.clone(),
        None => {
            let config = client_config(check.ca_file.as_deref()).map_err(tls_setup)?;
            *tls = Some(config.clone());
            config
        }
    };
    let server_name = match host {
        Host::Domain(name) => ServerName::try_from(name.to_string())
            .map_err(|e| Failure::Phase("tls", format!("invalid server name {name}: {e}")))?,
        Host::Ipv4(ip) => ServerName::IpAddress(IpAddr::V4(ip).into()),
        Host::Ipv6(ip) => ServerName::IpAddress(IpAddr::V6(ip).into()),
    };
    let started = Instant::now();
    let handshake = timeout_at(
        deadline,
        TlsConnector::from(config).connect(server_name, stream),
    )
    .await;
    add(&mut timings.phases.tls_ms, started.elapsed());
    let stream = match handshake {
        Err(_) => return Err(Failure::Timeout("tls handshake")),
        Ok(Err(e)) => return Err(Failure::Phase("tls", e.to_string())),
        Ok(Ok(stream)) => stream,
    };
    exchange(stream, url, headers, deadline, timings).await
}

async fn resolve(
    policy: &SsrfPolicy,
    name: &str,
    port: u16,
    deadline: tokio::time::Instant,
    timings: &mut HttpPhaseTimings,
) -> Result<Vec<SocketAddr>, Failure> {
    let dns_timeout = Duration::from_millis(policy.config().dns_timeout_ms.max(1));
    let dns_deadline = deadline.min(tokio::time::Instant::now() + dns_timeout);
    let started = Instant::now();
    let answer = timeout_at(dns_deadline, tokio::net::lookup_host((name, port))).await;
    add(&mut timings.phases.dns_ms, started.elapsed());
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

/// Sends the request over an established connection and waits for the response
/// headers (time to first byte).
async fn exchange<T>(
    io: T,
    url: &Url,
    headers: &HeaderMap,
    deadline: tokio::time::Instant,
    timings: &mut HttpPhaseTimings,
) -> Result<Response<Incoming>, Failure>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let request = build_request(url, headers)?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .map_err(|e| Failure::Phase("http", e.to_string()))?;
    // The connection task ends with the response, or at the deadline at the latest
    tokio::spawn(async move {
        let _ = timeout_at(deadline, connection).await;
    });
    let started = Instant::now();
    let response = timeout_at(deadline, sender.send_request(request)).await;
    add(&mut timings.phases.ttfb_ms, started.elapsed());
    match response {
        Err(_) => Err(Failure::Timeout("waiting for the response")),
        Ok(Err(e)) => Err(Failure::Phase("http", e.to_string())),
        Ok(Ok(response)) => Ok(response),
    }
}

fn build_request(url: &Url, headers: &HeaderMap) -> Result<Request<Empty<Bytes>>, Failure> {
    let mut target = url.path().to_string();
    if let Some(query) = url.query() {
        target.push('?');
        target.push_str(query);
    }
    let mut host = url.host_str().unwrap_or_default().to_string();
    if let Some(port) = url.port() {
        host = format!("{host}:{port}");
    }
    let mut request = Request::builder()
        .method("GET")
        .uri(target)
        .header(header::HOST, host)
        .header(header::USER_AGENT, USER_AGENT)
        .header(header::ACCEPT, "*/*")
        .header(header::CONNECTION, "close")
        .body(Empty::<Bytes>::new())
        .map_err(|e| Failure::Phase("request", e.to_string()))?;
    // Custom headers replace the defaults of the same name (Host, User-Agent, Accept)
    for name in headers.keys() {
        request.headers_mut().remove(name);
    }
    for (name, value) in headers {
        request.headers_mut().append(name.clone(), value.clone());
    }
    Ok(request)
}

/// HTTP/HTTPS check without phases, for the service checks (`services` table).
pub async fn check_http_with_ssrf(
    policy: &SsrfPolicy,
    url: &str,
    timeout_ms: u64,
    expected_status: Option<u16>,
    expected_body: Option<String>,
    headers: Option<Vec<(String, String)>>,
) -> HealthCheckResult {
    let check = HttpCheck {
        url: url.to_string(),
        timeout_ms,
        expected_status,
        expected_body,
        headers: headers.unwrap_or_default(),
        ca_file: None,
    };
    run_http_check(policy, &check).await.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_are_validated() {
        assert!(validate_headers(&[("X-Token".into(), "abc".into())]).is_ok());
        assert!(validate_headers(&[("bad name".into(), "x".into())]).is_err());
        assert!(validate_headers(&[("X-A".into(), "line\nbreak".into())]).is_err());
        assert!(validate_headers(&[("Content-Length".into(), "5".into())]).is_err());
        let many: Vec<(String, String)> = (0..=MAX_HEADERS)
            .map(|i| (format!("x-h{i}"), "v".to_string()))
            .collect();
        assert!(validate_headers(&many).is_err());
    }

    #[test]
    fn custom_headers_replace_the_defaults() {
        let url = Url::parse("http://example.com:8080/a/b?c=d#frag").unwrap();
        let headers = validate_headers(&[
            ("User-Agent".into(), "probe".into()),
            ("X-A".into(), "1".into()),
        ])
        .unwrap();
        let request = build_request(&url, &headers).unwrap();
        assert_eq!(request.uri(), "/a/b?c=d");
        assert_eq!(request.headers()["host"], "example.com:8080");
        assert_eq!(request.headers()["user-agent"], "probe");
        assert_eq!(request.headers()["x-a"], "1");
        assert_eq!(request.headers()["connection"], "close");
        let ipv6 = Url::parse("http://[::1]/").unwrap();
        assert_eq!(
            build_request(&ipv6, &HeaderMap::new()).unwrap().headers()["host"],
            "[::1]"
        );
    }
}
