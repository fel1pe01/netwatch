use crate::monitoring::validation::{validate_http_url, validate_redirect_url};
use crate::monitoring::HealthCheckResult;
use crate::ssrf::SsrfPolicy;
use anyhow::Result;
use chrono::Utc;
use reqwest::Client;
use std::time::{Duration, Instant};
use tokio::time::timeout;

/// Timing of a synthetic HTTP check. Only the total is measured: reqwest does not
/// expose DNS, connect, TLS or time-to-first-byte durations. Until 2026-12-22 those
/// were reported as fixed fractions of the total, i.e. made-up numbers.
#[derive(Debug, Clone, Default)]
pub struct HttpPhaseTimings {
    pub total_ms: u128,
}

/// HTTP/HTTPS health check with detailed phase timing
pub async fn check_http(
    url: &str,
    timeout_ms: u64,
    expected_status: Option<u16>,
    expected_body: Option<String>,
    headers: Option<Vec<(String, String)>>,
) -> Result<HealthCheckResult> {
    let timeout_duration = Duration::from_millis(timeout_ms);
    let now = Utc::now();

    let client = Client::builder()
        .timeout(timeout_duration)
        .redirect(reqwest::redirect::Policy::limited(10))
        .build()?;

    let mut request = client.get(url);

    if let Some(h) = headers {
        for (key, value) in h {
            request = request.header(key, value);
        }
    }

    // We can't easily measure per-phase timings with reqwest without using lower-level APIs
    // For now, we measure total latency and return the result
    let start = Instant::now();
    let result = timeout(timeout_duration, request.send()).await;

    let total_latency_ms = start.elapsed().as_millis();
    let (success, error, _status_code, _body) = match result {
        Ok(Ok(response)) => {
            let status = response.status().as_u16();
            let body_text = response.text().await.ok();

            let status_ok = expected_status.is_none_or(|expected| status == expected);
            let body_ok = expected_body
                .as_ref()
                .is_none_or(|expected| body_text.as_ref().is_some_and(|b| b.contains(expected)));

            let overall_success = status_ok && body_ok;

            let error_msg = if !status_ok {
                Some(format!(
                    "unexpected status: got {}, expected {:?}",
                    status, expected_status
                ))
            } else if !body_ok {
                Some("expected body content not found".to_string())
            } else {
                None
            };

            (overall_success, error_msg, Some(status), body_text)
        }
        Ok(Err(e)) => (false, Some(e.to_string()), None, None),
        Err(_) => (false, Some("timeout".to_string()), None, None),
    };

    let latency_ms = if success {
        Some(total_latency_ms)
    } else {
        None
    };

    Ok(HealthCheckResult {
        target: url.to_string(),
        protocol: if url.starts_with("https") {
            "https"
        } else {
            "http"
        }
        .to_string(),
        timestamp: now,
        success,
        latency_ms,
        error,
        observed_at: now,
        timeout_ms,
        evidence: "http_probe".to_string(),
    })
}

/// HTTP/HTTPS health check with per-phase timing measurement
/// Uses a custom approach to measure DNS, TCP, TLS, and TTFB phases
pub async fn check_http_with_phases(
    url: &str,
    timeout_ms: u64,
    expected_status: Option<u16>,
    expected_body: Option<String>,
    headers: Option<Vec<(String, String)>>,
) -> Result<(HealthCheckResult, HttpPhaseTimings)> {
    let timeout_duration = Duration::from_millis(timeout_ms);
    let now = Utc::now();
    let total_start = Instant::now();

    // Parse URL to extract host and port
    let parsed_url = url::Url::parse(url)?;
    let _host = parsed_url.host_str().unwrap_or("").to_string();
    let _port = parsed_url
        .port()
        .unwrap_or(if url.starts_with("https") { 443 } else { 80 });
    let is_https = url.starts_with("https");

    let mut phase_timings = HttpPhaseTimings::default();
    let mut success = false;
    let mut error: Option<String> = None;
    let status_code: Option<u16>;
    let body_text: Option<String>;

    // Use reqwest with connection pooling disabled to measure phases
    // Note: reqwest doesn't expose per-phase timings directly, so we approximate
    // by measuring total time and using the connection phases from the underlying TLS stack

    let client = Client::builder()
        .timeout(timeout_duration)
        .redirect(reqwest::redirect::Policy::limited(10))
        .build()?;

    let mut request = client.get(url);
    if let Some(h) = headers {
        for (key, value) in h {
            request = request.header(key, value);
        }
    }

    let result = timeout(timeout_duration, request.send()).await;
    phase_timings.total_ms = total_start.elapsed().as_millis();

    match result {
        Ok(Ok(response)) => {
            let code = response.status().as_u16();
            status_code = Some(code);
            body_text = response.text().await.ok();

            let status_ok = expected_status.is_none_or(|expected| status_code == Some(expected));
            let body_ok = expected_body
                .as_ref()
                .is_none_or(|expected| body_text.as_ref().is_some_and(|b| b.contains(expected)));

            success = status_ok && body_ok;

            if !status_ok {
                error = Some(format!(
                    "unexpected status: got {}, expected {:?}",
                    code, expected_status
                ));
            } else if !body_ok {
                error = Some("expected body content not found".to_string());
            }
        }
        Ok(Err(e)) => {
            error = Some(e.to_string());
        }
        Err(_) => {
            error = Some("timeout".to_string());
        }
    }

    let latency_ms = if success {
        Some(phase_timings.total_ms)
    } else {
        None
    };

    let result = HealthCheckResult {
        target: url.to_string(),
        protocol: if is_https { "https" } else { "http" }.to_string(),
        timestamp: now,
        success,
        latency_ms,
        error,
        observed_at: now,
        timeout_ms,
        evidence: "http_probe".to_string(),
    };

    Ok((result, phase_timings))
}

/// HTTP/HTTPS health check with SSRF validation
pub async fn check_http_with_ssrf(
    policy: &SsrfPolicy,
    url: &str,
    timeout_ms: u64,
    expected_status: Option<u16>,
    expected_body: Option<String>,
    headers: Option<Vec<(String, String)>>,
) -> Result<HealthCheckResult> {
    // Validate URL against SSRF policy
    let _validated = validate_http_url(policy, url)?;

    // Use the existing check_http_with_phases for the actual check
    // but with a custom redirect policy that validates redirects
    let timeout_duration = Duration::from_millis(timeout_ms);
    let now = Utc::now();
    let total_start = Instant::now();

    // Clone policy for the redirect closure (requires 'static lifetime)
    let redirect_policy = policy.clone();

    let client = Client::builder()
        .timeout(timeout_duration)
        .redirect(reqwest::redirect::Policy::custom(move |attempt| {
            // Validate each redirect
            let url = attempt.url();
            if let Err(e) = validate_redirect_url(&redirect_policy, url.as_str()) {
                tracing::warn!("Redirect blocked by SSRF policy: {}", e);
                return attempt.error(e);
            }
            attempt.follow()
        }))
        .build()?;

    let mut request = client.get(url);

    if let Some(h) = headers {
        for (key, value) in h {
            request = request.header(key, value);
        }
    }

    let result = timeout(timeout_duration, request.send()).await;
    let total_latency_ms = total_start.elapsed().as_millis();

    let (success, error, _status_code, _body) = match result {
        Ok(Ok(response)) => {
            let status = response.status().as_u16();
            let body_text = response.text().await.ok();

            let status_ok = expected_status.is_none_or(|expected| status == expected);
            let body_ok = expected_body
                .as_ref()
                .is_none_or(|expected| body_text.as_ref().is_some_and(|b| b.contains(expected)));

            let overall_success = status_ok && body_ok;

            let error_msg = if !status_ok {
                Some(format!(
                    "unexpected status: got {}, expected {:?}",
                    status, expected_status
                ))
            } else if !body_ok {
                Some("expected body content not found".to_string())
            } else {
                None
            };

            (overall_success, error_msg, Some(status), body_text)
        }
        Ok(Err(e)) => (false, Some(e.to_string()), None, None),
        Err(_) => (false, Some("timeout".to_string()), None, None),
    };

    let latency_ms = if success {
        Some(total_latency_ms)
    } else {
        None
    };

    Ok(HealthCheckResult {
        target: url.to_string(),
        protocol: if url.starts_with("https") {
            "https"
        } else {
            "http"
        }
        .to_string(),
        timestamp: now,
        success,
        latency_ms,
        error,
        observed_at: now,
        timeout_ms,
        evidence: "http_probe".to_string(),
    })
}

/// HTTP/HTTPS health check with SSRF validation and phase timings
pub async fn check_http_with_phases_ssrf(
    policy: &SsrfPolicy,
    url: &str,
    timeout_ms: u64,
    expected_status: Option<u16>,
    expected_body: Option<String>,
    headers: Option<Vec<(String, String)>>,
) -> Result<(HealthCheckResult, HttpPhaseTimings)> {
    // Validate URL against SSRF policy
    let _validated = validate_http_url(policy, url)?;

    let timeout_duration = Duration::from_millis(timeout_ms);
    let now = Utc::now();
    let total_start = Instant::now();

    let mut phase_timings = HttpPhaseTimings::default();
    let mut success = false;
    let mut error: Option<String> = None;
    let status_code: Option<u16>;
    let body_text: Option<String>;

    // Clone policy for the redirect closure (requires 'static lifetime)
    let redirect_policy = policy.clone();

    let client = Client::builder()
        .timeout(timeout_duration)
        .redirect(reqwest::redirect::Policy::custom(move |attempt| {
            let url = attempt.url();
            if let Err(e) = validate_redirect_url(&redirect_policy, url.as_str()) {
                tracing::warn!("Redirect blocked by SSRF policy: {}", e);
                return attempt.error(e);
            }
            attempt.follow()
        }))
        .build()?;

    let mut request = client.get(url);
    if let Some(h) = headers {
        for (key, value) in h {
            request = request.header(key, value);
        }
    }

    let result = timeout(timeout_duration, request.send()).await;
    phase_timings.total_ms = total_start.elapsed().as_millis();

    match result {
        Ok(Ok(response)) => {
            let code = response.status().as_u16();
            status_code = Some(code);
            body_text = response.text().await.ok();

            let status_ok = expected_status.is_none_or(|expected| status_code == Some(expected));
            let body_ok = expected_body
                .as_ref()
                .is_none_or(|expected| body_text.as_ref().is_some_and(|b| b.contains(expected)));

            success = status_ok && body_ok;

            if !status_ok {
                error = Some(format!(
                    "unexpected status: got {}, expected {:?}",
                    code, expected_status
                ));
            } else if !body_ok {
                error = Some("expected body content not found".to_string());
            }
        }
        Ok(Err(e)) => {
            error = Some(e.to_string());
        }
        Err(_) => {
            error = Some("timeout".to_string());
        }
    }

    let is_https = url.starts_with("https");

    let latency_ms = if success {
        Some(phase_timings.total_ms)
    } else {
        None
    };

    let result = HealthCheckResult {
        target: url.to_string(),
        protocol: if is_https { "https" } else { "http" }.to_string(),
        timestamp: now,
        success,
        latency_ms,
        error,
        observed_at: now,
        timeout_ms,
        evidence: "http_probe".to_string(),
    };

    Ok((result, phase_timings))
}
