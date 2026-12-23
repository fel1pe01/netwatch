use netwatch::api::{router, AppState};
use netwatch::auth::AuthState;
use netwatch::config::Config;
use netwatch::metrics::AppMetrics;
use netwatch::monitoring::metrics::{
    HEALTH_CHECK_FAILURES_TOTAL, HEALTH_CHECK_LATENCY_SECONDS, HEALTH_CHECK_TOTAL,
};
use netwatch::rate_limit::{RateLimitConfig, RateLimiter};
use netwatch::ssrf::{SsrfConfig, SsrfState};
use netwatch::storage::Storage;
use prometheus::core::Collector;
use reqwest::Client;
use std::collections::HashMap;
use std::sync::Arc;
use tempfile::tempdir;
use tokio::net::TcpListener;

async fn spawn_test_server() -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{}", addr);

    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.sqlite");
    let storage = Storage::connect(db_path.to_str().unwrap()).await.unwrap();
    let storage = Arc::new(storage);

    let auth_state = Arc::new(AuthState::new(netwatch::auth::AuthConfig {
        enabled: false,
        tokens: HashMap::new(),
        public_paths: vec!["/health".to_string(), "/metrics".to_string()],
        token_header: "Authorization".to_string(),
    }));

    // Use permissive SSRF config for testing (allow loopback/private IPs)
    let test_ssrf_config = SsrfConfig {
        allow_loopback: true,
        allow_private_ips: true,
        ..Default::default()
    };
    let ssrf_state = Arc::new(SsrfState::new(test_ssrf_config).unwrap());
    let rate_limiter = Arc::new(RateLimiter::new(RateLimitConfig::default()));

    let config = Arc::new(Config::default());
    let app_state = AppState::new(storage, ssrf_state, auth_state, rate_limiter, config);

    let app_metrics = AppMetrics::new();
    let uptime = app_metrics.uptime.clone();
    let start_time = app_metrics.start_time;
    let app = router(app_state).merge(axum::Router::new().route(
        "/metrics",
        axum::routing::get(move || AppMetrics::metrics_handler(uptime.clone(), start_time)),
    ));

    let handle = tokio::spawn(async move {
        axum::serve(listener, app.into_make_service())
            .await
            .unwrap();
    });

    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    (base_url, handle)
}

fn parse_metric_labels(metrics_text: &str, metric_name: &str) -> Vec<Vec<String>> {
    let mut labels_list = Vec::new();
    for line in metrics_text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        if line.starts_with(metric_name) && line.contains('{') {
            if let Some(start) = line.find('{') {
                if let Some(end) = line[start..].find('}') {
                    let labels_str = &line[start + 1..start + end];
                    let labels: Vec<String> = labels_str
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                    labels_list.push(labels);
                }
            }
        }
    }
    labels_list
}

#[tokio::test]
async fn test_health_check_metrics_only_protocol_label() {
    let (base_url, _handle) = spawn_test_server().await;
    let client = Client::new();

    let req = serde_json::json!({"target": "127.0.0.1", "timeout_ms": 2000});
    client
        .post(format!("{}/api/v1/monitor/ping", base_url))
        .json(&req)
        .send()
        .await
        .unwrap();

    let req = serde_json::json!({"host": "127.0.0.1", "port": 8080, "timeout_ms": 2000});
    client
        .post(format!("{}/api/v1/monitor/tcp", base_url))
        .json(&req)
        .send()
        .await
        .unwrap();

    let resp = client
        .get(format!("{}/metrics", base_url))
        .send()
        .await
        .unwrap();
    let body = resp.text().await.unwrap();

    let forbidden_labels = [
        "host",
        "hostname",
        "ip",
        "target",
        "url",
        "port",
        "address",
        "destination",
        "source",
        "interface",
        "device",
        "instance",
    ];

    for metric_name in [
        "netwatch_health_checks_total",
        "netwatch_health_check_failures_total",
        "netwatch_health_check_latency_seconds",
    ] {
        let labels_list = parse_metric_labels(&body, metric_name);
        let is_histogram = metric_name == "netwatch_health_check_latency_seconds";
        for labels in labels_list {
            for label in labels {
                let label_name = label.split('=').next().unwrap_or("");
                assert!(
                    !forbidden_labels.contains(&label_name),
                    "Forbidden label '{}' found on metric '{}': {}",
                    label_name,
                    metric_name,
                    label
                );
                if is_histogram && label_name == "le" {
                    continue;
                }
                assert_eq!(
                    label_name, "protocol",
                    "Only 'protocol' label allowed on health check metric '{}' (histogram={}), found: {}",
                    metric_name, is_histogram, label
                );
            }
        }
    }
}

#[tokio::test]
async fn test_health_check_protocol_values() {
    let (base_url, _handle) = spawn_test_server().await;
    let client = Client::new();

    let req = serde_json::json!({"target": "127.0.0.1", "timeout_ms": 2000});
    client
        .post(format!("{}/api/v1/monitor/ping", base_url))
        .json(&req)
        .send()
        .await
        .unwrap();

    let req = serde_json::json!({"host": "127.0.0.1", "port": 8080, "timeout_ms": 2000});
    client
        .post(format!("{}/api/v1/monitor/tcp", base_url))
        .json(&req)
        .send()
        .await
        .unwrap();

    let resp = client
        .get(format!("{}/metrics", base_url))
        .send()
        .await
        .unwrap();
    let body = resp.text().await.unwrap();

    for metric_name in [
        "netwatch_health_checks_total",
        "netwatch_health_check_failures_total",
        "netwatch_health_check_latency_seconds",
    ] {
        let labels_list = parse_metric_labels(&body, metric_name);
        let mut protocols = std::collections::HashSet::new();
        for labels in labels_list {
            for label in labels {
                if label.starts_with("protocol=") {
                    let value = label.split('=').nth(1).unwrap().trim_matches('"');
                    protocols.insert(value.to_string());
                }
            }
        }
        let allowed: std::collections::HashSet<String> =
            ["icmp", "tcp"].iter().map(|s| s.to_string()).collect();
        assert!(
            protocols.is_subset(&allowed),
            "Metric '{}' has unexpected protocol values: {:?}",
            metric_name,
            protocols
        );
    }
}

#[tokio::test]
async fn test_no_dynamic_labels_on_app_metrics() {
    let (base_url, _handle) = spawn_test_server().await;
    let client = Client::new();

    let resp = client
        .get(format!("{}/metrics", base_url))
        .send()
        .await
        .unwrap();
    let body = resp.text().await.unwrap();

    for metric_name in ["netwatch_info", "netwatch_uptime_seconds"] {
        let labels_list = parse_metric_labels(&body, metric_name);
        for labels in labels_list {
            assert!(
                labels.is_empty(),
                "AppMetric '{}' should have no labels, found: {:?}",
                metric_name,
                labels
            );
        }
    }

    // Scheduler counters carry only `job` (one series per registered job; the
    // dashboards group by it). Any test of this binary that runs a scheduler
    // creates such series, so an empty label set cannot be required here.
    for metric_name in [
        "netwatch_scheduler_jobs_total",
        "netwatch_scheduler_errors_total",
        "netwatch_scheduler_skipped_total",
    ] {
        for labels in parse_metric_labels(&body, metric_name) {
            assert!(
                labels.iter().all(|l| l.starts_with("job=")),
                "'{metric_name}' should only have the job label, found: {labels:?}"
            );
        }
    }
}

#[tokio::test]
async fn test_cardinality_enforcement_via_direct_metric_access() {
    HEALTH_CHECK_TOTAL.with_label_values(&["icmp"]).inc();
    HEALTH_CHECK_TOTAL.with_label_values(&["tcp"]).inc();
    HEALTH_CHECK_FAILURES_TOTAL
        .with_label_values(&["icmp"])
        .inc();
    HEALTH_CHECK_LATENCY_SECONDS
        .with_label_values(&["icmp"])
        .observe(0.1);
    HEALTH_CHECK_LATENCY_SECONDS
        .with_label_values(&["tcp"])
        .observe(0.2);

    let registry = prometheus::default_registry();
    let encoder = prometheus::TextEncoder::new();
    let metric_families = registry.gather();
    let mut buffer = String::new();
    encoder.encode_utf8(&metric_families, &mut buffer).unwrap();
    let body = buffer;

    let forbidden_labels = [
        "host",
        "hostname",
        "ip",
        "target",
        "url",
        "port",
        "address",
        "destination",
        "source",
        "interface",
        "device",
        "instance",
    ];

    for metric_name in [
        "netwatch_health_checks_total",
        "netwatch_health_check_failures_total",
        "netwatch_health_check_latency_seconds",
    ] {
        let labels_list = parse_metric_labels(&body, metric_name);
        let is_histogram = metric_name == "netwatch_health_check_latency_seconds";
        for labels in labels_list {
            for label in labels {
                let label_name = label.split('=').next().unwrap_or("");
                assert!(
                    !forbidden_labels.contains(&label_name),
                    "Forbidden label '{}' found on metric '{}': {}",
                    label_name,
                    metric_name,
                    label
                );
                if is_histogram && label_name == "le" {
                    continue;
                }
                assert_eq!(
                    label_name, "protocol",
                    "Only 'protocol' label allowed on health check metric '{}' (histogram={}), found: {}",
                    metric_name, is_histogram, label
                );
            }
        }
    }
}

#[test]
fn test_metric_definition_labels() {
    let metric = HEALTH_CHECK_TOTAL.clone();
    let desc = metric.desc();
    assert_eq!(desc.len(), 1);
    let label_names: Vec<&str> = desc[0].variable_labels.iter().map(|s| s.as_str()).collect();
    assert_eq!(label_names, vec!["protocol"]);

    let metric = HEALTH_CHECK_FAILURES_TOTAL.clone();
    let desc = metric.desc();
    assert_eq!(desc.len(), 1);
    let label_names: Vec<&str> = desc[0].variable_labels.iter().map(|s| s.as_str()).collect();
    assert_eq!(label_names, vec!["protocol"]);

    let metric = HEALTH_CHECK_LATENCY_SECONDS.clone();
    let desc = metric.desc();
    assert_eq!(desc.len(), 1);
    let label_names: Vec<&str> = desc[0].variable_labels.iter().map(|s| s.as_str()).collect();
    assert_eq!(label_names, vec!["protocol"]);
}

#[test]
fn test_icmp_failure_metrics() {
    // Reset metrics by creating new ones (they're Lazy statics, so we test the behavior)
    HEALTH_CHECK_TOTAL.with_label_values(&["icmp"]).inc();
    HEALTH_CHECK_FAILURES_TOTAL
        .with_label_values(&["icmp"])
        .inc();
    // No latency observed for failed check

    let registry = prometheus::default_registry();
    let encoder = prometheus::TextEncoder::new();
    let metric_families = registry.gather();
    let mut buffer = String::new();
    encoder.encode_utf8(&metric_families, &mut buffer).unwrap();
    let body = buffer;

    // Verify failure counter incremented (check for metric name and label pattern)
    assert!(body.contains("netwatch_health_check_failures_total{protocol=\"icmp\"}"));
    // Verify total counter incremented
    assert!(body.contains("netwatch_health_checks_total{protocol=\"icmp\"}"));
    // Note: Latency histogram may appear from other tests due to shared registry.
    // We don't assert on absence since tests share the registry.
}

#[test]
fn test_tcp_failure_metrics() {
    HEALTH_CHECK_TOTAL.with_label_values(&["tcp"]).inc();
    HEALTH_CHECK_FAILURES_TOTAL
        .with_label_values(&["tcp"])
        .inc();
    // No latency observed for failed check

    let registry = prometheus::default_registry();
    let encoder = prometheus::TextEncoder::new();
    let metric_families = registry.gather();
    let mut buffer = String::new();
    encoder.encode_utf8(&metric_families, &mut buffer).unwrap();
    let body = buffer;

    // Verify failure counter incremented
    assert!(body.contains("netwatch_health_check_failures_total{protocol=\"tcp\"}"));
    // Verify total counter incremented
    assert!(body.contains("netwatch_health_checks_total{protocol=\"tcp\"}"));
    // Note: Latency histogram may appear from other tests due to shared registry.
    // We don't assert on absence since tests share the registry.
}

#[test]
fn test_icmp_success_metrics() {
    HEALTH_CHECK_TOTAL.with_label_values(&["icmp"]).inc();
    // Success - no failure increment
    HEALTH_CHECK_LATENCY_SECONDS
        .with_label_values(&["icmp"])
        .observe(0.05);

    let registry = prometheus::default_registry();
    let encoder = prometheus::TextEncoder::new();
    let metric_families = registry.gather();
    let mut buffer = String::new();
    encoder.encode_utf8(&metric_families, &mut buffer).unwrap();
    let body = buffer;

    // Verify total counter incremented
    assert!(body.contains("netwatch_health_checks_total{protocol=\"icmp\"}"));
    // Verify latency recorded
    assert!(body.contains("netwatch_health_check_latency_seconds"));
    // Should have latency bucket entries
    assert!(body.contains("netwatch_health_check_latency_seconds_bucket{protocol=\"icmp\""));
}

#[test]
fn test_tcp_success_metrics() {
    HEALTH_CHECK_TOTAL.with_label_values(&["tcp"]).inc();
    // Success - no failure increment
    HEALTH_CHECK_LATENCY_SECONDS
        .with_label_values(&["tcp"])
        .observe(0.01);

    let registry = prometheus::default_registry();
    let encoder = prometheus::TextEncoder::new();
    let metric_families = registry.gather();
    let mut buffer = String::new();
    encoder.encode_utf8(&metric_families, &mut buffer).unwrap();
    let body = buffer;

    // Verify total counter incremented
    assert!(body.contains("netwatch_health_checks_total{protocol=\"tcp\"}"));
    // Verify latency recorded
    assert!(body.contains("netwatch_health_check_latency_seconds_bucket{protocol=\"tcp\""));
}

/// The synthetic check histograms are labelled by `protocol` only. They used the
/// check's `target`, which put every configured host and URL (query string
/// included) into /metrics: unbounded by design and a leak of whatever the URL
/// carries.
#[tokio::test]
async fn synthetic_check_metrics_carry_no_target() {
    use netwatch::config::{SyntheticCheck, SyntheticCheckType, SyntheticChecksConfig};
    use netwatch::storage::CheckResultMessage;

    let web = axum::Router::new().route("/private-path", axum::routing::get(|| async { "ok" }));
    let web_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let web_port = web_listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(web_listener, web).await.unwrap() });

    let dir = tempdir().unwrap();
    let storage = Arc::new(
        Storage::connect(dir.path().join("t.sqlite").to_str().unwrap())
            .await
            .unwrap(),
    );
    let config = Config {
        synthetic_checks: SyntheticChecksConfig {
            enabled: Some(true),
            interval: Some(30),
            checks: vec![SyntheticCheck {
                id: "web-private".to_string(),
                name: "Web".to_string(),
                check_type: SyntheticCheckType::Http,
                target: format!("127.0.0.1:{web_port}/private-path?key=s3cret"),
                port: None,
                expected_status: Some(200),
                expected_body: None,
                headers: None,
                timeout_ms: Some(2000),
                record_type: None,
                check_expiry_days: None,
                verify_hostname: None,
                enabled: true,
                count: None,
                depends_on: None,
                tags: vec![],
                ca_file: None,
            }],
        },
        ssrf: SsrfConfig {
            allow_loopback: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let (writer, tx) = netwatch::storage::CheckResultWriter::new(storage.pool.clone(), 16);
    let writer_handle = tokio::spawn(writer.run());
    let mut scheduler = netwatch::scheduler::Scheduler::new(2);
    let policy = Arc::new((*SsrfState::new(config.ssrf.clone()).unwrap().policy()).clone());
    netwatch::monitoring_jobs::register_monitoring_jobs(
        &mut scheduler,
        storage.clone(),
        Arc::new(netwatch::events::EventBus::new()),
        tx.clone(),
        &config,
        policy,
    )
    .await
    .unwrap();
    let scheduler_handle = tokio::spawn(async move { scheduler.run().await });

    let mut success = None;
    for _ in 0..100 {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        success = sqlx::query_scalar::<_, bool>(
            "SELECT success FROM check_results WHERE entity_id = 'web-private'",
        )
        .fetch_optional(&storage.pool)
        .await
        .unwrap();
        if success.is_some() {
            break;
        }
    }
    scheduler_handle.abort();
    tx.send(CheckResultMessage::Shutdown).await.unwrap();
    writer_handle.await.unwrap();
    assert_eq!(success, Some(true), "the HTTP check ran and succeeded");

    // The measured phases are stored with the result (an IP literal: no DNS phase)
    let (dns, connect, tls, ttfb): (Option<f64>, Option<f64>, Option<f64>, Option<f64>) =
        sqlx::query_as(
            "SELECT dns_ms, connect_ms, tls_ms, ttfb_ms FROM check_results \
             WHERE entity_id = 'web-private'",
        )
        .fetch_one(&storage.pool)
        .await
        .unwrap();
    assert_eq!((dns, tls), (None, None));
    assert!(connect.is_some() && ttfb.is_some(), "{connect:?} {ttfb:?}");
    let page = netwatch::storage::get_check_results(
        &storage.pool,
        netwatch::storage::CheckResultsFilter {
            entity_id: Some("web-private".to_string()),
            limit: 10,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let json = serde_json::to_value(&page.items[0]).unwrap();
    assert!(json["phases"]["connect_ms"].is_number(), "{json}");
    assert!(json["phases"]["dns_ms"].is_null(), "{json}");

    let text = prometheus::TextEncoder::new()
        .encode_to_string(&prometheus::gather())
        .unwrap();
    let series: Vec<&str> = text
        .lines()
        .filter(|l| l.starts_with("netwatch_synthetic_check"))
        .collect();
    assert!(
        series.iter().any(|l| l.contains("total_duration_seconds")),
        "the check recorded its duration: {series:?}"
    );
    for phase in ["connect", "ttfb"] {
        assert!(
            series.iter().any(|l| l.starts_with(&format!(
                "netwatch_synthetic_check_phase_duration_seconds_count{{phase=\"{phase}\",protocol=\"http\"}}"
            ))),
            "phase {phase} observed: {series:?}"
        );
    }
    assert!(
        !series.iter().any(|l| l.contains("phase=\"tls\"")),
        "no TLS phase for plain HTTP: {series:?}"
    );
    for line in series {
        assert!(!line.contains("target="), "{line}");
        assert!(
            !line.contains("127.0.0.1") && !line.contains("s3cret"),
            "{line}"
        );
    }
}
