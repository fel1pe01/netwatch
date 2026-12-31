//! HTTP/HTTPS synthetic check probe (`netwatch::monitoring::run_http_check`): measured
//! phases, SSRF validation of resolved addresses and of every redirect, status/body
//! expectations, timeouts with the phase, and the internal CA of a check.

use axum::{
    extract::Request,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect},
    routing::get,
    Router,
};
use netwatch::monitoring::{run_http_check, HttpCheck};
use netwatch::server::{serve, TlsReloader};
use netwatch::ssrf::{SsrfConfig, SsrfPolicy};
use netwatch::tls::TlsConfig;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

fn fixture(name: &str) -> String {
    format!("{}/tests/fixtures/tls/{}", env!("CARGO_MANIFEST_DIR"), name)
}

fn loopback_policy() -> SsrfPolicy {
    SsrfPolicy::new(SsrfConfig {
        allow_loopback: true,
        ..Default::default()
    })
    .unwrap()
}

fn check(url: String) -> HttpCheck {
    HttpCheck {
        url,
        timeout_ms: 3000,
        ..Default::default()
    }
}

/// Serves `app` on 127.0.0.1 (plain or TLS with the fixture certificate) and counts
/// the requests it receives.
struct Site {
    port: u16,
    requests: Arc<AtomicUsize>,
    _shutdown: tokio_util::sync::DropGuard,
}

async fn site(app: Router, tls: bool) -> Site {
    let requests = Arc::new(AtomicUsize::new(0));
    let counter = requests.clone();
    let app = app.layer(axum::middleware::from_fn(
        move |req: Request, next: axum::middleware::Next| {
            let counter = counter.clone();
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                next.run(req).await
            }
        },
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let tls = tls.then(|| {
        let config = TlsConfig {
            enabled: true,
            cert_file: Some(fixture("server.pem")),
            key_file: Some(fixture("server.key")),
            ..TlsConfig::default()
        };
        TlsReloader::new(config.load_server_config().unwrap().unwrap())
    });
    let token = CancellationToken::new();
    tokio::spawn(serve(listener, app, tls, token.clone()));
    Site {
        port,
        requests,
        _shutdown: token.drop_guard(),
    }
}

fn hello() -> Router {
    Router::new()
        .route("/", get(|| async { "hello netwatch" }))
        .route(
            "/slow",
            get(|| async {
                tokio::time::sleep(Duration::from_millis(150)).await;
                "slow"
            }),
        )
}

#[tokio::test]
async fn measures_dns_connect_and_time_to_first_byte() {
    let site = site(hello(), false).await;
    let (res, timings) = run_http_check(
        &loopback_policy(),
        &check(format!("http://localhost:{}/slow", site.port)),
    )
    .await;
    assert!(res.success, "{:?}", res.error);
    assert_eq!(res.protocol, "http");
    assert_eq!(res.evidence, "http_probe");
    let p = timings.phases;
    assert!(p.dns_ms.is_some(), "localhost was resolved: {p:?}");
    assert!(p.connect_ms.is_some());
    assert_eq!(p.tls_ms, None, "plain HTTP has no TLS phase");
    let ttfb = p.ttfb_ms.unwrap();
    assert!(ttfb >= 150.0, "the handler sleeps 150 ms: ttfb {ttfb}");
    let sum = p.dns_ms.unwrap() + p.connect_ms.unwrap() + ttfb;
    assert!(
        timings.total_ms as f64 + 1.0 >= sum,
        "total {} >= phases {sum}",
        timings.total_ms
    );
    assert_eq!(res.latency_ms, Some(timings.total_ms));
    assert_eq!(timings.status, Some(200));
}

#[tokio::test]
async fn an_ip_literal_has_no_dns_phase() {
    let site = site(hello(), false).await;
    let (res, timings) = run_http_check(
        &loopback_policy(),
        &check(format!("http://127.0.0.1:{}/", site.port)),
    )
    .await;
    assert!(res.success, "{:?}", res.error);
    assert_eq!(timings.phases.dns_ms, None);
    assert!(timings.phases.connect_ms.is_some() && timings.phases.ttfb_ms.is_some());
}

#[tokio::test]
async fn https_measures_the_handshake_and_trusts_the_ca_file_of_the_check() {
    let site = site(hello(), true).await;
    let url = format!("https://localhost:{}/", site.port);

    // The test CA is not in the system store
    let (res, timings) = run_http_check(&loopback_policy(), &check(url.clone())).await;
    assert!(!res.success);
    let error = res.error.unwrap();
    assert!(error.starts_with("tls:"), "{error}");
    assert!(
        timings.phases.tls_ms.is_some(),
        "the handshake was attempted"
    );
    assert_eq!(
        timings.phases.ttfb_ms, None,
        "no request after a failed handshake"
    );

    let (res, timings) = run_http_check(
        &loopback_policy(),
        &HttpCheck {
            ca_file: Some(fixture("ca.pem")),
            expected_status: Some(200),
            expected_body: Some("hello".to_string()),
            ..check(url)
        },
    )
    .await;
    assert!(res.success, "{:?}", res.error);
    assert_eq!(res.protocol, "https");
    let p = timings.phases;
    assert!(p.dns_ms.is_some() && p.connect_ms.is_some() && p.ttfb_ms.is_some());
    assert!(p.tls_ms.unwrap() > 0.0);

    // The certificate also names 127.0.0.1
    let (res, _) = run_http_check(
        &loopback_policy(),
        &HttpCheck {
            ca_file: Some(fixture("ca.pem")),
            ..check(format!("https://127.0.0.1:{}/", site.port))
        },
    )
    .await;
    assert!(res.success, "{:?}", res.error);
}

/// Before 2026-12-23 the resolved address was never checked: `http://127.0.0.1/`
/// passed a policy that blocks loopback.
#[tokio::test]
async fn loopback_addresses_are_refused_by_the_default_policy() {
    let site = site(hello(), false).await;
    let policy = SsrfPolicy::new(SsrfConfig::default()).unwrap();
    for url in [
        format!("http://127.0.0.1:{}/", site.port),
        format!("http://localhost:{}/", site.port),
        format!("http://[::ffff:127.0.0.1]:{}/", site.port),
        format!("http://0.0.0.0:{}/", site.port),
    ] {
        let (res, timings) = run_http_check(&policy, &check(url.clone())).await;
        assert!(!res.success, "{url}");
        assert_eq!(res.evidence, "ssrf_validation", "{url}: {:?}", res.error);
        assert!(
            res.error
                .as_deref()
                .unwrap()
                .starts_with("SSRF validation failed"),
            "{url}"
        );
        assert_eq!(
            timings.phases.connect_ms, None,
            "{url}: no connection attempt"
        );
    }
    assert_eq!(site.requests.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn redirects_are_followed_and_each_hop_is_validated() {
    let target = site(hello(), false).await;
    let target_port = target.port;
    let app =
        Router::new()
            .route("/start", get(|| async { Redirect::temporary("/middle") }))
            .route("/middle", get(|| async { Redirect::permanent("/") }))
            .route("/", get(|| async { "landed" }))
            .route(
                "/away",
                get(move || async move {
                    Redirect::temporary(&format!("http://127.0.0.1:{target_port}/"))
                }),
            );
    let first = site(app, false).await;

    let (res, timings) = run_http_check(
        &loopback_policy(),
        &HttpCheck {
            expected_body: Some("landed".to_string()),
            ..check(format!("http://127.0.0.1:{}/start", first.port))
        },
    )
    .await;
    assert!(res.success, "{:?}", res.error);
    assert_eq!(timings.redirects, 2);
    assert_eq!(timings.status, Some(200));

    // A redirect to a port the policy does not allow is refused before connecting
    let policy = SsrfPolicy::new(SsrfConfig {
        allow_loopback: true,
        allowed_ports: vec![first.port],
        ..Default::default()
    })
    .unwrap();
    let (res, timings) = run_http_check(
        &policy,
        &check(format!("http://127.0.0.1:{}/away", first.port)),
    )
    .await;
    assert!(!res.success);
    assert_eq!(res.evidence, "ssrf_validation", "{:?}", res.error);
    assert!(res.error.unwrap().contains(&format!("port {target_port}")));
    assert_eq!(timings.redirects, 1);
    assert_eq!(target.requests.load(Ordering::SeqCst), 0);
}

/// It is stored with each result, and written in the incident and in the chat.
#[tokio::test]
async fn an_address_that_is_none_is_told_in_a_few_words() {
    let nowhere = format!("http://[{}", "x".repeat(5000));
    let app = Router::new().route("/", get(|| async move { Redirect::temporary(&nowhere) }));
    let site = site(app, false).await;
    let url = format!("http://127.0.0.1:{}/", site.port);
    let (res, _) = run_http_check(&loopback_policy(), &check(url)).await;
    let error = res.error.unwrap();
    let told = format!("redirect: invalid Location \"http://[{}…\"", "x".repeat(72));
    assert!(error.starts_with(&told), "{error}");
    assert!(error.len() < 200, "{error}");
}

#[tokio::test]
async fn a_redirect_loop_stops_at_max_redirects() {
    let app = Router::new().route("/loop", get(|| async { Redirect::temporary("/loop") }));
    let site = site(app, false).await;
    let policy = SsrfPolicy::new(SsrfConfig {
        allow_loopback: true,
        max_redirects: 3,
        ..Default::default()
    })
    .unwrap();
    let (res, timings) = run_http_check(
        &policy,
        &check(format!("http://127.0.0.1:{}/loop", site.port)),
    )
    .await;
    assert!(!res.success);
    assert_eq!(
        res.error.as_deref(),
        Some("redirect: more than 3 redirects (ssrf.max_redirects)")
    );
    assert_eq!(timings.redirects, 3);
    assert_eq!(site.requests.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn credentials_are_not_sent_to_another_origin() {
    let echo = Router::new().route(
        "/",
        get(|headers: HeaderMap| async move {
            format!(
                "authorization={} x-trace={}",
                headers.contains_key("authorization"),
                headers.contains_key("x-trace")
            )
        }),
    );
    let other = site(echo.clone(), false).await;
    let other_port = other.port;
    let app =
        echo.route("/same", get(|| async { Redirect::temporary("/") }))
            .route(
                "/cross",
                get(move || async move {
                    Redirect::temporary(&format!("http://127.0.0.1:{other_port}/"))
                }),
            );
    let first = site(app, false).await;
    let headers = vec![
        ("Authorization".to_string(), "Bearer s3cret".to_string()),
        ("X-Trace".to_string(), "1".to_string()),
    ];
    for (path, expected) in [
        ("/same", "authorization=true x-trace=true"),
        ("/cross", "authorization=false x-trace=true"),
    ] {
        let (res, _) = run_http_check(
            &loopback_policy(),
            &HttpCheck {
                headers: headers.clone(),
                expected_body: Some(expected.to_string()),
                ..check(format!("http://127.0.0.1:{}{path}", first.port))
            },
        )
        .await;
        assert!(res.success, "{path}: {:?}", res.error);
    }
}

#[tokio::test]
async fn status_and_body_expectations() {
    let app = Router::new()
        .route(
            "/down",
            get(|| async { (StatusCode::SERVICE_UNAVAILABLE, "maintenance") }),
        )
        .route(
            "/big",
            get(|| async { format!("marker{}", "x".repeat(3 * 1024 * 1024)) }),
        );
    let site = site(app, false).await;
    let base = format!("http://127.0.0.1:{}", site.port);

    let (res, timings) = run_http_check(
        &loopback_policy(),
        &HttpCheck {
            expected_status: Some(200),
            ..check(format!("{base}/down"))
        },
    )
    .await;
    assert!(!res.success);
    assert_eq!(
        res.error.as_deref(),
        Some("unexpected status: got 503, expected 200")
    );
    assert_eq!(res.latency_ms, None);
    assert_eq!(timings.status, Some(503));

    // Without expected_status any HTTP answer counts as up
    let (res, _) = run_http_check(&loopback_policy(), &check(format!("{base}/down"))).await;
    assert!(res.success);

    let (res, _) = run_http_check(
        &loopback_policy(),
        &HttpCheck {
            expected_body: Some("not there".to_string()),
            ..check(format!("{base}/down"))
        },
    )
    .await;
    assert_eq!(
        res.error.as_deref(),
        Some("expected body content not found")
    );

    // A large body is read up to 1 MiB only
    let (res, _) = run_http_check(
        &loopback_policy(),
        &HttpCheck {
            expected_body: Some("marker".to_string()),
            ..check(format!("{base}/big"))
        },
    )
    .await;
    assert!(res.success, "{:?}", res.error);
}

#[tokio::test]
async fn a_timeout_names_the_phase() {
    // Accepts connections and never answers
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });
    let (res, timings) = run_http_check(
        &loopback_policy(),
        &HttpCheck {
            timeout_ms: 1000,
            ..check(format!("http://127.0.0.1:{port}/"))
        },
    )
    .await;
    assert!(!res.success);
    assert_eq!(
        res.error.as_deref(),
        Some("timeout after 1000 ms (waiting for the response)")
    );
    // Almost all of it: connecting took the rest
    assert!(timings.phases.ttfb_ms.unwrap() >= 500.0);
    assert!(timings.total_ms < 10_000, "{}", timings.total_ms);

    // Nothing listens: the connect phase fails
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let (res, _) = run_http_check(
        &loopback_policy(),
        &check(format!("http://127.0.0.1:{closed}/")),
    )
    .await;
    assert!(res.error.unwrap().starts_with("connect: 127.0.0.1:"));
}

#[tokio::test]
async fn invalid_urls_and_headers_fail_the_check() {
    for (url, headers, prefix) in [
        ("not a url", vec![], "url:"),
        (
            "ftp://127.0.0.1/",
            vec![],
            "SSRF validation failed: scheme ftp",
        ),
        (
            "http://127.0.0.1:9/",
            vec![("Bad Header".to_string(), "x".to_string())],
            "headers:",
        ),
    ] {
        let (res, _) = run_http_check(
            &loopback_policy(),
            &HttpCheck {
                headers,
                ..check(url.to_string())
            },
        )
        .await;
        assert!(!res.success);
        let error = res.error.unwrap();
        assert!(error.starts_with(prefix), "{url}: {error}");
    }
}

#[tokio::test]
async fn sends_host_with_the_port_and_a_netwatch_user_agent() {
    // The Host header carries the port, and the default User-Agent identifies netwatch
    let app = Router::new().route(
        "/",
        get(|headers: HeaderMap| async move {
            format!(
                "{} {}",
                headers["host"].to_str().unwrap(),
                headers["user-agent"].to_str().unwrap()
            )
            .into_response()
        }),
    );
    let site = site(app, false).await;
    let (res, _) = run_http_check(
        &loopback_policy(),
        &HttpCheck {
            expected_body: Some(format!("127.0.0.1:{} netwatch/", site.port)),
            ..check(format!("http://127.0.0.1:{}/", site.port))
        },
    )
    .await;
    assert!(res.success, "{:?}", res.error);
}
