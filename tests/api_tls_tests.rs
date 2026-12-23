//! API server over TLS (`tls.enabled`): HTTPS with ALPN h2/http1.1, refusal of plain
//! HTTP, mTLS, minimum version, certificate replacement for new connections, and the
//! rate limiter keyed on the TCP peer of the real server loop. Uses the test PKI in
//! `tests/fixtures/tls`.

use netwatch::api::{router, AppState};
use netwatch::auth::{AuthConfig, AuthState};
use netwatch::config::Config;
use netwatch::rate_limit::{RateLimitConfig, RateLimiter};
use netwatch::server::{serve, TlsReloader};
use netwatch::ssrf::{SsrfConfig, SsrfState};
use netwatch::storage::Storage;
use netwatch::tls::TlsConfig;
use std::sync::Arc;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

fn fixture(name: &str) -> String {
    format!("{}/tests/fixtures/tls/{}", env!("CARGO_MANIFEST_DIR"), name)
}

fn tls_config(require_client_auth: bool, min_version: &str) -> TlsConfig {
    TlsConfig {
        enabled: true,
        cert_file: Some(fixture("server.pem")),
        key_file: Some(fixture("server.key")),
        min_version: min_version.to_string(),
        require_client_auth,
        ca_file: require_client_auth.then(|| fixture("ca.pem")),
    }
}

struct Server {
    port: u16,
    reloader: Option<TlsReloader>,
    shutdown: CancellationToken,
    _dir: TempDir,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

async fn start(tls: Option<TlsConfig>, rate_limit: RateLimitConfig) -> Server {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("tls.sqlite");
    let storage = Arc::new(Storage::connect(db.to_str().unwrap()).await.unwrap());
    let state = AppState::new(
        storage,
        Arc::new(SsrfState::new(SsrfConfig::default()).unwrap()),
        Arc::new(AuthState::new(AuthConfig {
            enabled: false,
            ..AuthConfig::default()
        })),
        Arc::new(RateLimiter::new(rate_limit)),
        Arc::new(Config::default()),
    );
    let reloader = tls.map(|t| TlsReloader::new(t.load_server_config().unwrap().unwrap()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let shutdown = CancellationToken::new();
    tokio::spawn(serve(
        listener,
        router(state),
        reloader.clone(),
        shutdown.clone(),
    ));
    Server {
        port,
        reloader,
        shutdown,
        _dir: dir,
    }
}

fn ca() -> reqwest::Certificate {
    reqwest::Certificate::from_pem(&std::fs::read(fixture("ca.pem")).unwrap()).unwrap()
}

fn client_identity() -> reqwest::Identity {
    let mut pem = std::fs::read(fixture("client.pem")).unwrap();
    pem.extend(std::fs::read(fixture("client.key")).unwrap());
    reqwest::Identity::from_pem(&pem).unwrap()
}

fn https_client() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .tls_certs_only([ca()])
        .timeout(std::time::Duration::from_secs(5))
}

fn no_limit() -> RateLimitConfig {
    RateLimitConfig {
        enabled: false,
        ..RateLimitConfig::default()
    }
}

#[tokio::test]
async fn serves_https_with_http2_and_http1() {
    let server = start(Some(tls_config(false, "1.2")), no_limit()).await;
    let url = format!("https://localhost:{}/health", server.port);

    let resp = https_client()
        .build()
        .unwrap()
        .get(&url)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.version(), reqwest::Version::HTTP_2, "ALPN h2");
    assert_eq!(resp.text().await.unwrap(), r#"{"status":"ok"}"#);

    let resp = https_client()
        .http1_only()
        .build()
        .unwrap()
        .get(&url)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.version(), reqwest::Version::HTTP_11);

    // The certificate also covers the IP address
    let resp = https_client()
        .build()
        .unwrap()
        .get(format!("https://127.0.0.1:{}/health", server.port))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
}

#[tokio::test]
async fn plain_http_and_untrusted_clients_get_nothing() {
    let server = start(Some(tls_config(false, "1.2")), no_limit()).await;
    let plain = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap()
        .get(format!("http://127.0.0.1:{}/health", server.port))
        .send()
        .await;
    assert!(plain.is_err(), "plain HTTP must not be answered: {plain:?}");

    // A client that does not trust the test CA refuses the certificate
    let untrusted = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap()
        .get(format!("https://localhost:{}/health", server.port))
        .send()
        .await;
    assert!(untrusted.is_err());
}

#[tokio::test]
async fn mtls_requires_a_client_certificate_signed_by_the_ca() {
    let server = start(Some(tls_config(true, "1.2")), no_limit()).await;
    let url = format!("https://localhost:{}/health", server.port);

    let without = https_client().build().unwrap().get(&url).send().await;
    assert!(without.is_err(), "no client certificate: {without:?}");

    let with = https_client()
        .identity(client_identity())
        .build()
        .unwrap()
        .get(&url)
        .send()
        .await
        .unwrap();
    assert_eq!(with.status(), 200);
}

#[tokio::test]
async fn min_version_1_3_refuses_tls_1_2_clients() {
    let server = start(Some(tls_config(false, "1.3")), no_limit()).await;
    let url = format!("https://localhost:{}/health", server.port);
    let tls12 = https_client()
        .tls_version_max(reqwest::tls::Version::TLS_1_2)
        .build()
        .unwrap()
        .get(&url)
        .send()
        .await;
    assert!(tls12.is_err(), "TLS 1.2 client accepted: {tls12:?}");
    let ok = https_client()
        .build()
        .unwrap()
        .get(&url)
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);

    let server12 = start(Some(tls_config(false, "1.2")), no_limit()).await;
    let ok = https_client()
        .tls_version_max(reqwest::tls::Version::TLS_1_2)
        .build()
        .unwrap()
        .get(format!("https://localhost:{}/health", server12.port))
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);
}

#[tokio::test]
async fn a_replaced_configuration_applies_to_new_connections() {
    let server = start(Some(tls_config(false, "1.2")), no_limit()).await;
    let url = format!("https://localhost:{}/health", server.port);
    let client = || https_client().pool_max_idle_per_host(0).build().unwrap();
    assert_eq!(client().get(&url).send().await.unwrap().status(), 200);

    // Switch to mTLS: a new connection without a certificate is refused
    server.reloader.as_ref().unwrap().replace(
        tls_config(true, "1.2")
            .load_server_config()
            .unwrap()
            .unwrap(),
    );
    assert!(client().get(&url).send().await.is_err());
    let with = https_client()
        .identity(client_identity())
        .build()
        .unwrap()
        .get(&url)
        .send()
        .await
        .unwrap();
    assert_eq!(with.status(), 200);
}

#[tokio::test]
async fn the_rate_limit_is_per_peer_and_ignores_forged_forwarded_for() {
    let server = start(
        None,
        RateLimitConfig {
            enabled: true,
            max_requests: 2,
            window_seconds: 60,
            key_type: "ip".to_string(),
            excluded_paths: vec![],
            trusted_proxies: vec![],
        },
    )
    .await;
    let url = format!("http://127.0.0.1:{}/health", server.port);
    let client = reqwest::Client::new();
    for _ in 0..2 {
        assert_eq!(client.get(&url).send().await.unwrap().status(), 200);
    }
    // Before, a made-up X-Forwarded-For was a fresh bucket on every request
    for n in 0..3 {
        let resp = client
            .get(&url)
            .header("X-Forwarded-For", format!("198.51.100.{n}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 429);
    }
}
