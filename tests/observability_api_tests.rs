//! `GET /api/v1/observability`: Grafana/Prometheus links and health probes,
//! against local mock services (no network access).

use axum::{http::HeaderValue, response::IntoResponse, routing::get, Router};
use netwatch::api::{router, AppState};
use netwatch::auth::{AuthConfig, AuthState, AuthUser, Role};
use netwatch::config::Config;
use netwatch::observability::{ObservabilityConfig, Service, ServiceLinkConfig};
use netwatch::rate_limit::{RateLimitConfig, RateLimiter};
use netwatch::ssrf::{SsrfConfig, SsrfState};
use netwatch::storage::Storage;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpSocket};

const VIEWER: &str = "tok-viewer";

async fn serve(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service())
            .await
            .unwrap();
    });
    base
}

/// Grafana 11 as shipped: healthy but `X-Frame-Options: deny`.
async fn mock_grafana(allow_embedding: bool) -> String {
    let app = Router::new().route(
        "/api/health",
        get(move || async move {
            let mut resp = r#"{"database":"ok","version":"11.1.0"}"#.into_response();
            if !allow_embedding {
                resp.headers_mut()
                    .insert("x-frame-options", HeaderValue::from_static("deny"));
            }
            resp
        }),
    );
    serve(app).await
}

/// Prometheus: `/-/healthy` with the given status, no frame headers.
async fn mock_prometheus(status: u16) -> String {
    let app = Router::new().route(
        "/-/healthy",
        get(move || async move {
            (
                axum::http::StatusCode::from_u16(status).unwrap(),
                "Prometheus Server is Healthy.",
            )
        }),
    );
    serve(app).await
}

/// An address nothing listens on. The socket is bound but not listening, and it is kept so that
/// no other test can take the port.
fn closed_port() -> (TcpSocket, String) {
    let reserved = TcpSocket::new_v4().unwrap();
    reserved.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let url = format!("http://{}", reserved.local_addr().unwrap());
    (reserved, url)
}

struct TestServer {
    base_url: String,
    _dir: TempDir,
}

async fn spawn(observability: ObservabilityConfig) -> TestServer {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("test.sqlite");
    let storage = Arc::new(Storage::connect(db.to_str().unwrap()).await.unwrap());
    let mut tokens = HashMap::new();
    tokens.insert(
        VIEWER.to_string(),
        AuthUser::new("viewer".to_string(), Role::Viewer),
    );
    let auth_state = Arc::new(AuthState::new(AuthConfig {
        enabled: true,
        tokens,
        public_paths: vec!["/health".to_string()],
        token_header: "Authorization".to_string(),
    }));
    let config = Config {
        observability,
        ..Config::default()
    };
    let app_state = AppState::new(
        storage,
        Arc::new(SsrfState::new(SsrfConfig::default()).unwrap()),
        auth_state,
        Arc::new(RateLimiter::new(RateLimitConfig::default())),
        Arc::new(config),
    );
    let base_url = serve(router(app_state)).await;
    TestServer {
        base_url,
        _dir: dir,
    }
}

async fn get_view(server: &TestServer) -> Value {
    let resp = reqwest::Client::new()
        .get(format!("{}/api/v1/observability", server.base_url))
        .bearer_auth(VIEWER)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    resp.json().await.unwrap()
}

fn service<'a>(view: &'a Value, id: &str) -> &'a Value {
    view["services"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == id)
        .unwrap_or_else(|| panic!("service {id} missing in {view}"))
}

#[tokio::test]
async fn reports_up_and_detects_grafana_frame_block() {
    let grafana = mock_grafana(false).await;
    let prometheus = mock_prometheus(200).await;
    let server = spawn(ObservabilityConfig {
        grafana: ServiceLinkConfig {
            url: "http://localhost:3000".into(),
            internal_url: grafana,
        },
        prometheus: ServiceLinkConfig {
            url: String::new(),
            internal_url: prometheus,
        },
    })
    .await;
    let view = get_view(&server).await;

    let g = service(&view, "grafana");
    assert_eq!(g["url"], "http://localhost:3000");
    assert_eq!(g["default_port"], 3000);
    assert_eq!(g["health"]["status"], "up");
    assert_eq!(g["health"]["embeddable"], false);
    assert!(g["health"]["detail"]
        .as_str()
        .unwrap()
        .contains("GF_SECURITY_ALLOW_EMBEDDING"));
    // The internal probe address is never exposed to the browser.
    assert!(!view.to_string().contains("127.0.0.1"));

    let p = service(&view, "prometheus");
    assert_eq!(p["url"], Value::Null, "empty url -> UI uses its own host");
    assert_eq!(p["default_port"], 9090);
    assert_eq!(p["health"]["status"], "up");
    assert_eq!(p["health"]["embeddable"], true);
    let paths: Vec<&str> = p["pages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["path"].as_str().unwrap())
        .collect();
    assert_eq!(paths, ["/graph", "/alerts", "/targets", "/rules"]);
}

#[tokio::test]
async fn reports_embeddable_grafana_and_unhealthy_prometheus() {
    let grafana = mock_grafana(true).await;
    let prometheus = mock_prometheus(503).await;
    let server = spawn(ObservabilityConfig {
        grafana: ServiceLinkConfig {
            url: grafana,
            internal_url: String::new(), // probe falls back to url
        },
        prometheus: ServiceLinkConfig {
            url: String::new(),
            internal_url: prometheus,
        },
    })
    .await;
    let view = get_view(&server).await;
    let g = service(&view, "grafana");
    assert_eq!(g["health"]["status"], "up");
    assert_eq!(g["health"]["embeddable"], true);
    let p = service(&view, "prometheus");
    assert_eq!(p["health"]["status"], "error");
    assert!(p["health"]["detail"].as_str().unwrap().contains("503"));
}

#[tokio::test]
async fn reports_down_when_unreachable() {
    let (_grafana, grafana_url) = closed_port();
    let (_prometheus, prometheus_url) = closed_port();
    let server = spawn(ObservabilityConfig {
        grafana: ServiceLinkConfig {
            url: String::new(),
            internal_url: grafana_url,
        },
        prometheus: ServiceLinkConfig {
            url: String::new(),
            internal_url: prometheus_url,
        },
    })
    .await;
    let view = get_view(&server).await;
    for id in ["grafana", "prometheus"] {
        let s = service(&view, id);
        assert_eq!(s["health"]["status"], "down", "{id}");
        assert_eq!(s["health"]["embeddable"], Value::Null, "{id}");
        assert!(s["health"]["detail"]
            .as_str()
            .unwrap()
            .contains("docker compose --profile observability up -d"));
    }
}

#[tokio::test]
async fn requires_a_token() {
    let server = spawn(ObservabilityConfig::default()).await;
    let resp = reqwest::Client::new()
        .get(format!("{}/api/v1/observability", server.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
}

/// The Grafana shortcuts must point at dashboards that are really provisioned
/// from `grafana/dashboards/` (matching `uid`).
#[test]
fn grafana_shortcuts_match_provisioned_dashboards() {
    let root = env!("CARGO_MANIFEST_DIR");
    let mut uids = Vec::new();
    for entry in std::fs::read_dir(format!("{root}/grafana/dashboards")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "json") {
            let json: Value =
                serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            uids.push(json["uid"].as_str().unwrap().to_string());
        }
    }
    let dashboards: Vec<String> = Service::Grafana
        .pages()
        .iter()
        .filter_map(|p| p.path.strip_prefix("/d/"))
        .map(|rest| rest.split(['?', '/']).next().unwrap().to_string())
        .collect();
    assert!(!dashboards.is_empty());
    for uid in dashboards {
        assert!(
            uids.contains(&uid),
            "dashboard {uid} not provisioned: {uids:?}"
        );
    }
}

/// compose.yaml must let Grafana be framed and tell Netwatch the internal
/// addresses of both services.
#[test]
fn compose_enables_grafana_embedding_and_internal_urls() {
    let compose =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/compose.yaml")).unwrap();
    for needle in [
        "GF_SECURITY_ALLOW_EMBEDDING=true",
        "NETWATCH_GRAFANA_INTERNAL_URL=http://grafana:3000",
        "NETWATCH_PROMETHEUS_INTERNAL_URL=http://prometheus:9090",
    ] {
        assert!(compose.contains(needle), "compose.yaml lacks {needle}");
    }
}
