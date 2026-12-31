use netwatch::api::{router, AppState};
use netwatch::auth::{AuthState, AuthUser, Role};
use netwatch::config::Config;
use netwatch::rate_limit::RateLimiter;
use netwatch::ssrf::SsrfState;
use netwatch::storage::Storage;
use reqwest::Client;
use serde_json::{json, Value};
use std::sync::Arc;
use tempfile::tempdir;
use tokio::net::TcpListener;

/// Spawn a test server with DEFAULT config (auth enabled, SSRF strict, no allow_loopback/allow_private_ips)
async fn spawn_default_config_server() -> (String, tokio::task::JoinHandle<()>, String) {
    spawn_server(|_| {}).await
}

/// The same with something changed, as somebody would in the YAML. Its token is of an operator.
async fn spawn_server(
    change: impl FnOnce(&mut Config),
) -> (String, tokio::task::JoinHandle<()>, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{}", addr);

    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.sqlite");
    let storage = Storage::connect(db_path.to_str().unwrap()).await.unwrap();
    let storage = Arc::new(storage);

    let mut config = Config::default();
    let test_token = "test-token-12345";
    config.auth.tokens.insert(
        test_token.to_string(),
        AuthUser::new("testuser".to_string(), Role::Operator),
    );
    change(&mut config);

    let auth_state = Arc::new(AuthState::new(config.auth.clone()));
    let ssrf_state = Arc::new(SsrfState::new(config.ssrf.clone()).unwrap());
    let rate_limiter = Arc::new(RateLimiter::new(config.rate_limit.clone()));
    let app_state = AppState::new(
        storage,
        ssrf_state,
        auth_state,
        rate_limiter,
        Arc::new(config),
    );

    let app = router(app_state);

    let handle = tokio::spawn(async move {
        let _dir = dir; // the database is there as long as the server
        axum::serve(listener, app.into_make_service())
            .await
            .unwrap();
    });

    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    (base_url, handle, test_token.to_string())
}

/// What the server answers to a path, with the token if there is one.
async fn status(base_url: &str, path: &str, token: Option<&str>) -> u16 {
    let mut request = Client::new().get(format!("{base_url}{path}"));
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    request.send().await.unwrap().status().as_u16()
}

/// Out of the public paths and of those without a limit, `/metrics` is one more.
#[tokio::test]
async fn the_metrics_are_protected_unless_they_are_public() {
    let (url, _server, token) = spawn_server(|config| {
        config.auth.public_paths = vec!["/health".to_string()];
        config.rate_limit.excluded_paths = vec!["/health".to_string()];
        config.rate_limit.max_requests = 2;
    })
    .await;
    // Whoever insists without a good token has a limit too, which is not that of the rest
    assert_eq!(status(&url, "/metrics", None).await, 401);
    for expected in [401, 429] {
        assert_eq!(status(&url, "/metrics", Some("another")).await, expected);
    }
    for expected in [200, 200, 429] {
        assert_eq!(status(&url, "/metrics", Some(&token)).await, expected);
    }
    assert_eq!(status(&url, "/health", None).await, 200);
}

/// The token of an agent opens what agents use and nothing else.
#[tokio::test]
async fn an_agent_that_insists_where_it_may_not_has_a_limit() {
    let (url, _server, token) = spawn_server(|config| {
        let agent = AuthUser::new("agent-1".to_string(), Role::Agent);
        config.auth.tokens.insert("of-an-agent".to_string(), agent);
        config.rate_limit.max_requests = 2;
    })
    .await;
    for expected in [403, 403, 429] {
        let answer = status(&url, "/api/v1/devices", Some("of-an-agent")).await;
        assert_eq!(answer, expected);
    }
    // The others at its address keep theirs
    assert_eq!(status(&url, "/api/v1/devices", Some(&token)).await, 200);
}

/// `api.enabled` and `metrics.enabled`
#[tokio::test]
async fn what_is_turned_off_is_not_served() {
    let ask = |url: String, token: String| async move {
        let mut answers = Vec::new();
        for path in ["/health", "/metrics", "/api/v1/devices", "/", "/ui/app.js"] {
            answers.push(status(&url, path, Some(&token)).await);
        }
        answers
    };
    let (url, _server, token) = spawn_default_config_server().await;
    assert_eq!(ask(url, token).await, [200, 200, 200, 200, 200]);
    let (url, _server, token) = spawn_server(|config| config.api.enabled = false).await;
    assert_eq!(ask(url, token).await, [200, 200, 404, 404, 404]);
    let (url, _server, token) = spawn_server(|config| config.metrics.enabled = false).await;
    assert_eq!(ask(url, token).await, [200, 404, 200, 200, 200]);
}

#[tokio::test]
async fn default_config_health_endpoint_public() {
    let (base_url, _handle, _token) = spawn_default_config_server().await;
    let client = Client::new();

    // /health should be public (no auth required)
    let resp = client
        .get(format!("{}/health", base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["status"], "ok");
}

#[tokio::test]
async fn default_config_metrics_endpoint_public() {
    let (base_url, _handle, _token) = spawn_default_config_server().await;
    let client = Client::new();

    // /metrics should be public (no auth required)
    let resp = client
        .get(format!("{}/metrics", base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body = resp.text().await.unwrap();
    assert!(body.contains("netwatch_info"));
}

#[tokio::test]
async fn default_config_protected_endpoint_requires_auth() {
    let (base_url, _handle, _token) = spawn_default_config_server().await;
    let client = Client::new();

    // /api/v1/interfaces should require auth
    let resp = client
        .get(format!("{}/api/v1/interfaces", base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn default_config_protected_endpoint_with_valid_token() {
    let (base_url, _handle, token) = spawn_default_config_server().await;
    let client = Client::new();

    // With valid token, should succeed
    let resp = client
        .get(format!("{}/api/v1/interfaces", base_url))
        .header("Authorization", format!("Bearer {}", token))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert!(body["items"].is_array()); // new format: { items, total, limit, offset }
    assert!(body["total"].is_number());
    assert!(body["limit"].is_number());
    assert!(body["offset"].is_number());
}

#[tokio::test]
async fn default_config_protected_endpoint_with_invalid_token() {
    let (base_url, _handle, _token) = spawn_default_config_server().await;
    let client = Client::new();

    // With invalid token, should fail
    let resp = client
        .get(format!("{}/api/v1/interfaces", base_url))
        .header("Authorization", "Bearer invalid-token")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn default_config_ssrf_blocks_loopback() {
    let (base_url, _handle, token) = spawn_default_config_server().await;
    let client = Client::new();

    // POST to /monitor/ping with loopback target should be blocked by SSRF
    let resp = client
        .post(format!("{}/api/v1/monitor/ping", base_url))
        .header("Authorization", format!("Bearer {}", token))
        .header("Content-Type", "application/json")
        .json(&json!({"target": "127.0.0.1", "timeout_ms": 2000}))
        .send()
        .await
        .unwrap();

    // Should return 200 but with SSRF validation error in response
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["success"], false);
    assert!(body["error"]
        .as_str()
        .unwrap_or("")
        .contains("SSRF validation failed"));
    assert!(body["evidence"] == "ssrf_validation");
}

#[tokio::test]
async fn default_config_ssrf_blocks_private_ips() {
    let (base_url, _handle, token) = spawn_default_config_server().await;
    let client = Client::new();

    // POST to /monitor/ping with private IP target should be blocked by SSRF
    let resp = client
        .post(format!("{}/api/v1/monitor/ping", base_url))
        .header("Authorization", format!("Bearer {}", token))
        .header("Content-Type", "application/json")
        .json(&json!({"target": "192.168.1.1", "timeout_ms": 2000}))
        .send()
        .await
        .unwrap();

    // Should return 200 but with SSRF validation error in response
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["success"], false);
    assert!(body["error"]
        .as_str()
        .unwrap_or("")
        .contains("SSRF validation failed"));
    assert!(body["evidence"] == "ssrf_validation");
}

#[tokio::test]
async fn default_config_ssrf_allows_public_ips() {
    let (base_url, _handle, token) = spawn_default_config_server().await;
    let client = Client::new();

    // POST to /monitor/ping with public IP target should be allowed (but will fail connection)
    // Note: This will fail due to connection, not SSRF
    let resp = client
        .post(format!("{}/api/v1/monitor/ping", base_url))
        .header("Authorization", format!("Bearer {}", token))
        .header("Content-Type", "application/json")
        .json(&json!({"target": "8.8.8.8", "timeout_ms": 2000}))
        .send()
        .await
        .unwrap();

    // Should return 200 - connection may succeed or fail, but not SSRF blocked
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    // Not blocked by SSRF (evidence should be "icmp" not "ssrf_validation")
    // Success depends on network, but error should not be SSRF validation
    if !body["success"].as_bool().unwrap_or(false) {
        assert!(!body["error"]
            .as_str()
            .unwrap_or("")
            .contains("SSRF validation failed"));
    }
}

#[tokio::test]
async fn default_config_listen_address_is_loopback() {
    let config = Config::default();
    assert_eq!(config.agent.listen, "127.0.0.1:8080");
}
