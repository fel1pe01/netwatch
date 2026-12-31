//! Telegram sending from the API and Alertmanager webhook forwarding, against a
//! local mock of the Telegram Bot API (no network access).

use axum::{extract::State, routing::post, Json, Router};
use netwatch::api::{router, AppState};
use netwatch::auth::{AuthConfig, AuthState, AuthUser, Role};
use netwatch::config::{Config, TelegramNotifierConfig};
use netwatch::notifications::TelegramNotifier;
use netwatch::rate_limit::{RateLimitConfig, RateLimiter};
use netwatch::ssrf::{SsrfConfig, SsrfState};
use netwatch::storage::Storage;
use netwatch::telegram_config::TelegramConfig;
use reqwest::Client;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use tokio::net::TcpListener;

const OPERATOR: &str = "tok-operator";
const VIEWER: &str = "tok-viewer";
const BOT_TOKEN: &str = "123:secret-bot-token";
const CHAT_ID: &str = "-1001234567890";

/// What the mock Telegram answers to sendMessage.
#[derive(Clone, Copy)]
enum MockReply {
    Ok,
    BadRequest,
    ServerError,
    /// Something that is not of Telegram, with this status
    Unreadable(u16),
}

#[derive(Clone)]
struct MockTelegram {
    requests: Arc<Mutex<Vec<(String, Value)>>>,
    reply: MockReply,
}

async fn mock_send(
    State(mock): State<MockTelegram>,
    uri: axum::http::Uri,
    Json(body): Json<Value>,
) -> (axum::http::StatusCode, Json<Value>) {
    mock.requests
        .lock()
        .unwrap()
        .push((uri.path().to_string(), body));
    match mock.reply {
        MockReply::Ok => (
            axum::http::StatusCode::OK,
            Json(json!({"ok": true, "result": {}})),
        ),
        MockReply::BadRequest => (
            axum::http::StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "error_code": 400,
                "description": "Bad Request: can't parse entities"})),
        ),
        MockReply::ServerError => (
            axum::http::StatusCode::BAD_GATEWAY,
            Json(json!({"ok": false, "error_code": 502, "description": "Bad Gateway"})),
        ),
        MockReply::Unreadable(status) => (
            axum::http::StatusCode::from_u16(status).unwrap(),
            Json(json!("<html>")),
        ),
    }
}

async fn spawn_mock(reply: MockReply) -> (String, Arc<Mutex<Vec<(String, Value)>>>) {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let mock = MockTelegram {
        requests: requests.clone(),
        reply,
    };
    let app = Router::new()
        .route("/:bot/sendMessage", post(mock_send))
        .with_state(mock);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service())
            .await
            .unwrap();
    });
    (base, requests)
}

struct TestServer {
    base_url: String,
    requests: Arc<Mutex<Vec<(String, Value)>>>,
    _dir: TempDir,
}

/// `telegram`: None = not configured; Some((reply, forward_alertmanager)).
async fn spawn(telegram: Option<(MockReply, bool)>) -> TestServer {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("test.sqlite");
    let storage = Arc::new(Storage::connect(db.to_str().unwrap()).await.unwrap());
    let mut tokens = HashMap::new();
    tokens.insert(
        OPERATOR.to_string(),
        AuthUser::new("ops".to_string(), Role::Operator),
    );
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

    let (notifier, requests) = match telegram {
        Some((reply, forward)) => {
            let (mock_base, requests) = spawn_mock(reply).await;
            let central = TelegramConfig {
                bot_token: BOT_TOKEN.to_string(),
                chat_id: CHAT_ID.to_string(),
                enabled: true,
            };
            let cfg = TelegramNotifierConfig {
                enabled: true,
                max_retries: 0,
                forward_alertmanager: forward,
                ..Default::default()
            };
            (
                Some(Arc::new(TelegramNotifier::with_api_base(
                    central, cfg, &mock_base,
                ))),
                requests,
            )
        }
        None => (None, Arc::new(Mutex::new(Vec::new()))),
    };

    let app_state = AppState::new(
        storage,
        Arc::new(SsrfState::new(SsrfConfig::default()).unwrap()),
        auth_state,
        Arc::new(RateLimiter::new(RateLimitConfig::default())),
        Arc::new(Config::default()),
    )
    .with_telegram(notifier);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let app = router(app_state);
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service())
            .await
            .unwrap();
    });
    TestServer {
        base_url,
        requests,
        _dir: dir,
    }
}

/// A webhook body exactly as Alertmanager v0.2x sends it (camelCase keys).
fn alertmanager_payload(status: &str) -> Value {
    json!({
        "version": "4",
        "groupKey": "{}/{severity=\"critical\"}:{alertname=\"NetwatchDown\"}",
        "truncatedAlerts": 0,
        "status": status,
        "receiver": "critical-alerts",
        "groupLabels": {"alertname": "NetwatchDown"},
        "commonLabels": {"alertname": "NetwatchDown", "severity": "critical"},
        "commonAnnotations": {},
        "externalURL": "http://alertmanager:9093",
        "alerts": [{
            "status": status,
            "labels": {"alertname": "NetwatchDown", "severity": "critical", "instance": "netwatch:8080"},
            "annotations": {"summary": "Netwatch <down> & unreachable"},
            "startsAt": "2026-12-01T10:00:00Z",
            "endsAt": "0001-01-01T00:00:00Z",
            "generatorURL": "http://prometheus:9090/graph?g0.expr=up",
            "fingerprint": "f00d"
        }]
    })
}

async fn api_post(srv: &TestServer, path: &str, token: Option<&str>, body: Value) -> (u16, Value) {
    let mut req = Client::new()
        .post(format!("{}{}", srv.base_url, path))
        .json(&body);
    if let Some(t) = token {
        req = req.bearer_auth(t);
    }
    let resp = req.send().await.unwrap();
    let status = resp.status().as_u16();
    (status, resp.json().await.unwrap_or(Value::Null))
}

async fn api_get(srv: &TestServer, path: &str, token: &str) -> (u16, Value) {
    let resp = Client::new()
        .get(format!("{}{}", srv.base_url, path))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    let status = resp.status().as_u16();
    (status, resp.json().await.unwrap_or(Value::Null))
}

#[tokio::test]
async fn status_reports_unconfigured_without_secrets() {
    let srv = spawn(None).await;
    let (code, body) = api_get(&srv, "/api/v1/telegram/status", VIEWER).await;
    assert_eq!(code, 200);
    assert_eq!(body["configured"], false);

    let srv = spawn(Some((MockReply::Ok, false))).await;
    let (code, body) = api_get(&srv, "/api/v1/telegram/status", VIEWER).await;
    assert_eq!(code, 200);
    assert_eq!(body["configured"], true);
    assert_eq!(body["max_chars"], 4096);
    let text = body.to_string();
    assert!(!text.contains(BOT_TOKEN));
    assert!(!text.contains(CHAT_ID));
    assert!(body["chat"].as_str().unwrap().ends_with("7890"));
}

#[tokio::test]
async fn custom_message_requires_configuration() {
    let srv = spawn(None).await;
    let (code, body) = api_post(
        &srv,
        "/api/v1/telegram/messages",
        Some(OPERATOR),
        json!({"text": "hola"}),
    )
    .await;
    assert_eq!(code, 503);
    assert!(body["error"].as_str().unwrap().contains("not configured"));
}

#[tokio::test]
async fn custom_message_requires_operator() {
    let srv = spawn(Some((MockReply::Ok, false))).await;
    let body = json!({"text": "hola"});
    let (code, _) = api_post(&srv, "/api/v1/telegram/messages", None, body.clone()).await;
    assert_eq!(code, 401);
    let (code, _) = api_post(&srv, "/api/v1/telegram/messages", Some(VIEWER), body).await;
    assert_eq!(code, 403);
    assert!(srv.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn custom_message_validates_input() {
    let srv = spawn(Some((MockReply::Ok, false))).await;
    for body in [
        json!({"text": "   "}),
        json!({"text": "x".repeat(4097)}),
        json!({"text": "hola", "format": "markdown"}),
    ] {
        let (code, _) = api_post(&srv, "/api/v1/telegram/messages", Some(OPERATOR), body).await;
        assert_eq!(code, 400);
    }
    // Exactly 4096 multibyte characters is accepted.
    let (code, _) = api_post(
        &srv,
        "/api/v1/telegram/messages",
        Some(OPERATOR),
        json!({"text": "ñ".repeat(4096)}),
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(srv.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn custom_text_message_is_escaped_and_delivered() {
    let srv = spawn(Some((MockReply::Ok, false))).await;
    let (code, body) = api_post(
        &srv,
        "/api/v1/telegram/messages",
        Some(OPERATOR),
        json!({"text": "  Corte <b>planificado</b> & aviso  ", "disable_notification": true}),
    )
    .await;
    assert_eq!(code, 200, "{body}");
    assert_eq!(body["status"], "sent");
    let reqs = srv.requests.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    let (path, sent) = &reqs[0];
    assert_eq!(path, &format!("/bot{}/sendMessage", BOT_TOKEN));
    assert_eq!(sent["chat_id"], CHAT_ID);
    assert_eq!(sent["parse_mode"], "HTML");
    assert_eq!(sent["disable_notification"], true);
    assert_eq!(
        sent["text"],
        "Corte &lt;b&gt;planificado&lt;/b&gt; &amp; aviso"
    );
}

#[tokio::test]
async fn custom_html_message_is_sent_verbatim() {
    let srv = spawn(Some((MockReply::Ok, false))).await;
    let (code, _) = api_post(
        &srv,
        "/api/v1/telegram/messages",
        Some(OPERATOR),
        json!({"text": "<b>Aviso</b>", "format": "html"}),
    )
    .await;
    assert_eq!(code, 200);
    let reqs = srv.requests.lock().unwrap();
    assert_eq!(reqs[0].1["text"], "<b>Aviso</b>");
    assert!(reqs[0].1.get("disable_notification").is_none());
}

#[tokio::test]
async fn telegram_errors_are_mapped_without_leaking_token() {
    let srv = spawn(Some((MockReply::BadRequest, false))).await;
    let (code, body) = api_post(
        &srv,
        "/api/v1/telegram/messages",
        Some(OPERATOR),
        json!({"text": "<b>", "format": "html"}),
    )
    .await;
    assert_eq!(code, 400);
    assert!(body["error"]
        .as_str()
        .unwrap()
        .contains("can't parse entities"));
    assert!(!body.to_string().contains(BOT_TOKEN));

    let srv = spawn(Some((MockReply::ServerError, false))).await;
    let (code, body) = api_post(
        &srv,
        "/api/v1/telegram/messages",
        Some(OPERATOR),
        json!({"text": "hola"}),
    )
    .await;
    assert_eq!(code, 502);
    assert!(!body.to_string().contains(BOT_TOKEN));

    // It is not known whether these were sent
    for status in [200, 504] {
        let srv = spawn(Some((MockReply::Unreadable(status), false))).await;
        let message = json!({"text": "hola"});
        let path = "/api/v1/telegram/messages";
        let (code, body) = api_post(&srv, path, Some(OPERATOR), message).await;
        assert_eq!(code, 504, "{status}");
        let error = body["error"].as_str().unwrap();
        assert!(
            error.starts_with("Telegram did not answer, and the message may be there"),
            "{error}"
        );
    }
}

#[tokio::test]
async fn alertmanager_preview_does_not_send() {
    let srv = spawn(Some((MockReply::Ok, false))).await;
    let (code, body) = api_post(
        &srv,
        "/api/v1/telegram/alertmanager?dry_run=true",
        Some(VIEWER),
        alertmanager_payload("firing"),
    )
    .await;
    assert_eq!(code, 200, "{body}");
    assert_eq!(body["status"], "preview");
    let text = body["text"].as_str().unwrap();
    assert!(text.contains("[FIRING:1] NetwatchDown"), "{text}");
    assert!(text.contains("Netwatch &lt;down&gt; &amp; unreachable"));
    assert!(text.contains("<code>netwatch:8080</code>"));
    assert!(srv.requests.lock().unwrap().is_empty());

    // Preview also works without Telegram configured.
    let srv = spawn(None).await;
    let (code, _) = api_post(
        &srv,
        "/api/v1/telegram/alertmanager?dry_run=true",
        Some(VIEWER),
        alertmanager_payload("resolved"),
    )
    .await;
    assert_eq!(code, 200);
}

#[tokio::test]
async fn alertmanager_message_is_sent_by_operator() {
    let srv = spawn(Some((MockReply::Ok, false))).await;
    let (code, _) = api_post(
        &srv,
        "/api/v1/telegram/alertmanager",
        Some(VIEWER),
        alertmanager_payload("firing"),
    )
    .await;
    assert_eq!(code, 403);
    let (code, body) = api_post(
        &srv,
        "/api/v1/telegram/alertmanager",
        Some(OPERATOR),
        alertmanager_payload("resolved"),
    )
    .await;
    assert_eq!(code, 200, "{body}");
    let sent: Vec<Value> = srv
        .requests
        .lock()
        .unwrap()
        .iter()
        .map(|(_, body)| body.clone())
        .collect();
    assert_eq!(sent.len(), 1);
    assert!(sent[0]["text"]
        .as_str()
        .unwrap()
        .starts_with("✅ <b>[RESOLVED] NetwatchDown</b>"));

    let mut empty = alertmanager_payload("firing");
    empty["alerts"] = json!([]);
    let (code, _) = api_post(&srv, "/api/v1/telegram/alertmanager", Some(OPERATOR), empty).await;
    assert_eq!(code, 400);
}

#[tokio::test]
async fn webhook_accepts_real_payload_and_lists_it() {
    let srv = spawn(None).await;
    let (code, body) = api_post(
        &srv,
        "/api/v1/alerts/webhook",
        Some(OPERATOR),
        alertmanager_payload("firing"),
    )
    .await;
    assert_eq!(code, 200, "{body}");
    assert_eq!(body["forwarded"], false);
    assert_eq!(body["alerts"], 1);

    let (code, body) = api_get(&srv, "/api/v1/alerts/received?limit=5", VIEWER).await;
    assert_eq!(code, 200);
    assert_eq!(body["total"], 1);
    let item = &body["items"][0];
    assert_eq!(item["alertname"], "NetwatchDown");
    assert_eq!(item["status"], "firing");
    assert_eq!(item["receiver"], "critical-alerts");
    assert!(item["forwarded"].is_null());
    assert_eq!(item["payload"]["alerts"][0]["fingerprint"], "f00d");
    // Stored payload serializes back in Alertmanager's own format.
    assert_eq!(
        item["payload"]["alerts"][0]["generatorURL"],
        "http://prometheus:9090/graph?g0.expr=up"
    );

    let (code, _) = api_get(&srv, "/api/v1/alerts/received?limit=0", VIEWER).await;
    assert_eq!(code, 400);
}

#[tokio::test]
async fn webhook_forwards_to_telegram_when_enabled() {
    let srv = spawn(Some((MockReply::Ok, true))).await;
    let (code, body) = api_post(
        &srv,
        "/api/v1/alerts/webhook",
        Some(OPERATOR),
        alertmanager_payload("firing"),
    )
    .await;
    assert_eq!(code, 200, "{body}");
    assert_eq!(body["forwarded"], true);
    assert_eq!(srv.requests.lock().unwrap().len(), 1);
    let (_, list) = api_get(&srv, "/api/v1/alerts/received", VIEWER).await;
    assert_eq!(list["items"][0]["forwarded"], true);
}

#[tokio::test]
async fn webhook_does_not_forward_when_disabled() {
    let srv = spawn(Some((MockReply::Ok, false))).await;
    let (code, body) = api_post(
        &srv,
        "/api/v1/alerts/webhook",
        Some(OPERATOR),
        alertmanager_payload("firing"),
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(body["forwarded"], false);
    assert!(srv.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn webhook_forward_failure_returns_502_for_retry() {
    let srv = spawn(Some((MockReply::ServerError, true))).await;
    let (code, _) = api_post(
        &srv,
        "/api/v1/alerts/webhook",
        Some(OPERATOR),
        alertmanager_payload("firing"),
    )
    .await;
    assert_eq!(code, 502);
    let (_, list) = api_get(&srv, "/api/v1/alerts/received", VIEWER).await;
    assert_eq!(list["items"][0]["forwarded"], false);
}

#[tokio::test]
async fn webhook_needs_the_token_of_an_operator() {
    let srv = spawn(None).await;
    // What it receives can end up in Telegram, where a viewer cannot write
    for (token, expected) in [(None, 401), (Some(VIEWER), 403), (Some(OPERATOR), 200)] {
        let path = "/api/v1/alerts/webhook";
        let (code, _) = api_post(&srv, path, token, alertmanager_payload("firing")).await;
        assert_eq!(code, expected, "{token:?}");
    }
}
