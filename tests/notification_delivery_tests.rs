//! Incident notification delivery against a local mock of the Telegram Bot API:
//! retries on 429 (honouring `retry_after`) and 5xx, no retry on other 4xx, HTML
//! escaping, a queue that never blocks the incident engine, and notifications for
//! acknowledge/resolve/close done through the REST API.

use axum::{extract::State, routing::post, Json, Router};
use netwatch::api::{router, AppState};
use netwatch::auth::{AuthConfig, AuthState, AuthUser, Role};
use netwatch::config::{Config, TelegramNotifierConfig};
use netwatch::events::{CheckEvidence, EntityType, EventBus};
use netwatch::incidents::{
    Incident, IncidentEngine, IncidentSeverity, IncidentState, IncidentStore,
};
use netwatch::notifications::{
    News, NotificationManager, TelegramNotifier, NOTIFICATIONS_TOTAL, NOTIFICATION_QUEUE_CAPACITY,
};
use netwatch::rate_limit::{RateLimitConfig, RateLimiter};
use netwatch::ssrf::{SsrfConfig, SsrfState};
use netwatch::storage::Storage;
use netwatch::telegram_api::Message;
use netwatch::telegram_config::TelegramConfig;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;

const OPERATOR: &str = "tok-operator";

/// One scripted answer of the mock; when the script is empty it answers OK.
#[derive(Clone)]
enum Reply {
    Ok,
    TooManyRequests {
        retry_after: u64,
    },
    BadGatewayHtml,
    BadRequest,
    /// Answers OK, but not until it is told to (a slow Telegram).
    Late(Arc<tokio::sync::Notify>),
}

#[derive(Clone, Default)]
struct Mock {
    script: Arc<Mutex<VecDeque<Reply>>>,
    received: Arc<Mutex<Vec<(Instant, Value)>>>,
}

impl Mock {
    fn texts(&self) -> Vec<String> {
        let received = self.received.lock().unwrap();
        let texts = received.iter().map(|(_, body)| &body["text"]);
        texts.map(|t| t.as_str().unwrap().to_string()).collect()
    }

    /// What has arrived, once there are `count` messages (or a minute passes).
    async fn wait_for(&self, count: usize) -> Vec<String> {
        let deadline = Instant::now() + Duration::from_secs(60);
        while Instant::now() < deadline {
            if self.received.lock().unwrap().len() >= count {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        self.texts()
    }
}

async fn send_message(
    State(mock): State<Mock>,
    Json(body): Json<Value>,
) -> axum::response::Response {
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    let id = {
        let mut received = mock.received.lock().unwrap();
        received.push((Instant::now(), body));
        100 + received.len()
    };
    let sent = json!({"ok": true, "result": {"message_id": id}});
    let reply = mock.script.lock().unwrap().pop_front().unwrap_or(Reply::Ok);
    match reply {
        Reply::Ok => Json(sent).into_response(),
        Reply::Late(when) => {
            when.notified().await;
            Json(sent).into_response()
        }
        Reply::TooManyRequests { retry_after } => (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({"ok": false, "error_code": 429,
                "description": format!("Too Many Requests: retry after {retry_after}"),
                "parameters": {"retry_after": retry_after}})),
        )
            .into_response(),
        Reply::BadGatewayHtml => (
            StatusCode::BAD_GATEWAY,
            [("content-type", "text/html")],
            "<html><body>502 Bad Gateway</body></html>",
        )
            .into_response(),
        Reply::BadRequest => (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "error_code": 400,
                "description": "Bad Request: can't parse entities"})),
        )
            .into_response(),
    }
}

async fn spawn_mock(script: Vec<Reply>) -> (String, Mock) {
    let mock = Mock::default();
    mock.script.lock().unwrap().extend(script);
    let app = Router::new()
        .route("/:bot/sendMessage", post(send_message))
        .with_state(mock.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service())
            .await
            .unwrap();
    });
    (base, mock)
}

fn notifier(base: &str, max_retries: u32) -> TelegramNotifier {
    TelegramNotifier::with_api_base(
        TelegramConfig {
            bot_token: "123:secret".to_string(),
            chat_id: "-100123".to_string(),
            enabled: true,
        },
        TelegramNotifierConfig {
            enabled: true,
            max_retries,
            retry_backoff_seconds: 0,
            timeout_seconds: 120,
            ..Default::default()
        },
        base,
    )
}

fn hello() -> Message {
    Message::html("hello")
}

#[tokio::test]
async fn a_429_is_retried_after_the_requested_delay() {
    let (base, mock) = spawn_mock(vec![Reply::TooManyRequests { retry_after: 1 }]).await;
    notifier(&base, 3).send(&hello()).await.unwrap();
    let received = mock.received.lock().unwrap().clone();
    assert_eq!(received.len(), 2, "one retry after the 429");
    let waited = received[1].0 - received[0].0;
    assert!(
        waited >= Duration::from_millis(950),
        "retry_after ignored: retried after {waited:?}"
    );
}

#[tokio::test]
async fn server_errors_are_retried_and_bad_requests_are_not() {
    let (base, mock) = spawn_mock(vec![Reply::BadGatewayHtml, Reply::BadGatewayHtml]).await;
    notifier(&base, 3).send(&hello()).await.unwrap();
    assert_eq!(mock.texts().len(), 3, "502 (HTML body) retried until OK");

    let (base, mock) = spawn_mock(vec![Reply::BadRequest]).await;
    let err = notifier(&base, 3).send(&hello()).await.unwrap_err();
    assert!(err.to_string().contains("can't parse entities"), "{err}");
    assert_eq!(mock.texts().len(), 1, "a 400 is not retried");

    let (base, mock) = spawn_mock(vec![Reply::BadGatewayHtml; 5]).await;
    assert!(notifier(&base, 2).send(&hello()).await.is_err());
    assert_eq!(mock.texts().len(), 3, "gives up after max_retries");
}

/// When the network is down is when there is the most to tell.
#[tokio::test]
async fn a_telegram_that_cannot_be_reached_is_waited_for() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let mut sending = tokio::spawn(async move { notifier(&base, 0).send(&hello()).await });
    // More times than what `max_retries` allows, which is for when it answers
    for _ in 0..2 {
        tokio::select! {
            connection = listener.accept() => drop(connection.unwrap()),
            sent = &mut sending => panic!("it does not wait: {sent:?}"),
        }
    }
    let mock = Mock::default();
    let app = Router::new()
        .route("/:bot/sendMessage", post(send_message))
        .with_state(mock.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    sending.await.unwrap().unwrap();
    assert_eq!(mock.texts().len(), 1);
}

fn failure() -> CheckEvidence {
    CheckEvidence {
        target: "web.example:443".to_string(),
        protocol: "http".to_string(),
        success: false,
        latency_ms: None,
        error: Some("timeout".to_string()),
    }
}

#[tokio::test]
async fn a_slow_telegram_does_not_block_the_incident_engine() {
    let answers = Arc::new(tokio::sync::Notify::new());
    let (base, mock) = spawn_mock(vec![Reply::Late(answers.clone())]).await;
    let mut manager = NotificationManager::new();
    manager.set_telegram(notifier(&base, 0));
    let manager = Arc::new(manager);
    let dir = tempfile::tempdir().unwrap();
    let storage = Storage::connect(dir.path().join("t.sqlite").to_str().unwrap())
        .await
        .unwrap();
    let store = Arc::new(IncidentStore::new(storage.pool.clone()));
    let bus = EventBus::new();
    let mut rx = bus.subscribe();
    let mut engine =
        IncidentEngine::new(store.clone(), bus.subscribe(), 0).with_notification_manager(manager);

    for entity in ["<web>", "db"] {
        bus.emit_check_state_change(entity.into(), EntityType::Service, failure())
            .await
            .unwrap();
    }
    // Telegram does not answer until the engine has finished, and its client waits longer than this
    let finishes = async {
        while let Ok(event) = rx.try_recv() {
            engine.process_event(event).await.unwrap();
        }
    };
    tokio::time::timeout(Duration::from_secs(60), finishes)
        .await
        .expect("the engine waits for Telegram");
    assert_eq!(store.list_open().await.unwrap().len(), 2);
    answers.notify_one();

    // Both are delivered later, in order, with the entity id escaped.
    let texts = mock.wait_for(2).await;
    assert_eq!(texts.len(), 2, "{texts:?}");
    assert!(texts[0].contains("(servicio · http)\n"), "{}", texts[0]);
    assert!(texts[0].contains("<b>Incidencia nueva</b>"));
    assert!(
        texts[0].contains("<code>&lt;web&gt;</code>"),
        "{}",
        texts[0]
    );
    assert!(!texts[0].contains("<web>"));
    assert!(texts[1].contains("db"));
}

/// The network is down, and the computer starts again before it is back.
#[tokio::test]
async fn what_could_not_be_told_is_told_after_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("t.sqlite");
    let storage = Storage::connect(path.to_str().unwrap()).await.unwrap();
    let store = IncidentStore::new(storage.pool.clone());
    let run = |base: &str| {
        let mut manager = NotificationManager::new();
        manager.set_telegram(notifier(base, 0));
        manager.set_storage(&storage);
        manager.start();
        manager
    };
    let kept = async |count: i64| {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pending_notices")
                .fetch_one(&storage.pool)
                .await
                .unwrap();
            if rows == count {
                return;
            }
            assert!(Instant::now() < deadline, "{rows} and not {count}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };

    // Nobody listens there
    let before = run("http://127.0.0.1:1");
    let incident = Incident::new(
        "check_failed:web".to_string(),
        "web".to_string(),
        "Service".to_string(),
        IncidentSeverity::Critical,
        "web does not answer".to_string(),
        None,
        vec![],
        HashMap::new(),
        None,
    );
    store.create(&incident).await.unwrap();
    before.tell(News::Opened, &incident);
    let acknowledged = store.modify(&incident.id, |i| i.acknowledge("eva".into(), None));
    before.tell(News::Acknowledged, &acknowledged.await.unwrap().unwrap().0);
    let resolved = store.modify(&incident.id, |i| i.resolve("ana".into(), None));
    before.tell(News::Resolved, &resolved.await.unwrap().unwrap().0);
    // This one is opened again before anybody knows that it was over
    let mut again = incident.clone();
    again.id = "opened-again".to_string();
    again.resolve("ana".into(), None).unwrap();
    store.create(&again).await.unwrap();
    before.tell(News::Resolved, &again);
    let reopened = store.modify(&again.id, |i| i.reopen("ana".into(), None));
    reopened.await.unwrap().unwrap();
    kept(4).await;
    assert!(!before.is_idle());
    sqlx::query("INSERT INTO pending_notices (incident_id, news, created_at) VALUES (?, ?, ?)")
        .bind(&incident.id)
        .bind(News::Acknowledged)
        .bind((chrono::Utc::now() - chrono::Duration::hours(25)).to_rfc3339())
        .execute(&storage.pool)
        .await
        .unwrap();

    let (base, mock) = spawn_mock(vec![]).await;
    let after = run(&base);
    kept(0).await;
    let texts = mock.texts();
    // Neither what happened a day ago nor the end of the one that goes on
    assert_eq!(texts.len(), 3, "{texts:?}");
    assert!(texts[0].contains("<b>Incidencia nueva</b>"), "{texts:?}");
    assert!(texts[1].contains("<b>Incidencia reconocida</b>"));
    assert!(texts[1].contains("Por: eva"), "{texts:?}");
    assert!(texts[2].contains("<b>Incidencia resuelta</b>"));
    assert!(texts[2].contains("Por: ana"), "{texts:?}");
    after.tell(News::Closed, &incident);
    assert_eq!(mock.wait_for(4).await.len(), 4);
}

#[tokio::test]
async fn too_many_notifications_are_dropped_and_counted() {
    let mut manager = NotificationManager::new();
    manager.set_telegram(notifier("http://127.0.0.1:1", 0));
    let dropped = NOTIFICATIONS_TOTAL.with_label_values(&["telegram", "dropped"]);
    for _ in 0..NOTIFICATION_QUEUE_CAPACITY {
        manager.send(hello());
    }
    assert_eq!(dropped.get(), 0);
    manager.send(hello());
    assert_eq!(dropped.get(), 1);
}

#[tokio::test]
async fn an_incident_that_gets_worse_is_told_again() {
    use netwatch::events::{Event, EventEvidence, EventType, Severity};
    use netwatch::incidents::IncidentSeverity;
    use netwatch::silences::{NewSilence, SilenceStore};
    let (base, mock) = spawn_mock(vec![]).await;
    let mut manager = NotificationManager::new();
    manager.set_telegram(notifier(&base, 0));
    let dir = tempfile::tempdir().unwrap();
    let storage = Storage::connect(dir.path().join("t.sqlite").to_str().unwrap())
        .await
        .unwrap();
    let store = Arc::new(IncidentStore::new(storage.pool.clone()));
    let bus = EventBus::new();
    // In its cooldown, which is for what is only repeated
    let mut engine = IncidentEngine::new(store.clone(), bus.subscribe(), 300)
        .with_notification_manager(Arc::new(manager));
    let burn = |entity: &str, severity, message: &str| {
        Event::new(
            EventType::ThresholdBreached,
            entity.to_string(),
            EntityType::Service,
            severity,
            "slo_monitor".to_string(),
            EventEvidence::default(),
        )
        .with_metadata("message".to_string(), message.into())
    };
    for (severity, message) in [
        (Severity::Warning, "6 times too fast"),
        (Severity::Warning, "7 times too fast"),
        (Severity::Critical, "20 times too fast"),
        (Severity::Critical, "21 times too fast"),
        (Severity::Warning, "8 times too fast"),
    ] {
        let event = burn("web", severity, message);
        engine.process_event(event).await.unwrap();
    }
    let open = store.list_open().await.unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].severity, IncidentSeverity::Critical);
    assert_eq!(open[0].description.as_deref(), Some("20 times too fast"));
    assert_eq!(open[0].evidence.len(), 2);

    let texts = mock.wait_for(2).await;
    assert_eq!(texts.len(), 2, "{texts:?}");
    assert!(
        texts[0].contains("🟠 <b>Incidencia nueva</b> · aviso"),
        "{}",
        texts[0]
    );
    assert!(
        texts[0].contains("(servicio)\n"),
        "nobody knows the protocol: {}",
        texts[0]
    );
    assert!(
        texts[1].contains("<b>Incidencia peor</b> · ahora 🔴 crítica"),
        "{}",
        texts[1]
    );
    assert!(texts[1].contains("20 times"), "{}", texts[1]);

    // During a silence it waits for its end
    let event = burn("db", Severity::Warning, "6 times too fast");
    engine.process_event(event).await.unwrap();
    let silences = SilenceStore::new(storage.pool.clone());
    let silence = NewSilence {
        entity_id: Some("db".to_string()),
        entity_type: None,
        subnet: None,
        tag: None,
        reason: "copying it".to_string(),
        created_by: "ana".to_string(),
        starts_at: None,
        expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
        recurrence: None,
    };
    let silence = silences.create(silence).await.unwrap();
    let event = burn("db", Severity::Critical, "20 times too fast");
    engine.process_event(event).await.unwrap();
    let severity = || async {
        let open = store.list_open().await.unwrap();
        open.iter().find(|i| i.entity_id == "db").unwrap().severity
    };
    assert_eq!(severity().await, IncidentSeverity::Warning);
    silences.cancel(&silence.id, "ana").await.unwrap();
    engine.process_deferred().await.unwrap();
    assert_eq!(severity().await, IncidentSeverity::Critical);
    assert_eq!(store.list_open().await.unwrap().len(), 2);
    let texts = mock.wait_for(4).await;
    assert_eq!(texts.len(), 4, "{texts:?}");
    assert!(texts[3].contains("<b>Incidencia peor</b>"), "{}", texts[3]);
    // What happens later to an incident answers to its first message
    let received = mock.received.lock().unwrap();
    let answers = received.iter().map(|(_, body)| &body["reply_parameters"]);
    let answers: Vec<&Value> = answers.collect();
    let to = |id: u64| json!({"message_id": id, "allow_sending_without_reply": true});
    assert_eq!(answers, [&Value::Null, &to(101), &Value::Null, &to(103)]);
}

#[tokio::test]
async fn api_transitions_are_notified() {
    let (base, mock) = spawn_mock(vec![]).await;
    let mut manager = NotificationManager::new();
    manager.set_telegram(notifier(&base, 0));
    let manager = Arc::new(manager);

    let dir = tempfile::tempdir().unwrap();
    let storage = Arc::new(
        Storage::connect(dir.path().join("t.sqlite").to_str().unwrap())
            .await
            .unwrap(),
    );
    let store = IncidentStore::new(storage.pool.clone());
    let mut incident = netwatch::incidents::Incident::new(
        "check_failed:web".to_string(),
        "web".to_string(),
        "Service".to_string(),
        netwatch::incidents::IncidentSeverity::Warning,
        "Check failed: web".to_string(),
        None,
        vec![],
        HashMap::new(),
        None,
    );
    incident.created_at = "2026-01-02T03:04:05Z".parse().unwrap();
    store.create(&incident).await.unwrap();

    let mut tokens = HashMap::new();
    tokens.insert(
        OPERATOR.to_string(),
        AuthUser::new("ops".to_string(), Role::Operator),
    );
    let state = AppState::new(
        storage,
        Arc::new(SsrfState::new(SsrfConfig::default()).unwrap()),
        Arc::new(AuthState::new(AuthConfig {
            enabled: true,
            tokens,
            public_paths: vec!["/health".to_string()],
            token_header: "Authorization".to_string(),
        })),
        Arc::new(RateLimiter::new(RateLimitConfig::default())),
        Arc::new(Config::default()),
    )
    .with_notifications(Some(manager));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, router(state).into_make_service())
            .await
            .unwrap();
    });

    let client = reqwest::Client::new();
    for (action, reason) in [
        ("acknowledge", "looking <now>"),
        ("resolve", "restarted"),
        ("close", "done"),
    ] {
        let response = client
            .post(format!("{api}/api/v1/incidents/{}/{action}", incident.id))
            .bearer_auth(OPERATOR)
            .json(&json!({"reason": reason}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200, "{action}");
    }
    let closed = store.find_by_id(&incident.id).await.unwrap().unwrap();
    assert_eq!(closed.state, IncidentState::Closed);

    let texts = mock.wait_for(3).await;
    assert_eq!(texts.len(), 3, "{texts:?}");
    assert!(texts[0].contains("<b>Incidencia reconocida</b>"));
    assert!(
        texts[0].contains("Por: ops\nMotivo: looking &lt;now&gt;"),
        "{}",
        texts[0]
    );
    assert!(texts[1].contains("<b>Incidencia resuelta</b> · duró "));
    assert!(texts[1].contains("Motivo: restarted"));
    assert!(texts[2].contains("<b>Incidencia cerrada</b>"));
    assert!(texts.iter().all(|t| t.contains("Check failed: web")));
    // The time of each one, not that of the start of the incident
    assert!(texts.iter().all(|t| !t.contains("02/01/2026")), "{texts:?}");
}

/// `telegram.api_base_url` (a self-hosted Bot API server, or the mock of the Compose
/// smoke test) is where the notifier sends; until 2026-12-23 the base was fixed to
/// the public API outside the tests.
#[tokio::test]
async fn the_configured_api_base_url_is_used() {
    let (base, mock) = spawn_mock(vec![]).await;
    let config = TelegramNotifierConfig {
        enabled: true,
        api_base_url: format!("{base}/"),
        ..Default::default()
    };
    assert!(config.validate().is_ok());
    let notifier = TelegramNotifier::new(
        TelegramConfig {
            bot_token: "123:secret".to_string(),
            chat_id: "-100123".to_string(),
            enabled: true,
        },
        config,
    );
    notifier.send(&hello()).await.unwrap();
    assert_eq!(mock.texts(), vec!["hello".to_string()]);
}

#[test]
fn invalid_api_base_urls_are_rejected() {
    for bad in [
        "api.telegram.org",
        "ftp://api.telegram.org",
        "https://user:pass@api.telegram.org",
        "https://api.telegram.org/?x=1",
        "https://api.telegram.org/#frag",
    ] {
        let config = TelegramNotifierConfig {
            api_base_url: bad.to_string(),
            ..Default::default()
        };
        assert!(config.validate().is_err(), "{bad}");
    }
    for good in [
        "https://api.telegram.org",
        "http://telegram-bot-api:8081",
        "https://proxy.example.com/telegram/",
    ] {
        let config = TelegramNotifierConfig {
            api_base_url: good.to_string(),
            ..Default::default()
        };
        assert!(config.validate().is_ok(), "{good}");
    }
}

/// Without its database netwatch opens no incident, so the chat has to know it in another way.
#[tokio::test]
async fn a_database_that_takes_nothing_is_told_and_so_is_its_return() {
    use sqlx::{Connection, SqliteConnection};
    let (base, mock) = spawn_mock(vec![]).await;
    let mut manager = NotificationManager::new();
    manager.set_telegram(notifier(&base, 0));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("t.sqlite");
    let path = path.to_str().unwrap();
    let storage = Arc::new(Storage::connect_with_options(path, 50).await.unwrap());
    let state = AppState::new(
        storage.clone(),
        Arc::new(SsrfState::new(SsrfConfig::default()).unwrap()),
        Arc::new(AuthState::new(AuthConfig::default())),
        Arc::new(RateLimiter::new(RateLimitConfig::default())),
        Arc::new(Config::default()),
    );
    let health = || async {
        let (status, body) = netwatch::api::health_handler(State(state.clone())).await;
        (status.as_u16(), body.0)
    };
    let mut other = SqliteConnection::connect(path).await.unwrap();
    let ask = |sql: &'static str| sqlx::query(sql);
    ask("BEGIN IMMEDIATE").execute(&mut other).await.unwrap();
    let patience = Duration::from_secs(2);
    let watch = netwatch::storage_watch::watch(storage.clone(), Arc::new(manager), patience);
    let watch = tokio::spawn(watch);

    assert_eq!(health().await, (200, json!({"status": "ok"})), "too soon");
    let told = mock.wait_for(1).await;
    assert!(
        told[0].starts_with("🚨 <b>Netwatch no puede guardar nada</b>\n"),
        "{told:?}"
    );
    assert!(told[0].contains("database is locked"), "{told:?}");
    let (status, answer) = health().await;
    assert_eq!(status, 503);
    let error = answer["error"].as_str().unwrap();
    assert!(
        error.starts_with("nothing can be stored since 20"),
        "{error}"
    );

    ask("ROLLBACK").execute(&mut other).await.unwrap();
    let told = mock.wait_for(2).await;
    assert!(
        told[1].starts_with("✅ <b>Netwatch vuelve a guardar</b> · "),
        "{told:?}"
    );
    assert_eq!(health().await, (200, json!({"status": "ok"})));
    watch.abort();
}
