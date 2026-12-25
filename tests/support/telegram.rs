//! A Telegram that behaves like the real one, and a netwatch that talks to it: it holds
//! `getUpdates` until somebody says something, forgets what is before the offset, and remembers
//! what it is asked.

// Each test uses a part of it
#![allow(dead_code)]

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{routing::post, Json, Router};
use chrono::{Duration, Utc};
use netwatch::config::Config;
use netwatch::incidents::{Incident, IncidentSeverity, IncidentState, IncidentStore};
use netwatch::metrics::AppMetrics;
use netwatch::notifications::{Buttons, NotificationManager, TelegramNotifier};
use netwatch::storage::Storage;
use netwatch::telegram_bot::TelegramBot;
use netwatch::telegram_config::TelegramConfig;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub type Seconds = std::time::Duration;

pub const TOKEN: &str = "123456789:TEST_TOKEN_ABCDEFGHIJKLMNOPQRSTUVWXYZ";
/// A group, where the notifications go.
pub const CHAT: i64 = -100_777;
pub const ANA: i64 = 4242;
pub const BEN: i64 = 5353;
/// She is in the group, and not in the list.
pub const EVE: i64 = 6666;
/// The bot itself.
pub const BOT: i64 = 123_456_789;

#[derive(Default)]
pub struct Inner {
    /// What nobody has confirmed yet
    pub pending: Vec<Value>,
    pub next: i64,
    /// Everything it was asked, except for news
    pub calls: Vec<(String, Value)>,
    pub polls: Vec<Value>,
    /// Answers to the next times that it is asked for news
    pub failures: VecDeque<(u16, Value)>,
    pub no_edits: bool,
    /// Whatever it is asked, a Wi-Fi that wants a password answers with a page
    pub captive: bool,
}

#[derive(Clone, Default)]
pub struct Telegram {
    pub inner: Arc<Mutex<Inner>>,
    pub news: Arc<Notify>,
}

impl Telegram {
    pub async fn start(&self) -> String {
        let app = Router::new()
            .route("/:bot/:method", post(answer))
            .with_state(self.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        base
    }

    pub fn happens(&self, update: Value) {
        let mut inner = self.inner.lock().unwrap();
        inner.next += 1;
        let mut update = update;
        update["update_id"] = inner.next.into();
        inner.pending.push(update);
        drop(inner);
        self.news.notify_waiters();
    }

    /// Somebody writes in the chat, and names the bot if it is not a command.
    pub fn says(&self, who: i64, text: &str) {
        let text = match text.starts_with('/') {
            true => text.to_string(),
            false => format!("@NetwatchBot {text}"),
        };
        self.happens(json!({"message": message(who, CHAT, &text)}));
    }

    pub fn presses(&self, who: i64, data: &str) {
        self.happens(json!({"callback_query": {
            "id": format!("press-{data}"), "from": person(who),
            "message": message(BOT, CHAT, "what it said"), "data": data,
        }}));
    }

    /// After a week without news, the numbers go on from any other one.
    pub fn renumbers(&self, next: i64) {
        self.inner.lock().unwrap().next = next;
    }

    pub fn is_captive(&self, captive: bool) {
        self.inner.lock().unwrap().captive = captive;
    }

    pub fn calls(&self, method: &str) -> Vec<Value> {
        let inner = self.inner.lock().unwrap();
        let calls = inner.calls.iter().filter(|(called, _)| called == method);
        calls.map(|(_, body)| body.clone()).collect()
    }

    pub fn polls(&self) -> usize {
        self.inner.lock().unwrap().polls.len()
    }

    /// The call number `n` (the first one is 0) of a method, once it is there.
    pub async fn call(&self, method: &str, n: usize) -> Value {
        for _ in 0..1500 {
            if let Some(body) = self.calls(method).get(n) {
                return body.clone();
            }
            tokio::time::sleep(Seconds::from_millis(10)).await;
        }
        panic!("{method} was not called {} times", n + 1);
    }
}

pub fn person(id: i64) -> Value {
    json!({"id": id, "is_bot": id == BOT, "first_name": "Ana <3", "username": "ana"})
}

pub fn message(from: i64, chat: i64, text: &str) -> Value {
    let kind = if chat < 0 { "supergroup" } else { "private" };
    json!({"message_id": 77, "date": 0, "text": text,
           "from": person(from),
           "chat": {"id": chat, "type": kind}})
}

pub async fn answer(
    State(telegram): State<Telegram>,
    Path((bot, method)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> Response {
    assert_eq!(bot, format!("bot{TOKEN}"));
    let ok = |result: Value| Json(json!({"ok": true, "result": result})).into_response();
    if telegram.inner.lock().unwrap().captive {
        return "<html>Password?</html>".into_response();
    }
    if method == "getUpdates" {
        return news(&telegram, body).await;
    }
    let mut inner = telegram.inner.lock().unwrap();
    inner.calls.push((method.clone(), body));
    match method.as_str() {
        "getMe" => ok(json!({"id": BOT, "is_bot": true, "username": "netwatchbot"})),
        "editMessageText" if inner.no_edits => {
            let description = "Bad Request: message can't be edited";
            let body = json!({"ok": false, "error_code": 400, "description": description});
            (StatusCode::BAD_REQUEST, Json(body)).into_response()
        }
        "sendMessage" => ok(json!({"message_id": inner.calls.len()})),
        _ => ok(true.into()),
    }
}

pub async fn news(telegram: &Telegram, asked: Value) -> Response {
    let offset = asked["offset"].as_i64();
    let wait = asked["timeout"].as_u64().unwrap_or_default();
    let until = Instant::now() + Seconds::from_secs(wait);
    {
        let mut inner = telegram.inner.lock().unwrap();
        inner.polls.push(asked);
        if let Some((status, body)) = inner.failures.pop_front() {
            let status = StatusCode::from_u16(status).unwrap();
            return (status, Json(body)).into_response();
        }
    }
    loop {
        let news = telegram.news.notified();
        {
            let mut inner = telegram.inner.lock().unwrap();
            // A negative one counts from the last: -1 forgets all but that one. One that is far
            // from the last is not known, and it begins from the first
            let from = match offset {
                Some(offset) if offset < 0 => inner.next + 1 + offset,
                Some(offset) if offset > inner.next + 10 => 0,
                offset => offset.unwrap_or_default(),
            };
            inner
                .pending
                .retain(|u| u["update_id"].as_i64().unwrap() >= from);
            if !inner.pending.is_empty() || Instant::now() >= until {
                return Json(json!({"ok": true, "result": inner.pending})).into_response();
            }
        }
        let _ = tokio::time::timeout_at(until.into(), news).await;
    }
}

/// What the bot shows.
#[derive(Debug, Clone)]
pub struct Shown {
    pub text: String,
    pub buttons: Vec<(String, String)>,
}

impl Shown {
    /// Whatever it is, Telegram has to accept it.
    pub fn of(call: &Value) -> Self {
        assert_eq!(call["chat_id"], CHAT.to_string());
        assert_eq!(call["parse_mode"], "HTML");
        let text = call["text"].as_str().unwrap().to_string();
        assert_is_html(&text);
        let rows = call["reply_markup"]["inline_keyboard"].as_array();
        let rows = rows.cloned().unwrap_or_default();
        let buttons: Vec<(String, String)> = rows
            .iter()
            .flat_map(|row| row.as_array().unwrap())
            .map(|button| {
                let text = |key: &str| button[key].as_str().unwrap().to_string();
                (text("text"), text("callback_data"))
            })
            .collect();
        assert!(buttons.len() <= 100, "{} buttons", buttons.len());
        for (text, data) in &buttons {
            assert!(!text.trim().is_empty());
            assert!((1..=64).contains(&data.len()), "{text}: {data}");
        }
        Self { text, buttons }
    }

    /// What the button with this text asks for.
    pub fn button(&self, text: &str) -> &str {
        let found = self.buttons.iter().find(|(name, _)| name.contains(text));
        let (_, data) = found.unwrap_or_else(|| panic!("no button {text:?} in {self:#?}"));
        data
    }

    pub fn has_button(&self, text: &str) -> bool {
        self.buttons.iter().any(|(name, _)| name.contains(text))
    }
}

pub fn assert_is_html(text: &str) {
    let units = text.encode_utf16().count();
    assert!((1..=4096).contains(&units), "{units} units: {text}");
    let mut open = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find(['<', '&']) {
        let found = &rest[at..];
        if let Some(entity) = found.strip_prefix('&') {
            let known = ["amp;", "lt;", "gt;", "quot;"];
            assert!(known.iter().any(|k| entity.starts_with(k)), "{text}");
            rest = entity;
            continue;
        }
        let end = found
            .find('>')
            .unwrap_or_else(|| panic!("open tag: {text}"));
        match found[1..end].strip_prefix('/') {
            Some(closed) => assert_eq!(open.pop(), Some(closed), "{text}"),
            None => {
                let tag = &found[1..end];
                assert!(["b", "i", "code"].contains(&tag), "<{tag}> in {text}");
                open.push(tag);
            }
        }
        rest = &found[end..];
    }
    assert!(open.is_empty(), "{open:?} open in {text}");
}

/// A bot at work.
pub struct Lab {
    pub telegram: Telegram,
    pub storage: Arc<Storage>,
    pub config: Arc<Config>,
    pub metrics: Arc<AppMetrics>,
    pub notifications: Arc<NotificationManager>,
    pub stop: CancellationToken,
    pub bot: JoinHandle<()>,
    /// The database is there as long as its directory
    _dir: tempfile::TempDir,
}

impl Lab {
    pub async fn new() -> Self {
        Self::with(|_| {}).await
    }

    pub async fn with(change: impl FnOnce(&mut Config)) -> Self {
        Self::attending(Telegram::default(), change).await
    }

    pub async fn attending(telegram: Telegram, change: impl FnOnce(&mut Config)) -> Self {
        // What the bot says of itself is shown with a test that fails
        let log = tracing_subscriber::fmt().with_test_writer();
        let _ = log.with_max_level(tracing::Level::INFO).try_init();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.sqlite");
        let storage = Arc::new(Storage::connect(path.to_str().unwrap()).await.unwrap());

        let mut config = Config::default();
        config.telegram.enabled = true;
        config.telegram.api_base_url = telegram.start().await;
        config.telegram.timezone = "Europe/Madrid".to_string();
        let bot = &mut config.telegram_bot;
        bot.commands_enabled = true;
        bot.polling_timeout_seconds = 30;
        bot.per_user_rate_limit = 600;
        bot.per_chat_rate_limit = 600;
        bot.bot_token = TOKEN.to_string();
        bot.chat_id = CHAT.to_string();
        bot.allowed_user_ids = Some(format!("{ANA}, x, {BEN}"));
        change(&mut config);
        config.validate().unwrap();

        let central = TelegramConfig {
            bot_token: TOKEN.to_string(),
            chat_id: CHAT.to_string(),
            enabled: true,
        };
        let actions = config.telegram_bot.actions_enabled;
        let notifier = TelegramNotifier::new(central, config.telegram.clone());
        let mut notifications = NotificationManager::new();
        notifications.set_telegram(notifier.with_buttons(Buttons { actions }));
        let (config, notifications) = (Arc::new(config), Arc::new(notifications));
        let (metrics, stop) = (Arc::new(AppMetrics::new()), CancellationToken::new());
        let bot = TelegramBot::new(
            config.clone(),
            storage.clone(),
            metrics.clone(),
            notifications.clone(),
            stop.clone(),
        );
        Self {
            bot: tokio::spawn(bot.unwrap().run()),
            telegram,
            storage,
            config,
            metrics,
            notifications,
            stop,
            _dir: dir,
        }
    }

    /// Waits until it is listening: what is said before is not attended.
    pub async fn ready(self) -> Self {
        while self.telegram.polls() < 2 {
            tokio::time::sleep(Seconds::from_millis(5)).await;
        }
        self
    }

    pub async fn sql(&self, sql: &'static str) {
        let done = sqlx::query(sql).execute(&self.storage.pool).await;
        done.unwrap_or_else(|e| panic!("{e}: {sql}"));
    }

    /// Ana writes something, and the bot answers.
    pub async fn ask(&self, text: &str) -> Shown {
        let sent = self.telegram.calls("sendMessage").len();
        self.telegram.says(ANA, text);
        Shown::of(&self.telegram.call("sendMessage", sent).await)
    }

    /// Ana presses a button: what takes the place of its message, and the notice.
    pub async fn press(&self, data: &str) -> (Option<Shown>, Option<String>) {
        let answered = self.telegram.calls("answerCallbackQuery").len();
        let edited = self.telegram.calls("editMessageText").len();
        self.telegram.presses(ANA, data);
        // It is answered after showing something
        let answer = self.telegram.call("answerCallbackQuery", answered).await;
        assert_eq!(answer["callback_query_id"], format!("press-{data}"));
        let edits = self.telegram.calls("editMessageText");
        let shown = edits.get(edited).map(|edit| {
            assert_eq!(edit["message_id"], 77);
            Shown::of(edit)
        });
        (shown, answer["text"].as_str().map(str::to_string))
    }

    /// Presses a button that shows something and says nothing else.
    pub async fn see(&self, data: &str) -> Shown {
        let (shown, notice) = self.press(data).await;
        assert_eq!(notice, None, "{data}");
        shown.unwrap_or_else(|| panic!("{data} shows nothing"))
    }

    /// Checks of an entity every minute, the last one `ago` minutes ago. An error is a failure.
    pub async fn checks(
        &self,
        entity: &str,
        kind: &str,
        protocol: &str,
        ago: i64,
        errors: &[&str],
    ) {
        let mut failures = 0;
        let mut before: Option<bool> = None;
        for (n, error) in errors.iter().enumerate() {
            let at = Utc::now() - Duration::minutes(ago + (errors.len() - 1 - n) as i64);
            let success = error.is_empty();
            failures = if success { 0 } else { failures + 1 };
            // Down after three in a row, and up with one
            let changed = failures == 3 || (success && before == Some(false));
            before = Some(success);
            sqlx::query(
                "INSERT INTO check_results (id, entity_id, entity_type, target, protocol, \
                   success, latency_ms, error, consecutive_failures, last_state_change, \
                   observed_at, created_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 23, ?7, ?8, ?9, ?10, ?10)",
            )
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(entity)
            .bind(kind)
            .bind(format!("{entity}.example.com"))
            .bind(protocol)
            .bind(success)
            .bind(Some(*error).filter(|error| !error.is_empty()))
            .bind(failures)
            .bind(changed)
            .bind(at.to_rfc3339())
            .execute(&self.storage.pool)
            .await
            .unwrap();
        }
    }

    pub async fn incident(&self, entity: &str, severity: IncidentSeverity) -> Incident {
        let mut incident = Incident::new(
            format!("check_failed:Service:{entity}"),
            entity.to_string(),
            "Service".to_string(),
            severity,
            format!("Check failed: {entity} <1>"),
            Some("Connection refused & closed".to_string()),
            vec![],
            Default::default(),
            None,
        );
        incident.created_at = Utc::now() - Duration::minutes(15);
        let store = IncidentStore::new(self.storage.pool.clone());
        store.create(&incident).await.unwrap()
    }

    pub async fn state(&self, incident: &Incident) -> IncidentState {
        let store = IncidentStore::new(self.storage.pool.clone());
        store.find_by_id(&incident.id).await.unwrap().unwrap().state
    }

    pub async fn close(self) {
        self.stop.cancel();
        let ended = tokio::time::timeout(Seconds::from_secs(5), self.bot);
        ended.await.expect("the bot does not stop").unwrap();
    }
}

/// Two services, of which the second one can be renamed.
pub fn two_services(config: &mut Config) {
    config.synthetic_checks.checks = serde_json::from_value(json!([
        {"id": "web", "name": "Tienda", "check_type": "http", "target": "web.example.com",
         "enabled": true},
        {"id": "db", "name": "db", "check_type": "tcp", "target": "db.example.com", "port": 5432,
         "enabled": true},
    ]))
    .unwrap();
}
