//! What is told without being asked: the incidents, when they begin, get worse, are acknowledged
//! and end. For now, only to the Telegram chat (`TELEGRAM_CHAT_ID`).

use crate::config::TelegramNotifierConfig;
use crate::incidents::{Incident, IncidentState, IncidentStore, ENGINE, RECOVERED};
use crate::storage::{Storage, Trouble};
use crate::telegram_api::{ApiError, BotApi, Bucket, Keyboard, Message};
use crate::telegram_bot::buttons::{About, Action, Ask};
use crate::telegram_config::TelegramConfig as CentralTelegramConfig;
use crate::telegram_text::{
    actor_name, clip, escape, field, lasted, severity_icon, severity_name, type_name, Clock, Page,
};
use anyhow::Result;
use chrono::{DateTime, Utc};
use sqlx::SqlitePool;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Mutex};
use tokio::time::sleep;
use tracing::{debug, error, info, warn};
use uuid::Uuid;

/// How many notifications wait for delivery at most. With more (Telegram down for a long
/// time during an incident storm) new ones are dropped and counted, never blocking.
pub const NOTIFICATION_QUEUE_CAPACITY: usize = 256;
/// Longest wait honoured between attempts (429 `retry_after` or backoff).
const MAX_RETRY_WAIT: Duration = Duration::from_secs(300);
/// Longest wait between attempts when Telegram cannot be reached: once it can, what there is to
/// tell should not take long.
const MAX_BLIND_WAIT: Duration = Duration::from_secs(60);
/// How long a message waits for a Telegram that cannot be reached.
const GIVE_UP: Duration = Duration::from_secs(24 * 3600);

/// `netwatch_notifications_total{channel, outcome}`: outcome is `sent`, `failed`
/// (retries exhausted, rejected, or a day without a connection) or `dropped` (queue full).
pub static NOTIFICATIONS_TOTAL: once_cell::sync::Lazy<prometheus::IntCounterVec> =
    once_cell::sync::Lazy::new(|| {
        prometheus::register_int_counter_vec!(
            "netwatch_notifications_total",
            "Incident notifications by channel and outcome (sent, failed, dropped)",
            &["channel", "outcome"]
        )
        .expect("failed to register netwatch_notifications_total")
    });

/// `netwatch_notification_retries_total{channel}`: attempts repeated after a 429,
/// a 5xx or a network error. While there is no connection only this one grows.
pub static NOTIFICATION_RETRIES_TOTAL: once_cell::sync::Lazy<prometheus::IntCounterVec> =
    once_cell::sync::Lazy::new(|| {
        prometheus::register_int_counter_vec!(
            "netwatch_notification_retries_total",
            "Notification attempts repeated after a rate limit, server or network error",
            &["channel"]
        )
        .expect("failed to register netwatch_notification_retries_total")
    });

/// What happened to an incident.
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::Type)]
#[sqlx(rename_all = "snake_case")]
pub enum News {
    Opened,
    /// Its severity has gone up
    Worse,
    Acknowledged,
    Resolved,
    Closed,
}

impl News {
    /// What to tell when somebody changes the state of an incident.
    pub fn of(state: &IncidentState) -> Option<Self> {
        match state {
            IncidentState::Open => None,
            IncidentState::Acknowledged => Some(News::Acknowledged),
            IncidentState::Resolved => Some(News::Resolved),
            IncidentState::Closed => Some(News::Closed),
        }
    }

    /// The state that it left the incident in, if it changed it.
    fn state(self) -> Option<IncidentState> {
        match self {
            News::Opened | News::Worse => None,
            News::Acknowledged => Some(IncidentState::Acknowledged),
            News::Resolved => Some(IncidentState::Resolved),
            News::Closed => Some(IncidentState::Closed),
        }
    }
}

/// What the bot does when somebody presses a button under a notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Buttons {
    /// `telegram_bot.actions_enabled`
    pub actions: bool,
    /// There is a model that explains an incident (`assistant.enabled`)
    pub explains: bool,
}

/// Telegram notifier
pub struct TelegramNotifier {
    central_config: CentralTelegramConfig,
    notifier_config: TelegramNotifierConfig,
    api: BotApi,
    clock: Clock,
    /// `None` if nobody answers them: the messages then have none.
    buttons: Option<Buttons>,
    /// Rate limiter: max messages per second
    rate_limiter: Mutex<Bucket>,
}

impl TelegramNotifier {
    /// Create a new Telegram notifier using centralized config and notifier-specific settings
    pub fn new(
        central_config: CentralTelegramConfig,
        notifier_config: TelegramNotifierConfig,
    ) -> Self {
        let timeout = Duration::from_secs(notifier_config.timeout_seconds);
        Self {
            api: BotApi::new(
                &notifier_config.api_base(),
                &central_config.bot_token,
                timeout,
            ),
            clock: notifier_config.clock(),
            buttons: None,
            // Telegram allows ~30 messages/second, but we'll be conservative
            rate_limiter: Mutex::new(Bucket::new(20.0, 20.0)),
            central_config,
            notifier_config,
        }
    }

    /// Same as `new`, but talking to `api_base` instead of `api_base_url` of the
    /// configuration (a local mock in tests).
    pub fn with_api_base(
        central_config: CentralTelegramConfig,
        mut notifier_config: TelegramNotifierConfig,
        api_base: &str,
    ) -> Self {
        notifier_config.api_base_url = api_base.to_string();
        Self::new(central_config, notifier_config)
    }

    /// Puts buttons under the notifications: there is a bot that answers them.
    pub fn with_buttons(mut self, buttons: Buttons) -> Self {
        self.buttons = Some(buttons);
        self
    }

    /// Whether automatic incident notifications are enabled.
    pub fn is_enabled(&self) -> bool {
        self.notifier_config.enabled && self.central_config.is_valid()
    }

    /// Whether Alertmanager webhook notifications are forwarded to Telegram.
    pub fn forwards_alertmanager(&self) -> bool {
        self.is_enabled() && self.notifier_config.forward_alertmanager
    }

    /// Destination chat id with all but the last 4 characters masked.
    pub fn masked_chat_id(&self) -> String {
        let chars: Vec<char> = self.central_config.chat_id.chars().collect();
        let keep = chars.len().min(4);
        let hidden = chars.len() - keep;
        "•".repeat(hidden.min(8)) + &chars[hidden..].iter().collect::<String>()
    }

    /// One attempt, honouring the rate limiter.
    async fn attempt(&self, message: &Message) -> Result<Option<i64>, ApiError> {
        self.rate_limiter.lock().await.acquire().await;
        self.api.send(&self.central_config.chat_id, message).await
    }

    /// Sends one message to the configured chat with a single attempt (no
    /// retry/backoff), honouring the rate limiter. Intended for interactive
    /// requests and webhook forwarding, where the caller decides how to retry.
    pub async fn send_once(&self, message: &Message) -> Result<(), ApiError> {
        if !self.is_enabled() {
            return Err(ApiError::Transport(
                "Telegram is not configured".to_string(),
            ));
        }
        match self.attempt(message).await {
            Ok(_) => {
                info!("Telegram message sent successfully");
                Ok(())
            }
            Err(e) => {
                warn!("Telegram send failed: {}", e);
                Err(e)
            }
        }
    }

    /// Sends a message and returns its id. If Telegram answers with an error it tries again up to
    /// `max_retries` times: after a 429 it waits the `retry_after` that Telegram asks for, and
    /// after a 5xx, longer each time (`retry_backoff_seconds` * 2^n). Other 4xx are not repeated.
    ///
    /// If there is no answer at all it goes on for up to [`GIVE_UP`]: when the network is down is
    /// when there is the most to tell, and it can only be told afterwards.
    ///
    /// It runs in the worker of the notifications: it never blocks the incident engine.
    pub async fn send(&self, message: &Message) -> Result<Option<i64>, ApiError> {
        let backoff = |failures: u32| {
            let factor = 2u64.checked_pow(failures - 1).unwrap_or(u64::MAX);
            let first = self.notifier_config.retry_backoff_seconds;
            Duration::from_secs(first.saturating_mul(factor))
        };
        let began = Instant::now();
        let (mut refused, mut unanswered) = (0u32, 0u32);
        loop {
            let err = match self.attempt(message).await {
                Ok(id) => {
                    info!("Telegram message sent successfully");
                    return Ok(id);
                }
                Err(e) => e,
            };
            if let ApiError::Rejected { .. } = &err {
                error!("Telegram rejected the message (not retrying): {}", err);
                return Err(err);
            }
            let (wait, hopeless) = if let ApiError::Transport(_) | ApiError::Unanswered(_) = &err {
                unanswered = unanswered.saturating_add(1);
                let wait = backoff(unanswered).clamp(Duration::from_secs(1), MAX_BLIND_WAIT);
                (wait, began.elapsed() + wait > GIVE_UP)
            } else {
                refused = refused.saturating_add(1);
                let wait = match &err {
                    ApiError::RateLimited {
                        retry_after: Some(seconds),
                        ..
                    } => Duration::from_secs(*seconds),
                    _ => backoff(refused),
                };
                (
                    wait.min(MAX_RETRY_WAIT),
                    refused > self.notifier_config.max_retries,
                )
            };
            if hopeless {
                error!(
                    "Failed to send Telegram message after {} attempts: {}",
                    refused.saturating_add(unanswered),
                    err
                );
                return Err(err);
            }
            NOTIFICATION_RETRIES_TOTAL
                .with_label_values(&["telegram"])
                .inc();
            match unanswered {
                0 | 1 => warn!(
                    "Telegram send failed: {}. Retrying in {}s...",
                    err,
                    wait.as_secs()
                ),
                // An outage of hours would fill the log
                _ => debug!("Telegram send failed again: {}", err),
            }
            sleep(wait).await;
        }
    }

    /// The message about what happened to an incident `at` that time, with the buttons that can
    /// be of use now.
    fn message(&self, news: News, incident: &Incident, at: DateTime<Utc>) -> Message {
        let text = tell(news, incident, at, &self.clock);
        Message::html(text).with_keyboard(self.keyboard(news, incident))
    }

    /// The message about the database, that takes nothing or has taken something again.
    fn storage_message(&self, trouble: &Trouble, ended: Option<DateTime<Utc>>) -> Message {
        let mut page = match ended {
            None => {
                let mut page = Page::new("🚨 <b>Netwatch no puede guardar nada</b>");
                page.line(field(&trouble.error, 500));
                page.line(
                    "Mientras dure no mide, no abre incidencias ni avisa de nada más. Mira si \
                     queda disco, los permisos de la base de datos y si otro programa la usa.",
                );
                page
            }
            Some(at) => Page::new(format!(
                "✅ <b>Netwatch vuelve a guardar</b> · {} sin hacerlo",
                lasted(at - trouble.since)
            )),
        };
        let since = escape(&self.clock.full(trouble.since));
        page.line(format!("<i>Desde {since}</i>"));
        Message::html(page.finish())
    }

    fn keyboard(&self, news: News, incident: &Incident) -> Keyboard {
        let (Some(buttons), Ok(id)) = (self.buttons, Uuid::parse_str(&incident.id)) else {
            return Vec::new();
        };
        let mut row = vec![Ask::Incident(id).button_apart("🔎 Cómo está")];
        if buttons.actions && matches!(news, News::Opened | News::Worse) {
            if incident.state == IncidentState::Open {
                row.push(Ask::Do(Action::Acknowledge(id)).button_apart("✋ Me ocupo"));
            }
            let silence = Action::Silence(About::Incident(id), None);
            row.push(Ask::Do(silence).button_apart("🔕 Silenciar"));
        }
        let mut rows = vec![row];
        if buttons.explains && matches!(news, News::Opened | News::Worse) {
            let explain = Ask::Explain(Some(About::Incident(id)));
            rows.push(vec![explain.button_apart("🤖 Explícamelo")]);
        }
        rows
    }
}

/// What is said of an incident. Every value is escaped, or a `<` in a title or a reason makes
/// Telegram reject the message.
fn tell(news: News, incident: &Incident, at: DateTime<Utc>, clock: &Clock) -> String {
    let (icon, severity) = (
        severity_icon(incident.severity),
        severity_name(incident.severity),
    );
    // The change that it tells, and not the last one: what waited for the next start is told when
    // the incident may have gone on
    let change = news.state().and_then(|to| {
        let changes = || incident.transitions.iter().filter(|t| t.to == to);
        changes()
            .rfind(|t| t.timestamp <= at)
            .or_else(|| changes().next())
    });
    let duration = change.map(|change| lasted(change.timestamp - incident.created_at));
    let title = match (news, duration) {
        (News::Opened, _) => format!("{icon} <b>Incidencia nueva</b> · {severity}"),
        (News::Worse, _) => format!("⬆️ <b>Incidencia peor</b> · ahora {icon} {severity}"),
        (News::Acknowledged, _) => "✋ <b>Incidencia reconocida</b>".to_string(),
        (News::Resolved, Some(d)) => format!("✅ <b>Incidencia resuelta</b> · duró {d}"),
        (News::Resolved, None) => "✅ <b>Incidencia resuelta</b>".to_string(),
        (News::Closed, _) => "🔒 <b>Incidencia cerrada</b>".to_string(),
    };
    let mut page = Page::new(title);
    page.line(format!("<b>{}</b>", field(&incident.title, 300)));
    if matches!(news, News::Opened | News::Worse) {
        if let Some(description) = &incident.description {
            page.line(field(description, 1000));
        }
        let mut what = type_name(&incident.entity_type);
        if let Some(protocol) = incident.protocol() {
            what.push_str(&format!(" · {}", field(protocol, 20)));
        }
        let entity = escape(&clip(&incident.entity_id, 200));
        page.line(format!("Elemento: <code>{entity}</code> ({what})"));
    } else {
        let actor = change.and_then(|change| change.actor.as_deref());
        let reason = change.and_then(|change| change.reason.as_deref());
        match actor {
            Some(ENGINE) if reason.is_none_or(|reason| reason == RECOVERED) => {
                page.line("Ha vuelto a la normalidad por sí sola")
            }
            // What was failing is out of the configuration: nobody knows how it is
            Some(ENGINE) => page.line("Se cierra porque ya no se vigila"),
            _ => {
                let by = actor.map_or("desconocido".to_string(), actor_name);
                page.line(format!("Por: {by}"));
                if let Some(reason) = reason.filter(|reason| !reason.trim().is_empty()) {
                    page.line(format!("Motivo: {}", field(reason, 1000)));
                }
            }
        }
    }
    let when = match news {
        News::Opened => incident.created_at,
        _ => change.map_or(at, |change| change.timestamp),
    };
    page.line(format!("<i>{}</i>", escape(&clock.full(when))));
    page.finish()
}

/// A message that waits for its turn.
struct Notice {
    message: Message,
    /// The incident it is about, if it is about one, and what happened to it and when
    about: Option<(String, News, DateTime<Utc>)>,
    /// Its row in `pending_notices`
    kept: Option<i64>,
}

/// Notification manager - handles multiple notification channels.
///
/// It only writes and queues the messages: a worker task delivers the queue
/// in order (opened before resolved) with retries, so a slow or rate-limited
/// Telegram never stalls the incident engine or an API request.
pub struct NotificationManager {
    telegram: Option<Arc<TelegramNotifier>>,
    /// Where the news of the incidents are kept until they are told
    pool: Option<SqlitePool>,
    /// Started on the first notification (needs the Tokio runtime).
    queue: OnceLock<mpsc::UnboundedSender<Notice>>,
    /// Messages that have not been delivered yet, nor given up
    waiting: Arc<AtomicUsize>,
    // Future: slack, email, webhook, etc.
}

impl NotificationManager {
    pub fn new() -> Self {
        Self {
            telegram: None,
            pool: None,
            queue: OnceLock::new(),
            waiting: Arc::default(),
        }
    }

    pub fn set_telegram(&mut self, notifier: TelegramNotifier) {
        self.telegram = Some(Arc::new(notifier));
    }

    /// Keeps here the news of the incidents until they are told: with no connection to Telegram
    /// they can wait for a day, and the next run has to know of them.
    pub fn set_storage(&mut self, storage: &Storage) {
        self.pool = Some(storage.pool.clone());
    }

    /// Tells what the last run could not. Without this it waits for the next news.
    pub fn start(&self) {
        self.queue();
    }

    pub fn telegram_notifier(&self) -> Option<Arc<TelegramNotifier>> {
        self.telegram.clone()
    }

    /// Whether something would be sent.
    pub fn is_enabled(&self) -> bool {
        self.telegram.as_ref().is_some_and(|t| t.is_enabled())
    }

    /// Whether everything that there was to tell has been told: with no connection to Telegram,
    /// it waits.
    pub fn is_idle(&self) -> bool {
        self.waiting.load(Ordering::Relaxed) == 0
    }

    /// Queues what happened to an incident; never waits.
    pub fn tell(&self, news: News, incident: &Incident) {
        if let Some(telegram) = &self.telegram {
            let now = Utc::now();
            self.enqueue(Notice {
                message: telegram.message(news, incident, now),
                about: Some((incident.id.clone(), news, now)),
                kept: None,
            });
        }
    }

    /// Queues what happens to the database, which no incident can say: it takes nothing or, if it
    /// has `ended`, it does again.
    pub fn tell_storage(&self, trouble: &Trouble, ended: Option<DateTime<Utc>>) {
        if let Some(telegram) = &self.telegram {
            self.send(telegram.storage_message(trouble, ended));
        }
    }

    /// Queues a message that is about no incident; never waits.
    pub fn send(&self, message: Message) {
        self.enqueue(Notice {
            message,
            about: None,
            kept: None,
        });
    }

    /// `None` if nothing would be sent.
    fn queue(&self) -> Option<&mpsc::UnboundedSender<Notice>> {
        let telegram = self.telegram.as_ref().filter(|t| t.is_enabled())?;
        Some(self.queue.get_or_init(|| {
            let (queue, news) = mpsc::unbounded_channel();
            let (next, turns) = mpsc::unbounded_channel();
            let (pool, waiting) = (&self.pool, &self.waiting);
            tokio::spawn(keep(
                telegram.clone(),
                pool.clone(),
                news,
                next,
                waiting.clone(),
            ));
            tokio::spawn(deliver(
                telegram.clone(),
                pool.clone(),
                turns,
                waiting.clone(),
            ));
            queue
        }))
    }

    fn enqueue(&self, notice: Notice) {
        let Some(queue) = self.queue() else {
            return;
        };
        let waiting = self.waiting.fetch_add(1, Ordering::Relaxed);
        let why = if waiting >= NOTIFICATION_QUEUE_CAPACITY {
            "queue full"
        } else if queue.send(notice).is_err() {
            "worker stopped"
        } else {
            return;
        };
        self.waiting.fetch_sub(1, Ordering::Relaxed);
        NOTIFICATIONS_TOTAL
            .with_label_values(&["telegram", "dropped"])
            .inc();
        error!("Dropping a Telegram notification: {}", why);
    }
}

/// Writes down the news of the incidents before they wait for their turn, which comes after that
/// of what the last run could not tell.
async fn keep(
    telegram: Arc<TelegramNotifier>,
    pool: Option<SqlitePool>,
    mut news: mpsc::UnboundedReceiver<Notice>,
    next: mpsc::UnboundedSender<Notice>,
    waiting: Arc<AtomicUsize>,
) {
    if let Some(pool) = &pool {
        match untold(pool, &telegram).await {
            Ok(notices) => {
                for notice in notices {
                    waiting.fetch_add(1, Ordering::Relaxed);
                    let _ = next.send(notice);
                }
            }
            Err(e) => error!(
                "What was left to tell before the start is not told: {:#}",
                e
            ),
        }
    }
    while let Some(mut notice) = news.recv().await {
        if let (Some(pool), Some((incident, news, at))) = (&pool, &notice.about) {
            let kept = sqlx::query(
                "INSERT INTO pending_notices (incident_id, news, created_at) VALUES (?, ?, ?)",
            )
            .bind(incident)
            .bind(news)
            .bind(at.to_rfc3339())
            .execute(pool)
            .await;
            match kept {
                Ok(row) => notice.kept = Some(row.last_insert_rowid()),
                Err(e) => warn!("A notification is only in memory until it is sent: {}", e),
            }
        }
        if next.send(notice).is_err() {
            return;
        }
    }
}

/// What the last run could not tell, in order. After a day it is no news, and neither is the end
/// of an incident that somebody has opened again: the chat would take it for over.
async fn untold(pool: &SqlitePool, telegram: &TelegramNotifier) -> Result<Vec<Notice>> {
    let old = sqlx::query("DELETE FROM pending_notices WHERE created_at < ?")
        .bind((Utc::now() - GIVE_UP).to_rfc3339())
        .execute(pool)
        .await?
        .rows_affected();
    if old > 0 {
        error!(
            "{} notifications could not be sent in a day, and are not",
            old
        );
        NOTIFICATIONS_TOTAL
            .with_label_values(&["telegram", "failed"])
            .inc_by(old);
    }
    let rows: Vec<(i64, String, News, String)> =
        sqlx::query_as("SELECT id, incident_id, news, created_at FROM pending_notices ORDER BY id")
            .fetch_all(pool)
            .await?;
    let incidents = IncidentStore::new(pool.clone());
    let mut notices = Vec::with_capacity(rows.len());
    for (row, id, news, at) in rows {
        let incident = incidents.find_by_id(&id).await?;
        let ended = matches!(news, News::Resolved | News::Closed);
        let Some(incident) = incident.filter(|incident| !(ended && incident.is_active())) else {
            forget(pool, row).await?;
            continue;
        };
        let at = at.parse()?;
        notices.push(Notice {
            message: telegram.message(news, &incident, at),
            about: Some((id, news, at)),
            kept: Some(row),
        });
    }
    Ok(notices)
}

async fn forget(pool: &SqlitePool, row: i64) -> sqlx::Result<()> {
    let delete = sqlx::query("DELETE FROM pending_notices WHERE id = ?");
    delete.bind(row).execute(pool).await.map(drop)
}

/// Incidents whose first message is remembered, to answer to it.
const REMEMBERED: usize = 500;

/// Delivers queued notifications one at a time, in order. What happens later to an incident is
/// told as an answer to its first message, which is how Telegram shows a conversation.
async fn deliver(
    telegram: Arc<TelegramNotifier>,
    pool: Option<SqlitePool>,
    mut queue: mpsc::UnboundedReceiver<Notice>,
    waiting: Arc<AtomicUsize>,
) {
    let mut first_messages: VecDeque<(String, i64)> = VecDeque::new();
    while let Some(mut notice) = queue.recv().await {
        if let Some((incident, ..)) = &notice.about {
            let first = first_messages.iter().find(|(id, _)| id == incident);
            notice.message.reply_to = first.map(|(_, message)| *message);
        }
        let outcome = match telegram.send(&notice.message).await {
            Ok(sent) => {
                if let (Some((incident, News::Opened, _)), Some(message)) = (notice.about, sent) {
                    first_messages.push_back((incident, message));
                    if first_messages.len() > REMEMBERED {
                        first_messages.pop_front();
                    }
                }
                "sent"
            }
            Err(e) => {
                error!("Telegram notification not delivered: {}", e);
                "failed"
            }
        };
        NOTIFICATIONS_TOTAL
            .with_label_values(&["telegram", outcome])
            .inc();
        if let (Some(pool), Some(row)) = (&pool, notice.kept) {
            if let Err(e) = forget(pool, row).await {
                warn!("A notification may be sent again after a restart: {}", e);
            }
        }
        waiting.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Default for NotificationManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::incidents::IncidentSeverity;

    fn incident() -> Incident {
        let mut incident = Incident::new(
            "check_failed:<web>".to_string(),
            "<web>".to_string(),
            "Service".to_string(),
            IncidentSeverity::Critical,
            "Check failed: <web>".to_string(),
            Some("tcp 10.0.0.5:443: refused & closed".to_string()),
            vec![serde_json::json!({"check_result": {"protocol": "tcp"}})],
            Default::default(),
            None,
        );
        incident.created_at = "2026-12-25T10:00:00Z".parse().unwrap();
        incident
    }

    #[test]
    fn each_message_says_what_happened_and_to_what() {
        let madrid = Clock::new("Europe/Madrid").unwrap();
        let mut incident = incident();
        let at = |time: &str| format!("2026-12-25T{time}Z").parse().unwrap();
        assert_eq!(
            tell(News::Opened, &incident, at("10:20:00"), &madrid),
            "🔴 <b>Incidencia nueva</b> · crítica\n\
             <b>Check failed: &lt;web&gt;</b>\n\
             tcp 10.0.0.5:443: refused &amp; closed\n\
             Elemento: <code>&lt;web&gt;</code> (servicio · tcp)\n\
             <i>25/12/2026 11:00 CET</i>"
        );
        let reason = Some("looking <now>".to_string());
        incident.acknowledge("ana".to_string(), reason).unwrap();
        incident.transitions[0].timestamp = at("10:05:00");
        let acknowledged = "✋ <b>Incidencia reconocida</b>\n\
             <b>Check failed: &lt;web&gt;</b>\n\
             Por: ana\n\
             Motivo: looking &lt;now&gt;\n\
             <i>25/12/2026 11:05 CET</i>";
        let told = tell(News::Acknowledged, &incident, at("10:05:01"), &madrid);
        assert_eq!(told, acknowledged);
        let reason = Some("Condition recovered".to_string());
        incident.resolve("auto".to_string(), reason).unwrap();
        incident.transitions[1].timestamp = at("10:12:00");
        let resolved =
            |incident: &Incident| tell(News::Resolved, incident, at("10:12:01"), &Clock::default());
        let told = resolved(&incident);
        assert!(told.starts_with("✅ <b>Incidencia resuelta</b> · duró 12 min\n"));
        assert!(told.contains("Ha vuelto a la normalidad por sí sola"));
        incident.transitions[1].reason = Some("<web> is no longer checked".to_string());
        let told = resolved(&incident);
        assert!(told.contains("Se cierra porque ya no se vigila"), "{told}");

        // What is told late, when more has happened, is what happened then
        let told = tell(News::Acknowledged, &incident, at("10:05:01"), &madrid);
        assert_eq!(told, acknowledged);
        incident.reopen("ana".to_string(), None).unwrap();
        incident.resolve("eva".to_string(), None).unwrap();
        assert!(resolved(&incident).contains("Se cierra porque ya no se vigila"));
        let told = tell(News::Resolved, &incident, Utc::now(), &madrid);
        assert!(told.contains("Por: eva"), "{told}");
    }

    #[test]
    fn the_buttons_are_only_those_that_somebody_answers() {
        let central = CentralTelegramConfig::for_testing();
        let notifier = |buttons: Option<Buttons>| {
            let notifier = TelegramNotifier::new(central.clone(), Default::default());
            match buttons {
                Some(buttons) => notifier.with_buttons(buttons),
                None => notifier,
            }
        };
        let texts = |notifier: TelegramNotifier, news: News, incident: &Incident| {
            let keyboard = notifier.message(news, incident, Utc::now()).keyboard;
            let buttons = keyboard.into_iter().flatten();
            // All of them are answered with another message
            buttons
                .inspect(|b| assert!(b.callback_data.starts_with('+'), "{b:?}"))
                .map(|b| b.text.split_once(' ').unwrap().1.to_string())
                .collect::<Vec<_>>()
        };
        let mut incident = incident();
        let buttons = |actions, explains| Buttons { actions, explains };
        let (all, look) = (buttons(true, false), buttons(false, false));
        assert!(texts(notifier(None), News::Opened, &incident).is_empty());
        assert_eq!(
            texts(notifier(Some(look)), News::Opened, &incident),
            ["Cómo está"]
        );
        assert_eq!(
            texts(notifier(Some(all)), News::Opened, &incident),
            ["Cómo está", "Me ocupo", "Silenciar"]
        );
        incident.acknowledge("ana".to_string(), None).unwrap();
        assert_eq!(
            texts(notifier(Some(all)), News::Worse, &incident),
            ["Cómo está", "Silenciar"]
        );
        // A model explains what is wrong, not that it is over
        let explained = Some(buttons(false, true));
        assert_eq!(
            texts(notifier(explained), News::Worse, &incident),
            ["Cómo está", "Explícamelo"]
        );
        incident.resolve("ana".to_string(), None).unwrap();
        for buttons in [Some(all), explained] {
            assert_eq!(
                texts(notifier(buttons), News::Resolved, &incident),
                ["Cómo está"]
            );
        }
    }

    #[test]
    fn test_masked_chat_id_hides_all_but_last_four() {
        let mut central = CentralTelegramConfig::for_testing();
        central.chat_id = "-1001234567890".to_string();
        let notifier = TelegramNotifier::new(central.clone(), Default::default());
        assert_eq!(notifier.masked_chat_id(), "••••••••7890");
        central.chat_id = "42".to_string();
        let notifier = TelegramNotifier::new(central, Default::default());
        assert_eq!(notifier.masked_chat_id(), "42");
    }

    #[test]
    fn test_telegram_notifier_config_default() {
        let config = TelegramNotifierConfig::default();
        assert!(!config.enabled);
        assert_eq!(config.parse_mode, "HTML");
        assert_eq!(config.timeout_seconds, 10);
        assert_eq!(config.max_retries, 3);
        assert_eq!(config.retry_backoff_seconds, 5);
    }
}
