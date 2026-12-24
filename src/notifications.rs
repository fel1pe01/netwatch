use anyhow::Result;
use chrono::{DateTime, Utc};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, OnceLock};
use std::time::{Duration as StdDuration, Instant};
use tokio::sync::{mpsc, Mutex};
use tokio::time::sleep;
use tracing::{error, info, warn};

/// Incident notifications waiting for delivery. When full (Telegram down for a long
/// time during an incident storm) new ones are dropped and counted, never blocking.
pub const NOTIFICATION_QUEUE_CAPACITY: usize = 256;
/// Longest wait honoured between attempts (429 `retry_after` or backoff).
const MAX_RETRY_WAIT: StdDuration = StdDuration::from_secs(300);

/// `netwatch_notifications_total{channel, outcome}`: outcome is `sent`, `failed`
/// (retries exhausted or rejected) or `dropped` (queue full).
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
/// a 5xx or a network error.
pub static NOTIFICATION_RETRIES_TOTAL: once_cell::sync::Lazy<prometheus::IntCounterVec> =
    once_cell::sync::Lazy::new(|| {
        prometheus::register_int_counter_vec!(
            "netwatch_notification_retries_total",
            "Notification attempts repeated after a rate limit, server or network error",
            &["channel"]
        )
        .expect("failed to register netwatch_notification_retries_total")
    });

use crate::config::TelegramNotifierConfig;
use crate::telegram_bot::html_escape;
use crate::telegram_config::TelegramConfig as CentralTelegramConfig;

/// Sanitized error that never contains URLs with tokens
#[derive(Debug)]
struct SanitizedError(String);

impl std::fmt::Display for SanitizedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for SanitizedError {}

/// Convert a reqwest error to a sanitized error without URL
fn sanitize_reqwest_error(e: reqwest::Error) -> SanitizedError {
    SanitizedError(e.without_url().to_string())
}

/// Telegram message
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelegramMessage {
    pub chat_id: String,
    pub text: String,
    pub parse_mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disable_web_page_preview: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disable_notification: Option<bool>,
}

/// Telegram API response
#[derive(Debug, Deserialize)]
struct TelegramResponse {
    ok: bool,
    #[serde(default)]
    description: String,
    #[serde(default)]
    error_code: i32,
    #[serde(default)]
    parameters: Option<ResponseParameters>,
}

/// `parameters` of an error response (`retry_after` comes with 429).
#[derive(Debug, Deserialize)]
struct ResponseParameters {
    #[serde(default)]
    retry_after: Option<u64>,
}

/// Why one HTTP attempt did not deliver the message.
#[derive(Debug)]
enum AttemptError {
    /// 4xx other than 429 (bad HTML, chat not found...): retrying cannot help.
    Rejected(String),
    /// 429: wait `retry_after` seconds (body `parameters` or `Retry-After` header).
    RateLimited {
        retry_after: Option<u64>,
        description: String,
    },
    /// 5xx from Telegram or a proxy in front of it.
    Upstream(String),
    /// Network failure, timeout or unreadable response (never contains the token).
    Transport(String),
}

impl std::fmt::Display for AttemptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AttemptError::Rejected(d) => write!(f, "rejected: {}", d),
            AttemptError::RateLimited { description, .. } => {
                write!(f, "rate limited: {}", description)
            }
            AttemptError::Upstream(d) => write!(f, "server error: {}", d),
            AttemptError::Transport(d) => write!(f, "unreachable: {}", d),
        }
    }
}

/// Error of a single-attempt send (`TelegramNotifier::send_once`).
#[derive(Debug, thiserror::Error)]
pub enum TelegramSendError {
    /// Telegram rejected the request (bad HTML, chat not found, ...): the caller's input.
    #[error("Telegram rejected the message: {0}")]
    Rejected(String),
    /// Telegram returned a server-side error or rate limited us.
    #[error("Telegram API error: {0}")]
    Upstream(String),
    /// Network failure, timeout or unreadable response (never contains the token).
    #[error("Telegram unreachable: {0}")]
    Transport(String),
}

/// Options for a single message.
#[derive(Debug, Clone, Default)]
pub struct SendOptions {
    /// Parse mode; `None` uses the configured `telegram.parse_mode`.
    pub parse_mode: Option<String>,
    /// Deliver silently (no sound on the recipients' devices).
    pub disable_notification: bool,
}

/// Telegram notifier
pub struct TelegramNotifier {
    central_config: CentralTelegramConfig,
    notifier_config: TelegramNotifierConfig,
    /// Telegram Bot API base URL (overridable for tests).
    api_base: String,
    /// `None` if the HTTP client could not be built (sends then fail, no panic).
    client: Option<Client>,
    /// Rate limiter: max messages per second
    rate_limiter: Arc<Mutex<RateLimiter>>,
}

/// Simple token bucket. It counts on the monotonic clock: on the wall clock, setting the time
/// back would hold every notification until the clock caught up.
struct RateLimiter {
    tokens: f64,
    last_refill: Instant,
    /// Tokens added per second, and the most that are kept.
    per_second: f64,
}

impl RateLimiter {
    fn new(per_second: f64) -> Self {
        Self {
            tokens: per_second,
            last_refill: Instant::now(),
            per_second,
        }
    }

    /// Takes a token, or returns how long to wait before asking again.
    fn take(&mut self, now: Instant) -> Option<StdDuration> {
        let elapsed = now.saturating_duration_since(self.last_refill);
        self.tokens = (self.tokens + elapsed.as_secs_f64() * self.per_second).min(self.per_second);
        self.last_refill = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            return None;
        }
        let wait = StdDuration::from_secs_f64((1.0 - self.tokens) / self.per_second);
        Some(wait.max(StdDuration::from_millis(10)))
    }

    async fn acquire(&mut self) {
        while let Some(wait) = self.take(Instant::now()) {
            sleep(wait).await;
        }
    }
}

impl TelegramNotifier {
    /// Create a new Telegram notifier using centralized config and notifier-specific settings
    pub fn new(
        central_config: CentralTelegramConfig,
        notifier_config: TelegramNotifierConfig,
    ) -> Self {
        let client = Client::builder()
            .timeout(StdDuration::from_secs(notifier_config.timeout_seconds))
            .build()
            .map_err(|e| {
                error!(
                    "Telegram disabled: HTTP client unavailable: {}",
                    sanitize_reqwest_error(e)
                )
            })
            .ok();

        // Telegram allows ~30 messages/second, but we'll be conservative
        let rate_limiter = Arc::new(Mutex::new(RateLimiter::new(20.0)));

        Self {
            central_config,
            api_base: notifier_config.api_base(),
            notifier_config,
            client,
            rate_limiter,
        }
    }

    /// Same as `new`, but talking to `api_base` instead of `api_base_url` of the
    /// configuration (a local mock in tests).
    pub fn with_api_base(
        central_config: CentralTelegramConfig,
        notifier_config: TelegramNotifierConfig,
        api_base: &str,
    ) -> Self {
        let mut notifier = Self::new(central_config, notifier_config);
        notifier.api_base = api_base.trim_end_matches('/').to_string();
        notifier
    }

    /// Whether automatic incident notifications are enabled.
    pub fn is_enabled(&self) -> bool {
        self.notifier_config.enabled && self.central_config.is_valid()
    }

    /// Whether Alertmanager webhook notifications are forwarded to Telegram.
    pub fn forwards_alertmanager(&self) -> bool {
        self.is_enabled() && self.notifier_config.forward_alertmanager
    }

    /// Configured parse mode (e.g. "HTML").
    pub fn parse_mode(&self) -> &str {
        &self.notifier_config.parse_mode
    }

    /// Destination chat id with all but the last 4 characters masked.
    pub fn masked_chat_id(&self) -> String {
        let chars: Vec<char> = self.central_config.chat_id.chars().collect();
        let keep = chars.len().min(4);
        let hidden = chars.len() - keep;
        "•".repeat(hidden.min(8)) + &chars[hidden..].iter().collect::<String>()
    }

    fn send_url(&self) -> String {
        format!(
            "{}/bot{}/sendMessage",
            self.api_base, self.central_config.bot_token
        )
    }

    /// One HTTP attempt, honouring the rate limiter.
    async fn attempt(&self, message: &TelegramMessage) -> Result<(), AttemptError> {
        let Some(client) = &self.client else {
            return Err(AttemptError::Transport(
                "HTTP client unavailable".to_string(),
            ));
        };
        self.rate_limiter.lock().await.acquire().await;
        let response = client
            .post(self.send_url())
            .json(message)
            .send()
            .await
            .map_err(|e| AttemptError::Transport(sanitize_reqwest_error(e).to_string()))?;
        let status = response.status().as_u16();
        let header_retry_after = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok());
        // A proxy in front of Telegram may answer 502/503 with an HTML page.
        let body = response.json::<TelegramResponse>().await.ok();
        if body.as_ref().is_some_and(|b| b.ok) {
            return Ok(());
        }
        let (code, description, retry_after) = match body {
            Some(b) => (
                if b.error_code != 0 {
                    b.error_code
                } else {
                    i32::from(status)
                },
                if b.description.is_empty() {
                    format!("HTTP {}", status)
                } else {
                    b.description
                },
                b.parameters
                    .and_then(|p| p.retry_after)
                    .or(header_retry_after),
            ),
            None if (200..300).contains(&status) => {
                return Err(AttemptError::Transport(format!(
                    "unreadable response (HTTP {})",
                    status
                )))
            }
            None => (
                i32::from(status),
                format!("HTTP {}", status),
                header_retry_after,
            ),
        };
        Err(match code {
            429 => AttemptError::RateLimited {
                retry_after,
                description,
            },
            400..=499 => AttemptError::Rejected(description),
            _ => AttemptError::Upstream(description),
        })
    }

    fn message(&self, text: &str, opts: &SendOptions) -> TelegramMessage {
        TelegramMessage {
            chat_id: self.central_config.chat_id.clone(),
            text: text.to_string(),
            parse_mode: opts
                .parse_mode
                .clone()
                .unwrap_or_else(|| self.notifier_config.parse_mode.clone()),
            disable_web_page_preview: Some(true),
            disable_notification: opts.disable_notification.then_some(true),
        }
    }

    /// Sends one message to the configured chat with a single attempt (no
    /// retry/backoff), honouring the rate limiter. Intended for interactive
    /// requests and webhook forwarding, where the caller decides how to retry.
    pub async fn send_once(&self, text: &str, opts: &SendOptions) -> Result<(), TelegramSendError> {
        if !self.is_enabled() {
            return Err(TelegramSendError::Transport(
                "Telegram is not configured".to_string(),
            ));
        }
        match self.attempt(&self.message(text, opts)).await {
            Ok(()) => {
                info!("Telegram message sent successfully");
                Ok(())
            }
            Err(e) => {
                warn!("Telegram send failed: {}", e);
                Err(match e {
                    AttemptError::Rejected(d) => TelegramSendError::Rejected(d),
                    AttemptError::RateLimited { description, .. } => {
                        TelegramSendError::Upstream(description)
                    }
                    AttemptError::Upstream(d) => TelegramSendError::Upstream(d),
                    AttemptError::Transport(d) => TelegramSendError::Transport(d),
                })
            }
        }
    }

    /// Create a new Telegram notifier from centralized config only (uses defaults for notifier settings)
    pub fn from_central_config(central_config: CentralTelegramConfig) -> Self {
        Self::new(central_config, TelegramNotifierConfig::default())
    }

    /// Create a new Telegram notifier from environment variables
    /// Returns None if Telegram is not configured
    pub fn from_env() -> Option<Self> {
        CentralTelegramConfig::from_env().map(Self::from_central_config)
    }

    /// Sends a message, retrying up to `max_retries` times: after a 429 it waits the
    /// `retry_after` Telegram asks for, after a 5xx or a network error it backs off
    /// exponentially (`retry_backoff_seconds` * 2^n); waits are capped at 5 minutes.
    /// Other 4xx are not retried. Runs in the notification worker, so waiting never
    /// blocks the incident engine.
    pub async fn send_message(&self, text: &str) -> Result<()> {
        if !self.notifier_config.enabled || !self.central_config.enabled {
            return Ok(());
        }
        let message = self.message(text, &SendOptions::default());
        let attempts = self.notifier_config.max_retries.saturating_add(1);
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            let err = match self.attempt(&message).await {
                Ok(()) => {
                    info!("Telegram message sent successfully");
                    return Ok(());
                }
                Err(e) => e,
            };
            let wait = match &err {
                AttemptError::Rejected(_) => {
                    error!("Telegram rejected the message (not retrying): {}", err);
                    return Err(anyhow::anyhow!("Telegram API error: {}", err));
                }
                AttemptError::RateLimited {
                    retry_after: Some(seconds),
                    ..
                } => StdDuration::from_secs(*seconds),
                _ => {
                    let factor = 2u64.checked_pow(attempt - 1).unwrap_or(u64::MAX);
                    StdDuration::from_secs(
                        self.notifier_config
                            .retry_backoff_seconds
                            .saturating_mul(factor),
                    )
                }
            }
            .min(MAX_RETRY_WAIT);
            if attempt >= attempts {
                error!(
                    "Failed to send Telegram message after {} attempts: {}",
                    attempts, err
                );
                return Err(anyhow::anyhow!("Telegram API error: {}", err));
            }
            NOTIFICATION_RETRIES_TOTAL
                .with_label_values(&["telegram"])
                .inc();
            warn!(
                "Telegram send failed (attempt {}/{}): {}. Retrying in {}s...",
                attempt,
                attempts,
                err,
                wait.as_secs()
            );
            sleep(wait).await;
        }
    }

    /// Format an incident notification. Messages use HTML markup: every value is
    /// escaped, or a `<` in a title or reason makes Telegram reject the message.
    pub fn format_incident_opened(&self, incident: &IncidentNotification) -> String {
        self.format_alert("🚨 INCIDENT OPENED", incident)
    }

    /// Its severity has gone up
    pub fn format_incident_worse(&self, incident: &IncidentNotification) -> String {
        self.format_alert("⬆️ INCIDENT GOT WORSE", incident)
    }

    fn format_alert(&self, what: &str, incident: &IncidentNotification) -> String {
        let e = html_escape;
        let protocol = match &incident.protocol {
            Some(protocol) => format!("<b>Protocol:</b> {}\n", e(protocol)),
            None => String::new(),
        };
        format!(
            "<b>{what}</b>\n\
            <b>ID:</b> <code>{}</code>\n\
            <b>Title:</b> {}\n\
            <b>Severity:</b> {}\n\
            <b>Entity:</b> {} ({})\n\
            {protocol}\
            <b>Time:</b> {}\n\
            <b>Description:</b> {}",
            e(&incident.id),
            e(&incident.title),
            e(&incident.severity),
            e(&incident.entity_id),
            e(&incident.entity_type),
            incident.timestamp.format("%Y-%m-%d %H:%M:%S UTC"),
            e(incident.description.as_deref().unwrap_or("N/A"))
        )
    }

    /// Format an incident acknowledged notification
    pub fn format_incident_acknowledged(&self, incident: &IncidentNotification) -> String {
        let e = html_escape;
        format!(
            "<b>✋ INCIDENT ACKNOWLEDGED</b>\n\
            <b>ID:</b> <code>{}</code>\n\
            <b>Title:</b> {}\n\
            <b>Acknowledged by:</b> {}\n\
            <b>Reason:</b> {}\n\
            <b>Time:</b> {}",
            e(&incident.id),
            e(&incident.title),
            e(incident.acknowledged_by.as_deref().unwrap_or("unknown")),
            e(incident.acknowledged_reason.as_deref().unwrap_or("N/A")),
            incident.timestamp.format("%Y-%m-%d %H:%M:%S UTC")
        )
    }

    /// Format an incident resolved notification
    pub fn format_incident_resolved(&self, incident: &IncidentNotification) -> String {
        let e = html_escape;
        format!(
            "<b>✅ INCIDENT RESOLVED</b>\n\
            <b>ID:</b> <code>{}</code>\n\
            <b>Title:</b> {}\n\
            <b>Resolved by:</b> {}\n\
            <b>Reason:</b> {}\n\
            <b>Time:</b> {}",
            e(&incident.id),
            e(&incident.title),
            e(incident.resolved_by.as_deref().unwrap_or("auto")),
            e(incident
                .resolved_reason
                .as_deref()
                .unwrap_or("Condition recovered")),
            incident.timestamp.format("%Y-%m-%d %H:%M:%S UTC")
        )
    }

    /// Format an incident closed notification
    pub fn format_incident_closed(&self, incident: &IncidentNotification) -> String {
        let e = html_escape;
        format!(
            "<b>🔒 INCIDENT CLOSED</b>\n\
            <b>ID:</b> <code>{}</code>\n\
            <b>Title:</b> {}\n\
            <b>Closed by:</b> {}\n\
            <b>Reason:</b> {}\n\
            <b>Time:</b> {}",
            e(&incident.id),
            e(&incident.title),
            e(incident.closed_by.as_deref().unwrap_or("unknown")),
            e(incident.closed_reason.as_deref().unwrap_or("N/A")),
            incident.timestamp.format("%Y-%m-%d %H:%M:%S UTC")
        )
    }
}

/// Incident notification data
#[derive(Debug, Clone)]
pub struct IncidentNotification {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub entity_id: String,
    pub entity_type: String,
    pub protocol: Option<String>,
    pub description: Option<String>,
    pub timestamp: DateTime<Utc>,
    pub acknowledged_by: Option<String>,
    pub acknowledged_reason: Option<String>,
    pub resolved_by: Option<String>,
    pub resolved_reason: Option<String>,
    pub closed_by: Option<String>,
    pub closed_reason: Option<String>,
}

/// Notification manager - handles multiple notification channels.
///
/// `notify_*` only format and queue the message: a worker task delivers the queue
/// in order (opened before resolved) with retries, so a slow or rate-limited
/// Telegram never stalls the incident engine or an API request.
pub struct NotificationManager {
    telegram: Option<Arc<TelegramNotifier>>,
    /// Started on the first notification (needs the Tokio runtime).
    queue: OnceLock<mpsc::Sender<String>>,
    // Future: slack, email, webhook, etc.
}

impl NotificationManager {
    pub fn new() -> Self {
        Self {
            telegram: None,
            queue: OnceLock::new(),
        }
    }

    pub fn set_telegram(&mut self, notifier: TelegramNotifier) {
        self.telegram = Some(Arc::new(notifier));
    }

    pub fn telegram_notifier(&self) -> Option<Arc<TelegramNotifier>> {
        self.telegram.clone()
    }

    /// Initialize Telegram notifier from centralized config and notifier config
    pub fn init_telegram(
        &mut self,
        central_config: CentralTelegramConfig,
        notifier_config: TelegramNotifierConfig,
    ) {
        if central_config.is_valid() && notifier_config.enabled {
            let notifier = TelegramNotifier::new(central_config, notifier_config);
            self.telegram = Some(Arc::new(notifier));
        }
    }

    /// Initialize Telegram notifier from environment variables
    pub fn init_telegram_from_env(&mut self) {
        if let Some(central_config) = CentralTelegramConfig::from_env() {
            let notifier = TelegramNotifier::from_central_config(central_config);
            self.telegram = Some(Arc::new(notifier));
        }
    }

    /// Queues a message for the delivery worker; never waits.
    fn enqueue(&self, telegram: &Arc<TelegramNotifier>, kind: &str, text: String) {
        let queue = self.queue.get_or_init(|| {
            let (tx, rx) = mpsc::channel(NOTIFICATION_QUEUE_CAPACITY);
            tokio::spawn(deliver(telegram.clone(), rx));
            tx
        });
        if let Err(e) = queue.try_send(text) {
            NOTIFICATIONS_TOTAL
                .with_label_values(&["telegram", "dropped"])
                .inc();
            let why = match e {
                mpsc::error::TrySendError::Full(_) => "queue full",
                mpsc::error::TrySendError::Closed(_) => "worker stopped",
            };
            error!(
                "Dropping Telegram notification for incident {}: {}",
                kind, why
            );
        }
    }

    pub async fn notify_incident_opened(&self, incident: &IncidentNotification) -> Result<()> {
        if let Some(telegram) = &self.telegram {
            let message = telegram.format_incident_opened(incident);
            self.enqueue(telegram, "opened", message);
        }
        Ok(())
    }

    pub async fn notify_incident_worse(&self, incident: &IncidentNotification) -> Result<()> {
        if let Some(telegram) = &self.telegram {
            let message = telegram.format_incident_worse(incident);
            self.enqueue(telegram, "worse", message);
        }
        Ok(())
    }

    pub async fn notify_incident_acknowledged(
        &self,
        incident: &IncidentNotification,
    ) -> Result<()> {
        if let Some(telegram) = &self.telegram {
            let message = telegram.format_incident_acknowledged(incident);
            self.enqueue(telegram, "acknowledged", message);
        }
        Ok(())
    }

    pub async fn notify_incident_resolved(&self, incident: &IncidentNotification) -> Result<()> {
        if let Some(telegram) = &self.telegram {
            let message = telegram.format_incident_resolved(incident);
            self.enqueue(telegram, "resolved", message);
        }
        Ok(())
    }

    pub async fn notify_incident_closed(&self, incident: &IncidentNotification) -> Result<()> {
        if let Some(telegram) = &self.telegram {
            let message = telegram.format_incident_closed(incident);
            self.enqueue(telegram, "closed", message);
        }
        Ok(())
    }
}

/// Delivers queued notifications one at a time, in order.
async fn deliver(telegram: Arc<TelegramNotifier>, mut queue: mpsc::Receiver<String>) {
    while let Some(text) = queue.recv().await {
        let outcome = match telegram.send_message(&text).await {
            Ok(()) => "sent",
            Err(e) => {
                error!("Telegram notification not delivered: {}", e);
                "failed"
            }
        };
        NOTIFICATIONS_TOTAL
            .with_label_values(&["telegram", outcome])
            .inc();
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
    use crate::telegram_config::TelegramConfig as CentralTelegramConfig;

    #[test]
    fn test_rate_limiter() {
        let mut limiter = RateLimiter::new(10.0);
        let start = limiter.last_refill;
        let after = |ms: u64| start + StdDuration::from_millis(ms);
        for n in 0..10 {
            assert_eq!(limiter.take(start), None, "burst, message {n}");
        }
        // The next token comes after 100 ms
        let wait = limiter.take(start).expect("the bucket is empty");
        assert_eq!(wait.as_millis(), 100);
        let wait = limiter.take(after(60)).expect("not yet");
        assert!((39..=40).contains(&wait.as_millis()), "{wait:?}");
        assert_eq!(limiter.take(after(101)), None);
        assert!(limiter.take(after(101)).is_some(), "only one token came");
        // A long silence does not add up to more than one second of messages
        for n in 0..10 {
            assert_eq!(limiter.take(after(3_600_000)), None, "message {n}");
        }
        assert!(limiter.take(after(3_600_000)).is_some());
    }

    #[tokio::test]
    async fn the_rate_limiter_waits_for_the_next_message() {
        let mut limiter = RateLimiter::new(10.0);
        limiter.tokens = 0.0;
        let start = limiter.last_refill;
        limiter.acquire().await;
        assert!(start.elapsed() >= StdDuration::from_millis(100));
    }

    #[test]
    fn test_telegram_message_serialization() {
        let msg = TelegramMessage {
            chat_id: "12345".to_string(),
            text: "Test message".to_string(),
            parse_mode: "HTML".to_string(),
            disable_web_page_preview: Some(true),
            disable_notification: None,
        };
        let json = serde_json::to_string(&msg).unwrap();
        assert!(json.contains("12345"));
        assert!(json.contains("Test message"));
        assert!(json.contains("HTML"));
    }

    #[test]
    fn test_telegram_notifier_from_central_config() {
        let central_config = CentralTelegramConfig::for_testing();
        let notifier = TelegramNotifier::from_central_config(central_config);
        assert!(notifier.central_config.is_valid());
    }

    #[test]
    fn test_masked_chat_id_hides_all_but_last_four() {
        let mut central = CentralTelegramConfig::for_testing();
        central.chat_id = "-1001234567890".to_string();
        let notifier = TelegramNotifier::from_central_config(central.clone());
        assert_eq!(notifier.masked_chat_id(), "••••••••7890");
        central.chat_id = "42".to_string();
        let notifier = TelegramNotifier::from_central_config(central);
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
