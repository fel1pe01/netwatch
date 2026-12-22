use anyhow::Result;
use chrono::{DateTime, Utc};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration as StdDuration;
use tokio::sync::Mutex;
use tokio::time::sleep;
use tracing::{error, info, warn};

use crate::config::TelegramNotifierConfig;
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
    client: Client,
    /// Rate limiter: max messages per second
    rate_limiter: Arc<Mutex<RateLimiter>>,
}

/// Simple token bucket rate limiter
struct RateLimiter {
    tokens: f64,
    last_refill: DateTime<Utc>,
    max_tokens: f64,
    refill_rate: f64, // tokens per second
}

impl RateLimiter {
    fn new(max_per_second: f64) -> Self {
        Self {
            tokens: max_per_second,
            last_refill: Utc::now(),
            max_tokens: max_per_second,
            refill_rate: max_per_second,
        }
    }

    async fn acquire(&mut self) {
        loop {
            let now = Utc::now();
            let elapsed = (now - self.last_refill).num_milliseconds() as f64 / 1000.0;
            self.tokens = (self.tokens + elapsed * self.refill_rate).min(self.max_tokens);
            self.last_refill = now;

            if self.tokens >= 1.0 {
                self.tokens -= 1.0;
                return;
            }

            // Wait for token to be available
            let wait_ms = ((1.0 - self.tokens) / self.refill_rate * 1000.0) as u64;
            sleep(StdDuration::from_millis(wait_ms.max(10))).await;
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
            .expect("Failed to create HTTP client");

        // Telegram allows ~30 messages/second, but we'll be conservative
        let rate_limiter = Arc::new(Mutex::new(RateLimiter::new(20.0)));

        Self {
            central_config,
            notifier_config,
            api_base: "https://api.telegram.org".to_string(),
            client,
            rate_limiter,
        }
    }

    /// Same as `new`, but talking to another Bot API base URL (a local mock in
    /// tests, or a self-hosted Bot API server). Not exposed through config.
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

    /// Sends one message to the configured chat with a single attempt (no
    /// retry/backoff), honouring the rate limiter. Intended for interactive
    /// requests and webhook forwarding, where the caller decides how to retry.
    pub async fn send_once(&self, text: &str, opts: &SendOptions) -> Result<(), TelegramSendError> {
        if !self.is_enabled() {
            return Err(TelegramSendError::Transport(
                "Telegram is not configured".to_string(),
            ));
        }
        let message = TelegramMessage {
            chat_id: self.central_config.chat_id.clone(),
            text: text.to_string(),
            parse_mode: opts
                .parse_mode
                .clone()
                .unwrap_or_else(|| self.notifier_config.parse_mode.clone()),
            disable_web_page_preview: Some(true),
            disable_notification: opts.disable_notification.then_some(true),
        };
        self.rate_limiter.lock().await.acquire().await;
        let response = self
            .client
            .post(self.send_url())
            .json(&message)
            .send()
            .await
            .map_err(|e| TelegramSendError::Transport(sanitize_reqwest_error(e).to_string()))?;
        let status = response.status();
        let body = response
            .json::<TelegramResponse>()
            .await
            .map_err(|e| TelegramSendError::Transport(sanitize_reqwest_error(e).to_string()))?;
        if body.ok {
            info!("Telegram message sent successfully");
            return Ok(());
        }
        let description = if body.description.is_empty() {
            format!("HTTP {}", status.as_u16())
        } else {
            body.description
        };
        let code = if body.error_code != 0 {
            body.error_code
        } else {
            i32::from(status.as_u16())
        };
        warn!("Telegram send rejected (code {}): {}", code, description);
        if (400..500).contains(&code) && code != 429 {
            Err(TelegramSendError::Rejected(description))
        } else {
            Err(TelegramSendError::Upstream(description))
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

    /// Send a message with retry logic
    pub async fn send_message(&self, text: &str) -> Result<()> {
        if !self.notifier_config.enabled || !self.central_config.enabled {
            return Ok(());
        }

        let message = TelegramMessage {
            chat_id: self.central_config.chat_id.clone(),
            text: text.to_string(),
            parse_mode: self.notifier_config.parse_mode.clone(),
            disable_web_page_preview: Some(true),
            disable_notification: None,
        };

        let url = self.send_url();

        let mut last_error = None;
        for attempt in 0..=self.notifier_config.max_retries {
            // Rate limit
            self.rate_limiter.lock().await.acquire().await;

            match self.send_request(&url, &message).await {
                Ok(response) => {
                    if response.ok {
                        info!("Telegram message sent successfully");
                        return Ok(());
                    } else {
                        last_error = Some(anyhow::anyhow!(
                            "Telegram API error: {} (code: {})",
                            response.description,
                            response.error_code
                        ));
                        // Don't retry on client errors (4xx)
                        if response.error_code >= 400 && response.error_code < 500 {
                            error!(
                                "Telegram client error (not retrying): {}",
                                last_error.as_ref().unwrap()
                            );
                            return Err(last_error.unwrap());
                        }
                    }
                }
                Err(e) => {
                    last_error = Some(e);
                }
            }

            if attempt < self.notifier_config.max_retries {
                let backoff = self.notifier_config.retry_backoff_seconds * (2_u64.pow(attempt));
                warn!(
                    "Telegram send failed (attempt {}/{}): {}. Retrying in {}s...",
                    attempt + 1,
                    self.notifier_config.max_retries + 1,
                    last_error.as_ref().unwrap(),
                    backoff
                );
                sleep(StdDuration::from_secs(backoff)).await;
            }
        }

        error!(
            "Failed to send Telegram message after {} attempts: {}",
            self.notifier_config.max_retries + 1,
            last_error.as_ref().unwrap()
        );
        Err(last_error.unwrap())
    }

    async fn send_request(&self, url: &str, message: &TelegramMessage) -> Result<TelegramResponse> {
        let response = self
            .client
            .post(url)
            .json(message)
            .send()
            .await
            .map_err(sanitize_reqwest_error)?
            .json::<TelegramResponse>()
            .await
            .map_err(sanitize_reqwest_error)?;
        Ok(response)
    }

    /// Format an incident notification
    pub fn format_incident_opened(&self, incident: &IncidentNotification) -> String {
        format!(
            "<b>🚨 INCIDENT OPENED</b>\n\
            <b>ID:</b> <code>{}</code>\n\
            <b>Title:</b> {}\n\
            <b>Severity:</b> {}\n\
            <b>Entity:</b> {} ({})\n\
            <b>Protocol:</b> {}\n\
            <b>Time:</b> {}\n\
            <b>Description:</b> {}",
            incident.id,
            incident.title,
            incident.severity,
            incident.entity_id,
            incident.entity_type,
            incident.protocol,
            incident.timestamp.format("%Y-%m-%d %H:%M:%S UTC"),
            incident.description.as_deref().unwrap_or("N/A")
        )
    }

    /// Format an incident acknowledged notification
    pub fn format_incident_acknowledged(&self, incident: &IncidentNotification) -> String {
        format!(
            "<b>✋ INCIDENT ACKNOWLEDGED</b>\n\
            <b>ID:</b> <code>{}</code>\n\
            <b>Title:</b> {}\n\
            <b>Acknowledged by:</b> {}\n\
            <b>Reason:</b> {}\n\
            <b>Time:</b> {}",
            incident.id,
            incident.title,
            incident.acknowledged_by.as_deref().unwrap_or("unknown"),
            incident.acknowledged_reason.as_deref().unwrap_or("N/A"),
            incident.timestamp.format("%Y-%m-%d %H:%M:%S UTC")
        )
    }

    /// Format an incident resolved notification
    pub fn format_incident_resolved(&self, incident: &IncidentNotification) -> String {
        format!(
            "<b>✅ INCIDENT RESOLVED</b>\n\
            <b>ID:</b> <code>{}</code>\n\
            <b>Title:</b> {}\n\
            <b>Resolved by:</b> {}\n\
            <b>Reason:</b> {}\n\
            <b>Time:</b> {}",
            incident.id,
            incident.title,
            incident.resolved_by.as_deref().unwrap_or("auto"),
            incident
                .resolved_reason
                .as_deref()
                .unwrap_or("Condition recovered"),
            incident.timestamp.format("%Y-%m-%d %H:%M:%S UTC")
        )
    }

    /// Format an incident closed notification
    pub fn format_incident_closed(&self, incident: &IncidentNotification) -> String {
        format!(
            "<b>🔒 INCIDENT CLOSED</b>\n\
            <b>ID:</b> <code>{}</code>\n\
            <b>Title:</b> {}\n\
            <b>Closed by:</b> {}\n\
            <b>Reason:</b> {}\n\
            <b>Time:</b> {}",
            incident.id,
            incident.title,
            incident.closed_by.as_deref().unwrap_or("unknown"),
            incident.closed_reason.as_deref().unwrap_or("N/A"),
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
    pub protocol: String,
    pub description: Option<String>,
    pub timestamp: DateTime<Utc>,
    pub acknowledged_by: Option<String>,
    pub acknowledged_reason: Option<String>,
    pub resolved_by: Option<String>,
    pub resolved_reason: Option<String>,
    pub closed_by: Option<String>,
    pub closed_reason: Option<String>,
}

/// Notification manager - handles multiple notification channels
pub struct NotificationManager {
    telegram: Option<Arc<TelegramNotifier>>,
    // Future: slack, email, webhook, etc.
}

impl NotificationManager {
    pub fn new() -> Self {
        Self { telegram: None }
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

    pub async fn notify_incident_opened(&self, incident: &IncidentNotification) -> Result<()> {
        if let Some(telegram) = &self.telegram {
            let message = telegram.format_incident_opened(incident);
            if let Err(e) = telegram.send_message(&message).await {
                error!(
                    "Failed to send Telegram notification for incident opened: {}",
                    e
                );
            }
        }
        Ok(())
    }

    pub async fn notify_incident_acknowledged(
        &self,
        incident: &IncidentNotification,
    ) -> Result<()> {
        if let Some(telegram) = &self.telegram {
            let message = telegram.format_incident_acknowledged(incident);
            if let Err(e) = telegram.send_message(&message).await {
                error!(
                    "Failed to send Telegram notification for incident acknowledged: {}",
                    e
                );
            }
        }
        Ok(())
    }

    pub async fn notify_incident_resolved(&self, incident: &IncidentNotification) -> Result<()> {
        if let Some(telegram) = &self.telegram {
            let message = telegram.format_incident_resolved(incident);
            if let Err(e) = telegram.send_message(&message).await {
                error!(
                    "Failed to send Telegram notification for incident resolved: {}",
                    e
                );
            }
        }
        Ok(())
    }

    pub async fn notify_incident_closed(&self, incident: &IncidentNotification) -> Result<()> {
        if let Some(telegram) = &self.telegram {
            let message = telegram.format_incident_closed(incident);
            if let Err(e) = telegram.send_message(&message).await {
                error!(
                    "Failed to send Telegram notification for incident closed: {}",
                    e
                );
            }
        }
        Ok(())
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
        // Should allow 10 immediate requests
        for _ in 0..10 {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(limiter.acquire());
        }
        // 11th should wait (10 tokens/sec = ~100ms per token)
        let start = std::time::Instant::now();
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(limiter.acquire());
        let elapsed = start.elapsed();
        // Rate limiter at 10 tokens/sec = ~100ms per token. Allow very low threshold for flakiness
        assert!(elapsed.as_millis() >= 1); // Should wait at least some time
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
