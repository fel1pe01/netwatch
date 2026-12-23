use crate::config::TelegramBotConfig;
use crate::incidents::{Incident, IncidentStore};
use crate::metrics::AppMetrics;
use crate::storage::{
    get_check_results, get_devices, get_events, get_interfaces, get_routes, CheckResult,
    CheckResultsFilter, DeviceRow, DevicesFilter, EventV2, EventsFilter, InterfaceRow,
    InterfacesFilter, RouteRow, RoutesFilter, Storage,
};
use anyhow::{Context, Result};
use dashmap::DashMap;
use once_cell::sync::OnceCell;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

pub const TELEGRAM_API_BASE: &str = "https://api.telegram.org";

/// Sanitized error that never contains URLs with tokens
#[derive(Debug)]
pub struct SanitizedError(pub String);

impl std::fmt::Display for SanitizedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for SanitizedError {}

/// Convert a reqwest error to a sanitized error without URL
pub fn sanitize_reqwest_error(e: reqwest::Error) -> SanitizedError {
    SanitizedError(e.without_url().to_string())
}

/// Convert any error to sanitized form - for non-reqwest errors, just use the message
pub fn sanitize_any_error(e: &anyhow::Error) -> SanitizedError {
    // Check if the error chain contains a reqwest error
    let mut current: &dyn std::error::Error = e.as_ref();
    loop {
        if let Some(reqwest_err) = current.downcast_ref::<reqwest::Error>() {
            // Use without_url() via owned conversion - we can't call it on a ref,
            // so we use the string representation and sanitize via string replacement
            // as a fallback (the token should not be in the error message unless it's in the URL)
            return SanitizedError(sanitize_error_string(reqwest_err.to_string()));
        }
        if let Some(source) = current.source() {
            current = source;
        } else {
            break;
        }
    }
    // No reqwest error in chain, use the display message
    SanitizedError(sanitize_error_string(e.to_string()))
}

/// Sanitize a string that might contain a bot token in URLs
pub fn sanitize_error_string(s: String) -> String {
    // Try to get the token from env to sanitize it
    if let Ok(token) = std::env::var("TELEGRAM_BOT_TOKEN") {
        if !token.is_empty() {
            return s
                .replace(&format!("bot{}", token), "bot<REDACTED>")
                .replace(&token, "<REDACTED>");
        }
    }
    s
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TelegramUser {
    id: i64,
    is_bot: bool,
    first_name: String,
    last_name: Option<String>,
    username: Option<String>,
    language_code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TelegramChat {
    id: i64,
    #[serde(rename = "type")]
    chat_type: String,
    title: Option<String>,
    username: Option<String>,
    first_name: Option<String>,
    last_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TelegramMessage {
    message_id: i64,
    from: Option<TelegramUser>,
    chat: TelegramChat,
    date: i64,
    text: Option<String>,
    entities: Option<Vec<TelegramEntity>>,
    #[serde(rename = "sender_chat")]
    sender_chat: Option<TelegramChat>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TelegramEntity {
    #[serde(rename = "type")]
    entity_type: String,
    offset: i64,
    length: i64,
    url: Option<String>,
    user: Option<TelegramUser>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GetUpdatesResponse {
    ok: bool,
    result: Vec<TelegramUpdate>,
    #[serde(rename = "error_code")]
    error_code: Option<i32>,
    description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TelegramUpdate {
    update_id: i64,
    message: Option<TelegramMessage>,
    edited_message: Option<TelegramMessage>,
    channel_post: Option<TelegramMessage>,
    edited_channel_post: Option<TelegramMessage>,
    callback_query: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SendMessageRequest {
    chat_id: i64,
    text: String,
    parse_mode: String,
    disable_web_page_preview: bool,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SendMessageResponse {
    ok: bool,
    result: Option<TelegramMessage>,
    #[serde(rename = "error_code")]
    error_code: Option<i32>,
    description: Option<String>,
}

struct TokenBucket {
    capacity: u32,
    tokens: Mutex<f64>,
    refill_rate_per_sec: f64,
    last_refill: Mutex<Instant>,
}

impl TokenBucket {
    fn new(capacity: u32, refill_rate_per_minute: u32) -> Self {
        Self {
            capacity,
            tokens: Mutex::new(capacity as f64),
            refill_rate_per_sec: refill_rate_per_minute as f64 / 60.0,
            last_refill: Mutex::new(Instant::now()),
        }
    }

    fn try_take(&self, tokens: u32) -> bool {
        // A poisoned lock still holds a valid count and instant: keep using them.
        let mut tokens_guard = self.tokens.lock().unwrap_or_else(PoisonError::into_inner);
        let mut last_refill_guard = self
            .last_refill
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        let elapsed = now.duration_since(*last_refill_guard).as_secs_f64();
        *tokens_guard =
            (*tokens_guard + elapsed * self.refill_rate_per_sec).min(self.capacity as f64);
        *last_refill_guard = now;

        if *tokens_guard >= tokens as f64 {
            *tokens_guard -= tokens as f64;
            true
        } else {
            false
        }
    }
}

pub struct RateLimiter {
    per_user: DashMap<i64, TokenBucket>,
    per_chat: TokenBucket,
    max_per_user_per_minute: u32,
    #[allow(dead_code)]
    max_per_chat_per_minute: u32,
}

impl RateLimiter {
    pub fn new(max_per_user_per_minute: u32, max_per_chat_per_minute: u32) -> Self {
        Self {
            per_user: DashMap::new(),
            per_chat: TokenBucket::new(max_per_chat_per_minute, max_per_chat_per_minute),
            max_per_user_per_minute,
            max_per_chat_per_minute,
        }
    }

    pub fn check_user(&self, user_id: i64) -> bool {
        let bucket = self.per_user.entry(user_id).or_insert_with(|| {
            TokenBucket::new(self.max_per_user_per_minute, self.max_per_user_per_minute)
        });
        bucket.try_take(1)
    }

    pub fn check_chat(&self) -> bool {
        self.per_chat.try_take(1)
    }
}

#[derive(Debug, Clone)]
struct CommandMetrics {
    auth_denied: prometheus::IntCounter,
    commands_total: prometheus::IntCounterVec,
}

impl CommandMetrics {
    fn new() -> Result<Self> {
        static AUTH_DENIED: OnceCell<prometheus::IntCounter> = OnceCell::new();
        static COMMANDS_TOTAL: OnceCell<prometheus::IntCounterVec> = OnceCell::new();

        let auth_denied = AUTH_DENIED
            .get_or_try_init(|| {
                prometheus::register_int_counter!(
                    "telegram_auth_denied_total",
                    "Total number of unauthorized command attempts"
                )
            })?
            .clone();

        let commands_total = COMMANDS_TOTAL
            .get_or_try_init(|| {
                prometheus::register_int_counter_vec!(
                    "telegram_commands_total",
                    "Total number of commands processed by command name",
                    &["command"]
                )
            })?
            .clone();

        Ok(Self {
            auth_denied,
            commands_total,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CheckStateFilter {
    Up,
    Down,
}

/// Sleeps for `duration` unless `shutdown` fires first; true if it fired.
async fn sleep_or_shutdown(shutdown: &CancellationToken, duration: Duration) -> bool {
    tokio::select! {
        _ = shutdown.cancelled() => true,
        _ = tokio::time::sleep(duration) => false,
    }
}

pub struct TelegramBot {
    storage: Arc<Storage>,
    incident_store: Arc<IncidentStore>,
    app_metrics: Arc<AppMetrics>,
    config: TelegramBotConfig,
    client: Client,
    /// `TELEGRAM_API_BASE`, except in tests (`with_base_url`).
    api_base: String,
    shutdown: CancellationToken,
    pub rate_limiter: Arc<RateLimiter>,
    command_semaphore: Arc<Semaphore>,
    metrics: CommandMetrics,
    pub allowed_user_ids: Vec<i64>,
    pub target_chat_id: i64,
    bot_username: Option<String>,
}

impl TelegramBot {
    pub fn new(
        storage: Arc<Storage>,
        incident_store: Arc<IncidentStore>,
        app_metrics: Arc<AppMetrics>,
        config: TelegramBotConfig,
        shutdown: CancellationToken,
    ) -> Result<Self> {
        let client = Client::builder()
            .timeout(Duration::from_secs(config.command_timeout_seconds))
            .build()
            .context("Failed to create HTTP client")?;

        let allowed_user_ids = Self::parse_allowed_users(&config.allowed_user_ids)?;
        let target_chat_id = config
            .chat_id
            .parse::<i64>()
            .context("Invalid TELEGRAM_CHAT_ID")?;

        let rate_limiter = Arc::new(RateLimiter::new(
            config.per_user_rate_limit,
            config.per_chat_rate_limit,
        ));

        let command_semaphore = Arc::new(Semaphore::new(config.max_concurrent_commands as usize));

        let metrics = CommandMetrics::new()?;

        Ok(Self {
            storage,
            incident_store,
            app_metrics,
            config,
            client,
            api_base: TELEGRAM_API_BASE.to_string(),
            shutdown,
            rate_limiter,
            command_semaphore,
            metrics,
            allowed_user_ids,
            target_chat_id,
            bot_username: None,
        })
    }

    /// Same as `new`, but the Bot API calls go to `base_url` (a mock server).
    /// It used to ignore `base_url`, so the tests talked to the real API.
    pub fn with_base_url(
        base_url: String,
        storage: Arc<Storage>,
        incident_store: Arc<IncidentStore>,
        app_metrics: Arc<AppMetrics>,
        config: TelegramBotConfig,
        shutdown: CancellationToken,
    ) -> Result<Self> {
        // This constructor is ONLY for testing. Production code must use new().
        let mut bot = Self::new(storage, incident_store, app_metrics, config, shutdown)?;
        bot.api_base = base_url.trim_end_matches('/').to_string();
        Ok(bot)
    }

    fn parse_allowed_users(env_var: &Option<String>) -> Result<Vec<i64>> {
        let Some(var) = env_var else {
            return Ok(Vec::new());
        };
        let mut ids = Vec::new();
        let mut invalid_count = 0;
        for part in var.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            match trimmed.parse::<i64>() {
                Ok(id) => ids.push(id),
                Err(_) => invalid_count += 1,
            }
        }
        if invalid_count > 0 {
            warn!(
                "telegram: discarded {} invalid user_id entries from TELEGRAM_ALLOWED_USER_IDS",
                invalid_count
            );
        }
        Ok(ids)
    }

    pub async fn run(&mut self) -> Result<()> {
        if !self.config.commands_enabled {
            info!("telegram: commands disabled (commands_enabled=false or empty allowlist)");
            return Ok(());
        }

        if self.allowed_user_ids.is_empty() {
            warn!("telegram: commands_enabled=true but TELEGRAM_ALLOWED_USER_IDS is empty or invalid; commands will not work (fail-closed)");
            return Ok(());
        }

        // Every wait below also watches the shutdown token, so stopping never
        // waits for a request or a backoff to finish.
        let shutdown = self.shutdown.clone();

        // Fetch bot info to get username for @botname suffix handling
        tokio::select! {
            _ = shutdown.cancelled() => {
                info!("telegram: shutdown signal received before polling started");
                return Ok(());
            }
            result = self.fetch_bot_username() => {
                if let Err(e) = result {
                    warn!(
                        "telegram: failed to fetch bot username: {}",
                        sanitize_any_error(&e)
                    );
                }
            }
        }

        info!(
            "telegram: starting long-polling for commands (allowed users: {})",
            self.allowed_user_ids.len()
        );

        let mut offset: Option<i64> = None;
        let mut consecutive_errors = 0;
        let mut webhook_logged = false;

        loop {
            tokio::select! {
                _ = shutdown.cancelled() => {
                    info!("telegram: shutdown signal received, stopping polling");
                    break;
                }
                result = self.get_updates(offset) => {
                    match result {
                        Ok(updates) => {
                            consecutive_errors = 0;
                            webhook_logged = false;
                            for update in updates {
                                offset = Some(update.update_id + 1);
                                if let Err(e) = self.process_update(update).await {
                                    error!("telegram: error processing update: {}", sanitize_any_error(&e));
                                }
                            }
                        }
                        Err(e) => {
                            consecutive_errors += 1;
                            let error_msg = sanitize_any_error(&e).to_string();
                            if error_msg.contains("409") || error_msg.contains("Conflict") {
                                if !webhook_logged {
                                    error!("telegram: getUpdates failed with 409 Conflict - another process may be using the same token via webhook or getUpdates. Resolve by: 1) deleting the webhook with deleteWebhook, 2) stopping the other process, or 3) using a different token. Backing off for 60s.");
                                    webhook_logged = true;
                                }
                                if sleep_or_shutdown(&shutdown, Duration::from_secs(60)).await {
                                    break;
                                }
                            } else {
                                let backoff = Duration::from_secs(2_u64.pow(consecutive_errors.min(6)));
                                warn!("telegram: getUpdates error (attempt {}): {}. Backing off for {:?}", consecutive_errors, error_msg, backoff);
                                if sleep_or_shutdown(&shutdown, backoff).await {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }

        Ok(())
    }

    async fn fetch_bot_username(&mut self) -> Result<()> {
        let url = format!("{}/bot{}/getMe", self.api_base, self.config.bot_token);
        let resp = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(sanitize_reqwest_error)?;
        let json: serde_json::Value = resp.json().await.map_err(sanitize_reqwest_error)?;
        if let Some(username) = json["result"]["username"].as_str() {
            self.bot_username = Some(username.to_string());
            debug!("telegram: bot username: @{}", username);
        }
        Ok(())
    }

    async fn get_updates(&self, offset: Option<i64>) -> Result<Vec<TelegramUpdate>> {
        let url = format!("{}/bot{}/getUpdates", self.api_base, self.config.bot_token);
        let mut params = vec![
            ("timeout", self.config.polling_timeout_seconds.to_string()),
            ("allowed_updates", r#"["message"]"#.to_string()),
        ];
        if let Some(off) = offset {
            params.push(("offset", off.to_string()));
        }
        let url = reqwest::Url::parse_with_params(&url, &params)?;

        let resp = self
            .client
            .get(url)
            .send()
            .await
            .map_err(sanitize_reqwest_error)?;
        let status = resp.status();
        let text = resp.text().await.map_err(sanitize_reqwest_error)?;

        if !status.is_success() {
            return Err(SanitizedError(format!("HTTP {}", status)).into());
        }

        let parsed: GetUpdatesResponse = serde_json::from_str(&text)?;
        if !parsed.ok {
            return Err(SanitizedError(format!(
                "Telegram API error: {}",
                parsed.description.unwrap_or_default()
            ))
            .into());
        }
        Ok(parsed.result)
    }

    async fn process_update(&self, update: TelegramUpdate) -> Result<()> {
        let message = match update.message {
            Some(m) => m,
            None => return Ok(()), // Ignore edited_message, channel_post, callback_query
        };

        // Ignore messages from channels (sender_chat present)
        if message.sender_chat.is_some() {
            return Ok(());
        }

        let from = match message.from {
            Some(f) => f,
            None => return Ok(()),
        };

        let chat_id = message.chat.id;
        let text = match message.text {
            Some(t) => t,
            None => return Ok(()),
        };

        // Check chat ID matches configured chat
        if chat_id != self.target_chat_id {
            debug!(
                "telegram: ignoring message from chat {} (expected {})",
                chat_id, self.target_chat_id
            );
            return Ok(());
        }

        // Check user authorization
        if !self.allowed_user_ids.contains(&from.id) {
            self.metrics.auth_denied.inc();
            debug!("telegram: unauthorized user {} attempted command", from.id);
            return Ok(());
        }

        // Rate limit per user
        if !self.rate_limiter.check_user(from.id) {
            debug!("telegram: rate limit exceeded for user {}", from.id);
            // Silently drop - don't respond to avoid revealing bot
            return Ok(());
        }

        // Parse command
        let (cmd, args) = Self::parse_command(&text, self.bot_username.as_deref());
        let Some(cmd) = cmd else {
            return Ok(()); // Not a command
        };

        // Acquire semaphore for concurrent command limit
        let _permit = match self.command_semaphore.acquire().await {
            Ok(p) => p,
            Err(_) => return Ok(()), // Shutdown
        };

        // Check chat rate limit (shared with notifier)
        if !self.rate_limiter.check_chat() {
            self.send_message(chat_id, "⚠️ Rate limit exceeded. Please wait.")
                .await?;
            return Ok(());
        }

        info!("telegram: cmd=/{} user={}", cmd, from.id);

        // Dispatch command with timeout
        let result = tokio::time::timeout(
            Duration::from_secs(self.config.command_timeout_seconds),
            self.dispatch_command(chat_id, &cmd, &args),
        )
        .await;

        // Whitelist of known commands for logging/metrics
        const KNOWN_COMMANDS: &[&str] = &[
            "start",
            "help",
            "status",
            "hosts",
            "interfaces",
            "routes",
            "checks",
            "events",
            "incidents",
            "metrics",
        ];
        let log_cmd = if KNOWN_COMMANDS.contains(&cmd.as_str()) {
            cmd.as_str()
        } else {
            "unknown"
        };

        match result {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                error!(
                    "telegram: command /{} failed: {}",
                    log_cmd,
                    sanitize_any_error(&e)
                );
                let _ = self
                    .send_message(chat_id, "❌ Error interno, revisa los logs")
                    .await;
            }
            Err(_) => {
                error!("telegram: command /{} timed out", log_cmd);
                let _ = self.send_message(chat_id, "⏱️ Command timed out").await;
            }
        }

        Ok(())
    }

    pub fn parse_command(text: &str, bot_username: Option<&str>) -> (Option<String>, Vec<String>) {
        let text = text.trim();
        if !text.starts_with('/') {
            return (None, Vec::new());
        }
        let parts: Vec<&str> = text.split_whitespace().collect();
        if parts.is_empty() {
            return (None, Vec::new());
        }
        let cmd_part = parts[0];
        let cmd = if let Some(at_pos) = cmd_part.find('@') {
            let (cmd_name, suffix) = cmd_part.split_at(at_pos);
            if let Some(bot_user) = bot_username {
                if suffix == format!("@{}", bot_user) {
                    cmd_name.to_string()
                } else {
                    return (None, Vec::new()); // Command for another bot
                }
            } else {
                cmd_name.to_string()
            }
        } else {
            cmd_part.to_string()
        };
        let args = parts[1..].iter().map(|s| s.to_string()).collect();
        (Some(cmd.trim_start_matches('/').to_string()), args)
    }

    async fn dispatch_command(&self, chat_id: i64, cmd: &str, args: &[String]) -> Result<()> {
        // Use sanitized command name for metrics (whitelist + unknown)
        const KNOWN_COMMANDS: &[&str] = &[
            "start",
            "help",
            "status",
            "hosts",
            "interfaces",
            "routes",
            "checks",
            "events",
            "incidents",
            "metrics",
        ];
        let metric_cmd = if KNOWN_COMMANDS.contains(&cmd) {
            cmd
        } else {
            "unknown"
        };
        self.metrics
            .commands_total
            .with_label_values(&[metric_cmd])
            .inc();

        match cmd {
            "start" | "help" => self.cmd_help(chat_id).await,
            "status" => self.cmd_status(chat_id).await,
            "hosts" => self.cmd_hosts(chat_id, args).await,
            "interfaces" => self.cmd_interfaces(chat_id, args).await,
            "routes" => self.cmd_routes(chat_id, args).await,
            "checks" => self.cmd_checks(chat_id, args).await,
            "events" => self.cmd_events(chat_id, args).await,
            "incidents" => self.cmd_incidents(chat_id, args).await,
            "metrics" => self.cmd_metrics(chat_id).await,
            _ => {
                self.send_message(
                    chat_id,
                    &format!(
                        "❓ Unknown command: /{}. Use /help for list.",
                        html_escape(cmd)
                    ),
                )
                .await
            }
        }
    }

    async fn send_message(&self, chat_id: i64, text: &str) -> Result<()> {
        let truncated = Self::truncate_html(text, 4096);
        let req = SendMessageRequest {
            chat_id,
            text: truncated,
            parse_mode: "HTML".to_string(),
            disable_web_page_preview: true,
        };
        let url = format!("{}/bot{}/sendMessage", self.api_base, self.config.bot_token);
        let resp = self
            .client
            .post(&url)
            .json(&req)
            .send()
            .await
            .map_err(sanitize_reqwest_error)?;
        let status = resp.status();
        let _text = resp.text().await.map_err(sanitize_reqwest_error)?;
        if !status.is_success() {
            // Don't include the response body which might contain sensitive info
            return Err(SanitizedError(format!("Failed to send message: HTTP {}", status)).into());
        }
        Ok(())
    }

    pub fn truncate_html(text: &str, max_len: usize) -> String {
        if text.len() <= max_len {
            return text.to_string();
        }
        // Find a safe truncation point - prefer end of line or end of </pre>
        let truncated = &text[..max_len.saturating_sub(50)]; // Leave room for suffix
        let mut result = truncated.to_string();

        // Try to close any open <pre> tag
        let open_pre = result.matches("<pre>").count();
        let close_pre = result.matches("</pre>").count();
        if open_pre > close_pre {
            result.push_str("</pre>");
        }

        result.push_str("\n… (truncated)");
        result
    }

    // --- Command implementations ---

    async fn cmd_help(&self, chat_id: i64) -> Result<()> {
        let text = r#"<b>Netwatch Bot Commands</b>
/start - Show this help
/help - Show this help
/status - Agent status (uptime, version, DB)
/hosts [N] - List hosts (devices), max N rows
/interfaces [N] - List interfaces, max N rows
/routes [N] - List routes, max N rows
/checks [N] [up|down] - Recent check results
/events [N] - Recent events
/incidents [open|all] [N] - Incidents
/metrics - Key metrics summary"#;
        self.send_message(chat_id, text).await
    }

    async fn cmd_status(&self, chat_id: i64) -> Result<()> {
        let uptime_secs = self.app_metrics.start_time.elapsed().as_secs();
        let version = env!("CARGO_PKG_VERSION");
        let db_ok = self.storage.connect_test().await.is_ok();

        let text = format!(
            r#"<b>Netwatch Status</b>
<b>Version:</b> {}
<b>Uptime:</b> {}s
<b>Database:</b> {}
<b>Config:</b> commands_enabled={}, allowed_users={}"#,
            html_escape(version),
            uptime_secs,
            if db_ok { "✅ accessible" } else { "❌ error" },
            self.config.commands_enabled,
            self.allowed_user_ids.len()
        );
        self.send_message(chat_id, &text).await
    }

    async fn cmd_hosts(&self, chat_id: i64, args: &[String]) -> Result<()> {
        let limit = Self::parse_limit(args, 0, self.config.max_rows)?;
        let filter = DevicesFilter {
            limit: limit as i64,
            offset: 0,
            ..Default::default()
        };
        let resp = get_devices(&self.storage.pool, filter).await?;
        self.send_paginated(
            chat_id,
            "Hosts",
            resp.items,
            resp.total,
            limit,
            |d: &DeviceRow| {
                format!(
                    "{} | {} | {} | {} | {}",
                    html_escape(&d.id),
                    html_escape(d.hostname.as_deref().unwrap_or("")),
                    html_escape(d.ip.as_deref().unwrap_or("")),
                    html_escape(d.device_type.as_deref().unwrap_or("")),
                    html_escape(d.source.as_deref().unwrap_or(""))
                )
            },
        )
        .await
    }

    async fn cmd_interfaces(&self, chat_id: i64, args: &[String]) -> Result<()> {
        let limit = Self::parse_limit(args, 0, self.config.max_rows)?;
        let filter = InterfacesFilter {
            limit: limit as i64,
            offset: 0,
            present: Some(true),
            ..Default::default()
        };
        let resp = get_interfaces(&self.storage.pool, filter, 86400).await?;
        self.send_paginated(
            chat_id,
            "Interfaces",
            resp.items,
            resp.total,
            limit,
            |i: &InterfaceRow| {
                format!(
                    "{} | {} | {} | {} | {}",
                    html_escape(&i.device_id),
                    html_escape(i.name.as_deref().unwrap_or("")),
                    html_escape(i.state.as_deref().unwrap_or("")),
                    i.mtu.map_or("".to_string(), |m| m.to_string()),
                    html_escape(i.source.as_deref().unwrap_or(""))
                )
            },
        )
        .await
    }

    async fn cmd_routes(&self, chat_id: i64, args: &[String]) -> Result<()> {
        let limit = Self::parse_limit(args, 0, self.config.max_rows)?;
        let filter = RoutesFilter {
            limit: limit as i64,
            offset: 0,
            present: Some(true),
            ..Default::default()
        };
        let resp = get_routes(&self.storage.pool, filter, 86400).await?;
        self.send_paginated(
            chat_id,
            "Routes",
            resp.items,
            resp.total,
            limit,
            |r: &RouteRow| {
                format!(
                    "{} | {} | {} | {}",
                    html_escape(&r.destination),
                    r.gateway.as_deref().unwrap_or("direct"),
                    html_escape(&r.interface),
                    r.metric.unwrap_or(0)
                )
            },
        )
        .await
    }

    async fn cmd_checks(&self, chat_id: i64, args: &[String]) -> Result<()> {
        let (limit, state_filter) = Self::parse_checks_args(args, self.config.max_rows)?;
        let filter = CheckResultsFilter {
            limit: limit as i64,
            offset: 0,
            ..Default::default()
        };
        let resp = get_check_results(&self.storage.pool, filter).await?;
        let items: Vec<CheckResult> = resp
            .items
            .into_iter()
            .filter(|c| {
                state_filter.is_none_or(|sf| match sf {
                    CheckStateFilter::Up => c.success,
                    CheckStateFilter::Down => !c.success,
                })
            })
            .collect();
        let total = items.len() as i64;
        self.send_paginated(chat_id, "Checks", items, total, limit, |c: &CheckResult| {
            let status = if c.success { "up" } else { "down" };
            format!(
                "{} | {} | {} | {:.3}s",
                html_escape(&c.target), // target is the check name/target
                html_escape(&c.target),
                html_escape(status),
                c.latency_ms.unwrap_or(0) as f64 / 1000.0
            )
        })
        .await
    }

    async fn cmd_events(&self, chat_id: i64, args: &[String]) -> Result<()> {
        let limit = Self::parse_limit(args, 0, self.config.max_rows)?;
        let filter = EventsFilter {
            limit: limit as i64,
            offset: 0,
            ..Default::default()
        };
        let resp = get_events(&self.storage.pool, filter).await?;
        self.send_paginated(
            chat_id,
            "Events",
            resp.items,
            resp.total,
            limit,
            |e: &EventV2| {
                format!(
                    "{} | {} | {} | {}",
                    html_escape(&e.event_type),
                    html_escape(&e.entity_type),
                    html_escape(&e.entity_id),
                    e.event_ts.format("%Y-%m-%d %H:%M:%S")
                )
            },
        )
        .await
    }

    async fn cmd_incidents(&self, chat_id: i64, args: &[String]) -> Result<()> {
        let (limit, open_only) = Self::parse_incidents_args(args, self.config.max_rows)?;
        let incidents = if open_only {
            self.incident_store.list_open().await?
        } else {
            self.incident_store.list_all(limit, 0).await?
        };
        let total = incidents.len() as i64;
        self.send_paginated(
            chat_id,
            "Incidents",
            incidents,
            total,
            limit,
            |i: &Incident| {
                format!(
                    "{} | {} | {} | {} | {}",
                    html_escape(&i.id),
                    html_escape(&i.title),
                    html_escape(i.severity.to_string()),
                    html_escape(&i.state.to_string()),
                    i.created_at.format("%Y-%m-%d %H:%M:%S")
                )
            },
        )
        .await
    }

    async fn cmd_metrics(&self, chat_id: i64) -> Result<()> {
        // Gather key metrics from Prometheus registry
        let registry = prometheus::default_registry();
        let encoder = prometheus::TextEncoder::new();
        let metric_families = registry.gather();
        let mut buffer = String::new();
        encoder
            .encode_utf8(&metric_families, &mut buffer)
            .context("failed to encode metrics")?;
        let metrics_text = buffer;

        // Extract key metrics
        let mut summary = String::from("<b>Key Metrics Summary</b>\n<pre>");
        let mut found_any = false;

        for line in metrics_text.lines() {
            if line.starts_with('#') || line.trim().is_empty() {
                continue;
            }
            if Self::is_key_metric(line)
                || line.starts_with("netwatch_health_checks_total{protocol=")
            {
                summary.push_str(&format!("{}\n", html_escape(line)));
                found_any = true;
            }
        }

        if !found_any {
            summary.push_str("No metrics available yet");
        }
        summary.push_str("</pre>");

        self.send_message(chat_id, &summary).await
    }

    // --- Helpers ---

    pub fn parse_limit(args: &[String], idx: usize, max: u32) -> Result<u32> {
        args.get(idx)
            .and_then(|s| s.parse::<u32>().ok())
            .map(|v| v.clamp(1, max))
            .ok_or_else(|| anyhow::anyhow!("Invalid limit"))
    }

    fn parse_checks_args(args: &[String], max: u32) -> Result<(u32, Option<CheckStateFilter>)> {
        let mut limit = max;
        let mut state_filter = None;
        for arg in args {
            if let Ok(l) = arg.parse::<u32>() {
                limit = l.clamp(1, max);
            } else if arg.eq_ignore_ascii_case("up") {
                state_filter = Some(CheckStateFilter::Up);
            } else if arg.eq_ignore_ascii_case("down") {
                state_filter = Some(CheckStateFilter::Down);
            }
        }
        Ok((limit, state_filter))
    }

    fn parse_incidents_args(args: &[String], max: u32) -> Result<(u32, bool)> {
        let mut limit = max;
        let mut open_only = true;
        for arg in args {
            if let Ok(l) = arg.parse::<u32>() {
                limit = l.clamp(1, max);
            } else if arg.eq_ignore_ascii_case("all") {
                open_only = false;
            } else if arg.eq_ignore_ascii_case("open") {
                open_only = true;
            }
        }
        Ok((limit, open_only))
    }

    fn is_key_metric(line: &str) -> bool {
        line.starts_with("netwatch_health_checks_total{protocol=")
            || line.starts_with("netwatch_health_check_failures_total{protocol=")
            || (line.starts_with("netwatch_health_check_latency_seconds") && line.contains("_sum"))
            || line.starts_with("netwatch_scheduler_jobs_total{job=")
            || line.starts_with("netwatch_scheduler_errors_total{job=")
            || line.starts_with("netwatch_uptime_seconds ")
    }

    async fn send_paginated<T, F>(
        &self,
        chat_id: i64,
        title: &str,
        items: Vec<T>,
        total: i64,
        _limit: u32,
        format_fn: F,
    ) -> Result<()>
    where
        F: Fn(&T) -> String,
    {
        if items.is_empty() {
            self.send_message(chat_id, &format!("📭 No {} found", title.to_lowercase()))
                .await?;
            return Ok(());
        }

        let mut text = String::new();
        text.push_str(&format!(
            "<b>{}</b> (showing {} of {})\n<pre>",
            title,
            items.len(),
            total
        ));

        for item in &items {
            let line = format_fn(item);
            if text.len() + line.len() + 1 > 4000 {
                // Leave buffer
                break;
            }
            text.push_str(&line);
            text.push('\n');
        }

        text.push_str("</pre>");
        self.send_message(chat_id, &text).await
    }
}

pub fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}
