use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::OnceLock;
use yaml_serde;

use crate::auth::AuthConfig;
use crate::rate_limit::RateLimitConfig;
use crate::ssrf::SsrfConfig;
use crate::telegram_text::Clock;
use crate::tls::TlsConfig;

/// The variables that came from the `.env` file when it was loaded. They are in the environment
/// since then, where they look like those netwatch was started with.
static FROM_ENV_FILE: OnceLock<HashSet<String>> = OnceLock::new();

/// Loads the `.env` file of this directory, or of the closest one above that has it. What the
/// environment already has wins. Only the first call does it: changing the environment is not
/// safe once there are more threads.
pub fn load_env_file() {
    FROM_ENV_FILE.get_or_init(|| {
        let mut names: HashSet<String> = read_env_file().into_keys().collect();
        names.retain(|name| std::env::var(name).is_err());
        dotenvy::dotenv().ok();
        names
    });
}

/// What the `.env` file holds now, read as dotenvy loads it: up to the first malformed line, and
/// the first value of a repeated name.
fn read_env_file() -> HashMap<String, String> {
    let mut variables = HashMap::new();
    let text = std::env::current_dir().ok().and_then(|dir| {
        let path = dir
            .ancestors()
            .map(|d| d.join(".env"))
            .find(|p| p.is_file());
        std::fs::read_to_string(path?).ok()
    });
    let text = text.unwrap_or_default();
    let lines = text.trim_start_matches('\u{feff}').as_bytes();
    for (name, value) in dotenvy::from_read_iter(lines).map_while(|line| line.ok()) {
        variables.entry(name).or_insert(value);
    }
    variables
}

/// Where the configuration takes `${VAR}` and the overrides from: the environment netwatch was
/// started with and, for what is not in it, the `.env` file as it is now.
pub struct Variables {
    file: HashMap<String, String>,
}

impl Variables {
    pub fn now() -> Self {
        Self {
            file: read_env_file(),
        }
    }

    pub fn get(&self, name: &str) -> Option<String> {
        let from_file = FROM_ENV_FILE.get().is_some_and(|f| f.contains(name));
        match std::env::var(name) {
            Ok(value) if !from_file => Some(value),
            _ => self.file.get(name).cloned(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct AgentConfig {
    pub name: String,
    pub listen: String,
}

impl AgentConfig {
    /// Where the server listens.
    pub fn address(&self) -> Result<SocketAddr> {
        self.listen.parse().with_context(|| {
            format!(
                "agent.listen {:?}: it must be an address and a port, such as 127.0.0.1:8080",
                self.listen
            )
        })
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct StorageConfig {
    pub path: String,
    /// SQLite busy timeout in milliseconds (default: 5000)
    pub busy_timeout_ms: Option<u32>,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            path: "netwatch.sqlite".to_string(),
            busy_timeout_ms: Some(5000),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct MetricsConfig {
    pub enabled: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ApiConfig {
    pub enabled: bool,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct LoggingConfig {
    pub level: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct DiscoveryConfig {
    pub enabled: bool,
    pub interval: u64,
    /// Absence detection threshold multiplier (default: 3)
    /// An element is considered absent if last_seen > interval * multiplier
    #[serde(default = "default_absence_multiplier")]
    pub absence_multiplier: u64,
    /// Ping the gateways of the default routes (entity type `gateway`, id
    /// `gateway-<ip>`), so a gateway outage opens one incident and suppresses those
    /// of what depends on it (default: true).
    #[serde(default = "default_true")]
    pub monitor_gateways: bool,
    /// Seconds between gateway checks (default: 30).
    #[serde(default = "default_gateway_check_interval")]
    pub gateway_check_interval: u64,
    /// Record the neighbours the kernel knows (ARP and IPv6 neighbour discovery) and add them
    /// to the topology (default: true). Nothing is sent to the network.
    #[serde(default = "default_true")]
    pub neighbors: bool,
}

fn default_absence_multiplier() -> u64 {
    3
}

fn default_gateway_check_interval() -> u64 {
    30
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct HealthConfig {
    pub interval: u64,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SnmpConfig {
    pub enabled: bool,
    pub interval: u64,
    /// Devices to poll; empty means SNMP collection does nothing.
    #[serde(default)]
    pub targets: Vec<crate::snmp::SnmpTarget>,
    /// Interfaces read per device (the rest are reported as truncated)
    #[serde(default = "default_snmp_max_interfaces")]
    pub max_interfaces: usize,
    /// Seconds between interface traffic history points per target (0 disables history)
    #[serde(default = "default_snmp_history_interval")]
    pub history_interval_seconds: u64,
    /// Days of interface history kept
    #[serde(default = "default_snmp_history_retention")]
    pub history_retention_days: u32,
    /// Trap and inform receiver (off by default)
    #[serde(default)]
    pub traps: crate::snmp_traps::SnmpTrapsConfig,
}

fn default_snmp_history_interval() -> u64 {
    300
}

fn default_snmp_history_retention() -> u32 {
    14
}

fn default_snmp_max_interfaces() -> usize {
    crate::snmp::DEFAULT_MAX_INTERFACES
}

impl SnmpConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.enabled && !self.targets.is_empty() && self.interval == 0 {
            anyhow::bail!("snmp.interval must be greater than 0 when targets are configured");
        }
        if !(1..=365).contains(&self.history_retention_days) {
            anyhow::bail!("snmp.history_retention_days must be between 1 and 365");
        }
        if !(1..=4096).contains(&self.max_interfaces) {
            anyhow::bail!("snmp.max_interfaces must be between 1 and 4096");
        }
        let mut seen = std::collections::HashSet::new();
        for t in &self.targets {
            t.validate()?;
            if !seen.insert(t.id.as_str()) {
                anyhow::bail!("duplicate snmp target id: {}", t.id);
            }
        }
        self.traps.validate()
    }
}

/// Telegram notifier configuration (application-level settings)
/// Credentials (bot_token, chat_id) are read from environment variables via CentralTelegramConfig
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct TelegramNotifierConfig {
    pub enabled: bool,
    #[serde(default = "default_parse_mode")]
    pub parse_mode: String,
    #[serde(default = "default_timeout")]
    pub timeout_seconds: u64,
    #[serde(default = "default_max_retries")]
    pub max_retries: u32,
    #[serde(default = "default_retry_backoff")]
    pub retry_backoff_seconds: u64,
    /// Forward notifications received on `/api/v1/alerts/webhook` to Telegram.
    #[serde(default)]
    pub forward_alertmanager: bool,
    /// Bot API base URL (notifier and command bot): the public API by default, or a
    /// self-hosted Bot API server. Operator configuration only (also
    /// `TELEGRAM_API_BASE_URL`), so it does not go through `SsrfPolicy`.
    #[serde(default = "default_telegram_api_base")]
    pub api_base_url: String,
    /// IANA time zone of the times in the messages, e.g. `Europe/Madrid`.
    #[serde(default = "default_telegram_timezone")]
    pub timezone: String,
    /// Remind every so many minutes of the incidents that nobody has acknowledged. 0: never.
    #[serde(default)]
    pub reminder_minutes: u32,
    /// `HH:MM`, in `timezone`: how everything is, once a day.
    #[serde(default)]
    pub daily_summary: Option<String>,
    /// What else to tell, that opens no incident: see [`TOLD_EVENTS`].
    #[serde(default)]
    pub events: Vec<String>,
}

/// What `telegram.events` can have.
pub const TOLD_EVENTS: [&str; 4] = ["started", "topology_changed", "snmp_trap", "packet_capture"];

fn default_telegram_api_base() -> String {
    crate::telegram_api::TELEGRAM_API_BASE.to_string()
}

fn default_telegram_timezone() -> String {
    "UTC".to_string()
}

impl TelegramNotifierConfig {
    /// `api_base_url` must be an http(s) URL with a host and without credentials,
    /// query or fragment (the bot token is appended to its path).
    pub fn validate(&self) -> std::result::Result<(), String> {
        if !self.parse_mode.eq_ignore_ascii_case("HTML") {
            return Err(format!(
                "telegram.parse_mode {:?}: the messages are written in HTML, and Telegram would \
                 reject them or show their tags. Leave it out, or say HTML",
                self.parse_mode
            ));
        }
        if !(1..=120).contains(&self.timeout_seconds) {
            return Err("telegram.timeout_seconds must be between 1 and 120".to_string());
        }
        if Clock::new(&self.timezone).is_none() {
            return Err(format!(
                "telegram.timezone {:?}: it must be an IANA name such as Europe/Madrid",
                self.timezone
            ));
        }
        if self.reminder_minutes != 0 && !(5..=10_080).contains(&self.reminder_minutes) {
            return Err(
                "telegram.reminder_minutes must be 0 (never) or between 5 and 10080".to_string(),
            );
        }
        if let Some(time) = &self.daily_summary {
            if crate::telegram_text::time_of_day(time).is_none() {
                return Err(format!("telegram.daily_summary {time:?}: it must be HH:MM"));
            }
        }
        if let Some(event) = self
            .events
            .iter()
            .find(|e| !TOLD_EVENTS.contains(&e.as_str()))
        {
            return Err(format!(
                "telegram.events {event:?}: it must be one of {}",
                TOLD_EVENTS.join(", ")
            ));
        }
        let raw = self.api_base_url.trim();
        // Without the URL, which may have a password
        let err = |why: &str| format!("telegram.api_base_url: {why}");
        if raw.len() > 512 {
            return Err(err("longer than 512 characters"));
        }
        let url = url::Url::parse(raw).map_err(|e| err(&e.to_string()))?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(err("must be http or https"));
        }
        if url.host_str().is_none() {
            return Err(err("has no host"));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(err("must not contain credentials"));
        }
        if url.query().is_some() || url.fragment().is_some() {
            return Err(err("must not have a query or fragment"));
        }
        Ok(())
    }

    /// The time of who reads the messages. A wrong zone does not get past [`Self::validate`].
    pub fn clock(&self) -> Clock {
        Clock::new(&self.timezone).unwrap_or_default()
    }

    /// The base URL without the trailing slash.
    pub fn api_base(&self) -> String {
        self.api_base_url.trim().trim_end_matches('/').to_string()
    }
}

fn default_parse_mode() -> String {
    "HTML".to_string()
}

fn default_timeout() -> u64 {
    10
}

fn default_max_retries() -> u32 {
    3
}

fn default_retry_backoff() -> u64 {
    5
}

impl Default for TelegramNotifierConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            parse_mode: "HTML".to_string(),
            timeout_seconds: 10,
            max_retries: 3,
            retry_backoff_seconds: 5,
            forward_alertmanager: false,
            api_base_url: default_telegram_api_base(),
            timezone: default_telegram_timezone(),
            reminder_minutes: 0,
            daily_summary: None,
            events: Vec::new(),
        }
    }
}

/// Telegram bot configuration for command handling (separate from notifier)
/// Credentials are read from environment variables
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct TelegramBotConfig {
    #[serde(default)]
    pub commands_enabled: bool,
    #[serde(default = "default_polling_timeout")]
    pub polling_timeout_seconds: u64,
    #[serde(default = "default_per_user_rate_limit")]
    pub per_user_rate_limit: u32,
    #[serde(default = "default_per_chat_rate_limit")]
    pub per_chat_rate_limit: u32,
    #[serde(default = "default_max_rows")]
    pub max_rows: u32,
    #[serde(default = "default_command_timeout")]
    pub command_timeout_seconds: u64,
    #[serde(default = "default_max_concurrent_commands")]
    pub max_concurrent_commands: u32,
    /// Those who may use the bot can also acknowledge, resolve and close incidents, silence
    /// alerts and mark anomalies as false. Without it, they can only ask.
    #[serde(default)]
    pub actions_enabled: bool,
    // Credentials from env
    #[serde(skip)]
    pub bot_token: String,
    #[serde(skip)]
    pub chat_id: String,
    #[serde(skip)]
    pub allowed_user_ids: Option<String>,
}

fn default_polling_timeout() -> u64 {
    30
}

fn default_per_user_rate_limit() -> u32 {
    20
}

fn default_per_chat_rate_limit() -> u32 {
    20
}

fn default_max_rows() -> u32 {
    50
}

fn default_command_timeout() -> u64 {
    10
}

fn default_max_concurrent_commands() -> u32 {
    3
}

impl Default for TelegramBotConfig {
    fn default() -> Self {
        Self {
            commands_enabled: false,
            polling_timeout_seconds: 30,
            per_user_rate_limit: 20,
            per_chat_rate_limit: 20,
            max_rows: 50,
            command_timeout_seconds: default_command_timeout(),
            max_concurrent_commands: 3,
            actions_enabled: false,
            bot_token: String::new(),
            chat_id: String::new(),
            allowed_user_ids: None,
        }
    }
}

impl TelegramBotConfig {
    pub fn validate(&self) -> std::result::Result<(), String> {
        let within = |name: &str, value: u64, range: std::ops::RangeInclusive<u64>| {
            if range.contains(&value) {
                return Ok(());
            }
            let (min, max) = range.into_inner();
            Err(format!(
                "telegram_bot.{name} must be between {min} and {max}"
            ))
        };
        within(
            "polling_timeout_seconds",
            self.polling_timeout_seconds,
            1..=50,
        )?;
        within(
            "per_user_rate_limit",
            self.per_user_rate_limit.into(),
            1..=600,
        )?;
        within(
            "per_chat_rate_limit",
            self.per_chat_rate_limit.into(),
            1..=600,
        )?;
        within("max_rows", self.max_rows.into(), 1..=500)?;
        within(
            "command_timeout_seconds",
            self.command_timeout_seconds,
            1..=120,
        )?;
        within(
            "max_concurrent_commands",
            self.max_concurrent_commands.into(),
            1..=50,
        )?;
        // `@channel` is enough to send, but what comes from a chat has its number
        let numbered = self.chat_id.is_empty() || self.chat_id.trim().parse::<i64>().is_ok();
        if self.commands_enabled && !numbered {
            return Err(
                "telegram_bot.commands_enabled needs a number in TELEGRAM_CHAT_ID".to_string(),
            );
        }
        Ok(())
    }

    /// Who may use the bot (`TELEGRAM_ALLOWED_USER_IDS`), and how many entries are not a number.
    pub fn allowed_users(&self) -> (Vec<i64>, usize) {
        let list = self.allowed_user_ids.as_deref().unwrap_or_default();
        let entries = list.split(',').map(str::trim).filter(|id| !id.is_empty());
        let read: Vec<Option<i64>> = entries.map(|id| id.parse().ok()).collect();
        let wrong = read.iter().filter(|id| id.is_none()).count();
        (read.into_iter().flatten().collect(), wrong)
    }

    /// Whether there is a bot that answers somebody.
    pub fn answers(&self) -> bool {
        self.commands_enabled
            && !self.bot_token.is_empty()
            && !self.chat_id.is_empty()
            && !self.allowed_users().0.is_empty()
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SyntheticChecksConfig {
    pub enabled: Option<bool>,
    pub interval: Option<u64>,
    pub checks: Vec<SyntheticCheck>,
}

impl SyntheticChecksConfig {
    /// What to tell the operator if a round of checks takes longer than the interval when nothing
    /// answers: the scheduler skips the next ones, so an outage takes longer to be confirmed.
    fn too_slow(&self, concurrency: usize) -> Option<String> {
        if !self.enabled.unwrap_or(true) {
            return None;
        }
        let checks = self.checks.iter().filter(|check| check.enabled);
        let each: Vec<u64> = checks.map(SyntheticCheck::longest_ms).collect();
        let total = each.iter().fold(0u64, |sum, ms| sum.saturating_add(*ms));
        let round = (total / concurrency.max(1) as u64).max(*each.iter().max()?);
        let interval = self.interval.unwrap_or(60);
        (round > interval.saturating_mul(1000)).then(|| {
            format!(
                "synthetic_checks: when nothing answers, a round takes about {} s, more than its \
                 interval ({interval} s), and some are skipped: raise scheduler.concurrency \
                 ({concurrency}) or the interval, or lower timeout_ms",
                round.div_ceil(1000)
            )
        })
    }

    /// What to tell the operator of the checks that fail before they warn that their certificate
    /// expires.
    fn late_warnings(&self) -> impl Iterator<Item = String> + '_ {
        self.checks.iter().filter_map(|check| {
            let first = *check.expiry_warning_days.iter().max()?;
            let fails = check.check_expiry_days?;
            (check.enabled && fails >= u64::from(first)).then(|| {
                format!(
                    "synthetic check {}: with less than {fails} days left it fails \
                     (check_expiry_days), so none of its warnings comes before \
                     (expiry_warning_days)",
                    check.id
                )
            })
        })
    }

    /// Every check has an id of its own. Tags follow the SNMP target rule: at most 16, each
    /// 1-64 printable characters. HTTP headers must be valid (and not connection headers), at
    /// most 32; `ca_file` must hold at least one certificate; the options of a DNS or TLS check
    /// must make sense, and be in a check that uses them.
    pub fn validate(&self) -> std::result::Result<(), String> {
        if self.enabled.unwrap_or(true) && self.interval == Some(0) {
            return Err("synthetic_checks.interval must be greater than 0".to_string());
        }
        let mut ids = HashSet::new();
        for check in &self.checks {
            if check.id.trim().is_empty() || !ids.insert(&check.id) {
                return Err(format!(
                    "synthetic check {:?}: the id is empty or repeated",
                    check.id
                ));
            }
            check
                .validate_options()
                .map_err(|e| format!("synthetic check {}: {}", check.id, e))?;
            let tag_ok =
                |t: &String| !t.is_empty() && t.len() <= 64 && !t.chars().any(char::is_control);
            if check.tags.len() > 16 || !check.tags.iter().all(tag_ok) {
                return Err(format!(
                    "synthetic check {}: tags must be at most 16, each 1-64 printable characters",
                    check.id
                ));
            }
            if let Some(headers) = &check.headers {
                crate::monitoring::http::validate_headers(headers)
                    .map_err(|e| format!("synthetic check {}: headers: {}", check.id, e))?;
            }
            if let Some(ca_file) = &check.ca_file {
                crate::monitoring::trust::root_store(Some(ca_file))
                    .map_err(|e| format!("synthetic check {}: ca_file: {:#}", check.id, e))?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct SyntheticCheck {
    pub id: String,
    pub name: String,
    pub check_type: SyntheticCheckType,
    pub target: String,
    pub port: Option<u16>,
    pub expected_status: Option<u16>,
    pub expected_body: Option<String>,
    pub headers: Option<Vec<(String, String)>>,
    pub timeout_ms: Option<u64>,
    pub record_type: Option<String>,
    /// `tls` only: the check fails when the certificate has fewer days left.
    pub check_expiry_days: Option<u64>,
    /// `tls` only: an alert when the certificate has less than these days left, more serious
    /// with each one. The check goes on passing.
    #[serde(default)]
    pub expiry_warning_days: Vec<u32>,
    pub verify_hostname: Option<bool>,
    pub enabled: bool,
    /// `icmp` only: echo requests per run (1-20, default 5); loss and jitter are
    /// computed over this burst.
    #[serde(default)]
    pub count: Option<u32>,
    /// Topology node this service depends on (e.g. `gateway-192.168.1.1`). When unset
    /// and the target is an IPv4 address, the gateway of its route is used.
    #[serde(default)]
    pub depends_on: Option<String>,
    /// Free-form labels; a silence with `tag` matches checks carrying it.
    #[serde(default)]
    pub tags: Vec<String>,
    /// `https` and `tls` only: CA certificates (PEM) trusted on top of the system
    /// store, e.g. an internal CA.
    #[serde(default)]
    pub ca_file: Option<String>,
    /// `tls` only: what to say to a port that begins in clear text, before the handshake.
    #[serde(default)]
    pub starttls: Option<crate::monitoring::StartTls>,
    /// `dns` only: each of these must be among the answers.
    #[serde(default)]
    pub expected_answers: Vec<String>,
    /// `dns` only: the server to ask, `IP` or `IP:port`. Default: those of the system.
    #[serde(default)]
    pub dns_server: Option<String>,
    /// `dns` only: the answer must have a valid DNSSEC signature.
    #[serde(default)]
    pub dnssec: bool,
}

impl SyntheticCheck {
    fn validate_options(&self) -> std::result::Result<(), String> {
        let dns = self.check_type == SyntheticCheckType::Dns;
        if !dns && (self.dnssec || self.dns_server.is_some() || !self.expected_answers.is_empty()) {
            return Err("dns_server, dnssec and expected_answers are for dns checks".to_string());
        }
        if self.starttls.is_some() && self.check_type != SyntheticCheckType::Tls {
            return Err("starttls is for tls checks".to_string());
        }
        let warnings = &self.expiry_warning_days;
        if !warnings.is_empty() && self.check_type != SyntheticCheckType::Tls {
            return Err("expiry_warning_days is for tls checks".to_string());
        }
        let different: HashSet<&u32> = warnings.iter().filter(|days| **days > 0).collect();
        if warnings.len() > 3 || different.len() < warnings.len() {
            return Err("expiry_warning_days takes up to three different numbers".to_string());
        }
        if dns {
            self.dns().map(|_| ())?;
        }
        Ok(())
    }

    /// How long it waits for an answer.
    pub fn timeout_ms(&self) -> u64 {
        let usual = match self.check_type {
            SyntheticCheckType::Icmp => 2000,
            _ => 5000,
        };
        self.timeout_ms.unwrap_or(usual)
    }

    /// What it takes, about, when nothing answers. The echoes of a burst go one after another.
    fn longest_ms(&self) -> u64 {
        let echoes = match self.check_type {
            SyntheticCheckType::Icmp => self.count.unwrap_or(DEFAULT_ICMP_COUNT),
            _ => 1,
        };
        let gaps = u64::from(echoes.saturating_sub(1)) * 200;
        self.timeout_ms().saturating_add(gaps)
    }

    /// The protocol that its results have.
    pub fn protocol(&self) -> &'static str {
        match self.check_type {
            SyntheticCheckType::Http if self.target.starts_with("https://") => "https",
            SyntheticCheckType::Https if self.target.starts_with("http://") => "http",
            SyntheticCheckType::Http => "http",
            SyntheticCheckType::Https => "https",
            SyntheticCheckType::Dns => "dns",
            SyntheticCheckType::Tcp => "tcp",
            SyntheticCheckType::Tls => "tls",
            SyntheticCheckType::Icmp => "icmp",
        }
    }

    /// The `dns` check it describes.
    pub fn dns(&self) -> std::result::Result<crate::monitoring::DnsCheck, String> {
        crate::monitoring::DnsCheck::new(
            &self.target,
            self.record_type.as_deref().unwrap_or("A"),
            &self.expected_answers,
            self.dns_server.as_deref(),
            self.dnssec,
            self.timeout_ms(),
        )
    }
}

/// The URL of an `http` or `https` check. Its target says the rest, and may also say the scheme.
pub(crate) fn web_url(scheme: &str, target: &str) -> String {
    match target.starts_with("http://") || target.starts_with("https://") {
        true => target.to_string(),
        false => format!("{scheme}://{target}"),
    }
}

/// Default echo requests per `icmp` check run.
pub const DEFAULT_ICMP_COUNT: u32 = 5;

#[derive(Debug, Default, Serialize, Deserialize, Clone, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum SyntheticCheckType {
    #[default]
    Http,
    Https,
    Dns,
    Tcp,
    Tls,
    /// Burst of ICMP echo requests (system `ping`): availability, average RTT,
    /// packet loss and jitter.
    Icmp,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SchedulerConfig {
    pub concurrency: usize,
    /// Number of consecutive failures before emitting a down event/opening incident (default: 3)
    pub consecutive_failures_threshold: Option<u32>,
    /// Number of consecutive successes before emitting an up event/resolving incident (default: 1)
    pub consecutive_successes_threshold: Option<u32>,
    /// Retention period for check_results in days (default: 30)
    pub check_results_retention_days: Option<u32>,
    /// Retention period for events in days (default: 90)
    pub events_retention_days: Option<u32>,
    /// Retention period for incidents that are over, and for silences, in days (default: 90)
    pub incidents_retention_days: Option<u32>,
    /// Retention period for absent inventory (interfaces/routes) in days (default: 30)
    pub inventory_retention_days: Option<u32>,
    /// Interval for retention pruning job in seconds (default: 3600)
    pub retention_prune_interval: Option<u64>,
}

impl SchedulerConfig {
    /// With 0 days everything is deleted each time, which is hardly what somebody means. The other
    /// limit is there for the dates: whoever wants to keep everything can write 99999.
    pub fn validate(&self) -> std::result::Result<(), String> {
        for (name, days, least) in [
            ("check_results", self.check_results_retention_days, 1),
            ("events", self.events_retention_days, 1),
            // For a week, what somebody has closed is not told again (`capacity_watch.rs`)
            ("incidents", self.incidents_retention_days, 7),
            ("inventory", self.inventory_retention_days, 1),
        ] {
            if days.is_some_and(|days| !(least..=1_000_000).contains(&days)) {
                return Err(format!(
                    "scheduler.{name}_retention_days must be between {least} and 1000000"
                ));
            }
        }
        if self.retention_prune_interval == Some(0) {
            return Err("scheduler.retention_prune_interval must be greater than 0".to_string());
        }
        Ok(())
    }
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            concurrency: 10,
            consecutive_failures_threshold: Some(3),
            consecutive_successes_threshold: Some(1),
            check_results_retention_days: Some(30),
            events_retention_days: Some(90),
            incidents_retention_days: Some(90),
            inventory_retention_days: Some(30),
            retention_prune_interval: Some(3600),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct CapacityConfig {
    pub enabled: Option<bool>,
    pub interval: Option<u64>,
    /// The job warns about what reaches its threshold in fewer days; never with 0
    pub warn_within_days: u32,
    /// Of the history that is looked at
    pub lookback_window_seconds: i64,
    /// Of the interfaces and, in the report, of the latencies
    pub saturation_threshold_pct: f64,
    /// Report: hours with checks to talk about a trend
    pub min_samples: usize,
    /// Report: of the interval of its dates
    pub confidence_level: f64,
    /// Report: milliseconds that are 100 %; the highest ones seen if there is none
    pub nominal_capacity: Option<f64>,
}

impl Default for CapacityConfig {
    fn default() -> Self {
        let report = crate::capacity_planning::CapacityConfig::default();
        Self {
            enabled: Some(true),
            interval: Some(3600),
            warn_within_days: 14,
            lookback_window_seconds: report.lookback_window_seconds,
            saturation_threshold_pct: report.saturation_threshold_pct,
            min_samples: report.min_samples,
            confidence_level: report.confidence_level,
            nominal_capacity: report.nominal_capacity,
        }
    }
}

impl CapacityConfig {
    pub fn warns(&self) -> bool {
        self.enabled.unwrap_or(true) && self.warn_within_days > 0
    }

    /// What to tell the operator if there can be hardly any warnings: they need three days of
    /// history without a gap.
    pub fn too_short(&self) -> Option<String> {
        let days = self.lookback_window_seconds / 86_400;
        (self.warns() && days < 4).then(|| {
            format!(
                "capacity.lookback_window_seconds is {days} days: with fewer than 4 there are \
                 hardly any warnings about what grows, only about what is over its threshold"
            )
        })
    }

    /// For how long the trends need the averages of the SNMP history: what the job looks back, or
    /// the month that the API and the bot ask for.
    pub fn looks_back(&self) -> chrono::Duration {
        chrono::Duration::seconds(self.lookback_window_seconds).max(chrono::Duration::days(30))
    }

    pub fn report(&self) -> crate::capacity_planning::CapacityConfig {
        crate::capacity_planning::CapacityConfig {
            min_samples: self.min_samples,
            lookback_window_seconds: self.lookback_window_seconds,
            saturation_threshold_pct: self.saturation_threshold_pct,
            confidence_level: self.confidence_level,
            nominal_capacity: self.nominal_capacity,
        }
    }

    pub fn validate(&self) -> std::result::Result<(), String> {
        if self.interval == Some(0) {
            return Err("capacity.interval must be greater than 0".into());
        }
        if self.warn_within_days > 365 {
            return Err("capacity.warn_within_days must be at most 365".into());
        }
        if !(86_400..=31_536_000).contains(&self.lookback_window_seconds) {
            return Err(
                "capacity.lookback_window_seconds must be between 86400 and 31536000".into(),
            );
        }
        if !(self.saturation_threshold_pct > 0.0 && self.saturation_threshold_pct <= 100.0) {
            return Err("capacity.saturation_threshold_pct must be between 0 and 100".into());
        }
        if self.min_samples < 3 {
            return Err("capacity.min_samples must be at least 3".into());
        }
        if crate::capacity_planning::quantile(self.confidence_level).is_none() {
            return Err("capacity.confidence_level must be 0.8, 0.9, 0.95 or 0.99".into());
        }
        let nominal = self.nominal_capacity;
        if nominal.is_some_and(|v| !(v.is_finite() && v > 0.0)) {
            return Err("capacity.nominal_capacity must be greater than 0".into());
        }
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct AnomalyConfig {
    pub enabled: Option<bool>,
    pub interval: Option<u64>,
    pub min_samples: Option<usize>,
    pub lookback_window_seconds: Option<i64>,
    pub sensitivity: Option<f64>,
    pub min_z_score: Option<f64>,
    pub enable_spike_detection: Option<bool>,
    pub enable_drift_detection: Option<bool>,
    pub enable_pattern_break_detection: Option<bool>,
    pub anomaly_cooldown_seconds: Option<i64>,
    pub min_absolute_change: Option<f64>,
    /// Pattern break: how much the mean and the spread have to change (0.5 = 50 %)
    pub pattern_mean_change: Option<f64>,
    pub pattern_stddev_change: Option<f64>,
    /// What is different for some entities: the first one that names the entity counts
    #[serde(default)]
    pub rules: Vec<AnomalyRule>,
}

/// One entry of `anomaly.rules`.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct AnomalyRule {
    /// Ids of checks, gateways or SNMP targets
    #[serde(default)]
    pub entities: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    /// The only ones that run; none with an empty list
    pub detectors: Option<Vec<crate::anomaly::AnomalyKind>>,
    pub sensitivity: Option<f64>,
    pub min_absolute_change: Option<f64>,
}

impl AnomalyConfig {
    pub fn validate(&self) -> std::result::Result<(), String> {
        let positive = |name: &str, value: Option<f64>| match value {
            Some(value) if !(value.is_finite() && value > 0.0) => {
                Err(format!("anomaly.{name} must be greater than 0"))
            }
            _ => Ok(()),
        };
        let not_negative = |name: &str, value: Option<f64>| match value {
            Some(0.0) => Ok(()),
            value => positive(name, value),
        };
        positive("sensitivity", self.sensitivity)?;
        positive("min_z_score", self.min_z_score)?;
        not_negative("min_absolute_change", self.min_absolute_change)?;
        positive("pattern_mean_change", self.pattern_mean_change)?;
        positive("pattern_stddev_change", self.pattern_stddev_change)?;
        if self.interval.is_some_and(|v| !(1..=86_400).contains(&v)) {
            return Err("anomaly.interval must be between 1 and 86400".into());
        }
        if self.min_samples == Some(0) {
            return Err("anomaly.min_samples must be at least 1".into());
        }
        let window = self.lookback_window_seconds;
        if window.is_some_and(|v| !(60..=604_800).contains(&v)) {
            return Err("anomaly.lookback_window_seconds must be between 60 and 604800".into());
        }
        let cooldown = self.anomaly_cooldown_seconds;
        if cooldown.is_some_and(|v| !(0..=604_800).contains(&v)) {
            return Err("anomaly.anomaly_cooldown_seconds must be between 0 and 604800".into());
        }
        for rule in &self.rules {
            if rule.entities.is_empty() && rule.tags.is_empty() {
                return Err("anomaly.rules: every rule needs entities or tags".into());
            }
            positive("rules: sensitivity", rule.sensitivity)?;
            not_negative("rules: min_absolute_change", rule.min_absolute_change)?;
        }
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct AlertConfig {
    pub enabled: Option<bool>,
    pub interval: Option<u64>,
    pub rules: Vec<AlertRule>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct AlertRule {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub enabled: bool,
    pub entity_type: String,
    pub protocol: Option<String>,
    pub condition: AlertCondition,
    pub severity: AlertSeverity,
    pub cooldown_seconds: u64,
    #[serde(default, serialize_with = "crate::json::sorted")]
    pub labels: std::collections::HashMap<String, String>,
}

/// Entity types and protocols that have check results: a rule for anything else never fires.
const ALERT_ENTITY_TYPES: [&str; 3] = ["service", "gateway", "device"];
/// Entity type of the rules about the graph of the network, which has no checks.
pub const ALERT_TOPOLOGY: &str = "topology";
const ALERT_PROTOCOLS: [&str; 7] = ["icmp", "tcp", "dns", "http", "https", "tls", "snmp"];

impl AlertConfig {
    pub fn validate(&self) -> std::result::Result<(), String> {
        if self.enabled.unwrap_or(true) && self.interval == Some(0) {
            return Err("alert.interval must be greater than 0".to_string());
        }
        let mut ids = std::collections::HashSet::new();
        for rule in &self.rules {
            rule.validate()
                .map_err(|why| format!("alert rule {:?}: {why}", rule.id))?;
            if !ids.insert(&rule.id) {
                return Err(format!("alert rule {:?}: the id is repeated", rule.id));
            }
        }
        Ok(())
    }
}

impl AlertRule {
    fn validate(&self) -> std::result::Result<(), String> {
        if self.id.trim().is_empty() || self.id.len() > 128 {
            return Err("the id must have 1 to 128 characters".to_string());
        }
        let about_topology = matches!(self.condition, AlertCondition::TopologyChange { .. });
        if about_topology != (self.entity_type == ALERT_TOPOLOGY) {
            return Err(format!(
                "the condition topology_change and the entity_type {ALERT_TOPOLOGY} go together"
            ));
        }
        if about_topology && self.protocol.is_some() {
            return Err("a topology_change rule has no protocol".to_string());
        }
        if !about_topology && !ALERT_ENTITY_TYPES.contains(&self.entity_type.as_str()) {
            return Err(format!(
                "entity_type must be one of {}",
                ALERT_ENTITY_TYPES.join(", ")
            ));
        }
        if let Some(protocol) = &self.protocol {
            if !ALERT_PROTOCOLS.contains(&protocol.as_str()) {
                return Err(format!(
                    "protocol must be one of {}",
                    ALERT_PROTOCOLS.join(", ")
                ));
            }
        }
        const DAY: u64 = 24 * 3600;
        if self.cooldown_seconds > DAY {
            return Err("cooldown_seconds must be at most one day (86400)".to_string());
        }
        if self
            .condition
            .window_seconds()
            .is_some_and(|s| !(1..=7 * DAY as i64).contains(&s))
        {
            return Err("window_seconds must be between 1 and 604800 (7 days)".to_string());
        }
        let positive = |ms: f64| ms.is_finite() && ms > 0.0;
        match &self.condition {
            AlertCondition::LatencyThreshold { threshold_ms }
            | AlertCondition::LatencyPercentile { threshold_ms, .. }
                if !positive(*threshold_ms) =>
            {
                Err("threshold_ms must be greater than 0".to_string())
            }
            AlertCondition::LatencyPercentile { percentile, .. }
                if !(0.0..=100.0).contains(percentile) =>
            {
                Err("percentile must be between 0 and 100".to_string())
            }
            AlertCondition::FailureRate { threshold, .. } if !(0.0..1.0).contains(threshold) => {
                Err(
                    "threshold is a fraction from 0 to 1, without reaching it (0.1 is 10%)"
                        .to_string(),
                )
            }
            AlertCondition::PacketLoss { threshold_pct, .. }
                if !(0.0..100.0).contains(threshold_pct) =>
            {
                Err("threshold_pct is a percentage from 0 to 100, without reaching it".to_string())
            }
            AlertCondition::PacketLoss { .. }
                if self.protocol.as_ref().is_some_and(|p| p != "icmp") =>
            {
                Err("only the icmp checks measure the packet loss".to_string())
            }
            AlertCondition::SustainedDegradation { failure_count, .. }
                if !(1..=1000).contains(failure_count) =>
            {
                Err("failure_count must be between 1 and 1000".to_string())
            }
            _ => Ok(()),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AlertCondition {
    Down,
    Up,
    LatencyThreshold {
        threshold_ms: f64,
    },
    LatencyPercentile {
        percentile: f64,
        threshold_ms: f64,
        window_seconds: i64,
    },
    FailureRate {
        threshold: f64,
        window_seconds: i64,
    },
    SustainedDegradation {
        failure_count: u32,
        window_seconds: i64,
    },
    /// Average loss of the bursts of an `icmp` check.
    PacketLoss {
        threshold_pct: f64,
        window_seconds: i64,
    },
    TopologyChange {
        window_seconds: i64,
    },
}

impl AlertCondition {
    /// The time the condition looks back, if it looks at more than the last check.
    pub fn window_seconds(&self) -> Option<i64> {
        match self {
            Self::Down | Self::Up | Self::LatencyThreshold { .. } => None,
            Self::LatencyPercentile { window_seconds, .. }
            | Self::FailureRate { window_seconds, .. }
            | Self::SustainedDegradation { window_seconds, .. }
            | Self::PacketLoss { window_seconds, .. }
            | Self::TopologyChange { window_seconds } => Some(*window_seconds),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum AlertSeverity {
    Info,
    Warning,
    Critical,
}

impl std::fmt::Display for AlertSeverity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AlertSeverity::Info => write!(f, "info"),
            AlertSeverity::Warning => write!(f, "warning"),
            AlertSeverity::Critical => write!(f, "critical"),
        }
    }
}

impl Default for AnomalyConfig {
    fn default() -> Self {
        Self {
            enabled: Some(true),
            interval: Some(300),
            min_samples: Some(10),
            lookback_window_seconds: Some(3600),
            sensitivity: Some(1.0),
            min_z_score: Some(3.0),
            enable_spike_detection: Some(true),
            enable_drift_detection: Some(true),
            enable_pattern_break_detection: Some(false),
            anomaly_cooldown_seconds: Some(300),
            min_absolute_change: Some(10.0),
            pattern_mean_change: Some(0.5),
            pattern_stddev_change: Some(1.0),
            rules: Vec::new(),
        }
    }
}

/// SLO burn-rate alerting. Absent from older config files, hence all-default.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SloConfig {
    #[serde(default = "default_slo_enabled")]
    pub enabled: bool,
    /// Seconds between evaluations
    #[serde(default = "default_slo_interval")]
    pub interval: u64,
    /// Burn rate, in one hour and in six, of a critical alert
    #[serde(default = "default_fast_burn_rate")]
    pub fast_burn_rate: f64,
    /// And of a warning
    #[serde(default = "default_slow_burn_rate")]
    pub slow_burn_rate: f64,
    #[serde(default)]
    pub objectives: Vec<crate::slo::SloObjective>,
}

fn default_fast_burn_rate() -> f64 {
    crate::slo::BurnThresholds::default().fast
}

fn default_slow_burn_rate() -> f64 {
    crate::slo::BurnThresholds::default().slow
}

fn default_slo_enabled() -> bool {
    true
}

fn default_slo_interval() -> u64 {
    60
}

impl Default for SloConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval: 60,
            fast_burn_rate: default_fast_burn_rate(),
            slow_burn_rate: default_slow_burn_rate(),
            objectives: Vec::new(),
        }
    }
}

impl SloConfig {
    pub fn validate(&self) -> Result<(), crate::slo::SloError> {
        if self.interval == 0 {
            return Err(crate::slo::SloError::Invalid(
                "slo.interval must be greater than 0".to_string(),
            ));
        }
        let section = self.thresholds();
        section.validate("slo")?;
        let mut seen = HashSet::new();
        self.objectives.iter().try_for_each(|objective| {
            objective.validate()?;
            let name = format!("slo objective {}", objective.entity_id);
            // They would share the alert, and each one would undo what the other says
            if !seen.insert((&objective.entity_id, &objective.protocol)) {
                return Err(crate::slo::SloError::Invalid(format!(
                    "{name}: there is another one for the same protocol"
                )));
            }
            objective.thresholds(section).validate(&name)
        })
    }

    pub fn thresholds(&self) -> crate::slo::BurnThresholds {
        crate::slo::BurnThresholds {
            fast: self.fast_burn_rate,
            slow: self.slow_burn_rate,
        }
    }

    /// Alerts that can never fire: with a target of 90 %, the budget burns 10 times too fast at
    /// most, when everything fails. What to tell the operator about each one.
    pub fn unreachable(&self) -> Vec<String> {
        let mut unreachable = Vec::new();
        for objective in &self.objectives {
            let highest = objective.highest_burn_rate();
            let thresholds = objective.thresholds(self.thresholds());
            for (name, rate) in [("fast", thresholds.fast), ("slow", thresholds.slow)] {
                if rate > highest {
                    unreachable.push(format!(
                        "slo objective {}: {name}_burn_rate is {rate}, and with a target of {} % \
                         it is {highest:.1} at most: that alert never fires",
                        objective.entity_id, objective.target
                    ));
                }
            }
        }
        unreachable
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Config {
    pub agent: AgentConfig,
    pub storage: StorageConfig,
    pub metrics: MetricsConfig,
    pub api: ApiConfig,
    pub logging: LoggingConfig,
    pub discovery: DiscoveryConfig,
    pub health: HealthConfig,
    pub snmp: SnmpConfig,
    pub scheduler: SchedulerConfig,
    pub capacity: CapacityConfig,
    pub anomaly: AnomalyConfig,
    pub alert: AlertConfig,
    pub synthetic_checks: SyntheticChecksConfig,
    pub telegram: TelegramNotifierConfig,
    pub telegram_bot: TelegramBotConfig,
    #[serde(default)]
    pub slo: SloConfig,
    pub auth: AuthConfig,
    pub tls: TlsConfig,
    pub ssrf: SsrfConfig,
    pub rate_limit: RateLimitConfig,
    /// Grafana / Prometheus links for the web UI (optional section).
    #[serde(default)]
    pub observability: crate::observability::ObservabilityConfig,
    /// NetFlow/IPFIX collector and traffic detectors (optional section).
    #[serde(default)]
    pub flows: crate::flows::FlowsConfig,
    /// On-demand packet captures (optional section).
    #[serde(default)]
    pub capture: crate::capture::CaptureConfig,
    /// Multi-site agent: forward the check results to a central netwatch (optional section).
    #[serde(default)]
    pub upstream: crate::upstream::UpstreamConfig,
    /// Multi-site central: accept the results of agents (optional section).
    #[serde(default)]
    pub collector: crate::multisite::CollectorConfig,
    /// A model that answers questions in the chat (optional section).
    #[serde(default)]
    pub assistant: crate::assistant::AssistantConfig,
    /// What there should be in the network (optional section).
    #[serde(default)]
    pub inventory: crate::inventory::InventoryConfig,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            agent: AgentConfig {
                name: "netwatch".to_string(),
                listen: "127.0.0.1:8080".to_string(),
            },
            storage: StorageConfig {
                path: "netwatch.sqlite".to_string(),
                busy_timeout_ms: Some(5000),
            },
            metrics: MetricsConfig { enabled: true },
            api: ApiConfig { enabled: true },
            logging: LoggingConfig {
                level: "info".to_string(),
            },
            discovery: DiscoveryConfig {
                enabled: true,
                interval: 300,
                absence_multiplier: 3,
                monitor_gateways: true,
                gateway_check_interval: default_gateway_check_interval(),
                neighbors: true,
            },
            health: HealthConfig { interval: 15 },
            snmp: SnmpConfig {
                enabled: true,
                interval: 60,
                targets: Vec::new(),
                max_interfaces: crate::snmp::DEFAULT_MAX_INTERFACES,
                history_interval_seconds: default_snmp_history_interval(),
                history_retention_days: default_snmp_history_retention(),
                traps: crate::snmp_traps::SnmpTrapsConfig::default(),
            },
            scheduler: SchedulerConfig::default(),
            capacity: CapacityConfig::default(),
            anomaly: AnomalyConfig::default(),
            alert: AlertConfig {
                enabled: Some(true),
                interval: Some(60),
                rules: vec![],
            },
            synthetic_checks: SyntheticChecksConfig {
                enabled: Some(true),
                interval: Some(60),
                checks: vec![],
            },
            telegram: TelegramNotifierConfig::default(),
            telegram_bot: TelegramBotConfig::default(),
            slo: SloConfig::default(),
            auth: AuthConfig::default(),
            tls: TlsConfig::default(),
            ssrf: SsrfConfig::default(),
            rate_limit: RateLimitConfig::default(),
            observability: crate::observability::ObservabilityConfig::default(),
            flows: crate::flows::FlowsConfig::default(),
            capture: crate::capture::CaptureConfig::default(),
            upstream: crate::upstream::UpstreamConfig::default(),
            collector: crate::multisite::CollectorConfig::default(),
            assistant: crate::assistant::AssistantConfig::default(),
            inventory: Default::default(),
        }
    }
}

/// A configuration file, once read.
pub struct ConfigFile {
    pub config: Config,
    /// The file itself, with its variables expanded
    pub content: yaml_serde::Value,
    /// Options of the file that do not exist, such as a misspelled one
    pub unknown: Vec<String>,
}

impl ConfigFile {
    /// What is valid and yet not what somebody wants.
    pub fn warnings(&self) -> Vec<String> {
        let unknown = self.unknown.iter();
        let mut warnings: Vec<String> = unknown
            .map(|name| format!("{name}: there is no such option, and it is ignored"))
            .collect();
        warnings.extend(self.config.warnings());
        warnings
    }
}

/// Finds the options of a file that do not exist: those that are not in what was read from it.
struct Unknown<'a> {
    /// The file as it was written, before its variables were expanded
    written: &'a str,
    names: Vec<String>,
}

impl Unknown<'_> {
    fn find(&mut self, section: &str, file: &yaml_serde::Value, read: &yaml_serde::Value) {
        use yaml_serde::Value;
        match (file, read) {
            (Value::Mapping(file), Value::Mapping(read)) => {
                for (key, value) in file {
                    let option = key.as_str().unwrap_or("…");
                    let name = self.shown(section, option);
                    let name = match section {
                        "" => name.to_string(),
                        _ => format!("{section}.{name}"),
                    };
                    match read.get(key) {
                        Some(read) => self.find(&name, value, read),
                        None if value.is_null() || is_kept_out(section, option) => {}
                        None => self.names.push(name),
                    }
                }
            }
            (Value::Sequence(file), Value::Sequence(read)) => {
                for (at, (file, read)) in file.iter().zip(read).enumerate() {
                    self.find(&format!("{section}[{at}]"), file, read);
                }
            }
            _ => {}
        }
    }

    /// The names go to the log, and one may be a secret: the tokens of the API are names, and any
    /// other can end up where an option goes. What does not look like one stays out.
    fn shown<'n>(&self, section: &str, option: &'n str) -> &'n str {
        let letters = |b: u8| b.is_ascii_lowercase() || b == b'_';
        let looks_like_one = option.len() <= 35 && option.bytes().all(letters);
        // What is not in the file as it was written comes from a variable
        match section != "auth.tokens" && looks_like_one && self.written.contains(option) {
            true => option,
            false => "…",
        }
    }
}

/// The secrets that are read from the file and never written, so they are not in what was read.
fn is_kept_out(section: &str, option: &str) -> bool {
    match section {
        "snmp.traps" => option == "communities",
        _ if section.starts_with("snmp.") && section.ends_with(']') => {
            matches!(option, "community" | "auth_password" | "priv_password")
        }
        _ => false,
    }
}

/// What is wrong with a file that cannot be read, and where. The library quotes what it finds, which
/// may be a token or a community: this says what should be there instead.
fn misread(error: &yaml_serde::Error) -> String {
    // auth.tokens.<token>.role: unknown variant `Admin`, expected one of `viewer`, … at line 3 …
    let told = error.to_string();
    let (option, what) = told.split_once(": ").unwrap_or(("", &told));
    let option = match option {
        token if token.starts_with("auth.tokens.") => "auth.tokens.…: ".to_string(),
        "" => String::new(),
        // Not an option, but the beginning of what is wrong
        words if words.contains(' ') => String::new(),
        option => format!("{option}: "),
    };
    if let Some(at) = what.rfind(", expected ") {
        return format!("{option}{}", &what[at + 2..]);
    }
    if let Some(at) = what.rfind("missing field ") {
        return format!("{option}{}", &what[at..]);
    }
    if !what.contains(['"', '`']) {
        return format!("{option}{what}");
    }
    let place = error.location().map_or(String::new(), |at| {
        format!(" at line {} column {}", at.line(), at.column())
    });
    match what.contains("duplicate ") {
        true => format!("{option}the same name twice{place}"),
        false => format!("{option}not valid{place}"),
    }
}

impl Config {
    pub fn from_path(path: &Path) -> Result<Self> {
        Ok(Self::read(path)?.config)
    }

    pub fn read(path: &Path) -> Result<ConfigFile> {
        load_env_file();
        let variables = Variables::now();

        let written = std::fs::read_to_string(path)
            .with_context(|| format!("Could not read config at {}", path.display()))?;
        // Expand environment variables in the format ${VAR} or ${VAR:-default}
        let expanded = expand_env_vars(&written, &variables)?;

        let failed = |e: yaml_serde::Error| {
            anyhow::anyhow!(
                "Failed to parse YAML at {}: {}",
                path.display(),
                misread(&e)
            )
        };
        let mut config: Config = yaml_serde::from_str(&expanded).map_err(failed)?;
        let content = yaml_serde::from_str(&expanded).map_err(failed)?;
        let mut unknown = Unknown {
            written: &written,
            names: Vec::new(),
        };
        unknown.find("", &content, &yaml_serde::to_value(&config)?);
        config.apply_env_overrides(&variables);
        Ok(ConfigFile {
            config,
            content,
            unknown: unknown.names,
        })
    }

    /// Built-in defaults plus the environment overrides: what runs without `--config`.
    /// The overrides used to be applied only when a YAML file was given.
    pub fn from_env_defaults() -> Self {
        load_env_file();
        let mut cfg = Config::default();
        cfg.apply_env_overrides(&Variables::now());
        cfg
    }

    /// `NETWATCH_STORAGE_PATH`, `NETWATCH_LOG_LEVEL`, `NETWATCH_LISTEN`, the Telegram bot
    /// credentials (never read from YAML) and `NETWATCH_{GRAFANA,PROMETHEUS}_{URL,INTERNAL_URL}`.
    pub fn apply_env_overrides(&mut self, variables: &Variables) {
        if let Some(path) = variables.get("NETWATCH_STORAGE_PATH") {
            self.storage.path = path;
        }
        if let Some(level) = variables.get("NETWATCH_LOG_LEVEL") {
            self.logging.level = level;
        }
        if let Some(listen) = variables.get("NETWATCH_LISTEN") {
            self.agent.listen = listen;
        }
        if let Some(token) = variables.get("TELEGRAM_BOT_TOKEN") {
            self.telegram_bot.bot_token = token;
        }
        if let Some(chat_id) = variables.get("TELEGRAM_CHAT_ID") {
            self.telegram_bot.chat_id = chat_id;
        }
        if let Some(allowed) = variables.get("TELEGRAM_ALLOWED_USER_IDS") {
            self.telegram_bot.allowed_user_ids = Some(allowed);
        }
        if let Some(base) = variables.get("TELEGRAM_API_BASE_URL") {
            if !base.trim().is_empty() {
                self.telegram.api_base_url = base;
            }
        }
        self.observability
            .apply_env_overrides(|name| variables.get(name));
    }

    /// Everything the server checks before it starts, and before it takes a new configuration.
    pub fn validate(&self) -> Result<()> {
        use anyhow::Error;
        self.agent.address()?;
        crate::ssrf::SsrfPolicy::new(self.ssrf.clone()).context("ssrf")?;
        self.scheduler.validate().map_err(Error::msg)?;
        self.observability.clone().validate()?; // which also tidies the URLs up
        self.auth.validate().map_err(Error::msg)?;
        self.synthetic_checks.validate().map_err(Error::msg)?;
        self.alert.validate().map_err(Error::msg)?;
        self.anomaly.validate().map_err(Error::msg)?;
        self.capacity.validate().map_err(Error::msg)?;
        self.slo.validate()?;
        self.snmp.validate()?;
        self.rate_limit.validate()?;
        self.telegram.validate().map_err(Error::msg)?;
        self.telegram_bot.validate().map_err(Error::msg)?;
        self.upstream.validate().map_err(Error::msg)?;
        self.collector.validate().map_err(Error::msg)?;
        self.assistant.validate().map_err(Error::msg)?;
        self.flows.validate().map_err(Error::msg)?;
        self.capture.validate().map_err(Error::msg)?;
        self.inventory.validate(self).map_err(Error::msg)?;
        if self.capture.enabled && !self.auth.enabled {
            anyhow::bail!("capture.enabled requires auth.enabled: only administrators may capture");
        }
        if self.collector.enabled && !self.auth.enabled {
            anyhow::bail!(
                "collector.enabled requires auth.enabled: agents are identified by their token"
            );
        }
        if self.collector.enabled && !self.api.enabled {
            anyhow::bail!("collector.enabled requires api.enabled: that is where agents send");
        }
        Ok(())
    }

    fn warnings(&self) -> Vec<String> {
        let mut warnings = Vec::new();
        warnings.extend(crate::logging::unknown_level(&self.logging.level));
        if self.slo.enabled {
            warnings.extend(self.slo.unreachable());
        }
        warnings.extend(self.capacity.too_short());
        warnings.extend(self.synthetic_checks.too_slow(self.scheduler.concurrency));
        warnings.extend(self.synthetic_checks.late_warnings());
        if !self.api.enabled {
            warnings.push(
                "api.enabled: false, so there is no API, web page or webhook of Alertmanager"
                    .to_string(),
            );
        }
        if self.collector.enabled {
            warnings.extend(self.auth.agents_of_any_site());
        }
        let bot = &self.telegram_bot;
        if bot.bot_token.is_empty() || bot.chat_id.is_empty() {
            for (enabled, what) in [
                (self.telegram.enabled, "telegram.enabled: nothing is sent"),
                (
                    bot.commands_enabled,
                    "telegram_bot.commands_enabled: the bot does not start",
                ),
            ] {
                if enabled {
                    warnings.push(format!(
                        "{what} without TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID"
                    ));
                }
            }
        }
        if self.assistant.enabled && !self.telegram_bot.answers() {
            warnings.push(
                "assistant: enabled, but it answers in the Telegram bot, which answers nobody \
                 (telegram_bot.commands_enabled, TELEGRAM_ALLOWED_USER_IDS)"
                    .to_string(),
            );
        }
        warnings
    }
}

/// Expand environment variables in the format ${VAR} or ${VAR:-default}
pub(crate) fn expand_env_vars(content: &str, variables: &Variables) -> Result<String> {
    let mut result = String::with_capacity(content.len());
    let mut chars = content.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '$' && chars.peek() == Some(&'{') {
            // Found ${...}
            chars.next(); // consume '{'
            let mut var_name = String::new();
            let mut default_value = None;

            while let Some(&c) = chars.peek() {
                if c == '}' {
                    chars.next(); // consume '}'
                    break;
                } else if c == ':' {
                    // Check for :- for default value
                    let mut peeked = chars.clone();
                    peeked.next(); // skip ':'
                    if peeked.next() == Some('-') {
                        // Found :- for default value
                        chars.next(); // consume ':'
                        chars.next(); // consume '-'
                        let mut default = String::new();
                        while let Some(&c) = chars.peek() {
                            if c == '}' {
                                chars.next(); // consume '}'
                                break;
                            }
                            default.push(c);
                            chars.next();
                        }
                        default_value = Some(default);
                        // The default consumed the closing brace: the placeholder is complete
                        break;
                    } else {
                        var_name.push(c);
                        chars.next();
                    }
                } else {
                    var_name.push(c);
                    chars.next();
                }
            }

            // Look up the environment variable
            match variables.get(&var_name) {
                Some(value) => result.push_str(&value),
                None => {
                    if let Some(default) = default_value {
                        result.push_str(&default);
                    } else {
                        anyhow::bail!("Required environment variable '{}' not set", var_name);
                    }
                }
            }
        } else {
            result.push(ch);
        }
    }

    Ok(result)
}
