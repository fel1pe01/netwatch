//! Multi-site monitoring (Objective 9), agent side. With `upstream.enabled` every
//! check result and event is also queued in `upstream_outbox`, in the same transaction
//! that stores it (`CheckResultWriter::with_outbox`), and [`Forwarder`] sends the queue
//! in batches to the central collector (`multisite.rs`). The queue survives restarts
//! and a central that is down; the central drops what it already has, so a batch
//! resent after a lost answer does no harm. The topology is not queued: only its
//! current state matters, so the whole graph is sent when it changes.

use crate::multisite::{
    valid_ident, AgentInfo, Batch, IngestSummary, RegisterAnswer, TopologyReport, MAX_BATCH_LIMIT,
    MAX_BODY_BYTES, SCHEMA_VERSION,
};
use crate::storage::try_to_write;
use crate::topology::{TopologyEdge, TopologyNode};
use crate::topology_store::TopologyStore;
use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};
use sqlx::{Row, Sqlite, SqlitePool, Transaction};
use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;

/// Environment variable with the agent's token (role `agent` at the central, username
/// = `upstream.agent_id`). Never in the YAML.
pub const TOKEN_ENV: &str = "NETWATCH_UPSTREAM_TOKEN";
/// At most this many batches per flush, so a long backlog does not hold back the
/// heartbeats.
const MAX_BATCHES_PER_FLUSH: usize = 20;
/// Payloads of one batch, in bytes: well below what the central reads.
const MAX_BATCH_BYTES: usize = MAX_BODY_BYTES / 2;
/// The answers are small: a longer one does not come from a netwatch.
const MAX_ANSWER_BYTES: usize = 64 * 1024;
const MAX_BACKOFF: Duration = Duration::from_secs(60);

/// Items sent to the central, by kind (result, event) and outcome.
pub static UPSTREAM_ITEMS_TOTAL: Lazy<prometheus::IntCounterVec> = Lazy::new(|| {
    prometheus::register_int_counter_vec!(
        "netwatch_upstream_items_total",
        "Results and events of this agent, by kind (result, event) and outcome at the central (accepted, duplicate, rejected)",
        &["kind", "outcome"]
    )
    .expect("failed to create counter")
});

pub static UPSTREAM_DROPPED_TOTAL: Lazy<prometheus::IntCounter> = Lazy::new(|| {
    prometheus::register_int_counter!(
        "netwatch_upstream_dropped_total",
        "Results and events dropped from the outbox of this agent without reaching the central"
    )
    .expect("failed to create counter")
});

pub static UPSTREAM_REQUESTS_TOTAL: Lazy<prometheus::IntCounterVec> = Lazy::new(|| {
    prometheus::register_int_counter_vec!(
        "netwatch_upstream_requests_total",
        "Requests of this agent to the central, by call (register, heartbeat, ingest, topology) and outcome (ok, error)",
        &["call", "outcome"]
    )
    .expect("failed to create counter")
});

pub static UPSTREAM_BUFFERED: Lazy<prometheus::IntGauge> = Lazy::new(|| {
    prometheus::register_int_gauge!(
        "netwatch_upstream_buffered_items",
        "Results and events waiting in the outbox of this agent"
    )
    .expect("failed to create gauge")
});

/// Makes every series of the agent side exist, at 0.
pub fn init_metrics() {
    IngestSummary::default().count_into(&UPSTREAM_ITEMS_TOTAL);
    Lazy::force(&UPSTREAM_DROPPED_TOTAL);
    Lazy::force(&UPSTREAM_BUFFERED);
    for call in ["register", "heartbeat", "ingest", "topology"] {
        for outcome in ["ok", "error"] {
            UPSTREAM_REQUESTS_TOTAL.with_label_values(&[call, outcome]);
        }
    }
}

/// `upstream` section: this instance is an agent of a central netwatch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamConfig {
    /// Forward check results, events and topology to the central (the token comes from
    /// `NETWATCH_UPSTREAM_TOKEN`).
    #[serde(default)]
    pub enabled: bool,
    /// Base URL of the central (`https://central.example:8080`). Operator configuration,
    /// https only and without redirects, so it does not go through `SsrfPolicy` (like
    /// `telegram.api_base_url`): a central is often at a private address.
    #[serde(default)]
    pub url: String,
    /// Id of this agent: the username of its token at the central.
    #[serde(default)]
    pub agent_id: String,
    /// Site this agent measures from.
    #[serde(default)]
    pub site_id: String,
    /// PEM CA certificates to trust for the central instead of the system store.
    #[serde(default)]
    pub ca_file: Option<String>,
    /// Client certificate and key (PEM) for a central that requires mTLS.
    #[serde(default)]
    pub client_cert_file: Option<String>,
    #[serde(default)]
    pub client_key_file: Option<String>,
    /// Accept an `http://` URL. The token then travels in clear: tests and labs only.
    #[serde(default)]
    pub allow_http: bool,
    #[serde(default = "default_flush_interval")]
    pub flush_interval_seconds: u64,
    #[serde(default = "default_heartbeat_interval")]
    pub heartbeat_interval_seconds: u64,
    /// Results plus events per request (less if the central's `collector.max_batch` is).
    #[serde(default = "default_batch_size")]
    pub batch_size: usize,
    /// Outbox size limit: beyond it the oldest items are dropped (and counted).
    #[serde(default = "default_max_buffered")]
    pub max_buffered: u64,
    #[serde(default = "default_timeout")]
    pub timeout_seconds: u64,
}

fn default_flush_interval() -> u64 {
    10
}

fn default_heartbeat_interval() -> u64 {
    30
}

fn default_batch_size() -> usize {
    500
}

fn default_max_buffered() -> u64 {
    1_000_000
}

fn default_timeout() -> u64 {
    10
}

impl Default for UpstreamConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            url: String::new(),
            agent_id: String::new(),
            site_id: String::new(),
            ca_file: None,
            client_cert_file: None,
            client_key_file: None,
            allow_http: false,
            flush_interval_seconds: default_flush_interval(),
            heartbeat_interval_seconds: default_heartbeat_interval(),
            batch_size: default_batch_size(),
            max_buffered: default_max_buffered(),
            timeout_seconds: default_timeout(),
        }
    }
}

/// An optional path: a blank one counts as absent.
fn file(path: &Option<String>) -> Option<&str> {
    path.as_deref().map(str::trim).filter(|p| !p.is_empty())
}

impl UpstreamConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=3600).contains(&self.flush_interval_seconds) {
            return Err("upstream.flush_interval_seconds must be between 1 and 3600".into());
        }
        if !(5..=3600).contains(&self.heartbeat_interval_seconds) {
            return Err("upstream.heartbeat_interval_seconds must be between 5 and 3600".into());
        }
        if !(1..=MAX_BATCH_LIMIT).contains(&self.batch_size) {
            return Err(format!(
                "upstream.batch_size must be between 1 and {MAX_BATCH_LIMIT}"
            ));
        }
        if !(1000..=100_000_000).contains(&self.max_buffered) {
            return Err("upstream.max_buffered must be between 1000 and 100000000".into());
        }
        if !(1..=120).contains(&self.timeout_seconds) {
            return Err("upstream.timeout_seconds must be between 1 and 120".into());
        }
        if file(&self.client_cert_file).is_some() != file(&self.client_key_file).is_some() {
            return Err(
                "upstream.client_cert_file and upstream.client_key_file go together".into(),
            );
        }
        if !self.enabled {
            return Ok(());
        }
        if !valid_ident(&self.agent_id) {
            return Err(
                "upstream.agent_id must be 1-64 characters out of A-Z a-z 0-9 . _ -".into(),
            );
        }
        if !valid_ident(&self.site_id) {
            return Err("upstream.site_id must be 1-64 characters out of A-Z a-z 0-9 . _ -".into());
        }
        let raw = self.url.trim();
        // Without the URL, which may have a password
        let err = |why: &str| format!("upstream.url: {why}");
        if raw.is_empty() {
            return Err("upstream.url is required when upstream.enabled is true".into());
        }
        if raw.len() > 512 {
            return Err(err("longer than 512 characters"));
        }
        let url = url::Url::parse(raw).map_err(|e| err(&e.to_string()))?;
        match url.scheme() {
            "https" => {}
            "http" if self.allow_http => {}
            "http" => {
                return Err(err(
                    "must be https (upstream.allow_http accepts http for tests: the token would travel in clear)",
                ))
            }
            _ => return Err(err("must be https")),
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

    /// The URL without the trailing slash.
    pub fn base(&self) -> String {
        self.url.trim().trim_end_matches('/').to_string()
    }
}

/// sha256 of the effective configuration, API tokens left out: two agents with the
/// same hash run the same configuration.
pub fn config_hash(config: &crate::config::Config) -> String {
    let mut value = serde_json::to_value(config).unwrap_or(serde_json::Value::Null);
    if let Some(auth) = value.get_mut("auth").and_then(|a| a.as_object_mut()) {
        auth.remove("tokens");
    }
    crate::json::sha256(value)
}

/// What a row of the outbox holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Result,
    Event,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Kind::Result => "result",
            Kind::Event => "event",
        }
    }
}

/// Queues an item for the central, in the transaction that stores it.
pub async fn enqueue(
    tx: &mut Transaction<'_, Sqlite>,
    kind: Kind,
    item: &impl Serialize,
) -> Result<(), sqlx::Error> {
    let payload = serde_json::to_string(item).map_err(|e| sqlx::Error::Encode(Box::new(e)))?;
    sqlx::query("INSERT INTO upstream_outbox (kind, payload, created_at) VALUES (?, ?, ?)")
        .bind(kind.as_str())
        .bind(payload)
        .bind(chrono::Utc::now().to_rfc3339())
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Items waiting in the outbox. Rows only leave it from the front ([`ack`], [`trim`])
/// and `seq` has no gaps, so its ends give the count without reading a long queue.
pub async fn pending(pool: &SqlitePool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT COALESCE((SELECT MAX(seq) FROM upstream_outbox) \
         - (SELECT MIN(seq) FROM upstream_outbox) + 1, 0)",
    )
    .fetch_one(pool)
    .await
}

/// A row of the outbox.
#[derive(Debug, Clone, PartialEq)]
pub struct Queued {
    pub seq: i64,
    pub kind: Kind,
    pub payload: String,
}

/// The oldest queued items.
pub async fn next_batch(pool: &SqlitePool, limit: usize) -> Result<Vec<Queued>, sqlx::Error> {
    let rows = sqlx::query("SELECT seq, kind, payload FROM upstream_outbox ORDER BY seq LIMIT ?")
        .bind(i64::try_from(limit).unwrap_or(i64::MAX))
        .fetch_all(pool)
        .await?;
    rows.iter()
        .map(|row| {
            let kind: String = row.try_get("kind")?;
            Ok(Queued {
                seq: row.try_get("seq")?,
                // The table's CHECK allows no other value
                kind: if kind == Kind::Event.as_str() {
                    Kind::Event
                } else {
                    Kind::Result
                },
                payload: row.try_get("payload")?,
            })
        })
        .collect()
}

/// How many items from the front fit in one request: at least one.
fn fitting(batch: &[Queued], max_bytes: usize) -> usize {
    let mut bytes = 0;
    batch
        .iter()
        .take_while(|q| {
            bytes += q.payload.len();
            bytes <= max_bytes
        })
        .count()
        .max(1)
}

/// Removes the items up to `seq`, once the central has them.
pub async fn ack(pool: &SqlitePool, seq: i64) -> Result<u64, sqlx::Error> {
    let done = sqlx::query("DELETE FROM upstream_outbox WHERE seq <= ?")
        .bind(seq)
        .execute(pool)
        .await?;
    Ok(done.rows_affected())
}

/// Keeps the newest `max` items and drops the rest. Returns how many were dropped.
pub async fn trim(pool: &SqlitePool, max: u64) -> Result<u64, sqlx::Error> {
    let done = sqlx::query(
        "DELETE FROM upstream_outbox WHERE seq <= (SELECT MAX(seq) FROM upstream_outbox) - ?",
    )
    .bind(i64::try_from(max).unwrap_or(i64::MAX))
    .execute(pool)
    .await?;
    Ok(done.rows_affected())
}

/// sha256 of a topology without its timestamps, which change on every discovery run:
/// two graphs with the same hash show the same network.
fn topology_hash(nodes: &[TopologyNode], edges: &[TopologyEdge]) -> String {
    let nodes: Vec<_> = nodes
        .iter()
        .map(|n| serde_json::json!([n.id, n.node_type, n.label, n.state, n.properties]))
        .collect();
    let edges: Vec<_> = edges
        .iter()
        .map(|e| {
            serde_json::json!([
                e.id,
                e.source,
                e.target,
                e.edge_type,
                e.provenance,
                e.confidence
            ])
        })
        .collect();
    crate::json::sha256(serde_json::json!([nodes, edges]))
}

#[derive(Debug, thiserror::Error)]
pub enum UpstreamError {
    #[error("{0}")]
    Config(String),
    #[error("cannot read {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
    #[error("TLS setup for the central failed: {0}")]
    Tls(reqwest::Error),
}

/// Why a call to the central failed.
#[derive(Debug)]
pub enum Failure {
    /// The central does not know this agent (404 to a heartbeat, 409 to the rest).
    NotRegistered,
    /// The central refused the request: 401/403 (token) or another 4xx.
    Refused(u16, String),
    /// No answer, a 5xx, a 408/429 or an unreadable answer.
    Unavailable(String),
    /// The local outbox or topology could not be read or updated.
    Storage(String),
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Failure::NotRegistered => write!(f, "the central does not know this agent"),
            Failure::Refused(status, body) => write!(f, "refused with HTTP {status}: {body}"),
            Failure::Unavailable(why) => write!(f, "central unavailable: {why}"),
            Failure::Storage(e) => write!(f, "local database error: {e}"),
        }
    }
}

fn read(path: &str) -> Result<Vec<u8>, UpstreamError> {
    std::fs::read(path).map_err(|source| UpstreamError::Read {
        path: path.to_string(),
        source,
    })
}

fn storage(e: impl fmt::Display) -> Failure {
    Failure::Storage(e.to_string())
}

/// An error with its causes: reqwest leaves what matters ("certificate has expired",
/// "Connection refused") to them.
fn with_causes(e: &dyn std::error::Error) -> String {
    let mut text = e.to_string();
    let mut cause = e.source();
    while let Some(c) = cause {
        let c_text = c.to_string();
        if !text.contains(&c_text) {
            text.push_str(": ");
            text.push_str(&c_text);
        }
        cause = c.source();
    }
    text
}

/// The start of a text of the central, fit for one log line.
fn excerpt(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(200)
        .collect()
}

/// Reads an answer of the central, up to [`MAX_ANSWER_BYTES`].
async fn answer(mut resp: reqwest::Response) -> Result<Vec<u8>, Failure> {
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| Failure::Unavailable(with_causes(&e)))?
    {
        if body.len() + chunk.len() > MAX_ANSWER_BYTES {
            return Err(Failure::Unavailable(format!(
                "answer longer than {MAX_ANSWER_BYTES} bytes: is this a netwatch?"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn parse<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, Failure> {
    serde_json::from_slice(body)
        .map_err(|e| Failure::Unavailable(format!("unreadable answer: {e}")))
}

fn backoff(failures: u32) -> Duration {
    let exp = failures.saturating_sub(1).min(6);
    Duration::from_secs(1 << exp).min(MAX_BACKOFF)
}

/// Sends this agent's outbox and topology to the central.
pub struct Forwarder {
    client: reqwest::Client,
    base: String,
    token: String,
    pool: SqlitePool,
    /// What does not change; [`Forwarder::info`] adds the rest
    info: AgentInfo,
    /// Hash of the configuration in force, which a reload changes
    config_hash: watch::Receiver<String>,
    batch_size: usize,
    /// `batch_size`, or the central's `collector.max_batch` if it is smaller.
    batch_limit: AtomicUsize,
    max_buffered: u64,
    flush_every: Duration,
    heartbeat_every: Duration,
}

/// What an agent talks to its central with: a client with the certificates of the configuration, and
/// its token. An error is a reason not to start.
pub fn credentials(
    config: &UpstreamConfig,
    token: &str,
) -> Result<(reqwest::Client, String), UpstreamError> {
    config.validate().map_err(UpstreamError::Config)?;
    let token = token.trim().to_string();
    if token.is_empty() {
        return Err(UpstreamError::Config(format!(
            "the agent token is empty: set {TOKEN_ENV}"
        )));
    }
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(config.timeout_seconds))
        .connect_timeout(Duration::from_secs(config.timeout_seconds))
        .https_only(!config.allow_http)
        // A redirect would carry the token to another address
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("netwatch-agent/", env!("CARGO_PKG_VERSION")));
    if let Some(path) = file(&config.ca_file) {
        let certs =
            reqwest::Certificate::from_pem_bundle(&read(path)?).map_err(UpstreamError::Tls)?;
        if certs.is_empty() {
            return Err(UpstreamError::Config(format!(
                "upstream.ca_file {path}: no certificate"
            )));
        }
        builder = builder.tls_certs_only(certs);
    }
    if let (Some(cert), Some(key)) = (
        file(&config.client_cert_file),
        file(&config.client_key_file),
    ) {
        let mut pem = read(cert)?;
        pem.push(b'\n');
        pem.extend(read(key)?);
        builder = builder.identity(reqwest::Identity::from_pem(&pem).map_err(UpstreamError::Tls)?);
    }
    let client = builder.build().map_err(UpstreamError::Tls)?;
    Ok((client, token))
}

impl Forwarder {
    pub fn new(
        config: &UpstreamConfig,
        token: String,
        pool: SqlitePool,
        config_hash: watch::Receiver<String>,
    ) -> Result<Self, UpstreamError> {
        let (client, token) = credentials(config, &token)?;
        Ok(Self {
            client,
            base: config.base(),
            token,
            pool,
            info: AgentInfo {
                agent_id: config.agent_id.clone(),
                site_id: config.site_id.clone(),
                version: Some(env!("CARGO_PKG_VERSION").to_string()),
                config_hash: None,
                hostname: crate::command::hostname(),
                buffered: None,
            },
            config_hash,
            batch_size: config.batch_size,
            batch_limit: AtomicUsize::new(config.batch_size),
            max_buffered: config.max_buffered,
            flush_every: Duration::from_secs(config.flush_interval_seconds),
            heartbeat_every: Duration::from_secs(config.heartbeat_interval_seconds),
        })
    }

    /// One call to the central: the body of a 2xx answer, or why there is none.
    async fn call(
        &self,
        call: &'static str,
        method: reqwest::Method,
        body: &impl Serialize,
    ) -> Result<Vec<u8>, Failure> {
        let result = self.request(call, method, body).await;
        UPSTREAM_REQUESTS_TOTAL
            .with_label_values(&[call, if result.is_ok() { "ok" } else { "error" }])
            .inc();
        result
    }

    async fn request(
        &self,
        call: &'static str,
        method: reqwest::Method,
        body: &impl Serialize,
    ) -> Result<Vec<u8>, Failure> {
        let body = serde_json::to_vec(body).map_err(storage)?;
        let resp = self
            .client
            .request(method, format!("{}/api/v1/agents/{call}", self.base))
            .bearer_auth(&self.token)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|e| Failure::Unavailable(with_causes(&e)))?;
        let status = resp.status();
        if status.is_success() {
            return answer(resp).await;
        }
        let code = status.as_u16();
        if code == 409 || (code == 404 && call == "heartbeat") {
            return Err(Failure::NotRegistered);
        }
        let text = answer(resp)
            .await
            .map(|b| excerpt(&String::from_utf8_lossy(&b)))
            .unwrap_or_default();
        Err(if status.is_client_error() && !matches!(code, 408 | 429) {
            Failure::Refused(code, text)
        } else {
            Failure::Unavailable(format!("HTTP {code}: {text}"))
        })
    }

    async fn info(&self) -> AgentInfo {
        let mut info = self.info.clone();
        info.config_hash = Some(self.config_hash.borrow().clone());
        info.buffered = pending(&self.pool)
            .await
            .ok()
            .and_then(|n| u64::try_from(n).ok());
        info
    }

    /// Announces this agent and learns how many items the central takes at once.
    pub async fn register(&self) -> Result<(), Failure> {
        let body = self
            .call("register", reqwest::Method::POST, &self.info().await)
            .await?;
        let answer: RegisterAnswer = parse(&body)?;
        self.batch_limit.store(
            self.batch_size.min(answer.max_batch).max(1),
            Ordering::Relaxed,
        );
        Ok(())
    }

    /// Tells the central that this agent is watching, which is not so if its database takes
    /// nothing: then it says nothing, and the central misses it.
    pub async fn heartbeat(&self) -> Result<(), Failure> {
        try_to_write(&self.pool).await.map_err(storage)?;
        self.call("heartbeat", reqwest::Method::POST, &self.info().await)
            .await?;
        Ok(())
    }

    /// Sends the topology if it is not the one in `sent` (its hash). Returns whether it
    /// was sent.
    pub async fn sync_topology(&self, sent: &mut Option<String>) -> Result<bool, Failure> {
        let store = TopologyStore::new(self.pool.clone());
        let (mut nodes, mut edges) = store.graph().await.map_err(storage)?;
        nodes.sort_by(|a, b| a.id.cmp(&b.id));
        edges.sort_by(|a, b| a.id.cmp(&b.id));
        let hash = topology_hash(&nodes, &edges);
        if sent.as_ref() == Some(&hash) {
            return Ok(false);
        }
        let report = TopologyReport {
            schema: SCHEMA_VERSION,
            agent_id: self.info.agent_id.clone(),
            site_id: self.info.site_id.clone(),
            nodes,
            edges,
        };
        if let Err(why) = report.validate() {
            // Trying again changes nothing until the topology does
            tracing::warn!("Topology not sent to the central: {why}");
            *sent = Some(hash);
            return Ok(false);
        }
        self.call("topology", reqwest::Method::PUT, &report).await?;
        *sent = Some(hash);
        Ok(true)
    }

    /// Sends what the outbox holds, oldest first, up to [`MAX_BATCHES_PER_FLUSH`]
    /// batches. Returns how many items the central took as new.
    pub async fn flush(&self) -> Result<u64, Failure> {
        let dropped = trim(&self.pool, self.max_buffered).await.map_err(storage)?;
        if dropped > 0 {
            UPSTREAM_DROPPED_TOTAL.inc_by(dropped);
            tracing::warn!(
                "Upstream outbox full (upstream.max_buffered {}): the {} oldest items were dropped",
                self.max_buffered,
                dropped
            );
        }
        let sent = self.send_batches().await;
        if let Ok(n) = pending(&self.pool).await {
            UPSTREAM_BUFFERED.set(n);
        }
        sent
    }

    async fn send_batches(&self) -> Result<u64, Failure> {
        let mut accepted = 0;
        // Less if a proxy in front of the central takes less, which is found out each time: once it
        // is put right, sending little at once an agent that is behind would never catch up
        let mut max_bytes = MAX_BATCH_BYTES;
        for batch in 0..MAX_BATCHES_PER_FLUSH {
            let limit = self.batch_limit.load(Ordering::Relaxed);
            let mut queued = next_batch(&self.pool, limit).await.map_err(storage)?;
            if queued.is_empty() {
                break;
            }
            if batch == 0 {
                // What it sends is a sign of life too, and the same batch would go once and again
                // without ever leaving the outbox
                try_to_write(&self.pool).await.map_err(storage)?;
            }
            let fit = fitting(&queued, max_bytes);
            let more = queued.len() == limit || fit < queued.len();
            queued.truncate(fit);
            accepted += match self.send_batch(&queued).await {
                // The same batch would be refused for ever
                Err(Failure::Refused(413, _)) if queued.len() > 1 => {
                    let bytes: usize = queued.iter().map(|q| q.payload.len()).sum();
                    tracing::info!("The central does not take {bytes} bytes at once: sending half");
                    max_bytes = bytes / 2;
                    continue;
                }
                sent => sent?,
            };
            if let Some(last) = queued.last() {
                ack(&self.pool, last.seq).await.map_err(storage)?;
            }
            if !more {
                break;
            }
        }
        Ok(accepted)
    }

    async fn send_batch(&self, queued: &[Queued]) -> Result<u64, Failure> {
        let mut batch = Batch {
            schema: SCHEMA_VERSION,
            agent_id: self.info.agent_id.clone(),
            site_id: self.info.site_id.clone(),
            results: Vec::new(),
            events: Vec::new(),
        };
        for item in queued {
            match (serde_json::from_str(&item.payload), item.kind) {
                (Ok(value), Kind::Result) => batch.results.push(value),
                (Ok(value), Kind::Event) => batch.events.push(value),
                (Err(e), _) => {
                    UPSTREAM_DROPPED_TOTAL.inc();
                    tracing::warn!("Unreadable item {} dropped from the outbox: {e}", item.seq);
                }
            }
        }
        if batch.results.is_empty() && batch.events.is_empty() {
            return Ok(0);
        }
        let body = self.call("ingest", reqwest::Method::POST, &batch).await?;
        let summary: IngestSummary = parse(&body)?;
        summary.count_into(&UPSTREAM_ITEMS_TOTAL);
        let rejected = summary.results.rejected + summary.events.rejected;
        if rejected > 0 {
            tracing::warn!(
                "The central rejected {rejected} items: {}",
                excerpt(&summary.errors.join("; "))
            );
        }
        Ok(summary.results.accepted + summary.events.accepted)
    }

    fn report(&self, call: &str, failure: &Failure, failures: u32) {
        if failures != 1 && !failures.is_multiple_of(10) {
            return;
        }
        match failure {
            Failure::Refused(401 | 403, _) => tracing::error!(
                "Upstream {call} refused: check {TOKEN_ENV} (it must be a token with role agent and username {} at the central): {failure}",
                self.info.agent_id
            ),
            _ => tracing::warn!(
                "Upstream {call} failed ({failures} in a row; nothing leaves the outbox until the central has it): {failure}"
            ),
        }
    }

    /// Registers, then flushes the outbox and sends heartbeats and topology changes
    /// until shutdown. A central that is down or refuses is tried again after a pause
    /// that grows up to 60 s.
    pub async fn run(self, shutdown: CancellationToken) {
        // Stopping in the middle of a request loses nothing: the batch stays queued
        tokio::select! {
            _ = shutdown.cancelled() => {}
            _ = self.forward() => {}
        }
    }

    async fn forward(&self) {
        tracing::info!(
            "Forwarding check results, events and topology to {} as agent {} (site {})",
            self.base,
            self.info.agent_id,
            self.info.site_id
        );
        // Consecutive failures of each call. Registering does not clear those of the
        // flushes: a central that registers the agent and then refuses its batches
        // must see it come back less and less often.
        let (mut register_failures, mut flush_failures, mut beat_failures) = (0u32, 0u32, 0u32);
        let mut registered = false;
        let mut topology = None;
        let mut flush = tokio::time::interval(self.flush_every);
        flush.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut beat = tokio::time::interval(self.heartbeat_every);
        beat.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            if !registered {
                if let Err(e) = self.register().await {
                    register_failures += 1;
                    self.report("registration", &e, register_failures);
                    tokio::time::sleep(backoff(register_failures)).await;
                    continue;
                }
                registered = true;
                register_failures = 0;
                // The first heartbeat goes at once, to take the topology along
                topology = None;
                beat.reset_immediately();
                tracing::info!(
                    "Registered with the central as agent {} (site {})",
                    self.info.agent_id,
                    self.info.site_id
                );
            }
            tokio::select! {
                _ = flush.tick() => match self.flush().await {
                    Ok(_) => flush_failures = 0,
                    Err(Failure::NotRegistered) => registered = false,
                    Err(e) => {
                        flush_failures += 1;
                        self.report("ingest", &e, flush_failures);
                        // The central may have restarted with other limits: ask again
                        registered = !matches!(e, Failure::Refused(..));
                        tokio::time::sleep(backoff(flush_failures)).await;
                    }
                },
                _ = beat.tick() => {
                    let alive = async {
                        self.heartbeat().await?;
                        self.sync_topology(&mut topology).await
                    };
                    match alive.await {
                        Ok(_) => beat_failures = 0,
                        Err(Failure::NotRegistered) => registered = false,
                        Err(e) => {
                            beat_failures += 1;
                            self.report("heartbeat", &e, beat_failures);
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enabled() -> UpstreamConfig {
        UpstreamConfig {
            enabled: true,
            url: "https://central.example:8080/".into(),
            agent_id: "agent-a".into(),
            site_id: "site-a".into(),
            ..UpstreamConfig::default()
        }
    }

    #[test]
    fn the_same_configuration_has_the_same_hash() {
        // Each time, the labels are in another HashMap, that is, in another order
        let configured = || {
            let labels = ["a", "b", "c", "d", "e", "f", "g", "h"].map(|label| (label, "1"));
            let labels: std::collections::BTreeMap<_, _> = labels.into();
            let mut config = crate::config::Config::default();
            config.alert.rules = serde_json::from_value(serde_json::json!([{
                "id": "down", "name": "Down", "enabled": true, "entity_type": "service",
                "condition": { "type": "down" }, "severity": "critical", "cooldown_seconds": 60,
                "labels": labels,
            }]))
            .unwrap();
            config
        };
        let first = config_hash(&configured());
        for _ in 0..10 {
            assert_eq!(config_hash(&configured()), first);
        }
        let mut other = configured();
        other.alert.rules[0].labels.remove("h");
        assert_ne!(config_hash(&other), first);
    }

    #[test]
    fn a_disabled_upstream_needs_nothing() {
        assert!(UpstreamConfig::default().validate().is_ok());
    }

    #[test]
    fn the_central_is_reached_over_https_unless_http_is_allowed() {
        assert!(enabled().validate().is_ok());
        assert_eq!(enabled().base(), "https://central.example:8080");
        let mut c = enabled();
        c.url = "http://127.0.0.1:8080".into();
        assert!(c.validate().unwrap_err().contains("must be https"));
        c.allow_http = true;
        assert!(c.validate().is_ok());
        for bad in [
            "",
            "ftp://central",
            "https://user:pw@central",
            "https://central/?x=1",
            "not a url",
        ] {
            let mut c = enabled();
            c.url = bad.into();
            assert!(c.validate().is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn ids_limits_and_client_certificates_are_checked() {
        let mut c = enabled();
        c.agent_id = "agent a".into();
        assert!(c.validate().unwrap_err().contains("agent_id"));
        let mut c = enabled();
        c.site_id = String::new();
        assert!(c.validate().unwrap_err().contains("site_id"));
        let mut c = enabled();
        c.client_cert_file = Some("client.pem".into());
        assert!(c.validate().unwrap_err().contains("go together"));
        c.client_key_file = Some("client.key".into());
        assert!(c.validate().is_ok());
        let mut c = enabled();
        c.client_cert_file = Some("  ".into());
        assert!(c.validate().is_ok(), "a blank path counts as absent");
        let changes: [fn(&mut UpstreamConfig); 6] = [
            |c| c.batch_size = 0,
            |c| c.batch_size = 1001,
            |c| c.flush_interval_seconds = 0,
            |c| c.heartbeat_interval_seconds = 1,
            |c| c.max_buffered = 10,
            |c| c.timeout_seconds = 0,
        ];
        for change in changes {
            let mut c = enabled();
            change(&mut c);
            assert!(c.validate().is_err());
        }
    }

    /// Its database takes nothing: the batch would go once and again without leaving the outbox,
    /// and the central would take the agent for one that watches.
    #[tokio::test]
    async fn nothing_is_sent_that_could_not_be_crossed_out() {
        use sqlx::Connection;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.sqlite");
        let path = path.to_str().unwrap();
        let storage = crate::storage::Storage::connect_with_options(path, 50);
        let pool = storage.await.unwrap().pool;
        let mut tx = pool.begin().await.unwrap();
        enqueue(&mut tx, Kind::Event, &"x").await.unwrap();
        tx.commit().await.unwrap();
        let config = UpstreamConfig {
            url: "http://127.0.0.1:1".into(),
            allow_http: true,
            ..enabled()
        };
        let (_tell, hash) = watch::channel(String::new());
        let forwarder = Forwarder::new(&config, "token".into(), pool.clone(), hash).unwrap();
        let sent = forwarder.send_batches().await;
        assert!(
            matches!(sent, Err(Failure::Unavailable(_))),
            "nobody is there: {sent:?}"
        );

        let mut other = sqlx::SqliteConnection::connect(path).await.unwrap();
        let hold = sqlx::query("BEGIN IMMEDIATE");
        hold.execute(&mut other).await.unwrap();
        let sent = forwarder.send_batches().await;
        assert!(matches!(sent, Err(Failure::Storage(_))), "{sent:?}");
        assert_eq!(pending(&pool).await.unwrap(), 1);
    }

    #[tokio::test]
    async fn a_batch_that_a_proxy_does_not_take_goes_in_parts() {
        use crate::multisite::Tally;
        use axum::{http::StatusCode, routing::post, Json, Router};
        static TAKES: AtomicUsize = AtomicUsize::new(500);
        static ASKED: AtomicUsize = AtomicUsize::new(0);
        let central = post(|body: axum::body::Bytes| async move {
            ASKED.fetch_add(1, Ordering::Relaxed);
            if body.len() > TAKES.load(Ordering::Relaxed) {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            let batch: Batch = serde_json::from_slice(&body).unwrap();
            let events = Tally {
                accepted: batch.events.len() as u64,
                ..Tally::default()
            };
            Ok(Json(IngestSummary {
                events,
                ..IngestSummary::default()
            }))
        });
        let app = Router::new().route("/api/v1/agents/ingest", central);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.sqlite");
        let storage = crate::storage::Storage::connect(path.to_str().unwrap()).await;
        let pool = storage.unwrap().pool;
        let queue = async |items: Vec<String>| {
            let mut tx = pool.begin().await.unwrap();
            for item in items {
                enqueue(&mut tx, Kind::Event, &item).await.unwrap();
            }
            tx.commit().await.unwrap();
        };
        queue(vec!["x".repeat(100); 10]).await;
        let config = UpstreamConfig {
            url,
            allow_http: true,
            ..enabled()
        };
        let (_tell, hash) = watch::channel(String::new());
        let forwarder = Forwarder::new(&config, "token".into(), pool.clone(), hash).unwrap();
        assert_eq!(forwarder.flush().await.unwrap(), 10);
        assert_eq!(pending(&pool).await.unwrap(), 0);

        // One that does not fit on its own waits: it is not lost, and somebody has to know
        queue(vec!["x".repeat(1000)]).await;
        let sent = forwarder.flush().await;
        assert!(matches!(sent, Err(Failure::Refused(413, _))), "{sent:?}");
        assert_eq!(pending(&pool).await.unwrap(), 1);

        // Once the proxy has been put right, everything goes at once again
        TAKES.store(usize::MAX, Ordering::Relaxed);
        ASKED.store(0, Ordering::Relaxed);
        queue(vec!["x".repeat(100); 9]).await;
        assert_eq!(forwarder.flush().await.unwrap(), 10);
        assert_eq!(ASKED.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_batch_is_capped_by_bytes_but_never_empty() {
        let item = |bytes: usize| Queued {
            seq: 1,
            kind: Kind::Event,
            payload: "x".repeat(bytes),
        };
        let batch = [item(40), item(40), item(40)];
        assert_eq!(fitting(&batch, 1000), 3);
        assert_eq!(fitting(&batch, 80), 2);
        assert_eq!(fitting(&batch, 79), 1);
        assert_eq!(fitting(&batch, 10), 1, "an item that never fits still goes");
    }

    #[test]
    fn excerpts_of_an_answer_fit_in_a_log_line() {
        // 3 bytes per character: cutting at byte 200 would split one
        let text = excerpt(&"€".repeat(300));
        assert_eq!(text.chars().count(), 200);
        assert_eq!(excerpt("a\nb\u{1b}[31m"), "a b [31m");
    }

    #[test]
    fn the_topology_hash_ignores_when_things_were_seen() {
        use crate::topology::{NodeState, TopologyNodeType};
        let node = |state: NodeState, seconds: i64| {
            let at = chrono::DateTime::from_timestamp(seconds, 0).unwrap();
            TopologyNode {
                id: "n".into(),
                node_type: TopologyNodeType::Device,
                label: "n".into(),
                properties: (0..20)
                    .map(|i| (format!("p{i}"), serde_json::json!(i)))
                    .collect(),
                state,
                observed_at: at,
                created_at: at,
                updated_at: at,
            }
        };
        let hash = topology_hash(&[node(NodeState::Online, 1)], &[]);
        assert_eq!(hash, topology_hash(&[node(NodeState::Online, 2)], &[]));
        assert_ne!(hash, topology_hash(&[node(NodeState::Offline, 1)], &[]));
        assert_ne!(hash, topology_hash(&[], &[]));
    }

    #[test]
    fn backoff_doubles_up_to_a_minute() {
        assert_eq!(backoff(1), Duration::from_secs(1));
        assert_eq!(backoff(2), Duration::from_secs(2));
        assert_eq!(backoff(4), Duration::from_secs(8));
        assert_eq!(backoff(7), Duration::from_secs(60));
        assert_eq!(backoff(100), Duration::from_secs(60));
    }

    #[test]
    fn the_config_hash_is_stable_and_leaves_tokens_out() {
        let mut config = crate::config::Config::default();
        let a = config_hash(&config);
        assert_eq!(a.len(), 64);
        assert_eq!(a, config_hash(&config));
        config.auth.tokens.insert(
            "secret-token".into(),
            crate::auth::AuthUser::new("x".into(), crate::auth::Role::Viewer),
        );
        assert_eq!(a, config_hash(&config), "tokens must not change the hash");
        config.health.interval += 1;
        assert_ne!(a, config_hash(&config));
    }
}
