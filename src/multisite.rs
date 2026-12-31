//! Multi-site monitoring (Objective 9), central side. Agents (netwatch instances
//! with `upstream.enabled`, see `upstream.rs`) register, send heartbeats and forward
//! their check results, events and topology to the collector (`collector.enabled`).
//! Everything is kept apart by `agent_id` and `site_id`, a resent result or event is
//! recognised by the id the agent gave it, and the same target seen from each site
//! can be compared.
//!
//! Wire contract, `schema` 1: [`AgentInfo`], [`Batch`] ([`RemoteResult`],
//! [`RemoteEvent`]) and [`TopologyReport`]. Later versions may add fields (unknown ones
//! are ignored); a breaking change bumps [`SCHEMA_VERSION`], and a collector answers 400
//! to a schema it does not know.

use crate::check_recorder::MAX_ERROR_CHARS;
use crate::storage::{prune_in_batches, CheckResult, EventV2, PRUNE_BATCH};
use crate::topology::{TopologyEdge, TopologyNode};
use chrono::{DateTime, Duration, Utc};
use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};
use std::collections::HashMap;

/// Version of the format agents and collector exchange.
pub const SCHEMA_VERSION: u32 = 1;
/// Largest batch (results plus events) a collector can be configured to accept.
pub const MAX_BATCH_LIMIT: usize = 1000;
/// Largest body the ingest endpoints read: above what a full batch of
/// [`RemoteResult`]s with their longest texts takes.
pub const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_TOPOLOGY_NODES: usize = 5000;
pub const MAX_TOPOLOGY_EDGES: usize = 20_000;
const MAX_IDENT: usize = 64;
const MAX_RESULT_ID: usize = 64;
const MAX_ENTITY: usize = 256;
const MAX_TARGET: usize = 512;
const MAX_PROTOCOL: usize = 16;
const MAX_VERSION: usize = 64;
const MAX_HASH: usize = 128;
const MAX_HOSTNAME: usize = 253;
const MAX_LATENCY_MS: u64 = 3_600_000;
const MAX_EVENT_LABEL: usize = 64;
const MAX_DEDUP_KEY: usize = 1024;
/// Evidence or metadata of one event, or properties of one topology node, as JSON.
const MAX_JSON_BYTES: usize = 32 * 1024;
/// Results and events stamped further ahead of the collector's clock are rejected.
const MAX_CLOCK_SKEW_SECONDS: i64 = 300;
/// At most this many rejection reasons are returned for one batch.
const MAX_REPORTED_ERRORS: usize = 10;

const AGENT_STATUSES: [&str; 2] = ["online", "stale"];

/// Items received from agents, by kind (result, event) and outcome.
pub static COLLECTOR_ITEMS_TOTAL: Lazy<prometheus::IntCounterVec> = Lazy::new(|| {
    prometheus::register_int_counter_vec!(
        "netwatch_collector_items_total",
        "Results and events received from agents, by kind (result, event) and outcome (accepted, duplicate, rejected)",
        &["kind", "outcome"]
    )
    .expect("failed to create counter")
});

/// Registered agents by status; no agent or site ids as labels.
pub static COLLECTOR_AGENTS: Lazy<prometheus::IntGaugeVec> = Lazy::new(|| {
    prometheus::register_int_gauge_vec!(
        "netwatch_collector_agents",
        "Agents registered with this collector, by status (online, stale)",
        &["status"]
    )
    .expect("failed to create gauge")
});

/// Makes every series of the collector exist, at 0.
pub fn init_metrics() {
    IngestSummary::default().count_into(&COLLECTOR_ITEMS_TOTAL);
    for status in AGENT_STATUSES {
        COLLECTOR_AGENTS.with_label_values(&[status]);
    }
}

/// `collector` section: this instance accepts agents.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectorConfig {
    /// Accept registrations, heartbeats, results, events and topologies from agents
    /// (`/api/v1/agents/*`, tokens with role `agent`). Requires `auth.enabled`.
    #[serde(default)]
    pub enabled: bool,
    /// An agent without a heartbeat for this long is listed as `stale`.
    #[serde(default = "default_stale_after")]
    pub stale_after_seconds: u64,
    /// Remote results and events older than this are deleted by the retention job.
    #[serde(default = "default_retention_days")]
    pub retention_days: u32,
    /// Most results plus events accepted in one request (agents learn it when they
    /// register and send smaller batches).
    #[serde(default = "default_max_batch")]
    pub max_batch: usize,
    /// How many results of each agent are kept: beyond them the oldest go, however recent
    /// they are.
    #[serde(default = "default_max_results")]
    pub max_results_per_agent: u32,
    /// The same of its events, each of which can take a hundred times more.
    #[serde(default = "default_max_events")]
    pub max_events_per_agent: u32,
}

fn default_stale_after() -> u64 {
    120
}

fn default_retention_days() -> u32 {
    30
}

fn default_max_batch() -> usize {
    MAX_BATCH_LIMIT
}

/// 30 days of 115 checks every 30 seconds.
fn default_max_results() -> u32 {
    10_000_000
}

fn default_max_events() -> u32 {
    100_000
}

impl Default for CollectorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            stale_after_seconds: default_stale_after(),
            retention_days: default_retention_days(),
            max_batch: default_max_batch(),
            max_results_per_agent: default_max_results(),
            max_events_per_agent: default_max_events(),
        }
    }
}

impl CollectorConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !(30..=86_400).contains(&self.stale_after_seconds) {
            return Err("collector.stale_after_seconds must be between 30 and 86400".into());
        }
        if !(1..=365).contains(&self.retention_days) {
            return Err("collector.retention_days must be between 1 and 365".into());
        }
        if !(1..=MAX_BATCH_LIMIT).contains(&self.max_batch) {
            return Err(format!(
                "collector.max_batch must be between 1 and {MAX_BATCH_LIMIT}"
            ));
        }
        for (name, max) in [
            ("max_results_per_agent", self.max_results_per_agent),
            ("max_events_per_agent", self.max_events_per_agent),
        ] {
            if !(1000..=1_000_000_000).contains(&max) {
                return Err(format!(
                    "collector.{name} must be between 1000 and 1000000000"
                ));
            }
        }
        Ok(())
    }

    /// Without a sign of life for longer than this, an agent is `stale`.
    pub fn stale_after(&self) -> Duration {
        Duration::seconds(i64::try_from(self.stale_after_seconds).unwrap_or(i64::MAX / 1000))
    }

    /// Remote results and events from before this moment are deleted.
    pub fn keep_since(&self, now: DateTime<Utc>) -> DateTime<Utc> {
        now - Duration::days(i64::from(self.retention_days))
    }
}

/// Agent and site ids: 1-64 characters out of `A-Z a-z 0-9 . _ -`.
pub fn valid_ident(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_IDENT
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Requests an `agent` token may make; anything else answers 403 to it.
pub fn agent_may_call(method: &axum::http::Method, path: &str) -> bool {
    use axum::http::Method;
    match path {
        "/api/v1/agents/register" | "/api/v1/agents/heartbeat" | "/api/v1/agents/ingest" => {
            method == Method::POST
        }
        "/api/v1/agents/topology" => method == Method::PUT,
        _ => false,
    }
}

fn check_text(field: &str, value: Option<&str>, max: usize) -> Result<(), String> {
    match value {
        Some(v) if v.len() > max => Err(format!("{field} is longer than {max} bytes")),
        Some(v) if v.chars().any(char::is_control) => {
            Err(format!("{field} contains control characters"))
        }
        _ => Ok(()),
    }
}

fn check_required(field: &str, value: &str, max: usize) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!("{field} is empty"));
    }
    check_text(field, Some(value), max)
}

fn check_clock(field: &str, at: DateTime<Utc>, now: DateTime<Utc>) -> Result<(), String> {
    if at > now + Duration::seconds(MAX_CLOCK_SKEW_SECONDS) {
        return Err(format!(
            "{field} is more than {MAX_CLOCK_SKEW_SECONDS} s ahead of the collector's clock"
        ));
    }
    Ok(())
}

fn check_json(field: &str, value: &serde_json::Value) -> Result<(), String> {
    let len = serde_json::to_string(value).map_or(usize::MAX, |s| s.len());
    if len > MAX_JSON_BYTES {
        return Err(format!("{field} is larger than {MAX_JSON_BYTES} bytes"));
    }
    Ok(())
}

/// Body of `POST /api/v1/agents/register` and `POST /api/v1/agents/heartbeat`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AgentInfo {
    pub agent_id: String,
    pub site_id: String,
    #[serde(default)]
    pub version: Option<String>,
    /// sha256 of the agent's effective configuration (tokens left out).
    #[serde(default)]
    pub config_hash: Option<String>,
    #[serde(default)]
    pub hostname: Option<String>,
    /// Results waiting in the agent's outbox.
    #[serde(default)]
    pub buffered: Option<u64>,
}

impl AgentInfo {
    pub fn validate(&self) -> Result<(), String> {
        if !valid_ident(&self.agent_id) {
            return Err("agent_id must be 1-64 characters out of A-Z a-z 0-9 . _ -".into());
        }
        if !valid_ident(&self.site_id) {
            return Err("site_id must be 1-64 characters out of A-Z a-z 0-9 . _ -".into());
        }
        check_text("version", self.version.as_deref(), MAX_VERSION)?;
        check_text("config_hash", self.config_hash.as_deref(), MAX_HASH)?;
        check_text("hostname", self.hostname.as_deref(), MAX_HOSTNAME)
    }
}

/// One check result as an agent forwards it: the payload of its outbox and of the
/// batches it sends.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RemoteResult {
    /// Id the agent gave the result (its `check_results.id`). With the agent id, the
    /// key that turns a resent result into a duplicate.
    pub id: String,
    pub entity_id: String,
    pub target: String,
    pub protocol: String,
    pub success: bool,
    #[serde(default)]
    pub latency_ms: Option<u64>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub packet_loss_pct: Option<f64>,
    #[serde(default)]
    pub jitter_ms: Option<f64>,
    /// When the agent made the check, by the agent's clock (keep agents on NTP).
    pub observed_at: DateTime<Utc>,
}

impl RemoteResult {
    pub fn from_check(cr: &CheckResult) -> Self {
        Self {
            id: cr.id.clone(),
            entity_id: cr.entity_id.clone(),
            target: cr.target.clone(),
            protocol: cr.protocol.clone(),
            success: cr.success,
            latency_ms: cr.latency_ms.map(|v| u64::try_from(v).unwrap_or(u64::MAX)),
            error: cr
                .error
                .as_deref()
                .map(|e| e.chars().take(MAX_ERROR_CHARS).collect()),
            packet_loss_pct: cr.packet_loss_pct,
            jitter_ms: cr.jitter_ms,
            observed_at: cr.observed_at,
        }
    }

    pub fn validate(&self, now: DateTime<Utc>) -> Result<(), String> {
        check_required("id", &self.id, MAX_RESULT_ID)?;
        check_required("entity_id", &self.entity_id, MAX_ENTITY)?;
        check_required("target", &self.target, MAX_TARGET)?;
        if self.protocol.is_empty()
            || self.protocol.len() > MAX_PROTOCOL
            || !self
                .protocol
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
        {
            return Err("protocol must be 1-16 characters out of a-z 0-9 _ -".into());
        }
        if self.latency_ms.is_some_and(|l| l > MAX_LATENCY_MS) {
            return Err(format!("latency_ms is above {MAX_LATENCY_MS}"));
        }
        if self
            .packet_loss_pct
            .is_some_and(|p| !p.is_finite() || !(0.0..=100.0).contains(&p))
        {
            return Err("packet_loss_pct must be between 0 and 100".into());
        }
        if self.jitter_ms.is_some_and(|j| !j.is_finite() || j < 0.0) {
            return Err("jitter_ms must be a non-negative number".into());
        }
        check_clock("observed_at", self.observed_at, now)
    }
}

/// Answer to `POST /api/v1/agents/register`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RegisterAnswer {
    pub agent_id: String,
    pub site_id: String,
    pub registered_at: DateTime<Utc>,
    /// The [`SCHEMA_VERSION`] the collector reads.
    pub schema: u32,
    /// Most results plus events it takes in one request (`collector.max_batch`).
    pub max_batch: usize,
}

/// One event of an agent (`events_v2`): state changes of its checks, incidents,
/// topology changes, SNMP traps...
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RemoteEvent {
    /// Id the agent gave the event: with the agent id, the key against duplicates.
    pub id: String,
    /// Version of the agent's event format (`Event::schema_version`).
    pub schema_version: u32,
    pub event_type: String,
    pub event_ts: DateTime<Utc>,
    pub entity_id: String,
    pub entity_type: String,
    pub severity: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub dedup_key: String,
    #[serde(default)]
    pub evidence: serde_json::Value,
    #[serde(default)]
    pub metadata: serde_json::Value,
}

impl RemoteEvent {
    /// Evidence or metadata too long for the collector is replaced by a mark; the
    /// agent keeps it whole.
    pub fn from_event(ev: &EventV2) -> Self {
        let json = |s: &str| {
            if s.len() > MAX_JSON_BYTES {
                return serde_json::json!({"truncated": true, "bytes": s.len()});
            }
            serde_json::from_str(s).unwrap_or(serde_json::Value::Null)
        };
        Self {
            id: ev.id.clone(),
            schema_version: ev.schema_version,
            event_type: ev.event_type.clone(),
            event_ts: ev.event_ts,
            entity_id: ev.entity_id.clone(),
            entity_type: ev.entity_type.clone(),
            severity: ev.severity.clone(),
            state: ev.state.clone(),
            source: ev.source.clone(),
            dedup_key: ev.dedup_key.clone(),
            evidence: json(&ev.evidence),
            metadata: json(&ev.metadata),
        }
    }

    pub fn validate(&self, now: DateTime<Utc>) -> Result<(), String> {
        check_required("id", &self.id, MAX_RESULT_ID)?;
        check_required("event_type", &self.event_type, MAX_EVENT_LABEL)?;
        check_required("entity_id", &self.entity_id, MAX_ENTITY)?;
        check_required("entity_type", &self.entity_type, MAX_EVENT_LABEL)?;
        check_required("severity", &self.severity, MAX_EVENT_LABEL)?;
        check_text("state", Some(&self.state), MAX_EVENT_LABEL)?;
        check_text("source", Some(&self.source), MAX_ENTITY)?;
        check_text("dedup_key", Some(&self.dedup_key), MAX_DEDUP_KEY)?;
        check_json("evidence", &self.evidence)?;
        check_json("metadata", &self.metadata)?;
        check_clock("event_ts", self.event_ts, now)
    }
}

/// Body of `POST /api/v1/agents/ingest`. The items are read one by one, so a malformed
/// one is rejected alone instead of stopping the agent's whole outbox.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Batch {
    pub schema: u32,
    pub agent_id: String,
    pub site_id: String,
    #[serde(default)]
    pub results: Vec<serde_json::Value>,
    #[serde(default)]
    pub events: Vec<serde_json::Value>,
}

/// Body of `PUT /api/v1/agents/topology`: the agent's whole graph, in the format of
/// `GET /api/v1/topology`. It replaces the previous one.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopologyReport {
    pub schema: u32,
    pub agent_id: String,
    pub site_id: String,
    pub nodes: Vec<TopologyNode>,
    pub edges: Vec<TopologyEdge>,
}

impl TopologyReport {
    pub fn validate(&self) -> Result<(), String> {
        if self.nodes.len() > MAX_TOPOLOGY_NODES {
            return Err(format!("more than {MAX_TOPOLOGY_NODES} nodes"));
        }
        if self.edges.len() > MAX_TOPOLOGY_EDGES {
            return Err(format!("more than {MAX_TOPOLOGY_EDGES} edges"));
        }
        for n in &self.nodes {
            check_required("node id", &n.id, MAX_TARGET)?;
            check_text("node label", Some(&n.label), MAX_TARGET)?;
            check_json("node properties", &serde_json::json!(n.properties))?;
        }
        for e in &self.edges {
            check_required("edge id", &e.id, 2 * MAX_TARGET)?;
            check_required("edge source", &e.source, MAX_TARGET)?;
            check_required("edge target", &e.target, MAX_TARGET)?;
        }
        Ok(())
    }
}

/// What happened to the results or the events of a batch.
#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct Tally {
    pub accepted: u64,
    /// Already stored by an earlier batch.
    pub duplicates: u64,
    pub rejected: u64,
}

/// Answer to a batch.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
pub struct IngestSummary {
    pub results: Tally,
    pub events: Tally,
    /// The first reasons for rejected items, as `results[index]: reason`.
    #[serde(default)]
    pub errors: Vec<String>,
}

impl IngestSummary {
    /// Adds the batch to a counter with labels `kind` and `outcome`.
    pub fn count_into(&self, counter: &prometheus::IntCounterVec) {
        for (kind, tally) in [("result", self.results), ("event", self.events)] {
            for (outcome, n) in [
                ("accepted", tally.accepted),
                ("duplicate", tally.duplicates),
                ("rejected", tally.rejected),
            ] {
                counter.with_label_values(&[kind, outcome]).inc_by(n);
            }
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CollectorError {
    #[error("agent {0} is not registered")]
    NotRegistered(String),
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
}

/// Reads each item on its own and keeps the valid ones; the others are counted and
/// their reasons added to `errors`.
fn parse_items<T: serde::de::DeserializeOwned>(
    kind: &str,
    values: Vec<serde_json::Value>,
    validate: impl Fn(&T) -> Result<(), String>,
    errors: &mut Vec<String>,
) -> (Vec<T>, u64) {
    let mut valid = Vec::with_capacity(values.len());
    let mut rejected = 0;
    for (i, value) in values.into_iter().enumerate() {
        let parsed = serde_json::from_value::<T>(value)
            .map_err(|e| e.to_string())
            .and_then(|item| validate(&item).map(|()| item));
        match parsed {
            Ok(item) => valid.push(item),
            Err(why) => {
                rejected += 1;
                if errors.len() < MAX_REPORTED_ERRORS {
                    errors.push(format!("{kind}[{i}]: {why}"));
                }
            }
        }
    }
    (valid, rejected)
}

/// The valid results and events of a batch, and a summary with the rejected ones.
pub fn parse_batch(
    results: Vec<serde_json::Value>,
    events: Vec<serde_json::Value>,
    now: DateTime<Utc>,
) -> (Vec<RemoteResult>, Vec<RemoteEvent>, IngestSummary) {
    let mut summary = IngestSummary::default();
    let (results, bad_results) = parse_items(
        "results",
        results,
        |r: &RemoteResult| r.validate(now),
        &mut summary.errors,
    );
    let (events, bad_events) = parse_items(
        "events",
        events,
        |e: &RemoteEvent| e.validate(now),
        &mut summary.errors,
    );
    summary.results.rejected = bad_results;
    summary.events.rejected = bad_events;
    (results, events, summary)
}

fn buffered(info: &AgentInfo) -> Option<i64> {
    info.buffered.map(|b| i64::try_from(b).unwrap_or(i64::MAX))
}

/// Registers an agent, or registers it again (after a restart): its metadata and
/// site are replaced, the counters kept.
pub async fn register(
    pool: &SqlitePool,
    info: &AgentInfo,
    now: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    let now = now.to_rfc3339();
    sqlx::query(
        "INSERT INTO agents (agent_id, site_id, version, config_hash, hostname, buffered, \
         first_seen_at, registered_at, last_seen_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) \
         ON CONFLICT(agent_id) DO UPDATE SET site_id = excluded.site_id, \
         version = excluded.version, config_hash = excluded.config_hash, \
         hostname = excluded.hostname, buffered = excluded.buffered, \
         registered_at = excluded.registered_at, last_seen_at = excluded.last_seen_at",
    )
    .bind(&info.agent_id)
    .bind(&info.site_id)
    .bind(&info.version)
    .bind(&info.config_hash)
    .bind(&info.hostname)
    .bind(buffered(info))
    .bind(&now)
    .bind(&now)
    .bind(&now)
    .execute(pool)
    .await?;
    Ok(())
}

/// Records a heartbeat. `false` when the agent is not registered (it should register).
pub async fn heartbeat(
    pool: &SqlitePool,
    info: &AgentInfo,
    now: DateTime<Utc>,
) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "UPDATE agents SET site_id = ?, version = ?, config_hash = ?, hostname = ?, \
         buffered = ?, last_seen_at = ? WHERE agent_id = ?",
    )
    .bind(&info.site_id)
    .bind(&info.version)
    .bind(&info.config_hash)
    .bind(&info.hostname)
    .bind(buffered(info))
    .bind(now.to_rfc3339())
    .bind(&info.agent_id)
    .execute(pool)
    .await?;
    Ok(done.rows_affected() > 0)
}

/// Marks the agent as seen; `NotRegistered` when there is no such agent. The first
/// statement of the ingest transactions: starting with a write takes SQLite's write
/// lock at once (waiting `busy_timeout`), whereas a transaction that reads first and
/// writes later fails with `SQLITE_BUSY_SNAPSHOT` as soon as another writer commits.
async fn touch(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    agent_id: &str,
    now: DateTime<Utc>,
) -> Result<(), CollectorError> {
    let done = sqlx::query("UPDATE agents SET last_seen_at = ? WHERE agent_id = ?")
        .bind(now.to_rfc3339())
        .bind(agent_id)
        .execute(&mut **tx)
        .await?;
    if done.rows_affected() == 0 {
        return Err(CollectorError::NotRegistered(agent_id.to_string()));
    }
    Ok(())
}

/// Stores the results and events of a registered agent in one transaction, ignoring
/// the ones already stored. Returns what was new and what was not. An agent that has more
/// than `limits` allows loses its oldest ones.
pub async fn ingest(
    pool: &SqlitePool,
    agent_id: &str,
    site_id: &str,
    results: &[RemoteResult],
    events: &[RemoteEvent],
    now: DateTime<Utc>,
    limits: &CollectorConfig,
) -> Result<(Tally, Tally), CollectorError> {
    let mut tx = pool.begin().await?;
    touch(&mut tx, agent_id, now).await?;
    let received = now.to_rfc3339();
    let mut new_results = Tally::default();
    let mut newest: Option<DateTime<Utc>> = None;
    for r in results {
        // In bytes: there are as many of these as the agent wants, up to its maximum
        let error = r.error.as_deref();
        let error = error.map(|e| &e[..e.floor_char_boundary(MAX_ERROR_CHARS)]);
        let done = sqlx::query(
            "INSERT OR IGNORE INTO remote_check_results (agent_id, result_id, site_id, \
             entity_id, target, protocol, success, latency_ms, error, packet_loss_pct, \
             jitter_ms, observed_at, received_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(agent_id)
        .bind(&r.id)
        .bind(site_id)
        .bind(&r.entity_id)
        .bind(&r.target)
        .bind(&r.protocol)
        .bind(r.success)
        .bind(r.latency_ms.and_then(|l| i64::try_from(l).ok()))
        .bind(error)
        .bind(r.packet_loss_pct)
        .bind(r.jitter_ms)
        .bind(r.observed_at.to_rfc3339())
        .bind(&received)
        .execute(&mut *tx)
        .await?;
        if done.rows_affected() == 1 {
            new_results.accepted += 1;
            newest = newest.max(Some(r.observed_at));
        } else {
            new_results.duplicates += 1;
        }
    }
    let mut new_events = Tally::default();
    for e in events {
        let done = sqlx::query(
            "INSERT OR IGNORE INTO remote_events (agent_id, event_id, site_id, schema_version, \
             event_type, event_ts, entity_id, entity_type, severity, state, source, dedup_key, \
             evidence, metadata, received_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(agent_id)
        .bind(&e.id)
        .bind(site_id)
        .bind(i64::from(e.schema_version))
        .bind(&e.event_type)
        .bind(e.event_ts.to_rfc3339())
        .bind(&e.entity_id)
        .bind(&e.entity_type)
        .bind(&e.severity)
        .bind(&e.state)
        .bind(&e.source)
        .bind(&e.dedup_key)
        .bind(e.evidence.to_string())
        .bind(e.metadata.to_string())
        .bind(&received)
        .execute(&mut *tx)
        .await?;
        if done.rows_affected() == 1 {
            new_events.accepted += 1;
        } else {
            new_events.duplicates += 1;
        }
    }
    let newest = newest.map(|t| t.to_rfc3339());
    let (all_results, all_events): (i64, i64) = sqlx::query_as(
        "UPDATE agents SET results_received = results_received + ?, \
         events_received = events_received + ?, last_result_at = \
         CASE WHEN ? IS NOT NULL AND (last_result_at IS NULL OR last_result_at < ?) \
         THEN ? ELSE last_result_at END WHERE agent_id = ? \
         RETURNING results_received, events_received",
    )
    .bind(i64::try_from(new_results.accepted).unwrap_or(i64::MAX))
    .bind(i64::try_from(new_events.accepted).unwrap_or(i64::MAX))
    .bind(&newest)
    .bind(&newest)
    .bind(&newest)
    .bind(agent_id)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    for (of, max, all, new) in [
        (
            &RESULTS,
            limits.max_results_per_agent,
            all_results,
            new_results,
        ),
        (&EVENTS, limits.max_events_per_agent, all_events, new_events),
    ] {
        if time_to_count(max, all, new.accepted) {
            // What arrived is stored: the agent must not send it again because of this
            if let Err(e) = keep_newest(pool, of, agent_id, max).await {
                tracing::warn!("Failed to delete what agent {agent_id} has over its maximum: {e}");
            }
        }
    }
    Ok((new_results, new_events))
}

/// A table with what the agents send, and how to find in it the oldest of one of them. The index
/// has the date and the agent: if it is not named, SQLite takes the key of the table, which does
/// not have the date, and reads every row of the agent.
struct Sent {
    what: &'static str,
    count: &'static str,
    /// The first and the last date of the oldest ones.
    oldest: &'static str,
    /// Some of those between two dates, from the oldest. Says the dates of what went.
    delete: &'static str,
}

macro_rules! sent {
    ($what:literal, $table:literal, $index:literal, $at:literal) => {
        Sent {
            what: $what,
            count: concat!("SELECT COUNT(*) FROM ", $table, " WHERE agent_id = ?"),
            oldest: concat!(
                "SELECT MIN(at), MAX(at) FROM (SELECT ",
                $at,
                " AS at FROM ",
                $table,
                " INDEXED BY ",
                $index,
                " WHERE agent_id = ? ORDER BY ",
                $at,
                " LIMIT ?)"
            ),
            delete: concat!(
                "DELETE FROM ",
                $table,
                " WHERE rowid IN (SELECT rowid FROM ",
                $table,
                " INDEXED BY ",
                $index,
                " WHERE agent_id = ? AND ",
                $at,
                " BETWEEN ? AND ? ORDER BY ",
                $at,
                " LIMIT ?) RETURNING ",
                $at
            ),
        }
    };
}

const RESULTS: Sent = sent!(
    "results",
    "remote_check_results",
    "idx_remote_check_results_newest",
    "observed_at"
);
const EVENTS: Sent = sent!(
    "events",
    "remote_events",
    "idx_remote_events_newest",
    "event_ts"
);

/// Whether an agent that has just sent `new` ones, `all` since it is known, has to be counted.
/// To count takes a while when they are millions: it is done once in a while, and before there is
/// more than a hundredth too many.
fn time_to_count(max: u32, all: i64, new: u64) -> bool {
    let every = i64::from(max / 100).clamp(1, PRUNE_BATCH);
    let before = all.saturating_sub(i64::try_from(new).unwrap_or(i64::MAX));
    all > i64::from(max) && all / every != before / every
}

/// Deletes what an agent has sent but the newest `max`. Returns how many went, and whether it
/// has all that it can.
async fn keep_newest(
    pool: &SqlitePool,
    sent: &Sent,
    agent_id: &str,
    max: u32,
) -> Result<(u64, bool), sqlx::Error> {
    // Both see the same rows, even if somebody else is deleting them. And what goes is told by its
    // date: two requests of the agent at the same time delete the same, and not twice as much
    let mut tx = pool.begin().await?;
    let count = sqlx::query_scalar::<_, i64>(sent.count).bind(agent_id);
    let over = count.fetch_one(&mut *tx).await? - i64::from(max);
    if over <= 0 {
        return Ok((0, over == 0));
    }
    let oldest = sqlx::query_as(sent.oldest).bind(agent_id).bind(over);
    let (mut from, until): (String, String) = oldest.fetch_one(&mut *tx).await?;
    tx.rollback().await?;

    let mut total = 0;
    loop {
        let started = std::time::Instant::now();
        let deletion = sqlx::query_scalar(sent.delete)
            .bind(agent_id)
            .bind(&from)
            .bind(&until)
            .bind(PRUNE_BATCH);
        let gone: Vec<String> = deletion.fetch_all(pool).await?;
        let more = gone.len() as i64 == PRUNE_BATCH;
        total += gone.len() as u64;
        // The next one goes on from there, and does not look again at those of the other agents
        match gone.into_iter().max() {
            Some(last) if more => from = last,
            _ => return Ok((total, true)),
        }
        tokio::time::sleep(started.elapsed()).await;
    }
}

/// Replaces the topology of a registered agent.
pub async fn store_topology(
    pool: &SqlitePool,
    report: &TopologyReport,
    now: DateTime<Utc>,
) -> Result<(), CollectorError> {
    let graph = serde_json::json!({"nodes": report.nodes, "edges": report.edges}).to_string();
    let mut tx = pool.begin().await?;
    touch(&mut tx, &report.agent_id, now).await?;
    sqlx::query(
        "INSERT INTO agent_topology (agent_id, site_id, graph, node_count, edge_count, \
         received_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(agent_id) DO UPDATE SET \
         site_id = excluded.site_id, graph = excluded.graph, \
         node_count = excluded.node_count, edge_count = excluded.edge_count, \
         received_at = excluded.received_at",
    )
    .bind(&report.agent_id)
    .bind(&report.site_id)
    .bind(graph)
    .bind(i64::try_from(report.nodes.len()).unwrap_or(i64::MAX))
    .bind(i64::try_from(report.edges.len()).unwrap_or(i64::MAX))
    .bind(now.to_rfc3339())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// The last topology an agent sent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentTopology {
    pub agent_id: String,
    pub site_id: String,
    pub received_at: String,
    pub nodes: Vec<TopologyNode>,
    pub edges: Vec<TopologyEdge>,
}

#[derive(Deserialize)]
struct StoredGraph {
    nodes: Vec<TopologyNode>,
    edges: Vec<TopologyEdge>,
}

pub async fn get_topology(
    pool: &SqlitePool,
    agent_id: &str,
) -> Result<Option<AgentTopology>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT agent_id, site_id, graph, received_at FROM agent_topology WHERE agent_id = ?",
    )
    .bind(agent_id)
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let graph: String = row.try_get("graph")?;
    let graph: StoredGraph =
        serde_json::from_str(&graph).map_err(|e| sqlx::Error::Decode(Box::new(e)))?;
    Ok(Some(AgentTopology {
        agent_id: row.try_get("agent_id")?,
        site_id: row.try_get("site_id")?,
        received_at: row.try_get("received_at")?,
        nodes: graph.nodes,
        edges: graph.edges,
    }))
}

/// An agent as `GET /api/v1/agents` lists it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AgentView {
    pub agent_id: String,
    pub site_id: String,
    /// `online`, or `stale` without a sign of life for `collector.stale_after_seconds`.
    pub status: String,
    pub version: Option<String>,
    pub config_hash: Option<String>,
    pub hostname: Option<String>,
    /// Items waiting in the agent's outbox at its last heartbeat.
    pub buffered: Option<i64>,
    pub first_seen_at: String,
    pub registered_at: String,
    pub last_seen_at: String,
    pub last_result_at: Option<String>,
    pub results_received: i64,
    pub events_received: i64,
    /// Nodes of the topology it sent (`GET /api/v1/agents/topology`), `null` without one.
    pub topology_nodes: Option<i64>,
}

pub async fn list_agents(
    pool: &SqlitePool,
    now: DateTime<Utc>,
    stale_after: Duration,
) -> Result<Vec<AgentView>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT a.agent_id, a.site_id, a.version, a.config_hash, a.hostname, a.buffered, \
         a.first_seen_at, a.registered_at, a.last_seen_at, a.last_result_at, \
         a.results_received, a.events_received, t.node_count FROM agents a \
         LEFT JOIN agent_topology t ON t.agent_id = a.agent_id \
         ORDER BY a.site_id, a.agent_id",
    )
    .fetch_all(pool)
    .await?;
    rows.iter()
        .map(|row| {
            let last_seen_at: String = row.try_get("last_seen_at")?;
            let fresh = DateTime::parse_from_rfc3339(&last_seen_at)
                .map(|t| now - t.with_timezone(&Utc) <= stale_after)
                .unwrap_or(false);
            Ok(AgentView {
                agent_id: row.try_get("agent_id")?,
                site_id: row.try_get("site_id")?,
                status: AGENT_STATUSES[usize::from(!fresh)].to_string(),
                version: row.try_get("version")?,
                config_hash: row.try_get("config_hash")?,
                hostname: row.try_get("hostname")?,
                buffered: row.try_get("buffered")?,
                first_seen_at: row.try_get("first_seen_at")?,
                registered_at: row.try_get("registered_at")?,
                last_seen_at,
                last_result_at: row.try_get("last_result_at")?,
                results_received: row.try_get("results_received")?,
                events_received: row.try_get("events_received")?,
                topology_nodes: row.try_get("node_count")?,
            })
        })
        .collect()
}

/// Recomputes `netwatch_collector_agents`.
pub async fn refresh_metrics(
    pool: &SqlitePool,
    now: DateTime<Utc>,
    stale_after: Duration,
) -> Result<(), sqlx::Error> {
    let agents = list_agents(pool, now, stale_after).await?;
    for status in AGENT_STATUSES {
        let n = agents.iter().filter(|a| a.status == status).count();
        COLLECTOR_AGENTS
            .with_label_values(&[status])
            .set(i64::try_from(n).unwrap_or(i64::MAX));
    }
    Ok(())
}

/// Filters of `GET /api/v1/agents/results` and `GET /api/v1/agents/events`. `target`
/// and `protocol` select results; `event_type` and `entity_id`, events.
#[derive(Debug, Clone, Default)]
pub struct RemoteFilter {
    pub agent_id: Option<String>,
    pub site_id: Option<String>,
    pub target: Option<String>,
    pub protocol: Option<String>,
    pub event_type: Option<String>,
    pub entity_id: Option<String>,
    pub since: Option<DateTime<Utc>>,
    pub limit: u32,
    pub offset: u32,
}

/// A stored remote result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RemoteResultRow {
    pub agent_id: String,
    pub site_id: String,
    pub result_id: String,
    pub entity_id: String,
    pub target: String,
    pub protocol: String,
    pub success: bool,
    pub latency_ms: Option<i64>,
    pub error: Option<String>,
    pub packet_loss_pct: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub observed_at: String,
    pub received_at: String,
}

/// A stored remote event.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RemoteEventRow {
    pub agent_id: String,
    pub site_id: String,
    pub event_id: String,
    pub schema_version: i64,
    pub event_type: String,
    pub severity: String,
    pub state: String,
    pub entity_id: String,
    pub entity_type: String,
    pub source: String,
    pub dedup_key: String,
    pub evidence: serde_json::Value,
    pub metadata: serde_json::Value,
    pub event_ts: String,
    pub received_at: String,
}

/// sqlx only takes literal SQL: the filters shared by the count and the page of
/// [`list_results`] are spliced in at compile time.
macro_rules! result_filter {
    ($head:literal, $tail:literal) => {
        concat!(
            $head,
            " WHERE (? IS NULL OR agent_id = ?) AND (? IS NULL OR site_id = ?) \
             AND (? IS NULL OR target = ?) AND (? IS NULL OR protocol = ?) \
             AND (? IS NULL OR observed_at >= ?)",
            $tail
        )
    };
}

/// Same for [`list_events`].
macro_rules! event_filter {
    ($head:literal, $tail:literal) => {
        concat!(
            $head,
            " WHERE (? IS NULL OR agent_id = ?) AND (? IS NULL OR site_id = ?) \
             AND (? IS NULL OR event_type = ?) AND (? IS NULL OR entity_id = ?) \
             AND (? IS NULL OR event_ts >= ?)",
            $tail
        )
    };
}

/// Binds each filter twice, for `(? IS NULL OR column = ?)`.
macro_rules! bind_twice {
    ($query:expr, $($value:expr),+) => {
        $query$(.bind($value).bind($value))+
    };
}

/// Remote results, newest first, and how many match the filters.
pub async fn list_results(
    pool: &SqlitePool,
    f: &RemoteFilter,
) -> Result<(Vec<RemoteResultRow>, i64), sqlx::Error> {
    let since = f.since.map(|t| t.to_rfc3339());
    let (agent, site) = (f.agent_id.as_deref(), f.site_id.as_deref());
    let (target, protocol) = (f.target.as_deref(), f.protocol.as_deref());
    let since = since.as_deref();
    let total: i64 = bind_twice!(
        sqlx::query_scalar(result_filter!(
            "SELECT COUNT(*) FROM remote_check_results",
            ""
        )),
        agent,
        site,
        target,
        protocol,
        since
    )
    .fetch_one(pool)
    .await?;
    let rows = bind_twice!(
        sqlx::query(result_filter!(
            "SELECT agent_id, site_id, result_id, entity_id, target, protocol, success, \
             latency_ms, error, packet_loss_pct, jitter_ms, observed_at, received_at \
             FROM remote_check_results",
            " ORDER BY observed_at DESC, agent_id, result_id LIMIT ? OFFSET ?"
        )),
        agent,
        site,
        target,
        protocol,
        since
    )
    .bind(i64::from(f.limit))
    .bind(i64::from(f.offset))
    .fetch_all(pool)
    .await?;
    let items = rows
        .iter()
        .map(|row| {
            Ok(RemoteResultRow {
                agent_id: row.try_get("agent_id")?,
                site_id: row.try_get("site_id")?,
                result_id: row.try_get("result_id")?,
                entity_id: row.try_get("entity_id")?,
                target: row.try_get("target")?,
                protocol: row.try_get("protocol")?,
                success: row.try_get("success")?,
                latency_ms: row.try_get("latency_ms")?,
                error: row.try_get("error")?,
                packet_loss_pct: row.try_get("packet_loss_pct")?,
                jitter_ms: row.try_get("jitter_ms")?,
                observed_at: row.try_get("observed_at")?,
                received_at: row.try_get("received_at")?,
            })
        })
        .collect::<Result<Vec<_>, sqlx::Error>>()?;
    Ok((items, total))
}

/// Remote events, newest first, and how many match the filters.
pub async fn list_events(
    pool: &SqlitePool,
    f: &RemoteFilter,
) -> Result<(Vec<RemoteEventRow>, i64), sqlx::Error> {
    let since = f.since.map(|t| t.to_rfc3339());
    let (agent, site) = (f.agent_id.as_deref(), f.site_id.as_deref());
    let (event_type, entity) = (f.event_type.as_deref(), f.entity_id.as_deref());
    let since = since.as_deref();
    let total: i64 = bind_twice!(
        sqlx::query_scalar(event_filter!("SELECT COUNT(*) FROM remote_events", "")),
        agent,
        site,
        event_type,
        entity,
        since
    )
    .fetch_one(pool)
    .await?;
    let rows = bind_twice!(
        sqlx::query(event_filter!(
            "SELECT agent_id, site_id, event_id, schema_version, event_type, event_ts, \
             entity_id, entity_type, severity, state, source, dedup_key, evidence, metadata, \
             received_at FROM remote_events",
            " ORDER BY event_ts DESC, agent_id, event_id LIMIT ? OFFSET ?"
        )),
        agent,
        site,
        event_type,
        entity,
        since
    )
    .bind(i64::from(f.limit))
    .bind(i64::from(f.offset))
    .fetch_all(pool)
    .await?;
    let items = rows
        .iter()
        .map(|row| {
            let json = |column: &str| -> Result<serde_json::Value, sqlx::Error> {
                let text: String = row.try_get(column)?;
                Ok(serde_json::from_str(&text).unwrap_or(serde_json::Value::Null))
            };
            Ok(RemoteEventRow {
                agent_id: row.try_get("agent_id")?,
                site_id: row.try_get("site_id")?,
                event_id: row.try_get("event_id")?,
                schema_version: row.try_get("schema_version")?,
                event_type: row.try_get("event_type")?,
                severity: row.try_get("severity")?,
                state: row.try_get("state")?,
                entity_id: row.try_get("entity_id")?,
                entity_type: row.try_get("entity_type")?,
                source: row.try_get("source")?,
                dedup_key: row.try_get("dedup_key")?,
                evidence: json("evidence")?,
                metadata: json("metadata")?,
                event_ts: row.try_get("event_ts")?,
                received_at: row.try_get("received_at")?,
            })
        })
        .collect::<Result<Vec<_>, sqlx::Error>>()?;
    Ok((items, total))
}

/// How a target is seen across the sites that check it.
pub const SCOPES: [&str; 3] = ["ok", "partial", "down"];

/// One site's view of one target in `GET /api/v1/sites/compare`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SiteView {
    pub target: String,
    pub protocol: String,
    pub site_id: String,
    /// The latest result of this site.
    pub up: bool,
    /// The target by the latest result of every site: `ok`, `partial` (down for some
    /// sites only: the path or the site, not the target) or `down` (for all of them).
    pub scope: String,
    pub agents: i64,
    pub samples: i64,
    /// Successful results, percent of `samples`.
    pub availability_pct: f64,
    /// Mean latency of the successful results.
    pub avg_latency_ms: Option<f64>,
    /// 95th percentile (nearest rank) of the latency of the successful results.
    pub p95_latency_ms: Option<i64>,
    /// `avg_latency_ms` minus the lowest one of any site for this target: 0 for the
    /// fastest site.
    pub latency_diff_ms: Option<f64>,
    /// `availability_pct` minus the highest one of any site for this target: 0 for the
    /// best site, negative for the others.
    pub availability_diff_pct: f64,
    pub last_observed_at: String,
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

/// The targets seen since `since`, one row per site, the fastest site of each target
/// first.
pub async fn compare(
    pool: &SqlitePool,
    since: DateTime<Utc>,
    target: Option<&str>,
    protocol: Option<&str>,
) -> Result<Vec<SiteView>, sqlx::Error> {
    let since = since.to_rfc3339();
    let rows = sqlx::query(
        "WITH seen AS (SELECT target, protocol, site_id, agent_id, success, latency_ms, \
         observed_at, ROW_NUMBER() OVER (PARTITION BY target, protocol, site_id \
         ORDER BY observed_at DESC, result_id DESC) AS newest \
         FROM remote_check_results WHERE observed_at >= ? \
         AND (? IS NULL OR target = ?) AND (? IS NULL OR protocol = ?)) \
         SELECT target, protocol, site_id, COUNT(DISTINCT agent_id) AS agents, \
         COUNT(*) AS samples, SUM(CASE WHEN success THEN 1 ELSE 0 END) AS ok, \
         MAX(CASE WHEN newest = 1 AND success THEN 1 ELSE 0 END) AS up, \
         AVG(CASE WHEN success THEN latency_ms END) AS avg_latency, \
         MAX(observed_at) AS last_observed_at FROM seen GROUP BY target, protocol, site_id",
    )
    .bind(&since)
    .bind(target)
    .bind(target)
    .bind(protocol)
    .bind(protocol)
    .fetch_all(pool)
    .await?;
    let p95_rows = sqlx::query(
        "WITH ranked AS (SELECT target, protocol, site_id, latency_ms, \
         CUME_DIST() OVER (PARTITION BY target, protocol, site_id ORDER BY latency_ms) AS cd \
         FROM remote_check_results WHERE observed_at >= ? AND success = 1 \
         AND latency_ms IS NOT NULL AND (? IS NULL OR target = ?) AND (? IS NULL OR protocol = ?)) \
         SELECT target, protocol, site_id, MIN(latency_ms) AS p95 FROM ranked WHERE cd >= 0.95 \
         GROUP BY target, protocol, site_id",
    )
    .bind(&since)
    .bind(target)
    .bind(target)
    .bind(protocol)
    .bind(protocol)
    .fetch_all(pool)
    .await?;
    let mut p95: HashMap<(String, String, String), i64> = HashMap::new();
    for row in &p95_rows {
        p95.insert(
            (
                row.try_get("target")?,
                row.try_get("protocol")?,
                row.try_get("site_id")?,
            ),
            row.try_get("p95")?,
        );
    }
    let mut views = Vec::with_capacity(rows.len());
    for row in &rows {
        let key: (String, String, String) = (
            row.try_get("target")?,
            row.try_get("protocol")?,
            row.try_get("site_id")?,
        );
        let samples: i64 = row.try_get("samples")?;
        let ok: i64 = row.try_get("ok")?;
        let up: i64 = row.try_get("up")?;
        let avg: Option<f64> = row.try_get("avg_latency")?;
        views.push(SiteView {
            p95_latency_ms: p95.get(&key).copied(),
            target: key.0,
            protocol: key.1,
            site_id: key.2,
            up: up == 1,
            scope: String::new(),
            agents: row.try_get("agents")?,
            samples,
            availability_pct: round2(ok as f64 * 100.0 / samples.max(1) as f64),
            avg_latency_ms: avg.map(round2),
            latency_diff_ms: None,
            availability_diff_pct: 0.0,
            last_observed_at: row.try_get("last_observed_at")?,
        });
    }
    relate_sites(&mut views);
    Ok(views)
}

/// Fills in what depends on the other sites of the same target (scope and
/// differences) and sorts: by target, the fastest site first.
fn relate_sites(views: &mut [SiteView]) {
    #[derive(Default)]
    struct Target {
        sites: usize,
        up: usize,
        fastest: Option<f64>,
        best_availability: f64,
    }
    let mut targets: HashMap<(String, String), Target> = HashMap::new();
    for v in views.iter() {
        let t = targets
            .entry((v.target.clone(), v.protocol.clone()))
            .or_default();
        t.sites += 1;
        t.up += usize::from(v.up);
        t.best_availability = t.best_availability.max(v.availability_pct);
        if let Some(avg) = v.avg_latency_ms {
            t.fastest = Some(t.fastest.map_or(avg, |f| f.min(avg)));
        }
    }
    for v in views.iter_mut() {
        let Some(t) = targets.get(&(v.target.clone(), v.protocol.clone())) else {
            continue;
        };
        v.scope = match t.up {
            n if n == t.sites => SCOPES[0],
            0 => SCOPES[2],
            _ => SCOPES[1],
        }
        .to_string();
        v.latency_diff_ms = v.avg_latency_ms.zip(t.fastest).map(|(a, f)| round2(a - f));
        v.availability_diff_pct = round2(v.availability_pct - t.best_availability);
    }
    views.sort_by(|a, b| {
        let latency = |v: &SiteView| v.avg_latency_ms.unwrap_or(f64::INFINITY);
        (&a.target, &a.protocol)
            .cmp(&(&b.target, &b.protocol))
            .then_with(|| latency(a).total_cmp(&latency(b)))
            .then_with(|| a.site_id.cmp(&b.site_id))
    });
}

/// Deletes the remote results and events that are too old, and of each agent the oldest ones
/// if it has too many. Agents and their last topology stay. Returns how many rows went.
pub async fn prune(
    pool: &SqlitePool,
    limits: &CollectorConfig,
    now: DateTime<Utc>,
) -> Result<u64, sqlx::Error> {
    let before = limits.keep_since(now).to_rfc3339();
    let results = prune_in_batches(
        pool,
        "DELETE FROM remote_check_results WHERE rowid IN \
         (SELECT rowid FROM remote_check_results WHERE observed_at < ?1 \
          ORDER BY observed_at LIMIT ?2)",
        before.clone(),
    )
    .await?;
    let events = prune_in_batches(
        pool,
        "DELETE FROM remote_events WHERE rowid IN \
         (SELECT rowid FROM remote_events WHERE event_ts < ?1 ORDER BY event_ts LIMIT ?2)",
        before,
    )
    .await?;
    let mut over = 0;
    let agents: Vec<String> = sqlx::query_scalar("SELECT agent_id FROM agents")
        .fetch_all(pool)
        .await?;
    for agent_id in agents {
        for (sent, max) in [
            (&RESULTS, limits.max_results_per_agent),
            (&EVENTS, limits.max_events_per_agent),
        ] {
            let (gone, full) = keep_newest(pool, sent, &agent_id, max).await?;
            over += gone;
            if full {
                let what = sent.what;
                tracing::warn!(
                    "Agent {agent_id} has sent more than {max} {what} in {} days: only the \
                     newest ones are kept (collector.max_{what}_per_agent)",
                    limits.retention_days
                );
            }
        }
    }
    Ok(results + events + over)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn result(now: DateTime<Utc>) -> RemoteResult {
        RemoteResult {
            id: "r-1".into(),
            entity_id: "web".into(),
            target: "198.51.100.7".into(),
            protocol: "icmp".into(),
            success: true,
            latency_ms: Some(12),
            error: None,
            packet_loss_pct: Some(0.0),
            jitter_ms: Some(0.4),
            observed_at: now,
        }
    }

    /// Every hundredth of the maximum, and never later than what one deletion takes.
    #[test]
    fn an_agent_is_counted_once_in_a_while() {
        assert!(!time_to_count(1000, 1009, 9) && time_to_count(1000, 1010, 1));
        assert!(time_to_count(1000, 1025, 20) && !time_to_count(1000, 1029, 4));
        assert!(!time_to_count(1000, 1010, 0), "nothing new");
        assert!(!time_to_count(1000, 1000, 1000), "it cannot have too many");
        let millions = |all: i64, new| time_to_count(20_000_000, 20_000_000 + all, new);
        assert!(!millions(9_999, 9_999) && millions(10_000, 1));
        assert!(!time_to_count(3, 3, 3) && time_to_count(3, 4, 1));
    }

    #[test]
    fn idents_are_short_and_plain() {
        assert!(valid_ident("site-a_1.eu"));
        assert!(!valid_ident(""));
        assert!(!valid_ident("site a"));
        assert!(!valid_ident("site/a"));
        assert!(!valid_ident(&"a".repeat(65)));
        assert!(valid_ident(&"a".repeat(64)));
    }

    #[test]
    fn results_are_checked_before_they_are_stored() {
        let now = Utc::now();
        assert!(result(now).validate(now).is_ok());
        type Change = fn(&mut RemoteResult, DateTime<Utc>);
        let cases: [(&str, Change); 8] = [
            ("id", |r, _| r.id = String::new()),
            ("target", |r, _| r.target = "x".repeat(513)),
            ("entity_id", |r, _| r.entity_id = "a\nb".into()),
            ("protocol", |r, _| r.protocol = "ICMP".into()),
            ("latency_ms", |r, _| r.latency_ms = Some(3_600_001)),
            ("packet_loss_pct", |r, _| r.packet_loss_pct = Some(101.0)),
            ("jitter_ms", |r, _| r.jitter_ms = Some(f64::NAN)),
            ("observed_at", |r, now| {
                r.observed_at = now + Duration::minutes(6)
            }),
        ];
        for (field, change) in cases {
            let mut r = result(now);
            change(&mut r, now);
            let err = r.validate(now).unwrap_err();
            assert!(err.contains(field), "{field}: {err}");
        }
        // A little clock skew is fine
        let mut r = result(now);
        r.observed_at = now + Duration::minutes(4);
        assert!(r.validate(now).is_ok());
    }

    #[test]
    fn a_bad_item_is_rejected_alone() {
        let now = Utc::now();
        let good = serde_json::to_value(result(now)).unwrap();
        let mut bad = good.clone();
        bad["protocol"] = "Bad Proto".into();
        let event = serde_json::json!({
            "id": "e-1", "schema_version": 1, "event_type": "topology_changed",
            "event_ts": now, "entity_id": "topology", "entity_type": "System",
            "severity": "info",
        });
        let mut huge = event.clone();
        huge["evidence"] = "x".repeat(MAX_JSON_BYTES + 1).into();
        let (results, events, summary) = parse_batch(
            vec![
                good,
                bad,
                serde_json::json!({"id": 1}),
                serde_json::json!("x"),
            ],
            vec![event, huge],
            now,
        );
        assert_eq!((results.len(), events.len()), (1, 1));
        assert_eq!(summary.results.rejected, 3);
        assert_eq!(summary.events.rejected, 1);
        assert!(summary.errors[0].starts_with("results[1]: protocol"));
        assert!(summary.errors[3].starts_with("events[1]: evidence"));
    }

    #[test]
    fn only_the_ingest_calls_are_open_to_agents() {
        use axum::http::Method;
        assert!(agent_may_call(&Method::POST, "/api/v1/agents/ingest"));
        assert!(agent_may_call(&Method::POST, "/api/v1/agents/register"));
        assert!(agent_may_call(&Method::POST, "/api/v1/agents/heartbeat"));
        assert!(agent_may_call(&Method::PUT, "/api/v1/agents/topology"));
        assert!(!agent_may_call(&Method::GET, "/api/v1/agents/topology"));
        assert!(!agent_may_call(&Method::GET, "/api/v1/agents/results"));
        assert!(!agent_may_call(&Method::GET, "/api/v1/agents"));
        assert!(!agent_may_call(&Method::POST, "/api/v1/silences"));
        assert!(!agent_may_call(&Method::POST, "/api/v1/agents/ingest/"));
    }

    #[test]
    fn collector_limits_are_validated() {
        assert!(CollectorConfig::default().validate().is_ok());
        for bad in [
            CollectorConfig {
                stale_after_seconds: 10,
                ..CollectorConfig::default()
            },
            CollectorConfig {
                retention_days: 0,
                ..CollectorConfig::default()
            },
            CollectorConfig {
                max_batch: 1001,
                ..CollectorConfig::default()
            },
        ] {
            assert!(bad.validate().is_err());
        }
    }

    fn view(target: &str, site: &str, up: bool, availability: f64, avg: Option<f64>) -> SiteView {
        SiteView {
            target: target.into(),
            protocol: "icmp".into(),
            site_id: site.into(),
            up,
            scope: String::new(),
            agents: 1,
            samples: 10,
            availability_pct: availability,
            avg_latency_ms: avg,
            p95_latency_ms: None,
            latency_diff_ms: None,
            availability_diff_pct: 0.0,
            last_observed_at: String::new(),
        }
    }

    #[test]
    fn scope_tells_a_local_problem_from_a_dead_target() {
        let mut views = vec![
            view("a", "s1", false, 40.0, None),
            view("a", "s2", true, 100.0, Some(20.5)),
            view("a", "s3", true, 90.0, Some(8.25)),
            view("b", "s1", false, 0.0, None),
            view("b", "s2", false, 0.0, None),
            view("c", "s1", true, 100.0, Some(1.0)),
        ];
        relate_sites(&mut views);
        let row = |t: &str, s: &str| {
            views
                .iter()
                .find(|v| v.target == t && v.site_id == s)
                .cloned()
                .unwrap()
        };
        assert_eq!(row("a", "s1").scope, "partial");
        assert_eq!(row("a", "s2").scope, "partial");
        assert_eq!(row("b", "s1").scope, "down");
        assert_eq!(row("c", "s1").scope, "ok");
        assert_eq!(row("a", "s2").latency_diff_ms, Some(12.25));
        assert_eq!(row("a", "s3").latency_diff_ms, Some(0.0));
        assert_eq!(row("a", "s1").latency_diff_ms, None);
        assert_eq!(row("a", "s1").availability_diff_pct, -60.0);
        assert_eq!(row("a", "s3").availability_diff_pct, -10.0);
        // The fastest site first; the ones without latency last
        let order: Vec<&str> = views
            .iter()
            .filter(|v| v.target == "a")
            .map(|v| v.site_id.as_str())
            .collect();
        assert_eq!(order, ["s3", "s2", "s1"]);
    }
}
