use crate::scheduler::JOB_FAILING;
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{
    sqlite::{SqliteConnectOptions, SqlitePoolOptions, SqliteRow},
    AssertSqlSafe, FromRow, Row, SqlitePool,
};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::RwLock;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

/// SQL migrations from `migrations/`, embedded at compile time.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

pub struct Storage {
    pub pool: SqlitePool,
    trouble: RwLock<Option<Trouble>>,
}

/// Nothing can be stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trouble {
    pub since: DateTime<Utc>,
    pub error: String,
}

impl Trouble {
    pub fn new(since: DateTime<Utc>) -> Self {
        let error = String::new();
        Self { since, error }
    }
}

/// Fails if the database takes nothing. It writes in it a number of the file that nobody uses.
pub async fn try_to_write(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    let write = sqlx::query("PRAGMA user_version = 1");
    write.execute(pool).await.map(drop)
}

impl Storage {
    /// Why nothing can be stored, as far as `storage_watch.rs` knows. `None` while it can.
    pub fn trouble(&self) -> Option<Trouble> {
        let trouble = self.trouble.read();
        trouble.unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Returns what was said before.
    pub fn set_trouble(&self, now: Option<Trouble>) -> Option<Trouble> {
        let trouble = self.trouble.write();
        std::mem::replace(&mut *trouble.unwrap_or_else(|e| e.into_inner()), now)
    }

    /// Connect with default busy_timeout (5000ms)
    pub async fn connect(path: &str) -> Result<Self> {
        Self::connect_with_options(path, 5000).await
    }

    /// Connect with custom busy_timeout in milliseconds
    pub async fn connect_with_options(path: &str, busy_timeout_ms: u32) -> Result<Self> {
        let file = PathBuf::from(path);
        if !file.exists() {
            if let Some(parent) = file.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent).with_context(|| "create data dir")?;
            }
        }
        let opts = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
            .foreign_keys(true)
            .busy_timeout(Duration::from_millis(busy_timeout_ms as u64));
        let pool = SqlitePoolOptions::new()
            .max_connections(10)
            .connect_with(opts)
            .await?;

        // Migrations are embedded in the binary at compile time (see build.rs),
        // so they never depend on the working directory or on a stale copy in
        // a Docker volume.
        MIGRATOR.run(&pool).await.context("running migrations")?;

        let trouble = RwLock::default();
        let storage = Storage { pool, trouble };
        // Ensure the local device exists for legacy health check jobs
        storage.ensure_local_device().await?;

        Ok(storage)
    }

    /// The database of a server, for a report: nothing in it changes. It is not brought up to date
    /// either, because its server may be running and be of the version before this one.
    pub async fn open_to_read(path: &str) -> Result<Self> {
        let opts = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(false)
            .pragma("query_only", "ON")
            .busy_timeout(Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(10)
            .connect_with(opts)
            .await
            .with_context(|| format!("cannot open the database {path}"))?;
        let applied: Vec<i64> =
            sqlx::query_scalar("SELECT version FROM _sqlx_migrations WHERE success")
                .fetch_all(&pool)
                .await
                .with_context(|| format!("{path} is not a database of netwatch"))?;
        let version = env!("CARGO_PKG_VERSION");
        if applied.iter().any(|one| !MIGRATOR.version_exists(*one)) {
            anyhow::bail!("the database {path} is of a netwatch newer than this one ({version})");
        }
        if MIGRATOR.iter().any(|one| !applied.contains(&one.version)) {
            anyhow::bail!(
                "the database {path} is of a netwatch older than this one ({version}): start the \
                 server with this one, which brings it up to date, and try again"
            );
        }
        let trouble = RwLock::default();
        Ok(Storage { pool, trouble })
    }

    /// Ensure the "local" device exists for legacy health check jobs
    async fn ensure_local_device(&self) -> Result<()> {
        use sqlx::query;
        let now = Utc::now().to_rfc3339();
        query(
            r#"
            INSERT INTO devices (id, hostname, ip, mac, device_type, source, confidence, observed_at, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                hostname = excluded.hostname,
                ip = excluded.ip,
                updated_at = excluded.updated_at
            "#,
        )
        .bind("local")
        .bind("local")
        .bind("127.0.0.1")
        .bind("")
        .bind("loopback")
        .bind("system")
        .bind("high")
        .bind(&now)
        .bind(&now)
        .bind(&now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Test database connectivity
    pub async fn connect_test(&self) -> Result<()> {
        sqlx::query("SELECT 1").execute(&self.pool).await?;
        Ok(())
    }

    /// Persist a health check observation
    pub async fn insert_observation(&self, obs: &Observation) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO observations (id, device_id, metric, value, source, confidence, observed_at, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind(&obs.id)
        .bind(&obs.device_id)
        .bind(&obs.metric)
        .bind(obs.value)
        .bind(&obs.source)
        .bind(&obs.confidence)
        .bind(obs.observed_at.to_rfc3339())
        .bind(obs.created_at.to_rfc3339())
        .bind(obs.updated_at.to_rfc3339())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Latencies of the successful checks of an entity, newest first
    pub async fn get_latency_observations(
        &self,
        device_id: &str,
        protocol: &str,
        since: DateTime<Utc>,
        until: Option<DateTime<Utc>>,
    ) -> Result<Vec<f64>> {
        let metric = format!("{}_latency_ms", protocol);
        let mut query = String::from(
            "SELECT value FROM metric_observations WHERE device_id = ? AND metric = ? AND observed_at >= ? AND value > 0"
        );
        let mut args: Vec<String> = vec![device_id.to_string(), metric, since.to_rfc3339()];

        if let Some(until) = until {
            query.push_str(" AND observed_at <= ?");
            args.push(until.to_rfc3339());
        }
        query.push_str(" ORDER BY observed_at DESC");

        let mut q = sqlx::query(AssertSqlSafe(query.as_str()));
        for arg in args {
            q = q.bind(arg);
        }
        let rows = q.fetch_all(&self.pool).await?;
        Ok(rows.into_iter().map(|r| r.get::<f64, _>("value")).collect())
    }

    /// Get latency observations with timestamps for time series analysis
    pub async fn get_latency_observations_with_timestamps(
        &self,
        device_id: &str,
        protocol: &str,
        since: DateTime<Utc>,
        until: Option<DateTime<Utc>>,
    ) -> Result<Vec<Observation>> {
        let metric = format!("{}_latency_ms", protocol);
        let mut query = String::from(
            "SELECT id, device_id, metric, value, source, confidence, observed_at, created_at, updated_at FROM metric_observations WHERE device_id = ? AND metric = ? AND observed_at >= ? AND value > 0"
        );
        let mut args: Vec<String> = vec![device_id.to_string(), metric, since.to_rfc3339()];

        if let Some(until) = until {
            query.push_str(" AND observed_at <= ?");
            args.push(until.to_rfc3339());
        }
        query.push_str(" ORDER BY observed_at ASC");

        let mut q = sqlx::query(AssertSqlSafe(query.as_str()));
        for arg in args {
            q = q.bind(arg);
        }
        let rows = q.fetch_all(&self.pool).await?;
        rows.into_iter()
            .map(|r| {
                ObservationRow {
                    id: r.get("id"),
                    device_id: r.get("device_id"),
                    metric: r.get("metric"),
                    value: r.get("value"),
                    source: r.get("source"),
                    confidence: r.get("confidence"),
                    observed_at: r.get("observed_at"),
                    created_at: r.get("created_at"),
                    updated_at: r.get("updated_at"),
                }
                .into_observation()
            })
            .collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Observation {
    pub id: String,
    pub device_id: String,
    pub metric: String,
    pub value: f64,
    pub source: String,
    pub confidence: String,
    pub observed_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(FromRow)]
struct ObservationRow {
    id: String,
    device_id: String,
    metric: String,
    value: f64,
    source: String,
    confidence: String,
    observed_at: String,
    created_at: String,
    updated_at: String,
}

impl ObservationRow {
    fn into_observation(self) -> Result<Observation> {
        Ok(Observation {
            id: self.id,
            device_id: self.device_id,
            metric: self.metric,
            value: self.value,
            source: self.source,
            confidence: self.confidence,
            observed_at: self.observed_at.parse()?,
            created_at: self.created_at.parse()?,
            updated_at: self.updated_at.parse()?,
        })
    }
}

/// Check result for persistence (single-writer actor pattern)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckResult {
    pub id: String,
    pub entity_id: String,
    pub entity_type: String,
    pub target: String,
    pub protocol: String,
    pub success: bool,
    pub latency_ms: Option<u128>,
    pub error: Option<String>,
    pub consecutive_failures: u32,
    pub consecutive_successes: u32,
    pub last_state_change: bool,
    pub previous_state: Option<bool>,
    /// ICMP checks only: % of echo requests without reply in the burst.
    pub packet_loss_pct: Option<f64>,
    /// ICMP checks only: round-trip time deviation (ping `mdev`).
    pub jitter_ms: Option<f64>,
    /// HTTP/HTTPS checks only: measured DNS, connect, TLS and TTFB durations.
    pub phases: Option<crate::monitoring::CheckPhases>,
    pub observed_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

/// Event v2 for persistence (matching Event struct)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventV2 {
    pub id: String,
    pub schema_version: u32,
    pub event_type: String,
    pub event_ts: DateTime<Utc>,
    pub observed_ts: DateTime<Utc>,
    pub entity_id: String,
    pub entity_type: String,
    pub severity: String,
    pub state: String,
    pub source: String,
    pub evidence: String, // JSON
    pub dedup_key: String,
    pub correlation_id: Option<String>,
    pub trace_id: Option<String>,
    pub metadata: String, // JSON
    pub created_at: DateTime<Utc>,
}

/// Upsert interface message for writer actor
#[derive(Debug, Clone)]
pub struct UpsertInterfaceMessage {
    pub id: String,
    pub device_id: String,
    pub name: String,
    pub mac: Option<String>,
    pub mtu: Option<i64>,
    pub state: Option<String>,
    pub source: String,
    pub confidence: String,
    pub observed_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub last_seen: String,
}

/// Upsert route message for writer actor
#[derive(Debug, Clone)]
pub struct UpsertRouteMessage {
    pub id: String,
    pub destination: String,
    pub gateway: Option<String>,
    pub interface: String,
    pub metric: Option<i64>,
    pub mask: Option<String>,
    pub family: String,
    pub last_seen: String,
    pub created_at: String,
    pub updated_at: String,
}

/// Message for the check result writer actor (extended for inventory)
#[derive(Debug)]
pub enum CheckResultMessage {
    WriteCheckResult(CheckResult),
    WriteEvent(EventV2),
    UpsertInterface(UpsertInterfaceMessage),
    UpsertRoute(UpsertRouteMessage),
    /// Tells whoever waits for it that everything sent before is written.
    Written(oneshot::Sender<()>),
    Shutdown,
}

impl CheckResultMessage {
    /// Short name for logs.
    pub fn kind(&self) -> &'static str {
        match self {
            CheckResultMessage::WriteCheckResult(_) => "check result",
            CheckResultMessage::WriteEvent(_) => "event",
            CheckResultMessage::UpsertInterface(_) => "interface",
            CheckResultMessage::UpsertRoute(_) => "route",
            CheckResultMessage::Written(_) => "written",
            CheckResultMessage::Shutdown => "shutdown",
        }
    }
}

const WRITE_RETRY_INITIAL_DELAY: Duration = Duration::from_millis(100);
const WRITE_RETRY_MAX_DELAY: Duration = Duration::from_secs(5);

/// Writes retried because SQLite was unavailable (locked, full, read-only...).
pub static STORAGE_WRITE_RETRIES_TOTAL: once_cell::sync::Lazy<prometheus::IntCounter> =
    once_cell::sync::Lazy::new(|| {
        prometheus::register_int_counter!(
            "netwatch_storage_write_retries_total",
            "Writes retried by the single writer because SQLite was unavailable"
        )
        .expect("failed to create counter")
    });

/// Writes dropped after a permanent error (constraint violation, malformed row).
pub static STORAGE_WRITE_FAILURES_TOTAL: once_cell::sync::Lazy<prometheus::IntCounter> =
    once_cell::sync::Lazy::new(|| {
        prometheus::register_int_counter!(
            "netwatch_storage_write_failures_total",
            "Writes dropped by the single writer after a permanent error"
        )
        .expect("failed to create counter")
    });

/// SQLite failures that end once the database is usable again: busy/locked by
/// another connection or process, read-only, I/O error, disk full, cannot open,
/// or the connection pool timing out. Codes are SQLite primary result codes. The one that says so
/// may be the cause of the error, as in those of the incidents and the silences.
pub fn is_transient_storage_error(error: &anyhow::Error) -> bool {
    const BUSY: i32 = 5;
    const LOCKED: i32 = 6;
    const READONLY: i32 = 8;
    const IOERR: i32 = 10;
    const FULL: i32 = 13;
    const CANTOPEN: i32 = 14;
    let cause = error.chain().find_map(|e| e.downcast_ref::<sqlx::Error>());
    match cause {
        Some(sqlx::Error::PoolTimedOut) | Some(sqlx::Error::Io(_)) => true,
        Some(sqlx::Error::Database(db)) => db
            .code()
            .and_then(|code| code.parse::<i32>().ok())
            .is_some_and(|code| {
                matches!(
                    code & 0xff,
                    BUSY | LOCKED | READONLY | IOERR | FULL | CANTOPEN
                )
            }),
        _ => false,
    }
}

/// Check result writer actor - single writer for check_results and events_v2 tables
pub struct CheckResultWriter {
    pool: SqlitePool,
    rx: mpsc::Receiver<CheckResultMessage>,
    /// Also queue every check result and event in `upstream_outbox` (agents,
    /// `upstream.enabled`).
    outbox: bool,
}

impl CheckResultWriter {
    pub fn new(pool: SqlitePool, buffer: usize) -> (Self, mpsc::Sender<CheckResultMessage>) {
        let (tx, rx) = mpsc::channel(buffer);
        let writer = Self {
            pool,
            rx,
            outbox: false,
        };
        (writer, tx)
    }

    /// Queues each check result and event for the central in the same transaction that
    /// stores it, so it is either in both tables or in neither.
    pub fn with_outbox(mut self, enabled: bool) -> Self {
        self.outbox = enabled;
        self
    }

    pub async fn run(mut self) {
        while let Some(msg) = self.rx.recv().await {
            match msg {
                CheckResultMessage::Shutdown => {
                    tracing::info!("CheckResultWriter shutting down");
                    break;
                }
                // Whoever asked may not be waiting any more
                CheckResultMessage::Written(tell) => drop(tell.send(())),
                msg => self.write_with_retry(&msg).await,
            }
        }
    }

    async fn write_once(&self, msg: &CheckResultMessage) -> Result<()> {
        match msg {
            CheckResultMessage::WriteCheckResult(cr) => self.write_check_result(cr).await,
            CheckResultMessage::WriteEvent(ev) => self.write_event(ev).await,
            CheckResultMessage::UpsertInterface(m) => self.upsert_interface(m).await,
            CheckResultMessage::UpsertRoute(m) => self.upsert_route(m).await,
            CheckResultMessage::Written(_) | CheckResultMessage::Shutdown => Ok(()),
        }
    }

    /// Writes one message, retrying while the database is unavailable instead of
    /// dropping it. Meanwhile the bounded channel fills up and producers wait in
    /// `send().await`, so the scheduler slows down until SQLite is back (no data
    /// loss). Permanent errors (constraints, malformed rows) are logged and dropped.
    async fn write_with_retry(&self, msg: &CheckResultMessage) {
        let mut delay = WRITE_RETRY_INITIAL_DELAY;
        let mut retries: u32 = 0;
        loop {
            match self.write_once(msg).await {
                Ok(()) => {
                    if retries > 0 {
                        tracing::info!(
                            "Storage available again: {} written after {} retries",
                            msg.kind(),
                            retries
                        );
                    }
                    return;
                }
                Err(e) if is_transient_storage_error(&e) => {
                    retries += 1;
                    STORAGE_WRITE_RETRIES_TOTAL.inc();
                    if retries == 1 || retries.is_multiple_of(10) {
                        tracing::warn!(
                            "Storage unavailable writing {} (retry {}): {}; producers wait meanwhile",
                            msg.kind(),
                            retries,
                            e
                        );
                    }
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(WRITE_RETRY_MAX_DELAY);
                }
                Err(e) => {
                    STORAGE_WRITE_FAILURES_TOTAL.inc();
                    tracing::error!("Failed to write {}: {}", msg.kind(), e);
                    return;
                }
            }
        }
    }

    async fn write_check_result(&self, cr: &CheckResult) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            r#"
            INSERT INTO check_results (
                id, entity_id, entity_type, target, protocol, success, latency_ms,
                error, consecutive_failures, consecutive_successes, last_state_change,
                previous_state, packet_loss_pct, jitter_ms, dns_ms, connect_ms, tls_ms,
                ttfb_ms, observed_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind(&cr.id)
        .bind(&cr.entity_id)
        .bind(&cr.entity_type)
        .bind(&cr.target)
        .bind(&cr.protocol)
        .bind(cr.success)
        .bind(cr.latency_ms.map(|v| v as i64))
        .bind(&cr.error)
        .bind(cr.consecutive_failures as i64)
        .bind(cr.consecutive_successes as i64)
        .bind(cr.last_state_change)
        .bind(cr.previous_state)
        .bind(cr.packet_loss_pct)
        .bind(cr.jitter_ms)
        .bind(cr.phases.and_then(|p| p.dns_ms))
        .bind(cr.phases.and_then(|p| p.connect_ms))
        .bind(cr.phases.and_then(|p| p.tls_ms))
        .bind(cr.phases.and_then(|p| p.ttfb_ms))
        .bind(cr.observed_at.to_rfc3339())
        .bind(cr.created_at.to_rfc3339())
        .execute(&mut *tx)
        .await?;
        if self.outbox {
            let result = crate::multisite::RemoteResult::from_check(cr);
            crate::upstream::enqueue(&mut tx, crate::upstream::Kind::Result, &result).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn write_event(&self, ev: &EventV2) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            r#"
            INSERT INTO events_v2 (
                id, schema_version, event_type, event_ts, observed_ts,
                entity_id, entity_type, severity, state, source,
                evidence, dedup_key, correlation_id, trace_id, metadata, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind(&ev.id)
        .bind(ev.schema_version as i64)
        .bind(&ev.event_type)
        .bind(ev.event_ts.to_rfc3339())
        .bind(ev.observed_ts.to_rfc3339())
        .bind(&ev.entity_id)
        .bind(&ev.entity_type)
        .bind(&ev.severity)
        .bind(&ev.state)
        .bind(&ev.source)
        .bind(&ev.evidence)
        .bind(&ev.dedup_key)
        .bind(&ev.correlation_id)
        .bind(&ev.trace_id)
        .bind(&ev.metadata)
        .bind(ev.created_at.to_rfc3339())
        .execute(&mut *tx)
        .await?;
        if self.outbox {
            let event = crate::multisite::RemoteEvent::from_event(ev);
            crate::upstream::enqueue(&mut tx, crate::upstream::Kind::Event, &event).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn upsert_interface(&self, msg: &UpsertInterfaceMessage) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO interfaces (
                id, device_id, name, mac, mtu, state, source, confidence, observed_at, created_at, updated_at, last_seen
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                device_id = excluded.device_id,
                name = excluded.name,
                mac = excluded.mac,
                mtu = excluded.mtu,
                state = excluded.state,
                source = excluded.source,
                confidence = excluded.confidence,
                observed_at = excluded.observed_at,
                updated_at = excluded.updated_at,
                last_seen = excluded.last_seen
            "#,
        )
        .bind(&msg.id)
        .bind(&msg.device_id)
        .bind(&msg.name)
        .bind(&msg.mac)
        .bind(msg.mtu)
        .bind(&msg.state)
        .bind(&msg.source)
        .bind(&msg.confidence)
        .bind(&msg.observed_at)
        .bind(&msg.created_at)
        .bind(&msg.updated_at)
        .bind(&msg.last_seen)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn upsert_route(&self, msg: &UpsertRouteMessage) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO routes (
                id, destination, gateway, interface, metric, mask, family, last_seen, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                destination = excluded.destination,
                gateway = excluded.gateway,
                interface = excluded.interface,
                metric = excluded.metric,
                mask = excluded.mask,
                family = excluded.family,
                last_seen = excluded.last_seen,
                updated_at = excluded.updated_at
            "#,
        )
        .bind(&msg.id)
        .bind(&msg.destination)
        .bind(&msg.gateway)
        .bind(&msg.interface)
        .bind(msg.metric)
        .bind(&msg.mask)
        .bind(&msg.family)
        .bind(&msg.last_seen)
        .bind(&msg.created_at)
        .bind(&msg.updated_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

/// The latest date that the last result can have. One with a later date was stored while the clock
/// was ahead, and it would be the last one until that date comes. It is left out and not deleted:
/// if it is the clock of now that is behind, everything is ahead.
pub fn not_ahead(now: DateTime<Utc>) -> String {
    (now + chrono::Duration::minutes(1)).to_rfc3339()
}

/// Load last known state for an entity from check_results
pub async fn load_last_check_state(
    pool: &SqlitePool,
    entity_id: &str,
    entity_type: &str,
) -> Result<Option<(bool, u32, u32)>> {
    // Returns (last_success, consecutive_failures, consecutive_successes)
    let row = sqlx::query(
        r#"
        SELECT success, consecutive_failures, consecutive_successes
        FROM check_results
        WHERE entity_id = ? AND entity_type = ? AND observed_at <= ?
        ORDER BY observed_at DESC
        LIMIT 1
        "#,
    )
    .bind(entity_id)
    .bind(entity_type)
    .bind(not_ahead(Utc::now()))
    .fetch_optional(pool)
    .await?;

    if let Some(row) = row {
        let success: bool = row.get("success");
        let consecutive_failures: i64 = row.get("consecutive_failures");
        let consecutive_successes: i64 = row.get("consecutive_successes");
        Ok(Some((
            success,
            consecutive_failures as u32,
            consecutive_successes as u32,
        )))
    } else {
        Ok(None)
    }
}

/// The last result of an entity.
#[derive(Debug, Clone)]
pub struct LatestCheck {
    pub entity_id: String,
    pub entity_type: String,
    pub protocol: String,
    pub target: String,
    pub success: bool,
    pub latency_ms: Option<i64>,
    pub error: Option<String>,
    pub consecutive_failures: i64,
    pub observed_at: DateTime<Utc>,
}

impl LatestCheck {
    fn read(row: &SqliteRow) -> Result<Self> {
        let observed_at: String = row.try_get("observed_at")?;
        Ok(Self {
            entity_id: row.try_get("entity_id")?,
            entity_type: row.try_get("entity_type")?,
            protocol: row.try_get("protocol")?,
            target: row.try_get("target")?,
            success: row.try_get("success")?,
            latency_ms: row.try_get("latency_ms")?,
            error: row.try_get("error")?,
            consecutive_failures: row.try_get("consecutive_failures")?,
            observed_at: observed_at.parse()?,
        })
    }
}

/// The last result of every id that has any. It jumps from one id to the next one in the index: a
/// `GROUP BY` would read every result there is. An id can be a check and an SNMP device at once:
/// [`latest_check`] tells them apart.
pub async fn latest_checks(pool: &SqlitePool) -> Result<Vec<LatestCheck>> {
    let rows = sqlx::query(
        "WITH RECURSIVE entities(id) AS ( \
             SELECT MIN(entity_id) FROM check_results \
             UNION ALL \
             SELECT (SELECT MIN(entity_id) FROM check_results WHERE entity_id > entities.id) \
             FROM entities WHERE id IS NOT NULL) \
         SELECT c.entity_id, c.entity_type, c.protocol, c.target, c.success, c.latency_ms, \
                c.error, c.consecutive_failures, c.observed_at \
         FROM entities JOIN check_results c ON c.rowid = \
             (SELECT rowid FROM check_results \
              WHERE entity_id = entities.id AND observed_at <= ? \
              ORDER BY observed_at DESC LIMIT 1)",
    )
    .bind(not_ahead(Utc::now()))
    .fetch_all(pool)
    .await?;
    rows.iter().map(LatestCheck::read).collect()
}

/// The last result of an entity of this type.
pub async fn latest_check(
    pool: &SqlitePool,
    entity_id: &str,
    entity_type: &str,
) -> Result<Option<LatestCheck>> {
    let row = sqlx::query(
        "SELECT entity_id, entity_type, protocol, target, success, latency_ms, error, \
                consecutive_failures, observed_at \
         FROM check_results WHERE entity_id = ? AND entity_type = ? AND observed_at <= ? \
         ORDER BY observed_at DESC LIMIT 1",
    )
    .bind(entity_id)
    .bind(entity_type)
    .bind(not_ahead(Utc::now()))
    .fetch_optional(pool)
    .await?;
    row.as_ref().map(LatestCheck::read).transpose()
}

/// Whether the outage of an entity is already known to the incident engine: its incident is
/// still active, was opened and closed by hand since the last successful check, or waits for a
/// silence to end. It is false for an outage whose event never reached the engine, and for one
/// that the engine closed because nobody looked at the entity (`unwatched.rs`).
pub async fn outage_announced(
    pool: &SqlitePool,
    entity_id: &str,
    entity_type: &str,
) -> Result<bool> {
    let announced: bool = sqlx::query_scalar(
        r#"
        SELECT EXISTS (
            SELECT 1 FROM incidents
            WHERE dedup_key = ?1
              AND (state IN ('open', 'acknowledged')
                   OR resolved_by IS NOT 'auto' AND created_at > COALESCE(
                        (SELECT MAX(observed_at) FROM check_results
                         WHERE entity_id = ?2 AND entity_type = ?3 AND success = 1
                           AND observed_at <= ?4), ''))
        ) OR EXISTS (SELECT 1 FROM deferred_alerts WHERE dedup_key = ?1)
        "#,
    )
    .bind(format!("check_failed:{}", entity_id))
    .bind(entity_id)
    .bind(entity_type)
    .bind(not_ahead(Utc::now()))
    .fetch_one(pool)
    .await?;
    Ok(announced)
}

/// Whether an alert is already known: its incident is active, or it waits for the end of a
/// silence or of an outage. After a restart this tells what was firing before it.
pub async fn alert_announced(pool: &SqlitePool, dedup_key: &str) -> Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM incidents \
                        WHERE dedup_key = ?1 AND state IN ('open', 'acknowledged')) \
             OR EXISTS (SELECT 1 FROM deferred_alerts WHERE dedup_key = ?1)",
    )
    .bind(dedup_key)
    .fetch_one(pool)
    .await?)
}

/// The jobs announced as failing that have not worked since.
pub async fn failing_jobs(pool: &SqlitePool) -> Result<HashSet<String>> {
    let keys = alerts_announced(pool, JOB_FAILING).await?;
    let name = |key: String| key.strip_prefix(JOB_FAILING).map(str::to_string);
    Ok(keys.into_iter().filter_map(name).collect())
}

/// The known alerts (see [`alert_announced`]) with a `dedup_key` that starts like this.
pub async fn alerts_announced(pool: &SqlitePool, prefix: &str) -> Result<HashSet<String>> {
    let keys: Vec<String> = sqlx::query_scalar(
        "SELECT dedup_key FROM incidents \
         WHERE instr(dedup_key, ?1) = 1 AND state IN ('open', 'acknowledged') \
         UNION SELECT dedup_key FROM deferred_alerts WHERE instr(dedup_key, ?1) = 1",
    )
    .bind(prefix)
    .fetch_all(pool)
    .await?;
    Ok(keys.into_iter().collect())
}

/// Whether an entity has passed a check at least once (within the retention period).
pub async fn has_passed_a_check(pool: &SqlitePool, entity_id: &str) -> Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM check_results WHERE entity_id = ? AND success = 1)",
    )
    .bind(entity_id)
    .fetch_one(pool)
    .await?)
}

/// Rows that one deletion takes at most. SQLite has a single writer: a month of results that goes
/// at once makes the rest wait for longer than they do.
pub(crate) const PRUNE_BATCH: i64 = 10_000;

/// Repeats a deletion until there is nothing left to delete, and between one and the next leaves
/// the database to the others for as long as it has had it. `sql` has two parameters: what is
/// kept, and how many rows it takes if there are that many. Returns how many rows went.
pub(crate) async fn prune_in_batches<T>(
    pool: &SqlitePool,
    sql: &'static str,
    keep: T,
) -> Result<u64, sqlx::Error>
where
    T: for<'q> sqlx::Encode<'q, sqlx::Sqlite> + sqlx::Type<sqlx::Sqlite> + Clone + Send,
{
    let mut total = 0;
    loop {
        let started = std::time::Instant::now();
        let deletion = sqlx::query(sql).bind(keep.clone()).bind(PRUNE_BATCH);
        let deleted = deletion.execute(pool).await?.rows_affected();
        total += deleted;
        if deleted < PRUNE_BATCH as u64 {
            return Ok(total); // the next one would only look for what is not there
        }
        tokio::time::sleep(started.elapsed()).await;
    }
}

/// Prune old check_results and events_v2 based on retention config
pub async fn prune_old_data(
    pool: &SqlitePool,
    check_results_retention_days: u32,
    events_retention_days: u32,
) -> Result<(u64, u64)> {
    let check_cutoff = Utc::now() - chrono::Duration::days(check_results_retention_days as i64);
    let events_cutoff = Utc::now() - chrono::Duration::days(events_retention_days as i64);

    // When an outage that still lasts began is not forgotten, however long ago it was
    let check_deleted = prune_in_batches(
        pool,
        "DELETE FROM check_results WHERE rowid IN \
         (SELECT c.rowid FROM check_results c WHERE c.observed_at < ?1 \
            AND NOT (c.last_state_change = 1 AND c.success = 0 \
                     AND EXISTS (SELECT 1 FROM check_results n \
                                 WHERE n.entity_id = c.entity_id AND n.observed_at >= ?1) \
                     AND NOT EXISTS (SELECT 1 FROM check_results n \
                                     WHERE n.entity_id = c.entity_id \
                                       AND n.last_state_change = 1 \
                                       AND n.observed_at > c.observed_at)) \
          ORDER BY c.observed_at LIMIT ?2)",
        check_cutoff.to_rfc3339(),
    )
    .await?;

    let events_deleted = prune_in_batches(
        pool,
        "DELETE FROM events_v2 WHERE rowid IN \
         (SELECT rowid FROM events_v2 WHERE event_ts < ?1 ORDER BY event_ts LIMIT ?2)",
        events_cutoff.to_rfc3339(),
    )
    .await?;

    Ok((check_deleted, events_deleted))
}

/// Routes kept, the last ones seen: anyone in an IPv6 network can announce new ones all the time.
const MAX_ROUTE_ROWS: i64 = 20_000;

/// Prune absent interfaces and routes based on retention config
/// Deletes interfaces and routes where last_seen is older than retention_days
pub async fn prune_absent_inventory(pool: &SqlitePool, retention_days: u32) -> Result<(u64, u64)> {
    let cutoff = Utc::now() - chrono::Duration::days(retention_days as i64);
    let cutoff_str = cutoff.to_rfc3339();

    let interfaces_deleted =
        sqlx::query("DELETE FROM interfaces WHERE last_seen IS NOT NULL AND last_seen < ?")
            .bind(&cutoff_str)
            .execute(pool)
            .await?
            .rows_affected();

    let routes_deleted = sqlx::query(
        "DELETE FROM routes WHERE last_seen < ?1 OR rowid IN \
         (SELECT rowid FROM routes ORDER BY last_seen DESC LIMIT -1 OFFSET ?2)",
    )
    .bind(&cutoff_str)
    .bind(MAX_ROUTE_ROWS)
    .execute(pool)
    .await?
    .rows_affected();

    Ok((interfaces_deleted, routes_deleted))
}

/// Filter parameters for check results query
#[derive(Default)]
pub struct CheckResultsFilter {
    pub entity_id: Option<String>,
    pub entity_type: Option<String>,
    pub protocol: Option<String>,
    pub success: Option<bool>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
    pub limit: i64,
    pub offset: i64,
}

impl CheckResultsFilter {
    /// How many there are, a page of them (its size and what goes before it are bound last), and
    /// what to bind to both.
    fn queries(&self) -> (String, String, Vec<String>) {
        let mut conditions = Vec::new();
        let mut args = Vec::new();
        for (condition, value) in [
            ("entity_id = ?", self.entity_id.clone()),
            ("entity_type = ?", self.entity_type.clone()),
            ("protocol = ?", self.protocol.clone()),
            ("observed_at >= ?", self.since.map(|at| at.to_rfc3339())),
            ("observed_at <= ?", self.until.map(|at| at.to_rfc3339())),
        ] {
            if let Some(value) = value {
                conditions.push(condition);
                args.push(value);
            }
        }
        // Not bound: with a parameter SQLite cannot use the index of the ones that failed
        conditions.extend(self.success.map(|passed| match passed {
            true => "success = 1",
            false => "success = 0",
        }));
        let matching = match conditions.is_empty() {
            true => String::new(),
            false => format!("WHERE {}", conditions.join(" AND ")),
        };
        (
            format!("SELECT COUNT(*) FROM check_results {matching}"),
            format!(
                "SELECT * FROM check_results {matching} \
                 ORDER BY observed_at DESC LIMIT ? OFFSET ?"
            ),
            args,
        )
    }
}

/// Get check results with pagination
pub async fn get_check_results(
    pool: &SqlitePool,
    filter: CheckResultsFilter,
) -> Result<PaginatedResponse<CheckResult>> {
    let (count_query, items_query, args) = filter.queries();
    // The conditions are literals; the values of the filter are bound separately.
    let mut count_q = sqlx::query_scalar::<_, i64>(AssertSqlSafe(count_query.as_str()));
    for arg in &args {
        count_q = count_q.bind(arg);
    }
    let total: i64 = count_q.fetch_one(pool).await?;

    // Get paginated results
    let limit = filter.limit.clamp(1, 500);
    let offset = filter.offset.max(0);

    let mut items_q = sqlx::query_as::<_, CheckResultRow>(AssertSqlSafe(items_query.as_str()));
    for arg in &args {
        items_q = items_q.bind(arg);
    }
    items_q = items_q.bind(limit).bind(offset);
    let rows = items_q.fetch_all(pool).await?;
    let items = rows
        .into_iter()
        .map(|r| r.into_check_result())
        .collect::<Result<Vec<_>>>()?;

    Ok(PaginatedResponse {
        items,
        total,
        limit,
        offset,
    })
}

/// Filter parameters for events query
#[derive(Default)]
pub struct EventsFilter {
    pub entity_id: Option<String>,
    pub entity_type: Option<String>,
    pub event_type: Option<String>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
    pub limit: i64,
    pub offset: i64,
}

/// Get events with pagination
pub async fn get_events(
    pool: &SqlitePool,
    filter: EventsFilter,
) -> Result<PaginatedResponse<EventV2>> {
    let mut where_clauses = Vec::new();
    let mut args: Vec<String> = vec![];

    if let Some(eid) = filter.entity_id {
        where_clauses.push("entity_id = ?".to_string());
        args.push(eid);
    }
    if let Some(etype) = filter.entity_type {
        where_clauses.push("entity_type = ?".to_string());
        args.push(etype);
    }
    if let Some(etype) = filter.event_type {
        where_clauses.push("event_type = ?".to_string());
        args.push(etype);
    }
    if let Some(s) = filter.since {
        where_clauses.push("event_ts >= ?".to_string());
        args.push(s.to_rfc3339());
    }
    if let Some(u) = filter.until {
        where_clauses.push("event_ts <= ?".to_string());
        args.push(u.to_rfc3339());
    }

    let where_sql = if where_clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", where_clauses.join(" AND "))
    };

    // Count total
    let count_query = format!("SELECT COUNT(*) FROM events_v2 {}", where_sql);
    let mut count_q = sqlx::query_scalar::<_, i64>(AssertSqlSafe(count_query.as_str()));
    for arg in &args {
        count_q = count_q.bind(arg);
    }
    let total: i64 = count_q.fetch_one(pool).await?;

    // Get paginated results
    let limit = filter.limit.clamp(1, 500);
    let offset = filter.offset.max(0);

    let items_query = format!(
        "SELECT * FROM events_v2 {} ORDER BY event_ts DESC LIMIT ? OFFSET ?",
        where_sql
    );
    let mut items_q = sqlx::query_as::<_, EventV2Row>(AssertSqlSafe(items_query.as_str()));
    for arg in &args {
        items_q = items_q.bind(arg);
    }
    items_q = items_q.bind(limit).bind(offset);
    let rows = items_q.fetch_all(pool).await?;
    let items = rows
        .into_iter()
        .map(|r| r.into_event())
        .collect::<Result<Vec<_>>>()?;

    Ok(PaginatedResponse {
        items,
        total,
        limit,
        offset,
    })
}

/// Pagination response wrapper
#[derive(Debug, Serialize, Deserialize)]
pub struct PaginatedResponse<T> {
    pub items: Vec<T>,
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
}

/// Filter parameters for devices query
#[derive(Default)]
pub struct DevicesFilter {
    pub id: Option<String>,
    pub ip: Option<String>,
    pub hostname: Option<String>,
    pub device_type: Option<String>,
    pub limit: i64,
    pub offset: i64,
    pub order_by: Option<String>,
    pub order_dir: Option<String>,
}

/// Get devices with pagination from DB
pub async fn get_devices(
    pool: &SqlitePool,
    filter: DevicesFilter,
) -> Result<PaginatedResponse<DeviceRow>> {
    // Whitelist allowed ORDER BY columns
    let allowed_order_by = [
        "id",
        "hostname",
        "ip",
        "device_type",
        "created_at",
        "updated_at",
    ];
    let order_by = filter
        .order_by
        .as_deref()
        .filter(|c| allowed_order_by.contains(c))
        .unwrap_or("created_at");
    let order_dir = filter
        .order_dir
        .as_deref()
        .filter(|d| d.eq_ignore_ascii_case("asc") || d.eq_ignore_ascii_case("desc"))
        .unwrap_or("DESC");

    // Build WHERE clause for exact-match filters only
    let mut where_clauses: Vec<String> = vec![];
    let mut args: Vec<String> = vec![];

    if let Some(id) = filter.id {
        where_clauses.push("id = ?".to_string());
        args.push(id);
    }
    if let Some(ip) = filter.ip {
        where_clauses.push("ip = ?".to_string());
        args.push(ip);
    }
    if let Some(hostname) = filter.hostname {
        where_clauses.push("hostname = ?".to_string());
        args.push(hostname);
    }
    if let Some(device_type) = filter.device_type {
        where_clauses.push("device_type = ?".to_string());
        args.push(device_type);
    }

    let where_sql = if where_clauses.is_empty() {
        "".to_string()
    } else {
        format!("WHERE {}", where_clauses.join(" AND "))
    };

    // Count total
    let count_query = format!("SELECT COUNT(*) FROM devices {}", where_sql);
    // WHERE fragments are literals and ORDER BY values are allowlisted.
    let mut count_q = sqlx::query_scalar::<_, i64>(AssertSqlSafe(count_query.as_str()));
    for arg in &args {
        count_q = count_q.bind(arg);
    }
    let total: i64 = count_q.fetch_one(pool).await?;

    // Validate and clamp limit/offset
    let limit = filter.limit.clamp(1, 500);
    let offset = filter.offset.max(0);

    // Fetch items with explicit columns (no SELECT *)
    let items_query = format!(
        "SELECT id, hostname, ip, mac, device_type, source, confidence, observed_at, created_at, updated_at \
         FROM devices {} ORDER BY {} {} LIMIT ? OFFSET ?",
        where_sql, order_by, order_dir
    );
    let mut items_q = sqlx::query_as::<_, DeviceRow>(AssertSqlSafe(items_query.as_str()));
    for arg in &args {
        items_q = items_q.bind(arg);
    }
    items_q = items_q.bind(limit).bind(offset);
    let items = items_q.fetch_all(pool).await?;

    // Devices don't have last_seen, so they are always present
    let items = items
        .into_iter()
        .map(|mut r| {
            r.present = true;
            r
        })
        .collect();

    Ok(PaginatedResponse {
        items,
        total,
        limit,
        offset,
    })
}

/// Device row from DB
#[derive(Debug, Serialize, Deserialize, sqlx::FromRow)]
pub struct DeviceRow {
    pub id: String,
    pub hostname: Option<String>,
    pub ip: Option<String>,
    pub mac: Option<String>,
    pub device_type: Option<String>,
    pub source: Option<String>,
    pub confidence: Option<String>,
    pub observed_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    /// Whether the device is considered present (not absent)
    #[sqlx(default)]
    pub present: bool,
}

/// Filter parameters for interfaces query
#[derive(Default)]
pub struct InterfacesFilter {
    pub device_id: Option<String>,
    pub name: Option<String>,
    pub present: Option<bool>,
    pub limit: i64,
    pub offset: i64,
    pub order_by: Option<String>,
    pub order_dir: Option<String>,
}

/// Get interfaces with pagination from DB
pub async fn get_interfaces(
    pool: &SqlitePool,
    filter: InterfacesFilter,
    absence_threshold_seconds: i64,
) -> Result<PaginatedResponse<InterfaceRow>> {
    let allowed_order_by = [
        "id",
        "device_id",
        "name",
        "mac",
        "mtu",
        "state",
        "created_at",
        "updated_at",
    ];
    let order_by = filter
        .order_by
        .as_deref()
        .filter(|c| allowed_order_by.contains(c))
        .unwrap_or("created_at");
    let order_dir = filter
        .order_dir
        .as_deref()
        .filter(|d| d.eq_ignore_ascii_case("asc") || d.eq_ignore_ascii_case("desc"))
        .unwrap_or("DESC");

    let mut where_clauses: Vec<String> = vec![];
    let mut args: Vec<String> = vec![];

    if let Some(device_id) = filter.device_id {
        where_clauses.push("device_id = ?".to_string());
        args.push(device_id);
    }
    if let Some(name) = filter.name {
        where_clauses.push("name = ?".to_string());
        args.push(name);
    }
    // Add present filter
    if let Some(present) = filter.present {
        let threshold = Utc::now() - chrono::Duration::seconds(absence_threshold_seconds);
        let threshold_str = threshold.to_rfc3339();
        if present {
            // present = true: last_seen > (now - threshold)
            where_clauses.push("(last_seen IS NOT NULL AND last_seen > ?)".to_string());
            args.push(threshold_str);
        } else {
            // present = false: last_seen IS NULL OR last_seen <= (now - threshold)
            where_clauses.push("(last_seen IS NULL OR last_seen <= ?)".to_string());
            args.push(threshold_str);
        }
    }

    let where_sql = if where_clauses.is_empty() {
        "".to_string()
    } else {
        format!("WHERE {}", where_clauses.join(" AND "))
    };

    let count_query = format!("SELECT COUNT(*) FROM interfaces {}", where_sql);
    let mut count_q = sqlx::query_scalar::<_, i64>(AssertSqlSafe(count_query.as_str()));
    for arg in &args {
        count_q = count_q.bind(arg);
    }
    let total: i64 = count_q.fetch_one(pool).await?;

    let limit = filter.limit.clamp(1, 500);
    let offset = filter.offset.max(0);

    let items_query = format!(
        "SELECT id, device_id, name, mac, mtu, state, source, confidence, observed_at, created_at, updated_at, last_seen \
         FROM interfaces {} ORDER BY {} {} LIMIT ? OFFSET ?",
        where_sql, order_by, order_dir
    );
    let mut items_q = sqlx::query_as::<_, InterfaceRow>(AssertSqlSafe(items_query.as_str()));
    for arg in &args {
        items_q = items_q.bind(arg);
    }
    items_q = items_q.bind(limit).bind(offset);
    let items = items_q.fetch_all(pool).await?;

    // Compute present field based on last_seen and absence threshold
    let threshold = Utc::now() - chrono::Duration::seconds(absence_threshold_seconds);
    let items = items
        .into_iter()
        .map(|mut r| {
            r.present = r
                .last_seen
                .as_ref()
                .and_then(|ls| ls.parse::<DateTime<Utc>>().ok())
                .map(|last_seen| last_seen > threshold)
                .unwrap_or(false);
            r
        })
        .collect();

    Ok(PaginatedResponse {
        items,
        total,
        limit,
        offset,
    })
}

/// Interface row from DB
#[derive(Debug, Serialize, Deserialize, sqlx::FromRow)]
pub struct InterfaceRow {
    pub id: String,
    pub device_id: String,
    pub name: Option<String>,
    pub mac: Option<String>,
    pub mtu: Option<i64>,
    pub state: Option<String>,
    pub source: Option<String>,
    pub confidence: Option<String>,
    pub observed_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub last_seen: Option<String>,
    /// Whether the interface is considered present (not absent)
    #[sqlx(default)]
    pub present: bool,
}

/// Filter parameters for routes query
#[derive(Default)]
pub struct RoutesFilter {
    pub destination: Option<String>,
    pub interface: Option<String>,
    pub gateway: Option<String>,
    pub present: Option<bool>,
    pub limit: i64,
    pub offset: i64,
    pub order_by: Option<String>,
    pub order_dir: Option<String>,
}

/// Get routes with pagination from DB
pub async fn get_routes(
    pool: &SqlitePool,
    filter: RoutesFilter,
    absence_threshold_seconds: i64,
) -> Result<PaginatedResponse<RouteRow>> {
    let allowed_order_by = [
        "id",
        "destination",
        "gateway",
        "interface",
        "metric",
        "family",
        "created_at",
        "updated_at",
    ];
    let order_by = filter
        .order_by
        .as_deref()
        .filter(|c| allowed_order_by.contains(c))
        .unwrap_or("created_at");
    let order_dir = filter
        .order_dir
        .as_deref()
        .filter(|d| d.eq_ignore_ascii_case("asc") || d.eq_ignore_ascii_case("desc"))
        .unwrap_or("DESC");

    let mut where_clauses: Vec<String> = vec![];
    let mut args: Vec<String> = vec![];

    if let Some(destination) = filter.destination {
        where_clauses.push("destination = ?".to_string());
        args.push(destination);
    }
    if let Some(interface) = filter.interface {
        where_clauses.push("interface = ?".to_string());
        args.push(interface);
    }
    if let Some(gateway) = filter.gateway {
        where_clauses.push("gateway = ?".to_string());
        args.push(gateway);
    }
    // Add present filter
    if let Some(present) = filter.present {
        let threshold = Utc::now() - chrono::Duration::seconds(absence_threshold_seconds);
        let threshold_str = threshold.to_rfc3339();
        if present {
            where_clauses.push("(last_seen IS NOT NULL AND last_seen > ?)".to_string());
            args.push(threshold_str);
        } else {
            where_clauses.push("(last_seen IS NULL OR last_seen <= ?)".to_string());
            args.push(threshold_str);
        }
    }

    let where_sql = if where_clauses.is_empty() {
        "".to_string()
    } else {
        format!("WHERE {}", where_clauses.join(" AND "))
    };

    let count_query = format!("SELECT COUNT(*) FROM routes {}", where_sql);
    let mut count_q = sqlx::query_scalar::<_, i64>(AssertSqlSafe(count_query.as_str()));
    for arg in &args {
        count_q = count_q.bind(arg);
    }
    let total: i64 = count_q.fetch_one(pool).await?;

    let limit = filter.limit.clamp(1, 500);
    let offset = filter.offset.max(0);

    let items_query = format!(
        "SELECT id, destination, gateway, interface, metric, mask, family, last_seen, created_at, updated_at \
         FROM routes {} ORDER BY {} {} LIMIT ? OFFSET ?",
        where_sql, order_by, order_dir
    );
    let mut items_q = sqlx::query_as::<_, RouteRow>(AssertSqlSafe(items_query.as_str()));
    for arg in &args {
        items_q = items_q.bind(arg);
    }
    items_q = items_q.bind(limit).bind(offset);
    let items = items_q.fetch_all(pool).await?;

    // Compute present field based on last_seen and absence threshold
    let threshold = Utc::now() - chrono::Duration::seconds(absence_threshold_seconds);
    let items = items
        .into_iter()
        .map(|mut r| {
            r.present = r
                .last_seen
                .parse::<DateTime<Utc>>()
                .map(|last_seen| last_seen > threshold)
                .unwrap_or(false);
            r
        })
        .collect();

    Ok(PaginatedResponse {
        items,
        total,
        limit,
        offset,
    })
}

/// Route row from DB
#[derive(Debug, Serialize, Deserialize, sqlx::FromRow)]
pub struct RouteRow {
    pub id: String,
    pub destination: String,
    pub gateway: Option<String>,
    pub interface: String,
    pub metric: Option<i64>,
    pub mask: Option<String>,
    pub family: String,
    pub last_seen: String,
    pub created_at: String,
    pub updated_at: String,
    /// Whether the route is considered present (not absent)
    #[sqlx(default)]
    pub present: bool,
}

#[derive(FromRow)]
pub struct CheckResultRow {
    pub id: String,
    pub entity_id: String,
    pub entity_type: String,
    pub target: String,
    pub protocol: String,
    pub success: bool,
    pub latency_ms: Option<i64>,
    pub error: Option<String>,
    pub consecutive_failures: i64,
    pub consecutive_successes: i64,
    pub last_state_change: bool,
    pub previous_state: Option<bool>,
    pub packet_loss_pct: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub dns_ms: Option<f64>,
    pub connect_ms: Option<f64>,
    pub tls_ms: Option<f64>,
    pub ttfb_ms: Option<f64>,
    pub observed_at: String,
    pub created_at: String,
}

impl CheckResultRow {
    fn into_check_result(self) -> Result<CheckResult> {
        Ok(CheckResult {
            id: self.id,
            entity_id: self.entity_id,
            entity_type: self.entity_type,
            target: self.target,
            protocol: self.protocol,
            success: self.success,
            latency_ms: self.latency_ms.map(|v| v as u128),
            error: self.error,
            consecutive_failures: self.consecutive_failures as u32,
            consecutive_successes: self.consecutive_successes as u32,
            last_state_change: self.last_state_change,
            previous_state: self.previous_state,
            packet_loss_pct: self.packet_loss_pct,
            jitter_ms: self.jitter_ms,
            phases: {
                let phases = crate::monitoring::CheckPhases {
                    dns_ms: self.dns_ms,
                    connect_ms: self.connect_ms,
                    tls_ms: self.tls_ms,
                    ttfb_ms: self.ttfb_ms,
                };
                (!phases.is_empty()).then_some(phases)
            },
            observed_at: self.observed_at.parse()?,
            created_at: self.created_at.parse()?,
        })
    }
}

#[derive(FromRow)]
struct EventV2Row {
    id: String,
    schema_version: i64,
    event_type: String,
    event_ts: String,
    observed_ts: String,
    entity_id: String,
    entity_type: String,
    severity: String,
    state: String,
    source: String,
    evidence: String,
    dedup_key: String,
    correlation_id: Option<String>,
    trace_id: Option<String>,
    metadata: String,
    created_at: String,
}

impl EventV2Row {
    fn into_event(self) -> Result<EventV2> {
        Ok(EventV2 {
            id: self.id,
            schema_version: self.schema_version as u32,
            event_type: self.event_type,
            event_ts: self.event_ts.parse()?,
            observed_ts: self.observed_ts.parse()?,
            entity_id: self.entity_id,
            entity_type: self.entity_type,
            severity: self.severity,
            state: self.state,
            source: self.source,
            evidence: self.evidence,
            dedup_key: self.dedup_key,
            correlation_id: self.correlation_id,
            trace_id: self.trace_id,
            metadata: self.metadata,
            created_at: self.created_at.parse()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// They are few among all the results, and they are what is looked for.
    #[tokio::test]
    async fn the_checks_that_failed_are_not_searched_among_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.sqlite");
        let storage = Storage::connect(path.to_str().unwrap()).await.unwrap();
        let filter = CheckResultsFilter {
            success: Some(false),
            ..CheckResultsFilter::default()
        };
        let (count, page, _) = filter.queries();
        for query in [count, page] {
            let plan = AssertSqlSafe(format!("EXPLAIN QUERY PLAN {query}"));
            let plan: Vec<(i64, i64, i64, String)> =
                sqlx::query_as(plan).fetch_all(&storage.pool).await.unwrap();
            let used = |step: &(i64, i64, i64, String)| step.3.contains("idx_check_results_failed");
            assert!(plan.iter().any(used), "{query}: {plan:?}");
        }
    }
}
