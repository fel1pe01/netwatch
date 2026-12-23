//! SNMP notification receiver: v1/v2c traps and v2c informs (Objective 5).
//!
//! Everything received is untrusted: communities travel in clear text and UDP sources can be
//! forged. A notification is accepted only with a configured community, from an allowed source
//! and within the rate limit (an inform that is not accepted is not acknowledged, so the sender
//! retries it later). What is stored is bounded: varbinds per notification, characters per
//! value, rows in `snmp_traps` and days of retention. SNMPv3 notifications are refused: no USM
//! users are configured.

use crate::events::{EntityType, Event, EventBus, EventEvidence, EventType, Severity};
use anyhow::{anyhow, Result};
use async_snmp::notification::{
    oids, Notification, NotificationAcceptance, NotificationReceiver, ReceivedNotification,
};
use async_snmp::{Oid, Value};
use chrono::{DateTime, SecondsFormat, Utc};
use ipnet::IpNet;
use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Varbinds kept per notification (after the standard sysUpTime/snmpTrapOID prefix).
pub const MAX_VARBINDS: usize = 32;
/// Characters kept per varbind value.
pub const MAX_VALUE_CHARS: usize = 256;
/// Rows kept in `snmp_traps`, whatever the retention.
pub const MAX_STORED: i64 = 100_000;
const PRUNE_EVERY: Duration = Duration::from_secs(3600);
/// IF-MIB `ifIndex` column: the varbind that names the interface in linkDown/linkUp.
const IF_INDEX_COLUMN: [u32; 10] = [1, 3, 6, 1, 2, 1, 2, 2, 1, 1];

/// Notifications by outcome. Labels are a fixed set: no sources, communities or OIDs.
pub static SNMP_TRAPS_TOTAL: Lazy<prometheus::IntCounterVec> = Lazy::new(|| {
    prometheus::register_int_counter_vec!(
        "netwatch_snmp_traps_total",
        "SNMP notifications received, by result (accepted, source_not_allowed, rate_limited, store_failed)",
        &["result"]
    )
    .expect("failed to create counter")
});

fn default_listen() -> String {
    "127.0.0.1:1162".to_string()
}

fn default_max_per_second() -> u32 {
    50
}

fn default_retention_days() -> u32 {
    7
}

/// `snmp.traps` in the configuration file.
#[derive(Clone, Serialize, Deserialize)]
pub struct SnmpTrapsConfig {
    #[serde(default)]
    pub enabled: bool,
    /// UDP address to listen on. The standard port 162 needs `CAP_NET_BIND_SERVICE`.
    #[serde(default = "default_listen")]
    pub listen: String,
    /// Accepted v1/v2c communities; read them from the environment (`["${SNMP_TRAP_COMMUNITY}"]`).
    #[serde(default, skip_serializing)]
    pub communities: Vec<String>,
    /// IPs or CIDRs allowed to send. Empty: only the addresses of `snmp.targets`.
    #[serde(default)]
    pub allowed_sources: Vec<String>,
    /// Notifications accepted per second (all sources together); the rest are dropped.
    #[serde(default = "default_max_per_second")]
    pub max_per_second: u32,
    /// Days a stored notification is kept.
    #[serde(default = "default_retention_days")]
    pub retention_days: u32,
}

impl Default for SnmpTrapsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: default_listen(),
            communities: Vec::new(),
            allowed_sources: Vec::new(),
            max_per_second: default_max_per_second(),
            retention_days: default_retention_days(),
        }
    }
}

// Communities are secrets: Debug shows only how many there are.
impl fmt::Debug for SnmpTrapsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SnmpTrapsConfig")
            .field("enabled", &self.enabled)
            .field("listen", &self.listen)
            .field(
                "communities",
                &format_args!("[{} redacted]", self.communities.len()),
            )
            .field("allowed_sources", &self.allowed_sources)
            .field("max_per_second", &self.max_per_second)
            .field("retention_days", &self.retention_days)
            .finish()
    }
}

impl SnmpTrapsConfig {
    pub fn validate(&self) -> Result<()> {
        self.listen.parse::<SocketAddr>().map_err(|_| {
            anyhow!(
                "snmp.traps.listen must be an ip:port address, got {:?}",
                self.listen
            )
        })?;
        // An empty community would come from an unset variable: only an error when enabled
        if self.enabled
            && (self.communities.is_empty() || self.communities.iter().any(String::is_empty))
        {
            return Err(anyhow!(
                "snmp.traps.communities must list non-empty communities when snmp.traps.enabled is true (read them from the environment: [\"${{SNMP_TRAP_COMMUNITY}}\"])"
            ));
        }
        if self.communities.iter().any(|c| c.len() > 255) {
            return Err(anyhow!(
                "snmp.traps.communities: a community is at most 255 bytes"
            ));
        }
        self.networks()?;
        if !(1..=10_000).contains(&self.max_per_second) {
            return Err(anyhow!(
                "snmp.traps.max_per_second must be between 1 and 10000"
            ));
        }
        if !(1..=365).contains(&self.retention_days) {
            return Err(anyhow!(
                "snmp.traps.retention_days must be between 1 and 365"
            ));
        }
        Ok(())
    }

    fn networks(&self) -> Result<Vec<IpNet>> {
        self.allowed_sources
            .iter()
            .map(|s| {
                crate::ssrf::parse_net(s)
                    .map_err(|_| anyhow!("snmp.traps.allowed_sources: invalid IP or CIDR {:?}", s))
            })
            .collect()
    }
}

/// An IPv4 address received as `::ffff:a.b.c.d` is the IPv4 address.
pub(crate) fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// Who may send: the configured networks or, without any, the SNMP targets.
struct Sources {
    networks: Vec<IpNet>,
    targets: Arc<HashMap<IpAddr, String>>,
}

impl Sources {
    fn allows(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        if self.networks.is_empty() {
            self.targets.contains_key(&ip)
        } else {
            self.networks.iter().any(|n| n.contains(&ip))
        }
    }
}

/// Token bucket shared by every source; capacity = one second of notifications.
pub(crate) struct Bucket {
    per_second: f64,
    tokens: f64,
    last: Instant,
}

impl Bucket {
    pub(crate) fn new(per_second: u32) -> Self {
        let per_second = f64::from(per_second.max(1));
        Self {
            per_second,
            tokens: per_second,
            last: Instant::now(),
        }
    }

    pub(crate) fn take(&mut self) -> bool {
        let now = Instant::now();
        let refill = now.duration_since(self.last).as_secs_f64() * self.per_second;
        self.tokens = (self.tokens + refill).min(self.per_second);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrapVarbind {
    pub oid: String,
    pub value: String,
}

/// One stored notification, as `GET /api/v1/snmp/traps` returns it.
#[derive(Debug, Clone, Serialize)]
pub struct TrapRecord {
    pub id: String,
    pub received_at: String,
    /// Datagram source address (not authenticated by SNMP)
    pub source: String,
    /// The `snmp.targets` entry with that address, if any
    pub target_id: Option<String>,
    /// `v1` or `v2c`
    pub version: String,
    /// `trap` or `inform`
    pub kind: String,
    pub trap_oid: String,
    /// Standard name (coldStart, warmStart, linkDown, linkUp, authenticationFailure,
    /// egpNeighborLoss) when the OID is one of the generic traps
    pub trap_name: Option<String>,
    /// Interface of a linkDown/linkUp (the `ifIndex` varbind)
    pub if_index: Option<i64>,
    /// sysUpTime of the sender, in hundredths of a second
    pub uptime_ticks: i64,
    pub varbinds: Vec<TrapVarbind>,
    /// More than [`MAX_VARBINDS`] varbinds arrived
    pub varbinds_truncated: bool,
}

fn generic_trap_name(oid: &Oid) -> Option<&'static str> {
    [
        (oids::cold_start(), "coldStart"),
        (oids::warm_start(), "warmStart"),
        (oids::link_down(), "linkDown"),
        (oids::link_up(), "linkUp"),
        (oids::auth_failure(), "authenticationFailure"),
        (oids::egp_neighbor_loss(), "egpNeighborLoss"),
    ]
    .into_iter()
    .find_map(|(generic, name)| (*oid == generic).then_some(name))
}

/// Printable text for a value: octet strings that are not printable UTF-8 (MAC addresses,
/// binary data) become hex; everything is stripped of control characters and bounded.
fn render(value: &Value) -> String {
    let text = match (value, value.as_bytes()) {
        (Value::ObjectIdentifier(o), _) => o.to_string(),
        (_, Some(bytes)) => match std::str::from_utf8(bytes) {
            Ok(s) if !s.chars().any(char::is_control) => s.to_string(),
            _ => bytes
                .iter()
                .take(MAX_VALUE_CHARS)
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(":"),
        },
        (other, None) => other.to_string(),
    };
    text.chars()
        .filter(|c| !c.is_control())
        .take(MAX_VALUE_CHARS)
        .collect()
}

fn ts(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Builds the stored record of an accepted notification.
pub fn record_of(
    notification: &Notification,
    source: IpAddr,
    target_id: Option<String>,
    received_at: DateTime<Utc>,
) -> TrapRecord {
    let trap_oid = notification.trap_oid().ok();
    let trap_name = trap_oid.as_ref().and_then(generic_trap_name);
    let if_index_column = Oid::from(&IF_INDEX_COLUMN[..]);
    let all = notification.varbinds();
    let if_index = all
        .iter()
        .find(|vb| vb.oid.starts_with(&if_index_column))
        .and_then(|vb| vb.value.as_u64())
        .and_then(|i| i64::try_from(i).ok());
    let varbinds = all
        .iter()
        .take(MAX_VARBINDS)
        .map(|vb| TrapVarbind {
            oid: vb.oid.to_string(),
            value: render(&vb.value),
        })
        .collect();
    TrapRecord {
        id: uuid::Uuid::new_v4().to_string(),
        received_at: ts(received_at),
        source: canonical(source).to_string(),
        target_id,
        version: match notification.version() {
            async_snmp::Version::V1 => "v1",
            async_snmp::Version::V2c => "v2c",
            _ => "v3",
        }
        .to_string(),
        kind: if notification.is_confirmed() {
            "inform"
        } else {
            "trap"
        }
        .to_string(),
        trap_oid: trap_oid.map(|o| o.to_string()).unwrap_or_default(),
        trap_name: trap_name.map(str::to_string),
        if_index,
        uptime_ticks: i64::from(notification.uptime()),
        varbinds,
        varbinds_truncated: all.len() > MAX_VARBINDS,
    }
}

pub async fn store(pool: &SqlitePool, record: &TrapRecord) -> Result<()> {
    sqlx::query(
        "INSERT INTO snmp_traps (id, received_at, source, target_id, version, kind, trap_oid, \
         trap_name, if_index, uptime_ticks, varbinds, varbinds_truncated) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&record.id)
    .bind(&record.received_at)
    .bind(&record.source)
    .bind(&record.target_id)
    .bind(&record.version)
    .bind(&record.kind)
    .bind(&record.trap_oid)
    .bind(&record.trap_name)
    .bind(record.if_index)
    .bind(record.uptime_ticks)
    .bind(serde_json::to_string(&record.varbinds)?)
    .bind(record.varbinds_truncated)
    .execute(pool)
    .await?;
    Ok(())
}

/// Deletes notifications older than `retention_days` and keeps at most [`MAX_STORED`] rows.
pub async fn prune(pool: &SqlitePool, retention_days: u32, now: DateTime<Utc>) -> Result<u64> {
    let cutoff = ts(now - chrono::Duration::days(i64::from(retention_days)));
    let old = sqlx::query("DELETE FROM snmp_traps WHERE received_at < ?")
        .bind(cutoff)
        .execute(pool)
        .await?
        .rows_affected();
    let excess = sqlx::query(
        "DELETE FROM snmp_traps WHERE id IN (SELECT id FROM snmp_traps \
         ORDER BY received_at DESC LIMIT -1 OFFSET ?)",
    )
    .bind(MAX_STORED)
    .execute(pool)
    .await?
    .rows_affected();
    Ok(old + excess)
}

#[derive(sqlx::FromRow)]
struct TrapRow {
    id: String,
    received_at: String,
    source: String,
    target_id: Option<String>,
    version: String,
    kind: String,
    trap_oid: String,
    trap_name: Option<String>,
    if_index: Option<i64>,
    uptime_ticks: i64,
    varbinds: String,
    varbinds_truncated: bool,
}

/// Filters of `GET /api/v1/snmp/traps`.
#[derive(Debug, Default, Clone)]
pub struct TrapFilter {
    pub target_id: Option<String>,
    pub source: Option<String>,
    pub trap_oid: Option<String>,
    pub since: Option<DateTime<Utc>>,
}

/// Stored notifications, newest first, and how many match the filter.
pub async fn list(
    pool: &SqlitePool,
    filter: &TrapFilter,
    limit: i64,
    offset: i64,
) -> Result<(Vec<TrapRecord>, i64)> {
    macro_rules! where_clause {
        () => {
            "WHERE (?1 IS NULL OR target_id = ?1) AND (?2 IS NULL OR source = ?2) \
             AND (?3 IS NULL OR trap_oid = ?3) AND (?4 IS NULL OR received_at >= ?4)"
        };
    }
    let since = filter.since.map(ts);
    let total: i64 =
        sqlx::query_scalar(concat!("SELECT COUNT(*) FROM snmp_traps ", where_clause!()))
            .bind(&filter.target_id)
            .bind(&filter.source)
            .bind(&filter.trap_oid)
            .bind(&since)
            .fetch_one(pool)
            .await?;
    let rows: Vec<TrapRow> = sqlx::query_as(concat!(
        "SELECT * FROM snmp_traps ",
        where_clause!(),
        " ORDER BY received_at DESC, id LIMIT ?5 OFFSET ?6"
    ))
    .bind(&filter.target_id)
    .bind(&filter.source)
    .bind(&filter.trap_oid)
    .bind(&since)
    .bind(limit)
    .bind(offset)
    .fetch_all(pool)
    .await?;
    let items = rows
        .into_iter()
        .map(|r| TrapRecord {
            varbinds: serde_json::from_str(&r.varbinds).unwrap_or_default(),
            id: r.id,
            received_at: r.received_at,
            source: r.source,
            target_id: r.target_id,
            version: r.version,
            kind: r.kind,
            trap_oid: r.trap_oid,
            trap_name: r.trap_name,
            if_index: r.if_index,
            uptime_ticks: r.uptime_ticks,
            varbinds_truncated: r.varbinds_truncated,
        })
        .collect();
    Ok((items, total))
}

/// Listens for notifications; see the module documentation for what is accepted.
pub struct TrapReceiver {
    receiver: NotificationReceiver,
    pool: SqlitePool,
    bus: Arc<EventBus>,
    targets: Arc<HashMap<IpAddr, String>>,
    retention_days: u32,
    link_changes: Option<mpsc::Sender<String>>,
}

impl TrapReceiver {
    /// Binds `snmp.traps.listen`. `link_changes` receives the target id of every linkDown or
    /// linkUp from a known target (trap-directed polling).
    pub async fn bind(
        config: &crate::config::SnmpConfig,
        pool: SqlitePool,
        bus: Arc<EventBus>,
        link_changes: Option<mpsc::Sender<String>>,
    ) -> Result<Self> {
        let traps = &config.traps;
        traps.validate()?;
        let targets: Arc<HashMap<IpAddr, String>> = Arc::new(
            config
                .targets
                .iter()
                .map(|t| (canonical(t.address), t.id.clone()))
                .collect(),
        );
        let sources = Sources {
            networks: traps.networks()?,
            targets: targets.clone(),
        };
        let bucket = Mutex::new(Bucket::new(traps.max_per_second));
        let receiver = NotificationReceiver::builder()
            .bind(traps.listen.clone())
            .communities(traps.communities.clone())
            .acceptance_policy(move |n| {
                if !sources.allows(n.source.ip()) {
                    SNMP_TRAPS_TOTAL
                        .with_label_values(&["source_not_allowed"])
                        .inc();
                    return NotificationAcceptance::Reject;
                }
                let allowed = bucket
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take();
                if !allowed {
                    SNMP_TRAPS_TOTAL.with_label_values(&["rate_limited"]).inc();
                    return NotificationAcceptance::Reject;
                }
                NotificationAcceptance::Accept
            })
            .build()
            .await
            .map_err(|e| {
                anyhow!(
                    "failed to listen for SNMP notifications on {}: {}",
                    traps.listen,
                    e
                )
            })?;
        Ok(Self {
            receiver,
            pool,
            bus,
            targets,
            retention_days: traps.retention_days,
            link_changes,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.receiver.local_addr()
    }

    /// Receives until `shutdown` is cancelled.
    pub async fn run(self, shutdown: CancellationToken) {
        let mut last_prune: Option<Instant> = None;
        loop {
            let received = tokio::select! {
                _ = shutdown.cancelled() => break,
                received = self.receiver.recv() => received,
            };
            match received {
                Ok(notification) => self.handle(notification).await,
                Err(e) => {
                    tracing::warn!("SNMP notification receiver: {}", e);
                    // A persistent socket error must not turn into a busy loop
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
            if last_prune.is_none_or(|t| t.elapsed() >= PRUNE_EVERY) {
                last_prune = Some(Instant::now());
                if let Err(e) = prune(&self.pool, self.retention_days, Utc::now()).await {
                    tracing::error!("Failed to prune SNMP notifications: {}", e);
                }
            }
        }
    }

    async fn handle(&self, received: ReceivedNotification) {
        SNMP_TRAPS_TOTAL.with_label_values(&["accepted"]).inc();
        let source = canonical(received.source.ip());
        let target_id = self.targets.get(&source).cloned();
        let record = record_of(&received.notification, source, target_id, Utc::now());
        tracing::debug!(
            "SNMP {} {} from {} ({})",
            record.kind,
            record.trap_name.as_deref().unwrap_or(&record.trap_oid),
            record.source,
            record.target_id.as_deref().unwrap_or("unknown target")
        );
        if let Err(e) = store(&self.pool, &record).await {
            SNMP_TRAPS_TOTAL.with_label_values(&["store_failed"]).inc();
            tracing::error!("Failed to store an SNMP notification: {}", e);
        }
        let link_change = matches!(record.trap_name.as_deref(), Some("linkDown" | "linkUp"));
        if let (true, Some(tx), Some(target_id)) =
            (link_change, &self.link_changes, &record.target_id)
        {
            // Never wait: a busy poller must not slow down reception
            let _ = tx.try_send(target_id.clone());
        }
        let severity = match record.trap_name.as_deref() {
            Some("linkDown" | "authenticationFailure") => Severity::Warning,
            _ => Severity::Info,
        };
        let entity_id = record
            .target_id
            .clone()
            .unwrap_or_else(|| format!("snmp:{}", record.source));
        let event = Event::new(
            EventType::SnmpTrap,
            entity_id,
            EntityType::Device,
            severity,
            "snmp_trap_receiver".to_string(),
            EventEvidence {
                raw: serde_json::to_value(&record).ok(),
                ..EventEvidence::default()
            },
        );
        if let Err(e) = self.bus.emit(event).await {
            tracing::debug!("No subscriber for the SNMP notification event: {}", e);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bucket_refills_at_the_configured_rate() {
        let mut b = Bucket::new(2);
        assert!(b.take());
        assert!(b.take());
        assert!(!b.take());
        b.last -= Duration::from_millis(600);
        assert!(b.take());
        assert!(!b.take());
    }

    #[test]
    fn sources_default_to_the_snmp_targets() {
        let targets = Arc::new(HashMap::from([(
            "10.0.0.1".parse().unwrap(),
            "sw1".to_string(),
        )]));
        let by_target = Sources {
            networks: Vec::new(),
            targets: targets.clone(),
        };
        assert!(by_target.allows("10.0.0.1".parse().unwrap()));
        assert!(by_target.allows("::ffff:10.0.0.1".parse().unwrap()));
        assert!(!by_target.allows("10.0.0.2".parse().unwrap()));
        let by_network = Sources {
            networks: vec!["192.168.0.0/16".parse().unwrap()],
            targets,
        };
        assert!(by_network.allows("192.168.3.4".parse().unwrap()));
        assert!(!by_network.allows("10.0.0.1".parse().unwrap()));
    }

    #[test]
    fn values_are_printable_and_bounded() {
        assert_eq!(render(&Value::Integer(42)), "42");
        let mac = Value::OctetString(vec![0x00, 0x1b, 0x21, 0xff].into());
        assert_eq!(render(&mac), "00:1b:21:ff");
        let long = Value::OctetString("x".repeat(10_000).into_bytes().into());
        assert_eq!(render(&long).chars().count(), MAX_VALUE_CHARS);
        let text = Value::OctetString(b"Gi0/1 down".to_vec().into());
        assert_eq!(render(&text), "Gi0/1 down");
    }

    #[test]
    fn the_configuration_is_validated_and_debug_hides_communities() {
        let mut c = SnmpTrapsConfig {
            enabled: true,
            communities: vec!["s3cret-community".to_string()],
            ..SnmpTrapsConfig::default()
        };
        c.validate().unwrap();
        assert!(!format!("{c:?}").contains("s3cret"));
        for bad in [
            SnmpTrapsConfig {
                communities: Vec::new(),
                ..c.clone()
            },
            SnmpTrapsConfig {
                listen: "localhost".to_string(),
                ..c.clone()
            },
            SnmpTrapsConfig {
                allowed_sources: vec!["10.0.0.0/33".to_string()],
                ..c.clone()
            },
            SnmpTrapsConfig {
                max_per_second: 0,
                ..c.clone()
            },
            SnmpTrapsConfig {
                retention_days: 0,
                ..c.clone()
            },
            SnmpTrapsConfig {
                communities: vec![String::new()],
                ..c.clone()
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
        // Disabled, an unset variable (empty community) is not an error
        c.enabled = false;
        c.communities = vec![String::new()];
        c.validate().unwrap();
    }
}
