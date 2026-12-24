//! SNMP notification receiver: v1, v2c and v3 traps, v2c and v3 informs (Objective 5).
//!
//! Everything received is untrusted: communities travel in clear text and UDP sources can be
//! forged. A notification is accepted only with a configured community or, in SNMPv3, with the
//! authentication (and encryption) of a configured user, from an allowed source and within the
//! rate limit (an inform that is not accepted is not acknowledged, so the sender retries it
//! later). What is stored is bounded: varbinds per notification, characters per value, rows in
//! `snmp_traps` and days of retention.

use crate::events::{EntityType, Event, EventBus, EventEvidence, EventType, Severity};
use crate::mac::reveals_mac;
use crate::snmp::{auth_protocol, priv_protocol, SnmpSecurityLevel};
use anyhow::{anyhow, bail, Context, Result};
use async_snmp::notification::{
    oids, Notification, NotificationAcceptance, NotificationReceiver, ReceivedNotification,
};
use async_snmp::{
    AuthoritativeEngine, Oid, PersistedAuthoritativeEngine, SecurityLevel, UsmUser, Value,
};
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
/// How often what the SNMP library refused goes into the metrics.
const COUNT_EVERY: Duration = Duration::from_secs(10);
/// Shortest SNMPv3 password (RFC 3414, 11.2).
const MIN_PASSWORD: usize = 8;
/// IF-MIB `ifIndex` column: the varbind that names the interface in linkDown/linkUp.
const IF_INDEX_COLUMN: [u32; 10] = [1, 3, 6, 1, 2, 1, 2, 2, 1, 1];

/// Notifications by outcome. Labels are a fixed set: no sources, communities or OIDs.
pub static SNMP_TRAPS_TOTAL: Lazy<prometheus::IntCounterVec> = Lazy::new(|| {
    prometheus::register_int_counter_vec!(
        "netwatch_snmp_traps_total",
        "SNMP notifications received, by result (accepted, store_failed, or why they were refused)",
        &["result"]
    )
    .expect("failed to create counter")
});

/// Exports every series from the start.
pub fn init_metrics() {
    for result in [
        "accepted",
        "store_failed",
        "source_not_allowed",
        "rate_limited",
        "version_not_accepted",
        "security_level",
        "unknown_user",
        "wrong_password",
        "not_in_time",
        "decryption_failed",
    ] {
        SNMP_TRAPS_TOTAL.with_label_values(&[result]);
    }
}

fn default_listen() -> String {
    "127.0.0.1:1162".to_string()
}

fn default_max_per_second() -> u32 {
    50
}

fn default_retention_days() -> u32 {
    7
}

fn default_auth_protocol() -> String {
    "SHA256".to_string()
}

fn default_priv_protocol() -> String {
    "AES128".to_string()
}

/// An SNMPv3 user whose notifications are accepted (`snmp.traps.users[]`), with the names that
/// `snmp.targets` uses. A misspelled field would weaken it without a word: it is an error.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrapUser {
    pub username: String,
    /// The least a notification needs: `auth_priv` or `auth_no_priv`
    #[serde(default)]
    pub security_level: SnmpSecurityLevel,
    #[serde(default = "default_auth_protocol")]
    pub auth_protocol: String,
    #[serde(default, skip_serializing)]
    pub auth_password: String,
    #[serde(default = "default_priv_protocol")]
    pub priv_protocol: String,
    #[serde(default, skip_serializing)]
    pub priv_password: String,
}

// Secrets never reach logs: Debug leaves the passwords out.
impl fmt::Debug for TrapUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrapUser")
            .field("username", &self.username)
            .field("security_level", &self.security_level)
            .field("auth_protocol", &self.auth_protocol)
            .field("priv_protocol", &self.priv_protocol)
            .finish_non_exhaustive()
    }
}

impl TrapUser {
    /// The level a notification of this user needs, and the user as the library checks it.
    fn usm(&self) -> Result<(SecurityLevel, UsmUser)> {
        if !(1..=32).contains(&self.username.len()) {
            bail!("username must have 1 to 32 bytes");
        }
        let password = |name: &str, password: &str| match password.len() < MIN_PASSWORD {
            true => Err(anyhow!("{name} must have at least {MIN_PASSWORD} bytes")),
            false => Ok(()),
        };
        let user = UsmUser::new(self.username.clone());
        let auth = auth_protocol(&self.auth_protocol)?;
        password("auth_password", &self.auth_password)?;
        let (level, user) = match self.security_level {
            SnmpSecurityLevel::NoAuthNoPriv => {
                bail!("security_level no_auth_no_priv would accept notifications of anybody")
            }
            SnmpSecurityLevel::AuthNoPriv => (
                SecurityLevel::AuthNoPriv,
                user.auth(auth, &self.auth_password),
            ),
            SnmpSecurityLevel::AuthPriv => {
                let privacy = priv_protocol(&self.priv_protocol)?;
                if privacy.is_des_family() {
                    bail!("priv_protocol must be AES128, AES192 or AES256: DES is not accepted");
                }
                password("priv_password", &self.priv_password)?;
                (
                    SecurityLevel::AuthPriv,
                    user.auth_priv(auth, &self.auth_password, privacy, &self.priv_password),
                )
            }
        };
        Ok((level, user.map_err(|e| anyhow!("{e}"))?))
    }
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
    /// Empty: only SNMPv3 is accepted
    #[serde(default, skip_serializing)]
    pub communities: Vec<String>,
    /// Accepted SNMPv3 users
    #[serde(default)]
    pub users: Vec<TrapUser>,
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
            users: Vec::new(),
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
            .field("users", &self.users)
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
        // An empty community or password would come from an unset variable: only an error when
        // enabled
        if self.enabled {
            if self.communities.is_empty() && self.users.is_empty() {
                bail!("snmp.traps needs communities (v1/v2c) or users (SNMPv3) when it is enabled");
            }
            if self.communities.iter().any(String::is_empty) {
                bail!(
                    "snmp.traps.communities must not have empty communities (read them from the environment: [\"${{SNMP_TRAP_COMMUNITY}}\"])"
                );
            }
            self.usm_users()?;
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

    /// The SNMPv3 users by name.
    fn usm_users(&self) -> Result<HashMap<String, (SecurityLevel, UsmUser)>> {
        let mut users = HashMap::new();
        for user in &self.users {
            let name = &user.username;
            let usm = user
                .usm()
                .with_context(|| format!("snmp.traps.users: user {name:?}"))?;
            if users.insert(name.clone(), usm).is_some() {
                bail!("snmp.traps.users: user {name:?} is repeated");
            }
        }
        Ok(users)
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

/// The least protection that is accepted.
struct Protection {
    /// Communities are configured. The library checks them, but only if there are any
    communities: bool,
    /// SNMPv3 users and the level each one needs
    users: HashMap<Vec<u8>, SecurityLevel>,
}

impl Protection {
    /// Why a notification is refused, if it is. The keys of a user also open messages with less
    /// protection than the configuration asks for.
    fn refuses(&self, user: Option<&[u8]>, level: Option<SecurityLevel>) -> Option<&'static str> {
        let Some(level) = level else {
            return (!self.communities).then_some("version_not_accepted");
        };
        let needed = user.and_then(|u| self.users.get(u));
        (!needed.is_some_and(|needed| level >= *needed)).then_some("security_level")
    }
}

/// The identity of this receiver in SNMPv3. The senders of informs derive their keys from the
/// engine id, so it is kept for good; the number of boots has to grow at every start, and the
/// minutes since 2026 make it grow also after restoring an older database.
async fn local_engine(pool: &SqlitePool, now: DateTime<Utc>) -> Result<AuthoritativeEngine> {
    const YEAR_2026: i64 = 1_767_225_600;
    let stored: Option<(Vec<u8>, i64)> =
        sqlx::query_as("SELECT engine_id, engine_boots FROM snmp_engine WHERE id = 1")
            .fetch_optional(pool)
            .await?;
    let (engine_id, last) = match stored {
        Some(stored) => stored,
        None => (async_snmp::generate_engine_id()?.to_vec(), 0),
    };
    let minutes = (now.timestamp() - YEAR_2026) / 60;
    let boots = (last + 1).max(minutes).clamp(2, i64::from(i32::MAX));
    sqlx::query(
        "INSERT INTO snmp_engine (id, engine_id, engine_boots) VALUES (1, ?, ?) \
         ON CONFLICT (id) DO UPDATE SET engine_boots = excluded.engine_boots",
    )
    .bind(&engine_id)
    .bind(boots)
    .execute(pool)
    .await?;
    let boots = u32::try_from(boots)?;
    let previous = PersistedAuthoritativeEngine::new(engine_id, boots - 1)?;
    let engine = AuthoritativeEngine::restart(previous, move |state| {
        match state.engine_boots() == boots {
            // Stored above, where waiting for the database is possible
            true => Ok(()),
            false => Err("the SNMP engine time ends after 68 years: restart netwatch"),
        }
    })?;
    Ok(engine)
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
    pub source: Option<String>,
    /// The `snmp.targets` entry with that address, if any
    pub target_id: Option<String>,
    /// `v1`, `v2c` or `v3`. Only in `v3` is the sender authenticated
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
    pub varbinds: Option<Vec<TrapVarbind>>,
    /// More than [`MAX_VARBINDS`] varbinds arrived
    pub varbinds_truncated: bool,
}

impl TrapRecord {
    /// What viewers get, and the events, which they read. Any variable can have a MAC address, in
    /// its value or in its index, and each vendor writes them its own way: none is shown.
    pub fn without_macs(mut self) -> Self {
        self.varbinds = None;
        self.source = self.source.filter(|source| !reveals_mac(source));
        self
    }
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
        source: Some(canonical(source).to_string()),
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
        varbinds: Some(varbinds),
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
            source: Some(r.source),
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
    /// What [`TrapReceiver::count_refused`] has already counted
    counted: [u32; 5],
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
        let users = traps.usm_users()?;
        let protection = Protection {
            communities: !traps.communities.is_empty(),
            users: users
                .iter()
                .map(|(name, (level, _))| (name.clone().into_bytes(), *level))
                .collect(),
        };
        let bucket = Mutex::new(Bucket::new(traps.max_per_second));
        let mut builder = NotificationReceiver::builder()
            .bind(traps.listen.clone())
            .communities(traps.communities.clone())
            .acceptance_policy(move |n| {
                let take = || {
                    let bucket = bucket.lock();
                    bucket
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take()
                };
                let refused = if !sources.allows(n.source.ip()) {
                    Some("source_not_allowed")
                } else if let Some(why) = protection.refuses(n.username, n.security_level) {
                    Some(why)
                } else if !take() {
                    Some("rate_limited")
                } else {
                    None
                };
                match refused {
                    Some(why) => {
                        SNMP_TRAPS_TOTAL.with_label_values(&[why]).inc();
                        NotificationAcceptance::Reject
                    }
                    None => NotificationAcceptance::Accept,
                }
            });
        if !users.is_empty() {
            let engine = local_engine(&pool, Utc::now())
                .await
                .context("failed to prepare the SNMPv3 engine")?;
            let id: String = engine
                .engine_id()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            tracing::info!("SNMPv3 engine ID for informs: 0x{id}");
            builder = builder.authoritative_engine(engine);
        }
        for (name, (_, user)) in users {
            builder = builder
                .usm_user(name, |_| Ok(user))
                .map_err(|e| anyhow!("{e}"))?;
        }
        let receiver = builder.build().await.map_err(|e| {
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
            counted: [0; 5],
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.receiver.local_addr()
    }

    /// Adds to the metrics what the library refused since the last time. It says nothing about
    /// wrong communities. `not_in_time` is part of how a sender of informs finds out that
    /// netwatch has restarted.
    fn count_refused(&mut self) {
        let library = &self.receiver;
        let counts = [
            ("unknown_user", library.usm_unknown_usernames()),
            ("wrong_password", library.usm_wrong_digests()),
            ("not_in_time", library.usm_not_in_time_windows()),
            ("security_level", library.usm_unsupported_sec_levels()),
            ("decryption_failed", library.usm_decryption_errors()),
        ];
        for ((why, count), counted) in counts.into_iter().zip(&mut self.counted) {
            let new = u64::from(count.wrapping_sub(*counted));
            SNMP_TRAPS_TOTAL.with_label_values(&[why]).inc_by(new);
            *counted = count;
        }
    }

    /// Receives until `shutdown` is cancelled.
    pub async fn run(mut self, shutdown: CancellationToken) {
        let mut last_prune: Option<Instant> = None;
        let mut count = tokio::time::interval(COUNT_EVERY);
        let library = self.receiver.clone();
        loop {
            // Dropping it halfway could lose a notification that has already been acknowledged
            let receiving = library.recv();
            tokio::pin!(receiving);
            let received = loop {
                tokio::select! {
                    _ = shutdown.cancelled() => return self.count_refused(),
                    _ = count.tick() => self.count_refused(),
                    received = &mut receiving => break received,
                }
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
            source,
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
        let told = record.without_macs();
        let entity_id = told.target_id.clone().unwrap_or_else(|| {
            let source = told.source.as_deref().unwrap_or("unknown");
            format!("snmp:{source}")
        });
        let event = Event::new(
            EventType::SnmpTrap,
            entity_id,
            EntityType::Device,
            severity,
            "snmp_trap_receiver".to_string(),
            EventEvidence {
                raw: serde_json::to_value(&told).ok(),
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

    fn user(change: impl FnOnce(&mut TrapUser)) -> TrapUser {
        let mut user = TrapUser {
            username: "traps".to_string(),
            security_level: SnmpSecurityLevel::AuthPriv,
            auth_protocol: default_auth_protocol(),
            auth_password: "auth-s3cret".to_string(),
            priv_protocol: default_priv_protocol(),
            priv_password: "priv-s3cret".to_string(),
        };
        change(&mut user);
        user
    }

    #[test]
    fn users_are_validated_and_their_passwords_hidden() {
        let with = |users: Vec<TrapUser>| SnmpTrapsConfig {
            enabled: true,
            users,
            ..SnmpTrapsConfig::default()
        };
        let good = with(vec![
            user(|_| {}),
            user(|u| {
                u.username = "no-encryption".to_string();
                u.security_level = SnmpSecurityLevel::AuthNoPriv;
                u.priv_password.clear();
            }),
        ]);
        good.validate().unwrap();
        assert!(!format!("{good:?}").contains("s3cret"));
        let yaml = yaml_serde::to_string(&good).unwrap();
        assert!(yaml.contains("no-encryption") && !yaml.contains("s3cret"));

        for (users, message) in [
            (vec![user(|_| {}), user(|_| {})], "repeated"),
            (vec![user(|u| u.username.clear())], "1 to 32"),
            (vec![user(|u| u.username = "x".repeat(33))], "1 to 32"),
            (vec![user(|u| u.auth_password = "short".into())], "8 bytes"),
            (vec![user(|u| u.priv_password.clear())], "priv_password"),
            (vec![user(|u| u.auth_protocol = "SHA3".into())], "SHA3"),
            (vec![user(|u| u.priv_protocol = "DES".into())], "AES"),
            (
                vec![user(|u| u.security_level = SnmpSecurityLevel::NoAuthNoPriv)],
                "anybody",
            ),
        ] {
            let error = format!("{:#}", with(users).validate().unwrap_err());
            assert!(error.contains(message), "{error}");
        }
        let misspelled = "username: traps\npriv_pasword: x\n";
        assert!(yaml_serde::from_str::<TrapUser>(misspelled).is_err());
        // Disabled, an unset variable is not an error
        let mut off = with(vec![user(|u| u.auth_password.clear())]);
        off.enabled = false;
        off.validate().unwrap();
    }

    #[tokio::test]
    async fn the_engine_keeps_its_id_and_its_boots_grow() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.sqlite");
        let storage = crate::storage::Storage::connect(path.to_str().unwrap())
            .await
            .unwrap();
        let pool = &storage.pool;
        let now = DateTime::parse_from_rfc3339("2026-12-23T12:00:00Z")
            .unwrap()
            .to_utc();
        let first = local_engine(pool, now).await.unwrap();
        let second = local_engine(pool, now).await.unwrap();
        assert_eq!(first.engine_id(), second.engine_id());
        assert_eq!(second.engine_boots(), first.engine_boots() + 1);

        // A database restored from a backup of long ago does not take it back
        sqlx::query("UPDATE snmp_engine SET engine_boots = 3")
            .execute(pool)
            .await
            .unwrap();
        let later = now + chrono::Duration::minutes(5);
        let restored = local_engine(pool, later).await.unwrap();
        assert_eq!(first.engine_id(), restored.engine_id());
        assert!(restored.engine_boots() > second.engine_boots());
        // Nor does a clock that is wrong
        let wrong = DateTime::<Utc>::UNIX_EPOCH;
        let after = local_engine(pool, wrong).await.unwrap();
        assert_eq!(after.engine_boots(), restored.engine_boots() + 1);
    }
}
