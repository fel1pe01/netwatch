//! Traffic by host and service from flow records (Objective 6): a NetFlow v5/v9 and IPFIX
//! collector, off by default.
//!
//! Records are added up by conversation (exporter, addresses, protocol, service port and
//! interfaces). Every minute the conversations go to the detectors of [`crate::flow_rules`]
//! and into 5-minute buckets in SQLite; those that do not fit in `flows.max_conversations`
//! are stored added up, so totals stay right.
//!
//! Privacy: who talks to whom is personal data. Payload never reaches netwatch in a flow
//! record, only operators can read what is stored, and it goes after `flows.retention_days`.
//!
//! Flow export has no authentication: only the addresses of `flows.allowed_exporters` are
//! listened to, and those can be forged by anyone who can send UDP to the collector. Memory,
//! datagrams per second and rows are bounded.

use crate::events::{AnomalyEvidence, EntityType, Event, EventBus, EventEvidence, EventType};
use crate::events::{Severity, ThresholdEvidence};
use crate::flow_rules::{Change, Detectors, Finding, FlowRule, RuleKind};
use crate::netflow::{DecodeError, Decoder, FlowRecord, Version, ICMP, ICMP6, TCP, UDP};
use crate::storage::prune_in_batches;
use anyhow::{anyhow, Context, Result};
use chrono::{DateTime, SecondsFormat, Utc};
use ipnet::IpNet;
use once_cell::sync::Lazy;
use prometheus::{IntCounterVec, IntGauge};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Seconds of traffic per stored row.
pub const BUCKET_SECONDS: i64 = 300;
/// How often records are stored and judged.
const WINDOW: Duration = Duration::from_secs(60);
/// Conversations told apart within a minute.
const MAX_TRACKED: usize = 50_000;
/// Exporters listened to within a minute.
const MAX_EXPORTERS: usize = 256;
/// Minutes waiting to be stored while the database is busy.
const MAX_PENDING: usize = 5;
/// Address of the rows that add up what did not fit.
const OTHER: &str = "*";

const DATAGRAM_RESULTS: [&str; 6] = [
    "accepted",
    "source_not_allowed",
    "rate_limited",
    "too_many_exporters",
    "unsupported_version",
    "malformed",
];

static DATAGRAMS_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    prometheus::register_int_counter_vec!(
        "netwatch_flow_datagrams_total",
        "NetFlow and IPFIX datagrams received, by result",
        &["result"]
    )
    .expect("failed to create counter")
});

static RECORDS_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    prometheus::register_int_counter_vec!(
        "netwatch_flow_records_total",
        "Flow records read, by export version",
        &["version"]
    )
    .expect("failed to create counter")
});

static SKIPPED_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    prometheus::register_int_counter_vec!(
        "netwatch_flow_skipped_total",
        "Flow data skipped: sets whose template has not arrived, records without IP addresses",
        &["reason"]
    )
    .expect("failed to create counter")
});

static WINDOWS_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    prometheus::register_int_counter_vec!(
        "netwatch_flow_windows_total",
        "Minutes of flow records by outcome: stored, failed (database error) or dropped (database too slow)",
        &["result"]
    )
    .expect("failed to create counter")
});

static FINDINGS_TOTAL: Lazy<IntCounterVec> = Lazy::new(|| {
    prometheus::register_int_counter_vec!(
        "netwatch_flow_findings_total",
        "Findings of the flow detectors, by rule type",
        &["type"]
    )
    .expect("failed to create counter")
});

static FINDINGS_ACTIVE: Lazy<IntGauge> = Lazy::new(|| {
    prometheus::register_int_gauge!(
        "netwatch_flow_findings_active",
        "Findings of the flow detectors that have not ended"
    )
    .expect("failed to create gauge")
});

/// Exports every series from the start, so that alert rules can compute increases.
pub fn init_metrics() {
    for result in DATAGRAM_RESULTS {
        DATAGRAMS_TOTAL.with_label_values(&[result]);
    }
    for version in [Version::V5, Version::V9, Version::Ipfix] {
        RECORDS_TOTAL.with_label_values(&[version.as_str()]);
    }
    for reason in ["without_template", "not_ip"] {
        SKIPPED_TOTAL.with_label_values(&[reason]);
    }
    for result in ["stored", "failed", "dropped"] {
        WINDOWS_TOTAL.with_label_values(&[result]);
    }
    for kind in RuleKind::ALL {
        FINDINGS_TOTAL.with_label_values(&[kind.as_str()]);
    }
    FINDINGS_ACTIVE.set(0);
}

fn default_listen() -> String {
    "127.0.0.1:2055".to_string()
}

fn default_max_datagrams() -> u32 {
    1000
}

fn default_retention_days() -> u32 {
    7
}

fn default_max_conversations() -> usize {
    1000
}

/// `flows` in the configuration file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowsConfig {
    #[serde(default)]
    pub enabled: bool,
    /// UDP address to listen on
    #[serde(default = "default_listen")]
    pub listen: String,
    /// IPs or CIDRs of the exporters. Required: nobody else is listened to
    #[serde(default)]
    pub allowed_exporters: Vec<String>,
    /// Datagrams read per second (all exporters together); the rest are dropped
    #[serde(default = "default_max_datagrams")]
    pub max_datagrams_per_second: u32,
    /// Days of traffic kept
    #[serde(default = "default_retention_days")]
    pub retention_days: u32,
    /// Conversations stored per minute, the largest ones; the rest are added up
    #[serde(default = "default_max_conversations")]
    pub max_conversations: usize,
    #[serde(default = "crate::flow_rules::default_rules")]
    pub rules: Vec<FlowRule>,
}

impl Default for FlowsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: default_listen(),
            allowed_exporters: Vec::new(),
            max_datagrams_per_second: default_max_datagrams(),
            retention_days: default_retention_days(),
            max_conversations: default_max_conversations(),
            rules: crate::flow_rules::default_rules(),
        }
    }
}

impl FlowsConfig {
    pub fn validate(&self) -> Result<(), String> {
        self.listen.parse::<SocketAddr>().map_err(|_| {
            format!(
                "flows.listen must be an ip:port address, got {:?}",
                self.listen
            )
        })?;
        self.exporters()?;
        if self.enabled && self.allowed_exporters.is_empty() {
            return Err("flows.allowed_exporters must list the exporters (IPs or CIDRs)".into());
        }
        if !(1..=100_000).contains(&self.max_datagrams_per_second) {
            return Err("flows.max_datagrams_per_second must be between 1 and 100000".into());
        }
        if !(1..=90).contains(&self.retention_days) {
            return Err("flows.retention_days must be between 1 and 90".into());
        }
        if !(10..=20_000).contains(&self.max_conversations) {
            return Err("flows.max_conversations must be between 10 and 20000".into());
        }
        crate::flow_rules::validate(&self.rules)
    }

    fn exporters(&self) -> Result<Vec<IpNet>, String> {
        self.allowed_exporters
            .iter()
            .map(|s| {
                crate::ssrf::parse_net(s)
                    .map_err(|_| format!("flows.allowed_exporters: invalid IP or CIDR {s:?}"))
            })
            .collect()
    }
}

/// The IANA name of an IP protocol, for the ones seen in practice.
pub fn protocol_name(protocol: u8) -> Option<&'static str> {
    Some(match protocol {
        ICMP => "icmp",
        2 => "igmp",
        TCP => "tcp",
        UDP => "udp",
        41 => "ipv6",
        47 => "gre",
        50 => "esp",
        51 => "ah",
        ICMP6 => "icmpv6",
        89 => "ospf",
        103 => "pim",
        112 => "vrrp",
        132 => "sctp",
        _ => return None,
    })
}

/// The name of a protocol, or its number.
pub fn protocol_label(protocol: u8) -> String {
    protocol_name(protocol).map_or_else(|| protocol.to_string(), str::to_string)
}

/// A protocol given by name or number.
pub fn parse_protocol(s: &str) -> Option<u8> {
    s.parse()
        .ok()
        .or_else(|| (0..=u8::MAX).find(|p| protocol_name(*p) == Some(s)))
}

/// What usually listens on a port. A guess: flow records do not say the application.
pub fn service_name(protocol: u8, port: u16) -> Option<&'static str> {
    if !matches!(protocol, TCP | UDP) {
        return None;
    }
    Some(match port {
        20 => "ftp-data",
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "dns",
        67 | 68 => "dhcp",
        69 => "tftp",
        80 => "http",
        88 => "kerberos",
        110 => "pop3",
        123 => "ntp",
        135 => "msrpc",
        137..=139 => "netbios",
        143 => "imap",
        161 => "snmp",
        162 => "snmp-trap",
        179 => "bgp",
        389 => "ldap",
        443 if protocol == UDP => "quic",
        443 => "https",
        445 => "smb",
        465 | 587 => "submission",
        500 => "ike",
        514 => "syslog",
        515 => "lpd",
        546 | 547 => "dhcpv6",
        631 => "ipp",
        636 => "ldaps",
        853 => "dns-over-tls",
        873 => "rsync",
        993 => "imaps",
        995 => "pop3s",
        1194 => "openvpn",
        1433 => "mssql",
        1521 => "oracle",
        1883 => "mqtt",
        2049 => "nfs",
        2055 => "netflow",
        3306 => "mysql",
        3389 => "rdp",
        4500 => "ipsec-nat-t",
        4739 => "ipfix",
        5060 => "sip",
        5353 => "mdns",
        5432 => "postgresql",
        5672 => "amqp",
        5900 => "vnc",
        6379 => "redis",
        6443 => "kubernetes",
        8080 => "http-alt",
        8443 => "https-alt",
        9092 => "kafka",
        9200 => "elasticsearch",
        11211 => "memcached",
        27017 => "mongodb",
        51820 => "wireguard",
        _ => return None,
    })
}

/// What flow records are added up by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Conversation {
    pub exporter: IpAddr,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub protocol: u8,
    /// Port of the service, whichever side it is on (0 for protocols without ports)
    pub port: u16,
    pub input_if: u32,
    pub output_if: u32,
    /// `src` started it: these are requests, not answers
    pub from_client: bool,
}

impl Conversation {
    /// A record does not say who started the conversation. TCP flags tell when it did not go
    /// through (a lone SYN, a reset); otherwise services are taken to have the lower port.
    fn of(exporter: IpAddr, r: &FlowRecord) -> Self {
        const SYN: u8 = 0x02;
        const RST: u8 = 0x04;
        const ACK: u8 = 0x10;
        let (from_client, port) = match r.protocol {
            // Echo requests; answers and errors are not anyone's initiative
            ICMP => (r.dst_port >> 8 == 8, 0),
            ICMP6 => (r.dst_port >> 8 == 128, 0),
            _ => {
                let from_client = match r.tcp_flags {
                    f if r.protocol == TCP && f & (SYN | ACK) == SYN => true,
                    f if r.protocol == TCP && f & (SYN | RST) == RST => false,
                    _ => r.dst_port < r.src_port,
                };
                let port = if from_client { r.dst_port } else { r.src_port };
                (from_client, port)
            }
        };
        Self {
            exporter,
            src: r.src,
            dst: r.dst,
            protocol: r.protocol,
            port,
            input_if: r.input_if,
            output_if: r.output_if,
            from_client,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Totals {
    pub bytes: u64,
    pub packets: u64,
    pub flows: u64,
}

impl Totals {
    fn add(&mut self, other: &Totals) {
        self.bytes = self.bytes.saturating_add(other.bytes);
        self.packets = self.packets.saturating_add(other.packets);
        self.flows = self.flows.saturating_add(other.flows);
    }
}

/// The traffic of a minute.
#[derive(Debug, Clone)]
pub struct Window {
    pub started_at: DateTime<Utc>,
    pub ended_at: DateTime<Utc>,
    pub conversations: HashMap<Conversation, Totals>,
    /// Added up by exporter and protocol: what did not fit in `conversations`
    pub other: HashMap<(IpAddr, u8), Totals>,
}

impl Window {
    pub fn new(started_at: DateTime<Utc>) -> Self {
        Self {
            started_at,
            ended_at: started_at,
            conversations: HashMap::new(),
            other: HashMap::new(),
        }
    }

    pub fn add(&mut self, exporter: IpAddr, record: &FlowRecord) {
        let one = Totals {
            bytes: record.bytes,
            packets: record.packets,
            flows: 1,
        };
        let conversation = Conversation::of(exporter, record);
        if let Some(totals) = self.conversations.get_mut(&conversation) {
            totals.add(&one);
        } else if self.conversations.len() < MAX_TRACKED {
            self.conversations.insert(conversation, one);
        } else {
            let other = self.other.entry((exporter, record.protocol)).or_default();
            other.add(&one);
        }
    }

    /// Leaves the `max` largest conversations and adds up the rest.
    fn limit(&mut self, max: usize) {
        if self.conversations.len() <= max {
            return;
        }
        let mut all: Vec<(Conversation, Totals)> = self.conversations.drain().collect();
        all.sort_unstable_by_key(|(_, t)| std::cmp::Reverse((t.bytes, t.flows)));
        for (c, t) in all.split_off(max) {
            self.other
                .entry((c.exporter, c.protocol))
                .or_default()
                .add(&t);
        }
        self.conversations.extend(all);
    }
}

/// SQLite integers are signed; a forged counter must not turn negative.
fn int(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// Adds a minute to its 5-minute bucket.
async fn store_window(pool: &SqlitePool, window: &Window) -> Result<(), sqlx::Error> {
    let at = window.ended_at.timestamp();
    let bucket = at - at.rem_euclid(BUCKET_SECONDS);
    let named = window.conversations.iter().map(|(c, t)| {
        let (src, dst) = (c.src.to_string(), c.dst.to_string());
        let ifs = (c.input_if, c.output_if);
        (
            c.exporter,
            src,
            dst,
            c.protocol,
            c.port,
            ifs,
            c.from_client,
            t,
        )
    });
    let other = window.other.iter().map(|((exporter, protocol), t)| {
        let (src, dst) = (OTHER.to_string(), OTHER.to_string());
        (*exporter, src, dst, *protocol, 0, (0, 0), false, t)
    });
    let mut tx = pool.begin().await?;
    for (exporter, src, dst, protocol, port, (input, output), from_client, t) in named.chain(other)
    {
        sqlx::query(
            "INSERT INTO flow_stats (bucket_at, exporter, src_addr, dst_addr, protocol, port, \
             input_if, output_if, from_client, bytes, packets, flows) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT (bucket_at, exporter, src_addr, dst_addr, protocol, port, input_if, \
             output_if, from_client) DO UPDATE SET bytes = bytes + excluded.bytes, \
             packets = packets + excluded.packets, flows = flows + excluded.flows",
        )
        .bind(bucket)
        .bind(exporter.to_string())
        .bind(src)
        .bind(dst)
        .bind(protocol)
        .bind(port)
        .bind(input)
        .bind(output)
        .bind(from_client)
        .bind(int(t.bytes))
        .bind(int(t.packets))
        .bind(int(t.flows))
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await
}

fn ts(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Millis, true)
}

async fn store_change(pool: &SqlitePool, change: &Change) -> Result<()> {
    match change {
        Change::Started(f) => {
            sqlx::query(
                "INSERT INTO flow_findings (id, rule_id, kind, source, target, severity, value, \
                 threshold, usual, started_at, last_seen_at, evidence) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(&f.id)
            .bind(&f.rule_id)
            .bind(f.kind.as_str())
            .bind(&f.source)
            .bind(&f.target)
            .bind(serde_json::to_value(&f.severity)?.as_str())
            .bind(f.value)
            .bind(f.threshold)
            .bind(f.usual)
            .bind(ts(f.started_at))
            .bind(ts(f.last_seen_at))
            .bind(serde_json::to_string(&f.evidence)?)
            .execute(pool)
            .await?;
        }
        Change::Continued(f) | Change::Ended(f) => {
            sqlx::query(
                "UPDATE flow_findings SET value = ?, last_seen_at = ?, ended_at = ? WHERE id = ?",
            )
            .bind(f.value)
            .bind(ts(f.last_seen_at))
            .bind(f.ended_at.map(ts))
            .bind(&f.id)
            .execute(pool)
            .await?;
        }
    }
    Ok(())
}

/// The event a change causes: a finding opens an incident and its end resolves it.
///
/// Viewers read events and incidents, and agents forward them to the central: the event says
/// what was found, and the conversations stay in the finding (`finding_id`), for operators.
fn event_of(change: &Change, window: &Window) -> Option<Event> {
    let (finding, kind, severity) = match change {
        Change::Started(f) => (f, EventType::AnomalyDetected, f.severity.clone()),
        Change::Ended(f) => (f, EventType::ThresholdRecovered, Severity::Info),
        Change::Continued(_) => return None,
    };
    let evidence = match change {
        Change::Started(f) => EventEvidence {
            anomaly: Some(AnomalyEvidence {
                entity_id: f.source.clone(),
                entity_type: "device".to_string(),
                metric: f.metric.to_string(),
                protocol: "netflow".to_string(),
                anomaly_type: f.kind.as_str().to_string(),
                severity: serde_json::to_value(&f.severity)
                    .ok()
                    .and_then(|s| s.as_str().map(str::to_string))
                    .unwrap_or_default(),
                current_value: f.value,
                baseline_mean: f.usual.unwrap_or(0.0),
                // Counted against a threshold, not estimated from a distribution
                baseline_stddev: 0.0,
                z_score: 0.0,
                sample_count: window.conversations.len(),
                window_start: ts(window.started_at),
                window_end: ts(window.ended_at),
                rule_id: f.rule_id.clone(),
                confidence: 1.0,
                description: f.description(),
            }),
            ..EventEvidence::default()
        },
        _ => EventEvidence {
            threshold: Some(ThresholdEvidence {
                metric: finding.metric.to_string(),
                value: finding.value,
                threshold: finding.threshold,
                operator: "quiet".to_string(),
            }),
            ..EventEvidence::default()
        },
    };
    let mut event = Event::new(
        kind,
        finding.source.clone(),
        EntityType::Device,
        severity,
        "flow_detector".to_string(),
        evidence,
    )
    .with_metadata("rule_id".to_string(), finding.rule_id.clone().into())
    .with_metadata("finding_id".to_string(), finding.id.clone().into());
    event.dedup_key = finding.dedup_key();
    Some(event)
}

#[derive(sqlx::FromRow)]
struct FindingRow {
    id: String,
    rule_id: String,
    kind: String,
    source: String,
    target: Option<String>,
    severity: String,
    value: f64,
    threshold: f64,
    usual: Option<f64>,
    started_at: String,
    last_seen_at: String,
    ended_at: Option<String>,
    evidence: String,
}

impl FindingRow {
    fn into_finding(self) -> Option<Finding> {
        let kind = RuleKind::parse(&self.kind)?;
        Some(Finding {
            id: self.id,
            rule_id: self.rule_id,
            kind,
            source: self.source,
            target: self.target,
            severity: serde_json::from_value(self.severity.into()).unwrap_or(Severity::Warning),
            metric: kind.metric(),
            value: self.value,
            threshold: self.threshold,
            usual: self.usual,
            started_at: self.started_at.parse().ok()?,
            last_seen_at: self.last_seen_at.parse().ok()?,
            ended_at: self.ended_at.and_then(|at| at.parse().ok()),
            evidence: serde_json::from_str(&self.evidence).unwrap_or_default(),
        })
    }
}

/// Filters of `GET /api/v1/flows/findings`.
#[derive(Debug, Default, Clone)]
pub struct FindingFilter {
    pub rule_id: Option<String>,
    pub source: Option<String>,
    /// `Some(true)`: only those that have not ended
    pub active: Option<bool>,
    pub since: Option<DateTime<Utc>>,
}

/// Findings, newest first, and how many match the filter.
pub async fn list_findings(
    pool: &SqlitePool,
    filter: &FindingFilter,
    limit: i64,
    offset: i64,
) -> Result<(Vec<Finding>, i64), sqlx::Error> {
    macro_rules! where_clause {
        () => {
            " FROM flow_findings WHERE (?1 IS NULL OR rule_id = ?1) \
             AND (?2 IS NULL OR source = ?2) AND (?3 IS NULL OR (ended_at IS NULL) = ?3) \
             AND (?4 IS NULL OR started_at >= ?4)"
        };
    }
    let since = filter.since.map(ts);
    let total = sqlx::query_scalar(concat!("SELECT COUNT(*)", where_clause!()))
        .bind(&filter.rule_id)
        .bind(&filter.source)
        .bind(filter.active)
        .bind(&since)
        .fetch_one(pool)
        .await?;
    let rows: Vec<FindingRow> = sqlx::query_as(concat!(
        "SELECT *",
        where_clause!(),
        " ORDER BY started_at DESC, id LIMIT ?5 OFFSET ?6"
    ))
    .bind(&filter.rule_id)
    .bind(&filter.source)
    .bind(filter.active)
    .bind(&since)
    .bind(limit)
    .bind(offset)
    .fetch_all(pool)
    .await?;
    let findings = rows
        .into_iter()
        .filter_map(FindingRow::into_finding)
        .collect();
    Ok((findings, total))
}

/// What `GET /api/v1/flows/top` groups the traffic by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupBy {
    Source,
    Destination,
    Conversation,
    Service,
    Protocol,
    Exporter,
    /// Interface of the exporter the traffic came in by
    Input,
    /// ...and went out by
    Output,
}

impl GroupBy {
    pub const NAMES: &'static str =
        "src, dst, conversation, service, protocol, exporter, input_interface or output_interface";

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "src" => Self::Source,
            "dst" => Self::Destination,
            "conversation" => Self::Conversation,
            "service" => Self::Service,
            "protocol" => Self::Protocol,
            "exporter" => Self::Exporter,
            "input_interface" => Self::Input,
            "output_interface" => Self::Output,
            _ => return None,
        })
    }
}

/// Filters of `GET /api/v1/flows/top`.
#[derive(Debug, Default, Clone)]
pub struct TrafficFilter {
    pub exporter: Option<IpAddr>,
    /// Source or destination
    pub address: Option<IpAddr>,
    pub protocol: Option<u8>,
    pub port: Option<u16>,
}

/// Bytes, packets and flows as estimated totals of a period.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, sqlx::FromRow)]
pub struct Traffic {
    pub bytes: f64,
    pub packets: f64,
    pub flows: f64,
}

/// One group of `GET /api/v1/flows/top`, with the fields it is grouped by.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TrafficGroup {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exporter: Option<String>,
    /// The `snmp.targets` entry with the address of the exporter
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub if_index: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub if_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub src: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dst: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<&'static str>,
    pub bytes: f64,
    pub packets: f64,
    pub flows: f64,
    /// Of the traffic that matches the filters, in the unit the list is sorted by
    pub share_pct: f64,
    /// Average over the window
    pub avg_bps: f64,
    pub last_seen_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TopTraffic {
    pub items: Vec<TrafficGroup>,
    pub total: Traffic,
    /// Part of `total` stored without addresses or ports (see `flows.max_conversations`)
    pub other: Traffic,
}

#[derive(sqlx::FromRow)]
struct GroupRow {
    exporter: Option<String>,
    if_index: Option<i64>,
    src: Option<String>,
    dst: Option<String>,
    protocol: Option<i64>,
    port: Option<i64>,
    #[sqlx(flatten)]
    traffic: Traffic,
    last_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unit {
    Bytes,
    Packets,
    Flows,
}

impl Unit {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "bytes" => Self::Bytes,
            "packets" => Self::Packets,
            "flows" => Self::Flows,
            _ => return None,
        })
    }

    fn of(self, t: &Traffic) -> f64 {
        match self {
            Self::Bytes => t.bytes,
            Self::Packets => t.packets,
            Self::Flows => t.flows,
        }
    }
}

// TOTAL() adds in floating point: forged counters cannot overflow it, as they would SUM()
macro_rules! matching {
    () => {
        " FROM flow_stats WHERE bucket_at >= ?1 AND (?2 IS NULL OR exporter = ?2) \
         AND (?3 IS NULL OR src_addr = ?3 OR dst_addr = ?3) \
         AND (?4 IS NULL OR protocol = ?4) AND (?5 IS NULL OR port = ?5)"
    };
}
macro_rules! sums {
    () => {
        "TOTAL(bytes) AS bytes, TOTAL(packets) AS packets, TOTAL(flows) AS flows"
    };
}
macro_rules! top {
    ($columns:literal, $known:literal, $group:literal) => {
        concat!(
            "SELECT * FROM (SELECT ",
            $columns,
            ", ",
            sums!(),
            ", MAX(bucket_at) AS last_at",
            matching!(),
            $known,
            " GROUP BY ",
            $group,
            ") ORDER BY CASE ?6 WHEN 'bytes' THEN bytes WHEN 'packets' THEN packets \
             ELSE flows END DESC, last_at DESC LIMIT ?7"
        )
    };
}

/// Who and what the traffic of the last `window` belongs to, the largest first. `targets`
/// maps the address of an exporter to its SNMP target, to name its interfaces.
#[allow(clippy::too_many_arguments)]
pub async fn top(
    pool: &SqlitePool,
    now: DateTime<Utc>,
    window: chrono::Duration,
    group: GroupBy,
    unit: Unit,
    filter: &TrafficFilter,
    targets: &HashMap<IpAddr, String>,
    limit: i64,
) -> Result<TopTraffic, sqlx::Error> {
    // Whole buckets, so that the oldest one is not cut
    let since = (now - window).timestamp();
    let since = since - since.rem_euclid(BUCKET_SECONDS);
    let sql = match group {
        GroupBy::Source => top!(
            "NULL AS exporter, NULL AS if_index, src_addr AS src, NULL AS dst, \
             NULL AS protocol, NULL AS port",
            " AND src_addr != '*'",
            "src_addr"
        ),
        GroupBy::Destination => top!(
            "NULL AS exporter, NULL AS if_index, NULL AS src, dst_addr AS dst, \
             NULL AS protocol, NULL AS port",
            " AND src_addr != '*'",
            "dst_addr"
        ),
        GroupBy::Conversation => top!(
            "NULL AS exporter, NULL AS if_index, src_addr AS src, dst_addr AS dst, \
             protocol, port",
            " AND src_addr != '*'",
            "src_addr, dst_addr, protocol, port"
        ),
        GroupBy::Service => top!(
            "NULL AS exporter, NULL AS if_index, NULL AS src, NULL AS dst, protocol, port",
            " AND src_addr != '*'",
            "protocol, port"
        ),
        GroupBy::Protocol => top!(
            "NULL AS exporter, NULL AS if_index, NULL AS src, NULL AS dst, protocol, \
             NULL AS port",
            "",
            "protocol"
        ),
        GroupBy::Exporter => top!(
            "exporter, NULL AS if_index, NULL AS src, NULL AS dst, NULL AS protocol, \
             NULL AS port",
            "",
            "exporter"
        ),
        GroupBy::Input => top!(
            "exporter, input_if AS if_index, NULL AS src, NULL AS dst, NULL AS protocol, \
             NULL AS port",
            " AND src_addr != '*'",
            "exporter, input_if"
        ),
        GroupBy::Output => top!(
            "exporter, output_if AS if_index, NULL AS src, NULL AS dst, NULL AS protocol, \
             NULL AS port",
            " AND src_addr != '*'",
            "exporter, output_if"
        ),
    };
    let exporter = filter.exporter.map(|ip| ip.to_string());
    let address = filter.address.map(|ip| ip.to_string());
    let sorted_by = match unit {
        Unit::Bytes => "bytes",
        Unit::Packets => "packets",
        Unit::Flows => "flows",
    };
    let rows: Vec<GroupRow> = sqlx::query_as(sql)
        .bind(since)
        .bind(&exporter)
        .bind(&address)
        .bind(filter.protocol)
        .bind(filter.port)
        .bind(sorted_by)
        .bind(limit)
        .fetch_all(pool)
        .await?;
    let sum = |sql: &'static str| {
        sqlx::query_as::<_, Traffic>(sql)
            .bind(since)
            .bind(exporter.clone())
            .bind(address.clone())
            .bind(filter.protocol)
            .bind(filter.port)
            .fetch_one(pool)
    };
    let total = sum(concat!("SELECT ", sums!(), matching!())).await?;
    let other = sum(concat!(
        "SELECT ",
        sums!(),
        matching!(),
        " AND src_addr = '*'"
    ))
    .await?;

    let whole = unit.of(&total);
    let seconds = window.num_seconds().max(1) as f64;
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let protocol = row.protocol.and_then(|p| u8::try_from(p).ok());
        let target_id = row
            .exporter
            .as_deref()
            .and_then(|e| e.parse().ok())
            .and_then(|ip: IpAddr| targets.get(&ip).cloned());
        let if_name = match (&target_id, row.if_index) {
            (Some(target), Some(index)) => interface_name(pool, target, index).await?,
            _ => None,
        };
        let service = protocol
            .zip(row.port)
            .and_then(|(protocol, port)| service_name(protocol, u16::try_from(port).ok()?));
        items.push(TrafficGroup {
            target_id,
            if_name,
            service,
            exporter: row.exporter,
            if_index: row.if_index,
            src: row.src,
            dst: row.dst,
            protocol: protocol.map(protocol_label),
            port: row.port,
            bytes: row.traffic.bytes,
            packets: row.traffic.packets,
            flows: row.traffic.flows,
            share_pct: match whole > 0.0 {
                true => (unit.of(&row.traffic) / whole * 10_000.0).round() / 100.0,
                false => 0.0,
            },
            avg_bps: (row.traffic.bytes * 8.0 / seconds).round(),
            last_seen_at: DateTime::from_timestamp(row.last_at, 0)
                .map(|at| at.to_rfc3339_opts(SecondsFormat::Secs, true))
                .unwrap_or_default(),
        });
    }
    Ok(TopTraffic {
        items,
        total,
        other,
    })
}

async fn interface_name(
    pool: &SqlitePool,
    target_id: &str,
    if_index: i64,
) -> Result<Option<String>, sqlx::Error> {
    let name: Option<Option<String>> = sqlx::query_scalar(
        "SELECT COALESCE(if_name, if_descr) FROM snmp_interfaces \
         WHERE target_id = ? AND if_index = ?",
    )
    .bind(target_id)
    .bind(if_index)
    .fetch_optional(pool)
    .await?;
    Ok(name.flatten())
}

/// Deletes traffic older than `traffic_days` and findings not seen for `findings_days`.
pub async fn prune(
    pool: &SqlitePool,
    now: DateTime<Utc>,
    traffic_days: u32,
    findings_days: u32,
) -> Result<u64, sqlx::Error> {
    let before = |days: u32| now - chrono::Duration::days(i64::from(days));
    let traffic = prune_in_batches(
        pool,
        // Whole buckets, up to the one that has the last of those rows
        "DELETE FROM flow_stats WHERE bucket_at <= (SELECT MAX(bucket_at) FROM \
         (SELECT bucket_at FROM flow_stats WHERE bucket_at < ?1 ORDER BY bucket_at LIMIT ?2))",
        before(traffic_days).timestamp(),
    )
    .await?;
    let findings = sqlx::query("DELETE FROM flow_findings WHERE last_seen_at < ?")
        .bind(ts(before(findings_days)))
        .execute(pool)
        .await?
        .rows_affected();
    Ok(traffic + findings)
}

/// Judges and stores the minutes the collector closes, away from the socket.
struct Processor {
    pool: SqlitePool,
    bus: Arc<EventBus>,
    detectors: Detectors,
    max_conversations: usize,
}

impl Processor {
    async fn run(mut self, mut windows: mpsc::Receiver<Window>) {
        while let Some(window) = windows.recv().await {
            self.process(window).await;
        }
    }

    async fn process(&mut self, mut window: Window) {
        // First the rules: they need the small conversations a scan is made of
        let changes = self.detectors.evaluate(&window);
        FINDINGS_ACTIVE.set(int(self.detectors.active() as u64));
        for change in &changes {
            if let Change::Started(f) = change {
                FINDINGS_TOTAL.with_label_values(&[f.kind.as_str()]).inc();
                tracing::warn!(rule_id = %f.rule_id, "{}", f.description());
            }
            if let Err(e) = store_change(&self.pool, change).await {
                tracing::error!("Failed to store a traffic finding: {e}");
            }
            if let Some(event) = event_of(change, &window) {
                if let Err(e) = self.bus.emit(event).await {
                    tracing::debug!("No subscriber for the traffic finding: {e}");
                }
            }
        }
        window.limit(self.max_conversations);
        let result = match store_window(&self.pool, &window).await {
            Ok(()) => "stored",
            Err(e) => {
                tracing::error!("Failed to store a minute of flow records: {e}");
                "failed"
            }
        };
        WINDOWS_TOTAL.with_label_values(&[result]).inc();
    }
}

/// Receives flow records; see the module documentation.
pub struct FlowCollector {
    socket: UdpSocket,
    allowed: Vec<IpNet>,
    limiter: crate::snmp_traps::Bucket,
    decoder: Decoder,
    exporters: HashSet<IpAddr>,
    window: Window,
    every: Duration,
    processor: Processor,
}

impl FlowCollector {
    /// Binds `flows.listen` and loads what the rules remember of the previous run.
    pub async fn bind(config: &FlowsConfig, pool: SqlitePool, bus: Arc<EventBus>) -> Result<Self> {
        config.validate().map_err(|e| anyhow!(e))?;
        let mut detectors = Detectors::new(&config.rules).map_err(|e| anyhow!(e))?;
        let (contacts, active) = previous_run(&pool, detectors.memory())
            .await
            .context("failed to read the flow history")?;
        detectors.resume(contacts, active);
        FINDINGS_ACTIVE.set(int(detectors.active() as u64));
        let socket = UdpSocket::bind(&config.listen)
            .await
            .with_context(|| format!("failed to listen for flow records on {}", config.listen))?;
        Ok(Self {
            socket,
            allowed: config.exporters().map_err(|e| anyhow!(e))?,
            limiter: crate::snmp_traps::Bucket::new(config.max_datagrams_per_second),
            decoder: Decoder::new(),
            exporters: HashSet::new(),
            window: Window::new(Utc::now()),
            every: WINDOW,
            processor: Processor {
                pool,
                bus,
                detectors,
                max_conversations: config.max_conversations,
            },
        })
    }

    /// Closes the window more often than every minute (tests).
    pub fn with_window(mut self, every: Duration) -> Self {
        self.every = every;
        self
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Receives until `shutdown` is cancelled; what arrived since the last minute is stored
    /// before returning.
    pub async fn run(self, shutdown: CancellationToken) {
        let Self {
            socket,
            allowed,
            mut limiter,
            mut decoder,
            mut exporters,
            mut window,
            every,
            processor,
        } = self;
        // Storing must not keep the socket waiting: the kernel only holds a few datagrams
        let (windows, pending) = mpsc::channel(MAX_PENDING);
        let processor = tokio::spawn(processor.run(pending));
        let mut close = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
        close.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut buffer = vec![0; usize::from(u16::MAX)];
        let mut last_warning: Option<std::time::Instant> = None;
        loop {
            let (len, from) = tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = close.tick() => {
                    let now = Utc::now();
                    let mut closed = std::mem::replace(&mut window, Window::new(now));
                    closed.ended_at = now;
                    exporters.clear();
                    if windows.try_send(closed).is_err() {
                        WINDOWS_TOTAL.with_label_values(&["dropped"]).inc();
                        tracing::error!("Flow records of a minute dropped: the database is too slow");
                    }
                    continue;
                }
                received = socket.recv_from(&mut buffer) => match received {
                    Ok(received) => received,
                    Err(e) => {
                        tracing::warn!("Flow collector: {e}");
                        // A persistent socket error must not turn into a busy loop
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                },
            };
            let exporter = crate::snmp_traps::canonical(from.ip());
            let result = if !allowed.iter().any(|n| n.contains(&exporter)) {
                "source_not_allowed"
            } else if !limiter.take() {
                "rate_limited"
            } else if !exporters.contains(&exporter) && exporters.len() >= MAX_EXPORTERS {
                "too_many_exporters"
            } else {
                exporters.insert(exporter);
                match decoder.decode(exporter, &buffer[..len], Utc::now()) {
                    Ok(decoded) => {
                        RECORDS_TOTAL
                            .with_label_values(&[decoded.version.as_str()])
                            .inc_by(decoded.records.len() as u64);
                        SKIPPED_TOTAL
                            .with_label_values(&["without_template"])
                            .inc_by(decoded.without_template as u64);
                        SKIPPED_TOTAL
                            .with_label_values(&["not_ip"])
                            .inc_by(decoded.not_ip as u64);
                        for record in &decoded.records {
                            window.add(exporter, record);
                        }
                        "accepted"
                    }
                    Err(e) => {
                        // One line a minute: whoever sends rubbish does not fill the log
                        if last_warning.is_none_or(|at| at.elapsed() >= WINDOW) {
                            last_warning = Some(std::time::Instant::now());
                            tracing::warn!("Flow datagram from {exporter} refused: {e}");
                        }
                        match e {
                            DecodeError::Version(_) => "unsupported_version",
                            DecodeError::Malformed(_) => "malformed",
                        }
                    }
                }
            };
            DATAGRAMS_TOTAL.with_label_values(&[result]).inc();
        }
        window.ended_at = Utc::now();
        if windows.send(window).await.is_err() {
            tracing::error!("Flow records of the last minute lost: the storage task ended");
        }
        drop(windows);
        if let Err(e) = processor.await {
            tracing::error!("Flow storage task failed: {e}");
        }
    }
}

type Contacts = Vec<(IpAddr, IpAddr, DateTime<Utc>)>;

/// Who talked to whom, as far back as the rules remember, and the findings that had not ended.
async fn previous_run(
    pool: &SqlitePool,
    memory: Option<chrono::Duration>,
) -> Result<(Contacts, Vec<Finding>), sqlx::Error> {
    let rows: Vec<(String, String, i64)> = match memory {
        Some(memory) => {
            sqlx::query_as(
                "SELECT src_addr, dst_addr, MAX(bucket_at) FROM flow_stats \
                 WHERE bucket_at >= ? AND from_client = 1 \
                 GROUP BY src_addr, dst_addr ORDER BY 3 DESC LIMIT 100000",
            )
            .bind((Utc::now() - memory).timestamp())
            .fetch_all(pool)
            .await?
        }
        None => Vec::new(),
    };
    let contacts = rows
        .into_iter()
        .filter_map(|(src, dst, at)| {
            Some((
                src.parse().ok()?,
                dst.parse().ok()?,
                DateTime::from_timestamp(at, 0)?,
            ))
        })
        .collect();
    let filter = FindingFilter {
        active: Some(true),
        ..FindingFilter::default()
    };
    let (active, _) = list_findings(pool, &filter, 1000, 0).await?;
    Ok((contacts, active))
}

/// Addresses of the SNMP targets, to name the exporters.
pub fn snmp_names(config: &crate::config::SnmpConfig) -> HashMap<IpAddr, String> {
    config
        .targets
        .iter()
        .map(|t| (crate::snmp_traps::canonical(t.address), t.id.clone()))
        .collect()
}

/// The rules as `GET /api/v1/flows/rules` shows them: what each one reads, counts and
/// ignores, with its defaults filled in.
pub fn describe_rules(config: &FlowsConfig) -> Vec<serde_json::Value> {
    config
        .rules
        .iter()
        .map(|rule| {
            let mut fields: BTreeMap<String, serde_json::Value> = serde_json::to_value(rule)
                .ok()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default();
            fields.insert("data_source".into(), "netflow".into());
            fields.insert("metric".into(), rule.kind.metric().into());
            if !matches!(rule.kind, RuleKind::ConnectionRate | RuleKind::Volume) {
                fields.remove("factor");
            }
            if rule.kind != RuleKind::NewDestinations {
                fields.remove("memory_hours");
            }
            fields.into_iter().collect()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(protocol: u8, src_port: u16, dst_port: u16, tcp_flags: u8) -> FlowRecord {
        FlowRecord {
            src: "192.0.2.1".parse().unwrap(),
            dst: "192.0.2.2".parse().unwrap(),
            src_port,
            dst_port,
            protocol,
            tcp_flags,
            bytes: 100,
            packets: 2,
            input_if: 1,
            output_if: 2,
            start: None,
            end: None,
        }
    }

    fn exporter() -> IpAddr {
        "192.0.2.254".parse().unwrap()
    }

    #[test]
    fn the_client_and_the_service_port_are_told_apart() {
        let of = |protocol, src, dst, flags| {
            let c = Conversation::of(exporter(), &record(protocol, src, dst, flags));
            (c.from_client, c.port)
        };
        assert_eq!(of(TCP, 40_001, 443, 0x1b), (true, 443)); // a whole connection
        assert_eq!(of(TCP, 443, 40_001, 0x13), (false, 443)); // and its answers
        assert_eq!(of(UDP, 50_001, 53, 0), (true, 53));
        assert_eq!(of(UDP, 53, 50_001, 0), (false, 53));
        // A lone SYN to a port above the client's, and the reset it gets
        assert_eq!(of(TCP, 40_000, 50_000, 0x02), (true, 50_000));
        assert_eq!(of(TCP, 50_000, 40_000, 0x14), (false, 50_000));
        // Peers on the same port (NTP, IKE) are nobody's clients
        assert_eq!(of(UDP, 123, 123, 0), (false, 123));
        // Echo request, echo reply, host unreachable
        assert_eq!(of(ICMP, 0, 0x0800, 0), (true, 0));
        assert_eq!(of(ICMP, 0, 0, 0), (false, 0));
        assert_eq!(of(ICMP, 0, 0x0301, 0), (false, 0));
        assert_eq!(of(ICMP6, 0, 0x8000, 0), (true, 0));
    }

    #[test]
    fn what_does_not_fit_is_added_up() {
        let mut window = Window::new(Utc::now());
        for port in 1..=20 {
            let mut r = record(TCP, 40_000, port, 0x02);
            r.bytes = u64::from(port) * 100;
            window.add(exporter(), &r);
        }
        window.limit(5);
        let mut ports: Vec<u16> = window.conversations.keys().map(|c| c.port).collect();
        ports.sort_unstable();
        assert_eq!(ports, [16, 17, 18, 19, 20]);
        let other = window.other[&(exporter(), TCP)];
        assert_eq!((other.flows, other.packets, other.bytes), (15, 30, 12_000));
        // Forged counters stay at the maximum
        let mut huge = record(TCP, 40_000, 1, 0x02);
        huge.bytes = u64::MAX;
        window.add(exporter(), &huge);
        window.add(exporter(), &huge);
        let largest = window.conversations.values().map(|t| t.bytes).max();
        assert_eq!(largest.map(int), Some(i64::MAX));
    }

    #[test]
    fn protocols_have_names_and_numbers() {
        assert_eq!(parse_protocol("tcp"), Some(TCP));
        assert_eq!(parse_protocol("58"), Some(ICMP6));
        assert_eq!(parse_protocol("nope"), None);
        assert_eq!(protocol_label(253), "253");
        assert_eq!(service_name(TCP, 443), Some("https"));
        assert_eq!(service_name(UDP, 443), Some("quic"));
        assert_eq!(service_name(ICMP, 0), None);
    }

    #[test]
    fn the_configuration_is_validated() {
        let ok = FlowsConfig {
            enabled: true,
            allowed_exporters: vec!["192.0.2.0/24".into(), "2001:db8::1".into()],
            ..FlowsConfig::default()
        };
        ok.validate().unwrap();
        FlowsConfig::default().validate().unwrap();
        for bad in [
            FlowsConfig {
                allowed_exporters: Vec::new(),
                ..ok.clone()
            },
            FlowsConfig {
                allowed_exporters: vec!["router".into()],
                ..ok.clone()
            },
            FlowsConfig {
                listen: "2055".into(),
                ..ok.clone()
            },
            FlowsConfig {
                max_datagrams_per_second: 0,
                ..ok.clone()
            },
            FlowsConfig {
                retention_days: 0,
                ..ok.clone()
            },
            FlowsConfig {
                max_conversations: 1,
                ..ok.clone()
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
        // Without `rules` the default ones apply; an empty list turns detection off
        let parse = |yaml: &str| yaml_serde::from_str::<FlowsConfig>(yaml).unwrap();
        assert_eq!(parse("enabled: false").rules.len(), 4);
        assert_eq!(parse("rules: []").rules.len(), 0);
    }

    #[test]
    fn rules_are_described_with_what_they_use() {
        let rules = describe_rules(&FlowsConfig::default());
        let scan = &rules[0];
        assert_eq!(scan["id"], "flow-host-scan");
        assert_eq!(scan["type"], "new_destinations");
        assert_eq!(scan["data_source"], "netflow");
        assert_eq!(scan["metric"], "new_destinations_per_minute");
        assert_eq!(
            (&scan["enabled"], &scan["threshold"]),
            (&true.into(), &100.into())
        );
        assert!(scan["ignore_sources"].is_array() && scan["memory_hours"] == 24);
        assert!(scan.get("factor").is_none());
        assert_eq!(rules[3]["factor"], 5.0);
    }
}
