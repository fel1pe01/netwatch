//! Alert rules of the configuration (`alert.rules`), evaluated over the stored check results.
//!
//! A rule looks at every entity and protocol it applies to. Its condition is met, is not met,
//! or there is nothing to look at: without recent results the rule stays as it was, because
//! silence is not a recovery. Only the changes are emitted, `ThresholdBreached` when the rule
//! starts firing and `ThresholdRecovered` when it clears, both with the dedup key
//! `alert:<rule>:<entity>:<protocol>`, so that the incident engine opens one incident per rule
//! and entity and resolves it.

use crate::config::{AlertCondition, AlertRule, AlertSeverity, ALERT_TOPOLOGY};
use crate::events::{
    EntityType, Event, EventBus, EventEvidence, EventType, Severity, ThresholdEvidence,
};
use crate::slo::percentile_cont;
use crate::storage::{alert_announced, not_ahead};
use crate::timeline::describe_change;
use crate::unwatched::Checked;
use anyhow::Result;
use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use sqlx::SqlitePool;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// An entity whose last check is older than this is not evaluated.
const FRESH: Duration = Duration::hours(1);

pub struct AlertEngine {
    pool: SqlitePool,
    event_bus: Arc<EventBus>,
    rules: Arc<[AlertRule]>,
    /// Last known state per `<rule>:<entity>:<protocol>`.
    states: HashMap<String, RuleState>,
    /// What the server checks, if it is known.
    checked: Option<Checked>,
}

#[derive(Debug, Clone, Copy)]
struct RuleState {
    firing: bool,
    /// Unknown until the first change after a start.
    changed_at: Option<DateTime<Utc>>,
}

/// The last check of an entity with a protocol, or the graph of the network.
#[derive(Debug, sqlx::FromRow)]
struct LatestCheck {
    entity_id: String,
    entity_type: String,
    protocol: String,
    success: bool,
    latency_ms: Option<i64>,
    error: Option<String>,
}

/// What a condition finds.
struct Reading {
    met: bool,
    value: f64,
    threshold: f64,
    message: String,
}

impl AlertEngine {
    pub fn new(pool: SqlitePool, event_bus: Arc<EventBus>, rules: Vec<AlertRule>) -> Self {
        Self {
            pool,
            event_bus,
            rules: rules.into(),
            states: HashMap::new(),
            checked: None,
        }
    }

    /// What the server checks: the results of anything else are not evaluated. After a restart
    /// the last failure of a check taken out of the configuration is still recent, and nobody
    /// would end the alert that it opened.
    pub fn with_checked(mut self, checked: Checked) -> Self {
        self.checked = Some(checked);
        self
    }

    /// Evaluates every enabled rule for every entity that has been checked lately.
    pub async fn run_evaluation(&mut self) -> Result<()> {
        let rules = self.rules.clone();
        if !rules.iter().any(|r| r.enabled) {
            return Ok(());
        }
        let now = Utc::now();
        let mut subjects: Vec<LatestCheck> = sqlx::query_as(
            "SELECT entity_id, lower(entity_type) AS entity_type, protocol, success, latency_ms, \
                    error \
             FROM (SELECT *, ROW_NUMBER() OVER (PARTITION BY entity_id, protocol \
                                                ORDER BY observed_at DESC) AS newest \
                   FROM check_results WHERE observed_at >= ? AND observed_at <= ?) \
             WHERE newest = 1",
        )
        .bind((now - FRESH).to_rfc3339())
        .bind(not_ahead(now))
        .fetch_all(&self.pool)
        .await?;
        if let Some(checked) = &self.checked {
            subjects.retain(|check| checked.has(&check.entity_id, Some(&check.protocol)));
        }
        subjects.push(LatestCheck {
            entity_id: "network".to_string(),
            entity_type: ALERT_TOPOLOGY.to_string(),
            protocol: "discovery".to_string(),
            success: true,
            latency_ms: None,
            error: None,
        });
        // One that cannot be evaluated does not stop the rest
        let mut failed = Ok(());
        let mut evaluated = HashSet::new();
        for check in &subjects {
            for rule in rules.iter().filter(|r| applies(r, check)) {
                let key = format!("{}:{}:{}", rule.id, check.entity_id, check.protocol);
                if let Err(e) = self.evaluate(&key, rule, check, now).await {
                    let what = format!("rule {} of {}", rule.id, check.entity_id);
                    failed = Err(e.context(what));
                }
                evaluated.insert(key);
            }
        }
        // Of the rest, when there is something to look at again, the database tells whether its
        // alert is still known: it may have ended meanwhile
        self.states.retain(|key, _| evaluated.contains(key));
        failed
    }

    async fn evaluate(
        &mut self,
        key: &str,
        rule: &AlertRule,
        check: &LatestCheck,
        now: DateTime<Utc>,
    ) -> Result<()> {
        let state = match self.states.get(key) {
            Some(state) => *state,
            // The first time after a start, what it had already announced says how it was
            None => RuleState {
                firing: alert_announced(&self.pool, &format!("alert:{key}")).await?,
                changed_at: None,
            },
        };
        self.states.insert(key.to_string(), state);
        let cooldown =
            Duration::seconds(i64::try_from(rule.cooldown_seconds).unwrap_or(i64::MAX / 1000));
        if state.changed_at.is_some_and(|at| now - at < cooldown) {
            return Ok(());
        }
        let Some(reading) = self.read(rule, check, now).await? else {
            return Ok(());
        };
        if reading.met == state.firing {
            return Ok(());
        }
        // With an error the state does not change: the next evaluation tries again
        self.event_bus
            .emit(event(rule, check, &reading, key))
            .await?;
        self.states.insert(
            key.to_string(),
            RuleState {
                firing: reading.met,
                changed_at: Some(now),
            },
        );
        Ok(())
    }

    /// Looks at the condition of a rule. `None` if there is nothing that tells.
    async fn read(
        &self,
        rule: &AlertRule,
        check: &LatestCheck,
        now: DateTime<Utc>,
    ) -> Result<Option<Reading>> {
        let who = format!("{} ({})", check.entity_id, check.protocol);
        Ok(match &rule.condition {
            AlertCondition::Down => Some(Reading {
                met: !check.success,
                value: f64::from(u8::from(!check.success)),
                threshold: 0.0,
                message: match (check.success, &check.error) {
                    (true, _) => format!("{who} works again"),
                    (false, Some(error)) => format!("{who} is down: {error}"),
                    (false, None) => format!("{who} is down"),
                },
            }),
            AlertCondition::Up => Some(Reading {
                met: check.success,
                value: f64::from(u8::from(check.success)),
                threshold: 0.0,
                message: if check.success {
                    format!("{who} answers and it should not")
                } else {
                    format!("{who} no longer answers")
                },
            }),
            // A failed check has no latency: it says nothing about how fast the service is
            AlertCondition::LatencyThreshold { threshold_ms } => check.success.then(|| {
                over(
                    format!("latency of {who}"),
                    check.latency_ms.unwrap_or(0) as f64,
                    *threshold_ms,
                    " ms",
                )
            }),
            AlertCondition::LatencyPercentile {
                percentile,
                threshold_ms,
                window_seconds,
            } => {
                let latencies: Vec<i64> = sqlx::query_scalar(
                    "SELECT latency_ms FROM check_results \
                     WHERE entity_id = ? AND protocol = ? AND observed_at >= ? AND observed_at <= ? \
                       AND success = 1 AND latency_ms IS NOT NULL ORDER BY latency_ms",
                )
                .bind(&check.entity_id)
                .bind(&check.protocol)
                .bind(since(now, *window_seconds))
                .bind(not_ahead(now))
                .fetch_all(&self.pool)
                .await?;
                let latencies: Vec<f64> = latencies.into_iter().map(|ms| ms as f64).collect();
                percentile_cont(&latencies, *percentile).map(|value| {
                    over(
                        format!("p{percentile} latency of {who} in {window_seconds} s"),
                        value,
                        *threshold_ms,
                        " ms",
                    )
                })
            }
            AlertCondition::FailureRate {
                threshold,
                window_seconds,
            } => {
                let (checks, failed): (i64, i64) = sqlx::query_as(
                    "SELECT COUNT(*), COUNT(CASE WHEN success = 0 THEN 1 END) \
                     FROM check_results \
                     WHERE entity_id = ? AND protocol = ? AND observed_at >= ? AND observed_at <= ?",
                )
                .bind(&check.entity_id)
                .bind(&check.protocol)
                .bind(since(now, *window_seconds))
                .bind(not_ahead(now))
                .fetch_one(&self.pool)
                .await?;
                (checks > 0).then(|| {
                    over(
                        format!("failure rate of {who} in {window_seconds} s"),
                        failed as f64 / checks as f64 * 100.0,
                        threshold * 100.0,
                        "%",
                    )
                })
            }
            AlertCondition::SustainedDegradation {
                failure_count,
                window_seconds,
            } => {
                let results: Vec<bool> = sqlx::query_scalar(
                    "SELECT success FROM check_results \
                     WHERE entity_id = ? AND protocol = ? AND observed_at >= ? AND observed_at <= ? \
                     ORDER BY observed_at DESC LIMIT ?",
                )
                .bind(&check.entity_id)
                .bind(&check.protocol)
                .bind(since(now, *window_seconds))
                .bind(not_ahead(now))
                .bind(i64::from(*failure_count))
                .fetch_all(&self.pool)
                .await?;
                let failures = results.iter().take_while(|success| !**success).count();
                (!results.is_empty()).then(|| Reading {
                    met: failures >= *failure_count as usize,
                    value: failures as f64,
                    threshold: f64::from(*failure_count),
                    message: format!(
                        "{who}: {failures} failed checks in a row in {window_seconds} s \
                         (threshold {failure_count})"
                    ),
                })
            }
            AlertCondition::PacketLoss {
                threshold_pct,
                window_seconds,
            } => {
                let loss: Option<f64> = sqlx::query_scalar(
                    "SELECT AVG(packet_loss_pct) FROM check_results \
                     WHERE entity_id = ? AND protocol = ? AND observed_at >= ? AND observed_at <= ?",
                )
                .bind(&check.entity_id)
                .bind(&check.protocol)
                .bind(since(now, *window_seconds))
                .bind(not_ahead(now))
                .fetch_one(&self.pool)
                .await?;
                loss.map(|loss| {
                    over(
                        format!("packet loss of {who} in {window_seconds} s"),
                        loss,
                        *threshold_pct,
                        "%",
                    )
                })
            }
            AlertCondition::TopologyChange { window_seconds } => {
                // The first graph is not a change, nor are the neighbours that come and go
                let changes: Vec<(String, String)> = sqlx::query_as(
                    "SELECT evidence, metadata FROM events_v2 \
                     WHERE event_type = 'topology_changed' AND event_ts >= ? AND event_ts <= ? \
                       AND json_extract(metadata, '$.initial') IS NOT 1 \
                       AND json_extract(metadata, '$.only_neighbors') IS NOT 1 \
                     ORDER BY event_ts DESC LIMIT 1000",
                )
                .bind(since(now, *window_seconds))
                .bind(not_ahead(now))
                .fetch_all(&self.pool)
                .await?;
                let message = match changes.first() {
                    Some((evidence, metadata)) => format!(
                        "topology changes in {window_seconds} s: {}. The last one: {}",
                        changes.len(),
                        describe_change(evidence, metadata)
                    ),
                    None => format!("no topology changes in {window_seconds} s"),
                };
                Some(Reading {
                    met: !changes.is_empty(),
                    value: changes.len() as f64,
                    threshold: 0.0,
                    message,
                })
            }
        })
    }
}

/// Most of the firing alerts that are listed: with more, it is the outage that has to be looked at.
const MAX_FIRING: usize = 1000;

/// A rule of the configuration and where it is firing.
#[derive(Debug, Serialize)]
pub struct RuleStatus {
    #[serde(flatten)]
    pub rule: AlertRule,
    pub firing: Vec<Firing>,
}

/// An entity a rule is firing for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Firing {
    pub entity_id: String,
    pub protocol: String,
    /// `open` or `acknowledged`, as its incident; `deferred` if it has none because a silence or
    /// the outage of something else explains it
    pub state: String,
    pub since: String,
    pub incident_id: Option<String>,
}

/// The rules and what each one has found, as [`alert_announced`] knows it, and whether the oldest
/// alerts are missing because there are more than [`MAX_FIRING`].
pub async fn status(pool: &SqlitePool, rules: &[AlertRule]) -> Result<(Vec<RuleStatus>, bool)> {
    let mut announced: Vec<(String, String, String, String, Option<String>)> = sqlx::query_as(
        "SELECT dedup_key, entity_id, state, created_at AS since, id FROM incidents \
         WHERE state IN ('open', 'acknowledged') AND instr(dedup_key, 'alert:') = 1 \
         UNION ALL \
         SELECT dedup_key, entity_id, 'deferred', deferred_at, NULL FROM deferred_alerts \
         WHERE instr(dedup_key, 'alert:') = 1 \
         ORDER BY since DESC LIMIT ?",
    )
    .bind(MAX_FIRING as i64 + 1)
    .fetch_all(pool)
    .await?;
    let truncated = announced.len() > MAX_FIRING;
    announced.truncate(MAX_FIRING);
    let firing = |rule: &AlertRule| {
        let of_rule = announced
            .iter()
            .filter_map(|(key, entity, state, since, id)| {
                // The ids may have a colon, and a protocol does not
                let protocol = key.strip_prefix(&format!("alert:{}:{entity}:", rule.id))?;
                (!protocol.contains(':')).then(|| Firing {
                    entity_id: entity.clone(),
                    protocol: protocol.to_string(),
                    state: state.clone(),
                    since: since.clone(),
                    incident_id: id.clone(),
                })
            });
        of_rule.collect()
    };
    let status = rules.iter().map(|rule| RuleStatus {
        firing: firing(rule),
        rule: rule.clone(),
    });
    Ok((status.collect(), truncated))
}

fn applies(rule: &AlertRule, check: &LatestCheck) -> bool {
    rule.enabled
        && rule.entity_type == check.entity_type
        && rule.protocol.as_ref().is_none_or(|p| *p == check.protocol)
}

fn since(now: DateTime<Utc>, window_seconds: i64) -> String {
    (now - Duration::seconds(window_seconds)).to_rfc3339()
}

/// A condition of the kind "`what` is above `threshold`".
fn over(what: String, value: f64, threshold: f64, unit: &str) -> Reading {
    let met = value > threshold;
    let sign = if met { ">" } else { "<=" };
    Reading {
        met,
        value,
        threshold,
        message: format!(
            "{what}: {}{unit} {sign} {}{unit}",
            rounded(value),
            rounded(threshold)
        ),
    }
}

/// Two decimals at most, without the zeros.
fn rounded(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

fn event(rule: &AlertRule, check: &LatestCheck, reading: &Reading, key: &str) -> Event {
    let entity_type = match check.entity_type.as_str() {
        "service" => EntityType::Service,
        "gateway" => EntityType::Gateway,
        ALERT_TOPOLOGY => EntityType::System,
        _ => EntityType::Device,
    };
    let (event_type, severity, operator) = if reading.met {
        let severity = match rule.severity {
            AlertSeverity::Info => Severity::Info,
            AlertSeverity::Warning => Severity::Warning,
            AlertSeverity::Critical => Severity::Critical,
        };
        let at_least = matches!(rule.condition, AlertCondition::SustainedDegradation { .. });
        let operator = if at_least { ">=" } else { ">" };
        (EventType::ThresholdBreached, severity, operator)
    } else {
        (EventType::ThresholdRecovered, Severity::Info, "<=")
    };
    let mut event = Event::new(
        event_type,
        check.entity_id.clone(),
        entity_type,
        severity,
        "alert_engine".to_string(),
        EventEvidence {
            threshold: Some(ThresholdEvidence {
                metric: format!("{} ({})", rule.name, check.protocol),
                value: reading.value,
                threshold: reading.threshold,
                operator: operator.to_string(),
            }),
            raw: Some(serde_json::json!({
                "protocol": check.protocol,
                "condition": rule.condition,
            })),
            ..Default::default()
        },
    )
    .with_metadata("rule_id".to_string(), serde_json::json!(rule.id))
    .with_metadata("message".to_string(), serde_json::json!(reading.message))
    .with_metadata("labels".to_string(), serde_json::json!(rule.labels));
    if let Some(seconds) = rule.condition.window_seconds() {
        event = event.with_metadata("window_seconds".to_string(), serde_json::json!(seconds));
    }
    event.dedup_key = format!("alert:{key}");
    event
}
