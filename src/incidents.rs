use anyhow::Result;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::Arc;
use thiserror::Error;
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::events::{CheckEvidence, Event, EventType, Severity};
use crate::notifications::{News, NotificationManager};
use crate::root_cause::{self, Hypothesis};
use crate::silences::{EntityLabels, Silence, SilenceStore};
use crate::storage::{is_transient_storage_error, not_ahead, prune_in_batches};
use crate::topology::Dependencies;
use crate::topology_store::TopologyStore;
use crate::unwatched::Checked;

#[derive(Debug, Error)]
pub enum IncidentError {
    #[error("invalid state transition: {from:?} -> {to:?}")]
    InvalidTransition {
        from: IncidentState,
        to: IncidentState,
    },
    #[error("incident not found: {0}")]
    NotFound(String),
    #[error("{0} is not one of the probable causes of the incident")]
    UnknownHypothesis(String),
    #[error("root cause analysis failed: {0}")]
    Analysis(anyhow::Error),
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("date parse error: {0}")]
    DateParse(#[from] chrono::ParseError),
    #[error("io error: {0}")]
    Io(#[from] io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum IncidentState {
    Open,
    Acknowledged,
    Resolved,
    Closed,
}

impl IncidentState {
    pub fn valid_transitions(&self) -> Vec<IncidentState> {
        match self {
            IncidentState::Open => vec![IncidentState::Acknowledged, IncidentState::Resolved],
            IncidentState::Acknowledged => vec![IncidentState::Resolved, IncidentState::Open],
            IncidentState::Resolved => vec![IncidentState::Closed, IncidentState::Open],
            IncidentState::Closed => vec![],
        }
    }

    pub fn can_transition_to(&self, target: &IncidentState) -> bool {
        self.valid_transitions().contains(target)
    }
}

impl std::str::FromStr for IncidentState {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "open" => Ok(IncidentState::Open),
            "acknowledged" => Ok(IncidentState::Acknowledged),
            "resolved" => Ok(IncidentState::Resolved),
            "closed" => Ok(IncidentState::Closed),
            _ => Err(()),
        }
    }
}

impl std::fmt::Display for IncidentState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IncidentState::Open => write!(f, "open"),
            IncidentState::Acknowledged => write!(f, "acknowledged"),
            IncidentState::Resolved => write!(f, "resolved"),
            IncidentState::Closed => write!(f, "closed"),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum IncidentSeverity {
    Info,
    Warning,
    Critical,
}

impl IncidentSeverity {
    pub fn to_string(&self) -> &'static str {
        match self {
            IncidentSeverity::Info => "info",
            IncidentSeverity::Warning => "warning",
            IncidentSeverity::Critical => "critical",
        }
    }
}

impl std::str::FromStr for IncidentSeverity {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "info" => Ok(IncidentSeverity::Info),
            "warning" => Ok(IncidentSeverity::Warning),
            "critical" => Ok(IncidentSeverity::Critical),
            _ => Err(()),
        }
    }
}

impl std::fmt::Display for IncidentSeverity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncidentTransition {
    pub from: IncidentState,
    pub to: IncidentState,
    pub timestamp: DateTime<Utc>,
    pub actor: Option<String>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Incident {
    pub id: String,
    pub dedup_key: String,
    pub correlation_id: Option<String>,
    pub entity_id: String,
    pub entity_type: String,
    pub severity: IncidentSeverity,
    pub state: IncidentState,
    pub title: String,
    pub description: Option<String>,
    pub evidence: Vec<serde_json::Value>,
    #[serde(serialize_with = "crate::json::sorted")]
    pub labels: HashMap<String, String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub acknowledged_at: Option<DateTime<Utc>>,
    pub acknowledged_by: Option<String>,
    pub resolved_at: Option<DateTime<Utc>>,
    pub resolved_by: Option<String>,
    pub closed_at: Option<DateTime<Utc>>,
    pub transitions: Vec<IncidentTransition>,
    pub cooldown_until: Option<DateTime<Utc>>,
    pub silence_until: Option<DateTime<Utc>>,
    /// The last probable cause that an operator confirmed or, without one, the last that was
    /// rejected. [`IncidentStore::decisions`] has them all
    pub root_cause_hypothesis_id: Option<String>,
    pub root_cause_confirmed: bool,
    pub root_cause_confirmed_at: Option<DateTime<Utc>>,
    pub root_cause_confirmed_by: Option<String>,
}

impl Incident {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        dedup_key: String,
        entity_id: String,
        entity_type: String,
        severity: IncidentSeverity,
        title: String,
        description: Option<String>,
        evidence: Vec<serde_json::Value>,
        labels: HashMap<String, String>,
        correlation_id: Option<String>,
    ) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4().to_string(),
            dedup_key,
            correlation_id,
            entity_id,
            entity_type,
            severity,
            state: IncidentState::Open,
            title,
            description,
            evidence,
            labels,
            created_at: now,
            updated_at: now,
            acknowledged_at: None,
            acknowledged_by: None,
            resolved_at: None,
            resolved_by: None,
            closed_at: None,
            transitions: vec![],
            cooldown_until: None,
            silence_until: None,
            root_cause_hypothesis_id: None,
            root_cause_confirmed: false,
            root_cause_confirmed_at: None,
            root_cause_confirmed_by: None,
        }
    }

    pub fn transition(
        &mut self,
        to: IncidentState,
        actor: Option<String>,
        reason: Option<String>,
    ) -> Result<(), IncidentError> {
        if !self.state.can_transition_to(&to) {
            return Err(IncidentError::InvalidTransition {
                from: self.state.clone(),
                to: to.clone(),
            });
        }

        let transition = IncidentTransition {
            from: self.state.clone(),
            to: to.clone(),
            timestamp: Utc::now(),
            actor,
            reason,
        };

        match to {
            IncidentState::Acknowledged => {
                self.acknowledged_at = Some(Utc::now());
                self.acknowledged_by = transition.actor.clone();
            }
            IncidentState::Resolved => {
                self.resolved_at = Some(Utc::now());
                self.resolved_by = transition.actor.clone();
            }
            IncidentState::Closed => {
                self.closed_at = Some(Utc::now());
            }
            IncidentState::Open => {
                // Re-opening an incident
                self.resolved_at = None;
                self.resolved_by = None;
                self.closed_at = None;
            }
        }

        self.state = to;
        self.updated_at = Utc::now();
        self.transitions.push(transition);

        Ok(())
    }

    pub fn is_active(&self) -> bool {
        matches!(
            self.state,
            IncidentState::Open | IncidentState::Acknowledged
        )
    }

    /// That of the check or the anomaly that opened it, if it was one.
    pub fn protocol(&self) -> Option<&str> {
        let evidence = self.evidence.first()?;
        let of = |kind: &str| evidence.get(kind)?.get("protocol")?.as_str();
        of("check_result").or_else(|| of("anomaly"))
    }

    pub fn is_in_cooldown(&self) -> bool {
        self.cooldown_until.is_some_and(|until| Utc::now() < until)
    }

    pub fn is_silenced(&self) -> bool {
        self.silence_until.is_some_and(|until| Utc::now() < until)
    }

    pub fn set_cooldown(&mut self, duration_seconds: u64) {
        self.cooldown_until = Some(Utc::now() + chrono::Duration::seconds(duration_seconds as i64));
    }

    pub fn set_silence(&mut self, duration_seconds: u64) {
        self.silence_until = Some(Utc::now() + chrono::Duration::seconds(duration_seconds as i64));
    }

    pub fn acknowledge(
        &mut self,
        actor: String,
        reason: Option<String>,
    ) -> Result<(), IncidentError> {
        self.transition(IncidentState::Acknowledged, Some(actor), reason)
    }

    pub fn resolve(&mut self, actor: String, reason: Option<String>) -> Result<(), IncidentError> {
        self.transition(IncidentState::Resolved, Some(actor), reason)
    }

    pub fn close(&mut self, actor: String, reason: Option<String>) -> Result<(), IncidentError> {
        self.transition(IncidentState::Closed, Some(actor), reason)
    }

    pub fn reopen(&mut self, actor: String, reason: Option<String>) -> Result<(), IncidentError> {
        self.transition(IncidentState::Open, Some(actor), reason)
    }
}

#[derive(sqlx::FromRow)]
struct IncidentRow {
    id: String,
    dedup_key: String,
    correlation_id: Option<String>,
    entity_id: String,
    entity_type: String,
    severity: String,
    state: String,
    title: String,
    description: Option<String>,
    evidence: String,
    labels: String,
    created_at: String,
    updated_at: String,
    acknowledged_at: Option<String>,
    acknowledged_by: Option<String>,
    resolved_at: Option<String>,
    resolved_by: Option<String>,
    closed_at: Option<String>,
    transitions: String,
    cooldown_until: Option<String>,
    silence_until: Option<String>,
    root_cause_hypothesis_id: Option<String>,
    root_cause_confirmed: bool,
    root_cause_confirmed_at: Option<String>,
    root_cause_confirmed_by: Option<String>,
}

impl IncidentRow {
    fn to_incident(&self) -> Result<Incident, IncidentError> {
        let severity = match self.severity.as_str() {
            "info" => IncidentSeverity::Info,
            "warning" => IncidentSeverity::Warning,
            "critical" => IncidentSeverity::Critical,
            _ => IncidentSeverity::Warning,
        };

        let state = match self.state.as_str() {
            "open" => IncidentState::Open,
            "acknowledged" => IncidentState::Acknowledged,
            "resolved" => IncidentState::Resolved,
            "closed" => IncidentState::Closed,
            _ => IncidentState::Open,
        };

        Ok(Incident {
            id: self.id.clone(),
            dedup_key: self.dedup_key.clone(),
            correlation_id: self.correlation_id.clone(),
            entity_id: self.entity_id.clone(),
            entity_type: self.entity_type.clone(),
            severity,
            state,
            title: self.title.clone(),
            description: self.description.clone(),
            evidence: serde_json::from_str(&self.evidence)?,
            labels: serde_json::from_str(&self.labels)?,
            created_at: self.created_at.parse()?,
            updated_at: self.updated_at.parse()?,
            acknowledged_at: self
                .acknowledged_at
                .as_ref()
                .map(|s| s.parse())
                .transpose()?,
            acknowledged_by: self.acknowledged_by.clone(),
            resolved_at: self.resolved_at.as_ref().map(|s| s.parse()).transpose()?,
            resolved_by: self.resolved_by.clone(),
            closed_at: self.closed_at.as_ref().map(|s| s.parse()).transpose()?,
            transitions: serde_json::from_str(&self.transitions)?,
            cooldown_until: self
                .cooldown_until
                .as_ref()
                .map(|s| s.parse())
                .transpose()?,
            silence_until: self.silence_until.as_ref().map(|s| s.parse()).transpose()?,
            root_cause_hypothesis_id: self.root_cause_hypothesis_id.clone(),
            root_cause_confirmed: self.root_cause_confirmed,
            root_cause_confirmed_at: self
                .root_cause_confirmed_at
                .as_ref()
                .map(|s| s.parse())
                .transpose()?,
            root_cause_confirmed_by: self.root_cause_confirmed_by.clone(),
        })
    }
}

pub struct IncidentStore {
    pool: sqlx::SqlitePool,
}

impl IncidentStore {
    pub fn new(pool: sqlx::SqlitePool) -> Self {
        Self { pool }
    }

    pub async fn create(&self, incident: &Incident) -> Result<Incident, IncidentError> {
        let evidence_json = serde_json::to_string(&incident.evidence)?;
        let labels_json = serde_json::to_string(&incident.labels)?;
        let transitions_json = serde_json::to_string(&incident.transitions)?;

        sqlx::query(
            "INSERT INTO incidents (\
                id, dedup_key, correlation_id, entity_id, entity_type, severity, state,\
                title, description, evidence, labels, created_at, updated_at,\
                acknowledged_at, acknowledged_by, resolved_at, resolved_by, closed_at,\
                transitions, cooldown_until, silence_until\
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&incident.id)
        .bind(&incident.dedup_key)
        .bind(&incident.correlation_id)
        .bind(&incident.entity_id)
        .bind(&incident.entity_type)
        .bind(incident.severity.to_string())
        .bind(incident.state.to_string())
        .bind(&incident.title)
        .bind(&incident.description)
        .bind(&evidence_json)
        .bind(&labels_json)
        .bind(incident.created_at.to_rfc3339())
        .bind(incident.updated_at.to_rfc3339())
        .bind(incident.acknowledged_at.map(|dt| dt.to_rfc3339()))
        .bind(&incident.acknowledged_by)
        .bind(incident.resolved_at.map(|dt| dt.to_rfc3339()))
        .bind(&incident.resolved_by)
        .bind(incident.closed_at.map(|dt| dt.to_rfc3339()))
        .bind(&transitions_json)
        .bind(incident.cooldown_until.map(|dt| dt.to_rfc3339()))
        .bind(incident.silence_until.map(|dt| dt.to_rfc3339()))
        .execute(&self.pool)
        .await?;

        Ok(incident.clone())
    }

    /// The active incident of an alert or, without one, the last that it had. An active one can
    /// be older than another that is over: somebody opened it again, or the clock was ahead.
    pub async fn find_by_dedup_key(
        &self,
        dedup_key: &str,
    ) -> Result<Option<Incident>, IncidentError> {
        let row = sqlx::query_as::<_, IncidentRow>(
            "SELECT * FROM incidents WHERE dedup_key = ? \
             ORDER BY state IN ('open', 'acknowledged') DESC, created_at DESC LIMIT 1",
        )
        .bind(dedup_key)
        .fetch_optional(&self.pool)
        .await?;

        row.map(|r| r.to_incident()).transpose()
    }

    pub async fn find_by_id(&self, id: &str) -> Result<Option<Incident>, IncidentError> {
        Self::read(&self.pool, id).await
    }

    async fn read(
        db: impl sqlx::SqliteExecutor<'_>,
        id: &str,
    ) -> Result<Option<Incident>, IncidentError> {
        let row = sqlx::query_as::<_, IncidentRow>("SELECT * FROM incidents WHERE id = ?")
            .bind(id)
            .fetch_optional(db)
            .await?;

        row.map(|r| r.to_incident()).transpose()
    }

    /// Changes an incident as it is now, and returns it with what `change` says; `None` if
    /// there is no such one. The engine and the operators change the same incidents: between
    /// reading one and writing it nobody else can, or what they did would be lost. If `change`
    /// fails, nothing is written.
    pub async fn modify<T>(
        &self,
        id: &str,
        change: impl FnOnce(&mut Incident) -> Result<T, IncidentError>,
    ) -> Result<Option<(Incident, T)>, IncidentError> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let Some(mut incident) = Self::read(&mut *tx, id).await? else {
            return Ok(None);
        };
        let told = change(&mut incident)?;
        Self::write(&mut *tx, &incident).await?;
        tx.commit().await?;
        Ok(Some((incident, told)))
    }

    /// Everything but the decision about its root cause: see
    /// [`IncidentStore::decide_root_cause`].
    async fn write(
        db: impl sqlx::SqliteExecutor<'_>,
        incident: &Incident,
    ) -> Result<(), IncidentError> {
        use sqlx::query;

        let evidence_json = serde_json::to_string(&incident.evidence)?;
        let labels_json = serde_json::to_string(&incident.labels)?;
        let transitions_json = serde_json::to_string(&incident.transitions)?;

        query(
            r#"
            UPDATE incidents SET
                correlation_id = ?, entity_id = ?, entity_type = ?, severity = ?, state = ?,
                title = ?, description = ?, evidence = ?, labels = ?, updated_at = ?,
                acknowledged_at = ?, acknowledged_by = ?, resolved_at = ?, resolved_by = ?,
                closed_at = ?, transitions = ?, cooldown_until = ?, silence_until = ?
            WHERE id = ?
            "#,
        )
        .bind(&incident.correlation_id)
        .bind(&incident.entity_id)
        .bind(&incident.entity_type)
        .bind(incident.severity.to_string())
        .bind(incident.state.to_string())
        .bind(&incident.title)
        .bind(&incident.description)
        .bind(&evidence_json)
        .bind(&labels_json)
        .bind(incident.updated_at.to_rfc3339())
        .bind(incident.acknowledged_at.map(|dt| dt.to_rfc3339()))
        .bind(&incident.acknowledged_by)
        .bind(incident.resolved_at.map(|dt| dt.to_rfc3339()))
        .bind(&incident.resolved_by)
        .bind(incident.closed_at.map(|dt| dt.to_rfc3339()))
        .bind(&transitions_json)
        .bind(incident.cooldown_until.map(|dt| dt.to_rfc3339()))
        .bind(incident.silence_until.map(|dt| dt.to_rfc3339()))
        .bind(&incident.id)
        .execute(db)
        .await?;

        Ok(())
    }

    /// Records what was decided about a probable cause, as it is now. What was decided about
    /// others stays, and nothing else of the incident is written: the engine may be changing it
    /// at the same time.
    async fn decide_root_cause(
        &self,
        incident_id: &str,
        decided: &Hypothesis,
    ) -> Result<(), IncidentError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO incident_causes (incident_id, hypothesis_id, hypothesis, confirmed, \
                                          decided_by, decided_at) VALUES (?, ?, ?, ?, ?, ?) \
             ON CONFLICT(incident_id, hypothesis_id) DO UPDATE SET \
                 hypothesis = excluded.hypothesis, confirmed = excluded.confirmed, \
                 decided_by = excluded.decided_by, decided_at = excluded.decided_at",
        )
        .bind(incident_id)
        .bind(&decided.id)
        .bind(serde_json::to_string(decided)?)
        .bind(decided.confirmed)
        .bind(&decided.confirmed_by)
        .bind(decided.confirmed_at.map(|at| at.to_rfc3339()))
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE incidents SET (root_cause_hypothesis_id, root_cause_confirmed, \
                                   root_cause_confirmed_by, root_cause_confirmed_at) = \
                 (SELECT hypothesis_id, confirmed, decided_by, decided_at FROM incident_causes \
                  WHERE incident_id = ?1 ORDER BY confirmed DESC, decided_at DESC LIMIT 1) \
             WHERE id = ?1",
        )
        .bind(incident_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// The causes of an incident that somebody confirmed or rejected, as they were then, the
    /// last decision first. Those taken before 2026-12-24 only kept the id and are not here.
    pub async fn decisions(&self, incident_id: &str) -> Result<Vec<Hypothesis>, IncidentError> {
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT hypothesis FROM incident_causes \
             WHERE incident_id = ? AND hypothesis IS NOT NULL ORDER BY decided_at DESC",
        )
        .bind(incident_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(readable(&rows))
    }

    /// The last decision about each of these causes, in any incident.
    pub(crate) async fn decisions_about(
        &self,
        hypotheses: &[&str],
    ) -> Result<Vec<Hypothesis>, IncidentError> {
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT c.hypothesis FROM json_each(?) wanted \
             JOIN incident_causes c ON c.rowid = \
                 (SELECT rowid FROM incident_causes \
                  WHERE hypothesis_id = wanted.value AND hypothesis IS NOT NULL \
                  ORDER BY decided_at DESC LIMIT 1)",
        )
        .bind(serde_json::to_string(hypotheses)?)
        .fetch_all(&self.pool)
        .await?;
        Ok(readable(&rows))
    }

    /// The incidents that something happened to in a period (or that changed after it), the last
    /// ones it happened to first. `entities` is a JSON list of ids, or `None` for all.
    pub(crate) async fn touched_between(
        &self,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
        entities: Option<&str>,
        limit: i64,
    ) -> Result<Vec<Incident>, IncidentError> {
        // By when they changed, and not by when they opened (`+`): almost all are old
        let rows = sqlx::query_as::<_, IncidentRow>(
            "SELECT * FROM incidents WHERE updated_at >= ?1 AND +created_at <= ?2 \
               AND (?3 IS NULL OR entity_id IN (SELECT value FROM json_each(?3))) \
             ORDER BY MAX(created_at, COALESCE( \
                 (SELECT MAX(value ->> 'timestamp') FROM json_each(transitions) \
                  WHERE value ->> 'timestamp' <= ?2), '')) DESC LIMIT ?4",
        )
        .bind(from.to_rfc3339())
        .bind(to.to_rfc3339())
        .bind(entities)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(|r| r.to_incident()).collect()
    }

    pub async fn list_open(&self) -> Result<Vec<Incident>, IncidentError> {
        let rows = sqlx::query_as::<_, IncidentRow>(
            "SELECT * FROM incidents WHERE state IN ('open', 'acknowledged', 'resolved') ORDER BY created_at DESC"
        )
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter().map(|r| r.to_incident()).collect()
    }

    /// Those that are not over: the most serious first and, of those, the ones that nobody has
    /// acknowledged and the last ones.
    pub async fn list_active(&self) -> Result<Vec<Incident>, IncidentError> {
        let rows = sqlx::query_as::<_, IncidentRow>(
            "SELECT * FROM incidents WHERE state IN ('open', 'acknowledged') \
             ORDER BY created_at DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        let active: Result<Vec<_>, _> = rows.into_iter().map(|r| r.to_incident()).collect();
        let mut active = active?;
        let acknowledged = |i: &Incident| i.state == IncidentState::Acknowledged;
        active.sort_by_key(|i| (std::cmp::Reverse(i.severity), acknowledged(i)));
        Ok(active)
    }

    /// Paginated listing with optional filters; returns (page, total matching).
    pub async fn list_filtered(
        &self,
        state: Option<&IncidentState>,
        entity_id: Option<&str>,
        limit: u32,
        offset: u32,
    ) -> Result<(Vec<Incident>, i64), IncidentError> {
        let limit = limit.clamp(1, 500) as i64;
        let offset = offset as i64;
        let state = state.map(|s| s.to_string());
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM incidents \
             WHERE (?1 IS NULL OR state = ?1) AND (?2 IS NULL OR entity_id = ?2)",
        )
        .bind(&state)
        .bind(entity_id)
        .fetch_one(&self.pool)
        .await?;
        let rows = sqlx::query_as::<_, IncidentRow>(
            "SELECT * FROM incidents \
             WHERE (?1 IS NULL OR state = ?1) AND (?2 IS NULL OR entity_id = ?2) \
             ORDER BY created_at DESC LIMIT ?3 OFFSET ?4",
        )
        .bind(&state)
        .bind(entity_id)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;
        let incidents = rows
            .into_iter()
            .map(|r| r.to_incident())
            .collect::<Result<Vec<_>, _>>()?;
        Ok((incidents, total))
    }

    pub async fn list_all(&self, limit: u32, offset: u32) -> Result<Vec<Incident>, IncidentError> {
        let limit = limit.clamp(1, 500) as i64;
        let offset = offset as i64;
        let rows = sqlx::query_as::<_, IncidentRow>(
            "SELECT * FROM incidents ORDER BY created_at DESC LIMIT ? OFFSET ?",
        )
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter().map(|r| r.to_incident()).collect()
    }
}

/// The causes kept as JSON. One that cannot be read must not take the others with it.
fn readable(causes: &[String]) -> Vec<Hypothesis> {
    let read = |json: &String| {
        serde_json::from_str(json)
            .inspect_err(|e| tracing::warn!("A decided root cause is unreadable: {e}"))
            .ok()
    };
    causes.iter().filter_map(read).collect()
}

/// Deletes the incidents that have been over for `days`, with what was decided about their causes.
///
/// One stays while a decision about it is not that old, and while it is what says that something
/// has been told that goes on: somebody closed the incident of a check that still fails
/// ([`crate::storage::outage_announced`]) or of an agent that is not back (`agent_watch.rs`), and
/// without it there would be another.
pub async fn prune(
    pool: &sqlx::SqlitePool,
    now: DateTime<Utc>,
    days: u32,
) -> Result<u64, sqlx::Error> {
    let before = (now - Duration::days(i64::from(days))).to_rfc3339();
    let deleted = prune_in_batches(
        pool,
        "DELETE FROM incidents WHERE rowid IN \
         (SELECT i.rowid FROM incidents i \
          WHERE i.updated_at < ?1 AND +i.state IN ('resolved', 'closed') \
            AND NOT EXISTS (SELECT 1 FROM incident_causes c \
                            WHERE c.incident_id = i.id AND c.decided_at >= ?1) \
            AND NOT (i.dedup_key = 'check_failed:' || i.entity_id \
                     AND i.resolved_by IS NOT 'auto' \
                     AND EXISTS (SELECT 1 FROM check_results c WHERE c.entity_id = i.entity_id) \
                     AND NOT EXISTS (SELECT 1 FROM check_results c \
                                     WHERE c.entity_id = i.entity_id AND c.success = 1 \
                                       AND c.observed_at > i.created_at)) \
            AND NOT (i.dedup_key = 'agent_silent:' || i.entity_id \
                     AND EXISTS (SELECT 1 FROM agents a WHERE a.agent_id = i.entity_id \
                                   AND a.last_seen_at <= i.created_at)) \
          ORDER BY i.updated_at LIMIT ?2)",
        before,
    )
    .await?;
    sqlx::query("DELETE FROM incident_causes WHERE incident_id NOT IN (SELECT id FROM incidents)")
        .execute(pool)
        .await?;
    Ok(deleted)
}

/// The failure of an entity that others depend on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outage {
    /// Its last check failed, but not enough of them in a row to call it an outage.
    Unconfirmed,
    Confirmed,
}

/// What an entity that others depend on is going through.
struct Upstream {
    /// Its failure, if it is failing now and can be what breaks its dependents.
    outage: Option<Outage>,
    /// When its last outage ended.
    recovered_at: Option<DateTime<Utc>>,
}

/// What the engine asks before it opens an incident.
impl IncidentStore {
    /// The entities that others depend on, with what their recent checks say about them.
    async fn upstreams(
        &self,
        dependencies: &Dependencies,
        failures_threshold: u32,
        now: DateTime<Utc>,
    ) -> Result<HashMap<String, Upstream>, IncidentError> {
        type Row = (String, String, bool, i64, bool, Option<String>);
        // With the incident still active, a first success is not a recovery yet
        // (`consecutive_successes_threshold`).
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT e.value, c.observed_at, c.success, c.consecutive_failures, \
                    EXISTS (SELECT 1 FROM incidents i \
                            WHERE i.dedup_key = 'check_failed:' || e.value \
                              AND i.state IN ('open', 'acknowledged')), \
                    (SELECT MAX(observed_at) FROM check_results \
                     WHERE entity_id = e.value AND observed_at > ?2 AND observed_at <= ?3 \
                       AND last_state_change = 1 AND success = 1) \
             FROM json_each(?1) e \
             JOIN check_results c ON c.id = (SELECT id FROM check_results \
                                             WHERE entity_id = e.value AND observed_at <= ?3 \
                                             ORDER BY observed_at DESC LIMIT 1) \
             WHERE c.observed_at > ?2",
        )
        .bind(serde_json::to_string(&dependencies.needed())?)
        .bind((now - ABANDONED).to_rfc3339())
        .bind(not_ahead(now))
        .fetch_all(&self.pool)
        .await?;
        let mut upstreams = HashMap::new();
        for (id, checked_at, success, failures, incident, recovered_at) in rows {
            let confirmed = incident || (!success && failures >= i64::from(failures_threshold));
            let outage = match (confirmed, success) {
                (true, _) => Some(Outage::Confirmed),
                (false, false) => Some(Outage::Unconfirmed),
                (false, true) => None,
            };
            let fresh = checked_at.parse::<DateTime<Utc>>()? > now - FRESH;
            let to_blame = outage.is_some()
                && fresh
                && self
                    .can_break(&id, &dependencies.downstream(&id), now)
                    .await?;
            let upstream = Upstream {
                outage: outage.filter(|_| to_blame),
                recovered_at: recovered_at.map(|at| at.parse()).transpose()?,
            };
            upstreams.insert(id, upstream);
        }
        Ok(upstreams)
    }

    /// Whether the failure of `entity` can be what breaks its `dependents`: it cannot if one of
    /// them passed a check when `entity` had long been failing. That is how a router that does
    /// not answer pings, or a check that never worked, looks from the entities behind it.
    async fn can_break(
        &self,
        entity: &str,
        dependents: &[String],
        now: DateTime<Utc>,
    ) -> Result<bool, IncidentError> {
        let worked: Option<String> = sqlx::query_scalar(
            "SELECT MAX((SELECT observed_at FROM check_results \
                         WHERE entity_id = d.value AND success = 1 \
                           AND observed_at > ?2 AND observed_at <= ?3 \
                         ORDER BY observed_at DESC LIMIT 1)) \
             FROM json_each(?1) d",
        )
        .bind(serde_json::to_string(dependents)?)
        .bind((now - ABANDONED).to_rfc3339())
        .bind(not_ahead(now))
        .fetch_one(&self.pool)
        .await?;
        let Some(worked) = worked else {
            return Ok(true);
        };
        let before = worked.parse::<DateTime<Utc>>()? - SIMULTANEOUS;
        let was_failing: bool = sqlx::query_scalar(
            "SELECT COALESCE((SELECT success = 0 FROM check_results \
                              WHERE entity_id = ?1 AND observed_at <= ?2 \
                              ORDER BY observed_at DESC LIMIT 1), 0) \
                AND NOT EXISTS (SELECT 1 FROM check_results \
                                WHERE entity_id = ?1 AND observed_at > ?2 AND observed_at <= ?3 \
                                  AND success = 1)",
        )
        .bind(entity)
        .bind(before.to_rfc3339())
        .bind(not_ahead(now))
        .fetch_one(&self.pool)
        .await?;
        Ok(!was_failing)
    }

    /// Checks of an entity after `since`: (all, failed).
    async fn checks_since(
        &self,
        entity_id: &str,
        since: DateTime<Utc>,
    ) -> Result<(i64, i64), IncidentError> {
        Ok(sqlx::query_as(
            "SELECT COUNT(*), COUNT(CASE WHEN success = 0 THEN 1 END) FROM check_results \
             WHERE entity_id = ? AND observed_at > ? AND observed_at <= ?",
        )
        .bind(entity_id)
        .bind(since.to_rfc3339())
        .bind(not_ahead(Utc::now()))
        .fetch_one(&self.pool)
        .await?)
    }

    /// Whether something else with the id of an entity is down: a device that answers to SNMP can
    /// have a check with its same id, and one incident for both. Not if it is no longer checked:
    /// nobody would ever say that it works.
    async fn another_is_down(
        &self,
        event: &Event,
        failures_threshold: u32,
        checked: Option<&Checked>,
    ) -> Result<bool, IncidentError> {
        let protocols = checked.map(|checked| checked.protocols(&event.entity_id));
        let last: Option<(bool, i64)> = sqlx::query_as(
            "SELECT success, consecutive_failures FROM check_results \
             WHERE entity_id = ?1 AND entity_type <> ?2 AND observed_at > ?3 AND observed_at <= ?4 \
               AND (?5 IS NULL OR protocol IN (SELECT value FROM json_each(?5))) \
             ORDER BY observed_at DESC LIMIT 1",
        )
        .bind(&event.entity_id)
        .bind(format!("{:?}", event.entity_type))
        .bind((Utc::now() - FRESH).to_rfc3339())
        .bind(not_ahead(Utc::now()))
        .bind(protocols.map(|p| serde_json::to_string(&p)).transpose()?)
        .fetch_optional(&self.pool)
        .await?;
        let threshold = i64::from(failures_threshold);
        let down = |(success, failures): (bool, i64)| !success && failures >= threshold;
        Ok(last.is_some_and(down))
    }

    async fn last_failure(&self, entity_id: &str) -> Result<Option<CheckEvidence>, IncidentError> {
        let row: Option<(String, String, Option<String>)> = sqlx::query_as(
            "SELECT target, protocol, error FROM check_results \
             WHERE entity_id = ? AND success = 0 AND observed_at <= ? \
             ORDER BY observed_at DESC LIMIT 1",
        )
        .bind(entity_id)
        .bind(not_ahead(Utc::now()))
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|(target, protocol, error)| CheckEvidence {
            target,
            protocol,
            success: false,
            latency_ms: None,
            error,
        }))
    }

    /// Active incidents of `entities` opened since `since`.
    async fn active_of(
        &self,
        entities: &[String],
        since: DateTime<Utc>,
    ) -> Result<Vec<Incident>, IncidentError> {
        let rows = sqlx::query_as::<_, IncidentRow>(
            "SELECT * FROM incidents WHERE entity_id IN (SELECT value FROM json_each(?1)) \
               AND state IN ('open', 'acknowledged') AND created_at >= ?2",
        )
        .bind(serde_json::to_string(entities)?)
        .bind(since.to_rfc3339())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(|r| r.to_incident()).collect()
    }

    /// Active incidents marked as a symptom of the outage of another entity.
    async fn symptoms(&self) -> Result<Vec<Incident>, IncidentError> {
        let rows = sqlx::query_as::<_, IncidentRow>(
            "SELECT * FROM incidents WHERE state IN ('open', 'acknowledged') \
               AND correlation_id LIKE 'suppressed_by:%'",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(|r| r.to_incident()).collect()
    }
}

/// Confirms or rejects one of the probable causes of an incident ([`root_cause::of_incident`]).
pub async fn confirm_root_cause(
    store: &IncidentStore,
    incident_id: &str,
    hypothesis_id: &str,
    confirmed: bool,
    actor: &str,
) -> Result<Hypothesis, IncidentError> {
    let incident = store.find_by_id(incident_id).await?;
    let incident = incident.ok_or_else(|| IncidentError::NotFound(incident_id.to_string()))?;
    let now = Utc::now();
    let analysis = root_cause::of_incident(&store.pool, &incident, now).await;
    let analysis = analysis.map_err(IncidentError::Analysis)?;
    let mut hypothesis = analysis
        .hypotheses
        .into_iter()
        .find(|h| h.id == hypothesis_id)
        .ok_or_else(|| IncidentError::UnknownHypothesis(hypothesis_id.to_string()))?;
    hypothesis.confirmed = confirmed;
    hypothesis.confirmed_by = Some(actor.to_string());
    hypothesis.confirmed_at = Some(now);
    store.decide_root_cause(&incident.id, &hypothesis).await?;
    Ok(hypothesis)
}

/// Dedup key of the incident a recovery event closes. `Event::new` derives the
/// default key from the event type, so a recovery (`check_completed:<entity>`)
/// never matched the incident opened by the failure (`check_failed:<entity>`) and
/// check incidents were never auto-resolved. Custom keys shared by both events (SLO
/// burn, alert rules) are used as they are.
pub fn firing_dedup_key(event: &Event) -> String {
    let default_key = format!("{}:{}", event.event_type.as_str(), event.entity_id);
    if event.dedup_key != default_key {
        return event.dedup_key.clone();
    }
    match event.event_type {
        EventType::CheckCompleted => {
            format!("{}:{}", EventType::CheckFailed.as_str(), event.entity_id)
        }
        EventType::ThresholdRecovered => format!(
            "{}:{}",
            EventType::ThresholdBreached.as_str(),
            event.entity_id
        ),
        _ => event.dedup_key.clone(),
    }
}

/// Changes the state of an incident because somebody says so (with the API or with the bot), and
/// tells it like what the engine does by itself. `None` if there is no such incident.
pub async fn transition(
    store: &IncidentStore,
    notifications: Option<&NotificationManager>,
    id: &str,
    to: IncidentState,
    actor: String,
    reason: Option<String>,
) -> Result<Option<Incident>, IncidentError> {
    let news = News::of(&to);
    let changed = store.modify(id, |incident| incident.transition(to, Some(actor), reason));
    let Some((incident, ())) = changed.await? else {
        return Ok(None);
    };
    if let (Some(news), Some(notifications)) = (news, notifications) {
        notifications.tell(news, &incident);
    }
    Ok(Some(incident))
}

/// Event bus subscriber name of the engine (label of `netwatch_eventbus_dropped_events_total`).
pub const SUBSCRIBER: &str = "incident_engine";

/// Who resolves an incident when nobody does, and why, unless the event gives another reason.
pub const ENGINE: &str = "auto";
pub const RECOVERED: &str = "Condition recovered";

/// Alerts and recoveries that wait here for the database. From there on they wait in the bus,
/// which counts those that do not fit.
const MAX_PENDING: usize = 10_000;

/// `netwatch_incident_retries_total`: while it grows, no incident is opened nor ended.
pub static INCIDENT_RETRIES_TOTAL: once_cell::sync::Lazy<prometheus::IntCounter> =
    once_cell::sync::Lazy::new(|| {
        prometheus::register_int_counter!(
            "netwatch_incident_retries_total",
            "Times that the incident engine tried again because SQLite was unavailable"
        )
        .expect("failed to create counter")
    });

/// How long an alert waits for the outage of something the entity depends on to be confirmed:
/// that entity already fails, but not `consecutive_failures_threshold` times in a row.
const UNCONFIRMED_WAIT: chrono::Duration = chrono::Duration::minutes(3);
/// What an outage held back that is not a failed check (alert rules, SLO, anomalies) has this
/// long to clear on its own once the outage ends, or the time its condition looks back
/// (`window_seconds` in the metadata of the event) if it is longer.
const SETTLE: chrono::Duration = chrono::Duration::minutes(10);
/// Checks run at different moments: what is this close together may be the same outage.
pub(crate) const SIMULTANEOUS: chrono::Duration = chrono::Duration::minutes(2);
/// A check result older than this says nothing about the present.
const FRESH: chrono::Duration = chrono::Duration::hours(1);
/// Incidents opened this long before the outage of what they depend on are its first symptoms.
const SYMPTOM_WINDOW: chrono::Duration = chrono::Duration::minutes(15);
/// Results older than this are not looked at, and the deferred failure of an entity that has
/// not been checked for this long is dropped.
const ABANDONED: chrono::Duration = chrono::Duration::hours(24);

/// What an event does to the incidents. The rest of the bus is not for the engine.
enum Effect {
    Opens,
    Ends,
}

impl Effect {
    fn of(event_type: &EventType) -> Option<Self> {
        match event_type {
            EventType::CheckFailed
            | EventType::ThresholdBreached
            | EventType::AnomalyDetected
            | EventType::CollectorError
            | EventType::InventoryDrift => Some(Self::Opens),
            EventType::CheckCompleted
            | EventType::ThresholdRecovered
            | EventType::CollectorRecovered
            | EventType::InventoryRestored => Some(Self::Ends),
            _ => None,
        }
    }
}

/// What decides whether an alert opens its incident now.
struct Situation {
    now: DateTime<Utc>,
    silences: Vec<Silence>,
    dependencies: Dependencies,
    upstreams: HashMap<String, Upstream>,
}

/// Incident Engine - consumes events from EventBus and manages incident lifecycle.
///
/// An alert covered by a silence, or explained by the outage of something the entity depends on
/// (topology `DependsOn` and `GatewayOf` edges, also through others), opens no incident. It is
/// kept in the store (latest per dedup key) and looked at again every few seconds: a recovery
/// discards it, and a condition that outlives the silence or the outage alerts then. In case of
/// doubt the alert goes out: see [`IncidentStore::can_break`].
pub struct IncidentEngine {
    pub store: Arc<IncidentStore>,
    event_bus: broadcast::Receiver<Event>,
    cooldown_seconds: u64,
    failures_threshold: u32,
    started_at: DateTime<Utc>,
    topology: TopologyStore,
    silences: SilenceStore,
    notification_manager: Option<Arc<NotificationManager>>,
    /// Addresses and tags of configured entities, for `subnet`/`tag` silences.
    entity_labels: Arc<EntityLabels>,
    /// What the server checks, if it is known.
    checked: Option<Checked>,
    /// What the database has not taken yet, in the order in which it happened.
    pending: VecDeque<Event>,
    /// Times that the first of `pending` has been tried in vain.
    retries: u32,
}

impl IncidentEngine {
    pub fn new(
        store: Arc<IncidentStore>,
        event_bus: broadcast::Receiver<Event>,
        cooldown_seconds: u64,
    ) -> Self {
        Self {
            event_bus,
            cooldown_seconds,
            failures_threshold: crate::state_tracker::StateTrackerConfig::default()
                .consecutive_failures_threshold,
            started_at: Utc::now(),
            topology: TopologyStore::new(store.pool.clone()),
            silences: SilenceStore::new(store.pool.clone()),
            store,
            notification_manager: None,
            entity_labels: Arc::new(EntityLabels::default()),
            checked: None,
            pending: VecDeque::new(),
            retries: 0,
        }
    }

    /// Failures in a row that make an outage (`scheduler.consecutive_failures_threshold`).
    pub fn with_failures_threshold(mut self, threshold: u32) -> Self {
        self.failures_threshold = threshold.max(1);
        self
    }

    /// Addresses and tags of configured entities, used to match `subnet`/`tag` silences.
    pub fn with_entity_labels(mut self, labels: Arc<EntityLabels>) -> Self {
        self.entity_labels = labels;
        self
    }

    /// What the server checks: the last result of anything else does not keep an incident open.
    pub fn with_checked(mut self, checked: Checked) -> Self {
        self.checked = Some(checked);
        self
    }

    /// Set notification manager for sending Telegram notifications
    pub fn with_notification_manager(
        mut self,
        notification_manager: Arc<NotificationManager>,
    ) -> Self {
        self.notification_manager = Some(notification_manager);
        self
    }

    pub async fn run(mut self) -> Result<()> {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
        loop {
            let room = self.pending.len() < MAX_PENDING;
            tokio::select! {
                events = self.next_events(), if room => {
                    let Some(events) = events else {
                        break;
                    };
                    // Behind what waits: it is tried again with the next tick
                    let waiting = !self.pending.is_empty();
                    self.keep(events);
                    if !waiting {
                        self.process_pending().await;
                    }
                }
                _ = tick.tick() => {
                    self.process_pending().await;
                    // One of those that wait may be the recovery of a deferred alert
                    if !self.pending.is_empty() {
                        continue;
                    }
                    if let Err(e) = self.process_deferred().await {
                        tracing::error!("Incident engine error re-evaluating deferred alerts: {}", e);
                    }
                }
            }
        }
        Ok(())
    }

    fn keep(&mut self, events: Vec<Event>) {
        let concerns = |event: &Event| Effect::of(&event.event_type).is_some();
        self.pending.extend(events.into_iter().filter(concerns));
    }

    /// An alert is emitted once, so the one that the database does not take now is kept for the
    /// next time, with all that came after it: a recovery cannot go before its failure. Doing it
    /// again is safe: an incident that is already open absorbs its alert.
    async fn process_pending(&mut self) {
        let mut situation = None;
        while let Some(event) = self.pending.front().cloned() {
            let key = event.dedup_key.clone();
            match self.handle_event(event, &mut situation).await {
                Ok(()) => {}
                Err(e) if is_transient_storage_error(&e) => {
                    self.retries += 1;
                    INCIDENT_RETRIES_TOTAL.inc();
                    if self.retries == 1 || self.retries.is_multiple_of(10) {
                        tracing::warn!(
                            "Storage unavailable for the incident of {} (retry {}): {}; {} events wait",
                            key,
                            self.retries,
                            e,
                            self.pending.len()
                        );
                    }
                    return;
                }
                Err(e) => tracing::error!("Incident engine error processing {}: {}", key, e),
            }
            self.pending.pop_front();
            self.retries = 0;
        }
    }

    /// Everything that waits in the bus, so that a burst of alerts is judged against the same
    /// situation instead of reading the topology once for each. `None` once the bus is closed.
    async fn next_events(&mut self) -> Option<Vec<Event>> {
        use broadcast::error::{RecvError, TryRecvError};

        let mut events = Vec::new();
        let mut received = self.event_bus.recv().await;
        loop {
            match received {
                Ok(event) => events.push(event),
                Err(RecvError::Lagged(missed)) => crate::events::record_lagged(SUBSCRIBER, missed),
                Err(RecvError::Closed) => return (!events.is_empty()).then_some(events),
            }
            received = match self.event_bus.try_recv() {
                Ok(event) => Ok(event),
                Err(TryRecvError::Lagged(missed)) => Err(RecvError::Lagged(missed)),
                Err(TryRecvError::Empty) => return Some(events),
                Err(TryRecvError::Closed) => Err(RecvError::Closed),
            };
        }
    }

    async fn situation(&self) -> Result<Situation> {
        let now = Utc::now();
        let dependencies = Dependencies::new(self.topology.list_edges().await?);
        Ok(Situation {
            now,
            silences: self.silences.active_at(now).await?,
            upstreams: self
                .store
                .upstreams(&dependencies, self.failures_threshold, now)
                .await?,
            dependencies,
        })
    }

    /// Looks again at what is held back: the deferred alerts that nothing explains any more open
    /// their incident, and the incidents that outlive the outage they were a symptom of stop
    /// being marked as such.
    pub async fn process_deferred(&mut self) -> Result<()> {
        let deferred = self.silences.deferred().await?;
        let symptoms = self.store.symptoms().await?;
        if deferred.is_empty() && symptoms.is_empty() {
            return Ok(());
        }
        let situation = self.situation().await?;
        for event in deferred {
            let key = event.dedup_key.clone();
            if let Err(e) = self.review_deferred(event, &situation).await {
                tracing::error!("Deferred alert {} not re-evaluated: {}", key, e);
            }
        }
        for incident in symptoms {
            let is_check = incident.dedup_key.starts_with("check_failed:");
            let held = self
                .held_by_outage(
                    &incident.entity_id,
                    is_check,
                    incident.created_at,
                    SETTLE,
                    &situation,
                )
                .await?;
            if held.is_none() {
                self.unmark_symptom(incident).await?;
            }
        }
        Ok(())
    }

    async fn review_deferred(&mut self, mut event: Event, situation: &Situation) -> Result<()> {
        let is_check = event.event_type == EventType::CheckFailed;
        let abandoned = situation.now - ABANDONED;
        if is_check
            && self.started_at < abandoned
            && self
                .store
                .checks_since(&event.entity_id, abandoned)
                .await?
                .0
                == 0
        {
            tracing::info!(
                "{} is no longer checked: its deferred alert is dropped",
                event.entity_id
            );
            return Ok(self.silences.discard_deferred(&event.dedup_key).await?);
        }
        if self.hold_reason(&event, situation).await?.is_some() {
            return Ok(());
        }
        // The incident tells what fails now, not what failed when the outage began
        if is_check {
            if let Some(latest) = self.store.last_failure(&event.entity_id).await? {
                event.evidence.check_result = Some(latest);
            }
        }
        self.open_incident(event, situation).await
    }

    pub async fn process_event(&mut self, event: Event) -> Result<()> {
        self.handle_event(event, &mut None).await
    }

    /// Handles an event of a burst. `situation` is read by the first alert that needs it, and
    /// again after an event about something that others depend on.
    async fn handle_event(
        &mut self,
        event: Event,
        situation: &mut Option<Situation>,
    ) -> Result<()> {
        let entity_id = event.entity_id.clone();
        match Effect::of(&event.event_type) {
            Some(Effect::Opens) => {
                let current = match situation.take() {
                    Some(known) => known,
                    None => self.situation().await?,
                };
                self.handle_firing_event(event, situation.insert(current))
                    .await?;
            }
            Some(Effect::Ends) => self.handle_recovery_event(event).await?,
            None => return Ok(()),
        }
        if situation
            .as_ref()
            .is_some_and(|s| !s.dependencies.downstream(&entity_id).is_empty())
        {
            *situation = None;
        }
        Ok(())
    }

    async fn handle_firing_event(&mut self, event: Event, situation: &Situation) -> Result<()> {
        if let Some(reason) = self.hold_reason(&event, situation).await? {
            tracing::debug!("Alert {} deferred: {}", event.dedup_key, reason);
            let entity_type = format!("{:?}", event.entity_type);
            return Ok(self.silences.defer_event(&event, &entity_type).await?);
        }
        self.open_incident(event, situation).await
    }

    /// Why an alert opens no incident for now, if there is a reason.
    async fn hold_reason(&self, event: &Event, situation: &Situation) -> Result<Option<String>> {
        let mut target = self
            .entity_labels
            .target(&event.entity_id, &format!("{:?}", event.entity_type));
        if let Some(check) = &event.evidence.check_result {
            target.add_address_of(&check.target);
        }
        if let Some(silence) = situation
            .silences
            .iter()
            .find(|s| s.matches_target(&target))
        {
            return Ok(Some(format!(
                "silence {} until {}",
                silence.id, silence.expires_at
            )));
        }
        let window = event.metadata.get("window_seconds");
        let window = window.and_then(|v| v.as_i64()).unwrap_or(0);
        let window = chrono::Duration::seconds(window.clamp(0, ABANDONED.num_seconds()));
        self.held_by_outage(
            &event.entity_id,
            event.event_type == EventType::CheckFailed,
            event.observed_ts,
            window.max(SETTLE),
            situation,
        )
        .await
    }

    /// The outage that explains an alert of `entity_id` raised at `raised_at`: something it
    /// depends on is down, is about to be confirmed as down, or has recovered so recently that
    /// its symptoms may not have cleared yet (`settle`).
    async fn held_by_outage(
        &self,
        entity_id: &str,
        is_check: bool,
        raised_at: DateTime<Utc>,
        settle: chrono::Duration,
        situation: &Situation,
    ) -> Result<Option<String>> {
        let now = situation.now;
        let mut ended = None;
        for id in situation.dependencies.upstream(entity_id) {
            let Some(upstream) = situation.upstreams.get(&id) else {
                continue;
            };
            match upstream.outage {
                Some(Outage::Confirmed) => return Ok(Some(format!("{id} is down"))),
                Some(Outage::Unconfirmed) if now < raised_at + UNCONFIRMED_WAIT => {
                    return Ok(Some(format!("{id} is failing too")));
                }
                _ => {}
            }
            ended = ended.max(upstream.recovered_at.filter(|at| *at > raised_at - settle));
        }
        // An alert from before the restart: the entity may have recovered meanwhile. Unless the
        // clock has been put back since then: everything would seem to be from before
        if raised_at < self.started_at && self.started_at <= now {
            ended = ended.max(Some(self.started_at));
        }
        let Some(ended) = ended else {
            return Ok(None);
        };
        let persists = if is_check {
            let (_, failed) = self.store.checks_since(entity_id, ended).await?;
            failed >= i64::from(self.failures_threshold)
        } else {
            now >= ended + settle
        };
        Ok((!persists).then(|| format!("not confirmed since {ended}")))
    }

    /// Opens the incident of an alert, or adds it to the one that is active.
    async fn open_incident(&mut self, event: Event, situation: &Situation) -> Result<()> {
        let severity = match event.severity {
            Severity::Info => IncidentSeverity::Info,
            Severity::Warning => IncidentSeverity::Warning,
            Severity::Critical => IncidentSeverity::Critical,
        };
        let dependents = situation.dependencies.downstream(&event.entity_id);
        let (title, description) = title_and_description(&event, &dependents);

        // Only an open or acknowledged incident absorbs the event. Once it is resolved
        // or closed, a new failure opens a new incident: appending it to the resolved
        // one meant a recurring failure never alerted again.
        let active = self
            .store
            .find_by_dedup_key(&event.dedup_key)
            .await?
            .filter(Incident::is_active);
        let mut absorbed = false;
        if let Some(existing) = active {
            let evidence = serde_json::to_value(&event.evidence)?;
            let changed = self.store.modify(&existing.id, |incident| {
                // Unless somebody has just closed it
                if !incident.is_active() {
                    return Ok(None);
                }
                let (worse, quiet) = (severity > incident.severity, incident.is_silenced());
                if worse {
                    incident.severity = severity;
                    incident.title = title.clone();
                    incident.description = Some(description.clone());
                }
                if worse || !quiet && !incident.is_in_cooldown() {
                    incident.evidence.push(evidence);
                    incident.updated_at = Utc::now();
                    incident.set_cooldown(self.cooldown_seconds);
                }
                Ok(Some(worse && !quiet))
            });
            if let Some((incident, Some(tell))) = changed.await? {
                // First of all: nothing would tell it later
                if let (true, Some(nm)) = (tell, &self.notification_manager) {
                    nm.tell(News::Worse, &incident);
                }
                absorbed = true;
            }
        }
        if !absorbed {
            let labels = event.metadata.get("labels").cloned();
            let labels = labels
                .and_then(|labels| serde_json::from_value(labels).ok())
                .unwrap_or_default();
            let mut incident = Incident::new(
                event.dedup_key.clone(),
                event.entity_id.clone(),
                format!("{:?}", event.entity_type),
                severity,
                title,
                Some(description),
                vec![serde_json::to_value(&event.evidence)?],
                labels,
                event.correlation_id.clone(),
            );
            incident.set_cooldown(self.cooldown_seconds);
            self.store.create(&incident).await?;
            if let Some(nm) = &self.notification_manager {
                nm.tell(News::Opened, &incident);
            }
        }

        // Also with the incident already open: when the database gives up in the middle, the event
        // is handled again and this is what was left to do
        self.silences.discard_deferred(&event.dedup_key).await?;
        if event.event_type == EventType::CheckFailed {
            self.mark_symptoms(&event.entity_id, &dependents, situation.now)
                .await?;
        }
        Ok(())
    }

    async fn handle_recovery_event(&mut self, event: Event) -> Result<()> {
        if event.event_type == EventType::CheckCompleted
            && self
                .store
                .another_is_down(&event, self.failures_threshold, self.checked.as_ref())
                .await?
        {
            tracing::debug!(
                "{} answers in one way, and still not in another one",
                event.entity_id
            );
            return Ok(());
        }
        let key = firing_dedup_key(&event);
        // The condition cleared: the deferred firing event it answers is obsolete. Only
        // that one: another condition of the same entity (a different alert rule, the
        // check itself) may still be failing and must alert when the silence ends.
        self.silences.discard_deferred(&key).await?;
        let Some(existing) = self.store.find_by_dedup_key(&key).await? else {
            return Ok(());
        };
        let reason = event.metadata.get(crate::unwatched::REASON);
        let reason = reason.and_then(|reason| reason.as_str());
        let reason = reason.unwrap_or(RECOVERED);
        let resolved = self.store.modify(&existing.id, |incident| {
            let was_active = incident.is_active();
            if was_active {
                incident.resolve(ENGINE.to_string(), Some(reason.to_string()))?;
            }
            Ok(was_active)
        });
        if let (Some((incident, true)), Some(nm)) =
            (resolved.await?, self.notification_manager.as_ref())
        {
            nm.tell(News::Resolved, &incident);
        }
        Ok(())
    }

    /// What depends on `cause` and alerted just before its outage was confirmed: those
    /// incidents stay open, marked as symptoms.
    async fn mark_symptoms(
        &self,
        cause: &str,
        dependents: &[String],
        now: DateTime<Utc>,
    ) -> Result<()> {
        if dependents.is_empty() || !self.store.can_break(cause, dependents, now).await? {
            return Ok(());
        }
        for incident in self
            .store
            .active_of(dependents, now - SYMPTOM_WINDOW)
            .await?
        {
            let marked = self.store.modify(&incident.id, |incident| {
                if !incident.is_active() {
                    return Ok(());
                }
                incident.correlation_id = Some(format!("suppressed_by:{cause}"));
                let labels = &mut incident.labels;
                labels.insert("suppressed".to_string(), "true".to_string());
                labels.insert("root_cause_entity".to_string(), cause.to_string());
                incident.updated_at = Utc::now();
                Ok(())
            });
            marked.await?;
            tracing::info!(
                "Incident {} of {} marked as a symptom of the outage of {}",
                incident.id,
                incident.entity_id,
                cause
            );
        }
        Ok(())
    }

    async fn unmark_symptom(&self, incident: Incident) -> Result<()> {
        let unmarked = self.store.modify(&incident.id, |incident| {
            // What is over was a symptom until its end
            if !incident.is_active() {
                return Ok(None);
            }
            incident.correlation_id = None;
            incident.labels.remove("suppressed");
            incident.updated_at = Utc::now();
            Ok(incident.labels.remove("root_cause_entity"))
        });
        let Some((_, Some(cause))) = unmarked.await? else {
            return Ok(());
        };
        tracing::info!(
            "Incident {} of {} outlives the outage of {}: no longer a symptom",
            incident.id,
            incident.entity_id,
            cause
        );
        Ok(())
    }
}

/// The first names of a list, and how many more there are.
pub(crate) fn name_some<T: AsRef<str>>(names: &[T]) -> String {
    const NAMED: usize = 5;
    let named: Vec<&str> = names.iter().take(NAMED).map(AsRef::as_ref).collect();
    match names.len().saturating_sub(NAMED) {
        0 => named.join(", "),
        more => format!("{} and {more} more", named.join(", ")),
    }
}

/// What an incident is called and, for the notifications, what was measured or what failed.
fn title_and_description(event: &Event, dependents: &[String]) -> (String, String) {
    let of_its_type = || match event.event_type {
        EventType::CheckFailed => format!("Check failed: {}", event.entity_id),
        EventType::ThresholdBreached => {
            if let Some(th) = &event.evidence.threshold {
                format!(
                    "Threshold breached: {} {} {}",
                    th.metric, th.operator, th.threshold
                )
            } else {
                format!("Threshold breached: {}", event.entity_id)
            }
        }
        EventType::AnomalyDetected => {
            if let Some(anomaly) = &event.evidence.anomaly {
                format!(
                    "Anomaly detected: {} {} on {} ({})",
                    anomaly.anomaly_type, anomaly.metric, anomaly.entity_id, anomaly.protocol
                )
            } else {
                format!("Anomaly detected: {}", event.entity_id)
            }
        }
        EventType::CollectorError => format!("Job failing: {}", event.entity_id),
        EventType::InventoryDrift => {
            let subject = event.metadata.get("subject").and_then(|s| s.as_str());
            format!("Inventory drift: {}", subject.unwrap_or(&event.entity_id))
        }
        _ => format!("Event: {}", event.entity_id),
    };
    let said = |key: &str| event.metadata.get(key).and_then(|text| text.as_str());
    let title = said("title").map_or_else(of_its_type, str::to_string);
    let message = said("message");
    let description = match (
        &event.evidence.anomaly,
        &event.evidence.check_result,
        message,
    ) {
        (Some(anomaly), ..) if !anomaly.description.is_empty() => anomaly.description.clone(),
        (_, Some(check), _) => describe_failure(check, dependents),
        (.., Some(message)) => message.to_string(),
        _ => format!("{:?}", event.event_type),
    };
    (title, description)
}

/// `tcp 10.0.0.5:443: connection refused`, and what depends on it.
fn describe_failure(check: &CheckEvidence, dependents: &[String]) -> String {
    let mut text = format!(
        "{} {}: {}",
        check.protocol,
        check.target,
        check.error.as_deref().unwrap_or("check failed")
    );
    if !dependents.is_empty() {
        text.push_str(&format!(". Needed by {}", name_some(dependents)));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::{EntityType, EventEvidence, Severity};
    use crate::storage::Storage;
    use crate::topology::{NodeState, TopologyNode, TopologyNodeType};

    fn ago(minutes: i64) -> DateTime<Utc> {
        Utc::now() - chrono::Duration::minutes(minutes)
    }

    /// `web` depends on `gw`; the engine has been running for days.
    async fn engine(dir: &tempfile::TempDir) -> IncidentEngine {
        let path = dir.path().join("t.sqlite");
        let storage = Storage::connect(path.to_str().unwrap()).await.unwrap();
        let topology = TopologyStore::new(storage.pool.clone());
        let now = Utc::now();
        for (id, node_type) in [
            ("gw", TopologyNodeType::Gateway),
            ("web", TopologyNodeType::Service),
        ] {
            topology
                .upsert_node(&TopologyNode {
                    id: id.to_string(),
                    node_type,
                    label: id.to_string(),
                    properties: HashMap::new(),
                    state: NodeState::Unknown,
                    observed_at: now,
                    created_at: now,
                    updated_at: now,
                })
                .await
                .unwrap();
        }
        topology
            .upsert_edge(&crate::topology::TopologyEdge {
                id: "web->gw".to_string(),
                source: "web".to_string(),
                target: "gw".to_string(),
                edge_type: crate::topology::TopologyEdgeType::DependsOn,
                provenance: crate::topology::Provenance::Manual,
                confidence: 1.0,
                observed_at: now,
                created_at: now,
                updated_at: now,
            })
            .await
            .unwrap();
        let bus = crate::events::EventBus::new();
        let store = Arc::new(IncidentStore::new(storage.pool.clone()));
        let mut engine = IncidentEngine::new(store, bus.subscribe(), 0);
        engine.started_at = ago(3 * 24 * 60);
        engine
    }

    /// Stores a check result; `failures` in a row, 0 for a check that passed.
    async fn check(engine: &IncidentEngine, entity: &str, at: DateTime<Utc>, failures: i64) {
        // A recovery is the first success after an outage
        let recovery: bool = sqlx::query_scalar(
            "SELECT COALESCE((SELECT consecutive_failures >= 3 FROM check_results \
             WHERE entity_id = ? ORDER BY observed_at DESC LIMIT 1), 0)",
        )
        .bind(entity)
        .fetch_one(&engine.store.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO check_results (id, entity_id, entity_type, target, protocol, success, \
             consecutive_failures, last_state_change, observed_at) \
             VALUES (?, ?, 'Service', 'x', 'icmp', ?, ?, ?, ?)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(entity)
        .bind(failures == 0)
        .bind(failures)
        .bind(failures == 3 || (failures == 0 && recovery))
        .bind(at.to_rfc3339())
        .execute(&engine.store.pool)
        .await
        .unwrap();
    }

    fn alert(event_type: EventType, raised_at: DateTime<Utc>) -> Event {
        let mut event = Event::new(
            event_type,
            "web".to_string(),
            EntityType::Service,
            Severity::Warning,
            "test".to_string(),
            EventEvidence::default(),
        );
        event.observed_ts = raised_at;
        event
    }

    async fn active(engine: &IncidentEngine) -> usize {
        engine
            .store
            .active_of(&["web".to_string()], ago(60 * 24 * 7))
            .await
            .unwrap()
            .len()
    }

    #[tokio::test]
    async fn an_outage_lasts_until_everything_with_its_id_answers() {
        let dir = tempfile::tempdir().unwrap();
        let mut engine = engine(&dir).await;
        let mut happens = async |event_type, entity_type, failures: i64| {
            if entity_type == EntityType::Service {
                check(&engine, "gw", ago(0), failures).await;
            }
            let event = Event::new(
                event_type,
                "gw".to_string(),
                entity_type,
                Severity::Critical,
                "test".to_string(),
                EventEvidence::default(),
            );
            engine.process_event(event).await.unwrap();
            let gw = ["gw".to_string()];
            engine.store.active_of(&gw, ago(60)).await.unwrap().len()
        };
        let (failed, completed) = (EventType::CheckFailed, EventType::CheckCompleted);
        // It does not answer to its check, nor to SNMP
        let down = happens(failed.clone(), EntityType::Service, 3).await;
        assert_eq!(down, 1);
        assert_eq!(happens(failed, EntityType::Device, 3).await, 1);
        // SNMP works again: it is not over
        assert_eq!(happens(completed.clone(), EntityType::Device, 0).await, 1);
        assert_eq!(happens(completed, EntityType::Service, 0).await, 0);
    }

    #[tokio::test]
    async fn a_check_that_was_taken_out_does_not_keep_an_outage_open() {
        let dir = tempfile::tempdir().unwrap();
        let mut engine = engine(&dir).await;
        let mut config = crate::config::Config::default();
        let device = r#"{"id": "gw", "address": "10.0.0.1", "version": "v2c", "community": "x"}"#;
        config.snmp.targets = vec![serde_json::from_str(device).unwrap()];
        config.synthetic_checks.checks = vec![crate::config::SyntheticCheck {
            id: "gw".to_string(),
            check_type: crate::config::SyntheticCheckType::Icmp,
            ..Default::default()
        }];
        let mut outage = alert(EventType::CheckFailed, ago(0));
        outage.entity_id = "gw".to_string();
        outage.dedup_key = "check_failed:gw".to_string();
        outage.entity_type = EntityType::Device;
        let mut recovery = outage.clone();
        recovery.event_type = EventType::CheckCompleted;
        // The last ping, before the restart, had no answer either
        check(&engine, "gw", ago(5), 3).await;
        engine.process_event(outage).await.unwrap();
        let gw = ["gw".to_string()];
        let both = ["synthetic_check_gw", "snmp_poll_gw"];
        for (jobs, open) in [(&both[..], 1), (&both[1..], 0)] {
            engine.checked = Some(Checked::new(&config, jobs, None));
            engine.process_event(recovery.clone()).await.unwrap();
            let active = engine.store.active_of(&gw, ago(60)).await.unwrap();
            assert_eq!(active.len(), open, "{jobs:?}");
        }
    }

    /// The database gave up after the incident and before the rest: the event comes again.
    #[tokio::test]
    async fn an_outage_that_is_handled_again_marks_its_symptoms() {
        let dir = tempfile::tempdir().unwrap();
        let mut engine = engine(&dir).await;
        engine
            .process_event(alert(EventType::CheckFailed, ago(1)))
            .await
            .unwrap();
        let mut outage = alert(EventType::CheckFailed, ago(0));
        outage.entity_id = "gw".to_string();
        outage.dedup_key = "check_failed:gw".to_string();
        let created = Incident::new(
            outage.dedup_key.clone(),
            "gw".to_string(),
            "Service".to_string(),
            IncidentSeverity::Warning,
            "gw".to_string(),
            None,
            Vec::new(),
            HashMap::new(),
            None,
        );
        engine.store.create(&created).await.unwrap();
        engine.process_event(outage).await.unwrap();
        assert_eq!(engine.store.list_active().await.unwrap().len(), 2);
        let symptoms = engine.store.symptoms().await.unwrap();
        assert_eq!(symptoms.len(), 1);
        assert_eq!(symptoms[0].labels["root_cause_entity"], "gw");
    }

    /// Somebody opened again an incident older than the last one.
    #[tokio::test]
    async fn a_recovery_ends_the_incident_that_is_open_and_not_the_last_one() {
        let dir = tempfile::tempdir().unwrap();
        let mut engine = engine(&dir).await;
        let failed = alert(EventType::CheckFailed, ago(0));
        let mut recovered = failed.clone();
        recovered.event_type = EventType::CheckCompleted;
        for _ in 0..2 {
            engine.process_event(failed.clone()).await.unwrap();
            engine.process_event(recovered.clone()).await.unwrap();
        }
        let first = engine.store.list_all(10, 0).await.unwrap().pop().unwrap();
        let reopened = engine
            .store
            .modify(&first.id, |i| i.reopen("ana".to_string(), None));
        reopened.await.unwrap().unwrap();
        // It takes what happens to its entity
        engine.process_event(failed).await.unwrap();
        assert_eq!(engine.store.list_all(10, 0).await.unwrap().len(), 2);
        engine.process_event(recovered).await.unwrap();
        assert_eq!(active(&engine).await, 0);
    }

    #[tokio::test]
    async fn only_what_opens_or_ends_an_incident_waits_for_the_database() {
        let dir = tempfile::tempdir().unwrap();
        let mut engine = engine(&dir).await;
        let kinds = [
            EventType::CheckFailed,
            EventType::TopologyChanged,
            EventType::SnmpTrap,
            EventType::CheckCompleted,
        ];
        engine.keep(kinds.map(|kind| alert(kind, ago(0))).into());
        let kept: Vec<&str> = engine
            .pending
            .iter()
            .map(|event| event.event_type.as_str())
            .collect();
        assert_eq!(kept, ["check_failed", "check_completed"]);
    }

    #[tokio::test]
    async fn an_alert_that_outlives_the_outage_has_time_to_clear() {
        // Ten minutes, or the time that the condition looks back
        for (ended, window, opened) in [(5, 0, 0), (11, 0, 1), (11, 3600, 0), (61, 3600, 1)] {
            let dir = tempfile::tempdir().unwrap();
            let mut engine = engine(&dir).await;
            for failures in 1..=3 {
                check(&engine, "gw", ago(ended + 4 - failures), failures).await;
            }
            check(&engine, "gw", ago(ended), 0).await;
            check(&engine, "gw", ago(0), 0).await;
            let alert = alert(EventType::ThresholdBreached, ago(ended + 1))
                .with_metadata("window_seconds".to_string(), window.into());
            engine.process_event(alert).await.unwrap();
            assert_eq!(active(&engine).await, opened, "ended {ended} min ago");
            let held = engine.silences.deferred().await.unwrap().len();
            assert_eq!(held, 1 - opened);
        }
    }

    #[tokio::test]
    async fn an_unconfirmed_outage_delays_an_alert_three_minutes_at_most() {
        let dir = tempfile::tempdir().unwrap();
        let mut engine = engine(&dir).await;
        check(&engine, "gw", ago(2), 1).await;
        engine
            .process_event(alert(EventType::CheckFailed, ago(2)))
            .await
            .unwrap();
        assert_eq!(active(&engine).await, 0);
        engine
            .process_event(alert(EventType::CheckFailed, ago(4)))
            .await
            .unwrap();
        assert_eq!(active(&engine).await, 1);
        assert!(engine.silences.deferred().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_old_result_of_what_it_depends_on_explains_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let mut engine = engine(&dir).await;
        // The gateway was down when its checks stopped two hours ago
        for failures in 1..=3 {
            check(&engine, "gw", ago(124 - failures), failures).await;
        }
        engine
            .process_event(alert(EventType::CheckFailed, ago(0)))
            .await
            .unwrap();
        assert_eq!(active(&engine).await, 1);
    }

    #[tokio::test]
    async fn a_result_from_the_future_does_not_end_the_outage_of_a_gateway() {
        let dir = tempfile::tempdir().unwrap();
        let mut engine = engine(&dir).await;
        for failures in 1..=3 {
            check(&engine, "gw", ago(3 - failures), failures).await;
        }
        check(&engine, "gw", ago(-180), 0).await;
        engine
            .process_event(alert(EventType::CheckFailed, ago(0)))
            .await
            .unwrap();
        assert_eq!(active(&engine).await, 0);
        assert_eq!(engine.silences.deferred().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn an_outage_from_the_future_explains_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let mut engine = engine(&dir).await;
        // With the clock ahead the gateway failed and came back, and `web` worked
        check(&engine, "gw", ago(-179), 3).await;
        check(&engine, "gw", ago(-180), 0).await;
        check(&engine, "web", ago(-180), 0).await;
        check(&engine, "gw", ago(0), 0).await;
        engine
            .process_event(alert(EventType::CheckFailed, ago(0)))
            .await
            .unwrap();
        assert_eq!(active(&engine).await, 1);
    }

    #[tokio::test]
    async fn a_result_from_the_future_does_not_say_what_a_gateway_can_break() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine(&dir).await;
        let web = ["web".to_string()];
        let can_break = async || {
            engine
                .store
                .can_break("gw", &web, Utc::now())
                .await
                .unwrap()
        };
        // `web` works, with the gateway failing for longer
        for minutes in [20, 10, 0] {
            check(&engine, "gw", ago(minutes), 3).await;
        }
        check(&engine, "web", ago(1), 0).await;
        assert!(!can_break().await);
        check(&engine, "gw", ago(-180), 0).await;
        assert!(!can_break().await, "the gateway has not worked since then");
        sqlx::query("DELETE FROM check_results WHERE entity_id = 'web'")
            .execute(&engine.store.pool)
            .await
            .unwrap();
        check(&engine, "web", ago(-180), 0).await;
        assert!(can_break().await, "nothing says that `web` works");
    }

    #[tokio::test]
    async fn a_clock_that_was_ahead_at_the_start_holds_nothing_back() {
        let dir = tempfile::tempdir().unwrap();
        let mut engine = engine(&dir).await;
        // Two hours, until something put it right
        engine.started_at = ago(-120);
        engine
            .process_event(alert(EventType::CheckFailed, ago(0)))
            .await
            .unwrap();
        assert_eq!(active(&engine).await, 1);
    }

    #[tokio::test]
    async fn the_incident_of_a_deferred_alert_tells_what_fails_now() {
        let dir = tempfile::tempdir().unwrap();
        let mut engine = engine(&dir).await;
        for (minutes, error) in [(9, "at first"), (1, "now"), (-180, "with the clock ahead")] {
            check(&engine, "web", ago(minutes), 3).await;
            sqlx::query("UPDATE check_results SET error = ? WHERE error IS NULL")
                .bind(error)
                .execute(&engine.store.pool)
                .await
                .unwrap();
        }
        engine
            .silences
            .defer_event(&alert(EventType::CheckFailed, ago(9)), "Service")
            .await
            .unwrap();
        engine.process_deferred().await.unwrap();
        let incident = &engine.store.list_active().await.unwrap()[0];
        assert_eq!(incident.description.as_deref(), Some("icmp x: now"));
    }

    #[tokio::test]
    async fn the_deferred_failure_of_a_check_that_no_longer_runs_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let mut engine = engine(&dir).await;
        for failures in 1..=3 {
            check(&engine, "gw", ago(4 - failures), failures).await;
        }
        // The clock was ahead for a while: this is not of now
        check(&engine, "web", ago(-180), 3).await;
        engine
            .silences
            .defer_event(&alert(EventType::CheckFailed, ago(2)), "Service")
            .await
            .unwrap();
        engine.process_deferred().await.unwrap();
        assert!(engine.silences.deferred().await.unwrap().is_empty());
        assert_eq!(active(&engine).await, 0);

        // After a restart it takes a day without results to say so
        engine.started_at = ago(1);
        engine
            .silences
            .defer_event(&alert(EventType::CheckFailed, ago(2)), "Service")
            .await
            .unwrap();
        engine.process_deferred().await.unwrap();
        assert_eq!(engine.silences.deferred().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_burst_is_taken_from_the_bus_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let mut engine = engine(&dir).await;
        let bus = crate::events::EventBus::with_capacity(4);
        engine.event_bus = bus.subscribe();
        for _ in 0..6 {
            bus.emit(alert(EventType::CheckFailed, ago(0)))
                .await
                .unwrap();
        }
        // Two were lost before the engine looked, and what is left still arrives
        assert_eq!(engine.next_events().await.unwrap().len(), 4);
        bus.emit(alert(EventType::CheckFailed, ago(0)))
            .await
            .unwrap();
        drop(bus);
        assert_eq!(engine.next_events().await.unwrap().len(), 1);
        assert!(engine.next_events().await.is_none());
    }

    #[tokio::test]
    async fn a_burst_sees_the_outage_that_one_of_its_events_announces() {
        let dir = tempfile::tempdir().unwrap();
        let mut engine = engine(&dir).await;
        engine.failures_threshold = 1;
        let mut situation = Some(engine.situation().await.unwrap());
        // Read before the gateway failed: on its own it would let the alert of `web` through
        check(&engine, "gw", ago(0), 1).await;
        let mut gateway = alert(EventType::CheckFailed, ago(0));
        gateway.entity_id = "gw".to_string();
        gateway.dedup_key = "check_failed:gw".to_string();
        engine.handle_event(gateway, &mut situation).await.unwrap();
        engine
            .handle_event(alert(EventType::CheckFailed, ago(0)), &mut situation)
            .await
            .unwrap();
        assert_eq!(active(&engine).await, 0);
        assert_eq!(engine.silences.deferred().await.unwrap().len(), 1);
    }

    #[test]
    fn a_long_list_of_dependents_is_cut() {
        let check = CheckEvidence {
            target: "10.0.0.1".to_string(),
            protocol: "icmp".to_string(),
            success: false,
            latency_ms: None,
            error: None,
        };
        assert_eq!(describe_failure(&check, &[]), "icmp 10.0.0.1: check failed");
        let many: Vec<String> = (1..=7).map(|n| format!("s{n}")).collect();
        assert_eq!(
            describe_failure(&check, &many),
            "icmp 10.0.0.1: check failed. Needed by s1, s2, s3, s4, s5 and 2 more"
        );
    }
}
