use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use thiserror::Error;
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::notifications::{IncidentNotification, NotificationManager};
use crate::silences::SilenceStore;
use crate::topology::TopologyEdgeType;
use crate::topology_store::TopologyStore;

#[derive(Debug, Error)]
pub enum IncidentError {
    #[error("invalid state transition: {from:?} -> {to:?}")]
    InvalidTransition {
        from: IncidentState,
        to: IncidentState,
    },
    #[error("incident not found: {0}")]
    NotFound(String),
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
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
    // Root cause analysis fields (P4)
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
                transitions, cooldown_until, silence_until,\
                root_cause_hypothesis_id, root_cause_confirmed, root_cause_confirmed_at, root_cause_confirmed_by\
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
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
        .bind(&incident.root_cause_hypothesis_id)
        .bind(incident.root_cause_confirmed)
        .bind(incident.root_cause_confirmed_at.map(|dt| dt.to_rfc3339()))
        .bind(&incident.root_cause_confirmed_by)
        .execute(&self.pool)
        .await?;

        Ok(incident.clone())
    }

    pub async fn find_by_dedup_key(
        &self,
        dedup_key: &str,
    ) -> Result<Option<Incident>, IncidentError> {
        let row = sqlx::query_as::<_, IncidentRow>(
            "SELECT * FROM incidents WHERE dedup_key = ? ORDER BY created_at DESC LIMIT 1",
        )
        .bind(dedup_key)
        .fetch_optional(&self.pool)
        .await?;

        row.map(|r| r.to_incident()).transpose()
    }

    pub async fn find_by_id(&self, id: &str) -> Result<Option<Incident>, IncidentError> {
        let row = sqlx::query_as::<_, IncidentRow>("SELECT * FROM incidents WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;

        row.map(|r| r.to_incident()).transpose()
    }

    pub async fn update(&self, incident: &Incident) -> Result<(), IncidentError> {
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
                closed_at = ?, transitions = ?, cooldown_until = ?, silence_until = ?,
                root_cause_hypothesis_id = ?, root_cause_confirmed = ?, root_cause_confirmed_at = ?, root_cause_confirmed_by = ?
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
        .bind(&incident.root_cause_hypothesis_id)
        .bind(incident.root_cause_confirmed)
        .bind(incident.root_cause_confirmed_at.map(|dt| dt.to_rfc3339()))
        .bind(&incident.root_cause_confirmed_by)
        .bind(&incident.id)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    pub async fn list_open(&self) -> Result<Vec<Incident>, IncidentError> {
        let rows = sqlx::query_as::<_, IncidentRow>(
            "SELECT * FROM incidents WHERE state IN ('open', 'acknowledged', 'resolved') ORDER BY created_at DESC"
        )
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter().map(|r| r.to_incident()).collect()
    }

    /// Paginated listing with an optional state filter; returns (page, total matching).
    pub async fn list_filtered(
        &self,
        state: Option<&IncidentState>,
        limit: u32,
        offset: u32,
    ) -> Result<(Vec<Incident>, i64), IncidentError> {
        let limit = limit.clamp(1, 500) as i64;
        let offset = offset as i64;
        let state = state.map(|s| s.to_string());
        let total: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM incidents WHERE (?1 IS NULL OR state = ?1)")
                .bind(&state)
                .fetch_one(&self.pool)
                .await?;
        let rows = sqlx::query_as::<_, IncidentRow>(
            "SELECT * FROM incidents WHERE (?1 IS NULL OR state = ?1) \
             ORDER BY created_at DESC LIMIT ?2 OFFSET ?3",
        )
        .bind(&state)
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

    pub async fn find_by_hypothesis_id(
        &self,
        hypothesis_id: &str,
    ) -> Result<Option<Incident>, IncidentError> {
        let row = sqlx::query_as::<_, IncidentRow>(
            "SELECT * FROM incidents WHERE root_cause_hypothesis_id = ? ORDER BY created_at DESC LIMIT 1",
        )
        .bind(hypothesis_id)
        .fetch_optional(&self.pool)
        .await?;

        row.map(|r| r.to_incident()).transpose()
    }
}

/// Confirm or reject a root cause hypothesis for an incident
pub async fn confirm_root_cause(
    store: &IncidentStore,
    incident_id: &str,
    hypothesis_id: &str,
    confirmed: bool,
    actor: String,
) -> Result<(), IncidentError> {
    let mut incident = store
        .find_by_id(incident_id)
        .await?
        .ok_or_else(|| IncidentError::NotFound(incident_id.to_string()))?;

    incident.root_cause_hypothesis_id = Some(hypothesis_id.to_string());
    incident.root_cause_confirmed = confirmed;
    incident.root_cause_confirmed_at = Some(Utc::now());
    incident.root_cause_confirmed_by = Some(actor);

    store.update(&incident).await?;
    Ok(())
}

/// Dedup key of the incident a recovery event closes. `Event::new` derives the
/// default key from the event type, so a recovery (`check_completed:<entity>`)
/// never matched the incident opened by the failure (`check_failed:<entity>`) and
/// check incidents were never auto-resolved. Custom keys shared by both events (SLO
/// burn, alert rules) are used as they are.
pub fn firing_dedup_key(event: &crate::events::Event) -> String {
    use crate::events::EventType;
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

/// Notification payload of an incident (engine transitions and API actions).
pub fn notification_for(incident: &Incident) -> IncidentNotification {
    // Extract protocol from evidence if available
    let protocol = incident
        .evidence
        .first()
        .and_then(|e| e.get("protocol"))
        .and_then(|p| p.as_str())
        .unwrap_or("unknown")
        .to_string();

    IncidentNotification {
        id: incident.id.clone(),
        title: incident.title.clone(),
        severity: incident.severity.to_string().to_string(),
        entity_id: incident.entity_id.clone(),
        entity_type: incident.entity_type.clone(),
        protocol,
        description: incident.description.clone(),
        timestamp: incident.created_at,
        acknowledged_by: incident.acknowledged_by.clone(),
        acknowledged_reason: incident
            .transitions
            .iter()
            .find(|t| t.to == IncidentState::Acknowledged)
            .and_then(|t| t.reason.clone()),
        resolved_by: incident.resolved_by.clone(),
        resolved_reason: incident
            .transitions
            .iter()
            .find(|t| t.to == IncidentState::Resolved)
            .and_then(|t| t.reason.clone()),
        closed_by: incident
            .transitions
            .iter()
            .find(|t| t.to == IncidentState::Closed)
            .and_then(|t| t.actor.clone()),
        closed_reason: incident
            .transitions
            .iter()
            .find(|t| t.to == IncidentState::Closed)
            .and_then(|t| t.reason.clone()),
    }
}

/// Event bus subscriber name of the engine (label of `netwatch_eventbus_dropped_events_total`).
pub const SUBSCRIBER: &str = "incident_engine";

/// Incident Engine - consumes events from EventBus and manages incident lifecycle
pub struct IncidentEngine {
    pub store: Arc<IncidentStore>,
    event_bus: broadcast::Receiver<crate::events::Event>,
    cooldown_seconds: u64,
    topology_store: Option<Arc<TopologyStore>>,
    notification_manager: Option<Arc<NotificationManager>>,
    /// Firing events held back by a silence are kept in the store (latest per dedup_key) and
    /// re-evaluated once the silence ends, so a condition that persists still alerts.
    silence_store: Option<Arc<SilenceStore>>,
    /// Addresses and tags of configured entities, for `subnet`/`tag` silences.
    entity_labels: Arc<crate::silences::EntityLabels>,
}

impl IncidentEngine {
    pub fn new(
        store: Arc<IncidentStore>,
        event_bus: broadcast::Receiver<crate::events::Event>,
        cooldown_seconds: u64,
    ) -> Self {
        Self {
            store,
            event_bus,
            cooldown_seconds,
            topology_store: None,
            notification_manager: None,
            silence_store: None,
            entity_labels: Arc::new(crate::silences::EntityLabels::default()),
        }
    }

    /// Addresses and tags of configured entities, used to match `subnet`/`tag` silences.
    pub fn with_entity_labels(mut self, labels: Arc<crate::silences::EntityLabels>) -> Self {
        self.entity_labels = labels;
        self
    }

    /// Enable maintenance silences: matching firing events create no incident/notification.
    pub fn with_silence_store(mut self, silence_store: Arc<SilenceStore>) -> Self {
        self.silence_store = Some(silence_store);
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

    /// Set topology store for correlation logic
    pub fn with_topology_store(mut self, topology_store: Arc<TopologyStore>) -> Self {
        self.topology_store = Some(topology_store);
        self
    }

    pub async fn run(mut self) -> Result<()> {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
        loop {
            tokio::select! {
                received = self.event_bus.recv() => match received {
                    Ok(event) => {
                        if let Err(e) = self.process_event(event).await {
                            tracing::error!("Incident engine error processing event: {}", e);
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(missed)) => {
                        crate::events::record_lagged(SUBSCRIBER, missed);
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                },
                _ = tick.tick() => {
                    if let Err(e) = self.process_deferred().await {
                        tracing::error!("Incident engine error re-evaluating silenced events: {}", e);
                    }
                }
            }
        }
        Ok(())
    }

    /// Re-evaluates events held back by silences: those whose silence is over are
    /// processed now (unless a recovery arrived meanwhile); the rest stay deferred.
    pub async fn process_deferred(&mut self) -> Result<()> {
        let Some(silences) = self.silence_store.clone() else {
            return Ok(());
        };
        for event in silences.take_deferred().await? {
            self.handle_firing_event(event).await?;
        }
        Ok(())
    }

    pub async fn process_event(&mut self, event: crate::events::Event) -> Result<()> {
        use crate::events::EventType;

        match event.event_type {
            EventType::CheckFailed | EventType::ThresholdBreached | EventType::AnomalyDetected => {
                self.handle_firing_event(event).await
            }
            EventType::CheckCompleted | EventType::ThresholdRecovered => {
                self.handle_recovery_event(event).await
            }
            _ => Ok(()),
        }
    }

    async fn handle_firing_event(&mut self, event: crate::events::Event) -> Result<()> {
        use crate::events::{EventType, Severity};

        let entity_type_str = format!("{:?}", event.entity_type);
        // Topology correlation works with lowercase kinds ("gateway", "device",
        // "service"); comparing them with the Debug spelling ("Gateway") never matched.
        let kind = entity_type_str.to_lowercase();

        if let Some(silences) = &self.silence_store {
            let mut target = self
                .entity_labels
                .target(&event.entity_id, &entity_type_str);
            if let Some(check) = &event.evidence.check_result {
                target.add_address_of(&check.target);
            }
            if let Some(silence) = silences.find_active_for(&target, Utc::now()).await? {
                tracing::debug!(
                    "Silenced {} ({}) by silence {} until {}",
                    event.entity_id,
                    entity_type_str,
                    silence.id,
                    silence.expires_at
                );
                silences.defer_event(&event, &entity_type_str).await?;
                return Ok(());
            }
        }

        // Check if this entity is suppressed by an upstream root cause
        if self
            .is_suppressed_by_root_cause(&event.entity_id, &kind)
            .await?
        {
            tracing::debug!(
                "Skipping incident creation for {} ({}) - suppressed by upstream root cause",
                event.entity_id,
                entity_type_str
            );
            return Ok(());
        }

        // Only an open or acknowledged incident absorbs the event. Once it is resolved
        // or closed, a new failure opens a new incident: appending it to the resolved
        // one meant a recurring failure never alerted again.
        let active = self
            .store
            .find_by_dedup_key(&event.dedup_key)
            .await?
            .filter(|i| matches!(i.state, IncidentState::Open | IncidentState::Acknowledged));
        if let Some(mut existing) = active {
            if existing.is_in_cooldown() {
                return Ok(());
            }
            if existing.is_silenced() {
                return Ok(());
            }
            // Update existing incident with new evidence
            existing
                .evidence
                .push(serde_json::to_value(&event.evidence)?);
            existing.updated_at = Utc::now();
            existing.set_cooldown(self.cooldown_seconds);
            self.store.update(&existing).await?;
            return Ok(());
        }

        // Determine severity from event
        let severity = match event.severity {
            Severity::Info => IncidentSeverity::Info,
            Severity::Warning => IncidentSeverity::Warning,
            Severity::Critical => IncidentSeverity::Critical,
        };

        // Create new incident
        let title = match event.event_type {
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
            _ => format!("Event: {}", event.entity_id),
        };

        // Notifications show the description: for an anomaly, what was measured
        let description = match &event.evidence.anomaly {
            Some(anomaly) if !anomaly.description.is_empty() => anomaly.description.clone(),
            _ => format!("{:?}", event.event_type),
        };

        let mut incident = Incident::new(
            event.dedup_key.clone(),
            event.entity_id.clone(),
            format!("{:?}", event.entity_type),
            severity,
            title,
            Some(description),
            vec![serde_json::to_value(&event.evidence)?],
            HashMap::new(),
            event.correlation_id.clone(),
        );
        incident.set_cooldown(self.cooldown_seconds);

        self.store.create(&incident).await?;

        // Send Telegram notification for incident opened
        if let Some(ref nm) = self.notification_manager {
            let notification = self.incident_to_notification(&incident);
            if let Err(e) = nm.notify_incident_opened(&notification).await {
                tracing::error!(
                    "Failed to send Telegram notification for incident opened: {}",
                    e
                );
            }
        }

        // If this is a gateway or device failure, suppress downstream dependents
        if kind == "gateway" || kind == "device" {
            self.suppress_downstream_incidents(&event.entity_id, &kind)
                .await?;
        }

        Ok(())
    }

    async fn handle_recovery_event(&mut self, event: crate::events::Event) -> Result<()> {
        let key = firing_dedup_key(&event);
        // The condition cleared: the silenced firing event it answers is obsolete. Only
        // that one: another condition of the same entity (a different alert rule, the
        // check itself) may still be failing and must alert when the silence ends.
        if let Some(silences) = &self.silence_store {
            silences.discard_deferred(&key).await?;
        }
        if let Some(mut existing) = self.store.find_by_dedup_key(&key).await? {
            if existing.state == IncidentState::Open
                || existing.state == IncidentState::Acknowledged
            {
                existing.resolve("auto".to_string(), Some("Condition recovered".to_string()))?;
                self.store.update(&existing).await?;

                // Send Telegram notification for incident resolved
                if let Some(ref nm) = self.notification_manager {
                    let notification = self.incident_to_notification(&existing);
                    if let Err(e) = nm.notify_incident_resolved(&notification).await {
                        tracing::error!(
                            "Failed to send Telegram notification for incident resolved: {}",
                            e
                        );
                    }
                }
            }
        }
        Ok(())
    }

    /// Convert an Incident to an IncidentNotification for Telegram
    fn incident_to_notification(&self, incident: &Incident) -> IncidentNotification {
        notification_for(incident)
    }

    /// Find all downstream entities that depend on the given entity via topology
    /// Returns a list of (entity_id, entity_type) tuples that are downstream dependents
    async fn find_downstream_dependents(
        &self,
        entity_id: &str,
        entity_type: &str,
    ) -> Result<Vec<(String, String)>> {
        let Some(topology_store) = &self.topology_store else {
            return Ok(Vec::new());
        };

        let edges = topology_store.list_edges().await?;
        let mut dependents = Vec::new();

        // Find edges where the source is the failed entity and edge type indicates dependency
        // GatewayOf: gateway -> device (gateway is gateway of device)
        // DependsOn: service -> device/gateway (service depends on device/gateway)
        for edge in &edges {
            let is_downstream = match entity_type {
                "gateway" => {
                    // Gateway failed: find devices that use this gateway (GatewayOf edge from gateway to device)
                    edge.source == entity_id && edge.edge_type == TopologyEdgeType::GatewayOf
                }
                "device" => {
                    // Device failed: find services that depend on this device (DependsOn edge from service to device)
                    edge.target == entity_id && edge.edge_type == TopologyEdgeType::DependsOn
                }
                "service" => {
                    // Service failed: find services that depend on this service (DependsOn edge from service to service)
                    edge.target == entity_id && edge.edge_type == TopologyEdgeType::DependsOn
                }
                _ => false,
            };

            if is_downstream {
                // The dependent is the other end: the device a gateway serves
                // (GatewayOf gateway -> device) or the service that depends on the
                // failed entity (DependsOn service -> entity). Taking `edge.target` for
                // both marked the failed device's own incident as suppressed.
                let dependent = match edge.edge_type {
                    TopologyEdgeType::GatewayOf => &edge.target,
                    _ => &edge.source,
                };
                if let Ok(Some(node)) = topology_store.get_node(dependent).await {
                    dependents.push((node.id, format!("{:?}", node.node_type)));
                }
            }
        }

        Ok(dependents)
    }

    /// Suppress incidents for downstream dependents when a root cause is identified
    async fn suppress_downstream_incidents(
        &mut self,
        root_entity_id: &str,
        root_entity_type: &str,
    ) -> Result<()> {
        let dependents = self
            .find_downstream_dependents(root_entity_id, root_entity_type)
            .await?;

        for (dependent_id, dependent_type) in dependents {
            // Create a dedup_key that matches what would be generated for this dependent
            // We use a special correlation_id to mark these as suppressed
            let dedup_key = format!("check_failed:{}", dependent_id);

            // Check if there's already an incident for this dependent
            if let Some(mut existing) = self.store.find_by_dedup_key(&dedup_key).await? {
                // If the incident is open or acknowledged, mark it as suppressed by updating its correlation_id
                // and adding evidence that it's suppressed due to root cause
                if existing.state == IncidentState::Open
                    || existing.state == IncidentState::Acknowledged
                {
                    existing.correlation_id = Some(format!("suppressed_by:{}", root_entity_id));
                    existing
                        .labels
                        .insert("suppressed".to_string(), "true".to_string());
                    existing
                        .labels
                        .insert("root_cause_entity".to_string(), root_entity_id.to_string());
                    existing.updated_at = Utc::now();
                    self.store.update(&existing).await?;

                    tracing::info!(
                        "Suppressed incident for dependent {} ({}) due to root cause {} ({})",
                        dependent_id,
                        dependent_type,
                        root_entity_id,
                        root_entity_type
                    );
                }
            }
        }

        Ok(())
    }

    /// Check if an entity has an active root cause incident that should suppress new incidents
    async fn is_suppressed_by_root_cause(
        &self,
        entity_id: &str,
        entity_type: &str,
    ) -> Result<bool> {
        // Check if there's a gateway or device upstream that has an active incident
        let Some(topology_store) = &self.topology_store else {
            return Ok(false);
        };

        let edges = topology_store.list_edges().await?;

        // Find upstream entities (gateways/devices this entity depends on)
        for edge in &edges {
            let is_upstream = match entity_type {
                "device" => {
                    // Device depends on gateway (GatewayOf edge from gateway to device)
                    edge.target == entity_id && edge.edge_type == TopologyEdgeType::GatewayOf
                }
                "service" => {
                    // Service depends on device/gateway (DependsOn edge from service to device/gateway)
                    edge.source == entity_id && edge.edge_type == TopologyEdgeType::DependsOn
                }
                _ => false,
            };

            if is_upstream {
                // The upstream entity is the gateway (GatewayOf gateway -> device) or
                // what the service depends on (DependsOn service -> entity); the old
                // code looked up the service's own incident.
                let upstream = match edge.edge_type {
                    TopologyEdgeType::GatewayOf => &edge.source,
                    _ => &edge.target,
                };
                let upstream_dedup_key = format!("check_failed:{}", upstream);
                if let Some(upstream_incident) =
                    self.store.find_by_dedup_key(&upstream_dedup_key).await?
                {
                    if upstream_incident.state == IncidentState::Open
                        || upstream_incident.state == IncidentState::Acknowledged
                    {
                        return Ok(true);
                    }
                }
            }
        }

        Ok(false)
    }
}
