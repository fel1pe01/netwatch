//! What every check result goes through, whoever ran the check (synthetic checks, gateways, the
//! self-check and SNMP polls): the metrics, hysteresis, the `check_results` table and the state
//! change event.
//!
//! [`StateTracker`] alone decides whether a result changes the state of an entity. The event bus
//! used to filter its decision again by comparing the result with the previous one, and the
//! failure that reaches a threshold above 1 always follows another failure: the event was
//! discarded and a check that failed for hours never opened an incident.

use crate::events::{CheckEvidence, EntityType, EventBus};
use crate::monitoring::icmp::PingQuality;
use crate::monitoring::{
    CheckPhases, HealthCheckResult, HEALTH_CHECK_FAILURES_TOTAL, HEALTH_CHECK_LATENCY_SECONDS,
    HEALTH_CHECK_TOTAL,
};
use crate::state_tracker::{EntityState, StateTracker, StateTrackerConfig, StateTransition};
use crate::storage::{
    alert_announced, load_last_check_state, outage_announced, CheckResult, CheckResultMessage,
};
use anyhow::Result;
use chrono::{DateTime, Utc};
use sqlx::SqlitePool;
use std::sync::Arc;
use tokio::sync::{mpsc, Mutex};
use uuid::Uuid;

/// Of an error, what is stored and told: a server can answer with as much text as it wants.
pub const MAX_ERROR_CHARS: usize = 1024;

/// A check that has just run.
#[derive(Debug, Clone)]
pub struct CheckOutcome {
    pub evidence: CheckEvidence,
    pub observed_at: DateTime<Utc>,
    /// ICMP bursts only.
    pub quality: Option<PingQuality>,
    /// HTTP and TLS checks only.
    pub phases: Option<CheckPhases>,
}

impl CheckOutcome {
    pub fn new(evidence: CheckEvidence, observed_at: DateTime<Utc>) -> Self {
        Self {
            evidence,
            observed_at,
            quality: None,
            phases: None,
        }
    }
}

impl From<HealthCheckResult> for CheckOutcome {
    fn from(result: HealthCheckResult) -> Self {
        Self::new(
            CheckEvidence {
                target: result.target,
                protocol: result.protocol,
                success: result.success,
                latency_ms: result.latency_ms,
                error: result.error,
            },
            result.observed_at,
        )
    }
}

/// Counts a check in the `netwatch_health_check*` metrics.
fn count(check: &CheckEvidence) {
    let protocol = &[check.protocol.as_str()];
    HEALTH_CHECK_TOTAL.with_label_values(protocol).inc();
    if !check.success {
        HEALTH_CHECK_FAILURES_TOTAL
            .with_label_values(protocol)
            .inc();
    }
    if let Some(latency) = check.latency_ms {
        HEALTH_CHECK_LATENCY_SECONDS
            .with_label_values(protocol)
            .observe(latency as f64 / 1000.0);
    }
}

/// Keeps the state of the checked entities, stores each result and announces the changes.
pub struct CheckRecorder {
    tracker: Mutex<StateTracker>,
    check_result_tx: mpsc::Sender<CheckResultMessage>,
    event_bus: Arc<EventBus>,
}

impl CheckRecorder {
    pub fn new(
        thresholds: StateTrackerConfig,
        check_result_tx: mpsc::Sender<CheckResultMessage>,
        event_bus: Arc<EventBus>,
    ) -> Self {
        Self {
            tracker: Mutex::new(StateTracker::new(thresholds)),
            check_result_tx,
            event_bus,
        }
    }

    /// Takes up the state of an entity where the previous run of the process left it: an outage
    /// that already has its incident is not announced again, and one that never got it is
    /// announced by the next failed check.
    pub async fn restore(
        &self,
        pool: &SqlitePool,
        entity_id: &str,
        entity_type: &EntityType,
    ) -> Result<()> {
        let type_name = format!("{:?}", entity_type);
        let last = load_last_check_state(pool, entity_id, &type_name).await?;
        let announced = match last {
            Some(_) => outage_announced(pool, entity_id, &type_name).await?,
            // Its results are gone, or from when the clock was ahead. An incident that is still
            // open has to end when it answers
            None => alert_announced(pool, &format!("check_failed:{entity_id}")).await?,
        };
        if last.is_none() && !announced {
            return Ok(());
        }
        let (failures, successes) = last.map_or((0, 0), |(_, down, up)| (down, up));
        self.tracker.lock().await.load_state(EntityState::from_db(
            entity_id.to_string(),
            type_name,
            last.map(|(success, ..)| success),
            failures,
            successes,
            announced,
        ));
        Ok(())
    }

    /// Counts the result of a check, stores it and, if it changes the state of the entity,
    /// announces it.
    pub async fn record(
        &self,
        entity_id: &str,
        entity_type: &EntityType,
        outcome: CheckOutcome,
    ) -> StateTransition {
        let type_name = format!("{:?}", entity_type);
        let CheckOutcome {
            mut evidence,
            observed_at,
            quality,
            phases,
        } = outcome;
        // It may carry what the other end said
        evidence.error = evidence
            .error
            .map(|error| error.chars().take(MAX_ERROR_CHARS).collect());
        count(&evidence);
        let transition =
            self.tracker
                .lock()
                .await
                .process_check(evidence.clone(), entity_id, &type_name);

        let result = CheckResult {
            id: Uuid::new_v4().to_string(),
            entity_id: entity_id.to_string(),
            entity_type: type_name,
            target: evidence.target.clone(),
            protocol: evidence.protocol.clone(),
            success: evidence.success,
            latency_ms: evidence.latency_ms,
            error: evidence.error.clone(),
            consecutive_failures: transition.consecutive_failures,
            consecutive_successes: transition.consecutive_successes,
            last_state_change: transition.should_emit_event,
            previous_state: transition.previous_state,
            packet_loss_pct: quality.as_ref().map(|q| q.packet_loss_percent),
            jitter_ms: quality.as_ref().and_then(|q| q.jitter_ms),
            phases,
            observed_at,
            created_at: Utc::now(),
        };
        if let Err(e) = self
            .check_result_tx
            .send(CheckResultMessage::WriteCheckResult(result))
            .await
        {
            tracing::error!("Failed to send check result to writer: {}", e);
        }

        if transition.should_emit_event {
            if let Err(e) = self
                .event_bus
                .emit_check_state_change(entity_id.to_string(), entity_type.clone(), evidence)
                .await
            {
                tracing::error!("Failed to emit check state change event: {}", e);
            }
        }
        transition
    }
}
