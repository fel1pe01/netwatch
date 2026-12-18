//! SLO math (Objective 1): availability, error budget and burn rate over persisted checks.
//!
//! Definitions (standard SRE formulation):
//! * availability       = successful / total checks in the window
//! * allowed failures   = 1 - target
//! * budget consumed    = (1 - availability) / (1 - target)   (>= 1.0 means budget exhausted)
//! * burn rate          = observed failure ratio / allowed failure ratio over a window
//!   (1.0 = consuming the budget exactly at the sustainable pace)
//!
//! Checks that fall inside a maintenance silence (see `silences`) can be excluded so planned
//! downtime does not count against the budget.

use crate::events::{EntityType, Event, EventBus, EventEvidence, EventType, Severity};
use crate::incidents::{IncidentState, IncidentStore};
use crate::silences::{Silence, SilenceStore};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::sync::Arc;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SloError {
    #[error("invalid parameter: {0}")]
    Invalid(String),
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
    #[error("silence error: {0}")]
    Silence(#[from] crate::silences::SilenceError),
}

/// Fast/slow burn thresholds (multi-window alerting from the Google SRE workbook).
pub const FAST_BURN_THRESHOLD: f64 = 14.4;
pub const SLOW_BURN_THRESHOLD: f64 = 6.0;

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct ErrorBudget {
    pub target: f64,
    pub availability: f64,
    /// Share of the error budget already used; may exceed 1.0.
    pub consumed_ratio: f64,
    /// `max(0, 1 - consumed_ratio)`.
    pub remaining_ratio: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BurnStatus {
    Ok,
    SlowBurn,
    FastBurn,
}

impl BurnStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            BurnStatus::Ok => "ok",
            BurnStatus::SlowBurn => "slow_burn",
            BurnStatus::FastBurn => "fast_burn",
        }
    }
}

/// `successful / total`, or `None` when there are no observations (no data is not an outage).
pub fn availability(successful: u64, total: u64) -> Option<f64> {
    (total > 0).then(|| successful as f64 / total as f64)
}

/// Error budget for a target in (0, 1), e.g. 0.999.
pub fn error_budget(target: f64, availability: f64) -> Result<ErrorBudget, SloError> {
    if !(target > 0.0 && target < 1.0) {
        return Err(SloError::Invalid(
            "target must be between 0 and 1 (exclusive), e.g. 0.999".to_string(),
        ));
    }
    let consumed = ((1.0 - availability) / (1.0 - target)).max(0.0);
    Ok(ErrorBudget {
        target,
        availability,
        consumed_ratio: consumed,
        remaining_ratio: (1.0 - consumed).max(0.0),
    })
}

/// Burn rate: how many times faster than sustainable the budget is being consumed.
pub fn burn_rate(target: f64, availability: f64) -> Result<f64, SloError> {
    Ok(error_budget(target, availability)?.consumed_ratio)
}

/// Fast burn requires both the short and long window above the fast threshold (so a brief
/// spike that already recovered does not page); slow burn likewise with the slow threshold.
pub fn classify_burn(short_window_rate: f64, long_window_rate: f64) -> BurnStatus {
    if short_window_rate >= FAST_BURN_THRESHOLD && long_window_rate >= FAST_BURN_THRESHOLD {
        BurnStatus::FastBurn
    } else if short_window_rate >= SLOW_BURN_THRESHOLD && long_window_rate >= SLOW_BURN_THRESHOLD {
        BurnStatus::SlowBurn
    } else {
        BurnStatus::Ok
    }
}

/// End of a silence's effective window: cancelling early shortens it.
fn effective_end(s: &Silence) -> DateTime<Utc> {
    s.cancelled_at.map_or(s.expires_at, |c| c.min(s.expires_at))
}

#[derive(Debug, Clone, Serialize)]
pub struct SloReport {
    pub entity_id: String,
    pub window_start: DateTime<Utc>,
    pub window_end: DateTime<Utc>,
    pub total_checks: u64,
    pub successful_checks: u64,
    pub excluded_maintenance_checks: u64,
    /// `no_data` when no checks were observed in the window.
    pub status: &'static str,
    pub availability: Option<f64>,
    pub error_budget: Option<ErrorBudget>,
}

/// Parameters for [`compute_slo`].
pub struct SloQuery<'a> {
    pub entity_id: &'a str,
    pub protocol: Option<&'a str>,
    pub target: f64,
    pub window: Duration,
    pub now: DateTime<Utc>,
    pub exclude_maintenance: bool,
}

pub async fn compute_slo(pool: &SqlitePool, q: SloQuery<'_>) -> Result<SloReport, SloError> {
    // Validate the target up front, even if there is no data.
    error_budget(q.target, 1.0)?;
    let start = q.now - q.window;

    // Coarse date-prefix filter in SQL; exact filtering happens below on parsed timestamps.
    let day_floor = (start - Duration::days(1)).format("%Y-%m-%d").to_string();
    let rows: Vec<(String, String, bool, String)> = sqlx::query_as(
        "SELECT entity_type, observed_at, success, protocol FROM check_results \
         WHERE entity_id = ? AND observed_at >= ?",
    )
    .bind(q.entity_id)
    .bind(&day_floor)
    .fetch_all(pool)
    .await?;

    let windows = if q.exclude_maintenance {
        SilenceStore::new(pool.clone())
            .list_overlapping(start, q.now)
            .await?
    } else {
        Vec::new()
    };

    let (mut total, mut ok, mut excluded) = (0u64, 0u64, 0u64);
    for (entity_type, observed_at, success, protocol) in rows {
        if q.protocol.is_some_and(|p| p != protocol) {
            continue;
        }
        let Ok(at) = observed_at.parse::<DateTime<Utc>>() else {
            continue;
        };
        if at < start || at > q.now {
            continue;
        }
        if q.exclude_maintenance
            && windows
                .iter()
                .filter(|s| s.matches(q.entity_id, &entity_type))
                .any(|s| s.starts_at <= at && at < effective_end(s))
        {
            excluded += 1;
            continue;
        }
        total += 1;
        if success {
            ok += 1;
        }
    }

    let avail = availability(ok, total);
    let budget = avail.map(|a| error_budget(q.target, a)).transpose()?;
    Ok(SloReport {
        entity_id: q.entity_id.to_string(),
        window_start: start,
        window_end: q.now,
        total_checks: total,
        successful_checks: ok,
        excluded_maintenance_checks: excluded,
        status: if total == 0 { "no_data" } else { "ok" },
        availability: avail,
        error_budget: budget,
    })
}

/// One SLO objective to watch for burn-rate alerts (config section `slo.objectives`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SloObjective {
    pub entity_id: String,
    /// `device` (default), `service` or `interface`
    #[serde(default = "default_entity_type")]
    pub entity_type: String,
    #[serde(default)]
    pub protocol: Option<String>,
    /// Target availability as a percentage, e.g. 99.9
    pub target: f64,
}

fn default_entity_type() -> String {
    "device".to_string()
}

impl SloObjective {
    pub fn validate(&self) -> Result<(), SloError> {
        if self.entity_id.trim().is_empty() {
            return Err(SloError::Invalid("slo objective needs an entity_id".into()));
        }
        if !matches!(
            self.entity_type.as_str(),
            "device" | "service" | "interface"
        ) {
            return Err(SloError::Invalid(format!(
                "slo objective {}: entity_type must be device, service or interface",
                self.entity_id
            )));
        }
        error_budget(self.target / 100.0, 1.0)
            .map(|_| ())
            .map_err(|_| {
                SloError::Invalid(format!(
                    "slo objective {}: target must be a percentage between 0 and 100 (exclusive)",
                    self.entity_id
                ))
            })
    }

    fn key(&self) -> String {
        format!(
            "slo_burn:{}:{}",
            self.entity_id,
            self.protocol.as_deref().unwrap_or("any")
        )
    }

    fn entity(&self) -> EntityType {
        match self.entity_type.as_str() {
            "service" => EntityType::Service,
            "interface" => EntityType::Interface,
            _ => EntityType::Device,
        }
    }
}

/// Watches objectives and emits `ThresholdBreached` / `ThresholdRecovered` events when the
/// burn status changes, so the incident engine, silences and notifications apply as usual.
pub struct SloMonitor {
    pool: SqlitePool,
    bus: Arc<EventBus>,
    last: HashMap<String, BurnStatus>,
}

impl SloMonitor {
    pub fn new(pool: SqlitePool, bus: Arc<EventBus>) -> Self {
        Self {
            pool,
            bus,
            last: HashMap::new(),
        }
    }

    pub async fn evaluate(
        &mut self,
        objectives: &[SloObjective],
        now: DateTime<Utc>,
    ) -> Result<(), SloError> {
        let mut tally: HashMap<&'static str, i64> = HashMap::new();
        for obj in objectives {
            let run = |window| {
                compute_slo(
                    &self.pool,
                    SloQuery {
                        entity_id: &obj.entity_id,
                        protocol: obj.protocol.as_deref(),
                        target: obj.target / 100.0,
                        window,
                        now,
                        exclude_maintenance: true,
                    },
                )
            };
            let short = run(Duration::hours(1)).await?;
            let long = run(Duration::hours(6)).await?;
            let (Some(sb), Some(lb)) = (short.error_budget, long.error_budget) else {
                // No data in a window: neither fire nor recover on silence of the collector.
                *tally.entry("no_data").or_default() += 1;
                continue;
            };
            let status = classify_burn(sb.consumed_ratio, lb.consumed_ratio);
            *tally.entry(status.as_str()).or_default() += 1;
            let key = obj.key();
            let previous = match self.last.get(&key) {
                Some(p) => *p,
                // After a restart, recover only if an incident from before it is still open.
                None if status == BurnStatus::Ok => {
                    if self.has_open_incident(&key).await? {
                        BurnStatus::SlowBurn
                    } else {
                        BurnStatus::Ok
                    }
                }
                None => BurnStatus::Ok,
            };
            if status != previous {
                let event = self.build_event(obj, status, sb.consumed_ratio, lb.consumed_ratio);
                if let Err(e) = self.bus.emit(event).await {
                    tracing::error!("Failed to emit SLO burn event: {}", e);
                    continue;
                }
            }
            self.last.insert(key, status);
        }
        let counts: Vec<(String, i64)> =
            tally.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
        crate::state_metrics::set_slo_statuses(&counts);
        Ok(())
    }

    async fn has_open_incident(&self, dedup_key: &str) -> Result<bool, SloError> {
        let found = IncidentStore::new(self.pool.clone())
            .find_by_dedup_key(dedup_key)
            .await
            .map_err(|e| SloError::Invalid(e.to_string()))?;
        Ok(found
            .is_some_and(|i| matches!(i.state, IncidentState::Open | IncidentState::Acknowledged)))
    }

    fn build_event(&self, obj: &SloObjective, status: BurnStatus, short: f64, long: f64) -> Event {
        let (event_type, severity, threshold) = match status {
            BurnStatus::FastBurn => (
                EventType::ThresholdBreached,
                Severity::Critical,
                FAST_BURN_THRESHOLD,
            ),
            BurnStatus::SlowBurn => (
                EventType::ThresholdBreached,
                Severity::Warning,
                SLOW_BURN_THRESHOLD,
            ),
            BurnStatus::Ok => (EventType::ThresholdRecovered, Severity::Info, 0.0),
        };
        let mut event = Event::new(
            event_type,
            obj.entity_id.clone(),
            obj.entity(),
            severity,
            "slo".to_string(),
            EventEvidence {
                threshold: Some(crate::events::ThresholdEvidence {
                    metric: format!("slo_burn_rate (target {}%)", obj.target),
                    value: short.min(long),
                    threshold,
                    operator: ">=".to_string(),
                }),
                raw: Some(serde_json::json!({
                    "protocol": obj.protocol,
                    "burn_rate_1h": short,
                    "burn_rate_6h": long,
                    "target_percent": obj.target,
                })),
                ..Default::default()
            },
        );
        event.dedup_key = obj.key();
        event
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn availability_handles_no_data() {
        assert_eq!(availability(0, 0), None);
        assert_eq!(availability(99, 100), Some(0.99));
    }

    #[test]
    fn budget_matches_hand_computed_values() {
        // 99.9% target allows 0.1% failures. 99.95% availability uses half the budget.
        let b = error_budget(0.999, 0.9995).unwrap();
        assert!((b.consumed_ratio - 0.5).abs() < 1e-9);
        assert!((b.remaining_ratio - 0.5).abs() < 1e-9);
        // 99% availability against 99.9% target: 10x over budget, remaining clamps to 0.
        let b = error_budget(0.999, 0.99).unwrap();
        assert!((b.consumed_ratio - 10.0).abs() < 1e-9);
        assert_eq!(b.remaining_ratio, 0.0);
        // Perfect availability consumes nothing.
        assert_eq!(error_budget(0.99, 1.0).unwrap().consumed_ratio, 0.0);
    }

    #[test]
    fn invalid_targets_are_rejected() {
        for t in [0.0, 1.0, -0.5, 1.5, f64::NAN] {
            assert!(error_budget(t, 0.99).is_err(), "{t}");
        }
    }

    #[test]
    fn burn_rate_is_failure_ratio_over_allowed() {
        // 1.44% failures against a 0.1% allowance = 14.4x
        let r = burn_rate(0.999, 1.0 - 0.0144).unwrap();
        assert!((r - 14.4).abs() < 1e-9);
    }

    #[test]
    fn multiwindow_burn_classification() {
        assert_eq!(classify_burn(20.0, 15.0), BurnStatus::FastBurn);
        // Short spike already over, long window still low -> no fast burn
        assert_eq!(classify_burn(20.0, 2.0), BurnStatus::Ok);
        assert_eq!(classify_burn(8.0, 6.5), BurnStatus::SlowBurn);
        assert_eq!(classify_burn(1.0, 1.0), BurnStatus::Ok);
    }
}
