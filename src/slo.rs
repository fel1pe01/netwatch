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

use crate::silences::{Silence, SilenceStore};
use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use sqlx::SqlitePool;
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
