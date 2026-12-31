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
use crate::silences::SilenceStore;
use crate::storage::alert_announced;
use crate::unwatched::Checked;
use chrono::{DateTime, Duration, Utc};
use futures::TryStreamExt;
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

/// Burn rates of a fast and a slow burn. The default ones are those of the multi-window alerts
/// of the Google SRE workbook, for targets of 99 % or more.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct BurnThresholds {
    pub fast: f64,
    pub slow: f64,
}

impl Default for BurnThresholds {
    fn default() -> Self {
        Self {
            fast: 14.4,
            slow: 6.0,
        }
    }
}

impl BurnThresholds {
    /// `whose`: where they are in the configuration.
    pub fn validate(&self, whose: &str) -> Result<(), SloError> {
        if self.fast.is_finite() && self.slow > 0.0 && self.fast >= self.slow {
            return Ok(());
        }
        Err(SloError::Invalid(format!(
            "{whose}: fast_burn_rate ({}) must be at least slow_burn_rate ({}), and both greater \
             than 0",
            self.fast, self.slow
        )))
    }
}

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
pub fn classify_burn(short: f64, long: f64, thresholds: &BurnThresholds) -> BurnStatus {
    // With everything failing and a target of 99 % it comes out as 99.99999999999991, and an
    // alert at 100 has to fire
    let both = short.min(long) * (1.0 + 1e-9);
    if both >= thresholds.fast {
        BurnStatus::FastBurn
    } else if both >= thresholds.slow {
        BurnStatus::SlowBurn
    } else {
        BurnStatus::Ok
    }
}

/// Failed checks that make a trend. When there are few in a window, as after installing netwatch,
/// a single one that fails is already dozens of times too fast.
const MIN_FAILURES: u64 = 3;

/// How fast the error budget is being consumed, seen in an hour and in six.
#[derive(Debug, Clone, Copy)]
pub struct Burn {
    pub status: BurnStatus,
    pub short: f64,
    pub long: f64,
}

/// `None` if one of the two windows has no checks.
pub fn burn(short: &SloReport, long: &SloReport, thresholds: &BurnThresholds) -> Option<Burn> {
    let failed = long.total_checks.saturating_sub(long.successful_checks);
    let short = short.error_budget?.consumed_ratio;
    let long = long.error_budget?.consumed_ratio;
    let status = match failed < MIN_FAILURES {
        true => BurnStatus::Ok,
        false => classify_burn(short, long, thresholds),
    };
    Some(Burn {
        status,
        short,
        long,
    })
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
    /// Latency of the successful checks counted in the window (`None` without samples).
    pub latency_ms: Option<LatencyPercentiles>,
    /// Mean packet loss (%) of the counted checks that measured it (ICMP bursts).
    pub packet_loss_pct: Option<f64>,
    /// Mean jitter (ms) of the counted checks that measured it (ICMP bursts).
    pub jitter_ms: Option<f64>,
}

/// Percentiles of raw latency samples (linear interpolation between closest ranks,
/// like SQL `percentile_cont`), never averages of percentiles.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct LatencyPercentiles {
    pub samples: u64,
    pub p50: f64,
    pub p95: f64,
    pub p99: f64,
}

/// `percentile_cont` over `sorted` (ascending) for `p` in 0..=100.
pub fn percentile_cont(sorted: &[f64], p: f64) -> Option<f64> {
    let last = sorted.len().checked_sub(1)?;
    let rank = (p.clamp(0.0, 100.0) / 100.0) * last as f64;
    let (lower, upper) = (rank.floor() as usize, rank.ceil() as usize);
    let fraction = rank - lower as f64;
    Some(sorted[lower] + (sorted[upper] - sorted[lower]) * fraction)
}

fn latency_percentiles(mut values: Vec<f64>) -> Option<LatencyPercentiles> {
    values.sort_by(f64::total_cmp);
    Some(LatencyPercentiles {
        samples: values.len() as u64,
        p50: percentile_cont(&values, 50.0)?,
        p95: percentile_cont(&values, 95.0)?,
        p99: percentile_cont(&values, 99.0)?,
    })
}

fn mean(values: &[f64]) -> Option<f64> {
    (!values.is_empty()).then(|| values.iter().sum::<f64>() / values.len() as f64)
}

/// Parameters for [`compute_slo`].
pub struct SloQuery<'a> {
    pub entity_id: &'a str,
    /// Of two things with the same id, such as a check and an SNMP target, which one. If it has
    /// no results, both count: until 2026-12-31 the type of an objective was only that of its
    /// incident, and it may not be the one of its results.
    pub entity_type: Option<&'a str>,
    pub protocol: Option<&'a str>,
    pub target: f64,
    pub window: Duration,
    pub now: DateTime<Utc>,
    pub exclude_maintenance: bool,
    /// Addresses and tags of configured entities, for `subnet`/`tag` silences
    pub labels: Option<&'a crate::silences::EntityLabels>,
}

/// What the results counted so far say.
#[derive(Default)]
struct Tally {
    total: u64,
    ok: u64,
    excluded: u64,
    latencies: Vec<f64>,
    losses: Vec<f64>,
    jitters: Vec<f64>,
}

pub async fn compute_slo(pool: &SqlitePool, q: SloQuery<'_>) -> Result<SloReport, SloError> {
    // Validate the target up front, even if there is no data.
    error_budget(q.target, 1.0)?;
    let start = q.now - q.window;

    let windows = if q.exclude_maintenance {
        SilenceStore::new(pool.clone())
            .list_overlapping(start, q.now)
            .await?
    } else {
        Vec::new()
    };

    // The dates are text in UTC, which sorts like the times up to the second; the rest is below
    let first = start.format("%Y-%m-%dT%H:%M:%S").to_string();
    type Row = (
        String,
        String,
        bool,
        String,
        Option<i64>,
        Option<f64>,
        Option<f64>,
    );
    // One by one: a month can have a lot of them
    let mut rows = sqlx::query_as::<_, Row>(
        "SELECT entity_type, observed_at, success, protocol, latency_ms, packet_loss_pct, \
         jitter_ms FROM check_results WHERE entity_id = ? AND observed_at >= ?",
    )
    .bind(q.entity_id)
    .bind(&first)
    .fetch(pool);

    let (mut asked, mut others) = (Tally::default(), Tally::default());
    while let Some(row) = rows.try_next().await? {
        let (entity_type, observed_at, success, protocol, latency_ms, loss, jitter) = row;
        if q.protocol.is_some_and(|p| p != protocol) {
            continue;
        }
        let Ok(at) = observed_at.parse::<DateTime<Utc>>() else {
            continue;
        };
        if at < start || at > q.now {
            continue;
        }
        let is_asked = q
            .entity_type
            .is_none_or(|asked| asked.eq_ignore_ascii_case(&entity_type));
        let tally = if is_asked { &mut asked } else { &mut others };
        if q.exclude_maintenance && !windows.is_empty() && {
            let target = q.labels.map_or_else(
                || crate::silences::SilenceTarget::new(q.entity_id, &entity_type),
                |labels| labels.target(q.entity_id, &entity_type),
            );
            windows
                .iter()
                .filter(|s| s.matches_target(&target))
                .any(|s| s.covers(at))
        } {
            tally.excluded += 1;
            continue;
        }
        tally.total += 1;
        if success {
            tally.ok += 1;
            if let Some(ms) = latency_ms {
                tally.latencies.push(ms as f64);
            }
        }
        tally.losses.extend(loss);
        tally.jitters.extend(jitter);
    }
    let tally = match asked.total + asked.excluded {
        0 => others,
        _ => asked,
    };

    let avail = availability(tally.ok, tally.total);
    let budget = avail.map(|a| error_budget(q.target, a)).transpose()?;
    Ok(SloReport {
        entity_id: q.entity_id.to_string(),
        window_start: start,
        window_end: q.now,
        total_checks: tally.total,
        successful_checks: tally.ok,
        excluded_maintenance_checks: tally.excluded,
        status: if tally.total == 0 { "no_data" } else { "ok" },
        availability: avail,
        error_budget: budget,
        latency_ms: latency_percentiles(tally.latencies),
        packet_loss_pct: mean(&tally.losses),
        jitter_ms: mean(&tally.jitters),
    })
}

/// One SLO objective to watch for burn-rate alerts (config section `slo.objectives`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SloObjective {
    pub entity_id: String,
    /// `device`, `service`, `interface` or `gateway`. Without it, everything with its id counts,
    /// and its incident is of a `device`.
    #[serde(default)]
    pub entity_type: Option<String>,
    #[serde(default)]
    pub protocol: Option<String>,
    /// Target availability as a percentage, e.g. 99.9
    pub target: f64,
    /// Instead of the ones of the section
    #[serde(default)]
    pub fast_burn_rate: Option<f64>,
    #[serde(default)]
    pub slow_burn_rate: Option<f64>,
}

impl SloObjective {
    pub fn validate(&self) -> Result<(), SloError> {
        if self.entity_id.trim().is_empty() {
            return Err(SloError::Invalid("slo objective needs an entity_id".into()));
        }
        let entity_type = self.entity_type.as_deref();
        if !matches!(
            entity_type,
            None | Some("device" | "service" | "interface" | "gateway")
        ) {
            return Err(SloError::Invalid(format!(
                "slo objective {}: entity_type must be device, service, interface or gateway",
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

    /// Its own burn rates or, for what it does not say, those of the section.
    pub fn thresholds(&self, section: BurnThresholds) -> BurnThresholds {
        BurnThresholds {
            fast: self.fast_burn_rate.unwrap_or(section.fast),
            slow: self.slow_burn_rate.unwrap_or(section.slow),
        }
    }

    /// What to ask the results of a window, to judge it. Planned work is not a failure.
    pub fn query<'a>(
        &'a self,
        window: Duration,
        now: DateTime<Utc>,
        labels: &'a crate::silences::EntityLabels,
    ) -> SloQuery<'a> {
        SloQuery {
            entity_id: &self.entity_id,
            entity_type: self.entity_type.as_deref(),
            protocol: self.protocol.as_deref(),
            target: self.target / 100.0,
            window,
            now,
            exclude_maintenance: true,
            labels: Some(labels),
        }
    }

    /// The burn rate when everything fails: it cannot be higher.
    pub fn highest_burn_rate(&self) -> f64 {
        100.0 / (100.0 - self.target)
    }

    pub(crate) fn key(&self) -> String {
        format!(
            "slo_burn:{}:{}",
            self.entity_id,
            self.protocol.as_deref().unwrap_or("any")
        )
    }

    fn entity(&self) -> EntityType {
        match self.entity_type.as_deref() {
            Some("service") => EntityType::Service,
            Some("interface") => EntityType::Interface,
            Some("gateway") => EntityType::Gateway,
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
    labels: crate::silences::EntityLabels,
    thresholds: BurnThresholds,
    /// What the server checks, if it is known.
    checked: Option<Checked>,
}

impl SloMonitor {
    pub fn new(pool: SqlitePool, bus: Arc<EventBus>) -> Self {
        Self {
            pool,
            bus,
            last: HashMap::new(),
            labels: crate::silences::EntityLabels::default(),
            thresholds: BurnThresholds::default(),
            checked: None,
        }
    }

    /// For the objectives without their own.
    pub fn with_thresholds(mut self, thresholds: BurnThresholds) -> Self {
        self.thresholds = thresholds;
        self
    }

    /// Addresses and tags of configured entities, for `subnet`/`tag` silences.
    pub fn with_labels(mut self, labels: crate::silences::EntityLabels) -> Self {
        self.labels = labels;
        self
    }

    /// What the server checks: an objective of anything else is not evaluated. The results of
    /// before could still announce it, and there would be no more to end it.
    pub fn with_checked(mut self, checked: Checked) -> Self {
        self.checked = Some(checked);
        self
    }

    pub async fn evaluate(
        &mut self,
        objectives: &[SloObjective],
        now: DateTime<Utc>,
    ) -> Result<(), SloError> {
        let mut tally: HashMap<&'static str, i64> = HashMap::new();
        for obj in objectives {
            let key = obj.key();
            let has = |checked: &Checked| checked.has(&obj.entity_id, obj.protocol.as_deref());
            if !self.checked.as_ref().is_none_or(has) {
                *tally.entry("no_data").or_default() += 1;
                // Its alert has been ended (`unwatched`), and it could come back
                self.last.remove(&key);
                continue;
            }
            let run = |window| compute_slo(&self.pool, obj.query(window, now, &self.labels));
            let short = run(Duration::hours(1)).await?;
            let long = run(Duration::hours(6)).await?;
            let Some(burn) = burn(&short, &long, &obj.thresholds(self.thresholds)) else {
                // No data in a window: neither fire nor recover on silence of the collector.
                *tally.entry("no_data").or_default() += 1;
                continue;
            };
            let status = burn.status;
            *tally.entry(status.as_str()).or_default() += 1;
            let previous = match self.last.get(&key) {
                Some(p) => *p,
                // After a restart, recover only what had been announced before it.
                None if status == BurnStatus::Ok
                    && alert_announced(&self.pool, &key)
                        .await
                        .map_err(|e| SloError::Invalid(e.to_string()))? =>
                {
                    BurnStatus::SlowBurn
                }
                None => BurnStatus::Ok,
            };
            if status != previous {
                let event = self.build_event(obj, burn);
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

    fn build_event(&self, obj: &SloObjective, burn: Burn) -> Event {
        let Burn {
            status,
            short,
            long,
        } = burn;
        let thresholds = obj.thresholds(self.thresholds);
        let (event_type, severity, threshold) = match status {
            BurnStatus::FastBurn => (
                EventType::ThresholdBreached,
                Severity::Critical,
                thresholds.fast,
            ),
            BurnStatus::SlowBurn => (
                EventType::ThresholdBreached,
                Severity::Warning,
                thresholds.slow,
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
        // The alert clears when the short window does
        event = event.with_metadata("window_seconds".to_string(), serde_json::json!(3600));
        event.with_metadata(
            "message".to_string(),
            serde_json::json!(format!(
                "{} ({}): error budget of the {}% objective consumed {short:.1} times as fast as \
                 allowed in 1 h and {long:.1} times in 6 h",
                obj.entity_id,
                obj.protocol.as_deref().unwrap_or("any protocol"),
                obj.target
            )),
        )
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
    fn percentile_cont_interpolates_between_ranks() {
        let v: Vec<f64> = (1..=100).map(f64::from).collect();
        assert_eq!(percentile_cont(&v, 50.0), Some(50.5));
        assert!((percentile_cont(&v, 95.0).unwrap() - 95.05).abs() < 1e-9);
        assert!((percentile_cont(&v, 99.0).unwrap() - 99.01).abs() < 1e-9);
        assert_eq!(percentile_cont(&[7.0], 99.0), Some(7.0));
        assert_eq!(percentile_cont(&[], 50.0), None);
    }

    #[test]
    fn multiwindow_burn_classification() {
        let classify = |short, long| classify_burn(short, long, &BurnThresholds::default());
        assert_eq!(classify(20.0, 15.0), BurnStatus::FastBurn);
        // Short spike already over, long window still low -> no fast burn
        assert_eq!(classify(20.0, 2.0), BurnStatus::Ok);
        assert_eq!(classify(8.0, 6.5), BurnStatus::SlowBurn);
        assert_eq!(classify(1.0, 1.0), BurnStatus::Ok);
        let tighter = BurnThresholds {
            fast: 8.0,
            slow: 2.0,
        };
        assert_eq!(classify_burn(8.0, 8.0, &tighter), BurnStatus::FastBurn);
        assert_eq!(classify_burn(8.0, 2.0, &tighter), BurnStatus::SlowBurn);
        for target in [90.0, 95.0, 96.0, 98.0, 99.0, 99.5, 99.9] {
            let highest = BurnThresholds {
                fast: (100.0_f64 / (100.0 - target)).round(),
                slow: 1.0,
            };
            let rate = burn_rate(target / 100.0, 0.0).unwrap();
            let status = classify_burn(rate, rate, &highest);
            assert_eq!(status, BurnStatus::FastBurn, "{target}: {rate}");
        }
    }
}
