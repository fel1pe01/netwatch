//! Capacity trend per interface from SNMP history (Objective 14): hourly utilization is fitted
//! with a least-squares line and the time to reach a threshold is reported with a confidence
//! interval derived from the standard error of the slope.

use anyhow::Result;
use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use sqlx::SqlitePool;
use std::collections::BTreeMap;

/// Minimum hourly buckets (a day) before a trend is reported.
pub const MIN_BUCKETS: usize = 24;
/// 95 % two-sided normal quantile (a normal approximation; reliable above ~30 buckets).
const Z95: f64 = 1.96;
const SECS_PER_DAY: f64 = 86_400.0;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Fit {
    pub n: usize,
    /// Utilization change per day, in percentage points
    pub slope_per_day: f64,
    pub intercept: f64,
    pub r2: f64,
    /// Standard error of the slope (percentage points per day)
    pub slope_se_per_day: f64,
}

/// Least squares on `(days, pct)`. `None` for fewer than 3 points or no spread in x.
pub fn linear_fit(points: &[(f64, f64)]) -> Option<Fit> {
    let n = points.len();
    if n < 3 {
        return None;
    }
    let nf = n as f64;
    let mx = points.iter().map(|p| p.0).sum::<f64>() / nf;
    let my = points.iter().map(|p| p.1).sum::<f64>() / nf;
    let sxx: f64 = points.iter().map(|p| (p.0 - mx).powi(2)).sum();
    if sxx <= f64::EPSILON {
        return None;
    }
    let sxy: f64 = points.iter().map(|p| (p.0 - mx) * (p.1 - my)).sum();
    let slope = sxy / sxx;
    let intercept = my - slope * mx;
    let ss_res: f64 = points
        .iter()
        .map(|p| (p.1 - (intercept + slope * p.0)).powi(2))
        .sum();
    let ss_tot: f64 = points.iter().map(|p| (p.1 - my).powi(2)).sum();
    let r2 = if ss_tot <= f64::EPSILON {
        1.0
    } else {
        1.0 - ss_res / ss_tot
    };
    let se = (ss_res / (nf - 2.0) / sxx).sqrt();
    Some(Fit {
        n,
        slope_per_day: slope,
        intercept,
        r2,
        slope_se_per_day: se,
    })
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct TimeToThreshold {
    /// Days until the fitted line reaches the threshold; `None` if the trend never gets there
    pub days: Option<f64>,
    /// 95 % interval from the slope's confidence bounds. `high` is `None` when the slowest
    /// plausible slope is not positive (the threshold may never be reached)
    pub days_low: Option<f64>,
    pub days_high: Option<f64>,
}

/// Days from `now_day` until the line reaches `threshold` (percent).
pub fn time_to_threshold(fit: &Fit, now_day: f64, threshold: f64) -> TimeToThreshold {
    let current = fit.intercept + fit.slope_per_day * now_day;
    let days_with = |slope: f64| -> Option<f64> {
        if slope <= 0.0 {
            return None;
        }
        Some(((threshold - current) / slope).max(0.0))
    };
    let margin = Z95 * fit.slope_se_per_day;
    TimeToThreshold {
        days: days_with(fit.slope_per_day),
        days_low: days_with(fit.slope_per_day + margin),
        days_high: days_with(fit.slope_per_day - margin),
    }
}

/// Trend of one utilization series (`(days before now, percent)` hourly points) against a
/// threshold. Shared by interfaces and SNMP device CPU/memory.
#[derive(Debug, Clone, Serialize)]
pub struct Assessment {
    /// `ok`, `growing`, `saturated` or `insufficient_data` (fewer than [`MIN_BUCKETS`] points)
    pub status: &'static str,
    pub buckets: usize,
    /// Fitted value right now (percent)
    pub current_pct: Option<f64>,
    pub fit: Option<Fit>,
    pub time_to_threshold: Option<TimeToThreshold>,
    pub headroom_pct: Option<f64>,
}

impl Assessment {
    /// Sort key, most urgent first: saturated, then the fewest days to the threshold.
    pub fn urgency(&self) -> f64 {
        match self.status {
            "saturated" => -1.0,
            _ => self
                .time_to_threshold
                .as_ref()
                .and_then(|t| t.days)
                .unwrap_or(f64::MAX),
        }
    }
}

/// Fits the points (x = 0 is now) and judges them against `threshold_pct`.
pub fn assess(points: &[(f64, f64)], threshold_pct: f64) -> Assessment {
    let buckets = points.len();
    let fit = if buckets >= MIN_BUCKETS {
        linear_fit(points)
    } else {
        None
    };
    let Some(f) = fit else {
        return Assessment {
            status: "insufficient_data",
            buckets,
            current_pct: None,
            fit: None,
            time_to_threshold: None,
            headroom_pct: None,
        };
    };
    let current = f.intercept;
    let ttt = time_to_threshold(&f, 0.0, threshold_pct);
    let status = if current >= threshold_pct {
        "saturated"
    } else if f.slope_per_day > 0.0 && ttt.days.is_some() {
        "growing"
    } else {
        "ok"
    };
    Assessment {
        status,
        buckets,
        current_pct: Some(current),
        fit: Some(f),
        time_to_threshold: Some(ttt),
        headroom_pct: Some(threshold_pct - current),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct InterfaceCapacity {
    pub target_id: String,
    pub device_name: Option<String>,
    pub if_index: i64,
    pub if_name: Option<String>,
    pub speed_bps: i64,
    /// `ok`, `growing`, `saturated` or `insufficient_data`
    pub status: &'static str,
    pub buckets: usize,
    /// Fitted utilization right now (percent of speed, busier direction)
    pub current_utilization_pct: Option<f64>,
    pub fit: Option<Fit>,
    pub threshold_pct: f64,
    pub time_to_threshold: Option<TimeToThreshold>,
    pub headroom_pct: Option<f64>,
}

#[derive(sqlx::FromRow)]
struct Bucket {
    target_id: String,
    if_index: i64,
    hour: i64,
    peak_bps: f64,
    if_name: Option<String>,
    speed_bps: Option<i64>,
    sys_name: Option<String>,
}

pub async fn interface_capacity(
    pool: &SqlitePool,
    now: DateTime<Utc>,
    window: Duration,
    threshold_pct: f64,
    target_id: Option<&str>,
) -> Result<Vec<InterfaceCapacity>> {
    let since = (now - window).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    // Hourly average of the busier direction; interfaces with an unknown speed cannot be judged
    let rows = sqlx::query_as::<_, Bucket>(
        "SELECT h.target_id, h.if_index, CAST(strftime('%s', h.observed_at) AS INTEGER) / 3600 AS hour, \
                AVG(MAX(h.in_bps, h.out_bps)) AS peak_bps, i.if_name, i.speed_bps, d.sys_name \
         FROM snmp_interface_history h \
         JOIN snmp_interfaces i ON i.target_id = h.target_id AND i.if_index = h.if_index \
         LEFT JOIN snmp_devices d ON d.target_id = h.target_id \
         WHERE h.observed_at >= ?1 AND i.speed_bps > 0 AND (?2 IS NULL OR h.target_id = ?2) \
         GROUP BY h.target_id, h.if_index, hour ORDER BY h.target_id, h.if_index, hour",
    )
    .bind(&since)
    .bind(target_id)
    .fetch_all(pool)
    .await?;

    type Group = (Vec<(f64, f64)>, Option<String>, i64, Option<String>);
    let mut groups: BTreeMap<(String, i64), Group> = BTreeMap::new();
    let origin = now.timestamp() as f64;
    for b in rows {
        let speed = b.speed_bps.unwrap_or(0);
        if speed <= 0 {
            continue;
        }
        let day = (b.hour as f64 * 3600.0 - origin) / SECS_PER_DAY; // <= 0: days before now
        let pct = b.peak_bps / speed as f64 * 100.0;
        groups
            .entry((b.target_id, b.if_index))
            .or_insert_with(|| (Vec::new(), b.if_name.clone(), speed, b.sys_name.clone()))
            .0
            .push((day, pct));
    }

    let mut out: Vec<(f64, InterfaceCapacity)> = Vec::new();
    for ((target_id, if_index), (points, if_name, speed, device_name)) in groups {
        let a = assess(&points, threshold_pct);
        out.push((
            a.urgency(),
            InterfaceCapacity {
                target_id,
                device_name,
                if_index,
                if_name,
                speed_bps: speed,
                status: a.status,
                buckets: a.buckets,
                current_utilization_pct: a.current_pct,
                fit: a.fit,
                threshold_pct,
                time_to_threshold: a.time_to_threshold,
                headroom_pct: a.headroom_pct,
            },
        ));
    }
    // Most constrained first: saturated, then soonest to the threshold, then insufficient/ok
    out.sort_by(|a, b| a.0.total_cmp(&b.0));
    Ok(out.into_iter().map(|(_, c)| c).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_line_has_zero_error_and_exact_time() {
        // 20 % today growing 1 %/day, sampled over the last 14 days
        let pts: Vec<_> = (0..14 * 24)
            .map(|h| {
                let d = -(h as f64) / 24.0;
                (d, 20.0 + d)
            })
            .collect();
        let fit = linear_fit(&pts).unwrap();
        assert!((fit.slope_per_day - 1.0).abs() < 1e-9);
        assert!((fit.intercept - 20.0).abs() < 1e-9);
        assert!(fit.r2 > 0.999_999);
        assert!(fit.slope_se_per_day < 1e-9);
        let t = time_to_threshold(&fit, 0.0, 80.0);
        assert!((t.days.unwrap() - 60.0).abs() < 1e-6);
        assert!((t.days_low.unwrap() - 60.0).abs() < 1e-3);
        assert!((t.days_high.unwrap() - 60.0).abs() < 1e-3);
    }

    #[test]
    fn noise_widens_the_interval_around_the_true_value() {
        // Deterministic pseudo-noise (+-5 points) on a 1 %/day trend
        let pts: Vec<_> = (0..14 * 24)
            .map(|h| {
                let d = -(h as f64) / 24.0;
                let noise = ((h * 7919) % 11) as f64 - 5.0;
                (d, 20.0 + d + noise)
            })
            .collect();
        let fit = linear_fit(&pts).unwrap();
        let t = time_to_threshold(&fit, 0.0, 80.0);
        let (lo, hi) = (t.days_low.unwrap(), t.days_high.unwrap());
        assert!(lo < t.days.unwrap() && t.days.unwrap() < hi);
        // the true answer is ~60 days; the interval must contain it
        assert!(lo <= 60.0 && 60.0 <= hi, "{lo} {hi}");
        assert!(hi - lo > 1.0, "noisy data must give a visible interval");
    }

    #[test]
    fn flat_or_falling_trend_never_saturates() {
        let flat: Vec<_> = (0..48).map(|h| (-(h as f64) / 24.0, 30.0)).collect();
        let fit = linear_fit(&flat).unwrap();
        assert_eq!(time_to_threshold(&fit, 0.0, 80.0).days, None);
        let falling: Vec<_> = (0..48)
            .map(|h| (h as f64 / 24.0, 50.0 - h as f64 / 24.0))
            .collect();
        let fit = linear_fit(&falling).unwrap();
        assert_eq!(time_to_threshold(&fit, 0.0, 80.0).days, None);
    }

    #[test]
    fn degenerate_input_is_rejected() {
        assert!(linear_fit(&[(0.0, 1.0), (1.0, 2.0)]).is_none());
        assert!(linear_fit(&[(1.0, 1.0), (1.0, 2.0), (1.0, 3.0)]).is_none());
    }
}
