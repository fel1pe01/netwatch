//! Capacity trend per interface from SNMP history (Objective 14): how much the hourly utilization
//! grows, and the time to reach a threshold with a confidence interval. With two weeks of history
//! each day is compared with the same one of the week before, so that the rhythms of the day and
//! of the week are not a growth; with less, it is a least-squares line. If the level jumped, only
//! what came after counts.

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

/// For the answers of the API.
pub const MODEL: &str = "hourly averages; weekly: median growth of each day since the same one a \
    week before, with two weeks of history; linear: least squares, with less; 95 % interval";
/// Models of a [`Fit`].
pub const LINEAR: &str = "linear";
pub const WEEKLY: &str = "weekly";

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Fit {
    /// [`LINEAR`] or [`WEEKLY`]
    pub model: &'static str,
    pub n: usize,
    /// Utilization change per day, in percentage points
    pub slope_per_day: f64,
    pub intercept: f64,
    pub r2: f64,
    /// Standard error of the slope (percentage points per day)
    pub slope_se_per_day: f64,
    /// 95 % interval of the slope
    pub slope_low_per_day: f64,
    pub slope_high_per_day: f64,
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
        model: LINEAR,
        n,
        slope_per_day: slope,
        intercept,
        r2,
        slope_se_per_day: se,
        slope_low_per_day: slope - Z95 * se,
        slope_high_per_day: slope + Z95 * se,
    })
}

const WEEK_HOURS: i64 = 7 * 24;
/// Fewest days with the same one of the week before to talk about a growth, and hours of each of
/// them: two weeks of history have seven, and some may be missing.
const MIN_DAYS: usize = 5;
const MIN_HOURS: usize = 12;

/// How much hourly points `(days, pct)` grow, by what each 24 hours (back from the last ones)
/// have more than the same ones a week before. It is the median, so that an odd day does not
/// count, and its interval is that of the median. `None` with less than about two weeks.
pub fn weekly_fit(points: &[(f64, f64)]) -> Option<Fit> {
    let (last, _) = points.last()?;
    let hours_ago = |(day, pct): &(f64, f64)| (((last - day) * 24.0).round() as i64, *pct);
    let hours: BTreeMap<i64, f64> = points.iter().map(hours_ago).collect();
    let mut days: BTreeMap<i64, Vec<f64>> = BTreeMap::new();
    for (ago, pct) in &hours {
        if let Some(before) = hours.get(&(ago + WEEK_HOURS)) {
            days.entry(ago / 24).or_default().push(pct - before);
        }
    }
    let mean = |values: &[f64]| values.iter().sum::<f64>() / values.len() as f64;
    let whole = days.values().filter(|hours| hours.len() >= MIN_HOURS);
    let mut grown: Vec<f64> = whole.map(|hours| mean(hours)).collect();
    grown.sort_by(f64::total_cmp);
    let n = grown.len();
    if n < MIN_DAYS {
        return None;
    }
    let median = (grown[(n - 1) / 2] + grown[n / 2]) / 2.0;
    // Position of the ends of its interval, from the binomial distribution
    let count = n as f64;
    let end = ((count - Z95 * count.sqrt()) / 2.0).floor() as usize;
    let end = end.saturating_sub(1);
    let (low, high) = (grown[end], grown[n - 1 - end]);

    let slope = median / 7.0;
    let week: Vec<f64> = hours.range(..WEEK_HOURS).map(|(_, pct)| *pct).collect();
    let all: Vec<f64> = hours.values().copied().collect();
    let average = mean(&all);
    let ss_tot: f64 = all.iter().map(|pct| (pct - average).powi(2)).sum();
    let left = |grown: &f64| (grown - median).powi(2) / 2.0;
    let ss_res: f64 = days.values().flatten().map(left).sum();
    let r2 = match ss_tot <= f64::EPSILON {
        true => 1.0,
        false => (1.0 - ss_res / ss_tot).max(0.0),
    };
    Some(Fit {
        model: WEEKLY,
        n: hours.len(),
        slope_per_day: slope,
        // The average of the last week is that of its middle
        intercept: mean(&week) + slope * (3.5 - last),
        r2,
        slope_se_per_day: (high - low) / 7.0 / (2.0 * Z95),
        slope_low_per_day: low / 7.0,
        slope_high_per_day: high / 7.0,
    })
}

pub fn squared_error(points: &[(f64, f64)], fit: &Fit) -> f64 {
    let error = |(x, y): &(f64, f64)| (y - (fit.intercept + fit.slope_per_day * x)).powi(2);
    points.iter().map(error).sum()
}

/// A jump of the level of a series.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Step {
    /// First point after it, and its x
    pub index: usize,
    pub x: f64,
    /// Means of each side
    pub before: f64,
    pub after: f64,
}

/// Fewest points on each side of a jump, which are also at least 5 % of them.
const MIN_STEP_POINTS: usize = 5;

/// Where the series jumps from a level to another one: if two levels leave less than half of
/// `error`, the squared error of the best curve through all the points.
pub fn find_step(points: &[(f64, f64)], error: f64) -> Option<Step> {
    let side = MIN_STEP_POINTS.max(points.len() / 20);
    let count = points.len() as f64;
    let total: f64 = points.iter().map(|(_, y)| y).sum();
    let mean = total / count;
    let mut left = 0.0;
    let mut best: Option<(f64, Step)> = None;
    for (index, (x, y)) in points.iter().enumerate() {
        if index >= side && points.len() - index >= side {
            let (n_before, n_after) = (index as f64, count - index as f64);
            let (before, after) = (left / n_before, (total - left) / n_after);
            let explained = n_before * (before - mean).powi(2) + n_after * (after - mean).powi(2);
            if best.is_none_or(|(most, _)| explained > most) {
                let step = Step {
                    index,
                    x: *x,
                    before,
                    after,
                };
                best = Some((explained, step));
            }
        }
        left += y;
    }
    let (explained, step) = best?;
    let ss_tot: f64 = points.iter().map(|(_, y)| (y - mean).powi(2)).sum();
    // What is left of a curve that goes through every point is only rounding
    let is_real = error > 1e-9 * count * mean.powi(2);
    (is_real && ss_tot - explained < 0.5 * error).then_some(step)
}

/// The points since the level last jumped, all of them if it never did. After the first jump, a
/// later one counts if it leaves `enough` points.
pub fn since_last_step(
    points: &[(f64, f64)],
    enough: usize,
    find: impl Fn(&[(f64, f64)]) -> Option<Step>,
) -> (&[(f64, f64)], Option<Step>) {
    let (mut rest, mut last) = (points, None);
    while let Some(step) = find(rest) {
        let after = rest.get(step.index..).unwrap_or_default();
        if last.is_some() && after.len() < enough {
            break;
        }
        (rest, last) = (after, Some(step));
    }
    (rest, last)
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
    TimeToThreshold {
        days: days_with(fit.slope_per_day),
        days_low: days_with(fit.slope_high_per_day),
        days_high: days_with(fit.slope_low_per_day),
    }
}

/// Trend of one utilization series (`(days before now, percent)` hourly points) against a
/// threshold. Shared by interfaces and SNMP device CPU/memory.
#[derive(Debug, Clone, Serialize)]
pub struct Assessment {
    /// `ok`, `growing`, `saturated` or `insufficient_data` (fewer than [`MIN_BUCKETS`] points, or
    /// none in the last day)
    pub status: &'static str,
    pub buckets: usize,
    /// Fitted value right now (percent)
    pub current_pct: Option<f64>,
    pub fit: Option<Fit>,
    pub time_to_threshold: Option<TimeToThreshold>,
    pub headroom_pct: Option<f64>,
    /// The last jump of the level. The trend is the one since then
    pub step_change: Option<StepChange>,
    /// Average of the last 24 hours with points, which can be of [`GONE_DAYS`] if it is not
    /// always up. With fewer than half of them, nobody knows
    pub last_24h_pct: Option<f64>,
    /// Of the last point: 0 is now, and -1 yesterday
    #[serde(skip)]
    pub last_day: f64,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq)]
pub struct StepChange {
    pub days_ago: f64,
    /// Averages
    pub before_pct: f64,
    pub after_pct: f64,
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

/// Without points for this many days, nobody knows how it is now.
pub(crate) const STALE_DAYS: f64 = 1.0;
/// What has had no points for this many days is gone, and when it comes back what it was does not
/// count. A port can be down a whole weekend.
pub(crate) const GONE_DAYS: f64 = 3.0;

/// Fits the points (x = 0 is now) and judges them against `threshold_pct`.
pub fn assess(points: &[(f64, f64)], threshold_pct: f64) -> Assessment {
    let buckets = points.len();
    let last_day = points.last().map_or(f64::MIN, |(day, _)| *day);
    let points = match last_day < -STALE_DAYS {
        true => &[],
        false => points,
    };
    let last_hours = points.iter().rev().take(24);
    let last_hours = last_hours.take_while(|(day, _)| last_day - day < GONE_DAYS);
    let (hours, sum) = last_hours.fold((0, 0.0), |(n, sum), (_, pct)| (n + 1, sum + pct));
    let last_24h_pct = (hours >= MIN_HOURS).then(|| sum / hours as f64);
    let (level, step) = match points.len() >= MIN_BUCKETS {
        true => since_last_step(points, MIN_BUCKETS, |points| {
            find_step(points, squared_error(points, &linear_fit(points)?))
        }),
        false => (points, None),
    };
    let step_change = step.map(|step| StepChange {
        days_ago: -step.x,
        before_pct: step.before,
        after_pct: step.after,
    });
    let fit = match level.len() >= MIN_BUCKETS {
        true => weekly_fit(level).or_else(|| linear_fit(level)),
        false => None,
    };
    let Some(f) = fit else {
        // Too soon for a trend in the new level, but not to see that it is too high
        let current = step.map(|step| step.after);
        return Assessment {
            status: match current {
                Some(current) if current >= threshold_pct => "saturated",
                _ => "insufficient_data",
            },
            buckets,
            current_pct: current,
            fit: None,
            time_to_threshold: None,
            headroom_pct: current.map(|current| threshold_pct - current),
            step_change,
            last_24h_pct,
            last_day,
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
        step_change,
        last_24h_pct,
        last_day,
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
    pub step_change: Option<StepChange>,
    pub last_24h_pct: Option<f64>,
    /// Where all of this comes from
    #[serde(skip)]
    pub trend: Assessment,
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
                fit: a.fit.clone(),
                threshold_pct,
                time_to_threshold: a.time_to_threshold.clone(),
                headroom_pct: a.headroom_pct,
                step_change: a.step_change,
                last_24h_pct: a.last_24h_pct,
                trend: a,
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
    fn what_was_known_days_ago_says_nothing_of_now() {
        let until = |last: f64| {
            let hours = (0..14 * 24).rev().map(|h| last - f64::from(h) / 24.0);
            let points: Vec<_> = hours.map(|day| (day, 90.0 + day)).collect();
            assess(&points, 80.0)
        };
        let recent = until(-0.9);
        assert_eq!((recent.status, recent.buckets), ("saturated", 14 * 24));
        assert!(recent.last_24h_pct.unwrap() > 88.0);
        let old = until(-1.1);
        assert_eq!((old.status, old.buckets), ("insufficient_data", 14 * 24));
        assert!(old.current_pct.is_none() && old.fit.is_none(), "{old:?}");
        assert!(old.last_24h_pct.is_none() && old.time_to_threshold.is_none());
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
    fn a_jump_is_not_a_trend() {
        // 20 % until three days ago and 40 % since, with a wave each day
        let level = |d: f64| if d < -3.0 { 20.0 } else { 40.0 };
        let wave = |d: f64| 3.0 * (d * std::f64::consts::TAU).sin();
        let days = |of: &dyn Fn(f64) -> f64| -> Vec<(f64, f64)> {
            let hours = (0..14 * 24).rev().map(|h| -f64::from(h) / 24.0);
            hours.map(|d| (d, of(d))).collect()
        };
        let a = assess(&days(&|d| level(d) + wave(d)), 80.0);
        let step = a.step_change.unwrap();
        assert!((step.days_ago - 3.0).abs() < 0.2, "{step:?}");
        assert!((step.before_pct - 20.0).abs() < 1.0 && (step.after_pct - 40.0).abs() < 1.0);
        assert!((a.current_pct.unwrap() - 40.0).abs() < 4.0, "{a:?}");
        // Neither a wave, nor a line, nor nothing at all is a jump
        for of in [&wave as &dyn Fn(f64) -> f64, &|d| 50.0 + d, &|_| 0.1] {
            assert_eq!(assess(&days(&|d| 10.0 + of(d)), 80.0).step_change, None);
        }
        // Too high is too high before there is a trend, but not for a few hours
        let a = assess(&days(&|d| if d < -0.8 { 20.0 } else { 90.0 }), 80.0);
        assert_eq!((a.status, a.fit), ("saturated", None));
        assert_eq!(a.current_pct, Some(90.0));
        let a = assess(&days(&|d| if d < -0.4 { 20.0 } else { 90.0 }), 80.0);
        assert_ne!(a.status, "saturated");
    }

    #[test]
    fn degenerate_input_is_rejected() {
        assert!(linear_fit(&[(0.0, 1.0), (1.0, 2.0)]).is_none());
        assert!(linear_fit(&[(1.0, 1.0), (1.0, 2.0), (1.0, 3.0)]).is_none());
    }
}
