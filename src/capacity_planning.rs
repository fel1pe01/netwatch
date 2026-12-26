//! Trend of the latencies (Objective 14): the hourly averages of each check are fitted with a
//! line or with an exponential, whichever explains them, and the date when they reach the
//! threshold comes with an interval. After a jump of the level only what came later counts:
//! a line through both levels would tell of a growth that does not exist.

use crate::capacity_interfaces::{find_step, linear_fit, since_last_step, squared_error};
use crate::storage::Storage;
use anyhow::Result;
use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::Arc;

/// Section `capacity` of the configuration, without what is only of the job.
#[derive(Debug, Clone, Serialize)]
pub struct CapacityConfig {
    /// Hours with checks to talk about a trend
    pub min_samples: usize,
    pub lookback_window_seconds: i64,
    /// Percent of the capacity that is too much
    pub saturation_threshold_pct: f64,
    /// Of the interval of the dates: one of [`QUANTILES`]
    pub confidence_level: f64,
    /// Milliseconds. Without it, the highest hourly average is taken as the capacity
    pub nominal_capacity: Option<f64>,
}

impl Default for CapacityConfig {
    fn default() -> Self {
        Self {
            min_samples: 10,
            lookback_window_seconds: 30 * 24 * 3600,
            saturation_threshold_pct: 80.0,
            confidence_level: 0.95,
            nominal_capacity: None,
        }
    }
}

/// Confidence levels, and the standard deviations of their two-sided interval in a normal
/// distribution.
const QUANTILES: [(f64, f64); 4] = [(0.8, 1.2816), (0.9, 1.6449), (0.95, 1.96), (0.99, 2.5758)];

/// `None` for a level that is not one of the accepted ones: 0.8, 0.9, 0.95 and 0.99.
pub fn quantile(confidence_level: f64) -> Option<f64> {
    let known = QUANTILES
        .iter()
        .find(|(level, _)| (level - confidence_level).abs() < 1e-9);
    known.map(|(_, deviations)| *deviations)
}

/// The exponential model is used only when it at least halves the squared
/// error of the linear one, so a linear series keeps the linear model.
const EXPONENTIAL_SSE_RATIO: f64 = 0.5;
/// A model that explains less than this says nothing about the future.
const MIN_R_SQUARED: f64 = 0.3;

/// Model used to project the time to saturation.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TrendModel {
    Linear,
    Exponential,
}

/// Exponential trend `y = initial_value · e^(growth_rate · x)`, with x in
/// seconds since the window start.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ExponentialFit {
    /// Fitted value at the window start (`a`)
    pub initial_value: f64,
    /// Growth rate per second (`b`)
    pub growth_rate: f64,
    /// Standard error of the growth rate
    pub growth_rate_se: f64,
    /// R² on the original values, comparable with the linear `r_squared`
    pub r_squared: f64,
    /// Sum of squared residuals on the original values
    pub sse: f64,
    /// `ln 2 / growth_rate`, when the series grows
    pub doubling_time_seconds: Option<f64>,
}

/// Least-squares fit of `ln(y) = ln(a) + b·x`. `None` with fewer than three
/// samples, a value that is not positive, identical x values or an overflow.
pub fn fit_exponential(points: &[(f64, f64)]) -> Option<ExponentialFit> {
    if !points.iter().all(|(_, y)| y.is_finite() && *y > 0.0) {
        return None;
    }
    let logarithms: Vec<(f64, f64)> = points.iter().map(|(x, y)| (*x, y.ln())).collect();
    let line = linear_fit(&logarithms)?;
    let growth_rate = line.slope_per_day;
    let mut sse = 0.0;
    for (x, y) in points {
        sse += (y - (line.intercept + growth_rate * x).exp()).powi(2);
    }
    let initial_value = line.intercept.exp();
    if !initial_value.is_finite() || !sse.is_finite() {
        return None;
    }
    let mean = points.iter().map(|(_, y)| y).sum::<f64>() / points.len() as f64;
    let ss_tot: f64 = points.iter().map(|(_, y)| (y - mean).powi(2)).sum();
    Some(ExponentialFit {
        initial_value,
        growth_rate,
        growth_rate_se: line.slope_se_per_day,
        r_squared: match ss_tot > 0.0 {
            true => 1.0 - sse / ss_tot,
            false => 1.0,
        },
        sse,
        doubling_time_seconds: (growth_rate > 0.0).then(|| std::f64::consts::LN_2 / growth_rate),
    })
}

/// `from + seconds`; `None` unless `seconds` is positive and finite and the
/// result is a representable date (a tiny slope projects far beyond it).
fn projected_at(from: DateTime<Utc>, seconds: f64) -> Option<DateTime<Utc>> {
    if !seconds.is_finite() || seconds <= 0.0 {
        return None;
    }
    from.checked_add_signed(Duration::try_seconds(seconds as i64)?)
}

/// The level jumped: a new route, another machine.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct StepChange {
    pub at: DateTime<Utc>,
    pub before: f64,
    pub after: f64,
}

/// Capacity trend analysis result
#[derive(Debug, Clone, Serialize)]
pub struct TrendAnalysis {
    pub resource_id: String,
    pub resource_type: &'static str,
    pub entity_id: String,
    pub metric: String,
    pub protocol: String,
    /// Model used for `time_to_saturation`
    pub model: TrendModel,
    /// Linear regression slope (rate of change per second)
    pub slope: f64,
    /// Linear regression intercept
    pub intercept: f64,
    /// Coefficient of determination (R²) of the linear regression
    pub r_squared: f64,
    /// Exponential fit, when every sample is positive
    pub exponential: Option<ExponentialFit>,
    /// Standard error of the estimate
    pub std_error: f64,
    /// Hours with checks, those before `step_change` not included
    pub sample_count: usize,
    pub window_start: DateTime<Utc>,
    pub window_end: DateTime<Utc>,
    /// The last jump of the level. The trend is the one since then
    pub step_change: Option<StepChange>,
    /// When the threshold is reached, if it grows, and the interval of `confidence_level`: the
    /// last date is unknown when it may never be reached. All of them are that of the report if
    /// it is over the threshold of the nominal capacity
    pub time_to_saturation: Option<DateTime<Utc>>,
    pub time_to_saturation_low: Option<DateTime<Utc>>,
    pub time_to_saturation_high: Option<DateTime<Utc>>,
    /// Average of the last hour with checks
    pub current_value: f64,
    /// Saturation threshold value
    pub saturation_threshold: f64,
    /// Confidence level
    pub confidence_level: f64,
    /// Source of capacity reference: "nominal_capacity" or "max_observed_proxy"
    pub capacity_source: &'static str,
}

impl TrendAnalysis {
    /// R² of the model used for the projection.
    pub fn model_r_squared(&self) -> f64 {
        match (self.model, &self.exponential) {
            (TrendModel::Exponential, Some(fit)) => fit.r_squared,
            _ => self.r_squared,
        }
    }

    /// Growth of the model used: slope per second, or doubling time.
    pub fn trend_summary(&self) -> String {
        match (self.model, &self.exponential) {
            (TrendModel::Exponential, Some(fit)) => match fit.doubling_time_seconds {
                Some(seconds) => format!("exponential, x2 every {:.1} h", seconds / 3600.0),
                None => "exponential".to_string(),
            },
            _ => format!("linear, {:.6}/s", self.slope),
        }
    }
}

/// Capacity planning report
#[derive(Debug, Clone, Serialize)]
pub struct CapacityReport {
    pub generated_at: DateTime<Utc>,
    pub analysis_period_days: i64,
    pub trends: Vec<TrendAnalysis>,
    /// Those that reach the threshold, most urgent first
    pub critical_resources: Vec<TrendAnalysis>,
    /// Resources without a trend, and why
    pub insufficient_data: Vec<String>,
    /// Configuration used for this analysis
    pub config_used: CapacityConfig,
}

/// Capacity planner
pub struct CapacityPlanner {
    storage: Arc<Storage>,
    config: CapacityConfig,
}

impl CapacityPlanner {
    pub fn new(storage: Arc<Storage>, config: CapacityConfig) -> Self {
        Self { storage, config }
    }

    /// Analyzes the latency of everything checked in the window.
    pub async fn analyze_capacity(&self) -> Result<CapacityReport> {
        let now = Utc::now();
        let since = now - Duration::seconds(self.config.lookback_window_seconds);
        // `observed_at` is RFC 3339 in UTC, and so is what it is compared with. A failed check
        // has a latency of 0
        let hours: Vec<(String, String, i64, f64)> = sqlx::query_as(
            "SELECT device_id, metric, CAST(strftime('%s', observed_at) AS INTEGER) / 3600 AS hour, \
                    AVG(value) \
             FROM metric_observations WHERE observed_at >= ? AND observed_at <= ? AND value > 0 \
             GROUP BY device_id, metric, hour ORDER BY device_id, metric, hour",
        )
        .bind(since.to_rfc3339())
        .bind(now.to_rfc3339())
        .fetch_all(&self.storage.pool)
        .await?;
        let mut series: BTreeMap<(String, String), Vec<(f64, f64)>> = BTreeMap::new();
        for (entity, metric, hour, average) in hours {
            let seconds = (hour * 3600 - since.timestamp()) as f64;
            let points = series.entry((entity, metric)).or_default();
            points.push((seconds, average));
        }

        let mut trends = Vec::new();
        let mut insufficient_data = Vec::new();
        for ((entity, metric), points) in series {
            // Other metrics are not latencies
            let Some(protocol) = metric.strip_suffix("_latency_ms") else {
                continue;
            };
            match self.trend(&entity, &metric, protocol, &points, (since, now)) {
                Ok(trend) => trends.push(trend),
                Err(reason) => insufficient_data.push(format!("{entity}:{metric} ({reason})")),
            }
        }
        let mut critical_resources: Vec<TrendAnalysis> = trends
            .iter()
            .filter(|t| t.time_to_saturation.is_some())
            .cloned()
            .collect();
        critical_resources.sort_by_key(|t| t.time_to_saturation);
        Ok(CapacityReport {
            generated_at: now,
            analysis_period_days: self.config.lookback_window_seconds / (24 * 3600),
            trends,
            critical_resources,
            insufficient_data,
            config_used: self.config.clone(),
        })
    }

    /// The trend of the hourly averages of a series, or why there is none.
    fn trend(
        &self,
        entity: &str,
        metric: &str,
        protocol: &str,
        points: &[(f64, f64)],
        (window_start, window_end): (DateTime<Utc>, DateTime<Utc>),
    ) -> std::result::Result<TrendAnalysis, String> {
        let config = &self.config;
        if points.len() < config.min_samples {
            return Err(format!("{} samples", points.len()));
        }
        let last = window_start + Duration::seconds(points.last().map_or(0, |(x, _)| *x as i64));
        if last < window_end - Duration::days(2) {
            return Err(format!("no checks since {}", last.format("%Y-%m-%d")));
        }
        let (since_step, step) = since_last_step(points, config.min_samples, |points| {
            let line = squared_error(points, &linear_fit(points)?);
            let curve = fit_exponential(points).map_or(line, |fit| fit.sse);
            find_step(points, line.min(curve))
        });
        let step_change = step.map(|step| StepChange {
            at: window_start + Duration::seconds(step.x as i64),
            before: step.before,
            after: step.after,
        });
        let jump = step_change.as_ref().map(|step| {
            let (before, after) = (step.before, step.after);
            let at = step.at.format("%Y-%m-%d %H:%M UTC");
            format!("it went from {before:.1} to {after:.1} on {at}, and since then there ")
        });
        if since_step.len() < config.min_samples {
            let count = since_step.len();
            return Err(match jump {
                Some(jump) => format!("{jump}are only {count} samples"),
                None => format!("{count} samples"),
            });
        }
        let points = since_step;
        let line = linear_fit(points).ok_or("there is no line through its samples")?;
        let line_error = squared_error(points, &line);
        // Exponential model only when it clearly fits better than the line.
        let exponential = fit_exponential(points);
        let curve = exponential
            .as_ref()
            .filter(|fit| fit.growth_rate > 0.0 && fit.sse < EXPONENTIAL_SSE_RATIO * line_error);
        let current_value = points.last().map_or(0.0, |(_, value)| *value);
        let highest = points.iter().map(|(_, value)| *value).fold(0.0, f64::max);
        let (capacity, capacity_source) = match config.nominal_capacity {
            Some(nominal) => (nominal, "nominal_capacity"),
            None => (highest, "max_observed_proxy"),
        };
        let threshold = capacity * config.saturation_threshold_pct / 100.0;
        // To be close to the highest value that was seen says nothing
        let reached_now = config.nominal_capacity.is_some() && current_value >= threshold;
        let r_squared = curve.map_or(line.r2, |fit| fit.r_squared);
        if r_squared < MIN_R_SQUARED && !reached_now {
            let jump = jump.map(|jump| format!("{jump}is ")).unwrap_or_default();
            return Err(format!("{jump}no clear trend, R²={r_squared:.3}"));
        }

        // When it is reached, if it grows this many standard errors faster
        let reached = |faster: f64| {
            if current_value >= threshold {
                return reached_now.then_some(window_end);
            }
            let seconds = match curve {
                Some(fit) => {
                    (threshold / current_value).ln()
                        / (fit.growth_rate + faster * fit.growth_rate_se)
                }
                None => {
                    (threshold - current_value)
                        / (line.slope_per_day + faster * line.slope_se_per_day)
                }
            };
            projected_at(window_end, seconds)
        };
        let deviations = quantile(config.confidence_level).unwrap_or(1.96);
        let time_to_saturation = reached(0.0);
        Ok(TrendAnalysis {
            resource_id: format!("{entity}:{metric}:{protocol}"),
            resource_type: "latency",
            entity_id: entity.to_string(),
            metric: metric.to_string(),
            protocol: protocol.to_string(),
            model: match curve {
                Some(_) => TrendModel::Exponential,
                None => TrendModel::Linear,
            },
            slope: line.slope_per_day,
            intercept: line.intercept,
            r_squared: line.r2,
            std_error: (line_error / (points.len() as f64 - 2.0)).sqrt(),
            sample_count: points.len(),
            window_start,
            window_end,
            step_change,
            time_to_saturation,
            time_to_saturation_low: time_to_saturation.and_then(|_| reached(deviations)),
            time_to_saturation_high: time_to_saturation.and_then(|_| reached(-deviations)),
            current_value,
            saturation_threshold: threshold,
            confidence_level: config.confidence_level,
            capacity_source,
            exponential,
        })
    }
}

impl CapacityReport {
    /// Generate a human-readable markdown report
    pub fn to_markdown(&self) -> String {
        use crate::incident_report::plain;
        let date = |at: DateTime<Utc>| at.format("%Y-%m-%d %H:%M UTC").to_string();
        let config = &self.config_used;
        let percent = config.confidence_level * 100.0;
        let mut md = format!(
            "# Capacity Planning Report\n\n**Generated:** {}\n**Analysis Period:** {} days\n\
             **Trends Analyzed:** {}\n**Critical Resources:** {}\n**Insufficient Data:** {}\n\n",
            date(self.generated_at),
            self.analysis_period_days,
            self.trends.len(),
            self.critical_resources.len(),
            self.insufficient_data.len()
        );
        if !self.critical_resources.is_empty() {
            md.push_str(&format!(
                "## Critical Resources (Time to Saturation)\n\n\
                 | Resource | Entity | Current Value | Saturation Threshold | Capacity Source | \
                 Time to Saturation | {percent:.0} % Interval | Model | R² |\n\
                 |---|---|---|---|---|---|---|---|---|\n"
            ));
            for trend in &self.critical_resources {
                let or = |at: Option<DateTime<Utc>>, unknown: &str| {
                    at.map_or_else(|| unknown.to_string(), date)
                };
                md.push_str(&format!(
                    "| {} | {} | {:.2} | {:.2} | {} | {} | {} to {} | {} | {:.3} |\n",
                    plain(&trend.metric),
                    plain(&trend.entity_id),
                    trend.current_value,
                    trend.saturation_threshold,
                    trend.capacity_source,
                    or(trend.time_to_saturation, "N/A"),
                    or(trend.time_to_saturation_low, "now"),
                    or(trend.time_to_saturation_high, "never"),
                    trend.trend_summary(),
                    trend.model_r_squared()
                ));
            }
            md.push('\n');
        }
        if !self.trends.is_empty() {
            md.push_str(
                "## All Trends\n\n\
                 | Resource | Entity | Trend | R² | Samples | Capacity Source | Last Jump |\n\
                 |---|---|---|---|---|---|---|\n",
            );
            for trend in &self.trends {
                let jump = trend.step_change.as_ref().map(|step| {
                    let (before, after) = (step.before, step.after);
                    format!("{before:.1} to {after:.1} on {}", date(step.at))
                });
                md.push_str(&format!(
                    "| {} | {} | {} | {:.3} | {} | {} | {} |\n",
                    plain(&trend.metric),
                    plain(&trend.entity_id),
                    trend.trend_summary(),
                    trend.model_r_squared(),
                    trend.sample_count,
                    trend.capacity_source,
                    jump.unwrap_or_default()
                ));
            }
            md.push('\n');
        }
        if !self.insufficient_data.is_empty() {
            md.push_str("## Resources without a Trend\n\n");
            for item in &self.insufficient_data {
                md.push_str(&format!("- {}\n", plain(item)));
            }
            md.push('\n');
        }
        let nominal = config
            .nominal_capacity
            .map_or("not set (using max observed proxy)".to_string(), |v| {
                v.to_string()
            });
        md.push_str(&format!(
            "## Configuration\n\n- **Lookback Window:** {} seconds\n- **Min Samples:** {} hours\n\
             - **Saturation Threshold:** {}%\n- **Confidence Level:** {percent:.0} %\n\
             - **Nominal Capacity:** {nominal}\n\n---\n",
            config.lookback_window_seconds, config.min_samples, config.saturation_threshold_pct,
        ));
        md.push_str("*This report is generated automatically. Projections are based on linear regression of the hourly averages, or on an exponential fit when it at least halves the squared error of the line, and should be validated with domain expertise. The interval only covers the error of the slope: it assumes that the growth goes on as until now.*\n");
        md.push_str("*Note: When nominal capacity is not configured, saturation threshold is calculated as a percentage of the maximum observed value, which may underestimate true capacity.*\n");
        md
    }

    /// Generate JSON report
    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fit_exponential_recovers_rate_and_doubling_time() {
        let rate = 1e-5;
        let hours = (0..50).map(|i| f64::from(i) * 3600.0);
        let points: Vec<(f64, f64)> = hours.map(|x| (x, 20.0 * (rate * x).exp())).collect();
        let fit = fit_exponential(&points).unwrap();
        assert!((fit.growth_rate - rate).abs() < 1e-12, "{fit:?}");
        assert!((fit.initial_value - 20.0).abs() < 1e-6, "{fit:?}");
        assert!(fit.r_squared > 0.999_999, "{fit:?}");
        let doubling = fit.doubling_time_seconds.unwrap();
        assert!((doubling - std::f64::consts::LN_2 / rate).abs() < 1e-3);
    }

    #[test]
    fn fit_exponential_needs_positive_values_and_distinct_times() {
        assert!(fit_exponential(&[(0.0, 1.0), (1.0, 0.0), (2.0, 2.0)]).is_none());
        assert!(fit_exponential(&[(0.0, 1.0), (1.0, -1.0), (2.0, 2.0)]).is_none());
        assert!(fit_exponential(&[(5.0, 1.0), (5.0, 2.0), (5.0, 3.0)]).is_none());
        assert!(fit_exponential(&[(0.0, 1.0), (1.0, 2.0)]).is_none());
    }

    #[test]
    fn projections_beyond_the_calendar_are_none() {
        let now = Utc::now();
        assert!(projected_at(now, 3600.0).is_some());
        assert!(projected_at(now, 1e15).is_none());
        assert!(projected_at(now, f64::INFINITY).is_none());
        assert!(projected_at(now, -1.0).is_none());
        assert!(projected_at(now, f64::NAN).is_none());
    }
}
