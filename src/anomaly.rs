//! Latencies that are not the usual ones (Objective 7). Each detector compares the last checks
//! of an entity with what was normal before them:
//!
//! - `spike`: one of the last checks is far from the previous ones.
//! - `drift`: nearly all of the last ones are to the same side, although none is that far.
//! - `pattern_break`: the mean or the spread of a whole window is another one than in the
//!   window before.
//!
//! An anomaly is stored and announced once. While it lasts it is compared with what was usual
//! when it began: what came later would soon make it look normal. It ends when the latencies are
//! as they were, or after a day: that is the usual now. Without checks that pass nobody knows,
//! and it stays, but not for more than a day either. If an operator says that it was a false
//! positive it ends too, and one like it, or smaller, is not announced again for [`REMEMBERED`].

use crate::config::{AnomalyConfig, AnomalyRule};
use crate::events::{
    AnomalyEvidence, EntityType, Event, EventBus, EventEvidence, EventType, Severity,
};
use crate::silences::EntityLabels;
use crate::storage::{alerts_announced, Storage};
use anyhow::Result;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::sync::Arc;
use uuid::Uuid;

/// What the feedback of operators applies to.
pub const REMEMBERED: Duration = Duration::days(30);
const SPIKE_WINDOW: Duration = Duration::minutes(5);
/// Or the last [`DRIFT_SAMPLES`] checks, if they take longer.
const DRIFT_WINDOW: Duration = Duration::minutes(10);
const DRIFT_SAMPLES: usize = 5;
/// The part of them that has to agree, and that it takes to go on.
const DRIFT_SHARE: f64 = 0.8;
const DRIFT_SHARE_TO_GO_ON: f64 = 0.5;
/// After this long, or two windows if they are longer, it is the usual.
const ACCEPTED: Duration = Duration::hours(24);
/// What is measured during this time after the start does not count: the computer may be starting
/// too, or the other containers, and everything takes longer whatever the network does.
const WARM_UP: Duration = Duration::minutes(1);
/// Of the `dedup_key` of the events.
const PREFIX: &str = "anomaly:";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyKind {
    Spike,
    Drift,
    PatternBreak,
}

impl AnomalyKind {
    pub fn as_str(self) -> &'static str {
        match self {
            AnomalyKind::Spike => "spike",
            AnomalyKind::Drift => "drift",
            AnomalyKind::PatternBreak => "pattern_break",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        [Self::Spike, Self::Drift, Self::PatternBreak]
            .into_iter()
            .find(|kind| kind.as_str() == text)
    }
}

/// What applies to an entity.
#[derive(Debug, Clone, PartialEq)]
pub struct Settings {
    pub detectors: BTreeSet<AnomalyKind>,
    pub min_samples: usize,
    pub lookback: Duration,
    /// As usual for this long, and in two looks at least, it is over
    pub cooldown: Duration,
    /// Every check is looked at, however far apart the looks are
    pub spike_window: Duration,
    /// Standard deviations that make a spike
    pub threshold: f64,
    /// Milliseconds: a smaller difference is not an anomaly, however unusual
    pub min_change: f64,
    pub pattern_mean_change: f64,
    pub pattern_stddev_change: f64,
}

impl Settings {
    pub fn new(config: &AnomalyConfig) -> Self {
        let detectors = [
            (AnomalyKind::Spike, config.enable_spike_detection, true),
            (AnomalyKind::Drift, config.enable_drift_detection, true),
            (
                AnomalyKind::PatternBreak,
                config.enable_pattern_break_detection,
                false,
            ),
        ];
        let on = detectors
            .into_iter()
            .filter(|(_, on, default)| on.unwrap_or(*default));
        let sensitivity = config.sensitivity.unwrap_or(1.0);
        let interval = Duration::seconds(config.interval.unwrap_or(300).try_into().unwrap_or(300));
        Self {
            detectors: on.map(|(kind, ..)| kind).collect(),
            min_samples: config.min_samples.unwrap_or(10),
            lookback: Duration::seconds(config.lookback_window_seconds.unwrap_or(3600)),
            cooldown: Duration::seconds(config.anomaly_cooldown_seconds.unwrap_or(300)),
            spike_window: SPIKE_WINDOW.max(interval),
            threshold: config.min_z_score.unwrap_or(3.0) * sensitivity,
            min_change: config.min_absolute_change.unwrap_or(10.0),
            pattern_mean_change: config.pattern_mean_change.unwrap_or(0.5),
            pattern_stddev_change: config.pattern_stddev_change.unwrap_or(1.0),
        }
    }

    /// With what the first rule that names the entity changes.
    pub fn of(config: &AnomalyConfig, labels: &EntityLabels, entity: &str) -> Self {
        let tags = labels.target(entity, "").tags;
        let names = |rule: &&AnomalyRule| {
            rule.entities.iter().any(|id| id == entity)
                || rule
                    .tags
                    .iter()
                    .any(|tag| tags.iter().any(|t| t.eq_ignore_ascii_case(tag)))
        };
        let mut config = config.clone();
        let rule = config.rules.iter().find(names).cloned();
        let Some(rule) = rule else {
            return Self::new(&config);
        };
        config.sensitivity = rule.sensitivity.or(config.sensitivity);
        config.min_absolute_change = rule.min_absolute_change.or(config.min_absolute_change);
        let mut settings = Self::new(&config);
        if let Some(detectors) = rule.detectors {
            settings.detectors = detectors.into_iter().collect();
        }
        settings
    }

    /// What the detectors look at: two windows, or a window before what is recent.
    fn history(&self) -> Duration {
        self.lookback + self.lookback.max(self.spike_window)
    }

    /// How long an anomaly can last.
    fn accepted(&self) -> Duration {
        ACCEPTED.max(self.lookback * 2)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Baseline {
    pub mean: f64,
    pub stddev: f64,
    pub samples: usize,
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
}

/// What a detector says of the last checks.
#[derive(Debug, Clone, PartialEq)]
enum Look {
    /// The most unusual first
    Found(Vec<Found>),
    Usual,
    /// There are too few checks to tell
    Unknown,
}

type Point = (DateTime<Utc>, f64);

impl Baseline {
    fn of(series: &[Point], from: DateTime<Utc>, to: DateTime<Utc>) -> Self {
        let values = within(series, from, to);
        let count = values.len().max(1) as f64;
        let mean = values.iter().sum::<f64>() / count;
        let variance = values.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / count;
        Self {
            mean,
            stddev: variance.sqrt(),
            samples: values.len(),
            from,
            to,
        }
    }
}

/// Values from a moment, included, until another, not included.
fn within(series: &[Point], from: DateTime<Utc>, to: DateTime<Utc>) -> Vec<f64> {
    let inside = series.iter().filter(|(at, _)| (from..to).contains(at));
    inside.map(|(_, value)| *value).collect()
}

/// Something found in a series.
#[derive(Debug, Clone, PartialEq)]
pub struct Found {
    pub kind: AnomalyKind,
    pub severity: Severity,
    pub value: f64,
    pub baseline: Baseline,
    /// Standard deviations or, for a pattern break, how much it changed (1 = 100 %)
    pub score: f64,
    /// Milliseconds more or less than usual, of the value and of the spread; 0 if that is not
    /// what is unusual
    pub change: f64,
    pub spread_change: f64,
    pub confidence: f64,
    pub description: String,
}

impl Found {
    /// Whether it is like one that is known, or smaller: it changes to the same side, no more
    /// and up to no further. A tenth more is still the same.
    fn is_like(&self, known: &Anomaly) -> bool {
        let like = |usual: f64, change: f64, known_usual: f64, known_change: f64| {
            let (now, then) = (usual + change, known_usual + known_change);
            let further = match change > 0.0 {
                true => now > then * 1.1,
                false => now < then / 1.1,
            };
            let more = change.abs() > known_change.abs() * 1.1;
            change == 0.0 || same_side(change, known_change) && !more && !further
        };
        let (usual, then) = (&self.baseline, known);
        like(usual.mean, self.change, then.baseline_mean, then.change)
            && like(
                usual.stddev,
                self.spread_change,
                then.baseline_stddev,
                then.spread_change,
            )
    }

    /// Whether it can be how a known one goes on: what went up and is now below the usual is
    /// another thing.
    fn follows(&self, known: &Anomaly) -> bool {
        let opposite = |new: f64, known: f64| new * known < 0.0;
        !opposite(self.change, known.change) && !opposite(self.spread_change, known.spread_change)
    }
}

fn same_side(one: f64, other: f64) -> bool {
    one * other > 0.0
}

/// What the detectors find in the latencies of an entity until `now`, in milliseconds.
pub fn detect(series: &[Point], settings: &Settings, now: DateTime<Utc>) -> Vec<Found> {
    let looks = settings.detectors.iter();
    looks
        .flat_map(|kind| match look(*kind, series, settings, now, None) {
            Look::Found(found) => found,
            _ => Vec::new(),
        })
        .collect()
}

/// `known`: what was usual when the anomaly that is being followed began.
fn look(
    kind: AnomalyKind,
    series: &[Point],
    settings: &Settings,
    now: DateTime<Utc>,
    known: Option<&Baseline>,
) -> Look {
    let detector = match kind {
        AnomalyKind::Spike => spike,
        AnomalyKind::Drift => drift,
        AnomalyKind::PatternBreak => pattern_break,
    };
    // What is measured at this very moment counts
    let end = now + Duration::milliseconds(1);
    detector(series, settings, now, end, known)
}

/// What was usual in the window that ends at `until`, if it is known.
fn usual(
    series: &[Point],
    settings: &Settings,
    until: DateTime<Utc>,
    known: Option<&Baseline>,
) -> Option<Baseline> {
    if let Some(known) = known {
        return Some(known.clone());
    }
    let baseline = Baseline::of(series, until - settings.lookback, until);
    (baseline.samples >= settings.min_samples).then_some(baseline)
}

fn direction(change: f64) -> &'static str {
    match change > 0.0 {
        true => "increase",
        false => "decrease",
    }
}

/// How unusual a change is, in standard deviations.
fn score(change: f64, baseline: &Baseline, settings: &Settings) -> f64 {
    if baseline.stddev >= f64::EPSILON {
        return change / baseline.stddev;
    }
    // Where nothing ever changed, any real change is unusual
    let real = match settings.min_change > 0.0 {
        true => settings.min_change,
        false => 1.0,
    };
    settings.threshold * change / real
}

fn spike(
    series: &[Point],
    settings: &Settings,
    now: DateTime<Utc>,
    end: DateTime<Utc>,
    known: Option<&Baseline>,
) -> Look {
    let start = now - settings.spike_window;
    let Some(baseline) = usual(series, settings, start, known) else {
        return Look::Unknown;
    };
    let recent = within(series, start, end);
    let highest = recent.iter().copied().max_by(f64::total_cmp);
    let lowest = recent.iter().copied().min_by(f64::total_cmp);
    let (Some(highest), Some(lowest)) = (highest, lowest) else {
        return Look::Unknown;
    };
    let unusual = |value: f64| {
        let change = value - baseline.mean;
        let score = score(change, &baseline, settings);
        if change.abs() < settings.min_change || score.abs() < settings.threshold {
            return None;
        }
        let severity = match score >= 2.0 * settings.threshold {
            true => Severity::Critical,
            false => Severity::Warning,
        };
        Some(Found {
            kind: AnomalyKind::Spike,
            severity,
            value,
            score,
            change,
            spread_change: 0.0,
            confidence: (score.abs() / (2.0 * settings.threshold)).min(1.0),
            description: format!(
                "Sudden {} of latency: {value:.1} ms, usually {:.1} ± {:.1} ms",
                direction(change),
                baseline.mean,
                baseline.stddev
            ),
            baseline: baseline.clone(),
        })
    };
    // The farthest to each side
    let above = unusual(highest).filter(|found| found.change > 0.0);
    let below = unusual(lowest).filter(|found| found.change < 0.0);
    let mut found: Vec<Found> = above.into_iter().chain(below).collect();
    if found.is_empty() {
        return Look::Usual;
    }
    found.sort_by(|a, b| b.score.abs().total_cmp(&a.score.abs()));
    Look::Found(found)
}

fn drift(
    series: &[Point],
    settings: &Settings,
    now: DateTime<Utc>,
    end: DateTime<Utc>,
    known: Option<&Baseline>,
) -> Look {
    // With few checks, the last ones, but not those of a window ago
    let last = series.iter().rev().nth(DRIFT_SAMPLES - 1);
    let start = last.map_or(now, |(at, _)| *at).min(now - DRIFT_WINDOW);
    let start = start.max(now - settings.lookback);
    let Some(baseline) = usual(series, settings, start, known) else {
        return Look::Unknown;
    };
    let recent = within(series, start, end);
    if recent.len() < DRIFT_SAMPLES {
        return Look::Unknown;
    }
    // Half of what makes a spike, but nearly always
    let far = (settings.threshold / 2.0 * baseline.stddev).max(settings.min_change);
    let beyond = |change: f64| change >= far && change > 0.0;
    let above = recent
        .iter()
        .filter(|v| beyond(**v - baseline.mean))
        .count();
    let below = recent
        .iter()
        .filter(|v| beyond(baseline.mean - **v))
        .count();
    let agree = above.max(below);
    let share = agree as f64 / recent.len() as f64;
    let enough = match known {
        Some(_) => DRIFT_SHARE_TO_GO_ON,
        None => DRIFT_SHARE,
    };
    if share < enough {
        return Look::Usual;
    }
    let value = recent.iter().sum::<f64>() / recent.len() as f64;
    let change = value - baseline.mean;
    Look::Found(vec![Found {
        kind: AnomalyKind::Drift,
        severity: Severity::Warning,
        value,
        score: score(change, &baseline, settings),
        change,
        spread_change: 0.0,
        confidence: share.min(0.9),
        description: format!(
            "Sustained {} of latency: {agree} of the last {} checks, {value:.1} ms on average, \
             usually {:.1} ± {:.1} ms",
            direction(change),
            recent.len(),
            baseline.mean,
            baseline.stddev
        ),
        baseline,
    }])
}

fn pattern_break(
    series: &[Point],
    settings: &Settings,
    now: DateTime<Utc>,
    end: DateTime<Utc>,
    known: Option<&Baseline>,
) -> Look {
    let start = now - settings.lookback;
    let recent = Baseline::of(series, start, end);
    let Some(before) = usual(series, settings, start, known) else {
        return Look::Unknown;
    };
    if recent.samples < settings.min_samples {
        return Look::Unknown;
    }
    // What it changed, if it is enough
    let changed = |new: f64, old: f64, limit: f64| {
        let change = new - old;
        let enough = change.abs() >= settings.min_change && change.abs() >= limit * old;
        match enough && change.abs() > f64::EPSILON {
            true => change,
            false => 0.0,
        }
    };
    let change = changed(recent.mean, before.mean, settings.pattern_mean_change);
    let spread_change = changed(recent.stddev, before.stddev, settings.pattern_stddev_change);
    let what = match (change != 0.0, spread_change != 0.0) {
        (true, true) => "mean and spread",
        (true, false) => "mean",
        (false, true) => "spread",
        (false, false) => return Look::Usual,
    };
    // From no spread at all the ratio is endless
    let ratio = |change: f64, old: f64| (change.abs() / old.max(f64::EPSILON)).min(100.0);
    let score = ratio(change, before.mean).max(ratio(spread_change, before.stddev));
    Look::Found(vec![Found {
        kind: AnomalyKind::PatternBreak,
        severity: Severity::Warning,
        value: recent.mean,
        score,
        change,
        spread_change,
        confidence: (0.5 + score / 10.0).min(0.9),
        description: format!(
            "The latency has another {what}: {:.1} ± {:.1} ms, and before {:.1} ± {:.1} ms",
            recent.mean, recent.stddev, before.mean, before.stddev
        ),
        baseline: before,
    }])
}

/// A stored anomaly.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Anomaly {
    pub id: String,
    pub entity_id: String,
    pub entity_type: String,
    pub protocol: String,
    pub kind: String,
    pub severity: String,
    pub value: f64,
    pub baseline_mean: f64,
    pub baseline_stddev: f64,
    pub score: f64,
    pub description: String,
    #[serde(skip)]
    change: f64,
    #[serde(skip)]
    spread_change: f64,
    /// That of its event, which can have to be sent again
    #[serde(skip)]
    evidence: String,
    pub started_at: String,
    pub last_seen_at: String,
    #[serde(skip)]
    usual_since: Option<String>,
    #[serde(skip)]
    delivered: bool,
    pub ended_at: Option<String>,
    pub false_positive: Option<bool>,
    pub feedback_by: Option<String>,
    pub feedback_at: Option<String>,
}

impl Anomaly {
    /// What was usual when it began.
    fn baseline(&self) -> Result<Baseline> {
        let began: DateTime<Utc> = self.started_at.parse()?;
        Ok(Baseline {
            mean: self.baseline_mean,
            stddev: self.baseline_stddev,
            samples: 0,
            from: began,
            to: began,
        })
    }

    fn dedup_key(&self) -> String {
        format!("{PREFIX}{}:{}:{}", self.entity_id, self.protocol, self.kind)
    }
}

pub struct AnomalyDetector {
    storage: Arc<Storage>,
    config: AnomalyConfig,
    labels: EntityLabels,
    /// What was measured in this time is not looked at
    warm_up: Option<Range<DateTime<Utc>>>,
}

impl AnomalyDetector {
    pub fn new(storage: Arc<Storage>, config: AnomalyConfig) -> Self {
        Self {
            storage,
            config,
            labels: EntityLabels::default(),
            warm_up: None,
        }
    }

    /// When the process started: the latencies of the first minute ([`WARM_UP`]) do not count.
    pub fn with_start(mut self, start: DateTime<Utc>) -> Self {
        self.warm_up = Some(start..start + WARM_UP);
        self
    }

    /// Tags of the entities, for the rules.
    pub fn with_labels(mut self, labels: EntityLabels) -> Self {
        self.labels = labels;
        self
    }

    /// Looks at everything that has been checked lately, and at what was unusual. One entity
    /// that fails does not stop the others.
    pub async fn analyze(&self, bus: &EventBus, now: DateTime<Utc>) -> Result<()> {
        self.repeat_lost_ends(bus).await?;
        let pool = &self.storage.pool;
        let mut by_series: BTreeMap<(String, String), Vec<Anomaly>> = BTreeMap::new();
        if self.is_enabled() {
            let window = Settings::new(&self.config).spike_window;
            let series: Vec<(String, String)> = sqlx::query_as(
                "SELECT DISTINCT device_id, metric FROM metric_observations \
                 WHERE observed_at >= ?",
            )
            .bind((now - window.max(Duration::hours(1))).to_rfc3339())
            .fetch_all(pool)
            .await?;
            for (entity, metric) in series {
                // Other metrics are not latencies
                if let Some(protocol) = metric.strip_suffix("_latency_ms") {
                    by_series.insert((entity, protocol.to_string()), Vec::new());
                }
            }
        }
        let open: Vec<Anomaly> =
            sqlx::query_as("SELECT * FROM anomalies WHERE ended_at IS NULL ORDER BY started_at")
                .fetch_all(pool)
                .await?;
        for anomaly in open {
            let series = (anomaly.entity_id.clone(), anomaly.protocol.clone());
            by_series.entry(series).or_default().push(anomaly);
        }
        let mut outcomes = Vec::new();
        for ((entity, protocol), open) in by_series {
            let looked = self.look_at(bus, &entity, &protocol, open, now).await;
            outcomes.push(looked.map_err(|e| e.context(format!("{entity} ({protocol})"))));
        }
        crate::scheduler::all_of(outcomes)
    }

    fn is_enabled(&self) -> bool {
        self.config.enabled.unwrap_or(true)
    }

    async fn look_at(
        &self,
        bus: &EventBus,
        entity: &str,
        protocol: &str,
        open: Vec<Anomaly>,
        now: DateTime<Utc>,
    ) -> Result<()> {
        let mut settings = Settings::of(&self.config, &self.labels, entity);
        if !self.is_enabled() {
            settings.detectors.clear();
        }
        let mut lasting: BTreeMap<AnomalyKind, Anomaly> = BTreeMap::new();
        for anomaly in open {
            let kind = AnomalyKind::parse(&anomaly.kind);
            let kind = kind.filter(|kind| settings.detectors.contains(kind));
            let over = match kind {
                None => "nobody looks for this any more",
                _ if anomaly.false_positive == Some(true) => "it was a false positive",
                Some(kind) => {
                    lasting.insert(kind, anomaly);
                    continue;
                }
            };
            self.end(bus, &anomaly, over, now).await?;
        }
        if settings.detectors.is_empty() {
            return Ok(());
        }
        let since = now - settings.history();
        let observed = self
            .storage
            .get_latency_observations_with_timestamps(entity, protocol, since, Some(now))
            .await?;
        let counts = |at| !self.warm_up.as_ref().is_some_and(|time| time.contains(at));
        let series: Vec<Point> = observed
            .iter()
            .filter(|o| counts(&o.observed_at))
            .map(|o| (o.observed_at, o.value))
            .collect();
        for kind in &settings.detectors {
            let known = lasting.get(kind);
            let baseline = known.map(Anomaly::baseline).transpose()?;
            let looked = look(*kind, &series, &settings, now, baseline.as_ref());
            let new = match (known, looked) {
                (Some(known), looked) => self.follow(bus, known, looked, &settings, now).await?,
                (None, Look::Found(found)) => found,
                (None, _) => Vec::new(),
            };
            if new.is_empty() {
                continue;
            }
            let known_false = self.known_false(entity, protocol, *kind, now).await?;
            let mut new = new.into_iter();
            if let Some(found) = new.find(|found| !known_false.iter().any(|k| found.is_like(k))) {
                self.start(bus, entity, protocol, found, now).await?;
            }
        }
        Ok(())
    }

    /// What the last checks say of an anomaly that lasts. If it is over because something else
    /// happens now, returns that.
    async fn follow(
        &self,
        bus: &EventBus,
        known: &Anomaly,
        looked: Look,
        settings: &Settings,
        now: DateTime<Utc>,
    ) -> Result<Vec<Found>> {
        let ago = |moment: &str| Ok::<_, anyhow::Error>(now - moment.parse::<DateTime<Utc>>()?);
        let (mut new, mut worse) = (Vec::new(), None);
        let over = match looked {
            Look::Found(found) => match found.iter().find(|found| found.follows(known)) {
                None => {
                    new = found;
                    Some("the latency has gone to the other side")
                }
                Some(_) if ago(&known.started_at)? > settings.accepted() => {
                    Some("it has been so long like this that it is the usual now")
                }
                Some(found) => {
                    worse = self.go_on(known, found, now).await?;
                    None
                }
            },
            Look::Usual => match &known.usual_since {
                None => {
                    self.looks_usual(known, now).await?;
                    None
                }
                Some(since) => {
                    (ago(since)? >= settings.cooldown).then_some("the latency is as usual again")
                }
            },
            // Its target fails, or nobody checks it now
            Look::Unknown => (ago(&known.last_seen_at)? > settings.accepted())
                .then_some("for a long time there have been no checks to tell"),
        };
        match over {
            Some(why) => self.end(bus, known, why, now).await?,
            None => {
                let current = worse.as_ref().unwrap_or(known);
                self.make_sure_it_arrives(bus, current).await?;
            }
        }
        Ok(new)
    }

    /// What an operator said that was a false positive.
    async fn known_false(
        &self,
        entity: &str,
        protocol: &str,
        kind: AnomalyKind,
        now: DateTime<Utc>,
    ) -> Result<Vec<Anomaly>> {
        Ok(sqlx::query_as(
            "SELECT * FROM anomalies \
             WHERE entity_id = ? AND protocol = ? AND kind = ? AND false_positive = 1 \
               AND feedback_at >= ?",
        )
        .bind(entity)
        .bind(protocol)
        .bind(kind.as_str())
        .bind((now - REMEMBERED).to_rfc3339())
        .fetch_all(&self.storage.pool)
        .await?)
    }

    /// The process could stop just after storing it, or the engine could fail: until there is
    /// an incident as serious as it is, or it waits for the end of a silence or of an outage, it
    /// is sent again. An incident that somebody closed later counts, but not those of the
    /// previous anomalies.
    async fn make_sure_it_arrives(&self, bus: &EventBus, anomaly: &Anomaly) -> Result<()> {
        if anomaly.delivered {
            return Ok(());
        }
        let pool = &self.storage.pool;
        let arrived: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM incidents \
                            WHERE dedup_key = ?1 AND (?3 <> 'critical' OR severity = ?3) \
                              AND (state IN ('open', 'acknowledged') OR created_at >= ?2)) \
                 OR EXISTS (SELECT 1 FROM deferred_alerts \
                            WHERE dedup_key = ?1 AND (?3 <> 'critical' \
                              OR json_extract(event_json, '$.severity') = ?3))",
        )
        .bind(anomaly.dedup_key())
        .bind(&anomaly.started_at)
        .bind(&anomaly.severity)
        .fetch_one(pool)
        .await?;
        if !arrived {
            return Ok(bus.emit(detected(anomaly)?).await?);
        }
        sqlx::query("UPDATE anomalies SET delivered = 1 WHERE id = ?")
            .bind(&anomaly.id)
            .execute(pool)
            .await?;
        Ok(())
    }

    /// The same with the end: an incident whose anomaly is over would stay open for ever.
    async fn repeat_lost_ends(&self, bus: &EventBus) -> Result<()> {
        let pool = &self.storage.pool;
        for key in alerts_announced(pool, PREFIX).await? {
            // The id of an entity can have colons
            let mut parts = key[PREFIX.len()..].rsplitn(3, ':');
            let (kind, protocol, entity) = (parts.next(), parts.next(), parts.next());
            let last: Option<Anomaly> = sqlx::query_as(
                "SELECT * FROM anomalies WHERE entity_id = ? AND protocol = ? AND kind = ? \
                 ORDER BY started_at DESC LIMIT 1",
            )
            .bind(entity)
            .bind(protocol)
            .bind(kind)
            .fetch_optional(pool)
            .await?;
            if let Some(over) = last.filter(|last| last.ended_at.is_some()) {
                bus.emit(ended(&over, "it ended some time ago")).await?;
            }
        }
        Ok(())
    }

    async fn start(
        &self,
        bus: &EventBus,
        entity: &str,
        protocol: &str,
        found: Found,
        now: DateTime<Utc>,
    ) -> Result<()> {
        let pool = &self.storage.pool;
        let entity_type: Option<String> = sqlx::query_scalar(
            "SELECT entity_type FROM check_results WHERE entity_id = ? \
             ORDER BY observed_at DESC LIMIT 1",
        )
        .bind(entity)
        .fetch_optional(pool)
        .await?;
        let entity_type = parse_type(entity_type.as_deref().unwrap_or_default());
        let entity_type = format!("{entity_type:?}").to_lowercase();
        let kind = found.kind.as_str();
        let severity = name_of(&found.severity)?;
        let evidence = evidence_of(entity, &entity_type, protocol, &found)?;
        let stored: Anomaly = sqlx::query_as(
            "INSERT INTO anomalies (id, entity_id, entity_type, protocol, kind, severity, value, \
               baseline_mean, baseline_stddev, score, change, spread_change, description, \
               evidence, started_at, last_seen_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?15) \
             RETURNING *",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(entity)
        .bind(entity_type)
        .bind(protocol)
        .bind(kind)
        .bind(severity)
        .bind(found.value)
        .bind(found.baseline.mean)
        .bind(found.baseline.stddev)
        .bind(found.score)
        .bind(found.change)
        .bind(found.spread_change)
        .bind(found.description)
        .bind(evidence)
        .bind(now.to_rfc3339())
        .fetch_one(pool)
        .await?;
        Ok(bus.emit(detected(&stored)?).await?)
    }

    /// Its worst moment is what is kept, and what the feedback is about: returns it if it is
    /// this one. When it becomes critical its event has not arrived yet: the incident has to
    /// know.
    async fn go_on(
        &self,
        known: &Anomaly,
        found: &Found,
        now: DateTime<Utc>,
    ) -> Result<Option<Anomaly>> {
        let pool = &self.storage.pool;
        sqlx::query("UPDATE anomalies SET last_seen_at = ?, usual_since = NULL WHERE id = ?")
            .bind(now.to_rfc3339())
            .bind(&known.id)
            .execute(pool)
            .await?;
        if found.score.abs() <= known.score.abs() {
            return Ok(None);
        }
        let evidence = evidence_of(&known.entity_id, &known.entity_type, &known.protocol, found)?;
        // Not if somebody has just said something about what it was
        Ok(sqlx::query_as(
            "UPDATE anomalies SET delivered = (delivered AND severity = ?1), severity = ?1, \
               value = ?2, score = ?3, change = ?4, spread_change = ?5, description = ?6, \
               evidence = ?7 \
             WHERE id = ?8 AND false_positive IS NOT 1 RETURNING *",
        )
        .bind(name_of(&found.severity)?)
        .bind(found.value)
        .bind(found.score)
        .bind(found.change)
        .bind(found.spread_change)
        .bind(&found.description)
        .bind(evidence)
        .bind(&known.id)
        .fetch_optional(pool)
        .await?)
    }

    async fn looks_usual(&self, known: &Anomaly, now: DateTime<Utc>) -> Result<()> {
        sqlx::query("UPDATE anomalies SET usual_since = ? WHERE id = ?")
            .bind(now.to_rfc3339())
            .bind(&known.id)
            .execute(&self.storage.pool)
            .await?;
        Ok(())
    }

    /// Stored before it is told: see [`AnomalyDetector::repeat_lost_ends`].
    async fn end(
        &self,
        bus: &EventBus,
        anomaly: &Anomaly,
        why: &str,
        now: DateTime<Utc>,
    ) -> Result<()> {
        sqlx::query("UPDATE anomalies SET ended_at = ? WHERE id = ?")
            .bind(now.to_rfc3339())
            .bind(&anomaly.id)
            .execute(&self.storage.pool)
            .await?;
        Ok(bus.emit(ended(anomaly, why)).await?)
    }
}

/// Whether some anomaly has not ended, or its incident has not: they have to, also when the
/// detection is turned off.
pub async fn pending(pool: &SqlitePool) -> Result<bool> {
    let lasts: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM anomalies WHERE ended_at IS NULL)")
            .fetch_one(pool)
            .await?;
    Ok(lasts || !alerts_announced(pool, PREFIX).await?.is_empty())
}

/// JSON of what its event says.
fn evidence_of(entity: &str, entity_type: &str, protocol: &str, found: &Found) -> Result<String> {
    let kind = found.kind.as_str();
    Ok(serde_json::to_string(&AnomalyEvidence {
        entity_id: entity.to_string(),
        entity_type: entity_type.to_string(),
        metric: "latency_ms".to_string(),
        protocol: protocol.to_string(),
        anomaly_type: kind.to_string(),
        severity: name_of(&found.severity)?,
        current_value: found.value,
        baseline_mean: found.baseline.mean,
        baseline_stddev: found.baseline.stddev,
        z_score: found.score,
        sample_count: found.baseline.samples,
        window_start: found.baseline.from.to_rfc3339(),
        window_end: found.baseline.to.to_rfc3339(),
        rule_id: kind.to_string(),
        confidence: found.confidence,
        description: found.description.clone(),
    })?)
}

fn detected(anomaly: &Anomaly) -> Result<Event> {
    let evidence = EventEvidence {
        anomaly: Some(serde_json::from_str(&anomaly.evidence)?),
        ..Default::default()
    };
    let severity = serde_json::from_value(anomaly.severity.as_str().into())?;
    Ok(event(
        EventType::AnomalyDetected,
        anomaly,
        severity,
        evidence,
    ))
}

fn ended(anomaly: &Anomaly, why: &str) -> Event {
    let message = format!("{}: {} over, {why}", anomaly.entity_id, anomaly.kind);
    event(
        EventType::ThresholdRecovered,
        anomaly,
        Severity::Info,
        EventEvidence::default(),
    )
    .with_metadata("message".to_string(), message.into())
}

fn event(
    event_type: EventType,
    anomaly: &Anomaly,
    severity: Severity,
    evidence: EventEvidence,
) -> Event {
    let mut event = Event::new(
        event_type,
        anomaly.entity_id.clone(),
        parse_type(&anomaly.entity_type),
        severity,
        "anomaly_detector".to_string(),
        evidence,
    )
    .with_metadata("anomaly_id".to_string(), anomaly.id.as_str().into());
    event.dedup_key = anomaly.dedup_key();
    event
}

fn parse_type(text: &str) -> EntityType {
    serde_json::from_value(text.to_lowercase().into()).unwrap_or(EntityType::Device)
}

fn name_of(severity: &Severity) -> Result<String> {
    Ok(serde_json::from_value(serde_json::to_value(severity)?)?)
}

#[derive(Debug, Default, Clone)]
pub struct AnomalyFilter {
    pub entity_id: Option<String>,
    pub kind: Option<AnomalyKind>,
    pub active: Option<bool>,
    pub false_positive: Option<bool>,
}

/// The last ones first, and how many there are.
pub async fn list(
    pool: &SqlitePool,
    filter: &AnomalyFilter,
    limit: i64,
    offset: i64,
) -> Result<(Vec<Anomaly>, i64)> {
    const MATCHING: &str = "FROM anomalies WHERE (?1 IS NULL OR entity_id = ?1) \
                            AND (?2 IS NULL OR kind = ?2) AND (?3 IS NULL OR (ended_at IS NULL) = ?3) \
                            AND (?4 IS NULL OR false_positive = ?4)";
    let kind = filter.kind.map(AnomalyKind::as_str);
    let total = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT COUNT(*) {MATCHING}")))
        .bind(&filter.entity_id)
        .bind(kind)
        .bind(filter.active)
        .bind(filter.false_positive)
        .fetch_one(pool)
        .await?;
    let rows = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT * {MATCHING} ORDER BY started_at DESC, id LIMIT ?5 OFFSET ?6"
    )))
    .bind(&filter.entity_id)
    .bind(kind)
    .bind(filter.active)
    .bind(filter.false_positive)
    .bind(limit)
    .bind(offset)
    .fetch_all(pool)
    .await?;
    Ok((rows, total))
}

/// Records what an operator says about an anomaly; `None` if there is no such one.
pub async fn give_feedback(
    pool: &SqlitePool,
    id: &str,
    false_positive: bool,
    actor: &str,
    now: DateTime<Utc>,
) -> Result<Option<Anomaly>> {
    Ok(sqlx::query_as(
        "UPDATE anomalies SET false_positive = ?, feedback_by = ?, feedback_at = ? \
         WHERE id = ? RETURNING *",
    )
    .bind(false_positive)
    .bind(actor)
    .bind(now.to_rfc3339())
    .bind(id)
    .fetch_optional(pool)
    .await?)
}

/// Deletes the ones that ended before `days` ago, unless their feedback still counts.
pub async fn prune(pool: &SqlitePool, now: DateTime<Utc>, days: u32) -> Result<u64> {
    let deleted = sqlx::query(
        "DELETE FROM anomalies WHERE ended_at < ?1 \
           AND (feedback_at IS NULL OR feedback_at < ?2)",
    )
    .bind((now - Duration::days(days.into())).to_rfc3339())
    .bind((now - REMEMBERED).to_rfc3339())
    .execute(pool)
    .await?;
    Ok(deleted.rows_affected())
}
