//! Warns before an interface, a CPU or a memory runs out (Objective 14). The `capacity_planning`
//! job looks at the trend of the SNMP history. What has been over its threshold for a day, or
//! will be within `capacity.warn_within_days`, opens an incident that ends when it no longer is.

use crate::capacity_devices::{device_capacity, Thresholds};
use crate::capacity_interfaces::{interface_capacity, Assessment, GONE_DAYS, STALE_DAYS, WEEKLY};
use crate::config::CapacityConfig;
use crate::events::{
    EntityType, Event, EventBus, EventEvidence, EventType, Severity, ThresholdEvidence,
};
use crate::mac::reveals_mac;
use anyhow::Result;
use chrono::{DateTime, Duration, Utc};
use sqlx::SqlitePool;
use std::collections::HashMap;

/// Of the `dedup_key` of the alerts.
const PREFIX: &str = "capacity:";
/// New alerts in one look, the most urgent first: the others wait for the next one.
const MAX_NEW: usize = 20;
/// A growth is told when it has been there this long, and it ends when it has not been there this
/// long. The trend moves with each day that comes in or goes out, and a jump of the level that
/// is hidden in the rhythm of the week looks like a growth for a day and a half.
const PERSISTS: Duration = Duration::hours(48);
/// Of the growth, what the low end of its interval has to be. With less it may well be nothing.
const SURE: f64 = 0.25;
/// What somebody closes by hand is not told again in this time, unless it gets worse or it has
/// been well in between.
const CLOSED_BY_HAND: Duration = Duration::days(7);
/// What was announced ends when it is this much further from the limits, so that what moves
/// around them does not come and go.
const DAYS_TO_END: f64 = 1.5;
const USE_TO_END: f64 = 0.9;

struct Resource {
    key: String,
    target_id: String,
    /// `the cpu`, or the interface
    name: String,
    threshold: f64,
    trend: Assessment,
}

/// An alert of the incidents. Of several the greatest one counts: what is active, or else the
/// last one that somebody closed by hand.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Known {
    active: bool,
    closed_at: Option<DateTime<Utc>>,
    severity: Severity,
}

/// What there is to remember of a resource from one look to the next one.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Memory {
    /// It is about to run out, which has not been told yet. If not, it is well after having told
    /// something
    growing: bool,
    since: DateTime<Utc>,
}

/// What to say of a resource in this look, and how many days it has left if it is new.
enum Say {
    New(f64, Box<Event>),
    Over(&'static str),
}

#[derive(Default)]
pub struct CapacityWatch {
    /// The first look
    started: Option<DateTime<Utc>>,
    /// The table `capacity_watch`
    memory: HashMap<String, Memory>,
}

impl CapacityWatch {
    /// Announces what is running out and what no longer is.
    pub async fn run(
        &mut self,
        pool: &SqlitePool,
        bus: &EventBus,
        config: &CapacityConfig,
        now: DateTime<Utc>,
    ) -> Result<()> {
        let known = known(pool, now).await?;
        // Turned off, everything ends
        let (resources, why) = match config.warns() {
            true => (resources(pool, config, now).await?, "it has no history"),
            false => (Vec::new(), "nobody looks at it any more"),
        };
        self.memory = memory(pool).await?;
        let before = self.memory.clone();
        let events = self.look(resources, known, config.warn_within_days.into(), now, why);
        remember(pool, &before, &self.memory).await?;
        for event in events {
            bus.emit(event).await?;
        }
        Ok(())
    }

    /// `gone`: why what is known and is not among the resources ends.
    fn look(
        &mut self,
        resources: Vec<Resource>,
        mut known: HashMap<String, Known>,
        within: f64,
        now: DateTime<Utc>,
        gone: &str,
    ) -> Vec<Event> {
        // The one that was not looking may have been us
        let just_started = now - *self.started.get_or_insert(now) <= Duration::days(1);
        let (mut new, mut events) = (Vec::new(), Vec::new());
        let mut memory = HashMap::new();
        for resource in resources {
            let known = known.remove(&resource.key);
            let last = self.memory.get(&resource.key).copied();
            let (kept, say) = resource.judge(known, last, within, now, just_started);
            match say {
                Some(Say::New(days, event)) => new.push((days, event)),
                Some(Say::Over(why)) => events.push(over(&resource.key, why)),
                None => {}
            }
            memory.extend(kept.map(|kept| (resource.key, kept)));
        }
        self.memory = memory;
        for (key, _) in known.iter().filter(|(_, known)| known.active) {
            events.push(over(key, gone));
        }
        new.sort_by(|(a, _), (b, _)| a.total_cmp(b));
        events.extend(new.into_iter().take(MAX_NEW).map(|(_, event)| *event));
        events
    }
}

impl Resource {
    /// What to remember of it, and what to say.
    fn judge(
        &self,
        known: Option<Known>,
        last: Option<Memory>,
        within: f64,
        now: DateTime<Utc>,
        just_started: bool,
    ) -> (Option<Memory>, Option<Say>) {
        let active = known.as_ref().is_some_and(|known| known.active);
        let closed_at = known.as_ref().and_then(|known| known.closed_at);
        // What was before somebody closed it does not count, and if there is something later it
        // has been well: what comes now is another one
        let last = last.filter(|last| closed_at.is_none_or(|closed_at| last.since > closed_at));
        let told = known.map(|known| known.severity);
        let told = told.filter(|_| active || last.is_none());
        let now_is = |growing| {
            let same = last.filter(|last| last.growing == growing);
            same.unwrap_or(Memory {
                growing,
                since: now,
            })
        };

        if self.trend.last_day < -STALE_DAYS {
            let gone = active && !just_started && self.trend.last_day < -GONE_DAYS;
            return (last, gone.then_some(Say::Over("it has no recent history")));
        }
        if self.is_over() {
            let worse = told.is_none_or(|told| told < Severity::Critical);
            let say = worse.then(|| Say::New(0.0, Box::new(self.too_much())));
            return (last.filter(|_| !active), say);
        }
        let days = self.days_left(within).filter(|_| told.is_none());
        if let Some(days) = days {
            let growing = now_is(true);
            let lasts = now - growing.since >= PERSISTS;
            let event = || Box::new(self.about_to_run_out(days, within));
            let say = lasts.then(|| Say::New(days, event()));
            return (Some(growing), say);
        }
        if (active || closed_at.is_some()) && self.is_well(within) {
            let well = now_is(false);
            // The average of a day does not move like a trend does
            let lasts = told == Some(Severity::Critical) || now - well.since >= PERSISTS;
            let say = (active && lasts).then_some(Say::Over("it is no longer about to run out"));
            return (Some(well), say);
        }
        // Neither one thing nor the other
        let last = last.filter(|_| closed_at.is_some());
        let last = last.map(|last| Memory {
            growing: false,
            ..last
        });
        (last, None)
    }

    /// Whether its average of the last day reaches the threshold.
    fn is_over(&self) -> bool {
        let day = self.trend.last_24h_pct;
        day.is_some_and(|day| day >= self.threshold)
    }

    /// Days until the threshold, if they are few and it is clear that it grows.
    fn days_left(&self, within: f64) -> Option<f64> {
        let fit = self.trend.fit.as_ref()?;
        let days = self.trend.time_to_threshold.as_ref()?.days?;
        // Without two weeks of history the rhythm of the week looks like a growth, but nothing
        // that goes up and down is this close to a line
        let clear = fit.model == WEEKLY || fit.r2 >= 0.9 && fit.n >= 72;
        let sure = fit.slope_low_per_day >= SURE * fit.slope_per_day;
        Some(days).filter(|days| clear && sure && *days <= within)
    }

    /// Whether it is so far from its limits that what was told is over. Without a trend, as after
    /// a jump, or without the hours of a day, nobody knows.
    fn is_well(&self, within: f64) -> bool {
        let trend = &self.trend;
        let (Some(fit), Some(day)) = (&trend.fit, trend.last_24h_pct) else {
            return false;
        };
        let days = trend.time_to_threshold.as_ref().and_then(|time| time.days);
        let grows = fit.model == WEEKLY || fit.r2 >= 0.5;
        let soon = grows && days.is_some_and(|days| days <= within * DAYS_TO_END);
        day < USE_TO_END * self.threshold && !soon
    }

    fn too_much(&self) -> Event {
        let (target_id, name) = (&self.target_id, &self.name);
        let day = self.trend.last_24h_pct.unwrap_or_default();
        let evidence = ThresholdEvidence {
            metric: format!("use of {name} in 24 h (%)"),
            value: day,
            threshold: self.threshold,
            operator: ">=".to_string(),
        };
        let message = format!("{target_id}: the use of {name} was {day:.0} % in its last 24 hours");
        self.breached(Severity::Critical, message, evidence)
    }

    fn about_to_run_out(&self, days: f64, within: f64) -> Event {
        let (target_id, name, threshold) = (&self.target_id, &self.name, self.threshold);
        let evidence = ThresholdEvidence {
            metric: format!("days until {name} is at {threshold} %"),
            value: days,
            threshold: within,
            operator: "<=".to_string(),
        };
        let growth = self.trend.fit.as_ref().map_or(0.0, |f| f.slope_per_day);
        let interval = self.trend.time_to_threshold.as_ref();
        let interval = interval.and_then(|t| t.days_low.zip(t.days_high));
        let (low, high) = interval.unwrap_or((days, days));
        let when = match days < 1.0 {
            true => format!("It is about to get to {threshold} %"),
            false => format!(
                "It gets to {threshold} % in {days:.0} days (between {low:.0} and {high:.0})"
            ),
        };
        let message = format!(
            "{target_id}: the average use of {name} is {:.0} % and grows {growth:.1} points a day. \
             {when}",
            self.trend.current_pct.unwrap_or_default()
        );
        self.breached(Severity::Warning, message, evidence)
    }

    fn breached(&self, severity: Severity, message: String, evidence: ThresholdEvidence) -> Event {
        let breached = EventType::ThresholdBreached;
        event(breached, &self.key, severity, message, Some(evidence))
    }
}

fn target_of(key: &str) -> &str {
    let rest = key.strip_prefix(PREFIX).unwrap_or(key);
    // The id of a target can have colons
    rest.rsplit_once(':').map_or(rest, |(target, _)| target)
}

fn over(key: &str, why: &str) -> Event {
    let message = format!("{}: {why}", target_of(key));
    event(
        EventType::ThresholdRecovered,
        key,
        Severity::Info,
        message,
        None,
    )
}

fn event(
    event_type: EventType,
    key: &str,
    severity: Severity,
    message: String,
    threshold: Option<ThresholdEvidence>,
) -> Event {
    let evidence = EventEvidence {
        threshold,
        ..Default::default()
    };
    // Of the device: its silences and outages are also those of its interfaces
    let mut event = Event::new(
        event_type,
        target_of(key).to_string(),
        EntityType::Device,
        severity,
        "capacity".to_string(),
        evidence,
    )
    .with_metadata("message".to_string(), message.into());
    event.dedup_key = key.to_string();
    event
}

/// What the incidents know, also after a restart, and what somebody has just closed.
async fn known(pool: &SqlitePool, now: DateTime<Utc>) -> Result<HashMap<String, Known>> {
    // As a range, which the index can use: nothing comes after the last character of Unicode
    let rows: Vec<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT dedup_key, severity, \
                CASE WHEN state IN ('open', 'acknowledged') THEN NULL ELSE resolved_at END \
         FROM incidents \
         WHERE dedup_key >= ?1 AND dedup_key < ?1 || char(1114111) \
           AND (state IN ('open', 'acknowledged') \
                OR (resolved_by IS NOT 'auto' AND resolved_at >= ?2)) \
         UNION ALL \
         SELECT dedup_key, json_extract(event_json, '$.severity'), NULL FROM deferred_alerts \
         WHERE instr(dedup_key, ?1) = 1",
    )
    .bind(PREFIX)
    .bind((now - CLOSED_BY_HAND).to_rfc3339())
    .fetch_all(pool)
    .await?;
    let mut alerts = Vec::new();
    for (key, severity, closed_at) in rows {
        let known = Known {
            active: closed_at.is_none(),
            closed_at: closed_at.map(|at| at.parse()).transpose()?,
            severity: serde_json::from_value(severity.into())?,
        };
        alerts.push((key, known));
    }
    // The last one of each key stays
    alerts.sort();
    Ok(alerts.into_iter().collect())
}

async fn memory(pool: &SqlitePool) -> Result<HashMap<String, Memory>> {
    let rows: Vec<(String, bool, String)> =
        sqlx::query_as("SELECT resource, growing, since FROM capacity_watch")
            .fetch_all(pool)
            .await?;
    let mut memory = HashMap::new();
    for (key, growing, since) in rows {
        let since = since.parse()?;
        memory.insert(key, Memory { growing, since });
    }
    Ok(memory)
}

/// Writes what is not as before.
async fn remember(
    pool: &SqlitePool,
    before: &HashMap<String, Memory>,
    after: &HashMap<String, Memory>,
) -> Result<()> {
    if before == after {
        return Ok(());
    }
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    for key in before.keys().filter(|key| !after.contains_key(*key)) {
        sqlx::query("DELETE FROM capacity_watch WHERE resource = ?")
            .bind(key)
            .execute(&mut *tx)
            .await?;
    }
    for (key, memory) in after.iter().filter(|(key, m)| before.get(*key) != Some(m)) {
        sqlx::query(
            "INSERT OR REPLACE INTO capacity_watch (resource, growing, since) VALUES (?, ?, ?)",
        )
        .bind(key)
        .bind(memory.growing)
        .bind(memory.since.to_rfc3339())
        .execute(&mut *tx)
        .await?;
    }
    Ok(tx.commit().await?)
}

/// Whether something is announced or remembered: turned off, the job still has to end it.
pub async fn pending(pool: &SqlitePool) -> Result<bool> {
    let known = known(pool, Utc::now()).await?;
    Ok(known.values().any(|known| known.active) || !memory(pool).await?.is_empty())
}

async fn resources(
    pool: &SqlitePool,
    config: &CapacityConfig,
    now: DateTime<Utc>,
) -> Result<Vec<Resource>> {
    let window = Duration::seconds(config.lookback_window_seconds);
    let threshold = config.saturation_threshold_pct;
    let mut resources = Vec::new();
    for port in interface_capacity(pool, now, window, threshold, None).await? {
        let name = port.if_name.filter(|n| !n.is_empty() && !reveals_mac(n));
        resources.push(Resource {
            key: format!("{PREFIX}{}:if{}", port.target_id, port.if_index),
            target_id: port.target_id,
            name: name.unwrap_or_else(|| format!("interface {}", port.if_index)),
            threshold,
            trend: port.trend,
        });
    }
    for device in device_capacity(pool, now, window, Thresholds::default(), None).await? {
        for resource in device.resources {
            resources.push(Resource {
                key: format!("{PREFIX}{}:{}", device.target_id, resource.resource),
                target_id: device.target_id.clone(),
                name: format!("the {}", resource.resource),
                threshold: resource.threshold_pct,
                trend: resource.assessment,
            });
        }
    }
    Ok(resources)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capacity_interfaces::assess;
    use rand::{rngs::StdRng, Rng, SeedableRng};
    use std::f64::consts::TAU;
    use std::ops::Range;

    /// Looks each hour of these days, with the two weeks of history that are kept, at a resource
    /// with these averages (none if it is `NAN`): what was told, and when.
    fn days_of(days: Range<usize>, value: impl Fn(f64) -> f64) -> Vec<(f64, Severity, Event)> {
        let hours = (0..days.end * 24).map(|h| value(h as f64 / 24.0));
        let values: Vec<f64> = hours.collect();
        let mut watch = CapacityWatch::default();
        let mut alert: Option<Severity> = None;
        let mut told = Vec::new();
        for hour in days.start * 24 + 1..values.len() {
            let first = hour.saturating_sub(14 * 24);
            let ago = |h: usize| (h as f64 - hour as f64 - 0.5) / 24.0;
            let points = (first..hour).map(|h| (ago(h), values[h]));
            let points: Vec<_> = points.filter(|(_, value)| !value.is_nan()).collect();
            let resource = Resource {
                key: "capacity:sw-1:if7".to_string(),
                target_id: "sw-1".to_string(),
                name: "Gi0/7".to_string(),
                threshold: 80.0,
                trend: assess(&points, 80.0),
            };
            let known = alert.clone().map(|severity| {
                let known = Known {
                    active: true,
                    closed_at: None,
                    severity,
                };
                (resource.key.clone(), known)
            });
            let now = now() + Duration::hours(hour as i64);
            for event in watch.look(vec![resource], known.into_iter().collect(), 14.0, now, "") {
                let severity = event.severity.clone();
                alert = Some(severity.clone()).filter(|severity| *severity > Severity::Info);
                told.push((hour as f64 / 24.0, severity, event));
            }
        }
        told
    }

    /// A Monday
    fn now() -> DateTime<Utc> {
        "2026-01-05T00:00:00Z".parse().unwrap()
    }

    fn severities(told: &[(f64, Severity, Event)]) -> Vec<Severity> {
        told.iter()
            .map(|(_, severity, _)| severity.clone())
            .collect()
    }

    fn hour(day: f64) -> f64 {
        day.fract() * 24.0
    }

    fn office_hours(day: f64) -> bool {
        (9.0..18.0).contains(&hour(day)) && day % 7.0 < 5.0
    }

    fn noise(spread: f64) -> impl Fn(f64) -> f64 {
        move |day| {
            let mut random = StdRng::seed_from_u64((day * 24.0).round() as u64);
            (0..12).map(|_| random.gen_range(-0.5..0.5)).sum::<f64>() * spread
        }
    }

    #[test]
    fn what_only_goes_up_and_down_is_not_told() {
        let noise = noise(20.0);
        let rhythms: [(&str, &dyn Fn(f64) -> f64); 6] = [
            ("weekdays", &|day| if day % 7.0 < 5.0 { 60.0 } else { 15.0 }),
            ("weekends", &|day| if day % 7.0 < 5.0 { 15.0 } else { 60.0 }),
            ("office", &|day| if office_hours(day) { 95.0 } else { 10.0 }),
            ("day and night", &|day| 40.0 + 35.0 * (day * TAU).sin()),
            ("noise", &|day| 60.0 + noise(day)),
            ("nothing", &|_| 0.0),
        ];
        for (name, value) in rhythms {
            let told = days_of(0..60, value);
            assert!(told.is_empty(), "{name}: {told:?}");
        }
    }

    #[test]
    fn a_jump_or_a_busy_day_is_not_a_growth() {
        // At any moment of the week, and also hidden in a rhythm
        for day_of_week in 0..7 {
            let at = 30.0 + f64::from(day_of_week) + 0.4;
            let after = |day: f64| if day < at { 0.0 } else { 1.0 };
            let told = days_of(28..54, |day| 40.0 + 30.0 * after(day));
            assert!(told.is_empty(), "{at}: {told:?}");
            let told = days_of(28..54, |day| {
                40.0 + 20.0 * after(day) + 15.0 * (day * TAU).sin()
            });
            assert!(told.is_empty(), "{at}: {told:?}");
            let told = days_of(28..54, |day| {
                let work = if office_hours(day) { 50.0 } else { 10.0 };
                work + 25.0 * after(day)
            });
            assert!(told.is_empty(), "{at}: {told:?}");
            // A backup that takes a day and a half: it is too much, and it ends
            let told = days_of(28..54, |day| {
                if (at..at + 1.5).contains(&day) {
                    95.0
                } else {
                    20.0
                }
            });
            let expected = [Severity::Critical, Severity::Info];
            assert_eq!(severities(&told), expected, "{at}: {told:?}");
            assert!(told[1].0 < at + 2.0, "{told:?}");
        }
    }

    #[test]
    fn what_grows_is_told_in_advance_and_again_when_it_is_too_much() {
        let expected = [Severity::Warning, Severity::Critical];
        let noise = noise(5.0);
        type Growth<'a> = (&'a str, f64, &'a dyn Fn(f64) -> f64);
        let growths: [Growth; 3] = [
            ("line", 90.0, &|day| 35.0 + day / 2.0),
            ("day and night", 90.0, &|day| {
                35.0 + day / 2.0 + 20.0 * (day * TAU).sin() + noise(day)
            }),
            // 60 on weekdays: its average is 5 days behind
            ("weekdays", 94.3, &|day| {
                20.0 + day / 2.0 + if day % 7.0 < 5.0 { 18.0 } else { 0.0 }
            }),
        ];
        for (name, reached, value) in growths {
            let told = days_of(0..110, value);
            assert_eq!(severities(&told), expected, "{name}: {told:?}");
            let (day, _, event) = &told[0];
            let left = event.evidence.threshold.as_ref().unwrap().value;
            assert!((left - 12.0).abs() < 1.5, "{name}: {left}");
            assert!((day + left - reached).abs() < 2.0, "{name}: {day} {left}");
        }
    }

    #[test]
    fn a_leak_is_told_before_there_are_two_weeks_of_history() {
        // From 30 to 90 % in twelve days, and it starts again
        let told = days_of(0..24, |day| 30.0 + 5.0 * (day % 12.0));
        let expected = [Severity::Warning, Severity::Critical, Severity::Info];
        assert_eq!(severities(&told)[..3], expected, "{told:?}");
        assert!(told[0].0 < 6.0, "{told:?}");
    }

    #[test]
    fn what_is_not_always_there_does_not_come_and_go() {
        let whole = [Severity::Critical];
        for gap in [6.0, 13.0, 18.0, 30.0, 50.0] {
            let off = 5.0..5.0 + gap / 24.0;
            let told = days_of(0..12, |day| match off.contains(&day) {
                true => f64::NAN,
                false => 95.0,
            });
            assert_eq!(severities(&told), whole, "{gap}: {told:?}");
        }
        // It comes back with nothing to do: what it was before says nothing of now
        for gap in [60.0, 84.0, 108.0, 144.0, 192.0] {
            let told = days_of(0..18, |day| match day - 5.0 {
                before if before < 0.0 => 95.0,
                off if off < gap / 24.0 => f64::NAN,
                _ => 5.0,
            });
            let expected = [Severity::Critical, Severity::Info];
            assert_eq!(severities(&told), expected, "{gap}: {told:?}");
        }
        // A port of an office, that is off at night and on weekends
        let told = days_of(0..28, |day| match office_hours(day) {
            true => 100.0,
            false => f64::NAN,
        });
        assert_eq!(severities(&told), whole, "{told:?}");
    }

    /// A CPU with this use for two days, until some days ago.
    fn cpu(id: &str, pct: f64, last_day: f64) -> Resource {
        let hours = (0..48).rev().map(|h| last_day - f64::from(h) / 24.0);
        let points: Vec<_> = hours.map(|day| (day, pct)).collect();
        Resource {
            key: format!("{PREFIX}{id}:cpu"),
            target_id: id.to_string(),
            name: "the cpu".to_string(),
            threshold: 80.0,
            trend: assess(&points, 80.0),
        }
    }

    /// Closed by hand an hour ago, or active.
    fn known_as(id: &str, severity: Severity, active: bool) -> HashMap<String, Known> {
        let known = Known {
            active,
            closed_at: (!active).then(|| now() - Duration::hours(1)),
            severity,
        };
        HashMap::from([(format!("{PREFIX}{id}:cpu"), known)])
    }

    #[test]
    fn what_somebody_closes_is_not_told_again_unless_it_gets_worse() {
        let mut watch = CapacityWatch::default();
        let mut look = |pct, severity, active| {
            let known = known_as("a:b", severity, active);
            watch.look(vec![cpu("a:b", pct, 0.0)], known, 14.0, now(), "")
        };
        assert!(look(90.0, Severity::Critical, false).is_empty());
        let events = look(90.0, Severity::Warning, false);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].severity, Severity::Critical);
        assert_eq!(
            (events[0].entity_id.as_str(), events[0].dedup_key.as_str()),
            ("a:b", "capacity:a:b:cpu")
        );
        // It is over: there is nothing to end but what is active
        assert!(look(20.0, Severity::Critical, false).is_empty());
        let events = look(20.0, Severity::Critical, true);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, EventType::ThresholdRecovered);
        assert_eq!(events[0].entity_id, "a:b");
        // A little under the limit is not over
        assert!(look(75.0, Severity::Critical, true).is_empty());
        assert_eq!(look(71.0, Severity::Critical, true).len(), 1);
    }

    #[test]
    fn what_was_well_after_somebody_closed_it_is_told_again() {
        let mut watch = CapacityWatch::default();
        let mut look = |pct, hours, closed_hours: i64| {
            let mut known = known_as("sw", Severity::Critical, false);
            let closed_at = now() + Duration::hours(closed_hours);
            known
                .values_mut()
                .for_each(|k| k.closed_at = Some(closed_at));
            let now = now() + Duration::hours(hours);
            let events = watch.look(vec![cpu("sw", pct, 0.0)], known, 14.0, now, "");
            severities(
                &events
                    .iter()
                    .map(|e| (0.0, e.severity.clone(), e.clone()))
                    .collect::<Vec<_>>(),
            )
        };
        assert!(look(95.0, 0, -1).is_empty());
        assert!(look(75.0, 1, -1).is_empty(), "neither well nor too much");
        assert!(look(95.0, 2, -1).is_empty());
        assert!(look(20.0, 3, -1).is_empty());
        assert_eq!(look(95.0, 4, -1), [Severity::Critical]);
        assert_eq!(look(95.0, 5, -1), [Severity::Critical], "it did not arrive");
        // Closed again
        assert!(look(95.0, 6, 5).is_empty());
        assert!(look(95.0, 7, 5).is_empty());
    }

    /// What grows this much a day since three weeks ago, until this use now.
    fn growing(per_day: f64, now_pct: f64) -> Resource {
        let hours = (0..21 * 24).rev().map(|h| -f64::from(h) / 24.0);
        let points: Vec<_> = hours.map(|day| (day, now_pct + per_day * day)).collect();
        Resource {
            trend: assess(&points, 80.0),
            ..cpu("sw", 0.0, 0.0)
        }
    }

    #[test]
    fn a_growth_ends_when_it_has_not_been_there_for_two_days() {
        let mut watch = CapacityWatch::default();
        let mut look = |per_day, pct, hours| {
            let known = known_as("sw", Severity::Warning, true);
            let now = now() + Duration::hours(hours);
            let resource = growing(per_day, pct);
            watch.look(vec![resource], known, 14.0, now, "").len()
        };
        // Twenty days left are more than `within`, but not enough to say that it is over
        assert_eq!((look(0.5, 70.0, 0), look(0.5, 70.0, 50)), (0, 0));
        // Now they are thirty
        assert_eq!((look(0.5, 65.0, 51), look(0.5, 65.0, 98)), (0, 0));
        assert_eq!((look(0.5, 70.0, 99), look(0.5, 65.0, 100)), (0, 0));
        assert_eq!((look(0.5, 65.0, 147), look(0.5, 65.0, 148)), (0, 1));
    }

    #[test]
    fn what_was_under_its_threshold_the_last_day_is_not_critical() {
        // Sunday, after a week of work that goes up
        let points = |day: f64| {
            let work = if (21.0 + day) % 7.0 < 5.0 { 30.0 } else { 0.0 };
            (day, 67.0 + day / 2.0 + work - 8.6)
        };
        let hours = (0..21 * 24).rev().map(|h| -f64::from(h) / 24.0 - 0.02);
        let points: Vec<_> = hours.map(points).collect();
        let resource = || Resource {
            trend: assess(&points, 80.0),
            ..cpu("sw", 0.0, 0.0)
        };
        let day = resource().trend.last_24h_pct.unwrap();
        assert!(
            day < 60.0 && resource().trend.current_pct.unwrap() > 79.0,
            "{day}"
        );
        let mut watch = CapacityWatch::default();
        assert!(watch
            .look(vec![resource()], HashMap::new(), 14.0, now(), "")
            .is_empty());
        let later = now() + PERSISTS;
        let events = watch.look(vec![resource()], HashMap::new(), 14.0, later, "");
        assert_eq!(events[0].severity, Severity::Warning);
        let message = events[0].metadata["message"].as_str().unwrap();
        assert!(message.contains("about to get to 80 %"), "{message}");
    }

    #[test]
    fn the_most_urgent_go_first_and_the_others_later() {
        let mut watch = CapacityWatch::default();
        let all = || (0..25).map(|n| cpu(&n.to_string(), 90.0, 0.0)).collect();
        let first = watch.look(all(), HashMap::new(), 14.0, now(), "");
        assert_eq!(first.len(), MAX_NEW);
        let known: HashMap<_, _> = (0..25)
            .flat_map(|n| known_as(&n.to_string(), Severity::Critical, true))
            .filter(|(key, _)| first.iter().any(|event| event.dedup_key == *key))
            .collect();
        let rest = watch.look(all(), known, 14.0, now(), "");
        assert_eq!(rest.len(), 25 - MAX_NEW);
        assert!(rest.iter().all(|e| e.severity == Severity::Critical));
    }

    #[test]
    fn without_history_it_ends_if_we_have_been_looking() {
        let mut watch = CapacityWatch::default();
        let mut look = |last_day, hours| {
            let known = known_as("sw", Severity::Critical, true);
            let now = now() + Duration::hours(hours);
            watch.look(vec![cpu("sw", 90.0, last_day)], known, 14.0, now, "")
        };
        // The first look, after four days stopped
        assert!(look(-4.0, 0).is_empty());
        assert!(look(-0.9, 25).is_empty());
        assert!(look(-2.9, 25).is_empty());
        let events = look(-3.1, 25);
        assert_eq!(events.len(), 1);
        let why = events[0].metadata["message"].as_str().unwrap();
        assert_eq!(why, "sw: it has no recent history");
        // Nobody knows how it is now
        let mut watch = CapacityWatch::default();
        let old = vec![cpu("sw", 90.0, -3.0)];
        assert!(watch.look(old, HashMap::new(), 14.0, now(), "").is_empty());
    }

    #[test]
    fn what_is_not_there_any_more_ends() {
        let known = known_as("sw", Severity::Warning, true);
        let events = CapacityWatch::default().look(vec![], known, 14.0, now(), "it is off");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].metadata["message"], "sw: it is off");
        let known = known_as("sw", Severity::Warning, false);
        let events = CapacityWatch::default().look(vec![], known, 14.0, now(), "it is off");
        assert!(events.is_empty());
    }
}
