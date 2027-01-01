//! Detection of unusual latencies: the detectors over a series, and the life of an anomaly
//! through the job, the incident engine and the feedback of an operator.

use chrono::{DateTime, Duration, Utc};
use netwatch::anomaly::{
    detect, give_feedback, list, prune, AnomalyDetector, AnomalyFilter, AnomalyKind, Settings,
};
use netwatch::config::{AnomalyConfig, Config};
use netwatch::events::{Event, EventBus, EventType, Severity};
use netwatch::incidents::{IncidentEngine, IncidentSeverity, IncidentState, IncidentStore};
use netwatch::silences::{EntityLabels, NewSilence, SilenceStore};
use netwatch::storage::Storage;
use std::sync::Arc;

type Series = Vec<(DateTime<Utc>, f64)>;

/// One check a minute; the last value is the one of now.
fn series(now: DateTime<Utc>, values: &[f64]) -> Series {
    let count = values.len() as i64;
    let at = |i: usize| now - Duration::minutes(count - 1 - i as i64);
    values
        .iter()
        .enumerate()
        .map(|(i, v)| (at(i), *v))
        .collect()
}

/// `count` values around `mean`, `spread` above and below.
fn around(mean: f64, spread: f64, count: usize) -> Vec<f64> {
    let side = |i| if i % 2 == 0 { spread } else { -spread };
    (0..count).map(|i| mean + side(i)).collect()
}

fn settings(kinds: &[AnomalyKind]) -> Settings {
    let mut settings = Settings::new(&AnomalyConfig::default());
    settings.detectors = kinds.iter().copied().collect();
    settings
}

fn found(values: &[f64], kinds: &[AnomalyKind]) -> Vec<(AnomalyKind, Severity)> {
    let now = Utc::now();
    let found = detect(&series(now, values), &settings(kinds), now);
    found.into_iter().map(|f| (f.kind, f.severity)).collect()
}

const ALL: [AnomalyKind; 3] = [
    AnomalyKind::Spike,
    AnomalyKind::Drift,
    AnomalyKind::PatternBreak,
];

#[test]
fn without_a_floor_a_millisecond_is_enough_where_nothing_ever_changed() {
    let now = Utc::now();
    let mut config = AnomalyConfig {
        min_absolute_change: Some(0.0),
        ..AnomalyConfig::default()
    };
    let values = |last| [vec![20.0; 70], vec![last]].concat();
    let look = |config: &AnomalyConfig, last| {
        detect(&series(now, &values(last)), &Settings::new(config), now).len()
    };
    assert_eq!(look(&config, 21.0), 1);
    assert_eq!(look(&config, 20.0), 0);
    config.min_absolute_change = Some(10.0);
    assert_eq!(look(&config, 21.0), 0);
}

#[test]
fn checks_that_are_far_apart_count_too() {
    // One every 5 minutes: a drift is the last five of them
    let now = Utc::now();
    let values = [around(50.0, 5.0, 20), vec![70.0; 5]].concat();
    let sparse: Series = (0..25)
        .map(|i| now - Duration::minutes(5 * (24 - i)))
        .zip(values)
        .collect();
    let mut settings = settings(&[AnomalyKind::Drift]);
    assert_eq!(detect(&sparse, &settings, now).len(), 1);
    // And a look an hour sees the spike of half an hour ago
    let hourly = AnomalyConfig {
        interval: Some(3600),
        ..AnomalyConfig::default()
    };
    settings = Settings::new(&hourly);
    settings.detectors = [AnomalyKind::Spike].into();
    let mut values = around(50.0, 5.0, 120);
    values[90] = 500.0;
    assert_eq!(detect(&series(now, &values), &settings, now).len(), 1);
}

#[test]
fn what_is_usual_is_not_an_anomaly() {
    assert!(found(&around(50.0, 5.0, 130), &ALL).is_empty());
    assert!(found(&[20.0; 130], &ALL).is_empty());
    // Unusual, but nobody notices 3 ms
    let mut values = around(1.0, 0.1, 130);
    values.extend([4.0; 5]);
    assert!(found(&values, &ALL).is_empty());
    // Too little is known
    assert!(found(&[10.0, 10.0, 10.0, 500.0], &ALL).is_empty());
}

#[test]
fn one_check_far_from_the_usual_is_a_spike() {
    let spike = [AnomalyKind::Spike];
    let last = |mut values: Vec<f64>, value| {
        values.push(value);
        found(&values, &spike)
    };
    assert_eq!(
        last(around(50.0, 5.0, 60), 70.0),
        [(AnomalyKind::Spike, Severity::Warning)]
    );
    assert_eq!(
        last(around(50.0, 5.0, 60), 200.0),
        [(AnomalyKind::Spike, Severity::Critical)]
    );
    assert_eq!(
        last(around(50.0, 5.0, 60), 5.0),
        [(AnomalyKind::Spike, Severity::Warning)]
    );
    // Without any spread before
    assert_eq!(
        last(vec![20.0; 60], 31.0),
        [(AnomalyKind::Spike, Severity::Warning)]
    );
    assert!(last(vec![20.0; 60], 29.0).is_empty());

    let now = Utc::now();
    let mut values = around(50.0, 5.0, 61);
    values.push(100.0);
    let one = &detect(&series(now, &values), &settings(&spike), now)[0];
    assert_eq!(
        (one.value, one.baseline.mean, one.score),
        (100.0, 50.0, 10.0)
    );
    assert_eq!(
        one.description,
        "Sudden increase of latency: 100.0 ms, usually 50.0 ± 5.0 ms"
    );
}

#[test]
fn a_change_that_stays_is_a_drift_and_a_lone_one_is_not() {
    let drift = [AnomalyKind::Drift];
    let mut values = around(50.0, 5.0, 60);
    values.extend([62.0; 10]);
    assert_eq!(
        found(&values, &drift),
        [(AnomalyKind::Drift, Severity::Warning)]
    );
    // It is about now: that it happened before the usual hour, which was once what it looked at,
    // is over
    let mut values = vec![90.0; 10];
    values.extend(around(50.0, 5.0, 80));
    assert!(found(&values, &drift).is_empty());
    let mut values = around(50.0, 5.0, 65);
    values.push(500.0);
    assert!(found(&values, &drift).is_empty());
}

#[test]
fn another_mean_or_spread_is_a_pattern_break_with_the_configured_limits() {
    let kinds = [AnomalyKind::PatternBreak];
    let mut values = around(50.0, 5.0, 60);
    values.extend(around(80.0, 5.0, 60));
    assert_eq!(
        found(&values, &kinds),
        [(AnomalyKind::PatternBreak, Severity::Warning)]
    );
    let mut wider = around(50.0, 5.0, 60);
    wider.extend(around(50.0, 20.0, 60));
    assert_eq!(found(&wider, &kinds).len(), 1);

    let now = Utc::now();
    let mut tolerant = settings(&kinds);
    tolerant.pattern_mean_change = 0.7;
    assert!(detect(&series(now, &values), &tolerant, now).is_empty());
}

#[test]
fn a_rule_changes_what_applies_to_its_entities() {
    let mut config = Config::default();
    config.synthetic_checks.checks = yaml_serde::from_str(
        "[{id: web, name: Web, check_type: tcp, target: web, enabled: true, tags: [Backup]}]",
    )
    .unwrap();
    config.anomaly.rules = yaml_serde::from_str(
        "[{entities: [gw], detectors: [spike], min_absolute_change: 50}, \
          {tags: [backup], detectors: []}]",
    )
    .unwrap();
    config.validate().unwrap();
    let labels = EntityLabels::from_config(&config);
    let of = |entity| Settings::of(&config.anomaly, &labels, entity);
    assert_eq!(of("gw").min_change, 50.0);
    assert_eq!(of("gw").detectors.len(), 1);
    assert!(of("web").detectors.is_empty());
    assert_eq!(of("other"), Settings::new(&config.anomaly));

    for wrong in [
        "{interval: 0}",
        "{min_samples: 0}",
        "{lookback_window_seconds: 10}",
        "{sensitivity: 0}",
        "{min_z_score: .nan}",
        "{min_absolute_change: -1}",
        "{pattern_mean_change: -1}",
        "{anomaly_cooldown_seconds: -5}",
        "{rules: [{detectors: [spike]}]}",
        "{rules: [{entities: [a], sensitivity: 0}]}",
    ] {
        config.anomaly = yaml_serde::from_str(wrong).unwrap();
        assert!(config.validate().is_err(), "{wrong}");
    }
}

struct Lab {
    _dir: tempfile::TempDir,
    storage: Arc<Storage>,
    bus: EventBus,
    events: tokio::sync::broadcast::Receiver<Event>,
    engine: IncidentEngine,
    detector: AnomalyDetector,
    now: DateTime<Utc>,
    /// The engine does not get the events of this type
    loses: Option<EventType>,
    /// Why the last one ended
    why: String,
}

impl Lab {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.sqlite");
        let storage = Arc::new(Storage::connect(path.to_str().unwrap()).await.unwrap());
        let bus = EventBus::new();
        let store = Arc::new(IncidentStore::new(storage.pool.clone()));
        Self {
            events: bus.subscribe(),
            engine: IncidentEngine::new(store, bus.subscribe(), 300),
            detector: AnomalyDetector::new(storage.clone(), AnomalyConfig::default()),
            storage,
            bus,
            now: Utc::now() - Duration::hours(6),
            loses: None,
            why: String::new(),
            _dir: dir,
        }
    }

    fn configure(&mut self, config: &str) {
        let config = yaml_serde::from_str(config).unwrap();
        self.detector = AnomalyDetector::new(self.storage.clone(), config);
    }

    async fn checks(&self, values: &[f64]) {
        for (at, value) in series(self.now, values) {
            sqlx::query(
                "INSERT INTO check_results (id, entity_id, entity_type, target, protocol, \
                   success, latency_ms, observed_at) VALUES (?, 'web', 'service', 'x', 'http', \
                   1, ?, ?)",
            )
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(value as i64)
            .bind(at.to_rfc3339())
            .execute(&self.storage.pool)
            .await
            .unwrap();
        }
    }

    /// Runs the job and returns the types of what it announces.
    async fn run(&mut self) -> Vec<EventType> {
        self.detector.analyze(&self.bus, self.now).await.unwrap();
        let mut types = Vec::new();
        while let Ok(event) = self.events.try_recv() {
            types.push(event.event_type.clone());
            if let Some(why) = event.metadata.get("message") {
                self.why = why.to_string();
            }
            if self.loses.as_ref() != Some(&event.event_type) {
                self.engine.process_event(event).await.unwrap();
            }
        }
        types
    }

    async fn after(&mut self, minutes: i64, values: &[f64]) -> Vec<EventType> {
        self.now += Duration::minutes(minutes);
        self.checks(values).await;
        self.run().await
    }

    async fn incidents(&self, state: IncidentState) -> usize {
        let all = self.engine.store.list_all(100, 0).await.unwrap();
        all.iter().filter(|i| i.state == state).count()
    }
}

/// An hour of checks of 50 ms.
async fn with_a_spike() -> Lab {
    let mut lab = Lab::new().await;
    lab.checks(&around(50.0, 5.0, 60)).await;
    assert!(lab.run().await.is_empty());
    let events = lab.after(1, &[300.0]).await;
    assert_eq!(events, [EventType::AnomalyDetected]);
    lab
}

/// When the computer starts, or all the containers of a stack, everything takes longer.
#[tokio::test]
async fn what_is_measured_while_it_starts_is_not_an_anomaly() {
    let mut lab = Lab::new().await;
    lab.checks(&around(50.0, 5.0, 60)).await;
    assert!(lab.run().await.is_empty());
    let start = lab.now + Duration::minutes(1);
    let detector = AnomalyDetector::new(lab.storage.clone(), AnomalyConfig::default());
    lab.detector = detector.with_start(start);
    assert!(lab.after(1, &[300.0]).await.is_empty());
    assert!(lab.after(1, &[50.0]).await.is_empty(), "nor later");
    // After the first minute it is one
    assert_eq!(lab.after(1, &[300.0]).await, [EventType::AnomalyDetected]);
}

#[tokio::test]
async fn an_anomaly_is_announced_once_and_its_incident_ends_with_it() {
    let mut lab = with_a_spike().await;
    let (rows, total) = list(&lab.storage.pool, &AnomalyFilter::default(), 10, 0)
        .await
        .unwrap();
    assert_eq!(total, 1);
    let one = &rows[0];
    assert_eq!(
        (one.kind.as_str(), one.entity_type.as_str()),
        ("spike", "service")
    );
    assert_eq!(one.severity, "critical");
    // The same one, which gets worse
    assert!(lab.after(1, &[400.0]).await.is_empty());
    let (rows, total) = list(&lab.storage.pool, &AnomalyFilter::default(), 10, 0)
        .await
        .unwrap();
    assert_eq!((total, rows[0].value), (1, 400.0));
    assert!(rows[0].description.contains("400.0 ms"), "{rows:?}");
    assert_eq!(lab.incidents(IncidentState::Open).await, 1);
    // Also in another process: it is in the database
    lab.detector = AnomalyDetector::new(lab.storage.clone(), AnomalyConfig::default());
    assert!(lab.after(1, &[50.0]).await.is_empty());

    assert!(lab.after(12, &[50.0; 5]).await.is_empty());
    let events = lab.after(5, &[50.0; 5]).await;
    assert_eq!(events, [EventType::ThresholdRecovered]);
    assert!(lab.why.contains("as usual again"), "{}", lab.why);
    assert_eq!(lab.incidents(IncidentState::Resolved).await, 1);
    let active = AnomalyFilter {
        active: Some(true),
        ..Default::default()
    };
    assert_eq!(list(&lab.storage.pool, &active, 10, 0).await.unwrap().1, 0);
}

#[tokio::test]
async fn an_anomaly_that_becomes_critical_makes_its_incident_critical() {
    let mut lab = Lab::new().await;
    lab.checks(&around(50.0, 5.0, 60)).await;
    let found = [EventType::AnomalyDetected];
    assert_eq!(lab.after(1, &[70.0]).await, found);
    assert!(lab.after(1, &[75.0]).await.is_empty(), "still a warning");
    assert_eq!(lab.after(1, &[400.0]).await, found);
    assert!(lab.after(1, &[500.0]).await.is_empty());
    let all = lab.engine.store.list_all(10, 0).await.unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].severity, IncidentSeverity::Critical);
    let description = all[0].description.as_deref().unwrap();
    assert!(description.contains("400.0 ms"), "{description}");
    let evidence = all[0].evidence.last().unwrap();
    assert_eq!(evidence["anomaly"]["current_value"], 400.0);
    assert_eq!(all[0].protocol(), Some("http"));
}

#[tokio::test]
async fn that_it_became_critical_is_told_until_it_is_known() {
    let found = [EventType::AnomalyDetected];
    let mut lab = Lab::new().await;
    lab.checks(&around(50.0, 5.0, 60)).await;
    // Neither of the two arrives, and only the last one is worth it
    lab.loses = Some(EventType::AnomalyDetected);
    assert_eq!(lab.after(1, &[70.0]).await, found);
    assert_eq!(lab.after(1, &[400.0]).await, found);
    lab.loses = None;
    assert_eq!(lab.after(1, &[400.0]).await, found);
    assert!(lab.after(1, &[400.0]).await.is_empty());
    let all = lab.engine.store.list_all(10, 0).await.unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].severity, IncidentSeverity::Critical);

    // What somebody closed when it was only a warning is told once more
    let mut lab = Lab::new().await;
    lab.checks(&around(50.0, 5.0, 60)).await;
    assert_eq!(lab.after(1, &[70.0]).await, found);
    let store = lab.engine.store.clone();
    let id = store.list_all(1, 0).await.unwrap()[0].id.clone();
    let closed = store.modify(&id, |i| i.resolve("ana".to_string(), None));
    closed.await.unwrap().unwrap();
    assert!(lab.after(1, &[70.0]).await.is_empty());
    assert_eq!(lab.after(1, &[400.0]).await, found);
    assert!(lab.after(1, &[400.0]).await.is_empty());
    assert_eq!(lab.incidents(IncidentState::Open).await, 1);
    assert_eq!(lab.incidents(IncidentState::Resolved).await, 1);
}

#[tokio::test]
async fn during_a_silence_the_critical_one_is_the_one_that_waits() {
    let mut lab = Lab::new().await;
    let silences = SilenceStore::new(lab.storage.pool.clone());
    let silence = NewSilence {
        entity_id: Some("web".to_string()),
        entity_type: None,
        subnet: None,
        tag: None,
        reason: "moving it".to_string(),
        created_by: "ana".to_string(),
        starts_at: None,
        expires_at: Utc::now() + Duration::hours(1),
        recurrence: None,
    };
    let silence = silences.create(silence).await.unwrap();
    lab.checks(&around(50.0, 5.0, 60)).await;
    // The first event is lost: it must not come after the second one
    lab.loses = Some(EventType::AnomalyDetected);
    lab.after(1, &[70.0]).await;
    lab.loses = None;
    let found = [EventType::AnomalyDetected];
    assert_eq!(lab.after(1, &[400.0]).await, found);
    assert!(lab.after(1, &[400.0]).await.is_empty());
    assert!(lab.engine.store.list_all(1, 0).await.unwrap().is_empty());
    silences.cancel(&silence.id, "ana").await.unwrap();
    lab.engine.process_deferred().await.unwrap();
    let all = lab.engine.store.list_all(10, 0).await.unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].severity, IncidentSeverity::Critical);
}

/// The job runs every five minutes, with a check each minute.
async fn for_minutes(lab: &mut Lab, minutes: usize, values: Vec<f64>) -> Vec<EventType> {
    let mut events = Vec::new();
    for look in 0..minutes / 5 {
        let five: Vec<f64> = values
            .iter()
            .cycle()
            .skip(look * 5)
            .take(5)
            .copied()
            .collect();
        events.extend(lab.after(5, &five).await);
    }
    events
}

#[tokio::test]
async fn an_anomaly_lasts_as_long_as_the_latencies_are_unusual() {
    let mut lab = Lab::new().await;
    lab.checks(&around(50.0, 5.0, 70)).await;
    // It gets slower and stays so: what is usual must not become that
    let events = for_minutes(&mut lab, 180, around(150.0, 5.0, 10)).await;
    assert_eq!(
        events,
        vec![EventType::AnomalyDetected; 2],
        "a spike and a drift"
    );
    assert_eq!(lab.incidents(IncidentState::Open).await, 2);
    // It fails, or nobody checks it: nobody knows
    for _ in 0..6 {
        assert!(lab.after(10, &[]).await.is_empty());
    }
    let events = for_minutes(&mut lab, 30, around(50.0, 5.0, 10)).await;
    assert_eq!(events, vec![EventType::ThresholdRecovered; 2]);
    assert_eq!(lab.incidents(IncidentState::Open).await, 0);
}

#[tokio::test]
async fn after_a_day_it_is_the_usual() {
    let mut lab = with_a_spike().await;
    for _ in 0..23 {
        let events = lab.after(60, &around(150.0, 5.0, 60)).await;
        assert!(!events.contains(&EventType::ThresholdRecovered));
    }
    let mut events = Vec::new();
    for _ in 0..3 {
        events.extend(lab.after(60, &around(150.0, 5.0, 60)).await);
    }
    assert!(events.contains(&EventType::ThresholdRecovered));
    assert_eq!(lab.incidents(IncidentState::Open).await, 0);
}

#[tokio::test]
async fn a_false_positive_ends_and_does_not_hide_a_bigger_one() {
    let mut lab = with_a_spike().await;
    let pool = lab.storage.pool.clone();
    let first = list(&pool, &AnomalyFilter::default(), 1, 0).await.unwrap();
    give_feedback(&pool, &first.0[0].id, true, "ana", lab.now)
        .await
        .unwrap();
    // It has not ended yet, and what comes is not what the operator saw
    let events = lab.after(1, &[900.0]).await;
    let both = [EventType::ThresholdRecovered, EventType::AnomalyDetected];
    assert_eq!(events, both);
    let (rows, total) = list(&pool, &AnomalyFilter::default(), 10, 0).await.unwrap();
    assert_eq!(
        (total, rows[0].value, rows[0].false_positive),
        (2, 900.0, None)
    );
    assert_eq!((rows[1].value, rows[1].false_positive), (300.0, Some(true)));

    // What an operator said counts for a month
    let mut lab = with_a_spike().await;
    let pool = lab.storage.pool.clone();
    let first = list(&pool, &AnomalyFilter::default(), 1, 0).await.unwrap();
    let long_ago = lab.now - Duration::days(31);
    give_feedback(&pool, &first.0[0].id, true, "ana", long_ago)
        .await
        .unwrap();
    assert_eq!(lab.after(1, &[300.0]).await, both);
}

#[tokio::test]
async fn an_event_that_did_not_arrive_is_sent_again() {
    let mut lab = Lab::new().await;
    lab.checks(&around(50.0, 5.0, 60)).await;
    lab.now += Duration::minutes(1);
    lab.checks(&[300.0]).await;
    // Nobody listens: the process stopped just then
    let deaf = EventBus::new();
    assert!(lab.detector.analyze(&deaf, lab.now).await.is_err());
    assert_eq!(lab.after(6, &[50.0]).await, [EventType::AnomalyDetected]);
    assert_eq!(lab.incidents(IncidentState::Open).await, 1);
    assert!(lab.after(1, &[50.0]).await.is_empty());

    // An incident that somebody closed is not opened again
    let id = lab.engine.store.list_all(1, 0).await.unwrap()[0].id.clone();
    for state in [IncidentState::Resolved, IncidentState::Closed] {
        let store = &lab.engine.store;
        let changed = store.modify(&id, |i| i.transition(state, Some("ana".into()), None));
        changed.await.unwrap().unwrap();
    }
    assert!(lab.after(1, &[300.0]).await.is_empty());
    assert_eq!(lab.incidents(IncidentState::Open).await, 0);
}

#[tokio::test]
async fn the_incident_of_the_previous_anomaly_does_not_count_as_this_one() {
    let mut lab = with_a_spike().await;
    let pool = lab.storage.pool.clone();
    let (rows, _) = list(&pool, &AnomalyFilter::default(), 1, 0).await.unwrap();
    give_feedback(&pool, &rows[0].id, true, "ana", lab.now)
        .await
        .unwrap();
    // The engine has the clock of today
    sqlx::query("UPDATE incidents SET created_at = ?")
        .bind(lab.now.to_rfc3339())
        .execute(&pool)
        .await
        .unwrap();
    // One ends and another begins, but the engine fails with the second
    lab.loses = Some(EventType::AnomalyDetected);
    let events = lab.after(1, &[900.0]).await;
    let both = [EventType::ThresholdRecovered, EventType::AnomalyDetected];
    assert_eq!(events, both);
    assert_eq!(lab.incidents(IncidentState::Resolved).await, 1);
    lab.loses = None;
    assert_eq!(lab.after(1, &[900.0]).await, [EventType::AnomalyDetected]);
    assert_eq!(lab.incidents(IncidentState::Open).await, 1);
    assert!(lab.after(1, &[900.0]).await.is_empty());
}

#[tokio::test]
async fn an_end_that_did_not_arrive_is_told_again() {
    let mut lab = with_a_spike().await;
    let pool = lab.storage.pool.clone();
    assert!(lab.after(10, &[50.0; 5]).await.is_empty());
    lab.loses = Some(EventType::ThresholdRecovered);
    let over = [EventType::ThresholdRecovered];
    assert_eq!(lab.after(5, &[50.0; 5]).await, over);
    assert_eq!(lab.incidents(IncidentState::Open).await, 1);
    // Also if the detection is turned off meanwhile
    assert!(netwatch::anomaly::pending(&pool).await.unwrap());
    lab.configure("{enabled: false}");
    lab.loses = None;
    assert_eq!(lab.after(5, &[50.0; 5]).await, over);
    assert_eq!(lab.incidents(IncidentState::Open).await, 0);
    assert!(!netwatch::anomaly::pending(&pool).await.unwrap());
    assert!(lab.after(5, &[50.0; 5]).await.is_empty());
}

#[tokio::test]
async fn one_usual_check_after_a_gap_is_not_the_end() {
    let mut lab = with_a_spike().await;
    assert!(lab.after(60, &[]).await.is_empty());
    assert!(lab.after(1, &[50.0]).await.is_empty());
    assert!(lab.after(1, &[300.0]).await.is_empty(), "the same one");
    assert!(lab.after(10, &[50.0; 5]).await.is_empty());
    let events = lab.after(5, &[50.0; 5]).await;
    assert_eq!(events, [EventType::ThresholdRecovered]);
}

#[tokio::test]
async fn without_checks_it_lasts_a_day_at_most() {
    let mut lab = with_a_spike().await;
    assert!(lab.after(23 * 60, &[]).await.is_empty());
    let events = lab.after(2 * 60, &[]).await;
    assert_eq!(events, [EventType::ThresholdRecovered]);
    assert!(lab.why.contains("no checks to tell"), "{}", lab.why);
}

#[tokio::test]
async fn what_is_as_usual_is_not_accepted_as_new_for_being_old() {
    let mut lab = with_a_spike().await;
    lab.configure("{anomaly_cooldown_seconds: 172800}");
    for _ in 0..2 {
        let usual = around(50.0, 5.0, 60);
        assert!(lab.after(24 * 60, &usual).await.is_empty());
    }
    let events = lab.after(24 * 60, &around(50.0, 5.0, 60)).await;
    assert_eq!(events, [EventType::ThresholdRecovered]);
    assert!(lab.why.contains("as usual again"), "{}", lab.why);
}

#[tokio::test]
async fn what_goes_to_the_other_side_is_another_anomaly() {
    let mut lab = Lab::new().await;
    lab.configure("{enable_drift_detection: false}");
    lab.checks(&around(500.0, 5.0, 60)).await;
    let events = lab.after(1, &[560.0]).await;
    assert_eq!(events, [EventType::AnomalyDetected]);
    let events = lab.after(6, &[100.0; 5]).await;
    let both = [EventType::ThresholdRecovered, EventType::AnomalyDetected];
    assert_eq!(events, both);
    let all = AnomalyFilter::default();
    let (rows, _) = list(&lab.storage.pool, &all, 10, 0).await.unwrap();
    assert_eq!((rows[0].value, rows[1].value), (100.0, 560.0));
    assert!(rows[0].description.contains("decrease"), "{rows:?}");
    assert_eq!(lab.incidents(IncidentState::Open).await, 1);
}

#[tokio::test]
async fn a_false_positive_hides_neither_the_next_step_nor_the_other_side() {
    // To 150 ms, which an operator says is all right, and from there to 250
    let mut lab = Lab::new().await;
    lab.configure("{enable_drift_detection: false}");
    let pool = lab.storage.pool.clone();
    let all = AnomalyFilter::default();
    lab.checks(&around(50.0, 5.0, 60)).await;
    let found = [EventType::AnomalyDetected];
    assert_eq!(lab.after(1, &[150.0]).await, found);
    let (rows, _) = list(&pool, &all, 1, 0).await.unwrap();
    give_feedback(&pool, &rows[0].id, true, "ana", lab.now)
        .await
        .unwrap();
    let events = lab.after(66, &around(150.0, 5.0, 66)).await;
    assert_eq!(events, [EventType::ThresholdRecovered]);
    assert_eq!(lab.after(1, &[250.0]).await, found);

    // In the same look, one as high as the one that was false and another that is too low
    let mut lab = with_a_spike().await;
    let pool = lab.storage.pool.clone();
    let (rows, _) = list(&pool, &all, 1, 0).await.unwrap();
    give_feedback(&pool, &rows[0].id, true, "ana", lab.now)
        .await
        .unwrap();
    lab.after(66, &around(50.0, 5.0, 66)).await;
    assert_eq!(lab.after(2, &[300.0, 5.0]).await, found);
    let (rows, _) = list(&pool, &all, 1, 0).await.unwrap();
    assert_eq!(rows[0].value, 5.0);
}

#[tokio::test]
async fn what_is_no_longer_looked_at_ends() {
    let rule = "{rules: [{entities: [web], detectors: []}]}";
    for config in ["{enabled: false}", rule] {
        let mut lab = with_a_spike().await;
        assert!(netwatch::anomaly::pending(&lab.storage.pool).await.unwrap());
        lab.configure(config);
        assert_eq!(
            lab.after(1, &[300.0]).await,
            [EventType::ThresholdRecovered]
        );
        assert!(!netwatch::anomaly::pending(&lab.storage.pool).await.unwrap());
        assert!(lab.after(1, &[300.0]).await.is_empty());
    }
}

#[tokio::test]
async fn without_a_cooldown_an_anomaly_does_not_come_and_go() {
    let mut lab = Lab::new().await;
    lab.configure("{anomaly_cooldown_seconds: 0}");
    lab.checks(&around(50.0, 5.0, 60)).await;
    assert_eq!(lab.after(1, &[300.0]).await, [EventType::AnomalyDetected]);
    assert!(lab.after(1, &[300.0]).await.is_empty());
    assert!(
        lab.after(6, &[50.0; 5]).await.is_empty(),
        "one look is not enough"
    );
    assert_eq!(
        lab.after(5, &[50.0; 5]).await,
        [EventType::ThresholdRecovered]
    );
}

#[tokio::test]
async fn a_false_pattern_break_of_only_the_spread_is_remembered() {
    let mut lab = Lab::new().await;
    lab.configure(
        "{enable_spike_detection: false, enable_drift_detection: false, \
          enable_pattern_break_detection: true}",
    );
    let pool = lab.storage.pool.clone();
    lab.checks(&around(50.0, 2.0, 60)).await;
    let events = lab.after(60, &around(50.0, 20.0, 60)).await;
    assert_eq!(events, [EventType::AnomalyDetected]);
    let (rows, _) = list(&pool, &AnomalyFilter::default(), 10, 0).await.unwrap();
    give_feedback(&pool, &rows[0].id, true, "ana", lab.now)
        .await
        .unwrap();
    // It ends, and there is another one like it
    for _ in 0..2 {
        lab.after(60, &around(50.0, 2.0, 60)).await;
    }
    assert!(lab.after(60, &around(50.0, 20.0, 60)).await.is_empty());
    lab.after(120, &around(50.0, 2.0, 120)).await;
    let events = lab.after(60, &around(50.0, 40.0, 60)).await;
    assert_eq!(events, [EventType::AnomalyDetected], "twice as wide");
    // Nor does the spread say anything of the mean, or a fall of a rise
    for _ in 0..3 {
        lab.after(60, &around(50.0, 2.0, 60)).await;
    }
    let events = lab.after(60, &around(90.0, 2.0, 60)).await;
    assert_eq!(events, [EventType::AnomalyDetected]);
    let (rows, _) = list(&pool, &AnomalyFilter::default(), 1, 0).await.unwrap();
    give_feedback(&pool, &rows[0].id, true, "ana", lab.now)
        .await
        .unwrap();
    for _ in 0..3 {
        lab.after(60, &around(50.0, 2.0, 60)).await;
    }
    let events = lab.after(60, &around(20.0, 2.0, 60)).await;
    assert_eq!(events, [EventType::AnomalyDetected], "to the other side");
}

#[tokio::test]
async fn a_false_positive_is_not_announced_again_unless_it_is_bigger() {
    let mut lab = with_a_spike().await;
    let pool = lab.storage.pool.clone();
    let (rows, _) = list(&pool, &AnomalyFilter::default(), 10, 0).await.unwrap();
    let said = give_feedback(&pool, &rows[0].id, true, "ana", lab.now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(said.false_positive, Some(true));
    assert_eq!(said.feedback_by.as_deref(), Some("ana"));
    assert!(give_feedback(&pool, "none", true, "ana", lab.now)
        .await
        .unwrap()
        .is_none());

    assert_eq!(
        lab.after(12, &[50.0; 5]).await,
        [EventType::ThresholdRecovered]
    );
    lab.after(60, &around(50.0, 5.0, 60)).await;
    assert!(lab.after(1, &[290.0]).await.is_empty());
    assert_eq!(
        lab.after(1, &[900.0]).await,
        [EventType::AnomalyDetected],
        "this one is another thing"
    );

    // Kept while the feedback counts, even if it is older than the rest
    lab.after(20, &[50.0; 10]).await;
    lab.after(5, &[50.0; 5]).await;
    assert_eq!(
        prune(&pool, lab.now + Duration::days(5), 1).await.unwrap(),
        1
    );
    assert_eq!(
        prune(&pool, lab.now + Duration::days(40), 1).await.unwrap(),
        1
    );
}
