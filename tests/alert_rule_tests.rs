//! Alert rules over stored check results, up to the incident they open: every condition, what
//! happens without new results, restarts and the minimum time between changes.

use chrono::{DateTime, Duration, Utc};
use netwatch::alerts::AlertEngine;
use netwatch::config::{AlertCondition, AlertConfig, AlertRule, AlertSeverity};
use netwatch::events::{EntityType, Event, EventBus, EventEvidence, EventType, Severity};
use netwatch::incidents::{Incident, IncidentEngine, IncidentState, IncidentStore};
use netwatch::silences::SilenceStore;
use netwatch::storage::Storage;
use std::collections::HashMap;
use std::sync::Arc;
use tempfile::TempDir;
use tokio::sync::broadcast::Receiver;

fn rule(condition: AlertCondition) -> AlertRule {
    AlertRule {
        id: "rule".to_string(),
        name: "Web".to_string(),
        description: None,
        enabled: true,
        entity_type: "service".to_string(),
        protocol: Some("http".to_string()),
        condition,
        severity: AlertSeverity::Critical,
        cooldown_seconds: 0,
        labels: HashMap::new(),
    }
}

/// A process that evaluates rules over a database.
struct Rules {
    storage: Storage,
    alerts: AlertEngine,
    incidents: IncidentEngine,
    store: Arc<IncidentStore>,
    rx: Receiver<Event>,
    dir: TempDir,
}

impl Rules {
    async fn new(rules: Vec<AlertRule>) -> Self {
        Self::start(tempfile::tempdir().unwrap(), rules).await
    }

    async fn start(dir: TempDir, rules: Vec<AlertRule>) -> Self {
        let path = dir.path().join("netwatch.sqlite");
        let storage = Storage::connect(path.to_str().unwrap()).await.unwrap();
        let bus = Arc::new(EventBus::new());
        let store = Arc::new(IncidentStore::new(storage.pool.clone()));
        Self {
            alerts: AlertEngine::new(storage.pool.clone(), bus.clone(), rules),
            incidents: IncidentEngine::new(store.clone(), bus.subscribe(), 0),
            rx: bus.subscribe(),
            store,
            storage,
            dir,
        }
    }

    async fn restart(self, rules: Vec<AlertRule>) -> Self {
        self.storage.pool.close().await;
        Self::start(self.dir, rules).await
    }

    /// Stores a result of `web`; `latency_ms` is `None` for a failed check.
    async fn check(&self, seconds_ago: i64, latency_ms: Option<i64>) {
        let at = Utc::now() - Duration::seconds(seconds_ago);
        self.check_of("web", "Service", "http", at, latency_ms)
            .await;
    }

    async fn check_of(
        &self,
        entity: &str,
        kind: &str,
        protocol: &str,
        at: DateTime<Utc>,
        latency_ms: Option<i64>,
    ) {
        sqlx::query(
            "INSERT INTO check_results (id, entity_id, entity_type, target, protocol, success, \
             latency_ms, error, observed_at) VALUES (?, ?, ?, 'x', ?, ?, ?, ?, ?)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(entity)
        .bind(kind)
        .bind(protocol)
        .bind(latency_ms.is_some())
        .bind(latency_ms)
        .bind(latency_ms.is_none().then_some("connection refused"))
        .bind(at.to_rfc3339())
        .execute(&self.storage.pool)
        .await
        .unwrap();
    }

    /// Evaluates the rules and hands what they emit to the incident engine.
    async fn evaluate(&mut self) -> Vec<Event> {
        self.alerts.run_evaluation().await.unwrap();
        let mut seen = Vec::new();
        while let Ok(event) = self.rx.try_recv() {
            self.incidents.process_event(event.clone()).await.unwrap();
            seen.push(event);
        }
        seen
    }

    async fn active(&self) -> Vec<Incident> {
        let all = self.store.list_all(100, 0).await.unwrap();
        all.into_iter()
            .filter(|i| matches!(i.state, IncidentState::Open | IncidentState::Acknowledged))
            .collect()
    }
}

fn kinds(events: &[Event]) -> Vec<EventType> {
    events.iter().map(|e| e.event_type.clone()).collect()
}

const FIRES: [EventType; 1] = [EventType::ThresholdBreached];
const CLEARS: [EventType; 1] = [EventType::ThresholdRecovered];

/// Results in the order they arrive (seconds ago, latency; `None`: failed), whether the rule
/// fires, and the results that clear it.
type Case = (
    AlertCondition,
    &'static [(i64, Option<i64>)],
    &'static [(i64, Option<i64>)],
    &'static str,
);

#[tokio::test]
async fn every_condition_fires_once_and_clears() {
    let cases: Vec<Case> = vec![
        (
            AlertCondition::Down,
            &[(30, Some(20)), (20, None)],
            &[(5, Some(20))],
            "web (http) is down: connection refused",
        ),
        (
            AlertCondition::Up,
            &[(30, None), (20, Some(20))],
            &[(5, None)],
            "web (http) answers and it should not",
        ),
        (
            AlertCondition::LatencyThreshold {
                threshold_ms: 100.0,
            },
            &[(30, Some(20)), (20, Some(450))],
            &[(5, Some(20))],
            "latency of web (http): 450 ms > 100 ms",
        ),
        (
            AlertCondition::LatencyPercentile {
                percentile: 50.0,
                threshold_ms: 100.0,
                window_seconds: 60,
            },
            // The failed check does not count, and neither does what is out of the window
            &[(300, Some(1)), (30, Some(200)), (20, Some(300)), (10, None)],
            &[(5, Some(20)), (4, Some(20)), (3, Some(20))],
            "p50 latency of web (http) in 60 s: 250 ms > 100 ms",
        ),
        (
            AlertCondition::FailureRate {
                threshold: 0.4,
                window_seconds: 60,
            },
            &[(300, Some(1)), (30, None), (20, Some(20))],
            &[(5, Some(20))],
            "failure rate of web (http) in 60 s: 50% > 40%",
        ),
        (
            AlertCondition::SustainedDegradation {
                failure_count: 2,
                window_seconds: 60,
            },
            &[(40, Some(20)), (30, None), (20, None)],
            &[(5, Some(20))],
            "web (http): 2 failed checks in a row in 60 s (threshold 2)",
        ),
    ];
    for (condition, firing, clearing, message) in cases {
        let name = format!("{condition:?}");
        let mut rules = Rules::new(vec![rule(condition)]).await;
        for (ago, latency) in &firing[..firing.len() - 1] {
            rules.check(*ago, *latency).await;
        }
        let (ago, latency) = firing[firing.len() - 1];
        rules.check(ago, latency).await;
        let events = rules.evaluate().await;
        assert_eq!(kinds(&events), FIRES, "{name}");
        assert_eq!(events[0].dedup_key, "alert:rule:web:http");
        let incidents = rules.active().await;
        assert_eq!(incidents.len(), 1, "{name}");
        assert_eq!(incidents[0].description.as_deref(), Some(message));
        assert!(rules.evaluate().await.is_empty(), "{name}: only once");

        for (ago, latency) in clearing {
            rules.check(*ago, *latency).await;
        }
        assert_eq!(kinds(&rules.evaluate().await), CLEARS, "{name}");
        assert!(rules.active().await.is_empty(), "{name}");
        assert!(rules.evaluate().await.is_empty(), "{name}: only once");
    }
}

#[tokio::test]
async fn a_rule_stays_as_it_was_while_there_is_nothing_new() {
    let latency = AlertCondition::LatencyThreshold {
        threshold_ms: 100.0,
    };
    let mut slow = rule(latency);
    slow.id = "slow".to_string();
    let mut rules = Rules::new(vec![rule(AlertCondition::Down), slow]).await;
    // Checked every ten minutes: the last result is always older than an evaluation
    rules.check(590, None).await;
    let events = rules.evaluate().await;
    assert_eq!(kinds(&events), FIRES);
    assert_eq!(events[0].dedup_key, "alert:rule:web:http");
    assert!(rules.evaluate().await.is_empty(), "silence is no recovery");

    rules.check(20, Some(450)).await;
    let events = rules.evaluate().await;
    assert_eq!(events.len(), 2, "it answers again, slowly");
    // A failed check does not say that the service is fast again
    rules.check(10, None).await;
    let events = rules.evaluate().await;
    assert_eq!(kinds(&events), FIRES);
    assert_eq!(events[0].dedup_key, "alert:rule:web:http");
    assert_eq!(rules.active().await.len(), 2);
}

#[tokio::test]
async fn failures_before_the_last_success_are_not_in_a_row() {
    let condition = AlertCondition::SustainedDegradation {
        failure_count: 2,
        window_seconds: 300,
    };
    let mut rules = Rules::new(vec![rule(condition)]).await;
    for (ago, latency) in [
        (50, None),
        (40, None),
        (30, None),
        (20, Some(5)),
        (10, None),
    ] {
        rules.check(ago, latency).await;
    }
    assert!(rules.evaluate().await.is_empty());
}

#[tokio::test]
async fn a_rule_that_cleared_while_the_server_was_stopped_resolves_its_incident() {
    let down = || vec![rule(AlertCondition::Down)];
    let mut rules = Rules::new(down()).await;
    rules.check(60, None).await;
    assert_eq!(kinds(&rules.evaluate().await), FIRES);

    // Still down after a restart: the same incident, no second notification
    let mut rules = rules.restart(down()).await;
    assert!(rules.evaluate().await.is_empty());
    assert_eq!(rules.active().await.len(), 1);

    let mut rules = rules.restart(down()).await;
    rules.check(5, Some(20)).await;
    assert_eq!(kinds(&rules.evaluate().await), CLEARS);
    assert!(rules.active().await.is_empty());
}

#[tokio::test]
async fn an_alert_held_back_by_a_silence_is_also_remembered() {
    let mut rules = Rules::new(vec![rule(AlertCondition::Down)]).await;
    let mut event = Event::new(
        EventType::ThresholdBreached,
        "web".to_string(),
        EntityType::Service,
        Severity::Critical,
        "alert_engine".to_string(),
        EventEvidence::default(),
    );
    event.dedup_key = "alert:rule:web:http".to_string();
    let deferred = SilenceStore::new(rules.storage.pool.clone());
    deferred.defer_event(&event, "Service").await.unwrap();
    rules.check(5, Some(20)).await;
    assert_eq!(kinds(&rules.evaluate().await), CLEARS);
    assert!(deferred.deferred().await.unwrap().is_empty());
}

#[tokio::test]
async fn the_cooldown_is_the_minimum_time_between_changes() {
    let mut calm = rule(AlertCondition::Down);
    calm.cooldown_seconds = 300;
    let mut rules = Rules::new(vec![calm]).await;
    rules.check(20, None).await;
    assert_eq!(kinds(&rules.evaluate().await), FIRES);
    rules.check(10, Some(20)).await;
    assert!(rules.evaluate().await.is_empty(), "too soon to clear");
    assert_eq!(rules.active().await.len(), 1);
}

#[tokio::test]
async fn a_rule_only_looks_at_what_it_is_for() {
    let mut disabled = rule(AlertCondition::Down);
    disabled.id = "disabled".to_string();
    disabled.enabled = false;
    let mut any_protocol = rule(AlertCondition::Down);
    any_protocol.id = "gateways".to_string();
    any_protocol.entity_type = "gateway".to_string();
    any_protocol.protocol = None;
    any_protocol.labels = HashMap::from([("team".to_string(), "red".to_string())]);
    let mut rules = Rules::new(vec![rule(AlertCondition::Down), disabled, any_protocol]).await;
    let now = Utc::now();
    rules.check_of("db", "Service", "tcp", now, None).await;
    rules
        .check_of("old", "Service", "http", now - Duration::hours(2), None)
        .await;
    rules.check_of("gw", "Gateway", "icmp", now, None).await;
    let events = rules.evaluate().await;
    let keys: Vec<&str> = events.iter().map(|e| e.dedup_key.as_str()).collect();
    assert_eq!(keys, ["alert:gateways:gw:icmp"]);
    let incident = &rules.active().await[0];
    assert_eq!(incident.labels.get("team").map(String::as_str), Some("red"));
    assert_eq!(incident.entity_type, "Gateway");
}

#[test]
fn a_rule_that_could_never_fire_is_refused_at_startup() {
    let with = |change: fn(&mut AlertRule)| {
        let mut rule = rule(AlertCondition::Down);
        change(&mut rule);
        let config = AlertConfig {
            enabled: Some(true),
            interval: Some(60),
            rules: vec![rule],
        };
        config.validate()
    };
    assert_eq!(with(|_| {}), Ok(()));
    let refused = |change: fn(&mut AlertRule), why: &str| {
        let error = with(change).unwrap_err();
        assert!(error.contains(why), "{error} should mention {why}");
    };
    refused(|r| r.id = " ".to_string(), "id");
    refused(|r| r.entity_type = "Service".to_string(), "entity_type");
    refused(|r| r.entity_type = "interface".to_string(), "entity_type");
    refused(|r| r.protocol = Some("ping".to_string()), "protocol");
    refused(|r| r.cooldown_seconds = 90_000, "cooldown_seconds");
    let refused = |condition: AlertCondition, why: &str| {
        let config = AlertConfig {
            enabled: Some(true),
            interval: Some(60),
            rules: vec![rule(condition)],
        };
        let error = config.validate().unwrap_err();
        assert!(error.contains(why), "{error} should mention {why}");
    };
    refused(
        AlertCondition::LatencyThreshold { threshold_ms: 0.0 },
        "threshold_ms",
    );
    let percentile = |percentile, threshold_ms| AlertCondition::LatencyPercentile {
        percentile,
        threshold_ms,
        window_seconds: 60,
    };
    refused(percentile(950.0, 100.0), "percentile");
    refused(percentile(95.0, f64::NAN), "threshold_ms");
    let rate = |threshold, window_seconds| AlertCondition::FailureRate {
        threshold,
        window_seconds,
    };
    refused(rate(10.0, 60), "0.1 is 10%");
    refused(rate(0.1, 0), "window_seconds");
    refused(
        AlertCondition::SustainedDegradation {
            failure_count: 0,
            window_seconds: 60,
        },
        "failure_count",
    );
    let twice = AlertConfig {
        enabled: None,
        interval: None,
        rules: vec![rule(AlertCondition::Down), rule(AlertCondition::Up)],
    };
    assert!(twice.validate().unwrap_err().contains("repeated"));
}
