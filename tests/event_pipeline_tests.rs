//! Regression tests for the production event pipeline: checks -> event bus ->
//! incident engine / alert engine / event history, and the storage writer when
//! SQLite is unavailable. Each test reproduces a wiring bug that unit tests of the
//! individual pieces did not catch.

use chrono::{Duration as ChronoDuration, Utc};
use netwatch::alerts::{AlertEngine, AlertEngineConfig};
use netwatch::check_recorder::{CheckOutcome, CheckRecorder};
use netwatch::config::{AlertCondition, AlertRule, AlertSeverity};
use netwatch::events::{CheckEvidence, EntityType, Event, EventBus, EventType};
use netwatch::incidents::{IncidentEngine, IncidentState, IncidentStore};
use netwatch::silences::{NewSilence, SilenceStore};
use netwatch::state_tracker::StateTrackerConfig;
use netwatch::storage::{
    get_events, CheckResult, CheckResultMessage, CheckResultWriter, EventsFilter, Storage,
    STORAGE_WRITE_RETRIES_TOTAL,
};
use netwatch::topology::{
    NodeState, Provenance, TopologyEdge, TopologyEdgeType, TopologyNode, TopologyNodeType,
};
use netwatch::topology_store::TopologyStore;
use sqlx::{Connection, Executor, Row};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::sync::broadcast::Receiver;

async fn storage(dir: &TempDir) -> Arc<Storage> {
    let path = dir.path().join("netwatch.sqlite");
    Arc::new(Storage::connect(path.to_str().unwrap()).await.unwrap())
}

fn check_result(entity: &str, protocol: &str, success: bool, latency_ms: u128) -> CheckResult {
    let now = Utc::now();
    CheckResult {
        id: uuid::Uuid::new_v4().to_string(),
        entity_id: entity.to_string(),
        entity_type: "Service".to_string(),
        target: format!("{entity}.example:443"),
        protocol: protocol.to_string(),
        success,
        latency_ms: success.then_some(latency_ms),
        error: (!success).then(|| "connection refused".to_string()),
        consecutive_failures: 0,
        consecutive_successes: 0,
        last_state_change: false,
        previous_state: None,
        packet_loss_pct: None,
        jitter_ms: None,
        phases: None,
        observed_at: now,
        created_at: now,
    }
}

/// Writes rows through the production writer actor and waits until they are stored.
async fn write(storage: &Storage, rows: Vec<CheckResult>) {
    let (writer, tx) = CheckResultWriter::new(storage.pool.clone(), 100);
    let handle = tokio::spawn(writer.run());
    for row in rows {
        tx.send(CheckResultMessage::WriteCheckResult(row))
            .await
            .unwrap();
    }
    tx.send(CheckResultMessage::Shutdown).await.unwrap();
    handle.await.unwrap();
}

fn evidence(success: bool) -> CheckEvidence {
    CheckEvidence {
        target: "web.example:443".to_string(),
        protocol: "http".to_string(),
        success,
        latency_ms: success.then_some(12),
        error: (!success).then(|| "timeout".to_string()),
    }
}

/// The path of the check jobs: the production recorder with the production writer.
struct Checks {
    recorder: CheckRecorder,
    tx: tokio::sync::mpsc::Sender<CheckResultMessage>,
    writer: tokio::task::JoinHandle<()>,
}

impl Checks {
    fn start(storage: &Storage, bus: &Arc<EventBus>, thresholds: StateTrackerConfig) -> Self {
        let (writer, tx) = CheckResultWriter::new(storage.pool.clone(), 100);
        Self {
            recorder: CheckRecorder::new(thresholds, tx.clone(), bus.clone()),
            tx,
            writer: tokio::spawn(writer.run()),
        }
    }

    async fn run(&self, entity: &str, success: bool, times: u32) {
        for _ in 0..times {
            self.recorder
                .record(
                    entity,
                    &EntityType::Service,
                    CheckOutcome::new(evidence(success), Utc::now()),
                )
                .await;
        }
    }

    /// Ends the "process" once every result is stored.
    async fn stop(self) {
        self.tx.send(CheckResultMessage::Shutdown).await.unwrap();
        self.writer.await.unwrap();
    }
}

/// Feeds every event waiting on `rx` to the engine (deterministic `run()`).
async fn drain(engine: &mut IncidentEngine, rx: &mut Receiver<Event>) -> Vec<Event> {
    let mut seen = Vec::new();
    while let Ok(event) = rx.try_recv() {
        engine.process_event(event.clone()).await.unwrap();
        seen.push(event);
    }
    seen
}

/// Incidents still active (`list_open` also returns resolved, not yet closed, ones).
async fn active(store: &IncidentStore) -> Vec<netwatch::incidents::Incident> {
    store
        .list_open()
        .await
        .unwrap()
        .into_iter()
        .filter(|i| matches!(i.state, IncidentState::Open | IncidentState::Acknowledged))
        .collect()
}

#[tokio::test]
async fn a_failing_check_opens_one_incident_and_its_recovery_resolves_it() {
    let dir = tempfile::tempdir().unwrap();
    let storage = storage(&dir).await;
    let bus = Arc::new(EventBus::new());
    let mut rx = bus.subscribe();
    let store = Arc::new(IncidentStore::new(storage.pool.clone()));
    let mut engine = IncidentEngine::new(store.clone(), bus.subscribe(), 0);
    // The default thresholds: down after 3 failures, up after 1 success. The third failure
    // follows another failure, and this entity has never been up.
    let checks = Checks::start(&storage, &bus, StateTrackerConfig::default());

    checks.run("web", false, 2).await;
    assert!(
        drain(&mut engine, &mut rx).await.is_empty(),
        "two failures are not an outage yet"
    );
    checks.run("web", false, 4).await;
    let events = drain(&mut engine, &mut rx).await;
    assert_eq!(events.len(), 1, "one event for the whole outage");
    assert_eq!(events[0].event_type, EventType::CheckFailed);
    let open = active(&store).await;
    assert_eq!(open.len(), 1, "the failure opens an incident");

    checks.run("web", true, 2).await;
    let events = drain(&mut engine, &mut rx).await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_type, EventType::CheckCompleted);
    assert!(
        active(&store).await.is_empty(),
        "the recovery must resolve the incident opened by the failure"
    );
    let incident = store.find_by_id(&open[0].id).await.unwrap().unwrap();
    assert_eq!(incident.state, IncidentState::Resolved);
    assert_eq!(incident.resolved_by.as_deref(), Some("auto"));

    // The next outage is another incident: the resolved one must not absorb it.
    checks.run("web", false, 3).await;
    drain(&mut engine, &mut rx).await;
    let open = active(&store).await;
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].state, IncidentState::Open);
    assert_eq!(store.list_all(10, 0).await.unwrap().len(), 2);
}

#[tokio::test]
async fn a_restart_during_an_outage_does_not_announce_it_twice() {
    let dir = tempfile::tempdir().unwrap();
    let storage = storage(&dir).await;
    let bus = Arc::new(EventBus::new());
    let mut rx = bus.subscribe();
    let store = Arc::new(IncidentStore::new(storage.pool.clone()));
    let silences = Arc::new(SilenceStore::new(storage.pool.clone()));
    silences
        .create(NewSilence {
            entity_id: Some("silenced".to_string()),
            reason: "maintenance".to_string(),
            created_by: "test".to_string(),
            starts_at: Some(Utc::now() - ChronoDuration::minutes(1)),
            expires_at: Utc::now() + ChronoDuration::hours(1),
            ..Default::default()
        })
        .await
        .unwrap();
    let mut engine =
        IncidentEngine::new(store.clone(), bus.subscribe(), 0).with_silence_store(silences);
    let thresholds = StateTrackerConfig {
        consecutive_failures_threshold: 3,
        consecutive_successes_threshold: 2,
    };

    let checks = Checks::start(&storage, &bus, thresholds.clone());
    let entities = ["open", "handled", "silenced", "recovering"];
    for entity in entities {
        checks.run(entity, false, 3).await;
    }
    assert_eq!(drain(&mut engine, &mut rx).await.len(), 4);
    // Someone closes one of them by hand, although the check keeps failing.
    let mut handled = store
        .find_by_dedup_key("check_failed:handled")
        .await
        .unwrap()
        .unwrap();
    handled.resolve("ana".to_string(), None).unwrap();
    store.update(&handled).await.unwrap();
    // One of the two successes that end the last outage comes before the restart.
    checks.run("recovering", true, 1).await;
    checks.stop().await;

    let checks = Checks::start(&storage, &bus, thresholds);
    for entity in entities {
        checks
            .recorder
            .restore(&storage.pool, entity, &EntityType::Service)
            .await
            .unwrap();
    }
    for entity in ["open", "handled", "silenced"] {
        checks.run(entity, false, 2).await;
    }
    assert!(
        drain(&mut engine, &mut rx).await.is_empty(),
        "these outages were announced before the restart"
    );
    checks.run("recovering", true, 1).await;
    checks.run("open", true, 2).await;
    let recovered = drain(&mut engine, &mut rx).await;
    assert_eq!(recovered.len(), 2);
    assert!(recovered
        .iter()
        .all(|e| e.event_type == EventType::CheckCompleted));
    assert!(active(&store).await.is_empty());
}

#[tokio::test]
async fn an_outage_that_never_got_its_incident_is_announced_after_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let storage = storage(&dir).await;
    let bus = Arc::new(EventBus::new());
    let mut rx = bus.subscribe();
    let store = Arc::new(IncidentStore::new(storage.pool.clone()));
    let mut engine = IncidentEngine::new(store.clone(), bus.subscribe(), 0);
    // Down for hours, and its event was lost: earlier versions discarded all of them.
    let mut row = check_result("web", "http", false, 0);
    row.consecutive_failures = 500;
    write(&storage, vec![row]).await;

    let checks = Checks::start(&storage, &bus, StateTrackerConfig::default());
    checks
        .recorder
        .restore(&storage.pool, "web", &EntityType::Service)
        .await
        .unwrap();
    checks.run("web", false, 3).await;
    assert_eq!(drain(&mut engine, &mut rx).await.len(), 1);
    assert_eq!(active(&store).await.len(), 1);
}

fn latency_rule(cooldown_seconds: u64) -> AlertRule {
    AlertRule {
        id: "web-latency".to_string(),
        name: "Web latency".to_string(),
        description: None,
        enabled: true,
        entity_type: "service".to_string(),
        protocol: Some("http".to_string()),
        condition: AlertCondition::LatencyThreshold {
            threshold_ms: 100.0,
        },
        severity: AlertSeverity::Critical,
        cooldown_seconds,
        labels: HashMap::new(),
    }
}

#[tokio::test]
async fn alert_rules_evaluate_check_results_fire_and_recover() {
    let dir = tempfile::tempdir().unwrap();
    let storage = storage(&dir).await;
    let bus = Arc::new(EventBus::new());
    let mut rx = bus.subscribe();
    let store = Arc::new(IncidentStore::new(storage.pool.clone()));
    let mut engine = IncidentEngine::new(store.clone(), bus.subscribe(), 0);
    let mut alerts = AlertEngine::new(
        storage.clone(),
        bus.clone(),
        AlertEngineConfig {
            enabled: Some(true),
            interval: Some(60),
            rules: vec![latency_rule(0)],
        },
    );

    // Slow responses, stored exactly as the check jobs store them (check_results only).
    write(&storage, vec![check_result("web", "http", true, 450)]).await;
    alerts.run_evaluation().await.unwrap();
    let fired = drain(&mut engine, &mut rx).await;
    assert_eq!(
        fired.len(),
        1,
        "the rule must see check results and fire once"
    );
    assert_eq!(fired[0].event_type, EventType::ThresholdBreached);
    assert_eq!(fired[0].dedup_key, "alert:web-latency:web:http");
    let threshold = fired[0].evidence.threshold.as_ref().unwrap();
    assert_eq!(threshold.value, 450.0);
    assert_eq!(threshold.threshold, 100.0);
    assert_eq!(active(&store).await.len(), 1);

    // Still slow: no duplicate event while the alert is active.
    write(&storage, vec![check_result("web", "http", true, 300)]).await;
    alerts.run_evaluation().await.unwrap();
    assert!(drain(&mut engine, &mut rx).await.is_empty());

    // Fast again: the recovery is emitted and resolves the incident.
    tokio::time::sleep(Duration::from_millis(5)).await;
    write(&storage, vec![check_result("web", "http", true, 20)]).await;
    alerts.run_evaluation().await.unwrap();
    let recovered = drain(&mut engine, &mut rx).await;
    assert_eq!(recovered.len(), 1, "the recovery must be emitted");
    assert_eq!(recovered[0].event_type, EventType::ThresholdRecovered);
    assert_eq!(recovered[0].dedup_key, "alert:web-latency:web:http");
    assert!(active(&store).await.is_empty());
    assert!(alerts.get_active_alerts().is_empty());
}

#[tokio::test]
async fn a_down_rule_fires_on_failed_checks_and_recovers() {
    let dir = tempfile::tempdir().unwrap();
    let storage = storage(&dir).await;
    let bus = Arc::new(EventBus::new());
    let mut rx = bus.subscribe();
    let mut rule = latency_rule(0);
    rule.id = "web-down".to_string();
    rule.condition = AlertCondition::Down;
    let mut alerts = AlertEngine::new(
        storage.clone(),
        bus.clone(),
        AlertEngineConfig {
            enabled: Some(true),
            interval: Some(60),
            rules: vec![rule],
        },
    );

    write(&storage, vec![check_result("web", "http", false, 0)]).await;
    alerts.run_evaluation().await.unwrap();
    let event = rx.try_recv().expect("down must fire");
    assert_eq!(event.event_type, EventType::ThresholdBreached);

    tokio::time::sleep(Duration::from_millis(5)).await;
    write(&storage, vec![check_result("web", "http", true, 15)]).await;
    alerts.run_evaluation().await.unwrap();
    let event = rx.try_recv().expect("recovery must be emitted");
    assert_eq!(event.event_type, EventType::ThresholdRecovered);
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn bus_events_are_recorded_in_the_event_history() {
    let dir = tempfile::tempdir().unwrap();
    let storage = storage(&dir).await;
    let bus = EventBus::new();
    let (writer, tx) = CheckResultWriter::new(storage.pool.clone(), 100);
    let writer_handle = tokio::spawn(writer.run());
    let recorder = tokio::spawn(netwatch::event_recorder::run(bus.subscribe(), tx.clone()));

    bus.emit_check_state_change("web".into(), EntityType::Service, evidence(false))
        .await
        .unwrap();
    bus.emit_collector_error("snmp".into(), "timeout".into(), Some("10.0.0.1".into()))
        .await
        .unwrap();

    let mut stored = Vec::new();
    for _ in 0..100 {
        stored = get_events(
            &storage.pool,
            EventsFilter {
                limit: 10,
                offset: 0,
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .items;
        if stored.len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(stored.len(), 2, "every bus event must reach events_v2");
    let failure = stored
        .iter()
        .find(|e| e.event_type == "check_failed")
        .expect("check_failed stored");
    assert_eq!(failure.entity_id, "web");
    assert_eq!(failure.entity_type, "Service");
    assert_eq!(failure.severity, "warning");
    assert_eq!(failure.dedup_key, "check_failed:web");
    assert!(failure.evidence.contains("web.example:443"));

    recorder.abort();
    tx.send(CheckResultMessage::Shutdown).await.unwrap();
    writer_handle.await.unwrap();
}

#[tokio::test]
async fn events_lost_by_a_slow_subscriber_are_counted() {
    let dir = tempfile::tempdir().unwrap();
    let storage = storage(&dir).await;
    let bus = EventBus::with_capacity(4);
    // Writer not running yet: the recorder blocks on its first send and falls behind.
    let (writer, tx) = CheckResultWriter::new(storage.pool.clone(), 1);
    let recorder = tokio::spawn(netwatch::event_recorder::run(bus.subscribe(), tx.clone()));
    let dropped = || {
        netwatch::events::EVENTS_DROPPED_TOTAL
            .with_label_values(&[netwatch::event_recorder::SUBSCRIBER])
            .get()
    };
    let before = dropped();

    for i in 0..20 {
        bus.emit_collector_error(format!("c{i}"), "boom".into(), None)
            .await
            .unwrap();
        tokio::task::yield_now().await;
    }
    let writer_handle = tokio::spawn(writer.run());
    for _ in 0..100 {
        if dropped() > before {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        dropped() > before,
        "lag must be counted in netwatch_eventbus_dropped_events_total"
    );
    recorder.abort();
    tx.send(CheckResultMessage::Shutdown).await.unwrap();
    writer_handle.await.unwrap();
}

#[tokio::test]
async fn the_writer_keeps_every_row_while_the_database_is_locked() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("netwatch.sqlite");
    // Short busy timeout so the lock surfaces as SQLITE_BUSY quickly.
    let storage = Storage::connect_with_options(path.to_str().unwrap(), 50)
        .await
        .unwrap();
    let (writer, tx) = CheckResultWriter::new(storage.pool.clone(), 4);
    let writer_handle = tokio::spawn(writer.run());
    let retries_before = STORAGE_WRITE_RETRIES_TOTAL.get();

    // Another process holds the write lock ("database down" for writers).
    let mut locker = sqlx::SqliteConnection::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    locker.execute("BEGIN EXCLUSIVE").await.unwrap();

    // Producers keep sending; with a buffer of 4 they end up waiting (backpressure).
    let producer = {
        let tx = tx.clone();
        tokio::spawn(async move {
            for i in 0..20 {
                tx.send(CheckResultMessage::WriteCheckResult(check_result(
                    &format!("svc-{i}"),
                    "tcp",
                    true,
                    5,
                )))
                .await
                .unwrap();
            }
        })
    };
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(
        !producer.is_finished(),
        "producers must wait while the writer cannot write"
    );
    assert!(STORAGE_WRITE_RETRIES_TOTAL.get() > retries_before);
    let count = || async {
        sqlx::query("SELECT COUNT(*) AS n FROM check_results")
            .fetch_one(&storage.pool)
            .await
            .unwrap()
            .get::<i64, _>("n")
    };
    assert_eq!(count().await, 0);

    // The database comes back: everything queued is written, nothing is lost.
    locker.execute("ROLLBACK").await.unwrap();
    drop(locker);
    tokio::time::timeout(Duration::from_secs(20), producer)
        .await
        .expect("producers resume")
        .unwrap();
    tx.send(CheckResultMessage::Shutdown).await.unwrap();
    tokio::time::timeout(Duration::from_secs(20), writer_handle)
        .await
        .expect("writer drains its queue")
        .unwrap();
    assert_eq!(count().await, 20);
}

#[tokio::test]
async fn check_results_feed_the_metric_consumers() {
    let dir = tempfile::tempdir().unwrap();
    let storage = storage(&dir).await;
    let mut ok = check_result("web", "http", true, 0);
    ok.latency_ms = Some(0); // sub-millisecond success: still "up" (value > 0)
    write(
        &storage,
        vec![
            ok,
            check_result("web", "http", false, 0),
            check_result("web", "http", true, 42),
        ],
    )
    .await;

    let since = Utc::now() - ChronoDuration::minutes(5);
    let observations = storage
        .get_observations("web", "http_latency_ms", since, None, None)
        .await
        .unwrap();
    assert_eq!(observations.len(), 3);
    let mut values: Vec<f64> = observations.iter().map(|o| o.value).collect();
    values.sort_by(f64::total_cmp);
    assert_eq!(values, vec![0.0, 1.0, 42.0]);
    assert!(observations.iter().all(|o| o.source == "check_results"));
    let stats = storage
        .get_availability_stats("web", "http", since, None)
        .await
        .unwrap();
    assert_eq!((stats.total_checks, stats.successful_checks), (3, 2));
    // No rows at all: zero, not a panic decoding SUM() = NULL.
    let none = storage
        .get_availability_stats("nobody", "http", since, None)
        .await
        .unwrap();
    assert_eq!((none.total_checks, none.successful_checks), (0, 0));
}

fn node(id: &str, node_type: TopologyNodeType) -> TopologyNode {
    let now = Utc::now();
    TopologyNode {
        id: id.to_string(),
        node_type,
        label: id.to_string(),
        properties: HashMap::new(),
        state: NodeState::Online,
        observed_at: now,
        created_at: now,
        updated_at: now,
    }
}

fn edge(source: &str, target: &str, edge_type: TopologyEdgeType) -> TopologyEdge {
    let now = Utc::now();
    TopologyEdge {
        id: format!("{source}->{target}"),
        source: source.to_string(),
        target: target.to_string(),
        edge_type,
        provenance: Provenance::Discovery,
        confidence: 1.0,
        observed_at: now,
        created_at: now,
        updated_at: now,
    }
}

#[tokio::test]
async fn a_gateway_outage_suppresses_incidents_of_what_depends_on_it() {
    let dir = tempfile::tempdir().unwrap();
    let storage = storage(&dir).await;
    let topology = Arc::new(TopologyStore::new(storage.pool.clone()));
    topology
        .upsert_node(&node("gw-1", TopologyNodeType::Gateway))
        .await
        .unwrap();
    topology
        .upsert_node(&node("web", TopologyNodeType::Service))
        .await
        .unwrap();
    topology
        .upsert_edge(&edge("web", "gw-1", TopologyEdgeType::DependsOn))
        .await
        .unwrap();

    let bus = EventBus::new();
    let mut rx = bus.subscribe();
    let store = Arc::new(IncidentStore::new(storage.pool.clone()));
    let mut engine =
        IncidentEngine::new(store.clone(), bus.subscribe(), 0).with_topology_store(topology);

    // The gateway goes down first: one incident for the root cause.
    bus.emit_check_state_change("gw-1".into(), EntityType::Gateway, evidence(false))
        .await
        .unwrap();
    drain(&mut engine, &mut rx).await;
    // The service behind it fails too: no second incident.
    bus.emit_check_state_change("web".into(), EntityType::Service, evidence(false))
        .await
        .unwrap();
    drain(&mut engine, &mut rx).await;

    let open = active(&store).await;
    assert_eq!(open.len(), 1, "only the root cause opens an incident");
    assert_eq!(open[0].entity_id, "gw-1");
    assert_ne!(
        open[0].labels.get("suppressed").map(String::as_str),
        Some("true")
    );
}

#[tokio::test]
async fn a_recovery_discards_only_the_matching_silenced_event() {
    let dir = tempfile::tempdir().unwrap();
    let storage = storage(&dir).await;
    let silences = Arc::new(SilenceStore::new(storage.pool.clone()));
    silences
        .create(NewSilence {
            entity_id: Some("web".to_string()),
            entity_type: Some("Service".to_string()),
            reason: "maintenance".to_string(),
            created_by: "test".to_string(),
            starts_at: Some(Utc::now() - ChronoDuration::minutes(1)),
            expires_at: Utc::now() + ChronoDuration::hours(1),
            recurrence: None,
            ..Default::default()
        })
        .await
        .unwrap();
    let bus = Arc::new(EventBus::new());
    let mut rx = bus.subscribe();
    let store = Arc::new(IncidentStore::new(storage.pool.clone()));
    let mut engine =
        IncidentEngine::new(store.clone(), bus.subscribe(), 0).with_silence_store(silences.clone());

    // During the silence: the check fails and a latency rule fires and recovers.
    bus.emit_check_state_change("web".into(), EntityType::Service, evidence(false))
        .await
        .unwrap();
    let mut rule_event = Event::new(
        EventType::ThresholdBreached,
        "web".into(),
        EntityType::Service,
        netwatch::events::Severity::Critical,
        "alert_engine".into(),
        Default::default(),
    );
    rule_event.dedup_key = "alert:web-latency:web:http".to_string();
    let mut rule_recovery = rule_event.clone();
    rule_recovery.id = uuid::Uuid::new_v4().to_string();
    rule_recovery.event_type = EventType::ThresholdRecovered;
    bus.emit(rule_event).await.unwrap();
    bus.emit(rule_recovery).await.unwrap();
    drain(&mut engine, &mut rx).await;
    assert!(active(&store).await.is_empty(), "silenced");

    // The check failure is still pending: it must alert when the silence ends.
    let deferred = silences.take_deferred().await.unwrap();
    assert_eq!(deferred.len(), 1);
    assert_eq!(deferred[0].dedup_key, "check_failed:web");
}
