//! Regression tests for the production event pipeline: checks -> event bus ->
//! incident engine / alert engine / event history, and the storage writer when
//! SQLite is unavailable. Each test reproduces a wiring bug that unit tests of the
//! individual pieces did not catch.

use chrono::{Duration as ChronoDuration, Utc};
use netwatch::check_recorder::{CheckOutcome, CheckRecorder};
use netwatch::events::{
    CheckEvidence, EntityType, Event, EventBus, EventEvidence, EventType, Severity,
};
use netwatch::incidents::{IncidentEngine, IncidentState, IncidentStore};
use netwatch::scheduler::{Job, Scheduler};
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

fn other_event(entity: &str) -> Event {
    Event::new(
        EventType::RouteChanged,
        entity.to_string(),
        EntityType::System,
        Severity::Info,
        "test".to_string(),
        EventEvidence::default(),
    )
}

/// The path of the check jobs: the production recorder with the production writer.
struct Checks {
    recorder: CheckRecorder,
    tx: tokio::sync::mpsc::Sender<CheckResultMessage>,
    writer: tokio::task::JoinHandle<()>,
    pool: sqlx::SqlitePool,
}

impl Checks {
    fn start(storage: &Storage, bus: &Arc<EventBus>, thresholds: StateTrackerConfig) -> Self {
        let (writer, tx) = CheckResultWriter::new(storage.pool.clone(), 100);
        Self {
            recorder: CheckRecorder::new(thresholds, tx.clone(), bus.clone()),
            tx,
            writer: tokio::spawn(writer.run()),
            pool: storage.pool.clone(),
        }
    }

    async fn run(&self, entity: &str, success: bool, times: u32) {
        for _ in 0..times {
            self.run_at(entity, success, Utc::now()).await;
        }
    }

    /// One check at a given moment; returns once its result is stored.
    async fn run_at(&self, entity: &str, success: bool, at: chrono::DateTime<Utc>) {
        let before = self.stored().await;
        let kind = match entity.starts_with("gw") {
            true => EntityType::Gateway,
            false => EntityType::Service,
        };
        self.recorder
            .record(entity, &kind, CheckOutcome::new(evidence(success), at))
            .await;
        for _ in 0..500 {
            if self.stored().await > before {
                return;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        panic!("the result was not stored");
    }

    async fn stored(&self) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM check_results")
            .fetch_one(&self.pool)
            .await
            .unwrap()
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
    let mut engine = IncidentEngine::new(store.clone(), bus.subscribe(), 0);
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
    let handled = store.find_by_dedup_key("check_failed:handled").await;
    let handled = handled.unwrap().unwrap().id;
    let resolved = store.modify(&handled, |i| i.resolve("ana".to_string(), None));
    resolved.await.unwrap().unwrap();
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

/// The clock was two hours ahead during the outage, and it is right after the restart.
#[tokio::test]
async fn an_outage_whose_results_are_all_from_the_future_ends_when_it_answers() {
    let dir = tempfile::tempdir().unwrap();
    let storage = storage(&dir).await;
    let bus = Arc::new(EventBus::new());
    let mut rx = bus.subscribe();
    let store = Arc::new(IncidentStore::new(storage.pool.clone()));
    let mut engine = IncidentEngine::new(store.clone(), bus.subscribe(), 0);
    let checks = Checks::start(&storage, &bus, StateTrackerConfig::default());
    for seconds in 0..3 {
        let ahead = ChronoDuration::hours(2) + ChronoDuration::seconds(seconds);
        checks.run_at("web", false, Utc::now() + ahead).await;
    }
    checks.stop().await;
    assert_eq!(drain(&mut engine, &mut rx).await.len(), 1);

    let checks = Checks::start(&storage, &bus, StateTrackerConfig::default());
    for entity in ["web", "never-checked"] {
        checks
            .recorder
            .restore(&storage.pool, entity, &EntityType::Service)
            .await
            .unwrap();
    }
    checks.run("web", false, 3).await;
    assert!(drain(&mut engine, &mut rx).await.is_empty());
    checks.run("web", true, 1).await;
    checks.run("never-checked", true, 1).await;
    assert_eq!(drain(&mut engine, &mut rx).await.len(), 1);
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

#[tokio::test]
async fn what_is_taken_out_of_the_configuration_leaves_no_alert() {
    let dir = tempfile::tempdir().unwrap();
    let storage = storage(&dir).await;
    let bus = Arc::new(EventBus::new());
    let mut rx = bus.subscribe();
    let store = Arc::new(IncidentStore::new(storage.pool.clone()));
    let mut engine = IncidentEngine::new(store.clone(), bus.subscribe(), 0);
    let silences = SilenceStore::new(storage.pool.clone());
    silences
        .create(NewSilence {
            entity_id: Some("silenced".to_string()),
            reason: "it goes away".to_string(),
            created_by: "test".to_string(),
            starts_at: Some(Utc::now() - ChronoDuration::minutes(1)),
            expires_at: Utc::now() + ChronoDuration::hours(1),
            ..Default::default()
        })
        .await
        .unwrap();
    let checks = Checks::start(&storage, &bus, StateTrackerConfig::default());
    for entity in ["web", "silenced"] {
        checks.run(entity, false, 3).await;
    }
    checks.stop().await;
    assert_eq!(drain(&mut engine, &mut rx).await.len(), 2);
    assert_eq!(active(&store).await.len(), 1);
    assert_eq!(silences.deferred().await.unwrap().len(), 1);

    // The server starts without either of them
    let nothing = netwatch::config::Config::default();
    for events in [2, 0] {
        netwatch::unwatched::end_orphans(&storage.pool, &bus, &nothing, &[])
            .await
            .unwrap();
        assert_eq!(drain(&mut engine, &mut rx).await.len(), events);
    }
    assert!(active(&store).await.is_empty());
    assert!(silences.deferred().await.unwrap().is_empty());
    let ended = store.find_by_dedup_key("check_failed:web").await;
    let ended = ended.unwrap().unwrap();
    let reason = ended.transitions.last().unwrap().reason.as_deref();
    assert_eq!(reason, Some("web is no longer checked"));

    // It is put back, and it goes on failing: nobody had said that it was all right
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

/// A run of the server with a job that fails while `broken` is true, until the engine has seen
/// `events` events.
async fn run_job(
    storage: &Storage,
    broken: bool,
    events: usize,
) -> Vec<netwatch::incidents::Incident> {
    let bus = Arc::new(EventBus::new());
    let store = Arc::new(IncidentStore::new(storage.pool.clone()));
    let mut engine = IncidentEngine::new(store.clone(), bus.subscribe(), 0);
    let mut rx = bus.subscribe();
    let failing = netwatch::storage::failing_jobs(&storage.pool)
        .await
        .unwrap();
    let mut scheduler = Scheduler::new(1).with_failure_events(bus, 3, failing);
    scheduler.add_job(Job {
        name: "snmp_poll_core".to_string(),
        interval: Duration::from_millis(5),
        task: Arc::new(move || {
            Box::pin(async move {
                anyhow::ensure!(!broken, "database is locked");
                Ok(())
            })
        }),
    });
    let running = tokio::spawn(async move { scheduler.run().await });
    for _ in 0..events {
        let event = tokio::time::timeout(Duration::from_secs(10), rx.recv());
        let event = event.await.expect("an event").unwrap();
        engine.process_event(event).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    running.abort();
    assert!(rx.try_recv().is_err(), "announced once");
    active(&store).await
}

#[tokio::test]
async fn a_job_that_stops_working_opens_an_incident_until_it_works_again() {
    let dir = tempfile::tempdir().unwrap();
    let storage = storage(&dir).await;
    let incidents = run_job(&storage, true, 1).await;
    assert_eq!(incidents.len(), 1);
    assert_eq!(incidents[0].title, "Job failing: snmp_poll_core");
    assert_eq!(incidents[0].entity_type, "Collector");
    assert_eq!(
        incidents[0].description.as_deref(),
        Some("snmp_poll_core failed 3 times in a row: database is locked")
    );
    // The same after a restart: nothing new to tell
    assert_eq!(run_job(&storage, true, 0).await[0].id, incidents[0].id);
    assert!(run_job(&storage, false, 1).await.is_empty());
    assert!(run_job(&storage, false, 0).await.is_empty());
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
    bus.emit(other_event("snmp")).await.unwrap();

    let mut stored = Vec::new();
    for _ in 0..3000 {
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
async fn what_a_server_answers_is_cut() {
    let (tx, mut written) = tokio::sync::mpsc::channel(4);
    let bus = Arc::new(EventBus::new());
    let mut events = bus.subscribe();
    let once = StateTrackerConfig {
        consecutive_failures_threshold: 1,
        consecutive_successes_threshold: 1,
    };
    let recorder = CheckRecorder::new(once, tx, bus);
    let mut evidence = evidence(false);
    evidence.error = Some("ñ".repeat(1_000_000));
    let outcome = CheckOutcome::new(evidence, Utc::now());
    recorder.record("web", &EntityType::Service, outcome).await;

    let Some(CheckResultMessage::WriteCheckResult(result)) = written.recv().await else {
        panic!("no result");
    };
    let told = events.try_recv().unwrap().evidence.check_result.unwrap();
    for error in [result.error, told.error] {
        assert_eq!(error.unwrap(), "ñ".repeat(1024));
    }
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
        bus.emit(other_event(&format!("c{i}"))).await.unwrap();
        tokio::task::yield_now().await;
    }
    let writer_handle = tokio::spawn(writer.run());
    for _ in 0..3000 {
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

/// The counter of retries is of the whole process: the tests that look at it take turns.
static RETRIES: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn the_writer_keeps_every_row_while_the_database_is_locked() {
    let _turn = RETRIES.lock().await;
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
    let retried = async {
        while STORAGE_WRITE_RETRIES_TOTAL.get() <= retries_before {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(60), retried)
        .await
        .expect("the writer tries again");
    assert!(
        !producer.is_finished(),
        "producers must wait while the writer cannot write"
    );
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
    tokio::time::timeout(Duration::from_secs(60), producer)
        .await
        .expect("producers resume")
        .unwrap();
    tx.send(CheckResultMessage::Shutdown).await.unwrap();
    tokio::time::timeout(Duration::from_secs(60), writer_handle)
        .await
        .expect("writer drains its queue")
        .unwrap();
    assert_eq!(count().await, 20);
}

#[tokio::test]
async fn an_outage_and_a_recovery_wait_for_the_database() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("netwatch.sqlite");
    let storage = Storage::connect_with_options(path.to_str().unwrap(), 50)
        .await
        .unwrap();
    let store = Arc::new(IncidentStore::new(storage.pool.clone()));
    let bus = EventBus::new();
    let engine = IncidentEngine::new(store.clone(), bus.subscribe(), 300);
    let engine = tokio::spawn(engine.run());
    let announce = |entity: &'static str, success| {
        let evidence = evidence(success);
        bus.emit_check_state_change(entity.to_string(), EntityType::Service, evidence)
    };
    let state = |entity: &'static str| {
        let store = store.clone();
        async move {
            let key = format!("check_failed:{entity}");
            let incident = store.find_by_dedup_key(&key).await.unwrap();
            incident.map(|incident| incident.state)
        }
    };
    let wait_for = |entity: &'static str, expected: IncidentState| async move {
        for _ in 0..3000 {
            if state(entity).await.as_ref() == Some(&expected) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("{entity} is not {expected:?}: {:?}", state(entity).await);
    };
    announce("old", false).await.unwrap();
    wait_for("old", IncidentState::Open).await;

    // Each of these is emitted only once
    let mut locker = sqlx::SqliteConnection::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    locker.execute("BEGIN EXCLUSIVE").await.unwrap();
    let retries = netwatch::incidents::INCIDENT_RETRIES_TOTAL.get();
    announce("web", false).await.unwrap();
    announce("brief", false).await.unwrap();
    announce("old", true).await.unwrap();
    announce("brief", true).await.unwrap();
    for _ in 0..3000 {
        if netwatch::incidents::INCIDENT_RETRIES_TOTAL.get() > retries {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(netwatch::incidents::INCIDENT_RETRIES_TOTAL.get() > retries);
    assert_eq!(state("web").await, None);
    assert_eq!(state("old").await, Some(IncidentState::Open));

    locker.execute("ROLLBACK").await.unwrap();
    drop(locker);
    // In the order in which they happened: what came back before it could be told is over
    wait_for("brief", IncidentState::Resolved).await;
    assert_eq!(state("old").await, Some(IncidentState::Resolved));
    assert_eq!(state("web").await, Some(IncidentState::Open));
    engine.abort();
}

#[tokio::test]
async fn the_writer_keeps_every_row_while_the_disk_is_full() {
    let _turn = RETRIES.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("netwatch.sqlite");
    drop(storage(&dir).await);
    // SQLite answers the same with a full disk as with a database that may not grow. The limit is
    // of each connection: with only one, the writer has it
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    let pragma = |statement: String| {
        let pool = pool.clone();
        async move {
            sqlx::query(sqlx::AssertSqlSafe(statement))
                .fetch_one(&pool)
                .await
                .unwrap()
                .get::<i64, _>(0)
        }
    };
    let pages = pragma("PRAGMA page_count".into()).await;
    let limit = pragma(format!("PRAGMA max_page_count = {}", pages + 2)).await;
    assert_eq!(limit, pages + 2);
    const SQLITE_FULL: &str = "13";
    let refused = sqlx::query("CREATE TABLE big AS SELECT randomblob(100000)")
        .execute(&pool)
        .await
        .unwrap_err();
    assert_eq!(
        refused.as_database_error().unwrap().code().unwrap(),
        SQLITE_FULL
    );

    let (writer, tx) = CheckResultWriter::new(pool.clone(), 4);
    let writer_handle = tokio::spawn(writer.run());
    let retries_before = STORAGE_WRITE_RETRIES_TOTAL.get();
    let producer = {
        let tx = tx.clone();
        tokio::spawn(async move {
            for i in 0..200 {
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
    // What fits is written, and from there on everybody waits
    let full = async {
        while STORAGE_WRITE_RETRIES_TOTAL.get() < retries_before + 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(60), full)
        .await
        .expect("the database gets full");
    let stored = pragma("SELECT COUNT(*) FROM check_results".into()).await;
    assert!(stored < 200, "{stored} rows in a full database");
    assert!(!producer.is_finished(), "producers must wait");

    // There is room again: nothing is lost
    pragma(format!("PRAGMA max_page_count = {}", pages + 10_000)).await;
    tokio::time::timeout(Duration::from_secs(60), producer)
        .await
        .expect("producers resume")
        .unwrap();
    tx.send(CheckResultMessage::Shutdown).await.unwrap();
    tokio::time::timeout(Duration::from_secs(60), writer_handle)
        .await
        .expect("writer drains its queue")
        .unwrap();
    let stored = pragma("SELECT COUNT(DISTINCT entity_id) FROM check_results".into()).await;
    assert_eq!(stored, 200);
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

    let mut values: Vec<(f64, String)> = sqlx::query_as(
        "SELECT value, source FROM metric_observations \
         WHERE device_id = 'web' AND metric = 'http_latency_ms'",
    )
    .fetch_all(&storage.pool)
    .await
    .unwrap();
    values.sort_by(|a, b| a.0.total_cmp(&b.0));
    let expected = [0.0, 1.0, 42.0].map(|v| (v, "check_results".to_string()));
    assert_eq!(values, expected);
    let since = Utc::now() - ChronoDuration::minutes(5);
    let latencies = storage
        .get_latency_observations("web", "http", since, None)
        .await
        .unwrap();
    assert_eq!(latencies.len(), 2, "a failed check has no latency");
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

/// `web` and `db` are behind `gw-1`, and `shop` needs `web`. Everything worked half an hour ago.
struct Network {
    store: Arc<IncidentStore>,
    engine: IncidentEngine,
    checks: Checks,
    rx: Receiver<Event>,
    bus: Arc<EventBus>,
    storage: Arc<Storage>,
    _dir: TempDir,
}

impl Network {
    async fn new(extra_edges: &[(&str, &str)]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let storage = storage(&dir).await;
        let topology = TopologyStore::new(storage.pool.clone());
        topology
            .upsert_node(&node("gw-1", TopologyNodeType::Gateway))
            .await
            .unwrap();
        for id in ["web", "shop", "db"] {
            topology
                .upsert_node(&node(id, TopologyNodeType::Service))
                .await
                .unwrap();
        }
        for (dependent, dependency) in [("web", "gw-1"), ("db", "gw-1"), ("shop", "web")]
            .iter()
            .chain(extra_edges)
        {
            topology
                .upsert_edge(&edge(dependent, dependency, TopologyEdgeType::DependsOn))
                .await
                .unwrap();
        }
        let bus = Arc::new(EventBus::new());
        let rx = bus.subscribe();
        let store = Arc::new(IncidentStore::new(storage.pool.clone()));
        let engine = IncidentEngine::new(store.clone(), bus.subscribe(), 0);
        let checks = Checks::start(&storage, &bus, StateTrackerConfig::default());
        let network = Self {
            store,
            engine,
            checks,
            rx,
            bus,
            storage,
            _dir: dir,
        };
        let at_first = Utc::now() - ChronoDuration::minutes(30);
        for id in ["gw-1", "web", "shop", "db"] {
            network.checks.run_at(id, true, at_first).await;
        }
        network
    }

    /// Runs checks and lets the engine see what they announce, and look again at what it
    /// holds back.
    async fn run(&mut self, entity: &str, success: bool, times: u32) {
        self.checks.run(entity, success, times).await;
        drain(&mut self.engine, &mut self.rx).await;
        self.engine.process_deferred().await.unwrap();
    }

    /// Entities with an active incident, sorted.
    async fn alerting(&self) -> Vec<String> {
        let mut ids: Vec<String> = active(&self.store)
            .await
            .into_iter()
            .map(|i| i.entity_id)
            .collect();
        ids.sort();
        ids
    }

    async fn incident(&self, entity: &str) -> netwatch::incidents::Incident {
        self.store
            .find_by_dedup_key(&format!("check_failed:{entity}"))
            .await
            .unwrap()
            .unwrap()
    }
}

#[tokio::test]
async fn an_outage_opens_one_incident_and_what_outlives_it_opens_its_own() {
    let mut net = Network::new(&[]).await;

    net.run("gw-1", false, 3).await;
    for id in ["web", "shop", "db"] {
        net.run(id, false, 4).await;
    }
    assert_eq!(net.alerting().await, ["gw-1"], "one incident for the cause");
    let cause = net.incident("gw-1").await;
    assert!(!cause.labels.contains_key("suppressed"));
    assert_eq!(
        cause.description.as_deref(),
        Some("http web.example:443: timeout. Needed by db, web, shop")
    );

    // The gateway is back and so is the database, but the web server never recovers.
    net.run("gw-1", true, 1).await;
    net.run("db", true, 1).await;
    net.run("web", false, 2).await;
    net.run("shop", false, 3).await;
    assert!(
        net.alerting().await.is_empty(),
        "two failures after the outage may still be its tail, and shop needs web"
    );
    net.run("web", false, 1).await;
    assert_eq!(net.alerting().await, ["web"]);
    net.run("shop", false, 3).await;
    assert_eq!(net.alerting().await, ["web"], "shop fails because of web");

    net.run("web", true, 1).await;
    net.run("shop", true, 1).await;
    assert!(net.alerting().await.is_empty());
    assert_eq!(net.store.list_all(10, 0).await.unwrap().len(), 2);
}

#[tokio::test]
async fn a_symptom_that_alerts_first_is_marked_while_the_outage_explains_it() {
    let mut net = Network::new(&[]).await;
    // Its check happens to run before those of the gateway.
    net.run("web", false, 3).await;
    assert_eq!(net.alerting().await, ["web"]);
    net.run("gw-1", false, 3).await;
    assert_eq!(net.alerting().await, ["gw-1", "web"]);
    let web = net.incident("web").await;
    assert_eq!(web.labels["root_cause_entity"], "gw-1");
    assert_eq!(web.labels["suppressed"], "true");
    assert_eq!(web.correlation_id.as_deref(), Some("suppressed_by:gw-1"));

    net.run("gw-1", true, 1).await;
    net.run("web", false, 2).await;
    assert!(net.incident("web").await.labels.contains_key("suppressed"));
    net.run("web", false, 1).await;
    let web = net.incident("web").await;
    assert_eq!(web.state, IncidentState::Open);
    assert!(web.labels.is_empty(), "{:?}", web.labels);
    assert_eq!(web.correlation_id, None);
}

#[tokio::test]
async fn an_alert_waits_until_the_outage_it_would_be_a_symptom_of_is_confirmed_or_not() {
    let mut net = Network::new(&[]).await;
    net.run("gw-1", false, 1).await;
    net.run("web", false, 3).await;
    assert!(net.alerting().await.is_empty(), "the gateway fails too");
    net.run("gw-1", false, 2).await;
    assert_eq!(net.alerting().await, ["gw-1"]);

    let mut net = Network::new(&[]).await;
    net.run("gw-1", false, 1).await;
    net.run("web", false, 3).await;
    assert!(net.alerting().await.is_empty());
    net.run("gw-1", true, 1).await;
    assert_eq!(net.alerting().await, ["web"], "it was a lost ping");
}

#[tokio::test]
async fn entities_that_need_each_other_both_alert() {
    let mut net = Network::new(&[("web", "shop")]).await;
    net.run("web", false, 3).await;
    net.run("shop", false, 3).await;
    assert_eq!(net.alerting().await, ["shop", "web"]);
}

#[tokio::test]
async fn the_silence_of_a_gateway_covers_the_failures_it_causes() {
    let mut net = Network::new(&[]).await;
    SilenceStore::new(net.storage.pool.clone())
        .create(NewSilence {
            entity_id: Some("gw-1".to_string()),
            reason: "new firmware".to_string(),
            created_by: "test".to_string(),
            starts_at: Some(Utc::now() - ChronoDuration::minutes(1)),
            expires_at: Utc::now() + ChronoDuration::hours(1),
            ..Default::default()
        })
        .await
        .unwrap();
    net.run("gw-1", false, 3).await;
    net.run("web", false, 3).await;
    assert!(net.alerting().await.is_empty());
    net.run("gw-1", true, 1).await;
    net.run("web", true, 1).await;
    net.engine.process_deferred().await.unwrap();
    assert!(net.store.list_all(10, 0).await.unwrap().is_empty());
}

#[tokio::test]
async fn a_gateway_that_fails_while_the_rest_works_is_not_to_blame() {
    let mut net = Network::new(&[]).await;
    let ago = |minutes| Utc::now() - ChronoDuration::minutes(minutes);
    // Someone made the gateway stop answering pings; it still routes.
    for minutes in [20, 15, 10, 5] {
        net.checks.run_at("gw-1", false, ago(minutes)).await;
        net.checks.run_at("web", true, ago(minutes)).await;
    }
    drain(&mut net.engine, &mut net.rx).await;
    assert_eq!(net.alerting().await, ["gw-1"]);
    net.run("web", false, 3).await;
    assert_eq!(net.alerting().await, ["gw-1", "web"], "web must alert");
    assert!(!net.incident("web").await.labels.contains_key("suppressed"));
}

#[tokio::test]
async fn an_alert_rule_that_fires_during_the_outage_and_clears_leaves_nothing() {
    let mut net = Network::new(&[]).await;
    net.run("gw-1", false, 3).await;
    let mut slow = Event::new(
        EventType::ThresholdBreached,
        "web".into(),
        EntityType::Service,
        netwatch::events::Severity::Critical,
        "alert_engine".into(),
        Default::default(),
    );
    slow.dedup_key = "alert:web-latency:web:http".to_string();
    let mut cleared = slow.clone();
    cleared.event_type = EventType::ThresholdRecovered;
    net.bus.emit(slow).await.unwrap();
    net.run("gw-1", true, 1).await;
    assert!(net.alerting().await.is_empty(), "it may still clear");
    net.bus.emit(cleared).await.unwrap();
    net.run("gw-1", true, 1).await;
    assert_eq!(
        net.store.list_all(10, 0).await.unwrap().len(),
        1,
        "only the incident of the gateway"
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
    let mut engine = IncidentEngine::new(store.clone(), bus.subscribe(), 0);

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
    let deferred = silences.deferred().await.unwrap();
    assert_eq!(deferred.len(), 1);
    assert_eq!(deferred[0].dedup_key, "check_failed:web");
}
