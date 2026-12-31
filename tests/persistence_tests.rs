use chrono::Utc;
use netwatch::events::CheckEvidence;
use netwatch::state_tracker::{EventType as StEventType, StateTracker, StateTrackerConfig};
use netwatch::storage::{
    get_check_results, get_events, load_last_check_state, prune_old_data, CheckResultMessage,
    CheckResultWriter, CheckResultsFilter, EventsFilter, Storage,
};
use sqlx::{sqlite::SqlitePoolOptions, Row};
use tempfile::tempdir;

/// Test that check_results and events_v2 survive process restart (writer actor shutdown + reconnect)
#[tokio::test]
async fn test_check_results_and_events_survive_restart() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.sqlite");

    // --- First "process" ---
    let storage = Storage::connect(db_path.to_str().unwrap()).await.unwrap();
    let (writer, tx) = CheckResultWriter::new(storage.pool.clone(), 100);
    let writer_handle = tokio::spawn(async move { writer.run().await });

    // Write some check results
    for i in 0..10 {
        let cr = netwatch::storage::CheckResult {
            id: format!("cr-{}", i),
            entity_id: "entity-1".to_string(),
            entity_type: "Device".to_string(),
            target: "127.0.0.1:8080".to_string(),
            protocol: "tcp".to_string(),
            success: i % 2 == 0,
            latency_ms: Some(10 + i as u128),
            error: if i % 2 == 0 {
                None
            } else {
                Some("timeout".to_string())
            },
            consecutive_failures: if i % 2 == 0 { 0 } else { i as u32 },
            consecutive_successes: if i % 2 == 0 { i as u32 } else { 0 },
            last_state_change: i == 3 || i == 6,
            previous_state: if i == 0 { None } else { Some(i % 2 == 1) },
            packet_loss_pct: None,
            jitter_ms: None,
            phases: None,
            observed_at: Utc::now(),
            created_at: Utc::now(),
        };
        tx.send(CheckResultMessage::WriteCheckResult(cr))
            .await
            .unwrap();
    }

    // Write some events
    for i in 0..5 {
        let ev = netwatch::storage::EventV2 {
            id: format!("ev-{}", i),
            schema_version: 2,
            event_type: if i % 2 == 0 {
                "check_completed"
            } else {
                "check_failed"
            }
            .to_string(),
            event_ts: Utc::now(),
            observed_ts: Utc::now(),
            entity_id: "entity-1".to_string(),
            entity_type: "Device".to_string(),
            severity: if i % 2 == 0 { "info" } else { "warning" }.to_string(),
            state: if i % 2 == 0 { "resolved" } else { "firing" }.to_string(),
            source: "monitoring".to_string(),
            evidence: r#"{"check_result":{"target":"127.0.0.1:8080"}}"#.to_string(),
            dedup_key: format!("check:entity-1:{}", i),
            correlation_id: None,
            trace_id: None,
            metadata: "{}".to_string(),
            created_at: Utc::now(),
        };
        tx.send(CheckResultMessage::WriteEvent(ev)).await.unwrap();
    }

    // Shutdown writer (simulates process shutdown)
    tx.send(CheckResultMessage::Shutdown).await.unwrap();
    writer_handle.await.unwrap();

    // --- Second "process" (reconnect to same DB) ---
    let storage2 = Storage::connect(db_path.to_str().unwrap()).await.unwrap();

    // Verify check_results survived
    let results = get_check_results(
        &storage2.pool,
        CheckResultsFilter {
            limit: 100,
            offset: 0,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        results.items.len(),
        10,
        "check_results should survive restart"
    );

    // Verify data integrity
    for (i, cr) in results.items.iter().enumerate() {
        let expected_success = (9 - i) % 2 == 0; // reversed order due to DESC
        assert_eq!(
            cr.success, expected_success,
            "check_result {} success mismatch",
            i
        );
        assert_eq!(cr.entity_id, "entity-1");
        assert_eq!(cr.protocol, "tcp");
    }

    // Verify events survived
    let events = get_events(
        &storage2.pool,
        EventsFilter {
            limit: 100,
            offset: 0,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(events.items.len(), 5, "events_v2 should survive restart");

    let injected = Some("' OR 1=1 --".to_string());
    let filtered_checks = get_check_results(
        &storage2.pool,
        CheckResultsFilter {
            entity_id: injected.clone(),
            limit: 100,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(filtered_checks.total, 0);
    assert!(filtered_checks.items.is_empty());

    let filtered_events = get_events(
        &storage2.pool,
        EventsFilter {
            entity_id: injected,
            limit: 100,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(filtered_events.total, 0);
    assert!(filtered_events.items.is_empty());

    // Verify event data integrity
    for (i, ev) in events.items.iter().enumerate() {
        let expected_type = if (4 - i) % 2 == 0 {
            "check_completed"
        } else {
            "check_failed"
        }; // reversed
        assert_eq!(ev.event_type, expected_type, "event {} type mismatch", i);
        assert_eq!(ev.entity_id, "entity-1");
    }
}

/// Test that migrations apply correctly on empty database
#[tokio::test]
async fn test_migrations_on_empty_database() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("empty_test.sqlite");

    // Connect to non-existent database (should create and run migrations)
    let storage = Storage::connect(db_path.to_str().unwrap()).await.unwrap();

    // Verify all expected tables exist by querying them
    let tables = sqlx::query("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
        .fetch_all(&storage.pool)
        .await
        .unwrap();

    let table_names: Vec<String> = tables.iter().map(|r| r.get::<String, _>("name")).collect();

    // Check core tables exist (routes is not a table - it's discovered from system)
    assert!(table_names.contains(&"devices".to_string()));
    assert!(table_names.contains(&"interfaces".to_string()));
    assert!(table_names.contains(&"observations".to_string()));
    assert!(table_names.contains(&"check_results".to_string()));
    assert!(table_names.contains(&"events_v2".to_string()));
    assert!(table_names.contains(&"incidents".to_string()));
    assert!(table_names.contains(&"topology_nodes".to_string()));
    assert!(table_names.contains(&"topology_edges".to_string()));
    assert!(table_names.contains(&"topology_snapshots".to_string()));

    // Verify local device was created
    let local_device = sqlx::query("SELECT * FROM devices WHERE id = 'local'")
        .fetch_optional(&storage.pool)
        .await
        .unwrap();
    assert!(
        local_device.is_some(),
        "local device should be created on connect"
    );
}

/// Test that migrations work correctly on existing database (upgrade scenario)
#[tokio::test]
async fn test_migrations_on_existing_database() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("upgrade_test.sqlite");

    // First, create a database with some data using an older schema approach
    // (simulate by creating and populating manually)
    {
        let storage = Storage::connect(db_path.to_str().unwrap()).await.unwrap();

        // Insert some test data into core tables
        sqlx::query(
            r#"
            INSERT INTO devices (id, hostname, ip, device_type, source, confidence, observed_at, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind("test-device-1")
        .bind("test-host")
        .bind("192.168.1.100")
        .bind("router")
        .bind("manual")
        .bind("high")
        .bind(Utc::now().to_rfc3339())
        .bind(Utc::now().to_rfc3339())
        .bind(Utc::now().to_rfc3339())
        .execute(&storage.pool)
        .await
        .unwrap();

        // Insert into check_results
        sqlx::query(
            r#"
            INSERT INTO check_results (
                id, entity_id, entity_type, target, protocol, success, latency_ms,
                error, consecutive_failures, consecutive_successes, last_state_change,
                previous_state, observed_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind("old-cr-1")
        .bind("test-device-1")
        .bind("Device")
        .bind("192.168.1.100:8080")
        .bind("tcp")
        .bind(true)
        .bind(15)
        .bind(Option::<String>::None)
        .bind(0)
        .bind(5)
        .bind(false)
        .bind(Some(false))
        .bind(Utc::now().to_rfc3339())
        .bind(Utc::now().to_rfc3339())
        .execute(&storage.pool)
        .await
        .unwrap();

        // Insert into events_v2
        sqlx::query(
            r#"
            INSERT INTO events_v2 (
                id, schema_version, event_type, event_ts, observed_ts,
                entity_id, entity_type, severity, state, source,
                evidence, dedup_key, correlation_id, trace_id, metadata, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind("old-ev-1")
        .bind(2)
        .bind("check_completed")
        .bind(Utc::now().to_rfc3339())
        .bind(Utc::now().to_rfc3339())
        .bind("test-device-1")
        .bind("Device")
        .bind("info")
        .bind("resolved")
        .bind("monitoring")
        .bind("{}")
        .bind("check:test-device-1:1")
        .bind(Option::<String>::None)
        .bind(Option::<String>::None)
        .bind("{}")
        .bind(Utc::now().to_rfc3339())
        .execute(&storage.pool)
        .await
        .unwrap();
    }

    // Now reconnect (simulates app upgrade with new migrations)
    let storage2 = Storage::connect(db_path.to_str().unwrap()).await.unwrap();

    // Verify old data still exists
    let old_device = sqlx::query("SELECT * FROM devices WHERE id = 'test-device-1'")
        .fetch_optional(&storage2.pool)
        .await
        .unwrap();
    assert!(
        old_device.is_some(),
        "existing device should survive migration"
    );

    let old_checks = get_check_results(
        &storage2.pool,
        CheckResultsFilter {
            limit: 100,
            offset: 0,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        old_checks.items.len(),
        1,
        "existing check_results should survive"
    );
    assert_eq!(old_checks.items[0].entity_id, "test-device-1");

    let old_events = get_events(
        &storage2.pool,
        EventsFilter {
            limit: 100,
            offset: 0,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        old_events.items.len(),
        1,
        "existing events_v2 should survive"
    );
    assert_eq!(old_events.items[0].entity_id, "test-device-1");

    // Verify new writes still work after upgrade
    let (writer, tx) = CheckResultWriter::new(storage2.pool.clone(), 100);
    let writer_handle = tokio::spawn(async move { writer.run().await });

    let new_cr = netwatch::storage::CheckResult {
        id: "new-cr-1".to_string(),
        entity_id: "test-device-1".to_string(),
        entity_type: "Device".to_string(),
        target: "192.168.1.100:8080".to_string(),
        protocol: "tcp".to_string(),
        success: true,
        latency_ms: Some(20),
        error: None,
        consecutive_failures: 0,
        consecutive_successes: 6,
        last_state_change: false,
        previous_state: Some(true),
        packet_loss_pct: None,
        jitter_ms: None,
        phases: None,
        observed_at: Utc::now(),
        created_at: Utc::now(),
    };
    tx.send(CheckResultMessage::WriteCheckResult(new_cr))
        .await
        .unwrap();
    tx.send(CheckResultMessage::Shutdown).await.unwrap();
    writer_handle.await.unwrap();

    let checks = get_check_results(
        &storage2.pool,
        CheckResultsFilter {
            limit: 100,
            offset: 0,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        checks.items.len(),
        2,
        "new writes should work after upgrade"
    );
}

/// Test that load_last_check_state works correctly after restart
#[tokio::test]
async fn test_load_last_state_after_restart() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("state_test.sqlite");

    // First process: write some check results with known state
    {
        let storage = Storage::connect(db_path.to_str().unwrap()).await.unwrap();
        let (writer, tx) = CheckResultWriter::new(storage.pool.clone(), 100);
        let writer_handle = tokio::spawn(async move { writer.run().await });

        // Write 3 failures then 1 success (should trigger down event at 3rd failure)
        for i in 0..4 {
            let success = i == 3;
            let cr = netwatch::storage::CheckResult {
                id: format!("state-cr-{}", i),
                entity_id: "entity-state-1".to_string(),
                entity_type: "Device".to_string(),
                target: "127.0.0.1:9999".to_string(),
                protocol: "tcp".to_string(),
                success,
                latency_ms: if success { Some(10) } else { None },
                error: if success {
                    None
                } else {
                    Some("timeout".to_string())
                },
                consecutive_failures: if success { 0 } else { i + 1 },
                consecutive_successes: if success { 1 } else { 0 },
                last_state_change: i == 2 || i == 3, // down at 3rd failure, up at success
                previous_state: if i == 0 { None } else { Some(i > 0) },
                packet_loss_pct: None,
                jitter_ms: None,
                phases: None,
                observed_at: Utc::now(),
                created_at: Utc::now(),
            };
            tx.send(CheckResultMessage::WriteCheckResult(cr))
                .await
                .unwrap();
        }
        tx.send(CheckResultMessage::Shutdown).await.unwrap();
        writer_handle.await.unwrap();
    }

    // Second process: load last state
    let storage2 = Storage::connect(db_path.to_str().unwrap()).await.unwrap();

    let loaded = load_last_check_state(&storage2.pool, "entity-state-1", "Device")
        .await
        .unwrap();

    assert!(loaded.is_some(), "should load last state");
    let (last_success, consecutive_failures, consecutive_successes) = loaded.unwrap();
    assert!(last_success, "last check was success");
    assert_eq!(consecutive_failures, 0, "failures reset on success");
    assert_eq!(consecutive_successes, 1, "one success");

    // Verify StateTracker can use this loaded state
    let config = StateTrackerConfig {
        consecutive_failures_threshold: 3,
        consecutive_successes_threshold: 1,
    };
    let mut tracker = StateTracker::new(config);

    // Load the state into tracker
    tracker.load_state(netwatch::state_tracker::EntityState::from_db(
        "entity-state-1".to_string(),
        "Device".to_string(),
        Some(last_success),
        consecutive_failures,
        consecutive_successes,
        false,
    ));

    // Next check (failure) should not emit event (only 1 failure)
    let fail_ev = CheckEvidence {
        target: "127.0.0.1:9999".to_string(),
        protocol: "tcp".to_string(),
        success: false,
        latency_ms: None,
        error: Some("timeout".to_string()),
    };
    let t = tracker.process_check(fail_ev.clone(), "entity-state-1", "Device");
    assert!(
        !t.should_emit_event,
        "1st failure after success should not emit event"
    );

    // Two more failures should emit down event
    let t = tracker.process_check(fail_ev.clone(), "entity-state-1", "Device");
    assert!(!t.should_emit_event, "2nd failure should not emit event");

    let t = tracker.process_check(fail_ev, "entity-state-1", "Device");
    assert!(t.should_emit_event, "3rd failure should emit down event");
    assert_eq!(t.event_type, Some(StEventType::CheckFailed));
}

/// Test that pruning works correctly and doesn't delete recent data
#[tokio::test]
async fn test_pruning_preserves_recent_data() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("prune_test.sqlite");

    let storage = Storage::connect(db_path.to_str().unwrap()).await.unwrap();
    let (writer, tx) = CheckResultWriter::new(storage.pool.clone(), 100);
    let writer_handle = tokio::spawn(async move { writer.run().await });

    let now = Utc::now();
    let old_time = now - chrono::Duration::days(10);
    let recent_time = now - chrono::Duration::hours(1);

    // Insert old check results (should be pruned)
    for i in 0..5 {
        let cr = netwatch::storage::CheckResult {
            id: format!("old-cr-{}", i),
            entity_id: "entity-old".to_string(),
            entity_type: "Device".to_string(),
            target: "10.0.0.1:8080".to_string(),
            protocol: "tcp".to_string(),
            success: true,
            latency_ms: Some(10),
            error: None,
            consecutive_failures: 0,
            consecutive_successes: 1,
            last_state_change: false,
            previous_state: Some(true),
            packet_loss_pct: None,
            jitter_ms: None,
            phases: None,
            observed_at: old_time,
            created_at: old_time,
        };
        tx.send(CheckResultMessage::WriteCheckResult(cr))
            .await
            .unwrap();
    }

    // Insert recent check results (should NOT be pruned)
    for i in 0..3 {
        let cr = netwatch::storage::CheckResult {
            id: format!("new-cr-{}", i),
            entity_id: "entity-new".to_string(),
            entity_type: "Device".to_string(),
            target: "10.0.0.2:8080".to_string(),
            protocol: "tcp".to_string(),
            success: true,
            latency_ms: Some(10),
            error: None,
            consecutive_failures: 0,
            consecutive_successes: 1,
            last_state_change: false,
            previous_state: Some(true),
            packet_loss_pct: None,
            jitter_ms: None,
            phases: None,
            observed_at: recent_time,
            created_at: recent_time,
        };
        tx.send(CheckResultMessage::WriteCheckResult(cr))
            .await
            .unwrap();
    }

    // Insert old events (should be pruned)
    for i in 0..4 {
        let ev = netwatch::storage::EventV2 {
            id: format!("old-ev-{}", i),
            schema_version: 2,
            event_type: "check_completed".to_string(),
            event_ts: old_time,
            observed_ts: old_time,
            entity_id: "entity-old".to_string(),
            entity_type: "Device".to_string(),
            severity: "info".to_string(),
            state: "resolved".to_string(),
            source: "monitoring".to_string(),
            evidence: "{}".to_string(),
            dedup_key: format!("check:entity-old:{}", i),
            correlation_id: None,
            trace_id: None,
            metadata: "{}".to_string(),
            created_at: old_time,
        };
        tx.send(CheckResultMessage::WriteEvent(ev)).await.unwrap();
    }

    // Insert recent events (should NOT be pruned)
    for i in 0..2 {
        let ev = netwatch::storage::EventV2 {
            id: format!("new-ev-{}", i),
            schema_version: 2,
            event_type: "check_completed".to_string(),
            event_ts: recent_time,
            observed_ts: recent_time,
            entity_id: "entity-new".to_string(),
            entity_type: "Device".to_string(),
            severity: "info".to_string(),
            state: "resolved".to_string(),
            source: "monitoring".to_string(),
            evidence: "{}".to_string(),
            dedup_key: format!("check:entity-new:{}", i),
            correlation_id: None,
            trace_id: None,
            metadata: "{}".to_string(),
            created_at: recent_time,
        };
        tx.send(CheckResultMessage::WriteEvent(ev)).await.unwrap();
    }

    tx.send(CheckResultMessage::Shutdown).await.unwrap();
    writer_handle.await.unwrap();

    // Prune with 1 day retention
    let (check_deleted, events_deleted) = prune_old_data(&storage.pool, 1, 1).await.unwrap();

    assert_eq!(check_deleted, 5, "should delete 5 old check_results");
    assert_eq!(events_deleted, 4, "should delete 4 old events");

    // Verify recent data survives
    let results = get_check_results(
        &storage.pool,
        CheckResultsFilter {
            limit: 100,
            offset: 0,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        results.items.len(),
        3,
        "recent check_results should survive"
    );
    assert!(results.items.iter().all(|r| r.entity_id == "entity-new"));

    let events = get_events(
        &storage.pool,
        EventsFilter {
            limit: 100,
            offset: 0,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(events.items.len(), 2, "recent events_v2 should survive");
    assert!(events.items.iter().all(|e| e.entity_id == "entity-new"));
}

/// The clock was hours ahead and somebody has set it right: until it gets there, the last result
/// is not the one with the last date.
#[tokio::test]
async fn a_result_from_the_future_is_not_the_last_one() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.sqlite");
    let storage = Storage::connect(path.to_str().unwrap()).await.unwrap();
    for (id, minutes, success) in [
        ("before", -5, false),
        ("now", 0, true),
        ("ahead", 180, false),
    ] {
        sqlx::query(
            "INSERT INTO check_results (id, entity_id, entity_type, target, protocol, success, \
             consecutive_failures, observed_at) VALUES (?, 'web', 'Service', 'x', 'tcp', ?, 7, ?)",
        )
        .bind(id)
        .bind(success)
        .bind((Utc::now() + chrono::Duration::minutes(minutes)).to_rfc3339())
        .execute(&storage.pool)
        .await
        .unwrap();
    }
    let pool = &storage.pool;
    let state = load_last_check_state(pool, "web", "Service").await.unwrap();
    assert!(state.unwrap().0);
    let one = netwatch::storage::latest_check(pool, "web", "Service").await;
    assert!(one.unwrap().unwrap().success);
    let all = netwatch::storage::latest_checks(pool).await.unwrap();
    assert_eq!(all.len(), 1);
    assert!(all[0].success);
}

/// With months of rows, a list that sorts all of them to give the last ones takes seconds.
#[tokio::test]
async fn the_last_rows_of_a_list_come_from_an_index() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.sqlite");
    let storage = Storage::connect(path.to_str().unwrap()).await.unwrap();
    for list in [
        "check_results ORDER BY observed_at DESC",
        "check_results WHERE success = '1' ORDER BY observed_at DESC",
        "check_results WHERE protocol = 'tcp' ORDER BY observed_at DESC",
        "check_results WHERE entity_id = 'web' ORDER BY observed_at DESC",
        "events_v2 WHERE event_type = 'x' ORDER BY event_ts DESC",
        "events_v2 WHERE entity_id = 'web' ORDER BY event_ts DESC",
        "incidents ORDER BY created_at DESC",
        "remote_check_results ORDER BY observed_at DESC, agent_id, result_id",
        "remote_events ORDER BY event_ts DESC, agent_id, event_id",
    ] {
        let plan = format!("EXPLAIN QUERY PLAN SELECT * FROM {list} LIMIT 50");
        let plan: Vec<(i64, i64, i64, String)> = sqlx::query_as(sqlx::AssertSqlSafe(plan))
            .fetch_all(&storage.pool)
            .await
            .unwrap();
        assert!(
            !plan.iter().any(|step| step.3.contains("TEMP B-TREE")),
            "{list}: {plan:?}"
        );
    }
}

#[tokio::test]
async fn the_checks_that_failed_are_told_from_the_rest() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.sqlite");
    let storage = Storage::connect(path.to_str().unwrap()).await.unwrap();
    for (id, success, observed_at) in [
        ("first", false, "2026-12-01T00:00:00+00:00"),
        ("passed", true, "2026-12-02T00:00:00+00:00"),
        ("last", false, "2026-12-03T00:00:00+00:00"),
    ] {
        sqlx::query(
            "INSERT INTO check_results (id, entity_id, entity_type, target, protocol, success, \
             observed_at, created_at) VALUES (?1, 'web', 'Service', 'x', 'tcp', ?2, ?3, ?3)",
        )
        .bind(id)
        .bind(success)
        .bind(observed_at)
        .execute(&storage.pool)
        .await
        .unwrap();
    }
    for (success, expected) in [(false, vec!["last", "first"]), (true, vec!["passed"])] {
        let filter = CheckResultsFilter {
            success: Some(success),
            limit: 10,
            ..CheckResultsFilter::default()
        };
        let page = get_check_results(&storage.pool, filter).await.unwrap();
        let ids: Vec<&str> = page.items.iter().map(|check| check.id.as_str()).collect();
        assert_eq!(ids, expected);
        assert_eq!(page.total, expected.len() as i64);
    }
}

/// What does not fit in one deletion goes in the next ones, and what is kept does not stop them.
#[tokio::test]
async fn pruning_deletes_many_rows_little_by_little() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.sqlite");
    let storage = Storage::connect(path.to_str().unwrap()).await.unwrap();
    let rows = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 20005) ";
    let day = "strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now', '-' || (40 + i % 7) || ' days')";
    for insert in [
        format!(
            "INSERT INTO check_results (id, entity_id, entity_type, target, protocol, success, \
             observed_at) {rows} SELECT 'c' || i, 'web', 'Service', 'x', 'tcp', 1, {day} FROM n"
        ),
        format!(
            "INSERT INTO events_v2 (id, event_type, event_ts, observed_ts, entity_id, \
             entity_type, severity, state, source, dedup_key) {rows} \
             SELECT 'e' || i, 'x', {day}, 'x', 'web', 'Service', 'info', 'x', 'x', 'x' FROM n"
        ),
        format!(
            "INSERT INTO flow_stats {rows} SELECT unixepoch() - (40 + i % 7) * 86400, 'x', 'x', \
             'x', 6, i, 1, 2, 1, 1, 1, 1 FROM n"
        ),
        // An outage that lasts
        "INSERT INTO check_results (id, entity_id, entity_type, target, protocol, success, \
         last_state_change, observed_at) VALUES \
         ('began', 'db', 'Service', 'x', 'tcp', 0, 1, '2000-01-01T00:00:00+00:00'), \
         ('last', 'db', 'Service', 'x', 'tcp', 0, 0, '9999-01-01T00:00:00+00:00')"
            .to_string(),
    ] {
        let insert = sqlx::query(sqlx::AssertSqlSafe(insert));
        insert.execute(&storage.pool).await.unwrap();
    }
    let deleted = prune_old_data(&storage.pool, 30, 30).await.unwrap();
    assert_eq!(deleted, (20_005, 20_005));
    let flows = netwatch::flows::prune(&storage.pool, Utc::now(), 30, 30).await;
    assert_eq!(flows.unwrap(), 20_005);
    let kept: Vec<String> = sqlx::query_scalar("SELECT id FROM check_results ORDER BY id")
        .fetch_all(&storage.pool)
        .await
        .unwrap();
    assert_eq!(kept, ["began", "last"]);
}

/// Without the check that confirmed it, an outage longer than the retention would be nowhere.
#[tokio::test]
async fn pruning_keeps_when_an_outage_that_lasts_began() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.sqlite");
    let storage = Storage::connect(path.to_str().unwrap()).await.unwrap();
    // (entity, days ago, passed, whether its state changed)
    for (entity, days, success, changed) in [
        ("down", 50, false, true),
        ("down", 45, true, true),
        ("down", 40, false, true),
        ("down", 39, false, false),
        ("down", 0, false, false),
        ("fine", 40, false, true),
        ("fine", 35, true, true),
        ("fine", 0, true, false),
        // Nobody checks it any more
        ("gone", 40, false, true),
    ] {
        sqlx::query(
            "INSERT INTO check_results (id, entity_id, entity_type, target, protocol, success, \
             last_state_change, observed_at) VALUES (?, ?, 'Service', 'x', 'tcp', ?, ?, ?)",
        )
        .bind(format!("{entity}-{days}"))
        .bind(entity)
        .bind(success)
        .bind(changed)
        .bind((Utc::now() - chrono::Duration::days(days)).to_rfc3339())
        .execute(&storage.pool)
        .await
        .unwrap();
    }
    prune_old_data(&storage.pool, 30, 30).await.unwrap();
    let kept: Vec<String> = sqlx::query_scalar("SELECT id FROM check_results ORDER BY id")
        .fetch_all(&storage.pool)
        .await
        .unwrap();
    assert_eq!(kept, ["down-0", "down-40", "fine-0"]);
}

/// Test that migration deduplicates devices with duplicate IPs before creating unique indexes
/// Simulates an "old" database with devices having duplicate IPs and children hanging from both.
/// After migration: DB starts, PRAGMA foreign_key_check empty, unique indexes present, child data preserved.
#[tokio::test]
async fn test_migration_deduplicates_duplicate_ips() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("dedup_test.sqlite");

    // Step 1: Create a database with ONLY the initial migration applied
    // We do this by creating a custom migrator with just the initial migration file
    {
        let opts = sqlx::sqlite::SqliteConnectOptions::new()
            .filename(db_path.to_str().unwrap())
            .create_if_missing(true)
            .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
            .foreign_keys(true)
            .busy_timeout(std::time::Duration::from_millis(5000));
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await
            .unwrap();

        // Create a migrator that only includes the initial migration
        let temp_migrations_dir = tempdir().unwrap();
        let initial_migration_src = std::path::Path::new("./migrations/20231006000000_initial.sql");
        let initial_migration_dst = temp_migrations_dir
            .path()
            .join("20231006000000_initial.sql");
        std::fs::copy(initial_migration_src, &initial_migration_dst).unwrap();

        let initial_migrator = sqlx::migrate::Migrator::new(temp_migrations_dir.path())
            .await
            .unwrap();
        initial_migrator.run(&pool).await.unwrap();

        pool.close().await;
    }

    // Step 2: Insert duplicate data into the database (after initial migration, before dedup migration)
    {
        let opts = sqlx::sqlite::SqliteConnectOptions::new()
            .filename(db_path.to_str().unwrap())
            .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
            .foreign_keys(true)
            .busy_timeout(std::time::Duration::from_millis(5000));
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await
            .unwrap();

        // Insert duplicate devices with children (using the schema from initial migration)
        let now = Utc::now().to_rfc3339();
        let now_minus_1 = (Utc::now() - chrono::Duration::hours(1)).to_rfc3339();
        let now_minus_2 = (Utc::now() - chrono::Duration::hours(2)).to_rfc3339();

        // Device 1 (keeper - most recent updated_at)
        sqlx::query(
            r#"
            INSERT INTO devices (id, hostname, ip, mac, device_type, source, confidence, observed_at, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind("device-keeper")
        .bind("router-1")
        .bind("192.168.1.1")
        .bind("aa:bb:cc:dd:ee:ff")
        .bind("router")
        .bind("discovery")
        .bind("high")
        .bind(&now)
        .bind(&now_minus_2)
        .bind(&now)
        .execute(&pool)
        .await
        .unwrap();

        // Device 2 (duplicate - older updated_at)
        sqlx::query(
            r#"
            INSERT INTO devices (id, hostname, ip, mac, device_type, source, confidence, observed_at, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind("device-duplicate")
        .bind("router-1-dup")
        .bind("192.168.1.1")
        .bind("aa:bb:cc:dd:ee:00")
        .bind("router")
        .bind("discovery")
        .bind("high")
        .bind(&now_minus_1)
        .bind(&now_minus_2)
        .bind(&now_minus_1)
        .execute(&pool)
        .await
        .unwrap();

        // Insert interfaces for BOTH devices (will have collision on device_id+name after dedup)
        sqlx::query(
            r#"
            INSERT INTO interfaces (id, device_id, name, mac, mtu, state, source, confidence, observed_at, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind("iface-keeper-eth0")
        .bind("device-keeper")
        .bind("eth0")
        .bind("aa:bb:cc:dd:ee:ff")
        .bind(1500)
        .bind("up")
        .bind("discovery")
        .bind("high")
        .bind(&now)
        .bind(&now_minus_2)
        .bind(&now)
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query(
            r#"
            INSERT INTO interfaces (id, device_id, name, mac, mtu, state, source, confidence, observed_at, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind("iface-dup-eth0")
        .bind("device-duplicate")
        .bind("eth0")  // SAME name - will collide after dedup
        .bind("aa:bb:cc:dd:ee:00")
        .bind(1500)
        .bind("up")
        .bind("discovery")
        .bind("high")
        .bind(&now_minus_1)
        .bind(&now_minus_2)
        .bind(&now_minus_1)
        .execute(&pool)
        .await
        .unwrap();

        // Insert another interface for duplicate device (unique name)
        sqlx::query(
            r#"
            INSERT INTO interfaces (id, device_id, name, mac, mtu, state, source, confidence, observed_at, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind("iface-dup-eth1")
        .bind("device-duplicate")
        .bind("eth1")
        .bind("aa:bb:cc:dd:ee:01")
        .bind(1500)
        .bind("up")
        .bind("discovery")
        .bind("high")
        .bind(&now_minus_1)
        .bind(&now_minus_2)
        .bind(&now_minus_1)
        .execute(&pool)
        .await
        .unwrap();

        // Insert services for BOTH devices (will have collision on device_id+port+protocol after dedup)
        sqlx::query(
            r#"
            INSERT INTO services (id, device_id, port, protocol, name, status, source, confidence, observed_at, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind("svc-keeper-80")
        .bind("device-keeper")
        .bind(80)
        .bind("tcp")
        .bind("http")
        .bind("open")
        .bind("discovery")
        .bind("high")
        .bind(&now)
        .bind(&now_minus_2)
        .bind(&now)
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query(
            r#"
            INSERT INTO services (id, device_id, port, protocol, name, status, source, confidence, observed_at, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind("svc-dup-80")
        .bind("device-duplicate")
        .bind(80)  // SAME port+protocol - will collide after dedup
        .bind("tcp")
        .bind("http")
        .bind("open")
        .bind("discovery")
        .bind("high")
        .bind(&now_minus_1)
        .bind(&now_minus_2)
        .bind(&now_minus_1)
        .execute(&pool)
        .await
        .unwrap();

        // Insert another service for duplicate device (unique port)
        sqlx::query(
            r#"
            INSERT INTO services (id, device_id, port, protocol, name, status, source, confidence, observed_at, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind("svc-dup-443")
        .bind("device-duplicate")
        .bind(443)
        .bind("tcp")
        .bind("https")
        .bind("open")
        .bind("discovery")
        .bind("high")
        .bind(&now_minus_1)
        .bind(&now_minus_2)
        .bind(&now_minus_1)
        .execute(&pool)
        .await
        .unwrap();

        // Insert events for both devices
        sqlx::query(
            r#"
            INSERT INTO events (id, device_id, event_type, severity, timestamp, message, metadata, evidence, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind("evt-keeper")
        .bind("device-keeper")
        .bind("check_completed")
        .bind("info")
        .bind(&now)
        .bind("check ok")
        .bind("{}")
        .bind("{}")
        .bind(&now)
        .bind(&now)
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query(
            r#"
            INSERT INTO events (id, device_id, event_type, severity, timestamp, message, metadata, evidence, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind("evt-dup")
        .bind("device-duplicate")
        .bind("check_completed")
        .bind("info")
        .bind(&now_minus_1)
        .bind("check ok")
        .bind("{}")
        .bind("{}")
        .bind(&now_minus_1)
        .bind(&now_minus_1)
        .execute(&pool)
        .await
        .unwrap();

        // Note: topology_nodes, topology_edges, observations, check_results, events_v2, incidents
        // tables don't exist yet in the initial migration schema.
        // They will be created by subsequent migrations.
        // We'll insert data for them AFTER those migrations run, but we need to test that
        // the dedup migration correctly handles data in those tables too.
        // For now, let's test the core tables that exist in initial migration.

        pool.close().await;
    }

    // Step 3: Now run the FULL migration suite (which includes our merged dedup+indexes migration)
    // This should deduplicate the devices and create unique indexes
    let storage = Storage::connect(db_path.to_str().unwrap()).await.unwrap();

    // Verify the database started successfully (no unique constraint violation)
    // Check that only ONE device with IP 192.168.1.1 exists (the keeper)
    let device_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM devices WHERE ip = '192.168.1.1'")
            .fetch_one(&storage.pool)
            .await
            .unwrap();
    assert_eq!(
        device_count, 1,
        "should have exactly one device per IP after dedup"
    );

    // Verify the keeper device is the one with most recent updated_at
    let keeper = sqlx::query("SELECT id, hostname FROM devices WHERE ip = '192.168.1.1'")
        .fetch_one(&storage.pool)
        .await
        .unwrap();
    assert_eq!(keeper.get::<String, _>("id"), "device-keeper");
    assert_eq!(keeper.get::<String, _>("hostname"), "router-1");

    // Verify unique indexes exist
    let indexes: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type='index' AND sql LIKE '%UNIQUE%' ORDER BY name",
    )
    .fetch_all(&storage.pool)
    .await
    .unwrap();
    assert!(
        indexes.contains(&"idx_devices_ip".to_string()),
        "idx_devices_ip unique index should exist"
    );
    assert!(
        indexes.contains(&"idx_interfaces_device_name".to_string()),
        "idx_interfaces_device_name unique index should exist"
    );
    assert!(
        indexes.contains(&"idx_services_device_port_proto".to_string()),
        "idx_services_device_port_proto unique index should exist"
    );
    // Verify PRAGMA foreign_key_check is empty (no FK violations)
    let fk_check: Vec<sqlx::sqlite::SqliteRow> = sqlx::query("PRAGMA foreign_key_check")
        .fetch_all(&storage.pool)
        .await
        .unwrap();
    assert!(
        fk_check.is_empty(),
        "foreign_key_check should be empty, got {} rows",
        fk_check.len()
    );

    // Verify child data was preserved and reassigned to keeper
    // Interfaces: should have 2 (keeper's eth0 + duplicate's eth1, but duplicate's eth0 collides and should be deduped)
    let iface_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM interfaces WHERE device_id = 'device-keeper'")
            .fetch_one(&storage.pool)
            .await
            .unwrap();
    assert_eq!(
        iface_count, 2,
        "should have 2 interfaces for keeper (eth0 from keeper, eth1 from duplicate)"
    );

    let iface_names: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM interfaces WHERE device_id = 'device-keeper' ORDER BY name",
    )
    .fetch_all(&storage.pool)
    .await
    .unwrap();
    assert!(
        iface_names.contains(&"eth0".to_string()),
        "should have eth0"
    );
    assert!(
        iface_names.contains(&"eth1".to_string()),
        "should have eth1"
    );

    // Services: should have 2 (keeper's 80/tcp + duplicate's 443/tcp, but duplicate's 80/tcp collides and should be deduped)
    let svc_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM services WHERE device_id = 'device-keeper'")
            .fetch_one(&storage.pool)
            .await
            .unwrap();
    assert_eq!(
        svc_count, 2,
        "should have 2 services for keeper (80/tcp from keeper, 443/tcp from duplicate)"
    );

    let svc_ports: Vec<i64> = sqlx::query_scalar(
        "SELECT port FROM services WHERE device_id = 'device-keeper' ORDER BY port",
    )
    .fetch_all(&storage.pool)
    .await
    .unwrap();
    assert_eq!(svc_ports, vec![80, 443], "should have ports 80 and 443");

    // Verify events were reassigned
    let evt_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM events WHERE device_id = 'device-keeper'")
            .fetch_one(&storage.pool)
            .await
            .unwrap();
    assert_eq!(
        evt_count, 2,
        "should have 2 events for keeper (from both original devices)"
    );

    // Verify routes table exists
    let routes_table: Option<String> =
        sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type='table' AND name='routes'")
            .fetch_optional(&storage.pool)
            .await
            .unwrap();
    assert!(routes_table.is_some(), "routes table should exist");

    // Verify last_seen columns exist
    let has_last_seen_devices: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM pragma_table_info('devices') WHERE name='last_seen'",
    )
    .fetch_one(&storage.pool)
    .await
    .unwrap();
    assert_eq!(
        has_last_seen_devices, 1,
        "devices.last_seen column should exist"
    );

    let has_last_seen_interfaces: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM pragma_table_info('interfaces') WHERE name='last_seen'",
    )
    .fetch_one(&storage.pool)
    .await
    .unwrap();
    assert_eq!(
        has_last_seen_interfaces, 1,
        "interfaces.last_seen column should exist"
    );

    let has_last_seen_routes: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM pragma_table_info('routes') WHERE name='last_seen'",
    )
    .fetch_one(&storage.pool)
    .await
    .unwrap();
    assert_eq!(
        has_last_seen_routes, 1,
        "routes.last_seen column should exist"
    );
}

/// A database as the version before `migration` left it.
async fn database_before(path: &std::path::Path, migration: &str) -> sqlx::SqlitePool {
    let previous = tempdir().unwrap();
    for file in std::fs::read_dir("migrations").unwrap() {
        let file = file.unwrap();
        if file.file_name().to_str().unwrap() < migration {
            std::fs::copy(file.path(), previous.path().join(file.file_name())).unwrap();
        }
    }
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .foreign_keys(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .unwrap();
    let migrator = sqlx::migrate::Migrator::new(previous.path()).await.unwrap();
    migrator.run(&pool).await.unwrap();
    pool
}

#[tokio::test]
async fn routes_and_devices_survive_the_migration_to_neighbours() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.sqlite");
    let old = database_before(&path, "20261224000000").await;
    type Route<'a> = (
        &'a str,
        &'a str,
        Option<&'a str>,
        Option<i64>,
        Option<&'a str>,
        &'a str,
    );
    let routes: [Route; 4] = [
        // Two equal routes without a gateway, which the unique index allowed
        (
            "a",
            "10.0.0.0",
            None,
            Some(0),
            Some("255.0.0.0/8"),
            "2026-12-01",
        ),
        (
            "b",
            "10.0.0.0",
            None,
            Some(0),
            Some("255.0.0.0/8"),
            "2026-12-02",
        ),
        (
            "0.0.0.0|eth0",
            "0.0.0.0",
            Some("10.0.0.1"),
            Some(100),
            None,
            "2026-12-02",
        ),
        (
            "172.16.0.0|eth0",
            "172.16.0.0",
            None,
            None,
            Some("255.240.0.0/12"),
            "2026-12-02",
        ),
    ];
    for (id, destination, gateway, metric, mask, last_seen) in routes {
        sqlx::query(
            "INSERT INTO routes (id, destination, gateway, interface, metric, mask, family, \
             last_seen, created_at, updated_at) VALUES (?, ?, ?, 'eth0', ?, ?, 'ipv4', ?, '', '')",
        )
        .bind(id)
        .bind(destination)
        .bind(gateway)
        .bind(metric)
        .bind(mask)
        .bind(last_seen)
        .execute(&old)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO snmp_devices (target_id, address, last_polled_at) VALUES ('sw', 'x:161', '')",
    )
    .execute(&old)
    .await
    .unwrap();
    old.close().await;

    let storage = Storage::connect(path.to_str().unwrap()).await.unwrap();
    let ids: Vec<(String, String)> =
        sqlx::query_as("SELECT id, last_seen FROM routes ORDER BY destination")
            .fetch_all(&storage.pool)
            .await
            .unwrap();
    let last = |id: &str| (id.to_string(), "2026-12-02".to_string());
    assert_eq!(
        ids,
        [
            last("0.0.0.0||eth0|10.0.0.1|100"),
            last("10.0.0.0|255.0.0.0/8|eth0||0"),
            last("172.16.0.0|255.240.0.0/12|eth0||"),
        ]
    );
    let chassis: Option<String> =
        sqlx::query_scalar("SELECT lldp_chassis_id FROM snmp_devices WHERE target_id = 'sw'")
            .fetch_one(&storage.pool)
            .await
            .unwrap();
    assert_eq!(chassis, None);
}

#[tokio::test]
async fn the_decisions_about_incidents_survive_the_migration_that_keeps_their_causes() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.sqlite");
    let old = database_before(&path, "20261224000002").await;
    sqlx::query(
        "INSERT INTO incidents (id, dedup_key, entity_id, entity_type, severity, state, title, \
         created_at, updated_at, root_cause_hypothesis_id, root_cause_confirmed, \
         root_cause_confirmed_at, root_cause_confirmed_by) \
         VALUES ('i1', 'k1', 'web', 'Service', 'critical', 'closed', 'Check failed: web', \
         '2026-12-01T00:00:00Z', '2026-12-02T00:00:00Z', 'h1', 1, '2026-12-01T01:00:00Z', 'ops')",
    )
    .execute(&old)
    .await
    .unwrap();
    old.close().await;

    let storage = Storage::connect(path.to_str().unwrap()).await.unwrap();
    let store = netwatch::incidents::IncidentStore::new(storage.pool.clone());
    let incident = store.find_by_id("i1").await.unwrap().unwrap();
    assert_eq!(incident.title, "Check failed: web");
    assert_eq!(incident.root_cause_hypothesis_id.as_deref(), Some("h1"));
    assert!(incident.root_cause_confirmed);
    assert_eq!(incident.root_cause_confirmed_by.as_deref(), Some("ops"));
    let decided: Vec<(String, String, Option<String>, bool, String)> = sqlx::query_as(
        "SELECT incident_id, hypothesis_id, hypothesis, confirmed, decided_by FROM incident_causes",
    )
    .fetch_all(&storage.pool)
    .await
    .unwrap();
    let (incident, cause, by) = ("i1".to_string(), "h1".to_string(), "ops".to_string());
    assert_eq!(decided, [(incident, cause, None, true, by)]);
    assert!(store.decisions("i1").await.unwrap().is_empty());
}

#[tokio::test]
async fn the_migration_takes_the_variables_of_the_traps_out_of_the_events() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.sqlite");
    let old = database_before(&path, "20261224000006").await;
    let trap = r#"{"raw":{"trap_name":"linkDown","varbinds":[{"oid":"1.3","value":"aa:bb"}]}}"#;
    for (id, event_type, evidence) in [
        ("trap", "snmp_trap", trap),
        ("other", "check_failed", trap),
        ("broken", "snmp_trap", "not json"),
    ] {
        let evidence_in_queue =
            serde_json::from_str(evidence).unwrap_or_else(|_| serde_json::json!(evidence));
        let queued = serde_json::json!({"event_type": event_type, "evidence": evidence_in_queue});
        for insert in [
            "INSERT INTO events_v2 (id, event_type, event_ts, observed_ts, entity_id, \
             entity_type, severity, state, source, dedup_key, evidence) \
             VALUES (?1, ?2, '', '', 'sw', 'device', 'info', 'open', 'test', ?1, ?3)",
            "INSERT INTO remote_events (agent_id, event_id, site_id, schema_version, event_type, \
             event_ts, entity_id, entity_type, severity, state, source, dedup_key, evidence, \
             metadata, received_at) VALUES ('a', ?1, 's', 1, ?2, '', 'sw', 'device', 'info', \
             'open', 'test', ?1, ?3, '{}', '')",
        ] {
            let row = sqlx::query(insert).bind(id).bind(event_type).bind(evidence);
            row.execute(&old).await.unwrap();
        }
        sqlx::query("INSERT INTO upstream_outbox (kind, payload, created_at) VALUES (?, ?, '')")
            .bind("event")
            .bind(queued.to_string())
            .execute(&old)
            .await
            .unwrap();
    }
    sqlx::query(
        "INSERT INTO upstream_outbox (kind, payload, created_at) VALUES ('event', '{', '')",
    )
    .execute(&old)
    .await
    .unwrap();
    old.close().await;

    let storage = Storage::connect(path.to_str().unwrap()).await.unwrap();
    let left = r#"{"raw":{"trap_name":"linkDown"}}"#;
    for query in [
        "SELECT evidence FROM events_v2 ORDER BY rowid",
        "SELECT evidence FROM remote_events ORDER BY rowid",
    ] {
        let evidence: Vec<String> = sqlx::query_scalar(query)
            .fetch_all(&storage.pool)
            .await
            .unwrap();
        assert_eq!(evidence, [left, trap, "not json"], "{query}");
    }
    let queued: Vec<String> =
        sqlx::query_scalar("SELECT payload FROM upstream_outbox ORDER BY seq")
            .fetch_all(&storage.pool)
            .await
            .unwrap();
    assert!(!queued[0].contains("varbinds") && queued[0].contains("linkDown"));
    assert!(queued[1].contains("varbinds"));
    assert_eq!(queued[3], "{");
}

#[tokio::test]
async fn neighbours_survive_the_migration_that_dates_what_has_no_date() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.sqlite");
    let old = database_before(&path, "20261225000000").await;
    sqlx::query(
        "INSERT INTO neighbors (interface, address, mac, first_seen, last_seen) VALUES \
         ('eth0', '192.0.2.1', '02:42:ac:11:00:01', '2026-12-01T00:00:00+00:00', \
          '2026-12-02T00:00:00+00:00')",
    )
    .execute(&old)
    .await
    .unwrap();
    old.close().await;

    let storage = Storage::connect(path.to_str().unwrap()).await.unwrap();
    let kept: (String, String, Option<String>) =
        sqlx::query_as("SELECT address, last_seen, undated_at FROM neighbors")
            .fetch_one(&storage.pool)
            .await
            .unwrap();
    assert_eq!(kept.0, "192.0.2.1");
    assert_eq!(
        (kept.1.as_str(), kept.2),
        ("2026-12-02T00:00:00+00:00", None)
    );
    // And it is still deleted when nobody sees it
    let now = "2027-01-02T00:00:00Z".parse().unwrap();
    let deleted = netwatch::neighbor_store::prune(&storage.pool, now, 30).await;
    assert_eq!(deleted.unwrap(), 1);
}

/// The trends look at the hours from now on: they do not start from nothing in the database of who
/// updates.
#[tokio::test]
async fn the_hours_of_the_snmp_history_come_from_the_samples_that_there_are() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("t.sqlite");
    let old = database_before(&path, "20261231000001").await;
    for sql in [
        "INSERT INTO snmp_interface_history VALUES \
           ('sw1', 1, '2026-12-30T10:00:00.000Z', 10.0, 40.0, 0, 0, 0, 0), \
           ('sw1', 1, '2026-12-30T10:59:59.999Z', 80.0, 20.0, 0, 0, 0, 0), \
           ('sw1', 1, '2026-12-30T11:00:00.000Z', 5.0, 6.0, 0, 0, 0, 0), \
           ('sw1', 2, '2026-12-30T10:05:00.000Z', 7.0, 7.0, 0, 0, 0, 0), \
           ('sw2', 1, 'not a date', 1.0, 1.0, 0, 0, 0, 0)",
        "INSERT INTO snmp_device_history VALUES \
           ('sw1', '2026-12-30T10:00:00.000Z', 20.0, 512, 1024), \
           ('sw1', '2026-12-30T10:05:00.000Z', 30.0, NULL, 1024), \
           ('sw1', '2026-12-30T10:10:00.000Z', NULL, 256, 1024), \
           ('sw1', '2026-12-30T10:15:00.000Z', 40.0, 512, 0), \
           ('sw2', '2026-12-30T10:00:00.000Z', NULL, NULL, 1024)",
    ] {
        sqlx::query(sql).execute(&old).await.unwrap();
    }
    old.close().await;

    let storage = Storage::connect(path.to_str().unwrap()).await.unwrap();
    let ten = 1_798_624_800 / 3600; // 2026-12-30 at 10:00
    let interfaces: Vec<(String, i64, i64, f64, i64)> =
        sqlx::query_as("SELECT * FROM snmp_interface_hours ORDER BY target_id, if_index, hour")
            .fetch_all(&storage.pool)
            .await
            .unwrap();
    let hours = [
        ("sw1".into(), 1, ten, 120.0, 2),
        ("sw1".into(), 1, ten + 1, 6.0, 1),
        ("sw1".into(), 2, ten, 7.0, 1),
    ];
    assert_eq!(interfaces, hours);
    let devices: Vec<(String, i64, f64, i64, f64, i64)> =
        sqlx::query_as("SELECT * FROM snmp_device_hours ORDER BY target_id, hour")
            .fetch_all(&storage.pool)
            .await
            .unwrap();
    let hours = [
        ("sw1".into(), ten, 90.0, 3, 75.0, 2),
        ("sw2".into(), ten, 0.0, 0, 0.0, 0),
    ];
    assert_eq!(devices, hours);
    let samples: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM snmp_interface_history), \
         (SELECT COUNT(*) FROM snmp_device_history)",
    )
    .fetch_one(&storage.pool)
    .await
    .unwrap();
    assert_eq!(samples, (5, 5));
}

/// sqlx keeps the hash of each migration that it applies, and does not open the database when the
/// file has another one: whoever had run it is left without service. This is the list of all of
/// them, in the format of `sha384sum`. A line that is added is a new migration; one that changes
/// is an old one that somebody has edited.
#[test]
fn a_migration_in_the_repository_is_not_edited() {
    let listed: std::collections::BTreeMap<i64, &str> = include_str!("fixtures/migrations.sha384")
        .lines()
        .map(|line| {
            let (hash, file) = line.split_once("  migrations/").unwrap();
            (file.split_once('_').unwrap().0.parse().unwrap(), hash)
        })
        .collect();
    let migrations: std::collections::BTreeMap<i64, String> = netwatch::storage::MIGRATOR
        .iter()
        .map(|migration| {
            let hash = migration.checksum.iter().map(|b| format!("{b:02x}"));
            (migration.version, hash.collect())
        })
        .collect();
    for (version, hash) in &listed {
        let now = migrations.get(version).map(String::as_str);
        assert_eq!(
            now,
            Some(*hash),
            "migration {version} is not the one that is already applied in the databases: leave it \
             as it was and add another file"
        );
    }
    let last = listed.keys().next_back().unwrap();
    if let Some(new) = migrations.keys().find(|v| !listed.contains_key(v)) {
        assert!(new > last, "migration {new} goes before {last}");
        panic!("add it: sha384sum migrations/{new}_*.sql >> tests/fixtures/migrations.sha384");
    }
}
