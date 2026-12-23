use chrono::{Duration, SecondsFormat, Utc};
use netwatch::incident_report::{build_report, redact, ReportOptions};
use netwatch::incidents::{Incident, IncidentSeverity, IncidentStore};
use netwatch::storage::Storage;
use serde_json::{json, Value};
use std::collections::HashMap;
use tempfile::tempdir;

const BOT_TOKEN: &str = "123456789:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

async fn insert_check(
    st: &Storage,
    target: &str,
    protocol: &str,
    success: bool,
    secs_ago: i64,
    state_change: bool,
) {
    let at =
        (Utc::now() - Duration::seconds(secs_ago)).to_rfc3339_opts(SecondsFormat::Millis, true);
    sqlx::query(
        "INSERT INTO check_results (id, entity_id, entity_type, target, protocol, success, latency_ms, \
         error, last_state_change, observed_at, created_at) VALUES (?, 'device-1', 'Device', ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(target)
    .bind(protocol)
    .bind(success)
    .bind(success.then_some(20_i64))
    .bind((!success).then_some("timeout"))
    .bind(state_change)
    .bind(&at)
    .bind(&at)
    .execute(&st.pool)
    .await
    .unwrap();
}

/// Incident opened 40 minutes ago; resolved 20 minutes ago when `resolved`.
async fn seed(st: &Storage, resolved: bool) -> String {
    let mut incident = Incident::new(
        "icmp:device-1".to_string(),
        "device-1".to_string(),
        "Device".to_string(),
        IncidentSeverity::Critical,
        "Check failed: device-1".to_string(),
        None,
        vec![json!({
            "protocol": "icmp",
            "headers": {"Authorization": "Bearer abcdefgh12345678"},
            "note": format!("bot {BOT_TOKEN} leaked"),
        })],
        HashMap::from([("api_key".to_string(), "sup3rs3cret".to_string())]),
        None,
    );
    incident.created_at = Utc::now() - Duration::minutes(40);
    if resolved {
        incident
            .acknowledge("ops".to_string(), Some(format!("token {BOT_TOKEN}")))
            .unwrap();
        incident.resolve("ops".to_string(), None).unwrap();
        incident.resolved_at = Some(Utc::now() - Duration::minutes(20));
    }
    let id = incident.id.clone();
    IncidentStore::new(st.pool.clone())
        .create(&incident)
        .await
        .unwrap();

    // Baseline (before), outage (during), recovery (after); +30s keeps checks off the boundaries
    for m in 41..=50 {
        insert_check(st, "10.0.0.1", "icmp", true, m * 60 + 30, false).await;
    }
    for m in 21..=39 {
        insert_check(st, "10.0.0.1", "icmp", false, m * 60 + 30, m == 39).await;
    }
    for m in 11..=19 {
        insert_check(st, "10.0.0.1", "icmp", true, m * 60 + 30, m == 19).await;
    }
    id
}

async fn storage() -> (Storage, tempfile::TempDir) {
    let dir = tempdir().unwrap();
    let db = dir.path().join("t.sqlite");
    (Storage::connect(db.to_str().unwrap()).await.unwrap(), dir)
}

#[tokio::test]
async fn report_has_timeline_measurements_and_diagnostics() {
    let (st, _dir) = storage().await;
    let id = seed(&st, true).await;
    // A target that must never reach a shell as-is
    insert_check(&st, "evil.example.com; rm -rf /", "icmp", false, 200, false).await;

    let report = build_report(&st, &id, &ReportOptions::default(), Utc::now())
        .await
        .unwrap();

    let m = &report.measurements;
    assert_eq!(m["before"]["checks"], 10);
    assert_eq!(m["before"]["availability"], 1.0);
    assert_eq!(m["during"]["checks"], 19);
    assert_eq!(m["during"]["failures"], 19);
    assert_eq!(m["during"]["availability"], 0.0);
    assert_eq!(m["after"]["checks"], 9);
    assert_eq!(m["after"]["latency_p50_ms"], 20);

    let kinds: Vec<_> = report.timeline.iter().map(|t| t.kind).collect();
    assert!(kinds.contains(&"incident") && kinds.contains(&"transition"));
    assert!(kinds.contains(&"check_state_change"));
    assert!(report
        .timeline
        .windows(2)
        .all(|w| w[0].timestamp <= w[1].timestamp));

    assert!(report
        .diagnostic_commands
        .contains(&"ping -c 4 10.0.0.1".to_string()));
    assert!(report
        .diagnostic_commands
        .iter()
        .all(|c| !c.contains("rm -rf") && !c.contains(';')));

    let md = report.to_markdown();
    assert!(md.contains(&format!("# Incident report {id}")));
    assert!(md.contains("## Suggested diagnostics"));
    assert!(md.contains("No hypothesis recorded."));
}

#[tokio::test]
async fn report_never_contains_secrets() {
    let (st, _dir) = storage().await;
    let id = seed(&st, true).await;
    let report = build_report(&st, &id, &ReportOptions::default(), Utc::now())
        .await
        .unwrap();
    for out in [report.to_json().unwrap(), report.to_markdown()] {
        for secret in ["abcdefgh12345678", "AAAAAAAAAAAAAAAA", "sup3rs3cret"] {
            assert!(!out.contains(secret), "leaked {secret}");
        }
        assert!(out.contains("[REDACTED]"));
    }
}

#[tokio::test]
async fn open_incident_has_no_after_phase_and_unknown_id_fails() {
    let (st, _dir) = storage().await;
    let id = seed(&st, false).await;
    let report = build_report(&st, &id, &ReportOptions::default(), Utc::now())
        .await
        .unwrap();
    assert!(report.measurements["after"].is_null());
    assert!(report.to_markdown().contains("_incident still open_"));

    assert!(
        build_report(&st, "missing", &ReportOptions::default(), Utc::now())
            .await
            .is_err()
    );
}

#[test]
fn redact_masks_secret_keys_and_values() {
    let mut v: Value = json!({
        "Authorization": "Bearer abcdefgh12345678",
        "nested": [{"password": "x", "ok": "fine"}],
        "text": format!("token {BOT_TOKEN}"),
    });
    redact(&mut v);
    assert_eq!(v["Authorization"], "[REDACTED]");
    assert_eq!(v["nested"][0]["password"], "[REDACTED]");
    assert_eq!(v["nested"][0]["ok"], "fine");
    assert!(!v["text"].as_str().unwrap().contains("AAAA"));
}

/// Objective 11: a topology change recorded shortly before the incident opened is
/// in its timeline as "configuration change detected at T-5min".
#[tokio::test]
async fn timeline_includes_configuration_changes_before_the_incident() {
    use netwatch::discovery::interfaces::LocalInterface;
    use netwatch::storage::{CheckResultMessage, CheckResultWriter};
    use netwatch::topology_builder::TopologyBuilder;
    use netwatch::topology_store::TopologyStore;
    use std::sync::Arc;

    let (st, _dir) = storage().await;
    let id = seed(&st, true).await;
    let incident = IncidentStore::new(st.pool.clone())
        .find_by_id(&id)
        .await
        .unwrap()
        .unwrap();

    // A real reconciliation: eth1 disappears.
    let builder = TopologyBuilder::new(Arc::new(TopologyStore::new(st.pool.clone())));
    let iface = |name: &str| LocalInterface {
        name: name.to_string(),
        oper_state: Some("up".to_string()),
        ipv4: None,
        ipv6: None,
        mac: None,
        mtu: None,
        evidence: "local_interface",
    };
    builder
        .reconcile(&[iface("eth0"), iface("eth1")], &[])
        .await
        .unwrap();
    let outcome = builder.reconcile(&[iface("eth0")], &[]).await.unwrap();
    assert!(outcome.changed());

    // Recorded as the event recorder does, 5 minutes before the incident opened.
    let mut row = netwatch::event_recorder::to_event_v2(&outcome.to_event());
    row.event_ts = incident.created_at - Duration::minutes(5);
    let (writer, tx) = CheckResultWriter::new(st.pool.clone(), 10);
    let handle = tokio::spawn(writer.run());
    tx.send(CheckResultMessage::WriteEvent(row)).await.unwrap();
    tx.send(CheckResultMessage::Shutdown).await.unwrap();
    handle.await.unwrap();

    let report = build_report(&st, &id, &ReportOptions::default(), Utc::now())
        .await
        .unwrap();
    let change = report
        .timeline
        .iter()
        .find(|t| t.kind == "config_change")
        .expect("configuration change in the timeline");
    assert!(
        change
            .summary
            .contains("detected at T-5min (topology_changed)"),
        "{}",
        change.summary
    );
    assert!(
        change.summary.contains("removed_nodes: "),
        "{}",
        change.summary
    );
    assert!(change.summary.contains("iface-eth1"), "{}", change.summary);
    assert!(report
        .to_markdown()
        .contains("Configuration change detected at T-5min"));
}
