//! What the root cause analysis says about outages that went through the real recorder and its
//! hysteresis (Objective 10).

use chrono::{DateTime, Duration, Utc};
use netwatch::check_recorder::{CheckOutcome, CheckRecorder};
use netwatch::events::{CheckEvidence, EntityType, Event, EventBus, EventEvidence, EventType};
use netwatch::incidents::{
    confirm_root_cause, Incident, IncidentError, IncidentSeverity, IncidentStore,
};
use netwatch::root_cause::{analyze, of_incident, Analysis, Basis, Hypothesis};
use netwatch::state_tracker::StateTrackerConfig;
use netwatch::storage::{CheckResultMessage, CheckResultWriter, Storage};
use netwatch::topology::{
    NodeState, Provenance, TopologyEdge, TopologyEdgeType, TopologyNode, TopologyNodeType,
    TopologySnapshot,
};
use netwatch::topology_store::TopologyStore;
use serde_json::json;
use std::sync::Arc;
use tempfile::TempDir;
use tokio::sync::mpsc::Sender;
use tokio::task::JoinHandle;

/// A network with checks once a minute.
struct Net {
    storage: Storage,
    recorder: CheckRecorder,
    writer: Sender<CheckResultMessage>,
    writing: JoinHandle<()>,
    now: DateTime<Utc>,
    _bus: tokio::sync::broadcast::Receiver<Event>,
    dir: TempDir,
}

fn node(id: &str) -> TopologyNode {
    let now = Utc::now();
    TopologyNode {
        id: id.to_string(),
        node_type: match id.starts_with("gw") {
            true => TopologyNodeType::Gateway,
            false => TopologyNodeType::Service,
        },
        label: id.to_uppercase(),
        properties: Default::default(),
        state: NodeState::Unknown,
        observed_at: now,
        created_at: now,
        updated_at: now,
    }
}

fn needs(dependent: &str, dependency: &str, confidence: f64) -> TopologyEdge {
    let now = Utc::now();
    TopologyEdge {
        id: format!("{dependent}->{dependency}"),
        source: dependent.to_string(),
        target: dependency.to_string(),
        edge_type: TopologyEdgeType::DependsOn,
        provenance: Provenance::Manual,
        confidence,
        observed_at: now,
        created_at: now,
        updated_at: now,
    }
}

impl Net {
    /// `dependencies`: (who depends, on what).
    async fn new(dependencies: &[(&str, &str)]) -> Net {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.sqlite");
        let storage = Storage::connect(path.to_str().unwrap()).await.unwrap();
        let (writer, tx) = CheckResultWriter::new(storage.pool.clone(), 100);
        let bus = Arc::new(EventBus::new());
        let events = bus.subscribe();
        let net = Net {
            recorder: CheckRecorder::new(StateTrackerConfig::default(), tx.clone(), bus),
            writing: tokio::spawn(writer.run()),
            writer: tx,
            storage,
            now: Utc::now(),
            _bus: events,
            dir,
        };
        let topology = net.topology();
        for (dependent, dependency) in dependencies {
            for id in [dependent, dependency] {
                topology.upsert_node(&node(id)).await.unwrap();
            }
            let edge = needs(dependent, dependency, 0.9);
            topology.upsert_edge(&edge).await.unwrap();
        }
        net
    }

    fn topology(&self) -> TopologyStore {
        TopologyStore::new(self.storage.pool.clone())
    }

    fn ago(&self, minutes: i64) -> DateTime<Utc> {
        self.now - Duration::minutes(minutes)
    }

    /// One check per minute until now: `.` passed, `x` failed and ` ` was not run. `late` is the
    /// second of the minute.
    async fn checks_late(&self, entity: &str, late: i64, history: &str) {
        let count = history.chars().count() as i64;
        for (i, outcome) in history.chars().enumerate() {
            if outcome == ' ' {
                continue;
            }
            let at = self.ago(count - i as i64) + Duration::seconds(late);
            let success = outcome == '.';
            let evidence = CheckEvidence {
                target: format!("{entity}.example"),
                protocol: "tcp".to_string(),
                success,
                latency_ms: success.then_some(5),
                error: (!success).then(|| "timeout".to_string()),
            };
            self.recorder
                .record(
                    entity,
                    &EntityType::Service,
                    CheckOutcome::new(evidence, at),
                )
                .await;
        }
    }

    async fn checks(&self, entity: &str, history: &str) {
        self.checks_late(entity, 0, history).await;
    }

    async fn change(&self, minutes_ago: i64, about: &str, metadata: serde_json::Value) {
        let evidence = EventEvidence {
            raw: Some(json!({"removed": [about]})),
            ..Default::default()
        };
        let mut event = Event::new(
            EventType::RouteChanged,
            "routes".to_string(),
            EntityType::System,
            netwatch::events::Severity::Info,
            "test".to_string(),
            evidence,
        );
        event.event_ts = self.ago(minutes_ago);
        for (key, value) in metadata.as_object().unwrap() {
            event = event.with_metadata(key.clone(), value.clone());
        }
        let row = netwatch::event_recorder::to_event_v2(&event);
        let message = CheckResultMessage::WriteEvent(row);
        self.writer.send(message).await.unwrap();
    }

    /// An incident opened some minutes ago.
    async fn incident(&self, entity: &str, minutes_ago: i64) -> Incident {
        let mut incident = Incident::new(
            format!("check_failed:{entity}"),
            entity.to_string(),
            "Service".to_string(),
            IncidentSeverity::Warning,
            format!("Check failed: {entity}"),
            None,
            vec![],
            Default::default(),
            None,
        );
        incident.created_at = self.ago(minutes_ago);
        self.incidents().create(&incident).await.unwrap()
    }

    fn incidents(&self) -> IncidentStore {
        IncidentStore::new(self.storage.pool.clone())
    }

    /// Everything stored.
    async fn written(self) -> Written {
        let stop = CheckResultMessage::Shutdown;
        self.writer.send(stop).await.unwrap();
        self.writing.await.unwrap();
        Written {
            storage: self.storage,
            now: self.now,
            _dir: self.dir,
        }
    }
}

struct Written {
    storage: Storage,
    now: DateTime<Utc>,
    _dir: TempDir,
}

impl Written {
    async fn analysis(&self) -> Analysis {
        let day = Duration::hours(24);
        analyze(&self.storage.pool, self.now - day, self.now)
            .await
            .unwrap()
    }

    async fn analyze(&self) -> Vec<Hypothesis> {
        self.analysis().await.hypotheses
    }

    async fn causes(&self, incident: &Incident) -> Vec<Hypothesis> {
        let analysis = of_incident(&self.storage.pool, incident, self.now);
        analysis.await.unwrap().hypotheses
    }
}

fn explained(hypothesis: &Hypothesis) -> Vec<&str> {
    let mut ids: Vec<&str> = hypothesis
        .symptoms
        .iter()
        .map(|s| s.entity_id.as_str())
        .collect();
    ids.sort();
    ids
}

fn evidence_of(hypothesis: &Hypothesis, kind: &str) -> bool {
    hypothesis.evidence.iter().any(|e| e.kind == kind)
}

fn blamed(hypotheses: &[Hypothesis]) -> Vec<&str> {
    let mut ids: Vec<&str> = hypotheses.iter().map(|h| h.entity_id.as_str()).collect();
    ids.sort();
    ids
}

const FIVE: [(&str, &str); 5] = [
    ("d1", "gw"),
    ("d2", "gw"),
    ("d3", "gw"),
    ("d4", "gw"),
    ("d5", "gw"),
];

/// Acceptance criterion: a gateway and the 5 devices behind it fail -> the gateway, over 0.8.
#[tokio::test]
async fn a_gateway_explains_the_five_devices_behind_it() {
    // Checked before or after what is behind it, it is the cause
    for (gateway_late, devices_late) in [(0, 30), (30, 0)] {
        let net = Net::new(&FIVE).await;
        net.checks_late("gw", gateway_late, "......xxxxx").await;
        for (device, _) in FIVE {
            net.checks_late(device, devices_late, "......xxxxx").await;
        }
        let hypotheses = net.written().await.analyze().await;
        assert_eq!(hypotheses.len(), 1, "{hypotheses:#?}");
        let gateway = &hypotheses[0];
        assert_eq!(
            (gateway.entity_id.as_str(), gateway.basis),
            ("gw", Basis::Observed)
        );
        assert_eq!(
            (&*gateway.entity_type, &*gateway.entity_label),
            ("gateway", "GW")
        );
        assert!(gateway.confidence > 0.8, "{}", gateway.confidence);
        assert_eq!(explained(gateway), ["d1", "d2", "d3", "d4", "d5"]);
        assert!(evidence_of(gateway, "own_check") && evidence_of(gateway, "dependents"));
        assert_eq!(evidence_of(gateway, "order"), gateway_late == 0);
        assert!(
            gateway.summary.contains("5 that need it"),
            "{}",
            gateway.summary
        );
        assert!(gateway.ended_at.is_none());
        let link = &gateway.symptoms[0].dependency_path[0];
        assert_eq!((&*link.relationship, link.confidence), ("depends_on", 0.9));
        assert_eq!(gateway.symptoms[0].error.as_deref(), Some("timeout"));
    }
}

#[tokio::test]
async fn the_cause_is_followed_up_to_what_failed_first_of_all() {
    let chain = [("web", "db"), ("db", "switch"), ("switch", "gw")];
    let net = Net::new(&chain).await;
    net.checks("gw", "..........").await;
    for entity in ["web", "db", "switch"] {
        net.checks(entity, "......xxxx").await;
    }
    let hypotheses = net.written().await.analyze().await;
    assert_eq!(hypotheses.len(), 1, "{hypotheses:#?}");
    let switch = &hypotheses[0];
    assert_eq!(switch.entity_id, "switch");
    assert_eq!(explained(switch), ["db", "web"]);
    // The gateway it needs works
    assert!(evidence_of(switch, "dependencies"));
    let web = switch.symptoms.iter().find(|s| s.entity_id == "web");
    let path: Vec<&str> = web
        .unwrap()
        .dependency_path
        .iter()
        .map(|link| link.to_entity_id.as_str())
        .collect();
    assert_eq!(path, ["db", "switch"]);
}

#[tokio::test]
async fn what_does_not_answer_pings_is_not_blamed_for_the_rest() {
    let net = Net::new(&[("web", "gw"), ("db", "gw"), ("mail", "gw")]).await;
    net.checks("gw", "xxxxxxxxxxxxxxxxxxxx").await;
    net.checks("db", "....................").await;
    net.checks("web", "...............xxxxx").await;
    net.checks("mail", ".............xxxxxxx").await;
    let hypotheses = net.written().await.analyze().await;
    for alone in ["web", "mail"] {
        let found = hypotheses.iter().find(|h| h.entity_id == alone);
        let found = found.unwrap_or_else(|| panic!("{alone}: {hypotheses:#?}"));
        assert!(found.symptoms.is_empty());
        assert!(
            found.summary.contains("fails on its own"),
            "{}",
            found.summary
        );
        let detail = &found.evidence.last().unwrap().detail;
        assert!(
            detail.contains("although its checks failed: gw"),
            "{detail}"
        );
    }
    let gateway = hypotheses.iter().find(|h| h.entity_id == "gw").unwrap();
    assert!(gateway.symptoms.is_empty(), "{gateway:#?}");
}

/// A check that began before the end of the outage can be the last one to tell its result.
#[tokio::test]
async fn the_last_failure_can_come_after_the_first_recovery() {
    let net = Net::new(&[("web", "gw"), ("db", "gw")]).await;
    net.checks_late("gw", 3, "......xxxx..").await;
    net.checks_late("web", 1, "......xxx...").await;
    net.checks_late("db", 2, "......xxx...").await;
    let hypotheses = net.written().await.analyze().await;
    assert_eq!(blamed(&hypotheses), ["gw"], "{hypotheses:#?}");
    assert_eq!(explained(&hypotheses[0]), ["db", "web"]);
}

/// The outage lasts less than the difference allowed between checks.
#[tokio::test]
async fn a_short_outage_with_something_working_behind_explains_nothing() {
    let net = Net::new(&[("web", "gw"), ("db", "gw")]).await;
    net.checks("gw", "......xxx...").await;
    net.checks_late("web", 10, "......xxx...").await;
    net.checks_late("db", 20, "............").await;
    let hypotheses = net.written().await.analyze().await;
    assert_eq!(hypotheses.len(), 2, "{hypotheses:#?}");
    assert!(hypotheses.iter().all(|h| h.symptoms.is_empty()));
}

#[tokio::test]
async fn what_nobody_checks_is_suspected_when_all_behind_it_fails_at_once() {
    let behind = [("web", "switch"), ("db", "switch"), ("mail", "switch")];
    let net = Net::new(&behind).await;
    net.checks("web", "......xxxxx").await;
    net.checks_late("db", 40, "......xxxxx").await;
    net.checks_late("mail", 50, ".....xxxxxx").await;
    let hypotheses = net.written().await.analyze().await;
    assert_eq!(hypotheses.len(), 1, "{hypotheses:#?}");
    let switch = &hypotheses[0];
    assert_eq!(
        (switch.entity_id.as_str(), switch.basis),
        ("switch", Basis::Correlated)
    );
    assert_eq!(explained(switch), ["db", "mail", "web"]);
    assert!(switch.summary.contains("may be down"), "{}", switch.summary);
    // What was seen is always surer than what was deduced
    assert!(switch.confidence < 0.6, "{}", switch.confidence);
    let own = &switch.evidence[0].detail;
    assert!(own.contains("no check that says"), "{own}");
}

#[tokio::test]
async fn what_several_share_explains_also_what_needs_them() {
    let behind = [("web", "switch"), ("db", "switch"), ("api", "web")];
    let net = Net::new(&behind).await;
    for entity in ["web", "db", "api"] {
        net.checks(entity, "......xxxxx").await;
    }
    let hypotheses = net.written().await.analyze().await;
    assert_eq!(blamed(&hypotheses), ["switch"], "{hypotheses:#?}");
    assert_eq!(explained(&hypotheses[0]), ["api", "db", "web"]);
    let api = hypotheses[0].symptoms.iter().find(|s| s.entity_id == "api");
    assert_eq!(api.unwrap().dependency_path.len(), 2);
}

/// It is not confirmed as down, but it does not work either.
#[tokio::test]
async fn what_fails_some_of_its_checks_is_not_said_to_work() {
    let net = Net::new(&[("web", "gw"), ("db", "gw")]).await;
    net.checks("gw", "......xx...").await;
    net.checks("web", "......xxx..").await;
    net.checks("db", "......xxx..").await;
    let hypotheses = net.written().await.analyze().await;
    assert_eq!(blamed(&hypotheses), ["gw"], "{hypotheses:#?}");
    let gateway = &hypotheses[0];
    assert_eq!(gateway.basis, Basis::Correlated);
    assert!(
        gateway.summary.starts_with("gw may be down"),
        "{}",
        gateway.summary
    );
    let own = &gateway.evidence[0].detail;
    assert!(own.contains("failed 2 of its own"), "{own}");
}

#[tokio::test]
async fn a_problem_beyond_a_gateway_that_works_is_one_problem() {
    let behind = [
        ("shop", "gw"),
        ("bank", "gw"),
        ("news", "gw"),
        ("gw", "gw-switch"),
    ];
    let net = Net::new(&behind).await;
    net.checks("gw", "...........").await;
    net.checks("gw-switch", "...........").await;
    for site in ["shop", "bank", "news"] {
        net.checks(site, "......xxxxx").await;
    }
    let hypotheses = net.written().await.analyze().await;
    assert_eq!(hypotheses.len(), 1, "{hypotheses:#?}");
    let beyond = &hypotheses[0];
    // The last thing that works on the way out
    assert_eq!(
        (beyond.entity_id.as_str(), beyond.basis),
        ("gw-switch", Basis::Correlated)
    );
    assert!(
        beyond.summary.starts_with("What is beyond gw-switch"),
        "{}",
        beyond.summary
    );
    assert_eq!(explained(beyond), ["bank", "news", "shop"]);
}

#[tokio::test]
async fn what_fails_at_different_times_or_with_something_working_beside_is_not_one_problem() {
    let behind = [("web", "switch"), ("db", "switch"), ("mail", "switch")];
    // `mail` works all the time
    let net = Net::new(&behind).await;
    net.checks("web", "..........xxxxxxxxxx").await;
    net.checks("db", "..........xxxxxxxxxx").await;
    net.checks("mail", "....................").await;
    let hypotheses = net.written().await.analyze().await;
    assert_eq!(blamed(&hypotheses), ["db", "web"], "{hypotheses:#?}");

    // They hardly fail at the same time, or one after the other
    for db in [".....xxx....", ".......xxx.."] {
        let net = Net::new(&behind).await;
        net.checks("web", "....xxx.....").await;
        net.checks_late("db", 30, db).await;
        net.checks("mail", "............").await;
        let hypotheses = net.written().await.analyze().await;
        assert_eq!(blamed(&hypotheses), ["db", "web"], "{hypotheses:#?}");
    }

    // Half an hour between them
    let net = Net::new(&behind[..2]).await;
    let (first, later) = (
        "..".to_string() + &"x".repeat(38),
        ".".repeat(32) + "xxxxxxxx",
    );
    net.checks("web", &first).await;
    net.checks("db", &later).await;
    let hypotheses = net.written().await.analyze().await;
    assert_eq!(hypotheses.len(), 2, "{hypotheses:#?}");

    // One of them has never worked, and it began to be checked when the other was fine again
    let net = Net::new(&behind[..2]).await;
    net.checks("web", "...xxxx......................").await;
    net.checks("db", "                       xxxxxx").await;
    let hypotheses = net.written().await.analyze().await;
    assert_eq!(hypotheses.len(), 2, "{hypotheses:#?}");
}

#[tokio::test]
async fn what_still_fails_goes_first_and_each_outage_is_told() {
    let net = Net::new(&[]).await;
    net.checks("web", ".xxxx....xxxx...").await;
    net.checks("db", ".............xxx").await;
    // Its last check was two hours ago
    net.checks("old", &format!(".xxxx{}", " ".repeat(120)))
        .await;
    let written = net.written().await;
    let hypotheses = written.analyze().await;
    let told: Vec<(&str, bool)> = hypotheses
        .iter()
        .map(|h| (h.entity_id.as_str(), h.ended_at.is_some()))
        .collect();
    assert_eq!(
        told,
        [("db", false), ("web", true), ("web", true), ("old", true)]
    );
    assert!(hypotheses[1].started_at > hypotheses[2].started_at);
    assert_eq!(
        hypotheses[2].started_at,
        written.now - Duration::minutes(15)
    );
    assert_eq!(
        hypotheses[2].ended_at,
        Some(written.now - Duration::minutes(11))
    );
    let ids: std::collections::HashSet<&str> = hypotheses.iter().map(|h| &*h.id).collect();
    assert_eq!(ids.len(), 4);
    // The same problem keeps its id
    let again = written.analyze().await;
    assert!(hypotheses.iter().zip(&again).all(|(a, b)| a.id == b.id));
}

/// One entity that fails and recovers all the time must not hide the rest.
#[tokio::test]
async fn of_too_many_outages_the_ones_that_matter_are_kept() {
    let net = Net::new(&[("web", "gw")]).await;
    let old = |history: &str, ago: usize| history.to_string() + &" ".repeat(ago);
    // Down since long ago, and an outage of long ago with its incident
    net.checks("web", &(old(".xxxx", 1200) + "xxx")).await;
    net.checks("db", &old(".xxxx.", 1100)).await;
    let incident = net.incident("db", 1103).await;
    let written = net.written().await;
    assert!(!written.analysis().await.truncated);

    let outages = 1001;
    for (success, seconds) in [(false, 30), (true, 0)] {
        sqlx::query(
            "INSERT INTO check_results (id, entity_id, entity_type, protocol, target, success, \
                                        observed_at, last_state_change) \
             SELECT 'flap-' || ?1 || value, 'flapping', 'Service', 'tcp', 'x', ?1, at, 1 \
             FROM (SELECT value, strftime('%Y-%m-%dT%H:%M:%f+00:00', ?2, \
                                          '-' || (value * 60 + ?3) || ' seconds') AS at \
                   FROM json_each(?4))",
        )
        .bind(success)
        .bind(written.now.to_rfc3339())
        .bind(seconds)
        .bind(json!((1..=outages).collect::<Vec<i64>>()).to_string())
        .execute(&written.storage.pool)
        .await
        .unwrap();
    }
    let analysis = written.analysis().await;
    assert!(analysis.truncated);
    assert_eq!(analysis.hypotheses.len(), 1000);
    assert_eq!(analysis.hypotheses[0].entity_id, "web");
    let causes = written.causes(&incident).await;
    assert_eq!(causes[0].entity_id, "db", "{causes:#?}");
}

/// Viewers read the label.
#[tokio::test]
async fn a_label_with_a_mac_address_is_not_told() {
    let net = Net::new(&[("camera", "switch")]).await;
    let labelled = TopologyNode {
        label: "cam aa:bb:cc:dd:ee:ff".to_string(),
        ..node("camera")
    };
    net.topology().upsert_node(&labelled).await.unwrap();
    net.checks("camera", "......xxxx").await;
    let hypotheses = net.written().await.analyze().await;
    assert_eq!(hypotheses[0].entity_label, "camera");
}

#[tokio::test]
async fn an_incident_that_is_no_failed_check_is_a_symptom_of_what_it_needs() {
    let net = Net::new(&[("web", "gw"), ("gw", "isp"), ("fast", "gw-2")]).await;
    net.checks("gw", "......xxxxxx").await;
    // Traffic out of the usual in something that is not checked
    let odd = net.incident("web", 4).await;
    let unrelated = net.incident("printer", 4).await;
    // This one passes its checks: whatever the pings say, that gateway works
    net.checks("gw-2", "......xxxxxx").await;
    net.checks("fast", "............").await;
    let slow = net.incident("fast", 4).await;
    let written = net.written().await;
    assert!(written.causes(&slow).await.is_empty());
    let causes = written.causes(&odd).await;
    assert_eq!(causes[0].entity_id, "gw");
    let web = causes[0].symptoms.iter().find(|s| s.entity_id == "web");
    let web = web.expect("the incident is among the symptoms");
    assert_eq!((&web.protocol, web.dependency_path.len()), (&None, 1));
    assert!(written.causes(&unrelated).await.is_empty());
}

#[tokio::test]
async fn the_changes_around_an_incident_are_possible_causes_and_the_related_first() {
    let net = Net::new(&[("web", "gw")]).await;
    net.checks("gw", "...................").await;
    net.checks("web", ".........xxxxxxxxxx").await;
    let nothing = json!({});
    net.change(11, "192.0.2.0/24 via 10.0.0.9 dev eth1", nothing.clone())
        .await;
    net.change(14, "0.0.0.0/0 via gw dev eth0", nothing.clone())
        .await;
    net.change(10, "phone", json!({"only_neighbors": true}))
        .await;
    net.change(10, "everything", json!({"initial": true})).await;
    net.change(55, "0.0.0.0/0 via gw dev eth0", nothing).await;
    let incident = net.incident("web", 7).await;
    let written = net.written().await;
    let causes = written.causes(&incident).await;
    let told: Vec<(Basis, &str)> = causes.iter().map(|h| (h.basis, &*h.entity_id)).collect();
    assert_eq!(
        told,
        [
            (Basis::Observed, "web"),
            (Basis::Change, "routes"),
            (Basis::Change, "routes")
        ]
    );
    assert!(
        causes[1].evidence[0].detail.contains("via gw"),
        "{causes:#?}"
    );
    assert!(causes[2].evidence[0].detail.contains("192.0.2.0"));
    assert!(causes[0].confidence > causes[1].confidence);
    assert!(causes[1].confidence > causes[2].confidence);
    // Before the first failure, not before the incident
    assert!(
        causes[1].summary.contains("4 min before"),
        "{}",
        causes[1].summary
    );
}

#[tokio::test]
async fn an_incident_is_explained_with_the_topology_of_its_time() {
    let net = Net::new(&[("web", "gw")]).await;
    net.checks("gw", "......xxxxxx....").await;
    net.checks("web", "......xxxxxx....").await;
    let topology = net.topology();
    let (nodes, edges) = topology.graph().await.unwrap();
    let before = TopologySnapshot {
        id: "before".to_string(),
        timestamp: net.ago(60),
        nodes,
        edges,
    };
    topology.create_snapshot(&before).await.unwrap();
    // Nobody depends on that gateway any more
    sqlx::query("DELETE FROM topology_edges")
        .execute(&net.storage.pool)
        .await
        .unwrap();
    let mut incident = net.incident("web", 7).await;
    incident.resolved_at = Some(net.ago(4));
    let written = net.written().await;
    assert_eq!(written.causes(&incident).await[0].entity_id, "gw");
    // The general analysis looks at the network as it is now
    assert_eq!(written.analyze().await.len(), 2);
}

#[tokio::test]
async fn the_decision_of_an_operator_outlives_the_checks() {
    let net = Net::new(&[("web", "gw")]).await;
    net.checks("gw", "......xxxxxx").await;
    net.checks("web", "......xxxxxx").await;
    net.change(7, "0.0.0.0/0 via gw dev eth0", json!({})).await;
    let incident = net.incident("web", 3).await;
    let written = net.written().await;
    let store = IncidentStore::new(written.storage.pool.clone());
    let read = || async { store.find_by_id(&incident.id).await.unwrap().unwrap() };

    let causes = written.causes(&incident).await;
    let (gateway, route) = (&causes[0], &causes[1]);
    let refused = confirm_root_cause(&store, &incident.id, "invented", true, "ops").await;
    assert!(matches!(refused, Err(IncidentError::UnknownHypothesis(id)) if id == "invented"));
    let refused = confirm_root_cause(&store, "missing", &gateway.id, true, "ops").await;
    assert!(matches!(refused, Err(IncidentError::NotFound(_))));
    assert_eq!(read().await.root_cause_hypothesis_id, None);

    // The surest is not always right
    let decided = confirm_root_cause(&store, &incident.id, &gateway.id, false, "ops").await;
    assert_eq!(decided.unwrap().confirmed_by.as_deref(), Some("ops"));
    let causes = written.causes(&read().await).await;
    assert_eq!(causes.last().unwrap().id, gateway.id, "{causes:#?}");
    assert!(!causes.last().unwrap().confirmed);
    let listed = written.analyze().await;
    assert_eq!(listed[0].confirmed_by.as_deref(), Some("ops"));

    confirm_root_cause(&store, &incident.id, &route.id, true, "boss")
        .await
        .unwrap();
    // What the engine writes later does not undo it
    let later = store.modify(&incident.id, |i| {
        i.evidence.clear();
        Ok(())
    });
    later.await.unwrap().unwrap();
    for table in ["check_results", "events_v2"] {
        let sql = format!("DELETE FROM {table}");
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(&written.storage.pool)
            .await
            .unwrap();
    }
    let kept = read().await;
    assert_eq!(kept.root_cause_confirmed_by.as_deref(), Some("boss"));
    let causes = written.causes(&kept).await;
    assert_eq!(causes.len(), 2);
    assert_eq!((&causes[0].id, causes[0].confirmed), (&route.id, true));
    assert_eq!(causes[0].evidence, route.evidence);
    assert_eq!(causes[0].confirmed_by.as_deref(), Some("boss"));
    // Each decision stays, whatever is decided about the others and in whatever order
    assert_eq!((&causes[1].id, causes[1].confirmed), (&gateway.id, false));
    assert_eq!(causes[1].confirmed_by.as_deref(), Some("ops"));
    confirm_root_cause(&store, &incident.id, &gateway.id, false, "night shift")
        .await
        .unwrap();
    let kept = read().await;
    assert_eq!(kept.root_cause_hypothesis_id.as_ref(), Some(&route.id));
    assert!(kept.root_cause_confirmed);
    let causes = written.causes(&kept).await;
    assert_eq!((&causes[0].id, causes[0].confirmed), (&route.id, true));
    assert_eq!(causes[1].confirmed_by.as_deref(), Some("night shift"));
    // And it can change
    confirm_root_cause(&store, &incident.id, &route.id, false, "boss")
        .await
        .unwrap();
    assert!(!read().await.root_cause_confirmed);
}
