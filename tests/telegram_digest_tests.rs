//! What the chat is told without having asked: the reminder of what nobody attends, the daily
//! summary and the events of `telegram.events`.

#[path = "support/telegram.rs"]
mod telegram;

use chrono::{DateTime, Duration, Utc};
use netwatch::config::Config;
use netwatch::event_recorder::to_event_v2;
use netwatch::events::{EntityType, Event, EventEvidence, EventType, Severity};
use netwatch::incidents::{Incident, IncidentSeverity, IncidentState, IncidentStore};
use netwatch::silences::{NewSilence, SilenceStore};
use netwatch::storage::{CheckResultMessage, CheckResultWriter};
use netwatch::telegram_bot::digest::Digest;
use netwatch::topology::{NodeState, TopologyDiff, TopologyNode, TopologyNodeType};
use netwatch::topology_builder::ReconcileOutcome;
use serde_json::json;
use telegram::{two_services, Lab, Seconds, Shown};

fn minutes(minutes: i64) -> Duration {
    Duration::minutes(minutes)
}

impl Lab {
    async fn digest(&self, now: DateTime<Utc>) -> Digest {
        let digest = self.try_digest(now).await;
        digest.expect("there is something to tell")
    }

    async fn try_digest(&self, now: DateTime<Utc>) -> Option<Digest> {
        let digest = Digest::start(
            &self.config,
            &self.storage,
            &self.metrics,
            &self.notifications,
            now,
        );
        digest.await.unwrap()
    }

    /// What a look of the job tells, if it tells something.
    async fn look(&self, digest: &mut Digest, now: DateTime<Utc>) -> Option<Shown> {
        self.idle().await;
        let before = self.telegram.calls("sendMessage").len();
        digest.run(now).await.unwrap();
        // What it says goes out in order: when this has arrived, so has everything before it
        let mark = netwatch::telegram_api::Message::html("mark".to_string());
        self.notifications.send(mark);
        for _ in 0..12_000 {
            let sent = self.telegram.calls("sendMessage");
            if sent.last().is_some_and(|last| last["text"] == "mark") && sent.len() > before {
                let told = &sent[before..sent.len() - 1];
                assert!(told.len() <= 1, "{told:#?}");
                return told.first().map(Shown::of);
            }
            tokio::time::sleep(Seconds::from_millis(5)).await;
        }
        panic!("nothing arrives");
    }

    /// Waits until everything has been delivered: it tells nothing else before.
    async fn idle(&self) {
        for _ in 0..12_000 {
            if self.notifications.is_idle() {
                return;
            }
            tokio::time::sleep(Seconds::from_millis(5)).await;
        }
        panic!("something is still waiting");
    }

    /// Stores events like the event recorder does.
    async fn happen(&self, events: Vec<Event>) {
        let (writer, tx) = CheckResultWriter::new(self.storage.pool.clone(), 100);
        let writer = tokio::spawn(writer.run());
        for event in events {
            let row = CheckResultMessage::WriteEvent(to_event_v2(&event));
            tx.send(row).await.unwrap();
        }
        tx.send(CheckResultMessage::Shutdown).await.unwrap();
        writer.await.unwrap();
    }

    async fn opened(&self, incident: &Incident, at: DateTime<Utc>) {
        sqlx::query("UPDATE incidents SET created_at = ? WHERE id = ?")
            .bind(at.to_rfc3339())
            .bind(&incident.id)
            .execute(&self.storage.pool)
            .await
            .unwrap();
    }

    async fn change(&self, incident: &Incident, change: impl Fn(&mut Incident)) {
        let store = IncidentStore::new(self.storage.pool.clone());
        let changed = store.modify(&incident.id, |incident| {
            change(incident);
            Ok(())
        });
        changed.await.unwrap().unwrap();
    }
}

fn reminding(config: &mut Config) {
    two_services(config);
    config.telegram.reminder_minutes = 30;
}

#[tokio::test]
async fn there_is_no_digest_with_nothing_to_tell_or_nobody_to_tell_it_to() {
    let now = Utc::now();
    let lab = Lab::with(two_services).await;
    assert!(lab.try_digest(now).await.is_none());

    let lab = Lab::with(|config| {
        config.telegram.enabled = false;
        config.telegram.reminder_minutes = 30;
        config.telegram.daily_summary = Some("09:00".to_string());
    });
    assert!(lab.await.try_digest(now).await.is_none());

    for one in ["reminder", "summary", "events"] {
        let lab = Lab::with(|config| match one {
            "reminder" => config.telegram.reminder_minutes = 30,
            "summary" => config.telegram.daily_summary = Some("09:00".to_string()),
            _ => config.telegram.events = vec!["snmp_trap".to_string()],
        });
        assert!(lab.await.try_digest(now).await.is_some(), "{one}");
    }
}

// --- What nobody attends ---

#[tokio::test]
async fn what_nobody_attends_is_told_again() {
    let lab = Lab::with(|config| {
        reminding(config);
        config.telegram_bot.actions_enabled = true;
    });
    let lab = lab.await.ready().await;
    let incident = lab.incident("web", IncidentSeverity::Critical).await;
    let start = Utc::now();
    let mut digest = lab.digest(start).await;

    // Whoever restarts netwatch knows what was open, however old it is
    lab.opened(&incident, start - Duration::days(2)).await;
    assert!(lab.look(&mut digest, start).await.is_none());
    let soon = start + minutes(29);
    assert!(lab.look(&mut digest, soon).await.is_none());

    let due = start + minutes(30);
    let told = lab.look(&mut digest, due).await.expect("a reminder");
    assert!(told
        .text
        .starts_with("⏰ <b>1 incidencia sin atender</b>\n"));
    let title = "🔴 <b>Check failed: web &lt;1&gt;</b>\n   sin atender · desde el ";
    assert!(told.text.contains(title), "{}", told.text);
    assert!(told.text.contains("(2 d)"), "{}", told.text);

    // Not again until as much time has gone by
    let after = due + minutes(29);
    assert!(lab.look(&mut digest, after).await.is_none());
    let again = due + minutes(30);
    assert!(lab.look(&mut digest, again).await.is_some());

    // Its buttons work, and the reminder stays where it was
    let sent = lab.telegram.calls("sendMessage").len();
    let (shown, notice) = lab.press(told.button("Me ocupo")).await;
    assert!(shown.is_none());
    assert_eq!(notice.as_deref(), Some("Anotado: te ocupas tú"));
    assert_eq!(lab.state(&incident).await, IncidentState::Acknowledged);
    // The only thing that is said is that somebody attends it
    let news = Shown::of(&lab.telegram.call("sendMessage", sent).await);
    assert!(news.text.starts_with("✋ <b>Incidencia reconocida</b>"));
    let later = again + minutes(60);
    assert!(lab.look(&mut digest, later).await.is_none());
}

#[tokio::test]
async fn a_reminder_leaves_out_what_does_not_wait_for_anybody() {
    let lab = Lab::with(reminding).await;
    let start = Utc::now();
    let mut digest = lab.digest(start).await;
    let due = start + minutes(30);

    let symptom = lab.incident("symptom", IncidentSeverity::Critical).await;
    lab.change(&symptom, |i| {
        i.labels
            .insert("suppressed".to_string(), "true".to_string());
    })
    .await;
    let quiet = lab.incident("quiet", IncidentSeverity::Critical).await;
    lab.change(&quiet, |i| i.set_silence(86_400)).await;
    lab.incident("db", IncidentSeverity::Critical).await;
    let silences = SilenceStore::new(lab.storage.pool.clone());
    let silence = NewSilence {
        entity_id: Some("db".to_string()),
        entity_type: None,
        subnet: None,
        tag: None,
        reason: "moving".to_string(),
        created_by: "ana".to_string(),
        starts_at: None,
        expires_at: start + Duration::hours(2),
        recurrence: None,
    };
    silences.create(silence).await.unwrap();
    assert!(lab.look(&mut digest, due).await.is_none());

    // What has just been told waits too, unless there is something older to remind of
    let new = lab.incident("new", IncidentSeverity::Warning).await;
    lab.opened(&new, due - minutes(29)).await;
    assert!(lab.look(&mut digest, due).await.is_none());
    for n in 0..6 {
        lab.incident(&format!("web-{n}"), IncidentSeverity::Critical)
            .await;
    }
    let told = lab.look(&mut digest, due).await.expect("a reminder");
    assert!(told.text.starts_with("⏰ <b>7 incidencias sin atender</b>"));
    assert!(told.text.ends_with("\n\n… y 2 más"), "{}", told.text);
    for left_out in ["symptom", "quiet", "db"] {
        assert!(!told.text.contains(left_out), "{}", told.text);
    }
    // Without permission there is nothing to do from here, only to look
    assert!(!told.has_button("Me ocupo"));
    assert!(told.button("Todas").starts_with('+'));

    // When the silence is over, it waits for somebody like the others
    let later = start + Duration::hours(3);
    let told = lab.look(&mut digest, later).await.expect("a reminder");
    assert!(told.text.starts_with("⏰ <b>8 incidencias sin atender</b>"));
}

// --- The daily summary ---

#[tokio::test]
async fn the_summary_comes_once_a_day_at_the_local_time() {
    let lab = Lab::with(|config| {
        config.telegram.daily_summary = Some("09:00".to_string());
    });
    let lab = lab.await;
    // At nine in Madrid it is eight in UTC, in winter
    let at = |text: &str| -> DateTime<Utc> { text.parse().unwrap() };
    let mut digest = lab.digest(at("2026-12-26T07:00:00Z")).await;
    for (moment, comes) in [
        ("2026-12-26T07:59:59Z", false),
        ("2026-12-26T08:00:10Z", true),
        ("2026-12-26T08:01:10Z", false),
        ("2026-12-26T22:59:59Z", false),
        // It is already the next day there
        ("2026-12-26T23:00:10Z", false),
        // The computer was asleep at nine
        ("2026-12-27T10:30:00Z", true),
        ("2026-12-28T08:00:00Z", true),
        // It was asleep from before nine until the next day
        ("2026-12-30T06:00:00Z", true),
        ("2026-12-30T07:59:00Z", false),
        ("2026-12-30T08:00:00Z", true),
        ("2027-06-30T12:00:00Z", true),
        // In summer it is seven in UTC
        ("2027-07-01T06:59:00Z", false),
        ("2027-07-01T07:00:00Z", true),
    ] {
        let told = lab.look(&mut digest, at(moment)).await;
        assert_eq!(told.is_some(), comes, "{moment}");
        if let Some(told) = told {
            assert!(told.text.starts_with("🗞️ <b>Resumen diario</b>\n"));
        }
    }

    // A restart does not repeat it
    let mut digest = lab.digest(at("2026-12-26T08:05:00Z")).await;
    let after = at("2026-12-26T08:06:00Z");
    assert!(lab.look(&mut digest, after).await.is_none());
    let tomorrow = at("2026-12-27T08:00:00Z");
    assert!(lab.look(&mut digest, tomorrow).await.is_some());
}

#[tokio::test]
async fn the_summary_says_how_the_day_went() {
    let lab = Lab::with(|config| {
        two_services(config);
        config.telegram.daily_summary = Some("00:00".to_string());
        config.slo.objectives = serde_json::from_value(json!([
            {"entity_id": "web", "target": 99.9}, {"entity_id": "db", "target": 99.0},
        ]))
        .unwrap();
    });
    let lab = lab.await;
    let now = Utc::now();
    let mut digest = lab.digest(now - Duration::hours(24)).await;
    let told = lab.look(&mut digest, now).await.expect("a summary");
    let fine =
        "<b>En las últimas 24 horas</b>\n🚨 Ninguna incidencia nueva\n📶 Todo ha respondido \
                siempre";
    assert!(told.text.ends_with(fine), "{}", told.text);

    let error = "refused";
    lab.checks("web", "Service", "http", 0, &["", error, error, error])
        .await;
    lab.checks("db", "Service", "tcp", 0, &["", ""]).await;
    lab.incident("web", IncidentSeverity::Critical).await;
    let over = lab.incident("db", IncidentSeverity::Warning).await;
    lab.change(&over, |i| i.resolve("auto".to_string(), None).unwrap())
        .await;
    let mut digest = lab.digest(now - Duration::hours(24)).await;
    let told = lab.look(&mut digest, Utc::now()).await.expect("a summary");
    for line in [
        "🔴 <b>1 elemento caído</b> de 2",
        "🚨 1 incidencia abierta (1 crítica, 1 sin atender)",
        "🚨 2 incidencias nuevas, 1 resuelta",
        "📶 No respondieron siempre: Tienda 25 %",
        "🎯 Objetivos en peligro: web (gastado el 75000 %), del margen de error de 30 días",
    ] {
        assert!(told.text.contains(line), "{line}\nin\n{}", told.text);
    }
    assert!(told.button("Cómo está todo").starts_with('+'));
}

// --- The events ---

fn trap(name: &str, source: &str) -> Event {
    Event::new(
        EventType::SnmpTrap,
        format!("snmp:{source}"),
        EntityType::Device,
        Severity::Warning,
        "snmp_trap_receiver".to_string(),
        EventEvidence {
            raw: Some(json!({"trap_name": name, "trap_oid": "1.3.6.1", "source": source})),
            ..Default::default()
        },
    )
}

fn capture() -> Event {
    Event::new(
        EventType::PacketCapture,
        "eth0".to_string(),
        EntityType::Interface,
        Severity::Info,
        "capture".to_string(),
        EventEvidence {
            raw: Some(json!({"requested_by": "ana <3", "duration_seconds": 60})),
            ..Default::default()
        },
    )
}

fn node(id: &str) -> TopologyNode {
    let now = Utc::now();
    TopologyNode {
        id: id.to_string(),
        node_type: TopologyNodeType::Device,
        label: id.to_string(),
        properties: Default::default(),
        state: NodeState::Online,
        observed_at: now,
        created_at: now,
        updated_at: now,
    }
}

fn network_changed(added: &[&str], removed: &[&str]) -> ReconcileOutcome {
    let nodes = |ids: &[&str]| ids.iter().map(|id| node(id)).collect();
    ReconcileOutcome {
        diff: TopologyDiff {
            added_nodes: nodes(added),
            removed_nodes: nodes(removed),
            added_edges: Vec::new(),
            removed_edges: Vec::new(),
            changed_nodes: Vec::new(),
            changed_edges: Vec::new(),
        },
        snapshot_id: None,
        initial: false,
        only_neighbors: false,
    }
}

fn telling(config: &mut Config) {
    let all = ["started", "topology_changed", "snmp_trap", "packet_capture"];
    config.telegram.events = all.map(str::to_string).to_vec();
    config.agent.name = "oficina <1>".to_string();
}

#[tokio::test]
async fn the_events_of_the_list_are_told_once_and_together() {
    let lab = Lab::with(telling).await;
    let now = Utc::now();
    // Before the start: whoever starts it can look at the history
    lab.happen(vec![trap("before", "10.0.0.9")]).await;
    let mut digest = lab.digest(now).await;
    let start = lab.look(&mut digest, now).await.expect("the start");
    let started = format!(
        "▶️ <b>Netwatch {} «oficina &lt;1&gt;» en marcha</b>\nVigila 0 elementos.",
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(start.text, started);
    assert!(lab.look(&mut digest, now).await.is_none());

    let mut neighbors = network_changed(&["phone"], &[]);
    neighbors.only_neighbors = true;
    let mut first = network_changed(&["everything"], &[]);
    first.initial = true;
    let mut events = vec![neighbors.to_event(), first.to_event()];
    lab.happen(events).await;
    // Neither machines that come and go, nor the first look at the network
    assert!(lab.look(&mut digest, now).await.is_none());

    events = vec![trap("linkDown", "10.0.0.2"); 3];
    for (n, event) in events.iter_mut().enumerate() {
        event.id = format!("trap-{n}");
    }
    events.push(capture());
    let many = ["a", "b", "c", "d", "e", "f", "g"];
    events.push(network_changed(&many, &["old <1>"]).to_event());
    lab.happen(events).await;
    let told = lab.look(&mut digest, now).await.expect("the events");
    let lines: Vec<&str> = told.text.lines().collect();
    assert_eq!(lines[0], "📣 <b>Novedades</b>");
    let without_time = |line: &str| line.split_once(' ').unwrap().1.to_string();
    let lines: Vec<String> = lines[1..].iter().map(|line| without_time(line)).collect();
    let expected = [
        "📟 <b>snmp:10.0.0.2</b> avisa por SNMP: linkDown (×3)",
        "🎥 ana &lt;3 captura paquetes en <b>eth0</b>",
        "🛠️ La red ha cambiado: aparecen a, b, c, d, e, y 2 más; desaparece old &lt;1&gt;",
    ];
    assert_eq!(lines, expected);
    assert!(lab.look(&mut digest, now).await.is_none());
}

/// When the network is down there is the most to tell, and it cannot be told.
#[tokio::test]
async fn with_no_connection_it_is_told_when_it_is_back_and_once() {
    let lab = Lab::with(|config| {
        config.telegram.events = vec!["snmp_trap".to_string()];
    });
    let lab = lab.await;
    let now = Utc::now();
    let mut digest = lab.digest(now).await;
    lab.telegram.is_captive(true);
    lab.happen(vec![trap("linkDown", "10.0.0.2")]).await;
    digest.run(now).await.unwrap();
    // What happens in the meantime waits: it will be a single message
    for name in ["coldStart", "linkUp"] {
        lab.happen(vec![trap(name, "10.0.0.2")]).await;
        digest.run(now).await.unwrap();
    }
    assert!(!lab.notifications.is_idle());
    assert!(lab.telegram.calls("sendMessage").is_empty());

    lab.telegram.is_captive(false);
    lab.idle().await;
    let first = Shown::of(&lab.telegram.call("sendMessage", 0).await);
    assert!(first.text.contains("linkDown"), "{}", first.text);
    let rest = lab.look(&mut digest, now).await.expect("the other two");
    assert!(rest.text.contains("coldStart"), "{}", rest.text);
    assert!(rest.text.contains("linkUp"), "{}", rest.text);
    assert!(lab.look(&mut digest, now).await.is_none());
}

#[tokio::test]
async fn a_storm_of_events_is_one_message() {
    let lab = Lab::with(|config| {
        config.telegram.events = vec!["snmp_trap".to_string()];
    });
    let lab = lab.await;
    let now = Utc::now();
    let mut digest = lab.digest(now).await;
    let traps = (0..250).map(|n| trap(&format!("trap-{n}"), "10.0.0.2"));
    let mut events: Vec<Event> = traps.collect();
    // What nobody asked for does not count
    events.push(capture());
    lab.happen(events).await;
    let told = lab.look(&mut digest, now).await.expect("the events");
    assert_eq!(told.text.lines().count(), 12);
    assert!(told.text.ends_with("\n… y 240 más"), "{}", told.text);
    assert!(lab.look(&mut digest, now).await.is_none());

    // The history is deleted with time, and then the rows are numbered from the beginning
    let deleted = sqlx::query("DELETE FROM events_v2");
    deleted.execute(&lab.storage.pool).await.unwrap();
    lab.happen(vec![trap("after", "10.0.0.2")]).await;
    let told = lab.look(&mut digest, now).await.expect("the event");
    assert!(told.text.contains("after"), "{}", told.text);
    assert!(lab.look(&mut digest, now).await.is_none());
}

#[tokio::test]
async fn without_a_bot_the_messages_have_no_buttons() {
    let lab = Lab::with(|config| {
        telling(config);
        config.telegram_bot.allowed_user_ids = None;
    });
    let lab = lab.await;
    let now = Utc::now();
    let mut digest = lab.digest(now).await;
    let start = lab.look(&mut digest, now).await.expect("the start");
    assert_eq!(start.buttons, []);
}
