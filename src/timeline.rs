//! What happened, in order (Objective 10): outages, anomalies, alerts, changes of the network,
//! incidents and maintenance silences in one list. It is what the incident report and
//! `GET /api/v1/timeline` tell.

use crate::incident_report::redact_str;
use crate::incidents::{Incident, IncidentStore};
use crate::silences::{EntityLabels, Silence, SilenceStore, SilenceTarget};
use crate::topology::{Dependencies, TopologyEdge, TopologyNode};
use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::SqlitePool;

/// Event types that describe a change of the network or of what is expected from it. They
/// matter whatever entity they are about.
const CHANGES: [&str; 4] = [
    "topology_changed",
    "route_changed",
    "inventory_drift",
    RESTORED,
];
const RESTORED: &str = "inventory_restored";
/// The state changes of the checks are read from the results: they say more than their events.
const STATE_CHANGES: [&str; 2] = ["check_failed", "check_completed"];

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct TimelineEntry {
    pub timestamp: DateTime<Utc>,
    /// `check_state_change`, `anomaly`, `alert`, `job`, `config_change`, `event`, `incident`,
    /// `transition` or `silence`
    pub kind: &'static str,
    /// What it is about. `None` for a silence of several entities
    pub entity_id: Option<String>,
    pub summary: String,
}

/// What to look for.
#[derive(Debug)]
pub struct Period<'a> {
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    /// Only what is about these entities, and the changes. `None` for everything
    pub about: Option<&'a [SilenceTarget]>,
    /// The incident that is told apart
    pub except_incident: Option<&'a str>,
    /// Changes are told with the time since this moment
    pub began: Option<DateTime<Utc>>,
    /// Entries of each origin at most: the last ones
    pub limit: i64,
    /// Say who did each thing, or only that somebody did it
    pub names: bool,
}

#[derive(Debug)]
pub struct Timeline {
    /// The first to happen first
    pub entries: Vec<TimelineEntry>,
    /// The origins of which there was more: `checks`, `events`, `changes` or `incidents`
    pub truncated: Vec<&'static str>,
}

/// Things that an entity depends on whose history is told with its own, the nearest ones.
const MAX_RELATED: usize = 50;

/// An entity and what it depends on. Its type is that of the graph if it is not given.
pub fn about(
    labels: &EntityLabels,
    (nodes, edges): &(Vec<TopologyNode>, Vec<TopologyEdge>),
    entity: &str,
    entity_type: Option<&str>,
) -> Vec<SilenceTarget> {
    let target = |id: &str, entity_type: Option<&str>| {
        let node = nodes.iter().find(|n| n.id == id);
        let known = node.map(|n| n.node_type.to_string()).unwrap_or_default();
        labels.target(id, entity_type.unwrap_or(&known))
    };
    let needs = Dependencies::new(edges.iter().cloned()).upstream(entity);
    let mut about = vec![target(entity, entity_type)];
    about.extend(needs.iter().take(MAX_RELATED).map(|id| target(id, None)));
    about
}

pub async fn read(pool: &SqlitePool, period: &Period<'_>) -> Result<Timeline> {
    let ids = period.about.map(|about| {
        let ids: Vec<&str> = about.iter().map(|t| t.entity_id.as_str()).collect();
        serde_json::json!(ids).to_string()
    });
    let ids = ids.as_deref();
    let mut timeline = Timeline {
        entries: Vec::new(),
        truncated: Vec::new(),
    };
    let checks = state_changes(pool, period, ids).await?;
    timeline.extend("checks", checks, period, |entry| vec![entry]);
    let events = events(pool, period, ids).await?;
    timeline.extend("events", events, period, |entry| vec![entry]);
    let changes = changes_between(pool, period.from, period.to, period.limit + 1).await?;
    timeline.extend("changes", changes, period, |change| {
        vec![TimelineEntry {
            timestamp: change.at,
            kind: "config_change",
            summary: change.told(period.began),
            entity_id: Some(change.entity_id),
        }]
    });
    let incidents = IncidentStore::new(pool.clone())
        .touched_between(period.from, period.to, ids, period.limit + 1)
        .await?;
    timeline.extend("incidents", incidents, period, |incident| {
        match Some(incident.id.as_str()) == period.except_incident {
            true => Vec::new(),
            false => told_incident(&incident, period.names),
        }
    });
    for silence in SilenceStore::new(pool.clone())
        .list_overlapping(period.from, period.to)
        .await?
    {
        let matches = |target: &SilenceTarget| silence.matches_target(target);
        if period.about.is_none_or(|about| about.iter().any(matches)) {
            timeline.entries.extend(told_silence(silence, period.names));
        }
    }
    let inside = period.from..=period.to;
    timeline.entries.retain(|e| inside.contains(&e.timestamp));
    timeline.entries.sort_by_key(|e| e.timestamp);
    Ok(timeline)
}

impl Timeline {
    /// Adds what was found of an origin, the last to happen first. One over the limit says that
    /// there is more.
    fn extend<T>(
        &mut self,
        origin: &'static str,
        mut found: Vec<T>,
        period: &Period<'_>,
        tell: impl Fn(T) -> Vec<TimelineEntry>,
    ) {
        let limit = usize::try_from(period.limit).unwrap_or_default();
        if found.len() > limit {
            self.truncated.push(origin);
            found.truncate(limit);
        }
        self.entries.extend(found.into_iter().flat_map(tell));
    }
}

async fn state_changes(
    pool: &SqlitePool,
    period: &Period<'_>,
    ids: Option<&str>,
) -> Result<Vec<TimelineEntry>> {
    type Row = (String, String, String, String, bool, Option<String>);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT observed_at, entity_id, protocol, target, success, error \
         FROM check_results INDEXED BY idx_check_results_state_changes \
         WHERE last_state_change = 1 AND observed_at >= ?1 AND observed_at <= ?2 \
           AND (?3 IS NULL OR entity_id IN (SELECT value FROM json_each(?3))) \
         ORDER BY observed_at DESC LIMIT ?4",
    )
    .bind(period.from.to_rfc3339())
    .bind(period.to.to_rfc3339())
    .bind(ids)
    .bind(period.limit + 1)
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|(at, entity_id, protocol, target, success, error)| {
            let outcome = if success { "recovered" } else { "failed" };
            let error = error.map(|e| format!(": {e}")).unwrap_or_default();
            Ok(TimelineEntry {
                timestamp: at.parse()?,
                kind: "check_state_change",
                entity_id: Some(entity_id),
                summary: redact_str(&format!("{protocol} check on {target} {outcome}{error}")),
            })
        })
        .collect()
}

async fn events(
    pool: &SqlitePool,
    period: &Period<'_>,
    ids: Option<&str>,
) -> Result<Vec<TimelineEntry>> {
    type Row = (String, String, String, String, String);
    let elsewhere: Vec<&str> = CHANGES.iter().chain(&STATE_CHANGES).copied().collect();
    // As `?4 IS NULL OR ...`, SQLite would not use the index of the entities
    let about = match ids {
        Some(_) => "entity_id IN (SELECT value FROM json_each(?4))",
        None => "?4 IS NULL",
    };
    let sql = format!(
        "SELECT event_ts, event_type, entity_id, evidence, metadata FROM events_v2 \
         WHERE event_ts >= ?1 AND event_ts <= ?2 \
           AND event_type NOT IN (SELECT value FROM json_each(?3)) AND {about} \
         ORDER BY event_ts DESC LIMIT ?5"
    );
    // Built from the constants above; values are bound
    let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(period.from.to_rfc3339())
        .bind(period.to.to_rfc3339())
        .bind(serde_json::json!(elsewhere).to_string())
        .bind(ids)
        .bind(period.limit + 1)
        .fetch_all(pool)
        .await?;
    rows.into_iter()
        .map(|(at, event_type, entity_id, evidence, metadata)| {
            let (evidence, metadata) = (parse(&evidence), parse(&metadata));
            let (kind, summary) = told_event(&event_type, &evidence, &metadata, period.names);
            Ok(TimelineEntry {
                timestamp: at.parse()?,
                kind,
                entity_id: Some(entity_id),
                summary: redact_str(&summary),
            })
        })
        .collect()
}

fn parse(json: &str) -> Value {
    serde_json::from_str(json).unwrap_or(Value::Null)
}

/// What an event says, without what only operators may read (the values of a trap), and with who
/// was behind it if their `names` are wanted.
fn told_event(
    event_type: &str,
    evidence: &Value,
    metadata: &Value,
    names: bool,
) -> (&'static str, String) {
    let text = |value: &Value| {
        let text = value.as_str().filter(|text| !text.is_empty());
        text.map(str::to_string)
    };
    let message = text(&metadata["message"]);
    match event_type {
        "anomaly_detected" => {
            let anomaly = &evidence["anomaly"];
            let named = || {
                let kind = text(&anomaly["anomaly_type"])?;
                Some(format!("{kind} of {}", text(&anomaly["metric"])?))
            };
            let told = text(&anomaly["description"]).or_else(named);
            let told = told.or(message).unwrap_or_else(|| "found".to_string());
            ("anomaly", format!("Anomaly: {told}"))
        }
        "threshold_breached" | "threshold_recovered" => {
            let threshold = &evidence["threshold"];
            let measured = || {
                let metric = text(&threshold["metric"])?;
                let value = threshold["value"].as_f64()?;
                Some(format!("{metric} is {value:.2}"))
            };
            let told = message.or_else(measured).unwrap_or_default();
            let outcome = match event_type {
                "threshold_breached" => "Alert",
                _ => "Alert cleared",
            };
            ("alert", format!("{outcome}: {told}"))
        }
        "collector_error" => {
            let error = text(&evidence["collector_error"]["error"]);
            let told = message.or(error).unwrap_or_default();
            ("job", format!("Job failing: {told}"))
        }
        "collector_recovered" => ("job", "Job works again".to_string()),
        "snmp_trap" => {
            let trap = &evidence["raw"];
            let name = text(&trap["trap_name"]).or_else(|| text(&trap["trap_oid"]));
            let name = name.unwrap_or_else(|| "unknown".to_string());
            let from = text(&trap["source"]).map(|source| format!(" from {source}"));
            let from = from.unwrap_or_default();
            ("event", format!("SNMP notification {name}{from}"))
        }
        "packet_capture" => {
            let by = text(&evidence["raw"]["requested_by"]).unwrap_or_default();
            let by = told_who(&by, names);
            ("event", format!("Packet capture started by {by}"))
        }
        _ => ("event", message.unwrap_or_else(|| event_type.to_string())),
    }
}

/// A change of the network that the event history has.
#[derive(Debug, Clone)]
pub(crate) struct Change {
    pub event_id: String,
    pub event_type: String,
    pub entity_id: String,
    pub at: DateTime<Utc>,
    /// How much changed and the first names
    pub detail: String,
    /// It is about which neighbours are around, or it is the first time that the network was
    /// looked at: not something that breaks what worked
    pub minor: bool,
    /// Everything it says
    text: String,
}

impl Change {
    /// Whether it names an entity, or an address.
    pub fn mentions(&self, name: &str) -> bool {
        let inside = |c: char| c.is_alphanumeric() || matches!(c, '.' | '-' | '_');
        !name.is_empty()
            && self.text.match_indices(name).any(|(at, found)| {
                let before = self.text[..at].chars().next_back();
                let after = self.text[at + found.len()..].chars().next();
                !before.is_some_and(inside) && !after.is_some_and(inside)
            })
    }

    /// `... detected at T-5min (topology_changed): +0 -1 ...`, with the time since `began`.
    pub fn told(&self, began: Option<DateTime<Utc>>) -> String {
        let when = began.map(|began| {
            let minutes = (self.at - began).num_minutes();
            let sign = if minutes < 0 { "" } else { "+" };
            format!(" at T{sign}{minutes}min")
        });
        let detail = match self.detail.as_str() {
            "" => String::new(),
            detail => format!(": {}", redact_str(detail)),
        };
        let (when, event_type) = (when.unwrap_or_default(), &self.event_type);
        format!("Configuration change detected{when} ({event_type}){detail}")
    }
}

/// The last changes recorded in a period, the last one first.
pub(crate) async fn changes_between(
    pool: &SqlitePool,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<Change>> {
    type Row = (String, String, String, String, String, String);
    // By date, and not by type (`+`): the period is short, and the changes are those of months
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, event_type, entity_id, event_ts, evidence, metadata FROM events_v2 \
         WHERE +event_type IN (SELECT value FROM json_each(?1)) \
           AND event_ts >= ?2 AND event_ts <= ?3 \
         ORDER BY event_ts DESC LIMIT ?4",
    )
    .bind(serde_json::json!(CHANGES).to_string())
    .bind(from.to_rfc3339())
    .bind(to.to_rfc3339())
    .bind(limit)
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|(id, event_type, entity_id, at, evidence, metadata)| {
            let said = parse(&metadata);
            let is = |key: &str| said[key].as_bool() == Some(true);
            let restored = event_type == RESTORED;
            Ok(Change {
                event_id: id,
                event_type,
                entity_id,
                at: at.parse()?,
                detail: describe_change(&evidence, &metadata),
                minor: restored || is("initial") || is(crate::topology_builder::ONLY_NEIGHBORS),
                // The id of an edge has the names of both ends: `...:web->gateway-10.0.0.1`
                text: format!("{evidence} {metadata}").replace("->", " "),
            })
        })
        .collect()
}

/// What a stored event of a change says: how much changed and the first names.
pub(crate) fn describe_change(evidence: &str, metadata: &str) -> String {
    let list = |v: &Value, key: &str| -> Option<String> {
        let items: Vec<&str> = v
            .get(key)?
            .as_array()?
            .iter()
            .filter_map(|i| i.as_str())
            .collect();
        if items.is_empty() {
            return None;
        }
        let shown = items.iter().take(5).copied().collect::<Vec<_>>().join(", ");
        Some(if items.len() > 5 {
            format!("{key}: {shown} (+{} more)", items.len() - 5)
        } else {
            format!("{key}: {shown}")
        })
    };
    let evidence = parse(evidence);
    let metadata = parse(metadata);
    let mut parts: Vec<String> = metadata
        .get("summary")
        .or_else(|| metadata.get("message"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .into_iter()
        .collect();
    let diff = &evidence["topology_diff"];
    parts.extend(
        ["added_nodes", "removed_nodes"]
            .iter()
            .filter_map(|k| list(diff, k)),
    );
    let changes = metadata.get("changes").and_then(|v| v.as_object());
    match changes.filter(|changes| !changes.is_empty()) {
        Some(changes) => {
            // Which properties of each node changed
            let named: Vec<String> = changes
                .iter()
                .map(|(id, fields)| {
                    let fields: Vec<&str> = fields
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|f| f.as_str())
                        .collect();
                    format!("{id} ({})", fields.join(", "))
                })
                .collect();
            parts.extend(list(
                &serde_json::json!({ "changed_nodes": named }),
                "changed_nodes",
            ));
        }
        None => parts.extend(list(&metadata, "changed_nodes")),
    }
    let raw = &evidence["raw"];
    parts.extend(["added", "removed"].iter().filter_map(|k| list(raw, k)));
    parts.join("; ")
}

/// Who did something, or only that somebody did. What netwatch does by itself (`auto`) nobody did.
fn told_who(who: &str, names: bool) -> &str {
    match names || who == crate::incidents::ENGINE {
        true => who,
        false => "somebody",
    }
}

/// When an incident was opened and every step it has gone through since, with who made each one if
/// their `names` are wanted.
pub(crate) fn told_incident(incident: &Incident, names: bool) -> Vec<TimelineEntry> {
    let entry = |timestamp, kind, summary: String| TimelineEntry {
        timestamp,
        kind,
        entity_id: Some(incident.entity_id.clone()),
        summary: redact_str(&summary),
    };
    let mut entries = vec![entry(
        incident.created_at,
        "incident",
        format!(
            "Incident opened ({}): {}",
            incident.severity, incident.title
        ),
    )];
    entries.extend(incident.transitions.iter().map(|t| {
        let by = told_who(t.actor.as_deref().unwrap_or("unknown"), names);
        let reason = t.reason.as_ref().map(|reason| format!(" ({reason})"));
        let reason = reason.unwrap_or_default();
        entry(
            t.timestamp,
            "transition",
            format!("{} -> {} by {by}{reason}", t.from, t.to),
        )
    }));
    entries
}

/// When a silence began, and when it ended if it was cancelled or is over.
fn told_silence(silence: Silence, names: bool) -> Vec<TimelineEntry> {
    let entry = |timestamp, summary: String| TimelineEntry {
        timestamp,
        kind: "silence",
        entity_id: silence.entity_id.clone(),
        summary: redact_str(&summary),
    };
    let ended = match &silence.cancelled_by {
        Some(by) => format!(
            "Maintenance silence cancelled by {}: {}",
            told_who(by, names),
            silence.reason
        ),
        None => format!("Maintenance silence over: {}", silence.reason),
    };
    vec![
        entry(
            silence.starts_at,
            format!(
                "Maintenance silence started by {}: {}",
                told_who(&silence.created_by, names),
                silence.reason
            ),
        ),
        entry(silence.effective_end(), ended),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::incidents::IncidentSeverity;
    use serde_json::json;
    use std::collections::HashMap;

    fn change(evidence: Value) -> Change {
        Change {
            event_id: "e1".to_string(),
            event_type: "route_changed".to_string(),
            entity_id: "routes".to_string(),
            at: Utc::now(),
            detail: String::new(),
            minor: false,
            text: evidence.to_string().replace("->", " "),
        }
    }

    #[test]
    fn a_change_mentions_whole_names_only() {
        let route = change(json!({"removed": ["0.0.0.0/0 via 10.0.0.1 dev eth0"]}));
        assert!(route.mentions("10.0.0.1"));
        assert!(route.mentions("eth0"));
        for other in ["10.0.0.11", "0.0.0.1", "10.0.0", "eth", ""] {
            assert!(!route.mentions(other), "{other}");
        }
        let edge = change(json!({"added_edges": ["nw:depends_on:web->gateway-10.0.0.1"]}));
        assert!(edge.mentions("web"));
        assert!(edge.mentions("gateway-10.0.0.1"));
        assert!(!edge.mentions("gateway-10.0.0.10"));
    }

    #[test]
    fn a_change_is_told_with_the_time_since_the_incident() {
        let mut change = change(json!({}));
        change.detail = "+0 -1 routes".to_string();
        let told = |minutes| change.told(Some(change.at + chrono::Duration::minutes(minutes)));
        assert_eq!(
            told(5),
            "Configuration change detected at T-5min (route_changed): +0 -1 routes"
        );
        assert!(told(-3).contains("at T+3min"));
        assert!(change.told(None).contains("detected (route_changed)"));
    }

    #[test]
    fn a_trap_is_told_without_its_values() {
        let trap = json!({"raw": {
            "trap_name": "linkDown", "trap_oid": "1.3.6", "source": "10.0.0.2",
            "varbinds": [{"oid": "1.3.6.1", "value": "00:11:22:33:44:55"}],
        }});
        let (kind, told) = told_event("snmp_trap", &trap, &Value::Null, true);
        assert_eq!(
            (kind, told.as_str()),
            ("event", "SNMP notification linkDown from 10.0.0.2")
        );
    }

    #[test]
    fn what_an_event_lacks_is_not_invented() {
        let told = |event_type| told_event(event_type, &Value::Null, &Value::Null, true);
        assert_eq!(told("anomaly_detected").1, "Anomaly: found");
        assert_eq!(told("threshold_breached").1, "Alert: ");
        assert_eq!(
            told("something_new"),
            ("event", "something_new".to_string())
        );
        let evidence = json!({"threshold": {"metric": "latency", "value": 12.345}});
        let (_, told) = told_event("threshold_recovered", &evidence, &Value::Null, true);
        assert_eq!(told, "Alert cleared: latency is 12.35");
    }

    #[test]
    fn who_did_something_is_only_told_to_who_wants_to_know() {
        let capture = json!({"raw": {"requested_by": "ana"}});
        let started = |names| told_event("packet_capture", &capture, &Value::Null, names).1;
        assert_eq!(started(true), "Packet capture started by ana");
        assert_eq!(started(false), "Packet capture started by somebody");

        let mut incident = Incident::new(
            "web".to_string(),
            "web".to_string(),
            "service".to_string(),
            IncidentSeverity::Critical,
            "Check failed".to_string(),
            None,
            Vec::new(),
            HashMap::new(),
            None,
        );
        incident.acknowledge("ana".to_string(), None).unwrap();
        incident.resolve("auto".to_string(), None).unwrap();
        let told = |names| -> Vec<String> {
            let entries = told_incident(&incident, names).into_iter();
            entries.skip(1).map(|entry| entry.summary).collect()
        };
        assert!(told(true)[0].ends_with(" by ana"), "{:?}", told(true));
        assert!(
            told(false)[0].ends_with(" by somebody"),
            "{:?}",
            told(false)
        );
        // That nobody did it says something
        for names in [true, false] {
            assert!(told(names)[1].ends_with(" by auto"), "{:?}", told(names));
        }
    }
}
