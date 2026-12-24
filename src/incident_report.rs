//! Reproducible incident reports (Objective 15): JSON or Markdown, built only from persisted
//! data (incident, events, check results, silences, topology). Secrets are redacted.

use crate::incidents::{Incident, IncidentStore};
use crate::silences::{Silence, SilenceStore};
use crate::storage::{
    get_check_results, get_events, CheckResult, CheckResultsFilter, EventsFilter, Storage,
};
use crate::topology_store::TopologyStore;
use anyhow::{anyhow, Result};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use regex::Regex;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::OnceLock;

pub const REPORT_SCHEMA_VERSION: u32 = 1;
const PAGE: i64 = 500;
/// Upper bound on rows loaded per section, so huge incidents cannot exhaust memory.
const MAX_ROWS: i64 = 5000;
const REDACTED: &str = "[REDACTED]";

#[derive(Debug, Clone)]
pub struct ReportOptions {
    pub before: Duration,
    pub after: Duration,
    /// Addresses and tags of configured entities, for `subnet`/`tag` silences
    pub labels: crate::silences::EntityLabels,
}

impl Default for ReportOptions {
    fn default() -> Self {
        Self {
            before: Duration::minutes(30),
            after: Duration::minutes(15),
            labels: crate::silences::EntityLabels::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TimelineEntry {
    pub timestamp: DateTime<Utc>,
    pub kind: &'static str,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct PhaseStats {
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
    pub checks: u64,
    pub failures: u64,
    pub availability: Option<f64>,
    pub latency_p50_ms: Option<u128>,
    pub latency_p95_ms: Option<u128>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IncidentReport {
    pub schema_version: u32,
    pub netwatch_version: &'static str,
    pub generated_at: DateTime<Utc>,
    pub incident: Value,
    pub timeline: Vec<TimelineEntry>,
    pub measurements: Value,
    pub affected_entities: Vec<Value>,
    pub silences: Vec<Silence>,
    pub probable_cause: Value,
    pub diagnostic_commands: Vec<String>,
    /// Sections that hit the row cap and may be incomplete.
    pub truncated: Vec<&'static str>,
}

fn secret_key_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)token|password|passwd|secret|authorization|api[_-]?key|cookie|credential|community|bearer",
        )
        .ok()
    })
    .as_ref()
}

fn secret_value_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        // Telegram bot tokens (123456:ABC...) and "Bearer <token>" fragments
        Regex::new(r"(?i)\b\d{6,}:[A-Za-z0-9_-]{30,}\b|bearer\s+[A-Za-z0-9._~+/=-]{8,}").ok()
    })
    .as_ref()
}

/// Recursively masks values whose key looks secret and secret-looking substrings in strings.
pub fn redact(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, v) in map.iter_mut() {
                if secret_key_re().is_some_and(|re| re.is_match(key)) {
                    *v = Value::String(REDACTED.to_string());
                } else {
                    redact(v);
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(redact),
        Value::String(s) => *s = redact_str(s),
        _ => {}
    }
}

fn redact_str(s: &str) -> String {
    match secret_value_re() {
        Some(re) => re.replace_all(s, REDACTED).into_owned(),
        None => s.to_string(),
    }
}

/// Extracts a bare host (and optional port) from a check target such as
/// `https://example.com:8443/health`, `10.0.0.1` or `host:443`.
fn host_and_port(target: &str) -> Option<(String, Option<u16>)> {
    let with_scheme = if target.contains("://") {
        target.to_string()
    } else {
        format!("tcp://{}", target)
    };
    let url = url::Url::parse(&with_scheme).ok()?;
    let host = url.host_str()?.trim_matches(|c| c == '[' || c == ']');
    let valid = !host.is_empty()
        && host.len() <= 253
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'));
    valid.then(|| (host.to_string(), url.port_or_known_default()))
}

fn diagnostic_commands(checks: &[CheckResult]) -> Vec<String> {
    let mut commands = BTreeSet::new();
    let mut seen = BTreeSet::new();
    for c in checks {
        if !seen.insert((c.target.clone(), c.protocol.clone())) {
            continue;
        }
        let Some((host, port)) = host_and_port(&c.target) else {
            continue;
        };
        match c.protocol.as_str() {
            "icmp" => {
                commands.insert(format!("ping -c 4 {}", host));
                commands.insert(format!("traceroute {}", host));
            }
            "tcp" => {
                if let Some(p) = port {
                    commands.insert(format!("netwatch monitor tcp {} {}", host, p));
                }
                commands.insert(format!("traceroute {}", host));
            }
            "dns" => {
                commands.insert(format!("dig {}", host));
            }
            "http" | "https" | "tls" => {
                commands.insert(format!("curl -sv -o /dev/null {}", shell_quote(&c.target)));
                commands.insert(format!("dig {}", host));
                commands.insert(format!("traceroute {}", host));
            }
            _ => {}
        }
    }
    commands.into_iter().collect()
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

fn percentile(sorted: &[u128], p: f64) -> Option<u128> {
    if sorted.is_empty() {
        return None;
    }
    let idx = ((p / 100.0) * (sorted.len() - 1) as f64).round() as usize;
    sorted.get(idx.min(sorted.len() - 1)).copied()
}

fn phase_stats(
    checks: &[CheckResult],
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
) -> PhaseStats {
    let in_phase: Vec<&CheckResult> = checks
        .iter()
        .filter(|c| from.is_none_or(|f| c.observed_at >= f) && to.is_none_or(|t| c.observed_at < t))
        .collect();
    let failures = in_phase.iter().filter(|c| !c.success).count() as u64;
    let total = in_phase.len() as u64;
    let mut latencies: Vec<u128> = in_phase
        .iter()
        .filter(|c| c.success)
        .filter_map(|c| c.latency_ms)
        .collect();
    latencies.sort_unstable();
    PhaseStats {
        from,
        to,
        checks: total,
        failures,
        availability: (total > 0).then(|| (total - failures) as f64 / total as f64),
        latency_p50_ms: percentile(&latencies, 50.0),
        latency_p95_ms: percentile(&latencies, 95.0),
    }
}

async fn all_checks(
    storage: &Storage,
    entity_id: &str,
    since: DateTime<Utc>,
    until: DateTime<Utc>,
) -> Result<(Vec<CheckResult>, bool)> {
    let mut out = Vec::new();
    let mut offset = 0;
    loop {
        let page = get_check_results(
            &storage.pool,
            CheckResultsFilter {
                entity_id: Some(entity_id.to_string()),
                since: Some(since),
                until: Some(until),
                limit: PAGE,
                offset,
                ..Default::default()
            },
        )
        .await?;
        let total = page.total;
        out.extend(page.items);
        offset += PAGE;
        if offset >= total {
            return Ok((out, false));
        }
        if offset >= MAX_ROWS {
            return Ok((out, true));
        }
    }
}

/// Event types that describe a change of configuration or topology (not of the
/// monitored entity), shown in the timeline whatever entity they concern.
const CHANGE_EVENT_TYPES: [&str; 6] = [
    "topology_changed",
    "config_changed",
    "interface_changed",
    "route_changed",
    "device_discovered",
    "device_lost",
];

/// Changes recorded in the event history between `from` and `to`:
/// (time, event type, human summary).
async fn config_changes(
    storage: &Storage,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<Vec<(DateTime<Utc>, String, String)>> {
    let placeholders = vec!["?"; CHANGE_EVENT_TYPES.len()].join(", ");
    let sql = format!(
        "SELECT event_ts, event_type, evidence, metadata FROM events_v2 \
         WHERE event_type IN ({placeholders}) AND event_ts >= ? AND event_ts <= ? \
         ORDER BY event_ts LIMIT ?"
    );
    // The IN list is built from the constant above; values are bound.
    let mut q =
        sqlx::query_as::<_, (String, String, String, String)>(sqlx::AssertSqlSafe(sql.as_str()));
    for t in CHANGE_EVENT_TYPES {
        q = q.bind(t);
    }
    let rows = q
        .bind(from.to_rfc3339())
        .bind(to.to_rfc3339())
        .bind(PAGE)
        .fetch_all(&storage.pool)
        .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(ts, event_type, evidence, metadata)| {
            let at = ts.parse::<DateTime<Utc>>().ok()?;
            Some((at, event_type, describe_change(&evidence, &metadata)))
        })
        .collect())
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
    let evidence: Value = serde_json::from_str(evidence).unwrap_or(Value::Null);
    let metadata: Value = serde_json::from_str(metadata).unwrap_or(Value::Null);
    let diff = evidence
        .get("topology_diff")
        .cloned()
        .unwrap_or(Value::Null);
    let mut parts: Vec<String> = metadata
        .get("summary")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .into_iter()
        .collect();
    parts.extend(
        ["added_nodes", "removed_nodes"]
            .iter()
            .filter_map(|k| list(&diff, k)),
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
    let raw = evidence.get("raw").unwrap_or(&Value::Null);
    parts.extend(["added", "removed"].iter().filter_map(|k| list(raw, k)));
    parts.join("; ")
}

pub async fn build_report(
    storage: &Storage,
    incident_id: &str,
    options: &ReportOptions,
    now: DateTime<Utc>,
) -> Result<IncidentReport> {
    let store = IncidentStore::new(storage.pool.clone());
    let incident: Incident = store
        .find_by_id(incident_id)
        .await?
        .ok_or_else(|| anyhow!("incident not found: {}", incident_id))?;

    let start = incident.created_at;
    let ended = incident.resolved_at.or(incident.closed_at);
    let end = ended.unwrap_or(now);
    let window_from = start - options.before;
    let window_to = (end + options.after).min(now);

    let mut truncated = Vec::new();
    let (checks, checks_truncated) =
        all_checks(storage, &incident.entity_id, window_from, window_to).await?;
    if checks_truncated {
        truncated.push("checks");
    }

    let events = get_events(
        &storage.pool,
        EventsFilter {
            entity_id: Some(incident.entity_id.clone()),
            since: Some(window_from),
            until: Some(window_to),
            limit: PAGE,
            offset: 0,
            ..Default::default()
        },
    )
    .await?;
    if events.total > events.items.len() as i64 {
        truncated.push("events");
    }

    let silences: Vec<Silence> = SilenceStore::new(storage.pool.clone())
        .list_overlapping(window_from, window_to)
        .await?
        .into_iter()
        .filter(|s| {
            s.matches_target(
                &options
                    .labels
                    .target(&incident.entity_id, &incident.entity_type),
            )
        })
        .collect();

    let mut timeline = vec![TimelineEntry {
        timestamp: incident.created_at,
        kind: "incident",
        summary: format!(
            "Incident opened ({}): {}",
            incident.severity,
            redact_str(&incident.title)
        ),
    }];
    for t in &incident.transitions {
        timeline.push(TimelineEntry {
            timestamp: t.timestamp,
            kind: "transition",
            summary: format!(
                "{} -> {} by {}{}",
                t.from,
                t.to,
                t.actor.as_deref().unwrap_or("unknown"),
                t.reason
                    .as_deref()
                    .map(|r| format!(" ({})", redact_str(r)))
                    .unwrap_or_default()
            ),
        });
    }
    for e in &events.items {
        timeline.push(TimelineEntry {
            timestamp: e.event_ts,
            kind: "event",
            summary: format!(
                "{} [{}] state={} source={}",
                e.event_type, e.severity, e.state, e.source
            ),
        });
    }
    for c in checks.iter().filter(|c| c.last_state_change) {
        timeline.push(TimelineEntry {
            timestamp: c.observed_at,
            kind: "check_state_change",
            summary: format!(
                "{} check on {} {}{}",
                c.protocol,
                redact_str(&c.target),
                if c.success { "recovered" } else { "failed" },
                c.error
                    .as_deref()
                    .map(|e| format!(": {}", redact_str(e)))
                    .unwrap_or_default()
            ),
        });
    }
    let changes = config_changes(storage, window_from, window_to).await?;
    if changes.len() as i64 >= PAGE {
        truncated.push("config_changes");
    }
    for (at, event_type, detail) in changes {
        let minutes = (at - incident.created_at).num_minutes();
        let offset = if minutes < 0 {
            format!("T{}min", minutes)
        } else {
            format!("T+{}min", minutes)
        };
        timeline.push(TimelineEntry {
            timestamp: at,
            kind: "config_change",
            summary: format!(
                "Configuration change detected at {} ({}){}",
                offset,
                event_type,
                if detail.is_empty() {
                    String::new()
                } else {
                    format!(": {}", redact_str(&detail))
                }
            ),
        });
    }
    for s in &silences {
        timeline.push(TimelineEntry {
            timestamp: s.starts_at,
            kind: "silence",
            summary: format!(
                "Maintenance silence started by {}: {}",
                s.created_by,
                redact_str(&s.reason)
            ),
        });
    }
    timeline.sort_by_key(|t| t.timestamp);

    let measurements = json!({
        "before": phase_stats(&checks, Some(window_from), Some(start)),
        "during": phase_stats(&checks, Some(start), Some(end)),
        "after": ended.map(|e| phase_stats(&checks, Some(e), Some(window_to))),
    });

    let mut affected = vec![json!({
        "entity_id": incident.entity_id,
        "entity_type": incident.entity_type,
        "relation": "primary",
    })];
    let topology = TopologyStore::new(storage.pool.clone());
    for edge in topology.list_edges().await.unwrap_or_default() {
        let (other, relation) = if edge.source == incident.entity_id {
            (edge.target, format!("{} (outgoing)", edge.edge_type))
        } else if edge.target == incident.entity_id {
            (edge.source, format!("{} (incoming)", edge.edge_type))
        } else {
            continue;
        };
        affected.push(json!({"entity_id": other, "relation": relation}));
    }

    let probable_cause = json!({
        "hypothesis_id": incident.root_cause_hypothesis_id,
        "confirmed_by_operator": incident.root_cause_confirmed,
        "confirmed_by": incident.root_cause_confirmed_by,
        "confirmed_at": incident.root_cause_confirmed_at,
        "note": "Correlation is not causation: a cause is only claimed when an operator confirmed it.",
    });

    let mut incident_json = json!({
        "id": incident.id,
        "dedup_key": incident.dedup_key,
        "entity_id": incident.entity_id,
        "entity_type": incident.entity_type,
        "severity": incident.severity,
        "state": incident.state,
        "title": incident.title,
        "description": incident.description,
        "labels": incident.labels,
        "evidence": incident.evidence,
        "created_at": incident.created_at,
        "updated_at": incident.updated_at,
        "acknowledged_at": incident.acknowledged_at,
        "acknowledged_by": incident.acknowledged_by,
        "resolved_at": incident.resolved_at,
        "resolved_by": incident.resolved_by,
        "closed_at": incident.closed_at,
    });
    redact(&mut incident_json);

    Ok(IncidentReport {
        schema_version: REPORT_SCHEMA_VERSION,
        netwatch_version: env!("CARGO_PKG_VERSION"),
        generated_at: now,
        incident: incident_json,
        timeline,
        measurements,
        affected_entities: affected,
        silences,
        probable_cause,
        diagnostic_commands: diagnostic_commands(&checks),
        truncated,
    })
}

fn fmt_ts(ts: DateTime<Utc>) -> String {
    ts.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn fmt_phase(v: &Value) -> String {
    if v.is_null() {
        return "| _incident still open_ | - | - | - | - |".to_string();
    }
    let n = |k: &str| {
        v.get(k)
            .and_then(Value::as_u64)
            .map_or("-".to_string(), |x| x.to_string())
    };
    let avail = v
        .get("availability")
        .and_then(Value::as_f64)
        .map_or("-".to_string(), |a| format!("{:.2}%", a * 100.0));
    format!(
        "| {} | {} | {} | {} | {} |",
        n("checks"),
        n("failures"),
        avail,
        n("latency_p50_ms"),
        n("latency_p95_ms")
    )
}

impl IncidentReport {
    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn to_markdown(&self) -> String {
        let inc = &self.incident;
        let s = |k: &str| {
            inc.get(k)
                .and_then(Value::as_str)
                .unwrap_or("-")
                .to_string()
        };
        let mut md = String::new();
        md.push_str(&format!("# Incident report {}\n\n", s("id")));
        md.push_str(&format!(
            "- **Title:** {}\n- **Entity:** {} ({})\n- **Severity:** {}\n- **State:** {}\n- **Opened:** {}\n- **Resolved:** {}\n",
            s("title"), s("entity_id"), s("entity_type"), s("severity"), s("state"), s("created_at"), s("resolved_at")
        ));
        md.push_str(&format!(
            "- **Generated:** {} · netwatch {} · schema v{}\n\n",
            fmt_ts(self.generated_at),
            self.netwatch_version,
            self.schema_version
        ));
        if !self.truncated.is_empty() {
            md.push_str(&format!(
                "> **Warning:** sections truncated at {} rows: {}\n\n",
                MAX_ROWS,
                self.truncated.join(", ")
            ));
        }

        md.push_str("## Timeline\n\n| Time (UTC) | Kind | Detail |\n|---|---|---|\n");
        for t in &self.timeline {
            md.push_str(&format!(
                "| {} | {} | {} |\n",
                fmt_ts(t.timestamp),
                t.kind,
                t.summary.replace('|', r"\|")
            ));
        }

        md.push_str("\n## Measurements\n\n| Phase | Checks | Failures | Availability | p50 ms | p95 ms |\n|---|---|---|---|---|---|\n");
        for phase in ["before", "during", "after"] {
            let row = fmt_phase(&self.measurements[phase]);
            // `fmt_phase` rows start with the first value cell; prepend the phase name.
            md.push_str(&format!("| {} {}\n", phase, row));
        }

        md.push_str("\n## Affected entities\n\n");
        for e in &self.affected_entities {
            md.push_str(&format!(
                "- `{}` — {}\n",
                e["entity_id"].as_str().unwrap_or("-"),
                e["relation"].as_str().unwrap_or("-")
            ));
        }

        md.push_str("\n## Maintenance silences in the window\n\n");
        if self.silences.is_empty() {
            md.push_str("None.\n");
        }
        for s in &self.silences {
            md.push_str(&format!(
                "- {} → {} by {}: {}\n",
                fmt_ts(s.starts_at),
                fmt_ts(s.expires_at),
                s.created_by,
                redact_str(&s.reason)
            ));
        }

        md.push_str("\n## Probable cause\n\n");
        let pc = &self.probable_cause;
        if pc["hypothesis_id"].is_null() {
            md.push_str("No hypothesis recorded.\n");
        } else {
            md.push_str(&format!(
                "Hypothesis `{}` — confirmed by operator: **{}**\n",
                pc["hypothesis_id"].as_str().unwrap_or("-"),
                pc["confirmed_by_operator"]
            ));
        }
        md.push_str(&format!("\n_{}_\n", pc["note"].as_str().unwrap_or("")));

        md.push_str("\n## Suggested diagnostics\n\n```bash\n");
        if self.diagnostic_commands.is_empty() {
            md.push_str("# no check targets found in the window\n");
        }
        for c in &self.diagnostic_commands {
            md.push_str(c);
            md.push('\n');
        }
        md.push_str("```\n");

        md.push_str("\n## Evidence\n\n```json\n");
        md.push_str(&serde_json::to_string_pretty(&self.incident["evidence"]).unwrap_or_default());
        md.push_str("\n```\n");
        md
    }
}
