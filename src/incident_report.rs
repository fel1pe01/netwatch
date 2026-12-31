//! Reproducible incident reports (Objective 15): JSON or Markdown, built only from persisted
//! data (incident, events, check results, silences, topology). Secrets are redacted.

use crate::incidents::{Incident, IncidentError, IncidentStore};
use crate::root_cause::{self, Hypothesis};
use crate::silences::{Silence, SilenceStore};
use crate::storage::{get_check_results, CheckResult, CheckResultsFilter, Storage};
use crate::timeline::{self, Period, TimelineEntry};
use crate::topology_store::TopologyStore;
use anyhow::Result;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use regex::{Captures, Regex};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::OnceLock;

pub const REPORT_SCHEMA_VERSION: u32 = 1;
const PAGE: i64 = 500;
/// Upper bound on rows loaded per section and origin, so huge incidents cannot exhaust memory.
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
    pub probable_cause: ProbableCause,
    pub diagnostic_commands: Vec<String>,
    /// Sections that hit the row cap and may be incomplete.
    pub truncated: Vec<&'static str>,
}

/// What an operator decided about the root cause, and what the analysis says.
#[derive(Debug, Clone, Serialize)]
pub struct ProbableCause {
    pub hypothesis_id: Option<String>,
    pub confirmed_by_operator: bool,
    pub confirmed_by: Option<String>,
    pub confirmed_at: Option<DateTime<Utc>>,
    /// The confirmed one first, or the surest
    pub hypotheses: Vec<Hypothesis>,
    pub note: &'static str,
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

/// What may be a secret, after what introduces it (the first group).
fn secret_value_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        let secrets = [
            // Telegram bot tokens (123456:ABC...) and "Bearer <token>" fragments
            r"()\b\d{6,}:[A-Za-z0-9_-]{30,}\b",
            r"()bearer\s+[A-Za-z0-9._~+/=-]{8,}",
            // The user and the parameters of a URL
            r"(\b[a-z][a-z0-9+.-]*://)[^\s/@]+@",
            r"([?&][^\s=&#]+=)[^\s&#'\x22]+",
        ];
        Regex::new(&format!("(?i){}", secrets.join("|"))).ok()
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

pub(crate) fn redact_str(s: &str) -> String {
    let hidden = |found: &Captures| {
        let introduced = found.iter().skip(1).flatten().next();
        let introduced = introduced.map_or("", |group| group.as_str());
        let end = if introduced.ends_with("://") { "@" } else { "" };
        format!("{introduced}{REDACTED}{end}")
    };
    match secret_value_re() {
        Some(re) => re.replace_all(s, hidden).into_owned(),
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
        // It would be an option of the command
        && !host.starts_with('-')
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'));
    valid.then(|| (host.to_string(), url.port_or_known_default()))
}

/// Asks what a DNS check asks. Its target is `name (TYPE)` and, if it is not the server of the
/// system that answers, ` @address:port`.
fn dig(target: &str) -> Option<String> {
    let (asked, server) = match target.split_once(" @") {
        Some((asked, server)) => (asked, Some(server.parse::<SocketAddr>().ok()?)),
        None => (target, None),
    };
    let (name, record_type) = asked.strip_suffix(')')?.split_once(" (")?;
    let mut command = "dig".to_string();
    if let Some(server) = server {
        command.push_str(&format!(" @{}", server.ip()));
        if server.port() != 53 {
            command.push_str(&format!(" -p {}", server.port()));
        }
    }
    if let (Ok(ip), "PTR") = (name.parse::<IpAddr>(), record_type) {
        return Some(format!("{command} -x {ip}"));
    }
    let of_a_name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_');
    let valid = !name.is_empty()
        && name.len() <= 253
        && !name.starts_with('-')
        && name.chars().all(of_a_name)
        && !record_type.is_empty()
        && record_type.chars().all(|c| c.is_ascii_uppercase());
    valid.then(|| format!("{command} {name} {record_type}"))
}

fn diagnostic_commands(checks: &[CheckResult]) -> Vec<String> {
    let mut commands = BTreeSet::new();
    let mut seen = BTreeSet::new();
    for c in checks {
        if !seen.insert((c.target.clone(), c.protocol.clone())) {
            continue;
        }
        if c.protocol == "dns" {
            commands.extend(dig(&c.target));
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

/// The report of an incident. [`IncidentError::NotFound`] if there is no such incident.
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
        .ok_or_else(|| IncidentError::NotFound(incident_id.to_string()))?;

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

    let analysis = root_cause::of_incident(&storage.pool, &incident, now).await?;
    let graph = TopologyStore::new(storage.pool.clone())
        .graph_at(analysis.began)
        .await?;
    let mut affected = vec![json!({
        "entity_id": incident.entity_id,
        "entity_type": incident.entity_type,
        "relation": "primary",
    })];
    for edge in &graph.1 {
        let (other, relation) = if edge.source == incident.entity_id {
            (&edge.target, format!("{} (outgoing)", edge.edge_type))
        } else if edge.target == incident.entity_id {
            (&edge.source, format!("{} (incoming)", edge.edge_type))
        } else {
            continue;
        };
        affected.push(json!({"entity_id": other, "relation": relation}));
    }

    // Its history, that of what it needs and the changes of the network
    let about = timeline::about(
        &options.labels,
        &graph,
        &incident.entity_id,
        Some(&incident.entity_type),
    );
    let mut silences = SilenceStore::new(storage.pool.clone())
        .list_overlapping(window_from, window_to)
        .await?;
    silences.retain(|silence| silence.matches_target(&about[0]));
    for silence in &mut silences {
        silence.reason = redact_str(&silence.reason);
    }
    let told = timeline::read(
        &storage.pool,
        &Period {
            from: window_from,
            to: window_to,
            about: Some(&about),
            except_incident: Some(&incident.id),
            began: Some(start),
            limit: MAX_ROWS,
            names: true,
        },
    )
    .await?;
    truncated.extend(told.truncated);
    let mut timeline = timeline::told_incident(&incident, true);
    timeline.extend(told.entries);
    timeline.sort_by_key(|entry| entry.timestamp);

    let measurements = json!({
        "before": phase_stats(&checks, Some(window_from), Some(start)),
        "during": phase_stats(&checks, Some(start), Some(end)),
        "after": ended.map(|e| phase_stats(&checks, Some(e), Some(window_to))),
    });

    let mut hypotheses = analysis.hypotheses;
    for hypothesis in &mut hypotheses {
        for evidence in &mut hypothesis.evidence {
            evidence.detail = redact_str(&evidence.detail);
        }
        for error in hypothesis.symptoms.iter_mut().flat_map(|s| &mut s.error) {
            *error = redact_str(error);
        }
    }
    let probable_cause = ProbableCause {
        hypothesis_id: incident.root_cause_hypothesis_id.clone(),
        confirmed_by_operator: incident.root_cause_confirmed,
        confirmed_by: incident.root_cause_confirmed_by.clone(),
        confirmed_at: incident.root_cause_confirmed_at,
        hypotheses,
        note:
            "Correlation is not causation: a cause is only claimed when an operator confirmed it.",
    };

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
        diagnostic_commands: diagnostic_commands(&checks)
            .iter()
            .map(|command| redact_str(command))
            .collect(),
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

/// Text that is only that wherever it goes in the Markdown: what a device answers to a check, or
/// the name it gives itself, must not become a link, an image or a table cell.
pub(crate) fn plain(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' | '`' | '*' | '[' | '<' | '|' => escaped.extend(['\\', c]),
            c if c.is_control() => escaped.push(' '),
            c => escaped.push(c),
        }
    }
    escaped
}

fn fmt_hypothesis(number: usize, hypothesis: &Hypothesis) -> String {
    let by = hypothesis.confirmed_by.as_deref().map(|by| {
        let decided = match hypothesis.confirmed {
            true => "confirmed",
            false => "rejected",
        };
        format!(", **{decided} by {}**", plain(by))
    });
    let mut md = format!(
        "{number}. **{}** — confidence {:.0} % ({}){}\n",
        plain(&hypothesis.summary),
        hypothesis.confidence * 100.0,
        hypothesis.basis.as_str(),
        by.unwrap_or_default()
    );
    for evidence in &hypothesis.evidence {
        md.push_str(&format!(
            "   - {}: {} ({})\n",
            evidence.kind,
            plain(&evidence.detail),
            fmt_ts(evidence.timestamp)
        ));
    }
    let mut told = HashSet::new();
    for symptom in &hypothesis.symptoms {
        let mut path = vec![symptom.entity_id.as_str()];
        let links = symptom.dependency_path.iter();
        path.extend(links.map(|link| link.to_entity_id.as_str()));
        if path.len() > 1 && told.insert(path.clone()) {
            md.push_str(&format!("   - path: {}\n", plain(&path.join(" → "))));
        }
    }
    md
}

impl IncidentReport {
    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn to_markdown(&self) -> String {
        let inc = &self.incident;
        let s = |k: &str| {
            let text = inc.get(k).and_then(Value::as_str);
            text.map_or("-".to_string(), plain)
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

        md.push_str("## Timeline\n\n| Time (UTC) | Kind | Entity | Detail |\n|---|---|---|---|\n");
        for t in &self.timeline {
            let entity = t.entity_id.as_deref().unwrap_or("-");
            md.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                fmt_ts(t.timestamp),
                t.kind,
                plain(entity),
                plain(&t.summary)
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
                "- {} — {}\n",
                plain(e["entity_id"].as_str().unwrap_or("-")),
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
                plain(&s.created_by),
                plain(&s.reason)
            ));
        }

        md.push_str("\n## Probable cause\n\n");
        let cause = &self.probable_cause;
        if cause.hypotheses.is_empty() {
            md.push_str("Nothing in the stored data points to one.\n");
        }
        for (i, hypothesis) in cause.hypotheses.iter().enumerate() {
            md.push_str(&fmt_hypothesis(i + 1, hypothesis));
        }
        // Up to 2026-12-24 only the id of what was decided was kept
        let known = |id: &String| cause.hypotheses.iter().any(|h| &h.id == id);
        if let Some(id) = cause.hypothesis_id.as_ref().filter(|id| !known(id)) {
            md.push_str(&format!(
                "\nHypothesis {} — confirmed by operator: **{}**\n",
                plain(id),
                cause.confirmed_by_operator
            ));
        }
        md.push_str(&format!("\n_{}_\n", cause.note));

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
