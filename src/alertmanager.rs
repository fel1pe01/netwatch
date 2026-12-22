//! Alertmanager webhook payloads, Telegram formatting and a bounded in-memory
//! buffer of the most recently received notifications.
//!
//! Alertmanager sends camelCase JSON (`groupKey`, `startsAt`, `generatorURL`,
//! ...). snake_case aliases are accepted for compatibility with clients written
//! against the previous (incorrect) schema. All content is untrusted: values are
//! HTML-escaped, truncated, and the number of alerts kept is bounded.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// Telegram's hard limit for a message text.
pub const TELEGRAM_MAX_CHARS: usize = 4096;
/// Maximum alerts accepted in one payload (larger groups are truncated).
pub const MAX_ALERTS_PER_PAYLOAD: usize = 200;
/// Maximum alerts listed individually in a Telegram message.
pub const MAX_ALERTS_IN_MESSAGE: usize = 10;
/// Maximum characters kept from a single label/annotation value in a message.
const MAX_FIELD_CHARS: usize = 300;
/// Default capacity of the received-notifications buffer.
pub const DEFAULT_RECEIVED_CAPACITY: usize = 50;

/// Alertmanager webhook payload (version 4).
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AlertmanagerPayload {
    pub version: String,
    #[serde(alias = "group_key")]
    pub group_key: String,
    #[serde(alias = "truncated_alerts")]
    pub truncated_alerts: u64,
    pub status: String,
    pub receiver: String,
    #[serde(alias = "group_labels")]
    pub group_labels: HashMap<String, String>,
    #[serde(alias = "common_labels")]
    pub common_labels: HashMap<String, String>,
    #[serde(alias = "common_annotations")]
    pub common_annotations: HashMap<String, String>,
    #[serde(rename = "externalURL", alias = "external_url")]
    pub external_url: String,
    pub alerts: Vec<AlertmanagerAlert>,
}

/// A single alert inside an Alertmanager payload.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AlertmanagerAlert {
    pub status: String,
    pub labels: HashMap<String, String>,
    pub annotations: HashMap<String, String>,
    #[serde(alias = "starts_at")]
    pub starts_at: String,
    #[serde(alias = "ends_at")]
    pub ends_at: String,
    #[serde(rename = "generatorURL", alias = "generator_url")]
    pub generator_url: String,
    pub fingerprint: String,
}

impl AlertmanagerPayload {
    /// Drops alerts beyond `MAX_ALERTS_PER_PAYLOAD`, accounting for them in
    /// `truncated_alerts` as Alertmanager itself does.
    pub fn bound(&mut self) {
        if self.alerts.len() > MAX_ALERTS_PER_PAYLOAD {
            let dropped = self.alerts.len() - MAX_ALERTS_PER_PAYLOAD;
            self.alerts.truncate(MAX_ALERTS_PER_PAYLOAD);
            self.truncated_alerts = self.truncated_alerts.saturating_add(dropped as u64);
        }
    }

    /// Group name: `alertname` from group/common labels or the first alert.
    pub fn alert_name(&self) -> String {
        self.group_labels
            .get("alertname")
            .or_else(|| self.common_labels.get("alertname"))
            .or_else(|| self.alerts.iter().find_map(|a| a.labels.get("alertname")))
            .cloned()
            .unwrap_or_else(|| "alert".to_string())
    }

    fn severity(&self) -> Option<&String> {
        self.common_labels
            .get("severity")
            .or_else(|| self.alerts.iter().find_map(|a| a.labels.get("severity")))
    }

    fn is_resolved(&self) -> bool {
        self.status.eq_ignore_ascii_case("resolved")
    }
}

/// Escapes text for Telegram's HTML parse mode.
pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(c),
        }
    }
    out
}

/// Truncates to at most `max` characters (never splits a UTF-8 character).
pub fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Escaped, length-bounded field value.
fn field(s: &str) -> String {
    html_escape(&truncate_chars(s.trim(), MAX_FIELD_CHARS))
}

/// Builds the Telegram (HTML) message for an Alertmanager notification.
///
/// The result never exceeds `TELEGRAM_MAX_CHARS` characters and only contains
/// `<b>`/`<i>`/`<code>` tags with escaped content, so it is always valid
/// Telegram HTML.
pub fn format_telegram_message(payload: &AlertmanagerPayload) -> String {
    let resolved = payload.is_resolved();
    let total = payload.alerts.len() as u64 + payload.truncated_alerts;
    let firing = payload
        .alerts
        .iter()
        .filter(|a| !a.status.eq_ignore_ascii_case("resolved"))
        .count();

    let header = if resolved {
        format!("✅ <b>[RESOLVED] {}</b>", field(&payload.alert_name()))
    } else {
        let icon = match payload.severity().map(|s| s.to_ascii_lowercase()) {
            Some(s) if s == "critical" => "🔥",
            Some(s) if s == "warning" => "⚠️",
            _ => "🔔",
        };
        format!(
            "{} <b>[FIRING:{}] {}</b>",
            icon,
            firing,
            field(&payload.alert_name())
        )
    };

    let mut lines = vec![header];
    if let Some(sev) = payload.severity() {
        lines.push(format!("<b>Severity:</b> {}", field(sev)));
    }
    if !payload.receiver.trim().is_empty() {
        lines.push(format!("<b>Receiver:</b> {}", field(&payload.receiver)));
    }
    for key in ["summary", "description"] {
        if let Some(v) = payload.common_annotations.get(key) {
            lines.push(format!("<b>{}:</b> {}", capitalize(key), field(v)));
        }
    }

    let footer_reserve = 80;
    let mut used = lines.iter().map(|l| l.chars().count() + 1).sum::<usize>();
    let mut shown = 0usize;
    for alert in payload.alerts.iter().take(MAX_ALERTS_IN_MESSAGE) {
        let block = format_alert(alert, &payload.common_annotations);
        let len = block.chars().count() + 1;
        if used + len + footer_reserve > TELEGRAM_MAX_CHARS {
            break;
        }
        used += len;
        lines.push(block);
        shown += 1;
    }
    let hidden = total.saturating_sub(shown as u64);
    if hidden > 0 {
        lines.push(format!("<i>… and {} more alert(s)</i>", hidden));
    }

    let text = lines.join("\n");
    // Defensive: the budget above already keeps us under the limit.
    if text.chars().count() > TELEGRAM_MAX_CHARS {
        lines.truncate(1);
        lines.push(format!("<i>{} alert(s); message too long</i>", total));
        return lines.join("\n");
    }
    text
}

fn format_alert(alert: &AlertmanagerAlert, common: &HashMap<String, String>) -> String {
    let marker = if alert.status.eq_ignore_ascii_case("resolved") {
        "✅"
    } else {
        "•"
    };
    let title = alert
        .annotations
        .get("summary")
        .filter(|s| common.get("summary") != Some(*s))
        .or_else(|| alert.labels.get("alertname"))
        .map(|s| field(s))
        .unwrap_or_else(|| "alert".to_string());
    let mut out = format!("\n{} <b>{}</b>", marker, title);
    if let Some(desc) = alert
        .annotations
        .get("description")
        .filter(|d| common.get("description") != Some(*d))
    {
        out.push_str(&format!("\n{}", field(desc)));
    }
    let mut meta = Vec::new();
    if let Some(instance) = alert.labels.get("instance") {
        meta.push(format!("instance: <code>{}</code>", field(instance)));
    }
    if let Some(since) = short_time(&alert.starts_at) {
        meta.push(format!("since: {}", since));
    }
    if !meta.is_empty() {
        out.push_str(&format!("\n<i>{}</i>", meta.join(" · ")));
    }
    out
}

fn short_time(raw: &str) -> Option<String> {
    DateTime::parse_from_rfc3339(raw)
        .ok()
        .map(|d| d.with_timezone(&Utc))
        // Alertmanager uses the zero time for unset timestamps.
        .filter(|d| d.timestamp() > 0)
        .map(|d| d.format("%Y-%m-%d %H:%M UTC").to_string())
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

/// One notification received on the webhook.
#[derive(Debug, Clone, Serialize)]
pub struct ReceivedNotification {
    pub id: u64,
    pub received_at: DateTime<Utc>,
    pub status: String,
    pub alertname: String,
    pub receiver: String,
    pub alerts: usize,
    /// `None` when forwarding is disabled, otherwise whether Telegram accepted it.
    pub forwarded: Option<bool>,
    pub payload: AlertmanagerPayload,
}

/// Bounded FIFO of received notifications (memory only, lost on restart).
pub struct ReceivedAlerts {
    capacity: usize,
    next_id: AtomicU64,
    items: Mutex<VecDeque<ReceivedNotification>>,
}

impl ReceivedAlerts {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            next_id: AtomicU64::new(1),
            items: Mutex::new(VecDeque::new()),
        }
    }

    /// Stores a notification and returns its id.
    pub fn push(&self, payload: AlertmanagerPayload) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let entry = ReceivedNotification {
            id,
            received_at: Utc::now(),
            status: payload.status.clone(),
            alertname: payload.alert_name(),
            receiver: payload.receiver.clone(),
            alerts: payload.alerts.len() + payload.truncated_alerts as usize,
            forwarded: None,
            payload,
        };
        let mut items = self.items.lock().unwrap_or_else(|e| e.into_inner());
        if items.len() >= self.capacity {
            items.pop_front();
        }
        items.push_back(entry);
        id
    }

    /// Records the Telegram forwarding outcome of a stored notification.
    pub fn set_forwarded(&self, id: u64, ok: bool) {
        let mut items = self.items.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(item) = items.iter_mut().find(|i| i.id == id) {
            item.forwarded = Some(ok);
        }
    }

    /// Most recent first, at most `limit` entries.
    pub fn recent(&self, limit: usize) -> Vec<ReceivedNotification> {
        let items = self.items.lock().unwrap_or_else(|e| e.into_inner());
        items.iter().rev().take(limit).cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.items.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for ReceivedAlerts {
    fn default() -> Self {
        Self::new(DEFAULT_RECEIVED_CAPACITY)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(name: &str, status: &str, summary: &str) -> AlertmanagerAlert {
        AlertmanagerAlert {
            status: status.to_string(),
            labels: HashMap::from([
                ("alertname".to_string(), name.to_string()),
                ("instance".to_string(), "router-1:9100".to_string()),
            ]),
            annotations: HashMap::from([("summary".to_string(), summary.to_string())]),
            starts_at: "2026-12-01T10:00:00Z".to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn parses_real_alertmanager_camel_case_payload() {
        let raw = r#"{
            "version": "4", "groupKey": "{}:{alertname=\"Down\"}", "truncatedAlerts": 0,
            "status": "firing", "receiver": "critical-alerts",
            "groupLabels": {"alertname": "Down"}, "commonLabels": {"severity": "critical"},
            "commonAnnotations": {}, "externalURL": "http://am:9093",
            "alerts": [{"status": "firing", "labels": {"alertname": "Down"}, "annotations": {},
                "startsAt": "2026-12-01T10:00:00Z", "endsAt": "0001-01-01T00:00:00Z",
                "generatorURL": "http://prom/graph", "fingerprint": "abc"}]
        }"#;
        let p: AlertmanagerPayload = serde_json::from_str(raw).unwrap();
        assert_eq!(p.group_key, "{}:{alertname=\"Down\"}");
        assert_eq!(p.external_url, "http://am:9093");
        assert_eq!(p.alerts[0].generator_url, "http://prom/graph");
        assert_eq!(p.alerts[0].starts_at, "2026-12-01T10:00:00Z");
        assert_eq!(p.alert_name(), "Down");
    }

    #[test]
    fn accepts_legacy_snake_case_and_missing_fields() {
        let raw = r#"{"status": "resolved", "group_labels": {"alertname": "X"},
            "alerts": [{"status": "resolved", "starts_at": "2026-12-01T10:00:00Z"}]}"#;
        let p: AlertmanagerPayload = serde_json::from_str(raw).unwrap();
        assert_eq!(p.alert_name(), "X");
        assert_eq!(p.alerts[0].starts_at, "2026-12-01T10:00:00Z");
    }

    #[test]
    fn formats_firing_with_escaping() {
        let p = AlertmanagerPayload {
            status: "firing".to_string(),
            receiver: "ops".to_string(),
            common_labels: HashMap::from([("severity".to_string(), "critical".to_string())]),
            alerts: vec![alert("<Down>", "firing", "Host <b>x</b> & y down")],
            ..Default::default()
        };
        let text = format_telegram_message(&p);
        assert!(
            text.starts_with("🔥 <b>[FIRING:1] &lt;Down&gt;</b>"),
            "{text}"
        );
        assert!(text.contains("Host &lt;b&gt;x&lt;/b&gt; &amp; y down"));
        assert!(text.contains("<code>router-1:9100</code>"));
        assert!(text.contains("since: 2026-12-01 10:00 UTC"));
        assert!(!text.contains("<Down>"));
    }

    #[test]
    fn formats_resolved() {
        let p = AlertmanagerPayload {
            status: "resolved".to_string(),
            alerts: vec![alert("Down", "resolved", "ok")],
            ..Default::default()
        };
        let text = format_telegram_message(&p);
        assert!(text.starts_with("✅ <b>[RESOLVED] Down</b>"));
    }

    #[test]
    fn long_groups_stay_within_telegram_limit() {
        let long = "é".repeat(2000);
        let p = AlertmanagerPayload {
            status: "firing".to_string(),
            alerts: (0..150).map(|_| alert("Flood", "firing", &long)).collect(),
            truncated_alerts: 7,
            ..Default::default()
        };
        let text = format_telegram_message(&p);
        assert!(text.chars().count() <= TELEGRAM_MAX_CHARS);
        assert!(text.contains("more alert(s)"));
        assert!(text.contains("[FIRING:150]"));
    }

    #[test]
    fn bound_truncates_and_counts() {
        let mut p = AlertmanagerPayload {
            alerts: (0..MAX_ALERTS_PER_PAYLOAD + 5)
                .map(|_| alert("A", "firing", "s"))
                .collect(),
            ..Default::default()
        };
        p.bound();
        assert_eq!(p.alerts.len(), MAX_ALERTS_PER_PAYLOAD);
        assert_eq!(p.truncated_alerts, 5);
    }

    #[test]
    fn truncate_chars_respects_utf8() {
        assert_eq!(truncate_chars("ñandú", 10), "ñandú");
        assert_eq!(truncate_chars("ñandú", 3), "ña…");
    }

    #[test]
    fn received_buffer_is_bounded_and_newest_first() {
        let buf = ReceivedAlerts::new(2);
        let a = buf.push(AlertmanagerPayload::default());
        let b = buf.push(AlertmanagerPayload::default());
        let c = buf.push(AlertmanagerPayload::default());
        assert_eq!(buf.len(), 2);
        let ids: Vec<u64> = buf.recent(10).iter().map(|r| r.id).collect();
        assert_eq!(ids, vec![c, b]);
        assert!(!ids.contains(&a));
        buf.set_forwarded(c, true);
        assert_eq!(buf.recent(1)[0].forwarded, Some(true));
    }
}
