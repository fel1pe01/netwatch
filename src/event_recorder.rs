//! Persists every event published on the [`EventBus`](crate::events::EventBus) in
//! `events_v2` (Objective 3: event history), through the single SQLite writer
//! ([`CheckResultWriter`](crate::storage::CheckResultWriter)).
//!
//! Without it the table stayed empty in production: `/api/v1/events` and the event
//! section of incident reports only showed rows inserted by tests.

use crate::events::{record_lagged, Event};
use crate::storage::{CheckResultMessage, EventV2};
use chrono::Utc;
use tokio::sync::broadcast::{error::RecvError, Receiver};
use tokio::sync::mpsc::Sender;

/// Subscriber name used in `netwatch_eventbus_dropped_events_total`.
pub const SUBSCRIBER: &str = "event_recorder";

/// Row for `events_v2`. Entity types use the same spelling as `check_results` and
/// `incidents` (`Device`, `Service`...), so filters agree across tables.
pub fn to_event_v2(event: &Event) -> EventV2 {
    let json = |value: serde_json::Result<String>| value.unwrap_or_else(|_| "{}".to_string());
    let label = |value: serde_json::Result<serde_json::Value>| {
        value
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_default()
    };
    EventV2 {
        id: event.id.clone(),
        schema_version: event.schema_version,
        event_type: event.event_type.as_str().to_string(),
        event_ts: event.event_ts,
        observed_ts: event.observed_ts,
        entity_id: event.entity_id.clone(),
        entity_type: format!("{:?}", event.entity_type),
        severity: label(serde_json::to_value(&event.severity)),
        state: label(serde_json::to_value(&event.state)),
        source: event.source.clone(),
        evidence: json(serde_json::to_string(&event.evidence)),
        dedup_key: event.dedup_key.clone(),
        correlation_id: event.correlation_id.clone(),
        trace_id: event.trace_id.clone(),
        metadata: json(serde_json::to_string(&event.metadata)),
        created_at: Utc::now(),
    }
}

/// Runs until the bus or the writer goes away. Events lost because this task fell
/// behind are counted (see [`record_lagged`]); while the writer is busy the bounded
/// writer channel makes this task wait instead of dropping rows.
pub async fn run(mut events: Receiver<Event>, writer: Sender<CheckResultMessage>) {
    loop {
        match events.recv().await {
            Ok(event) => {
                let row = to_event_v2(&event);
                if writer
                    .send(CheckResultMessage::WriteEvent(row))
                    .await
                    .is_err()
                {
                    tracing::info!("Event recorder stopping: writer closed");
                    break;
                }
            }
            Err(RecvError::Lagged(missed)) => record_lagged(SUBSCRIBER, missed),
            Err(RecvError::Closed) => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::{EntityType, EventEvidence, EventType, Severity};

    #[test]
    fn rows_use_the_same_spelling_as_other_tables() {
        let event = Event::new(
            EventType::CheckFailed,
            "web".to_string(),
            EntityType::Service,
            Severity::Warning,
            "monitoring".to_string(),
            EventEvidence::default(),
        );
        let row = to_event_v2(&event);
        assert_eq!(row.event_type, "check_failed");
        assert_eq!(row.entity_type, "Service");
        assert_eq!(row.severity, "warning");
        assert_eq!(row.state, "pending");
        assert_eq!(row.dedup_key, "check_failed:web");
        assert!(row.evidence.starts_with('{'));
    }
}
