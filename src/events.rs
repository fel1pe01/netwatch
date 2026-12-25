use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tokio::sync::broadcast::{channel, Receiver, Sender};
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum EventError {
    #[error("broadcast error: {0}")]
    Broadcast(#[from] Box<tokio::sync::broadcast::error::SendError<Event>>),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub id: String,
    pub schema_version: u32,
    pub event_type: EventType,
    pub event_ts: DateTime<Utc>,
    pub observed_ts: DateTime<Utc>,
    pub entity_id: String,
    pub entity_type: EntityType,
    pub severity: Severity,
    pub state: EventState,
    pub source: String,
    pub evidence: EventEvidence,
    pub dedup_key: String,
    pub correlation_id: Option<String>,
    pub trace_id: Option<String>,
    #[serde(serialize_with = "crate::json::sorted")]
    pub metadata: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    CheckCompleted,
    CheckFailed,
    ThresholdBreached,
    ThresholdRecovered,
    RouteChanged,
    TopologyChanged,
    CollectorError,
    CollectorRecovered,
    /// Something is not as the expected inventory says, or it is again
    InventoryDrift,
    InventoryRestored,
    AnomalyDetected,
    /// An SNMP trap or inform was received (evidence in `raw`)
    SnmpTrap,
    /// An administrator started a packet capture (who and where in `raw`)
    PacketCapture,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum EntityType {
    Device,
    Interface,
    Service,
    Subnet,
    Gateway,
    Collector,
    Scheduler,
    System,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum EventState {
    Pending,
    Firing,
    Acknowledged,
    Resolved,
    Closed,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EventEvidence {
    pub check_result: Option<CheckEvidence>,
    pub threshold: Option<ThresholdEvidence>,
    pub topology_diff: Option<TopologyDiffEvidence>,
    pub collector_error: Option<CollectorErrorEvidence>,
    pub anomaly: Option<AnomalyEvidence>,
    pub raw: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckEvidence {
    pub target: String,
    pub protocol: String,
    pub success: bool,
    pub latency_ms: Option<u128>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThresholdEvidence {
    pub metric: String,
    pub value: f64,
    pub threshold: f64,
    pub operator: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopologyDiffEvidence {
    pub added_nodes: Vec<String>,
    pub removed_nodes: Vec<String>,
    pub added_edges: Vec<String>,
    pub removed_edges: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectorErrorEvidence {
    pub collector_name: String,
    pub error: String,
    pub target: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnomalyEvidence {
    pub entity_id: String,
    pub entity_type: String,
    pub metric: String,
    pub protocol: String,
    pub anomaly_type: String,
    pub severity: String,
    pub current_value: f64,
    pub baseline_mean: f64,
    pub baseline_stddev: f64,
    pub z_score: f64,
    pub sample_count: usize,
    pub window_start: String,
    pub window_end: String,
    pub rule_id: String,
    pub confidence: f64,
    pub description: String,
}

impl Event {
    pub fn new(
        event_type: EventType,
        entity_id: String,
        entity_type: EntityType,
        severity: Severity,
        source: String,
        evidence: EventEvidence,
    ) -> Self {
        let now = Utc::now();
        let dedup_key = format!("{}:{}", event_type.as_str(), entity_id);
        Self {
            id: Uuid::new_v4().to_string(),
            schema_version: 1,
            event_type,
            event_ts: now,
            observed_ts: now,
            entity_id,
            entity_type,
            severity,
            state: EventState::Pending,
            source,
            evidence,
            dedup_key,
            correlation_id: None,
            trace_id: None,
            metadata: HashMap::new(),
        }
    }

    pub fn with_correlation_id(mut self, correlation_id: String) -> Self {
        self.correlation_id = Some(correlation_id);
        self
    }

    pub fn with_trace_id(mut self, trace_id: String) -> Self {
        self.trace_id = Some(trace_id);
        self
    }

    pub fn with_metadata(mut self, key: String, mut value: serde_json::Value) -> Self {
        // It can come from a `HashMap`, as the labels of an alert: in another order each time
        value.sort_all_objects();
        self.metadata.insert(key, value);
        self
    }
}

impl EventType {
    pub fn as_str(&self) -> &'static str {
        match self {
            EventType::CheckCompleted => "check_completed",
            EventType::CheckFailed => "check_failed",
            EventType::ThresholdBreached => "threshold_breached",
            EventType::ThresholdRecovered => "threshold_recovered",
            EventType::RouteChanged => "route_changed",
            EventType::TopologyChanged => "topology_changed",
            EventType::CollectorError => "collector_error",
            EventType::CollectorRecovered => "collector_recovered",
            EventType::InventoryDrift => "inventory_drift",
            EventType::InventoryRestored => "inventory_restored",
            EventType::AnomalyDetected => "anomaly_detected",
            EventType::SnmpTrap => "snmp_trap",
            EventType::PacketCapture => "packet_capture",
        }
    }
}

/// Default number of events buffered per subscriber.
pub const DEFAULT_EVENT_BUS_CAPACITY: usize = 1000;

/// Events a subscriber lost because it fell behind the broadcast buffer. Label:
/// the subscriber name (a fixed set chosen in code, so cardinality stays bounded).
pub static EVENTS_DROPPED_TOTAL: once_cell::sync::Lazy<prometheus::IntCounterVec> =
    once_cell::sync::Lazy::new(|| {
        prometheus::register_int_counter_vec!(
            "netwatch_eventbus_dropped_events_total",
            "Events lost by a subscriber that lagged behind the event bus buffer",
            &["subscriber"]
        )
        .expect("failed to create counter")
    });

/// Records events lost by a lagging subscriber (`RecvError::Lagged`). The broadcast
/// channel cannot apply backpressure to its sender, so loss is made visible instead
/// of silent: a warning, the counter above and the `NetwatchEventsDropped` alert.
pub fn record_lagged(subscriber: &'static str, missed: u64) {
    EVENTS_DROPPED_TOTAL
        .with_label_values(&[subscriber])
        .inc_by(missed);
    tracing::warn!(
        "{} lagged behind the event bus; {} events dropped",
        subscriber,
        missed
    );
}

pub struct EventBus {
    sender: Sender<Event>,
}

impl EventBus {
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_EVENT_BUS_CAPACITY)
    }

    /// Bus that buffers `capacity` events per subscriber (minimum 1).
    pub fn with_capacity(capacity: usize) -> Self {
        let (sender, _receiver) = channel(capacity.max(1));
        Self { sender }
    }

    pub fn subscribe(&self) -> Receiver<Event> {
        self.sender.subscribe()
    }

    pub async fn emit(&self, event: Event) -> Result<(), EventError> {
        self.sender
            .send(event)
            .map(|_| ())
            .map_err(|e| EventError::Broadcast(Box::new(e)))
    }

    /// Announces that an entity went down (failed result) or recovered (successful one).
    /// Whether it did is for the caller to know: `CheckRecorder` calls this when the
    /// hysteresis of `StateTracker` says so.
    pub async fn emit_check_state_change(
        &self,
        entity_id: String,
        entity_type: EntityType,
        check_result: CheckEvidence,
    ) -> Result<(), EventError> {
        let event_type = if check_result.success {
            EventType::CheckCompleted // up event (recovery)
        } else {
            EventType::CheckFailed // down event
        };
        let severity = if check_result.success {
            Severity::Info
        } else {
            Severity::Warning
        };
        let event = Event::new(
            event_type,
            entity_id,
            entity_type,
            severity,
            "monitoring".to_string(),
            EventEvidence {
                check_result: Some(check_result),
                threshold: None,
                topology_diff: None,
                collector_error: None,
                anomaly: None,
                raw: None,
            },
        );
        self.emit(event).await
    }
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The labels of an alert, for example: a history that is compared does not change by itself.
    #[test]
    fn the_metadata_is_written_the_same_each_time() {
        let text = r#"{"labels":{"a":0,"b":1,"c":2,"d":3,"e":{"x":1,"y":2}},"message":"m"}"#;
        for _ in 0..10 {
            let mut labels: HashMap<String, serde_json::Value> = ('a'..='d')
                .zip(0..)
                .map(|(key, n)| (key.to_string(), serde_json::json!(n)))
                .collect();
            labels.insert("e".to_string(), serde_json::json!({"y": 2, "x": 1}));
            let event = Event::new(
                EventType::ThresholdBreached,
                "web".to_string(),
                EntityType::Service,
                Severity::Warning,
                "test".to_string(),
                EventEvidence::default(),
            )
            .with_metadata("message".to_string(), "m".into())
            .with_metadata("labels".to_string(), serde_json::json!(labels));
            let event = serde_json::to_value(&event).unwrap();
            assert_eq!(event["metadata"].to_string(), text);
        }
    }
}
