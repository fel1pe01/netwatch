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
    pub metadata: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    CheckCompleted,
    CheckFailed,
    ThresholdBreached,
    ThresholdRecovered,
    DeviceDiscovered,
    DeviceLost,
    InterfaceChanged,
    RouteChanged,
    TopologyChanged,
    IncidentOpened,
    IncidentAcknowledged,
    IncidentResolved,
    IncidentClosed,
    CollectorError,
    CollectorRecovered,
    SchedulerError,
    ConfigChanged,
    MaintenanceWindowStart,
    MaintenanceWindowEnd,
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

    pub fn with_metadata(mut self, key: String, value: serde_json::Value) -> Self {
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
            EventType::DeviceDiscovered => "device_discovered",
            EventType::DeviceLost => "device_lost",
            EventType::InterfaceChanged => "interface_changed",
            EventType::RouteChanged => "route_changed",
            EventType::TopologyChanged => "topology_changed",
            EventType::IncidentOpened => "incident_opened",
            EventType::IncidentAcknowledged => "incident_acknowledged",
            EventType::IncidentResolved => "incident_resolved",
            EventType::IncidentClosed => "incident_closed",
            EventType::CollectorError => "collector_error",
            EventType::CollectorRecovered => "collector_recovered",
            EventType::SchedulerError => "scheduler_error",
            EventType::ConfigChanged => "config_changed",
            EventType::MaintenanceWindowStart => "maintenance_window_start",
            EventType::MaintenanceWindowEnd => "maintenance_window_end",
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

    /// Emit a check result event ONLY on state change (up->down or down->up)
    /// Returns true if event was emitted (state changed), false if no state change
    pub async fn emit_check_state_change(
        &self,
        entity_id: String,
        entity_type: EntityType,
        check_result: CheckEvidence,
        previous_state: Option<bool>,
    ) -> Result<bool, EventError> {
        // Only emit if state changed
        let state_changed = previous_state.is_some_and(|prev| prev != check_result.success);
        if !state_changed {
            return Ok(false);
        }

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
        self.emit(event).await?;
        Ok(true)
    }

    /// Legacy method - emits on every check (for backward compatibility)
    /// Use emit_check_state_change for new code
    pub async fn emit_check_completed(
        &self,
        entity_id: String,
        entity_type: EntityType,
        check_result: CheckEvidence,
    ) -> Result<(), EventError> {
        let event_type = if check_result.success {
            EventType::CheckCompleted
        } else {
            EventType::CheckFailed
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

    pub async fn emit_threshold_breached(
        &self,
        entity_id: String,
        entity_type: EntityType,
        threshold_evidence: ThresholdEvidence,
    ) -> Result<(), EventError> {
        let event = Event::new(
            EventType::ThresholdBreached,
            entity_id,
            entity_type,
            Severity::Critical,
            "monitoring".to_string(),
            EventEvidence {
                check_result: None,
                threshold: Some(threshold_evidence),
                topology_diff: None,
                collector_error: None,
                anomaly: None,
                raw: None,
            },
        );
        self.emit(event).await
    }

    pub async fn emit_collector_error(
        &self,
        collector_name: String,
        error: String,
        target: Option<String>,
    ) -> Result<(), EventError> {
        let event = Event::new(
            EventType::CollectorError,
            collector_name.clone(),
            EntityType::Collector,
            Severity::Critical,
            "collector".to_string(),
            EventEvidence {
                check_result: None,
                threshold: None,
                topology_diff: None,
                collector_error: Some(CollectorErrorEvidence {
                    collector_name,
                    error,
                    target,
                }),
                anomaly: None,
                raw: None,
            },
        );
        self.emit(event).await
    }

    pub async fn emit_anomaly_detected(
        &self,
        entity_id: String,
        entity_type: EntityType,
        anomaly_evidence: AnomalyEvidence,
    ) -> Result<(), EventError> {
        let severity = match anomaly_evidence.severity.as_str() {
            "critical" => Severity::Critical,
            "warning" => Severity::Warning,
            _ => Severity::Info,
        };
        let event = Event::new(
            EventType::AnomalyDetected,
            entity_id.clone(),
            entity_type,
            severity,
            "anomaly_detector".to_string(),
            EventEvidence {
                check_result: None,
                threshold: None,
                topology_diff: None,
                collector_error: None,
                anomaly: Some(anomaly_evidence),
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
