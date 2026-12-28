use once_cell::sync::Lazy;
use prometheus::{register_int_gauge, Encoder, IntGauge, TextEncoder};
use std::time::Instant;

static INFO: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!("netwatch_info", "netwatch instance info")
        .expect("failed to register netwatch_info")
});
static UPTIME: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!("netwatch_uptime_seconds", "uptime in seconds")
        .expect("failed to register netwatch_uptime_seconds")
});

/// Registers the operational counters at startup, so `/metrics` exports them with 0
/// before the first retry, drop or failure: rates, dashboards and alert rules then
/// work from the start instead of seeing no series.
pub fn init_operational_metrics() {
    Lazy::force(&crate::storage::STORAGE_WRITE_RETRIES_TOTAL);
    Lazy::force(&crate::storage::STORAGE_WRITE_FAILURES_TOTAL);
    for subscriber in [
        crate::event_recorder::SUBSCRIBER,
        crate::incidents::SUBSCRIBER,
    ] {
        crate::events::EVENTS_DROPPED_TOTAL.with_label_values(&[subscriber]);
    }
    for outcome in ["sent", "failed", "dropped"] {
        crate::notifications::NOTIFICATIONS_TOTAL.with_label_values(&["telegram", outcome]);
    }
    crate::notifications::NOTIFICATION_RETRIES_TOTAL.with_label_values(&["telegram"]);
    crate::multisite::init_metrics();
    crate::upstream::init_metrics();
    crate::flows::init_metrics();
    crate::snmp_traps::init_metrics();
    crate::capture::init_metrics();
    crate::reload::init_metrics();
}

pub struct AppMetrics {
    pub info: IntGauge,
    pub uptime: IntGauge,
    pub start_time: Instant,
}

impl AppMetrics {
    pub fn new() -> Self {
        // Registered once per process; every AppMetrics shares the same gauges.
        let info = INFO.clone();
        let uptime = UPTIME.clone();
        let start_time = Instant::now();

        // Always 1: it only says that this instance is there
        info.set(1);

        // Set initial uptime to 0
        uptime.set(0);

        Self {
            info,
            uptime,
            start_time,
        }
    }

    pub async fn metrics_handler(uptime: IntGauge, start_time: Instant) -> String {
        // Update uptime before gathering metrics
        let elapsed = start_time.elapsed().as_secs() as i64;
        uptime.set(elapsed);

        let registry = prometheus::default_registry();
        let encoder = TextEncoder::new();
        let metric_families = registry.gather();
        let mut buffer = Vec::new();
        if let Err(e) = encoder.encode(&metric_families, &mut buffer) {
            tracing::error!("Failed to encode metrics: {}", e);
        }
        String::from_utf8(buffer)
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
    }
}

impl Default for AppMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Clone for AppMetrics {
    fn clone(&self) -> Self {
        Self {
            info: self.info.clone(),
            uptime: self.uptime.clone(),
            start_time: self.start_time,
        }
    }
}
