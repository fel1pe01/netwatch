use once_cell::sync::Lazy;
use prometheus::{register_counter_vec, register_histogram_vec, CounterVec, HistogramVec};

pub static HEALTH_CHECK_TOTAL: Lazy<CounterVec> = Lazy::new(|| {
    register_counter_vec!(
        "netwatch_health_checks_total",
        "Total number of health checks performed",
        &["protocol"]
    )
    .expect("failed to create counter")
});

pub static HEALTH_CHECK_FAILURES_TOTAL: Lazy<CounterVec> = Lazy::new(|| {
    register_counter_vec!(
        "netwatch_health_check_failures_total",
        "Total number of health check failures",
        &["protocol"]
    )
    .expect("failed to create counter")
});

pub static HEALTH_CHECK_LATENCY_SECONDS: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "netwatch_health_check_latency_seconds",
        "Latency of health checks in seconds",
        &["protocol"]
    )
    .expect("failed to create histogram")
});

/// Synthetic check duration, labelled by `protocol` only: a target label would
/// export every configured host/URL (bounded cardinality rule).
pub static SYNTHETIC_CHECK_TOTAL_DURATION_SECONDS: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "netwatch_synthetic_check_total_duration_seconds",
        "Total duration for synthetic checks in seconds",
        &["protocol"]
    )
    .expect("failed to create histogram")
});

/// Measured phases of HTTP/HTTPS and TLS checks: `protocol` (`http`, `https`, `tls`)
/// and `phase` (`dns`, `connect`, `tls`, `ttfb`), both fixed sets. A phase that did not
/// happen (no DNS for an IP literal, no TLS for `http`, no TTFB for `tls`) is not
/// observed.
pub static SYNTHETIC_CHECK_PHASE_DURATION_SECONDS: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "netwatch_synthetic_check_phase_duration_seconds",
        "Duration of each measured phase of HTTP/HTTPS and TLS synthetic checks in seconds",
        &["protocol", "phase"],
        vec![0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0]
    )
    .expect("failed to create histogram")
});

pub static SYNTHETIC_CHECK_TOTAL: Lazy<CounterVec> = Lazy::new(|| {
    register_counter_vec!(
        "netwatch_synthetic_checks_total",
        "Total number of synthetic checks performed",
        &["protocol", "result"]
    )
    .expect("failed to create counter")
});

pub static NETWATCH_SCHEDULER_JOBS_TOTAL: Lazy<CounterVec> = Lazy::new(|| {
    register_counter_vec!(
        "netwatch_scheduler_jobs_total",
        "Total number of scheduler jobs started",
        &["job"]
    )
    .expect("failed to create counter")
});

pub static NETWATCH_SCHEDULER_ERRORS_TOTAL: Lazy<CounterVec> = Lazy::new(|| {
    register_counter_vec!(
        "netwatch_scheduler_errors_total",
        "Total number of scheduler job errors",
        &["job"]
    )
    .expect("failed to create counter")
});

pub static NETWATCH_SCHEDULER_SKIPPED_TOTAL: Lazy<CounterVec> = Lazy::new(|| {
    register_counter_vec!(
        "netwatch_scheduler_skipped_total",
        "Ticks skipped because the previous run of the same job had not finished",
        &["job"]
    )
    .expect("failed to create counter")
});
