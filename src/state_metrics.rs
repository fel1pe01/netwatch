//! Gauges derived from persisted state (incidents, silences, SNMP, latest checks, SLO).
//!
//! Label values are fixed enumerations, so cardinality stays bounded: no entity ids, hosts or
//! targets ever appear as labels.

use crate::drift::DIFFERENCES;
use anyhow::Result;
use once_cell::sync::Lazy;
use prometheus::{register_int_gauge, register_int_gauge_vec, IntGauge, IntGaugeVec};
use sqlx::SqlitePool;

pub const INCIDENT_STATES: [&str; 4] = ["open", "acknowledged", "resolved", "closed"];
pub const SEVERITIES: [&str; 3] = ["info", "warning", "critical"];
pub const SLO_STATUSES: [&str; 4] = ["ok", "slow_burn", "fast_burn", "no_data"];
const UP_DOWN: [&str; 2] = ["up", "down"];
const SNMP_TARGET_STATES: [&str; 3] = ["up", "down", "unknown"];
const SNMP_OPER: [&str; 3] = ["up", "down", "other"];

pub static INCIDENTS: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "netwatch_incidents",
        "Incidents by lifecycle state",
        &["state"]
    )
    .expect("failed to create gauge")
});

pub static INCIDENTS_OPEN: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "netwatch_incidents_open",
        "Open or acknowledged incidents by severity",
        &["severity"]
    )
    .expect("failed to create gauge")
});

pub static SILENCES_ACTIVE: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "netwatch_silences_active",
        "Maintenance silences active right now"
    )
    .expect("failed to create gauge")
});

pub static SILENCES_STALE: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "netwatch_silences_stale",
        "Active one-off silences older than 3 days (likely forgotten)"
    )
    .expect("failed to create gauge")
});

pub static MONITORED_CHECKS: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "netwatch_monitored_checks",
        "Entity/protocol pairs checked in the last hour, by result of their latest check",
        &["state"]
    )
    .expect("failed to create gauge")
});

pub static SNMP_TARGETS: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "netwatch_snmp_targets",
        "Configured SNMP targets by outcome of their last poll",
        &["state"]
    )
    .expect("failed to create gauge")
});

pub static SNMP_INTERFACES: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "netwatch_snmp_interfaces",
        "Interfaces reported by SNMP targets, by operational status",
        &["oper_status"]
    )
    .expect("failed to create gauge")
});

pub static SLO_OBJECTIVES: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "netwatch_slo_objectives",
        "Configured SLO objectives by burn status",
        &["status"]
    )
    .expect("failed to create gauge")
});

pub static INVENTORY_DIFFERENCES: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "netwatch_inventory_differences",
        "Differences with the expected inventory, by kind",
        &["kind"]
    )
    .expect("failed to create gauge")
});

/// Forces registration so every family is exported (with zero values) from startup.
pub fn init() {
    for s in INCIDENT_STATES {
        INCIDENTS.with_label_values(&[s]).set(0);
    }
    for s in SEVERITIES {
        INCIDENTS_OPEN.with_label_values(&[s]).set(0);
    }
    SILENCES_ACTIVE.set(0);
    SILENCES_STALE.set(0);
    for s in UP_DOWN {
        MONITORED_CHECKS.with_label_values(&[s]).set(0);
    }
    for s in SNMP_TARGET_STATES {
        SNMP_TARGETS.with_label_values(&[s]).set(0);
    }
    for s in SNMP_OPER {
        SNMP_INTERFACES.with_label_values(&[s]).set(0);
    }
    for s in DIFFERENCES {
        INVENTORY_DIFFERENCES.with_label_values(&[s]).set(0);
    }
    for s in SLO_STATUSES {
        SLO_OBJECTIVES.with_label_values(&[s]).set(0);
    }
}

/// Sets every label value of `gauge` from `counts`, zeroing the ones not present.
fn set_all(gauge: &IntGaugeVec, values: &[&str], counts: &[(String, i64)]) {
    for v in values {
        let n = counts.iter().find(|(k, _)| k == v).map_or(0, |(_, n)| *n);
        gauge.with_label_values(&[v]).set(n);
    }
}

/// Recomputes all state gauges from the database.
pub async fn refresh(pool: &SqlitePool) -> Result<()> {
    let by_state: Vec<(String, i64)> =
        sqlx::query_as("SELECT state, COUNT(*) FROM incidents GROUP BY state")
            .fetch_all(pool)
            .await?;
    set_all(&INCIDENTS, &INCIDENT_STATES, &by_state);

    let open: Vec<(String, i64)> = sqlx::query_as(
        "SELECT severity, COUNT(*) FROM incidents \
         WHERE state IN ('open', 'acknowledged') GROUP BY severity",
    )
    .fetch_all(pool)
    .await?;
    set_all(&INCIDENTS_OPEN, &SEVERITIES, &open);

    // Evaluated in Rust: recurring silences depend on the current time of day
    let now = chrono::Utc::now();
    let (active, _) = crate::silences::SilenceStore::new(pool.clone())
        .list(true, now, 100_000, 0)
        .await?;
    SILENCES_ACTIVE.set(active.len() as i64);
    SILENCES_STALE.set(active.iter().filter(|s| s.is_stale_at(now)).count() as i64);

    // The moment goes as it is stored: with a function of the column, its index is of no use
    let checks: Vec<(String, i64)> = sqlx::query_as(
        "SELECT CASE WHEN success THEN 'up' ELSE 'down' END, COUNT(*) FROM ( \
           SELECT success, ROW_NUMBER() OVER ( \
             PARTITION BY entity_id, entity_type, protocol ORDER BY observed_at DESC) AS rn \
           FROM check_results WHERE observed_at >= ? AND observed_at <= ? \
         ) WHERE rn = 1 GROUP BY 1",
    )
    .bind((now - chrono::Duration::hours(1)).to_rfc3339())
    .bind(crate::storage::not_ahead(now))
    .fetch_all(pool)
    .await?;
    set_all(&MONITORED_CHECKS, &UP_DOWN, &checks);

    let targets: Vec<(String, i64)> = sqlx::query_as(
        "SELECT CASE WHEN last_error IS NOT NULL THEN 'down' \
                     WHEN last_success_at IS NOT NULL THEN 'up' ELSE 'unknown' END, COUNT(*) \
         FROM snmp_devices GROUP BY 1",
    )
    .fetch_all(pool)
    .await?;
    set_all(&SNMP_TARGETS, &SNMP_TARGET_STATES, &targets);

    let interfaces: Vec<(String, i64)> = sqlx::query_as(
        "SELECT CASE oper_status WHEN 1 THEN 'up' WHEN 2 THEN 'down' ELSE 'other' END, COUNT(*) \
         FROM snmp_interfaces GROUP BY 1",
    )
    .fetch_all(pool)
    .await?;
    set_all(&SNMP_INTERFACES, &SNMP_OPER, &interfaces);

    let differences: Vec<(String, i64)> =
        sqlx::query_as("SELECT kind, COUNT(*) FROM inventory_findings GROUP BY kind")
            .fetch_all(pool)
            .await?;
    set_all(&INVENTORY_DIFFERENCES, &DIFFERENCES, &differences);
    Ok(())
}

/// Publishes how many SLO objectives are in each burn status.
pub fn set_slo_statuses(counts: &[(String, i64)]) {
    set_all(&SLO_OBJECTIVES, &SLO_STATUSES, counts);
}
