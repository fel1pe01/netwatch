//! Persistence and queries for SNMP poll results (`snmp_devices`, `snmp_interfaces`).

use crate::snmp::{vendor_from_object_id, DeviceSystemInfo, InterfaceMetrics};
use anyhow::Result;
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Serialize;
use sqlx::SqlitePool;

fn ts(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// SQLite integers are signed 64-bit; counters above i64::MAX are clamped.
fn int(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct SnmpDeviceRow {
    pub target_id: String,
    pub address: String,
    pub sys_name: Option<String>,
    pub sys_descr: Option<String>,
    pub sys_object_id: Option<String>,
    /// Derived from the enterprise number in sysObjectID; `None` for unknown vendors
    pub vendor: Option<String>,
    pub sys_location: Option<String>,
    pub sys_contact: Option<String>,
    pub sys_up_time_ticks: Option<i64>,
    pub interface_count: i64,
    pub interfaces_truncated: bool,
    pub last_polled_at: String,
    pub last_success_at: Option<String>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct SnmpInterfaceRow {
    pub target_id: String,
    pub if_index: i64,
    pub if_name: String,
    pub if_descr: String,
    pub if_type: i64,
    pub if_mtu: i64,
    pub speed_bps: i64,
    pub admin_status: i64,
    pub oper_status: i64,
    pub in_octets: i64,
    pub out_octets: i64,
    pub counter_bits: i64,
    pub in_errors: i64,
    pub out_errors: i64,
    pub in_discards: i64,
    pub out_discards: i64,
    pub in_bps: Option<f64>,
    pub out_bps: Option<f64>,
    pub observed_at: String,
    /// `rate / speed * 100`; `None` without a rate or a known speed. Not stored.
    #[sqlx(skip)]
    pub in_utilization_pct: Option<f64>,
    #[sqlx(skip)]
    pub out_utilization_pct: Option<f64>,
}

fn utilization(bps: Option<f64>, speed_bps: i64) -> Option<f64> {
    bps.filter(|_| speed_bps > 0)
        .map(|r| r / speed_bps as f64 * 100.0)
}

/// An interface sample with the bit rates computed from the previous poll.
pub struct InterfaceSample {
    pub metrics: InterfaceMetrics,
    pub in_bps: Option<f64>,
    pub out_bps: Option<f64>,
}

pub async fn record_success(
    pool: &SqlitePool,
    target_id: &str,
    address: &str,
    system: &DeviceSystemInfo,
    interfaces: &[InterfaceSample],
    truncated: bool,
    now: DateTime<Utc>,
) -> Result<()> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO snmp_devices (target_id, address, sys_name, sys_descr, sys_object_id, vendor, \
         sys_location, sys_contact, sys_up_time_ticks, interface_count, interfaces_truncated, \
         last_polled_at, last_success_at, last_error) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL) \
         ON CONFLICT(target_id) DO UPDATE SET address = excluded.address, \
         sys_name = excluded.sys_name, sys_descr = excluded.sys_descr, \
         sys_object_id = excluded.sys_object_id, vendor = excluded.vendor, \
         sys_location = excluded.sys_location, \
         sys_contact = excluded.sys_contact, sys_up_time_ticks = excluded.sys_up_time_ticks, \
         interface_count = excluded.interface_count, \
         interfaces_truncated = excluded.interfaces_truncated, \
         last_polled_at = excluded.last_polled_at, last_success_at = excluded.last_success_at, \
         last_error = NULL",
    )
    .bind(target_id)
    .bind(address)
    .bind(&system.sys_name)
    .bind(&system.sys_descr)
    .bind(&system.sys_object_id)
    .bind(vendor_from_object_id(&system.sys_object_id))
    .bind(&system.sys_location)
    .bind(&system.sys_contact)
    .bind(int(system.sys_up_time))
    .bind(interfaces.len() as i64)
    .bind(truncated)
    .bind(ts(now))
    .bind(ts(now))
    .execute(&mut *tx)
    .await?;

    // The device is the source of truth: interfaces it no longer reports are dropped
    sqlx::query("DELETE FROM snmp_interfaces WHERE target_id = ?")
        .bind(target_id)
        .execute(&mut *tx)
        .await?;
    for s in interfaces {
        let m = &s.metrics;
        sqlx::query(
            "INSERT INTO snmp_interfaces (target_id, if_index, if_name, if_descr, if_type, if_mtu, \
             speed_bps, admin_status, oper_status, in_octets, out_octets, counter_bits, in_errors, \
             out_errors, in_discards, out_discards, in_bps, out_bps, observed_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(target_id)
        .bind(i64::from(m.if_index))
        .bind(&m.if_name)
        .bind(&m.if_descr)
        .bind(i64::from(m.if_type))
        .bind(i64::from(m.if_mtu))
        // ifHighSpeed is in Mbit/s and is authoritative above ~4 Gbit/s (ifSpeed saturates)
        .bind(match m.if_high_speed {
            Some(mbps) if mbps > 0 => int(mbps.saturating_mul(1_000_000)),
            _ => int(m.if_speed),
        })
        .bind(i64::from(m.if_admin_status))
        .bind(i64::from(m.if_oper_status))
        .bind(int(m.if_in_octets))
        .bind(int(m.if_out_octets))
        .bind(i64::from(m.counter_bits))
        .bind(int(m.if_in_errors))
        .bind(int(m.if_out_errors))
        .bind(int(m.if_in_discards))
        .bind(int(m.if_out_discards))
        .bind(s.in_bps)
        .bind(s.out_bps)
        .bind(ts(now))
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Records a failed poll; the last known system info and interfaces are kept.
pub async fn record_failure(
    pool: &SqlitePool,
    target_id: &str,
    address: &str,
    error: &str,
    now: DateTime<Utc>,
) -> Result<()> {
    let error: String = error.chars().take(500).collect();
    sqlx::query(
        "INSERT INTO snmp_devices (target_id, address, last_polled_at, last_error) \
         VALUES (?, ?, ?, ?) \
         ON CONFLICT(target_id) DO UPDATE SET address = excluded.address, \
         last_polled_at = excluded.last_polled_at, last_error = excluded.last_error",
    )
    .bind(target_id)
    .bind(address)
    .bind(ts(now))
    .bind(error)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn list_devices(pool: &SqlitePool) -> Result<Vec<SnmpDeviceRow>> {
    Ok(
        sqlx::query_as::<_, SnmpDeviceRow>("SELECT * FROM snmp_devices ORDER BY target_id")
            .fetch_all(pool)
            .await?,
    )
}

pub async fn list_interfaces(
    pool: &SqlitePool,
    target_id: Option<&str>,
    limit: i64,
    offset: i64,
) -> Result<(Vec<SnmpInterfaceRow>, i64)> {
    let total: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM snmp_interfaces WHERE (?1 IS NULL OR target_id = ?1)",
    )
    .bind(target_id)
    .fetch_one(pool)
    .await?;
    let rows = sqlx::query_as::<_, SnmpInterfaceRow>(
        "SELECT * FROM snmp_interfaces WHERE (?1 IS NULL OR target_id = ?1) \
         ORDER BY target_id, if_index LIMIT ?2 OFFSET ?3",
    )
    .bind(target_id)
    .bind(limit)
    .bind(offset)
    .fetch_all(pool)
    .await?;
    let rows = rows
        .into_iter()
        .map(|mut r| {
            r.in_utilization_pct = utilization(r.in_bps, r.speed_bps);
            r.out_utilization_pct = utilization(r.out_bps, r.speed_bps);
            r
        })
        .collect();
    Ok((rows, total))
}

/// Removes data of targets that are no longer configured.
pub async fn prune_unknown_targets(pool: &SqlitePool, configured: &[String]) -> Result<()> {
    let existing: Vec<String> = sqlx::query_scalar("SELECT target_id FROM snmp_devices")
        .fetch_all(pool)
        .await?;
    for id in existing.into_iter().filter(|id| !configured.contains(id)) {
        sqlx::query("DELETE FROM snmp_interfaces WHERE target_id = ?")
            .bind(&id)
            .execute(pool)
            .await?;
        sqlx::query("DELETE FROM snmp_interface_history WHERE target_id = ?")
            .bind(&id)
            .execute(pool)
            .await?;
        sqlx::query("DELETE FROM snmp_devices WHERE target_id = ?")
            .bind(&id)
            .execute(pool)
            .await?;
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct InterfaceHistoryRow {
    pub observed_at: String,
    pub in_bps: f64,
    pub out_bps: f64,
    pub in_octets: i64,
    pub out_octets: i64,
    pub in_errors: i64,
    pub out_errors: i64,
}

/// Appends one history point per interface that is operationally up and has a computed rate.
/// Returns the number of rows written.
pub async fn record_history(
    pool: &SqlitePool,
    target_id: &str,
    samples: &[InterfaceSample],
    now: DateTime<Utc>,
) -> Result<usize> {
    let mut tx = pool.begin().await?;
    let mut written = 0;
    for s in samples {
        let (Some(in_bps), Some(out_bps)) = (s.in_bps, s.out_bps) else {
            continue;
        };
        if s.metrics.if_oper_status != 1 {
            continue;
        }
        let m = &s.metrics;
        sqlx::query(
            "INSERT OR REPLACE INTO snmp_interface_history (target_id, if_index, observed_at, in_bps, \
             out_bps, in_octets, out_octets, in_errors, out_errors) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(target_id)
        .bind(i64::from(m.if_index))
        .bind(ts(now))
        .bind(in_bps)
        .bind(out_bps)
        .bind(int(m.if_in_octets))
        .bind(int(m.if_out_octets))
        .bind(int(m.if_in_errors))
        .bind(int(m.if_out_errors))
        .execute(&mut *tx)
        .await?;
        written += 1;
    }
    tx.commit().await?;
    Ok(written)
}

/// Newest first, optionally bounded by `since`/`until`; returns (rows, total matching).
pub async fn list_history(
    pool: &SqlitePool,
    target_id: &str,
    if_index: i64,
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
    limit: i64,
) -> Result<(Vec<InterfaceHistoryRow>, i64)> {
    let since = since.map(ts);
    let until = until.map(ts);
    let total: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM snmp_interface_history WHERE target_id = ?1 AND if_index = ?2 \
         AND (?3 IS NULL OR observed_at >= ?3) AND (?4 IS NULL OR observed_at <= ?4)",
    )
    .bind(target_id)
    .bind(if_index)
    .bind(&since)
    .bind(&until)
    .fetch_one(pool)
    .await?;
    let rows = sqlx::query_as::<_, InterfaceHistoryRow>(
        "SELECT observed_at, in_bps, out_bps, in_octets, out_octets, in_errors, out_errors \
         FROM snmp_interface_history WHERE target_id = ?1 AND if_index = ?2 \
         AND (?3 IS NULL OR observed_at >= ?3) AND (?4 IS NULL OR observed_at <= ?4) \
         ORDER BY observed_at DESC LIMIT ?5",
    )
    .bind(target_id)
    .bind(if_index)
    .bind(&since)
    .bind(&until)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok((rows, total))
}

/// Deletes history older than `retention_days`.
pub async fn prune_history(
    pool: &SqlitePool,
    retention_days: u32,
    now: DateTime<Utc>,
) -> Result<u64> {
    let cutoff = now - chrono::Duration::days(i64::from(retention_days));
    Ok(
        sqlx::query("DELETE FROM snmp_interface_history WHERE observed_at < ?")
            .bind(ts(cutoff))
            .execute(pool)
            .await?
            .rows_affected(),
    )
}
