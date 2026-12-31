//! Persistence and queries for SNMP poll results (`snmp_devices`, `snmp_interfaces`,
//! `snmp_vlans`, `snmp_lldp_neighbors`).

use crate::snmp::{
    vendor_from_object_id, HostResources, InterfaceMetrics, Lldp, SnmpPoll, SnmpTarget, VlanInfo,
};
use crate::storage::prune_in_batches;
use anyhow::Result;
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Serialize;
use sqlx::{SqliteConnection, SqlitePool};
use std::collections::HashMap;

fn ts(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// The hour of the averages: since 1970, in UTC.
pub(crate) fn hour_of(dt: DateTime<Utc>) -> i64 {
    dt.timestamp().div_euclid(3600)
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
    /// From ENTITY-MIB, like the serial number and the software version
    pub model: Option<String>,
    pub serial_number: Option<String>,
    pub software_version: Option<String>,
    pub sys_location: Option<String>,
    pub sys_contact: Option<String>,
    pub sys_up_time_ticks: Option<i64>,
    pub cpu_load_percent: Option<f64>,
    pub memory_total_bytes: Option<i64>,
    pub memory_used_bytes: Option<i64>,
    pub site: Option<String>,
    pub device_type: Option<String>,
    #[sqlx(rename = "tags")]
    #[serde(skip)]
    pub tags_json: String,
    #[sqlx(skip)]
    pub tags: Vec<String>,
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
    /// Port VLAN id (Q-BRIDGE-MIB `dot1qPvid`), when the device reports one
    pub pvid: Option<i64>,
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
    target: &SnmpTarget,
    address: &str,
    poll: &SnmpPoll,
    interfaces: &[InterfaceSample],
    now: DateTime<Utc>,
) -> Result<()> {
    let target_id = target.id.as_str();
    let system = &poll.system;
    let tags = serde_json::to_string(&target.tags)?;
    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO snmp_devices (target_id, address, sys_name, sys_descr, sys_object_id, vendor, \
         sys_location, sys_contact, sys_up_time_ticks, cpu_load_percent, memory_total_bytes, \
         memory_used_bytes, site, device_type, tags, interface_count, interfaces_truncated, \
         last_polled_at, last_success_at, last_error) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL) \
         ON CONFLICT(target_id) DO UPDATE SET address = excluded.address, \
         sys_name = excluded.sys_name, sys_descr = excluded.sys_descr, \
         sys_object_id = excluded.sys_object_id, vendor = excluded.vendor, \
         sys_location = excluded.sys_location, sys_contact = excluded.sys_contact, \
         sys_up_time_ticks = excluded.sys_up_time_ticks, \
         cpu_load_percent = excluded.cpu_load_percent, \
         memory_total_bytes = excluded.memory_total_bytes, \
         memory_used_bytes = excluded.memory_used_bytes, site = excluded.site, \
         device_type = excluded.device_type, tags = excluded.tags, \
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
    .bind(poll.host.cpu_load_percent)
    .bind(poll.host.memory_total_bytes.map(int))
    .bind(poll.host.memory_used_bytes.map(int))
    .bind(&target.site)
    .bind(&target.device_type)
    .bind(tags)
    .bind(interfaces.len() as i64)
    .bind(poll.interfaces_truncated)
    .bind(ts(now))
    .bind(ts(now))
    .execute(&mut *tx)
    .await?;
    if let Some(hardware) = &poll.hardware {
        sqlx::query(
            "UPDATE snmp_devices SET model = ?, serial_number = ?, software_version = ? \
             WHERE target_id = ?",
        )
        .bind(&hardware.model)
        .bind(&hardware.serial_number)
        .bind(&hardware.software_version)
        .bind(target_id)
        .execute(&mut *tx)
        .await?;
    }

    // Inventory: make the device visible in /api/v1/devices. A device already discovered with
    // the same IP is updated instead of duplicated (the IP is the unique key there).
    let ip = target.address.to_string();
    let id = format!("snmp:{target_id}");
    // The address of a target can be changed in the configuration, and its id is still the same.
    // If a device was already known with the new one, it is that one, and nobody has the old one
    sqlx::query(
        "UPDATE devices \
         SET ip = CASE WHEN EXISTS (SELECT 1 FROM devices WHERE ip = ?2) THEN NULL ELSE ?2 END \
         WHERE id = ?1 AND ip IS NOT ?2",
    )
    .bind(&id)
    .bind(&ip)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO devices (id, hostname, ip, device_type, source, confidence, observed_at, \
         created_at, updated_at, last_seen) VALUES (?, ?, ?, ?, 'snmp', 'high', ?, ?, ?, ?) \
         ON CONFLICT(ip) WHERE ip IS NOT NULL DO UPDATE SET \
         hostname = COALESCE(excluded.hostname, devices.hostname), \
         device_type = COALESCE(excluded.device_type, devices.device_type), \
         observed_at = excluded.observed_at, updated_at = excluded.updated_at, \
         last_seen = excluded.last_seen",
    )
    .bind(&id)
    .bind(system.sys_name.as_deref().or(Some(target_id)))
    .bind(&ip)
    .bind(target.device_type.as_deref().unwrap_or("network_device"))
    .bind(ts(now))
    .bind(ts(now))
    .bind(ts(now))
    .bind(ts(now))
    .execute(&mut *tx)
    .await?;

    // The VLAN of each port, if it could not be read this time
    let known_pvids: Vec<(i64, i64)> = match &poll.vlans {
        Some(_) => Vec::new(),
        None => {
            sqlx::query_as(
                "SELECT if_index, pvid FROM snmp_interfaces \
                 WHERE target_id = ? AND pvid IS NOT NULL",
            )
            .bind(target_id)
            .fetch_all(&mut *tx)
            .await?
        }
    };
    let known_pvids: HashMap<i64, i64> = known_pvids.into_iter().collect();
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
             out_errors, in_discards, out_discards, in_bps, out_bps, observed_at, pvid) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(target_id)
        .bind(i64::from(m.if_index))
        .bind(&m.if_name)
        .bind(&m.if_descr)
        .bind(i64::from(m.if_type))
        .bind(i64::from(m.if_mtu))
        .bind(int(m.speed_bps()))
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
        .bind(match known_pvids.get(&i64::from(m.if_index)) {
            Some(known) => Some(*known),
            None => m.pvid.map(i64::from),
        })
        .execute(&mut *tx)
        .await?;
    }

    if let Some(vlans) = &poll.vlans {
        replace_vlans(&mut tx, target_id, vlans, now).await?;
    }
    if let Some(lldp) = &poll.lldp {
        replace_lldp(&mut tx, target_id, lldp).await?;
    }
    tx.commit().await?;
    Ok(())
}

async fn replace_vlans(
    connection: &mut SqliteConnection,
    target_id: &str,
    vlans: &[VlanInfo],
    now: DateTime<Utc>,
) -> Result<()> {
    sqlx::query("DELETE FROM snmp_vlans WHERE target_id = ?")
        .bind(target_id)
        .execute(&mut *connection)
        .await?;
    for vlan in vlans {
        sqlx::query(
            "INSERT INTO snmp_vlans (target_id, vlan_id, name, egress_if_indexes, \
             untagged_if_indexes, observed_at) VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(target_id)
        .bind(i64::from(vlan.vlan_id))
        .bind(&vlan.name)
        .bind(serde_json::to_string(&vlan.egress_if_indexes)?)
        .bind(serde_json::to_string(&vlan.untagged_if_indexes)?)
        .bind(ts(now))
        .execute(&mut *connection)
        .await?;
    }
    Ok(())
}

async fn replace_lldp(
    connection: &mut SqliteConnection,
    target_id: &str,
    lldp: &Lldp,
) -> Result<()> {
    sqlx::query("UPDATE snmp_devices SET lldp_chassis_id = ? WHERE target_id = ?")
        .bind(&lldp.chassis_id)
        .bind(target_id)
        .execute(&mut *connection)
        .await?;
    sqlx::query("DELETE FROM snmp_lldp_neighbors WHERE target_id = ?")
        .bind(target_id)
        .execute(&mut *connection)
        .await?;
    for n in &lldp.neighbors {
        sqlx::query(
            "INSERT INTO snmp_lldp_neighbors (target_id, local_port_num, remote_index, \
             local_if_index, local_port, chassis_id, port_id, port_descr, sys_name, sys_descr, \
             observed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(target_id)
        .bind(i64::from(n.local_port_num))
        .bind(i64::from(n.remote_index))
        .bind(n.local_if_index.map(i64::from))
        .bind(&n.local_port)
        .bind(&n.chassis_id)
        .bind(&n.port_id)
        .bind(&n.port_descr)
        .bind(&n.sys_name)
        .bind(&n.sys_descr)
        .bind(ts(lldp.observed_at))
        .execute(&mut *connection)
        .await?;
    }
    Ok(())
}

/// What is at the other end of a port of an SNMP device, as the device says (LLDP-MIB).
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct LldpNeighborRow {
    pub target_id: String,
    pub local_port_num: i64,
    pub remote_index: i64,
    pub local_if_index: Option<i64>,
    pub local_port: String,
    /// `None` for viewers when it is a MAC address, like the id of the port
    pub chassis_id: Option<String>,
    pub port_id: Option<String>,
    pub port_descr: Option<String>,
    pub sys_name: Option<String>,
    pub sys_descr: Option<String>,
    pub observed_at: String,
}

/// Ordered by device and port; returns (rows, total matching).
pub async fn list_lldp_neighbors(
    pool: &SqlitePool,
    target_id: Option<&str>,
    limit: i64,
    offset: i64,
) -> Result<(Vec<LldpNeighborRow>, i64)> {
    let total: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM snmp_lldp_neighbors WHERE (?1 IS NULL OR target_id = ?1)",
    )
    .bind(target_id)
    .fetch_one(pool)
    .await?;
    let rows = sqlx::query_as(
        "SELECT * FROM snmp_lldp_neighbors WHERE (?1 IS NULL OR target_id = ?1) \
         ORDER BY target_id, local_port_num, remote_index LIMIT ?2 OFFSET ?3",
    )
    .bind(target_id)
    .bind(limit)
    .bind(offset)
    .fetch_all(pool)
    .await?;
    Ok((rows, total))
}

/// A VLAN as one device reports it, with the interfaces whose PVID is that VLAN.
#[derive(Debug, Clone, Serialize)]
pub struct SnmpVlanRow {
    pub target_id: String,
    pub vlan_id: u16,
    pub name: String,
    pub egress_if_indexes: Vec<u32>,
    pub untagged_if_indexes: Vec<u32>,
    pub pvid_if_indexes: Vec<u32>,
    pub observed_at: String,
}

/// Every VLAN of every device, ordered by VLAN id then target.
pub async fn list_vlans(pool: &SqlitePool) -> Result<Vec<SnmpVlanRow>> {
    let rows: Vec<(String, i64, String, String, String, String)> = sqlx::query_as(
        "SELECT target_id, vlan_id, name, egress_if_indexes, untagged_if_indexes, observed_at \
         FROM snmp_vlans ORDER BY vlan_id, target_id",
    )
    .fetch_all(pool)
    .await?;
    let pvids: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT target_id, pvid, if_index FROM snmp_interfaces WHERE pvid IS NOT NULL \
         ORDER BY target_id, pvid, if_index",
    )
    .fetch_all(pool)
    .await?;
    let ports = |json: &str| serde_json::from_str::<Vec<u32>>(json).unwrap_or_default();
    Ok(rows
        .into_iter()
        .filter_map(
            |(target_id, vlan_id, name, egress, untagged, observed_at)| {
                let vlan_id = u16::try_from(vlan_id).ok()?;
                let pvid_if_indexes = pvids
                    .iter()
                    .filter(|(t, pvid, _)| *t == target_id && *pvid == i64::from(vlan_id))
                    .filter_map(|(_, _, if_index)| u32::try_from(*if_index).ok())
                    .collect();
                Some(SnmpVlanRow {
                    egress_if_indexes: ports(&egress),
                    untagged_if_indexes: ports(&untagged),
                    pvid_if_indexes,
                    target_id,
                    vlan_id,
                    name,
                    observed_at,
                })
            },
        )
        .collect())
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

pub async fn list_devices(
    pool: &SqlitePool,
    site: Option<&str>,
    tag: Option<&str>,
) -> Result<Vec<SnmpDeviceRow>> {
    let rows = sqlx::query_as::<_, SnmpDeviceRow>("SELECT * FROM snmp_devices ORDER BY target_id")
        .fetch_all(pool)
        .await?;
    Ok(rows
        .into_iter()
        .map(|mut r| {
            r.tags = serde_json::from_str(&r.tags_json).unwrap_or_default();
            r
        })
        .filter(|r| site.is_none_or(|s| r.site.as_deref() == Some(s)))
        .filter(|r| tag.is_none_or(|t| r.tags.iter().any(|x| x == t)))
        .collect())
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
        let mut tx = pool.begin().await?;
        for delete in [
            "DELETE FROM snmp_interfaces WHERE target_id = ?",
            "DELETE FROM snmp_interface_history WHERE target_id = ?",
            "DELETE FROM snmp_interface_hours WHERE target_id = ?",
            "DELETE FROM snmp_vlans WHERE target_id = ?",
            "DELETE FROM snmp_lldp_neighbors WHERE target_id = ?",
            "DELETE FROM snmp_device_history WHERE target_id = ?",
            "DELETE FROM snmp_device_hours WHERE target_id = ?",
            "DELETE FROM snmp_devices WHERE target_id = ?",
        ] {
            sqlx::query(delete).bind(&id).execute(&mut *tx).await?;
        }
        tx.commit().await?;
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

/// Appends one history point per interface that is operationally up and has a computed rate, and
/// adds it to its hour, which is what the trends look at. Returns the number of points written.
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
        sqlx::query(
            "INSERT INTO snmp_interface_hours (target_id, if_index, hour, busier_bps, samples) \
             VALUES (?, ?, ?, ?, 1) ON CONFLICT DO UPDATE SET \
             busier_bps = busier_bps + excluded.busier_bps, samples = samples + excluded.samples",
        )
        .bind(target_id)
        .bind(i64::from(m.if_index))
        .bind(hour_of(now))
        .bind(in_bps.max(out_bps))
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

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct DeviceHistoryRow {
    pub observed_at: String,
    pub cpu_load_percent: Option<f64>,
    pub memory_used_bytes: Option<i64>,
    pub memory_total_bytes: Option<i64>,
}

/// Appends a CPU/memory point of a device, and adds it to its hour; nothing when it reports
/// neither.
pub async fn record_device_history(
    pool: &SqlitePool,
    target_id: &str,
    host: &HostResources,
    now: DateTime<Utc>,
) -> Result<bool> {
    if host.cpu_load_percent.is_none() && host.memory_total_bytes.is_none() {
        return Ok(false);
    }
    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT OR REPLACE INTO snmp_device_history (target_id, observed_at, cpu_load_percent, \
         memory_used_bytes, memory_total_bytes) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(target_id)
    .bind(ts(now))
    .bind(host.cpu_load_percent)
    .bind(host.memory_used_bytes.map(int))
    .bind(host.memory_total_bytes.map(int))
    .execute(&mut *tx)
    .await?;
    let total = host.memory_total_bytes.filter(|total| *total > 0);
    let memory = host.memory_used_bytes.zip(total);
    let memory = memory.map(|(used, total)| 100.0 * used as f64 / total as f64);
    sqlx::query(
        "INSERT INTO snmp_device_hours (target_id, hour, cpu_percent, cpu_samples, \
         memory_percent, memory_samples) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO UPDATE SET \
         cpu_percent = cpu_percent + excluded.cpu_percent, \
         cpu_samples = cpu_samples + excluded.cpu_samples, \
         memory_percent = memory_percent + excluded.memory_percent, \
         memory_samples = memory_samples + excluded.memory_samples",
    )
    .bind(target_id)
    .bind(hour_of(now))
    .bind(host.cpu_load_percent.unwrap_or(0.0))
    .bind(i64::from(host.cpu_load_percent.is_some()))
    .bind(memory.unwrap_or(0.0))
    .bind(i64::from(memory.is_some()))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(true)
}

/// CPU/memory points of one device, newest first; returns (rows, total matching).
pub async fn list_device_history(
    pool: &SqlitePool,
    target_id: &str,
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
    limit: i64,
) -> Result<(Vec<DeviceHistoryRow>, i64)> {
    let since = since.map(ts);
    let until = until.map(ts);
    let total: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM snmp_device_history WHERE target_id = ?1 \
         AND (?2 IS NULL OR observed_at >= ?2) AND (?3 IS NULL OR observed_at <= ?3)",
    )
    .bind(target_id)
    .bind(&since)
    .bind(&until)
    .fetch_one(pool)
    .await?;
    let rows = sqlx::query_as::<_, DeviceHistoryRow>(
        "SELECT observed_at, cpu_load_percent, memory_used_bytes, memory_total_bytes \
         FROM snmp_device_history WHERE target_id = ?1 \
         AND (?2 IS NULL OR observed_at >= ?2) AND (?3 IS NULL OR observed_at <= ?3) \
         ORDER BY observed_at DESC LIMIT ?4",
    )
    .bind(target_id)
    .bind(&since)
    .bind(&until)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok((rows, total))
}

/// Deletes the history of interfaces and of devices (CPU and memory) older than `retention_days`,
/// and the averages of the hours that no trend looks at. Returns how many points went.
pub async fn prune_history(
    pool: &SqlitePool,
    now: DateTime<Utc>,
    retention_days: u32,
    trends: chrono::Duration,
) -> Result<u64, sqlx::Error> {
    let before = ts(now - chrono::Duration::days(i64::from(retention_days)));
    let interfaces = prune_in_batches(
        pool,
        "DELETE FROM snmp_interface_history WHERE rowid IN \
         (SELECT rowid FROM snmp_interface_history WHERE observed_at < ?1 \
          ORDER BY observed_at LIMIT ?2)",
        before.clone(),
    )
    .await?;
    let devices = prune_in_batches(
        pool,
        "DELETE FROM snmp_device_history WHERE rowid IN \
         (SELECT rowid FROM snmp_device_history WHERE observed_at < ?1 LIMIT ?2)",
        before,
    )
    .await?;
    for hours in [
        "DELETE FROM snmp_interface_hours WHERE (target_id, if_index, hour) IN \
         (SELECT target_id, if_index, hour FROM snmp_interface_hours WHERE hour < ?1 LIMIT ?2)",
        "DELETE FROM snmp_device_hours WHERE (target_id, hour) IN \
         (SELECT target_id, hour FROM snmp_device_hours WHERE hour < ?1 LIMIT ?2)",
    ] {
        prune_in_batches(pool, hours, hour_of(now - trends)).await?;
    }
    Ok(interfaces + devices)
}
