//! Capacity trend of SNMP device CPU and memory (Objective 14), from `snmp_device_history`:
//! the model of the interfaces (hourly averages, least squares, time to a threshold with a
//! 95 % interval from the slope's standard error).

use crate::capacity_interfaces::{assess, Assessment};
use anyhow::Result;
use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use sqlx::SqlitePool;
use std::collections::BTreeMap;

const SECS_PER_DAY: f64 = 86_400.0;

/// Saturation thresholds (percent). The defaults are those of the roadmap: CPU 80 %, memory 85 %.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Thresholds {
    pub cpu_pct: f64,
    pub memory_pct: f64,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            cpu_pct: 80.0,
            memory_pct: 85.0,
        }
    }
}

/// One resource of one device.
#[derive(Debug, Clone, Serialize)]
pub struct ResourceCapacity {
    /// `cpu` (load percent) or `memory` (used percent of total)
    pub resource: &'static str,
    pub threshold_pct: f64,
    #[serde(flatten)]
    pub assessment: Assessment,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeviceCapacity {
    pub target_id: String,
    pub device_name: Option<String>,
    pub resources: Vec<ResourceCapacity>,
}

#[derive(sqlx::FromRow)]
struct Bucket {
    target_id: String,
    hour: i64,
    cpu: Option<f64>,
    memory: Option<f64>,
    sys_name: Option<String>,
}

type Points = Vec<(f64, f64)>;

pub async fn device_capacity(
    pool: &SqlitePool,
    now: DateTime<Utc>,
    window: Duration,
    thresholds: Thresholds,
    target_id: Option<&str>,
) -> Result<Vec<DeviceCapacity>> {
    let since = (now - window).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let rows = sqlx::query_as::<_, Bucket>(
        "SELECT h.target_id, CAST(strftime('%s', h.observed_at) AS INTEGER) / 3600 AS hour, \
                AVG(h.cpu_load_percent) AS cpu, \
                AVG(CASE WHEN h.memory_total_bytes > 0 \
                    THEN 100.0 * h.memory_used_bytes / h.memory_total_bytes END) AS memory, \
                d.sys_name \
         FROM snmp_device_history h LEFT JOIN snmp_devices d ON d.target_id = h.target_id \
         WHERE h.observed_at >= ?1 AND (?2 IS NULL OR h.target_id = ?2) \
         GROUP BY h.target_id, hour ORDER BY h.target_id, hour",
    )
    .bind(&since)
    .bind(target_id)
    .fetch_all(pool)
    .await?;

    let origin = now.timestamp() as f64;
    let mut devices: BTreeMap<String, (Points, Points, Option<String>)> = BTreeMap::new();
    for b in rows {
        let day = (b.hour as f64 * 3600.0 - origin) / SECS_PER_DAY; // <= 0: days before now
        let entry = devices
            .entry(b.target_id)
            .or_insert_with(|| (Vec::new(), Vec::new(), b.sys_name.clone()));
        if let Some(cpu) = b.cpu {
            entry.0.push((day, cpu));
        }
        if let Some(memory) = b.memory {
            entry.1.push((day, memory));
        }
    }

    let mut out: Vec<DeviceCapacity> = devices
        .into_iter()
        .map(|(target_id, (cpu, memory, device_name))| {
            let resources = [
                ("cpu", cpu, thresholds.cpu_pct),
                ("memory", memory, thresholds.memory_pct),
            ]
            .into_iter()
            .filter(|(_, points, _)| !points.is_empty())
            .map(|(resource, points, threshold_pct)| ResourceCapacity {
                resource,
                threshold_pct,
                assessment: assess(&points, threshold_pct),
            })
            .collect();
            DeviceCapacity {
                target_id,
                device_name,
                resources,
            }
        })
        .collect();
    // Most constrained first, as for interfaces
    let key = |d: &DeviceCapacity| {
        d.resources
            .iter()
            .map(|r| r.assessment.urgency())
            .fold(f64::MAX, f64::min)
    };
    out.sort_by(|a, b| key(a).total_cmp(&key(b)));
    Ok(out)
}
