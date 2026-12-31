//! Interface traffic ranking from SNMP history (Objective 6, SNMP-based part): average, peak,
//! 95th percentile and consumed volume per interface over a window. No flow or payload data is
//! involved.

use anyhow::Result;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde::Serialize;
use sqlx::{AssertSqlSafe, SqlitePool};
use std::collections::BTreeMap;

/// Rows read per query; beyond this the result is flagged as truncated.
pub const MAX_ROWS: i64 = 200_000;
/// A gap between two samples longer than this is not extrapolated into the volume.
const MAX_GAP: Duration = Duration::hours(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortBy {
    Avg,
    Peak,
    P95,
    Volume,
}

impl std::str::FromStr for SortBy {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        match s {
            "avg_bps" => Ok(Self::Avg),
            "peak_bps" => Ok(Self::Peak),
            "p95_bps" => Ok(Self::P95),
            "volume" => Ok(Self::Volume),
            _ => Err(()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    In,
    Out,
    Total,
}

impl std::str::FromStr for Direction {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        match s {
            "in" => Ok(Self::In),
            "out" => Ok(Self::Out),
            "total" => Ok(Self::Total),
            _ => Err(()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct Stats {
    pub avg_bps: f64,
    pub peak_bps: f64,
    pub p95_bps: f64,
    /// Estimated bytes transferred: each sample's rate held until the next sample
    pub volume_bytes: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct InterfaceTraffic {
    pub target_id: String,
    pub device_name: Option<String>,
    pub if_index: i64,
    pub if_name: Option<String>,
    pub if_descr: Option<String>,
    pub speed_bps: Option<i64>,
    pub samples: usize,
    pub first_sample_at: String,
    pub last_sample_at: String,
    pub inbound: Stats,
    pub outbound: Stats,
    pub total: Stats,
    /// Average of the busier direction over the interface speed, when the speed is known
    pub avg_utilization_pct: Option<f64>,
}

#[derive(sqlx::FromRow)]
struct Row {
    target_id: String,
    if_index: i64,
    observed_at: String,
    in_bps: f64,
    out_bps: f64,
    if_name: Option<String>,
    if_descr: Option<String>,
    speed_bps: Option<i64>,
    sys_name: Option<String>,
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((p / 100.0) * (sorted.len() - 1) as f64).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

/// `points` are `(time, bps)` in ascending time order.
fn stats(points: &[(DateTime<Utc>, f64)]) -> Stats {
    if points.is_empty() {
        return Stats::default();
    }
    let mut values: Vec<f64> = points.iter().map(|p| p.1).collect();
    let avg_bps = values.iter().sum::<f64>() / values.len() as f64;
    let peak_bps = values.iter().cloned().fold(0.0, f64::max);
    values.sort_by(|a, b| a.total_cmp(b));
    let volume_bits: f64 = points
        .windows(2)
        .map(|w| {
            let dt = (w[1].0 - w[0].0).min(MAX_GAP);
            w[0].1 * dt.num_milliseconds() as f64 / 1000.0
        })
        .sum();
    Stats {
        avg_bps,
        peak_bps,
        p95_bps: percentile(&values, 95.0),
        volume_bytes: volume_bits / 8.0,
    }
}

fn key(t: &InterfaceTraffic, by: SortBy, dir: Direction) -> f64 {
    let s = match dir {
        Direction::In => &t.inbound,
        Direction::Out => &t.outbound,
        Direction::Total => &t.total,
    };
    match by {
        SortBy::Avg => s.avg_bps,
        SortBy::Peak => s.peak_bps,
        SortBy::P95 => s.p95_bps,
        SortBy::Volume => s.volume_bytes,
    }
}

/// Ranks interfaces by traffic over `[now - window, now]`. Returns the top `limit` and whether
/// the data was truncated at [`MAX_ROWS`].
pub async fn top_interfaces(
    pool: &SqlitePool,
    now: DateTime<Utc>,
    window: Duration,
    target_id: Option<&str>,
    by: SortBy,
    direction: Direction,
    limit: usize,
) -> Result<(Vec<InterfaceTraffic>, bool)> {
    let since = (now - window).to_rfc3339_opts(SecondsFormat::Millis, true);
    // On its own, SQLite reads the whole history, which is in this order. To look for the rows of
    // the last hour and sort them takes a tenth of the time, but twice as long for those of a week
    let newest = match window <= Duration::days(1) {
        true => "INDEXED BY idx_snmp_history_observed",
        false => "",
    };
    let rows = sqlx::query_as::<_, Row>(AssertSqlSafe(format!(
        "SELECT h.target_id, h.if_index, h.observed_at, h.in_bps, h.out_bps, \
                i.if_name, i.if_descr, i.speed_bps, d.sys_name \
         FROM snmp_interface_history h {newest} \
         LEFT JOIN snmp_interfaces i ON i.target_id = h.target_id AND i.if_index = h.if_index \
         LEFT JOIN snmp_devices d ON d.target_id = h.target_id \
         WHERE h.observed_at >= ?1 AND (?2 IS NULL OR h.target_id = ?2) \
         ORDER BY h.target_id, h.if_index, h.observed_at LIMIT ?3"
    )))
    .bind(&since)
    .bind(target_id)
    .bind(MAX_ROWS + 1)
    .fetch_all(pool)
    .await?;
    let truncated = rows.len() as i64 > MAX_ROWS;

    type Series = Vec<(DateTime<Utc>, f64)>;
    let mut groups: BTreeMap<(String, i64), (Row, Series, Series, Series)> = BTreeMap::new();
    for row in rows.into_iter().take(MAX_ROWS as usize) {
        let Ok(at) = row.observed_at.parse::<DateTime<Utc>>() else {
            continue;
        };
        let (i, o) = (row.in_bps, row.out_bps);
        let entry = groups
            .entry((row.target_id.clone(), row.if_index))
            .or_insert_with(|| (clone_meta(&row), Vec::new(), Vec::new(), Vec::new()));
        entry.1.push((at, i));
        entry.2.push((at, o));
        entry.3.push((at, i + o));
    }

    let mut out: Vec<InterfaceTraffic> = groups
        .into_values()
        .map(|(meta, ins, outs, totals)| {
            let (inbound, outbound, total) = (stats(&ins), stats(&outs), stats(&totals));
            let busiest = inbound.avg_bps.max(outbound.avg_bps);
            InterfaceTraffic {
                target_id: meta.target_id,
                device_name: meta.sys_name,
                if_index: meta.if_index,
                if_name: meta.if_name,
                if_descr: meta.if_descr,
                speed_bps: meta.speed_bps,
                samples: ins.len(),
                first_sample_at: ins[0].0.to_rfc3339_opts(SecondsFormat::Secs, true),
                last_sample_at: ins[ins.len() - 1]
                    .0
                    .to_rfc3339_opts(SecondsFormat::Secs, true),
                avg_utilization_pct: meta
                    .speed_bps
                    .filter(|s| *s > 0)
                    .map(|s| busiest / s as f64 * 100.0),
                inbound,
                outbound,
                total,
            }
        })
        .collect();
    out.sort_by(|a, b| key(b, by, direction).total_cmp(&key(a, by, direction)));
    out.truncate(limit);
    Ok((out, truncated))
}

fn clone_meta(r: &Row) -> Row {
    Row {
        target_id: r.target_id.clone(),
        if_index: r.if_index,
        observed_at: String::new(),
        in_bps: 0.0,
        out_bps: 0.0,
        if_name: r.if_name.clone(),
        if_descr: r.if_descr.clone(),
        speed_bps: r.speed_bps,
        sys_name: r.sys_name.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pts(values: &[(i64, f64)]) -> Vec<(DateTime<Utc>, f64)> {
        let t0 = DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap();
        values
            .iter()
            .map(|(s, v)| (t0 + Duration::seconds(*s), *v))
            .collect()
    }

    #[test]
    fn stats_avg_peak_p95_and_volume() {
        // 100 samples 1 s apart: 99 at 1000 bps and one 10_000 bps spike at the end
        let mut v: Vec<(i64, f64)> = (0..99).map(|i| (i, 1000.0)).collect();
        v.push((99, 10_000.0));
        let s = stats(&pts(&v));
        assert!((s.avg_bps - 1090.0).abs() < 1e-9);
        assert_eq!(s.peak_bps, 10_000.0);
        assert_eq!(s.p95_bps, 1000.0); // the spike is above the 95th percentile
                                       // each rate is held until the next sample: 99 s * 1000 bit / 8
        assert!((s.volume_bytes - 99.0 * 1000.0 / 8.0).abs() < 1e-9);
    }

    #[test]
    fn long_gaps_are_not_extrapolated() {
        let s = stats(&pts(&[(0, 8000.0), (10 * 3600, 8000.0)]));
        // only MAX_GAP (1 h) counts: 3600 s * 8000 bit / 8
        assert!((s.volume_bytes - 3_600_000.0).abs() < 1e-6);
    }

    #[test]
    fn empty_and_single_sample() {
        assert_eq!(stats(&[]), Stats::default());
        let s = stats(&pts(&[(0, 500.0)]));
        assert_eq!((s.avg_bps, s.volume_bytes), (500.0, 0.0));
    }
}
