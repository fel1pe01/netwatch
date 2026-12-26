//! Neighbours of this host (`neighbors`): what its system knew each time it was asked. A full
//! table forgets a host soon, and one with room never does: what counts is when it was last seen.

use crate::discovery::neighbors::{discover_neighbors, Neighbor};
use anyhow::{Context, Result};
use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use sqlx::SqlitePool;

/// Rows kept: whoever is in the network can invent as many neighbours as they like.
const MAX_ROWS: i64 = 10_000;

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct NeighborRow {
    pub id: i64,
    pub interface: String,
    pub address: String,
    pub mac: String,
    /// Who had the address before: another card, or somebody who takes its place
    pub previous_mac: Option<String>,
    pub mac_changed_at: Option<String>,
    pub router: bool,
    pub reachable: bool,
    pub first_seen: String,
    pub last_seen: String,
}

/// Asks the system and stores what it knows.
pub async fn observe(pool: &SqlitePool) -> Result<()> {
    let neighbors = discover_neighbors()
        .await
        .context("the system did not list its neighbours")?;
    record(pool, &neighbors, Utc::now()).await
}

/// Stores what the system knows now. When it does not say how long ago it saw one, the date that
/// is known stays, unless it is new or has another card: then the system has just learnt it.
pub async fn record(pool: &SqlitePool, neighbors: &[Neighbor], now: DateTime<Utc>) -> Result<()> {
    let mut tx = pool.begin().await?;
    sqlx::query("UPDATE neighbors SET reachable = 0 WHERE reachable = 1")
        .execute(&mut *tx)
        .await?;
    for neighbor in neighbors {
        let seen = neighbor.seen_seconds_ago;
        let seen = seen.map(|ago| now - Duration::seconds(ago.into()));
        sqlx::query(
            "INSERT INTO neighbors (interface, address, mac, router, reachable, first_seen, \
                                    last_seen, undated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, ?7) \
             ON CONFLICT(interface, address) DO UPDATE SET \
                 previous_mac = CASE WHEN mac = excluded.mac THEN previous_mac ELSE mac END, \
                 mac_changed_at = CASE WHEN mac = excluded.mac THEN mac_changed_at \
                                       ELSE excluded.last_seen END, \
                 mac = excluded.mac, router = excluded.router, reachable = excluded.reachable, \
                 last_seen = CASE WHEN ?7 IS NULL OR mac <> excluded.mac \
                                  THEN MAX(last_seen, excluded.last_seen) ELSE last_seen END, \
                 undated_at = excluded.undated_at",
        )
        .bind(&neighbor.interface)
        .bind(neighbor.address.to_string())
        .bind(&neighbor.mac)
        .bind(neighbor.router)
        .bind(neighbor.reachable)
        .bind(seen.unwrap_or(now).to_rfc3339())
        .bind(seen.is_none().then(|| now.to_rfc3339()))
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query(
        "DELETE FROM neighbors WHERE id IN \
         (SELECT id FROM neighbors ORDER BY last_seen DESC, first_seen LIMIT -1 OFFSET ?)",
    )
    .bind(MAX_ROWS)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// The neighbours seen since `since`, those known for longest first.
pub async fn seen_since(
    pool: &SqlitePool,
    since: DateTime<Utc>,
    limit: usize,
) -> Result<Vec<NeighborRow>> {
    Ok(sqlx::query_as(
        "SELECT * FROM neighbors WHERE last_seen >= ? \
         ORDER BY first_seen, interface, address LIMIT ?",
    )
    .bind(since.to_rfc3339())
    .bind(i64::try_from(limit)?)
    .fetch_all(pool)
    .await?)
}

#[derive(Debug, Default)]
pub struct NeighborFilter {
    pub interface: Option<String>,
    /// Seen since that moment (`true`) or not (`false`)
    pub present: Option<(bool, DateTime<Utc>)>,
}

/// The last ones seen first; returns (rows, total matching).
pub async fn list(
    pool: &SqlitePool,
    filter: &NeighborFilter,
    limit: i64,
    offset: i64,
) -> Result<(Vec<NeighborRow>, i64)> {
    const MATCHING: &str = "FROM neighbors WHERE (?1 IS NULL OR interface = ?1) \
                            AND (?2 IS NULL OR (last_seen >= ?3) = ?2)";
    let (present, since) = match filter.present {
        Some((present, since)) => (Some(present), Some(since.to_rfc3339())),
        None => (None, None),
    };
    let total = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT COUNT(*) {MATCHING}")))
        .bind(&filter.interface)
        .bind(present)
        .bind(&since)
        .fetch_one(pool)
        .await?;
    let rows = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT * {MATCHING} ORDER BY last_seen DESC, interface, address LIMIT ?4 OFFSET ?5"
    )))
    .bind(&filter.interface)
    .bind(present)
    .bind(&since)
    .bind(limit)
    .bind(offset)
    .fetch_all(pool)
    .await?;
    Ok((rows, total))
}

/// Deletes the neighbours not seen for `retention_days`, unless the system still lists them
/// without a date: the next time they would be new, that is, seen now.
pub async fn prune(pool: &SqlitePool, now: DateTime<Utc>, retention_days: u32) -> Result<u64> {
    let cutoff = now - Duration::days(i64::from(retention_days));
    Ok(sqlx::query(
        "DELETE FROM neighbors \
         WHERE last_seen < ?1 AND (undated_at IS NULL OR undated_at < ?1)",
    )
    .bind(cutoff.to_rfc3339())
    .execute(pool)
    .await?
    .rows_affected())
}
