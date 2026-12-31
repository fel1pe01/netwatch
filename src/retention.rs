//! What is deleted because it is old: the `retention_prune` job.

use crate::config::Config;
use crate::multisite::CollectorConfig;
use crate::scheduler::all_of;
use crate::storage::{prune_absent_inventory, prune_old_data};
use crate::{
    anomaly, capture, flows, incidents, multisite, neighbor_store, silences, snmp_store, snmp_traps,
};
use anyhow::{Context, Result};
use chrono::{DateTime, Duration, Utc};
use sqlx::SqlitePool;

/// For how many days each thing is kept.
pub struct Retention {
    check_results: u32,
    events: u32,
    incidents: u32,
    inventory: u32,
    flows: u32,
    snmp: u32,
    /// The averages of its hours
    trends: Duration,
    traps: u32,
    collector: CollectorConfig,
}

impl Retention {
    pub fn new(config: &Config) -> Self {
        let scheduler = &config.scheduler;
        Self {
            check_results: scheduler.check_results_retention_days.unwrap_or(30),
            events: scheduler.events_retention_days.unwrap_or(90),
            incidents: scheduler.incidents_retention_days.unwrap_or(90),
            inventory: scheduler.inventory_retention_days.unwrap_or(30),
            flows: config.flows.retention_days,
            snmp: config.snmp.history_retention_days,
            trends: config.capacity.looks_back(),
            traps: config.snmp.traps.retention_days,
            collector: config.collector.clone(),
        }
    }

    /// Deletes what is older. What cannot be deleted does not stop the rest.
    pub async fn prune(&self, pool: &SqlitePool, now: DateTime<Utc>) -> Result<()> {
        // An objective leaves out the planned work of all the results that there are
        let silences_days = self.incidents.max(self.check_results);

        let results = prune_old_data(pool, self.check_results, self.events);
        let incidents = incidents::prune(pool, now, self.incidents);
        let silences = silences::prune(pool, now, silences_days);
        let inventory = prune_absent_inventory(pool, self.inventory);
        let neighbors = neighbor_store::prune(pool, now, self.inventory);
        let remote = multisite::prune(pool, &self.collector, now);
        let flows = flows::prune(pool, now, self.flows, self.events);
        let snmp = snmp_store::prune_history(pool, now, self.snmp, self.trends);
        let traps = snmp_traps::prune(pool, now, self.traps);
        let anomalies = anomaly::prune(pool, now, self.events);
        let captures = capture::prune(pool, now, self.events);
        all_of([
            results.await.map(drop).context("results and events"),
            incidents.await.map(drop).context("incidents"),
            silences.await.map(drop).context("silences"),
            inventory.await.map(drop).context("absent inventory"),
            neighbors.await.map(drop).context("neighbours"),
            remote.await.map(drop).context("remote results"),
            flows.await.map(drop).context("flow records"),
            snmp.await.map(drop).context("SNMP history"),
            traps.await.map(drop).context("SNMP notifications"),
            anomalies.await.map(drop).context("anomalies"),
            captures.await.map(drop).context("captures"),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Storage;
    use sqlx::AssertSqlSafe;

    /// With more rows the longer netwatch runs.
    const GROW: [&str; 19] = [
        "anomalies",
        "captures",
        "check_results",
        "events_v2",
        "flow_findings",
        "flow_stats",
        "incident_causes",
        "incidents",
        "interfaces",
        "neighbors",
        "remote_check_results",
        "remote_events",
        "routes",
        "silences",
        "snmp_device_history",
        "snmp_device_hours",
        "snmp_interface_history",
        "snmp_interface_hours",
        "snmp_traps",
    ];

    /// With a row for each thing that there is, or with a limit of their own.
    const DO_NOT: [&str; 23] = [
        "_sqlx_migrations",
        "agent_topology",
        "agents",
        "capacity_watch",
        "deferred_alerts",
        "devices",
        "inventory_findings",
        "networks",
        "pending_notices",
        "services",
        "sites",
        "snmp_devices",
        "snmp_engine",
        "snmp_interfaces",
        "snmp_lldp_neighbors",
        "snmp_vlans",
        "topology_edges",
        "topology_nodes",
        "topology_snapshots",
        "upstream_outbox",
        // Of the first version: nobody writes in them
        "events",
        "observations",
        "vlans",
    ];

    async fn database() -> (SqlitePool, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.sqlite");
        let storage = Storage::connect(path.to_str().unwrap()).await.unwrap();
        (storage.pool, dir)
    }

    /// A row of that moment, of something that is over.
    async fn insert(pool: &SqlitePool, table: &str, id: &str, at: DateTime<Utc>) {
        let columns: Vec<(String, String, bool)> = sqlx::query_as(
            "SELECT name, type, (\"notnull\" OR pk > 0) AND dflt_value IS NULL \
             FROM pragma_table_info(?)",
        )
        .bind(table)
        .fetch_all(pool)
        .await
        .unwrap();
        let at = at.to_rfc3339();
        let (mut names, mut values) = (Vec::new(), Vec::new());
        for (name, kind, needed) in columns {
            let dated = ["_at", "_ts", "_seen"]
                .iter()
                .any(|end| name.ends_with(end));
            let value = match (table, name.as_str(), kind.as_str()) {
                ("incidents", "state", _) => "'closed'".into(),
                ("captures", "state", _) => "'deleted'".into(),
                ("silences", "entity_id", _) => "'x'".into(),
                (_, "id", "INTEGER") => continue,
                (_, "hour", _) => format!("unixepoch('{at}') / 3600"),
                (.., "INTEGER") if dated => format!("unixepoch('{at}')"),
                _ if dated => format!("'{at}'"),
                _ if !needed => continue,
                (.., "TEXT") => format!("'{id}'"),
                _ => "0".to_string(),
            };
            names.push(name);
            values.push(value);
        }
        let (names, values) = (names.join(", "), values.join(", "));
        let insert = format!("INSERT INTO {table} ({names}) VALUES ({values})");
        sqlx::query(AssertSqlSafe(insert.clone()))
            .execute(pool)
            .await
            .unwrap_or_else(|e| panic!("{insert}: {e}"));
    }

    async fn count(pool: &SqlitePool, table: &str) -> i64 {
        let count = AssertSqlSafe(format!("SELECT COUNT(*) FROM {table}"));
        sqlx::query_scalar(count).fetch_one(pool).await.unwrap()
    }

    #[tokio::test]
    async fn what_is_old_goes_from_every_table_that_grows() {
        let (pool, _dir) = database().await;
        let now = Utc::now();
        for id in ["old", "new"] {
            insert(&pool, "devices", id, now).await;
        }
        for table in GROW {
            insert(&pool, table, "old", now - Duration::days(1000)).await;
            insert(&pool, table, "new", now).await;
            assert_eq!(count(&pool, table).await, 2, "{table}");
        }
        let retention = Retention::new(&Config::default());
        retention.prune(&pool, now).await.unwrap();
        for table in GROW {
            assert_eq!(count(&pool, table).await, 1, "{table}");
        }
    }

    /// Whoever adds a table says here which one it is of the two.
    #[tokio::test]
    async fn no_table_grows_without_anybody_knowing() {
        let (pool, _dir) = database().await;
        let tables: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master \
             WHERE type = 'table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY name",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        let mut known = [GROW.as_slice(), DO_NOT.as_slice()].concat();
        known.sort_unstable();
        assert_eq!(tables, known);
    }

    /// The SLO of a long period needs the planned work of all of it.
    #[tokio::test]
    async fn a_silence_stays_as_long_as_the_results_of_its_time() {
        for (results, kept) in [(30, 0), (400, 1)] {
            let (pool, _dir) = database().await;
            let now = Utc::now();
            insert(&pool, "silences", "work", now - Duration::days(200)).await;
            let mut config = Config::default();
            config.scheduler.check_results_retention_days = Some(results);
            Retention::new(&config).prune(&pool, now).await.unwrap();
            assert_eq!(count(&pool, "silences").await, kept, "{results}");
        }
    }
}
