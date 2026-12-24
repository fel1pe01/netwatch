use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, SqliteConnection, SqlitePool};

use crate::topology::{TopologyEdge, TopologyNode, TopologySnapshot};

#[derive(FromRow)]
struct NodeRow {
    id: String,
    node_type: String,
    label: String,
    properties: String,
    state: String,
    observed_at: String,
    created_at: String,
    updated_at: String,
}

#[derive(FromRow)]
struct EdgeRow {
    id: String,
    source: String,
    target: String,
    edge_type: String,
    provenance: String,
    confidence: f64,
    observed_at: String,
    created_at: String,
    updated_at: String,
}

#[derive(FromRow)]
struct SnapshotRow {
    id: String,
    timestamp: String,
    nodes_json: String,
    edges_json: String,
}

impl SnapshotRow {
    fn parse(self) -> Result<TopologySnapshot> {
        Ok(TopologySnapshot {
            id: self.id,
            timestamp: self.timestamp.parse()?,
            nodes: serde_json::from_str(&self.nodes_json)?,
            edges: serde_json::from_str(&self.edges_json)?,
        })
    }
}

/// A snapshot without its graph.
#[derive(Debug, Clone, Serialize, FromRow)]
pub struct SnapshotSummary {
    pub id: String,
    pub timestamp: String,
    pub nodes: i64,
    pub edges: i64,
}

/// The result of a reconciliation, to store at once.
pub struct GraphChange<'a> {
    pub removed_nodes: &'a [TopologyNode],
    pub removed_edges: &'a [TopologyEdge],
    /// All there are, changed or not
    pub nodes: &'a [TopologyNode],
    pub edges: &'a [TopologyEdge],
}

pub struct TopologyStore {
    pool: SqlitePool,
}

impl TopologyStore {
    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    pub async fn upsert_node(&self, node: &TopologyNode) -> Result<()> {
        put_node(&mut *self.pool.acquire().await?, node).await
    }

    pub async fn upsert_edge(&self, edge: &TopologyEdge) -> Result<()> {
        put_edge(&mut *self.pool.acquire().await?, edge).await
    }

    /// Stores a reconciliation in one transaction: nobody sees half a graph.
    pub async fn apply(&self, change: GraphChange<'_>) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        for edge in change.removed_edges {
            sqlx::query("DELETE FROM topology_edges WHERE id = ?")
                .bind(&edge.id)
                .execute(&mut *tx)
                .await?;
        }
        for node in change.removed_nodes {
            // Its edges go with it (`ON DELETE CASCADE`)
            sqlx::query("DELETE FROM topology_nodes WHERE id = ?")
                .bind(&node.id)
                .execute(&mut *tx)
                .await?;
        }
        for node in change.nodes {
            put_node(&mut tx, node).await?;
        }
        for edge in change.edges {
            put_edge(&mut tx, edge).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn get_node(&self, id: &str) -> Result<Option<TopologyNode>> {
        use sqlx::query_as;

        let row = query_as::<_, NodeRow>("SELECT * FROM topology_nodes WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;

        row.map(|row| self.row_to_node(row)).transpose()
    }

    pub async fn get_edge(&self, source: &str, target: &str) -> Result<Option<TopologyEdge>> {
        use sqlx::query_as;

        let row =
            query_as::<_, EdgeRow>("SELECT * FROM topology_edges WHERE source = ? AND target = ?")
                .bind(source)
                .bind(target)
                .fetch_optional(&self.pool)
                .await?;

        row.map(|row| self.row_to_edge(row)).transpose()
    }

    pub async fn list_nodes(&self) -> Result<Vec<TopologyNode>> {
        use sqlx::query_as;

        let rows = query_as::<_, NodeRow>("SELECT * FROM topology_nodes")
            .fetch_all(&self.pool)
            .await?;

        rows.into_iter().map(|row| self.row_to_node(row)).collect()
    }

    pub async fn list_edges(&self) -> Result<Vec<TopologyEdge>> {
        use sqlx::query_as;

        let rows = query_as::<_, EdgeRow>("SELECT * FROM topology_edges")
            .fetch_all(&self.pool)
            .await?;

        rows.into_iter().map(|row| self.row_to_edge(row)).collect()
    }

    /// The nodes and the edges of the same moment: read apart, there could be an edge whose node
    /// was not there yet.
    pub async fn graph(&self) -> Result<(Vec<TopologyNode>, Vec<TopologyEdge>)> {
        let mut tx = self.pool.begin().await?;
        let nodes: Vec<NodeRow> = sqlx::query_as("SELECT * FROM topology_nodes")
            .fetch_all(&mut *tx)
            .await?;
        let edges: Vec<EdgeRow> = sqlx::query_as("SELECT * FROM topology_edges")
            .fetch_all(&mut *tx)
            .await?;
        let nodes: Result<_> = nodes.into_iter().map(|row| self.row_to_node(row)).collect();
        let edges: Result<_> = edges.into_iter().map(|row| self.row_to_edge(row)).collect();
        Ok((nodes?, edges?))
    }

    /// The graph as it was at some moment, from the snapshots: each one is what there was until
    /// the next. The current one if there is none from before.
    pub async fn graph_at(
        &self,
        at: DateTime<Utc>,
    ) -> Result<(Vec<TopologyNode>, Vec<TopologyEdge>)> {
        let row: Option<SnapshotRow> = sqlx::query_as(
            "SELECT * FROM topology_snapshots WHERE timestamp <= ? \
             ORDER BY timestamp DESC LIMIT 1",
        )
        .bind(at.to_rfc3339())
        .fetch_optional(&self.pool)
        .await?;
        match row {
            Some(row) => {
                let snapshot = row.parse()?;
                Ok((snapshot.nodes, snapshot.edges))
            }
            None => self.graph().await,
        }
    }

    /// Keeps the newest `keep` snapshots (one is written per structural change).
    pub async fn prune_snapshots(&self, keep: u32) -> Result<u64> {
        let deleted = sqlx::query(
            "DELETE FROM topology_snapshots WHERE id NOT IN \
             (SELECT id FROM topology_snapshots ORDER BY timestamp DESC LIMIT ?)",
        )
        .bind(i64::from(keep))
        .execute(&self.pool)
        .await?;
        Ok(deleted.rows_affected())
    }

    pub async fn create_snapshot(&self, snapshot: &TopologySnapshot) -> Result<()> {
        use sqlx::query;

        let nodes_json = serde_json::to_string(&snapshot.nodes)?;
        let edges_json = serde_json::to_string(&snapshot.edges)?;

        query(
            r#"
            INSERT INTO topology_snapshots (id, timestamp, nodes_json, edges_json)
            VALUES (?, ?, ?, ?)
            "#,
        )
        .bind(snapshot.id.clone())
        .bind(snapshot.timestamp.to_rfc3339())
        .bind(&nodes_json)
        .bind(&edges_json)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    pub async fn get_latest_snapshot(&self) -> Result<Option<TopologySnapshot>> {
        let row: Option<SnapshotRow> =
            sqlx::query_as("SELECT * FROM topology_snapshots ORDER BY timestamp DESC LIMIT 1")
                .fetch_optional(&self.pool)
                .await?;
        row.map(SnapshotRow::parse).transpose()
    }

    pub async fn get_snapshot(&self, id: &str) -> Result<Option<TopologySnapshot>> {
        let row: Option<SnapshotRow> =
            sqlx::query_as("SELECT * FROM topology_snapshots WHERE id = ?")
                .bind(id)
                .fetch_optional(&self.pool)
                .await?;
        row.map(SnapshotRow::parse).transpose()
    }

    /// The snapshots kept, newest first, without their graphs; returns (page, total).
    pub async fn list_snapshots(
        &self,
        limit: i64,
        offset: i64,
    ) -> Result<(Vec<SnapshotSummary>, i64)> {
        let total = sqlx::query_scalar("SELECT COUNT(*) FROM topology_snapshots")
            .fetch_one(&self.pool)
            .await?;
        let page = sqlx::query_as(
            "SELECT id, timestamp, json_array_length(nodes_json) AS nodes, \
                    json_array_length(edges_json) AS edges \
             FROM topology_snapshots ORDER BY timestamp DESC LIMIT ? OFFSET ?",
        )
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;
        Ok((page, total))
    }

    pub async fn get_snapshots_since(&self, since: DateTime<Utc>) -> Result<Vec<TopologySnapshot>> {
        let rows: Vec<SnapshotRow> = sqlx::query_as(
            "SELECT * FROM topology_snapshots WHERE timestamp >= ? ORDER BY timestamp ASC",
        )
        .bind(since.to_rfc3339())
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(SnapshotRow::parse).collect()
    }

    fn row_to_node(&self, row: NodeRow) -> Result<TopologyNode> {
        use crate::topology::{NodeState, TopologyNodeType};

        // Every type round-trips (services used to come back as devices).
        let node_type = row
            .node_type
            .parse::<TopologyNodeType>()
            .unwrap_or_else(|_| {
                tracing::warn!("Unknown topology node type {:?}", row.node_type);
                TopologyNodeType::Device
            });

        let state = match row.state.as_str() {
            "online" => NodeState::Online,
            "degraded" => NodeState::Degraded,
            "offline" => NodeState::Offline,
            _ => NodeState::Unknown,
        };

        Ok(TopologyNode {
            id: row.id,
            node_type,
            label: row.label,
            properties: serde_json::from_str(&row.properties)?,
            state,
            observed_at: row.observed_at.parse()?,
            created_at: row.created_at.parse()?,
            updated_at: row.updated_at.parse()?,
        })
    }

    fn row_to_edge(&self, row: EdgeRow) -> Result<TopologyEdge> {
        use crate::topology::{Provenance, TopologyEdgeType};

        let edge_type = match row.edge_type.as_str() {
            "contains" => TopologyEdgeType::Contains,
            "connected_to" => TopologyEdgeType::ConnectedTo,
            "routes_through" => TopologyEdgeType::RoutesThrough,
            "l2_adjacency" => TopologyEdgeType::L2Adjacency,
            "gateway_of" => TopologyEdgeType::GatewayOf,
            "depends_on" => TopologyEdgeType::DependsOn,
            _ => TopologyEdgeType::ConnectedTo,
        };

        let provenance = match row.provenance.as_str() {
            "arp" => Provenance::Arp,
            "ndp" => Provenance::Ndp,
            "snmp" => Provenance::Snmp,
            "lldp" => Provenance::Lldp,
            "routing_table" => Provenance::RoutingTable,
            "manual" => Provenance::Manual,
            "discovery" => Provenance::Discovery,
            _ => Provenance::Discovery,
        };

        Ok(TopologyEdge {
            id: row.id,
            source: row.source,
            target: row.target,
            edge_type,
            provenance,
            confidence: row.confidence,
            observed_at: row.observed_at.parse()?,
            created_at: row.created_at.parse()?,
            updated_at: row.updated_at.parse()?,
        })
    }
}

async fn put_node(connection: &mut SqliteConnection, node: &TopologyNode) -> Result<()> {
    sqlx::query(
        r#"
        INSERT INTO topology_nodes (id, node_type, label, properties, state, observed_at, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
            node_type = excluded.node_type,
            label = excluded.label,
            properties = excluded.properties,
            state = excluded.state,
            observed_at = excluded.observed_at,
            updated_at = excluded.updated_at
        "#,
    )
    .bind(&node.id)
    .bind(node.node_type.to_string())
    .bind(&node.label)
    .bind(serde_json::to_string(&node.properties)?)
    .bind(node.state.to_string())
    .bind(node.observed_at.to_rfc3339())
    .bind(node.created_at.to_rfc3339())
    .bind(Utc::now().to_rfc3339())
    .execute(connection)
    .await?;
    Ok(())
}

async fn put_edge(connection: &mut SqliteConnection, edge: &TopologyEdge) -> Result<()> {
    sqlx::query(
        r#"
        INSERT INTO topology_edges (id, source, target, edge_type, provenance, confidence, observed_at, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
            source = excluded.source,
            target = excluded.target,
            edge_type = excluded.edge_type,
            provenance = excluded.provenance,
            confidence = excluded.confidence,
            observed_at = excluded.observed_at,
            updated_at = excluded.updated_at
        "#,
    )
    .bind(&edge.id)
    .bind(&edge.source)
    .bind(&edge.target)
    .bind(edge.edge_type.to_string())
    .bind(edge.provenance.to_string())
    .bind(edge.confidence)
    .bind(edge.observed_at.to_rfc3339())
    .bind(edge.created_at.to_rfc3339())
    .bind(Utc::now().to_rfc3339())
    .execute(connection)
    .await?;
    Ok(())
}
