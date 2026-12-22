use anyhow::Result;
use chrono::{DateTime, Utc};
use petgraph::algo::astar;
use petgraph::graph::{DiGraph, NodeIndex};
use petgraph::visit::EdgeRef;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use std::collections::HashMap;
use std::sync::Arc;
use uuid::Uuid;

use crate::topology::{NodeState, TopologyEdge, TopologyGraph, TopologyNode, TopologyNodeType};
use crate::topology_store::TopologyStore;

/// Root cause hypothesis
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hypothesis {
    pub id: String,
    pub entity_id: String,
    pub entity_type: String,
    pub entity_label: String,
    pub confidence: f64,
    pub evidence: Vec<HypothesisEvidence>,
    pub dependency_path: Vec<DependencyLink>,
    pub time_window_start: DateTime<Utc>,
    pub time_window_end: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub confirmed: bool,
    pub confirmed_by: Option<String>,
    pub confirmed_at: Option<DateTime<Utc>>,
    /// True if this hypothesis represents a root cause entity (no upstream dependencies)
    pub is_root_cause: bool,
}

/// Evidence supporting a hypothesis
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HypothesisEvidence {
    pub check_id: String,
    pub entity_id: String,
    pub protocol: String,
    pub success: bool,
    pub latency_ms: Option<u128>,
    pub timestamp: DateTime<Utc>,
    pub weight: f64,
}

/// Link in the dependency chain
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DependencyLink {
    pub from_entity_id: String,
    pub from_entity_label: String,
    pub to_entity_id: String,
    pub to_entity_label: String,
    pub relationship: String,
    pub provenance: String,
    pub confidence: f64,
}

impl Hypothesis {
    /// Returns true if this hypothesis represents a root cause entity (no upstream dependencies)
    pub fn is_root(&self) -> bool {
        self.is_root_cause
    }
}

/// Root cause analyzer
pub struct RootCauseAnalyzer {
    topology_store: Arc<TopologyStore>,
    storage: Arc<crate::storage::Storage>,
}

impl RootCauseAnalyzer {
    pub fn new(topology_store: Arc<TopologyStore>, storage: Arc<crate::storage::Storage>) -> Self {
        Self {
            topology_store,
            storage,
        }
    }

    /// Analyze failing checks and generate root cause hypotheses
    pub async fn analyze(
        &self,
        since: DateTime<Utc>,
        until: Option<DateTime<Utc>>,
    ) -> Result<Vec<Hypothesis>> {
        let until = until.unwrap_or_else(Utc::now);

        // Get failing observations in the time window
        let failing_observations = self.get_failing_observations(since, until).await?;

        if failing_observations.is_empty() {
            return Ok(vec![]);
        }

        // Group failing observations by entity
        let mut entity_failures: HashMap<String, Vec<FailingObservation>> = HashMap::new();
        for obs in &failing_observations {
            entity_failures
                .entry(obs.device_id.clone())
                .or_default()
                .push(obs.clone());
        }

        // Build topology graph for dependency analysis
        let graph = self.build_dependency_graph().await?;

        // Generate hypotheses
        let mut hypotheses = Vec::new();

        // For each failing entity, find potential root causes
        for (entity_id, failures) in entity_failures {
            if let Some(hypothesis) = self
                .generate_hypothesis(&entity_id, &failures, &failing_observations, &graph)
                .await?
            {
                hypotheses.push(hypothesis);
            }
        }

        // Sort hypotheses by confidence (descending), then by non-empty dependency_path (prefer non-empty)
        hypotheses.sort_by(|a, b| {
            b.confidence.total_cmp(&a.confidence).then_with(|| {
                // Prefer non-empty dependency_path for equal confidence
                let a_has_path = !a.dependency_path.is_empty();
                let b_has_path = !b.dependency_path.is_empty();
                b_has_path.cmp(&a_has_path)
            })
        });

        // Deduplicate by entity_id: keep highest confidence, prefer non-empty dependency_path on tie
        let mut deduped = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for h in hypotheses {
            if seen.insert(h.entity_id.clone()) {
                deduped.push(h);
            } else {
                // Already have a hypothesis for this entity - keep the better one
                if let Some(existing_idx) = deduped.iter().position(|e| e.entity_id == h.entity_id)
                {
                    let existing = &deduped[existing_idx];
                    // Prefer higher confidence, or non-empty dependency_path on tie
                    let replace = if h.confidence > existing.confidence {
                        true
                    } else if (h.confidence - existing.confidence).abs() < f64::EPSILON {
                        !h.dependency_path.is_empty() && existing.dependency_path.is_empty()
                    } else {
                        false
                    };
                    if replace {
                        deduped[existing_idx] = h;
                    }
                }
            }
        }

        Ok(deduped)
    }

    /// Get failing observations in a time window
    async fn get_failing_observations(
        &self,
        since: DateTime<Utc>,
        until: DateTime<Utc>,
    ) -> Result<Vec<FailingObservation>> {
        // Query observations table for failed checks (confidence = 'low' indicates failure)
        let rows = sqlx::query(
            r#"
            SELECT id, device_id, metric, value, source, confidence, observed_at, created_at, updated_at
            FROM metric_observations
            WHERE observed_at >= ? AND observed_at <= ? AND confidence = 'low'
            ORDER BY observed_at DESC
            "#,
        )
        .bind(since.to_rfc3339())
        .bind(until.to_rfc3339())
        .fetch_all(&self.storage.pool)
        .await?;

        let mut observations = Vec::new();
        for row in rows {
            let device_id: String = row.get("device_id");
            let metric: String = row.get("metric");
            let value: f64 = row.get("value");
            let observed_at: String = row.get("observed_at");

            observations.push(FailingObservation {
                device_id,
                metric,
                value,
                observed_at: observed_at.parse()?,
            });
        }

        Ok(observations)
    }

    /// Build dependency graph from topology
    async fn build_dependency_graph(&self) -> Result<DependencyGraph> {
        let nodes = self.topology_store.list_nodes().await?;
        let edges = self.topology_store.list_edges().await?;

        let mut graph = DependencyGraph::new();

        // Add nodes
        for node in nodes {
            graph.add_node(node);
        }

        // Add edges (only DependsOn and GatewayOf relationships for root cause)
        for edge in edges {
            if matches!(
                edge.edge_type,
                crate::topology::TopologyEdgeType::DependsOn
                    | crate::topology::TopologyEdgeType::GatewayOf
            ) {
                graph.add_edge(edge);
            }
        }

        Ok(graph)
    }

    /// Build full topology graph for path finding
    #[allow(dead_code)]
    async fn build_topology_graph(&self) -> Result<TopologyGraph> {
        let nodes = self.topology_store.list_nodes().await?;
        let edges = self.topology_store.list_edges().await?;

        let mut graph = TopologyGraph::new();

        for node in nodes {
            graph.add_node(node);
        }
        for edge in edges {
            graph.add_edge(edge)?;
        }

        Ok(graph)
    }

    /// Generate hypothesis for a failing entity
    async fn generate_hypothesis(
        &self,
        entity_id: &str,
        failures: &[FailingObservation],
        all_failures: &[FailingObservation], // All failures in time window for scoring
        graph: &DependencyGraph,
    ) -> Result<Option<Hypothesis>> {
        // Find all entities that depend on this entity (upstream in dependency graph)
        let upstream_causes = graph.find_upstream_causes(entity_id);

        if upstream_causes.is_empty() {
            // No upstream dependencies - score this entity as a potential root cause
            let score = self
                .score_cause(
                    &TopologyNode {
                        id: entity_id.to_string(),
                        node_type: TopologyNodeType::Device,
                        label: String::new(),
                        properties: Default::default(),
                        state: NodeState::Unknown,
                        observed_at: Utc::now(),
                        created_at: Utc::now(),
                        updated_at: Utc::now(),
                    },
                    all_failures, // Use all failures for self-scoring too
                )
                .await?;
            return Ok(Some(
                self.create_hypothesis(entity_id, failures, vec![], score, true)
                    .await?,
            ));
        }

        // Score each potential cause
        let mut scored_causes = Vec::new();
        for cause in upstream_causes {
            let score = self.score_cause(&cause, all_failures).await?;
            if score > 0.0 {
                scored_causes.push((cause, score));
            }
        }

        // Sort by score descending
        scored_causes.sort_by(|a, b| b.1.total_cmp(&a.1));

        if let Some((best_cause, confidence)) = scored_causes.first() {
            let dependency_path = self
                .build_dependency_path(entity_id, &best_cause.id)
                .await?;
            // Check if best_cause is a root cause (no upstream dependencies)
            let is_root_cause = graph.find_upstream_causes(&best_cause.id).is_empty();
            return Ok(Some(
                self.create_hypothesis(
                    &best_cause.id,
                    failures,
                    dependency_path,
                    *confidence,
                    is_root_cause,
                )
                .await?,
            ));
        }

        // Fallback: no clear upstream cause found
        Ok(Some(
            self.create_hypothesis(entity_id, failures, vec![], 0.5, false)
                .await?,
        ))
    }

    /// Score a potential cause based on evidence
    async fn score_cause(
        &self,
        cause: &TopologyNode,
        failures: &[FailingObservation],
    ) -> Result<f64> {
        let mut score = 0.5; // Base score

        // Check if the cause entity itself has failures
        let cause_failures: Vec<_> = failures
            .iter()
            .filter(|f| f.device_id == cause.id)
            .collect();
        if !cause_failures.is_empty() {
            score += 0.3; // Direct evidence
        }

        // Check if the cause is a gateway or critical infrastructure
        if matches!(cause.node_type, TopologyNodeType::Gateway) {
            score += 0.2;
        }

        // Check temporal correlation (failures around same time)
        let now = Utc::now();
        let recent_failures = cause_failures
            .iter()
            .filter(|f| (now - f.observed_at).num_minutes() < 60)
            .count();

        if recent_failures > 0 {
            score += 0.1 * (recent_failures as f64).min(3.0);
        }

        Ok(score.min(1.0))
    }

    /// Build dependency path from effect to cause
    async fn build_dependency_path(&self, from: &str, to: &str) -> Result<Vec<DependencyLink>> {
        let graph = self.build_dependency_graph().await?;
        let path = graph.find_shortest_path(from, to);

        let mut links = Vec::new();
        for i in 0..path.len().saturating_sub(1) {
            let from_id = &path[i];
            let to_id = &path[i + 1];

            // Find the edge between these nodes
            if let Some(edge) = self.find_edge_between(from_id, to_id).await? {
                links.push(DependencyLink {
                    from_entity_id: from_id.clone(),
                    from_entity_label: edge.source.clone(),
                    to_entity_id: to_id.clone(),
                    to_entity_label: edge.target.clone(),
                    relationship: format!("{:?}", edge.edge_type),
                    provenance: format!("{:?}", edge.provenance),
                    confidence: edge.confidence,
                });
            }
        }

        Ok(links)
    }

    async fn find_edge_between(&self, from: &str, to: &str) -> Result<Option<TopologyEdge>> {
        let edges = self.topology_store.list_edges().await?;
        Ok(edges
            .into_iter()
            .find(|e| e.source == from && e.target == to))
    }

    async fn create_hypothesis(
        &self,
        entity_id: &str,
        failures: &[FailingObservation],
        dependency_path: Vec<DependencyLink>,
        confidence: f64,
        is_root_cause: bool,
    ) -> Result<Hypothesis> {
        let entity = self
            .topology_store
            .get_node(entity_id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("Entity not found"))?;

        let evidence: Vec<HypothesisEvidence> = failures
            .iter()
            .map(|f| HypothesisEvidence {
                check_id: format!("{}-{}", f.device_id, f.metric),
                entity_id: f.device_id.clone(),
                protocol: f.metric.split('_').next().unwrap_or("unknown").to_string(),
                success: false,
                latency_ms: if f.value > 0.0 {
                    Some(f.value as u128)
                } else {
                    None
                },
                timestamp: f.observed_at,
                weight: 1.0,
            })
            .collect();

        Ok(Hypothesis {
            id: Uuid::new_v4().to_string(),
            entity_id: entity_id.to_string(),
            entity_type: format!("{:?}", entity.node_type),
            entity_label: entity.label.clone(),
            confidence,
            evidence,
            dependency_path,
            time_window_start: failures
                .iter()
                .map(|f| f.observed_at)
                .min()
                .unwrap_or(Utc::now()),
            time_window_end: failures
                .iter()
                .map(|f| f.observed_at)
                .max()
                .unwrap_or(Utc::now()),
            created_at: Utc::now(),
            confirmed: false,
            confirmed_by: None,
            confirmed_at: None,
            is_root_cause,
        })
    }
}

/// Failing observation for root cause analysis
#[derive(Debug, Clone)]
struct FailingObservation {
    device_id: String,
    metric: String,
    value: f64,
    observed_at: DateTime<Utc>,
}

/// Dependency graph for root cause analysis
#[derive(Debug)]
struct DependencyGraph {
    graph: DiGraph<TopologyNode, TopologyEdge>,
    node_indices: HashMap<String, NodeIndex>,
}

impl DependencyGraph {
    fn new() -> Self {
        Self {
            graph: DiGraph::new(),
            node_indices: HashMap::new(),
        }
    }

    fn add_node(&mut self, node: TopologyNode) {
        let idx = self.graph.add_node(node.clone());
        self.node_indices.insert(node.id, idx);
    }

    fn add_edge(&mut self, edge: TopologyEdge) {
        if let (Some(&from_idx), Some(&to_idx)) = (
            self.node_indices.get(&edge.source),
            self.node_indices.get(&edge.target),
        ) {
            self.graph.add_edge(from_idx, to_idx, edge);
        }
    }

    /// Find upstream causes (entities that this entity depends on)
    fn find_upstream_causes(&self, entity_id: &str) -> Vec<TopologyNode> {
        let mut causes = Vec::new();
        if let Some(&idx) = self.node_indices.get(entity_id) {
            // Walk upstream following dependency edges (Outgoing: dependent -> dependency)
            for edge in self
                .graph
                .edges_directed(idx, petgraph::Direction::Outgoing)
            {
                let target_idx = edge.target();
                if let Some(node) = self.graph.node_weight(target_idx) {
                    if matches!(
                        node.node_type,
                        TopologyNodeType::Gateway | TopologyNodeType::Device
                    ) {
                        causes.push(node.clone());
                    }
                }
            }
        }
        causes
    }

    /// Most confident path between two nodes (each edge costs 1/confidence), or
    /// an empty one if there is none. A* with a zero heuristic is Dijkstra that
    /// also returns the path: rebuilding it from the distances compared floats
    /// with `==`, and when they were one ulp apart the loop never ended.
    fn find_shortest_path(&self, from: &str, to: &str) -> Vec<String> {
        let (Some(&from_idx), Some(&to_idx)) =
            (self.node_indices.get(from), self.node_indices.get(to))
        else {
            return Vec::new();
        };
        astar(
            &self.graph,
            from_idx,
            |n| n == to_idx,
            |e| edge_cost(e.weight().confidence),
            |_| 0.0,
        )
        .map(|(_, nodes)| {
            nodes
                .into_iter()
                .filter_map(|n| self.graph.node_weight(n))
                .map(|n| n.id.clone())
                .collect()
        })
        .unwrap_or_default()
    }
}

/// Cost of following an edge: the more confident, the cheaper. A confidence that
/// is not positive (or NaN) costs the most, so no cost is ever negative.
fn edge_cost(confidence: f64) -> f64 {
    if confidence > 0.0 {
        1.0 / confidence.min(1.0)
    } else {
        f64::MAX
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::topology::{Provenance, TopologyEdgeType};

    fn node(id: &str) -> TopologyNode {
        let now = Utc::now();
        TopologyNode {
            id: id.to_string(),
            node_type: TopologyNodeType::Device,
            label: id.to_string(),
            properties: HashMap::new(),
            state: NodeState::Online,
            observed_at: now,
            created_at: now,
            updated_at: now,
        }
    }

    fn edge(source: &str, target: &str, confidence: f64) -> TopologyEdge {
        let now = Utc::now();
        TopologyEdge {
            id: format!("{source}->{target}"),
            source: source.to_string(),
            target: target.to_string(),
            edge_type: TopologyEdgeType::DependsOn,
            provenance: Provenance::Manual,
            confidence,
            observed_at: now,
            created_at: now,
            updated_at: now,
        }
    }

    /// The edge costs are 1/0.95 and 1/1.0, and (1/0.95 + 1) - 1 != 1/0.95 in f64.
    /// The path used to be rebuilt by comparing those distances with `==`, which
    /// found no predecessor and looped forever.
    #[test]
    fn shortest_path_does_not_depend_on_exact_float_distances() {
        let mut graph = DependencyGraph::new();
        for id in ["service", "device", "gateway"] {
            graph.add_node(node(id));
        }
        graph.add_edge(edge("service", "device", 0.95));
        graph.add_edge(edge("device", "gateway", 1.0));

        assert_eq!(
            graph.find_shortest_path("service", "gateway"),
            vec!["service", "device", "gateway"]
        );
        assert!(graph.find_shortest_path("gateway", "service").is_empty());
        assert!(graph.find_shortest_path("service", "missing").is_empty());
    }
}
