use anyhow::Result;
use chrono::{DateTime, Utc};
use petgraph::graph::{DiGraph, NodeIndex};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum TopologyNodeType {
    Device,
    Interface,
    Subnet,
    Gateway,
    Service,
}

impl std::fmt::Display for TopologyNodeType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TopologyNodeType::Device => write!(f, "device"),
            TopologyNodeType::Interface => write!(f, "interface"),
            TopologyNodeType::Subnet => write!(f, "subnet"),
            TopologyNodeType::Gateway => write!(f, "gateway"),
            TopologyNodeType::Service => write!(f, "service"),
        }
    }
}

impl std::str::FromStr for TopologyNodeType {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "device" => Ok(TopologyNodeType::Device),
            "interface" => Ok(TopologyNodeType::Interface),
            "subnet" => Ok(TopologyNodeType::Subnet),
            "gateway" => Ok(TopologyNodeType::Gateway),
            "service" => Ok(TopologyNodeType::Service),
            _ => Err(()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum TopologyEdgeType {
    Contains,
    ConnectedTo,
    RoutesThrough,
    L2Adjacency,
    GatewayOf,
    DependsOn,
}

impl std::fmt::Display for TopologyEdgeType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TopologyEdgeType::Contains => write!(f, "contains"),
            TopologyEdgeType::ConnectedTo => write!(f, "connected_to"),
            TopologyEdgeType::RoutesThrough => write!(f, "routes_through"),
            TopologyEdgeType::L2Adjacency => write!(f, "l2_adjacency"),
            TopologyEdgeType::GatewayOf => write!(f, "gateway_of"),
            TopologyEdgeType::DependsOn => write!(f, "depends_on"),
        }
    }
}

impl std::str::FromStr for TopologyEdgeType {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "contains" => Ok(TopologyEdgeType::Contains),
            "connected_to" => Ok(TopologyEdgeType::ConnectedTo),
            "routes_through" => Ok(TopologyEdgeType::RoutesThrough),
            "l2_adjacency" => Ok(TopologyEdgeType::L2Adjacency),
            "gateway_of" => Ok(TopologyEdgeType::GatewayOf),
            "depends_on" => Ok(TopologyEdgeType::DependsOn),
            _ => Err(()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Provenance {
    Arp,
    Ndp,
    Snmp,
    Lldp,
    RoutingTable,
    Manual,
    Discovery,
}

impl std::fmt::Display for Provenance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Provenance::Arp => write!(f, "arp"),
            Provenance::Ndp => write!(f, "ndp"),
            Provenance::Snmp => write!(f, "snmp"),
            Provenance::Lldp => write!(f, "lldp"),
            Provenance::RoutingTable => write!(f, "routing_table"),
            Provenance::Manual => write!(f, "manual"),
            Provenance::Discovery => write!(f, "discovery"),
        }
    }
}

impl std::str::FromStr for Provenance {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "arp" => Ok(Provenance::Arp),
            "ndp" => Ok(Provenance::Ndp),
            "snmp" => Ok(Provenance::Snmp),
            "lldp" => Ok(Provenance::Lldp),
            "routing_table" => Ok(Provenance::RoutingTable),
            "manual" => Ok(Provenance::Manual),
            "discovery" => Ok(Provenance::Discovery),
            _ => Err(()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TopologyNode {
    pub id: String,
    pub node_type: TopologyNodeType,
    pub label: String,
    pub properties: HashMap<String, serde_json::Value>,
    pub state: NodeState,
    pub observed_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum NodeState {
    Online,
    Degraded,
    Offline,
    Unknown,
}

impl std::fmt::Display for NodeState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NodeState::Online => write!(f, "online"),
            NodeState::Degraded => write!(f, "degraded"),
            NodeState::Offline => write!(f, "offline"),
            NodeState::Unknown => write!(f, "unknown"),
        }
    }
}

impl std::str::FromStr for NodeState {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "online" => Ok(NodeState::Online),
            "degraded" => Ok(NodeState::Degraded),
            "offline" => Ok(NodeState::Offline),
            "unknown" => Ok(NodeState::Unknown),
            _ => Err(()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TopologyEdge {
    pub id: String,
    pub source: String,
    pub target: String,
    pub edge_type: TopologyEdgeType,
    pub provenance: Provenance,
    pub confidence: f64,
    pub observed_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl TopologyEdge {
    /// What the edge says about dependencies: (who depends, on what). `DependsOn` goes from the
    /// dependent to its dependency and `GatewayOf` from the gateway to what it serves; the other
    /// types say nothing about it.
    pub fn dependency(&self) -> Option<(&str, &str)> {
        match self.edge_type {
            TopologyEdgeType::DependsOn => Some((&self.source, &self.target)),
            TopologyEdgeType::GatewayOf => Some((&self.target, &self.source)),
            _ => None,
        }
    }
}

/// Who depends on whom, directly or through others.
///
/// Two entities that depend on each other are not listed as a dependency of one another:
/// neither explains the failure of the other, and holding back the alerts of both would
/// leave an outage without any.
#[derive(Debug, Clone, Default)]
pub struct Dependencies {
    edges: Vec<TopologyEdge>,
    /// Entity -> edges to what it depends on.
    up: HashMap<String, Vec<usize>>,
    /// Entity -> edges from what depends on it.
    down: HashMap<String, Vec<usize>>,
}

impl Dependencies {
    pub fn new(edges: impl IntoIterator<Item = TopologyEdge>) -> Self {
        let mut edges: Vec<TopologyEdge> = edges
            .into_iter()
            .filter(|e| e.dependency().is_some_and(|(a, b)| a != b))
            .collect();
        // The surest first, so that equally long paths always resolve to the same one.
        edges.sort_by(|a, b| {
            b.confidence
                .total_cmp(&a.confidence)
                .then_with(|| a.id.cmp(&b.id))
        });
        let mut up: HashMap<String, Vec<usize>> = HashMap::new();
        let mut down: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, edge) in edges.iter().enumerate() {
            if let Some((dependent, dependency)) = edge.dependency() {
                up.entry(dependent.to_string()).or_default().push(i);
                down.entry(dependency.to_string()).or_default().push(i);
            }
        }
        Self { edges, up, down }
    }

    /// The entities that something depends on.
    pub fn needed(&self) -> Vec<String> {
        self.down.keys().cloned().collect()
    }

    /// Everything `entity` depends on, nearest first.
    pub fn upstream(&self, entity: &str) -> Vec<String> {
        let dependents: HashSet<String> = self.reach(entity, false).into_iter().collect();
        let mut found = self.reach(entity, true);
        found.retain(|id| !dependents.contains(id));
        found
    }

    /// Everything that depends on `entity`, nearest first.
    pub fn downstream(&self, entity: &str) -> Vec<String> {
        let dependencies: HashSet<String> = self.reach(entity, true).into_iter().collect();
        let mut found = self.reach(entity, false);
        found.retain(|id| !dependencies.contains(id));
        found
    }

    /// Shortest chain of edges from `dependent` to `dependency` (empty if they are the same).
    pub fn path(&self, dependent: &str, dependency: &str) -> Option<Vec<&TopologyEdge>> {
        let mut came_by: HashMap<&str, usize> = HashMap::new();
        let mut queue = VecDeque::from([dependent]);
        while let Some(current) = queue.pop_front() {
            if current == dependency {
                let mut path = Vec::new();
                let mut at = current;
                while let Some(edge) = came_by.get(at).map(|i| &self.edges[*i]) {
                    path.push(edge);
                    at = edge.dependency().map_or(dependent, |(from, _)| from);
                }
                path.reverse();
                return Some(path);
            }
            for &i in self.up.get(current).into_iter().flatten() {
                if let Some((_, next)) = self.edges[i].dependency() {
                    if next != dependent && !came_by.contains_key(next) {
                        came_by.insert(next, i);
                        queue.push_back(next);
                    }
                }
            }
        }
        None
    }

    /// Breadth-first walk towards the dependencies (`up`) or the dependents.
    fn reach(&self, entity: &str, up: bool) -> Vec<String> {
        let map = if up { &self.up } else { &self.down };
        let mut seen: HashSet<&str> = HashSet::from([entity]);
        let mut queue: VecDeque<&str> = VecDeque::from([entity]);
        let mut found = Vec::new();
        while let Some(current) = queue.pop_front() {
            for &i in map.get(current).into_iter().flatten() {
                if let Some((dependent, dependency)) = self.edges[i].dependency() {
                    let next = if up { dependency } else { dependent };
                    if seen.insert(next) {
                        found.push(next.to_string());
                        queue.push_back(next);
                    }
                }
            }
        }
        found
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopologySnapshot {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub nodes: Vec<TopologyNode>,
    pub edges: Vec<TopologyEdge>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopologyDiff {
    pub added_nodes: Vec<TopologyNode>,
    pub removed_nodes: Vec<TopologyNode>,
    pub added_edges: Vec<TopologyEdge>,
    pub removed_edges: Vec<TopologyEdge>,
    pub changed_nodes: Vec<(TopologyNode, TopologyNode)>,
    pub changed_edges: Vec<(TopologyEdge, TopologyEdge)>,
}

pub struct TopologyGraph {
    graph: DiGraph<TopologyNode, TopologyEdge>,
    node_indices: HashMap<String, NodeIndex>,
}

impl Clone for TopologyGraph {
    fn clone(&self) -> Self {
        Self {
            graph: self.graph.clone(),
            node_indices: self.node_indices.clone(),
        }
    }
}

impl TopologyGraph {
    pub fn new() -> Self {
        Self {
            graph: DiGraph::new(),
            node_indices: HashMap::new(),
        }
    }

    /// Adds a node, or replaces the one with the same id (no duplicates).
    pub fn add_node(&mut self, node: TopologyNode) -> NodeIndex {
        if let Some(&idx) = self.node_indices.get(&node.id) {
            if let Some(weight) = self.graph.node_weight_mut(idx) {
                *weight = node;
            }
            return idx;
        }
        let id = node.id.clone();
        let idx = self.graph.add_node(node);
        self.node_indices.insert(id, idx);
        idx
    }

    pub fn add_edge(&mut self, edge: TopologyEdge) -> Result<(), anyhow::Error> {
        let source_idx = self
            .node_indices
            .get(&edge.source)
            .copied()
            .ok_or_else(|| anyhow::anyhow!("Source node not found: {}", edge.source))?;
        let target_idx = self
            .node_indices
            .get(&edge.target)
            .copied()
            .ok_or_else(|| anyhow::anyhow!("Target node not found: {}", edge.target))?;

        // Same endpoints and type: replace instead of adding a parallel edge.
        let existing = self
            .graph
            .edges_connecting(source_idx, target_idx)
            .find(|e| e.weight().edge_type == edge.edge_type)
            .map(|e| petgraph::visit::EdgeRef::id(&e));
        match existing.and_then(|id| self.graph.edge_weight_mut(id)) {
            Some(weight) => *weight = edge,
            None => {
                self.graph.add_edge(source_idx, target_idx, edge);
            }
        }
        Ok(())
    }

    pub fn get_node(&self, id: &str) -> Option<&TopologyNode> {
        self.node_indices
            .get(id)
            .and_then(|idx| self.graph.node_weight(*idx))
    }

    pub fn get_edge(&self, source: &str, target: &str) -> Option<&TopologyEdge> {
        let source_idx = self.node_indices.get(source)?;
        let target_idx = self.node_indices.get(target)?;
        self.graph
            .find_edge(*source_idx, *target_idx)
            .and_then(|e| self.graph.edge_weight(e))
    }

    pub fn nodes(&self) -> Vec<&TopologyNode> {
        self.graph.node_weights().collect()
    }

    pub fn edges(&self) -> Vec<&TopologyEdge> {
        self.graph.edge_weights().collect()
    }

    pub fn node_count(&self) -> usize {
        self.graph.node_count()
    }

    pub fn edge_count(&self) -> usize {
        self.graph.edge_count()
    }

    pub fn to_snapshot(&self) -> TopologySnapshot {
        TopologySnapshot {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            nodes: self.nodes().into_iter().cloned().collect(),
            edges: self.edges().into_iter().cloned().collect(),
        }
    }

    pub fn diff(&self, other: &TopologyGraph) -> TopologyDiff {
        let mut added_nodes = Vec::new();
        let mut removed_nodes = Vec::new();
        let mut changed_nodes = Vec::new();
        let mut added_edges = Vec::new();
        let mut removed_edges = Vec::new();
        let mut changed_edges = Vec::new();

        // Node diff
        for node in self.nodes() {
            if let Some(other_node) = other.get_node(&node.id) {
                if node != other_node {
                    changed_nodes.push((node.clone(), other_node.clone()));
                }
            } else {
                removed_nodes.push(node.clone());
            }
        }

        for node in other.nodes() {
            if !self.node_indices.contains_key(&node.id) {
                added_nodes.push(node.clone());
            }
        }

        // Edge diff
        for edge in self.edges() {
            if let Some(other_edge) = other.get_edge(&edge.source, &edge.target) {
                if edge != other_edge {
                    changed_edges.push((edge.clone(), other_edge.clone()));
                }
            } else {
                removed_edges.push(edge.clone());
            }
        }

        for edge in other.edges() {
            // Endpoints missing here (new nodes) mean the edge is new too; indexing
            // `node_indices` directly panicked in that case.
            let known = match (
                self.node_indices.get(&edge.source),
                self.node_indices.get(&edge.target),
            ) {
                (Some(&s), Some(&t)) => self.graph.find_edge(s, t).is_some(),
                _ => false,
            };
            if !known {
                added_edges.push(edge.clone());
            }
        }

        TopologyDiff {
            added_nodes,
            removed_nodes,
            added_edges,
            removed_edges,
            changed_nodes,
            changed_edges,
        }
    }
}

impl TopologyGraph {
    /// Mermaid flowchart. Node ids are reduced to `[A-Za-z0-9_]` (made unique when two ids
    /// collapse to the same text) and labels are quoted, so addresses and names with dots,
    /// dashes or colons stay valid. Output order follows the sorted node ids: deterministic.
    pub fn to_mermaid(&self) -> String {
        let mut nodes = self.nodes();
        nodes.sort_by(|a, b| a.id.cmp(&b.id));
        let mut ids: std::collections::HashMap<&str, String> = std::collections::HashMap::new();
        let mut used = std::collections::HashSet::new();
        for node in &nodes {
            let base: String = format!(
                "n_{}",
                node.id
                    .chars()
                    .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                    .collect::<String>()
            );
            let mut candidate = base.clone();
            let mut n = 2;
            while !used.insert(candidate.clone()) {
                candidate = format!("{}_{}", base, n);
                n += 1;
            }
            ids.insert(node.id.as_str(), candidate);
        }

        let mut out = String::from("graph TD\n");
        for node in &nodes {
            let label = format!("{} ({})", node.label, node.node_type)
                .replace('"', "'")
                .replace(['\n', '\r'], " ");
            out.push_str(&format!(
                "    {}[\"{}\"]:::{}\n",
                ids[node.id.as_str()],
                label,
                node.state
            ));
        }
        let mut edges = self.edges();
        edges.sort_by(|a, b| (&a.source, &a.target).cmp(&(&b.source, &b.target)));
        for edge in edges {
            if let (Some(s), Some(t)) =
                (ids.get(edge.source.as_str()), ids.get(edge.target.as_str()))
            {
                out.push_str(&format!("    {} -->|{}| {}\n", s, edge.edge_type, t));
            }
        }
        for (state, fill) in [
            ("online", "#22c55e"),
            ("degraded", "#f59e0b"),
            ("offline", "#ef4444"),
            ("unknown", "#9ca3af"),
        ] {
            out.push_str(&format!(
                "    classDef {} fill:{},stroke:#333,stroke-width:2px;\n",
                state, fill
            ));
        }
        out
    }

    /// Graphviz DOT (ids and labels are escaped).
    pub fn to_dot(&self) -> String {
        let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
        let mut nodes = self.nodes();
        nodes.sort_by(|a, b| a.id.cmp(&b.id));
        let mut out =
            String::from("digraph topology {\n    rankdir=LR;\n    node [fontname=\"Arial\"];\n");
        for node in nodes {
            let shape = match node.node_type {
                TopologyNodeType::Device => "box",
                TopologyNodeType::Interface => "circle",
                TopologyNodeType::Subnet => "hexagon",
                TopologyNodeType::Gateway => "diamond",
                TopologyNodeType::Service => "ellipse",
            };
            let color = match node.state {
                NodeState::Online => "green",
                NodeState::Degraded => "orange",
                NodeState::Offline => "red",
                NodeState::Unknown => "gray",
            };
            out.push_str(&format!(
                "    \"{}\" [label=\"{} ({})\", shape={}, style=filled, fillcolor={}];\n",
                esc(&node.id),
                esc(&node.label),
                node.node_type,
                shape,
                color
            ));
        }
        let mut edges = self.edges();
        edges.sort_by(|a, b| (&a.source, &a.target).cmp(&(&b.source, &b.target)));
        for edge in edges {
            out.push_str(&format!(
                "    \"{}\" -> \"{}\" [label=\"{}\", color=blue];\n",
                esc(&edge.source),
                esc(&edge.target),
                edge.edge_type
            ));
        }
        out.push_str("}\n");
        out
    }
}

impl Default for TopologyGraph {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn edge(
        edge_type: TopologyEdgeType,
        source: &str,
        target: &str,
        confidence: f64,
    ) -> TopologyEdge {
        let now = Utc::now();
        TopologyEdge {
            id: format!("{edge_type}:{source}->{target}"),
            source: source.to_string(),
            target: target.to_string(),
            edge_type,
            provenance: Provenance::Manual,
            confidence,
            observed_at: now,
            created_at: now,
            updated_at: now,
        }
    }

    fn ids(path: Option<Vec<&TopologyEdge>>) -> Option<Vec<String>> {
        path.map(|p| p.into_iter().map(|e| e.id.clone()).collect())
    }

    #[test]
    fn dependencies_follow_both_kinds_of_edge_and_ignore_the_rest() {
        use TopologyEdgeType::*;
        // web -> app (DependsOn), app <- gw (GatewayOf), gw -> uplink (DependsOn)
        let deps = Dependencies::new([
            edge(DependsOn, "web", "app", 1.0),
            edge(GatewayOf, "gw", "app", 0.95),
            edge(DependsOn, "gw", "uplink", 0.9),
            edge(Contains, "app", "app-eth0", 1.0),
            edge(RoutesThrough, "iface", "gw", 0.95),
            edge(DependsOn, "loop", "loop", 1.0),
        ]);
        assert_eq!(deps.upstream("web"), ["app", "gw", "uplink"]);
        assert_eq!(deps.upstream("app"), ["gw", "uplink"]);
        assert_eq!(deps.downstream("uplink"), ["gw", "app", "web"]);
        assert_eq!(deps.downstream("gw"), ["app", "web"]);
        assert!(deps.upstream("app-eth0").is_empty());
        assert!(deps.upstream("iface").is_empty());
        assert!(deps.upstream("loop").is_empty());
        assert!(deps.upstream("unknown").is_empty());

        assert_eq!(
            ids(deps.path("web", "gw")),
            Some(vec![
                "depends_on:web->app".to_string(),
                "gateway_of:gw->app".to_string()
            ])
        );
        assert_eq!(ids(deps.path("web", "web")), Some(vec![]));
        assert_eq!(ids(deps.path("gw", "web")), None);
    }

    #[test]
    fn entities_that_depend_on_each_other_do_not_explain_one_another() {
        use TopologyEdgeType::*;
        let deps = Dependencies::new([
            edge(DependsOn, "a", "b", 1.0),
            edge(DependsOn, "b", "a", 1.0),
            edge(DependsOn, "b", "gw", 1.0),
            edge(DependsOn, "web", "a", 1.0),
        ]);
        assert_eq!(deps.upstream("a"), ["gw"]);
        assert_eq!(deps.upstream("b"), ["gw"]);
        assert_eq!(deps.upstream("web"), ["a", "b", "gw"]);
        assert_eq!(deps.downstream("a"), ["web"]);
        assert_eq!(deps.downstream("gw"), ["b", "a", "web"]);
        assert_eq!(deps.path("a", "gw").map(|p| p.len()), Some(2));
    }

    #[test]
    fn of_two_equally_long_paths_the_surest_is_taken() {
        use TopologyEdgeType::*;
        let deps = Dependencies::new([
            edge(DependsOn, "web", "a", 0.5),
            edge(DependsOn, "web", "b", 0.9),
            edge(DependsOn, "a", "gw", 1.0),
            edge(DependsOn, "b", "gw", 1.0),
        ]);
        assert_eq!(
            ids(deps.path("web", "gw")),
            Some(vec![
                "depends_on:web->b".to_string(),
                "depends_on:b->gw".to_string()
            ])
        );
    }
}
