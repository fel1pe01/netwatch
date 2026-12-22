use anyhow::Result;
use chrono::{DateTime, Utc};
use petgraph::graph::{DiGraph, NodeIndex};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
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
