use chrono::{TimeZone, Utc};
use netwatch::topology::{
    NodeState, Provenance, TopologyEdge, TopologyEdgeType, TopologyGraph, TopologyNode,
    TopologyNodeType,
};
use std::collections::HashMap;

fn node(id: &str, label: &str, node_type: TopologyNodeType, state: NodeState) -> TopologyNode {
    let t = Utc.with_ymd_and_hms(2026, 12, 18, 12, 0, 0).unwrap();
    TopologyNode {
        id: id.to_string(),
        node_type,
        label: label.to_string(),
        properties: HashMap::new(),
        state,
        observed_at: t,
        created_at: t,
        updated_at: t,
    }
}

fn edge(source: &str, target: &str, edge_type: TopologyEdgeType) -> TopologyEdge {
    let t = Utc.with_ymd_and_hms(2026, 12, 18, 12, 0, 0).unwrap();
    TopologyEdge {
        id: format!("{source}->{target}"),
        source: source.to_string(),
        target: target.to_string(),
        edge_type,
        provenance: Provenance::RoutingTable,
        confidence: 1.0,
        observed_at: t,
        created_at: t,
        updated_at: t,
    }
}

fn fixture() -> TopologyGraph {
    let mut g = TopologyGraph::new();
    // Inserted out of order on purpose: the export must be sorted and deterministic
    g.add_node(node(
        "web-service",
        "Web \"frontend\"",
        TopologyNodeType::Service,
        NodeState::Degraded,
    ));
    g.add_node(node(
        "192.168.1.1",
        "gateway.lan",
        TopologyNodeType::Gateway,
        NodeState::Online,
    ));
    g.add_node(node(
        "host-1",
        "server:1",
        TopologyNodeType::Device,
        NodeState::Offline,
    ));
    g.add_edge(edge("web-service", "host-1", TopologyEdgeType::DependsOn))
        .unwrap();
    g.add_edge(edge("host-1", "192.168.1.1", TopologyEdgeType::GatewayOf))
        .unwrap();
    g
}

#[test]
fn mermaid_export_matches_golden_output() {
    let expected = "\
graph TD
    n_192_168_1_1[\"gateway.lan (gateway)\"]:::online
    n_host_1[\"server:1 (device)\"]:::offline
    n_web_service[\"Web 'frontend' (service)\"]:::degraded
    n_host_1 -->|gateway_of| n_192_168_1_1
    n_web_service -->|depends_on| n_host_1
    classDef online fill:#22c55e,stroke:#333,stroke-width:2px;
    classDef degraded fill:#f59e0b,stroke:#333,stroke-width:2px;
    classDef offline fill:#ef4444,stroke:#333,stroke-width:2px;
    classDef unknown fill:#9ca3af,stroke:#333,stroke-width:2px;
";
    assert_eq!(fixture().to_mermaid(), expected);
}

#[test]
fn dot_export_matches_golden_output() {
    let expected = "\
digraph topology {
    rankdir=LR;
    node [fontname=\"Arial\"];
    \"192.168.1.1\" [label=\"gateway.lan (gateway)\", shape=diamond, style=filled, fillcolor=green];
    \"host-1\" [label=\"server:1 (device)\", shape=box, style=filled, fillcolor=red];
    \"web-service\" [label=\"Web \\\"frontend\\\" (service)\", shape=ellipse, style=filled, fillcolor=orange];
    \"host-1\" -> \"192.168.1.1\" [label=\"gateway_of\", color=blue];
    \"web-service\" -> \"host-1\" [label=\"depends_on\", color=blue];
}
";
    assert_eq!(fixture().to_dot(), expected);
}

#[test]
fn mermaid_ids_stay_unique_when_they_collapse() {
    let mut g = TopologyGraph::new();
    g.add_node(node(
        "a-b",
        "one",
        TopologyNodeType::Device,
        NodeState::Unknown,
    ));
    g.add_node(node(
        "a_b",
        "two",
        TopologyNodeType::Device,
        NodeState::Unknown,
    ));
    g.add_node(node(
        "a.b",
        "three",
        TopologyNodeType::Device,
        NodeState::Unknown,
    ));
    let out = g.to_mermaid();
    let ids: std::collections::HashSet<&str> = out
        .lines()
        .filter_map(|l| l.trim().split("[\"").next())
        .filter(|id| id.starts_with("n_a_b"))
        .collect();
    assert_eq!(ids.len(), 3, "{out}");
}

/// Whoever is plugged to a switch chooses the name it announces.
#[test]
fn a_label_means_nothing_to_mermaid() {
    let mut g = TopologyGraph::new();
    g.add_node(node(
        "ap",
        "%%{init:{'themeCSS':'x'}}%% <b>`a`</b> & #35;\n\"",
        TopologyNodeType::Device,
        NodeState::Unknown,
    ));
    let out = g.to_mermaid();
    let line = out.lines().nth(1).unwrap();
    assert_eq!(
        line,
        "    n_ap[\"#37;#37;{init:{'themeCSS':'x'}}#37;#37; #60;b#62;#96;a#96;#60;/b#62; \
         #38; #35;35; ' (device)\"]:::unknown"
    );
}
