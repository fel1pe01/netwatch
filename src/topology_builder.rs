//! Topology from local discovery and configured services, reconciled incrementally
//! (Objective 2).
//!
//! Every run computes the part of the graph this module owns (local devices,
//! interfaces, subnets and gateways from discovery; service nodes from the synthetic
//! checks) with deterministic ids, compares it with what is stored and applies only
//! the difference: new nodes/edges are added, vanished ones removed, the rest
//! refreshed. A snapshot and a `topology_changed` event are produced only when the
//! structure changed. Nodes and edges written by other sources (SNMP) are left alone.

use anyhow::Result;
use chrono::{DateTime, Duration, Utc};
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use tokio::sync::Mutex;

use crate::config::SyntheticCheck;
use crate::discovery::interfaces::{discover_interfaces, LocalInterface};
use crate::discovery::routing::{discover_routes, RouteEntry};
use crate::events::{EntityType, Event, EventEvidence, EventType, Severity, TopologyDiffEvidence};
use crate::topology::{
    Dependencies, NodeState, Provenance, TopologyDiff, TopologyEdge, TopologyEdgeType,
    TopologyGraph, TopologyNode, TopologyNodeType, TopologySnapshot,
};
use crate::topology_store::TopologyStore;

/// Property naming the source that owns a node.
pub const MANAGED_BY: &str = "managed_by";
const BY_DISCOVERY: &str = "discovery";
const BY_CONFIG: &str = "config";
/// `evidence` values of nodes written by older versions (random ids, duplicated
/// edges): treated as owned so the first reconciliation cleans them up.
const LEGACY_EVIDENCE: [&str; 3] = ["local_interface", "routing_table", "health_check"];
/// Prefix of the deterministic ids of the edges owned here.
pub const EDGE_PREFIX: &str = "nw:";
/// Snapshots kept; one is written per structural change.
pub const SNAPSHOTS_KEPT: u32 = 200;

/// Deterministic edge id: the same relationship always gets the same id.
pub fn edge_id(edge_type: &TopologyEdgeType, source: &str, target: &str) -> String {
    format!("{EDGE_PREFIX}{edge_type}:{source}->{target}")
}

pub fn gateway_node_id(ip: &str) -> String {
    format!("gateway-{ip}")
}

/// A configured service (synthetic check) and what it depends on.
#[derive(Debug, Clone, PartialEq)]
pub struct ServiceSpec {
    pub id: String,
    pub label: String,
    pub protocol: String,
    pub target: String,
    pub port: Option<u16>,
    /// Explicit topology node id (`depends_on` of the check).
    pub depends_on: Option<String>,
}

impl ServiceSpec {
    pub fn from_checks(checks: &[SyntheticCheck]) -> Vec<Self> {
        checks
            .iter()
            .filter(|c| c.enabled)
            .map(|c| ServiceSpec {
                id: c.id.clone(),
                label: c.name.clone(),
                protocol: serde_json::to_value(&c.check_type)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_string))
                    .unwrap_or_default(),
                target: c.target.clone(),
                port: c.port,
                depends_on: c.depends_on.clone(),
            })
            .collect()
    }
}

/// The owned part of the graph as discovery and configuration describe it now.
#[derive(Debug, Clone, Default)]
pub struct DesiredTopology {
    pub nodes: Vec<TopologyNode>,
    pub edges: Vec<TopologyEdge>,
}

/// Structural changes applied by one reconciliation.
#[derive(Debug, Clone)]
pub struct ReconcileOutcome {
    pub diff: TopologyDiff,
    /// Snapshot written for this change (`None` when nothing changed).
    pub snapshot_id: Option<String>,
    /// There was no graph before: this is not a change of the network.
    pub initial: bool,
}

impl ReconcileOutcome {
    pub fn changed(&self) -> bool {
        let d = &self.diff;
        !(d.added_nodes.is_empty()
            && d.removed_nodes.is_empty()
            && d.changed_nodes.is_empty()
            && d.added_edges.is_empty()
            && d.removed_edges.is_empty()
            && d.changed_edges.is_empty())
    }

    /// How many nodes and edges changed.
    pub fn summary(&self) -> String {
        format!(
            "+{} -{} ~{} nodes, +{} -{} edges",
            self.diff.added_nodes.len(),
            self.diff.removed_nodes.len(),
            self.diff.changed_nodes.len(),
            self.diff.added_edges.len(),
            self.diff.removed_edges.len()
        )
    }

    /// `topology_changed` event for the bus (recorded in the event history and
    /// shown in incident reports as a configuration change).
    pub fn to_event(&self) -> Event {
        let ids = |nodes: &[TopologyNode]| nodes.iter().map(|n| n.id.clone()).collect();
        let edge_ids = |edges: &[TopologyEdge]| edges.iter().map(|e| e.id.clone()).collect();
        let changed: Vec<String> = self
            .diff
            .changed_nodes
            .iter()
            .map(|(_, new)| new.id.clone())
            .collect();
        Event::new(
            EventType::TopologyChanged,
            "local".to_string(),
            EntityType::System,
            Severity::Info,
            "discovery".to_string(),
            EventEvidence {
                topology_diff: Some(TopologyDiffEvidence {
                    added_nodes: ids(&self.diff.added_nodes),
                    removed_nodes: ids(&self.diff.removed_nodes),
                    added_edges: edge_ids(&self.diff.added_edges),
                    removed_edges: edge_ids(&self.diff.removed_edges),
                }),
                ..Default::default()
            },
        )
        .with_metadata("changed_nodes".to_string(), serde_json::json!(changed))
        .with_metadata("summary".to_string(), serde_json::json!(self.summary()))
        .with_metadata("initial".to_string(), serde_json::json!(self.initial))
        .with_metadata(
            "snapshot_id".to_string(),
            serde_json::json!(self.snapshot_id),
        )
    }
}

fn props(pairs: &[(&str, serde_json::Value)], owner: &str) -> HashMap<String, serde_json::Value> {
    let mut map: HashMap<String, serde_json::Value> = pairs
        .iter()
        .filter(|(_, v)| !v.is_null())
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect();
    map.insert(MANAGED_BY.to_string(), serde_json::json!(owner));
    map
}

fn node(
    id: String,
    node_type: TopologyNodeType,
    label: String,
    properties: HashMap<String, serde_json::Value>,
    state: NodeState,
    now: DateTime<Utc>,
) -> TopologyNode {
    TopologyNode {
        id,
        node_type,
        label,
        properties,
        state,
        observed_at: now,
        created_at: now,
        updated_at: now,
    }
}

fn edge(
    edge_type: TopologyEdgeType,
    source: &str,
    target: &str,
    provenance: Provenance,
    confidence: f64,
    now: DateTime<Utc>,
) -> TopologyEdge {
    TopologyEdge {
        id: edge_id(&edge_type, source, target),
        source: source.to_string(),
        target: target.to_string(),
        edge_type,
        provenance,
        confidence,
        observed_at: now,
        created_at: now,
        updated_at: now,
    }
}

/// `a.b.c.d/len` of a route mask string as written by the route parser.
fn route_prefix(route: &RouteEntry) -> Option<(Ipv4Addr, u32)> {
    let destination: Ipv4Addr = route.destination.parse().ok()?;
    let prefix = match &route.mask {
        Some(mask) => mask.rsplit('/').next()?.parse().ok()?,
        None => 0, // 0.0.0.0/0: default route
    };
    Some((destination, prefix))
}

fn contains(network: Ipv4Addr, prefix: u32, ip: Ipv4Addr) -> bool {
    if prefix == 0 {
        return true;
    }
    let mask = u32::MAX.checked_shl(32 - prefix.min(32)).unwrap_or(0);
    u32::from(network) & mask == u32::from(ip) & mask
}

/// Longest-prefix route for `ip` (what the kernel would use).
fn route_for(routes: &[RouteEntry], ip: Ipv4Addr) -> Option<&RouteEntry> {
    routes
        .iter()
        .filter_map(|r| route_prefix(r).map(|(net, len)| (r, net, len)))
        .filter(|(_, net, len)| contains(*net, *len, ip))
        .max_by_key(|(_, _, len)| *len)
        .map(|(r, _, _)| r)
}

fn oper_state(state: Option<&str>) -> NodeState {
    match state {
        Some("up") => NodeState::Online,
        Some("down") => NodeState::Offline,
        _ => NodeState::Unknown,
    }
}

/// Builds the owned part of the graph from discovery and configured services.
pub fn desired_topology(
    interfaces: &[LocalInterface],
    routes: &[RouteEntry],
    services: &[ServiceSpec],
    now: DateTime<Utc>,
) -> DesiredTopology {
    let mut nodes: Vec<TopologyNode> = Vec::new();
    let mut edges: Vec<TopologyEdge> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut push_node = |nodes: &mut Vec<TopologyNode>, n: TopologyNode| {
        if seen.insert(n.id.clone()) {
            nodes.push(n);
        }
    };

    for iface in interfaces {
        let device_id = format!("device-{}", iface.name);
        let iface_id = format!("iface-{}", iface.name);
        let state = oper_state(iface.oper_state.as_deref());
        push_node(
            &mut nodes,
            node(
                device_id.clone(),
                TopologyNodeType::Device,
                iface.name.clone(),
                props(
                    &[
                        ("mac", serde_json::json!(iface.mac)),
                        ("mtu", serde_json::json!(iface.mtu)),
                        ("evidence", serde_json::json!("local_interface")),
                    ],
                    BY_DISCOVERY,
                ),
                state.clone(),
                now,
            ),
        );
        push_node(
            &mut nodes,
            node(
                iface_id.clone(),
                TopologyNodeType::Interface,
                iface.name.clone(),
                props(
                    &[
                        ("mac", serde_json::json!(iface.mac)),
                        ("mtu", serde_json::json!(iface.mtu)),
                        ("ipv4", serde_json::json!(iface.ipv4)),
                        ("ipv6", serde_json::json!(iface.ipv6)),
                        ("evidence", serde_json::json!("local_interface")),
                    ],
                    BY_DISCOVERY,
                ),
                state,
                now,
            ),
        );
        edges.push(edge(
            TopologyEdgeType::Contains,
            &device_id,
            &iface_id,
            Provenance::Discovery,
            1.0,
            now,
        ));

        // IPv4 subnet: from the connected route of this interface when there is one
        // (real prefix), otherwise assumed /24 with lower confidence.
        if let Some(ip) = iface
            .ipv4
            .as_deref()
            .and_then(|s| s.parse::<Ipv4Addr>().ok())
        {
            let connected = routes.iter().find_map(|r| {
                let (net, len) = route_prefix(r)?;
                (r.gateway.is_none()
                    && r.interface == iface.name
                    && len > 0
                    && contains(net, len, ip))
                .then_some((net, len))
            });
            let (cidr, confidence, evidence) = match connected {
                Some((net, len)) => (format!("{net}/{len}"), 1.0, "routing_table"),
                None => {
                    let o = ip.octets();
                    (
                        format!("{}.{}.{}.0/24", o[0], o[1], o[2]),
                        0.5,
                        "assumed_prefix",
                    )
                }
            };
            let subnet_id = format!("subnet-{}", cidr.replace(['.', '/'], "-"));
            push_node(
                &mut nodes,
                node(
                    subnet_id.clone(),
                    TopologyNodeType::Subnet,
                    cidr.clone(),
                    props(
                        &[
                            ("cidr", serde_json::json!(cidr)),
                            ("evidence", serde_json::json!(evidence)),
                        ],
                        BY_DISCOVERY,
                    ),
                    NodeState::Online,
                    now,
                ),
            );
            edges.push(edge(
                TopologyEdgeType::ConnectedTo,
                &iface_id,
                &subnet_id,
                Provenance::Discovery,
                confidence,
                now,
            ));
        }
        if let Some(ip) = iface
            .ipv6
            .as_deref()
            .and_then(|s| s.parse::<Ipv6Addr>().ok())
        {
            let s = ip.segments();
            let cidr = format!("{}/64", Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0));
            let subnet_id = format!("subnet-{}", cidr.replace([':', '/'], "-"));
            push_node(
                &mut nodes,
                node(
                    subnet_id.clone(),
                    TopologyNodeType::Subnet,
                    cidr.clone(),
                    props(
                        &[
                            ("cidr", serde_json::json!(cidr)),
                            ("evidence", serde_json::json!("assumed_prefix")),
                        ],
                        BY_DISCOVERY,
                    ),
                    NodeState::Online,
                    now,
                ),
            );
            edges.push(edge(
                TopologyEdgeType::ConnectedTo,
                &iface_id,
                &subnet_id,
                Provenance::Discovery,
                0.5,
                now,
            ));
        }
    }

    let known_ifaces: HashSet<&str> = interfaces.iter().map(|i| i.name.as_str()).collect();
    for route in routes {
        let (Some(gateway), true) = (
            &route.gateway,
            known_ifaces.contains(route.interface.as_str()),
        ) else {
            continue;
        };
        let gateway_id = gateway_node_id(gateway);
        push_node(
            &mut nodes,
            node(
                gateway_id.clone(),
                TopologyNodeType::Gateway,
                gateway.clone(),
                props(
                    &[
                        ("ip", serde_json::json!(gateway)),
                        ("interface", serde_json::json!(route.interface)),
                        ("evidence", serde_json::json!("routing_table")),
                    ],
                    BY_DISCOVERY,
                ),
                NodeState::Unknown,
                now,
            ),
        );
        let iface_id = format!("iface-{}", route.interface);
        edges.push(edge(
            TopologyEdgeType::RoutesThrough,
            &iface_id,
            &gateway_id,
            Provenance::RoutingTable,
            0.95,
            now,
        ));
        if route.is_default() {
            // The default gateway serves the device of the interface it is reached by.
            edges.push(edge(
                TopologyEdgeType::GatewayOf,
                &gateway_id,
                &format!("device-{}", route.interface),
                Provenance::RoutingTable,
                0.95,
                now,
            ));
        }
    }

    for service in services {
        push_node(
            &mut nodes,
            node(
                service.id.clone(),
                TopologyNodeType::Service,
                service.label.clone(),
                props(
                    &[
                        ("protocol", serde_json::json!(service.protocol)),
                        ("target", serde_json::json!(service.target)),
                        ("port", serde_json::json!(service.port)),
                        ("evidence", serde_json::json!("synthetic_check")),
                    ],
                    BY_CONFIG,
                ),
                NodeState::Unknown,
                now,
            ),
        );
        // Explicit dependency, or the gateway the routing table sends an IP target to.
        // Host names are not resolved here: no edge without evidence.
        let dependency = match &service.depends_on {
            Some(id) => Some((id.clone(), Provenance::Manual, 1.0)),
            None => service
                .target
                .parse::<Ipv4Addr>()
                .ok()
                .and_then(|ip| route_for(routes, ip))
                .and_then(|r| r.gateway.as_deref())
                .map(|gw| (gateway_node_id(gw), Provenance::RoutingTable, 0.9)),
        };
        if let Some((upstream, provenance, confidence)) = dependency {
            if upstream != service.id {
                edges.push(edge(
                    TopologyEdgeType::DependsOn,
                    &service.id,
                    &upstream,
                    provenance,
                    confidence,
                    now,
                ));
            }
        }
    }

    DesiredTopology { nodes, edges }
}

/// Keeps the default gateways that are still being checked, and what hangs from them, when the
/// last default route disappears. A link that goes down takes its routes with it, and then the
/// gateway is what explains the failures behind it.
fn keep_last_gateways(
    desired: &mut DesiredTopology,
    stored_nodes: &[TopologyNode],
    stored_edges: &[TopologyEdge],
    latest_checks: &HashMap<String, bool>,
) {
    let gateways: HashSet<&str> = stored_edges
        .iter()
        .filter(|e| e.edge_type == TopologyEdgeType::GatewayOf)
        .map(|e| e.source.as_str())
        .filter(|id| latest_checks.contains_key(*id))
        .collect();
    let mut nodes: HashSet<String> = desired.nodes.iter().map(|n| n.id.clone()).collect();
    for n in stored_nodes {
        if gateways.contains(n.id.as_str()) && nodes.insert(n.id.clone()) {
            desired.nodes.push(TopologyNode {
                state: NodeState::Unknown,
                ..n.clone()
            });
        }
    }
    let known: HashSet<String> = desired.edges.iter().map(|e| e.id.clone()).collect();
    // A service that depends on something else by now no longer needs the gateway
    let depends: HashSet<String> = desired
        .edges
        .iter()
        .filter(|e| e.edge_type == TopologyEdgeType::DependsOn)
        .map(|e| e.source.clone())
        .collect();
    desired.edges.extend(
        stored_edges
            .iter()
            .filter(|e| {
                gateways.contains(e.source.as_str()) || gateways.contains(e.target.as_str())
            })
            .filter(|e| nodes.contains(&e.source) && nodes.contains(&e.target))
            .filter(|e| !known.contains(&e.id) && !depends.contains(&e.source))
            .cloned(),
    );
}

/// Visual states: gateways and services from their latest check; anything that
/// depends on an offline gateway/upstream, also through others, is `degraded`
/// (not `offline`): the problem is upstream. What passes its own check is not:
/// it was seen working.
pub fn apply_states(desired: &mut DesiredTopology, latest_checks: &HashMap<String, bool>) {
    for n in desired.nodes.iter_mut() {
        if matches!(
            n.node_type,
            TopologyNodeType::Gateway | TopologyNodeType::Service
        ) {
            n.state = match latest_checks.get(&n.id) {
                Some(true) => NodeState::Online,
                Some(false) => NodeState::Offline,
                None => NodeState::Unknown,
            };
        }
    }
    let offline: HashSet<String> = desired
        .nodes
        .iter()
        .filter(|n| n.state == NodeState::Offline)
        .map(|n| n.id.clone())
        .collect();
    let dependencies = Dependencies::new(desired.edges.iter().cloned());
    let degraded: HashSet<String> = offline
        .iter()
        .flat_map(|id| dependencies.downstream(id))
        .collect();
    for n in desired.nodes.iter_mut() {
        if degraded.contains(&n.id) && latest_checks.get(&n.id) != Some(&true) {
            n.state = NodeState::Degraded;
        }
    }
}

fn owned_node(n: &TopologyNode) -> bool {
    match n.properties.get(MANAGED_BY).and_then(|v| v.as_str()) {
        Some(owner) => owner == BY_DISCOVERY || owner == BY_CONFIG,
        None => n
            .properties
            .get("evidence")
            .and_then(|v| v.as_str())
            .is_some_and(|e| LEGACY_EVIDENCE.contains(&e)),
    }
}

fn owned_edge(e: &TopologyEdge) -> bool {
    e.id.starts_with(EDGE_PREFIX)
        || matches!(
            e.provenance,
            Provenance::Discovery | Provenance::RoutingTable
        )
}

/// Structure only: state and timestamps change without being a topology change.
fn same_node(a: &TopologyNode, b: &TopologyNode) -> bool {
    a.node_type == b.node_type && a.label == b.label && a.properties == b.properties
}

fn same_edge(a: &TopologyEdge, b: &TopologyEdge) -> bool {
    a.source == b.source
        && a.target == b.target
        && a.edge_type == b.edge_type
        && a.provenance == b.provenance
        && (a.confidence - b.confidence).abs() < f64::EPSILON
}

/// Structural diff between the stored owned part and the desired one.
pub fn structural_diff(
    stored_nodes: &[TopologyNode],
    stored_edges: &[TopologyEdge],
    desired: &DesiredTopology,
) -> TopologyDiff {
    let stored_n: HashMap<&str, &TopologyNode> =
        stored_nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let stored_e: HashMap<&str, &TopologyEdge> =
        stored_edges.iter().map(|e| (e.id.as_str(), e)).collect();
    let desired_n: HashSet<&str> = desired.nodes.iter().map(|n| n.id.as_str()).collect();
    let desired_e: HashSet<&str> = desired.edges.iter().map(|e| e.id.as_str()).collect();
    let mut diff = TopologyDiff {
        added_nodes: Vec::new(),
        removed_nodes: Vec::new(),
        added_edges: Vec::new(),
        removed_edges: Vec::new(),
        changed_nodes: Vec::new(),
        changed_edges: Vec::new(),
    };
    for n in &desired.nodes {
        match stored_n.get(n.id.as_str()) {
            None => diff.added_nodes.push(n.clone()),
            Some(old) if !same_node(old, n) => diff.changed_nodes.push(((*old).clone(), n.clone())),
            Some(_) => {}
        }
    }
    for n in stored_nodes {
        if !desired_n.contains(n.id.as_str()) {
            diff.removed_nodes.push(n.clone());
        }
    }
    for e in &desired.edges {
        match stored_e.get(e.id.as_str()) {
            None => diff.added_edges.push(e.clone()),
            Some(old) if !same_edge(old, e) => diff.changed_edges.push(((*old).clone(), e.clone())),
            Some(_) => {}
        }
    }
    for e in stored_edges {
        if !desired_e.contains(e.id.as_str()) {
            diff.removed_edges.push(e.clone());
        }
    }
    diff
}

pub struct TopologyBuilder {
    store: Arc<TopologyStore>,
    services: Arc<Vec<ServiceSpec>>,
    /// One reconciliation at a time.
    running: Arc<Mutex<()>>,
}

impl Clone for TopologyBuilder {
    fn clone(&self) -> Self {
        Self {
            store: Arc::clone(&self.store),
            services: Arc::clone(&self.services),
            running: Arc::clone(&self.running),
        }
    }
}

impl TopologyBuilder {
    pub fn new(store: Arc<TopologyStore>) -> Self {
        Self {
            store,
            services: Arc::new(Vec::new()),
            running: Arc::new(Mutex::new(())),
        }
    }

    /// Service nodes (and their dependencies) to keep in the graph.
    pub fn with_services(mut self, services: Vec<ServiceSpec>) -> Self {
        self.services = Arc::new(services);
        self
    }

    /// Discovers the local interfaces and routes and reconciles the graph.
    pub async fn build_from_discovery(&self) -> Result<ReconcileOutcome> {
        let interfaces = discover_interfaces().await?;
        let routes = discover_routes().await?;
        self.reconcile(&interfaces, &routes).await
    }

    /// Reconciles the stored graph with the given discovery data (see module docs).
    pub async fn reconcile(
        &self,
        interfaces: &[LocalInterface],
        routes: &[RouteEntry],
    ) -> Result<ReconcileOutcome> {
        let _running = self.running.lock().await;
        let now = Utc::now();
        let all_nodes = self.store.list_nodes().await?;
        let all_edges = self.store.list_edges().await?;
        let (stored_nodes, foreign_nodes): (Vec<_>, Vec<_>) =
            all_nodes.into_iter().partition(owned_node);
        let stored_edges: Vec<TopologyEdge> = all_edges.into_iter().filter(owned_edge).collect();

        let latest_checks = self.latest_checks(now).await?;
        let mut desired = desired_topology(interfaces, routes, &self.services, now);
        if !routes.iter().any(RouteEntry::is_default) {
            keep_last_gateways(&mut desired, &stored_nodes, &stored_edges, &latest_checks);
        }
        apply_states(&mut desired, &latest_checks);

        // Edges need both ends (foreign keys): an explicit depends_on may point at a
        // node another source owns (an SNMP device) or at nothing at all.
        let existing: HashSet<String> = desired
            .nodes
            .iter()
            .map(|n| n.id.clone())
            .chain(foreign_nodes.iter().map(|n| n.id.clone()))
            .collect();
        desired.edges.retain(|e| {
            let ok = existing.contains(&e.source) && existing.contains(&e.target);
            if !ok {
                tracing::warn!(
                    "Topology edge {} skipped: {} or {} is not a known node",
                    e.id,
                    e.source,
                    e.target
                );
            }
            ok
        });

        let diff = structural_diff(&stored_nodes, &stored_edges, &desired);
        let created: HashMap<&str, DateTime<Utc>> = stored_nodes
            .iter()
            .map(|n| (n.id.as_str(), n.created_at))
            .collect();
        let edge_created: HashMap<&str, DateTime<Utc>> = stored_edges
            .iter()
            .map(|e| (e.id.as_str(), e.created_at))
            .collect();

        for e in &diff.removed_edges {
            self.store.delete_edge(&e.id).await?;
        }
        for n in &diff.removed_nodes {
            self.store.delete_node(&n.id).await?;
        }
        for n in &mut desired.nodes {
            if let Some(at) = created.get(n.id.as_str()) {
                n.created_at = *at;
            }
            self.store.upsert_node(n).await?;
        }
        for e in &mut desired.edges {
            if let Some(at) = edge_created.get(e.id.as_str()) {
                e.created_at = *at;
            }
            self.store.upsert_edge(e).await?;
        }

        let mut outcome = ReconcileOutcome {
            diff,
            snapshot_id: None,
            initial: stored_nodes.is_empty(),
        };
        if outcome.changed() {
            let snapshot = self.graph().await?.to_snapshot();
            self.store.create_snapshot(&snapshot).await?;
            self.store.prune_snapshots(SNAPSHOTS_KEPT).await?;
            outcome.snapshot_id = Some(snapshot.id);
        }
        Ok(outcome)
    }

    /// Latest result (up/down) of every entity checked in the last hour.
    async fn latest_checks(&self, now: DateTime<Utc>) -> Result<HashMap<String, bool>> {
        let since = (now - Duration::hours(1)).to_rfc3339();
        let rows: Vec<(String, bool)> = sqlx::query_as(
            "SELECT c.entity_id, c.success FROM check_results c JOIN \
             (SELECT entity_id, MAX(observed_at) AS last FROM check_results \
              WHERE observed_at >= ? GROUP BY entity_id) l \
             ON c.entity_id = l.entity_id AND c.observed_at = l.last",
        )
        .bind(since)
        .fetch_all(self.store.pool())
        .await?;
        Ok(rows.into_iter().collect())
    }

    /// The persisted graph (all sources).
    pub async fn graph(&self) -> Result<TopologyGraph> {
        let mut graph = TopologyGraph::new();
        for n in self.store.list_nodes().await? {
            graph.add_node(n);
        }
        for e in self.store.list_edges().await? {
            graph.add_edge(e)?;
        }
        Ok(graph)
    }

    pub async fn snapshot(&self) -> Result<TopologySnapshot> {
        Ok(self.graph().await?.to_snapshot())
    }

    pub async fn export_mermaid(&self) -> Result<String> {
        Ok(self.graph().await?.to_mermaid())
    }

    pub async fn export_dot(&self) -> Result<String> {
        Ok(self.graph().await?.to_dot())
    }

    pub async fn export_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(&self.snapshot().await?)?)
    }

    /// Adds SNMP devices and their interfaces (deterministic ids, provenance `snmp`).
    pub async fn build_from_snmp(&self, snmp_data: &[SnmpDeviceData]) -> Result<()> {
        let _running = self.running.lock().await;
        let now = Utc::now();
        for device in snmp_data {
            let device_id = format!("device-{}", device.address);
            let device_node = node(
                device_id.clone(),
                TopologyNodeType::Device,
                device
                    .sys_name
                    .clone()
                    .unwrap_or_else(|| device.address.to_string()),
                props(
                    &[
                        ("sys_descr", serde_json::json!(device.sys_descr)),
                        ("sys_object_id", serde_json::json!(device.sys_object_id)),
                        ("sys_up_time", serde_json::json!(device.sys_up_time)),
                        ("sys_name", serde_json::json!(device.sys_name)),
                        ("sys_location", serde_json::json!(device.sys_location)),
                        ("evidence", serde_json::json!("snmp")),
                    ],
                    "snmp",
                ),
                NodeState::Online,
                now,
            );
            self.store.upsert_node(&device_node).await?;
            for iface in &device.interfaces {
                let iface_id = format!("iface-{}-{}", device.address, iface.if_index);
                let iface_node = node(
                    iface_id.clone(),
                    TopologyNodeType::Interface,
                    iface
                        .if_name
                        .clone()
                        .unwrap_or_else(|| format!("if{}", iface.if_index)),
                    props(
                        &[
                            ("if_descr", serde_json::json!(iface.if_descr)),
                            ("if_type", serde_json::json!(iface.if_type)),
                            ("if_mtu", serde_json::json!(iface.if_mtu)),
                            ("if_speed", serde_json::json!(iface.if_speed)),
                            ("if_high_speed", serde_json::json!(iface.if_high_speed)),
                            ("if_admin_status", serde_json::json!(iface.if_admin_status)),
                            ("if_oper_status", serde_json::json!(iface.if_oper_status)),
                            ("evidence", serde_json::json!("snmp")),
                        ],
                        "snmp",
                    ),
                    match iface.if_oper_status {
                        1 => NodeState::Online,
                        2 => NodeState::Offline,
                        3 => NodeState::Degraded,
                        _ => NodeState::Unknown,
                    },
                    now,
                );
                self.store.upsert_node(&iface_node).await?;
                self.store
                    .upsert_edge(&edge(
                        TopologyEdgeType::Contains,
                        &device_id,
                        &iface_id,
                        Provenance::Snmp,
                        1.0,
                        now,
                    ))
                    .await?;
            }
        }
        Ok(())
    }
}

// SNMP device data structure for topology building
#[derive(Debug, Clone)]
pub struct SnmpDeviceData {
    pub address: std::net::IpAddr,
    pub sys_descr: String,
    pub sys_object_id: String,
    pub sys_up_time: u64,
    pub sys_contact: Option<String>,
    pub sys_name: Option<String>,
    pub sys_location: Option<String>,
    pub sys_services: u32,
    pub interfaces: Vec<SnmpInterfaceData>,
}

#[derive(Debug, Clone)]
pub struct SnmpInterfaceData {
    pub if_index: u32,
    pub if_name: Option<String>,
    pub if_descr: String,
    pub if_type: u32,
    pub if_mtu: u32,
    pub if_speed: u64,
    pub if_admin_status: u32,
    pub if_oper_status: u32,
    pub if_in_octets: u64,
    pub if_out_octets: u64,
    pub if_high_speed: Option<u64>,
}

impl Default for SnmpDeviceData {
    fn default() -> Self {
        Self {
            address: std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            sys_descr: String::new(),
            sys_object_id: String::new(),
            sys_up_time: 0,
            sys_contact: None,
            sys_name: None,
            sys_location: None,
            sys_services: 0,
            interfaces: Vec::new(),
        }
    }
}
