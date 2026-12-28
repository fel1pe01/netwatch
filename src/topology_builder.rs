//! Topology from local discovery, SNMP and configured services, reconciled incrementally
//! (Objective 2).
//!
//! Every run computes the part of the graph this module owns (local devices,
//! interfaces, subnets and gateways from discovery; service nodes from the synthetic
//! checks; what [`crate::topology_neighbors`] knows of others) with deterministic ids,
//! compares it with what is stored and applies only the difference: new nodes/edges are
//! added, vanished ones removed, the rest refreshed. A snapshot and a `topology_changed`
//! event are produced only when the structure changed. Nodes and edges that something else
//! wrote are left alone.

use anyhow::Result;
use chrono::{DateTime, Duration, Utc};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use sqlx::SqlitePool;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::Mutex;

use crate::config::{web_url, SyntheticCheck};
use crate::discovery::interfaces::{discover_interfaces, LocalInterface};
use crate::discovery::routing::{discover_routes, is_link_local, RouteEntry};
use crate::events::{EntityType, Event, EventEvidence, EventType, Severity, TopologyDiffEvidence};
use crate::incident_report::redact_str;
use crate::silences::ip_literal;
use crate::topology::{
    Dependencies, NodeState, Provenance, TopologyDiff, TopologyEdge, TopologyEdgeType,
    TopologyGraph, TopologyNode, TopologyNodeType, TopologySnapshot,
};
use crate::topology_neighbors::{Others, LLDP_EVIDENCE, NEIGHBOR_EVIDENCE};
use crate::topology_store::{GraphChange, TopologyStore};

/// Property naming the source that owns a node.
pub const MANAGED_BY: &str = "managed_by";
pub(crate) const BY_DISCOVERY: &str = "discovery";
pub(crate) const BY_SNMP: &str = "snmp";
const BY_CONFIG: &str = "config";
/// `evidence` values of nodes written by older versions (random ids, duplicated
/// edges): treated as owned so the first reconciliation cleans them up.
const LEGACY_EVIDENCE: [&str; 3] = ["local_interface", "routing_table", "health_check"];
/// Prefix of the deterministic ids of the edges owned here.
pub const EDGE_PREFIX: &str = "nw:";
/// Snapshots kept; one is written per structural change.
pub const SNAPSHOTS_KEPT: u32 = 200;
/// Metadata of the event of a change that is only about which neighbours are around.
pub const ONLY_NEIGHBORS: &str = "only_neighbors";
/// Default gateways that are watched. A host has one or two, but anyone in an IPv6 network can
/// announce as many as they like.
pub const MAX_GATEWAYS: usize = 8;

/// Deterministic edge id: the same relationship always gets the same id.
pub fn edge_id(edge_type: &TopologyEdgeType, source: &str, target: &str) -> String {
    format!("{EDGE_PREFIX}{edge_type}:{source}->{target}")
}

pub fn gateway_node_id(ip: &str) -> String {
    format!("gateway-{ip}")
}

pub(crate) fn subnet_node_id(cidr: &str) -> String {
    format!("subnet-{}", cidr.replace(['.', ':', '/'], "-"))
}

/// The routes, without those of the default gateways that exceed [`MAX_GATEWAYS`]. The ones of
/// IPv4 come first, and then the ones that have been answering for longest: an invented one has
/// no past.
pub(crate) async fn watched_routes(
    pool: &SqlitePool,
    mut routes: Vec<RouteEntry>,
) -> Result<Vec<RouteEntry>> {
    let gateways: BTreeSet<&str> = routes
        .iter()
        .filter(|r| r.is_default())
        .filter_map(|r| r.gateway.as_deref())
        .collect();
    if gateways.len() <= MAX_GATEWAYS {
        return Ok(routes);
    }
    let ids: Vec<String> = gateways.iter().map(|ip| gateway_node_id(ip)).collect();
    let answering_since: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT value, (SELECT MIN(observed_at) FROM check_results \
                        WHERE entity_id = value AND success = 1) FROM json_each(?)",
    )
    .bind(serde_json::to_string(&ids)?)
    .fetch_all(pool)
    .await?;
    let answering_since: HashMap<String, String> = answering_since
        .into_iter()
        .filter_map(|(id, since)| Some((id, since?)))
        .collect();
    let mut gateways: Vec<String> = gateways.into_iter().map(str::to_string).collect();
    gateways.sort_by_cached_key(|ip| {
        let since = answering_since.get(&gateway_node_id(ip));
        (ip.contains(':'), since.is_none(), since.cloned())
    });
    tracing::debug!(
        "{} default gateways: only {MAX_GATEWAYS} are watched",
        gateways.len()
    );
    gateways.truncate(MAX_GATEWAYS);
    routes.retain(|r| !r.is_default() || r.gateway.as_ref().is_none_or(|g| gateways.contains(g)));
    Ok(routes)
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
                // A `viewer` reads the graph: without the password of a URL or its parameters
                target: redact_str(&c.target),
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
    /// Position of each node.
    positions: HashMap<String, usize>,
    edge_ids: HashSet<String>,
}

impl DesiredTopology {
    /// Adds a node, unless there is one with that id. Returns whether it was added.
    pub(crate) fn add_node(&mut self, node: TopologyNode) -> bool {
        if self.has(&node.id) {
            return false;
        }
        self.positions.insert(node.id.clone(), self.nodes.len());
        self.nodes.push(node);
        true
    }

    /// Adds an edge, unless the same relationship is there: what was said first stays.
    pub(crate) fn add_edge(&mut self, edge: TopologyEdge) {
        if self.edge_ids.insert(edge.id.clone()) {
            self.edges.push(edge);
        }
    }

    pub(crate) fn has(&self, id: &str) -> bool {
        self.positions.contains_key(id)
    }

    pub(crate) fn node_mut(&mut self, id: &str) -> Option<&mut TopologyNode> {
        self.nodes.get_mut(*self.positions.get(id)?)
    }
}

/// Structural changes applied by one reconciliation.
#[derive(Debug, Clone)]
pub struct ReconcileOutcome {
    pub diff: TopologyDiff,
    /// Snapshot written for this change (`None` when nothing changed, or only neighbours).
    pub snapshot_id: Option<String>,
    /// There was no graph before: this is not a change of the network.
    pub initial: bool,
    /// All that changed is which neighbours are around: machines that come and go do not make
    /// another network, and no alert is wanted for each of them.
    pub only_neighbors: bool,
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
        // Which properties, but not their values: viewers read the events, and not the MACs
        let changes: BTreeMap<&str, Vec<&str>> = self
            .diff
            .changed_nodes
            .iter()
            .map(|(old, new)| (new.id.as_str(), changed_fields(old, new)))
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
        .with_metadata("changes".to_string(), serde_json::json!(changes))
        .with_metadata(
            ONLY_NEIGHBORS.to_string(),
            serde_json::json!(self.only_neighbors),
        )
        .with_metadata("summary".to_string(), serde_json::json!(self.summary()))
        .with_metadata("initial".to_string(), serde_json::json!(self.initial))
        .with_metadata(
            "snapshot_id".to_string(),
            serde_json::json!(self.snapshot_id),
        )
    }
}

/// Whether a change is only about the neighbours: the hosts of the networks of this one, and
/// what the polled devices see through LLDP. `nodes` and `edges` are those of before and after.
fn only_neighbors<'a>(
    diff: &TopologyDiff,
    nodes: impl Iterator<Item = &'a TopologyNode>,
    edges: impl Iterator<Item = &'a TopologyEdge>,
) -> bool {
    let mut neighbors = HashSet::new();
    let mut ports = HashSet::new();
    for node in nodes {
        match node.properties.get("evidence").and_then(|v| v.as_str()) {
            Some(NEIGHBOR_EVIDENCE | LLDP_EVIDENCE) => neighbors.insert(node.id.as_str()),
            // A port of a polled device is there because of what is plugged to it
            Some("snmp") if node.node_type == TopologyNodeType::Interface => {
                ports.insert(node.id.as_str())
            }
            _ => false,
        };
    }
    for edge in edges {
        for (end, other) in [(&edge.source, &edge.target), (&edge.target, &edge.source)] {
            let between_devices = edge.edge_type == TopologyEdgeType::L2Adjacency
                && !neighbors.contains(other.as_str());
            if between_devices {
                ports.remove(end.as_str());
            }
        }
    }
    let neighbor = |id: &str| neighbors.contains(id) || ports.contains(id);
    let link = |e: &TopologyEdge| {
        matches!(e.provenance, Provenance::Arp | Provenance::Ndp)
            || neighbor(&e.source)
            || neighbor(&e.target)
    };
    diff.added_nodes
        .iter()
        .chain(&diff.removed_nodes)
        .chain(diff.changed_nodes.iter().map(|(_, new)| new))
        .all(|node| neighbor(&node.id))
        && diff
            .added_edges
            .iter()
            .chain(&diff.removed_edges)
            .chain(diff.changed_edges.iter().map(|(_, new)| new))
            .all(link)
}

/// The names of what differs between two versions of a node.
fn changed_fields<'a>(old: &'a TopologyNode, new: &'a TopologyNode) -> Vec<&'a str> {
    let mut fields: Vec<&str> = old
        .properties
        .keys()
        .chain(new.properties.keys())
        .filter(|key| old.properties.get(*key) != new.properties.get(*key))
        .map(String::as_str)
        .collect();
    if old.label != new.label {
        fields.push("label");
    }
    if old.node_type != new.node_type {
        fields.push("node_type");
    }
    fields.sort_unstable();
    fields.dedup();
    fields
}

pub(crate) fn props(
    pairs: &[(&str, serde_json::Value)],
    owner: &str,
) -> HashMap<String, serde_json::Value> {
    let mut map: HashMap<String, serde_json::Value> = pairs
        .iter()
        .filter(|(_, v)| !v.is_null())
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect();
    map.insert(MANAGED_BY.to_string(), serde_json::json!(owner));
    map
}

pub(crate) fn node(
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

pub(crate) fn edge(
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

/// The route the kernel would take to `ip`: the most specific one, and the cheapest of those.
pub(crate) fn route_for(routes: &[RouteEntry], ip: IpAddr) -> Option<&RouteEntry> {
    routes
        .iter()
        .filter_map(|r| r.network().map(|network| (r, network)))
        .filter(|(_, network)| network.contains(&ip))
        .min_by_key(|(r, network)| (Reverse(network.prefix_len()), r.metric.unwrap_or(0)))
        .map(|(r, _)| r)
}

/// The network an interface is in: the one of its connected route, or the usual size with less
/// confidence. Link-local addresses are on every link: they put it in none.
pub(crate) fn subnet_of(
    ip: IpAddr,
    interface: &str,
    routes: &[RouteEntry],
) -> Option<(IpNet, f64)> {
    if ip.is_loopback() && ip.is_ipv6() || matches!(ip, IpAddr::V6(ip) if is_link_local(&ip)) {
        return None;
    }
    let connected = routes
        .iter()
        .filter(|r| r.gateway.is_none() && r.interface == interface)
        .filter_map(RouteEntry::network)
        .filter(|n| (1..n.max_prefix_len()).contains(&n.prefix_len()) && n.contains(&ip))
        .max_by_key(IpNet::prefix_len);
    if let Some(network) = connected {
        return Some((network.trunc(), 1.0));
    }
    let assumed = match ip {
        // The one that needs no guess, and that has no route in the main table
        IpAddr::V4(ip) if ip.is_loopback() => IpNet::V4(Ipv4Net::new(ip, 8).ok()?),
        IpAddr::V4(ip) => IpNet::V4(Ipv4Net::new(ip, 24).ok()?),
        IpAddr::V6(ip) => IpNet::V6(Ipv6Net::new(ip, 64).ok()?),
    };
    Some((assumed.trunc(), 0.5))
}

fn oper_state(state: Option<&str>) -> NodeState {
    match state {
        Some("up") => NodeState::Online,
        Some("down") => NodeState::Offline,
        _ => NodeState::Unknown,
    }
}

/// The default gateways of the stored graph that stay although their routes are gone, and the
/// edges that touch them.
struct KeptGateways<'a> {
    nodes: Vec<&'a TopologyNode>,
    edges: Vec<&'a TopologyEdge>,
}

impl<'a> KeptGateways<'a> {
    /// A link that goes down takes its routes with it, and then the gateway is what explains the
    /// failures behind it: it stays while it is being checked, unless its family (IPv4 or IPv6)
    /// has another way out.
    fn choose(
        nodes: &'a [TopologyNode],
        edges: &'a [TopologyEdge],
        routes: &[RouteEntry],
        latest_checks: &HashMap<String, bool>,
    ) -> Self {
        let gateways: HashSet<&str> = edges
            .iter()
            .filter(|e| e.edge_type == TopologyEdgeType::GatewayOf)
            .map(|e| e.source.as_str())
            .filter(|id| latest_checks.contains_key(*id))
            .collect();
        let has_way_out = |family: &str| {
            let mut routes = routes.iter().filter(|r| r.is_default());
            routes.any(|r| r.family() == family)
        };
        let (ipv4, ipv6) = (has_way_out("ipv4"), has_way_out("ipv6"));
        let nodes: Vec<&TopologyNode> = nodes
            .iter()
            .filter(|n| gateways.contains(n.id.as_str()))
            .filter(|n| match n.label.contains(':') {
                true => !ipv6,
                false => !ipv4,
            })
            .collect();
        let kept: HashSet<&str> = nodes.iter().map(|n| n.id.as_str()).collect();
        let edges = edges
            .iter()
            .filter(|e| kept.contains(e.source.as_str()) || kept.contains(e.target.as_str()))
            .collect();
        Self { nodes, edges }
    }

    /// Adds back what hangs from the gateways. What depends on something else by now no longer
    /// needs them.
    fn add_edges(&self, desired: &mut DesiredTopology) {
        let depends: HashSet<String> = desired
            .edges
            .iter()
            .filter(|e| e.edge_type == TopologyEdgeType::DependsOn)
            .map(|e| e.source.clone())
            .collect();
        for edge in &self.edges {
            let replaced =
                edge.edge_type == TopologyEdgeType::DependsOn && depends.contains(&edge.source);
            if !replaced && desired.has(&edge.source) && desired.has(&edge.target) {
                desired.add_edge((*edge).clone());
            }
        }
    }
}

/// Builds the owned part of the graph from discovery, SNMP and configured services.
fn desired_topology(
    interfaces: &[LocalInterface],
    routes: &[RouteEntry],
    kept: &KeptGateways,
    others: &Others,
    services: &[ServiceSpec],
    now: DateTime<Utc>,
) -> DesiredTopology {
    let mut desired = DesiredTopology::default();
    for iface in interfaces {
        add_interface(&mut desired, iface, routes, now);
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
        desired.add_node(node(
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
        ));
        desired.add_edge(edge(
            TopologyEdgeType::RoutesThrough,
            &format!("iface-{}", route.interface),
            &gateway_id,
            Provenance::RoutingTable,
            0.95,
            now,
        ));
        if route.is_default() {
            // The default gateway serves the device of the interface it is reached by.
            desired.add_edge(edge(
                TopologyEdgeType::GatewayOf,
                &gateway_id,
                &format!("device-{}", route.interface),
                Provenance::RoutingTable,
                0.95,
                now,
            ));
        }
    }

    // Before the neighbours, which would take them for one more host
    for gateway in &kept.nodes {
        desired.add_node(TopologyNode {
            state: NodeState::Unknown,
            ..(*gateway).clone()
        });
    }
    let owners = others.add_to(&mut desired, interfaces, routes, now);

    for service in services {
        desired.add_node(node(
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
        ));
        // Explicit dependency, or else who has the address of the target, or the gateway the
        // routing table sends it to. Host names are not resolved here: no edge without evidence.
        let address = || match service.protocol.as_str() {
            "http" | "https" => ip_literal(&web_url(&service.protocol, &service.target)),
            _ => ip_literal(&service.target),
        };
        let dependency = match &service.depends_on {
            Some(id) => Some((id.clone(), Provenance::Manual, 1.0)),
            None => address().and_then(|ip| match owners.get(&ip.to_string()) {
                Some(owner) => Some((owner.node.clone(), owner.provenance.clone(), 0.95)),
                None => route_for(routes, ip)
                    .and_then(|r| r.gateway.as_deref())
                    .map(|gw| (gateway_node_id(gw), Provenance::RoutingTable, 0.9)),
            }),
        };
        if let Some((upstream, provenance, confidence)) = dependency {
            if upstream != service.id {
                desired.add_edge(edge(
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
    kept.add_edges(&mut desired);
    desired
}

/// An interface of this host, the device it stands for and the networks it is in.
fn add_interface(
    desired: &mut DesiredTopology,
    iface: &LocalInterface,
    routes: &[RouteEntry],
    now: DateTime<Utc>,
) {
    let device_id = format!("device-{}", iface.name);
    let iface_id = format!("iface-{}", iface.name);
    let state = oper_state(iface.oper_state.as_deref());
    desired.add_node(node(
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
    ));
    desired.add_node(node(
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
    ));
    desired.add_edge(edge(
        TopologyEdgeType::Contains,
        &device_id,
        &iface_id,
        Provenance::Discovery,
        1.0,
        now,
    ));

    let addresses = [iface.ipv4.as_deref(), iface.ipv6.as_deref()];
    for ip in addresses
        .into_iter()
        .flatten()
        .filter_map(|a| a.parse().ok())
    {
        let Some((network, confidence)) = subnet_of(ip, &iface.name, routes) else {
            continue;
        };
        let cidr = network.to_string();
        let subnet_id = subnet_node_id(&cidr);
        let evidence = match confidence {
            1.0 => "routing_table",
            _ => "assumed_prefix",
        };
        desired.add_node(node(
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
        ));
        desired.add_edge(edge(
            TopologyEdgeType::ConnectedTo,
            &iface_id,
            &subnet_id,
            Provenance::Discovery,
            confidence,
            now,
        ));
    }
}

/// Visual states: what has checks (gateways, services and SNMP devices), from the latest one;
/// anything that depends on an offline gateway/upstream, also through others, is `degraded`
/// (not `offline`): the problem is upstream. What passes its own check is not:
/// it was seen working.
pub fn apply_states(desired: &mut DesiredTopology, latest_checks: &HashMap<String, bool>) {
    for n in desired.nodes.iter_mut() {
        match latest_checks.get(&n.id) {
            Some(true) => n.state = NodeState::Online,
            Some(false) => n.state = NodeState::Offline,
            None => {}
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
        Some(owner) => [BY_DISCOVERY, BY_CONFIG, BY_SNMP].contains(&owner),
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

/// What changed in the structure of a graph, given as its nodes and edges.
pub fn structural_diff(
    (stored_nodes, stored_edges): (&[TopologyNode], &[TopologyEdge]),
    (nodes, edges): (&[TopologyNode], &[TopologyEdge]),
) -> TopologyDiff {
    let stored_n: HashMap<&str, &TopologyNode> =
        stored_nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let stored_e: HashMap<&str, &TopologyEdge> =
        stored_edges.iter().map(|e| (e.id.as_str(), e)).collect();
    let desired_n: HashSet<&str> = nodes.iter().map(|n| n.id.as_str()).collect();
    let desired_e: HashSet<&str> = edges.iter().map(|e| e.id.as_str()).collect();
    let mut diff = TopologyDiff {
        added_nodes: Vec::new(),
        removed_nodes: Vec::new(),
        added_edges: Vec::new(),
        removed_edges: Vec::new(),
        changed_nodes: Vec::new(),
        changed_edges: Vec::new(),
    };
    for n in nodes {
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
    for e in edges {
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
        let routes = watched_routes(self.store.pool(), routes.to_vec()).await?;
        let (all_nodes, all_edges) = self.store.graph().await?;
        let (stored_nodes, foreign_nodes): (Vec<_>, Vec<_>) =
            all_nodes.into_iter().partition(owned_node);
        let stored_edges: Vec<TopologyEdge> = all_edges.into_iter().filter(owned_edge).collect();

        let latest_checks = self.latest_checks(now).await?;
        let others = Others::read(self.store.pool(), now).await?;
        let kept = KeptGateways::choose(&stored_nodes, &stored_edges, &routes, &latest_checks);
        let mut desired =
            desired_topology(interfaces, &routes, &kept, &others, &self.services, now);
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

        let diff = structural_diff(
            (&stored_nodes, &stored_edges),
            (&desired.nodes, &desired.edges),
        );
        let created: HashMap<&str, DateTime<Utc>> = stored_nodes
            .iter()
            .map(|n| (n.id.as_str(), n.created_at))
            .collect();
        let edge_created: HashMap<&str, DateTime<Utc>> = stored_edges
            .iter()
            .map(|e| (e.id.as_str(), e.created_at))
            .collect();
        for n in &mut desired.nodes {
            if let Some(at) = created.get(n.id.as_str()) {
                n.created_at = *at;
            }
        }
        for e in &mut desired.edges {
            if let Some(at) = edge_created.get(e.id.as_str()) {
                e.created_at = *at;
            }
        }
        self.store
            .apply(GraphChange {
                removed_nodes: &diff.removed_nodes,
                removed_edges: &diff.removed_edges,
                nodes: &desired.nodes,
                edges: &desired.edges,
            })
            .await?;

        let mut outcome = ReconcileOutcome {
            only_neighbors: only_neighbors(
                &diff,
                stored_nodes.iter().chain(&desired.nodes),
                stored_edges.iter().chain(&desired.edges),
            ),
            diff,
            snapshot_id: None,
            initial: stored_nodes.is_empty(),
        };
        // Visitors must not push the versions of the network out of the history
        if outcome.changed() && (outcome.initial || !outcome.only_neighbors) {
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
              WHERE observed_at >= ? AND observed_at <= ? GROUP BY entity_id) l \
             ON c.entity_id = l.entity_id AND c.observed_at = l.last",
        )
        .bind(since)
        .bind(crate::storage::not_ahead(now))
        .fetch_all(self.store.pool())
        .await?;
        Ok(rows.into_iter().collect())
    }

    /// The persisted graph (all sources).
    pub async fn graph(&self) -> Result<TopologyGraph> {
        let (nodes, edges) = self.store.graph().await?;
        TopologyGraph::from_parts(nodes, edges)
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
}
