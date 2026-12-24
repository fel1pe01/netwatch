//! What others add to the topology (Objective 2): the devices polled by SNMP, what is plugged
//! to their ports (LLDP), and the neighbours of this host (ARP and IPv6 neighbour discovery).
//!
//! The same machine may be known by several names. The address tells a polled device from a
//! gateway or a neighbour, and LLDP is matched by the identifier of the chassis, by a name that
//! nobody else has or by a MAC address. What matches nothing gets a node of its own.
//!
//! Viewers and the events read the ids, so none of them has a MAC address: neither in a name that
//! others chose nor in an IPv6 address.

use crate::discovery::interfaces::LocalInterface;
use crate::discovery::routing::{is_link_local, RouteEntry};
use crate::mac::reveals_mac;
use crate::neighbor_store::{self, NeighborRow};
use crate::topology::{NodeState, Provenance, TopologyEdgeType, TopologyNodeType};
use crate::topology_builder::{
    edge, gateway_node_id, node, props, route_for, DesiredTopology, BY_DISCOVERY, BY_SNMP,
};
use anyhow::Result;
use chrono::{DateTime, Duration, Utc};
use serde_json::json;
use sqlx::SqlitePool;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

/// `evidence` of the nodes of the neighbours of this host.
pub const NEIGHBOR_EVIDENCE: &str = "neighbor";
/// `evidence` of the nodes that only LLDP knows.
pub const LLDP_EVIDENCE: &str = "lldp";
/// A neighbour stays in the graph this long after it was last seen: many sleep or are carried
/// in and out, which is no change of the network.
const PRESENT: Duration = Duration::hours(24);
/// Neighbours in the graph, the ones known for longest first.
const MAX_HOSTS: usize = 256;
/// LLDP announcements taken into account, of all the devices.
const MAX_LINKS: i64 = 2048;
/// What a device said longer ago than this says nothing about the present.
const FRESH: Duration = Duration::hours(1);

#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct Device {
    target_id: String,
    /// `ip:port`
    address: String,
    sys_name: Option<String>,
    vendor: Option<String>,
    model: Option<String>,
    sys_location: Option<String>,
    site: Option<String>,
    device_type: Option<String>,
    tags: String,
    lldp_chassis_id: Option<String>,
}

impl Device {
    fn ip(&self) -> Option<IpAddr> {
        self.address.rsplit_once(':')?.0.parse().ok()
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct Port {
    target_id: String,
    if_index: i64,
    if_name: String,
    if_descr: String,
    oper_status: i64,
    observed_at: String,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct Link {
    target_id: String,
    local_port_num: i64,
    local_if_index: Option<i64>,
    chassis_id: String,
    port_id: String,
    port_descr: Option<String>,
    sys_name: Option<String>,
    sys_descr: Option<String>,
    observed_at: String,
}

/// What the database knows about others.
#[derive(Debug, Clone, Default)]
pub struct Others {
    pub(crate) devices: Vec<Device>,
    pub(crate) ports: Vec<Port>,
    pub(crate) links: Vec<Link>,
    pub(crate) neighbors: Vec<NeighborRow>,
}

impl Others {
    pub async fn read(pool: &SqlitePool, now: DateTime<Utc>) -> Result<Self> {
        Ok(Self {
            devices: sqlx::query_as(
                "SELECT target_id, address, sys_name, vendor, model, sys_location, site, \
                        device_type, tags, lldp_chassis_id FROM snmp_devices ORDER BY target_id",
            )
            .fetch_all(pool)
            .await?,
            // Of all the devices: a link can end in one that has no LLDP-MIB
            ports: sqlx::query_as(
                "SELECT target_id, if_index, if_name, if_descr, oper_status, observed_at \
                 FROM snmp_interfaces WHERE EXISTS (SELECT 1 FROM snmp_lldp_neighbors) \
                 ORDER BY target_id, if_index",
            )
            .fetch_all(pool)
            .await?,
            links: sqlx::query_as(
                "SELECT target_id, local_port_num, local_if_index, chassis_id, port_id, \
                        port_descr, sys_name, sys_descr, observed_at FROM snmp_lldp_neighbors \
                 ORDER BY target_id, local_port_num, remote_index LIMIT ?",
            )
            .bind(MAX_LINKS)
            .fetch_all(pool)
            .await?,
            // A host has several addresses, and those of IPv6 come and go
            neighbors: neighbor_store::seen_since(pool, now - PRESENT, 16 * MAX_HOSTS).await?,
        })
    }

    /// Adds what is known to the graph of this host. Returns who has each address, as written
    /// by [`scoped`].
    pub(crate) fn add_to(
        &self,
        desired: &mut DesiredTopology,
        interfaces: &[LocalInterface],
        routes: &[RouteEntry],
        now: DateTime<Utc>,
    ) -> HashMap<String, Owner> {
        let mut owners = self.add_devices(desired, routes, now);
        let macs = self.add_neighbors(desired, interfaces, &mut owners, now);
        self.add_links(desired, &macs, now);
        owners
    }

    fn add_devices(
        &self,
        desired: &mut DesiredTopology,
        routes: &[RouteEntry],
        now: DateTime<Utc>,
    ) -> HashMap<String, Owner> {
        // Several devices can be behind one address, each at a port of it (NAT)
        let mut at: HashMap<IpAddr, usize> = HashMap::new();
        for ip in self.devices.iter().filter_map(Device::ip) {
            *at.entry(ip).or_default() += 1;
        }
        let mut owners: HashMap<String, Owner> = desired
            .nodes
            .iter()
            .filter(|n| n.node_type == TopologyNodeType::Gateway)
            .map(|n| {
                let owner = Owner {
                    node: n.id.clone(),
                    provenance: Provenance::RoutingTable,
                    gateway: true,
                };
                (n.label.clone(), owner)
            })
            .collect();
        for device in &self.devices {
            let ip = device.ip();
            let tags: Vec<String> = serde_json::from_str(&device.tags).unwrap_or_default();
            // Nothing that changes at every poll: that is no change of the network
            let properties = [
                ("ip", json!(ip)),
                ("sys_name", json!(device.sys_name)),
                ("vendor", json!(device.vendor)),
                ("model", json!(device.model)),
                ("location", json!(device.sys_location)),
                ("site", json!(device.site)),
                ("device_type", json!(device.device_type)),
                ("tags", json!((!tags.is_empty()).then_some(tags))),
                ("evidence", json!("snmp")),
            ];
            let label = device.sys_name.as_ref().unwrap_or(&device.target_id);
            let added = desired.add_node(node(
                device.target_id.clone(),
                TopologyNodeType::Device,
                label.clone(),
                props(&properties, BY_SNMP),
                NodeState::Unknown,
                now,
            ));
            let Some(ip) = ip.filter(|_| added) else {
                continue;
            };
            let address = ip.to_string();
            let alone = at.get(&ip) == Some(&1);
            let is_gateway = desired.has(&gateway_node_id(&address));
            if is_gateway && alone {
                // One machine, asked in two ways: a router that does not answer pings is known
                // to be down by its SNMP
                desired.add_edge(edge(
                    TopologyEdgeType::DependsOn,
                    &gateway_node_id(&address),
                    &device.target_id,
                    Provenance::Snmp,
                    0.95,
                    now,
                ));
            } else if let Some(gateway) = is_gateway
                .then_some(address.as_str())
                .or_else(|| route_for(routes, ip)?.gateway.as_deref())
                .map(gateway_node_id)
                .filter(|gateway| desired.has(gateway))
            {
                desired.add_edge(edge(
                    TopologyEdgeType::DependsOn,
                    &device.target_id,
                    &gateway,
                    Provenance::RoutingTable,
                    0.9,
                    now,
                ));
            }
            if alone {
                let owner = Owner {
                    node: device.target_id.clone(),
                    provenance: Provenance::Snmp,
                    gateway: is_gateway,
                };
                owners.insert(address, owner);
            }
        }
        owners
    }

    /// Returns the node of each MAC address.
    fn add_neighbors(
        &self,
        desired: &mut DesiredTopology,
        interfaces: &[LocalInterface],
        owners: &mut HashMap<String, Owner>,
        now: DateTime<Utc>,
    ) -> HashMap<String, String> {
        // One machine is one card on one interface, with all its addresses
        let mut machines: Vec<Vec<&NeighborRow>> = Vec::new();
        let mut known: HashMap<(&str, &str), usize> = HashMap::new();
        for neighbor in &self.neighbors {
            let interface = neighbor.interface.as_str();
            if !interfaces.iter().any(|i| i.name == interface) {
                continue;
            }
            let index = *known
                .entry((interface, neighbor.mac.as_str()))
                .or_insert(machines.len());
            match machines.get_mut(index) {
                Some(addresses) => addresses.push(neighbor),
                None => machines.push(vec![neighbor]),
            }
        }

        let mut macs = HashMap::new();
        let mut hosts = 0;
        for addresses in &machines {
            // The address it is known by: the oldest one of the most stable kind
            let Some((first, ip)) = addresses
                .iter()
                .filter_map(|n| Some((*n, n.address.parse::<IpAddr>().ok()?)))
                .min_by_key(|(_, ip)| match ip {
                    IpAddr::V4(_) => 0,
                    IpAddr::V6(ip) if is_link_local(ip) => 1,
                    IpAddr::V6(_) => 2,
                })
            else {
                continue;
            };
            let mac = first.mac.clone();
            let mut adjacent: Vec<String> = Vec::new();
            let known: Vec<(&Owner, bool)> = addresses
                .iter()
                .filter_map(|n| {
                    let owner = owners.get(&scoped(&n.address, &n.interface))?;
                    Some((owner, n.address.contains(':')))
                })
                .collect();
            if !known.is_empty() {
                // The gateways of IPv4 and of IPv6 are often one router, and then one outage.
                // Only those two: anyone in the network can answer for an address with the card
                // of another machine, whose outage would then hide the one of the gateway
                let gateway = known.iter().find(|(o, v6)| o.gateway && !v6);
                if let Some((machine, _)) = gateway {
                    for (other, _) in known.iter().filter(|(o, v6)| o.gateway && *v6) {
                        if other.node != machine.node {
                            desired.add_edge(edge(
                                TopologyEdgeType::DependsOn,
                                &other.node,
                                &machine.node,
                                Provenance::Ndp,
                                0.9,
                                now,
                            ));
                        }
                    }
                }
                // A router can also answer for the addresses of others (proxy ARP)
                let device = only(
                    known
                        .iter()
                        .filter(|(o, _)| o.provenance == Provenance::Snmp),
                );
                adjacent.extend(gateway.or(device).map(|(owner, _)| owner.node.clone()));
                adjacent.extend(known.iter().map(|(owner, _)| owner.node.clone()));
                for id in &adjacent {
                    if let Some(node) = desired.node_mut(id) {
                        node.properties.insert("mac".to_string(), json!(mac));
                    }
                }
            } else if hosts < MAX_HOSTS {
                hosts += 1;
                let address = scoped(&first.address, &first.interface);
                let id = match ip {
                    IpAddr::V4(ip) => format!("host-{ip}"),
                    IpAddr::V6(_) => format!("host-n{}", first.id),
                };
                let properties = [
                    ("ip", json!(address)),
                    ("mac", json!(mac)),
                    ("interface", json!(first.interface)),
                    ("evidence", json!(NEIGHBOR_EVIDENCE)),
                ];
                let state = match addresses.iter().any(|n| n.reachable) {
                    true => NodeState::Online,
                    false => NodeState::Unknown,
                };
                desired.add_node(node(
                    id.clone(),
                    TopologyNodeType::Device,
                    address,
                    props(&properties, BY_DISCOVERY),
                    state,
                    now,
                ));
                for n in addresses {
                    let owner = Owner {
                        node: id.clone(),
                        provenance: protocol(ip),
                        gateway: false,
                    };
                    owners.insert(scoped(&n.address, &n.interface), owner);
                }
                adjacent.push(id);
            }
            for id in &adjacent {
                desired.add_edge(edge(
                    TopologyEdgeType::L2Adjacency,
                    &format!("iface-{}", first.interface),
                    id,
                    protocol(ip),
                    0.9,
                    now,
                ));
            }
            if let Some(id) = adjacent.into_iter().next() {
                macs.insert(mac, id);
            }
        }
        macs
    }

    /// What LLDP says is at the other end of the ports of the polled devices.
    fn add_links(
        &self,
        desired: &mut DesiredTopology,
        macs: &HashMap<String, String>,
        now: DateTime<Utc>,
    ) {
        let remotes = self.remotes(desired, macs, now);
        let mut ports: HashMap<&str, Vec<&Port>> = HashMap::new();
        for port in &self.ports {
            ports.entry(&port.target_id).or_default().push(port);
        }
        let ports_of = |device: &str| ports.get(device).map_or(&[][..], Vec::as_slice);
        // Two polled devices report the same link, one from each end
        let mut links: BTreeMap<[&str; 2], BTreeSet<[End; 2]>> = BTreeMap::new();
        for link in &self.links {
            let Some(remote) = remotes.get(link.chassis_id.as_str()) else {
                continue;
            };
            let near = End {
                device: link.target_id.clone(),
                port: link.local_if_index,
            };
            let far = End {
                device: remote.clone(),
                port: port_named(ports_of(remote), link),
            };
            if near.device == far.device {
                continue;
            }
            let mut between = [link.target_id.as_str(), remote.as_str()];
            between.sort_unstable();
            let mut ends = [near, far];
            ends.sort_unstable();
            links.entry(between).or_default().insert(ends);
        }
        for mut ends in links.into_values() {
            // One of the ends may not know the port of the other: the full one says it all
            let whole = |ends: &[End; 2]| ends.iter().all(|end| end.port.is_some());
            if ends.iter().any(whole) {
                ends.retain(whole);
            }
            for ends in ends {
                for end in &ends {
                    add_port(desired, end, ports_of(&end.device), now);
                }
                let [a, b] = ends.map(|end| end.node());
                desired.add_edge(edge(
                    TopologyEdgeType::L2Adjacency,
                    &a,
                    &b,
                    Provenance::Lldp,
                    1.0,
                    now,
                ));
            }
        }
    }

    /// The node of each chassis that a device has seen, which is added if nobody else has it.
    fn remotes(
        &self,
        desired: &mut DesiredTopology,
        macs: &HashMap<String, String>,
        now: DateTime<Utc>,
    ) -> HashMap<&str, String> {
        let mut seen: BTreeMap<&str, Vec<&Link>> = BTreeMap::new();
        for link in &self.links {
            seen.entry(&link.chassis_id).or_default().push(link);
        }
        let name_of = |links: &[&Link]| links.iter().find_map(|l| l.sys_name.clone());
        // A name that two have (`localhost`, the one of the factory) names neither
        let mut chassis_named: HashMap<String, usize> = HashMap::new();
        for name in seen.values().filter_map(|links| name_of(links)) {
            *chassis_named.entry(name.to_lowercase()).or_default() += 1;
        }
        let mut remotes = HashMap::new();
        for (chassis, links) in &seen {
            let name =
                name_of(links).filter(|name| chassis_named.get(&name.to_lowercase()) == Some(&1));
            let has_chassis = |d: &&Device| d.lldp_chassis_id.as_deref() == Some(*chassis);
            let has_name = |d: &&Device| match (&d.lldp_chassis_id, &d.sys_name, &name) {
                (None, Some(own), Some(name)) => own.to_lowercase() == name.to_lowercase(),
                _ => false,
            };
            let polled = only(self.devices.iter().filter(has_chassis))
                .or_else(|| only(self.devices.iter().filter(has_name)));
            if let Some(device) = polled {
                remotes.insert(*chassis, device.target_id.clone());
                continue;
            }
            let host = std::iter::once(*chassis)
                .chain(links.iter().map(|l| l.port_id.as_str()))
                .find_map(|id| macs.get(id));
            if let Some(id) = host {
                if let (Some(host), Some(name)) = (desired.node_mut(id), name) {
                    if host.properties.get("evidence") == Some(&json!(NEIGHBOR_EVIDENCE)) {
                        host.label = name;
                    }
                }
                remotes.insert(*chassis, id.clone());
                continue;
            }
            let Some(first) = links.first() else {
                continue;
            };
            let place = || format!("{}-{}", first.target_id, first.local_port_num);
            let named = name.as_deref().filter(|name| !reveals_mac(name));
            let mut id = format!("lldp-{}", named.map_or_else(place, identifier));
            while desired.has(&id) {
                id.push('+');
            }
            let properties = [
                ("sys_name", json!(name_of(links))),
                ("description", json!(first.sys_descr)),
                ("evidence", json!(LLDP_EVIDENCE)),
            ];
            let label = name_of(links).unwrap_or_else(|| id.clone());
            desired.add_node(node(
                id.clone(),
                TopologyNodeType::Device,
                label,
                props(&properties, BY_SNMP),
                match links.iter().any(|l| fresh(&l.observed_at, now)) {
                    true => NodeState::Online,
                    false => NodeState::Unknown,
                },
                now,
            ));
            remotes.insert(*chassis, id);
        }
        remotes
    }
}

/// The interface of a polled device that its neighbour calls so.
fn port_named(ports: &[&Port], link: &Link) -> Option<i64> {
    let names: Vec<&str> = [Some(link.port_id.as_str()), link.port_descr.as_deref()]
        .into_iter()
        .flatten()
        .filter(|name| !name.is_empty())
        .collect();
    let port =
        only(ports.iter().filter(|p| {
            names.contains(&p.if_name.as_str()) || names.contains(&p.if_descr.as_str())
        }));
    port.map(|p| p.if_index)
}

fn add_port(desired: &mut DesiredTopology, end: &End, ports: &[&Port], now: DateTime<Utc>) {
    let Some(if_index) = end.port else {
        return;
    };
    let port = ports.iter().find(|p| p.if_index == if_index);
    let name = port
        .map(|p| [&p.if_name, &p.if_descr])
        .and_then(|names| names.into_iter().find(|name| !name.is_empty()).cloned());
    let state = match port.filter(|p| fresh(&p.observed_at, now)) {
        Some(port) if port.oper_status == 1 => NodeState::Online,
        Some(port) if port.oper_status == 2 => NodeState::Offline,
        _ => NodeState::Unknown,
    };
    let properties = [("if_index", json!(if_index)), ("evidence", json!("snmp"))];
    desired.add_node(node(
        end.node(),
        TopologyNodeType::Interface,
        name.unwrap_or_else(|| format!("if{if_index}")),
        props(&properties, BY_SNMP),
        state,
        now,
    ));
    desired.add_edge(edge(
        TopologyEdgeType::Contains,
        &end.device,
        &end.node(),
        Provenance::Snmp,
        1.0,
        now,
    ));
}

fn fresh(observed_at: &str, now: DateTime<Utc>) -> bool {
    observed_at
        .parse::<DateTime<Utc>>()
        .is_ok_and(|at| now - at < FRESH)
}

/// Who has an address, and how that is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Owner {
    pub node: String,
    pub provenance: Provenance,
    /// The address is the next hop of a route
    pub gateway: bool,
}

/// An end of a link: a device, and its port if it is known.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct End {
    device: String,
    port: Option<i64>,
}

impl End {
    fn node(&self) -> String {
        match self.port {
            Some(if_index) => format!("iface-{}-{if_index}", self.device),
            None => self.device.clone(),
        }
    }
}

/// An address and, if it means nothing without it, its interface: `fe80::1%eth0`.
pub(crate) fn scoped(address: &str, interface: &str) -> String {
    match address.parse() {
        Ok(IpAddr::V6(ip)) if is_link_local(&ip) => format!("{address}%{interface}"),
        _ => address.to_string(),
    }
}

fn protocol(ip: IpAddr) -> Provenance {
    match ip {
        IpAddr::V4(_) => Provenance::Arp,
        IpAddr::V6(_) => Provenance::Ndp,
    }
}

/// A name that others chose, as part of an identifier.
fn identifier(name: &str) -> String {
    name.chars()
        .take(64)
        .map(|c| match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '.' | '-' | '_' => c,
            _ => '_',
        })
        .collect()
}

fn only<T>(mut items: impl Iterator<Item = T>) -> Option<T> {
    items.next().filter(|_| items.next().is_none())
}
