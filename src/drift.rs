//! Expected inventory (Objective 11): what the configuration says there should be, against what
//! this host discovers, the SNMP devices answer and the checks see.
//!
//! Nothing is sent to the network for this. What nobody has looked at is `unverified`: it is in
//! the report, and it neither announces a difference nor ends one. A difference that lasts
//! `confirm_after_seconds` is announced once with an `inventory_drift` event, which opens an
//! incident, and `inventory_restored` ends it.

use crate::config::Config;
use crate::discovery::interfaces::{is_loopback, LocalInterface};
use crate::discovery::routing::RouteEntry;
use crate::discovery::source::DiscoverySource;
use crate::events::{Event, EventBus, EventEvidence, EventType, Severity};
use crate::incident_report::plain;
use crate::inventory::{
    next_hop, normal_mac, ExpectedDevice, ExpectedInterface, ExpectedRoute, InventoryConfig,
    LinkState, What, MAX_LISTED,
};
use crate::mac::reveals_mac;
use crate::neighbor_store::NeighborRow;
use crate::silences::EntityLabels;
use crate::topology_builder::{gateway_node_id, subnet_node_id, subnet_of, ONLY_NEIGHBORS};
use crate::topology_neighbors::scoped;
use anyhow::Result;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use ipnet::IpNet;
use serde::Serialize;
use serde_json::json;
use sqlx::SqlitePool;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

/// A device is missing when nothing has seen it for this long, like in the topology: many sleep.
const PRESENT: Duration = Duration::hours(24);
/// What an SNMP device said longer ago than this is not compared.
const FRESH: Duration = Duration::hours(1);
/// Announcements of a run, those of what ends included: the bus holds 1000 events, and the rest
/// can wait for the next one.
const MAX_EVENTS: usize = 100;
/// Unexpected entities of each type that are told, and those of all with an open announcement:
/// anyone in the network can invent machines.
const MAX_UNEXPECTED: usize = 100;
const MAX_ANNOUNCED_UNEXPECTED: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Missing,
    Different,
    Unexpected,
    Unverified,
}

/// Kinds that are stored and counted in `netwatch_inventory_differences`.
pub const DIFFERENCES: [&str; 3] = ["missing", "different", "unexpected"];

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Kind::Missing => "missing",
            Kind::Different => "different",
            Kind::Unexpected => "unexpected",
            Kind::Unverified => "unverified",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Finding {
    pub kind: Kind,
    pub entity_type: What,
    /// As the inventory calls it
    pub name: String,
    /// In the topology
    pub entity_id: String,
    /// `None` when it is about the entity itself
    pub field: Option<String>,
    pub expected: Option<String>,
    pub actual: Option<String>,
    pub detail: Option<String>,
    /// When it was first noticed; `None` if the job has not seen it yet
    pub since: Option<DateTime<Utc>>,
    /// It has lasted `confirm_after_seconds` and was announced
    pub confirmed: bool,
}

type Key = (&'static str, String, String);

impl Finding {
    fn key(&self) -> Key {
        let field = self.field.clone().unwrap_or_default();
        (self.entity_type.as_str(), self.name.clone(), field)
    }

    /// What it says, without MAC addresses: viewers read the events.
    fn told(&self) -> String {
        let shown = |value: &Option<String>| match value {
            Some(text) if !reveals_mac(text) => text.clone(),
            Some(_) => "another one".to_string(),
            None => "unknown".to_string(),
        };
        let detail = self.detail.as_ref().filter(|detail| !reveals_mac(detail));
        let detail = detail.map(|d| format!(" ({d})")).unwrap_or_default();
        match (self.kind, self.field.as_deref()) {
            (Kind::Missing, _) => format!("missing{detail}"),
            (Kind::Unexpected, _) => format!("not in the inventory{detail}"),
            (_, Some("mac")) => "its MAC address is not the expected one".to_string(),
            (_, field) => format!(
                "{} is {} and not {}{detail}",
                field.unwrap_or("it"),
                shown(&self.actual),
                shown(&self.expected)
            ),
        }
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct SnmpDevice {
    target_id: String,
    sys_name: Option<String>,
    vendor: Option<String>,
    model: Option<String>,
    serial_number: Option<String>,
    software_version: Option<String>,
    sys_location: Option<String>,
    last_success_at: Option<String>,
    interfaces_truncated: bool,
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct SnmpPort {
    target_id: String,
    if_index: i64,
    if_name: String,
    if_descr: String,
    if_mtu: i64,
    speed_bps: i64,
    oper_status: i64,
    pvid: Option<i64>,
}

/// What the checks of an entity say.
#[derive(Debug, Clone, Default, sqlx::FromRow)]
struct Checked {
    entity_id: String,
    /// In the last [`PRESENT`]
    passed_at: Option<String>,
    /// It was already being checked before that
    for_long: bool,
}

/// What is known to be there.
pub struct Actual {
    now: DateTime<Utc>,
    /// `None` when they could not be read
    interfaces: Option<Vec<LocalInterface>>,
    addresses: Vec<(String, IpAddr)>,
    routes: Option<Vec<RouteEntry>>,
    gateways: HashSet<IpAddr>,
    devices: Vec<SnmpDevice>,
    ports: Vec<SnmpPort>,
    /// The last one seen first
    neighbors: Vec<(IpAddr, NeighborRow)>,
    checks: HashMap<String, Checked>,
    /// What checks each address
    watchers: HashMap<IpAddr, Vec<String>>,
    snmp_addresses: HashMap<String, IpAddr>,
    failures: Vec<String>,
}

fn at(text: &str) -> Option<DateTime<Utc>> {
    text.parse().ok()
}

fn written(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Secs, true)
}

impl Actual {
    pub async fn read(
        pool: &SqlitePool,
        source: &dyn DiscoverySource,
        config: &Config,
        now: DateTime<Utc>,
    ) -> Result<Self> {
        let mut failures = Vec::new();
        let interfaces = source.discover_interfaces().await;
        let addresses = source.discover_addresses().await;
        // Without all the addresses, a second one would look like another one
        let (interfaces, addresses) = match (interfaces, addresses) {
            (Ok(interfaces), Ok(addresses)) => (Some(interfaces), addresses),
            (Err(e), _) | (_, Err(e)) => {
                failures.push(format!("interfaces: {e}"));
                (None, Vec::new())
            }
        };
        let routes = source.discover_routes().await;
        let routes = routes
            .map_err(|e| failures.push(format!("routes: {e}")))
            .ok();

        let labels = EntityLabels::from_config(config);
        let mut watchers: HashMap<IpAddr, Vec<String>> = HashMap::new();
        for check in config.synthetic_checks.checks.iter().filter(|c| c.enabled) {
            for address in labels.target(&check.id, "service").addresses {
                watchers.entry(address).or_default().push(check.id.clone());
            }
        }
        let targets = config.snmp.targets.iter();
        let snmp_addresses: HashMap<_, _> = targets.map(|t| (t.id.clone(), t.address)).collect();
        for (id, address) in &snmp_addresses {
            watchers.entry(*address).or_default().push(id.clone());
        }
        let mut asked: Vec<String> = Vec::new();
        for device in &config.inventory.devices {
            let address = device.address.or(snmp_addresses.get(&device.id).copied());
            if let Some(address) = address {
                let ids = watchers.entry(address).or_default();
                ids.push(gateway_node_id(&address.to_string()));
                asked.extend(ids.iter().cloned());
            }
        }

        let mut neighbors: Vec<NeighborRow> = Vec::new();
        if config.discovery.enabled && config.discovery.neighbors {
            neighbors = sqlx::query_as("SELECT * FROM neighbors ORDER BY last_seen DESC, id")
                .fetch_all(pool)
                .await?;
        }
        let checks: Vec<Checked> = sqlx::query_as(
            "SELECT value AS entity_id, \
               (SELECT observed_at FROM check_results WHERE entity_id = value AND success = 1 \
                  AND observed_at >= ?2 ORDER BY observed_at DESC LIMIT 1) AS passed_at, \
               EXISTS (SELECT 1 FROM check_results WHERE entity_id = value AND observed_at < ?2) \
                 AS for_long \
             FROM json_each(?1)",
        )
        .bind(json!(asked).to_string())
        .bind((now - PRESENT).to_rfc3339())
        .fetch_all(pool)
        .await?;
        Ok(Self {
            now,
            interfaces,
            addresses,
            gateways: routes.iter().flatten().filter_map(next_hop).collect(),
            routes,
            devices: sqlx::query_as(
                "SELECT target_id, sys_name, vendor, model, serial_number, software_version, \
                        sys_location, last_success_at, interfaces_truncated FROM snmp_devices",
            )
            .fetch_all(pool)
            .await?,
            ports: sqlx::query_as(
                "SELECT target_id, if_index, if_name, if_descr, if_mtu, speed_bps, oper_status, \
                        pvid FROM snmp_interfaces ORDER BY target_id, if_index",
            )
            .fetch_all(pool)
            .await?,
            neighbors: neighbors
                .into_iter()
                .filter_map(|row| Some((row.address.parse().ok()?, row)))
                .collect(),
            checks: checks
                .into_iter()
                .map(|c| (c.entity_id.clone(), c))
                .collect(),
            watchers,
            snmp_addresses,
            failures,
        })
    }

    fn recent(&self, time: &str, within: Duration) -> bool {
        at(time).is_some_and(|at| at >= self.now - within)
    }

    /// The SNMP device, if it has answered lately.
    fn answering(&self, id: &str) -> Option<&SnmpDevice> {
        let device = self.devices.iter().find(|d| d.target_id == id)?;
        let last = device.last_success_at.as_deref()?;
        self.recent(last, FRESH).then_some(device)
    }

    /// The node of a machine of the network. `row` says who has the address, if this host knows.
    fn node_of(&self, ip: IpAddr, row: Option<&NeighborRow>) -> String {
        let address = match row {
            Some(row) => scoped(&row.address, &row.interface),
            None => ip.to_string(),
        };
        match (ip, row) {
            _ if self.gateways.contains(&ip) => gateway_node_id(&address),
            (IpAddr::V6(_), Some(row)) => format!("host-n{}", row.id),
            _ => format!("host-{ip}"),
        }
    }

    fn subnets(&self) -> Option<Vec<IpNet>> {
        let (Some(_), Some(routes)) = (&self.interfaces, &self.routes) else {
            return None;
        };
        let networks = self.addresses.iter();
        let networks = networks.filter(|(name, ip)| !is_loopback(name) && !ip.is_loopback());
        let mut networks: Vec<IpNet> = networks
            .filter_map(|(name, ip)| Some(subnet_of(*ip, name, routes)?.0))
            .collect();
        networks.sort();
        networks.dedup();
        Some(networks)
    }
}

/// Collects the findings about one entity.
struct About<'a> {
    found: &'a mut Vec<Finding>,
    what: What,
    name: String,
    entity_id: String,
}

impl About<'_> {
    fn add(&mut self, kind: Kind, detail: Option<String>) -> &mut Finding {
        self.found.push(Finding {
            kind,
            entity_type: self.what,
            name: self.name.clone(),
            entity_id: self.entity_id.clone(),
            field: None,
            expected: None,
            actual: None,
            detail,
            since: None,
            confirmed: false,
        });
        let last = self.found.len() - 1;
        &mut self.found[last]
    }

    /// About the entity itself.
    fn whole(&mut self, kind: Kind, detail: Option<String>) {
        self.add(kind, detail);
    }

    /// Compares a value, if one is expected. An unknown one is not a difference.
    fn field(&mut self, field: &str, expected: Option<String>, actual: Option<String>) {
        let Some(expected) = expected else { return };
        let same = |a: &str| a.trim().eq_ignore_ascii_case(expected.trim());
        let (kind, detail) = match &actual {
            Some(actual) if same(actual) => return,
            Some(_) => (Kind::Different, None),
            None => (Kind::Unverified, Some("not known".to_string())),
        };
        let finding = self.add(kind, detail);
        finding.field = Some(field.to_string());
        finding.expected = Some(expected);
        finding.actual = actual;
    }
}

/// What differs from the inventory, and what cannot be told.
pub fn compare(expected: &InventoryConfig, actual: &Actual) -> Vec<Finding> {
    let mut found = Vec::new();
    for device in &expected.devices {
        compare_device(device, actual, &mut found);
    }
    for interface in &expected.interfaces {
        compare_interface(interface, actual, &mut found);
    }
    for route in &expected.routes {
        compare_route(route, actual, &mut found);
    }
    let subnets = actual.subnets();
    for subnet in &expected.subnets {
        let Some(network) = subnet.parse::<IpNet>().ok().map(|n| n.trunc()) else {
            continue;
        };
        let name = network.to_string();
        let mut about = About {
            found: &mut found,
            what: What::Subnet,
            entity_id: subnet_node_id(&name),
            name,
        };
        match &subnets {
            None => about.whole(Kind::Unverified, Some("not read".to_string())),
            Some(there) if !there.contains(&network) => about.whole(Kind::Missing, None),
            _ => {}
        }
    }

    for what in &expected.report_unexpected {
        let others = match what {
            What::Device => unexpected_devices(expected, actual)
                .iter()
                .map(Machine::told)
                .collect(),
            What::Interface => unexpected_interfaces(expected, actual),
            What::Route => unexpected_routes(expected, actual),
            What::Subnet => {
                let listed: Vec<IpNet> = expected
                    .subnets
                    .iter()
                    .filter_map(|s| s.parse().ok())
                    .collect();
                let there = subnets.iter().flatten();
                there
                    .filter(|n| !listed.iter().any(|l| l.trunc() == **n))
                    .map(|n| (n.to_string(), subnet_node_id(&n.to_string()), None))
                    .collect()
            }
        };
        for (name, entity_id, detail) in others {
            let mut about = About {
                found: &mut found,
                what: *what,
                name,
                entity_id,
            };
            about.whole(Kind::Unexpected, detail);
        }
    }
    found
}

/// Leaves out the unexpected entities that are too many: those that were already known stay.
/// Returns whether there were.
fn limit_unexpected(found: &mut Vec<Finding>, known: &HashMap<Key, Stored>) -> bool {
    let mut taken: HashMap<What, usize> = HashMap::new();
    let mut fits = vec![true; found.len()];
    for already in [true, false] {
        for (finding, fits) in found.iter().zip(&mut fits) {
            if finding.kind == Kind::Unexpected && known.contains_key(&finding.key()) == already {
                let taken = taken.entry(finding.entity_type).or_default();
                *fits = *taken < MAX_UNEXPECTED;
                *taken += 1;
            }
        }
    }
    let mut fits = fits.into_iter();
    let before = found.len();
    found.retain(|_| fits.next().unwrap_or(true));
    found.len() < before
}

fn compare_device(device: &ExpectedDevice, actual: &Actual, found: &mut Vec<Finding>) {
    let snmp_address = actual.snmp_addresses.get(&device.id).copied();
    let address = device.address.or(snmp_address);
    let mac = device.mac.as_deref().and_then(normal_mac);
    let at_address = actual.neighbors.iter().find(|(ip, _)| Some(*ip) == address);
    // Where its card has been seen lately, the last place first
    let seen_at: Vec<&(IpAddr, NeighborRow)> = actual
        .neighbors
        .iter()
        .filter(|(_, row)| Some(&row.mac) == mac.as_ref())
        .filter(|(_, row)| actual.recent(&row.last_seen, PRESENT))
        .collect();
    let node = match address {
        Some(ip) => Some(actual.node_of(ip, at_address.map(|(_, row)| row))),
        None => seen_at
            .first()
            .map(|(ip, row)| actual.node_of(*ip, Some(row))),
    };
    let mut about = About {
        found,
        what: What::Device,
        name: device.id.clone(),
        entity_id: node
            .filter(|_| snmp_address.is_none())
            .unwrap_or_else(|| device.id.clone()),
    };

    let ids = address.and_then(|ip| actual.watchers.get(&ip));
    let checks = || {
        ids.into_iter()
            .flatten()
            .filter_map(|id| actual.checks.get(id))
    };
    let snmp = actual.devices.iter().find(|d| d.target_id == device.id);
    let in_place = [
        at_address.and_then(|(_, row)| at(&row.last_seen)),
        snmp.and_then(|d| at(d.last_success_at.as_deref()?)),
        checks().filter_map(|c| at(c.passed_at.as_deref()?)).max(),
    ];
    let in_place = in_place.into_iter().flatten().max();
    let lately = |at: DateTime<Utc>| at >= actual.now - PRESENT;
    if !in_place.is_some_and(lately) {
        // Only in IPv4: a card has several addresses of IPv6 at once
        let elsewhere = seen_at.iter().find(|(ip, _)| ip.is_ipv4());
        if let (Some(IpAddr::V4(address)), Some((elsewhere, _))) = (address, elsewhere) {
            let (address, elsewhere) = (address.to_string(), elsewhere.to_string());
            return about.field("address", Some(address), Some(elsewhere));
        }
    }
    let by_card = seen_at.first().and_then(|(_, row)| at(&row.last_seen));
    let last_seen = in_place.max(by_card);
    if !last_seen.is_some_and(lately) {
        let (kind, detail) = match last_seen {
            Some(at) => (Kind::Missing, format!("not seen since {}", written(at))),
            None if checks().any(|c| c.for_long) => (
                Kind::Missing,
                "none of its checks has passed in 24 hours".to_string(),
            ),
            None => (
                Kind::Unverified,
                "nobody has seen it: it needs a check, SNMP or to talk to this host".to_string(),
            ),
        };
        return about.whole(kind, Some(detail));
    }
    let current = at_address.filter(|(_, row)| actual.recent(&row.last_seen, PRESENT));
    let current = current.or(seen_at.first().copied());
    about.field("mac", mac, current.map(|(_, row)| row.mac.clone()));
    let answering = actual.answering(&device.id);
    let known = |field: &str| {
        let d = answering?;
        match field {
            "sys_name" => d.sys_name.clone(),
            "vendor" => d.vendor.clone(),
            "model" => d.model.clone(),
            "serial_number" => d.serial_number.clone(),
            "software_version" => d.software_version.clone(),
            _ => d.sys_location.clone(),
        }
    };
    for (field, expected) in device.snmp_fields() {
        about.field(field, expected.clone(), known(field));
    }
}

fn compare_interface(expected: &ExpectedInterface, actual: &Actual, found: &mut Vec<Finding>) {
    let mut about = About {
        found,
        what: What::Interface,
        name: expected.label(),
        entity_id: match &expected.device {
            Some(device) => device.clone(),
            None => format!("iface-{}", expected.name),
        },
    };
    let state = expected.state.map(|s| s.as_str().to_string());
    let mtu = expected.mtu.map(|v| v.to_string());
    let Some(device) = &expected.device else {
        let Some(interfaces) = &actual.interfaces else {
            return about.whole(Kind::Unverified, Some("not read".to_string()));
        };
        let Some(interface) = interfaces.iter().find(|i| i.name == expected.name) else {
            let detail = "it does not exist or has no address".to_string();
            return about.whole(Kind::Missing, Some(detail));
        };
        // `unknown` is what the kernel says of those with no link to look at
        let link = interface.oper_state.clone().filter(|s| s != "unknown");
        about.field("state", state, link);
        about.field("mtu", mtu, interface.mtu.map(|v| v.to_string()));
        let mac = expected.mac.as_deref().and_then(normal_mac);
        about.field("mac", mac, interface.mac.clone());
        if let Some(address) = expected.address {
            let of_it = actual
                .addresses
                .iter()
                .filter(|(name, _)| *name == expected.name);
            let has: Vec<IpAddr> = of_it.map(|(_, ip)| *ip).collect();
            if !has.contains(&address) {
                let family = has.iter().filter(|ip| ip.is_ipv6() == address.is_ipv6());
                let family: Vec<String> = family.map(ToString::to_string).collect();
                let has = match family.is_empty() {
                    true => "none".to_string(),
                    false => family.join(", "),
                };
                about.field("address", Some(address.to_string()), Some(has));
            }
        }
        return;
    };
    let Some(answering) = actual.answering(device) else {
        let detail = format!("{device} does not answer SNMP");
        return about.whole(Kind::Unverified, Some(detail));
    };
    let named = |name: &str| name.eq_ignore_ascii_case(&expected.name);
    let mut ports = actual.ports.iter().filter(|p| p.target_id == *device);
    let port = ports.clone().find(|p| named(&p.if_name));
    let Some(port) = port.or_else(|| ports.find(|p| named(&p.if_descr))) else {
        return match answering.interfaces_truncated {
            true => about.whole(
                Kind::Unverified,
                Some("the device has more interfaces than are read".to_string()),
            ),
            false => about.whole(Kind::Missing, None),
        };
    };
    about.entity_id = format!("iface-{device}-{}", port.if_index);
    let link = match port.oper_status {
        1 => "up",
        2 => "down",
        3 => "testing",
        5 => "dormant",
        6 => "not present",
        7 => "lower layer down",
        _ => "unknown",
    };
    about.field(
        "state",
        state,
        Some(link.to_string()).filter(|l| l != "unknown"),
    );
    about.field("mtu", mtu, Some(port.if_mtu.to_string()));
    let speed = (port.speed_bps > 0).then(|| (port.speed_bps / 1_000_000).to_string());
    about.field(
        "speed_mbps",
        expected.speed_mbps.map(|v| v.to_string()),
        speed,
    );
    let vlan = port.pvid.map(|v| v.to_string());
    about.field("vlan", expected.vlan.map(|v| v.to_string()), vlan);
}

fn compare_route(expected: &ExpectedRoute, actual: &Actual, found: &mut Vec<Finding>) {
    let Some(network) = expected.network() else {
        return;
    };
    let mut about = About {
        found,
        what: What::Route,
        name: expected.label(),
        entity_id: format!("route-{network}"),
    };
    let Some(routes) = &actual.routes else {
        return about.whole(Kind::Unverified, Some("not read".to_string()));
    };
    let there: Vec<&RouteEntry> = routes
        .iter()
        .filter(|r| r.network().is_some_and(|n| n.trunc() == network))
        .collect();
    if there.is_empty() {
        return about.whole(Kind::Missing, None);
    }
    if there.iter().any(|route| expected.matches(route)) {
        return;
    }
    let list = |values: Vec<String>| Some(values.join(", "));
    let hops = there
        .iter()
        .map(|r| r.gateway.clone().unwrap_or_else(|| "none".to_string()));
    if !there
        .iter()
        .any(|r| expected.gateway.is_none() || next_hop(r) == expected.gateway)
    {
        let gateway = expected.gateway.map(|ip| ip.to_string());
        return about.field("gateway", gateway, list(hops.collect()));
    }
    let interfaces = there.iter().map(|r| r.interface.clone()).collect();
    about.field("interface", expected.interface.clone(), list(interfaces));
}

type Unexpected = Vec<(String, String, Option<String>)>;

/// A machine that this host sees: a card in an interface, with all its addresses.
struct Machine<'a> {
    /// The same whatever address it is seen with, and without its MAC address
    name: String,
    entity_id: String,
    ip: IpAddr,
    row: &'a NeighborRow,
}

impl Machine<'_> {
    fn told(&self) -> (String, String, Option<String>) {
        let since = at(&self.row.first_seen).map(written).unwrap_or_default();
        let seen = format!("{} in {} since {since}", self.ip, self.row.interface);
        (self.name.clone(), self.entity_id.clone(), Some(seen))
    }
}

/// The machines that this host has seen lately and nobody listed, the first ones seen first.
fn unexpected_devices<'a>(expected: &InventoryConfig, actual: &'a Actual) -> Vec<Machine<'a>> {
    let devices = expected.devices.iter();
    let mut macs: HashSet<String> = devices
        .clone()
        .filter_map(|d| normal_mac(d.mac.as_deref()?))
        .collect();
    let mut addresses: HashSet<IpAddr> = devices.filter_map(|d| d.address).collect();
    addresses.extend(actual.snmp_addresses.values());
    let present = actual.neighbors.iter();
    let present: Vec<_> = present
        .filter(|(_, row)| actual.recent(&row.last_seen, PRESENT))
        .collect();
    let listed = present.iter().filter(|(ip, _)| addresses.contains(ip));
    macs.extend(listed.map(|(_, row)| row.mac.clone()));
    let card = |row: &'a NeighborRow| (row.interface.as_str(), row.mac.as_str());
    // Also of the addresses it no longer uses; those of IPv6 come and go more
    let mut first_ids: HashMap<(&str, &str), (bool, i64)> = HashMap::new();
    for (ip, row) in &actual.neighbors {
        let id = (ip.is_ipv6(), row.id);
        let first = first_ids.entry(card(row)).or_insert(id);
        *first = id.min(*first);
    }
    let mut machines: BTreeMap<(&str, &str), (IpAddr, &NeighborRow)> = BTreeMap::new();
    for (ip, row) in present {
        // One whose card is not the expected one is already told as different
        if macs.contains(&row.mac) || addresses.contains(ip) {
            continue;
        }
        let machine = machines.entry(card(row)).or_insert((*ip, row));
        if (ip.is_ipv6(), row.id) < (machine.0.is_ipv6(), machine.1.id) {
            *machine = (*ip, row);
        }
    }
    let mut machines: Vec<_> = machines.into_values().collect();
    machines.sort_by_key(|(_, row)| (&row.first_seen, row.id));
    let machines = machines.into_iter().map(|(ip, row)| Machine {
        name: format!(
            "host-n{}",
            first_ids.get(&card(row)).map_or(row.id, |(_, id)| *id)
        ),
        entity_id: actual.node_of(ip, Some(row)),
        ip,
        row,
    });
    machines.collect()
}

fn unexpected_interfaces(expected: &InventoryConfig, actual: &Actual) -> Unexpected {
    let listed: HashSet<&str> = expected
        .interfaces
        .iter()
        .filter(|i| i.device.is_none())
        .map(|i| i.name.as_str())
        .collect();
    let mut names: Vec<&str> = actual
        .interfaces
        .iter()
        .flatten()
        .map(|i| i.name.as_str())
        // The end of a container has another name each time
        .filter(|name| !is_loopback(name) && !name.starts_with("veth") && !listed.contains(name))
        .collect();
    names.sort();
    let named = names.into_iter();
    named
        .map(|name| (name.to_string(), format!("iface-{name}"), None))
        .collect()
}

/// Routes through a gateway: the others come with the interfaces.
fn unexpected_routes(expected: &InventoryConfig, actual: &Actual) -> Unexpected {
    let routes: Vec<(IpNet, &RouteEntry)> = actual
        .routes
        .iter()
        .flatten()
        .filter(|r| r.gateway.is_some())
        .filter_map(|r| Some((r.network()?.trunc(), r)))
        .collect();
    let mut names = BTreeMap::new();
    for (network, route) in &routes {
        let same = expected
            .routes
            .iter()
            .filter(|e| e.network() == Some(*network));
        let listed = same.clone().any(|e| e.matches(route));
        // An expected one that is not there has been told already, with what is there instead
        let instead = same.clone().any(|e| {
            let mut there = routes.iter().filter(|(n, _)| n == network);
            !there.any(|(_, r)| e.matches(r))
        });
        if !listed && !instead {
            let mut name = (*route).clone();
            name.metric = None;
            names.insert(name.to_string(), format!("route-{network}"));
        }
    }
    names
        .into_iter()
        .map(|(name, id)| (name, id, None))
        .collect()
}

/// What is there now, as the inventory of the configuration. The ports of the SNMP devices are
/// left out: whether one is up depends on who is at work.
pub fn inventory_of(actual: &Actual) -> InventoryConfig {
    let mut devices: Vec<ExpectedDevice> = Vec::new();
    let mut listed = HashSet::new();
    let targets: BTreeMap<_, _> = actual.snmp_addresses.iter().collect();
    for (id, address) in targets {
        // One machine asked in two ways is still one
        if !listed.insert(address) {
            continue;
        }
        let mut near = actual.neighbors.iter().filter(|(ip, _)| ip == address);
        let row = near
            .next()
            .filter(|(_, row)| actual.recent(&row.last_seen, PRESENT));
        let known = actual.answering(id);
        let text = |of: fn(&SnmpDevice) -> &Option<String>| {
            let value = known.and_then(|d| of(d).clone());
            value.filter(|v| !v.trim().is_empty() && v.len() <= 128)
        };
        devices.push(ExpectedDevice {
            id: id.clone(),
            address: Some(*address),
            mac: row.map(|(_, row)| row.mac.clone()),
            sys_name: text(|d| &d.sys_name),
            vendor: text(|d| &d.vendor),
            model: text(|d| &d.model),
            serial_number: text(|d| &d.serial_number),
            software_version: text(|d| &d.software_version),
            location: text(|d| &d.sys_location),
        });
    }
    let polled = InventoryConfig {
        devices: devices.clone(),
        ..Default::default()
    };
    for machine in unexpected_devices(&polled, actual) {
        devices.push(ExpectedDevice {
            // An address of IPv6 can have the MAC address in it, and viewers read the ids
            id: match reveals_mac(&machine.entity_id) {
                true => machine.name,
                false => machine.entity_id,
            },
            // Those of IPv6 change on their own
            address: machine.ip.is_ipv4().then_some(machine.ip),
            mac: Some(machine.row.mac.clone()),
            ..Default::default()
        });
    }
    devices.truncate(MAX_LISTED);
    let mut interfaces: Vec<ExpectedInterface> = actual
        .interfaces
        .iter()
        .flatten()
        .filter(|i| !is_loopback(&i.name) && !i.name.starts_with("veth"))
        .map(|i| ExpectedInterface {
            name: i.name.clone(),
            state: match i.oper_state.as_deref() {
                Some("up") => Some(LinkState::Up),
                Some("down") => Some(LinkState::Down),
                _ => None,
            },
            mtu: i.mtu,
            address: i.ipv4.as_deref().and_then(|ip| ip.parse().ok()),
            mac: i.mac.as_deref().and_then(normal_mac),
            ..Default::default()
        })
        .collect();
    interfaces.sort_by(|a, b| a.name.cmp(&b.name));
    let mut routes: Vec<ExpectedRoute> = Vec::new();
    for route in actual.routes.iter().flatten() {
        let (Some(gateway), Some(network)) = (next_hop(route), route.network()) else {
            continue;
        };
        let route = ExpectedRoute {
            destination: match network.prefix_len() {
                0 => "default".to_string(),
                _ => network.trunc().to_string(),
            },
            gateway: Some(gateway),
            interface: Some(route.interface.clone()),
        };
        // The same through several interfaces
        match routes.iter_mut().find(|r| r.label() == route.label()) {
            Some(known) => known.interface = None,
            None => routes.push(route),
        }
    }
    InventoryConfig {
        devices,
        interfaces,
        routes,
        subnets: actual
            .subnets()
            .into_iter()
            .flatten()
            .map(|n| n.to_string())
            .collect(),
        ..Default::default()
    }
}

/// `netwatch inventory export`: the section to paste into the configuration.
pub async fn export(
    pool: &SqlitePool,
    source: &dyn DiscoverySource,
    config: &Config,
) -> Result<String> {
    let actual = Actual::read(pool, source, config, Utc::now()).await?;
    if !actual.failures.is_empty() {
        anyhow::bail!(
            "not everything could be read: {}",
            actual.failures.join("; ")
        );
    }
    let inventory = inventory_of(&actual);
    inventory.validate(config).map_err(anyhow::Error::msg)?;
    let section = BTreeMap::from([("inventory", inventory)]);
    Ok(yaml_serde::to_string(&section)?)
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct Stored {
    entity_type: String,
    name: String,
    field: String,
    kind: String,
    entity_id: String,
    expected: Option<String>,
    actual: Option<String>,
    first_seen_at: String,
    announced_at: Option<String>,
}

impl Stored {
    fn key(&self) -> Option<Key> {
        let what = What::parse(&self.entity_type)?;
        Some((what.as_str(), self.name.clone(), self.field.clone()))
    }
}

async fn stored(pool: &SqlitePool) -> Result<HashMap<Key, Stored>> {
    let rows: Vec<Stored> = sqlx::query_as("SELECT * FROM inventory_findings")
        .fetch_all(pool)
        .await?;
    Ok(rows
        .into_iter()
        .filter_map(|row| Some((row.key()?, row)))
        .collect())
}

/// Whether there is something announced or about to be: it has to end also when the inventory is
/// turned off.
pub async fn pending(pool: &SqlitePool) -> Result<bool> {
    Ok(
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM inventory_findings)")
            .fetch_one(pool)
            .await?,
    )
}

#[derive(Debug, Clone, Serialize)]
pub struct DriftReport {
    pub compared_at: DateTime<Utc>,
    /// Whether the differences are announced
    pub enabled: bool,
    /// Entities listed in the inventory, and those with nothing to say about them
    pub listed: usize,
    pub as_expected: usize,
    pub summary: BTreeMap<&'static str, usize>,
    pub items: Vec<Finding>,
    /// There are more unexpected entities than are told
    pub truncated: bool,
    /// What could not be read
    pub failures: Vec<String>,
}

/// Compares now.
pub async fn report(
    pool: &SqlitePool,
    source: &dyn DiscoverySource,
    config: &Config,
    now: DateTime<Utc>,
) -> Result<DriftReport> {
    let actual = Actual::read(pool, source, config, now).await?;
    let known = stored(pool).await?;
    let mut items = compare(&config.inventory, &actual);
    let truncated = limit_unexpected(&mut items, &known);
    let mut summary: BTreeMap<_, usize> = DIFFERENCES
        .iter()
        .chain(&["unverified"])
        .map(|kind| (*kind, 0))
        .collect();
    for item in &mut items {
        *summary.entry(item.kind.as_str()).or_default() += 1;
        if let Some(row) = known.get(&item.key()) {
            item.since = at(&row.first_seen_at);
            item.confirmed = row.announced_at.is_some();
        }
    }
    items.sort_by(|a, b| (a.kind, a.key()).cmp(&(b.kind, b.key())));
    let listed = config.inventory.listed();
    let with_something: HashSet<_> = items
        .iter()
        .filter(|i| i.kind != Kind::Unexpected)
        .map(|i| (i.entity_type, &i.name))
        .collect();
    Ok(DriftReport {
        compared_at: now,
        enabled: config.inventory.enabled,
        listed,
        as_expected: listed.saturating_sub(with_something.len()),
        summary,
        truncated,
        items,
        failures: actual.failures,
    })
}

impl DriftReport {
    pub fn differs(&self) -> bool {
        self.items.iter().any(|i| i.kind != Kind::Unverified)
    }

    /// For those who may not see MAC addresses.
    pub fn without_macs(mut self) -> Self {
        for item in &mut self.items {
            let hidden = [&mut item.expected, &mut item.actual, &mut item.detail];
            crate::mac::hide_in(hidden);
        }
        self
    }

    pub fn to_markdown(&self) -> String {
        let mut md = format!(
            "# Inventory drift\n\n- **Compared**: {}\n- **As expected**: {} of {}\n",
            self.compared_at.to_rfc3339(),
            self.as_expected,
            self.listed
        );
        for (kind, count) in &self.summary {
            md.push_str(&format!("- **{kind}**: {count}\n"));
        }
        for failure in &self.failures {
            md.push_str(&format!("- **Could not be read**: {}\n", plain(failure)));
        }
        if self.truncated {
            md.push_str("- There are more unexpected entities than those below\n");
        }
        if !self.items.is_empty() {
            md.push_str(
                "\n| Difference | Type | Name | Field | Expected | Found | Since | Detail |\n\
                 |---|---|---|---|---|---|---|---|\n",
            );
        }
        for item in &self.items {
            let text = |value: &Option<String>| value.as_deref().map(plain).unwrap_or_default();
            let since = item.since.map(|at| at.to_rfc3339()).unwrap_or_default();
            md.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | {since} | {} |\n",
                item.kind.as_str(),
                item.entity_type.as_str(),
                plain(&item.name),
                text(&item.field),
                text(&item.expected),
                text(&item.actual),
                text(&item.detail)
            ));
        }
        md
    }
}

/// The job that announces what differs.
pub struct DriftWatcher {
    pool: SqlitePool,
    source: Arc<dyn DiscoverySource>,
    config: Arc<Config>,
    bus: Arc<EventBus>,
}

impl DriftWatcher {
    pub fn new(
        pool: SqlitePool,
        source: Arc<dyn DiscoverySource>,
        config: Arc<Config>,
        bus: Arc<EventBus>,
    ) -> Self {
        Self {
            pool,
            source,
            config,
            bus,
        }
    }

    pub async fn run(&self, now: DateTime<Utc>) -> Result<()> {
        let inventory = &self.config.inventory;
        let (mut found, failures) = match inventory.enabled {
            true => {
                let actual =
                    Actual::read(&self.pool, self.source.as_ref(), &self.config, now).await?;
                (compare(inventory, &actual), actual.failures)
            }
            // Turned off: whatever was announced ends
            false => (Vec::new(), Vec::new()),
        };
        let known = stored(&self.pool).await?;
        limit_unexpected(&mut found, &known);
        let plan = Plan::new(inventory, found, !failures.is_empty(), &known, now)?;
        // Published before it is stored: if storing fails, the next run says it again, and the
        // incident is the same
        for event in plan.events {
            self.bus.emit(event).await?;
        }
        store(&self.pool, plan.rows, plan.over).await?;
        if !failures.is_empty() {
            anyhow::bail!("not everything could be read: {}", failures.join("; "));
        }
        Ok(())
    }
}

/// What a run of the job announces and stores.
struct Plan {
    events: Vec<Event>,
    /// With when each one was first seen and when it was announced
    rows: Vec<(Finding, String, Option<String>)>,
    over: Vec<Key>,
}

/// What was known and what there is now of an entity.
#[derive(Default)]
struct Compared<'a> {
    before: Vec<(&'a Key, &'a Stored)>,
    differs: Vec<Finding>,
    /// Fields that nobody can tell now; `None` is the entity itself
    unsure: HashSet<Option<String>>,
}

impl Plan {
    /// `unread`: something of this host could not be read.
    fn new(
        inventory: &InventoryConfig,
        found: Vec<Finding>,
        unread: bool,
        known: &HashMap<Key, Stored>,
        now: DateTime<Utc>,
    ) -> Result<Self> {
        let confirm = Duration::seconds(inventory.confirm_after_seconds.try_into()?);
        // The entities already known go first: they keep their place in the limits
        let mut order: Vec<(What, String)> = Vec::new();
        let mut entities: HashMap<(What, String), Compared> = HashMap::new();
        let mut rows: Vec<_> = known.iter().collect();
        rows.sort_by_key(|(key, _)| *key);
        for (key, row) in rows {
            let Some(what) = What::parse(key.0) else {
                continue;
            };
            let entity = (what, key.1.clone());
            order.push(entity.clone());
            entities.entry(entity).or_default().before.push((key, row));
        }
        for finding in found {
            let entity = (finding.entity_type, finding.name.clone());
            order.push(entity.clone());
            let compared = entities.entry(entity).or_default();
            match finding.kind {
                Kind::Unverified => drop(compared.unsure.insert(finding.field)),
                _ => compared.differs.push(finding),
            }
        }

        let announced = |row: &Stored| row.announced_at.is_some();
        let unexpected = |row: &Stored| row.kind == Kind::Unexpected.as_str();
        let mut open_unexpected = known
            .values()
            .filter(|row| unexpected(row) && announced(row))
            .count();
        let mut plan = Self {
            events: Vec::new(),
            rows: Vec::new(),
            over: Vec::new(),
        };
        for entity in order {
            // An entity is several times in the list, and only once here
            let Some(compared) = entities.remove(&entity) else {
                continue;
            };
            let Compared {
                before,
                differs,
                unsure,
            } = compared;
            let (what, name) = &entity;
            // What cannot be looked at now stays as it was. Neither can the fields of what is
            // missing, or anything if nothing of the entity could be read
            let is_missing = differs.iter().any(|f| f.kind == Kind::Missing);
            let cannot_tell = |row: &Stored| {
                let field = Some(row.field.clone()).filter(|field| !field.is_empty());
                is_missing
                    || unsure.contains(&None)
                    || unsure.contains(&field)
                    || inventory.enabled && unread && unexpected(row) && *what != What::Device
            };
            let now_differs = |key: &Key| differs.iter().any(|f| f.key() == *key);
            let (stays, over): (Vec<_>, Vec<_>) = before
                .iter()
                .filter(|(key, _)| !now_differs(key))
                .partition(|(_, row)| cannot_tell(row));
            let was_open = before.iter().any(|(_, row)| announced(row));

            let mut rows = Vec::new();
            let mut news = Vec::new();
            for finding in differs {
                let key = finding.key();
                let known = before.iter().find(|(k, _)| **k == key).map(|(_, row)| *row);
                let first = known.map_or_else(|| now.to_rfc3339(), |r| r.first_seen_at.clone());
                let since = at(&first).unwrap_or(now);
                let same = known.filter(|row| {
                    row.actual == finding.actual
                        && row.expected == finding.expected
                        && row.kind == finding.kind.as_str()
                });
                let mut announced_at = same.and_then(|row| row.announced_at.clone());
                // While its incident is open, whatever else differs is part of it
                if announced_at.is_none() && (was_open || now - since >= confirm) {
                    let is_unexpected = finding.kind == Kind::Unexpected;
                    if !is_unexpected || was_open || open_unexpected < MAX_ANNOUNCED_UNEXPECTED {
                        open_unexpected += usize::from(is_unexpected && !was_open);
                        announced_at = Some(now.to_rfc3339());
                        news.push(since);
                    }
                }
                rows.push((finding, first, announced_at));
            }
            let is_open = rows.iter().any(|(.., at)| at.is_some())
                || stays.iter().any(|(_, row)| announced(row));

            let event = match news.iter().min() {
                Some(since) => {
                    let told: Vec<&Finding> = rows
                        .iter()
                        .filter(|(.., at)| at.is_some())
                        .map(|(finding, ..)| finding)
                        .collect();
                    drift_event(&told, inventory.severity.clone(), *since)
                }
                None if was_open && !is_open => {
                    let entity_id = before.first().map(|(_, row)| row.entity_id.as_str());
                    Some(restored_event(*what, name, entity_id.unwrap_or(name)))
                }
                None => None,
            };
            if let Some(event) = event {
                if plan.events.len() < MAX_EVENTS {
                    plan.events.push(event);
                } else if was_open {
                    // Everything stays as it is until the next run
                    continue;
                } else {
                    rows.iter_mut().for_each(|(.., at)| *at = None);
                }
            }
            plan.rows.extend(rows);
            plan.over
                .extend(over.into_iter().map(|(key, _)| (*key).clone()));
        }
        Ok(plan)
    }
}

async fn store(
    pool: &SqlitePool,
    rows: Vec<(Finding, String, Option<String>)>,
    over: Vec<Key>,
) -> Result<()> {
    let mut tx = pool.begin().await?;
    for (entity_type, name, field) in over {
        sqlx::query(
            "DELETE FROM inventory_findings WHERE entity_type = ? AND name = ? AND field = ?",
        )
        .bind(entity_type)
        .bind(name)
        .bind(field)
        .execute(&mut *tx)
        .await?;
    }
    for (finding, first_seen_at, announced_at) in rows {
        sqlx::query(
            "INSERT OR REPLACE INTO inventory_findings (entity_type, name, field, kind, \
               entity_id, expected, actual, detail, first_seen_at, announced_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(finding.entity_type.as_str())
        .bind(&finding.name)
        .bind(finding.field.as_deref().unwrap_or_default())
        .bind(finding.kind.as_str())
        .bind(&finding.entity_id)
        .bind(&finding.expected)
        .bind(&finding.actual)
        .bind(&finding.detail)
        .bind(first_seen_at)
        .bind(announced_at)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Tells everything that differs in an entity.
fn drift_event(about: &[&Finding], severity: Severity, since: DateTime<Utc>) -> Option<Event> {
    let first = about.first()?;
    let told: Vec<String> = about.iter().map(|f| f.told()).collect();
    let message = format!(
        "{}: {}",
        subject(first.entity_type, &first.name),
        told.join("; ")
    );
    // Which machines are around breaks nothing that worked
    let presence =
        first.entity_type == What::Device && about.iter().all(|f| f.kind != Kind::Different);
    let mut event = event(
        EventType::InventoryDrift,
        first.entity_type,
        &first.name,
        &first.entity_id,
        severity,
        message,
    )
    .with_metadata(ONLY_NEIGHBORS.to_string(), presence.into());
    // An incident that was already open keeps its description, and gets this
    event.evidence.raw = Some(json!({ "differences": told }));
    event.event_ts = since;
    Some(event)
}

fn subject(what: What, name: &str) -> String {
    format!("{} {name}", what.as_str())
}

fn event(
    event_type: EventType,
    what: What,
    name: &str,
    entity_id: &str,
    severity: Severity,
    message: String,
) -> Event {
    let mut event = Event::new(
        event_type,
        entity_id.to_string(),
        what.entity_type(),
        severity,
        "inventory".to_string(),
        EventEvidence::default(),
    )
    .with_metadata("subject".to_string(), subject(what, name).into())
    .with_metadata("message".to_string(), message.into());
    event.dedup_key = format!("inventory:{}:{name}", what.as_str());
    event
}

fn restored_event(what: What, name: &str, entity_id: &str) -> Event {
    let message = format!(
        "{}: the announced differences are over",
        subject(what, name)
    );
    let restored = EventType::InventoryRestored;
    event(restored, what, name, entity_id, Severity::Info, message)
}
