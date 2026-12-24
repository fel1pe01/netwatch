//! The expected inventory: the `inventory` section of the configuration. [`crate::drift`] compares
//! it with what there is.

use crate::config::Config;
use crate::discovery::routing::RouteEntry;
use crate::events::{EntityType, Severity};
use crate::mac::reveals_mac;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::IpAddr;

/// Entries of each list of the configuration.
pub(crate) const MAX_LISTED: usize = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum What {
    Device,
    Interface,
    Route,
    Subnet,
}

impl What {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            What::Device => "device",
            What::Interface => "interface",
            What::Route => "route",
            What::Subnet => "subnet",
        }
    }

    pub(crate) fn parse(text: &str) -> Option<Self> {
        [What::Device, What::Interface, What::Route, What::Subnet]
            .into_iter()
            .find(|what| what.as_str() == text)
    }

    pub(crate) fn entity_type(self) -> EntityType {
        match self {
            What::Device => EntityType::Device,
            What::Interface => EntityType::Interface,
            What::Route => EntityType::System,
            What::Subnet => EntityType::Subnet,
        }
    }
}

/// `inventory` in the configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InventoryConfig {
    /// Compare every `interval` and announce what differs. The report of the API and of the CLI
    /// only needs the lists
    pub enabled: bool,
    pub interval: u64,
    pub confirm_after_seconds: u64,
    /// Of the incidents
    pub severity: Severity,
    /// Also what there is and is not listed, of these types
    pub report_unexpected: Vec<What>,
    pub devices: Vec<ExpectedDevice>,
    pub interfaces: Vec<ExpectedInterface>,
    pub routes: Vec<ExpectedRoute>,
    /// CIDRs of the networks that this host is in
    pub subnets: Vec<String>,
}

impl Default for InventoryConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval: 300,
            confirm_after_seconds: 600,
            severity: Severity::Warning,
            report_unexpected: Vec::new(),
            devices: Vec::new(),
            interfaces: Vec::new(),
            routes: Vec::new(),
            subnets: Vec::new(),
        }
    }
}

/// Known by its address, by its MAC address or, when `id` is one of `snmp.targets`, by SNMP.
/// What follows `mac` is only known of SNMP devices.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ExpectedDevice {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sys_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial_number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub software_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
}

impl ExpectedDevice {
    pub(crate) fn snmp_fields(&self) -> [(&'static str, &Option<String>); 6] {
        [
            ("sys_name", &self.sys_name),
            ("vendor", &self.vendor),
            ("model", &self.model),
            ("serial_number", &self.serial_number),
            ("software_version", &self.software_version),
            ("location", &self.location),
        ]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkState {
    Up,
    Down,
}

impl LinkState {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            LinkState::Up => "up",
            LinkState::Down => "down",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ExpectedInterface {
    /// Id of an SNMP target; without it, the interface is of this host
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<LinkState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
    /// Only of this host
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    /// Only of an SNMP device
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speed_mbps: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vlan: Option<u16>,
}

impl ExpectedInterface {
    pub(crate) fn label(&self) -> String {
        match &self.device {
            Some(device) => format!("{device}/{}", self.name),
            None => self.name.clone(),
        }
    }
}

/// A route of this host.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ExpectedRoute {
    /// CIDR, or `default`
    pub destination: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gateway: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
}

impl ExpectedRoute {
    pub(crate) fn network(&self) -> Option<IpNet> {
        match self.destination.as_str() {
            "default" if self.gateway.is_some_and(|ip| ip.is_ipv6()) => "::/0".parse().ok(),
            "default" => "0.0.0.0/0".parse().ok(),
            cidr => cidr.parse::<IpNet>().ok().map(|network| network.trunc()),
        }
    }

    pub(crate) fn label(&self) -> String {
        match self.gateway {
            Some(gateway) => format!("{} via {gateway}", self.destination),
            None => self.destination.clone(),
        }
    }

    pub(crate) fn matches(&self, route: &RouteEntry) -> bool {
        (self.gateway.is_none() || self.gateway == next_hop(route))
            && self
                .interface
                .as_ref()
                .is_none_or(|i| *i == route.interface)
    }
}

/// The gateway of a route, without the interface of a link-local one.
pub(crate) fn next_hop(route: &RouteEntry) -> Option<IpAddr> {
    route.gateway.as_ref()?.split('%').next()?.parse().ok()
}

/// `aa:bb:cc:dd:ee:ff`, as the kernel writes it.
pub(crate) fn normal_mac(text: &str) -> Option<String> {
    let digits: String = text.chars().filter(char::is_ascii_hexdigit).collect();
    let separators = |c: char| c.is_ascii_hexdigit() || matches!(c, ':' | '-' | '.');
    if digits.len() != 12 || !text.trim().chars().all(separators) {
        return None;
    }
    let digits = digits.to_ascii_lowercase();
    let pairs: Vec<&str> = (0..6)
        .filter_map(|i| digits.get(2 * i..2 * i + 2))
        .collect();
    Some(pairs.join(":"))
}

impl InventoryConfig {
    pub fn validate(&self, config: &Config) -> Result<(), String> {
        if !(10..=86_400).contains(&self.interval) {
            return Err("inventory.interval must be between 10 and 86400".into());
        }
        if self.confirm_after_seconds > 604_800 {
            return Err("inventory.confirm_after_seconds must be at most 604800".into());
        }
        let sizes = [
            self.devices.len(),
            self.interfaces.len(),
            self.routes.len(),
            self.subnets.len(),
        ];
        if sizes.iter().any(|size| *size > MAX_LISTED) {
            return Err(format!(
                "inventory: at most {MAX_LISTED} entries of each type"
            ));
        }
        if self.enabled && sizes == [0; 4] && self.report_unexpected.is_empty() {
            return Err("inventory.enabled needs something to compare with".into());
        }
        if self.report_unexpected.contains(&What::Device)
            && !(config.discovery.enabled && config.discovery.neighbors)
        {
            return Err("inventory.report_unexpected: device needs discovery.neighbors".into());
        }
        let target = |id: &str| config.snmp.targets.iter().find(|t| t.id == id);
        let short = |text: &str| {
            let printable = !text.chars().any(char::is_control);
            !text.trim().is_empty() && text.len() <= 128 && printable
        };
        let mut seen = HashSet::new();
        let mut once =
            |list: &str, name: String| match seen.insert((list.to_string(), name.clone())) {
                true => Ok(()),
                false => Err(format!("inventory.{list}: {name:?} is listed twice")),
            };
        let valid_mac = |of: &str, mac: &Option<String>| match mac {
            Some(mac) if normal_mac(mac).is_none() => {
                Err(format!("inventory: {of} has an invalid MAC address"))
            }
            _ => Ok(()),
        };
        for device in &self.devices {
            let id = &device.id;
            // Viewers read the events, and these have the id
            if !short(id) || reveals_mac(id) {
                return Err(format!(
                    "inventory.devices: the id {id:?} must be 1-128 characters and have no MAC \
                     address"
                ));
            }
            once("devices", id.clone())?;
            valid_mac(id, &device.mac)?;
            let fields = device.snmp_fields();
            match target(id) {
                Some(target) if device.address.is_some_and(|ip| ip != target.address) => {
                    return Err(format!(
                        "inventory.devices: {id} has another address in snmp.targets"
                    ));
                }
                None if fields.iter().any(|(_, value)| value.is_some()) => {
                    return Err(format!(
                        "inventory.devices: {id} is not in snmp.targets, so only its address and \
                         mac can be compared"
                    ));
                }
                None if device.address.is_none() && device.mac.is_none() => {
                    return Err(format!("inventory.devices: {id} needs an address or a mac"));
                }
                _ => {}
            }
            if fields
                .iter()
                .any(|(_, v)| v.as_ref().is_some_and(|v| !short(v)))
            {
                return Err(format!(
                    "inventory.devices: {id} has an empty or very long value"
                ));
            }
            let address = device.address.or_else(|| Some(target(id)?.address));
            if let Some(address) = address {
                once("devices", format!("address {address}"))?;
            }
        }
        for interface in &self.interfaces {
            let label = interface.label();
            if !short(&interface.name) {
                return Err("inventory.interfaces: every entry needs a name".into());
            }
            once("interfaces", label.clone())?;
            valid_mac(&label, &interface.mac)?;
            match &interface.device {
                Some(device) if target(device).is_none() => {
                    return Err(format!(
                        "inventory.interfaces: {device} is not in snmp.targets"
                    ));
                }
                Some(_) if interface.address.is_some() || interface.mac.is_some() => {
                    return Err(format!(
                        "inventory.interfaces: {label}: address and mac are only known of this host"
                    ));
                }
                None if interface.speed_mbps.is_some() || interface.vlan.is_some() => {
                    return Err(format!(
                        "inventory.interfaces: {label}: speed_mbps and vlan are only known of SNMP \
                         devices"
                    ));
                }
                _ => {}
            }
        }
        for route in &self.routes {
            let label = route.label();
            let network = route.network().ok_or_else(|| {
                format!(
                    "inventory.routes: {:?} is not a CIDR or `default`",
                    route.destination
                )
            })?;
            if route
                .gateway
                .is_some_and(|ip| ip.is_ipv6() != network.addr().is_ipv6())
            {
                return Err(format!("inventory.routes: {label}: mixes IPv4 and IPv6"));
            }
            once("routes", label)?;
        }
        for subnet in &self.subnets {
            let network: IpNet = subnet
                .parse()
                .map_err(|_| format!("inventory.subnets: {subnet:?} is not a CIDR"))?;
            once("subnets", network.trunc().to_string())?;
        }
        Ok(())
    }

    pub(crate) fn listed(&self) -> usize {
        self.devices.len() + self.interfaces.len() + self.routes.len() + self.subnets.len()
    }
}
