//! Routes of this host, IPv4 and IPv6.

use super::system;
use anyhow::Result;
use ipnet::IpNet;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Once;

/// Routes of each family taken into account: anyone in an IPv6 network can announce as many as
/// they like.
pub const MAX_ROUTES: usize = 4096;

#[derive(Debug, serde::Serialize, Clone)]
pub struct RouteEntry {
    pub destination: String,
    /// Next hop. A link-local one means nothing without its interface: `fe80::1%eth0`
    pub gateway: Option<String>,
    pub interface: String,
    pub metric: Option<u32>,
    /// `255.255.255.0/24` in IPv4, `/64` in IPv6; `None` in a default route
    pub mask: Option<String>,
    pub evidence: &'static str, // "routing_table"
}

impl RouteEntry {
    pub(super) fn new(
        network: IpNet,
        next_hop: Option<IpAddr>,
        interface: &str,
        metric: Option<u32>,
    ) -> Self {
        let mask = match network {
            IpNet::V4(network) => format!("{}/{}", network.netmask(), network.prefix_len()),
            IpNet::V6(network) => format!("/{}", network.prefix_len()),
        };
        Self {
            destination: network.addr().to_string(),
            gateway: next_hop.map(|hop| match hop {
                IpAddr::V6(hop) if is_link_local(&hop) => format!("{hop}%{interface}"),
                hop => hop.to_string(),
            }),
            interface: interface.to_string(),
            metric,
            mask: (network.prefix_len() > 0).then_some(mask),
            evidence: "routing_table",
        }
    }

    /// The route of everything that has no other (`0.0.0.0/0` or `::/0`).
    pub fn is_default(&self) -> bool {
        self.mask.is_none() && matches!(self.destination.as_str(), "0.0.0.0" | "::")
    }

    /// The addresses the route is for.
    pub fn network(&self) -> Option<IpNet> {
        let prefix = match &self.mask {
            Some(mask) => mask.rsplit('/').next()?.parse().ok()?,
            None => 0,
        };
        IpNet::new(self.destination.parse().ok()?, prefix).ok()
    }

    pub fn family(&self) -> &'static str {
        match self.destination.parse() {
            Ok(IpAddr::V6(_)) => "ipv6",
            _ => "ipv4",
        }
    }
}

/// As `ip route` writes it, e.g. `10.0.0.0/8 via 192.168.1.1 dev eth0 metric 100`.
impl std::fmt::Display for RouteEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.network() {
            Some(_) if self.is_default() => write!(f, "default")?,
            Some(network) => write!(f, "{network}")?,
            None => write!(f, "{}", self.destination)?,
        }
        if let Some(gateway) = &self.gateway {
            write!(f, " via {gateway}")?;
        }
        write!(f, " dev {}", self.interface)?;
        match self.metric {
            Some(metric) if metric > 0 => write!(f, " metric {metric}"),
            _ => Ok(()),
        }
    }
}

pub async fn discover_routes() -> Result<Vec<RouteEntry>> {
    Ok(limited(system::routes().await?))
}

/// The first ones of each family.
fn limited(mut routes: Vec<RouteEntry>) -> Vec<RouteEntry> {
    static WARNED: Once = Once::new();
    let known = routes.len();
    let (mut v4, mut v6) = (0, 0);
    routes.retain(|route| {
        let count = match route.family() {
            "ipv6" => &mut v6,
            _ => &mut v4,
        };
        *count += 1;
        *count <= MAX_ROUTES
    });
    if routes.len() < known {
        // This is read every few seconds
        WARNED.call_once(|| {
            tracing::warn!(
                "This host has {known} routes: only {MAX_ROUTES} of IPv4 and as many of IPv6 \
                 are taken into account"
            )
        });
    }
    routes
}

/// `fe80::/10`: every link has these, so the address alone names nothing.
pub fn is_link_local(address: &Ipv6Addr) -> bool {
    address.segments()[0] & 0xffc0 == 0xfe80
}

/// What the tables of macOS and Windows have and that of Linux does not: groups, broadcast, the
/// host with itself, its own addresses (`own`), and the hosts of a network that is there too.
#[cfg(any(not(target_os = "linux"), test))]
pub(super) fn only_paths(routes: Vec<RouteEntry>, own: &[IpAddr]) -> Vec<RouteEntry> {
    let is_host = |network: &IpNet| network.prefix_len() == network.max_prefix_len();
    let mut on_link = std::collections::HashMap::<String, Vec<IpNet>>::new();
    for route in routes.iter().filter(|route| route.gateway.is_none()) {
        let network = route.network().filter(|network| !is_host(network));
        let networks = on_link.entry(route.interface.clone()).or_default();
        networks.extend(network);
    }
    let says_something = |route: &RouteEntry| {
        let Some(network) = route.network() else {
            return false;
        };
        let address = network.addr();
        let elsewhere = match address {
            IpAddr::V4(ip) => !(ip.is_loopback() || ip.is_multicast() || ip.is_broadcast()),
            IpAddr::V6(ip) => !(ip.is_loopback() || ip.is_multicast()),
        };
        let told = || {
            let networks = on_link.get(&route.interface);
            let mut networks = networks.into_iter().flatten();
            own.contains(&address) || networks.any(|network| network.contains(&address))
        };
        elsewhere
            && !super::interfaces::is_loopback(&route.interface)
            && !(route.gateway.is_none() && is_host(&network) && told())
    };
    routes.into_iter().filter(says_something).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(network: &str, next_hop: Option<&str>, interface: &str) -> RouteEntry {
        let next_hop = next_hop.map(|hop| hop.parse().unwrap());
        RouteEntry::new(network.parse().unwrap(), next_hop, interface, Some(7))
    }

    #[test]
    fn a_route_is_written_the_same_wherever_it_comes_from() {
        let shown = |network: &str, next_hop: Option<&str>| {
            let route = route(network, next_hop, "en0");
            let (gateway, mask) = (route.gateway.clone(), route.mask.clone());
            assert_eq!(route.network(), Some(network.parse().unwrap()));
            assert_eq!(route.is_default(), network.ends_with("/0"));
            (route.to_string(), gateway, mask)
        };
        let text = |text: &str| Some(text.to_string());
        assert_eq!(
            shown("0.0.0.0/0", Some("192.0.2.1")),
            (
                "default via 192.0.2.1 dev en0 metric 7".to_string(),
                text("192.0.2.1"),
                None
            )
        );
        assert_eq!(
            shown("10.8.0.0/20", None),
            (
                "10.8.0.0/20 dev en0 metric 7".to_string(),
                None,
                text("255.255.240.0/20")
            )
        );
        assert_eq!(
            shown("2001:db8::/32", Some("fe80::1")),
            (
                "2001:db8::/32 via fe80::1%en0 dev en0 metric 7".to_string(),
                text("fe80::1%en0"),
                text("/32")
            )
        );
    }

    #[test]
    fn the_routes_of_a_flood_are_cut() {
        let v4 = route("192.0.2.0/24", None, "eth0");
        let v6 = route("2001:db8::/64", None, "eth0");
        assert_eq!(limited(vec![v4.clone(); 3]).len(), 3);
        let mut flood = vec![v6; MAX_ROUTES + 9];
        flood.push(v4);
        let left = limited(flood);
        assert_eq!(left.len(), MAX_ROUTES + 1);
        assert_eq!(left[MAX_ROUTES].family(), "ipv4", "each family has its own");
    }

    #[test]
    fn what_is_no_path_to_anywhere_is_left_out() {
        let own = ["192.0.2.5", "10.8.0.2", "2001:db8::5"].map(|ip| ip.parse().unwrap());
        let table = vec![
            route("0.0.0.0/0", Some("192.0.2.1"), "en0"),
            route("192.0.2.0/24", None, "en0"),
            // Its own address, the gateway and the broadcast of that network
            route("192.0.2.5/32", None, "en0"),
            route("192.0.2.1/32", None, "en0"),
            route("192.0.2.255/32", None, "en0"),
            // A tunnel: its own end, and the other one
            route("10.8.0.2/32", None, "utun3"),
            route("10.8.0.1/32", None, "utun3"),
            // One host of the network of another interface
            route("192.0.2.9/32", None, "utun3"),
            route("198.51.100.7/32", Some("192.0.2.1"), "en0"),
            // The host with itself, and everybody at once
            route("127.0.0.0/8", None, "lo0"),
            route("198.51.100.0/24", None, "lo0"),
            route("127.0.0.1/32", None, "en0"),
            route("224.0.0.0/4", None, "en0"),
            route("255.255.255.255/32", None, "en0"),
            route("::/0", Some("fe80::1"), "en0"),
            route("2001:db8::/64", None, "en0"),
            route("2001:db8::5/128", None, "en0"),
            route("fe80::/64", None, "en0"),
            route("fe80::5/128", None, "en0"),
            route("::1/128", None, "en0"),
            route("ff00::/8", None, "en0"),
        ];
        let left = only_paths(table, &own);
        let shown: Vec<String> = left
            .iter()
            .map(|route| format!("{} {}", route.network().unwrap(), route.interface))
            .collect();
        assert_eq!(
            shown,
            [
                "0.0.0.0/0 en0",
                "192.0.2.0/24 en0",
                "10.8.0.1/32 utun3",
                "192.0.2.9/32 utun3",
                "198.51.100.7/32 en0",
                "::/0 en0",
                "2001:db8::/64 en0",
                "fe80::/64 en0",
            ]
        );
    }
}
