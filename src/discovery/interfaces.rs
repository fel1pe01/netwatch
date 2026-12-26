//! Interfaces of this host and their addresses.

use super::routing::is_link_local;
use super::system;
use anyhow::Result;
use serde::Serialize;
use std::net::IpAddr;

#[derive(Debug, Serialize, Clone)]
pub struct LocalInterface {
    pub name: String,
    /// As Linux says it: `up`, `down`, or `unknown` when it has no link to look at
    pub oper_state: Option<String>,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub mac: Option<String>,
    pub mtu: Option<u32>,
    pub evidence: &'static str, // "local_interface"
}

/// What a system tells of an interface.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Described {
    pub(super) name: String,
    pub(super) state: Option<String>,
    pub(super) mac: Option<String>,
    pub(super) mtu: Option<u32>,
    pub(super) addresses: Vec<IpAddr>,
}

impl From<Described> for LocalInterface {
    fn from(interface: Described) -> Self {
        let addresses = &interface.addresses;
        let ipv4 = addresses.iter().find(|ip| ip.is_ipv4());
        // Every interface has a link-local address: any other says more
        let of_every_link = |ip: &&IpAddr| matches!(ip, IpAddr::V6(ip) if is_link_local(ip));
        let ipv6 = addresses.iter().filter(|ip| ip.is_ipv6());
        let ipv6 = ipv6.min_by_key(of_every_link);
        Self {
            ipv4: ipv4.map(IpAddr::to_string),
            ipv6: ipv6.map(IpAddr::to_string),
            name: interface.name,
            oper_state: interface.state,
            mac: interface.mac,
            mtu: interface.mtu,
            evidence: "local_interface",
        }
    }
}

/// The interfaces that have an address.
pub async fn discover_interfaces() -> Result<Vec<LocalInterface>> {
    let interfaces = system::interfaces().await?.into_iter();
    let interfaces = interfaces.filter(|interface| !interface.addresses.is_empty());
    Ok(interfaces.map(LocalInterface::from).collect())
}

/// Every address of each interface: [`discover_interfaces`] only gives one of each family.
pub async fn discover_addresses() -> Result<Vec<(String, IpAddr)>> {
    let interfaces = system::interfaces().await?.into_iter();
    let addresses = interfaces.flat_map(|interface| {
        let name = interface.name;
        let addresses = interface.addresses.into_iter();
        addresses.map(move |address| (name.clone(), address))
    });
    Ok(addresses.collect())
}

/// Whether a name is that of the interface of the host with itself.
pub fn is_loopback(name: &str) -> bool {
    // Linux, macOS and Windows
    matches!(name, "lo" | "lo0") || name.starts_with("Loopback Pseudo-Interface")
}

/// What the name of an interface says of it: `loopback`, `virtual` or `physical`.
pub fn kind(name: &str) -> &'static str {
    // Containers of Linux, virtual machines of Windows, and tunnels, bridges and AirDrop of macOS
    const VIRTUAL: [&str; 7] = [
        "veth",
        "docker",
        "vEthernet",
        "utun",
        "bridge",
        "awdl",
        "llw",
    ];
    if is_loopback(name) {
        "loopback"
    } else if VIRTUAL.iter().any(|prefix| name.starts_with(prefix)) {
        "virtual"
    } else {
        "physical"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_interface_shows_the_address_that_says_most() {
        let shown = |addresses: &[&str]| {
            let addresses = addresses.iter().map(|ip| ip.parse().unwrap());
            let interface = LocalInterface::from(Described {
                name: "eth0".into(),
                addresses: addresses.collect(),
                ..Default::default()
            });
            (interface.ipv4, interface.ipv6)
        };
        let text = |ip: &str| Some(ip.to_string());
        assert_eq!(
            shown(&[
                "fe80::1",
                "192.0.2.5",
                "2001:db8::5",
                "192.0.2.6",
                "2001:db8::6"
            ]),
            (text("192.0.2.5"), text("2001:db8::5"))
        );
        assert_eq!(shown(&["fe80::1", "fe80::2"]), (None, text("fe80::1")));
        assert_eq!(shown(&[]), (None, None));
    }

    #[test]
    fn each_system_names_its_interfaces_in_its_own_way() {
        for name in ["lo", "lo0", "Loopback Pseudo-Interface 1"] {
            assert_eq!((kind(name), is_loopback(name)), ("loopback", true));
        }
        for name in ["veth1a2b", "docker0", "vEthernet (WSL)", "utun3"] {
            assert_eq!((kind(name), is_loopback(name)), ("virtual", false));
        }
        for name in ["eth0", "en0", "Wi-Fi", "long0"] {
            assert_eq!((kind(name), is_loopback(name)), ("physical", false));
        }
    }

    #[tokio::test]
    async fn the_loopback_of_this_host_is_found() {
        let interfaces = discover_interfaces().await.unwrap();
        let loopback = interfaces.iter().find(|i| is_loopback(&i.name)).unwrap();
        assert_eq!(loopback.ipv4.as_deref(), Some("127.0.0.1"), "{loopback:?}");
        let addresses = discover_addresses().await.unwrap();
        assert!(addresses.contains(&(loopback.name.clone(), "127.0.0.1".parse().unwrap())));
    }
}
