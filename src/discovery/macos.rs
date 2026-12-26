//! The network of a Mac, as `ifconfig`, `netstat`, `arp` and `ndp` tell it.

use super::interfaces::Described;
use super::neighbors::{mac_from_text, Neighbor};
use super::routing::RouteEntry;
use super::vlans::LocalVlan;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A neighbour that nobody talks to is forgotten in a day, and `ndp` tells how much of it is left
/// (`nd6_gctimer` of the kernel).
const FORGOTTEN_AFTER: u32 = 24 * 60 * 60;

// With their whole path: others with the same name can come before in the PATH, or their folder
// not be in it
#[cfg(target_os = "macos")]
mod ask {
    use super::*;
    use crate::command::output;
    use crate::discovery::routing::only_paths;
    use anyhow::{ensure, Result};

    async fn links() -> Result<Vec<Link>> {
        let links = parse_ifconfig(&output("/sbin/ifconfig", &["-a"]).await?);
        // The loopback is always there, and so is its route
        ensure!(
            !links.is_empty(),
            "no interface is understood in `ifconfig`"
        );
        Ok(links)
    }

    pub async fn interfaces() -> Result<Vec<Described>> {
        let links = links().await?.into_iter();
        Ok(links.map(|link| link.interface).collect())
    }

    pub async fn vlans() -> Result<Vec<LocalVlan>> {
        let links = links().await?.into_iter();
        Ok(links.filter_map(|link| link.vlan).collect())
    }

    pub async fn routes() -> Result<Vec<RouteEntry>> {
        let routes = parse_routes(&output("/usr/sbin/netstat", &["-rn"]).await?);
        ensure!(!routes.is_empty(), "no route is understood in `netstat`");
        let interfaces = interfaces().await?.into_iter();
        let own: Vec<IpAddr> = interfaces.flat_map(|i| i.addresses).collect();
        Ok(only_paths(routes, &own))
    }

    pub async fn neighbors() -> Result<Vec<Neighbor>> {
        let mut neighbors = parse_arp(&output("/usr/sbin/arp", &["-an"]).await?);
        neighbors.extend(parse_ndp(&output("/usr/sbin/ndp", &["-an"]).await?));
        Ok(neighbors)
    }
}
#[cfg(target_os = "macos")]
pub(super) use ask::{interfaces, neighbors, routes, vlans};

#[derive(Debug, Default)]
struct Link {
    interface: Described,
    vlan: Option<LocalVlan>,
}

/// Each interface begins a line, `en0: flags=8863<UP,BROADCAST,…> mtu 1500`, and what is known of
/// it follows in others that do not.
fn parse_ifconfig(text: &str) -> Vec<Link> {
    let mut links: Vec<Link> = Vec::new();
    for line in text.lines() {
        if !line.starts_with(char::is_whitespace) {
            let Some((name, rest)) = line.split_once(": ") else {
                continue;
            };
            let up = rest.split(['<', ',', '>']).any(|flag| flag == "UP");
            let mtu = rest.rsplit_once(" mtu ");
            links.push(Link {
                interface: Described {
                    name: name.to_string(),
                    state: Some(if up { "unknown" } else { "down" }.to_string()),
                    mtu: mtu.and_then(|(_, mtu)| mtu.trim().parse().ok()),
                    ..Default::default()
                },
                vlan: None,
            });
            continue;
        }
        let Some(Link { interface, vlan }) = links.last_mut() else {
            continue;
        };
        let words: Vec<&str> = line.split_whitespace().collect();
        match words.as_slice() {
            ["ether", mac, ..] => interface.mac = mac_from_text(mac),
            ["inet" | "inet6", address, ..] => {
                interface.addresses.extend(without_scope(address));
            }
            // An interface that is up may have no link: `status: inactive`
            ["status:", status, ..] if interface.state.as_deref() == Some("unknown") => {
                let state = if *status == "active" { "up" } else { "down" };
                interface.state = Some(state.to_string());
            }
            ["vlan:", id, "parent", "interface:", parent, ..] => {
                *vlan = id.parse().ok().map(|vlan_id| LocalVlan {
                    interface: interface.name.clone(),
                    vlan_id,
                    parent: Some(parent.to_string()).filter(|parent| parent != "<none>"),
                });
            }
            _ => {}
        }
    }
    links
}

/// `fe80::1%en0`: the interface is known from elsewhere.
fn without_scope(address: &str) -> Option<IpAddr> {
    address.split('%').next()?.parse().ok()
}

/// `netstat -rn`: a table for each family, `Destination Gateway Flags … Netif Expire`.
fn parse_routes(text: &str) -> Vec<RouteEntry> {
    let mut routes = Vec::new();
    let mut everywhere = None;
    // Some versions have two columns more before the interface
    let mut interface_at = None;
    for line in text.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        match words.as_slice() {
            ["Internet:"] => everywhere = Some(IpNet::V4(Ipv4Net::default())),
            ["Internet6:"] => everywhere = Some(IpNet::V6(Ipv6Net::default())),
            ["Destination", ..] => interface_at = words.iter().position(|word| *word == "Netif"),
            [destination, next_hop, flags, ..] => {
                let (Some(everywhere), Some(interface)) =
                    (everywhere, interface_at.and_then(|at| words.get(at)))
                else {
                    continue;
                };
                let is_default = *destination == "default";
                let has = |wanted: &[char]| flags.contains(wanted);
                // Neighbours (L, W), what is refused (R, B), broadcast and groups (b, m), and the
                // way out that only is for who asks for its interface (I)
                if !has(&['U']) || has(&['L', 'W', 'R', 'B', 'b', 'm']) || is_default && has(&['I'])
                {
                    continue;
                }
                let network = if is_default {
                    Some(everywhere)
                } else {
                    parse_network(destination)
                };
                let Some(network) = network else {
                    continue;
                };
                // Without that flag it is the interface (`link#4`) or an address of it. That of a
                // tunnel, `fe80::%utun0`, is no host
                let next_hop = without_scope(next_hop).filter(|_| has(&['G']));
                let no_host = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0));
                let next_hop = next_hop.filter(|hop| *hop != no_host);
                routes.push(RouteEntry::new(network, next_hop, interface, None));
            }
            _ => {}
        }
    }
    routes
}

/// `192.168.1`, `10.8/16`, `192.0.2.7`, `fe80::%en0/64`. In IPv4 the zeros at the end are left
/// out, and so is the length when it is the one of the class, that is, of the numbers that stay.
fn parse_network(destination: &str) -> Option<IpNet> {
    let (address, prefix) = match destination.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix.parse().ok()?)),
        None => (destination, None),
    };
    if address.contains(':') {
        let address: Ipv6Addr = address.split('%').next()?.parse().ok()?;
        return Some(Ipv6Net::new(address, prefix.unwrap_or(128)).ok()?.into());
    }
    let numbers = address.split('.').count();
    let whole = address.to_string() + &".0".repeat(4usize.checked_sub(numbers)?);
    let prefix = prefix.unwrap_or(8 * numbers as u8);
    Some(Ipv4Net::new(whole.parse().ok()?, prefix).ok()?.into())
}

/// `? (192.0.2.1) at 2:42:ac:11:0:2 on en0 ifscope [ethernet]`. It forgets in twenty minutes who
/// nobody talks to: they have been seen lately.
fn parse_arp(text: &str) -> Vec<Neighbor> {
    let neighbors = text.lines().filter_map(|line| {
        let words: Vec<&str> = line.split_whitespace().collect();
        let [_, address, "at", mac, "on", interface, rest @ ..] = words.as_slice() else {
            return None;
        };
        // This host itself, or a group
        if rest.contains(&"permanent") {
            return None;
        }
        let address = address.strip_prefix('(')?.strip_suffix(')')?;
        Some(Neighbor {
            address: IpAddr::V4(address.parse::<Ipv4Addr>().ok()?),
            mac: mac_from_text(mac)?,
            interface: interface.to_string(),
            reachable: false,
            seen_seconds_ago: Some(0),
            router: false,
        })
    });
    neighbors.collect()
}

/// `fe80::1%en0  2:42:ac:11:0:2  en0 23h59m58s S  R`: address, MAC, interface, when it expires,
/// state (`R`eachable, `S`tale…) and flags (`R`outer).
fn parse_ndp(text: &str) -> Vec<Neighbor> {
    let neighbors = text.lines().filter_map(|line| {
        let words: Vec<&str> = line.split_whitespace().collect();
        let [address, mac, interface, expires, state, flags @ ..] = words.as_slice() else {
            return None;
        };
        if *expires == "permanent" {
            return None;
        }
        // Of a stale one, what is left until it is forgotten
        let left = (*state == "S").then(|| parse_duration(expires)).flatten();
        Some(Neighbor {
            address: without_scope(address)?,
            mac: mac_from_text(mac)?,
            interface: interface.to_string(),
            reachable: *state == "R",
            seen_seconds_ago: Some(left.map_or(0, |left| FORGOTTEN_AFTER.saturating_sub(left))),
            router: flags.first().is_some_and(|flags| flags.contains('R')),
        })
    });
    neighbors.collect()
}

/// `1d2h3m4s`, in seconds.
fn parse_duration(text: &str) -> Option<u32> {
    let mut total: u32 = 0;
    for part in text.split_inclusive(|c: char| c.is_ascii_alphabetic()) {
        let (number, unit) = part.split_at_checked(part.len().checked_sub(1)?)?;
        let unit = match unit {
            "d" => 24 * 60 * 60,
            "h" => 60 * 60,
            "m" => 60,
            "s" => 1,
            _ => return None,
        };
        let seconds = number.parse::<u32>().ok()?.checked_mul(unit)?;
        total = total.checked_add(seconds)?;
    }
    Some(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::routing::only_paths;

    const IFCONFIG: &str = "\
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\toptions=1203<RXCSUM,TXCSUM,TXSTATUS,SW_TIMESTAMP>
\tinet 127.0.0.1 netmask 0xff000000
\tinet6 ::1 prefixlen 128 
\tinet6 fe80::1%lo0 prefixlen 64 scopeid 0x1 
\tnd6 options=201<PERFORMNUD,DAD>
gif0: flags=8010<POINTOPOINT,MULTICAST> mtu 1280
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\toptions=6463<RXCSUM,TXCSUM,TSO4,TSO6,CHANNEL_IO,PARTIAL_CSUM,ZEROINVERT_CSUM>
\tether 02:42:ac:11:00:05
\tinet6 fe80::4f:5%en0 prefixlen 64 secured scopeid 0xb 
\tinet 192.0.2.5 netmask 0xffffff00 broadcast 192.0.2.255
\tinet6 2001:db8::5 prefixlen 64 autoconf secured 
\tmedia: autoselect
\tstatus: active
en1: flags=8963<UP,BROADCAST,SMART,RUNNING,PROMISC,SIMPLEX,MULTICAST> mtu 1500
\tether 02:42:ac:11:00:06
\tstatus: inactive
vlan0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether 02:42:ac:11:00:05
\tinet 198.51.100.5 netmask 0xffffff00 broadcast 198.51.100.255
\tvlan: 100 parent interface: en0
\tstatus: active
vlan1: flags=8002<BROADCAST,MULTICAST> mtu 1500
\tvlan: 0 parent interface: <none>
utun3: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1420
\tinet 10.8.0.2 --> 10.8.0.1 netmask 0xffffffff
";

    const NETSTAT: &str = "\
Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.0.2.1          UGScg                 en0       
default            link#20            UCSIg               utun3       
0/1                10.8.0.1           UGSc                utun3       
10.8.0.1           10.8.0.2           UH                  utun3       
10.9/16            10.8.0.1           UGSc                utun3       
127                127.0.0.1          UCS                   lo0       
127.0.0.1          127.0.0.1          UH                    lo0       
169.254            link#11            UCS                   en0      !
192.0.2            link#11            UCS                   en0      !
192.0.2.1/32       link#11            UCS                   en0      !
192.0.2.1          2:42:ac:11:0:2     UHLWIir               en0   1186
192.0.2.5/32       link#11            UCS                   en0      !
192.0.2.255        ff:ff:ff:ff:ff:ff  UHLWbI                en0      !
198.51.100.128/25  192.0.2.9          UGSc                  en0       
203.0.113          192.0.2.9          UGScR                 en0       
224.0.0/4          link#11            UmCS                  en0      !
255.255.255.255/32 link#11            UCS                   en0      !

Internet6:
Destination                             Gateway                         Flags               Netif Expire
default                                 fe80::1%en0                     UGcg                  en0       
default                                 fe80::%utun0                    UGcIg               utun0       
::1                                     ::1                             UHL                   lo0       
2001:db8::/64                           link#11                         UC                    en0       
2001:db8::5                             2:42:ac:11:0:5                  UHL                   lo0       
2001:db8:7::/48                         fe80::%utun3                    UGSc                utun3       
fe80::%lo0/64                           fe80::1%lo0                     UcI                   lo0       
fe80::%en0/64                           link#11                         UCI                   en0       
ff00::/8                                link#11                         UmCI                  en0       
";

    #[test]
    fn the_interfaces_are_those_of_ifconfig() {
        let links = parse_ifconfig(IFCONFIG);
        let shown: Vec<_> = links
            .iter()
            .map(|Link { interface: i, .. }| {
                let addresses: Vec<String> = i.addresses.iter().map(|ip| ip.to_string()).collect();
                format!(
                    "{} {} {} {} {}",
                    i.name,
                    i.state.as_deref().unwrap_or("-"),
                    i.mtu.unwrap_or(0),
                    i.mac.as_deref().unwrap_or("-"),
                    addresses.join(",")
                )
            })
            .collect();
        assert_eq!(
            shown,
            [
                "lo0 unknown 16384 - 127.0.0.1,::1,fe80::1",
                "gif0 down 1280 - ",
                "en0 up 1500 02:42:ac:11:00:05 fe80::4f:5,192.0.2.5,2001:db8::5",
                "en1 down 1500 02:42:ac:11:00:06 ",
                "vlan0 up 1500 02:42:ac:11:00:05 198.51.100.5",
                "vlan1 down 1500 - ",
                "utun3 unknown 1420 - 10.8.0.2",
            ]
        );
        let vlans: Vec<LocalVlan> = links.into_iter().filter_map(|link| link.vlan).collect();
        let vlan = |interface: &str, vlan_id, parent: Option<&str>| LocalVlan {
            interface: interface.to_string(),
            vlan_id,
            parent: parent.map(String::from),
        };
        assert_eq!(
            vlans,
            [vlan("vlan0", 100, Some("en0")), vlan("vlan1", 0, None)]
        );
        assert!(parse_ifconfig("\tstatus: active\nnothing\n").is_empty());
    }

    #[test]
    fn the_routes_are_those_that_linux_would_show() {
        let own = ["192.0.2.5", "10.8.0.2", "2001:db8::5"].map(|ip| ip.parse().unwrap());
        let shown = |table: &str| -> Vec<String> {
            let routes = only_paths(parse_routes(table), &own);
            routes.iter().map(RouteEntry::to_string).collect()
        };
        let expected = [
            "default via 192.0.2.1 dev en0",
            "0.0.0.0/1 via 10.8.0.1 dev utun3",
            "10.8.0.1/32 dev utun3",
            "10.9.0.0/16 via 10.8.0.1 dev utun3",
            "169.254.0.0/16 dev en0",
            "192.0.2.0/24 dev en0",
            "198.51.100.128/25 via 192.0.2.9 dev en0",
            "default via fe80::1%en0 dev en0",
            "2001:db8::/64 dev en0",
            "2001:db8:7::/48 dev utun3",
            "fe80::/64 dev en0",
        ];
        assert_eq!(shown(NETSTAT), expected);
        // Older versions count the uses before the interface
        let older = "Internet:\n\
                     Destination        Gateway            Flags        Refs      Use   Netif Expire\n\
                     default            192.0.2.1          UGSc           95        0     en0\n";
        assert_eq!(shown(older), [expected[0]]);
        assert!(shown("Routing tables\n\ndefault 192.0.2.1 UGSc en0\n").is_empty());
    }

    #[test]
    fn what_netstat_cuts_of_a_network_is_put_back() {
        for (written, network) in [
            ("10", "10.0.0.0/8"),
            ("10/24", "10.0.0.0/24"),
            ("172.16", "172.16.0.0/16"),
            ("172.16/12", "172.16.0.0/12"),
            ("192.0.2", "192.0.2.0/24"),
            ("192.0.2.7", "192.0.2.7/32"),
            ("128.0/1", "128.0.0.0/1"),
            ("2001:db8::7", "2001:db8::7/128"),
            ("fe80::%en0/64", "fe80::/64"),
        ] {
            assert_eq!(parse_network(written), network.parse().ok(), "{written}");
        }
        for other in [
            "",
            "link#4",
            "1.2.3.4.5",
            "10/33",
            "10/x",
            "2001:db8::/129",
            "a.b",
        ] {
            assert_eq!(parse_network(other), None, "{other}");
        }
    }

    #[test]
    fn the_neighbours_are_those_of_arp_and_ndp() {
        let arp = "\
? (192.0.2.1) at 2:42:ac:11:0:2 on en0 ifscope [ethernet]
? (192.0.2.7) at (incomplete) on en0 ifscope [ethernet]
? (192.0.2.5) at 2:42:ac:11:0:5 on en0 ifscope permanent [ethernet]
? (192.0.2.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
nothing
";
        let ndp = "\
Neighbor                        Linklayer Address  Netif Expire    St Flgs Prbs
2001:db8::9                     2:42:ac:11:0:9       en0 23h59m0s  S  
2001:db8::5                     2:42:ac:11:0:5       en0 permanent R  
fe80::1%lo0                     (incomplete)         lo0 permanent R  
fe80::1%en0                     2:42:ac:11:0:2       en0 7s        R  R
fe80::2%en0                     (incomplete)         en0 expired   I     3
fe80::3%en0                     2:42:ac:11:0:3       en0 2s        P     2
";
        let mut found = parse_arp(arp);
        found.extend(parse_ndp(ndp));
        let neighbor = |address: &str, last: u8, reachable, seconds, router| Neighbor {
            address: address.parse().unwrap(),
            mac: format!("02:42:ac:11:00:{last:02x}"),
            interface: "en0".to_string(),
            reachable,
            seen_seconds_ago: Some(seconds),
            router,
        };
        assert_eq!(
            found,
            [
                neighbor("192.0.2.1", 2, false, 0, false),
                neighbor("2001:db8::9", 9, false, 60, false),
                neighbor("fe80::1", 2, true, 0, true),
                neighbor("fe80::3", 3, false, 0, false),
            ]
        );
    }

    #[test]
    fn a_duration_is_read_whole() {
        assert_eq!(parse_duration("1d2h3m4s"), Some(93_784));
        assert_eq!(parse_duration("7s"), Some(7));
        for other in [
            "expired",
            "7",
            "s",
            "7x",
            "99999999999s",
            "4294967295d",
            "7é",
        ] {
            assert_eq!(parse_duration(other), None, "{other}");
        }
    }
}
