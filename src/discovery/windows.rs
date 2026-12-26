//! The network of a Windows: its adapters, and its tables as `route` and `netsh` write them.
//! These speak the language of the system, so what counts is their numbers and their shape.

use super::interfaces::Described;
use super::neighbors::{mac_from_text, Neighbor};
use super::routing::{is_link_local, RouteEntry};
use ipnet::{Ipv4Net, Ipv6Net};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[cfg(windows)]
mod ask {
    use super::*;
    use crate::command::output;
    use crate::discovery::neighbors::mac_text;
    use crate::discovery::routing::only_paths;
    use crate::discovery::vlans::LocalVlan;
    use anyhow::{ensure, Context, Result};

    async fn adapters() -> Result<Vec<Adapter>> {
        let adapters = tokio::task::spawn_blocking(ipconfig::get_adapters).await?;
        let adapters = adapters.context("Windows did not list its adapters")?;
        Ok(adapters.iter().map(described).collect())
    }

    fn described(adapter: &ipconfig::Adapter) -> Adapter {
        use ipconfig::OperStatus::*;
        let state = match adapter.oper_status() {
            IfOperStatusUp => "up",
            IfOperStatusDown | IfOperStatusNotPresent | IfOperStatusLowerLayerDown => "down",
            IfOperStatusTesting | IfOperStatusUnknown | IfOperStatusDormant => "unknown",
        };
        Adapter {
            interface: Described {
                name: adapter.friendly_name().to_string(),
                state: Some(state.to_string()),
                mac: adapter.physical_address().and_then(mac_text),
                mtu: None,
                addresses: in_use(adapter.ip_addresses(), state == "up"),
            },
            index: adapter.ipv6_if_index(),
            metrics: (adapter.ipv4_metric(), adapter.ipv6_metric()),
        }
    }

    pub async fn interfaces() -> Result<Vec<Described>> {
        let mut adapters = adapters().await?;
        // Everything else is known without it
        match output("netsh", &["interface", "ipv4", "show", "interfaces"]).await {
            Ok(table) => add_mtus(&table, &mut adapters),
            Err(e) => tracing::debug!("The MTU of the interfaces is not known: {e:#}"),
        }
        Ok(adapters.into_iter().map(|a| a.interface).collect())
    }

    pub async fn routes() -> Result<Vec<RouteEntry>> {
        let adapters = adapters().await?;
        let routes = parse_routes(&output("route", &["print"]).await?, &adapters);
        // That of this host with itself is always there
        ensure!(
            !routes.is_empty(),
            "no route is understood in `route print`"
        );
        let own = adapters.iter().flat_map(|a| &a.interface.addresses);
        let own: Vec<IpAddr> = own.copied().collect();
        Ok(only_paths(routes, &own))
    }

    pub async fn neighbors() -> Result<Vec<Neighbor>> {
        let adapters = adapters().await?;
        let mut neighbors = Vec::new();
        for family in ["ipv4", "ipv6"] {
            let table = output("netsh", &["interface", family, "show", "neighbors"]).await?;
            neighbors.extend(parse_neighbors(&table, &adapters));
        }
        Ok(neighbors)
    }

    /// Each driver has its own way of making them.
    pub async fn vlans() -> Result<Vec<LocalVlan>> {
        Ok(Vec::new())
    }

    /// `fe80::1%Wi-Fi` as `fe80::1%5`. Any other name stays as it is.
    pub async fn with_interface_number(name: &str) -> String {
        if let Some((address, interface)) = name.split_once('%') {
            let adapters = adapters().await.unwrap_or_default();
            let adapter = adapters.iter().find(|a| a.interface.name == interface);
            if let Some(adapter) = adapter.filter(|a| a.index != 0) {
                return format!("{address}%{}", adapter.index);
            }
        }
        name.to_string()
    }
}
#[cfg(windows)]
pub(crate) use ask::with_interface_number;
#[cfg(windows)]
pub(super) use ask::{interfaces, neighbors, routes, vlans};

/// An adapter, and what is needed to find it in the tables.
#[derive(Debug, Default)]
struct Adapter {
    interface: Described,
    /// 0 where it has no IPv6
    index: u32,
    /// What Windows adds to the metric of its routes, in IPv4 and in IPv6
    metrics: (u32, u32),
}

/// An adapter without a link keeps the addresses that somebody gave it. Windows also tells of
/// those that it would have given itself.
fn in_use(addresses: &[IpAddr], up: bool) -> Vec<IpAddr> {
    let own = |ip: &IpAddr| match ip {
        IpAddr::V4(ip) => ip.is_link_local(),
        IpAddr::V6(ip) => is_link_local(ip),
    };
    let addresses = addresses.iter().copied();
    addresses.filter(|ip| up || !own(ip)).collect()
}

/// The adapter with that number or, if it is not known, with that name. What is not ASCII in the
/// name was lost on its way here.
fn position(adapters: &[Adapter], index: u32, name: &str) -> Option<usize> {
    let plain = |name: &str| -> String {
        let shown = |c: &char| c.is_ascii_graphic();
        name.chars().filter(shown).collect()
    };
    let same_index = |a: &Adapter| a.index == index && index != 0;
    adapters.iter().position(same_index).or_else(|| {
        let name = Some(plain(name)).filter(|name| !name.is_empty())?;
        let same_name = |a: &Adapter| a.index == 0 && plain(&a.interface.name) == name;
        adapters.iter().position(same_name)
    })
}

/// `netsh interface ipv4 show interfaces`: number, metric, MTU, state and name.
fn add_mtus(table: &str, adapters: &mut [Adapter]) {
    for line in table.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        let [index, _, mtu, _, name @ ..] = words.as_slice() else {
            continue;
        };
        let (Ok(index), Ok(mtu)) = (index.parse(), mtu.parse::<u32>()) else {
            continue;
        };
        if let Some(at) = position(adapters, index, &name.concat()) {
            // The loopback has none, that is, the largest
            adapters[at].interface.mtu = Some(mtu).filter(|mtu| *mtu != u32::MAX);
        }
    }
}

/// `route print`. The routes that Windows prefers go first: what it adds to the metric of each
/// interface is taken off, because it changes with the speed of a wireless link and the route
/// would seem another one.
fn parse_routes(table: &str, adapters: &[Adapter]) -> Vec<RouteEntry> {
    let mut routes = Vec::new();
    let mut lines = table.lines().peekable();
    while let Some(line) = lines.next() {
        let words: Vec<&str> = line.split_whitespace().collect();
        // What does not fit goes in a line of its own
        let next = || lines.peek().and_then(|line| line.split_whitespace().next());
        routes.extend(route_v4(&words, adapters).or_else(|| route_v6(&words, next, adapters)));
    }
    routes.sort_by_key(|(preference, _)| *preference);
    routes.into_iter().map(|(_, route)| route).collect()
}

/// Destination, mask, next hop (or words: it is on the link), address of the interface, metric.
fn route_v4(words: &[&str], adapters: &[Adapter]) -> Option<(u32, RouteEntry)> {
    let [destination, mask, next_hop, .., local, metric] = words else {
        return None;
    };
    let network = Ipv4Net::with_netmask(destination.parse().ok()?, mask.parse().ok()?).ok()?;
    let local = IpAddr::V4(local.parse::<Ipv4Addr>().ok()?);
    let adapter = adapters
        .iter()
        .find(|a| a.interface.addresses.contains(&local))?;
    let metric: u32 = metric.parse().ok()?;
    let next_hop = next_hop.parse::<Ipv4Addr>().ok().map(IpAddr::V4);
    let own = metric.saturating_sub(adapter.metrics.0);
    let route = RouteEntry::new(network.into(), next_hop, &adapter.interface.name, Some(own));
    Some((metric, route))
}

/// Number of the interface, metric, destination and next hop (or words).
fn route_v6<'a>(
    words: &[&'a str],
    next_line: impl FnOnce() -> Option<&'a str>,
    adapters: &[Adapter],
) -> Option<(u32, RouteEntry)> {
    let [index, metric, destination, next_hop @ ..] = words else {
        return None;
    };
    let index: u32 = index.parse().ok()?;
    let metric: u32 = metric.parse().ok()?;
    let network: Ipv6Net = destination.parse().ok()?;
    // The routes that wait for their interface have number 0
    let adapter = adapters.iter().find(|a| a.index == index && index != 0)?;
    let next_hop = next_hop.first().copied().or_else(next_line);
    let next_hop = next_hop.and_then(|hop| hop.parse::<Ipv6Addr>().ok());
    let own = metric.saturating_sub(adapter.metrics.1);
    let route = RouteEntry::new(
        network.into(),
        next_hop.map(IpAddr::V6),
        &adapter.interface.name,
        Some(own),
    );
    Some((metric, route))
}

/// `netsh interface ipv4 show neighbors`: after the number and the name of each interface, the
/// address of its neighbours, their MAC and their state in words, `(Router)` too in IPv6.
fn parse_neighbors(table: &str, adapters: &[Adapter]) -> Vec<Neighbor> {
    let mut neighbors = Vec::new();
    let mut interface = None;
    for line in table.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        let address = words.first().and_then(|word| word.parse().ok());
        let Some(address) = address else {
            // `Interfaz 5: Wi-Fi`
            if let Some((before, name)) = line.split_once(':') {
                let index = before.trim_end().rsplit(|c: char| !c.is_ascii_digit());
                let index = index.map(|digits| digits.parse().ok()).next().flatten();
                let at = index.and_then(|index| position(adapters, index, name));
                interface = at.map(|at| &adapters[at].interface.name);
            }
            continue;
        };
        let mac = words.get(1).and_then(|mac| mac_from_text(mac));
        let (Some(interface), Some(mac)) = (interface, mac) else {
            continue;
        };
        // Windows keeps for days who has left, and only these words tell. In a language that is
        // not known, somebody is there while Windows remembers them
        let (reachable, seen_seconds_ago) = match words.get(2) {
            Some(&("Reachable" | "Accesible")) => (true, Some(0)),
            Some(&("Stale" | "Obsoleto")) => (false, None),
            _ => (false, Some(0)),
        };
        neighbors.push(Neighbor {
            address,
            mac,
            interface: interface.clone(),
            reachable,
            seen_seconds_ago,
            router: words.last().is_some_and(|word| word.ends_with(')')),
        });
    }
    neighbors
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::routing::only_paths;

    fn adapter(name: &str, index: u32, metric: u32, addresses: &[&str]) -> Adapter {
        let addresses = addresses.iter().map(|ip| ip.parse().unwrap());
        Adapter {
            interface: Described {
                name: name.to_string(),
                addresses: addresses.collect(),
                ..Default::default()
            },
            index,
            metrics: (metric, metric),
        }
    }

    fn adapters() -> Vec<Adapter> {
        vec![
            adapter("Loopback Pseudo-Interface 1", 1, 75, &["127.0.0.1", "::1"]),
            adapter("Wi-Fi", 5, 35, &["192.0.2.35", "fe80::35", "2001:db8::35"]),
            // Without IPv6 its number is not known
            adapter("Conexión de área local* 1", 0, 25, &["198.51.100.1"]),
            adapter("vEthernet (WSL)", 44, 5000, &["172.21.80.1", "fe80::44"]),
        ]
    }

    // As a Spanish Windows writes them: what is not ASCII comes in another encoding
    const ROUTES: &str = "\
===========================================================================
ILista de interfaces
  7...02 42 ac 11 00 07 ......Realtek PCIe GbE Family Controller
  5...02 42 ac 11 00 05 ......Intel(R) Wireless-AC 9560 160MHz
  1...........................Software Loopback Interface 1
===========================================================================

IPv4 Tabla de enrutamiento
===========================================================================
Rutas activas:
Destino de red        M\u{FFFD}scara de red   Puerta de enlace   Interfaz  M\u{FFFD}trica
          0.0.0.0          0.0.0.0      172.21.80.9      172.21.80.1   5000
          0.0.0.0          0.0.0.0        192.0.2.1       192.0.2.35     35
        127.0.0.0        255.0.0.0      En v\u{FFFD}nculo         127.0.0.1    331
        127.0.0.1  255.255.255.255      En v\u{FFFD}nculo         127.0.0.1    331
      172.21.80.0    255.255.240.0      En v\u{FFFD}nculo       172.21.80.1   5256
      172.21.80.1  255.255.255.255      En v\u{FFFD}nculo       172.21.80.1   5256
    172.21.95.255  255.255.255.255      En v\u{FFFD}nculo       172.21.80.1   5256
        192.0.2.0    255.255.255.0      En v\u{FFFD}nculo        192.0.2.35    291
       192.0.2.35  255.255.255.255      En v\u{FFFD}nculo        192.0.2.35    291
      192.0.2.255  255.255.255.255      En v\u{FFFD}nculo        192.0.2.35    291
     198.51.100.0    255.255.255.0         On-link      198.51.100.1    281
      203.0.113.0    255.255.255.0      192.0.2.254       192.0.2.35     36
      203.0.113.9  255.255.255.255      En v\u{FFFD}nculo      203.0.113.77     36
        224.0.0.0        240.0.0.0      En v\u{FFFD}nculo        192.0.2.35    291
  255.255.255.255  255.255.255.255      En v\u{FFFD}nculo        192.0.2.35    291
===========================================================================
Rutas persistentes:
  Direcci\u{FFFD}n de red  M\u{FFFD}scara de red  Direcci\u{FFFD}n de puerta de enlace  M\u{FFFD}trica
      203.0.113.0    255.255.255.0      192.0.2.254       1
===========================================================================

IPv6 Tabla de enrutamiento
===========================================================================
Rutas activas:
 Cuando destino de red m\u{FFFD}trica      Puerta de enlace
  5    291 ::/0                     fe80::1
  1    331 ::1/128                  En v\u{FFFD}nculo
  5    291 2001:db8::/64            En v\u{FFFD}nculo
  5    291 2001:db8:1234:5678:9abc:def0::/96
                                    fe80::1234:5678:9abc:def0
  5    291 fe80::/64                En v\u{FFFD}nculo
 44   5256 fe80::/64                En v\u{FFFD}nculo
 44   5256 fe80::44/128
                                    En v\u{FFFD}nculo
  1    331 ff00::/8                 En v\u{FFFD}nculo
  9    331 2001:db8:9::/64          En v\u{FFFD}nculo
===========================================================================
Rutas persistentes:
 Cuando destino de red m\u{FFFD}trica      Puerta de enlace
  0 4294967295 2001:db8:7::/48          fe80::7
===========================================================================
";

    #[test]
    fn the_routes_are_those_that_linux_would_show() {
        let adapters = adapters();
        let own = adapters.iter().flat_map(|a| &a.interface.addresses);
        let own: Vec<IpAddr> = own.copied().collect();
        let routes = only_paths(parse_routes(ROUTES, &adapters), &own);
        let shown: Vec<String> = routes.iter().map(RouteEntry::to_string).collect();
        assert_eq!(
            shown,
            [
                // The default route of Windows, before the other one
                "default via 192.0.2.1 dev Wi-Fi",
                "203.0.113.0/24 via 192.0.2.254 dev Wi-Fi metric 1",
                "198.51.100.0/24 dev Conexión de área local* 1 metric 256",
                "192.0.2.0/24 dev Wi-Fi metric 256",
                "default via fe80::1%Wi-Fi dev Wi-Fi metric 256",
                "2001:db8::/64 dev Wi-Fi metric 256",
                "2001:db8:1234:5678:9abc:def0::/96 via fe80::1234:5678:9abc:def0%Wi-Fi dev Wi-Fi \
                 metric 256",
                "fe80::/64 dev Wi-Fi metric 256",
                "default via 172.21.80.9 dev vEthernet (WSL)",
                "172.21.80.0/20 dev vEthernet (WSL) metric 256",
                "fe80::/64 dev vEthernet (WSL) metric 256",
            ]
        );
        assert!(parse_routes("", &adapters).is_empty());
        assert!(parse_routes(ROUTES, &[]).is_empty());
    }

    #[test]
    fn an_adapter_without_a_link_only_has_what_it_was_given() {
        let all: Vec<IpAddr> = ["169.254.40.93", "fe80::5", "192.0.2.5", "2001:db8::5"]
            .map(|ip| ip.parse().unwrap())
            .into();
        assert_eq!(in_use(&all, true), all);
        assert_eq!(in_use(&all, false), all[2..]);
    }

    #[test]
    fn the_mtu_comes_from_another_table() {
        let table = "
\u{FFFD}nd     M\u{FFFD}t         MTU         Estado              Nombre
---  ----------  ----------  ------------  ---------------------------
  1          75  4294967295  connected     Loopback Pseudo-Interface 1
  5          35        1492  connected     Wi-Fi
 12          25        1400  disconnected  Conexi\u{FFFD}n de \u{FFFD}rea local* 1
 13          25        1300  disconnected  Conexi\u{FFFD}n de \u{FFFD}rea local* 2
 44        5000        1500  connected     Another name
";
        let mut adapters = adapters();
        add_mtus(table, &mut adapters);
        let mtus: Vec<_> = adapters.iter().map(|a| a.interface.mtu).collect();
        assert_eq!(mtus, [None, Some(1492), Some(1400), Some(1500)]);
    }

    #[test]
    fn who_left_is_not_taken_for_a_neighbour_that_is_there() {
        let table = "
Interfaz 1: Loopback Pseudo-Interface 1


Direcci\u{FFFD}n de Internet                         Direcci\u{FFFD}n f\u{FFFD}sica   Tipo
--------------------------------------------  -----------------  -----------
224.0.0.22                                                       Permanente 

Interfaz 5: Wi-Fi


Direcci\u{FFFD}n de Internet                         Direcci\u{FFFD}n f\u{FFFD}sica   Tipo
--------------------------------------------  -----------------  -----------
192.0.2.1                                     02-42-ac-11-00-01  Accesible 
192.0.2.33                                    02-42-ac-11-00-33  Obsoleto 
192.0.2.40                                    Inalcanzable       Inalcanzable 
192.0.2.41                                    00-00-00-00-00-00  Inalcanzable 
192.0.2.50                                    02-42-ac-11-00-50  Permanente 
192.0.2.255                                   ff-ff-ff-ff-ff-ff  Permanente 
224.0.0.22                                    01-00-5e-00-00-16  Permanente 
fe80::1                                       02-42-ac-11-00-01  Obsoleto (Enrutador)

Interface 99 : Gone

192.0.2.99                                    02-42-ac-11-00-99  Reachable

Interface 12 : Conexi\u{FFFD}n de \u{FFFD}rea local* 1

198.51.100.7                                  02-42-ac-11-00-07  Reachable
198.51.100.8                                  02-42-ac-11-00-08  Erreichbar
";
        let found = parse_neighbors(table, &adapters());
        let shown: Vec<_> = found
            .iter()
            .map(|n| {
                assert!(n.mac.starts_with("02:42:ac:11:00:"), "{n:?}");
                let address = n.address.to_string();
                let interface = n.interface.as_str();
                (
                    address,
                    interface,
                    n.reachable,
                    n.seen_seconds_ago,
                    n.router,
                )
            })
            .collect();
        let of = |address: &str| address.to_string();
        let other = "Conexión de área local* 1";
        assert_eq!(
            shown,
            [
                (of("192.0.2.1"), "Wi-Fi", true, Some(0), false),
                (of("192.0.2.33"), "Wi-Fi", false, None, false),
                (of("192.0.2.50"), "Wi-Fi", false, Some(0), false),
                (of("fe80::1"), "Wi-Fi", false, None, true),
                (of("198.51.100.7"), other, true, Some(0), false),
                (of("198.51.100.8"), other, false, Some(0), false),
            ]
        );
    }
}
