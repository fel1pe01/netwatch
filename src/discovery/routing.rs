//! Routes of this host, IPv4 and IPv6, from `/proc/net`.

use anyhow::{anyhow, Result};
use ipnet::IpNet;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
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
    let data = std::fs::read_to_string("/proc/net/route")?;
    let mut routes = limited(parse_proc_net_route(&data)?);
    match std::fs::read_to_string("/proc/net/ipv6_route") {
        Ok(data) => routes.extend(limited(parse_proc_net_ipv6_route(&data)?)),
        // Where IPv6 is off there is no such file
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(routes)
}

fn limited(mut routes: Vec<RouteEntry>) -> Vec<RouteEntry> {
    static WARNED: Once = Once::new();
    if routes.len() > MAX_ROUTES {
        // This is read every few seconds
        WARNED.call_once(|| {
            tracing::warn!(
                "The kernel has {} routes: only {MAX_ROUTES} are taken into account",
                routes.len()
            )
        });
        routes.truncate(MAX_ROUTES);
    }
    routes
}

/// Parses `/proc/net/ipv6_route` (addresses are plain hex, in network order). It mixes the
/// routes with the addresses of the host itself, which `ip -6 route` does not show either.
pub fn parse_proc_net_ipv6_route(data: &str) -> Result<Vec<RouteEntry>> {
    // linux/route.h and ipv6_route.h
    const UP: u32 = 0x1;
    /// `RTF_REJECT`, `RTF_ANYCAST`, `RTF_CACHE` and `RTF_LOCAL`
    const NOT_A_PATH: u32 = 0x0200 | 0x0010_0000 | 0x0100_0000 | 0x8000_0000;
    let hex = |s: &str| u32::from_str_radix(s, 16).map_err(|e| anyhow!("hex parse error: {e}"));
    let address = |s: &str| {
        u128::from_str_radix(s, 16)
            .map(Ipv6Addr::from)
            .map_err(|e| anyhow!("IPv6 address parse error: {e}"))
    };

    let mut routes = Vec::new();
    for line in data.lines() {
        // Destination and its prefix, source and its prefix, next hop, metric, references,
        // uses, flags and interface
        let parts: Vec<&str> = line.split_whitespace().collect();
        let &[destination, prefix, _, _, next_hop, metric, _, _, flags, interface] =
            parts.as_slice()
        else {
            continue;
        };
        let flags = hex(flags)?;
        let destination = address(destination)?;
        if flags & UP == 0 || flags & NOT_A_PATH != 0 || destination.is_multicast() {
            continue;
        }
        let prefix = hex(prefix)?;
        let next_hop = address(next_hop)?;
        let gateway = (!next_hop.is_unspecified()).then(|| match is_link_local(&next_hop) {
            true => format!("{next_hop}%{interface}"),
            false => next_hop.to_string(),
        });
        routes.push(RouteEntry {
            destination: destination.to_string(),
            gateway,
            interface: interface.to_string(),
            metric: Some(hex(metric)?),
            mask: (prefix > 0).then(|| format!("/{prefix}")),
            evidence: "routing_table",
        });
    }
    Ok(routes)
}

/// `fe80::/10`: every link has these, so the address alone names nothing.
pub fn is_link_local(address: &Ipv6Addr) -> bool {
    address.segments()[0] & 0xffc0 == 0xfe80
}

/// Parses `/proc/net/route` (IPv4; addresses are little-endian hex).
pub fn parse_proc_net_route(data: &str) -> Result<Vec<RouteEntry>> {
    let mut routes: Vec<RouteEntry> = Vec::new();

    for (i, line) in data.lines().enumerate() {
        if i == 0 || line.trim().is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        // Iface Destination Gateway Flags RefCnt Use Metric Mask ... (Mask is column 8)
        if parts.len() < 8 {
            continue;
        }
        let iface = parts[0].to_string();
        let dest_hex = parts[1];
        let gateway_hex = parts[2];
        let mask_hex = parts[7];
        let metric_str = parts[6];

        let hex_to_u32 =
            |s: &str| u32::from_str_radix(s, 16).map_err(|e| anyhow!("hex parse error: {}", e));

        let dest_val = hex_to_u32(dest_hex)?;
        let dest_addr = Ipv4Addr::from(dest_val.to_le_bytes());
        let dest_str = dest_addr.to_string();

        let gateway = if gateway_hex != "00000000" {
            let gw_val = hex_to_u32(gateway_hex)?;
            Some(Ipv4Addr::from(gw_val.to_le_bytes()).to_string())
        } else {
            None
        };

        let mask = if mask_hex != "00000000" {
            let mask_val = hex_to_u32(mask_hex)?;
            let mask_addr = Ipv4Addr::from(mask_val.to_le_bytes());
            // Count on the address in network order: the raw value is little-endian,
            // where 255.255.255.0 reads 0x00FFFFFF and has no leading ones.
            let prefix_len = u32::from(mask_addr).leading_ones();
            Some(format!("{}/{}", mask_addr, prefix_len))
        } else {
            None
        };

        let metric = metric_str.parse::<u32>().ok();

        routes.push(RouteEntry {
            destination: dest_str,
            gateway,
            interface: iface,
            metric,
            mask,
            evidence: "routing_table",
        });
    }
    Ok(routes)
}

#[cfg(test)]
mod parse_tests {
    use super::*;

    const SAMPLE: &str =
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
eth0\t00000000\t015015AC\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
eth0\t005015AC\t00000000\t0001\t0\t0\t0\t00F0FFFF\t1500\t0\t0\n";

    #[test]
    fn parses_default_and_connected_routes() {
        let routes = parse_proc_net_route(SAMPLE).unwrap();
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].destination, "0.0.0.0");
        assert_eq!(routes[0].gateway.as_deref(), Some("172.21.80.1"));
        assert_eq!(routes[0].metric, Some(100), "metric column, not MTU");
        assert_eq!(routes[0].mask, None);
        assert_eq!(routes[1].destination, "172.21.80.0");
        assert_eq!(routes[1].gateway, None);
        assert_eq!(routes[1].mask.as_deref(), Some("255.255.240.0/20"));
        assert_eq!(routes[1].metric, Some(0));
    }

    #[test]
    fn the_routes_of_a_flood_are_cut() {
        let route = parse_proc_net_route(SAMPLE).unwrap().remove(0);
        assert_eq!(limited(vec![route.clone(); 3]).len(), 3);
        assert_eq!(limited(vec![route; MAX_ROUTES + 1]).len(), MAX_ROUTES);
    }

    #[test]
    fn short_lines_are_skipped() {
        let routes = parse_proc_net_route("header\neth0\t00000000\t00000000\n").unwrap();
        assert!(routes.is_empty());
        assert!(parse_proc_net_ipv6_route("fe80 40\n\n").unwrap().is_empty());
        assert!(
            parse_proc_net_ipv6_route("x 40 0 00 0 00000100 0 0 00000001 eth0").is_err(),
            "what is not understood is an error, not one route less"
        );
    }

    #[test]
    fn the_routes_of_ipv6_leave_out_the_addresses_of_the_host() {
        let zero = "0".repeat(32);
        let line = |to: &str, prefix: &str, via: &str, metric: &str, flags: &str, dev: &str| {
            format!("{to} {prefix} {zero} 00 {via} {metric} 00000001 00000000 {flags}     {dev}\n")
        };
        let lan = "20010db8000100000000000000000000";
        let own = "20010db8000100000000000000000005";
        let router = "fe800000000000000000000000000001";
        let table = [
            line(lan, "40", &zero, "00000100", "00000001", "eth0"),
            line(&zero, "00", router, "00000400", "00450003", "eth0"),
            // Not up, rejected, local, anycast and multicast
            line(lan, "40", &zero, "00000100", "00000000", "down0"),
            line(&zero, "00", &zero, "ffffffff", "00200200", "lo"),
            line(own, "80", &zero, "00000000", "80200001", "eth0"),
            line(lan, "80", &zero, "00000000", "00100001", "eth0"),
            line(
                "ff000000000000000000000000000000",
                "08",
                &zero,
                "00000100",
                "00000001",
                "eth0",
            ),
        ]
        .concat();
        let routes = parse_proc_net_ipv6_route(&table).unwrap();
        let shown: Vec<String> = routes.iter().map(RouteEntry::to_string).collect();
        assert_eq!(
            shown,
            [
                "2001:db8:1::/64 dev eth0 metric 256",
                "default via fe80::1%eth0 dev eth0 metric 1024",
            ]
        );
        assert!(routes[1].is_default() && !routes[0].is_default());
        assert_eq!(routes[0].family(), "ipv6");
        let network = routes[0].network().unwrap();
        assert!(network.contains(&"2001:db8:1::9".parse::<IpAddr>().unwrap()));
        assert!(!network.contains(&"192.168.1.9".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn ipv4_routes_are_written_as_ip_route_does() {
        let routes = parse_proc_net_route(SAMPLE).unwrap();
        assert_eq!(
            routes[0].to_string(),
            "default via 172.21.80.1 dev eth0 metric 100"
        );
        assert_eq!(routes[1].to_string(), "172.21.80.0/20 dev eth0");
        assert_eq!(routes[1].family(), "ipv4");
    }
}
