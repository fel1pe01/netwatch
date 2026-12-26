//! The routes of `/proc/net`.

use crate::discovery::routing::RouteEntry;
use anyhow::{anyhow, Context, Result};
use ipnet::{Ipv4Net, Ipv6Net};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub(super) fn read_routes() -> Result<Vec<RouteEntry>> {
    let read = |path: &str| std::fs::read_to_string(path);
    let mut routes = parse_ipv4(&read("/proc/net/route").context("/proc/net/route")?)?;
    match read("/proc/net/ipv6_route") {
        Ok(data) => routes.extend(parse_ipv6(&data)?),
        // Where IPv6 is off there is no such file
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e).context("/proc/net/ipv6_route"),
    }
    Ok(routes)
}

/// Parses `/proc/net/ipv6_route` (addresses are plain hex, in network order). It mixes the
/// routes with the addresses of the host itself, which `ip -6 route` does not show either.
fn parse_ipv6(data: &str) -> Result<Vec<RouteEntry>> {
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
        let network = Ipv6Net::new(destination, u8::try_from(hex(prefix)?)?)?;
        let next_hop = address(next_hop)?;
        let next_hop = (!next_hop.is_unspecified()).then_some(IpAddr::V6(next_hop));
        let metric = Some(hex(metric)?);
        routes.push(RouteEntry::new(network.into(), next_hop, interface, metric));
    }
    Ok(routes)
}

/// Parses `/proc/net/route` (IPv4; addresses are little-endian hex).
fn parse_ipv4(data: &str) -> Result<Vec<RouteEntry>> {
    let address = |s: &str| {
        u32::from_str_radix(s, 16)
            .map(|value| Ipv4Addr::from(value.to_le_bytes()))
            .map_err(|e| anyhow!("hex parse error: {e}"))
    };
    let mut routes = Vec::new();
    for line in data.lines().skip(1) {
        // Interface, destination, gateway, flags, references, uses, metric, mask and more
        let parts: Vec<&str> = line.split_whitespace().collect();
        let &[interface, destination, gateway, _, _, _, metric, mask, ..] = parts.as_slice() else {
            continue;
        };
        // The ones of the address: the value of the file has its bytes the other way round
        let prefix = u32::from(address(mask)?).leading_ones();
        let network = Ipv4Net::new(address(destination)?, prefix as u8)?;
        let gateway = address(gateway)?;
        let gateway = (!gateway.is_unspecified()).then_some(IpAddr::V4(gateway));
        let metric = metric.parse().ok();
        routes.push(RouteEntry::new(network.into(), gateway, interface, metric));
    }
    Ok(routes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str =
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
eth0\t00000000\t015015AC\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
eth0\t005015AC\t00000000\t0001\t0\t0\t0\t00F0FFFF\t1500\t0\t0\n";

    #[test]
    fn parses_default_and_connected_routes() {
        let routes = parse_ipv4(SAMPLE).unwrap();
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
    fn short_lines_are_skipped() {
        let routes = parse_ipv4("header\neth0\t00000000\t00000000\n").unwrap();
        assert!(routes.is_empty());
        assert!(parse_ipv6("fe80 40\n\n").unwrap().is_empty());
        assert!(
            parse_ipv6("x 40 0 00 0 00000100 0 0 00000001 eth0").is_err(),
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
        let routes = parse_ipv6(&table).unwrap();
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
        let routes = parse_ipv4(SAMPLE).unwrap();
        assert_eq!(
            routes[0].to_string(),
            "default via 172.21.80.1 dev eth0 metric 100"
        );
        assert_eq!(routes[1].to_string(), "172.21.80.0/20 dev eth0");
        assert_eq!(routes[1].family(), "ipv4");
    }
}
