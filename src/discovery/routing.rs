use anyhow::{anyhow, Result};
use std::net::Ipv4Addr;

#[derive(Debug, serde::Serialize, Clone)]
pub struct RouteEntry {
    pub destination: String,
    pub gateway: Option<String>,
    pub interface: String,
    pub metric: Option<u32>,
    pub mask: Option<String>,
    pub evidence: &'static str, // "routing_table"
}

impl RouteEntry {
    /// The route of everything that has no other (`0.0.0.0/0`).
    pub fn is_default(&self) -> bool {
        self.destination == "0.0.0.0" && self.mask.is_none()
    }
}

pub async fn discover_routes() -> Result<Vec<RouteEntry>> {
    let data = std::fs::read_to_string("/proc/net/route")?;
    parse_proc_net_route(&data)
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
    fn short_lines_are_skipped() {
        let routes = parse_proc_net_route("header\neth0\t00000000\t00000000\n").unwrap();
        assert!(routes.is_empty());
    }
}
