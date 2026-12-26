//! Neighbours of this host at layer 2: what its system has learnt through ARP (IPv4) and
//! neighbour discovery (IPv6). Nothing is sent to the network.

use super::system;
use anyhow::Result;
use serde::Serialize;
use std::net::IpAddr;

/// Neighbours taken into account: anyone in the network can fill the tables of the system.
pub const MAX_NEIGHBORS: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Neighbor {
    pub address: IpAddr,
    pub mac: String,
    pub interface: String,
    /// The system has just heard from it. The others were there, and may have left
    pub reachable: bool,
    /// A system keeps its neighbours long after the last sign of them. `None` when it does not
    /// tell how long
    pub seen_seconds_ago: Option<u32>,
    /// It announces itself as a router (IPv6)
    pub router: bool,
}

/// The neighbours the system knows, by interface and address.
pub async fn discover_neighbors() -> Result<Vec<Neighbor>> {
    Ok(in_order(system::neighbors().await?))
}

fn in_order(mut neighbors: Vec<Neighbor>) -> Vec<Neighbor> {
    // The groups have an address of Ethernet too
    neighbors.retain(|n| !n.address.is_multicast() && !n.address.is_unspecified());
    neighbors.sort_by(|a, b| (&a.interface, a.address).cmp(&(&b.interface, b.address)));
    if neighbors.len() > MAX_NEIGHBORS {
        tracing::warn!(
            "This host has {} neighbours: only {MAX_NEIGHBORS} are taken into account",
            neighbors.len()
        );
        neighbors.truncate(MAX_NEIGHBORS);
    }
    neighbors
}

/// `aa:bb:cc:dd:ee:ff`, of one Ethernet card: not a group of them, nor the zeros of an
/// interface without addresses.
pub(super) fn mac_text(bytes: &[u8]) -> Option<String> {
    let mac = <[u8; 6]>::try_from(bytes).ok()?;
    if mac[0] & 1 != 0 || mac == [0; 6] {
        return None;
    }
    let parts: Vec<String> = mac.iter().map(|b| format!("{b:02x}")).collect();
    Some(parts.join(":"))
}

/// The same from what the others write: `AA-BB-CC-DD-EE-FF` on Windows, and on macOS
/// `a:b:c:d:e:f`, without the zeros on the left.
#[cfg(any(not(target_os = "linux"), test))]
pub(super) fn mac_from_text(text: &str) -> Option<String> {
    let is_byte = |byte: &str| byte.len() <= 2 && byte.chars().all(|c| c.is_ascii_hexdigit());
    let bytes = text.split([':', '-']).map(|byte| {
        let byte = Some(byte).filter(|byte| is_byte(byte))?;
        u8::from_str_radix(byte, 16).ok()
    });
    mac_text(&bytes.collect::<Option<Vec<u8>>>()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mac_address_is_written_in_one_way() {
        let known = Some("02:42:ac:11:00:02".to_string());
        assert_eq!(mac_text(&[2, 0x42, 0xac, 0x11, 0, 2]), known);
        assert_eq!(mac_from_text("02-42-AC-11-00-02"), known);
        assert_eq!(mac_from_text("2:42:ac:11:0:2"), known);
        for other in [
            "",
            "(incomplete)",
            "00-00-00-00-00-00",
            "ff:ff:ff:ff:ff:ff",
            "1:0:5e:0:0:fb",
            "02:42:ac:11:00",
            "02:42:ac:11:00:02:03",
            "02:42:ac:11:00:+2",
            "002:42:ac:11:00:2",
            "Inalcanzable",
        ] {
            assert_eq!(mac_from_text(other), None, "{other}");
        }
    }

    #[test]
    fn the_neighbours_of_a_flood_are_cut() {
        let neighbor = |n: u32| Neighbor {
            address: std::net::Ipv4Addr::from(0x0a00_0000 + n).into(),
            mac: "02:42:ac:11:00:02".to_string(),
            interface: "eth0".to_string(),
            reachable: true,
            seen_seconds_ago: Some(0),
            router: false,
        };
        let known = MAX_NEIGHBORS as u32 + 5;
        let mut flood: Vec<Neighbor> = (0..known).rev().map(neighbor).collect();
        flood.push(Neighbor {
            address: "224.0.0.251".parse().unwrap(),
            ..neighbor(0)
        });
        let left = in_order(flood);
        assert_eq!(left.len(), MAX_NEIGHBORS);
        assert_eq!(left[1].address.to_string(), "10.0.0.1");
    }

    #[tokio::test]
    async fn an_ordinary_user_can_ask() {
        for neighbor in discover_neighbors().await.unwrap() {
            assert!(!neighbor.interface.is_empty(), "{neighbor:?}");
        }
    }
}
