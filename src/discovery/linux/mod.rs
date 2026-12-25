//! What the kernel of Linux tells of its network: `/sys/class/net`, `/proc/net` and netlink.

mod links;
mod neighbors;
mod netlink;
mod routes;

use super::interfaces::Described;
use super::neighbors::Neighbor;
use super::routing::RouteEntry;
use super::vlans::LocalVlan;
use anyhow::Result;
use std::collections::BTreeMap;
use tokio::task::spawn_blocking;

pub(super) async fn interfaces() -> Result<Vec<Described>> {
    spawn_blocking(read_interfaces).await?
}

pub(super) async fn routes() -> Result<Vec<RouteEntry>> {
    spawn_blocking(routes::read_routes).await?
}

pub(super) async fn neighbors() -> Result<Vec<Neighbor>> {
    Ok(spawn_blocking(neighbors::read_neighbors).await??)
}

pub(super) async fn vlans() -> Result<Vec<LocalVlan>> {
    let links = spawn_blocking(links::read_links).await??;
    Ok(links::vlans_among(&links))
}

/// Those that have an address.
fn read_interfaces() -> Result<Vec<Described>> {
    let mut interfaces: BTreeMap<String, Described> = BTreeMap::new();
    for found in if_addrs::get_if_addrs()? {
        let address = found.ip();
        let interface = interfaces.entry(found.name).or_insert_with_key(|name| {
            let read = |what: &str| {
                let text = std::fs::read_to_string(format!("/sys/class/net/{name}/{what}"));
                text.ok().map(|text| text.trim().to_string())
            };
            Described {
                name: name.clone(),
                state: read("operstate"),
                mac: read("address"),
                mtu: read("mtu").and_then(|mtu| mtu.parse().ok()),
                addresses: Vec::new(),
            }
        });
        interface.addresses.push(address);
    }
    Ok(interfaces.into_values().collect())
}
