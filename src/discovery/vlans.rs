//! 802.1Q VLAN interfaces of this host.

use super::system;
use anyhow::Result;
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LocalVlan {
    /// VLAN interface, e.g. `eth0.100`
    pub interface: String,
    pub vlan_id: u16,
    /// Interface the VLAN is stacked on; `None` when it is in another network namespace
    pub parent: Option<String>,
}

/// VLAN interfaces of this host, by VLAN id. None on Windows, where each driver has its own way.
pub async fn discover_local_vlans() -> Result<Vec<LocalVlan>> {
    let mut vlans = system::vlans().await?;
    vlans.retain(|vlan| (1..=4094).contains(&vlan.vlan_id));
    vlans.sort_by(|a, b| (a.vlan_id, &a.interface).cmp(&(b.vlan_id, &b.interface)));
    Ok(vlans)
}
