//! 802.1Q VLAN interfaces of this host, from `/proc/net/vlan/config` (Linux `8021q` module).

use anyhow::Result;
use serde::Serialize;
use tokio::io::AsyncReadExt;

/// Where the kernel lists VLAN interfaces; absent when the `8021q` module is not loaded.
pub const PROC_VLAN_CONFIG: &str = "/proc/net/vlan/config";
/// The file is read up to this size: more than enough for 4094 VLANs on several parents.
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
const MAX_VLAN_INTERFACES: usize = 16_384;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LocalVlan {
    /// VLAN interface, e.g. `eth0.100`
    pub interface: String,
    pub vlan_id: u16,
    /// Interface the VLAN is stacked on
    pub parent: String,
}

fn valid_name(name: &str) -> bool {
    // IFNAMSIZ is 16 including the terminating NUL
    !name.is_empty()
        && name.len() <= 15
        && !name
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '/')
}

/// Parses the `/proc/net/vlan/config` format:
///
/// ```text
/// VLAN Dev name    | VLAN ID
/// Name-Type: VLAN_NAME_TYPE_RAW_PLUS_VID_NO_PAD
/// eth0.100       | 100  | eth0
/// ```
///
/// Malformed lines and VLAN ids outside 1-4094 are skipped.
pub fn parse_vlan_config(text: &str) -> Vec<LocalVlan> {
    let mut vlans: Vec<LocalVlan> = text
        .lines()
        .filter_map(|line| {
            let mut fields = line.split('|').map(str::trim);
            let (interface, id, parent) = (fields.next()?, fields.next()?, fields.next()?);
            if fields.next().is_some() || !valid_name(interface) || !valid_name(parent) {
                return None;
            }
            let vlan_id = id.parse::<u16>().ok().filter(|v| (1..=4094).contains(v))?;
            Some(LocalVlan {
                interface: interface.to_string(),
                vlan_id,
                parent: parent.to_string(),
            })
        })
        .take(MAX_VLAN_INTERFACES)
        .collect();
    vlans.sort_by(|a, b| (a.vlan_id, &a.interface).cmp(&(b.vlan_id, &b.interface)));
    vlans
}

/// VLAN interfaces of this host; empty when the file does not exist.
pub async fn discover_local_vlans() -> Result<Vec<LocalVlan>> {
    read_vlan_config(PROC_VLAN_CONFIG).await
}

pub async fn read_vlan_config(path: &str) -> Result<Vec<LocalVlan>> {
    let file = match tokio::fs::File::open(path).await {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_BYTES).read_to_end(&mut bytes).await?;
    Ok(parse_vlan_config(&String::from_utf8_lossy(&bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_kernel_format_is_parsed() {
        let text = "VLAN Dev name\t | VLAN ID\n\
                    Name-Type: VLAN_NAME_TYPE_RAW_PLUS_VID_NO_PAD\n\
                    eth0.200       | 200  | eth0\n\
                    eth0.100       | 100  | eth0\n\
                    vlan30         | 30   | bond0\n";
        let vlans = parse_vlan_config(text);
        assert_eq!(
            vlans,
            vec![
                LocalVlan {
                    interface: "vlan30".into(),
                    vlan_id: 30,
                    parent: "bond0".into()
                },
                LocalVlan {
                    interface: "eth0.100".into(),
                    vlan_id: 100,
                    parent: "eth0".into()
                },
                LocalVlan {
                    interface: "eth0.200".into(),
                    vlan_id: 200,
                    parent: "eth0".into()
                },
            ]
        );
    }

    #[test]
    fn malformed_lines_are_skipped() {
        let text = "eth0.5000 | 5000 | eth0\n\
                    eth0.0 | 0 | eth0\n\
                    bad name | 10 | eth0\n\
                    eth0.11 | 11\n\
                    eth0.12 | 12 | eth0 | extra\n\
                    averyveryverylongname | 13 | eth0\n\
                    eth0.14 | x | eth0\n\
                    eth0.15 | 15 | eth0\n";
        let vlans = parse_vlan_config(text);
        assert_eq!(vlans.len(), 1);
        assert_eq!(vlans[0].vlan_id, 15);
    }

    #[tokio::test]
    async fn a_missing_file_means_no_vlans() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("config");
        assert!(read_vlan_config(missing.to_str().unwrap())
            .await
            .unwrap()
            .is_empty());
        std::fs::write(&missing, "eth1.7 | 7 | eth1\n").unwrap();
        let vlans = read_vlan_config(missing.to_str().unwrap()).await.unwrap();
        assert_eq!(vlans[0].interface, "eth1.7");
    }
}
