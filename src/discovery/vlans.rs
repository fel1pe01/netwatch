//! 802.1Q VLAN interfaces of this host, asked to the kernel through rtnetlink, as `ip -d link`
//! does. `/proc/net/vlan/config` has the same list, but only root can read it.

use super::netlink::{attributes, dump, read_messages, text, u16_at, u32_at};
use serde::Serialize;
use std::collections::HashMap;
use std::io::{Error, Result};

// linux/rtnetlink.h and if_link.h
const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
/// Size of `ifinfomsg`
const IF_INFO: usize = 16;
const IFLA_IFNAME: u16 = 3;
const IFLA_LINK: u16 = 5;
const IFLA_LINKINFO: u16 = 18;
const IFLA_LINK_NETNSID: u16 = 37;
const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;
const IFLA_VLAN_ID: u16 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LocalVlan {
    /// VLAN interface, e.g. `eth0.100`
    pub interface: String,
    pub vlan_id: u16,
    /// Interface the VLAN is stacked on; `None` when it is in another network namespace
    pub parent: Option<String>,
}

/// An interface as the kernel describes it.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Link {
    pub(super) index: u32,
    pub(super) name: String,
    /// Only VLAN interfaces have one
    vlan_id: Option<u16>,
    parent: Option<u32>,
}

/// VLAN interfaces of this host, by VLAN id.
pub async fn discover_local_vlans() -> Result<Vec<LocalVlan>> {
    let links = tokio::task::spawn_blocking(read_links)
        .await
        .map_err(Error::other)??;
    Ok(vlans_among(&links))
}

fn vlans_among(links: &[Link]) -> Vec<LocalVlan> {
    let names: HashMap<u32, &String> = links.iter().map(|l| (l.index, &l.name)).collect();
    let mut vlans: Vec<LocalVlan> = links
        .iter()
        .filter_map(|link| {
            Some(LocalVlan {
                interface: link.name.clone(),
                vlan_id: link.vlan_id.filter(|id| (1..=4094).contains(id))?,
                parent: link.parent.and_then(|i| names.get(&i)).cloned().cloned(),
            })
        })
        .collect();
    vlans.sort_by(|a, b| (a.vlan_id, &a.interface).cmp(&(b.vlan_id, &b.interface)));
    vlans
}

/// Every interface of this network namespace.
pub(super) fn read_links() -> Result<Vec<Link>> {
    let mut links = Vec::new();
    dump(RTM_GETLINK, IF_INFO, |datagram| {
        parse_links(datagram, &mut links)
    })?;
    Ok(links)
}

/// Adds the interfaces in one datagram of the answer; `true` when it is the last one.
fn parse_links(datagram: &[u8], links: &mut Vec<Link>) -> Result<bool> {
    read_messages(datagram, RTM_NEWLINK, |message| {
        links.extend(parse_link(message))
    })
}

/// An `ifinfomsg` and its attributes.
fn parse_link(message: &[u8]) -> Option<Link> {
    let mut link = Link {
        index: u32_at(message, 4)?,
        name: String::new(),
        vlan_id: None,
        parent: None,
    };
    let mut parent_is_elsewhere = false;
    for (kind, value) in attributes(message.get(IF_INFO..)?) {
        match kind {
            IFLA_IFNAME => link.name = text(value),
            IFLA_LINK => link.parent = u32_at(value, 0),
            IFLA_LINK_NETNSID => parent_is_elsewhere = true,
            IFLA_LINKINFO => link.vlan_id = vlan_id(value),
            _ => {}
        }
    }
    if parent_is_elsewhere {
        link.parent = None; // that index means nothing here
    }
    Some(link).filter(|link| !link.name.is_empty())
}

/// The VLAN id in an `IFLA_LINKINFO`; `None` for the other kinds of interface.
fn vlan_id(info: &[u8]) -> Option<u16> {
    let find = |bytes, wanted| attributes(bytes).find(|(kind, _)| *kind == wanted);
    let (_, kind) = find(info, IFLA_INFO_KIND)?;
    let (_, data) = find(info, IFLA_INFO_DATA).filter(|_| text(kind) == "vlan")?;
    find(data, IFLA_VLAN_ID).and_then(|(_, id)| u16_at(id, 0))
}

#[cfg(test)]
mod tests {
    use super::super::netlink::fixtures::{attribute, message};
    use super::super::netlink::{HEADER, NLMSG_DONE, NLMSG_ERROR};
    use super::*;

    fn link(index: u32, name: &str, more: &[Vec<u8>]) -> Vec<u8> {
        let mut body = vec![0; IF_INFO];
        body[4..8].copy_from_slice(&index.to_ne_bytes());
        body.extend(attribute(IFLA_IFNAME, format!("{name}\0").as_bytes()));
        body.extend(more.concat());
        message(RTM_NEWLINK, &body)
    }

    fn info(kind: &str, id: u16) -> Vec<u8> {
        let data = attribute(IFLA_VLAN_ID, &id.to_ne_bytes());
        // The kernel marks attributes with others inside
        let nested = [
            attribute(IFLA_INFO_KIND, format!("{kind}\0").as_bytes()),
            attribute(IFLA_INFO_DATA | 0x8000, &data),
        ];
        attribute(IFLA_LINKINFO, &nested.concat())
    }

    fn on(parent: u32) -> Vec<u8> {
        attribute(IFLA_LINK, &parent.to_ne_bytes())
    }

    #[test]
    fn vlans_are_found_among_the_interfaces() {
        let elsewhere = attribute(IFLA_LINK_NETNSID, &0u32.to_ne_bytes());
        let first = [
            link(1, "lo", &[]),
            link(4, "eth0.200", &[on(2), info("vlan", 200)]),
            link(2, "eth0", &[]),
        ]
        .concat();
        let second = [
            link(5, "eth0.100", &[on(2), info("vlan", 100)]),
            link(6, "moved", &[on(2), elsewhere, info("vlan", 30)]),
            // Another kind of interface, whose attribute 1 is not a VLAN id
            link(7, "vxlan7", &[on(2), info("vxlan", 7)]),
            link(8, "priority", &[on(2), info("vlan", 0)]),
        ]
        .concat();
        let mut links = Vec::new();
        assert!(!parse_links(&first, &mut links).unwrap());
        assert!(!parse_links(&second, &mut links).unwrap());
        assert!(parse_links(&message(NLMSG_DONE, &[0; 4]), &mut links).unwrap());
        let vlan = |interface: &str, vlan_id, parent: Option<&str>| LocalVlan {
            interface: interface.into(),
            vlan_id,
            parent: parent.map(Into::into),
        };
        assert_eq!(
            vlans_among(&links),
            [
                vlan("moved", 30, None),
                vlan("eth0.100", 100, Some("eth0")),
                vlan("eth0.200", 200, Some("eth0")),
            ]
        );
    }

    #[test]
    fn errors_and_broken_messages_are_not_an_empty_list() {
        let refused = message(NLMSG_ERROR, &(-1i32).to_ne_bytes());
        let error = parse_links(&refused, &mut Vec::new()).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        // Cut anywhere: an error or less interfaces, never a panic
        let whole = link(4, "eth0.200", &[on(2), info("vlan", 200)]);
        for end in 0..whole.len() {
            let mut links = Vec::new();
            let _ = parse_links(&whole[..end], &mut links);
            assert!(links.is_empty());
            let _ = parse_link(&whole[HEADER.min(end)..end]);
        }
        let endless = [0u8; 64];
        assert!(parse_links(&endless, &mut Vec::new()).is_err());
    }

    /// The tests do not run as root: this is what `/proc/net/vlan/config` did not allow.
    #[tokio::test]
    async fn the_kernel_answers_an_ordinary_user() {
        let links = read_links().unwrap();
        assert!(links.iter().any(|link| link.name == "lo"), "{links:?}");
        discover_local_vlans().await.unwrap();
    }
}
