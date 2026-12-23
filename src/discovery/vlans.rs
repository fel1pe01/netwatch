//! 802.1Q VLAN interfaces of this host, asked to the kernel through rtnetlink, as `ip -d link`
//! does. `/proc/net/vlan/config` has the same list, but only root can read it.

use serde::Serialize;
use socket2::{Domain, Socket, Type};
use std::collections::HashMap;
use std::io::{Error, Read, Result};
use std::time::Duration;

/// The kernel answers at once; this only keeps a surprise from blocking the caller.
const TIMEOUT: Duration = Duration::from_secs(2);
/// Datagrams of the answer: each one holds many interfaces.
const MAX_DATAGRAMS: usize = 10_000;

// linux/socket.h, netlink.h, rtnetlink.h and if_link.h
const AF_NETLINK: i32 = 16;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
/// `NLM_F_REQUEST | NLM_F_DUMP`
const REQUEST_ALL: u16 = 0x301;
/// Size of `nlmsghdr`, and of the `ifinfomsg` that follows it
const HEADER: usize = 16;
/// Attribute types carry two flags in the upper bits
const TYPE_MASK: u16 = 0x3fff;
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
struct Link {
    index: u32,
    name: String,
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

/// Asks the kernel for every interface of this network namespace.
fn read_links() -> Result<Vec<Link>> {
    // Protocol 0 is NETLINK_ROUTE; an unconnected netlink socket talks to the kernel
    let mut socket = Socket::new(Domain::from(AF_NETLINK), Type::DGRAM, None)?;
    socket.set_read_timeout(Some(TIMEOUT))?;
    let mut request = [0; 2 * HEADER];
    request[..4].copy_from_slice(&(2 * HEADER as u32).to_ne_bytes());
    request[4..6].copy_from_slice(&RTM_GETLINK.to_ne_bytes());
    request[6..8].copy_from_slice(&REQUEST_ALL.to_ne_bytes());
    socket.send(&request)?;

    let mut links = Vec::new();
    let mut buffer = vec![0; 64 * 1024];
    for _ in 0..MAX_DATAGRAMS {
        let read = socket.read(&mut buffer)?;
        if parse_links(&buffer[..read], &mut links)? {
            return Ok(links);
        }
    }
    Err(Error::other("the kernel does not finish the list"))
}

/// Adds the interfaces in one datagram of the answer; `true` when it is the last one.
fn parse_links(mut datagram: &[u8], links: &mut Vec<Link>) -> Result<bool> {
    while let (Some(len), Some(kind)) = (u32_at(datagram, 0), u16_at(datagram, 4)) {
        let len = len as usize;
        let Some(message) = datagram.get(HEADER..len) else {
            return Err(Error::other("a message of the kernel is cut short"));
        };
        match kind {
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR => match u32_at(message, 0).map_or(0, |code| code as i32) {
                0 => {}
                code => return Err(Error::from_raw_os_error(code.saturating_neg())),
            },
            RTM_NEWLINK => links.extend(parse_link(message)),
            _ => {}
        }
        datagram = datagram.get(len.next_multiple_of(4)..).unwrap_or_default();
    }
    Ok(false)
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
    for (kind, value) in attributes(message.get(HEADER..)?) {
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

/// Type and value of each attribute, until the end or the first malformed one.
fn attributes(mut bytes: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let len = usize::from(u16_at(bytes, 0)?);
        let kind = u16_at(bytes, 2)? & TYPE_MASK;
        let value = bytes.get(4..len)?;
        bytes = bytes.get(len.next_multiple_of(4)..).unwrap_or_default();
        Some((kind, value))
    })
}

fn text(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn padded(mut bytes: Vec<u8>) -> Vec<u8> {
        bytes.resize(bytes.len().next_multiple_of(4), 0);
        bytes
    }

    fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
        let len = (value.len() + 4) as u16;
        padded([&len.to_ne_bytes()[..], &kind.to_ne_bytes(), value].concat())
    }

    fn message(kind: u16, body: &[u8]) -> Vec<u8> {
        let len = (body.len() + HEADER) as u32;
        let mut bytes = [&len.to_ne_bytes()[..], &kind.to_ne_bytes()].concat();
        bytes.resize(HEADER, 0);
        bytes.extend(body);
        padded(bytes)
    }

    fn link(index: u32, name: &str, more: &[Vec<u8>]) -> Vec<u8> {
        let mut body = vec![0; HEADER];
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
