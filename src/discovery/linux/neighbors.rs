//! The neighbours that the kernel knows, asked through rtnetlink as `ip neigh` does.

use super::links::read_links;
use super::netlink::{attributes, dump, read_messages, u16_at, u32_at};
use crate::discovery::neighbors::{mac_text, Neighbor};
use std::collections::HashMap;
use std::io::Result;
use std::net::IpAddr;

// linux/rtnetlink.h and neighbour.h
const RTM_NEWNEIGH: u16 = 28;
const RTM_GETNEIGH: u16 = 30;
/// Size of `ndmsg`
const ND_MSG: usize = 12;
const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;
/// `nda_cacheinfo`: how long ago it was confirmed, used and updated, in [`USER_HZ`]
const NDA_CACHEINFO: u16 = 3;
const USER_HZ: u32 = 100;
const NUD_REACHABLE: u16 = 0x02;
const NUD_PERMANENT: u16 = 0x80;
/// `NUD_REACHABLE`, `STALE`, `DELAY`, `PROBE` and `PERMANENT`: the address was resolved. The
/// others are looked for, did not answer or need no resolution (loopback, tunnels).
const RESOLVED: u16 = 0x02 | 0x04 | 0x08 | 0x10 | 0x80;
const NTF_ROUTER: u8 = 0x80;

pub(super) fn read_neighbors() -> Result<Vec<Neighbor>> {
    let names: HashMap<u32, String> = read_links()?
        .into_iter()
        .map(|link| (link.index, link.name))
        .collect();
    let mut neighbors = Vec::new();
    dump(RTM_GETNEIGH, ND_MSG, |datagram| {
        parse_neighbors(datagram, &names, &mut neighbors)
    })?;
    Ok(neighbors)
}

fn parse_neighbors(
    datagram: &[u8],
    names: &HashMap<u32, String>,
    neighbors: &mut Vec<Neighbor>,
) -> Result<bool> {
    read_messages(datagram, RTM_NEWNEIGH, |message| {
        neighbors.extend(parse_neighbor(message, names))
    })
}

/// An `ndmsg` and its attributes. `None` for what is not a host at the other side of a link.
fn parse_neighbor(message: &[u8], names: &HashMap<u32, String>) -> Option<Neighbor> {
    let interface = names.get(&u32_at(message, 4)?)?.clone();
    let state = u16_at(message, 8)?;
    let flags = *message.get(10)?;
    let (mut address, mut mac, mut ticks) = (None, None, 0);
    for (kind, value) in attributes(message.get(ND_MSG..)?) {
        match kind {
            NDA_DST => address = ip(value),
            NDA_LLADDR => mac = mac_text(value),
            NDA_CACHEINFO if state & (NUD_REACHABLE | NUD_PERMANENT) == 0 => {
                // One that has only asked for us was updated, but not confirmed
                ticks = u32_at(value, 0)?.min(u32_at(value, 8)?);
            }
            _ => {}
        }
    }
    Some(Neighbor {
        address: address?,
        mac: mac.filter(|_| state & RESOLVED != 0)?,
        interface,
        reachable: state & NUD_REACHABLE != 0,
        seen_seconds_ago: Some(ticks / USER_HZ),
        router: flags & NTF_ROUTER != 0,
    })
}

fn ip(bytes: &[u8]) -> Option<IpAddr> {
    if let Ok(v4) = <[u8; 4]>::try_from(bytes) {
        return Some(IpAddr::from(v4));
    }
    <[u8; 16]>::try_from(bytes).ok().map(IpAddr::from)
}

#[cfg(test)]
mod tests {
    use super::super::netlink::fixtures::{attribute, message};
    use super::super::netlink::NLMSG_DONE;
    use super::*;

    const MAC: [u8; 6] = [0x02, 0x42, 0xac, 0x11, 0x00, 0x02];

    fn neighbor(index: u32, state: u16, flags: u8, address: &str, mac: &[u8]) -> Vec<u8> {
        let mut body = vec![0; ND_MSG];
        body[4..8].copy_from_slice(&index.to_ne_bytes());
        body[8..10].copy_from_slice(&state.to_ne_bytes());
        body[10] = flags;
        let address = match address.parse().unwrap() {
            IpAddr::V4(ip) => ip.octets().to_vec(),
            IpAddr::V6(ip) => ip.octets().to_vec(),
        };
        body.extend(attribute(NDA_DST, &address));
        if !mac.is_empty() {
            body.extend(attribute(NDA_LLADDR, mac));
        }
        // Confirmed 90 s ago, used 1 s ago, updated 60 s ago; and a reference count
        let times: Vec<u8> = [9000u32, 100, 6000, 0].map(u32::to_ne_bytes).concat();
        body.extend(attribute(NDA_CACHEINFO, &times));
        message(RTM_NEWNEIGH, &body)
    }

    #[test]
    fn only_the_hosts_that_answered_are_neighbours() {
        let names = HashMap::from([(1, "lo".to_string()), (2, "eth0".to_string())]);
        let datagram = [
            neighbor(2, NUD_REACHABLE, 0, "192.168.1.1", &MAC),
            neighbor(2, 0x04, NTF_ROUTER, "fe80::1", &MAC),
            // Looked for, without an answer; resolved by nobody; and a group
            neighbor(2, 0x01, 0, "192.168.1.7", &[]),
            neighbor(2, 0x20, 0, "192.168.1.8", &MAC),
            neighbor(1, 0x40, 0, "127.0.0.1", &[0; 6]),
            neighbor(2, 0x40, 0, "ff02::1", &[0x33, 0x33, 0, 0, 0, 1]),
            neighbor(2, 0x80, 0, "192.168.1.9", &[0xff; 6]),
            // An interface that is gone, and an address that is not of Ethernet
            neighbor(9, NUD_REACHABLE, 0, "10.0.0.1", &MAC),
            neighbor(2, NUD_REACHABLE, 0, "10.0.0.2", &[1, 2, 3, 4]),
            message(NLMSG_DONE, &[0; 4]),
        ]
        .concat();
        let mut found = Vec::new();
        assert!(parse_neighbors(&datagram, &names, &mut found).unwrap());
        let expected = |address: &str, seen_seconds_ago: u32, router| Neighbor {
            address: address.parse().unwrap(),
            mac: "02:42:ac:11:00:02".to_string(),
            interface: "eth0".to_string(),
            reachable: seen_seconds_ago == 0,
            seen_seconds_ago: Some(seen_seconds_ago),
            router,
        };
        assert_eq!(
            found,
            [
                expected("192.168.1.1", 0, false),
                expected("fe80::1", 60, true)
            ]
        );
    }

    #[test]
    fn a_message_cut_anywhere_is_no_neighbour() {
        let names = HashMap::from([(2, "eth0".to_string())]);
        let whole = neighbor(2, NUD_REACHABLE, 0, "192.168.1.1", &MAC);
        for end in 0..whole.len() {
            let mut found = Vec::new();
            let _ = parse_neighbors(&whole[..end], &names, &mut found);
            assert!(found.is_empty(), "{end}");
        }
    }
}
