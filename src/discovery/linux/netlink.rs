//! Lists asked to the kernel through rtnetlink, which any user can read, and the reading of its
//! messages. What the kernel sends is trusted to be well meant, not to be well formed.

use socket2::{Domain, Socket, Type};
use std::io::{Error, Read, Result};
use std::time::Duration;

/// The kernel answers at once; this only keeps a surprise from blocking the caller.
const TIMEOUT: Duration = Duration::from_secs(2);
/// Datagrams of the answer: each one holds many entries.
const MAX_DATAGRAMS: usize = 10_000;

// linux/socket.h and netlink.h
const AF_NETLINK: i32 = 16;
pub(super) const NLMSG_ERROR: u16 = 2;
pub(super) const NLMSG_DONE: u16 = 3;
/// `NLM_F_REQUEST | NLM_F_DUMP`
const REQUEST_ALL: u16 = 0x301;
/// Size of `nlmsghdr`
pub(super) const HEADER: usize = 16;
/// Attribute types carry two flags in the upper bits
const TYPE_MASK: u16 = 0x3fff;

/// Asks for a whole list. `request` is a `RTM_GET*` type and `family_header` the size of the
/// structure that follows the header, sent as zeros: everything of any family. `read` takes each
/// datagram of the answer and tells whether it was the last one.
pub(super) fn dump(
    request: u16,
    family_header: usize,
    mut read: impl FnMut(&[u8]) -> Result<bool>,
) -> Result<()> {
    // Protocol 0 is NETLINK_ROUTE; an unconnected netlink socket talks to the kernel
    let mut socket = Socket::new(Domain::from(AF_NETLINK), Type::DGRAM, None)?;
    socket.set_read_timeout(Some(TIMEOUT))?;
    let mut message = vec![0; HEADER + family_header];
    let length = message.len() as u32;
    message[..4].copy_from_slice(&length.to_ne_bytes());
    message[4..6].copy_from_slice(&request.to_ne_bytes());
    message[6..8].copy_from_slice(&REQUEST_ALL.to_ne_bytes());
    socket.send(&message)?;

    let mut buffer = vec![0; 64 * 1024];
    for _ in 0..MAX_DATAGRAMS {
        let size = socket.read(&mut buffer)?;
        if read(&buffer[..size])? {
            return Ok(());
        }
    }
    Err(Error::other("the kernel does not finish the list"))
}

/// Gives `entry` the body of every message of type `wanted` in one datagram; `true` when the
/// list ends in it.
pub(super) fn read_messages(
    mut datagram: &[u8],
    wanted: u16,
    mut entry: impl FnMut(&[u8]),
) -> Result<bool> {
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
            kind if kind == wanted => entry(message),
            _ => {}
        }
        datagram = datagram.get(len.next_multiple_of(4)..).unwrap_or_default();
    }
    Ok(false)
}

/// Type and value of each attribute, until the end or the first malformed one.
pub(super) fn attributes(mut bytes: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let len = usize::from(u16_at(bytes, 0)?);
        let kind = u16_at(bytes, 2)? & TYPE_MASK;
        let value = bytes.get(4..len)?;
        bytes = bytes.get(len.next_multiple_of(4)..).unwrap_or_default();
        Some((kind, value))
    })
}

pub(super) fn text(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

pub(super) fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

pub(super) fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// Messages as the kernel writes them, for the tests of what is read from them.
#[cfg(test)]
pub(super) mod fixtures {
    use super::HEADER;

    fn padded(mut bytes: Vec<u8>) -> Vec<u8> {
        bytes.resize(bytes.len().next_multiple_of(4), 0);
        bytes
    }

    pub fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
        let len = (value.len() + 4) as u16;
        padded([&len.to_ne_bytes()[..], &kind.to_ne_bytes(), value].concat())
    }

    pub fn message(kind: u16, body: &[u8]) -> Vec<u8> {
        let len = (body.len() + HEADER) as u32;
        let mut bytes = [&len.to_ne_bytes()[..], &kind.to_ne_bytes()].concat();
        bytes.resize(HEADER, 0);
        bytes.extend(body);
        padded(bytes)
    }
}
