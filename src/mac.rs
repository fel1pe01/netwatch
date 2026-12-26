//! MAC addresses. They say which machine is which wherever it goes, so the API only shows them
//! to operators and administrators: not in their own fields, nor inside a name, a description
//! or an IPv6 address made from one.

use crate::auth::Role;
use regex::Regex;
use std::net::{IpAddr, SocketAddr};
use std::sync::OnceLock;

pub(crate) fn visible_to(role: Role) -> bool {
    matches!(role, Role::Administrator | Role::Operator)
}

/// Whether a text is a MAC address or has one, however it is written: `aa:bb:cc:dd:ee:ff`,
/// `aa-bb-cc-dd-ee-ff`, `a:b:c:d:e:f` (without the zeros on the left), `aabb.ccdd.eeff`,
/// `aabbccddeeff`, or as the IPv6 address that a card makes from it, `fe80::a8bb:ccff:fedd:eeff`.
pub(crate) fn reveals_mac(text: &str) -> bool {
    text.split(|c: char| !(c.is_ascii_hexdigit() || matches!(c, ':' | '-' | '.')))
        .any(|word| {
            let word = word.trim_matches(['-', '.']);
            let groups = word.split([':', '-', '.']);
            let count = groups.clone().count();
            if count >= 6 && groups.clone().all(|group| group.len() == 2) {
                return true;
            }
            // With dots it is the beginning of an OID
            let short = |group: &str| matches!(group.len(), 1 | 2);
            if count == 6 && !word.contains('.') && groups.clone().all(short) {
                return true;
            }
            let address = word.parse().or_else(|_| {
                let with_port: Result<SocketAddr, _> = word.parse();
                with_port.map(|address| address.ip())
            });
            match address {
                Ok(IpAddr::V6(address)) => address.octets()[11..13] == [0xff, 0xfe],
                Ok(IpAddr::V4(_)) => false,
                Err(_) => groups.map(str::len).sum::<usize>() >= 12 && !is_time(word),
            }
        })
}

/// `10:11:12.123456789` has as many digits as a MAC address, and is only a time.
fn is_time(word: &str) -> bool {
    static TIME: OnceLock<Option<Regex>> = OnceLock::new();
    let time = TIME.get_or_init(|| Regex::new(r"^\d\d:\d\d:\d\d\.\d+(-\d\d:?\d\d)?$").ok());
    time.as_ref().is_some_and(|time| time.is_match(word))
}

/// The same text with `hidden` in the place of each word that has a MAC address.
pub(crate) fn without_macs(text: &str, hidden: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for piece in text.split_inclusive(char::is_whitespace) {
        let word = piece.trim_end();
        out.push_str(if reveals_mac(word) { hidden } else { word });
        out.push_str(&piece[word.len()..]);
    }
    out
}

/// Removes the texts that have a MAC address.
pub(crate) fn hide_in<const N: usize>(texts: [&mut Option<String>; N]) {
    for text in texts {
        *text = text.take().filter(|text| !reveals_mac(text));
    }
}

#[cfg(test)]
mod tests {
    use super::{reveals_mac, without_macs};

    #[test]
    fn only_the_words_with_a_mac_address_are_hidden() {
        let text =
            "- 🔴 sw1 enx001122334455: caída\n  por fe80::a8bb:ccff:fedd:eeff%eth0 a las 10:11\n\n";
        assert_eq!(
            without_macs(text, "***"),
            "- 🔴 sw1 *** caída\n  por *** a las 10:11\n\n"
        );
        assert_eq!(without_macs("", "***"), "");
        assert_eq!(
            without_macs(" eth0  de 10.0.0.1", "***"),
            " eth0  de 10.0.0.1"
        );
    }

    #[test]
    fn a_mac_address_is_recognised_however_it_is_written() {
        for text in [
            "aa:bb:cc:dd:ee:ff",
            "AA-BB-CC-DD-EE-FF",
            "aabb.ccdd.eeff",
            "0:1b:21:c:4d:5e",
            "aabb-ccdd-eeff",
            "aabbccddeeff",
            "aa:bb:cc:ff:fe:dd:ee:ff",
            "port of aabb.ccdd.eeff",
            "SEP001122334455",
            "phone-00:11:22:33:44:55.",
            "fe80::a8bb:ccff:fedd:eeff",
            "gateway-fe80::a8bb:ccff:fedd:eeff%eth0",
            "2001:db8::a8bb:ccff:fedd:eeff/64",
            "2026-12-24T10:11:12.123456789Z aabbccddeeff",
        ] {
            assert!(reveals_mac(text), "{text}");
        }
        for text in [
            "",
            "eth0",
            "Gi1/0/24",
            "sw-01.example.com",
            "10.0.0.9",
            "192.168.100.200:16161",
            "fe80::1%eth0",
            "2001:db8::aabb:ccdd:1",
            "host-2001:db8::aabb:ccdd:1",
            "2001:db8:1:2:3:4:5:6",
            "1:2:3:4:5:6:7:8",
            "1.3.6.1.4.1",
            "Linux 6.18.58 #1 SMP 2026-12-24 10:11:12 x86_64",
            "2026-12-24T10:11:12.123456789+00:00",
            "since 2026-12-24T10:11:12.123456-05:00",
        ] {
            assert!(!reveals_mac(text), "{text}");
        }
    }
}
