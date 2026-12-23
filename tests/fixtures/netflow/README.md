# Flow records of a real exporter

One datagram per format, exported by softflowd 1.0.0 (Ubuntu 22.04 package `1.0.0-2`) from
the same capture. Used by the tests of `src/netflow.rs` and by `tests/flow_tests.rs`.

| File | Format | Records |
|---|---|---|
| `softflowd-v5.bin` | NetFlow v5 | 16 (no IPv6: v5 cannot carry it) |
| `softflowd-v9.bin` | NetFlow v9, with its templates | 18 |
| `softflowd-ipfix.bin` | IPFIX, with its templates | 18 |

The capture was made up with documentation addresses (RFC 5737 and RFC 3849); it is nobody's
traffic:

| Conversation | Bytes there and back |
|---|---|
| 192.0.2.10:40001 → 198.51.100.20:443 TCP, a download | 400, 14480 |
| 192.0.2.10:50001 → 198.51.100.53:53 UDP, a DNS query | 58, 148 |
| 192.0.2.10 → 203.0.113.7 ICMP, an echo request and its answer | 84, 84 |
| 2001:db8::10:40002 → 2001:db8:1::443:443 TCP | 620, 60 |
| 192.0.2.66:45000 → 192.0.2.80 TCP, a SYN to the ports 21, 22, 23, 25 and 80, each refused | 40, 40 |

The expected values of the tests are those of nfdump 1.6.23 reading the same datagrams, not
those of netwatch.

To regenerate them, replay a capture with the same conversations and store what arrives:

```bash
softflowd -r capture.pcap -n 127.0.0.1:2055 -v 5 -d -c /tmp/softflowd.ctl   # also -v 9, -v 10
```
