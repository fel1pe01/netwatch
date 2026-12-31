//! Decoder of NetFlow v5, NetFlow v9 (RFC 3954) and IPFIX (RFC 7011) datagrams (Objective 6).
//!
//! Exporters are not trusted: every length is checked against the datagram, templates and
//! exporters are bounded, and a datagram that does not add up is refused as a whole. Only the
//! metadata of a flow is read (addresses, ports, protocol, counters, interfaces and times);
//! fields that could carry payload are skipped.
//!
//! What real exporters do and the RFCs do not say (checked with softflowd 1.0.0, whose
//! datagrams are in `tests/fixtures/netflow/`): the record count of the v9 header may hold the
//! length of the datagram, so it is ignored; ICMP templates may leave the protocol out, so it
//! is inferred from the ICMP type field; IPFIX flows may give their times in uptime, whose
//! origin comes in an options record.

use chrono::{DateTime, Duration, Utc};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

/// Exporter processes (address, version and observation domain) whose templates are kept. The
/// one that has been silent for longest makes room for a new one.
pub const MAX_DOMAINS: usize = 256;
/// Templates kept per exporter process.
pub const MAX_TEMPLATES: usize = 512;
/// Fields per template.
const MAX_FIELDS: usize = 256;
/// Fields kept among all the templates of an exporter process. Real ones use hundreds.
const MAX_KEPT_FIELDS: usize = 16 * 1024;
/// Samplers remembered per exporter process.
const MAX_SAMPLERS: usize = 64;

pub const ICMP: u8 = 1;
pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
pub const ICMP6: u8 = 58;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Version {
    V5,
    V9,
    Ipfix,
}

impl Version {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V5 => "v5",
            Self::V9 => "v9",
            Self::Ipfix => "ipfix",
        }
    }
}

/// One flow, in the direction `src` → `dst`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowRecord {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub src_port: u16,
    /// For ICMP, `type * 256 + code`.
    pub dst_port: u16,
    pub protocol: u8,
    /// All the TCP flags seen in the flow.
    pub tcp_flags: u8,
    /// Multiplied by the sampling rate when the exporter announces one.
    pub bytes: u64,
    pub packets: u64,
    /// ifIndex of the interfaces the flow came in and went out by (0: unknown).
    pub input_if: u32,
    pub output_if: u32,
    pub start: Option<DateTime<Utc>>,
    pub end: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded {
    pub version: Version,
    pub records: Vec<FlowRecord>,
    /// Data sets skipped because their template has not arrived. Exporters send templates
    /// every few minutes, so this is normal right after a start.
    pub without_template: usize,
    /// Data records without IP addresses (layer 2, MPLS, events...).
    pub not_ip: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    #[error("version {0} is not NetFlow v5, v9 or IPFIX")]
    Version(u16),
    #[error("malformed datagram: {0}")]
    Malformed(&'static str),
}

use DecodeError::Malformed;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Field {
    id: u16,
    /// `None`: variable length (IPFIX)
    len: Option<u16>,
    /// Defined by a vendor: its id means nothing here
    enterprise: bool,
}

#[derive(Debug, Clone)]
struct Template {
    /// Shared: every set of records takes them
    fields: Arc<[Field]>,
    /// The least bytes a record can take
    min_len: usize,
    /// Describes the exporter (sampling, start time) instead of flows
    options: bool,
}

#[derive(Debug, Default)]
struct Domain {
    templates: HashMap<u16, Template>,
    /// Fields among all of them
    kept_fields: usize,
    /// One in how many packets is looked at, when announced for the whole exporter
    sampling: Option<u64>,
    /// The same per sampler (`FLOW_SAMPLER_ID`, `selectorId`)
    samplers: HashMap<u64, u64>,
    /// When the exporter started (`systemInitTimeMilliseconds`): origin of uptime fields
    init_time: Option<DateTime<Utc>>,
    /// Order of the last datagram, to know who has been silent for longest
    last_used: u64,
}

/// Keeps what NetFlow v9 and IPFIX exporters announce about their records.
#[derive(Debug, Default)]
pub struct Decoder {
    domains: HashMap<(IpAddr, Version, u32), Domain>,
    datagrams: u64,
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    b.get(at..at + 2)
        .and_then(|s| s.try_into().ok())
        .map(u16::from_be_bytes)
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at + 4)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_be_bytes)
}

/// An unsigned integer of 1 to 8 bytes (exporters may send fewer bytes than the type has).
fn uint(b: &[u8]) -> Option<u64> {
    (1..=8)
        .contains(&b.len())
        .then(|| b.iter().fold(0, |n, byte| (n << 8) | u64::from(*byte)))
}

fn ipv4(b: &[u8]) -> Option<IpAddr> {
    <[u8; 4]>::try_from(b)
        .ok()
        .map(|o| IpAddr::V4(Ipv4Addr::from(o)))
}

/// An IPv4 address mapped into IPv6 is the IPv4 address.
fn ipv6(b: &[u8]) -> Option<IpAddr> {
    let v6 = Ipv6Addr::from(<[u8; 16]>::try_from(b).ok()?);
    Some(v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4))
}

/// The time an uptime counter stood at `at`, given its value now. The counter wraps every
/// 49.7 days, and a flow may end slightly after the clock was read.
fn uptime_to_time(now: DateTime<Utc>, uptime: u32, at: u32) -> DateTime<Utc> {
    let ago = uptime.wrapping_sub(at) as i32;
    now - Duration::milliseconds(i64::from(ago))
}

/// Seconds since 1900 and a binary fraction (RFC 5905), as in the micro and nanosecond fields.
fn ntp_time(b: &[u8]) -> Option<DateTime<Utc>> {
    let secs = i64::from(u32_at(b, 0)?) - 2_208_988_800;
    let nanos = (u64::from(u32_at(b, 4)?) * 1_000_000_000) >> 32;
    DateTime::from_timestamp(secs, u32::try_from(nanos).ok()?)
}

impl Decoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Decodes a datagram received at `now` from `exporter`.
    pub fn decode(
        &mut self,
        exporter: IpAddr,
        data: &[u8],
        now: DateTime<Utc>,
    ) -> Result<Decoded, DecodeError> {
        let mut decoded = match u16_at(data, 0).ok_or(Malformed("shorter than a header"))? {
            5 => decode_v5(data)?,
            9 => self.decode_sets(exporter, Version::V9, data)?,
            10 => self.decode_sets(exporter, Version::Ipfix, data)?,
            other => return Err(DecodeError::Version(other)),
        };
        // A time far from now comes from an exporter with a wrong clock
        let plausible = (now - Duration::days(7))..(now + Duration::days(1));
        for record in &mut decoded.records {
            record.start = record.start.filter(|t| plausible.contains(t));
            record.end = record.end.filter(|t| plausible.contains(t));
        }
        Ok(decoded)
    }

    /// The state of an exporter process, making room for it if there are too many.
    fn domain(&mut self, key: (IpAddr, Version, u32)) -> &mut Domain {
        self.datagrams += 1;
        if !self.domains.contains_key(&key) && self.domains.len() >= MAX_DOMAINS {
            let oldest = self
                .domains
                .iter()
                .min_by_key(|(_, d)| d.last_used)
                .map(|(k, _)| *k);
            if let Some(oldest) = oldest {
                self.domains.remove(&oldest);
            }
        }
        let domain = self.domains.entry(key).or_default();
        domain.last_used = self.datagrams;
        domain
    }

    /// NetFlow v9 and IPFIX: a header and sets of templates or of records.
    fn decode_sets(
        &mut self,
        exporter: IpAddr,
        version: Version,
        data: &[u8],
    ) -> Result<Decoded, DecodeError> {
        let short = Malformed("shorter than its header");
        let ipfix = version == Version::Ipfix;
        let (header_len, uptime, export_secs, id) = if ipfix {
            (16, None, u32_at(data, 4), u32_at(data, 12))
        } else {
            (20, u32_at(data, 4), u32_at(data, 8), u32_at(data, 16))
        };
        let export_time = export_secs
            .and_then(|s| DateTime::from_timestamp(i64::from(s), 0))
            .ok_or(short)?;
        let id = id.ok_or(short)?;
        let data = if ipfix {
            let len = usize::from(u16_at(data, 2).ok_or(short)?);
            data.get(..len)
                .filter(|d| d.len() >= header_len)
                .ok_or(Malformed("its length does not match"))?
        } else {
            data
        };
        let clock = Clock {
            export_time,
            uptime,
        };

        let domain = self.domain((exporter, version, id));
        let mut decoded = Decoded {
            version,
            records: Vec::new(),
            without_template: 0,
            not_ip: 0,
        };
        let mut rest = &data[header_len..];
        while rest.len() >= 4 {
            let (Some(set_id), Some(len)) = (u16_at(rest, 0), u16_at(rest, 2)) else {
                break;
            };
            let len = usize::from(len);
            let body = rest
                .get(4..len)
                .ok_or(Malformed("a set does not fit in the datagram"))?;
            match (ipfix, set_id) {
                (false, 0) | (true, 2) => domain.read_templates(body, ipfix)?,
                (false, 1) | (true, 3) => domain.read_options_templates(body, ipfix)?,
                (_, 256..) => domain.read_data(set_id, body, &clock, &mut decoded)?,
                _ => {} // reserved
            }
            rest = &rest[len..];
        }
        Ok(decoded)
    }
}

/// NetFlow v5: fixed 48-byte records, no templates.
fn decode_v5(data: &[u8]) -> Result<Decoded, DecodeError> {
    const HEADER: usize = 24;
    const RECORD: usize = 48;
    let short = Malformed("shorter than its header");
    let count = usize::from(u16_at(data, 2).ok_or(short)?);
    let uptime = u32_at(data, 4).ok_or(short)?;
    let secs = u32_at(data, 8).ok_or(short)?;
    let nanos = u32_at(data, 12).ok_or(short)?;
    // Two bits of mode and fourteen of interval
    let sampling = u64::from(u16_at(data, 22).ok_or(short)? & 0x3fff).max(1);
    let export_time =
        DateTime::from_timestamp(i64::from(secs), nanos.min(999_999_999)).ok_or(short)?;
    let body = data
        .get(HEADER..HEADER + count * RECORD)
        .ok_or(Malformed("fewer records than it announces"))?;
    let records = body
        .as_chunks::<RECORD>()
        .0
        .iter()
        .filter_map(|r| {
            Some(FlowRecord {
                src: ipv4(&r[0..4])?,
                dst: ipv4(&r[4..8])?,
                input_if: u32::from(u16_at(r, 12)?),
                output_if: u32::from(u16_at(r, 14)?),
                packets: u64::from(u32_at(r, 16)?).saturating_mul(sampling),
                bytes: u64::from(u32_at(r, 20)?).saturating_mul(sampling),
                start: Some(uptime_to_time(export_time, uptime, u32_at(r, 24)?)),
                end: Some(uptime_to_time(export_time, uptime, u32_at(r, 28)?)),
                src_port: u16_at(r, 32)?,
                dst_port: u16_at(r, 34)?,
                tcp_flags: r[37],
                protocol: r[38],
            })
        })
        .collect();
    Ok(Decoded {
        version: Version::V5,
        records,
        without_template: 0,
        not_ip: 0,
    })
}

/// The clock of the exporter when it sent the datagram.
struct Clock {
    export_time: DateTime<Utc>,
    /// Only in the v9 header
    uptime: Option<u32>,
}

/// What a record says, before deciding what it means.
#[derive(Default)]
struct Values {
    src: Option<IpAddr>,
    dst: Option<IpAddr>,
    src_port: Option<u16>,
    dst_port: Option<u16>,
    protocol: Option<u8>,
    tcp_flags: u8,
    /// Delta, total and "post" counters, in order of preference
    bytes: [Option<u64>; 3],
    packets: [Option<u64>; 3],
    input_if: u32,
    output_if: u32,
    icmp: Option<(u8, u16)>,
    start: Option<DateTime<Utc>>,
    end: Option<DateTime<Utc>>,
    start_uptime: Option<u32>,
    end_uptime: Option<u32>,
    init_time: Option<DateTime<Utc>>,
    sampler: Option<u64>,
    interval: Option<u64>,
    /// Packets taken and skipped in each round (`samplingPacketInterval`/`Space`)
    taken: Option<u64>,
    skipped: Option<u64>,
    /// `n` out of `population` (`samplingSize`/`samplingPopulation`)
    size: Option<u64>,
    population: Option<u64>,
}

impl Values {
    fn set(&mut self, id: u16, b: &[u8]) {
        let short = |b: &[u8]| uint(b).and_then(|n| u16::try_from(n).ok());
        let byte = |b: &[u8]| uint(b).and_then(|n| u8::try_from(n).ok());
        let word = |b: &[u8]| uint(b).and_then(|n| u32::try_from(n).ok());
        let secs = |b: &[u8]| {
            uint(b)
                .and_then(|n| i64::try_from(n).ok())
                .and_then(|n| DateTime::from_timestamp(n, 0))
        };
        let millis = |b: &[u8]| {
            uint(b)
                .and_then(|n| i64::try_from(n).ok())
                .and_then(DateTime::from_timestamp_millis)
        };
        // Names of https://www.iana.org/assignments/ipfix (v9 uses the same numbers)
        match id {
            1 => self.bytes[0] = uint(b),                     // octetDeltaCount
            2 => self.packets[0] = uint(b),                   // packetDeltaCount
            85 => self.bytes[1] = uint(b),                    // octetTotalCount
            86 => self.packets[1] = uint(b),                  // packetTotalCount
            23 => self.bytes[2] = uint(b),                    // postOctetDeltaCount
            24 => self.packets[2] = uint(b),                  // postPacketDeltaCount
            4 => self.protocol = byte(b),                     // protocolIdentifier
            6 => self.tcp_flags = uint(b).unwrap_or(0) as u8, // tcpControlBits (low byte)
            7 => self.src_port = short(b),                    // sourceTransportPort
            11 => self.dst_port = short(b),                   // destinationTransportPort
            8 => self.src = ipv4(b).or(self.src),             // sourceIPv4Address
            12 => self.dst = ipv4(b).or(self.dst),            // destinationIPv4Address
            27 => self.src = ipv6(b).or(self.src),            // sourceIPv6Address
            28 => self.dst = ipv6(b).or(self.dst),            // destinationIPv6Address
            10 => self.input_if = word(b).unwrap_or(0),       // ingressInterface
            14 => self.output_if = word(b).unwrap_or(0),      // egressInterface
            32 => self.icmp = short(b).map(|v| (ICMP, v)),    // icmpTypeCodeIPv4
            139 => self.icmp = short(b).map(|v| (ICMP6, v)),  // icmpTypeCodeIPv6
            176 => self.icmp_part(ICMP, byte(b), 8),          // icmpTypeIPv4
            177 => self.icmp_part(ICMP, byte(b), 0),          // icmpCodeIPv4
            178 => self.icmp_part(ICMP6, byte(b), 8),         // icmpTypeIPv6
            179 => self.icmp_part(ICMP6, byte(b), 0),         // icmpCodeIPv6
            22 => self.start_uptime = word(b),                // flowStartSysUpTime
            21 => self.end_uptime = word(b),                  // flowEndSysUpTime
            150 => self.start = secs(b),                      // flowStartSeconds
            151 => self.end = secs(b),                        // flowEndSeconds
            152 => self.start = millis(b),                    // flowStartMilliseconds
            153 => self.end = millis(b),                      // flowEndMilliseconds
            154 | 156 => self.start = ntp_time(b),            // flowStartMicroseconds, Nanoseconds
            155 | 157 => self.end = ntp_time(b),              // flowEndMicroseconds, Nanoseconds
            160 => self.init_time = millis(b),                // systemInitTimeMilliseconds
            34 | 50 => self.interval = uint(b), // samplingInterval, samplerRandomInterval
            48 | 302 => self.sampler = uint(b), // samplerId, selectorId
            305 => self.taken = uint(b),        // samplingPacketInterval
            306 => self.skipped = uint(b),      // samplingPacketSpace
            309 => self.size = uint(b),         // samplingSize
            310 => self.population = uint(b),   // samplingPopulation
            _ => {}
        }
    }

    /// Type (`shift` 8) or code (`shift` 0) sent as separate fields.
    fn icmp_part(&mut self, protocol: u8, value: Option<u8>, shift: u16) {
        if let Some(value) = value {
            let known = self.icmp.map_or(0, |(_, v)| v);
            self.icmp = Some((protocol, known | (u16::from(value) << shift)));
        }
    }

    /// One in how many packets the exporter looks at, if the record says it.
    fn sampling(&self) -> Option<u64> {
        let ratio = |all: u64, some: u64| all.checked_div(some).map(|r| r.max(1));
        self.interval
            .filter(|i| *i > 0)
            .or_else(|| {
                let taken = self.taken?;
                ratio(taken.saturating_add(self.skipped?), taken)
            })
            .or_else(|| ratio(self.population?, self.size?))
    }

    fn into_record(self, domain: &Domain, clock: &Clock) -> Option<FlowRecord> {
        let sampling = self
            .sampling()
            .or_else(|| self.sampler.and_then(|s| domain.samplers.get(&s).copied()))
            .or(domain.sampling)
            .unwrap_or(1);
        let at = |uptime: Option<u32>| {
            let uptime = uptime?;
            match clock.uptime {
                Some(now) => Some(uptime_to_time(clock.export_time, now, uptime)),
                None => Some(domain.init_time? + Duration::milliseconds(i64::from(uptime))),
            }
        };
        let counter = |c: [Option<u64>; 3]| {
            c.into_iter()
                .flatten()
                .next()
                .unwrap_or(0)
                .saturating_mul(sampling)
        };
        Some(FlowRecord {
            src: self.src?,
            dst: self.dst?,
            src_port: self.src_port.unwrap_or(0),
            dst_port: self
                .icmp
                .map(|(_, type_code)| type_code)
                .or(self.dst_port)
                .unwrap_or(0),
            protocol: self
                .protocol
                .or(self.icmp.map(|(protocol, _)| protocol))
                .unwrap_or(0),
            tcp_flags: self.tcp_flags,
            bytes: counter(self.bytes),
            packets: counter(self.packets),
            input_if: self.input_if,
            output_if: self.output_if,
            start: self.start.or_else(|| at(self.start_uptime)),
            end: self.end.or_else(|| at(self.end_uptime)),
        })
    }
}

/// Reads `count` field specifiers from the start of `b`; returns them and the bytes used.
fn read_fields(b: &[u8], count: usize, ipfix: bool) -> Result<(Vec<Field>, usize), DecodeError> {
    let short = Malformed("a template does not fit in its set");
    if count > MAX_FIELDS {
        return Err(Malformed("a template has too many fields"));
    }
    let mut fields = Vec::with_capacity(count);
    let mut at = 0;
    for _ in 0..count {
        let id = u16_at(b, at).ok_or(short)?;
        let len = u16_at(b, at + 2).ok_or(short)?;
        at += 4;
        // v9 has no enterprise fields: there, ids above 32767 are a vendor's own
        let enterprise = id & 0x8000 != 0;
        if ipfix && enterprise {
            u32_at(b, at).ok_or(short)?;
            at += 4;
        }
        fields.push(Field {
            id,
            len: (!ipfix || len != u16::MAX).then_some(len),
            enterprise,
        });
    }
    Ok((fields, at))
}

impl Domain {
    /// Keeps a template if there is room for it. The one it replaces goes in any case: the
    /// records that follow are not like it.
    fn add_template(&mut self, id: u16, mut fields: Vec<Field>, options: bool) {
        if id < 256 {
            return;
        }
        self.forget(id);
        // A field of no bytes says nothing, and it would make a small datagram cost a lot
        fields.retain(|f| f.len != Some(0));
        let kept_fields = self.kept_fields + fields.len();
        // Records of no bytes would never end
        if fields.is_empty()
            || self.templates.len() >= MAX_TEMPLATES
            || kept_fields > MAX_KEPT_FIELDS
        {
            return;
        }
        self.kept_fields = kept_fields;
        let min_len = fields.iter().map(|f| f.len.map_or(1, usize::from)).sum();
        let template = Template {
            fields: fields.into(),
            min_len,
            options,
        };
        self.templates.insert(id, template);
    }

    fn forget(&mut self, id: u16) {
        if let Some(old) = self.templates.remove(&id) {
            self.kept_fields -= old.fields.len();
        }
    }

    fn read_templates(&mut self, body: &[u8], ipfix: bool) -> Result<(), DecodeError> {
        let mut at = 0;
        // Fewer than 4 bytes left are padding
        while let (Some(id), Some(count)) = (u16_at(body, at), u16_at(body, at + 2)) {
            at += 4;
            if count == 0 {
                self.withdraw(id, false, ipfix);
                continue;
            }
            let (fields, used) = read_fields(&body[at..], usize::from(count), ipfix)?;
            at += used;
            self.add_template(id, fields, false);
        }
        Ok(())
    }

    fn read_options_templates(&mut self, body: &[u8], ipfix: bool) -> Result<(), DecodeError> {
        let short = Malformed("an options template does not fit in its set");
        let mut at = 0;
        while let (Some(id), Some(second)) = (u16_at(body, at), u16_at(body, at + 2)) {
            if ipfix && second == 0 {
                self.withdraw(id, true, ipfix);
                at += 4;
                continue;
            }
            let Some(third) = u16_at(body, at + 4) else {
                break; // padding
            };
            if id < 256 {
                break; // padding
            }
            at += 6;
            // IPFIX counts all fields and how many of them are the scope; v9 gives the bytes
            // of each part. Scope fields come first and, in v9, have their own numbering.
            let (scope, count) = if ipfix {
                (0, usize::from(second))
            } else {
                let scope = usize::from(second / 4);
                (scope, scope + usize::from(third / 4))
            };
            let (mut fields, used) = read_fields(body.get(at..).ok_or(short)?, count, ipfix)?;
            for field in fields.iter_mut().take(scope) {
                field.enterprise = true;
            }
            at += used;
            self.add_template(id, fields, true);
        }
        Ok(())
    }

    /// IPFIX: a template without fields withdraws it, or all of its kind (id 2 or 3).
    fn withdraw(&mut self, id: u16, options: bool, ipfix: bool) {
        if !ipfix {
            return;
        }
        if id < 256 {
            self.templates.retain(|_, t| t.options != options);
            self.kept_fields = self.templates.values().map(|t| t.fields.len()).sum();
        } else {
            self.forget(id);
        }
    }

    fn read_data(
        &mut self,
        id: u16,
        body: &[u8],
        clock: &Clock,
        decoded: &mut Decoded,
    ) -> Result<(), DecodeError> {
        let Some(template) = self.templates.get(&id).cloned() else {
            decoded.without_template += 1;
            return Ok(());
        };
        let mut rest = body;
        // What is left after the last record is padding
        while rest.len() >= template.min_len {
            let mut values = Values::default();
            for field in template.fields.iter() {
                let (skip, len) = match field.len {
                    Some(len) => (0, usize::from(len)),
                    None => match rest.first() {
                        Some(255) => (3, usize::from(u16_at(rest, 1).unwrap_or(u16::MAX))),
                        Some(len) => (1, usize::from(*len)),
                        None => return Err(Malformed("a record is cut")),
                    },
                };
                let value = rest
                    .get(skip..skip + len)
                    .ok_or(Malformed("a record is cut"))?;
                if !field.enterprise {
                    values.set(field.id, value);
                }
                rest = &rest[skip + len..];
            }
            if template.options {
                self.learn(&values);
            } else {
                match values.into_record(self, clock) {
                    Some(record) => decoded.records.push(record),
                    None => decoded.not_ip += 1,
                }
            }
        }
        Ok(())
    }

    /// Options records: sampling and start time of the exporter.
    fn learn(&mut self, values: &Values) {
        if values.init_time.is_some() {
            self.init_time = values.init_time;
        }
        let Some(rate) = values.sampling() else {
            return;
        };
        match values.sampler {
            Some(id) => {
                if self.samplers.contains_key(&id) || self.samplers.len() < MAX_SAMPLERS {
                    self.samplers.insert(id, rate);
                }
            }
            None => self.sampling = Some(rate),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const V5: &[u8] = include_bytes!("../tests/fixtures/netflow/softflowd-v5.bin");
    const V9: &[u8] = include_bytes!("../tests/fixtures/netflow/softflowd-v9.bin");
    const IPFIX: &[u8] = include_bytes!("../tests/fixtures/netflow/softflowd-ipfix.bin");

    fn exporter() -> IpAddr {
        "192.0.2.1".parse().unwrap()
    }

    /// When the traffic of the fixtures happened (2027-01-15T08:00:00Z).
    fn then() -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000, 0).unwrap()
    }

    fn decode(data: &[u8]) -> Decoded {
        Decoder::new().decode(exporter(), data, then()).unwrap()
    }

    /// `src:port > dst:port protocol packets bytes flags`, sorted.
    fn lines(records: &[FlowRecord]) -> Vec<String> {
        let mut lines: Vec<String> = records
            .iter()
            .map(|r| {
                format!(
                    "{}:{} > {}:{} {} {} {} {:02x}",
                    r.src,
                    r.src_port,
                    r.dst,
                    r.dst_port,
                    r.protocol,
                    r.packets,
                    r.bytes,
                    r.tcp_flags
                )
            })
            .collect();
        lines.sort();
        lines
    }

    /// What nfdump 1.6.23 reads from the same datagrams (it shows ICMP without protocol).
    const IPV4: [&str; 16] = [
        "192.0.2.10:0 > 203.0.113.7:2048 1 1 84 00",
        "192.0.2.10:40001 > 198.51.100.20:443 6 5 400 1b",
        "192.0.2.10:50001 > 198.51.100.53:53 17 1 58 00",
        "192.0.2.66:45000 > 192.0.2.80:21 6 1 40 02",
        "192.0.2.66:45000 > 192.0.2.80:22 6 1 40 02",
        "192.0.2.66:45000 > 192.0.2.80:23 6 1 40 02",
        "192.0.2.66:45000 > 192.0.2.80:25 6 1 40 02",
        "192.0.2.66:45000 > 192.0.2.80:80 6 1 40 02",
        "192.0.2.80:21 > 192.0.2.66:45000 6 1 40 14",
        "192.0.2.80:22 > 192.0.2.66:45000 6 1 40 14",
        "192.0.2.80:23 > 192.0.2.66:45000 6 1 40 14",
        "192.0.2.80:25 > 192.0.2.66:45000 6 1 40 14",
        "192.0.2.80:80 > 192.0.2.66:45000 6 1 40 14",
        "198.51.100.20:443 > 192.0.2.10:40001 6 12 14480 13",
        "198.51.100.53:53 > 192.0.2.10:50001 17 1 148 00",
        "203.0.113.7:0 > 192.0.2.10:0 1 1 84 00",
    ];
    const IPV6: [&str; 2] = [
        "2001:db8:1::443:443 > 2001:db8::10:40002 6 1 60 12",
        "2001:db8::10:40002 > 2001:db8:1::443:443 6 2 620 12",
    ];

    #[test]
    fn a_real_v5_exporter_is_read() {
        let decoded = decode(V5);
        assert_eq!(decoded.version, Version::V5);
        assert_eq!(lines(&decoded.records), IPV4);
    }

    #[test]
    fn a_real_v9_and_a_real_ipfix_exporter_are_read() {
        let mut all: Vec<&str> = IPV4.into_iter().chain(IPV6).collect();
        all.sort_unstable();
        for (data, version) in [(V9, Version::V9), (IPFIX, Version::Ipfix)] {
            let decoded = decode(data);
            assert_eq!(decoded.version, version);
            assert_eq!(lines(&decoded.records), all, "{version:?}");
            assert_eq!((decoded.without_template, decoded.not_ip), (0, 0));
        }
    }

    #[test]
    fn flow_times_follow_the_clock_of_the_exporter() {
        // nfdump: 2027-01-15 08:00:00.009 to 08:00:00.169 (IPFIX, uptime since the start time
        // that comes in the options) and 07:59:59.821 to 07:59:59.981 (v9, uptime)
        for (data, start, end) in [(IPFIX, 9, 169), (V9, -179, -19)] {
            let decoded = decode(data);
            let web = decoded
                .records
                .iter()
                .find(|r| r.dst_port == 443 && r.src_port == 40001)
                .unwrap();
            let at = |ms| Some(then() + Duration::milliseconds(ms));
            assert_eq!((web.start, web.end), (at(start), at(end)));
        }
        // An exporter with a wrong clock: no times rather than wrong ones
        let later = then() + Duration::days(30);
        let decoded = Decoder::new().decode(exporter(), V9, later).unwrap();
        assert!(decoded.records.iter().all(|r| r.start.is_none()));
    }

    #[test]
    fn uptimes_may_wrap() {
        let now = then();
        assert_eq!(
            uptime_to_time(now, 1000, 400),
            now - Duration::milliseconds(600)
        );
        assert_eq!(
            uptime_to_time(now, 100, u32::MAX),
            now - Duration::milliseconds(101)
        );
        assert_eq!(
            uptime_to_time(now, 100, 150),
            now + Duration::milliseconds(50)
        );
    }

    #[test]
    fn records_wait_for_their_template() {
        // The same v9 datagram without the sets of templates
        let (mut data_only, mut sets) = (V9[..20].to_vec(), &V9[20..]);
        while !sets.is_empty() {
            let (set, rest) = sets.split_at(usize::from(u16_at(sets, 2).unwrap()));
            if u16_at(set, 0).unwrap() >= 256 {
                data_only.extend_from_slice(set);
            }
            sets = rest;
        }
        let mut decoder = Decoder::new();
        let first = decoder.decode(exporter(), &data_only, then()).unwrap();
        assert_eq!(first.records, vec![]);
        assert!(first.without_template >= 3, "{first:?}");

        decoder.decode(exporter(), V9, then()).unwrap();
        let known = decoder.decode(exporter(), &data_only, then()).unwrap();
        assert_eq!(known.records.len(), 18);
        // Templates belong to the exporter that sent them
        let other = "192.0.2.2".parse().unwrap();
        let other = decoder.decode(other, &data_only, then()).unwrap();
        assert_eq!(other.records, vec![]);
    }

    /// An IPFIX datagram with the given sets.
    fn ipfix(sets: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut body = Vec::new();
        for (id, set) in sets {
            body.extend_from_slice(&id.to_be_bytes());
            body.extend_from_slice(&(set.len() as u16 + 4).to_be_bytes());
            body.extend_from_slice(set);
        }
        let mut data = vec![0, 10];
        data.extend_from_slice(&(body.len() as u16 + 16).to_be_bytes());
        data.extend_from_slice(&1_800_000_000u32.to_be_bytes());
        data.extend_from_slice(&[0; 8]);
        data.extend_from_slice(&body);
        data
    }

    fn template(id: u16, fields: &[(u16, u16)]) -> Vec<u8> {
        let mut set = [id.to_be_bytes(), (fields.len() as u16).to_be_bytes()].concat();
        for (field, len) in fields {
            set.extend_from_slice(&field.to_be_bytes());
            set.extend_from_slice(&len.to_be_bytes());
            if field & 0x8000 != 0 {
                set.extend_from_slice(&9999u32.to_be_bytes());
            }
        }
        set
    }

    #[test]
    fn enterprise_and_variable_length_fields_are_skipped() {
        let fields = [
            (8, 4),
            (0x8000 | 1, 2),
            (82, 65535),
            (12, 4),
            (1, 3),
            (2, 1),
            (4, 1),
        ];
        let mut record = vec![192, 0, 2, 1, 0xff, 0xff];
        record.extend_from_slice(b"\x03abc"); // interfaceName, 1-byte length
        record.extend_from_slice(&[192, 0, 2, 2, 1, 0, 0, 7, 6]);
        let mut long = vec![192, 0, 2, 3, 0, 0, 255, 1, 44]; // 3-byte length: 300
        long.extend_from_slice(&[b'x'; 300]);
        long.extend_from_slice(&[192, 0, 2, 4, 0, 0, 9, 1, 17]);
        record.extend_from_slice(&long);
        record.extend_from_slice(&[0, 0, 0]); // padding
        let decoded = decode(&ipfix(&[(2, template(300, &fields)), (300, record)]));
        assert_eq!(
            lines(&decoded.records),
            [
                "192.0.2.1:0 > 192.0.2.2:0 6 7 65536 00",
                "192.0.2.3:0 > 192.0.2.4:0 17 1 9 00"
            ]
        );
    }

    #[test]
    fn sampled_counters_are_scaled() {
        let flow = [(8, 4), (12, 4), (1, 4), (2, 4), (48, 1)];
        let record = |sampler: u8| {
            [
                [192, 0, 2, 1, 192, 0, 2, 2].as_slice(),
                &1000u32.to_be_bytes(),
                &10u32.to_be_bytes(),
                &[sampler],
            ]
            .concat()
        };
        // Options: sampler 1 looks at 1 in 100; without a sampler id, 1 out of 1 + 9
        let mut options = [256u16, 2, 1].map(u16::to_be_bytes).concat();
        options.extend_from_slice(&[0, 48, 0, 1, 0, 50, 0, 4]);
        let mut whole = [257u16, 3, 1].map(u16::to_be_bytes).concat();
        whole.extend_from_slice(&[0, 143, 0, 4, 1, 49, 0, 4, 1, 50, 0, 4]);
        let datagram = ipfix(&[
            (2, template(300, &flow)),
            (3, options),
            (3, whole),
            (256, vec![1, 0, 0, 0, 100]),
            (257, vec![0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 9]),
            (300, record(1)),
            (300, record(2)),
        ]);
        let decoded = decode(&datagram);
        let counters: Vec<_> = decoded
            .records
            .iter()
            .map(|r| (r.bytes, r.packets))
            .collect();
        assert_eq!(counters, [(100_000, 1000), (10_000, 100)]);

        let mut v5 = V5.to_vec();
        v5[22..24].copy_from_slice(&(0x4000u16 | 50).to_be_bytes());
        let bytes = |d: &Decoded| d.records.iter().map(|r| r.bytes).sum::<u64>();
        assert_eq!(bytes(&decode(&v5)), 50 * bytes(&decode(V5)));
    }

    #[test]
    fn templates_can_be_replaced_and_withdrawn() {
        let mut decoder = Decoder::new();
        let mut run = |sets: &[(u16, Vec<u8>)]| {
            decoder
                .decode(exporter(), &ipfix(sets), then())
                .map(|d| (d.records.len(), d.without_template, d.not_ip))
        };
        let v4 = template(300, &[(8, 4), (12, 4)]);
        let data = vec![192, 0, 2, 1, 192, 0, 2, 2];
        assert_eq!(run(&[(2, v4.clone()), (300, data.clone())]), Ok((1, 0, 0)));
        // The same id with other fields: the new meaning counts
        let ports = template(300, &[(7, 2), (11, 2)]);
        assert_eq!(run(&[(2, ports), (300, data.clone())]), Ok((0, 0, 2)));
        assert_eq!(run(&[(2, v4), (2, template(300, &[]))]), Ok((0, 0, 0)));
        assert_eq!(run(&[(300, data)]), Ok((0, 1, 0)));
    }

    #[test]
    fn forged_datagrams_are_refused_and_never_panic() {
        let now = then();
        for data in [V5, V9, IPFIX] {
            for len in 0..data.len() {
                let _ = Decoder::new().decode(exporter(), &data[..len], now);
            }
            // Every byte with other values, against a decoder that knows the templates
            let mut decoder = Decoder::new();
            for at in 0..data.len() {
                for value in [0, 1, 0x7f, 0x80, 0xff] {
                    let mut forged = data.to_vec();
                    forged[at] = value;
                    let _ = decoder.decode(exporter(), &forged, now);
                }
            }
        }
        let refused = |data: &[u8]| Decoder::new().decode(exporter(), data, now).unwrap_err();
        assert_eq!(refused(&[]), Malformed("shorter than a header"));
        assert_eq!(refused(&[0, 1, 0, 0]), DecodeError::Version(1));
        assert_eq!(
            refused(&V5[..100]),
            Malformed("fewer records than it announces")
        );
        assert_eq!(
            refused(&IPFIX[..500]),
            Malformed("its length does not match")
        );
        // A template whose records take no bytes would never end
        let empty = ipfix(&[(2, template(300, &[(8, 0)])), (300, vec![1; 40])]);
        assert_eq!(decode(&empty).without_template, 1);
    }

    #[test]
    fn a_field_of_no_bytes_is_not_kept() {
        let mut fields = vec![(8, 4), (7, 0), (12, 4)];
        fields.extend(vec![(2, 0); MAX_FIELDS - fields.len()]);
        let data = vec![192, 0, 2, 1, 192, 0, 2, 2];
        let mut decoder = Decoder::new();
        let decoded = decoder
            .decode(
                exporter(),
                &ipfix(&[(2, template(300, &fields)), (300, data)]),
                then(),
            )
            .unwrap();
        assert_eq!(
            lines(&decoded.records),
            ["192.0.2.1:0 > 192.0.2.2:0 0 0 0 00"]
        );
        // Reading them would cost 256 steps for each record of 8 bytes
        let domain = decoder.domains.values().next().unwrap();
        assert_eq!(domain.templates[&300].fields.len(), 2);
    }

    #[test]
    fn exporters_and_templates_are_bounded() {
        let mut decoder = Decoder::new();
        for i in 0..(MAX_DOMAINS as u32 + 50) {
            let from = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i));
            decoder.decode(from, V9, then()).unwrap();
        }
        assert_eq!(decoder.domains.len(), MAX_DOMAINS);
        // The first ones made room for the last ones
        let last = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + MAX_DOMAINS as u32 + 49));
        assert!(decoder.domains.contains_key(&(last, Version::V9, 0)));
        let first = IpAddr::V4(Ipv4Addr::from(0x0a00_0000));
        assert!(!decoder.domains.contains_key(&(first, Version::V9, 0)));

        let mut decoder = Decoder::new();
        for id in 256..=(256 + MAX_TEMPLATES as u16 + 20) {
            let datagram = ipfix(&[(2, template(id, &[(8, 4)]))]);
            decoder.decode(exporter(), &datagram, then()).unwrap();
        }
        let domain = decoder.domains.values().next().unwrap();
        assert_eq!(domain.templates.len(), MAX_TEMPLATES);
        let huge = template(300, &vec![(8, 4); MAX_FIELDS + 1]);
        assert_eq!(
            decoder.decode(exporter(), &ipfix(&[(2, huge)]), then()),
            Err(Malformed("a template has too many fields"))
        );
    }

    #[test]
    fn the_fields_of_an_exporter_are_bounded() {
        let mut decoder = Decoder::new();
        let mut run = |sets: &[(u16, Vec<u8>)]| {
            decoder.decode(exporter(), &ipfix(sets), then()).unwrap();
            let domain = decoder.domains.values().next().unwrap();
            let kept: usize = domain.templates.values().map(|t| t.fields.len()).sum();
            assert_eq!(domain.kept_fields, kept);
            let mut ids: Vec<u16> = domain.templates.keys().copied().collect();
            ids.sort_unstable();
            (kept, ids)
        };
        let large = |id| (2, template(id, &[(8, 4); MAX_FIELDS]));
        let last = 256 + (MAX_KEPT_FIELDS / MAX_FIELDS) as u16;
        for id in 256..last {
            run(&[large(id)]);
        }
        let all: Vec<u16> = (256..last).collect();
        assert_eq!(run(&[large(last)]), (MAX_KEPT_FIELDS, all.clone()));
        // The same template again takes the room of the one it replaces
        assert_eq!(run(&[large(256)]), (MAX_KEPT_FIELDS, all.clone()));
        // One that does not fit any more is forgotten: its records are no longer like that
        assert_eq!(
            run(&[
                (2, template(256, &[(8, 4)])),
                (2, template(last, &[(8, 4); 9])),
                large(256)
            ]),
            (MAX_KEPT_FIELDS - MAX_FIELDS + 9, {
                let mut ids = all.clone();
                ids.remove(0);
                ids.push(last);
                ids
            })
        );
        // Withdrawn, they leave room
        assert_eq!(run(&[(2, template(257, &[]))]).0, 62 * MAX_FIELDS + 9);
        assert_eq!(run(&[(2, template(2, &[]))]), (0, vec![]));
    }
}
