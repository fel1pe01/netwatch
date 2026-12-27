//! DNS checks: a server answers, with the expected records and, if asked, with a valid DNSSEC
//! signature. The check never contacts the addresses in the answers.

use crate::monitoring::connect::{self, Failure};
use crate::monitoring::{CheckPhases, HealthCheckResult};
use crate::ssrf::{parse_net, SsrfPolicy};
use hickory_resolver::config::{NameServerConfig, ResolveHosts, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::dnssec::{Proof, TrustAnchors};
use hickory_resolver::proto::rr::{Name, RData, RecordType};
use hickory_resolver::{Resolver, TokioResolver};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::time::timeout_at;

const RECORD_TYPES: [RecordType; 10] = [
    RecordType::A,
    RecordType::AAAA,
    RecordType::CAA,
    RecordType::CNAME,
    RecordType::MX,
    RecordType::NS,
    RecordType::PTR,
    RecordType::SOA,
    RecordType::SRV,
    RecordType::TXT,
];

/// One DNS check.
#[derive(Debug, Clone)]
pub struct DnsCheck {
    name: String,
    query: Name,
    record_type: RecordType,
    expected: Vec<String>,
    server: Option<SocketAddr>,
    dnssec: bool,
    timeout_ms: u64,
}

impl DnsCheck {
    /// The check that the configuration describes, or what is wrong with it.
    ///
    /// Each of `expected` must be among the answers: an address or network for A and AAAA, the
    /// text of a TXT record, or a name. `server` is an address, with a port if it is not 53;
    /// without it, the servers of the system answer.
    pub fn new(
        name: &str,
        record_type: &str,
        expected: &[String],
        server: Option<&str>,
        dnssec: bool,
        timeout_ms: u64,
    ) -> Result<Self, String> {
        let record_type = record_type
            .to_ascii_uppercase()
            .parse()
            .ok()
            .filter(|t| RECORD_TYPES.contains(t))
            .ok_or_else(|| {
                let known = RECORD_TYPES.map(|t| t.to_string()).join(", ");
                format!("record_type {record_type:?} must be one of {known}")
            })?;
        if expected.len() > 32 || expected.iter().any(|e| e.is_empty() || e.len() > 1024) {
            return Err("expected_answers must be at most 32, each 1-1024 bytes".to_string());
        }
        let address = matches!(record_type, RecordType::A | RecordType::AAAA);
        if let Some(e) = expected.iter().find(|e| address && parse_net(e).is_err()) {
            return Err(format!(
                "expected_answers: {e:?} must be an IP address or network"
            ));
        }
        Ok(Self {
            name: name.to_string(),
            query: query_name(name, record_type)?,
            record_type,
            expected: expected.to_vec(),
            server: server.map(parse_server).transpose()?,
            dnssec,
            timeout_ms,
        })
    }
}

/// A name with a dot is complete: with the search list of the system, a wildcard in the local
/// domain would answer for one that does not exist. An address stands for its PTR name.
fn query_name(name: &str, record_type: RecordType) -> Result<Name, String> {
    if let (RecordType::PTR, Ok(ip)) = (record_type, name.parse::<IpAddr>()) {
        return Ok(Name::from(ip));
    }
    let mut query =
        Name::from_str_relaxed(name).map_err(|e| format!("{name:?} is not a DNS name: {e}"))?;
    if name.contains('.') {
        query.set_fqdn(true);
    }
    Ok(query)
}

fn parse_server(text: &str) -> Result<SocketAddr, String> {
    text.parse::<IpAddr>()
        .map(|ip| SocketAddr::new(ip, 53))
        .or_else(|_| text.parse::<SocketAddr>())
        .map_err(|_| format!("dns_server {text:?} must be an IP address, optionally with a port"))
}

/// Runs one check. Never fails: problems end up in the result.
pub async fn run_dns_check(
    policy: &SsrfPolicy,
    check: &DnsCheck,
) -> (HealthCheckResult, CheckPhases) {
    run(policy, check, None).await
}

/// `anchors`: the keys to trust instead of those of the root zone.
async fn run(
    policy: &SsrfPolicy,
    check: &DnsCheck,
    anchors: Option<Arc<TrustAnchors>>,
) -> (HealthCheckResult, CheckPhases) {
    let mut phases = CheckPhases::default();
    let started = Instant::now();
    let deadline = tokio::time::Instant::now() + Duration::from_millis(check.timeout_ms.max(1));
    let outcome = probe(policy, check, anchors, deadline, &mut phases)
        .await
        .map(|()| started.elapsed().as_millis());
    let mut target = format!("{} ({})", check.name, check.record_type);
    if let Some(server) = check.server {
        target.push_str(&format!(" @{server}"));
    }
    let result = HealthCheckResult::new(target, "dns", check.timeout_ms, "dns_probe", outcome);
    (result, phases)
}

async fn probe(
    policy: &SsrfPolicy,
    check: &DnsCheck,
    anchors: Option<Arc<TrustAnchors>>,
    deadline: tokio::time::Instant,
    phases: &mut CheckPhases,
) -> Result<(), Failure> {
    let name = &check.name;
    if !policy.is_hostname_allowed(name.trim_end_matches('.')) {
        return Err(Failure::Ssrf(format!(
            "hostname '{name}' not allowed by SSRF policy"
        )));
    }
    if let Some(server) = check.server {
        policy
            .validate_socket_addr(&server)
            .map_err(|e| Failure::Ssrf(e.to_string()))?;
    }
    let resolver = resolver(check, anchors).map_err(|e| Failure::Phase("dns", e.to_string()))?;
    let started = Instant::now();
    let answer = timeout_at(
        deadline,
        resolver.lookup(check.query.clone(), check.record_type),
    )
    .await;
    connect::add(&mut phases.dns_ms, started.elapsed());
    let lookup = match answer {
        Err(_) | Ok(Err(NetError::Timeout)) => return Err(Failure::Timeout("dns")),
        Ok(Err(NetError::Dns(DnsError::DnssecBogus))) => {
            return Err(Failure::Phase("dnssec", unproven(name, Proof::Bogus)))
        }
        Ok(Err(e)) if e.is_nx_domain() => {
            return Err(Failure::Phase(
                "dns",
                format!("{name} does not exist (NXDOMAIN)"),
            ))
        }
        Ok(Err(e)) if e.is_no_records_found() => {
            return Err(Failure::Phase("dns", no_records(check)))
        }
        Ok(Err(NetError::Dns(DnsError::ResponseCode(code)))) => {
            return Err(Failure::Phase("dns", format!("the server answered {code}")))
        }
        Ok(Err(e)) => return Err(Failure::Phase("dns", e.to_string())),
        Ok(Ok(lookup)) => lookup,
    };

    let records = lookup.answers();
    let answers: Vec<&RData> = records
        .iter()
        .filter(|r| r.record_type() == check.record_type)
        .map(|r| &r.data)
        .collect();
    if answers.is_empty() {
        return Err(Failure::Phase("dns", no_records(check)));
    }
    if let Some(missing) = check
        .expected
        .iter()
        .find(|expected| !answers.iter().any(|a| matches(expected, a)))
    {
        let got: Vec<String> = answers.iter().take(5).map(|a| text(a)).collect();
        return Err(Failure::Unexpected(format!(
            "expected {missing:?}, got {}",
            connect::quoted(&got.join(", "))
        )));
    }
    // The records that lead to the answer (CNAME) count too; the signatures themselves do not
    if check.dnssec {
        let doubt = records
            .iter()
            .filter(|r| r.record_type() != RecordType::RRSIG)
            .find(|r| !r.proof.is_secure());
        if let Some(record) = doubt {
            let owner = record.name.to_string();
            return Err(Failure::Phase("dnssec", unproven(&owner, record.proof)));
        }
    }
    Ok(())
}

/// A resolver without cache or `/etc/hosts`: the check is about the server.
fn resolver(
    check: &DnsCheck,
    anchors: Option<Arc<TrustAnchors>>,
) -> Result<TokioResolver, NetError> {
    let mut builder = match check.server {
        None => Resolver::builder_tokio()?,
        Some(server) => {
            let mut config = NameServerConfig::udp_and_tcp(server.ip());
            for connection in &mut config.connections {
                connection.port = server.port();
            }
            Resolver::builder_with_config(
                ResolverConfig::from_name_servers(vec![config]),
                TokioRuntimeProvider::default(),
            )
        }
    };
    let options = builder.options_mut();
    options.use_hosts_file = ResolveHosts::Never;
    options.cache_size = 0;
    options.validate = check.dnssec;
    // Room for a second attempt: one lost datagram is not an outage
    options.attempts = 1;
    options.timeout = Duration::from_millis((check.timeout_ms / 2).max(1));
    if let Some(anchors) = anchors {
        builder = builder.with_trust_anchor(anchors);
    }
    builder.build()
}

fn no_records(check: &DnsCheck) -> String {
    format!("{} has no {} records", check.name, check.record_type)
}

fn unproven(name: &str, proof: Proof) -> String {
    let why = match proof {
        Proof::Insecure => "the zone is not signed",
        Proof::Bogus => "the signature is not valid, or the server leaves it out",
        _ => "the server does not give what is needed to verify the signature",
    };
    format!("{}: {why}", name.trim_end_matches('.'))
}

/// An answer as it is written in `expected_answers`.
fn text(data: &RData) -> String {
    match data {
        RData::TXT(txt) => txt
            .txt_data
            .iter()
            .map(|part| String::from_utf8_lossy(part))
            .collect(),
        other => other.to_string().trim_end_matches('.').to_string(),
    }
}

fn matches(expected: &str, data: &RData) -> bool {
    let within = |ip: IpAddr| parse_net(expected).is_ok_and(|net| net.contains(&ip));
    let same = |name: &str| {
        name.trim_end_matches('.')
            .eq_ignore_ascii_case(expected.trim_end_matches('.'))
    };
    match data {
        RData::A(a) => within(IpAddr::V4(a.0)),
        RData::AAAA(a) => within(IpAddr::V6(a.0)),
        RData::TXT(_) => text(data) == expected,
        // With or without the numbers that go before the name
        RData::MX(mx) => same(&text(data)) || same(&mx.exchange.to_string()),
        RData::SRV(srv) => same(&text(data)) || same(&srv.target.to_string()),
        _ => same(&text(data)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssrf::SsrfConfig;
    use hickory_resolver::proto::dnssec::crypto::Ed25519SigningKey;
    use hickory_resolver::proto::dnssec::rdata::{DNSSECRData, DNSKEY, NSEC, RRSIG};
    use hickory_resolver::proto::dnssec::{DnssecSigner, SigningKey};
    use hickory_resolver::proto::op::{Message, ResponseCode};
    use hickory_resolver::proto::rr::rdata::{CNAME, MX, NS, SOA, TXT};
    use hickory_resolver::proto::rr::{DNSClass, Record, RecordSet};
    use tokio::net::UdpSocket;

    fn name(text: &str) -> Name {
        Name::from_ascii(text).unwrap()
    }

    fn record(owner: &str, data: RData) -> Record {
        Record::from_rdata(name(owner), 60, data)
    }

    fn a(owner: &str, ip: &str) -> Record {
        record(
            owner,
            RData::A(ip.parse::<std::net::Ipv4Addr>().unwrap().into()),
        )
    }

    fn soa(zone: &str) -> Record {
        let host = name(&format!("ns.{zone}"));
        record(
            zone,
            RData::SOA(SOA::new(host.clone(), host, 1, 60, 60, 60, 60)),
        )
    }

    /// The code, the answers and the authorities of a reply.
    type Reply = (ResponseCode, Vec<Record>, Vec<Record>);

    fn found(answers: Vec<Record>) -> Reply {
        (ResponseCode::NoError, answers, vec![])
    }

    /// A DNS server that answers what `zone` says for each name and type.
    async fn server(zone: impl Fn(&str, RecordType) -> Reply + Send + 'static) -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = [0u8; 4096];
            while let Ok((len, peer)) = socket.recv_from(&mut buffer).await {
                let query = Message::from_vec(&buffer[..len]).unwrap();
                let asked = &query.queries[0];
                let (code, answers, authorities) =
                    zone(&asked.name().to_string(), asked.query_type());
                let mut reply = Message::response(query.id, query.op_code);
                reply.metadata.response_code = code;
                reply.add_queries(query.queries.clone());
                reply.insert_answers(answers);
                reply.insert_authorities(authorities);
                let _ = socket.send_to(&reply.to_vec().unwrap(), peer).await;
            }
        });
        address
    }

    fn check(name: &str, record_type: &str, expected: &[&str], server: SocketAddr) -> DnsCheck {
        let expected: Vec<String> = expected.iter().map(|e| e.to_string()).collect();
        let server = Some(server.to_string());
        DnsCheck::new(name, record_type, &expected, server.as_deref(), false, 1000).unwrap()
    }

    fn policy() -> SsrfPolicy {
        SsrfPolicy::new(SsrfConfig {
            allow_loopback: true,
            ..Default::default()
        })
        .unwrap()
    }

    async fn error(check: &DnsCheck) -> Option<String> {
        run_dns_check(&policy(), check).await.0.error
    }

    fn example(name: &str, record_type: RecordType) -> Reply {
        match (name, record_type) {
            ("www.example.test.", RecordType::A) => found(vec![
                record(
                    name,
                    RData::CNAME(CNAME("web.example.test.".parse().unwrap())),
                ),
                a("web.example.test.", "192.0.2.10"),
                a("web.example.test.", "192.0.2.11"),
            ]),
            ("example.test.", RecordType::MX) => found(vec![record(
                name,
                RData::MX(MX::new(10, "mail.example.test.".parse().unwrap())),
            )]),
            ("example.test.", RecordType::TXT) => found(vec![record(
                name,
                RData::TXT(
                    TXT::try_new(["v=spf1 ", "-all"].into_iter().map(str::as_bytes)).unwrap(),
                ),
            )]),
            ("10.2.0.192.in-addr.arpa.", RecordType::PTR) => found(vec![record(
                name,
                RData::PTR(hickory_resolver::proto::rr::rdata::PTR(
                    "web.example.test.".parse().unwrap(),
                )),
            )]),
            ("missing.example.test.", _) => {
                (ResponseCode::NXDomain, vec![], vec![soa("example.test.")])
            }
            ("broken.example.test.", _) => (ResponseCode::ServFail, vec![], vec![]),
            _ => (ResponseCode::NoError, vec![], vec![soa("example.test.")]),
        }
    }

    #[tokio::test]
    async fn the_answers_must_have_every_expected_value() {
        let dns = server(example).await;
        for (name, record_type, expected) in [
            ("www.example.test", "a", vec![]),
            ("www.example.test", "A", vec!["192.0.2.11", "192.0.2.0/28"]),
            ("example.test", "MX", vec!["mail.example.test"]),
            ("example.test", "MX", vec!["10 MAIL.example.test."]),
            ("example.test", "TXT", vec!["v=spf1 -all"]),
            ("192.0.2.10", "PTR", vec!["web.example.test"]),
        ] {
            let check = check(name, record_type, &expected, dns);
            let (res, phases) = run_dns_check(&policy(), &check).await;
            assert_eq!(res.error, None, "{name} {record_type} {expected:?}");
            assert!(res.success && res.latency_ms.is_some() && phases.dns_ms.is_some());
        }
        let one_wrong = check(
            "www.example.test",
            "A",
            &["192.0.2.10", "198.51.100.1"],
            dns,
        );
        assert_eq!(
            error(&one_wrong).await.unwrap(),
            r#"expected "198.51.100.1", got "192.0.2.10, 192.0.2.11""#
        );
        let another_type = check("example.test", "MX", &["mail"], dns);
        assert_eq!(
            error(&another_type).await.unwrap(),
            r#"expected "mail", got "10 mail.example.test""#
        );
    }

    #[tokio::test]
    async fn a_failure_says_what_the_server_answered() {
        let dns = server(example).await;
        for (name, expected) in [
            (
                "missing.example.test",
                "dns: missing.example.test does not exist (NXDOMAIN)",
            ),
            ("example.test", "dns: example.test has no A records"),
        ] {
            assert_eq!(error(&check(name, "A", &[], dns)).await.unwrap(), expected);
        }
        assert_eq!(
            error(&check("broken.example.test", "A", &[], dns))
                .await
                .unwrap(),
            "dns: the server answered Server Failure"
        );

        // Nobody answers at that address
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let check = check("example.test", "A", &[], silent.local_addr().unwrap());
        let (res, _) = run_dns_check(&policy(), &check).await;
        assert_eq!(res.error.unwrap(), "timeout after 1000 ms (dns)");
        assert_eq!(res.evidence, "dns_probe");
    }

    #[tokio::test]
    async fn the_policy_decides_on_the_name_and_the_server_but_not_on_the_answers() {
        let dns = server(example).await;
        let loopback_blocked = SsrfPolicy::new(SsrfConfig::default()).unwrap();
        let (res, _) =
            run_dns_check(&loopback_blocked, &check("example.test", "MX", &[], dns)).await;
        assert_eq!(res.evidence, "ssrf_validation", "{:?}", res.error);

        let names = SsrfPolicy::new(SsrfConfig {
            allow_loopback: true,
            allowed_hostnames: vec!["other.test".to_string()],
            ..Default::default()
        })
        .unwrap();
        let (res, _) = run_dns_check(&names, &check("example.test", "MX", &[], dns)).await;
        assert_eq!(res.evidence, "ssrf_validation", "{:?}", res.error);

        // Until 2026-12-23 the check resolved the name first and refused private answers,
        // although it never connects to them.
        let private = server(|name, _| found(vec![a(name, "10.0.0.7")])).await;
        let internal = check("intranet.example.test", "A", &["10.0.0.0/8"], private);
        assert_eq!(error(&internal).await, None);
    }

    #[test]
    fn options_that_make_no_sense_are_refused() {
        let new = |record_type: &str, expected: &str, server: Option<&str>| {
            DnsCheck::new(
                "example.test",
                record_type,
                &[expected.to_string()],
                server,
                false,
                1000,
            )
            .map(|_| ())
            .map_err(|e| e.split(' ').take(2).collect::<Vec<_>>().join(" "))
        };
        assert_eq!(new("A", "192.0.2.0/24", Some("192.0.2.53")), Ok(()));
        assert_eq!(
            new("AAAA", "2001:db8::1", Some("[2001:db8::53]:5353")),
            Ok(())
        );
        assert_eq!(new("ANY", "x", None).unwrap_err(), "record_type \"ANY\"");
        assert_eq!(
            new("A", "example.test", None).unwrap_err(),
            "expected_answers: \"example.test\""
        );
        assert_eq!(new("TXT", "", None).unwrap_err(), "expected_answers must");
        assert_eq!(
            new("NS", "ns", Some("dns.test")).unwrap_err(),
            "dns_server \"dns.test\""
        );
        let long = "a".repeat(64) + ".test";
        assert!(DnsCheck::new(&long, "A", &[], None, false, 1000).is_err());
    }

    /// The key of the signed zone `test.`.
    struct Key(DnssecSigner);

    impl Key {
        fn new() -> Self {
            let der = Ed25519SigningKey::generate_pkcs8().unwrap();
            let key = Ed25519SigningKey::from_pkcs8(&der).unwrap();
            let public = DNSKEY::from_key(&key.to_public_key().unwrap());
            let valid = Duration::from_secs(3600);
            Self(DnssecSigner::new(
                public,
                Box::new(key),
                name("test."),
                valid,
            ))
        }

        fn anchors(&self) -> Arc<TrustAnchors> {
            let mut anchors = TrustAnchors::empty();
            anchors.insert_with_name(self.0.dnskey().public_key(), name("test.").into());
            Arc::new(anchors)
        }

        /// The record and its signature.
        fn signed(&self, record: Record) -> Vec<Record> {
            let mut set = RecordSet::new(record.name.clone(), record.record_type(), 0);
            set.set_records(vec![record.clone()]);
            let hour_ago = std::time::SystemTime::now() - Duration::from_secs(600);
            let signature =
                RRSIG::from_rrset(&set, DNSClass::IN, hour_ago.into(), &self.0).unwrap();
            let signature = RData::DNSSEC(DNSSECRData::RRSIG(signature));
            vec![
                record.clone(),
                Record::from_rdata(record.name, 60, signature),
            ]
        }

        /// `test.` is signed and `plain.test.`, inside it, is not.
        fn zone(&self, owner: &str, record_type: RecordType) -> Reply {
            let dnssec = |data| RData::DNSSEC(data);
            match (owner, record_type) {
                ("test.", RecordType::DNSKEY) => found(self.signed(record(
                    owner,
                    dnssec(DNSSECRData::DNSKEY(self.0.dnskey().clone())),
                ))),
                ("www.test.", RecordType::A) => found(self.signed(a(owner, "192.0.2.10"))),
                ("bare.test.", RecordType::A) => found(vec![a(owner, "192.0.2.10")]),
                // The signature of another address
                ("forged.test.", RecordType::A) => {
                    let mut records = self.signed(a(owner, "192.0.2.10"));
                    records[0] = a(owner, "198.51.100.66");
                    found(records)
                }
                ("www.plain.test.", RecordType::A) => found(vec![a(owner, "192.0.2.20")]),
                ("test." | "plain.test.", RecordType::NS) => found(vec![record(
                    owner,
                    RData::NS(NS("ns.test.".parse().unwrap())),
                )]),
                ("www.plain.test.", _) => (ResponseCode::NoError, vec![], vec![soa("plain.test.")]),
                // Signed proof of what the name has. NS without DS: a zone without signatures
                _ => {
                    let types = match owner {
                        "plain.test." => [RecordType::NS],
                        _ => [RecordType::A],
                    };
                    let denial = NSEC::new_cover_self(name("zz.test."), types);
                    let mut proof = self.signed(soa("test."));
                    proof.extend(self.signed(record(owner, dnssec(DNSSECRData::NSEC(denial)))));
                    (ResponseCode::NoError, vec![], proof)
                }
            }
        }
    }

    #[tokio::test]
    async fn dnssec_accepts_only_answers_with_a_valid_signature() {
        let key = Key::new();
        let anchors = key.anchors();
        let dns = server(move |name, record_type| key.zone(name, record_type)).await;
        for (name, expected) in [
            ("www.test", None),
            (
                "forged.test",
                Some(
                    "dnssec: forged.test: the signature is not valid, or the server leaves it out",
                ),
            ),
            (
                "bare.test",
                Some("dnssec: bare.test: the signature is not valid, or the server leaves it out"),
            ),
            (
                "www.plain.test",
                Some("dnssec: www.plain.test: the zone is not signed"),
            ),
        ] {
            let mut check = check(name, "A", &[], dns);
            check.dnssec = true;
            let (res, _) = run(&policy(), &check, Some(anchors.clone())).await;
            assert_eq!(res.error.as_deref(), expected, "{name}");
        }
        // The same answers without asking for signatures
        assert_eq!(error(&check("forged.test", "A", &[], dns)).await, None);
    }
}
