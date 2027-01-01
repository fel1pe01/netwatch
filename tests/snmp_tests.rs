use async_snmp::agent::Agent;
use async_snmp::handler::{
    BoxFuture, GetNextResult, GetResult, HandlerError, HandlerResult, MibHandler, OidTable,
    RequestContext,
};
use async_snmp::{oid, Oid, Value, VarBind};
use netwatch::snmp::{
    Hardware, Lldp, LldpNeighbor, SnmpCollector, SnmpCredentials, SnmpSecurityLevel, SnmpTarget,
    SnmpVersion, VlanInfo,
};
use netwatch::snmp_jobs::{register_snmp_jobs, spawn_trap_directed_polls, SnmpPoller};
use netwatch::snmp_store;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

/// Static MIB served by the in-process mock device.
struct StaticMib(OidTable<Value>);

impl MibHandler for StaticMib {
    fn get<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        oid: &'a Oid,
    ) -> BoxFuture<'a, HandlerResult<GetResult>> {
        Box::pin(async move {
            Ok(self
                .0
                .get(oid)
                .cloned()
                .map(GetResult::Value)
                .unwrap_or(GetResult::NoSuchObject))
        })
    }

    fn get_next<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        oid: &'a Oid,
    ) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
        Box::pin(async move {
            Ok(self
                .0
                .get_next(oid)
                .map(|(o, v)| GetNextResult::Value(VarBind::new(o.clone(), v.clone())))
                .unwrap_or(GetNextResult::EndOfMibView))
        })
    }
}

/// A device that has `mib` and fails when it is asked for anything under the prefixes.
struct FailingMib {
    mib: StaticMib,
    fails: Vec<Oid>,
}

impl FailingMib {
    fn check(&self, oid: &Oid) -> HandlerResult<()> {
        match self.fails.iter().any(|prefix| oid.starts_with(prefix)) {
            true => Err(HandlerError::new("busy")),
            false => Ok(()),
        }
    }
}

impl MibHandler for FailingMib {
    fn get<'a>(
        &'a self,
        ctx: &'a RequestContext,
        oid: &'a Oid,
    ) -> BoxFuture<'a, HandlerResult<GetResult>> {
        Box::pin(async move {
            self.check(oid)?;
            self.mib.get(ctx, oid).await
        })
    }

    fn get_next<'a>(
        &'a self,
        ctx: &'a RequestContext,
        oid: &'a Oid,
    ) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
        Box::pin(async move {
            self.check(oid)?;
            self.mib.get_next(ctx, oid).await
        })
    }
}

fn text(s: &str) -> Value {
    Value::OctetString(s.as_bytes().to_vec().into())
}

fn column_oid(entry: &[u32], col: u32, idx: u32) -> Oid {
    let mut arcs = entry.to_vec();
    arcs.push(col);
    arcs.push(idx);
    Oid::from(arcs.as_slice())
}

// ifTable entry (1.3.6.1.2.1.2.2.1) and ifXTable entry (1.3.6.1.2.1.31.1.1.1)
const IF_ENTRY: [u32; 9] = [1, 3, 6, 1, 2, 1, 2, 2, 1];
const IFX_ENTRY: [u32; 10] = [1, 3, 6, 1, 2, 1, 31, 1, 1, 1];

/// Two interfaces with non-contiguous indices (2 and 7); index 7 has HC counters.
fn device_mib(extra_interfaces: u32) -> OidTable<Value> {
    let mut t = OidTable::new();
    t.insert(oid!(1, 3, 6, 1, 2, 1, 1, 1, 0), text("Mock Router 1.0"));
    t.insert(
        oid!(1, 3, 6, 1, 2, 1, 1, 2, 0),
        Value::ObjectIdentifier(oid!(1, 3, 6, 1, 4, 1, 99999, 1)),
    );
    t.insert(oid!(1, 3, 6, 1, 2, 1, 1, 3, 0), Value::TimeTicks(123_456));
    t.insert(oid!(1, 3, 6, 1, 2, 1, 1, 5, 0), text("core-sw-1"));
    t.insert(oid!(1, 3, 6, 1, 2, 1, 1, 6, 0), text("rack 4\u{7}"));
    t.insert(oid!(1, 3, 6, 1, 2, 1, 1, 7, 0), Value::Integer(72));

    // HOST-RESOURCES-MIB: two CPUs (20% / 40%), RAM and a disk row
    t.insert(
        oid!(1, 3, 6, 1, 2, 1, 25, 3, 3, 1, 2, 196608),
        Value::Integer(20),
    );
    t.insert(
        oid!(1, 3, 6, 1, 2, 1, 25, 3, 3, 1, 2, 196609),
        Value::Integer(40),
    );
    let storage = |col: u32, idx: u32| column_oid(&[1, 3, 6, 1, 2, 1, 25, 2, 3, 1], col, idx);
    t.insert(
        storage(2, 1),
        Value::ObjectIdentifier(oid!(1, 3, 6, 1, 2, 1, 25, 2, 1, 2)),
    );
    t.insert(storage(4, 1), Value::Integer(1024));
    t.insert(storage(5, 1), Value::Integer(1000));
    t.insert(storage(6, 1), Value::Integer(250));
    t.insert(
        storage(2, 2),
        Value::ObjectIdentifier(oid!(1, 3, 6, 1, 2, 1, 25, 2, 1, 4)),
    );
    t.insert(storage(4, 2), Value::Integer(4096));
    t.insert(storage(5, 2), Value::Integer(999_999));
    t.insert(storage(6, 2), Value::Integer(1));

    let mut add_if = |idx: u32, descr: &str, oper: i32, in32: u32, hc: Option<u64>| {
        let ent = |c: u32| column_oid(&IF_ENTRY, c, idx);
        t.insert(ent(2), text(descr));
        t.insert(ent(3), Value::Integer(6));
        t.insert(ent(4), Value::Integer(1500));
        t.insert(ent(5), Value::Gauge32(1_000_000_000));
        t.insert(ent(7), Value::Integer(1));
        t.insert(ent(8), Value::Integer(oper));
        t.insert(ent(10), Value::Counter32(in32));
        t.insert(ent(16), Value::Counter32(in32 / 2));
        t.insert(ent(14), Value::Counter32(3));
        t.insert(ent(20), Value::Counter32(1));
        let ifx = |c: u32| column_oid(&IFX_ENTRY, c, idx);
        match idx {
            0..100 => t.insert(ifx(1), text(&format!("Gi0/{idx}"))),
            // Some devices leave the name empty, and others do not have it
            _ if idx.is_multiple_of(2) => t.insert(ifx(1), text("")),
            _ => {}
        }
        if let Some(hc) = hc {
            t.insert(ifx(6), Value::Counter64(hc));
            t.insert(ifx(10), Value::Counter64(hc / 2));
            t.insert(ifx(15), Value::Gauge32(1000));
        }
    };
    add_if(2, "GigabitEthernet0/2", 1, 1_000, None);
    add_if(7, "GigabitEthernet0/7", 2, 5, Some(9_000_000_000_000));
    for i in 0..extra_interfaces {
        add_if(100 + i, &format!("Vlan{}", 100 + i), 1, 0, None);
    }
    t
}

async fn spawn_device(
    community: &str,
    extra_interfaces: u32,
) -> (u16, tokio_util::sync::CancellationToken) {
    let agent = Agent::builder()
        .bind("127.0.0.1:0")
        .community(community.as_bytes())
        .handler(
            oid!(1, 3, 6, 1, 2, 1),
            Arc::new(StaticMib(device_mib(extra_interfaces))),
        )
        .allow_all_access()
        .build()
        .await
        .unwrap();
    let port = agent.local_addr().port();
    let token = agent.cancellation_token();
    tokio::spawn(async move {
        let _ = agent.run().await;
    });
    (port, token)
}

/// An 802.1Q bridge: bridge ports 1 and 2 are ifIndex 2 and 7; VLAN 10 "users" leaves untagged
/// on port 1 and tagged on port 2, VLAN 20 "voice" only tagged on port 2. Port 1 has PVID 10,
/// port 2 PVID 20. Rows with VLAN ids outside 1-4094 must be ignored.
fn with_q_bridge(mut t: OidTable<Value>) -> OidTable<Value> {
    let bytes = |b: &[u8]| Value::OctetString(b.to_vec().into());
    let q = |arcs: &[u32]| {
        let mut oid = vec![1, 3, 6, 1, 2, 1, 17, 7, 1, 4];
        oid.extend_from_slice(arcs);
        Oid::from(oid.as_slice())
    };
    // dot1dBasePortIfIndex
    t.insert(oid!(1, 3, 6, 1, 2, 1, 17, 1, 4, 1, 2, 1), Value::Integer(2));
    t.insert(oid!(1, 3, 6, 1, 2, 1, 17, 1, 4, 1, 2, 2), Value::Integer(7));
    // dot1qVlanStaticName / EgressPorts / UntaggedPorts
    t.insert(q(&[3, 1, 1, 10]), text("users"));
    t.insert(q(&[3, 1, 1, 20]), text("voice"));
    t.insert(q(&[3, 1, 1, 4095]), text("reserved"));
    t.insert(q(&[3, 1, 2, 10]), bytes(&[0xc0]));
    t.insert(q(&[3, 1, 2, 20]), bytes(&[0x40]));
    t.insert(q(&[3, 1, 4, 10]), bytes(&[0x80]));
    t.insert(q(&[3, 1, 4, 20]), bytes(&[0x00]));
    // dot1qPvid per bridge port; port 3 has no ifIndex mapping
    t.insert(q(&[5, 1, 1, 1]), Value::Gauge32(10));
    t.insert(q(&[5, 1, 1, 2]), Value::Gauge32(20));
    t.insert(q(&[5, 1, 1, 3]), Value::Gauge32(30));
    t
}

#[tokio::test]
async fn vlans_and_port_vlan_ids_come_from_q_bridge_mib() {
    let (port, stop) = spawn_agent(
        "public",
        vec![(oid!(1, 3, 6, 1, 2, 1), with_q_bridge(device_mib(0)))],
    )
    .await;
    let poll = SnmpCollector::default()
        .poll(&target(port, "public"))
        .await
        .unwrap();
    stop.cancel();
    let vlan = |id: u16, name: &str, egress: Vec<u32>, untagged: Vec<u32>| VlanInfo {
        vlan_id: id,
        name: name.to_string(),
        egress_if_indexes: egress,
        untagged_if_indexes: untagged,
    };
    assert_eq!(
        poll.vlans.unwrap(),
        [
            vlan(10, "users", vec![2, 7], vec![2]),
            vlan(20, "voice", vec![7], vec![]),
        ]
    );
    let pvids: Vec<(u32, Option<u16>)> = poll
        .interfaces
        .iter()
        .map(|i| (i.if_index, i.pvid))
        .collect();
    assert_eq!(pvids, vec![(2, Some(10)), (7, Some(20))]);
}

/// LLDP-MIB of a switch: an access point on port 1, which is Gi0/2, a server on port 2, whose
/// name matches no interface, and a phone on a port without data.
fn lldp_mib() -> OidTable<Value> {
    let bytes = |b: &[u8]| Value::OctetString(b.to_vec().into());
    let oid = |arcs: &[u32]| {
        let mut oid = vec![1, 0, 8802, 1, 1, 2, 1];
        oid.extend_from_slice(arcs);
        Oid::from(oid.as_slice())
    };
    let mut t = OidTable::new();
    t.insert(oid(&[3, 1, 0]), Value::Integer(4));
    t.insert(oid(&[3, 2, 0]), bytes(&[0xaa, 0, 0, 0, 0, 1]));
    for (port, subtype, id, descr) in [
        (1, 5, "Gi0/2", "uplink"),
        (2, 7, "2", "Port 2"),
        (7, 5, "Gi0/7", ""),
    ] {
        t.insert(oid(&[3, 7, 1, 2, port]), Value::Integer(subtype));
        t.insert(oid(&[3, 7, 1, 3, port]), text(id));
        t.insert(oid(&[3, 7, 1, 4, port]), text(descr));
    }
    let mut remote = |mark: u32, port: u32, index: u32, columns: [(u32, Value); 7]| {
        for (column, value) in columns {
            t.insert(oid(&[4, 1, 1, column, mark, port, index]), value);
        }
    };
    let access_point = |name: &str| {
        [
            (4, Value::Integer(4)),
            (5, bytes(&[0xbb, 0, 0, 0, 0, 2])),
            (6, Value::Integer(3)),
            (7, bytes(&[0xbb, 0, 0, 0, 0, 3])),
            (8, text("eth0")),
            (9, text(name)),
            (10, text("AP\u{7} 1.0")),
        ]
    };
    // The same row under two time marks: the last one counts
    remote(0, 1, 1, access_point("ap-old"));
    remote(900, 1, 1, access_point("ap-1"));
    remote(
        50,
        2,
        4,
        [
            (4, Value::Integer(5)),
            (5, bytes(&[1, 10, 0, 0, 9])),
            (6, Value::Integer(7)),
            (7, bytes(&[0, 255])),
            (8, text("")),
            (9, text("")),
            (10, text("")),
        ],
    );
    t
}

#[tokio::test]
async fn lldp_says_who_is_at_the_other_end_of_each_port() {
    let (port, stop) = spawn_agent(
        "public",
        vec![
            (oid!(1, 3, 6, 1, 2, 1), device_mib(0)),
            (oid!(1, 0, 8802, 1, 1, 2), lldp_mib()),
        ],
    )
    .await;
    let target = target(port, "public");
    let poll = SnmpCollector::default().poll(&target).await.unwrap();
    stop.cancel();
    let lldp = poll.lldp.clone().unwrap();
    let expected = Lldp {
        observed_at: lldp.observed_at,
        chassis_id: Some("aa:00:00:00:00:01".to_string()),
        neighbors: vec![
            LldpNeighbor {
                local_port_num: 1,
                remote_index: 1,
                local_if_index: Some(2),
                local_port: "uplink".to_string(),
                chassis_id: "bb:00:00:00:00:02".to_string(),
                port_id: "bb:00:00:00:00:03".to_string(),
                port_descr: Some("eth0".to_string()),
                sys_name: Some("ap-1".to_string()),
                sys_descr: Some("AP 1.0".to_string()),
            },
            LldpNeighbor {
                // Its number is the ifIndex of an interface, which proves nothing
                local_port_num: 2,
                remote_index: 4,
                local_if_index: None,
                local_port: "Port 2".to_string(),
                chassis_id: "10.0.0.9".to_string(),
                port_id: "00:ff".to_string(),
                port_descr: None,
                sys_name: None,
                sys_descr: None,
            },
        ],
    };
    assert_eq!(lldp, expected);

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("t.sqlite");
    let storage = netwatch::storage::Storage::connect(path.to_str().unwrap())
        .await
        .unwrap();
    let store = |poll| {
        let (pool, target) = (&storage.pool, &target);
        async move {
            let now = chrono::Utc::now();
            snmp_store::record_success(pool, target, "127.0.0.1:161", poll, &[], now)
                .await
                .unwrap();
            snmp_store::list_lldp_neighbors(pool, Some("mock"), 10, 0)
                .await
                .unwrap()
        }
    };
    let (rows, total) = store(&poll).await;
    assert_eq!((rows.len(), total), (2, 2));
    assert_eq!(rows[0].sys_name.as_deref(), Some("ap-1"));
    assert_eq!(rows[1].local_if_index, None);
    // Unplugged
    let mut alone = poll.clone();
    alone.lldp.as_mut().unwrap().neighbors.clear();
    assert_eq!(store(&alone).await.1, 0);
}

/// What a device does not answer about once is not what it does not have.
#[tokio::test]
async fn what_cannot_be_read_stays_as_it_was_stored() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("t.sqlite");
    let storage = netwatch::storage::Storage::connect(path.to_str().unwrap())
        .await
        .unwrap();
    // Each poll is the first one of a process, which remembers nothing
    let poll_and_store = |port: u16| {
        let pool = &storage.pool;
        async move {
            let target = target(port, "public");
            let poll = SnmpCollector::default().poll(&target).await.unwrap();
            let interfaces: Vec<_> = poll
                .interfaces
                .iter()
                .map(|metrics| snmp_store::InterfaceSample {
                    metrics: metrics.clone(),
                    in_bps: None,
                    out_bps: None,
                })
                .collect();
            let now = chrono::Utc::now();
            snmp_store::record_success(pool, &target, "127.0.0.1:161", &poll, &interfaces, now)
                .await
                .unwrap();
            poll
        }
    };
    let known = || async {
        let device: (Option<String>, Option<String>) = sqlx::query_as(
            "SELECT model, lldp_chassis_id FROM snmp_devices WHERE target_id = 'mock'",
        )
        .fetch_one(&storage.pool)
        .await
        .unwrap();
        let (neighbors, _) = snmp_store::list_lldp_neighbors(&storage.pool, None, 10, 0)
            .await
            .unwrap();
        let seen: Vec<_> = neighbors
            .into_iter()
            .map(|n| (n.chassis_id, n.observed_at))
            .collect();
        let vlans: Vec<_> = snmp_store::list_vlans(&storage.pool)
            .await
            .unwrap()
            .into_iter()
            .map(|v| (v.vlan_id, v.pvid_if_indexes, v.observed_at))
            .collect();
        (device, seen, vlans)
    };

    let mib = with_q_bridge(with_entity_mib(device_mib(0)));
    let (port, stop) = spawn_agent(
        "public",
        vec![
            (oid!(1, 3, 6, 1, 2, 1), mib),
            (oid!(1, 0, 8802, 1, 1, 2), lldp_mib()),
        ],
    )
    .await;
    poll_and_store(port).await;
    stop.cancel();
    let before = known().await;
    assert_eq!(before.0 .0.as_deref(), Some("C9300-48P"));
    assert_eq!(before.0 .1.as_deref(), Some("aa:00:00:00:00:01"));
    assert_eq!((before.1.len(), before.2.len()), (2, 2));
    assert_eq!(before.2[0].1, [2]);

    let failing = |mib, fails| -> Arc<dyn MibHandler> {
        Arc::new(FailingMib {
            mib: StaticMib(mib),
            fails,
        })
    };
    let entity_and_q_bridge = vec![oid!(1, 3, 6, 1, 2, 1, 47), oid!(1, 3, 6, 1, 2, 1, 17, 7)];
    let lldp = oid!(1, 0, 8802, 1, 1, 2);
    let (port, stop) = spawn_handlers(
        "public",
        vec![
            (
                oid!(1, 3, 6, 1, 2, 1),
                failing(device_mib(0), entity_and_q_bridge),
            ),
            (lldp.clone(), failing(OidTable::new(), vec![lldp])),
        ],
    )
    .await;
    let poll = poll_and_store(port).await;
    stop.cancel();
    assert_eq!(poll.system.sys_name.as_deref(), Some("core-sw-1"));
    assert_eq!((poll.hardware, poll.lldp), (None, None));
    assert_eq!(poll.vlans, None);
    assert_eq!(known().await, before);

    // Another device that answers and has none of it is something else
    let (port, stop) = spawn_device("public", 0).await;
    poll_and_store(port).await;
    stop.cancel();
    assert_eq!(known().await, ((None, None), vec![], vec![]));
}

/// UCD-SNMP-MIB (net-snmp) memory (KiB) and CPU objects.
fn ucd_mib() -> OidTable<Value> {
    let mut t = OidTable::new();
    for (arcs, value) in [
        ([4, 5], 2_000_000), // memTotalReal
        ([4, 6], 500_000),   // memAvailReal
        ([4, 14], 100_000),  // memBuffer
        ([4, 15], 400_000),  // memCached
        ([11, 11], 85),      // ssCpuIdle
    ] {
        let oid = Oid::from(&[1, 3, 6, 1, 4, 1, 2021, arcs[0], arcs[1], 0][..]);
        t.insert(oid, Value::Integer(value));
    }
    t
}

fn without_host_resources(mut t: OidTable<Value>) -> OidTable<Value> {
    let hr = oid!(1, 3, 6, 1, 2, 1, 25);
    let rows: Vec<Oid> = t
        .iter()
        .filter(|(o, _)| o.starts_with(&hr))
        .map(|(o, _)| o.clone())
        .collect();
    for o in rows {
        t.remove(&o);
    }
    t
}

/// Mock device serving each table under its own prefix.
async fn spawn_agent(
    community: &str,
    mibs: Vec<(Oid, OidTable<Value>)>,
) -> (u16, tokio_util::sync::CancellationToken) {
    let handler = |mib| -> Arc<dyn MibHandler> { Arc::new(StaticMib(mib)) };
    let handlers = mibs
        .into_iter()
        .map(|(prefix, mib)| (prefix, handler(mib)))
        .collect();
    spawn_handlers(community, handlers).await
}

async fn spawn_handlers(
    community: &str,
    handlers: Vec<(Oid, Arc<dyn MibHandler>)>,
) -> (u16, tokio_util::sync::CancellationToken) {
    let mut builder = Agent::builder()
        .bind("127.0.0.1:0")
        .community(community.as_bytes());
    for (prefix, handler) in handlers {
        builder = builder.handler(prefix, handler);
    }
    let agent = builder.allow_all_access().build().await.unwrap();
    let port = agent.local_addr().port();
    let token = agent.cancellation_token();
    tokio::spawn(async move {
        let _ = agent.run().await;
    });
    (port, token)
}

/// A stack: a unit without data of its own, a module and the first chassis (ENTITY-MIB).
fn with_entity_mib(mut t: OidTable<Value>) -> OidTable<Value> {
    const ENTITY: [u32; 11] = [1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1];
    let rows = [
        (1, 11, "", "", ""),
        (1000, 9, "PWR-C1", "ART123", ""),
        (1001, 3, "C9300-48P ", "FOC123", "17.9.4"),
        (2001, 3, "C9300-24T", "FOC456", "17.9.4"),
    ];
    for (index, class, model, serial, software) in rows {
        t.insert(column_oid(&ENTITY, 5, index), Value::Integer(class));
        t.insert(column_oid(&ENTITY, 10, index), text(software));
        t.insert(column_oid(&ENTITY, 11, index), text(serial));
        t.insert(column_oid(&ENTITY, 13, index), text(model));
    }
    t
}

#[tokio::test]
async fn the_model_comes_from_the_first_chassis_of_entity_mib() {
    let mib = with_entity_mib(device_mib(0));
    let (port, stop) = spawn_agent("public", vec![(oid!(1, 3, 6, 1, 2, 1), mib)]).await;
    let collector = SnmpCollector::default();
    let poll = collector.poll(&target(port, "public")).await.unwrap();
    let again = collector.poll(&target(port, "public")).await.unwrap();
    stop.cancel();
    let expected = Hardware {
        model: Some("C9300-48P".to_string()),
        serial_number: Some("FOC123".to_string()),
        software_version: Some("17.9.4".to_string()),
    };
    assert_eq!(poll.hardware.as_ref(), Some(&expected));
    assert_eq!(again.hardware.as_ref(), Some(&expected));
}

#[tokio::test]
async fn ucd_snmp_mib_fills_in_what_host_resources_lacks() {
    // net-snmp style device: no HOST-RESOURCES-MIB rows, UCD-SNMP-MIB instead
    let (port, stop) = spawn_agent(
        "public",
        vec![
            (
                oid!(1, 3, 6, 1, 2, 1),
                without_host_resources(device_mib(0)),
            ),
            (oid!(1, 3, 6, 1, 4, 1, 2021), ucd_mib()),
        ],
    )
    .await;
    let poll = SnmpCollector::default()
        .poll(&target(port, "public"))
        .await
        .unwrap();
    stop.cancel();
    assert_eq!(poll.host.cpu_load_percent, Some(15.0));
    assert_eq!(poll.host.memory_total_bytes, Some(2_000_000 * 1024));
    // used = total - free - buffers - cache
    assert_eq!(poll.host.memory_used_bytes, Some(1_000_000 * 1024));

    // HOST-RESOURCES-MIB wins when the device has both
    let (port, stop) = spawn_agent(
        "public",
        vec![
            (oid!(1, 3, 6, 1, 2, 1), device_mib(0)),
            (oid!(1, 3, 6, 1, 4, 1, 2021), ucd_mib()),
        ],
    )
    .await;
    let poll = SnmpCollector::default()
        .poll(&target(port, "public"))
        .await
        .unwrap();
    stop.cancel();
    assert_eq!(poll.host.cpu_load_percent, Some(30.0));
    assert_eq!(poll.host.memory_total_bytes, Some(1_024_000));

    // Neither MIB: no numbers rather than zeros
    let (port, stop) = spawn_agent(
        "public",
        vec![(
            oid!(1, 3, 6, 1, 2, 1),
            without_host_resources(device_mib(0)),
        )],
    )
    .await;
    let poll = SnmpCollector::default()
        .poll(&target(port, "public"))
        .await
        .unwrap();
    stop.cancel();
    assert_eq!(poll.host, netwatch::snmp::HostResources::default());
}

async fn spawn_v3_device() -> (u16, tokio_util::sync::CancellationToken) {
    use async_snmp::{AuthProtocol, AuthoritativeEngine, PrivProtocol};
    let engine = AuthoritativeEngine::install(b"mock-engine".to_vec(), |_| {
        Ok::<(), std::convert::Infallible>(())
    })
    .unwrap();
    let agent = Agent::builder()
        .bind("127.0.0.1:0")
        .authoritative_engine(engine)
        .usm_user("monitor", |u| {
            u.auth_priv(
                AuthProtocol::Sha256,
                b"monitorauth123",
                PrivProtocol::Aes128,
                b"monitorpriv123",
            )
        })
        .unwrap()
        .usm_user("authonly", |u| {
            u.auth(AuthProtocol::Sha256, b"authonlypass123")
        })
        .unwrap()
        .usm_user("open", Ok)
        .unwrap()
        .handler(oid!(1, 3, 6, 1, 2, 1), Arc::new(StaticMib(device_mib(0))))
        .allow_all_access()
        .build()
        .await
        .unwrap();
    let port = agent.local_addr().port();
    let token = agent.cancellation_token();
    tokio::spawn(async move {
        let _ = agent.run().await;
    });
    (port, token)
}

fn v3_target(port: u16, priv_password: &str) -> SnmpTarget {
    let mut t = target(port, "unused");
    t.credentials = SnmpCredentials {
        version: SnmpVersion::V3,
        security_level: SnmpSecurityLevel::AuthPriv,
        community: None,
        username: Some("monitor".to_string()),
        auth_protocol: Some("SHA256".to_string()),
        auth_password: Some("monitorauth123".to_string()),
        priv_protocol: Some("AES128".to_string()),
        priv_password: Some(priv_password.to_string()),
    };
    t.timeout_ms = 2000;
    t
}

#[tokio::test]
async fn snmpv3_auth_priv_works_and_wrong_secret_fails() {
    let (port, stop) = spawn_v3_device().await;
    let collector = SnmpCollector::default();
    let poll = collector
        .poll(&v3_target(port, "monitorpriv123"))
        .await
        .unwrap();
    assert_eq!(poll.system.sys_name.as_deref(), Some("core-sw-1"));
    assert_eq!(poll.interfaces.len(), 2);
    assert!(collector
        .poll(&v3_target(port, "wrong-priv-pass"))
        .await
        .is_err());
    stop.cancel();
}

#[tokio::test]
async fn v1_and_weaker_v3_security_levels_are_supported() {
    let collector = SnmpCollector::default();

    // SNMPv1 against an agent that answers v1 and v2c on the same community
    let (port, stop) = spawn_device("v1community", 0).await;
    let mut t = target(port, "v1community");
    t.credentials.version = SnmpVersion::V1;
    let poll = collector.poll(&t).await.unwrap();
    assert_eq!(poll.system.sys_name.as_deref(), Some("core-sw-1"));
    stop.cancel();

    let (port, stop) = spawn_v3_device().await;
    let mut t = v3_target(port, "");
    t.credentials.username = Some("authonly".to_string());
    t.credentials.auth_password = Some("authonlypass123".to_string());
    t.credentials.priv_password = None;
    t.credentials.security_level = SnmpSecurityLevel::AuthNoPriv;
    assert!(collector.poll(&t).await.is_ok());
    t.credentials.auth_password = Some("wrong-auth-pass".to_string());
    assert!(collector.poll(&t).await.is_err());

    let mut t = v3_target(port, "");
    t.credentials.username = Some("open".to_string());
    t.credentials.auth_password = None;
    t.credentials.priv_password = None;
    t.credentials.security_level = SnmpSecurityLevel::NoAuthNoPriv;
    assert!(collector.poll(&t).await.is_ok());
    stop.cancel();
}

#[tokio::test]
async fn pacing_slows_a_poll_down() {
    let (port, stop) = spawn_device("public", 0).await;
    let mut t = target(port, "public");
    t.max_requests_per_second = Some(200); // ~5 ms between operations
    let start = std::time::Instant::now();
    SnmpCollector::default().poll(&t).await.unwrap();
    // A poll performs dozens of operations; unpaced it takes only a few milliseconds
    assert!(start.elapsed() >= std::time::Duration::from_millis(150));
    stop.cancel();
}

fn target(port: u16, community: &str) -> SnmpTarget {
    SnmpTarget {
        id: "mock".to_string(),
        address: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port,
        credentials: SnmpCredentials {
            version: SnmpVersion::V2c,
            security_level: SnmpSecurityLevel::default(),
            community: Some(community.to_string()),
            username: None,
            auth_protocol: None,
            auth_password: None,
            priv_protocol: None,
            priv_password: None,
        },
        timeout_ms: 1000,
        retries: 0,
        max_requests_per_second: None,
        site: None,
        device_type: None,
        tags: Vec::new(),
    }
}

#[tokio::test]
async fn polls_system_and_interfaces_from_a_device() {
    let (port, stop) = spawn_device("s3cret", 0).await;
    let poll = SnmpCollector::default()
        .poll(&target(port, "s3cret"))
        .await
        .unwrap();
    stop.cancel();

    assert_eq!(poll.system.sys_descr, "Mock Router 1.0");
    assert_eq!(poll.system.sys_object_id, "1.3.6.1.4.1.99999.1");
    assert_eq!(poll.system.sys_up_time, 123_456);
    assert_eq!(poll.system.sys_name.as_deref(), Some("core-sw-1"));
    // control characters from the device are stripped
    assert_eq!(poll.system.sys_location.as_deref(), Some("rack 4"));
    assert_eq!(poll.system.sys_services, 72);
    assert!(!poll.interfaces_truncated);
    assert_eq!(poll.host.cpu_load_percent, Some(30.0));
    // RAM row only (the disk row must not be picked up): 1000 units of 1024 bytes
    assert_eq!(poll.host.memory_total_bytes, Some(1_024_000));
    assert_eq!(poll.host.memory_used_bytes, Some(256_000));

    // Indices are discovered by walking, not assumed contiguous
    let idx: Vec<u32> = poll.interfaces.iter().map(|i| i.if_index).collect();
    assert_eq!(idx, vec![2, 7]);

    let a = &poll.interfaces[0];
    assert_eq!(a.if_descr, "GigabitEthernet0/2");
    assert_eq!(a.if_name, "Gi0/2");
    assert_eq!((a.if_oper_status, a.if_admin_status), (1, 1));
    assert_eq!(a.if_speed, 1_000_000_000);
    assert_eq!((a.if_in_octets, a.counter_bits), (1_000, 32));
    assert_eq!(a.if_out_octets, 500);
    assert_eq!(a.if_in_errors, 3);

    // No ENTITY-MIB nor LLDP-MIB, and not an 802.1Q bridge
    assert_eq!(poll.hardware, Some(Hardware::default()));
    let lldp = poll.lldp.unwrap();
    assert_eq!((lldp.chassis_id, lldp.neighbors.len()), (None, 0));
    assert_eq!(poll.vlans, Some(Vec::new()));
    assert_eq!(a.pvid, None);

    let b = &poll.interfaces[1];
    assert_eq!(b.if_oper_status, 2);
    // 64-bit counters win when the device provides them
    assert_eq!((b.if_in_octets, b.counter_bits), (9_000_000_000_000, 64));
    assert_eq!(b.if_high_speed, Some(1000));
}

#[tokio::test]
async fn wrong_community_fails_instead_of_returning_data() {
    let (port, stop) = spawn_device("right", 0).await;
    let result = SnmpCollector::default().poll(&target(port, "wrong")).await;
    stop.cancel();
    assert!(result.is_err());
}

#[tokio::test]
async fn unreachable_device_times_out() {
    // Nothing listens on this port
    let result = SnmpCollector::default().poll(&target(9, "public")).await;
    assert!(result.is_err());
}

#[tokio::test]
async fn interface_count_is_bounded() {
    let (port, stop) = spawn_device("public", 20).await;
    let poll = SnmpCollector::default()
        .with_max_interfaces(5)
        .poll(&target(port, "public"))
        .await
        .unwrap();
    stop.cancel();
    let names: Vec<_> = poll.interfaces.iter().map(|i| i.if_name.as_str()).collect();
    assert_eq!(names, ["Gi0/2", "Gi0/7", "Vlan100", "Vlan101", "Vlan102"]);
    assert!(poll.interfaces_truncated);
}

#[tokio::test]
async fn missing_credentials_are_rejected_before_any_traffic() {
    let mut t = target(161, "x");
    t.credentials.community = None;
    assert!(SnmpCollector::default().poll(&t).await.is_err());
    t.credentials.version = SnmpVersion::V3;
    t.credentials.username = Some("u".to_string());
    assert!(SnmpCollector::default().poll(&t).await.is_err());
}

mod pipeline {
    use super::*;
    use netwatch::api::{router, AppState};
    use netwatch::auth::{AuthConfig, AuthState};
    use netwatch::config::Config;
    use netwatch::events::EventBus;
    use netwatch::rate_limit::{RateLimitConfig, RateLimiter};
    use netwatch::scheduler::{OnRequest, Scheduler};
    use netwatch::ssrf::{SsrfConfig, SsrfPolicy, SsrfState};
    use netwatch::state_tracker::StateTrackerConfig;
    use netwatch::storage::{CheckResultMessage, Storage};
    use serde_json::Value;
    use tempfile::tempdir;
    use tokio::sync::mpsc;

    struct Harness {
        poller: SnmpPoller,
        storage: Arc<Storage>,
        rx: mpsc::Receiver<CheckResultMessage>,
        events: tokio::sync::broadcast::Receiver<netwatch::events::Event>,
        _dir: tempfile::TempDir,
    }

    async fn harness(allow_loopback: bool) -> Harness {
        harness_with_history(allow_loopback, std::time::Duration::ZERO).await
    }

    async fn harness_with_history(
        allow_loopback: bool,
        history_interval: std::time::Duration,
    ) -> Harness {
        let dir = tempdir().unwrap();
        let db = dir.path().join("t.sqlite");
        let storage = Arc::new(Storage::connect(db.to_str().unwrap()).await.unwrap());
        let (tx, rx) = mpsc::channel(32);
        let bus = Arc::new(EventBus::new());
        let events = bus.subscribe();
        let policy = Arc::new(
            SsrfPolicy::new(SsrfConfig {
                allow_loopback,
                ..SsrfConfig::default()
            })
            .unwrap(),
        );
        let poller = SnmpPoller::new(
            Arc::new(SnmpCollector::default()),
            storage.pool.clone(),
            bus,
            tx,
            policy,
            StateTrackerConfig {
                consecutive_failures_threshold: 1,
                consecutive_successes_threshold: 1,
            },
            history_interval,
        );
        Harness {
            poller,
            storage,
            rx,
            events,
            _dir: dir,
        }
    }

    fn written(msg: CheckResultMessage) -> netwatch::storage::CheckResult {
        match msg {
            CheckResultMessage::WriteCheckResult(r) => r,
            _ => panic!("unexpected message"),
        }
    }

    #[tokio::test]
    async fn poll_persists_inventory_rates_and_check_result() {
        let (port, stop) = spawn_device("public", 0).await;
        let mut h = harness(true).await;
        let t = target(port, "public");

        h.poller.poll_target(&t).await.unwrap();
        let first = written(h.rx.recv().await.unwrap());
        assert!(first.success);
        assert_eq!(
            (first.protocol.as_str(), first.entity_id.as_str()),
            ("snmp", "mock")
        );

        let devices = snmp_store::list_devices(&h.storage.pool, None, None)
            .await
            .unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].sys_name.as_deref(), Some("core-sw-1"));
        assert_eq!(devices[0].interface_count, 2);
        assert!(devices[0].last_error.is_none());

        let (ifs, total) = snmp_store::list_interfaces(&h.storage.pool, Some("mock"), 50, 0)
            .await
            .unwrap();
        assert_eq!(total, 2);
        // first sample: no rate yet; high speed (Mbit/s) wins over ifSpeed
        assert!(ifs.iter().all(|i| i.in_bps.is_none()));
        assert_eq!(ifs[1].speed_bps, 1_000_000_000);

        // second poll: counters unchanged -> zero rate
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        h.poller.poll_target(&t).await.unwrap();
        let (ifs, _) = snmp_store::list_interfaces(&h.storage.pool, None, 50, 0)
            .await
            .unwrap();
        assert!(ifs.iter().all(|i| i.in_bps == Some(0.0)));
        assert!(ifs.iter().all(|i| i.in_utilization_pct == Some(0.0)));
        stop.cancel();

        // Its counters start again, and it does not say so: they have not gone all the way round
        // in a second, which is more than its port can take
        let mut mib = device_mib(0);
        mib.insert(
            column_oid(&IF_ENTRY, 10, 2),
            async_snmp::Value::Counter32(5),
        );
        let (port, stop) = spawn_agent("public", vec![(oid!(1, 3, 6, 1, 2, 1), mib)]).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        h.poller.poll_target(&target(port, "public")).await.unwrap();
        stop.cancel();
        let (ifs, _) = snmp_store::list_interfaces(&h.storage.pool, None, 50, 0)
            .await
            .unwrap();
        assert_eq!((ifs[0].in_bps, ifs[1].in_bps), (None, Some(0.0)));
    }

    #[tokio::test]
    async fn device_is_added_to_inventory_with_metadata_and_host_resources() {
        let (port, stop) = spawn_device("public", 0).await;
        let h = harness(true).await;
        let mut t = target(port, "public");
        t.site = Some("madrid".to_string());
        t.device_type = Some("switch".to_string());
        t.tags = vec!["core".to_string(), "rack4".to_string()];
        h.poller.poll_target(&t).await.unwrap();
        stop.cancel();

        let dev = &snmp_store::list_devices(&h.storage.pool, None, None)
            .await
            .unwrap()[0];
        assert_eq!(dev.cpu_load_percent, Some(30.0));
        assert_eq!(dev.memory_total_bytes, Some(1_024_000));
        assert_eq!(dev.tags, vec!["core", "rack4"]);
        assert_eq!(dev.site.as_deref(), Some("madrid"));

        let by = |site: Option<&str>, tag: Option<&str>| {
            let pool = h.storage.pool.clone();
            let site = site.map(String::from);
            let tag = tag.map(String::from);
            async move {
                snmp_store::list_devices(&pool, site.as_deref(), tag.as_deref())
                    .await
                    .unwrap()
                    .len()
            }
        };
        assert_eq!(by(Some("madrid"), Some("core")).await, 1);
        assert_eq!(by(Some("paris"), None).await, 0);
        assert_eq!(by(None, Some("missing")).await, 0);

        // Visible in the generic inventory. The loopback "local" device already owns this IP,
        // so it is enriched instead of duplicated (IP is the unique key).
        let row: (String, String) =
            sqlx::query_as("SELECT hostname, device_type FROM devices WHERE ip = '127.0.0.1'")
                .fetch_one(&h.storage.pool)
                .await
                .unwrap();
        assert_eq!(row, ("core-sw-1".into(), "switch".into()));
        // Polling again does not create a duplicate
        let before: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM devices")
            .fetch_one(&h.storage.pool)
            .await
            .unwrap();
        let (port2, stop2) = spawn_device("public", 0).await;
        h.poller
            .poll_target(&target(port2, "public"))
            .await
            .unwrap();
        stop2.cancel();
        let after: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM devices")
            .fetch_one(&h.storage.pool)
            .await
            .unwrap();
        assert_eq!(before, after);
    }

    #[tokio::test]
    async fn history_is_sampled_for_up_interfaces_only_and_pruned() {
        let (port, stop) = spawn_device("public", 0).await;
        let interval = std::time::Duration::from_secs(1);
        let h = harness_with_history(true, interval).await;
        let t = target(port, "public");

        // First poll has no rates yet: nothing to record
        h.poller.poll_target(&t).await.unwrap();
        let (rows, total) = snmp_store::list_history(&h.storage.pool, "mock", 2, None, None, 10)
            .await
            .unwrap();
        assert_eq!((rows.len(), total), (0, 0));

        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        h.poller.poll_target(&t).await.unwrap();
        // Immediately again: still inside the history interval, unless the computer is slow
        h.poller.poll_target(&t).await.unwrap();
        stop.cancel();

        // Interface 2 is up; interface 7 is operationally down and is skipped
        let (up, _) = snmp_store::list_history(&h.storage.pool, "mock", 2, None, None, 10)
            .await
            .unwrap();
        assert_eq!((up[0].in_bps, up[0].in_octets), (0.0, 1000));
        let when = up.iter().map(|point| point.observed_at.parse().unwrap());
        let when: Vec<chrono::DateTime<chrono::Utc>> = when.collect();
        let interval = chrono::Duration::from_std(interval).unwrap();
        assert!(
            when.windows(2).all(|pair| pair[0] - pair[1] >= interval),
            "{when:?}"
        );
        let (down, _) = snmp_store::list_history(&h.storage.pool, "mock", 7, None, None, 10)
            .await
            .unwrap();
        assert!(down.is_empty());

        // Bounds filter and pruning
        let now = chrono::Utc::now();
        let (none, _) = snmp_store::list_history(
            &h.storage.pool,
            "mock",
            2,
            Some(now + chrono::Duration::minutes(1)),
            None,
            10,
        )
        .await
        .unwrap();
        assert!(none.is_empty());
        // CPU/memory of the device follow the same interval: the first poll and those after
        // the interval (no rates are needed for them)
        let (points, total) =
            snmp_store::list_device_history(&h.storage.pool, "mock", None, None, 10)
                .await
                .unwrap();
        assert_eq!(total as usize, 1 + up.len());
        assert_eq!(points[0].cpu_load_percent, Some(30.0));
        assert_eq!(points[0].memory_total_bytes, Some(1_024_000));

        let month = chrono::Duration::days(30);
        let prune = |at| snmp_store::prune_history(&h.storage.pool, at, 14, month);
        let hours = || async {
            let (interfaces, devices): (i64, i64) = sqlx::query_as(
                "SELECT (SELECT COALESCE(SUM(samples), 0) FROM snmp_interface_hours WHERE if_index = 2), \
                 (SELECT COALESCE(SUM(cpu_samples), 0) FROM snmp_device_hours)",
            )
            .fetch_one(&h.storage.pool)
            .await
            .unwrap();
            (interfaces, devices)
        };
        assert_eq!(prune(now).await.unwrap(), 0);
        let added = (up.len() as i64, total);
        assert_eq!(hours().await, added);
        let removed = prune(now + chrono::Duration::days(15)).await.unwrap();
        assert_eq!(removed as i64, total + up.len() as i64);
        // The averages stay for longer
        assert_eq!(hours().await, added);
        prune(now + chrono::Duration::days(31)).await.unwrap();
        assert_eq!(hours().await, (0, 0));
    }

    #[tokio::test]
    async fn history_disabled_writes_nothing() {
        let (port, stop) = spawn_device("public", 0).await;
        let h = harness(true).await; // interval zero
        let t = target(port, "public");
        h.poller.poll_target(&t).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        h.poller.poll_target(&t).await.unwrap();
        stop.cancel();
        let (_, total) = snmp_store::list_history(&h.storage.pool, "mock", 2, None, None, 10)
            .await
            .unwrap();
        assert_eq!(total, 0);
        let (_, total) = snmp_store::list_device_history(&h.storage.pool, "mock", None, None, 10)
            .await
            .unwrap();
        assert_eq!(total, 0);
    }

    #[tokio::test]
    async fn failed_poll_records_error_keeps_data_and_emits_state_change() {
        let (port, stop) = spawn_device("public", 0).await;
        let mut h = harness(true).await;
        let t = target(port, "public");
        h.poller.poll_target(&t).await.unwrap();
        assert!(written(h.rx.recv().await.unwrap()).success);

        stop.cancel();
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        h.poller.poll_target(&t).await.unwrap();
        let failed = written(h.rx.recv().await.unwrap());
        assert!(!failed.success);
        assert!(failed.last_state_change);

        let ev = h.events.try_recv().unwrap();
        assert_eq!(ev.entity_id, "mock");

        let dev = &snmp_store::list_devices(&h.storage.pool, None, None)
            .await
            .unwrap()[0];
        assert!(dev.last_error.is_some());
        assert_eq!(dev.sys_name.as_deref(), Some("core-sw-1")); // last known info kept
        let (_, total) = snmp_store::list_interfaces(&h.storage.pool, None, 50, 0)
            .await
            .unwrap();
        assert_eq!(total, 2);
    }

    #[tokio::test]
    async fn a_device_that_answers_is_not_down_when_its_data_cannot_be_stored() {
        let (port, stop) = spawn_device("public", 0).await;
        let mut h = harness(true).await;
        sqlx::query("DROP TABLE snmp_devices")
            .execute(&h.storage.pool)
            .await
            .unwrap();
        let error = h.poller.poll_target(&target(port, "public")).await;
        stop.cancel();
        // The job fails, and it is the scheduler that tells it
        let error = format!("{:#}", error.unwrap_err());
        assert!(error.contains("storing the SNMP data of mock"), "{error}");
        assert!(error.contains("snmp_devices"), "{error}");
        assert!(written(h.rx.recv().await.unwrap()).success);
    }

    #[tokio::test]
    async fn the_address_of_a_device_can_change() {
        let (port, stop) = spawn_device("public", 0).await;
        let h = harness(true).await;
        let pool = &h.storage.pool;
        let mut t = target(port, "public");
        let collector = SnmpCollector::default();
        let poll = collector.poll(&t).await.unwrap();
        stop.cancel();
        let inventory = || async {
            sqlx::query_as::<_, (String, String)>(
                "SELECT COALESCE(ip, ''), id FROM devices WHERE hostname = 'core-sw-1' ORDER BY ip",
            )
            .fetch_all(pool)
            .await
            .unwrap()
        };
        let row = |ip: &str, id: &str| (ip.to_string(), id.to_string());
        sqlx::query(
            "INSERT INTO devices (id, ip, device_type, source, confidence, observed_at, \
             created_at, updated_at) VALUES ('other', '10.0.0.3', 'host', 'arp', 'low', '', '', '')",
        )
        .execute(pool)
        .await
        .unwrap();

        for (address, expected) in [
            ("10.0.0.1", vec![row("10.0.0.1", "snmp:mock")]),
            ("10.0.0.2", vec![row("10.0.0.2", "snmp:mock")]),
            // Another device had it: it is that one, and nobody has the one of before
            (
                "10.0.0.3",
                vec![row("", "snmp:mock"), row("10.0.0.3", "other")],
            ),
            (
                "10.0.0.1",
                vec![row("10.0.0.1", "snmp:mock"), row("10.0.0.3", "other")],
            ),
        ] {
            t.address = address.parse().unwrap();
            let now = chrono::Utc::now();
            snmp_store::record_success(pool, &t, address, &poll, &[], now)
                .await
                .unwrap();
            assert_eq!(inventory().await, expected);
        }
        let stored = &snmp_store::list_devices(pool, None, None).await.unwrap()[0];
        assert_eq!(stored.address, "10.0.0.1");
    }

    #[tokio::test]
    async fn ssrf_policy_blocks_targets_without_sending_traffic() {
        let (port, stop) = spawn_device("public", 0).await;
        let mut h = harness(false).await; // loopback not allowed
        h.poller.poll_target(&target(port, "public")).await.unwrap();
        stop.cancel();
        let r = written(h.rx.recv().await.unwrap());
        assert!(!r.success);
        assert!(r.error.unwrap().contains("SSRF"));
        assert!(snmp_store::list_interfaces(&h.storage.pool, None, 50, 0)
            .await
            .unwrap()
            .0
            .is_empty());
    }

    const PATIENCE: std::time::Duration = std::time::Duration::from_secs(30);

    /// The jobs of some devices, with a single worker for all: at the start, and not again in an hour.
    struct Jobs {
        on_request: OnRequest,
        rx: mpsc::Receiver<CheckResultMessage>,
        _dir: tempfile::TempDir,
    }

    impl Jobs {
        async fn of(targets: Vec<SnmpTarget>) -> Self {
            let dir = tempdir().unwrap();
            let db = dir.path().join("t.sqlite");
            let storage = Arc::new(Storage::connect(db.to_str().unwrap()).await.unwrap());
            let mut config = Config::default();
            config.snmp.enabled = true;
            config.snmp.interval = 3600;
            config.snmp.targets = targets;
            config.scheduler.concurrency = 1;
            let policy = SsrfPolicy::new(SsrfConfig {
                allow_loopback: true,
                ..SsrfConfig::default()
            });
            let (tx, rx) = mpsc::channel(32);
            let mut scheduler = Scheduler::new(config.scheduler.concurrency);
            let polls = register_snmp_jobs(
                &mut scheduler,
                storage,
                Arc::new(EventBus::new()),
                tx,
                &config,
                Arc::new(policy.unwrap()),
            );
            assert!(polls.await.unwrap());
            assert_eq!(scheduler.check_names(), scheduler.job_names());
            let on_request = scheduler.on_request();
            tokio::spawn(async move { scheduler.run().await });
            Self {
                on_request,
                rx,
                _dir: dir,
            }
        }

        async fn next(&mut self) -> netwatch::storage::CheckResult {
            let next = tokio::time::timeout(PATIENCE, self.rx.recv());
            written(next.await.unwrap().unwrap())
        }
    }

    #[tokio::test]
    async fn link_traps_trigger_an_immediate_debounced_poll() {
        let (port, stop) = spawn_device("public", 0).await;
        let mut jobs = Jobs::of(vec![target(port, "public")]).await;
        assert!(jobs.next().await.success);
        let (tx, links) = mpsc::channel(8);
        let shutdown = tokio_util::sync::CancellationToken::new();
        let task = spawn_trap_directed_polls(jobs.on_request.clone(), links, shutdown.clone());
        // Unknown targets are ignored; a known one is polled right away
        tx.send("unknown".to_string()).await.unwrap();
        tx.send("mock".to_string()).await.unwrap();
        assert!(jobs.next().await.success);
        // Another link trap right away is absorbed by the debounce
        tx.send("mock".to_string()).await.unwrap();
        let another = tokio::time::timeout(std::time::Duration::from_millis(500), jobs.rx.recv());
        assert!(another.await.is_err());
        shutdown.cancel();
        task.await.unwrap();
        stop.cancel();
    }

    #[tokio::test]
    async fn a_device_that_somebody_asks_for_does_not_wait_for_those_that_do_not_answer() {
        // It takes what it is sent, and says nothing for longer than the test waits
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut hung = target(silent.local_addr().unwrap().port(), "public");
        hung.id = "hung".to_string();
        hung.timeout_ms = 2 * PATIENCE.as_millis() as u64;
        let (port, stop) = spawn_device("public", 0).await;
        let mut jobs = Jobs::of(vec![hung, target(port, "public")]).await;
        silent.recv(&mut [0; 2000]).await.unwrap();

        let asked = jobs.on_request.run("snmp_poll_mock");
        let ended = tokio::time::timeout(PATIENCE, asked).await.unwrap();
        assert!(!ended.unwrap().failed);
        let result = jobs.next().await;
        assert_eq!((result.entity_id.as_str(), result.success), ("mock", true));
        stop.cancel();
    }

    #[tokio::test]
    async fn vlans_are_stored_replaced_and_served_by_the_api() {
        let (port, stop) = spawn_agent(
            "public",
            vec![(oid!(1, 3, 6, 1, 2, 1), with_q_bridge(device_mib(0)))],
        )
        .await;
        let h = harness(true).await;
        h.poller.poll_target(&target(port, "public")).await.unwrap();
        stop.cancel();

        let rows = snmp_store::list_vlans(&h.storage.pool).await.unwrap();
        let ids: Vec<u16> = rows.iter().map(|r| r.vlan_id).collect();
        assert_eq!(ids, vec![10, 20]);
        assert_eq!(rows[0].untagged_if_indexes, vec![2]);
        assert_eq!(rows[0].pvid_if_indexes, vec![2]);
        assert_eq!(rows[1].pvid_if_indexes, vec![7]);
        let (ifs, _) = snmp_store::list_interfaces(&h.storage.pool, Some("mock"), 50, 0)
            .await
            .unwrap();
        assert_eq!(ifs[0].pvid, Some(10));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let state = AppState::new(
            h.storage.clone(),
            Arc::new(SsrfState::new(SsrfConfig::default()).unwrap()),
            Arc::new(AuthState::new(AuthConfig {
                enabled: false,
                ..AuthConfig::default()
            })),
            Arc::new(RateLimiter::new(RateLimitConfig::default())),
            Arc::new(Config::default()),
        );
        let app = router(state);
        tokio::spawn(async move {
            axum::serve(listener, app.into_make_service())
                .await
                .unwrap();
        });
        let v: Value = reqwest::get(format!("{base}/api/v1/vlans"))
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        // Local VLAN interfaces of the test host may add entries: look up ours by id
        let users = v["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["vlan_id"] == 10)
            .unwrap();
        assert_eq!(users["names"], serde_json::json!(["users"]));
        assert_eq!(users["devices"][0]["target_id"], "mock");
        assert_eq!(
            users["devices"][0]["egress_if_indexes"],
            serde_json::json!([2, 7])
        );
        assert_eq!(
            users["devices"][0]["pvid_if_indexes"],
            serde_json::json!([2])
        );
        assert_eq!(v["total"], v["items"].as_array().unwrap().len());

        // The device is the source of truth: VLANs it stops reporting disappear
        let (port, stop) = spawn_device("public", 0).await;
        h.poller.poll_target(&target(port, "public")).await.unwrap();
        stop.cancel();
        assert!(snmp_store::list_vlans(&h.storage.pool)
            .await
            .unwrap()
            .is_empty());

        // And they go with the target when it is removed from the configuration
        let (port, stop) = spawn_agent(
            "public",
            vec![(oid!(1, 3, 6, 1, 2, 1), with_q_bridge(device_mib(0)))],
        )
        .await;
        h.poller.poll_target(&target(port, "public")).await.unwrap();
        stop.cancel();
        snmp_store::prune_unknown_targets(&h.storage.pool, &[])
            .await
            .unwrap();
        assert!(snmp_store::list_vlans(&h.storage.pool)
            .await
            .unwrap()
            .is_empty());
    }

    /// In no table with something of the devices, neither in one that is added later.
    #[tokio::test]
    async fn nothing_is_left_of_a_device_that_is_no_longer_in_the_configuration() {
        let h = harness(true).await;
        let pool = &h.storage.pool;
        // The traps that it sent are kept as those of any other, until they are old
        let tables: Vec<String> = sqlx::query_scalar(
            "SELECT t.name FROM sqlite_master t JOIN pragma_table_info(t.name) c \
             WHERE t.type = 'table' AND c.name = 'target_id' AND t.name <> 'snmp_traps'",
        )
        .fetch_all(pool)
        .await
        .unwrap();
        assert!(tables.len() >= 8, "{tables:?}");
        for table in &tables {
            let needed: Vec<String> = sqlx::query_scalar(
                "SELECT name FROM pragma_table_info(?) WHERE \"notnull\" AND name <> 'target_id'",
            )
            .bind(table)
            .fetch_all(pool)
            .await
            .unwrap();
            let columns: String = needed.iter().map(|name| format!(", {name}")).collect();
            let values = ", 0".repeat(needed.len());
            let sql = format!("INSERT INTO {table} (target_id{columns}) VALUES (?{values})");
            for device in ["mock", "gone"] {
                let insert = sqlx::query(sqlx::AssertSqlSafe(sql.clone())).bind(device);
                insert.execute(pool).await.unwrap();
            }
        }
        snmp_store::prune_unknown_targets(pool, &["mock".into()])
            .await
            .unwrap();
        for table in &tables {
            let sql = sqlx::AssertSqlSafe(format!("SELECT target_id FROM {table}"));
            let left: Vec<String> = sqlx::query_scalar(sql).fetch_all(pool).await.unwrap();
            assert_eq!(left, ["mock"], "{table}");
        }
    }

    #[tokio::test]
    async fn api_lists_devices_and_interfaces_without_secrets() {
        let mib = with_entity_mib(device_mib(0));
        let (port, stop) = spawn_agent("topsecret", vec![(oid!(1, 3, 6, 1, 2, 1), mib)]).await;
        let h = harness(true).await;
        h.poller
            .poll_target(&target(port, "topsecret"))
            .await
            .unwrap();
        stop.cancel();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let state = AppState::new(
            h.storage.clone(),
            Arc::new(SsrfState::new(SsrfConfig::default()).unwrap()),
            Arc::new(AuthState::new(AuthConfig {
                enabled: false,
                ..AuthConfig::default()
            })),
            Arc::new(RateLimiter::new(RateLimitConfig::default())),
            Arc::new(Config::default()),
        );
        let app = router(state);
        tokio::spawn(async move {
            axum::serve(listener, app.into_make_service())
                .await
                .unwrap();
        });
        let client = reqwest::Client::new();

        let body = client
            .get(format!("{base}/api/v1/snmp/devices"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(!body.contains("topsecret"));
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["items"][0]["sys_name"], "core-sw-1");
        assert_eq!(v["items"][0]["model"], "C9300-48P");
        assert_eq!(v["items"][0]["serial_number"], "FOC123");
        assert_eq!(v["items"][0]["software_version"], "17.9.4");

        let v: Value = client
            .get(format!(
                "{base}/api/v1/snmp/interfaces?target_id=mock&limit=1"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(v["total"], 2);
        assert_eq!(v["items"].as_array().unwrap().len(), 1);
        assert_eq!(v["items"][0]["if_descr"], "GigabitEthernet0/2");

        let resp = client
            .get(format!(
                "{base}/api/v1/snmp/interfaces/history?target_id=mock&if_index=2&limit=5000"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 400);
        let v: Value = client
            .get(format!(
                "{base}/api/v1/snmp/interfaces/history?target_id=mock&if_index=2"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(v["total"], 0);

        let resp = client
            .get(format!("{base}/api/v1/snmp/interfaces?limit=0"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 400);
    }
}

mod config {
    use netwatch::config::Config;
    use tempfile::tempdir;

    fn load(snmp_yaml: &str) -> anyhow::Result<Config> {
        for var in ["API_TOKEN", "SNMP_AUTH_PASSWORD", "SNMP_PRIV_PASSWORD"] {
            std::env::set_var(var, "x");
        }
        std::env::set_var("TEST_SNMP_COMMUNITY", "env-community-value");
        let example = format!("{}/config.example.yaml", env!("CARGO_MANIFEST_DIR"));
        let original = std::fs::read_to_string(example)?;
        let start = original.find("\nsnmp:\n").unwrap();
        let end = original[start + 1..].find("\n\n").unwrap() + start + 1;
        let yaml = format!("{}\n{}{}", &original[..start], snmp_yaml, &original[end..]);
        let dir = tempdir()?;
        let path = dir.path().join("c.yaml");
        std::fs::write(&path, yaml)?;
        Config::from_path(&path)
    }

    #[test]
    fn targets_parse_with_defaults_and_env_secrets() {
        let cfg = load(
            "snmp:\n  enabled: true\n  interval: 30\n  targets:\n    - id: core-sw-1\n      address: 192.0.2.10\n      version: v2c\n      community: \"${TEST_SNMP_COMMUNITY}\"\n",
        )
        .unwrap();
        cfg.snmp.validate().unwrap();
        let t = &cfg.snmp.targets[0];
        assert_eq!((t.port, t.timeout_ms, t.retries), (161, 2000, 1));
        assert_eq!(
            t.credentials.community.as_deref(),
            Some("env-community-value")
        );
        // the community must not appear when the config is debug-printed
        assert!(!format!("{cfg:?}").contains("env-community-value"));
    }

    #[test]
    fn invalid_targets_are_rejected() {
        let base = "snmp:\n  enabled: true\n  interval: 30\n  targets:\n";
        let cases = [
            // v2c without community
            "    - id: a\n      address: 192.0.2.10\n      version: v2c\n",
            // bad id
            "    - id: \"a b\"\n      address: 192.0.2.10\n      version: v2c\n      community: c\n",
            // timeout out of range
            "    - id: a\n      address: 192.0.2.10\n      version: v2c\n      community: c\n      timeout_ms: 5\n",
            // v3 without passwords
            "    - id: a\n      address: 192.0.2.10\n      version: v3\n      username: u\n",
            // duplicate ids
            "    - id: a\n      address: 192.0.2.10\n      version: v2c\n      community: c\n    - id: a\n      address: 192.0.2.11\n      version: v2c\n      community: c\n",
        ];
        for case in cases {
            let cfg = load(&format!("{base}{case}")).unwrap();
            assert!(cfg.snmp.validate().is_err(), "{case}");
        }
    }

    #[test]
    fn v1_security_level_pacing_and_metadata_parse() {
        let cfg = load(
            "snmp:\n  enabled: true\n  interval: 30\n  targets:\n    - id: old-router\n      address: 192.0.2.20\n      version: v1\n      community: c\n      max_requests_per_second: 10\n      site: madrid\n      device_type: router\n      tags: [core, wan]\n    - id: lab\n      address: 192.0.2.21\n      version: v3\n      security_level: auth_no_priv\n      username: u\n      auth_password: password123\n",
        )
        .unwrap();
        cfg.snmp.validate().unwrap();
        assert_eq!(cfg.snmp.targets[0].max_requests_per_second, Some(10));
        assert_eq!(cfg.snmp.targets[0].tags, vec!["core", "wan"]);
        assert_eq!(
            cfg.snmp.targets[1].credentials.security_level,
            netwatch::snmp::SnmpSecurityLevel::AuthNoPriv
        );
        // authNoPriv does not require a privacy password, authPriv (default) does
        let bad = load(
            "snmp:\n  enabled: true\n  interval: 30\n  targets:\n    - id: x\n      address: 192.0.2.22\n      version: v3\n      username: u\n      auth_password: password123\n",
        )
        .unwrap();
        assert!(bad.snmp.validate().is_err());
        let bad_rate = load(
            "snmp:\n  enabled: true\n  interval: 30\n  targets:\n    - id: x\n      address: 192.0.2.22\n      version: v2c\n      community: c\n      max_requests_per_second: 0\n",
        )
        .unwrap();
        assert!(bad_rate.snmp.validate().is_err());
    }

    #[test]
    fn older_configs_without_targets_still_load() {
        let cfg = load("snmp:\n  enabled: false\n  interval: 60\n").unwrap();
        assert!(cfg.snmp.targets.is_empty());
        cfg.snmp.validate().unwrap();
    }
}
