//! Incremental topology discovery (Objective 2): reconciliation is idempotent,
//! removes what vanished, keeps nodes of other sources, derives visual states from
//! checks and builds the gateway/service edges the incident correlation uses.

use chrono::{DateTime, Utc};
use netwatch::config::SyntheticCheck;
use netwatch::discovery::interfaces::LocalInterface;
use netwatch::discovery::neighbors::Neighbor;
use netwatch::discovery::routing::RouteEntry;
use netwatch::events::{CheckEvidence, EntityType, EventBus, EventType};
use netwatch::incidents::{IncidentEngine, IncidentState, IncidentStore};
use netwatch::neighbor_store;
use netwatch::storage::Storage;
use netwatch::topology::{NodeState, Provenance, TopologyEdge, TopologyEdgeType};
use netwatch::topology::{TopologyNode, TopologyNodeType};
use netwatch::topology_builder::{ReconcileOutcome, ServiceSpec, TopologyBuilder, MAX_GATEWAYS};
use netwatch::topology_store::TopologyStore;
use std::sync::Arc;
use tempfile::TempDir;

fn iface(name: &str, ipv4: Option<&str>) -> LocalInterface {
    LocalInterface {
        name: name.to_string(),
        oper_state: Some("up".to_string()),
        ipv4: ipv4.map(str::to_string),
        ipv6: None,
        mac: Some("02:42:ac:11:00:02".to_string()),
        mtu: Some(1500),
        evidence: "local_interface",
    }
}

fn route(destination: &str, gateway: Option<&str>, mask: Option<&str>, dev: &str) -> RouteEntry {
    RouteEntry {
        destination: destination.to_string(),
        gateway: gateway.map(str::to_string),
        interface: dev.to_string(),
        metric: Some(0),
        mask: mask.map(str::to_string),
        evidence: "routing_table",
    }
}

fn routes(gateway: &str) -> Vec<RouteEntry> {
    vec![
        route("0.0.0.0", Some(gateway), None, "eth0"),
        route("192.168.1.0", None, Some("255.255.255.0/24"), "eth0"),
    ]
}

fn services() -> Vec<ServiceSpec> {
    let spec = |id: &str, target: &str, depends_on: Option<&str>| ServiceSpec {
        id: id.to_string(),
        label: id.to_string(),
        protocol: "http".to_string(),
        target: target.to_string(),
        port: None,
        depends_on: depends_on.map(str::to_string),
    };
    vec![
        spec("web", "93.184.216.34", None), // routed via the default gateway
        spec("named", "example.com", None), // host name: no edge without evidence
        spec("db", "10.9.9.9", Some("device-eth0")), // explicit dependency
    ]
}

async fn setup(dir: &TempDir) -> (Arc<Storage>, Arc<TopologyStore>, TopologyBuilder) {
    let storage = Arc::new(
        Storage::connect(dir.path().join("t.sqlite").to_str().unwrap())
            .await
            .unwrap(),
    );
    let store = Arc::new(TopologyStore::new(storage.pool.clone()));
    let builder = TopologyBuilder::new(store.clone()).with_services(services());
    (storage, store, builder)
}

fn has_edge(edges: &[TopologyEdge], kind: TopologyEdgeType, source: &str, target: &str) -> bool {
    edges
        .iter()
        .any(|e| e.edge_type == kind && e.source == source && e.target == target)
}

async fn snapshot_count(storage: &Storage) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM topology_snapshots")
        .fetch_one(&storage.pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_second_run_with_the_same_data_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (storage, store, builder) = setup(&dir).await;
    let ifaces = vec![
        iface("eth0", Some("192.168.1.10")),
        iface("lo", Some("127.0.0.1")),
    ];

    let first = builder
        .reconcile(&ifaces, &routes("192.168.1.1"))
        .await
        .unwrap();
    assert!(first.changed());
    assert!(first.snapshot_id.is_some());
    let nodes = store.list_nodes().await.unwrap();
    let edges = store.list_edges().await.unwrap();

    let gateway = store
        .get_node("gateway-192.168.1.1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(gateway.node_type.to_string(), "gateway");
    assert!(has_edge(
        &edges,
        TopologyEdgeType::GatewayOf,
        "gateway-192.168.1.1",
        "device-eth0"
    ));
    assert!(has_edge(
        &edges,
        TopologyEdgeType::RoutesThrough,
        "iface-eth0",
        "gateway-192.168.1.1"
    ));
    assert!(has_edge(
        &edges,
        TopologyEdgeType::DependsOn,
        "web",
        "gateway-192.168.1.1"
    ));
    assert!(has_edge(
        &edges,
        TopologyEdgeType::DependsOn,
        "db",
        "device-eth0"
    ));
    assert!(
        !edges.iter().any(|e| e.source == "named"),
        "no evidence, no edge"
    );
    let subnet = edges
        .iter()
        .find(|e| e.source == "iface-eth0" && e.edge_type == TopologyEdgeType::ConnectedTo)
        .unwrap();
    assert_eq!(subnet.target, "subnet-192-168-1-0-24");
    assert_eq!(subnet.confidence, 1.0, "prefix from the connected route");
    assert!(has_edge(
        &edges,
        TopologyEdgeType::ConnectedTo,
        "iface-lo",
        "subnet-127-0-0-0-8"
    ));
    assert!(edges.iter().all(|e| e.id.starts_with("nw:")));

    let second = builder
        .reconcile(&ifaces, &routes("192.168.1.1"))
        .await
        .unwrap();
    assert!(!second.changed(), "{:?}", second.diff);
    assert!(second.snapshot_id.is_none());
    assert_eq!(store.list_nodes().await.unwrap().len(), nodes.len());
    assert_eq!(
        store.list_edges().await.unwrap().len(),
        edges.len(),
        "no duplicated edges"
    );
    assert_eq!(snapshot_count(&storage).await, 1, "snapshot only on change");
    let again = store
        .get_node("gateway-192.168.1.1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(again.created_at, gateway.created_at);
}

#[tokio::test]
async fn a_service_does_not_show_the_secrets_of_its_url() {
    let dir = tempfile::tempdir().unwrap();
    let (_storage, store, builder) = setup(&dir).await;
    let checks: Vec<SyntheticCheck> = serde_json::from_value(serde_json::json!([{
        "id": "web", "name": "web", "check_type": "https", "enabled": true,
        "target": "https://ana:secret@web.example.com/health?key=abc",
    }]))
    .unwrap();
    let builder = builder.with_services(ServiceSpec::from_checks(&checks));
    builder
        .reconcile(&[], &routes("192.168.1.1"))
        .await
        .unwrap();
    let web = store.get_node("web").await.unwrap().unwrap();
    assert_eq!(
        web.properties["target"],
        "https://[REDACTED]@web.example.com/health?key=[REDACTED]"
    );
}

#[tokio::test]
async fn vanished_entities_are_removed_and_reported() {
    let dir = tempfile::tempdir().unwrap();
    let (storage, store, builder) = setup(&dir).await;
    let base = vec![iface("eth0", Some("192.168.1.10"))];
    let mut with_eth1 = base.clone();
    with_eth1.push(iface("eth1", Some("10.0.0.5")));

    builder
        .reconcile(&with_eth1, &routes("192.168.1.1"))
        .await
        .unwrap();
    assert!(store.get_node("iface-eth1").await.unwrap().is_some());

    // eth1 unplugged and the default gateway replaced.
    let outcome = builder
        .reconcile(&base, &routes("192.168.1.254"))
        .await
        .unwrap();
    let removed: Vec<&str> = outcome
        .diff
        .removed_nodes
        .iter()
        .map(|n| n.id.as_str())
        .collect();
    for id in ["device-eth1", "iface-eth1", "gateway-192.168.1.1"] {
        assert!(
            removed.contains(&id),
            "{id} not reported removed: {removed:?}"
        );
        assert!(
            store.get_node(id).await.unwrap().is_none(),
            "{id} still stored"
        );
    }
    let added: Vec<&str> = outcome
        .diff
        .added_nodes
        .iter()
        .map(|n| n.id.as_str())
        .collect();
    assert!(added.contains(&"gateway-192.168.1.254"));
    let edges = store.list_edges().await.unwrap();
    assert!(!edges
        .iter()
        .any(|e| e.source == "device-eth1" || e.target == "gateway-192.168.1.1"));
    assert!(has_edge(
        &edges,
        TopologyEdgeType::DependsOn,
        "web",
        "gateway-192.168.1.254"
    ));
    assert_eq!(snapshot_count(&storage).await, 2);

    let event = outcome.to_event();
    assert_eq!(event.event_type, EventType::TopologyChanged);
    let evidence = event.evidence.topology_diff.unwrap();
    assert!(evidence.removed_nodes.contains(&"iface-eth1".to_string()));
    assert!(evidence
        .added_nodes
        .contains(&"gateway-192.168.1.254".to_string()));
}

#[tokio::test]
async fn nodes_of_other_sources_survive_and_legacy_duplicates_go() {
    let dir = tempfile::tempdir().unwrap();
    let (_storage, store, builder) = setup(&dir).await;
    let now = Utc::now();
    store
        .upsert_node(&TopologyNode {
            id: "drawn-by-hand".to_string(),
            node_type: TopologyNodeType::Device,
            label: "Core switch".to_string(),
            properties: [("managed_by".to_string(), "operator".into())].into(),
            state: NodeState::Unknown,
            observed_at: now,
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();
    let ifaces = vec![iface("eth0", Some("192.168.1.10"))];
    builder
        .reconcile(&ifaces, &routes("192.168.1.1"))
        .await
        .unwrap();

    // What older versions left behind: the same relationship under random ids.
    for _ in 0..3 {
        let now = Utc::now();
        store
            .upsert_edge(&TopologyEdge {
                id: uuid::Uuid::new_v4().to_string(),
                source: "device-eth0".to_string(),
                target: "iface-eth0".to_string(),
                edge_type: TopologyEdgeType::Contains,
                provenance: Provenance::Discovery,
                confidence: 1.0,
                observed_at: now,
                created_at: now,
                updated_at: now,
            })
            .await
            .unwrap();
    }
    builder
        .reconcile(&ifaces, &routes("192.168.1.1"))
        .await
        .unwrap();

    assert!(store.get_node("drawn-by-hand").await.unwrap().is_some());
    let contains: Vec<_> = store
        .list_edges()
        .await
        .unwrap()
        .into_iter()
        .filter(|e| e.source == "device-eth0" && e.edge_type == TopologyEdgeType::Contains)
        .collect();
    assert_eq!(contains.len(), 1, "duplicates removed: {contains:?}");
}

async fn insert_check(storage: &Storage, entity: &str, entity_type: &str, success: bool) {
    insert_check_at(storage, entity, entity_type, success, Utc::now()).await;
}

async fn insert_check_at(
    storage: &Storage,
    entity: &str,
    entity_type: &str,
    success: bool,
    at: DateTime<Utc>,
) {
    sqlx::query(
        "INSERT INTO check_results (id, entity_id, entity_type, target, protocol, success, observed_at) \
         VALUES (?, ?, ?, 'x', 'icmp', ?, ?)",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(entity)
    .bind(entity_type)
    .bind(success)
    .bind(at.to_rfc3339())
    .execute(&storage.pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn dependents_of_an_offline_gateway_are_degraded() {
    let dir = tempfile::tempdir().unwrap();
    let (storage, store, builder) = setup(&dir).await;
    insert_check(&storage, "gateway-192.168.1.1", "Gateway", false).await;
    insert_check(&storage, "web", "Service", false).await;
    insert_check(&storage, "db", "Service", true).await;
    // From when the clock was ahead: they do not say how things are now
    let ahead = Utc::now() + chrono::Duration::hours(3);
    insert_check_at(&storage, "gateway-192.168.1.1", "Gateway", true, ahead).await;
    insert_check_at(&storage, "db", "Service", false, ahead).await;

    let outcome = builder
        .reconcile(
            &[iface("eth0", Some("192.168.1.10"))],
            &routes("192.168.1.1"),
        )
        .await
        .unwrap();
    let state = |id: &'static str| {
        let store = store.clone();
        async move { store.get_node(id).await.unwrap().unwrap().state }
    };
    assert_eq!(state("gateway-192.168.1.1").await, NodeState::Offline);
    assert_eq!(state("device-eth0").await, NodeState::Degraded);
    assert_eq!(
        state("web").await,
        NodeState::Degraded,
        "upstream down, not offline"
    );
    assert_eq!(state("db").await, NodeState::Online);
    assert_eq!(state("named").await, NodeState::Unknown);

    // The gateway recovers: states follow, but that is no structural change.
    insert_check(&storage, "gateway-192.168.1.1", "Gateway", true).await;
    let again = builder
        .reconcile(
            &[iface("eth0", Some("192.168.1.10"))],
            &routes("192.168.1.1"),
        )
        .await
        .unwrap();
    assert!(outcome.changed() && !again.changed());
    assert_eq!(state("gateway-192.168.1.1").await, NodeState::Online);
    assert_eq!(state("device-eth0").await, NodeState::Online);
}

/// A host with IPv4 and IPv6 that loses one of them (the lease of its address ends) still has the
/// gateway of the other, which says nothing about the first.
#[tokio::test]
async fn each_family_keeps_its_own_gateway() {
    let dir = tempfile::tempdir().unwrap();
    let (storage, store, builder) = setup(&dir).await;
    let mut services = services();
    services.push(ServiceSpec {
        id: "admin".to_string(),
        target: "192.168.1.1:8080/login".to_string(),
        depends_on: None,
        ..services[0].clone()
    });
    let builder = builder.with_services(services);
    let v6 = route("::", Some("fe80::1%eth0"), None, "eth0");
    let both = [routes("192.168.1.1"), vec![v6.clone()]].concat();
    let ifaces = [iface("eth0", Some("192.168.1.10"))];
    let seen = [
        neighbor("192.168.1.1", "02:00:00:00:00:01", 0),
        neighbor("fe80::1", "02:00:00:00:00:02", 0),
    ];
    neighbor_store::record(&storage.pool, &seen, Utc::now())
        .await
        .unwrap();
    builder.reconcile(&ifaces, &both).await.unwrap();

    insert_check(&storage, "gateway-192.168.1.1", "Gateway", false).await;
    let ifaces = [iface("eth0", None)];
    let only_v6 = [v6];
    for _ in 0..2 {
        builder.reconcile(&ifaces, &only_v6).await.unwrap();
        let edges = store.list_edges().await.unwrap();
        for (kind, source, target) in [
            (TopologyEdgeType::DependsOn, "web", "gateway-192.168.1.1"),
            (TopologyEdgeType::DependsOn, "admin", "gateway-192.168.1.1"),
            (
                TopologyEdgeType::GatewayOf,
                "gateway-192.168.1.1",
                "device-eth0",
            ),
            (
                TopologyEdgeType::GatewayOf,
                "gateway-fe80::1%eth0",
                "device-eth0",
            ),
        ] {
            assert!(
                has_edge(&edges, kind, source, target),
                "{source} -> {target}"
            );
        }
        let nodes = store.list_nodes().await.unwrap();
        let hosts: Vec<_> = nodes.iter().filter(|n| n.id.starts_with("host-")).collect();
        assert!(hosts.is_empty(), "the gateway is not one more: {hosts:?}");
    }
}

/// Anyone in an IPv6 network can announce routers. The ones that have been there are not lost
/// among the invented ones.
#[tokio::test]
async fn a_flood_of_gateways_does_not_hide_the_real_ones() {
    let dir = tempfile::tempdir().unwrap();
    let (storage, store, builder) = setup(&dir).await;
    let mut all = routes("192.168.1.1");
    for n in 0..500 {
        let gateway = format!("fe80::{n:x}%eth0");
        all.push(route("::", Some(gateway.as_str()), None, "eth0"));
    }
    insert_check(&storage, "gateway-fe80::1f3%eth0", "Gateway", true).await;
    insert_check(&storage, "gateway-fe80::1f3%eth0", "Gateway", false).await;
    let ifaces = [iface("eth0", Some("192.168.1.10"))];
    builder.reconcile(&ifaces, &all).await.unwrap();
    let nodes = store.list_nodes().await.unwrap();
    let gateways: Vec<&str> = nodes
        .iter()
        .map(|n| n.id.as_str())
        .filter(|id| id.starts_with("gateway-"))
        .collect();
    assert_eq!(gateways.len(), MAX_GATEWAYS);
    assert!(gateways.contains(&"gateway-192.168.1.1"));
    assert!(gateways.contains(&"gateway-fe80::1f3%eth0"));
}

fn failure(target: &str) -> CheckEvidence {
    CheckEvidence {
        target: target.to_string(),
        protocol: "icmp".to_string(),
        success: false,
        latency_ms: None,
        error: Some("no reply".to_string()),
    }
}

#[tokio::test]
async fn the_gateway_stays_while_its_link_is_down() {
    let dir = tempfile::tempdir().unwrap();
    let (storage, store, builder) = setup(&dir).await;
    let ifaces = [iface("eth0", Some("192.168.1.10"))];
    builder
        .reconcile(&ifaces, &routes("192.168.1.1"))
        .await
        .unwrap();
    let before = store.list_edges().await.unwrap().len();

    // The link goes down and takes its address and its routes with it
    insert_check(&storage, "gateway-192.168.1.1", "Gateway", false).await;
    let no_link = [iface("eth0", None)];
    let outcome = builder.reconcile(&no_link, &[]).await.unwrap();
    let removed: Vec<&str> = outcome
        .diff
        .removed_nodes
        .iter()
        .map(|n| n.id.as_str())
        .collect();
    assert_eq!(removed, ["subnet-192-168-1-0-24"]);
    let edges = store.list_edges().await.unwrap();
    assert_eq!(edges.len(), before - 1, "only the edge to the subnet goes");
    assert!(has_edge(
        &edges,
        TopologyEdgeType::DependsOn,
        "web",
        "gateway-192.168.1.1"
    ));
    let state = |id: &'static str| {
        let store = store.clone();
        async move { store.get_node(id).await.unwrap().map(|n| n.state) }
    };
    assert_eq!(state("gateway-192.168.1.1").await, Some(NodeState::Offline));
    assert_eq!(state("web").await, Some(NodeState::Degraded));
    assert!(!builder.reconcile(&no_link, &[]).await.unwrap().changed());

    // Another way out replaces it, and a gateway that nobody checks does not stay
    builder
        .reconcile(&ifaces, &routes("192.168.1.254"))
        .await
        .unwrap();
    assert_eq!(state("gateway-192.168.1.1").await, None);
    builder.reconcile(&no_link, &[]).await.unwrap();
    assert_eq!(state("gateway-192.168.1.254").await, None);
    let edges = store.list_edges().await.unwrap();
    assert!(!edges.iter().any(|e| e.source == "web"));
}

#[tokio::test]
async fn discovered_edges_drive_incident_correlation() {
    let dir = tempfile::tempdir().unwrap();
    let (storage, _store, builder) = setup(&dir).await;
    builder
        .reconcile(
            &[iface("eth0", Some("192.168.1.10"))],
            &routes("192.168.1.1"),
        )
        .await
        .unwrap();

    let bus = EventBus::new();
    let mut rx = bus.subscribe();
    let incidents = Arc::new(IncidentStore::new(storage.pool.clone()));
    let mut engine = IncidentEngine::new(incidents.clone(), bus.subscribe(), 0);
    // What the gateway job and the synthetic check job store and emit.
    for _ in 0..3 {
        insert_check(&storage, "gateway-192.168.1.1", "Gateway", false).await;
        insert_check(&storage, "web", "Service", false).await;
    }
    bus.emit_check_state_change(
        "gateway-192.168.1.1".into(),
        EntityType::Gateway,
        failure("192.168.1.1"),
    )
    .await
    .unwrap();
    bus.emit_check_state_change("web".into(), EntityType::Service, failure("93.184.216.34"))
        .await
        .unwrap();
    while let Ok(event) = rx.try_recv() {
        engine.process_event(event).await.unwrap();
    }
    let active: Vec<_> = incidents
        .list_open()
        .await
        .unwrap()
        .into_iter()
        .filter(|i| i.state == IncidentState::Open)
        .collect();
    assert_eq!(active.len(), 1, "{active:?}");
    assert_eq!(active[0].entity_id, "gateway-192.168.1.1");
}

#[tokio::test]
async fn subnets_and_gateways_endpoints_serve_the_discovered_topology() {
    use netwatch::api::{router, AppState};
    use netwatch::auth::{AuthConfig, AuthState};
    use netwatch::config::Config;
    use netwatch::rate_limit::{RateLimitConfig, RateLimiter};
    use netwatch::ssrf::{SsrfConfig, SsrfState};
    use serde_json::Value;

    let dir = tempfile::tempdir().unwrap();
    let (storage, _store, builder) = setup(&dir).await;
    builder
        .reconcile(
            &[iface("eth0", Some("192.168.1.10"))],
            &routes("192.168.1.1"),
        )
        .await
        .unwrap();
    insert_check(&storage, "gateway-192.168.1.1", "Gateway", true).await;
    // The clock was ahead for a while
    let ahead = Utc::now() + chrono::Duration::hours(3);
    insert_check_at(&storage, "gateway-192.168.1.1", "Gateway", false, ahead).await;

    let state = AppState::new(
        storage,
        Arc::new(SsrfState::new(SsrfConfig::default()).unwrap()),
        Arc::new(AuthState::new(AuthConfig {
            enabled: false,
            ..AuthConfig::default()
        })),
        Arc::new(RateLimiter::new(RateLimitConfig::default())),
        Arc::new(Config::default()),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, router(state).into_make_service())
            .await
            .unwrap();
    });
    let get = |path: &'static str| {
        let base = base.clone();
        async move {
            reqwest::get(format!("{base}{path}"))
                .await
                .unwrap()
                .json::<Value>()
                .await
                .unwrap()
        }
    };

    let subnets = get("/api/v1/subnets").await;
    assert_eq!(subnets["total"], 1, "{subnets}");
    assert_eq!(subnets["items"][0]["cidr"], "192.168.1.0/24");
    assert_eq!(subnets["items"][0]["interfaces"][0], "iface-eth0");
    assert_eq!(subnets["items"][0]["confidence"], 1.0);

    let gateways = get("/api/v1/gateways").await;
    assert_eq!(gateways["total"], 1, "{gateways}");
    let gw = &gateways["items"][0];
    assert_eq!(gw["id"], "gateway-192.168.1.1");
    assert_eq!(gw["ip"], "192.168.1.1");
    assert_eq!(gw["default"], true);
    assert_eq!(gw["serves"][0], "device-eth0");
    assert_eq!(gw["dependents"][0], "web");
    assert_eq!(gw["last_check"]["success"], true);
}

async fn insert_device(storage: &Storage, id: &str, ip: &str, name: &str, chassis: Option<&str>) {
    sqlx::query(
        "INSERT INTO snmp_devices (target_id, address, sys_name, vendor, lldp_chassis_id, tags, \
         last_polled_at) VALUES (?, ? || ':161', ?, 'Cisco', ?, '[\"core\"]', ?)",
    )
    .bind(id)
    .bind(ip)
    .bind(name)
    .bind(chassis)
    .bind(Utc::now().to_rfc3339())
    .execute(&storage.pool)
    .await
    .unwrap();
}

async fn insert_port(storage: &Storage, device: &str, index: i64, name: &str) {
    sqlx::query(
        "INSERT INTO snmp_interfaces (target_id, if_index, if_name, if_descr, if_type, if_mtu, \
         speed_bps, admin_status, oper_status, in_octets, out_octets, counter_bits, in_errors, \
         out_errors, in_discards, out_discards, observed_at) \
         VALUES (?1, ?2, ?3, 'port ' || ?2, 6, 1500, 0, 1, 1, 0, 0, 64, 0, 0, 0, 0, ?4)",
    )
    .bind(device)
    .bind(index)
    .bind(name)
    .bind(Utc::now().to_rfc3339())
    .execute(&storage.pool)
    .await
    .unwrap();
}

/// What `device` sees on its port: the chassis, the port and the name of the other end.
async fn insert_link(
    storage: &Storage,
    device: &str,
    port: (i64, Option<i64>),
    remote: (&str, &str, Option<&str>),
) {
    sqlx::query(
        "INSERT INTO snmp_lldp_neighbors (target_id, local_port_num, remote_index, \
         local_if_index, local_port, chassis_id, port_id, sys_name, observed_at) \
         VALUES (?, ?, 1, ?, 'p', ?, ?, ?, ?)",
    )
    .bind(device)
    .bind(port.0)
    .bind(port.1)
    .bind(remote.0)
    .bind(remote.1)
    .bind(remote.2)
    .bind(Utc::now().to_rfc3339())
    .execute(&storage.pool)
    .await
    .unwrap();
}

fn neighbor(address: &str, mac: &str, seen_seconds_ago: u32) -> Neighbor {
    Neighbor {
        address: address.parse().unwrap(),
        mac: mac.to_string(),
        interface: "eth0".to_string(),
        reachable: seen_seconds_ago == 0,
        seen_seconds_ago: Some(seen_seconds_ago),
        router: false,
    }
}

fn links(edges: &[TopologyEdge], provenance: Provenance) -> Vec<(&str, &str)> {
    let mut found: Vec<(&str, &str)> = edges
        .iter()
        .filter(|e| e.edge_type == TopologyEdgeType::L2Adjacency && e.provenance == provenance)
        .map(|e| (e.source.as_str(), e.target.as_str()))
        .collect();
    found.sort_unstable();
    found
}

async fn reconcile(builder: &TopologyBuilder) -> ReconcileOutcome {
    builder
        .reconcile(
            &[iface("eth0", Some("192.168.1.10"))],
            &routes("192.168.1.1"),
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn polled_devices_and_what_is_plugged_to_them_are_in_the_graph() {
    let dir = tempfile::tempdir().unwrap();
    let (storage, store, builder) = setup(&dir).await;
    // `web` runs on the server; the router is the default gateway; the other two are behind it
    let builder = builder.with_services(vec![ServiceSpec {
        id: "web".to_string(),
        label: "web".to_string(),
        protocol: "http".to_string(),
        target: "10.0.0.5".to_string(),
        port: None,
        depends_on: None,
    }]);
    insert_device(
        &storage,
        "router",
        "192.168.1.1",
        "gw",
        Some("aa:00:00:00:00:01"),
    )
    .await;
    insert_device(
        &storage,
        "switch",
        "10.0.0.2",
        "sw",
        Some("aa:00:00:00:00:02"),
    )
    .await;
    insert_device(&storage, "server", "10.0.0.5", "srv", None).await;
    for (device, index, name) in [
        ("router", 1, "ge0"),
        ("router", 2, "ge1"),
        ("switch", 10, "Gi0/10"),
        ("switch", 11, "Gi0/11"),
        ("server", 2, "eth0"),
    ] {
        insert_port(&storage, device, index, name).await;
    }
    // Both ends report the same cable, and the router a second one, whose far port is unknown
    let router = "aa:00:00:00:00:01";
    let switch = "aa:00:00:00:00:02";
    insert_link(
        &storage,
        "router",
        (1, Some(1)),
        (switch, "Gi0/10", Some("sw")),
    )
    .await;
    insert_link(
        &storage,
        "switch",
        (5, Some(10)),
        (router, "ge0", Some("gw")),
    )
    .await;
    insert_link(&storage, "router", (2, Some(2)), (switch, "?", Some("sw"))).await;
    // The server has no LLDP-MIB: its name tells. The access points only have theirs, twice
    // the one of the factory
    insert_link(
        &storage,
        "switch",
        (6, Some(11)),
        ("srv-id", "eth0", Some("SRV")),
    )
    .await;
    insert_link(
        &storage,
        "switch",
        (7, None),
        ("ap-1", "1", Some("lobby ap")),
    )
    .await;
    insert_link(&storage, "switch", (8, None), ("ap-2", "1", Some("ubnt"))).await;
    insert_link(&storage, "switch", (9, None), ("ap-3", "1", Some("ubnt"))).await;

    let outcome = reconcile(&builder).await;
    assert!(outcome.changed());
    let edges = store.list_edges().await.unwrap();
    assert_eq!(
        links(&edges, Provenance::Lldp),
        [
            ("iface-router-1", "iface-switch-10"),
            ("iface-server-2", "iface-switch-11"),
            ("lldp-lobby_ap", "switch"),
            ("lldp-switch-8", "switch"),
            ("lldp-switch-9", "switch"),
        ]
    );
    assert!(has_edge(
        &edges,
        TopologyEdgeType::Contains,
        "switch",
        "iface-switch-10"
    ));
    // Who needs whom: the devices behind the gateway need it, and it is the router
    for (dependent, dependency) in [
        ("switch", "gateway-192.168.1.1"),
        ("server", "gateway-192.168.1.1"),
        ("gateway-192.168.1.1", "router"),
        ("web", "server"),
    ] {
        assert!(
            has_edge(&edges, TopologyEdgeType::DependsOn, dependent, dependency),
            "{dependent} -> {dependency}: {edges:#?}"
        );
    }
    assert!(!edges
        .iter()
        .any(|e| e.source == "router" && e.edge_type == TopologyEdgeType::DependsOn));
    let node = store.get_node("switch").await.unwrap().unwrap();
    assert_eq!(node.label, "sw");
    assert_eq!(node.properties["ip"], "10.0.0.2");
    assert_eq!(node.properties["tags"], serde_json::json!(["core"]));
    assert_eq!(node.state, NodeState::Unknown);
    let access_point = store.get_node("lldp-switch-8").await.unwrap().unwrap();
    assert_eq!(access_point.label, "ubnt");

    // A phone, which has a MAC address for a name, is plugged to a port of its own and leaves: that
    // is no change of the network, and nobody finds that address in the event
    let phone = ("10.0.0.77", "001122334455:P1", Some("SEP001122334455"));
    insert_port(&storage, "switch", 12, "Gi0/12").await;
    insert_link(&storage, "switch", (10, Some(12)), phone).await;
    let plugged = reconcile(&builder).await;
    let id = "lldp-switch-10";
    let node = store.get_node(id).await.unwrap().unwrap();
    assert_eq!(node.label, "SEP001122334455");
    sqlx::query("DELETE FROM snmp_lldp_neighbors WHERE local_port_num = 10")
        .execute(&storage.pool)
        .await
        .unwrap();
    let unplugged = reconcile(&builder).await;
    for outcome in [plugged, unplugged] {
        assert!(outcome.changed() && outcome.only_neighbors);
        assert_eq!(outcome.snapshot_id, None);
        let event = serde_json::to_string(&outcome.to_event()).unwrap();
        assert!(
            event.contains(id) && !event.contains("001122334455"),
            "{event}"
        );
    }
    // Another cable between two devices of ours is
    insert_port(&storage, "server", 3, "eth1").await;
    let server = ("srv-id", "eth1", Some("SRV"));
    insert_link(&storage, "switch", (11, Some(12)), server).await;
    let cabled = reconcile(&builder).await;
    assert!(!cabled.only_neighbors && cabled.snapshot_id.is_some());

    // Its state is the one of its polls, which is no change of the graph; and when it is no
    // longer polled, it goes with its ports
    insert_check(&storage, "switch", "Device", true).await;
    insert_check(&storage, "router", "Device", false).await;
    assert!(!reconcile(&builder).await.changed());
    let state = |id: &'static str| {
        let store = store.clone();
        async move { store.get_node(id).await.unwrap().unwrap().state }
    };
    assert_eq!(state("switch").await, NodeState::Online);
    assert_eq!(state("router").await, NodeState::Offline);
    assert_eq!(state("server").await, NodeState::Degraded);
    netwatch::snmp_store::prune_unknown_targets(&storage.pool, &["router".to_string()])
        .await
        .unwrap();
    reconcile(&builder).await;
    let nodes = store.list_nodes().await.unwrap();
    let left: Vec<&str> = nodes
        .iter()
        .map(|n| n.id.as_str())
        .filter(|id| ["switch", "server", "lldp-"].iter().any(|p| id.contains(p)))
        .collect();
    // What the router says about the switch is all that is known of it
    assert_eq!(left, ["lldp-sw"]);
}

#[tokio::test]
async fn neighbours_are_machines_and_not_addresses() {
    let dir = tempfile::tempdir().unwrap();
    let (storage, store, builder) = setup(&dir).await;
    let pool = &storage.pool;
    let (router, laptop, phone) = (
        "02:00:00:00:00:01",
        "02:00:00:00:00:02",
        "02:00:00:00:00:03",
    );
    let mut v6 = routes("192.168.1.1");
    v6.push(route("::", Some("fe80::1%eth0"), None, "eth0"));
    let ifaces = [iface("eth0", Some("192.168.1.10"))];
    let seen = [
        neighbor("192.168.1.1", router, 0),
        neighbor("fe80::1", router, 0),
        neighbor("192.168.1.20", laptop, 0),
        neighbor("fe80::20", laptop, 0),
        neighbor("2001:db8::20", laptop, 40),
        neighbor("fe80::30", phone, 600),
        // It left the day before yesterday, but the kernel still has it
        neighbor("192.168.1.99", "02:00:00:00:00:99", 2 * 86400),
    ];
    neighbor_store::record(pool, &seen, Utc::now())
        .await
        .unwrap();
    builder.reconcile(&ifaces, &v6).await.unwrap();
    let edges = store.list_edges().await.unwrap();
    assert_eq!(
        links(&edges, Provenance::Arp),
        [
            ("iface-eth0", "gateway-192.168.1.1"),
            ("iface-eth0", "gateway-fe80::1%eth0"),
            ("iface-eth0", "host-192.168.1.20"),
        ]
    );
    assert_eq!(
        links(&edges, Provenance::Ndp),
        [("iface-eth0", "host-n6")],
        "an address of IPv6 can be made from the MAC address, and everybody sees the ids"
    );
    // One router, and so one outage
    assert!(has_edge(
        &edges,
        TopologyEdgeType::DependsOn,
        "gateway-fe80::1%eth0",
        "gateway-192.168.1.1"
    ));
    let state = |id: &'static str| {
        let store = store.clone();
        async move { store.get_node(id).await.unwrap().unwrap().state }
    };
    assert_eq!(state("host-192.168.1.20").await, NodeState::Online);
    assert_eq!(state("host-n6").await, NodeState::Unknown);
    let phone = store.get_node("host-n6").await.unwrap().unwrap();
    assert_eq!(phone.label, "fe80::30%eth0");

    // A visitor is a change that nobody wants to be woken up for
    let visitor = neighbor("192.168.1.50", "02:00:00:00:00:50", 0);
    neighbor_store::record(pool, &[visitor], Utc::now())
        .await
        .unwrap();
    let event = builder.reconcile(&ifaces, &v6).await.unwrap().to_event();
    assert_eq!(event.metadata["only_neighbors"], true);
    assert_eq!(event.metadata["snapshot_id"], serde_json::Value::Null);
    assert_eq!(snapshot_count(&storage).await, 1, "nor another version");

    // Another card with the address of the gateway is something else, and the event, which
    // everybody can read, does not say which
    let other = "02:00:00:00:00:66";
    neighbor_store::record(pool, &[neighbor("192.168.1.1", other, 0)], Utc::now())
        .await
        .unwrap();
    let event = builder.reconcile(&ifaces, &v6).await.unwrap().to_event();
    assert_eq!(event.metadata["only_neighbors"], false);
    assert_eq!(snapshot_count(&storage).await, 2);
    assert_eq!(
        event.metadata["changes"],
        serde_json::json!({"gateway-192.168.1.1": ["mac"]})
    );
    let text = serde_json::to_string(&event).unwrap();
    assert!(!text.contains(other) && !text.contains(router), "{text}");
    let (rows, total) = neighbor_store::list(
        pool,
        &neighbor_store::NeighborFilter {
            interface: Some("eth0".to_string()),
            present: Some((true, Utc::now() - chrono::Duration::minutes(5))),
        },
        1,
        0,
    )
    .await
    .unwrap();
    assert_eq!((rows.len(), total), (1, 6));
    let gateway = rows.iter().find(|r| r.address == "192.168.1.1").unwrap();
    assert_eq!(gateway.previous_mac.as_deref(), Some(router));
    assert_eq!(gateway.mac, other);
    assert!(gateway.mac_changed_at.is_some());

    let pruned = neighbor_store::prune(pool, Utc::now(), 1).await.unwrap();
    assert_eq!(pruned, 1);
}

/// Windows keeps for days who has left, and does not tell since when.
#[tokio::test]
async fn a_neighbour_without_a_date_has_not_been_seen_now() {
    let dir = tempfile::tempdir().unwrap();
    let (storage, ..) = setup(&dir).await;
    let pool = &storage.pool;
    let start = Utc::now() - chrono::Duration::hours(3);
    let record = |known: Neighbor, hours: i64| async move {
        let now = start + chrono::Duration::hours(hours);
        neighbor_store::record(pool, &[known], now).await.unwrap();
        let filter = neighbor_store::NeighborFilter::default();
        let (rows, _) = neighbor_store::list(pool, &filter, 1, 0).await.unwrap();
        let seen: DateTime<Utc> = rows[0].last_seen.parse().unwrap();
        (seen - start).num_hours()
    };
    let undated = |mac: &str| Neighbor {
        reachable: false,
        seen_seconds_ago: None,
        ..neighbor("192.168.1.20", mac, 0)
    };
    let (laptop, phone) = ("02:00:00:00:00:20", "02:00:00:00:00:30");
    assert_eq!(record(undated(laptop), 0).await, 0, "it is new");
    assert_eq!(record(undated(laptop), 1).await, 0);
    assert_eq!(record(neighbor("192.168.1.20", laptop, 0), 2).await, 2);
    assert_eq!(record(undated(laptop), 3).await, 2);

    // Deleted while Windows lists it, it would be seen again the next time
    let days = |days: i64| start + chrono::Duration::days(days);
    record(undated(laptop), 24 * 40).await;
    assert_eq!(neighbor_store::prune(pool, days(40), 30).await.unwrap(), 0);
    assert_eq!(record(undated(laptop), 24 * 41).await, 2);
    assert_eq!(neighbor_store::prune(pool, days(70), 30).await.unwrap(), 0);
    assert_eq!(neighbor_store::prune(pool, days(72), 30).await.unwrap(), 1);

    record(neighbor("192.168.1.20", laptop, 0), 0).await;
    assert_eq!(record(undated(phone), 3).await, 3, "another card has it");
}

/// A router that lends its address to what is behind it (NAT): each device answers on a port.
#[tokio::test]
async fn devices_that_share_an_address_do_not_need_each_other() {
    let dir = tempfile::tempdir().unwrap();
    let (storage, store, builder) = setup(&dir).await;
    let builder = builder.with_services(vec![ServiceSpec {
        target: "10.0.0.9".to_string(),
        ..services()[0].clone()
    }]);
    let gateway = "gateway-192.168.1.1";
    let shared = [
        ("nat-1", "10.0.0.9"),
        ("nat-2", "10.0.0.9"),
        ("nat-3", "10.0.0.9"),
        ("router", "192.168.1.1"),
        ("behind-the-router", "192.168.1.1"),
    ];
    for (id, ip) in shared {
        insert_device(&storage, id, ip, id, None).await;
    }
    reconcile(&builder).await;
    let edges = store.list_edges().await.unwrap();
    let mut depends: Vec<(&str, &str)> = edges
        .iter()
        .filter(|e| e.edge_type == TopologyEdgeType::DependsOn)
        .map(|e| (e.source.as_str(), e.target.as_str()))
        .collect();
    depends.sort_unstable();
    assert_eq!(
        depends,
        [
            ("behind-the-router", gateway),
            ("nat-1", gateway),
            ("nat-2", gateway),
            ("nat-3", gateway),
            ("router", gateway),
            ("web", gateway),
        ]
    );
}

/// Whoever answers with the card of another machine for the address of the gateway must not make
/// the gateway depend on that machine: its outage would hide the one of the gateway.
#[tokio::test]
async fn a_gateway_never_depends_on_who_shares_its_card() {
    let dir = tempfile::tempdir().unwrap();
    let (storage, store, builder) = setup(&dir).await;
    insert_device(&storage, "printer", "192.168.1.50", "printer", None).await;
    let card = "02:00:00:00:00:50";
    let seen = [
        neighbor("192.168.1.50", card, 0),
        neighbor("fe80::1", card, 0),
    ];
    neighbor_store::record(&storage.pool, &seen, Utc::now())
        .await
        .unwrap();
    let mut routes = routes("192.168.1.1");
    routes.push(route("::", Some("fe80::1%eth0"), None, "eth0"));
    builder
        .reconcile(&[iface("eth0", Some("192.168.1.10"))], &routes)
        .await
        .unwrap();
    let edges = store.list_edges().await.unwrap();
    let gateway = "gateway-fe80::1%eth0";
    assert!(edges.iter().any(|e| e.target == gateway));
    assert!(!edges
        .iter()
        .any(|e| e.source == gateway && e.edge_type == TopologyEdgeType::DependsOn));
}
