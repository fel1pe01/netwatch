//! Incremental topology discovery (Objective 2): reconciliation is idempotent,
//! removes what vanished, keeps nodes of other sources, derives visual states from
//! checks and builds the gateway/service edges the incident correlation uses.

use chrono::Utc;
use netwatch::discovery::interfaces::LocalInterface;
use netwatch::discovery::routing::RouteEntry;
use netwatch::events::{CheckEvidence, EntityType, EventBus, EventType};
use netwatch::incidents::{IncidentEngine, IncidentState, IncidentStore};
use netwatch::storage::Storage;
use netwatch::topology::{NodeState, Provenance, TopologyEdge, TopologyEdgeType};
use netwatch::topology_builder::{ServiceSpec, SnmpDeviceData, TopologyBuilder};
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
    builder
        .build_from_snmp(&[SnmpDeviceData {
            address: "10.0.0.1".parse().unwrap(),
            sys_name: Some("core-sw".to_string()),
            ..Default::default()
        }])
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

    assert!(
        store.get_node("device-10.0.0.1").await.unwrap().is_some(),
        "SNMP node kept"
    );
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
    sqlx::query(
        "INSERT INTO check_results (id, entity_id, entity_type, target, protocol, success, observed_at) \
         VALUES (?, ?, ?, 'x', 'icmp', ?, ?)",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(entity)
    .bind(entity_type)
    .bind(success)
    .bind(Utc::now().to_rfc3339())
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
