//! The API of the topology and of the neighbours, and `netwatch topology export`.

use assert_cmd::Command;
use chrono::{DateTime, Duration, Utc};
use netwatch::api::{router, AppState};
use netwatch::auth::{AuthConfig, AuthState, AuthUser, Role};
use netwatch::config::Config;
use netwatch::discovery::neighbors::Neighbor;
use netwatch::neighbor_store;
use netwatch::rate_limit::{RateLimitConfig, RateLimiter};
use netwatch::ssrf::{SsrfConfig, SsrfState};
use netwatch::storage::Storage;
use netwatch::topology::{
    NodeState, Provenance, TopologyEdge, TopologyEdgeType, TopologyNode, TopologyNodeType,
    TopologySnapshot,
};
use netwatch::topology_store::TopologyStore;
use predicates::prelude::*;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use tempfile::TempDir;

/// A server with a token per role, called like the role.
struct Server {
    base: String,
    storage: Arc<Storage>,
    dir: TempDir,
}

impl Server {
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.sqlite");
        let storage = Arc::new(Storage::connect(path.to_str().unwrap()).await.unwrap());
        let tokens = [
            ("administrator", Role::Administrator),
            ("operator", Role::Operator),
            ("viewer", Role::Viewer),
        ]
        .map(|(name, role)| (name.to_string(), AuthUser::new(name.to_string(), role)));
        let state = AppState::new(
            Arc::clone(&storage),
            Arc::new(SsrfState::new(SsrfConfig::default()).unwrap()),
            Arc::new(AuthState::new(AuthConfig {
                enabled: true,
                tokens: HashMap::from(tokens),
                public_paths: vec!["/health".to_string()],
                token_header: "Authorization".to_string(),
            })),
            Arc::new(RateLimiter::new(RateLimitConfig::default())),
            Arc::new(Config::default()),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/api/v1", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router(state)).await.unwrap() });
        Self { base, storage, dir }
    }

    async fn text(&self, role: &str, path: &str) -> (u16, String) {
        let response = reqwest::Client::new()
            .get(format!("{}{path}", self.base))
            .bearer_auth(role)
            .send()
            .await
            .unwrap();
        (response.status().as_u16(), response.text().await.unwrap())
    }

    async fn get(&self, role: &str, path: &str) -> Value {
        let (status, body) = self.text(role, path).await;
        assert_eq!(status, 200, "{path}: {body}");
        serde_json::from_str(&body).unwrap()
    }

    async fn refuses(&self, path: &str) {
        let (status, body) = self.text("administrator", path).await;
        assert_eq!(status, 400, "{path}: {body}");
    }
}

fn node(id: &str, node_type: TopologyNodeType, mac: &str) -> TopologyNode {
    let now = Utc::now();
    TopologyNode {
        id: id.to_string(),
        node_type,
        label: id.to_string(),
        properties: HashMap::from([("mac".to_string(), json!(mac))]),
        state: NodeState::Online,
        observed_at: now,
        created_at: now,
        updated_at: now,
    }
}

fn edge(source: &str, target: &str) -> TopologyEdge {
    let now = Utc::now();
    TopologyEdge {
        id: format!("nw:depends_on:{source}->{target}"),
        source: source.to_string(),
        target: target.to_string(),
        edge_type: TopologyEdgeType::DependsOn,
        provenance: Provenance::RoutingTable,
        confidence: 0.9,
        observed_at: now,
        created_at: now,
        updated_at: now,
    }
}

fn neighbor(address: &str, interface: &str, mac: &str, seen_seconds_ago: u32) -> Neighbor {
    Neighbor {
        address: address.parse().unwrap(),
        mac: mac.to_string(),
        interface: interface.to_string(),
        reachable: seen_seconds_ago == 0,
        seen_seconds_ago: Some(seen_seconds_ago),
        router: false,
    }
}

/// Every listing of neighbours: who may see the MAC addresses, the filters and the pages.
#[tokio::test]
async fn neighbours_are_listed_without_mac_addresses_for_viewers() {
    let server = Server::start().await;
    let pool = &server.storage.pool;
    let first: DateTime<Utc> = Utc::now() - Duration::hours(5);
    let hour = 3600;
    neighbor_store::record(
        pool,
        &[
            neighbor("192.0.2.9", "eth0", "02:00:5e:00:53:09", 0),
            neighbor("192.0.2.10", "eth0", "02:00:5e:00:53:10", 0),
        ],
        first,
    )
    .await
    .unwrap();
    // Another card has taken the first address; the second one is old
    neighbor_store::record(
        pool,
        &[
            neighbor("192.0.2.9", "eth0", "02:00:5e:00:53:99", 0),
            neighbor("192.0.2.10", "eth0", "02:00:5e:00:53:10", 5 * hour),
            neighbor("2001:db8::7", "eth1", "02:00:5e:00:53:07", 1),
        ],
        Utc::now(),
    )
    .await
    .unwrap();

    let all = server.get("operator", "/neighbors").await;
    assert_eq!(all["total"], 3, "{all}");
    let changed = &all["items"][0];
    assert_eq!(changed["address"], "192.0.2.9");
    assert_eq!(changed["mac"], "02:00:5e:00:53:99");
    assert_eq!(changed["previous_mac"], "02:00:5e:00:53:09");
    assert!(changed["mac_changed_at"].is_string());
    assert_eq!(
        (&changed["present"], &changed["reachable"]),
        (&json!(true), &json!(true))
    );
    assert_eq!(all["items"][2]["address"], "192.0.2.10");
    assert_eq!(all["items"][2]["present"], false);

    // A viewer knows that somebody took an address, not which cards they are
    let viewed = server.get("viewer", "/neighbors").await;
    assert!(!viewed.to_string().contains("02:00:5e"), "{viewed}");
    assert!(viewed["items"][0]["mac_changed_at"].is_string());
    assert_eq!(viewed["items"][0]["address"], "192.0.2.9");

    // Nor through an address made from the card
    let own = neighbor("fe80::5eff:fe00:5308", "eth2", "02:00:5e:00:53:08", 0);
    neighbor_store::record(pool, &[own], Utc::now())
        .await
        .unwrap();
    let path = "/neighbors?interface=eth2";
    let seen = server.get("operator", path).await;
    assert_eq!(seen["items"][0]["address"], "fe80::5eff:fe00:5308");
    let viewed = server.get("viewer", path).await;
    assert_eq!(viewed["items"][0]["address"], Value::Null);
    assert_eq!(viewed["items"][0]["id"], seen["items"][0]["id"]);
    sqlx::query("DELETE FROM neighbors WHERE interface = 'eth2'")
        .execute(pool)
        .await
        .unwrap();

    let of = |query: &str| format!("/neighbors?{query}");
    let addresses = |page: Value| -> Vec<String> {
        let items = page["items"].as_array().unwrap();
        items
            .iter()
            .map(|item| item["address"].as_str().unwrap().to_string())
            .collect()
    };
    for (query, expected) in [
        ("interface=eth1", vec!["2001:db8::7"]),
        ("present=false", vec!["192.0.2.10"]),
        ("present=true", vec!["192.0.2.9", "2001:db8::7"]),
        ("limit=1&offset=1", vec!["2001:db8::7"]),
        ("interface=nothing", vec![]),
    ] {
        let page = server.get("viewer", &of(query)).await;
        assert_eq!(addresses(page), expected, "{query}");
    }
    for query in ["limit=0", "limit=501", "offset=-1", "present=maybe"] {
        server.refuses(&of(query)).await;
    }
    server
        .refuses(&of(&format!("interface={}", "x".repeat(65))))
        .await;
}

#[tokio::test]
async fn lldp_neighbours_are_listed_by_device() {
    let server = Server::start().await;
    for (target, port, chassis, port_id) in [
        ("switch", 1, "02:00:5e:00:53:01", "ge-0/0/1"),
        ("switch", 2, "core-1", "0200.5e00.5302"),
        ("router", 1, "10.0.0.7", "eth0"),
    ] {
        sqlx::query(
            "INSERT INTO snmp_lldp_neighbors (target_id, local_port_num, remote_index, \
             local_port, chassis_id, port_id, sys_name, observed_at) \
             VALUES (?, ?, 1, 'Gi0/1', ?, ?, 'peer', '2026-12-24T00:00:00+00:00')",
        )
        .bind(target)
        .bind(port)
        .bind(chassis)
        .bind(port_id)
        .execute(&server.storage.pool)
        .await
        .unwrap();
    }
    let ids = |page: &Value| -> Vec<(Value, Value)> {
        let items = page["items"].as_array().unwrap();
        items
            .iter()
            .map(|i| (i["chassis_id"].clone(), i["port_id"].clone()))
            .collect()
    };
    let path = "/snmp/neighbors?target_id=switch";
    let seen = server.get("operator", path).await;
    assert_eq!(seen["total"], 2);
    assert_eq!(ids(&seen)[0].0, "02:00:5e:00:53:01");
    // For a viewer, what is a MAC address is not there and the rest is
    let viewed = server.get("viewer", path).await;
    assert_eq!(
        ids(&viewed),
        [
            (Value::Null, json!("ge-0/0/1")),
            (json!("core-1"), Value::Null)
        ]
    );
    // Wherever it is
    sqlx::query(
        "INSERT INTO snmp_lldp_neighbors (target_id, local_port_num, remote_index, local_port, \
         chassis_id, port_id, port_descr, sys_name, sys_descr, observed_at) \
         VALUES ('phones', 7, 1, '02:00:5e:00:53:07', '10.0.0.8', '02005E005308:P1', \
                 'card 0200.5e00.5308', 'SEP02005E005308', 'phone of 02-00-5e-00-53-08', 'x')",
    )
    .execute(&server.storage.pool)
    .await
    .unwrap();
    let path = "/snmp/neighbors?target_id=phones";
    let phone = &server.get("operator", path).await["items"][0];
    assert_eq!(phone["sys_name"], "SEP02005E005308");
    let phone = &server.get("viewer", path).await["items"][0];
    assert_eq!(phone["local_port"], "port 7");
    assert_eq!(phone["chassis_id"], "10.0.0.8");
    for hidden in ["port_id", "port_descr", "sys_name", "sys_descr"] {
        assert_eq!(phone[hidden], Value::Null, "{hidden}");
    }
    sqlx::query("DELETE FROM snmp_lldp_neighbors WHERE target_id = 'phones'")
        .execute(&server.storage.pool)
        .await
        .unwrap();
    let every = server.get("viewer", "/snmp/neighbors?limit=1").await;
    assert_eq!((&every["total"], &every["limit"]), (&json!(3), &json!(1)));
    assert_eq!(ids(&every), [(json!("10.0.0.7"), json!("eth0"))]);
    server.refuses("/snmp/neighbors?limit=0").await;
    server
        .refuses(&format!("/snmp/neighbors?target_id={}", "x".repeat(65)))
        .await;
}

/// The graph as a drawing, through the API and the command line, without properties.
#[tokio::test(flavor = "multi_thread")]
async fn the_topology_is_exported_as_a_drawing() {
    let server = Server::start().await;
    let store = TopologyStore::new(server.storage.pool.clone());
    for (id, kind) in [
        ("device-eth0", TopologyNodeType::Device),
        ("gateway-192.0.2.1", TopologyNodeType::Gateway),
    ] {
        let mut node = node(id, kind, "02:00:5e:00:53:01");
        node.label = id.replace('-', " ");
        store.upsert_node(&node).await.unwrap();
    }
    store
        .upsert_edge(&edge("device-eth0", "gateway-192.0.2.1"))
        .await
        .unwrap();

    let (status, mermaid) = server.text("viewer", "/topology?format=mermaid").await;
    assert_eq!(status, 200);
    assert!(mermaid.starts_with("graph TD\n"), "{mermaid}");
    assert!(
        mermaid.contains("n_device_eth0 -->|depends_on| n_gateway_192_0_2_1"),
        "{mermaid}"
    );
    let (_, dot) = server.text("viewer", "/topology?format=dot").await;
    assert!(dot.starts_with("digraph topology {"), "{dot}");
    for drawing in [&mermaid, &dot] {
        assert!(!drawing.contains("02:00:5e"), "{drawing}");
    }
    let plain = server.get("viewer", "/topology").await;
    assert_eq!(plain, server.get("viewer", "/topology?format=json").await);
    assert!(!plain.to_string().contains("02:00:5e"), "{plain}");
    server.refuses("/topology?format=png").await;

    // Nor in what the machine is called
    let mut phone = node("lldp-switch-1", TopologyNodeType::Device, "");
    phone.label = "SEP02005E005301".to_string();
    phone.properties = HashMap::from([
        ("sys_name".to_string(), json!("SEP02005E005301")),
        ("ip".to_string(), json!("fe80::5eff:fe00:5301%eth0")),
        ("evidence".to_string(), json!("lldp")),
    ]);
    store.upsert_node(&phone).await.unwrap();
    let mut router = node(
        "gateway-fe80::5eff:fe00:5302%eth0",
        TopologyNodeType::Gateway,
        "02:00:5e:00:53:02",
    );
    router.label = "fe80::5eff:fe00:5302%eth0".to_string();
    store.upsert_node(&router).await.unwrap();
    for format in ["json", "mermaid", "dot"] {
        let path = format!("/topology?format={format}");
        let (_, viewed) = server.text("viewer", &path).await;
        assert!(!viewed.contains("02005E005301"), "{viewed}");
        assert!(!viewed.contains("5eff:fe00:5301"), "{viewed}");
        assert!(viewed.contains("lldp-switch-1"), "{viewed}");
        // The address of a gateway is how its checks and its incidents call it
        assert!(viewed.contains("fe80::5eff:fe00:5302%eth0") || format == "mermaid");
        let (_, seen) = server.text("operator", &path).await;
        assert!(seen.contains("SEP02005E005301"), "{seen}");
    }
    for id in [&phone.id, &router.id] {
        sqlx::query("DELETE FROM topology_nodes WHERE id = ?")
            .bind(id)
            .execute(&server.storage.pool)
            .await
            .unwrap();
    }

    let export = |database: &str, format: &str| {
        let mut command = Command::cargo_bin("netwatch").unwrap();
        command
            .args(["topology", "export", "--format", format])
            .current_dir(server.dir.path())
            .env("NETWATCH_STORAGE_PATH", server.dir.path().join(database))
            .assert()
    };
    export("test.sqlite", "mermaid")
        .success()
        .stdout(mermaid.clone());
    export("test.sqlite", "dot").success().stdout(dot.clone());
    let json = export("test.sqlite", "json").success();
    let json: Value = serde_json::from_slice(&json.get_output().stdout).unwrap();
    assert_eq!(json["nodes"].as_array().unwrap().len(), 2);
    export("test.sqlite", "png")
        .failure()
        .stderr(predicate::str::contains("--format must be"));
    export("missing.sqlite", "dot")
        .failure()
        .stderr(predicate::str::contains("database not found"));
    assert!(!server.dir.path().join("missing.sqlite").exists());
}

#[tokio::test]
async fn two_versions_of_the_topology_are_compared() {
    let server = Server::start().await;
    let store = TopologyStore::new(server.storage.pool.clone());
    let router = node(
        "gateway-192.0.2.1",
        TopologyNodeType::Gateway,
        "02:00:5e:00:53:01",
    );
    let old = node("device-old", TopologyNodeType::Device, "02:00:5e:00:53:02");
    let version = |id: &str, minutes: i64, nodes: &[&TopologyNode], edges: Vec<TopologyEdge>| {
        TopologySnapshot {
            id: id.to_string(),
            timestamp: Utc::now() - Duration::minutes(minutes),
            nodes: nodes.iter().map(|n| (*n).clone()).collect(),
            edges,
        }
    };
    let link = edge("device-old", "gateway-192.0.2.1");
    store
        .create_snapshot(&version("first", 60, &[&router, &old], vec![link]))
        .await
        .unwrap();
    // The same router with another card, and without the other device
    let mut replaced = router.clone();
    replaced
        .properties
        .insert("mac".to_string(), json!("02:00:5e:00:53:99"));
    replaced.observed_at = Utc::now();
    store
        .create_snapshot(&version("second", 30, &[&replaced], vec![]))
        .await
        .unwrap();
    // Now it is down and there is another device: a state is not a change in the network
    replaced.state = NodeState::Offline;
    store.upsert_node(&replaced).await.unwrap();
    let new = node("device-new", TopologyNodeType::Device, "02:00:5e:00:53:03");
    store.upsert_node(&new).await.unwrap();

    let versions = server.get("viewer", "/topology/snapshots").await;
    assert_eq!(versions["total"], 2);
    assert_eq!(versions["items"][0]["id"], "second");
    let first = &versions["items"][1];
    assert_eq!(
        (&first["id"], &first["nodes"], &first["edges"]),
        (&json!("first"), &json!(2), &json!(1))
    );
    let page = server.get("viewer", "/topology/snapshots?limit=1").await;
    assert_eq!(page["items"].as_array().unwrap().len(), 1);

    let ids = |list: &Value| -> Vec<String> {
        let list = list.as_array().unwrap();
        list.iter()
            .map(|n| n["id"].as_str().unwrap().to_string())
            .collect()
    };
    let path = "/topology/diff?from=first&to=second";
    let compared = server.get("operator", path).await;
    assert_eq!(compared["from"]["id"], "first");
    let diff = &compared["diff"];
    assert_eq!(ids(&diff["removed_nodes"]), ["device-old"]);
    assert_eq!(diff["removed_edges"].as_array().unwrap().len(), 1);
    assert_eq!(ids(&diff["added_nodes"]), [""; 0]);
    let change = &diff["changed_nodes"][0];
    assert_eq!(change[0]["properties"]["mac"], "02:00:5e:00:53:01");
    assert_eq!(change[1]["properties"]["mac"], "02:00:5e:00:53:99");
    // To a viewer nothing changed in the router
    let viewed = server.get("viewer", path).await;
    assert_eq!(viewed["diff"]["changed_nodes"], json!([]));
    assert!(!viewed.to_string().contains("02:00:5e"), "{viewed}");

    // Without `to`, up to now
    let since = server.get("operator", "/topology/diff?from=second").await;
    assert_eq!(since["to"]["id"], "current");
    assert_eq!(ids(&since["diff"]["added_nodes"]), ["device-new"]);
    assert_eq!(since["diff"]["changed_nodes"], json!([]));

    let (status, _) = server
        .text("viewer", "/topology/diff?from=first&to=nothing")
        .await;
    assert_eq!(status, 404);
    server.refuses("/topology/diff").await;
    server.refuses("/topology/snapshots?limit=0").await;
}
