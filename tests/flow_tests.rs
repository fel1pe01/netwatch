//! Traffic from flow records (Objective 6) end to end: the collector receives over UDP what
//! a real exporter sent (softflowd 1.0.0, `tests/fixtures/netflow/`), stores it, runs the
//! rules and the API serves the result; the last test runs the binary itself.
//!
//! The fixtures hold, in NetFlow v5, v9 and IPFIX, the same traffic: 192.0.2.10 downloads
//! from a web server, asks a DNS server and pings a host, and 192.0.2.66 tries five ports of
//! 192.0.2.80. v9 and IPFIX add an IPv6 connection, which v5 cannot carry.

#[path = "support/process.rs"]
mod process;

use netwatch::api::{router, AppState};
use netwatch::auth::{AuthConfig, AuthState, AuthUser, Role};
use netwatch::config::Config;
use netwatch::events::{EventBus, EventType};
use netwatch::flow_rules::{FlowRule, RuleKind};
use netwatch::flows::{self, FindingFilter, FlowCollector, FlowsConfig};
use netwatch::incidents::{IncidentEngine, IncidentState, IncidentStore};
use netwatch::rate_limit::{RateLimitConfig, RateLimiter};
use netwatch::ssrf::{SsrfConfig, SsrfState};
use netwatch::storage::Storage;
use reqwest::StatusCode;
use serde_json::{json, Value};
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const V5: &[u8] = include_bytes!("fixtures/netflow/softflowd-v5.bin");
const V9: &[u8] = include_bytes!("fixtures/netflow/softflowd-v9.bin");
const IPFIX: &[u8] = include_bytes!("fixtures/netflow/softflowd-ipfix.bin");
/// Bytes of the traffic, as nfdump adds them up.
const V5_BYTES: f64 = 15_654.0;
const V9_BYTES: f64 = 16_334.0;

const NO_FILTER: FindingFilter = FindingFilter {
    rule_id: None,
    source: None,
    active: None,
    since: None,
};

async fn storage() -> (Arc<Storage>, TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("flows.sqlite");
    let storage = Storage::connect(db.to_str().unwrap()).await.unwrap();
    (Arc::new(storage), dir)
}

fn from_loopback(rules: Vec<FlowRule>) -> FlowsConfig {
    FlowsConfig {
        enabled: true,
        listen: "127.0.0.1:0".into(),
        allowed_exporters: vec!["127.0.0.1".into()],
        rules,
        ..FlowsConfig::default()
    }
}

fn rule(kind: RuleKind, threshold: u64) -> FlowRule {
    let id = kind.as_str();
    serde_json::from_value(json!({
        "id": id, "type": id, "threshold": threshold, "resolve_after_seconds": 1
    }))
    .unwrap()
}

struct Collector {
    addr: SocketAddr,
    shutdown: CancellationToken,
    task: JoinHandle<()>,
}

impl Collector {
    async fn start(config: &FlowsConfig, pool: &SqlitePool, bus: &Arc<EventBus>) -> Self {
        let collector = FlowCollector::bind(config, pool.clone(), bus.clone())
            .await
            .unwrap()
            .with_window(Duration::from_millis(200));
        let addr = collector.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(collector.run(shutdown.clone()));
        Self {
            addr,
            shutdown,
            task,
        }
    }

    fn send(&self, datagram: &[u8]) {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.send_to(datagram, self.addr).unwrap();
    }

    /// Gives what has been sent the time to be read. It takes much less.
    async fn received(&self) {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    async fn stop(self) {
        self.shutdown.cancel();
        self.task.await.unwrap();
    }
}

async fn stored_bytes(pool: &SqlitePool) -> f64 {
    sqlx::query_scalar("SELECT TOTAL(bytes) FROM flow_stats")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Waits up to a minute for `check`: a busy machine may take that long to write.
async fn eventually<F: std::future::Future<Output = bool>>(what: &str, check: impl Fn() -> F) {
    for _ in 0..1200 {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

/// The API over `storage`, with the tokens `admin`, `operator`, `viewer` and `agent`.
async fn api(storage: Arc<Storage>, config: Config) -> String {
    let roles = [
        ("admin", Role::Administrator),
        ("operator", Role::Operator),
        ("viewer", Role::Viewer),
        ("agent", Role::Agent),
    ];
    let tokens: HashMap<String, AuthUser> = roles
        .into_iter()
        .map(|(name, role)| (name.to_string(), AuthUser::new(name.to_string(), role)))
        .collect();
    let state = AppState::new(
        storage,
        Arc::new(SsrfState::new(SsrfConfig::default()).unwrap()),
        Arc::new(AuthState::new(AuthConfig {
            enabled: true,
            tokens,
            ..AuthConfig::default()
        })),
        Arc::new(RateLimiter::new(RateLimitConfig {
            enabled: false,
            ..RateLimitConfig::default()
        })),
        Arc::new(config),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router(state)).await });
    url
}

async fn get(url: &str, path: &str, token: Option<&str>) -> (StatusCode, Value) {
    let mut request = reqwest::Client::new().get(format!("{url}{path}"));
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    let response = request.send().await.unwrap();
    let status = response.status();
    let text = response.text().await.unwrap();
    (status, serde_json::from_str(&text).unwrap_or(json!(text)))
}

async fn top(url: &str, query: &str) -> Value {
    let (status, body) = get(url, &format!("/api/v1/flows/top?{query}"), Some("operator")).await;
    assert_eq!(status, 200, "{query}: {body}");
    body
}

#[tokio::test]
async fn what_an_exporter_sends_is_ranked_by_the_api() {
    let (storage, _dir) = storage().await;
    let bus = Arc::new(EventBus::new());
    let collector = Collector::start(&from_loopback(vec![]), &storage.pool, &bus).await;
    collector.send(V9);
    eventually("the records", || async {
        stored_bytes(&storage.pool).await == V9_BYTES
    })
    .await;
    // The same conversations again: the rows of the bucket grow, or a new bucket starts
    collector.send(IPFIX);
    eventually("the second datagram", || async {
        stored_bytes(&storage.pool).await == 2.0 * V9_BYTES
    })
    .await;
    collector.stop().await;

    let mut config = Config::default();
    config.flows.enabled = true;
    config.snmp.targets = vec![serde_json::from_value(json!({
        "id": "edge-router", "address": "127.0.0.1", "version": "v2c", "community": "x"
    }))
    .unwrap()];
    sqlx::query(
        "INSERT INTO snmp_interfaces (target_id, if_index, if_name, if_descr, if_type, if_mtu, \
         speed_bps, admin_status, oper_status, in_octets, out_octets, counter_bits, in_errors, \
         out_errors, in_discards, out_discards, observed_at) \
         VALUES ('edge-router', 0, 'wan0', 'uplink', 6, 1500, 1000000000, 1, 1, 0, 0, 64, 0, 0, \
         0, 0, '2026-12-23T00:00:00Z')",
    )
    .execute(&storage.pool)
    .await
    .unwrap();
    let url = api(storage, config).await;

    // The biggest sender is the web server
    let body = top(&url, "group=src").await;
    assert_eq!(body["enabled"], true);
    assert_eq!(
        (&body["window"], &body["by"]),
        (&json!("1h"), &json!("bytes"))
    );
    assert_eq!(
        body["total"],
        json!({"bytes": 32_668.0, "packets": 68.0, "flows": 36.0})
    );
    assert_eq!(body["other"]["bytes"], 0.0);
    let first = &body["items"][0];
    assert_eq!(first["src"], "198.51.100.20");
    assert_eq!(first["bytes"], 28_960.0);
    assert_eq!(first["share_pct"], 88.65);
    assert!(first.get("dst").is_none() && first["last_seen_at"].is_string());
    assert_eq!(body["items"].as_array().unwrap().len(), 8);

    // Both directions of a service add up, whoever has the port
    let body = top(&url, "group=service&by=flows").await;
    let service = |port: u16| {
        let items = body["items"].as_array().unwrap();
        items.iter().find(|i| i["port"] == port).unwrap().clone()
    };
    let https = service(443);
    assert_eq!(
        (&https["protocol"], &https["service"]),
        (&json!("tcp"), &json!("https"))
    );
    assert_eq!(https["bytes"], 2.0 * (400.0 + 14_480.0 + 620.0 + 60.0));
    assert_eq!(service(53)["service"], "dns");
    assert_eq!(service(53)["flows"], 4.0);

    let body = top(&url, "group=conversation&address=2001:db8::10").await;
    assert_eq!(body["total"]["bytes"], 1360.0);
    let pair = &body["items"][0];
    assert_eq!(
        (&pair["src"], &pair["dst"]),
        (&json!("2001:db8::10"), &json!("2001:db8:1::443"))
    );
    assert_eq!(
        (&pair["protocol"], &pair["port"]),
        (&json!("tcp"), &json!(443))
    );

    let body = top(&url, "group=protocol&by=packets&limit=1").await;
    assert_eq!(body["items"].as_array().unwrap().len(), 1);
    assert_eq!(body["items"][0]["protocol"], "tcp");
    // Exporters and their interfaces take their names from the SNMP inventory
    let body = top(&url, "group=input_interface&protocol=icmp").await;
    let item = &body["items"][0];
    assert_eq!(
        (&item["exporter"], &item["target_id"]),
        (&json!("127.0.0.1"), &json!("edge-router"))
    );
    assert_eq!(
        (&item["if_index"], &item["if_name"]),
        (&json!(0), &json!("wan0"))
    );
    assert_eq!(
        (&item["bytes"], &item["share_pct"]),
        (&json!(336.0), &json!(100.0))
    );
    assert_eq!(
        top(&url, "group=exporter&exporter=192.0.2.1").await["items"],
        json!([])
    );

    for bad in [
        "window=2h",
        "group=color",
        "by=size",
        "protocol=http",
        "limit=0",
        "limit=101",
        "exporter=router",
        "address=1.2.3",
        "port=70000",
    ] {
        let path = format!("/api/v1/flows/top?{bad}");
        assert_eq!(get(&url, &path, Some("operator")).await.0, 400, "{bad}");
    }
}

#[tokio::test]
async fn only_operators_see_who_talks_to_whom() {
    let (storage, _dir) = storage().await;
    let url = api(storage, Config::default()).await;
    for path in ["/top", "/findings", "/rules"] {
        let path = format!("/api/v1/flows{path}");
        assert_eq!(get(&url, &path, None).await.0, 401);
        for (token, status) in [
            ("viewer", 403),
            ("agent", 403),
            ("operator", 200),
            ("admin", 200),
        ] {
            assert_eq!(
                get(&url, &path, Some(token)).await.0,
                status,
                "{path} {token}"
            );
        }
    }
    // Turned off, the answers say so
    let (_, body) = get(&url, "/api/v1/flows/top", Some("operator")).await;
    assert_eq!(
        (&body["enabled"], &body["items"]),
        (&json!(false), &json!([]))
    );
    let (_, body) = get(&url, "/api/v1/flows/rules", Some("operator")).await;
    assert_eq!(
        (&body["enabled"], &body["total"]),
        (&json!(false), &json!(4))
    );
    for rule in body["items"].as_array().unwrap() {
        for field in [
            "id",
            "data_source",
            "metric",
            "threshold",
            "enabled",
            "ignore_sources",
        ] {
            assert!(!rule[field].is_null(), "{field}: {rule}");
        }
    }
}

#[tokio::test]
async fn a_scan_opens_an_incident_that_ends_with_it() {
    let (storage, _dir) = storage().await;
    let bus = Arc::new(EventBus::new());
    let mut events = bus.subscribe();
    let incidents = Arc::new(IncidentStore::new(storage.pool.clone()));
    let engine = IncidentEngine::new(incidents.clone(), bus.subscribe(), 0);
    tokio::spawn(engine.run());

    // Five ports of 192.0.2.80; what it answers is not counted against it
    let config = from_loopback(vec![rule(RuleKind::PortScan, 5)]);
    let collector = Collector::start(&config, &storage.pool, &bus).await;
    collector.send(V5);
    eventually("the incident", || async {
        !incidents.list_open().await.unwrap().is_empty()
    })
    .await;
    let open = incidents.list_open().await.unwrap();
    assert_eq!(open.len(), 1, "{open:?}");
    assert_eq!(open[0].entity_id, "192.0.2.66");
    assert_eq!(open[0].dedup_key, "flow:port_scan:192.0.2.66:192.0.2.80");
    assert!(open[0].title.contains("port_scan"), "{}", open[0].title);
    let description = "192.0.2.66 tried 5 ports of 192.0.2.80 in a minute (threshold 5)";
    assert_eq!(open[0].description.as_deref(), Some(description));

    let event = events.recv().await.unwrap();
    assert_eq!(event.event_type, EventType::AnomalyDetected);
    assert_eq!(event.metadata["rule_id"], "port_scan");
    let anomaly = event.evidence.anomaly.unwrap();
    assert_eq!(
        (anomaly.current_value, anomaly.metric.as_str()),
        (5.0, "ports_per_minute")
    );
    assert_eq!(anomaly.description, description);
    // Viewers read events: the conversations are only in the finding
    assert!(event.evidence.raw.is_none());

    let url = api(storage.clone(), Config::default()).await;
    let findings = |query: &'static str| {
        let url = url.clone();
        async move {
            let path = format!("/api/v1/flows/findings?{query}");
            get(&url, &path, Some("operator")).await
        }
    };
    let (_, body) = findings("active=true&source=192.0.2.66&rule_id=port_scan").await;
    assert_eq!(body["total"], 1, "{body}");
    let finding = &body["items"][0];
    assert_eq!(
        (&finding["type"], &finding["target"]),
        (&json!("port_scan"), &json!("192.0.2.80"))
    );
    assert_eq!(
        (&finding["value"], &finding["threshold"]),
        (&json!(5.0), &json!(5.0))
    );
    assert_eq!(event.metadata["finding_id"], finding["id"]);
    let evidence = finding["evidence"].as_array().unwrap();
    let ports: Vec<u64> = evidence
        .iter()
        .map(|flow| flow["port"].as_u64().unwrap())
        .collect();
    assert_eq!(ports, [21, 22, 23, 25, 80]);
    let (status, body) = get(&url, "/api/v1/incidents", Some("viewer")).await;
    assert_eq!((status.as_u16(), &body["total"]), (200, &json!(1)));
    let shown = body.to_string();
    assert!(
        shown.contains("192.0.2.66 tried 5 ports of 192.0.2.80"),
        "{shown}"
    );
    assert!(
        !shown.contains("\"port\"") && !shown.contains("\"packets\""),
        "{shown}"
    );
    assert_eq!(findings("source=192.0.2.10").await.1["total"], 0);
    assert_eq!(findings("limit=0").await.0, 400);
    assert_eq!(findings("source=pc").await.0, 400);

    // Quiet: the finding ends and the incident is resolved
    let id = open[0].id.clone();
    eventually("the incident to be resolved", || async {
        let incident = incidents.find_by_id(&id).await.unwrap().unwrap();
        incident.state == IncidentState::Resolved
    })
    .await;
    assert_eq!(findings("active=true").await.1["total"], 0);
    let (_, body) = findings("active=false").await;
    assert!(body["items"][0]["ended_at"].is_string(), "{body}");
    collector.stop().await;
}

#[tokio::test]
async fn a_restart_keeps_the_last_minute_and_the_open_findings() {
    let (storage, _dir) = storage().await;
    let bus = Arc::new(EventBus::new());
    let mut config = from_loopback(vec![rule(RuleKind::PortScan, 5)]);
    config.rules[0].resolve_after_seconds = 3600;
    // A window longer than the test: everything is stored by the shutdown
    let long = |collector: FlowCollector| {
        let addr = collector.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let collector = collector.with_window(Duration::from_secs(600));
        let task = tokio::spawn(collector.run(shutdown.clone()));
        Collector {
            addr,
            shutdown,
            task,
        }
    };
    let mut ids = Vec::new();
    for run in 1..=2 {
        let collector = FlowCollector::bind(&config, storage.pool.clone(), bus.clone())
            .await
            .unwrap();
        let collector = long(collector);
        collector.send(V5);
        collector.received().await;
        collector.stop().await;
        assert_eq!(stored_bytes(&storage.pool).await, f64::from(run) * V5_BYTES);
        let (found, _) = flows::list_findings(&storage.pool, &NO_FILTER, 10, 0)
            .await
            .unwrap();
        assert_eq!(found.len(), 1, "the scan goes on: it is the same finding");
        ids.push(found[0].id.clone());
    }
    assert_eq!(ids[0], ids[1]);

    // Without the rule, its finding ends
    config.rules.clear();
    let collector = Collector::start(&config, &storage.pool, &bus).await;
    let active = FindingFilter {
        active: Some(true),
        ..FindingFilter::default()
    };
    eventually("the finding to end", || async {
        let (_, total) = flows::list_findings(&storage.pool, &active, 10, 0)
            .await
            .unwrap();
        total == 0
    })
    .await;
    collector.stop().await;
}

/// Its incident is open, and nothing would show what was found nor end it after a restart.
#[tokio::test]
async fn a_finding_that_the_database_refused_at_first_is_stored_later() {
    let (storage, _dir) = storage().await;
    let sql = |text: &'static str| sqlx::query(text).execute(&storage.pool);
    sql("CREATE TRIGGER busy BEFORE INSERT ON flow_findings \
         BEGIN SELECT RAISE(ABORT, 'busy'); END")
    .await
    .unwrap();
    let bus = Arc::new(EventBus::new());
    let mut events = bus.subscribe();
    let mut config = from_loopback(vec![rule(RuleKind::PortScan, 5)]);
    config.rules[0].resolve_after_seconds = 3600;
    let collector = Collector::start(&config, &storage.pool, &bus).await;
    collector.send(V5);
    let told = tokio::time::timeout(Duration::from_secs(60), events.recv());
    let told = told.await.unwrap().unwrap();
    assert_eq!(told.event_type, EventType::AnomalyDetected);
    let findings = || flows::list_findings(&storage.pool, &NO_FILTER, 10, 0);
    assert_eq!(findings().await.unwrap().1, 0);

    sql("DROP TRIGGER busy").await.unwrap();
    eventually("the finding", || async {
        collector.send(V5);
        findings().await.unwrap().1 == 1
    })
    .await;
    let finding = findings().await.unwrap().0.remove(0);
    assert_eq!(told.metadata["finding_id"], finding.id);
    assert_eq!((finding.kind, finding.ended_at), (RuleKind::PortScan, None));
    collector.stop().await;
}

#[tokio::test]
async fn after_a_restart_known_destinations_are_not_new() {
    let (storage, _dir) = storage().await;
    // 192.0.2.10 used the web server an hour ago and the DNS server the day before yesterday
    for (dst, hours) in [("198.51.100.20", 1), ("198.51.100.53", 47)] {
        let at = chrono::Utc::now() - chrono::Duration::hours(hours);
        sqlx::query(
            "INSERT INTO flow_stats VALUES (?, '192.0.2.1', '192.0.2.10', ?, 6, 443, 0, 0, 1, \
             100, 1, 1)",
        )
        .bind(at.timestamp())
        .bind(dst)
        .execute(&storage.pool)
        .await
        .unwrap();
    }
    let bus = Arc::new(EventBus::new());
    let config = from_loopback(vec![rule(RuleKind::NewDestinations, 2)]);
    let collector = Collector::start(&config, &storage.pool, &bus).await;
    collector.send(V5);
    let findings = || flows::list_findings(&storage.pool, &NO_FILTER, 10, 0);
    eventually("the finding", || async { findings().await.unwrap().1 > 0 }).await;
    collector.stop().await;
    // Without that history it would still be learning; the web server does not count
    let (found, total) = findings().await.unwrap();
    assert_eq!((total, found[0].source.as_str()), (1, "192.0.2.10"));
    assert_eq!(found[0].value, 2.0);
    let destinations: Vec<&str> = found[0].evidence.iter().map(|f| f.dst.as_str()).collect();
    assert_eq!(destinations, ["198.51.100.53", "203.0.113.7"]);
}

#[tokio::test]
async fn others_floods_and_rubbish_are_not_stored() {
    let (storage, _dir) = storage().await;
    let bus = Arc::new(EventBus::new());
    let mut config = from_loopback(vec![]);
    config.allowed_exporters = vec!["192.0.2.0/24".into()];
    let collector = Collector::start(&config, &storage.pool, &bus).await;
    collector.send(V5);
    collector.received().await;
    collector.stop().await;
    assert_eq!(stored_bytes(&storage.pool).await, 0.0);

    config.allowed_exporters = vec!["127.0.0.0/8".into()];
    config.max_datagrams_per_second = 5;
    let collector = Collector::start(&config, &storage.pool, &bus).await;
    // Rubbish does not stop the collector
    for rubbish in [
        &b""[..],
        &b"\x00\x05"[..],
        &b"GET / HTTP/1.1"[..],
        &V9[..100],
    ] {
        collector.send(rubbish);
    }
    for _ in 0..200 {
        collector.send(V5);
    }
    collector.received().await;
    collector.stop().await;
    let datagrams = stored_bytes(&storage.pool).await / V5_BYTES;
    assert!(
        (1.0..=5.0).contains(&datagrams),
        "{datagrams} datagrams stored"
    );
}

#[tokio::test]
async fn small_conversations_are_added_up_and_old_traffic_goes() {
    let (storage, _dir) = storage().await;
    let bus = Arc::new(EventBus::new());
    let config = FlowsConfig {
        max_conversations: 10,
        ..from_loopback(vec![])
    };
    let collector = Collector::start(&config, &storage.pool, &bus).await;
    collector.send(V9);
    collector.send(V9);
    collector.received().await;
    collector.stop().await;

    // 18 conversations: ten are stored and the rest is one row per protocol, so the totals
    // are right and the answer says what it cannot tell apart
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM flow_stats WHERE src_addr != '*'")
        .fetch_one(&storage.pool)
        .await
        .unwrap();
    assert_eq!(rows % 10, 0, "{rows}");
    assert_eq!(stored_bytes(&storage.pool).await, 2.0 * V9_BYTES);
    let url = api(storage.clone(), Config::default()).await;
    let body = top(&url, "group=src").await;
    let known: f64 = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["bytes"].as_f64().unwrap())
        .sum();
    let other = body["other"]["bytes"].as_f64().unwrap();
    assert!(other > 0.0);
    assert_eq!(known + other, 2.0 * V9_BYTES);
    // By protocol nothing is missing
    let body = top(&url, "group=protocol&protocol=6").await;
    assert_eq!(body["items"][0]["bytes"], body["total"]["bytes"]);

    let now = chrono::Utc::now();
    let later = now + chrono::Duration::days(8);
    assert_eq!(flows::prune(&storage.pool, now, 7, 90).await.unwrap(), 0);
    assert!(flows::prune(&storage.pool, later, 7, 90).await.unwrap() > 0);
    assert_eq!(stored_bytes(&storage.pool).await, 0.0);
}

/// The template documents the default rules: uncommenting them must change nothing but what
/// it shows of `flow-volume`.
#[test]
fn the_template_shows_the_default_rules() {
    let example = concat!(env!("CARGO_MANIFEST_DIR"), "/config.example.yaml");
    let original = std::fs::read_to_string(example).unwrap();
    let start = original
        .find("  # rules:\n  #   - id: \"flow-host-scan\"")
        .unwrap();
    let end = start + original[start..].find("\n\n").unwrap();
    let uncommented: String = original[start..end]
        .lines()
        .map(|line| format!("  {}\n", line.strip_prefix("  # ").unwrap()))
        .collect();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    let yaml = format!("{}{uncommented}{}", &original[..start], &original[end..]);
    std::fs::write(&path, yaml).unwrap();

    let written = Config::from_path(&path).unwrap().flows;
    written.validate().unwrap();
    let mut rules = serde_json::to_value(&written.rules).unwrap();
    let volume = rules[3].as_object_mut().unwrap();
    assert_eq!(volume["ignore_sources"], json!(["192.0.2.50"]));
    volume.insert("ignore_sources".into(), json!([]));
    volume.insert("ignore_ports".into(), json!([]));
    let default = Config::from_path(example.as_ref()).unwrap();
    assert_eq!(rules, serde_json::to_value(&default.flows.rules).unwrap());
    assert!(!default.flows.enabled);
}

// ---- The binary ------------------------------------------------------------

struct Process(std::process::Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port(udp: bool) -> u16 {
    let addr = if udp {
        UdpSocket::bind("127.0.0.1:0").unwrap().local_addr()
    } else {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
    };
    addr.unwrap().port()
}

#[tokio::test]
async fn the_binary_collects_flows_and_stores_them_when_stopped() {
    let dir = tempfile::tempdir().unwrap();
    let (http, udp) = (free_port(false), free_port(true));
    let mut config = Config::default();
    config.agent.listen = format!("127.0.0.1:{http}");
    config.discovery.monitor_gateways = false;
    config.flows = FlowsConfig {
        listen: format!("127.0.0.1:{udp}"),
        ..from_loopback(vec![])
    };
    let path = dir.path().join("config.yaml");
    std::fs::write(&path, yaml_serde::to_string(&config).unwrap()).unwrap();
    let log = std::fs::File::create(dir.path().join("log.txt")).unwrap();
    let mut process = Process(process::spawn(
        std::process::Command::new(env!("CARGO_BIN_EXE_netwatch"))
            .arg("--config")
            .arg(&path)
            .current_dir(dir.path())
            .env_remove("NETWATCH_STORAGE_PATH")
            .env_remove("NETWATCH_LISTEN")
            .stdout(log.try_clone().unwrap())
            .stderr(log),
    ));
    let metrics = || async {
        match reqwest::get(format!("http://127.0.0.1:{http}/metrics")).await {
            Ok(response) => response.text().await.unwrap_or_default(),
            Err(_) => String::new(),
        }
    };
    eventually("the server", || async { !metrics().await.is_empty() }).await;
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.send_to(V5, ("127.0.0.1", udp)).unwrap();
    eventually("the records in the metrics", || async {
        metrics()
            .await
            .contains("netwatch_flow_records_total{version=\"v5\"} 16")
    })
    .await;
    // Before the minute is over: it must not be lost
    process::stop(&process.0);
    let status = process.0.wait().unwrap();
    let log = std::fs::read_to_string(dir.path().join("log.txt")).unwrap();
    assert!(status.success(), "{log}");
    let db = dir.path().join("netwatch.sqlite");
    let storage = Storage::connect(db.to_str().unwrap()).await.unwrap();
    assert_eq!(stored_bytes(&storage.pool).await, V5_BYTES, "{log}");

    // A mistake in the section stops the start instead of running without it
    config.flows.allowed_exporters.clear();
    std::fs::write(&path, yaml_serde::to_string(&config).unwrap()).unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_netwatch"))
        .arg("--config")
        .arg(&path)
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(!output.status.success());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("flows.allowed_exporters"), "{error}");
}
