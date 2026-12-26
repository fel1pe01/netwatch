//! Expected inventory against what there is: through the job, the report, the incident engine
//! and the API.

use chrono::{DateTime, Duration, Utc};
use netwatch::config::Config;
use netwatch::discovery::interfaces::LocalInterface;
use netwatch::discovery::neighbors::Neighbor;
use netwatch::discovery::routing::RouteEntry;
use netwatch::discovery::source::MockDiscoverySource;
use netwatch::drift::{export, report, DriftReport, DriftWatcher, Kind};
use netwatch::events::{Event, EventBus, EventType};
use netwatch::incidents::{IncidentEngine, IncidentState, IncidentStore};
use netwatch::inventory::InventoryConfig;
use netwatch::storage::Storage;
use std::sync::Arc;

const MAC: &str = "aa:bb:cc:00:00:05";

fn config(inventory: &str) -> Config {
    let mut config = Config::default();
    let targets = r#"[{id: sw-1, address: 10.0.0.2, version: v2c, community: x}]"#;
    config.snmp.targets = yaml_serde::from_str(targets).unwrap();
    config.inventory = yaml_serde::from_str(inventory).unwrap();
    config.inventory.enabled = true;
    config.validate().unwrap();
    config
}

fn invalid(inventory: &str) -> String {
    let mut config = config("subnets: [10.0.0.0/24]");
    config.inventory = yaml_serde::from_str(inventory).unwrap();
    config.validate().unwrap_err().to_string()
}

fn route(destination: &str, mask: Option<&str>, gateway: Option<&str>) -> RouteEntry {
    RouteEntry {
        destination: destination.to_string(),
        gateway: gateway.map(str::to_string),
        interface: "eth0".to_string(),
        metric: Some(100),
        mask: mask.map(str::to_string),
        evidence: "routing_table",
    }
}

/// `eth0`, 10.0.0.9/24, with 10.0.0.1 as the way out.
fn network() -> MockDiscoverySource {
    MockDiscoverySource {
        interfaces: vec![LocalInterface {
            name: "eth0".to_string(),
            oper_state: Some("up".to_string()),
            ipv4: Some("10.0.0.9".to_string()),
            ipv6: None,
            mac: Some("aa:bb:cc:00:00:09".to_string()),
            mtu: Some(1500),
            evidence: "local_interface",
        }],
        routes: vec![
            route("0.0.0.0", None, Some("10.0.0.1")),
            route("10.0.0.0", Some("255.255.255.0/24"), None),
        ],
        ..Default::default()
    }
}

struct Net {
    _dir: tempfile::TempDir,
    storage: Storage,
    now: DateTime<Utc>,
}

impl Net {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.sqlite");
        let storage = Storage::connect(path.to_str().unwrap()).await.unwrap();
        let now = Utc::now();
        Self {
            _dir: dir,
            storage,
            now,
        }
    }

    async fn sees(&self, address: &str, mac: &str, ago: Duration) {
        let neighbor = Neighbor {
            address: address.parse().unwrap(),
            mac: mac.to_string(),
            interface: "eth0".to_string(),
            reachable: true,
            seen_seconds_ago: Some(0),
            router: false,
        };
        let pool = &self.storage.pool;
        netwatch::neighbor_store::record(pool, &[neighbor], self.now - ago)
            .await
            .unwrap();
    }

    async fn check(&self, entity: &str, success: bool, ago: Duration) {
        sqlx::query(
            "INSERT INTO check_results (id, entity_id, entity_type, target, protocol, success, \
               observed_at) VALUES (?, ?, 'device', 'x', 'icmp', ?, ?)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(entity)
        .bind(success)
        .bind((self.now - ago).to_rfc3339())
        .execute(&self.storage.pool)
        .await
        .unwrap();
    }

    async fn polled(&self, model: Option<&str>, ago: Duration) {
        let at = (self.now - ago).to_rfc3339();
        sqlx::query(
            "INSERT OR REPLACE INTO snmp_devices (target_id, address, sys_name, model, \
               last_polled_at, last_success_at) VALUES ('sw-1', '10.0.0.2:161', 'Core', ?, ?, ?)",
        )
        .bind(model)
        .bind(&at)
        .bind(&at)
        .execute(&self.storage.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT OR REPLACE INTO snmp_interfaces VALUES \
               ('sw-1', 7, 'Gi0/7', 'uplink', 6, 1500, 1000000000, 1, 2, 0, 0, 64, 0, 0, 0, 0, \
                NULL, NULL, ?, 20)",
        )
        .bind(&at)
        .execute(&self.storage.pool)
        .await
        .unwrap();
    }

    async fn report(&self, source: &MockDiscoverySource, config: &Config) -> DriftReport {
        let pool = &self.storage.pool;
        report(pool, source, config, self.now).await.unwrap()
    }
}

/// `kind name field expected>actual` of each finding.
fn told(report: &DriftReport) -> Vec<String> {
    let text = |v: &Option<String>| v.clone().unwrap_or("-".to_string());
    let items = report.items.iter();
    items
        .map(|i| {
            let kind = format!("{:?}", i.kind).to_lowercase();
            let (expected, actual) = (text(&i.expected), text(&i.actual));
            format!("{kind} {} {} {expected}>{actual}", i.name, text(&i.field))
        })
        .collect()
}

#[tokio::test]
async fn what_is_as_expected_is_not_told() {
    let net = Net::new().await;
    net.sees("10.0.0.5", MAC, Duration::minutes(5)).await;
    net.polled(Some("C9300"), Duration::minutes(1)).await;
    let config = config(
        "devices:
  - {id: printer, address: 10.0.0.5, mac: AABB.CC00.0005}
  - {id: laptop, mac: aa-bb-cc-00-00-05}
  - {id: sw-1, model: c9300, sys_name: core}
interfaces:
  - {name: eth0, address: 10.0.0.9, mtu: 1500, state: up}
  - {device: sw-1, name: gi0/7, state: down, speed_mbps: 1000, vlan: 20, mtu: 1500}
routes: [{destination: default, gateway: 10.0.0.1, interface: eth0}]
subnets: [10.0.0.0/24]
report_unexpected: [device, interface, route, subnet]",
    );
    let report = net.report(&network(), &config).await;
    assert_eq!(told(&report), Vec::<String>::new());
    assert_eq!((report.listed, report.as_expected), (7, 7));
}

#[tokio::test]
async fn every_difference_is_told_with_both_values() {
    let net = Net::new().await;
    net.sees("10.0.0.5", MAC, Duration::minutes(5)).await;
    net.sees("10.0.0.77", "aa:bb:cc:00:00:77", Duration::minutes(5))
        .await;
    net.polled(Some("C9300"), Duration::minutes(1)).await;
    let config = config(
        "devices:
  - {id: moved, address: 10.0.0.6, mac: 'aa:bb:cc:00:00:05'}
  - {id: sw-1, model: C9500, serial_number: X1}
interfaces:
  - {name: eth0, address: 10.0.0.10, mtu: 9000}
  - {name: eth1}
  - {device: sw-1, name: Gi0/7, state: up, vlan: 30}
  - {device: sw-1, name: Gi0/8}
routes:
  - {destination: default, gateway: 10.0.0.254}
  - {destination: 172.16.0.0/12}
subnets: [10.1.0.0/24]
report_unexpected: [device, interface, route, subnet]",
    );
    let report = net.report(&network(), &config).await;
    assert_eq!(
        told(&report),
        [
            "missing eth1 - ->-",
            "missing sw-1/Gi0/8 - ->-",
            "missing 172.16.0.0/12 - ->-",
            "missing 10.1.0.0/24 - ->-",
            "different moved address 10.0.0.6>10.0.0.5",
            "different sw-1 model C9500>C9300",
            "different eth0 address 10.0.0.10>10.0.0.9",
            "different eth0 mtu 9000>1500",
            "different sw-1/Gi0/7 state up>down",
            "different sw-1/Gi0/7 vlan 30>20",
            "different default via 10.0.0.254 gateway 10.0.0.254>10.0.0.1",
            "unexpected host-n2 - ->-",
            "unexpected 10.0.0.0/24 - ->-",
            // It has no serial number to give: nobody can say that it is another one
            "unverified sw-1 serial_number X1>-",
        ]
    );
    let table = report.to_markdown();
    assert!(table.contains("| different | device | sw-1 | model | C9500 | C9300 |"));
    let machine = report.items.iter().find(|i| i.name == "host-n2").unwrap();
    assert_eq!(machine.entity_id, "host-10.0.0.77");
    let detail = machine.detail.as_deref().unwrap();
    assert!(detail.starts_with("10.0.0.77 in eth0 since 2"), "{detail}");
    assert_eq!(report.as_expected, 0);
}

#[tokio::test]
async fn a_device_is_missing_only_if_somebody_looked_for_it() {
    let net = Net::new().await;
    net.sees("10.0.0.5", MAC, Duration::hours(30)).await;
    net.check("gateway-10.0.0.1", false, Duration::hours(30))
        .await;
    net.check("gateway-10.0.0.1", false, Duration::hours(1))
        .await;
    net.check("gateway-10.0.0.3", false, Duration::hours(1))
        .await;
    net.check("gateway-10.0.0.4", true, Duration::hours(2))
        .await;
    let config = config(
        "devices:
  - {id: gone, address: 10.0.0.5}
  - {id: silent, address: 10.0.0.1}
  - {id: new, address: 10.0.0.3}
  - {id: alive, address: 10.0.0.4}
  - {id: elsewhere, address: 192.0.2.1}",
    );
    let report = net.report(&network(), &config).await;
    assert_eq!(
        told(&report),
        [
            "missing gone - ->-",
            "missing silent - ->-",
            "unverified elsewhere - ->-",
            "unverified new - ->-"
        ]
    );
}

#[tokio::test]
async fn an_address_of_ipv6_does_not_mean_that_the_one_of_ipv4_changed() {
    let net = Net::new().await;
    net.sees("10.0.0.5", MAC, Duration::hours(30)).await;
    net.sees("fe80::5", MAC, Duration::minutes(5)).await;
    let config = config("devices: [{id: printer, address: 10.0.0.5, mac: 'aa:bb:cc:00:00:05'}]");
    let report = net.report(&network(), &config).await;
    assert_eq!(told(&report), Vec::<String>::new());
}

#[tokio::test]
async fn what_cannot_be_read_is_not_a_difference() {
    let net = Net::new().await;
    net.polled(Some("C9300"), Duration::hours(2)).await;
    let config = config(
        "devices: [{id: sw-1, model: other}]
interfaces: [{name: eth0}, {device: sw-1, name: Gi0/9}]
routes: [{destination: default}]
subnets: [10.0.0.0/24]
report_unexpected: [interface, route, subnet]",
    );
    let source = MockDiscoverySource {
        should_fail_interfaces: true,
        should_fail_routes: true,
        ..Default::default()
    };
    let report = net.report(&source, &config).await;
    assert_eq!(report.items.len(), 5, "{:?}", told(&report));
    assert!(report.items.iter().all(|i| i.kind == Kind::Unverified));
    assert_eq!(report.failures.len(), 2);
    assert!(!report.differs());
}

struct Watch {
    net: Net,
    bus: Arc<EventBus>,
    events: tokio::sync::broadcast::Receiver<Event>,
    engine: IncidentEngine,
}

impl Watch {
    async fn new() -> Self {
        let net = Net::new().await;
        let bus = Arc::new(EventBus::new());
        let store = Arc::new(IncidentStore::new(net.storage.pool.clone()));
        Self {
            events: bus.subscribe(),
            engine: IncidentEngine::new(store, bus.subscribe(), 300),
            net,
            bus,
        }
    }

    /// Runs the job some minutes after the start, and returns what it announces.
    async fn run(
        &mut self,
        source: MockDiscoverySource,
        config: &Config,
        minutes: i64,
    ) -> Vec<Event> {
        let config = Arc::new(config.clone());
        let pool = self.net.storage.pool.clone();
        let watcher = DriftWatcher::new(pool, Arc::new(source), config, self.bus.clone());
        let now = self.net.now + Duration::minutes(minutes);
        let _ = watcher.run(now).await;
        let mut events = Vec::new();
        while let Ok(event) = self.events.try_recv() {
            self.engine.process_event(event.clone()).await.unwrap();
            events.push(event);
        }
        events
    }

    async fn open(&self) -> usize {
        let open = self.engine.store.list_open().await.unwrap();
        open.iter()
            .filter(|i| i.state == IncidentState::Open)
            .count()
    }
}

fn with_mtu(mtu: u32) -> MockDiscoverySource {
    let mut source = network();
    source.interfaces[0].mtu = Some(mtu);
    source
}

#[tokio::test]
async fn a_difference_that_lasts_opens_an_incident_until_it_ends() {
    let mut watch = Watch::new().await;
    let config = config("interfaces: [{name: eth0, mtu: 1500}]");
    assert!(watch.run(with_mtu(1400), &config, 0).await.is_empty());
    // One that passes is not announced
    assert!(watch.run(with_mtu(1500), &config, 5).await.is_empty());
    assert!(watch.run(with_mtu(1400), &config, 10).await.is_empty());
    assert!(watch.run(with_mtu(1400), &config, 15).await.is_empty());
    let events = watch.run(with_mtu(1400), &config, 20).await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_type, EventType::InventoryDrift);
    // It says when it changed, not when it was announced
    assert_eq!(events[0].event_ts, watch.net.now + Duration::minutes(10));
    let open = watch.engine.store.list_open().await.unwrap();
    assert_eq!(open[0].title, "Inventory drift: interface eth0");
    assert_eq!(
        open[0].description.as_deref(),
        Some("interface eth0: mtu is 1400 and not 1500")
    );
    assert_eq!(open[0].entity_id, "iface-eth0");

    // Once; again if it changes to something else; and it lasts while it cannot be read
    assert!(watch.run(with_mtu(1400), &config, 25).await.is_empty());
    assert_eq!(watch.run(with_mtu(1300), &config, 30).await.len(), 1);
    let unread = MockDiscoverySource {
        should_fail_interfaces: true,
        ..network()
    };
    assert!(watch.run(unread, &config, 35).await.is_empty());
    assert_eq!(watch.open().await, 1);

    let events = watch.run(with_mtu(1500), &config, 40).await;
    assert_eq!(events[0].event_type, EventType::InventoryRestored);
    assert_eq!(watch.open().await, 0);
    let incident = &watch.engine.store.list_all(10, 0).await.unwrap()[0];
    assert_eq!(incident.state, IncidentState::Resolved);
    assert!(!netwatch::drift::pending(&watch.net.storage.pool)
        .await
        .unwrap());
}

#[tokio::test]
async fn an_incident_lasts_while_something_differs() {
    let mut watch = Watch::new().await;
    watch.net.sees("10.0.0.5", MAC, Duration::hours(30)).await;
    let config = config(&format!(
        "devices: [{{id: printer, address: 10.0.0.5, mac: '{MAC}'}}]"
    ));
    assert!(watch.run(network(), &config, 0).await.is_empty());
    let events = watch.run(network(), &config, 10).await;
    let message = events[0].metadata["message"].as_str().unwrap().to_string();
    // The time is written without a fraction, which looks like a MAC address
    let since = (watch.net.now - Duration::hours(30)).format("%Y-%m-%dT%H:%M:%SZ");
    assert_eq!(
        message,
        format!("device printer: missing (not seen since {since})")
    );

    // It comes back with another address: the same incident, that says so
    watch.net.sees("10.0.0.6", MAC, Duration::zero()).await;
    let events = watch.run(network(), &config, 20).await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_type, EventType::InventoryDrift);
    let moved = "address is 10.0.0.6 and not 10.0.0.5";
    let raw = events[0].evidence.raw.as_ref().unwrap();
    assert_eq!(raw["differences"][0], moved);
    let all = watch.engine.store.list_all(10, 0).await.unwrap();
    assert_eq!((all.len(), watch.open().await), (1, 1));

    watch.net.sees("10.0.0.5", MAC, Duration::zero()).await;
    let events = watch.run(network(), &config, 30).await;
    assert_eq!(events[0].event_type, EventType::InventoryRestored);
    assert_eq!(watch.open().await, 0);
}

#[tokio::test]
async fn many_announcements_are_spread_over_the_runs() {
    let mut watch = Watch::new().await;
    let names: Vec<String> = (0..150).map(|n| format!("{{name: down{n}}}")).collect();
    let mut config = config(&format!(
        "{{interfaces: [{}], confirm_after_seconds: 0}}",
        names.join(", ")
    ));
    let mut announced = Vec::new();
    for run in 0..3 {
        announced.push(watch.run(network(), &config, run).await.len());
    }
    assert_eq!(announced, [100, 50, 0]);
    assert_eq!(watch.open().await, 150);
    config.inventory.enabled = false;
    let mut ended = Vec::new();
    for run in 3..6 {
        ended.push(watch.run(network(), &config, run).await.len());
    }
    assert_eq!(ended, [100, 50, 0]);
    assert_eq!(watch.open().await, 0);
}

#[tokio::test]
async fn turning_the_inventory_off_ends_what_it_announced() {
    let mut watch = Watch::new().await;
    let mut config = config("{interfaces: [{name: eth1}], confirm_after_seconds: 0}");
    assert_eq!(watch.run(network(), &config, 0).await.len(), 1);
    config.inventory.enabled = false;
    let events = watch.run(network(), &config, 5).await;
    assert_eq!(events[0].event_type, EventType::InventoryRestored);
    assert_eq!(watch.open().await, 0);
}

#[tokio::test]
async fn invented_machines_do_not_flood_the_incidents() {
    let mut watch = Watch::new().await;
    for n in 1..=150 {
        let (address, mac) = (format!("10.0.0.{n}"), format!("aa:bb:cc:00:01:{n:02x}"));
        watch.net.sees(&address, &mac, Duration::minutes(1)).await;
    }
    let config = config("{report_unexpected: [device], confirm_after_seconds: 0}");
    assert_eq!(watch.run(network(), &config, 0).await.len(), 20);
    assert!(watch.run(network(), &config, 5).await.is_empty());
    let report = watch.net.report(&network(), &config).await;
    assert_eq!((report.items.len(), report.truncated), (100, true));
}

#[tokio::test]
async fn an_unexpected_entity_that_is_still_there_is_not_over() {
    let mut watch = Watch::new().await;
    let config = config("{report_unexpected: [device, interface], confirm_after_seconds: 0}");
    let with = |names: &[&str], count: usize| {
        let mut source = network();
        let eth0 = source.interfaces[0].clone();
        source.interfaces.clear();
        for name in names {
            for n in 0..count {
                let mut interface = eth0.clone();
                interface.name = format!("{name}{n}");
                source.interfaces.push(interface);
            }
        }
        source
    };
    // A machine is the same one with whatever address of its card is in use
    let card = "aa:bb:cc:00:00:77";
    watch.net.sees("10.0.0.77", card, Duration::hours(23)).await;
    watch.net.sees("fe80::77", card, Duration::zero()).await;
    assert_eq!(watch.run(with(&["z"], 5), &config, 0).await.len(), 6);
    let later = watch.run(with(&["z"], 5), &config, 120).await;
    assert_eq!(later.len(), 0, "{later:?}");

    // And others that come first in the list do not push it out
    let events = watch.run(with(&["a", "z"], 100), &config, 125).await;
    assert!(events
        .iter()
        .all(|e| e.event_type == EventType::InventoryDrift));
    assert_eq!(watch.open().await, 20);
}

#[tokio::test]
async fn no_event_and_no_answer_for_viewers_has_a_mac_address() {
    let mut watch = Watch::new().await;
    watch
        .net
        .sees("10.0.0.5", "aa:bb:cc:00:00:66", Duration::minutes(1))
        .await;
    watch
        .net
        .sees("fe80::1", "aa:bb:cc:00:00:67", Duration::minutes(1))
        .await;
    let config = config(&format!(
        "{{devices: [{{id: printer, address: 10.0.0.5, mac: '{MAC}'}}], \
           report_unexpected: [device], confirm_after_seconds: 0}}"
    ));
    let events = watch.run(network(), &config, 0).await;
    assert_eq!(events.len(), 2);
    let said = serde_json::to_string(&events).unwrap();
    assert!(!said.contains("aa:bb:cc"), "{said}");
    assert!(said.contains("its MAC address is not the expected one"));
    let report = watch.net.report(&network(), &config).await;
    assert!(serde_json::to_string(&report).unwrap().contains(MAC));
    let hidden = report.without_macs();
    assert!(!serde_json::to_string(&hidden).unwrap().contains("aa:bb:cc"));
    assert!(!hidden.to_markdown().contains("aa:bb:cc"));
}

#[tokio::test]
async fn what_there_is_now_can_be_exported_and_differs_in_nothing() {
    let net = Net::new().await;
    net.sees("10.0.0.5", MAC, Duration::minutes(5)).await;
    net.sees("fe80::7", "aa:bb:cc:00:00:07", Duration::minutes(5))
        .await;
    net.polled(Some("C9300"), Duration::minutes(1)).await;
    let mut config = config("subnets: [10.0.0.0/24]");
    let yaml = export(&net.storage.pool, &network(), &config)
        .await
        .unwrap();
    let section: std::collections::HashMap<String, InventoryConfig> =
        yaml_serde::from_str(&yaml).unwrap();
    config.inventory = section["inventory"].clone();
    config.inventory.report_unexpected =
        yaml_serde::from_str("[device, interface, route, subnet]").unwrap();
    config.validate().unwrap();
    let report = net.report(&network(), &config).await;
    assert!(!report.differs(), "{:?}\n{yaml}", told(&report));
    assert_eq!(report.listed, 6, "{yaml}");
}

#[tokio::test]
async fn what_is_exported_is_a_valid_inventory() {
    let net = Net::new().await;
    // A router with only the address made from its MAC address
    let (router, mac) = ("fe80::a8bb:ccff:fe00:8", "aa:bb:cc:00:00:08");
    net.sees(router, mac, Duration::minutes(5)).await;
    let mut source = network();
    let mut through = route("::", Some("::/0"), Some(router));
    source.routes.push(through.clone());
    through.interface = "eth1".to_string();
    source.routes.push(through);
    let mut config = config("subnets: [10.0.0.0/24]");
    let targets = "[{id: sw-1, address: 10.0.0.2, version: v2c, community: x}, \
                    {id: sw-1-bis, address: 10.0.0.2, port: 1161, version: v2c, community: x}]";
    config.snmp.targets = yaml_serde::from_str(targets).unwrap();
    let yaml = export(&net.storage.pool, &source, &config).await.unwrap();
    let section: std::collections::HashMap<String, InventoryConfig> =
        yaml_serde::from_str(&yaml).unwrap();
    config.inventory = section["inventory"].clone();
    config.validate().unwrap();
    let ids: Vec<&str> = config
        .inventory
        .devices
        .iter()
        .map(|d| d.id.as_str())
        .collect();
    assert_eq!(ids, ["sw-1", "host-n1"], "{yaml}");
    let report = net.report(&source, &config).await;
    assert!(!report.differs(), "{:?}\n{yaml}", told(&report));
}

/// Each system has its own name for the interface of the host with itself.
#[tokio::test]
async fn the_loopback_is_neither_unexpected_nor_exported() {
    let net = Net::new().await;
    let mut source = network();
    for (name, address) in [
        ("lo", "10.97.0.1"),
        ("lo0", "10.98.0.1"),
        ("Loopback Pseudo-Interface 1", "10.99.0.1"),
    ] {
        source.interfaces.push(LocalInterface {
            name: name.to_string(),
            ipv4: Some(address.to_string()),
            ..source.interfaces[0].clone()
        });
    }
    let config = config(
        "{interfaces: [{name: eth0}], subnets: [10.0.0.0/24], \
          report_unexpected: [interface, subnet]}",
    );
    let report = net.report(&source, &config).await;
    assert!(!report.differs(), "{:?}", told(&report));
    let yaml = export(&net.storage.pool, &source, &config).await.unwrap();
    assert!(yaml.contains("eth0"), "{yaml}");
    for loopback in ["lo0", "Loopback", "10.97", "10.98", "10.99"] {
        assert!(!yaml.contains(loopback), "{loopback}: {yaml}");
    }
}

#[test]
fn a_wrong_inventory_does_not_start() {
    for (inventory, reason) in [
        ("{enabled: true}", "something to compare"),
        ("{interval: 1}", "interval"),
        ("devices: [{id: a}]", "needs an address"),
        (
            "devices: [{id: a, address: 10.0.0.5, model: X}]",
            "snmp.targets",
        ),
        (
            "devices: [{id: sw-1, address: 10.0.0.3}]",
            "another address",
        ),
        ("devices: [{id: a, mac: zz}]", "invalid MAC"),
        (
            "devices: [{id: 'aa:bb:cc:dd:ee:ff', address: 10.0.0.5}]",
            "MAC",
        ),
        ("devices: [{id: a, address: 10.0.0.2}, {id: sw-1}]", "twice"),
        ("interfaces: [{device: x, name: e}]", "snmp.targets"),
        (
            "interfaces: [{device: sw-1, name: e, address: 10.0.0.1}]",
            "this host",
        ),
        ("interfaces: [{name: e, vlan: 3}]", "SNMP"),
        ("routes: [{destination: nowhere}]", "CIDR"),
        (
            "routes: [{destination: 10.0.0.0/8, gateway: 'fe80::1'}]",
            "mixes",
        ),
        ("subnets: [10.0.0.1/24, 10.0.0.0/24]", "twice"),
    ] {
        let error = invalid(inventory);
        assert!(error.contains(reason), "{inventory}: {error}");
    }
    assert!(yaml_serde::from_str::<InventoryConfig>("{device: []}").is_err());
}
