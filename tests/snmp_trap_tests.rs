//! SNMP trap/inform receiver (`snmp.traps`) against real notifications sent with async-snmp.

use async_snmp::notification::oids;
use async_snmp::{
    oid, Auth, AuthProtocol, AuthoritativeEngine, Client, Oid, PrivProtocol, Retry, UsmConfig,
    Value, VarBind,
};
use netwatch::config::SnmpConfig;
use netwatch::events::{EventBus, EventType, Severity};
use netwatch::snmp::{SnmpCredentials, SnmpSecurityLevel, SnmpTarget, SnmpVersion};
use netwatch::snmp_traps::{
    self, SnmpTrapsConfig, TrapFilter, TrapReceiver, TrapUser, SNMP_TRAPS_TOTAL,
};
use netwatch::storage::Storage;
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

const COMMUNITY: &str = "trap-secret";

fn target(id: &str) -> SnmpTarget {
    SnmpTarget {
        id: id.to_string(),
        address: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port: 161,
        credentials: SnmpCredentials {
            version: SnmpVersion::V2c,
            security_level: SnmpSecurityLevel::default(),
            community: Some("poll-community".to_string()),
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

fn snmp_config(traps: SnmpTrapsConfig, targets: Vec<SnmpTarget>) -> SnmpConfig {
    let mut config = netwatch::config::Config::default().snmp;
    config.targets = targets;
    config.traps = traps;
    config
}

fn traps(max_per_second: u32, allowed_sources: Vec<&str>) -> SnmpTrapsConfig {
    SnmpTrapsConfig {
        enabled: true,
        listen: "127.0.0.1:0".to_string(),
        communities: vec![COMMUNITY.to_string()],
        users: Vec::new(),
        allowed_sources: allowed_sources.into_iter().map(String::from).collect(),
        max_per_second,
        retention_days: 7,
    }
}

struct Running {
    addr: SocketAddr,
    storage: Arc<Storage>,
    bus: Arc<EventBus>,
    links: mpsc::Receiver<String>,
    stop: CancellationToken,
    _dir: TempDir,
}

async fn start(config: SnmpConfig) -> Running {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("t.sqlite");
    let storage = Arc::new(Storage::connect(db.to_str().unwrap()).await.unwrap());
    let bus = Arc::new(EventBus::new());
    let (tx, links) = mpsc::channel(8);
    let receiver = TrapReceiver::bind(&config, storage.pool.clone(), bus.clone(), Some(tx))
        .await
        .unwrap();
    let addr = receiver.local_addr();
    let stop = CancellationToken::new();
    tokio::spawn(receiver.run(stop.clone()));
    Running {
        addr,
        storage,
        bus,
        links,
        stop,
        _dir: dir,
    }
}

/// How long to wait for the answer to an inform: to one that is accepted, and to one that is not.
const PATIENT: Duration = Duration::from_secs(60);
const HURRIED: Duration = Duration::from_millis(500);

async fn sender(addr: SocketAddr, auth: Auth, patience: Duration) -> Client {
    Client::builder(addr.to_string(), auth)
        .request_timeout(patience)
        .retry(Retry::none())
        .connect()
        .await
        .unwrap()
}

/// Waits until `count` notifications are stored (or a minute passes) and returns them.
async fn stored(r: &Running, count: i64) -> Vec<snmp_traps::TrapRecord> {
    for _ in 0..1200 {
        let (items, total) = snmp_traps::list(&r.storage.pool, &TrapFilter::default(), 500, 0)
            .await
            .unwrap();
        if total >= count {
            return items;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    snmp_traps::list(&r.storage.pool, &TrapFilter::default(), 500, 0)
        .await
        .unwrap()
        .0
}

fn counted(why: &str) -> u64 {
    SNMP_TRAPS_TOTAL.with_label_values(&[why]).get()
}

/// Waits until one more has been refused for this reason (or a minute passes).
async fn one_more(why: &str, before: u64) {
    for _ in 0..1200 {
        if counted(why) > before {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("none was refused: {why}");
}

fn if_index(i: u32) -> Oid {
    Oid::from(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 1, i][..])
}

#[tokio::test]
async fn traps_and_informs_are_stored_announced_and_trigger_a_poll() {
    let mut r = start(snmp_config(traps(100, vec![]), vec![target("sw1")])).await;
    let mut events = r.bus.subscribe();

    let v2c = sender(r.addr, Auth::v2c(COMMUNITY), PATIENT).await;
    v2c.send_trap(
        &oids::link_down(),
        12_345,
        vec![
            VarBind::new(if_index(3), Value::Integer(3)),
            VarBind::new(
                oid!(1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 3),
                Value::OctetString(b"GigabitEthernet0/3".to_vec().into()),
            ),
        ],
    )
    .await
    .unwrap();
    let items = stored(&r, 1).await;
    assert_eq!(items.len(), 1);
    let down = &items[0];
    assert_eq!((down.version.as_str(), down.kind.as_str()), ("v2c", "trap"));
    assert_eq!(down.trap_name.as_deref(), Some("linkDown"));
    assert_eq!(down.trap_oid, "1.3.6.1.6.3.1.1.5.3");
    assert_eq!(down.if_index, Some(3));
    assert_eq!(down.uptime_ticks, 12_345);
    assert_eq!(down.source.as_deref(), Some("127.0.0.1"));
    assert_eq!(down.target_id.as_deref(), Some("sw1"));
    let varbinds = down.varbinds.as_ref().unwrap();
    assert!(varbinds.iter().any(|v| v.value == "GigabitEthernet0/3"));

    // A link change of a known target asks for an immediate poll
    let polled = tokio::time::timeout(Duration::from_secs(60), r.links.recv())
        .await
        .unwrap();
    assert_eq!(polled.as_deref(), Some("sw1"));

    // And it is an event of the device
    let event = tokio::time::timeout(Duration::from_secs(60), events.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(event.event_type, EventType::SnmpTrap);
    assert_eq!(event.entity_id, "sw1");
    assert_eq!(event.severity, Severity::Warning);
    let raw = event.evidence.raw.unwrap();
    assert_eq!(raw["trap_name"], "linkDown");
    // Viewers read it, and any variable can have a MAC address
    assert_eq!(raw["varbinds"], serde_json::Value::Null);

    // Informs are acknowledged (send_inform waits for the response)
    v2c.send_inform(
        &oid!(1, 3, 6, 1, 4, 1, 99999, 0, 1),
        12_400,
        vec![VarBind::new(
            oid!(1, 3, 6, 1, 4, 1, 99999, 1),
            Value::OctetString(vec![0x00, 0x1b, 0x21, 0xff].into()),
        )],
    )
    .await
    .unwrap();
    // SNMPv1 traps too
    sender(r.addr, Auth::v1(COMMUNITY), PATIENT)
        .await
        .send_trap(&oids::cold_start(), 5, vec![])
        .await
        .unwrap();
    let items = stored(&r, 3).await;
    assert_eq!(items.len(), 3);
    let inform = items.iter().find(|i| i.kind == "inform").unwrap();
    assert_eq!(inform.trap_name, None);
    assert_eq!(inform.trap_oid, "1.3.6.1.4.1.99999.0.1");
    // Binary octet strings are rendered as hex
    let varbinds = inform.varbinds.as_ref().unwrap();
    assert_eq!(varbinds[0].value, "00:1b:21:ff");
    let cold = items.iter().find(|i| i.version == "v1").unwrap();
    assert_eq!(cold.trap_name.as_deref(), Some("coldStart"));

    // Filters
    let only = |trap_oid: &str| TrapFilter {
        trap_oid: Some(trap_oid.to_string()),
        ..TrapFilter::default()
    };
    let (found, total) = snmp_traps::list(&r.storage.pool, &only("1.3.6.1.6.3.1.1.5.3"), 10, 0)
        .await
        .unwrap();
    assert_eq!((found.len(), total), (1, 1));
    let other_target = TrapFilter {
        target_id: Some("sw2".to_string()),
        ..TrapFilter::default()
    };
    assert_eq!(
        snmp_traps::list(&r.storage.pool, &other_target, 10, 0)
            .await
            .unwrap()
            .1,
        0
    );
    r.stop.cancel();
}

#[tokio::test]
async fn wrong_communities_and_unknown_sources_are_dropped() {
    let r = start(snmp_config(traps(100, vec![]), vec![target("sw1")])).await;
    let wrong = sender(r.addr, Auth::v2c("not-the-community"), HURRIED).await;
    wrong.send_trap(&oids::link_up(), 1, vec![]).await.unwrap();
    // An inform that is not accepted is not acknowledged: the sender times out and retries later
    assert!(wrong
        .send_inform(&oids::link_up(), 1, vec![])
        .await
        .is_err());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(stored(&r, 0).await.is_empty());
    r.stop.cancel();

    // Without allowed_sources only the SNMP targets may send; with them, only those networks
    for config in [
        snmp_config(traps(100, vec![]), vec![]),
        snmp_config(traps(100, vec!["10.0.0.0/8"]), vec![target("sw1")]),
    ] {
        let r = start(config).await;
        let before = counted("source_not_allowed");
        sender(r.addr, Auth::v2c(COMMUNITY), PATIENT)
            .await
            .send_trap(&oids::link_up(), 1, vec![])
            .await
            .unwrap();
        one_more("source_not_allowed", before).await;
        assert!(stored(&r, 0).await.is_empty());
        r.stop.cancel();
    }

    // An allowed network accepts sources that are not targets
    let r = start(snmp_config(traps(100, vec!["127.0.0.0/8"]), vec![])).await;
    sender(r.addr, Auth::v2c(COMMUNITY), PATIENT)
        .await
        .send_trap(&oids::warm_start(), 1, vec![])
        .await
        .unwrap();
    let items = stored(&r, 1).await;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].target_id, None);
    r.stop.cancel();
}

/// The credentials in `users()`, for a device that sends with them.
fn credentials(user: &str) -> UsmConfig {
    UsmConfig::new(user.to_string())
        .auth_priv(
            AuthProtocol::Sha256,
            "auth-password",
            PrivProtocol::Aes128,
            "priv-password",
        )
        .unwrap()
}

/// `traps` has to encrypt; `no-encryption`, only to authenticate.
fn users() -> Vec<TrapUser> {
    // As in the configuration file: what is left out has a default
    yaml_serde::from_str(
        r#"
        - username: traps
          auth_password: auth-password
          priv_password: priv-password
        - username: no-encryption
          security_level: auth_no_priv
          auth_password: auth-password
        "#,
    )
    .unwrap()
}

/// A device. For traps, unlike informs, the one that sends is the authoritative engine.
async fn device(addr: SocketAddr, auth: impl Into<Auth>, patience: Duration) -> Client {
    let engine =
        AuthoritativeEngine::install(b"device-engine".to_vec(), |_| Ok::<(), Infallible>(()));
    Client::builder(addr.to_string(), auth)
        .local_authoritative_engine(engine.unwrap())
        .request_timeout(patience)
        .retry(Retry::fixed(1, Duration::from_millis(50)).unwrap())
        .connect()
        .await
        .unwrap()
}

#[tokio::test]
async fn v3_notifications_need_the_credentials_of_a_user() {
    let config = SnmpTrapsConfig {
        communities: Vec::new(),
        users: users(),
        ..traps(100, vec![])
    };
    let mut r = start(snmp_config(config, vec![target("sw1")])).await;
    let mut events = r.bus.subscribe();
    let before = [
        "unknown_user",
        "wrong_password",
        "security_level",
        "version_not_accepted",
    ]
    .map(|why| (why, counted(why)));

    // Nobody else is heard: neither a trap nor an inform, which is not acknowledged
    let authenticated = |user: &str, password: &str| {
        UsmConfig::new(user.to_string())
            .auth(AuthProtocol::Sha256, password)
            .unwrap()
    };
    let wrong_privacy = UsmConfig::new("traps").auth_priv(
        AuthProtocol::Sha256,
        "auth-password",
        PrivProtocol::Aes128,
        "not-the-password",
    );
    let refused: Vec<(&str, Auth)> = vec![
        ("unknown user", credentials("somebody").into()),
        (
            "wrong password",
            authenticated("traps", "not-the-password").into(),
        ),
        ("wrong privacy password", wrong_privacy.unwrap().into()),
        (
            "not encrypted",
            authenticated("traps", "auth-password").into(),
        ),
        ("not authenticated", Auth::usm("traps")),
        ("not authenticated", Auth::usm("no-encryption")),
        ("a community", Auth::v2c(COMMUNITY)),
        ("no community", Auth::v1("")),
    ];
    let addr = r.addr;
    futures::future::join_all(refused.into_iter().map(|(what, auth)| async move {
        let device = device(addr, auth, HURRIED).await;
        device.send_trap(&oids::link_up(), 1, vec![]).await.unwrap();
        // SNMPv1 has no informs: that one fails before it is sent
        let inform = device.send_inform(&oids::link_up(), 1, vec![]).await;
        assert!(inform.is_err(), "{what}");
    }))
    .await;
    assert!(stored(&r, 0).await.is_empty());

    let index = vec![VarBind::new(if_index(3), Value::Integer(3))];
    let good = device(r.addr, credentials("traps"), PATIENT).await;
    good.send_trap(&oids::link_down(), 7, index).await.unwrap();
    assert_eq!(stored(&r, 1).await.len(), 1);
    good.send_inform(&oids::cold_start(), 8, vec![])
        .await
        .unwrap();
    device(
        r.addr,
        authenticated("no-encryption", "auth-password"),
        PATIENT,
    )
    .await
    .send_trap(&oids::warm_start(), 9, vec![])
    .await
    .unwrap();
    let mut items = stored(&r, 3).await;
    items.sort_by_key(|i| i.uptime_ticks);
    let seen: Vec<_> = items
        .iter()
        .map(|i| {
            let name = i.trap_name.as_deref().unwrap();
            (i.version.as_str(), i.kind.as_str(), name)
        })
        .collect();
    assert_eq!(
        seen,
        [
            ("v3", "trap", "linkDown"),
            ("v3", "inform", "coldStart"),
            ("v3", "trap", "warmStart")
        ]
    );
    // From there on they are like the others
    assert_eq!(items[0].if_index, Some(3));
    assert_eq!(items[0].target_id.as_deref(), Some("sw1"));
    assert_eq!(r.links.recv().await.as_deref(), Some("sw1"));
    assert_eq!(events.recv().await.unwrap().entity_id, "sw1");

    // What was refused is counted, the latest when the receiver stops
    r.stop.cancel();
    for (why, before) in before {
        one_more(why, before).await;
    }
}

#[tokio::test]
async fn informs_arrive_after_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("t.sqlite");
    let storage = Storage::connect(db.to_str().unwrap()).await.unwrap();
    let mut config = snmp_config(
        SnmpTrapsConfig {
            users: users(),
            ..traps(100, vec![])
        },
        vec![target("sw1")],
    );
    let mut device_client = None;
    for starts in 1..=3 {
        let bus = Arc::new(EventBus::new());
        let receiver = TrapReceiver::bind(&config, storage.pool.clone(), bus, None)
            .await
            .unwrap();
        // The same address from the second start on
        let addr = receiver.local_addr();
        config.traps.listen = addr.to_string();
        let stop = CancellationToken::new();
        let running = tokio::spawn(receiver.run(stop.clone()));
        // The device remembers the engine of the receiver and does not ask for it again
        let device = match device_client.take() {
            Some(device) => device,
            None => device(addr, credentials("traps"), PATIENT).await,
        };
        device
            .send_inform(&oids::link_up(), starts, vec![])
            .await
            .unwrap();
        device_client = Some(device);
        stop.cancel();
        running.await.unwrap();
        let (_, total) = snmp_traps::list(&storage.pool, &TrapFilter::default(), 10, 0)
            .await
            .unwrap();
        assert_eq!(total, i64::from(starts));
    }
}

#[tokio::test]
async fn rate_and_size_limits_hold() {
    let r = start(snmp_config(traps(2, vec![]), vec![target("sw1")])).await;
    let limited_before = counted("rate_limited");
    let client = sender(r.addr, Auth::v2c(COMMUNITY), PATIENT).await;
    let started = std::time::Instant::now();
    for i in 0..20 {
        client.send_trap(&oids::link_up(), i, vec![]).await.unwrap();
    }
    one_more("rate_limited", limited_before).await;
    r.stop.cancel();
    let accepted = stored(&r, 2).await.len() as u64;
    // A burst of one second's worth (2), plus what refilled meanwhile (2 each second)
    let most = 2 + 2 * (started.elapsed().as_secs() + 1);
    assert!((2..=most).contains(&accepted), "accepted {accepted}");

    let r = start(snmp_config(traps(100, vec![]), vec![target("sw1")])).await;
    let mut varbinds: Vec<VarBind> = (0..40)
        .map(|i| {
            VarBind::new(
                Oid::from(&[1, 3, 6, 1, 4, 1, 99999, 2, i][..]),
                Value::Integer(i as i32),
            )
        })
        .collect();
    varbinds[0] = VarBind::new(
        oid!(1, 3, 6, 1, 4, 1, 99999, 2, 0),
        Value::OctetString("x".repeat(400).into_bytes().into()),
    );
    sender(r.addr, Auth::v2c(COMMUNITY), PATIENT)
        .await
        .send_trap(&oid!(1, 3, 6, 1, 4, 1, 99999, 0, 2), 1, varbinds)
        .await
        .unwrap();
    let items = stored(&r, 1).await;
    let varbinds = items[0].varbinds.as_ref().unwrap();
    assert_eq!(varbinds.len(), snmp_traps::MAX_VARBINDS);
    assert!(items[0].varbinds_truncated);
    let longest = varbinds[0].value.chars().count();
    assert_eq!(longest, snmp_traps::MAX_VALUE_CHARS);
    r.stop.cancel();
}

#[tokio::test]
async fn old_notifications_are_pruned() {
    let r = start(snmp_config(traps(100, vec![]), vec![target("sw1")])).await;
    sender(r.addr, Auth::v2c(COMMUNITY), PATIENT)
        .await
        .send_trap(&oids::link_up(), 1, vec![])
        .await
        .unwrap();
    assert_eq!(stored(&r, 1).await.len(), 1);
    let now = chrono::Utc::now();
    assert_eq!(snmp_traps::prune(&r.storage.pool, 7, now).await.unwrap(), 0);
    assert_eq!(
        snmp_traps::prune(&r.storage.pool, 7, now + chrono::Duration::days(8))
            .await
            .unwrap(),
        1
    );
    r.stop.cancel();
}

#[tokio::test]
async fn the_api_lists_notifications_and_validates_its_parameters() {
    use netwatch::api::{router, AppState};
    use netwatch::auth::{AuthConfig, AuthState, AuthUser, Role};
    use netwatch::config::Config;
    use netwatch::rate_limit::{RateLimitConfig, RateLimiter};
    use netwatch::ssrf::{SsrfConfig, SsrfState};

    let r = start(snmp_config(traps(100, vec![]), vec![target("sw1")])).await;
    sender(r.addr, Auth::v2c(COMMUNITY), PATIENT)
        .await
        .send_trap(
            &oids::link_down(),
            1,
            vec![VarBind::new(if_index(9), Value::Integer(9))],
        )
        .await
        .unwrap();
    assert_eq!(stored(&r, 1).await.len(), 1);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let state = AppState::new(
        r.storage.clone(),
        Arc::new(SsrfState::new(SsrfConfig::default()).unwrap()),
        Arc::new(AuthState::new(AuthConfig {
            enabled: true,
            tokens: [("viewer", Role::Viewer), ("operator", Role::Operator)]
                .map(|(name, role)| (name.to_string(), AuthUser::new(name.to_string(), role)))
                .into(),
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
    let get_as = |role: &str, query: &str| {
        let url = format!("{base}/api/v1/snmp/traps{query}");
        reqwest::Client::new().get(url).bearer_auth(role).send()
    };
    let get = |query: &str| get_as("viewer", query);

    let body = get("?target_id=sw1").await.unwrap().text().await.unwrap();
    assert!(!body.contains(COMMUNITY));
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["total"], 1);
    assert_eq!(v["items"][0]["trap_name"], "linkDown");
    assert_eq!(v["items"][0]["if_index"], 9);
    // Any variable can have a MAC address, and so can the address of who sends it
    assert_eq!(v["items"][0]["varbinds"], serde_json::Value::Null);
    assert_eq!(v["items"][0]["source"], "127.0.0.1");
    sqlx::query("UPDATE snmp_traps SET source = 'fe80::a8bb:ccff:fedd:eeff'")
        .execute(&r.storage.pool)
        .await
        .unwrap();
    for (role, source, varbinds) in [
        ("viewer", None, None),
        ("operator", Some("fe80::a8bb:ccff:fedd:eeff"), Some("9")),
    ] {
        let v: serde_json::Value = get_as(role, "").await.unwrap().json().await.unwrap();
        let item = &v["items"][0];
        assert_eq!(item["source"].as_str(), source, "{role}");
        assert_eq!(item["varbinds"][0]["value"].as_str(), varbinds, "{role}");
    }
    let v: serde_json::Value = get("?source=10.1.1.1").await.unwrap().json().await.unwrap();
    assert_eq!(v["total"], 0);
    for bad in [
        "?limit=0",
        "?offset=-1",
        "?source=nope",
        "?trap_oid=1.3;DROP",
    ] {
        assert_eq!(get(bad).await.unwrap().status(), 400, "{bad}");
    }
    r.stop.cancel();
}
