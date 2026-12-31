use anyhow::Result;
use chrono::{Duration, SecondsFormat, Utc};
use netwatch::api::{router, AppState};
use netwatch::auth::{AuthConfig, AuthState, AuthUser, Role};
use netwatch::config::Config;
use netwatch::events::{EntityType, Event, EventBus, EventEvidence, EventType, Severity};
use netwatch::incidents::{IncidentEngine, IncidentStore};
use netwatch::rate_limit::{RateLimitConfig, RateLimiter};
use netwatch::silences::{
    EntityLabels, NewSilence, Recurrence, SilenceError, SilenceStore, SilenceTarget,
};
use netwatch::ssrf::{SsrfConfig, SsrfState};
use netwatch::storage::Storage;
use reqwest::Client;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use tempfile::{tempdir, TempDir};
use tokio::net::TcpListener;

async fn storage(dir: &TempDir) -> Arc<Storage> {
    let db = dir.path().join("test.sqlite");
    Arc::new(Storage::connect(db.to_str().unwrap()).await.unwrap())
}

fn new_silence(entity_id: Option<&str>, entity_type: Option<&str>, secs: i64) -> NewSilence {
    NewSilence {
        entity_id: entity_id.map(String::from),
        entity_type: entity_type.map(String::from),
        reason: "planned maintenance".to_string(),
        created_by: "ops".to_string(),
        starts_at: None,
        expires_at: Utc::now() + Duration::seconds(secs),
        recurrence: None,
        ..Default::default()
    }
}

/// As if the time of every silence had passed, without waiting for it.
async fn end_silences(storage: &Storage) {
    let past = (Utc::now() - Duration::seconds(1)).to_rfc3339_opts(SecondsFormat::Millis, true);
    let ended = sqlx::query("UPDATE silences SET expires_at = ?").bind(past);
    assert_eq!(
        ended.execute(&storage.pool).await.unwrap().rows_affected(),
        1
    );
}

fn event(entity: &str, event_type: EventType) -> Event {
    let mut e = Event::new(
        event_type,
        entity.to_string(),
        EntityType::Device,
        Severity::Warning,
        "test".to_string(),
        EventEvidence::default(),
    );
    e.dedup_key = format!("icmp:{}", entity);
    e
}

#[tokio::test]
async fn store_validates_input() {
    let dir = tempdir().unwrap();
    let store = SilenceStore::new(storage(&dir).await.pool.clone());

    let no_matcher = store.create(new_silence(None, None, 60)).await;
    assert!(matches!(no_matcher, Err(SilenceError::Invalid(_))));

    let mut empty_reason = new_silence(Some("d1"), None, 60);
    empty_reason.reason = "  ".to_string();
    assert!(matches!(
        store.create(empty_reason).await,
        Err(SilenceError::Invalid(_))
    ));

    let past = new_silence(Some("d1"), None, -5);
    assert!(matches!(
        store.create(past).await,
        Err(SilenceError::Invalid(_))
    ));

    let too_long = new_silence(Some("d1"), None, 60 * 60 * 24 * 31);
    assert!(matches!(
        store.create(too_long).await,
        Err(SilenceError::Invalid(_))
    ));
}

#[tokio::test]
async fn store_matching_cancel_and_audit() {
    let dir = tempdir().unwrap();
    let store = SilenceStore::new(storage(&dir).await.pool.clone());

    let by_id = store
        .create(new_silence(Some("device-1"), None, 60))
        .await
        .unwrap();
    store
        .create(new_silence(None, Some("service"), 60))
        .await
        .unwrap();
    let now = Utc::now();

    assert!(store
        .find_active_for(&SilenceTarget::new("device-1", "Device"), now)
        .await
        .unwrap()
        .is_some());
    assert!(store
        .find_active_for(&SilenceTarget::new("device-2", "Device"), now)
        .await
        .unwrap()
        .is_none());
    assert!(store
        .find_active_for(&SilenceTarget::new("api", "Service"), now)
        .await
        .unwrap()
        .is_some());
    // After the window the silence no longer applies
    assert!(store
        .find_active_for(
            &SilenceTarget::new("device-1", "Device"),
            now + Duration::seconds(61)
        )
        .await
        .unwrap()
        .is_none());

    let cancelled = store.cancel(&by_id.id, "admin").await.unwrap();
    assert_eq!(cancelled.cancelled_by.as_deref(), Some("admin"));
    assert!(store
        .find_active_for(&SilenceTarget::new("device-1", "Device"), now)
        .await
        .unwrap()
        .is_none());
    assert!(matches!(
        store.cancel(&by_id.id, "admin").await,
        Err(SilenceError::AlreadyCancelled(_))
    ));
    assert!(matches!(
        store.cancel("missing", "admin").await,
        Err(SilenceError::NotFound(_))
    ));

    // History keeps cancelled silences; the active filter drops them
    let (all, total) = store.list(false, now, 50, 0).await.unwrap();
    assert_eq!((all.len(), total), (2, 2));
    let (active, _) = store.list(true, now, 50, 0).await.unwrap();
    assert_eq!(active.len(), 1);
}

#[tokio::test]
async fn silenced_event_creates_no_incident_until_silence_ends() -> Result<()> {
    let dir = tempdir().unwrap();
    let st = storage(&dir).await;
    let bus = Arc::new(EventBus::new());
    let incidents = Arc::new(IncidentStore::new(st.pool.clone()));
    let silences = Arc::new(SilenceStore::new(st.pool.clone()));
    let mut engine = IncidentEngine::new(incidents.clone(), bus.subscribe(), 300);

    silences
        .create(new_silence(Some("device-1"), None, 3600))
        .await
        .unwrap();

    engine
        .process_event(event("device-1", EventType::CheckFailed))
        .await?;
    assert!(incidents.list_open().await?.is_empty());

    // A different entity is not silenced
    engine
        .process_event(event("device-2", EventType::CheckFailed))
        .await?;
    assert_eq!(incidents.list_open().await?.len(), 1);

    // Still silenced: nothing changes
    engine.process_deferred().await?;
    assert_eq!(incidents.list_open().await?.len(), 1);

    // After expiry the persisting condition alerts without needing a new event
    end_silences(&st).await;
    engine.process_deferred().await?;
    let open = incidents.list_open().await?;
    assert_eq!(open.len(), 2);
    assert!(open.iter().any(|i| i.entity_id == "device-1"));
    Ok(())
}

#[tokio::test]
async fn recovery_during_silence_discards_deferred_alert() -> Result<()> {
    let dir = tempdir().unwrap();
    let st = storage(&dir).await;
    let bus = Arc::new(EventBus::new());
    let incidents = Arc::new(IncidentStore::new(st.pool.clone()));
    let silences = Arc::new(SilenceStore::new(st.pool.clone()));
    let mut engine = IncidentEngine::new(incidents.clone(), bus.subscribe(), 300);
    silences
        .create(new_silence(Some("device-1"), None, 3600))
        .await
        .unwrap();

    engine
        .process_event(event("device-1", EventType::CheckFailed))
        .await?;
    engine
        .process_event(event("device-1", EventType::CheckCompleted))
        .await?;

    end_silences(&st).await;
    engine.process_deferred().await?;
    assert!(incidents.list_open().await?.is_empty());
    Ok(())
}

#[tokio::test]
async fn deferred_alert_survives_restart() -> Result<()> {
    let dir = tempdir().unwrap();
    let st = storage(&dir).await;
    let incidents = Arc::new(IncidentStore::new(st.pool.clone()));
    let silences = Arc::new(SilenceStore::new(st.pool.clone()));
    silences
        .create(new_silence(Some("device-1"), None, 3600))
        .await
        .unwrap();

    {
        let bus = Arc::new(EventBus::new());
        let mut engine = IncidentEngine::new(incidents.clone(), bus.subscribe(), 300);
        engine
            .process_event(event("device-1", EventType::CheckFailed))
            .await?;
        assert!(incidents.list_open().await?.is_empty());
    } // first engine dropped: simulated process restart

    end_silences(&st).await;
    let bus = Arc::new(EventBus::new());
    let mut restarted = IncidentEngine::new(incidents.clone(), bus.subscribe(), 300);
    // The device may have recovered while nobody was looking: its checks decide.
    for failures in 1..=3 {
        restarted.process_deferred().await?;
        assert!(incidents.list_open().await?.is_empty());
        sqlx::query(
            "INSERT INTO check_results (id, entity_id, entity_type, target, protocol, success, \
             error, consecutive_failures, observed_at) \
             VALUES (?, 'device-1', 'Device', '10.0.0.1', 'icmp', 0, 'no reply', ?, ?)",
        )
        .bind(format!("after-{failures}"))
        .bind(failures)
        .bind(Utc::now().to_rfc3339())
        .execute(&st.pool)
        .await?;
    }
    restarted.process_deferred().await?;
    let open = incidents.list_open().await?;
    assert_eq!(open.len(), 1);
    assert_eq!(
        open[0].description.as_deref(),
        Some("icmp 10.0.0.1: no reply")
    );

    // Nothing is left to re-fire
    restarted.process_deferred().await?;
    assert_eq!(incidents.list_open().await?.len(), 1);
    assert!(silences.deferred().await?.is_empty());
    Ok(())
}

fn weekly(days: &[&str], start: &str, minutes: u32) -> Recurrence {
    Recurrence {
        days: days.iter().map(|d| d.to_string()).collect(),
        start: start.to_string(),
        duration_minutes: minutes,
        ..Default::default()
    }
}

fn utc(y: i32, m: u32, d: u32, h: u32, min: u32) -> chrono::DateTime<Utc> {
    use chrono::TimeZone;
    Utc.with_ymd_and_hms(y, m, d, h, min, 0).unwrap()
}

#[test]
fn recurrence_windows_including_past_midnight() {
    // 2026-12-19 is a Saturday, 2026-12-18 a Friday
    let sat_night = weekly(&["sat"], "02:00", 120);
    assert!(sat_night.is_in_window(utc(2026, 12, 19, 2, 0)));
    assert!(sat_night.is_in_window(utc(2026, 12, 19, 3, 59)));
    assert!(!sat_night.is_in_window(utc(2026, 12, 19, 4, 0)));
    assert!(!sat_night.is_in_window(utc(2026, 12, 19, 1, 59)));
    assert!(!sat_night.is_in_window(utc(2026, 12, 20, 2, 30))); // Sunday

    // Friday 23:00 for 2 h runs into Saturday 00:59
    let overnight = weekly(&["fri"], "23:00", 120);
    assert!(overnight.is_in_window(utc(2026, 12, 18, 23, 30)));
    assert!(overnight.is_in_window(utc(2026, 12, 19, 0, 59)));
    assert!(!overnight.is_in_window(utc(2026, 12, 19, 1, 0)));
    // a full-day window repeats every listed day
    let all_day = weekly(
        &["mon", "tue", "wed", "thu", "fri", "sat", "sun"],
        "00:00",
        1440,
    );
    assert!(all_day.is_in_window(utc(2026, 12, 19, 13, 0)));

    for bad in [
        weekly(&[], "02:00", 60),
        weekly(&["funday"], "02:00", 60),
        weekly(&["sat"], "25:00", 60),
        weekly(&["sat"], "02:00", 0),
        weekly(&["sat"], "02:00", 1441),
    ] {
        assert!(bad.validate().is_err(), "{bad:?}");
    }
    assert!(sat_night.validate().is_ok());
}

#[tokio::test]
async fn recurring_silence_only_applies_inside_its_window() {
    let dir = tempdir().unwrap();
    let store = SilenceStore::new(storage(&dir).await.pool.clone());
    let mut new = new_silence(Some("device-1"), None, 60 * 60 * 24 * 90);
    new.recurrence = Some(weekly(&["sat"], "02:00", 120));
    let created = store.create(new).await.unwrap();
    assert!(created.recurrence.is_some());

    // Find the next Saturday after now: inside (03:00) and outside (12:00) the window
    let mut day = Utc::now().date_naive() + Duration::days(1);
    while chrono::Datelike::weekday(&day) != chrono::Weekday::Sat {
        day += Duration::days(1);
    }
    let at = |h, m| chrono::TimeZone::from_utc_datetime(&Utc, &day.and_hms_opt(h, m, 0).unwrap());
    assert!(store
        .find_active_for(&SilenceTarget::new("device-1", "Device"), at(3, 0))
        .await
        .unwrap()
        .is_some());
    assert!(store
        .find_active_for(&SilenceTarget::new("device-1", "Device"), at(12, 0))
        .await
        .unwrap()
        .is_none());
    assert!(store
        .find_active_for(&SilenceTarget::new("device-2", "Device"), at(3, 0))
        .await
        .unwrap()
        .is_none());

    // Not stale (recurring silences are meant to live long); validity is capped
    assert!(!created.is_stale_at(Utc::now() + Duration::days(30)));
    let mut too_long = new_silence(Some("d"), None, 60 * 60 * 24 * 400);
    too_long.recurrence = Some(weekly(&["sat"], "02:00", 60));
    assert!(matches!(
        store.create(too_long).await,
        Err(SilenceError::Invalid(_))
    ));
    let mut bad = new_silence(Some("d"), None, 3600);
    bad.recurrence = Some(weekly(&["xyz"], "02:00", 60));
    assert!(matches!(
        store.create(bad).await,
        Err(SilenceError::Invalid(_))
    ));
}

#[tokio::test]
async fn one_off_silence_becomes_stale_after_three_days() {
    let dir = tempdir().unwrap();
    let store = SilenceStore::new(storage(&dir).await.pool.clone());
    let s = store
        .create(new_silence(Some("device-1"), None, 60 * 60 * 24 * 20))
        .await
        .unwrap();
    assert!(!s.is_stale_at(Utc::now()));
    assert!(s.is_stale_at(Utc::now() + Duration::days(4)));
}

const OPERATOR: &str = "tok-operator";
const VIEWER: &str = "tok-viewer";

async fn spawn_api() -> (String, TempDir, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let dir = tempdir().unwrap();
    let st = storage(&dir).await;
    let mut tokens = HashMap::new();
    tokens.insert(
        OPERATOR.to_string(),
        AuthUser::new("ops".to_string(), Role::Operator),
    );
    tokens.insert(
        VIEWER.to_string(),
        AuthUser::new("viewer".to_string(), Role::Viewer),
    );
    let auth = Arc::new(AuthState::new(AuthConfig {
        enabled: true,
        tokens,
        public_paths: vec!["/health".to_string()],
        token_header: "Authorization".to_string(),
    }));
    let state = AppState::new(
        st,
        Arc::new(SsrfState::new(SsrfConfig::default()).unwrap()),
        auth,
        Arc::new(RateLimiter::new(RateLimitConfig::default())),
        Arc::new(Config::default()),
    );
    let app = router(state);
    let handle = tokio::spawn(async move {
        axum::serve(listener, app.into_make_service())
            .await
            .unwrap();
    });
    (base_url, dir, handle)
}

#[tokio::test]
async fn silence_api_lifecycle_and_roles() {
    let (base, _dir, _h) = spawn_api().await;
    let client = Client::new();
    let url = format!("{}/api/v1/silences", base);

    let body = json!({"entity_id": "device-1", "reason": "switch upgrade", "duration_minutes": 30});
    let resp = client
        .post(&url)
        .bearer_auth(VIEWER)
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
    let resp = client.post(&url).json(&body).send().await.unwrap();
    assert_eq!(resp.status(), 401);

    let resp = client
        .post(&url)
        .bearer_auth(OPERATOR)
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201);
    let created: Value = resp.json().await.unwrap();
    assert_eq!(created["created_by"], "ops");
    let id = created["id"].as_str().unwrap().to_string();

    for bad in [
        json!({"reason": "x", "duration_minutes": 5}),
        json!({"entity_id": "d", "reason": "x"}),
        json!({"entity_id": "d", "reason": "x", "duration_minutes": 0}),
        json!({"entity_id": "d", "reason": "", "duration_minutes": 5}),
    ] {
        let resp = client
            .post(&url)
            .bearer_auth(OPERATOR)
            .json(&bad)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 400, "{bad}");
    }

    let list: Value = client
        .get(format!("{}?active=true", url))
        .bearer_auth(VIEWER)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list["total"], 1);

    let item_url = format!("{}/{}", url, id);
    let resp = client
        .delete(&item_url)
        .bearer_auth(VIEWER)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
    let resp = client
        .delete(&item_url)
        .bearer_auth(OPERATOR)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.json::<Value>().await.unwrap()["cancelled_by"], "ops");
    let resp = client
        .delete(&item_url)
        .bearer_auth(OPERATOR)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 409);

    // Cancelled silences stay in the history but are no longer active
    let list: Value = client
        .get(format!("{}?active=true", url))
        .bearer_auth(VIEWER)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list["total"], 0);
    let list: Value = client
        .get(&url)
        .bearer_auth(VIEWER)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list["total"], 1);

    // Recurring silences through the API
    let valid = json!({
        "entity_id": "device-9", "reason": "weekly patching",
        "expires_at": (Utc::now() + Duration::days(60)).to_rfc3339(),
        "recurrence": {"days": ["sat", "sun"], "start": "02:00", "duration_minutes": 180}
    });
    let resp = client
        .post(&url)
        .bearer_auth(OPERATOR)
        .json(&valid)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201);
    assert_eq!(
        resp.json::<Value>().await.unwrap()["recurrence"]["start"],
        "02:00"
    );

    let mut no_expiry = valid.clone();
    no_expiry.as_object_mut().unwrap().remove("expires_at");
    no_expiry["duration_minutes"] = json!(30);
    for bad in [no_expiry, {
        let mut v = valid.clone();
        v["recurrence"]["days"] = json!(["funday"]);
        v
    }] {
        let resp = client
            .post(&url)
            .bearer_auth(OPERATOR)
            .json(&bad)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 400, "{bad}");
    }
}

fn selector(subnet: Option<&str>, tag: Option<&str>) -> NewSilence {
    NewSilence {
        subnet: subnet.map(String::from),
        tag: tag.map(String::from),
        ..new_silence(None, None, 600)
    }
}

#[tokio::test]
async fn subnet_and_tag_silences_match_addresses_and_labels() {
    let dir = tempdir().unwrap();
    let store = SilenceStore::new(storage(&dir).await.pool.clone());

    // Host bits are cleared and a bare IP becomes /32.
    let subnet = store
        .create(selector(Some("10.1.2.3/16"), None))
        .await
        .unwrap();
    assert_eq!(subnet.subnet.as_deref(), Some("10.1.0.0/16"));
    let single = store
        .create(selector(Some("192.0.2.7"), None))
        .await
        .unwrap();
    assert_eq!(single.subnet.as_deref(), Some("192.0.2.7/32"));
    for bad in [
        selector(Some("10.1.0.0/40"), None),
        selector(Some("not-a-net"), None),
        selector(None, Some(&"x".repeat(65))),
        selector(None, Some("bad\ntag")),
    ] {
        assert!(matches!(
            store.create(bad).await,
            Err(SilenceError::Invalid(_))
        ));
    }
    // A silence starts when it is created, stored to the millisecond: an instant
    // taken before the insert can fall before that start.
    let now = Utc::now();

    // The id gives the address of discovered devices and gateways.
    for (entity, kind, silenced) in [
        ("10.1.200.9", "Device", true),
        ("gateway-10.1.0.1", "Gateway", true),
        ("10.2.0.1", "Device", false),
        ("web", "Service", false),
    ] {
        let found = store
            .find_active_for(&SilenceTarget::new(entity, kind), now)
            .await
            .unwrap();
        assert_eq!(found.is_some(), silenced, "{entity}");
    }
    // A check target in the subnet (URL, host:port, IP) also matches.
    for target in ["https://10.1.4.4/health", "10.1.4.4:443", "10.1.4.4"] {
        let mut web = SilenceTarget::new("web", "Service");
        web.add_address_of(target);
        assert!(store.find_active_for(&web, now).await.unwrap().is_some());
    }
    let mut named = SilenceTarget::new("web", "Service");
    named.add_address_of("example.com:443"); // host names are not resolved
    assert!(store.find_active_for(&named, now).await.unwrap().is_none());

    // Tags come from the configuration (synthetic checks, SNMP targets).
    store.create(selector(None, Some("Edge"))).await.unwrap();
    let now = Utc::now(); // the tag silence starts when it is created
    let mut labels = EntityLabels::default();
    labels.insert("api", vec![], vec!["edge".to_string()]);
    labels.insert("db", vec![], vec!["core".to_string()]);
    let api = labels.target("api", "Service");
    assert!(store.find_active_for(&api, now).await.unwrap().is_some());
    let db = labels.target("db", "Service");
    assert!(store.find_active_for(&db, now).await.unwrap().is_none());

    // Every selector given must match.
    let both = NewSilence {
        entity_type: Some("service".to_string()),
        ..selector(Some("172.16.0.0/12"), Some("core"))
    };
    let both = store.create(both).await.unwrap();
    let mut db_in_net = labels.target("db", "Service");
    db_in_net.add_address_of("172.16.5.5");
    assert!(both.matches_target(&db_in_net));
    let mut db_as_device = labels.target("db", "Device");
    db_as_device.add_address_of("172.16.5.5");
    assert!(!both.matches_target(&db_as_device));
    assert!(!both.matches_target(&labels.target("db", "Service")));
}

#[test]
fn entity_labels_come_from_checks_and_snmp_targets() {
    let config: Config = serde_yaml_ng_or_json(
        r#"{
          "synthetic_checks": {"enabled": true, "interval": 30, "checks": [
            {"id": "web", "name": "web", "check_type": "http", "target": "10.9.0.5/health",
             "enabled": true, "tags": ["edge", "public"]},
            {"id": "api", "name": "api", "check_type": "https", "target": "10.9.0.6:8443/v1?x=1",
             "enabled": true},
            {"id": "whole", "name": "whole", "check_type": "https", "target": "https://10.9.0.7/",
             "enabled": true},
            {"id": "db", "name": "db", "check_type": "tcp", "target": "10.9.0.8", "enabled": true},
            {"id": "named", "name": "named", "check_type": "http", "target": "example.com/health",
             "enabled": true}
          ]},
          "snmp": {"enabled": true, "targets": [
            {"id": "core-sw", "address": "10.8.0.2", "version": "v2c", "community": "x", "tags": ["core"]}
          ]}
        }"#,
    );
    let labels = EntityLabels::from_config(&config);
    for (id, address) in [
        ("web", "10.9.0.5"),
        ("api", "10.9.0.6"),
        ("whole", "10.9.0.7"),
        ("db", "10.9.0.8"),
    ] {
        let address: std::net::IpAddr = address.parse().unwrap();
        assert_eq!(labels.target(id, "Service").addresses, [address], "{id}");
    }
    assert!(labels.target("named", "Service").addresses.is_empty());
    assert_eq!(labels.target("web", "Service").tags, vec!["edge", "public"]);
    let sw = labels.target("core-sw", "Device");
    assert_eq!(
        sw.addresses,
        vec!["10.8.0.2".parse::<std::net::IpAddr>().unwrap()]
    );
    assert_eq!(sw.tags, vec!["core"]);
    assert!(labels.target("other", "Device").tags.is_empty());
}

/// Config::default() overlaid with a JSON document (JSON is valid YAML).
fn serde_yaml_ng_or_json(overlay: &str) -> Config {
    let mut base = serde_json::to_value(Config::default()).unwrap();
    let overlay: Value = serde_json::from_str(overlay).unwrap();
    fn merge(base: &mut Value, overlay: Value) {
        match (base, overlay) {
            (Value::Object(b), Value::Object(o)) => {
                for (k, v) in o {
                    merge(b.entry(k).or_insert(Value::Null), v);
                }
            }
            (b, o) => *b = o,
        }
    }
    merge(&mut base, overlay);
    serde_json::from_value(base).unwrap()
}

#[tokio::test]
async fn a_subnet_silence_holds_back_incidents_of_checks_in_it() -> Result<()> {
    let dir = tempdir().unwrap();
    let st = storage(&dir).await;
    let bus = Arc::new(EventBus::new());
    let incidents = Arc::new(IncidentStore::new(st.pool.clone()));
    let silences = Arc::new(SilenceStore::new(st.pool.clone()));
    let mut labels = EntityLabels::default();
    labels.insert("billing", vec![], vec!["finance".to_string()]);
    let mut engine = IncidentEngine::new(incidents.clone(), bus.subscribe(), 300)
        .with_entity_labels(Arc::new(labels));
    silences
        .create(selector(Some("10.20.0.0/16"), None))
        .await
        .unwrap();
    silences
        .create(selector(None, Some("finance")))
        .await
        .unwrap();

    let check_event = |entity: &str, target: &str| {
        let mut e = event(entity, EventType::CheckFailed);
        e.entity_type = EntityType::Service;
        e.evidence.check_result = Some(netwatch::events::CheckEvidence {
            target: target.to_string(),
            protocol: "tcp".to_string(),
            success: false,
            latency_ms: None,
            error: Some("connection refused".to_string()),
        });
        e
    };
    engine
        .process_event(check_event("erp", "10.20.3.4:443"))
        .await?;
    engine
        .process_event(check_event("billing", "198.51.100.1:443"))
        .await?;
    assert!(incidents.list_open().await?.is_empty(), "both are silenced");

    engine
        .process_event(check_event("crm", "10.30.0.1:443"))
        .await?;
    let open = incidents.list_open().await?;
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].entity_id, "crm");
    Ok(())
}

fn utc_at(s: &str) -> chrono::DateTime<Utc> {
    s.parse().unwrap()
}

#[test]
fn monthly_and_nth_weekday_recurrences() {
    // 1st and 31st of every month at 02:00 UTC for an hour.
    let by_date = Recurrence {
        days_of_month: vec![1, 31],
        start: "02:00".to_string(),
        duration_minutes: 60,
        ..Default::default()
    };
    assert!(by_date.validate().is_ok());
    assert!(by_date.is_in_window(utc_at("2027-01-31T02:30:00Z")));
    assert!(by_date.is_in_window(utc_at("2027-02-01T02:00:00Z")));
    assert!(!by_date.is_in_window(utc_at("2027-02-02T02:30:00Z")));
    // February has no 31st: no window on the 28th either.
    assert!(!by_date.is_in_window(utc_at("2027-02-28T02:30:00Z")));

    // Second Tuesday ("patch Tuesday") and last Sunday of the month.
    let patch_tuesday = Recurrence {
        days: vec!["tue".to_string()],
        weeks_of_month: vec![2],
        start: "22:00".to_string(),
        duration_minutes: 180,
        ..Default::default()
    };
    assert!(patch_tuesday.validate().is_ok());
    assert!(patch_tuesday.is_in_window(utc_at("2027-01-12T23:00:00Z"))); // 2nd Tuesday
    assert!(patch_tuesday.is_in_window(utc_at("2027-01-13T00:30:00Z"))); // past midnight
    assert!(!patch_tuesday.is_in_window(utc_at("2027-01-05T23:00:00Z"))); // 1st Tuesday
    assert!(!patch_tuesday.is_in_window(utc_at("2027-01-19T23:00:00Z"))); // 3rd Tuesday
    let last_sunday = Recurrence {
        days: vec!["sun".to_string()],
        weeks_of_month: vec![-1],
        start: "03:00".to_string(),
        duration_minutes: 60,
        ..Default::default()
    };
    assert!(last_sunday.is_in_window(utc_at("2027-01-31T03:10:00Z")));
    assert!(!last_sunday.is_in_window(utc_at("2027-01-24T03:10:00Z")));

    for bad in [
        Recurrence {
            days: vec!["sun".to_string()],
            days_of_month: vec![1],
            ..by_date.clone()
        },
        Recurrence {
            days_of_month: vec![0],
            ..by_date.clone()
        },
        Recurrence {
            days_of_month: vec![32],
            ..by_date.clone()
        },
        Recurrence {
            weeks_of_month: vec![1],
            ..by_date.clone()
        },
        Recurrence {
            weeks_of_month: vec![6],
            ..patch_tuesday.clone()
        },
        Recurrence {
            weeks_of_month: vec![0],
            ..patch_tuesday.clone()
        },
        Recurrence {
            days_of_month: vec![],
            ..by_date.clone()
        },
    ] {
        assert!(bad.validate().is_err(), "{bad:?}");
    }
}

#[test]
fn recurrences_follow_their_time_zone_across_dst() {
    let sunday_night = Recurrence {
        days: vec!["sun".to_string()],
        start: "02:30".to_string(),
        duration_minutes: 60,
        timezone: Some("Europe/Madrid".to_string()),
        ..Default::default()
    };
    assert!(sunday_night.validate().is_ok());
    // Winter (UTC+1): 02:30 local is 01:30 UTC.
    assert!(sunday_night.is_in_window(utc_at("2027-01-10T01:30:00Z")));
    assert!(!sunday_night.is_in_window(utc_at("2027-01-10T02:30:00Z")));
    // Summer (UTC+2): 02:30 local is 00:30 UTC.
    assert!(sunday_night.is_in_window(utc_at("2027-07-11T00:30:00Z")));
    assert!(!sunday_night.is_in_window(utc_at("2027-07-11T01:30:00Z")));
    // 2027-03-28: 02:00 jumps to 03:00, so 02:30 does not exist; the window
    // starts when the clock resumes (03:00 local = 01:00 UTC).
    assert!(!sunday_night.is_in_window(utc_at("2027-03-28T00:59:00Z")));
    assert!(sunday_night.is_in_window(utc_at("2027-03-28T01:00:00Z")));
    assert!(!sunday_night.is_in_window(utc_at("2027-03-28T02:00:00Z")));
    // 2027-10-31: 02:30 happens twice; the first one (UTC+2) is used.
    assert!(sunday_night.is_in_window(utc_at("2027-10-31T00:30:00Z")));
    assert!(!sunday_night.is_in_window(utc_at("2027-10-31T01:30:00Z")));

    // The weekday is the local one: Sunday 00:30 in Tokyo is Saturday in UTC.
    let tokyo = Recurrence {
        days: vec!["sun".to_string()],
        start: "00:30".to_string(),
        duration_minutes: 30,
        timezone: Some("Asia/Tokyo".to_string()),
        ..Default::default()
    };
    assert!(tokyo.is_in_window(utc_at("2027-01-09T15:40:00Z")));

    let unknown = Recurrence {
        timezone: Some("Mars/Olympus_Mons".to_string()),
        ..sunday_night.clone()
    };
    assert!(unknown.validate().is_err());
}

#[tokio::test]
async fn silence_api_accepts_subnet_tag_and_monthly_recurrence() {
    let (base, _dir, _h) = spawn_api().await;
    let client = Client::new();
    let url = format!("{}/api/v1/silences", base);
    let resp = client
        .post(&url)
        .bearer_auth(OPERATOR)
        .json(
            &json!({"subnet": "10.4.5.6/24", "tag": "edge", "reason": "rack move",
                      "duration_minutes": 30}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201);
    let created: Value = resp.json().await.unwrap();
    assert_eq!(created["subnet"], "10.4.5.0/24");
    assert_eq!(created["tag"], "edge");

    let expires = (Utc::now() + Duration::days(60)).to_rfc3339();
    let resp = client
        .post(&url)
        .bearer_auth(OPERATOR)
        .json(
            &json!({"entity_type": "device", "reason": "monthly patching",
                      "expires_at": expires,
                      "recurrence": {"days": ["tue"], "weeks_of_month": [2], "start": "22:00",
                                     "duration_minutes": 120, "timezone": "Europe/Madrid"}}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201);
    let created: Value = resp.json().await.unwrap();
    assert_eq!(created["recurrence"]["timezone"], "Europe/Madrid");
    assert_eq!(created["recurrence"]["weeks_of_month"], json!([2]));

    for bad in [
        json!({"subnet": "10.0.0.0/33", "reason": "x", "duration_minutes": 5}),
        json!({"entity_type": "device", "reason": "x", "expires_at": expires,
               "recurrence": {"days_of_month": [1], "start": "02:00", "duration_minutes": 60,
                              "timezone": "Nowhere/City"}}),
    ] {
        let resp = client
            .post(&url)
            .bearer_auth(OPERATOR)
            .json(&bad)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 400, "{bad}");
    }
}

#[tokio::test]
async fn a_silence_goes_long_after_it_ends() {
    let dir = tempdir().unwrap();
    let storage = storage(&dir).await;
    let store = SilenceStore::new(storage.pool.clone());
    let ago = |days| Utc::now() - Duration::days(days);
    let date = |at: chrono::DateTime<Utc>| at.to_rfc3339_opts(SecondsFormat::Millis, true);
    // When it ends, and when it was cancelled
    for (reason, expires_at, cancelled_at) in [
        ("cancelled", ago(-90), Some(ago(91))),
        ("ended", ago(91), None),
        ("in force", ago(-1), None),
        ("last", ago(89), None),
        ("cancelled later", ago(-90), Some(ago(89))),
    ] {
        let mut silence = new_silence(Some("web"), None, 60);
        silence.reason = reason.to_string();
        let id = store.create(silence).await.unwrap().id;
        sqlx::query("UPDATE silences SET expires_at = ?, cancelled_at = ? WHERE id = ?")
            .bind(date(expires_at))
            .bind(cancelled_at.map(date))
            .bind(id)
            .execute(&storage.pool)
            .await
            .unwrap();
    }
    let deleted = netwatch::silences::prune(&storage.pool, Utc::now(), 90).await;
    assert_eq!(deleted.unwrap(), 2);
    let (left, _) = store.list(false, Utc::now(), 10, 0).await.unwrap();
    let mut left: Vec<String> = left.into_iter().map(|silence| silence.reason).collect();
    left.sort();
    assert_eq!(left, ["cancelled later", "in force", "last"]);
}
