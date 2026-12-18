use anyhow::Result;
use chrono::{Duration, Utc};
use netwatch::api::{router, AppState};
use netwatch::auth::{AuthConfig, AuthState, AuthUser, Role};
use netwatch::config::Config;
use netwatch::events::{EntityType, Event, EventBus, EventEvidence, EventType, Severity};
use netwatch::incidents::{IncidentEngine, IncidentStore};
use netwatch::rate_limit::{RateLimitConfig, RateLimiter};
use netwatch::silences::{NewSilence, SilenceError, SilenceStore};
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
    }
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
        .find_active_for("device-1", "Device", now)
        .await
        .unwrap()
        .is_some());
    assert!(store
        .find_active_for("device-2", "Device", now)
        .await
        .unwrap()
        .is_none());
    assert!(store
        .find_active_for("api", "Service", now)
        .await
        .unwrap()
        .is_some());
    // After the window the silence no longer applies
    assert!(store
        .find_active_for("device-1", "Device", now + Duration::seconds(61))
        .await
        .unwrap()
        .is_none());

    let cancelled = store.cancel(&by_id.id, "admin").await.unwrap();
    assert_eq!(cancelled.cancelled_by.as_deref(), Some("admin"));
    assert!(store
        .find_active_for("device-1", "Device", now)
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
    let mut engine = IncidentEngine::new(incidents.clone(), bus.subscribe(), 300)
        .with_silence_store(silences.clone());

    silences
        .create(new_silence(Some("device-1"), None, 1))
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
    tokio::time::sleep(std::time::Duration::from_millis(1300)).await;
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
    let mut engine = IncidentEngine::new(incidents.clone(), bus.subscribe(), 300)
        .with_silence_store(silences.clone());
    silences
        .create(new_silence(Some("device-1"), None, 1))
        .await
        .unwrap();

    engine
        .process_event(event("device-1", EventType::CheckFailed))
        .await?;
    engine
        .process_event(event("device-1", EventType::CheckCompleted))
        .await?;

    tokio::time::sleep(std::time::Duration::from_millis(1300)).await;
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
        .create(new_silence(Some("device-1"), None, 1))
        .await
        .unwrap();

    {
        let bus = Arc::new(EventBus::new());
        let mut engine = IncidentEngine::new(incidents.clone(), bus.subscribe(), 300)
            .with_silence_store(silences.clone());
        engine
            .process_event(event("device-1", EventType::CheckFailed))
            .await?;
        assert!(incidents.list_open().await?.is_empty());
    } // first engine dropped: simulated process restart

    tokio::time::sleep(std::time::Duration::from_millis(1300)).await;
    let bus = Arc::new(EventBus::new());
    let mut restarted = IncidentEngine::new(incidents.clone(), bus.subscribe(), 300)
        .with_silence_store(silences.clone());
    restarted.process_deferred().await?;
    assert_eq!(incidents.list_open().await?.len(), 1);

    // Nothing is left to re-fire
    restarted.process_deferred().await?;
    assert_eq!(incidents.list_open().await?.len(), 1);
    Ok(())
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
}
