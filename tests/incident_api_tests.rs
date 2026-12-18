use netwatch::api::{router, AppState};
use netwatch::auth::{AuthConfig, AuthState, AuthUser, Role};
use netwatch::config::Config;
use netwatch::incidents::{Incident, IncidentSeverity, IncidentStore};
use netwatch::rate_limit::{RateLimitConfig, RateLimiter};
use netwatch::ssrf::{SsrfConfig, SsrfState};
use netwatch::storage::Storage;
use netwatch::topology::{NodeState, TopologyNode, TopologyNodeType};
use netwatch::topology_store::TopologyStore;
use reqwest::Client;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use tempfile::TempDir;
use tokio::net::TcpListener;

const ADMIN: &str = "tok-admin";
const OPERATOR: &str = "tok-operator";
const VIEWER: &str = "tok-viewer";

struct TestServer {
    base_url: String,
    storage: Arc<Storage>,
    _dir: TempDir,
    _handle: tokio::task::JoinHandle<()>,
}

async fn spawn(auth_enabled: bool) -> TestServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("test.sqlite");
    let storage = Arc::new(Storage::connect(db.to_str().unwrap()).await.unwrap());

    let mut tokens = HashMap::new();
    for (tok, name, role) in [
        (ADMIN, "admin", Role::Administrator),
        (OPERATOR, "ops", Role::Operator),
        (VIEWER, "viewer", Role::Viewer),
    ] {
        tokens.insert(tok.to_string(), AuthUser::new(name.to_string(), role));
    }
    let auth_state = Arc::new(AuthState::new(AuthConfig {
        enabled: auth_enabled,
        tokens,
        public_paths: vec!["/health".to_string()],
        token_header: "Authorization".to_string(),
    }));
    let app_state = AppState::new(
        storage.clone(),
        Arc::new(SsrfState::new(SsrfConfig::default()).unwrap()),
        auth_state,
        Arc::new(RateLimiter::new(RateLimitConfig::default())),
        Arc::new(Config::default()),
    );
    let app = router(app_state);
    let handle = tokio::spawn(async move {
        axum::serve(listener, app.into_make_service())
            .await
            .unwrap();
    });
    TestServer {
        base_url,
        storage,
        _dir: dir,
        _handle: handle,
    }
}

async fn seed_incident(storage: &Storage, key: &str) -> String {
    let incident = Incident::new(
        key.to_string(),
        "device-1".to_string(),
        "Device".to_string(),
        IncidentSeverity::Critical,
        "ICMP down".to_string(),
        None,
        vec![],
        HashMap::new(),
        None,
    );
    let id = incident.id.clone();
    IncidentStore::new(storage.pool.clone())
        .create(&incident)
        .await
        .unwrap();
    id
}

#[tokio::test]
async fn incidents_list_get_and_filter() {
    let srv = spawn(true).await;
    let id = seed_incident(&srv.storage, "k1").await;
    seed_incident(&srv.storage, "k2").await;
    let client = Client::new();

    let resp = client
        .get(format!("{}/api/v1/incidents?limit=1", srv.base_url))
        .bearer_auth(VIEWER)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["total"], 2);
    assert_eq!(body["items"].as_array().unwrap().len(), 1);

    let body: Value = client
        .get(format!("{}/api/v1/incidents?state=closed", srv.base_url))
        .bearer_auth(VIEWER)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["total"], 0);

    let resp = client
        .get(format!("{}/api/v1/incidents?state=bogus", srv.base_url))
        .bearer_auth(VIEWER)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);

    let resp = client
        .get(format!("{}/api/v1/incidents/{}", srv.base_url, id))
        .bearer_auth(VIEWER)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.json::<Value>().await.unwrap()["id"], id);

    let resp = client
        .get(format!("{}/api/v1/incidents/missing", srv.base_url))
        .bearer_auth(VIEWER)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);

    // Static route still wins over the {incident_id} parameter route
    let resp = client
        .get(format!("{}/api/v1/incidents/hypotheses", srv.base_url))
        .bearer_auth(VIEWER)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert!(resp.json::<Value>().await.unwrap()["hypotheses"].is_array());
}

#[tokio::test]
async fn incident_lifecycle_records_actor_and_enforces_transitions() {
    let srv = spawn(true).await;
    let id = seed_incident(&srv.storage, "k1").await;
    let client = Client::new();
    let url = |action: &str| format!("{}/api/v1/incidents/{}/{}", srv.base_url, id, action);

    // Closing an open incident is not a valid transition
    let resp = client
        .post(url("close"))
        .bearer_auth(OPERATOR)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 409);

    let resp = client
        .post(url("acknowledge"))
        .bearer_auth(OPERATOR)
        .json(&json!({"reason": "looking"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["state"], "acknowledged");
    assert_eq!(body["acknowledged_by"], "ops");

    for (action, state) in [("resolve", "resolved"), ("close", "closed")] {
        let resp = client
            .post(url(action))
            .bearer_auth(ADMIN)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.json::<Value>().await.unwrap()["state"], state);
    }

    let stored = IncidentStore::new(srv.storage.pool.clone())
        .find_by_id(&id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.transitions.len(), 3);
}

#[tokio::test]
async fn incident_mutations_require_operator() {
    let srv = spawn(true).await;
    let id = seed_incident(&srv.storage, "k1").await;
    let client = Client::new();
    let url = format!("{}/api/v1/incidents/{}/acknowledge", srv.base_url, id);

    let resp = client.post(&url).bearer_auth(VIEWER).send().await.unwrap();
    assert_eq!(resp.status(), 403);
    let resp = client.post(&url).send().await.unwrap();
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn incident_mutation_without_auth_uses_anonymous_actor() {
    let srv = spawn(false).await;
    let id = seed_incident(&srv.storage, "k1").await;
    let resp = Client::new()
        .post(format!(
            "{}/api/v1/incidents/{}/acknowledge",
            srv.base_url, id
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.json::<Value>().await.unwrap()["acknowledged_by"],
        "anonymous"
    );
}

#[tokio::test]
async fn topology_endpoint_returns_persisted_graph() {
    let srv = spawn(true).await;
    let client = Client::new();
    let url = format!("{}/api/v1/topology", srv.base_url);

    let body: Value = client
        .get(&url)
        .bearer_auth(VIEWER)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body, json!({"nodes": [], "edges": []}));

    let now = chrono::Utc::now();
    TopologyStore::new(srv.storage.pool.clone())
        .upsert_node(&TopologyNode {
            id: "device-1".to_string(),
            node_type: TopologyNodeType::Device,
            label: "router".to_string(),
            properties: HashMap::new(),
            state: NodeState::Online,
            observed_at: now,
            created_at: now,
            updated_at: now,
        })
        .await
        .unwrap();

    let body: Value = client
        .get(&url)
        .bearer_auth(VIEWER)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["nodes"].as_array().unwrap().len(), 1);
    assert_eq!(body["nodes"][0]["id"], "device-1");
    assert_eq!(body["nodes"][0]["state"], "online");
}

#[tokio::test]
async fn hypothesis_routes_with_path_params_are_reachable() {
    let srv = spawn(true).await;
    let id = seed_incident(&srv.storage, "k1").await;
    let client = Client::new();

    let resp = client
        .get(format!(
            "{}/api/v1/incidents/hypotheses/unknown",
            srv.base_url
        ))
        .bearer_auth(VIEWER)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.json::<Value>().await.unwrap()["error"],
        "hypothesis not found"
    );

    let resp = client
        .post(format!(
            "{}/api/v1/incidents/{}/hypothesis/confirm",
            srv.base_url, id
        ))
        .bearer_auth(OPERATOR)
        .json(&json!({"hypothesis_id": "h1", "confirmed": true, "actor": "ops"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
}
