use netwatch::api::{router, AppState};
use netwatch::auth::{AuthConfig, AuthState, AuthUser, Role};
use netwatch::config::Config;
use netwatch::incidents::{Incident, IncidentSeverity, IncidentStore};
use netwatch::rate_limit::{RateLimitConfig, RateLimiter};
use netwatch::ssrf::{SsrfConfig, SsrfState};
use netwatch::storage::{Storage, Trouble};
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
    spawn_with(auth_enabled, Config::default()).await
}

async fn spawn_with(auth_enabled: bool, config: Config) -> TestServer {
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
        Arc::new(config),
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
    seed_incident_of(storage, key, "device-1").await
}

async fn seed_incident_of(storage: &Storage, key: &str, entity_id: &str) -> String {
    let incident = Incident::new(
        key.to_string(),
        entity_id.to_string(),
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
async fn the_overview_tells_the_worst_first() {
    let check = |id: &str| {
        json!({"id": id, "name": id, "check_type": "tcp", "target": "a.example", "port": 80,
               "enabled": true})
    };
    let mut config = Config::default();
    config.synthetic_checks.checks =
        serde_json::from_value(json!([check("shop"), check("web"), check("new")])).unwrap();
    let srv = spawn_with(true, config).await;
    for (id, failures) in [("shop", 0), ("web", 3)] {
        sqlx::query(
            "INSERT INTO check_results (id, entity_id, entity_type, target, protocol, success, \
             error, consecutive_failures, observed_at) \
             VALUES (?1, ?1, 'Service', 'https://ana:secret@x/', 'tcp', ?2, ?3, ?4, ?5)",
        )
        .bind(id)
        .bind(failures == 0)
        .bind((failures > 0).then_some("refused"))
        .bind(failures)
        .bind(chrono::Utc::now().to_rfc3339())
        .execute(&srv.storage.pool)
        .await
        .unwrap();
    }
    let web = seed_incident_of(&srv.storage, "check_failed:web", "web").await;
    seed_incident_of(&srv.storage, "other", "device-1").await;
    let get = async |query: &str| {
        let url = format!("{}/api/v1/overview{query}", srv.base_url);
        let answer = Client::new().get(url).bearer_auth(VIEWER).send().await;
        let answer = answer.unwrap();
        (
            answer.status().as_u16(),
            answer.json::<Value>().await.unwrap(),
        )
    };

    let (status, all) = get("").await;
    assert_eq!(status, 200);
    let entities = all["entities"]["items"].as_array().unwrap();
    let told: Vec<_> = entities.iter().map(|e| (&e["id"], &e["health"])).collect();
    let expected =
        [("web", "down"), ("new", "unknown"), ("shop", "up")].map(|(a, b)| (json!(a), json!(b)));
    assert_eq!(told, expected.each_ref().map(|(a, b)| (a, b)));
    assert_eq!(entities[0]["error"], "refused");
    assert!(!all.to_string().contains("secret"), "{all}");
    assert_eq!(all["health"][0], json!({"health": "down", "count": 1}));
    let incidents = &all["incidents"];
    assert_eq!(
        (&incidents["total"], &incidents["open"]),
        (&json!(2), &json!(2))
    );
    assert_eq!(all["storage"], Value::Null);
    let trouble = Trouble {
        since: "2026-01-01T00:00:00Z".parse().unwrap(),
        error: "disk is full".to_string(),
    };
    srv.storage.set_trouble(Some(trouble));
    let storage = json!({"failing_since": "2026-01-01T00:00:00Z", "error": "disk is full"});
    assert_eq!(get("").await.1["storage"], storage);
    srv.storage.set_trouble(None);

    let (_, one) = get("?entity_id=web&limit=1").await;
    assert_eq!(one["entities"]["total"], 1);
    assert_eq!(one["incidents"]["items"][0]["id"], json!(web));
    assert_eq!(one["incidents"]["total"], 1);
    let (_, few) = get("?limit=1").await;
    assert_eq!(few["entities"]["items"].as_array().unwrap().len(), 1);
    assert_eq!(few["entities"]["total"], 3);
    assert_eq!(get("?limit=0").await.0, 400);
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

    // Those of one entity, also with a state
    let of_web = seed_incident_of(&srv.storage, "k3", "web").await;
    let long = format!("entity_id={}", "x".repeat(257));
    for (query, expected) in [
        ("entity_id=device-1", Some(2)),
        ("entity_id=web&state=open", Some(1)),
        ("entity_id=web&state=closed", Some(0)),
        ("entity_id=we", Some(0)),
        ("entity_id=", Some(3)),
        (long.as_str(), None),
    ] {
        let url = format!("{}/api/v1/incidents?{query}", srv.base_url);
        let resp = client.get(url).bearer_auth(VIEWER).send().await.unwrap();
        assert_eq!(resp.status() == 200, expected.is_some(), "{query}");
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["total"].as_i64(), expected, "{query}: {body}");
        if query.contains("web&state=open") {
            assert_eq!(body["items"][0]["id"], of_web);
        }
    }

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

impl TestServer {
    async fn get(&self, path: &str) -> (u16, Value) {
        let url = format!("{}{path}", self.base_url);
        let answer = Client::new().get(url).bearer_auth(VIEWER).send().await;
        let answer = answer.unwrap();
        let status = answer.status().as_u16();
        let text = answer.text().await.unwrap();
        (status, serde_json::from_str(&text).unwrap_or(json!(text)))
    }

    /// `POST .../hypothesis/confirm`: the status and the answer.
    async fn confirm(&self, incident: &str, token: Option<&str>, body: Value) -> (u16, Value) {
        let base = &self.base_url;
        let url = format!("{base}/api/v1/incidents/{incident}/hypothesis/confirm");
        let mut request = Client::new().post(url).json(&body);
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        let answer = request.send().await.unwrap();
        let status = answer.status().as_u16();
        (status, answer.json().await.unwrap_or_default())
    }

    /// `device-1` works until four minutes ago, and has failed since.
    async fn seed_outage(&self) {
        for minutes_ago in (0..10).rev() {
            let failed = minutes_ago < 4;
            let at = chrono::Utc::now() - chrono::Duration::minutes(minutes_ago);
            sqlx::query(
                "INSERT INTO check_results (id, entity_id, entity_type, target, protocol, \
                 success, error, last_state_change, observed_at, created_at) \
                 VALUES (?, 'device-1', 'Device', '10.0.0.1', 'icmp', ?, ?, ?, ?, ?)",
            )
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(!failed)
            .bind(failed.then_some("timeout, token 123456789:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
            .bind(minutes_ago == 1)
            .bind(at.to_rfc3339())
            .bind(at.to_rfc3339())
            .execute(&self.storage.pool)
            .await
            .unwrap();
        }
    }
}

#[tokio::test]
async fn the_probable_causes_can_be_listed_read_and_paged() {
    let srv = spawn(true).await;
    let id = seed_incident(&srv.storage, "k1").await;
    let (status, nothing) = srv.get("/api/v1/incidents/hypotheses").await;
    assert_eq!((status, &nothing["total"]), (200, &json!(0)));
    srv.seed_outage().await;

    let (_, listed) = srv.get("/api/v1/incidents/hypotheses?window=1h").await;
    assert_eq!(listed["total"], 1);
    let hypothesis = &listed["hypotheses"][0];
    assert_eq!(hypothesis["entity_id"], "device-1");
    assert_eq!(hypothesis["basis"], "observed");
    assert_eq!(hypothesis["confirmed"], false);
    assert_eq!(hypothesis["evidence"][0]["kind"], "own_check");
    let hypothesis_id = hypothesis["id"].as_str().unwrap();
    let path = format!("/api/v1/incidents/hypotheses/{hypothesis_id}");
    let (status, detail) = srv.get(&path).await;
    assert_eq!((status, &detail), (200, hypothesis));
    let (_, of_incident) = srv.get(&format!("/api/v1/incidents/{id}/hypotheses")).await;
    assert_eq!(of_incident["incident_id"], json!(id));
    assert_eq!(of_incident["hypotheses"][0]["id"], json!(hypothesis_id));

    let (_, beyond) = srv.get("/api/v1/incidents/hypotheses?offset=1").await;
    assert_eq!(
        (&beyond["total"], &beyond["hypotheses"]),
        (&json!(1), &json!([]))
    );
    for (path, status, error) in [
        ("hypotheses?window=2h", 400, "window must be"),
        ("hypotheses?limit=0", 400, "limit must be"),
        ("hypotheses/unknown", 404, "hypothesis not found"),
        ("missing/hypotheses", 404, "incident not found"),
        ("missing/report", 404, "incident not found"),
    ] {
        let (got, answer) = srv.get(&format!("/api/v1/incidents/{path}")).await;
        assert_eq!(got, status, "{path}: {answer}");
        let said = answer["error"].as_str().unwrap();
        assert!(said.contains(error), "{path}: {said}");
    }
}

#[tokio::test]
async fn confirming_a_hypothesis_needs_an_operator_and_records_the_token_user() {
    let srv = spawn(true).await;
    let id = seed_incident(&srv.storage, "k1").await;
    srv.seed_outage().await;
    let (_, causes) = srv.get(&format!("/api/v1/incidents/{id}/hypotheses")).await;
    let hypothesis_id = causes["hypotheses"][0]["id"].as_str().unwrap();
    let body = json!({"hypothesis_id": hypothesis_id, "confirmed": true, "actor": "someone-else"});

    assert_eq!(srv.confirm(&id, None, body.clone()).await.0, 401);
    assert_eq!(srv.confirm(&id, Some(VIEWER), body.clone()).await.0, 403);
    // Only what the analysis says can be confirmed
    let invented = json!({"hypothesis_id": "h1", "confirmed": true});
    let (status, answer) = srv.confirm(&id, Some(OPERATOR), invented).await;
    assert_eq!(status, 404);
    assert!(answer["error"]
        .as_str()
        .unwrap()
        .contains("probable causes"));
    let store = IncidentStore::new(srv.storage.pool.clone());
    let untouched = store.find_by_id(&id).await.unwrap().unwrap();
    assert_eq!(untouched.root_cause_hypothesis_id, None);

    // The body's actor is ignored: the record names the token's user
    let (status, answer) = srv.confirm(&id, Some(OPERATOR), body.clone()).await;
    assert_eq!((status, &answer["confirmed_by"]), (200, &json!("ops")));
    assert_eq!(answer["hypothesis"]["confirmed"], true);
    let incident = store.find_by_id(&id).await.unwrap().unwrap();
    let recorded = incident.root_cause_hypothesis_id.as_deref();
    assert_eq!(recorded, Some(hypothesis_id));
    assert!(incident.root_cause_confirmed);
    assert_eq!(incident.root_cause_confirmed_by.as_deref(), Some("ops"));

    // It can be read when its checks are gone
    let path = format!("/api/v1/incidents/hypotheses/{hypothesis_id}");
    for _ in 0..2 {
        let (status, detail) = srv.get(&path).await;
        assert_eq!((status, &detail["confirmed_by"]), (200, &json!("ops")));
        assert_eq!(detail["confirmed"], true);
        sqlx::query("DELETE FROM check_results")
            .execute(&srv.storage.pool)
            .await
            .unwrap();
    }

    let missing = srv.confirm("no-such-incident", Some(ADMIN), body).await;
    assert_eq!(missing.0, 404);
    for bad in [" ".to_string(), "h".repeat(129)] {
        let body = json!({"hypothesis_id": bad, "confirmed": true});
        assert_eq!(srv.confirm(&id, Some(OPERATOR), body).await.0, 400);
    }
}

#[tokio::test]
async fn the_report_of_an_incident_is_the_one_of_the_cli() {
    let srv = spawn(true).await;
    let id = seed_incident(&srv.storage, "k1").await;
    srv.seed_outage().await;
    let path = format!("/api/v1/incidents/{id}/report");
    let (status, report) = srv.get(&path).await;
    assert_eq!(status, 200);
    assert_eq!(report["incident"]["id"], json!(id));
    let cause = &report["probable_cause"];
    assert_eq!(cause["confirmed_by_operator"], false);
    assert_eq!(cause["hypotheses"][0]["entity_id"], "device-1");
    let (status, markdown) = srv
        .get(&format!("{path}?format=markdown&before_minutes=0"))
        .await;
    let markdown = markdown.as_str().unwrap();
    assert_eq!(status, 200);
    assert!(markdown.starts_with(&format!("# Incident report {id}")));
    assert!(markdown.contains("1. **device-1 fails, and what it needs is not known**"));
    // What a check said may have a secret
    for text in [report.to_string(), markdown.to_string()] {
        assert!(
            text.contains("[REDACTED]") && !text.contains("AAAAAAAA"),
            "{text}"
        );
    }
    for wrong in ["format=pdf", "before_minutes=-1", "after_minutes=1441"] {
        assert_eq!(srv.get(&format!("{path}?{wrong}")).await.0, 400, "{wrong}");
    }
}

#[tokio::test]
async fn the_timeline_has_everything_in_order() {
    use netwatch::silences::{NewSilence, SilenceStore};

    let srv = spawn(true).await;
    srv.seed_outage().await;
    // It is dated in whole milliseconds, rounded down: made after the incident, it could seem to be
    // from before it
    let silence = NewSilence {
        entity_id: Some("printer".to_string()),
        reason: "new toner".to_string(),
        created_by: "ops".to_string(),
        expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
        ..Default::default()
    };
    SilenceStore::new(srv.storage.pool.clone())
        .create(silence)
        .await
        .unwrap();
    let id = seed_incident(&srv.storage, "k1").await;
    let insert = "INSERT INTO events_v2 (id, event_type, event_ts, observed_ts, entity_id, \
                  entity_type, severity, state, source, evidence, dedup_key, metadata) \
                  VALUES (?1, ?2, ?3, ?3, ?4, 'System', 'info', 'pending', 'test', ?5, ?1, '{}')";
    let ago = |minutes| (chrono::Utc::now() - chrono::Duration::minutes(minutes)).to_rfc3339();
    let diff = json!({"topology_diff": {"removed_nodes": ["iface-eth1"]}});
    let slow = json!({"anomaly": {"description": "Latency spike"}});
    for (event_type, minutes, entity, evidence) in [
        ("topology_changed", 30, "topology", &diff),
        ("anomaly_detected", 20, "device-1", &slow),
        ("anomaly_detected", 15, "device-2", &slow),
        // Told by the check itself
        ("check_failed", 1, "device-1", &json!({})),
    ] {
        sqlx::query(insert)
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(event_type)
            .bind(ago(minutes))
            .bind(entity)
            .bind(evidence.to_string())
            .execute(&srv.storage.pool)
            .await
            .unwrap();
    }

    let kinds = |timeline: &Value| -> Vec<String> {
        let items = timeline["items"].as_array().unwrap().iter();
        items
            .map(|i| i["kind"].as_str().unwrap().to_string())
            .collect()
    };
    let (status, all) = srv.get("/api/v1/timeline").await;
    assert_eq!(status, 200);
    assert_eq!(
        kinds(&all),
        [
            "incident",
            "silence",
            "check_state_change",
            "anomaly",
            "anomaly",
            "config_change"
        ]
    );
    assert_eq!(all["truncated"], false);
    assert!(all["items"][5]["summary"]
        .as_str()
        .unwrap()
        .contains("iface-eth1"));
    assert_eq!(all["items"][3]["summary"], "Anomaly: Latency spike");

    // Of an entity: what is about it, and the changes of the network
    let (_, own) = srv.get("/api/v1/timeline?entity_id=device-1").await;
    assert_eq!(
        kinds(&own),
        ["incident", "check_state_change", "anomaly", "config_change"]
    );

    // Page by page, from the last one back
    let (_, last) = srv.get("/api/v1/timeline?limit=2").await;
    assert_eq!((kinds(&last).len(), &last["truncated"]), (2, &json!(true)));
    // What counts is when things happened, and not when an incident was last written
    let store = IncidentStore::new(srv.storage.pool.clone());
    let mut old = store.find_by_id(&id).await.unwrap().unwrap();
    old.id = "old".to_string();
    old.created_at -= chrono::Duration::hours(3);
    old.updated_at += chrono::Duration::hours(1);
    store.create(&old).await.unwrap();
    let (_, last) = srv.get("/api/v1/timeline?limit=1&entity_id=device-1").await;
    let opened = store.find_by_id(&id).await.unwrap().unwrap().created_at;
    assert_eq!(last["items"][0]["timestamp"], json!(opened), "{last}");
    let until = ago(18).replace("+00:00", "Z");
    let since = ago(25).replace("+00:00", "Z");
    let (_, between) = srv
        .get(&format!("/api/v1/timeline?since={since}&until={until}"))
        .await;
    assert_eq!(kinds(&between), ["anomaly"]);

    for wrong in [
        format!("since={until}&until={since}"),
        "since=yesterday".to_string(),
        "until=-262143-01-01T00:00:00Z".to_string(),
        "limit=501".to_string(),
        format!("entity_id={}", "e".repeat(257)),
    ] {
        let (status, _) = srv.get(&format!("/api/v1/timeline?{wrong}")).await;
        assert_eq!(status, 400, "{wrong}");
    }
    // A token is needed
    for path in [
        "timeline",
        "incidents/hypotheses",
        &format!("incidents/{id}/report"),
    ] {
        let url = format!("{}/api/v1/{path}", srv.base_url);
        assert_eq!(Client::new().get(url).send().await.unwrap().status(), 401);
    }
}

#[tokio::test]
async fn the_alert_rules_are_shown_with_what_they_found() {
    let mut config = Config::default();
    config.alert.rules = serde_json::from_value(json!([{
        "id": "slow", "name": "Slow", "description": null, "enabled": true,
        "entity_type": "service", "protocol": "http", "severity": "warning", "cooldown_seconds": 60,
        "condition": { "type": "latency_threshold", "threshold_ms": 500.0 }
    }]))
    .unwrap();
    config.alert.enabled = Some(false);
    let srv = spawn_with(true, config).await;
    let id = seed_incident_of(&srv.storage, "alert:slow:web:http", "web").await;

    let url = format!("{}/api/v1/alerts/rules", srv.base_url);
    assert_eq!(Client::new().get(&url).send().await.unwrap().status(), 401);
    let (status, mut body) = srv.get("/api/v1/alerts/rules").await;
    assert_eq!(status, 200);
    let since = body["items"][0]["firing"][0]["since"].take();
    assert!(since
        .as_str()
        .unwrap()
        .parse::<chrono::DateTime<chrono::Utc>>()
        .is_ok());
    assert_eq!(
        body,
        json!({ "enabled": false, "interval": 60, "total": 1, "items": [{
            "id": "slow", "name": "Slow", "description": null, "enabled": true,
            "entity_type": "service", "protocol": "http", "severity": "warning", "cooldown_seconds": 60,
            "condition": { "type": "latency_threshold", "threshold_ms": 500.0 }, "labels": {},
            "firing": [{ "entity_id": "web", "protocol": "http", "state": "open", "since": null, "incident_id": id }]
        }], "truncated": false })
    );

    // With more alerts than there is room for, the oldest ones are missing, and it says so
    sqlx::query(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1000) \
         INSERT INTO deferred_alerts (dedup_key, entity_id, entity_type, event_json, deferred_at) \
         SELECT 'alert:gone:e' || i || ':http', 'e' || i, 'Service', '{}', '2999-01-01T00:00:00.000Z' \
         FROM n",
    )
    .execute(&srv.storage.pool)
    .await
    .unwrap();
    let (_, body) = srv.get("/api/v1/alerts/rules").await;
    assert_eq!(body["truncated"], true);
    assert_eq!(body["items"][0]["firing"], json!([]));

    // Characters, and not bytes, are what a filter has a limit of
    let long = |n| format!("/api/v1/anomalies?entity_id={}", "ñ".repeat(n));
    assert_eq!(srv.get(&long(256)).await.0, 200);
    assert_eq!(srv.get(&long(257)).await.0, 400);
}

#[tokio::test]
async fn anomalies_are_listed_and_an_operator_says_which_are_false() {
    let srv = spawn(true).await;
    for (id, entity, kind, ended) in [
        ("a-1", "web", "spike", Some("2026-12-24T10:10:00+00:00")),
        ("a-2", "web", "drift", None),
        ("a-3", "dns", "spike", None),
    ] {
        sqlx::query(
            "INSERT INTO anomalies (id, entity_id, entity_type, protocol, kind, severity, value, \
               baseline_mean, baseline_stddev, score, change, spread_change, description, \
               evidence, started_at, last_seen_at, ended_at) \
             VALUES (?1, ?2, 'service', 'http', ?3, 'warning', 300, 50, 5, 50, 250, 0, 'x', '{}', \
               '2026-12-24T10:00:0' || substr(?1, 3), '2026-12-24T10:05:00+00:00', ?4)",
        )
        .bind(id)
        .bind(entity)
        .bind(kind)
        .bind(ended)
        .execute(&srv.storage.pool)
        .await
        .unwrap();
    }
    let ids = |body: &Value| -> Vec<String> {
        let items = body["items"].as_array().unwrap().iter();
        items.map(|i| i["id"].as_str().unwrap().into()).collect()
    };
    let (status, all) = srv.get("/api/v1/anomalies").await;
    assert_eq!(
        (status, ids(&all)),
        (200, vec!["a-3".into(), "a-2".into(), "a-1".into()])
    );
    assert_eq!(all["items"][1]["false_positive"], Value::Null);
    for (query, expected) in [
        ("entity_id=web", vec!["a-2", "a-1"]),
        ("kind=spike&active=true", vec!["a-3"]),
        ("active=false", vec!["a-1"]),
        ("limit=1&offset=1", vec!["a-2"]),
        ("false_positive=true", vec![]),
    ] {
        let (status, body) = srv.get(&format!("/api/v1/anomalies?{query}")).await;
        assert_eq!(
            (status, ids(&body)),
            (200, expected.iter().map(|s| s.to_string()).collect()),
            "{query}"
        );
    }
    for wrong in ["kind=other", "active=maybe", "limit=0", "offset=-1"] {
        assert_eq!(
            srv.get(&format!("/api/v1/anomalies?{wrong}")).await.0,
            400,
            "{wrong}"
        );
    }

    let say = |id: &'static str, token: Option<&'static str>, body: Value| {
        let url = format!("{}/api/v1/anomalies/{id}/feedback", srv.base_url);
        async move {
            let mut request = Client::new().post(url).json(&body);
            if let Some(token) = token {
                request = request.bearer_auth(token);
            }
            let answer = request.send().await.unwrap();
            let status = answer.status().as_u16();
            (status, answer.json::<Value>().await.unwrap_or_default())
        }
    };
    let yes = json!({"false_positive": true});
    assert_eq!(say("a-2", None, yes.clone()).await.0, 401);
    assert_eq!(say("a-2", Some(VIEWER), yes.clone()).await.0, 403);
    assert_eq!(say("none", Some(OPERATOR), yes.clone()).await.0, 404);
    assert_eq!(say("a-2", Some(OPERATOR), json!({})).await.0, 422);
    let (status, said) = say("a-2", Some(OPERATOR), yes).await;
    assert_eq!(
        (status, &said["anomaly"]["feedback_by"]),
        (200, &json!("ops"))
    );
    let (_, body) = srv.get("/api/v1/anomalies?false_positive=true").await;
    assert_eq!(ids(&body), ["a-2"]);
}

#[tokio::test]
async fn checks_and_events_are_filtered_and_a_wrong_filter_is_refused() {
    let srv = spawn(true).await;
    srv.seed_outage().await;
    let since = chrono::Utc::now() - chrono::Duration::seconds(150);
    let since = since.format("%Y-%m-%dT%H:%M:%SZ");
    for (filter, total) in [
        ("limit=1".to_string(), 10),
        ("success=false".to_string(), 4),
        ("success=true".to_string(), 6),
        ("success=false&protocol=tcp".to_string(), 0),
        (format!("since={since}"), 3),
        (format!("until={since}&success=false"), 1),
    ] {
        let (status, body) = srv.get(&format!("/api/v1/checks?{filter}")).await;
        assert_eq!((status, &body["total"]), (200, &json!(total)), "{filter}");
    }
    // A date that is not one was as if there were none, and a long text that is not ASCII
    // stopped the handler halfway
    let long = "ñ".repeat(20);
    for wrong in [
        "checks?since=yesterday",
        "checks?until=2026-13-01T00:00:00Z",
        "checks?limit=0",
        "events?since=2026-12-24",
        "events?until=1",
        "events?offset=-1",
        &format!("interfaces?present={long}"),
        &format!("routes?present={long}"),
    ] {
        let (status, _) = srv.get(&format!("/api/v1/{wrong}")).await;
        assert_eq!(status, 400, "{wrong}");
    }
}
