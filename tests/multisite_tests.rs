//! Multi-site monitoring (Objective 9) end to end: agents (`upstream.enabled`) forward
//! check results, events and topology to a collector (`collector.enabled`), which keeps
//! them apart by agent and site and compares the sites. Both ends are the real code:
//! the storage writer with its outbox, the forwarder, the router and the TLS server; the
//! last tests run the binary itself.

use chrono::{DateTime, Duration, Utc};
use netwatch::api::{router, AppState};
use netwatch::auth::{AuthConfig, AuthState, AuthUser, Role};
use netwatch::config::Config;
use netwatch::multisite::{self, SCHEMA_VERSION};
use netwatch::rate_limit::{RateLimitConfig, RateLimiter};
use netwatch::server::{serve, TlsReloader};
use netwatch::ssrf::{SsrfConfig, SsrfState};
use netwatch::storage::{CheckResult, CheckResultMessage, CheckResultWriter, EventV2, Storage};
use netwatch::tls::TlsConfig;
use netwatch::topology::{NodeState, TopologyNode, TopologyNodeType};
use netwatch::topology_store::TopologyStore;
use netwatch::upstream::{self, Failure, Forwarder, UpstreamConfig};
use reqwest::StatusCode;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::sync::Arc;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::mpsc::Sender;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const TARGET: &str = "192.0.2.10";

// ---- Central ---------------------------------------------------------------

struct Central {
    url: String,
    storage: Arc<Storage>,
    shutdown: CancellationToken,
    _dir: TempDir,
}

impl Drop for Central {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

fn collecting() -> Config {
    let mut config = Config::default();
    config.collector.enabled = true;
    config
}

/// Tokens: `token-<site>` for the agent of each site (that of Rome does not say which),
/// `token-viewer` and `token-admin`.
fn tokens() -> HashMap<String, AuthUser> {
    let mut tokens: HashMap<String, AuthUser> = ["madrid", "lisboa", "paris", "roma"]
        .iter()
        .map(|site| {
            let mut agent = AuthUser::new(format!("agent-{site}"), Role::Agent);
            agent.site_id = (*site != "roma").then(|| site.to_string());
            (format!("token-{site}"), agent)
        })
        .collect();
    tokens.insert(
        "token-viewer".into(),
        AuthUser::new("ana".into(), Role::Viewer),
    );
    tokens.insert(
        "token-admin".into(),
        AuthUser::new("root".into(), Role::Administrator),
    );
    tokens
}

async fn central_on(listener: TcpListener, config: Config, tls: Option<TlsConfig>) -> Central {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("central.sqlite");
    let storage = Arc::new(Storage::connect(db.to_str().unwrap()).await.unwrap());
    let state = AppState::new(
        storage.clone(),
        Arc::new(SsrfState::new(SsrfConfig::default()).unwrap()),
        Arc::new(AuthState::new(AuthConfig {
            enabled: true,
            tokens: tokens(),
            ..AuthConfig::default()
        })),
        Arc::new(RateLimiter::new(RateLimitConfig {
            enabled: false,
            ..RateLimitConfig::default()
        })),
        Arc::new(config),
    );
    let port = listener.local_addr().unwrap().port();
    let scheme = if tls.is_some() { "https" } else { "http" };
    let tls = tls.map(|t| TlsReloader::new(t.load_server_config().unwrap().unwrap()));
    let shutdown = CancellationToken::new();
    tokio::spawn(serve(listener, router(state), tls, shutdown.clone()));
    Central {
        url: format!("{scheme}://127.0.0.1:{port}"),
        storage,
        shutdown,
        _dir: dir,
    }
}

async fn central(config: Config) -> Central {
    central_on(
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
        config,
        None,
    )
    .await
}

impl Central {
    async fn send(
        &self,
        method: reqwest::Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut req = reqwest::Client::new().request(method, format!("{}{path}", self.url));
        if let Some(token) = token {
            req = req.bearer_auth(token);
        }
        if let Some(body) = body {
            req = req.json(&body);
        }
        let resp = req.send().await.unwrap();
        let status = resp.status();
        let text = resp.text().await.unwrap();
        (status, serde_json::from_str(&text).unwrap_or(json!(text)))
    }

    async fn get(&self, path: &str) -> Value {
        let (status, body) = self
            .send(reqwest::Method::GET, path, Some("token-viewer"), None)
            .await;
        assert_eq!(status, 200, "{path}: {body}");
        body
    }

    async fn post(&self, path: &str, token: &str, body: Value) -> (StatusCode, Value) {
        self.send(reqwest::Method::POST, path, Some(token), Some(body))
            .await
    }

    async fn stored(&self) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM remote_check_results")
            .fetch_one(&self.storage.pool)
            .await
            .unwrap()
    }
}

// ---- Agent -----------------------------------------------------------------

/// The parts of an agent that take part: its database, the writer with the outbox and
/// the forwarder.
struct Agent {
    storage: Storage,
    writer: Sender<CheckResultMessage>,
    writer_task: JoinHandle<()>,
    config: UpstreamConfig,
    token: String,
}

impl Agent {
    async fn open(dir: &Path, url: &str, site: &str) -> Self {
        let db = dir.join(format!("{site}.sqlite"));
        let storage = Storage::connect(db.to_str().unwrap()).await.unwrap();
        let (writer, tx) = CheckResultWriter::new(storage.pool.clone(), 1000);
        let writer_task = tokio::spawn(writer.with_outbox(true).run());
        Self {
            storage,
            writer: tx,
            writer_task,
            config: UpstreamConfig {
                enabled: true,
                url: url.to_string(),
                agent_id: format!("agent-{site}"),
                site_id: site.to_string(),
                allow_http: true,
                flush_interval_seconds: 1,
                heartbeat_interval_seconds: 5,
                timeout_seconds: 1,
                ..UpstreamConfig::default()
            },
            token: format!("token-{site}"),
        }
    }

    fn forwarder(&self) -> Forwarder {
        Forwarder::new(
            &self.config,
            self.token.clone(),
            self.storage.pool.clone(),
            tokio::sync::watch::channel("c0ffee".to_string()).1,
        )
        .unwrap()
    }

    /// One check of `TARGET`, `None` when it failed.
    async fn measure(&self, latency_ms: Option<u128>, at: DateTime<Utc>) {
        let result = CheckResult {
            id: uuid::Uuid::new_v4().to_string(),
            entity_id: "web".into(),
            entity_type: "Service".into(),
            target: TARGET.into(),
            protocol: "icmp".into(),
            success: latency_ms.is_some(),
            latency_ms,
            error: latency_ms.is_none().then(|| "no reply".to_string()),
            consecutive_failures: 0,
            consecutive_successes: 0,
            last_state_change: false,
            previous_state: None,
            packet_loss_pct: Some(0.0),
            jitter_ms: None,
            phases: None,
            observed_at: at,
            created_at: at,
        };
        self.writer
            .send(CheckResultMessage::WriteCheckResult(result))
            .await
            .unwrap();
    }

    /// Stops the writer once it has stored what it had, as the shutdown of the binary.
    async fn stop(self) {
        self.writer
            .send(CheckResultMessage::Shutdown)
            .await
            .unwrap();
        self.writer_task.await.unwrap();
        self.storage.pool.close().await;
    }

    /// Waits until the writer has stored `n` results.
    async fn wrote(&self, n: i64) {
        eventually("the agent's writer", || async {
            let stored: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM check_results")
                .fetch_one(&self.storage.pool)
                .await
                .unwrap();
            stored == n
        })
        .await;
    }

    async fn pending(&self) -> i64 {
        upstream::pending(&self.storage.pool).await.unwrap()
    }
}

/// Polls `check` for up to five minutes: with a slow disk, hundreds of results take that long.
async fn eventually<F: std::future::Future<Output = bool>>(what: &str, check: impl Fn() -> F) {
    for _ in 0..3000 {
        if check().await {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("timed out waiting for {what}");
}

fn result(id: &str, at: DateTime<Utc>) -> Value {
    json!({
        "id": id, "entity_id": "web", "target": TARGET, "protocol": "icmp",
        "success": true, "latency_ms": 12, "observed_at": at,
    })
}

fn batch(site: &str, results: Vec<Value>) -> Value {
    json!({
        "schema": SCHEMA_VERSION, "agent_id": format!("agent-{site}"), "site_id": site,
        "results": results,
    })
}

fn info(site: &str) -> Value {
    json!({"agent_id": format!("agent-{site}"), "site_id": site, "version": "9.9.9"})
}

// ---- Tests -----------------------------------------------------------------

#[tokio::test]
async fn the_same_target_is_compared_across_three_sites() {
    let central = central(collecting()).await;
    let dir = tempfile::tempdir().unwrap();
    let stop = CancellationToken::new();
    let start = Utc::now() - Duration::minutes(10);
    let mut agents = Vec::new();
    let mut running = Vec::new();
    // Paris is slow and has just lost the target; the others still reach it
    for (site, latency, failures) in [("madrid", 10, 0), ("lisboa", 25, 0), ("paris", 60, 5)] {
        let agent = Agent::open(dir.path(), &central.url, site).await;
        running.push(tokio::spawn(agent.forwarder().run(stop.clone())));
        for i in 0..20 {
            let up = i < 20 - failures;
            // 10 ± 1 ms and so on: the mean is `latency`
            let sample = latency + u128::from(i % 2 == 0) * 2 - 1;
            agent
                .measure(up.then_some(sample), start + Duration::seconds(i * 15))
                .await;
        }
        agents.push(agent);
    }
    eventually("60 results at the central", || async {
        central.stored().await == 60
    })
    .await;

    let view = central.get("/api/v1/sites/compare?window=1h").await;
    assert_eq!(
        (view["targets"].clone(), view["total"].clone()),
        (json!(1), json!(3))
    );
    let rows = view["items"].as_array().unwrap();
    let column = |name: &str| rows.iter().map(|r| r[name].clone()).collect::<Vec<_>>();
    assert_eq!(
        column("site_id"),
        ["madrid", "lisboa", "paris"],
        "fastest first"
    );
    assert_eq!(
        column("avg_latency_ms"),
        [json!(10.0), json!(25.0), json!(60.07)]
    );
    assert_eq!(
        column("latency_diff_ms"),
        [json!(0.0), json!(15.0), json!(50.07)]
    );
    assert_eq!(column("p95_latency_ms"), [json!(11), json!(26), json!(61)]);
    assert_eq!(
        column("availability_pct"),
        [json!(100.0), json!(100.0), json!(75.0)]
    );
    assert_eq!(
        column("availability_diff_pct"),
        [json!(0.0), json!(0.0), json!(-25.0)]
    );
    assert_eq!(column("up"), [json!(true), json!(true), json!(false)]);
    // Down for one site only: its path, not the target
    assert_eq!(column("scope"), ["partial", "partial", "partial"]);
    assert_eq!(column("samples"), [json!(20), json!(20), json!(20)]);
    let none = central.get("/api/v1/sites/compare?target=192.0.2.99").await;
    assert_eq!(none["total"], 0);

    // The central tells the results apart by agent and site
    let paris = central
        .get("/api/v1/agents/results?site_id=paris&limit=500")
        .await;
    assert_eq!(paris["total"], 20);
    assert!(paris["items"]
        .as_array()
        .unwrap()
        .iter()
        .all(|r| r["agent_id"] == "agent-paris" && r["site_id"] == "paris"));
    assert_eq!(paris["items"][0]["success"], false, "newest first");
    assert_eq!(paris["items"][0]["error"], "no reply");

    let listed = central.get("/api/v1/agents").await;
    assert_eq!(listed["total"], 3);
    for agent in listed["items"].as_array().unwrap() {
        assert_eq!(agent["status"], "online", "{agent}");
        assert_eq!(agent["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(agent["config_hash"], "c0ffee");
        assert_eq!(agent["results_received"], 20);
        assert!(agent["last_result_at"].is_string(), "{agent}");
    }

    // What the central has leaves the outboxes
    for agent in &agents {
        eventually("an empty outbox", || async { agent.pending().await == 0 }).await;
    }
    stop.cancel();
    for task in running {
        task.await.unwrap();
    }
}

#[tokio::test]
async fn an_agent_restarted_while_the_central_is_down_loses_nothing() {
    // The central's port accepts connections and never answers: worse than a refused
    // connection, since the agent cannot tell whether its requests arrived.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let dir = tempfile::tempdir().unwrap();

    let agent = Agent::open(dir.path(), &url, "madrid").await;
    let stop = CancellationToken::new();
    let running = tokio::spawn(agent.forwarder().run(stop.clone()));
    for i in 0..700 {
        agent.measure(Some(5 + i % 7), Utc::now()).await;
    }
    agent.wrote(700).await;
    assert_eq!(agent.pending().await, 700);
    stop.cancel();
    running.await.unwrap();
    agent.stop().await;

    // Restarted on the same database, still without a central
    let agent = Agent::open(dir.path(), &url, "madrid").await;
    let stop = CancellationToken::new();
    let running = tokio::spawn(agent.forwarder().run(stop.clone()));
    for i in 0..50 {
        agent.measure(Some(5 + i % 7), Utc::now()).await;
    }
    agent.wrote(750).await;
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    assert_eq!(agent.pending().await, 750);

    // The central comes up on that port: everything arrives, once
    let central = central_on(listener, collecting(), None).await;
    eventually("the whole backlog", || async {
        central.stored().await == 750 && agent.pending().await == 0
    })
    .await;
    let sent: Vec<String> = sqlx::query_scalar("SELECT id FROM check_results ORDER BY id")
        .fetch_all(&agent.storage.pool)
        .await
        .unwrap();
    let received: Vec<String> =
        sqlx::query_scalar("SELECT result_id FROM remote_check_results ORDER BY result_id")
            .fetch_all(&central.storage.pool)
            .await
            .unwrap();
    assert_eq!(sent, received);
    stop.cancel();
    running.await.unwrap();
}

#[tokio::test]
async fn a_batch_sent_again_is_not_stored_twice() {
    let central = central(collecting()).await;
    let dir = tempfile::tempdir().unwrap();
    let agent = Agent::open(dir.path(), &central.url, "madrid").await;
    for _ in 0..3 {
        agent.measure(Some(9), Utc::now()).await;
    }
    agent.wrote(3).await;
    let queued = upstream::next_batch(&agent.storage.pool, 10).await.unwrap();
    let forwarder = agent.forwarder();
    forwarder.register().await.unwrap();
    assert_eq!(forwarder.flush().await.unwrap(), 3);

    // The answer got lost: the agent still has the batch and sends it again
    let results: Vec<Value> = queued
        .iter()
        .map(|q| serde_json::from_str(&q.payload).unwrap())
        .collect();
    let (status, answer) = central
        .post(
            "/api/v1/agents/ingest",
            "token-madrid",
            batch("madrid", results.clone()),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(
        answer["results"],
        json!({"accepted": 0, "duplicates": 3, "rejected": 0})
    );
    assert_eq!(central.stored().await, 3);
    let agents = central.get("/api/v1/agents").await;
    assert_eq!(
        agents["items"][0]["results_received"], 3,
        "duplicates do not count"
    );

    // Another agent may use the same ids: they are its own results
    let (status, _) = central
        .post("/api/v1/agents/register", "token-paris", info("paris"))
        .await;
    assert_eq!(status, 200);
    let (_, answer) = central
        .post(
            "/api/v1/agents/ingest",
            "token-paris",
            batch("paris", results),
        )
        .await;
    assert_eq!(answer["results"]["accepted"], 3);
    assert_eq!(central.stored().await, 6);
}

#[tokio::test]
async fn only_the_agent_a_token_names_can_send() {
    let central = central(collecting()).await;
    let ingest = "/api/v1/agents/ingest";
    let one = || vec![result("r-1", Utc::now())];

    // Without a token, with a token that is not an agent's, and for another agent
    let (status, _) = central
        .send(
            reqwest::Method::POST,
            ingest,
            None,
            Some(batch("madrid", one())),
        )
        .await;
    assert_eq!(status, 401);
    for token in ["token-viewer", "token-admin", "token-paris"] {
        for (path, body) in [
            ("/api/v1/agents/register", info("madrid")),
            ("/api/v1/agents/heartbeat", info("madrid")),
            (ingest, batch("madrid", one())),
        ] {
            let (status, body) = central.post(path, token, body).await;
            assert_eq!(status, 403, "{token} {path}: {body}");
        }
    }
    assert_eq!(central.stored().await, 0);

    // An agent token opens nothing else
    for path in [
        "/api/v1/devices",
        "/api/v1/agents",
        "/api/v1/agents/results",
        "/api/v1/sites/compare",
        "/api/v1/agents/topology?agent_id=agent-madrid",
    ] {
        let (status, _) = central
            .send(reqwest::Method::GET, path, Some("token-madrid"), None)
            .await;
        assert_eq!(status, 403, "{path}");
    }
    let (status, _) = central
        .post(
            "/api/v1/silences",
            "token-madrid",
            json!({"entity_id": "x", "reason": "y"}),
        )
        .await;
    assert_eq!(status, 403);

    // It must register first
    let (status, _) = central
        .post(ingest, "token-madrid", batch("madrid", one()))
        .await;
    assert_eq!(status, 409);
    let (status, _) = central
        .post("/api/v1/agents/heartbeat", "token-madrid", info("madrid"))
        .await;
    assert_eq!(status, 404);
    let (status, answer) = central
        .post("/api/v1/agents/register", "token-madrid", info("madrid"))
        .await;
    assert_eq!(status, 200);
    assert_eq!(answer["schema"], SCHEMA_VERSION);
    assert_eq!(answer["max_batch"], 1000);
    let (status, _) = central
        .post("/api/v1/agents/heartbeat", "token-madrid", info("madrid"))
        .await;
    assert_eq!(status, 200);
    let (status, answer) = central
        .post(ingest, "token-madrid", batch("madrid", one()))
        .await;
    assert_eq!(
        (status, &answer["results"]["accepted"]),
        (StatusCode::OK, &json!(1))
    );
}

/// Whoever has the token of an agent has its site, and no other.
#[tokio::test]
async fn an_agent_is_of_the_site_of_its_token() {
    use reqwest::Method;
    let central = central(collecting()).await;
    let calls = |site: &str| {
        let graph = json!({
            "schema": SCHEMA_VERSION, "agent_id": format!("agent-{site}"), "site_id": site,
            "nodes": [], "edges": [],
        });
        [
            (Method::POST, "/api/v1/agents/register", info(site)),
            (Method::POST, "/api/v1/agents/heartbeat", info(site)),
            (
                Method::POST,
                "/api/v1/agents/ingest",
                batch(site, vec![result("r-1", Utc::now())]),
            ),
            (Method::PUT, "/api/v1/agents/topology", graph),
        ]
    };
    let central = &central;
    let send = |token: &'static str, call: (Method, &'static str, Value)| async move {
        let (method, path, body) = call;
        central.send(method, path, Some(token), Some(body)).await
    };
    // Registered or not
    for _ in 0..2 {
        for mut call in calls("madrid") {
            call.2["site_id"] = json!("paris");
            let (status, answer) = send("token-madrid", call).await;
            assert_eq!(status, 403, "{answer}");
            let why = answer["error"].as_str().unwrap();
            assert!(why.ends_with("which is of madrid"), "{why}");
        }
        assert_eq!(central.stored().await, 0);
        for call in calls("madrid").into_iter().take(1) {
            assert_eq!(send("token-madrid", call).await.0, 200);
        }
    }
    for call in calls("madrid") {
        assert_eq!(send("token-madrid", call).await.0, 200);
    }

    // A token of before does not say it: it is the agent who does
    for site in ["roma", "paris"] {
        for mut call in calls("roma") {
            call.2["site_id"] = json!(site);
            assert_eq!(send("token-roma", call).await.0, 200, "{site}");
        }
    }
    let agents = central.get("/api/v1/agents").await;
    let sites = agents["items"].as_array().unwrap().iter();
    let sites = sites.map(|agent| [&agent["agent_id"], &agent["site_id"]]);
    assert_eq!(
        sites.collect::<Vec<_>>(),
        [["agent-madrid", "madrid"], ["agent-roma", "paris"]]
    );
}

/// The agent says why, and what it has measured waits until somebody corrects one of them.
#[tokio::test]
async fn an_agent_of_another_site_keeps_what_it_has() {
    let central = central(collecting()).await;
    let dir = tempfile::tempdir().unwrap();
    let mut agent = Agent::open(dir.path(), &central.url, "madrid").await;
    agent.measure(Some(9), Utc::now()).await;
    agent.wrote(1).await;
    agent.config.site_id = "Madrid".into();
    let refused = agent.forwarder().register().await.unwrap_err();
    assert!(matches!(refused, Failure::Refused(403, _)), "{refused}");
    assert!(refused.to_string().contains("which is of madrid"));
    agent.forwarder().flush().await.unwrap_err();
    assert_eq!((agent.pending().await, central.stored().await), (1, 0));

    agent.config.site_id = "madrid".into();
    let forwarder = agent.forwarder();
    forwarder.register().await.unwrap();
    assert_eq!(forwarder.flush().await.unwrap(), 1);
    assert_eq!((agent.pending().await, central.stored().await), (0, 1));
}

/// An agent that sends too much loses its own history, and nobody else's.
#[tokio::test]
async fn of_each_agent_the_newest_are_kept() {
    let mut config = collecting();
    config.collector.max_results_per_agent = 1000; // looked at every 10
    config.collector.max_events_per_agent = 3; // each time
    let limits = config.collector.clone();
    let central = central(config).await;
    let now = Utc::now();
    let ago = |seconds: i64| now - Duration::seconds(seconds);
    let send = |site: &'static str, results: Vec<Value>, events: Vec<Value>| {
        let mut body = batch(site, results);
        body["events"] = json!(events);
        let (central, token) = (&central, format!("token-{site}"));
        async move {
            let (_, answer) = central
                .post("/api/v1/agents/ingest", &token, body.clone())
                .await;
            for kind in ["results", "events"] {
                let sent = body[kind].as_array().unwrap().len();
                assert_eq!(answer[kind]["accepted"], sent, "{answer}");
            }
        }
    };
    let event = |id: String, seconds: i64| {
        json!({
            "id": id, "schema_version": 1, "event_type": "state_changed",
            "event_ts": ago(seconds), "entity_id": "web", "entity_type": "Service",
            "severity": "info",
        })
    };
    // The rows of an agent, and the oldest and the newest of them
    let pool = &central.storage.pool;
    let left = |site: &'static str| async move {
        let of = format!("agent-{site}");
        let results: (i64, String, String) = sqlx::query_as(
            "SELECT COUNT(*), MIN(observed_at), MAX(observed_at) FROM remote_check_results \
             WHERE agent_id = ?",
        )
        .bind(&of)
        .fetch_one(pool)
        .await
        .unwrap();
        let events = sqlx::query_scalar::<_, String>(
            "SELECT event_id FROM remote_events WHERE agent_id = ? ORDER BY event_id",
        );
        (results, events.bind(&of).fetch_all(pool).await.unwrap())
    };
    let span = |from: i64, to: i64| (ago(from).to_rfc3339(), ago(to).to_rfc3339());

    for site in ["madrid", "paris"] {
        let register = "/api/v1/agents/register";
        central
            .post(register, &format!("token-{site}"), info(site))
            .await;
    }
    // Those of Paris are the oldest of all
    let old = vec![result("a", ago(9000)), result("b", ago(8000))];
    send("paris", old, vec![event("p".into(), 9000)]).await;

    let results = |ids: std::ops::Range<i64>| {
        ids.map(|i| result(&format!("r{i}"), ago(5000 - i)))
            .collect::<Vec<_>>()
    };
    send("madrid", results(0..1000), vec![]).await;
    send("madrid", results(1000..1009), vec![]).await;
    let (from, to) = span(5000, 5000 - 1008);
    assert_eq!(left("madrid").await.0, (1009, from, to));
    // One more, that has waited for long in the agent: with it the oldest go, and it is the first
    let events = (1..=5).map(|i| event(format!("e{i}"), 100 - i));
    let late = vec![result("late", ago(6000))];
    send("madrid", late, events.collect()).await;
    let (from, to) = span(5000 - 9, 5000 - 1008);
    assert_eq!(
        left("madrid").await,
        (
            (1000, from.clone(), to.clone()),
            ["e3", "e4", "e5"].map(String::from).to_vec()
        )
    );
    let (paris_from, paris_to) = span(9000, 8000);
    let paris = ((2, paris_from, paris_to), vec!["p".to_string()]);
    assert_eq!(left("paris").await, paris);

    // The job deletes the rest, as when the maximum is lower than it was. Several times 10 000, and
    // two at the same time do not take twice as much
    sqlx::query(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 30000) \
         INSERT INTO remote_check_results (agent_id, result_id, site_id, entity_id, target, \
         protocol, success, observed_at, received_at) \
         SELECT CASE i % 6 WHEN 0 THEN 'agent-paris' ELSE 'agent-madrid' END, 'n' || i, 's', 'e', \
         't', 'icmp', 1, strftime('%Y-%m-%dT%H:%M:%f+00:00', ?, '-' || (30000 + i) || ' seconds'), \
         '' FROM n",
    )
    .bind(now.to_rfc3339())
    .execute(pool)
    .await
    .unwrap();
    assert_eq!(left("madrid").await.0 .0, 26_000);
    let prune = || multisite::prune(pool, &limits, now);
    let (one, other) = tokio::try_join!(prune(), prune()).unwrap();
    assert_eq!(one + other, 25_000 + 5002 - 1000);
    assert_eq!(left("madrid").await.0, (1000, from, to));
    assert_eq!(left("paris").await.0 .0, 1000);
    assert_eq!(prune().await.unwrap(), 0);
}

#[tokio::test]
async fn an_instance_that_is_not_a_collector_takes_nothing() {
    let central = central(Config::default()).await;
    let (status, body) = central
        .post("/api/v1/agents/register", "token-madrid", info("madrid"))
        .await;
    assert_eq!(status, 404, "{body}");
    assert!(body["error"]
        .as_str()
        .unwrap()
        .contains("collector.enabled"));
    assert_eq!(central.get("/api/v1/agents").await["total"], 0);
}

#[tokio::test]
async fn untrusted_input_is_refused_or_rejected_item_by_item() {
    let mut config = collecting();
    config.collector.max_batch = 4;
    let central = central(config).await;
    let ingest = "/api/v1/agents/ingest";
    let now = Utc::now();
    central
        .post("/api/v1/agents/register", "token-roma", info("roma"))
        .await;

    // The whole request
    let mut other_schema = batch("roma", vec![result("a", now)]);
    other_schema["schema"] = json!(SCHEMA_VERSION + 1);
    let mut bad_site = batch("roma", vec![result("a", now)]);
    bad_site["site_id"] = json!("a site");
    let too_many = batch(
        "roma",
        (0..5).map(|i| result(&format!("r{i}"), now)).collect(),
    );
    for (body, why) in [
        (other_schema, "unsupported schema"),
        (bad_site, "site_id"),
        (too_many, "at most 4"),
    ] {
        let (status, answer) = central.post(ingest, "token-roma", body).await;
        assert_eq!(status, 400, "{answer}");
        assert!(answer["error"].as_str().unwrap().contains(why), "{answer}");
    }
    let mut bad_info = info("roma");
    bad_info["version"] = json!("x".repeat(65));
    let (status, _) = central
        .post("/api/v1/agents/register", "token-roma", bad_info)
        .await;
    assert_eq!(status, 400);

    // Only the bad items, saying why
    let mut future = result("future", now + Duration::hours(1));
    future["error"] = json!("clock");
    let mut good = result("good", now);
    good["error"] = json!("€".repeat(5000));
    let body = batch(
        "roma",
        vec![good, future, json!({"id": "no-target"}), json!([1, 2])],
    );
    let (status, answer) = central.post(ingest, "token-roma", body).await;
    assert_eq!(status, 200);
    assert_eq!(
        answer["results"],
        json!({"accepted": 1, "duplicates": 0, "rejected": 3})
    );
    let errors = answer["errors"].as_array().unwrap();
    assert!(errors[0]
        .as_str()
        .unwrap()
        .starts_with("results[1]: observed_at"));
    assert_eq!(central.stored().await, 1);
    // An agent can send millions of them
    let stored = central.get("/api/v1/agents/results").await;
    assert_eq!(stored["items"][0]["error"], "€".repeat(341));

    for path in [
        "/api/v1/agents/results?limit=0",
        "/api/v1/agents/results?limit=501",
        "/api/v1/agents/events?limit=0",
        "/api/v1/sites/compare?window=2h",
        "/api/v1/sites/compare?limit=1001",
    ] {
        let (status, _) = central
            .send(reqwest::Method::GET, path, Some("token-viewer"), None)
            .await;
        assert_eq!(status, 400, "{path}");
    }
}

#[tokio::test]
async fn an_agent_adapts_to_the_batch_size_of_the_central() {
    let mut config = collecting();
    config.collector.max_batch = 7;
    let central = central(config).await;
    let dir = tempfile::tempdir().unwrap();
    let agent = Agent::open(dir.path(), &central.url, "madrid").await;
    for _ in 0..30 {
        agent.measure(Some(3), Utc::now()).await;
    }
    agent.wrote(30).await;
    let forwarder = agent.forwarder();
    // Before it registers it does not know: the central refuses the batch and nothing is lost
    match forwarder.flush().await {
        Err(Failure::Refused(400, why)) => assert!(why.contains("at most 7"), "{why}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(agent.pending().await, 30);
    forwarder.register().await.unwrap();
    assert_eq!(forwarder.flush().await.unwrap(), 30);
    assert_eq!((agent.pending().await, central.stored().await), (0, 30));
}

#[tokio::test]
async fn events_travel_with_the_results() {
    let central = central(collecting()).await;
    let dir = tempfile::tempdir().unwrap();
    let agent = Agent::open(dir.path(), &central.url, "madrid").await;
    let now = Utc::now();
    let event = |id: &str, evidence: String| EventV2 {
        id: id.into(),
        schema_version: 1,
        event_type: "check_failed".into(),
        event_ts: now,
        observed_ts: now,
        entity_id: "web".into(),
        entity_type: "Service".into(),
        severity: "warning".into(),
        state: "pending".into(),
        source: "monitoring".into(),
        evidence,
        dedup_key: "check_failed:web".into(),
        correlation_id: None,
        trace_id: None,
        metadata: "{}".into(),
        created_at: now,
    };
    agent.measure(None, now).await;
    for (id, evidence) in [
        ("e-1", json!({"check": {"error": "no reply"}}).to_string()),
        ("e-2", json!({"blob": "x".repeat(100_000)}).to_string()),
    ] {
        agent
            .writer
            .send(CheckResultMessage::WriteEvent(event(id, evidence)))
            .await
            .unwrap();
    }
    eventually("the outbox", || async { agent.pending().await == 3 }).await;
    let forwarder = agent.forwarder();
    forwarder.register().await.unwrap();
    assert_eq!(forwarder.flush().await.unwrap(), 3);

    let events = central
        .get("/api/v1/agents/events?event_type=check_failed&entity_id=web")
        .await;
    assert_eq!(events["total"], 2, "{events}");
    let by_id = |id: &str| {
        events["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["event_id"] == id)
            .cloned()
            .unwrap()
    };
    assert_eq!(by_id("e-1")["evidence"]["check"]["error"], "no reply");
    assert_eq!(by_id("e-1")["site_id"], "madrid");
    assert_eq!(by_id("e-1")["severity"], "warning");
    // Too long to forward: the agent keeps it, the central gets a mark
    assert_eq!(by_id("e-2")["evidence"]["truncated"], true);
    let whole: String = sqlx::query_scalar("SELECT evidence FROM events_v2 WHERE id = 'e-2'")
        .fetch_one(&agent.storage.pool)
        .await
        .unwrap();
    assert!(whole.len() > 100_000);
    let none = central
        .get("/api/v1/agents/events?event_type=topology_changed")
        .await;
    assert_eq!(none["total"], 0);
    assert_eq!(
        central.get("/api/v1/agents").await["items"][0]["events_received"],
        2
    );
}

#[tokio::test]
async fn the_topology_is_sent_when_it_changes() {
    let central = central(collecting()).await;
    let dir = tempfile::tempdir().unwrap();
    let agent = Agent::open(dir.path(), &central.url, "madrid").await;
    let topology = TopologyStore::new(agent.storage.pool.clone());
    let node = |id: &str, at: DateTime<Utc>| TopologyNode {
        id: id.into(),
        node_type: TopologyNodeType::Interface,
        label: id.into(),
        properties: HashMap::from([
            ("mac".to_string(), json!("02:00:5e:10:00:01")),
            ("mtu".to_string(), json!(1500)),
        ]),
        state: NodeState::Online,
        observed_at: at,
        created_at: at,
        updated_at: at,
    };
    let now = Utc::now();
    topology
        .upsert_node(&node("iface-eth0", now))
        .await
        .unwrap();

    let forwarder = agent.forwarder();
    let mut sent = None;
    assert!(
        matches!(
            forwarder.sync_topology(&mut sent).await,
            Err(Failure::NotRegistered)
        ),
        "not registered yet"
    );
    forwarder.register().await.unwrap();
    assert!(forwarder.sync_topology(&mut sent).await.unwrap());
    // Seen again, unchanged: nothing to send
    topology
        .upsert_node(&node("iface-eth0", now + Duration::minutes(5)))
        .await
        .unwrap();
    assert!(!forwarder.sync_topology(&mut sent).await.unwrap());
    topology
        .upsert_node(&node("iface-eth1", now))
        .await
        .unwrap();
    assert!(forwarder.sync_topology(&mut sent).await.unwrap());

    let path = "/api/v1/agents/topology?agent_id=agent-madrid";
    let graph = central.get(path).await;
    assert_eq!(graph["site_id"], "madrid");
    let ids: BTreeSet<&str> = graph["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, BTreeSet::from(["iface-eth0", "iface-eth1"]));
    // MAC addresses only for operators and administrators, as in the local topology
    assert!(!graph.to_string().contains("02:00:5e"), "viewer sees a MAC");
    assert_eq!(graph["nodes"][0]["properties"]["mtu"], 1500);
    let (_, graph) = central
        .send(reqwest::Method::GET, path, Some("token-admin"), None)
        .await;
    assert_eq!(graph["nodes"][0]["properties"]["mac"], "02:00:5e:10:00:01");
    let (status, _) = central
        .send(
            reqwest::Method::GET,
            "/api/v1/agents/topology?agent_id=agent-paris",
            Some("token-viewer"),
            None,
        )
        .await;
    assert_eq!(status, 404);
    assert_eq!(
        central.get("/api/v1/agents").await["items"][0]["topology_nodes"],
        2
    );
}

#[tokio::test]
async fn a_silent_agent_is_stale_and_old_results_are_pruned() {
    let central = central(collecting()).await;
    central
        .post("/api/v1/agents/register", "token-madrid", info("madrid"))
        .await;
    let now = Utc::now();
    let old = result("old", now - Duration::days(31));
    let (_, answer) = central
        .post(
            "/api/v1/agents/ingest",
            "token-madrid",
            batch("madrid", vec![result("new", now), old]),
        )
        .await;
    assert_eq!(answer["results"]["accepted"], 2);
    assert_eq!(
        central.get("/api/v1/agents").await["items"][0]["status"],
        "online"
    );
    sqlx::query("UPDATE agents SET last_seen_at = ?")
        .bind((now - Duration::minutes(3)).to_rfc3339())
        .execute(&central.storage.pool)
        .await
        .unwrap();
    let agent = central.get("/api/v1/agents").await["items"][0].clone();
    assert_eq!(agent["status"], "stale");
    assert_eq!(agent["version"], "9.9.9");

    let gone = multisite::prune(&central.storage.pool, &collecting().collector, now)
        .await
        .unwrap();
    assert_eq!(gone, 1);
    let left = central.get("/api/v1/agents/results").await;
    assert_eq!(left["items"][0]["result_id"], "new");
    assert_eq!(left["total"], 1);
}

/// It measures nothing, and nobody would know it if it went on saying that it is there.
#[tokio::test]
async fn an_agent_without_its_database_gives_no_sign_of_life() {
    use sqlx::Connection;
    let central = central(collecting()).await;
    let dir = tempfile::tempdir().unwrap();
    let mut agent = Agent::open(dir.path(), &central.url, "madrid").await;
    let path = dir.path().join("madrid.sqlite");
    let path = path.to_str().unwrap();
    agent.storage = Storage::connect_with_options(path, 50).await.unwrap();
    let forwarder = agent.forwarder();
    forwarder.register().await.unwrap();
    forwarder.heartbeat().await.unwrap();

    let mut other = sqlx::SqliteConnection::connect(path).await.unwrap();
    let hold = sqlx::query("BEGIN IMMEDIATE");
    hold.execute(&mut other).await.unwrap();
    match forwarder.heartbeat().await {
        Err(Failure::Storage(why)) => assert!(why.contains("locked"), "{why}"),
        answer => panic!("{answer:?}"),
    }
}

#[tokio::test]
async fn a_full_outbox_drops_the_oldest_results() {
    let dir = tempfile::tempdir().unwrap();
    let agent = Agent::open(dir.path(), "http://127.0.0.1:9", "madrid").await;
    for i in 0..20 {
        agent.measure(Some(i), Utc::now()).await;
    }
    agent.wrote(20).await;
    let pool = &agent.storage.pool;
    assert_eq!(upstream::trim(pool, 20).await.unwrap(), 0);
    assert_eq!(upstream::trim(pool, 15).await.unwrap(), 5);
    assert_eq!(agent.pending().await, 15);
    let left = upstream::next_batch(pool, 1).await.unwrap();
    let oldest: Value = serde_json::from_str(&left[0].payload).unwrap();
    assert_eq!(oldest["latency_ms"], 5);
    // An empty queue: nothing to count or drop
    upstream::ack(pool, i64::MAX).await.unwrap();
    assert_eq!(agent.pending().await, 0);
    assert_eq!(upstream::trim(pool, 1000).await.unwrap(), 0);
}

fn fixture(name: &str) -> String {
    format!("{}/tests/fixtures/tls/{name}", env!("CARGO_MANIFEST_DIR"))
}

#[tokio::test]
async fn agents_reach_the_central_over_mutual_tls() {
    let tls = TlsConfig {
        enabled: true,
        cert_file: Some(fixture("server.pem")),
        key_file: Some(fixture("server.key")),
        min_version: "1.2".into(),
        require_client_auth: true,
        ca_file: Some(fixture("ca.pem")),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let central = central_on(listener, collecting(), Some(tls)).await;
    let dir = tempfile::tempdir().unwrap();
    let mut agent = Agent::open(dir.path(), &central.url, "madrid").await;
    agent.config.allow_http = false;
    agent.config.timeout_seconds = 5;
    agent.measure(Some(8), Utc::now()).await;
    agent.wrote(1).await;

    // The central's certificate comes from a private CA: refused unless it is configured
    match agent.forwarder().register().await {
        Err(Failure::Unavailable(why)) => assert!(why.contains("certificate"), "{why}"),
        other => panic!("{other:?}"),
    }
    // Without a client certificate the central closes the connection
    agent.config.ca_file = Some(fixture("ca.pem"));
    assert!(matches!(
        agent.forwarder().register().await,
        Err(Failure::Unavailable(_))
    ));
    agent.config.client_cert_file = Some(fixture("client.pem"));
    agent.config.client_key_file = Some(fixture("client.key"));
    let forwarder = agent.forwarder();
    forwarder.register().await.unwrap();
    assert_eq!(forwarder.flush().await.unwrap(), 1);
    assert_eq!(central.stored().await, 1);

    // The certificate is not enough: the token still decides
    agent.token = "token-viewer".into();
    assert!(matches!(
        agent.forwarder().register().await,
        Err(Failure::Refused(403, _))
    ));
    agent.token = "unknown".into();
    assert!(matches!(
        agent.forwarder().register().await,
        Err(Failure::Refused(401, _))
    ));
}

// ---- The binary ------------------------------------------------------------

/// A netwatch process, killed when the test ends. It runs in its own directory, away
/// from any `.env` of the repository.
struct Process(std::process::Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn netwatch(dir: &Path, config: &Config, token: Option<&str>) -> std::process::Command {
    let path = dir.join("config.yaml");
    std::fs::write(&path, yaml_serde::to_string(config).unwrap()).unwrap();
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_netwatch"));
    cmd.arg("--config").arg(&path).current_dir(dir);
    for name in [
        "NETWATCH_STORAGE_PATH",
        "NETWATCH_LISTEN",
        upstream::TOKEN_ENV,
    ] {
        cmd.env_remove(name);
    }
    if let Some(token) = token {
        cmd.env(upstream::TOKEN_ENV, token);
    }
    cmd
}

/// Starts it with its output in `log.txt`.
fn start(dir: &Path, config: &Config, token: Option<&str>) -> Process {
    let log = std::fs::File::create(dir.join("log.txt")).unwrap();
    Process(
        netwatch(dir, config, token)
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap(),
    )
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn listening_on(port: u16) -> Config {
    let mut config = Config::default();
    config.agent.listen = format!("127.0.0.1:{port}");
    config.discovery.monitor_gateways = false;
    config
}

#[tokio::test]
async fn the_binary_registers_and_forwards_what_it_measures() {
    let (central_dir, agent_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let central_port = free_port();
    let target = std::net::TcpListener::bind("127.0.0.1:0").unwrap();

    let mut config = listening_on(free_port());
    config.discovery.interval = 2;
    config.ssrf.allow_loopback = true;
    config.synthetic_checks.interval = Some(1);
    config.synthetic_checks.checks = serde_json::from_value(json!([{
        "id": "local-tcp", "name": "Local TCP", "check_type": "tcp", "target": "127.0.0.1",
        "port": target.local_addr().unwrap().port(), "timeout_ms": 1000, "enabled": true,
    }]))
    .unwrap();
    config.upstream = UpstreamConfig {
        enabled: true,
        url: format!("http://127.0.0.1:{central_port}"),
        allow_http: true,
        agent_id: "agent-1".into(),
        site_id: "lab".into(),
        flush_interval_seconds: 1,
        heartbeat_interval_seconds: 5,
        ..UpstreamConfig::default()
    };
    // The agent starts first: its central is not there yet
    let _agent = start(agent_dir.path(), &config, Some("agent-secret"));
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    let mut config = listening_on(central_port);
    config.discovery.enabled = false;
    config.collector.enabled = true;
    config.auth.enabled = true;
    config.auth.tokens = HashMap::from([
        (
            "agent-secret".to_string(),
            AuthUser::new("agent-1".into(), Role::Agent),
        ),
        (
            "viewer-secret".to_string(),
            AuthUser::new("ana".into(), Role::Viewer),
        ),
    ]);
    let _central = start(central_dir.path(), &config, None);

    let client = reqwest::Client::new();
    let get = |path: &'static str| {
        let request = client
            .get(format!("http://127.0.0.1:{central_port}{path}"))
            .bearer_auth("viewer-secret");
        async move {
            match request.send().await {
                Ok(resp) => resp.json::<Value>().await.unwrap_or(Value::Null),
                Err(_) => Value::Null,
            }
        }
    };
    let mut agent = Value::Null;
    for _ in 0..600 {
        agent = get("/api/v1/agents").await["items"][0].clone();
        if agent["results_received"].as_i64() >= Some(3)
            && agent["topology_nodes"].as_i64() >= Some(1)
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let logs = || {
        [&agent_dir, &central_dir]
            .map(|d| std::fs::read_to_string(d.path().join("log.txt")).unwrap_or_default())
            .join("\n==== central ====\n")
    };
    assert!(agent["results_received"].as_i64() >= Some(3), "{}", logs());
    assert!(agent["topology_nodes"].as_i64() >= Some(1), "{}", logs());
    assert_eq!(agent["agent_id"], "agent-1");
    assert_eq!(agent["status"], "online");
    assert_eq!(agent["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(agent["config_hash"].as_str().unwrap().len(), 64);
    let newest = get("/api/v1/agents/results").await["items"][0].clone();
    assert_eq!(newest["site_id"], "lab");
    assert_eq!(newest["entity_id"], "local-tcp");
    assert_eq!(newest["protocol"], "tcp");
    assert_eq!(newest["success"], true, "{newest}");
    let view = get("/api/v1/sites/compare").await;
    assert_eq!(view["items"][0]["site_id"], "lab", "{view}");
}

#[test]
fn a_binary_that_cannot_do_its_part_does_not_start() {
    type Change = fn(&mut Config);
    let agent = |c: &mut Config| {
        c.upstream.enabled = true;
        c.upstream.url = "https://central.example".into();
        c.upstream.agent_id = "a".into();
        c.upstream.site_id = "s".into();
    };
    let cases: [(Change, &str); 4] = [
        (|_| {}, "NETWATCH_UPSTREAM_TOKEN"),
        (
            |c| c.upstream.url = "http://central.example".into(),
            "must be https",
        ),
        (
            |c| {
                c.upstream.enabled = false;
                c.collector.enabled = true;
                c.auth.enabled = false;
            },
            "collector.enabled requires auth.enabled",
        ),
        (|c| c.collector.max_batch = 5000, "collector.max_batch"),
    ];
    for (change, why) in cases {
        let dir = tempfile::tempdir().unwrap();
        let mut config = listening_on(free_port());
        agent(&mut config);
        change(&mut config);
        let output = netwatch(dir.path(), &config, None).output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "started without: {why}");
        assert!(stderr.contains(why), "{why}: {stderr}");
        // The version of before may have to open it again
        assert!(!dir.path().join(&config.storage.path).exists(), "{why}");
    }
}
