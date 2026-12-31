//! What somebody asks to check: it does not wait for its turn, and it is a check like any other.

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use netwatch::api::{check_now_handler, router, AppState};
use netwatch::auth::{AuthConfig, AuthState, AuthUser, Role};
use netwatch::check_now::CheckNow;
use netwatch::check_recorder::{CheckOutcome, CheckRecorder};
use netwatch::config::{Config, SyntheticCheck};
use netwatch::events::{CheckEvidence, EntityType, EventBus};
use netwatch::incidents::{IncidentEngine, IncidentState, IncidentStore};
use netwatch::monitoring_jobs::register_monitoring_jobs;
use netwatch::rate_limit::{RateLimitConfig, RateLimiter};
use netwatch::scheduler::{Job, Scheduler};
use netwatch::snmp::SnmpTarget;
use netwatch::ssrf::{SsrfConfig, SsrfPolicy, SsrfState};
use netwatch::storage::{CheckResultWriter, Storage};
use netwatch::unwatched::Checked;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{watch, Notify};

const HOUR: Duration = Duration::from_secs(3600);

struct Lab {
    _dir: tempfile::TempDir,
    storage: Arc<Storage>,
    bus: Arc<EventBus>,
    recorder: Arc<CheckRecorder>,
    results: tokio::sync::mpsc::Sender<netwatch::storage::CheckResultMessage>,
    config: Config,
}

impl Lab {
    /// Nothing is checked again in an hour, and one check is enough to say how something is.
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.sqlite");
        let storage = Arc::new(Storage::connect(path.to_str().unwrap()).await.unwrap());
        let mut config = Config::default();
        config.synthetic_checks.interval = Some(HOUR.as_secs());
        config.scheduler.consecutive_failures_threshold = Some(1);
        config.scheduler.consecutive_successes_threshold = Some(1);
        config.discovery.enabled = false;
        let bus = Arc::new(EventBus::new());
        let (writer, results) = CheckResultWriter::new(storage.pool.clone(), 100);
        tokio::spawn(writer.run());
        let recorder = CheckRecorder::new((&config.scheduler).into(), results.clone(), bus.clone());
        Self {
            _dir: dir,
            storage,
            bus,
            recorder: Arc::new(recorder),
            results,
            config,
        }
    }

    fn state(&self, scheduler: &Scheduler, checked: Checked, auth: AuthConfig) -> AppState {
        let limits = RateLimitConfig {
            enabled: false,
            ..RateLimitConfig::default()
        };
        let checks = CheckNow::new(
            scheduler.on_request(),
            checked,
            self.results.clone(),
            self.storage.pool.clone(),
        );
        AppState::new(
            self.storage.clone(),
            Arc::new(SsrfState::new(SsrfConfig::default()).unwrap()),
            Arc::new(AuthState::new(auth)),
            Arc::new(RateLimiter::new(limits)),
            Arc::new(self.config.clone()),
        )
        .with_check_now(checks)
    }

    /// The results that there are, the newest first, when there are as many as these.
    async fn stored(&self, at_least: usize) -> Vec<(String, bool)> {
        let sql = "SELECT id, success FROM check_results ORDER BY observed_at DESC";
        for _ in 0..600 {
            let all = sqlx::query_as(sql).fetch_all(&self.storage.pool);
            let all = all.await.unwrap();
            if all.len() >= at_least {
                return all;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("there are not {at_least} results");
    }

    /// A job every hour. Its first `times` runs find something of `id`: the n-th, that it answers in
    /// n ms.
    fn job(&self, name: &str, id: &str, protocol: &str, times: u64) -> Job {
        let (recorder, runs) = (self.recorder.clone(), Arc::new(AtomicU64::new(0)));
        let (id, protocol) = (id.to_string(), protocol.to_string());
        let kind = match protocol.as_str() {
            "icmp" => EntityType::Gateway,
            "snmp" => EntityType::Device,
            _ => EntityType::Service,
        };
        Job {
            name: name.to_string(),
            interval: HOUR,
            task: Arc::new(move || {
                let (recorder, id, kind) = (recorder.clone(), id.clone(), kind.clone());
                let run = runs.fetch_add(1, Ordering::SeqCst) + 1;
                let evidence = CheckEvidence {
                    target: "192.0.2.1".to_string(),
                    protocol: protocol.clone(),
                    success: true,
                    latency_ms: Some(run.into()),
                    error: None,
                };
                Box::pin(async move {
                    let outcome = CheckOutcome::new(evidence, chrono::Utc::now());
                    if run <= times {
                        recorder.record(&id, &kind, outcome).await;
                    }
                    Ok(())
                })
            }),
        }
    }
}

fn nobody_is_asked() -> AuthConfig {
    AuthConfig {
        enabled: false,
        ..AuthConfig::default()
    }
}

fn request(entity_id: &str) -> Json<netwatch::api::CheckNowRequest> {
    Json(serde_json::from_value(json!({ "entity_id": entity_id })).unwrap())
}

#[tokio::test]
async fn whoever_has_repaired_something_sees_at_once_that_it_works() {
    let repaired = Arc::new(AtomicBool::new(false));
    let works = repaired.clone();
    let answer = move || async move {
        match works.load(Ordering::SeqCst) {
            true => StatusCode::OK,
            false => StatusCode::SERVICE_UNAVAILABLE,
        }
    };
    let web = axum::Router::new().route("/", axum::routing::get(answer));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move { axum::serve(listener, web).await.unwrap() });

    let mut lab = Lab::new().await;
    lab.config.synthetic_checks.checks = vec![SyntheticCheck {
        id: "web".to_string(),
        name: "Web".to_string(),
        target: address,
        expected_status: Some(200),
        enabled: true,
        ..Default::default()
    }];
    let policy = SsrfPolicy::new(SsrfConfig {
        allow_loopback: true,
        ..SsrfConfig::default()
    });
    let mut scheduler = Scheduler::new(1);
    let gateways = register_monitoring_jobs(
        &mut scheduler,
        lab.storage.clone(),
        lab.bus.clone(),
        lab.results.clone(),
        &lab.config,
        Arc::new(policy.unwrap()),
    )
    .await
    .unwrap();
    let store = Arc::new(IncidentStore::new(lab.storage.pool.clone()));
    let mut events = lab.bus.subscribe();
    let mut engine = IncidentEngine::new(store.clone(), lab.bus.subscribe(), 0);

    let of = |name: &str, role| (format!("token-{name}"), AuthUser::new(name.into(), role));
    let auth = AuthConfig {
        enabled: true,
        tokens: [of("ana", Role::Viewer), of("ben", Role::Operator)].into(),
        ..AuthConfig::default()
    };
    let checked = Checked::new(&lab.config, &scheduler.job_names(), gateways);
    let state = lab.state(&scheduler, checked, auth);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router(state)).await.unwrap() });
    tokio::spawn(async move { scheduler.run().await });

    let ask = async |who: &str, id: &str| {
        let ask = reqwest::Client::new().post(format!("{api}/api/v1/checks/run"));
        let ask = ask.bearer_auth(format!("token-{who}"));
        let answer = ask.json(&json!({ "entity_id": id })).send().await.unwrap();
        let status = answer.status().as_u16();
        (status, answer.json::<Value>().await.unwrap())
    };
    let mut incident = async || {
        while let Ok(event) = events.try_recv() {
            engine.process_event(event).await.unwrap();
        }
        let all = store.list_all(10, 0).await.unwrap();
        assert_eq!(all.len(), 1);
        all[0].state.clone()
    };

    // The one of the start finds it down
    lab.stored(1).await;
    let (status, body) = ask("ben", "web").await;
    assert_eq!((status, &body["finished"]), (200, &json!(true)), "{body}");
    let [found] = &body["results"].as_array().unwrap()[..] else {
        panic!("{body}");
    };
    assert_eq!(found["success"], false);
    assert!(found["error"].as_str().unwrap().contains("503"), "{found}");
    assert_eq!(incident().await, IncidentState::Open);

    repaired.store(true, Ordering::SeqCst);
    let (_, body) = ask("ben", "web").await;
    let found = &body["results"][0];
    assert_eq!(
        (&found["success"], &found["protocol"]),
        (&json!(true), &json!("http"))
    );
    assert_eq!(incident().await, IncidentState::Resolved);
    // It is stored by the time that it is told, after the one of the start and that of before
    let stored = lab.stored(3).await;
    assert_eq!(found["id"], stored[0].0.as_str());
    let went_well: Vec<bool> = stored.into_iter().map(|(_, success)| success).collect();
    assert_eq!(went_well, [true, false, false]);

    let (status, body) = ask("ben", "mail").await;
    assert_eq!(
        (status, &body["error"]),
        (404, &json!("Nothing here checks that entity"))
    );
    assert_eq!(ask("ana", "web").await.0, 403);
    assert_eq!(ask("eve", "web").await.0, 401);
}

#[tokio::test]
async fn all_that_checks_an_entity_is_run() {
    let mut lab = Lab::new().await;
    // A device that answers to SNMP can have the id of a check
    lab.config.synthetic_checks.checks = vec![SyntheticCheck {
        id: "sw-1".to_string(),
        enabled: true,
        ..Default::default()
    }];
    let target =
        json!({ "id": "sw-1", "address": "192.0.2.1", "version": "v2c", "community": "x" });
    let target: SnmpTarget = serde_json::from_value(target).unwrap();
    lab.config.snmp.targets = vec![target];
    let mut scheduler = Scheduler::new(4);
    for job in [
        lab.job("synthetic_check_sw-1", "sw-1", "http", u64::MAX),
        lab.job("snmp_poll_sw-1", "sw-1", "snmp", u64::MAX),
        lab.job("other", "other", "http", u64::MAX),
        // Only the first time, like the silence of a gateway that has never answered a ping
        lab.job("gateway_checks", "gateway-192.0.2.9", "icmp", 1),
    ] {
        scheduler.add_job(job);
    }
    let (_, gateways) = watch::channel(["gateway-192.0.2.9".to_string()].into());
    let checked = Checked::new(&lab.config, &scheduler.job_names(), Some(gateways));
    let state = lab.state(&scheduler, checked, nobody_is_asked());
    tokio::spawn(async move { scheduler.run().await });

    let ask = async |id: &str| {
        let (status, Json(body)) = check_now_handler(State(state.clone()), None, request(id))
            .await
            .map_err(|(status, _)| status)?;
        assert_eq!((status, &body["finished"]), (StatusCode::OK, &json!(true)));
        let results = body["results"].as_array().unwrap();
        let text = |value: &Value| value.as_str().unwrap().to_string();
        let mut found: Vec<_> = results
            .iter()
            .map(|r| (text(&r["protocol"]), r["latency_ms"].as_u64().unwrap()))
            .collect();
        found.sort();
        Ok::<_, StatusCode>(found)
    };
    let of = |http, snmp| vec![("http".to_string(), http), ("snmp".to_string(), snmp)];
    // Those of the start
    lab.stored(4).await;
    assert_eq!(ask("sw-1").await.unwrap(), of(2, 2));
    assert_eq!(ask("sw-1").await.unwrap(), of(3, 3));
    assert_eq!(ask("gateway-192.0.2.9").await.unwrap(), []);
    assert_eq!(ask("other").await.unwrap_err(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_check_that_could_not_look_says_so_and_not_what_the_one_before_found() {
    let mut lab = Lab::new().await;
    lab.config.synthetic_checks.checks = vec![SyntheticCheck {
        id: "web".to_string(),
        enabled: true,
        ..Default::default()
    }];
    // Its first run ends when it is told to, and the second one gets to nothing
    let work = lab.job("synthetic_check_web", "web", "http", u64::MAX);
    let (gate, runs) = (Arc::new(Notify::new()), Arc::new(AtomicU64::new(0)));
    let (open, begun) = (gate.clone(), runs.clone());
    let mut scheduler = Scheduler::new(4);
    scheduler.add_job(Job {
        task: Arc::new(move || {
            let run = begun.fetch_add(1, Ordering::SeqCst);
            let (open, look) = (open.clone(), work.task.clone());
            Box::pin(async move {
                match run {
                    0 => open.notified().await,
                    1 => anyhow::bail!("the database is locked"),
                    _ => (),
                }
                look().await
            })
        }),
        name: "synthetic_check_web".to_string(),
        interval: HOUR,
    });
    let checked = Checked::new(&lab.config, &scheduler.job_names(), None);
    let state = lab.state(&scheduler, checked, nobody_is_asked());
    tokio::spawn(async move { scheduler.run().await });
    while runs.load(Ordering::SeqCst) == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // What the first one finds is later than the request, and may be of before the repair
    let ask = || check_now_handler(State(state.clone()), None, request("web"));
    let opens = async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        gate.notify_one();
    };
    let (Err((status, Json(error))), ()) = tokio::join!(ask(), opens) else {
        panic!("it has not looked");
    };
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(error.error, "It could not be checked: the log says why");
    assert_eq!(lab.stored(1).await.len(), 1);
    let Ok((status, Json(body))) = ask().await else {
        panic!("this one has");
    };
    assert_eq!((status, &body["finished"]), (StatusCode::OK, &json!(true)));
    assert_eq!(body["results"][0]["latency_ms"], 2);
}

#[tokio::test]
async fn a_check_that_takes_long_does_not_keep_whoever_asks_waiting() {
    let mut lab = Lab::new().await;
    lab.config.synthetic_checks.checks = vec![SyntheticCheck {
        id: "web".to_string(),
        enabled: true,
        ..Default::default()
    }];
    let mut scheduler = Scheduler::new(4);
    scheduler.add_job(lab.job("synthetic_check_web", "web", "http", u64::MAX));
    let checked = Checked::new(&lab.config, &scheduler.job_names(), None);
    let state = lab.state(&scheduler, checked, nobody_is_asked());

    // Nobody runs the jobs
    tokio::time::pause();
    let since = tokio::time::Instant::now();
    let answer = check_now_handler(State(state), None, request("web")).await;
    let Ok((status, Json(body))) = answer else {
        panic!("it is not an error");
    };
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(
        body,
        json!({ "entity_id": "web", "finished": false, "results": [] })
    );
    // The page gives up after 15
    assert!(since.elapsed() < Duration::from_secs(15));
}
