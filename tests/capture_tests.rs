//! Packet captures (Objective 6) end to end: the API, the files, their expiry, the command
//! line and the server when it is stopped. `tests/fixtures/capture/tcpdump.sh` stands in for
//! tcpdump, which needs privileges the tests do not have. Windows has no captures.
#![cfg(unix)]

#[path = "support/process.rs"]
mod process;

use netwatch::api::{router, AppState};
use netwatch::auth::{AuthConfig, AuthState, AuthUser, Role};
use netwatch::capture::{self, CaptureConfig, Captures};
use netwatch::config::Config;
use netwatch::events::{Event, EventBus, EventType};
use netwatch::rate_limit::{RateLimitConfig, RateLimiter};
use netwatch::ssrf::{SsrfConfig, SsrfState};
use netwatch::storage::Storage;
use reqwest::{Method, StatusCode};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs::Permissions;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::sync::broadcast::Receiver;

const SECRET: &[u8] = b"user=alice&password=secret";
/// Ethernet, IPv4 and TCP without options
const HEADERS: usize = 54;

/// A pcap stream with `count` packets that carry `SECRET`.
fn stream(count: usize) -> Vec<u8> {
    let mut packet = vec![0; HEADERS];
    packet[12..14].copy_from_slice(&[8, 0]);
    (packet[14], packet[23]) = (0x45, 6);
    packet[46] = 5 << 4;
    packet.extend(SECRET);
    let mut stream = Vec::new();
    stream.extend(0xa1b2_c3d4_u32.to_le_bytes());
    stream.extend([2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    stream.extend(262_144_u32.to_le_bytes());
    stream.extend(1_u32.to_le_bytes());
    for second in 0..count as u32 {
        let len = (packet.len() as u32).to_le_bytes();
        stream.extend(second.to_le_bytes());
        stream.extend([0; 4]);
        stream.extend(len);
        stream.extend(len);
        stream.extend(&packet);
    }
    stream
}

/// (bytes kept, bytes the packet had) of each packet in a pcap file.
fn packets(file: &[u8]) -> Vec<(usize, usize)> {
    let number = |at: usize| u32::from_le_bytes(file[at..at + 4].try_into().unwrap()) as usize;
    let (mut at, mut found) = (24, Vec::new());
    while at < file.len() {
        found.push((number(at + 8), number(at + 12)));
        at += 16 + number(at + 8);
    }
    assert_eq!(at, file.len(), "the last packet is whole");
    found
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// A folder with the stand-in for tcpdump, which will send `stream`.
fn fake_tcpdump(stream: &[u8]) -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/capture/tcpdump.sh"
    );
    symlink(script, dir.path().join("tcpdump")).unwrap();
    std::fs::write(dir.path().join("stream.pcap"), stream).unwrap();
    dir
}

/// Waits until the stand-in for tcpdump has written its packets, and a bit more for them to be read.
async fn all_written(dir: &Path) {
    for _ in 0..1200 {
        if dir.join("written.txt").exists() {
            return tokio::time::sleep(Duration::from_secs(1)).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("no packets are written");
}

struct Setup {
    url: String,
    storage: Arc<Storage>,
    config: CaptureConfig,
    events: Receiver<Event>,
    dir: TempDir,
}

impl Setup {
    async fn new(stream: &[u8], change: impl FnOnce(&mut CaptureConfig)) -> Self {
        let dir = fake_tcpdump(stream);
        let mut config = CaptureConfig {
            enabled: true,
            interfaces: vec!["eth0".into(), "lo".into()],
            directory: dir.path().join("captures"),
            tcpdump_path: dir.path().join("tcpdump"),
            ..CaptureConfig::default()
        };
        change(&mut config);
        let db = dir.path().join("netwatch.sqlite");
        let storage = Arc::new(Storage::connect(db.to_str().unwrap()).await.unwrap());
        let bus = Arc::new(EventBus::new());
        let events = bus.subscribe();
        let captures = match config.enabled {
            true => Some(
                Captures::open(&config, storage.pool.clone(), bus)
                    .await
                    .unwrap(),
            ),
            false => None,
        };
        let whole = Config {
            capture: config.clone(),
            ..Config::default()
        };
        let url = api(storage.clone(), whole, captures).await;
        Self {
            url,
            storage,
            config,
            events,
            dir,
        }
    }

    async fn call(&self, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        call(&self.url, method, path, Some("admin"), body).await
    }

    async fn get(&self, path: &str) -> (StatusCode, Value) {
        self.call(Method::GET, path, None).await
    }

    async fn start(&self, body: Value) -> (StatusCode, Value) {
        self.call(Method::POST, "/api/v1/captures", Some(body))
            .await
    }

    /// Starts a capture that has to start, and returns the path of its resource.
    async fn started(&self, seconds: u64) -> String {
        let body = json!({"interface": "eth0", "duration_seconds": seconds, "reason": "test"});
        let (status, body) = self.start(body).await;
        assert_eq!(status, 202, "{body}");
        assert_eq!(body["state"], "running");
        format!("/api/v1/captures/{}", body["id"].as_str().unwrap())
    }

    /// The row of a capture once it has ended.
    async fn ended(&self, path: &str) -> Value {
        for _ in 0..1200 {
            let (status, body) = self.get(path).await;
            assert_eq!(status, 200, "{body}");
            if body["state"] != "running" {
                return body;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the capture does not end");
    }

    fn files(&self) -> Vec<PathBuf> {
        let entries = std::fs::read_dir(&self.config.directory).unwrap();
        entries.map(|e| e.unwrap().path()).collect()
    }

    fn note(&self, name: &str) -> String {
        std::fs::read_to_string(self.dir.path().join(name)).unwrap()
    }
}

/// The API with the tokens `admin`, `operator`, `viewer` and `agent`.
async fn api(storage: Arc<Storage>, config: Config, captures: Option<Captures>) -> String {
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
    )
    .with_captures(captures);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router(state)).await });
    url
}

async fn call(
    url: &str,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = reqwest::Client::new().request(method, format!("{url}{path}"));
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    if let Some(body) = body {
        request = request.json(&body);
    }
    let response = request.send().await.unwrap();
    let status = response.status();
    let text = response.text().await.unwrap();
    (status, serde_json::from_str(&text).unwrap_or(json!(text)))
}

#[tokio::test]
async fn a_capture_keeps_the_headers_and_who_asked_for_it() {
    std::env::set_var("CAPTURE_TEST_TOKEN", "do-not-leak");
    let mut setup = Setup::new(&stream(3), |_| {}).await;
    let (status, body) = setup
        .start(json!({
            "interface": "eth0", "duration_seconds": 1, "host": "192.0.2.10", "port": 443,
            "protocol": "tcp", "reason": "  slow web  "
        }))
        .await;
    assert_eq!(status, 202, "{body}");
    let id = body["id"].as_str().unwrap();
    let path = format!("/api/v1/captures/{id}");
    let row = setup.ended(&path).await;
    assert_eq!(row["error"], Value::Null, "{row}");
    assert_eq!(
        (&row["state"], &row["stopped_by"]),
        (&json!("completed"), &json!("duration"))
    );
    assert_eq!(
        (&row["requested_by"], &row["reason"]),
        (&json!("admin"), &json!("slow web"))
    );
    assert_eq!(row["filter"], "tcp and host 192.0.2.10 and port 443");
    assert_eq!(
        (&row["packets"], &row["payload"]),
        (&json!(3), &json!(false))
    );
    let size = 24 + 3 * (16 + HEADERS);
    assert_eq!(row["bytes"], size);
    let at = |name: &str| {
        row[name]
            .as_str()
            .unwrap()
            .parse::<chrono::DateTime<chrono::Utc>>()
    };
    let kept = at("expires_at").unwrap() - at("ended_at").unwrap();
    assert_eq!(kept.num_hours(), 24);

    // tcpdump gets the filter as separate arguments, and none of our secrets
    let args = "-p -n -U -w - -s 256 -i eth0 tcp and host 192.0.2.10 and port 443";
    assert_eq!(setup.note("args.txt").replace('\n', " ").trim(), args);
    assert!(!setup.note("env.txt").contains("do-not-leak"));

    // The file: the headers, how long the packets were, and nobody else can read it
    let files = setup.files();
    assert_eq!(files.len(), 1);
    let file = std::fs::read(&files[0]).unwrap();
    assert_eq!(packets(&file), [(HEADERS, HEADERS + SECRET.len()); 3]);
    assert!(!contains(&file, b"password"));
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        (mode(&files[0]), mode(&setup.config.directory)),
        (0o600, 0o700)
    );

    let response = reqwest::Client::new()
        .get(format!("{}{path}/pcap", setup.url))
        .bearer_auth("admin")
        .send()
        .await
        .unwrap();
    let header = |name: &str| response.headers()[name].to_str().unwrap().to_string();
    assert_eq!(header("content-type"), "application/vnd.tcpdump.pcap");
    assert_eq!(header("content-length"), size.to_string());
    assert!(header("content-disposition").contains("netwatch-eth0-"));
    assert_eq!(header("cache-control"), "no-store");
    assert_eq!(response.bytes().await.unwrap(), file);

    // Viewers read events: they see that there was a capture, not what it looked for
    let event = setup.events.recv().await.unwrap();
    assert_eq!(event.event_type, EventType::PacketCapture);
    assert_eq!(event.entity_id, "eth0");
    let raw = event.evidence.raw.unwrap();
    assert_eq!(
        (&raw["capture_id"], &raw["requested_by"]),
        (&json!(id), &json!("admin"))
    );
    assert!(!raw.to_string().contains("192.0.2.10") && !raw.to_string().contains("slow web"));

    let (_, body) = setup.get("/api/v1/captures").await;
    assert_eq!(
        (&body["enabled"], &body["total"]),
        (&json!(true), &json!(1))
    );
    assert_eq!(body["interfaces"], json!(["eth0", "lo"]));
    assert_eq!(body["items"][0], row);
}

#[tokio::test]
async fn only_administrators_can_use_captures() {
    let setup = Setup::new(&stream(1), |_| {}).await;
    let path = setup.started(60).await;
    let start = json!({"interface": "eth0", "duration_seconds": 1, "reason": "x"});
    for (method, path, body) in [
        (Method::GET, "/api/v1/captures".to_string(), None),
        (Method::POST, "/api/v1/captures".to_string(), Some(start)),
        (Method::GET, path.clone(), None),
        (Method::GET, format!("{path}/pcap"), None),
        (Method::POST, format!("{path}/stop"), None),
        (Method::DELETE, path.clone(), None),
    ] {
        for (token, expected) in [
            (None, 401),
            (Some("viewer"), 403),
            (Some("operator"), 403),
            (Some("agent"), 403),
        ] {
            let (status, _) = call(&setup.url, method.clone(), &path, token, body.clone()).await;
            assert_eq!(status, expected, "{method} {path} {token:?}");
        }
    }
    assert_eq!(setup.get(&path).await.1["state"], "running");
}

#[tokio::test]
async fn what_the_configuration_does_not_allow_is_refused() {
    let setup = Setup::new(&stream(1), |_| {}).await;
    let good = json!({"interface": "eth0", "duration_seconds": 60, "reason": "test"});
    for (expected, change) in [
        (403, json!({"interface": "eth1"})),
        (403, json!({"payload": true})),
        (400, json!({"interface": "-w/tmp/x"})),
        (400, json!({"duration_seconds": 0})),
        (400, json!({"duration_seconds": 61})),
        (400, json!({"max_bytes": 10_485_761})),
        (400, json!({"protocol": "icmp", "port": 53})),
        (400, json!({"reason": " "})),
        (400, json!({"reason": "x".repeat(201)})),
        (422, json!({"reason": null})),
        (422, json!({"host": "router or host 192.0.2.1"})),
        (422, json!({"protocol": "tcp or udp"})),
        (422, json!({"filter": "host 192.0.2.1"})),
    ] {
        let mut body = good.clone();
        body.as_object_mut()
            .unwrap()
            .extend(change.as_object().unwrap().clone());
        assert_eq!(setup.start(body).await.0, expected, "{change}");
    }
    assert_eq!(setup.get("/api/v1/captures").await.1["total"], 0);
    assert!(setup.files().is_empty());

    let off = Setup::new(&stream(1), |c| c.enabled = false).await;
    let (status, body) = off.start(good).await;
    assert_eq!(status, 503, "{body}");
    let (status, body) = off.get("/api/v1/captures").await;
    assert_eq!((status.as_u16(), &body["enabled"]), (200, &json!(false)));
}

#[tokio::test]
async fn one_at_a_time_and_it_can_be_stopped_and_deleted() {
    let setup = Setup::new(&stream(2), |_| {}).await;
    let path = setup.started(60).await;
    let start = json!({"interface": "lo", "duration_seconds": 1, "reason": "test"});
    let (status, body) = setup.start(start).await;
    assert_eq!(status, 409, "{body}");
    for (method, path) in [
        (Method::GET, format!("{path}/pcap")),
        (Method::DELETE, path.clone()),
    ] {
        assert_eq!(setup.call(method, &path, None).await.0, 409);
    }
    // What it has when it is stopped is kept
    all_written(setup.dir.path()).await;
    let (status, row) = setup
        .call(Method::POST, &format!("{path}/stop"), None)
        .await;
    assert_eq!(status, 200, "{row}");
    assert_eq!(
        (&row["state"], &row["stopped_by"]),
        (&json!("completed"), &json!("request"))
    );
    assert_eq!(row["packets"], 2);
    let (status, _) = setup
        .call(Method::POST, &format!("{path}/stop"), None)
        .await;
    assert_eq!(status, 409);

    let (status, row) = setup.call(Method::DELETE, &path, None).await;
    assert_eq!(status, 200, "{row}");
    assert_eq!(
        (&row["state"], &row["deleted_by"]),
        (&json!("deleted"), &json!("admin"))
    );
    assert!(row["deleted_at"].is_string() && setup.files().is_empty());
    for (method, path) in [
        (Method::GET, format!("{path}/pcap")),
        (Method::DELETE, path),
    ] {
        assert_eq!(setup.call(method, &path, None).await.0, 409);
    }
    for id in [
        "0b8ff9a4-6f3c-4d8e-9f0e-3f3a0c1d2e3f",
        "..%2Fnetwatch.sqlite",
    ] {
        let path = format!("/api/v1/captures/{id}");
        assert_eq!(setup.get(&path).await.0, 404);
        assert_eq!(setup.get(&format!("{path}/pcap")).await.0, 404);
        assert_eq!(setup.call(Method::DELETE, &path, None).await.0, 404);
    }
}

#[tokio::test]
async fn it_stops_at_the_size_asked_for() {
    let setup = Setup::new(&stream(100), |_| {}).await;
    let body = json!({
        "interface": "eth0", "duration_seconds": 60, "max_bytes": 2000, "reason": "test"
    });
    let (_, body) = setup.start(body).await;
    let path = format!("/api/v1/captures/{}", body["id"].as_str().unwrap());
    let row = setup.ended(&path).await;
    assert_eq!(row["stopped_by"], "size", "{row}");
    let file = std::fs::read(&setup.files()[0]).unwrap();
    assert_eq!(packets(&file).len(), (2000 - 24) / (16 + HEADERS));
    assert!(file.len() <= 2000);
}

#[tokio::test]
async fn the_payload_needs_the_configuration_and_the_request() {
    let setup = Setup::new(&stream(1), |c| c.allow_payload = true).await;
    let row = setup.ended(&setup.started(1).await).await;
    assert_eq!(row["payload"], false);
    assert!(!contains(
        &std::fs::read(&setup.files()[0]).unwrap(),
        SECRET
    ));

    let body = json!({
        "interface": "eth0", "duration_seconds": 1, "payload": true, "reason": "test"
    });
    let (_, body) = setup.start(body).await;
    let id = body["id"].as_str().unwrap();
    let row = setup.ended(&format!("/api/v1/captures/{id}")).await;
    assert_eq!(row["payload"], true);
    let file = setup.config.directory.join(format!("{id}.pcap"));
    assert!(contains(&std::fs::read(file).unwrap(), SECRET));
    assert!(setup.note("args.txt").contains("262144"));
}

#[tokio::test]
async fn a_failure_is_explained_and_leaves_nothing_behind() {
    let setup = Setup::new(b"this is not a pcap file, whatever it is", |_| {}).await;
    let row = setup.ended(&setup.started(5).await).await;
    assert_eq!(row["state"], "failed");
    assert!(row["error"].as_str().unwrap().contains("not a pcap stream"));

    let error = "tcpdump: eth0: You don't have permission to capture on that device\n";
    std::fs::write(setup.dir.path().join("error.txt"), error).unwrap();
    let path = setup.started(5).await;
    let row = setup.ended(&path).await;
    let expected = "tcpdump: eth0: You don't have permission to capture on that device";
    assert_eq!(
        (&row["state"], &row["error"]),
        (&json!("failed"), &json!(expected))
    );
    let (status, _) = setup.get(&format!("{path}/pcap")).await;
    assert_eq!(status, 409);

    std::fs::remove_file(setup.dir.path().join("tcpdump")).unwrap();
    let row = setup.ended(&setup.started(5).await).await;
    assert!(
        row["error"].as_str().unwrap().contains("No such file"),
        "{row}"
    );
    assert!(setup.files().is_empty());
}

#[tokio::test]
async fn files_expire_and_their_number_is_limited() {
    let setup = Setup::new(&stream(1), |c| c.max_files = 1).await;
    let error = setup.dir.path().join("error.txt");
    std::fs::write(&error, "tcpdump: no\n").unwrap();
    let failed = setup.started(1).await;
    setup.ended(&failed).await;
    std::fs::remove_file(error).unwrap();
    let path = setup.started(1).await;
    setup.ended(&path).await;
    let start = json!({"interface": "eth0", "duration_seconds": 1, "reason": "test"});
    let (status, body) = setup.start(start).await;
    assert_eq!(status, 409, "{body}");

    // Files of ours that no row will delete, and one that is not ours
    let directory = &setup.config.directory;
    let now = chrono::Utc::now();
    let file = |id: &str, age: Duration| {
        let path = directory.join(format!("{id}.pcap"));
        let file = std::fs::File::create(&path).unwrap();
        file.set_modified(std::time::SystemTime::now() - age)
            .unwrap();
        path
    };
    let two_days = Duration::from_secs(48 * 3600);
    let unknown = file("0b8ff9a4-6f3c-4d8e-9f0e-3f3a0c1d2e3f", two_days);
    let recent = file("1b8ff9a4-6f3c-4d8e-9f0e-3f3a0c1d2e3f", Duration::ZERO);
    let failed = file(failed.rsplit('/').next().unwrap(), two_days);
    let other = file("evidence", two_days);

    let pool = &setup.storage.pool;
    capture::expire(&setup.config, pool, now).await.unwrap();
    assert!(!unknown.exists() && !failed.exists() && recent.exists() && other.exists());
    assert_eq!(setup.get(&path).await.1["state"], "completed");

    // Turning captures off does not keep the files there are, and touches no other
    let later = now + chrono::Duration::hours(25);
    let off = CaptureConfig {
        enabled: false,
        ..setup.config.clone()
    };
    capture::expire(&off, pool, later).await.unwrap();
    let (_, row) = setup.get(&path).await;
    assert_eq!(row["state"], "deleted");
    assert_eq!(row["deleted_by"], "retention");
    assert_eq!(setup.files().len(), 2);
    capture::expire(&setup.config, pool, later).await.unwrap();
    assert_eq!(setup.files(), [other]);

    // There is room again, and the rows go with the old events
    assert_eq!(capture::prune(pool, now, 90).await.unwrap(), 0);
    let later = now + chrono::Duration::days(91);
    assert_eq!(capture::prune(pool, later, 90).await.unwrap(), 2);
    setup.started(1).await;
}

#[tokio::test]
async fn a_restart_tidies_up() {
    let setup = Setup::new(&stream(1), |_| {}).await;
    let path = setup.started(60).await;
    let id = path.rsplit('/').next().unwrap();
    // The process dies: the row says running and the file is half written
    let open = || {
        let bus = Arc::new(EventBus::new());
        Captures::open(&setup.config, setup.storage.pool.clone(), bus)
    };
    let part = setup.config.directory.join(format!("{id}.pcap.part"));
    assert!(part.exists());
    open().await.unwrap();
    assert!(!part.exists());
    let (_, row) = setup.get(&path).await;
    assert_eq!(row["state"], "failed");
    assert_eq!(row["error"], "netwatch stopped during the capture");

    // A directory others can read is not used
    let shared = std::fs::Permissions::from_mode(0o755);
    std::fs::set_permissions(&setup.config.directory, shared).unwrap();
    let error = open().await.err().unwrap().to_string();
    assert!(error.contains("must be private"), "{error}");
}

// ---- The binary ------------------------------------------------------------

/// The one it is in is like any other: it may be where the database goes.
#[test]
fn only_the_folder_of_the_captures_is_private() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    let mode = |name: &str| std::fs::metadata(path(name)).unwrap().permissions().mode() & 0o777;
    let set = |mode| std::fs::set_permissions(path("data/captures"), Permissions::from_mode(mode));
    std::fs::create_dir(path("another")).unwrap();
    // It is there from the second time on
    for _ in 0..2 {
        capture::private_directory(&path("data/captures")).unwrap();
        assert_eq!(mode("data/captures"), 0o700);
        assert_eq!(mode("data"), mode("another"));
    }

    // Somebody else's, unless root asks
    set(0o000).unwrap();
    if std::fs::read_dir(path("data/captures")).is_err() {
        let refused = capture::private_directory(&path("data/captures")).unwrap_err();
        let refused = refused.to_string();
        assert!(
            refused.starts_with("cannot read capture.directory"),
            "{refused}"
        );
    }
    set(0o700).unwrap();
}

fn netwatch(dir: &Path, config: &Config, args: &[&str]) -> std::process::Command {
    let path = dir.join("config.yaml");
    std::fs::write(&path, yaml_serde::to_string(config).unwrap()).unwrap();
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_netwatch"));
    command
        .arg("--config")
        .arg(path)
        .args(args)
        .current_dir(dir)
        .env_remove("NETWATCH_STORAGE_PATH")
        .env_remove("NETWATCH_LISTEN");
    command
}

#[test]
fn the_command_writes_a_file_and_never_over_another() {
    let dir = fake_tcpdump(&stream(4));
    let mut config = Config::default();
    config.capture.tcpdump_path = dir.path().join("tcpdump");
    let run = |args: &[&str]| {
        let base = ["capture", "--interface", "eth0", "--output", "out.pcap"];
        netwatch(dir.path(), &config, &[&base, args].concat())
            .output()
            .unwrap()
    };
    let output = run(&["--seconds", "1", "--protocol", "udp", "--port", "53"]);
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{error}");
    let body: Value = serde_json::from_slice(&output.stdout).unwrap();
    let size = 24 + 4 * (16 + HEADERS);
    let expected = json!({
        "packets": 4, "bytes": size, "stopped_by": "duration", "output": "out.pcap",
        "payload": false
    });
    assert_eq!(body, expected);
    let args = std::fs::read_to_string(dir.path().join("args.txt")).unwrap();
    assert!(args.ends_with("udp\nand\nport\n53\n"), "{args}");
    let file = std::fs::read(dir.path().join("out.pcap")).unwrap();
    assert!(file.len() == size && !contains(&file, SECRET));

    let output = run(&["--seconds", "1", "--payload"]);
    assert!(!output.status.success());
    assert_eq!(std::fs::read(dir.path().join("out.pcap")).unwrap(), file);

    std::fs::remove_file(dir.path().join("out.pcap")).unwrap();
    std::fs::write(dir.path().join("error.txt"), "tcpdump: no permission\n").unwrap();
    for (args, message) in [
        (["--seconds", "1"], "no permission"),
        (["--seconds", "601"], "1 to 600 seconds"),
    ] {
        let output = run(&args);
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success() && error.contains(message),
            "{error}"
        );
        assert!(!dir.path().join("out.pcap").exists());
    }
}

struct Process(std::process::Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn a_server_that_is_stopped_keeps_the_capture() {
    let dir = fake_tcpdump(&stream(5));
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let mut config = Config::default();
    config.agent.listen = format!("127.0.0.1:{port}");
    config.discovery.monitor_gateways = false;
    config.capture = CaptureConfig {
        enabled: true,
        interfaces: vec!["eth0".into()],
        directory: "captures".into(),
        tcpdump_path: dir.path().join("tcpdump"),
        ..CaptureConfig::default()
    };
    // Whoever can call the API could capture
    config.auth.enabled = false;
    let output = netwatch(dir.path(), &config, &[]).output().unwrap();
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success() && error.contains("auth.enabled"),
        "{error}"
    );

    config.auth.enabled = true;
    let admin = AuthUser::new("root".into(), Role::Administrator);
    config.auth.tokens.insert("admin".into(), admin);
    let log = std::fs::File::create(dir.path().join("log.txt")).unwrap();
    let mut process = Process(process::spawn(
        netwatch(dir.path(), &config, &[])
            .stdout(log.try_clone().unwrap())
            .stderr(log),
    ));
    let url = format!("http://127.0.0.1:{port}");
    for _ in 0..1200 {
        if reqwest::get(format!("{url}/health")).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let body = json!({"interface": "eth0", "duration_seconds": 60, "reason": "test"});
    let start = call(
        &url,
        Method::POST,
        "/api/v1/captures",
        Some("admin"),
        Some(body),
    );
    let (status, body) = start.await;
    assert_eq!(status, 202, "{body}");
    all_written(dir.path()).await;
    process::stop(&process.0);
    let status = process.0.wait().unwrap();
    let log = std::fs::read_to_string(dir.path().join("log.txt")).unwrap();
    assert!(status.success(), "{log}");

    let db = dir.path().join("netwatch.sqlite");
    let storage = Storage::connect(db.to_str().unwrap()).await.unwrap();
    let (rows, _) = capture::list(&storage.pool, 10, 0).await.unwrap();
    assert_eq!(rows[0].state, "completed", "{log}");
    assert_eq!(rows[0].stopped_by.as_deref(), Some("shutdown"));
    assert_eq!(
        (rows[0].packets, rows[0].requested_by.as_str()),
        (5, "root")
    );
    let file = dir.path().join(format!("captures/{}.pcap", rows[0].id));
    assert_eq!(packets(&std::fs::read(file).unwrap()).len(), 5);
    let events: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM events_v2 WHERE event_type = 'packet_capture'")
            .fetch_one(&storage.pool)
            .await
            .unwrap();
    assert_eq!(events, 1, "{log}");
}
