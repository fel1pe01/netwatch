use assert_cmd::Command;
use predicates::prelude::*;
use serde_json::Value;
use std::net::TcpListener as StdTcpListener;

fn netwatch_bin() -> Command {
    Command::cargo_bin("netwatch").unwrap()
}

#[test]
fn cli_monitor_ping_success() {
    let mut cmd = netwatch_bin();
    cmd.args(["monitor", "ping", "127.0.0.1"])
        .assert()
        .success()
        .stdout(predicate::str::contains("protocol"))
        .stdout(predicate::str::contains("icmp"));

    let output = cmd.output().unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let json: Value = serde_json::from_str(&stdout).unwrap();

    assert_eq!(json["protocol"], "icmp");
    assert_eq!(json["target"], "127.0.0.1");
    assert!(json["success"].as_bool().unwrap_or(false));
    assert!(json["latency_ms"].is_number());
    assert_eq!(json["evidence"], "icmp");
    assert_eq!(json["timeout_ms"], 2000);
}

#[test]
fn cli_monitor_tcp_success() {
    let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(500));
        let _ = listener.accept();
    });

    let mut cmd = netwatch_bin();
    cmd.args(["monitor", "tcp", "127.0.0.1", &port.to_string()])
        .assert()
        .success()
        .stdout(predicate::str::contains("protocol"))
        .stdout(predicate::str::contains("tcp"));

    let output = cmd.output().unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let json: Value = serde_json::from_str(&stdout).unwrap();

    assert_eq!(json["protocol"], "tcp");
    assert_eq!(json["target"], format!("127.0.0.1:{}", port));
    assert!(json["success"].as_bool().unwrap_or(false));
    assert!(json["latency_ms"].is_number());
    assert_eq!(json["evidence"], "tcp_probe");
    assert_eq!(json["timeout_ms"], 2000);
}

#[test]
fn cli_monitor_tcp_failure() {
    let mut cmd = netwatch_bin();
    cmd.args(["monitor", "tcp", "127.0.0.1", "54321"])
        .assert()
        .success();

    let output = cmd.output().unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let json: Value = serde_json::from_str(&stdout).unwrap();

    assert_eq!(json["protocol"], "tcp");
    assert_eq!(json["target"], "127.0.0.1:54321");
    assert_eq!(json["success"], false);
    assert!(json["latency_ms"].is_null());
    assert!(json["error"].is_string());
    assert_eq!(json["evidence"], "tcp_probe");
    assert_eq!(json["timeout_ms"], 2000);
}

#[test]
fn cli_discover_local() {
    let mut cmd = netwatch_bin();
    cmd.args(["discover", "local"])
        .assert()
        .success()
        .stdout(predicates::str::contains("Discovered"))
        .stdout(predicates::str::contains("interfaces"))
        .stdout(predicates::str::contains("routes"));

    let output = cmd.output().unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();

    assert!(stdout.contains("name:"));
    assert!(stdout.contains("state:"));
    assert!(stdout.contains("ip4:"));
    assert!(stdout.contains("dest:"));
    assert!(stdout.contains("via:"));
    assert!(stdout.contains("dev:"));
}

#[test]
fn cli_help() {
    let mut cmd = netwatch_bin();
    cmd.arg("--help")
        .assert()
        .success()
        .stdout(predicates::str::contains(
            "Netwatch network monitoring tool",
        ));

    let mut cmd = netwatch_bin();
    cmd.args(["monitor", "--help"])
        .assert()
        .success()
        .stdout(predicates::str::contains("monitor"));

    let mut cmd = netwatch_bin();
    cmd.args(["discover", "--help"])
        .assert()
        .success()
        .stdout(predicates::str::contains("discover"));
}

#[test]
fn cli_version() {
    let mut cmd = netwatch_bin();
    cmd.arg("--version")
        .assert()
        .success()
        .stdout(predicates::str::contains("netwatch"));
}

/// `TELEGRAM_API_BASE_URL` overrides `telegram.api_base_url` and is validated at
/// startup like the YAML value.
#[test]
fn cli_serve_refuses_an_invalid_telegram_api_base_url() {
    let work = tempfile::tempdir().unwrap();
    let db = work.path().join("db.sqlite");
    let config = config_with_storage(work.path(), &db);
    let mut cmd = netwatch_bin();
    cmd.arg("--config")
        .arg(&config)
        .current_dir(work.path())
        .env("NETWATCH_LISTEN", "127.0.0.1:0")
        .env("TELEGRAM_API_BASE_URL", "ftp://bots.example.com")
        .timeout(std::time::Duration::from_secs(20))
        .assert()
        .failure()
        .stderr(predicates::str::contains("telegram.api_base_url"));
}

/// A trap listener that cannot bind stops the startup instead of running without it.
#[test]
fn cli_serve_refuses_to_start_when_the_trap_port_is_taken() {
    let taken = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let work = tempfile::tempdir().unwrap();
    let db = work.path().join("db.sqlite");
    let config = config_with_storage(work.path(), &db);
    let yaml = std::fs::read_to_string(&config).unwrap();
    let enabled = yaml.replacen(
        "  traps:\n    enabled: false\n    listen: \"127.0.0.1:1162\"",
        &format!("  traps:\n    enabled: true\n    listen: \"127.0.0.1:{port}\""),
        1,
    );
    assert_ne!(
        enabled, yaml,
        "snmp.traps anchor not found in config.example.yaml"
    );
    let enabled = enabled.replacen(
        "    communities: []",
        "    communities: [\"${TEST_TRAP_COMMUNITY}\"]",
        1,
    );
    std::fs::write(&config, enabled).unwrap();
    let mut cmd = netwatch_bin();
    cmd.arg("--config")
        .arg(&config)
        .current_dir(work.path())
        .env("NETWATCH_LISTEN", "127.0.0.1:0")
        .env("TEST_TRAP_COMMUNITY", "cli-trap-community")
        .timeout(std::time::Duration::from_secs(20))
        .assert()
        .failure()
        .stderr(predicates::str::contains(
            "Failed to start the SNMP trap receiver",
        ))
        .stderr(predicates::str::contains("cli-trap-community").not());
    drop(taken);
}

/// `config.example.yaml` with `tls` pointing at the test PKI (`tests/fixtures/tls`).
fn example_config_with_tls(cert: &str) -> String {
    let example =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/config.example.yaml"))
            .unwrap();
    let fixtures = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/tls");
    let config = example.replacen(
        "tls:\n  enabled: false\n  cert_file: \"/data/certs/server.pem\"\n  key_file: \"/data/certs/server.key\"",
        &format!(
            "tls:\n  enabled: true\n  cert_file: \"{fixtures}/{cert}\"\n  key_file: \"{fixtures}/server.key\""
        ),
        1,
    );
    assert_ne!(
        config, example,
        "tls anchor not found in config.example.yaml"
    );
    config
}

/// With `tls.enabled` the binary serves HTTPS on the same listener (and nothing
/// over plain HTTP). Before, it refused to start.
#[test]
fn cli_serve_https_when_tls_is_enabled() {
    use std::io::{Read, Write};
    use std::time::{Duration, Instant};

    let work = tempfile::tempdir().unwrap();
    let config = work.path().join("netwatch.yaml");
    std::fs::write(&config, example_config_with_tls("server.pem")).unwrap();
    let port = StdTcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_netwatch"))
        .arg("--config")
        .arg(&config)
        .current_dir(work.path())
        .env("NETWATCH_LISTEN", format!("127.0.0.1:{port}"))
        .env("NETWATCH_STORAGE_PATH", work.path().join("db.sqlite"))
        .env("NETWATCH_LOG_LEVEL", "warn")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();

    let ca = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/tls/ca.pem"
    ))
    .unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let _guard = rt.enter();
    let client = reqwest::Client::builder()
        .tls_certs_only([reqwest::Certificate::from_pem(&ca).unwrap()])
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let url = format!("https://localhost:{port}/health");
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut status = None;
    while Instant::now() < deadline {
        if let Some(exit) = child.try_wait().unwrap() {
            panic!("netwatch exited early with {exit}");
        }
        if let Ok(resp) = rt.block_on(client.get(&url).send()) {
            status = Some(resp.status());
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }

    // Plain HTTP on the TLS port: no HTTP answer
    let mut plain = String::new();
    if let Ok(mut stream) = std::net::TcpStream::connect(("127.0.0.1", port)) {
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let _ = stream
            .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        let _ = stream.read_to_string(&mut plain);
    }
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(status, Some(reqwest::StatusCode::OK), "no HTTPS answer");
    assert!(!plain.contains("200 OK"), "plain HTTP answered: {plain}");
}

/// A TLS certificate that cannot be loaded stops the startup: no fallback to HTTP.
#[test]
fn cli_serve_refuses_tls_without_a_readable_certificate() {
    let work = tempfile::tempdir().unwrap();
    let path = work.path().join("netwatch.yaml");
    std::fs::write(&path, example_config_with_tls("missing.pem")).unwrap();
    let mut cmd = netwatch_bin();
    cmd.arg("--config")
        .arg(&path)
        .current_dir(work.path())
        .env("NETWATCH_LISTEN", "127.0.0.1:0")
        .env("NETWATCH_STORAGE_PATH", work.path().join("db.sqlite"))
        .timeout(std::time::Duration::from_secs(20))
        .assert()
        .failure()
        .stderr(predicates::str::contains(
            "Failed to load TLS configuration",
        ));
}

/// Regression: migrations are embedded in the binary. Before, they were read
/// from `./migrations`; in Docker a stale copy in the `/data` volume made the
/// server crash-loop with "no such table: check_results" after an upgrade.
#[test]
fn cli_serve_works_without_migrations_dir_in_cwd() {
    use std::io::{Read, Write};
    use std::time::{Duration, Instant};

    let work = tempfile::tempdir().unwrap();
    let config = work.path().join("netwatch.yaml");
    std::fs::copy(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("config.example.yaml"),
        &config,
    )
    .unwrap();
    // Stale migrations dir like the old Docker volume had: must be ignored.
    std::fs::create_dir(work.path().join("migrations")).unwrap();
    std::fs::copy(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("migrations/20231006000000_initial.sql"),
        work.path().join("migrations/20231006000000_initial.sql"),
    )
    .unwrap();

    let port = StdTcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_netwatch"))
        .arg("--config")
        .arg(&config)
        .current_dir(work.path())
        .env("NETWATCH_LISTEN", format!("127.0.0.1:{port}"))
        .env("NETWATCH_STORAGE_PATH", work.path().join("db.sqlite"))
        .env("NETWATCH_LOG_LEVEL", "warn")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(20);
    let mut body = String::new();
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("netwatch exited early with {status}");
        }
        if let Ok(mut stream) = std::net::TcpStream::connect(("127.0.0.1", port)) {
            stream
                .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .unwrap();
            body.clear();
            let _ = stream.read_to_string(&mut body);
            if body.contains("200 OK") {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let _ = child.kill();
    let _ = child.wait();
    assert!(body.contains("200 OK"), "no healthy response: {body}");

    // Every embedded migration was applied (check_results comes after the
    // initial migration, so the stale ./migrations dir was not used).
    let db = has_check_results_table(&work.path().join("db.sqlite"));
    assert!(db, "check_results table missing");
}

fn has_check_results_table(path: &std::path::Path) -> bool {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
            .await
            .unwrap();
        let row: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='check_results'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        row.0 == 1
    })
}

/// A token written as "${VAR}" whose variable is empty must stop startup
/// instead of registering an empty token.
#[test]
fn cli_serve_refuses_empty_auth_token() {
    let work = tempfile::tempdir().unwrap();
    let example =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/config.example.yaml"))
            .unwrap();
    let config = example.replacen(
        "  tokens: {}",
        "  tokens:\n    \"${NW_TEST_EMPTY_TOKEN}\":\n      username: \"x\"\n      role: \"operator\"\n      permissions: [\"Read\"]",
        1,
    );
    assert_ne!(config, example, "auth.tokens anchor not found");
    let path = work.path().join("netwatch.yaml");
    std::fs::write(&path, config).unwrap();
    let mut cmd = netwatch_bin();
    cmd.arg("--config")
        .arg(&path)
        .current_dir(work.path())
        .env("NW_TEST_EMPTY_TOKEN", "")
        .env("NETWATCH_LISTEN", "127.0.0.1:0")
        .env("NETWATCH_STORAGE_PATH", work.path().join("db.sqlite"))
        .timeout(std::time::Duration::from_secs(20))
        .assert()
        .failure()
        .stderr(predicates::str::contains("empty token"));
}

/// Example config with the database at `db` (the file's own path, not the cwd's).
fn config_with_storage(dir: &std::path::Path, db: &std::path::Path) -> std::path::PathBuf {
    let example = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("config.example.yaml"),
    )
    .unwrap();
    let yaml = example.replacen(
        "path: \"netwatch.sqlite\"",
        &format!("path: \"{}\"", db.display()),
        1,
    );
    assert_ne!(
        yaml, example,
        "storage path line not found in config.example.yaml"
    );
    let config = dir.join("netwatch.yaml");
    std::fs::write(&config, yaml).unwrap();
    config
}

#[test]
fn cli_capacity_report_reads_the_database_of_the_config() {
    let work = tempfile::tempdir().unwrap();
    let cwd = tempfile::tempdir().unwrap();
    let db = work.path().join("custom.sqlite");
    let config = config_with_storage(work.path(), &db);

    // Missing database: an explicit error instead of an empty report from a new file.
    Command::cargo_bin("netwatch")
        .unwrap()
        .current_dir(cwd.path())
        .args(["--config", config.to_str().unwrap(), "capacity", "report"])
        .args(["--format", "json"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("database not found"));

    // 12 daily samples of a check stored by `serve` in the configured database.
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let storage = netwatch::storage::Storage::connect(db.to_str().unwrap())
            .await
            .unwrap();
        for day in 0..12i64 {
            let at = chrono::Utc::now() - chrono::Duration::days(12 - day);
            sqlx::query(
                "INSERT INTO check_results (id, entity_id, entity_type, target, protocol, \
                 success, latency_ms, consecutive_failures, consecutive_successes, \
                 last_state_change, observed_at, created_at) \
                 VALUES (?, 'web', 'Service', 'web:443', 'http', 1, ?, 0, 1, 0, ?, ?)",
            )
            .bind(format!("cr-{day}"))
            .bind(100 + day * 10)
            .bind(at.to_rfc3339())
            .bind(at.to_rfc3339())
            .execute(&storage.pool)
            .await
            .unwrap();
        }
    });

    let output = Command::cargo_bin("netwatch")
        .unwrap()
        .current_dir(cwd.path())
        .env_remove("NETWATCH_STORAGE_PATH")
        .args(["--config", config.to_str().unwrap(), "capacity", "report"])
        .args(["--format", "json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let trends = report["trends"].as_array().unwrap();
    assert_eq!(trends.len(), 1, "{report}");
    assert_eq!(trends[0]["entity_id"], "web");
    assert!(
        !cwd.path().join("netwatch.sqlite").exists(),
        "must not create a database in the working directory"
    );

    // Without --config the built-in defaults are used, but NETWATCH_STORAGE_PATH
    // still applies (it used to be ignored).
    let output = Command::cargo_bin("netwatch")
        .unwrap()
        .current_dir(cwd.path())
        .env("NETWATCH_STORAGE_PATH", &db)
        .args(["capacity", "report", "--format", "json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["trends"].as_array().unwrap().len(), 1, "{report}");
}

#[cfg(unix)]
#[test]
fn cli_serve_exits_cleanly_on_sigterm() {
    use std::io::{Read, Write};
    use std::time::{Duration, Instant};

    let work = tempfile::tempdir().unwrap();
    let config = config_with_storage(work.path(), &work.path().join("db.sqlite"));
    let port = StdTcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_netwatch"))
        .arg("--config")
        .arg(&config)
        .current_dir(work.path())
        .env("NETWATCH_LISTEN", format!("127.0.0.1:{port}"))
        .env("NETWATCH_LOG_LEVEL", "warn")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(20);
    let mut healthy = false;
    while Instant::now() < deadline && !healthy {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("netwatch exited early with {status}");
        }
        if let Ok(mut stream) = std::net::TcpStream::connect(("127.0.0.1", port)) {
            let _ = stream
                .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            let mut body = String::new();
            let _ = stream.read_to_string(&mut body);
            healthy = body.contains("200 OK");
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(healthy, "netwatch did not become healthy");

    // What `docker stop` and systemd send. It used to kill the process (only
    // Ctrl+C was handled), losing the writer queue.
    let sent = std::process::Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(sent.success());
    let deadline = Instant::now() + Duration::from_secs(15);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("netwatch did not stop within 15 s of SIGTERM");
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(status.success(), "expected a clean exit, got {status}");
}

/// The `service_check` job probes the rows of the `services` table. Like every
/// other outbound check it must go through the SSRF policy: it used to call the
/// raw probes and connected to loopback even with `ssrf.allow_loopback: false`.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn service_checks_respect_the_ssrf_policy() {
    use netwatch::service::{Service, ServiceStatus, ServiceStore};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    // http: until 2026-12-23 the job asked for http://device-<id>:<port>, a name that
    // never resolves, so HTTP services could not pass.
    for (protocol, allow_loopback) in [
        ("tcp", false),
        ("tcp", true),
        ("http", false),
        ("http", true),
    ] {
        let work = tempfile::tempdir().unwrap();
        let db = work.path().join("db.sqlite");
        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = target.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let counter = accepted.clone();
        // Answers every connection with a minimal HTTP 200 (a TCP check ignores it)
        let acceptor = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while let Ok((mut stream, _)) = target.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = tokio::time::timeout(Duration::from_millis(500), stream.read(&mut buf))
                        .await;
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                });
            }
        });

        // The job uses the device id as the host to probe.
        let storage = netwatch::storage::Storage::connect(db.to_str().unwrap())
            .await
            .unwrap();
        let now = chrono::Utc::now();
        sqlx::query("INSERT INTO devices (id, created_at, updated_at) VALUES ('127.0.0.1', ?, ?)")
            .bind(now.to_rfc3339())
            .bind(now.to_rfc3339())
            .execute(&storage.pool)
            .await
            .unwrap();
        ServiceStore::new(storage.pool.clone())
            .upsert(&Service {
                id: "svc-loopback".to_string(),
                device_id: "127.0.0.1".to_string(),
                port: i64::from(target_port),
                protocol: protocol.to_string(),
                name: None,
                status: ServiceStatus::Unknown,
                source: Some("test".to_string()),
                confidence: None,
                observed_at: None,
                created_at: now,
                updated_at: now,
                last_check_at: None,
                last_check_success: None,
                last_check_latency_ms: None,
                check_interval: 60,
            })
            .await
            .unwrap();

        let config = config_with_storage(work.path(), &db);
        let yaml = std::fs::read_to_string(&config).unwrap();
        let yaml = yaml
            .replacen(
                "  allow_loopback: false",
                &format!("  allow_loopback: {allow_loopback}"),
                1,
            )
            .replacen(
                "synthetic_checks:\n  enabled: true\n  interval: 60",
                "synthetic_checks:\n  enabled: true\n  interval: 1",
                1,
            );
        assert!(yaml.contains(&format!("allow_loopback: {allow_loopback}")));
        assert!(yaml.contains("  interval: 1\n"));
        std::fs::write(&config, yaml).unwrap();
        let port = StdTcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_netwatch"))
            .arg("--config")
            .arg(&config)
            .current_dir(work.path())
            .env("NETWATCH_LISTEN", format!("127.0.0.1:{port}"))
            .env("NETWATCH_LOG_LEVEL", "warn")
            .env_remove("TELEGRAM_BOT_TOKEN")
            .env_remove("TELEGRAM_CHAT_ID")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();

        // Wait for the job to record its verdict on the service.
        let deadline = Instant::now() + Duration::from_secs(30);
        let success = loop {
            if let Some(status) = child.try_wait().unwrap() {
                panic!("netwatch exited early with {status}");
            }
            let row: Option<(Option<bool>,)> = sqlx::query_as(
                "SELECT last_check_success FROM services \
                 WHERE id = 'svc-loopback' AND last_check_at IS NOT NULL",
            )
            .fetch_optional(&storage.pool)
            .await
            .unwrap();
            if let Some((success,)) = row {
                break success;
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                panic!("the service check did not run within 30 s");
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        let _ = std::process::Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status();
        let _ = child.wait();
        acceptor.abort();

        assert_eq!(
            success,
            Some(allow_loopback),
            "{protocol} allow_loopback={allow_loopback}"
        );
        assert_eq!(
            accepted.load(Ordering::SeqCst) > 0,
            allow_loopback,
            "{protocol} allow_loopback={allow_loopback}: connections to 127.0.0.1"
        );
    }
}
