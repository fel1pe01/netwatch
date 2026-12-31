#[path = "support/process.rs"]
mod process;

use assert_cmd::Command;
use predicates::prelude::*;
use serde_json::Value;
use std::net::TcpListener as StdTcpListener;

/// How long to wait for what has to open a database first: that takes a while with a slow disk.
const PATIENCE: std::time::Duration = std::time::Duration::from_secs(60);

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

/// Without `ping` (package `iputils-ping`) the check fails and says so. macOS and Windows always
/// have it, in a place that does not depend on the PATH.
#[cfg(target_os = "linux")]
#[test]
fn cli_monitor_ping_without_ping() {
    let empty = tempfile::tempdir().unwrap();
    let output = netwatch_bin()
        .args(["monitor", "ping", "127.0.0.1", "--count", "2"])
        .env("PATH", empty.path())
        .output()
        .unwrap();
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["success"], false);
    let error = json["error"].as_str().unwrap();
    assert!(error.starts_with("ping: No such file"), "{error}");
    assert!(json.get("quality").is_none());
}

#[test]
fn cli_monitor_tcp_success() {
    // The system answers for it until the end of the test
    let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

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

/// Without looking at the configuration: a wrong one cannot be in the way.
#[test]
fn cli_licenses() {
    let shown = netwatch_bin()
        .args(["--config", "missing.yaml", "licenses"])
        .output()
        .unwrap();
    assert!(shown.status.success(), "{shown:?}");
    let shown = String::from_utf8(shown.stdout).unwrap();
    assert!(shown == include_str!("../THIRD-PARTY-NOTICES.txt"));
    for own in [
        include_str!("../LICENSE-MIT"),
        include_str!("../LICENSE-APACHE"),
    ] {
        assert!(shown.contains(own.trim_end()), "{own}");
    }
}

/// `netwatch licenses | head`
#[test]
fn cli_licenses_until_nobody_reads() {
    use std::io::Read;
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_netwatch"))
        .arg("licenses")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    // It does not fit in a pipe, so there is more to write when this end closes
    let mut start = [0; 12];
    let mut stdout = child.stdout.take().unwrap();
    stdout.read_exact(&mut start).unwrap();
    drop(stdout);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
}

/// An option that does not exist may be why another one is missing.
#[test]
fn cli_serve_tells_what_it_ignores_even_if_it_does_not_start() {
    let work = tempfile::tempdir().unwrap();
    let config = config_with_storage(work.path(), &work.path().join("db.sqlite"));
    let yaml = std::fs::read_to_string(&config).unwrap();
    let upstream = "upstream:\n  enabled: false\n";
    assert_eq!(yaml.matches(upstream).count(), 1);
    let wrong = "upstream:\n  agnet_id: \"madrid-1\"\n  enabled: true\n";
    std::fs::write(&config, yaml.replace(upstream, wrong)).unwrap();
    let ignored = "upstream.agnet_id: there is no such option";
    netwatch_bin()
        .arg("--config")
        .arg(&config)
        .timeout(PATIENCE)
        .assert()
        .failure()
        .stdout(predicates::str::contains(ignored))
        .stderr(predicates::str::contains("upstream.agent_id"));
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
        .timeout(PATIENCE)
        .assert()
        .failure()
        .stderr(predicates::str::contains("telegram.api_base_url"));
}

/// The program that has the port may be another netwatch with the same configuration, and a newer
/// version would change its database.
#[test]
fn cli_serve_leaves_the_database_alone_when_its_port_is_taken() {
    let taken = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let work = tempfile::tempdir().unwrap();
    let db = work.path().join("db.sqlite");
    let config = config_with_storage(work.path(), &db);
    // Windows and macOS can let it start beside the other if one of them has every address
    let refusal = if cfg!(target_os = "linux") {
        "cannot listen there"
    } else {
        "another program is already listening there"
    };
    for listen in [format!("127.0.0.1:{port}"), format!("0.0.0.0:{port}")] {
        let refusal = format!("agent.listen {listen}: {refusal}");
        netwatch_bin()
            .arg("--config")
            .arg(&config)
            .current_dir(work.path())
            .env("NETWATCH_LISTEN", &listen)
            .timeout(PATIENCE)
            .assert()
            .failure()
            .stderr(predicates::str::contains(refusal));
        assert!(!db.exists(), "{listen}");
    }
}

/// What it cannot listen on or write to stops the start, instead of running without it, and before the
/// database: the version of before may have to open it again.
#[test]
fn cli_serve_looks_at_its_ports_and_folders_before_the_database() {
    let taken = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let listen = taken.local_addr().unwrap();
    let work = tempfile::tempdir().unwrap();
    std::fs::write(work.path().join("file"), "").unwrap();
    let db = work.path().join("db.sqlite");
    let config = config_with_storage(work.path(), &db);
    let example = std::fs::read_to_string(&config).unwrap();
    let mut refusals = vec![
        (
            format!("snmp.traps.listen {listen}\n\nCaused by:\n    0: cannot listen there"),
            [
                (
                    "  traps:\n    enabled: false\n    listen: \"127.0.0.1:1162\"",
                    format!("  traps:\n    enabled: true\n    listen: \"{listen}\""),
                ),
                (
                    "    communities: []",
                    "    communities: [\"${TEST_TRAP_COMMUNITY}\"]".to_string(),
                ),
            ],
        ),
        (
            format!("flows.listen {listen}\n\nCaused by:\n    0: cannot listen there"),
            [
                (
                    "flows:\n  enabled: false\n  listen: \"127.0.0.1:2055\"",
                    format!("flows:\n  enabled: true\n  listen: \"{listen}\""),
                ),
                (
                    "  allowed_exporters: []",
                    "  allowed_exporters: [127.0.0.1]".to_string(),
                ),
            ],
        ),
    ];
    if cfg!(not(windows)) {
        refusals.push((
            "cannot create capture.directory".to_string(),
            [
                (
                    "capture:\n  enabled: false\n  interfaces: []",
                    "capture:\n  enabled: true\n  interfaces: [any]".to_string(),
                ),
                (
                    "  directory: \"captures\"",
                    "  directory: \"file/captures\"".to_string(),
                ),
            ],
        ));
    }
    for (refusal, changes) in refusals {
        let yaml = changes.iter().fold(example.clone(), |yaml, (old, new)| {
            assert_eq!(
                yaml.matches(old).count(),
                1,
                "in config.example.yaml: {old}"
            );
            yaml.replace(old, new)
        });
        std::fs::write(&config, yaml).unwrap();
        netwatch_bin()
            .arg("--config")
            .arg(&config)
            .current_dir(work.path())
            .env("NETWATCH_LISTEN", "127.0.0.1:0")
            .env("TEST_TRAP_COMMUNITY", "cli-trap-community")
            .timeout(PATIENCE)
            .assert()
            .failure()
            .stderr(predicates::str::contains(&refusal))
            .stderr(predicates::str::contains("cli-trap-community").not());
        assert!(!db.exists(), "{refusal}");
    }
}

/// `config.example.yaml` in a directory, with `tls` on and that certificate of the test PKI
/// (`tests/fixtures/tls`), which is copied there if it exists.
fn write_example_config_with_tls(work: &std::path::Path, cert: &str) -> std::path::PathBuf {
    let example =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/config.example.yaml"))
            .unwrap();
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tls");
    std::fs::copy(fixtures.join("server.key"), work.join("server.key")).unwrap();
    if fixtures.join(cert).exists() {
        std::fs::copy(fixtures.join(cert), work.join(cert)).unwrap();
    }
    let config = example.replacen(
        "tls:\n  enabled: false\n  cert_file: \"/data/certs/server.pem\"\n  key_file: \"/data/certs/server.key\"",
        &format!(
            "tls:\n  enabled: true\n  cert_file: \"{cert}\"\n  key_file: \"server.key\""
        ),
        1,
    );
    assert_ne!(
        config, example,
        "tls anchor not found in config.example.yaml"
    );
    let path = work.join("netwatch.yaml");
    std::fs::write(&path, config).unwrap();
    path
}

/// With `tls.enabled` the binary serves HTTPS on the same listener (and nothing
/// over plain HTTP). Before, it refused to start.
#[test]
fn cli_serve_https_when_tls_is_enabled() {
    use std::io::{Read, Write};
    use std::time::{Duration, Instant};

    let work = tempfile::tempdir().unwrap();
    let config = write_example_config_with_tls(work.path(), "server.pem");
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
    let deadline = Instant::now() + PATIENCE;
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
    let path = write_example_config_with_tls(work.path(), "missing.pem");
    let mut cmd = netwatch_bin();
    cmd.arg("--config")
        .arg(&path)
        .current_dir(work.path())
        .env("NETWATCH_LISTEN", "127.0.0.1:0")
        .env("NETWATCH_STORAGE_PATH", work.path().join("db.sqlite"))
        .timeout(PATIENCE)
        .assert()
        .failure()
        .stderr(predicates::str::contains(
            "Failed to load TLS configuration",
        ));
    // The version of before may have to open it again
    assert!(!work.path().join("db.sqlite").exists());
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

    let deadline = Instant::now() + PATIENCE;
    let mut body = String::new();
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("netwatch exited early with {status}");
        }
        if let Ok(mut stream) = std::net::TcpStream::connect(("127.0.0.1", port)) {
            // It has the port before it can answer
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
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
        .timeout(PATIENCE)
        .assert()
        .failure()
        .stderr(predicates::str::contains("empty token"));
}

/// Example config with the database at `db` (the file's own path, not the cwd's), written with
/// `/` because `\` means something else between quotes in YAML.
fn config_with_storage(dir: &std::path::Path, db: &std::path::Path) -> std::path::PathBuf {
    let example = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("config.example.yaml"),
    )
    .unwrap();
    let yaml = example.replacen(
        "path: \"netwatch.sqlite\"",
        &format!("path: \"{}\"", db.display().to_string().replace('\\', "/")),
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

/// What the server would refuse to start with, without starting it, and what it would ignore.
#[test]
fn cli_config_validate() {
    let work = tempfile::tempdir().unwrap();
    let db = work.path().join("db.sqlite");
    let path = config_with_storage(work.path(), &db);
    let example = std::fs::read_to_string(&path).unwrap();
    let validate = |changes: &[(&str, &str)]| {
        let mut yaml = example.clone();
        for (from, to) in changes {
            assert_eq!(yaml.matches(from).count(), 1, "{from}");
            yaml = yaml.replace(from, to);
        }
        std::fs::write(&path, yaml).unwrap();
        let mut cmd = netwatch_bin();
        cmd.args(["config", "validate", "--config"])
            .arg(&path)
            .current_dir(work.path())
            .assert()
    };
    let valid = format!("{}: valid\n", path.display());
    validate(&[]).success().stdout(valid.clone()).stderr("");
    // With its certificate, which the server loads too
    write_example_config_with_tls(work.path(), "server.pem");
    let mut with_tls = netwatch_bin();
    with_tls.arg("--config").arg(&path);
    with_tls
        .args(["config", "validate"])
        .current_dir(work.path());
    with_tls.assert().success().stdout(valid.clone()).stderr("");

    validate(&[
        ("api:\n", "api:\n  prot: 80\n"),
        ("level: \"info\"", "level: \"loud\""),
        ("telegram:\n  enabled: false", "telegram:\n  enabled: true"),
    ])
    .success()
    .stdout(valid)
    .stderr(
        "warning: api.prot: there is no such option, and it is ignored\n\
         warning: logging.level: \"loud\" is not trace, debug, info, warn or error: using info\n\
         warning: telegram.enabled: nothing is sent without TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID\n",
    );

    let tls = "tls:\n  enabled: false";
    let upstream = "upstream:\n  enabled: false\n  url: \"\"";
    let central = "upstream:\n  enabled: true\n  url: \"https://central.example.com\"";
    let agent = [
        (upstream, central),
        ("agent_id: \"\"", "agent_id: \"madrid-1\""),
        ("site_id: \"\"", "site_id: \"madrid\""),
    ];
    for (changes, reason) in [
        (
            &[("concurrency: 10", "concurrency: many")][..],
            "scheduler.concurrency",
        ),
        (
            &[("listen: \"127.0.0.1:8080\"", "listen: \"8080\"")],
            "agent.listen \"8080\"",
        ),
        // The files and the secrets that the server only needs once it starts
        (
            &[(tls, "tls:\n  enabled: true")],
            "Failed to load TLS configuration",
        ),
        (&agent, "set NETWATCH_UPSTREAM_TOKEN"),
    ] {
        let refused = validate(changes).failure().stdout("");
        refused.stderr(predicate::str::contains(reason));
    }

    let mut without = netwatch_bin();
    without
        .args(["config", "validate"])
        .current_dir(work.path());
    let refused = without.assert().failure().stdout("");
    refused.stderr(predicate::str::contains("say which file with --config"));
    assert!(!db.exists(), "nothing was started");
}

/// `--timeout-ms` is what the check waits.
#[test]
fn cli_monitor_waits_as_long_as_it_is_told() {
    let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let ping = ["monitor", "ping", "127.0.0.1", "--timeout-ms", "1500"];
    let tcp = ["monitor", "tcp", "127.0.0.1", &port, "--timeout-ms", "1500"];
    for args in [&ping[..], &tcp[..]] {
        let output = netwatch_bin().args(args).output().unwrap();
        let json: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(json["timeout_ms"], 1500, "{args:?}");
    }
    for wrong in ["0", "60001", "soon"] {
        let mut cmd = netwatch_bin();
        cmd.args(["monitor", "tcp", "127.0.0.1", "1", "--timeout-ms", wrong]);
        cmd.assert()
            .failure()
            .stderr(predicate::str::contains("--timeout-ms"));
    }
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

/// The server they belong to may be running, and be of another version: nothing in them changes.
#[test]
fn cli_reports_do_not_touch_the_database() {
    let work = tempfile::tempdir().unwrap();
    let db = work.path().join("db.sqlite");
    let rt = tokio::runtime::Runtime::new().unwrap();
    let prepare = |sql: &'static str| {
        rt.block_on(async {
            let options = sqlx::sqlite::SqliteConnectOptions::new().filename(&db);
            let pool = sqlx::SqlitePool::connect_with(options).await.unwrap();
            sqlx::raw_sql(sql).execute(&pool).await.unwrap();
            pool.close().await;
        });
    };
    let run = |args: &[&str]| {
        let mut cmd = netwatch_bin();
        cmd.current_dir(work.path())
            .env("NETWATCH_STORAGE_PATH", &db)
            .args(args)
            .timeout(PATIENCE);
        cmd.assert()
    };
    rt.block_on(async {
        let storage = netwatch::storage::Storage::connect(db.to_str().unwrap()).await;
        storage.unwrap().pool.close().await;
    });
    prepare(
        "INSERT INTO incidents (id, dedup_key, entity_id, entity_type, severity, state, title, \
         evidence, created_at, updated_at) VALUES ('i-1', 'k', 'web', 'Service', 'critical', 'open', \
         'Check failed: web', '[]', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
    );
    let before = std::fs::read(&db).unwrap();
    for report in [
        &["capacity", "report"][..],
        &["incident", "report", "i-1"],
        &["topology", "export"],
        &["inventory", "drift"],
        &["inventory", "export"],
    ] {
        run(report).success();
        assert!(std::fs::read(&db).unwrap() == before, "{report:?}");
    }

    let export = ["topology", "export"];
    prepare(
        "DELETE FROM _sqlx_migrations WHERE version = (SELECT MAX(version) FROM _sqlx_migrations)",
    );
    let before = std::fs::read(&db).unwrap();
    run(&export)
        .failure()
        .stderr(predicates::str::contains("older than this one"));
    assert!(std::fs::read(&db).unwrap() == before);
    prepare(
        "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) \
         VALUES (99991231000000, 'later', 1, x'00', 0)",
    );
    run(&export)
        .failure()
        .stderr(predicates::str::contains("newer than this one"));
    std::fs::write(&db, "").unwrap();
    run(&export)
        .failure()
        .stderr(predicates::str::contains("is not a database of netwatch"));
}

/// A server that ends with the test.
struct Server(std::process::Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// With its database in `work` and a free port, for a server that watches nothing.
fn idle_config(work: &std::path::Path) -> netwatch::config::Config {
    let free = StdTcpListener::bind("127.0.0.1:0").unwrap().local_addr();
    let mut config = netwatch::config::Config::default();
    config.agent.listen = free.unwrap().to_string();
    config.storage.path = work.join("db.sqlite").display().to_string();
    config.discovery.enabled = false;
    config.discovery.monitor_gateways = false;
    config
}

/// Starts a server, and waits until each of these jobs has run at least three times.
fn serve_until_they_run(
    work: &std::path::Path,
    config: &netwatch::config::Config,
    jobs: &[&str],
) -> Server {
    let config_path = work.join("config.yaml");
    std::fs::write(&config_path, yaml_serde::to_string(config).unwrap()).unwrap();
    let log = std::fs::File::create(work.join("log.txt")).unwrap();
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_netwatch"));
    command
        .arg("--config")
        .arg(&config_path)
        .current_dir(work)
        .stdout(log.try_clone().unwrap())
        .stderr(log);
    for name in ["NETWATCH_LISTEN", "NETWATCH_STORAGE_PATH"] {
        command.env_remove(name);
    }
    let mut server = Server(command.spawn().unwrap());
    let said = || std::fs::read_to_string(work.join("log.txt")).unwrap();

    let ran = |metrics: &str, job: &str| {
        let series = format!("netwatch_scheduler_jobs_total{{job=\"{job}\"}} ");
        let times = metrics.lines().find_map(|line| line.strip_prefix(&series));
        times.is_some_and(|times| times.parse::<f64>().unwrap() >= 3.0)
    };
    let deadline = std::time::Instant::now() + PATIENCE;
    let url = format!("http://{}/metrics", config.agent.listen);
    let rt = tokio::runtime::Runtime::new().unwrap();
    let client = reqwest::Client::builder().timeout(std::time::Duration::from_secs(5));
    let client = client.build().unwrap();
    loop {
        let metrics = rt.block_on(async { client.get(&url).send().await?.text().await });
        let metrics = metrics.unwrap_or_default();
        if jobs.iter().all(|job| ran(&metrics, job)) {
            return server;
        }
        assert!(server.0.try_wait().unwrap().is_none(), "{}", said());
        assert!(std::time::Instant::now() < deadline, "{}", said());
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

/// The last results of a check that has been removed are still in the windows of the rules and of the
/// objectives. The alerts of one end when the server starts, and nobody opens them again; nor does the
/// other one, which nobody had told yet, get any.
#[test]
fn cli_serve_does_not_judge_what_it_no_longer_checks() {
    use netwatch::incidents::{Incident, IncidentSeverity, IncidentStore};
    let work = tempfile::tempdir().unwrap();
    let mut config = idle_config(work.path());
    config.alert.interval = Some(1);
    config.alert.rules = serde_json::from_value(serde_json::json!([{
        "id": "down", "name": "Down", "enabled": true, "entity_type": "service",
        "condition": { "type": "down" }, "severity": "critical", "cooldown_seconds": 1,
    }]))
    .unwrap();
    config.slo.interval = 1;
    config.slo.objectives = serde_json::from_value(serde_json::json!([
        { "entity_id": "web", "entity_type": "service", "target": 99.0 },
        { "entity_id": "mail", "entity_type": "service", "target": 99.0 },
    ]))
    .unwrap();

    let rt = tokio::runtime::Runtime::new().unwrap();
    let storage = netwatch::storage::Storage::connect(&config.storage.path);
    let pool = rt.block_on(storage).unwrap().pool;
    rt.block_on(async {
        for (n, entity) in (0..60i64).zip(["web", "mail"].into_iter().cycle()) {
            let at = (chrono::Utc::now() - chrono::Duration::minutes(n / 2)).to_rfc3339();
            sqlx::query(
                "INSERT INTO check_results (id, entity_id, entity_type, target, protocol, \
                 success, consecutive_failures, consecutive_successes, last_state_change, \
                 observed_at, created_at) VALUES (?, ?, 'Service', 'x:1', 'tcp', 0, ?, 0, 0, ?, ?)",
            )
            .bind(format!("r-{n}"))
            .bind(entity)
            .bind(30 - n / 2)
            .bind(&at)
            .bind(&at)
            .execute(&pool)
            .await
            .unwrap();
        }
        let store = IncidentStore::new(pool.clone());
        for key in ["alert:down:web:tcp", "slo_burn:web:any"] {
            let incident = Incident::new(
                key.to_string(),
                "web".to_string(),
                "Service".to_string(),
                IncidentSeverity::Critical,
                key.to_string(),
                None,
                Vec::new(),
                Default::default(),
                None,
            );
            store.create(&incident).await.unwrap();
        }
    });

    // Both have judged it several times, or have had it before them
    let jobs = ["alert_evaluation", "slo_burn_rate"];
    let _server = serve_until_they_run(work.path(), &config, &jobs);
    let query = "SELECT dedup_key, state FROM incidents ORDER BY dedup_key, created_at";
    let incidents: Vec<(String, String)> =
        rt.block_on(sqlx::query_as(query).fetch_all(&pool)).unwrap();
    let ended = |key: &str| (key.to_string(), "resolved".to_string());
    let expected = [ended("alert:down:web:tcp"), ended("slo_burn:web:any")];
    assert_eq!(incidents, expected);
}

#[test]
fn cli_serve_deletes_what_is_old() {
    let work = tempfile::tempdir().unwrap();
    let mut config = idle_config(work.path());
    config.scheduler.retention_prune_interval = Some(1);
    let rt = tokio::runtime::Runtime::new().unwrap();
    let storage = netwatch::storage::Storage::connect(&config.storage.path);
    let pool = rt.block_on(storage).unwrap().pool;
    for (id, days) in [("old", 91), ("recent", 89)] {
        let insert = sqlx::query(
            "INSERT INTO incidents (id, dedup_key, entity_id, entity_type, severity, state, \
             title, created_at, updated_at) VALUES (?1, 'x', 'x', 'x', 'info', 'closed', 'x', ?2, ?2)",
        )
        .bind(id)
        .bind((chrono::Utc::now() - chrono::Duration::days(days)).to_rfc3339());
        rt.block_on(insert.execute(&pool)).unwrap();
    }
    let _server = serve_until_they_run(work.path(), &config, &["retention_prune"]);
    let left = sqlx::query_scalar("SELECT id FROM incidents").fetch_all(&pool);
    let left: Vec<String> = rt.block_on(left).unwrap();
    assert_eq!(left, ["recent"]);
}

#[test]
fn cli_serve_exits_cleanly_when_it_is_stopped() {
    use std::io::{Read, Write};
    use std::time::{Duration, Instant};

    let work = tempfile::tempdir().unwrap();
    let config = config_with_storage(work.path(), &work.path().join("db.sqlite"));
    let port = StdTcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut child = process::spawn(
        std::process::Command::new(env!("CARGO_BIN_EXE_netwatch"))
            .arg("--config")
            .arg(&config)
            .current_dir(work.path())
            .env("NETWATCH_LISTEN", format!("127.0.0.1:{port}"))
            .env("NETWATCH_LOG_LEVEL", "warn")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null()),
    );

    let deadline = Instant::now() + PATIENCE;
    let mut healthy = false;
    while Instant::now() < deadline && !healthy {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("netwatch exited early with {status}");
        }
        if let Ok(mut stream) = std::net::TcpStream::connect(("127.0.0.1", port)) {
            // It has the port before it can answer
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let _ = stream
                .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            let mut body = String::new();
            let _ = stream.read_to_string(&mut body);
            healthy = body.contains("200 OK");
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(healthy, "netwatch did not become healthy");

    // It used to kill the process (only Ctrl+C was handled), losing the writer queue.
    process::stop(&child);
    let deadline = Instant::now() + Duration::from_secs(15);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("netwatch did not stop within 15 s");
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(status.success(), "expected a clean exit, got {status}");
}
