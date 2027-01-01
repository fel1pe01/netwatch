# Netwatch Testing Guide

This guide covers the testing framework, how to run tests, and how to write new tests.

## Test Overview

Netwatch uses a multi-layered testing approach:

| Layer | Location | Purpose |
|-------|----------|---------|
| Unit tests | `#[cfg(test)]` in `src/` | Logic of each module |
| Integration tests | `tests/*.rs` | API, database, jobs, and the binary itself |
| Web UI tests | `tests/web_ui.test.cjs` | The pages, in a real browser with a mock API |
| Script tests | `tests/*_test.py` | `scripts/`, the workflows and what the documentation cites |
| E2E smoke test | `scripts/e2e_smoke.sh` | The release binary from outside |
| Compose stack | `scripts/compose_smoke.sh` | The whole stack, with Docker |

### Measuring the totals

Totals written in a document expire. To know how many Rust tests there are:

```bash
cargo test --locked --all-targets --all-features --no-fail-fast 2>&1 \
  | grep '^test result:' | awk '{p+=$4; f+=$6; i+=$8} END {print "passed="p, "failed="f, "ignored="i}'
```

## Running Tests

### Web component tests

Install Node.js 20 or later, then run `npm ci`,
`npx playwright install chromium`, and `npm run test:web`. These headless
browser tests use a local mock API; see [WEB.md](WEB.md#pruebas-de-la-interfaz)
for their scope and the separate authenticated demo. If Chromium fails with
`libasound.so.2: cannot open shared object file`, install the browser's system
dependencies with `npx playwright install-deps chromium` (needs root). Two of them pass
`axe-core` over every page of the menu, at the width of a desk and of a phone: low contrast, a control
without a name or a place that the keyboard does not reach make them fail.

### Script tests (Python)

`tests/api_token_test.py` covers `scripts/api_token.py` (create, list, rotate,
revoke, input validation, `.env` preservation and `600` permissions) on
temporary files, plus an end-to-end test that creates tokens, starts the
release binary in a temporary directory (it loads that directory's `.env`)
and checks them with `verify`. The end-to-end test is skipped if
`target/release/netwatch` (or `NETWATCH_BIN`) does not exist.

`tests/backup_stack_test.py` (only on Linux) runs `scripts/backup_stack.sh` and
`scripts/restore_stack.sh` with a fake `docker` whose volumes are directories: what
is backed up comes back, a damaged or encrypted archive is refused before the stack
is touched, and `--keep` counts both kinds. With a real Docker it is
`scripts/compose_smoke.sh` that tests them.

`tests/release_test.py` checks what can be checked of the releases without GitHub:
the version and `latest` that `scripts/release_version.sh` gives to a tag, that
nothing is published without the checks or without a tag, that the jobs that publish
use their actions by commit, and that the workflows, the `Dockerfile` and the scripts
agree with each other. `tests/alertmanager_start_test.py` (only on Linux) runs
`alertmanager/start.sh` with a fake Alertmanager: when it is told to send to Telegram
that netwatch is down, that the token stays in a file that nobody else reads and out
of its log, that why it does not start is in that log, and that the signals of Docker reach it.
`tests/roadmap_test.py` fails if `docs/ROADMAP.md` cites a test
that no longer exists, or if an objective has none. `tests/claude_config_test.py` does
the same with what `.claude/` cites. `tests/third_party_notices_test.py` fails if the
dependencies have changed and `THIRD-PARTY-NOTICES.txt`, with their licences, has not
([what to do](../CONTRIBUTING.md#dependencies)).

```bash
python3 -m unittest discover -s tests -p '*_test.py' -v
```

`scripts/check.sh` runs them as `script-test` and CI runs the same command
after the release build.

### Grafana / Prometheus integration tests

`tests/observability_api_tests.rs` runs `/api/v1/observability` against local
mocks of Grafana (with and without `X-Frame-Options: deny`) and Prometheus
(healthy, 503, unreachable) and checks auth, that the probed address is not
leaked, that the Grafana shortcuts point at provisioned dashboard `uid`s and
that `compose.yaml` enables embedding and the internal URLs. URL validation and
frame-header parsing are unit tests in `src/observability.rs`. The browser side
is in `tests/web_ui.test.cjs`.

### Prometheus rules and Alertmanager config

`./scripts/check_observability.sh` runs, with the tools of the images that
`compose.yaml` pins (Docker needed, containers without network):
`promtool check config` (Prometheus config and the rule files it loads),
`promtool test rules prometheus/tests/netwatch_rules_test.yml` (alert unit
tests: each alert fires with the expected labels and annotations, and not
before its `for`) and `amtool check-config`, also of what `alertmanager/start.sh`
makes of the configuration when there is a bot. The CI docker job and
`scripts/check.sh` (step `promtool`) run it. They also run
`./scripts/check_workflows.sh`, which passes `actionlint` to `.github/workflows/`.
With `--skip-docker`, `check.sh` runs neither: after a change in those files, run them apart.

### Secrets

`./scripts/check_secrets.sh` (Docker needed) looks for credentials with `gitleaks` in every commit, also in the
deleted lines: whoever clones the repository has them. The CI security job and `scripts/check.sh` (step `secrets`)
run it. What it finds in the tests and is not a secret, such as the keys of `tests/fixtures/tls/`, is in
`.gitleaks.toml` with the reason. If it finds a real one, change that credential first: deleting the line, or even
the commit, does not take it back.

### Docker Compose stack

`./scripts/compose_smoke.sh` builds `netwatch-smoke:local` (`--no-build` reuses
it) and starts `--profile full` as an isolated copy: project `nwsmoke`, its own
network, container names, volumes and ports (18185, 19190, 13100, 19193...;
`SMOKE_*_PORT` to change), so a stack already running from the checkout is not
touched. It adds a seventh service, `telegram-mock` (busybox `nc` running
`scripts/compose_smoke/telegram_mock.sh`, a fake Bot API that records every
`sendMessage`), and points netwatch at it with `TELEGRAM_API_BASE_URL` and a
fake token. It checks that the seven services run and netwatch is healthy, that
Prometheus scrapes netwatch and loads the rules, that Grafana provisions every
dashboard of `grafana/dashboards/` and queries Prometheus, that an alert posted
to Alertmanager reaches `/api/v1/alerts/webhook` with the token of an `operator`
(without one the answer is a `401`) and netwatch forwards it to
the mock Bot API (`telegram.forward_alertmanager`), that Alertmanager tells the mock
on its own that netwatch is down when it is, that SQLite, Prometheus and
Grafana data survive `stop`/`start`, that Prometheus keeps its samples after a
`kill -9` (WAL), and that `down -v` + `up` starts clean. Then the stack drill
of Objective 16: `scripts/restore_stack.sh` restores into that clean stack what
`scripts/backup_stack.sh --keep 1` saved before (SQLite, Prometheus, Grafana and
an Alertmanager silence must be back) and the script prints the RTO and the age
of the newest restored Prometheus sample. It always ends with `down -v`. The
real Telegram API is never called.
The CI runs it (workflow `Stack`) in the pull requests that touch something of what it
tests, every week and before a release, and not for each change: it pulls about 1 GB of
images. Run it after touching `compose.yaml`, `prometheus/`, `grafana/`, `alertmanager/`,
`scripts/backup_stack.sh` or `scripts/restore_stack.sh`.

Compiling netwatch inside its image takes some gigabytes of disk. To test the stack and not that, put the binary
that there is in the place of the stage that compiles it. It runs if your glibc is not newer than that of the image:

```bash
cargo build --locked --release
mkdir -p /tmp/netwatch-image/usr/local/bin && cp target/release/netwatch /tmp/netwatch-image/usr/local/bin/
docker build --build-context builder=/tmp/netwatch-image -t netwatch-smoke:local .
./scripts/compose_smoke.sh --no-build
```

### Telegram and Alertmanager tests

`tests/telegram_api_tests.rs` starts a local mock of the Telegram Bot API and
exercises `/api/v1/telegram/*` and `/api/v1/alerts/webhook` (roles,
validation, escaping, error mapping without leaking the token, preview,
forwarding). No real Telegram token or network access is needed;
`src/alertmanager.rs` holds the formatter's unit tests.

`tests/telegram_bot_tests.rs` (what the bot answers, what it does and to whom),
`tests/telegram_assistant_tests.rs` (the model that answers) and
`tests/telegram_digest_tests.rs` (what it tells by itself) share a fake Telegram,
`tests/support/telegram.rs`. It behaves like the real one: it holds `getUpdates` until
something happens, forgets what has been confirmed, and each message is refused if its HTML,
its length or its buttons are not what Telegram accepts. `every_button_leads_somewhere`
presses every button that can be reached. The Claude API is the mock of its SDK (`anthropic`,
feature `test-util`): no test needs a key or spends anything.

### Unit & Integration Tests

```bash
# Run all tests
cargo test --locked --all-targets --all-features --no-fail-fast

# Run specific test file
cargo test --test http_integration_tests

# Run specific test
cargo test test_http_health

# Run with output
cargo test -- --nocapture

# Run with threads
cargo test -- --test-threads=4
```

Do not start them with `nohup`: what it ignores is inherited by all that they start, and the test of what closing the
terminal does (`tests/reload_tests.rs`) fails.

### Test Categories

```bash
# Unit tests only (fast)
cargo test --lib

# Integration tests only
cargo test --tests

# Specific test file
cargo test --test metrics_cardinality_test

# Doc tests
cargo test --doc
```

### E2E Smoke Tests

```bash
# Requires release binary
cargo build --locked --release
./scripts/e2e_smoke.sh

# Keep logs on failure
E2E_KEEP_LOGS=1 ./scripts/e2e_smoke.sh

# Custom binary
NETWATCH_BIN=/path/to/netwatch ./scripts/e2e_smoke.sh
```

**E2E Results Interpretation:**
- **PASS** — Check passed (HTTP 200, correct JSON, expected metric present, etc.)
- **FAIL** — Check failed (wrong status code, missing field, metric not found, etc.)
- **NOT IMPLEMENTED** — Placeholder endpoint (returns empty array); counted separately, does not affect PASS/FAIL

The script exits with:
- Exit code 0: All checks PASS
- Exit code 1: One or more checks FAIL
- Exit code 130: Interrupted (INT)
- Exit code 143: Terminated (TERM)

### Load test (manual)

`./scripts/load_test.sh` starts the release binary with 1000 synthetic TCP checks
every 10 s against a local listener (`scheduler.concurrency: 50`) and, meanwhile,
16 clients request `/health`, `/api/v1/checks`, `/api/v1/incidents`,
`/api/v1/silences`, `/api/v1/topology` and `/metrics` without pause for 60 s. It
prints p50/p95/p99/max per endpoint, errors, peak RSS (`VmHWM`), the check results
written and the runs the scheduler skipped. It exits 1 unless p99 < 100 ms,
RSS < 500 MB, no HTTP errors and at least one full round of checks was written
(`LOAD_*` variables change the sizes and limits). Not in CI: shared runners give
unreliable timings.

Measured on 2026-12-22 (i7-9750H, 12 threads, WSL2): 160 012 requests (2664/s),
0 errors, p50 5.0 ms, p95 13.2 ms, **p99 17.5 ms**, max 41.6 ms; **peak RSS
39.3 MB**; 6254 check results (≈ 6.3 rounds of 1000), 0 skipped runs. The local
target answers at once: with slow or unreachable targets a round takes about
`checks × timeout / scheduler.concurrency` (1000 × 2 s / 50 = 40 s, more than a
10 s interval), and the scheduler skips the ticks of checks still running
(`netwatch_scheduler_skipped_total`). Size the concurrency for that.

### Pre-push Validation

```bash
# Full validation (matches CI)
./scripts/check.sh

# Quick validation (no docker, no audit)
./scripts/check.sh --quick --skip-docker --skip-audit

# Skip E2E
./scripts/check.sh --skip-e2e
```

## Test Structure

### Unit Tests (Inline)

Located in source files with `#[cfg(test)]`:

```rust
// src/metrics.rs
#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_metrics_creation() {
        let metrics = AppMetrics::new();
        assert!(metrics.info.get() > 0);
    }
}
```

Run: `cargo test --lib`

### Integration Tests (`tests/`)

Each file is a separate crate named after what it covers (`ls tests/`). Which of them check each
objective is in [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md). Some also run the binary
(`cli_tests.rs`, `multisite_tests.rs`, `capture_tests.rs`, `flow_tests.rs`, `reload_tests.rs`).

Run: `cargo test --tests`

### E2E Smoke Tests (`scripts/e2e_smoke.sh`)

Bash script that:
1. Starts the release binary on `127.0.0.1:8080` with its own temporary database
   (it fails if the port is taken)
2. Checks the CLI commands, the HTTP API (inventory, events, topology, incidents,
   subnets, gateways, monitor endpoints, error handling) and the Prometheus metrics
   (counters, histograms, bounded labels)
3. Cleans up on exit (`E2E_KEEP_LOGS=1` keeps the logs)

`/api/v1/events` is not required to be empty: the first discovery records a `topology_changed` event.

---

## Writing Tests

### Unit Test Template

```rust
// In src/your_module.rs
#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_your_function() {
        // Arrange
        let input = create_test_input();
        
        // Act
        let result = your_function(input);
        
        // Assert
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), expected);
    }
}
```

### Integration Test Template

```rust
// tests/your_feature_test.rs
use netwatch::your_module::YourStruct;
use tempfile::tempdir;
use tokio;

#[tokio::test]
async fn test_your_feature() {
    // Setup
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("test.sqlite");
    
    // Test
    let result = YourStruct::new(&db_path).await;
    
    // Assert
    assert!(result.is_ok());
}
```

### HTTP Test Template

```rust
// tests/http_integration_tests.rs
#[tokio::test]
async fn test_your_endpoint() {
    // Start test server
    let (base_url, _handle) = spawn_test_server().await;
    let client = reqwest::Client::new();
    
    // Make request
    let resp = client
        .get(format!("{}/api/v1/your-endpoint", base_url))
        .send()
        .await
        .unwrap();
    
    // Assert
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["field"], "expected");
}
```

### Test Utilities

Each file in `tests/` has its own Rust helpers. Those of the HTTP tests:

```rust
// tests/http_integration_tests.rs (and tests/metrics_cardinality_test.rs has its own)
async fn spawn_test_server() -> (String, tokio::task::JoinHandle<()>) { ... }

// tests/inventory_endpoints_tests.rs
async fn spawn_test_server(auth_enabled: bool) -> (String, tokio::task::JoinHandle<()>, String) { ... }
async fn spawn_test_server_with_roles() -> (String, tokio::task::JoinHandle<()>) { ... } // MAC visibility
fn make_auth_headers(token: &str) -> reqwest::header::HeaderMap { ... }
```

The assertions of the E2E smoke test are bash functions of `scripts/e2e_smoke.sh`:

```bash
assert_status URL EXPECTED DESCRIPTION
assert_json_field URL FIELD EXPECTED DESCRIPTION    # FIELD is a jq filter
assert_json_field_exists URL FIELD DESCRIPTION
assert_metrics_contains PATTERN DESCRIPTION
assert_metrics_not_contains PATTERN DESCRIPTION
```

## Test Database

Tests use isolated temporary databases:

```rust
use tempfile::tempdir;

let dir = tempdir().unwrap();
let db_path = dir.path().join("test.sqlite");
let storage = Storage::connect(db_path.to_str().unwrap()).await?;
```

Migrations run automatically via `sqlx::migrate!("./migrations")`. `tests/persistence_tests.rs` compares each one with
its hash in `tests/fixtures/migrations.sha384`: a file that is already there cannot change.

## Test Configuration

### Config File Tests

```rust
// src/config_file_test.rs
#[test]
fn test_config_from_valid_file() {
    let dir = tempdir().unwrap();
    let config_path = dir.path().join("netwatch.yaml");
    
    let yaml_content = r#"
agent:
  name: "test-agent"
  listen: "127.0.0.1:9090"
storage:
  path: "test.sqlite"
# ... all required fields
    "#;
    
    fs::write(&config_path, yaml_content).unwrap();
    let config = Config::from_path(&config_path).unwrap();
    
    assert_eq!(config.agent.name, "test-agent");
}
```

### Metrics Cardinality Tests

Ensures metrics only use allowed labels:

```rust
#[test]
fn test_health_check_metrics_only_protocol_label() {
    // Make checks
    HEALTH_CHECK_TOTAL.with_label_values(&["icmp"]).inc();
    
    // Gather metrics
    let registry = prometheus::default_registry();
    let mut buffer = String::new();
    TextEncoder::new().encode_utf8(&registry.gather(), &mut buffer).unwrap();
    
    // Verify only 'protocol' label
    for line in buffer.lines() {
        if line.contains("netwatch_health_checks_total") && line.contains('{') {
            // Extract and validate labels
        }
    }
}
```

## Running Specific Test Suites

```bash
# All tests
cargo test --locked --all-targets --all-features --no-fail-fast

# Unit tests only
cargo test --lib

# Integration tests only
cargo test --tests

# Specific test file
cargo test --test anomaly_tests

# Specific test
cargo test test_spike_detection

# With output
cargo test test_spike_detection -- --nocapture

# Documentation tests
cargo test --doc
```

## Continuous Integration

The project uses GitHub Actions (`.github/workflows/ci.yml`): format, web tests, clippy, Rust tests, doc tests, release build, script tests and
backup drill; in other jobs, `cargo audit`, `cargo deny` and the search for secrets, the E2E smoke test and the
Docker build with the checks of the Prometheus rules and of the workflows. The whole stack (`compose_smoke.sh`) has a
workflow of its own, `stack.yml`.

The job `systems` runs clippy, the Rust tests and those of the token manager on Windows and on macOS, and there also
the backup drill and the E2E. What only one system has is only tested on it: packet captures and `SIGHUP`, for
example, have no tests on Windows. Its steps do not wait for the previous one to go well, so that one run says
all that fails there.

`scripts/ci_run.py` goes before the commands that fail for a reason that has to be read. It leaves their output as
it is and, if they fail, repeats the reason in the page of the run, which anybody can read without signing in: each
test of `cargo test` or of `node --test` that failed with what it said, or the last lines of anything else.

A cancelled macOS job may have nothing to do with the code. Since November 2026, GitHub is often [short of Macs with
Apple silicon](https://github.com/actions/runner-images/issues/15291): if it has none in 15 minutes, it cancels the job
("The job was not acquired by Runner of type hosted"). "Re-run failed jobs", in the page of the run, asks for another.
That is why the CI passes the tests on an Intel one, and a release builds there the binaries for both: only a rehearsal
needs one of the others, to pass the E2E to the binary for it. It is short of the Intel ones only now and then.

### Seeing the CI before the pull request

The CI runs on `main` and in the pull requests. A branch with a name that starts by `rehearsal/` runs it too, and
with it everything that a release does except publishing: the stack of Compose, the binaries of Windows and macOS,
the image for amd64 and arm64, and the GitHub release, as a draft that it deletes. It also passes the E2E to the binary
for Apple silicon, which a release does not. It takes about 45 minutes.

```bash
git push origin HEAD:rehearsal/my-change
git push origin --delete rehearsal/my-change   # when it has ended
```

### Checking Windows and macOS from Linux

What each system prints is parsed by code that every system compiles, so its tests run everywhere. The rest can be
seen without leaving Linux:

```bash
# Windows: MinGW compiles everything, tests included
sudo apt install gcc-mingw-w64-x86-64 && rustup target add x86_64-pc-windows-gnu
cargo clippy --locked --target x86_64-pc-windows-gnu --all-targets --all-features -- -D warnings
cargo test --locked --target x86_64-pc-windows-gnu --all-targets --all-features --no-run   # says where each .exe is

# macOS, or Windows without MinGW: only clippy. It links nothing, so in the place of a C compiler this is
# enough: it says which one it is, and leaves an empty file where each object goes
cat > /tmp/no-cc <<'EOF'
#!/bin/bash
for a in "$@"; do [ "$a" = -E ] && exec gcc -E "${@: -1}"; done
for a in "$@"; do case "$last $a" in "-o "* | *.a) : > "$a" ;; esac; last=$a; done
EOF
chmod +x /tmp/no-cc && rustup target add aarch64-apple-darwin x86_64-pc-windows-gnu
for t in aarch64_apple_darwin x86_64_pc_windows_gnu; do export CC_$t=/tmp/no-cc CXX_$t=/tmp/no-cc AR_$t=/tmp/no-cc; done
CARGO_TARGET_DIR=/tmp/other-systems cargo clippy --locked --target aarch64-apple-darwin \
  --target x86_64-pc-windows-gnu --all-targets --all-features -- -D warnings
```

What that leaves in `/tmp/other-systems` (850 MB) is of no use for anything else: delete it when you finish.

Under WSL, copy the `.exe` files to a folder of Windows and run them from the repository, where they look for
`config.example.yaml` and the fixtures. `cli_tests` also needs to know where `netwatch.exe` is: set
`CARGO_BIN_EXE_netwatch`, and `WSLENV=CARGO_BIN_EXE_netwatch` so that it gets there.

Windows does not delete a file that is still open, so many tests leave their database in `%TEMP%`: 470 MB
each time that all of them run. Set `TMP` to a folder of your own (and `WSLENV=CARGO_BIN_EXE_netwatch:TMP`), and
delete it when you finish.

### A test that fails only in the CI

It may depend on how fast the disk is. The Mac of the CI makes two writes in the same millisecond, and its Windows
can need more than 40 ms each time that SQLite waits for the disk: when it empties the WAL, and before 0.2.1 with
each write. Linux can do both:

```bash
# As fast as that Mac: the databases in memory
mkdir /dev/shm/netwatch
TMPDIR=/dev/shm/netwatch cargo test --locked --all-targets --all-features --no-fail-fast

# As slow as that Windows: 43 ms each time that SQLite waits for the disk. It takes three minutes
echo 'int usleep(unsigned); int fsync(int f) { return usleep(43000); } int fdatasync(int f) { return usleep(43000); }' |
  cc -shared -fPIC -o /tmp/slow-disk.so -xc -
LD_PRELOAD=/tmp/slow-disk.so cargo test --locked --all-targets --all-features --no-fail-fast
```

It may also be a limit that a busy computer exceeds now and then. What the tests here do about it:

- Wait for what is checked, not for a while: ask every few milliseconds, for up to a minute. It ends as soon as it
  is there, so a generous limit costs nothing.
- To see that something does not happen, a fixed wait is fine: a slow computer cannot make that test fail.
- What only waits for timers has `#[tokio::test(start_paused = true)]`: the clock moves when there is nothing else to
  do. It does not mix with SQLite or with the network, whose time is real.
- A timeout of zero does not mean "at once": tokio looks first at whether the work is done, and its clock counts
  whole milliseconds.

The tests of the page fail now and then if they look before it has ended. After each action it is all read again: what
the action says is on the screen, and its button still waits. `settled(page)` waits for that, and `later(page, ms)`
moves the clock when nothing is on its way. The browser takes a moment too, up to its next frame, to tell the page that
a window has closed or that the address is another one: `leaveWindow(page)` and `goBack(page)` wait until the page
knows. To find the ones that do not wait, make the answers and those events late, several times:

```bash
for ms in 10 60 200; do LATE=$ms npm run test:web; done
```

### Local CI Replica

```bash
# Run all CI checks locally
./scripts/check.sh

# Options
./scripts/check.sh --quick           # fmt, check, test, clippy only
./scripts/check.sh --skip-docker     # Skip the image, promtool, actionlint and gitleaks
./scripts/check.sh --skip-audit      # Skip cargo audit/deny
./scripts/check.sh --skip-e2e        # Skip e2e smoke test
./scripts/check.sh --fail-fast       # Stop on first failure
```

See `./scripts/check.sh --help` for all options.

## Test Data Management

### Temporary Databases

```rust
use tempfile::tempdir;

let dir = tempdir().unwrap();
let db_path = dir.path().join("test.sqlite");
// Automatically cleaned up on drop
```

### Fixtures

| Folder | Content |
|--------|---------|
| `tests/fixtures/capture/` | `tcpdump.sh`, a stand-in for tcpdump: capturing needs privileges the tests do not have |
| `tests/fixtures/tls/` | Test PKI for the TLS and mTLS tests ([README](../tests/fixtures/tls/README.md)) |
| `tests/fixtures/netflow/` | Datagrams of a real exporter in NetFlow v5, v9 and IPFIX, and the values nfdump reads in them ([README](../tests/fixtures/netflow/README.md)) |

### Mock Time

```rust
// For time-dependent tests
use chrono::{DateTime, Utc, TimeZone};

let fixed_time = Utc.with_ymd_and_hms(2024, 1, 15, 10, 30, 0).unwrap();
// Use in tests instead of Utc::now()
```

For timers, see [A test that fails only in the CI](#a-test-that-fails-only-in-the-ci).

## Debugging Tests

### Run with Output

```bash
# Show stdout/stderr
cargo test test_name -- --nocapture

# Show test output on failure
cargo test test_name -- --show-output
```

### Debug Single Test

```bash
# With rust-gdb
cargo test --no-run
rust-gdb target/debug/deps/test_binary-<hash>
```

### Test Logs

```bash
# Enable test logging
RUST_LOG=debug cargo test test_name -- --nocapture

# Specific crate
RUST_LOG=netwatch=debug cargo test test_name
```

## Test Coverage

```bash
# Install cargo-tarpaulin
cargo install cargo-tarpaulin

# Generate coverage
cargo tarpaulin --out Html

# View report
open tarpaulin-report.html
```

## Performance Tests

```bash
# Run benchmarks (if any)
cargo bench

# Profile tests
cargo test --profile release
```

## Test Best Practices

1. **Isolation**: Each test uses its own database
2. **Determinism**: No random values, fixed seeds
3. **Speed**: Unit tests < 100ms, integration < 5s
4. **Clarity**: Descriptive test names (`test_what_when_then`)
5. **Cleanup**: Use `tempfile` for automatic cleanup
6. **Async**: Use `#[tokio::test]` for async tests
7. **No flakiness**: No timing dependencies, no external services

## See Also

- [OPERATIONS.md](OPERATIONS.md) - Operational procedures
- [API.md](API.md) - API reference for HTTP tests
- [CONFIGURATION.md](CONFIGURATION.md) - Test configuration
- [README.md](../README.md) - Quick start
- `./scripts/check.sh --help` - Validation script options