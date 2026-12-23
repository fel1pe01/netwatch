# Netwatch — Agent Guide

Rust network monitoring agent (Tokio + Axum + SQLite). Linux/WSL target. Discovers interfaces/routes, runs ICMP/TCP/DNS/HTTP/TLS checks, SNMP v2c/v3 polling, topology graph, drift detection, anomaly detection, capacity planning, alerting, incident correlation, Prometheus metrics, REST API.

---

## Developer Commands

Run these yourself — don't ask the user.

| Task | Command |
|------|---------|
| Clean build | `cargo clean` |
| Format check | `cargo fmt --check` |
| Lint (strict) | `cargo clippy --all-targets --all-features -- -D warnings` |
| Unit + integration tests | `cargo test --locked --all-targets --all-features --no-fail-fast` |
| Doc tests | `cargo test --locked --doc --all-features` |
| Release build | `cargo build --locked --release` |
| E2E smoke test | `./scripts/e2e_smoke.sh` (needs release binary) |
| Local web UI demo (secrets from `.env`) | `./scripts/web_demo.sh [--test-webhook]` |
| API tokens (create/list/rotate/revoke/verify) | `./scripts/api_token.py create NAME --role operator` (see `docs/AUTH.md`) |
| Python script tests | `python3 -m unittest discover -s tests -p '*_test.py' -v` |
| **Full pre-push validation** | `./scripts/check.sh` |
| Quick iteration | `./scripts/check.sh --quick` |
| Skip Docker (WSL w/o Docker Desktop) | `./scripts/check.sh --skip-docker` |
| Skip security tools | `./scripts/check.sh --skip-audit` |
| Skip E2E | `./scripts/check.sh --skip-e2e` |
| Dirty working tree | `./scripts/check.sh --allow-dirty` (otherwise it exits 3, INCOMPLETE) |

**A task is not done until `fmt`, `clippy`, `test`, and `build --release` all pass.** CI also runs `npm run test:web`, the Python script tests and `./scripts/backup_restore_drill.sh`: run them too when you touch `web/`, `scripts/*.py` or storage/backup code.

---

## Project Structure

```
src/
  main.rs              # CLI entry, server setup, job registration
  lib.rs               # Re-exports
  config.rs            # Config structs, env var overrides, YAML loading
  logging.rs           # tracing init
  storage.rs           # SQLite + sqlx migrations (embedded via sqlx::migrate!)
  api.rs               # Axum router, REST endpoints
  metrics.rs           # Prometheus metrics (AppMetrics + health check metrics)
  scheduler.rs         # Async job scheduler with concurrency limit
  events.rs            # EventBus (broadcast), CheckEvidence, EntityType
  incidents.rs         # IncidentEngine, IncidentStore, state machine
  incident_report.rs   # `incident report` CLI: timeline, measurements, redaction
  silences.rs          # Maintenance silences (store, matching, audit)
  slo.rs               # Availability, error budget, burn rate
  state_metrics.rs     # Prometheus gauges from DB state (incidents, silences, SNMP, SLO)
  drift.rs             # DriftDetector (expected vs actual)
  topology.rs/.builder.rs/.store.rs  # Graph + Mermaid/DOT/JSON export
  snmp.rs              # SNMP v2c/v3 collector (system + IF-MIB), rate calculator
  snmp_jobs.rs         # Per-target SNMP polling jobs -> store + check results
  snmp_store.rs        # snmp_devices / snmp_interfaces persistence
  capacity_planning.rs # Linear regression, time-to-saturation, reports
  anomaly.rs           # Spike/drift/pattern-break detection, baselines
  alerts.rs            # AlertEngine: 6 rule types, cooldown, dedup
  notifications.rs     # TelegramNotifier (rate limited, retry/backoff)
  observability.rs     # Grafana/Prometheus links for the web UI: URLs, health + frame probes
  ssrf.rs              # SSRF protection (CIDR/hostname allow/block lists)
  rate_limit.rs        # IP-based rate limiter (dashmap)
  auth.rs              # Token auth (optional), public paths
  tls.rs               # TLS config loading (rustls)
  monitoring/          # ICMP, TCP, DNS, HTTP, TLS check implementations
  discovery/           # Linux /sys/class/net + /proc/net/route parsing
  monitoring_jobs.rs   # Registers check jobs from config; discovery persist task
  check_recorder.rs    # Every check result goes through here: hysteresis, check_results, event
  state_tracker.rs     # Hysteresis: down after N failures, up after M successes
  service.rs           # Service status tracked independently from hosts
  event_recorder.rs    # Persists every EventBus event in events_v2
  root_cause.rs        # Root-cause hypotheses for incident correlation
  alertmanager.rs      # Alertmanager webhook payloads and Telegram formatting
  telegram_bot.rs      # Telegram bot client (sanitized errors, no token in URLs)
  telegram_config.rs   # Telegram settings, from env/.env only
  traffic.rs           # Interface traffic ranking from SNMP history
  capacity_interfaces.rs # Per-interface capacity trend from SNMP history
web/                   # Static UI (index.html, app.js, style.css), embedded with include_str!
tests/                 # Rust integration tests, web UI tests (web_ui.test.cjs), script tests (*_test.py)
scripts/
  check.sh             # Full CI replica (fmt, check, test, doc-test, clippy, release, audit, deny, e2e, docker)
  e2e_smoke.sh         # Smoke checks against the release binary (CLI, HTTP, metrics, topology)
  web_demo.sh          # Local web UI + Telegram demo; reads TELEGRAM_*/NETWATCH_WEB_TOKEN from .env
  api_token.py         # API tokens: value in .env, "${VAR}" reference in auth.tokens (docs/AUTH.md)
  known-failures.txt   # Allowlisted flaky tests
migrations/            # SQL (append-only, never edit applied migrations)
docs/                  # Architecture, roadmap, implementation status, testing
prometheus/            # prometheus.yml + rules
grafana/               # Provisioning + dashboards
alertmanager/          # Alertmanager config
compose.yaml           # Full stack: netwatch, prometheus, grafana, alertmanager, kafka (profiles)
Dockerfile             # Multi-stage, non-root, healthcheck
```

---

## Code Rules

- **No `unwrap()`/`expect()` outside tests** — use `thiserror` (library) / `anyhow` (binary).
- **Logs via `tracing`** — never `println!` except CLI command output.
- **Metrics cardinality bounded** — only `protocol` label on health check metrics; no IPs, hosts, targets as labels.
- **SSRF protection** — all outbound HTTP/DNS/TCP/TLS go through `SsrfPolicy`; config in `ssrf:` section.
- **New dependencies** — justify and verify not redundant; `cargo deny` enforces bans/licenses.
- **Public API / config format changes** — update docs (`docs/*.md`, `README.md`) and tests.
- **All network/SNMP/config input is untrusted** — validate, limit sizes, enforce timeouts.
- **Migrations are append-only** — never edit files already applied.

---

## Workflow

1. **Start**: run `cargo clean`. Repeat if build/test results look suspicious.
2. **Read before editing** — `rg` to verify assumptions.
3. **Small, verifiable changes** — one logical topic per commit.
4. **Add/update tests** with every behavioral change.
5. **Update docs** (`docs/*.md`, `README.md`, `AUDIT_FINAL_REPORT.md`) if real state changes.
6. Informe de cierre: debe construirse pegando la salida LITERAL de `git show --stat HEAD`, `ls tests/` y el total de tests medido. Prohibido mencionar archivos, tests o cifras que no aparezcan en esa salida. Si un archivo o endpoint no existe, se dice que no existe.
7. Informe de cierre: copia la salida literal de los comandos; nunca escribas hashes, totales ni listados de memoria.
8. No des por cerrado un sub-paso con `git status --short` distinto de vacío.
9. **Never mark "done"** in docs unless connected, tested, and verified.
10. **Pre-push**: run `./scripts/check.sh` (or `--skip-docker` on WSL without Docker Desktop).

---

## Configuration

- File: pass it with `--config <PATH>` (usually `--config config.yaml`; `config.yaml` is local and gitignored). Without `--config` the binary uses built-in defaults and reads no YAML: there is no automatic lookup of `config.yaml` or `netwatch.yaml`.
- Example: `config.example.yaml`
- Env overrides: `NETWATCH_STORAGE_PATH`, `NETWATCH_LOG_LEVEL`, `NETWATCH_LISTEN` — applied after the YAML with `--config`, and on top of the built-in defaults without it (`Config::apply_env_overrides`).
- `${VAR:-default}` expansion in YAML
- **Secrets via env vars** — never hardcode in config (see `config.example.yaml` for Telegram, SNMPv3)

Key sections:
- `agent.listen` — HTTP bind address
- `storage.path` — SQLite file
- `discovery.enabled/interval` — interface/route discovery
- `health.interval` — legacy ICMP check interval
- `synthetic_checks` — HTTP/HTTPS/DNS/TCP/TLS checks; metrics carry the total duration by protocol, and HTTP/HTTPS checks also their measured phases (DNS, connect, TLS, TTFB)
- `scheduler.concurrency` — max concurrent jobs
- `anomaly` — detector config (spike, drift, pattern break)
- `alert` — rules (Down, Up, LatencyThreshold, LatencyPercentile, FailureRate, SustainedDegradation)
- `capacity` — linear regression, reports
- `ssrf` — CIDR/hostname allow/block, DNS rebinding protection
- `rate_limit` — IP-based, excluded paths
- `auth` — optional token auth, public paths
- `tls` — HTTPS server cert/key
- `snmp` — `targets[]` (v2c/v3, secrets via `${VAR}`), polled every `interval`, optional history; targets must pass `ssrf.*`

---

## Testing

- **Unit/integration**: `cargo test` — 399 tests (measured 2026-12-23) (config, storage, scheduler, discovery, monitoring, HTTP, metrics cardinality, drift, anomaly, capacity, incidents, root cause, notifications, CLI, default config, persistence, inventory endpoints, discovery persist, telegram config, telegram notifier, telegram API + Alertmanager webhook, Grafana/Prometheus observability API, embedded migrations)
- **E2E smoke**: `./scripts/e2e_smoke.sh` against the release binary; `/api/v1/vlans` is a real check since 2026-12-23 (it was the only NOT IMPLEMENTED one). Measure the totals, do not copy them
- **Known failures**: listed in `scripts/known-failures.txt` (basename only, one per line, `#` comments)
- **CI parity**: `scripts/check.sh` mirrors `.github/workflows/ci.yml` (if present); keep in sync
- **Test DB isolation**: each test uses `tempfile::tempdir()` for SQLite

---

## Docker / Compose

- **Dockerfile**: multi-stage, `rust:1.99.0-bookworm` builder → `debian:bookworm-slim` runtime, non-root user, healthcheck
- **Image tag for validation**: `netwatch:check` (built fresh each `check.sh` run)
- **Compose profiles**: `core`, `observability`, `messaging`, `full`
- **WSL2 + Docker Desktop**: enable WSL Integration in Docker Desktop Settings → Resources → WSL Integration
- **Skip Docker in CI replica**: `./scripts/check.sh --skip-docker`

---

## Key Implementation Notes

| Area | Status | Notes |
|------|--------|-------|
| ICMP monitoring | ✅ | System `ping` binary; Linux only; no raw socket fallback |
| TCP/DNS/HTTP/TLS | ✅ | Total duration by protocol; HTTP/HTTPS phases (DNS, connect, TLS, TTFB) measured, stored in `check_results` and exported as `netwatch_synthetic_check_phase_duration_seconds{protocol,phase}` |
| SNMP | ✅/⚠️ | v2c/v3 polling, rates, API; no counter history or inventory model |
| Discovery | ✅ | Linux `/sys/class/net` + `/proc/net/route` |
| Topology | ✅ | Graph from discovery; Mermaid/DOT/JSON export; `DependsOn`/`GatewayOf` edges for incident correlation |
| Scheduler | ✅ | Jobs for ICMP, HTTP, DNS, TLS, synthetic, topology, SNMP, anomaly, capacity, alerts, service checks |
| EventBus | ✅ | Broadcast (1000); topology changes, check results, anomaly events, alert events |
| Alert engine | ✅ | 6 rule types, cooldown, dedup, emits `ThresholdBreached`/`ThresholdRecovered` |
| Notifications | ✅ | Telegram (HTML, rate limit, exponential backoff retry) |
| Incident engine | ✅ | State machine, auto-resolve, correlation via topology gateway edges |
| Drift detection | ✅ | Expected vs actual; JSON/Markdown export |
| Anomaly detection | ✅ | Spike, drift, pattern break; baselines; event emission; false positive tracking pending |
| Capacity planning | ✅ | Linear regression, time-to-saturation, markdown/JSON reports; confidence intervals pending |
| Auth on API | ✅ | Token-based (Bearer), roles (Admin/Operator/Viewer), public paths `/health`, `/metrics` |
| TLS on API | ✅ | HTTPS with rustls on the same port (`tls.enabled`), TLS 1.2/1.3, optional mTLS; fail-closed if the certificate cannot be loaded |
| Config reload | ✅ | `SIGHUP` applies log level, tokens, rate limit and TLS certificate (`src/reload.rs`); the rest needs a restart |

---

## Common Gotchas

- **Port 8080 conflict**: E2E fails if another netwatch is running. Stop it first.
- **Metrics cardinality tests** fail if you add labels like `host`, `target`, `ip` to health check metrics.
- **SSRF blocks private IPs by default** — synthetic checks to `10.x`, `192.168.x`, `127.0.0.1` need `allow_loopback: true` or `allowed_cidrs` in config.
- **ICMP needs `ping` binary** — present in `iputils-ping` (Dockerfile installs it).
- **SQLite WAL mode** — `netwatch.sqlite-wal`/`-shm` files appear; don't commit them.
- **`cargo clean` before `check.sh`** — required for true CI parity (clean build from scratch).
- **`known-failures.txt`** — only suppresses "known" label in summary; tests still run and fail.
- **Toolchain drift**: CI may use newer `stable` than local; pin `RUST_TOOLCHAIN` in CI if needed.
- **`.env` is auto-loaded** (`dotenvy`, from the working directory or a parent) at startup; variables already set in the process environment win.
- **`${VAR}` is expanded in the whole YAML text, comments included**: a commented `"${X}"` without default makes startup fail if `X` is unset.
- **Migrations are embedded** (`storage::MIGRATOR` = `sqlx::migrate!`, `build.rs` reruns on `migrations/` changes): the binary works from any directory; a stale `/data/migrations` in an old Docker volume is ignored.
- **Grafana in the web UI needs `GF_SECURITY_ALLOW_EMBEDDING=true`** (set in `compose.yaml`); a Grafana container created before that keeps `X-Frame-Options: deny` until recreated.
- **Default bind is 127.0.0.1:8080** (`config.rs`, `config.example.yaml`); `compose.yaml` sets `0.0.0.0:8080` inside the container.

---

## References

- `README.md` — quick start, status table, security advisories
- `docs/ARCHITECTURE.md` — module boundaries, data flows
- `docs/ROADMAP.md` — 16 objectives, phases, acceptance criteria
- `docs/IMPLEMENTATION_STATUS.md` — per-objective verification with code refs
- `docs/ARCHITECTURE_AND_FUNCTIONAL_TESTS.md` — full code-backed audit
- `docs/DEVELOPMENT.md` — this guide in long form
- `docs/TESTING.md` — test organization, fixtures
- `docs/OPERATIONS.md` — deployment, backup/restore, monitoring
- `docs/CONFIGURATION.md` — config reference
- `AUDIT_FINAL_REPORT.md` — latest audit summary

---

## ⚠️ Estado actual (2026-11-22)

**BUILD VERIFICADO** — 399 tests pass (medido 2026-12-23), 56/57 E2E checks pass (1 NOT IMPLEMENTED: `/vlans`), build clean.

| Component | Status |
|-----------|--------|
| TLS on API | ✅ HTTPS (`tls.enabled`) with optional mTLS; fail-closed if the certificate cannot be loaded (`tests/api_tls_tests.rs`) |
| SNMP collector | ✅ v2c/v3 polling verified against a mock agent; ⚠️ no history/inventory |
| Scheduler → checks → SQLite → events | ✅ **Complete** — jobs run with hysteresis (down after N failures, up after M successes from confirmed down); persist to check_results/events_v2 via CheckResultWriter actor; load last state from DB on startup; REST endpoints /api/v1/checks, /api/v1/events with pagination and filters; retention pruning job; **persistence verified: 5 tests confirm check_results/events_v2 survive restart, migrations on empty/existing DB, load_last_state after restart, pruning preserves recent data** |
| Auth on API | ✅ Token-based (Bearer), roles, public paths `/health`, `/metrics` |
| Default bind | `127.0.0.1:8080` — secure by default |
| /health, /metrics | Public (no auth required) — by design |

Run `./scripts/check.sh` to verify before push.