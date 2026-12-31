# Netwatch Project Structure

Where each thing is. How the parts work together is in [ARCHITECTURE.md](ARCHITECTURE.md).

| Path | Content |
|------|---------|
| `src/` | The crate: library (`lib.rs`) and binary (`main.rs`) |
| `migrations/` | SQLite migrations, embedded in the binary. Append-only |
| `web/` | Web UI (`index.html`, `app.js`, `style.css`), embedded in the binary |
| `tests/` | Rust integration tests (`*.rs`), browser tests (`web_ui.test.cjs`), script tests (`*_test.py`), what several tests share (`support/`) and `fixtures/` |
| `scripts/` | Checks (`check.sh`, `e2e_smoke.sh`, `compose_smoke.sh`, `load_test.sh`…), backups, API tokens, demo and release version |
| `docs/` | Documentation. `audits/`, `checkpoints/`, `CHANGES_MADE.md` and `ARCHITECTURE_AND_FUNCTIONAL_TESTS.md` are historical, and so is `AUDIT_REPORT.md`, in the root |
| `.github/workflows/` | `ci.yml`, `stack.yml` (the Compose stack) and `release.yml` |
| `.claude/` | Reviewers and skills for Claude Code ([why these](CLAUDE_CODE_TOOLING.md), in Spanish) |
| `prometheus/`, `grafana/`, `alertmanager/` | Configuration of the Compose stack: rules and their tests, dashboards, routing |
| `compose.yaml`, `Dockerfile` | Stack (profiles `core`, `observability`, `messaging`, `full`) and image |
| `config.example.yaml` | Every option, commented. `config.yaml` is local and is not versioned |

## Modules (`src/`)

| Area | Modules |
|------|---------|
| Entry and configuration | `main.rs` (CLI, server, jobs, shutdown), `lib.rs`, `config.rs`, `logging.rs`, `reload.rs` (SIGHUP), `command.rs` (commands of the system) |
| API | `api.rs`, `incident_api.rs`, `topology_api.rs`, `server.rs` and `tls.rs` (HTTPS), `auth.rs`, `rate_limit.rs` |
| Persistence | `storage.rs`, `retention.rs` (what is deleted, and when), `storage_watch.rs`, the `*_store.rs` and `json.rs` (JSON that is the same each time) |
| Checks | `scheduler.rs`, `monitoring_jobs.rs`, `monitoring/`, `check_recorder.rs`, `state_tracker.rs`, `check_now.rs` (what somebody asks for), `certificates.rs`, `ssrf.rs` |
| Events and incidents | `events.rs`, `event_recorder.rs`, `incidents.rs`, `unwatched.rs`, `root_cause.rs`, `timeline.rs`, `incident_report.rs` |
| Alerts | `alerts.rs`, `silences.rs`, `slo.rs`, `notifications.rs`, `alertmanager.rs` |
| Telegram | `telegram_config.rs`, `telegram_api.rs`, `telegram_text.rs`, `telegram_bot/`, `overview.rs`, `assistant.rs` (the model that answers) |
| Network | `discovery/` (`linux/`, `macos.rs`, `windows.rs`), `topology.rs`, `topology_builder.rs`, `topology_neighbors.rs`, `topology_store.rs`, `neighbor_store.rs`, `inventory.rs`, `drift.rs`, `mac.rs` |
| SNMP and capacity | `snmp.rs`, `snmp_jobs.rs`, `snmp_store.rs`, `snmp_traps.rs`, `traffic.rs`, `capacity_interfaces.rs`, `capacity_devices.rs`, `capacity_planning.rs`, `capacity_watch.rs` |
| Anomalies | `anomaly.rs` |
| Traffic | `netflow.rs`, `flows.rs`, `flow_rules.rs`, `capture.rs` |
| Multi-site | `upstream.rs` (agent), `multisite.rs` and `agent_watch.rs` (central) |
| Metrics | `metrics.rs`, `monitoring/metrics.rs`, `state_metrics.rs`, `observability.rs` |
