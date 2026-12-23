# Netwatch Implementation Status

This document provides a verifiable, code-referenced status for each of the 16 strategic objectives and their constituent functionalities.

## Update 2026-12-23 (supersedes everything below where they disagree)

| Objective | Change | Evidence |
|-----------|--------|----------|
| 8 Engineering | HTTPS on the API (`tls.enabled`, TLS 1.2/1.3, ALPN h2/http1.1, optional mTLS; fail-closed); rate limiter keyed on the TCP peer (`trusted_proxies` for `X-Forwarded-For`); SSRF policy blocks IPv4-mapped, unspecified and IPv6 private addresses and takes IPv6 CIDRs | `tests/api_tls_tests.rs`, `tests/cli_tests.rs::cli_serve_https_when_tls_is_enabled`, unit tests in `src/rate_limit.rs` and `src/ssrf.rs` |
| 4 Stack | Bot API base URL configurable (`telegram.api_base_url`, `TELEGRAM_API_BASE_URL`); `compose_smoke.sh` runs a mock Bot API and checks Alertmanager → webhook → Telegram forwarding in the stack (the real Telegram API is still unverified) | `scripts/compose_smoke.sh`, `tests/notification_delivery_tests.rs::the_configured_api_base_url_is_used` |
| 5 SNMP | CPU and memory from UCD-SNMP-MIB (net-snmp) when HOST-RESOURCES-MIB lacks them; VLAN model: Q-BRIDGE-MIB VLANs and PVIDs per device (`snmp_vlans`, `pvid` in `snmp_interfaces`) and the host's VLAN interfaces, on `GET /api/v1/vlans` (no longer a placeholder); trap/inform receiver (`snmp.traps`: traps v1/v2c/v3, informs v2c/v3, communities and SNMPv3 users, allowed sources, rate limit, bounded storage, `snmp_trap` events, `GET /api/v1/snmp/traps`, immediate poll on linkDown/linkUp) | `tests/snmp_tests.rs::ucd_snmp_mib_fills_in_what_host_resources_lacks`, `vlans_and_port_vlan_ids_come_from_q_bridge_mib`, `vlans_are_stored_replaced_and_served_by_the_api`, `link_traps_trigger_an_immediate_debounced_poll`, `tests/snmp_trap_tests.rs`, unit tests in `src/discovery/vlans.rs` and `src/snmp_traps.rs` |
| 16 DR | Stack backup and restore: `scripts/backup_stack.sh` (SQLite copied with netwatch paused, Prometheus snapshot through the admin API, Grafana data, Alertmanager silences, sha256 manifest, `--keep N`) and `scripts/restore_stack.sh` (verifies everything first, restores each volume keeping its owner, recreates silences). Drill in `compose_smoke.sh`: backup → `down -v` → `up` → restore, data of the four components back; RTO 9.2-11.8 s (three runs), Prometheus RPO one scrape after `kill -9` (WAL) and backup interval + 21-23 s after losing the volume. Not in CI | `scripts/compose_smoke.sh`, `docs/OPERATIONS.md` |
| 9 Multi-site | Agents (`upstream.enabled`) queue every result and event in SQLite and forward them, with their topology, to a central (`collector.enabled`): one token per agent (role `agent`), optional mTLS, deduplication, heartbeats, `GET /api/v1/agents`, `/agents/results`, `/agents/events`, `/agents/topology`, `/api/v1/sites/compare`; "Multi-sitio" page in the web UI; two alert rules | `tests/multisite_tests.rs` (including both binaries end to end), unit tests in `src/multisite.rs` and `src/upstream.rs`, `tests/web_ui.test.cjs`, `prometheus/tests/netwatch_rules_test.yml` |
| 14 Capacity | CPU/memory history per SNMP device (`snmp_device_history`, same interval and retention as the interface history) and its trend: `GET /api/v1/capacity/devices` (CPU 80 %, memory 85 % by default, time to threshold with 95 % interval), `GET /api/v1/snmp/devices/history` | `tests/traffic_tests.rs::device_cpu_and_memory_trends_report_time_to_threshold`, `tests/snmp_tests.rs::pipeline::history_is_sampled_for_up_interfaces_only_and_pruned` |
| 13 Synthetic | HTTP/HTTPS checks measure DNS, connect, TLS and TTFB (hyper + rustls), store them in `check_results` and export `netwatch_synthetic_check_phase_duration_seconds{protocol,phase}`; every hop and every resolved address is validated by the SSRF policy; per-check `ca_file`. TLS checks: name verification left to rustls (wildcards and IP targets no longer fail), `verify_hostname: false` works, phases measured | `tests/http_probe_tests.rs`, `tests/tls_check_tests.rs`, `tests/metrics_cardinality_test.rs::synthetic_check_metrics_carry_no_target` |

## Update 2026-12-22

| Objective | Change | Evidence |
|-----------|--------|----------|
| 1 SLO | Packet loss and jitter from `icmp` synthetic checks (`count` echo requests per run); percentiles and loss/jitter per window in `GET /api/v1/slo` | `tests/core_wiring_tests.rs::test_scheduled_icmp_check_persists_loss_and_jitter`, `tests/slo_tests.rs` |
| 2 Topology | Incremental reconcile with deterministic ids, derived states, gateway pings, `GET /api/v1/subnets` and `/gateways` | `tests/topology_reconcile_tests.rs` |
| 3 Incidents | Notifications through a queue with retries (429 `retry_after`, 5xx), ack/resolve/close notified, event loss counted | `tests/notification_delivery_tests.rs`, `tests/event_pipeline_tests.rs` |
| 4 Stack | Compose stack validated on an isolated copy; rules unit-tested with promtool (CI docker job); alerts for storage, event loss and notifications | `scripts/compose_smoke.sh`, `scripts/check_observability.sh`, `prometheus/tests/netwatch_rules_test.yml` |
| 8 Engineering | Load test (p99 17.5 ms, peak RSS 39.3 MB with 1000 checks); synthetic check histograms labelled by `protocol` instead of `target`; no `unwrap()`/`expect()` outside tests except the `Lazy` metric registration; the root-cause path search can no longer loop forever; TLS checks survive a partly unreadable system trust store; the Telegram bot stops without waiting for a backoff, and its tests use a local mock instead of the real API | `scripts/load_test.sh`, `tests/metrics_cardinality_test.rs::synthetic_check_metrics_carry_no_target`, unit tests in `src/root_cause.rs`, `src/monitoring/tls.rs` and `src/rate_limit.rs`, `tests/telegram_bot_tests.rs::shutdown_interrupts_the_backoff_after_a_failed_poll` |
| 12 Maintenance | Subnet and tag selectors; monthly (`days_of_month`) and n-th weekday recurrences; IANA time zones with DST | `tests/silence_tests.rs` |
| 13 Synthetic | The DNS/TCP/TLS/TTFB histograms of HTTP checks are gone: they were fixed fractions of the total, not measurements. Only the total duration by `protocol` is exported; the dashboard panel that plotted the phases shows the measured total p50/p95/p99. Dashboards group by `protocol` (not `target`) and the scheduler panels by `exported_job`; a test checks that every grouping label exists on the metric | `src/monitoring/http.rs` (`HttpPhaseTimings`), `tests/observability_assets_tests.rs` |
| 14 Capacity | Exponential trend model when it fits much better than the linear one; saturation dates without overflow | `tests/capacity_tests.rs` |
| 16 DR | Drill with the binary: the API serves the restored data; RTO ≈ 10 s for a 342 MB database | `scripts/backup_restore_drill.sh` (`NETWATCH_BIN`), `docs/OPERATIONS.md` |

Verified 2026-12-23: 399 Rust tests pass (0 failed, 0 ignored), 18 web UI tests, 9 Python script tests, `clippy -D warnings` and `fmt` clean, E2E 56 passed / 0 failed / 1 not implemented (`/api/v1/vlans`).

## Update 2026-12-18 (supersedes the per-objective tables below where they disagree)

| Objective | Change | Evidence |
|-----------|--------|----------|
| 5 SNMP | v2c/v3 polling of system + IF-MIB, rates/utilization, `snmp` check results, API. **Not done:** traps, VLAN model | `src/snmp.rs`, `src/snmp_jobs.rs`, `tests/snmp_tests.rs` |
| 1 SLO | Availability, error budget, burn rate (fast/slow classification), maintenance exclusion, burn-rate alerts via `slo.objectives`. **Not done:** packet loss/jitter, configurable thresholds | `src/slo.rs`, `GET /api/v1/slo`, `tests/slo_tests.rs` |
| 2 Topology | `GET /api/v1/topology` returns the persisted graph | `src/api.rs` `topology_handler`, `tests/incident_api_tests.rs` |
| 3 Incidents | HTTP API: list, get, acknowledge, resolve, close (operator role) | `tests/incident_api_tests.rs` |
| 3/10 Hypotheses | Routes with path parameters were unreachable (`{id}` syntax on axum 0.7); fixed to `:id` | `hypothesis_routes_with_path_params_are_reachable` |
| 12 Maintenance | One-off and weekly recurring (UTC) silences (API, engine suppression, deferred re-evaluation, audit trail, stale-silence alert). **Not done:** subnet/tag matching, other time zones | `src/silences.rs`, `tests/silence_tests.rs` |
| 15 Incident reports | `netwatch incident report <id>` (markdown/json, redacted) | `src/incident_report.rs`, `tests/incident_report_tests.rs` |
| 16 DR | SQLite backup/restore scripts with verification + drill in CI, also against the running API after a restore; SQLite RTO measured (≈ 10 s for 342 MB). **Not done:** Prometheus/Grafana/Kafka scripts, full-stack restore, Prometheus RPO/RTO | `scripts/backup.sh`, `scripts/restore.sh`, `scripts/backup_restore_drill.sh` |


**Status Definitions:**
- **Implemented** — Connected to execution flow, behavior verifiable, tests exist
- **Partial** — Code exists but not integrated, or missing critical pieces
- **Planned** — No functional implementation; design only
- **Blocked** — Concrete impediment identified

---

## Summary Table

| # | Objective | Global Status | Key Gaps |
|---|-----------|---------------|----------|
| 1 | Continuous Monitoring & SLA/SLO | **Implemented** (availability, error budget, burn-rate alerts, p50/p95/p99, ICMP loss/jitter, maintenance exclusion; simulated-day test) | Burn-rate thresholds fixed at 14.4/6 |
| 2 | Live Topology Map | **Implemented** (incremental reconcile, Mermaid/DOT/JSON exports, derived states, gateway checks, `/topology`, `/subnets`, `/gateways`) | — |
| 3 | Event & Incident Engine | **Implemented** (typed events, state machine, persistence, alert rules, deduplication, cooldown, auto-resolve, correlation, Telegram/Alertmanager notifiers, root cause tracking) | — |
| 4 | Deployable Observability Stack | **Partial** (stack validated with `scripts/compose_smoke.sh`; rules unit-tested with promtool in CI) | Device-detail/topology dashboards; Telegram verified only against a mock |
| 5 | Inventory & SNMP Monitoring | **Implemented** (SNMP v1/v2c/v3 polling, rates, history, vendor and inventory metadata, HOST-RESOURCES/UCD-SNMP CPU and memory, Q-BRIDGE VLAN model, traps and informs of every version, API; updated 2026-12-23) | Device model (only the vendor is derived) |
| 6 | Traffic Analysis & Consumption | **Implemented** (SNMP interface ranking; since 2026-12-23 NetFlow v5/v9 and IPFIX collector, top talkers, services, scan/spike detectors and on-demand PCAP captures) | No sFlow (out of scope) |
| 7 | Intelligent Anomaly Detection | **Implemented** (spike/drift/pattern break detection, baselines, EventBus, scheduler, incident correlation, deduplication, constant-series handling; unit tests passing) | Detector registry, false positive tracking, pattern break config exposure |
| 8 | Professional Software Engineering | **Partial** (CI with fmt/clippy/tests/E2E/Docker/promtool/audit/deny; load test and resilience test) | Release/SBOM/signing workflow written but never run; objectives 6 and 9 have no tests (not implemented) |
| 9 | Distributed & Multi-site Monitoring | **Implemented** (2026-12-23: agents with a local outbox, collector, site comparison) | Remote results do not open incidents at the central (each agent opens its own) |
| 10 | Root Cause Analysis | **Implemented** (RootCauseAnalyzer, Hypothesis model, operator confirmation API, DependsOn edges implemented, 8/8 tests passing) | Symptom grouping, unified timeline query |
| 11 | Change Audit & Drift Detection | **Implemented** (drift detection complete, JSON/Markdown export) | Expected inventory config, drift→incident correlation |
| 12 | Maintenance & Change Management | **Implemented** (silence engine, auto-expiry, entity/type/subnet/tag selectors, weekly/monthly/n-th weekday calendars in IANA time zones, deferred alerts) | — |
| 13 | Synthetic Service Monitoring | **Implemented** (HTTP/HTTPS/DNS/TCP/TLS collectors with total-duration metrics by protocol, measured HTTP phases DNS/connect/TLS/TTFB, integrated with scheduler via config; Service model for decoupled status tracking) | DNSSEC, TCP banner/STARTTLS, OCSP |
| 14 | Capacity Planning | **Implemented** (linear regression with timestamps, time-to-saturation, markdown/JSON reports, scheduler job, CLI/API exposed, nominal_capacity config, capacity_source tracking; exponential model; interface and, since 2026-12-23, device CPU/memory trends with 95 % intervals) | Intervals in the latency-based planner; step changes/seasonality |
| 15 | Reproducible Incident Reports | **Implemented** (`netwatch incident report`, markdown/json, redacted, topology change timeline) | — |
| 16 | Verified Disaster Recovery | **Implemented** (SQLite backup/restore verified in CI, also against the API; stack backup/restore scripts with a documented drill since 2026-12-23; RPO/RTO measured per component) | Stack drill not in CI; Kafka not backed up (unused by netwatch); encryption documented, not built in |

---

## Detailed Status by Objective

### Objective 1: Continuous Monitoring & SLA/SLO

**Global Status:** Partial (P0 foundation complete; SLO calculations P1; percentile queries implemented)

| Functionality | Status | Evidence / Gap |
|---------------|--------|----------------|
| Periodic check execution | ✅ | `Scheduler` instantiated in `main()` via `Scheduler::new()`; health check jobs registered in `register_monitoring_jobs()`; runs every configured interval |
| Check persistence | ✅ | `CheckResultWriter` actor persists to `check_results`/`events_v2`; verified by integration test |
| Availability calculation | ✅ | `Storage::get_availability_stats()` in `storage.rs:140-170` computes `successful/total` per window |
| Latency percentiles (p50/p95/p99) | ✅ | `Storage::compute_percentile()` in `storage.rs:115-138` computes from raw observations |
| Packet loss tracking | ❌ | ICMP/TCP results have `success` boolean; no loss % (P1) |
| Jitter measurement | ❌ | Not implemented (P1) |
| Error categorization | ✅ | `HealthCheckResult.error` captures timeout, connection refused, etc. |
| SLO targets per entity | ❌ | No SLO config in `Config` or DB (P1) |
| Error budget calculation | ❌ | No budget math (P1) |
| Burn rate detection | ❌ | No alerting engine (P1) |
| Planned downtime exclusion | ❌ | No maintenance window model (P1) |
| Service vs agent vs no-obs distinction | ❌ | All treated same (P1) |

**Tests:** Integration test `test_storage_init` verifies migrations; `http_metrics_after_icmp_check` / `http_metrics_after_tcp_check` verify metrics recording; E2E smoke test verifies scheduler execution and persistence.

**Next Verifiable Step:** Add availability view/query; implement percentile computation from raw observations; add SLO config.

---

### Objective 2: Live Topology Map

**Global Status:** Partial (graph built from discovery; exports implemented; Service nodes and DependsOn edges added)

| Functionality | Status | Evidence / Gap |
|---------------|--------|----------------|
| Device/interface/subnet/gateway graph | ✅ | `TopologyBuilder::build_from_discovery()` creates nodes/edges; `TopologyStore` persists |
| Visual states (online/degraded/offline/unknown) | ✅ | `NodeState` enum; state set from interface oper_status and SNMP if_oper_status |
| Relationship provenance + confidence | ✅ | `TopologyEdge` has `provenance: Provenance`, `confidence: f64`; set per source |
| Incremental discovery | ❌ | `build_from_discovery()` does full rebuild; no incremental diff against live graph |
| Change history | ✅ | `TopologyStore::create_snapshot()` stores versioned snapshots; `diff_with_latest()` compares |
| Snapshot comparison | ✅ | `TopologyGraph::diff()` computes added/removed/changed nodes/edges |
| Mermaid export | ✅ | `TopologyBuilder::export_mermaid()` in `topology_builder.rs:523` |
| Graphviz DOT export | ✅ | `TopologyBuilder::export_dot()` in `topology_builder.rs:568` |
| JSON export | ✅ | `TopologyBuilder::export_json()` in `topology_builder.rs:605` |
| Service nodes and DependsOn edges | ✅ | `TopologyNodeType::Service` added; `TopologyBuilder::add_service_dependency()` creates service nodes with DependsOn edges to devices |
| No physical inference without evidence | ✅ | Design principle; edges only from observed data (discovery, routing table, SNMP) |

**Tests:** None for topology exports; `tests/drift_tests.rs` tests drift detection which uses topology snapshots.

**Next Verifiable Step:** Add integration test for Mermaid export with known fixture; implement incremental discovery.

---

### Objective 3: Event & Incident Engine

**Global Status:** Partial (P1 — IncidentEngine complete; AlertEngine with 6 rule types; Telegram/Alertmanager notifiers unit-tested only; no silent event loss test)

| Functionality | Status | Evidence / Gap |
|---------------|--------|----------------|
| Typed event schema (versioned) | ✅ | `Event` struct with schema v1 in `src/events.rs:16-55`; includes id, schema_version, event_type, timestamps, entity, severity, state, source, evidence, dedup_key, correlation_id, trace_id, metadata |
| Incident lifecycle (open/ack/resolved/closed) | ✅ | `IncidentState` enum with valid transitions in `src/incidents.rs:16-27`; `Incident::transition()` enforces valid transitions |
| Alert rules (down, latency, loss, degradation, topology change) | ✅ | `AlertEngine` in `src/alerts.rs` with 8 conditions: `down`, `up`, `latency_threshold`, `latency_percentile`, `failure_rate`, `sustained_degradation`, `packet_loss`, `topology_change`; validated at startup; `tests/alert_rule_tests.rs` |
| Collector failure | ✅ | A job that fails `scheduler.consecutive_failures_threshold` times in a row (errors and panics) opens an incident until it works again, without a rule: `src/scheduler.rs`, `tests/event_pipeline_tests.rs::a_job_that_stops_working_opens_an_incident_until_it_works_again` |
| Correlation (gateway/subnet grouping) | ✅ | `IncidentEngine` holds back the alerts of what depends on something that is down (`GatewayOf`/`DependsOn` edges, transitive) and opens them if they outlive the outage; `tests/event_pipeline_tests.rs` and the unit tests of `src/incidents.rs` |
| Silences & maintenance windows | ✅ | `src/silences.rs` (Objective 12) |
| Cooldowns & deduplication | ✅ | `IncidentEngine` enforces 5-min cooldown via `cooldown_until`; dedup_key prevents duplicates; `AlertEngine` has per-rule cooldown and dedup |
| ACK with identity/timestamp | ✅ | `Incident::acknowledge(actor, reason)` in `src/incidents.rs:251` |
| Auto-resolve on recovery | ✅ | `IncidentEngine` resolves incidents on CheckCompleted/ThresholdRecovered events |
| Telegram adapter | ✅ | `TelegramNotifier` in `src/notifications.rs` with rate limiting, retry with exponential backoff, HTML formatting; single-attempt `send_once` used by `/api/v1/telegram/messages` and `/api/v1/telegram/alertmanager` (integration tests against a mock Bot API in `tests/telegram_api_tests.rs`; not verified against the real Telegram API) |
| Alertmanager webhook | ✅ | `/api/v1/alerts/webhook` (`alertmanager_webhook_handler` in `src/api.rs`) parses the real camelCase payload (`src/alertmanager.rs`), keeps the last 50 in memory (`/api/v1/alerts/received`) and optionally forwards to Telegram (`telegram.forward_alertmanager`); integration tests in `tests/telegram_api_tests.rs`. Not tested against a running Alertmanager |
| Event persistence with history | ✅ | `IncidentEngine` creates/updates incidents in DB; `IncidentStore` provides CRUD; `confirm_root_cause` function for operator hypothesis confirmation |
| No silent event loss | ❌ | `EventBus` uses bounded channel (1000); backpressure handling via `emit()` returning `Result` (no test) |
| Root cause hypothesis tracking | ✅ | `Incident` has `root_cause_hypothesis_id`, `root_cause_confirmed`, `root_cause_confirmed_at`, `root_cause_confirmed_by` fields; `confirm_root_cause` function |

**Tests:** 12 unit/integration tests in `tests/incident_tests.rs` passing (state machine, persistence, deduplication, auto-resolve, cooldown, silence, correlation_id, anomaly/threshold incident creation, transition history, root cause confirmation); 2 unit tests in `tests/notifications_tests.rs` (test_telegram_message_serialization, test_rate_limiter). No integration tests for Telegram/Alertmanager; no test for silent event loss.

---

### Objective 4: Deployable Observability Stack

**Global Status:** Partial (P1 — configs complete, **stack deployment untested — Docker not available in CI**)

| Functionality | Status | Evidence / Gap |
|---------------|--------|----------------|
| Multi-stage Dockerfile | ✅ | `Dockerfile` in repo root; multi-stage build; non-root user; healthcheck; **build verified but stack deployment not tested** |
| docker-compose with profiles | ✅ | `compose.yaml` with `core`, `observability`, `messaging`, `full` profiles; **syntax valid but stack deployment not tested** |
| Prometheus scrape config | ✅ | `prometheus/prometheus.yml` with scrape targets, rules, 30d retention; **config valid but not tested in stack** |
| Grafana provisioned datasources/dashboards | ✅ | `grafana/provisioning/datasources.yml`, `grafana/provisioning/dashboards.yml`, `grafana/dashboards/netwatch-overview.json`; **not tested in stack** |
| Alertmanager config | ✅ | `alertmanager/alertmanager.yml` with routes, receivers, inhibition rules; **not tested in stack** |
| Netwatch metrics exposed | ✅ | `/metrics` works; AppMetrics + health checks + scheduler metrics + synthetic check metrics |
| Cardinality control | ✅ | Only `protocol` label on health checks; `target` label on synthetic checks (bounded by config); enforced by tests |
| Persistent volumes | ✅ | Named volumes for netwatch-data, prometheus-data, grafana-data, alertmanager-data, kafka-data |
| Backup/restore procedure | ❌ | Not documented |

**Tests:** E2E smoke test verifies `/metrics` content (52/52 pass); Docker build verified. **Stack deployment NOT tested (Docker not available in CI environment).**

**Next Verifiable Step:** Test full stack deployment with `docker compose --profile full up`; add backup/restore scripts; verify Prometheus/Grafana/Alertmanager provisioning works end-to-end.

---

### Objective 5: Inventory & SNMP Monitoring

**Global Status:** Implemented (updated 2026-12-23): UCD-SNMP-MIB, the VLAN model and the traps and informs of every version were added

| Functionality | Status | Evidence / Gap |
|---------------|--------|----------------|
| SNMPv1 / v2c polling | ✅ | `src/snmp.rs`; `tests/snmp_tests.rs` (mock agent) |
| SNMPv3 authPriv / authNoPriv / noAuthNoPriv | ✅ | `snmpv3_auth_priv_works_and_wrong_secret_fails`, `v1_and_weaker_v3_security_levels_are_supported` |
| CPU / memory (HOST-RESOURCES-MIB, UCD-SNMP-MIB for what it lacks) | ✅ | `polls_system_and_interfaces_from_a_device`, `ucd_snmp_mib_fills_in_what_host_resources_lacks` |
| IF-MIB / ifXTable polling (status, speed, counters, errors, discards) | ✅ | walks, HC counters preferred, bounded by `snmp.max_interfaces` |
| Rate calculation (32/64-bit wrap, reboot reset) + utilization % | ✅ | `RateCalculator`, `snmp_store` |
| Persistence + API | ✅ | `snmp_devices`/`snmp_interfaces`, `GET /api/v1/snmp/devices|interfaces` |
| Up/down as `snmp` check results with hysteresis, events, SLO | ✅ | `src/snmp_jobs.rs`, `poll_persists_inventory_rates_and_check_result` |
| Credential protection (env, no logs/API/DB) | ✅ | Debug masks, `skip_serializing`, config test |
| SSRF + target list only (no scanning) | ✅ | `ssrf_policy_blocks_targets_without_sending_traffic` |
| Concurrency limit / per-request timeout | ✅ | `scheduler.concurrency`, `timeout_ms`, 60 s poll deadline |
| Per-target pacing | ✅ | `max_requests_per_second` (operations, not packets); `pacing_slows_a_poll_down` |
| Counter history (time series) | ✅ | `snmp_interface_history`, `GET /api/v1/snmp/interfaces/history`; sampled, up interfaces only |
| Vendor and model | ✅ | Vendor from the sysObjectID enterprise number (17 vendors); model, serial number and software version of the chassis from ENTITY-MIB, `the_model_comes_from_the_first_chassis_of_entity_mib` |
| Device inventory (type, site, tags) | ✅ | upsert into `devices`; `site`/`tag` filters |
| VLAN model (Q-BRIDGE-MIB + host VLAN interfaces) | ✅ | `snmp_vlans`, `GET /api/v1/vlans`; `vlans_are_stored_replaced_and_served_by_the_api` |
| Traps / informs (v1/v2c/v3) | ✅ | `src/snmp_traps.rs`, `GET /api/v1/snmp/traps`; `tests/snmp_trap_tests.rs`. SNMPv3 with authentication and encryption, checked on 2026-12-23 with `snmptrap` and `snmpinform` of net-snmp 5.9.1 |

**Tests:** `tests/snmp_tests.rs`, `tests/snmp_trap_tests.rs` + unit tests in `src/snmp.rs` and `src/snmp_traps.rs`.

**Next Verifiable Step:** none pending.

---

### Objective 6: Traffic Analysis & Consumption

**Global Status:** **Implemented** (updated 2026-12-23): SNMP-based interface ranking, flow collector and detectors, on-demand PCAP captures

| Functionality | Status | Evidence / Gap |
|---------------|--------|----------------|
| Top interfaces by traffic (avg / peak / p95 / volume) | ✅ | `src/traffic.rs`, `GET /api/v1/traffic/top`, `tests/traffic_tests.rs` |
| Top talkers by host / flow | ✅ | `src/netflow.rs` (NetFlow v5/v9, IPFIX), `src/flows.rs`, `GET /api/v1/flows/top`; no sFlow |
| Protocol/service breakdown | ✅ | `group=protocol`, `group=service` (by port, not by inspection) |
| Optional PCAP capture (on-demand, limited) | ✅ | `src/capture.rs` (tcpdump), `POST /api/v1/captures` (administrator), `netwatch capture`; duration, size, number and age of the files limited |
| Scan detection (new destinations, port scans) | ✅ | `src/flow_rules.rs`, `GET /api/v1/flows/findings` |
| Historical baselines (latency, volume, frequency) | ✅ | Latency: `src/anomaly.rs`; flows and bytes per source: average of the last hour, rules `connection_rate` and `volume` |
| Deviation detection (configurable, evidence) | ✅ | `flows.rules`: threshold, factor, exceptions; up to 10 conversations as evidence |
| Correlation with incidents/changes | ✅ | A finding opens an incident and its end resolves it; `netwatch incident report` adds the topology changes |
| No payload capture by default | ✅ | Flow records carry none; captures keep only headers unless `capture.allow_payload` and the request says so; privacy in `docs/OPERATIONS.md` |
| Deterministic detectors first | ✅ | Counts and thresholds; no ML |

**Tests:** `tests/traffic_tests.rs`, `tests/flow_tests.rs`, `tests/capture_tests.rs` (with a stand-in for tcpdump) + unit tests in `src/traffic.rs`, `src/netflow.rs`, `src/flows.rs`, `src/flow_rules.rs` and `src/capture.rs`. Checked on 2026-12-23 with softflowd 1.0.0 exporting to the release binary (same bytes, packets and flows as nfdump 1.6.23) and with the real tcpdump, in a network namespace and in a container.

**Next Verifiable Step:** none pending.

---

### Objective 7: Intelligent Anomaly Detection

**Global Status:** **Implemented** (P4 - core detection implemented, integration complete, unit tests passing)

| Functionality | Status | Evidence / Gap |
|---------------|--------|----------------|
| Rolling baselines (mean/stddev from observations) | ✅ | `AnomalyDetector::compute_baseline()` in `anomaly.rs:241-300` computes mean/stddev from observations |
| Deviation types (spike, drift, pattern break) | ✅ | `AnomalyType::Spike`, `AnomalyType::Drift`, `AnomalyType::PatternBreak` implemented; `check_spike`, `check_drift`, `check_pattern_break` methods in `anomaly.rs` |
| Evidence (baseline window, current value, z-score) | ✅ | `AnomalyEvidence` struct in `anomaly.rs:99-123` includes all required fields |
| Configurable sensitivity, min samples, lookback, cooldown, min_absolute_change | ✅ | `AnomalyConfig` in `anomaly.rs:12-41` + `config.rs:67-94` with full validation |
| Correlation with changes/incidents | ✅ | Anomaly events emitted to EventBus; IncidentEngine consumes them |
| Detector registry (enable/disable per rule/entity) | ❌ | No registry; detectors enabled globally via config |
| False positive tracking | ❌ | No feedback loop |
| No mandatory ML | ✅ | Design principle; no ML dependencies |
| Constant-series spike detection | ✅ | Uses `min_absolute_change` threshold when stddev ≈ 0 (`anomaly.rs:373-410`) |
| Anomaly deduplication cache | ✅ | `recent_anomalies` HashMap with configurable cooldown (`anomaly.rs:218-220, 546-580`) |
| Separate baseline/check windows | ✅ | Baseline window excludes last 5 min; check window = last 5 min (`anomaly.rs:522-530`) |

**Tests:** 13 unit tests in `tests/anomaly_tests.rs` passing (baseline, spike, drift, pattern break, constant series, deduplication, out-of-order, duplicate timestamps).

**Next Verifiable Step:** Implement detector registry for per-rule enable/disable; add false positive tracking.

---

### Objective 8: Professional Software Engineering

**Global Status:** **Partial** (Transversal — applies to all code)

| Functionality | Status | Evidence / Gap |
|---------------|--------|----------------|
| CI: fmt, clippy, test, build | ✅ | `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`, `cargo build --release` all pass |
| CI: migration tests | ✅ | `tests/integration_test.rs::test_storage_init` |
| CI: API contract tests | ✅ | `tests/http_integration_tests.rs` (13 tests) |
| CI: metrics cardinality tests | ✅ | `tests/metrics_cardinality_test.rs` (9 tests) |
| CI: config validation | ✅ | `src/config_file_test.rs` (5 tests) |
| CI: Dockerfile/Compose validation | ❌ | No Dockerfile/Compose validation in CI |
| CI: dependency vuln scan | ❌ | No `cargo audit`/`cargo deny` in CI |
| CI: secret detection | ❌ | No secret scan in CI |
| CD: GHCR multi-arch images | ❌ | No release workflow |
| CD: Semantic version tags | ❌ | No release workflow |
| CD: SBOM (syft) | ❌ | No release workflow |
| CD: Cosign provenance/signing | ❌ | No release workflow |
| CD: Release notes + artifacts | ❌ | No release workflow |
| Testing: Unit (domain logic) | ✅ | `tests/monitoring_tests.rs`, `tests/discovery_tests.rs`, `tests/integration_test.rs` |
| Testing: Integration (API+SQLite) | ✅ | API tests use in-memory server; SQLite tested via API |
| Testing: Resilience (DB down, Kafka down, restart) | ❌ | No chaos/resilience tests |
| Testing: Load (API + scheduler throughput) | ❌ | No load tests |
| Security: API auth | ✅ | Token-based (Bearer), roles (Admin/Operator/Viewer), public paths `/health`, `/metrics` |
| Security: SSRF protection | ✅ | `SsrfPolicy` validates all outbound HTTP/DNS/TCP/TLS; config in `ssrf:` section |
| Security: Input validation/rate limits | ✅ | Rate limiter (IP-based, dashmap); excluded paths |
| Security: Secret redaction | ❌ | No logging filter |
| Security: Non-root containers | ✅ | Dockerfile uses non-root user |
| Security: Dependency updates | ⚠️ | `Cargo.lock` pinned; no automated updates |
| Migrations: Forward-compatible | ✅ | Single migration; additive only |
| Migrations: Tested from empty + previous | ✅ | Tested from empty and existing DB (`tests/persistence_tests.rs`) |
| Backups: Documented + tested | ✅ | `scripts/backup.sh`/`restore.sh` (CI drill), `scripts/backup_stack.sh`/`restore_stack.sh` (`compose_smoke.sh`) |
| Documentation: ARCHITECTURE.md | ✅ | This file |
| Documentation: DEVELOPMENT.md | ✅ | Exists (basic) |
| Documentation: CONFIGURATION.md | ✅ | Complete with all config keys and defaults |
| Documentation: API.md | ✅ | Complete with all endpoints, auth, errors |
| Documentation: OPERATIONS.md | ❌ | Missing |
| Documentation: CONTRIBUTING.md | ❌ | Missing |
| Documentation: SECURITY.md | ❌ | Missing |

**Tests:** 196 unit/integration tests passing; 44 E2E smoke checks passing, 4 not implemented.

**Next Verifiable Step:** Add GitHub Actions workflow with all CI checks; create `Dockerfile` validation; add `cargo deny` + `cargo audit` to CI.

---

### Objective 9: Distributed & Multi-site Monitoring

**Global Status:** Implemented (2026-12-23)

| Functionality | Status | Evidence / Gap |
|---------------|--------|----------------|
| Agent registration with site metadata | ✅ | `src/upstream.rs` (`Forwarder::register`), `POST /api/v1/agents/register`, table `agents` |
| Central collector API (observations, events, topology) | ✅ | `src/multisite.rs`, `POST /api/v1/agents/ingest`, `PUT /api/v1/agents/topology`; tables `remote_check_results`, `remote_events`, `agent_topology`. Items are validated one by one and deduplicated by `(agent_id, id)` |
| Perspective-aware checks | ✅ | `GET /api/v1/sites/compare` groups by target and protocol; `scope` tells a target that is down for everybody from one that some sites cannot reach |
| Agent health (heartbeat, last check, version, config hash) | ✅ | `GET /api/v1/agents`, `netwatch_collector_agents{status}`, rule `NetwatchAgentStale` |
| Secure comms (mTLS/token) | ✅ | Role `agent` (one token per agent, valid only for sending as that agent), `https` required, optional mTLS |
| Local buffering + flush on reconnect | ✅ | `upstream_outbox`, written by `CheckResultWriter` in the transaction that stores the result or event |
| Comparative views (latency and availability diff per site) | ✅ | "Multi-sitio" page of the web UI, `latency_diff_ms`, `availability_diff_pct` |

**Tests:** `tests/multisite_tests.rs` (three sites compared, restart with the central down, duplicates, authorization, untrusted input, mTLS, both binaries end to end), unit tests in `src/multisite.rs` and `src/upstream.rs`, two UI tests, promtool tests of the two rules.

**Limits:** remote results do not open incidents at the central; the checks of the central itself only join the comparison if an agent runs there too.

---

### Objective 10: Root Cause Analysis

**Global Status:** **Implemented** (P4 - RootCauseAnalyzer, Hypothesis model, operator confirmation API implemented; DependsOn edges implemented, 8/8 tests passing)

| Functionality | Status | Evidence / Gap |
|---------------|--------|----------------|
| Dependency graph (service→host→gateway→uplink) | ✅ | GatewayOf edges exist; DependsOn edges from service checks to devices implemented in main.rs; service→host→gateway chain functional |
| Symptom grouping (shared dependency) | ❌ | No grouping logic |
| Hypothesis generation with evidence | ✅ | RootCauseAnalyzer in root_cause.rs generates hypotheses with evidence scoring and confidence scoring (direct observation > correlation > heuristic) |
| Confidence scoring | ✅ | Implemented in RootCauseAnalyzer with evidence weighting |
| Human-confirmed root cause stored | ✅ | Incident model has root_cause_hypothesis_id, root_cause_confirmed, root_cause_confirmed_at, root_cause_confirmed_by; confirm_root_cause API in api.rs |
| Merged timeline (changes + anomalies + checks + incidents) | ❌ | No unified timeline query; events have timestamps but no unified view |
| Root cause identification (is_root) | ✅ | `Hypothesis::is_root()` method added in `root_cause.rs:54-60` identifies root causes (empty dependency_path) |

**Tests:** 8 unit tests in `tests/root_cause_tests.rs` passing (hypothesis evidence structure, confidence scoring, isolated device failure, simultaneous failures, incomplete topology, time window, gateway failure multiple dependents, root cause identification).

**Next Verifiable Step:** Implement symptom grouping logic; add unified timeline query.

---

### Objective 11: Change Audit & Drift Detection

**Global Status:** Partial (P3 in progress)

| Functionality | Status | Evidence / Gap |
|---------------|--------|----------------|
| Interface IP/MAC/route change history | ✅ | `TopologyBuilder::build_from_discovery()` creates snapshots via `create_snapshot()`. `TopologyStore::create_snapshot()` stores nodes/edges with timestamps. |
| Device appearance/disappearance | ✅ | `TopologyBuilder::build_from_discovery()` creates snapshots with timestamps. `TopologyStore::create_snapshot()` stores nodes/edges with timestamps. |
| Inventory expectation vs discovered | ✅ | `ExpectedInventory` model in `src/drift.rs:13-20` defines expected devices/interfaces/routes/subnets. `DriftDetector` compares expected vs actual. |
| Drift report (added/removed/modified) | ✅ | `DriftDetector::detect_drift()` in `src/drift.rs:162-398` returns `DriftReport` with added/removed/modified entities. |
| Drift ↔ incident correlation | ❌ | No topology change → incident correlation. Topology changes emit `TopologyChanged` events but not linked to incidents. |
| Export diff (JSON, Markdown) | ✅ | `DriftReport::to_json()` and `to_markdown()` in `src/drift.rs:556-636`. |

**Tests:** `tests/drift_tests.rs` — 5 tests covering drift detection, failure/success metrics, JSON/Markdown export.

**Next Verifiable Step:** Implement topology change → incident correlation (emit `TopologyChanged` event on drift detection); add expected inventory configuration via config file.

---

### Objective 12: Maintenance & Change Management

**Global Status:** Partial (P3 in progress)

| Functionality | Status | Evidence / Gap |
|---------------|--------|----------------|
| Maintenance calendars (recurring, one-off) | ❌ | No calendar model |
| Selective silences (device, service, subnet, tag) | ⚠️ | `Incident` struct has `silence_until` field and `is_silenced()` method. `set_silence()` method exists. But no `Silence` model, no `SilenceManager`, no scheduler integration for auto-expiry, no selective targeting (device/service/subnet/tag). |
| Auto-expiry at window close | ❌ | `silence_until` field exists with `is_silenced()` check, but no scheduler integration for auto-expiry. No background job clears expired silences. |
| Silenced alert vs check runs distinction | ❌ | No alerting engine exists. Incident engine exists but no alerting engine that respects silences. Checks would still run but no alerting to silence. |
| Silence audit log (creator, reason, duration) | ❌ | No audit log for silence operations. |

**Tests:** None.

**Next Verifiable Step:** Add `Silence` model + `SilenceManager`; integrate with `IncidentEngine` suppression logic; add scheduler job for silence expiry; add silence audit logging.

---

### Objective 13: Synthetic Service Monitoring

**Global Status:** Implemented (P1 — HTTP/HTTPS/TCP collectors integrated with scheduler, HTTP phases measured; DNS/TLS collectors code exists but no integration tests; Service model implemented)

| Functionality | Status | Evidence / Gap |
|---------------|--------|----------------|
| HTTP/HTTPS (status, body match, cert, redirects) | ✅ | `run_http_check()` in `src/monitoring/http.rs`; expected status, body match (first 1 MiB), headers, redirects validated hop by hop, per-check `ca_file`; **integrated with scheduler via config** (`tests/http_probe_tests.rs`) |
| DNS (resolution, record types, DNSSEC) | ✅ | `run_dns_check()` in `src/monitoring/dns.rs`: 10 record types, expected answers, server to ask, DNSSEC validated from the root keys (tests in the same file, against an in-process server with a signed zone; on 2026-12-23 also against public servers) |
| TCP (connect, banner, STARTTLS) | ✅ | `run_tcp_check()` in `src/monitoring/tcp.rs`: connection and greeting (`expected_body`), phases (`tests/monitoring_tests.rs`). STARTTLS for SMTP, IMAP, POP3 and FTP is part of the `tls` check (`src/monitoring/starttls.rs`, `tests/tls_check_tests.rs`) |
| TLS (expiry, chain, OCSP, ciphers) | ✅ | `run_tls_check()` in `src/monitoring/tls.rs`: chain, dates and name verified by rustls (wildcards, IP SANs), expiry threshold, STARTTLS, per-check `ca_file`, phases (`tests/tls_check_tests.rs`). OCSP and a cipher policy are left out on purpose: the reasons are in `docs/CONFIGURATION.md` |
| Per-phase latency (DNS, TCP, TLS, TTFB, total) | ✅ | Since 2026-12-23: HTTP/HTTPS checks measure DNS resolution, TCP connect, TLS handshake and TTFB (summed over redirects), stored in `check_results` and exported as `netwatch_synthetic_check_phase_duration_seconds{protocol,phase}`; total by `protocol` in `netwatch_synthetic_check_total_duration_seconds` (`tests/http_probe_tests.rs`, `tests/metrics_cardinality_test.rs::synthetic_check_metrics_carry_no_target`) |
| Configurable endpoints (headers, auth, expected) | ✅ | HTTP collector supports headers, expected status/body; **integrated with scheduler via config** |
| Service status independent of host | ✅ | Every synthetic check is an entity of its own (type `service`, id `<check id>`): its state, results, incidents and place in the topology do not depend on the host (`tests/topology_reconcile_tests.rs`). The `services` table of the initial schema, which nothing filled, and the job that read it are gone since 2026-12-23 |

**Tests:** `tests/http_probe_tests.rs`, `tests/monitoring_tests.rs` (TCP, ICMP and option validation), `tests/tls_check_tests.rs`, unit tests in `src/monitoring/dns.rs` and `src/monitoring/starttls.rs`, `tests/http_integration_tests.rs` (monitor endpoints), `tests/metrics_cardinality_test.rs`.


---

### Objective 14: Capacity Planning

**Global Status:** **Implemented** (P4 - core planner implemented, scheduler integration complete, nominal_capacity config, timestamp-based regression, capacity_source tracking added, unit tests passing)

| Functionality | Status | Evidence / Gap |
|---------------|--------|----------------|
| Traffic/utilization trends (linear/exp fit) | ✅ | `CapacityPlanner::perform_linear_regression()` in `capacity_planning.rs:249-345` uses actual timestamps |
| Saturation thresholds (80% interface, CPU, mem) | ⚠️ | `CapacityConfig.saturation_threshold_pct` exists (default 80%); only latency trends implemented, not interface/CPU/mem utilization |
| Time-to-limit estimation with CI | ⚠️ | `TrendAnalysis.time_to_saturation` calculated; **confidence interval NOT implemented** (config `confidence_level` stored but unused for intervals) |
| Bottleneck identification | ✅ | `CapacityReport.critical_resources` sorted by time to saturation in `capacity_planning.rs:204-214` |
| Report (headroom, projected exhaustion) | ✅ | `CapacityReport::to_markdown()` and `to_json()` in `capacity_planning.rs:350-453` includes capacity source, uncertainty disclaimer |
| Nominal capacity config | ✅ | `CapacityConfig.nominal_capacity` option; fallback to max-observed proxy with `capacity_source` tracking |
| Linear regression denominator check | ✅ | Handles identical timestamps (denominator ≈ 0) gracefully |

**Tests:** 11 unit tests in `tests/capacity_tests.rs` passing (linear regression increasing/decreasing/irregular intervals, constant series, identical timestamps, max observed proxy, report generation markdown/JSON, critical resources sorting, multiple protocols).

**Next Verifiable Step:** Implement confidence intervals for time-to-saturation; integrate SNMP utilization data (Objective 5) for interface/CPU/memory trends; add exponential fit alternative.

---

### Objective 15: Reproducible Incident Reports

**Global Status:** Planned

| Functionality | Status | Evidence / Gap |
|---------------|--------|----------------|
| JSON + Markdown output | ❌ | No report generator |
| Timeline (events, checks, changes, anomalies, silences) | ❌ | No unified timeline |
| Before/during/after measurements | ❌ | No incident windows |
| Affected entities + dependencies | ❌ | No incident topology |
| Evidence (raw checks, metric snapshots, topology diff) | ❌ | No evidence bundle |
| Probable cause + confidence | ❌ | No root cause |
| Diagnostic commands (ping, traceroute, snmpwalk) | ❌ | No command suggester |
| Version + data provenance | ❌ | No schema versioning |
| No secrets in report | ✅ | Design principle |

**Tests:** None.

**Next Verifiable Step:** After Objective 3 provides incidents, implement `IncidentReportGenerator`.

---

### Objective 16: Verified Disaster Recovery

**Global Status:** Implemented (2026-12-23)

| Functionality | Status | Evidence / Gap |
|---------------|--------|----------------|
| Backup: SQLite (`.backup`) | ✅ | `scripts/backup.sh` (SQLite backup API, manifest); in the stack, `scripts/backup_stack.sh` copies it with netwatch paused and then runs `backup.sh` |
| Backup: Prometheus snapshot | ✅ | `scripts/backup_stack.sh` (admin API snapshot, head included) |
| Backup: Grafana dashboards + DB | ✅ | `scripts/backup_stack.sh` (`/var/lib/grafana`, paused); provisioned dashboards live in `grafana/` |
| Backup: Kafka (if used) | ➖ | Not used by netwatch, not backed up |
| Restore procedure (documented, scripted) | ✅ | `scripts/restore.sh`, `scripts/restore_stack.sh`, `docs/OPERATIONS.md` |
| Integrity: checksums, row counts | ✅ | sha256 of every file, `integrity_check` and rows per table for SQLite |
| RPO/RTO targets defined | ✅ | Table per component in `docs/OPERATIONS.md`, measured 2026-12-23 |
| CI restore test / quarterly drill | ✅ | SQLite in CI (`backup_restore_drill.sh`); stack drill in `compose_smoke.sh` (manual) |
| Retention configurable per data type | ✅ | `--keep` in both backup scripts; Prometheus retention in `compose.yaml`; netwatch retention per data type in its config |
| Backup encryption at rest | ⚠️ | Documented (gpg, round trip checked), not built into the scripts |

**Tests:** `scripts/backup_restore_drill.sh` (CI), `scripts/compose_smoke.sh` (stack, manual).

---

## Cross-Cutting Implementation Status

| Area | Status | Details |
|------|--------|---------|
| **Configuration** | **Implemented** | `Config` struct complete; `Config::from_path()` works; `--config` CLI flag added; config wired to server (listen address, log level, intervals); `${VAR:-default}` expansion |
| **Storage** | **Implemented** | `Storage::connect()` works; migrations run; API handlers use it via Axum state (`devices_handler` queries DB); percentile/availability queries added; **CheckResultWriter actor** (single writer via channel for check_results/events_v2); **pagination filters** for checks/events; **retention pruning**; **SQLite busy_timeout configurable** |
| **Scheduler** | **Implemented** | `Scheduler` instantiated in `main()` via `Scheduler::new()`; registers health check jobs (ICMP, HTTP, DNS, TLS), **synthetic checks (HTTP/HTTPS/DNS/TCP/TLS)**, topology, SNMP, anomaly detection, capacity planning, **alert evaluation**, **service checks**, **retention pruning**; runs in background with semaphore pool; graceful shutdown on SIGINT; **hysteresis via StateTracker** (down after N failures, up after M successes from confirmed down); **loads last state from DB on startup** |
| **EventBus** | **Partial** | Broadcast channel (1000); topology changes emit events; check events emitted **only on state transitions** (up→down after N failures, down→up after M successes from confirmed down); anomaly events emitted; **alert events emitted**; `IncidentEngine` consumes events and manages incidents (limited integration tests) |
| **Metrics** | **Partial** | AppMetrics + health check metrics + **scheduler metrics** (`netwatch_scheduler_jobs_total`, `netwatch_scheduler_errors_total`); **synthetic check metrics** (5 histograms with `target` label); cardinality enforced; uptime works (scheduler/synthetic metrics code exists but no tests) |
| **Synthetic Checks** | **Partial** | HTTP/HTTPS/TCP checks integrated with scheduler via config `synthetic_checks`; configurable targets, headers, expected status/body, TLS cert validation (DNS/TLS no integration tests; no per-phase latency) |
| **Alert Engine** | **Implemented** | `AlertEngine` with 6 conditions, minimum time between changes and state recovered after a restart; emits ThresholdBreached/ThresholdRecovered (`tests/alert_rule_tests.rs`: every condition up to its incident) |
| **Notifications** | **Partial** | `NotificationManager` with `TelegramNotifier` (rate limiting, retry with exponential backoff, HTML formatting); `Alertmanager` webhook endpoint `/api/v1/alerts/webhook` with optional Telegram forwarding; custom/Alertmanager messages from the web UI via `/api/v1/telegram/*` (integration tests with a mock Telegram API) |
| **Discovery** | **Implemented** | Interfaces + routes; Linux-only; one-shot (not incremental) |
| **ICMP Monitoring** | **Implemented** | System `ping`; regex parsing; 2000ms default timeout |
| **TCP Monitoring** | **Implemented** | Tokio `TcpStream` + timeout; latency measured |
| **DNS Monitoring** | **Partial** | Hickory resolver; A/AAAA/CNAME/MX/TXT/NS (no integration tests) |
| **HTTP Monitoring** | **Implemented** | Status, body match, headers, redirects; measured DNS/connect/TLS/TTFB phases |
| **TLS Monitoring** | **Partial** | Cert expiry, chain, hostname verification, OCSP (no integration tests) |
| **CLI** | **Implemented** | `monitor ping`, `monitor tcp`, `discover local`, `capacity report`, server mode |
| **HTTP API (Core)** | **Implemented** | `/health`, `/metrics`, `/interfaces`, `/routes`, `/monitor/ping`, `/monitor/tcp` |
| **HTTP API (Inventory)** | **Implemented** | `/devices`, `/hosts`, `/interfaces`, `/routes`, `/checks`, `/events`, `/incidents`, `/hypotheses`, `/capacity/report`, `/alerts/webhook` |
| **Topology** | **Partial** | Graph built from discovery; Mermaid/DOT/JSON export; snapshots + diff; Service nodes + DependsOn edges (no integration tests) |
| **Drift Detection** | **Implemented** | Expected vs actual comparison; JSON/Markdown export |
| **Anomaly Detection** | **Implemented** | `AnomalyDetector` with spike/drift/pattern break detection; baselines from observations; EventBus integration; scheduler job; incident correlation; dedup cache |
| **Capacity Planning** | **Implemented** | `CapacityPlanner` with linear regression; time-to-saturation; markdown/JSON reports; scheduler job; **CLI/API exposed** |
| **Incident Engine** | **Implemented** | `IncidentEngine` consumes EventBus events; manages incident lifecycle with cooldown/dedup; auto-resolve; root cause hypothesis tracking |
| **Tests (Unit/Integration)** | ✅ 196 passing | **Re-verified 2026-11-22**; all unit/integration tests pass |
| **E2E Smoke Test** | ✅ 44 passed, 4 not implemented | **Re-verified 2026-11-22**; `scripts/e2e_smoke.sh` (44 PASS, 0 FAIL, 4 NOT IMPLEMENTED) |

---

## P0 Verification Summary

The following P0 criteria have been verified:

| Criterion | Status | Evidence |
|-----------|--------|----------|
| Config initializes correctly | ✅ | `--config` flag loads YAML; defaults used when absent; env overrides work; `${VAR:-default}` expansion |
| Storage initializes and migrations run | ✅ | `Storage::connect()` in `main.rs`; tables created; WAL mode; busy_timeout |
| Scheduler connects to app lifecycle | ✅ | Instantiated in `main()`, jobs registered in `register_monitoring_jobs()`, runs in background task |
| Configured checks execute periodically | ✅ | Health check jobs run every configured interval; synthetic checks from config |
| Results stored verifiably | ✅ | `CheckResultWriter` actor persists to `check_results`/`events_v2`; integration test confirms |
| Errors not silented | ✅ | Errors logged via `tracing::error!`; failed checks recorded with `success=false` |
| Tests demonstrate flows | ✅ | All 196 unit/integration tests + 44 E2E tests pass (4 NOT IMPLEMENTED) |
| Drift detection operational | ✅ | `DriftDetector` compares expected vs actual; JSON/Markdown export |
| Incident engine operational | ✅ | `IncidentEngine` consumes events, creates/updates incidents, auto-resolves, correlates |
| Service dependency tracking | ✅ | Health checks create Service nodes with DependsOn edges to devices |
| Percentile/availability queries | ✅ | `Storage::compute_percentile()`, `get_availability_stats()` implemented |
| Anomaly detection operational | ✅ | `AnomalyDetector` computes baselines, detects spike/drift/pattern break, emits events |
| Capacity planning operational | ✅ | `CapacityPlanner` analyzes trends, projects saturation, generates reports |
| Alert evaluation operational | ✅ | `AlertEngine` evaluates 6 rule types, emits threshold events |

---

## Remaining P0 Gaps (Deferred to P1+)

| Gap | Reason |
|-----|--------|
| Per-device/service check scheduling | Requires inventory population (Objective 2/5) |
| SLO calculations (error budget, burn rate) | Requires SLO config and alerting engine (Objective 1 P1) |
| Multi-protocol checks (DNS, HTTP, SNMP) | DNS/HTTP/TLS implemented but scheduler jobs hardcode targets |
| ~~Config hot-reload~~ | ✅ Since 2026-12-23: `SIGHUP` applies log level, tokens, rate limit and TLS certificate (`src/reload.rs`, `tests/reload_tests.rs`); the rest needs a restart by design |

---

## Verification Commands

```bash
# All unit/integration tests
cargo test

# Lint + format
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings

# Release build
cargo build --release

# E2E smoke test (requires release binary)
./scripts/e2e_smoke.sh
```

**Last Verified:** 2026-11-22; `cargo fmt --check`, `cargo clippy`, `cargo test` (196 tests), `cargo build --release`, `./scripts/e2e_smoke.sh` (44 passed, 4 not implemented) all PASS.

---

## Known Limitations (Code-Backed)

| Limitation | Source |
|------------|--------|
| Only log level, tokens, rate limit and TLS certificate change without a restart | `src/reload.rs` |
| Linux-only discovery | `src/discovery/interfaces.rs:36`, `routing.rs` |
| ICMP requires `ping` binary | `src/monitoring/icmp.rs:12` |
| Placeholder endpoints | `src/api.rs` lines 788-791, 797 (vlans, subnets, gateways, topology) |
| SNMP collector placeholder | `src/main.rs`, `src/snmp.rs` |
| IPv6 routes not discovered | `src/discovery/routing.rs` |
| Device key by IP only | `src/storage.rs` |
| Filters: no CIDR support | `src/api.rs` (exact match only) |
| Virtual interfaces in WSL | WSL limitation |
| No detector registry | `src/anomaly.rs` no per-rule/entity enable/disable |
| No false positive tracking | `src/anomaly.rs` no operator feedback loop |
| No confidence intervals for capacity | `src/capacity_planning.rs` `confidence_level` stored but unused |
| No exponential fit for capacity | `src/capacity_planning.rs` linear only |
| No symptom grouping for root cause | `src/root_cause.rs` |
| Health checks limited to localhost | `src/main.rs` hardcoded targets in `register_monitoring_jobs()` |
| Single `health.interval` for all protocols | `src/main.rs` no per-protocol interval config |
| SNMP collector not implemented | `src/snmp.rs` placeholder only |

---

## Next Priorities (P2/P3)

1. **Objective 5: Inventory & SNMP Monitoring** — Add `snmp` module with `snmp` crate; create `SnmpCollector` implementing `Collector` trait; test against `snmpsim`
2. **Objective 2: Live Topology Map** — Implement incremental discovery; add integration test for Mermaid export with known fixture
3. **Objective 12: Maintenance & Change Management** — Add `Silence` model + `SilenceManager`; integrate with `IncidentEngine` suppression logic; add scheduler job for silence expiry
4. **Objective 11: Drift→Incident Correlation** — Implement topology change → incident correlation (emit `TopologyChanged` event on drift detection); add expected inventory configuration via config file
5. **Objective 8: Professional Software Engineering** — Add GitHub Actions workflow with all CI checks; create `Dockerfile` validation; add `cargo deny` + `cargo audit` to CI; add release workflow with GHCR, SBOM, signing
6. **Missing Documentation** — OPERATIONS.md, CONTRIBUTING.md, SECURITY.md