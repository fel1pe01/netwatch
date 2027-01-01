# Netwatch Roadmap

This document maps the 16 strategic objectives to implementation phases, dependencies, and verifiable acceptance criteria.

## Phase Overview

| Phase | Theme | Objectives | Status | Target |
|-------|-------|------------|--------|--------|
| P0 | Foundation | 8, 1 | ✅ Complete | Core wiring: config, storage, scheduler, basic monitoring persistence |
| P1 | Operational Observability | 3, 4, 13 | ✅ **Complete** | Events and incidents, synthetic checks, stack (`compose_smoke.sh`, Alertmanager → netwatch → mock Bot API; the real Telegram API is not verified) |
| P2 | Infrastructure Visibility | 2, 5 | ✅ **Complete** | Live topology ✅; SNMP polling and inventory ✅; SNMP traps/informs v1/v2c/v3, VLAN model and UCD-SNMP MIB ✅ (2026-12-23) |
| P3 | Operational Reliability | 11, 12, 15, 16 | ✅ **Complete** | Drift against the expected inventory, silences and calendars, incident reports, disaster recovery of SQLite and of the whole stack, with optional encryption |
| P4 | Intelligence & Capacity | 7, 10, 14 | ✅ **Complete** | Anomaly detection ✅, root cause ✅, capacity planning ✅ |
| P5 | Scale & Advanced Analysis | 9, 6 | ✅ **Complete** | Multi-site agents and collector ✅ (2026-12-23); traffic analysis: SNMP ranking, NetFlow/IPFIX collector, scan detectors and on-demand PCAP captures ✅ (2026-12-23) |

**Objective 8 (Engineering Quality) is transversal** — CI/CD, testing, security, documentation apply to every phase.

Legend for acceptance criteria: `[x]` done and tested · `[~]` partly done (see note) · `[ ]` not done.
**Tests** names some of the automated tests that check the criteria of each objective, not all of
them; `tests/roadmap_test.py` fails if one of them no longer exists.

### Phase Status Summary
All the objectives are done. What comes next is in [After the Audit](#after-the-audit-2026-12-31).

- **P0**: ✅ Complete — config, storage, scheduler and monitoring persistence. [Versions](https://github.com/fel1pe01/netwatch/releases) have been released since 2026-12-27
- **P1**: ✅ **Complete** — events, incidents, alerts, correlation and auto-resolve; synthetic checks with the latency of each phase; Telegram notifications with retries and a queue (tested against a mock Bot API, not the real one); Prometheus rules unit-tested with promtool; stack validated with `scripts/compose_smoke.sh`. The detail of a device and the topology are pages of the web UI instead of Grafana dashboards (2026-12-25)
- **P2**: ✅ **Complete** — Topology with incremental reconcile and Mermaid/DOT/JSON exports ✅; `GET /api/v1/topology`, `/subnets`, `/gateways` serve persisted data; Service nodes + DependsOn edges ✅; SNMP polling (v1/v2c/v3) with history, inventory metadata and host resources ✅; traps/informs v1/v2c/v3, VLAN model and UCD-SNMP MIB ✅ (2026-12-23)
- **P3**: ✅ **Complete** — drift against the inventory of the configuration, with incidents for what lasts (2026-12-24); maintenance silences (selectors by entity, type, subnet and tag; weekly, monthly and n-th weekday calendars in IANA time zones); incident reports with the topology changes; backup and restore of SQLite (drill in the CI) and of the whole stack (drill in the CI every week, and when something of it changes), with optional encryption
- **P4**: ✅ **Complete** — anomalies (spike, drift, pattern break) stored from start to end, with false positives marked by an operator; probable causes that group what fails at the same time; capacity: growth with confidence interval and a warning days before something runs out
- **P5**: ✅ **Complete** — Multi-site monitoring (objective 9) ✅ since 2026-12-23: agents with a local outbox, collector with per-agent tokens, comparison of sites. Traffic analysis (objective 6): NetFlow v5/v9 and IPFIX collector, top talkers by host and service, deterministic scan/spike detectors and on-demand PCAP captures ✅ since 2026-12-23

---

## Objective 1: Continuous Monitoring & SLA/SLO

**Priority:** High
**Phase:** P0 (foundation) → P1 (SLO calculations)
**Dependencies:** P0 storage, scheduler, monitoring persistence
**Tests:** `tests/slo_tests.rs::a_simulated_day_produces_the_expected_slo_values`, `tests/slo_tests.rs::maintenance_window_is_excluded_when_requested`, `tests/core_wiring_tests.rs::test_scheduled_icmp_check_persists_loss_and_jitter`

### Required Features
- Per-device/service availability tracking (24h, 7d, 30d rolling windows)
- Latency percentiles (p50, p95, p99) computed from raw observations — not averaged percentiles
- Packet loss & jitter measurement (where measurable)
- Error categorization (timeout, DNS failure, connection refused, permission denied, etc.)
- Configurable SLO targets per device/service
- Error budget calculation & burn rate detection (fast/slow burn)
- Planned downtime exclusion policy (explicit, auditable)
- Distinction: service failure vs. agent failure vs. no observations
- Retention policies for raw observations vs. aggregates

### Acceptance Criteria
- [x] Scheduler persists every check result (`check_results`, through the single writer; exposed to the observation consumers by the `metric_observations` view)
- [x] Availability % matches formula: `successful_checks / total_checks` per window
- [x] p50/p95/p99 computed via `percentile_cont` or equivalent on raw latency_ms (`Storage::compute_percentile`)
- [x] Packet loss & jitter measurement: synthetic check type `icmp` (`count` echo requests per run) stores `packet_loss_pct` / `jitter_ms` in `check_results`; `GET /api/v1/slo` reports their mean and latency p50/p95/p99 per window (`test_scheduled_icmp_check_persists_loss_and_jitter`, loopback). Ad-hoc bursts: `netwatch monitor ping --count N`, `POST /api/v1/monitor/ping`
- [x] Error budget: `consumed = (1 - availability) / (1 - target)` (standard SRE form; the older `1 - actual/target` formula was dropped because it is not a budget ratio) — `src/slo.rs`, `GET /api/v1/slo`
- [x] Burn rate alert fires when budget consumed faster than threshold (`slo.objectives` config, `SloMonitor` emits `ThresholdBreached`/`ThresholdRecovered`; thresholds 14.4 / 6 by default, and since 2026-12-24 configurable for all of them and for each one)
- [x] Planned maintenance windows exclude checks from SLO math (`exclude_maintenance`, default true; cancelled silences only count until cancellation)
- [x] Unit tests with synthetic data verify all formulas (`src/slo.rs` tests, `tests/slo_tests.rs`)
- [x] Integration test: 24h simulated run produces correct SLO dashboard values (`a_simulated_day_produces_the_expected_slo_values`: 1440 checks through the writer, outage, maintenance exclusion, ongoing degradation; availability, budget, burn 1h/6h, percentiles, loss and jitter checked against hand-computed values)

### Risks
- High-frequency observations → SQLite write contention; consider batching or separate metrics DB
- Percentile computation on large datasets — measured on 2026-12-25, and there is no need of materialized views or approximations (tdigest): the 30 days of an entity with one check a minute take 0.3 s, and 1.2 s with one every 15 s. Since that day only the checks of the window are read, one by one: the last 24 h take a quarter of what they took, and the server less than half the memory

---

## Objective 2: Live Topology Map

**Priority:** High
**Phase:** P2
**Dependencies:** P0 storage, discovery, Objective 5 (SNMP neighbor data)
**Tests:** `tests/topology_reconcile_tests.rs::a_second_run_with_the_same_data_changes_nothing`, `tests/topology_reconcile_tests.rs::polled_devices_and_what_is_plugged_to_them_are_in_the_graph`, `tests/topology_export_tests.rs::mermaid_export_matches_golden_output`

### Required Features
- Graph: devices, interfaces, IPs, MACs, subnets, gateways
- Edge types: L2 adjacency, L3 routing, gateway dependency, containment (device→interface)
- Each edge: provenance (source: ARP, NDP, SNMP, LLDP, routing table, manual), observed_at, confidence (0–1)
- Visual states: online, degraded, offline, unknown (derived from latest check + dependency)
- Incremental discovery (not full rescan)
- Change history: added/removed nodes/edges with timestamps
- Snapshot comparison (diff between two topologies)
- Export: Mermaid, Graphviz DOT, JSON (for UI consumption)
- No inference of physical links without evidence

### Acceptance Criteria
- [x] Topology built from persisted discovery data + monitoring status
- [x] Every edge has `source_of_information`, `observed_at`, `confidence`
- [x] Mermaid export renders valid diagram in GitHub/GitLab
- [x] Diff between snapshots shows added/removed devices and edges
- [x] Visual state derived from: device check + gateway dependency (if gateway down → dependent devices "degraded" not "offline") — implemented in the reconciliation (`apply_states`); before 2026-12-22 nothing set it in production
- [x] Service nodes with DependsOn edges to devices (for service dependency tracking)
- [x] Integration test: known topology fixture → export matches expected Mermaid and DOT (`tests/topology_export_tests.rs`, golden strings; ids are sanitised and labels quoted. On 2026-12-27, by hand, Mermaid 13.0.0 drew in Chromium that text, the export of a real computer and one whose labels carried scripts, HTML and Mermaid syntax: every node was there, and nothing in them ran)
- [x] Incremental discovery (not full rebuild): deterministic ids, reconciliation adds/removes/updates only the difference, keeps nodes of other sources, snapshot + `topology_changed` event only on structural change (`tests/topology_reconcile_tests.rs`)

### Risks
- Graph cycles in dependency logic; need clear DAG for "depends on" edges
- Cardinality: full mesh graphs explode; limit edges to observed relationships

---

## Objective 3: Event & Incident Engine

**Priority:** High
**Phase:** P1
**Dependencies:** P0 storage, scheduler, monitoring, Objective 4 (Alertmanager/Telegram)
**Tests:** `tests/alert_rule_tests.rs::every_condition_fires_once_and_clears`, `tests/event_pipeline_tests.rs::an_outage_opens_one_incident_and_what_outlives_it_opens_its_own`, `tests/notification_delivery_tests.rs::a_429_is_retried_after_the_requested_delay`

### Required Features
- **Event schema** (versioned): id, type, version, event_ts, observed_ts, entity, severity, state, source, evidence, dedup_key, correlation_id, trace_id, secure_metadata
- **Incident lifecycle**: `open → acknowledged → resolved → closed` (valid transitions only)
- Alert rules: down/up, latency threshold, loss threshold, sustained degradation, topology change, collector failure
- Correlation: group by gateway/subnet, suppress downstream when root cause identified
- Silences & maintenance windows (Objective 12)
- Cooldowns & deduplication (dedup_key + time window)
- ACK with identity + timestamp
- Auto-resolve when condition clears
- Telegram adapter: open/ack/resolve notifications, rate limiting, retry with backoff, secrets via env only
- Event persistence: full transition history in `events` table

### Acceptance Criteria
- [x] Event struct serialized to JSON matches schema v1
- [x] Incident state machine enforces valid transitions (tested)
- [x] Deduplication: same dedup_key within cooldown → no new incident. If the repeated alert is more serious, the severity of the incident goes up and that is told, since 2026-12-24 (`tests/notification_delivery_tests.rs::an_incident_that_gets_worse_is_told_again`)
- [x] What the engine and an operator change at the same moment is not lost (`tests/incident_tests.rs::what_several_change_at_once_is_not_lost`, since 2026-12-24)
- [x] Alert rules for each condition of the list, up to the incident they open and resolve (`tests/alert_rule_tests.rs`); the loss threshold and the topology change exist since 2026-12-23. Collector failure needs no rule: a job that keeps failing opens an incident until it works again (`tests/event_pipeline_tests.rs::a_job_that_stops_working_opens_an_incident_until_it_works_again`)
- [x] Correlation: the outage of a gateway opens one incident and holds back those of what depends on it, also through others, via topology `DependsOn`/`GatewayOf` edges; what is still failing after it alerts then — `tests/event_pipeline_tests.rs::an_outage_opens_one_incident_and_what_outlives_it_opens_its_own`, `a_gateway_that_fails_while_the_rest_works_is_not_to_blame`
- [x] Telegram: message sent on open/ack/resolve; retry on 429/5xx; no blocking on failure — against a mock Bot API in `tests/notification_delivery_tests.rs`: `a_429_is_retried_after_the_requested_delay`, `server_errors_are_retried_and_bad_requests_are_not`, `a_slow_telegram_does_not_block_the_incident_engine` (opened incidents), `api_transitions_are_notified` (acknowledge/resolve/close). Not verified against the real Telegram API
- [x] The whole state can be followed from the chat, since 2026-12-25: buttons to every incident, element and report (`tests/telegram_bot_tests.rs::every_button_leads_somewhere`), actions with who did them (`an_incident_is_attended_from_the_chat`), and a reminder of what nobody attends, a daily summary and other events (`tests/telegram_digest_tests.rs`)
- [x] A model answers questions in the chat with what netwatch knows, and explains an incident, since 2026-12-25 (`assistant.enabled`, off by default; `tests/telegram_assistant_tests.rs`). Not verified against the real Claude API
- [x] No silent event loss: broadcast channel bounded, backpressure handled — the broadcast channel holds 1000 events; a subscriber that falls behind loses the oldest ones, and the loss is counted (`netwatch_eventbus_dropped_events_total{subscriber}`, `tests/event_pipeline_tests.rs::events_lost_by_a_slow_subscriber_are_counted`) and alerted (`NetwatchEventsDropped`). Writes to SQLite go through a bounded queue whose producers wait when it is full (`the_writer_keeps_every_row_while_the_database_is_locked`)
- [x] Unit tests for state machine, dedup, correlation logic
- [x] HTTP API: list/get incidents, acknowledge/resolve/close (operator role, actor from token, 409 on invalid transition) — `tests/incident_api_tests.rs`
- [x] Root cause hypothesis tracking with operator confirmation API

### Risks
- Correlation ≠ causation: always store evidence + confidence, never auto-claim root cause
- Telegram API limits: implement token bucket, queue with persistence

---

## Objective 4: Deployable Observability Stack

**Priority:** High
**Phase:** P1
**Dependencies:** P0 Dockerfile, docker-compose
**Tests:** `tests/observability_assets_tests.rs::dashboards_and_rules_only_use_exported_metrics`, `tests/telegram_api_tests.rs::webhook_forwards_to_telegram_when_enabled`

### Required Features
- **Dockerfile**: multi-stage Rust build, non-root user, distroless/scratch final, healthcheck, no build tools in final
- **docker-compose.yaml** with profiles:
  - `core`: netwatch + SQLite volume
  - `observability`: Prometheus + Grafana + Alertmanager
  - `messaging`: Kafka + Zookeeper/KRaft
  - `full`: all above
- **Prometheus**: scrape config, retention, rules for netwatch alerts, persistent volume
- **Grafana**: provisioned datasources, dashboards (JSON), persistent volume for dashboards/plugins
- **Alertmanager**: Telegram receiver, inhibition rules, routing tree
- **Netwatch metrics exposed**: availability, latency histograms, scheduler health (`netwatch_scheduler_jobs_total`, `netwatch_scheduler_errors_total`), collector status, event engine health, API health
- **Cardinality control**: no unbounded labels (IP, hostname, URL, error message, incident ID)
- **Backup/restore**: documented procedure for Prometheus, Grafana, SQLite, Kafka

### Acceptance Criteria
- [x] `docker compose --profile core up` → netwatch API reachable, SQLite persists
- [x] `docker compose --profile observability up` → Prometheus scrapes netwatch, Grafana loads dashboards — verified 2026-12-22 with `./scripts/compose_smoke.sh` (isolated copy, `--profile full`: netwatch itself is in the `core`/`full` profiles): target `netwatch` up, 14 rules loaded, 2/2 dashboards provisioned, Grafana queries Prometheus
- [x] `docker compose --profile full up` → all services healthy, Kafka optional for core — 6/6 running, netwatch healthy; netwatch has no Kafka code at all. The Kafka scrape job was removed: neither the broker nor kafka-ui exposes Prometheus metrics (needs a JMX exporter)
- [x] Stop/start containers → Prometheus/Grafana/SQLite data intact — `compose_smoke.sh`: a silence, the pre-stop Prometheus samples and a Grafana folder survive
- [x] Dashboards provisioned (no manual import): `netwatch-overview` and `netwatch-operations` (incidents, silences, SLO burn, SNMP, synthetic checks, scheduler) are provisioned in Grafana 11.1.0 (`compose_smoke.sh`); a test checks that every metric they use is exported. The detail of a device and the topology are pages of the web UI (**Detalle**, since 2026-12-25, and **Topología**; `tests/web_ui.test.cjs`) and not Grafana dashboards: those need per-device series, which the cardinality policy rules out, and Grafana has no data source for the topology API
- [x] Alertmanager routes netwatch alerts to Telegram (test with mock) — in the stack an alert posted to Alertmanager reaches `/api/v1/alerts/webhook` and netwatch forwards it to a mock Bot API (`compose_smoke.sh` since 2026-12-23, through `telegram.api_base_url`/`TELEGRAM_API_BASE_URL`; the webhook needs a token in `credentials_file` or the path in `auth.public_paths`); also in process in `tests/telegram_api_tests.rs`. That netwatch itself is down (`NetwatchDown`) is told to Telegram by Alertmanager, since 2026-12-25 (`alertmanager/start.sh`, `tests/alertmanager_start_test.py`, `compose_smoke.sh`). The real Telegram API is not verified. Rules (incidents, SNMP, SLO burn, storage, event loss, notifications) pass `promtool check` and the unit tests in `prometheus/tests/netwatch_rules_test.yml` (`scripts/check_observability.sh`, CI docker job)
- [x] `docker compose down -v` → volumes removed; `up` → clean slate — `compose_smoke.sh`
- [x] Resource limits defined (CPU/memory) for each service — `deploy.resources` limits and reservations for all six services in `compose.yaml`

### Risks
- Kafka adds significant resource overhead; keep optional
- Grafana provisioning requires writable volume for dashboard updates

> **Note:** the Docker/Compose stack was validated locally on 2026-12-22 with `scripts/compose_smoke.sh`, and again on 2026-12-25; the CI docker job builds the image and validates the Prometheus and Alertmanager configuration (`scripts/check_observability.sh`), and the workflow `Stack` starts it whole, in the pull requests that touch something of it and every week. Objective 3 (Event & Incident Engine) is complete; Objective 13 (Synthetic Service Monitoring) measures per-phase HTTP latency since 2026-12-23.

---

## Objective 5: Inventory & SNMP Monitoring

**Priority:** High
**Phase:** P2
**Dependencies:** P0 storage, discovery, scheduler
**Tests:** `tests/snmp_tests.rs::polls_system_and_interfaces_from_a_device`, `tests/snmp_tests.rs::snmpv3_auth_priv_works_and_wrong_secret_fails`, `tests/snmp_trap_tests.rs::traps_and_informs_are_stored_announced_and_trigger_a_poll`

### Required Features
- **Inventory**: routers, switches, printers, APs, servers, generic; site/network/VLAN/tags
- Persistent device record with observed interfaces, vendor/model (from sysObjectID), history
- **SNMPv2c**: community-based (legacy support)
- **SNMPv3**: authPriv (SHA/AES), per-device credentials
- Polling: ifTable/ifXTable (status, speed, in/out octets, errors, discards), CPU, memory, uptime
- Rate calculation: bits/sec from counter deltas (handle 32/64-bit wrap)
- Credential protection: never in logs, API responses, or SQLite plaintext (use env/secrets)
- Concurrency limits & rate limiting per target
- No unauthorized network scanning (target list only from inventory)

### Acceptance Criteria
- [x] SNMPv2c and SNMPv3 authPriv polling against a simulated agent returns the expected OIDs (`tests/snmp_tests.rs`, in-process `async-snmp` agent; wrong community / wrong privacy password fail)
- [x] Interface metrics stored: latest values and rates in `snmp_interfaces` plus sampled history in `snmp_interface_history` (up interfaces, configurable interval/retention) — not in the legacy `observations` table
- [x] Utilization % = `rate / speed * 100` (`in_utilization_pct`/`out_utilization_pct` in `GET /api/v1/snmp/interfaces`; `ifHighSpeed` preferred over `ifSpeed`)
- [x] Credentials come from the environment through `${VAR}` expansion, never stored in SQLite, never serialised or logged
- [x] Concurrency limit (`scheduler.concurrency`), per-request timeout/retries and per-target pacing (`max_requests_per_second`, counted in operations, not UDP packets)
- [x] Integration test with a mock agent (no `snmpsim` needed)
- [x] No community strings in logs or API output (Debug masks secrets; config/API tests)
- [x] Targets come only from `snmp.targets` and must pass the SSRF policy (no scanning)
- [x] Inventory: devices upserted into `devices`, `site`/`device_type`/`tags` metadata, vendor from the sysObjectID enterprise number (17 vendors), and model, serial number and software version from ENTITY-MIB (2026-12-23, `the_model_comes_from_the_first_chassis_of_entity_mib`)
- [x] CPU/memory from HOST-RESOURCES-MIB; SNMPv1; SNMPv3 authNoPriv and noAuthNoPriv (tested against the mock agent)
- [x] UCD-SNMP-MIB for CPU (`ssCpuIdle`) and memory (`memTotalReal`, `memAvailReal`, `memBuffer`, `memCached`) when HOST-RESOURCES-MIB lacks them (2026-12-23, `ucd_snmp_mib_fills_in_what_host_resources_lacks`)
- [x] VLAN model: 802.1Q VLANs per device from Q-BRIDGE-MIB (`dot1qVlanStaticTable` names, egress and untagged ports translated to ifIndex, `dot1qPvid` per interface) in `snmp_vlans`, plus the host's VLAN interfaces (netlink), served on `GET /api/v1/vlans` (2026-12-23, `vlans_and_port_vlan_ids_come_from_q_bridge_mib`, `vlans_are_stored_replaced_and_served_by_the_api`)
- [x] SNMP traps/informs: v1/v2c traps and v2c informs (`snmp.traps`): community allowlist from the environment, allowed sources (default: the targets), global rate limit, bounded storage in `snmp_traps` with retention, `snmp_trap` events, `GET /api/v1/snmp/traps`, and an immediate poll of the target on linkDown/linkUp (2026-12-23, `tests/snmp_trap_tests.rs`, `link_traps_trigger_an_immediate_debounced_poll`)
- [x] SNMPv3 traps and informs (`snmp.traps.users`): authentication required and encryption by default, engine ID kept in SQLite, refusals counted by reason (2026-12-23, `v3_notifications_need_the_credentials_of_a_user`, `informs_arrive_after_a_restart`; checked with net-snmp 5.9.1)

### Risks
- [x] SNMPv3 engine IDs: discovered in both directions, nothing to configure
- Vendor MIB variations; use standard IF-MIB + HOST-RESOURCES-MIB first

---

## Objective 6: Traffic Analysis & Consumption

**Priority:** Medium-High
**Phase:** P5
**Dependencies:** Objective 5 (SNMP interface counters); routers or hosts that export NetFlow/IPFIX
**Tests:** `tests/flow_tests.rs::what_an_exporter_sends_is_ranked_by_the_api`, `tests/flow_tests.rs::a_scan_opens_an_incident_that_ends_with_it`, `tests/capture_tests.rs::a_capture_keeps_the_headers_and_who_asked_for_it`

> **Status 2026-12-23:** SNMP-based ranking, NetFlow v5/v9 and IPFIX collector, breakdown by host, service, protocol and interface, deterministic detectors and on-demand PCAP captures are implemented. sFlow is out of scope: it samples packets instead of counting flows, so scans go unnoticed.

### Required Features
- Top talkers by interface/device (bytes, packets, flows)
- Protocol/service breakdown (from NetFlow/sFlow/IPFIX if available)
- Optional PCAP capture: on-demand, duration/size limited, explicit permission
- Anomaly: new destinations, port scans, connection rate spikes
- Baselines: historical latency, volume, frequency per host/service
- Deviation detection: configurable thresholds, evidence-based
- Correlation with incidents & changes
- No payload capture/storage by default; privacy documented
- Deterministic detectors first; ML optional, bounded cost/latency

### Acceptance Criteria
- [x] SNMP-based interface ranking works without external collectors (`GET /api/v1/traffic/top`: avg / peak / p95 / volume per interface; `tests/traffic_tests.rs`)
- [x] NetFlow ingestion (if enabled) populates protocol/service stats (`flows`, `GET /api/v1/flows/top`; `src/netflow.rs` against datagrams of a real exporter, `tests/flow_tests.rs::what_an_exporter_sends_is_ranked_by_the_api`)
- [x] PCAP capture requires explicit CLI/API call with TTL/size limits (`netwatch capture`, `POST /api/v1/captures`; administrators only, headers only unless allowed and asked for; `tests/capture_tests.rs`)
- [x] Scan detector: evidence = flow records, threshold = new destinations/min (rule type `new_destinations`; also `port_scan`, `connection_rate` and `volume`; a finding opens an incident and its end resolves it: `a_scan_opens_an_incident_that_ends_with_it`)
- [x] All detectors have: rule ID, data source, threshold, false-positive tunable (`GET /api/v1/flows/rules`; `ignore_sources`, `ignore_destinations`, `ignore_ports`, `factor`)
- [x] Detector can be disabled without code change (`enabled: false` in the rule, `rules: []` for all)

### Risks
- [x] The original plan was an external collector (nfdump, goflow2) read through its API. Decided on 2026-12-23: a small decoder in the binary instead. It needs no other service to deploy, back up and secure, the formats are public standards, and what it reads was compared with nfdump
- Flow export has no authentication and records are personal data: allowlist of exporters, operator-only API, short retention (`docs/OPERATIONS.md`)
- [x] PCAP needs privileges: `CAP_NET_RAW` (not `CAP_NET_ADMIN`, because captures are not promiscuous). tcpdump gets it, not netwatch; how to grant it is in `docs/OPERATIONS.md`

---

## Objective 7: Intelligent Anomaly Detection

**Priority:** Medium-High
**Phase:** P4
**Dependencies:** Objective 1 (historical baselines), Objective 3 (events)
**Tests:** `tests/anomaly_tests.rs::one_check_far_from_the_usual_is_a_spike`, `tests/anomaly_tests.rs::an_anomaly_is_announced_once_and_its_incident_ends_with_it`, `tests/anomaly_tests.rs::a_false_positive_ends_and_does_not_hide_a_bigger_one`

### Required Features
- Baselines: rolling p50/p95/p99 latency, volume, check frequency per entity
- Deviation types: sudden spike, gradual drift, periodic pattern break
- Evidence: baseline window, current value, z-score or percentile rank
- Configurable: sensitivity, minimum samples, lookback window, anomaly cooldown, min absolute change
- Correlation: anomaly + recent change (deploy, config, topology) + incident
- Each anomaly: rule ID, data points, explanation, confidence
- Detector registry: enable/disable per rule, per entity group
- False positive tracking: operator feedback loop

### Acceptance Criteria
- [x] Baseline computed from the checks of a configurable window, that does not include what is compared with it (`detect` in `src/anomaly.rs`)
- [x] Anomaly event includes: detector, entity, baseline stats, current value, evidence (`AnomalyEvidence`)
- [x] Unit test: synthetic baseline + injected spike → anomaly fired with correct evidence (`tests/anomaly_tests.rs`)
- [x] Each one is stored, announced once (also after a restart) and ends when the latencies are as they were when it began: its incident is resolved. Until 2026-12-24 none ended
- [x] Drift looks at the last 10 minutes. Until 2026-12-24 it looked at the ones before the baseline, so it told what was already over
- [x] Detectors enabled per entity or tag (`anomaly.rules`), and the thresholds of the pattern break in the configuration
- [x] False positives: an operator marks them and the ones like them are not announced for 30 days (`POST /api/v1/anomalies/{id}/feedback`)
- [x] Correlation: anomalies are in the timeline and in the incident reports, with the changes
- [x] No ML dependency in core

### Risks
- Seasonal patterns (daily/weekly) are not modelled: what changes every night at the same time is told every night, until it is marked as a false positive or a rule leaves it out
- Only latencies are analysed; traffic has its own detectors (`flows.rules`)

---

## Objective 8: Professional Software Engineering

**Priority:** Critical (transversal)
**Phase:** All
**Dependencies:** None (applies to all code)
**Tests:** `tests/persistence_tests.rs::test_migrations_on_existing_database`, `tests/event_pipeline_tests.rs::the_writer_keeps_every_row_while_the_database_is_locked`, `tests/release_test.py::test_nothing_is_published_without_the_checks_nor_without_a_tag`

### Required Features
- **CI (PR)**: `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`, `cargo build --release`, migration tests, API contract tests, metrics cardinality tests, config validation, Dockerfile/Compose validation, dependency vuln scan, secret detection
- **CD**: GHCR multi-arch images, semantic version tags, SBOM (syft), cosign provenance/signing, release notes, artifacts with checksums
- **Testing**: unit (domain logic), integration (API+SQLite), resilience (DB down, Kafka down, Telegram down, restart mid-check), load (API + scheduler throughput)
- **Security**: API auth (when exposed), SSRF protection, input validation, rate limits, secret redaction, non-root containers, dependency updates, SECURITY.md
- **Migrations**: forward-compatible, tested from empty + from previous version
- **Backups**: documented, tested restore procedure
- **Documentation**: ARCHITECTURE.md, DEVELOPMENT.md, CONFIGURATION.md, API.md, OPERATIONS.md, CONTRIBUTING.md

### Acceptance Criteria
- [x] GitHub Actions workflow blocks PR on any failed check
- [x] Release workflow publishes to GHCR with `X.Y.Z`, `X.Y`, `sha-<short>`, `latest` (`.github/workflows/release.yml`, amd64 and arm64, keyless cosign signature) — what it publishes was checked from outside with 0.1.0 (2026-12-27), 0.1.1, 0.2.0 and 0.2.1 (2027-01-01): the four tags are the same image, for both architectures; that image, which anybody can pull, has the same binaries as the page of the release; and the signatures of both are those of the workflow with that tag. It passes the whole CI and the stack before publishing, refuses a tag that is not the version of `Cargo.toml`, has a rehearsal that publishes nothing (a branch `rehearsal/…`, or Run workflow), and cross-compiles for arm64 instead of emulating the compiler, which takes hours
- [x] SBOM (SPDX, by the scanner of BuildKit, which is syft) of each architecture, in the image and beside the binaries of the release — same workflow, which fails if the crates are not in it; made on GitHub in the rehearsal of 2026-12-27. The binaries carry the list of their crates (`cargo-auditable`), which a scan does not see otherwise
- [x] Load test: 1000 concurrent checks, <100ms p99 API latency, <500MB RSS — `./scripts/load_test.sh` (manual, not in CI): 1000 TCP checks every 10 s (50 at a time) and 16 API clients for 60 s; on 2026-12-22 (i7-9750H, WSL2) p99 17.5 ms over 160 012 requests, 0 errors, peak RSS 39.3 MB, 0 skipped runs. The target was local; slow targets need a larger `scheduler.concurrency` (`docs/TESTING.md`)
- [x] Resilience test: kill DB → scheduler pauses, resumes on recovery; no data loss — `tests/event_pipeline_tests.rs::the_writer_keeps_every_row_while_the_database_is_locked`: another connection holds the write lock, the writer retries (`netwatch_storage_write_retries_total`), producers block on the bounded queue, and after the lock is released every row is written. A blocked job never overlaps with itself, its ticks are skipped (`scheduler::tests::a_slow_job_never_overlaps_with_itself`). Nor does a full disk lose anything: `tests/event_pipeline_tests.rs::the_writer_keeps_every_row_while_the_disk_is_full` (2026-12-27). Not covered: a deleted database file
- [x] `cargo audit` / `cargo deny` clean on main — the CI security job checks it with every change and every week, and `main` has passed it since 2026-12-26. No vulnerabilities; one warning, that nobody maintains `chrono`, which `.cargo/deny.toml` ignores with a comment. The other one, `rustls-pemfile`, was removed on 2026-12-27
- [x] Secret detection and dependency updates, since 2026-12-27: `gitleaks` reads every commit in the CI security job (`scripts/check_secrets.sh`; what is not a secret, with its reason, in `.gitleaks.toml`), and Dependabot proposes the updates once a month (`.github/dependabot.yml`)
- [x] The licences of the crates go with every binary, inside it (`netwatch licenses`), and in the image, since 0.1.1 — `tests/third_party_notices_test.py::test_it_has_what_the_program_contains_now` fails if the dependencies change and `THIRD-PARTY-NOTICES.txt` does not
- [x] All 16 objectives have at least one automated test verifying acceptance criteria — the line **Tests** of each one (`tests/roadmap_test.py`, since 2026-12-24)

### Risks
- CI time: parallelize, cache cargo target
- CD permissions: use OIDC, least-privilege GITHUB_TOKEN

---

## Objective 9: Distributed & Multi-site Monitoring

**Priority:** High (long-term)
**Phase:** P5
**Dependencies:** Objective 4 (stack), Objective 8 (auth/comms)
**Tests:** `tests/multisite_tests.rs::the_binary_registers_and_forwards_what_it_measures`, `tests/multisite_tests.rs::the_same_target_is_compared_across_three_sites`, `tests/multisite_tests.rs::an_agent_restarted_while_the_central_is_down_loses_nothing`

### Required Features
- Agent registration with site/location metadata
- Central collector API (ingest observations, events, topology)
- Perspective-aware checks: same target from multiple sites
- Agent health: heartbeat, last check, version, config hash
- Secure comms: mTLS or token auth, no plaintext
- Graceful degradation: agent buffers locally, flushes on reconnect
- Comparative views: latency diff, availability diff per site

### Acceptance Criteria
- [x] Agent binary registers with central API on startup (`upstream.enabled`; retried with a growing pause while the central is away) — `tests/multisite_tests.rs::the_binary_registers_and_forwards_what_it_measures` runs both binaries, the agent first
- [x] Central API distinguishes observations by `agent_id` + `site_id` — `GET /api/v1/agents`, `/agents/results`, `/agents/events`, `/agents/topology`; `the_same_target_is_compared_across_three_sites`, `a_batch_sent_again_is_not_stored_twice` (the same ids from another agent are its own results)
- [x] Dashboard shows same target from 3 sites with latency comparison — "Multi-sitio" in the web UI over `GET /api/v1/sites/compare` (mean and p95 latency, difference from the fastest site, availability difference, `scope` of a failure); `tests/web_ui.test.cjs` "the same target is compared across three sites". Not a Grafana dashboard: site ids are not metric labels
- [x] Agent restart → no observation loss (local SQLite buffer) — `upstream_outbox`, written in the transaction that stores the result; `an_agent_restarted_while_the_central_is_down_loses_nothing` (750 results, restarted halfway, delivered exactly once)
- [x] mTLS or token auth enforced on ingest endpoint — both: a token per agent (role `agent`, username = agent id, no other access) always, mTLS when the central requires it; `https` is mandatory unless `allow_http`. `only_the_agent_a_token_names_can_send`, `agents_reach_the_central_over_mutual_tls`

### Decisions (2026-12-23)
- Agents push over HTTPS to the API port of the central; no extra broker or port. Delivery is at-least-once and the central deduplicates by `(agent_id, id)`.
- Remote results stay in their own tables: they do not feed the central's incidents, SLO or alerts, since each agent already runs its own.
- The central tells a stale agent from a failed target: `status` in `/api/v1/agents`, `netwatch_collector_agents{status}`, the `NetwatchAgentStale` rule and, since 2026-12-25, an incident until the agent is back (`src/agent_watch.rs`).

### Risks
- Clock sync: require NTP/chrony on agents; use observed_at from agent (the collector rejects results more than 5 minutes in the future)
- Schema evolution: versioned contract (`schema: 1`; unknown fields ignored, unknown versions refused with 400)

---

## Objective 10: Root Cause Analysis

**Priority:** High
**Phase:** P4
**Dependencies:** Objective 2 (topology dependencies), Objective 3 (incidents), Objective 11 (change history)
**Tests:** `tests/root_cause_tests.rs::a_gateway_explains_the_five_devices_behind_it`, `tests/root_cause_tests.rs::the_decision_of_an_operator_outlives_the_checks`

### Required Features
- Dependency graph: service → host → gateway → uplink
- Symptom grouping: all failing checks sharing a dependency
- Hypothesis generation: "gateway X down" (evidence: gateway check failed, 10 downstream devices failing)
- Confidence scoring: direct observation > correlation > heuristic
- Human-confirmed root cause stored with incident
- Timeline: changes + anomalies + checks + incidents merged

### Acceptance Criteria
- [x] Given gateway failure + 5 device failures → hypothesis "gateway" with confidence > 0.8 (`tests/root_cause_tests.rs`; the graph says who needs whom, `topology::Dependencies`)
- [x] Hypothesis includes: evidence checks, topology path, time correlation (`Hypothesis` in `src/root_cause.rs`: evidence, and for each symptom its dependency path)
- [x] Failing checks that share a dependency are one problem, also when nobody checks what they share or when it works and the problem is beyond it
- [x] Operator can confirm or reject a hypothesis; it is stored with the incident as it was then, with who and when (`POST /api/v1/incidents/{id}/hypothesis/confirm`)
- [x] No hypothesis presented as fact without evidence: `basis` says whether it was observed, correlated or is only a change near in time, and each one has its own range of confidence
- [x] Timeline of changes, anomalies, alerts, checks, incidents and silences in one list (`src/timeline.rs`, `GET /api/v1/timeline`, incident reports, web UI)
- [x] Unit test: topology fixture + check results → correct hypothesis ranked first (`tests/root_cause_tests.rs`, through the real `CheckRecorder`)

### Risks
- Correlation ≠ causation: always label as "probable cause", store confidence
- Incomplete dependency graph limits hypothesis accuracy

---

## Objective 11: Change Audit & Drift Detection

**Priority:** Medium-High
**Phase:** P3
**Dependencies:** Objective 2 (topology history), Objective 5 (inventory)
**Tests:** `tests/drift_tests.rs::a_difference_that_lasts_opens_an_incident_until_it_ends`, `tests/drift_tests.rs::what_there_is_now_can_be_exported_and_differs_in_nothing`

### Required Features
- History: interface IP/MAC changes, route changes, device appearance/disappearance
- Comparison: inventory expectation vs. discovered reality
- Drift report: added/removed/modified entities with timestamps
- Correlation: drift event ↔ incident (did change cause outage?)
- Export: diff report (JSON, Markdown)

### Acceptance Criteria
- [x] Discovery runs record every interface/route/device with timestamp
- [x] Diff between two discovery snapshots shows all changes: of devices, interfaces, addresses, networks and the links between them (`TopologyDiff`). A route that changes is an event of its own (`route_changed`)
- [x] Drift detection: expected inventory (from config) vs. discovered → report (`inventory`, `src/drift.rs`, `GET /api/v1/inventory/drift`, `netwatch inventory drift`; `tests/drift_tests.rs`). Until 2026-12-24 the comparison existed but nothing used it
- [x] What differs and lasts opens an incident, and it is a possible cause of the others (`inventory_drift`, `inventory_restored`)
- [x] Incident timeline includes "configuration change detected at T-5min" (`topology_changed`, `route_changed` and `inventory_drift` events; `timeline_includes_configuration_changes_before_the_incident`)
- [x] Export produces valid JSON + human-readable Markdown

### Risks
- Churn: frequent DHCP changes create noise: only what lasts `inventory.confirm_after_seconds` is announced

---

## Objective 12: Maintenance & Change Management

**Priority:** Medium-High
**Phase:** P3
**Dependencies:** Objective 3 (silences), Objective 4 (Alertmanager)
**Tests:** `tests/silence_tests.rs::silenced_event_creates_no_incident_until_silence_ends`, `tests/silence_tests.rs::recurrences_follow_their_time_zone_across_dst`

### Required Features
- Maintenance calendars (recurring, one-off)
- Selective silences: by device, service, subnet, tag
- Auto-expiry: silence ends at window close
- Distinction: silenced alert (not fired) vs. check still runs (data collected)
- History: all silences with creator, reason, duration

### Acceptance Criteria
- [x] Schedule silence via API; verify no alert fires during window (`POST /api/v1/silences`; `tests/silence_tests.rs`)
- [x] Checks still execute and persist observations during silence (a silence only affects `IncidentEngine`; the scheduler and persistence are untouched)
- [x] Silence expiry → alerts resume if condition persists (within ~5 s; deferred events are persisted and survive a restart)
- [x] Audit log: who created silence, when, for what, expiry (`silences` table, cancel keeps the row)
- [x] Recurring weekly calendars (UTC) and alert on forgotten one-off silences (`netwatch_silences_stale` + `NetwatchStaleSilence`)
- [x] Matching by subnet/tag; calendars in other time zones; monthly recurrence — `subnet`/`tag` selectors (addresses from the entity id, IP-literal check/SNMP targets and failed-check evidence; tags from `synthetic_checks[].tags` and `snmp.targets[].tags`), `days_of_month`, `weeks_of_month` (n-th/last weekday) and IANA `timezone` (DST-aware) — `tests/silence_tests.rs`, `tests/slo_tests.rs::subnet_and_tag_silences_exclude_maintenance_of_the_entities_they_match`

### Risks
- Forgotten silences: alert on silences older than N days

---

## Objective 13: Synthetic Service Monitoring

**Priority:** High
**Phase:** P1
**Dependencies:** P0 scheduler, monitoring, storage
**Tests:** `tests/http_probe_tests.rs::measures_dns_connect_and_time_to_first_byte`, `tests/tls_check_tests.rs::the_expiry_threshold_fails_the_check`, `tests/tls_check_tests.rs::a_certificate_about_to_expire_is_told_and_its_check_passes`, `tests/monitoring_tests.rs::the_greeting_of_the_server_can_be_checked`

### Required Features
- HTTP/HTTPS: status code, body match, cert validation, redirect chain
- DNS: resolution, record types (A, AAAA, CNAME, MX), DNSSEC validation
- TCP: connect, banner grab, STARTTLS
- TLS: cert expiry, chain validity, OCSP, cipher suite
- Per-phase latency: DNS, TCP, TLS, TTFB, total
- Configurable endpoints with headers, auth, expected response
- Independent of host availability (service can fail while host up)

### Acceptance Criteria
- [x] HTTP check validates status 200 + body contains "OK"
- [x] DNS check resolves the record and verifies the answers: addresses or networks, names, texts (`expected_answers`); until 2026-12-23 the scheduled checks could not say what they expected
- [x] DNS record types A, AAAA, CAA, CNAME, MX, NS, PTR, SOA, SRV and TXT, against the servers of the system or a given one, and DNSSEC validation from the root keys (2026-12-23, tests in `src/monitoring/dns.rs`)
- [x] TCP check reads the greeting of the server (2026-12-23, `the_greeting_of_the_server_can_be_checked`)
- [x] STARTTLS for SMTP, IMAP, POP3 and FTP (2026-12-23, `starttls_reaches_the_certificate_of_a_mail_server`; checked with a public mail server)
- Closed without implementing: OCSP (rustls does not evaluate it and the authorities are retiring it) and a cipher suite policy (rustls only negotiates TLS 1.2 and 1.3 with authenticated encryption)
- [x] TLS check warns 30/14/7 days before expiry: `expiry_warning_days`, an incident that is more serious with each step while the check passes (2026-12-31, `src/certificates.rs`; until then there was only one threshold, `check_expiry_days`, which makes the check fail)
- [x] Metrics: `netwatch_synthetic_check_total_duration_seconds` histogram and `netwatch_synthetic_checks_total` counter, labelled by `protocol` — until 2026-12-22 the histograms used `target`, which exported every configured host/URL (`tests/metrics_cardinality_test.rs::synthetic_check_metrics_carry_no_target`)
- [x] Per-phase latency of HTTP/HTTPS checks (since 2026-12-23): the probe opens the connection itself (hyper + rustls) and measures DNS resolution, TCP connect, TLS handshake and time to first byte, summed over redirects; stored in `check_results` (`dns_ms`, `connect_ms`, `tls_ms`, `ttfb_ms`, `phases` in `GET /api/v1/checks`) and exported as `netwatch_synthetic_check_phase_duration_seconds{protocol,phase}` (`tests/http_probe_tests.rs`, `tests/metrics_cardinality_test.rs::synthetic_check_metrics_carry_no_target`). The DNS/TCP/TLS/TTFB histograms exported until 2026-12-22 were fixed fractions of the total and were removed then. DNS, TCP and TLS checks store and export their phases too
- [x] Redirect chain: followed up to `ssrf.max_redirects`, every hop validated by the SSRF policy (host, port and each resolved address); credentials are not sent to another origin
- [x] CA bundle handling: system store read once, plus a per-check `ca_file` for internal CAs
- [x] Service status decoupled from host: every synthetic check is an entity of its own (type `service`) with its state, results and incidents
- [x] Integrated with scheduler via config `synthetic_checks`

### Risks
- TLS verification requires system trust store; document CA bundle handling
- Redirect loops: max redirects configurable

---

## Objective 14: Capacity Planning

**Priority:** Medium
**Phase:** P4
**Dependencies:** Objective 1 (historicals), Objective 5 (SNMP utilization)
**Tests:** `tests/capacity_tests.rs::what_is_running_out_is_told_in_advance_until_it_no_longer_is`, `tests/capacity_tests.rs::after_a_jump_only_the_new_level_counts`, `tests/traffic_tests.rs::device_cpu_and_memory_trends_report_time_to_threshold`

### Required Features
- Traffic/utilization trends (linear, exponential fit)
- Saturation thresholds: interface >80%, CPU >80%, memory >85%
- Time-to-limit estimation with confidence interval
- Bottleneck identification: top constrained resources
- Report: available headroom, projected exhaustion date

### Acceptance Criteria
- [x] Trend computed from last 30d of utilization samples — latency data in the planner; SNMP interface utilization (`/api/v1/capacity/interfaces`) and device CPU/memory (`/api/v1/capacity/devices`, since 2026-12-23). Of SNMP there are only the days that `snmp.history_retention_days` keeps: 14 by default, up to 365
- [x] Projection includes: model type, R², assumption (linear growth) — `TrendAnalysis` in `capacity_planning.rs`
- [x] Report generated via CLI **and API** (`/api/v1/capacity/report`), includes uncertainty disclaimer — markdown/JSON
- [x] Unit test: synthetic linear growth → predicted date within 10% — `tests/capacity_tests.rs`

### Additional Implemented Features (Checkpoint 2026-11-22)
- [x] Linear regression uses actual timestamps (seconds since window_start) not sequential indices
- [x] Saturation threshold uses configurable percentage of max observed (or nominal_capacity if set)
- [x] `capacity_source` field tracks "nominal_capacity" vs "max_observed_proxy"
- [x] Regression over hourly averages, so that many checks in an hour do not make the interval narrower than it is
- [x] Reports include capacity source and uncertainty disclaimer
- [x] The `capacity_planning` job opens an incident before an interface, a CPU or a memory reaches its threshold (`capacity.warn_within_days`). Until 2026-12-24 it computed the report and threw it away. What it has to remember between two looks (a growth is told when it has lasted two days) is in the table `capacity_watch`, so that a restart every night does not hide anything (`tests/capacity_tests.rs::what_is_running_out_is_told_in_advance_until_it_no_longer_is`)

### Gaps Remaining
- [x] Confidence intervals for time-to-saturation of **interfaces** (`GET /api/v1/capacity/interfaces`, 95 % from the slope standard error) and, since 2026-12-24, of the latencies of the report (`capacity.confidence_level`)
- [x] Exponential fit alternative to linear regression — `fit_exponential` in `capacity_planning.rs`; chosen (`model: exponential`) only when it at least halves the squared error of the line; `tests/capacity_tests.rs::exponential_growth_uses_the_exponential_model` (projection within 10 %)
- [x] SNMP utilization data: interface utilization trends, and since 2026-12-23 CPU/memory history per device (`snmp_device_history`) with its trend and time to the roadmap thresholds (CPU 80 %, memory 85 %) in `GET /api/v1/capacity/devices` (`tests/traffic_tests.rs::device_cpu_and_memory_trends_report_time_to_threshold`)

### Risks
- Non-linear growth: a jump of the level is detected, and the trend is the one since then; with two weeks of history each day is compared with the same one of the week before, so that the rhythm of the week is not a growth (2026-12-24)
- Max-observed proxy underestimates true capacity; nominal_capacity config mitigates but requires manual input

---

## Objective 15: Reproducible Incident Reports

**Priority:** Medium
**Phase:** P3
**Dependencies:** Objective 3 (incident history), Objective 1 (metrics), Objective 11 (changes)
**Tests:** `tests/incident_report_tests.rs::report_has_timeline_measurements_and_diagnostics`, `tests/incident_report_tests.rs::report_never_contains_secrets`

### Required Features
- Output: JSON + Markdown
- Timeline: events, checks, changes, anomalies, silences
- Measurements: before/during/after incident (availability, latency, loss)
- Affected entities: devices, services, dependencies
- Evidence: raw check results, metric snapshots, topology diff
- Probable cause + confidence
- Suggested diagnostic commands (ping, traceroute, snmpwalk)
- Version + data provenance (schema version, collector versions)
- No secrets in report

### Acceptance Criteria
- [x] `netwatch incident report <incident-id> --format markdown` → valid report (`src/incident_report.rs`)
- [x] Report includes all timeline events with timestamps (incident transitions, events, check state changes, silences; capped at 5000 rows per section and flagged when truncated)
- [x] Metrics section shows pre-incident baseline vs. incident window (before / during / after)
- [x] Diagnostic commands are copy-paste runnable (ping, traceroute, dig, curl, `netwatch monitor tcp`; hostile targets are dropped; no `snmpwalk`: the report has no SNMP section)
- [x] Redaction test: Telegram tokens, bearer tokens and secret-named fields absent from output (SNMP credentials are covered by key names; the report includes no SNMP data)

### Risks
- Large incidents → large reports; add pagination/section filtering

---

## Objective 16: Verified Disaster Recovery

**Priority:** High
**Phase:** P3
**Dependencies:** Objective 4 (persistent volumes), Objective 8 (backup docs)
**Tests:** `tests/backup_stack_test.py::test_an_encrypted_backup_needs_its_passphrase`, `scripts/backup_restore_drill.sh`, `scripts/compose_smoke.sh`

### Required Features
- Backup: SQLite (`.backup`), Prometheus (snapshot), Grafana (dashboard JSON + DB), Kafka (if used)
- Restore procedure: documented, scripted
- Integrity: checksum verification, row counts
- RPO/RTO targets defined per component
- Test: CI job or documented drill restores full stack in clean environment
- Retention: configurable per data type
- Encryption at rest for backups (optional, documented)

### Acceptance Criteria
- [x] `scripts/backup.sh` produces timestamped, verified archives (SQLite); since 2026-12-23 `scripts/backup_stack.sh` adds the Compose stack: Prometheus TSDB snapshot, Grafana data, Alertmanager silences, sha256 of everything in `MANIFEST.json`, `--keep N`. Kafka is not backed up: netwatch does not use it
- [x] `scripts/restore.sh <archive>` restores and verifies SQLite (sha256, integrity, row counts); `scripts/restore_stack.sh <dir> --force` (2026-12-23) verifies every file and restores the four components into a running stack
- [x] Post-restore: API serves data, Prometheus has metrics, Grafana has dashboards — `NETWATCH_BIN=target/release/netwatch ./scripts/backup_restore_drill.sh` (CI e2e job, `check.sh`) for the binary, and since 2026-12-23 `compose_smoke.sh` for the stack: backup, `down -v`, `up`, restore, then the netwatch silence, the Prometheus samples of the hour before the backup, a Grafana folder and an Alertmanager silence are back; the provisioned dashboards are checked at start. The stack drill needs Docker and 1 GB of images: the CI runs it (workflow `Stack`) in the pull requests that touch something of it, every week and before a release and, for each change, `tests/backup_stack_test.py` runs both scripts against a fake `docker`
- [x] CI includes restore test for SQLite (`scripts/backup_restore_drill.sh`, run by `check.sh` and CI)
- [x] Encrypted backups (`--passphrase-file`, GnuPG with AES-256, since 2026-12-24): what does not have the passphrase, or has changed, is refused before anything is touched (`backup_restore_drill.sh`, `tests/backup_stack_test.py::test_an_encrypted_backup_needs_its_passphrase`)
- [x] RPO ≤ 1h for SQLite, ≤ 15m for Prometheus (WAL), RTO ≤ 10min — SQLite RTO measured on 2026-12-22 (WSL2): 9.9 s for a 342 MB database with 1 000 001 check results (restore 9.8 s, start 0.1 s, first API answer immediate); the backup took 17.7 s (94 MB archive). SQLite RPO is the interval between backups: hourly cron gives ≤ 1 h. Prometheus, measured on 2026-12-23 (`compose_smoke.sh`, three runs): after `kill -9` the WAL kept the samples up to one scrape (14-16 s) before the kill; after losing the volume the RPO is the backup interval plus the age of the newest snapshot sample (21-23 s), so ≤ 15 min needs a backup every 15 min; whole-stack RTO 9.2-11.8 s with the small data of the drill (`docs/OPERATIONS.md`)

### Risks
- Kafka restore complex; document as optional component
- Prometheus snapshot requires `--storage.tsdb.retention.size` headroom

---

## Cross-Objective Dependencies Graph

```
P0: Config → Storage → Scheduler → Monitoring Persistence
                           ↓
P1: Events → Incidents → Alerts (Telegram/Alertmanager)
      ↓              ↓
P1: Synthetic Checks (Obj 13)
      ↓
P1: Observability Stack (Obj 4)
      ↓
P2: Discovery → Topology (Obj 2) ← SNMP (Obj 5)
      ↓
P3: Change Audit (Obj 11) → Maintenance (Obj 12) → Incident Reports (Obj 15) → DR (Obj 16)
      ↓
P4: Anomalies (Obj 7) → Root Cause (Obj 10) → Capacity (Obj 14)
      ↓
P5: Distributed (Obj 9) → Traffic (Obj 6)
```

---

## Definition of Done (Per Feature)

A feature is **Done** when:
1. Code compiles: `cargo build --release`
2. Lint clean: `cargo clippy --all-targets --all-features -- -D warnings`
3. Format clean: `cargo fmt --check`
4. Unit tests pass (domain logic)
5. Integration tests pass (API + SQLite + real dependencies where feasible)
6. E2E smoke test passes (if applicable)
7. Documentation updated (README, API.md, CONFIGURATION.md)
8. No secrets in code/config/examples
9. Cardinality policy respected (metrics)
10. Security review: no SSRF, no plaintext secrets, input validation

---

## After the Audit (2026-12-31)

The whole repository was audited from 2026-12-28 to 2026-12-31. What was found and corrected is in section P of
[AUDIT_FINAL_REPORT.md](../AUDIT_FINAL_REPORT.md); this is what is left.

### Next, in this order

1. [x] **Delete old closed incidents** (2026-12-31). They are kept for 90 days after they are over, with what was
   decided about their causes, and the silences for 90 after their end (`scheduler.incidents_retention_days`). They
   were the only tables that grew without anybody deleting from them; now a new one makes a test fail until somebody
   says which it is (`src/retention.rs::no_table_grows_without_anybody_knowing`).
2. [x] **A token between Alertmanager and netwatch in the Compose stack** (2026-12-31). The webhook asks for the token
   of an `operator`: `./scripts/api_token.py create alertmanager --role operator` creates it, and both containers take
   it from `.env`. `alertmanager/start.sh` keeps it in a file in memory. The smoke test passes with the authentication
   on, and the webhook is no longer a public path in it.
3. [x] **Limits for each agent** (2026-12-31). Of each one the central keeps its newest 10 million results and
   100 000 events (`collector.max_results_per_agent`, `collector.max_events_per_agent`), also between two rounds of
   the job that deletes: whoever sends too much loses its own history
   (`tests/multisite_tests.rs::of_each_agent_the_newest_are_kept`). And its token says which site it is of
   (`site_id`, which `api_token.py` asks for): the central refuses any other one
   (`tests/multisite_tests.rs::an_agent_is_of_the_site_of_its_token`).
4. [x] **30 days of SNMP history** (2026-12-31). Each sample is also added to its hour, and the hours are kept for 30
   days, or for as long as `capacity.lookback_window_seconds` if it is more: the trends of objective 14 see a whole
   month though the samples are deleted after 14 days
   (`tests/capacity_tests.rs::a_month_of_history_is_seen_though_the_samples_are_gone`). A switch of 256 ports takes
   some 6 MB in them, and the API answers with its trends in 0.4 s; with those of 50 switches of 48 ports, in 3.5 s.
5. [x] **Check now** (2026-12-31). Whoever has just repaired something does not wait for the next round of its check:
   the page of an entity has a button, and the API `POST /api/v1/checks/run`, that run at once what checks it. It is
   one more run of the same jobs, so its result is stored, counts and ends the incident like any other
   (`tests/check_now_tests.rs::whoever_has_repaired_something_sees_at_once_that_it_works`), and never overlaps
   with the one of its turn.

Smaller, whenever that code is touched:

- `GET /api/v1/checks?protocol=` reads the whole table when few rows match.
- What an agent has over its maximum is deleted by its dates, and that reads what the others have sent between them
  with the database locked: some 0.2 s for each 1.5 million. An index by agent and date would avoid it, and each
  result would cost more.
- The start and the end of each flow are decoded, and nothing reads them. The tables `observations` and `vlans`
  are left from the first version, and nothing writes in them.
- The titles of the incidents and the errors of the server are in English, and the page is in Spanish.
- [x] The page of an entity of SNMP made 44 requests a minute, of the 100 that `rate_limit` allows by default. Its
  automatic query asks for all only when there is news of it, or after a minute: 17 if it is polled once a minute
  (2026-12-31, `tests/web_ui.test.cjs`).

### Left as it is on purpose

- **What an operator resolves by hand is told again after a restart** if its rule, its objective or its certificate
  still fails. The other choice is to be silent about something that goes on.
- **A wrong token is not slowed down more than any other request.** With 256 random bits there is nothing to guess.
- **An agent does not discard what its central refuses.** If a proxy says that a single result or the topology is too
  large (413), the queue waits, and the log says why.
- **The last minutes of a traffic finding can be lost** if the server stops while the database accepts nothing.
- **A certificate that is renewed while the server is stopped and its alert is silenced** is told when the silence
  ends, and resolved an hour later.
- **An SLO objective without `entity_type`** takes the results of whatever has that id. If a check and an SNMP device
  share it, say the type.
