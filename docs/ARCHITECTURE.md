# Netwatch Architecture

This document describes the **current architecture** (as implemented) and the **target architecture** (to support the 16 strategic objectives). It separates verified implementation from design proposals.

---

## Current Architecture (Implemented)

Checked against the code on 2026-12-22. One binary: without a subcommand it runs the
server (REST API, web UI, `/metrics`); with one it is a CLI (`discover local`,
`monitor ping|tcp`, `topology export`, `inventory drift|export`, `capacity report`, `incident report`, `capture`).

### Module Map

| Area | Modules |
|------|---------|
| Entry and config | `main.rs` (CLI, server wiring, job registration, SIGINT/SIGTERM drain), `config.rs` (YAML, `${VAR}` expansion, `NETWATCH_*`/`TELEGRAM_*` overrides), `logging.rs`, `reload.rs` (what `SIGHUP` changes while the server runs), `lib.rs` |
| API | `api.rs` (Axum router, `/api/v1/*`, web UI at `/` and `/ui/*`), `auth.rs` (Bearer tokens; roles administrator/operator/viewer, and agent, which can only send to the collector), `rate_limit.rs`, `tls.rs` (certificate, key, minimum version and mTLS of the API; fail-closed), `server.rs` (accept loop: HTTP/1.1 and HTTP/2, optional TLS, peer address for the rate limiter), `observability.rs` (Grafana/Prometheus links for the UI) |
| Persistence | `storage.rs` (SQLite in WAL mode with foreign keys, embedded migrations, `CheckResultWriter`, retention), `topology_store.rs`, `snmp_store.rs`, `neighbor_store.rs` |
| Checks | `scheduler.rs` → `monitoring_jobs.rs` → `monitoring/` (ICMP through the system `ping`, TCP, DNS, HTTP, TLS; HTTP/HTTPS checks drive the connection with hyper and rustls and measure DNS, connect, TLS and TTFB; `trust.rs` holds the trust store), `check_recorder.rs` (the one path of every result: hysteresis, `check_results`, event), `state_tracker.rs` (down after N failures, up after M successes), `ssrf.rs` (every probe whose target comes from the configuration or the API; exempt: the gateway pings, whose address is the kernel's default-route next hop, and the local CLI `monitor` commands) |
| Events and incidents | `events.rs` (broadcast `EventBus`), `event_recorder.rs`, `incidents.rs` (engine and store), `root_cause.rs` (probable causes, with what each one explains), `timeline.rs` (what happened, in one list), `incident_report.rs`, `incident_api.rs` (their endpoints) |
| Alerts and notifications | `alerts.rs` (6 rule types), `silences.rs`, `slo.rs`, `notifications.rs` (queue with retries), `telegram_bot.rs`, `telegram_config.rs`, `alertmanager.rs` (webhook) |
| SNMP and capacity | `snmp.rs`, `snmp_jobs.rs`, `snmp_traps.rs` (trap and inform receiver), `traffic.rs`, `capacity_interfaces.rs`, `capacity_devices.rs`, `capacity_planning.rs`, `capacity_watch.rs`, `anomaly.rs` |
| Traffic by flow records | `netflow.rs` (decoder of NetFlow v5/v9 and IPFIX), `flows.rs` (UDP collector, 5-minute buckets, ranking), `flow_rules.rs` (scan, connection and volume detectors) |
| Packet captures | `capture.rs` (runs tcpdump, cuts the packets after their headers, limits and deletes the files) |
| Multi-site | `upstream.rs` (agent: outbox and forwarder), `multisite.rs` (central: contract, storage and comparison of sites) |
| Network | `discovery/` (`/sys/class/net`, `/proc/net/route`, `/proc/net/ipv6_route`; VLAN interfaces and neighbours through netlink), `topology.rs` (graph, exports, `Dependencies`), `topology_builder.rs` (the graph of this host and its reconciliation), `topology_neighbors.rs` (what others add to it: SNMP devices, LLDP links, neighbours), `topology_api.rs`, `mac.rs` (finds the MAC addresses that viewers must not get, also inside names and IPv6 addresses), `drift.rs` |
| Metrics | `metrics.rs` (`/metrics`, info/uptime, operational counters registered at startup), `monitoring/metrics.rs`, `state_metrics.rs` (gauges computed from the database) |

### Server Startup and Shutdown

```
main()
  → Config: --config <yaml> (no file is looked up without it) or the built-in
    defaults, plus .env and the NETWATCH_* / TELEGRAM_* overrides; validated
  → Storage::connect → embedded migrations (migrations/, append-only)
  → CheckResultWriter task (the single SQLite writer) and event_recorder task
  → Scheduler with the jobs below; IncidentEngine task; Telegram bot task (if enabled)
  → UDP receivers: SNMP traps (snmp.traps), flow records (flows); a port that is taken stops the start
  → Packet captures (capture.enabled): private directory, leftovers of the previous run removed
  → Forwarder task (upstream.enabled): registers with the central, sends the outbox
  → Axum server (HTTPS with tls.enabled; a certificate that does not load stops the start)
  → SIGHUP: read the configuration again; take the log level, the tokens, the rate limit and
    the TLS certificate from it, or nothing if it is not valid
  → SIGINT/SIGTERM: stop the scheduler, the bot, the receivers (the flow collector stores
    what it has of the current minute) and the running capture (its file is kept), give
    running jobs a moment, drain the writer queue, exit 0
```

### Scheduled Jobs

At most `scheduler.concurrency` runs execute at once. A job never overlaps with itself:
while a run is queued or executing its next ticks are skipped
(`netwatch_scheduler_skipped_total{job}`).

A run that returns an error or panics is logged and counted
(`netwatch_scheduler_errors_total{job}`). After `scheduler.consecutive_failures_threshold`
failed runs in a row the scheduler emits `collector_error`, and `collector_recovered` with the
next run that works: the incident engine opens and resolves an incident of the job.

| Job | Registered when | Interval |
|-----|-----------------|----------|
| `synthetic_check_<id>` (one per enabled check) | `synthetic_checks.enabled` | `synthetic_checks.interval` |
| `health_check_icmp` (legacy ping to 127.0.0.1) | no synthetic checks **and** the SSRF policy allows loopback | `health.interval` |
| `gateway_checks` (ping of the default-route gateways, entity `gateway-<ip>`) | `discovery.enabled` and `discovery.monitor_gateways` | `discovery.gateway_check_interval` (≥ 5 s) |
| `discovery_persist` (interfaces, routes, devices) | `discovery.enabled` and `discovery.interval > 0` | `discovery.interval` |
| `inventory_drift` (`inventory.enabled`; announces what lasts, once) | `inventory.interval` |
| `topology_discovery` (reads the neighbours of the host with `discovery.neighbors`; incremental reconcile; `topology_changed` only on change, and a snapshot unless only neighbours changed) | same | `discovery.interval` |
| `snmp_poll_<target id>` | `snmp.enabled`, one per target | `snmp.interval` |
| `alert_evaluation` | `alert.enabled` | `alert.interval` |
| `anomaly_detection` | `anomaly.enabled` | `anomaly.interval` |
| `slo_burn_rate` | `slo.enabled` with objectives | `slo.interval` |
| `capacity_planning` | `capacity.enabled` and `capacity.warn_within_days` > 0, or something announced | `capacity.interval` |
| `state_metrics` | always | 30 s |
| `retention_prune` | always | `scheduler.retention_prune_interval` (3600 s) |
| `capture_expiry` (deletes old capture files) | `capture.enabled`, or its directory exists | 60 s |

### Path of a Check Result

```mermaid
graph LR
    JOB["check job, SNMP poll<br/>(SSRF policy)"] --> TRACKER["CheckRecorder<br/>(StateTracker: hysteresis)"]
    TRACKER --> WRITER["CheckResultWriter<br/>bounded queue, single writer,<br/>retries transient errors"]
    TRACKER --> BUS["EventBus<br/>(broadcast, 1000)"]
    BUS --> RECORDER["event_recorder"] --> WRITER
    BUS --> ENGINE["IncidentEngine<br/>dedup, topology correlation,<br/>silences, root cause"]
    ENGINE <-->|"alerts held back,<br/>looked at every 5 s"| DEFER[("deferred_alerts")]
    ENGINE --> STORE["IncidentStore"]
    ENGINE --> NOTIFY["NotificationManager<br/>queue, retry on 429/5xx"] --> TG["Telegram"]
    WRITER --> DB[("SQLite")]
    STORE --> DB
    AM["Alertmanager"] -->|"POST /api/v1/alerts/webhook"| API["API"] --> TG
```

On a multi-site agent the writer also queues each result and event in `upstream_outbox`, in
the same transaction; the forwarder deletes a row only once the central has confirmed it:

```mermaid
sequenceDiagram
    participant W as CheckResultWriter
    participant O as upstream_outbox (SQLite)
    participant F as Forwarder (agent)
    participant C as Central (collector)
    W->>O: check_results + outbox (one transaction)
    F->>C: POST /agents/register (site, version, config hash)
    C-->>F: max_batch
    loop every flush_interval_seconds
        F->>O: oldest rows
        F->>C: POST /agents/ingest
        Note over C: INSERT OR IGNORE by (agent_id, id)
        C-->>F: accepted / duplicates / rejected
        F->>O: delete what was sent
    end
    loop every heartbeat_interval_seconds
        F->>C: POST /agents/heartbeat
        F->>C: PUT /agents/topology (only if it changed)
    end
```

Flow records do not go through the scheduler. The collector adds them up in memory and every
minute hands the conversations to a second task, so that a slow database never keeps the
socket waiting:

```mermaid
graph LR
    EXP["routers, switches<br/>(NetFlow, IPFIX)"] -->|UDP| COL["FlowCollector<br/>allowlist, rate limit,<br/>decoder, sums by conversation"]
    COL -->|"every minute"| DET["Detectors<br/>(flows.rules)"]
    DET -->|"finding starts / ends"| BUS["EventBus"] --> ENGINE["IncidentEngine"]
    DET --> FIND[("flow_findings")]
    COL -->|"largest conversations + rest"| STATS[("flow_stats<br/>5-minute buckets")]
    STATS --> API["GET /api/v1/flows/*<br/>(operator)"]
    FIND --> API
```

- When the writer queue is full, producers wait (backpressure). The writer retries
  transient errors such as a locked database (`netwatch_storage_write_retries_total`);
  a write that fails for good (constraint violation, malformed row) is dropped and
  counted (`netwatch_storage_write_failures_total`).
- A subscriber that falls behind the broadcast channel loses the oldest events. The
  loss is counted (`netwatch_eventbus_dropped_events_total{subscriber}`) and alerted
  (`NetwatchEventsDropped`), not prevented.
- The engine opens no incident for an alert that a silence covers or that the outage of
  something the entity depends on explains. It keeps the alert, because `CheckFailed` is
  emitted only once per outage, and opens the incident if the condition outlives the
  silence or the outage. In case of doubt the alert goes out: an entity is only blamed if
  what depends on it did not work while it was failing (`IncidentStore::can_break`).
- Notifications never block the engine: they go through a queue; Telegram is retried
  on 429 (honouring `retry_after`) and 5xx, not on other 4xx.

### Persistence

`migrations/` holds append-only files embedded in the binary (`sqlx::migrate!`;
`build.rs` recompiles when the folder changes). A fresh database
has these tables (listed on 2026-12-24): `agent_topology`, `agents`, `anomalies`, `capacity_watch`, `captures`, `check_results`,
`deferred_alerts`, `devices`, `events`, `events_v2`, `flow_findings`, `flow_stats`,
`incident_causes`, `incidents`, `interfaces`, `inventory_findings`, `neighbors`, `networks`,
`observations`, `remote_check_results`, `remote_events`, `routes`, `silences`,
`sites`, `snmp_device_history`, `snmp_devices`, `snmp_engine`, `snmp_interface_history`, `snmp_interfaces`,
`snmp_lldp_neighbors`, `snmp_traps`, `snmp_vlans`, `topology_edges`, `topology_nodes`, `topology_snapshots`,
`upstream_outbox`, and `services` and `vlans` (unused, from the initial
schema), plus `_sqlx_migrations` and `sqlite_sequence`.
`scripts/backup.sh` and `scripts/restore.sh` back it up and restore it with
verification (`docs/OPERATIONS.md`).

### Metrics Catalog (Current)

| Metric | Type | Labels |
|--------|------|--------|
| `netwatch_info`, `netwatch_uptime_seconds` | gauge | — |
| `netwatch_health_checks_total`, `netwatch_health_check_failures_total` | counter | `protocol` |
| `netwatch_health_check_latency_seconds` | histogram | `protocol` |
| `netwatch_synthetic_checks_total` | counter | `protocol`, `result` |
| `netwatch_synthetic_check_total_duration_seconds` | histogram | `protocol` |
| `netwatch_scheduler_jobs_total`, `netwatch_scheduler_errors_total`, `netwatch_scheduler_skipped_total` | counter | `job` (stored by Prometheus as `exported_job`: the scrape sets its own `job`) |
| `netwatch_storage_write_retries_total`, `netwatch_storage_write_failures_total` | counter | — |
| `netwatch_eventbus_dropped_events_total` | counter | `subscriber` |
| `netwatch_notifications_total` | counter | `channel`, `outcome` |
| `netwatch_notification_retries_total` | counter | `channel` |
| `netwatch_incidents` / `netwatch_incidents_open` | gauge | `state` / `severity` |
| `netwatch_monitored_checks` | gauge | `state` |
| `netwatch_silences_active`, `netwatch_silences_stale` | gauge | — |
| `netwatch_inventory_differences` | gauge | `kind` |
| `netwatch_slo_objectives` | gauge | `status` |
| `netwatch_snmp_targets` / `netwatch_snmp_interfaces` | gauge | `state` / `oper_status` |
| `netwatch_snmp_traps_total` | counter | `result` |
| `netwatch_flow_datagrams_total`, `netwatch_flow_windows_total` | counter | `result` |
| `netwatch_flow_records_total` / `netwatch_flow_skipped_total` | counter | `version` / `reason` |
| `netwatch_flow_findings_total` | counter | `type` |
| `netwatch_flow_findings_active` | gauge | — |
| `netwatch_captures_total` | counter | `result` |
| `netwatch_collector_agents` | gauge | `status` |
| `netwatch_collector_items_total`, `netwatch_upstream_items_total` | counter | `kind`, `outcome` |
| `netwatch_upstream_requests_total` | counter | `call`, `outcome` |
| `netwatch_upstream_dropped_total` | counter | — |
| `netwatch_upstream_buffered_items` | gauge | — |

**Cardinality policy:** health-check metrics carry only `protocol`. The other labels
take a closed set of values, except `job`, whose values are the registered job names
(they include check and SNMP target ids, so they are bounded by the configuration).
`tests/metrics_cardinality_test.rs` and `tests/observability_assets_tests.rs` (every
metric used by the dashboards and rules is exported, and every label they group by
exists on it) enforce it.

---

## Target Architecture (Design)

### High-Level Modules

```
netwatch/
├── config/              # Typed config, validation, hot-reload, precedence
├── domain/              # Core models: Device, Service, Check, Incident, Topology, SLO
├── storage/             # Repositories, migrations, transactions, retention
├── discovery/           # Incremental discovery, topology builder, diff engine
├── monitoring/          # Collectors: ICMP, TCP, DNS, HTTP, SNMP, Synthetic
├── scheduler/           # Cron-like scheduler, jitter, backoff, graceful shutdown
├── history/             # Aggregations, percentiles, SLO computations, retention
├── events/              # Typed event contracts, versioning, emission
├── incidents/           # State machine, deduplication, correlation, ACK, resolve
├── notifications/       # Adapters: Telegram, Webhook, Alertmanager (pluggable)
├── api/                 # REST v1, OpenAPI, auth, validation, pagination
├── metrics/             # Prometheus exporter, cardinality guard, custom registry
├── topology/            # Graph, dependency analysis, export (Mermaid/DOT/JSON)
├── security/            # Secrets, RBAC, SSRF protection, rate limits
├── observability/       # Structured logs, traces, diagnostics, profiling
└── cli/                 # Admin, one-shot checks, config validate, diag
```

### Module Boundaries & Interfaces

```
┌─────────────────────────────────────────────────────────────────┐
│                        EXTERNAL INTEGRATIONS                     │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐         │
│  │ Prometheus│  │ Grafana  │  │ Alertmgr │  │ Telegram │         │
│  └────┬─────┘  └────┬─────┘  └────┬─────┘  └────┬─────┘         │
└───────┼─────────────┼─────────────┼─────────────┼────────────────┘
        │             │             │             │
        ▼             ▼             ▼             ▼
┌─────────────────────────────────────────────────────────────────┐
│                         ADAPTER LAYER                            │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐           │
│  │MetricsExporter│  │DashboardProv │  │AlertRouter   │           │
│  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘           │
└─────────┼─────────────────┼─────────────────┼────────────────────┘
          │                 │                 │
          ▼                 ▼                 ▼
┌─────────────────────────────────────────────────────────────────┐
│                         CORE DOMAIN                              │
│  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐           │
│  │ Scheduler │ │ Monitoring│ │ Discovery │ │ Incidents │           │
│  └────┬─────┘ └────┬─────┘ └────┬─────┘ └────┬─────┘           │
└───────┼─────────────┼─────────────┼─────────────┼────────────────┘
        │             │             │             │
        ▼             ▼             ▼             ▼
┌─────────────────────────────────────────────────────────────────┐
│                       PERSISTENCE LAYER                          │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐           │
│  │ SQLite (primary)│  │ Kafka (opt)  │  │ Object Store │          │
│  └──────────────┘  └──────────────┘  └──────────────┘           │
└─────────────────────────────────────────────────────────────────┘
```

### Key Interfaces (Traits for Swappable Adapters)

```rust
// Monitoring collectors
#[async_trait]
trait Collector: Send + Sync {
    type Config;
    type Result;
    async fn check(&self, target: &Target, cfg: &Self::Config) -> Result<Self::Result>;
    fn protocol(&self) -> &'static str;
}

// Event delivery
#[async_trait]
trait EventSink: Send + Sync {
    async fn emit(&self, event: Event) -> Result<()>;
    fn name(&self) -> &'static str;
}

// Notification delivery
#[async_trait]
trait Notifier: Send + Sync {
    async fn notify(&self, incident: &Incident, event: &IncidentEvent) -> Result<()>;
}

// Topology export
trait TopologyExporter: Send + Sync {
    fn export_mermaid(&self, graph: &TopologyGraph) -> String;
    fn export_dot(&self, graph: &TopologyGraph) -> String;
    fn export_json(&self, graph: &TopologyGraph) -> serde_json::Value;
}
```

### Data Flows (Target)

#### Scheduled Monitoring
```
Scheduler (tick)
  → for each (device, service) in registry:
      → spawn check task (semaphore-limited)
      → Collector::check() → CheckResult
      → HistoryRepository::record(result)
      → Events::emit(CheckCompleted { result })
      → if threshold breached: Events::emit(ThresholdBreached { ... })
```

#### Incident Lifecycle
```
ThresholdBreached / CheckFailed / TopologyChange
  → IncidentEngine::process(event)
  → silence, or outage of something the entity depends on: keep the alert and look again later
  → dedup_key + cooldown check
  → create Incident { state: Open, evidence: [...] }
  → incidents of its dependents opened just before: mark them as symptoms
  → Events::emit(IncidentOpened { incident })
  → Notifier::notify(incident, IncidentEvent::Opened)
  → ...
  → CheckRecovered → IncidentEngine::resolve(incident)
  → Events::emit(IncidentResolved { incident })
  → Notifier::notify(incident, IncidentEvent::Resolved)
```

#### Topology Build
```
DiscoveryScheduler (interval)
  → Discovery::run() → DiscoveredData { interfaces, routes, neighbors, snmp }
  → TopologyBuilder::merge(current, discovered)
  → for each change: Events::emit(TopologyChanged { diff })
  → TopologyRepository::persist(graph)
```

### Persistence Strategy

| Data Type | Primary Store | Retention | Notes |
|-----------|---------------|-----------|-------|
| Inventory (devices, interfaces, services) | SQLite | Forever | Source of truth |
| Check observations (raw) | SQLite | 7d (configurable) | High volume; batch inserts |
| Aggregated metrics (hourly/daily) | SQLite | 13mo | Materialized views |
| Events/Incidents | SQLite | 3y | Audit trail |
| Topology snapshots | SQLite | 90d | Diff baseline |
| Prometheus metrics | Prometheus TSDB | 30d (config) | Operational dashboards |
| Kafka events | Kafka | 7d (config) | Audit/stream processing |

**Transactional outbox pattern** for SQLite → Kafka: write event to `outbox` table in same transaction as domain change; Kafka publisher reads outbox.

### Security Model

| Layer | Controls |
|-------|----------|
| API | Optional auth (Bearer token / mTLS), rate limiting, body size limits, CORS |
| Config | Secrets via env/file only; never in YAML; redacted in logs |
| Collectors | Allowlist targets (from inventory); no arbitrary host/port from API |
| Containers | Non-root, read-only rootfs, dropped capabilities |
| Network | Internal Docker network; only API port exposed; Kafka/Prometheus internal |
| Dependencies | `cargo audit` in CI; `cargo deny` for licenses; pinned versions |

### Configuration Precedence

1. Compile-time defaults (`Config::default()`)
2. Config file (`--config`; no file is looked up without it)
3. Environment variables (`NETWATCH_*` and `TELEGRAM_*`)

Applied on `SIGHUP`: log level, tokens, rate limit and TLS certificate. Everything else is wired
at the start and requires a restart.

### Error Handling Strategy

- **Expected failures** (target down, timeout): `CheckResult { success: false, error: Some(...) }` — not an `Err`
- **Infrastructure failures** (DB down): `Result::Err` → logged, metrics incremented, and an incident of the job that keeps failing; the job runs again at its next tick
- **Config errors**: Fail fast at startup with actionable message
- **Unknown states**: Modeled explicitly (e.g., `CheckStatus::Unknown`, `DeviceState::Unknown`)

### Observability Built-In

- **Logs**: Structured JSON (tracing), correlation IDs propagated
- **Metrics**: Prometheus exposition, cardinality-guarded, exemplars for traces
- **Traces**: OpenTelemetry-ready (future), span per check/incident
- **Diagnostics**: `/debug/vars`, `/debug/pprof` (dev only), config dump (sanitized)

---

## Evolution Path (Current → Target)

| Step | Action | Unlocks |
|------|--------|---------|
| 1 | ~~Wire `Config` to `main.rs` (`--config`, env override)~~ **DONE** | P0 foundation |
| 2 | ~~Initialize `Storage` at startup, pass to API handlers~~ **DONE** | Persistent inventory |
| 3 | ~~Instantiate `Scheduler`, register monitoring jobs~~ **DONE** | Periodic checks |
| 4 | ~~Persist `CheckResult` to `observations` table~~ **DONE** | Historical data |
| 5 | ~~Implement `EventBus` emitters in monitoring/scheduler~~ **DONE** | Event-driven core |
| 6 | ~~Build `IncidentEngine` consuming events~~ **DONE** | Alerting |
| 7 | ~~Add Telegram notifier + Alertmanager integration~~ **DONE** | Notifications |
| 8 | ~~Dockerfile + compose profiles~~ **DONE** (`scripts/compose_smoke.sh`) | Deployable stack |
| 9 | ~~Prometheus rules + Grafana dashboards~~ **DONE** (rules unit-tested with promtool) | Observability |
| 10 | ~~SNMP collector + inventory enrichment~~ **DONE** (traps and informs v1/v2c/v3 since 2026-12-23) | Infrastructure visibility |
| 11 | ~~Topology graph builder + exports~~ **DONE** | Live map |
| 12 | ~~SLA/SLO calculator + error budget alerts~~ **DONE** | Objective 1 |
| 13 | ~~Maintenance/silence engine~~ **DONE** | Objective 12 |
| 14 | ~~Change audit + drift detection~~ **DONE** | Objective 11 |
| 15 | ~~Incident report generator~~ **DONE** | Objective 15 |
| 16 | ~~Backup/restore scripts + CI drill~~ **DONE** (SQLite in CI; the whole stack with `compose_smoke.sh`) | Objective 16 |
| 17 | ~~Synthetic collectors (HTTP, DNS, TLS)~~ **DONE** | Objective 13 |
| 18 | ~~Anomaly detectors + baselines~~ **DONE** | Objective 7 |
| 19 | ~~Root cause hypotheses~~ **DONE** | Objective 10 |
| 20 | ~~Distributed agent protocol~~ **DONE** (HTTPS push with a local outbox) | Objective 9 |
| 21 | ~~Traffic analysis (NetFlow/IPFIX)~~ **DONE** (collector in the binary, 2026-12-23) | Objective 6 |
| 22 | ~~On-demand PCAP capture~~ **DONE** (tcpdump, administrators only, 2026-12-23) | Objective 6 |

---

## Decisions & Trade-offs

| Decision | Rationale | Revisit When |
|----------|-----------|--------------|
| Monolithic binary (not microservices) | Simpler deployment, debugging, testing; split only when scaling demands | Team >5, distinct scaling profiles |
| SQLite for primary persistence | Zero-ops, embedded, ACID, WAL supports concurrent readers | Write throughput >10k ops/s |
| `prometheus::default_registry()` | Simplicity; shared with health check metrics | Custom registry needed for multi-tenant |
| System `ping` for ICMP | No CAP_NET_RAW needed; works in containers with `--cap-add=NET_RAW` | Raw socket implementation for portability |
| System `tcpdump` for captures | The privilege goes to a small, well-known program instead of to netwatch; netwatch only reads the packets to cut them | Captures too fast for a pipe |
| Linux-only discovery (`/sys`, `/proc`) | MVP scope; cross-platform later via `rtnetlink`/`getifaddrs` | Windows/macOS agent requirement |
| Broadcast channel for events | In-process, zero-dep, sufficient for single-node | Multi-node → Kafka/NATS |
| Static Bearer tokens with three roles (no OIDC) | Simple to operate; tokens come from the configuration (usually `${VAR}` from the environment) and are kept in memory as is (`docs/AUTH.md`) | SSO requirement |

---

## Limitations (Current)

1. **TLS on the API** — served by netwatch itself since 2026-12-23 (`tls.enabled`, rustls, optional mTLS); a certificate that does not load stops the start
2. **Configuration reload** — `SIGHUP` applies the log level, the tokens, the rate limit and the TLS certificate; any other change requires a restart
3. **Linux-only discovery** — `/sys/class/net`, `/proc/net/route`
4. **ICMP requires the `ping` binary** — no raw socket fallback
5. **SNMP** — read-only: no SET. v1/v2c traps do not authenticate the sender, only SNMPv3 ones do
6. **Traffic** — NetFlow v5/v9 and IPFIX, no sFlow; captures need tcpdump and its privileges
7. **Event loss under lag** — a subscriber that falls behind loses the oldest events (counted and alerted)
8. **Backups** — the restore of the whole Compose stack is only exercised by `scripts/compose_smoke.sh`, not in the CI
9. **Telegram** — verified against a mock Bot API, not the real service

---

## References

- [Implementation Status](IMPLEMENTATION_STATUS.md) — Per-objective verification
- [Roadmap](ROADMAP.md) — Phases, acceptance criteria, risks
- [Architecture Audit](ARCHITECTURE_AND_FUNCTIONAL_TESTS.md) — Full code-backed audit
- [Development Guide](DEVELOPMENT.md) — Build/test commands