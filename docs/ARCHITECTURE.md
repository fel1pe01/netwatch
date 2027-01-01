# Netwatch Architecture

This document describes the **current architecture** (as implemented) and the **target architecture** (to support the 16 strategic objectives). It separates verified implementation from design proposals.

---

## Current Architecture (Implemented)

Checked against the code on 2026-12-22. One binary: without a subcommand it runs the
server (REST API, web UI, `/metrics`); with one it is a CLI (`config validate`,
`discover local`, `monitor ping|tcp`, `topology export`, `inventory drift|export`, `capacity report`,
`incident report`, `capture`, `licenses`).

### Module Map

| Area | Modules |
|------|---------|
| Entry and config | `main.rs` (CLI, server wiring, job registration, SIGINT/SIGTERM drain), `config.rs` (YAML, `${VAR}` expansion, `NETWATCH_*`/`TELEGRAM_*` overrides), `logging.rs`, `reload.rs` (what `SIGHUP` changes while the server runs), `command.rs` (runs the commands of the system, and what the systems do not tell alike: the name of the host, the signals that are ignored), `lib.rs` |
| API | `api.rs` (Axum router, `/api/v1/*`, web UI at `/` and `/ui/*`), `auth.rs` (Bearer tokens; roles administrator/operator/viewer, and agent, which can only send to the collector), `rate_limit.rs`, `tls.rs` (certificate, key, minimum version and mTLS of the API; fail-closed), `server.rs` (accept loop: HTTP/1.1 and HTTP/2, optional TLS, peer address for the rate limiter), `observability.rs` (Grafana/Prometheus links for the UI) |
| Persistence | `storage.rs` (SQLite in WAL mode with foreign keys, without waiting for the disk after each write; embedded migrations, `CheckResultWriter`), `retention.rs` (what is deleted because it is old, and which tables do not grow), `storage_watch.rs` (tells when the database takes nothing), `json.rs` (JSON that is the same each time), `topology_store.rs`, `snmp_store.rs`, `neighbor_store.rs` |
| Checks | `scheduler.rs` → `monitoring_jobs.rs` → `monitoring/` (ICMP through the system `ping`, TCP, DNS, HTTP, TLS; HTTP/HTTPS checks drive the connection with hyper and rustls and measure DNS, connect, TLS and TTFB; `trust.rs` holds the trust store), `check_recorder.rs` (the one path of every result: metrics, hysteresis, `check_results`, event), `state_tracker.rs` (down after N failures, up after M successes), `certificates.rs` (an incident before the certificate of a `tls` check expires), `ssrf.rs` (every probe whose target comes from the configuration or the API; exempt: the gateway pings, whose address is the kernel's default-route next hop, and the local CLI `monitor` commands) |
| Events and incidents | `events.rs` (broadcast `EventBus`), `event_recorder.rs`, `incidents.rs` (engine and store), `unwatched.rs` (what the server checks now; ends the alerts of what it no longer checks), `root_cause.rs` (probable causes, with what each one explains), `timeline.rs` (what happened, in one list), `incident_report.rs`, `incident_api.rs` (their endpoints) |
| Alerts and notifications | `alerts.rs` (8 rule types), `silences.rs`, `slo.rs`, `notifications.rs` (queue with retries), `alertmanager.rs` (webhook) |
| Telegram | `telegram_config.rs` (credentials, only from the environment), `telegram_api.rs` (client of the Bot API), `telegram_text.rs` (valid HTML that fits, local times), `overview.rs` (how everything is, at a glance), `telegram_bot/` (`mod.rs` listens and says who may; `buttons.rs`, what each button asks for; `screens.rs` and `reports.rs`, what it shows; `actions.rs`, what it does; `digest.rs`, what it tells by itself; `briefing.rs`, what the model is told), `assistant.rs` (the model that answers: one request to the Claude API, without tools, for each question) |
| SNMP and capacity | `snmp.rs`, `snmp_jobs.rs`, `snmp_traps.rs` (trap and inform receiver), `traffic.rs`, `capacity_interfaces.rs`, `capacity_devices.rs`, `capacity_planning.rs`, `capacity_watch.rs`, `anomaly.rs` |
| Traffic by flow records | `netflow.rs` (decoder of NetFlow v5/v9 and IPFIX), `flows.rs` (UDP collector, 5-minute buckets, ranking), `flow_rules.rs` (scan, connection and volume detectors) |
| Packet captures | `capture.rs` (runs tcpdump, cuts the packets after their headers, limits and deletes the files) |
| Multi-site | `upstream.rs` (agent: outbox and forwarder), `multisite.rs` (central: contract, storage and comparison of sites), `agent_watch.rs` (central: an incident for each agent that says nothing) |
| Network | `discovery/` (interfaces, routes, neighbours and VLANs of this host: `linux/` reads `/sys/class/net`, `/proc/net/route`, `/proc/net/ipv6_route` and netlink; `macos.rs` and `windows.rs`, what the commands of the system print), `topology.rs` (graph, exports, `Dependencies`), `topology_builder.rs` (the graph of this host and its reconciliation), `topology_neighbors.rs` (what others add to it: SNMP devices, LLDP links, neighbours), `topology_api.rs`, `mac.rs` (finds the MAC addresses that viewers must not get, also inside names and IPv6 addresses), `inventory.rs` (what there should be), `drift.rs` (compares it with what there is) |
| Metrics | `metrics.rs` (`/metrics`, info/uptime, operational counters registered at startup), `monitoring/metrics.rs`, `state_metrics.rs` (gauges computed from the database) |

### Server Startup and Shutdown

```
main()
  → Config: --config <yaml> (no file is looked up without it) or the built-in
    defaults, plus .env and the NETWATCH_* / TELEGRAM_* overrides; validated
  → What can stop the start, before the database: the certificate of the API (tls.enabled), the
    token and the certificates for the central (upstream.enabled), the port of the API
    (agent.listen; clients wait until the server below), those of the UDP receivers, the folder of
    the captures and the key of the model (assistant.enabled). If one fails, netwatch ends here
    with its database untouched: the version that was running can still open it
  → Storage::connect → embedded migrations (migrations/, append-only)
  → CheckResultWriter task (the single SQLite writer) and event_recorder task
  → Scheduler with the jobs below; IncidentEngine task; Telegram bot task (if enabled)
  → UDP receivers: SNMP traps (snmp.traps), flow records (flows)
  → Packet captures (capture.enabled): private directory, leftovers of the previous run removed
  → Forwarder task (upstream.enabled): registers with the central, sends the outbox
  → Axum server (HTTPS with tls.enabled)
  → SIGHUP (not on Windows): read the configuration again; take the log level, the tokens, the rate limit and
    the TLS certificate from it, or nothing if it is not valid
  → SIGINT/SIGTERM (Windows: Ctrl+C, Ctrl+Break, the console closes, the computer shuts down): stop the scheduler, the bot, the receivers (the flow collector stores
    what it has of the current minute) and the running capture (its file is kept), give
    running jobs a moment, drain the writer queue, exit 0
```

### Scheduled Jobs

At most `scheduler.concurrency` runs execute at once. A job never overlaps with itself:
while a run is queued or executing its next ticks are skipped
(`netwatch_scheduler_skipped_total{job}`).

The jobs begin at once, and half a second later the checks and the SNMP polls, one after another during ten
seconds (during their interval, if it is shorter). They stay as far apart, also after a pause of the
process. All at once, they competed for the processor and for the disk, and the latencies were more of this
computer than of the network. A new job that measures is registered with `Scheduler::add_check`.

`POST /api/v1/checks/run` asks for a run of the jobs that check an entity (`check_now.rs`,
`scheduler::OnRequest`), and so does a link trap of an SNMP device. It begins at once, because the
workers are all busy precisely when many checks fail; it takes the place of the run that was queued,
and waits for the one that is executing, which may have looked before the change.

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
| `agent_watch` | `collector.enabled`, or something announced | 60 s |
| `telegram_digest` (reminder of what nobody attends, daily summary, events) | Telegram is configured and one of the three is on | 60 s |
| `state_metrics` | `metrics.enabled` | 30 s |
| `retention_prune` (old rows of every table that grows, in batches) | always | `scheduler.retention_prune_interval` (3600 s) |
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
    AM -->|"only that netwatch is down"| TG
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
- The incident engine waits for the database too. An alert is emitted only once, so the one
  that cannot be stored is kept, with everything that came after it, and tried again every
  5 seconds (`netwatch_incident_retries_total`).
- A subscriber that falls behind the broadcast channel loses the oldest events. The
  loss is counted (`netwatch_eventbus_dropped_events_total{subscriber}`) and alerted
  (`NetwatchEventsDropped`), not prevented.
- The engine opens no incident for an alert that a silence covers or that the outage of
  something the entity depends on explains. It keeps the alert, because `CheckFailed` is
  emitted only once per outage, and opens the incident if the condition outlives the
  silence or the outage. In case of doubt the alert goes out: an entity is only blamed if
  what depends on it did not work while it was failing (`IncidentStore::can_break`).
- Notifications never block the engine: they go through a queue; Telegram is retried
  on 429 (honouring `retry_after`) and 5xx, not on other 4xx. What is told about an incident is in
  `pending_notices` until it is sent: the next run tells what this one could not, for a day.
- What opens an alert is what ends it, so nothing would end the one of a check that is no longer in
  the configuration, or of a gateway that is no longer the default one. `unwatched.rs` ends those,
  and `unwatched::Checked`, which knows what the server checks now, keeps the rules, the objectives
  and the engine from judging the results that are left behind.
- A result dated in the future, from a time when the clock was ahead, is stored but is never the
  last one (`storage::not_ahead`): it would hide everything that came after.
- `storage_watch.rs` writes in the database every 30 seconds. After two minutes without success it
  tells the chat, and `/health` answers `503`: no incident could be stored to say it.

### Persistence

`migrations/` holds append-only files embedded in the binary (`sqlx::migrate!`;
`build.rs` recompiles when the folder changes). A fresh database
has these tables (listed on 2026-12-31): `agent_topology`, `agents`, `anomalies`, `capacity_watch`, `captures`, `check_results`,
`deferred_alerts`, `devices`, `events`, `events_v2`, `flow_findings`, `flow_stats`,
`incident_causes`, `incidents`, `interfaces`, `inventory_findings`, `neighbors`, `networks`,
`observations`, `pending_notices`, `remote_check_results`, `remote_events`, `routes`, `silences`,
`sites`, `snmp_device_history`, `snmp_device_hours`, `snmp_devices`, `snmp_engine`, `snmp_interface_history`,
`snmp_interface_hours`, `snmp_interfaces`, `snmp_lldp_neighbors`, `snmp_traps`, `snmp_vlans`, `topology_edges`, `topology_nodes`, `topology_snapshots`,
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
| `netwatch_incident_retries_total` | counter | — |
| `netwatch_eventbus_dropped_events_total` | counter | `subscriber` |
| `netwatch_notifications_total` | counter | `channel`, `outcome` |
| `netwatch_notification_retries_total` | counter | `channel` |
| `netwatch_assistant_questions_total` / `netwatch_assistant_tokens_total` | counter | `outcome` / `kind` |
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

## Rules of the Design

**Configuration precedence**

1. Built-in defaults (`Config::default()`)
2. Config file (`--config`; no file is looked up without it)
3. Environment variables: `NETWATCH_STORAGE_PATH`, `NETWATCH_LOG_LEVEL`, `NETWATCH_LISTEN` and the `TELEGRAM_*`;
   `ANTHROPIC_API_KEY` is only read by the SDK of the assistant

`SIGHUP` applies the log level, the tokens, the rate limit and the TLS certificate. Everything else is wired
at the start and requires a restart.

**Errors**

- A target that is down or slow is a result, not an `Err`: it is stored with `success = 0` and its error.
- What fails in netwatch itself (the database, a job) is an `Err`: it is logged and counted, and a job that
  keeps failing opens an incident. The job runs again at its next tick.
- A wrong configuration stops the start with a message that says what to change.

**Security**: the trust model is in [SECURITY.md](../SECURITY.md), the roles in [AUTH.md](AUTH.md).

---

## Decisions & Trade-offs

| Decision | Rationale | Revisit When |
|----------|-----------|--------------|
| Monolithic binary (not microservices) | Simpler deployment, debugging, testing; split only when scaling demands | Team >5, distinct scaling profiles |
| SQLite for primary persistence | Zero-ops, embedded, ACID, WAL supports concurrent readers | Write throughput >10k ops/s |
| `prometheus::default_registry()` | Simplicity; shared with health check metrics | Custom registry needed for multi-tenant |
| System `ping` for ICMP | No CAP_NET_RAW needed; works in containers with `--cap-add=NET_RAW` | Raw socket implementation for portability |
| System `tcpdump` for captures | The privilege goes to a small, well-known program instead of to netwatch; netwatch only reads the packets to cut them | Captures too fast for a pipe |
| On macOS and Windows, the commands of the system (`netstat`, `arp`, `route print`, `netsh`) | Reading those tables takes the C API of each one, and the project has no `unsafe` code. What they print hardly changes; what depends on the language of Windows is not read, except the state of the neighbours | A safe crate that covers the tables; a command that disappears |
| Broadcast channel for events | In-process, zero-dep, sufficient for single-node | Multi-node → Kafka/NATS |
| Static Bearer tokens with three roles (no OIDC) | Simple to operate; tokens come from the configuration (usually `${VAR}` from the environment) and are kept in memory as is (`docs/AUTH.md`) | SSO requirement |

---

## Limitations (Current)

1. **TLS on the API** — served by netwatch itself since 2026-12-23 (`tls.enabled`, rustls, optional mTLS); a certificate that does not load stops the start
2. **Configuration reload** — `SIGHUP` applies the log level, the tokens, the rate limit and the TLS certificate; any other change requires a restart, and on Windows every change
3. **Windows** — no VLANs of the host and no packet captures ([SETUP.md](SETUP.md#windows-y-macos))
4. **ICMP requires the `ping` binary** — no raw socket fallback
5. **SNMP** — read-only: no SET. v1/v2c traps do not authenticate the sender, only SNMPv3 ones do
6. **Traffic** — NetFlow v5/v9 and IPFIX, no sFlow; captures need tcpdump and its privileges
7. **Event loss under lag** — a subscriber that falls behind loses the oldest events (counted and alerted)
8. **Backups** — the restore of the whole Compose stack is exercised by `scripts/compose_smoke.sh` in the CI every week and when something of the stack changes; for the other changes, only against a fake Docker
9. **Telegram and the assistant** — verified against a mock Bot API and a mock Claude API, not the real services

---

## References

- [Implementation Status](IMPLEMENTATION_STATUS.md) — What exists for each objective, and what does not
- [Roadmap](ROADMAP.md) — Phases, acceptance criteria, risks
- [Architecture Audit](ARCHITECTURE_AND_FUNCTIONAL_TESTS.md) — Audit of 2026-11-22, historical
- [Development Guide](DEVELOPMENT.md) — Build/test commands