# Netwatch Implementation Status

What exists for each of the 16 strategic objectives, where it is in the code and what is missing.
The acceptance criteria, one by one, and the tests that check them are in [ROADMAP.md](ROADMAP.md).

This file carries no totals of tests or checks: they expire. To measure them, see
[TESTING.md](TESTING.md#measuring-the-totals). The per-objective tables written before 2026-12-25
contradicted the code and were removed; they are in the git history.

| # | Objective | Status | Code (`src/`) | Integration tests (`tests/`) |
|---|-----------|--------|---------------|------------------------------|
| 1 | Continuous monitoring and SLA/SLO | Done | `monitoring/`, `check_recorder.rs`, `state_tracker.rs`, `slo.rs` | `slo_tests.rs`, `core_wiring_tests.rs`, `monitoring_tests.rs` |
| 2 | Topology map | Done | `discovery/`, `topology.rs`, `topology_builder.rs`, `topology_neighbors.rs`, `topology_store.rs`, `topology_api.rs`, `neighbor_store.rs` | `topology_reconcile_tests.rs`, `topology_api_tests.rs`, `topology_export_tests.rs` |
| 3 | Events and incidents | Done | `events.rs`, `event_recorder.rs`, `alerts.rs`, `incidents.rs`, `notifications.rs`, `overview.rs`, `telegram_bot/`, `assistant.rs` | `alert_rule_tests.rs`, `event_pipeline_tests.rs`, `incident_tests.rs`, `notification_delivery_tests.rs`, `telegram_bot_tests.rs`, `telegram_assistant_tests.rs`, `telegram_digest_tests.rs` |
| 4 | Observability stack | Done; per-device views are in the web UI, not in Grafana (see below) | `metrics.rs`, `state_metrics.rs`, `observability.rs`, `alertmanager.rs`; `compose.yaml`, `prometheus/`, `grafana/`, `alertmanager/` | `observability_assets_tests.rs`, `observability_api_tests.rs`, `metrics_cardinality_test.rs`; `scripts/compose_smoke.sh` |
| 5 | Inventory and SNMP | Done | `snmp.rs`, `snmp_jobs.rs`, `snmp_store.rs`, `snmp_traps.rs` | `snmp_tests.rs`, `snmp_trap_tests.rs`, `inventory_endpoints_tests.rs` |
| 6 | Traffic analysis | Done, without sFlow | `netflow.rs`, `flows.rs`, `flow_rules.rs`, `traffic.rs`, `capture.rs` | `flow_tests.rs`, `traffic_tests.rs`, `capture_tests.rs` |
| 7 | Anomaly detection | Done, on latencies only | `anomaly.rs` | `anomaly_tests.rs` |
| 8 | Engineering quality | Done, except that **the release workflow has never run** | `auth.rs`, `tls.rs`, `server.rs`, `ssrf.rs`, `rate_limit.rs`, `reload.rs`; `.github/workflows/`, `scripts/check.sh` | `api_tls_tests.rs`, `reload_tests.rs`, `persistence_tests.rs`, `release_test.py` |
| 9 | Multi-site | Done | `upstream.rs`, `multisite.rs`, `agent_watch.rs` | `multisite_tests.rs` |
| 10 | Root cause analysis | Done | `root_cause.rs`, `timeline.rs`, `incident_api.rs` | `root_cause_tests.rs`, `incident_api_tests.rs` |
| 11 | Change audit and drift | Done | `inventory.rs`, `drift.rs` | `drift_tests.rs` |
| 12 | Maintenance and silences | Done | `silences.rs` | `silence_tests.rs` |
| 13 | Synthetic monitoring | Done, without OCSP or cipher policy | `monitoring/http.rs`, `monitoring/dns.rs`, `monitoring/tcp.rs`, `monitoring/tls.rs`, `monitoring/starttls.rs` | `http_probe_tests.rs`, `tls_check_tests.rs`, `monitoring_tests.rs` |
| 14 | Capacity planning | Done | `capacity_interfaces.rs`, `capacity_devices.rs`, `capacity_watch.rs`, `capacity_planning.rs` | `capacity_tests.rs`, `traffic_tests.rs` |
| 15 | Incident reports | Done | `incident_report.rs` | `incident_report_tests.rs` |
| 16 | Disaster recovery | Done | `scripts/backup.sh`, `scripts/restore.sh`, `scripts/backup_stack.sh`, `scripts/restore_stack.sh`, `scripts/backup_crypto.sh` | `backup_stack_test.py`; `scripts/backup_restore_drill.sh`, `scripts/compose_smoke.sh` |

## Not done on purpose

| What | Why |
|------|-----|
| Grafana dashboards per device and of the topology | They need one series per device, which the cardinality policy rules out, and Grafana has no data source for the topology API. The **Topología** and **Detalle** pages of the web UI show both ([WEB.md](WEB.md#navegación)) |
| Kafka producer or consumer | Nothing in netwatch needs it. The `messaging` profile of `compose.yaml` only starts the broker |
| sFlow | NetFlow v5/v9 and IPFIX cover the objective |
| SNMP SET | netwatch only reads |
| OCSP and cipher policy in TLS checks | Reasons in [CONFIGURATION.md](CONFIGURATION.md) |

## Not verified

| What | What there is instead |
|------|-----------------------|
| A release on GitHub (image, SBOM, signature) | `release_test.py`, `actionlint`, and the steps of the `Dockerfile` run on the real base images without Docker (2026-12-24) |
| The image that the `Dockerfile` builds since 2026-12-24 | `scripts/compose_smoke.sh`, with the binary of 2026-12-25 in the image of 2026-12-23: the whole stack, its backup and its restore work with a real Docker. That of the CI is built with the `Dockerfile`, every week, once the branch is on GitHub |
| The real Telegram API | A mock of the Bot API |
| The real Claude API, and how good the answers of the model are | The mock of its SDK: what is sent, and what is done with each kind of answer |
| LLDP and SNMP against real equipment | An in-process SNMP agent |
| macOS | The compiler and clippy for that system, the parsers with examples of what its commands print, and the scripts with bash 3.2 and tools like the ones it has. Nobody has run netwatch on a Mac: the CI job `systems` will, once the branch is on GitHub |
| Windows, built with the compiler of Microsoft | The tests and the binary built with MinGW, on a Windows 10 (2026-12-25) |
| The service of Windows and that of macOS ([OPERATIONS.md](OPERATIONS.md#running-as-a-service)) | On Windows, the objects of the task without registering it, and its command by hand. On macOS, nothing |

## Known limitations

- On Windows there are no VLANs of the host, packet captures or reload, and since when a neighbour was seen is
  only known if it answers now ([SETUP.md](SETUP.md#windows-y-macos)).
- ICMP needs the `ping` binary of the system, and captures need `tcpdump` and its privileges.
- One netwatch per database: there is no high availability.
- The API uses static Bearer tokens; there is no OIDC.
- A subscriber of the event bus that falls behind loses the oldest events (counted and alerted).
