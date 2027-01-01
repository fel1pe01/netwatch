# Netwatch Configuration Guide

This guide explains all configuration options for Netwatch, how to create configuration files, and how the application loads and merges configuration.

## Configuration Files

Netwatch reads one YAML file, the one given with `--config`. Values are taken with this priority (highest to lowest):

1. **Environment variables** - `NETWATCH_*` overrides and the Telegram credentials (see [Environment Variable Overrides](#environment-variable-overrides)); applied with and without `--config`
2. **The `--config` file** - Explicit path provided at startup
3. **Default values** - Built-in defaults for all options

### File Locations

No file is looked up automatically: without `--config` no YAML is read and the built-in defaults are used (plus the environment overrides).

| Context | Path |
|---------|------|
| Local development | `--config config.yaml` (a copy of `config.example.yaml`; local and gitignored) |
| Docker container | `/data/netwatch.yaml` (mounted by `compose.yaml`; the image runs `--config /data/netwatch.yaml`) |

### Example Files

| File | Description |
|------|-------------|
| `config.example.yaml` | Full example with all options documented |

## Configuration Structure

The configuration is organized into sections matching the `Config` struct in `src/config.rs`:

```yaml
agent:
  name: "netwatch"
  listen: "127.0.0.1:8080"

storage:
  path: "netwatch.sqlite"
  busy_timeout_ms: 5000

metrics:
  enabled: true

api:
  enabled: true

logging:
  level: "info"

discovery:
  enabled: true
  interval: 300
  absence_multiplier: 3

health:
  interval: 15

snmp:
  enabled: true
  interval: 60

scheduler:
  concurrency: 10
  consecutive_failures_threshold: 3
  consecutive_successes_threshold: 1
  check_results_retention_days: 30
  events_retention_days: 90
  incidents_retention_days: 90
  inventory_retention_days: 30
  retention_prune_interval: 3600

capacity:
  enabled: true
  interval: 3600

anomaly:
  enabled: true
  interval: 300
  min_samples: 10
  lookback_window_seconds: 3600
  sensitivity: 1.0
  min_z_score: 3.0
  enable_spike_detection: true
  enable_drift_detection: true
  enable_pattern_break_detection: false
  anomaly_cooldown_seconds: 300
  min_absolute_change: 10.0

alert:
  enabled: true
  interval: 60
  rules: []

synthetic_checks:
  enabled: true
  interval: 60
  checks: []

telegram:                    # credentials: TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID env vars
  enabled: false
  parse_mode: "HTML"
  timeout_seconds: 10
  max_retries: 3
  retry_backoff_seconds: 5
  forward_alertmanager: false

telegram_bot:
  commands_enabled: false

auth:
  enabled: true
  tokens: {}
  public_paths:
    - "/health"
    - "/metrics"
  token_header: "Authorization"

tls:
  enabled: false
  cert_file: null
  key_file: null
  min_version: "1.2"
  require_client_auth: false
  ca_file: null

ssrf:
  enabled: true
  allow_private_ips: false
  allow_loopback: false
  allow_link_local: false
  allow_multicast: false
  allow_broadcast: false
  allowed_cidrs: []
  allowed_hostnames: []
  blocked_cidrs: []
  max_redirects: 10
  dns_timeout_ms: 5000
  validate_dns_rebinding: true
  allowed_ports: []
  blocked_ports: []

rate_limit:
  enabled: true
  max_requests: 100
  window_seconds: 60
  key_type: "ip"
  excluded_paths:
    - "/health"
    - "/metrics"
```

## Section Reference

### Agent Configuration

```yaml
agent:
  name: "netwatch"           # Its name in Telegram
  listen: "127.0.0.1:8080"   # HTTP server bind address (secure by default)
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `name` | string | `"netwatch"` | What this Netwatch is called in Telegram, when it starts and in **⚙️ Netwatch**, to tell it from another one that writes in the same chat. `netwatch` is not shown |
| `listen` | string | `"127.0.0.1:8080"` | Bind address for HTTP server: an address and a port. If another program is already listening there, netwatch does not start, and has not touched its database |

**Environment override**: `NETWATCH_LISTEN`

### Storage Configuration

```yaml
storage:
  path: "netwatch.sqlite"
  busy_timeout_ms: 5000
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `path` | string | `"netwatch.sqlite"` | SQLite database file path |
| `busy_timeout_ms` | u32 | `5000` | SQLite busy timeout in milliseconds |

**Environment override**: `NETWATCH_STORAGE_PATH`

After a power cut the database is whole, but the last seconds may be missing ([why](OPERATIONS.md#wal-mode)).

> **Note**: In Docker the database must live under `/data/` (persistent volume). `compose.yaml` sets `NETWATCH_STORAGE_PATH=/data/netwatch.sqlite`, and the image's working directory is `/data`, so the relative default of `config.example.yaml` also lands there. Outside a container, prefer a relative path or one your user can write to: a root-owned `/data` gives `attempt to write a readonly database`.

### Metrics Configuration

```yaml
metrics:
  enabled: true
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `true` | Serve the metrics for Prometheus at `/metrics`. With `false` it answers `404`, and the gauges that come from the database are not worked out |

Like the API, `/metrics` asks for a token unless it is in [`auth.public_paths`](#authentication-configuration),
where it is by default. Until 2026-12-25 it was open and without a limit also after taking it out of there: a
Prometheus that reads such a Netwatch needs a token now ([AUTH.md](AUTH.md#usar-el-token)). `enabled` was
ignored until then, here and in `api`.

### API Configuration

```yaml
api:
  enabled: true
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `true` | Serve `/api/v1/*` and the web UI. With `false` only `/health` and `/metrics` are left. The checks, the alerts and the Telegram bot go on; `collector.enabled` needs it |

### Logging Configuration

```yaml
logging:
  level: "info"
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `level` | string | `"info"` | Log level: `trace`, `debug`, `info`, `warn`, `error`, in upper or lower case. Any other value counts as `info`, with a warning |

**Environment override**: `NETWATCH_LOG_LEVEL`

### Discovery Configuration

```yaml
discovery:
  enabled: true
  interval: 300
  absence_multiplier: 3
  neighbors: true
  monitor_gateways: true
  gateway_check_interval: 30
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `true` | Enable network discovery |
| `interval` | u64 | `300` | Discovery interval in seconds (topology reconciliation runs at the same interval) |
| `absence_multiplier` | u64 | `3` | Absence detection threshold multiplier. An element is considered absent if `last_seen > interval * absence_multiplier` |
| `neighbors` | bool | `true` | Keep the machines this host sees in its own networks, as its kernel knows them (ARP and IPv6 neighbour discovery; nothing is sent), and add them to the topology. `GET /api/v1/neighbors` lists them. They are deleted `scheduler.inventory_retention_days` after they were last seen; on Windows, not while it still lists them. In a network with visitors it is a record of who was connected and when: set `false` if you must not keep it |
| `monitor_gateways` | bool | `true` | Ping the gateways of the default routes (3 echo requests per run; entity type `gateway`, id `gateway-<ip>`). A gateway outage opens one incident and holds back the incidents of what depends on it (`docs/API.md`, Incidents). A gateway that has never answered a ping is not recorded, because many routers and those of public clouds ignore them; while IPv4 or IPv6 has no default route left, its last known gateways are still checked. At most 8 are: first the ones of IPv4, and then the ones that have been answering for longest, because anyone in an IPv6 network can announce routers. The address comes from the kernel routing table, so it is not checked against `ssrf` |
| `gateway_check_interval` | u64 | `30` | Seconds between gateway checks (minimum 5) |

### Health Check Configuration (Legacy)

```yaml
health:
  interval: 15
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `interval` | u64 | `15` | Legacy ICMP health check interval (seconds) |

> **Note**: The legacy check pings 127.0.0.1. It runs only when `synthetic_checks.checks` is empty **and** the SSRF policy allows loopback (`ssrf.allow_loopback: true`); with the default policy it is not scheduled (it could only fail, and opened a false `local` incident). Prefer `synthetic_checks` for new configurations.

### SNMP Configuration

```yaml
snmp:
  enabled: true
  interval: 60
  max_interfaces: 256
  targets:
    - id: "core-sw-1"
      address: "192.0.2.10"
      version: "v2c"
      community: "${SNMP_COMMUNITY}"
    - id: "edge-fw-1"
      address: "192.0.2.11"
      version: "v3"
      username: "netwatch"
      auth_protocol: "SHA256"
      auth_password: "${SNMP_AUTH_PASSWORD}"
      priv_protocol: "AES128"
      priv_password: "${SNMP_PRIV_PASSWORD}"
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `true` (struct default; the example file sets `false`) | Run polling jobs (only if `targets` is not empty) |
| `interval` | `60` | Seconds between polls of each target (must be > 0 with targets) |
| `max_interfaces` | `256` | Interfaces read per device, 1-4096; more are dropped and flagged `interfaces_truncated` |
| `history_interval_seconds` | `300` | Interval between history points per target; `0` disables history. Interfaces: only those that are operationally up and have a computed rate. Since 2026-12-23 the device CPU/memory is recorded at the same time (`snmp_device_history`, one row per target and point) |
| `history_retention_days` | `14` | Days of history kept (1-365; the `retention_prune` job deletes the older one, also when SNMP is turned off). The [capacity trends](#capacity-planning-configuration) do not need more: the average of each hour is kept apart, for as long as they look back |
| `targets[].id` | required | Unique, `[A-Za-z0-9._-]`, max 64; becomes the device `entity_id`. A check can have the same `id`: they are the same element, with one incident until both answer |
| `targets[].address` | required | IP address (hostnames are not resolved: only listed IPs are ever polled) |
| `targets[].port` | `161` | |
| `targets[].version` | required | `v1` (legacy, clear-text community), `v2c` or `v3` |
| `targets[].security_level` | `auth_priv` | v3 only: `auth_priv` (default; auth + privacy passwords required), `auth_no_priv` (auth password only) or `no_auth_no_priv` (username only; no protection at all, use only on isolated management networks). Passwords must be at least 8 characters (RFC 3414) |
| `targets[].max_requests_per_second` | unlimited | 1-1000. Paces operations (each GET or walk counts as one) against the device; a walk can use several UDP requests, so this bounds operations, not packets |
| `targets[].site`, `device_type`, `tags` | - | Inventory metadata (<= 64 printable chars, max 16 tags). Filterable in `GET /api/v1/snmp/devices?site=&tag=`; `device_type` is also written to the generic `devices` inventory |
| `targets[].community` | - | v2c community |
| `targets[].username`, `auth_protocol` (`SHA256`), `auth_password`, `priv_protocol` (`AES128`), `priv_password` | - | v3 USM credentials |
| `targets[].timeout_ms` | `2000` | 100-60000 per request |
| `targets[].retries` | `1` | 0-5 |

How it works (verified against an in-process SNMP agent, v2c and v3 authPriv):
- One scheduler job per target. A poll reads the system group and walks IF-MIB/ifXTable (interfaces are discovered by walking, indices need not be contiguous; HC 64-bit counters are used when present, otherwise 32-bit with wrap handling). A whole poll is capped at 60 s; device-supplied text is stripped of control characters and truncated.
- Results are stored in `snmp_devices` / `snmp_interfaces` (latest values + bit rates from the previous poll) and, every `history_interval_seconds`, in `snmp_interface_history` (volume ≈ up interfaces × 86400 / interval rows per day and target: 256 interfaces at 300 s is ~74k rows/day). Each point is also added to its hour (`snmp_interface_hours`, `snmp_device_hours`; 32 bytes per interface and hour), which is what the capacity trends look at. They are exposed at `GET /api/v1/snmp/devices` and `/snmp/interfaces`. A failed poll keeps the last known data and records `last_error`. After a device reboot (sysUpTime decreasing) rates restart instead of reporting a bogus value. The same goes for a counter that is cleared, or that is read with 32 bits after having been read with 64: that poll has no rate.
- Each poll also writes a `snmp` check result (up/down) through the usual hysteresis, so state changes raise events/incidents and count for SLOs and silences. If what a device answers cannot be stored, the device is still up: it is the job `snmp_poll_<id>` that fails.
- **SSRF**: targets must be allowed by `ssrf.*` (private/loopback ranges are blocked by default; add the network to `ssrf.allowed_cidrs`). A blocked target is reported as a failed check and a warning is logged at startup.
- **Secrets** are never stored, serialised or logged (Debug masks them). Use `${VAR}` references; with `${VAR}` the variable must exist, with `${VAR:-}` it may be empty. Expansion also applies inside YAML comments.
- At most `scheduler.concurrency` devices are polled at once, apart from those that somebody, or a link trap, asks for. Each poll also reads HOST-RESOURCES-MIB when the device implements it (average `hrProcessorLoad`, RAM from the `hrStorageRam` row): `cpu_load_percent`, `memory_total_bytes`, `memory_used_bytes`. What HOST-RESOURCES-MIB does not provide is taken from UCD-SNMP-MIB (net-snmp agents; since 2026-12-23): CPU = `100 - ssCpuIdle`, memory = `memTotalReal` and, as used, `memTotalReal - memAvailReal - memBuffer - memCached`. With neither MIB the fields are absent (the poll does not fail). Devices that implement Q-BRIDGE-MIB also report their 802.1Q VLANs (name, egress and untagged ports) and the PVID of each port, served on `GET /api/v1/vlans` (since 2026-12-23). Devices that implement LLDP-MIB report what is plugged to their ports, read at most every 5 minutes: it is served on `GET /api/v1/snmp/neighbors` and drawn in the topology. Every polled device is upserted into the generic `devices` inventory (`id = snmp:<target id>`, IP is the unique key, so a device already discovered with that IP is enriched instead of duplicated). Not implemented: SET.

#### SNMP traps and informs (`snmp.traps`, since 2026-12-23)

```yaml
snmp:
  traps:
    enabled: false
    listen: "127.0.0.1:1162"
    communities: ["${SNMP_TRAP_COMMUNITY}"]        # v1/v2c
    users:                                         # SNMPv3
      - username: "traps"
        auth_password: "${SNMP_TRAP_AUTH_PASSWORD}"
        priv_password: "${SNMP_TRAP_PRIV_PASSWORD}"
    allowed_sources: []
    max_per_second: 50
    retention_days: 7
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `false` | Start the UDP receiver. If `listen` cannot be bound, netwatch does not start |
| `listen` | `127.0.0.1:1162` | `ip:port`. Devices need a reachable address (`0.0.0.0:1162`, or `:162`, the standard port, which needs `CAP_NET_BIND_SERVICE`; in Docker publish it as `162:1162/udp`) |
| `communities` | `[]` | v1/v2c communities accepted. Empty: v1/v2c is refused. They are secrets: use `${VAR}`, they are never serialised or logged |
| `users` | `[]` | SNMPv3 users accepted, see below. With `enabled` there must be communities or users |
| `allowed_sources` | `[]` | IPs or CIDRs (IPv4/IPv6) allowed to send. Empty: only the `address` of the `snmp.targets` |
| `max_per_second` | `50` | 1-10000, all sources together (token bucket, burst of one second); the excess is dropped |
| `retention_days` | `7` | 1-365. Stored notifications older than this are deleted by the `retention_prune` job, which also leaves 100 000 at most |

| `users[]` field | Default | Description |
|-----------------|---------|-------------|
| `username` | required | 1-32 bytes, unique |
| `security_level` | `auth_priv` | The least a notification needs: `auth_priv` (authenticated and encrypted) or `auth_no_priv` (only authenticated). Anything below it is refused, also with the right name |
| `auth_protocol`, `auth_password` | `SHA256`, required | `SHA1`, `SHA256`, `SHA384`, `SHA512` or `MD5`; at least 8 bytes |
| `priv_protocol`, `priv_password` | `AES128`, required with `auth_priv` | `AES128`, `AES192` or `AES256`; at least 8 bytes. DES is not accepted |

An unknown field in a user stops the start: a misspelled option would otherwise weaken it without a word.

**Behaviour.** Traps (v1, v2c, v3) and informs (v2c, v3) are accepted when the community or the user is right, the source is allowed and the rate limit has room. Anything else is dropped; a refused inform is not acknowledged, so the sender retries it. Every accepted notification is stored in `snmp_traps` (source, matching target, version, trap OID and its standard name, `ifIndex` of linkDown/linkUp, sysUpTime, at most 32 varbinds with values cut to 256 characters; binary values as hex) and listed by `GET /api/v1/snmp/traps`; it is also an `snmp_trap` event of the device (warning for linkDown and authenticationFailure, info otherwise). A linkDown/linkUp from a target polls that target at once instead of waiting for its interval, at most once every 10 s per target.

**Trust.** SNMP v1/v2c authenticates neither the source nor the community (UDP can be spoofed): treat those notifications as hints, not proof. SNMPv3 ones do come from somebody who knows the passwords.

**SNMPv3 informs.** The devices find out the engine ID of netwatch by themselves. If yours wants it in its configuration, the log has it at every start (`SNMPv3 engine ID for informs: 0x...`). It is kept in the database (`snmp_engine`), and so in the backups: it does not change from one start to the next.

To try it from a Linux host (net-snmp, with which this was checked: 5.9.1, the five `auth_protocol` and the three `priv_protocol`):

```bash
snmpinform -v3 -l authPriv -u traps -a SHA-256 -A "$AUTH" -x AES -X "$PRIV" \
  192.0.2.5:1162 '' 1.3.6.1.6.3.1.1.5.4 1.3.6.1.2.1.2.2.1.1.3 i 3      # linkUp of ifIndex 3
```

**If they do not arrive**, `netwatch_snmp_traps_total{result}` says why, and the log tells from which address:

| `result` | Meaning |
|----------|---------|
| `accepted`, `store_failed` | Arrived; `store_failed` counts those that could not be written to the database |
| `source_not_allowed` | The address is not in `allowed_sources` or, without them, not a target |
| `rate_limited` | More than `max_per_second` |
| `version_not_accepted` | v1/v2c, and there are no `communities` |
| `security_level` | SNMPv3 with less protection than the user needs, or encrypted for a user without `priv_password` |
| `unknown_user`, `wrong_password`, `decryption_failed` | The credentials are not those of the device |
| `not_in_time` | The device remembered the previous start of netwatch; it corrects itself and sends the inform again |
| all of them at 0 | Nothing arrives (address, port, firewall), or the community is wrong: the SNMP library drops those without counting them |

### Scheduler Configuration

```yaml
scheduler:
  concurrency: 10
  consecutive_failures_threshold: 3
  consecutive_successes_threshold: 1
  check_results_retention_days: 30
  events_retention_days: 90
  incidents_retention_days: 90
  inventory_retention_days: 30
  retention_prune_interval: 3600
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `concurrency` | usize | `10` | Maximum concurrent scheduled jobs. Each check is one: when nothing answers, a round takes about `checks × timeout / concurrency`. If that is more than their interval, some rounds are skipped and an outage takes longer to be confirmed; the server says so when it starts, and `config validate` too |
| `consecutive_failures_threshold` | u32 | `3` | Number of consecutive failures before emitting a down event/opening incident. It also applies to the jobs of Netwatch itself |
| `consecutive_successes_threshold` | u32 | `1` | Number of consecutive successes before emitting an up event/resolving incident (from confirmed down) |
| `check_results_retention_days` | u32 | `30` | Retention period for check_results in days, 1 to 1000000. The check that confirmed an outage that still lasts is kept until it ends |
| `events_retention_days` | u32 | `90` | Retention period for events in days, 1 to 1000000 |
| `incidents_retention_days` | u32 | `90` | For how many days an incident is kept after it is over (resolved or closed), with what was decided about its causes, and a silence after it ends. 7 to 1000000. If somebody closed the incident of a check that still fails, or of an agent that is not back, it stays until then: it says that this has been told. A silence stays for `check_results_retention_days` if that is longer, because an SLO leaves out the planned work of its whole window. Until 2026-12-31 nothing deleted them |
| `inventory_retention_days` | u32 | `30` | Retention period for absent inventory (interfaces/routes) in days, 1 to 1000000 |
| `retention_prune_interval` | u64 | `3600` | Interval for retention pruning job in seconds, more than 0. It deletes 10 000 rows at a time, so that what is being measured can be stored meanwhile |

### Capacity Planning Configuration

```yaml
capacity:
  enabled: true
  interval: 3600
  warn_within_days: 14
  lookback_window_seconds: 2592000
  saturation_threshold_pct: 80
  min_samples: 10
  confidence_level: 0.95
  nominal_capacity: 200
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `true` | Run the `capacity_planning` job, which warns about what is running out |
| `interval` | u64 | `3600` | Seconds between two looks (must be > 0) |
| `warn_within_days` | u32 | `14` | Days in advance (at most 365). `0`: it never warns |
| `lookback_window_seconds` | i64 | `2592000` | History that is looked at, between one day and one year (with fewer than 4 days there are hardly any warnings about what grows, and the log says so). The average of each hour of the interfaces, the CPU and the memory is kept for this long, and for 30 days at least, which the API asks for: in 30 days a switch of 256 ports takes some 6 MB, and in a year 70. The latencies of the report do not go further than `scheduler.check_results_retention_days` |
| `saturation_threshold_pct` | f64 | `80` | Percent of the speed of an interface and, in the report, of the capacity of a latency |
| `min_samples` | usize | `10` | Report: hours with checks to talk about a trend (at least 3) |
| `confidence_level` | f64 | `0.95` | Report: of the interval of its dates. `0.8`, `0.9`, `0.95` or `0.99` |
| `nominal_capacity` | f64 | none | Report: milliseconds that are 100 %. Without it, the highest hourly average |

Since 2026-12-24 the job looks at the SNMP history of the interfaces, and of the CPU (80 %) and the
memory (85 %) of the devices, with the model of [`GET /api/v1/capacity/interfaces`](API.md#get-apiv1capacityinterfaces).
Each one emits a `threshold_breached` event of the device that opens an incident, with `dedup_key`
`capacity:<target>:<if<ifIndex>|cpu|memory>`:

- `critical` if the average of its last 24 hours with history is over the threshold.
- `warning` if it gets there within `warn_within_days`, and it has been so for two days. It needs two
  weeks of history (with the whole month slower growths are seen) or, before that, three days that are
  almost a line, like a memory leak. The growth has to be clear: the low end of its interval is at
  least a quarter of it. If it gets over the threshold, it is told again and the incident becomes
  `critical`.

It ends when that average is under 90 % of the threshold and, if it still grows, there are more than
one and a half times `warn_within_days` left. A `warning` has to be so for two days, and after a jump
nothing ends until there are 24 hours of the new level. It also ends without history for three days,
and all that was announced ends if this is turned off.

At most 20 new ones in each run, the most urgent first. What an operator resolves by hand is not told
again for a week, unless it gets worse or it has been well in between.

The rest is for the report about latencies (`netwatch capacity report` and
`POST /api/v1/capacity/report`), which works also with `enabled: false`.

### Anomaly Detection Configuration

```yaml
anomaly:
  enabled: true
  interval: 300
  min_samples: 10
  lookback_window_seconds: 3600
  sensitivity: 1.0
  min_z_score: 3.0
  enable_spike_detection: true
  enable_drift_detection: true
  enable_pattern_break_detection: false
  anomaly_cooldown_seconds: 300
  min_absolute_change: 10.0
  pattern_mean_change: 0.5
  pattern_stddev_change: 1.0
  rules: []
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | Option<bool> | `Some(true)` | Enable anomaly detection |
| `interval` | Option<u64> | `Some(300)` | Analysis interval in seconds (1-86400) |
| `min_samples` | Option<usize> | `Some(10)` | Checks needed to know what is usual (at least 1) |
| `lookback_window_seconds` | Option<i64> | `Some(3600)` | What is usual is taken from this long before (60-604800) |
| `min_z_score` | Option<f64> | `Some(3.0)` | Standard deviations that make a spike; half of them, if nearly all the last checks agree, make a drift. Greater than 0 |
| `sensitivity` | Option<f64> | `Some(1.0)` | Multiplies `min_z_score`: higher finds less. Greater than 0 |
| `min_absolute_change` | Option<f64> | `Some(10.0)` | Milliseconds. A smaller difference is never an anomaly, whatever the detector. `0`: there is no floor |
| `enable_spike_detection` | Option<bool> | `Some(true)` | A check of the last 5 minutes, or of the last `interval` if it is longer, far from the previous ones |
| `enable_drift_detection` | Option<bool> | `Some(true)` | 80 % of the checks of the last 10 minutes to the same side, or of the last five if they take longer. They have to be in `lookback_window_seconds`, like the `min_samples` before them |
| `enable_pattern_break_detection` | Option<bool> | `Some(false)` | The mean or the spread of the last window is another one than in the window before |
| `pattern_mean_change`, `pattern_stddev_change` | Option<f64> | `Some(0.5)`, `Some(1.0)` | How much they have to change (0.5 = 50 %). Greater than 0 |
| `anomaly_cooldown_seconds` | Option<i64> | `Some(300)` | An anomaly ends, and its incident is resolved, when the checks have been as usual for this long, and in two looks at least (0-604800) |
| `rules[]` | list | `[]` | What is different for some entities: `entities` (ids) or `tags`, and `detectors` (`spike`, `drift`, `pattern_break`; empty for none), `sensitivity` and `min_absolute_change`. The first rule that names the entity counts |

What is measured in the first minute after the start does not count, neither as an anomaly nor as the usual:
the computer may be starting too, or the other containers, and everything takes longer. That of the starts
before the last one does count.

While an anomaly lasts, the checks are compared with what was usual when it began: with the previous
hour, a latency that goes up and stays up would soon be the usual one. It ends when they are as they
were or after 24 hours (two windows, if they are longer), when that is the usual now. Without checks
that pass nobody knows, and it stays: 24 hours more at most.

An anomaly that an operator marks as a false positive (`POST /api/v1/anomalies/{id}/feedback`) ends in
the next look, and is not announced again for that entity, protocol and detector during 30 days,
unless it is to the other side, or the change or the latency it gets to is over 10 % bigger. Turning
the detection off, or a rule without that detector, ends the ones that last. The incidents of
anomalies that a version before 2026-12-24 opened have to be closed by hand: it did not follow them.

Since 2026-12-24 a value out of these ranges stops the start, also with `enabled: false`. They were
not checked before.

### Alert Configuration

```yaml
alert:
  enabled: true
  interval: 60
  rules: []
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | Option<bool> | `Some(true)` | Enable alert evaluation |
| `interval` | Option<u64> | `Some(60)` | Evaluation interval in seconds |
| `rules` | Vec<AlertRule> | `[]` | Alert rule definitions |

#### Alert Rule Structure

```yaml
rules:
  - id: "icmp_down"
    name: "ICMP Check Down"
    description: "Alert when ICMP check fails"
    enabled: true
    entity_type: "service"
    protocol: "icmp"
    condition:
      type: "down"
    severity: "critical"
    cooldown_seconds: 300
    labels:
      team: "network"
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `id` | string | Yes | Unique rule identifier (up to 128 characters) |
| `name` | string | Yes | Human-readable name |
| `description` | string | No | Detailed description |
| `enabled` | bool | Yes | Enable/disable rule |
| `entity_type` | string | Yes | What has check results: `"service"` (synthetic checks), `"gateway"` (`discovery.monitor_gateways`) or `"device"` (SNMP targets). `"topology"` only for the condition `topology_change` |
| `protocol` | Option<string> | No | `icmp`, `tcp`, `dns`, `http`, `https`, `tls` or `snmp`; unset: any |
| `condition` | AlertCondition | Yes | Trigger condition |
| `severity` | AlertSeverity | Yes | `info`, `warning`, `critical` |
| `cooldown_seconds` | u64 | Yes | Minimum time between two changes of the rule for an entity, at most 86400. Within it the rule neither clears nor fires again; `0` follows every change |
| `labels` | map<string,string> | No | Labels of the incidents it opens |

A rule opens one incident per entity and protocol, and resolves it when its condition clears. Every `interval` it looks at the entities that were checked in the last hour. Without a new result it stays as it was: a check that runs every ten minutes does not "recover" in between. After a restart it goes on from its open incidents, and ends those of the rules that are no longer in the configuration. Where each rule is firing now is in **Reglas de alerta** of the web UI and in `GET /api/v1/alerts/rules`. A rule that could never fire (unknown `entity_type` or `protocol`, a failure rate of `10` instead of `0.1`, a repeated `id`...) makes the server refuse to start.

#### Alert Conditions

| `type` | Parameters | Fires when |
|--------|------------|------------|
| `down` | (none) | The last check failed. A failing check already opens an incident after `scheduler.consecutive_failures_threshold` failures: this one does not wait |
| `up` | (none) | The last check passed: for what must not answer, such as a port that should stay closed |
| `latency_threshold` | `threshold_ms: f64` | The last successful check took longer. A failed check has no latency and changes nothing |
| `latency_percentile` | `percentile: f64` (0-100), `threshold_ms: f64`, `window_seconds: i64` | The percentile of the successful checks in the window is higher |
| `failure_rate` | `threshold: f64` (0.1 is 10%), `window_seconds: i64` | More than this fraction of the checks in the window failed |
| `sustained_degradation` | `failure_count: u32`, `window_seconds: i64` | The last `failure_count` checks failed, all of them within the window |
| `packet_loss` | `threshold_pct: f64` (0-100), `window_seconds: i64` | The bursts of an `icmp` check in the window lost more than this on average |
| `topology_change` | `window_seconds: i64` | Discovery found a change in the network of the host (interfaces, subnets, gateways, services, SNMP devices and their links) within the window. Neighbours that come and go do not count. Only with `entity_type: "topology"`, without `protocol`, and with `discovery.enabled`. The incident names what appeared and disappeared. On a host with Docker every container that starts or stops is a change |

`window_seconds` goes from 1 to 604800 (7 days).

No rule is needed for Netwatch itself: a job of its own that fails `scheduler.consecutive_failures_threshold` times in a row (the routing table cannot be read, the database refuses the writes...) opens an incident, `Job failing: <job>`, that is resolved when it works again. A device that does not answer an SNMP poll is not such a failure: it is a failed check of that device.

### Synthetic Checks Configuration

```yaml
synthetic_checks:
  enabled: true
  interval: 60
  checks:
    - id: "web_frontend"
      name: "Web Frontend HTTP Check"
      check_type: "http"
      target: "example.com"
      expected_status: 200
      expected_body: "Welcome"
      headers:
        - ["User-Agent", "Netwatch"]
      timeout_ms: 5000
      enabled: true
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `enabled` | Option<bool> | No | Enable synthetic checks |
| `interval` | Option<u64> | No | Check interval in seconds |
| `checks` | Vec<SyntheticCheck> | No | List of checks |

#### Synthetic Check Fields

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `id` | string | Yes | Unique check identifier (startup fails if it is empty or repeated) |
| `name` | string | Yes | Human-readable name |
| `check_type` | SyntheticCheckType | Yes | `http`, `https`, `dns`, `tcp`, `tls`, `icmp` |
| `target` | string | Yes | Target hostname/IP; the URL for `http` and `https`, with or without its scheme. The results, the events, the incidents and the topology say it without its user, its password and the values of its parameters (since 2026-12-25) |
| `port` | Option<u16> | No | `tcp` (default 80) and `tls` (default 443, or the usual port of `starttls`) |
| `expected_status` | Option<u16> | No | Required HTTP status of the final response (after redirects). Unset: any HTTP response counts as up |
| `expected_body` | Option<string> | No | `http`/`https`: substring the body must contain (searched in its first 1 MiB). `tcp`: text that the server must send on its own when somebody connects, such as `SSH-2.0` (searched in its first 4 KiB) |
| `headers` | Option<Vec<[string,string]>> | No | HTTP headers, at most 32; they replace the defaults (`User-Agent: netwatch/<version>`, `Accept: */*`, `Host`). Connection headers (`Connection`, `Content-Length`, `Transfer-Encoding`, `TE`, `Upgrade`, `Keep-Alive`) are refused at startup |
| `timeout_ms` | Option<u64> | No | Timeout in milliseconds |
| `record_type` | Option<string> | No | `dns`: `A` (default), `AAAA`, `CAA`, `CNAME`, `MX`, `NS`, `PTR`, `SOA`, `SRV` or `TXT` |
| `expected_answers` | Vec<string> | No | `dns`: each of these must be among the answers; at most 32. For `A` and `AAAA`, an address or a network (`192.0.2.0/24`); for `TXT`, the whole text; for the rest, the name, in any case and with or without the final dot (`mail.example.com` or `10 mail.example.com` for `MX`) |
| `dns_server` | Option<string> | No | `dns`: the server to ask, `IP` or `IP:port`; it must pass the `ssrf` policy. Unset: those of the system (`/etc/resolv.conf`) |
| `dnssec` | bool | No | `dns` (default `false`): the answer must have a signature that is valid up to the root zone |
| `starttls` | Option<string> | No | `tls`: `smtp` (port 587), `imap` (143), `pop3` (110) or `ftp` (21), for the ports that begin in clear text: the check asks for TLS and then does the handshake |
| `check_expiry_days` | Option<u64> | No | `tls`: fail when the certificate expires in fewer days |
| `expiry_warning_days` | Vec<u32> | No | `tls`: an incident before the certificate expires, while the check goes on passing. Up to three numbers of days, such as `[30, 14, 7]` ([below](#before-a-certificate-expires)) |
| `verify_hostname` | Option<bool> | No | `tls` (default `true`): the certificate must name `target` (wildcards and IP SANs are honoured). `false` still verifies the chain and the dates, and accepts a certificate issued for another name |
| `enabled` | bool | Yes | Enable/disable this check |
| `count` | Option<u32> | No | `icmp` only: echo requests per run, 1-20 (default 5) |
| `depends_on` | Option<string> | No | Topology node the service depends on (e.g. `gateway-192.168.1.1`, an SNMP device `device-10.0.0.1`). Unset: the gateway of the route of an IPv4 target; host names get no dependency. While that node is down, the alerts of this service open no incident (`docs/API.md`, Incidents) |
| `tags` | Vec<string> | No | Labels for selective silences (`tag` of `POST /api/v1/silences`); at most 16, each 1-64 printable characters (startup fails otherwise). SNMP targets have the same `tags` field |
| `ca_file` | Option<string> | No | `https` and `tls`: CA certificates (PEM) trusted on top of the system store, for services signed by an internal CA. Must contain a certificate (startup fails otherwise) |

`http`/`https` checks (`src/monitoring/http.rs`, since 2026-12-23) open the connection
themselves and measure each phase: DNS resolution, TCP connect, TLS handshake and time
to first byte (request sent → response headers). The phases are stored with the result
(`check_results.dns_ms`, `connect_ms`, `tls_ms`, `ttfb_ms`; `phases` in
`GET /api/v1/checks`) and exported as
`netwatch_synthetic_check_phase_duration_seconds{protocol,phase}`, like those of the `tcp`, `tls`
and `dns` checks. The URL is
`<check_type>://<target>`, so `target` may carry a port and a path
(`api.example.com:8443/health?x=1`). A `target` that begins with `http://` or `https://` is taken
as it is. Requests are HTTP/1.1 `GET` with
`Connection: close`.

- **SSRF:** every hop (the URL and each redirect) must pass the `ssrf` policy: host
  name, port and **every resolved address**; the probe connects to one of the
  checked addresses, without resolving again. Until 2026-12-23 HTTP checks did not
  check the addresses at all, so `http://127.0.0.1/` passed a policy that blocks
  loopback.
- **Redirects** (301, 302, 303, 307, 308) are followed up to `ssrf.max_redirects`
  (default 10; more is an error). `Authorization`, `Cookie` and
  `Proxy-Authorization` are not sent to a different origin (scheme, host, port).
- **TLS:** the system trust store (read once at startup) plus `ca_file`; the server
  name is verified, also for IP addresses (against the certificate's IP SANs).
- **Several addresses:** a name may have several, and one of them not answer. The next one is
  tried when the previous ones fail or have said nothing in 250 ms, and the first that connects
  is used. The same goes for `tcp` and `tls` checks (since 2026-12-25; before, an address that did
  not answer used up the whole timeout).
- **Timeout:** `timeout_ms` covers the whole check, redirects included; the error says
  in which phase it expired, e.g. `timeout after 5000 ms (tls handshake)`. DNS also
  has its own limit, `ssrf.dns_timeout_ms`. Windows takes about two seconds to say that a
  port is closed: with less than that, the check fails just the same, but as a timeout.
- Errors name the phase: `dns: …`, `connect: …`, `tls: …`, `http: …`, `redirect: …`.

`tls` checks (`src/monitoring/tls.rs`) go through the same path (SSRF on every
resolved address, phases `dns`, `connect` and `tls` stored and exported with
`protocol="tls"`) and complete a handshake: rustls verifies the chain, the dates and,
with `verify_hostname`, the name. Until 2026-12-23 the check also compared the name
with the DNS SANs by exact match, so wildcard certificates and IP targets failed with
`hostname verification failed`, `verify_hostname: false` had no effect, and errors
after the SSRF validation (refused connection, unknown issuer) were reported as
`SSRF validation failed`.

The same check with `starttls` looks at the certificate of a mail or FTP server. If the server
does not offer TLS, the error has its answer: `starttls: the server answered "502 5.5.1 not here"
to "STARTTLS"`. Two things that the check does not do on purpose:

- **Revocation (OCSP).** rustls does not evaluate the OCSP response that a server staples, and
  asking the certificate authority is a service that is disappearing: it is optional for the
  authorities since 2023, and [Let's Encrypt closed its servers in
  2025](https://letsencrypt.org/2025/08/06/ocsp-service-has-reached-end-of-life).
- **Choosing cipher suites.** rustls only negotiates TLS 1.2 and 1.3 with authenticated
  encryption (AES-GCM or ChaCha20-Poly1305, with ECDHE): a server that offers nothing better
  than that fails the handshake.

`tcp` checks (`src/monitoring/tcp.rs`) pass when the port accepts the connection. With
`expected_body` they also wait for the greeting of the server, and the time that it takes is the
`ttfb` phase:

```yaml
    - id: "ssh_bastion"
      name: "SSH bastion"
      check_type: "tcp"
      target: "bastion.example.com"
      port: 22
      expected_body: "SSH-2.0"
      enabled: true
```

`dns` checks (`src/monitoring/dns.rs`) ask for one record and pass when there is an answer, with
every `expected_answers` in it. The latency is the time of the query: neither `/etc/hosts` nor a
cache takes part. The check does not connect to the addresses of the answer, so the `ssrf` policy
decides on the name and on `dns_server`, not on them; a private address is a valid answer. A
target with a dot is a complete name, and one without it goes through the search list of the
system. For `PTR`, the target can be the address.

```yaml
    - id: "mail_records"
      name: "Mail goes to our servers"
      check_type: "dns"
      target: "example.com"
      record_type: "MX"
      expected_answers: ["mx1.example.com", "mx2.example.com"]
      dns_server: "192.0.2.53"
      dnssec: true
      enabled: true
```

With `dnssec` the check verifies the signatures itself, from the keys of the root zone to the
record, whatever the server says about them. The errors tell the cases apart: `dnssec:
example.com: the zone is not signed`, or `the signature is not valid, or the server leaves it
out`. The last one also happens with a forwarder that removes the signatures, such as the DNS
proxy of WSL: give a `dns_server` that keeps them.

`icmp` checks run the system `ping` (package `iputils-ping`; Windows and macOS bring theirs) against a target that must pass the `ssrf` policy (private/loopback addresses need `allowed_cidrs` / `allow_loopback`; its ports do not apply). A run is up while at least one reply arrives; `latency_ms` is the average RTT, and the packet loss (%) and jitter (RTT deviation, `mdev`) of the burst are stored in `check_results.packet_loss_pct` / `jitter_ms` and reported by `GET /api/v1/slo`. `timeout_ms` is the wait per reply (default 2000).

Options of `dns` and `tls` checks in a check of another type, or with a value that makes no sense,
stop the startup and the reload. Until 2026-12-23 an unknown `record_type` asked for `A`
records, `expected_body` did nothing in a `tcp` check, a list of ports in `ssrf.allowed_ports`
refused every `icmp` check, and the errors of `tcp`, `dns` and `icmp` checks said `SSRF validation
failed` whatever had happened.

#### Before a certificate expires

With `check_expiry_days` the check fails, as if the service were down. `expiry_warning_days` gives
notice instead (since 2026-12-31):

```yaml
    - id: "shop_certificate"
      name: "Certificate of the shop"
      check_type: "tls"
      target: "shop.example.com"
      expiry_warning_days: [30, 14, 7]
      enabled: true
```

With less than 30 days left there is an `info` incident, which is `warning` with less than 14 and
`critical` with less than 7. Each step is notified. With two numbers they are `warning` and
`critical`, and a single one is `warning`. The incident ends an hour after the certificate has been
renewed, if meanwhile the check has not found the old one again: a name may have several servers, not
all renewed at once.

- If the certificate renews itself, the greatest number must be less than the days that it has left
  then, or there will be an incident before each renewal. One of 90 days that is renewed 30 days
  before its end goes with `[21, 14, 7]`.
- Leave `check_expiry_days` out, or make it less than the greatest number. If not, the check fails
  before it gives notice, and the startup says so.

### Telegram Configuration

```yaml
telegram:
  enabled: false
  parse_mode: "HTML"
  timeout_seconds: 10
  max_retries: 3
  retry_backoff_seconds: 5
  forward_alertmanager: false
  api_base_url: "https://api.telegram.org"
  timezone: "Europe/Madrid"
  reminder_minutes: 60
  daily_summary: "09:00"
  events: ["started", "topology_changed"]
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `false` | Enable Telegram: incident notifications and sending from the web UI/API (`/api/v1/telegram/*`) |
| `parse_mode` | string | `"HTML"` | Only `HTML`: the messages are written in it, and any other value stops the start (since 2026-12-25; before, `Markdown` was accepted and the messages showed their tags or were rejected) |
| `timeout_seconds` | u64 | `10` | Request timeout (1-120) |
| `max_retries` | u32 | `3` | How many times a notification is sent again after a 429 or a 5xx (UI/API sends make one attempt). Without a connection to Telegram, or without an answer (a 504 of a proxy is that), this does not count: it keeps trying for a day (since 2026-12-25) |
| `retry_backoff_seconds` | u64 | `5` | Base backoff for retries |
| `forward_alertmanager` | bool | `false` | Forward every notification received on `/api/v1/alerts/webhook` to Telegram (502 on failure so Alertmanager retries) |
| `api_base_url` | string | `"https://api.telegram.org"` | Bot API base URL for the notifier and the command bot: a [self-hosted Bot API server](https://github.com/tdlib/telegram-bot-api) or a mock. `TELEGRAM_API_BASE_URL` overrides it when not empty. Must be `http`/`https` with a host, without credentials, query or fragment (startup fails otherwise). The bot token is appended to it (`<base>/bot<token>/sendMessage`), so use `https` unless the server is on a trusted network. Operator configuration only, so it does not go through `ssrf` (since 2026-12-23) |
| `timezone` | string | `"UTC"` | IANA zone of the times in the messages |
| `reminder_minutes` | u32 | `0` | Remind every so many minutes (5-10080) of the incidents that nobody has acknowledged; `0` is never |
| `daily_summary` | string | none | `HH:MM` in `timezone`: how everything is and how the last 24 hours went, once a day |
| `events` | list | `[]` | What else to tell, that opens no incident: `started`, `topology_changed` (not when only neighbours come and go), `snmp_trap`, `packet_capture` |

> **Credentials are not YAML fields**: they are read only from the
> environment variables `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID`. Without
> both, Telegram stays disabled even with `enabled: true`. See
> [TELEGRAM.md](TELEGRAM.md).

### Telegram Bot

Who answers in the chat of the notifications, with commands and buttons ([TELEGRAM.md](TELEGRAM.md)).
It works with `telegram.enabled: false` too: then it answers, and tells nothing by itself.

```yaml
telegram_bot:
  commands_enabled: true
  actions_enabled: false
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `commands_enabled` | bool | `false` | Answer the users of `TELEGRAM_ALLOWED_USER_IDS` (numbers, separated by commas), only in `TELEGRAM_CHAT_ID`, which then has to be a number. Without any valid user it answers nobody |
| `actions_enabled` | bool | `false` | Those users can also acknowledge, resolve and close incidents, silence alerts and mark anomalies as false. Without it they can only ask (since 2026-12-25) |
| `polling_timeout_seconds` | u64 | `30` | How long each request for news waits in Telegram (1-50) |
| `per_user_rate_limit` | u32 | `20` | Requests a minute of a user (1-600) |
| `per_chat_rate_limit` | u32 | `20` | Requests a minute of all of them (1-600) |
| `max_rows` | u32 | `50` | Rows that a list can have when somebody asks for a number (1-500) |
| `command_timeout_seconds` | u64 | `10` | How long an answer can take (1-120) |
| `max_concurrent_commands` | u32 | `3` | Users attended at the same time (1-50) |

A value out of its range stops the start.

### Assistant (`assistant`, since 2026-12-25)

A model of Claude that answers in the Telegram bot what somebody asks in their own words, with what
netwatch knows of the network ([TELEGRAM.md](TELEGRAM.md#preguntar-a-un-modelo)). It needs
`telegram_bot.commands_enabled` and somebody in `TELEGRAM_ALLOWED_USER_IDS`.

```yaml
assistant:
  enabled: true
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `false` | Each question, with the state of the network, **is sent to the Claude API**. Nothing is sent unless somebody asks |
| `model` | string | `claude-opus-5-6` | The id of the model |
| `effort` | string | `medium` | How much it thinks before it answers: `low`, `medium`, `high`, `xhigh` or `max`. More is slower and costs more |
| `timeout_seconds` | u64 | `120` | How long an answer can take, with its retries (10-600) |
| `max_questions_per_day` | u32 | `50` | Of all the users together, in UTC days (1-10000). Those that fail count too. Netwatch counts them in memory: a restart begins again |

The credential is not a YAML field: it is `ANTHROPIC_API_KEY`, or the session of `ant auth login` of
the user that runs netwatch. Without one netwatch starts and says so in the log, and the bot works as if
this were off. The client is the official SDK, which reads its other variables too: `ANTHROPIC_BASE_URL`
sends the questions somewhere else, such as a proxy. Whoever sets it decides where they go, so it does
not go through the [SSRF protection](#ssrf-protection-configuration), like `telegram.api_base_url`.

### SLO Burn-Rate Alerts

```yaml
slo:
  enabled: true
  interval: 60
  fast_burn_rate: 14.4
  slow_burn_rate: 6
  objectives:
    - entity_id: "device-1"
      entity_type: "device"   # optional: device | service | interface | gateway
      protocol: "icmp"        # optional
      target: 99.9            # percent, between 0 and 100 (exclusive)
    - entity_id: "gateway-192.0.2.1"
      entity_type: "gateway"
      target: 90
      fast_burn_rate: 8       # with 90 % it is 10 at most
      slow_burn_rate: 4
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `true` | Run the evaluation job (only if `objectives` is not empty) |
| `interval` | `60` | Seconds between evaluations (must be > 0) |
| `fast_burn_rate` | `14.4` | Burn rate of a critical alert: how many times too fast the error budget is consumed |
| `slow_burn_rate` | `6` | Burn rate of a warning; not above `fast_burn_rate` |
| `objectives[].entity_id` | required | Entity whose `check_results` are evaluated |
| `objectives[].entity_type` | all | When a check and an SNMP target (or a gateway) share the `entity_id`, count only the results of this type (since 2026-12-31); if there are none, all of them count. It is also the type of the incident, which the silences look at: `device` without it |
| `objectives[].protocol` | all | Restrict to one protocol. Two objectives with the same entity and protocol are refused (since 2026-12-24): their alert is the same one |
| `objectives[].target` | required | Availability target in percent |
| `objectives[].fast_burn_rate`, `objectives[].slow_burn_rate` | those of the section | For this objective only (since 2026-12-24) |

The whole section is optional (older config files keep working); invalid values make the server refuse to start. When the 1h **and** 6h burn rates are both `>= fast_burn_rate` a critical `ThresholdBreached` event is emitted (`>= slow_burn_rate`: warning). The highest possible burn rate, when everything fails, is `100 / (100 - target)`: with a target below about 93 % the default critical alert can never fire, and the server warns about it when it starts. When the rates drop back, `ThresholdRecovered` resolves the incident. Dedup key: `slo_burn:<entity_id>:<protocol|any>`. Windows without observations neither fire nor recover, and nothing fires with fewer than 3 failed checks in 6 h: when there are few checks, as after installing Netwatch, a single failure is already dozens of times too fast. Active silences suppress the incident and their time is excluded from the maths.

### Observability Links (Grafana / Prometheus)

Optional. Tells the web UI where Grafana and Prometheus are ([WEB.md](WEB.md)).

```yaml
observability:
  grafana:
    url: ""            # browser URL; "" = same host as the UI, port 3000
    internal_url: ""   # health probe from Netwatch; "" = url, else http://127.0.0.1:3000
  prometheus:
    url: ""            # "" = same host as the UI, port 9090
    internal_url: ""   # "" = url, else http://127.0.0.1:9090
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `<service>.url` | string | `""` | URL the **browser** opens (`http`/`https`, optional sub-path; no credentials, query or fragment) |
| `<service>.internal_url` | string | `""` | URL **Netwatch** probes (`/api/health`, `/-/healthy`). In Docker Compose: `http://grafana:3000`, `http://prometheus:9090` |

An invalid URL stops startup (`observability.grafana.url: ...`). Overrides:
`NETWATCH_GRAFANA_URL`, `NETWATCH_GRAFANA_INTERNAL_URL`,
`NETWATCH_PROMETHEUS_URL`, `NETWATCH_PROMETHEUS_INTERNAL_URL`.

### Multi-site: collector and agents (`collector`, `upstream`; since 2026-12-23)

Both sections are optional. A central Netwatch enables `collector`, the agents of the other sites `upstream`. Step by step: [OPERATIONS.md](OPERATIONS.md#multi-site-deployment).

```yaml
collector:                    # on the central
  enabled: false
  stale_after_seconds: 120
  retention_days: 30
  max_batch: 1000
  max_results_per_agent: 10000000
  max_events_per_agent: 100000

upstream:                     # on each agent
  enabled: false
  url: ""                     # https://central.example:8080
  agent_id: ""                # username of its token at the central
  site_id: ""
  ca_file: ""
  client_cert_file: ""
  client_key_file: ""
  allow_http: false
  flush_interval_seconds: 10
  heartbeat_interval_seconds: 30
  batch_size: 500
  max_buffered: 1000000
  timeout_seconds: 10
```

| Field | Default | Description |
|-------|---------|-------------|
| `collector.enabled` | `false` | Take results, events and topologies from tokens with role `agent` (`/api/v1/agents/*`). Requires `auth.enabled`: without it Netwatch does not start |
| `collector.stale_after_seconds` | `120` | An agent that sends nothing for longer is `stale` (30-86400; at least a few of its heartbeats), and an incident says so until it is back |
| `collector.retention_days` | `30` | Remote results and events older than this are deleted by the `retention_prune` job (1-365) |
| `collector.max_batch` | `1000` | Results plus events per request (1-1000). Agents learn it when they register and send smaller batches |
| `collector.max_results_per_agent` | `10000000` | The newest results of each agent that are kept (1000-1000000000), since 2026-12-31. If it sends more in `retention_days`, its oldest ones go before, and the log says so every hour. The default is 30 days of 115 checks every 30 seconds, some 4 GB: 420 bytes for each result. Whoever has the token can make them as long as they can be, 4.6 KB: 46 GB. If the disk does not have them, lower it |
| `collector.max_events_per_agent` | `100000` | The same of its events (1000-1000000000). One usually takes 500 bytes, and at most 70 KB |
| `upstream.enabled` | `false` | Queue every check result and event, and send them and the topology to the central |
| `upstream.url` | `""` | Base URL of the central: `https`, no credentials, query or fragment. Operator configuration, so it does not go through `ssrf` (a central is often at a private address); redirects are not followed |
| `upstream.agent_id`, `upstream.site_id` | `""` | 1-64 characters out of `A-Z a-z 0-9 . _ -`. At the central, `agent_id` must be the `username` of the token, and `site_id` its `site_id` if it has one. Several agents may share a site |
| `upstream.ca_file` | `""` | PEM CA certificates to trust for the central, **instead of** the system store |
| `upstream.client_cert_file`, `upstream.client_key_file` | `""` | Client certificate and key (PEM) for a central with `tls.require_client_auth`; both or none |
| `upstream.allow_http` | `false` | Accept an `http://` URL. The token then travels in clear: labs only |
| `upstream.flush_interval_seconds` | `10` | Seconds between deliveries (1-3600) |
| `upstream.heartbeat_interval_seconds` | `30` | Seconds between heartbeats (5-3600); the topology is checked for changes at the same time |
| `upstream.batch_size` | `500` | Results plus events per request (1-1000) |
| `upstream.max_buffered` | `1000000` | Queue limit (1000-100000000). Beyond it the oldest items are dropped and counted (`netwatch_upstream_dropped_total`) |
| `upstream.timeout_seconds` | `10` | Per request (1-120) |

The agent's token comes only from the environment or `.env`: `NETWATCH_UPSTREAM_TOKEN`. An agent without it, or with a certificate that does not load, does not start.

### Flow records (`flows`, since 2026-12-23)

Optional section: NetFlow v5/v9 and IPFIX over UDP. Setup, limits and privacy: [OPERATIONS.md](OPERATIONS.md#flow-records-netflow-and-ipfix).

```yaml
flows:
  enabled: false
  listen: "127.0.0.1:2055"
  allowed_exporters: []       # required when enabled, e.g. ["192.0.2.1", "198.51.100.0/28"]
  max_datagrams_per_second: 1000
  retention_days: 7
  max_conversations: 1000
  # rules: omitted = the four rules below
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `false` | Start the collector. If `listen` cannot be bound, netwatch does not start |
| `listen` | `127.0.0.1:2055` | `ip:port` (UDP). Exporters need a reachable address; in Docker publish it as `2055:2055/udp` |
| `allowed_exporters` | `[]` | IPs or CIDRs (IPv4/IPv6) listened to; required when enabled. The address is that of the UDP datagram, so an exporter behind NAT counts with the address of the NAT |
| `max_datagrams_per_second` | `1000` | 1-100000, all exporters together (token bucket, burst of one second); the excess is dropped and counted |
| `retention_days` | `7` | 1-90. Traffic older than this is deleted by the `retention_prune` job. Findings are kept `scheduler.events_retention_days`, like the events they cause |
| `max_conversations` | `1000` | 10-20000. Conversations stored per minute, the largest ones; the rest is added up by exporter and protocol |
| `rules` | the four below | At most 32. `rules: []` turns detection off; `enabled: false` turns off one rule |

Rules count one thing per source address and minute:

| `type` | Finds | Counts | Default rule |
|--------|-------|--------|--------------|
| `new_destinations` | host scans | destinations the source had not contacted in `memory_hours` | `flow-host-scan`, `threshold: 100`, `memory_hours: 24` |
| `port_scan` | port scans | ports of one destination | `flow-port-scan`, `threshold: 50` |
| `connection_rate` | connection spikes | flows, compared with `threshold` **and** with `factor` times the usual rate | `flow-connection-rate`, `threshold: 600`, `factor: 5` |
| `volume` | unusual uploads | bytes sent, compared in the same way | `flow-volume`, `threshold: 500000000`, `factor: 5` |

| Rule field | Default | Description |
|------------|---------|-------------|
| `id`, `type`, `threshold` | - | Required. `id`: 1-64 characters out of `A-Z a-z 0-9 . _ -`, unique. `threshold`: at least 1, per minute |
| `enabled` | `true` | |
| `factor` | `5` | 1-1000. The usual rate of a source is its average over the last hour |
| `memory_hours` | `24` | 1-720. How long a destination stays known; what was contacted before a restart is read from the stored traffic |
| `severity` | `warning` | `info`, `warning` or `critical`: that of the event and of the incident |
| `resolve_after_seconds` | `600` | 1-86400. The finding ends, and its incident is resolved, after this long without repeating |
| `sources` | `[]` | IPs or CIDRs to watch; empty: every source |
| `ignore_sources`, `ignore_destinations`, `ignore_ports` | `[]` | False positives you know: backup servers, vulnerability scanners, monitoring |

Unknown fields in a rule stop the start: a misspelled option would otherwise be ignored without a word. Rules that compare with the past (`new_destinations`, `connection_rate`, `volume`) wait until they have 10 minutes of it.

### Packet captures (`capture`, since 2026-12-23)

Optional section, not on Windows: captures that an administrator asks for through the API, with tcpdump. Privileges, containers and privacy: [OPERATIONS.md](OPERATIONS.md#packet-captures). The command `netwatch capture` only takes `tcpdump_path` from here.

```yaml
capture:
  enabled: true
  interfaces: ["eth0"]
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `false` | Allow captures. Needs `auth.enabled`: without it netwatch does not start |
| `interfaces` | `[]` | The interfaces that may be captured on; required when enabled. `any` means all of them |
| `directory` | `captures` | Where the files are, relative to the working directory. Netwatch creates it with mode `700` and does not start if other users have access to it. Do not share it with other tools: every `<uuid>.pcap` in it is taken for a capture of netwatch, and deleted when it is old |
| `max_duration_seconds` | `60` | 1-600. Longest capture that can be asked for |
| `max_bytes` | `10485760` | 1024-1073741824. Largest file; with `max_files`, the disk they can take (200 MiB by default) |
| `retention_hours` | `24` | 1-720. A file is deleted after this, also if captures have been turned off since |
| `max_files` | `20` | 1-1000. With this many files, new captures are refused until one is deleted or expires |
| `allow_payload` | `false` | Let a request ask for the content of the packets (`payload: true`), not only their headers |
| `tcpdump_path` | `/usr/bin/tcpdump`, and `/usr/sbin/tcpdump` on macOS | Absolute path |

### Expected inventory (`inventory`, since 2026-12-24)

What there should be in the network. The `inventory_drift` job compares it with what this host
discovers, what the SNMP devices answer and what the checks see, and announces what differs with an
event and an incident. `netwatch inventory drift` and `GET /api/v1/inventory/drift` compare at once,
also with `enabled: false`. `netwatch inventory export` prints this section from what there is now.

```yaml
inventory:
  enabled: true
  report_unexpected: [route]
  devices:
    - { id: "printer", address: "192.0.2.20", mac: "00:00:5e:00:53:20" }
    - { id: "core-sw-1", model: "C9300-24T", software_version: "17.9.4" }   # one of snmp.targets
  interfaces:
    - { name: "eth0", address: "192.0.2.5", mtu: 1500, state: "up" }
    - { device: "core-sw-1", name: "Gi1/0/24", state: "up", speed_mbps: 1000, vlan: 10 }
  routes:
    - { destination: "default", gateway: "192.0.2.1", interface: "eth0" }
  subnets: ["192.0.2.0/24"]
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `false` | Announce the differences. Turning it off ends what was announced |
| `interval` | u64 | `300` | Seconds between comparisons (10-86400) |
| `confirm_after_seconds` | u64 | `600` | A difference is announced once it has lasted this long (at most 604800) |
| `severity` | string | `warning` | Of the incidents: `info`, `warning` or `critical` |
| `report_unexpected` | list | `[]` | Also tell what there is and is not listed, of these types: `device` (needs `discovery.neighbors`), `interface` and `subnet` (of this host), `route` (through a gateway) |
| `devices[]` | list | `[]` | `id` and at least one of `address`, `mac` or being the `id` of one of `snmp.targets`. Only for these: `sys_name`, `vendor`, `model`, `serial_number`, `software_version`, `location` |
| `interfaces[]` | list | `[]` | `name`, and `state` (`up`/`down`) and `mtu`. Without `device` it is of this host: also `address` and `mac`. With the id of an SNMP target: also `speed_mbps` and `vlan` (PVID) |
| `routes[]` | list | `[]` | Of this host: `destination` (CIDR or `default`), `gateway`, `interface` |
| `subnets` | list | `[]` | Networks this host is in |

- Only what is listed is compared, and only the fields that are given. Case does not matter.
- Netwatch does not go looking for the devices. One is `missing` when its checks, SNMP and the
  neighbour table have not seen it for 24 hours; if nothing has ever looked at it, it is
  `unverified`, which announces nothing: give it a check.
- What cannot be read (a device that does not answer SNMP) is `unverified` too, and what had been
  announced about it stays.
- An interface of this host without any address counts as missing.
- At most 1000 entries of each type. At most 20 unexpected devices, interfaces, routes and subnets
  have an open incident at a time; the report has up to 100 of each type. Each comparison announces
  100 changes at most, and the next ones continue.
- An address of IPv6 is not taken for a change of the expected IPv4 one: a card has several at once.

### Authentication Configuration

```yaml
auth:
  enabled: true
  tokens: {}
  public_paths:
    - "/health"
    - "/metrics"
  token_header: "Authorization"
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `true` | Enable token authentication |
| `tokens` | map<string,AuthUser> | `{}` | API tokens mapped to users (in production, use secure storage) |
| `public_paths` | Vec<string> | `["/health", "/metrics"]` | Prefixes of the paths that don't require authentication |
| `token_header` | string | `"Authorization"` | Token header name |

**Roles**: Administrator (full access), Operator (read/write), Viewer (read-only, MAC fields hidden), Agent (only sends to the multi-site collector)

Con `tokens: {}` **todas** las rutas `/api/v1/*` devuelven `401`. Formato real de un token (verificado 2026-12-18): el `role` va en minúsculas (`administrator` | `operator` | `viewer` | `agent`) y `permissions` es obligatorio (`Read`, `Write`, `Configure`, `Admin`):

```yaml
auth:
  enabled: true
  tokens:
    "${NETWATCH_ADMIN_TOKEN}":     # valor en el entorno, nunca en el YAML
      username: "admin"
      role: "administrator"
      permissions: ["Read", "Write", "Configure", "Admin"]
    "${NETWATCH_AGENT_MADRID_TOKEN}":
      username: "agent-madrid"
      role: "agent"
      permissions: []
      site_id: "madrid"            # solo para agent: no puede decir que es de otro sitio
```

Cómo generar, registrar, usar y rotar tokens: [AUTH.md](AUTH.md).

### TLS Configuration

```yaml
tls:
  enabled: false
  cert_file: null
  key_file: null
  min_version: "1.2"
  require_client_auth: false
  ca_file: null
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `false` | Serve the API, the web UI and `/metrics` over HTTPS on `agent.listen` (the same port; plain HTTP is not answered) |
| `cert_file` | Option<string> | `null` | Certificate chain (PEM), leaf first. Required when `enabled` |
| `key_file` | Option<string> | `null` | Private key (PEM: PKCS#8, PKCS#1 or SEC1). Must match the certificate. Required when `enabled` |
| `min_version` | string | `"1.2"` | `"1.2"` (TLS 1.2 and 1.3) or `"1.3"` (TLS 1.3 only). Any other value stops the startup |
| `require_client_auth` | bool | `false` | mTLS: every client must present a certificate signed by `ca_file` |
| `ca_file` | Option<string> | `null` | CA (PEM) that signs the client certificates. Required with `require_client_auth` |

Behaviour (`src/tls.rs`, `src/server.rs`, since 2026-12-23):

- **Fail-closed.** If `enabled` and the certificate or key cannot be read, do not parse,
  do not match each other, or `min_version` is invalid, the server does not start
  (`Failed to load TLS configuration`). There is no fallback to plain HTTP.
- `SIGHUP` reads the files again, to put a renewed certificate in place without a restart. If they
  do not load, the certificate in use stays.
- ALPN offers `h2` and `http/1.1`; with mTLS too. 0-RTT (early data) is disabled.
- A client has 10 s to complete the handshake and 30 s to send the headers of an
  HTTP/1.1 request; the accept loop is never blocked by a slow client.
- mTLS authenticates the TLS connection only: the API still asks for a Bearer token
  (`auth`), so a client certificate does not give a role.
- `/health` is served over HTTPS too: a health check of the container must use
  `https://` (and trust the CA) once TLS is on.

```bash
# Self-signed example for a lab (use your own CA in production)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 \
  -keyout server.key -out server.pem -subj "/CN=netwatch.lab" \
  -addext "subjectAltName=DNS:netwatch.lab,IP:192.0.2.10"
curl --cacert server.pem https://netwatch.lab:8080/health
```

### SSRF Protection Configuration

```yaml
ssrf:
  enabled: true
  allow_private_ips: false
  allow_loopback: false
  allow_link_local: false
  allow_multicast: false
  allow_broadcast: false
  allowed_cidrs: []
  allowed_hostnames: []
  blocked_cidrs: []
  max_redirects: 10
  dns_timeout_ms: 5000
  validate_dns_rebinding: true
  allowed_ports: []
  blocked_ports: []
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `true` | Enable SSRF protection |
| `allow_private_ips` | bool | `false` | Allow private IP ranges (RFC 1918) |
| `allow_loopback` | bool | `false` | Allow loopback addresses (127.0.0.0/8, ::1) |
| `allow_link_local` | bool | `false` | Allow link-local addresses (169.254.0.0/16, fe80::/10) |
| `allow_multicast` | bool | `false` | Allow multicast addresses |
| `allow_broadcast` | bool | `false` | Allow broadcast addresses |
| `allowed_cidrs` | Vec<string> | `[]` | Additional allowed ranges, IPv4 or IPv6 CIDRs (a bare address is one host) |
| `allowed_hostnames` | Vec<string> | `[]` | Additional allowed hostnames (exact match or suffix match with .) |
| `blocked_cidrs` | Vec<string> | `[]` | Blocked ranges, IPv4 or IPv6 (takes precedence over allowed) |
| `max_redirects` | u32 | `10` | Maximum number of redirects an HTTP check follows (each hop is validated again) |
| `dns_timeout_ms` | u64 | `5000` | Timeout for DNS resolution |
| `validate_dns_rebinding` | bool | `true` | No effect, kept for compatibility: probes connect to the addresses they validated and never resolve the name again, so rebinding between check and connection cannot happen |
| `allowed_ports` | Vec<u16> | `[]` | Allowed ports (empty = all ports allowed) |
| `blocked_ports` | Vec<u16> | `[]` | Blocked ports (takes precedence over allowed) |

What is blocked unless allowed (since 2026-12-23 also for the IPv6 forms):

- loopback `127.0.0.0/8`, `::1` and the unspecified addresses `0.0.0.0/8` and `::`,
  which reach the local host (`allow_loopback`);
- private `10/8`, `172.16/12`, `192.168/16` and IPv6 unique-local `fc00::/7` and
  site-local `fec0::/10` (`allow_private_ips`);
- link-local `169.254/16`, `fe80::/10` (`allow_link_local`), multicast and broadcast;
- the cloud metadata addresses, always (even with `allow_private_ips`): `169.254.169.254` and
  those of the IPv6 networks of AWS (`fd00:ec2::254`) and Google Cloud (`fd20:ce::254`).

An IPv4-mapped IPv6 address (`::ffff:127.0.0.1`) is judged as the IPv4 address it
carries. One that a network translates or tunnels to an IPv4 address needs both to be allowed:
NAT64 (`64:ff9b::/96`), 6to4 (`2002::/16`) and `::a.b.c.d`. The prefix where each network puts
its own NAT64 (`64:ff9b:1::/48`) counts as private.

### Rate Limiting Configuration

```yaml
rate_limit:
  enabled: true
  max_requests: 100
  window_seconds: 60
  key_type: "ip"
  excluded_paths:
    - "/health"
    - "/metrics"
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | bool | `true` | Enable rate limiting |
| `max_requests` | u32 | `100` | Maximum requests per window |
| `window_seconds` | u64 | `60` | Time window in seconds |
| `key_type` | string | `"ip"` | `"ip"`: one bucket per client address. `"user"` / `"token"`: one bucket per authenticated user (requests without a user fall back to the client address) |
| `excluded_paths` | Vec<string> | `["/health", "/metrics"]` | Path prefixes that are never limited; `[]` for none (until 2026-12-25, so was leaving it out) |
| `trusted_proxies` | Vec<string> | `[]` | CIDRs (or addresses) of reverse proxies whose `X-Forwarded-For` is believed |

The client address is the TCP peer of the connection. `X-Forwarded-For` is used only
when the peer is in `trusted_proxies`: the client is then the right-most address of the
header that is not itself a trusted proxy (entries a client adds on its own are on the
left and are skipped). An address can come with its port (`203.0.113.7:50000`). An entry that is not an
address (`unknown`) ends the search, because the client may have written what is on its left: the client
is then the proxy itself. Until 2026-12-23 the limiter keyed on `X-Forwarded-For` /
`X-Real-IP` from anyone, so a client could choose a new bucket on every request, and
every client without those headers shared one bucket. `max_requests: 0`,
`window_seconds: 0`, an unknown `key_type` or an invalid CIDR stop the startup.

List the addresses of the proxies and nothing else: whoever connects from one of them says who it is, so
no client may have one of those addresses, and each proxy has to add to the header the address of its
own client (in nginx, `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`).

Requests without a valid token are counted apart, by client address (in IPv6, by its /64 network) and
with the same limit, also on the excluded paths: whoever insists gets a `429`, and does not fill the log.
Up to 100,000 clients with a token, and as many without one, are told apart at once; the next ones share a
count until there is room. With `key_type: ip`, whoever has a token and a whole IPv6 network has a count for
each of its addresses: with `user`, each token has one.

Behind a reverse proxy on the same host:

```yaml
rate_limit:
  trusted_proxies: ["127.0.0.1/32", "::1/128"]
```

## Environment Variable Overrides

The following environment variables override configuration file values:

| Variable | Config Path | Description |
|----------|-------------|-------------|
| `NETWATCH_STORAGE_PATH` | `storage.path` | SQLite database path |
| `NETWATCH_LOG_LEVEL` | `logging.level` | Log level |
| `NETWATCH_LISTEN` | `agent.listen` | HTTP bind address |
| `NETWATCH_GRAFANA_URL` | `observability.grafana.url` | Grafana URL for the browser |
| `NETWATCH_GRAFANA_INTERNAL_URL` | `observability.grafana.internal_url` | Grafana URL for health probes |
| `NETWATCH_PROMETHEUS_URL` | `observability.prometheus.url` | Prometheus URL for the browser |
| `NETWATCH_PROMETHEUS_INTERNAL_URL` | `observability.prometheus.internal_url` | Prometheus URL for health probes |
| `TELEGRAM_API_BASE_URL` | `telegram.api_base_url` | Bot API base URL (when not empty) |

`NETWATCH_UPSTREAM_TOKEN` (the token of a multi-site agent), `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `TELEGRAM_ALLOWED_USER_IDS` and `ANTHROPIC_API_KEY` (the model of the [assistant](#assistant-assistant-since-2026-12-25)) have no YAML counterpart: they are only read from the environment or `.env`.

These are applied after YAML parsing, so they take precedence over file values. Without `--config` they apply on top of the built-in defaults (until 2026-12-22 they were ignored in that case).

## Configuration Loading

The application loads configuration in this order:

1. Parse CLI arguments (`--config` flag)
2. If `--config` provided, load that file
3. Otherwise use `Config::default()` (no YAML is looked up)
4. Apply environment variable overrides (in both cases)
5. Validate and use

On `SIGHUP` it does the same again, and takes `logging`, `auth`, `rate_limit` and the certificate
of `tls` from the result. The other sections need a restart, and on Windows, which has no such
signal, all of them. If anything in the file is wrong,
nothing changes. Details, and what to expect in systemd and Docker:
[OPERATIONS.md](OPERATIONS.md#changing-the-configuration-without-a-restart).

## Creating a Custom Configuration

1. Copy the example:
   ```bash
   cp config.example.yaml config.yaml
   ```

2. Edit `config.yaml` with your settings

3. Run with custom config:
   ```bash
   ./target/release/netwatch --config config.yaml
   ```

   With Docker Compose, mount it instead of the example:
   ```bash
   NETWATCH_CONFIG_FILE=./config.yaml docker compose --profile core up -d
   ```

## Docker Configuration

In Docker Compose, the config is mounted as a volume:

```yaml
volumes:
  - ${NETWATCH_CONFIG_FILE:-./config.example.yaml}:/data/netwatch.yaml:ro
```

The container uses `CMD ["--config", "/data/netwatch.yaml"]` to load it.

### Docker Environment Variables

```yaml
environment:
  - NETWATCH_STORAGE_PATH=/data/netwatch.sqlite
  - NETWATCH_LOG_LEVEL=${NETWATCH_LOG_LEVEL:-info}
  - NETWATCH_LISTEN=0.0.0.0:8080
```

## Common Configuration Patterns

Both files are complete. They take the API token from `NETWATCH_ADMIN_TOKEN`, which has to be set, in the
environment or in `.env` ([AUTH.md](AUTH.md)): without it Netwatch does not start.

### Minimal Production Config

```yaml
agent:
  name: "netwatch-prod"
  listen: "127.0.0.1:8080"

storage:
  path: "/data/netwatch.sqlite"

metrics:
  enabled: true

api:
  enabled: true

logging:
  level: "warn"

discovery:
  enabled: true
  interval: 300

health:
  interval: 60

snmp:
  enabled: false
  interval: 60

scheduler:
  concurrency: 20
  consecutive_failures_threshold: 3
  consecutive_successes_threshold: 1
  check_results_retention_days: 30
  events_retention_days: 90
  incidents_retention_days: 90
  inventory_retention_days: 30
  retention_prune_interval: 3600

capacity:
  enabled: true
  interval: 3600

anomaly:
  enabled: true
  interval: 300
  min_samples: 20
  lookback_window_seconds: 7200
  sensitivity: 1.5
  min_z_score: 3.5
  enable_spike_detection: true
  enable_drift_detection: true
  enable_pattern_break_detection: true
  anomaly_cooldown_seconds: 600
  min_absolute_change: 20.0

alert:
  enabled: true
  interval: 60
  rules:
    - id: "high_latency"
      name: "High Latency"
      enabled: true
      entity_type: "service"
      condition:
        type: "latency_threshold"
        threshold_ms: 1000
      severity: "warning"
      cooldown_seconds: 300

synthetic_checks:
  enabled: true
  interval: 60
  checks:
    - id: "api_health"
      name: "API Health Check"
      check_type: "https"
      target: "api.example.com/health"
      expected_status: 200
      timeout_ms: 5000
      enabled: true

telegram:                    # credentials: TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID env vars
  enabled: true
  forward_alertmanager: true   # forward Alertmanager webhook notifications
  timezone: "Europe/Madrid"
  reminder_minutes: 60
  daily_summary: "09:00"

telegram_bot:                # who may ask: TELEGRAM_ALLOWED_USER_IDS env var
  commands_enabled: true

auth:
  enabled: true
  tokens:
    "${NETWATCH_ADMIN_TOKEN}":
      username: "admin"
      role: "administrator"
      permissions: ["Read", "Write", "Configure", "Admin"]

tls:
  enabled: false

ssrf: {}          # the defaults: private and loopback targets are blocked

rate_limit: {}    # the defaults: 100 requests a minute for each client
```

### Development/Test Config

```yaml
agent:
  name: "netwatch-dev"
  listen: "127.0.0.1:8080"

storage:
  path: "./netwatch.sqlite"

metrics:
  enabled: true

api:
  enabled: true

logging:
  level: "debug"

discovery:
  enabled: false
  interval: 300

health:
  interval: 30

snmp:
  enabled: false
  interval: 60

scheduler:
  concurrency: 5

capacity:
  enabled: false
  interval: 3600

anomaly:
  enabled: false
  interval: 300

alert:
  enabled: false
  interval: 60
  rules: []

synthetic_checks:
  enabled: false
  interval: 60
  checks: []

telegram:
  enabled: false

telegram_bot:
  commands_enabled: false

auth:
  enabled: true
  tokens:
    "${NETWATCH_ADMIN_TOKEN}":
      username: "admin"
      role: "administrator"
      permissions: ["Read", "Write", "Configure", "Admin"]

tls:
  enabled: false

ssrf: {}          # the defaults: private and loopback targets are blocked

rate_limit: {}    # the defaults: 100 requests a minute for each client
```

## Validation

The configuration is validated at startup, and again on `SIGHUP`. If something in it is wrong (a field that is
missing, a value of another type or out of its limits, two sections that contradict each other), Netwatch says
what and does not start.

To know it before restarting it:

```bash
netwatch config validate --config config.yaml
```

It reads the file with the same `.env` and environment as the server, and also loads the certificates of `tls`
and `upstream`. It ends with 1 and the reason if the server would not start. It does not look at what depends
on the moment: whether the port is free, the database can be written, `tcpdump` is there or a target answers.

What is valid and yet not what somebody wants does not stop anything. `config validate` shows it as a
`warning:`, and the server writes it in its log when it starts: an option that does not exist, such as a
misspelled one, which is ignored; a log level that does not exist; Telegram turned on without its credentials;
an SLO whose alerts could never fire; the API turned off, and the web page with it.

Neither the errors nor the warnings quote the file, which may have secrets in it: they say which option, in which
line and what it should be.

## Troubleshooting

| Issue | Solution |
|-------|----------|
| "Could not read config" | Check file path and permissions |
| "Failed to parse YAML", "expected …" | What is in that line is not what it says that should be there. The lines are those of the file once its variables are expanded, which only differ if the value of one has several |
| "missing field" | Add the option, or check its spelling. The line is that of the section it is missing from |
| "there is no such option, and it is ignored" | Check its spelling and its indentation: the name is the whole path, such as `snmp.targets[0].tag` for `tags`. What does not look like the name of an option is shown as `…`, in case it is a token |
| Environment var not working | Ensure variable is exported before running |
| Database permission denied | Ensure `/data` is writable by container user |

## See Also

- [PROJECT_STRUCTURE.md](PROJECT_STRUCTURE.md) - Project architecture
- [API.md](API.md) - HTTP API reference
- [OPERATIONS.md](OPERATIONS.md) - Operational procedures
- [README.md](../README.md) - Quick start guide