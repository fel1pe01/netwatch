# Netwatch Operations Guide

This guide covers operational procedures for deploying, monitoring, and maintaining Netwatch.

## Table of Contents

1. [Deployment](#deployment)
2. [Running Locally](#running-locally)
3. [Running as a Service](#running-as-a-service)
4. [Docker Deployment](#docker-deployment)
5. [Configuration Management](#configuration-management)
6. [Monitoring Netwatch](#monitoring-netwatch)
7. [Log Analysis](#log-analysis)
8. [Database Management](#database-management)
9. [Troubleshooting](#troubleshooting)
10. [Backup and Recovery](#backup-and-recovery)
11. [Upgrading](#upgrading)
12. [Multi-site Deployment](#multi-site-deployment)
13. [Flow Records (NetFlow and IPFIX)](#flow-records-netflow-and-ipfix)
14. [Packet Captures](#packet-captures)

## Deployment

### Prerequisites

- Rust 1.100.1 (for building from source): the version of the CI, and the only one that is tested
- Docker 23+, or an older one with BuildKit, and Docker Compose 2.0+ (for containerized deployment)
- Linux, Windows 10 or later, or macOS. What each one cannot do, and what has been checked on it, is in
  [SETUP.md](SETUP.md#windows-y-macos). SQLite is inside the binary

### Building from Source

```bash
# Clone repository
git clone https://github.com/fel1pe01/netwatch
cd netwatch

# Build release binary
cargo build --release

# Binary location
./target/release/netwatch
```

### Docker Image

```bash
# Build image
docker build -t netwatch .

# Run container
docker run -d \
  --name netwatch \
  -p 8085:8080 \
  -e NETWATCH_LISTEN=0.0.0.0:8080 \
  -v $(pwd)/config.example.yaml:/data/netwatch.yaml:ro \
  -v netwatch-data:/data \
  netwatch
```

To build it for the other architecture, `docker buildx build --platform linux/arm64 .`: the compiler
runs on this one and cross-compiles, and only the packages of the image are installed emulated.

### Releases

They are [on GitHub](https://github.com/fel1pe01/netwatch/releases); the first one is 0.1.0, of 2026-12-27. A tag `vX.Y.Z` publishes them
([how](../CONTRIBUTING.md#releases)). Each one has the image `ghcr.io/fel1pe01/netwatch:X.Y.Z` for amd64 and
arm64, `SHA256SUMS` and the binaries:

| `netwatch-vX.Y.Z-…` | For |
|---|---|
| `linux-x86_64`, `linux-aarch64` | glibc 2.34 or later: Debian 12, Ubuntu 22.04 |
| `windows-x86_64.exe` | Windows 10 or later, with nothing else to install |
| `macos-aarch64`, `macos-x86_64` | Apple silicon and Intel |

The release workflow signs them. This checks that it did, for that tag (cosign 3 or later), so it is
worth as much as the rule of who may push a tag `v*` to this repository:

```bash
WORKFLOW=(--certificate-oidc-issuer https://token.actions.githubusercontent.com
  --certificate-identity https://github.com/fel1pe01/netwatch/.github/workflows/release.yml@refs/tags/vX.Y.Z)

cosign verify "${WORKFLOW[@]}" ghcr.io/fel1pe01/netwatch:X.Y.Z

cosign verify-blob "${WORKFLOW[@]}" --bundle SHA256SUMS.sigstore.json SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
```

A download does not keep that a file can be executed: on Linux and macOS, `chmod +x netwatch-vX.Y.Z-…` before
the first run.

That signature is not the one that Windows and macOS look for, which takes a paid certificate of
theirs: SmartScreen warns before the first run ("More info", "Run anyway"), and macOS refuses what a
browser downloaded until `xattr -d com.apple.quarantine netwatch-vX.Y.Z-macos-aarch64`. Check the
signature above before either.

What they are made of (SBOM, in SPDX) is in the image, for each architecture, and beside each binary
of Linux (`.spdx.json`). All the binaries have the list of their crates inside:

```bash
docker buildx imagetools inspect ghcr.io/fel1pe01/netwatch:X.Y.Z \
  --format '{{ json (index .SBOM "linux/amd64").SPDX }}'
cargo audit bin netwatch-vX.Y.Z-linux-x86_64    # those with known vulnerabilities
```

Since 0.1.1 the texts of their licences are inside too, so they go with every copy: `netwatch licenses` shows
them. In the image they are also in `/usr/share/doc/netwatch/`.

## Running Locally

### Quick Start

```bash
# Build
cargo build --release

# Create config
cp config.example.yaml config.yaml
# Edit config.yaml as needed

# Create an API token: without one, every /api/v1/* call answers 401 (AUTH.md)
./scripts/api_token.py create admin --role administrator

# Run server
./target/release/netwatch --config config.yaml

# Test CLI
./target/release/netwatch monitor ping 1.2.3.4
./target/release/netwatch discover local
```

### With Custom Config

```bash
# Using custom config file
./target/release/netwatch --config /path/to/custom.yaml

# Using environment variables
NETWATCH_STORAGE_PATH=/tmp/netwatch.sqlite \
NETWATCH_LOG_LEVEL=debug \
./target/release/netwatch
```

### Verify Installation

```bash
# Health check
curl http://localhost:8080/health
# {"status":"ok"}

# Metrics
curl http://localhost:8080/metrics

# API test, with the token of the quick start (AUTH.md)
curl -X POST http://localhost:8080/api/v1/monitor/ping \
  -H "Authorization: Bearer $(grep '^NETWATCH_ADMIN_TOKEN=' .env | cut -d= -f2-)" \
  -H "Content-Type: application/json" \
  -d '{"target":"1.2.3.4"}'
```

## Running as a Service

In the three systems: the program where the service cannot change it, and a directory that nobody else can
read with `config.yaml`, `.env` and the database, because the second has the tokens and the third says who
is on the network. Relative paths of the configuration start in that directory.

### Linux (systemd)

```bash
sudo useradd --system --home-dir /var/lib/netwatch --shell /usr/sbin/nologin netwatch
sudo install -m 755 target/release/netwatch /usr/local/bin/netwatch
sudo install -d -o netwatch -g netwatch -m 700 /var/lib/netwatch
sudo install -o netwatch -g netwatch -m 600 config.yaml .env /var/lib/netwatch/
```

```ini
# /etc/systemd/system/netwatch.service
[Unit]
Description=Netwatch
# Otherwise every check fails while the computer starts. In one without a clock of its own (a
# Raspberry Pi), also: systemctl enable systemd-time-wait-sync
Wants=network-online.target time-sync.target
After=network-online.target time-sync.target

[Service]
User=netwatch
WorkingDirectory=/var/lib/netwatch
ExecStart=/usr/local/bin/netwatch --config config.yaml
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
# For ping, and for tcpdump if you want captures
AmbientCapabilities=CAP_NET_RAW
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/netwatch
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
```

`sudo systemctl enable --now netwatch` starts it, now and with the computer. The log is in
`journalctl -u netwatch`.

### macOS (launchd)

Not verified: nobody has run Netwatch on a Mac yet. The account is better one of its own, without
administrator rights: yours reads everything you have. Here it is `netwatch`, a standard user made in System
Settings → Users & Groups.

```bash
sudo mkdir -p /usr/local/bin
sudo install -o root -g wheel -m 755 target/release/netwatch /usr/local/bin/netwatch
sudo install -d -o netwatch -g staff -m 700 /usr/local/var/netwatch
sudo install -o netwatch -g staff -m 600 config.yaml .env /usr/local/var/netwatch/
sudo install -o root -g wheel -m 644 netwatch.plist /Library/LaunchDaemons/netwatch.plist
```

With this `netwatch.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>netwatch</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/netwatch</string><string>--config</string><string>config.yaml</string>
  </array>
  <key>WorkingDirectory</key><string>/usr/local/var/netwatch</string>
  <key>UserName</key><string>netwatch</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>EnvironmentVariables</key><dict><key>NO_COLOR</key><string>1</string></dict>
  <key>StandardOutPath</key><string>/usr/local/var/netwatch/netwatch.log</string>
  <key>StandardErrorPath</key><string>/usr/local/var/netwatch/netwatch.log</string>
</dict>
</plist>
```

```bash
sudo launchctl bootstrap system /Library/LaunchDaemons/netwatch.plist   # start it, now and with the computer
sudo launchctl kill HUP system/netwatch                                 # read the configuration again
sudo launchctl bootout system/netwatch                                  # stop it
```

### Windows (Task Scheduler)

In PowerShell, as administrator, from the folder with `netwatch.exe`, `config.yaml` and `.env`. In
`config.yaml`, `storage.path` has to be `"data/netwatch.sqlite"`: it is the only folder where the service
can write.

```powershell
$program = "$env:ProgramFiles\netwatch"; $service = "$env:ProgramData\netwatch"
New-Item -ItemType Directory $program, $service, "$service\data" -ErrorAction Stop | Out-Null

# Local Service: an account with few privileges and no password. Its name depends on the language of
# Windows, and its number does not. The administrators and the system can do everything
$account = '*S-1-5-19'
icacls $service /inheritance:r /grant "${account}:(OI)(CI)RX" '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F'
icacls "$service\data" /grant "${account}:(OI)(CI)M"
Copy-Item netwatch.exe $program
Copy-Item config.yaml, .env $service

$task = @{
  Action    = New-ScheduledTaskAction -Execute cmd.exe -WorkingDirectory $service `
                -Argument "/c `"`"$program\netwatch.exe`" --config config.yaml >> data\netwatch.log 2>&1`""
  Trigger   = New-ScheduledTaskTrigger -AtStartup
  Principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-19' -LogonType ServiceAccount
  Settings  = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 `
                -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
}
Register-ScheduledTask -TaskName Netwatch @task
Start-ScheduledTask -TaskName Netwatch
```

- Other services of Windows run as Local Service, and could read the `.env` too. To keep it from them, use a
  local account without administrator rights that is only for Netwatch.
- `Stop-ScheduledTask -TaskName Netwatch` ends it at once, without letting it finish: the database holds, and
  the checks of that moment are lost. When the computer shuts down, Windows asks it to end, and it does so in
  order.
- After a change in `config.yaml` or `.env`, stop it and start it: Windows has no `SIGHUP`.
- `netwatch.log` grows for ever: with `logging.level: warn` much less. Delete it while Netwatch is stopped.
- To get to it from another computer, or to receive traps and flow records, open the port:
  `New-NetFirewallRule -DisplayName 'Netwatch flows' -Direction Inbound -Protocol UDP -LocalPort 2055 -Action Allow`.

## Docker Deployment

A container sees its own network, not that of the computer: with Docker Desktop, on Windows and on macOS,
that of a virtual machine. To watch one of them, run the binary on it.

### Docker Compose Profiles

The compose.yaml defines four profiles:

| Profile | Services | Use Case |
|---------|----------|----------|
| `core` | netwatch | Minimal monitoring |
| `observability` | prometheus, grafana, alertmanager | Metrics, dashboards and alerts |
| `messaging` | kafka, kafka-ui | Event streaming |
| `full` | All services | Complete stack |

Every service has a profile: without one, Compose starts nothing ("no service selected"). A command that names a
service, like `docker compose restart netwatch`, does not need it.

### Starting the Stack

```bash
# Core only
docker compose --profile core up -d

# With Prometheus, Grafana and Alertmanager
docker compose --profile core --profile observability up -d

# Complete stack
docker compose --profile full up -d

# Your config.yaml instead of the example (tokens: AUTH.md#docker-compose)
NETWATCH_CONFIG_FILE=./config.yaml docker compose --profile full up -d
```

If there is no image of netwatch on the computer, Compose downloads that of the latest release, and only builds one
if it cannot. To start what is in this copy of the code, `docker compose build netwatch` first.

### Port Mapping

| Service | Internal Port | Host Port (default) | Description |
|---------|--------------|---------------------|-------------|
| Netwatch | 8080 | 8085 | HTTP API & metrics |
| Prometheus | 9090 | 9090 | Metrics UI |
| Grafana | 3000 | 3000 | Dashboards |
| Alertmanager | 9093 | 9093, only from this machine | Alert UI |
| Kafka | 9092 | 9092 | Message broker |
| Kafka UI | 8080 | 8081 | Kafka UI |

### Customizing Ports

```bash
# Override via environment
NETWATCH_PORT=9080 \
PROMETHEUS_PORT=9091 \
GRAFANA_PORT=3001 \
docker compose --profile core --profile observability up -d
```

### Persistent Data

| Volume | Purpose |
|--------|---------|
| `netwatch-data` | SQLite database, config |
| `prometheus-data` | Metrics storage |
| `grafana-data` | Dashboards, settings |
| `alertmanager-data` | Alert state |
| `kafka-data` | Message logs |

## Configuration Management

### Configuration Files

| File | Purpose | Versioned |
|------|---------|-----------|
| `config.example.yaml` | Full example with all options | Yes |
| `config.yaml` | Yours, a copy of the example | No (gitignored) |

### Environment Variables

| Variable | Config Path | Description |
|----------|-------------|-------------|
| `NETWATCH_STORAGE_PATH` | `storage.path` | SQLite database path |
| `NETWATCH_LOG_LEVEL` | `logging.level` | Log level (trace/debug/info/warn/error) |
| `NETWATCH_LISTEN` | `agent.listen` | HTTP bind address |
| `TELEGRAM_API_BASE_URL` | `telegram.api_base_url` | Bot API base URL (self-hosted Bot API server), when not empty |
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `TELEGRAM_ALLOWED_USER_IDS` | none: they are only read from here | The bot, its chat and who may ask it ([TELEGRAM.md](TELEGRAM.md)) |
| `ANTHROPIC_API_KEY` | none: it is only read from here | The model that answers in the bot, with `assistant.enabled` |

### Secrets Management

**Never commit secrets to git.** Telegram credentials are not YAML fields at
all: netwatch reads them only from the environment (or `.env`). The YAML only
switches the feature on:

```yaml
# config.yaml
telegram:
  enabled: true
```

```bash
# Runtime
export TELEGRAM_BOT_TOKEN="123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11"
export TELEGRAM_CHAT_ID="-1001234567890"
export TELEGRAM_ALLOWED_USER_IDS="123456789"   # who may ask the bot
docker compose --profile core up -d
```

### Configuration Validation

Netwatch checks its configuration when it starts, and does not start if something in it is wrong. To know it
before stopping the one that runs:

```bash
netwatch config validate --config config.yaml
docker compose run --rm netwatch config validate --config /data/netwatch.yaml
```

It also warns of what would be ignored, such as a misspelled option. What it looks at and what it does not:
[CONFIGURATION.md](CONFIGURATION.md#validation).

### Changing the Configuration Without a Restart

Since 2026-12-23 (the signal ends an older Netwatch). On `SIGHUP`, Netwatch reads the file of
`--config` and the `.env` again:

```bash
pkill -HUP -x netwatch                               # run by hand
sudo systemctl reload netwatch                       # a service of systemd
sudo launchctl kill HUP system/netwatch              # one of launchd (macOS)
docker compose --profile core kill -s HUP netwatch   # Compose, with the limits below
```

Windows has no such signal: there every change needs a restart.

| Section | What happens |
|---------|--------------|
| `logging` | The level changes at once |
| `auth` | Only the tokens of the file are valid from the next request on: a rotated or revoked one gets `401` |
| `rate_limit` | The new limits apply, and count what each client already has in its window |
| `tls` | The certificate, its key and the CA are read again, even if their names are the same. Connections that are open keep the old one. `tls.enabled` itself needs a restart |
| all others | They need a restart, because checks, receivers and stores are set up at the start |

The log says what is in force and what waits for a restart:

```text
WARN netwatch::reload: Configuration read again, in force: logging, auth
WARN netwatch::reload: Changed in the configuration, but netwatch has to restart to take it: scheduler
```

It is all or nothing. The whole file is checked first, as at the start; if there is anything wrong
in it, or the certificate does not load, nothing changes and the log says why:

```text
ERROR netwatch::reload: The configuration stays as it was: rate_limit.max_requests must be greater than 0
```

`netwatch_config_reloads_total{result}` counts both cases, `ok` and `error`.

**Variables.** A value of `.env` is read again; one that Netwatch got in its environment cannot
change while it runs, and wins over `.env`. That is the case of `EnvironmentFile=` in systemd and
of `environment:` in Compose. To rotate tokens with a reload under systemd, keep them in a `.env`
in the working directory, next to `config.yaml`, as in [this unit](#linux-systemd).

Variables that are not in the file (`NETWATCH_LISTEN`, `NETWATCH_STORAGE_PATH`, the ones of
Telegram, Grafana and Prometheus, and `NETWATCH_UPSTREAM_TOKEN`) need a restart, and the log does
not name them. So does a value of `.env` that is written with another one of the same file
(`A=${B}`): after a reload it still has the old `B`.

**In Compose** the tokens are variables of the container, so rotating one means
`docker compose --profile core up -d netwatch`. `NETWATCH_LOG_LEVEL` is always set there and wins
over `logging.level`. And the configuration is mounted as a single file: if your editor replaces
the file instead of writing in it, the container keeps seeing the old one until it is recreated.

**Renewed certificates** need the signal too. With certbot, for example:
`--deploy-hook "systemctl reload netwatch"`.

**Closing the terminal** also sends `SIGHUP`, and still ends the Netwatch that was started in it,
in order as with `Ctrl+C`. Start it with `nohup` or as a service if it has to go on.

## Monitoring Netwatch

### Health Checks

```bash
# Liveness probe
curl http://localhost:8080/health
# {"status":"ok"}

# With Docker
docker exec netwatch wget -qO- http://localhost:8080/health
```

It answers `503` when the database has taken nothing for two minutes, because the disk is full, its
permissions have changed or another program holds it. Every check waits then, and no incident can be
opened, so Netwatch tells it in another way: in the chat of Telegram, when it begins and when it ends,
in the summary of the bot and in the log (`Nothing can be stored since`). An agent of a multi-site
deployment stops giving signs of life, and its central opens the incident. What was already measured is
stored when the database is back.

Use that `503` to know, not to restart: a restart frees no disk, and loses the results that wait in
memory. Docker and Compose only mark the container as unhealthy; in Kubernetes, use `/health` for the
readiness probe and a TCP one for liveness.

### Metrics Endpoint

```bash
# Prometheus metrics
curl http://localhost:8080/metrics

# Key metrics to monitor
curl -s http://localhost:8080/metrics | grep -E \
  'netwatch_health_checks_total|netwatch_uptime_seconds|netwatch_scheduler_jobs_total'
```

### Key Metrics

| Metric | Type | Description | Alert Threshold |
|--------|------|-------------|-----------------|
| `up{job="netwatch"}` | gauge | Service up (1) or down (0) | `== 0` for 1m |
| `netwatch_uptime_seconds` | gauge | Uptime in seconds | N/A |
| `netwatch_config_reloads_total` | counter | Times the configuration was read again on `SIGHUP`, by `result` (`ok`, `error`) | `error` > 0 |
| `netwatch_health_checks_total` | counter | Checks of the server, by protocol: those of the configuration (since 2026-12-31), the gateways, the SNMP polls and the self-check. The ones asked for with `POST /api/v1/monitor/*` do not count (they did until that day: any viewer could raise the failure rate) | N/A |
| `netwatch_health_check_failures_total` | counter | Failed checks by protocol | Rate > 0.1 |
| `netwatch_health_check_latency_seconds` | histogram | Check latency | p95 > 1s |
| `netwatch_scheduler_jobs_total` | counter | Jobs started, by job name (see the note below) | N/A |
| `netwatch_scheduler_errors_total` | counter | Job errors, by job name | Rate > 0. A job that fails `scheduler.consecutive_failures_threshold` times in a row also opens an incident (`Job failing: <job>`) |
| `netwatch_scheduler_skipped_total` | counter | Ticks skipped because the job's previous run was still going, by job name | More than 5 in 30 minutes or, of the jobs with a long interval, one round in six in 6 hours (rule `NetwatchRoundsSkipped`): raise `scheduler.concurrency` |
| `netwatch_synthetic_checks_total` | counter | Synthetic checks by `protocol` and `result` | N/A |
| `netwatch_synthetic_check_total_duration_seconds` | histogram | Synthetic check duration by `protocol` (successful checks) | N/A |
| `netwatch_synthetic_check_phase_duration_seconds` | histogram | Measured phases of `http`/`https`/`tcp`/`tls`/`dns` checks by `protocol` and `phase` (`dns`, `connect`, `tls`, `ttfb`), summed over redirects; a phase that did not happen is not observed | N/A |

The scheduler counters label the job name `job`. The scrape also sets `job` (to
`netwatch`), so Prometheus stores netwatch's label as `exported_job`: group with
`by (exported_job)`, since `by (job)` yields a single `netwatch` series.

Gauges refreshed every 30 s from the database (fixed enumeration labels only, so cardinality is bounded; no entity, host or target labels):

| Metric | Labels | Description | Used by |
|--------|--------|-------------|---------|
| `netwatch_incidents` | `state` | Incidents that are kept, by lifecycle state | Operations dashboard |
| `netwatch_incidents_open` | `severity` | Open + acknowledged incidents | `NetwatchOpenIncidents`, `NetwatchCriticalIncident` |
| `netwatch_silences_active` | - | Maintenance silences active now (recurring windows evaluated at refresh time) | Operations dashboard |
| `netwatch_silences_stale` | - | One-off silences active for more than 3 days | `NetwatchStaleSilence` |
| `netwatch_monitored_checks` | `state` (`up`/`down`) | Entity/protocol pairs checked in the last hour, by latest result | Operations dashboard |
| `netwatch_snmp_targets` | `state` (`up`/`down`/`unknown`) | SNMP targets by last poll outcome | `NetwatchSnmpTargetDown` |
| `netwatch_snmp_interfaces` | `oper_status` (`up`/`down`/`other`) | Interfaces reported by SNMP targets | Operations dashboard |
| `netwatch_slo_objectives` | `status` (`ok`/`slow_burn`/`fast_burn`/`no_data`) | `slo.objectives` by burn status | `NetwatchSloFastBurn`, `NetwatchSloNoData` |
| `netwatch_inventory_differences` | `kind` (`missing`/`different`/`unexpected`) | Differences with the expected inventory, also the ones not announced yet | - |
| `netwatch_collector_agents` | `status` (`online`/`stale`) | Agents registered with this collector (multi-site) | `NetwatchAgentStale` |

SNMP polls also count in `netwatch_health_checks_total{protocol="snmp"}` and the latency histogram. The trap receiver counts notifications in `netwatch_snmp_traps_total{result}`: `accepted`, or why they were refused ([list](CONFIGURATION.md#snmp-traps-and-informs-snmptraps-since-2026-12-23)). Per-interface traffic is deliberately not a metric: use `GET /api/v1/snmp/interfaces`. Multi-site counters: see [Multi-site Deployment](#multi-site-deployment). Flow records: see [Flow Records](#flow-records-netflow-and-ipfix). Captures: see [Packet Captures](#packet-captures).

### Grafana dashboards

Provisioned from `grafana/dashboards/` (folder "Netwatch"):

| Dashboard (uid) | Content |
|-----------------|---------|
| Netwatch Overview (`netwatch-overview`) | Service status, uptime, check rate/failure rate, latency percentiles by protocol, active alerts |
| Netwatch Operations (`netwatch-operations`) | Open/critical incidents, silences, monitored checks up/down, SLO burn status, SNMP targets and interfaces, synthetic check durations (total and per phase), scheduler runs and errors |

`cargo test --test observability_assets_tests` fails if a dashboard panel or an alert rule references a `netwatch_*` metric that the binary does not export, or if a panel does not say of what is up that it is up. `scripts/compose_smoke.sh` loads both into a real Grafana and a real Prometheus.

### Prometheus Integration

```yaml
# prometheus.yml
scrape_configs:
  - job_name: 'netwatch'
    static_configs:
      - targets: ['netwatch:8080']
    metrics_path: '/metrics'
    scrape_interval: 10s
```

### Grafana Dashboards

Access Grafana at `http://localhost:3000` (default: admin/admin)

Pre-provisioned dashboard: **Netwatch Overview**

Panels:
- **Netwatch Status**: `up{job="netwatch"}` (green=up, red=down)
- **Uptime**: `netwatch_uptime_seconds`
- **Health Check Rate**: `sum(rate(netwatch_health_checks_total[5m]))`
- **Failure Rate**: `rate(failures)/rate(total)`
- **Latency Percentiles**: p50/p95/p99 by protocol
- **Rate by Protocol**: Total and failures per protocol
- **Active Alerts**: how many alerts of the rules of Prometheus are firing, «OK» if there are none
- **Scheduler Jobs**: `netwatch_scheduler_jobs_total`

### Alertmanager

Access Alertmanager at `http://localhost:9093`, from the machine that runs it: it asks for no password,
and whoever reaches it can silence every alert, make up one, or have the bot write in the chat. From
another machine use a tunnel (`ssh -L 9093:localhost:9093 HOST`), or open it with `ALERTMANAGER_BIND=0.0.0.0`
in `.env` if the network is to be trusted. Prometheus reaches it through the network of Compose.

Default routes:
- **Critical**: Immediate, repeat 1h
- **Warning**: 30s wait, repeat 4h
- **Info**: 24h repeat

**That Netwatch is down** is the one thing it cannot tell. In Docker Compose, Alertmanager sends it to
Telegram on its own: a message when Prometheus has gone a minute without an answer, again every 4 hours,
and another when it is back. It takes `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` from `.env`, and the
second has to be the number of the chat, not its name. `NETWATCH_DOWN_TELEGRAM=false` turns it off, for
example if you do not want Telegram at all but the `.env` has the credentials. `alertmanager/start.sh`
decides it when the container starts, and says in its log why not:

```bash
docker compose --profile observability up -d alertmanager     # after a change in .env
docker compose logs alertmanager | grep Telegram
```

The text and the route are the lines with `#telegram#` in `alertmanager/alertmanager.yml`. If the computer
that runs all of this stops, nobody tells: for that, let another Netwatch in another place watch it, as the
central of a [multi-site deployment](#multi-site-deployment) does with its agents.

Webhook receiver: `http://netwatch:8080/api/v1/alerts/webhook`. Like every
`/api/v1/*` path it needs a token when `auth.enabled: true`, that of an `operator`. One command
creates it and both containers take it from `.env` ([how](AUTH.md#el-token-de-alertmanager)). Otherwise
Alertmanager gets `401` and nothing arrives; on a trusted network, the path can also go to
`auth.public_paths`.

Kafka is not scraped: neither the broker nor kafka-ui exposes Prometheus
metrics; that needs a JMX exporter, which is not part of the stack.

## Log Analysis

### Log Format

Plain text on the standard output, one line per message: time (UTC), level, module and text.
Some messages end with their data as `key=value`. There is no JSON format.

```text
2026-12-23T17:15:20.985335Z  INFO netwatch: Running retention pruning...
2026-12-23T17:15:21.056427Z  INFO netwatch: Topology changed: +8 -0 ~0 nodes, +7 -0 edges
2026-12-23T17:15:42.835303Z  INFO netwatch: Shutdown signal received; shutting down gracefully...
```

In Compose, Docker keeps the last 50 MB of each container (`x-logging` in `compose.yaml`).

### Log Levels

| Level | Use Case |
|-------|----------|
| `trace` | Detailed SQL, internal state |
| `debug` | SQL queries, scheduler ticks |
| `info` | Job starts, check results (default) |
| `warn` | Retries, degraded performance |
| `error` | Failed checks, persistence errors |

What the SNMP library says about the notifications it refuses (`async_snmp` lines) is limited to
20 lines per minute, because anybody who reaches the port can send them. With `debug` or `trace`
its details are not limited.

### Viewing Logs

```bash
# Local
./target/release/netwatch --config config.yaml 2>&1 | tee netwatch.log

# Docker
docker logs -f netwatch

# With timestamps
docker logs -f -t netwatch

# Filter errors
docker logs netwatch 2>&1 | grep ERROR
```

## Database Management

### SQLite Database

Location: Configured via `storage.path` (default: `netwatch.sqlite`)

### Schema

Run migrations automatically at startup:
```bash
# migrations/*.sql are embedded in the binary at build time (sqlx::migrate!)
# and applied automatically on startup, whatever the working directory
```

### Manual Queries

```bash
# Connect
sqlite3 /data/netwatch.sqlite

# Common queries
.tables
.schema devices
SELECT * FROM devices LIMIT 10;
SELECT observed_at, entity_id, protocol, success, latency_ms, error FROM check_results ORDER BY observed_at DESC LIMIT 20;
SELECT * FROM incidents WHERE state = 'open';
```

### Vacuum and Maintenance

```bash
# Vacuum (reclaim space)
sqlite3 /data/netwatch.sqlite "VACUUM;"

# Analyze (update statistics)
sqlite3 /data/netwatch.sqlite "ANALYZE;"

# Check integrity
sqlite3 /data/netwatch.sqlite "PRAGMA integrity_check;"
```

### WAL Mode

The database uses WAL (Write-Ahead Logging) mode for better concurrency:
- `-wal` and `-shm` files created alongside database
- Do not delete these files while running

Writes do not wait for the disk (`synchronous = NORMAL`). If netwatch or its container is killed, nothing that
was stored is lost. After a power cut, or if the computer or its virtual machine (WSL, Docker Desktop) stops at
once, the database is whole but the last seconds may be missing: on Linux, usually less than a minute. Of that time:

- the chat may be told something again, or never told that it is over;
- a central no longer has what it had already confirmed to its agents, which do not send it again: some results,
  and the last change of a topology until the next one.

Before 0.2.1 each write waited for the disk, and on a hard drive the others gave up meanwhile with
`database is locked`.

## Troubleshooting

### Common Issues

#### Container Restart Loop

**Symptoms:** Container restarts repeatedly, `docker ps` shows `Restarting (1)`

**Causes:**
1. Config parse error - check logs: `docker logs netwatch`
2. Database permission - ensure `/data` is writable
3. Port conflict - check `NETWATCH_LISTEN` and port mapping

**Debug:**
```bash
docker logs netwatch --tail 50
```

#### Prometheus Target DOWN

**Symptoms:** Prometheus target shows `DOWN`, error: `lookup netwatch on 127.0.0.11:53: no such host`

**Causes:**
1. Netwatch container not running (check restart loop above)
2. Wrong target in prometheus.yml - should be `netwatch:8080`
3. Services not on same Docker network

**Fix:**
```yaml
# prometheus.yml - use service name and internal port
targets: ['netwatch:8080']
```

#### Grafana Shows "No Data"

**Symptoms:** Panels show "No data" or "N/A"

**Causes:**
1. Netwatch not running or metrics not exposed
2. Wrong Prometheus datasource URL
3. Time range too narrow
4. Metric names don't match

**Debug:**
```bash
# Check metrics endpoint
curl http://netwatch:8080/metrics | grep netwatch_

# Check Prometheus target
curl http://prometheus:9090/api/v1/targets
```

#### Metrics Not Appearing

**Symptoms:** Expected metrics missing from `/metrics`

**Causes:**
1. Feature not enabled in config (e.g., `discovery.enabled: false`), or `metrics.enabled: false`, and then all of `/metrics` is missing
2. No checks have run yet (scheduler interval not elapsed)
3. Metric registration failed (check startup logs)

#### Database Locked

**Symptoms:** `database is locked` errors

**Causes:**
1. Multiple processes accessing same SQLite file
2. WAL files not cleaned up
3. Long-running transaction
4. A disk that takes seconds to answer, usually a hard drive that other programs use too: the log says
   `slow statement` as well ([Database](#database))

**Fix:**
```bash
# Ensure single process
# Check for -wal/-shm files
ls -la /data/netwatch.sqlite*

# Restart to clear locks
docker restart netwatch
```

### Debug Mode

```bash
# Enable debug logging
NETWATCH_LOG_LEVEL=debug ./target/release/netwatch --config config.yaml

# Docker Compose
NETWATCH_LOG_LEVEL=debug docker compose --profile core up -d netwatch
```

In a Netwatch that is running, change `logging.level` and
[send it `SIGHUP`](#changing-the-configuration-without-a-restart).

## Backup and Recovery

### Scripted backup and restore (SQLite) — recommended

`scripts/backup.sh` makes a consistent online copy (safe while netwatch is running), verifies `PRAGMA integrity_check` and writes `netwatch-<UTC>.tar.gz` with the database plus a `MANIFEST.json` (sha256, applied migrations, row count per table). It does **not** include `config.yaml` or `.env` (they hold tokens).

```bash
./scripts/backup.sh --db netwatch.sqlite --out backups --keep 30   # prints the archive path
./scripts/restore.sh backups/netwatch-<UTC>.tar.gz --db netwatch.sqlite --force
```

`restore.sh` verifies sha256, integrity and row counts *before* touching the destination, refuses to overwrite without `--force`, and keeps the previous database as `<db>.pre-restore-<UTC>`. Stop netwatch before restoring.

They need Python 3 and bash, that of macOS included. On Windows, run them in Git Bash; there the copies, and
the database that is restored, can be read by whoever can read their folder, and nobody checks who can read
the passphrase: look at it with `icacls`.

`scripts/backup_restore_drill.sh` automates the drill (real schema from `migrations/`, backup under an active writer, restore, tamper rejection, retention); it runs in `scripts/check.sh` and in CI. With `NETWATCH_BIN=target/release/netwatch` it also runs the binary: netwatch writes check results, a silence is created through the API, the database is backed up hot, deleted and restored, and the API must serve both again. It prints the measured RTO. `check.sh` does this after the release build and CI in the e2e job.

**RPO and RTO (SQLite).** The RPO is the time between backups: the cron line below runs hourly (RPO ≤ 1 h); a daily `0 3 * * *` gives 24 h. Measured on 2026-12-22 (WSL2) with a 342 MB database of 1 000 001 check results: backup 17.7 s (94 MB archive), restore 9.8 s, netwatch up and serving the data 0.1 s later: **RTO ≈ 10 s**. The restore time grows with the database (sha256, `integrity_check` and row counts read all of it).

Cron example (hourly, 48 kept): `0 * * * * cd /opt/netwatch && ./scripts/backup.sh --db /data/netwatch.sqlite --out /backup/netwatch --keep 48`

### Stack backup and restore (Docker Compose)

`scripts/backup_stack.sh` backs up a running Compose stack into `backups/stack-<UTC>/` (`--out <dir>`, `--project <name>` or `COMPOSE_PROJECT_NAME`, `--keep N` to keep the N newest stack backups):

| File | Component | How |
|---|---|---|
| `netwatch-<UTC>.tar.gz` | netwatch SQLite | the database and its WAL are copied out of the `netwatch-data` volume with the container paused (`docker pause`, the time of the copy); that copy is what killing netwatch would leave, which SQLite recovers. `scripts/backup.sh` then makes the usual verified archive (sha256, `integrity_check`, rows per table) |
| `prometheus.tar.gz` | Prometheus TSDB | snapshot through the admin API (`--web.enable-admin-api`, on in `compose.yaml`), head included; Prometheus keeps running. The snapshot hard-links the persisted blocks and writes the head as a block, so it needs free space for the head only; it is deleted from the volume once copied |
| `grafana.tar.gz` | Grafana | `/var/lib/grafana` with the container paused: `grafana.db` (users, folders, preferences, dashboards made in the UI) and plugins. The provisioned dashboards come from `grafana/` |
| `alertmanager-silences.json` | Alertmanager | active and pending silences (API v2). The notification log is not kept: after a restore Alertmanager may repeat a notification |
| `MANIFEST.json` | — | sha256 and size of every file |

Kafka is not backed up: netwatch does not use it. `config.yaml`, `.env` and the provisioning files are not copied (secrets; the rest is in the repository). The helper container that reads and writes the volumes is `alpine:latest` (`HELPER_IMAGE` to change it).

`scripts/restore_stack.sh <dir> --force` checks every sha256 and the SQLite archive (`scripts/restore.sh`) before touching anything. Then, one component at a time, it stops the container, replaces the contents of its volume (keeping the owner of the volume), starts it, waits for `/health` and `/-/ready`, and recreates the silences that have not expired (with new ids). The stack must exist: after losing the volumes, `docker compose --profile full up -d` first, then restore.

```bash
./scripts/backup_stack.sh --keep 24                       # prints backups/stack-<UTC>
docker compose --profile full up -d                       # new host, or after down -v
./scripts/restore_stack.sh backups/stack-<UTC> --force
```

Cron (hourly, 24 kept): `0 * * * * cd /opt/netwatch && ./scripts/backup_stack.sh --keep 24`

**Drill.** `./scripts/compose_smoke.sh` runs it on an isolated copy of the stack (project `nwsmoke`): it writes data in the four components, runs `backup_stack.sh --keep 1` (an older backup must go), `down -v`, `up` (clean slate checked), `restore_stack.sh` into that clean stack, and checks that the silence (SQLite), the samples of the hour before the backup (Prometheus), the folder (Grafana) and the Alertmanager silence are back. Before that it kills Prometheus with `kill -9` and checks that its WAL kept the samples. The CI runs it (workflow `Stack`) in the pull requests that touch something of the stack, every week and before a release.

**RPO and RTO per component.** Measured on 2026-12-23 with `compose_smoke.sh` in three runs (WSL2, Docker Desktop, the small data of the drill; scrape interval 15 s). `backup_stack.sh` took 4.4 s.

| Component | RPO | RTO |
|---|---|---|
| netwatch SQLite | the interval between backups (hourly cron: ≤ 1 h). If netwatch is killed, none; after a power cut, the last seconds ([why](#wal-mode)) | whole stack: 9.2, 9.5 and 11.8 s (the last with a cargo build beside it) from the start of `restore_stack.sh` until every check passed. SQLite alone, 342 MB: 9.9 s (above) |
| Prometheus | after a crash, what the WAL holds: the newest sample kept was 14 and 16 s older than the `kill -9` (two runs), one scrape. After losing the volume, the interval between backups plus the age of the newest snapshot sample (21-23 s when the backup ended). A ≤ 15 min RPO for that case needs `backup_stack.sh` every 15 min, which pauses netwatch and Grafana for the copy each time | same restore |
| Grafana | the interval between backups; provisioned dashboards are never lost (they are in `grafana/`) | same restore |
| Alertmanager | the interval between backups (silences); the notification log is not kept | same restore |

The RTO grows with the data: the SQLite verification reads the whole database, and Prometheus and Grafana are extracted from their archives.

**Encryption (optional).** With `--passphrase-file <file>`, or `BACKUP_PASSPHRASE_FILE` in the environment, `backup.sh` writes `netwatch-<UTC>.tar.gz.gpg` and `backup_stack.sh` a single `stack-<UTC>.tar.gpg`; `restore.sh` and `restore_stack.sh` take the same option. It is GnuPG with AES-256, and the passphrase is the first line of the file, which nobody else may be able to read (`chmod 600`). Nothing is written unencrypted in the output directory; the copy being made is in `$TMPDIR` until the script ends. With another passphrase, or if the archive has changed or is not encrypted, nothing is restored.

```bash
(umask 077; openssl rand -base64 32 >/root/backup.pass)
./scripts/backup_stack.sh --keep 24 --passphrase-file /root/backup.pass
./scripts/restore_stack.sh backups/stack-<UTC>.tar.gpg --force --passphrase-file /root/backup.pass
```

Keep a copy of the passphrase away from the backups and from this host: without it they are useless. Without the scripts, `gpg --decrypt stack-<UTC>.tar.gpg | tar -xf -` opens one. It has to ask for the passphrase: `gpg` also opens, without a word, a file that is not encrypted, which anybody who can write there could leave in its place. The scripts refuse it.

### Recovery

Do not copy the database by hand: it is in WAL mode, so `netwatch.sqlite` alone can lack what was last
written, and a `netwatch.sqlite-wal` or `-shm` left beside a restored file belongs to the old one. The
scripts above take care of both.

Binary install: stop netwatch, restore, and start it again. Give `--db` the file of `storage.path`, and run
the script as the user netwatch runs as: only that user can read the restored file.

```bash
./scripts/restore.sh backups/netwatch-<UTC>.tar.gz --db /path/to/netwatch.sqlite --force
```

Docker Compose: the database is in the volume `netwatch-data`, not in a path of the host. Use
`backup_stack.sh` and `restore_stack.sh`, which stop or pause the containers themselves:

```bash
./scripts/restore_stack.sh backups/stack-<UTC> --force
```

### Point-in-Time Recovery

Not supported with SQLite (no WAL archiving). Use frequent backups.

## Upgrading

Make a backup first, and read what changes. From 0.2.0 that is [0.2.1](#021-hard-drives-and-the-first-minute). From
0.1.0 or 0.1.1, also [0.2.0](#020-old-incidents-tokens-and-indexes) and, with Compose, [Docker](#docker): the sections
with a date are for copies of the code older than 0.1.0.

### From Source

```bash
git pull origin main
cargo build --release
# Stop service, replace binary, restart
```

### Docker

First, with the stack still running, make a backup with `./scripts/backup_stack.sh`
([what it keeps](#stack-backup-and-restore-docker-compose)). A newer service may change its data when it starts, and
then the older one cannot read it. After 0.1.0, for example, Grafana goes from 11.1 to 13.4 and Prometheus from 2.53 to
3.17, whose data [only 2.55 or newer can read](https://prometheus.io/docs/prometheus/latest/migration/#tsdb-format-and-downgrade).

```bash
git pull origin main                  # compose.yaml has the versions of the other images
docker compose --profile full pull    # and that of netwatch is the latest release
docker compose --profile full up -d
```

To start what is in this copy of the code instead, `docker compose build --no-cache netwatch` before the last one.

The data of the Kafka of 0.1.0 needs one more step before the last command. That image, 3.7.0, wrote its identifier
wrong, as `Some(…)`, and the newer ones refuse it: the container restarts again and again, with `Invalid cluster.id`
in its log. This corrects it:

```bash
docker compose stop kafka
docker compose run --rm --entrypoint sed kafka -i 's/Some(\(.*\))/\1/' /var/lib/kafka/data/meta.properties
```

Netwatch does not use Kafka: without it, the profiles are `core` and `observability` instead of `full`.

### Database Migrations

Migrations run automatically on startup:
- Located in `migrations/`
- Applied in version order
- Idempotent (safe to re-run)

```bash
# Check migration status
sqlite3 /data/netwatch.sqlite "SELECT * FROM _sqlx_migrations;"
```

### Incidents of Failing Checks (2026-12-23)

Earlier versions discarded the event of a check that reached `consecutive_failures_threshold`
whenever the threshold was above 1, and the default is 3: a service, gateway or SNMP device that
stopped answering was stored as failed but opened no incident and sent no notification, unless an
alert rule covered it. After the upgrade every outage opens its incident, also the ones that are
already in progress: they are announced by the first failed check after the start. Expect the
notifications of whatever is down at that moment, and create a silence first for what should not
notify.

A router that goes down opens one incident, and what is behind it none: those alerts are held
back until it returns (`docs/API.md`, Incidents). To see what is waiting and why nothing was
notified:

```bash
sqlite3 -header -column "file:netwatch.sqlite?mode=ro" \
  "SELECT dedup_key, entity_id, deferred_at FROM deferred_alerts ORDER BY deferred_at;"
```

The log says the reason of each one at level `debug` (`Alert check_failed:web deferred:
gateway-10.9.0.1 is down`). If the link of the host itself goes down, its routes disappear with
it: the last default gateway stays in the topology, and is still checked, until there is another
default route or it has not been checked for an hour. Once another one takes its place, the
incident of the old one is resolved with the reason `gateway-10.9.0.1 is no longer the default
gateway`.

### Events of SNMP Notifications (2026-12-24)

The `snmp_trap` events no longer have the variables of the notification (`varbinds`), because
viewers read them and any variable can have a MAC address. The migration `20261224000006` takes
them out of the events that were already stored or waiting to be sent to the central. The
notifications themselves (`GET /api/v1/snmp/traps`) keep them, for operators and for
`snmp.traps.retention_days` (7 by default): of an older event they are lost, so make a backup
first (`./scripts/backup.sh`) if you need them. Upgrade the agents of a multi-site deployment too:
an older one still sends them.

### Neighbours, IPv6 Routes and Route Ids (2026-12-24)

- Run `./scripts/backup.sh` before the upgrade. The previous version does not start with a
  database that the new one has opened: to go back, restore that copy.
- The ids of the `routes` table now include the network mask and the metric. Before, two routes
  to the same destination that differed only in the mask were one row. The migration rewrites the
  ids and deletes the rows that said the same twice; whoever kept ids of `/api/v1/routes`
  outside has to read them again.
- The first discovery after the upgrade adds to the topology what earlier versions did not look
  at: the IPv6 gateways, the SNMP devices and, with `discovery.neighbors` (the default), the
  machines that the kernel knows in its own networks. It records one `topology_changed` event,
  and a `topology_change` alert rule fires once. Create a silence for the entity type `system`
  first if that should not notify.
- A host with a default route of IPv6 has one gateway more to watch, as an entity of its own
  (`gateway-fe80::1%eth0`). When both gateways are the same router, with the same MAC address,
  its outage opens one incident, the one of IPv4.
- `neighbors` keeps the MAC address of every machine seen and when: in a network with visitors
  that is personal data. `discovery.neighbors: false` stops it. What is stored goes away
  `scheduler.inventory_retention_days` after it was last seen, or at once with
  `DELETE FROM neighbors;` while the server is stopped.

### Configuration, `/metrics` and Alertmanager (2026-12-25)

- Look at your configuration with the new version before you replace the one that runs:
  `netwatch config validate --config config.yaml`. Some values are refused now that did nothing
  good: a retention of 0 days, an interval of 0, a `telegram.parse_mode` that is not `HTML`,
  `collector.enabled` without `api.enabled`. The options that do not exist are still ignored,
  but it tells which ones.
- `/metrics` asks for a token when it is not in `auth.public_paths`. If you took it out of there,
  Prometheus gets a `401` until it has the token of a `viewer` ([AUTH.md](AUTH.md#usar-el-token)).
- `api.enabled: false` and `metrics.enabled: false` had no effect. Now they turn it off.
- In Compose, Alertmanager is only published on `127.0.0.1` (`ALERTMANAGER_BIND` opens it) and,
  with the credentials of Telegram in `.env`, it writes to that chat when Netwatch does not answer
  (`NETWATCH_DOWN_TELEGRAM=false` turns it off).
- The user, the password and the values of the parameters in the URL of an HTTP check are no longer
  stored. What was stored before goes away with `scheduler.check_results_retention_days` and
  `scheduler.events_retention_days`: any `viewer` could read it, so change what was a secret.

### 0.2.0: Old Incidents, Tokens and Indexes

Before the upgrade:

- **Alertmanager needs the token of an `operator`** to send its notifications to
  `/api/v1/alerts/webhook`: that of a `viewer` gets a `403`, and nothing arrives. It is not needed if
  the path is one of `auth.public_paths`. In Compose,
  `./scripts/api_token.py create alertmanager --role operator` and `docker compose --profile full up -d`
  are enough ([AUTH.md](AUTH.md#el-token-de-alertmanager)).
- If `rate_limit.trusted_proxies` has a whole network, such as the one of Docker, leave only the
  addresses of the proxies: whoever connects from one of them says who it is
  ([why](CONFIGURATION.md#rate-limiting-configuration)).
- Run `./scripts/backup.sh`: the previous version does not start with a database that the new one has
  opened.
- **The first start deletes the incidents that ended more than 90 days ago**, with what was decided about
  their causes, and the silences of that time. To keep them for longer, write how many days in
  `scheduler.incidents_retention_days` before you start it (99999 is for ever).
- **On a central, it also deletes the oldest results of an agent that has more than 10 million, and its
  oldest events beyond 100 000.** If you want more, set `collector.max_results_per_agent` and
  `collector.max_events_per_agent` before.

At the first start:

- The migration `20261228000000` changes indexes, not rows. In a test with a million results, as many
  from agents and 300 000 events it took between 2 and 9 seconds, and some 80 MB more of disk.
  `20261229000000` adds an empty table, and `20261231000000` an index of the checks that failed: with
  a million results, less than a second and less than 1 MB. `20261231000001` adds up the SNMP history
  by hours: with a million samples, which are two weeks of a switch of 256 ports, 2 seconds and 3 MB.
- The incidents of the checks, SNMP targets, rules and objectives that are no longer in the
  configuration are resolved, which nothing else would have done. Each one sends its notification,
  which says that it is no longer watched. From then on, no rule or objective judges what is no
  longer checked, even if its last results are still stored.

What is different afterwards:

- `NetwatchHighFailureRate` (more than 10 % of the checks of a protocol fail for 5 minutes) and the
  dashboards now see the checks of the configuration too. With few checks of a protocol, one that is
  down is enough: that alert arrives as well as its incident. The new rule `NetwatchRoundsSkipped`
  warns when a job does not keep up with its interval.
- `/health` answers `503` while nothing can be stored ([Health Checks](#health-checks)).
- What had not been told about an incident when Netwatch stopped is told at the next start, if it is
  less than a day old. A message that was on its way at that moment may arrive twice.
- `capacity report`, `incident report`, `topology export` and `inventory` only read the
  database. They no longer create it nor bring it up to date: with one of another version they say so
  and end.
- The certificates, the token for the central, the ports and the folder of the captures are looked at
  before the database, so a start that cannot go on leaves it as it was.
- An objective of `slo.objectives` with an `entity_type` counts only the results of that type when a
  check and an SNMP target or a gateway share its `entity_id`. Without it, all of them count, as before.
- The capacity trends get to see a whole month, though `snmp.history_retention_days` is still 14: the
  average of each hour is kept apart. If you raised it only for them, you can lower it again.
- On a central, add its `site_id` to the token of each agent in `auth.tokens` (`site_id: "madrid"`, under
  `permissions`): without it the agent can say that it is of any site, and a warning at the start tells
  which ones can. `api_token.py create --role agent` now asks for `--site`.

### 0.2.1: Hard Drives and the First Minute

From 0.2.0 there is nothing to do before: it brings no migration and no option, and 0.2.0 opens the
database again if you go back. What is different afterwards:

- **After a power cut, or if the computer or its virtual machine stops at once, the last seconds may be
  missing** ([WAL Mode](#wal-mode)). Until now each write waited for the disk: on a hard drive that other
  programs use too, the rest gave up meanwhile with `database is locked`, and checks and polls were lost.
  If only netwatch or its container is killed, nothing that was stored is lost, as before.
- The checks and the SNMP polls begin one after another during the first ten seconds, and stay as far
  apart. All at once, the first latency of each one was also the time that this computer took to do the
  rest, and it was announced as an anomaly. To look for anomalies, what is measured in the first minute no
  longer counts.
- **Netwatch Overview**, the dashboard of Grafana, said «Down» of a Netwatch that was up and «Up» of one
  that was down, and «No data» when no alert was firing. In Compose the dashboards come with the copy of
  the code (`git pull`), not with the image, and Grafana reads them again on its own. If you imported it
  into another Grafana, import it again.

### Rolling Upgrade (Zero Downtime)

Not currently supported (single instance). Plan maintenance window.

## Performance Tuning

### Scheduler Concurrency

```yaml
scheduler:
  concurrency: 20  # Increase for many checks
```

### Database

- Use SSD storage for `/data`
- Enable WAL mode (default)
- Regular `VACUUM` and `ANALYZE`

### Prometheus

```yaml
# Reduce scrape interval for less load
scrape_interval: 30s  # default 15s
```

### Grafana

- Use recording rules for complex queries
- Limit dashboard time ranges
- Disable auto-refresh for large dashboards

## Multi-site Deployment

Since 2026-12-23. One Netwatch is the **central** (`collector.enabled`). At every other site
an **agent**, the same binary with `upstream.enabled`, runs its own checks and forwards the
results, events and topology to the central, which compares how each site sees the same
target. An agent is a complete Netwatch: its API, UI and alerts keep working on their own
when the central is unreachable.

### Central

1. Serve HTTPS (`tls.enabled`, optionally `require_client_auth` for mTLS; or a TLS proxy in
   front, listed in `rate_limit.trusted_proxies`). Agents refuse a plain `http://` central.
   A proxy should take bodies of 8 MiB, as the central does (in nginx, `client_max_body_size 8m;`, which
   is 1 MB if nobody says so). With less, an agent that is behind sends smaller batches, but a topology
   that does not fit does not arrive.
2. Enable the collector (it needs `auth.enabled`) and create one token per agent. The token's
   username is the agent id, and it is good for nothing but sending as that agent, from that site:

   ```yaml
   collector:
     enabled: true
   ```

   ```bash
   ./scripts/api_token.py create agent-madrid --role agent --site madrid   # prints the token once
   ```

3. Restart Netwatch and check the token: `./scripts/api_token.py verify agent-madrid`. The agents
   you add later only need [`SIGHUP`](#changing-the-configuration-without-a-restart).

### Agent

```yaml
upstream:
  enabled: true
  url: "https://central.example:8080"
  agent_id: "agent-madrid"          # the username of the token
  site_id: "madrid"                 # the site of the token
  # ca_file: "/etc/netwatch/ca.pem"             # private CA of the central
  # client_cert_file: "/etc/netwatch/agent.pem" # if the central requires mTLS
  # client_key_file: "/etc/netwatch/agent.key"
```

```bash
echo 'NETWATCH_UPSTREAM_TOKEN=nw_...' >> .env && chmod 600 .env   # the token of step 2
./target/release/netwatch --config config.yaml
```

- **Comparable checks**: give the check the same `target` and type at every site (the
  comparison groups by target and protocol; ids and names may differ). To see the site of the
  central in the comparison, run an agent there too.
- **Clocks**: results carry the agent's time. Keep NTP/chrony running everywhere; the central
  rejects results more than 5 minutes ahead of its own clock, and old ones fall outside the
  comparison window.
- **Outages**: what the central has not confirmed stays in the agent's database
  (`upstream_outbox`), across restarts too. It is delivered in order when the central is back,
  at most 20 batches of `batch_size` per `flush_interval_seconds`. `max_buffered` (1000000
  items) limits the queue; beyond it the oldest items are dropped, counted and logged.
- **Rate limit**: an agent makes about 8 requests a minute, more while it catches up (a `429`
  is retried later). `rate_limit.max_requests` (100 per minute and client address by default)
  is shared by all agents behind the same address: raise it, or use `key_type: "token"`.
- **Alerts**: each agent opens and notifies its own incidents. They reach the central as events
  (`GET /api/v1/agents/events`) and do not open incidents there; that an agent says nothing does.
- **Another site**: if the agent and its token do not say the same `site_id`, the central refuses what
  it sends (`403`) and the log of the agent says which one it expects. Nothing is lost while somebody
  corrects it: it waits in the queue.
- **Disk of the central**: a result takes about 420 bytes with its indexes. Of each agent the central keeps
  the newest 10 million (`collector.max_results_per_agent`), some 4 GB, and 100 000 events
  (`collector.max_events_per_agent`): one that sends more, by mistake or because somebody has its
  token, loses its own history and not that of the others. Every hour the log says which ones are there
  (`has sent more than`). Somebody with its token can also send results as long as they can be, of 4.6 KB:
  if the disk does not have 46 GB for each agent, lower the maximum.

### Watching the agents

`GET /api/v1/agents`, or "Multi-sitio" in the web UI, shows each agent with its last contact,
version, configuration hash and pending items; `stale` means nothing arrived for
`collector.stale_after_seconds`. Since 2026-12-25 the central opens an incident for each agent
that goes stale (`Agent silent: …`), which ends when it is back. A central that has just started
waits that long before it says so.

| Metric | Where | Meaning |
|--------|-------|---------|
| `netwatch_collector_agents{status}` | central | Agents `online` and `stale` (alert `NetwatchAgentStale`) |
| `netwatch_collector_items_total{kind,outcome}` | central | Results and events `accepted`, `duplicate` or `rejected` |
| `netwatch_upstream_buffered_items` | agent | Items waiting for the central |
| `netwatch_upstream_items_total{kind,outcome}` | agent | The same outcomes, seen by the agent |
| `netwatch_upstream_dropped_total` | agent | Items lost because the queue was full (alert `NetwatchUpstreamDropping`) |
| `netwatch_upstream_requests_total{call,outcome}` | agent | Requests to the central: `register`, `heartbeat`, `ingest`, `topology` |

To retire an agent, revoke its token (`./scripts/api_token.py revoke agent-madrid`) and send
[`SIGHUP`](#changing-the-configuration-without-a-restart) to the central. It stays listed as
`stale`, with its incident, until its row is deleted from `agents`:
`sqlite3 netwatch.sqlite "DELETE FROM agents WHERE agent_id = 'agent-madrid'"`.

## Flow Records (NetFlow and IPFIX)

Since 2026-12-23. Routers, switches and firewalls can export a summary of every connection
they forward. Netwatch collects those records (NetFlow v5, v9 and IPFIX over UDP; not sFlow),
tells who uses the network (`GET /api/v1/flows/top`) and opens an incident when a host scans
others or sends much more than it usually does.

### Setup

1. In `config.yaml` (all options: [CONFIGURATION.md](CONFIGURATION.md#flow-records-flows-since-2026-12-23)):

   ```yaml
   flows:
     enabled: true
     listen: "192.0.2.5:2055"              # an address the exporters can reach
     allowed_exporters: ["192.0.2.1"]      # the routers, nobody else
   ```

2. Restart Netwatch. The log says `Receiving NetFlow and IPFIX on udp://192.0.2.5:2055`.
3. Point the exporters to that address and set, in each of them:
   - the **active timeout to 1 minute**. Traffic counts in the minute its record arrives, and
     many devices report a long connection only every 30 minutes;
   - the **template refresh to 1 minute** or so (v9 and IPFIX). Until a template arrives, after
     a restart of Netwatch for example, the records that need it are skipped;
   - no sampling, if you want scans to be found: most of their connections are one packet long.

   A Linux host can export with `softflowd`, the exporter this collector was checked with
   (1.0.0, in the three formats):

   ```bash
   softflowd -i eth0 -n 192.0.2.5:2055 -v 9 -t maxlife=60 -t expint=60
   ```

4. After a minute, `GET /api/v1/flows/top` (operator token) shows the traffic. If it does not:

   | `/metrics` | Meaning |
   |------------|---------|
   | `netwatch_flow_datagrams_total` stays at 0 | Nothing arrives: address, port or a firewall in between |
   | `{result="source_not_allowed"}` grows | The datagrams come from an address that is not in `allowed_exporters` (NAT, or another interface of the router) |
   | `{result="unsupported_version"}` grows | sFlow, or NetFlow other than v5, v9 and v10 (IPFIX) |
   | `netwatch_flow_skipped_total{reason="without_template"}` grows for minutes | The exporter rarely sends its templates |

If an exporter is also in `snmp.targets`, with the same address, its interfaces are shown with
their SNMP names.

### What it finds

`GET /api/v1/flows/rules` lists the rules in force: host scans, port scans, connection spikes
and unusual volume. A finding (`GET /api/v1/flows/findings`) says which rule, what was
measured, the threshold, the usual rate of the source and up to 10 of the conversations behind
it. It opens an incident, with the usual notifications and silences, and resolves it when the
traffic has been quiet for `resolve_after_seconds`.

- **False positives**: backup servers, vulnerability scanners and monitoring (Netwatch itself)
  look like scans or spikes. List them in `ignore_sources`, `ignore_destinations` or
  `ignore_ports` of the rule instead of raising its threshold for everybody. `enabled: false`
  turns one rule off, `rules: []` all of them.
- **What goes unnoticed**: anything slower than the threshold per minute, and traffic that does
  not cross an exporter.

### Privacy

Flow records say who talks to whom, when and how much. That is personal data in most
jurisdictions, even without any content:

- there is no payload in them, so none is received or stored;
- only `operator` and `administrator` tokens can read them, and nothing about them is a
  Prometheus label. Incidents and events, which a `viewer` can read, name the source of a
  finding (and the target of a port scan) but not its conversations;
- traffic is deleted after `flows.retention_days` (7), findings after
  `scheduler.events_retention_days` (90). On a multi-site agent, the events of the findings go
  to the central; traffic and findings stay in the agent;
- `./scripts/backup.sh` copies them with the rest of the database.

### Limits

- **No authentication.** NetFlow and IPFIX over UDP can be forged by whoever can send datagrams
  with the address of an exporter: invented traffic, invented scans. Keep the export in a
  management network and let only the exporters reach the port.
- **Losses.** A datagram lost in the network is not noticed (exporters number them in
  different ways). What the collector itself loses is counted and alerted
  (`NetwatchFlowsLost`): datagrams beyond `max_datagrams_per_second` and minutes that could not
  be stored.
- **Size.** 1000 conversations in every 5-minute bucket for 7 days are 2 016 000 rows and 160 MB.
  With them, `window=1h` was answered in 0.02 s, 24 hours in 0.6 s and 7 days in 2.3-4.5 s
  (release build, 12 cores, 2026-12-23). At most `max_conversations` are stored per minute, so a
  network with more variety needs up to five times that; the rest is added up, and the totals
  stay right.
- Bidirectional IPFIX records (RFC 5103, `softflowd -b`) count in one direction only: export
  unidirectional ones.

| Metric | Meaning |
|--------|---------|
| `netwatch_flow_datagrams_total{result}` | Datagrams `accepted`, `source_not_allowed`, `rate_limited`, `too_many_exporters` (256 per minute), `unsupported_version` or `malformed` |
| `netwatch_flow_records_total{version}` | Records read: `v5`, `v9`, `ipfix` |
| `netwatch_flow_skipped_total{reason}` | Data skipped: `without_template` (sets) and `not_ip` (records) |
| `netwatch_flow_windows_total{result}` | Minutes `stored`, `failed` (database error) or `dropped` (database too slow) |
| `netwatch_flow_findings_total{type}`, `netwatch_flow_findings_active` | Findings by rule type, and those that have not ended |

## Packet Captures

Since 2026-12-23. When metrics and flow records do not explain a problem, an administrator can
capture packets for a moment and open the file with Wireshark. tcpdump does the capturing;
Netwatch sets the limits: only the interfaces in the configuration, one capture at a time, up
to a duration and a size, and only the headers of the packets. Off by default.

### Setup

Not on Windows, where Netwatch refuses to start with `capture.enabled`. macOS brings its own tcpdump, and
only root can capture with it. Do not run the server as root for that: capture by hand, with `sudo netwatch
capture`, or give its account access to `/dev/bpf*`. The ChmodBPF package that comes with Wireshark does it
for the group `access_bpf`.

1. On Linux, install tcpdump and let it capture, which takes `CAP_NET_RAW`:

   | Netwatch runs | What to do |
   |---------------|------------|
   | as root | Nothing |
   | as a systemd service with its own user | `AmbientCapabilities=CAP_NET_RAW` in its `[Service]` section. tcpdump inherits it, and nobody else on the host gets anything |
   | as a normal user | `sudo setcap cap_net_raw+ep /usr/bin/tcpdump`. From then on, everybody who can run tcpdump can capture: limit it to a group first (`chown root:GROUP`, `chmod 750`; in this order, because `chown` removes the capability). Updating the package removes it too |
   | in a container | [An image with tcpdump](#in-a-container) |

2. In `config.yaml` (all options: [CONFIGURATION.md](CONFIGURATION.md#packet-captures-capture-since-2026-12-23)):

   ```yaml
   capture:
     enabled: true
     interfaces: ["eth0"]
   ```

3. Restart Netwatch and try it with an `administrator` token
   ([API.md](API.md#packet-captures)):

   ```bash
   H="Authorization: Bearer $NETWATCH_ADMIN_TOKEN"; B=http://127.0.0.1:8080/api/v1/captures
   curl -H "$H" -H "Content-Type: application/json" \
     -d '{"interface":"eth0","duration_seconds":10,"reason":"first try"}' $B
   curl -H "$H" $B                             # state: completed, or failed and why
   curl -H "$H" -o capture.pcap $B/<ID>/pcap
   ```

   Without the privilege, `error` says `You don't have permission to capture on that device`.

On the host itself, `netwatch capture` does the same without a server and without
`capture.enabled`: whoever has the privilege needs no permission of Netwatch
([CLI.md](CLI.md#netwatch-capture)).

### In a container

The image does not include tcpdump: whoever broke into it would find a sniffer. Build your own
from it:

```dockerfile
FROM ghcr.io/fel1pe01/netwatch:latest
USER root
RUN apt-get update && apt-get install -y --no-install-recommends tcpdump libcap2-bin \
    && setcap cap_net_raw+ep /usr/bin/tcpdump \
    && rm -rf /var/lib/apt/lists/*
USER netwatch
```

`compose.yaml` already grants `NET_RAW`. A container only sees its own traffic; to capture that
of the host it has to share its network (`network_mode: host`).

### Privacy

The headers say who talks to whom, when and how much: personal data in most jurisdictions, like
flow records. The content of the packets is much more, such as passwords and messages of
everything that is not encrypted.

- The content is only kept if `capture.allow_payload` is on **and** the request asks for it. Turn
  it on for as long as you need it.
- Only `administrator` tokens can start, list, download or delete captures. Each one takes a
  reason, and who asked for it, when and what for stays for `scheduler.events_retention_days`
  (90); its file is deleted after `capture.retention_hours` (24).
- The files can only be read by the user that runs Netwatch (`600`, in a directory with `700`).
  They are not in the database, so `./scripts/backup.sh` does not copy them.
- Starting, stopping, downloading and deleting are logged with the user, and every capture leaves
  a `packet_capture` event, so that whoever reads events knows about it.

### Limits

- What counts as a header: Ethernet with its VLAN tags, IPv4 and IPv6, TCP, UDP, ICMP and SCTP.
  ARP and IPv6 neighbour discovery are kept whole. Of any other protocol only what comes before
  it is kept, and an interface with another type of link needs `payload`.
- Not promiscuous: only what the interface receives for this host. For a mirror port, set it
  yourself (`ip link set eth1 promisc on`).
- Packets that the kernel drops because tcpdump does not keep up are not counted. On a busy link,
  use the filter.

| Metric | Meaning |
|--------|---------|
| `netwatch_captures_total{result}` | Captures asked for through the API that `completed` or `failed` |

## Security Considerations

### Network

- Bind to `0.0.0.0` only in trusted networks
- Enable `tls.enabled` (optionally with mTLS) or use a reverse proxy (nginx, Traefik) for TLS
  termination; behind a proxy, list it in `rate_limit.trusted_proxies`
- Restrict Prometheus/Grafana/Alertmanager to internal networks
- `snmp.traps` and `flows` listen on UDP and, except SNMPv3 notifications, cannot authenticate the
  sender: let only the devices reach those ports

### API

- Bearer token authentication with roles is on by default (`docs/AUTH.md`)
- Use network policies / firewall rules
- Consider adding auth proxy (oauth2-proxy, Authelia)

### Secrets

- Never commit secrets to git
- Use environment variables or Docker secrets
- Rotate Telegram bot tokens periodically

### Database

- SQLite file permissions: `600` (owner read/write only)
- Directory permissions: `700`
- Run as non-root user (Dockerfile creates `netwatch` user)

## Maintenance Checklist

### Daily
- [ ] Check container health: `docker ps`
- [ ] Verify metrics: `curl /metrics`
- [ ] Check logs for errors: `docker logs netwatch`

### Weekly
- [ ] Run database maintenance: `VACUUM`, `ANALYZE`
- [ ] Check disk space: `df -h /data`
- [ ] Review alert rules and firing alerts

### Monthly
- [ ] Update dependencies: `cargo update`
- [ ] Review and rotate secrets
- [ ] Test backup recovery
- [ ] Update Docker base images

## See Also

- [CONFIGURATION.md](CONFIGURATION.md) - Configuration reference
- [API.md](API.md) - API reference
- [README.md](../README.md) - Quick start
- [TESTING.md](TESTING.md) - Testing procedures