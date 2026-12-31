# Netwatch HTTP API Reference

This document describes the HTTP API endpoints exposed by Netwatch.

## Base URL

```
http://<host>:<port>     # default
https://<host>:<port>    # with tls.enabled (same port; plain HTTP is not answered)
```

Default: `http://127.0.0.1:8080` (secure by default - binds to loopback only). With
`tls.enabled` the API, the web UI and `/metrics` are served over HTTPS (TLS 1.2/1.3,
HTTP/2 and HTTP/1.1, optional mTLS); see CONFIGURATION.md, section TLS.

**Rate limiting:** `429 Too Many Requests` once a client exceeds `rate_limit.max_requests` per
`rate_limit.window_seconds` ([Rate Limiting](#rate-limiting)).

## Authentication

Token-based authentication is enabled by default (Bearer token). The `/health` and `/metrics` endpoints are public and do not require authentication.

**Roles:**
- **Administrator**: everything Operator can do, and [packet captures](#packet-captures)
- **Operator**: reads plus the write operations (incident transitions, hypothesis confirmation, silences, Telegram messages, the Alertmanager webhook)
- **Viewer**: reads; without MAC addresses ([what is hidden](#mac-addresses)). Any valid token, Viewer included, can also run `monitor/ping`, `monitor/tcp` and `capacity/report`, and preview Telegram messages
- **Agent** (since 2026-12-23): a remote agent. It can only send to the [multi-site collector](#multi-site-agents-and-collector); everything else, reads included, answers `403`

**Request header:** `Authorization: Bearer <token>`

Tokens are random secrets you generate and register in `auth.tokens` (there is
no endpoint that issues them). Step-by-step guide and the exact role matrix:
[AUTH.md](AUTH.md).

**Error responses:**
- `401 Unauthorized`: Missing or invalid token
- `403 Forbidden`: Insufficient role for the requested operation

### MAC addresses

Only Administrator and Operator get them. For a Viewer:

- `mac` and `previous_mac` are omitted or `null`.
- A name or a description that has one (`SEP001122334455`) is `null`; in the topology, the label of the node is then its id.
- So is an IPv6 address made from one (EUI-64, like `fe80::5eff:fe00:5301`) in the neighbours, in the topology and as the `source` of an SNMP notification.
- The `varbinds` of the [SNMP notifications](#get-apiv1snmptraps) are `null`: any of them can have one, in its value or in its index.

Two names are always shown, because checks, incidents and events are called by them: the address of an IPv6 gateway and the name of a network interface (`if_name`, `if_descr`). If one of them is made from a MAC address (a router with an EUI-64 address, an interface called `enx…`), a Viewer can work it out.

## Endpoints

### Health Check

#### GET /health

Health check endpoint for liveness/readiness probes. **Public endpoint - no authentication required.**

**Response:**
```json
{
  "status": "ok"
}
```

**Status Codes:**
- `200 OK` - Service is healthy
- `503 Service Unavailable` - Its database has taken nothing for two minutes (since 2026-12-28). Nothing is
  measured nor announced until it does: `{"status": "error", "error": "nothing can be stored since 2026-12-28T14:05:00Z"}`

---

### Metrics

#### GET /metrics

Prometheus metrics endpoint. Returns metrics in Prometheus text format. **Public endpoint - no authentication required.**

**Response:** Plain text with Prometheus metrics

**Example metrics:**
```
# HELP netwatch_info netwatch instance info
# TYPE netwatch_info gauge
netwatch_info 1

# HELP netwatch_uptime_seconds uptime in seconds
# TYPE netwatch_uptime_seconds gauge
netwatch_uptime_seconds 12345

# HELP netwatch_health_checks_total Total number of health checks performed
# TYPE netwatch_health_checks_total counter
netwatch_health_checks_total{protocol="icmp"} 42

# HELP netwatch_health_check_failures_total Total number of health check failures
# TYPE netwatch_health_check_failures_total counter
netwatch_health_check_failures_total{protocol="icmp"} 3

# HELP netwatch_health_check_latency_seconds Latency of health checks in seconds
# TYPE netwatch_health_check_latency_seconds histogram
netwatch_health_check_latency_seconds_bucket{protocol="icmp",le="0.05"} 10
```

---

### Overview

#### GET /api/v1/overview

How everything is now, the worst first. It is what the first page of the web and the Telegram bot
start from. Requires authentication (Viewer role minimum).

**Query parameters:** `entity_id` (exact, 256 characters at most: only what is about that entity),
`limit` (1-500, default 50: the most entities and incidents that are listed; the totals count all).

**Response:**

```json
{
  "now": "2026-12-28T10:00:00Z",
  "health": [
    { "health": "down", "count": 1 }, { "health": "failing", "count": 0 },
    { "health": "recovering", "count": 0 }, { "health": "degraded", "count": 0 },
    { "health": "unknown", "count": 1 }, { "health": "up", "count": 12 }
  ],
  "entities": { "total": 14, "items": [
    { "id": "web", "entity_type": "Service", "name": "Shop", "protocol": "https",
      "target": "https://shop.example", "health": "down", "since": "2026-12-28T09:41:00Z",
      "checked_at": "2026-12-28T09:59:30Z", "latency_ms": null, "error": "connection refused",
      "silenced": false }
  ] },
  "incidents": { "total": 1, "open": 1, "items": [
    { "id": "…", "title": "Check failed: web", "severity": "critical", "state": "open",
      "entity_id": "web", "entity_type": "Service", "created_at": "2026-12-28T09:43:00Z",
      "acknowledged_by": null }
  ] },
  "anomalies": 0,
  "silences": 0,
  "failing_jobs": [],
  "silent_agents": [],
  "storage": null
}
```

- `entities` are the checks and SNMP targets of the configuration, and the gateways while they are
  checked. A device that answers to SNMP can have a check with its same id: then there are two.
- `health` is `down` (as many failures in a row as `scheduler.consecutive_failures_threshold`),
  `failing` (not that many yet), `recovering` (it answers, not enough times to say that it is over),
  `degraded` (it answers, and has an incident that is not over), `unknown` (it should be checked, and
  has no recent result) or `up`.
- `since` is when it began to fail or, if it answers, when its last outage ended.
- `incidents` are those that are open or acknowledged, the most serious first; `open` counts the ones
  that nobody has acknowledged.
- `silent_agents` are the agents that this instance collects from and that say nothing.
- `storage` is `{"failing_since", "error"}` while the database takes nothing: the rest is then from
  before (see [`/health`](#get-health)).

---

### Network Discovery

#### GET /api/v1/interfaces

List persisted network interfaces. Requires authentication (Viewer role minimum).

**Response:**
```json
{
  "items": [
    {
      "id": "eth0",
      "device_id": "172.21.86.78",
      "name": "eth0",
      "mtu": 1492,
      "state": "up",
      "source": "discovery",
      "confidence": "high",
      "observed_at": "2026-11-22T20:21:57.163262192+00:00",
      "created_at": "2026-11-22T20:21:57.163262192+00:00",
      "updated_at": "2026-11-22T20:21:57.163262192+00:00",
      "last_seen": "2026-11-22T20:21:57.163262192+00:00",
      "present": true,
      "mac": "aa:bb:cc:dd:ee:ff"
    }
  ],
  "total": 1,
  "limit": 50,
  "offset": 0
}
```

**Fields:**
| Field | Type | Description |
|-------|------|-------------|
| `id` | string | Interface identifier (name) |
| `device_id` | string | Parent device ID |
| `name` | string | Interface name |
| `mtu` | integer | Maximum transmission unit |
| `state` | string | Operational state (`up`, `down`, `unknown`) |
| `source` | string | Discovery source |
| `confidence` | string | Confidence level |
| `observed_at` | string | Observation timestamp |
| `created_at` | string | Creation timestamp (RFC3339) |
| `updated_at` | string | Last update timestamp (RFC3339) |
| `last_seen` | string | Last seen timestamp (RFC3339) |
| `present` | boolean | Whether interface is currently present |
| `mac` | string | MAC address (Admin/Operator only; omitted for Viewer) |

**Query Parameters:**
- `limit` (1-500, default 50) — Page size
- `offset` (≥0, default 0) — Page offset
- `id` — Filter by device ID (the `device_id` field)
- `name` — Filter by interface name
- `present` (`true`|`false`) — Filter by presence status
- `order_by` — Sort field (`id`, `device_id`, `name`, `mac`, `mtu`, `state`, `created_at`, `updated_at`)
- `order_dir` — Sort direction (`asc`|`desc`, default `desc`)

**MAC Address Visibility:** The `mac` field is only returned for Admin and Operator roles. Viewer role receives the field as omitted (not null).

---

#### GET /api/v1/routes

List persisted routing table entries. Requires authentication (Viewer role minimum).

**Response:**
```json
{
  "items": [
    {
      "id": "0.0.0.0||eth0|172.21.80.1|0",
      "destination": "0.0.0.0",
      "gateway": "172.21.80.1",
      "interface": "eth0",
      "metric": 0,
      "mask": null,
      "family": "ipv4",
      "last_seen": "2026-11-22T20:21:57.163262192+00:00",
      "created_at": "2026-11-22T20:21:57.163262192+00:00",
      "updated_at": "2026-11-22T20:21:57.163262192+00:00",
      "present": true
    }
  ],
  "total": 2,
  "limit": 50,
  "offset": 0
}
```

**Fields:**
| Field | Type | Description |
|-------|------|-------------|
| `id` | string | Route identifier: `destination\|mask\|interface\|gateway\|metric` (since 2026-12-24; before, routes that differed only in the mask shared a row) |
| `destination` | string | Destination network address |
| `gateway` | string | Gateway IP (`fe80::1%eth0` when link-local) or `null` (direct) |
| `interface` | string | Interface name |
| `metric` | integer | Route metric |
| `mask` | string | Netmask and prefix (`255.255.240.0/20`; `/64` for IPv6); `null` for a default route |
| `family` | string | Address family: `ipv4` or, since 2026-12-24, `ipv6` |
| `last_seen` | string | Last seen timestamp (RFC3339) |
| `created_at` | string | Creation timestamp (RFC3339) |
| `updated_at` | string | Last update timestamp (RFC3339) |
| `present` | boolean | Whether route is currently present |

**Query Parameters:**
- `limit` (1-500, default 50) — Page size
- `offset` (≥0, default 0) — Page offset
- `destination` — Filter by destination
- `interface` — Filter by interface
- `gateway` — Filter by gateway
- `present` (`true`|`false`) — Filter by presence status
- `order_by` — Sort field (`id`, `destination`, `gateway`, `interface`, `metric`, `family`, `created_at`, `updated_at`)
- `order_dir` — Sort direction (`asc`|`desc`, default `desc`)

---

### Device Inventory

#### GET /api/v1/devices

List persisted devices with pagination. Requires authentication (Viewer role minimum).

**Response:**
```json
{
  "items": [
    {
      "id": "device-1",
      "hostname": "router-1",
      "ip": "192.168.1.1",
      "mac": "aa:bb:cc:dd:ee:ff",
      "device_type": "router",
      "source": "discovery",
      "confidence": "high",
      "observed_at": "2024-01-15T10:30:00Z",
      "created_at": "2024-01-15T10:30:00Z",
      "updated_at": "2024-01-15T10:30:00Z",
      "present": true
    }
  ],
  "total": 1,
  "limit": 50,
  "offset": 0
}
```

**Fields:**
| Field | Type | Description |
|-------|------|-------------|
| `id` | string | Device identifier |
| `hostname` | string | Device hostname |
| `ip` | string | IP address |
| `mac` | string | MAC address (Admin/Operator only) |
| `device_type` | string | Device type (router, switch, host, etc.) |
| `source` | string | Discovery source |
| `confidence` | string | Confidence level (high/medium/low) |
| `observed_at` | string | Observation timestamp (RFC3339) |
| `created_at` | string | Creation timestamp (RFC3339) |
| `updated_at` | string | Last update timestamp (RFC3339) |
| `present` | boolean | Always `true` (devices don't have last_seen) |

**Query Parameters:**
- `limit` (1-500, default 50) — Page size
- `offset` (≥0, default 0) — Page offset
- `id` — Filter by device ID
- `ip` — Filter by IP address (exact match)
- `hostname` — Filter by hostname (exact match)
- `device_type` — Filter by device type
- `order_by` — Sort field (`id`, `hostname`, `ip`, `device_type`, `created_at`, `updated_at`)
- `order_dir` — Sort direction (`asc`|`desc`, default `desc`)

**Note:** The `present` filter is **not available** on `/devices` (devices don't have `last_seen`, so they are always present).

**MAC Address Visibility:** The `mac` field is only returned for Admin and Operator roles. Viewer role receives the field as omitted (not null).

---

#### GET /api/v1/hosts

Alias for `GET /api/v1/devices` (maintained for compatibility).
- **Response format:** Same as `/api/v1/devices`
- **Source:** SQLite `devices` table (real data)
- **Query parameters:** Same as `/api/v1/devices`
- **Note:** The `present` filter is **not available** on `/hosts` (same as `/devices`)

---

### Monitoring Endpoints

#### POST /api/v1/monitor/ping

Perform an ICMP ping check. Requires a valid token (any role, Viewer included; the probe goes through the SSRF policy).
Its result is only in the answer: it is not stored, it opens no incident and, since 2026-12-31, the metrics do not count it.

**Request:**
```json
{
  "target": "192.168.1.1",
  "timeout_ms": 2000,
  "count": 10
}
```

`count` is optional (2-20; `400` otherwise). With it the check is a burst of that many echo requests, 0.2 s apart, and the response gains a `quality` object: `{ "sent": 10, "received": 9, "packet_loss_percent": 10.0, "rtt_min_ms", "rtt_avg_ms", "rtt_max_ms", "jitter_ms" }` (`jitter_ms` is the round-trip standard deviation, `mdev` of iputils ping). The check succeeds while at least one reply arrives, and `latency_ms` is the average round trip in whole milliseconds, so sub-millisecond replies show `0`; use `quality` for precise values. `timeout_ms` (default 2000) goes from 1 to 60000; `400` otherwise.

**Response:**
```json
{
  "target": "192.168.1.1",
  "protocol": "icmp",
  "timestamp": "2024-01-15T10:30:00Z",
  "success": true,
  "latency_ms": 1,
  "error": null,
  "observed_at": "2024-01-15T10:30:00Z",
  "timeout_ms": 2000,
  "evidence": "icmp"
}
```

**Fields:**
| Field | Type | Description |
|-------|------|-------------|
| `target` | string | Target IP/hostname |
| `protocol` | string | Always `"icmp"` |
| `timestamp` | string | Check timestamp (RFC3339) |
| `success` | boolean | Check result |
| `latency_ms` | integer/null | Round-trip time in whole milliseconds; `null` if it failed |
| `error` | string/null | Error message if failed |
| `observed_at` | string | Observation timestamp |
| `timeout_ms` | integer | Configured timeout |
| `evidence` | string | Always `"icmp"` |

**Status Codes:**
- `200 OK` - Check completed (success or failure)
- `400 Bad Request` - The body is not valid JSON, or `count` or `timeout_ms` is out of range
- `401 Unauthorized` - Missing or invalid token
- `415 Unsupported Media Type` - `Content-Type` is not `application/json`
- `422 Unprocessable Entity` - A field is missing or of another type
- `429 Too Many Requests` - [Rate limit](#rate-limiting)
- `503 Service Unavailable` - Internal error (DB unavailable)

---

#### POST /api/v1/monitor/tcp

Perform a TCP connection check. Requires a valid token (any role, Viewer included; the probe goes through the SSRF policy).
Its result is only in the answer, like that of `monitor/ping`.

**Request:**
```json
{
  "host": "192.168.1.1",
  "port": 80,
  "timeout_ms": 2000
}
```

`host` is an address or a name. `timeout_ms` (default 2000) goes from 1 to 60000; `400` otherwise.

**Response:**
```json
{
  "target": "192.168.1.1:80",
  "protocol": "tcp",
  "timestamp": "2024-01-15T10:30:00Z",
  "success": true,
  "latency_ms": 2,
  "error": null,
  "observed_at": "2024-01-15T10:30:00Z",
  "timeout_ms": 2000,
  "evidence": "tcp_probe"
}
```

**Fields:**
| Field | Type | Description |
|-------|------|-------------|
| `target` | string | Target host:port |
| `protocol` | string | Always `"tcp"` |
| `timestamp` | string | Check timestamp |
| `success` | boolean | Connection result |
| `latency_ms` | integer/null | Connection time in whole milliseconds; `null` if it failed |
| `error` | string/null | Error message if failed |
| `observed_at` | string | Observation timestamp |
| `timeout_ms` | integer | Configured timeout |
| `evidence` | string | Always `"tcp_probe"` |

**Status Codes:**
- `200 OK` - Check completed (success or failure)
- `400 Bad Request` - The body is not valid JSON, or `timeout_ms` is out of range
- `401 Unauthorized` - Missing or invalid token
- `415 Unsupported Media Type` - `Content-Type` is not `application/json`
- `422 Unprocessable Entity` - A field is missing or of another type
- `429 Too Many Requests` - [Rate limit](#rate-limiting)
- `503 Service Unavailable` - Internal error (DB unavailable)

---

### Checks & Events

#### GET /api/v1/checks

List check results with pagination. Requires authentication (Viewer role minimum).

**Response:**
```json
{
  "items": [
    {
      "id": "check-1",
      "entity_id": "device-1",
      "entity_type": "device",
      "protocol": "icmp",
      "target": "192.168.1.1",
      "success": true,
      "latency_ms": 1,
      "error": null,
      "packet_loss_pct": 0.0,
      "jitter_ms": 0.04,
      "phases": null,
      "observed_at": "2024-01-15T10:30:00Z",
      "created_at": "2024-01-15T10:30:00Z"
    },
    {
      "id": "check-2",
      "entity_id": "web_frontend",
      "entity_type": "Service",
      "protocol": "https",
      "target": "https://example.com/",
      "success": true,
      "latency_ms": 182,
      "error": null,
      "packet_loss_pct": null,
      "jitter_ms": null,
      "phases": { "dns_ms": 12.4, "connect_ms": 21.8, "tls_ms": 48.3, "ttfb_ms": 96.1 },
      "observed_at": "2024-01-15T10:30:00Z",
      "created_at": "2024-01-15T10:30:00Z"
    }
  ],
  "total": 1,
  "limit": 50,
  "offset": 0
}
```

**Query Parameters:**
- `limit` (1-500, default 50) — Page size
- `offset` (≥0, default 0) — Page offset
- `entity_id` — Filter by entity ID
- `entity_type` — Filter by entity type (device, interface, service)
- `protocol` — Filter by protocol (icmp, tcp, dns, http, https, tls)
- `success` (`true`|`false`) — Filter by result
- `since`, `until` — Filter by observed_at (RFC 3339, with the `+` of the time zone encoded as `%2B`)

A value that is not valid gives `400`; before 2026-12-24 a wrong date was ignored.

`packet_loss_pct` and `jitter_ms` are only set by `icmp` synthetic checks (`null` otherwise).
`phases` has what the `http`, `https`, `tcp`, `tls` and `dns` synthetic checks measured: DNS
resolution, TCP connect, TLS handshake and time to first byte (for `tcp`, until the greeting) in
milliseconds, each summed over the redirects; a phase that did not happen is `null` (`dns_ms` for
an IP literal, `tls_ms` for `http`), as is a phase the check did not reach. `latency_ms` (the total,
body included) is only set when the check succeeded. Rows written before 2026-12-23
have `phases: null`.

#### POST /api/v1/checks/run

Checks an entity now, without waiting for its turn: for whoever has just repaired it. Operator or
Administrator (since 2026-12-31). It runs what already checks it, so the result is stored, counts for the
SLO and opens or ends its incident like any other.

**Request:** `{ "entity_id": "web_frontend" }`: the `id` of a synthetic check or of an SNMP target, or
that of a default gateway (`gateway-192.168.1.1`).

**Response:** `200` when it has ended and the result is stored.

```json
{
  "entity_id": "web_frontend",
  "finished": true,
  "results": [ { "protocol": "https", "success": true, "latency_ms": 182, "error": null } ]
}
```

- `results` has the last one of each check, with all the fields of `GET /api/v1/checks`: two if an SNMP
  target has the id of a synthetic check, and none of a gateway that has never answered a ping, whose
  silence is not taken for an outage.
- If it is being checked at that moment, another run begins when that one ends, which may have looked
  before the repair. Those who ask meanwhile share it.
- It waits for 10 seconds. After them it answers `202` with `"finished": false` and no results, and the
  check goes on: what it finds will be in `GET /api/v1/checks`.
- `403` for a Viewer. `404` if nothing here checks that entity: what a remote agent checks is asked to
  the agent. `503` if a check could not even look, or what it found cannot be read: the log says why.

---

#### GET /api/v1/events

List events with pagination. Requires authentication (Viewer role minimum).

**Response:**
```json
{
  "items": [
    {
      "id": "evt-1",
      "schema_version": 1,
      "event_type": "topology_changed",
      "event_ts": "2024-01-15T10:30:00Z",
      "observed_ts": "2024-01-15T10:30:00Z",
      "entity_id": "local",
      "entity_type": "system",
      "severity": "info",
      "state": "firing",
      "source": "discovery",
      "evidence": "{\"topology_diff\":{\"added_nodes\":[\"gateway-192.168.1.1\"], ...}}",
      "dedup_key": "topology_changed:local",
      "correlation_id": null,
      "trace_id": null,
      "metadata": "{\"summary\":\"+1 -0 ~0 nodes, +2 -0 edges\", ...}"
    }
  ],
  "total": 1,
  "limit": 50,
  "offset": 0
}
```

`evidence` and `metadata` are JSON as text. What each `event_type` tells:

| `event_type` | When |
|--------------|------|
| `check_failed`, `check_completed` | What is checked went down (after `scheduler.consecutive_failures_threshold` failures) or came back |
| `threshold_breached`, `threshold_recovered` | An alert rule, an SLO objective, a resource that runs out or, on a central, an agent that says nothing; also `threshold_recovered` when a finding of `flows` ends, or when [nobody looks any more](#get-apiv1incidents) at what an alert is about (`metadata.reason` says why) |
| `anomaly_detected` | A detector of `anomaly` or of `flows` |
| `topology_changed` | The structure of the graph changed (see [`/api/v1/topology`](#get-apiv1topology)) |
| `route_changed` | Routes of this host appeared or disappeared: `evidence.raw` lists them as `ip route` writes them, in `added` and `removed` (50 of each at most; `metadata.summary` has the total) |
| `collector_error`, `collector_recovered` | A job of Netwatch itself fails, or works again |
| `snmp_trap` | A trap or inform was received |
| `packet_capture` | An administrator started a capture (without its filter or its reason) |

**Query Parameters:**
- `limit` (1-500, default 50) — Page size
- `offset` (≥0, default 0) — Page offset
- `event_type` — Filter by event type
- `entity_id` — Filter by entity ID
- `entity_type` — Filter by entity type
- `since`, `until` — Filter by event_ts (RFC 3339, with the `+` of the time zone encoded as `%2B`)

A value that is not valid gives `400`; before 2026-12-24 a wrong date was ignored.

---

### Incidents

#### GET /api/v1/incidents

List incidents (newest first). Requires authentication (Viewer role minimum).

**Query parameters:** `limit` (1-500, default 50), `offset` (default 0), `state` (`open` | `acknowledged` | `resolved` | `closed`), `entity_id` (exact, 256 characters at most).

**Response:** `{ "items": [<incident>], "total": N, "limit": 50, "offset": 0 }`. Each incident includes `id`, `dedup_key`, `entity_id`, `entity_type`, `severity`, `state`, `title`, `description`, `evidence`, `labels`, `created_at`, `updated_at`, `acknowledged_at/by`, `resolved_at/by`, `closed_at`, `transitions` (full history with actor and reason), `cooldown_until`, `silence_until` and what was decided about its [root cause](#root-cause-analysis). Since 2026-12-24, if what opened it gets worse (an SLO that goes from `slow_burn` to `fast_burn`), `severity` goes up with `title` and `description`; it never goes down. A silence, or an outage that explains it, puts that off until its end, as with a new incident.

The `description` of a check incident says what failed and who needs it: `icmp 10.9.0.1: no reply to 10 echo requests (100% packet loss). Needed by device-eth0, db, web` (five names at most). That of an alert rule or SLO has the measured value: `p95 latency of web (http) in 300 s: 812 ms > 500 ms`; the `labels` of the rule go to `labels`.

A job of Netwatch that keeps failing also has its incident, `Job failing: <job>`, with `entity_type` `Collector` and the last error in the `description`.

**One outage, one incident.** An alert opens no incident while something its entity depends on is down: the topology edges `depends_on` and `gateway_of` count, also through others. The alert is kept with those of the silences and looked at again every 5 seconds:

- If the entity recovers with the outage, the alert is dropped.
- A failed check that outlives the outage opens its incident after `scheduler.consecutive_failures_threshold` more failures. Alert rules, SLOs and anomalies have 10 minutes to clear, or as long as their condition looks back if that is more (1 hour for an SLO).
- If what the entity depends on is failing but has not reached the threshold yet, the alert waits 3 minutes at most.
- An entity whose dependents passed checks while it was already failing (a router that ignores pings) is not blamed for anything, and neither is one that has not been checked for an hour.

An incident that opened up to 15 minutes before the outage of what it depends on was confirmed stays open and is marked as its symptom while the outage lasts: `labels.suppressed` is `"true"`, `labels.root_cause_entity` is the entity to blame and `correlation_id` is `suppressed_by:<entity>`.

**An incident ends when what opened it does.** Netwatch resolves it (`resolved_by` is `auto`) as soon as the check passes or the rule clears, and the reason in `transitions` is `Condition recovered`. If a check, an SNMP target, a rule or an objective is taken out of the configuration (or turned off), nothing would ever end its alerts: since 2026-12-28 the next start of the server ends them, and the reason says so (`web is no longer checked`). The same goes for a default gateway once another one takes its place. That is not a recovery: if the check is put back and still fails, a new incident opens.

**And it is deleted later.** An incident that is over is kept for `scheduler.incidents_retention_days` (90) after the last thing that happened to it, with what was decided about its causes. Until 2026-12-31 all of them were kept.

#### GET /api/v1/incidents/:incident_id

One incident, or `404 {"error":"incident not found"}`.

#### POST /api/v1/incidents/:incident_id/acknowledge | resolve | close

Lifecycle transitions (`open → acknowledged → resolved → closed`; `open → resolved` and re-open are also valid in the state machine). Requires **Operator** role (`403` for Viewer, `401` without token). The actor recorded in the transition is the authenticated username (`anonymous` if auth is disabled), never taken from the body.

**Request body (optional):** `{ "reason": "text, max 1000 chars" }`

**Responses:** `200` updated incident · `404` unknown id · `409` invalid transition (e.g. closing an open incident) · `400` reason too long.

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"reason":"investigating"}' http://127.0.0.1:8080/api/v1/incidents/<id>/acknowledge
```

---

### Silences (maintenance windows)

A silence suppresses incident creation and notifications for matching entities. A silenced entity that is down still explains the alerts of what depends on it, so silencing a router during its maintenance also covers what is behind it. Checks keep running and their results keep being persisted. When a silence ends (or is cancelled) and the failing condition is still present, the incident is created within ~5 seconds without needing a new event; if the condition recovered meanwhile, nothing fires. Deferred alerts are persisted (`deferred_alerts` table), so they survive a restart. The history records who created and who cancelled them, and keeps a silence for `scheduler.incidents_retention_days` after its end.

#### POST /api/v1/silences

Requires **Operator** role. Body:

| Field | Description |
|-------|-------------|
| `entity_id` | Exact entity id (e.g. `device-1`) |
| `entity_type` | `device`, `interface`, `service`, `subnet`, `gateway`... (case-insensitive) |
| `subnet` | CIDR, IPv4 or IPv6 (a bare IP means /32 or /128; host bits are cleared, `10.1.2.3/16` is stored as `10.1.0.0/16`). Matches entities with an address inside it, see below |
| `tag` | Matches entities carrying this tag (case-insensitive; max 64 printable chars): `tags` of a synthetic check or of an SNMP target |
| `reason` | Required, max 500 chars |
| `duration_minutes` **or** `expires_at` | Exactly one (RFC 3339 for `expires_at`); max window 30 days. With `recurrence`, only `expires_at` is accepted and it is the end of the validity (max 365 days) |
| `recurrence` | Optional schedule, see below. The silence is only active inside its windows between `starts_at` and `expires_at` |
| `starts_at` | Optional, RFC 3339; defaults to now (use it to schedule a future window) |

At least one of `entity_id`, `entity_type`, `subnet` or `tag` is required, and every one given must match (AND).

**Addresses of an entity** (for `subnet`): its id when it is an IP (discovered devices) or `gateway-<ip>`; the target of a synthetic check or the address of an SNMP target, when written as an IP literal (`10.0.0.5`, `10.0.0.5:443`, `[2001:db8::1]:443`, `https://10.0.0.5/health`); and the target in the event of a failed check. Host names are not resolved, so a check against `example.com` only matches a `subnet` silence through its id or a `tag`.

**`recurrence`**: on each matching day the silence is active from `start` (`HH:MM`) for `duration_minutes` (1-1440; a window may run past midnight).

| Field | Description |
|-------|-------------|
| `days` | Weekly: `mon`..`sun` |
| `weeks_of_month` | With `days`: only these occurrences of the weekday in its month, 1-5 or `-1` for the last one (`{"days": ["tue"], "weeks_of_month": [2]}` = second Tuesday) |
| `days_of_month` | Monthly by date, 1-31, instead of `days` (a day a month lacks, such as the 31st in April, does not occur) |
| `timezone` | IANA name of `days` and `start`, e.g. `Europe/Madrid`; default UTC. Windows keep their local time across daylight-saving changes: a start inside the skipped hour begins when the clock resumes, and in the repeated hour the first occurrence is used |

```json
{"entity_type": "device", "reason": "monthly patching", "expires_at": "2027-06-30T00:00:00Z",
 "recurrence": {"days": ["tue"], "weeks_of_month": [2], "start": "22:00",
                "duration_minutes": 180, "timezone": "Europe/Madrid"}}
```

`201` with the silence (`id`, matchers, `reason`, `created_by`, `created_at`, `starts_at`, `expires_at`, `cancelled_at`, `cancelled_by`, `recurrence`); `400` on invalid input.

#### GET /api/v1/silences

Viewer role. Query: `active=true` (only current), `limit` (1-500), `offset`. Returns `{ items, total, limit, offset }`, newest first, including cancelled/expired ones unless `active=true`.

#### DELETE /api/v1/silences/:silence_id

Operator role. Cancels early and records `cancelled_by`/`cancelled_at` (`404` unknown, `409` already cancelled).

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"entity_id":"device-1","reason":"switch upgrade","duration_minutes":30}' \
  http://127.0.0.1:8080/api/v1/silences
```

One-off silences active for more than 3 days are counted in `netwatch_silences_stale` (alert `NetwatchStaleSilence`). SLO calculations and incident reports use the same matching (subnet and tag included) and exclude only the instants a silence actually covered (recurrence and early cancellation included).

---

### SLO (availability, error budget, burn rate)

#### GET /api/v1/slo

Viewer role. Computed on demand from persisted `check_results`.

| Query | Description |
|-------|-------------|
| `entity_id` | Required |
| `target` | Required, percentage in (0, 100), e.g. `99.9` |
| `window` | `1h`, `6h`, `24h` (default), `7d`, `30d` |
| `protocol` | Optional (`icmp`, `tcp`, `dns`, `http`, ...) |
| `exclude_maintenance` | Default `true`: checks inside a [silence](#silences-maintenance-windows) window for the entity are left out of the maths (counted in `excluded_maintenance_checks`) |

```json
{
  "window": "24h",
  "report": {
    "entity_id": "device-1", "total_checks": 100, "successful_checks": 90,
    "excluded_maintenance_checks": 0, "status": "ok", "availability": 0.9,
    "error_budget": { "target": 0.99, "availability": 0.9, "consumed_ratio": 10.0, "remaining_ratio": 0.0 },
    "latency_ms": { "samples": 90, "p50": 12.0, "p95": 30.5, "p99": 41.1 },
    "packet_loss_pct": 10.4, "jitter_ms": 0.8
  },
  "burn": { "rate_1h": 16.7, "rate_6h": 10.0, "fast_burn_rate": 14.4, "slow_burn_rate": 6.0, "status": "slow_burn" }
}
```

* `availability = successful / total`; with no observations `status` is `no_data` and availability/budget are `null` (not treated as an outage).
* `consumed_ratio = (1 - availability) / (1 - target)`; `>= 1` means the budget is exhausted. This is also the burn rate of that window.
* `burn.status`: `fast_burn` when the 1h **and** 6h burn rates are `>= fast_burn_rate`; `slow_burn` when both are `>= slow_burn_rate`; otherwise, or with fewer than 3 failed checks in 6 h, `ok` (`null` without data). They are those of the objective of `slo.objectives` with this entity, protocol and target or, if there is none, those of the `slo` section. If that objective says its `entity_type`, only the results of that type count when a check and an SNMP target share the `entity_id`; otherwise all of them do.
* `latency_ms`: p50/p95/p99 of the raw latency of the successful checks counted in the window, by linear interpolation between closest ranks (`percentile_cont`), `null` without samples. `packet_loss_pct` / `jitter_ms`: mean over the counted checks that measured them (`icmp` checks), `null` otherwise.
* Burn-rate alerts are configured separately (`slo.objectives`, see CONFIGURATION.md).
* It is computed from the checks of the window on each call, without aggregates to keep up to date: 0.3 s for the 43,194 of 30 days with one check a minute, and 1.2 s with one every 15 s (172,777), in a database of 353 MB with 20 entities (i7-9750H, WSL2, 2026-12-25).

---

### SNMP

Data comes from the configured `snmp.targets` (see CONFIGURATION.md). Credentials are never returned.

#### GET /api/v1/snmp/devices

Viewer role. Optional filters: `site`, `tag` (exact match). `{ "items": [ { target_id, address, sys_name, sys_descr, sys_object_id, vendor, model, serial_number, software_version, sys_location, sys_contact, sys_up_time_ticks, cpu_load_percent, memory_total_bytes, memory_used_bytes, site, device_type, tags, interface_count, interfaces_truncated, last_polled_at, last_success_at, last_error } ] }`. `vendor` comes from the enterprise number in sysObjectID (Cisco, Juniper, MikroTik, ...; `null` if unknown). `model`, `serial_number` and `software_version` are those of the first chassis in ENTITY-MIB, read once an hour, and `null` when the device leaves them out: `sys_descr` often has them. After a failed poll the previous system info is kept and `last_error` is set.

#### GET /api/v1/snmp/interfaces

Viewer role. Query: `target_id` (optional), `limit` (1-500, default 50), `offset`. Returns `{ items, total, limit, offset }`; each item has `if_index`, `if_name`, `if_descr`, `if_type`, `if_mtu`, `speed_bps`, `admin_status`/`oper_status` (1 up, 2 down...), `in_octets`/`out_octets` (+ `counter_bits` 32 or 64), error/discard counters, `in_bps`/`out_bps` (from the previous poll; `null` on the first one), `in_utilization_pct`/`out_utilization_pct` (`rate / speed * 100`) and `pvid` (port VLAN id from Q-BRIDGE-MIB `dot1qPvid`; `null` when the device is not an 802.1Q bridge).

#### GET /api/v1/snmp/neighbors

Viewer role. What each device says it has at the other end of its ports, read from LLDP-MIB at most every 5 minutes: `{ items, total, limit, offset }`, by device and port. Each item has `target_id`, `local_port` (its name), `local_if_index` (`null` when LLDP numbers the port in a way that matches no interface), `local_port_num` and `remote_index` (the key in the MIB), `chassis_id`, `port_id`, `port_descr`, `sys_name` and `sys_descr` of the neighbour, and `observed_at`. For viewers, the texts that have a MAC address are `null` (`port N` for `local_port`). 512 per device at most. Query: `target_id`, `limit` (1-500, default 50), `offset`. A device without LLDP has no rows; CDP is not read. What a device does not answer about stays as it was, with its `observed_at`.

#### GET /api/v1/snmp/traps

Viewer role (since 2026-12-23), which does not get the `varbinds` ([why](#mac-addresses)); neither does the `snmp_trap` event have them. SNMP traps and informs accepted by the receiver (`snmp.traps`), newest first. Query: `target_id`, `source` (IP), `trap_oid` (dotted), `since` (RFC 3339), `limit` (1-500, default 50), `offset`; invalid values give 400. Returns `{ items, total, limit, offset }`:

```json
{
  "items": [
    {
      "id": "6f1c...",
      "received_at": "2026-12-23T10:00:00.000Z",
      "source": "192.0.2.10",
      "target_id": "core-sw-1",
      "version": "v2c",
      "kind": "trap",
      "trap_oid": "1.3.6.1.6.3.1.1.5.3",
      "trap_name": "linkDown",
      "if_index": 3,
      "uptime_ticks": 12345,
      "varbinds": [{ "oid": "1.3.6.1.2.1.2.2.1.1.3", "value": "3" }],
      "varbinds_truncated": false
    }
  ],
  "total": 1, "limit": 50, "offset": 0
}
```

`target_id` is the `snmp.targets` entry whose address sent it (`null` for other allowed sources, whose event has the `entity_id` `snmp:<source>`); `trap_name` is set for the generic traps (coldStart, warmStart, linkDown, linkUp, authenticationFailure, egpNeighborLoss); `kind` is `trap` or `inform`; `version` is `v1`, `v2c` or `v3`, and only `v3` authenticates the sender. Communities and users are never returned.

#### GET /api/v1/snmp/interfaces/history

Viewer role. Traffic points of one interface, newest first. Query: `target_id` and `if_index` (required), `since` / `until` (RFC 3339), `limit` (1-1000, default 200). Returns `{ items: [ { observed_at, in_bps, out_bps, in_octets, out_octets, in_errors, out_errors } ], total, limit }`. Points are written every `snmp.history_interval_seconds` and only for interfaces that are operationally up; retention is `snmp.history_retention_days`. This is API-only: per-interface series are not Prometheus metrics (cardinality).

---

### Traffic ranking

#### GET /api/v1/traffic/top

Viewer role. Ranks interfaces by traffic using the SNMP history (`snmp.history_interval_seconds`), so it needs SNMP targets with history enabled. No flow, protocol or payload data is involved.

| Query | Default | Values |
|-------|---------|--------|
| `window` | `1h` | `1h`, `6h`, `24h`, `7d` |
| `by` | `avg_bps` | `avg_bps`, `peak_bps`, `p95_bps` (95th percentile), `volume` (estimated bytes) |
| `direction` | `total` | `in`, `out`, `total` (in + out) |
| `target_id` | all | restrict to one SNMP target |
| `limit` | `10` | 1-100 |

Each item: `target_id`, `device_name` ([without MAC addresses](#mac-addresses) for a Viewer), `if_index`, `if_name`, `if_descr`, `speed_bps`, `samples`, `first_sample_at`, `last_sample_at`, `inbound` / `outbound` / `total` (`avg_bps`, `peak_bps`, `p95_bps`, `volume_bytes`) and `avg_utilization_pct` (busier direction over the speed). `volume_bytes` holds each sample's rate until the next sample (gaps over 1 h are not extrapolated), so it is an estimate whose accuracy depends on the history interval. At most 200 000 history rows are read; `truncated: true` flags a cut-off.

---

### Flow records: who uses the network

Since 2026-12-23. What the NetFlow v5/v9 and IPFIX collector stored (`flows` in the configuration, off by default; [setup](OPERATIONS.md#flow-records-netflow-and-ipfix)). **Operator role**: who talks to whom is personal data; a `viewer` gets `403`. No payload is ever received or stored.

#### GET /api/v1/flows/top

Hosts, conversations, services, protocols, exporters or interfaces with the most traffic, the largest first.

| Query | Default | Values |
|-------|---------|--------|
| `window` | `1h` | `15m`, `1h`, `6h`, `24h`, `7d` (as far back as `flows.retention_days`), in whole 5-minute buckets |
| `group` | `src` | `src`, `dst`, `conversation` (addresses, protocol and service port), `service` (protocol and port), `protocol`, `exporter`, `input_interface`, `output_interface` |
| `by` | `bytes` | `bytes`, `packets`, `flows` |
| `exporter` | all | address of one exporter |
| `address` | all | one address, as source or destination |
| `protocol` | all | name (`tcp`, `udp`, `icmp`...) or number |
| `port` | all | service port |
| `limit` | `20` | 1-100 |

`GET /api/v1/flows/top?group=conversation&limit=1`:

```json
{
  "enabled": true, "window": "1h", "group": "conversation", "by": "bytes",
  "total": { "bytes": 48322.0, "packets": 99.0, "flows": 52.0 },
  "other": { "bytes": 0.0, "packets": 0.0, "flows": 0.0 },
  "items": [
    {
      "src": "198.51.100.20", "dst": "192.0.2.10",
      "protocol": "tcp", "port": 443, "service": "https",
      "bytes": 43440.0, "packets": 36.0, "flows": 3.0,
      "share_pct": 89.9, "avg_bps": 97.0,
      "last_seen_at": "2026-12-23T13:35:00Z"
    }
  ]
}
```

- Each item has the fields of its `group`. Exporters and interfaces also have `target_id` and `if_name` when the exporter's address is that of an `snmp.targets` entry. `last_seen_at` is the start of the last bucket with traffic.
- `total` is everything that matches the filters. `other` is the part of it stored without addresses and ports because it did not fit in `flows.max_conversations`; it only appears in the groups `protocol` and `exporter`.
- `port` is the port of the service, whichever side it is on: TCP flags tell when a connection did not go through; otherwise the lower port is taken as the service. `service` is the usual name of that port, not an inspection of the traffic.
- Two exporters on the path of the same traffic both report it: filter by `exporter` to count it once. Counters of sampled exports are multiplied by the sampling rate the exporter announces, so they are estimates.
- `enabled` tells whether the collector runs with the current configuration; stored traffic is served either way.

#### GET /api/v1/flows/findings

What the rules found, newest first. Query: `rule_id`, `source` (address), `active` (`true`: only what has not ended), `since` (RFC 3339), `limit` (1-500, default 50), `offset`.

```json
{
  "items": [
    {
      "id": "1512ad0c-6ca7-41f9-a7d6-6a0657de3460",
      "rule_id": "flow-port-scan", "type": "port_scan", "severity": "warning",
      "source": "192.0.2.66", "target": "192.0.2.80",
      "metric": "ports_per_minute", "value": 5.0, "threshold": 5.0, "usual": null,
      "started_at": "2026-12-23T13:34:35.790Z",
      "last_seen_at": "2026-12-23T13:35:35.787Z", "ended_at": null,
      "evidence": [
        { "exporter": "127.0.0.1", "src": "192.0.2.66", "dst": "192.0.2.80",
          "protocol": "tcp", "port": 21, "flows": 3, "packets": 3, "bytes": 120 }
      ]
    }
  ],
  "total": 1, "limit": 50, "offset": 0
}
```

`value` is the highest of any minute, `usual` the usual rate of the source when it started (only `connection_rate` and `volume`), and `evidence` up to 10 of the conversations behind it. Each finding opens an incident (`anomaly_detected` event with `finding_id` in its metadata) that is resolved when it ends. Events and incidents, which a `viewer` can read, say what was found but do not carry the conversations.

#### GET /api/v1/flows/rules

The detectors in force, with their defaults filled in: `{ enabled, total, items: [ { id, type, enabled, data_source, metric, threshold, factor, memory_hours, severity, resolve_after_seconds, sources, ignore_sources, ignore_destinations, ignore_ports } ] }` (`factor` and `memory_hours` only on the types that use them). They are changed in the configuration: [flows.rules](CONFIGURATION.md#flow-records-flows-since-2026-12-23).

---

### Packet captures

Since 2026-12-23. Captures on demand with tcpdump (`capture` in the configuration, off by default; [privileges and privacy](OPERATIONS.md#packet-captures)). **Administrator role** in every call: any other gets `403`. While captures are off, what there is can be listed; everything else answers `503`.

#### POST /api/v1/captures

Starts a capture and answers `202` with its row; it goes on in the background. One at a time.

| Field | Required | Description |
|-------|----------|-------------|
| `interface` | yes | One of `capture.interfaces` |
| `duration_seconds` | yes | 1 to `capture.max_duration_seconds` |
| `reason` | yes | 1-200 characters; it is kept with the capture |
| `max_bytes` | no | Stop when the file reaches this size: 1024 to `capture.max_bytes`, which is the default |
| `host` | no | Only packets from or to this IP address |
| `port` | no | Only packets from or to this port |
| `protocol` | no | Only `tcp`, `udp`, `icmp`, `icmp6` or `arp` |
| `payload` | no | `true`: whole packets instead of only their headers. Needs `capture.allow_payload` |

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"interface":"eth0","duration_seconds":30,"host":"192.0.2.10","port":443,"protocol":"tcp","reason":"slow web"}' \
  http://127.0.0.1:8080/api/v1/captures
```

```json
{
  "id": "8d823def-fe13-4ce5-b737-16cd7d89c23a", "state": "running",
  "interface": "eth0", "filter": "tcp and host 192.0.2.10 and port 443", "payload": false,
  "duration_seconds": 30, "max_bytes": 10485760,
  "reason": "slow web", "requested_by": "root",
  "started_at": "2026-12-23T13:56:09.995Z", "ended_at": null, "stopped_by": null,
  "packets": 0, "bytes": 0, "error": null,
  "expires_at": null, "deleted_at": null, "deleted_by": null
}
```

| Status | Why |
|--------|-----|
| `400` | Duration, size or reason out of range, or a port with a protocol that has none |
| `403` | Not an administrator, an interface that is not in `capture.interfaces`, or `payload` while `capture.allow_payload` is off |
| `409` | Another capture is running, or there are already `capture.max_files` files |
| `422` | An unknown field, or a value of another type. There is no free-text filter |

#### GET /api/v1/captures

What can be captured, and the captures, newest first: `{ enabled, interfaces, max_duration_seconds, max_bytes, allow_payload, retention_hours, items, total, limit, offset }`. Query: `limit` (1-500, default 50) and `offset`.

#### GET /api/v1/captures/:capture_id

The row of one capture.

| `state` | Meaning |
|---------|---------|
| `running` | It has not ended |
| `completed` | The file can be downloaded until `expires_at`. `stopped_by`: `duration`, `size`, `request` (somebody stopped it) or `shutdown` (netwatch did) |
| `failed` | `error` says why, usually in the words of tcpdump. There is no file |
| `deleted` | The file is gone since `deleted_at`. `deleted_by`: a user, or `retention` |

#### GET /api/v1/captures/:capture_id/pcap

The file (`application/vnd.tcpdump.pcap`), for Wireshark or `tcpdump -r`. `409` if the capture has none.

#### POST /api/v1/captures/:capture_id/stop

Ends a capture before its time and answers with its row when the file is ready. `409` if it is not running.

#### DELETE /api/v1/captures/:capture_id

Deletes the file and answers with the row, which stays for `scheduler.events_retention_days`.

Every capture leaves a `packet_capture` event with the interface, the user, the duration and whether it keeps the payload. A `viewer` can read events, so the filter and the reason are not in it.

---

### Interface capacity trend

#### GET /api/v1/capacity/interfaces

Viewer role. How much the hourly average utilization (busier direction, percent of interface speed)
grows in the SNMP history, and when the threshold will be reached.

| Query | Default | Values |
|-------|---------|--------|
| `window` | `30d` (`7d` until 2026-12-24) | `24h`, `7d`, `30d`. The average of each hour is kept for 30 days since 2026-12-31, also when `snmp.history_retention_days` has already deleted its samples |
| `threshold` | `capacity.saturation_threshold_pct` (`80`) | 1-100 (percent) |
| `target_id` | all | one SNMP target |

Each item: `target_id`, `device_name` ([without MAC addresses](#mac-addresses) for a Viewer), `if_index`, `if_name`, `speed_bps` and

| Field | Description |
|-------|-------------|
| `status` | `growing`, `ok`, `saturated`, or `insufficient_data` with fewer than 24 hours with points (`buckets`) or none in the last day: then the other fields are `null` |
| `current_utilization_pct`, `headroom_pct` | The trend right now, and how far it is from the threshold |
| `last_24h_pct` | Average of the last 24 hours that have points, whatever the trend is. For a port that is off at night they are of several days, three at most. `null` if they are fewer than 12 |
| `fit` | `model`, `n` (hours), `slope_per_day`, its 95 % interval (`slope_low_per_day`, `slope_high_per_day`), `slope_se_per_day`, `intercept` and `r2` |
| `time_to_threshold` | `days`, `days_low`, `days_high`. The last one is `null` when it may not be growing: the threshold may never be reached |
| `step_change` | `{ days_ago, before_pct, after_pct }` if the level jumped (two averages explain the window much better than a line): the trend is the one of what came after. `null` if it did not |

With two weeks of history (since the last jump) the `model` is `weekly`: what each 24 hours have more
than the same ones a week before, so that neither the rhythm of the day nor that of the week looks
like a growth. The growth is the median of all of them, so that an odd day does not count. With less,
it is `linear`, a least-squares line, and a weekend can look like a trend: see its `r2`. In the first
24 hours after a jump there is no `fit`, and the current value is their average. Items are ordered
most constrained first. Interfaces with unknown speed are skipped.

### Device CPU and memory trend

#### GET /api/v1/capacity/devices

Viewer role (since 2026-12-23). The same model applied to the CPU load and the memory used (percent of total) of every SNMP device, from the average of each hour of its history (one point per `snmp.history_interval_seconds`; CPU and memory come from HOST-RESOURCES-MIB or UCD-SNMP-MIB).

| Query | Default | Values |
|-------|---------|--------|
| `window` | `30d` (`7d` until 2026-12-24) | `24h`, `7d`, `30d`, as in the interfaces |
| `cpu_threshold` | `80` | 1-100 (percent) |
| `memory_threshold` | `85` | 1-100 (percent) |
| `target_id` | all | one SNMP target |

Returns `{ window, cpu_threshold_pct, memory_threshold_pct, model, items }`; each item is `{ target_id, device_name, resources: [ { resource: "cpu" | "memory", threshold_pct, status, buckets, current_pct, headroom_pct, last_24h_pct, fit, time_to_threshold, step_change } ] }` with the fields and statuses of the interface trend. A resource the device never reported is absent. Devices are ordered most constrained first (their most urgent resource).

#### GET /api/v1/snmp/devices/history

Viewer role (since 2026-12-23). CPU/memory points of one device, newest first. Query: `target_id` (required), `since` / `until` (RFC 3339), `limit` (1-1000, default 200). Returns `{ items: [ { observed_at, cpu_load_percent, memory_used_bytes, memory_total_bytes } ], total, limit }`.

---

### Root cause analysis

Netwatch works out what probably caused the outages from the stored checks, the topology and the
recorded changes. It is a hypothesis with its evidence until an operator confirms it, and it can
only be as good as the dependencies of the graph (`depends_on` of the synthetic checks, gateways).

#### GET /api/v1/incidents/hypotheses

What probably caused the outages of a period, each with everything it explains: what fails at once
and needs the same thing is one problem. Viewer role. First what still fails, and of that the
surest.

**Query parameters:** `window` (`1h`, `6h`, `24h` by default, `7d`, `30d`), `limit` (1-500, default
50), `offset`.

**Response:** `{ "hypotheses": [...], "total": 1, "limit": 50, "offset": 0, "since": "...", "truncated": false }`.
At most 1000 outages are looked at together, first those that still last and then the most recent;
`truncated` says that there were more.

```json
{
  "id": "5d1f0f8c3a6f4f0b9a5b7c1f2e3d4c5b",
  "basis": "observed",
  "entity_id": "gateway-10.0.0.1",
  "entity_type": "gateway",
  "entity_label": "10.0.0.1",
  "summary": "gateway-10.0.0.1 is down, and so are the 2 that need it",
  "confidence": 0.82,
  "evidence": [
    { "kind": "own_check", "detail": "icmp 10.0.0.1: timeout", "timestamp": "2026-12-24T10:00:05Z" },
    { "kind": "dependents", "detail": "What needs it failed too, and nothing that needs it passed a check meanwhile: web, db", "timestamp": "2026-12-24T10:00:20Z" },
    { "kind": "order", "detail": "It failed first, 15 s before the others", "timestamp": "2026-12-24T10:00:05Z" }
  ],
  "symptoms": [
    {
      "entity_id": "web", "protocol": "http", "error": "connection timed out",
      "started_at": "2026-12-24T10:00:20Z", "ended_at": null,
      "dependency_path": [
        { "from_entity_id": "web", "to_entity_id": "gateway-10.0.0.1", "relationship": "depends_on", "provenance": "routing_table", "confidence": 0.9 }
      ]
    }
  ],
  "started_at": "2026-12-24T10:00:05Z",
  "ended_at": null,
  "confirmed": false,
  "confirmed_by": null,
  "confirmed_at": null
}
```

| `basis` | What it is based on | `confidence` |
|---|---|---|
| `observed` | The entity fails its own checks and nothing that needs it worked meanwhile. What fails with no such thing behind it is its own cause. | 0.6 to 0.95 |
| `correlated` | Two or more entities that need it failed within 2 minutes and none that needs it worked meanwhile, but the entity is not confirmed as down: nobody checks it, or it only failed some of its checks. If it passed them, the problem is beyond it (`What is beyond gateway-10.0.0.1 may be down`): the line of the provider, for example. | 0.3 to 0.55 |
| `change` | The network changed up to 15 minutes before the incident began, or up to 10 minutes after (discovery takes a while to notice). Only for an incident. | 0.1 to 0.25 |

Inside each range, the confidence grows with how many entities it explains, how sure it is that
they depend on it, whether it failed first, and whether what it needs works. A router that does not
answer pings is not blamed while something behind it works. `id` is the same for the same problem
each time it is worked out. An entity that has not been checked for an hour is not known to be
still down: `ended_at` is then its last failure.

#### GET /api/v1/incidents/hypotheses/{hypothesis_id}

One hypothesis of that list (it accepts `window` too), or one that an operator confirmed or
rejected, while the incident where they did is kept. Viewer role. `404` for any other, `400` for an id longer than 128
characters.

#### GET /api/v1/incidents/{incident_id}/hypotheses

The probable causes of an incident, the surest first: the problem behind it and up to three
changes of the network, those that name the entity or something it needs before the others. It uses
the topology of when the outage began. Viewer role. `{ "incident_id": "...", "hypotheses": [...] }`,
or `404` for an unknown incident.

What an operator decided about each cause stays with the incident, and the cause as it was then:
the confirmed ones go first and the rejected ones go last, also when the checks they came from have
been deleted for their age. In the incident itself, `root_cause_hypothesis_id`,
`root_cause_confirmed`, `root_cause_confirmed_by` and `root_cause_confirmed_at` are those of the
last confirmed cause or, without one, of the last rejected. Until 2026-12-24 only the id was kept:
those decisions are in the incident and in its report, and not in this list.

#### POST /api/v1/incidents/{incident_id}/hypothesis/confirm

Confirms or rejects one of those causes, whatever was decided about the others; deciding again about
the same one replaces its decision. Requires **Operator** role (`403` for Viewer, `401` without
token). The actor recorded is the authenticated username (`anonymous` if auth is disabled); an
`actor` field in the body is ignored.

**Request:**
```json
{
  "hypothesis_id": "5d1f0f8c3a6f4f0b9a5b7c1f2e3d4c5b",
  "confirmed": true
}
```

**Response:** `{ "status": "ok", "message": "hypothesis confirmation recorded", "confirmed": true, "confirmed_by": "ops", "hypothesis": {...} }`

`404` for an unknown incident or an id that is not one of its probable causes now (until 2026-12-24
any text was accepted), `400` for an empty `hypothesis_id` or one longer than 128 characters.

#### GET /api/v1/incidents/{incident_id}/report

The report of `netwatch incident report` ([CLI.md](CLI.md#netwatch-incident)): timeline,
measurements before, during and after, affected entities, silences, probable causes and suggested
commands. Viewer role. `format` is `json` (default) or `markdown`; `before_minutes` (30) and
`after_minutes` (15) accept 0 to 1440. Secrets are redacted.

#### GET /api/v1/alerts/rules

The rules of [`alert.rules`](CONFIGURATION.md#alert-configuration) and where each one is firing. Viewer role.
They are changed in the configuration, not here.

`{ "enabled", "interval", "total", "items": [...], "truncated" }`: `enabled` is that of the section (with `false`
no rule is evaluated), and each item has the fields of the rule and `firing`, a list of
`{ "entity_id", "protocol", "state", "since", "incident_id" }`, the last ones first. `state` is that of its
incident (`open`, `acknowledged`), or `deferred` when there is none because a silence, or the outage of something
it depends on, explains it. One that somebody has resolved or closed by hand is not there, even if the reason
lasts. There is room for 1000 between all the rules: with more, `truncated` is `true` and the oldest are missing.

#### GET /api/v1/anomalies

Unusual latencies found by the detectors of [`anomaly`](CONFIGURATION.md#anomaly-detection-configuration),
the last ones first. Viewer role. Filters: `entity_id`, `kind` (`spike`, `drift`, `pattern_break`),
`active` (`true`: the ones that last) and `false_positive`; `limit` (1-500) and `offset`. The answer
is `{ "items": [...], "total": n, "limit": 50, "offset": 0 }`, and each item has `id`, `entity_id`,
`entity_type`, `protocol`, `kind`, `severity`, `value` (ms), `baseline_mean`, `baseline_stddev`,
`score` (standard deviations; for a `pattern_break`, how much it changed), `description`,
`started_at`, `last_seen_at`, `ended_at`, `false_positive`, `feedback_by` and `feedback_at`.

Each one is announced with an `anomaly_detected` event (`metadata.anomaly_id`), which opens an incident
like any other alert (a silence or an outage that explains it puts it off), resolved when it ends
(`threshold_recovered`, and `metadata.message` says why). If it becomes `critical` it is announced
again, and its incident becomes `critical` too; if somebody had closed it, there is a new one.
`value`, `score`, `severity` and `description` are those of its worst moment.

#### POST /api/v1/anomalies/{id}/feedback

Operator role. `{ "false_positive": true }` ends it in the next look and stops others like it for 30 days;
`false` takes it back or says that it was real. `404` for an unknown id.

#### GET /api/v1/timeline

What happened, in one list, the last first. Viewer role.

**Query parameters:** `since` and `until` (RFC 3339; the last 24 hours by default), `entity_id`
(what is about the entity or something it depends on, and every change of the network), `limit`
(1-500, default 50). To go further back, ask again with `until` set to the time of the last item;
`truncated` says whether there is more.

```json
{
  "items": [
    { "timestamp": "2026-12-24T10:01:05Z", "kind": "check_state_change", "entity_id": "web", "summary": "http check on http://10.0.0.5 failed: connection timed out" },
    { "timestamp": "2026-12-24T09:58:00Z", "kind": "config_change", "entity_id": "routes", "summary": "Configuration change detected (route_changed): +0 -1 routes; removed: ..." }
  ],
  "since": "2026-12-23T10:05:00Z",
  "until": "2026-12-24T10:05:00Z",
  "limit": 50,
  "truncated": false
}
```

`kind`: `check_state_change`, `anomaly`, `alert` (alert rules and SLOs), `job`, `config_change`,
`incident` (opened), `transition` (of an incident), `silence` or `event` (SNMP notifications and
packet captures).

---

### Topology

#### GET /api/v1/topology

Persisted topology graph built by the discovery/topology job. Requires authentication (Viewer role minimum). With `?format=mermaid` or `?format=dot` (Graphviz) the answer is the drawing as `text/plain`, with names and states and without properties; `json` is the default and any other value gives 400. `netwatch topology export` prints the same.

**Response:** `{ "nodes": [...], "edges": [...] }`. Nodes carry `id`, `node_type` (device, interface, subnet, gateway, service), `label`, `state` (online, degraded, offline, unknown) and `properties` ([without MAC addresses](#mac-addresses) for the Viewer role); edges carry `source`, `target`, `edge_type`, `provenance`, `confidence` and `observed_at`. Both arrays are empty until the first topology cycle has run.

The discovery job reconciles the graph incrementally: what vanished is removed, nodes put there by others are kept, and a `topology_changed` event is written only when the structure changes, with a snapshot unless all that changed are neighbours (machines that this host sees, or that a polled device has at a port, and that nobody polls). Ids are deterministic (edges: `nw:<type>:<source>-><target>`):

| Node | Id | Where it comes from |
|------|----|---------------------|
| device, interface, subnet | `device-<if>`, `iface-<if>`, `subnet-<cidr>` | the interfaces of this host |
| gateway | `gateway-<ip>` (`gateway-<ip>%<if>` for link-local IPv6) | the next hops of its IPv4 and IPv6 routes. Of the default gateways, 8 at most: first the ones of IPv4 and then the ones that have been answering for longest |
| service | id of the check | `synthetic_checks` |
| device, interface | `<target id>`, `iface-<target id>-<ifIndex>` | the devices polled by SNMP, and their ports that have an LLDP neighbour |
| device | `host-<ipv4>`, or `host-n<id>` when it only has IPv6 (the `id` of `GET /api/v1/neighbors`) | the neighbours of this host (`discovery.neighbors`) seen in the last 24 hours, at most 256. All the addresses of a card in an interface are one machine |
| device | `lldp-<name>`, or `lldp-<target id>-<port>` when it has no name of its own or the name has a MAC address | what an SNMP device has at the other end of a port, when it is none of the above |

| Edge | Meaning | `provenance` and `confidence` |
|------|---------|-------------------------------|
| `contains`, `connected_to`, `routes_through` | device to interface, interface to subnet, interface to gateway | `discovery` (`snmp` for the ports of a polled device), `routing_table` |
| `gateway_of` | the gateway of a default route to the device it serves | `routing_table`, 0.95 |
| `depends_on` | a check to what its target is behind: its `depends_on`, the device or machine that has that address, or the gateway of its route | `manual`, `snmp`, `arp`, `ndp` or `routing_table` |
| `depends_on` | an SNMP device to the gateway of its route; a gateway to the only SNMP device that has its address (one machine asked in two ways); the IPv6 gateway to the IPv4 one with the same MAC address | `routing_table` 0.9, `snmp` 0.95, `ndp` 0.9 |
| `l2_adjacency` | this host sees that machine directly (ARP or IPv6 neighbour discovery), or two ports are wired to each other (LLDP) | `arp` or `ndp` 0.9, `lldp` 1.0 |

A link is only drawn when somebody saw it: a switch without LLDP is not in the graph. States: whatever has checks (gateways, services, SNMP devices) from the latest one, a port from its operational status, a neighbour `online` while the kernel has it as reachable and `unknown` otherwise; anything depending on an offline gateway or upstream is `degraded`.

The `topology_changed` event names the nodes and links that appeared, disappeared and changed, and for these which properties, without values. `metadata.only_neighbors` is `true` when nothing but neighbours came or went: the `topology_change` alert rule does not count those. To be told when a machine leaves, poll it or check it.

#### GET /api/v1/topology/snapshots

Viewer role. The versions of the graph, newest first: one per change of the structure (neighbours that come and go do not make another one: `GET /api/v1/neighbors` has when each was seen), and the last 200 are kept: `{ "items": [ { "id": "...", "timestamp": "...", "nodes": 12, "edges": 14 } ], "total", "limit", "offset" }`, where `nodes` and `edges` are counts. Query: `limit` (1-500, default 50), `offset`.

#### GET /api/v1/topology/diff

Viewer role. What changed from the snapshot `from` to the snapshot `to` or, without `to`, to the current graph: `{ "from": { "id", "timestamp" }, "to": { "id", "timestamp" }, "diff": { "added_nodes", "removed_nodes", "changed_nodes", "added_edges", "removed_edges", "changed_edges" } }`. What changed is a pair, before and after. States and dates do not count as changes, and neither do MAC addresses for a viewer, who does not get them. `404` for an unknown snapshot, `400` without `from`.

#### GET /api/v1/inventory/drift

What differs now from the [expected inventory](CONFIGURATION.md#expected-inventory-inventory-since-2026-12-24).
Viewer role. `format` is `json` (default) or `markdown`. Values with a MAC address are `null` for
viewers.

```json
{
  "compared_at": "2026-12-24T10:00:00Z", "enabled": true, "listed": 7, "as_expected": 6,
  "summary": { "different": 1, "missing": 0, "unexpected": 0, "unverified": 0 },
  "items": [
    {
      "kind": "different", "entity_type": "interface", "name": "eth0", "entity_id": "iface-eth0",
      "field": "mtu", "expected": "1500", "actual": "1400", "detail": null,
      "since": "2026-12-24T09:40:00Z", "confirmed": true
    }
  ],
  "truncated": false, "failures": []
}
```

`kind` is `missing`, `different`, `unexpected` or `unverified` (nobody can tell: `detail` says why).
`field` is `null` when it is about the entity itself. `since` is when the job first noticed it, and
`confirmed`, whether it lasted long enough to be announced. `failures` has what could not be read.
An unexpected machine is called `host-n<id>` (an `id` of `GET /api/v1/neighbors`) whatever address it
is using; `entity_id` is its node in the topology, and `detail` has the address.

What is confirmed is announced with an `inventory_drift` event (`metadata.message` says what
differs, never with MAC addresses; `event_ts` is when it was first noticed) that opens an incident,
and `inventory_restored` resolves it when nothing announced differs any more. An entity has one
incident at a time: what else differs while it is open is added to its evidence. Both events are in
the timeline as changes.

#### GET /api/v1/neighbors

Viewer role. The machines this host has exchanged packets with in its own networks, as its kernel knows them through ARP (IPv4) and neighbour discovery (IPv6), the last ones seen first. They are read every `discovery.interval` and kept `scheduler.inventory_retention_days` since they were last seen, 10,000 at most. In a container they are those of the container, unless it uses the network of the host.

```json
{
  "items": [
    {
      "id": 7,
      "interface": "eth0",
      "address": "192.168.1.20",
      "mac": "02:00:5e:00:53:20",
      "previous_mac": null,
      "mac_changed_at": null,
      "router": false,
      "reachable": true,
      "first_seen": "2026-12-24T08:00:00.000Z",
      "last_seen": "2026-12-24T10:00:00.000Z",
      "present": true
    }
  ],
  "total": 1, "limit": 50, "offset": 0
}
```

`mac_changed_at` says when another card took the address, which is what replacing a machine or ARP spoofing look like, and `previous_mac` which one had it. For viewers these two are `null`, and so is an `address` made from a MAC address. `router` is set by IPv6 routers. `reachable` is what the kernel said in the last look; `present` is whether it was seen in the last `discovery.interval * absence_multiplier` seconds. Query: `interface`, `present` (`true` or `false`), `limit` (1-500, default 50), `offset`.

#### GET /api/v1/subnets

Viewer role. Subnets of the local interfaces: `{ "total": 1, "items": [ { "id": "subnet-192-168-1-0-24", "cidr": "192.168.1.0/24", "evidence": "routing_table", "confidence": 1.0, "interfaces": ["iface-eth0"], "observed_at": "..." } ] }`. The prefix comes from the connected route of the interface (`evidence: routing_table`, confidence 1.0); without one it is assumed (`/24` IPv4, `/8` for the loopback, `/64` IPv6, `evidence: assumed_prefix`, confidence 0.5).

#### GET /api/v1/gateways

Viewer role. Next hops of the routing table: `{ "total": 1, "items": [ { "id": "gateway-192.168.1.1", "ip": "192.168.1.1", "interface": "eth0", "default": true, "state": "online", "serves": ["device-eth0"], "dependents": ["web"], "observed_at": "...", "last_check": { "success": true, "latency_ms": 1, "packet_loss_pct": 0.0, "observed_at": "..." } } ] }`. `last_check` comes from the gateway check (`discovery.monitor_gateways`), `null` until it has run.

#### GET /api/v1/vlans

Viewer role (since 2026-12-23; before, a placeholder that returned `[]`). 802.1Q VLANs grouped by VLAN id, from two sources: the SNMP targets that implement Q-BRIDGE-MIB (`dot1qVlanStaticTable`, collected on every poll; the device is the source of truth, so a VLAN it stops reporting disappears) and the VLAN interfaces of the host netwatch runs on (asked to the kernel through netlink on each request; no privileges needed). In a container those are the ones of the container, unless it uses the network of the host.

```json
{
  "total": 1,
  "items": [
    {
      "vlan_id": 10,
      "names": ["users"],
      "devices": [
        {
          "target_id": "core-sw-1",
          "name": "users",
          "egress_if_indexes": [2, 7],
          "untagged_if_indexes": [2],
          "pvid_if_indexes": [2],
          "observed_at": "2026-12-23T10:00:00.000Z"
        }
      ],
      "local_interfaces": [{ "interface": "eth0.10", "parent": "eth0" }]
    }
  ]
}
```

Ports are ifIndex values (as in `/api/v1/snmp/interfaces`): Q-BRIDGE-MIB numbers bridge ports, translated with BRIDGE-MIB `dot1dBasePortIfIndex`; ports without that mapping are left out. `parent` is `null` when that interface is in another network namespace. `egress_if_indexes` carry the VLAN tagged or untagged, `untagged_if_indexes` untagged, and `pvid_if_indexes` are the interfaces whose port VLAN id is this VLAN. Not collected: dynamic VLANs that only appear in `dot1qVlanCurrentTable` (GVRP/MVRP).

---

### Multi-site: agents and collector

Since 2026-12-23. Agents (Netwatch instances with `upstream.enabled`) forward what they store to a central one (`collector.enabled`), which keeps it apart by `agent_id` and `site_id`. Deployment: [OPERATIONS.md](OPERATIONS.md#multi-site-deployment).

#### What agents send

Only for tokens with role **agent**, and only for the agent the token names: the `agent_id` in the body must be the token's `username`, and the `site_id` that of the token if it has one (since 2026-12-31). `401` without a token, `403` for any other role, agent or site, `404` while `collector.enabled` is `false`. Netwatch agents make these calls by themselves; they are described here for other clients.

| Endpoint | Body | Answer |
|----------|------|--------|
| `POST /api/v1/agents/register` | `{ agent_id, site_id, version?, config_hash?, hostname?, buffered? }` | `{ agent_id, site_id, registered_at, schema, max_batch }`. Registering again replaces the metadata |
| `POST /api/v1/agents/heartbeat` | the same | `{ "status": "ok" }`; `404` if the agent is not registered |
| `POST /api/v1/agents/ingest` | `{ schema, agent_id, site_id, results: [...], events: [...] }` | `{ results: { accepted, duplicates, rejected }, events: { accepted, duplicates, rejected }, errors: [...] }` |
| `PUT /api/v1/agents/topology` | `{ schema, agent_id, site_id, nodes: [...], edges: [...] }` | `{ nodes, edges }` (counts). It replaces the previous topology of the agent |

```json
{
  "schema": 1,
  "agent_id": "agent-madrid",
  "site_id": "madrid",
  "results": [
    {
      "id": "5f1c...", "entity_id": "web", "target": "192.0.2.10", "protocol": "icmp",
      "success": true, "latency_ms": 12, "error": null,
      "packet_loss_pct": 0.0, "jitter_ms": 0.4, "observed_at": "2026-12-23T10:00:00Z"
    }
  ],
  "events": []
}
```

- `id` is the agent's own id for the result or event. Sending the same `(agent_id, id)` again stores nothing and counts as `duplicates`, so a batch whose answer got lost can simply be repeated.
- Items are checked one by one: an invalid one is `rejected` with its reason in `errors` (the first 10, as `results[3]: ...`) and the rest are stored. Among the checks: sizes, value ranges, and an `observed_at`/`event_ts` at most 5 minutes ahead of the collector's clock.
- `400`: unknown `schema` (this version reads `1`), invalid `site_id`, or more than `collector.max_batch` results plus events. `409`: the agent is not registered. `413`: a body over 8 MiB. A topology takes at most 5000 nodes and 20000 edges.

#### GET /api/v1/agents

Viewer role. `{ total, stale_after_seconds, items }`, one item per registered agent: `agent_id`, `site_id`, `status` (`online`, or `stale` when nothing arrived for `collector.stale_after_seconds`), `version`, `config_hash` (SHA-256 of its configuration without the API tokens: equal hashes, equal configuration), `hostname`, `buffered` (items waiting in its queue at the last heartbeat), `first_seen_at`, `registered_at`, `last_seen_at`, `last_result_at`, `results_received`, `events_received` and `topology_nodes` (`null` if it never sent a topology).

#### GET /api/v1/agents/results and /api/v1/agents/events

Viewer role. What the agents sent, newest first, as `{ items, total, limit, offset }`. Query: `agent_id`, `site_id`, `since` (RFC 3339), `limit` (1-500, default 50), `offset`; for results also `target` and `protocol`, for events `event_type` and `entity_id`. Kept for `collector.retention_days`, and only the newest `collector.max_results_per_agent` and `collector.max_events_per_agent` of each agent. They are separate from `/api/v1/checks` and `/api/v1/events`, which hold what this instance measured: remote results do not open incidents here (each agent runs its own rules; its incidents and state changes arrive as events). An agent that goes `stale` does.

#### GET /api/v1/agents/topology?agent_id=ID

Viewer role. The last topology of an agent: `{ agent_id, site_id, received_at, nodes, edges }`, with nodes and edges as in `/api/v1/topology` (no `mac` for viewers). Agents send it when they register and when it changes, so `received_at` tells since when the network looks like this. `404` if the agent has not sent one.

#### GET /api/v1/sites/compare

Viewer role. Every target as each site sees it. Query: `window` (`15m`, `1h` by default, `6h`, `24h`, `7d`), `target`, `protocol`, `limit` (1-1000, default 500), `offset`. Returns `{ window, since, targets, total, limit, offset, items }`, one item per target and site, the fastest site of each target first:

```json
{
  "target": "192.0.2.10", "protocol": "icmp", "site_id": "lisboa",
  "up": true, "scope": "partial", "agents": 1, "samples": 240,
  "availability_pct": 100.0, "availability_diff_pct": 0.0,
  "avg_latency_ms": 25.4, "p95_latency_ms": 31, "latency_diff_ms": 15.2,
  "last_observed_at": "2026-12-23T10:00:00+00:00"
}
```

`latency_diff_ms` is measured from the fastest site and `availability_diff_pct` from the best one (0 for that site). `up` is the latest result of the site; `scope` combines those of all of them: `ok`, `partial` (down for some sites only, which points at their path rather than at the target) or `down` (for every site). Latencies only count successful results. For the instance that is the collector to appear as one more site, run an agent next to it: its own checks are not included.

---

### Capacity Planning

#### POST /api/v1/capacity/report

The trend of the latency of everything checked in `capacity.lookback_window_seconds`, by hourly
averages, with the settings of the [`capacity`](CONFIGURATION.md#capacity-planning-configuration)
section. Requires a valid token (any role; it only reads stored data).

**Request:** `{ "format": "markdown" }` or `"json"`; anything else is a `400`. A failure of the
database is a `503` (until 2026-12-24, a `200` with an `error` field). With many checks it takes a
while, so only one is made at once: the others get a `429`.

**Response (markdown):** `{ "report": "# Capacity Planning Report\n..." }`

**Response (json):** `{ generated_at, analysis_period_days, trends, critical_resources, insufficient_data, config_used }`.
`critical_resources` are the trends that reach the threshold, most urgent first. With
`nominal_capacity`, the first ones are those that are over it already, whether they grow or not
(after a jump it takes `capacity.min_samples` hours).
`insufficient_data` says why each of the others has no trend. Each trend:

| Field | Description |
|-------|-------------|
| `model` | Model used for `time_to_saturation`: `linear`, or `exponential` when the exponential fit at least halves the squared error of the line (so a linear series keeps `linear`) |
| `slope`, `intercept`, `r_squared`, `std_error` | Linear regression (x in seconds since `window_start`) |
| `exponential` | Fit of `y = initial_value · e^(growth_rate · x)` on ln(y): `initial_value`, `growth_rate` (per second), `growth_rate_se`, `r_squared` (on the original values, comparable with the linear one), `sse`, `doubling_time_seconds`; `null` when a sample is not positive |
| `sample_count` | Hours with checks |
| `step_change` | `{ at, before, after }` when the level jumped: the trend is the one of what came after. `null` if it did not |
| `current_value` | Average of the last hour with checks |
| `time_to_saturation` | When the chosen model reaches `saturation_threshold` from `current_value`; the date of the report if it is over the one of `nominal_capacity` already. `null` if it is not growing, is above that of the highest value that was seen, or the date is out of range |
| `time_to_saturation_low`, `time_to_saturation_high` | Interval of `confidence_level`, from the standard error of the growth. The second is `null` when it may never be reached |
| `saturation_threshold`, `capacity_source` | `saturation_threshold_pct` of `nominal_capacity`, or of the highest hourly average (`max_observed_proxy`) |

A series whose model explains less than 30 % (R² below 0.3), or without checks for two days, has no
trend.

---

### Alertmanager Webhook

#### POST /api/v1/alerts/webhook

Receives notifications from Alertmanager (webhook payload version 4, camelCase:
`groupKey`, `groupLabels`, `commonLabels`, `commonAnnotations`, `externalURL`,
`truncatedAlerts`, `alerts[].startsAt`, `alerts[].generatorURL`...). snake_case
keys are still accepted for compatibility; missing fields default to empty.
At most 200 alerts per payload are kept (the rest is counted in
`truncatedAlerts`).

**Authentication:** like any `/api/v1/*` path. With `auth.enabled: true`
configure Alertmanager with `http_config.authorization.credentials` (or
`credentials_file`) holding the token of an `operator`, because what it sends can end up in
Telegram (until 2026-12-28 that of a `viewer` was enough), or add the path to
`auth.public_paths` on a trusted network.

The notification is stored in memory (last 50, lost on restart). With
`telegram.forward_alertmanager: true` it is also formatted and sent to Telegram.

**Response 200:**
```json
{ "status": "ok", "id": 3, "alerts": 1, "forwarded": false }
```

**502** when forwarding to Telegram fails (Alertmanager will retry).

#### GET /api/v1/alerts/received

Last notifications received on the webhook, newest first.

| Param | Default | Description |
|-------|---------|-------------|
| `limit` | `20` | 1–50 |

```json
{
  "items": [{
    "id": 3, "received_at": "2026-12-22T09:40:00Z", "status": "firing",
    "alertname": "NetwatchDown", "receiver": "critical-alerts", "alerts": 1,
    "forwarded": null, "payload": { "...": "original Alertmanager payload" }
  }],
  "total": 1, "limit": 20, "offset": 0
}
```

`forwarded`: `null` = forwarding disabled, `true`/`false` = Telegram result.

---

### Observability (Grafana / Prometheus)

#### GET /api/v1/observability

Any valid token. Probes each service (Grafana `/api/health`, Prometheus
`/-/healthy`; 2 s timeout, no redirects, no body returned) and reports whether
its response forbids framing. Used by the web UI ([WEB.md](WEB.md)).

```json
{ "services": [
  { "id": "grafana", "name": "Grafana", "url": null, "default_port": 3000,
    "pages": [{ "label": "Resumen de red", "path": "/d/netwatch-overview?orgId=1&kiosk" }],
    "health": { "status": "up", "embeddable": true, "detail": "Grafana responde correctamente." } },
  { "id": "prometheus", "name": "Prometheus", "url": "http://localhost:9090", "default_port": 9090,
    "pages": [{ "label": "Consultas", "path": "/graph" }],
    "health": { "status": "down", "embeddable": null, "detail": "Netwatch no puede conectar con Prometheus. ..." } }
] }
```

(`pages` shortened: Grafana has 4 shortcuts, Prometheus 4.)

- `url`: browser URL from `observability.<id>.url` / `NETWATCH_<ID>_URL`;
  `null` means "same host as the UI with `default_port`".
- `health.status`: `up` (2xx), `error` (other HTTP status), `down` (no
  connection or timeout). `embeddable`: `false` if `X-Frame-Options` is
  `deny`/`sameorigin` or `frame-ancestors` is only `'none'` or `'self'`;
  `null` when unknown.
- The probed address (`internal_url`) is never returned.
- These URLs come only from configuration, so the probe does not go through
  the `ssrf` policy (which blocks loopback by default).

### Telegram

Sending requires `telegram.enabled: true` plus `TELEGRAM_BOT_TOKEN` and
`TELEGRAM_CHAT_ID`; otherwise send endpoints return **503**. Sends are a single
attempt (no retry). Errors: **400** Telegram rejected the message (e.g. invalid
HTML; Telegram's description is included), **502** Telegram answered with an
error or could not be reached, **504** it did not answer (since 2026-12-31; until
then, 502): the message may be there, so look at the chat before sending it again.
Error bodies never contain the bot token. See [TELEGRAM.md](TELEGRAM.md).

#### GET /api/v1/telegram/status

```json
{ "configured": true, "chat": "••••••••7890", "parse_mode": "HTML",
  "forward_alertmanager": false, "max_chars": 4096 }
```

When not configured: `{"configured": false, "forward_alertmanager": false, "max_chars": 4096}`.

#### POST /api/v1/telegram/messages

Custom message to the configured chat/channel. **Role: Operator.**

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `text` | string | — | Required; 1–4096 characters after trimming |
| `format` | string | `"text"` | `text` (HTML-escaped, delivered literally) or `html` (Telegram HTML subset, sent as is) |
| `disable_notification` | bool | `false` | Deliver silently |

**Response:** `{"status": "sent", "chars": 42}`

#### POST /api/v1/telegram/alertmanager

Body: an Alertmanager webhook payload (same schema as the webhook, at least
one alert). Formats it exactly like webhook forwarding and sends it.
**Role: Operator.**

With `?dry_run=true` nothing is sent and any authenticated user may call it;
works without Telegram configured.

**Response:** `{"status": "sent" | "preview", "text": "🔥 <b>[FIRING:1] NetwatchDown</b>\n..."}`

---

### Error Responses

What netwatch refuses is answered with JSON, `{"error": "..."}`:

| Status | Example of `error` |
|--------|--------------------|
| `400 Bad Request` | `timeout_ms must be between 1 and 60000` |
| `401 Unauthorized` | `Unauthorized` |
| `403 Forbidden` | `Forbidden` (the role is not enough); for an agent token, `Forbidden: agent tokens can only send to /api/v1/agents/*` |
| `404 Not Found` | `incident not found` (nothing has that id) |
| `429 Too Many Requests` | `Too many requests: try again in 42 s` |
| `503 Service Unavailable` | `Internal server error` (the database failed) |

A request that cannot be read is answered in **plain text**, not JSON:

| Status | When | Body |
|--------|------|------|
| `400 Bad Request` | The body is not valid JSON | `Failed to parse the request body as JSON: …` |
| `400 Bad Request` | A query parameter of another type, such as `limit=abc` | `Failed to deserialize query string: …` |
| `413 Payload Too Large` | The body is too large | `Failed to buffer the request body: length limit exceeded` |
| `415 Unsupported Media Type` | `Content-Type` is not `application/json` | ``Expected request with `Content-Type: application/json` `` |
| `422 Unprocessable Entity` | A field is missing or of another type | ``Failed to deserialize the JSON body into the target type: missing field `target` at line 1 column 2`` |

A path that does not exist (`404`) and a method that a path does not take (`405`) have an empty body.

---

## Rate Limiting

By default each client may make 100 requests every 60 seconds (`rate_limit`). A client is its TCP
address, and `X-Forwarded-For` counts only from `rate_limit.trusted_proxies`; with `key_type: user`
it is the user of the token. `/health` and `/metrics` are excluded by default.

One request more gets a `429`, with the seconds left until the next window in the `Retry-After`
header:

```json
{ "error": "Too many requests: try again in 42 s" }
```

Requests without a valid token have a count of their own, with the same limit: over it they get a
`429` instead of a `401`, whatever their path. In IPv6 it is one for each /64 network, because whoever has
an address usually has the rest. The log has one line for each request that is refused within the limit,
and one for each client that goes over it in a window.

---

## CORS

Netwatch sends no CORS headers: a browser does not let a page of another origin (another host or port)
read the API. The web UI is served by netwatch itself, and programs such as `curl` are not affected.

---

## Versioning

No API versioning is currently implemented. Breaking changes may occur.

---

## See Also

- [CONFIGURATION.md](CONFIGURATION.md) - Configuration options
- [OPERATIONS.md](OPERATIONS.md) - Operational procedures
- [README.md](../README.md) - Quick start guide