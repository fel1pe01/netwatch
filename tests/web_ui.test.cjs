"use strict";

const { test, before, beforeEach, after } = require("node:test");
const assert = require("node:assert/strict");
const { randomBytes } = require("node:crypto");
const { createServer } = require("node:http");
const { mkdirSync, readFileSync } = require("node:fs");
const { join } = require("node:path");
const { chromium } = require("playwright");

const token = randomBytes(24).toString("hex");
const assets = {
  "/": ["text/html; charset=utf-8", "index.html"],
  "/ui/app.js": ["text/javascript; charset=utf-8", "app.js"],
  "/ui/style.css": ["text/css; charset=utf-8", "style.css"],
};
const fixture = {
  nodes: [
    { id: "router", label: "Router", node_type: "device", state: "online", properties: {} },
    { id: "interface", label: "<img src=x onerror=alert(1)>", node_type: "interface", state: "offline", properties: {} },
  ],
  edges: [{ source: "router", target: "interface", edge_type: "contains", provenance: "discovery" }],
};
const receivedFixture = {
  items: [{
    id: 7, received_at: "2026-01-01T00:00:00Z", status: "firing", alertname: "NetwatchDown", receiver: "critical-alerts", alerts: 1, forwarded: null,
    payload: { status: "firing", groupLabels: { alertname: "NetwatchDown" }, alerts: [{ status: "firing", labels: { alertname: "NetwatchDown" }, annotations: {} }] },
  }],
  total: 1, limit: 20, offset: 0,
};
// Three sites check the same target; nobody reaches the other one.
const siteRow = (target, site_id, up, scope, avg, diff, availability) => ({
  target, protocol: "icmp", site_id, up, scope, agents: 1, samples: 20, availability_pct: availability,
  availability_diff_pct: availability - 100, avg_latency_ms: avg, latency_diff_ms: diff,
  p95_latency_ms: avg === null ? null : Math.round(avg) + 1, last_observed_at: "2026-01-01T00:00:00Z",
});
const compareFixture = {
  window: "1h", since: "2026-01-01T00:00:00Z", targets: 2, total: 5, limit: 500, offset: 0,
  items: [
    siteRow("192.0.2.10", "madrid", true, "partial", 10, 0, 100),
    siteRow("192.0.2.10", "lisboa", true, "partial", 25, 15, 100),
    siteRow("192.0.2.10", "<b>paris</b>", false, "partial", 60.07, 50.07, 75),
    siteRow("192.0.2.99", "lisboa", false, "down", null, null, 0),
    siteRow("192.0.2.99", "madrid", false, "down", null, null, 0),
  ],
};
const agentsFixture = {
  total: 2, stale_after_seconds: 120, items: [
    { agent_id: "agent-madrid", site_id: "madrid", status: "online", version: "0.1.0", buffered: 0, results_received: 40, events_received: 1, topology_nodes: 1, last_seen_at: "2026-01-01T00:00:00Z" },
    { agent_id: "agent-paris", site_id: "paris", status: "stale", version: "0.1.0", buffered: 12, results_received: 20, events_received: 0, topology_nodes: null, last_seen_at: "2026-01-01T00:00:00Z" },
  ],
};
// One answer per resource whose items hold others, as the server returns them.
const nestedFixtures = {
  "/api/v1/subnets": { total: 1, items: [{ id: "subnet-1", cidr: "192.0.2.0/24", evidence: "routing_table", confidence: 1, interfaces: ["iface-eth0", "iface-eth1"], observed_at: "2026-01-01T00:00:00Z" }] },
  "/api/v1/gateways": { total: 1, items: [{ id: "gateway-192.0.2.1", ip: "192.0.2.1", interface: "eth0", default: true, state: "online", serves: ["device-eth0"], dependents: [], observed_at: "2026-01-01T00:00:00Z", last_check: { success: true, latency_ms: 3, packet_loss_pct: 0, observed_at: "2026-01-01T00:00:00Z" } }] },
  "/api/v1/vlans": { total: 2, items: [{ vlan_id: 10, names: ["users"], devices: [{ target_id: "core-sw-1", name: "users", egress_if_indexes: [2, 7], untagged_if_indexes: [2], pvid_if_indexes: [2], observed_at: "2026-01-01T00:00:00Z" }], local_interfaces: [{ interface: "eth0.10", parent: "eth0" }] }, { vlan_id: 30, names: [], devices: [], local_interfaces: [{ interface: "moved", parent: null }] }] },
  "/api/v1/inventory/drift": { compared_at: "2026-01-01T00:00:00Z", enabled: true, listed: 1, as_expected: 0, summary: { different: 1 }, truncated: false, failures: [], items: [{ kind: "different", entity_type: "interface", name: "eth0", entity_id: "iface-eth0", field: "mtu", expected: "1500", actual: "1400", detail: null, since: null, confirmed: false }] },
  "/api/v1/anomalies": { total: 1, limit: 50, offset: 0, items: [{ id: "a-1", severity: "warning", kind: "spike", entity_id: "web", protocol: "http", description: "Sudden increase of latency", started_at: "2026-01-01T00:00:00Z", ended_at: null, false_positive: null, feedback_by: null }] },
  "/api/v1/neighbors": { total: 1, limit: 50, offset: 0, items: [{ interface: "eth0", address: "192.0.2.9", mac: null, previous_mac: null, mac_changed_at: "2026-01-01T00:00:00Z", router: false, reachable: true, first_seen: "2026-01-01T00:00:00Z", last_seen: "2026-01-01T00:00:00Z", present: true }] },
  "/api/v1/incidents/hypotheses": { total: 2, limit: 50, offset: 0, since: "2026-01-01T00:00:00Z", hypotheses: [
    { id: "h1", basis: "observed", entity_id: "gw", entity_type: "gateway", entity_label: "gw", summary: "gw is down, and so are the 2 that need it", confidence: 0.8333, evidence: [], symptoms: [{ entity_id: "web" }, { entity_id: "<i>db</i>" }, { entity_id: "web" }], started_at: "2026-01-01T00:00:00Z", ended_at: null, confirmed: true, confirmed_by: "ops", confirmed_at: "2026-01-01T00:00:00Z" },
    { id: "h2", basis: "correlated", entity_id: "switch", entity_type: "device", entity_label: "switch", summary: "switch may be down", confidence: 0.4, evidence: [], symptoms: [], started_at: "2026-01-01T00:00:00Z", ended_at: "2026-01-01T01:00:00Z", confirmed: false, confirmed_by: null, confirmed_at: null },
  ] },
  "/api/v1/alerts/rules": { enabled: false, interval: 60, total: 2, items: [
    { id: "slow", name: "<b>Lento</b>", description: null, enabled: true, entity_type: "service", protocol: "http", condition: { type: "failure_rate", threshold: 0.125, window_seconds: 300 }, severity: "warning", cooldown_seconds: 60, labels: {}, firing: [
      { entity_id: "web", protocol: "http", state: "open", since: "2026-01-01T00:00:00Z", incident_id: "i-1" }, { entity_id: "db", protocol: "http", state: "deferred", since: "2026-01-01T00:00:00Z", incident_id: null },
    ] },
    { id: "new", name: "De una versión posterior", description: null, enabled: false, entity_type: "device", protocol: null, condition: { type: "something_else" }, severity: "critical", cooldown_seconds: 0, labels: {}, firing: [] },
  ], truncated: true },
  "/api/v1/events": { total: 2, limit: 50, offset: 0, items: [
    { id: "e-1", event_type: "check_failed", event_ts: "2026-01-01T00:00:00Z", severity: "warning", state: "pending", entity_id: "web", entity_type: "service", source: "monitoring", correlation_id: null,
      evidence: JSON.stringify({ check_result: { target: "<b>web</b>", success: false, latency_ms: 1234.567, error: null }, threshold: null, topology_diff: { added_nodes: ["a", "b", "c", "d", "e", "f"], removed_nodes: [] } }) },
    { id: "e-2", event_type: "of_a_later_version", event_ts: "2026-01-01T00:00:00Z", severity: "info", state: "pending", entity_id: "web", entity_type: "service", source: "monitoring", correlation_id: null, evidence: "{" },
  ] },
  "/api/v1/slo": { window: "24h", report: { entity_id: "web", total_checks: 100000, successful_checks: 99999, excluded_maintenance_checks: 0, status: "ok", availability: 0.99999, error_budget: { target: 0.999, availability: 0.99999, consumed_ratio: 0.01, remaining_ratio: 0.99 }, latency_ms: { samples: 9, p50: 9, p95: 12, p99: 48.3 }, packet_loss_pct: null, jitter_ms: null }, burn: { rate_1h: 7, rate_6h: 6.5, fast_burn_rate: 14.4, slow_burn_rate: 6, status: "slow_burn" } },
  "/api/v1/traffic/top": { window: "1h", by: "avg_bps", direction: "total", truncated: false, items: [{ target_id: "core-sw-1", device_name: "core", if_index: 7, if_name: "Gi1/0/7", if_descr: null, speed_bps: 1e9, samples: 12, first_sample_at: "2026-01-01T00:00:00Z", last_sample_at: "2026-01-01T01:00:00Z",
    inbound: { avg_bps: 1e6, peak_bps: 2e6, p95_bps: 2e6, volume_bytes: 45e7 }, outbound: { avg_bps: 5e5, peak_bps: 6e5, p95_bps: 6e5, volume_bytes: 2e8 }, total: { avg_bps: 1.5e6, peak_bps: 2.6e6, p95_bps: 2.5e6, volume_bytes: 65e7 }, avg_utilization_pct: 0.1 }] },
  "/api/v1/snmp/interfaces": { total: 1, limit: 50, offset: 0, items: [{ target_id: "core-sw-1", if_index: 7, if_name: "Gi1/0/7", if_descr: "uplink", if_type: 6, if_mtu: 1500, speed_bps: 1e9, admin_status: 1, oper_status: 7, in_octets: 1, out_octets: 1, counter_bits: 64, in_errors: 0, out_errors: 0, in_discards: 0, out_discards: 3, in_bps: 0, out_bps: null, observed_at: "2026-01-01T00:00:00Z", pvid: 10 }] },
  "/api/v1/timeline": { since: "2026-01-01T00:00:00Z", until: "2026-01-02T00:00:00Z", limit: 100, truncated: false, items: [{ timestamp: "2026-01-01T00:00:00Z", kind: "anomaly", entity_id: "web", summary: "Anomaly: <b>latency</b> spike" }] },
  "/api/v1/topology/snapshots": { total: 1, limit: 50, offset: 0, items: [{ id: "version-1", timestamp: "2026-01-01T00:00:00Z", nodes: 7, edges: 6 }] },
  "/api/v1/snmp/neighbors": { total: 1, limit: 50, offset: 0, items: [{ target_id: "core-sw-1", local_port_num: 7, remote_index: 1, local_if_index: 7, local_port: "Gi1/0/7", chassis_id: null, port_id: "eth0", port_descr: null, sys_name: "server-1", sys_descr: null, observed_at: "2026-01-01T00:00:00Z" }] },
  "/api/v1/capacity/devices": { window: "7d", items: [{ target_id: "core-sw-1", device_name: "core", resources: [
    { resource: "cpu", threshold_pct: 80, status: "growing", buckets: 100, current_pct: 61.23456, headroom_pct: 18.76544, last_24h_pct: 60.5, fit: { model: "weekly", n: 100, slope_per_day: 1.5, intercept: 50, r2: 0.98, slope_se_per_day: 0.1 }, time_to_threshold: { days: 12.51, days_low: 11, days_high: null } },
    { resource: "memory", threshold_pct: 85, status: "insufficient_data", buckets: 3, current_pct: null, headroom_pct: null, fit: null, time_to_threshold: null },
  ] }] },
  "/api/v1/snmp/devices/history": { total: 1, limit: 200, items: [{ observed_at: "2026-01-01T00:00:00Z", cpu_load_percent: 40, memory_used_bytes: 4e9, memory_total_bytes: 16e9 }] },
  "/api/v1/flows/top": { enabled: false, window: "1h", group: "src", by: "bytes", total: { bytes: 2e6, packets: 10, flows: 2 }, other: { bytes: 0, packets: 0, flows: 0 }, items: [{ src: "192.0.2.10", bytes: 1500000, packets: 9, flows: 1, share_pct: 75, avg_bps: 3333, last_seen_at: "2026-01-01T00:00:00Z" }] },
};
// How everything is now (GET /api/v1/overview), the worst first
const entity = (id, health, more = {}) => ({
  id, entity_type: "Service", name: null, protocol: "tcp", target: `${id}.example`, health, since: null, checked_at: "2026-01-01T00:06:00Z", latency_ms: 5, error: null, silenced: false, ...more,
});
const overviewView = (entities, more = {}) => ({
  now: "2026-01-01T00:06:00Z", entities: { total: entities.length, items: entities },
  health: ["down", "failing", "recovering", "degraded", "unknown", "up"].map((health) => ({ health, count: entities.filter((one) => one.health === health).length })),
  incidents: { total: 0, open: 0, items: [] }, anomalies: 0, silences: 0, failing_jobs: [], silent_agents: [], storage: null, ...more,
});
// What the server says of something that has no results
const nothingKnown = {
  "/api/v1/overview": overviewView([]),
  "/api/v1/slo": { window: "24h", report: { total_checks: 0, successful_checks: 0, status: "no_data", availability: null, latency_ms: null, packet_loss_pct: null, jitter_ms: null }, burn: {} },
};
// What is known of a switch: checks of two protocols, the last ones first, and one of each failed.
const switchCheck = (minute, protocol, latency_ms, error = null) => ({
  id: `${protocol}-${minute}`, entity_id: "core-sw-1", entity_type: "Device", target: "192.0.2.10", protocol, success: error === null, latency_ms, error,
  packet_loss_pct: protocol === "icmp" ? 0 : null, jitter_ms: null, observed_at: `2026-01-01T00:0${minute}:00Z`,
});
const detailFixtures = {
  "/api/v1/overview": overviewView([
    entity("core-sw-1", "down", { entity_type: "Device", protocol: "icmp", since: "2026-01-01T00:03:00Z", error: "3 of 5 lost", silenced: true }),
    entity("core-sw-1", "up", { entity_type: "Device", protocol: "snmp" }), // the same id in two ways: the worst counts
  ], { incidents: { total: 2, open: 1, items: [] } }),
  "/api/v1/topology": {
    nodes: [
      { id: "core-sw-1", label: "core", node_type: "device", state: "degraded", properties: { vendor: "<b>Example</b>", tags: ["core", "rack4"], ports: 48 } },
      { id: "gateway-192.0.2.1", label: "192.0.2.1", node_type: "gateway", state: "online", properties: {} },
      { id: "web/shop", label: "Shop", node_type: "service", state: "offline", properties: {} },
    ],
    edges: [
      { source: "core-sw-1", target: "gateway-192.0.2.1", edge_type: "depends_on", provenance: "routing_table" },
      { source: "web/shop", target: "core-sw-1", edge_type: "depends_on", provenance: "config" },
      { source: "web/shop", target: "gateway-192.0.2.1", edge_type: "depends_on", provenance: "routing_table" },
    ],
  },
  "/api/v1/checks": { total: 9, limit: 200, offset: 0, items: [
    switchCheck(6, "snmp", 12), switchCheck(5, "snmp", 10), switchCheck(4, "icmp", 1), switchCheck(4, "snmp", null, "timeout <i>after</i> 2 tries"), switchCheck(3, "icmp", 40, "3 of 5 lost"),
    switchCheck(3, "snmp", 8), switchCheck(2, "icmp", 3), switchCheck(2, "snmp", 10), switchCheck(1, "icmp", 1),
  ] },
  "/api/v1/slo": { window: "24h", report: { entity_id: "core-sw-1", total_checks: 100000, successful_checks: 99999, status: "ok", availability: 0.99999, latency_ms: { p50: 9, p95: 12, p99: 48.3 }, packet_loss_pct: 2.5, jitter_ms: 0.2 }, burn: {} },
  "/api/v1/incidents": { total: 7, limit: 50, offset: 0, items: [{ id: "i-1", title: "Check failed: core", severity: "critical", state: "open", created_at: "2026-01-01T00:04:00Z", resolved_at: null }, { id: "i-2", title: "Old one", severity: "warning", state: "closed", created_at: "2026-01-01T00:00:00Z", resolved_at: "2026-01-01T00:01:00Z" }, { id: "i-3", title: "Seen", severity: "warning", state: "acknowledged", created_at: "2026-01-01T00:00:00Z", resolved_at: null }] },
  "/api/v1/anomalies": { total: 1, limit: 50, offset: 0, items: [{ id: "a-1", severity: "warning", kind: "spike", entity_id: "core-sw-1", protocol: "icmp", description: "Sudden increase of latency", started_at: "2026-01-01T00:03:00Z", ended_at: "2026-01-01T00:04:00Z" }] },
  "/api/v1/timeline": { truncated: false, limit: 50, items: [{ timestamp: "2026-01-01T00:04:00Z", kind: "incident", entity_id: "core-sw-1", summary: "Incident opened (critical): Check failed: core" }] },
  "/api/v1/snmp/devices/history": { total: 2, limit: 200, items: [{ observed_at: "2026-01-01T00:05:00Z", cpu_load_percent: 60, memory_used_bytes: 8e9, memory_total_bytes: 16e9 }, { observed_at: "2026-01-01T00:00:00Z", cpu_load_percent: 40, memory_used_bytes: 4e9, memory_total_bytes: 16e9 }] },
  "/api/v1/snmp/interfaces": { items: [{ target_id: "core-sw-1", if_index: 7, if_name: "Gi1/0/7", speed_bps: 1e9, in_bps: 1500000 }] },
};
const incident = (id, state, more = {}) => ({
  id, title: `Check failed: ${id}`, severity: "critical", state, entity_id: id, entity_type: "service", description: "3 of 5 lost", created_at: "2026-01-01T00:04:00Z",
  acknowledged_by: null, resolved_at: null, resolved_by: null, transitions: [], ...more,
});
const cause = (id, more = {}) => ({
  id, basis: "observed", entity_id: "gw", entity_type: "gateway", entity_label: "gw", summary: `${id} is down`, confidence: 0.8, evidence: [], symptoms: [{ entity_id: "web" }],
  started_at: "2026-01-01T00:00:00Z", ended_at: null, confirmed: false, confirmed_by: null, confirmed_at: null, ...more,
});
const PCAP = Buffer.from([0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00, 0xff, 0x00]);
const captureRow = (id, state, more = {}) => ({
  id, state, interface: "eth0", filter: "tcp and port 443", payload: false, duration_seconds: 30, max_bytes: 10485760, reason: `motivo ${id}`, requested_by: "root",
  started_at: "2026-01-01T00:00:00Z", ended_at: null, stopped_by: null, packets: 0, bytes: 0, error: null, expires_at: null, deleted_at: null, deleted_by: null, ...more,
});
const capturesView = (items, more = {}) => ({
  enabled: true, interfaces: ["eth0", "any"], max_duration_seconds: 300, max_bytes: 10485760, allow_payload: false, retention_hours: 24, items, total: items.length, limit: 50, offset: 0, ...more,
});
const mock = { captures: null, captureCalls: [], telegramConfigured: true, failSend: false, sent: [], observability: null, agents: { total: 0, items: [] }, detail: false, broken: null, slow: null, asked: [], overview: null, checks: null, incidents: null, causes: [], done: [], refuse: null, found: null };

// GET /api/v1/observability as the server returns it.
function observabilityView({ url, status = "up", embeddable = true, detail = "Grafana responde correctamente." }) {
  return { services: [
    { id: "grafana", name: "Grafana", url, default_port: 3000,
      pages: [{ label: "Resumen de red", path: "/service" }, { label: "Incidentes y operaciones", path: "/service-ops" }],
      health: { status, embeddable, detail } },
    { id: "prometheus", name: "Prometheus", url: null, default_port: 9090,
      pages: [{ label: "Consultas", path: "/graph" }], health: { status: "down", embeddable: null, detail: "Netwatch no puede conectar con Prometheus." } },
  ] };
}
let server;
let browser;
let base;

// What an operator can do, with incidents, silences and anomalies above all: `mock.done` has what was asked for
function operate(req, res, path) {
  let raw = "";
  req.on("data", (chunk) => { raw += chunk; });
  req.on("end", () => {
    const body = raw ? JSON.parse(raw) : null;
    mock.done.push({ method: req.method, path, body });
    if (mock.refuse) return reply(res, ...mock.refuse);
    if (path === "/api/v1/checks/run") return reply(res, 200, { entity_id: body.entity_id, finished: true, results: [], ...mock.found });
    const [, id, action] = /^\/api\/v1\/incidents\/([^/]+)\/(.+)$/.exec(path) || [];
    if (!id) return reply(res, 200, { status: "ok" });
    if (action === "hypothesis/confirm") {
      Object.assign(mock.causes.find((one) => one.id === body.hypothesis_id), { confirmed: body.confirmed, confirmed_by: "ops" });
    } else {
      const one = mock.incidents.find((other) => other.id === id), to = { acknowledge: "acknowledged", resolve: "resolved", close: "closed" }[action];
      one.transitions.push({ from: one.state, to, timestamp: "2026-01-01T00:05:00Z", actor: "ops", reason: body.reason ?? null });
      Object.assign(one, { state: to, acknowledged_by: to === "acknowledged" ? "ops" : one.acknowledged_by });
    }
    return reply(res, 200, { status: "ok" });
  });
}

function reply(res, status, data) {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(data));
}

// With LATE=<milliseconds>, each answer takes up to that: a test that does not wait for what it looks at fails then.
// So does what the browser itself tells the page a moment later: that a window has closed, or another address
const late = Number(process.env.LATE || 0);

function tellLate(ms) {
  const wait = window.setTimeout.bind(window), listen = EventTarget.prototype.addEventListener;
  EventTarget.prototype.addEventListener = function (type, listener, ...how) {
    const told = ["close", "hashchange"].includes(type) ? function (event) { wait(() => listener.call(this, event), ms); } : listener;
    return listen.call(this, type, told, ...how);
  };
}

before(async () => {
  server = createServer(async (req, res) => {
    if (late) await new Promise((resolve) => setTimeout(resolve, Math.random() * late));
    if (res.destroyed) return; // given up meanwhile
    const url = new URL(req.url, "http://localhost");
    if (assets[url.pathname]) {
      const [type, name] = assets[url.pathname];
      res.writeHead(200, {
        "content-type": type,
        "content-security-policy": "default-src 'self'; frame-src http: https:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
      });
      res.end(readFileSync(join(__dirname, "..", "web", name)));
      return;
    }
    if (url.pathname === "/service" || url.pathname === "/service-ops") {
      res.writeHead(200, { "content-type": "text/html" });
      res.end(`<!doctype html><title>Servicio de prueba</title><p>Servicio de prueba ${url.pathname}</p>`);
      return;
    }
    if (url.pathname === "/health") return reply(res, 200, { status: "ok" });
    if (req.headers.authorization !== `Bearer ${token}`) return reply(res, 401, { error: "Unauthorized" });
    if (mock.detail) mock.asked.push(url);
    if (mock.slow && url.pathname === mock.slow.path) {
      const { arrived, givenUp, until } = mock.slow;
      res.on("close", () => { if (!res.writableEnded) givenUp?.(); });
      arrived?.();
      await until;
    }
    if (url.pathname === mock.broken) return reply(res, 503, { error: "Internal server error" });
    if (mock.incidents && /^\/api\/v1\/(incidents|silences|anomalies)/.test(url.pathname)) {
      if (req.method !== "GET") return operate(req, res, url.pathname);
      const [, id, causes] = /^\/api\/v1\/incidents(?:\/([^/]+))?(\/hypotheses)?$/.exec(url.pathname) || [];
      if (url.pathname.endsWith("/report") && url.searchParams.get("format") === "markdown") {
        res.writeHead(200, { "content-type": "text/markdown; charset=utf-8" });
        return res.end(`# Incident report ${url.pathname.split("/").at(-2)}`);
      }
      if (causes) return reply(res, 200, { incident_id: id, total: mock.causes.length, hypotheses: mock.causes });
      if (id) return reply(res, 200, mock.incidents.find((one) => one.id === id));
      if (url.pathname === "/api/v1/incidents") return reply(res, 200, { items: mock.incidents, total: mock.incidents.length, limit: 50, offset: 0 });
    }
    if (url.pathname === "/api/v1/checks/run") return operate(req, res, url.pathname);
    const about = url.searchParams.get("entity_id") || url.searchParams.get("target_id");
    if (mock.detail && (about === "core-sw-1" || url.pathname === "/api/v1/topology") && detailFixtures[url.pathname]) return reply(res, 200, detailFixtures[url.pathname]);
    if (about === "core-sw-2" && mock.second?.[url.pathname]) return reply(res, 200, mock.second[url.pathname]);
    if (mock.detail && about) return reply(res, 200, nothingKnown[url.pathname] || { items: [], total: 0, limit: 50, offset: 0 });
    if (url.pathname === "/api/v1/agents/results") return reply(res, 200, { total: 1, limit: 50, offset: 0, items: [{ agent_id: "agent-madrid", site_id: "madrid", entity_id: "web", success: true }] });
    if (url.pathname === "/api/v1/topology") return reply(res, 200, fixture);
    if (url.pathname === "/api/v1/agents") return reply(res, 200, mock.agents);
    if (url.pathname === "/api/v1/agents/topology" && url.searchParams.get("agent_id") === "agent-madrid") {
      return reply(res, 200, { agent_id: "agent-madrid", site_id: "madrid", received_at: "2026-01-01T00:00:00Z", nodes: [{ id: "remote", label: "eth-madrid", node_type: "interface", state: "online", properties: {} }], edges: [] });
    }
    if (url.pathname === "/api/v1/sites/compare" && url.searchParams.get("window") === "1h") return reply(res, 200, compareFixture);
    if (url.pathname === "/api/v1/telegram/status") {
      return reply(res, 200, mock.telegramConfigured
        ? { configured: true, chat: "••••7890", parse_mode: "HTML", forward_alertmanager: false, max_chars: 4096 }
        : { configured: false, forward_alertmanager: false, max_chars: 4096 });
    }
    if (url.pathname === "/api/v1/alerts/received") return reply(res, 200, receivedFixture);
    if (nestedFixtures[url.pathname]) return reply(res, 200, nestedFixtures[url.pathname]);
    if (url.pathname.startsWith("/api/v1/captures")) {
      if (!mock.captures) return reply(res, 403, { error: "Forbidden" });
      const [, id, action] = /^\/api\/v1\/captures(?:\/([^/]+))?(?:\/([^/]+))?$/.exec(url.pathname);
      if (req.method === "GET" && !id) return reply(res, 200, mock.captures);
      let raw = "";
      req.on("data", (chunk) => { raw += chunk; });
      req.on("end", () => {
        mock.captureCalls.push({ method: req.method, path: url.pathname, body: raw ? JSON.parse(raw) : null });
        const row = mock.captures.items.find((item) => item.id === id);
        if (action === "pcap") {
          if (row.packets === 1) return reply(res, 409, { error: "this capture has no file" });
          res.writeHead(200, { "content-type": "application/vnd.tcpdump.pcap" });
          return res.end(PCAP);
        }
        if (action === "stop") Object.assign(row, { state: "completed", stopped_by: "request", packets: 5, bytes: 480 });
        if (req.method === "DELETE") Object.assign(row, { state: "deleted", deleted_by: "root" });
        if (!id) mock.captures.items.unshift(captureRow("new", "running", { started_at: new Date().toISOString() }));
        return reply(res, id ? 200 : 202, row || mock.captures.items[0]);
      });
      return;
    }
    if (url.pathname === "/api/v1/observability") return reply(res, 200, mock.observability);
    if (url.pathname.startsWith("/api/v1/telegram/") && req.method === "POST") {
      let raw = "";
      req.on("data", (chunk) => { raw += chunk; });
      req.on("end", () => {
        const body = JSON.parse(raw);
        const dryRun = url.searchParams.get("dry_run") === "true";
        if (!dryRun) mock.sent.push({ path: url.pathname, body });
        if (!dryRun && mock.failSend) return reply(res, 502, { error: "Telegram API error: Bad Gateway" });
        if (url.pathname === "/api/v1/telegram/alertmanager") {
          const name = body.alerts?.[0]?.labels?.alertname || "alert";
          return reply(res, 200, { status: dryRun ? "preview" : "sent", text: `🔔 <b>[FIRING:1] ${name}</b>\n<i>vista</i>` });
        }
        return reply(res, 200, { status: "sent", chars: body.text.length });
      });
      return;
    }
    if (url.pathname === "/api/v1/interfaces" && url.searchParams.get("limit") === "2") {
      const offset = Number(url.searchParams.get("offset") || 0);
      return reply(res, 200, { items: [{ id: `dev-${offset}`, present: true, last_seen: "2026-01-01T00:00:00Z" }, { id: `dev-${offset + 1}`, present: false }], total: 5, limit: 2, offset });
    }
    if (url.pathname === "/api/v1/overview") return reply(res, 200, mock.overview || overviewView([entity("router", "up"), entity("db", "failing")]));
    if (url.pathname === "/api/v1/checks" && mock.checks) return reply(res, 200, { items: mock.checks, total: mock.checks.length, limit: 50, offset: 0 });
    if (url.pathname === "/api/v1/checks") return reply(res, 200, { items: [{ entity_id: "router", latency_ms: 12, observed_at: "2026-01-01T00:00:00Z" }], total: 1 });
    if (url.pathname === "/api/v1/snmp/interfaces/history") return reply(res, 200, { items: [{ observed_at: "2026-01-01T00:00:00Z", in_bps: 42, out_bps: 24 }], total: 1 });
    if (url.pathname === "/api/v1/silences" && req.method === "POST") return reply(res, 201, { id: "silence-1", reason: "mantenimiento" });
    if (url.pathname === "/api/v1/silences/silence-1" && req.method === "DELETE") return reply(res, 200, { id: "silence-1", cancelled: true });
    if (url.pathname.startsWith("/api/v1/")) return reply(res, 200, { items: [], total: 0, limit: 50, offset: 0 });
    return reply(res, 404, { error: "not found" });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  base = `http://127.0.0.1:${server.address().port}`;
  browser = await chromium.launch({ headless: true });
  if (!late) return;
  const newPage = browser.newPage.bind(browser);
  browser.newPage = async (options) => {
    const page = await newPage(options);
    await page.addInitScript(tellLate, late);
    return page;
  };
});

// A test may end when its page has just asked for something, which would get here with the next one, that counts
// what it is asked for: it waits until the connections of that page are over
beforeEach(async () => {
  const open = () => new Promise((resolve) => server.getConnections((_, count) => resolve(count)));
  while (await open()) await new Promise((resolve) => setTimeout(resolve, 2));
});

after(async () => {
  if (browser) await browser.close();
  if (server) await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
});

async function openPage(t) {
  const page = await browser.newPage();
  t.after(() => page.close());
  await page.goto(base);
  return page;
}

async function connect(page) {
  await page.locator("#token").fill(token);
  await page.locator("#connect").click();
  await page.getByText("Conectado", { exact: true }).waitFor();
}

// What the page was asking for has been answered, and what its buttons were doing has ended: after an action it is
// all read again, and that goes on when what the action says is already there
const settled = (page) => page.waitForFunction(() => !refreshing && !working.size);

// Moves the clock of the page, as if nobody touched it meanwhile. With a query on its way it would be another
// thing: that is the time that it has, and the automatic one is not made
async function later(page, ms) {
  await settled(page);
  await page.clock.runFor(ms);
}

// The browser closes a window, or goes back, and tells the page a moment later: what the page does then is not there
// yet. This waits until it has been told. The window is the one of an incident
async function told(page, event, action) {
  await page.evaluate((type) => {
    window.told = false;
    (type === "close" ? document.querySelector("#incident") : window).addEventListener(type, () => { window.told = true; }, { once: true });
  }, event);
  await action();
  await page.waitForFunction(() => window.told);
}
const leaveWindow = (page) => told(page, "close", () => page.keyboard.press("Escape"));
const goBack = (page) => told(page, "hashchange", () => page.goBack());

test("login rejects a missing token and displays authenticated summary", async (t) => {
  const page = await openPage(t);
  await page.getByText(/HTTP 401/).waitFor();
  await page.locator("#token").fill("invalid");
  await page.locator("#connect").click();
  await page.getByText(/HTTP 401/).waitFor();
  await connect(page);
  assert.equal(await page.locator("#summary .metric").count(), 6);
  assert.equal(await page.locator("#latency-chart svg circle").count(), 1);
  // Copied with something that is not seen
  await page.locator("#token").fill(`${token}\u200b`);
  await page.locator("#connect").click();
  await page.getByText("La cabecera o el token tienen caracteres que no se pueden enviar.", { exact: true }).waitFor();
  await connect(page);
  assert.equal(await page.locator("#notice").isHidden(), true);
});

const cards = (page, id) => page.locator(`#${id} .metric`).evaluateAll((all) => all.map((card) => [...card.children].map((part) => part.textContent).join(" | ")));

test("the first page tells what is wrong now, the worst first", async (t) => {
  const at = "2026-01-01T00:03:00Z", ongoing = { ...incident("db", "acknowledged", { acknowledged_by: "ana" }), transitions: undefined, description: undefined };
  mock.overview = overviewView([
    entity("db", "down", { name: "Base de datos", since: at, error: "connection <b>refused</b>" }), entity("web", "failing", { since: at, error: "HTTP 500", silenced: true }),
    entity("mail", "degraded", { since: at }), entity("cam", "unknown", { checked_at: null }), entity("router", "up"),
  ], { incidents: { total: 3, open: 2, items: [ongoing] } });
  t.after(() => { mock.overview = null; mock.broken = null; });
  const page = await openPage(t);
  await connect(page);
  assert.deepEqual(await cards(page, "summary"), [
    "Caídos | 1 | No responden", "Con problemas | 2 | Han fallado, se recuperan o tienen un incidente", "Sin datos recientes | 1 | Se deberían comprobar y no hay resultados",
    "Bien | 1 | De 5 que se comprueban", "Sin atender | 2 | De 3 incidentes en curso", "Netwatch | bien | Mide y guarda",
  ]);
  const since = await page.evaluate((date) => new Date(date).toLocaleString(), at), checked = await page.evaluate(() => new Date("2026-01-01T00:06:00Z").toLocaleString());
  assert.deepEqual(await rowTexts(page, "#troubled"), [
    ["db", "Base de datos", "caído", since, "connection <b>refused</b>", "tcp", checked, "—"], ["web", "—", "fallando", since, "HTTP 500", "tcp", checked, "sí"],
    ["mail", "—", "con incidentes", "—", "—", "tcp", checked, "—"], // it answers: `since` is when its last outage ended
    ["cam", "—", "sin datos", "—", "—", "tcp", "—", "—"],
  ]);
  assert.equal((await rowTexts(page, "#ongoing"))[0].slice(0, 4).join(" | "), "Check failed: db | crítica | atendido | db");
  assert.equal(await page.locator("#troubled a").first().getAttribute("href"), "#detail/db");

  // Netwatch itself, the worst first too
  const own = async (more) => {
    mock.overview = overviewView([entity("router", "up")], more);
    await page.locator("#refresh").click();
    await page.getByText("Conectado", { exact: true }).waitFor();
    return (await cards(page, "summary")).at(-1);
  };
  const silent = { silent_agents: [{ agent_id: "a", site_id: "lisboa", last_seen_at: at }] }, jobs = { failing_jobs: ["snmp", "dns"] };
  const noneDown = async () => [await page.locator("#summary .metric.good span").allTextContents(), await page.locator("#troubled").textContent()];
  assert.equal(await own({ ...silent }), "Netwatch | bien | Sin noticias de otros sitios: lisboa");
  assert.deepEqual(await noneDown(), [["Caídos"], "Todo lo que se comprueba responde (1)."]);
  assert.equal(await page.locator("#ongoing").textContent(), "No hay ningún incidente en curso.");
  // If it does not measure or store, that nothing fails is what was known before
  const before = [[], "Según los últimos resultados guardados, no falla nada (1)."];
  assert.equal(await own({ ...silent, ...jobs }), "Netwatch | con fallos | No terminan bien: snmp, dns");
  assert.deepEqual(await noneDown(), before);
  assert.equal(await own({ ...silent, ...jobs, storage: { failing_since: at, error: "database or disk is full" } }), `Netwatch | no puede guardar | Desde ${since}: database or disk is full. Lo demás es de antes.`);
  assert.deepEqual(await noneDown(), before);
  // Those that do not fit are counted, and one that nobody knows how it is spoils the good news too
  await own({ entities: { total: 4, items: [entity("cam", "unknown")] }, health: [{ health: "unknown", count: 3 }, { health: "up", count: 1 }] });
  assert.equal(await page.locator("#troubled-more").textContent(), "Hay 2 más: están en la lista de Detalle.");
  assert.deepEqual(await page.locator("#summary .metric.good span").allTextContents(), ["Netwatch"]);

  // Nothing to check yet, and nothing that could be read
  await own({});
  mock.overview = overviewView([]);
  await page.locator("#refresh").click();
  await page.locator("#troubled").getByText("Todavía no se comprueba nada").waitFor();
  mock.broken = "/api/v1/overview";
  await page.locator("#refresh").click();
  await page.getByText(/HTTP 503/).waitFor();
  assert.deepEqual((await cards(page, "summary")).map((card) => card.split(" | ").slice(1).join(" | ")), [...Array(5).fill("— | No se ha podido leer."), "responde | El aviso de arriba dice qué falla"]);
  assert.equal(await page.locator("#troubled").textContent(), "No se ha podido leer.");
  await page.route("**/api/v1/**", (route) => route.abort());
  await page.locator("#refresh").click();
  await page.locator("#summary").getByText("sin conexión").waitFor();
});

// A page where an operator can act on these incidents, and what the next question of the browser is answered
async function openIncidents(t, incidents, hash = "#incidents") {
  Object.assign(mock, { incidents, causes: [cause("gw"), cause("switch", { confirmed: true, confirmed_by: "ana" })], done: [], refuse: null });
  t.after(() => Object.assign(mock, { incidents: null, causes: [], refuse: null }));
  const page = await browser.newPage();
  t.after(() => page.close());
  await page.goto(`${base}/${hash}`);
  await connect(page);
  return page;
}

test("an incident is attended to from its row", async (t) => {
  const page = await openIncidents(t, [incident("db", "open"), incident("web", "resolved"), incident("old", "closed")]);
  const labels = () => page.locator("#data-result tbody tr").evaluateAll((all) => all.map((row) => [...row.cells].at(-1).textContent));
  assert.deepEqual(await labels(), ["ReconocerResolver", "Cerrar", ""]);
  // It can be given up when asked for the reason
  page.once("dialog", (dialog) => dialog.dismiss());
  await page.getByRole("button", { name: "Reconocer el incidente «Check failed: db»" }).click();
  assert.deepEqual(mock.done, []);
  page.once("dialog", (dialog) => { assert.match(dialog.message(), /^Reconocer el incidente «Check failed: db»/); dialog.accept(" lo miro "); });
  await page.getByRole("button", { name: "Reconocer el incidente «Check failed: db»" }).click();
  await page.locator("#data-result").getByText("atendido").waitFor();
  assert.deepEqual(await labels(), ["Resolver", "Cerrar", ""]);
  page.once("dialog", (dialog) => dialog.accept(""));
  await page.getByRole("button", { name: "Cerrar el incidente «Check failed: web»" }).click();
  await page.waitForFunction(() => document.querySelectorAll("#data-result .cell-actions button").length === 1);
  assert.deepEqual(mock.done, [
    { method: "POST", path: "/api/v1/incidents/db/acknowledge", body: { reason: "lo miro" } }, { method: "POST", path: "/api/v1/incidents/web/close", body: {} },
  ]);
  // Without the permission, it says so and the row stays
  mock.refuse = [403, { error: "Forbidden" }];
  page.once("dialog", (dialog) => dialog.accept(""));
  await page.getByRole("button", { name: "Resolver el incidente «Check failed: db»" }).click();
  await page.getByText("«Resolver el incidente «Check failed: db»» no se ha podido hacer: HTTP 403: tu token no tiene permiso para esto").waitFor();
  assert.deepEqual(await labels(), ["Resolver", "", ""]);
  // Done, although what is on the screen does not show it
  Object.assign(mock, { refuse: null, broken: "/api/v1/incidents" });
  t.after(() => { mock.broken = null; });
  page.once("dialog", (dialog) => dialog.accept(""));
  await page.getByRole("button", { name: "Resolver el incidente «Check failed: db»" }).click();
  await page.getByText("«Resolver el incidente «Check failed: db»» se ha hecho.", { exact: true }).waitFor();
  assert.match(await page.locator("#stale").textContent(), /^No se pudo actualizar.*HTTP 503/);
  assert.equal(mock.done.at(-1).path, "/api/v1/incidents/db/resolve");
});

test("how each action went is said, although another one ends meanwhile", async (t) => {
  const page = await openIncidents(t, [incident("db", "open"), incident("web", "open")]);
  const attend = async (what, id) => {
    page.once("dialog", (question) => question.accept(""));
    await page.getByRole("button", { name: `${what} el incidente «Check failed: ${id}»` }).click();
  };
  const said = (...lines) => page.waitForFunction((expected) => document.getElementById("notice").textContent === expected, lines.join("\n"));
  const failed = (what, id) => `«${what} el incidente «Check failed: ${id}»» no se ha podido hacer: HTTP 409: invalid transition`;
  // The first one is done and waits for the page, which cannot be read. The second one cannot be done
  const reads = slow(t, "/api/v1/incidents");
  await attend("Reconocer", "db");
  while (!mock.done.length) await page.waitForTimeout(5);
  Object.assign(mock, { refuse: [409, { error: "invalid transition" }], broken: "/api/v1/incidents" });
  t.after(() => { mock.broken = null; });
  await attend("Reconocer", "web");
  await said(failed("Reconocer", "web"));
  reads.answer();
  await said(failed("Reconocer", "web"), "«Reconocer el incidente «Check failed: db»» se ha hecho.");
  // Or neither can
  const { answer } = slow(t, "/api/v1/incidents/db/resolve");
  await attend("Resolver", "db");
  await said("");
  await attend("Resolver", "web");
  await said(failed("Resolver", "web"));
  answer();
  await said(failed("Resolver", "web"), failed("Resolver", "db"));
});

test("what has no answer may have been done", async (t) => {
  const page = await openIncidents(t, [incident("db", "open")]), rows = page.locator("#data-result");
  await page.route("**/db/resolve", async (route) => { await route.fetch(); await route.abort(); });
  page.once("dialog", (question) => question.accept(""));
  await rows.getByRole("button", { name: /^Resolver/ }).click();
  await page.getByText("No se sabe si «Resolver el incidente «Check failed: db»» se ha hecho: no hay conexión con el servidor", { exact: true }).waitFor();
  await rows.locator(".badge", { hasText: "resuelto" }).waitFor();
  await page.evaluate(() => { AbortSignal.timeout = () => AbortSignal.abort(new DOMException("signal timed out", "TimeoutError")); });
  page.once("dialog", (question) => question.accept(""));
  await rows.getByRole("button", { name: /^Cerrar/ }).click();
  await page.getByText(/^No se sabe si «Cerrar .+ se ha hecho: el servidor no ha contestado a tiempo$/).waitFor();
  assert.match(await page.locator("#stale").textContent(), /^No se pudo actualizar.*: el servidor no ha contestado a tiempo$/);
});

test("an incident opens with its causes and what was done", async (t) => {
  const done = [{ from: "open", to: "acknowledged", timestamp: "2026-01-01T00:05:00Z", actor: "ana", reason: "<b>voy</b>" }];
  const page = await openIncidents(t, [incident("db", "acknowledged", { transitions: done })]);
  const open = page.getByRole("button", { name: "Ver el incidente «Check failed: db»", exact: true }), dialog = page.getByRole("dialog", { name: "Check failed: db" });
  await open.click();
  await dialog.waitFor();
  assert.match(await dialog.locator("#incident-facts").textContent(), /^críticaatendido db · desde /);
  assert.equal(await dialog.locator("#incident-description").textContent(), "3 of 5 lost");
  assert.equal((await rowTexts(page, "#incident-history"))[0].slice(1).join(" | "), "atendido | ana | <b>voy</b>");
  assert.deepEqual(await rowTexts(page, "#incident-causes"), [
    ["gw is down", "80", "sus checks", "web", "—", "ConfirmarDescartar"], ["switch is down", "80", "sus checks", "web", "confirmada por ana", "Descartar"],
  ]);
  await dialog.getByRole("button", { name: "Descartar la causa «gw is down»" }).click();
  await dialog.getByText("descartada por ops").waitFor();
  assert.deepEqual(mock.done, [{ method: "POST", path: "/api/v1/incidents/db/hypothesis/confirm", body: { hypothesis_id: "gw", confirmed: false } }]);
  // Why something fails is said here, not under the window
  mock.refuse = [409, { error: "invalid transition" }];
  page.once("dialog", (question) => question.accept(""));
  await dialog.getByRole("button", { name: /^Resolver/ }).click();
  await dialog.getByText("HTTP 409: invalid transition").waitFor();
  mock.refuse = null;
  page.once("dialog", (question) => question.accept("cable"));
  await dialog.getByRole("button", { name: /^Resolver/ }).click();
  await dialog.locator("#incident-history").getByText("cable").waitFor();
  assert.equal(await dialog.locator("#incident-notice").isVisible(), false);
  assert.deepEqual(await dialog.locator("#incident-actions button").allTextContents(), ["Cerrar", "Descargar el informe"]);
  const waiting = page.waitForEvent("download");
  await dialog.getByRole("button", { name: /^Descargar el informe/ }).click();
  const report = await waiting;
  assert.equal(report.suggestedFilename(), "incidente-db.md");
  assert.equal(readFileSync(await report.path(), "utf8"), "# Incident report db");
  // The focus goes back to where it was, although the row has changed meanwhile
  await page.locator("#data-result .badge", { hasText: "resuelto" }).waitFor();
  await leaveWindow(page);
  assert.equal(await dialog.isVisible(), false);
  assert.equal(await open.evaluate((button) => button === document.activeElement), true);
  // Its entity is one click away, and another page closes it
  await open.click();
  await dialog.getByRole("link", { name: "db" }).click();
  await page.locator("#detail-name").getByText("db").waitFor();
  assert.equal(await dialog.isVisible(), false);
  await open.click();
  await dialog.waitFor();
  await goBack(page);
  assert.deepEqual([await page.locator("#detail-incidents").isVisible(), await dialog.isVisible()], [false, false]);
  await open.waitFor();
});

test("what an entity says is silenced and valued from its detail", async (t) => {
  const page = await openIncidents(t, [], "#detail/db");
  const silences = [{ id: "s-1", entity_id: "db", reason: "Cambio de disco", created_by: "ana", starts_at: "2026-01-01T00:00:00Z", expires_at: "2100-01-01T00:00:00Z", cancelled_at: null, recurrence: null }, { id: "s-2", entity_id: null, tag: "core", reason: "De otros", expires_at: "2100-01-01T00:00:00Z", cancelled_at: null }];
  const anomalies = [{ id: "a-1", severity: "warning", kind: "spike", entity_id: "db", protocol: "tcp", description: "Sudden increase", started_at: "2026-01-01T00:03:00Z", ended_at: null, false_positive: null }, { id: "a-2", severity: "warning", kind: "drift", entity_id: "db", protocol: "tcp", description: "Slower", started_at: "2026-01-01T00:03:00Z", ended_at: null, false_positive: true }];
  const answer = (items) => (route) => route.request().method() === "GET" ? route.fulfill({ json: { items, total: items.length, limit: 50, offset: 0 } }) : route.fallback();
  assert.equal(await page.locator("#detail-silences").textContent(), "No está silenciado.");
  const said = [], local = (date) => page.evaluate((at) => new Date(at).toLocaleString(), date);
  page.on("dialog", (dialog) => said.push(dialog.message()));
  await page.route("**/api/v1/silences?**", answer(silences));
  await page.route("**/api/v1/anomalies?**", answer(anomalies));
  await page.locator("#silence-minutes").selectOption({ label: "4 horas" });
  await page.locator("#silence-reason").fill(" Cambio de disco ");
  page.once("dialog", (dialog) => dialog.dismiss());
  await page.getByRole("button", { name: "Silenciar", exact: true }).click();
  assert.deepEqual(mock.done, []);
  page.once("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: "Silenciar", exact: true }).click();
  await page.locator("#detail-silences").getByText("Cambio de disco").waitFor();
  assert.equal(await page.locator("#silence-reason").inputValue(), "");
  assert.equal(await page.locator("#detail-silences tbody tr").count(), 1);
  page.once("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: "Quitar el silencio «Cambio de disco»" }).click();
  await settled(page);
  assert.equal(await page.locator("#detail-anomalies button").count(), 1, "the other one has already been valued");
  page.once("dialog", (dialog) => dialog.accept());
  const valued = page.waitForResponse((response) => response.url().endsWith("/anomalies/a-1/feedback"));
  await page.getByRole("button", { name: /^Falso positivo/ }).click();
  await valued;
  // Each question says what is going to change
  assert.match(said[0], /^¿Silenciar los avisos de «db» hasta \d/);
  assert.deepEqual(said.slice(2), [
    `¿Quitar el silencio «Cambio de disco» (db), puesto hasta ${await local("2100-01-01T00:00:00Z")}? Lo que haya fallado mientras tanto se avisará.`,
    `¿Marcar como falso positivo «Sudden increase» de db, desde ${await local("2026-01-01T00:03:00Z")}? No se volverá a avisar de ella en 30 días.`,
  ]);
  assert.deepEqual(mock.done, [
    { method: "POST", path: "/api/v1/silences", body: { entity_id: "db", reason: "Cambio de disco", duration_minutes: 240 } },
    { method: "DELETE", path: "/api/v1/silences/s-1", body: null }, { method: "POST", path: "/api/v1/anomalies/a-1/feedback", body: { false_positive: true } },
  ]);
});

test("silences and anomalies are dealt with from their pages too", async (t) => {
  const recurrence = { days: ["tue", "sun"], weeks_of_month: [2, -1], start: "22:00", duration_minutes: 180, timezone: "Europe/Madrid" };
  const silence = (id, more) => ({ id, entity_id: null, entity_type: null, subnet: null, tag: null, reason: id, created_by: "ana", starts_at: "2026-01-01T00:00:00Z", expires_at: "2100-01-01T00:00:00Z", cancelled_at: null, cancelled_by: null, recurrence: null, ...more });
  const rows = {
    "/api/v1/silences": [
      silence("parches", { entity_type: "device", tag: "core", recurrence }), silence("cierre", { subnet: "192.0.2.0/24", recurrence: { days_of_month: [1, 31], start: "00:30", duration_minutes: 60 } }),
      silence("pasado", { expires_at: "2026-01-02T00:00:00Z" }), silence("quitado", { cancelled_at: "2026-01-02T00:00:00Z", cancelled_by: "ana" }),
    ],
    "/api/v1/anomalies": [{ id: "a-1", severity: "warning", kind: "spike", entity_id: "db", protocol: "tcp", description: "Slow", started_at: "2026-01-01T00:03:00Z", ended_at: null, false_positive: null }],
  };
  const page = await openIncidents(t, []);
  await page.route(/\/api\/v1\/(silences|anomalies)\?/, (route) => {
    const items = rows[new URL(route.request().url()).pathname];
    return route.fulfill({ json: { items, total: items.length, limit: 50, offset: 0 } });
  });
  const resource = async (label) => { await page.locator("#resource").selectOption({ label }); await page.locator("#data-result button").first().waitFor(); };
  await resource("Silencios");
  const when = "martes, domingo (2.º, último del mes) a las 22:00, 180 minutos (Europe/Madrid)";
  assert.deepEqual((await rowTexts(page, "#data-result")).map((row) => [row.at(-1), row[7]]), [
    ["Quitar", when], ["Quitar", "día 1, 31 de cada mes a las 00:30, 60 minutos (UTC)"], ["", "—"], ["", "—"],
  ]);
  const said = [];
  page.on("dialog", (dialog) => { said.push(dialog.message()); return dialog.accept(); });
  const answered = (path) => page.waitForResponse((response) => new URL(response.url()).pathname === path);
  const cancelled = answered("/api/v1/silences/parches");
  await page.getByRole("button", { name: "Quitar el silencio «parches»" }).click();
  await cancelled;
  await resource("Anomalías");
  const valued = answered("/api/v1/anomalies/a-1/feedback");
  await page.getByRole("button", { name: "Falso positivo: «Slow» de db" }).click();
  await valued;
  // The one that comes back is taken away with all its times
  assert.ok(said[0].startsWith("¿Quitar el silencio «parches» (tipo dispositivo, etiqueta core), puesto hasta "), said[0]);
  assert.ok(said[0].includes(`? Se quita entero, no solo esta vez: ${when}. `), said[0]);
  assert.deepEqual(mock.done.map(({ method, path }) => `${method} ${path}`), ["DELETE /api/v1/silences/parches", "POST /api/v1/anomalies/a-1/feedback"]);
});

test("of two incidents with the same title, only the one that is chosen changes", async (t) => {
  const same = { title: "Check failed: web" };
  const page = await openIncidents(t, [incident("one", "open", same), incident("two", "open", same)]);
  const { answer } = slow(t, "/api/v1/incidents/two/acknowledge");
  const button = (row) => page.locator("#data-result tbody tr").nth(row).getByRole("button", { name: /^Reconocer/ });
  const said = [];
  page.on("dialog", (dialog) => { said.push(dialog.message()); return dialog.accept(""); });
  await button(1).press("Enter");
  await page.waitForFunction(() => document.querySelectorAll("#data-result button:disabled").length === 1);
  assert.deepEqual([await button(0).isDisabled(), await button(1).isDisabled()], [false, true]);
  // Painted again meanwhile, it is still waiting: it cannot be asked for twice
  mock.incidents[0].severity = "warning";
  await page.locator("#refresh").evaluate((one) => one.click());
  await page.locator("#data-result .badge", { hasText: "aviso" }).waitFor();
  assert.deepEqual([await button(0).isDisabled(), await button(1).isDisabled()], [false, true]);
  await page.evaluate(() => document.activeElement.blur());
  answer();
  await page.locator("#data-result").getByText("atendido").waitFor();
  assert.deepEqual(mock.done.map(({ path }) => path), ["/api/v1/incidents/two/acknowledge"]);
  assert.match(said[0], /^Reconocer el incidente «Check failed: web» de two, abierto desde .+\. Motivo \(opcional\):$/);
  // Its button is not there any more, and the keyboard goes on from its row
  await page.waitForFunction(() => document.activeElement.closest("tr")?.rowIndex === 2);
});

test("the window of an incident is that of the one that was asked for", async (t) => {
  const page = await openIncidents(t, [incident("db", "open"), incident("web", "open")]);
  const dialog = page.getByRole("dialog"), title = page.locator("#incident-title");
  const open = (id) => page.locator("#data-result").getByRole("button", { name: `Ver el incidente «Check failed: ${id}»`, exact: true }).click();
  // Another page has been opened while it was read
  let { answer } = slow(t, "/api/v1/incidents/db");
  let read = page.waitForResponse((response) => response.url().endsWith("/incidents/db"));
  await open("db");
  await page.evaluate(() => { location.hash = "#monitoring"; });
  await page.locator("#data-title").getByText("Checks", { exact: true }).waitFor();
  answer();
  await (await read).finished();
  await page.getByText("Conectado", { exact: true }).waitFor();
  assert.equal(await dialog.isVisible(), false);
  // Another one has been opened while the first one was changed
  await goBack(page);
  await open("db");
  await dialog.waitFor();
  ({ answer } = slow(t, "/api/v1/incidents/db/acknowledge"));
  page.once("dialog", (question) => question.accept(""));
  read = page.waitForResponse((response) => response.url().endsWith("/db/acknowledge"));
  await dialog.getByRole("button", { name: /^Reconocer/ }).click();
  await page.getByRole("button", { name: "Volver" }).click();
  await open("web");
  await title.getByText("Check failed: web").waitFor();
  answer();
  await (await read).finished();
  await page.locator("#data-result .badge", { hasText: "atendido" }).waitFor();
  assert.equal(await title.textContent(), "Check failed: web");
  // Somebody else was faster: it says why it could not be done, and how it has been left
  await settled(page);
  mock.refuse = [409, { error: "invalid transition" }];
  mock.incidents[1].state = "resolved";
  page.once("dialog", (question) => question.accept(""));
  await dialog.getByRole("button", { name: /^Resolver/ }).click();
  await dialog.getByRole("button", { name: /^Cerrar/ }).waitFor();
  assert.equal(await dialog.getByText("HTTP 409: invalid transition").isVisible(), true);
  assert.match(await dialog.locator("#incident-facts").textContent(), /^críticaresuelto web/);
  // Both have the same causes: the buttons are those of this one
  mock.refuse = null;
  read = page.waitForResponse((response) => response.url().endsWith("/hypothesis/confirm"));
  await dialog.getByRole("button", { name: "Descartar la causa «gw is down»" }).click();
  assert.equal(new URL((await read).url()).pathname, "/api/v1/incidents/web/hypothesis/confirm");
  await dialog.getByText("descartada por ops").waitFor();
});

test("the window of an incident is read again with the page, or says that it is old", async (t) => {
  Object.assign(mock, { incidents: [incident("db", "open")], causes: [cause("gw")], done: [] });
  t.after(() => Object.assign(mock, { incidents: null, causes: [], broken: null }));
  const page = await openWithClock(t, "#incidents"), dialog = page.getByRole("dialog"), stale = dialog.locator("#incident-stale");
  const open = page.locator("#data-result").getByRole("button", { name: /^Ver el incidente/ });
  const next = () => later(page, 15000);
  await open.click();
  await dialog.waitFor();
  // Somebody else has it now, and what had the focus still has it
  const link = dialog.getByRole("link", { name: "db" });
  await link.focus();
  mock.incidents[0].state = "acknowledged";
  await next();
  await dialog.locator("#incident-facts .badge", { hasText: "atendido" }).waitFor();
  assert.deepEqual(await dialog.locator("#incident-actions button").allTextContents(), ["Resolver", "Descargar el informe"]);
  assert.equal(await link.evaluate((one) => one === document.activeElement), true);
  // The page could not be read, and its window could
  mock.broken = "/api/v1/incidents";
  await next();
  await page.locator("#stale").getByText(/^No se pudo actualizar.*HTTP 503/).waitFor();
  assert.equal(await stale.isVisible(), false);
  // The other way round: what is asked for is done, but its buttons do not know. Nothing hides that they are old
  mock.broken = "/api/v1/incidents/db";
  page.once("dialog", (question) => question.accept(""));
  await dialog.getByRole("button", { name: /^Resolver/ }).click();
  await stale.getByText(/^No se pudo actualizar.*HTTP 503/).waitFor();
  await dialog.getByText(/^«Resolver el incidente .+ se ha hecho\.$/).waitFor();
  await page.locator("#data-result .badge", { hasText: "resuelto" }).waitFor();
  assert.deepEqual(mock.done.map(({ path }) => path), ["/api/v1/incidents/db/resolve"]);
  const waiting = page.waitForEvent("download");
  await dialog.getByRole("button", { name: /^Descargar el informe/ }).click();
  await waiting;
  assert.equal(await stale.isVisible(), true);
  // Until it can be read
  mock.broken = null;
  await next();
  await dialog.getByRole("button", { name: /^Cerrar/ }).waitFor();
  assert.equal(await stale.isVisible(), false);
  // Without its causes, the rest is as it is now and they are those of before
  mock.broken = "/api/v1/incidents/db/hypotheses";
  mock.incidents[0].state = "closed";
  await next();
  await stale.getByText(/^No se han podido leer las causas, que pueden ser las de antes: HTTP 503/).waitFor();
  assert.match(await dialog.locator("#incident-facts").textContent(), /^críticacerrado db/);
  assert.equal(await dialog.getByRole("button", { name: "Confirmar la causa «gw is down»" }).isVisible(), true);
  const said = await saidIn(page, "#incident-stale"), again = page.waitForResponse((response) => response.url().endsWith("/hypotheses"));
  await next();
  await (await again).finished();
  await page.getByText("Conectado", { exact: true }).waitFor();
  assert.deepEqual(await said(), []);
  await dialog.getByRole("button", { name: /^Confirmar la causa/ }).click();
  await dialog.getByText("«Confirmar la causa «gw is down»» se ha hecho.", { exact: true }).waitFor();
  // Closed while it could not be, the page does not say it of its own
  mock.broken = "/api/v1/incidents/db";
  await next();
  await stale.waitFor();
  await page.getByRole("button", { name: "Volver" }).click();
  assert.equal(await page.locator("#stale").isVisible(), false);
});

test("what somebody else does puts no other action under the focus", async (t) => {
  Object.assign(mock, { incidents: [incident("db", "open")], causes: [cause("gw")], done: [] });
  t.after(() => Object.assign(mock, { incidents: null, causes: [] }));
  const page = await openWithClock(t, "#incidents"), dialog = page.getByRole("dialog");
  await page.locator("#data-result").getByRole("button", { name: /^Ver el incidente/ }).click();
  await dialog.waitFor();
  // Of the cause, only "Descartar" is left
  await dialog.getByRole("button", { name: /^Confirmar la causa/ }).focus();
  Object.assign(mock.causes[0], { confirmed: true, confirmed_by: "ana" });
  await later(page, 15000);
  await dialog.getByText("confirmada por ana").waitFor();
  assert.deepEqual(await page.evaluate(() => [document.activeElement.tagName, document.activeElement.dataset.id]), ["TR", "gw"]);
  await page.keyboard.press("Enter");
  // And of the incident, "Resolver"
  await dialog.getByRole("button", { name: /^Reconocer/ }).focus();
  mock.incidents[0].state = "acknowledged";
  await later(page, 15000);
  await dialog.locator("#incident-facts .badge", { hasText: "atendido" }).waitFor();
  assert.equal(await page.evaluate(() => document.activeElement.id), "incident-title");
  await page.keyboard.press("Enter");
  assert.deepEqual([mock.done, await dialog.isVisible()], [[], true]);
});

test("a button waits for what it has changed to be read", async (t) => {
  const page = await openIncidents(t, [incident("db", "open")]), dialog = page.getByRole("dialog");
  await page.locator("#data-result").getByRole("button", { name: /^Ver el incidente/ }).click();
  await dialog.waitFor();
  const { answer } = slow(t, "/api/v1/incidents/db"), resolve = dialog.getByRole("button", { name: /^Resolver/ });
  const made = page.waitForResponse((response) => response.url().endsWith("/db/resolve"));
  page.once("dialog", (question) => question.accept(""));
  await resolve.click();
  await (await made).finished();
  await page.locator("#data-result .badge", { hasText: "resuelto" }).waitFor();
  assert.equal(await resolve.isDisabled(), true);
  answer();
  await dialog.getByRole("button", { name: /^Cerrar/ }).waitFor();
  assert.equal(await resolve.count(), 0);
});

test("it waits too when another query takes the place of its own", async (t) => {
  const page = await openIncidents(t, [incident("db", "open")]), resolve = page.getByRole("button", { name: /^Resolver/ });
  const { answer, asked, abandoned } = slow(t, "/api/v1/incidents");
  page.once("dialog", (question) => question.accept(""));
  await resolve.click();
  await asked; // it has been done
  await page.locator("#refresh").click();
  await abandoned;
  assert.equal(await resolve.isDisabled(), true);
  answer();
  await page.getByRole("button", { name: /^Cerrar el incidente/ }).waitFor();
  assert.equal(await resolve.count(), 0);
});

test("the focus stays in the row that has changed, or in the list that no longer has it", async (t) => {
  const db = incident("db", "open"), view = (items) => overviewView([entity("db", "down")], { incidents: { total: items.length, open: items.length, items } });
  mock.overview = view([db, incident("web", "open")]);
  t.after(() => { mock.overview = null; });
  const page = await openIncidents(t, [db], "#overview"), dialog = page.getByRole("dialog"), ongoing = page.locator("#ongoing");
  const open = ongoing.getByRole("button", { name: "Ver el incidente «Check failed: db»", exact: true });
  const focused = () => page.evaluate(() => [document.activeElement.tagName, document.activeElement.id || document.activeElement.dataset.id]);
  const press = (place, name) => {
    page.once("dialog", (question) => question.accept(""));
    return place.getByRole("button", { name }).click();
  };
  // Its window has the same button as the row, also once closed
  await open.click();
  await dialog.waitFor();
  await leaveWindow(page);
  await press(ongoing, "Reconocer el incidente «Check failed: db»");
  await settled(page);
  assert.deepEqual(await focused(), ["TR", "db"]);
  // From the window, what is over leaves the list
  await open.click();
  await dialog.waitFor();
  mock.overview = view([incident("web", "open")]);
  await press(dialog, /^Resolver/);
  await dialog.getByRole("button", { name: /^Cerrar/ }).waitFor();
  await leaveWindow(page);
  await settled(page); // the list may still have it when the window is closed
  assert.deepEqual(await focused(), ["DIV", "ongoing"]);
  // And there it is after another query
  mock.overview = view([]);
  await page.evaluate(() => document.querySelector("#refresh").click());
  await ongoing.getByText("No hay ningún incidente en curso.").waitFor();
  await page.evaluate(() => new Promise((resolve) => { requestAnimationFrame(() => requestAnimationFrame(resolve)); }));
  assert.deepEqual(await focused(), ["DIV", "ongoing"]);
});

test("the focus goes back to the page that is seen, not to another that has the same", async (t) => {
  mock.overview = overviewView([entity("db", "down")], { incidents: { total: 1, open: 1, items: [incident("db", "open")] } });
  t.after(() => { mock.overview = null; });
  const page = await openIncidents(t, [incident("db", "open")], "#overview");
  await page.locator("#ongoing").getByRole("button", { name: /^Ver el incidente/ }).waitFor();
  await page.evaluate(() => { location.hash = "#incidents"; });
  const open = page.locator("#data-result").getByRole("button", { name: /^Ver el incidente/ });
  await open.click();
  await page.getByRole("dialog").waitFor();
  await leaveWindow(page);
  assert.equal(await open.evaluate((button) => button === document.activeElement), true);
});

test("in a phone, the panel of the token folds once it works", async (t) => {
  const page = await browser.newPage({ viewport: { width: 390, height: 844 } });
  t.after(() => page.close());
  await page.goto(base);
  await page.getByText(/HTTP 401: hace falta un token válido/).waitFor();
  assert.equal(await page.locator("#token").isVisible(), true);
  await connect(page);
  assert.equal(await page.locator("#token").isVisible(), false);
  // It can be opened, and it stays open
  await page.getByText("Acceso a la API").click();
  await page.locator("#refresh").click();
  await page.getByText("Conectado", { exact: true }).waitFor();
  assert.equal(await page.locator("#token").isVisible(), true);
  const wide = await openPage(t);
  await connect(wide);
  assert.equal(await wide.locator("#token").isVisible(), true);
});

test("topology renders relationships, keyboard selection and untrusted labels safely", async (t) => {
  const page = await openPage(t);
  await connect(page);
  await page.getByRole("button", { name: "Topología", exact: true }).click();
  await page.locator("#topology-graph g.node").first().waitFor();
  assert.equal(await page.locator("#topology-graph g.node").count(), 2);
  assert.equal(await page.locator("#topology-graph line").count(), 1);
  assert.equal(await page.locator("#topology-graph img").count(), 0);
  await page.getByRole("button", { name: "Router (dispositivo)" }).focus();
  await page.keyboard.press("Enter");
  assert.match(await page.locator("#topology-detail").textContent(), /"id": "router"/);
  await page.getByRole("link", { name: "Ver el detalle" }).click();
  await page.getByText("dispositivo · router").waitFor();
  assert.equal(new URL(page.url()).hash, "#detail/router");
});

test("the topology of a remote agent can be chosen when there is one", async (t) => {
  const page = await openPage(t);
  await connect(page);
  await page.getByRole("button", { name: "Topología", exact: true }).click();
  await page.locator("#topology-graph g.node").first().waitFor();
  assert.equal(await page.locator("#topology-source-label").isHidden(), true);
  mock.agents = agentsFixture;
  t.after(() => { mock.agents = { total: 0, items: [] }; });
  await page.locator("#refresh").click();
  await page.locator("#topology-source-label").waitFor();
  // Only agents that sent a topology
  assert.deepEqual(await page.locator("#topology-source option").allTextContents(), ["Esta instancia", "agent-madrid (madrid)"]);
  await page.locator("#topology-source").selectOption("agent-madrid");
  await page.getByRole("button", { name: "eth-madrid (interfaz)" }).waitFor();
  assert.equal(await page.locator("#topology-graph g.node").count(), 1);
  // Its ids are of its network: here they have no detail
  await page.getByRole("button", { name: "eth-madrid (interfaz)" }).click();
  assert.match(await page.locator("#topology-detail").textContent(), /"id": "remote"/);
  assert.equal(await page.locator("#topology-open").isVisible(), false);
  await page.locator("#refresh").click();
  await page.getByText("Conectado", { exact: true }).waitFor();
  assert.equal(await page.locator("#topology-source").inputValue(), "agent-madrid", "a refresh keeps the choice");
});

async function openDetail(t, hash) {
  mock.detail = true;
  mock.asked = [];
  t.after(() => { mock.detail = false; mock.broken = null; });
  const page = await browser.newPage();
  t.after(() => page.close());
  await page.goto(`${base}/${hash}`);
  await connect(page);
  return page;
}

const rowTexts = (page, table) => page.locator(`${table} tbody tr`).evaluateAll((all) => all.map((row) => [...row.cells].map((cell) => cell.textContent)));

test("the detail of an entity joins what is known of it", async (t) => {
  const page = await openDetail(t, "#detail/core-sw-1");
  assert.equal(await page.locator("#detail-name").textContent(), "core");
  assert.equal(await page.locator("#detail-kind").textContent(), "dispositivo · core-sw-1");
  assert.equal(await page.title(), "Netwatch | core-sw-1");
  assert.deepEqual(await cards(page, "detail-summary"), [
    `Estado | caído | Desde ${await page.evaluate(() => new Date("2026-01-01T00:03:00Z").toLocaleString())} · 3 of 5 lost · silenciado`,
    "Disponibilidad | 99.99 % | 99999 de 100000 checks", // one failed: it is not 100 %
    "Latencia p95 | 12 ms | p50 9 ms · p99 48.3 ms",
    "Pérdida de paquetes | 2.5 % | Jitter 0.2 ms",
    "Incidentes en curso | 2 | 7 en total",
    "Anomalías en curso | 0 | 1 en total",
  ]);
  assert.deepEqual(await rowTexts(page, "#detail-relations"), [
    ["depende de →", "gateway-192.0.2.1", "192.0.2.1", "bien", "routing_table"],
    ["depende de ←", "web/shop", "Shop", "caído", "config"],
  ]);
  assert.deepEqual(await rowTexts(page, "#detail-properties"), [["vendor", "<b>Example</b>"], ["tags", "core, rack4"], ["ports", "48"]]);
  assert.equal((await rowTexts(page, "#detail-checks")).length, 9);
  assert.equal((await rowTexts(page, "#detail-incidents")).length, 3);
  assert.equal((await rowTexts(page, "#detail-anomalies")).length, 1);
  assert.match((await rowTexts(page, "#detail-timeline"))[0].join(), /Incident opened \(critical\): Check failed: core$/);
  // It answers by SNMP: its resources and its ports too
  await page.locator("#detail-interfaces").getByText("1.5 Mbps").waitFor();
  assert.deepEqual(await page.locator("#detail-resources .facts").allTextContents(), ["Máx. 60.00 % · media 50.00 % · 2 muestras", "Máx. 50.00 % · media 37.50 % · 2 muestras"]);

  // The period counts for the availability and for what happened
  const last = (path) => mock.asked.filter((url) => url.pathname === path).at(-1).searchParams;
  assert.equal(last("/api/v1/slo").get("window"), "24h");
  mock.asked = [];
  const ports = page.waitForResponse((response) => response.url().includes("/snmp/interfaces"));
  await page.locator("#detail-window").selectOption("7d");
  await ports;
  assert.equal(last("/api/v1/slo").get("window"), "7d");
  const days = (Date.now() - new Date(last("/api/v1/timeline").get("since"))) / 86400000;
  assert.ok(Math.abs(days - 7) < 0.01, `${days}`);
  assert.ok(mock.asked.every((url) => ["/api/v1/topology", "/api/v1/silences", "/api/v1/overview"].includes(url.pathname) || ["entity_id", "target_id"].some((key) => url.searchParams.get(key) === "core-sw-1")));

  // From one entity to another, and back
  await page.locator("#detail-relations a", { hasText: "web/shop" }).click();
  await page.getByText("servicio · web/shop").waitFor();
  assert.equal(new URL(page.url()).hash, "#detail/web%2Fshop");
  assert.equal(await page.locator("#detail-snmp").isVisible(), false);
  assert.deepEqual((await cards(page, "detail-summary")).slice(1, 4), ["Disponibilidad | — | 0 de 0 checks", "Latencia p95 | — | Sin medidas", "Pérdida de paquetes | — | De los checks ICMP"]);
  await goBack(page);
  await page.getByText("dispositivo · core-sw-1").waitFor();
  assert.equal(await page.locator("#detail-entity").inputValue(), "core-sw-1");
});

test("the checks that failed are seen in the chart, and each point explains itself", async (t) => {
  const page = await openDetail(t, "#detail/core-sw-1");
  assert.deepEqual(await page.locator("#detail-latency figcaption").allTextContents(), ["Latencia icmp", "Latencia snmp"]);
  const chart = (name) => page.getByRole("img", { name: `Latencia ${name} (ms)` });
  const icmp = page.locator("#detail-latency figure").nth(0), snmp = page.locator("#detail-latency figure").nth(1);
  assert.match(await snmp.locator(".facts").textContent(), /^Máx\. 12\.00 ms · media 10\.00 ms · 5 muestras · 1 con error$/);
  assert.equal(await snmp.locator("path.failed").count(), 1);
  assert.equal(await snmp.locator("circle").count(), 4);
  assert.equal(await snmp.locator("polyline").count(), 2, "the failure breaks the line");
  // The latency of a check that failed is not one of the service
  assert.match(await icmp.locator(".facts").textContent(), /^Máx\. 3\.00 ms · media 1\.67 ms · 4 muestras · 1 con error$/);

  const tip = snmp.locator(".tip");
  assert.equal(await tip.isVisible(), false);
  await chart("snmp").scrollIntoViewIfNeeded();
  const box = await chart("snmp").boundingBox();
  await page.mouse.move(box.x + box.width / 2, box.y + 20); // the third of five
  assert.match(await tip.textContent(), /^Falló.* · timeout <i>after<\/i> 2 tries$/);
  await page.mouse.move(box.x + box.width - 5, box.y + 20);
  assert.match(await tip.textContent(), /^12\.00 ms.* · 192\.0\.2\.10$/);
  const bounds = await tip.boundingBox();
  assert.ok(bounds.x >= box.x && bounds.x + bounds.width <= box.x + box.width, "the tip does not leave the chart");
  await page.mouse.move(0, 0);
  assert.equal(await tip.isVisible(), false);
  // With the keyboard, from the last one
  await chart("icmp").focus();
  await page.keyboard.press("ArrowLeft");
  assert.match(await icmp.locator(".tip").textContent(), /^1\.00 ms/);
  await page.keyboard.press("ArrowLeft");
  assert.match(await icmp.locator(".tip").textContent(), /^Falló \(40\.00 ms\).* · 3 of 5 lost$/);
});

test("an entity is reached from a table or by its name, and without one there is a list", async (t) => {
  const page = await openPage(t);
  await connect(page);
  await page.getByRole("button", { name: "Multi-sitio", exact: true }).click();
  await page.locator("#resource").selectOption({ label: "Resultados remotos" });
  await page.locator("#data-result").getByText("agent-madrid").waitFor();
  assert.equal(await page.locator("#data-result a").count(), 0, "web is there one of the agent, not ours");
  await page.getByRole("button", { name: "Monitorización", exact: true }).click();
  await page.locator("#data-result a", { hasText: "router" }).click();
  await page.getByText("dispositivo · router").waitFor();
  assert.equal(await page.getByRole("button", { name: "Detalle", exact: true }).getAttribute("aria-current"), "page");

  await page.locator("#detail-entity").fill("");
  await page.getByRole("button", { name: "Ver", exact: true }).click();
  await page.getByText("Elige una entidad").waitFor();
  assert.equal(new URL(page.url()).hash, "#detail");
  assert.deepEqual(await rowTexts(page, "#detail-known"), [
    ["router", "Router", "dispositivo", "bien"], ["interface", "<img src=x onerror=alert(1)>", "interfaz", "caído"], ["db", "db.example", "servicio", "fallando"],
  ]);
  assert.deepEqual(await page.locator("#detail-entities option").evaluateAll((all) => all.map((item) => item.value)), ["router", "interface", "db"]);
  await page.locator("#detail-entity").fill(" nobody/here ");
  await page.keyboard.press("Enter");
  await page.getByText("nobody/here", { exact: true }).waitFor();
  assert.equal(new URL(page.url()).hash, "#detail/nobody%2Fhere");
});

test("the detail shows what it could read, and says what it could not", async (t) => {
  const page = await openDetail(t, "#detail/core-sw-1");
  mock.broken = "/api/v1/slo";
  await page.locator("#refresh").click();
  await page.getByText(/No se pudo actualizar.*HTTP 503/).waitFor();
  assert.deepEqual((await cards(page, "detail-summary")).slice(1, 4), ["Disponibilidad | — | No se ha podido leer.", "Latencia p95 | — | No se ha podido leer.", "Pérdida de paquetes | — | No se ha podido leer."]);
  assert.equal((await rowTexts(page, "#detail-checks")).length, 9);
  assert.equal((await rowTexts(page, "#detail-interfaces")).length, 1);
});

test("what is checked here is checked at once for whoever asks, and the page says what has come out", async (t) => {
  const page = await openDetail(t, "#detail/core-sw-1");
  mock.done = [];
  t.after(() => Object.assign(mock, { refuse: null, found: null }));
  const button = page.getByRole("button", { name: "Comprobar ahora «core-sw-1»", exact: true });
  // Whatever the time that it says
  const says = (text) => page.waitForFunction((expected) => document.getElementById("notice").textContent.replace(/\d+:\d\d:\d\d( [AP]M)?/, "12:00:00") === expected, text);
  const rested = () => page.waitForFunction(() => !document.getElementById("detail-check").disabled);
  mock.found = { results: [switchCheck(7, "icmp", 12.34), switchCheck(7, "snmp", null, "timeout <i>after</i> 2 tries")] };
  const { answer } = slow(t, "/api/v1/checks/run");
  await button.click();
  await says("Comprobando «core-sw-1»…");
  assert.equal(await button.isDisabled(), true);
  // What it finds stays there, and what the page shows is read again
  mock.asked = [];
  answer();
  await rested();
  await says("«core-sw-1», a las 12:00:00: el check icmp va bien (12.3 ms); el check snmp falla (timeout <i>after</i> 2 tries).");
  assert.ok(mock.asked.some((url) => url.pathname === "/api/v1/checks"));
  assert.deepEqual(mock.done, [{ method: "POST", path: "/api/v1/checks/run", body: { entity_id: "core-sw-1" } }]);
  mock.slow = null;
  for (const [found, text] of [
    [{ finished: false }, "«core-sw-1» se está comprobando todavía. Lo que salga estará en sus últimos checks."],
    [{}, "No ha salido ningún resultado de «core-sw-1»."],
    [{ results: [switchCheck(8, "snmp", null)] }, "«core-sw-1», a las 12:00:00: el check snmp va bien."],
  ]) {
    mock.found = found;
    await button.click();
    await says(text);
    await rested();
  }
  // It is known what it has found, although the page could not be read again
  mock.broken = "/api/v1/overview";
  await button.click();
  await page.getByText(/^No se pudo actualizar.*HTTP 503/).waitFor();
  await rested();
  await says("«core-sw-1», a las 12:00:00: el check snmp va bien.");
  mock.broken = null;
  mock.refuse = [403, { error: "Forbidden" }];
  await button.click();
  await says("«Comprobar ahora «core-sw-1»» no se ha podido hacer: HTTP 403: tu token no tiene permiso para esto");
});

test("whoever moves to another entity while one is checked finds its own button", async (t) => {
  const { nodes } = detailFixtures["/api/v1/topology"];
  nodes.push({ id: "core-sw-2", label: "second", node_type: "device", state: "online", properties: {} });
  mock.second = { "/api/v1/overview": overviewView([entity("core-sw-2", "up")]) };
  t.after(() => { nodes.pop(); Object.assign(mock, { second: null, refuse: null }); });
  const page = await openDetail(t, "#detail/core-sw-1");
  const go = async (id) => {
    await page.evaluate((to) => { location.hash = `#detail/${to}`; }, id);
    await page.getByText(`dispositivo · ${id}`).waitFor();
    return page.getByRole("button", { name: `Comprobar ahora «${id}»`, exact: true });
  };
  const first = page.getByRole("button", { name: "Comprobar ahora «core-sw-1»", exact: true });
  const { answer } = slow(t, "/api/v1/checks/run");
  mock.refuse = [503, { error: "the log says why" }];
  await first.focus();
  await page.keyboard.press("Enter");
  await page.getByText("Comprobando «core-sw-1»…", { exact: true }).waitFor();
  const second = await go("core-sw-2");
  assert.equal(await second.isEnabled(), true);
  assert.equal(await (await go("core-sw-1")).isDisabled(), true);
  await go("core-sw-2");
  // What it answers is said with its name, and the focus does not go to the button of the other one
  answer();
  await page.getByText("«Comprobar ahora «core-sw-1»» no se ha podido hacer: HTTP 503: the log says why", { exact: true }).waitFor();
  await settled(page);
  assert.equal(await second.isEnabled(), true);
  assert.equal(await page.evaluate(() => document.activeElement === document.body), true);
  assert.equal(await (await go("core-sw-1")).isEnabled(), true);
});

test("the page of an entity asks how it is before what goes with it", async (t) => {
  const page = await openDetail(t, "#detail/core-sw-1");
  const { answer } = slow(t, "/api/v1/overview");
  mock.asked = [];
  await page.locator("#refresh").click();
  const asked = () => [...new Set(mock.asked.map((url) => url.pathname))];
  while (mock.asked.length < 2) await page.waitForTimeout(5);
  await page.waitForTimeout(200);
  assert.deepEqual(asked(), ["/api/v1/overview"], "what was read before could be older, and stay for a minute");
  const incidents = page.waitForResponse((response) => response.url().includes("/api/v1/incidents"));
  answer();
  await incidents;
});

test("only what is checked here can be checked now", async (t) => {
  const page = await openDetail(t, "#detail/core-sw-1"), button = page.locator("#detail-check");
  assert.equal(await button.isVisible(), true);
  await page.evaluate(() => { location.hash = "#detail/gateway-192.0.2.1"; });
  await page.getByText("gateway · gateway-192.0.2.1").waitFor();
  assert.equal(await button.isVisible(), false);
  await goBack(page);
  await button.waitFor();
  // It is not known whether this one is
  mock.broken = "/api/v1/overview";
  await page.evaluate(() => { location.hash = "#detail/web%2Fshop"; });
  await page.getByText("servicio · web/shop").waitFor();
  assert.equal(await button.isVisible(), false);
});

test("the ports of one device are never shown under the name of another", async (t) => {
  const page = await openDetail(t, "#detail/core-sw-1");
  await page.locator("#detail-interfaces").getByText("Gi1/0/7").waitFor();
  const { nodes } = detailFixtures["/api/v1/topology"];
  nodes.push({ id: "core-sw-2", label: "second", node_type: "device", state: "online", properties: {} });
  let answer;
  mock.second = { "/api/v1/checks": { total: 1, limit: 200, offset: 0, items: [{ ...switchCheck(1, "snmp", 5), entity_id: "core-sw-2" }] } };
  mock.slow = { path: "/api/v1/snmp/interfaces", until: new Promise((resolve) => { answer = resolve; }) };
  t.after(() => { answer(); nodes.pop(); mock.slow = null; mock.second = null; });
  await page.evaluate(() => { location.hash = "#detail/core-sw-2"; });
  await page.getByText("dispositivo · core-sw-2").waitFor();
  assert.equal(await page.locator("#detail-snmp").isVisible(), true);
  assert.equal(await page.locator("#detail-interfaces").textContent(), "");
  assert.equal(await page.locator("#detail-resources").textContent(), "");
});

test("nothing of an entity stays under the name of the next one", async (t) => {
  const page = await openDetail(t, "#detail/core-sw-1");
  await page.locator("#silence-reason").fill("Cambio de core-sw-1");
  const { answer } = slow(t, "/api/v1/slo");
  const asked = page.waitForRequest((request) => request.url().includes("/slo"));
  await page.locator("#detail-relations a", { hasText: "web/shop" }).click();
  await asked;
  // Until it is known how the new one is, there is nothing to read nor to silence
  assert.equal(await page.locator("#detail-body").isVisible(), false);
  assert.equal(await page.locator("#silence-reason").inputValue(), "");
  answer();
  await page.getByText("servicio · web/shop").waitFor();
  assert.equal(await page.locator("#detail-body").isVisible(), true);
});

test("what an entity is related to is shown as it is now, not as the last topology", async (t) => {
  mock.overview = overviewView([entity("gateway-192.0.2.1", "down"), entity("core-sw-1", "down")]); // in the topology, the gateway was fine
  t.after(() => { mock.overview = null; });
  const page = await openDetail(t, "#detail/core-sw-1");
  const states = async () => (await rowTexts(page, "#detail-relations")).map((row) => `${row[1]}: ${row[3]}`);
  assert.deepEqual(await states(), ["gateway-192.0.2.1: caído", "web/shop: caído"]); // nobody checks the shop
  mock.overview = overviewView([entity("gateway-192.0.2.1", "recovering"), entity("web/shop", "up")]);
  await page.locator("#refresh").click();
  await page.locator("#detail-relations").getByText("recuperándose").waitFor();
  assert.deepEqual(await states(), ["gateway-192.0.2.1: recuperándose", "web/shop: bien"]);
  // If that cannot be read, nobody knows whether the topology is of now
  mock.broken = "/api/v1/overview";
  await page.locator("#refresh").click();
  await page.getByText(/HTTP 503/).waitFor();
  assert.deepEqual(await states(), ["gateway-192.0.2.1: —", "web/shop: —"]);
  await page.evaluate(() => { location.hash = "#detail"; });
  await page.locator("#detail-known tbody tr").first().waitFor();
  assert.deepEqual([...new Set((await rowTexts(page, "#detail-known")).map((row) => row[3]))], ["—"]);
  // Nothing can be stored: how it is, is how it was. And it cannot be told who else silences it
  mock.broken = null;
  const view = detailFixtures["/api/v1/overview"], { storage } = view;
  t.after(() => { view.storage = storage; });
  view.storage = { failing_since: "2026-01-01T00:05:00Z", error: "disk is full" };
  await page.evaluate(() => { location.hash = "#detail/core-sw-1"; });
  await page.locator("#detail-summary").getByText(/silenciado · Netwatch no puede guardar: es de antes$/).waitFor();
  await page.evaluate(() => { location.hash = "#detail/gateway-192.0.2.1"; });
  await page.getByText("gateway · gateway-192.0.2.1").waitFor();
  assert.match(await page.locator("#detail-silences").textContent(), /^No tiene un silencio propio\. No se sabe si lo cubre otro más amplio/);
});

// What is asked for there (the list of devices) is not answered until `answer()`. `asked` is when it gets to the
// server: what the page gives up before that, the server never knows of
function slow(t, path = "/api/v1/devices") {
  let answer, givenUp, arrived;
  const until = new Promise((resolve) => { answer = resolve; });
  const abandoned = new Promise((resolve) => { givenUp = resolve; });
  const asked = new Promise((resolve) => { arrived = resolve; });
  mock.slow = { path, until, givenUp, arrived };
  t.after(() => { answer(); mock.slow = null; });
  return { answer, asked, abandoned };
}

test("what a page was asking for is given up when another takes its place", async (t) => {
  const page = await openPage(t);
  await connect(page);
  const { asked, abandoned } = slow(t);
  await page.evaluate(() => { location.hash = "#inventory"; });
  await asked;
  await page.evaluate(() => { location.hash = "#topology"; });
  await abandoned;
  await page.getByText("Conectado", { exact: true }).waitFor();
  await page.getByRole("button", { name: "Router (dispositivo)" }).waitFor();
  assert.equal(await page.locator("#notice").isHidden(), true);
});

test("the automatic query does not cut short the one that takes long", async (t) => {
  const page = await browser.newPage();
  t.after(() => page.close());
  await page.clock.install();
  await page.goto(base);
  await connect(page);
  // The automatic one, every 15 seconds, comes 10 after this one: it has 15 to answer, also on this clock
  await page.clock.runFor(5000);
  const { answer, abandoned } = slow(t);
  let asked = 0, cut = false;
  abandoned.then(() => { cut = true; });
  page.on("request", (request) => { if (request.url().includes("/api/v1/devices")) asked++; });
  const first = page.waitForRequest(/\/api\/v1\/devices/);
  await page.evaluate(() => { location.hash = "#inventory"; });
  await first;
  await page.clock.runFor(11000);
  assert.deepEqual({ asked, cut }, { asked: 1, cut: false });
  answer();
  await page.getByText("Conectado", { exact: true }).waitFor();
  const next = page.waitForRequest(/\/api\/v1\/devices/);
  await later(page, 16000);
  await next;
  assert.equal(asked, 2);
});

// A page whose clock is moved by hand: the automatic query comes when it is told to
async function openWithClock(t, hash = "") {
  const page = await browser.newPage();
  t.after(() => page.close());
  await page.clock.install();
  await page.goto(`${base}/${hash}`);
  await connect(page);
  return page;
}

async function nextQuery(page, path) {
  const answered = page.waitForResponse((response) => new URL(response.url()).pathname === path);
  await later(page, 15000);
  const response = await answered;
  await response.finished();
  await page.getByText("Conectado", { exact: true }).waitFor();
  return new URL(response.url());
}

test("the automatic query of an entity asks for all only if there is news, or a minute later", async (t) => {
  const path = "/api/v1/overview", view = detailFixtures[path], news = (entities) => { detailFixtures[path] = { ...view, entities, now: String(Math.random()) }; };
  Object.assign(mock, { detail: true, asked: [] });
  t.after(() => { Object.assign(mock, { detail: false, broken: null, overview: null }); detailFixtures[path] = view; });
  const page = await openWithClock(t, "#detail/core-sw-1");
  assert.equal(mock.asked.length, 11);
  const next = async () => {
    mock.asked = [];
    await nextQuery(page, path);
    return mock.asked.length === 2 ? mock.asked.map((url) => url.pathname) : mock.asked.length;
  };
  // Only the time of the answer is another, and what it is related to has gone down
  const little = [path, path];
  news(view.entities);
  mock.overview = overviewView([entity("gateway-192.0.2.1", "down")]);
  assert.deepEqual(await next(), little);
  assert.deepEqual((await rowTexts(page, "#detail-relations")).map((row) => row[3]), ["caído", "caído"]);
  assert.equal((await rowTexts(page, "#detail-checks")).length, 9);
  assert.equal(await page.locator("#detail-interfaces").getByText("Gi1/0/7").isVisible(), true);
  // It has been checked again
  const [first, ...others] = view.entities.items;
  news({ ...view.entities, items: [{ ...first, checked_at: "2026-01-01T00:07:00Z" }, ...others] });
  assert.equal(await next(), 11);
  assert.deepEqual([await next(), await next(), await next(), await next()], [little, little, little, 11]);
  // What could not be read is asked for again
  mock.broken = "/api/v1/slo";
  await page.locator("#refresh").click();
  await page.getByText("Error de consulta", { exact: true }).waitFor();
  mock.broken = null;
  assert.equal(await next(), 11);
  assert.deepEqual(await next(), little);
});

test("the automatic query takes nothing away from who is looking", async (t) => {
  const page = await openWithClock(t, "#monitoring");
  const path = "/api/v1/checks";
  // What is half written is not asked for
  await page.locator("#query").fill("limit=50&entity_id=ro");
  assert.equal((await nextQuery(page, path)).search, "?limit=50&offset=0");
  assert.equal(await page.locator("#query").inputValue(), "limit=50&entity_id=ro");
  // What is the same is not painted again
  const link = page.locator("#data-result a", { hasText: "router" });
  await link.evaluate((node) => { node.dataset.mark = "the same one"; node.focus(); });
  await nextQuery(page, path);
  assert.equal(await page.evaluate(() => document.activeElement.dataset.mark), "the same one");
  // Something new is, and what had the focus still has it
  mock.checks = [{ entity_id: "new", latency_ms: 1, observed_at: "2026-01-01T00:01:00Z" }, { entity_id: "router", latency_ms: 12, observed_at: "2026-01-01T00:00:00Z" }];
  t.after(() => { mock.checks = null; });
  await nextQuery(page, path);
  assert.equal(await page.locator("#data-result tbody tr").count(), 2);
  assert.deepEqual(await page.evaluate(() => [document.activeElement.textContent, document.activeElement.dataset.mark]), ["router", undefined]);
  // What is being copied stays, until it is not selected any more
  let asked = 0;
  page.on("request", (request) => { if (request.url().includes(path)) asked++; });
  await page.evaluate(() => getSelection().selectAllChildren(document.querySelector("#data-result td")));
  const [, last] = /^Última consulta: (.+)$/.exec(await page.locator("#updated").textContent());
  await later(page, 16000);
  assert.equal(asked, 0);
  assert.equal(await page.locator("#connection").textContent(), `En pausa desde ${last}`);
  assert.equal(await page.locator("#updated").textContent(), `Última consulta: ${last}. En pausa mientras haya texto seleccionado.`);
  // In another page, that is not when it was read
  mock.broken = "/api/v1/devices";
  t.after(() => { mock.broken = null; });
  await page.evaluate(() => { location.hash = "#inventory"; });
  await page.getByText(/^No se pudo actualizar.*HTTP 503/).waitFor();
  assert.equal(await page.locator("#updated").textContent(), "");
  await page.evaluate(() => getSelection().selectAllChildren(document.querySelector("#data-title")));
  await later(page, 16000);
  assert.equal(await page.locator("#connection").textContent(), "En pausa");
  assert.equal(await page.locator("#updated").textContent(), "Última consulta: ninguna. En pausa mientras haya texto seleccionado.");
  mock.broken = null;
  await page.evaluate(() => getSelection().removeAllRanges());
  await nextQuery(page, "/api/v1/devices");
});

test("the time is that of what is on the screen", async (t) => {
  Object.assign(mock, { captures: capturesView([captureRow("one", "completed")]), agents: agentsFixture });
  t.after(() => Object.assign(mock, { captures: null, agents: { total: 0, items: [] }, broken: null }));
  const page = await openPage(t), menu = (name) => page.getByRole("button", { name, exact: true }).click();
  await connect(page);
  const time = page.locator("#updated"), failed = page.getByText(/^No se pudo actualizar.*HTTP (503|401)/);
  await menu("Capturas");
  await page.locator("#cap-list").getByText("motivo one").waitFor();
  const read = await time.textContent();
  assert.match(read, /^Última consulta: /);
  // Asked for again, it is still what was read then
  mock.broken = "/api/v1/captures";
  await menu("Capturas");
  await failed.waitFor();
  assert.equal(await time.textContent(), read);
  // Of another resource nothing has been read
  await menu("Inventario");
  await page.getByText("Conectado", { exact: true }).waitFor();
  assert.match(await time.textContent(), /^Última consulta: /);
  mock.broken = "/api/v1/routes";
  await page.locator("#resource").selectOption({ label: "Rutas" });
  await failed.waitFor();
  assert.equal(await time.textContent(), "");
  // Nor of another entity, of another network or for another token
  for (const [name, broken, change] of [
    ["Detalle", "/api/v1/timeline", () => page.evaluate(() => { location.hash = "#detail/web"; })],
    ["Topología", "/api/v1/agents/topology", () => page.locator("#topology-source").selectOption("agent-madrid")],
    ["Capturas", null, async () => { await page.locator("#token").fill("other"); await page.locator("#connect").click(); }],
  ]) {
    mock.broken = null;
    await menu(name);
    await page.getByText("Conectado", { exact: true }).waitFor();
    assert.match(await time.textContent(), /^Última consulta: /, name);
    mock.broken = broken;
    await change();
    await failed.waitFor();
    assert.equal(await time.textContent(), "", name);
  }
});

test("a page that asks for nothing says neither that it is connected nor that it waits", async (t) => {
  const page = await openWithClock(t);
  for (const name of ["Operaciones", "Grafana"]) {
    await page.getByRole("button", { name, exact: true }).click();
    const says = () => page.evaluate(() => ["connection", "updated"].map((id) => [document.getElementById(id).textContent, document.getElementById(id).className]));
    assert.deepEqual(await says(), [["Sin consultar", "status"], ["", ""]], name);
    // Somebody copies something of it
    await page.evaluate(() => getSelection().selectAllChildren(document.querySelector("#page-title")));
    await later(page, 16000);
    assert.deepEqual(await says(), [["Sin consultar", "status"], ["", ""]], name);
    await page.evaluate(() => getSelection().removeAllRanges());
  }
});

test("the point of a chart that is being looked at stays with new data", async (t) => {
  const page = await openWithClock(t);
  const check = (minute, latency_ms) => ({ entity_id: "router", latency_ms, observed_at: `2026-01-01T00:0${minute}:00Z` });
  mock.checks = [check(2, 20), check(1, 10)];
  t.after(() => { mock.checks = null; });
  await nextQuery(page, "/api/v1/checks");
  await page.locator("#latency-chart svg").focus();
  await page.keyboard.press("ArrowLeft");
  assert.match(await page.locator("#latency-chart .tip").textContent(), /^20\.00 ms/);
  mock.checks = [check(3, 30), ...mock.checks];
  await nextQuery(page, "/api/v1/checks");
  assert.match(await page.locator("#latency-chart .facts").textContent(), /3 muestras$/);
  assert.match(await page.locator("#latency-chart .tip").textContent(), /^20\.00 ms/);
  await page.keyboard.press("ArrowRight");
  assert.match(await page.locator("#latency-chart .tip").textContent(), /^30\.00 ms/);
});

// What is written in these places from now on, which is what a screen reader says
async function saidIn(page, places) {
  await page.evaluate((selector) => {
    window.said = [];
    const observer = new MutationObserver((changes) => { window.said.push(...new Set(changes.map(({ target }) => target.id))); });
    document.querySelectorAll(selector).forEach((place) => observer.observe(place, { childList: true }));
  }, places);
  return () => page.evaluate(() => window.said);
}

test("the automatic query does not hide why an action failed", async (t) => {
  mock.captures = capturesView([captureRow("gone", "completed", { packets: 1 })]);
  t.after(() => { mock.captures = null; });
  const page = await openWithClock(t, "#captures");
  await page.getByRole("button", { name: /^Descargar/ }).click();
  await page.getByText("HTTP 409: this capture has no file").waitFor();
  await nextQuery(page, "/api/v1/captures");
  assert.equal(await page.getByText("HTTP 409: this capture has no file").isVisible(), true);
  // Nor does that hide that what is on the screen is old
  mock.captures = null;
  await later(page, 15000);
  await page.getByText(/^No se pudo actualizar.*HTTP 403/).waitFor();
  assert.equal(await page.getByText("HTTP 409: this capture has no file").isVisible(), true);
  // The same, once more, is not said again
  const said = await saidIn(page, "#stale, #notice");
  const again = page.waitForResponse((response) => new URL(response.url()).pathname === "/api/v1/captures");
  await later(page, 15000);
  await (await again).finished();
  await page.getByText("Error de consulta").waitFor();
  assert.deepEqual(await said(), []);
  // Unless somebody asks for it
  await page.locator("#refresh").click();
  await page.waitForFunction(() => window.said.includes("stale"));
  assert.equal(await page.getByText(/^No se pudo actualizar.*HTTP 403/).isVisible(), true);
  mock.captures = capturesView([]);
  await page.locator("#refresh").click();
  await page.locator("#notice").waitFor({ state: "hidden" });
  await page.locator("#stale").waitFor({ state: "hidden" });
});

test("the end of a capture does not say again what could not be read", async (t) => {
  mock.captures = capturesView([captureRow("now", "running", { started_at: new Date().toISOString(), duration_seconds: 20 })]);
  t.after(() => Object.assign(mock, { captures: null, broken: null }));
  const page = await openWithClock(t, "#captures"), path = "/api/v1/captures";
  mock.broken = path;
  await later(page, 15000);
  await page.getByText(/^No se pudo actualizar.*HTTP 503/).waitFor();
  const said = await saidIn(page, "#stale");
  // It ends before the next automatic query
  const again = page.waitForResponse((response) => new URL(response.url()).pathname === path);
  await later(page, 9000);
  await (await again).finished();
  await page.getByText("Error de consulta").waitFor();
  assert.deepEqual(await said(), []);
});

test("back returns to what was on the screen, with its query", async (t) => {
  const page = await openPage(t);
  await connect(page);
  await page.getByRole("button", { name: "Monitorización", exact: true }).click();
  await page.locator("#resource").selectOption({ label: "Checks fallidos" });
  await page.locator("#query").fill("limit=20&success=false");
  await page.getByRole("button", { name: "Consultar" }).click();
  const address = "#monitoring/Checks%20fallidos?limit=20&success=false";
  assert.equal(new URL(page.url()).hash, address);
  await page.locator("#data-result a", { hasText: "router" }).click();
  await page.getByText("dispositivo · router").waitFor();
  const seen = async () => [await page.locator("#data-title").textContent(), await page.locator("#query").inputValue()];
  await goBack(page);
  await page.locator("#data-result a", { hasText: "router" }).waitFor();
  assert.deepEqual(await seen(), ["Checks fallidos", "limit=20&success=false"]);
  await goBack(page);
  assert.deepEqual(await seen(), ["Checks fallidos", "limit=50&offset=0&success=false"]);
  await goBack(page);
  assert.deepEqual(await seen(), ["Checks", "limit=50&offset=0"]);
  await goBack(page);
  assert.equal(await page.locator("#page-title").textContent(), "Resumen");
  // It can also be shared
  await page.goto(`${base}/${address}`);
  await page.reload();
  assert.deepEqual(await seen(), ["Checks fallidos", "limit=20&success=false"]);
});

test("an operation is sent once, and until its answer nothing else seems to be it", async (t) => {
  const page = await openPage(t);
  await connect(page);
  const path = "/api/v1/incidents/i-1", { answer } = slow(t, path);
  let sent = 0;
  page.on("request", (request) => { if (request.url().endsWith(path)) sent++; });
  await page.getByRole("button", { name: "Operaciones", exact: true }).click();
  await page.locator("#action").selectOption({ label: "Detalle de incidente" });
  const run = page.getByRole("button", { name: "Ejecutar operación" });
  // Whoever does the same again is answered again
  const said = await saidIn(page, "#notice");
  await run.click();
  await run.click();
  assert.deepEqual(await said(), ["notice", "notice"]);
  assert.equal(await page.locator("#notice").textContent(), "Introduce el identificador requerido.");
  await page.locator("#action-id").fill("i-1");
  await run.click();
  assert.equal(await page.locator("#action-result").textContent(), "Ejecutando «Detalle de incidente»…");
  assert.equal(await run.isDisabled(), true);
  await page.locator("#action-id").press("Enter");
  answer();
  await page.locator("#action-result").getByText("items").waitFor();
  assert.equal(await run.isDisabled(), false);
  assert.equal(sent, 1);
});

test("a map does not mix two networks, and keeps the chosen node", async (t) => {
  mock.agents = agentsFixture;
  t.after(() => { mock.agents = { total: 0, items: [] }; mock.broken = null; });
  const page = await openPage(t);
  await connect(page);
  await page.getByRole("button", { name: "Topología", exact: true }).click();
  await page.getByRole("button", { name: "Router (dispositivo)" }).click();
  await page.locator("#refresh").click();
  await page.getByText("Conectado", { exact: true }).waitFor();
  assert.equal(await page.locator("#topology-graph .node.selected").getAttribute("aria-label"), "Router (dispositivo)");
  assert.match(await page.locator("#topology-detail").textContent(), /"id": "router"/);
  mock.broken = "/api/v1/agents/topology";
  await page.locator("#topology-source").selectOption("agent-madrid");
  await page.getByText(/HTTP 503/).waitFor();
  assert.equal(await page.locator("#topology-graph .node").count(), 0);
  assert.equal(await page.locator("#topology-detail").textContent(), "Selecciona un nodo.");
  assert.equal(await page.locator("#topology-open").isVisible(), false);
});

test("what could not be read is not shown as having nothing", async (t) => {
  const page = await openDetail(t, "#detail/core-sw-1");
  const unread = "No se ha podido leer.";
  for (const [path, ids] of [["/api/v1/incidents", ["detail-incidents"]], ["/api/v1/topology", ["detail-relations", "detail-properties"]], ["/api/v1/checks", ["detail-checks", "detail-latency"]], ["/api/v1/overview", []]]) {
    mock.broken = path;
    await page.locator("#refresh").click();
    await page.getByText("Error de consulta", { exact: true }).waitFor();
    for (const id of ids) assert.equal(await page.locator(`#${id}`).textContent(), unread, id);
  }
  const told = await cards(page, "detail-summary");
  assert.deepEqual([told[0], ...told.slice(4)], [`Estado | — | ${unread}`, `Incidentes en curso | — | ${unread}`, `Anomalías en curso | — | ${unread}`]);
  mock.broken = null;
  await page.locator("#refresh").click();
  await page.locator("#detail-incidents").getByText("Old one").waitFor();
  // Nobody checks an interface: only the topology says how it is
  await page.evaluate(() => { location.hash = "#detail/gateway-192.0.2.1"; });
  await page.getByText("gateway · gateway-192.0.2.1").waitFor();
  assert.equal(await page.locator("#detail-summary .metric").first().textContent(), "EstadobienSegún la topología");
  assert.equal(await page.locator("#detail-incidents").textContent(), "Sin datos para esta consulta.");
});

test("another token does not see what the previous one sent or could do", async (t) => {
  mock.captures = capturesView([captureRow("old", "completed")]);
  t.after(() => { mock.captures = null; });
  const page = await openTelegram(t);
  const texts = ["tg-status", "tg-status-text", "tg-history", "tg-preview", "tg-received", "tg-received-count", "cap-status", "cap-text", "cap-count", "cap-list"];
  const seen = () => Promise.all(texts.map((id) => page.locator(`#${id}`).textContent()));
  const fresh = await browser.newPage();
  await fresh.goto(base);
  const before = await Promise.all(texts.map((id) => fresh.locator(`#${id}`).textContent()));
  await fresh.close();
  await page.locator("#tg-text").fill("Solo para mí");
  page.once("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: "Enviar a Telegram" }).click();
  await page.locator("#tg-history li.ok").waitFor();
  await page.getByRole("button", { name: "Capturas", exact: true }).click();
  await page.getByText("Activadas", { exact: true }).waitFor();
  assert.equal(await page.locator("#cap-form").isVisible(), true);
  await page.getByRole("button", { name: "Resumen", exact: true }).click();
  await page.locator("#token").fill("of-someone-else");
  await page.locator("#connect").click();
  await page.getByText(/HTTP 401/).waitFor();
  assert.deepEqual(await seen(), before);
  assert.notEqual(await page.locator("#cap-form").getAttribute("hidden"), null);
  assert.equal(await page.locator("#tg-send").isDisabled(), true);
});

test("another token does not see what the previous one left on the screen", async (t) => {
  const page = await openDetail(t, "#topology");
  await page.getByRole("button", { name: "core (dispositivo)" }).click();
  assert.match(await page.locator("#topology-detail").textContent(), /rack4/);
  await page.getByRole("link", { name: "Ver el detalle" }).click();
  await page.locator("#detail-properties").getByText("rack4").waitFor();
  // The answer to an operation comes when the token has already changed
  const path = "/api/v1/incidents/i-1", { answer } = slow(t, path);
  const result = page.locator("#action-result"), empty = await result.textContent();
  await page.getByRole("button", { name: "Operaciones", exact: true }).click();
  await page.locator("#action").selectOption({ label: "Detalle de incidente" });
  await page.locator("#action-id").fill("i-1");
  const answered = page.waitForResponse((response) => response.url().endsWith(path));
  await page.locator("#action-form").getByRole("button").click();
  await page.locator("#token").fill("of-someone-else");
  await page.locator("#connect").click();
  answer();
  await (await answered).finished();
  await page.getByRole("button", { name: "Resumen", exact: true }).click();
  await page.getByText(/HTTP 401/).waitFor();
  assert.equal(await result.textContent(), empty);
  for (const id of ["topology-detail", "topology-graph", "detail-body", "summary"]) {
    assert.doesNotMatch(await page.locator(`#${id}`).textContent(), /rack4|Example|Gi1/, id);
  }
  for (const id of ["topology-open", "detail-check"]) assert.equal(await page.locator(`#${id}`).getAttribute("hidden"), "", id);
});

test("another token finds neither the last question nor what was being written", async (t) => {
  mock.overview = overviewView([entity("db", "down", { error: "secret error" })], { incidents: { total: 1, open: 1, items: [incident("db", "open")] } });
  mock.captures = capturesView([]);
  t.after(() => Object.assign(mock, { overview: null, captures: null }));
  const page = await openIncidents(t, [incident("db", "open")], "#captures");
  await page.locator("#cap-reason").fill("Mirar al despacho 3");
  await page.evaluate(() => { location.hash = "#detail/db"; });
  await page.locator("#detail-silences").getByText("No está silenciado.").waitFor();
  await page.locator("#silence-reason").fill("Cambio secreto");
  await page.evaluate(() => { location.hash = "#overview"; });
  await page.locator("#troubled").getByText("secret error").waitFor();
  await page.locator("#ongoing").getByRole("button", { name: /^Ver el incidente/ }).click();
  mock.refuse = [409, { error: "invalid transition" }];
  page.once("dialog", (question) => question.accept(""));
  await page.getByRole("dialog").getByRole("button", { name: /^Resolver/ }).click();
  await page.getByRole("dialog").getByText("HTTP 409: invalid transition").waitFor();
  await page.evaluate(() => { document.querySelector("#token").value = "of-someone-else"; document.querySelector("#connect").click(); });
  await page.getByText(/HTTP 401/).waitFor();
  assert.equal(await page.getByRole("dialog").isVisible(), false);
  const left = await page.locator("main").evaluate((main) => [main.textContent, ...[...main.querySelectorAll("input")].map((input) => input.value)].join(" "));
  assert.doesNotMatch(left, /secret|Check failed|invalid transition|despacho/i);
});

test("an address written by hand does not break the page", async (t) => {
  for (const [hash, title] of [["#%", "Resumen"], ["#nothing/%E0%A4", "Resumen"], ["#detail/%", "Detalle"], ["#detail/%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E", "Detalle"]]) {
    const page = await browser.newPage();
    t.after(() => page.close());
    const errors = [];
    page.on("pageerror", (error) => errors.push(error.message));
    await page.goto(`${base}/${hash}`);
    await connect(page);
    assert.equal(await page.locator("#page-title").textContent(), title, hash);
    assert.equal(await page.locator("main img").count(), 0, hash);
    assert.deepEqual(errors, [], hash);
  }
});

test("the same target is compared across three sites", async (t) => {
  mock.agents = agentsFixture;
  t.after(() => { mock.agents = { total: 0, items: [] }; });
  const page = await openPage(t);
  await connect(page);
  await page.getByRole("button", { name: "Multi-sitio", exact: true }).click();
  const panels = page.locator("#compare-chart .compare");
  await panels.first().waitFor();
  assert.equal(await panels.count(), 2);
  const first = panels.first();
  assert.match(await first.locator("h3").textContent(), /192\.0\.2\.10 · icmp.*caído en parte de los sitios/);
  assert.deepEqual(await first.locator(".value").allTextContents().then((v) => v.map((s) => s.replace(",", "."))), ["10 ms", "25 ms", "60.1 ms"]);
  // Lengths follow the latency
  const widths = await first.locator(".bar").evaluateAll((bars) => bars.map((bar) => bar.getBoundingClientRect().width));
  assert.ok(Math.abs(widths[1] / widths[0] - 2.5) < 0.05, `${widths}`);
  assert.ok(Math.abs(widths[2] / widths[0] - 6) < 0.1, `${widths}`);
  // Names come from the agents: they are text
  assert.equal(await page.locator("#compare-chart b").count(), 0);
  assert.match(await first.locator("li").nth(2).textContent(), /<b>paris<\/b>caído/);
  // The details, with the keyboard too
  assert.equal(await first.locator(".tip").nth(1).isVisible(), false);
  await first.locator("li").nth(1).focus();
  assert.match(await first.locator(".tip").nth(1).textContent(), /p95 26 ms · 15 ms más que madrid · 100 % disponible · 20 muestras/);
  assert.equal(await first.locator(".tip").nth(1).isVisible(), true);
  // Nobody reaches the second one: no bars
  assert.equal(await panels.nth(1).locator(".bar").count(), 0);
  assert.match(await panels.nth(1).textContent(), /caído en todos los sitios/);
  // The same numbers are in the table
  assert.equal(await page.locator("#data-result tbody tr").count(), 5);
  const target = page.locator("#data-result thead th").first();
  assert.deepEqual([await target.textContent(), await target.getAttribute("title")], ["Destino", "target"]);

  await page.locator("#resource").selectOption({ label: "Agentes" });
  await page.locator("#data-result").getByText("agent-paris").waitFor();
  assert.equal(await panels.count(), 0);
  assert.equal(await page.locator("#data-result .badge.warn").textContent(), "sin noticias");
});

test("resource queries display rows and SNMP history chart", async (t) => {
  const page = await openPage(t);
  await connect(page);
  await page.getByRole("button", { name: "SNMP y tráfico" }).click();
  await page.locator("#resource").selectOption({ label: "Histórico de interfaz" });
  await page.locator("#query").fill("target_id=router&if_index=2");
  await page.getByRole("button", { name: "Consultar" }).click();
  await page.getByRole("img", { name: "Tráfico de salida (bps)" }).waitFor();
  assert.match(await page.locator("#data-result").textContent(), /42/);
  assert.match(await page.locator("#data-result").textContent(), /24/);
  assert.deepEqual(await page.locator("#history-chart figcaption").allTextContents(), ["Tráfico de entrada", "Tráfico de salida"]);
  assert.equal(await page.locator("#history-chart svg circle").count(), 2);
  assert.match(await page.locator("#history-chart .facts").first().textContent(), /^Máx\. 42 bps · media 42 bps · 1 muestra$/);

  // Without the device there is nothing to ask for yet
  await page.locator("#resource").selectOption({ label: "Histórico de CPU y memoria" });
  await page.getByText("Escribe arriba, en los parámetros, el valor de target_id=").waitFor();
  // Nothing has been asked for: it does not say that the token works
  await page.locator("#connect").click();
  assert.equal(await page.locator("#connection").textContent(), "Sin consultar");
  assert.equal(await page.locator("#history-chart").textContent(), "");
  await page.locator("#query").fill("target_id=router");
  await page.getByRole("button", { name: "Consultar" }).click();
  await page.locator("#history-chart").getByText("Memoria usada").waitFor();
  assert.deepEqual(await page.locator("#history-chart .facts").allTextContents(), ["Máx. 40.00 % · media 40.00 % · 1 muestra", "Máx. 25.00 % · media 25.00 % · 1 muestra"]);
  // A percentage is drawn against 100: the lower one is lower
  const heights = await page.locator("#history-chart svg circle").evaluateAll((dots) => dots.map((dot) => Number(dot.getAttribute("cy"))));
  assert.ok(heights[0] < heights[1] && heights[0] > 30, `${heights}`);
});

test("answers with items inside others are shown as plain rows", async (t) => {
  const page = await openPage(t);
  await connect(page);
  const rows = async (category, resource) => {
    await page.getByRole("button", { name: category, exact: true }).click();
    await page.locator("#resource").selectOption({ label: resource });
    await page.locator("#data-result tbody tr").first().waitFor();
    return page.locator("#data-result tbody tr").evaluateAll((all) => all.map((row) => [...row.cells].map((cell) => cell.textContent)));
  };
  const text = async (...where) => (await rows(...where)).map((row) => row.join(" | "));
  assert.match((await text("Inventario", "Subredes"))[0], /^192\.0\.2\.0\/24 \| iface-eth0, iface-eth1 \| routing_table \| 1 \| /);
  assert.match((await text("Inventario", "Gateways"))[0], /^192\.0\.2\.1 \| eth0 \| sí \| bien \| 3 \| 0 \| .+ \| device-eth0 \| — \| /);
  const vlans = await text("Inventario", "VLAN");
  assert.match(vlans[0], /^10 \| users \| core-sw-1 \| 2 \| 2, 7 \| 2 \| /);
  assert.equal(vlans[1], "10 | eth0.10 | este equipo (eth0) | — | — | — | —");
  assert.equal(vlans[2], "30 | moved | este equipo | — | — | — | —");
  assert.match((await text("Inventario", "Vecinos"))[0], /^192\.0\.2\.9 \| eth0 \| — \| — \| .+ \| no \| sí \| sí \| /);
  assert.match((await text("Inventario", "Versiones de la topología"))[0], / \| 7 \| 6 \| version-1$/);
  const causes = await text("Incidentes", "Causas probables");
  assert.match(causes[0], /^gw is down, and so are the 2 that need it \| 83 \| sus checks \| web, <i>db<\/i> \| .+ \| — \| confirmada por ops \| h1$/);
  assert.match(causes[1], /^switch may be down \| 40 \| coincidencia \| — \| .+ \| .+ \| — \| h2$/);
  assert.deepEqual(await text("Incidentes", "Reglas de alerta"), [
    "<b>Lento</b> | sí | web (http), db (http, aplazada) | falla más del 12.5 % en 300 s | servicio | http | aviso | 60 | — | slow",
    "De una versión posterior | no | — | something_else | dispositivo | — | crítica | 0 | — | new",
  ]);
  assert.equal(await page.locator("#data-meta").textContent(), "2 filas. Desactivado en la configuración. Hay más, que no caben aquí.");
  assert.match((await text("Incidentes", "Cronología"))[0], / \| anomalía \| web \| Anomaly: <b>latency<\/b> spike$/);
  assert.equal(await page.locator("#data-result b").count(), 0);
  assert.match((await text("SNMP y tráfico", "Vecinos LLDP"))[0], /^core-sw-1 \| Gi1\/0\/7 \| server-1 \| — \| eth0 \| — \| — \| /);
  const events = await text("Monitorización", "Eventos");
  assert.match(events[0], / \| no responde \| aviso \| web \| servicio \| target: <b>web<\/b> · success: false · latency_ms: 1[.,]?234[.,]57 · added_nodes: a, b, c, d, e y 1 más \| monitoring \| — \| e-1$/);
  assert.match(events[1], / \| of_a_later_version \| informativa \| web \| servicio \| \{ \| monitoring /);
  assert.equal((await text("SNMP y tráfico", "Ranking de tráfico"))[0].split(" | ").slice(0, 12).join(" | "), "core-sw-1 | core | Gi1/0/7 | 7 | 1.5 Mbps | 1 Mbps | 500 kbps | 2.6 Mbps | 2.5 Mbps | 650 MB | 0.1 | 1 Gbps");
  // As IF-MIB numbers them: 1 and 7
  assert.match((await text("SNMP y tráfico", "Interfaces SNMP"))[0], /^core-sw-1 \| 7 \| Gi1\/0\/7 \| uplink \| sin su interfaz base \| sí \| 1 Gbps \| 0 bps \| — /);
  const devices = await text("Capacidad y SLO", "Capacidad de CPU y memoria");
  assert.equal(devices[0], "core | core-sw-1 | CPU | 61.23 | creciendo | 60.5 | 80 | 18.77 | 12.51 | 11 | — | 1.5 | semanal | 0.98 | 100");
  assert.match(devices[1], /^core \| core-sw-1 \| memoria \| — \| faltan datos \| — \| 85 /);
  await page.goto(`${base}/#capacity/SLO?entity_id=web&target=99.9`);
  await page.locator("#data-result").getByText("99.99", { exact: true }).waitFor();
  assert.equal((await page.locator("#data-result tbody td").allTextContents()).join(" | "), "web | 99.99 | 99.9 | 1 | rápido | 7 | 6.5 | 99999 | 100000 | 0 | 9 | 12 | 48.3 | — | —"); // one failed: it is not 100
  // Amounts are readable, and exact on hover
  assert.match((await text("Flujos", "Quién usa la red"))[0], /^192\.0\.2\.10 \| 1\.5 MB \| 9 \| 1 \| 75 \| 3\.3 kbps \| /);
  assert.equal(await page.locator("#data-result td").nth(1).getAttribute("title"), "1500000");
  assert.match(await page.locator("#data-meta").textContent(), /^1 fila\. Desactivado en la configuración\.$/);
});

async function openCaptures(t, view) {
  mock.captures = view;
  mock.captureCalls.length = 0;
  t.after(() => { mock.captures = null; });
  const page = await openPage(t);
  await connect(page);
  await page.getByRole("button", { name: "Capturas", exact: true }).click();
  return page;
}

test("captures are started, stopped, downloaded and deleted", async (t) => {
  const page = await openCaptures(t, capturesView([
    captureRow("old", "completed", { packets: 38, bytes: 3648, filter: null, reason: "<b>lenta</b>" }),
    captureRow("bad", "failed", { error: "eth0: You don't have permission" }),
  ]));
  await page.getByText("Activadas", { exact: true }).waitFor();
  assert.match(await page.locator("#cap-text").textContent(), /^Hasta 300 s y 10\.5 MB por captura; los archivos se borran a las 24 h\. Se guardan solo las cabeceras, sin el contenido\.$/);
  assert.equal(await page.locator("#cap-payload-label").isHidden(), true);
  const list = page.locator("#cap-list tbody tr");
  assert.match(await list.nth(1).textContent(), /fallida.*You don't have permission/);
  assert.equal(await list.nth(1).getByRole("button").count(), 0);
  assert.equal(await page.locator("#cap-list b").count(), 0);

  // The token goes in a header, so the file comes through the page
  const waiting = page.waitForEvent("download");
  await page.getByRole("button", { name: /^Descargar la captura/ }).click();
  const download = await waiting;
  assert.equal(download.suggestedFilename(), "netwatch-eth0-old.pcap");
  assert.deepEqual(readFileSync(await download.path()), PCAP);

  // Only what was filled in is sent
  await page.locator("#cap-protocol").selectOption("tcp");
  await page.locator("#cap-port").fill("443");
  await page.locator("#cap-reason").fill("  web lenta ");
  await page.getByRole("button", { name: "Capturar" }).click();
  await list.first().getByText("en marcha").waitFor();
  assert.deepEqual(mock.captureCalls.at(-1), { method: "POST", path: "/api/v1/captures", body: { interface: "eth0", duration_seconds: 30, reason: "web lenta", protocol: "tcp", port: 443 } });
  await page.getByRole("button", { name: "Parar la captura «motivo new»" }).click();
  await list.first().getByText("terminada").waitFor();
  assert.equal(mock.captureCalls.at(-1).path, "/api/v1/captures/new/stop");

  // Deleting cannot be undone: it asks
  const remove = page.getByRole("button", { name: "Borrar la captura «motivo new»" });
  page.once("dialog", (dialog) => dialog.dismiss());
  await remove.click();
  assert.equal(mock.captureCalls.at(-1).method, "POST");
  page.once("dialog", (dialog) => dialog.accept());
  await remove.click();
  await list.first().getByText("borrada").waitFor();
  assert.equal(await list.first().getByRole("button").count(), 0);
});

test("captures ask before keeping the content and explain what fails", async (t) => {
  const page = await openCaptures(t, capturesView([captureRow("gone", "completed", { packets: 1 })], { allow_payload: true }));
  await page.locator("#cap-payload").check();
  await page.locator("#cap-reason").fill("handshake");
  page.once("dialog", (dialog) => dialog.dismiss());
  await page.getByRole("button", { name: "Capturar" }).click();
  assert.equal(mock.captureCalls.length, 0);
  page.once("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: "Capturar" }).click();
  await page.locator("#cap-list").getByText("en marcha").waitFor();
  assert.equal(mock.captureCalls[0].body.payload, true);
  await page.getByRole("button", { name: "Descargar la captura «motivo gone»" }).click();
  await page.getByText("«Descargar la captura «motivo gone»» no se ha podido hacer: HTTP 409: this capture has no file", { exact: true }).waitFor();
  // Nothing changes with a download, with or without an answer
  await page.route("**/pcap", (route) => route.abort());
  await page.getByRole("button", { name: "Descargar la captura «motivo gone»" }).click();
  await page.getByText("«Descargar la captura «motivo gone»» no se ha podido hacer: no hay conexión con el servidor", { exact: true }).waitFor();
});

test("captures that are off can only be read, and need an administrator", async (t) => {
  const page = await openCaptures(t, capturesView([captureRow("old", "completed")], { enabled: false, interfaces: [] }));
  await page.getByText("Desactivadas", { exact: true }).waitFor();
  assert.equal(await page.locator("#cap-form").isHidden(), true);
  assert.equal(await page.locator("#cap-list tbody tr").count(), 1);
  assert.equal(await page.locator("#cap-list button").count(), 0);
  mock.captures = null;
  await page.locator("#refresh").click();
  await page.getByText(/HTTP 403: tu token no tiene permiso para esto/).waitFor();
});

test("category navigation presents each available resource and empty results", async (t) => {
  const page = await openPage(t);
  await connect(page);
  for (const [category, resource] of [
    ["Inventario", "Dispositivos"],
    ["Monitorización", "Checks"],
    ["Incidentes", "Incidentes"],
    ["SNMP y tráfico", "Dispositivos SNMP"],
    ["Flujos", "Quién usa la red"],
    ["Multi-sitio", "Comparar sitios"],
    ["Capacidad y SLO", "Capacidad de interfaces"],
  ]) {
    await page.getByRole("button", { name: category, exact: true }).click();
    assert.equal(await page.locator("#data-title").textContent(), resource);
    await page.getByText("Conectado", { exact: true }).waitFor();
  }
  await page.locator("#data-result").getByText("Sin datos para esta consulta.").waitFor();
});

test("maintenance actions require confirmation and show API results", async (t) => {
  const page = await openPage(t);
  await connect(page);
  await page.getByRole("button", { name: "Operaciones" }).click();
  await page.locator("#action").selectOption({ label: "Crear silencio" });
  await page.locator("#action-body").fill(JSON.stringify({ reason: "mantenimiento", duration_minutes: 1 }));
  page.once("dialog", (dialog) => dialog.dismiss());
  await page.getByRole("button", { name: "Ejecutar operación" }).click();
  assert.match(await page.locator("#action-result").textContent(), /Todavía no/);
  page.once("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: "Ejecutar operación" }).click();
  await page.getByText(/"silence-1"/).waitFor();
  await page.locator("#action").selectOption({ label: "Cancelar silencio" });
  await page.locator("#action-id").fill("silence-1");
  page.once("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: "Ejecutar operación" }).click();
  await page.getByText(/"cancelled": true/).waitFor();
  const result = page.locator("#action-result");
  await page.route("**/api/v1/silences/silence-1", (route) => route.fulfill({ status: 504, contentType: "text/html", body: "<h1>Gateway Timeout</h1>" }));
  page.once("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: "Ejecutar operación" }).click();
  await result.getByText("No se sabe si se ha hecho: respuesta no válida (504): <h1>Gateway Timeout</h1>", { exact: true }).waitFor();
  await page.route("**/api/v1/incidents/i-1", (route) => route.abort());
  await page.locator("#action").selectOption({ label: "Detalle de incidente" });
  await page.locator("#action-id").fill("i-1");
  await page.getByRole("button", { name: "Ejecutar operación" }).click();
  await result.getByText("Error: no hay conexión con el servidor", { exact: true }).waitFor();
  await page.locator("#action").selectOption({ label: "Crear silencio" });
  await page.locator("#action-body").fill("{");
  await page.getByRole("button", { name: "Ejecutar operación" }).click();
  await page.getByText(/JSON inválido/).waitFor();
});

// A different origin than the page (127.0.0.1), served by the same mock.
const serviceOrigin = () => `http://localhost:${server.address().port}`;

test("grafana opens the configured dashboard without typing a URL", async (t) => {
  mock.observability = observabilityView({ url: serviceOrigin() });
  t.after(() => { mock.observability = null; });
  const page = await openPage(t);
  await connect(page);
  await page.getByRole("button", { name: "Grafana", exact: true }).click();
  await page.frameLocator("#external-frame").getByText("Servicio de prueba /service").waitFor();
  assert.equal(await page.locator("#external-status").textContent(), "operativo");
  assert.equal(await page.getByRole("link", { name: /Abrir en otra pestaña/ }).getAttribute("href"), `${serviceOrigin()}/service`);
  assert.equal(await page.locator("#external-help").isHidden(), true);
  await page.locator("#external-pages").getByRole("button", { name: "Incidentes y operaciones" }).click();
  await page.frameLocator("#external-frame").getByText("Servicio de prueba /service-ops").waitFor();
  assert.equal(await page.locator("#external-pages").getByRole("button", { name: "Incidentes y operaciones" }).getAttribute("aria-pressed"), "true");
  assert.equal(await page.locator('nav button[data-id="grafana"]').getAttribute("data-health"), "ok");
  assert.equal(await page.locator('nav button[data-id="prometheus"]').getAttribute("data-health"), "bad");
});

test("grafana that forbids framing shows how to fix it instead of a blank frame", async (t) => {
  mock.observability = observabilityView({ url: serviceOrigin(), embeddable: false, detail: "Define GF_SECURITY_ALLOW_EMBEDDING=true en Grafana." });
  t.after(() => { mock.observability = null; });
  const page = await openPage(t);
  await connect(page);
  await page.getByRole("button", { name: "Grafana", exact: true }).click();
  await page.locator("#external-help").getByText(/GF_SECURITY_ALLOW_EMBEDDING=true/).waitFor();
  assert.equal(await page.locator("#external-status").textContent(), "no incrustable");
  assert.equal(await page.locator("#external-frame").isHidden(), true);
  assert.equal(await page.locator("#external-help").getByRole("link", { name: /Abrir Grafana en otra pestaña/ }).getAttribute("href"), `${serviceOrigin()}/service`);
});

test("prometheus down shows the command to start it", async (t) => {
  mock.observability = observabilityView({ url: serviceOrigin() });
  t.after(() => { mock.observability = null; });
  const page = await openPage(t);
  await connect(page);
  await page.getByRole("button", { name: "Prometheus", exact: true }).click();
  await page.locator("#external-help").getByText("docker compose --profile observability up -d").waitFor();
  assert.equal(await page.locator("#external-status").textContent(), "sin conexión");
  assert.equal(await page.locator("#external-frame").isHidden(), true);
  // No URL configured on the server: same host as the UI, standard port.
  assert.match(await page.locator("#external-base").textContent(), /^http:\/\/127\.0\.0\.1:9090 \(por defecto\)$/);
});

test("without a token the UI still points at the default address", async (t) => {
  const page = await openPage(t);
  await page.getByRole("button", { name: "Grafana", exact: true }).click();
  await page.locator("#external-detail").getByText(/No se pudo comprobar el estado/).waitFor();
  assert.equal(await page.locator("#external-status").textContent(), "sin comprobar");
  assert.equal(await page.locator("#external-frame").getAttribute("src"), "http://127.0.0.1:3000/d/netwatch-overview?orgId=1&kiosk");
});

test("a browser URL override is validated, used and can be reset", async (t) => {
  mock.observability = observabilityView({ url: null, status: "up" });
  t.after(() => { mock.observability = null; });
  const page = await openPage(t);
  await connect(page);
  await page.getByRole("button", { name: "Grafana", exact: true }).click();
  await page.locator("#external-settings summary").click();
  for (const bad of [`${base}/`, `http://user:pass@localhost:${server.address().port}/`]) {
    await page.locator("#external-url").fill(bad);
    await page.getByRole("button", { name: "Usar esta URL" }).click();
    await page.getByText(/otro origen, sin credenciales/).waitFor();
  }
  await page.locator("#external-url").fill(`${serviceOrigin()}/`);
  await page.getByRole("button", { name: "Usar esta URL" }).click();
  await page.frameLocator("#external-frame").getByText("Servicio de prueba /service").waitFor();
  assert.match(await page.locator("#external-base").textContent(), /\(este navegador\)$/);
  assert.match(await page.locator("#external-detail").textContent(), /este navegador usa otra/);
  await page.reload();
  await page.getByRole("button", { name: "Grafana", exact: true }).click();
  assert.equal(await page.locator("#external-url").inputValue(), serviceOrigin());
  // openExternal() clears the frame and checkExternal() sets it again after an
  // asynchronous status request: wait for it instead of racing it.
  await page.waitForFunction(() => document.getElementById("external-frame").hasAttribute("src"));
  // After the reload there is no token: default shortcuts, override still applied.
  assert.equal(await page.locator("#external-frame").getAttribute("src"), `${serviceOrigin()}/d/netwatch-overview?orgId=1&kiosk`);
  await page.getByRole("button", { name: "Restablecer" }).click();
  assert.equal(await page.locator("#external-frame").getAttribute("src"), "http://127.0.0.1:3000/d/netwatch-overview?orgId=1&kiosk");
});

test("overview shows Grafana and Prometheus status with a shortcut", async (t) => {
  mock.observability = observabilityView({ url: serviceOrigin() });
  t.after(() => { mock.observability = null; });
  const page = await openPage(t);
  await connect(page);
  const tiles = page.locator("#service-tiles .service-tile");
  await tiles.first().getByText("operativo").waitFor();
  assert.equal(await tiles.count(), 2);
  await tiles.nth(1).getByText("sin conexión").waitFor();
  await page.getByRole("button", { name: "Abrir Grafana" }).click();
  assert.equal(await page.locator("#page-title").textContent(), "Grafana");
  await page.frameLocator("#external-frame").getByText("Servicio de prueba /service").waitFor();
});

async function openTelegram(t) {
  const page = await openPage(t);
  await connect(page);
  await page.getByRole("button", { name: "Telegram", exact: true }).click();
  await page.getByText("Configurado", { exact: true }).waitFor();
  return page;
}

test("hash navigation opens a category and marks it as current", async (t) => {
  const page = await browser.newPage();
  t.after(() => page.close());
  await page.goto(`${base}/#incidents`);
  assert.equal(await page.locator("#page-title").textContent(), "Incidentes");
  assert.equal(await page.getByRole("button", { name: "Incidentes", exact: true }).getAttribute("aria-current"), "page");
  await page.getByRole("button", { name: "Topología", exact: true }).click();
  assert.equal(new URL(page.url()).hash, "#topology");
});

test("tables format values, paginate and filter rows", async (t) => {
  const page = await openPage(t);
  await connect(page);
  await page.getByRole("button", { name: "Inventario", exact: true }).click();
  await page.locator("#resource").selectOption({ label: "Interfaces" });
  await page.locator("#query").fill("limit=2&offset=0");
  await page.getByRole("button", { name: "Consultar" }).click();
  await page.locator("#data-result").getByText("dev-0").waitFor();
  assert.equal(await page.locator("#data-result .badge.ok").first().textContent(), "sí");
  assert.equal(await page.locator("#page-prev").isDisabled(), true);
  await page.locator("#page-next").click();
  await page.locator("#data-result").getByText("dev-2").waitFor();
  assert.match(await page.locator("#query").inputValue(), /offset=2/);
  assert.match(await page.locator("#data-meta").textContent(), /5 en total/);
  await page.locator("#table-filter").fill("dev-3");
  assert.equal(await page.locator("#data-result tbody tr:not([hidden])").count(), 1);
});

test("telegram custom message escapes plain text, confirms and records the send", async (t) => {
  mock.sent.length = 0;
  const page = await openTelegram(t);
  assert.match(await page.locator("#tg-status-text").textContent(), /••••7890/);
  await page.locator("#tg-text").fill("Aviso <b>importante</b> <img src=x onerror=alert(1)>");
  assert.equal(await page.locator("#tg-preview b").count(), 0);
  assert.match(await page.locator("#tg-preview").textContent(), /<b>importante<\/b>/);
  assert.match(await page.locator("#tg-count").textContent(), /^\d+ \/ 4096$/);
  page.once("dialog", (dialog) => dialog.dismiss());
  await page.getByRole("button", { name: "Enviar a Telegram" }).click();
  assert.equal(mock.sent.length, 0);
  await page.locator("#tg-silent").check();
  page.once("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: "Enviar a Telegram" }).click();
  await page.locator("#tg-history li.ok").waitFor();
  assert.deepEqual(mock.sent[0], { path: "/api/v1/telegram/messages", body: { text: "Aviso <b>importante</b> <img src=x onerror=alert(1)>", format: "text", disable_notification: true } });
  assert.equal(await page.locator("#tg-text").inputValue(), "");
});

test("telegram HTML preview renders only Telegram tags", async (t) => {
  const page = await openTelegram(t);
  await page.getByRole("button", { name: "Mantenimiento" }).click();
  assert.match(await page.locator("#tg-text").inputValue(), /Mantenimiento programado/);
  await page.locator("#tg-format").selectOption("html");
  await page.locator("#tg-text").fill('<b>Negrita</b> <a href="javascript:alert(1)">enlace</a><img src=x onerror=alert(1)><script>alert(1)</script>');
  await page.locator("#tg-preview b").waitFor();
  assert.equal(await page.locator("#tg-preview img, #tg-preview a, #tg-preview script").count(), 0);
  assert.match(await page.locator("#tg-preview").textContent(), /enlace/);
});

test("telegram alert can be previewed and sent in Alertmanager format", async (t) => {
  mock.sent.length = 0;
  const page = await openTelegram(t);
  await page.locator("#tg-alertname").fill("WanLoss");
  await page.locator("#tg-severity").selectOption("critical");
  await page.locator("#tg-instance").fill("router-1");
  await page.locator("#tg-summary").fill("Pérdida en WAN");
  await page.getByRole("button", { name: "Vista previa", exact: true }).click();
  await page.locator("#tg-preview").getByText("[FIRING:1] WanLoss").waitFor();
  assert.equal(mock.sent.length, 0);
  page.once("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: "Enviar alerta" }).click();
  await page.locator("#tg-history li.ok").waitFor();
  const { path, body } = mock.sent[0];
  assert.equal(path, "/api/v1/telegram/alertmanager");
  assert.equal(body.status, "firing");
  assert.deepEqual(body.alerts[0].labels, { alertname: "WanLoss", severity: "critical", instance: "router-1" });
  assert.deepEqual(body.alerts[0].annotations, { summary: "Pérdida en WAN" });
});

test("received Alertmanager notifications can be resent and errors are shown", async (t) => {
  mock.sent.length = 0;
  mock.failSend = true;
  t.after(() => { mock.failSend = false; });
  const page = await openTelegram(t);
  await page.locator("#tg-received").getByText("NetwatchDown").waitFor();
  assert.equal(await page.locator("#tg-received-count").textContent(), "1 recibidas");
  page.once("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: "Enviar NetwatchDown a Telegram" }).click();
  await page.locator("#tg-history li.bad").waitFor();
  assert.equal(await page.locator("#notice").textContent(), "No se ha podido enviar: HTTP 502: Telegram API error: Bad Gateway");
  assert.equal(mock.sent[0].body.groupLabels.alertname, "NetwatchDown");
  // It may have got there: whoever sends it again has to know
  mock.failSend = false;
  await page.route("**/api/v1/telegram/messages", async (route) => { await route.fetch(); await route.abort(); });
  await page.locator("#tg-text").fill("hola");
  page.once("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: "Enviar a Telegram", exact: true }).click();
  await page.getByText("No se sabe si se ha enviado: no hay conexión con el servidor", { exact: true }).waitFor();
  assert.match(await page.locator("#tg-history li").first().textContent(), /^sin respuestaMensajehola/);
  assert.deepEqual([mock.sent[1].body.text, await page.locator("#tg-text").inputValue()], ["hola", "hola"]);
  // Neither does the server always know
  await page.route("**/api/v1/telegram/messages", (route) => route.fulfill({ status: 504, json: { error: "Telegram did not answer" } }));
  page.once("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: "Enviar a Telegram", exact: true }).click();
  await page.getByText("No se sabe si se ha enviado: HTTP 504: Telegram did not answer", { exact: true }).waitFor();
  // Nothing is sent to see how it would be
  await page.route("**/api/v1/telegram/alertmanager?dry_run=true", (route) => route.abort());
  await page.getByRole("button", { name: "Vista previa de NetwatchDown" }).click();
  await page.getByText("«Vista previa de NetwatchDown» no se ha podido hacer: no hay conexión con el servidor", { exact: true }).waitFor();
});

test("telegram sending is disabled when the bot is not configured", async (t) => {
  mock.telegramConfigured = false;
  t.after(() => { mock.telegramConfigured = true; });
  const page = await openPage(t);
  await connect(page);
  await page.getByRole("button", { name: "Telegram", exact: true }).click();
  await page.getByText("No configurado", { exact: true }).waitFor();
  assert.equal(await page.getByRole("button", { name: "Enviar a Telegram" }).isDisabled(), true);
  assert.equal(await page.getByRole("button", { name: "Enviar alerta" }).isDisabled(), true);
});

// What a machine can tell of whether a page can be read and used without a mouse: contrast, names,
// headers, what the keyboard reaches. Every page of the menu, so that a new one is looked at too.
// With SHOTS=<directory>, it also leaves there a picture of each one.
for (const [device, viewport] of [["desk", { width: 1440, height: 900 }], ["phone", { width: 390, height: 844 }]]) {
  test(`no page has a barrier that can be measured: ${device}`, async (t) => {
    const axe = readFileSync(require.resolve("axe-core/axe.min.js"), "utf8");
    const captures = [captureRow("a", "running"), captureRow("b", "completed", { packets: 9, bytes: 900 }), captureRow("c", "failed", { error: "No such device" })];
    Object.assign(mock, { detail: true, agents: agentsFixture, captures: capturesView(captures), observability: observabilityView({ url: serviceOrigin() }) });
    t.after(() => Object.assign(mock, { detail: false, agents: { total: 0, items: [] }, captures: null, observability: null }));
    const page = await browser.newPage({ viewport });
    t.after(() => page.close());
    const found = [];
    const look = async (name) => {
      if (process.env.SHOTS) {
        mkdirSync(process.env.SHOTS, { recursive: true });
        await page.screenshot({ path: join(process.env.SHOTS, `${device}-${name}.png`), fullPage: true });
      }
      await page.evaluate(axe); // not a <script>: the policy of the page forbids it
      const { violations, incomplete } = await page.evaluate(() => axe.run({ runOnly: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"] }));
      // What it cannot decide is not a failure, but for a name that nobody would hear
      const barriers = [...violations, ...incomplete.filter(({ id }) => id === "aria-prohibited-attr")];
      barriers.forEach(({ id, nodes }) => nodes.forEach((node) => found.push(`${name}: ${id} in ${node.target.join(" ")}`)));
      if (await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth)) found.push(`${name}: wider than the screen`);
    };
    await page.goto(base);
    await page.getByText(/HTTP 401/).waitFor();
    await look("without-token");
    await connect(page);
    const menu = await page.locator("#navigation button").evaluateAll((all) => all.map((button) => [button.dataset.id, button.textContent]));
    assert.ok(menu.length > 10);
    for (const [id, name] of menu) {
      await page.goto(`${base}/#${id === "detail" ? "detail/core-sw-1" : id}`);
      await page.locator("#page-title").getByText(name, { exact: true }).waitFor();
      if (["grafana", "prometheus"].includes(id)) await page.locator("#external-status").getByText(/operativo|sin conexión/).waitFor();
      else if (id !== "actions") await page.getByText("Conectado", { exact: true }).waitFor();
      await look(id);
    }
    Object.assign(mock, { incidents: [incident("db", "open", { transitions: [{ to: "open", timestamp: "2026-01-01T00:04:00Z", actor: null, reason: null }] })], causes: [cause("gw")] });
    t.after(() => Object.assign(mock, { incidents: null, causes: [] }));
    await page.goto(`${base}/#incidents`);
    await page.getByRole("button", { name: /^Ver el incidente/ }).click();
    await page.getByRole("dialog").waitFor();
    await look("incident");
    assert.deepEqual(found, []);
  });
}
