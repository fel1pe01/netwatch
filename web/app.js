"use strict";

const $ = (id) => document.getElementById(id);
// Resources: [name, path, query, columns?, rows?]. Without columns, those of the answer; the ones
// that no row has are left out. rows() turns an item with others inside into plain rows.
const TREND_COLUMNS = ["status", "last_24h_pct", "threshold_pct", "headroom_pct", "days_to_threshold", "days_low", "days_high", "slope_per_day", "model", "r2", "buckets"];
const categories = [
  { id: "overview", name: "Resumen", description: "Una vista general del estado de tu red." },
  { id: "topology", name: "Topología", description: "Explora los dispositivos y sus relaciones." },
  { id: "inventory", name: "Inventario", description: "Dispositivos, interfaces, rutas y redes descubiertos.", resources: [
    ["Dispositivos", "/api/v1/devices", "limit=50&offset=0"], ["Hosts", "/api/v1/hosts", "limit=50&offset=0"],
    ["Interfaces", "/api/v1/interfaces", "limit=50&offset=0"], ["Rutas", "/api/v1/routes", "limit=50&offset=0"],
    ["Subredes", "/api/v1/subnets", "", ["cidr", "interfaces", "evidence", "confidence", "observed_at"]],
    ["Gateways", "/api/v1/gateways", "", ["ip", "interface", "default", "state", "latency_ms", "packet_loss_pct", "checked_at", "serves", "dependents", "observed_at"], gatewayRows],
    ["VLAN", "/api/v1/vlans", "", ["vlan_id", "name", "seen_on", "untagged_if_indexes", "egress_if_indexes", "pvid_if_indexes", "observed_at"], vlanRows],
    ["Vecinos", "/api/v1/neighbors", "limit=50&offset=0", ["address", "interface", "mac", "previous_mac", "mac_changed_at", "router", "present", "reachable", "first_seen", "last_seen"]],
    ["Diferencias con lo esperado", "/api/v1/inventory/drift", "", ["kind", "entity_type", "name", "field", "expected", "actual", "detail", "since", "confirmed"]],
    ["Versiones de la topología", "/api/v1/topology/snapshots", "limit=50&offset=0", ["timestamp", "nodes", "edges", "id"]]
  ] },
  { id: "monitoring", name: "Monitorización", description: "Resultados de checks y eventos persistidos.", resources: [
    ["Checks", "/api/v1/checks", "limit=50&offset=0"], ["Checks fallidos", "/api/v1/checks", "limit=50&offset=0&success=false"],
    ["Eventos", "/api/v1/events", "limit=50&offset=0"]
  ] },
  { id: "incidents", name: "Incidentes", description: "Incidentes, causas probables y mantenimiento.", resources: [
    ["Incidentes", "/api/v1/incidents", "limit=50&offset=0"], ["Incidentes abiertos", "/api/v1/incidents", "limit=50&offset=0&state=open"],
    ["Causas probables", "/api/v1/incidents/hypotheses", "window=24h&limit=50&offset=0", ["summary", "confidence_pct", "basis", "explains", "started_at", "ended_at", "decision", "id"], hypothesisRow],
    ["Cronología", "/api/v1/timeline", "limit=100", ["timestamp", "kind", "entity_id", "summary"]],
    ["Anomalías", "/api/v1/anomalies", "limit=50&offset=0", ["severity", "kind", "entity_id", "protocol", "description", "started_at", "ended_at", "false_positive", "feedback_by", "id"]],
    ["Silencios", "/api/v1/silences", "limit=50&offset=0"]
  ] },
  { id: "snmp", name: "SNMP y tráfico", description: "Inventario SNMP, estadísticas y avisos de los dispositivos.", resources: [
    ["Dispositivos SNMP", "/api/v1/snmp/devices", ""], ["Interfaces SNMP", "/api/v1/snmp/interfaces", ""],
    ["Vecinos LLDP", "/api/v1/snmp/neighbors", "limit=50&offset=0", ["target_id", "local_port", "sys_name", "port_descr", "port_id", "chassis_id", "sys_descr", "observed_at"]],
    ["Ranking de tráfico", "/api/v1/traffic/top", ""], ["Histórico de interfaz", "/api/v1/snmp/interfaces/history", "target_id=&if_index="],
    ["Histórico de CPU y memoria", "/api/v1/snmp/devices/history", "target_id=", ["observed_at", "cpu_load_percent", "memory_used_bytes", "memory_total_bytes"]],
    ["Traps e informs", "/api/v1/snmp/traps", "limit=50&offset=0", ["received_at", "source", "target_id", "version", "kind", "trap_name", "trap_oid", "if_index", "uptime_ticks", "varbinds"]]
  ] },
  { id: "flows", name: "Flujos", description: "Quién usa la red, según los registros NetFlow e IPFIX. Solo para operadores.", resources: [
    ["Quién usa la red", "/api/v1/flows/top", "window=1h&group=src&by=bytes&limit=20", ["exporter", "target_id", "if_index", "if_name", "src", "dst", "protocol", "port", "service", "bytes", "packets", "flows", "share_pct", "avg_bps", "last_seen_at"]],
    ["Hallazgos", "/api/v1/flows/findings", "limit=50&offset=0", ["severity", "type", "source", "target", "metric", "value", "threshold", "usual", "started_at", "last_seen_at", "ended_at", "rule_id", "evidence"]],
    ["Reglas", "/api/v1/flows/rules", "", ["id", "type", "enabled", "severity", "metric", "threshold", "factor", "memory_hours", "resolve_after_seconds", "sources", "ignore_sources", "ignore_destinations", "ignore_ports"]]
  ] },
  { id: "captures", name: "Capturas", description: "Paquetes de una interfaz durante un rato, para abrirlos con Wireshark. Solo para administradores." },
  { id: "sites", name: "Multi-sitio", description: "El mismo destino visto desde cada sitio y el estado de los agentes remotos.", resources: [
    ["Comparar sitios", "/api/v1/sites/compare", "window=1h", ["target", "protocol", "site_id", "up", "scope", "avg_latency_ms", "latency_diff_ms", "p95_latency_ms", "availability_pct", "availability_diff_pct", "samples", "agents", "last_observed_at"]],
    ["Agentes", "/api/v1/agents", "", ["agent_id", "site_id", "status", "last_seen_at", "last_result_at", "buffered", "results_received", "events_received", "topology_nodes", "version", "hostname", "config_hash", "registered_at", "first_seen_at"]],
    ["Resultados remotos", "/api/v1/agents/results", "limit=50&offset=0"], ["Eventos remotos", "/api/v1/agents/events", "limit=50&offset=0"]
  ] },
  { id: "capacity", name: "Capacidad y SLO", description: "Proyecciones y objetivos de disponibilidad.", resources: [
    ["Capacidad de interfaces", "/api/v1/capacity/interfaces", "", ["device_name", "target_id", "if_index", "if_name", "speed_bps", "current_utilization_pct", ...TREND_COLUMNS], trendRow],
    ["Capacidad de CPU y memoria", "/api/v1/capacity/devices", "", ["device_name", "target_id", "resource", "current_pct", ...TREND_COLUMNS], deviceTrendRows], ["SLO", "/api/v1/slo", "entity_id=&target=99.9&window=24h"]
  ] },
  { id: "telegram", name: "Telegram", description: "Envía mensajes y alertas de Alertmanager al canal mediante el bot." },
  { id: "actions", name: "Operaciones", description: "Consultas ad hoc y gestión de incidentes y silencios." },
  { id: "grafana", name: "Grafana", description: "Dashboards de Netwatch en Grafana, dentro del centro de control." },
  { id: "prometheus", name: "Prometheus", description: "Consultas, alertas y targets de Prometheus, dentro del centro de control." }
];

const operations = [
  ["Ping", "POST", "/api/v1/monitor/ping", { target: "", timeout_ms: 2000 }],
  ["Prueba TCP", "POST", "/api/v1/monitor/tcp", { host: "", port: 443, timeout_ms: 2000 }],
  ["Detalle de incidente", "GET", "/api/v1/incidents/{id}", null],
  ["Reconocer incidente", "POST", "/api/v1/incidents/{id}/acknowledge", { reason: "" }],
  ["Resolver incidente", "POST", "/api/v1/incidents/{id}/resolve", { reason: "" }],
  ["Cerrar incidente", "POST", "/api/v1/incidents/{id}/close", { reason: "" }],
  ["Causas probables de un incidente", "GET", "/api/v1/incidents/{id}/hypotheses", null],
  ["Informe de incidente", "GET", "/api/v1/incidents/{id}/report", null],
  ["Detalle de causa probable", "GET", "/api/v1/incidents/hypotheses/{id}", null],
  ["Confirmar o descartar una causa", "POST", "/api/v1/incidents/{id}/hypothesis/confirm", { hypothesis_id: "", confirmed: true }],
  ["Valorar una anomalía", "POST", "/api/v1/anomalies/{id}/feedback", { false_positive: true }],
  ["Crear silencio", "POST", "/api/v1/silences", { entity_id: null, entity_type: null, reason: "", duration_minutes: 60 }],
  ["Cancelar silencio", "DELETE", "/api/v1/silences/{id}", null],
  ["Cambios en la topología desde una versión", "GET", "/api/v1/topology/diff?from={id}", null],
  ["Informe de capacidad", "POST", "/api/v1/capacity/report", { format: "json" }]
];

const templates = {
  maintenance: "🛠 Mantenimiento programado\nHoy de 22:00 a 23:00 puede haber cortes breves en la red. Avisaremos al terminar.",
  resolved: "✅ Servicio restablecido\nLa incidencia está resuelta y los checks vuelven a estar en verde.",
  investigating: "🔎 Investigando una degradación\nEstamos analizando un aumento de latencia. Próxima actualización en 30 minutos."
};

// Charts of the history resources: [title, value of a point, unit]
const HISTORY_CHARTS = {
  "/api/v1/snmp/interfaces/history": [["Tráfico de entrada", (point) => point.in_bps, "bps"], ["Tráfico de salida", (point) => point.out_bps, "bps"]],
  "/api/v1/snmp/devices/history": [
    ["Carga de CPU", (point) => point.cpu_load_percent, "%"],
    ["Memoria usada", (point) => point.memory_total_bytes ? 100 * point.memory_used_bytes / point.memory_total_bytes : null, "%"]
  ]
};
const TELEGRAM_MAX = 4096;
const STORAGE_KEY = "netwatch.session";
let current = categories[0];
let generation = 0;
let token = "";
let tokenHeader = "Authorization";
let lastRows = [];
let telegramConfigured = false;
// Grafana/Prometheus. The server (GET /api/v1/observability) gives the browser
// URL, shortcuts and a health probe; without it (e.g. no token yet) these
// defaults are used: same host as this page with the standard port.
const SERVICE_DEFAULTS = {
  grafana: { name: "Grafana", default_port: 3000, pages: [
    { label: "Resumen de red", path: "/d/netwatch-overview?orgId=1&kiosk" }, { label: "Incidentes y operaciones", path: "/d/netwatch-operations?orgId=1&kiosk" },
    { label: "Todos los dashboards", path: "/dashboards" }, { label: "Explorar métricas", path: "/explore" }
  ] },
  prometheus: { name: "Prometheus", default_port: 9090, pages: [
    { label: "Consultas", path: "/graph" }, { label: "Alertas", path: "/alerts" }, { label: "Targets", path: "/targets" }, { label: "Reglas", path: "/rules" }
  ] }
};
const SERVICES_KEY = "netwatch.services";
const OBSERVABILITY_TTL_MS = 30000;
const SERVICE_STATES = {
  up: ["ok", "operativo"], noframe: ["warn", "no incrustable"], error: ["warn", "con errores"],
  down: ["bad", "sin conexión"], unknown: ["", "sin comprobar"], checking: ["", "comprobando"]
};
let observability = null;       // { grafana: view, prometheus: view } from the API
let observabilityAt = 0;
let observabilityError = "";
let externalSeq = 0;
const selectedPage = { grafana: 0, prometheus: 0 };

function option(select, label, value) {
  const item = document.createElement("option");
  item.value = value;
  item.textContent = label;
  select.append(item);
}

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function showNotice(message) {
  $("notice").textContent = message;
  $("notice").hidden = !message;
}

function display(value) {
  if (value === null || value === undefined) return "—";
  return typeof value === "object" ? JSON.stringify(value) : String(value);
}

function send(path, method = "GET", body, timeoutMs = 15000) {
  const headers = {};
  if (token) headers[tokenHeader] = `Bearer ${token}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  return fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), signal: AbortSignal.timeout(timeoutMs), cache: "no-store" });
}

async function request(path, method, body) {
  const response = await send(path, method, body);
  const text = await response.text();
  let result;
  try { result = JSON.parse(text); } catch { throw new Error(`Respuesta no válida (${response.status}): ${text.slice(0, 200)}`); }
  if (!response.ok || (result && typeof result === "object" && result.error)) {
    throw new Error(`HTTP ${response.status}: ${display(result.error || result.message || result)}`);
  }
  return result;
}

function rowsOf(data) {
  if (Array.isArray(data)) return data;
  if (data && typeof data === "object") {
    for (const key of ["items", "hypotheses", "devices", "interfaces"]) {
      if (Array.isArray(data[key])) return data[key];
    }
    return [data];
  }
  return [data];
}

function gatewayRows(gateway) {
  const check = gateway.last_check || {};
  return { ...gateway, latency_ms: check.latency_ms, packet_loss_pct: check.packet_loss_pct, checked_at: check.observed_at };
}

// One row per place where the VLAN is configured
function vlanRows({ vlan_id, devices, local_interfaces }) {
  return [
    ...devices.map((device) => ({ ...device, vlan_id, seen_on: device.target_id })),
    ...local_interfaces.map(({ interface: name, parent }) => ({ vlan_id, name, seen_on: parent ? `este equipo (${parent})` : "este equipo" }))
  ];
}

function hypothesisRow(hypothesis) {
  const { symptoms, confidence, confirmed, confirmed_by: by } = hypothesis;
  return {
    ...hypothesis, confidence_pct: Math.round(100 * confidence), explains: [...new Set(symptoms.map((symptom) => symptom.entity_id))],
    decision: by ? `${confirmed ? "confirmada" : "descartada"} por ${by}` : null
  };
}

function trendRow(row) {
  const time = row.time_to_threshold || {};
  return { ...row, ...row.fit, days_to_threshold: time.days, days_low: time.days_low, days_high: time.days_high };
}

function deviceTrendRows({ target_id, device_name, resources }) {
  return resources.map((resource) => ({ target_id, device_name, ...trendRow(resource) }));
}

// ---- Cell formatting -------------------------------------------------------

const toneByValue = {
  ok: ["true", "up", "online", "ok", "resolved", "closed", "success", "active", "sent"],
  warn: ["warning", "degraded", "acknowledged", "pending", "expired", "stale", "partial", "growing"],
  bad: ["false", "down", "offline", "critical", "open", "firing", "error", "failed", "cancelled", "saturated"]
};
const badgeKeys = /^(state|status|severity|success|present|forwarded|enabled|up|scope|oper_status|admin_status)$/;
const dateKeys = /(_at|_ts|timestamp|last_seen|first_seen|observed|_time)$/;
const quantityKeys = /(?:^|_)(bytes|bps)$/;

function tone(value) {
  const text = String(value).toLowerCase();
  return Object.keys(toneByValue).find((name) => toneByValue[name].includes(text)) || "";
}

function formatDate(value) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T/.test(value)) return null;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date.toLocaleString();
}

// 1500000 bps is shown as 1.5 Mbps; the exact number is in the title of the cell.
function formatNumber(key, value) {
  const [, unit] = quantityKeys.exec(key) || [];
  if (!unit) return Number.isInteger(value) ? String(value) : value.toLocaleString(undefined, { maximumFractionDigits: 2 });
  const step = Math.min(Math.max(Math.floor(Math.log10(Math.abs(value) || 1) / 3), 0), 4);
  return `${(value / 1000 ** step).toLocaleString(undefined, { maximumFractionDigits: 1 })} ${["", "k", "M", "G", "T"][step]}${unit === "bps" ? "bps" : "B"}`;
}

function fillCell(cell, key, value) {
  if (value === null || value === undefined || value === "") { cell.append(element("span", "muted", "—")); return; }
  if (typeof value === "boolean" || (badgeKeys.test(key) && typeof value !== "object")) {
    const text = typeof value === "boolean" ? (value ? "sí" : "no") : String(value);
    cell.append(element("span", `badge ${tone(value)}`.trim(), text));
    return;
  }
  const date = dateKeys.test(key) ? formatDate(value) : null;
  if (date) { cell.textContent = date; cell.title = value; return; }
  if (Array.isArray(value) && value.every((item) => typeof item !== "object")) { cell.textContent = value.join(", ") || "—"; return; }
  if (typeof value === "object") { cell.append(element("code", "", JSON.stringify(value))); return; }
  if (typeof value === "number") { cell.textContent = formatNumber(key, value); cell.title = String(value); return; }
  cell.textContent = String(value);
}

function table(container, rows, columns) {
  container.replaceChildren();
  if (!rows.length) {
    container.append(element("p", "empty", "Sin datos para esta consulta."));
    return;
  }
  const objects = rows.map((row) => row && typeof row === "object" && !Array.isArray(row) ? row : { valor: row });
  const present = new Set(objects.flatMap(Object.keys));
  const keys = columns ? columns.filter((key) => present.has(key)) : [...present];
  const result = document.createElement("table");
  const head = result.createTHead().insertRow();
  keys.forEach((key) => { const th = element("th", "", key); th.scope = "col"; head.append(th); });
  const body = result.createTBody();
  objects.forEach((object) => {
    const row = body.insertRow();
    keys.forEach((key) => fillCell(row.insertCell(), key, object[key]));
  });
  container.append(result);
}

function applyFilter() {
  const needle = $("table-filter").value.trim().toLowerCase();
  const rows = $("data-result").querySelectorAll("tbody tr");
  let visible = 0;
  rows.forEach((row) => {
    const match = !needle || row.textContent.toLowerCase().includes(needle);
    row.hidden = !match;
    if (match) visible++;
  });
  $("data-result").dataset.visible = String(visible);
}

// ---- Charts and topology --------------------------------------------------

function svgElement(name, attrs = {}) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", name);
  Object.entries(attrs).forEach(([key, value]) => node.setAttribute(key, value));
  return node;
}

function lineChart(container, series, unit, name = "Serie de valores", width = 700) {
  container.replaceChildren();
  const valid = series.filter((point) => Number.isFinite(point.value));
  if (!valid.length) { container.append(element("p", "empty", "Sin muestras disponibles.")); return; }
  const height = 190, pad = 30;
  const max = Math.max(...valid.map((point) => point.value));
  const top = unit === "%" ? 100 : Math.max(max, 1); // a percentage is read against the whole
  const show = (value) => unit === "bps" ? formatNumber("bps", value) : `${value.toFixed(2)} ${unit}`;
  const svg = svgElement("svg", { viewBox: `0 0 ${width} ${height}`, role: "img", "aria-label": `${name} (${unit})` });
  [0.5, 1].forEach((fraction) => {
    const y = height - pad - fraction * (height - 2 * pad);
    svg.append(svgElement("line", { x1: pad, y1: y, x2: width - pad, y2: y, stroke: "#1d2e40", "stroke-dasharray": "3 4" }));
  });
  svg.append(svgElement("line", { x1: pad, y1: height - pad, x2: width - pad, y2: height - pad, stroke: "#34516a" }));
  const points = valid.map((point, index) => {
    const x = valid.length === 1 ? width / 2 : pad + index * (width - 2 * pad) / (valid.length - 1);
    const y = height - pad - Math.min(point.value / top, 1) * (height - 2 * pad);
    const circle = svgElement("circle", { cx: x, cy: y, r: 3, fill: point.failed ? "#f07878" : "#55d9c0" });
    const title = svgElement("title"); title.textContent = `${point.label}: ${show(point.value)}`; circle.append(title);
    svg.append(circle);
    return `${x},${y}`;
  });
  svg.insertBefore(svgElement("polyline", { points: points.join(" "), fill: "none", stroke: "#36c8b0", "stroke-width": 2 }), svg.querySelector("circle"));
  const values = valid.map((point) => point.value);
  const average = values.reduce((sum, value) => sum + value, 0) / values.length;
  const label = svgElement("text", { x: pad, y: 15, fill: "#91a5b8", "font-size": 11 });
  label.textContent = `Máx. ${show(max)} · media ${show(average)} · ${valid.length} muestras`;
  svg.append(label);
  container.append(svg);
}

// How a target is seen across the sites (`scope` of /api/v1/sites/compare).
const SCOPES = { ok: "responde en todos los sitios", partial: "caído en parte de los sitios", down: "caído en todos los sitios" };
const MAX_COMPARED_TARGETS = 12;

function milliseconds(value) {
  return `${Number(value).toLocaleString(undefined, { maximumFractionDigits: 1 })} ms`;
}

// One panel per target with a bar per site, the fastest first. Bars share a scale only
// inside their panel: the comparison is between sites, not between targets.
function compareSites(container, rows) {
  container.replaceChildren();
  const targets = new Map();
  rows.forEach((row) => {
    const key = `${row.target} · ${row.protocol}`;
    if (!targets.has(key)) targets.set(key, []);
    targets.get(key).push(row);
  });
  [...targets].slice(0, MAX_COMPARED_TARGETS).forEach(([name, sites]) => {
    const panel = element("section", "compare");
    const head = element("h3", "", name);
    head.append(element("span", `badge ${tone(sites[0].scope)}`.trim(), SCOPES[sites[0].scope] || display(sites[0].scope)));
    const list = element("ol");
    const slowest = Math.max(...sites.map((site) => site.avg_latency_ms || 0), 0);
    sites.forEach((site) => {
      const row = element("li");
      row.tabIndex = 0;
      const label = element("span", "site", site.site_id);
      if (!site.up) label.append(element("span", "badge bad", "caído"));
      const track = element("span", "track");
      const measured = site.avg_latency_ms !== null && site.avg_latency_ms !== undefined;
      if (measured) {
        const bar = element("span", "bar");
        // The value goes after the bar and needs its room
        bar.style.width = `calc((100% - 92px) * ${slowest > 0 ? site.avg_latency_ms / slowest : 0})`;
        track.append(bar);
      }
      track.append(element("span", "value", measured ? milliseconds(site.avg_latency_ms) : "sin latencia"));
      const tip = element("span", "tip");
      const facts = [`${site.availability_pct} % disponible`, `${site.samples} muestras`];
      if (measured) {
        tip.append(element("strong", "", milliseconds(site.avg_latency_ms)));
        facts.unshift(site.latency_diff_ms > 0 ? `${milliseconds(site.latency_diff_ms)} más que ${sites[0].site_id}` : "el sitio más rápido");
        if (site.p95_latency_ms !== null) facts.unshift(`p95 ${milliseconds(site.p95_latency_ms)}`);
      }
      tip.append(facts.join(" · "));
      row.append(label, track, tip);
      list.append(row);
    });
    panel.append(head, list);
    container.append(panel);
  });
  const hidden = targets.size - MAX_COMPARED_TARGETS;
  if (hidden > 0) container.append(element("p", "hint", `Hay ${hidden} destinos más en la tabla; usa target= para ver uno.`));
}

function graph(data) {
  const container = $("topology-graph");
  container.replaceChildren();
  const nodes = data.nodes || [], edges = data.edges || [];
  $("topology-count").textContent = `${nodes.length} nodos · ${edges.length} relaciones`;
  if (!nodes.length) { container.append(element("p", "empty", "No hay topología disponible todavía.")); return; }
  const columns = Math.max(2, Math.ceil(Math.sqrt(nodes.length)));
  const width = Math.max(700, columns * 190);
  const height = Math.max(300, Math.ceil(nodes.length / columns) * 145 + 60);
  const svg = svgElement("svg", { viewBox: `0 0 ${width} ${height}`, width, height, role: "group", "aria-label": "Grafo de topología" });
  const defs = svgElement("defs");
  const marker = svgElement("marker", { id: "arrow", markerWidth: 8, markerHeight: 8, refX: 7, refY: 3, orient: "auto" });
  marker.append(svgElement("path", { d: "M0,0 L0,6 L8,3 z", fill: "#60829b" }));
  defs.append(marker); svg.append(defs);
  const positions = new Map(nodes.map((node, i) => [node.id, { x: 95 + (i % columns) * 190, y: 65 + Math.floor(i / columns) * 145 }]));
  edges.forEach((edge) => {
    const a = positions.get(edge.source), b = positions.get(edge.target);
    if (!a || !b) return;
    const dx = b.x - a.x, dy = b.y - a.y, distance = Math.hypot(dx, dy) || 1;
    const line = svgElement("line", { x1: a.x, y1: a.y, x2: b.x - dx / distance * 27, y2: b.y - dy / distance * 27, stroke: "#60829b", "stroke-width": 1.5, "marker-end": "url(#arrow)" });
    const title = svgElement("title"); title.textContent = `${edge.edge_type}: ${edge.source} → ${edge.target} (${edge.provenance})`; line.append(title); svg.append(line);
  });
  const colors = { online: "#45d6b3", degraded: "#e9b55b", offline: "#f07878", unknown: "#8397a7" };
  nodes.forEach((node) => {
    const pos = positions.get(node.id);
    const group = svgElement("g", { class: "node", tabindex: 0, role: "button", "aria-label": `${node.label} (${node.node_type})` });
    group.append(svgElement("circle", { cx: pos.x, cy: pos.y, r: 23, fill: "#142d3c", stroke: colors[node.state] || colors.unknown, "stroke-width": 2 }));
    const label = svgElement("text", { x: pos.x, y: pos.y + 42, "text-anchor": "middle" });
    label.textContent = String(node.label || node.id).slice(0, 24); group.append(label);
    const select = () => {
      svg.querySelectorAll(".node.selected").forEach((item) => item.classList.remove("selected"));
      group.classList.add("selected");
      $("topology-detail").textContent = JSON.stringify(node, null, 2);
    };
    group.addEventListener("click", select);
    group.addEventListener("keydown", (event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); select(); } });
    svg.append(group);
  });
  container.append(svg);
}

// ---- Navigation -------------------------------------------------------------

function setCategory(category, updateHash = true) {
  current = category;
  generation++;
  showNotice("");
  document.querySelectorAll("nav button").forEach((button) => {
    const active = button.dataset.id === category.id;
    button.classList.toggle("active", active);
    if (active) button.setAttribute("aria-current", "page"); else button.removeAttribute("aria-current");
  });
  $("page-title").textContent = category.name;
  $("breadcrumb").textContent = category.name.toUpperCase();
  $("page-description").textContent = category.description;
  document.title = `Netwatch | ${category.name}`;
  if (updateHash && location.hash !== `#${category.id}`) history.replaceState(null, "", `#${category.id}`);
  document.querySelectorAll(".page").forEach((page) => { page.hidden = true; });
  const page = category.resources ? "data" : (["grafana", "prometheus"].includes(category.id) ? "external" : category.id);
  $(page).hidden = false;
  if (category.resources) {
    $("resource").replaceChildren();
    category.resources.forEach(([name], index) => option($("resource"), name, index));
    resourceChanged();
  }
  if (page === "external") openExternal(category.id);
  refresh();
}

function categoryFromHash() {
  const id = decodeURIComponent(location.hash.replace(/^#/, ""));
  return categories.find((category) => category.id === id);
}

function resourceChanged() {
  const resource = current.resources[Number($("resource").value)];
  $("data-title").textContent = resource[0];
  $("data-description").textContent = resource[1];
  $("query").value = resource[2];
  $("data-result").replaceChildren();
  $("data-meta").textContent = "";
  $("table-filter").value = "";
  $("history-chart").replaceChildren();
  $("compare-chart").replaceChildren();
  updatePager(null);
  generation++;
}

function queryParams() {
  return new URLSearchParams($("query").value.trim().replace(/^\?/, ""));
}

function updatePager(data) {
  const paged = data && Number.isFinite(data.total) && Number.isFinite(data.limit);
  const offset = paged ? Number(data.offset || 0) : 0;
  $("page-prev").disabled = !paged || offset <= 0;
  $("page-next").disabled = !paged || offset + Number(data.limit) >= data.total;
}

function movePage(direction) {
  const params = queryParams();
  const limit = Number(params.get("limit")) || 50;
  const offset = Math.max(0, (Number(params.get("offset")) || 0) + direction * limit);
  params.set("limit", String(limit));
  params.set("offset", String(offset));
  $("query").value = params.toString();
  refresh();
}

// ---- Refresh ----------------------------------------------------------------

function metricCard(name, value, label, state) {
  const card = element("article", `metric ${state || ""}`.trim());
  card.append(element("span", "", name), element("strong", "", display(value)), element("small", "", label));
  return card;
}

async function refreshOverview(version) {
  const urls = ["/health", "/api/v1/devices?limit=1", "/api/v1/checks?limit=50", "/api/v1/checks?limit=1&success=false", "/api/v1/incidents?limit=5", "/api/v1/incidents?limit=1&state=open"];
  const results = await Promise.allSettled(urls.map((url) => request(url)));
  if (version !== generation) return [];
  const errors = results.filter((r) => r.status === "rejected").map((r) => r.reason.message);
  const value = (i) => results[i].status === "fulfilled" ? results[i].value : null;
  const failed = value(3)?.total, open = value(5)?.total;
  $("summary").replaceChildren(
    metricCard("Agente", value(0)?.status || "Sin conexión", "Estado HTTP", value(0)?.status === "ok" ? "good" : "alert"),
    metricCard("Dispositivos", value(1)?.total ?? "—", "Inventario"),
    metricCard("Checks", value(2)?.total ?? "—", "Resultados registrados"),
    metricCard("Checks fallidos", failed ?? "—", "Resultados con error", failed > 0 ? "alert" : ""),
    metricCard("Incidentes", value(4)?.total ?? "—", "Todos los estados"),
    metricCard("Abiertos", open ?? "—", "Incidentes sin reconocer", open > 0 ? "alert" : "")
  );
  table($("recent-incidents"), value(4)?.items || [], ["title", "severity", "state", "created_at"]);
  lineChart($("latency-chart"), (value(2)?.items || []).slice().reverse().map((item) => ({ value: item.latency_ms == null ? NaN : Number(item.latency_ms), label: `${item.target || item.entity_id} · ${item.observed_at || ""}`, failed: item.success === false })), "ms");
  loadObservability().then(renderServiceTiles); // non-fatal: never adds to errors
  return errors;
}

async function refreshData(version) {
  const [, path, , columns, toRows] = current.resources[Number($("resource").value)];
  const query = $("query").value.trim().replace(/^\?/, "");
  const data = await request(path + (query ? `?${query}` : ""));
  if (version !== generation) return;
  lastRows = toRows ? rowsOf(data).flatMap(toRows) : rowsOf(data);
  table($("data-result"), lastRows, columns);
  compareSites($("compare-chart"), path === "/api/v1/sites/compare" ? lastRows : []);
  applyFilter();
  updatePager(data);
  const paged = Number.isFinite(data.total) && Number.isFinite(data.limit);
  $("data-meta").textContent = (paged ? `${data.total} en total · mostrando ${lastRows.length} desde ${data.offset ?? 0} (límite ${data.limit})` : `${lastRows.length} filas.`)
    + (data.enabled === false ? " Desactivado en la configuración." : "");
  const charts = HISTORY_CHARTS[path] || [];
  const points = charts.length ? lastRows.slice().reverse() : [];
  $("history-chart").replaceChildren(...charts.map(([title, valueOf, unit]) => {
    const figure = element("figure"), plot = element("div", "chart");
    lineChart(plot, points.map((point) => ({ value: valueOf(point) ?? NaN, label: formatDate(point.observed_at) || "" })), unit, title, 500); // two in a row
    figure.append(element("figcaption", "", title), plot);
    return figure;
  }));
}

// The topology of this instance or of the remote agent chosen in the selector, which
// only appears when some agent has sent its own.
async function refreshTopology(version) {
  const agents = await request("/api/v1/agents").then((data) => data.items || []).catch(() => []);
  if (version !== generation) return;
  const select = $("topology-source"), chosen = select.value;
  const remote = agents.filter((agent) => agent.topology_nodes !== null);
  select.replaceChildren();
  option(select, "Esta instancia", "");
  remote.forEach((agent) => option(select, `${agent.agent_id} (${agent.site_id})`, agent.agent_id));
  select.value = remote.some((agent) => agent.agent_id === chosen) ? chosen : "";
  $("topology-source-label").hidden = remote.length === 0;
  const data = await request(select.value ? `/api/v1/agents/topology?agent_id=${encodeURIComponent(select.value)}` : "/api/v1/topology");
  if (version === generation) graph(data);
}

async function refresh() {
  if (current.id === "actions") return;
  if (current.id === "grafana" || current.id === "prometheus") { checkExternal(false); return; }
  const version = ++generation;
  $("connection").textContent = "Consultando…";
  $("connection").className = "status";
  try {
    if (current.id === "overview") {
      const errors = await refreshOverview(version);
      if (errors.length) throw new Error([...new Set(errors)].join("\n"));
    } else if (current.id === "topology") {
      await refreshTopology(version);
    } else if (current.id === "telegram") {
      await refreshTelegram(version);
    } else if (current.id === "captures") {
      await refreshCaptures(version);
    } else {
      await refreshData(version);
    }
    if (version !== generation) return;
    $("connection").textContent = "Conectado";
    $("connection").className = "status ok";
    $("updated").textContent = `Última consulta: ${new Date().toLocaleTimeString()}`;
    showNotice("");
  } catch (error) {
    if (version !== generation) return;
    $("connection").textContent = "Error de consulta";
    $("connection").className = "status bad";
    showNotice(`No se pudo actualizar; los datos visibles pueden estar desactualizados: ${error.message}`);
  }
}

// ---- Telegram ---------------------------------------------------------------

const telegramTags = new Set(["B", "STRONG", "I", "EM", "U", "INS", "S", "STRIKE", "DEL", "CODE", "PRE", "BLOCKQUOTE", "TG-SPOILER"]);

/** Renders Telegram's HTML subset without executing or loading anything. */
function renderTelegram(container, html) {
  const parsed = new DOMParser().parseFromString(`<body>${html}</body>`, "text/html");
  const copy = (source, target) => {
    source.childNodes.forEach((node) => {
      if (node.nodeType === Node.TEXT_NODE) { target.append(node.textContent); return; }
      if (node.nodeType !== Node.ELEMENT_NODE) return;
      if (node.tagName === "BR") { target.append("\n"); return; }
      if (telegramTags.has(node.tagName)) {
        const tag = node.tagName === "TG-SPOILER" ? "span" : node.tagName.toLowerCase();
        const clone = document.createElement(tag);
        if (tag === "span") clone.className = "spoiler";
        copy(node, clone);
        target.append(clone);
      } else {
        copy(node, target); // Unsupported tags (including links) are shown as text only.
      }
    });
  };
  container.replaceChildren();
  copy(parsed.body, container);
}

function escapeHtml(text) {
  return text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function previewCustom() {
  const text = $("tg-text").value.trim();
  const length = [...$("tg-text").value.trim()].length;
  $("tg-count").textContent = `${length} / ${TELEGRAM_MAX}`;
  $("tg-count").classList.toggle("over", length > TELEGRAM_MAX);
  if (!text) return;
  renderTelegram($("tg-preview"), $("tg-format").value === "html" ? text : escapeHtml(text));
}

function alertPayload() {
  const now = new Date().toISOString();
  const status = $("tg-alert-status").value;
  const alertname = $("tg-alertname").value.trim();
  const severity = $("tg-severity").value;
  const labels = { alertname, severity };
  if ($("tg-instance").value.trim()) labels.instance = $("tg-instance").value.trim();
  const annotations = {};
  if ($("tg-summary").value.trim()) annotations.summary = $("tg-summary").value.trim();
  if ($("tg-description").value.trim()) annotations.description = $("tg-description").value.trim();
  return {
    version: "4", status, receiver: "netwatch-ui", groupLabels: { alertname }, commonLabels: { alertname, severity },
    commonAnnotations: {}, externalURL: "", truncatedAlerts: 0,
    alerts: [{ status, labels, annotations, startsAt: now, endsAt: status === "resolved" ? now : "0001-01-01T00:00:00Z", generatorURL: "", fingerprint: "" }]
  };
}

function addHistory(kind, summary, ok, detail) {
  const list = $("tg-history");
  list.querySelector(".hint")?.remove();
  const item = element("li", ok ? "ok" : "bad");
  item.append(element("span", "badge " + (ok ? "ok" : "bad"), ok ? "enviado" : "error"), element("strong", "", kind), element("span", "", summary));
  if (detail) item.append(element("small", "", detail));
  item.append(element("time", "", new Date().toLocaleTimeString()));
  list.prepend(item);
  while (list.children.length > 20) list.lastElementChild.remove();
}

async function previewAlert(payload) {
  const result = await request("/api/v1/telegram/alertmanager?dry_run=true", "POST", payload);
  renderTelegram($("tg-preview"), result.text);
  return result.text;
}

async function sendAlert(payload, label) {
  if (!confirm(`¿Enviar la alerta «${label}» al canal de Telegram?`)) return;
  try {
    const result = await request("/api/v1/telegram/alertmanager", "POST", payload);
    renderTelegram($("tg-preview"), result.text);
    addHistory("Alerta", label, true);
    showNotice("");
  } catch (error) {
    addHistory("Alerta", label, false, error.message);
    showNotice(`No se pudo enviar la alerta: ${error.message}`);
  }
}

function renderReceived(data) {
  const container = $("tg-received");
  container.replaceChildren();
  const items = data.items || [];
  $("tg-received-count").textContent = `${items.length} recibidas`;
  if (!items.length) {
    container.append(element("p", "empty", "No se ha recibido ninguna notificación desde el arranque."));
    return;
  }
  const result = document.createElement("table");
  const head = result.createTHead().insertRow();
  ["Recibida", "Estado", "Alerta", "Receptor", "Alertas", "Reenviada", ""].forEach((name) => head.append(element("th", "", name)));
  const body = result.createTBody();
  items.forEach((item) => {
    const row = body.insertRow();
    fillCell(row.insertCell(), "received_at", item.received_at);
    fillCell(row.insertCell(), "status", item.status);
    fillCell(row.insertCell(), "alertname", item.alertname);
    fillCell(row.insertCell(), "receiver", item.receiver);
    fillCell(row.insertCell(), "alerts", item.alerts);
    fillCell(row.insertCell(), "forwarded", item.forwarded);
    const actions = row.insertCell();
    actions.className = "cell-actions";
    const preview = element("button", "small", "Vista previa");
    preview.type = "button";
    preview.setAttribute("aria-label", `Vista previa de ${item.alertname}`);
    preview.addEventListener("click", () => previewAlert(item.payload).catch((error) => showNotice(error.message)));
    const send = element("button", "small primary", "Enviar");
    send.type = "button";
    send.setAttribute("aria-label", `Enviar ${item.alertname} a Telegram`);
    send.addEventListener("click", () => sendAlert(item.payload, item.alertname));
    actions.append(preview, send);
  });
  container.append(result);
}

async function refreshTelegram(version) {
  const [status, received] = await Promise.all([request("/api/v1/telegram/status"), request("/api/v1/alerts/received?limit=20")]);
  if (version !== generation) return;
  const pill = $("tg-status");
  pill.textContent = status.configured ? "Configurado" : "No configurado";
  pill.className = `pill ${status.configured ? "ok" : "bad"}`;
  $("tg-status-text").textContent = status.configured
    ? `Destino ${status.chat} · formato ${status.parse_mode} · reenvío automático de Alertmanager ${status.forward_alertmanager ? "activado" : "desactivado"}.`
    : "Define TELEGRAM_BOT_TOKEN y TELEGRAM_CHAT_ID y activa telegram.enabled para enviar. La vista previa funciona igualmente.";
  telegramConfigured = Boolean(status.configured);
  ["tg-send", "tg-alert-send"].forEach((id) => { $(id).disabled = !telegramConfigured; });
  renderReceived(received);
}

// ---- Packet captures ----------------------------------------------------------

const CAPTURE_STATES = { running: ["warn", "en marcha"], completed: ["ok", "terminada"], failed: ["bad", "fallida"], deleted: ["", "borrada"] };
const CAPTURE_DOWNLOAD_MS = 300000;
let captureTimer;

// The list says what happened, so it is read again also when the action fails.
async function captureAction(button, action) {
  let problem = "";
  button.disabled = true;
  try { await action(); } catch (error) { problem = error.message; }
  button.disabled = false;
  if (current.id !== "captures") return;
  await refresh();
  if (problem) showNotice(problem);
}

// A link cannot carry the token: the file is read here and handed to the browser.
async function downloadCapture(capture) {
  const response = await send(`/api/v1/captures/${encodeURIComponent(capture.id)}/pcap`, "GET", undefined, CAPTURE_DOWNLOAD_MS);
  if (!response.ok) throw new Error(`HTTP ${response.status}: ${(await response.json().catch(() => ({}))).error || "no se pudo descargar la captura"}`);
  const link = element("a");
  link.href = URL.createObjectURL(await response.blob());
  link.download = `netwatch-${capture.interface}-${capture.id}.pcap`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 60000);
}

function captureButtons(capture) {
  const path = `/api/v1/captures/${encodeURIComponent(capture.id)}`;
  const actions = {
    running: [["Parar", () => request(`${path}/stop`, "POST")]],
    completed: [
      ["Descargar", () => downloadCapture(capture)],
      ["Borrar", () => request(path, "DELETE"), "¿Borrar los paquetes de esta captura? No se pueden recuperar."]
    ]
  }[capture.state] || [];
  return actions.map(([label, action, question]) => {
    const button = element("button", "small", label);
    button.type = "button";
    button.setAttribute("aria-label", `${label} la captura «${capture.reason}»`);
    button.addEventListener("click", () => { if (!question || confirm(question)) captureAction(button, action); });
    return button;
  });
}

function captureTable(items, enabled) {
  if (!items.length) return element("p", "empty", "Todavía no se ha capturado nada.");
  const result = document.createElement("table");
  const head = result.createTHead().insertRow();
  ["Inicio", "Estado", "Interfaz", "Filtro", "Motivo", "Usuario", "Paquetes", "Tamaño", "Se borra", ""].forEach((name) => { const th = element("th", "", name); th.scope = "col"; head.append(th); });
  const body = result.createTBody();
  items.forEach((capture) => {
    const row = body.insertRow();
    const cell = (key) => { const item = row.insertCell(); fillCell(item, key, capture[key]); return item; };
    cell("started_at");
    const [tone, label] = CAPTURE_STATES[capture.state] || ["", capture.state];
    const state = row.insertCell();
    state.append(element("span", `badge ${tone}`.trim(), label));
    if (capture.error) state.append(element("div", "hint", capture.error));
    cell("interface");
    const filter = row.insertCell();
    filter.append(capture.filter || "todo");
    if (capture.payload) filter.append(" ", element("span", "badge warn", "con contenido"));
    ["reason", "requested_by", "packets", "bytes"].forEach(cell);
    fillCell(row.insertCell(), "expires_at", capture.state === "completed" ? capture.expires_at : null);
    const actions = row.insertCell();
    actions.className = "cell-actions";
    if (enabled) actions.append(...captureButtons(capture));
  });
  return result;
}

async function refreshCaptures(version) {
  const data = await request("/api/v1/captures?limit=50");
  if (version !== generation) return;
  $("cap-status").textContent = data.enabled ? "Activadas" : "Desactivadas";
  $("cap-status").className = `pill ${data.enabled ? "ok" : "bad"}`;
  $("cap-text").textContent = data.enabled
    ? `Hasta ${data.max_duration_seconds} s y ${formatNumber("bytes", data.max_bytes)} por captura; los archivos se borran a las ${data.retention_hours} h. ${data.allow_payload ? "Se guardan solo las cabeceras, salvo que pidas también el contenido." : "Se guardan solo las cabeceras, sin el contenido."}`
    : "Para usarlas, activa capture.enabled e indica las interfaces en capture.interfaces. Las capturas que ya hay solo se pueden consultar.";
  $("cap-form").hidden = !data.enabled;
  const names = [...$("cap-interface").options].map((item) => item.value);
  if (names.join() !== data.interfaces.join()) {
    $("cap-interface").replaceChildren();
    data.interfaces.forEach((name) => option($("cap-interface"), name === "any" ? "any (todas)" : name, name));
  }
  $("cap-duration").max = data.max_duration_seconds;
  $("cap-payload-label").hidden = !data.allow_payload;
  if (!data.allow_payload) $("cap-payload").checked = false;
  $("cap-count").textContent = `${data.total} en total`;
  $("cap-list").replaceChildren(captureTable(data.items, data.enabled));
  // Do not wait for the next automatic query to see the one in progress end
  clearTimeout(captureTimer);
  const running = data.items.find((capture) => capture.state === "running");
  if (running) {
    const left = Date.parse(running.started_at) + running.duration_seconds * 1000 - Date.now();
    captureTimer = setTimeout(() => { if (current.id === "captures" && $("auto-refresh").checked) refresh(); }, Math.max(left, 0) + 1500);
  }
}

function startCapture() {
  const body = { interface: $("cap-interface").value, duration_seconds: Number($("cap-duration").value), reason: $("cap-reason").value.trim() };
  if ($("cap-protocol").value) body.protocol = $("cap-protocol").value;
  if ($("cap-host").value.trim()) body.host = $("cap-host").value.trim();
  if ($("cap-port").value) body.port = Number($("cap-port").value);
  if ($("cap-payload").checked) {
    if (!confirm("¿Guardar también el contenido de los paquetes? Puede incluir datos personales y contraseñas.")) return;
    body.payload = true;
  }
  captureAction($("cap-start"), () => request("/api/v1/captures", "POST", body));
}

// ---- Grafana / Prometheus ----------------------------------------------------

function storedServices() {
  try { const value = JSON.parse(localStorage.getItem(SERVICES_KEY) || "{}"); return value && typeof value === "object" ? value : {}; } catch { return {}; }
}

function storeService(id, url) {
  const value = storedServices();
  if (url) value[id] = url; else delete value[id];
  try { localStorage.setItem(SERVICES_KEY, JSON.stringify(value)); } catch { /* Storage unavailable. */ }
}

function serviceInfo(id) {
  return { ...SERVICE_DEFAULTS[id], ...(observability?.[id] || {}) };
}

function defaultServiceUrl(id) {
  const host = location.hostname.includes(":") ? `[${location.hostname}]` : location.hostname;
  return `${location.protocol}//${host}:${serviceInfo(id).default_port}`;
}

// Returns a normalized base URL (no trailing slash) or throws with a reason.
function checkServiceUrl(raw) {
  let url;
  try { url = new URL(raw); } catch { throw new Error("Introduce una URL válida (http:// o https://)."); }
  if (!["http:", "https:"].includes(url.protocol) || url.username || url.password || url.origin === location.origin) {
    throw new Error("Usa una URL HTTP(S) de otro origen, sin credenciales.");
  }
  if (location.protocol === "https:" && url.protocol !== "https:") {
    throw new Error("El navegador bloqueará contenido HTTP dentro de una página HTTPS.");
  }
  url.search = ""; url.hash = "";
  return url.href.replace(/\/+$/, "");
}

function serviceBase(id) {
  const override = storedServices()[id];
  return { url: override || serviceInfo(id).url || defaultServiceUrl(id), source: override ? "browser" : (serviceInfo(id).url ? "server" : "default") };
}

function serviceState(id) {
  const health = observability?.[id]?.health;
  if (!health) return "unknown";
  if (health.status === "up" && health.embeddable === false) return "noframe";
  return health.status;
}

async function loadObservability(force = false) {
  if (!force && observability && Date.now() - observabilityAt < OBSERVABILITY_TTL_MS) return observability;
  try {
    const data = await request("/api/v1/observability");
    observability = Object.fromEntries((data.services || []).filter((s) => SERVICE_DEFAULTS[s.id]).map((s) => [s.id, s]));
    observabilityAt = Date.now();
    observabilityError = "";
  } catch (error) {
    observabilityError = error.message;
  }
  updateServiceNav();
  return observability;
}

function updateServiceNav() {
  Object.keys(SERVICE_DEFAULTS).forEach((id) => {
    const button = document.querySelector(`nav button[data-id="${id}"]`);
    if (button) button.dataset.health = SERVICE_STATES[serviceState(id)][0] || "unknown";
  });
}

function renderServiceTiles() {
  const tiles = Object.keys(SERVICE_DEFAULTS).map((id) => {
    const info = serviceInfo(id);
    const [tone, label] = SERVICE_STATES[serviceState(id)];
    const tile = element("article", "service-tile");
    const head = element("div", "service-tile-head");
    head.append(element("strong", "", info.name), element("span", `badge ${tone}`.trim(), label));
    const open = element("button", "", `Abrir ${info.name}`);
    open.type = "button";
    open.addEventListener("click", () => setCategory(categories.find((c) => c.id === id)));
    tile.append(head, element("p", "hint", observability?.[id]?.health?.detail || "Conecta con un token para comprobar su estado."), open);
    return tile;
  });
  $("service-tiles").replaceChildren(...tiles);
}

function setExternalStatus(id) {
  const [tone, label] = SERVICE_STATES[serviceState(id)];
  $("external-status").className = `badge ${tone}`.trim();
  $("external-status").textContent = label;
  const detail = observability?.[id]?.health?.detail
    || (observabilityError ? `No se pudo comprobar el estado (${observabilityError}). Se intenta cargar igualmente.` : "Comprobando el servicio…");
  $("external-detail").textContent = storedServices()[id] && observability?.[id]
    ? `${detail} (Estado de la dirección configurada en el servidor; este navegador usa otra.)`
    : detail;
}

function help(nodes) {
  $("external-help").replaceChildren(...nodes);
  $("external-help").hidden = nodes.length === 0;
}

function helpFor(id, base) {
  const state = serviceState(id), info = serviceInfo(id);
  if (state === "down") {
    const retry = element("button", "", "Reintentar"); retry.type = "button"; retry.addEventListener("click", () => checkExternal(true));
    return [element("strong", "", `${info.name} no está disponible.`), element("p", "", "Arranca la pila de observabilidad y vuelve a intentarlo:"), element("code", "", "docker compose --profile observability up -d"), retry];
  }
  if (state === "noframe") {
    const open = element("a", "button-link", `Abrir ${info.name} en otra pestaña ↗`);
    open.href = base; open.target = "_blank"; open.rel = "noopener noreferrer";
    return [element("strong", "", `${info.name} no permite mostrarse aquí.`), element("p", "", observability[id].health.detail), open];
  }
  return [];
}

function renderPages(id) {
  const info = serviceInfo(id);
  const buttons = info.pages.map((page, index) => {
    const button = element("button", index === selectedPage[id] ? "active" : "", page.label);
    button.type = "button";
    button.setAttribute("aria-pressed", String(index === selectedPage[id]));
    button.addEventListener("click", () => { selectedPage[id] = index; renderPages(id); showFrame(id, true); });
    return button;
  });
  $("external-pages").replaceChildren(...buttons);
}

// Points the frame (and the "open in a new tab" link) at the selected page.
function showFrame(id, reload) {
  const { url: raw, source } = serviceBase(id);
  let base;
  try { base = checkServiceUrl(raw); } catch (error) {
    help([element("strong", "", "Dirección no válida."), element("p", "", `${error.message} (${source === "browser" ? "guardada en este navegador" : "configurada en el servidor"})`)]);
    $("external-frame").hidden = true; $("external-frame").removeAttribute("src");
    return;
  }
  const info = serviceInfo(id);
  const page = info.pages[selectedPage[id]] || info.pages[0];
  const target = base + (page ? page.path : "/");
  $("external-base").textContent = base + (source === "browser" ? " (este navegador)" : source === "default" ? " (por defecto)" : "");
  $("external-url").placeholder = defaultServiceUrl(id);
  $("external-link").href = target;
  const nodes = helpFor(id, target);
  help(nodes);
  const blocked = nodes.length > 0;
  $("external-frame").hidden = blocked;
  if (blocked) { $("external-frame").removeAttribute("src"); return; }
  if (reload || $("external-frame").getAttribute("src") !== target) $("external-frame").src = target;
}

// Probes the service through the API and updates status, help and frame.
async function checkExternal(force) {
  const id = current.id, seq = ++externalSeq;
  if (force) { $("external-status").className = "badge"; $("external-status").textContent = SERVICE_STATES.checking[1]; }
  await loadObservability(force);
  if (seq !== externalSeq || current.id !== id) return;
  setExternalStatus(id);
  renderPages(id);
  showFrame(id, false);
}

function openExternal(id) {
  $("external-title").textContent = SERVICE_DEFAULTS[id].name;
  $("external-url").value = storedServices()[id] || "";
  $("external-settings").open = Boolean(storedServices()[id]); // make an override visible
  $("external-frame").removeAttribute("src");
  help([]);
  $("external-status").className = "badge";
  $("external-status").textContent = SERVICE_STATES.checking[1];
  $("external-detail").textContent = "Comprobando el servicio…";
  renderPages(id);
  checkExternal(true);
}

function useExternalUrl() {
  const raw = $("external-url").value.trim();
  if (!raw) { storeService(current.id, ""); showNotice(""); setExternalStatus(current.id); showFrame(current.id, true); return; }
  let base;
  try { base = checkServiceUrl(raw); } catch (error) { showNotice(error.message); return; }
  storeService(current.id, base);
  $("external-url").value = base;
  showNotice("");
  setExternalStatus(current.id);
  showFrame(current.id, true);
}

function saveSession() {
  try {
    if ($("remember-token").checked && token) sessionStorage.setItem(STORAGE_KEY, JSON.stringify({ token, tokenHeader }));
    else sessionStorage.removeItem(STORAGE_KEY);
  } catch { /* Storage may be unavailable (privacy mode). */ }
}

function restoreSession() {
  try {
    const saved = JSON.parse(sessionStorage.getItem(STORAGE_KEY) || "null");
    if (saved && typeof saved.token === "string") {
      token = saved.token;
      tokenHeader = saved.tokenHeader || "Authorization";
      $("token").value = token;
      $("token-header").value = tokenHeader;
      $("remember-token").checked = true;
    }
  } catch { /* Ignore corrupt or unavailable storage. */ }
}

categories.forEach((category) => {
  const button = document.createElement("button");
  button.type = "button"; button.dataset.id = category.id; button.textContent = category.name;
  button.addEventListener("click", () => setCategory(category));
  $("navigation").append(button);
});
operations.forEach(([name], index) => option($("action"), name, index));
function actionChanged() {
  const operation = operations[Number($("action").value)];
  $("action-id").disabled = !operation[2].includes("{id}");
  $("action-body").disabled = operation[3] === null;
  $("action-body").value = operation[3] === null ? "" : JSON.stringify(operation[3], null, 2);
}
$("action").addEventListener("change", actionChanged);
$("action-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const [, method, template, example] = operations[Number($("action").value)];
  const id = $("action-id").value.trim();
  if (template.includes("{id}") && !id) { showNotice("Introduce el identificador requerido."); return; }
  let body;
  try { if (example !== null) body = JSON.parse($("action-body").value); } catch (error) { showNotice(`JSON inválido: ${error.message}`); return; }
  if (method !== "GET" && !confirm(`¿Ejecutar ${method} ${template.replace("{id}", id)}?`)) return;
  try {
    const result = await request(template.replace("{id}", encodeURIComponent(id)), method, body);
    $("action-result").textContent = JSON.stringify(result, null, 2);
    showNotice("");
  } catch (error) { $("action-result").textContent = `Error: ${error.message}`; showNotice(error.message); }
});
$("connect").addEventListener("click", () => {
  token = $("token").value;
  tokenHeader = $("token-header").value.trim();
  if (!tokenHeader) { showNotice("Introduce el nombre de la cabecera de autenticación."); return; }
  saveSession();
  refresh();
});
$("token").addEventListener("keydown", (event) => { if (event.key === "Enter") $("connect").click(); });
$("remember-token").addEventListener("change", () => {
  $("token-hint").textContent = $("remember-token").checked
    ? "El token se guarda en esta pestaña hasta cerrarla (sessionStorage)."
    : "El token solo se mantiene en esta página.";
  saveSession();
});
$("resource").addEventListener("change", () => { resourceChanged(); refresh(); });
$("topology-source").addEventListener("change", refresh);
$("query-form").addEventListener("submit", (event) => { event.preventDefault(); refresh(); });
$("table-filter").addEventListener("input", applyFilter);
$("page-prev").addEventListener("click", () => movePage(-1));
$("page-next").addEventListener("click", () => movePage(1));
$("external-form").addEventListener("submit", (event) => { event.preventDefault(); useExternalUrl(); });
$("external-reset").addEventListener("click", () => { $("external-url").value = ""; useExternalUrl(); });
$("external-reload").addEventListener("click", () => { showFrame(current.id, true); checkExternal(true); });
$("refresh").addEventListener("click", refresh);

$("tg-text").addEventListener("input", previewCustom);
$("tg-format").addEventListener("change", previewCustom);
document.querySelectorAll("[data-template]").forEach((button) => button.addEventListener("click", () => {
  $("tg-text").value = templates[button.dataset.template];
  $("tg-format").value = "text";
  previewCustom();
  $("tg-text").focus();
}));
$("tg-message-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const text = $("tg-text").value.trim();
  if (!text) { showNotice("Escribe el mensaje antes de enviarlo."); return; }
  if ([...text].length > TELEGRAM_MAX) { showNotice(`El mensaje supera ${TELEGRAM_MAX} caracteres.`); return; }
  if (!confirm("¿Enviar este mensaje al canal de Telegram?")) return;
  const summary = text.split("\n")[0].slice(0, 80);
  $("tg-send").disabled = true;
  try {
    await request("/api/v1/telegram/messages", "POST", { text, format: $("tg-format").value, disable_notification: $("tg-silent").checked });
    addHistory("Mensaje", summary, true);
    $("tg-text").value = "";
    previewCustom();
    showNotice("");
  } catch (error) {
    addHistory("Mensaje", summary, false, error.message);
    showNotice(`No se pudo enviar el mensaje: ${error.message}`);
  } finally {
    $("tg-send").disabled = !telegramConfigured;
  }
});
$("tg-alert-preview").addEventListener("click", () => {
  if (!$("tg-alertname").value.trim()) { showNotice("Indica el nombre de la alerta."); return; }
  previewAlert(alertPayload()).then(() => showNotice("")).catch((error) => showNotice(`No se pudo generar la vista previa: ${error.message}`));
});
$("tg-alert-form").addEventListener("submit", (event) => {
  event.preventDefault();
  sendAlert(alertPayload(), $("tg-alertname").value.trim());
});

$("cap-form").addEventListener("submit", (event) => { event.preventDefault(); startCapture(); });

window.addEventListener("hashchange", () => {
  const category = categoryFromHash();
  if (category && category !== current) setCategory(category, false);
});
setInterval(() => { if ($("auto-refresh").checked && !document.hidden) refresh(); }, 15000);
restoreSession();
actionChanged();
setCategory(categoryFromHash() || current, false);
