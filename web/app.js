"use strict";

const $ = (id) => document.getElementById(id);
// Resources: [name, path, query, columns?, rows?]. Without columns, those of the answer; the ones
// that no row has are left out. rows() turns an item with others inside into plain rows.
const TREND_COLUMNS = ["status", "last_24h_pct", "threshold_pct", "headroom_pct", "days_to_threshold", "days_low", "days_high", "slope_per_day", "model", "r2", "buckets"];
const categories = [
  { id: "overview", name: "Resumen", description: "Una vista general del estado de tu red." },
  { id: "topology", name: "Topología", description: "Explora los dispositivos y sus relaciones." },
  { id: "detail", name: "Detalle", description: "Todo lo que se sabe de un dispositivo, una interfaz, un gateway o un servicio." },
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
    ["Reglas de alerta", "/api/v1/alerts/rules", "", ["name", "enabled", "firing", "fires_when", "entity_type", "protocol", "severity", "cooldown_seconds", "description", "id"], alertRuleRow],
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
let entity = "";                // the one of the detail view; without one, the list of them
let generation = 0;
let reading = new AbortController(); // of what the current page is asking for
let refreshing = 0;             // how many of its queries have no answer yet
let token = "";
let tokenHeader = "Authorization";
let session = 0;                // another one with each token: see forgetSession
let applied = "";               // the query of the data page, which may be half written in its field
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

// What an action answers stays until the next one: the automatic query does not take it away
function showNotice(message, from = "action") {
  $("notice").textContent = message;
  $("notice").hidden = !message;
  $("notice").dataset.from = message ? from : "";
}

function display(value) {
  if (value === null || value === undefined) return "—";
  return typeof value === "object" ? JSON.stringify(value) : String(value);
}

// What was being asked for no longer counts, and the server need not go on with it
function supersede() {
  reading.abort();
  reading = new AbortController();
  return ++generation;
}

function send(path, method = "GET", body, timeoutMs = 15000, given = null) {
  const headers = {}, late = AbortSignal.timeout(timeoutMs);
  // Where it cannot join them (Safari before 17.4), what nobody waits for goes on until it is late
  const signal = given && AbortSignal.any ? AbortSignal.any([given, late]) : late;
  if (token) headers[tokenHeader] = `Bearer ${token}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  return fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), signal, cache: "no-store" });
}

async function request(path, method, body, signal) {
  const response = await send(path, method, body, undefined, signal);
  const text = await response.text();
  let result;
  try { result = JSON.parse(text); } catch { throw new Error(`Respuesta no válida (${response.status}): ${text.slice(0, 200)}`); }
  if (!response.ok || (result && typeof result === "object" && result.error)) {
    throw new Error(`HTTP ${response.status}: ${display(result.error || result.message || result)}`);
  }
  return result;
}

// What a button does or, without a text for that, what it says
const nameOf = (node) => node.getAttribute("aria-label") || node.getAttribute("href") || node.textContent;
const working = new Set();      // the names of the buttons whose request has no answer yet

// What a button asks for, once at a time. If the token changes meanwhile, nobody sees the answer
async function act(button, work, done, failed = (error, name) => showNotice(`«${name}» no se ha podido hacer: ${error.message}`)) {
  const mine = session, name = nameOf(button);
  let result, problem;
  showNotice("");
  working.add(name);
  button.disabled = true;
  try { result = await work(); } catch (error) { problem = error; }
  working.delete(name);
  // It may have been painted again
  document.querySelectorAll("main button").forEach((one) => { if (nameOf(one) === name) one.disabled = false; });
  if (mine !== session) return;
  await (problem ? failed(problem, name) : done(result));
}

function actionButton(label, name, onClick, style = "small") {
  const button = element("button", style, label);
  button.type = "button";
  button.setAttribute("aria-label", name);
  button.disabled = working.has(name);
  button.addEventListener("click", () => onClick(button));
  return button;
}

// For what the current page shows
function read(path) {
  return request(path, "GET", undefined, reading.signal);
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

// What has to happen for a rule to fire
const alertConditions = {
  down: () => "no responde",
  up: () => "responde, y no debería",
  latency_threshold: (is) => `la latencia pasa de ${is.threshold_ms} ms`,
  latency_percentile: (is) => `el p${is.percentile} de la latencia pasa de ${is.threshold_ms} ms en ${is.window_seconds} s`,
  failure_rate: (is) => `falla más del ${formatNumber("", 100 * is.threshold)} % en ${is.window_seconds} s`,
  sustained_degradation: (is) => `${is.failure_count} fallos seguidos en ${is.window_seconds} s`,
  packet_loss: (is) => `se pierde más del ${is.threshold_pct} % en ${is.window_seconds} s`,
  topology_change: (is) => `la topología ha cambiado en ${is.window_seconds} s`
};

function alertRuleRow(rule) {
  const states = { acknowledged: ", reconocida", deferred: ", aplazada" };
  return {
    ...rule, fires_when: alertConditions[rule.condition.type]?.(rule.condition) ?? rule.condition.type,
    firing: rule.firing.map((one) => `${one.entity_id} (${one.protocol}${states[one.state] ?? ""})`)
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
const entityKeys = /^(entity_id|target_id)$/;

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

function detailAddress(id) {
  return id ? `#detail/${encodeURIComponent(id)}` : "#detail";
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

// What does not fit is reached with the keyboard too, and says what it is
function reachable(container) {
  const scrolls = container.scrollHeight > container.clientHeight || container.scrollWidth > container.clientWidth;
  if (!scrolls) { ["tabindex", "role", "aria-label"].forEach((name) => container.removeAttribute(name)); return; }
  container.tabIndex = 0;
  container.setAttribute("role", "region");
  container.setAttribute("aria-label", container.closest(".card").querySelector("h2, h3").textContent);
}

// What is the same is not painted again: every 15 seconds, whoever is looking at it would lose the
// selection, the focus and the cursor of a chart
const painted = new WeakMap();

function repaint(container, data, paint) {
  const now = JSON.stringify([data]);
  if (container.hasChildNodes() && painted.get(container) === now) return;
  const { scrollTop, scrollLeft } = container, focused = document.activeElement;
  const held = focused !== container && container.contains(focused) ? nameOf(focused) : null;
  container.replaceChildren();
  paint();
  painted.set(container, now);
  container.scrollTo(scrollLeft, scrollTop);
  if (held !== null) [...container.querySelectorAll("a, button, [tabindex]")].find((node) => nameOf(node) === held)?.focus({ preventScroll: true });
}

const UNREAD = "No se ha podido leer.";

// Without rows (null) it could not be read, which is not the same as having none
function table(container, rows, columns) {
  repaint(container, [rows, columns], () => {
    if (!rows?.length) {
      container.append(element("p", "empty", rows ? "Sin datos para esta consulta." : UNREAD));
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
      keys.forEach((key) => {
        const cell = row.insertCell(), value = object[key];
        // What an agent sends has the ids of its own network
        if (!entityKeys.test(key) || !value || "agent_id" in object) { fillCell(cell, key, value); return; }
        const link = element("a", "", value);
        link.href = detailAddress(value);
        cell.append(link);
      });
    });
    container.append(result);
  });
  reachable(container);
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

const CHART_MARKS = 60; // with more points than these, only the line is drawn

// points: [{ value, at, note, failed }], the oldest first. What failed has no value, or one that
// says little: it is a red mark on the axis, and it breaks the line. The details of a point are
// shown with the mouse and with the arrow keys. It has to be in the page, to know its width.
function lineChart(container, series, unit, name = "Serie de valores") {
  const width = Math.max(container.clientWidth, 260), { looking } = container.dataset; // the old one forgets it when it goes
  repaint(container, [series, unit, name, width], () => paintChart(container, series, unit, name, width, looking));
}

function paintChart(container, series, unit, name, width, looking) {
  const points = series?.filter((point) => Number.isFinite(point.value) || point.failed);
  if (!points?.length) { container.append(element("p", "empty", points ? "Sin muestras disponibles." : UNREAD)); return; }
  const measured = (point) => Number.isFinite(point.value) && !point.failed;
  const values = points.filter(measured).map((point) => point.value);
  const height = 170, pad = 30, base = height - pad;
  const max = Math.max(...values, 0);
  const top = unit === "%" ? 100 : Math.max(max, 1); // a percentage is read against the whole
  const show = (value) => unit === "bps" ? formatNumber("bps", value) : `${value.toFixed(2)} ${unit}`;
  const x = (index) => points.length === 1 ? width / 2 : pad + index * (width - 2 * pad) / (points.length - 1);
  const y = (value) => base - Math.min(value / top, 1) * (base - 10);
  const svg = svgElement("svg", { viewBox: `0 0 ${width} ${height}`, role: "img", tabindex: 0, "aria-label": `${name} (${unit})` });
  const text = (content, attrs) => {
    const node = svgElement("text", { fill: "#91a5b8", "font-size": 11, ...attrs });
    node.textContent = content;
    svg.append(node);
  };
  [0, 0.5, 1].forEach((share) => svg.append(svgElement("line", { x1: pad, y1: y(share * top), x2: width - pad, y2: y(share * top), stroke: share ? "#1d2e40" : "#34516a" })));

  const lines = [[]];
  points.forEach((point, index) => { if (measured(point)) lines.at(-1).push(index); else lines.push([]); });
  lines.filter((line) => line.length > 1).forEach((line) => svg.append(svgElement("polyline", {
    points: line.map((index) => `${x(index)},${y(points[index].value)}`).join(" "), fill: "none", stroke: "#36c8b0", "stroke-width": 2, "stroke-linejoin": "round"
  })));
  const alone = new Set(lines.filter((line) => line.length === 1).flat());
  points.forEach((point, index) => {
    if (point.failed) svg.append(svgElement("path", { class: "failed", d: `M${x(index)},${base}v-10`, stroke: "#f07878", "stroke-width": 3 }));
    else if (points.length <= CHART_MARKS || alone.has(index)) svg.append(svgElement("circle", { cx: x(index), cy: y(point.value), r: 4, fill: "#55d9c0", stroke: "#101d2b", "stroke-width": 2 }));
  });
  const failures = points.length - values.length;
  const facts = [
    ...(values.length ? [`Máx. ${show(max)}`, `media ${show(values.reduce((sum, value) => sum + value, 0) / values.length)}`] : []),
    points.length === 1 ? "1 muestra" : `${points.length} muestras`, ...(failures ? [`${failures} con error`] : [])
  ];
  if (points.length > 1) {
    text(points[0].at || "", { x: pad, y: height - 10 });
    text(points.at(-1).at || "", { x: width - pad, y: height - 10, "text-anchor": "end" });
  }

  const cursor = svgElement("line", { y1: 10, y2: base, stroke: "#91a5b8", visibility: "hidden" });
  const tip = element("p", "tip");
  tip.hidden = true;
  tip.setAttribute("aria-live", "polite");
  let selected = points.length;
  const select = (index) => {
    selected = Math.min(Math.max(index, 0), points.length - 1);
    const point = points[selected], at = x(selected);
    ["x1", "x2"].forEach((side) => cursor.setAttribute(side, at));
    cursor.setAttribute("visibility", "visible");
    const value = Number.isFinite(point.value) ? show(point.value) : "";
    tip.replaceChildren(element("strong", "", point.failed ? `Falló ${value && `(${value})`}`.trim() : value), [point.at, point.note].filter(Boolean).join(" · "));
    // On the side with room for it
    tip.style.left = at < width / 2 ? `${at + 8}px` : "auto";
    tip.style.right = at < width / 2 ? "auto" : `${width - at + 8}px`;
    tip.hidden = false;
    container.dataset.looking = point.at;
  };
  const leave = () => { tip.hidden = true; cursor.setAttribute("visibility", "hidden"); delete container.dataset.looking; };
  svg.addEventListener("pointermove", (event) => {
    const { x: at } = new DOMPoint(event.clientX, 0).matrixTransform(svg.getScreenCTM().inverse());
    select(points.length === 1 ? 0 : Math.round((at - pad) * (points.length - 1) / (width - 2 * pad)));
  });
  svg.addEventListener("pointerleave", leave);
  svg.addEventListener("blur", leave);
  svg.addEventListener("keydown", (event) => {
    const step = { ArrowLeft: -1, ArrowRight: 1 }[event.key];
    if (step) { event.preventDefault(); select(selected + step); }
  });
  svg.append(cursor);
  container.append(element("p", "facts", facts.join(" · ")), svg, tip);
  // With new data, whoever was looking at a point goes on looking at it
  const same = points.findIndex((point) => point.at === looking);
  if (same >= 0) select(same);
}

// charts: [title, points, unit]; null if they could not be read
function drawCharts(container, charts) {
  if (!charts) { container.replaceChildren(element("p", "empty", UNREAD)); return; }
  const titles = charts.map(([title]) => title);
  if ([...container.children].map((figure) => figure.firstChild.textContent).join("\n") !== titles.join("\n")) {
    container.replaceChildren(...titles.map((title) => {
      const figure = element("figure");
      figure.append(element("figcaption", "", title), element("div", "chart"));
      return figure;
    }));
  }
  charts.forEach(([title, points, unit], index) => lineChart(container.children[index].lastChild, points, unit, title));
}

function historyCharts(path, rows) {
  const points = rows.slice().reverse();
  return (HISTORY_CHARTS[path] || []).map(([title, valueOf, unit]) => [title, points.map((point) => ({ value: valueOf(point) ?? NaN, at: formatDate(point.observed_at) })), unit]);
}

function latencyPoint(check) {
  return { value: check.latency_ms ?? NaN, at: formatDate(check.observed_at), note: check.error || check.target || check.entity_id, failed: check.success === false };
}

// How a target is seen across the sites (`scope` of /api/v1/sites/compare).
const SCOPES = { ok: "responde en todos los sitios", partial: "caído en parte de los sitios", down: "caído en todos los sitios" };
const MAX_COMPARED_TARGETS = 12;

// Two decimals, never rounded up: with a failure, the availability is not 100 %
function percentage(value) {
  return value == null ? null : `${(Math.floor(value * 100 + 1e-6) / 100).toLocaleString(undefined, { maximumFractionDigits: 2 })} %`;
}

function milliseconds(value) {
  return `${Number(value).toLocaleString(undefined, { maximumFractionDigits: 1 })} ms`;
}

// One panel per target with a bar per site, the fastest first. Bars share a scale only
// inside their panel: the comparison is between sites, not between targets.
function compareSites(container, rows) {
  repaint(container, rows, () => paintSites(container, rows));
}

function paintSites(container, rows) {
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
  const container = $("topology-graph"), nodes = data.nodes || [], edges = data.edges || [];
  const chosen = container.querySelector(".node.selected")?.dataset.id;
  $("topology-count").textContent = `${nodes.length} nodos · ${edges.length} relaciones`;
  repaint(container, [nodes, edges], () => paintGraph(container, nodes, edges));
  if (!chosen) return;
  const node = nodes.find(({ id }) => id === chosen);
  if (node) selectNode(node); else forgetNode();
}

function selectNode(node) {
  document.querySelectorAll("#topology-graph .node").forEach((item) => item.classList.toggle("selected", item.dataset.id === node.id));
  $("topology-detail").textContent = JSON.stringify(node, null, 2);
  $("topology-open").href = detailAddress(node.id);
  $("topology-open").hidden = $("topology-source").value !== ""; // of another network
}

function forgetNode() {
  restore("topology-detail");
  $("topology-open").hidden = true;
}

function paintGraph(container, nodes, edges) {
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
    const group = svgElement("g", { class: "node", tabindex: 0, role: "button", "aria-label": `${node.label} (${node.node_type})`, "data-id": node.id });
    group.append(svgElement("circle", { cx: pos.x, cy: pos.y, r: 23, fill: "#142d3c", stroke: colors[node.state] || colors.unknown, "stroke-width": 2 }));
    const label = svgElement("text", { x: pos.x, y: pos.y + 42, "text-anchor": "middle" });
    label.textContent = String(node.label || node.id).slice(0, 24); group.append(label);
    group.addEventListener("click", () => selectNode(node));
    group.addEventListener("keydown", (event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); selectNode(node); } });
    svg.append(group);
  });
  container.append(svg);
}

// ---- Navigation -------------------------------------------------------------

// Shows a page. `name` and `query` are those of one of its resources; without them, the first one
function setCategory(category, name, query) {
  current = category;
  supersede();
  showNotice("");
  document.querySelectorAll("nav button").forEach((button) => {
    const active = button.dataset.id === category.id;
    button.classList.toggle("active", active);
    if (active) button.setAttribute("aria-current", "page"); else button.removeAttribute("aria-current");
  });
  $("page-title").textContent = category.name;
  $("breadcrumb").textContent = category.name.toUpperCase();
  $("page-description").textContent = category.description;
  document.title = `Netwatch | ${category.id === "detail" && entity || category.name}`;
  document.querySelectorAll(".page").forEach((page) => { page.hidden = true; });
  const page = category.resources ? "data" : (["grafana", "prometheus"].includes(category.id) ? "external" : category.id);
  $(page).hidden = false;
  if (category.resources) {
    $("resource").replaceChildren();
    category.resources.forEach(([label], index) => option($("resource"), label, index));
    $("resource").value = Math.max(category.resources.findIndex(([label]) => label === name), 0);
    resourceChanged(query);
  }
  if (page === "external") openExternal(category.id);
  if (page === "detail") $("detail-entity").value = entity;
  refresh();
}

// "#incidents", "#detail/web" or, for a resource of a page, "#monitoring/Checks%20fallidos?limit=20"
function openAddress() {
  const [route, query] = location.hash.slice(1).split(/\?(.*)/s);
  const [id, ...rest] = route.split("/");
  const category = categories.find((one) => one.id === id) || categories[0];
  let name = "";
  try { name = decodeURIComponent(rest.join("/")); } catch { /* A "%" written by hand. */ }
  if (id === "detail") entity = name;
  setCategory(category, name, query);
}

// The address of what is on the screen: "Back" returns to it, and it can be shared
function remember() {
  let address = current.id === "detail" ? detailAddress(entity) : `#${current.id}`;
  if (current.resources) {
    const [name, , usual] = current.resources[Number($("resource").value)];
    if (applied !== usual) address += `/${encodeURIComponent(name)}?${applied}`;
    else if (name !== current.resources[0][0]) address += `/${encodeURIComponent(name)}`;
  }
  if (location.hash !== address) history.pushState(null, "", address);
}

function goTo(category) {
  setCategory(category);
  remember();
}

function resourceChanged(query) {
  const resource = current.resources[Number($("resource").value)];
  $("data-title").textContent = resource[0];
  $("data-description").textContent = resource[1];
  applied = query ?? resource[2];
  $("query").value = applied;
  $("data-result").replaceChildren();
  $("data-meta").textContent = "";
  $("table-filter").value = "";
  $("history-chart").replaceChildren();
  $("compare-chart").replaceChildren();
  updatePager(null);
  supersede();
}

// What is written in the field of the query is asked for from now on
function applyQuery() {
  applied = $("query").value.trim().replace(/^\?/, "");
  remember();
  showNotice("");
  refresh();
}

function updatePager(data) {
  const paged = data && Number.isFinite(data.total) && Number.isFinite(data.limit);
  const offset = paged ? Number(data.offset || 0) : 0;
  $("page-prev").disabled = !paged || offset <= 0;
  $("page-next").disabled = !paged || offset + Number(data.limit) >= data.total;
}

function movePage(direction) {
  const params = new URLSearchParams(applied);
  const limit = Number(params.get("limit")) || 50;
  const offset = Math.max(0, (Number(params.get("offset")) || 0) + direction * limit);
  params.set("limit", String(limit));
  params.set("offset", String(offset));
  $("query").value = params.toString();
  applyQuery();
}

// ---- Refresh ----------------------------------------------------------------

// cards: what metricCard takes
function drawCards(container, cards) {
  repaint(container, cards, () => container.append(...cards.map((card) => metricCard(...card))));
}

function metricCard(name, value, label, state) {
  const card = element("article", `metric ${state || ""}`.trim());
  card.append(element("span", "", name), element("strong", "", display(value)), element("small", "", label));
  return card;
}

// The answers in order, null for what failed, and why it did
async function requestAll(urls) {
  const results = await Promise.allSettled(urls.map(read));
  return {
    answers: results.map((result) => result.status === "fulfilled" ? result.value : null),
    errors: results.filter((result) => result.status === "rejected").map((result) => result.reason.message)
  };
}

async function refreshOverview(version) {
  const { answers, errors } = await requestAll(["/health", "/api/v1/devices?limit=1", "/api/v1/checks?limit=50", "/api/v1/checks?limit=1&success=false", "/api/v1/incidents?limit=5", "/api/v1/incidents?limit=1&state=open"]);
  if (version !== generation) return [];
  const [health, devices, checks, { total: failed } = {}, incidents, { total: open } = {}] = answers.map((answer) => answer || undefined);
  drawCards($("summary"), [
    ["Agente", health?.status || "Sin conexión", "Estado HTTP", health?.status === "ok" ? "good" : "alert"],
    ["Dispositivos", devices?.total, "Inventario"],
    ["Checks", checks?.total, "Resultados registrados"],
    ["Checks fallidos", failed, "Resultados con error", failed > 0 ? "alert" : ""],
    ["Incidentes", incidents?.total, "Todos los estados"],
    ["Abiertos", open, "Incidentes sin reconocer", open > 0 ? "alert" : ""]
  ]);
  table($("recent-incidents"), incidents?.items, ["title", "severity", "state", "created_at"]);
  lineChart($("latency-chart"), checks?.items.toReversed().map(latencyPoint), "ms", "Latencia de los últimos checks");
  loadObservability().then(renderServiceTiles); // non-fatal: never adds to errors
  return errors;
}

// What the views have painted with the data of a session, and what was there before it
const SESSION_DATA = ["summary", "recent-incidents", "latency-chart", "service-tiles", "topology-graph", "topology-source", "data-result",
  "data-meta", "compare-chart", "history-chart", "cap-list", "cap-interface", "tg-received", "detail-known", "detail-entities", "detail-name",
  "detail-kind", "detail-summary", "detail-latency", "detail-checks", "detail-resources", "detail-interfaces", "detail-timeline",
  "detail-incidents", "detail-anomalies", "detail-relations", "detail-properties"];
const initial = new Map(["topology-detail", "topology-count", "action-result", "tg-preview", "tg-status", "tg-status-text", "tg-received-count",
  "tg-history", "cap-status", "cap-text", "cap-count"].map((id) => [id, $(id).cloneNode(true)]));

function restore(id) {
  const { className, childNodes } = initial.get(id).cloneNode(true);
  $(id).className = className;
  $(id).replaceChildren(...childNodes);
}

// Another token may be of someone who cannot see what the previous one could
function forgetSession() {
  session++;
  supersede();
  SESSION_DATA.forEach((id) => $(id).replaceChildren());
  initial.forEach((_, id) => restore(id));
  ["topology-open", "topology-source-label", "cap-form"].forEach((id) => { $(id).hidden = true; });
  observability = null;
  observabilityAt = 0;
  telegramConfigured = false;
  allowSending();
}

// How an entity is (`health` of /api/v1/overview), and its colour
const HEALTH = {
  down: ["caído", "bad"], failing: ["fallando", "warn"], recovering: ["recuperándose", "warn"], degraded: ["con incidentes", "warn"],
  unknown: ["sin datos", ""], up: ["bien", "ok"]
};

// The state of an entity as it is now if it is checked or, if it is not, as the topology says
function stateCard(checked, node) {
  if (!checked) return ["Estado", node?.state, node ? "Según la topología" : "Nadie lo comprueba", { online: "good", offline: "alert" }[node?.state]];
  const { health, since, checked_at: at, error, silenced } = checked, [name, tone] = HEALTH[health];
  const facts = [
    ["down", "failing"].includes(health) ? `Desde ${formatDate(since)}` : at ? `Último check: ${formatDate(at)}` : "Todavía sin checks",
    error, silenced && "silenciado"
  ];
  return ["Estado", name, facts.filter(Boolean).join(" · "), { ok: "good", bad: "alert" }[tone]];
}

const PERIOD_HOURS = { "24h": 24, "7d": 7 * 24, "30d": 30 * 24 };

async function refreshDetail(version) {
  const about = entity ? `&entity_id=${encodeURIComponent(entity)}` : "";
  const period = $("detail-window").value;
  const since = new Date(Date.now() - PERIOD_HOURS[period] * 3600000).toISOString();
  const urls = ["/api/v1/topology", `/api/v1/checks?limit=200${about}`, `/api/v1/overview?limit=500${about}`];
  if (entity) {
    urls.push(`/api/v1/slo?target=99.9&window=${period}${about}`, `/api/v1/incidents?limit=50${about}`,
      `/api/v1/anomalies?limit=50${about}`, `/api/v1/timeline?limit=50&since=${since}${about}`);
  }
  const { answers: [topology, checks, overview, slo, incidents, anomalies, timeline], errors } = await requestAll(urls);
  if (version !== generation) return [];
  const nodes = new Map((topology?.nodes || []).map((node) => [node.id, node]));
  const results = checks?.items || [];
  const checked = new Map(overview?.entities.items.toReversed().map((one) => [one.id, one])); // of two with the same id, the worst
  const how = (id, state) => checked.has(id) ? HEALTH[checked.get(id).health][0] : state;
  const known = [...nodes.values()].map(({ id, label, node_type, state }) => ({ entity_id: id, label, node_type, state: how(id, state) }));
  new Map([...results.map((check) => [check.entity_id, check]), ...checked]).forEach(({ target, entity_type }, id) => {
    if (!nodes.has(id)) known.push({ entity_id: id, label: target, node_type: entity_type, state: how(id, null) });
  });
  const suggestions = $("detail-entities");
  if (document.activeElement !== $("detail-entity") || !suggestions.options.length) { // not while choosing
    suggestions.replaceChildren();
    known.forEach(({ entity_id: id, label }) => option(suggestions, label, id));
  }
  $("detail-list").hidden = entity !== "";
  $("detail-body").hidden = entity === "";
  if (!entity) { table($("detail-known"), known.length || topology ? known : null, ["entity_id", "label", "node_type", "state"]); return errors; }

  if ($("detail-body").dataset.entity !== entity) { // these two are asked for later
    $("detail-resources").replaceChildren();
    $("detail-interfaces").replaceChildren();
    $("detail-body").dataset.entity = entity;
  }
  const node = nodes.get(entity);
  $("detail-name").textContent = node?.label || entity;
  $("detail-kind").textContent = node ? `${node.node_type} · ${entity}` : !topology || !checks ? ""
    : results.length ? "No está en la topología." : "No está en la topología ni tiene checks guardados: revisa el identificador.";
  const { report } = slo || {}, latency = report?.latency_ms;
  const underway = incidents?.items.filter(({ state }) => ["open", "acknowledged"].includes(state)).length;
  const unusual = anomalies?.items.filter((anomaly) => !anomaly.ended_at).length;
  drawCards($("detail-summary"), [
    overview ? stateCard(checked.get(entity), node) : ["Estado", null, UNREAD],
    ["Disponibilidad", percentage(report?.availability == null ? null : 100 * report.availability), report ? `${report.successful_checks} de ${report.total_checks} checks` : ""],
    ["Latencia p95", latency ? milliseconds(latency.p95) : null, latency ? `p50 ${milliseconds(latency.p50)} · p99 ${milliseconds(latency.p99)}` : "Sin medidas"],
    ["Pérdida de paquetes", percentage(report?.packet_loss_pct), report?.jitter_ms == null ? "De los checks ICMP" : `Jitter ${milliseconds(report.jitter_ms)}`, report?.packet_loss_pct > 0 ? "alert" : ""],
    ["Incidentes en curso", underway, incidents ? `${incidents.total} en total` : "", underway > 0 ? "alert" : ""],
    ["Anomalías en curso", unusual, anomalies ? `${anomalies.total} en total` : "", unusual > 0 ? "alert" : ""]
  ]);
  const protocols = new Map();
  results.slice().reverse().forEach((check) => protocols.set(check.protocol, [...(protocols.get(check.protocol) || []), check]));
  drawCharts($("detail-latency"), checks && [...protocols].map(([protocol, list]) => [`Latencia ${protocol}`, list.map(latencyPoint), "ms"]));
  const relations = (topology?.edges || []).filter((edge) => edge.source === entity || edge.target === entity).map((edge) => {
    const other = edge.source === entity ? edge.target : edge.source;
    return { relation: `${edge.edge_type} ${edge.source === entity ? "→" : "←"}`, entity_id: other, label: nodes.get(other)?.label, state: nodes.get(other)?.state, provenance: edge.provenance };
  });
  table($("detail-relations"), topology && relations);
  table($("detail-properties"), topology && Object.entries(node?.properties || {}).map(([property, value]) => ({ property, value })));
  table($("detail-timeline"), timeline?.items, ["timestamp", "kind", "entity_id", "summary"]);
  table($("detail-incidents"), incidents?.items, ["title", "severity", "state", "created_at", "resolved_at", "id"]);
  table($("detail-anomalies"), anomalies?.items, ["severity", "kind", "protocol", "description", "started_at", "ended_at", "id"]);
  table($("detail-checks"), checks?.items, ["observed_at", "protocol", "target", "success", "latency_ms", "packet_loss_pct", "jitter_ms", "error"]);

  const polled = protocols.has("snmp");
  $("detail-snmp").hidden = !polled;
  if (!polled) return errors;
  const target = `target_id=${encodeURIComponent(entity)}`, history = "/api/v1/snmp/devices/history";
  const snmp = await requestAll([`${history}?${target}`, `/api/v1/snmp/interfaces?${target}`]);
  if (version !== generation) return [];
  const [past, ports] = snmp.answers.map((answer) => answer && rowsOf(answer));
  drawCharts($("detail-resources"), past && historyCharts(history, past));
  table($("detail-interfaces"), ports, ["if_index", "if_name", "if_descr", "oper_status", "speed_bps", "in_bps", "out_bps", "in_utilization_pct", "out_utilization_pct", "in_errors", "out_errors", "observed_at"]);
  return errors.concat(snmp.errors);
}

async function refreshData(version) {
  const [, path, , columns, toRows] = current.resources[Number($("resource").value)];
  const data = await read(path + (applied ? `?${applied}` : ""));
  if (version !== generation) return;
  const rows = toRows ? rowsOf(data).flatMap(toRows) : rowsOf(data);
  table($("data-result"), rows, columns);
  compareSites($("compare-chart"), path === "/api/v1/sites/compare" ? rows : []);
  applyFilter();
  updatePager(data);
  const paged = Number.isFinite(data.total) && Number.isFinite(data.limit);
  $("data-meta").textContent = (paged ? `${data.total} en total · mostrando ${rows.length} desde ${data.offset ?? 0} (límite ${data.limit})` : `${rows.length} filas.`)
    + (data.enabled === false ? " Desactivado en la configuración." : "")
    + (data.truncated ? " Hay más, que no caben aquí." : "");
  drawCharts($("history-chart"), historyCharts(path, rows));
}

// The topology of this instance or of the remote agent chosen in the selector, which
// only appears when some agent has sent its own.
async function refreshTopology(version) {
  const agents = await read("/api/v1/agents").then((data) => data.items || []).catch(() => []);
  if (version !== generation) return;
  const select = $("topology-source"), chosen = select.value;
  const remote = agents.filter((agent) => agent.topology_nodes !== null);
  repaint(select, remote.map((agent) => [agent.agent_id, agent.site_id]), () => { // it may be open
    option(select, "Esta instancia", "");
    remote.forEach((agent) => option(select, `${agent.agent_id} (${agent.site_id})`, agent.agent_id));
  });
  select.value = remote.some((agent) => agent.agent_id === chosen) ? chosen : "";
  $("topology-source-label").hidden = remote.length === 0;
  const data = await read(select.value ? `/api/v1/agents/topology?agent_id=${encodeURIComponent(select.value)}` : "/api/v1/topology");
  if (version === generation) graph(data);
}

async function refresh() {
  if (current.id === "actions") return;
  if (current.id === "grafana" || current.id === "prometheus") { checkExternal(false); return; }
  const version = supersede();
  refreshing++;
  $("connection").textContent = "Consultando…";
  $("connection").className = "status";
  try {
    if (current.id === "overview" || current.id === "detail") {
      const errors = await (current.id === "detail" ? refreshDetail : refreshOverview)(version);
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
    if ($("notice").dataset.from === "refresh") showNotice("");
  } catch (error) {
    if (version !== generation) return;
    $("connection").textContent = "Error de consulta";
    $("connection").className = "status bad";
    if ($("notice").dataset.from !== "action") showNotice(`No se pudo actualizar; los datos visibles pueden estar desactualizados: ${error.message}`, "refresh");
  } finally {
    refreshing--;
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

function previewAlert(button, payload) {
  return act(button, () => request("/api/v1/telegram/alertmanager?dry_run=true", "POST", payload), ({ text }) => renderTelegram($("tg-preview"), text));
}

function sendAlert(button, payload, label) {
  if (!confirm(`¿Enviar la alerta «${label}» al canal de Telegram?`)) return;
  sendToChat(button, "Alerta", label, () => request("/api/v1/telegram/alertmanager", "POST", payload), ({ text }) => renderTelegram($("tg-preview"), text));
}

async function sendToChat(button, kind, summary, work, done) {
  await act(button, work, (result) => {
    addHistory(kind, summary, true);
    done(result);
  }, (error) => {
    addHistory(kind, summary, false, error.message);
    showNotice(`No se ha podido enviar: ${error.message}`);
  });
  allowSending();
}

function allowSending() {
  ["tg-send", "tg-alert-send"].forEach((id) => { $(id).disabled = !telegramConfigured || working.has(nameOf($(id))); });
}

function renderReceived(data) {
  const container = $("tg-received"), items = data.items || [];
  $("tg-received-count").textContent = `${items.length} recibidas`;
  repaint(container, items, () => paintReceived(container, items));
}

function paintReceived(container, items) {
  if (!items.length) {
    container.append(element("p", "empty", "No se ha recibido ninguna notificación desde el arranque."));
    return;
  }
  const result = document.createElement("table");
  const head = result.createTHead().insertRow();
  ["Recibida", "Estado", "Alerta", "Receptor", "Alertas", "Reenviada", "Acciones"].forEach((name) => { const th = element("th", "", name); th.scope = "col"; head.append(th); });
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
    actions.append(
      actionButton("Vista previa", `Vista previa de ${item.alertname}`, (button) => previewAlert(button, item.payload)),
      actionButton("Enviar", `Enviar ${item.alertname} a Telegram`, (button) => sendAlert(button, item.payload, item.alertname), "small primary")
    );
  });
  container.append(result);
}

async function refreshTelegram(version) {
  const [status, received] = await Promise.all([read("/api/v1/telegram/status"), read("/api/v1/alerts/received?limit=20")]);
  if (version !== generation) return;
  const pill = $("tg-status");
  pill.textContent = status.configured ? "Configurado" : "No configurado";
  pill.className = `pill ${status.configured ? "ok" : "bad"}`;
  $("tg-status-text").textContent = status.configured
    ? `Destino ${status.chat} · formato ${status.parse_mode} · reenvío automático de Alertmanager ${status.forward_alertmanager ? "activado" : "desactivado"}.`
    : "Define TELEGRAM_BOT_TOKEN y TELEGRAM_CHAT_ID y activa telegram.enabled para enviar. La vista previa funciona igualmente.";
  telegramConfigured = Boolean(status.configured);
  allowSending();
  renderReceived(received);
}

// ---- Packet captures ----------------------------------------------------------

const CAPTURE_STATES = { running: ["warn", "en marcha"], completed: ["ok", "terminada"], failed: ["bad", "fallida"], deleted: ["", "borrada"] };
const CAPTURE_DOWNLOAD_MS = 300000;
let captureTimer;

// The list says what happened, so it is read again also when the action fails.
function captureAction(button, action) {
  const again = async () => { if (current.id === "captures") await refresh(); };
  return act(button, action, again, async (error, name) => {
    await again();
    showNotice(`«${name}» no se ha podido hacer: ${error.message}`);
  });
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
  return actions.map(([label, action, question]) => actionButton(label, `${label} la captura «${capture.reason}»`, (button) => {
    if (!question || confirm(question)) captureAction(button, action);
  }));
}

function captureTable(items, enabled) {
  if (!items.length) return element("p", "empty", "Todavía no se ha capturado nada.");
  const result = document.createElement("table");
  const head = result.createTHead().insertRow();
  ["Inicio", "Estado", "Interfaz", "Filtro", "Motivo", "Usuario", "Paquetes", "Tamaño", "Se borra", "Acciones"].forEach((name) => { const th = element("th", "", name); th.scope = "col"; head.append(th); });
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
  const data = await read("/api/v1/captures?limit=50");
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
  repaint($("cap-list"), [data.items, data.enabled], () => $("cap-list").append(captureTable(data.items, data.enabled)));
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
  const mine = session;
  try {
    const data = await request("/api/v1/observability");
    if (mine !== session) return observability;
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
  const known = Object.keys(SERVICE_DEFAULTS).map((id) => [id, serviceState(id), observability?.[id]?.health?.detail]);
  repaint($("service-tiles"), known, paintServiceTiles);
}

function paintServiceTiles() {
  const tiles = Object.keys(SERVICE_DEFAULTS).map((id) => {
    const info = serviceInfo(id);
    const [tone, label] = SERVICE_STATES[serviceState(id)];
    const tile = element("article", "service-tile");
    const head = element("div", "service-tile-head");
    head.append(element("strong", "", info.name), element("span", `badge ${tone}`.trim(), label));
    const open = element("button", "", `Abrir ${info.name}`);
    open.type = "button";
    open.addEventListener("click", () => goTo(categories.find((c) => c.id === id)));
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
  button.addEventListener("click", () => goTo(category));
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
  const [name, method, template, example] = operations[Number($("action").value)];
  const id = $("action-id").value.trim();
  if (template.includes("{id}") && !id) { showNotice("Introduce el identificador requerido."); return; }
  let body;
  try { if (example !== null) body = JSON.parse($("action-body").value); } catch (error) { showNotice(`JSON inválido: ${error.message}`); return; }
  if (method !== "GET" && !confirm(`¿Ejecutar ${method} ${template.replace("{id}", id)}?`)) return;
  $("action-result").textContent = `Ejecutando «${name}»…`;
  await act(event.submitter, () => request(template.replace("{id}", encodeURIComponent(id)), method, body), (result) => {
    $("action-result").textContent = JSON.stringify(result, null, 2);
  }, (error) => {
    $("action-result").textContent = `Error: ${error.message}`;
    showNotice(error.message);
  });
});
$("connect").addEventListener("click", () => {
  const header = $("token-header").value.trim();
  if (!header) { showNotice("Introduce el nombre de la cabecera de autenticación."); return; }
  if (token !== $("token").value || tokenHeader !== header) forgetSession();
  token = $("token").value;
  tokenHeader = header;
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
$("resource").addEventListener("change", () => { resourceChanged(); applyQuery(); });
$("topology-source").addEventListener("change", () => { // nothing of the last network stays under the name of this one
  forgetNode();
  $("topology-graph").replaceChildren();
  restore("topology-count");
  refresh();
});
$("detail-window").addEventListener("change", () => refresh());
$("detail-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const address = detailAddress($("detail-entity").value.trim());
  if (location.hash === address) refresh(); else location.hash = address;
});
$("query-form").addEventListener("submit", (event) => { event.preventDefault(); applyQuery(); });
$("table-filter").addEventListener("input", applyFilter);
$("page-prev").addEventListener("click", () => movePage(-1));
$("page-next").addEventListener("click", () => movePage(1));
$("external-form").addEventListener("submit", (event) => { event.preventDefault(); useExternalUrl(); });
$("external-reset").addEventListener("click", () => { $("external-url").value = ""; useExternalUrl(); });
$("external-reload").addEventListener("click", () => { showFrame(current.id, true); checkExternal(true); });
$("refresh").addEventListener("click", () => { showNotice(""); refresh(); });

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
  const message = { text, format: $("tg-format").value, disable_notification: $("tg-silent").checked };
  sendToChat($("tg-send"), "Mensaje", summary, () => request("/api/v1/telegram/messages", "POST", message), () => {
    $("tg-text").value = "";
    previewCustom();
  });
});
$("tg-alert-preview").addEventListener("click", () => {
  if (!$("tg-alertname").value.trim()) { showNotice("Indica el nombre de la alerta."); return; }
  previewAlert($("tg-alert-preview"), alertPayload());
});
$("tg-alert-form").addEventListener("submit", (event) => {
  event.preventDefault();
  sendAlert($("tg-alert-send"), alertPayload(), $("tg-alertname").value.trim());
});

$("cap-form").addEventListener("submit", (event) => { event.preventDefault(); startCapture(); });

window.addEventListener("hashchange", openAddress);

function selecting() {
  const selection = getSelection();
  return !selection.isCollapsed && selection.containsNode(document.querySelector("main"), true);
}

// One that takes long is not given up to ask for the same again, and what is being copied stays
setInterval(() => {
  if (!$("auto-refresh").checked || document.hidden || refreshing) return;
  if (selecting()) { $("updated").textContent = "En pausa mientras haya texto seleccionado."; return; }
  refresh();
}, 15000);
restoreSession();
actionChanged();
openAddress();
