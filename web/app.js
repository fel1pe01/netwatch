"use strict";

const $ = (id) => document.getElementById(id);
const categories = [
  { id: "overview", name: "Resumen", description: "Una vista general del estado de tu red." },
  { id: "topology", name: "Topología", description: "Explora los dispositivos y sus relaciones." },
  { id: "inventory", name: "Inventario", description: "Dispositivos, interfaces y rutas descubiertos.", resources: [
    ["Dispositivos", "/api/v1/devices", "limit=50&offset=0"], ["Hosts", "/api/v1/hosts", "limit=50&offset=0"],
    ["Interfaces", "/api/v1/interfaces", "limit=50&offset=0"], ["Rutas", "/api/v1/routes", "limit=50&offset=0"]
  ] },
  { id: "monitoring", name: "Monitorización", description: "Resultados de checks y eventos persistidos.", resources: [
    ["Checks", "/api/v1/checks", "limit=50&offset=0"], ["Eventos", "/api/v1/events", "limit=50&offset=0"]
  ] },
  { id: "incidents", name: "Incidentes", description: "Incidentes, causas probables y mantenimiento.", resources: [
    ["Incidentes", "/api/v1/incidents", "limit=50&offset=0"], ["Hipótesis", "/api/v1/incidents/hypotheses", ""],
    ["Silencios", "/api/v1/silences", "limit=50&offset=0"]
  ] },
  { id: "snmp", name: "SNMP y tráfico", description: "Inventario SNMP y estadísticas de interfaces.", resources: [
    ["Dispositivos SNMP", "/api/v1/snmp/devices", ""], ["Interfaces SNMP", "/api/v1/snmp/interfaces", ""],
    ["Ranking de tráfico", "/api/v1/traffic/top", ""], ["Histórico de interfaz", "/api/v1/snmp/interfaces/history", "target_id=&if_index="]
  ] },
  { id: "capacity", name: "Capacidad y SLO", description: "Proyecciones y objetivos de disponibilidad.", resources: [
    ["Capacidad de interfaces", "/api/v1/capacity/interfaces", ""], ["SLO", "/api/v1/slo", "entity_id=&target=99.9&window=24h"]
  ] },
  { id: "actions", name: "Operaciones", description: "Consultas ad hoc y gestión de incidentes y silencios." },
  { id: "grafana", name: "Grafana", description: "Abre Grafana dentro del centro de control." },
  { id: "prometheus", name: "Prometheus", description: "Consulta Prometheus dentro del centro de control." }
];

const operations = [
  ["Ping", "POST", "/api/v1/monitor/ping", { target: "", timeout_ms: 2000 }],
  ["Prueba TCP", "POST", "/api/v1/monitor/tcp", { host: "", port: 443, timeout_ms: 2000 }],
  ["Detalle de incidente", "GET", "/api/v1/incidents/{id}", null],
  ["Reconocer incidente", "POST", "/api/v1/incidents/{id}/acknowledge", { reason: "" }],
  ["Resolver incidente", "POST", "/api/v1/incidents/{id}/resolve", { reason: "" }],
  ["Cerrar incidente", "POST", "/api/v1/incidents/{id}/close", { reason: "" }],
  ["Detalle de hipótesis", "GET", "/api/v1/incidents/hypotheses/{id}", null],
  ["Confirmar hipótesis", "POST", "/api/v1/incidents/{id}/hypothesis/confirm", { hypothesis_id: "", confirmed: true, actor: "" }],
  ["Crear silencio", "POST", "/api/v1/silences", { entity_id: null, entity_type: null, reason: "", duration_minutes: 60 }],
  ["Cancelar silencio", "DELETE", "/api/v1/silences/{id}", null],
  ["Informe de capacidad", "POST", "/api/v1/capacity/report", { format: "json" }]
];

let current = categories[0];
let generation = 0;
let token = "";
let tokenHeader = "Authorization";
const services = { grafana: "", prometheus: "" };

function option(select, label, value) {
  const item = document.createElement("option");
  item.value = value;
  item.textContent = label;
  select.append(item);
}

function showNotice(message) {
  $("notice").textContent = message;
  $("notice").hidden = !message;
}

function display(value) {
  if (value === null || value === undefined) return "—";
  return typeof value === "object" ? JSON.stringify(value) : String(value);
}

async function request(path, method = "GET", body) {
  const headers = {};
  if (token) headers[tokenHeader] = `Bearer ${token}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const response = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), signal: AbortSignal.timeout(10000), cache: "no-store" });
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

function table(container, rows) {
  container.replaceChildren();
  if (!rows.length) {
    const empty = document.createElement("p");
    empty.className = "empty";
    empty.textContent = "Sin datos para esta consulta.";
    container.append(empty);
    return;
  }
  const objects = rows.map((row) => row && typeof row === "object" && !Array.isArray(row) ? row : { valor: row });
  const keys = [...new Set(objects.flatMap(Object.keys))];
  const element = document.createElement("table");
  const head = element.createTHead().insertRow();
  keys.forEach((key) => { const th = document.createElement("th"); th.textContent = key; head.append(th); });
  const body = element.createTBody();
  objects.forEach((object) => {
    const row = body.insertRow();
    keys.forEach((key) => { row.insertCell().textContent = display(object[key]); });
  });
  container.append(element);
}

function svgElement(name, attrs = {}) {
  const element = document.createElementNS("http://www.w3.org/2000/svg", name);
  Object.entries(attrs).forEach(([key, value]) => element.setAttribute(key, value));
  return element;
}

function lineChart(container, series, unit) {
  container.replaceChildren();
  const valid = series.filter((point) => Number.isFinite(point.value));
  if (!valid.length) { container.textContent = "Sin muestras disponibles."; return; }
  const width = 700, height = 190, pad = 30;
  const max = Math.max(...valid.map((point) => point.value), 1);
  const svg = svgElement("svg", { viewBox: `0 0 ${width} ${height}`, role: "img", "aria-label": `Serie de valores en ${unit}` });
  svg.append(svgElement("line", { x1: pad, y1: height - pad, x2: width - pad, y2: height - pad, stroke: "#34516a" }));
  const points = valid.map((point, index) => {
    const x = valid.length === 1 ? width / 2 : pad + index * (width - 2 * pad) / (valid.length - 1);
    const y = height - pad - (point.value / max) * (height - 2 * pad);
    const circle = svgElement("circle", { cx: x, cy: y, r: 3, fill: "#55d9c0" });
    const title = svgElement("title"); title.textContent = `${point.label}: ${point.value} ${unit}`; circle.append(title);
    svg.append(circle);
    return `${x},${y}`;
  });
  svg.prepend(svgElement("polyline", { points: points.join(" "), fill: "none", stroke: "#36c8b0", "stroke-width": 2 }));
  const label = svgElement("text", { x: pad, y: 15, fill: "#91a5b8", "font-size": 11 });
  label.textContent = `Máx. ${max.toFixed(2)} ${unit} · ${valid.length} muestras`;
  svg.append(label);
  container.append(svg);
}

function graph(data) {
  const container = $("topology-graph");
  container.replaceChildren();
  const nodes = data.nodes || [], edges = data.edges || [];
  $("topology-count").textContent = `${nodes.length} nodos · ${edges.length} relaciones`;
  if (!nodes.length) { container.textContent = "No hay topología disponible todavía."; return; }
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
  nodes.forEach((node) => {
    const pos = positions.get(node.id);
    const group = svgElement("g", { class: "node", tabindex: 0, role: "button", "aria-label": `${node.label} (${node.node_type})` });
    const colors = { online: "#45d6b3", degraded: "#e9b55b", offline: "#f07878", unknown: "#8397a7" };
    group.append(svgElement("circle", { cx: pos.x, cy: pos.y, r: 23, fill: "#142d3c", stroke: colors[node.state] || colors.unknown, "stroke-width": 2 }));
    const label = svgElement("text", { x: pos.x, y: pos.y + 42, "text-anchor": "middle" });
    label.textContent = String(node.label || node.id).slice(0, 24); group.append(label);
    const select = () => { $("topology-detail").textContent = JSON.stringify(node, null, 2); };
    group.addEventListener("click", select);
    group.addEventListener("keydown", (event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); select(); } });
    svg.append(group);
  });
  container.append(svg);
}

function setCategory(category) {
  current = category;
  generation++;
  showNotice("");
  document.querySelectorAll("nav button").forEach((button) => button.classList.toggle("active", button.dataset.id === category.id));
  $("page-title").textContent = category.name;
  $("breadcrumb").textContent = category.name.toUpperCase();
  $("page-description").textContent = category.description;
  document.querySelectorAll(".page").forEach((page) => { page.hidden = true; });
  const page = category.resources ? "data" : (["grafana", "prometheus"].includes(category.id) ? "external" : category.id);
  $(page).hidden = false;
  if (category.resources) {
    $("resource").replaceChildren();
    category.resources.forEach(([name], index) => option($("resource"), name, index));
    resourceChanged();
  }
  if (page === "external") {
    $("external-title").textContent = category.name;
    $("external-url").value = services[category.id];
    $("external-frame").removeAttribute("src");
    $("external-link").hidden = true;
    if (services[category.id]) loadExternal();
  }
  refresh();
}

function resourceChanged() {
  const resource = current.resources[Number($("resource").value)];
  $("data-title").textContent = resource[0];
  $("data-description").textContent = resource[1];
  $("query").value = resource[2];
  $("data-result").replaceChildren();
  $("data-meta").textContent = "";
  $("history-card").hidden = true;
  generation++;
}

async function refresh() {
  if (current.id === "actions" || current.id === "grafana" || current.id === "prometheus") return;
  const version = ++generation;
  $("connection").textContent = "Consultando…";
  try {
    if (current.id === "overview") {
      const results = await Promise.allSettled(["/health", "/api/v1/devices?limit=1", "/api/v1/checks?limit=50", "/api/v1/incidents?limit=5"].map((url) => request(url)));
      if (version !== generation) return;
      const errors = results.filter((r) => r.status === "rejected").map((r) => r.reason.message);
      const value = (i) => results[i].status === "fulfilled" ? results[i].value : null;
      $("summary").replaceChildren();
      [["Agente", value(0)?.status || "Sin conexión", "Estado HTTP"], ["Dispositivos", value(1)?.total ?? "—", "Inventario"], ["Checks", value(2)?.total ?? "—", "Resultados registrados"], ["Incidentes", value(3)?.total ?? "—", "Todos los estados"]].forEach(([name, count, label]) => {
        const card = document.createElement("article"); card.className = "metric";
        const title = document.createElement("span"); title.textContent = name;
        const number = document.createElement("strong"); number.textContent = count;
        const description = document.createElement("small"); description.textContent = label;
        card.append(title, number, description); $("summary").append(card);
      });
      table($("recent-incidents"), value(3)?.items || []);
      lineChart($("latency-chart"), (value(2)?.items || []).slice().reverse().map((item) => ({ value: item.latency_ms == null ? NaN : Number(item.latency_ms), label: item.observed_at || item.entity_id })), "ms");
      if (errors.length) throw new Error([...new Set(errors)].join("\n"));
    } else if (current.id === "topology") {
      const data = await request("/api/v1/topology");
      if (version !== generation) return;
      graph(data);
    } else {
      const resource = current.resources[Number($("resource").value)];
      const query = $("query").value.trim().replace(/^\?/, "");
      const data = await request(resource[1] + (query ? `?${query}` : ""));
      if (version !== generation) return;
      table($("data-result"), rowsOf(data));
      $("data-meta").textContent = data.total === undefined ? "Respuesta recibida." : `Total: ${data.total} · página: ${data.offset ?? 0} · límite: ${data.limit ?? "—"}`;
      const history = resource[1].endsWith("/history");
      $("history-card").hidden = !history;
      if (history) lineChart($("history-chart"), rowsOf(data).slice().reverse().map((item) => ({ value: item.in_bps == null ? NaN : Number(item.in_bps), label: item.observed_at })), "bps de entrada");
    }
    $("connection").textContent = "Conectado";
    $("updated").textContent = `Última consulta: ${new Date().toLocaleTimeString()}`;
    showNotice("");
  } catch (error) {
    if (version !== generation) return;
    $("connection").textContent = "Error de consulta";
    showNotice(`No se pudo actualizar; los datos visibles pueden estar desactualizados: ${error.message}`);
  }
}

function loadExternal() {
  let url;
  try { url = new URL($("external-url").value); } catch { showNotice("Introduce una URL válida."); return; }
  if (!["http:", "https:"].includes(url.protocol) || url.username || url.password || url.origin === location.origin) {
    showNotice("Usa una URL HTTP(S) de otro origen, sin credenciales.");
    return;
  }
  if (location.protocol === "https:" && url.protocol !== "https:") {
    showNotice("El navegador bloqueará contenido HTTP dentro de una página HTTPS.");
    return;
  }
  services[current.id] = url.href;
  $("external-frame").src = url.href;
  $("external-link").href = url.href;
  $("external-link").hidden = false;
  showNotice("");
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
  refresh();
});
$("resource").addEventListener("change", () => { resourceChanged(); refresh(); });
$("query-form").addEventListener("submit", (event) => { event.preventDefault(); refresh(); });
$("external-form").addEventListener("submit", (event) => { event.preventDefault(); loadExternal(); });
$("refresh").addEventListener("click", refresh);
setInterval(() => { if ($("auto-refresh").checked && !document.hidden) refresh(); }, 15000);
actionChanged();
setCategory(current);
